/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_r8r10_idle_maint.c -- 3-mode host sanitizer test suite
 * (normal / ASan+UBSan+LSan / TSan) for R8-r10 P1-2 (Round 2 remediation):
 *   - Independent hardcoded OHOS paramservice wire constants (type=0, val_type=1,
 *     base=112, result_off=112, resp>=116); zero reuse of PARAM_WIRE_* macros.
 *   - Short-packet (113-115 B), wrong echoed type/msgId, non-zero reply (EACCES),
 *     chunked I/O, EINTR retry, and <=100ms timeout checks.
 *   - Lock-free paramservice IPC (ctx->lock released during IPC + wake-during-IPC race).
 *   - Unplugged (-1) vs wireless/AC online (finite positive ms) poll timeout contract.
 *   - Daily charging mode (unattended_mode=0) + temp < 35.0 C safety gate.
 *   - Bounded idle_maint_active window, mid-sleep gate-drop 5s recheck, reset IPC
 *     failure logging, and force_f2fs_gc_urgent_zero() EACCES error counting/logging.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define DIJUN_PERF_DAEMON_TEST 1
#include "../src/perf/dijun_xring_perf_daemon.c"

/* Independent OHOS startup_init param_message.h constants (DO NOT reuse PARAM_WIRE_*) */
#define OHOS_TEST_MSG_SET_PARAM   0U
#define OHOS_TEST_PARAM_VALUE     1U
#define OHOS_TEST_MSG_BASE        112U
#define OHOS_TEST_CONTENT_HDR     4U
#define OHOS_TEST_RESULT_OFF      112U
#define OHOS_TEST_RESP_LEN        116U

static int g_checks = 0;
static volatile sig_atomic_t g_usr1_hits = 0;

static void on_test_usr1(int sig)
{
    (void)sig;
    g_usr1_hits++;
}

#define CHECK_IM(cond, fmt, ...)                                            \
    do {                                                                    \
        g_checks++;                                                         \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__,  \
                    ##__VA_ARGS__);                                         \
            abort();                                                        \
        }                                                                   \
    } while (0)

static uint32_t t_get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t t_get16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static void t_put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        n++;
    }
    closedir(d);
    return n - 1;
}

static void mkdir_p(const char *path)
{
    char buf[PATH_MAX];
    snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(buf, 0755);
            *p = '/';
        }
    }
    (void)mkdir(buf, 0755);
}

static void write_f(const char *root, const char *rel, const char *content)
{
    char p[PATH_MAX];
    char dir[PATH_MAX];
    snprintf(p, sizeof(p), "%s%s", root, rel);
    snprintf(dir, sizeof(dir), "%s", p);
    char *sl = strrchr(dir, '/');
    if (sl && sl > dir) {
        *sl = '\0';
        mkdir_p(dir);
    }
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK_IM(fd >= 0, "open %s errno=%d", p, errno);
    size_t len = strlen(content);
    if (len > 0U) {
        ssize_t w = write(fd, content, len);
        CHECK_IM(w == (ssize_t)len, "short write %s", p);
    }
    close(fd);
}

static void read_f(const char *root, const char *rel, char *buf, size_t cap)
{
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s%s", root, rel);
    buf[0] = '\0';
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    CHECK_IM(fd >= 0, "open read %s errno=%d", p, errno);
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    CHECK_IM(n >= 0, "read %s errno=%d", p, errno);
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
}

static void read_tail_f(const char *root, const char *rel, char *buf, size_t cap)
{
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s%s", root, rel);
    buf[0] = '\0';
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size > 0) {
        off_t off = (st.st_size > (off_t)(cap - 1U)) ? (st.st_size - (off_t)(cap - 1U)) : 0;
        (void)lseek(fd, off, SEEK_SET);
        ssize_t n = read(fd, buf, cap - 1U);
        if (n > 0) buf[n] = '\0';
    }
    close(fd);
}

typedef struct {
    perf_ctx_t *ctx;
    pthread_mutex_t mu;
    int calls;
    int trigger_calls;
    int cancel_calls;
    int fail_next_rc;
    int trylock_rc_in_hook;
    bool wake_during_hook;
    char root_for_wake[PATH_MAX];
    uint64_t wake_ms;
    char last_key[96];
    char last_val[96];
} hook_rec_t;

static int test_im_hook(bool trigger, const char *key, const char *val, void *user)
{
    hook_rec_t *r = (hook_rec_t *)user;
    int trylock_rc = -1;
    if (r->ctx != NULL) {
        trylock_rc = pthread_mutex_trylock(&r->ctx->lock);
        if (trylock_rc == 0) {
            pthread_mutex_unlock(&r->ctx->lock);
        }
    }
    pthread_mutex_lock(&r->mu);
    r->calls++;
    if (trigger) r->trigger_calls++;
    else r->cancel_calls++;
    r->trylock_rc_in_hook = trylock_rc;
    snprintf(r->last_key, sizeof(r->last_key), "%s", key ? key : "");
    snprintf(r->last_val, sizeof(r->last_val), "%s", val ? val : "");
    int rc = 0;
    if (r->fail_next_rc != 0) {
        rc = r->fail_next_rc;
        r->fail_next_rc = 0;
    }
    bool do_wake = (trigger && r->wake_during_hook);
    r->wake_during_hook = false;
    uint64_t wms = r->wake_ms;
    char wroot[PATH_MAX];
    snprintf(wroot, sizeof(wroot), "%s", r->root_for_wake);
    pthread_mutex_unlock(&r->mu);

    if (do_wake && r->ctx != NULL) {
        write_f(wroot, "/sys/class/backlight/panel0-backlight/actual_brightness", "512\n");
        write_f(wroot, "/sys/class/backlight/panel0-backlight/brightness", "512\n");
        write_f(wroot, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
        write_f(wroot, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
        /* Calls step() re-entrantly from outside ctx->lock: must NOT deadlock! */
        (void)dijun_perf_daemon_step(r->ctx, wms, false);
    }
    return rc;
}

static void seed_base_root(const char *root)
{
    write_f(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
    write_f(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    write_f(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_f(root, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    write_f(root, "/sys/class/power_supply/usb/online", "1\n");
    write_f(root, "/sys/class/power_supply/ac/online", "0\n");
    write_f(root, "/sys/class/power_supply/wireless/online", "0\n");
    write_f(root, "/sys/class/power_supply/battery/status", "Charging\n");
    write_f(root, "/sys/class/xm_power/charger/smart_charge/smart_chg", "0x00500011\n");
    write_f(root, "/sys/class/power_supply/battery/temp", "280\n");
    write_f(root, "/sys/class/thermal/thermal_zone0/type", "battery\n");
    write_f(root, "/sys/class/thermal/thermal_zone0/temp", "28000\n");
    write_f(root, "/sys/class/thermal/thermal_zone1/type", "quiet_therm\n");
    write_f(root, "/sys/class/thermal/thermal_zone1/temp", "30000\n");
    write_f(root, "/sys/class/thermal/thermal_zone2/type", "soc-thermal\n");
    write_f(root, "/sys/class/thermal/thermal_zone2/temp", "32000\n");
    write_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", "0\n");
    write_f(root, "/sys/fs/f2fs/tuning/gc_urgent", "9\n");
    write_f(root, "/sys/fs/f2fs/features/gc_urgent", "9\n");
    write_f(root, "/data/vendor/dijun/perf_mode.conf", "balance\n");
}

static void set_screen(const char *root, bool on)
{
    if (on) {
        write_f(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "512\n");
        write_f(root, "/sys/class/backlight/panel0-backlight/brightness", "512\n");
        write_f(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
        write_f(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    } else {
        write_f(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
        write_f(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
        write_f(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
        write_f(root, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    }
}

/* Mock AF_UNIX paramservice server using ONLY independent OHOS_TEST_* constants */
typedef struct {
    int lfd;
    int expected_conns;
    int handled_conns;
    int reply_code;
    size_t send_len;
    uint32_t type_xor;
    uint32_t msgid_xor;
    bool chunked_eintr;
    bool stall_ms_250;
    bool stall_done;
    pthread_t sig_target;
    uint32_t last_msg_type;
    uint32_t last_msg_size;
    uint32_t last_msg_id;
    uint32_t seen_msg_ids[32];
    size_t seen_id_count;
    uint8_t last_content_type;
    uint8_t last_content_rev;
    uint16_t last_content_size;
    size_t last_recv_len;
    char last_key[96];
    char last_val[96];
    pthread_mutex_t mu;
    pthread_cond_t cv;
} mock_ps_t;

static void *mock_ps_thread(void *arg)
{
    mock_ps_t *m = (mock_ps_t *)arg;
    for (int i = 0; i < m->expected_conns; i++) {
        int cfd = accept(m->lfd, NULL, NULL);
        if (cfd < 0) break;
        uint8_t buf[256];
        memset(buf, 0, sizeof(buf));
        ssize_t n = recv(cfd, buf, sizeof(buf), 0);
        pthread_mutex_lock(&m->mu);
        bool do_stall = m->stall_ms_250;
        bool do_chunk = m->chunked_eintr;
        pthread_t target = m->sig_target;
        size_t slen = m->send_len ? m->send_len : OHOS_TEST_RESP_LEN;
        int rc = m->reply_code;
        uint32_t txor = m->type_xor;
        uint32_t ixor = m->msgid_xor;
        uint32_t mt = 0U;
        uint32_t msz = 0U;
        uint32_t mid = 0U;
        if (n >= (ssize_t)(OHOS_TEST_MSG_BASE + OHOS_TEST_CONTENT_HDR)) {
            mt = t_get32(buf + 0U);
            msz = t_get32(buf + 4U);
            mid = t_get32(buf + 8U);
            m->last_msg_type = mt;
            m->last_msg_size = msz;
            m->last_msg_id = mid;
            if (m->seen_id_count < 32U) {
                m->seen_msg_ids[m->seen_id_count++] = mid;
            }
            m->last_recv_len = (size_t)n;
            m->last_content_type = buf[OHOS_TEST_MSG_BASE];
            m->last_content_rev = buf[OHOS_TEST_MSG_BASE + 1U];
            uint16_t vlen = t_get16(buf + OHOS_TEST_MSG_BASE + 2U);
            m->last_content_size = vlen;
            memcpy(m->last_key, buf + 12U, 95U);
            m->last_key[95] = '\0';
            if (vlen > 0U && vlen < 96U &&
                (ssize_t)(OHOS_TEST_MSG_BASE + OHOS_TEST_CONTENT_HDR + vlen) <= n) {
                memcpy(m->last_val, buf + OHOS_TEST_MSG_BASE + OHOS_TEST_CONTENT_HDR, vlen);
                m->last_val[vlen] = '\0';
            }
        }
        m->handled_conns++;
        pthread_mutex_unlock(&m->mu);

        if (do_stall) {
            usleep(220000);
            close(cfd);
            pthread_mutex_lock(&m->mu);
            m->stall_done = true;
            pthread_cond_broadcast(&m->cv);
            pthread_mutex_unlock(&m->mu);
            continue;
        }

        uint8_t rsp[OHOS_TEST_RESP_LEN];
        memset(rsp, 0, sizeof(rsp));
        t_put32(rsp + 0U, mt ^ txor);
        t_put32(rsp + 4U, (uint32_t)sizeof(rsp));
        t_put32(rsp + 8U, mid ^ ixor);
        t_put32(rsp + OHOS_TEST_RESULT_OFF, (uint32_t)rc);

        if (do_chunk) {
            /* Split across multiple reads and inject SIGUSR1 to verify EINTR retry */
            size_t off = 0U;
            size_t step1 = 40U;
            (void)send(cfd, rsp + off, step1, MSG_NOSIGNAL);
            off += step1;
            usleep(5000);
            (void)pthread_kill(target, SIGUSR1);
            usleep(5000);
            size_t step2 = 36U;
            (void)send(cfd, rsp + off, step2, MSG_NOSIGNAL);
            off += step2;
            (void)pthread_kill(target, SIGUSR1);
            usleep(5000);
            (void)send(cfd, rsp + off, slen - off, MSG_NOSIGNAL);
        } else {
            ssize_t sw = send(cfd, rsp, slen, MSG_NOSIGNAL);
            (void)sw;
        }
        close(cfd);
    }
    return NULL;
}

typedef struct {
    const char *sock_path;
    int iters;
    int ok_cnt;
} uds_worker_t;

static void *uds_client_worker(void *arg)
{
    uds_worker_t *w = (uds_worker_t *)arg;
    for (int i = 0; i < w->iters; i++) {
        if (perf_paramservice_set_uds(w->sock_path, IDLE_MAINT_TRIGGER_PARAM,
                                      (i & 1) ? "1" : "0") == 0) {
            w->ok_cnt++;
        }
    }
    return NULL;
}

static void test_parsers(void)
{
    CHECK_IM(parse_smart_chg_bypass_str("0x00500011"), "0x00500011");
    CHECK_IM(parse_smart_chg_bypass_str("0x11\n"), "0x11");
    CHECK_IM(parse_smart_chg_bypass_str("0017"), "decimal 0017");
    CHECK_IM(parse_smart_chg_bypass_str("4300210193"), "64-bit decimal bypass");
    CHECK_IM(!parse_smart_chg_bypass_str("0x00500010"), "0x00500010 must block");
    CHECK_IM(!parse_smart_chg_bypass_str("0x00000000"), "0x00000000 must block");
    CHECK_IM(!parse_smart_chg_bypass_str("16"), "16 must block");
    CHECK_IM(!parse_smart_chg_bypass_str("0xZZ"), "0xZZ must block");
    CHECK_IM(!parse_smart_chg_bypass_str("0x"), "0x must block");
    CHECK_IM(!parse_smart_chg_bypass_str("foo1"), "foo1 must block");
    CHECK_IM(!parse_smart_chg_bypass_str("0x999999999999999999999"), "huge hex must block");

    CHECK_IM(status_text_has_bypass_hint("{\"bypass_active\":1,\"cap\":90}"), "json bypass_active");
    CHECK_IM(status_text_has_bypass_hint("mode=bypass80;ok=1"), "mode=bypass80");
    CHECK_IM(status_text_has_bypass_hint("{\"smart_chg_hex\":\"0x00500011\"}"), "smart_chg_hex");
    CHECK_IM(!status_text_has_bypass_hint("{\"bypass_active\":10}"), "bypass_active:10 false hit");
    CHECK_IM(!status_text_has_bypass_hint("{\"smart_chg_hex\":\"0x00500010\"}"), "non-bypass hex");

    int mc = 0;
    CHECK_IM(parse_battery_temp_tenths_to_mc("280", &mc) && mc == 28000, "280");
    CHECK_IM(parse_battery_temp_tenths_to_mc("00280", &mc) && mc == 28000, "00280");
    CHECK_IM(parse_battery_temp_tenths_to_mc("349", &mc) && mc == 34900, "349");
    CHECK_IM(parse_battery_temp_tenths_to_mc("-99", &mc) && mc == -9900, "-99");
    CHECK_IM(!parse_battery_temp_tenths_to_mc("350", &mc), "350 must block");
    CHECK_IM(!parse_battery_temp_tenths_to_mc("360", &mc), "360 must block");
    CHECK_IM(!parse_battery_temp_tenths_to_mc("-100", &mc), "-100 must block");
    CHECK_IM(!parse_battery_temp_tenths_to_mc("-", &mc), "'-' must block");
    CHECK_IM(!parse_battery_temp_tenths_to_mc("12-3", &mc), "12-3 must block");
    CHECK_IM(!parse_battery_temp_tenths_to_mc("9999999999999", &mc), "huge temp must block");

    CHECK_IM(is_safe_idle_maint_name("sdc86"), "sdc86");
    CHECK_IM(!is_safe_idle_maint_name("."), "dot");
    CHECK_IM(!is_safe_idle_maint_name(".."), "dotdot");
    CHECK_IM(!is_safe_idle_maint_name("../x"), "slash");
}

static void test_4gates_and_rollback(const char *base_dir)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/g_root", base_dir);
    mkdir_p(root);
    seed_base_root(root);

    int fds0 = count_open_fds();
    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(*ctx));
    CHECK_IM(ctx != NULL, "calloc");
    CHECK_IM(dijun_perf_daemon_init_ex(ctx, root, NULL, true) == 0, "init");
    ctx->wifi_ps_enabled = false;
    hook_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    pthread_mutex_init(&rec.mu, NULL);
    rec.ctx = ctx;
    rec.trylock_rc_in_hook = -1;
    ctx->idle_maint_hook = test_im_hook;
    ctx->idle_maint_user = &rec;
    ctx->boot_completed = true;
    ctx->boot_guard_active = false;

    /* Boot screen-off, daily charging (bypass disabled 0x00500010, Charging, temp 28C), dwell < 5 min */
    write_f(root, "/sys/class/xm_power/charger/smart_charge/smart_chg", "0x00500010\n");
    write_f(root, "/sys/class/power_supply/battery/status", "Charging\n");
    uint64_t t = 1000ULL;
    CHECK_IM(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_STANDBY, "enter standby");
    CHECK_IM(rec.trigger_calls == 0, "must not trigger at t=0ms dwell");
    CHECK_IM(ctx->ext_power_online && !ctx->s2idle_ready, "usb online clears s2idle_ready");
    int pto_usb = dijun_perf_daemon_compute_poll_timeout_ms(ctx, PERF_STATE_STANDBY);
    CHECK_IM(pto_usb > 0 && pto_usb <= ctx->poll_standby_ms,
             "usb pending idle maint must return finite positive timeout (got %d)", pto_usb);

    t += 299999ULL; /* 299.999s */
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(rec.trigger_calls == 0, "must not trigger at 299.999s dwell");

    /* P1-3: Unmet gate - Discharging without bypass even if usb/online stale=1 */
    write_f(root, "/sys/class/power_supply/battery/status", "Discharging\n");
    t += 1000ULL; /* 300.999s */
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(rec.trigger_calls == 0, "Discharging without bypass must not trigger");

    /* P1-3: Unmet gate - Unplugged even with stale bypass bit 0x00500011 */
    write_f(root, "/sys/class/xm_power/charger/smart_charge/smart_chg", "0x00500011\n");
    write_f(root, "/sys/class/power_supply/usb/online", "0\n");
    write_f(root, "/sys/class/power_supply/battery/status", "Charging\n");
    t += 15000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(rec.trigger_calls == 0, "unplugged must not trigger");
    /* P0-4: Unplugged MUST strictly preserve epoll_wait(-1) zero-wakeup deep sleep! */
    CHECK_IM(!ctx->ext_power_online && ctx->s2idle_ready, "unplugged must be s2idle_ready");
    CHECK_IM(dijun_perf_daemon_compute_poll_timeout_ms(ctx, PERF_STATE_STANDBY) == -1,
             "unplugged standby poll timeout MUST be -1");

    /* P0-4: Wireless-only charging (usb=0, ac=0, wireless=1) MUST wake from epoll_wait! */
    write_f(root, "/sys/class/power_supply/wireless/online", "1\n");
    write_f(root, "/sys/class/power_supply/battery/temp", "350\n");
    t += 15000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(rec.trigger_calls == 0, "temp=35.0C must not trigger");
    CHECK_IM(ctx->ext_power_online && !ctx->s2idle_ready, "wireless online clears s2idle_ready");
    int pto_wl = dijun_perf_daemon_compute_poll_timeout_ms(ctx, PERF_STATE_STANDBY);
    CHECK_IM(pto_wl > 0 && pto_wl <= 5000,
             "wireless online awaiting temp must return bounded finite timeout (got %d)", pto_wl);

    /* AC-only charging (usb=0, ac=1, wireless=0) also clears s2idle_ready and returns finite timeout */
    write_f(root, "/sys/class/power_supply/wireless/online", "0\n");
    write_f(root, "/sys/class/power_supply/ac/online", "1\n");
    t += 5000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(ctx->ext_power_online && !ctx->s2idle_ready, "ac online clears s2idle_ready");
    CHECK_IM(dijun_perf_daemon_compute_poll_timeout_ms(ctx, PERF_STATE_STANDBY) > 0,
             "ac online must return finite timeout");

    /* Restore USB daily charging (bypass disabled) + elevated SoC therm >= WARN */
    write_f(root, "/sys/class/power_supply/ac/online", "0\n");
    write_f(root, "/sys/class/power_supply/usb/online", "1\n");
    write_f(root, "/sys/class/xm_power/charger/smart_charge/smart_chg", "0x00500010\n");
    write_f(root, "/sys/class/power_supply/battery/temp", "280\n");
    write_f(root, "/sys/class/thermal/thermal_zone1/temp", "45000\n");
    t += 60000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(ctx->therm >= THERM_WARN && rec.trigger_calls == 0, "THERM_WARN must not trigger");

    /* Cool back down with IPC failure -> 60s retry backoff without marking triggered */
    rec.fail_next_rc = -ECONNREFUSED;
    write_f(root, "/sys/class/thermal/thermal_zone1/temp", "30000\n");
    t += 60000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(ctx->idle_maint_fail_count == 1U && !ctx->idle_maint_triggered_this_sleep,
             "IPC failure must record fail & stay untriggered");
    t += 30000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(rec.calls == 1, "must honor 60s retry backoff");

    /* P1-3 + P1-1: Daily charging (smart_chg=0x00500010, Charging, <35C) triggers once,
     * AND ctx->lock is NOT held during the IPC hook! */
    t += 35000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(rec.trigger_calls == 2 && ctx->idle_maint_triggers == 1U && ctx->idle_maint_active,
             "daily charging with all 4 gates met must trigger once");
    CHECK_IM(rec.trylock_rc_in_hook == 0,
             "ctx->lock MUST be released before IPC hook (trylock rc=%d)", rec.trylock_rc_in_hook);
    CHECK_IM(strcmp(rec.last_key, "dijun.idle_maint.trigger") == 0 &&
             strcmp(rec.last_val, "1") == 0, "param payload mismatch");

    /* P1-NEW-1: Simulate tune_ae leaving gc_urgent=2 on clean exit.
     * When the 180s active window expires (still screen-off), daemon MUST auto-zero
     * gc_urgent=0, clear idle_maint_active, log clean completion, flush status immediately,
     * and NOT increment idle_maint_aborts. */
    char gv[32];
    write_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", "2\n");
    t += 600000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(ctx->idle_maint_triggers == 1U, "same sleep cycle must not re-trigger");
    CHECK_IM(!ctx->idle_maint_active, "idle_maint_active must auto-clear after window");
    read_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", gv, sizeof(gv));
    CHECK_IM(strcmp(gv, "0") == 0,
             "window expiry while screen-off must reset gc_urgent=0 (got '%s')", gv);
    CHECK_IM(ctx->idle_maint_aborts == 0U,
             "window expiry must NOT increment aborts (got %" PRIu64 ")",
             ctx->idle_maint_aborts);
    char exp_st[6144];
    read_f(root, "/perf_daemon.status", exp_st, sizeof(exp_st));
    CHECK_IM(strstr(exp_st, "idle_maint_active=0\n") != NULL,
             "window expiry must flush idle_maint_active=0 to status immediately");
    char exp_log[8192];
    read_tail_f(root, "/perf_daemon.log", exp_log, sizeof(exp_log));
    CHECK_IM(strstr(exp_log, "idle_maint active window expired (complete)") != NULL,
             "window expiry must log completion");

    /* Subsequent screen-off unplug and over-temp must leave zero gc_urgent=2 residue */
    write_f(root, "/sys/class/power_supply/usb/online", "0\n");
    t += 10000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    read_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", gv, sizeof(gv));
    CHECK_IM(strcmp(gv, "0") == 0, "post-expiry unplug must keep gc_urgent=0");
    write_f(root, "/sys/class/power_supply/usb/online", "1\n");
    write_f(root, "/sys/class/power_supply/battery/temp", "360\n");
    t += 10000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    read_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", gv, sizeof(gv));
    CHECK_IM(strcmp(gv, "0") == 0, "post-expiry over-temp must keep gc_urgent=0");
    write_f(root, "/sys/class/power_supply/battery/temp", "280\n");

    /* Waking later after expiry still zeroes any orphan gc_urgent=2 without counting abort */
    write_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", "2\n");
    set_screen(root, true);
    t += 1000ULL;
    CHECK_IM(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE, "wake to IDLE");
    read_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", gv, sizeof(gv));
    CHECK_IM(strcmp(gv, "0") == 0, "wake zeroes orphan gc_urgent=2");
    CHECK_IM(ctx->idle_maint_aborts == 0U,
             "expired completed run must NOT increment aborts (got %" PRIu64 ")",
             ctx->idle_maint_aborts);

    /* Protected subdirs features/tuning MUST stay untouched */
    read_f(root, "/sys/fs/f2fs/tuning/gc_urgent", gv, sizeof(gv));
    CHECK_IM(strcmp(gv, "9") == 0, "tuning subdir untouched");
    read_f(root, "/sys/fs/f2fs/features/gc_urgent", gv, sizeof(gv));
    CHECK_IM(strcmp(gv, "9") == 0, "features subdir untouched");

    /* Cross-cycle 6h cooldown blocks */
    set_screen(root, false);
    t += 10000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    t += IDLE_MAINT_DWELL_MS + 1000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(ctx->idle_maint_triggers == 1U, "cross-cycle 6h cooldown must block");

    /* After >= 6h + wireless-only charging + Full status -> triggers #2! */
    write_f(root, "/sys/class/power_supply/usb/online", "0\n");
    write_f(root, "/sys/class/power_supply/wireless/online", "1\n");
    write_f(root, "/sys/class/power_supply/battery/status", "Full\n");
    t += IDLE_MAINT_COOLDOWN_MS + 1000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(ctx->idle_maint_triggers == 2U && ctx->idle_maint_active,
             "wireless + Full after 6h must trigger #2");

    /* Check "Not charging" helper parity as well */
    write_f(root, "/sys/class/power_supply/battery/status", "Not charging\n");
    bool eo = false, bp = false;
    CHECK_IM(sample_idle_maint_power_ok(ctx, &eo, &bp) && eo, "Not charging + wireless ok");

    /* Wake INSIDE active window -> abort #1, reset IPC logged on failure, 5s recheck window armed! */
    write_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", "2\n");
    rec.fail_next_rc = -EACCES;
    set_screen(root, true);
    t += 1000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    read_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", gv, sizeof(gv));
    CHECK_IM(strcmp(gv, "0") == 0 && !ctx->idle_maint_active && ctx->idle_maint_aborts == 1U,
             "in-window wake must abort & zero gc_urgent");
    CHECK_IM(rec.cancel_calls == 1 && strcmp(rec.last_val, "0") == 0, "wake sends trigger=0");
    char lbuf[8192];
    read_tail_f(root, "/perf_daemon.log", lbuf, sizeof(lbuf));
    CHECK_IM(strstr(lbuf, "idle_maint reset param failed rc=-13") != NULL,
             "reset IPC failure must be logged (log tail: %s)", lbuf);

    /* Post-wake 5s recheck catches racing late write of gc_urgent=2 */
    write_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", "2\n");
    t += 500ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    read_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", gv, sizeof(gv));
    CHECK_IM(strcmp(gv, "0") == 0, "post-wake recheck must re-zero gc_urgent=2");

    /* Trigger #3 after another 6h, then test mid-sleep gate-drop abort arms 5s recheck! */
    write_f(root, "/sys/class/power_supply/battery/status", "Charging\n");
    set_screen(root, false);
    t += 10000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    t += IDLE_MAINT_COOLDOWN_MS + IDLE_MAINT_DWELL_MS + 1000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(ctx->idle_maint_triggers == 3U && ctx->idle_maint_active, "trigger #3");

    /* Mid-sleep gate drop (temp jumps to 36.0 C while screen stays OFF) */
    write_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", "2\n");
    write_f(root, "/sys/class/power_supply/battery/temp", "360\n");
    t += 15000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    read_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", gv, sizeof(gv));
    CHECK_IM(strcmp(gv, "0") == 0 && !ctx->idle_maint_active && ctx->idle_maint_aborts == 2U,
             "mid-sleep over-temp abort #2");
    CHECK_IM(ctx->idle_maint_cancel_recheck_until_ms == t + IDLE_MAINT_RECHECK_MS,
             "mid-sleep gate drop must arm 5s recheck window");
    int pto_rc = dijun_perf_daemon_compute_poll_timeout_ms(ctx, PERF_STATE_STANDBY);
    CHECK_IM(pto_rc > 0 && pto_rc <= 1000, "recheck window poll timeout must be <=1000ms (got %d)", pto_rc);

    /* Late racing gc_urgent=2 during mid-sleep recheck window must be re-zeroed! */
    write_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", "2\n");
    t += 1000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    read_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", gv, sizeof(gv));
    CHECK_IM(strcmp(gv, "0") == 0, "mid-sleep 5s recheck must re-zero racing gc_urgent=2");
    t += 5000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(ctx->idle_maint_cancel_recheck_until_ms == 0ULL, "recheck window clears after expiry");

    /* Wake-during-IPC race guard: trigger #4 wakes re-entrantly inside unlocked hook -> followup reset "0" */
    set_screen(root, true);
    t += 1000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    set_screen(root, false);
    write_f(root, "/sys/class/power_supply/battery/temp", "280\n");
    t += 10000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    pthread_mutex_lock(&rec.mu);
    rec.wake_during_hook = true;
    rec.wake_ms = t + IDLE_MAINT_COOLDOWN_MS + IDLE_MAINT_DWELL_MS + 1001ULL;
    snprintf(rec.root_for_wake, sizeof(rec.root_for_wake), "%s", root);
    int cancel_before = rec.cancel_calls;
    pthread_mutex_unlock(&rec.mu);
    t += IDLE_MAINT_COOLDOWN_MS + IDLE_MAINT_DWELL_MS + 1000ULL;
    (void)dijun_perf_daemon_step(ctx, t, false);
    CHECK_IM(rec.cancel_calls == cancel_before + 1 && !ctx->idle_maint_active &&
             ctx->idle_maint_aborts == 3U && ctx->idle_maint_triggers == 3U,
             "wake during unlocked trigger IPC must send followup reset and abort cleanly");

    /* Symlink rejection + P1-5 EACCES error counting/logging */
    char victim[PATH_MAX];
    snprintf(victim, sizeof(victim), "%s/outside_victim", base_dir);
    write_f(base_dir, "/outside_victim", "2\n");
    char sym_dir[PATH_MAX];
    snprintf(sym_dir, sizeof(sym_dir), "%s/sys/fs/f2fs/symdev", root);
    mkdir_p(sym_dir);
    char sym_gc[PATH_MAX];
    snprintf(sym_gc, sizeof(sym_gc), "%s/gc_urgent", sym_dir);
    (void)symlink(victim, sym_gc);
    write_f(root, "/sys/fs/f2fs/sdc86/gc_urgent", "2\n");
    (void)force_f2fs_gc_urgent_zero(ctx);
    read_f(base_dir, "/outside_victim", gv, sizeof(gv));
    CHECK_IM(strcmp(gv, "2") == 0, "symlink gc_urgent must NOT be written");

    if (geteuid() != 0) {
        char ro_gc[PATH_MAX];
        snprintf(ro_gc, sizeof(ro_gc), "%s/sys/fs/f2fs/rodev/gc_urgent", root);
        write_f(root, "/sys/fs/f2fs/rodev/gc_urgent", "2\n");
        CHECK_IM(chmod(ro_gc, 0444) == 0, "chmod ro_gc");
        uint64_t fails_before = ctx->idle_maint_gc_reset_fails;
        (void)force_f2fs_gc_urgent_zero(ctx);
        (void)chmod(ro_gc, 0644);
        CHECK_IM(ctx->idle_maint_gc_reset_fails == fails_before + 1U,
                 "EACCES on gc_urgent=0 must increment idle_maint_gc_reset_fails");
        read_tail_f(root, "/perf_daemon.log", lbuf, sizeof(lbuf));
        CHECK_IM(strstr(lbuf, "gc_urgent=0 open failed") != NULL &&
                 strstr(lbuf, "errno=13") != NULL,
                 "EACCES open failure must log path & errno=13 (tail: %s)", lbuf);
    }

    /* Status snapshot preserves version=2.8.0-w49f-t1 and emits new counters */
    char st_path[PATH_MAX];
    snprintf(st_path, sizeof(st_path), "%s/status.out", base_dir);
    write_status_snapshot_path(ctx, st_path);
    char sbuf[6144];
    read_f(base_dir, "/status.out", sbuf, sizeof(sbuf));
    CHECK_IM(strstr(sbuf, "version=2.8.0-w49f-t1\n") != NULL, "version preserved");
    CHECK_IM(strstr(sbuf, "idle_maint_rev=" PERF_IDLE_MAINT_REV "\n") != NULL, "rev present");
    CHECK_IM(strstr(sbuf, "idle_maint_triggers=3\n") != NULL, "triggers=3");
    CHECK_IM(strstr(sbuf, "idle_maint_aborts=3\n") != NULL, "aborts=3");
    CHECK_IM(strstr(sbuf, "idle_maint_gc_reset_fails=") != NULL, "gc_reset_fails present");
    CHECK_IM(strstr(sbuf, "ext_power_online=") != NULL, "ext_power_online present");

    pthread_mutex_destroy(&rec.mu);
    dijun_perf_daemon_destroy(ctx);
    free(ctx);
    CHECK_IM(count_open_fds() == fds0, "fd leak in 4-gate test: %d vs %d", count_open_fds(), fds0);
}

static void test_paramservice_uds_wire(const char *base_dir)
{
    int fds0 = count_open_fds();
    char rp[PATH_MAX];
    const char *dir_abs = realpath(base_dir, rp);
    CHECK_IM(dir_abs != NULL, "realpath %s", base_dir);
    char spath[108];
    int sn = snprintf(spath, sizeof(spath), "%s/p.s", dir_abs);
    CHECK_IM(sn > 0 && (size_t)sn < sizeof(spath), "spath too long (%d): %s", sn, dir_abs);
    unlink(spath);

    CHECK_IM(perf_paramservice_set_uds(spath, IDLE_MAINT_TRIGGER_PARAM, "1") < 0,
             "missing sock must fail");

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK_IM(lfd >= 0, "socket");
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", spath);
    CHECK_IM(bind(lfd, (const struct sockaddr *)&sa, sizeof(sa)) == 0, "bind errno=%d", errno);
    CHECK_IM(listen(lfd, 8) == 0, "listen");

    struct sigaction sa_usr, sa_old;
    memset(&sa_usr, 0, sizeof(sa_usr));
    sa_usr.sa_handler = on_test_usr1;
    sigemptyset(&sa_usr.sa_mask);
    sa_usr.sa_flags = 0; /* intentionally NO SA_RESTART to exercise EINTR retry */
    CHECK_IM(sigaction(SIGUSR1, &sa_usr, &sa_old) == 0, "sigaction SIGUSR1");

    mock_ps_t m;
    memset(&m, 0, sizeof(m));
    pthread_mutex_init(&m.mu, NULL);
    pthread_cond_init(&m.cv, NULL);
    m.lfd = lfd;
    /* 1 ok + 3 short(113/114/115) + 1 bad_type + 1 bad_id + 1 EACCES + 1 chunked_eintr + 1 timeout + 8 concurrent */
    m.expected_conns = 17;
    m.reply_code = 0;
    m.send_len = OHOS_TEST_RESP_LEN;
    m.sig_target = pthread_self();

    pthread_t srv;
    CHECK_IM(pthread_create(&srv, NULL, mock_ps_thread, &m) == 0, "create srv");

    /* 1) Valid 116B exchange verified against independent OHOS_TEST_* layout */
    CHECK_IM(perf_paramservice_set_uds(spath, IDLE_MAINT_TRIGGER_PARAM, "1") == 0, "set=1 ok");
    pthread_mutex_lock(&m.mu);
    CHECK_IM(m.last_msg_type == OHOS_TEST_MSG_SET_PARAM, "type must be 0 (got %u)", m.last_msg_type);
    CHECK_IM(m.last_msg_id != 0U, "msgId must be non-zero");
    CHECK_IM(m.last_content_type == OHOS_TEST_PARAM_VALUE, "content type must be 1 (got %u)", m.last_content_type);
    CHECK_IM(m.last_content_rev == 0U, "content rev must be 0");
    CHECK_IM(m.last_content_size == 2U, "contentSize for '1' must be 2 (got %u)", m.last_content_size);
    CHECK_IM(m.last_msg_size == 120U && m.last_recv_len == 120U,
             "total msgSize for '1' must be 112+4+4=120 (got %u/%zu)", m.last_msg_size, m.last_recv_len);
    CHECK_IM(strcmp(m.last_key, IDLE_MAINT_TRIGGER_PARAM) == 0, "wire key");
    CHECK_IM(strcmp(m.last_val, "1") == 0, "wire val");
    pthread_mutex_unlock(&m.mu);

    /* 2) Short packets 113, 114, 115 B MUST all return -EPROTO */
    static const size_t k_short_lens[] = { 113U, 114U, 115U };
    for (size_t i = 0U; i < 3U; i++) {
        pthread_mutex_lock(&m.mu);
        m.send_len = k_short_lens[i];
        m.reply_code = 0;
        pthread_mutex_unlock(&m.mu);
        CHECK_IM(perf_paramservice_set_uds(spath, IDLE_MAINT_TRIGGER_PARAM, "0") == -EPROTO,
                 "short packet %zuB must return -EPROTO", k_short_lens[i]);
    }

    /* 3) Wrong echoed type (1 != 0) MUST return -EPROTO */
    pthread_mutex_lock(&m.mu);
    m.send_len = OHOS_TEST_RESP_LEN;
    m.type_xor = 1U;
    pthread_mutex_unlock(&m.mu);
    CHECK_IM(perf_paramservice_set_uds(spath, IDLE_MAINT_TRIGGER_PARAM, "0") == -EPROTO,
             "wrong echoed type must return -EPROTO");

    /* 4) Wrong echoed msgId MUST return -EPROTO */
    pthread_mutex_lock(&m.mu);
    m.type_xor = 0U;
    m.msgid_xor = 0x55U;
    pthread_mutex_unlock(&m.mu);
    CHECK_IM(perf_paramservice_set_uds(spath, IDLE_MAINT_TRIGGER_PARAM, "0") == -EPROTO,
             "wrong echoed msgId must return -EPROTO");

    /* 5) Non-zero reply code (EACCES = 13) MUST return -EIO */
    pthread_mutex_lock(&m.mu);
    m.msgid_xor = 0U;
    m.reply_code = EACCES;
    pthread_mutex_unlock(&m.mu);
    CHECK_IM(perf_paramservice_set_uds(spath, IDLE_MAINT_TRIGGER_PARAM, "0") == -EIO,
             "non-zero EACCES reply must return -EIO");

    /* 6) Chunked response with injected SIGUSR1 (EINTR) MUST retry and succeed */
    g_usr1_hits = 0;
    pthread_mutex_lock(&m.mu);
    m.reply_code = 0;
    m.chunked_eintr = true;
    pthread_mutex_unlock(&m.mu);
    CHECK_IM(perf_paramservice_set_uds(spath, IDLE_MAINT_TRIGGER_PARAM, "1") == 0,
             "chunked + EINTR response must succeed");
    CHECK_IM(g_usr1_hits >= 1, "expected SIGUSR1 delivered during recv");

    /* 7) Stalled server (>100ms) MUST time out with -ETIMEDOUT */
    pthread_mutex_lock(&m.mu);
    m.chunked_eintr = false;
    m.stall_ms_250 = true;
    pthread_mutex_unlock(&m.mu);
    uint64_t t0 = monotonic_ms();
    int trc = perf_paramservice_set_uds(spath, IDLE_MAINT_TRIGGER_PARAM, "0");
    uint64_t elapsed = monotonic_ms() - t0;
    CHECK_IM(trc == -ETIMEDOUT && elapsed <= 200ULL,
             "stalled server must return -ETIMEDOUT within budget (rc=%d elapsed=%" PRIu64 "ms)",
             trc, elapsed);

    /* 8) Concurrent TSan stress (8 calls): wait until stalled server thread returns to accept() */
    pthread_mutex_lock(&m.mu);
    while (!m.stall_done) {
        pthread_cond_wait(&m.cv, &m.mu);
    }
    m.stall_ms_250 = false;
    m.reply_code = 0;
    pthread_mutex_unlock(&m.mu);
    uds_worker_t w1 = { .sock_path = spath, .iters = 4, .ok_cnt = 0 };
    uds_worker_t w2 = { .sock_path = spath, .iters = 4, .ok_cnt = 0 };
    pthread_t t1, t2;
    CHECK_IM(pthread_create(&t1, NULL, uds_client_worker, &w1) == 0, "t1");
    CHECK_IM(pthread_create(&t2, NULL, uds_client_worker, &w2) == 0, "t2");
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_join(srv, NULL);
    CHECK_IM(w1.ok_cnt == 4 && w2.ok_cnt == 4, "concurrent UDS ok %d/%d", w1.ok_cnt, w2.ok_cnt);
    CHECK_IM(m.handled_conns == 17, "expected 17 conns got %d", m.handled_conns);

    /* Verify all seen msgIds are strictly unique and non-zero */
    for (size_t i = 0U; i < m.seen_id_count; i++) {
        CHECK_IM(m.seen_msg_ids[i] != 0U, "zero msgId seen");
        for (size_t j = i + 1U; j < m.seen_id_count; j++) {
            CHECK_IM(m.seen_msg_ids[i] != m.seen_msg_ids[j], "duplicate msgId %u", m.seen_msg_ids[i]);
        }
    }

    CHECK_IM(sigaction(SIGUSR1, &sa_old, NULL) == 0, "restore SIGUSR1");
    pthread_cond_destroy(&m.cv);
    pthread_mutex_destroy(&m.mu);
    close(lfd);
    unlink(spath);
    CHECK_IM(count_open_fds() == fds0, "fd leak in UDS test: %d vs %d", count_open_fds(), fds0);
}

int main(int argc, char **argv)
{
    if (argc < 2 || argv[1][0] == '\0') {
        fprintf(stderr, "Usage: %s <scratch_dir>\n", argv[0]);
        return 2;
    }
    mkdir_p(argv[1]);
    test_parsers();
    test_4gates_and_rollback(argv[1]);
    test_paramservice_uds_wire(argv[1]);
    printf("TEST_R8R10_IDLE_MAINT_PASS checks=%d fd_delta=0\n", g_checks);
    return 0;
}
