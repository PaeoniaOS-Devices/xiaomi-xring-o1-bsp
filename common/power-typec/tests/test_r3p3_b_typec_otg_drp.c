/* SPDX-License-Identifier: Apache-2.0
 * test_r3p3_b_typec_otg_drp.c - 5-mode host test suite for R3P3-B Type-C OTG / USB Audio /
 * Analog Headset DRP (cc_toggle) management & multi-source dijun_usb_udc_guard yielding
 * plus OHOS /data/service/el1/public/usb/mode binary-exact mirroring.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_USB_GUARD_UNIT_TEST 1
#include "../src/usb_guard/dijun_usb_udc_guard.c"
#include "dijun_w39_guard.h"

#include <pthread.h>
#include <stdatomic.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK_R3(cond, fmt, ...)                                                        \
    do {                                                                                \
        if (cond) {                                                                     \
            atomic_fetch_add(&g_pass, 1);                                               \
        } else {                                                                        \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
            atomic_fetch_add(&g_fail, 1);                                               \
        }                                                                               \
    } while (0)

static void *tsan_warmup_fn(void *arg)
{
    (void)arg;
    return NULL;
}

static int r3_mkdir_p(const char *path)
{
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0u || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1u);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    return (mkdir(tmp, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static void r3_write_file(const char *root, const char *rel, const char *txt)
{
    char p[512];
    join_path(p, sizeof(p), root, rel);
    char *sl = strrchr(p, '/');
    if (sl) {
        *sl = '\0';
        (void)r3_mkdir_p(p);
        *sl = '/';
    }
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t w = write(fd, txt, strlen(txt));
        (void)w;
        close(fd);
    }
}

static int r3_read_raw(const char *root, const char *rel, char *buf, size_t cap)
{
    char p[512];
    join_path(p, sizeof(p), root, rel);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

static void r3_unlink(const char *root, const char *rel)
{
    char p[512];
    join_path(p, sizeof(p), root, rel);
    (void)unlink(p);
}

static void r3_rm_tree(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char c[512];
        snprintf(c, sizeof(c), "%s/%s", path, de->d_name);
        r3_rm_tree(c);
    }
    closedir(d);
    (void)rmdir(path);
}

static uint32_t r3_count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return 0u;
    uint32_t n = 0u;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') ++n;
    }
    closedir(d);
    return n;
}

static void setup_w39_sysroot(const char *root)
{
    r3_write_file(root, "/sys/class/power_supply/battery/capacity", "62\n");
    r3_write_file(root, "/sys/class/power_supply/battery/temp", "280\n");
    r3_write_file(root, "/sys/class/power_supply/battery/voltage_now", "3950000\n");
    r3_write_file(root, "/sys/class/power_supply/usb/online", "0\n");
    r3_write_file(root, "/sys/class/power_supply/usb/present", "0\n");
    r3_write_file(root, "/sys/class/power_supply/wireless/online", "0\n");
    r3_write_file(root, "/sys/devices/platform/soc/e1ac0000.xr_usb/force_role", "0\n");
    r3_write_file(root, "/sys/class/xm_power/typec/cc_toggle", "0\n");
    r3_write_file(root, "/data/vendor/dijun/perf_daemon.status", "screen_on=1\n");
    r3_write_file(root, "/sys/class/backlight/panel0-backlight/brightness", "1200\n");
    r3_write_file(root, "/sys/class/xm_power/charger/smart_charge/smart_fv", "0\n");
}

struct fake_udc_ctx {
    uint64_t now_ms;
    uint64_t uptime_ms;
    int hdc_en;
    int desktop_ready;
};

static uint64_t f_now(void *c) { return ((struct fake_udc_ctx *)c)->now_ms; }
static uint64_t f_up(void *c, const char *r) { (void)r; return ((struct fake_udc_ctx *)c)->uptime_ms; }
static int f_hdc(void *c, const char *r) { (void)r; return ((struct fake_udc_ctx *)c)->hdc_en; }
static int f_desk(void *c, const char *r) { (void)r; return ((struct fake_udc_ctx *)c)->desktop_ready; }

static void setup_udc_sysroot(const char *root)
{
    r3_write_file(root, "/sys/class/udc/e1ac0000.dwc3/state", "configured\n");
    r3_write_file(root, "/sys/class/power_supply/usb/online", "1\n");
    r3_write_file(root, "/dev/usb-ffs/hdc/ep1", "");
    r3_write_file(root, "/config/usb_gadget/g1/UDC", "e1ac0000.dwc3\n");
    r3_write_file(root, "/config/usb_gadget/g1/functions/acm.usb0/port_num", "0\n");
    r3_write_file(root, "/config/usb_gadget/g1/functions/ffs.hdc/ready", "1\n");
    char cfg_d[512], fn_a[512], fn_f[512], ln_a[512], ln_f[512], usb_d[512];
    join_path(cfg_d, sizeof(cfg_d), root, "/config/usb_gadget/g1/configs/b.1");
    (void)r3_mkdir_p(cfg_d);
    join_path(usb_d, sizeof(usb_d), root, "/data/service/el1/public/usb");
    (void)r3_mkdir_p(usb_d);
    join_path(fn_a, sizeof(fn_a), root, "/config/usb_gadget/g1/functions/acm.usb0");
    join_path(fn_f, sizeof(fn_f), root, "/config/usb_gadget/g1/functions/ffs.hdc");
    join_path(ln_a, sizeof(ln_a), root, "/config/usb_gadget/g1/configs/b.1/acm.usb0");
    join_path(ln_f, sizeof(ln_f), root, "/config/usb_gadget/g1/configs/b.1/ffs.hdc");
    if (symlink(fn_a, ln_a) != 0) { (void)0; }
    if (symlink(fn_f, ln_f) != 0) { (void)0; }
}

static void test_pd_jeita_cc_toggle_lifecycle(const char *base)
{
    char sr[448];
    snprintf(sr, sizeof(sr), "%s/w39", base);
    setup_w39_sysroot(sr);

    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    cfg.revchg_request = 0;

    w39_guard_ctx_t ctx;
    CHECK_R3(w39_guard_init(&ctx, &cfg) == W39_OK, "w39_guard_init");
    w39_guard_snapshot_t snap;
    char buf[64];

    /* 1. Inside 15s Golden Rescue Window -> MUST NOT touch cc_toggle */
    CHECK_R3(w39_guard_step(&ctx, 5000, 10000ULL, &snap) == W39_OK, "step golden window");
    CHECK_R3(r3_read_raw(sr, "/sys/class/xm_power/typec/cc_toggle", buf, sizeof(buf)) > 0 && buf[0] == '0',
             "cc_toggle untouched in 15s rescue window");
    CHECK_R3(snap.cc_toggle_writes == 0ULL, "zero cc_toggle writes in rescue window");

    /* 2. Past 15s, screen ON, no charger -> MUST enable cc_toggle=1 (Try.SNK DRP) */
    CHECK_R3(w39_guard_step(&ctx, 30000, 20000ULL, &snap) == W39_OK, "step screen_on idle");
    CHECK_R3(r3_read_raw(sr, "/sys/class/xm_power/typec/cc_toggle", buf, sizeof(buf)) > 0 && buf[0] == '1',
             "cc_toggle enabled on screen_on idle");
    CHECK_R3(snap.cc_toggle_cur == 1 && snap.cc_toggle_writes == 1ULL, "cc_toggle write count == 1");

    /* 3. Subsequent step with cc_toggle already 1 -> MUST deduplicate (zero extra write) */
    CHECK_R3(w39_guard_step(&ctx, 35000, 25000ULL, &snap) == W39_OK, "step dedup");
    CHECK_R3(snap.cc_toggle_writes == 1ULL, "cc_toggle deduplicated when already 1");

    /* 4. Screen OFF while OTG / USB DAC / analog headset attached -> MUST keep cc_toggle=1 */
    r3_write_file(sr, "/data/vendor/dijun/perf_daemon.status", "screen_on=0\n");
    r3_write_file(sr, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    r3_write_file(sr, "/proc/asound/card1/usbid", "152a:8750\n");
    CHECK_R3(w39_guard_step(&ctx, 40000, 30000ULL, &snap) == W39_OK, "step screen_off usb_dac active");
    CHECK_R3(r3_read_raw(sr, "/sys/class/xm_power/typec/cc_toggle", buf, sizeof(buf)) > 0 && buf[0] == '1',
             "cc_toggle preserved on screen_off while USB DAC attached");
    CHECK_R3(snap.cc_toggle_usb_audio == 1, "usb_audio telemetry set");

    /* 5. Unplug USB DAC while screen OFF -> MUST turn cc_toggle=0 for #10B deep sleep */
    r3_unlink(sr, "/proc/asound/card1/usbid");
    CHECK_R3(w39_guard_step(&ctx, 50000, 40000ULL, &snap) == W39_OK, "step screen_off idle");
    CHECK_R3(r3_read_raw(sr, "/sys/class/xm_power/typec/cc_toggle", buf, sizeof(buf)) > 0 && buf[0] == '0',
             "cc_toggle cleared to 0 on screen_off idle");
    CHECK_R3(snap.cc_toggle_cur == 0 && snap.cc_toggle_writes == 2ULL, "cc_toggle write count == 2");

    /* 6. Plug pure 90W PD charger while screen ON -> MUST NOT write cc_toggle (zero PD reset) */
    r3_write_file(sr, "/data/vendor/dijun/perf_daemon.status", "screen_on=1\n");
    r3_write_file(sr, "/sys/class/backlight/panel0-backlight/brightness", "800\n");
    r3_write_file(sr, "/sys/class/power_supply/usb/online", "1\n");
    r3_write_file(sr, "/sys/class/power_supply/usb/present", "1\n");
    CHECK_R3(w39_guard_step(&ctx, 60000, 50000ULL, &snap) == W39_OK, "step charger attached");
    CHECK_R3(r3_read_raw(sr, "/sys/class/xm_power/typec/cc_toggle", buf, sizeof(buf)) > 0 && buf[0] == '0',
             "cc_toggle untouched while charger online");
    CHECK_R3(snap.cc_toggle_writes == 2ULL, "zero cc_toggle writes when charger online");

    /* 7. Unplug charger + kernel 10min hrtimer reset cc_toggle=0 -> screen_on re-enables 1 */
    r3_write_file(sr, "/sys/class/power_supply/usb/online", "0\n");
    r3_write_file(sr, "/sys/class/power_supply/usb/present", "0\n");
    CHECK_R3(w39_guard_step(&ctx, 70000, 60000ULL, &snap) == W39_OK, "step charger unplugged");
    CHECK_R3(r3_read_raw(sr, "/sys/class/xm_power/typec/cc_toggle", buf, sizeof(buf)) > 0 && buf[0] == '1',
             "cc_toggle re-enabled after charger unplug");
    CHECK_R3(snap.cc_toggle_writes == 3ULL, "cc_toggle write count == 3");

    /* 8. typec_otg_drp.conf mode=off disables DRP; mode=always keeps DRP even screen_off */
    r3_write_file(sr, "/data/vendor/dijun/typec_otg_drp.conf", "mode=off\n");
    CHECK_R3(w39_guard_step(&ctx, 80000, 70000ULL, &snap) == W39_OK, "step mode=off");
    CHECK_R3(snap.cc_toggle_mode == (int)W39_OTG_DRP_OFF && snap.cc_toggle_cur == 0, "mode=off disables cc_toggle");

    r3_write_file(sr, "/data/vendor/dijun/typec_otg_drp.conf", "mode=always\n");
    r3_write_file(sr, "/data/vendor/dijun/perf_daemon.status", "screen_on=0\n");
    r3_write_file(sr, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    CHECK_R3(w39_guard_step(&ctx, 90000, 80000ULL, &snap) == W39_OK, "step mode=always");
    CHECK_R3(snap.cc_toggle_mode == (int)W39_OTG_DRP_ALWAYS && snap.cc_toggle_cur == 1, "mode=always keeps cc_toggle=1");

    w39_guard_destroy(&ctx);
}

static void test_udc_guard_multisource_host_yield_and_mode_mirror(const char *base)
{
    char sr[448], gadget[512], diag[512], mode_buf[32], udc_buf[64];
    snprintf(sr, sizeof(sr), "%s/udc", base);
    setup_udc_sysroot(sr);
    join_path(gadget, sizeof(gadget), sr, "/config/usb_gadget/g1");
    join_path(diag, sizeof(diag), sr, "/data/vendor/dijun/usb_udc_guard.log");

    struct fake_udc_ctx fctx = { .now_ms = 20000ULL, .uptime_ms = 30000ULL, .hdc_en = 1, .desktop_ready = 1 };
    struct guard_ops ops = { .ctx = &fctx, .now_ms = f_now, .uptime_ms = f_up,
                             .read_hdc_usb_mode = f_hdc, .read_desktop_ready = f_desk };
    struct guard_state gs;
    memset(&gs, 0, sizeof(gs));
    bool rebound = false;

    /* Baseline peripheral mode -> mirrors exact "device" (6B, NO newline!) */
    CHECK_R3(guard_poll_once_ex(sr, "e1ac0000.dwc3", gadget, 10000u, 0u, false, diag, &ops, &gs, &rebound) == 0,
             "baseline peripheral poll");
    int mlen = r3_read_raw(sr, "/data/service/el1/public/usb/mode", mode_buf, sizeof(mode_buf));
    CHECK_R3(mlen == 6 && memcmp(mode_buf, "device", 6) == 0,
             "usb/mode exact 6B 'device' without newline (got len=%d '%s')", mlen, mode_buf);

    /* Multi-source host/audio triggers must ALL yield (NOOP, zero UDC write, exact "host" 4B) */
    const char *cases[][2] = {
        { "/sys/class/typec/port0/power_role", "[source] sink\n" },
        { "/sys/class/xm_power/typec/typec_mode", "5\n" },
        { "/sys/class/xm_power/typec/typec_mode", "8\n" },
        { "/sys/class/xm_power/typec/typec_accessory_mode", "1\n" },
        { "/sys/class/typec/port0-partner/accessory_mode", "audio\n" },
        { "/sys/bus/i2c/devices/0-0042/audio_sw_switch_mode", "HEADSET_MODE: 3\n" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        r3_write_file(sr, cases[i][0], cases[i][1]);
        r3_write_file(sr, "/config/usb_gadget/g1/UDC", "\n");
        rebound = false;
        fctx.now_ms += 1000ULL;
        CHECK_R3(guard_poll_once_ex(sr, "e1ac0000.dwc3", gadget, 10000u, 0u, false, diag, &ops, &gs, &rebound) == 0,
                 "host yield poll case %zu", i);
        CHECK_R3(!rebound && gs.udc_was_absent && gs.instant_rebind_armed,
                 "case %zu yielded cleanly without rebind", i);
        mlen = r3_read_raw(sr, "/data/service/el1/public/usb/mode", mode_buf, sizeof(mode_buf));
        CHECK_R3(mlen == 4 && memcmp(mode_buf, "host", 4) == 0,
                 "case %zu usb/mode exact 4B 'host' (len=%d)", i, mlen);
        r3_unlink(sr, cases[i][0]);
    }

    /* xhci-hcd bound device + /sys/bus/usb/devices/1-1 child triggers */
    char xhci_d[512], usbdev_d[512];
    join_path(xhci_d, sizeof(xhci_d), sr, "/sys/bus/platform/drivers/xring-xhci-hcd/xhci-hcd.0.auto");
    (void)r3_mkdir_p(xhci_d);
    CHECK_R3(is_typec_host_mode_active(sr), "xhci-hcd bound triggers host yield");
    (void)rmdir(xhci_d);

    join_path(usbdev_d, sizeof(usbdev_d), sr, "/sys/bus/usb/devices/1-1");
    (void)r3_mkdir_p(usbdev_d);
    CHECK_R3(is_typec_host_mode_active(sr), "usb/devices/1-1 triggers host yield");
    (void)rmdir(usbdev_d);

    /* Unplug OTG -> dwc3 peripheral returns -> 0s instant rebind restores ACM+HDC & "device" */
    r3_write_file(sr, "/sys/class/udc/e1ac0000.dwc3/state", "not attached\n");
    r3_write_file(sr, "/config/usb_gadget/g1/UDC", "\n");
    rebound = false;
    fctx.now_ms += 1000ULL;
    CHECK_R3(guard_poll_once_ex(sr, "e1ac0000.dwc3", gadget, 10000u, 0u, false, diag, &ops, &gs, &rebound) == 0,
             "post-unplug peripheral poll");
    CHECK_R3(rebound && !gs.udc_was_absent, "0s instant rebind restored peripheral after OTG unplug");
    CHECK_R3(r3_read_raw(sr, "/config/usb_gadget/g1/UDC", udc_buf, sizeof(udc_buf)) > 0 &&
             strstr(udc_buf, "e1ac0000.dwc3") != NULL, "UDC rebound to e1ac0000.dwc3");
    mlen = r3_read_raw(sr, "/data/service/el1/public/usb/mode", mode_buf, sizeof(mode_buf));
    CHECK_R3(mlen == 6 && memcmp(mode_buf, "device", 6) == 0, "usb/mode restored to exact 6B 'device'");
}

struct w39_tsan_arg {
    w39_guard_ctx_t *ctx;
    int tid;
};

static void *w39_tsan_worker(void *arg)
{
    struct w39_tsan_arg *a = (struct w39_tsan_arg *)arg;
    for (int i = 0; i < 20; ++i) {
        w39_guard_snapshot_t s;
        if (w39_guard_step(a->ctx, 40000, 100000ULL + (uint64_t)(a->tid * 1000 + i * 10), &s) != W39_OK) {
            atomic_fetch_add(&g_fail, 1);
        }
    }
    return NULL;
}

int main(void)
{
    /* TSan thread warmup BEFORE baseline FD snapshot */
    pthread_t wth;
    if (pthread_create(&wth, NULL, tsan_warmup_fn, NULL) == 0) {
        (void)pthread_join(wth, NULL);
    }
    uint32_t fd0 = r3_count_fds();

    char cwd_buf[256];
    if (!getcwd(cwd_buf, sizeof(cwd_buf))) snprintf(cwd_buf, sizeof(cwd_buf), "/");
    char work[384];
    snprintf(work, sizeof(work), "%s/r3p3_otg_%d", cwd_buf, (int)getpid());
    (void)r3_mkdir_p(work);

    test_pd_jeita_cc_toggle_lifecycle(work);
    test_udc_guard_multisource_host_yield_and_mode_mirror(work);

    /* Concurrent TSan stress on w39_guard_step with cc_toggle management */
    char sr_tsan[448];
    snprintf(sr_tsan, sizeof(sr_tsan), "%s/tsan", work);
    setup_w39_sysroot(sr_tsan);
    w39_guard_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.sysroot, sizeof(cfg.sysroot), "%s", sr_tsan);
    cfg.policy = W39_CHG_POLICY_DRP_DAILY;
    cfg.requested_max_ma = W39_MAX_FASTCHG_MA;
    w39_guard_ctx_t tctx;
    CHECK_R3(w39_guard_init(&tctx, &cfg) == W39_OK, "tsan w39 init");
    pthread_t ths[4];
    struct w39_tsan_arg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].ctx = &tctx;
        args[i].tid = i;
        CHECK_R3(pthread_create(&ths[i], NULL, w39_tsan_worker, &args[i]) == 0, "spawn tsan worker");
    }
    for (int i = 0; i < 4; ++i) {
        (void)pthread_join(ths[i], NULL);
    }
    w39_guard_destroy(&tctx);

    r3_rm_tree(work);
    uint32_t fd1 = r3_count_fds();
    int fd_delta = (int)fd1 - (int)fd0;
    CHECK_R3(fd_delta == 0, "zero fd leak (delta=%d)", fd_delta);
    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("SUMMARY_R3P3_B_OTG_DRP pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0 && fd_delta == 0) ? 0 : 1;
}
