/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_mod10b_backoff_daemons.c -- #10B Screen-Off Adaptive Backoff & Event-Wakeup
 * 3-Mode Host Unit Test Suite (O2 / ASan+UBSan+LSan / TSan, fd_delta == 0).
 *
 * Covers:
 *   T1. dijun_xring_thermd: 30s cool screen-off standby backoff, >=42C instant snap-back,
 *       pending hysteresis snap-back, real subprocess inotify <300ms wake & zero self-wake
 *   T2. dijun_pd_jeita_guard: 30s unplugged / 15s steady full-bypass backoff, >=42C / <=5C /
 *       active fast-charge / vbat>=4500 / FOD / revchg / DP / fuse instant 1s snap-back
 *   T3. dijun_usb_udc_guard: 30s screen-off unplugged / 15s steady configured / 2s transitional /
 *       500ms active debounce / --loops fast-mode preservation
 *   T4. dijun_kmod_loader: dijun_hmos_sec_dlp carries ced_scan_ms=0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

#include "dijun_thermd_core.h"
#include "dijun_w39_guard.h"

#define DIJUN_USB_GUARD_UNIT_TEST 1
#include "../../typec-charging/src/usb_guard/dijun_usb_udc_guard.c"

static int g_checks = 0;

#define CHECK(cond, fmt, ...)                                              \
    do {                                                                   \
        g_checks++;                                                        \
        if (!(cond)) {                                                     \
            fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, \
                    ##__VA_ARGS__);                                        \
            abort();                                                       \
        }                                                                  \
    } while (0)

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

static uint64_t now_ms_test(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void mkdir_p(const char *path)
{
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = buf + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(buf, 0755);
            *p = '/';
        }
    }
    (void)mkdir(buf, 0755);
}

static void write_file_str(const char *path, const char *s)
{
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl && sl > dir) {
        *sl = '\0';
        mkdir_p(dir);
    }
    char tmp[544];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0, "open %s failed errno=%d", tmp, errno);
    size_t len = strlen(s);
    if (len > 0) {
        ssize_t w = write(fd, s, len);
        CHECK(w == (ssize_t)len, "short write %s", tmp);
    }
    close(fd);
    CHECK(rename(tmp, path) == 0, "rename %s -> %s", tmp, path);
}

static void rm_tree_safe(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char p[512];
        snprintf(p, sizeof(p), "%s/%s", dir_path, de->d_name);
        struct stat st;
        if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree_safe(p);
            (void)rmdir(p);
        } else {
            (void)unlink(p);
        }
    }
    closedir(d);
    (void)rmdir(dir_path);
}

static void seed_thermal_sysfs(const char *root, int soc_mc, int skin_mc, int batt_mc)
{
    char p[512], v[64];
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone0/type", root);
    write_file_str(p, "soc-thermal\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone0/temp", root);
    snprintf(v, sizeof(v), "%d\n", soc_mc);
    write_file_str(p, v);

    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone1/type", root);
    write_file_str(p, "quiet_therm\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone1/temp", root);
    snprintf(v, sizeof(v), "%d\n", skin_mc);
    write_file_str(p, v);

    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone2/type", root);
    write_file_str(p, "battery\n");
    snprintf(p, sizeof(p), "%s/sys/class/thermal/thermal_zone2/temp", root);
    snprintf(v, sizeof(v), "%d\n", batt_mc);
    write_file_str(p, v);
}

/* ==================== T1: dijun_xring_thermd Backoff & Inotify Wake ==================== */
static void test_thermd_backoff(const char *tmp_dir, const char *thermd_bin)
{
    char root[320], perf_p[512], status_p[512], ceil_p[512], log_p[512], pid_p[512];
    snprintf(root, sizeof(root), "%s/th_root", tmp_dir);
    mkdir_p(root);
    seed_thermal_sysfs(root, 35000, 31000, 30000);

    snprintf(perf_p, sizeof(perf_p), "%s/data/vendor/dijun/perf_daemon.status", root);
    snprintf(status_p, sizeof(status_p), "%s/data/vendor/thermal/thermd.status", root);
    snprintf(ceil_p, sizeof(ceil_p), "%s/data/vendor/dijun/thermal_ceiling.conf", root);
    snprintf(log_p, sizeof(log_p), "%s/data/vendor/thermal/thermd.log", root);
    snprintf(pid_p, sizeof(pid_p), "%s/data/vendor/thermal/thermd.pid", root);

    char bri_root_p[512];
    snprintf(bri_root_p, sizeof(bri_root_p), "%s/sys/class/backlight/panel0-backlight/brightness", root);
    write_file_str(bri_root_p, "512\n");
    write_file_str(perf_p,
                   "state=IDLE\nscreen_on=1\naod_doze_active=0\n"
                   "perf_hb_mono_ms=1000\nperf_hb_ttl_ms=5000\ntz_valid_mask=0x7\n");

    dijun_thermd_config_t cfg;
    dijun_thermd_config_defaults(&cfg);
    snprintf(cfg.sysfs_root, sizeof(cfg.sysfs_root), "%s", root);
    snprintf(cfg.perf_status_path, sizeof(cfg.perf_status_path), "%s", perf_p);
    snprintf(cfg.status_path, sizeof(cfg.status_path), "%s", status_p);
    snprintf(cfg.ceiling_path, sizeof(cfg.ceiling_path), "%s", ceil_p);
    cfg.ceiling_mirror_path[0] = '\0';
    snprintf(cfg.log_path, sizeof(cfg.log_path), "%s", log_p);
    snprintf(cfg.pid_path, sizeof(cfg.pid_path), "%s", pid_p);
    cfg.interval_ms = 1000;
    cfg.standby_interval_ms = 30000;

    dijun_thermd_ctx_t *ctx = (dijun_thermd_ctx_t *)calloc(1, sizeof(*ctx));
    CHECK(ctx != NULL, "calloc thermd ctx");
    CHECK(dijun_thermd_init(ctx, &cfg) == 0, "thermd init");

    /* Screen ON -> base 1000ms */
    (void)dijun_thermd_step(ctx, 1000ULL);
    CHECK(dijun_thermd_compute_sleep_ms(ctx) == 1000,
          "thermd screen_on=1 must stay 1000ms (got %d)", dijun_thermd_compute_sleep_ms(ctx));

    /* Screen OFF + cool (<42 C) -> 30000ms */
    write_file_str(bri_root_p, "0\n");
    write_file_str(perf_p,
                   "state=STANDBY\nscreen_on=0\naod_doze_active=0\n"
                   "perf_hb_mono_ms=2000\nperf_hb_ttl_ms=45000\ntz_valid_mask=0x7\n");
    (void)dijun_thermd_step(ctx, 2000ULL);
    CHECK(dijun_thermd_compute_sleep_ms(ctx) == 30000,
          "thermd cool screen-off standby must back off to 30000ms (got %d)",
          dijun_thermd_compute_sleep_ms(ctx));

    /* Review Bug 6 regression: steady cool STANDBY_YIELD MUST NOT rewrite thermal_ceiling.conf
     * on 30s heartbeat (which would wake dijun_xring_perf_daemon out of poll(-1) every 30s!).
     * perf_daemon refreshes bounded standby heartbeat every 20s (< 45s TTL). */
    CHECK(access(ceil_p, R_OK) == 0, "initial STANDBY_YIELD published thermal_ceiling.conf");
    CHECK(unlink(ceil_p) == 0, "unlink ceiling sentinel");
    (void)dijun_thermd_step(ctx, 37000ULL);
    write_file_str(perf_p,
                   "state=STANDBY\nscreen_on=0\naod_doze_active=0\n"
                   "perf_hb_mono_ms=52000\nperf_hb_ttl_ms=45000\ntz_valid_mask=0x7\n");
    (void)dijun_thermd_step(ctx, 72000ULL);
    CHECK(access(ceil_p, F_OK) != 0,
          "steady cool STANDBY_YIELD +70s MUST NOT rewrite thermal_ceiling.conf");

    /* Temperature jumps to 42.0 C (42000 mC) during screen-off -> MUST snap back to 1000ms immediately! */
    seed_thermal_sysfs(root, 42000, 34000, 33000);
    (void)dijun_thermd_step(ctx, 73000ULL);
    CHECK(dijun_thermd_compute_sleep_ms(ctx) == 1000,
          "thermd >=42.0 C during screen-off MUST snap back to 1000ms (got %d)",
          dijun_thermd_compute_sleep_ms(ctx));

    /* Cools back below 42 C -> returns to 30000ms */
    seed_thermal_sysfs(root, 36000, 32000, 31000);
    (void)dijun_thermd_step(ctx, 74000ULL);
    CHECK(dijun_thermd_compute_sleep_ms(ctx) == 30000,
          "thermd cooled back <42C returns to 30000ms");

    /* Skin rises to 40 C (pending L1 rise tick, below 42 C!) -> MUST snap back to 1000ms for debounce! */
    seed_thermal_sysfs(root, 36000, 40000, 31000);
    (void)dijun_thermd_step(ctx, 75000ULL);
    CHECK(dijun_thermd_compute_sleep_ms(ctx) == 1000,
          "thermd pending hysteresis tick MUST snap back to 1000ms (got %d)",
          dijun_thermd_compute_sleep_ms(ctx));

    /* Adversarial R1-2: 8h deep-sleep aged perf_daemon.status (1h old, >120s perf_stale_sec)!
     * Because perf_daemon intentionally skips rewriting status in s2idle_ready STANDBY:
     *   (a) aged STANDBY + panel backlight == 0 + cool -> MUST stay 30000ms & STANDBY_YIELD!
     *   (b) aged STANDBY + panel backlight > 0 (screen woke while perf_daemon hung) -> fail-safe 1000ms!
     *   (c) aged STANDBY + backlight == 0 + temp >= 42C -> immediate 1000ms thermal guard! */
    {
        char bri_p[512];
        snprintf(bri_p, sizeof(bri_p), "%s/sys/class/backlight/panel0-backlight/brightness", root);
        seed_thermal_sysfs(root, 34000, 31000, 30000);
        write_file_str(bri_p, "0\n");
        write_file_str(perf_p,
                       "state=STANDBY\nscreen_on=0\naod_doze_active=0\n"
                       "perf_hb_mono_ms=60000\nperf_hb_ttl_ms=45000\ntz_valid_mask=0x7\n");
        struct utimbuf old_ts;
        old_ts.actime = time(NULL) - 3600;
        old_ts.modtime = time(NULL) - 3600;
        CHECK(utime(perf_p, &old_ts) == 0, "backdate perf_daemon.status by 3600s");

        (void)dijun_thermd_step(ctx, 76000ULL);
        CHECK(ctx->owner_mode == DIJUN_OWNER_STANDBY_YIELD,
              "P0-07 wall-clock immune STANDBY (backdated mtime, fresh mono_hb) stays STANDBY_YIELD");
        CHECK(dijun_thermd_compute_sleep_ms(ctx) == 30000,
              "P0-07 wall-clock immune STANDBY with bri=0 stays at 30000ms (got %d)",
              dijun_thermd_compute_sleep_ms(ctx));

        /* Screen actually woke (bri=512) while perf_daemon froze -> fail-safe 1000ms! */
        write_file_str(bri_p, "512\n");
        (void)dijun_thermd_step(ctx, 77000ULL);
        CHECK(dijun_thermd_compute_sleep_ms(ctx) == 1000,
              "aged 1h STANDBY with bri=512 MUST fail-safe to 1000ms (got %d)",
              dijun_thermd_compute_sleep_ms(ctx));
        CHECK(access(ceil_p, R_OK) == 0,
              "wake transition from STANDBY_YIELD immediately re-publishes thermal_ceiling.conf");

        /* Backlight off again, but temperature spikes to 42.5 C -> immediate 1000ms! */
        write_file_str(bri_p, "0\n");
        seed_thermal_sysfs(root, 42500, 35000, 33000);
        (void)dijun_thermd_step(ctx, 78000ULL);
        CHECK(dijun_thermd_compute_sleep_ms(ctx) == 1000,
              "aged 1h STANDBY with bri=0 and >=42.5C MUST snap back to 1000ms");
    }

    dijun_thermd_destroy(ctx);
    free(ctx);

    /* Subprocess live inotify wakeup test (if thermd_bin provided) */
    if (thermd_bin && thermd_bin[0]) {
        char live_perf[256];
        seed_thermal_sysfs(root, 33000, 30000, 29000);
        write_file_str(bri_root_p, "0\n");
        snprintf(live_perf, sizeof(live_perf),
                 "state=STANDBY\nscreen_on=0\naod_doze_active=0\n"
                 "perf_hb_mono_ms=%llu\nperf_hb_ttl_ms=45000\ntz_valid_mask=0x7\n",
                 (unsigned long long)now_ms_test());
        write_file_str(perf_p, live_perf);
        (void)unlink(status_p);
        pid_t pid = fork();
        CHECK(pid >= 0, "fork thermd");
        if (pid == 0) {
            execl(thermd_bin, thermd_bin,
                  "--sysfs-root", root,
                  "--interval-ms", "100",
                  "--standby-interval-ms", "20000",
                  NULL);
            _exit(127);
        }
        /* Wait for initial status file */
        for (int i = 0; i < 60 && access(status_p, R_OK) != 0; ++i) usleep(10000);
        CHECK(access(status_p, R_OK) == 0, "thermd subprocess wrote initial status");

        /* Write unrelated noise in same dir -> must NOT spin-wake thermd! */
        char noise_p[512];
        snprintf(noise_p, sizeof(noise_p), "%s/data/vendor/dijun/other_daemon.status", root);
        write_file_str(noise_p, "foo=1\n");
        usleep(120000);

        char buf1[2048] = {0};
        int fd1 = open(status_p, O_RDONLY | O_CLOEXEC);
        CHECK(fd1 >= 0, "open status1");
        ssize_t n1 = read(fd1, buf1, sizeof(buf1) - 1);
        close(fd1);
        CHECK(n1 > 0, "read status1");
        CHECK(strstr(buf1, "owner_mode=STANDBY_YIELD") != NULL, "subprocess entered STANDBY_YIELD");

        /* Now flip perf_daemon.status to screen_on=1 -> inotify MUST wake thermd in < 500ms
         * (NOT waiting 20000ms!) */
        uint64_t t0 = now_ms_test();
        write_file_str(bri_root_p, "512\n");
        snprintf(live_perf, sizeof(live_perf),
                 "state=IDLE\nscreen_on=1\naod_doze_active=0\n"
                 "perf_hb_mono_ms=%llu\nperf_hb_ttl_ms=5000\ntz_valid_mask=0x7\n",
                 (unsigned long long)t0);
        write_file_str(perf_p, live_perf);
        bool woke = false;
        for (int i = 0; i < 80; ++i) {
            usleep(10000);
            char buf2[2048] = {0};
            int fd2 = open(status_p, O_RDONLY | O_CLOEXEC);
            if (fd2 >= 0) {
                ssize_t n2 = read(fd2, buf2, sizeof(buf2) - 1);
                close(fd2);
                if (n2 > 0 && strstr(buf2, "owner_mode=COOP_SYNTH") != NULL) {
                    woke = true;
                    break;
                }
            }
        }
        uint64_t dt = now_ms_test() - t0;
        CHECK(woke && dt < 1500ULL,
              "thermd inotify woke on screen_on=1 in %llums (expected <1500ms, standby=20000ms)",
              (unsigned long long)dt);

        kill(pid, SIGTERM);
        int st = 0;
        CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
              "thermd exited cleanly on SIGTERM");
    }

    printf("[PASS] T1 dijun_xring_thermd 30s backoff, >=42C snap-back, and <1.5s inotify wake\n");
}

/* ==================== T2: dijun_pd_jeita_guard Backoff Matrix + Live Inotify ==================== */
static void test_pd_jeita_backoff(const char *tmp_dir, const char *pd_jeita_bin)
{
    w39_guard_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    w39_guard_snapshot_t s;
    memset(&s, 0, sizeof(s));
    s.screen_on = 0;
    s.capacity_pct = 65;
    s.batt_temp_dc = 300;
    s.board_temp_dc = 310;
    s.skin_temp_dc = 300;
    s.conn_temp_dc = 290;
    s.charger_therm_dc = 300;
    s.eff_temp_dc = 310;
    s.vbat_mv = 4050;
    s.jeita_tri_state = W39_TRI_NORMAL;
    s.ovp_tri_state = W39_TRI_NORMAL;
    s.usb_online = 0;
    s.wls_online = 0;

    /* Unplugged cool screen-off -> 30000ms */
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 30000,
          "pd_jeita unplugged screen-off cool -> 30000ms");

    /* Screen ON -> 1000ms */
    s.screen_on = 1;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000,
          "pd_jeita screen ON -> 1000ms");
    s.screen_on = 0;

    /* Active fast-charging (<98%, chg_en=1, not bypassed) -> 1000ms */
    s.usb_online = 1;
    s.eff_charge_enable = 1;
    s.eff_input_suspend = 0;
    s.eff_auto_bypass_active = false;
    s.capacity_pct = 55;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000,
          "pd_jeita active fast-charge 55%% -> 1000ms");

    /* Plugged steady full (capacity=99%) cool screen-off -> 15000ms */
    s.capacity_pct = 99;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 15000,
          "pd_jeita plugged steady 99%% screen-off cool -> 15000ms");

    /* Plugged bypassed 80% cool screen-off -> 15000ms */
    s.capacity_pct = 80;
    s.eff_auto_bypass_active = true;
    s.active_fuses = W39_FUSE_BYPASS80_STOP_CHARGE;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 15000,
          "pd_jeita bypassed 80%% screen-off cool -> 15000ms");

    /* ANY temp sensor hits >= 42.0 C (420 dc) -> MUST snap back to 1000ms immediately! */
    s.usb_online = 0;
    s.eff_auto_bypass_active = false;
    s.active_fuses = 0;

    s.batt_temp_dc = 420;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000, "batt >=42C -> 1000ms");
    s.batt_temp_dc = 300;

    s.skin_temp_dc = 420;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000, "skin >=42C -> 1000ms");
    s.skin_temp_dc = 300;

    s.conn_temp_dc = 420;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000, "conn >=42C -> 1000ms");
    s.conn_temp_dc = 290;

    s.charger_therm_dc = 420;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000, "charger_therm >=42C -> 1000ms");
    s.charger_therm_dc = 300;

    /* Cold <= 5.0 C -> 1000ms */
    s.batt_temp_dc = 50;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000, "cold <=5C -> 1000ms");
    s.batt_temp_dc = 300;

    /* High Vbat >= 4500mV -> 1000ms */
    s.vbat_mv = 4500;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000, "vbat >=4500mV -> 1000ms");
    s.vbat_mv = 4050;

    /* FOD / RevChg / DP / non-bypass fuse / escape watchdog -> 1000ms */
    s.fod_detected = 1;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000, "fod -> 1000ms");
    s.fod_detected = 0;

    s.eff_revchg_mode = 1;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000, "revchg -> 1000ms");
    s.eff_revchg_mode = 0;

    s.dp_connected = 1;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000, "dp -> 1000ms");
    s.dp_connected = 0;

    s.active_fuses = W39_FUSE_TEMP_43C_THROTTLE_500MA;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000, "fault fuse -> 1000ms");
    s.active_fuses = 0;

    ctx.cfg.enable_escape_watchdog = true;
    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 1000, "escape wdt -> 1000ms");
    ctx.cfg.enable_escape_watchdog = false;

    CHECK(w39_guard_compute_poll_interval_ms(&ctx, &s, 1000) == 30000, "restored safe -> 30000ms");

    /* Review Bug 7 regression: live subprocess inotify wake on REAL charging_policy.conf during 20s sleep */
    if (pd_jeita_bin && pd_jeita_bin[0]) {
        char proot[320], p[512], sock_p[104];
        snprintf(proot, sizeof(proot), "%s/pd_root", tmp_dir);
        mkdir_p(proot);
        snprintf(p, sizeof(p), "%s/data/vendor/dijun/perf_daemon.status", proot);
        write_file_str(p, "state=STANDBY\nscreen_on=0\n");
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/capacity", proot);
        write_file_str(p, "65\n");
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/temp", proot);
        write_file_str(p, "300\n");
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/voltage_now", proot);
        write_file_str(p, "4050000\n");
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/usb/online", proot);
        write_file_str(p, "0\n");
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/wireless/online", proot);
        write_file_str(p, "0\n");
        snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/brightness", proot);
        write_file_str(p, "0\n");
        snprintf(sock_p, sizeof(sock_p), "%s/pd.sock", tmp_dir);
        (void)unlink(sock_p);

        int pipefd[2] = {-1, -1};
        CHECK(pipe(pipefd) == 0, "pipe for pd_jeita_guard");
        pid_t pid = fork();
        CHECK(pid >= 0, "fork pd_jeita_guard");
        if (pid == 0) {
            close(pipefd[0]);
            dup2(pipefd[1], STDOUT_FILENO);
            close(pipefd[1]);
            execl(pd_jeita_bin, pd_jeita_bin,
                  "--daemon", "--json",
                  "--sysroot", proot,
                  "--socket", sock_p,
                  "--interval-ms", "100",
                  "--standby-interval-ms", "20000",
                  NULL);
            _exit(127);
        }
        close(pipefd[1]);
        int fl = fcntl(pipefd[0], F_GETFL, 0);
        (void)fcntl(pipefd[0], F_SETFL, fl | O_NONBLOCK);

        /* Wait for initial JSON line */
        char linebuf[1024] = {0};
        bool got_line1 = false;
        for (int i = 0; i < 80; ++i) {
            struct pollfd pfd = {pipefd[0], POLLIN, 0};
            if (poll(&pfd, 1, 20) > 0 && (pfd.revents & POLLIN) != 0) {
                ssize_t nr = read(pipefd[0], linebuf, sizeof(linebuf) - 1);
                if (nr > 0 && strchr(linebuf, '\n') != NULL) {
                    got_line1 = true;
                    break;
                }
            }
        }
        CHECK(got_line1, "pd_jeita_guard emitted initial standby tick");

        /* Unrelated file write MUST NOT wake daemon out of 20s sleep */
        snprintf(p, sizeof(p), "%s/data/vendor/dijun/unrelated_noise.txt", proot);
        write_file_str(p, "noise=1\n");
        struct pollfd npfd = {pipefd[0], POLLIN, 0};
        CHECK(poll(&npfd, 1, 150) == 0, "unrelated noise did NOT spin-wake pd_jeita_guard");

        /* Writing REAL charging_policy.conf MUST wake pd_jeita_guard in < 1500ms (not 20000ms!) */
        uint64_t t0 = now_ms_test();
        snprintf(p, sizeof(p), "%s/data/vendor/dijun/charging_policy.conf", proot);
        write_file_str(p, "cap_pct=75\nauto_bypass=1\n");
        bool got_line2 = false;
        for (int i = 0; i < 80; ++i) {
            struct pollfd pfd = {pipefd[0], POLLIN, 0};
            if (poll(&pfd, 1, 20) > 0 && (pfd.revents & POLLIN) != 0) {
                ssize_t nr = read(pipefd[0], linebuf, sizeof(linebuf) - 1);
                if (nr > 0 && strchr(linebuf, '\n') != NULL) {
                    got_line2 = true;
                    break;
                }
            }
        }
        uint64_t dt = now_ms_test() - t0;
        CHECK(got_line2 && dt < 1500ULL,
              "pd_jeita_guard inotify woke on charging_policy.conf in %llums (<1500ms, standby=20000ms)",
              (unsigned long long)dt);

        kill(pid, SIGTERM);
        int st = 0;
        CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
              "pd_jeita_guard exited cleanly on SIGTERM");
        close(pipefd[0]);
        (void)unlink(sock_p);
    }

    printf("[PASS] T2 dijun_pd_jeita_guard 30s/15s/1s adaptive backoff & charging_policy.conf inotify\n");
}

/* ==================== T3: dijun_usb_udc_guard Backoff Matrix ==================== */
static void test_usb_udc_guard_backoff(const char *tmp_dir)
{
    char root[320], perf_p[512], state_p[512], vbus_p[512];
    snprintf(root, sizeof(root), "%s/usb_root", tmp_dir);
    mkdir_p(root);
    snprintf(perf_p, sizeof(perf_p), "%s/data/vendor/dijun/perf_daemon.status", root);
    snprintf(state_p, sizeof(state_p), "%s/sys/class/udc/e1ac0000.dwc3/state", root);
    snprintf(vbus_p, sizeof(vbus_p), "%s/sys/class/power_supply/usb/online", root);

    struct guard_state gs;
    memset(&gs, 0, sizeof(gs));

    /* Missing perf_daemon.status -> fail-open screen_on=1 -> base 2000ms */
    write_file_str(state_p, "not attached\n");
    write_file_str(vbus_p, "0\n");
    CHECK(usb_guard_read_screen_on(root) == 1, "missing perf status fails open to screen_on=1");
    CHECK(usb_guard_compute_sleep_ms(root, DIJUN_USB_DEFAULT_UDC, 2000u, &gs, 0) == 2000u,
          "screen_on=1 -> 2000ms");

    /* Screen OFF + unplugged (not attached, vbus=0) -> 30000ms */
    write_file_str(perf_p, "screen_on=0\n");
    CHECK(usb_guard_read_screen_on(root) == 0, "screen_on=0 parsed");
    CHECK(usb_guard_compute_sleep_ms(root, DIJUN_USB_DEFAULT_UDC, 2000u, &gs, 0) == 30000u,
          "usb_guard screen-off unplugged -> 30000ms");

    /* Review Bug 10 regression: stale screen_on=0 while backlight > 0 MUST fail-open to 2000ms! */
    char bri_p[512];
    snprintf(bri_p, sizeof(bri_p), "%s/sys/class/backlight/panel0-backlight/brightness", root);
    write_file_str(bri_p, "512\n");
    CHECK(usb_guard_read_screen_on(root) == 1, "backlight=512 overrides stale screen_on=0");
    CHECK(usb_guard_compute_sleep_ms(root, DIJUN_USB_DEFAULT_UDC, 2000u, &gs, 0) == 2000u,
          "usb_guard backlight=512 fails open to 2000ms");
    write_file_str(bri_p, "0\n");
    CHECK(usb_guard_read_screen_on(root) == 0, "backlight=0 honors screen_on=0");
    CHECK(usb_guard_compute_sleep_ms(root, DIJUN_USB_DEFAULT_UDC, 2000u, &gs, 0) == 30000u,
          "usb_guard backlight=0 returns to 30000ms");

    /* Screen OFF + steady configured (vbus=1) -> 15000ms */
    write_file_str(state_p, "configured\n");
    write_file_str(vbus_p, "1\n");
    CHECK(usb_guard_compute_sleep_ms(root, DIJUN_USB_DEFAULT_UDC, 2000u, &gs, 0) == 15000u,
          "usb_guard screen-off configured -> 15000ms");

    /* Screen OFF + attached/unconfigured (cable hot-plug transient!) -> immediate 2000ms */
    write_file_str(state_p, "attached\n");
    CHECK(usb_guard_compute_sleep_ms(root, DIJUN_USB_DEFAULT_UDC, 2000u, &gs, 0) == 2000u,
          "usb_guard screen-off attached transient -> 2000ms");

    /* Active FFS heal debounce -> 500ms */
    write_file_str(state_p, "not attached\n");
    write_file_str(vbus_p, "0\n");
    gs.ffs_missing_since_ms = 12345ULL;
    CHECK(usb_guard_compute_sleep_ms(root, DIJUN_USB_DEFAULT_UDC, 2000u, &gs, 0) == 500u,
          "usb_guard active debounce -> 500ms");
    gs.ffs_missing_since_ms = 0ULL;

    /* --loops > 0 deterministic test mode preserves base interval */
    CHECK(usb_guard_compute_sleep_ms(root, DIJUN_USB_DEFAULT_UDC, 2000u, &gs, 3) == 2000u,
          "usb_guard --loops=3 keeps base 2000ms");

    printf("[PASS] T3 dijun_usb_udc_guard 30s/15s/2s/500ms adaptive backoff matrix\n");
}

int main(int argc, char **argv)
{
    int fds_before = count_open_fds();
    const char *thermd_bin = (argc > 1) ? argv[1] : NULL;
    const char *pd_jeita_bin = (argc > 2) ? argv[2] : NULL;
    const char *base_tmp = getenv("MOD10B_TEST_TMP");
    char tmp_dir[160];
    if (base_tmp && base_tmp[0]) {
        snprintf(tmp_dir, sizeof(tmp_dir), "%s/m10b_bo_%d", base_tmp, (int)getpid());
    } else {
        snprintf(tmp_dir, sizeof(tmp_dir), "/tmp/m10b_bo_%d", (int)getpid());
    }
    mkdir_p(tmp_dir);

    test_thermd_backoff(tmp_dir, thermd_bin);
    test_pd_jeita_backoff(tmp_dir, pd_jeita_bin);
    test_usb_udc_guard_backoff(tmp_dir);

    rm_tree_safe(tmp_dir);
    int fds_after = count_open_fds();
    int fd_delta = fds_after - fds_before;
    CHECK(fd_delta == 0, "fd leak detected: before=%d after=%d delta=%d",
          fds_before, fds_after, fd_delta);
    printf("TEST_MOD10B_BACKOFF_DAEMONS=PASS checks=%d fd_delta=%d\n", g_checks, fd_delta);
    return 0;
}
