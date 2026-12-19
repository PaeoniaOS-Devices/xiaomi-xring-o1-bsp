/* SPDX-License-Identifier: Apache-2.0
 * test_r3p1_g_perf_dlclose_and_wifips.c - 3-Mode Adversarial Verification Suite for R3.1-G:
 *   T1: Eliminate dlclose() SIGSEGV on refresh-rate switch (100 consecutive switches,
 *       LOCK120 -> HIGH fallback, GetInstance()==NULL transient retry, missing-DSO retry,
 *       8-thread TSan concurrency, zero DTOR invocations, zero memory/fd leaks).
 *   T2: Fix #341 SEC-5 wifi_ps CAM_OFF rc=-5 storm:
 *       - wlan0 missing / down / dormant / unknown / symlink operstate -> silent skip (0 calls, 0 fails)
 *       - unsafe ifname rejected
 *       - state deduplication (repeated same-state ticks invoke ctl once)
 *       - exact exponential failure backoff 10s -> 60s -> 300s (cap)
 *       - immediate backoff reset on success or target direction reversal
 *       - interface flap down -> up resets backoff cleanly without error log
 *       - s2idle readiness unblocked when wlan0 is down/absent
 *       - global fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_PERF_DAEMON_TEST 1
#include "dijun_xring_perf_daemon.c"

#include <dirent.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int mkdir_p_local(const char *path) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) return -1;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int write_file_str(const char *path, const char *content) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        (void)mkdir_p_local(dir);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(content);
    ssize_t w = write(fd, content, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

static int count_token_in_file(const char *path, const char *tok) {
    FILE *fp = fopen(path, "r");
    if (!fp) return 0;
    int cnt = 0;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, tok) != NULL) cnt++;
    }
    fclose(fp);
    return cnt;
}

typedef void (*mock_set_beh_fn)(int, int32_t);
typedef void (*mock_get_stats_fn)(uint64_t *, uint64_t *, int32_t *);

typedef struct {
    const char *so_path;
    int tid;
    int ok_cnt;
    int fail_cnt;
} hgm_race_arg_t;

static void *hgm_race_worker(void *arg) {
    hgm_race_arg_t *a = (hgm_race_arg_t *)arg;
    static const int32_t kModes[4] = {
        REFRESH_MODE_SMART, REFRESH_MODE_LOCK120, REFRESH_MODE_LOCK60, REFRESH_MODE_HIGH
    };
    for (int i = 0; i < 50; ++i) {
        int32_t want = kModes[(a->tid + i) & 3];
        int32_t rb = -1;
        int rc = apply_hgm_mode_live_rs_path(a->so_path, want, &rb);
        if (rc == 0) {
            a->ok_cnt++;
        } else {
            a->fail_cnt++;
        }
    }
    return NULL;
}

static void test_t1_hgm_no_dlclose_100x_and_tsan(const char *work_dir, const char *mock_so_path) {
    char log_path[PATH_MAX];
    snprintf(log_path, sizeof(log_path), "%s/mock_rs_lifecycle.log", work_dir);
    (void)unlink(log_path);
    setenv("DIJUN_MOCK_RS_LOG", log_path, 1);

    /* T1a: Missing DSO returns -ENOENT and does NOT poison cache */
    int32_t rb = -1;
    char missing_so[PATH_MAX];
    snprintf(missing_so, sizeof(missing_so), "%s/does_not_exist_rs.so", work_dir);
    CHECK(apply_hgm_mode_live_rs_path(missing_so, REFRESH_MODE_LOCK120, &rb) == -ENOENT,
          "T1a missing DSO returns -ENOENT");
    CHECK(g_rs_hgm_cache.lib == NULL && g_rs_hgm_cache.dlopen_calls == 1ULL,
          "T1a failed dlopen leaves handle NULL for clean retry");

    /* T1b: 100 consecutive refresh-rate switches with single lazy dlopen + 0 dlclose */
    static const int32_t kCycle[4] = {
        REFRESH_MODE_SMART, REFRESH_MODE_LOCK120, REFRESH_MODE_LOCK60, REFRESH_MODE_HIGH
    };
    int fd_before_100 = count_open_fds();
    int switch_ok = 0;
    for (int i = 0; i < 100; ++i) {
        int32_t want = kCycle[i & 3];
        rb = -1;
        int rc = apply_hgm_mode_live_rs_path(mock_so_path, want, &rb);
        if (rc == 0 && rb == want) {
            switch_ok++;
        }
    }
    int fd_after_100 = count_open_fds();
    CHECK(switch_ok == 100, "T1b 100/100 consecutive refresh-rate switches succeeded without crash");
    CHECK(g_rs_hgm_cache.lib != NULL, "T1b handle permanently cached");
    CHECK(g_rs_hgm_cache.dlopen_calls == 2ULL, "T1b dlopen called exactly once for valid DSO (total=2 incl missing probe)");
    CHECK(g_rs_hgm_cache.apply_calls == 100ULL, "T1b apply_calls == 100");
    CHECK(count_token_in_file(log_path, "CTOR") == 1, "T1b DSO constructor executed exactly once");
    CHECK(count_token_in_file(log_path, "DTOR") == 0, "T1b DSO destructor NEVER executed (0 dlclose)");
    CHECK(fd_before_100 >= 0 && fd_after_100 == fd_before_100, "T1b 100 switches fd_delta == 0");

    /* Resolve control helpers from already-cached handle (no new dlopen/dlclose) */
    mock_set_beh_fn set_beh = (mock_set_beh_fn)dlsym(g_rs_hgm_cache.lib, "mock_rs_set_behavior");
    mock_get_stats_fn get_stats = (mock_get_stats_fn)dlsym(g_rs_hgm_cache.lib, "mock_rs_get_stats");
    CHECK(set_beh != NULL && get_stats != NULL, "T1c resolved mock RS control helpers");

    if (set_beh && get_stats) {
        /* T1c: LOCK120 readback mismatch falls back to HIGH(3) without dlclose */
        set_beh(0, REFRESH_MODE_LOCK120);
        rb = -1;
        CHECK(apply_hgm_mode_live_rs_path(mock_so_path, REFRESH_MODE_LOCK120, &rb) == 0 &&
              rb == REFRESH_MODE_HIGH,
              "T1c LOCK120 fallback to HIGH(3) succeeds");

        /* T1d: Transient GetInstance() == NULL returns -ENODEV and recovers on next call */
        set_beh(1, -999);
        CHECK(apply_hgm_mode_live_rs_path(mock_so_path, REFRESH_MODE_LOCK60, &rb) == -ENODEV,
              "T1d transient GetInstance()==NULL returns -ENODEV");
        set_beh(0, -999);
        rb = -1;
        CHECK(apply_hgm_mode_live_rs_path(mock_so_path, REFRESH_MODE_LOCK60, &rb) == 0 &&
              rb == REFRESH_MODE_LOCK60,
              "T1d recovery after transient NULL succeeds using cached handle");
        CHECK(g_rs_hgm_cache.dlopen_calls == 2ULL, "T1d zero extra dlopen calls during fallback/recovery");

        /* T1e: 8-thread concurrent refresh-rate switches (400 ops, TSan race-free) */
        pthread_t ths[8];
        hgm_race_arg_t args[8];
        for (int i = 0; i < 8; ++i) {
            args[i].so_path = mock_so_path;
            args[i].tid = i;
            args[i].ok_cnt = 0;
            args[i].fail_cnt = 0;
            CHECK(pthread_create(&ths[i], NULL, hgm_race_worker, &args[i]) == 0, "T1e spawn worker");
        }
        int tot_ok = 0, tot_fail = 0;
        for (int i = 0; i < 8; ++i) {
            pthread_join(ths[i], NULL);
            tot_ok += args[i].ok_cnt;
            tot_fail += args[i].fail_cnt;
        }
        CHECK(tot_ok == 400 && tot_fail == 0, "T1e 8-thread 400 concurrent HGM switches 0 failures");
        CHECK(g_rs_hgm_cache.dlopen_calls == 2ULL, "T1e dlopen count unchanged under concurrency");
        CHECK(count_token_in_file(log_path, "DTOR") == 0, "T1e 0 DTOR after concurrency stress");

        uint64_t sc = 0, gc = 0;
        int32_t lm = -1;
        get_stats(&sc, &gc, &lm);
        CHECK(sc >= 502ULL && gc >= 502ULL, "T1e mock RS recorded >= 502 set/get calls");
    }
}

typedef struct {
    int calls;
    int last_enable;
    int force_rc;
} mock_wifi_ps_t;

static int mock_wifi_ps_hook_fn(bool enable_ps, const char *ifname, const char *ctl_path, void *user) {
    (void)ifname;
    (void)ctl_path;
    mock_wifi_ps_t *m = (mock_wifi_ps_t *)user;
    m->calls++;
    m->last_enable = enable_ps ? 1 : 0;
    return m->force_rc;
}

static void init_mock_perf_ctx(perf_ctx_t *ctx, const char *root, const char *log_file,
                               mock_wifi_ps_t *mw) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->inotify_fd = -1;
    ctx->uevent_fd = -1;
    ctx->refresh_mode = REFRESH_MODE_SMART;
    ctx->last_top_uclamp_min = -1;
    ctx->last_top_uclamp_max = -1;
    ctx->last_fg_uclamp_min = -1;
    ctx->last_bg_uclamp_max = -1;
    ctx->wifi_ps_enabled = true;
    ctx->wifi_ps_debounce_ms = 400ULL;
    ctx->wifi_ps_retry_cooldown_ms = DEFAULT_WIFI_PS_RETRY_MS;
    ctx->wifi_ps_last_fail_target = -1;
    ctx->wifi_tp_window_ms = 3000ULL;
    ctx->wifi_tp_max_bps = 65536ULL;
    ctx->wifi_ps_state = WIFI_PS_UNKNOWN;
    snprintf(ctx->sys_root, sizeof(ctx->sys_root), "%s", root);
    snprintf(ctx->wifi_ifname, sizeof(ctx->wifi_ifname), "wlan0");
    snprintf(ctx->mt6639_ctl_path, sizeof(ctx->mt6639_ctl_path), "%s/vendor/bin/dijun_mt6639_ctl", root);
    snprintf(ctx->status_path, sizeof(ctx->status_path), "%s/data/vendor/dijun/perf_daemon.status", root);
    snprintf(ctx->log_path, sizeof(ctx->log_path), "%s", log_file);
    ctx->wifi_ps_hook = mock_wifi_ps_hook_fn;
    ctx->wifi_ps_user = mw;
    ctx->screen_on = true;
    ctx->dsi_disabled = false;
    ctx->aod_doze_active = false;
}

static void test_t2_wifips_operstate_dedup_backoff(const char *work_dir) {
    char root[PATH_MAX], log_file[PATH_MAX], oper_path[PATH_MAX], rx_path[PATH_MAX], tx_path[PATH_MAX];
    snprintf(root, sizeof(root), "%s/wifips_root", work_dir);
    snprintf(log_file, sizeof(log_file), "%s/perf_wifips.log", work_dir);
    snprintf(oper_path, sizeof(oper_path), "%s/sys/class/net/wlan0/operstate", root);
    snprintf(rx_path, sizeof(rx_path), "%s/sys/class/net/wlan0/statistics/rx_bytes", root);
    snprintf(tx_path, sizeof(tx_path), "%s/sys/class/net/wlan0/statistics/tx_bytes", root);
    (void)mkdir_p_local(root);
    (void)unlink(log_file);

    mock_wifi_ps_t mw;
    memset(&mw, 0, sizeof(mw));
    perf_ctx_t ctx;
    init_mock_perf_ctx(&ctx, root, log_file, &mw);

    int fd_before = count_open_fds();

    /* T2a: wlan0 absent (ENOENT) -> silent skip, 0 ctl calls, 0 fail_count, 0 error logs */
    for (int i = 0; i < 10; ++i) {
        (void)sync_wifi_power_save(&ctx, 10000ULL + (uint64_t)i * 10000ULL);
    }
    CHECK(mw.calls == 0, "T2a absent wlan0: 0 wifi_ps calls");
    CHECK(ctx.wifi_ps_fail_count == 0ULL && ctx.wifi_ps_consec_fails == 0U,
          "T2a absent wlan0: 0 fail_count and 0 consec_fails");
    CHECK(ctx.wifi_ps_ifdown_skips == 10ULL && !ctx.wifi_iface_up,
          "T2a absent wlan0: 10 silent ifdown skips and wifi_iface_up=false");
    CHECK(count_token_in_file(log_file, "failed rc=") == 0,
          "T2a absent wlan0: 0 error spam lines in log");

    /* Verify s2idle readiness is NOT blocked when wlan0 is absent/down */
    ctx.screen_on = false;
    ctx.dsi_disabled = true;
    ctx.aod_doze_active = false;
    sample_s2idle_eligibility(&ctx);
    CHECK(ctx.s2idle_ready == true && !ctx.wifi_iface_up,
          "T2a absent wlan0 does not block s2idle readiness");
    ctx.screen_on = true;
    ctx.dsi_disabled = false;

    /* T2b: operstate != "up" (down / dormant / unknown / lowerlayerdown / empty / "upx") */
    static const char *const kDownStates[] = {
        "down\n", "dormant\n", "unknown\n", "lowerlayerdown\n", "", "upward\n"
    };
    for (size_t i = 0; i < sizeof(kDownStates) / sizeof(kDownStates[0]); ++i) {
        CHECK(write_file_str(oper_path, kDownStates[i]) == 0, "T2b write non-up operstate");
        (void)sync_wifi_power_save(&ctx, 200000ULL + (uint64_t)i * 10000ULL);
    }
    CHECK(mw.calls == 0 && ctx.wifi_ps_fail_count == 0ULL,
          "T2b all non-up operstates silently skipped with 0 errors");

    /* T2c: symlink operstate pointing to "up\n" rejected via O_NOFOLLOW */
    char fake_up[PATH_MAX];
    snprintf(fake_up, sizeof(fake_up), "%s/fake_up_target", work_dir);
    CHECK(write_file_str(fake_up, "up\n") == 0, "T2c write fake_up target");
    (void)unlink(oper_path);
    CHECK(symlink(fake_up, oper_path) == 0, "T2c create symlink operstate");
    (void)sync_wifi_power_save(&ctx, 300000ULL);
    CHECK(mw.calls == 0 && !ctx.wifi_iface_up, "T2c symlink operstate rejected Fail-Closed");
    (void)unlink(oper_path);

    /* T2d: unsafe ifname rejected */
    snprintf(ctx.wifi_ifname, sizeof(ctx.wifi_ifname), "../wlan0");
    CHECK(!is_wifi_iface_oper_up(&ctx), "T2d traversal ifname rejected");
    snprintf(ctx.wifi_ifname, sizeof(ctx.wifi_ifname), "wlan0");

    /* T2e: operstate="up\n" + state deduplication */
    CHECK(write_file_str(oper_path, "up\n") == 0, "T2e write operstate=up");
    CHECK(write_file_str(rx_path, "1000\n") == 0 && write_file_str(tx_path, "1000\n") == 0,
          "T2e write rx/tx bytes");
    mw.force_rc = 0;
    CHECK(sync_wifi_power_save(&ctx, 400000ULL) == true, "T2e first screen-on transitions to CAM_OFF");
    CHECK(mw.calls == 1 && mw.last_enable == 0 && ctx.wifi_ps_state == WIFI_PS_CAM_OFF,
          "T2e ctl invoked once with CAM_OFF");
    for (int i = 1; i <= 5; ++i) {
        CHECK(sync_wifi_power_save(&ctx, 400000ULL + (uint64_t)i * 10000ULL) == false,
              "T2e repeated screen-on ticks deduplicated");
    }
    CHECK(mw.calls == 1, "T2e state dedup kept ctl calls at 1");

    /* T2f: Exact exponential backoff 10s -> 60s -> 300s (cap) under rc=-5 */
    ctx.wifi_ps_state = WIFI_PS_UNKNOWN;
    mw.calls = 0;
    mw.force_rc = -5;

    uint64_t t0 = 500000ULL;
    CHECK(sync_wifi_power_save(&ctx, t0) == false, "T2f fail #1 at t0");
    CHECK(mw.calls == 1 && ctx.wifi_ps_consec_fails == 1U && wifi_ps_current_backoff_ms(&ctx) == 10000ULL,
          "T2f fail #1 -> consec=1 backoff=10s");

    /* At t0 + 9999ms: still inside 10s backoff -> skipped */
    CHECK(sync_wifi_power_save(&ctx, t0 + 9999ULL) == false && mw.calls == 1,
          "T2f skipped at +9999ms (<10s)");

    /* At t0 + 10000ms: retry #2 fails -> escalates to 60s */
    uint64_t t1 = t0 + 10000ULL;
    CHECK(sync_wifi_power_save(&ctx, t1) == false, "T2f fail #2 at +10s");
    CHECK(mw.calls == 2 && ctx.wifi_ps_consec_fails == 2U && wifi_ps_current_backoff_ms(&ctx) == 60000ULL,
          "T2f fail #2 -> consec=2 backoff=60s");

    /* At t1 + 59999ms: still inside 60s backoff -> skipped */
    CHECK(sync_wifi_power_save(&ctx, t1 + 59999ULL) == false && mw.calls == 2,
          "T2f skipped at +59999ms (<60s)");

    /* At t1 + 60000ms: retry #3 fails -> escalates to 300s cap */
    uint64_t t2 = t1 + 60000ULL;
    CHECK(sync_wifi_power_save(&ctx, t2) == false, "T2f fail #3 at +60s");
    CHECK(mw.calls == 3 && ctx.wifi_ps_consec_fails == 3U && wifi_ps_current_backoff_ms(&ctx) == 300000ULL,
          "T2f fail #3 -> consec=3 backoff=300s");

    /* Simulate 10s periodic wakeups for 290s: ALL skipped! */
    for (uint64_t dt = 10000ULL; dt <= 290000ULL; dt += 10000ULL) {
        (void)sync_wifi_power_save(&ctx, t2 + dt);
    }
    CHECK(mw.calls == 3, "T2f 29 periodic 10s ticks inside 300s window produced 0 ctl calls");
    CHECK(ctx.wifi_ps_backoff_skips >= 31ULL, "T2f backoff_skips counter incremented");

    /* At t2 + 300000ms: retry #4 fails -> remains capped at 300s */
    uint64_t t3 = t2 + 300000ULL;
    CHECK(sync_wifi_power_save(&ctx, t3) == false, "T2f fail #4 at +300s");
    CHECK(mw.calls == 4 && ctx.wifi_ps_consec_fails == 4U && wifi_ps_current_backoff_ms(&ctx) == 300000ULL,
          "T2f fail #4 stays capped at 300s");

    /* T2g: Success immediately resets backoff (consec=0, current_backoff=0, next fail restarts at 10s) */
    mw.force_rc = 0;
    uint64_t t4 = t3 + 300000ULL;
    CHECK(sync_wifi_power_save(&ctx, t4) == true, "T2g recovery succeeds at +300s");
    CHECK(mw.calls == 5 && ctx.wifi_ps_consec_fails == 0U && ctx.last_wifi_ps_attempt_ms == 0ULL &&
          wifi_ps_current_backoff_ms(&ctx) == 0ULL,
          "T2g success resets consec_fails=0 and clears active backoff");
    /* Verify a subsequent failure starts fresh at 10s (not stuck at 300s!) */
    ctx.wifi_ps_state = WIFI_PS_UNKNOWN;
    mw.force_rc = -5;
    CHECK(sync_wifi_power_save(&ctx, t4 + 1000ULL) == false &&
          ctx.wifi_ps_consec_fails == 1U && wifi_ps_current_backoff_ms(&ctx) == 10000ULL,
          "T2g next failure after success restarts backoff at 10s");
    mw.force_rc = 0;
    CHECK(sync_wifi_power_save(&ctx, t4 + 11000ULL) == true && ctx.wifi_ps_consec_fails == 0U,
          "T2g retry at +10s succeeds and clears backoff again");
    mw.calls = 5; /* normalize counter for subsequent assertions */

    /* T2h: Direction reversal resets active backoff immediately (screen off -> PS_ON fail, then screen wake -> CAM_OFF) */
    ctx.screen_on = false;
    ctx.dsi_disabled = true;
    mw.force_rc = -5;
    uint64_t t5 = t4 + 10000ULL;
    (void)sync_wifi_power_save(&ctx, t5);          /* arm debounce + tp sample 0 */
    (void)sync_wifi_power_save(&ctx, t5 + 3500ULL); /* 3s tp window mature & quiet -> PS_ON attempt fails */
    CHECK(mw.calls == 6 && mw.last_enable == 1 && ctx.wifi_ps_consec_fails == 1U,
          "T2h screen-off PS_ON fail sets consec=1");
    /* Immediately wake screen after 500ms (<10s backoff): target flips to CAM_OFF -> immediate reset & attempt */
    ctx.screen_on = true;
    ctx.dsi_disabled = false;
    ctx.wifi_ps_state = WIFI_PS_ON;
    mw.force_rc = 0;
    CHECK(sync_wifi_power_save(&ctx, t5 + 4000ULL) == true && mw.calls == 7 && mw.last_enable == 0 &&
          ctx.wifi_ps_consec_fails == 0U,
          "T2h target direction reversal immediately bypasses/resets stale backoff");

    /* T2i: wlan0 flaps down during backoff -> cleanly resets backoff without error */
    ctx.wifi_ps_state = WIFI_PS_UNKNOWN;
    mw.force_rc = -5;
    (void)sync_wifi_power_save(&ctx, t5 + 20000ULL);
    CHECK(ctx.wifi_ps_consec_fails == 1U, "T2i armed consec=1 before down flap");
    CHECK(write_file_str(oper_path, "down\n") == 0, "T2i wlan0 goes down");
    (void)sync_wifi_power_save(&ctx, t5 + 21000ULL);
    CHECK(!ctx.wifi_iface_up && ctx.wifi_ps_consec_fails == 0U && ctx.last_wifi_ps_attempt_ms == 0ULL,
          "T2i wlan0 down resets backoff cleanly");
    CHECK(write_file_str(oper_path, "up\n") == 0, "T2i wlan0 comes back up");
    mw.force_rc = 0;
    CHECK(sync_wifi_power_save(&ctx, t5 + 22000ULL) == true && ctx.wifi_iface_up &&
          ctx.wifi_ps_state == WIFI_PS_CAM_OFF,
          "T2i wlan0 recovery immediately applies CAM_OFF");

    /* Verify status snapshot includes new diagnostic counters */
    char st_dir[PATH_MAX];
    snprintf(st_dir, sizeof(st_dir), "%s/data/vendor/dijun", root);
    (void)mkdir_p_local(st_dir);
    write_status_snapshot_path(&ctx, ctx.status_path);
    CHECK(count_token_in_file(ctx.status_path, "wifi_iface_up=1") == 1 &&
          count_token_in_file(ctx.status_path, "wifi_ps_ifdown_skips=") == 1 &&
          count_token_in_file(ctx.status_path, "wifi_ps_backoff_skips=") == 1,
          "T2j status snapshot exports wifi_iface_up, wifi_ps_ifdown_skips, wifi_ps_backoff_skips");

    int fd_after = count_open_fds();
    CHECK(fd_before >= 0 && fd_after == fd_before, "T2 fd_delta == 0");
}

int main(int argc, char **argv) {
    if (argc < 3 || !argv[1][0] || !argv[2][0]) {
        fprintf(stderr, "Usage: %s <abs_work_dir> <abs_mock_rs_so_path>\n", argv[0]);
        return 2;
    }
    if (mkdir_p_local(argv[1]) != 0) {
        fprintf(stderr, "mkdir_p(%s) failed\n", argv[1]);
        return 2;
    }

    int fd_start = count_open_fds();
    test_t1_hgm_no_dlclose_100x_and_tsan(argv[1], argv[2]);
    test_t2_wifips_operstate_dedup_backoff(argv[1]);
    int fd_end = count_open_fds();
    int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : -999;
    CHECK(fd_delta == 0, "Global fd_delta == 0");

    printf("R3P1_G_PERF_DLCLOSE_WIFIPS_SUITE PASS=%d FAIL=%d fd_start=%d fd_end=%d fd_delta=%d\n",
           g_pass, g_fail, fd_start, fd_end, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
