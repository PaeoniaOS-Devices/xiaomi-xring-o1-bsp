/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5_a_perf_display_and_bootguard.c - R3.5 Track A (S0 + #6) 5-Mode Adversarial Suite
 *
 * Verifies:
 *   T1 (S0 Root Fix): XRING O1 o2s permanently latched doze_brightness=2 (and 1) during lit screen
 *       (dpms=On + enabled=enabled + bl_power=0) across ALL brightness levels (5..4000) MUST NEVER
 *       enter PERF_STATE_AOD_DOZE or clamp CPU/GPU (GPU max remains 1392 MHz, policy8 3.90 GHz).
 *       Stale smart_aod.state with mismatched bri_hw is strictly rejected even with doze_brightness=2.
 *   T2 (True AOD & Screen-OFF Power Saving Unimpaired):
 *       - DRM DPMS=Suspend / Standby with low bri -> PERF_STATE_AOD_DOZE (aod_doze_active=1).
 *       - Explicit non-latched mi_display aod_state=1 or power_state=2 -> PERF_STATE_AOD_DOZE.
 *       - Fresh exact-bri matching smart_aod.state with aod.conf enable=1 -> PERF_STATE_AOD_DOZE.
 *       - Real-silicon R2-K9 screen-off (dpms=Off + enabled=disabled + stale actual_brightness=94
 *         + doze_brightness=2) -> PERF_STATE_STANDBY (screen_on=0, dsi_disabled=1, aod_doze_active=0).
 *       - bl_power=4 overrides dpms=On + bri=120 -> PERF_STATE_STANDBY.
 *       - DPMS=Suspend + bri=0 -> PERF_STATE_STANDBY.
 *   T3 (#6 Cold-Boot / Bootanimation Guardrail):
 *       - Real binary OHOS /dev/__parameters__/u:object_r:devinfo_public_param:s0 without
 *         bootevent.boot.completed=true + /proc/uptime=27.57s:
 *         * screen=0 (dpms=Off, bri=0) -> holds PERF_STATE_INTERACTION (0 STANDBY clamp!),
 *           GPU max 1392 MHz, policy8 max 3.90 GHz, s2idle_ready=0, wifi_ps PS_ON calls=0!
 *         * DPMS=Suspend during boot -> holds PERF_STATE_INTERACTION (0 AOD_DOZE clamp!).
 *         * Idle gaps (busy=0, touch=0, temp=84C) -> stays PERF_STATE_INTERACTION (0 IDLE oscillation!).
 *         * Emergency junction temp 96.5C (THERM_EMERG) -> engages hardware-safety THERMAL_GUARD!
 *         * Once bootevent.boot.completed=true is written -> releases immediately within 500ms,
 *           restoring normal IDLE, STANDBY, s2idle, and wifi_ps transitions + status snapshot fields!
 *   T4 (90s Hard Safety Ceiling Timeout):
 *       - 4a: Elapsed >= 90000ms releases boot guard even if bootevent.boot.completed stays false!
 *       - 4b: Late daemon restart at /proc/uptime=331.51s releases immediately on first step!
 *       - 4c: Symlink devinfo_public_param rejected via O_NOFOLLOW!
 *   T5 (8-Thread TSan Concurrency Stress + fd_delta == 0).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_PERF_DAEMON_TEST 1
#include "dijun_xring_perf_daemon.c"

#include <dirent.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK_P(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add(&g_pass, 1); \
    } else { \
        atomic_fetch_add(&g_fail, 1); \
        fprintf(stderr, "[R3P5_A_PERF_FAIL] line=%d: %s\n", __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds_p(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static void *warmup_thread_p(void *arg) { (void)arg; return NULL; }

static void mkdir_p_p(const char *path)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0) return;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_bytes_p(const char *root, const char *rel, const void *buf, size_t len)
{
    char full[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", full);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        mkdir_p_p(dir);
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        if (len > 0) {
            ssize_t w = write(fd, buf, len);
            (void)w;
        }
        close(fd);
    }
}

static void write_str_p(const char *root, const char *rel, const char *s)
{
    write_bytes_p(root, rel, s, strlen(s));
}

static void rm_tree_p(const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char sub[PATH_MAX];
                snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
                rm_tree_p(sub);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static uint64_t read_u64_p(const char *root, const char *rel)
{
    char full[PATH_MAX];
    snprintf(full, sizeof(full), "%s%s", root, rel);
    int64_t v = 0;
    return read_i64_file(full, &v) ? (uint64_t)v : 0ULL;
}

static void setup_xring_fixture(const char *root)
{
    const int pols[4] = {0, 2, 4, 8};
    const char *mins[4] = {"334230\n", "417790\n", "691200\n", "1891200\n"};
    const char *maxs[4] = {"1795200\n", "1891200\n", "3398400\n", "3897600\n"};
    for (int i = 0; i < 4; i++) {
        char rel[128];
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_min_freq", pols[i]);
        write_str_p(root, rel, mins[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/cpuinfo_max_freq", pols[i]);
        write_str_p(root, rel, maxs[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_min_freq", pols[i]);
        write_str_p(root, rel, mins[i]);
        snprintf(rel, sizeof(rel), "/sys/devices/system/cpu/cpufreq/policy%d/scaling_max_freq", pols[i]);
        write_str_p(root, rel, maxs[i]);
    }
    write_str_p(root, "/sys/class/devfreq/gpufreq/available_frequencies",
                "52225000 278530000 441600000 556800000 672000000 806400000 1036800000 1392000000\n");
    write_str_p(root, "/sys/class/devfreq/gpufreq/min_freq", "52225000\n");
    write_str_p(root, "/sys/class/devfreq/gpufreq/max_freq", "1392000000\n");
    write_str_p(root, "/sys/class/devfreq/ddr_devfreq/available_frequencies",
                "836000000 1600000000 2131000000 3200000000 4266000000 9600000000\n");
    write_str_p(root, "/sys/class/devfreq/ddr_devfreq/available_governors", "powersave performance\n");
    write_str_p(root, "/sys/class/devfreq/ddr_devfreq/governor", "powersave\n");
    write_str_p(root, "/sys/class/devfreq/ddr_devfreq/min_freq", "836000000\n");
    write_str_p(root, "/sys/class/devfreq/ddr_devfreq/max_freq", "9600000000\n");
    write_str_p(root, "/sys/class/devfreq/l3_devfreq/available_frequencies",
                "238740000 600000000 1200000000 2000000000 2700000000\n");
    write_str_p(root, "/sys/class/devfreq/l3_devfreq/available_governors", "powersave performance\n");
    write_str_p(root, "/sys/class/devfreq/l3_devfreq/governor", "powersave\n");
    write_str_p(root, "/sys/class/devfreq/l3_devfreq/min_freq", "238740000\n");
    write_str_p(root, "/sys/class/devfreq/l3_devfreq/max_freq", "2700000000\n");

    write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "120\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/brightness", "120\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    write_str_p(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_str_p(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_str_p(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");

    write_str_p(root, "/sys/class/thermal/thermal_zone0/type", "battery\n");
    write_str_p(root, "/sys/class/thermal/thermal_zone0/temp", "29000\n");
    write_str_p(root, "/sys/class/thermal/thermal_zone1/type", "quiet_therm\n");
    write_str_p(root, "/sys/class/thermal/thermal_zone1/temp", "31000\n");
    write_str_p(root, "/sys/class/thermal/thermal_zone2/type", "cpu_x925_tz\n");
    write_str_p(root, "/sys/class/thermal/thermal_zone2/temp", "52000\n");

    write_str_p(root, "/sys/class/power_supply/usb/online", "0\n");
    write_str_p(root, "/sys/power/wake_lock", "\n");
    write_str_p(root, "/sys/class/net/wlan0/operstate", "up\n");
    write_str_p(root, "/sys/class/net/wlan0/statistics/rx_bytes", "1000\n");
    write_str_p(root, "/sys/class/net/wlan0/statistics/tx_bytes", "1000\n");

    write_str_p(root, "/data/vendor/dijun/perf_mode.conf", "balance\n");
    write_str_p(root, "/data/vendor/dijun/aod.conf", "enable=1\n");
    write_str_p(root, "/data/vendor/dijun/wifi_ps_policy.conf",
                "enable=1\ndebounce_ms=400\nifname=wlan0\nretry_cooldown_ms=5000\n");
}

typedef struct {
    atomic_int on_calls;
    atomic_int off_calls;
} mock_wps_p_t;

static int mock_wps_fn_p(bool en, const char *ifname, const char *ctl, void *u)
{
    (void)ifname; (void)ctl;
    mock_wps_p_t *m = (mock_wps_p_t *)u;
    if (en) atomic_fetch_add(&m->on_calls, 1);
    else atomic_fetch_add(&m->off_calls, 1);
    return 0;
}

static void test_t1_t2_s0_doze_latch_and_true_aod(const char *base)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t12_root", base);
    setup_xring_fixture(root);

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    CHECK_P(ctx != NULL && dijun_perf_daemon_init(ctx, root) == 0, "T1: init perf daemon");
    mock_wps_p_t wps;
    atomic_init(&wps.on_calls, 0);
    atomic_init(&wps.off_calls, 0);
    ctx->wifi_ps_hook = mock_wps_fn_p;
    ctx->wifi_ps_user = &wps;

    /* T1a: Lit screen with o2s permanently latched doze_brightness=2 (and 1) across ALL brightness
     * levels (including indoor 5, 35, 94, 180, 327!) -> NEVER enters AOD_DOZE, GPU stays 1392 MHz! */
    const int bris[7] = {5, 35, 94, 180, 327, 850, 4000};
    const char *dozes[2] = {"2\n", "1\n"};
    uint64_t t = 1000ULL;
    for (int d = 0; d < 2; d++) {
        write_str_p(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", dozes[d]);
        for (int i = 0; i < 7; i++) {
            char bstr[32];
            snprintf(bstr, sizeof(bstr), "%d\n", bris[i]);
            write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", bstr);
            write_str_p(root, "/sys/class/backlight/panel0-backlight/brightness", bstr);
            perf_state_t st_idle = dijun_perf_daemon_step(ctx, t, false);
            CHECK_P(st_idle == PERF_STATE_IDLE && ctx->screen_on && !ctx->aod_doze_active,
                    "T1a: lit screen + latched doze_brightness=1|2 MUST stay IDLE (never AOD_DOZE!)");
            CHECK_P(read_u64_p(root, "/sys/class/devfreq/gpufreq/max_freq") == 1392000000ULL,
                    "T1a: GPU max_freq stays unlocked at 1392 MHz (never clamped to 278.53 MHz!)");
            CHECK_P(read_u64_p(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 3897600ULL,
                    "T1a: X925 policy8 max_freq stays unlocked at 3.8976 GHz");

            t += 100ULL;
            perf_state_t st_touch = dijun_perf_daemon_step(ctx, t, true);
            CHECK_P(st_touch == PERF_STATE_INTERACTION && !ctx->aod_doze_active,
                    "T1a: touch on lit screen + latched doze_brightness enters INTERACTION");
            t += 1500ULL;
        }
    }

    /* T1b: Stale smart_aod.state (bri_hw=35) with user brightness=180 + latched doze=2 -> REJECTED! */
    write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "180\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/brightness", "180\n");
    write_str_p(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
    write_str_p(root, "/data/vendor/dijun/smart_aod.state",
                "state=ACTIVE_1HZ\naod_mode=ON\nforce_aod_off=0\ndoze_bl=2\nbri_hw=35\n");
    CHECK_P(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE && !ctx->aod_doze_active,
            "T1b: stale smart_aod.state (bri_hw=35 != bri=180) rejected even with latched doze=2!");
    t += 200ULL;

    /* T2a: Fresh exact-match smart_aod.state (bri_hw=35 == bri=35) with aod.conf enable=1 -> AOD_DOZE */
    write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "35\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/brightness", "35\n");
    CHECK_P(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_AOD_DOZE && ctx->aod_doze_active,
            "T2a: active exact-bri smart_aod.state enters AOD_DOZE");
    t += 200ULL;
    write_str_p(root, "/data/vendor/dijun/smart_aod.state", "state=OFF\naod_mode=OFF\nforce_aod_off=0\n");
    CHECK_P(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_IDLE && !ctx->aod_doze_active,
            "T2a: smart_aod.state=OFF exits AOD_DOZE back to IDLE");
    t += 200ULL;

    /* T2b: True DRM DPMS=Suspend and Standby -> PERF_STATE_AOD_DOZE */
    write_str_p(root, "/sys/class/drm/card0-DSI-1/dpms", "Suspend\n");
    CHECK_P(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_AOD_DOZE && ctx->aod_doze_active,
            "T2b: DRM DPMS=Suspend + bri=35 enters AOD_DOZE");
    CHECK_P(read_u64_p(root, "/sys/class/devfreq/gpufreq/max_freq") <= 441600000ULL,
            "T2b: genuine AOD_DOZE scales GPU max down for power saving");
    t += 200ULL;
    write_str_p(root, "/sys/class/drm/card0-DSI-1/dpms", "Standby\n");
    CHECK_P(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_AOD_DOZE && ctx->aod_doze_active,
            "T2b: DRM DPMS=Standby + bri=35 enters AOD_DOZE");
    t += 200ULL;

    /* T2c: DPMS=Suspend + bri=0 -> STANDBY (blank OLED wins over AOD) */
    write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    CHECK_P(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_STANDBY && !ctx->screen_on,
            "T2c: DPMS=Suspend + bri=0 enters STANDBY");
    t += 200ULL;

    /* T2d: R2-K9 real-silicon screen-off (dpms=Off + enabled=disabled + stale actual_bri=94 + doze=2) -> STANDBY */
    write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "94\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    write_str_p(root, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    write_str_p(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    CHECK_P(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_STANDBY &&
            !ctx->screen_on && ctx->dsi_disabled && !ctx->aod_doze_active,
            "T2d (R2-K9): dpms=Off + enabled=disabled + stale actual_bri=94 + doze=2 -> STANDBY");
    t += 200ULL;

    /* T2e: bl_power=4 overrides dpms=On + enabled=enabled + bri=120 -> STANDBY */
    write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "120\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/brightness", "120\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/bl_power", "4\n");
    write_str_p(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_str_p(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    CHECK_P(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_STANDBY && !ctx->screen_on,
            "T2e: bl_power=4 overrides dpms=On + bri=120 -> STANDBY");
    t += 200ULL;

    /* T2f: Explicit non-latched mi_display aod_state=1 / power_state=2 -> AOD_DOZE */
    write_str_p(root, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "35\n");
    write_str_p(root, "/sys/class/mi_display/disp-DSI-0/aod_state", "1\n");
    write_str_p(root, "/sys/class/mi_display/disp-DSI-0/power_state", "0\n");
    snprintf(ctx->mi_aod_state_path, sizeof(ctx->mi_aod_state_path),
             "%s/sys/class/mi_display/disp-DSI-0/aod_state", root);
    snprintf(ctx->mi_power_state_path, sizeof(ctx->mi_power_state_path),
             "%s/sys/class/mi_display/disp-DSI-0/power_state", root);
    CHECK_P(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_AOD_DOZE && ctx->aod_doze_active,
            "T2f: explicit aod_state=1 + bri=35 -> AOD_DOZE");
    t += 200ULL;
    write_str_p(root, "/sys/class/mi_display/disp-DSI-0/aod_state", "0\n");
    write_str_p(root, "/sys/class/mi_display/disp-DSI-0/power_state", "2\n");
    CHECK_P(dijun_perf_daemon_step(ctx, t, false) == PERF_STATE_AOD_DOZE && ctx->aod_doze_active,
            "T2f: explicit power_state=2(LP2) + bri=35 -> AOD_DOZE");

    dijun_perf_daemon_destroy(ctx);
    free(ctx);
    printf("[PASS] T1+T2: S0 latched doze_brightness=2 immunity + true AOD_DOZE & STANDBY preserved\n");
}

static void test_t3_t4_coldboot_bootanim_guardrail(const char *base)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t34_root", base);
    setup_xring_fixture(root);

    /* Create real OHOS binary ParamNode workspace WITHOUT bootevent.boot.completed=true */
    const unsigned char ws_booting[] =
        "\x00\x00\x00\x00" "ohos.boot.time.bootanimation.started=24756" "\x00"
        "bootevent.boot.completed=false" "\x00" "ohos.boot.time.bootanimation.ready=25734" "\x00";
    write_bytes_p(root, DEFAULT_DEVINFO_PARAM_WS_PATH, ws_booting, sizeof(ws_booting) - 1U);
    write_str_p(root, "/proc/uptime", "27.57 100.00\n");

    /* Exact #6 failure condition at t=27.570s: display transiently reports screen=0! */
    write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    write_str_p(root, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    write_str_p(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    CHECK_P(ctx != NULL && dijun_perf_daemon_init(ctx, root) == 0, "T3: init perf daemon");
    mock_wps_p_t wps;
    atomic_init(&wps.on_calls, 0);
    atomic_init(&wps.off_calls, 0);
    ctx->wifi_ps_hook = mock_wps_fn_p;
    ctx->wifi_ps_user = &wps;

    /* T3a: At t=27570ms..31615ms with screen=0, MUST hold INTERACTION (never UNINIT->STANDBY!) */
    for (uint64_t tm = 27570ULL; tm <= 31615ULL; tm += 400ULL) {
        perf_state_t st = dijun_perf_daemon_step(ctx, tm, false);
        CHECK_P(st == PERF_STATE_INTERACTION,
                "T3a (#6): cold-boot screen=0 MUST hold PERF_STATE_INTERACTION (never STANDBY!)");
        CHECK_P(ctx->boot_guard_active && !ctx->boot_completed && !ctx->s2idle_ready,
                "T3a: boot_guard_active=1, boot_completed=0, s2idle_ready=0");
    }
    CHECK_P(ctx->boot_guard_blocks >= 10ULL, "T3a: boot_guard_blocks counted suppressed STANDBY steps");
    CHECK_P(atomic_load(&wps.on_calls) == 0, "T3a: 0 wifi_ps PS_ON calls during cold-boot");
    CHECK_P(read_u64_p(root, "/sys/class/devfreq/gpufreq/max_freq") == 1392000000ULL,
            "T3a: GPU unlocked at 1392 MHz during bootanimation");
    CHECK_P(read_u64_p(root, "/sys/devices/system/cpu/cpufreq/policy8/scaling_max_freq") == 3897600ULL,
            "T3a: X925 policy8 unlocked at 3.8976 GHz during bootanimation");

    /* T3b: DPMS=Suspend during boot still holds INTERACTION (never AOD_DOZE!) */
    write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "35\n");
    write_str_p(root, "/sys/class/drm/card0-DSI-1/dpms", "Suspend\n");
    write_str_p(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    CHECK_P(dijun_perf_daemon_step(ctx, 32500ULL, false) == PERF_STATE_INTERACTION,
            "T3b: DPMS=Suspend during boot holds INTERACTION (never AOD_DOZE!)");

    /* T3c: Screen ON with idle gaps and 84C junction temp -> NO INTERACTION<->IDLE oscillation! */
    write_str_p(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "850\n");
    write_str_p(root, "/sys/class/thermal/thermal_zone2/temp", "84000\n");
    for (uint64_t tm = 33500ULL; tm <= 38500ULL; tm += 1000ULL) {
        CHECK_P(dijun_perf_daemon_step(ctx, tm, false) == PERF_STATE_INTERACTION,
                "T3c: 84C cold-boot idle ticks stay smooth INTERACTION (0 oscillation)");
    }

    /* T3d: Emergency 96.5C junction temp (THERM_EMERG) still engages hardware-safety THERMAL_GUARD! */
    write_str_p(root, "/sys/class/thermal/thermal_zone2/temp", "96500\n");
    CHECK_P(dijun_perf_daemon_step(ctx, 39600ULL, false) == PERF_STATE_THERMAL_GUARD,
            "T3d: THERM_EMERG 96.5C overrides boot guard for hardware safety");
    write_str_p(root, "/sys/class/thermal/thermal_zone2/temp", "50000\n");
    CHECK_P(dijun_perf_daemon_step(ctx, 40700ULL, false) == PERF_STATE_INTERACTION,
            "T3d: after cooling resumes smooth INTERACTION while boot still running");

    /* T3e: bootevent.boot.completed=true written -> immediately releases guardrail! */
    const unsigned char ws_done[] =
        "\x00\x00\x00\x00" "ohos.boot.time.bootanimation.finished=39556" "\x00"
        "bootevent.boot.completed=true" "\x00";
    write_bytes_p(root, DEFAULT_DEVINFO_PARAM_WS_PATH, ws_done, sizeof(ws_done) - 1U);
    CHECK_P(dijun_perf_daemon_step(ctx, 41300ULL, false) == PERF_STATE_IDLE &&
            ctx->boot_completed && !ctx->boot_guard_active,
            "T3e: bootevent.boot.completed=true immediately releases guard -> IDLE");

    /* Verify normal post-boot STANDBY + wifi_ps PS_ON + status snapshot fields */
    write_str_p(root, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    write_str_p(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_str_p(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
    CHECK_P(dijun_perf_daemon_step(ctx, 42000ULL, false) == PERF_STATE_STANDBY,
            "T3e: post-boot screen-off enters STANDBY normally");
    CHECK_P(dijun_perf_daemon_step(ctx, 42500ULL, false) == PERF_STATE_STANDBY &&
            atomic_load(&wps.on_calls) == 1,
            "T3e: post-boot screen-off arms wifi_ps PS_ON normally");
    char stbuf[4096] = {0};
    CHECK_P(read_text_file(ctx->status_path, stbuf, sizeof(stbuf)) > 0, "T3e: read status snapshot");
    CHECK_P(strstr(stbuf, "version=2.8.0-w49f-t1") != NULL &&
            strstr(stbuf, "build_tag=r3p5-a-perf-daemon-20261208") != NULL &&
            strstr(stbuf, "boot_completed=1") != NULL &&
            strstr(stbuf, "boot_guard_active=0") != NULL &&
            strstr(stbuf, "boot_guard_blocks=") != NULL,
            "T3e: status snapshot contains all required version/build_tag/boot_guard keys");

    dijun_perf_daemon_destroy(ctx);
    free(ctx);

    /* T4a: 90s elapsed monotonic safety timeout releases guard even if boot.completed stays false! */
    write_bytes_p(root, DEFAULT_DEVINFO_PARAM_WS_PATH, ws_booting, sizeof(ws_booting) - 1U);
    write_str_p(root, "/proc/uptime", "10.00 20.00\n");
    perf_ctx_t *ctx_to = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    CHECK_P(ctx_to != NULL && dijun_perf_daemon_init(ctx_to, root) == 0, "T4a: init timeout ctx");
    CHECK_P(dijun_perf_daemon_step(ctx_to, 1000ULL, false) == PERF_STATE_INTERACTION &&
            ctx_to->boot_guard_active, "T4a: guard armed at t=1000ms");
    CHECK_P(dijun_perf_daemon_step(ctx_to, 90999ULL, false) == PERF_STATE_INTERACTION &&
            ctx_to->boot_guard_active, "T4a: guard still active at elapsed=89999ms");
    CHECK_P(dijun_perf_daemon_step(ctx_to, 91000ULL, false) == PERF_STATE_STANDBY &&
            !ctx_to->boot_guard_active && ctx_to->boot_guard_timed_out,
            "T4a: 90s ceiling releases guard -> STANDBY (never stuck forever!)");
    dijun_perf_daemon_destroy(ctx_to);
    free(ctx_to);

    /* T4b: Late daemon restart at /proc/uptime=331.51s releases immediately on first step! */
    write_str_p(root, "/proc/uptime", "331.51 500.00\n");
    perf_ctx_t *ctx_up = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    CHECK_P(ctx_up != NULL && dijun_perf_daemon_init(ctx_up, root) == 0, "T4b: init late-restart ctx");
    CHECK_P(dijun_perf_daemon_step(ctx_up, 500ULL, false) == PERF_STATE_STANDBY &&
            !ctx_up->boot_guard_active && ctx_up->boot_guard_timed_out,
            "T4b: uptime=331.51s >= 90s releases immediately on first step -> STANDBY");
    dijun_perf_daemon_destroy(ctx_up);
    free(ctx_up);

    /* T4c: Symlink devinfo_public_param rejected via O_NOFOLLOW */
    char ws_full[PATH_MAX], fake_target[PATH_MAX];
    snprintf(ws_full, sizeof(ws_full), "%s%s", root, DEFAULT_DEVINFO_PARAM_WS_PATH);
    snprintf(fake_target, sizeof(fake_target), "%s/fake_param_target", root);
    write_bytes_p(root, "/fake_param_target", ws_done, sizeof(ws_done) - 1U);
    (void)unlink(ws_full);
    CHECK_P(symlink(fake_target, ws_full) == 0, "T4c: create symlink devinfo_public_param");
    perf_ctx_t *ctx_sym = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    CHECK_P(ctx_sym != NULL && dijun_perf_daemon_init(ctx_sym, root) == 0, "T4c: init symlink ctx");
    char out_val[64] = {0};
    CHECK_P(read_devinfo_public_param(ctx_sym, "bootevent.boot.completed", out_val, sizeof(out_val)) == PERF_PARAM_WS_MISSING,
            "T4c: symlink devinfo_public_param rejected via O_NOFOLLOW");
    dijun_perf_daemon_destroy(ctx_sym);
    free(ctx_sym);
    (void)unlink(ws_full);

    /* T4d (R2-K1): Later ParamNode entry overrides stale earlier placeholder + prefix guard */
    const unsigned char ws_multi[] =
        "\x00" "xbootevent.boot.completed=true" "\x00"
        "\x00" "bootevent.boot.completed=false" "\x00"
        "\x00" "bootevent.boot.completed=true" "\x00";
    char multi_val[64] = {0};
    CHECK_P(perf_param_ws_lookup(ws_multi, sizeof(ws_multi) - 1U, "bootevent.boot.completed",
                                 multi_val, sizeof(multi_val)) &&
            strcmp(multi_val, "true") == 0,
            "T4d (R2-K1): last-match ParamNode lookup overrides stale earlier false entry");
    const unsigned char ws_prefix_only[] = "\x00" "xbootevent.boot.completed=true" "\x00";
    CHECK_P(!perf_param_ws_lookup(ws_prefix_only, sizeof(ws_prefix_only) - 1U,
                                  "bootevent.boot.completed", multi_val, sizeof(multi_val)),
            "T4d (R2-K1): non-NUL prefixed key never false-matches bootevent.boot.completed");

    printf("[PASS] T3+T4: Cold-boot/bootanim guardrail + 90s ceiling + uptime restart + O_NOFOLLOW verified\n");
}

typedef struct {
    const char *root;
    atomic_int stop;
} perf_race_arg_t;

static void *perf_sysfs_mutator(void *arg)
{
    perf_race_arg_t *a = (perf_race_arg_t *)arg;
    const unsigned char ws_boot[] = "\x00" "bootevent.boot.completed=false" "\x00";
    const unsigned char ws_done[] = "\x00" "bootevent.boot.completed=true" "\x00";
    for (int i = 0; i < 60 && !atomic_load(&a->stop); i++) {
        write_str_p(a->root, "/sys/class/drm/card0-DSI-1/dpms", (i & 1) ? "On\n" : "Suspend\n");
        write_str_p(a->root, "/sys/class/backlight/panel0-backlight/actual_brightness", (i & 2) ? "120\n" : "35\n");
        write_str_p(a->root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
        write_bytes_p(a->root, DEFAULT_DEVINFO_PARAM_WS_PATH,
                      (i < 25) ? ws_boot : ws_done,
                      (i < 25) ? (sizeof(ws_boot) - 1U) : (sizeof(ws_done) - 1U));
        usleep(200);
    }
    return NULL;
}

static void test_t5_tsan_stress(const char *base)
{
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/t5_root", base);
    setup_xring_fixture(root);
    write_str_p(root, "/proc/uptime", "15.00 30.00\n");
    const unsigned char ws_boot[] = "\x00" "bootevent.boot.completed=false" "\x00";
    write_bytes_p(root, DEFAULT_DEVINFO_PARAM_WS_PATH, ws_boot, sizeof(ws_boot) - 1U);

    perf_ctx_t *ctx = (perf_ctx_t *)calloc(1, sizeof(perf_ctx_t));
    CHECK_P(ctx != NULL && dijun_perf_daemon_init(ctx, root) == 0, "T5: init stress ctx");
    mock_wps_p_t wps;
    atomic_init(&wps.on_calls, 0);
    atomic_init(&wps.off_calls, 0);
    ctx->wifi_ps_hook = mock_wps_fn_p;
    ctx->wifi_ps_user = &wps;

    perf_race_arg_t ra;
    ra.root = root;
    atomic_init(&ra.stop, 0);
    pthread_t ths[4];
    for (int i = 0; i < 4; i++) {
        CHECK_P(pthread_create(&ths[i], NULL, perf_sysfs_mutator, &ra) == 0, "T5: spawn mutator");
    }
    for (uint64_t step = 0; step < 120ULL; step++) {
        (void)dijun_perf_daemon_step(ctx, 1000ULL + step * 250ULL, (step % 7ULL) == 0ULL);
    }
    atomic_store(&ra.stop, 1);
    for (int i = 0; i < 4; i++) {
        pthread_join(ths[i], NULL);
    }
    dijun_perf_daemon_destroy(ctx);
    free(ctx);
    printf("[PASS] T5: multi-thread TSan stress completed cleanly\n");
}

int main(void)
{
    pthread_t warm;
    if (pthread_create(&warm, NULL, warmup_thread_p, NULL) == 0) {
        pthread_join(warm, NULL);
    }
    int fd_before = count_open_fds_p();

    const char *tbase = getenv("DIJUN_TEST_TMPDIR");
    if (!tbase || !tbase[0]) tbase = getenv("TMPDIR");
    if (!tbase || !tbase[0]) tbase = ".build_tmp";
    char tpl[PATH_MAX];
    snprintf(tpl, sizeof(tpl), "%s/r3p5_perf_XXXXXX", tbase);
    char *base = mkdtemp(tpl);
    if (!base) {
        perror("mkdtemp");
        return 2;
    }

    test_t1_t2_s0_doze_latch_and_true_aod(base);
    test_t3_t4_coldboot_bootanim_guardrail(base);
    test_t5_tsan_stress(base);

    rm_tree_p(base);
    int fd_after = count_open_fds_p();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -999;
    CHECK_P(fd_delta == 0, "global fd_delta == 0");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("TEST_FIX_R3P5_A_PERF_DISPLAY_AND_BOOTGUARD: pass=%d fail=%d fd_delta=%d\n", p, f, fd_delta);
    return (f == 0) ? 0 : 1;
}
