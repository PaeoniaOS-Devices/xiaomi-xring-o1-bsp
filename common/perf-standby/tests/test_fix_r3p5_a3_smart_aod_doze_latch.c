/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5_a3_smart_aod_doze_latch.c - R3.5 Track A3 5-Mode Adversarial Verification Suite
 *
 * Verifies single-source-of-truth display power classification in dijun_smart_aod_daemon
 * against XRING O1 (o2s) permanently latched /sys/class/mi_display/disp-DSI-0/doze_brightness=2:
 *   T1: Lit screen + latched doze_brightness=0|1|2 across full brightness range (incl. bri==0 wake ramp)
 *   T2: Real screen OFF (R2-K9 stale actual_brightness=104, R2-K4 mid-modeset dpms=Off+enabled, bl_power=4)
 *   T3: Real hardware AOD DOZE (dpms=Standby|Suspend, dpms=On+enabled=disabled+doze+bri<=327,
 *       non-latched mi_display power_state LP1/LP2 symmetric with 3/4/5, aod_state=1 w/ bri>327 guard)
 *   T4: Multi-connector isolation (external card0-DP-1=Off ignored; dynamic card1-DSI-0 scan)
 *   T5: No-DRM fallback & R2-K2 strict Fail-Closed (missing/corrupt sysfs, isolated latched doze=2
 *       never marks state_known=true and never drops lit SCREEN_ON or emits spurious FORCE_OFF IPC)
 *   T6: End-to-end smart_aod_ctx_t + refresh_als_and_proximity() + Unix DGRAM IPC verification
 *   T7: 8-thread x 400 concurrent query TSan stress (3200 ops, 0 races) + global fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define DIJUN_SMART_AOD_DAEMON_HOST_TEST 1

#include "../src/smart_aod/dijun_smart_aod_core.c"
#include "../src/smart_aod/dijun_smart_aod_daemon.c"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK(cond, msg) do {                                                        \
    if (cond) {                                                                      \
        atomic_fetch_add(&g_pass, 1);                                                \
    } else {                                                                         \
        atomic_fetch_add(&g_fail, 1);                                                \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __func__, __LINE__, (msg));            \
    }                                                                                \
} while (0)

static void *noop_warmup_thread(void *arg)
{
    (void)arg;
    return NULL;
}

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static void mkdir_p(const char *path)
{
    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return;
    for (size_t i = 1U; i < (size_t)n; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void write_file_rel(const char *root, const char *rel, const char *content)
{
    char full[512];
    int n = snprintf(full, sizeof(full), "%s%s", root, rel);
    if (n <= 0 || (size_t)n >= sizeof(full)) return;
    char *sl = strrchr(full, '/');
    if (sl) {
        *sl = '\0';
        mkdir_p(full);
        *sl = '/';
    }
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        size_t len = strlen(content);
        if (len > 0U) {
            ssize_t w = write(fd, content, len);
            (void)w;
        }
        close(fd);
    }
}

static void unlink_rel(const char *root, const char *rel)
{
    char full[512];
    int n = snprintf(full, sizeof(full), "%s%s", root, rel);
    if (n > 0 && (size_t)n < sizeof(full)) {
        (void)unlink(full);
    }
}

static void seed_lit_o2s_root(const char *root)
{
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "500\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "500\n");
    write_file_rel(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
}

/* T1: Lit screen + permanently latched o2s doze_brightness=0|1|2 across full brightness range */
static void test_t1_lit_screen_beats_latched_doze(const char *base)
{
    char root[320];
    snprintf(root, sizeof(root), "%s/t1", base);
    seed_lit_o2s_root(root);

    const int on_bris[] = {0, 1, 2, 15, 35, 200, 326, 327, 328, 1335, 4095, 16383};
    const char *doze_vals[] = {"0\n", "1\n", "2\n"};

    for (size_t d = 0U; d < 3U; ++d) {
        write_file_rel(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", doze_vals[d]);
        for (size_t i = 0U; i < sizeof(on_bris) / sizeof(on_bris[0]); ++i) {
            char nb[32];
            snprintf(nb, sizeof(nb), "%d\n", on_bris[i]);
            write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", nb);
            write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", nb);
            bool known = false;
            aod_disp_pwr_t pwr = aod_query_display_power_state_checked(root, &known);
            CHECK(known && pwr == AOD_DISP_PWR_ON,
                  "T1 lit DRM (dpms=On+enabled) beats latched doze=0|1|2 across all bri incl. 0");
            CHECK(aod_query_screen_on_pwr_on(root) == 1U,
                  "T1 aod_query_screen_on_pwr_on returns 1U on lit screen with latched doze");
        }
    }
}

/* T2: Real screen OFF (R2-K9 stale bri=104, R2-K4 mid-modeset dpms=Off+enabled, bl_power=4) */
static void test_t2_real_screen_off_and_r2k4_r2k9(const char *base)
{
    char root[320];
    snprintf(root, sizeof(root), "%s/t2", base);
    seed_lit_o2s_root(root);

    /* R2-K9: dpms=Off + enabled=disabled + stale actual_brightness=104 + latched doze=2 -> OFF */
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "104\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    bool known = false;
    CHECK(aod_query_display_power_state_checked(root, &known) == AOD_DISP_PWR_OFF && known,
          "T2 R2-K9 dpms=Off + disabled + stale bri=104 + doze=2 -> OFF");
    CHECK(aod_query_screen_on_pwr_on(root) == 0U, "T2 R2-K9 screen_on=0U");

    /* R2-K4: mid-modeset dpms=Off + enabled=enabled + stale bri=104 + latched doze=2 -> OFF */
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root, &known) == AOD_DISP_PWR_OFF && known,
          "T2 R2-K4 mid-modeset dpms=Off + enabled=enabled + stale bri=104 + doze=2 -> OFF");
    CHECK(aod_query_screen_on_pwr_on(root) == 0U, "T2 R2-K4 screen_on=0U");

    /* Explicit bl_power=4 (FB_BLANK_POWERDOWN) overrides active dpms=On + bri=600 -> OFF */
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "600\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/bl_power", "4\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root, &known) == AOD_DISP_PWR_OFF && known,
          "T2 bl_power=4 -> OFF");
    CHECK(aod_query_screen_on_pwr_on(root) == 0U, "T2 bl_power=4 screen_on=0U");
}

/* T3: Real hardware AOD DOZE + R2-K1 power_state symmetry + aod_state bri guard */
static void test_t3_real_hardware_aod_doze(const char *base)
{
    char root[320];
    snprintf(root, sizeof(root), "%s/t3", base);
    seed_lit_o2s_root(root);

    bool known = false;
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "Standby\n");
    CHECK(aod_query_display_power_state_checked(root, &known) == AOD_DISP_PWR_DOZE && known,
          "T3 dpms=Standby -> DOZE");
    CHECK(aod_query_screen_on_pwr_on(root) == 0U, "T3 Standby screen_on=0U");

    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "Suspend\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root, &known) == AOD_DISP_PWR_DOZE && known,
          "T3 dpms=Suspend -> DOZE");
    CHECK(aod_query_screen_on_pwr_on(root) == 0U, "T3 Suspend screen_on=0U");

    /* Non-ON connector: dpms=On + enabled=disabled + doze_brightness=1|2 + bri<=327 -> DOZE */
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "35\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "35\n");
    write_file_rel(root, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root, &known) == AOD_DISP_PWR_DOZE && known,
          "T3 dpms=On + disabled + doze=2 + bri=35 -> DOZE");
    CHECK(aod_query_screen_on_pwr_on(root) == 0U, "T3 non-ON doze=2 screen_on=0U");

    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "327\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "327\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root, &known) == AOD_DISP_PWR_DOZE && known,
          "T3 dpms=On + disabled + doze=2 + bri=327 -> DOZE");

    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "500\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "500\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root, &known) == AOD_DISP_PWR_OFF && known,
          "T3 dpms=On + disabled + bri=500 (>327) -> OFF");

    /* R2-K1: mi_display power_state=1|2|lp1|lp2|doze|doze_suspend symmetric with 3|4|5|off */
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "4095\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "4095\n");
    const char *ps_doze[] = {"1\n", "2\n", "lp1\n", "LP2\n", "doze\n", "doze_suspend\n"};
    for (size_t i = 0U; i < 6U; ++i) {
        write_file_rel(root, "/sys/class/mi_display/disp-DSI-0/power_state", ps_doze[i]);
        known = false;
        CHECK(aod_query_display_power_state_checked(root, &known) == AOD_DISP_PWR_DOZE && known,
              "T3 R2-K1 power_state LP1/LP2/doze -> DOZE");
        CHECK(aod_query_screen_on_pwr_on(root) == 0U, "T3 R2-K1 power_state doze -> screen_on=0U");
    }
    const char *ps_off[] = {"3\n", "4\n", "5\n", "off\n", "power_off\n", "powerdown\n", "standby\n", "suspend\n"};
    for (size_t i = 0U; i < 8U; ++i) {
        write_file_rel(root, "/sys/class/mi_display/disp-DSI-0/power_state", ps_off[i]);
        known = false;
        CHECK(aod_query_display_power_state_checked(root, &known) == AOD_DISP_PWR_OFF && known,
              "T3 power_state 3/4/5/off -> OFF");
        CHECK(aod_query_screen_on_pwr_on(root) == 0U, "T3 power_state off -> screen_on=0U");
    }
    write_file_rel(root, "/sys/class/mi_display/disp-DSI-0/power_state", "0\n");
    CHECK(aod_query_screen_on_pwr_on(root) == 1U, "T3 power_state=0 -> screen_on=1U");
    unlink_rel(root, "/sys/class/mi_display/disp-DSI-0/power_state");

    /* aod_state=1 guarded on active DRM ON with bri > 327 */
    write_file_rel(root, "/sys/class/mi_display/disp-DSI-0/aod_state", "1\n");
    CHECK(aod_query_screen_on_pwr_on(root) == 1U, "T3 aod_state=1 guarded at bri=4095 -> screen_on=1U");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "200\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "200\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root, &known) == AOD_DISP_PWR_DOZE && known,
          "T3 aod_state=1 at bri=200 -> DOZE");
    CHECK(aod_query_screen_on_pwr_on(root) == 0U, "T3 aod_state=1 at bri=200 -> screen_on=0U");
}

/* T4: Multi-connector and external DP-1 isolation */
static void test_t4_multi_connector_and_dp1(const char *base)
{
    char root[320];
    snprintf(root, sizeof(root), "%s/t4_a", base);
    seed_lit_o2s_root(root);
    write_file_rel(root, "/sys/class/drm/card0-DP-1/dpms", "Off\n");
    write_file_rel(root, "/sys/class/drm/card0-DP-1/enabled", "disabled\n");
    CHECK(aod_query_screen_on_pwr_on(root) == 1U,
          "T4 external DP-1=Off ignored when card0-DSI-1=On + latched doze=2");

    char root_b[320];
    snprintf(root_b, sizeof(root_b), "%s/t4_b", base);
    write_file_rel(root_b, "/sys/class/drm/card1-DSI-0/dpms", "On\n");
    write_file_rel(root_b, "/sys/class/drm/card1-DSI-0/enabled", "enabled\n");
    write_file_rel(root_b, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
    CHECK(aod_query_screen_on_pwr_on(root_b) == 1U,
          "T4 dynamic scan card1-DSI-0=On beats latched doze=2");

    /* Dual DSI: card0-DSI-1=Off + card0-DSI-2=On+disabled + doze=2 + bri=100 -> DOZE */
    char root_c[320];
    snprintf(root_c, sizeof(root_c), "%s/t4_c", base);
    write_file_rel(root_c, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    write_file_rel(root_c, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_file_rel(root_c, "/sys/class/drm/card0-DSI-2/dpms", "On\n");
    write_file_rel(root_c, "/sys/class/drm/card0-DSI-2/enabled", "disabled\n");
    write_file_rel(root_c, "/sys/class/backlight/panel0-backlight/actual_brightness", "100\n");
    write_file_rel(root_c, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
    bool known = false;
    CHECK(aod_query_display_power_state_checked(root_c, &known) == AOD_DISP_PWR_DOZE && known,
          "T4 multi-DSI non-ON dpms=On+disabled + doze=2 -> DOZE");
    /* T4d: Dual DSI On+Off -> ON; Dual DSI Off+Suspend -> DOZE */
    char root_d[320];
    snprintf(root_d, sizeof(root_d), "%s/t4_d", base);
    write_file_rel(root_d, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_file_rel(root_d, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_file_rel(root_d, "/sys/class/drm/card0-DSI-2/dpms", "Off\n");
    write_file_rel(root_d, "/sys/class/drm/card0-DSI-2/enabled", "disabled\n");
    write_file_rel(root_d, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root_d, &known) == AOD_DISP_PWR_ON && known,
          "T4d R2-M4 dual DSI (DSI-1=On + DSI-2=Off + latched doze=2) -> ON");
    write_file_rel(root_d, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    write_file_rel(root_d, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_file_rel(root_d, "/sys/class/drm/card0-DSI-2/dpms", "Suspend\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root_d, &known) == AOD_DISP_PWR_DOZE && known,
          "T4d R2-M4 dual DSI (DSI-1=Off + DSI-2=Suspend) -> DOZE");

    /* T4e: R2-M1 & !have_bri boundary checks */
    char root_m1[320];
    snprintf(root_m1, sizeof(root_m1), "%s/t4_m1", base);
    write_file_rel(root_m1, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_file_rel(root_m1, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_file_rel(root_m1, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    write_file_rel(root_m1, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root_m1, &known) == AOD_DISP_PWR_DOZE && known,
          "T4e R2-M4 dpms=On+disabled + doze=2 + no brightness file (!have_bri) -> DOZE");
    write_file_rel(root_m1, "/sys/class/mi_display/disp-DSI-0/power_state", "5\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root_m1, &known) == AOD_DISP_PWR_OFF && known,
          "T4e R2-M1 explicit power_state=5 beats dpms=On+disabled + doze=2 -> OFF");
    write_file_rel(root_m1, "/sys/class/drm/card0-DSI-1/dpms", "Suspend\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root_m1, &known) == AOD_DISP_PWR_OFF && known,
          "T4e R2-M1 explicit power_state=5 beats dpms=Suspend -> OFF");
    unlink_rel(root_m1, "/sys/class/mi_display/disp-DSI-0/power_state");
    unlink_rel(root_m1, "/sys/class/drm/card0-DSI-1/dpms");
    known = false;
    CHECK(aod_query_display_power_state_checked(root_m1, &known) == AOD_DISP_PWR_OFF && known,
          "T4e R2-M1 lone enabled=disabled without dpms=On + latched doze=2 -> OFF");
}

/* T5: No-DRM fallback & R2-K2 strict Fail-Closed on missing/corrupt sysfs & isolated doze=2 */
static void test_t5_nodrm_and_fail_closed(const char *base)
{
    char root_nd[320];
    snprintf(root_nd, sizeof(root_nd), "%s/t5_nd", base);
    write_file_rel(root_nd, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
    write_file_rel(root_nd, "/sys/class/backlight/panel0-backlight/actual_brightness", "garbage\n");
    write_file_rel(root_nd, "/sys/class/backlight/panel0-backlight/brightness", "120\n");
    bool known = false;
    CHECK(aod_query_display_power_state_checked(root_nd, &known) == AOD_DISP_PWR_ON && known,
          "T5 no-DRM garbage actual_brightness falls back to brightness=120 over doze=2 -> ON");
    CHECK(aod_query_screen_on_pwr_on(root_nd) == 1U, "T5 no-DRM bri=120 -> screen_on=1U");

    write_file_rel(root_nd, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
    write_file_rel(root_nd, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root_nd, &known) == AOD_DISP_PWR_DOZE && known,
          "T5 no-DRM explicit bri=0 + doze=2 -> DOZE");
    write_file_rel(root_nd, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "0\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(root_nd, &known) == AOD_DISP_PWR_OFF && known,
          "T5 no-DRM explicit bri=0 + doze=0 -> OFF");

    /* Strict Fail-Closed: missing/corrupt sysfs or isolated latched doze_brightness=2 -> known=false */
    char root_fc[320];
    snprintf(root_fc, sizeof(root_fc), "%s/t5_fc", base);
    mkdir_p(root_fc);
    known = true;
    CHECK(aod_query_display_power_state_checked(root_fc, &known) == AOD_DISP_PWR_OFF && !known,
          "T5 empty sysroot -> known=false");
    write_file_rel(root_fc, "/sys/class/mi_display/disp-DSI-0/doze_brightness", "2\n");
    known = true;
    CHECK(aod_query_display_power_state_checked(root_fc, &known) == AOD_DISP_PWR_OFF && !known,
          "T5 isolated latched doze_brightness=2 alone -> known=false (R2-K2)");
    CHECK(aod_query_screen_on_pwr_on(root_fc) == 0U, "T5 isolated doze=2 screen_on=0U");

    write_file_rel(root_fc, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    write_file_rel(root_fc, "/sys/class/drm/card0-DSI-1/dpms", "bogus\n");
    write_file_rel(root_fc, "/sys/class/drm/card0-DSI-1/enabled", "corrupt\n");
    write_file_rel(root_fc, "/sys/class/backlight/panel0-backlight/actual_brightness", "bad\n");
    write_file_rel(root_fc, "/sys/class/mi_display/disp-DSI-0/power_state", "invalid\n");
    write_file_rel(root_fc, "/sys/class/mi_display/disp-DSI-0/aod_state", "junk\n");
    known = true;
    CHECK(aod_query_display_power_state_checked(root_fc, &known) == AOD_DISP_PWR_OFF && !known,
          "T5 all-corrupt sysfs + bl_power=0 + latched doze=2 -> known=false (R2-K2)");

    /* R2-M4: Pure isolated lone aod_state=0 and lone bl_power=0 -> Fail-Closed known=false */
    char r_aod0[320], r_blp0[320];
    snprintf(r_aod0, sizeof(r_aod0), "%s/t5_iso_aod0", base);
    write_file_rel(r_aod0, "/sys/class/mi_display/disp-DSI-0/aod_state", "0\n");
    known = true;
    CHECK(aod_query_display_power_state_checked(r_aod0, &known) == AOD_DISP_PWR_OFF && !known,
          "T5 R2-M4 isolated lone aod_state=0 -> known=false");
    snprintf(r_blp0, sizeof(r_blp0), "%s/t5_iso_blp0", base);
    write_file_rel(r_blp0, "/sys/class/backlight/panel0-backlight/bl_power", "0\n");
    known = true;
    CHECK(aod_query_display_power_state_checked(r_blp0, &known) == AOD_DISP_PWR_OFF && !known,
          "T5 R2-M4 isolated lone bl_power=0 -> known=false");

    /* R2-L1: Integer boundaries (-1, +2, 2abc, overflow, 70-byte truncation) & leading zero '02' */
    char r_int[320];
    snprintf(r_int, sizeof(r_int), "%s/t5_int", base);
    const char *bad_nums[] = {
        "-1\n", "+2\n", "2abc\n", "99999999999999999999999999999\n",
        "000000000000000000000000000000000000000000000000000000000000000000abc\n"
    };
    for (size_t bi = 0U; bi < sizeof(bad_nums) / sizeof(bad_nums[0]); ++bi) {
        write_file_rel(r_int, "/sys/class/backlight/panel0-backlight/actual_brightness", bad_nums[bi]);
        known = true;
        CHECK(aod_query_display_power_state_checked(r_int, &known) == AOD_DISP_PWR_OFF && !known,
              "T5 R2-L1 invalid/overflow/truncated brightness -> known=false");
    }
    write_file_rel(r_int, "/sys/class/backlight/panel0-backlight/actual_brightness", "02\n");
    known = false;
    CHECK(aod_query_display_power_state_checked(r_int, &known) == AOD_DISP_PWR_ON && known,
          "T5 R2-L1 leading-zero '02' -> ON");

    /* R2-M3 & R2-L2: Realistic Linux sysfs intermediate directory symlinks + trailing '/' sroot */
    char r_sym[320], r_sym_slash[324], lnk[400];
    snprintf(r_sym, sizeof(r_sym), "%s/t5_sym", base);
    write_file_rel(r_sym, "/sys/devices/platform/dpu/drm/card0/card0-DSI-1/dpms", "On\n");
    write_file_rel(r_sym, "/sys/devices/platform/dpu/drm/card0/card0-DSI-1/enabled", "enabled\n");
    write_file_rel(r_sym, "/sys/devices/platform/dpu/backlight/panel0-backlight/bl_power", "0\n");
    write_file_rel(r_sym, "/sys/devices/platform/dpu/backlight/panel0-backlight/actual_brightness", "400\n");
    write_file_rel(r_sym, "/sys/devices/virtual/mi_display/disp-DSI-0/doze_brightness", "2\n");
    snprintf(lnk, sizeof(lnk), "%s/sys/class/drm", r_sym); mkdir_p(lnk);
    snprintf(lnk, sizeof(lnk), "%s/sys/class/drm/card0-DSI-1", r_sym);
    CHECK(symlink("../../devices/platform/dpu/drm/card0/card0-DSI-1", lnk) == 0, "T5 R2-M3 drm symlink");
    snprintf(lnk, sizeof(lnk), "%s/sys/class/backlight", r_sym); mkdir_p(lnk);
    snprintf(lnk, sizeof(lnk), "%s/sys/class/backlight/panel0-backlight", r_sym);
    CHECK(symlink("../../devices/platform/dpu/backlight/panel0-backlight", lnk) == 0, "T5 R2-M3 bl symlink");
    snprintf(lnk, sizeof(lnk), "%s/sys/class/mi_display", r_sym); mkdir_p(lnk);
    snprintf(lnk, sizeof(lnk), "%s/sys/class/mi_display/disp-DSI-0", r_sym);
    CHECK(symlink("../../devices/virtual/mi_display/disp-DSI-0", lnk) == 0, "T5 R2-M3 mi_disp symlink");

    snprintf(r_sym_slash, sizeof(r_sym_slash), "%s/", r_sym);
    known = false;
    CHECK(aod_query_display_power_state_checked(r_sym_slash, &known) == AOD_DISP_PWR_ON && known,
          "T5 R2-M3/L2 realistic sysfs symlinks + trailing '/' + latched doze=2 -> ON");
    /* Verify NULL/empty sroot safety (never crashes) */
    (void)aod_query_screen_on_pwr_on(NULL);
    (void)aod_query_screen_on_pwr_on("");
    CHECK(1, "T5 R2-M4 NULL/empty sroot handled without crash");
}

/* T6: End-to-end smart_aod_ctx_t + refresh_als_and_proximity() + Unix DGRAM IPC check */
static void test_t6_e2e_context_and_ipc(const char *base)
{
    char root[320], vdir[360], sock_p[400];
    snprintf(root, sizeof(root), "%s/t6", base);
    snprintf(vdir, sizeof(vdir), "%s/v", root);
    snprintf(sock_p, sizeof(sock_p), "%s/aod_ipc.sock", vdir);
    mkdir_p(vdir);
    seed_lit_o2s_root(root);

    /* Enable smart AOD in config */
    write_file_rel(root, "/v/smart_aod.conf",
                   "aod_enabled=1\nforce_aod_off=0\nsingle_tap_aod_5s=1\npocket_guard=0\n");

    int srv = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(srv >= 0, "T6 create mock composer IPC dgram socket");
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    CHECK(strlen(sock_p) < sizeof(sun.sun_path), "T6 sock_p fits sun_path");
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_p);
    (void)unlink(sock_p);
    CHECK(bind(srv, (const struct sockaddr *)&sun, (socklen_t)sizeof(sun)) == 0, "T6 bind IPC sock");

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "T6 smart_aod_init ok");

    /* 6a. Lit screen + latched doze_brightness=2 -> SCREEN_ON, single-tap is a no-op, 0 IPC */
    refresh_als_and_proximity(&ctx);
    CHECK(ctx.state == SMART_AOD_STATE_SCREEN_ON,
          "T6a refresh_als_and_proximity keeps SCREEN_ON despite latched doze=2");
    CHECK(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 10000ULL) == 0,
          "T6a KEY_GOTO single tap suppressed while lit with latched doze=2");
    struct dijun_aod_ipc_msg msg;
    CHECK(recv(srv, &msg, sizeof(msg), MSG_DONTWAIT) < 0,
          "T6a ZERO spurious IPC emitted while lit with latched doze=2");

    /* 6b. Transient corrupt sysfs while already SCREEN_ON -> Fail-Closed keeps SCREEN_ON, 0 FORCE_OFF */
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "corrupt\n");
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "corrupt\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "bad\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "bad\n");
    refresh_als_and_proximity(&ctx);
    CHECK(ctx.state == SMART_AOD_STATE_SCREEN_ON,
          "T6b corrupt sysfs + latched doze=2 preserves SCREEN_ON (Fail-Closed)");
    CHECK(recv(srv, &msg, sizeof(msg), MSG_DONTWAIT) < 0,
          "T6b ZERO spurious FORCE_OFF IPC on corrupt sysfs");

    /* 6c. Real screen OFF (R2-K9 dpms=Off + stale bri=104 + latched doze=2) -> transitions to OFF
     * and allows legitimate 5s 1Hz AOD single-tap activation */
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "104\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/brightness", "0\n");
    refresh_als_and_proximity(&ctx);
    CHECK(ctx.state == SMART_AOD_STATE_OFF, "T6c real screen OFF transitions to SMART_AOD_STATE_OFF");
    /* Drain screen-off blank IPC */
    while (recv(srv, &msg, sizeof(msg), MSG_DONTWAIT) > 0) {}

    CHECK(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 20000ULL) == 1,
          "T6c legitimate single-tap activates 5s 1Hz AOD while screen OFF");
    CHECK(ctx.state == SMART_AOD_STATE_ACTIVE_1HZ, "T6c state is ACTIVE_1HZ");
    ssize_t rn = recv(srv, &msg, sizeof(msg), MSG_DONTWAIT);
    CHECK(rn == (ssize_t)sizeof(msg) && msg.cmd == DIJUN_AOD_CMD_TAP_WAKE,
          "T6c composer received TAP_WAKE IPC");

    /* 6d. Wake ramp (dpms=On + enabled=enabled + bri=0 + latched doze=2) -> returns to SCREEN_ON! */
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/dpms", "On\n");
    write_file_rel(root, "/sys/class/drm/card0-DSI-1/enabled", "enabled\n");
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "0\n");
    refresh_als_and_proximity(&ctx);
    CHECK(ctx.state == SMART_AOD_STATE_SCREEN_ON,
          "T6d wake ramp (dpms=On + bri=0 + latched doze=2) returns to SCREEN_ON");

    /* 6e. R2-M4: aod_locked_off=true (aod_enabled=0, force_aod_off=1) + sensor_als_prox.state:
     * lit screen with latched doze=2 stays SCREEN_ON (0 FORCE_OFF); explicit screen_on=0 in
     * sensor_als_prox.state transitions SCREEN_ON -> OFF and emits FORCE_OFF IPC. */
    write_file_rel(root, "/v/smart_aod.conf", "aod_enabled=0\nforce_aod_off=1\n");
    CHECK(smart_aod_reload_policy(&ctx) == 0, "T6e reload locked-off policy");
    while (recv(srv, &msg, sizeof(msg), MSG_DONTWAIT) > 0) {}
    write_file_rel(root, "/sys/class/backlight/panel0-backlight/actual_brightness", "500\n");
    refresh_als_and_proximity(&ctx);
    CHECK(ctx.state == SMART_AOD_STATE_SCREEN_ON,
          "T6e locked-off lit screen with latched doze=2 stays SCREEN_ON");
    CHECK(recv(srv, &msg, sizeof(msg), MSG_DONTWAIT) < 0,
          "T6e locked-off lit screen emits ZERO spurious FORCE_OFF IPC");
    write_file_rel(root, "/v/sensor_als_prox.state", "prox_near=0\nambient_lux=50.0\nscreen_on=0\n");
    refresh_als_and_proximity(&ctx);
    CHECK(ctx.state == SMART_AOD_STATE_OFF,
          "T6e locked-off explicit sensor_als_prox.state screen_on=0 transitions to OFF");
    rn = recv(srv, &msg, sizeof(msg), MSG_DONTWAIT);
    CHECK(rn == (ssize_t)sizeof(msg) && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF,
          "T6e locked-off SCREEN_ON->OFF emits DIJUN_AOD_CMD_FORCE_OFF IPC");

    smart_aod_destroy(&ctx);
    close(srv);
    (void)unlink(sock_p);
}

typedef struct {
    const char *lit_root;
    const char *off_root;
    const char *doze_root;
    int tid;
} conc_arg_t;

static void *t7_worker(void *arg)
{
    const conc_arg_t *ca = (const conc_arg_t *)arg;
    for (int i = 0; i < 400; ++i) {
        bool known = false;
        int m = (ca->tid + i) % 3;
        if (m == 0) {
            aod_disp_pwr_t p = aod_query_display_power_state_checked(ca->lit_root, &known);
            CHECK(known && p == AOD_DISP_PWR_ON, "T7 concurrent lit+latched doze=2 -> ON");
        } else if (m == 1) {
            aod_disp_pwr_t p = aod_query_display_power_state_checked(ca->off_root, &known);
            CHECK(known && p == AOD_DISP_PWR_OFF, "T7 concurrent R2-K9 off -> OFF");
        } else {
            aod_disp_pwr_t p = aod_query_display_power_state_checked(ca->doze_root, &known);
            CHECK(known && p == AOD_DISP_PWR_DOZE, "T7 concurrent Suspend -> DOZE");
        }
    }
    return NULL;
}

/* T7: 8-thread x 400 concurrent query TSan stress */
static void test_t7_tsan_concurrency(const char *base)
{
    char r_lit[320], r_off[320], r_doze[320];
    snprintf(r_lit, sizeof(r_lit), "%s/t7_lit", base);
    snprintf(r_off, sizeof(r_off), "%s/t7_off", base);
    snprintf(r_doze, sizeof(r_doze), "%s/t7_doze", base);

    seed_lit_o2s_root(r_lit);

    seed_lit_o2s_root(r_off);
    write_file_rel(r_off, "/sys/class/drm/card0-DSI-1/dpms", "Off\n");
    write_file_rel(r_off, "/sys/class/drm/card0-DSI-1/enabled", "disabled\n");
    write_file_rel(r_off, "/sys/class/backlight/panel0-backlight/actual_brightness", "104\n");

    seed_lit_o2s_root(r_doze);
    write_file_rel(r_doze, "/sys/class/drm/card0-DSI-1/dpms", "Suspend\n");

    pthread_t ths[8];
    conc_arg_t args[8];
    for (int t = 0; t < 8; ++t) {
        args[t].lit_root = r_lit;
        args[t].off_root = r_off;
        args[t].doze_root = r_doze;
        args[t].tid = t;
        CHECK(pthread_create(&ths[t], NULL, t7_worker, &args[t]) == 0, "T7 spawn worker");
    }
    for (int t = 0; t < 8; ++t) {
        pthread_join(ths[t], NULL);
    }
}

int main(int argc, char **argv)
{
    if (argc < 2 || argv[1][0] != '/') {
        fprintf(stderr, "Usage: %s <abs_tmp_dir>\n", argv[0]);
        return 2;
    }
    const char *base = argv[1];
    mkdir_p(base);

    pthread_t warm;
    if (pthread_create(&warm, NULL, noop_warmup_thread, NULL) == 0) {
        pthread_join(warm, NULL);
    }
    int fds_before = count_open_fds();

    test_t1_lit_screen_beats_latched_doze(base);
    test_t2_real_screen_off_and_r2k4_r2k9(base);
    test_t3_real_hardware_aod_doze(base);
    test_t4_multi_connector_and_dp1(base);
    test_t5_nodrm_and_fail_closed(base);
    test_t6_e2e_context_and_ipc(base);
    test_t7_tsan_concurrency(base);

    int fds_after = count_open_fds();
    int fd_delta = (fds_before >= 0 && fds_after >= 0) ? (fds_after - fds_before) : -999;
    CHECK(fd_delta == 0, "global fd_delta == 0");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("FIX_R3P5_A3_SMART_AOD_DOZE_LATCH_%s pass=%d fail=%d fd_delta=%d\n",
           (f == 0) ? "PASS" : "FAIL", p, f, fd_delta);
    return (f == 0) ? 0 : 1;
}
