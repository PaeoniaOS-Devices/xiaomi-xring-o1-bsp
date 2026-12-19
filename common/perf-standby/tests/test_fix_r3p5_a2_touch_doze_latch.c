/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p5_a2_touch_doze_latch.c - R3.5 Track A2 5-Mode Adversarial Verification Suite
 *
 * Verifies single-source-of-truth display power classification in dijun_touch_gesture_guard
 * against XRING O1 (o2s) permanently latched /sys/class/mi_display/disp-DSI-0/doze_brightness=2:
 *   T1: Priority matrix (lit screen + latched doze_brightness=1|2 across full brightness range
 *       & wake ramp -> ALWAYS TOUCH_DISP_PWR_ON; true screen-OFF incl. stale bri=104 & mid-modeset
 *       dpms=Off -> TOUCH_DISP_PWR_OFF; bl_power=4 -> OFF; true hardware AOD via dpms=Suspend/Standby,
 *       dpms=On+enabled=disabled+doze_brightness, or explicit aod_state/power_state -> DOZE;
 *       Fail-Closed when DRM+backlight missing even if latched doze_brightness=2 exists).
 *   T2: Multi-connector DRM boundaries (dynamic card1-DSI-0, active+suspend, off+suspend,
 *       external DP-1 ignored, multi-connector explicit_off vs dpms=On+disabled).
 *   T3: End-to-end DT2W KEY_POWER(116) gating:
 *       - Lit screen + latched doze_brightness=2 (10x KEY_WAKEUP + direct uinput_emit_key_at) -> 0 bytes!
 *       - Wake ramp & Fail-Closed partial sysfs -> 0 bytes!
 *       - True screen-OFF (with stale bri=104 + latched doze=2) -> exact 4-event KEY_POWER(116)!
 *       - True hardware AOD (Suspend / Standby / dpms=On+disabled) -> exact 4-event KEY_POWER(116)!
 *       - 1500ms physical KEY_POWER suppression window preserved with latched doze=2!
 *   T4: 8-thread TSan concurrency stress + warmup + global fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DIJUN_TOUCH_GUARD_HOST_TEST 1
#include "../src/touch_gesture_guard/dijun_touch_gesture_guard_main.c"

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK_A2(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add_explicit(&g_pass, 1, memory_order_relaxed); \
    } else { \
        atomic_fetch_add_explicit(&g_fail, 1, memory_order_relaxed); \
        fprintf(stderr, "[R3P5_A2_TOUCH_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static int count_open_fds_a2(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') n++;
    }
    closedir(d);
    return n;
}

static void *warmup_thread_a2(void *arg) {
    (void)arg;
    return NULL;
}

static int mkdir_p_a2(const char *path) {
    char tmp[384];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp)) return -1;
    size_t len = (size_t)n;
    if (tmp[len - 1U] == '/') tmp[len - 1U] = '\0';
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

static int write_text_a2(const char *path, const char *s) {
    char dir[384];
    int n = snprintf(dir, sizeof(dir), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(dir)) return -EINVAL;
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        (void)mkdir_p_a2(dir);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t len = strlen(s);
    ssize_t w = (len > 0U) ? write(fd, s, len) : 0;
    close(fd);
    return (w == (ssize_t)len) ? 0 : -EIO;
}

static void rm_tree_a2(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char child[512];
                int cn = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
                if (cn > 0 && (size_t)cn < sizeof(child)) {
                    rm_tree_a2(child);
                }
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

/* Real XRING O1 o2s sysfs layout: NO aod_state, NO power_state, latched doze_brightness=2 */
static void setup_o2s_sysfs_a2(const char *sys,
                               const char *dpms,
                               const char *enabled,
                               const char *actual_bri,
                               const char *req_bri,
                               const char *bl_power,
                               const char *doze_bl) {
    char p[448];
    rm_tree_a2(sys);
    if (dpms) {
        snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/dpms", sys);
        (void)write_text_a2(p, dpms);
    }
    if (enabled) {
        snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/enabled", sys);
        (void)write_text_a2(p, enabled);
    }
    if (actual_bri) {
        snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/actual_brightness", sys);
        (void)write_text_a2(p, actual_bri);
    }
    if (req_bri) {
        snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/brightness", sys);
        (void)write_text_a2(p, req_bri);
    }
    if (bl_power) {
        snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/bl_power", sys);
        (void)write_text_a2(p, bl_power);
    }
    if (doze_bl) {
        snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/doze_brightness", sys);
        (void)write_text_a2(p, doze_bl);
    }
}

static size_t drain_pipe_a2(int rfd, struct input_event *evs, size_t max_evs) {
    size_t got = 0U;
    while (got < max_evs) {
        ssize_t n = read(rfd, &evs[got], sizeof(struct input_event));
        if (n != (ssize_t)sizeof(struct input_event)) break;
        got++;
    }
    return got;
}

static void verify_keypower_4ev_a2(int rfd, const char *label) {
    struct input_event evs[16];
    memset(evs, 0, sizeof(evs));
    size_t n = drain_pipe_a2(rfd, evs, 16U);
    CHECK_A2(n == 4U &&
             evs[0].type == EV_KEY && evs[0].code == TOUCH_KEY_POWER && evs[0].value == 1 &&
             evs[1].type == EV_SYN && evs[1].code == SYN_REPORT && evs[1].value == 0 &&
             evs[2].type == EV_KEY && evs[2].code == TOUCH_KEY_POWER && evs[2].value == 0 &&
             evs[3].type == EV_SYN && evs[3].code == SYN_REPORT && evs[3].value == 0,
             label);
}

static void test_t1_o2s_display_power_priority_matrix(const char *root) {
    char sys[320], p[448];
    snprintf(sys, sizeof(sys), "%s/t1_sys", root);
    int bri = -1;
    bool known = false;

    /* T1a: Lit screen on o2s silicon with permanently latched doze_brightness=1|2 across ALL
     * brightness levels (1..16383) -> ALWAYS TOUCH_DISP_PWR_ON, known=true, screen_on=1! */
    const char *bris[] = {"1\n", "5\n", "35\n", "94\n", "120\n", "327\n", "328\n", "1200\n", "16383\n"};
    const char *dozes[] = {"1\n", "2\n"};
    for (size_t d = 0; d < 2U; ++d) {
        for (size_t i = 0; i < sizeof(bris) / sizeof(bris[0]); ++i) {
            setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", bris[i], bris[i], "0\n", dozes[d]);
            touch_disp_pwr_t pwr = query_display_power_state_checked(sys, &bri, &known);
            CHECK_A2(pwr == TOUCH_DISP_PWR_ON && known && bri > 0 && query_screen_on_pwr_on(sys, NULL) == 1U,
                     "T1a: lit screen + latched o2s doze_brightness=1|2 MUST be TOUCH_DISP_PWR_ON");
        }
    }

    /* T1a-ramp/fade: Ramping (actual=0, req=120) & fading (actual=35, req=0) + latched doze=2 -> ON */
    setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", "0\n", "120\n", "0\n", "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_ON && known && bri == 120,
             "T1a: ramping panel + latched doze=2 -> ON");
    setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", "35\n", "0\n", "0\n", "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_ON && known && bri == 35,
             "T1a: fading panel + latched doze=2 -> ON");

    /* T1b: Post-power-key wake ramp: dpms=On + enabled=enabled + bl_power=0 + bri=0 + latched doze=2 -> ON */
    setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", "0\n", "0\n", "0\n", "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_ON && known && bri == 0,
             "T1b: wake ramp dpms=On + enabled=enabled + bri=0 + latched doze=2 -> ON");

    /* T1c: True screen-OFF on o2s (including R2-K9 stale bri=104 & R2-K4 mid-modeset dpms=Off+enabled) -> OFF */
    setup_o2s_sysfs_a2(sys, "Off\n", "disabled\n", "0\n", "0\n", "0\n", "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF && known &&
             query_screen_on_pwr_on(sys, NULL) == 0U,
             "T1c: dpms=Off + enabled=disabled + bri=0 + latched doze=2 -> OFF");
    setup_o2s_sysfs_a2(sys, "Off\n", "disabled\n", "104\n", "0\n", "0\n", "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF && known,
             "T1c (R2-K9): dpms=Off + enabled=disabled + stale bri=104 + latched doze=2 -> OFF");
    setup_o2s_sysfs_a2(sys, "Off\n", "enabled\n", "104\n", "0\n", "0\n", "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF && known,
             "T1c (R2-K4): mid-modeset dpms=Off + enabled=enabled + stale bri=104 + latched doze=2 -> OFF");

    /* T1d: bl_power=4 (FB_BLANK_POWERDOWN) overrides dpms=On + enabled=enabled + bri=120 + doze=2 -> OFF */
    setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", "120\n", "120\n", "4\n", "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF && known,
             "T1d (R2-K9): bl_power=4 overrides dpms=On + bri=120 + doze=2 -> OFF");

    /* T1e: True Hardware AOD via DRM dpms=Suspend / Standby -> DOZE (screen_on=0) */
    setup_o2s_sysfs_a2(sys, "Suspend\n", "enabled\n", "35\n", "35\n", "0\n", "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_DOZE && known &&
             query_screen_on_pwr_on(sys, NULL) == 0U,
             "T1e: dpms=Suspend + enabled=enabled + bri=35 + doze=2 -> DOZE");
    setup_o2s_sysfs_a2(sys, "Standby\n", "disabled\n", "0\n", "0\n", "0\n", "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_DOZE && known,
             "T1e: dpms=Standby + enabled=disabled + bri=0 + doze=2 -> DOZE");
    setup_o2s_sysfs_a2(sys, "Standby\n", "enabled\n", "35\n", "35\n", "0\n", "0\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_DOZE && known,
             "T1e: dpms=Standby + enabled=enabled + doze=0 -> DOZE");

    /* T1f: Non-ON connector (dpms=On + enabled=disabled) + doze_brightness>0 at bri<=327 -> DOZE, bri>327 -> OFF */
    setup_o2s_sysfs_a2(sys, "On\n", "disabled\n", "0\n", "0\n", "0\n", "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_DOZE && known,
             "T1f: dpms=On + enabled=disabled + bri=0 + doze=2 -> DOZE");
    setup_o2s_sysfs_a2(sys, "On\n", "disabled\n", "327\n", "327\n", "0\n", "1\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_DOZE && known,
             "T1f: dpms=On + enabled=disabled + bri=327 + doze=1 -> DOZE");
    setup_o2s_sysfs_a2(sys, "On\n", "disabled\n", "1200\n", "1200\n", "0\n", "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF && known,
             "T1f: dpms=On + enabled=disabled + stale bri=1200 + doze=2 -> OFF");

    /* T1g: Explicit non-latched aod_state / power_state + bright-screen guard */
    setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", "35\n", "35\n", "0\n", "0\n");
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/aod_state", sys);
    (void)write_text_a2(p, "1\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_DOZE && known,
             "T1g: explicit aod_state=1 + bri=35 -> DOZE");
    snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/actual_brightness", sys);
    (void)write_text_a2(p, "1200\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_ON && known,
             "T1g: bright screen (dpms=On + bri=1200) beats stale aod_state=1 -> ON");
    setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", "327\n", "327\n", "0\n", "2\n");
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/power_state", sys);
    (void)write_text_a2(p, "off\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF && known,
             "T1g: explicit mi_display power_state=off beats latched doze=2 -> OFF");
    /* R2-K1: explicit mi_display power_state=1/2 (LP1/LP2) stays symmetric with power_state=off even at bri=4095 */
    setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", "4095\n", "4095\n", "0\n", "0\n");
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/power_state", sys);
    (void)write_text_a2(p, "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_DOZE && known,
             "T1g (R2-K1): explicit mi_display power_state=2 (LP2) reports DOZE even at bri=4095");

    /* T1h: No-DRM fallback + Fail-Closed when ONLY latched doze_brightness=2 or garbage sysfs exists (R2-K2) */
    setup_o2s_sysfs_a2(sys, NULL, NULL, "120\n", "120\n", NULL, "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_ON && known,
             "T1h: no-DRM fallback bri=120 beats latched doze_brightness=2 -> ON");
    setup_o2s_sysfs_a2(sys, NULL, NULL, "0\n", "0\n", NULL, "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_DOZE && known,
             "T1h: no-DRM fallback bri=0 + doze_brightness=2 -> DOZE");
    setup_o2s_sysfs_a2(sys, NULL, NULL, NULL, NULL, NULL, "2\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF && !known,
             "T1h: ONLY latched doze_brightness=2 (no DRM, no BL) -> state_known=false (Fail-Closed!)");
    setup_o2s_sysfs_a2(sys, "garbage\n", "invalid\n", NULL, NULL, NULL, "2\n");
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/aod_state", sys);
    (void)write_text_a2(p, "bogus\n");
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/power_state", sys);
    (void)write_text_a2(p, "unknown\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF && !known,
             "T1h (R2-K2): unrecognized garbage tokens + latched doze=2 -> state_known=false (Fail-Closed!)");
    CHECK_A2(query_display_power_state_checked(NULL, &bri, &known) == TOUCH_DISP_PWR_OFF && !known,
             "T1h: NULL sysfs -> state_known=false (Fail-Closed!)");

    printf("[PASS] T1: o2s single-source display power priority matrix verified\n");
}

static void test_t2_multi_connector_drm_boundaries(const char *root) {
    char sys[320], p[448];
    snprintf(sys, sizeof(sys), "%s/t2_sys", root);
    int bri = -1;
    bool known = false;

    /* T2a: card0-DSI-1 Off+disabled + dynamic card1-DSI-0 dpms=On + latched doze=2 -> ON */
    setup_o2s_sysfs_a2(sys, "Off\n", "disabled\n", "120\n", "120\n", "0\n", "2\n");
    snprintf(p, sizeof(p), "%s/class/drm/card1-DSI-0/dpms", sys);
    (void)write_text_a2(p, "On\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_ON && known,
             "T2a: active card1-DSI-0 dpms=On beats card0 Off + latched doze=2 -> ON");

    /* T2b: card0-DSI-1 On+enabled + card1-DSI-0 Suspend+enabled + latched doze=2 -> ON */
    setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", "120\n", "120\n", "0\n", "2\n");
    snprintf(p, sizeof(p), "%s/class/drm/card1-DSI-0/dpms", sys);
    (void)write_text_a2(p, "Suspend\n");
    snprintf(p, sizeof(p), "%s/class/drm/card1-DSI-0/enabled", sys);
    (void)write_text_a2(p, "enabled\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_ON && known,
             "T2b: active card0-DSI-1 On+enabled beats secondary card1 Suspend + doze=2 -> ON");

    /* T2c: card0-DSI-1 Off+disabled + card1-DSI-0 Suspend+enabled + bri=35 + doze=2 -> DOZE */
    setup_o2s_sysfs_a2(sys, "Off\n", "disabled\n", "35\n", "35\n", "0\n", "2\n");
    snprintf(p, sizeof(p), "%s/class/drm/card1-DSI-0/dpms", sys);
    (void)write_text_a2(p, "Suspend\n");
    snprintf(p, sizeof(p), "%s/class/drm/card1-DSI-0/enabled", sys);
    (void)write_text_a2(p, "enabled\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_DOZE && known,
             "T2c: card0 Off + card1 Suspend -> DOZE");

    /* T2d: Both card0-DSI-1 & card1-DSI-0 Off+disabled + stale bri=104 + latched doze=2 -> OFF */
    setup_o2s_sysfs_a2(sys, "Off\n", "disabled\n", "104\n", "0\n", "0\n", "2\n");
    snprintf(p, sizeof(p), "%s/class/drm/card1-DSI-0/dpms", sys);
    (void)write_text_a2(p, "Off\n");
    snprintf(p, sizeof(p), "%s/class/drm/card1-DSI-0/enabled", sys);
    (void)write_text_a2(p, "disabled\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF && known,
             "T2d: both DSI connectors Off+disabled + stale bri=104 + doze=2 -> OFF");

    /* T2e: External DP-1 connector On+enabled MUST NOT mask phone DSI Off+disabled! */
    setup_o2s_sysfs_a2(sys, "Off\n", "disabled\n", "0\n", "0\n", "0\n", "2\n");
    snprintf(p, sizeof(p), "%s/class/drm/card0-DP-1/dpms", sys);
    (void)write_text_a2(p, "On\n");
    snprintf(p, sizeof(p), "%s/class/drm/card0-DP-1/enabled", sys);
    (void)write_text_a2(p, "enabled\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF && known,
             "T2e: external card0-DP-1 On is ignored; phone DSI Off stays OFF for DT2W");

    /* T2f: card0-DSI-1 On+disabled + card1-DSI-0 Off+disabled + bri=0 + doze=1 -> DOZE */
    setup_o2s_sysfs_a2(sys, "On\n", "disabled\n", "0\n", "0\n", "0\n", "1\n");
    snprintf(p, sizeof(p), "%s/class/drm/card1-DSI-0/dpms", sys);
    (void)write_text_a2(p, "Off\n");
    snprintf(p, sizeof(p), "%s/class/drm/card1-DSI-0/enabled", sys);
    (void)write_text_a2(p, "disabled\n");
    CHECK_A2(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_DOZE && known,
             "T2f: card0 On+disabled + card1 Off+disabled + bri=0 + doze=1 -> DOZE");

    printf("[PASS] T2: multi-connector DRM boundaries verified\n");
}

static void test_t3_e2e_dt2w_gating_and_wakeup(const char *root) {
    char sys[320], vdir[320];
    snprintf(sys, sizeof(sys), "%s/t3_sys", root);
    snprintf(vdir, sizeof(vdir), "%s/t3_vendor", root);
    CHECK_A2(mkdir_p_a2(vdir) == 0, "T3 mkdir vendor_dir");

    int pfd[2] = {-1, -1};
    CHECK_A2(pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0, "T3 pipe2 mock uinput");

    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vdir, sys, NULL);
    touch_uinput_egress_t eg;
    memset(&eg, 0, sizeof(eg));
    eg.ufd = pfd[1];
    eg.ctx = &ctx;
    eg.sysfs_root = sys;
    eg.power_wake_settle_ms = TOUCH_POWER_WAKE_SETTLE_MS;
    eg.phys_pwrkey_guard_ms = TOUCH_PHYS_PWRKEY_GUARD_MS;
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &eg;

    struct input_event evs[16];

    /* T3a: Lit screen + permanently latched o2s doze_brightness=2:
     * 10x KEY_WAKEUP events + direct uinput_emit_key_at(KEY_POWER) -> ZERO bytes written! */
    setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", "120\n", "120\n", "0\n", "2\n");
    for (int i = 0; i < 10; ++i) {
        ctx.disp_state = AOD_DISP_SCREEN_OFF; /* Even if stale local cache thought OFF */
        uint64_t ts = 10000ULL + (uint64_t)i * 2000ULL;
        CHECK_A2(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, ts) == 4 &&
                 ctx.disp_state == AOD_DISP_SCREEN_ON &&
                 drain_pipe_a2(pfd[0], evs, 16U) == 0U,
                 "T3a: lit screen + latched doze_brightness=2 suppresses KEY_POWER (0 bytes!)");
        CHECK_A2(uinput_emit_key_at(&eg, TOUCH_KEY_POWER, ts + 500ULL) == -EBUSY &&
                 drain_pipe_a2(pfd[0], evs, 16U) == 0U,
                 "T3a: direct uinput_emit_key_at(KEY_POWER) returns -EBUSY on lit screen + doze=2");
    }
    CHECK_A2(ctx.dt2w_wakeups == 0ULL && ctx.power_on_guard_drops == 20ULL,
             "T3a: dt2w_wakeups==0 and power_on_guard_drops==20 after 10x lit-screen probes");

    /* T3b: Wake ramp (dpms=On + enabled=enabled + bri=0 + latched doze=2) -> ZERO bytes! */
    setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", "0\n", "0\n", "0\n", "2\n");
    CHECK_A2(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 35000ULL) == 4 &&
             drain_pipe_a2(pfd[0], evs, 16U) == 0U,
             "T3b: wake ramp + latched doze=2 suppresses KEY_POWER");

    /* T3c: Fail-Closed partial/corrupted sysfs with ONLY latched doze_brightness=2 -> ZERO bytes! */
    setup_o2s_sysfs_a2(sys, NULL, NULL, NULL, NULL, NULL, "2\n");
    CHECK_A2(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 40000ULL) == 4 &&
             uinput_emit_key_at(&eg, TOUCH_KEY_POWER, 40500ULL) == -EBUSY &&
             drain_pipe_a2(pfd[0], evs, 16U) == 0U,
             "T3c: partial sysfs with ONLY latched doze=2 fails closed (0 bytes!)");
    setup_o2s_sysfs_a2(sys, "garbage\n", "invalid\n", NULL, NULL, NULL, "2\n");
    CHECK_A2(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 42000ULL) == 4 &&
             uinput_emit_key_at(&eg, TOUCH_KEY_POWER, 42500ULL) == -EBUSY &&
             drain_pipe_a2(pfd[0], evs, 16U) == 0U,
             "T3c (R2-K2): corrupted DRM tokens + latched doze=2 fails closed (0 bytes!)");

    /* T3c-sync (R2-K5): query_screen_on_pwr_on() reports 1U on lit screen + latched doze=2 so
     * touch_aod_update_environment() restores AOD_DISP_SCREEN_ON for DATA_MODE_62 & touch boost */
    setup_o2s_sysfs_a2(sys, "On\n", "enabled\n", "94\n", "94\n", "0\n", "2\n");
    ctx.disp_state = AOD_DISP_SCREEN_OFF;
    int bri_sync = 0;
    uint8_t scr_sync = query_screen_on_pwr_on(sys, &bri_sync);
    touch_aod_update_environment(&ctx, 0U, 100.0f, scr_sync, 0U);
    CHECK_A2(scr_sync == 1U && bri_sync == 94 && ctx.disp_state == AOD_DISP_SCREEN_ON,
             "T3c (R2-K5): lit screen + latched doze=2 heals disp_state=AOD_DISP_SCREEN_ON");

    /* T3d: True Screen-OFF (dpms=Off + enabled=disabled + stale bri=104 + latched doze=2) -> WAKES! */
    setup_o2s_sysfs_a2(sys, "Off\n", "disabled\n", "104\n", "0\n", "0\n", "2\n");
    CHECK_A2(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 50000ULL) == 0 &&
             ctx.dt2w_wakeups == 1ULL,
             "T3d: true screen-OFF (stale bri=104 + latched doze=2) DT2W wakes screen");
    verify_keypower_4ev_a2(pfd[0], "T3d: true screen-OFF emitted exact 4-event KEY_POWER(116)");

    /* T3e: True Hardware AOD (dpms=Suspend + enabled=enabled + bri=35 + latched doze=2) -> WAKES! */
    setup_o2s_sysfs_a2(sys, "Suspend\n", "enabled\n", "35\n", "35\n", "0\n", "2\n");
    CHECK_A2(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 55000ULL) == 0 &&
             ctx.dt2w_wakeups == 2ULL,
             "T3e: true hardware AOD (dpms=Suspend) DT2W wakes screen");
    verify_keypower_4ev_a2(pfd[0], "T3e: true hardware AOD Suspend emitted exact 4-event KEY_POWER(116)");

    /* T3f: True Hardware AOD (dpms=Standby + enabled=disabled + bri=0 + doze=2) -> WAKES! */
    setup_o2s_sysfs_a2(sys, "Standby\n", "disabled\n", "0\n", "0\n", "0\n", "2\n");
    CHECK_A2(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 60000ULL) == 0 &&
             ctx.dt2w_wakeups == 3ULL,
             "T3f: true hardware AOD (dpms=Standby) DT2W wakes screen");
    verify_keypower_4ev_a2(pfd[0], "T3f: true hardware AOD Standby emitted exact 4-event KEY_POWER(116)");

    /* T3g: Non-ON connector (dpms=On + enabled=disabled + bri=0 + doze=2) -> WAKES! */
    setup_o2s_sysfs_a2(sys, "On\n", "disabled\n", "0\n", "0\n", "0\n", "2\n");
    CHECK_A2(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 65000ULL) == 0 &&
             ctx.dt2w_wakeups == 4ULL,
             "T3g: non-ON connector AOD (dpms=On + enabled=disabled + doze=2) DT2W wakes screen");
    verify_keypower_4ev_a2(pfd[0], "T3g: non-ON connector AOD emitted exact 4-event KEY_POWER(116)");

    /* T3h: 1500ms physical KEY_POWER guard still suppresses delayed KEY_WAKEUP during true OFF/AOD */
    setup_o2s_sysfs_a2(sys, "Off\n", "disabled\n", "0\n", "0\n", "0\n", "2\n");
    touch_guard_note_phys_pwrkey(&eg, 70000ULL);
    CHECK_A2(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 71000ULL) == 4 &&
             drain_pipe_a2(pfd[0], evs, 16U) == 0U,
             "T3h: 1500ms physical KEY_POWER window blocks delayed KEY_WAKEUP");
    CHECK_A2(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 71500ULL) == 0 &&
             ctx.dt2w_wakeups == 5ULL,
             "T3h: DT2W allowed again at +1500ms after physical KEY_POWER");
    verify_keypower_4ev_a2(pfd[0], "T3h: post-window DT2W emitted exact 4-event KEY_POWER(116)");

    /* T3i: --version CLI entry exits 0 cleanly */
    char *ver_argv[] = { (char *)"dijun_touch_gesture_guard", (char *)"--version", NULL };
    CHECK_A2(dijun_touch_guard_main(2, ver_argv) == 0, "T3i: --version returns 0");

    close(pfd[0]);
    close(pfd[1]);
    printf("[PASS] T3: E2E DT2W KEY_POWER gating & true OFF/AOD wakeup verified\n");
}

typedef struct {
    const char *sys_on;
    const char *sys_off;
    const char *sys_aod;
    const char *sys_mc;
} tsan_a2_arg_t;

static void *tsan_a2_worker(void *vp) {
    const tsan_a2_arg_t *a = (const tsan_a2_arg_t *)vp;
    for (int i = 0; i < 100; ++i) {
        int bri = -1;
        bool known = false;
        CHECK_A2(query_display_power_state_checked(a->sys_on, &bri, &known) == TOUCH_DISP_PWR_ON && known,
                 "T4: concurrent lit+doze=2 -> ON");
        CHECK_A2(query_display_power_state_checked(a->sys_off, &bri, &known) == TOUCH_DISP_PWR_OFF && known,
                 "T4: concurrent off+bri104+doze=2 -> OFF");
        CHECK_A2(query_display_power_state_checked(a->sys_aod, &bri, &known) == TOUCH_DISP_PWR_DOZE && known,
                 "T4: concurrent aod suspend+doze=2 -> DOZE");
        CHECK_A2(query_display_power_state_checked(a->sys_mc, &bri, &known) == TOUCH_DISP_PWR_ON && known,
                 "T4: concurrent multi-connector card1 On -> ON");
    }
    return NULL;
}

static void test_t4_tsan_concurrency_stress(const char *root) {
    char s_on[320], s_off[320], s_aod[320], s_mc[320], p[448];
    snprintf(s_on, sizeof(s_on), "%s/t4_on", root);
    snprintf(s_off, sizeof(s_off), "%s/t4_off", root);
    snprintf(s_aod, sizeof(s_aod), "%s/t4_aod", root);
    snprintf(s_mc, sizeof(s_mc), "%s/t4_mc", root);

    setup_o2s_sysfs_a2(s_on, "On\n", "enabled\n", "120\n", "120\n", "0\n", "2\n");
    setup_o2s_sysfs_a2(s_off, "Off\n", "disabled\n", "104\n", "0\n", "0\n", "2\n");
    setup_o2s_sysfs_a2(s_aod, "Suspend\n", "enabled\n", "35\n", "35\n", "0\n", "2\n");
    setup_o2s_sysfs_a2(s_mc, "Off\n", "disabled\n", "120\n", "120\n", "0\n", "2\n");
    snprintf(p, sizeof(p), "%s/class/drm/card1-DSI-0/dpms", s_mc);
    (void)write_text_a2(p, "On\n");

    tsan_a2_arg_t arg = { s_on, s_off, s_aod, s_mc };
    pthread_t th[8];
    for (int i = 0; i < 8; ++i) {
        CHECK_A2(pthread_create(&th[i], NULL, tsan_a2_worker, &arg) == 0, "T4: pthread_create");
    }
    for (int i = 0; i < 8; ++i) {
        pthread_join(th[i], NULL);
    }
    printf("[PASS] T4: 8-thread TSan concurrency stress (3200 checks) passed\n");
}

int main(void) {
    /* TSan lazy-allocates an internal FD on first pthread_create; warm up before fd_before! */
    pthread_t warm;
    if (pthread_create(&warm, NULL, warmup_thread_a2, NULL) == 0) {
        pthread_join(warm, NULL);
    }
    int fd_before = count_open_fds_a2();

    char tmpl[] = "/tmp/dijun_r3p5_a2_touch_XXXXXX";
    char *root = mkdtemp(tmpl);
    if (!root) {
        fprintf(stderr, "mkdtemp failed: %s\n", strerror(errno));
        return 1;
    }

    test_t1_o2s_display_power_priority_matrix(root);
    test_t2_multi_connector_drm_boundaries(root);
    test_t3_e2e_dt2w_gating_and_wakeup(root);
    test_t4_tsan_concurrency_stress(root);

    rm_tree_a2(root);

    int fd_after = count_open_fds_a2();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    CHECK_A2(fd_delta == 0, "global fd_delta == 0");

    int pass = atomic_load(&g_pass);
    int fail = atomic_load(&g_fail);
    printf("FIX_R3P5_A2_TOUCH_DOZE_LATCH_%s pass=%d fail=%d fd_delta=%d\n",
           fail == 0 ? "PASS" : "FAIL", pass, fail, fd_delta);
    return (fail == 0) ? 0 : 1;
}
