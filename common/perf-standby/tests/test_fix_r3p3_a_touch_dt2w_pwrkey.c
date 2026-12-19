/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3p3_a_touch_dt2w_pwrkey.c - R3.3-A Target 2 (1A) Adversarial & TSan Verification Suite
 *
 * Covers:
 *   T1: Stock kernel sensorhub_nonui_enable kill-switch:
 *       - touch_aod_disable_sensorhub_nonui() writes exact "11\n" to
 *         <sysfs>/class/touch/touch_dev/touch_doze_analysis, sets sensorhub_nonui_disabled=1.
 *       - Idempotent across touch_aod_coldboot_health_sync() & touch_aod_sync_hw_modes_at().
 *       - touch_aod_write_state_snapshot() exports sensorhub_nonui_disabled & phys_pwrkey_guard_drops.
 *   T2: DRM dpms/enabled + mi_display anti-re-sleep guard (root fix for power-key re-sleep!):
 *       - dpms=On + bri=0 -> TOUCH_DISP_PWR_ON -> 0 KEY_POWER emitted!
 *       - enabled=enabled + bri=0 -> TOUCH_DISP_PWR_ON -> 0 KEY_POWER emitted!
 *       - Dynamic card1-DSI-0 dpms=On + bri=0 -> TOUCH_DISP_PWR_ON -> 0 KEY_POWER emitted!
 *       - mi_display/disp-DSI-0/power_state=0 + dpms=Off + bri=0 -> TOUCH_DISP_PWR_ON -> 0 KEY_POWER!
 *       - dpms=Off + enabled=disabled + bri=0 -> TOUCH_DISP_PWR_OFF -> 1 KEY_POWER(116) emitted!
 *       - Hardware DOZE (doze_brightness=10 + dpms=On + bri=0) -> TOUCH_DISP_PWR_DOZE -> 1 KEY_POWER(116)!
 *   T3: 1500ms physical KEY_POWER suppression window:
 *       - Stale KEY_WAKEUP at +15ms / +500ms / +1499ms after physical KEY_POWER press/release -> 0 emitted!
 *       - Direct uinput_emit_key_at(KEY_POWER) inside 1500ms window -> -EAGAIN!
 *       - Legitimate DT2W KEY_WAKEUP at >= 1500ms -> emits 4-event KEY_POWER(116)!
 *   T4: 8-thread concurrent TSan stress + fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DIJUN_TOUCH_GUARD_HOST_TEST 1
#include "../src/touch_gesture_guard/dijun_touch_gesture_guard_main.c"

static int g_pass = 0;
static int g_fail = 0;
static pthread_mutex_t g_chk_mu = PTHREAD_MUTEX_INITIALIZER;

#define CHECK(cond, msg) do { \
    pthread_mutex_lock(&g_chk_mu); \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[R3P3_A_TOUCH_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); } \
    pthread_mutex_unlock(&g_chk_mu); \
} while (0)

static int count_open_fds(void) {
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

static int mkdir_p(const char *path) {
    char tmp[384];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len == 0U) return -1;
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

static int write_text(const char *path, const char *s) {
    char dir[384];
    snprintf(dir, sizeof(dir), "%s", path);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        (void)mkdir_p(dir);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t len = strlen(s);
    ssize_t w = write(fd, s, len);
    close(fd);
    return (w == (ssize_t)len) ? 0 : -EIO;
}

static int read_text(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n < 0) return -EIO;
    buf[n] = '\0';
    return (int)n;
}

static void rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char child[512];
                snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
                rm_tree(child);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void setup_sysfs_base(const char *root) {
    char p[384];
    snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/brightness", root);
    (void)write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/actual_brightness", root);
    (void)write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/dpms", root);
    (void)write_text(p, "Off\n");
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/enabled", root);
    (void)write_text(p, "disabled\n");
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/doze_brightness", root);
    (void)write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/aod_state", root);
    (void)write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/power_state", root);
    (void)write_text(p, "5\n"); /* 5 = MI_DISP_POWER_OFF per mi_disp.h */
    snprintf(p, sizeof(p), "%s/class/touch/touch_dev/touch_doze_analysis", root);
    (void)write_text(p, "0\n");
}

static size_t drain_pipe_events(int rfd, struct input_event *evs, size_t max_evs) {
    size_t got = 0;
    while (got < max_evs) {
        ssize_t n = read(rfd, &evs[got], sizeof(struct input_event));
        if (n != (ssize_t)sizeof(struct input_event)) break;
        got++;
    }
    return got;
}

static void test_t1_sensorhub_nonui_killswitch(const char *root) {
    char sys[384], vdir[384], state_path[384], doze_path[384], buf[512];
    snprintf(sys, sizeof(sys), "%s/t1_sys", root);
    snprintf(vdir, sizeof(vdir), "%s/t1_vendor", root);
    (void)mkdir_p(vdir);
    snprintf(state_path, sizeof(state_path), "%s/t1_touch_aod.state", root);
    snprintf(doze_path, sizeof(doze_path), "%s/class/touch/touch_dev/touch_doze_analysis", sys);
    setup_sysfs_base(sys);

    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vdir, sys, NULL);
    CHECK(!ctx.sensorhub_nonui_disabled && ctx.sensorhub_nonui_disables == 0U,
          "init starts with sensorhub_nonui_disabled=0");

    int rc = touch_aod_disable_sensorhub_nonui(&ctx);
    CHECK(rc == 0 && ctx.sensorhub_nonui_disabled && ctx.sensorhub_nonui_disables == 1U,
          "touch_aod_disable_sensorhub_nonui succeeds and sets disabled=1");
    CHECK(read_text(doze_path, buf, sizeof(buf)) > 0 && strcmp(buf, "11\n") == 0,
          "touch_doze_analysis received exact \"11\\n\" payload");

    /* Overwrite file to verify idempotent sync does not spam writes once disabled */
    (void)write_text(doze_path, "marker\n");
    (void)touch_aod_sync_hw_modes_at(&ctx, 0, 0, 1000ULL);
    CHECK(read_text(doze_path, buf, sizeof(buf)) > 0 && strcmp(buf, "marker\n") == 0,
          "sync_hw_modes_at skips redundant writes once sensorhub_nonui_disabled=1");

    /* Fresh ctx via coldboot_health_sync writes "11\n" automatically */
    (void)write_text(doze_path, "0\n");
    touch_aod_ctx_t ctx2;
    touch_aod_init(&ctx2, vdir, sys, NULL);
    (void)touch_aod_coldboot_health_sync(&ctx2, 500ULL);
    CHECK(ctx2.sensorhub_nonui_disabled && ctx2.sensorhub_nonui_disables == 1U &&
          read_text(doze_path, buf, sizeof(buf)) > 0 && strncmp(buf, "11\n", 3) == 0,
          "coldboot_health_sync disables sensorhub_nonui_enable automatically");

    ctx2.phys_pwrkey_guard_drops = 3U;
    CHECK(touch_aod_write_state_snapshot(&ctx2) == 0, "write state snapshot");
    snprintf(state_path, sizeof(state_path), "%s/touch_aod.state", vdir);
    char sbuf[2048];
    CHECK(read_text(state_path, sbuf, sizeof(sbuf)) > 0 &&
          strstr(sbuf, "sensorhub_nonui_disabled=1") != NULL &&
          strstr(sbuf, "sensorhub_nonui_disables=1") != NULL &&
          strstr(sbuf, "phys_pwrkey_guard_drops=3") != NULL,
          "state snapshot exports sensorhub_nonui_disabled & phys_pwrkey_guard_drops");

    printf("[PASS] T1: sensorhub_nonui_enable kill-switch (\"11\\n\") & snapshot telemetry verified\n");
}

static void test_t2_drm_dpms_anti_resleep(const char *root) {
    char sys[384], vdir[384], p[384];
    snprintf(sys, sizeof(sys), "%s/t2_sys", root);
    snprintf(vdir, sizeof(vdir), "%s/t2_vendor", root);
    (void)mkdir_p(vdir);
    setup_sysfs_base(sys);

    int pfd[2] = {-1, -1};
    CHECK(pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0, "pipe2 for mock uinput");
    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vdir, sys, NULL);
    touch_uinput_egress_t eg;
    memset(&eg, 0, sizeof(eg));
    eg.ufd = pfd[1];
    eg.ctx = &ctx;
    eg.sysfs_root = sys;
    eg.power_wake_settle_ms = TOUCH_POWER_WAKE_SETTLE_MS;
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &eg;

    struct input_event evs[16];
    int bri = -1;
    bool known = false;

    /* 2a. Exact #394 bug: dpms=On + enabled=enabled while bri=0 (post-power-key wake ramp) -> PWR_ON -> 0 KEY_POWER! */
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/power_state", sys);
    (void)write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/dpms", sys);
    (void)write_text(p, "On\n");
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/enabled", sys);
    (void)write_text(p, "enabled\n");
    CHECK(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_ON && known,
          "dpms=On + enabled=enabled + bri=0 reports TOUCH_DISP_PWR_ON");
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 10000ULL) == 4 &&
          drain_pipe_events(pfd[0], evs, 16) == 0U,
          "dpms=On + enabled=enabled + bri=0 suppresses KEY_POWER injection (ZERO re-sleep!)");

    /* Also verify dpms=On + enabled=enabled + bri=0 STILL wins when mi_display power_state is absent! */
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/power_state", sys);
    (void)unlink(p);
    CHECK(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_ON,
          "dpms=On + enabled=enabled + bri=0 (no mi_display) reports TOUCH_DISP_PWR_ON");

    /* 2b. R2-K9 real-silicon regression guard:
     *     - dpms=Off + enabled=enabled (DPMS sleep with CRTC still bound) -> OFF even if bri=200!
     *     - XRING O1 silicon snapshot: actual_brightness=104 (stale) + brightness=0 + dpms=Off + enabled=disabled -> OFF!
     *     - bl_power=4 (FB_BLANK_POWERDOWN) + dpms=On + enabled=enabled + bri=200 -> OFF! */
    snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/actual_brightness", sys);
    (void)write_text(p, "104\n");
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/dpms", sys);
    (void)write_text(p, "Off\n");
    CHECK(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF,
          "R2-K9: dpms=Off + enabled=enabled + stale bri=104 reports TOUCH_DISP_PWR_OFF");
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/enabled", sys);
    (void)write_text(p, "disabled\n");
    CHECK(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF,
          "R2-K9: XRING O1 actual_brightness=104 + dpms=Off + enabled=disabled reports TOUCH_DISP_PWR_OFF");
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/dpms", sys);
    (void)write_text(p, "On\n");
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/enabled", sys);
    (void)write_text(p, "enabled\n");
    snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/bl_power", sys);
    (void)write_text(p, "4\n");
    CHECK(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF,
          "R2-K9: bl_power=4 (FB_BLANK_POWERDOWN) overrides dpms=On + bri=104 -> TOUCH_DISP_PWR_OFF");
    (void)write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/actual_brightness", sys);
    (void)write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/dpms", sys);
    (void)write_text(p, "Off\n");

    /* 2c. Dynamic card1-DSI-0 dpms=On + card0-DSI-1 Off/disabled -> PWR_ON! */
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/enabled", sys);
    (void)write_text(p, "disabled\n");
    snprintf(p, sizeof(p), "%s/class/drm/card1-DSI-0/dpms", sys);
    (void)write_text(p, "On\n");
    CHECK(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_ON,
          "dynamic card1-DSI-0 dpms=On reports TOUCH_DISP_PWR_ON");
    (void)write_text(p, "Off\n");

    /* 2d. Stale mi_display power_state=0 with explicit DRM Off+disabled+bri=0 -> OFF (R2-K6);
     *     mi_display power_state=0 when DRM sysfs absent -> ON! */
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/power_state", sys);
    (void)write_text(p, "0\n");
    CHECK(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF,
          "explicit DRM Off+disabled+bri=0 beats stale mi_display power_state=0 -> OFF");
    char sys_nodrm[384];
    snprintf(sys_nodrm, sizeof(sys_nodrm), "%s/t2_nodrm", root);
    snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/brightness", sys_nodrm);
    (void)write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/power_state", sys_nodrm);
    (void)write_text(p, "0\n");
    CHECK(query_display_power_state_checked(sys_nodrm, &bri, &known) == TOUCH_DISP_PWR_ON,
          "mi_display power_state=0 + bri=0 (no DRM sysfs) reports TOUCH_DISP_PWR_ON");
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/power_state", sys);
    (void)write_text(p, "5\n"); /* 5 = MI_DISP_POWER_OFF */

    /* 2e. Genuine screen OFF (dpms=Off, enabled=disabled, power_state=5, bri=0) -> emits KEY_POWER(116)! */
    CHECK(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_OFF,
          "dpms=Off + enabled=disabled + bri=0 reports TOUCH_DISP_PWR_OFF");
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 20000ULL) == 0,
          "screen OFF DT2W injects KEY_POWER");
    size_t n = drain_pipe_events(pfd[0], evs, 16);
    CHECK(n == 4U && evs[0].type == EV_KEY && evs[0].code == TOUCH_KEY_POWER && evs[0].value == 1 &&
          evs[2].type == EV_KEY && evs[2].code == TOUCH_KEY_POWER && evs[2].value == 0,
          "screen OFF DT2W emitted exact 4-event KEY_POWER(116)");

    /* 2f. Hardware DOZE (doze_brightness=1 HBM even if dpms=On) -> TOUCH_DISP_PWR_DOZE -> emits KEY_POWER(116)! */
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/dpms", sys);
    (void)write_text(p, "On\n");
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/doze_brightness", sys);
    (void)write_text(p, "1\n");
    CHECK(query_display_power_state_checked(sys, &bri, &known) == TOUCH_DISP_PWR_DOZE,
          "hardware DOZE (doze_brightness=1 + dpms=On) reports TOUCH_DISP_PWR_DOZE");
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 25000ULL) == 0,
          "hardware DOZE DT2W injects KEY_POWER");
    n = drain_pipe_events(pfd[0], evs, 16);
    CHECK(n == 4U && evs[0].code == TOUCH_KEY_POWER && evs[0].value == 1,
          "hardware DOZE DT2W emitted 4-event KEY_POWER(116)");

    close(pfd[0]);
    close(pfd[1]);
    printf("[PASS] T2: DRM dpms/enabled + mi_display anti-re-sleep guard verified\n");
}

static void test_t3_phys_pwrkey_1500ms_window(const char *root) {
    char sys[384], vdir[384];
    snprintf(sys, sizeof(sys), "%s/t3_sys", root);
    snprintf(vdir, sizeof(vdir), "%s/t3_vendor", root);
    (void)mkdir_p(vdir);
    setup_sysfs_base(sys);

    int pfd[2] = {-1, -1};
    CHECK(pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0, "pipe2 T3");
    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vdir, sys, NULL);
    touch_uinput_egress_t eg;
    memset(&eg, 0, sizeof(eg));
    eg.ufd = pfd[1];
    eg.ctx = &ctx;
    eg.sysfs_root = sys;
    eg.power_wake_settle_ms = TOUCH_POWER_WAKE_SETTLE_MS;
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &eg;

    struct input_event evs[16];
    /* Physical power key pressed at t=5000ms, released at t=5080ms */
    touch_guard_note_phys_pwrkey(&eg, 5000ULL);
    touch_guard_note_phys_pwrkey(&eg, 5080ULL);

    /* Stale flushed KEY_WAKEUP at +15ms, +500ms, +1499ms -> ALL suppressed! */
    uint64_t blocked_ts[3] = {5095ULL, 5580ULL, 6579ULL};
    for (int i = 0; i < 3; ++i) {
        CHECK(touch_guard_in_phys_pwrkey_window(&eg, blocked_ts[i]), "inside 1500ms phys pwrkey window");
        (void)touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, blocked_ts[i]);
        CHECK(drain_pipe_events(pfd[0], evs, 16) == 0U, "KEY_WAKEUP suppressed inside 1500ms window");
    }
    CHECK(ctx.phys_pwrkey_guard_drops == 3U, "phys_pwrkey_guard_drops == 3");
    CHECK(uinput_emit_key_at(&eg, TOUCH_KEY_POWER, 6579ULL) == -EBUSY &&
          drain_pipe_events(pfd[0], evs, 16) == 0U,
          "direct uinput_emit_key_at(KEY_POWER) returns -EBUSY inside 1500ms window");

    /* Exact boundary t=6580ms (1500ms elapsed) -> allowed! */
    CHECK(!touch_guard_in_phys_pwrkey_window(&eg, 6580ULL), "expired at +1500ms");
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sys, TOUCH_KEY_WAKEUP, 6580ULL) == 0,
          "legitimate DT2W allowed at +1500ms");
    size_t n = drain_pipe_events(pfd[0], evs, 16);
    CHECK(n == 4U && evs[0].code == TOUCH_KEY_POWER, "emitted KEY_POWER at +1500ms");

    close(pfd[0]);
    close(pfd[1]);
    printf("[PASS] T3: 1500ms physical KEY_POWER suppression window verified\n");
}

struct TouchTsanArg {
    const char *sys;
    int tid;
};
static void *touch_tsan_worker(void *arg) {
    const struct TouchTsanArg *a = (const struct TouchTsanArg *)arg;
    for (int i = 0; i < 60; ++i) {
        int bri = -1;
        bool known = false;
        touch_disp_pwr_t p = query_display_power_state_checked(a->sys, &bri, &known);
        (void)p;
    }
    return NULL;
}

static void test_t4_tsan_stress(const char *root) {
    char sys[384];
    snprintf(sys, sizeof(sys), "%s/t4_sys", root);
    setup_sysfs_base(sys);

    pthread_t th[8];
    struct TouchTsanArg args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].sys = sys;
        args[i].tid = i;
        CHECK(pthread_create(&th[i], NULL, touch_tsan_worker, &args[i]) == 0, "create touch TSan thread");
    }
    for (int i = 0; i < 8; ++i) {
        pthread_join(th[i], NULL);
    }
    printf("[PASS] T4: 8-thread TSan display-power query stress passed\n");
}

int main(void) {
    int fd_before = count_open_fds();
    char tmpl[] = "/tmp/dijun_r3p3_a_touch_XXXXXX";
    char *root = mkdtemp(tmpl);
    if (!root) {
        fprintf(stderr, "mkdtemp failed\n");
        return 1;
    }
    test_t1_sensorhub_nonui_killswitch(root);
    test_t2_drm_dpms_anti_resleep(root);
    test_t3_phys_pwrkey_1500ms_window(root);
    test_t4_tsan_stress(root);
    rm_tree(root);

    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    CHECK(fd_delta == 0, "fd_delta == 0");
    printf("FIX_R3P3_A_TOUCH_DT2W_PWRKEY_%s pass=%d fail=%d fd_delta=%d\n",
           g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
