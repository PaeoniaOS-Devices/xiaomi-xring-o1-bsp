/* SPDX-License-Identifier: Apache-2.0
 * test_r3p2_a_dt2w_keypower.c - R2 Adversarial Verification Suite for R3.2-A Issue 8:
 *   T1: Mock uinput ioctl audit of setup_uinput_wakeup_ex():
 *       UI_SET_EVBIT={EV_KEY, EV_SYN}, UI_SET_KEYBIT={KEY_POWER(116), KEY_SLEEP(142)},
 *       ZERO KEY_WAKEUP(143) registration, version=3, Fail-Closed on every ioctl failure.
 *   T2: End-to-end DT2W injection in Screen-OFF & AOD DOZE states:
 *       exact 4-event press/release sequence [EV_KEY(116,1), SYN_REPORT(0),
 *       EV_KEY(116,0), SYN_REPORT(0)], ZERO KEY_WAKEUP(143), touch_aod.state wakeup_key_code=116.
 *   T3: Anti-accidental-screen-off safety gate:
 *       brightness > 0 (1..16383), ramping panel (actual_brightness=0 & brightness=200),
 *       fading panel (actual_brightness=35 & brightness=0), unreadable/missing sysfs (Fail-Closed),
 *       and direct egress KEY_WAKEUP(143) / unknown keycode -> 0 bytes written!
 *   T4: Debounce (<400ms), 1200ms post-KEY_POWER wake-settle window (plus immediate clear on
 *       PWR_ON observation), and 8/10s sliding-window fuse + 15s lockout.
 *   T5: 8-thread concurrent stress + global fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uinput.h>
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
static pthread_mutex_t g_chk_mtx = PTHREAD_MUTEX_INITIALIZER;

#define CHECK(cond, msg) do { \
    pthread_mutex_lock(&g_chk_mtx); \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
    pthread_mutex_unlock(&g_chk_mtx); \
} while (0)

static int count_open_fds(void) {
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

static int write_text_file(const char *path, const char *s) {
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

static void rm_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char sub[512];
            snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
            rm_tree(sub);
        }
        closedir(d);
    }
    (void)rmdir(path);
}

/* ==================== T1: Mock uinput setup verifier ==================== */
typedef struct {
    int  open_calls;
    int  close_calls;
    int  open_flags;
    char open_path[64];

    unsigned long evbits[16];
    size_t        evbit_cnt;
    unsigned long keybits[16];
    size_t        keybit_cnt;

    int                 setup_calls;
    int                 create_calls;
    struct uinput_setup last_setup;

    int fail_step; /* 0=none, 1=open, 2=evbit, 3=keybit, 4=dev_setup, 5=dev_create */
    int ioctl_seq;
} mock_uinput_t;

static int mock_ui_open(const char *path, int flags, void *user) {
    mock_uinput_t *m = (mock_uinput_t *)user;
    m->open_calls++;
    m->open_flags = flags;
    snprintf(m->open_path, sizeof(m->open_path), "%s", path ? path : "");
    if (m->fail_step == 1) return -1;
    return 777;
}

static int mock_ui_ioctl_ulong(int fd, unsigned long req, unsigned long arg, void *user) {
    mock_uinput_t *m = (mock_uinput_t *)user;
    (void)fd;
    m->ioctl_seq++;
    if (req == (unsigned long)UI_SET_EVBIT) {
        if (m->fail_step == 2) return -1;
        if (m->evbit_cnt < 16U) m->evbits[m->evbit_cnt++] = arg;
        return 0;
    }
    if (req == (unsigned long)UI_SET_KEYBIT) {
        if (m->fail_step == 3) return -1;
        if (m->keybit_cnt < 16U) m->keybits[m->keybit_cnt++] = arg;
        return 0;
    }
    if (req == (unsigned long)UI_DEV_CREATE) {
        if (m->fail_step == 5) return -1;
        m->create_calls++;
        return 0;
    }
    return -1;
}

static int mock_ui_ioctl_ptr(int fd, unsigned long req, void *arg, void *user) {
    mock_uinput_t *m = (mock_uinput_t *)user;
    (void)fd;
    if (req == (unsigned long)UI_DEV_SETUP) {
        if (m->fail_step == 4) return -1;
        m->setup_calls++;
        memcpy(&m->last_setup, arg, sizeof(m->last_setup));
        return 0;
    }
#ifdef UI_GET_SYSNAME
    if (arg) {
        snprintf((char *)arg, 32U, "input8");
        return 6;
    }
#endif
    return 0;
}

static int mock_ui_close(int fd, void *user) {
    mock_uinput_t *m = (mock_uinput_t *)user;
    (void)fd;
    m->close_calls++;
    return 0;
}

static void test_t1_mock_uinput_keybit_audit(void) {
    mock_uinput_t m;
    memset(&m, 0, sizeof(m));
    touch_uinput_setup_ops_t ops = {
        mock_ui_open, mock_ui_ioctl_ulong, mock_ui_ioctl_ptr, mock_ui_close, &m
    };
    char sysname[64] = "";
    int fd = setup_uinput_wakeup_ex(sysname, sizeof(sysname), &ops);
    CHECK(fd == 777, "T1 setup_uinput_wakeup_ex succeeds");
    CHECK(strcmp(m.open_path, "/dev/uinput") == 0 &&
          (m.open_flags & O_NOFOLLOW) != 0 && (m.open_flags & O_CLOEXEC) != 0,
          "T1 opens /dev/uinput with O_NOFOLLOW|O_CLOEXEC");

    bool has_ev_key = false, has_ev_syn = false;
    for (size_t i = 0; i < m.evbit_cnt; ++i) {
        if (m.evbits[i] == EV_KEY) has_ev_key = true;
        if (m.evbits[i] == EV_SYN) has_ev_syn = true;
    }
    CHECK(has_ev_key && has_ev_syn && m.evbit_cnt == 2U, "T1 UI_SET_EVBIT has EV_KEY + EV_SYN");

    bool has_power = false, has_sleep = false, has_wakeup = false;
    for (size_t i = 0; i < m.keybit_cnt; ++i) {
        if (m.keybits[i] == TOUCH_KEY_POWER) has_power = true;
        if (m.keybits[i] == TOUCH_KEY_SLEEP) has_sleep = true;
        if (m.keybits[i] == TOUCH_KEY_WAKEUP) has_wakeup = true;
    }
    CHECK(has_power && has_sleep && !has_wakeup && m.keybit_cnt == 2U,
          "T1 UI_SET_KEYBIT registers KEY_POWER(116)+KEY_SLEEP(142) with ZERO KEY_WAKEUP(143)");
    CHECK(m.setup_calls == 1 && m.create_calls == 1 &&
          m.last_setup.id.bustype == BUS_VIRTUAL &&
          m.last_setup.id.vendor == TOUCH_UINPUT_VENDOR_ID &&
          m.last_setup.id.product == TOUCH_UINPUT_PRODUCT_ID &&
          m.last_setup.id.version == 3 &&
          strcmp(m.last_setup.name, TOUCH_UINPUT_BRIDGE_NAME) == 0,
          "T1 uinput_setup metadata matches dijun_touch_wake_bridge v3");
    CHECK(m.close_calls == 0, "T1 success does not close fd");

    /* Fail-Closed on every single setup step */
    for (int fstep = 1; fstep <= 5; ++fstep) {
        memset(&m, 0, sizeof(m));
        m.fail_step = fstep;
        int rfd = setup_uinput_wakeup_ex(sysname, sizeof(sysname), &ops);
        CHECK(rfd == -1, "T1 Fail-Closed on uinput setup ioctl/open failure");
        CHECK(m.close_calls == (fstep == 1 ? 0 : 1), "T1 closes leaked fd on ioctl error");
    }
    printf("[PASS] T1 mock uinput UI_SET_KEYBIT == KEY_POWER(116) + ZERO KEY_WAKEUP(143)\n");
}

static void setup_sysfs_display(const char *sys_root, const char *actual_bri, const char *req_bri,
                                const char *doze_bri, const char *aod_st, const char *pwr_st,
                                const char *dpms, const char *enabled, const char *bl_pwr) {
    char p[384];
    snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/actual_brightness", sys_root);
    (void)write_text_file(p, actual_bri);
    snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/brightness", sys_root);
    (void)write_text_file(p, req_bri);
    snprintf(p, sizeof(p), "%s/class/backlight/panel0-backlight/bl_power", sys_root);
    (void)write_text_file(p, bl_pwr);
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/doze_brightness", sys_root);
    (void)write_text_file(p, doze_bri);
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/aod_state", sys_root);
    (void)write_text_file(p, aod_st);
    snprintf(p, sizeof(p), "%s/class/mi_display/disp-DSI-0/power_state", sys_root);
    (void)write_text_file(p, pwr_st);
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/dpms", sys_root);
    (void)write_text_file(p, dpms);
    snprintf(p, sizeof(p), "%s/class/drm/card0-DSI-1/enabled", sys_root);
    (void)write_text_file(p, enabled);
}

static void verify_exact_keypower_packet(int rfd, const char *label) {
    struct input_event ev[8];
    memset(ev, 0, sizeof(ev));
    ssize_t n = read(rfd, ev, sizeof(ev));
    CHECK(n == (ssize_t)(4U * sizeof(struct input_event)), label);
    if (n == (ssize_t)(4U * sizeof(struct input_event))) {
        CHECK(ev[0].type == EV_KEY && ev[0].code == TOUCH_KEY_POWER && ev[0].value == 1,
              "packet[0] == EV_KEY KEY_POWER(116) PRESS");
        CHECK(ev[1].type == EV_SYN && ev[1].code == SYN_REPORT && ev[1].value == 0,
              "packet[1] == EV_SYN SYN_REPORT");
        CHECK(ev[2].type == EV_KEY && ev[2].code == TOUCH_KEY_POWER && ev[2].value == 0,
              "packet[2] == EV_KEY KEY_POWER(116) RELEASE");
        CHECK(ev[3].type == EV_SYN && ev[3].code == SYN_REPORT && ev[3].value == 0,
              "packet[3] == EV_SYN SYN_REPORT");
        for (int i = 0; i < 4; ++i) {
            CHECK(ev[i].code != TOUCH_KEY_WAKEUP, "ZERO KEY_WAKEUP(143) emitted");
        }
    }
}

static void test_t2_screen_off_and_aod_doze_dt2w(const char *base_dir) {
    char vdir[256], sdir[256];
    snprintf(vdir, sizeof(vdir), "%s/v2", base_dir);
    snprintf(sdir, sizeof(sdir), "%s/sys2", base_dir);
    CHECK(mkdir_p(vdir) == 0 && mkdir_p(sdir) == 0, "T2 mkdirs");

    int pfd[2];
    CHECK(pipe(pfd) == 0, "T2 pipe");
    (void)fcntl(pfd[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(pfd[1], F_SETFL, O_NONBLOCK);

    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vdir, sdir, "/dev/null");
    touch_uinput_egress_t eg;
    memset(&eg, 0, sizeof(eg));
    eg.ufd = pfd[1];
    eg.ctx = &ctx;
    eg.sysfs_root = sdir;
    eg.power_wake_settle_ms = TOUCH_POWER_WAKE_SETTLE_MS;
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &eg;

    /* 2a. Screen OFF (brightness=0, actual_brightness=0, dpms=Off) */
    setup_sysfs_display(sdir, "0\n", "0\n", "0\n", "0\n", "5\n", "Off\n", "disabled\n", "4\n");
    int rc = touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 10000ULL);
    CHECK(rc == 0 && ctx.dt2w_wakeups == 1ULL && ctx.disp_state == AOD_DISP_SCREEN_ON,
          "T2a screen-OFF DT2W succeeds");
    verify_exact_keypower_packet(pfd[0], "T2a screen-OFF emits exact 4-event KEY_POWER(116)");

    /* 2b. AOD DOZE (doze_brightness=1 HBM, actual_brightness=327) after settle window */
    setup_sysfs_display(sdir, "327\n", "327\n", "1\n", "1\n", "1\n", "On\n", "enabled\n", "0\n");
    rc = touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 12000ULL);
    CHECK(rc == 0 && ctx.dt2w_wakeups == 2ULL, "T2b AOD DOZE HBM DT2W succeeds");
    verify_exact_keypower_packet(pfd[0], "T2b AOD DOZE HBM emits exact 4-event KEY_POWER(116)");

    /* 2c. AOD DOZE (doze_brightness=2 LBM, actual_brightness=35) */
    setup_sysfs_display(sdir, "35\n", "35\n", "2\n", "1\n", "2\n", "On\n", "enabled\n", "0\n");
    rc = touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 14000ULL);
    CHECK(rc == 0 && ctx.dt2w_wakeups == 3ULL, "T2c AOD DOZE LBM DT2W succeeds");
    verify_exact_keypower_packet(pfd[0], "T2c AOD DOZE LBM emits exact 4-event KEY_POWER(116)");

    /* 2d. State snapshot records wakeup_key_code=116 and fits <1400B */
    CHECK(touch_aod_write_state_snapshot(&ctx) == 0, "T2d write snapshot");
    CHECK(strstr(ctx.last_snapshot_body, "wakeup_key_code=116\n") != NULL &&
          strstr(ctx.last_snapshot_body, "power_on_guard_drops=0\n") != NULL &&
          strlen(ctx.last_snapshot_body) < 1400U,
          "T2d touch_aod.state records wakeup_key_code=116 & fits <1400B");

    close(pfd[0]);
    close(pfd[1]);
    printf("[PASS] T2 screen-OFF & AOD DOZE DT2W emit exact 4-event KEY_POWER(116)\n");
}

static void test_t3_screen_on_and_failclosed_safety_gate(const char *base_dir) {
    char vdir[256], sdir[256], empty_sys[256];
    snprintf(vdir, sizeof(vdir), "%s/v3", base_dir);
    snprintf(sdir, sizeof(sdir), "%s/sys3", base_dir);
    snprintf(empty_sys, sizeof(empty_sys), "%s/sys3_empty", base_dir);
    CHECK(mkdir_p(vdir) == 0 && mkdir_p(sdir) == 0 && mkdir_p(empty_sys) == 0, "T3 mkdirs");

    int pfd[2];
    CHECK(pipe(pfd) == 0, "T3 pipe");
    (void)fcntl(pfd[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(pfd[1], F_SETFL, O_NONBLOCK);

    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vdir, sdir, "/dev/null");
    touch_uinput_egress_t eg;
    memset(&eg, 0, sizeof(eg));
    eg.ufd = pfd[1];
    eg.ctx = &ctx;
    eg.sysfs_root = sdir;
    eg.power_wake_settle_ms = TOUCH_POWER_WAKE_SETTLE_MS;
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &eg;

    /* 3a. Normal interactive brightness > 0 MUST NEVER emit KEY_POWER */
    const char *on_vals[] = { "1\n", "15\n", "50\n", "200\n", "327\n", "4095\n", "16383\n" };
    struct input_event probe;
    for (size_t i = 0; i < sizeof(on_vals) / sizeof(on_vals[0]); ++i) {
        setup_sysfs_display(sdir, on_vals[i], on_vals[i], "0\n", "0\n", "0\n",
                            "On\n", "enabled\n", "0\n");
        ctx.disp_state = AOD_DISP_SCREEN_OFF; /* Even if stale local disp_state thought OFF! */
        int rc = touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP,
                                                 20000ULL + i * 2000ULL);
        CHECK(rc == 4 && ctx.dt2w_wakeups == 0ULL && read(pfd[0], &probe, sizeof(probe)) < 0,
              "T3a screen-ON brightness>0 blocks KEY_POWER with 0 bytes written");
        int erc = uinput_emit_key_at(&eg, TOUCH_KEY_POWER, 20500ULL + i * 2000ULL);
        CHECK(erc == -EBUSY && read(pfd[0], &probe, sizeof(probe)) < 0,
              "T3a direct uinput_emit_key_at blocks KEY_POWER while brightness>0");
    }

    /* 3b. Panel ramping (actual_brightness=0, brightness=200) -> BLOCKED */
    setup_sysfs_display(sdir, "0\n", "200\n", "0\n", "0\n", "0\n", "On\n", "enabled\n", "0\n");
    ctx.disp_state = AOD_DISP_SCREEN_OFF;
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 40000ULL) == 4 &&
          read(pfd[0], &probe, sizeof(probe)) < 0,
          "T3b ramping panel (actual=0, brightness=200) blocks KEY_POWER");

    /* 3c. Panel fading (actual_brightness=35, brightness=0) -> BLOCKED */
    setup_sysfs_display(sdir, "35\n", "0\n", "0\n", "0\n", "0\n", "On\n", "enabled\n", "0\n");
    ctx.disp_state = AOD_DISP_SCREEN_OFF;
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 42000ULL) == 4 &&
          read(pfd[0], &probe, sizeof(probe)) < 0,
          "T3c fading panel (actual=35, brightness=0) blocks KEY_POWER");

    /* 3d. Unreadable/missing sysfs -> Fail-Closed BLOCKED (0 bytes written) */
    ctx.disp_state = AOD_DISP_SCREEN_OFF;
    eg.sysfs_root = empty_sys;
    snprintf(ctx.sysfs_root, sizeof(ctx.sysfs_root), "%s", empty_sys);
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, empty_sys, TOUCH_KEY_WAKEUP, 44000ULL) == 4 &&
          uinput_emit_key_at(&eg, TOUCH_KEY_POWER, 46000ULL) == -EBUSY &&
          read(pfd[0], &probe, sizeof(probe)) < 0,
          "T3d unreadable/missing display sysfs Fails Closed on KEY_POWER");

    /* 3e. NULL sysfs_root -> Fail-Closed */
    eg.sysfs_root = NULL;
    ctx.sysfs_root[0] = '\0';
    CHECK(uinput_emit_key_at(&eg, TOUCH_KEY_POWER, 48000ULL) == -EBUSY &&
          read(pfd[0], &probe, sizeof(probe)) < 0,
          "T3e NULL sysfs_root Fails Closed on KEY_POWER");

    /* 3f. Direct egress hard-bans KEY_WAKEUP(143) and unknown keys */
    eg.sysfs_root = sdir;
    setup_sysfs_display(sdir, "0\n", "0\n", "0\n", "0\n", "5\n", "Off\n", "disabled\n", "4\n");
    CHECK(uinput_emit_key_at(&eg, TOUCH_KEY_WAKEUP, 50000ULL) == -EINVAL &&
          uinput_emit_key_at(&eg, KEY_ENTER, 50500ULL) == -EINVAL &&
          read(pfd[0], &probe, sizeof(probe)) < 0,
          "T3f egress hard-bans KEY_WAKEUP(143) and arbitrary keycodes");

    CHECK(ctx.dt2w_wakeups == 0ULL && ctx.power_on_guard_drops >= 16ULL,
          "T3 zero wakeups accepted across all screen-ON/Fail-Closed attacks");

    close(pfd[0]);
    close(pfd[1]);
    printf("[PASS] T3 anti-accidental-screen-off & Fail-Closed egress safety gate\n");
}

static void test_t4_debounce_settle_and_fuse(const char *base_dir) {
    char vdir[256], sdir[256];
    snprintf(vdir, sizeof(vdir), "%s/v4", base_dir);
    snprintf(sdir, sizeof(sdir), "%s/sys4", base_dir);
    CHECK(mkdir_p(vdir) == 0 && mkdir_p(sdir) == 0, "T4 mkdirs");
    setup_sysfs_display(sdir, "0\n", "0\n", "0\n", "0\n", "5\n", "Off\n", "disabled\n", "4\n");

    int pfd[2];
    CHECK(pipe(pfd) == 0, "T4 pipe");
    (void)fcntl(pfd[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(pfd[1], F_SETFL, O_NONBLOCK);

    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vdir, sdir, "/dev/null");
    touch_uinput_egress_t eg;
    memset(&eg, 0, sizeof(eg));
    eg.ufd = pfd[1];
    eg.ctx = &ctx;
    eg.sysfs_root = sdir;
    eg.power_wake_settle_ms = TOUCH_POWER_WAKE_SETTLE_MS;
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &eg;

    struct input_event probe;

    /* 4a. First DT2W at t=1000ms fires KEY_POWER */
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 1000ULL) == 0,
          "T4a initial DT2W at t=1000ms allowed");
    verify_exact_keypower_packet(pfd[0], "T4a t=1000ms emits KEY_POWER(116)");

    /* 4b. Rapid burst <400ms (1050, 1399) dropped by cooldown */
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 1050ULL) == 3,
          "T4b t=1050ms dropped by 400ms cooldown");
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 1399ULL) == 3,
          "T4b t=1399ms dropped by 400ms cooldown");
    CHECK(read(pfd[0], &probe, sizeof(probe)) < 0, "T4b 0 bytes written during cooldown");

    /* 4c. 400..1199ms while DSI panel still ramping (brightness still 0) -> BLOCKED by 1200ms settle */
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 1500ULL) == 4,
          "T4c t=1500ms blocked by 1200ms wake-settle window");
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 2199ULL) == 4,
          "T4c t=2199ms blocked by 1200ms wake-settle window");
    CHECK(read(pfd[0], &probe, sizeof(probe)) < 0, "T4c 0 bytes written during settle window");

    /* 4d. After 1200ms settle expires (and >400ms from last ingress) -> allowed */
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 2600ULL) == 0,
          "T4d t=2600ms after 1200ms settle expires allowed");
    verify_exact_keypower_packet(pfd[0], "T4d t=2600ms emits KEY_POWER(116)");

    /* 4e. Observing PWR_ON clears settle guard immediately so user re-sleep + DT2W wakes fast */
    setup_sysfs_display(sdir, "200\n", "200\n", "0\n", "0\n", "0\n", "On\n", "enabled\n", "0\n");
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 2900ULL) == 4,
          "T4e PWR_ON observed clears settle guard and blocks emit");
    CHECK(eg.last_power_wake_valid == 0U, "T4e last_power_wake_valid cleared on PWR_ON");
    setup_sysfs_display(sdir, "0\n", "0\n", "0\n", "0\n", "5\n", "Off\n", "disabled\n", "4\n");
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 3100ULL) == 0,
          "T4e immediate DT2W after PWR_ON->OFF wakes without waiting 1200ms");
    verify_exact_keypower_packet(pfd[0], "T4e fast re-wake emits KEY_POWER(116)");

    /* 4f. 8/10s sliding-window fuse + 15s lockout with KEY_POWER(116) */
    touch_aod_init(&ctx, vdir, sdir, "/dev/null");
    memset(&eg, 0, sizeof(eg));
    eg.ufd = pfd[1];
    eg.ctx = &ctx;
    eg.sysfs_root = sdir;
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &eg;
    for (uint64_t k = 0; k < 8ULL; ++k) {
        CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP,
                                              10000ULL + k * 400ULL) == 0,
              "T4f legal wakeup within 8/10s budget");
        verify_exact_keypower_packet(pfd[0], "T4f emits KEY_POWER(116)");
    }
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 13200ULL) == 3,
          "T4f 9th wakeup in 10s trips fuse");
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 28199ULL) == 3,
          "T4f locked out until +15000ms");
    CHECK(read(pfd[0], &probe, sizeof(probe)) < 0, "T4f 0 bytes written during fuse lockout");
    CHECK(touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, 28200ULL) == 0,
          "T4f recovers cleanly at +15000ms");
    verify_exact_keypower_packet(pfd[0], "T4f post-lockout recovery emits KEY_POWER(116)");

    close(pfd[0]);
    close(pfd[1]);
    printf("[PASS] T4 cooldown + 1200ms wake-settle + PWR_ON clear + 8/10s fuse\n");
}

typedef struct {
    const char *base_dir;
    int         tid;
} tsan_arg_t;

static void *tsan_worker_fn(void *arg) {
    const tsan_arg_t *a = (const tsan_arg_t *)arg;
    char vdir[256], sdir[256];
    snprintf(vdir, sizeof(vdir), "%s/v5_%d", a->base_dir, a->tid);
    snprintf(sdir, sizeof(sdir), "%s/s5_%d", a->base_dir, a->tid);
    (void)mkdir_p(vdir);
    (void)mkdir_p(sdir);
    setup_sysfs_display(sdir, "0\n", "0\n", "0\n", "0\n", "5\n", "Off\n", "disabled\n", "4\n");

    int pfd[2];
    if (pipe(pfd) != 0) { CHECK(false, "T5 pipe"); return NULL; }
    (void)fcntl(pfd[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(pfd[1], F_SETFL, O_NONBLOCK);

    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vdir, sdir, "/dev/null");
    touch_uinput_egress_t eg;
    memset(&eg, 0, sizeof(eg));
    eg.ufd = pfd[1];
    eg.ctx = &ctx;
    eg.sysfs_root = sdir;
    eg.power_wake_settle_ms = TOUCH_POWER_WAKE_SETTLE_MS;
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &eg;

    uint64_t t = 50000ULL;
    for (int i = 0; i < 20; ++i) {
        if (i % 2 == 0) {
            setup_sysfs_display(sdir, "0\n", "0\n", "0\n", "0\n", "5\n", "Off\n", "disabled\n", "4\n");
            int rc = touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, t);
            CHECK(rc == 0, "T5 worker screen-OFF DT2W OK");
            verify_exact_keypower_packet(pfd[0], "T5 worker emits KEY_POWER(116)");
        } else {
            setup_sysfs_display(sdir, "150\n", "150\n", "0\n", "0\n", "0\n", "On\n", "enabled\n", "0\n");
            int rc = touch_guard_handle_wakeup_event(&ctx, &eg, sdir, TOUCH_KEY_WAKEUP, t);
            struct input_event probe;
            CHECK(rc == 4 && read(pfd[0], &probe, sizeof(probe)) < 0,
                  "T5 worker screen-ON blocked");
        }
        t += 1500ULL;
    }

    close(pfd[0]);
    close(pfd[1]);
    return NULL;
}

static void test_t5_tsan_stress(const char *base_dir) {
    pthread_t th[8];
    tsan_arg_t args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].base_dir = base_dir;
        args[i].tid = i;
        CHECK(pthread_create(&th[i], NULL, tsan_worker_fn, &args[i]) == 0, "T5 spawn thread");
    }
    for (int i = 0; i < 8; ++i) {
        pthread_join(th[i], NULL);
    }
    printf("[PASS] T5 8-thread concurrent DT2W KEY_POWER + screen-ON guard stress\n");
}

int main(void) {
    int fd0 = count_open_fds();
    const char *tmp_root = getenv("R3P2_A_TMPDIR");
    if (!tmp_root || !tmp_root[0]) tmp_root = "/tmp";
    char base[192];
    snprintf(base, sizeof(base), "%s/r3p2a_dt2w_%ld", tmp_root, (long)getpid());
    rm_tree(base);
    CHECK(mkdir_p(base) == 0, "mkdir base");

    test_t1_mock_uinput_keybit_audit();
    test_t2_screen_off_and_aod_doze_dt2w(base);
    test_t3_screen_on_and_failclosed_safety_gate(base);
    test_t4_debounce_settle_and_fuse(base);
    test_t5_tsan_stress(base);

    rm_tree(base);
    int fd1 = count_open_fds();
    CHECK(fd0 >= 0 && fd1 == fd0, "global fd_delta == 0");

    printf("test_r3p2_a_dt2w_keypower: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1);
    return (g_fail == 0) ? 0 : 1;
}
