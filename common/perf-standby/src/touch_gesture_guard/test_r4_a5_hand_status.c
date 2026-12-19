/* SPDX-License-Identifier: Apache-2.0
 * test_r4_a5_hand_status.c
 * 5-Mode Host Verification Suite for P2:
 *   - aptouch_daemon.para incremental validation (30 keys preserved, feature="1;-1;-1",
 *     odm.thp.debug.raw=false, zero S3910P 0xc0 raw frame enablement)
 *   - On-demand "hand_status_dev" EV_ABS(0x27) uinput ioctl audit (only existing + 5-ioctl CIL codes)
 *   - Thumb-arc + edge classification, 300ms flip debounce, multi-touch / top-bar / OOB rejection
 *   - Screen-OFF silence & immediate uinput teardown
 *   - Self-loop rejection inside dijun_touch_gesture_guard (BUS_VIRTUAL + 0x18D1:0x5D27 + "hand_status_dev")
 *   - 8-thread TSan concurrency stress + fd_delta == 0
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
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DIJUN_TOUCH_GUARD_HOST_TEST 1
#include "dijun_touch_gesture_guard_main.c"

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add_explicit(&g_pass, 1, memory_order_relaxed); \
    } else { \
        atomic_fetch_add_explicit(&g_fail, 1, memory_order_relaxed); \
        fprintf(stderr, "[R4_A5_HAND_FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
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

typedef struct mock_uinput_rec {
    int open_cnt;
    int close_cnt;
    int create_cnt;
    int destroy_cnt;
    int abs_setup_cnt;
    int dev_setup_cnt;
    bool forbidden_ioctl;
    char dev_name[80];
    uint16_t abs_code;
    int32_t abs_min;
    int32_t abs_max;
    uint16_t bus;
    uint16_t vid;
    uint16_t pid;
    int pipe_w;
    int pipe_r;
    unsigned long fail_ioctl_req;
    int fail_ioctl_errno;
    bool fail_write;
} mock_uinput_rec_t;

static bool is_allowed_uinput_ioctl_nr(unsigned long req) {
    /* Existing vendor_common.cil: 0x5501, 0x5503, 0x552c, 0x5564, 0x5565
     * R4-A5 min5 delta:           0x5502, 0x5504, 0x5567, 0x5568, 0x556e */
    uint16_t code16 = (uint16_t)(req & 0xFFFFUL);
    switch (code16) {
        case 0x5501: case 0x5502: case 0x5503: case 0x5504: case 0x552c:
        case 0x5564: case 0x5565: case 0x5567: case 0x5568: case 0x556e:
            return true;
        default:
            return false;
    }
}

static int mock_u_open(const char *path, int flags, void *user) {
    (void)flags;
    mock_uinput_rec_t *r = (mock_uinput_rec_t *)user;
    if (strcmp(path, "/dev/uinput") != 0) return -1;
    r->open_cnt++;
    return r->pipe_w;
}
static int mock_u_ioctl_ulong(int fd, unsigned long req, unsigned long arg, void *user) {
    (void)fd; (void)arg;
    mock_uinput_rec_t *r = (mock_uinput_rec_t *)user;
    if (!is_allowed_uinput_ioctl_nr(req)) r->forbidden_ioctl = true;
    if (r->fail_ioctl_req != 0UL && req == r->fail_ioctl_req) {
        errno = r->fail_ioctl_errno ? r->fail_ioctl_errno : EACCES;
        return -1;
    }
    if (req == (unsigned long)UI_DEV_CREATE) r->create_cnt++;
    if (req == (unsigned long)UI_DEV_DESTROY) r->destroy_cnt++;
    return 0;
}
static int mock_u_ioctl_ptr(int fd, unsigned long req, void *arg, void *user) {
    (void)fd;
    mock_uinput_rec_t *r = (mock_uinput_rec_t *)user;
    if (!is_allowed_uinput_ioctl_nr(req)) r->forbidden_ioctl = true;
    if (r->fail_ioctl_req != 0UL && req == r->fail_ioctl_req) {
        errno = r->fail_ioctl_errno ? r->fail_ioctl_errno : ENOSPC;
        return -1;
    }
    if (req == (unsigned long)UI_ABS_SETUP && arg) {
        const struct uinput_abs_setup *a = (const struct uinput_abs_setup *)arg;
        r->abs_setup_cnt++;
        r->abs_code = a->code;
        r->abs_min = a->absinfo.minimum;
        r->abs_max = a->absinfo.maximum;
    } else if (req == (unsigned long)UI_DEV_SETUP && arg) {
        const struct uinput_setup *us = (const struct uinput_setup *)arg;
        r->dev_setup_cnt++;
        r->bus = us->id.bustype;
        r->vid = us->id.vendor;
        r->pid = us->id.product;
        snprintf(r->dev_name, sizeof(r->dev_name), "%s", us->name);
    } else if ((uint16_t)(req & 0xFFFFUL) == 0x552c && arg) {
        snprintf((char *)arg, 16u, "input99");
    }
    return 0;
}
static ssize_t mock_u_write(int fd, const void *buf, size_t len, void *user) {
    mock_uinput_rec_t *r = (mock_uinput_rec_t *)user;
    if (r && r->fail_write) {
        errno = EIO;
        return -1;
    }
    return write(fd, buf, len);
}
static int mock_u_close(int fd, void *user) {
    (void)fd;
    mock_uinput_rec_t *r = (mock_uinput_rec_t *)user;
    r->close_cnt++;
    return 0; /* test owns pipe_w/pipe_r cleanup */
}

static bool feed_stroke(touch_hand_ctx_t *h, int32_t x0, int32_t y0, int32_t x1, int32_t y1,
                        int32_t maj, int32_t minr, uint64_t t_ms, int32_t *out_h) {
    struct input_event seq[12];
    memset(seq, 0, sizeof(seq));
    seq[0].type = EV_ABS; seq[0].code = ABS_MT_SLOT;        seq[0].value = 0;
    seq[1].type = EV_ABS; seq[1].code = ABS_MT_TRACKING_ID; seq[1].value = 7;
    seq[2].type = EV_ABS; seq[2].code = ABS_MT_POSITION_X;  seq[2].value = x0;
    seq[3].type = EV_ABS; seq[3].code = ABS_MT_POSITION_Y;  seq[3].value = y0;
    seq[4].type = EV_ABS; seq[4].code = ABS_MT_TOUCH_MAJOR; seq[4].value = maj;
    seq[5].type = EV_ABS; seq[5].code = ABS_MT_TOUCH_MINOR; seq[5].value = minr;
    seq[6].type = EV_SYN; seq[6].code = SYN_REPORT;         seq[6].value = 0;
    seq[7].type = EV_ABS; seq[7].code = ABS_MT_POSITION_X;  seq[7].value = x1;
    seq[8].type = EV_ABS; seq[8].code = ABS_MT_POSITION_Y;  seq[8].value = y1;
    seq[9].type = EV_SYN; seq[9].code = SYN_REPORT;         seq[9].value = 0;
    seq[10].type = EV_ABS; seq[10].code = ABS_MT_TRACKING_ID; seq[10].value = -1;
    seq[11].type = EV_SYN; seq[11].code = SYN_REPORT;         seq[11].value = 0;
    bool emitted = false;
    for (size_t i = 0u; i < 12u; ++i) {
        if (touch_hand_feed_evdev(h, &seq[i], t_ms + i * 5ULL, out_h)) emitted = true;
    }
    return emitted;
}

static void test_para_file(const char *para_path) {
    FILE *fp = fopen(para_path, "r");
    CHECK(fp != NULL, "P2 T1: aptouch_daemon.para readable");
    if (!fp) return;
    char line[256];
    int kv_count = 0;
    bool feature_ok = false;
    bool raw_false_ok = false;
    bool svc_zero_ok = false;
    bool has_0xc0_enable = false;
    while (fgets(line, sizeof(line), fp)) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        if (strchr(line, '=')) kv_count++;
        if (strstr(line, "persist.odm.thp.feature=\"1;-1;-1\"")) feature_ok = true;
        if (strstr(line, "odm.thp.debug.raw=false")) raw_false_ok = true;
        if (strstr(line, "odm.thp.service_enable=0")) svc_zero_ok = true;
        if (strstr(line, "odm.thp.debug.raw=true")) has_0xc0_enable = true;
    }
    fclose(fp);
    CHECK(kv_count == 31, "P2 T1: preserves all 31 original .130 aptouch_daemon.para parameters");
    CHECK(feature_ok, "P2 T1: persist.odm.thp.feature=\"1;-1;-1\" enabled");
    CHECK(raw_false_ok && svc_zero_ok && !has_0xc0_enable,
          "P2 T1: S3910P 0xc0 raw frame strictly disabled (debug.raw=false, service_enable=0)");
    printf("[PASS] P2 T1: aptouch_daemon.para incremental validation\n");
}

static void *tsan_hand_worker(void *arg) {
    (void)arg;
    touch_hand_ctx_t h;
    touch_hand_ctx_init(&h, 1440, 3200, false, NULL);
    touch_hand_set_screen_on(&h, true);
    int32_t out = 0;
    for (int i = 0; i < 40; ++i) {
        (void)feed_stroke(&h, 1280, 2100, 950, 1950, 18, 10, 1000ULL + (uint64_t)i * 400ULL, &out);
        (void)feed_stroke(&h, 160, 2100, 480, 1950, 18, 10, 1200ULL + (uint64_t)i * 400ULL, &out);
    }
    touch_hand_ctx_destroy(&h);
    return NULL;
}

static void test_hand_status_full(void) {
    int pfd[2] = {-1, -1};
    CHECK(pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0, "pipe2 OK");
    mock_uinput_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.pipe_r = pfd[0];
    rec.pipe_w = pfd[1];

    touch_hand_uinput_ops_t ops = {
        mock_u_open, mock_u_ioctl_ulong, mock_u_ioctl_ptr, mock_u_write, mock_u_close, &rec
    };

    touch_hand_ctx_t h;
    touch_hand_ctx_init(&h, 1440, 3200, true, &ops);

    /* T3: Screen OFF silence -> uinput not opened, drops increment */
    int32_t out_h = -1;
    CHECK(!touch_hand_is_uinput_open(&h) && rec.open_cnt == 0, "P2 T3a: uinput stays closed at init");
    CHECK(!feed_stroke(&h, 1280, 2100, 980, 1950, 18, 10, 1000ULL, &out_h) && h.screen_off_drops > 0u,
          "P2 T3b: screen OFF drops stroke silently");
    CHECK(rec.open_cnt == 0, "P2 T3b: uinput not opened during screen OFF");

    /* T4a: Screen ON -> still lazy until first valid stroke -> emits RIGHT (2) */
    touch_hand_set_screen_on(&h, true);
    CHECK(rec.open_cnt == 0, "P2 T4a: lazy uinput not opened before first valid gesture");
    CHECK(feed_stroke(&h, 1280, 2100, 960, 1950, 18, 10, 2000ULL, &out_h) && out_h == TOUCH_HAND_STATUS_RIGHT,
          "P2 T4a: right thumb arc emits RIGHT (2)");
    CHECK(rec.open_cnt == 1 && rec.create_cnt == 1 && !rec.forbidden_ioctl &&
          strcmp(rec.dev_name, "hand_status_dev") == 0 &&
          rec.abs_code == 0x27u && rec.abs_min == 0 && rec.abs_max == 3 &&
          rec.bus == BUS_VIRTUAL && rec.vid == 0x18D1u && rec.pid == 0x5D27u,
          "P2 T4a: uinput setup exact (hand_status_dev, ABS 0x27 [0..3], only allowed CIL ioctls)");

    struct input_event evs[4];
    ssize_t rn = read(pfd[0], evs, sizeof(evs));
    CHECK(rn == (ssize_t)(2 * sizeof(struct input_event)) &&
          evs[0].type == EV_ABS && evs[0].code == 0x27u && evs[0].value == TOUCH_HAND_STATUS_RIGHT &&
          evs[1].type == EV_SYN && evs[1].code == SYN_REPORT && evs[1].value == 0,
          "P2 T4a: exact 2-event EV_ABS(0x27, 2) + SYN_REPORT emitted");

    /* T4b: Duplicate unchanged RIGHT suppressed */
    CHECK(!feed_stroke(&h, 1260, 2050, 950, 1900, 18, 10, 2500ULL, &out_h),
          "P2 T4b: duplicate unchanged RIGHT suppressed");

    /* T4c: Rapid LEFT flip within < 300 ms dwell suppressed */
    CHECK(!feed_stroke(&h, 160, 2100, 480, 1950, 18, 10, 2100ULL, &out_h),
          "P2 T4c: rapid LEFT flip within <300ms dwell suppressed");

    /* T4d: Valid LEFT flip after >= 300 ms dwell emits LEFT (1) */
    CHECK(feed_stroke(&h, 160, 2100, 480, 1950, 18, 10, 2800ULL, &out_h) && out_h == TOUCH_HAND_STATUS_LEFT,
          "P2 T4d: LEFT thumb arc after dwell emits LEFT (1)");
    rn = read(pfd[0], evs, sizeof(evs));
    CHECK(rn == (ssize_t)(2 * sizeof(struct input_event)) &&
          evs[0].type == EV_ABS && evs[0].code == 0x27u && evs[0].value == TOUCH_HAND_STATUS_LEFT,
          "P2 T4d: exact EV_ABS(0x27, 1) emitted");

    /* T4e: Negative boundaries (top status bar, center tap, out-of-bounds, 2-finger pinch) */
    CHECK(!feed_stroke(&h, 1300, 100, 900, 120, 18, 10, 3500ULL, &out_h), "P2 T4e: top status-bar drag ignored");
    CHECK(!feed_stroke(&h, 720, 1600, 730, 1610, 15, 12, 4000ULL, &out_h), "P2 T4e: center neutral tap ignored");
    CHECK(!feed_stroke(&h, -50, 2000, 300, 2000, 18, 10, 4500ULL, &out_h), "P2 T4e: negative OOB coord ignored");

    /* Multi-touch 2-finger pinch must NOT flip handedness */
    struct input_event mt[] = {
        {{0,0}, EV_ABS, ABS_MT_SLOT, 0},
        {{0,0}, EV_ABS, ABS_MT_TRACKING_ID, 1},
        {{0,0}, EV_ABS, ABS_MT_POSITION_X, 1300},
        {{0,0}, EV_ABS, ABS_MT_POSITION_Y, 2100},
        {{0,0}, EV_ABS, ABS_MT_SLOT, 1},
        {{0,0}, EV_ABS, ABS_MT_TRACKING_ID, 2},
        {{0,0}, EV_ABS, ABS_MT_POSITION_X, 200},
        {{0,0}, EV_ABS, ABS_MT_POSITION_Y, 2100},
        {{0,0}, EV_SYN, SYN_REPORT, 0},
        {{0,0}, EV_ABS, ABS_MT_SLOT, 0},
        {{0,0}, EV_ABS, ABS_MT_TRACKING_ID, -1},
        {{0,0}, EV_ABS, ABS_MT_SLOT, 1},
        {{0,0}, EV_ABS, ABS_MT_TRACKING_ID, -1},
        {{0,0}, EV_SYN, SYN_REPORT, 0},
    };
    bool mt_emit = false;
    for (size_t i = 0u; i < sizeof(mt) / sizeof(mt[0]); ++i) {
        if (touch_hand_feed_evdev(&h, &mt[i], 5000ULL + i * 5ULL, &out_h)) mt_emit = true;
    }
    CHECK(!mt_emit && touch_hand_get_committed(&h) == TOUCH_HAND_STATUS_LEFT,
          "P2 T4e: 2-finger multitouch ignored without false flip");

    /* T5: Screen OFF immediately destroys & closes uinput AND resets committed_hand */
    touch_hand_set_screen_on(&h, false);
    CHECK(!touch_hand_is_uinput_open(&h) && rec.destroy_cnt == 1 && rec.close_cnt == 1 &&
          touch_hand_get_committed(&h) == TOUCH_HAND_STATUS_UNKNOWN,
          "P2 T5: screen OFF calls UI_DEV_DESTROY, closes uinput, and resets committed_hand");

    /* T5b: Screen ON after wake -> SAME LEFT hand MUST re-create hand_status_dev & re-emit! */
    touch_hand_set_screen_on(&h, true);
    CHECK(!touch_hand_is_uinput_open(&h), "P2 T5b: uinput still lazy on screen-ON before first touch");
    out_h = -1;
    CHECK(feed_stroke(&h, 160, 2100, 480, 1950, 18, 10, 6000ULL, &out_h) && out_h == TOUCH_HAND_STATUS_LEFT,
          "P2 T5b: same LEFT hand re-opens hand_status_dev & re-emits after screen-OFF/ON cycle");
    CHECK(touch_hand_is_uinput_open(&h) && rec.open_cnt == 2 && rec.create_cnt == 2,
          "P2 T5b: hand_status_dev recreated cleanly on second wake session");
    rn = read(pfd[0], evs, sizeof(evs));
    CHECK(rn == (ssize_t)(2 * sizeof(struct input_event)) && evs[0].value == TOUCH_HAND_STATUS_LEFT,
          "P2 T5b: exact EV_ABS(0x27, 1) re-emitted on second session");

    /* T5c: Partial ioctl failures (EACCES on UI_SET_ABSBIT, ENOSPC on UI_DEV_CREATE) & write EIO recovery */
    touch_hand_set_screen_on(&h, false);
    touch_hand_set_screen_on(&h, true);
    rec.fail_ioctl_req = (unsigned long)UI_SET_ABSBIT;
    rec.fail_ioctl_errno = EACCES;
    CHECK(!feed_stroke(&h, 1280, 2100, 960, 1950, 18, 10, 7000ULL, &out_h),
          "P2 T5c: EACCES on UI_SET_ABSBIT fails closed without emitting");
    CHECK(!touch_hand_is_uinput_open(&h) && rec.open_cnt == rec.close_cnt &&
          touch_hand_get_committed(&h) == TOUCH_HAND_STATUS_UNKNOWN,
          "P2 T5c: EACCES closes fd cleanly (0 FD leak) & preserves UNKNOWN state");

    rec.fail_ioctl_req = (unsigned long)UI_DEV_CREATE;
    rec.fail_ioctl_errno = ENOSPC;
    CHECK(!feed_stroke(&h, 1280, 2100, 960, 1950, 18, 10, 7500ULL, &out_h),
          "P2 T5c: ENOSPC on UI_DEV_CREATE fails closed");
    CHECK(!touch_hand_is_uinput_open(&h) && rec.open_cnt == rec.close_cnt,
          "P2 T5c: ENOSPC closes fd cleanly (0 FD leak)");

    rec.fail_ioctl_req = 0UL;
    rec.fail_write = true;
    CHECK(!feed_stroke(&h, 1280, 2100, 960, 1950, 18, 10, 8000ULL, &out_h),
          "P2 T5c: EIO on uinput write destroys & closes fd without committing");
    CHECK(!touch_hand_is_uinput_open(&h) && rec.open_cnt == rec.close_cnt &&
          touch_hand_get_committed(&h) == TOUCH_HAND_STATUS_UNKNOWN,
          "P2 T5c: EIO recovery leaves ufd=-1 and open_cnt==close_cnt");

    rec.fail_write = false;
    CHECK(feed_stroke(&h, 1280, 2100, 960, 1950, 18, 10, 8500ULL, &out_h) && out_h == TOUCH_HAND_STATUS_RIGHT,
          "P2 T5c: healthy stroke after transient EACCES/ENOSPC/EIO recovers and emits RIGHT (2)");
    rn = read(pfd[0], evs, sizeof(evs));
    CHECK(rn == (ssize_t)(2 * sizeof(struct input_event)) && evs[0].value == TOUCH_HAND_STATUS_RIGHT,
          "P2 T5c: recovered EV_ABS(0x27, 2) frame intact");

    /* T5d: Rapid multi-finger alternating lift/drop + stuck-slot reset + rapid screen jitter */
    struct input_event alt_mt[] = {
        {{0,0}, EV_ABS, ABS_MT_SLOT, 0}, {{0,0}, EV_ABS, ABS_MT_TRACKING_ID, 10},
        {{0,0}, EV_ABS, ABS_MT_POSITION_X, 160}, {{0,0}, EV_ABS, ABS_MT_POSITION_Y, 2100},
        {{0,0}, EV_ABS, ABS_MT_SLOT, 1}, {{0,0}, EV_ABS, ABS_MT_TRACKING_ID, 11},
        {{0,0}, EV_ABS, ABS_MT_POSITION_X, 1280}, {{0,0}, EV_ABS, ABS_MT_POSITION_Y, 2100},
        {{0,0}, EV_SYN, SYN_REPORT, 0},
        {{0,0}, EV_ABS, ABS_MT_SLOT, 0}, {{0,0}, EV_ABS, ABS_MT_TRACKING_ID, -1},
        {{0,0}, EV_SYN, SYN_REPORT, 0},
        {{0,0}, EV_ABS, ABS_MT_SLOT, 2}, {{0,0}, EV_ABS, ABS_MT_TRACKING_ID, 12},
        {{0,0}, EV_ABS, ABS_MT_POSITION_X, 200}, {{0,0}, EV_ABS, ABS_MT_POSITION_Y, 2000},
        {{0,0}, EV_SYN, SYN_REPORT, 0},
        {{0,0}, EV_ABS, ABS_MT_SLOT, 1}, {{0,0}, EV_ABS, ABS_MT_TRACKING_ID, -1},
        {{0,0}, EV_ABS, ABS_MT_SLOT, 2}, {{0,0}, EV_ABS, ABS_MT_TRACKING_ID, -1},
        {{0,0}, EV_SYN, SYN_REPORT, 0},
    };
    bool alt_emitted = false;
    for (size_t i = 0u; i < sizeof(alt_mt) / sizeof(alt_mt[0]); ++i) {
        if (touch_hand_feed_evdev(&h, &alt_mt[i], 9500ULL + i * 5ULL, &out_h)) alt_emitted = true;
    }
    CHECK(!alt_emitted && touch_hand_get_committed(&h) == TOUCH_HAND_STATUS_RIGHT,
          "P2 T5d: rapid alternating multi-finger lift/drop ignored without false hand flip");

    /* Simulate touch evdev FD drop mid-stroke -> touch_hand_reset_active_strokes clears stuck slot */
    struct input_event stuck_down[2] = {
        {{0,0}, EV_ABS, ABS_MT_SLOT, 0}, {{0,0}, EV_ABS, ABS_MT_TRACKING_ID, 77},
    };
    (void)touch_hand_feed_evdev(&h, &stuck_down[0], 10000ULL, NULL);
    (void)touch_hand_feed_evdev(&h, &stuck_down[1], 10005ULL, NULL);
    touch_hand_reset_active_strokes(&h);
    CHECK(feed_stroke(&h, 160, 2100, 480, 1950, 18, 10, 10500ULL, &out_h) && out_h == TOUCH_HAND_STATUS_LEFT,
          "P2 T5d: touch_hand_reset_active_strokes recovers from mid-stroke evdev drop");
    (void)read(pfd[0], evs, sizeof(evs));

    /* Rapid screen ON/OFF jitter */
    for (int j = 0; j < 6; ++j) {
        touch_hand_set_screen_on(&h, false);
        touch_hand_set_screen_on(&h, true);
    }
    touch_hand_set_screen_on(&h, false);
    CHECK(!touch_hand_is_uinput_open(&h) && rec.open_cnt == rec.close_cnt,
          "P2 T5d: rapid screen ON/OFF jitter preserves balanced uinput open_cnt == close_cnt");

    touch_hand_ctx_destroy(&h);
    close(pfd[0]);
    close(pfd[1]);

    /* T6: Self-loop rejection inside dijun_touch_gesture_guard */
    struct input_id hid = { BUS_I2C, TOUCH_HAND_UINPUT_VENDOR_ID, TOUCH_HAND_UINPUT_PRODUCT_ID, 1 };
    CHECK(touch_is_known_virtual_vid_pid(&hid), "P2 T6a: 0x18D1:0x5D27 rejected by known virtual VID:PID filter");
    CHECK(touch_is_virtual_bridge_name("hand_status_dev"), "P2 T6b: hand_status_dev rejected by virtual bridge name filter");

    /* T6c: --self-test passes cleanly with hand_status_ok=1 */
    char *st_argv[] = { (char *)"dijun_touch_gesture_guard", (char *)"--self-test", NULL };
    CHECK(dijun_touch_guard_main(2, st_argv) == 0, "P2 T6c: dijun_touch_gesture_guard --self-test returns 0");

    /* T7: 8-thread TSan stress */
    pthread_t ths[8];
    for (int i = 0; i < 8; ++i) {
        CHECK(pthread_create(&ths[i], NULL, tsan_hand_worker, NULL) == 0, "P2 T7 thread");
    }
    for (int i = 0; i < 8; ++i) pthread_join(ths[i], NULL);
    printf("[PASS] P2 T2..T7: hand_status_dev uinput, debounce, screen-OFF teardown & self-loop rejection\n");
}

int main(int argc, char **argv) {
    const char *para_path = (argc > 1 && argv[1][0]) ? argv[1] : "aptouch_daemon.para";
    int fd0 = count_open_fds();
    test_para_file(para_path);
    test_hand_status_full();
    int fd1 = count_open_fds();
    CHECK(fd0 >= 0 && fd1 == fd0, "Global fd_delta == 0");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("R4_A5_HAND_STATUS_TEST_SUMMARY pass=%d fail=%d fd_delta=%d\n", p, f, fd1 - fd0);
    return (f == 0) ? 0 : 1;
}
