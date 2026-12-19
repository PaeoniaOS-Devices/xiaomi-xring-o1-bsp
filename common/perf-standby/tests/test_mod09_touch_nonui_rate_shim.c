/* SPDX-License-Identifier: Apache-2.0
 * test_mod09_touch_nonui_rate_shim.c - Module #09 WS-B Host 3-Mode Verification Suite
 * (Normal -O2 -Wall -Wextra -Werror / ASan+UBSan+LSan / TSan, fd_delta == 0)
 *
 * Covers:
 *   T1:  libhw_touchscreen.default.so touchscreen_open 0xd8 (216 B) 27-slot non-NULL vtable,
 *        slot 0/13/22/24 ABI, feature 6/9/11/14 zero -2, invalid/injection rollback, -EOPNOTSUPP
 *   T2:  Atomic tmp+renameat anti-tear, O_NOFOLLOW symlink (leaf/parent/grandparent), //,
 *        /./, /../, trailing /, relative path, FIFO, dir target rejections, zero stray tmp files
 *   T3:  DATA_MODE_62 (1011) 300/240 Hz, 6-tier whitelist {60,68,120,135,240,300}, zero mode 9,
 *        strictly screen_on (PWR_ON) only, suspend/resume re-sync, game package whitelist
 *   T4:  DATA_MODE_61 (1010) kernel NO-OP annotation (zero ioctl 1010 emitted, telemetry tracked)
 *   T5:  Strict ioctl error check (never cache applied_* on failure) + 500ms->2s->5s backoff
 *        + partial failure isolation + poll(-1) recovery for #10B deep sleep
 *   T6:  DATA_MODE_17 NONUI pocket lock (default 5.0f lux, configurable 1/2, hysteresis deadband)
 *        & DATA_MODE_8 panel orientation (0..3)
 *   T7:  KEY_GOTO (354) single consumer, zero duplicate DIJUN_AOD_CMD_TAP_WAKE from touch_aod_core,
 *        forward_wakeup_uinput=0|1, tp_host tap->FORCE_OFF relay + hard force_aod_off precedence
 *   T8:  smart_aod_core 5000ms light-tap dwell vs 180000ms hard safety fuse, fp_ring(500,782,92),
 *        LBM(35) / HBM(327|412) ambient_lux hysteresis, NaN/Inf/negative protection
 *   T9:  sensor_als_prox.state strict locale-independent ASCII parser (NaN/Inf/neg/comma/hex/
 *        overlong line/NUL/comments/prefix spoof/FIFO/symlink)
 *   T10: Event-driven inotify (IN_MOVED_TO atomic rename, IN_CLOSE_WRITE, dir delete+recreate,
 *        dir rename swap, symlink dir reject, unrelated .state zero wakeup)
 *   T11: ev_fds=32 capacity, (st_dev, st_ino) dedup, late hot-rescan, regular/symlink reject,
 *        netlink MSG_TRUNC (>8192 B datagram) safe handling
 *   T12: 8-thread TSan concurrent writer+reader anti-tear stress on tp_host shim & smart_aod_core
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../src/smart_aod/dijun_smart_aod_core.h"
#include "../src/touch_gesture_guard/touch_aod_core.h"
#include "../../display-vdi/src/composer_vdi/dijun_aod_ipc.h"

#define DIJUN_TOUCH_GUARD_HOST_TEST 1
#include "../src/touch_gesture_guard/dijun_touch_gesture_guard_main.c"

#define DIJUN_SMART_AOD_DAEMON_HOST_TEST 1
#include "../src/smart_aod/dijun_smart_aod_daemon.c"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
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

/* Match exact binary vtable contract from vendor_b:/lib64/libhw_touchscreen.default.so */
struct touchscreen_device {
    int (*get_panel_number)(void);                                               /* +0x00 (0) */
    int (*set_glove_mode)(int enable);                                           /* +0x08 (1) */
    int (*set_cover_mode)(int enable);                                           /* +0x10 (2) */
    int (*set_cover_window_size)(int x0, int y0, int x1, int y1);                /* +0x18 (3) */
    int (*set_roi_enable)(int enable);                                           /* +0x20 (4) */
    int (*get_roi_enable_status)(void);                                          /* +0x28 (5) */
    int (*get_roi_data)(int *buf, int len);                                      /* +0x30 (6) */
    int (*get_chip_info)(char *buf, int len);                                    /* +0x38 (7) */
    int (*set_easy_weakup_gesture)(int mode);                                    /* +0x40 (8) */
    int (*set_easy_weakup_gesture_report_enable)(int enable);                    /* +0x48 (9) */
    int (*get_easy_weakup_guesture_data)(char *buf, int len);                    /* +0x50 (10) */
    int (*set_doze_mode)(int mode);                                              /* +0x58 (11) */
    int (*get_diff_data_frame)(void *buf, int len);                              /* +0x60 (12) */
    int (*set_feature_config)(int feature, const char *config);                  /* +0x68 (13) */
    int (*capacitance_mmi_test)(void *a, void *b);                               /* +0x70 (14) */
    int (*capacitance_running_test)(void *a, void *b);                           /* +0x78 (15) */
    int (*calibration_test)(void *a, void *b);                                   /* +0x80 (16) */
    int (*snr_test)(void *a, void *b);                                           /* +0x88 (17) */
    int (*get_event_data)(void *a, void *b);                                     /* +0x90 (18) */
    int (*get_callback_event)(void *a, void *b);                                 /* +0x98 (19) */
    int (*run_command)(const char *a, const char *b, char *c, int d);            /* +0xa0 (20) */
    int (*set_aft_enable)(int enable);                                           /* +0xa8 (21) */
    int (*set_aft_orientation)(int orientation);                                 /* +0xb0 (22) */
    int (*set_aft_config)(const char *cfg);                                      /* +0xb8 (23) */
    int (*close)(struct touchscreen_device *dev);                                    /* +0xc0 (24) */
    int (*excute_aptouch_command)(int cmd, const char *in, char *out, int len);  /* +0xc8 (25) */
    int (*get_touch_pos)(void *a, void *b);                                      /* +0xd0 (26) */
};

_Static_assert(sizeof(struct touchscreen_device) == 0xd8U, "test_ts_device must be 0xd8 (216 B)");
_Static_assert(sizeof(struct touchscreen_device) / sizeof(void *) == 27U, "must have 27 slots");

extern int touchscreen_open(struct touchscreen_device **dev);
extern void dijun_hwts_reset_state_for_test(void);

static atomic_int g_checks = 0;
static atomic_int g_fails = 0;

#define CHECK(cond, fmt, ...)                                                                \
    do {                                                                                     \
        atomic_fetch_add(&g_checks, 1);                                                      \
        if (!(cond)) {                                                                       \
            atomic_fetch_add(&g_fails, 1);                                                   \
            fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__);   \
        }                                                                                    \
    } while (0)

static int count_open_fds_self(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (atoi(de->d_name) == dfd) continue;
        n++;
    }
    closedir(d);
    return n;
}

static void mkdir_p(const char *path)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    if (len > 1U && tmp[len - 1U] == '/') tmp[len - 1U] = '\0';
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void remove_tree_safe(const char *path, int depth)
{
    if (!path || depth > 16) return;
    struct stat lst;
    if (lstat(path, &lst) != 0) return;
    if (!S_ISDIR(lst.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char child[PATH_MAX];
            snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
            remove_tree_safe(child, depth + 1);
        }
        closedir(d);
    }
    (void)rmdir(path);
}

static void write_str(const char *path, const char *body)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0, "open write failed: %s (errno=%d)", path, errno);
    if (fd < 0) return;
    size_t len = strlen(body);
    if (len > 0U) {
        ssize_t w = write(fd, body, len);
        CHECK(w == (ssize_t)len, "short write: %s", path);
    }
    close(fd);
}

static void write_bytes_raw(const char *path, const char *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0, "open write_bytes failed: %s", path);
    if (fd < 0) return;
    ssize_t w = write(fd, data, len);
    CHECK(w == (ssize_t)len, "short write_bytes: %s", path);
    close(fd);
}

static int count_tmp_files(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strstr(de->d_name, ".tmp") != NULL) cnt++;
    }
    closedir(d);
    return cnt;
}

typedef struct {
    uint16_t mode;
    int32_t  val;
} ioctl_rec_t;

typedef struct {
    ioctl_rec_t recs[256];
    size_t      count;
    int         force_err;
    int         fail_only_mode; /* -1 = apply force_err to all */
} mock_ioctl_t;

static int mock_ioctl_hook(unsigned long req, const xm_touch_common_data_t *pkt, void *user)
{
    mock_ioctl_t *m = (mock_ioctl_t *)user;
    uint32_t expect_req = (uint32_t)_IOWR(XM_TOUCH_MAGIC, XM_TOUCH_CMD_COMMON_DATA, xm_touch_common_data_t);
    CHECK((uint32_t)req == expect_req, "ioctl req mismatch: 0x%x vs 0x%x", (unsigned)req, expect_req);
    CHECK(pkt->cmd == XM_TOUCH_OP_SET_CUR_VALUE && pkt->data_len == 1U, "bad xm pkt header");
    if (m->count < 256U) {
        m->recs[m->count].mode = pkt->mode;
        m->recs[m->count].val = pkt->data_buf[0];
        m->count++;
    }
    if (m->force_err != 0) {
        if (m->fail_only_mode < 0 || (int)pkt->mode == m->fail_only_mode) {
            return m->force_err;
        }
    }
    return 0;
}

static int count_mode_calls(const mock_ioctl_t *m, uint16_t mode)
{
    int c = 0;
    for (size_t i = 0U; i < m->count; ++i) {
        if (m->recs[i].mode == mode) c++;
    }
    return c;
}

static bool last_mode_val(const mock_ioctl_t *m, uint16_t mode, int32_t *out)
{
    for (size_t i = m->count; i > 0U; --i) {
        if (m->recs[i - 1U].mode == mode) {
            *out = m->recs[i - 1U].val;
            return true;
        }
    }
    return false;
}

typedef struct {
    uint16_t codes[32];
    size_t   count;
} mock_key_t;

static int mock_key_hook(uint16_t key_code, void *user)
{
    mock_key_t *k = (mock_key_t *)user;
    if (k->count < 32U) k->codes[k->count++] = key_code;
    return 0;
}

static void make_sandbox_root(char *out, size_t cap)
{
    const char *base = getenv("MOD09_TEST_TMPDIR");
    if (!base || !base[0]) {
        base = "${PAEONIA_WORKSPACE:-${UNIOHOS_WORKSPACE:-.}}/.build_tmp/mod09_wsb";
    }
    mkdir_p(base);
    snprintf(out, cap, "%s/ut_%d_XXXXXX", base, (int)getpid());
    char *res = mkdtemp(out);
    CHECK(res != NULL, "mkdtemp failed under %s (errno=%d)", base, errno);
}

/* T1: libhw_touchscreen.default.so 27-slot 0xd8 ABI & feature 6/9/11/14 + Fail-Closed */
static void test_t1_shim_vtable_and_features(const char *root)
{
    char tpdir[512], state_p[640];
    snprintf(tpdir, sizeof(tpdir), "%s/tp_host", root);
    snprintf(state_p, sizeof(state_p), "%s/tp_feature.state", tpdir);
    mkdir_p(tpdir);
    dijun_hwts_reset_state_for_test();
    setenv("DIJUN_TP_HOST_STATE_PATH", state_p, 1);

    CHECK(touchscreen_open(NULL) == -EINVAL, "touchscreen_open(NULL) must return -EINVAL");

    struct touchscreen_device *dev = NULL;
    CHECK(touchscreen_open(&dev) == 0 && dev != NULL, "touchscreen_open failed");
    if (!dev) return;

    void **raw_slots = (void **)dev;
    for (int i = 0; i < 27; ++i) {
        CHECK(raw_slots[i] != NULL, "vtable slot %d (+0x%02x) is NULL!", i, i * 8);
    }
    CHECK(dev->get_panel_number() == 1, "slot 0 get_panel_number must be 1");

    /* Call feature 14 BEFORE feature 6: verify tap= is NOT emitted prematurely */
    CHECK(dev->set_feature_config(14, "com.huawei.hmsapp.compass#-1#0") == 0, "feat 14 failed");
    char buf[1024];
    size_t blen = 0U;
    CHECK(touch_aod_read_file_safe(state_p, buf, sizeof(buf), &blen) == 0, "read state failed");
    CHECK(strstr(buf, "fg_pkg=com.huawei.hmsapp.compass\n") != NULL, "missing fg_pkg");
    CHECK(strstr(buf, "tap=") == NULL, "tap= must be omitted until feature=6 called");
    CHECK(strstr(buf, "seq=1\n") != NULL, "seq must be 1");

    /* feature 6, 9, 11, slot 22: ALL return 0 (never -2!) */
    CHECK(dev->set_feature_config(6, "1") == 0, "feat 6 '1' failed");
    CHECK(dev->set_feature_config(9, "2 0 0 1440 3200") == 0, "feat 9 failed");
    CHECK(dev->set_feature_config(11, "1") == 0, "feat 11 '1' failed");
    CHECK(dev->set_feature_config(11, "2") == 0, "feat 11 '2' failed");
    CHECK(dev->set_aft_orientation(3) == 0, "slot 22 orientation=3 failed");
    CHECK(dev->set_feature_config(6, "0") == 0, "feat 6 '0' failed");
    CHECK(touch_aod_read_file_safe(state_p, buf, sizeof(buf), &blen) == 0, "read state 2 failed");
    CHECK(strstr(buf, "seq=7\n") != NULL, "seq must be 7");
    CHECK(strstr(buf, "tap=0\n") != NULL, "tap=0 missing");
    CHECK(strstr(buf, "rect=2 0 0 1440 3200\n") != NULL, "rect missing");
    CHECK(strstr(buf, "tp_power=2\n") != NULL, "tp_power=2 missing");
    CHECK(strstr(buf, "orientation=3\n") != NULL, "orientation=3 missing");

    /* Invalid / injection inputs must return -EINVAL without advancing seq */
    CHECK(dev->set_feature_config(6, NULL) == -EINVAL, "feat 6 NULL");
    CHECK(dev->set_feature_config(6, "") == -EINVAL, "feat 6 empty");
    CHECK(dev->set_feature_config(6, "2") == -EINVAL, "feat 6 '2'");
    CHECK(dev->set_feature_config(6, "1\ntap=0") == -EINVAL, "feat 6 newline inject");
    CHECK(dev->set_feature_config(9, "-1 0 0 100 100") == -EINVAL, "feat 9 negative");
    CHECK(dev->set_feature_config(9, "2 0 0 1440") == -EINVAL, "feat 9 4-field");
    CHECK(dev->set_feature_config(9, "2 0 0 1440 3200 1") == -EINVAL, "feat 9 6-field");
    CHECK(dev->set_feature_config(9, "2 0 0 70000 100") == -EINVAL, "feat 9 overflow");
    CHECK(dev->set_feature_config(9, "2 0  0 1440 3200") == -EINVAL, "feat 9 double space");
    CHECK(dev->set_feature_config(11, "0") == -EINVAL, "feat 11 '0'");
    CHECK(dev->set_feature_config(11, "3") == -EINVAL, "feat 11 '3'");
    CHECK(dev->set_feature_config(14, "") == -EINVAL, "feat 14 empty");
    CHECK(dev->set_feature_config(14, "#-1#0") == -EINVAL, "feat 14 empty pkg");
    CHECK(dev->set_feature_config(14, "com.bad/pkg#0#0") == -EINVAL, "feat 14 slash");
    CHECK(dev->set_feature_config(14, "com..bad#0#0") == -EINVAL, "feat 14 dotdot");
    CHECK(dev->set_feature_config(14, "com.bad\ntap=1") == -EINVAL, "feat 14 newline");
    char over[310];
    memset(over, 'a', sizeof(over) - 1U);
    over[sizeof(over) - 1U] = '\0';
    CHECK(dev->set_feature_config(14, over) == -EINVAL, "feat 14 >=300 B rejected");
    CHECK(dev->set_aft_orientation(-1) == -EINVAL, "orient -1");
    CHECK(dev->set_aft_orientation(4) == -EINVAL, "orient 4");
    CHECK(dev->set_aft_orientation(90) == -EINVAL, "orient 90");

    /* Unsupported features -> Fail-Closed -EOPNOTSUPP */
    const int unsup_feats[] = {-1, 0, 1, 2, 3, 4, 5, 7, 8, 10, 12, 13, 15, 16, 20, 24, 32, 99};
    for (size_t i = 0U; i < sizeof(unsup_feats) / sizeof(unsup_feats[0]); ++i) {
        CHECK(dev->set_feature_config(unsup_feats[i], "1") == -EOPNOTSUPP,
              "unsupported feat %d must return -EOPNOTSUPP", unsup_feats[i]);
    }
    CHECK(touch_aod_read_file_safe(state_p, buf, sizeof(buf), &blen) == 0, "re-read state");
    CHECK(strstr(buf, "seq=7\n") != NULL, "failed calls must not advance seq");

    /* All 22 unsupported vtable slots -> Fail-Closed -EOPNOTSUPP */
    CHECK(dev->set_glove_mode(1) == -EOPNOTSUPP, "slot 1");
    CHECK(dev->set_cover_mode(1) == -EOPNOTSUPP, "slot 2");
    CHECK(dev->set_cover_window_size(0, 0, 10, 10) == -EOPNOTSUPP, "slot 3");
    CHECK(dev->set_roi_enable(1) == -EOPNOTSUPP, "slot 4");
    CHECK(dev->get_roi_enable_status() == -EOPNOTSUPP, "slot 5");
    CHECK(dev->get_roi_data(NULL, 0) == -EOPNOTSUPP, "slot 6");
    CHECK(dev->get_chip_info(NULL, 0) == -EOPNOTSUPP, "slot 7");
    CHECK(dev->set_easy_weakup_gesture(1) == -EOPNOTSUPP, "slot 8");
    CHECK(dev->set_easy_weakup_gesture_report_enable(1) == -EOPNOTSUPP, "slot 9");
    CHECK(dev->get_easy_weakup_guesture_data(NULL, 0) == -EOPNOTSUPP, "slot 10");
    CHECK(dev->set_doze_mode(1) == -EOPNOTSUPP, "slot 11");
    CHECK(dev->get_diff_data_frame(NULL, 0) == -EOPNOTSUPP, "slot 12");
    CHECK(dev->capacitance_mmi_test(NULL, NULL) == -EOPNOTSUPP, "slot 14");
    CHECK(dev->capacitance_running_test(NULL, NULL) == -EOPNOTSUPP, "slot 15");
    CHECK(dev->calibration_test(NULL, NULL) == -EOPNOTSUPP, "slot 16");
    CHECK(dev->snr_test(NULL, NULL) == -EOPNOTSUPP, "slot 17");
    CHECK(dev->get_event_data(NULL, NULL) == -EOPNOTSUPP, "slot 18");
    CHECK(dev->get_callback_event(NULL, NULL) == -EOPNOTSUPP, "slot 19");
    CHECK(dev->run_command(NULL, NULL, NULL, 0) == -EOPNOTSUPP, "slot 20");
    CHECK(dev->set_aft_enable(1) == -EOPNOTSUPP, "slot 21");
    CHECK(dev->set_aft_config("x") == -EOPNOTSUPP, "slot 23");
    CHECK(dev->excute_aptouch_command(0, NULL, NULL, 0) == -EOPNOTSUPP, "slot 25");
    CHECK(dev->get_touch_pos(NULL, NULL) == -EOPNOTSUPP, "slot 26");

    CHECK(count_tmp_files(tpdir) == 0, "stray tmp file in %s", tpdir);
    CHECK(dev->close(NULL) == 0, "close(NULL) must return 0");
    CHECK(dev->close(dev) == 0, "close(dev) must return 0");
    printf("[PASS] T1 libhw_touchscreen 0xd8 27-slot ABI + feature 6/9/11/14 + Fail-Closed\n");
}

/* T2: Path canonicalization & O_NOFOLLOW symlink/double-slash/dot/FIFO/dir rejection */
static void test_t2_shim_path_and_symlink_attacks(const char *root)
{
    char real_dir[512], sub_dir[600], sym_parent[600], sym_leaf[640], victim[640];
    char fifo_p[640], dir_target[640], bad_p[700];
    snprintf(real_dir, sizeof(real_dir), "%s/t2_real", root);
    snprintf(sub_dir, sizeof(sub_dir), "%s/sub", real_dir);
    snprintf(sym_parent, sizeof(sym_parent), "%s/t2_symdir", root);
    snprintf(victim, sizeof(victim), "%s/victim.txt", root);
    snprintf(sym_leaf, sizeof(sym_leaf), "%s/leaf_sym.state", real_dir);
    snprintf(fifo_p, sizeof(fifo_p), "%s/fifo.state", real_dir);
    snprintf(dir_target, sizeof(dir_target), "%s/dir.state", real_dir);
    mkdir_p(sub_dir);
    mkdir_p(dir_target);
    write_str(victim, "UNTOUCHED\n");
    CHECK(symlink(real_dir, sym_parent) == 0, "symlink parent");
    CHECK(symlink(victim, sym_leaf) == 0, "symlink leaf");
    CHECK(mkfifo(fifo_p, 0644) == 0, "mkfifo");

    dijun_hwts_reset_state_for_test();
    struct touchscreen_device *dev = NULL;
    CHECK(touchscreen_open(&dev) == 0 && dev != NULL, "open dev");
    if (!dev) return;

    /* Leaf symlink -> -ELOOP */
    setenv("DIJUN_TP_HOST_STATE_PATH", sym_leaf, 1);
    CHECK(dev->set_feature_config(6, "1") == -ELOOP, "leaf symlink must fail -ELOOP");

    /* Direct parent symlink -> -ELOOP */
    snprintf(bad_p, sizeof(bad_p), "%s/tp_feature.state", sym_parent);
    setenv("DIJUN_TP_HOST_STATE_PATH", bad_p, 1);
    CHECK(dev->set_feature_config(6, "1") == -ELOOP, "parent symlink must fail -ELOOP");

    /* Grandparent symlink -> -ELOOP */
    snprintf(bad_p, sizeof(bad_p), "%s/sub/tp_feature.state", sym_parent);
    setenv("DIJUN_TP_HOST_STATE_PATH", bad_p, 1);
    CHECK(dev->set_feature_config(6, "1") == -ELOOP, "grandparent symlink must fail -ELOOP");

    /* Double slash // -> -EINVAL */
    snprintf(bad_p, sizeof(bad_p), "%s//tp_feature.state", real_dir);
    setenv("DIJUN_TP_HOST_STATE_PATH", bad_p, 1);
    CHECK(dev->set_feature_config(6, "1") == -EINVAL, "double slash // must fail -EINVAL");

    /* /./ segment -> -EINVAL */
    snprintf(bad_p, sizeof(bad_p), "%s/./tp_feature.state", real_dir);
    setenv("DIJUN_TP_HOST_STATE_PATH", bad_p, 1);
    CHECK(dev->set_feature_config(6, "1") == -EINVAL, "/./ must fail -EINVAL");

    /* Trailing /. -> -EINVAL */
    snprintf(bad_p, sizeof(bad_p), "%s/.", real_dir);
    setenv("DIJUN_TP_HOST_STATE_PATH", bad_p, 1);
    CHECK(dev->set_feature_config(6, "1") == -EINVAL, "trailing /. must fail -EINVAL");

    /* /../ traversal -> -EINVAL */
    snprintf(bad_p, sizeof(bad_p), "%s/sub/../tp_feature.state", real_dir);
    setenv("DIJUN_TP_HOST_STATE_PATH", bad_p, 1);
    CHECK(dev->set_feature_config(6, "1") == -EINVAL, "/../ must fail -EINVAL");

    /* Trailing slash -> -EINVAL */
    snprintf(bad_p, sizeof(bad_p), "%s/tp_feature.state/", real_dir);
    setenv("DIJUN_TP_HOST_STATE_PATH", bad_p, 1);
    CHECK(dev->set_feature_config(6, "1") == -EINVAL, "trailing / must fail -EINVAL");

    /* Relative path, empty path, root child -> -EINVAL */
    setenv("DIJUN_TP_HOST_STATE_PATH", "tp_feature.state", 1);
    CHECK(dev->set_feature_config(6, "1") == -EINVAL, "relative path rejected");
    setenv("DIJUN_TP_HOST_STATE_PATH", "", 1);
    CHECK(dev->set_feature_config(6, "1") == -EINVAL, "empty path rejected");
    setenv("DIJUN_TP_HOST_STATE_PATH", "/tp_feature.state", 1);
    CHECK(dev->set_feature_config(6, "1") == -EINVAL, "root-level path rejected");

    /* FIFO target & directory target -> -EINVAL without blocking */
    setenv("DIJUN_TP_HOST_STATE_PATH", fifo_p, 1);
    CHECK(dev->set_feature_config(6, "1") == -EINVAL, "FIFO target rejected");
    setenv("DIJUN_TP_HOST_STATE_PATH", dir_target, 1);
    CHECK(dev->set_feature_config(6, "1") == -EINVAL, "dir target rejected");

    /* Verify victim untouched & g_state rolled back so first valid write is seq=1 */
    char vbuf[64];
    size_t vlen = 0U;
    CHECK(touch_aod_read_file_safe(victim, vbuf, sizeof(vbuf), &vlen) == 0 &&
          strcmp(vbuf, "UNTOUCHED\n") == 0, "victim was modified!");

    snprintf(bad_p, sizeof(bad_p), "%s/good.state", real_dir);
    setenv("DIJUN_TP_HOST_STATE_PATH", bad_p, 1);
    CHECK(dev->set_feature_config(6, "1") == 0, "valid write after rollback");
    char gbuf[256];
    CHECK(touch_aod_read_file_safe(bad_p, gbuf, sizeof(gbuf), &vlen) == 0 &&
          strstr(gbuf, "seq=1\n") != NULL, "rollback must keep seq=1 on first good write");
    CHECK(count_tmp_files(real_dir) == 0, "zero stray tmp files in t2_real");

    /* Also test touch_aod_read_file_safe & aod_read_reg_file_safe against the same attacks */
    CHECK(touch_aod_read_file_safe(sym_leaf, gbuf, sizeof(gbuf), NULL) == -ELOOP, "reader leaf sym");
    snprintf(bad_p, sizeof(bad_p), "%s/good.state", sym_parent);
    CHECK(touch_aod_read_file_safe(bad_p, gbuf, sizeof(gbuf), NULL) == -ELOOP, "reader parent sym");
    snprintf(bad_p, sizeof(bad_p), "%s//good.state", real_dir);
    CHECK(touch_aod_read_file_safe(bad_p, gbuf, sizeof(gbuf), NULL) == -EINVAL, "reader //");
    snprintf(bad_p, sizeof(bad_p), "%s/./good.state", real_dir);
    CHECK(touch_aod_read_file_safe(bad_p, gbuf, sizeof(gbuf), NULL) == -EINVAL, "reader /./");
    CHECK(touch_aod_read_file_safe(fifo_p, gbuf, sizeof(gbuf), NULL) == -EINVAL, "reader FIFO");
    CHECK(aod_read_reg_file_safe(sym_leaf, gbuf, sizeof(gbuf), NULL) == -ELOOP, "aod reader sym");
    CHECK(aod_read_reg_file_safe(fifo_p, gbuf, sizeof(gbuf), NULL) == -EINVAL, "aod reader FIFO");

    /* Regression: search-only (0111, simulating /data/vendor 0771 root:root for uid=5000 tp_host)
     * ancestor directories MUST succeed via O_PATH while still rejecting symlinks with -ELOOP! */
    char d0111[560], d0111_v[600], d0111_tp[640], d0111_st[700], d0111_sym[640], d0111_sym_st[700];
    snprintf(d0111, sizeof(d0111), "%s/t2_dac0111", root);
    snprintf(d0111_v, sizeof(d0111_v), "%s/vendor", d0111);
    snprintf(d0111_tp, sizeof(d0111_tp), "%s/tp_host", d0111_v);
    snprintf(d0111_st, sizeof(d0111_st), "%s/tp_feature.state", d0111_tp);
    snprintf(d0111_sym, sizeof(d0111_sym), "%s/tp_sym", d0111_v);
    snprintf(d0111_sym_st, sizeof(d0111_sym_st), "%s/tp_feature.state", d0111_sym);
    mkdir_p(d0111_tp);
    CHECK(symlink(d0111_tp, d0111_sym) == 0, "symlink inside 0111 parent");
    CHECK(chmod(d0111_v, 0111) == 0 && chmod(d0111, 0111) == 0, "chmod 0111 parents");
    setenv("DIJUN_TP_HOST_STATE_PATH", d0111_st, 1);
    CHECK(dev->set_feature_config(6, "1") == 0, "shim feat6 through 0111 ancestor dirs");
    CHECK(dev->set_feature_config(14, "com.tencent.tmgp.sgame#-1#0") == 0, "shim feat14 through 0111");
    CHECK(dev->set_aft_orientation(1) == 0, "shim slot22 through 0111");
    CHECK(touch_aod_read_file_safe(d0111_st, gbuf, sizeof(gbuf), &vlen) == 0 &&
          strstr(gbuf, "orientation=1\n") != NULL, "touch reader through 0111 ancestor dirs");
    CHECK(aod_read_reg_file_safe(d0111_st, gbuf, sizeof(gbuf), &vlen) == 0 &&
          strstr(gbuf, "tap=1\n") != NULL, "aod reader through 0111 ancestor dirs");
    setenv("DIJUN_TP_HOST_STATE_PATH", d0111_sym_st, 1);
    CHECK(dev->set_feature_config(6, "0") == -ELOOP, "symlink inside 0111 dir rejected -ELOOP");
    CHECK(touch_aod_read_file_safe(d0111_sym_st, gbuf, sizeof(gbuf), NULL) == -ELOOP,
          "reader symlink inside 0111 dir rejected -ELOOP");
    CHECK(aod_read_reg_file_safe(d0111_sym_st, gbuf, sizeof(gbuf), NULL) == -ELOOP,
          "aod reader symlink inside 0111 dir rejected -ELOOP");
    (void)chmod(d0111, 0755);
    (void)chmod(d0111_v, 0755);

    dev->close(dev);
    printf("[PASS] T2 O_NOFOLLOW leaf/parent/grandparent symlink + 0111 O_PATH + // + /./ + /../ + FIFO rejected\n");
}

/* T3 & T4: mode 1011 (300/240, 6-tier whitelist, PWR_ON only, zero mode 9) + mode 1010 NO-OP */
static void test_t3_t4_report_rate_and_chg_noop(const char *root)
{
    const int32_t ok_rates[] = {60, 68, 120, 135, 240, 300};
    const int32_t bad_rates[] = {-1, 0, 1, 2, 30, 59, 61, 90, 119, 144, 200, 241, 299, 301, 480, 1000};
    for (size_t i = 0U; i < sizeof(ok_rates) / sizeof(ok_rates[0]); ++i) {
        CHECK(touch_aod_is_valid_report_rate(ok_rates[i]) == 1, "rate %d must be valid", ok_rates[i]);
    }
    for (size_t i = 0U; i < sizeof(bad_rates) / sizeof(bad_rates[0]); ++i) {
        CHECK(touch_aod_is_valid_report_rate(bad_rates[i]) == 0, "rate %d must be invalid", bad_rates[i]);
    }

    char vdir[512], tp_conf[600];
    snprintf(vdir, sizeof(vdir), "%s/t3_vdir", root);
    snprintf(tp_conf, sizeof(tp_conf), "%s/touch_profile.conf", vdir);
    mkdir_p(vdir);
    write_str(tp_conf,
              "edge_reject_level=2\n"
              "game_touch_boost=0\n"
              "fastchg_antinoise_auto=1\n"
              "normal_report_rate_hz=2\n"   /* invalid -> must fall back to 240 */
              "game_report_rate_hz=90\n"    /* invalid -> must fall back to 300 */
              "game_packages=com.example.mygame,com.example.racer\n");

    touch_aod_ctx_t ctx;
    mock_ioctl_t mio;
    memset(&mio, 0, sizeof(mio));
    mio.fail_only_mode = -1;
    touch_aod_init(&ctx, vdir, root, "/nonexistent");
    ctx.ioctl_hook = mock_ioctl_hook;
    ctx.ioctl_user = &mio;
    CHECK(touch_aod_reload_policy(&ctx) == 0, "reload policy");
    CHECK(ctx.policy.normal_report_rate_hz == 240, "invalid normal rate ignored");
    CHECK(ctx.policy.game_report_rate_hz == 300, "invalid game rate ignored");

    /* Screen OFF: mode 1011 MUST be deferred (not sent!) and no backoff timer set */
    touch_aod_update_environment(&ctx, 0U, 50.0f, 0U, 0U);
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 1, 0, 1000ULL) == 0, "sync off");
    CHECK(count_mode_calls(&mio, XM_TOUCH_MODE_REPORT_RATE) == 0, "legacy mode 9 MUST NEVER be sent");
    CHECK(count_mode_calls(&mio, XM_TOUCH_MODE_REPORT_RATE_62) == 0, "mode 1011 blocked when screen_on=0");
    CHECK(count_mode_calls(&mio, XM_TOUCH_MODE_CHARGING_STATE) == 0, "mode 1010 NO-OP MUST NOT be sent");
    CHECK(ctx.applied_report_rate == -1, "applied_report_rate remains -1 while deferred");
    CHECK(ctx.rate_deferred_screen_off == 1U, "rate_deferred_screen_off incremented");
    CHECK(touch_aod_next_retry_timeout_ms(&ctx, 1000ULL) == -1, "deferred rate must not block deep sleep");
    CHECK(ctx.applied_chg_state == -1 && ctx.observed_chg_state == XM_CHG_STATE_WIRED_FAST,
          "mode 1010 telemetry only");

    /* Toggle wireless/none -> still zero mode 1010 ioctls */
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 1, 1100ULL) == 0, "sync wireless");
    CHECK(ctx.observed_chg_state == XM_CHG_STATE_WIRELESS_FAST, "wireless observed");
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 1200ULL) == 0, "sync unchg");
    CHECK(ctx.observed_chg_state == XM_CHG_STATE_NONE, "none observed");
    CHECK(count_mode_calls(&mio, XM_TOUCH_MODE_CHARGING_STATE) == 0, "still 0 ioctl 1010");
    CHECK(ctx.chg_noop_telemetry_events == 3U, "3 telemetry updates");

    /* Screen ON (PWR_ON): emits mode 1011 = 240 */
    touch_aod_update_environment(&ctx, 0U, 50.0f, 1U, 0U);
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 2000ULL) == 0, "sync on");
    int32_t rate_v = -1;
    CHECK(last_mode_val(&mio, XM_TOUCH_MODE_REPORT_RATE_62, &rate_v) && rate_v == 240,
          "expected 1011=240, got %d", rate_v);
    CHECK(ctx.applied_report_rate == 240, "applied_report_rate=240");

    /* Foreground game package via tp_feature.state -> mode 0=1, mode 1011=300 */
    const char *gm_txt = "seq=1\nfg_pkg=com.tencent.tmgp.sgame\nmono_ms=2100\n";
    CHECK(touch_aod_apply_tp_feature_text(&ctx, gm_txt, strlen(gm_txt), 2100ULL) == 0, "apply game pkg");
    CHECK(ctx.tp_host_game_match == 1U, "sgame matched");
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 2100ULL) == 0, "sync game");
    int32_t game_v = -1;
    CHECK(last_mode_val(&mio, XM_TOUCH_MODE_GAME, &game_v) && game_v == 1, "game mode 0=1");
    CHECK(last_mode_val(&mio, XM_TOUCH_MODE_REPORT_RATE_62, &rate_v) && rate_v == 300,
          "expected 1011=300, got %d", rate_v);

    /* Custom whitelist exact match (reject prefix spoof) */
    CHECK(touch_aod_is_game_package("com.example.mygame#0#1", ctx.policy.extra_game_pkgs) == 1, "extra exact");
    CHECK(touch_aod_is_game_package("com.example.mygame2#0#1", ctx.policy.extra_game_pkgs) == 0, "no prefix match");

    /* Switch back to non-game -> mode 0=0, mode 1011=240 */
    const char *ng_txt = "seq=2\nfg_pkg=com.huawei.hmsapp.compass\nmono_ms=2200\n";
    CHECK(touch_aod_apply_tp_feature_text(&ctx, ng_txt, strlen(ng_txt), 2200ULL) == 0, "apply non-game");
    CHECK(ctx.tp_host_game_match == 0U, "compass not game");
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 2200ULL) == 0, "sync normal");
    CHECK(last_mode_val(&mio, XM_TOUCH_MODE_GAME, &game_v) && game_v == 0, "game mode 0=0");
    CHECK(last_mode_val(&mio, XM_TOUCH_MODE_REPORT_RATE_62, &rate_v) && rate_v == 240, "back to 240");

    /* Dedup while staying ON, re-sync after OFF -> ON resume */
    int before_cnt = count_mode_calls(&mio, XM_TOUCH_MODE_REPORT_RATE_62);
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 2300ULL) == 0, "dedup sync");
    CHECK(count_mode_calls(&mio, XM_TOUCH_MODE_REPORT_RATE_62) == before_cnt, "must dedup when ON");
    touch_aod_update_environment(&ctx, 0U, 50.0f, 0U, 0U);
    touch_aod_update_environment(&ctx, 0U, 50.0f, 1U, 0U);
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 2400ULL) == 0, "resume re-sync");
    CHECK(count_mode_calls(&mio, XM_TOUCH_MODE_REPORT_RATE_62) == before_cnt + 1, "re-sync on resume");
    CHECK(count_mode_calls(&mio, XM_TOUCH_MODE_REPORT_RATE) == 0, "zero mode 9 overall");

    /* Also verify benign single trailing slash on vendor_dir works while // fails */
    char vdir_slash[520];
    snprintf(vdir_slash, sizeof(vdir_slash), "%s/", vdir);
    touch_aod_ctx_t ctx_sl;
    touch_aod_init(&ctx_sl, vdir_slash, root, "/nonexistent");
    CHECK(touch_aod_reload_policy(&ctx_sl) == 0 && ctx_sl.policy.edge_reject_level == 2U,
          "benign trailing slash on vendor_dir handled");

    /* Coldboot health sync updates applied_report_rate=240 to avoid duplicate immediate 1011=240 */
    ctx.applied_report_rate = -1;
    int cb_before = count_mode_calls(&mio, XM_TOUCH_MODE_REPORT_RATE_62);
    CHECK(touch_aod_coldboot_health_sync(&ctx, 2450ULL) == 0, "coldboot sync");
    CHECK(ctx.applied_report_rate == 240, "coldboot sync caches applied_report_rate=240");
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 2460ULL) == 0, "post-coldboot dedup");
    CHECK(count_mode_calls(&mio, XM_TOUCH_MODE_REPORT_RATE_62) == cb_before + 1,
          "no duplicate 1011=240 right after coldboot sync");

    /* Snapshot documents kernel_auto_noop */
    CHECK(touch_aod_write_state_snapshot(&ctx) == 0, "write snapshot");
    char sp[600], sbuf[1600];
    snprintf(sp, sizeof(sp), "%s/touch_aod.state", vdir);
    size_t slen = 0U;
    CHECK(touch_aod_read_file_safe(sp, sbuf, sizeof(sbuf), &slen) == 0, "read snapshot");
    CHECK(strstr(sbuf, "chg_mode61_status=kernel_auto_noop\n") != NULL, "missing noop marker");
    CHECK(strstr(sbuf, "applied_chg_state=-1\n") != NULL, "applied_chg_state must stay -1");
    printf("[PASS] T3+T4 mode 1011 (300/240, 6-tier, PWR_ON, 0x mode 9) + mode 1010 kernel NO-OP\n");
}

/* T5: Failure never caches applied_* + exponential backoff 500ms -> 2s -> 5s + poll(-1) */
static void test_t5_backoff_and_no_cache_on_fail(const char *root)
{
    char vdir[512];
    snprintf(vdir, sizeof(vdir), "%s/t5_vdir", root);
    mkdir_p(vdir);

    touch_aod_ctx_t ctx;
    mock_ioctl_t mio;
    memset(&mio, 0, sizeof(mio));
    mio.force_err = -EIO;
    mio.fail_only_mode = -1;
    touch_aod_init(&ctx, vdir, root, "/nonexistent");
    ctx.ioctl_hook = mock_ioctl_hook;
    ctx.ioctl_user = &mio;
    touch_aod_update_environment(&ctx, 0U, 50.0f, 1U, 0U);

    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 1000ULL) == -EIO, "first fail");
    CHECK(ctx.applied_single_tap == -1 && ctx.applied_double_tap == -1 &&
          ctx.applied_edge_level == -1 && ctx.applied_game_boost == -1 &&
          ctx.applied_report_rate == -1 && ctx.applied_nonui_mode == -1,
          "failed modes must NOT be cached in applied_*");
    CHECK(ctx.hw_sync_pending == 1U, "pending=1");
    CHECK(touch_aod_next_retry_timeout_ms(&ctx, 1000ULL) == 500, "stage0=500ms");
    CHECK(touch_aod_next_retry_timeout_ms(&ctx, 1499ULL) == 1, "rem=1ms");

    size_t calls_before = mio.count;
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 1200ULL) == -EAGAIN, "early call gated");
    CHECK(mio.count == calls_before, "early call emits 0 ioctls");

    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 1500ULL) == -EIO, "retry1 fail");
    CHECK(ctx.ioctl_retries == 1U, "retries=1");
    CHECK(touch_aod_next_retry_timeout_ms(&ctx, 1500ULL) == 2000, "stage1=2000ms");

    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 3500ULL) == -EIO, "retry2 fail");
    CHECK(ctx.ioctl_retries == 2U, "retries=2");
    CHECK(touch_aod_next_retry_timeout_ms(&ctx, 3500ULL) == 5000, "stage2=5000ms");

    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 8500ULL) == -EIO, "retry3 fail");
    CHECK(touch_aod_next_retry_timeout_ms(&ctx, 8500ULL) == 5000, "capped at 5000ms");

    /* Partial failure: only mode 17 fails -> others commit, mode 17 stays -1 */
    mio.fail_only_mode = (int)XM_TOUCH_MODE_NONUI;
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 13500ULL) == -EIO, "partial fail on mode 17");
    CHECK(ctx.applied_single_tap == 1 && ctx.applied_double_tap == 1 &&
          ctx.applied_edge_level == 2 && ctx.applied_report_rate == 240,
          "succeeding modes committed");
    CHECK(ctx.applied_nonui_mode == -1 && ctx.hw_sync_pending == 1U,
          "failing mode 17 stays -1 and pending");

    /* Recovery: clears pending & returns poll(-1) for #10B deep sleep */
    mio.force_err = 0;
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 18500ULL) == 0, "recovery ok");
    CHECK(ctx.applied_nonui_mode == 0 && ctx.hw_sync_pending == 0U &&
          ctx.hw_sync_retry_stage == 0U, "backoff cleared");
    CHECK(touch_aod_next_retry_timeout_ms(&ctx, 18500ULL) == -1, "poll(-1) restored on success");
    printf("[PASS] T5 strict ioctl error check + 500ms->2s->5s backoff + poll(-1) recovery\n");
}

/* T6: DATA_MODE_17 NONUI pocket lock hysteresis (5.0f lux, mode 1/2) & DATA_MODE_8 orientation */
static void test_t6_nonui_hysteresis_and_orientation(const char *root)
{
    char vdir[512], conf[600];
    snprintf(vdir, sizeof(vdir), "%s/t6_vdir", root);
    snprintf(conf, sizeof(conf), "%s/aod_gesture.conf", vdir);
    mkdir_p(vdir);

    touch_aod_ctx_t ctx;
    mock_ioctl_t mio;
    memset(&mio, 0, sizeof(mio));
    mio.fail_only_mode = -1;
    touch_aod_init(&ctx, vdir, root, "/nonexistent");
    ctx.ioctl_hook = mock_ioctl_hook;
    ctx.ioctl_user = &mio;

    CHECK(fabsf(ctx.policy.pocket_lux_max - 5.0f) < 0.001f, "default pocket_lux_max=5.0f");
    CHECK(ctx.policy.nonui_pocket_mode == 1U, "default nonui=1 (keep FOD)");

    touch_aod_update_environment(&ctx, 1U, 5.1f, 0U, 0U);
    CHECK(touch_aod_is_pocket_occluded(&ctx) == 0, "5.1 lux must stay clear");
    touch_aod_update_environment(&ctx, 1U, 5.0f, 0U, 0U);
    CHECK(touch_aod_is_pocket_occluded(&ctx) == 1, "5.0 lux must enter pocket lock");
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 1000ULL) == 0, "sync nonui=1");
    int32_t nv = -1;
    CHECK(last_mode_val(&mio, XM_TOUCH_MODE_NONUI, &nv) && nv == 1, "DATA_MODE_17=1");

    /* Hysteresis deadband (5.0..10.0]: stays occluded without ioctl chatter */
    int n_before = count_mode_calls(&mio, XM_TOUCH_MODE_NONUI);
    touch_aod_update_environment(&ctx, 1U, 8.0f, 0U, 0U);
    CHECK(touch_aod_is_pocket_occluded(&ctx) == 1, "8.0 lux held occluded by hysteresis");
    touch_aod_update_environment(&ctx, 1U, 10.0f, 0U, 0U);
    CHECK(touch_aod_is_pocket_occluded(&ctx) == 1, "10.0 lux held occluded");
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 1100ULL) == 0, "sync deadband");
    CHECK(count_mode_calls(&mio, XM_TOUCH_MODE_NONUI) == n_before, "zero chatter in deadband");

    /* > 10.0f exits */
    touch_aod_update_environment(&ctx, 1U, 10.1f, 0U, 0U);
    CHECK(touch_aod_is_pocket_occluded(&ctx) == 0, "10.1 lux exits");
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 1200ULL) == 0, "sync nonui=0");
    CHECK(last_mode_val(&mio, XM_TOUCH_MODE_NONUI, &nv) && nv == 0, "DATA_MODE_17=0");

    /* Re-enter in dark (4.5f, proves old 0.5f fixed), exit immediately on prox_near=0 even at 0 lux */
    touch_aod_update_environment(&ctx, 1U, 4.5f, 0U, 0U);
    CHECK(touch_aod_is_pocket_occluded(&ctx) == 1, "4.5 lux occluded");
    touch_aod_update_environment(&ctx, 0U, 0.0f, 0U, 0U);
    CHECK(touch_aod_is_pocket_occluded(&ctx) == 0, "prox=0 immediately exits in dark room");

    /* Configurable mode 2 + lux 8.0f */
    write_str(conf, "pocket_guard=1\npocket_lux_max=8.0\nnonui_pocket_mode=2\n");
    CHECK(touch_aod_reload_policy(&ctx) == 0, "reload nonui=2");
    touch_aod_update_environment(&ctx, 1U, 7.5f, 0U, 0U);
    CHECK(touch_aod_is_pocket_occluded(&ctx) == 1, "7.5 <= 8.0 occluded");
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 1300ULL) == 0, "sync nonui=2");
    CHECK(last_mode_val(&mio, XM_TOUCH_MODE_NONUI, &nv) && nv == 2, "DATA_MODE_17=2");

    /* Orientation DATA_MODE_8 via tp_feature.state */
    const char *otxt = "seq=10\norientation=2\n";
    CHECK(touch_aod_apply_tp_feature_text(&ctx, otxt, strlen(otxt), 1400ULL) == 0, "apply orient");
    CHECK(touch_aod_sync_hw_modes_at(&ctx, 0, 0, 1400ULL) == 0, "sync orient");
    int32_t ov = -1;
    CHECK(last_mode_val(&mio, XM_TOUCH_MODE_ORIENTATION, &ov) && ov == 2, "DATA_MODE_8=2");
    CHECK(touch_aod_set_orientation(&ctx, 4) == -EINVAL, "orient=4 rejected");
    CHECK(touch_aod_set_orientation(&ctx, -1) == -EINVAL, "orient=-1 rejected");
    printf("[PASS] T6 DATA_MODE_17 NONUI (5.0f, hysteresis, 1/2) + DATA_MODE_8 orientation\n");
}

/* T7: KEY_GOTO single consumer, zero duplicate TAP_WAKE, forward_wakeup_uinput=0|1 */
static void test_t7_single_consumer_and_ipc(const char *root)
{
    char vdir[512], sock_p[104], aod_conf[600];
    snprintf(vdir, sizeof(vdir), "%s/t7_v", root);
    snprintf(aod_conf, sizeof(aod_conf), "%s/aod.conf", vdir);
    mkdir_p(vdir);

    /* Keep AF_UNIX sun_path strictly < 108 B */
    snprintf(sock_p, sizeof(sock_p), "%s/t7.sock", root);
    int rx = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(rx >= 0, "ipc sock create");
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    CHECK(strlen(sock_p) < sizeof(sun.sun_path), "sock path too long: %s", sock_p);
    memcpy(sun.sun_path, sock_p, strlen(sock_p) + 1U);
    (void)unlink(sock_p);
    CHECK(bind(rx, (const struct sockaddr *)&sun, (socklen_t)sizeof(sun)) == 0,
          "bind %s failed errno=%d", sock_p, errno);
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    touch_aod_ctx_t tctx;
    mock_key_t mkey;
    memset(&mkey, 0, sizeof(mkey));
    touch_aod_init(&tctx, vdir, root, "/nonexistent");
    tctx.key_hook = mock_key_hook;
    tctx.key_user = &mkey;
    touch_aod_update_environment(&tctx, 0U, 100.0f, 0U, 0U);

    /* KEY_GOTO in touch_aod_core MUST emit ZERO DIJUN_AOD_CMD_TAP_WAKE packets! */
    CHECK(touch_aod_handle_gesture_key(&tctx, TOUCH_KEY_GOTO_SINGLE_TAP, 10000ULL) == 0, "goto shadow");
    CHECK(tctx.last_written_bri == 0U, "touch_aod_core does not drive AOD bri");
    struct dijun_aod_ipc_msg msg;
    CHECK(recv(rx, &msg, sizeof(msg), MSG_DONTWAIT) < 0 && errno == EAGAIN,
          "touch_aod_core MUST NOT emit DIJUN_AOD_CMD_TAP_WAKE!");
    CHECK(touch_aod_tick(&tctx, 15000ULL) == -1, "shadow expire");
    CHECK(recv(rx, &msg, sizeof(msg), MSG_DONTWAIT) < 0 && errno == EAGAIN,
          "shadow expire MUST NOT emit duplicate DWELL_EXPIRE!");

    /* smart_aod_core emits EXACTLY ONE 32B DIJUN_AOD_CMD_TAP_WAKE */
    smart_aod_ctx_t sctx;
    CHECK(smart_aod_init(&sctx, vdir, root) == 0, "smart init");
    while (recv(rx, &msg, sizeof(msg), MSG_DONTWAIT) > 0) {}
    CHECK(smart_aod_trigger(&sctx, SMART_AOD_TRIG_SINGLE_TAP, 20000ULL) == 1, "smart goto trigger");
    ssize_t rn = recv(rx, &msg, sizeof(msg), MSG_DONTWAIT);
    CHECK(rn == 32 && msg.magic == DIJUN_AOD_IPC_MAGIC &&
          msg.version == DIJUN_AOD_IPC_VERSION && msg.cmd == DIJUN_AOD_CMD_TAP_WAKE &&
          msg.dwell_ms == 5000U, "sole 32B TAP_WAKE packet expected (rn=%zd cmd=%u)", rn, msg.cmd);
    CHECK(recv(rx, &msg, sizeof(msg), MSG_DONTWAIT) < 0, "no second TAP_WAKE packet");
    smart_aod_destroy(&sctx);
    while (recv(rx, &msg, sizeof(msg), MSG_DONTWAIT) > 0) {}

    /* forward_wakeup_uinput=0 vs 1 */
    tctx.policy.forward_wakeup_uinput = 0U;
    touch_aod_update_environment(&tctx, 0U, 100.0f, 0U, 0U);
    CHECK(touch_aod_handle_gesture_key(&tctx, TOUCH_KEY_WAKEUP, 30000ULL) == 0, "dt2w no-fwd");
    CHECK(mkey.count == 0U && tctx.dt2w_wakeups == 1U, "uinput suppressed when forward=0");
    tctx.policy.forward_wakeup_uinput = 1U;
    touch_aod_update_environment(&tctx, 0U, 100.0f, 0U, 0U);
    CHECK(touch_aod_handle_gesture_key(&tctx, TOUCH_KEY_WAKEUP, 31000ULL) == 0, "dt2w fwd");
    CHECK(mkey.count == 1U && mkey.codes[0] == TOUCH_KEY_POWER, "uinput emitted KEY_POWER when forward=1");

    /* tp_host tap=0/1 relays FORCE_OFF without spam; aod.conf force_off=1 always wins */
    const char *t_off = "seq=1\ntap=0\n";
    CHECK(touch_aod_apply_tp_feature_text(&tctx, t_off, strlen(t_off), 32000ULL) == 0, "tap=0");
    rn = recv(rx, &msg, sizeof(msg), MSG_DONTWAIT);
    CHECK(rn == 32 && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 1U, "FORCE_OFF=1");
    const char *fg_only = "seq=2\ntap=0\nfg_pkg=com.huawei.hmsapp.compass\n";
    CHECK(touch_aod_apply_tp_feature_text(&tctx, fg_only, strlen(fg_only), 32100ULL) == 0, "fg spam");
    CHECK(recv(rx, &msg, sizeof(msg), MSG_DONTWAIT) < 0, "unchanged tap must not spam IPC");
    const char *t_on = "seq=3\ntap=1\n";
    CHECK(touch_aod_apply_tp_feature_text(&tctx, t_on, strlen(t_on), 32200ULL) == 0, "tap=1");
    rn = recv(rx, &msg, sizeof(msg), MSG_DONTWAIT);
    CHECK(rn == 32 && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 0U, "FORCE_OFF=0");

    write_str(aod_conf, "# enable=0 comment ignored\nforce_off=1\n");
    CHECK(touch_aod_reload_policy(&tctx) == 0 && tctx.policy.force_aod_off == 1U, "hard seal active");
    /* Policy reload must immediately emit FORCE_OFF=1 when tp_host_tap_override >= 0 */
    rn = recv(rx, &msg, sizeof(msg), MSG_DONTWAIT);
    CHECK(rn == 32 && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 1U,
          "reload emits immediate FORCE_OFF=1");
    const char *t_try = "seq=4\ntap=1\n";
    CHECK(touch_aod_apply_tp_feature_text(&tctx, t_try, strlen(t_try), 32300ULL) == 0, "tap=1 under seal");
    CHECK(recv(rx, &msg, sizeof(msg), MSG_DONTWAIT) < 0, "seal suppresses tap=1 override without spam");
    /* Lifting aod.conf seal while tap=1 immediately emits FORCE_OFF=0 (no stuck force_off) */
    write_str(aod_conf, "enable=1\nforce_off=0\n");
    CHECK(touch_aod_reload_policy(&tctx) == 0 && tctx.policy.force_aod_off == 0U, "hard seal cleared");
    rn = recv(rx, &msg, sizeof(msg), MSG_DONTWAIT);
    CHECK(rn == 32 && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 0U,
          "reload emits immediate FORCE_OFF=0 when tap=1");

    /* Regression: smart_aod IPC msg.prox_near MUST reflect debounced pocket_latched, NOT raw prox! */
    smart_aod_ctx_t pctx;
    CHECK(smart_aod_init(&pctx, vdir, root) == 0, "pctx init");
    while (recv(rx, &msg, sizeof(msg), MSG_DONTWAIT) > 0) {}
    smart_aod_update_env(&pctx, 1U, 2.0f, 0U); /* enters pocket */
    rn = recv(rx, &msg, sizeof(msg), MSG_DONTWAIT);
    CHECK(rn == 32 && msg.cmd == DIJUN_AOD_CMD_POCKET && msg.prox_near == 1U,
          "pocket enter sends msg.prox_near=1");
    smart_aod_update_env(&pctx, 1U, 15.0f, 0U); /* exits via lux > 10.0 while raw prox stays 1 */
    rn = recv(rx, &msg, sizeof(msg), MSG_DONTWAIT);
    CHECK(rn == 32 && msg.cmd == DIJUN_AOD_CMD_POCKET && msg.prox_near == 0U,
          "lux pocket exit with prox=1 MUST send msg.prox_near=0 (got %u)", msg.prox_near);
    smart_aod_update_env(&pctx, 1U, 1200.0f, 0U); /* daylight hover crossing HBM */
    rn = recv(rx, &msg, sizeof(msg), MSG_DONTWAIT);
    CHECK(rn == 32 && msg.cmd == DIJUN_AOD_CMD_ALS_PROX && msg.prox_near == 0U,
          "daylight hover ALS_PROX MUST send msg.prox_near=0 (got %u)", msg.prox_near);
    /* Re-enter pocket, then disable pocket_guard=0 via smart_aod.conf -> clears composer latch */
    smart_aod_update_env(&pctx, 1U, 1.0f, 0U);
    while (recv(rx, &msg, sizeof(msg), MSG_DONTWAIT) > 0) {}
    char pconf[600];
    snprintf(pconf, sizeof(pconf), "%s/smart_aod.conf", vdir);
    write_str(pconf, "aod_enabled=1\npocket_guard=0\n");
    CHECK(smart_aod_reload_policy(&pctx) == 0, "reload pocket_guard=0");
    rn = recv(rx, &msg, sizeof(msg), MSG_DONTWAIT);
    CHECK(rn == 32 && msg.cmd == DIJUN_AOD_CMD_POCKET && msg.prox_near == 0U,
          "disabling pocket_guard clears composer pocket latch");
    smart_aod_destroy(&pctx);

    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(rx);
    (void)unlink(sock_p);
    printf("[PASS] T7 KEY_GOTO sole consumer + zero dup TAP_WAKE + forward_wakeup_uinput + relay\n");
}

/* T8: smart_aod_core 5000ms dwell vs 180000ms hard fuse + LBM(35)/HBM(327|412) hysteresis */
static void test_t8_smart_aod_dwell_fuse_and_lbm_hbm(const char *root)
{
    char vdir[512], sc[600], gc[600], ac[600], stp[600];
    snprintf(vdir, sizeof(vdir), "%s/t8_v", root);
    snprintf(sc, sizeof(sc), "%s/smart_aod.conf", vdir);
    snprintf(gc, sizeof(gc), "%s/aod_gesture.conf", vdir);
    snprintf(ac, sizeof(ac), "%s/aod.conf", vdir);
    snprintf(stp, sizeof(stp), "%s/smart_aod.state", vdir);
    mkdir_p(vdir);

    /* Exact stock smart_aod.conf.default has aod_duration_ms=180000 (safety fuse, NOT 15s tap!) */
    write_str(gc, "aod_enabled=1\nsingle_tap_aod_5s=1\naod_duration_ms=5000\n");
    write_str(sc, "aod_enabled=1\nforce_off=0\nforce_aod_off=0\n"
                  "raise_to_wake_aod=1\nsingle_tap_aod_5s=1\npocket_guard=1\n"
                  "aod_duration_ms=180000\naod_max_bri_hw=327\npixel_shift_px=8\n"
                  "fp_ring_x_permil=500\nfp_ring_y_permil=782\nfp_ring_radius_px=92\n");

    smart_aod_ctx_t ctx;
    CHECK(smart_aod_init(&ctx, vdir, root) == 0, "init");
    CHECK(ctx.policy.duration_ms == 5000U, "tap dwell must stay 5000ms, got %u", ctx.policy.duration_ms);

    char sbuf[1024];
    size_t slen = 0U;
    CHECK(smart_aod_write_state(&ctx, 1000ULL) == 0, "write state");
    CHECK(touch_aod_read_file_safe(stp, sbuf, sizeof(sbuf), &slen) == 0, "read state");
    CHECK(slen < 890U, "state snapshot fits in 896 B buffer (got %zu)", slen);
    CHECK(strstr(sbuf, "tap_dwell_ms=5000\n") != NULL, "tap_dwell_ms=5000");
    CHECK(strstr(sbuf, "safety_fuse_ms=180000\n") != NULL, "safety_fuse_ms=180000");
    CHECK(strstr(sbuf, "fp_ring_x_permil=500\n") != NULL, "fp_ring_x=500");
    CHECK(strstr(sbuf, "fp_ring_y_permil=782\n") != NULL, "fp_ring_y=782");
    CHECK(strstr(sbuf, "fp_ring_radius_px=92\n") != NULL, "fp_ring_r=92");

    /* Single tap expires at +5000ms */
    smart_aod_update_env(&ctx, 0U, 100.0f, 0U);
    CHECK(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 10000ULL) == 1, "tap start");
    CHECK(ctx.doze_bl_target == 2U && ctx.last_written_bri == 35U,
          "LBM must target mode=2 DBV=35 (got mode=%u bri=%u)", ctx.doze_bl_target, ctx.last_written_bri);
    CHECK(smart_aod_tick(&ctx, 14999ULL) == 1, "still active at 4999ms");
    CHECK(smart_aod_tick(&ctx, 15000ULL) == -1 && ctx.state == SMART_AOD_STATE_OFF &&
          ctx.last_written_bri == 0U, "expired at 5000ms -> BRI=0");

    /* LBM(35) <-> HBM(327) hysteresis + NaN/Inf/neg preservation */
    CHECK(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 20000ULL) == 1, "tap hyst");
    smart_aod_update_env(&ctx, 0U, 750.0f, 0U);
    CHECK(ctx.doze_bl_target == 2U && ctx.last_written_bri == 35U, "750 lux holds LBM 35");
    smart_aod_update_env(&ctx, 0U, 1000.0f, 0U);
    CHECK(ctx.doze_bl_target == 1U && ctx.last_written_bri == 327U, "1000 lux enters HBM 327");
    smart_aod_update_env(&ctx, 0U, NAN, 0U);
    smart_aod_update_env(&ctx, 0U, INFINITY, 0U);
    smart_aod_update_env(&ctx, 0U, -INFINITY, 0U);
    smart_aod_update_env(&ctx, 0U, -10.0f, 0U);
    CHECK(fabsf(ctx.ambient_lux - 1000.0f) < 0.1f && ctx.doze_bl_target == 1U,
          "NaN/Inf/neg must preserve previous valid lux=1000");
    smart_aod_update_env(&ctx, 0U, 600.0f, 0U);
    CHECK(ctx.doze_bl_target == 1U && ctx.last_written_bri == 327U, "600 lux holds HBM 327");
    smart_aod_update_env(&ctx, 0U, 499.9f, 0U);
    CHECK(ctx.doze_bl_target == 2U && ctx.last_written_bri == 35U, "499.9 lux returns LBM 35");

    /* Continuous re-trigger every 4s trips 180000ms hard safety fuse at t=200000 */
    for (uint64_t t = 24000ULL; t < 200000ULL; t += 4000ULL) {
        CHECK(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, t) == 1, "retrig at %llu", (unsigned long long)t);
        CHECK(ctx.aod_expire_ms <= 200000ULL, "expire capped by 180s fuse at %llu", (unsigned long long)t);
    }
    CHECK(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 200000ULL) == 0, "180s hard fuse must trip");
    CHECK(ctx.state == SMART_AOD_STATE_OFF && ctx.last_written_bri == 0U, "fuse forced OFF + BRI=0");
    CHECK(touch_aod_read_file_safe(stp, sbuf, sizeof(sbuf), &slen) == 0 &&
          strstr(sbuf, "fuse_trips=1\n") != NULL, "fuse_trips=1 recorded");

    /* Verify epoch t=0 exact 180000ms safety fuse (no off-by-1ms) */
    smart_aod_ctx_t ctx0;
    CHECK(smart_aod_init(&ctx0, vdir, root) == 0, "init t=0");
    write_str(sc, "aod_enabled=1\naod_duration_ms=180000\naod_max_bri_hw=327\n");
    CHECK(smart_aod_reload_policy(&ctx0) == 0, "reload t=0");
    CHECK(smart_aod_trigger(&ctx0, SMART_AOD_TRIG_SINGLE_TAP, 0ULL) == 1, "tap at t=0");
    CHECK(smart_aod_trigger(&ctx0, SMART_AOD_TRIG_SINGLE_TAP, 179000ULL) == 1, "retrig at 179000");
    CHECK(ctx0.aod_expire_ms == 180000ULL, "expire capped exactly at 180000ms from t=0");
    CHECK(smart_aod_trigger(&ctx0, SMART_AOD_TRIG_SINGLE_TAP, 180000ULL) == 0, "fuse trips at exact 180000");
    smart_aod_destroy(&ctx0);

    /* Optional panel DTS HBM DBV=412 */
    write_str(sc, "aod_enabled=1\naod_duration_ms=180000\naod_hbm_dbv=412\n");
    CHECK(smart_aod_reload_policy(&ctx) == 0, "reload hbm=412");
    smart_aod_update_env(&ctx, 0U, 1500.0f, 0U);
    CHECK(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 300000ULL) == 1, "tap 412");
    CHECK(ctx.doze_bl_target == 1U && ctx.last_written_bri == 412U, "HBM DBV=412 active");

    /* Low max_dwell_ms=3000 caps tap_dwell_ms=5000 down to 3000 */
    write_str(ac, "enable=1\nforce_off=0\nmax_dwell_ms=3000\n");
    CHECK(smart_aod_reload_policy(&ctx) == 0 && ctx.policy.duration_ms == 3000U, "fuse caps tap dwell");

    /* Regression: last assignment wins in smart_aod.conf (echo force_aod_off=1 >> smart_aod.conf) */
    write_str(ac, "enable=1\nforce_off=0\n");
    write_str(sc, "aod_enabled=1\nforce_aod_off=0\npocket_lux_max=2.0\nforce_aod_off=1\npocket_lux_max=8.5\n");
    CHECK(smart_aod_reload_policy(&ctx) == 0 && ctx.policy.force_aod_off == 1U,
          "last force_aod_off=1 must win over earlier force_aod_off=0");
    write_str(sc, "aod_enabled=1\nforce_aod_off=0\npocket_guard=1\npocket_lux_max=2.0\npocket_lux_max=8.5\n");
    CHECK(smart_aod_reload_policy(&ctx) == 0, "reload pocket_lux_max=8.5");
    smart_aod_update_env(&ctx, 1U, 7.0f, 0U);
    CHECK(smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, 310000ULL) == 0,
          "last pocket_lux_max=8.5 must block 7.0 lux tap");

    smart_aod_destroy(&ctx);
    printf("[PASS] T8 smart_aod 5000ms dwell vs 180000ms hard fuse + LBM(35)/HBM(327|412)\n");
}

/* T9: sensor_als_prox.state strict locale-independent parser */
static void test_t9_sensor_kv_parser_fuzz(const char *root)
{
    (void)setlocale(LC_NUMERIC, "C");
    uint8_t prox = 0U, gp = 0U, gl = 0U;
    float lux = 42.0f;
    uint64_t mms = 0ULL;

    const char *good = "# sensor snapshot\nprox_near=1\nambient_lux=4.75\nmono_ms=987654321\n";
    CHECK(touch_aod_parse_sensor_state_text(good, strlen(good), &prox, &lux, &mms, &gp, &gl) == 0, "good kv");
    CHECK(gp == 1U && gl == 1U && prox == 1U && fabsf(lux - 4.75f) < 0.001f && mms == 987654321ULL, "good vals");

    const char *sci = "prox_near=0\nambient_lux=1.5e3\nmono_ms=100\n";
    CHECK(touch_aod_parse_sensor_state_text(sci, strlen(sci), &prox, &lux, &mms, &gp, &gl) == 0, "sci kv");
    CHECK(prox == 0U && fabsf(lux - 1500.0f) < 0.1f, "sci=1500");

    /* Regression: large mantissa with negative exponent whose final value <= 1e7 must succeed */
    const char *sci_neg = "prox_near=0\nambient_lux=1234567890e-6\nmono_ms=101\n";
    CHECK(touch_aod_parse_sensor_state_text(sci_neg, strlen(sci_neg), &prox, &lux, &mms, &gp, &gl) == 0 &&
          fabsf(lux - 1234.56789f) < 0.01f, "touch large mantissa negative exp ok (got %.4f)", lux);
    float alux = 0.0f;
    CHECK(aod_parse_sensor_state_buf(sci_neg, strlen(sci_neg), &prox, &alux, NULL) &&
          fabsf(alux - 1234.56789f) < 0.01f, "aod large mantissa negative exp ok (got %.4f)", alux);
    const char *sci_over = "ambient_lux=1234567890e-1\n"; /* 1.23e8 > 1e7 -> still rejected */
    float okeep = 33.0f;
    CHECK(touch_aod_parse_sensor_state_text(sci_over, strlen(sci_over), NULL, &okeep, NULL, NULL, NULL) < 0 &&
          fabsf(okeep - 33.0f) < 0.001f, "1.23e8 still rejected");
    CHECK(!aod_parse_sensor_state_buf(sci_over, strlen(sci_over), NULL, &okeep, NULL),
          "aod 1.23e8 still rejected");

    /* Malformed floats & prox values preserve prior valid values */
    const char *bad_cases[] = {
        "ambient_lux=NaN\n",
        "ambient_lux=nan(123)\n",
        "ambient_lux=Inf\n",
        "ambient_lux=-inf\n",
        "ambient_lux=+inf\n",
        "ambient_lux=-1.5\n",
        "ambient_lux=4,5\n",      /* locale comma rejected */
        "ambient_lux=0x1p4\n",    /* hex float rejected */
        "ambient_lux=12.3abc\n",
        "ambient_lux=1e99\n",
        "ambient_lux=.\n",
        "prox_near=2\n",
        "prox_near=-1\n",
        "prox_near=1abc\n",
        "# prox_near=1\n# ambient_lux=0.0\n",
        "not_prox_near=1\nfoo_ambient_lux=0.0\n",
    };
    for (size_t i = 0U; i < sizeof(bad_cases) / sizeof(bad_cases[0]); ++i) {
        uint8_t p_keep = 0U;
        float l_keep = 77.0f;
        int rc = touch_aod_parse_sensor_state_text(bad_cases[i], strlen(bad_cases[i]),
                                                   &p_keep, &l_keep, NULL, &gp, &gl);
        CHECK(rc < 0 && p_keep == 0U && fabsf(l_keep - 77.0f) < 0.001f,
              "bad case %zu not rejected: %s", i, bad_cases[i]);
        uint8_t sp = 0U;
        CHECK(!aod_parse_sensor_state_buf(bad_cases[i], strlen(bad_cases[i]), &p_keep, &l_keep, &sp) &&
              p_keep == 0U && fabsf(l_keep - 77.0f) < 0.001f,
              "aod parser bad case %zu", i);
    }

    /* Locale comma immunity even if process locale uses decimal comma (when installed) */
    const char *comma_locales[] = {"de_DE.UTF-8", "fr_FR.UTF-8", NULL};
    for (int li = 0; comma_locales[li] != NULL; ++li) {
        if (setlocale(LC_NUMERIC, comma_locales[li]) != NULL) {
            uint8_t lp = 0U; float ll = 11.0f;
            CHECK(touch_aod_parse_sensor_state_text("prox_near=1\nambient_lux=3.25\n", 29U,
                                                    &lp, &ll, NULL, NULL, NULL) == 0 &&
                  fabsf(ll - 3.25f) < 0.001f, "dot float ok under %s", comma_locales[li]);
            CHECK(touch_aod_parse_sensor_state_text("ambient_lux=3,25\n", 17U,
                                                    &lp, &ll, NULL, NULL, NULL) < 0,
                  "comma float rejected under %s", comma_locales[li]);
            (void)setlocale(LC_NUMERIC, "C");
            break;
        }
    }

    /* Embedded NUL rejected */
    const char nul_case[] = "prox_near=1\0ambient_lux=0.0\n";
    CHECK(touch_aod_parse_sensor_state_text(nul_case, sizeof(nul_case) - 1U,
                                            &prox, &lux, NULL, NULL, NULL) == -EINVAL, "nul rejected");
    CHECK(!aod_parse_sensor_state_buf(nul_case, sizeof(nul_case) - 1U, &prox, &lux, NULL), "aod nul rejected");

    /* Overlong line (>256 B) rejected */
    char long_line[320];
    memcpy(long_line, "ambient_lux=", 12U);
    memset(long_line + 12U, '1', 280U);
    long_line[292U] = '\n';
    long_line[293U] = '\0';
    CHECK(touch_aod_parse_sensor_state_text(long_line, 293U, &prox, &lux, NULL, NULL, NULL) == -EMSGSIZE,
          "overlong line rejected");
    CHECK(!aod_parse_sensor_state_buf(long_line, 293U, &prox, &lux, NULL), "aod overlong rejected");

    /* Oversized file (>cap) & embedded NUL file rejected by safe reader */
    char binp[600];
    snprintf(binp, sizeof(binp), "%s/nul.state", root);
    write_bytes_raw(binp, nul_case, sizeof(nul_case) - 1U);
    char rbuf[128];
    CHECK(touch_aod_read_file_safe(binp, rbuf, sizeof(rbuf), NULL) == -EINVAL, "file with NUL rejected");
    printf("[PASS] T9 strict ASCII sensor KV parser (NaN/Inf/neg/comma/hex/overlong/NUL)\n");
}

/* T10: inotify atomic rename (IN_MOVED_TO), IN_CLOSE_WRITE, dir delete+recreate & swap */
static void test_t10_inotify_rename_and_dir_recreate(const char *root)
{
    char base[512], vdir[560], tdir[560], tdir_new[560], tdir_old[560];
    char p1[640], ptmp[640];
    snprintf(base, sizeof(base), "%s/t10", root);
    snprintf(vdir, sizeof(vdir), "%s/dijun", base);
    snprintf(tdir, sizeof(tdir), "%s/tp_host", base);
    snprintf(tdir_new, sizeof(tdir_new), "%s/tp_host.new", base);
    snprintf(tdir_old, sizeof(tdir_old), "%s/tp_host.old", base);
    mkdir_p(vdir);
    /* Deliberately leave tdir absent initially to verify late dir creation watch! */

    touch_ino_set_t tino;
    touch_ino_init(&tino, vdir, tdir, true);
    CHECK(tino.fd >= 0 && tino.wd_vendor >= 0 && tino.wd_tphost < 0 && tino.wd_tphost_parent >= 0,
          "initial inotify setup");

    aod_ino_watch_t aino;
    aod_ino_init(&aino, vdir);
    CHECK(aino.fd >= 0 && aino.wd_vendor >= 0 && aino.wd_parent >= 0, "aod inotify setup");

    /* Unrelated .state write -> 0 flags (no self-spin) */
    snprintf(p1, sizeof(p1), "%s/touch_aod.state", vdir);
    write_str(p1, "disp_state=0\n");
    bool dead = false;
    CHECK(drain_touch_inotify(&tino, &dead) == 0U && !dead, "unrelated state ignored (touch)");
    CHECK(drain_aod_inotify(&aino, &dead) == 0U && !dead, "unrelated state ignored (aod)");

    /* Partial O_CREAT (before write+close) must NOT even wake poll() (zero IN_CREATE wakeup!) */
    snprintf(p1, sizeof(p1), "%s/sensor_als_prox.state", vdir);
    int half_fd = open(p1, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(half_fd >= 0, "open half_fd");
    struct pollfd tpfd = { .fd = tino.fd, .events = POLLIN, .revents = 0 };
    struct pollfd apfd = { .fd = aino.fd, .events = POLLIN, .revents = 0 };
    CHECK(poll(&tpfd, 1, 10) == 0, "O_CREAT must NOT wake touch inotify poll()");
    CHECK(poll(&apfd, 1, 10) == 0, "O_CREAT must NOT wake aod inotify poll()");
    CHECK(drain_touch_inotify(&tino, &dead) == 0U && !dead, "IN_CREATE alone ignored (touch)");
    CHECK(drain_aod_inotify(&aino, &dead) == 0U && !dead, "IN_CREATE alone ignored (aod)");
    if (half_fd >= 0) {
        const char *cw = "prox_near=0\nambient_lux=55.0\nmono_ms=2\n";
        CHECK(write(half_fd, cw, strlen(cw)) == (ssize_t)strlen(cw), "write half_fd");
        close(half_fd);
    }
    CHECK((drain_touch_inotify(&tino, &dead) & TOUCH_INO_SENSOR) != 0U && !dead, "IN_CLOSE_WRITE triggers (touch)");
    CHECK((drain_aod_inotify(&aino, &dead) & 2U) != 0U && !dead, "IN_CLOSE_WRITE triggers (aod)");

    /* Atomic rename of sensor_als_prox.state -> IN_MOVED_TO detected */
    snprintf(ptmp, sizeof(ptmp), "%s/.sensor.tmp", vdir);
    snprintf(p1, sizeof(p1), "%s/sensor_als_prox.state", vdir);
    write_str(ptmp, "prox_near=1\nambient_lux=2.0\nmono_ms=1\n");
    CHECK(rename(ptmp, p1) == 0, "atomic rename sensor");
    CHECK((drain_touch_inotify(&tino, &dead) & TOUCH_INO_SENSOR) != 0U && !dead, "touch sensor rename");
    CHECK((drain_aod_inotify(&aino, &dead) & 2U) != 0U && !dead, "aod sensor rename");

    /* Late mkdir of tp_host + atomic rename of tp_feature.state */
    mkdir_p(tdir);
    snprintf(ptmp, sizeof(ptmp), "%s/.tp.tmp", tdir);
    snprintf(p1, sizeof(p1), "%s/tp_feature.state", tdir);
    write_str(ptmp, "seq=1\ntap=1\n");
    CHECK(rename(ptmp, p1) == 0, "rename tp_feature");
    unsigned int tf = drain_touch_inotify(&tino, &dead);
    CHECK((tf & TOUCH_INO_TPHOST) != 0U && tino.wd_tphost >= 0 && !dead, "late tp_host auto-attached");

    /* Directory swap (rename tp_host -> old, tp_host.new -> tp_host) */
    mkdir_p(tdir_new);
    snprintf(p1, sizeof(p1), "%s/tp_feature.state", tdir_new);
    write_str(p1, "seq=2\ntap=0\n");
    CHECK(rename(tdir, tdir_old) == 0 && rename(tdir_new, tdir) == 0, "dir swap");
    tf = drain_touch_inotify(&tino, &dead);
    CHECK((tf & TOUCH_INO_TPHOST) != 0U && tino.wd_tphost >= 0 && !dead, "reattached after dir swap");

    /* Subsequent atomic write inside swapped dir still triggers */
    snprintf(ptmp, sizeof(ptmp), "%s/.tp2.tmp", tdir);
    snprintf(p1, sizeof(p1), "%s/tp_feature.state", tdir);
    write_str(ptmp, "seq=3\ntap=1\n");
    CHECK(rename(ptmp, p1) == 0, "write inside swapped dir");
    CHECK((drain_touch_inotify(&tino, &dead) & TOUCH_INO_TPHOST) != 0U && !dead, "post-swap IN_MOVED_TO");

    /* Delete & recreate vendor_dir for both touch & aod watches */
    remove_tree_safe(vdir, 0);
    (void)drain_touch_inotify(&tino, &dead);
    (void)drain_aod_inotify(&aino, &dead);
    CHECK(!dead && tino.wd_vendor < 0 && aino.wd_vendor < 0, "survived vendor_dir delete");
    mkdir_p(vdir);
    snprintf(p1, sizeof(p1), "%s/aod_gesture.conf", vdir);
    write_str(p1, "aod_enabled=1\n");
    CHECK((drain_touch_inotify(&tino, &dead) & TOUCH_INO_POLICY) != 0U && tino.wd_vendor >= 0, "touch vdir recreated");
    CHECK((drain_aod_inotify(&aino, &dead) & 1U) != 0U && aino.wd_vendor >= 0, "aod vdir recreated");

    /* Symlink directory replacement rejected by IN_DONT_FOLLOW | IN_ONLYDIR */
    remove_tree_safe(tdir, 0);
    (void)drain_touch_inotify(&tino, &dead);
    CHECK(symlink(tdir_old, tdir) == 0, "symlink tdir");
    (void)drain_touch_inotify(&tino, &dead);
    CHECK(tino.wd_tphost < 0, "symlinked tp_host dir must NOT be watched");

    touch_ino_close(&tino);
    aod_ino_close(&aino);
    printf("[PASS] T10 inotify atomic rename + late mkdir + dir swap + recreate + symlink reject\n");
}

/* T11: ev_fds=32 capacity, (st_dev, st_ino) dedup, hot-rescan & netlink MSG_TRUNC safety */
static void test_t11_ev_fds_32_and_netlink_trunc(const char *root)
{
    char in_dir[512];
    snprintf(in_dir, sizeof(in_dir), "%s/t11_input", root);
    mkdir_p(in_dir);

    int keep_fds[34];
    for (int i = 0; i < 34; ++i) keep_fds[i] = -1;

    /* Create initial 10 FIFOs + 1 regular trap + 1 symlink trap + 1 non-digit eventX */
    for (int i = 0; i < 10; ++i) {
        char p[600];
        snprintf(p, sizeof(p), "%s/event%d", in_dir, i);
        CHECK(mkfifo(p, 0644) == 0, "mkfifo event%d", i);
        keep_fds[i] = open(p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK(keep_fds[i] >= 0, "keep open event%d", i);
    }
    char trap_reg[600], trap_sym[600], trap_bad[600], trap_suf[600], trap_bak[600], tgt0[600];
    snprintf(tgt0, sizeof(tgt0), "%s/event0", in_dir);
    snprintf(trap_reg, sizeof(trap_reg), "%s/event99", in_dir);
    snprintf(trap_sym, sizeof(trap_sym), "%s/event98", in_dir);
    snprintf(trap_bad, sizeof(trap_bad), "%s/eventfoo", in_dir);
    snprintf(trap_suf, sizeof(trap_suf), "%s/event0foo", in_dir);
    snprintf(trap_bak, sizeof(trap_bak), "%s/event1.bak", in_dir);
    write_str(trap_reg, "TRAP\n");
    CHECK(symlink(tgt0, trap_sym) == 0, "symlink event98");
    CHECK(mkfifo(trap_bad, 0644) == 0, "mkfifo eventfoo");
    CHECK(mkfifo(trap_suf, 0644) == 0, "mkfifo event0foo");
    CHECK(mkfifo(trap_bak, 0644) == 0, "mkfifo event1.bak");

    int aod_fds[SMART_AOD_MAX_EV_FDS];
    dev_t aod_devs[SMART_AOD_MAX_EV_FDS];
    ino_t aod_inos[SMART_AOD_MAX_EV_FDS];
    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
        aod_fds[i] = -1; aod_devs[i] = 0; aod_inos[i] = 0;
    }
    int aod_cnt = 0;
    int added1 = aod_rescan_input_evdevs(in_dir, aod_fds, aod_devs, aod_inos, &aod_cnt);
    CHECK(added1 == 10 && aod_cnt == 10, "expected 10 initial fds (got added=%d cnt=%d)", added1, aod_cnt);

    /* Also verify touch rescan_input_evdevs rejects event0foo / event1.bak / symlinks / regular */
    int tg_fds[TOUCH_GUARD_MAX_EV_FDS];
    dev_t tg_devs[TOUCH_GUARD_MAX_EV_FDS];
    ino_t tg_inos[TOUCH_GUARD_MAX_EV_FDS];
    bool tg_ist[TOUCH_GUARD_MAX_EV_FDS];
    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
        tg_fds[i] = -1; tg_devs[i] = 0; tg_inos[i] = 0; tg_ist[i] = false;
    }
    int tg_cnt = 0;
    (void)rescan_input_evdevs(in_dir, tg_fds, tg_devs, tg_inos, tg_ist, &tg_cnt);
    CHECK(tg_cnt == 10, "touch rescan must reject event0foo/event1.bak (got %d)", tg_cnt);
    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
        if (tg_fds[i] >= 0) close(tg_fds[i]);
    }

    /* Duplicate hardlink to event0 + rescan -> MUST NOT open same inode twice! */
    char hard_dup[600];
    snprintf(hard_dup, sizeof(hard_dup), "%s/event97", in_dir);
    CHECK(link(tgt0, hard_dup) == 0, "hardlink event97");
    int added_dup = aod_rescan_input_evdevs(in_dir, aod_fds, aod_devs, aod_inos, &aod_cnt);
    CHECK(added_dup == 0, "duplicate (st_dev, st_ino) MUST be skipped (got %d)", added_dup);

    /* Hot-add 24 more FIFOs (total 34 > 32) -> strictly capped at 32, zero FD leak! */
    for (int i = 10; i < 34; ++i) {
        char p[600];
        snprintf(p, sizeof(p), "%s/event%d", in_dir, i);
        CHECK(mkfifo(p, 0644) == 0, "mkfifo late event%d", i);
        keep_fds[i] = open(p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        CHECK(keep_fds[i] >= 0, "keep open late event%d", i);
    }
    int added2 = aod_rescan_input_evdevs(in_dir, aod_fds, aod_devs, aod_inos, &aod_cnt);
    CHECK(added2 == 22 && aod_cnt == 32, "capped at 32 ev_fds (got added=%d cnt=%d)", added2, aod_cnt);

    /* Evict slot 5 and hot-rescan -> reclaims slot 5 cleanly */
    close(aod_fds[5]);
    aod_fds[5] = -1; aod_devs[5] = 0; aod_inos[5] = 0;
    int added3 = aod_rescan_input_evdevs(in_dir, aod_fds, aod_devs, aod_inos, &aod_cnt);
    CHECK(added3 == 1 && aod_fds[5] >= 0, "reclaimed evicted slot 5");

    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
        if (aod_fds[i] >= 0) close(aod_fds[i]);
    }
    for (int i = 0; i < 34; ++i) {
        if (keep_fds[i] >= 0) close(keep_fds[i]);
    }

    /* Netlink uevent parser + MSG_TRUNC (>8192 B datagram) via SOCK_DGRAM socketpair */
    int sp[2] = {-1, -1};
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sp) == 0, "socketpair");
    const char uev_in[] = "add@/devices/virtual/input/event15\0ACTION=add\0SUBSYSTEM=input\0";
    CHECK(send(sp[1], uev_in, sizeof(uev_in), 0) == (ssize_t)sizeof(uev_in), "send uev_in");
    bool dead = false, in_rescan = false, env_dirty = false;
    drain_aod_uevent(sp[0], &dead, &in_rescan, &env_dirty);
    CHECK(!dead && in_rescan && !env_dirty, "SUBSYSTEM=input triggered rescan");

    /* Oversized 10000 B datagram (> 8192 B ubuf) -> MSG_TRUNC triggers conservative rescan, no OOB */
    char *big = (char *)malloc(10000U);
    CHECK(big != NULL, "malloc big");
    if (big) {
        memset(big, 'X', 10000U);
        memcpy(big, "change@/foo\0SUBSYSTEM=other\0", 28U);
        CHECK(send(sp[1], big, 10000U, 0) == 10000, "send 10000B");
        dead = false; in_rescan = false; env_dirty = false;
        drain_aod_uevent(sp[0], &dead, &in_rescan, &env_dirty);
        CHECK(!dead && in_rescan && env_dirty, "aod MSG_TRUNC triggers conservative rescan+env");

        CHECK(send(sp[1], big, 10000U, 0) == 10000, "send 10000B touch");
        dead = false; in_rescan = false;
        bool rel = drain_touch_uevent(sp[0], &dead, &in_rescan);
        CHECK(!dead && rel && in_rescan, "touch MSG_TRUNC triggers conservative rescan+env");
        free(big);
    }
    close(sp[0]);
    close(sp[1]);
    printf("[PASS] T11 ev_fds=32 + (dev,ino) dedup + slot reclaim + netlink MSG_TRUNC safe\n");
}

/* T12: 8-thread TSan concurrency + zero torn reads on tp_feature.state & smart_aod_core */
typedef struct {
    struct touchscreen_device *dev;
    const char            *state_path;
    smart_aod_ctx_t       *sctx;
    int                    tid;
    atomic_int            *stop_readers;
    atomic_int            *read_ok;
    atomic_int            *torn_reads;
} tsan_arg_t;

static void *tsan_writer_fn(void *raw)
{
    tsan_arg_t *a = (tsan_arg_t *)raw;
    static const char *const pkgs[4] = {
        "com.tencent.tmgp.sgame#0#1",
        "com.huawei.hmsapp.compass#-1#0",
        "com.miHoYo.Yuanshen#0#1",
        "com.ohos.sceneboard#1#0",
    };
    for (int i = 0; i < 40; ++i) {
        int r1 = a->dev->set_feature_config(6, (i & 1) ? "1" : "0");
        int r2 = a->dev->set_feature_config(14, pkgs[(a->tid + i) & 3]);
        int r3 = a->dev->set_aft_orientation((a->tid + i) & 3);
        CHECK(r1 == 0 && r2 == 0 && r3 == 0, "concurrent shim write failed: %d %d %d", r1, r2, r3);

        uint64_t ts = 10000ULL + (uint64_t)(a->tid * 100 + i * 50);
        smart_aod_update_env(a->sctx, (uint8_t)((i % 9) == 0), (i & 1) ? 1200.0f : 120.0f, 0U);
        (void)smart_aod_trigger(a->sctx, SMART_AOD_TRIG_SINGLE_TAP, ts);
        (void)smart_aod_tick(a->sctx, ts + 1000ULL);
    }
    return NULL;
}

static void *tsan_reader_fn(void *raw)
{
    tsan_arg_t *a = (tsan_arg_t *)raw;
    touch_aod_ctx_t local_ctx;
    touch_aod_init(&local_ctx, "/nonexistent_v", "/nonexistent_s", "/nonexistent_d");
    char buf[1024];
    while (atomic_load(a->stop_readers) == 0) {
        size_t len = 0U;
        int rc = touch_aod_read_file_safe(a->state_path, buf, sizeof(buf), &len);
        if (rc == 0) {
            if (len == 0U || touch_aod_apply_tp_feature_text(&local_ctx, buf, len, 1000ULL) != 0) {
                atomic_fetch_add(a->torn_reads, 1);
            } else {
                atomic_fetch_add(a->read_ok, 1);
            }
        } else if (rc != -ENOENT) {
            atomic_fetch_add(a->torn_reads, 1);
        }
    }
    return NULL;
}

static void *tsan_init_destroy_fn(void *raw)
{
    const char *vdir = (const char *)raw;
    for (int i = 0; i < 40; ++i) {
        smart_aod_ctx_t local_aod;
        CHECK(smart_aod_init(&local_aod, vdir, "") == 0, "concurrent smart_aod_init");
        smart_aod_update_env(&local_aod, 0U, 200.0f, 0U);
        smart_aod_destroy(&local_aod);
    }
    return NULL;
}

static void test_t12_tsan_concurrent_stress(const char *root)
{
    char tpdir[512], state_p[640], vdir[512];
    snprintf(tpdir, sizeof(tpdir), "%s/t12_tp", root);
    snprintf(state_p, sizeof(state_p), "%s/tp_feature.state", tpdir);
    snprintf(vdir, sizeof(vdir), "%s/t12_aod", root);
    mkdir_p(tpdir);
    mkdir_p(vdir);

    dijun_hwts_reset_state_for_test();
    setenv("DIJUN_TP_HOST_STATE_PATH", state_p, 1);

    struct touchscreen_device *dev = NULL;
    CHECK(touchscreen_open(&dev) == 0 && dev != NULL, "open dev t12");
    if (!dev) return;
    CHECK(dev->set_feature_config(6, "1") == 0, "seed initial state");

    smart_aod_ctx_t sctx;
    CHECK(smart_aod_init(&sctx, vdir, root) == 0, "init sctx t12");

    atomic_int stop_readers = 0, read_ok = 0, torn_reads = 0;
    pthread_t writers[4], readers[4];
    tsan_arg_t wargs[4], rargs[4];

    for (int i = 0; i < 4; ++i) {
        rargs[i].dev = dev;
        rargs[i].state_path = state_p;
        rargs[i].sctx = &sctx;
        rargs[i].tid = i;
        rargs[i].stop_readers = &stop_readers;
        rargs[i].read_ok = &read_ok;
        rargs[i].torn_reads = &torn_reads;
        CHECK(pthread_create(&readers[i], NULL, tsan_reader_fn, &rargs[i]) == 0, "spawn reader");
    }
    for (int i = 0; i < 4; ++i) {
        wargs[i] = rargs[i];
        CHECK(pthread_create(&writers[i], NULL, tsan_writer_fn, &wargs[i]) == 0, "spawn writer");
    }
    for (int i = 0; i < 4; ++i) pthread_join(writers[i], NULL);
    atomic_store(&stop_readers, 1);
    for (int i = 0; i < 4; ++i) pthread_join(readers[i], NULL);

    CHECK(atomic_load(&torn_reads) == 0, "torn reads detected: %d", atomic_load(&torn_reads));
    CHECK(atomic_load(&read_ok) > 0, "readers completed %d reads", atomic_load(&read_ok));

    /* Final persisted seq MUST equal exact total successful writes: 1 + 4*40*3 = 481 */
    char fbuf[1024];
    size_t flen = 0U;
    CHECK(touch_aod_read_file_safe(state_p, fbuf, sizeof(fbuf), &flen) == 0, "read final state");
    CHECK(strstr(fbuf, "seq=481\n") != NULL, "expected final seq=481, got:\n%s", fbuf);
    CHECK(count_tmp_files(tpdir) == 0, "zero stray tmp files after TSan stress");

    (void)smart_aod_force_off(&sctx, true);
    smart_aod_destroy(&sctx);
    dev->close(dev);

    /* Regression: concurrent smart_aod_init/destroy across 4 threads (catches g_ext_gen data race!) */
    pthread_t init_th[4];
    for (int i = 0; i < 4; ++i) {
        CHECK(pthread_create(&init_th[i], NULL, tsan_init_destroy_fn, vdir) == 0, "spawn init_th");
    }
    for (int i = 0; i < 4; ++i) pthread_join(init_th[i], NULL);

    printf("[PASS] T12 8-thread TSan stress + 4-thread init/destroy: seq=481 read_ok=%d torn_reads=0 tmp_left=0\n",
           atomic_load(&read_ok));
}

int main(void)
{
    int fd_before = count_open_fds_self();
    CHECK(fd_before >= 0, "count_open_fds_self before");

    char root[512];
    make_sandbox_root(root, sizeof(root));

    test_t1_shim_vtable_and_features(root);
    test_t2_shim_path_and_symlink_attacks(root);
    test_t3_t4_report_rate_and_chg_noop(root);
    test_t5_backoff_and_no_cache_on_fail(root);
    test_t6_nonui_hysteresis_and_orientation(root);
    test_t7_single_consumer_and_ipc(root);
    test_t8_smart_aod_dwell_fuse_and_lbm_hbm(root);
    test_t9_sensor_kv_parser_fuzz(root);
    test_t10_inotify_rename_and_dir_recreate(root);
    test_t11_ev_fds_32_and_netlink_trunc(root);
    test_t12_tsan_concurrent_stress(root);

    unsetenv("DIJUN_TP_HOST_STATE_PATH");
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    remove_tree_safe(root, 0);

    int fd_after = count_open_fds_self();
    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "FD leak detected: before=%d after=%d delta=%d",
          fd_before, fd_after, fd_delta);

    int checks = atomic_load(&g_checks);
    int fails = atomic_load(&g_fails);
    printf("SUMMARY suite=mod09_touch_nonui_rate_shim checks=%d fail=%d fd_delta=%d status=%s\n",
           checks, fails, fd_delta, (fails == 0 && fd_delta == 0) ? "PASS" : "FAIL");
    return (fails == 0 && fd_delta == 0) ? 0 : 1;
}
