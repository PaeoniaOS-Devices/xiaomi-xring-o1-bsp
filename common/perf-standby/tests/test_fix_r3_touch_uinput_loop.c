/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3_touch_uinput_loop.c - Adversarial anti-self-excitation regression suite
 * for R3 Fix B:
 *   1. dijun_touch_gesture_guard (multi-layer evdev filter, 3-state display power/low-bri,
 *      dual-sided 400ms cooldown + 8/10s sliding-window fuse + 15s lockout, forward_wakeup_uinput=1)
 *   2. dijun_smart_aod_daemon (sibling evdev filter, low-bri 1..327 PWR_ON, KEY_GOTO rate limiter,
 *      AOD-disable FORCE_OFF IPC state machine)
 *   3. dijun_fod_touch_bridge (sibling evdev id/sysfs filter, screen-off wakeup rate limiter)
 *   4. Multi-threaded TSan stress + FD leak guard (fd_delta == 0)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/input.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#define DIJUN_TOUCH_GUARD_HOST_TEST 1
#include "../src/touch_gesture_guard/dijun_touch_gesture_guard_main.c"

#define DIJUN_SMART_AOD_DAEMON_HOST_TEST 1
#include "../src/smart_aod/dijun_smart_aod_daemon.c"

/* Linked from dijun_fod_touch_bridge.c compiled with -DDIJUN_FOD_BRIDGE_HOST_LIB=1 */
struct dijun_fod_wake_limiter_abi {
    bool     has_last;
    uint8_t  window_count;
    uint64_t last_ms;
    uint64_t lockout_until_ms;
    uint64_t window_ts[8];
    uint32_t drops;
    uint32_t fuse_trips;
};
extern bool dijun_fod_evdev_id_allowed(const struct input_id *id, const char *name);
extern bool dijun_fod_sysfs_evdev_allowed_at(const char *sysfs_root,
                                             const char *ev_name,
                                             const struct input_id *id,
                                             const char *name,
                                             const char *phys,
                                             bool allow_xm_touch_wrapper);
extern bool dijun_fod_wakeup_rate_allow(struct dijun_fod_wake_limiter_abi *lim, uint64_t now_ms);

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
        return; \
    } \
    g_pass++; \
} while (0)

static int count_open_fds(void)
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

static void rm_tree(const char *path)
{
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
            char sub[768];
            int n = snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
            if (n > 0 && (size_t)n < sizeof(sub)) rm_tree(sub);
        }
        closedir(d);
    }
    (void)rmdir(path);
}

static void mkdir_p(const char *path)
{
    char buf[768];
    int n = snprintf(buf, sizeof(buf), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return;
    for (char *p = buf + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(buf, 0755);
            *p = '/';
        }
    }
    (void)mkdir(buf, 0755);
}

static void write_text(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    size_t len = strlen(s);
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, s + off, len - off);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(fd);
}

static void make_base_tmp(char *out, size_t cap, const char *tag)
{
    const char *root = getenv("R3_TEST_TMPDIR");
    if (!root || !root[0]) root = getenv("TMPDIR");
    if (!root || !root[0]) root = "/tmp";
    if (root[0] != '/') {
        char cwd[512];
        if (getcwd(cwd, sizeof(cwd)) != NULL) {
            snprintf(out, cap, "%s/%s/r3_uinput_%s_%d", cwd, root, tag, (int)getpid());
        } else {
            snprintf(out, cap, "/tmp/r3_uinput_%s_%d", tag, (int)getpid());
        }
    } else {
        snprintf(out, cap, "%s/r3_uinput_%s_%d", root, tag, (int)getpid());
    }
    rm_tree(out);
    mkdir_p(out);
}

/* Mock evdev probe fixture shared by touch_gesture_guard and smart_aod tests */
typedef struct {
    int             id_rc;
    struct input_id id;
    int             name_rc;
    const char     *name;
    int             phys_rc;
    const char     *phys;
    int             prop_rc;
    bool            prop_direct;
    int             abs_rc;
    bool            abs_mt_x;
    bool            abs_mt_y;
    const char     *link_event;   /* readlink(<sys>/class/input/eventN) */
    const char     *link_device;  /* readlink(<sys>/class/input/eventN/device) */
    const char     *link_input;   /* readlink(<sys>/class/input/inputK) */
    bool            truncate_event;
    bool            truncate_device;
} mock_evdev_t;

static int mock_get_id(int fd, struct input_id *out, void *user)
{
    (void)fd;
    const mock_evdev_t *m = (const mock_evdev_t *)user;
    if (m->id_rc < 0) { errno = ENODEV; return -1; }
    *out = m->id;
    return 0;
}

static int mock_get_name(int fd, char *buf, size_t cap, void *user)
{
    (void)fd;
    const mock_evdev_t *m = (const mock_evdev_t *)user;
    if (m->name_rc < 0) { errno = EIO; return -1; }
    if (!m->name) { buf[0] = '\0'; return 0; }
    int n = snprintf(buf, cap, "%s", m->name);
    return (n < 0) ? -1 : n;
}

static int mock_get_phys(int fd, char *buf, size_t cap, void *user)
{
    (void)fd;
    const mock_evdev_t *m = (const mock_evdev_t *)user;
    if (m->phys_rc < 0) { errno = ENOENT; return -1; }
    if (!m->phys) { buf[0] = '\0'; return 0; }
    int n = snprintf(buf, cap, "%s", m->phys);
    return (n < 0) ? -1 : n;
}

static int mock_get_prop(int fd, unsigned char *buf, size_t cap, void *user)
{
    (void)fd;
    const mock_evdev_t *m = (const mock_evdev_t *)user;
    if (m->prop_rc < 0) { errno = ENOTTY; return -1; }
    memset(buf, 0, cap);
    if (m->prop_direct && (INPUT_PROP_DIRECT / 8) < (int)cap) {
        buf[INPUT_PROP_DIRECT / 8] |= (unsigned char)(1U << (INPUT_PROP_DIRECT % 8));
    }
    return (int)cap;
}

static int mock_get_abs(int fd, unsigned char *buf, size_t cap, void *user)
{
    (void)fd;
    const mock_evdev_t *m = (const mock_evdev_t *)user;
    if (m->abs_rc < 0) { errno = ENOTTY; return -1; }
    memset(buf, 0, cap);
    if (m->abs_mt_x && (ABS_MT_POSITION_X / 8) < (int)cap) {
        buf[ABS_MT_POSITION_X / 8] |= (unsigned char)(1U << (ABS_MT_POSITION_X % 8));
    }
    if (m->abs_mt_y && (ABS_MT_POSITION_Y / 8) < (int)cap) {
        buf[ABS_MT_POSITION_Y / 8] |= (unsigned char)(1U << (ABS_MT_POSITION_Y % 8));
    }
    return (int)cap;
}

static ssize_t mock_readlink(const char *path, char *buf, size_t cap, void *user)
{
    const mock_evdev_t *m = (const mock_evdev_t *)user;
    size_t plen = strlen(path);
    if (plen > 7 && strcmp(path + plen - 7, "/device") == 0) {
        if (m->truncate_device) {
            memset(buf, 'a', cap);
            return (ssize_t)cap;
        }
        if (!m->link_device) { errno = ENOENT; return -1; }
        size_t l = strlen(m->link_device);
        if (l > cap) l = cap;
        memcpy(buf, m->link_device, l);
        return (ssize_t)l;
    }
    const char *sl = strrchr(path, '/');
    const char *leaf = sl ? (sl + 1) : path;
    if (strncmp(leaf, "input", 5) == 0) {
        if (!m->link_input) { errno = ENOENT; return -1; }
        size_t l = strlen(m->link_input);
        if (l > cap) l = cap;
        memcpy(buf, m->link_input, l);
        return (ssize_t)l;
    }
    if (m->truncate_event) {
        memset(buf, 'b', cap);
        return (ssize_t)cap;
    }
    if (!m->link_event) { errno = ENOENT; return -1; }
    size_t l = strlen(m->link_event);
    if (l > cap) l = cap;
    memcpy(buf, m->link_event, l);
    return (ssize_t)l;
}

static touch_evdev_probe_ops_t make_touch_ops(mock_evdev_t *m)
{
    touch_evdev_probe_ops_t ops;
    ops.get_id = mock_get_id;
    ops.get_name = mock_get_name;
    ops.get_phys = mock_get_phys;
    ops.get_prop = mock_get_prop;
    ops.get_abs_bits = mock_get_abs;
    ops.readlink_fn = mock_readlink;
    ops.user = m;
    return ops;
}

static aod_evdev_probe_ops_t make_aod_ops(mock_evdev_t *m)
{
    aod_evdev_probe_ops_t ops;
    ops.get_id = mock_get_id;
    ops.get_name = mock_get_name;
    ops.get_phys = mock_get_phys;
    ops.get_prop = mock_get_prop;
    ops.get_abs_bits = mock_get_abs;
    ops.readlink_fn = mock_readlink;
    ops.user = m;
    return ops;
}

static mock_evdev_t make_phys_synaptics(uint16_t bustype)
{
    mock_evdev_t m;
    memset(&m, 0, sizeof(m));
    m.id.bustype = bustype;
    m.id.vendor = 0x06CB;
    m.id.product = 0x3910;
    m.name = "synaptics_tcm";
    m.phys = "spi0.0/input0";
    m.prop_direct = true;
    m.abs_mt_x = true;
    m.abs_mt_y = true;
    m.link_event = "../../devices/platform/soc/e1b00000.spi/spi_master/spi0/spi0.0/input/input3/event3";
    m.link_device = "../../input3";
    m.link_input = "../../devices/platform/soc/e1b00000.spi/spi_master/spi0/spi0.0/input/input3";
    return m;
}

static mock_evdev_t make_real_xm_touch_0(void)
{
    mock_evdev_t m;
    memset(&m, 0, sizeof(m));
    m.id.bustype = 0x0000U;
    m.id.vendor = 0x06C2U;
    m.id.product = 0x0040U;
    m.id.version = 0x0000U;
    m.name = "Xiaomi_Touch_Input_0";
    m.phys = "Xiaomi_Touch_Device_0";
    m.prop_direct = true;
    m.abs_mt_x = true;
    m.abs_mt_y = true;
    m.link_event = "../../devices/virtual/input/input3/event3";
    m.link_device = "../../input3";
    m.link_input = "../../devices/virtual/input/input3";
    return m;
}

/* T1: Multi-layer defense-in-depth evdev filter (each layer tested independently) */
static void test_t1_evdev_multilayer_filter(void)
{
    touch_evdev_reject_reason_t reason = TOUCH_EVDEV_ACCEPT;
    bool is_touch = false;

    /* 1a. Exact self uinput dijun_touch_wake_bridge at event12 */
    mock_evdev_t self_u = {0};
    self_u.id.bustype = BUS_VIRTUAL;
    self_u.id.vendor = 0x2717;
    self_u.id.product = 0xD14A;
    self_u.name = "dijun_touch_wake_bridge";
    self_u.link_event = "../../devices/virtual/input/input99/event12";
    self_u.link_device = "../../input99";
    self_u.link_input = "../../devices/virtual/input/input99";
    touch_evdev_probe_ops_t ops = make_touch_ops(&self_u);
    CHECK(!touch_evdev_should_accept(0, "/sys", "event12", "input99", &ops, &reason, &is_touch),
          "self uinput event12 must be rejected");
    CHECK(reason == TOUCH_EVDEV_REJ_BUS_VIRTUAL, "Layer 1 rejects BUS_VIRTUAL first");

    /* 1b. Layer 1b: known virtual VID:PID rejected even if bustype spoofed to BUS_I2C */
    const struct { uint16_t v; uint16_t p; } bad_ids[] = {
        {0x2717, 0xD14A}, {0x2717, 0x5F0D}, {0x2717, 0x5B7A}, {0x2717, 0x4904}, {0x18D1, 0x4E45}
    };
    for (size_t i = 0; i < sizeof(bad_ids) / sizeof(bad_ids[0]); ++i) {
        mock_evdev_t m = make_phys_synaptics(BUS_I2C);
        m.id.vendor = bad_ids[i].v;
        m.id.product = bad_ids[i].p;
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event12", NULL, &ops, &reason, &is_touch),
              "known virtual VID:PID rejected");
        CHECK(reason == TOUCH_EVDEV_REJ_SELF_ID, "Layer 1b reason SELF_ID");
    }

    /* 1c. Layer 2: virtual bridge names (case-insensitive) even on fake platform path & BUS_SPI */
    const char *bad_names[] = {
        "dijun_touch_wake_bridge", "dijun_foo_bridge", "dijun-fod-wakeup",
        "DIJUN_PC_TRACKPAD_240HZ", "uinput-xiaomi", "UINPUT-test",
        "custom_wake_bridge", "my-input-bridge"
    };
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); ++i) {
        mock_evdev_t m = make_phys_synaptics(BUS_SPI);
        m.name = bad_names[i];
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event12", NULL, &ops, &reason, &is_touch),
              "virtual bridge name rejected");
        CHECK(reason == TOUCH_EVDEV_REJ_VIRTUAL_NAME, "Layer 2 reason VIRTUAL_NAME");
    }

    /* 1d. Layer 3: self UI_GET_SYSNAME match (must match whole path segment, NOT input1 vs input12!) */
    {
        mock_evdev_t m = make_phys_synaptics(BUS_I2C);
        m.link_event = "../../devices/platform/soc/x/input/input12/event12";
        m.link_device = "../../input12";
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event12", "input12", &ops, &reason, &is_touch),
              "self sysname segment rejected");
        CHECK(reason == TOUCH_EVDEV_REJ_SELF_SYSNAME, "Layer 3 reason SELF_SYSNAME");
        CHECK(touch_evdev_should_accept(0, "/sys", "event12", "input1", &ops, &reason, &is_touch),
              "input1 must not falsely match input12");
    }

    /* 1e. Layer 4: /devices/virtual/input/ via 1-hop eventN, direct eventN/device, and 2-hop input99 */
    {
        mock_evdev_t m = make_phys_synaptics(BUS_I2C);
        m.link_event = "../../devices/virtual/input/input99/event12";
        m.link_device = NULL;
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event12", NULL, &ops, &reason, &is_touch),
              "1-hop virtual eventN rejected");
        CHECK(reason == TOUCH_EVDEV_REJ_SYSFS_VIRTUAL, "1-hop reason SYSFS_VIRTUAL");

        m = make_phys_synaptics(BUS_I2C);
        m.link_event = NULL;
        m.link_device = "../../../devices/virtual/input/input99";
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event12", NULL, &ops, &reason, &is_touch),
              "direct virtual eventN/device rejected");
        CHECK(reason == TOUCH_EVDEV_REJ_SYSFS_VIRTUAL, "direct device reason SYSFS_VIRTUAL");

        m = make_phys_synaptics(BUS_I2C);
        m.link_event = NULL;
        m.link_device = "../../input99";
        m.link_input = "../../devices/virtual/input/input99";
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event12", NULL, &ops, &reason, &is_touch),
              "2-hop virtual input99 rejected");
        CHECK(reason == TOUCH_EVDEV_REJ_SYSFS_VIRTUAL, "2-hop reason SYSFS_VIRTUAL");
    }

    /* 1f. Real-silicon vi530x laser ToF under /devices/virtual/input/input4 -> rejected */
    {
        mock_evdev_t m = {0};
        m.id.bustype = 0;
        m.id.vendor = 0;
        m.id.product = 0;
        m.name = "vi530x";
        m.link_event = "../../devices/virtual/input/input4/event4";
        m.link_device = "../../input4";
        m.link_input = "../../devices/virtual/input/input4";
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event4", NULL, &ops, &reason, &is_touch),
              "virtual vi530x rejected");
        CHECK(reason == TOUCH_EVDEV_REJ_SYSFS_VIRTUAL, "vi530x reason SYSFS_VIRTUAL");
    }

    /* 1g. Fail-Closed on ioctl/readlink errors & truncation & dangling links */
    {
        mock_evdev_t m = make_phys_synaptics(BUS_SPI);
        m.id_rc = -1;
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "EVIOCGID failure -> Fail-Closed");
        CHECK(reason == TOUCH_EVDEV_REJ_IOCTL_ID, "reason IOCTL_ID");

        m = make_phys_synaptics(BUS_SPI);
        m.name_rc = -1;
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "EVIOCGNAME failure -> Fail-Closed");
        CHECK(reason == TOUCH_EVDEV_REJ_IOCTL_NAME, "reason IOCTL_NAME");

        m = make_phys_synaptics(BUS_SPI);
        m.name = "";
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "empty name -> Fail-Closed");
        CHECK(reason == TOUCH_EVDEV_REJ_IOCTL_NAME, "empty name reason IOCTL_NAME");

        m = make_phys_synaptics(BUS_SPI);
        m.link_event = NULL;
        m.link_device = NULL;
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "readlink ENOENT -> Fail-Closed");
        CHECK(reason == TOUCH_EVDEV_REJ_SYSFS_PROBE, "reason SYSFS_PROBE");

        m = make_phys_synaptics(BUS_SPI);
        m.truncate_event = true;
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "truncated event link -> Fail-Closed");
        CHECK(reason == TOUCH_EVDEV_REJ_SYSFS_PROBE, "truncated reason SYSFS_PROBE");

        m = make_phys_synaptics(BUS_SPI);
        m.link_event = "dangling_without_slash";
        m.link_device = NULL;
        ops = make_touch_ops(&m);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "link missing devices/ -> Fail-Closed");
        CHECK(reason == TOUCH_EVDEV_REJ_SYSFS_PROBE, "missing devices/ reason SYSFS_PROBE");
    }

    /* 1h. Real hardware preserved: synaptics_tcm (BUS_I2C & BUS_SPI), pwrkey/gpio-keys (BUS_HOST) */
    {
        mock_evdev_t m = make_phys_synaptics(BUS_I2C);
        ops = make_touch_ops(&m);
        CHECK(touch_evdev_should_accept(0, "/sys", "event3", "input99", &ops, &reason, &is_touch),
              "phys synaptics_tcm BUS_I2C accepted");
        CHECK(reason == TOUCH_EVDEV_ACCEPT && is_touch, "synaptics I2C marked is_touch=true");

        m = make_phys_synaptics(BUS_SPI);
        ops = make_touch_ops(&m);
        CHECK(touch_evdev_should_accept(0, "/sys", "event3", "input99", &ops, &reason, &is_touch),
              "phys synaptics_tcm BUS_SPI accepted");
        CHECK(reason == TOUCH_EVDEV_ACCEPT && is_touch, "synaptics SPI marked is_touch=true");

        memset(&m, 0, sizeof(m));
        m.id.bustype = BUS_HOST;
        m.name = "gpio-keys";
        m.abs_rc = -1;
        m.link_event = "../../devices/platform/soc/e0001000.spmi/pwrkey/input/input0/event0";
        ops = make_touch_ops(&m);
        CHECK(touch_evdev_should_accept(0, "/sys", "event0", "input99", &ops, &reason, &is_touch),
              "phys gpio-keys BUS_HOST accepted");
        CHECK(reason == TOUCH_EVDEV_ACCEPT && !is_touch, "gpio-keys is_touch=false");
    }

    /* 1i. Real Xiaomi 15S Pro Xiaomi_Touch_Input_0 (under /devices/virtual/input/input3) & spoof checks */
    {
        mock_evdev_t m = make_real_xm_touch_0();
        ops = make_touch_ops(&m);
        CHECK(touch_evdev_should_accept(0, "/sys", "event3", "input5", &ops, &reason, &is_touch),
              "real Xiaomi_Touch_Input_0 kernel wrapper accepted");
        CHECK(reason == TOUCH_EVDEV_ACCEPT && is_touch, "Xiaomi_Touch_Input_0 is_touch=true");

        /* Spoof 1: wrong phys */
        mock_evdev_t s = make_real_xm_touch_0();
        s.phys = "uinput_fake_phys";
        ops = make_touch_ops(&s);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "spoofed phys rejected");

        /* Spoof 2: missing phys ioctl */
        s = make_real_xm_touch_0();
        s.phys_rc = -1;
        ops = make_touch_ops(&s);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "missing phys rejected");

        /* Spoof 3: wrong bustype (BUS_VIRTUAL) */
        s = make_real_xm_touch_0();
        s.id.bustype = BUS_VIRTUAL;
        ops = make_touch_ops(&s);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "BUS_VIRTUAL Xiaomi_Touch_Input_0 spoof rejected");

        /* Spoof 4: wrong VID/PID */
        s = make_real_xm_touch_0();
        s.id.product = 0x0041U;
        ops = make_touch_ops(&s);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "wrong product spoof rejected");

        /* Spoof 5: missing INPUT_PROP_DIRECT */
        s = make_real_xm_touch_0();
        s.prop_direct = false;
        ops = make_touch_ops(&s);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "missing INPUT_PROP_DIRECT spoof rejected");

        /* Spoof 6: missing ABS_MT_POSITION_Y */
        s = make_real_xm_touch_0();
        s.abs_mt_y = false;
        ops = make_touch_ops(&s);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "missing ABS_MT_POSITION_Y spoof rejected");

        /* Spoof 7: non-digit suffix in name */
        s = make_real_xm_touch_0();
        s.name = "Xiaomi_Touch_Input_0x";
        ops = make_touch_ops(&s);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &ops, &reason, &is_touch),
              "non-digit name suffix rejected");
    }

    printf("[PASS] T1 multi-layer evdev filter + Fail-Closed + real Xiaomi_Touch_Input_0 preservation\n");
}

/* T2: rescan_input_evdevs_ex real filesystem symlink + FIFO sandbox scan & telemetry counters */
static void test_t2_rescan_fs_symlinks(void)
{
    char base[384], in_dir[448], sys_root[448], cls_in[512], p[600];
    make_base_tmp(base, sizeof(base), "t2");
    snprintf(in_dir, sizeof(in_dir), "%s/dev/input", base);
    snprintf(sys_root, sizeof(sys_root), "%s/sys", base);
    snprintf(cls_in, sizeof(cls_in), "%s/class/input", sys_root);
    mkdir_p(in_dir);
    mkdir_p(cls_in);

    /* Create FIFOs event3 (physical), event12 (virtual 1-hop), event13 (virtual 2-hop), event14 (symlink rejected) */
    snprintf(p, sizeof(p), "%s/event3", in_dir);
    CHECK(mkfifo(p, 0644) == 0, "mkfifo event3");
    int keep3 = open(p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    snprintf(p, sizeof(p), "%s/event12", in_dir);
    CHECK(mkfifo(p, 0644) == 0, "mkfifo event12");
    int keep12 = open(p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    snprintf(p, sizeof(p), "%s/event13", in_dir);
    CHECK(mkfifo(p, 0644) == 0, "mkfifo event13");
    int keep13 = open(p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    snprintf(p, sizeof(p), "%s/event14", in_dir);
    CHECK(symlink("event3", p) == 0, "symlink event14");
    snprintf(p, sizeof(p), "%s/event_bad", in_dir);
    write_text(p, "x");

    /* Sysfs layout */
    snprintf(p, sizeof(p), "%s/event3", cls_in);
    CHECK(symlink("../../devices/platform/soc/e1b00000.spi/input/input3/event3", p) == 0, "sym event3");
    snprintf(p, sizeof(p), "%s/event12", cls_in);
    CHECK(symlink("../../devices/virtual/input/input99/event12", p) == 0, "sym event12");
    /* 2-hop event13 directory + device -> ../../input98 + input98 -> ../../devices/virtual/input/input98 */
    snprintf(p, sizeof(p), "%s/event13", cls_in);
    mkdir_p(p);
    snprintf(p, sizeof(p), "%s/event13/device", cls_in);
    CHECK(symlink("../../input98", p) == 0, "sym event13/device");
    snprintf(p, sizeof(p), "%s/input98", cls_in);
    CHECK(symlink("../../devices/virtual/input/input98", p) == 0, "sym input98");

    int ev_fds[TOUCH_GUARD_MAX_EV_FDS];
    dev_t ev_devs[TOUCH_GUARD_MAX_EV_FDS];
    ino_t ev_inos[TOUCH_GUARD_MAX_EV_FDS];
    bool ev_is_touch[TOUCH_GUARD_MAX_EV_FDS];
    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
        ev_fds[i] = -1; ev_devs[i] = 0; ev_inos[i] = 0; ev_is_touch[i] = false;
    }
    int ev_cnt = 0;
    touch_evdev_scan_stats_t stats = {0, 0};
    (void)rescan_input_evdevs_ex(in_dir, sys_root, "input99", NULL, &stats,
                                 ev_fds, ev_devs, ev_inos, ev_is_touch, &ev_cnt);
    CHECK(ev_cnt == 1 && ev_fds[0] >= 0, "only physical event3 opened");
    CHECK(stats.virtual_rejected == 2ULL, "event12 & event13 rejected as virtual");
    CHECK(stats.probe_failed == 0ULL, "no probe failure on valid symlinks");

    /* Confirm with mock ops reporting probe failure -> stats.probe_failed increments */
    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
        if (ev_fds[i] >= 0) { close(ev_fds[i]); ev_fds[i] = -1; }
    }
    ev_cnt = 0;
    mock_evdev_t bad_m = make_phys_synaptics(BUS_SPI);
    bad_m.id_rc = -1;
    touch_evdev_probe_ops_t ops = make_touch_ops(&bad_m);
    memset(&stats, 0, sizeof(stats));
    (void)rescan_input_evdevs_ex(in_dir, sys_root, NULL, &ops, &stats,
                                 ev_fds, ev_devs, ev_inos, ev_is_touch, &ev_cnt);
    CHECK(ev_cnt == 0, "all nodes Fail-Closed when EVIOCGID fails");
    CHECK(stats.probe_failed == 3ULL, "all 3 FIFO nodes counted as probe_failed");

    /* Also confirm aod_rescan_input_evdevs_ex on the exact same sysfs root! */
    int aod_fds[SMART_AOD_MAX_EV_FDS];
    dev_t aod_devs[SMART_AOD_MAX_EV_FDS];
    ino_t aod_inos[SMART_AOD_MAX_EV_FDS];
    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
        aod_fds[i] = -1; aod_devs[i] = 0; aod_inos[i] = 0;
    }
    int aod_cnt = 0;
    int added = aod_rescan_input_evdevs_ex(in_dir, base, NULL, aod_fds, aod_devs, aod_inos, &aod_cnt);
    CHECK(added == 1 && aod_cnt == 1, "smart_aod opened only physical event3");
    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
        if (aod_fds[i] >= 0) close(aod_fds[i]);
    }

    if (keep3 >= 0) close(keep3);
    if (keep12 >= 0) close(keep12);
    if (keep13 >= 0) close(keep13);
    rm_tree(base);
    printf("[PASS] T2 rescan_input_evdevs_ex & aod_rescan_input_evdevs_ex symlink/FIFO filter\n");
}

/* T3: Low-brightness (1..327) screen-on vs DOZE vs OFF in BOTH touch_gesture_guard & smart_aod */
static void test_t3_low_brightness_and_disp_states(void)
{
    char base[384], sys_root[448], bl[512], mi[512], drm[512], p[600];
    make_base_tmp(base, sizeof(base), "t3");
    snprintf(sys_root, sizeof(sys_root), "%s/sys", base);
    snprintf(bl, sizeof(bl), "%s/class/backlight/panel0-backlight", sys_root);
    snprintf(mi, sizeof(mi), "%s/class/mi_display/disp-DSI-0", sys_root);
    snprintf(drm, sizeof(drm), "%s/class/drm/card0-DSI-1", sys_root);
    mkdir_p(bl); mkdir_p(mi); mkdir_p(drm);

    snprintf(p, sizeof(p), "%s/doze_brightness", mi); write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/aod_state", mi); write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/power_state", mi); write_text(p, "on\n");
    snprintf(p, sizeof(p), "%s/dpms", drm); write_text(p, "On\n");
    snprintf(p, sizeof(p), "%s/enabled", drm); write_text(p, "enabled\n");
    snprintf(p, sizeof(p), "%s/bl_power", bl); write_text(p, "0\n");

    const int on_bris[] = {1, 2, 15, 35, 50, 200, 326, 327, 328, 1335, 16383};
    for (size_t i = 0; i < sizeof(on_bris) / sizeof(on_bris[0]); ++i) {
        char num[32];
        snprintf(num, sizeof(num), "%d\n", on_bris[i]);
        snprintf(p, sizeof(p), "%s/actual_brightness", bl); write_text(p, num);
        snprintf(p, sizeof(p), "%s/brightness", bl); write_text(p, num);
        int bri_out = -1;
        CHECK(query_display_power_state(sys_root, &bri_out) == TOUCH_DISP_PWR_ON,
              "normal low/high bri must be PWR_ON");
        CHECK(bri_out == on_bris[i], "bri_out exact match");
        CHECK(query_screen_on_pwr_on(sys_root, NULL) == 1U, "touch screen_on=1 for bri>=1 non-DOZE");
        CHECK(aod_query_screen_on_pwr_on(base) == 1U, "smart_aod screen_on=1 for bri>=1 non-DOZE");
    }

    /* Verify disp_state is NOT reset to 0 at low brightness 200 */
    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, base, sys_root, "/dev/null");
    snprintf(p, sizeof(p), "%s/actual_brightness", bl); write_text(p, "200\n");
    uint8_t s_on = query_screen_on_pwr_on(sys_root, NULL);
    touch_aod_update_environment(&ctx, 0, 100.0f, s_on, 0);
    CHECK(ctx.disp_state == AOD_DISP_SCREEN_ON, "disp_state stays SCREEN_ON at bri=200");
    ctx.policy.forward_wakeup_uinput = 1U;
    CHECK(touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, 5000ULL) == 0, "KEY_WAKEUP while ON is no-op");
    CHECK(ctx.dt2w_wakeups == 0ULL, "no dt2w increment while ON at bri=200");

    /* R3.3-A (#394): dpms=On + enabled=enabled + power_state=on + bri=0 (waking panel before
     * backlight ramp!) MUST report PWR_ON to prevent delayed KEY_WAKEUP from re-sleeping screen;
     * true OFF (dpms=Off + enabled=disabled + bri=0) reports PWR_OFF! */
    snprintf(p, sizeof(p), "%s/actual_brightness", bl); write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/brightness", bl); write_text(p, "0\n");
    CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_ON,
          "dpms=On + enabled=enabled + bri=0 (waking ramp) -> PWR_ON (anti-re-sleep)");
    snprintf(p, sizeof(p), "%s/dpms", drm); write_text(p, "Off\n");
    snprintf(p, sizeof(p), "%s/enabled", drm); write_text(p, "disabled\n");
    CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_OFF,
          "dpms=Off + enabled=disabled + bri=0 -> OFF");
    CHECK(aod_query_screen_on_pwr_on(base) == 0U, "smart_aod bri=0 -> 0");
    snprintf(p, sizeof(p), "%s/dpms", drm); write_text(p, "On\n");
    snprintf(p, sizeof(p), "%s/enabled", drm); write_text(p, "enabled\n");

    /* Garbage in actual_brightness falls back to brightness=120 -> ON */
    snprintf(p, sizeof(p), "%s/actual_brightness", bl); write_text(p, "abc123\n");
    snprintf(p, sizeof(p), "%s/brightness", bl); write_text(p, "120\n");
    CHECK(query_screen_on_pwr_on(sys_root, NULL) == 1U, "garbage actual_brightness falls back to brightness");
    CHECK(aod_query_screen_on_pwr_on(base) == 1U, "smart_aod garbage actual_brightness fallback");

    /* R3.5 Track A2 (o2s doze_brightness=2 permanent latch immunity):
     * On XRING O1 o2s silicon, doze_brightness=1|2 remains permanently latched on a lit
     * screen (dpms=On + enabled=enabled + bl_power=0) -> touch_gesture_guard MUST report
     * TOUCH_DISP_PWR_ON (screen_on=1)! Genuine hardware DOZE (enabled=disabled + dpms=On +
     * doze_brightness=1|2) reports TOUCH_DISP_PWR_DOZE (screen_on=0). */
    snprintf(p, sizeof(p), "%s/actual_brightness", bl); write_text(p, "327\n");
    snprintf(p, sizeof(p), "%s/doze_brightness", mi); write_text(p, "1\n");
    CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_ON,
          "lit screen (dpms=On + enabled=enabled) beats latched doze_brightness=1 -> PWR_ON");
    CHECK(query_screen_on_pwr_on(sys_root, NULL) == 1U, "lit screen + doze=1 -> screen_on=1");
    CHECK(aod_query_screen_on_pwr_on(base) == 1U, "smart_aod lit screen beats latched doze=1 -> 1");
    snprintf(p, sizeof(p), "%s/doze_brightness", mi); write_text(p, "2\n");
    CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_ON,
          "lit screen (dpms=On + enabled=enabled) beats latched doze_brightness=2 -> PWR_ON");
    CHECK(aod_query_screen_on_pwr_on(base) == 1U, "smart_aod lit screen beats latched doze=2 -> 1");
    snprintf(p, sizeof(p), "%s/enabled", drm); write_text(p, "disabled\n");
    CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_DOZE,
          "non-ON connector (dpms=On + enabled=disabled) + doze_brightness=2 -> DOZE");
    CHECK(query_screen_on_pwr_on(sys_root, NULL) == 0U, "non-ON doze=2 -> screen_on=0");
    CHECK(aod_query_screen_on_pwr_on(base) == 0U, "smart_aod non-ON doze=2 -> 0");
    snprintf(p, sizeof(p), "%s/enabled", drm); write_text(p, "enabled\n");
    snprintf(p, sizeof(p), "%s/doze_brightness", mi); write_text(p, "0\n");

    /* aod_state=1 -> DOZE */
    snprintf(p, sizeof(p), "%s/aod_state", mi); write_text(p, "1\n");
    CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_DOZE, "aod_state=1 -> DOZE");
    CHECK(aod_query_screen_on_pwr_on(base) == 0U, "smart_aod aod_state=1 -> 0");
    snprintf(p, sizeof(p), "%s/aod_state", mi); write_text(p, "0\n");

    /* power_state doze / doze_suspend / off -> non-ON */
    snprintf(p, sizeof(p), "%s/power_state", mi); write_text(p, "doze_suspend\n");
    CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_DOZE, "power_state=doze_suspend -> DOZE");
    snprintf(p, sizeof(p), "%s/power_state", mi); write_text(p, "off\n");
    CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_OFF, "power_state=off -> OFF");
    CHECK(aod_query_screen_on_pwr_on(base) == 0U, "smart_aod power_state=off -> 0");
    snprintf(p, sizeof(p), "%s/power_state", mi); write_text(p, "on\n");

    /* DPMS Off -> OFF, DPMS Suspend / Standby -> DOZE (all non-ON -> screen_on=0 even if bri=200) */
    snprintf(p, sizeof(p), "%s/actual_brightness", bl); write_text(p, "200\n");
    snprintf(p, sizeof(p), "%s/dpms", drm); write_text(p, "Off\n");
    CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_OFF, "dpms Off -> OFF");
    CHECK(query_screen_on_pwr_on(sys_root, NULL) == 0U, "dpms Off -> screen_on=0");
    CHECK(aod_query_screen_on_pwr_on(base) == 0U, "smart_aod dpms Off -> 0");
    const char *dpms_doze[] = {"Suspend\n", "Standby\n"};
    for (size_t i = 0; i < 2; ++i) {
        snprintf(p, sizeof(p), "%s/dpms", drm); write_text(p, dpms_doze[i]);
        CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_DOZE, "dpms Suspend/Standby -> DOZE");
        CHECK(query_screen_on_pwr_on(sys_root, NULL) == 0U, "dpms Suspend/Standby -> screen_on=0");
        CHECK(aod_query_screen_on_pwr_on(base) == 0U, "smart_aod dpms non-On -> 0");
    }
    snprintf(p, sizeof(p), "%s/dpms", drm); write_text(p, "On\n");

    /* DRM enabled=disabled -> OFF */
    snprintf(p, sizeof(p), "%s/enabled", drm); write_text(p, "disabled\n");
    CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_OFF, "enabled=disabled -> OFF");
    snprintf(p, sizeof(p), "%s/enabled", drm); write_text(p, "enabled\n");

    /* bl_power=4 (FB_BLANK_POWERDOWN) -> OFF */
    snprintf(p, sizeof(p), "%s/bl_power", bl); write_text(p, "4\n");
    CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_OFF, "bl_power=4 -> OFF");
    CHECK(aod_query_screen_on_pwr_on(base) == 0U, "smart_aod bl_power=4 -> 0");

    rm_tree(base);
    printf("[PASS] T3 low-brightness (1..327) PWR_ON vs DOZE vs OFF\n");
}

typedef struct {
    uint64_t emits;
    uint16_t last_code;
} emit_rec_t;

static int rec_emit_cb(uint16_t code, void *user)
{
    emit_rec_t *r = (emit_rec_t *)user;
    r->emits++;
    r->last_code = code;
    return 0;
}

/* T4: 10,000 KEY_WAKEUP flood in 1s -> <=3, 8/10s fuse + 15s lockout, t=0, backward clock, UINT64_MAX */
static void test_t4_flood_debounce_and_fuse(void)
{
    char base[384];
    make_base_tmp(base, sizeof(base), "t4");

    /* 4a. Default forward_wakeup_uinput == 1U (required for legal DT2W on OHOS libinput/MMI) */
    touch_aod_ctx_t ctx;
    emit_rec_t rec = {0, 0};
    touch_aod_init(&ctx, base, "/nonexistent_sys", "/dev/null");
    CHECK(ctx.policy.forward_wakeup_uinput == 1U, "default forward_wakeup_uinput must be 1 for DT2W");
    (void)touch_aod_reload_policy(&ctx);
    CHECK(ctx.policy.forward_wakeup_uinput == 1U, "reload_policy keeps default 1 when unset");

    /* Verify explicit config override forward_wakeup_uinput=0 and back to 1 */
    char cfg[448];
    snprintf(cfg, sizeof(cfg), "%s/aod_gesture.conf", base);
    write_text(cfg, "double_tap_wake=1\nforward_wakeup_uinput=0\n");
    (void)touch_aod_reload_policy(&ctx);
    CHECK(ctx.policy.forward_wakeup_uinput == 0U, "aod_gesture.conf forward_wakeup_uinput=0 override works");
    write_text(cfg, "double_tap_wake=1\nforward_wakeup_uinput=1\n");
    (void)touch_aod_reload_policy(&ctx);
    CHECK(ctx.policy.forward_wakeup_uinput == 1U, "aod_gesture.conf forward_wakeup_uinput=1 works");

    ctx.key_hook = rec_emit_cb;
    ctx.key_user = &rec;

    /* 4b. 10,000 malicious KEY_WAKEUP(143) inside 1000ms (0..999ms), resetting disp_state=OFF every time! */
    int allowed = 0;
    for (int i = 0; i < 10000; ++i) {
        uint64_t t_ms = (uint64_t)(i / 10); /* 10 events per ms across 0..999ms */
        ctx.disp_state = AOD_DISP_SCREEN_OFF;
        int rc = touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, t_ms);
        if (rc == 0) allowed++;
        else CHECK(rc == 3, "suppressed wakeup returns rc=3");
    }
    CHECK(allowed == 3 && rec.emits == 3ULL && ctx.dt2w_wakeups == 3ULL,
          "10,000 KEY_WAKEUP in 1000ms capped at 3 (t=0,400,800)");
    CHECK(ctx.wakeup_debounce_drops == 9997ULL, "debounce_drops == 9997");

    /* 4c. Exact 8/10s sliding-window fuse + 15s lockout + clean recovery */
    touch_aod_init(&ctx, base, "/nonexistent_sys", "/dev/null");
    ctx.policy.forward_wakeup_uinput = 1U;
    rec.emits = 0;
    ctx.key_hook = rec_emit_cb;
    ctx.key_user = &rec;
    for (uint64_t k = 0; k < 8; ++k) {
        ctx.disp_state = AOD_DISP_SCREEN_OFF;
        CHECK(touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, k * 400ULL) == 0,
              "wakeups 1..8 allowed at 400ms spacing");
    }
    CHECK(rec.emits == 8ULL && ctx.wakeup_fuse_trips == 0ULL, "8 wakeups before fuse");
    ctx.disp_state = AOD_DISP_SCREEN_OFF;
    CHECK(touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, 3200ULL) == 3,
          "9th wakeup at 3200ms trips fuse");
    CHECK(ctx.wakeup_fuse_trips == 1ULL && ctx.wakeup_fuse_drops == 1ULL, "fuse trip telemetry");
    ctx.disp_state = AOD_DISP_SCREEN_OFF;
    CHECK(touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, 18199ULL) == 3,
          "still locked at 3200+15000-1=18199ms");
    CHECK(ctx.wakeup_fuse_trips == 1ULL && ctx.wakeup_fuse_drops == 2ULL, "locked drop telemetry");
    ctx.disp_state = AOD_DISP_SCREEN_OFF;
    CHECK(touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, 18200ULL) == 0,
          "recovers cleanly at 18200ms");
    CHECK(rec.emits == 9ULL, "9th emit after lockout expires");

    /* 4d. Backward clock Fail-Closed & UINT64_MAX saturation (zero overflow/underflow) */
    touch_rate_limiter_t lim;
    memset(&lim, 0, sizeof(lim));
    CHECK(touch_aod_rate_limiter_check(NULL, 0, 400, 10000, 8, 15000) == TOUCH_RATE_DROP_FUSE_LOCKED,
          "NULL limiter Fail-Closed");
    CHECK(touch_aod_rate_limiter_check(&lim, 1000ULL, 400, 10000, 8, 15000) == TOUCH_RATE_ALLOW,
          "first at 1000 allowed");
    CHECK(touch_aod_rate_limiter_check(&lim, 500ULL, 400, 10000, 8, 15000) == TOUCH_RATE_DROP_COOLDOWN,
          "backward clock Fail-Closed");

    memset(&lim, 0, sizeof(lim));
    for (uint64_t k = 0; k < 8; ++k) {
        uint64_t ts = UINT64_MAX - 5000ULL + k * 400ULL;
        CHECK(touch_aod_rate_limiter_check(&lim, ts, 400, 10000, 8, 15000) == TOUCH_RATE_ALLOW,
              "near UINT64_MAX allowed");
    }
    CHECK(touch_aod_rate_limiter_check(&lim, UINT64_MAX - 100ULL, 400, 10000, 8, 15000) ==
              TOUCH_RATE_DROP_FUSE_TRIPPED,
          "near UINT64_MAX trips fuse");
    CHECK(lim.lockout_until_ms == UINT64_MAX, "lockout saturates at UINT64_MAX");

    /* 4e. Snapshot body fits inside legacy test_p23 buf[1536] and contains all 6 telemetry keys */
    CHECK(touch_aod_write_state_snapshot(&ctx) == 0, "write touch_aod.state");
    size_t slen = strlen(ctx.last_snapshot_body);
    CHECK(slen > 200 && slen < 1400, "snapshot fits legacy 1536B reader buffer");
    CHECK(strstr(ctx.last_snapshot_body, "evdev_virtual_rejected=") != NULL, "key evdev_virtual_rejected");
    CHECK(strstr(ctx.last_snapshot_body, "evdev_probe_failed=") != NULL, "key evdev_probe_failed");
    CHECK(strstr(ctx.last_snapshot_body, "wakeup_debounce_drops=") != NULL, "key wakeup_debounce_drops");
    CHECK(strstr(ctx.last_snapshot_body, "wakeup_fuse_trips=") != NULL, "key wakeup_fuse_trips");
    CHECK(strstr(ctx.last_snapshot_body, "wakeup_fuse_drops=") != NULL, "key wakeup_fuse_drops");
    CHECK(strstr(ctx.last_snapshot_body, "uinput_egress_drops=") != NULL, "key uinput_egress_drops");

    rm_tree(base);
    printf("[PASS] T4 10,000 KEY_WAKEUP flood (<=3/s) + 8/10s fuse + saturation + snapshot size=%zu\n", slen);
}

typedef struct {
    uint64_t now_ms;
} fake_clk_t;

static uint64_t fake_clk_read(void *user)
{
    return ((const fake_clk_t *)user)->now_ms;
}

/* T5: Physical pipe() forced-feedback loop (forward_wakeup_uinput=1 bypassing filter layer) + egress limiter */
static void test_t5_pipe_feedback_loop_and_egress(void)
{
    char base[384], sys_root[448], bl[512], p[600];
    make_base_tmp(base, sizeof(base), "t5");
    snprintf(sys_root, sizeof(sys_root), "%s/sys", base);
    snprintf(bl, sizeof(bl), "%s/class/backlight/panel0-backlight", sys_root);
    mkdir_p(bl);
    snprintf(p, sizeof(p), "%s/actual_brightness", bl); write_text(p, "0\n");

    int pfd[2];
    CHECK(pipe(pfd) == 0, "pipe");
    (void)fcntl(pfd[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(pfd[1], F_SETFL, O_NONBLOCK);

    /* 5a. Immediate echo (<400ms) with bri=0 worst case dies after 1 emission */
    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, base, sys_root, "/dev/null");
    ctx.policy.forward_wakeup_uinput = 1U;
    fake_clk_t clk = {1000ULL};
    touch_uinput_egress_t eg;
    memset(&eg, 0, sizeof(eg));
    eg.ufd = pfd[1];
    eg.ctx = &ctx;
    eg.now_ms_fn = fake_clk_read;
    eg.now_ms_user = &clk;
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &eg;

    struct input_event seed = {{0, 0}, EV_KEY, TOUCH_KEY_WAKEUP, 1};
    CHECK(write(pfd[1], &seed, sizeof(seed)) == (ssize_t)sizeof(seed), "seed wakeup");

    int rounds = 0;
    int emitted_power = 0;
    int emitted_wakeup = 0;
    struct input_event rx[16];
    for (int step = 0; step < 200; ++step) {
        ssize_t n = read(pfd[0], rx, sizeof(rx));
        if (n <= 0) break;
        size_t cnt = (size_t)n / sizeof(struct input_event);
        for (size_t k = 0; k < cnt; ++k) {
            if (rx[k].type == EV_KEY && rx[k].value == 1 &&
                (rx[k].code == TOUCH_KEY_WAKEUP || rx[k].code == TOUCH_KEY_POWER)) {
                if (rounds > 0) {
                    if (rx[k].code == TOUCH_KEY_POWER) emitted_power++;
                    if (rx[k].code == TOUCH_KEY_WAKEUP) emitted_wakeup++;
                }
                uint8_t scr = query_screen_on_pwr_on(sys_root, NULL);
                touch_aod_update_environment(&ctx, 0, 10.0f, scr, 0);
                (void)touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, clk.now_ms);
                clk.now_ms += 1ULL; /* 1ms echo round-trip */
                rounds++;
            }
        }
    }
    CHECK(ctx.dt2w_wakeups == 1ULL && rounds == 2 && emitted_power == 1 && emitted_wakeup == 0,
          "immediate feedback loop emits KEY_POWER(116) once and dies after 1 suppressed echo");

    /* 5b. Worst-case delayed 400ms echo with bri=0 -> capped at 8 then fuse breaks loop */
    touch_aod_init(&ctx, base, sys_root, "/dev/null");
    ctx.policy.forward_wakeup_uinput = 1U;
    memset(&eg, 0, sizeof(eg));
    eg.ufd = pfd[1];
    eg.ctx = &ctx;
    eg.now_ms_fn = fake_clk_read;
    eg.now_ms_user = &clk;
    clk.now_ms = 2000ULL;
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &eg;
    CHECK(write(pfd[1], &seed, sizeof(seed)) == (ssize_t)sizeof(seed), "seed delayed wakeup");
    for (int step = 0; step < 200; ++step) {
        ssize_t n = read(pfd[0], rx, sizeof(rx));
        if (n <= 0) break;
        size_t cnt = (size_t)n / sizeof(struct input_event);
        for (size_t k = 0; k < cnt; ++k) {
            if (rx[k].type == EV_KEY && rx[k].value == 1 &&
                (rx[k].code == TOUCH_KEY_WAKEUP || rx[k].code == TOUCH_KEY_POWER)) {
                uint8_t scr = query_screen_on_pwr_on(sys_root, NULL);
                touch_aod_update_environment(&ctx, 0, 10.0f, scr, 0);
                (void)touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, clk.now_ms);
                clk.now_ms += 400ULL;
            }
        }
    }
    CHECK(ctx.dt2w_wakeups == 8ULL && ctx.wakeup_fuse_trips == 1ULL,
          "400ms delayed echo capped at 8 and broken by fuse");

    /* 5c. Independent egress limiter invoked directly + SLEEP/POWER separation + 143 ban */
    memset(&eg, 0, sizeof(eg));
    eg.ufd = pfd[1];
    eg.ctx = &ctx;
    ctx.uinput_egress_drops = 0;
    CHECK(uinput_emit_key_at(&eg, TOUCH_KEY_WAKEUP, 0ULL) == -EINVAL,
          "direct egress bans KEY_WAKEUP(143)");
    ctx.uinput_egress_drops = 0;
    int eg_ok = 0;
    for (int i = 0; i < 1000; ++i) {
        uint64_t t = (uint64_t)i; /* 0..999ms */
        if (uinput_emit_key_at(&eg, TOUCH_KEY_POWER, t) == 0) eg_ok++;
        while (read(pfd[0], rx, sizeof(rx)) > 0) {}
    }
    CHECK(eg_ok == 3 && ctx.uinput_egress_drops == 997ULL,
          "direct egress limiter independently caps 1000 KEY_POWER emits in 1s to 3");
    CHECK(uinput_emit_key_at(&eg, TOUCH_KEY_SLEEP, 850ULL) == 0,
          "TOUCH_KEY_SLEEP uses independent limiter from TOUCH_KEY_POWER");
    while (read(pfd[0], rx, sizeof(rx)) > 0) {}

    close(pfd[0]);
    close(pfd[1]);
    rm_tree(base);
    printf("[PASS] T5 pipe() forced-feedback loop termination + independent egress limiter\n");
}

/* T6: Sibling smart_aod & fod_touch_bridge filters + rate limiters */
static void test_t6_sibling_daemons(void)
{
    /* 6a. smart_aod evdev filter */
    mock_evdev_t m = make_real_xm_touch_0();
    aod_evdev_probe_ops_t aops = make_aod_ops(&m);
    CHECK(aod_evdev_should_accept(0, "", "event3", &aops), "smart_aod accepts real Xiaomi_Touch_Input_0");

    mock_evdev_t u = {0};
    u.id.bustype = BUS_VIRTUAL; u.id.vendor = 0x2717; u.id.product = 0xD14A;
    u.name = "dijun_touch_wake_bridge";
    u.link_event = "../../devices/virtual/input/input5/event5";
    aops = make_aod_ops(&u);
    CHECK(!aod_evdev_should_accept(0, "", "event5", &aops), "smart_aod rejects BUS_VIRTUAL bridge");

    u = make_phys_synaptics(BUS_I2C);
    u.id_rc = -1;
    aops = make_aod_ops(&u);
    CHECK(!aod_evdev_should_accept(0, "", "event3", &aops), "smart_aod Fail-Closed on ioctl error");

    /* 6b. smart_aod KEY_GOTO rate limiter: 10,000 events in 1s -> 3 + 8/10s fuse */
    aod_tap_rate_limiter_t alim;
    memset(&alim, 0, sizeof(alim));
    int aok = 0;
    for (int i = 0; i < 10000; ++i) {
        if (aod_tap_rate_allow(&alim, (uint64_t)(i / 10))) aok++;
    }
    CHECK(aok == 3 && alim.debounce_drops == 9997ULL, "smart_aod 10k tap flood -> 3");
    memset(&alim, 0, sizeof(alim));
    for (uint64_t k = 0; k < 8; ++k) CHECK(aod_tap_rate_allow(&alim, k * 400ULL), "smart_aod 1..8 ok");
    CHECK(!aod_tap_rate_allow(&alim, 3200ULL) && alim.fuse_trips == 1ULL, "smart_aod 9th trips fuse");
    CHECK(!aod_tap_rate_allow(&alim, 18199ULL), "smart_aod locked until 18200");
    CHECK(aod_tap_rate_allow(&alim, 18200ULL), "smart_aod recovers at 18200");

    /* 6c. fod_touch_bridge id/name/sysfs filter */
    struct input_id xm = {0x0000, 0x06C2, 0x0040, 0x0000};
    struct input_id v1 = {BUS_VIRTUAL, 0x2717, 0x5F0D, 0x0001};
    struct input_id v2 = {BUS_I2C, 0x2717, 0x5F0D, 0x0001};
    struct input_id sy = {BUS_SPI, 0x06CB, 0x3910, 0x0001};
    struct input_id cs = {BUS_I2C, 0x1013, 0x4026, 0x0001};
    CHECK(dijun_fod_evdev_id_allowed(&xm, "Xiaomi_Touch_Input_0"), "fod allows Xiaomi_Touch_Input_0");
    CHECK(dijun_fod_evdev_id_allowed(&sy, "synaptics_tcm"), "fod allows synaptics_tcm");
    CHECK(dijun_fod_evdev_id_allowed(&cs, "cs40l26_input"), "fod allows cs40l26_input");
    CHECK(!dijun_fod_evdev_id_allowed(&v1, "dijun-fod-wakeup"), "fod rejects BUS_VIRTUAL");
    CHECK(!dijun_fod_evdev_id_allowed(&v2, "synaptics_tcm"), "fod rejects virtual VID:PID 2717:5f0d");
    CHECK(!dijun_fod_evdev_id_allowed(&sy, "Dijun-custom"), "fod rejects case-insensitive dijun-");
    CHECK(!dijun_fod_evdev_id_allowed(&sy, "uinput-xiaomi"), "fod rejects uinput");
    CHECK(!dijun_fod_evdev_id_allowed(&sy, "foo_bridge"), "fod rejects _bridge suffix");
    CHECK(!dijun_fod_evdev_id_allowed(NULL, "x") && !dijun_fod_evdev_id_allowed(&sy, ""),
          "fod Fail-Closed on NULL/empty");

    char base[384], sys_root[448], cls_in[512], p[600];
    make_base_tmp(base, sizeof(base), "t6");
    snprintf(sys_root, sizeof(sys_root), "%s/sys", base);
    snprintf(cls_in, sizeof(cls_in), "%s/class/input", sys_root);
    mkdir_p(cls_in);
    snprintf(p, sizeof(p), "%s/event3", cls_in);
    CHECK(symlink("../../devices/virtual/input/input3/event3", p) == 0, "sym xm event3");
    snprintf(p, sizeof(p), "%s/event6", cls_in);
    CHECK(symlink("../../devices/platform/soc/i2c-7/7-0043/input/input6/event6", p) == 0, "sym cs event6");
    snprintf(p, sizeof(p), "%s/event10", cls_in);
    mkdir_p(p);
    snprintf(p, sizeof(p), "%s/event10/device", cls_in);
    CHECK(symlink("../../input10", p) == 0, "sym event10/device");
    snprintf(p, sizeof(p), "%s/input10", cls_in);
    CHECK(symlink("../../devices/virtual/input/input10", p) == 0, "sym input10");

    CHECK(dijun_fod_sysfs_evdev_allowed_at(sys_root, "event3", &xm, "Xiaomi_Touch_Input_0",
                                           "Xiaomi_Touch_Device_0", true),
          "fod sysfs allows Xiaomi_Touch_Input_0 for touch");
    CHECK(!dijun_fod_sysfs_evdev_allowed_at(sys_root, "event3", &xm, "Xiaomi_Touch_Input_0",
                                            "Xiaomi_Touch_Device_0", false),
          "fod sysfs denies virtual node for haptic");
    CHECK(!dijun_fod_sysfs_evdev_allowed_at(sys_root, "event3", &xm, "Xiaomi_Touch_Input_0",
                                            "bad_phys", true),
          "fod sysfs denies spoofed phys");
    CHECK(dijun_fod_sysfs_evdev_allowed_at(sys_root, "event6", &cs, "cs40l26_input", NULL, false),
          "fod sysfs allows physical cs40l26_input");
    CHECK(!dijun_fod_sysfs_evdev_allowed_at(sys_root, "event10", &sy, "synaptics_tcm", NULL, true),
          "fod sysfs denies 2-hop virtual event10");
    CHECK(!dijun_fod_sysfs_evdev_allowed_at(sys_root, "event99", &sy, "synaptics_tcm", NULL, true),
          "fod sysfs Fail-Closed on missing node");
    rm_tree(base);

    /* 6d. fod_touch_bridge screen-off wakeup rate limiter */
    struct dijun_fod_wake_limiter_abi flim;
    memset(&flim, 0, sizeof(flim));
    int fok = 0;
    for (int i = 0; i < 10000; ++i) {
        if (dijun_fod_wakeup_rate_allow(&flim, (uint64_t)(i / 10))) fok++;
    }
    CHECK(fok == 3 && flim.drops == 9997u, "fod 10k wake flood -> 3");
    CHECK(!dijun_fod_wakeup_rate_allow(&flim, 100ULL), "fod backward clock Fail-Closed");
    memset(&flim, 0, sizeof(flim));
    for (uint64_t k = 0; k < 8; ++k) CHECK(dijun_fod_wakeup_rate_allow(&flim, k * 400ULL), "fod 1..8 ok");
    CHECK(!dijun_fod_wakeup_rate_allow(&flim, 3200ULL) && flim.fuse_trips == 1u, "fod 9th trips fuse");
    CHECK(dijun_fod_wakeup_rate_allow(&flim, 18200ULL), "fod recovers at 18200");

    printf("[PASS] T6 sibling smart_aod & fod_touch_bridge filters + rate limiters\n");
}

/* T7: 8-thread TSan concurrency stress over independent contexts + read-only sysfs */
typedef struct {
    int         tid;
    const char *sys_root;
    const char *sroot;
    int         ok;
} tsan_arg_t;

static void *tsan_worker(void *p)
{
    tsan_arg_t *a = (tsan_arg_t *)p;
    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, "/nonexistent_v", a->sys_root, "/dev/null");
    ctx.policy.forward_wakeup_uinput = 1U;
    emit_rec_t rec = {0, 0};
    ctx.key_hook = rec_emit_cb;
    ctx.key_user = &rec;

    aod_tap_rate_limiter_t alim;
    memset(&alim, 0, sizeof(alim));
    struct dijun_fod_wake_limiter_abi flim;
    memset(&flim, 0, sizeof(flim));

    mock_evdev_t xm = make_real_xm_touch_0();
    mock_evdev_t vu = {0};
    vu.id.bustype = BUS_VIRTUAL; vu.id.vendor = 0x2717; vu.id.product = 0xD14A;
    vu.name = "dijun_touch_wake_bridge";
    vu.link_event = "../../devices/virtual/input/input99/event12";
    touch_evdev_probe_ops_t ops_xm = make_touch_ops(&xm);
    touch_evdev_probe_ops_t ops_vu = make_touch_ops(&vu);

    int ok_t = 0, ok_a = 0, ok_f = 0;
    for (int i = 0; i < 1000; ++i) {
        uint64_t t = (uint64_t)i;
        ctx.disp_state = AOD_DISP_SCREEN_OFF;
        if (touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, t) == 0) ok_t++;
        if (aod_tap_rate_allow(&alim, t)) ok_a++;
        if (dijun_fod_wakeup_rate_allow(&flim, t)) ok_f++;
        if ((i % 25) == 0) {
            if (query_screen_on_pwr_on(a->sys_root, NULL) != 1U) return NULL;
            if (aod_query_screen_on_pwr_on(a->sroot) != 1U) return NULL;
            touch_evdev_reject_reason_t r = TOUCH_EVDEV_ACCEPT;
            bool is_t = false;
            if (!touch_evdev_should_accept(0, "/sys", "event3", "input99", &ops_xm, &r, &is_t) || !is_t) {
                return NULL;
            }
            if (touch_evdev_should_accept(0, "/sys", "event12", "input99", &ops_vu, &r, &is_t)) {
                return NULL;
            }
        }
    }
    if (ok_t == 3 && rec.emits == 3ULL && ok_a == 3 && ok_f == 3) {
        a->ok = 1;
    }
    return NULL;
}

static void test_t7_tsan_8threads(void)
{
    char base[384], sys_root[448], bl[512], p[600];
    make_base_tmp(base, sizeof(base), "t7");
    snprintf(sys_root, sizeof(sys_root), "%s/sys", base);
    snprintf(bl, sizeof(bl), "%s/class/backlight/panel0-backlight", sys_root);
    mkdir_p(bl);
    snprintf(p, sizeof(p), "%s/actual_brightness", bl); write_text(p, "128\n");

    pthread_t th[8];
    tsan_arg_t args[8];
    for (int i = 0; i < 8; ++i) {
        args[i].tid = i;
        args[i].sys_root = sys_root;
        args[i].sroot = base;
        args[i].ok = 0;
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0, "pthread_create");
    }
    for (int i = 0; i < 8; ++i) {
        (void)pthread_join(th[i], NULL);
        CHECK(args[i].ok == 1, "tsan worker ok");
    }
    rm_tree(base);
    printf("[PASS] T7 8-thread concurrent TSan stress\n");
}

/* T8: smart_aod AOD-disable freeze regression (FORCE_OFF IPC on 0->1, SCREEN_ON->OFF, 1->0) */
static void test_t8_smart_aod_disable_force_off_ipc(void)
{
    char base[384], cfg[448], sock_p[108];
    make_base_tmp(base, sizeof(base), "t8");
    snprintf(cfg, sizeof(cfg), "%s/smart_aod.conf", base);
    write_text(cfg, "aod_enabled=1\nforce_aod_off=0\n");

    int n = snprintf(sock_p, sizeof(sock_p), "%s/t8.sock", base);
    if (n <= 0 || (size_t)n >= sizeof(sock_p)) {
        const char *short_r = getenv("R3_SHORT_SOCKDIR");
        snprintf(sock_p, sizeof(sock_p), "%s/r3_t8_%d.sock",
                 (short_r && short_r[0]) ? short_r : "/tmp", (int)getpid());
    }
    (void)unlink(sock_p);
    int rxfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(rxfd >= 0, "t8 unix dgram socket");
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_p);
    CHECK(bind(rxfd, (struct sockaddr *)&sun, (socklen_t)sizeof(sun)) == 0, "t8 bind sock");
    setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

    smart_aod_ctx_t actx;
    bool t8_ok = (smart_aod_init(&actx, base, base) == 0);
    if (!t8_ok) {
        unsetenv(DIJUN_AOD_IPC_ENV_KEY);
        close(rxfd);
        (void)unlink(sock_p);
        rm_tree(base);
        CHECK(false, "t8 smart_aod_init");
    }
    struct dijun_aod_ipc_msg msg;
    while (recv(rxfd, &msg, sizeof(msg), 0) > 0) {}

#define T8_CHECK(cond, m) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (m)); \
        g_fail++; \
        goto t8_cleanup; \
    } \
    g_pass++; \
} while (0)

    /* Case A: SCREEN_ON -> OFF while aod_enabled=1 sets hw_blank_applied=1 (sends ALS_PROX).
     * Then user disables AOD (aod_enabled=0) -> reload_policy MUST STILL emit FORCE_OFF(1)! */
    smart_aod_update_env(&actx, 0, 50.0f, 1U);
    smart_aod_update_env(&actx, 0, 50.0f, 0U);
    ssize_t rn = recv(rxfd, &msg, sizeof(msg), 0);
    T8_CHECK(rn == (ssize_t)sizeof(msg) && msg.cmd == DIJUN_AOD_CMD_ALS_PROX,
             "SCREEN_ON->OFF with aod_enabled=1 emits ALS_PROX");

    write_text(cfg, "aod_enabled=0\nforce_aod_off=0\n");
    T8_CHECK(smart_aod_reload_policy(&actx) == 0, "reload aod_enabled=0");
    rn = recv(rxfd, &msg, sizeof(msg), 0);
    T8_CHECK(rn == (ssize_t)sizeof(msg) && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 1U,
             "0->1 disable while hw_blank_applied=1 MUST emit FORCE_OFF(force_off=1)");

    /* Repeated identical reload MUST NOT spam duplicate FORCE_OFF */
    T8_CHECK(smart_aod_reload_policy(&actx) == 0, "idempotent reload aod_enabled=0");
    rn = recv(rxfd, &msg, sizeof(msg), 0);
    T8_CHECK(rn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK),
             "idempotent disable reload sends no duplicate IPC");

    /* Case B: While aod_enabled=0, SCREEN_ON -> OFF (OOBE disable then press Power) MUST emit FORCE_OFF(1)! */
    smart_aod_update_env(&actx, 0, 50.0f, 1U);
    smart_aod_update_env(&actx, 0, 50.0f, 0U);
    rn = recv(rxfd, &msg, sizeof(msg), 0);
    T8_CHECK(rn == (ssize_t)sizeof(msg) && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 1U,
             "SCREEN_ON->OFF with aod_enabled=0 MUST emit FORCE_OFF(force_off=1)");

    /* Case C: Re-enabling AOD (aod_enabled=1) emits FORCE_OFF(force_off=0) to clear composer latch */
    uint64_t bri0_before = actx.bri0_enforcements;
    write_text(cfg, "aod_enabled=1\nforce_aod_off=0\n");
    T8_CHECK(smart_aod_reload_policy(&actx) == 0, "reload aod_enabled=1");
    rn = recv(rxfd, &msg, sizeof(msg), 0);
    T8_CHECK(rn == (ssize_t)sizeof(msg) && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 0U,
             "1->0 re-enable emits FORCE_OFF(force_off=0)");
    T8_CHECK(actx.bri0_enforcements == bri0_before, "re-enable does not bump bri0_enforcements");
    printf("[PASS] T8 smart_aod AOD-disable FORCE_OFF IPC state machine\n");

#undef T8_CHECK
t8_cleanup:
    smart_aod_destroy(&actx);
    unsetenv(DIJUN_AOD_IPC_ENV_KEY);
    close(rxfd);
    (void)unlink(sock_p);
    rm_tree(base);
}

static int eagain_emit_cb(uint16_t code, void *user)
{
    (void)code;
    uint64_t *cnt = (uint64_t *)user;
    if (cnt) (*cnt)++;
    return -EAGAIN;
}

/* T9: Adversarial hardening regressions (mi_disp numeric power_state enum, touch_id/version
 * parity, substring uinput rejection, egress -EAGAIN rollback + sync_now drift guard,
 * aod_gesture.conf hard-off dominance over seeded smart_aod.conf, stale evdev drain). */
static void test_t9_review_hardening_regressions(void)
{
    /* 9a. mi_disp.h enum disp_power_state: 0=ON, 1=LP1, 2=LP2, 3=STANDBY, 4=SUSPEND, 5=OFF */
    char base[384], sys_root[448], bl[512], mi[512], drm[512], p[600];
    make_base_tmp(base, sizeof(base), "t9");
    snprintf(sys_root, sizeof(sys_root), "%s/sys", base);
    snprintf(bl, sizeof(bl), "%s/class/backlight/panel0-backlight", sys_root);
    snprintf(mi, sizeof(mi), "%s/class/mi_display/disp-DSI-0", sys_root);
    snprintf(drm, sizeof(drm), "%s/class/drm/card0-DSI-1", sys_root);
    mkdir_p(bl); mkdir_p(mi); mkdir_p(drm);
    snprintf(p, sizeof(p), "%s/doze_brightness", mi); write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/dpms", drm); write_text(p, "On\n");
    snprintf(p, sizeof(p), "%s/enabled", drm); write_text(p, "enabled\n");
    snprintf(p, sizeof(p), "%s/bl_power", bl); write_text(p, "0\n");
    snprintf(p, sizeof(p), "%s/power_state", mi); write_text(p, "0\n");
    const int low_bris[] = {1, 50, 200, 327, 4095};
    for (size_t i = 0; i < sizeof(low_bris) / sizeof(low_bris[0]); ++i) {
        char nb[24];
        snprintf(nb, sizeof(nb), "%d\n", low_bris[i]);
        snprintf(p, sizeof(p), "%s/actual_brightness", bl); write_text(p, nb);
        CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_ON,
              "MI_DISP_POWER_ON (0) MUST stay PWR_ON");
        CHECK(aod_query_screen_on_pwr_on(base) == 1U,
              "smart_aod MI_DISP_POWER_ON (0) MUST stay screen_on=1");
    }
    const char *doze_enums[] = {"1\n", "2\n", "lp1\n", "LP2\n"};
    for (size_t i = 0; i < 4; ++i) {
        snprintf(p, sizeof(p), "%s/power_state", mi); write_text(p, doze_enums[i]);
        CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_DOZE,
              "MI_DISP_POWER_LP1/LP2 (1/2) -> DOZE");
        CHECK(aod_query_screen_on_pwr_on(base) == 0U,
              "smart_aod MI_DISP_POWER_LP1/LP2 (1/2) -> 0");
    }
    const char *off_enums[] = {"3\n", "4\n", "5\n", "standby\n", "power_off\n", "powerdown\n"};
    for (size_t i = 0; i < 6; ++i) {
        snprintf(p, sizeof(p), "%s/power_state", mi); write_text(p, off_enums[i]);
        CHECK(query_display_power_state(sys_root, NULL) == TOUCH_DISP_PWR_OFF,
              "MI_DISP_POWER_STANDBY/SUSPEND/OFF (3/4/5) -> OFF");
        CHECK(aod_query_screen_on_pwr_on(base) == 0U,
              "smart_aod MI_DISP_POWER_STANDBY/SUSPEND/OFF (3/4/5) -> 0");
    }

    /* 9b. Xiaomi_Touch_Input_<N> / Xiaomi_Touch_Device_<M> mismatch, version!=0, uinput substring */
    {
        mock_evdev_t s = make_real_xm_touch_0();
        s.phys = "Xiaomi_Touch_Device_1";
        touch_evdev_probe_ops_t tops = make_touch_ops(&s);
        aod_evdev_probe_ops_t aops = make_aod_ops(&s);
        touch_evdev_reject_reason_t reason = TOUCH_EVDEV_ACCEPT;
        bool is_touch = false;
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &tops, &reason, &is_touch),
              "touch rejects mismatched Xiaomi_Touch_Input_0 vs Device_1");
        CHECK(!aod_evdev_should_accept(0, "", "event3", &aops),
              "smart_aod rejects mismatched Xiaomi_Touch_Input_0 vs Device_1");

        s = make_real_xm_touch_0();
        s.id.version = 1;
        tops = make_touch_ops(&s);
        aops = make_aod_ops(&s);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event3", NULL, &tops, &reason, &is_touch),
              "touch rejects Xiaomi wrapper spoof with nonzero id.version");
        CHECK(!aod_evdev_should_accept(0, "", "event3", &aops),
              "smart_aod rejects Xiaomi wrapper spoof with nonzero id.version");

        s = make_phys_synaptics(BUS_SPI);
        s.name = "xiaomi-uinput-v2";
        tops = make_touch_ops(&s);
        aops = make_aod_ops(&s);
        CHECK(!touch_evdev_should_accept(0, "/sys", "event7", NULL, &tops, &reason, &is_touch) &&
              reason == TOUCH_EVDEV_REJ_VIRTUAL_NAME,
              "touch rejects substring uinput device name");
        CHECK(!aod_evdev_should_accept(0, "", "event7", &aops),
              "smart_aod rejects substring uinput device name");

        char cls_in[512];
        snprintf(cls_in, sizeof(cls_in), "%s/class/input", sys_root);
        mkdir_p(cls_in);
        snprintf(p, sizeof(p), "%s/event3", cls_in);
        CHECK(symlink("../../devices/virtual/input/input3/event3", p) == 0, "t9 sym event3");
        snprintf(p, sizeof(p), "%s/event11", cls_in);
        CHECK(symlink("../../devices/platform/uinput/input11/event11", p) == 0, "t9 sym uinput seg");
        struct input_id xm_ok = {0x0000, 0x06C2, 0x0040, 0x0000};
        struct input_id xm_badv = {0x0000, 0x06C2, 0x0040, 0x0001};
        struct input_id sy = {BUS_SPI, 0x06CB, 0x3910, 0x0001};
        CHECK(!dijun_fod_sysfs_evdev_allowed_at(sys_root, "event3", &xm_ok,
                                                "Xiaomi_Touch_Input_0", "Xiaomi_Touch_Device_1", true),
              "fod rejects mismatched Xiaomi_Touch_Input_0 vs Device_1");
        CHECK(!dijun_fod_sysfs_evdev_allowed_at(sys_root, "event3", &xm_badv,
                                                "Xiaomi_Touch_Input_0", "Xiaomi_Touch_Device_0", true),
              "fod rejects Xiaomi wrapper with nonzero id.version");
        CHECK(!dijun_fod_sysfs_evdev_allowed_at(sys_root, "event11", &sy,
                                                "synaptics_tcm", NULL, true),
              "fod rejects sysfs path containing uinput segment");
    }

    /* 9c. Egress -EAGAIN rollback + sync_now boundary alignment (no 1ms drift false drop at 400ms) */
    {
        touch_aod_ctx_t ctx;
        touch_aod_init(&ctx, base, sys_root, "/dev/null");
        ctx.policy.forward_wakeup_uinput = 1U;
        ctx.disp_state = AOD_DISP_SCREEN_OFF;
        ctx.applied_report_rate = 120;
        uint64_t calls = 0ULL;
        ctx.key_hook = eagain_emit_cb;
        ctx.key_user = &calls;
        int rc = touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, 1000ULL);
        CHECK(rc == 3 && calls == 1ULL && ctx.dt2w_wakeups == 0ULL &&
              ctx.disp_state == AOD_DISP_SCREEN_OFF && ctx.applied_report_rate == 120,
              "egress -EAGAIN rolls back disp_state, report_rate, and dt2w_wakeups");

        int pfd[2] = {-1, -1};
        CHECK(pipe(pfd) == 0, "t9 pipe");
        touch_aod_init(&ctx, base, sys_root, "/dev/null");
        ctx.policy.forward_wakeup_uinput = 1U;
        touch_uinput_egress_t eg;
        memset(&eg, 0, sizeof(eg));
        eg.ufd = pfd[1];
        eg.ctx = &ctx;
        ctx.key_hook = uinput_emit_key_cb;
        ctx.key_user = &eg;
        eg.sync_now_ms = 5000ULL; eg.sync_now_valid = true;
        int r1 = touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, 5000ULL);
        eg.sync_now_valid = false;
        ctx.disp_state = AOD_DISP_SCREEN_OFF;
        eg.sync_now_ms = 5400ULL; eg.sync_now_valid = true;
        int r2 = touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, 5400ULL);
        eg.sync_now_valid = false;
        close(pfd[0]);
        close(pfd[1]);
        CHECK(r1 == 0 && r2 == 0 && ctx.dt2w_wakeups == 2ULL && ctx.uinput_egress_drops == 0ULL,
              "synchronized ingress/egress monotonic tick accepts exact 400ms legal wakeup");
    }

    /* 9d. aod_gesture.conf hard-off overrides default seeded smart_aod.conf (matches dijun_drm.c) */
    {
        char vdir[448], sc[512], gc[512], dc[512], sock_p[108];
        snprintf(vdir, sizeof(vdir), "%s/v", base);
        mkdir_p(vdir);
        snprintf(sc, sizeof(sc), "%s/smart_aod.conf", vdir);
        snprintf(gc, sizeof(gc), "%s/aod_gesture.conf", vdir);
        snprintf(dc, sizeof(dc), "%s/aod_default.conf", vdir);
        write_text(dc, "enable=0\n");
        write_text(gc, "aod_enabled=1\nforce_aod_off=0\n");
        write_text(sc, "aod_enabled=1\nforce_off=0\nforce_aod_off=0\n");

        const char *short_r = getenv("R3_SHORT_SOCKDIR");
        snprintf(sock_p, sizeof(sock_p), "%s/r3_t9_%d.sock",
                 (short_r && short_r[0]) ? short_r : "/tmp", (int)getpid());
        (void)unlink(sock_p);
        int rxfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        CHECK(rxfd >= 0, "t9 sock");
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_p);
        if (bind(rxfd, (struct sockaddr *)&sun, (socklen_t)sizeof(sun)) != 0) {
            close(rxfd); (void)unlink(sock_p); rm_tree(base);
            CHECK(false, "t9 bind sock");
        }
        setenv(DIJUN_AOD_IPC_ENV_KEY, sock_p, 1);

        smart_aod_ctx_t actx;
        bool ok = (smart_aod_init(&actx, vdir, base) == 0);
        struct dijun_aod_ipc_msg msg;
        while (recv(rxfd, &msg, sizeof(msg), 0) > 0) {}
        /* smart_aod.conf aod_enabled=1 still overrides aod_default.conf enable=0 */
        ok = ok && (actx.policy.aod_enabled == 1U && actx.policy.force_aod_off == 0U);

        /* Now disable ONLY in aod_gesture.conf while smart_aod.conf keeps seeded enabled=1 */
        write_text(gc, "aod_enabled=0\nforce_aod_off=0\n");
        ok = ok && (smart_aod_reload_policy(&actx) == 0);
        ok = ok && (actx.policy.aod_enabled == 0U);
        ssize_t rn = recv(rxfd, &msg, sizeof(msg), 0);
        ok = ok && (rn == (ssize_t)sizeof(msg) && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 1U);
        ok = ok && (smart_aod_trigger(&actx, SMART_AOD_TRIG_SINGLE_TAP, 9000ULL) == 0);

        /* Re-enable in aod_gesture.conf -> unlocks and sends FORCE_OFF(0) */
        write_text(gc, "aod_enabled=1\nforce_aod_off=0\n");
        ok = ok && (smart_aod_reload_policy(&actx) == 0);
        ok = ok && (actx.policy.aod_enabled == 1U && actx.policy.force_aod_off == 0U);
        rn = recv(rxfd, &msg, sizeof(msg), 0);
        ok = ok && (rn == (ssize_t)sizeof(msg) && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 0U);

        /* force_aod_off=1 in aod_gesture.conf also dominates smart_aod.conf force_aod_off=0 */
        write_text(gc, "aod_enabled=1\nforce_aod_off=1\n");
        ok = ok && (smart_aod_reload_policy(&actx) == 0 && actx.policy.force_aod_off == 1U);
        rn = recv(rxfd, &msg, sizeof(msg), 0);
        ok = ok && (rn == (ssize_t)sizeof(msg) && msg.cmd == DIJUN_AOD_CMD_FORCE_OFF && msg.force_off == 1U);

        /* enable=0 in aod_gesture.conf also disables AOD (parity with dijun_drm.c:5428) */
        write_text(gc, "enable=0\n");
        ok = ok && (smart_aod_reload_policy(&actx) == 0 && actx.policy.aod_enabled == 0U);

        smart_aod_destroy(&actx);
        unsetenv(DIJUN_AOD_IPC_ENV_KEY);
        close(rxfd);
        (void)unlink(sock_p);
        CHECK(ok, "aod_gesture.conf hard-off dominates seeded smart_aod.conf with FORCE_OFF IPC");
    }

    /* 9e. aod_drain_stale_evdevs flushes queued KEY_GOTO from locked-off period */
    {
        int pfd[2] = {-1, -1};
        CHECK(pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0, "t9 pipe2");
        struct input_event stale = {{0, 0}, EV_KEY, DIJUN_SMART_AOD_KEY_SINGLE_TAP, 1};
        for (int i = 0; i < 5; ++i) {
            (void)write(pfd[1], &stale, sizeof(stale));
        }
        int fds[SMART_AOD_MAX_EV_FDS];
        for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) fds[i] = -1;
        fds[0] = pfd[0];
        aod_drain_stale_evdevs(fds, 1);
        struct input_event chk;
        ssize_t rn = read(pfd[0], &chk, sizeof(chk));
        bool drained = (rn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
        close(pfd[0]);
        close(pfd[1]);
        CHECK(drained, "aod_drain_stale_evdevs clears stale KEY_GOTO buffered during locked-off");
    }

    rm_tree(base);
    printf("[PASS] T9 review hardening regressions (mi_disp enum, touch_id/ver, -EAGAIN rollback, aod_gesture override, stale drain)\n");
}

int main(void)
{
    int fd0 = count_open_fds();
    test_t1_evdev_multilayer_filter();
    test_t2_rescan_fs_symlinks();
    test_t3_low_brightness_and_disp_states();
    test_t4_flood_debounce_and_fuse();
    test_t5_pipe_feedback_loop_and_egress();
    test_t6_sibling_daemons();
    test_t7_tsan_8threads();
    test_t8_smart_aod_disable_force_off_ipc();
    test_t9_review_hardening_regressions();
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    printf("SUMMARY pass=%d fail=%d fd_delta=%d status=%s\n",
           g_pass, g_fail, fd_delta,
           (g_fail == 0 && fd_delta == 0) ? "PASS" : "FAIL");
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
