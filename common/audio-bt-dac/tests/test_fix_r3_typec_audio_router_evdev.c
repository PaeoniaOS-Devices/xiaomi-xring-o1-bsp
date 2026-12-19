/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r3_typec_audio_router_evdev.c - Adversarial regression suite for R3-M:
 *   Validates 5-layer anti-self-match virtual/uinput evdev filter in
 *   dijun_typec_audio_router.c (aligned with #246).
 */

#define _GNU_SOURCE
#define DIJUN_TYPEC_AUDIO_LIB 1

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../src/typec_audio/dijun_typec_audio_router.c"

static int g_checks = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        return 1; \
    } \
    g_checks++; \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int mkdir_p(const char *path)
{
    char buf[PATH_MAX];
    int n = snprintf(buf, sizeof(buf), "%s", path);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return -1;
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(buf, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int write_file_str(const char *path, const char *s)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(s);
    ssize_t w = (len > 0u) ? write(fd, s, len) : 0;
    close(fd);
    return (w == (ssize_t)len) ? 0 : -1;
}

static void remove_tree_bounded(const char *path, int depth)
{
    if (!path || depth > 12) return;
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n > 0 && (size_t)n < sizeof(child)) {
            remove_tree_bounded(child, depth + 1);
        }
    }
    closedir(d);
    (void)rmdir(path);
}

static int create_phys_event(const char *sr, int idx, int inp_idx,
                             const char *name, const char *bus_hex,
                             const char *ven_hex, const char *prod_hex,
                             const char *payload)
{
    char p[PATH_MAX], target[PATH_MAX];
    snprintf(p, sizeof(p), "%s/dev/input", sr);
    if (mkdir_p(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/dev/input/event%d", sr, idx);
    if (write_file_str(p, payload ? payload : "ev") != 0) return -1;

    snprintf(p, sizeof(p), "%s/sys/devices/platform/soc/e100.sound/sound/card0/input%d/event%d",
             sr, inp_idx, idx);
    if (mkdir_p(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/sys/devices/platform/soc/e100.sound/sound/card0/input%d/id",
             sr, inp_idx);
    if (mkdir_p(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/sys/devices/platform/soc/e100.sound/sound/card0/input%d/name",
             sr, inp_idx);
    if (write_file_str(p, name) != 0) return -1;
    if (bus_hex) {
        snprintf(p, sizeof(p), "%s/sys/devices/platform/soc/e100.sound/sound/card0/input%d/id/bustype",
                 sr, inp_idx);
        if (write_file_str(p, bus_hex) != 0) return -1;
    }
    if (ven_hex) {
        snprintf(p, sizeof(p), "%s/sys/devices/platform/soc/e100.sound/sound/card0/input%d/id/vendor",
                 sr, inp_idx);
        if (write_file_str(p, ven_hex) != 0) return -1;
    }
    if (prod_hex) {
        snprintf(p, sizeof(p), "%s/sys/devices/platform/soc/e100.sound/sound/card0/input%d/id/product",
                 sr, inp_idx);
        if (write_file_str(p, prod_hex) != 0) return -1;
    }
    snprintf(p, sizeof(p), "%s/sys/devices/platform/soc/e100.sound/sound/card0/input%d/event%d/device",
             sr, inp_idx, idx);
    if (symlink("..", p) != 0) return -1;

    snprintf(p, sizeof(p), "%s/sys/class/input", sr);
    if (mkdir_p(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/sys/class/input/input%d", sr, inp_idx);
    snprintf(target, sizeof(target), "../../devices/platform/soc/e100.sound/sound/card0/input%d", inp_idx);
    if (symlink(target, p) != 0 && errno != EEXIST) return -1;
    snprintf(p, sizeof(p), "%s/sys/class/input/event%d", sr, idx);
    snprintf(target, sizeof(target), "../../devices/platform/soc/e100.sound/sound/card0/input%d/event%d",
             inp_idx, idx);
    return symlink(target, p);
}

static int create_virtual_event(const char *sr, int idx, int inp_idx,
                                const char *name, const char *bus_hex,
                                const char *ven_hex, const char *prod_hex,
                                bool two_hop_only)
{
    char p[PATH_MAX], target[PATH_MAX];
    snprintf(p, sizeof(p), "%s/dev/input", sr);
    if (mkdir_p(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/dev/input/event%d", sr, idx);
    if (write_file_str(p, "virt") != 0) return -1;

    snprintf(p, sizeof(p), "%s/sys/devices/virtual/input/input%d/id", sr, inp_idx);
    if (mkdir_p(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/sys/devices/virtual/input/input%d/name", sr, inp_idx);
    if (write_file_str(p, name) != 0) return -1;
    if (bus_hex) {
        snprintf(p, sizeof(p), "%s/sys/devices/virtual/input/input%d/id/bustype", sr, inp_idx);
        if (write_file_str(p, bus_hex) != 0) return -1;
    }
    if (ven_hex) {
        snprintf(p, sizeof(p), "%s/sys/devices/virtual/input/input%d/id/vendor", sr, inp_idx);
        if (write_file_str(p, ven_hex) != 0) return -1;
    }
    if (prod_hex) {
        snprintf(p, sizeof(p), "%s/sys/devices/virtual/input/input%d/id/product", sr, inp_idx);
        if (write_file_str(p, prod_hex) != 0) return -1;
    }

    snprintf(p, sizeof(p), "%s/sys/class/input", sr);
    if (mkdir_p(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/sys/class/input/input%d", sr, inp_idx);
    snprintf(target, sizeof(target), "../../devices/virtual/input/input%d", inp_idx);
    if (symlink(target, p) != 0 && errno != EEXIST) return -1;

    if (two_hop_only) {
        /* Plain dir eventN + relative symlink eventN/device -> ../inputK (Linux 6.18 2-hop) */
        snprintf(p, sizeof(p), "%s/sys/class/input/event%d", sr, idx);
        if (mkdir_p(p) != 0) return -1;
        snprintf(p, sizeof(p), "%s/sys/class/input/event%d/device", sr, idx);
        snprintf(target, sizeof(target), "../input%d", inp_idx);
        return symlink(target, p);
    }
    snprintf(p, sizeof(p), "%s/sys/devices/virtual/input/input%d/event%d", sr, inp_idx, idx);
    if (mkdir_p(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/sys/devices/virtual/input/input%d/event%d/device", sr, inp_idx, idx);
    if (symlink("..", p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/sys/class/input/event%d", sr, idx);
    snprintf(target, sizeof(target), "../../devices/virtual/input/input%d/event%d", inp_idx, idx);
    return symlink(target, p);
}

/* Mock ioctl/readlink probe ops */
struct mock_ev_cfg {
    int get_id_rc;
    struct input_id id;
    int get_name_rc;
    const char *name;
    int trunc_hop; /* 0=none, 1=eventN, 2=device, 3=inputK, 4=eacces, 5=no_devices, 6=uinput_seg */
};

static int mock_get_id(int fd, struct input_id *out, void *user)
{
    (void)fd;
    const struct mock_ev_cfg *c = (const struct mock_ev_cfg *)user;
    if (c->get_id_rc < 0) return c->get_id_rc;
    *out = c->id;
    return 0;
}

static int mock_get_name(int fd, char *buf, size_t cap, void *user)
{
    (void)fd;
    const struct mock_ev_cfg *c = (const struct mock_ev_cfg *)user;
    if (c->get_name_rc < 0) return c->get_name_rc;
    int n = snprintf(buf, cap, "%s", c->name ? c->name : "");
    return (n >= 0) ? n : -1;
}

static ssize_t mock_readlink(const char *path, char *buf, size_t cap, void *user)
{
    const struct mock_ev_cfg *c = (const struct mock_ev_cfg *)user;
    bool is_dev = (strstr(path, "/device") != NULL);
    bool is_inp = (!is_dev && strstr(path, "/class/input/input") != NULL);
    bool is_ev = (!is_dev && !is_inp && strstr(path, "/class/input/event") != NULL);

    if (c->trunc_hop == 1 && is_ev) {
        memset(buf, 'a', cap);
        return (ssize_t)cap;
    }
    if (c->trunc_hop == 2 && is_dev) {
        memset(buf, 'b', cap);
        return (ssize_t)cap;
    }
    if (c->trunc_hop == 3) {
        if (is_ev) { errno = EINVAL; return -1; }
        if (is_dev) {
            const char *t = "../../input19";
            size_t l = strlen(t);
            memcpy(buf, t, l);
            return (ssize_t)l;
        }
        if (is_inp) {
            memset(buf, 'c', cap);
            return (ssize_t)cap;
        }
    }
    if (c->trunc_hop == 4) {
        errno = EACCES;
        return -1;
    }
    if (c->trunc_hop == 5) {
        if (is_ev) {
            const char *t = "../../mystery/node9";
            size_t l = strlen(t);
            memcpy(buf, t, l);
            return (ssize_t)l;
        }
        errno = ENOENT;
        return -1;
    }
    if (c->trunc_hop == 6) {
        if (is_ev) {
            const char *t = "../../devices/platform/uinput/input9/event9";
            size_t l = strlen(t);
            memcpy(buf, t, l);
            return (ssize_t)l;
        }
        errno = ENOENT;
        return -1;
    }
    return readlink(path, buf, cap);
}

struct conc_arg {
    const char *sr;
    int fails;
};

static void *conc_scan_thread(void *arg)
{
    struct conc_arg *a = (struct conc_arg *)arg;
    for (int i = 0; i < 64; i++) {
        typec_evdev_scan_stats_t st;
        int fd = typec_headset_open_evdev_with_ops(a->sr, "input99", NULL, &st);
        if (fd < 0) { a->fails++; continue; }
        char b[16] = {0};
        ssize_t r = read(fd, b, sizeof(b) - 1u);
        close(fd);
        if (r != 4 || strcmp(b, "REAL") != 0 || st.virtual_rejected < 2u) {
            a->fails++;
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    const char *base_tmp = (argc >= 2 && argv[1][0]) ? argv[1] : ".";
    char root[1024];
    int rn = snprintf(root, sizeof(root), "%s/r3_typec_evdev_%d", base_tmp, (int)getpid());
    if (rn <= 0 || (size_t)rn >= sizeof(root)) {
        fprintf(stderr, "FAIL: base_tmp too long\n");
        return 2;
    }
    remove_tree_bounded(root, 0);
    CHECK(mkdir_p(root) == 0, "mkdir root");
    unsetenv("DIJUN_HEADSET_EVDEV_PATH");

    int fd0 = count_open_fds();

    /* A1: Only self uinput "dijun-headset-media-key" present -> MUST refuse (even on event9!) */
    {
        char sr[PATH_MAX];
        snprintf(sr, sizeof(sr), "%s/a1", root);
        CHECK(create_virtual_event(sr, 9, 9, "dijun-headset-media-key\n", "0006\n", "2717\n", "4904\n", false) == 0,
              "create self uinput event9");
        CHECK(create_virtual_event(sr, 2, 2, "dijun-headset-media-key\n", "0006\n", "2717\n", "4904\n", true) == 0,
              "create self uinput event2");
        typec_evdev_scan_stats_t st;
        int fd = typec_headset_open_evdev_with_ops(sr, NULL, NULL, &st);
        CHECK(fd == -ENOENT, "refuse self uinput reconnect loop");
        CHECK(st.virtual_rejected == 2u, "both self virtual nodes counted as rejected");
        CHECK(typec_headset_open_evdev(sr) == -ENOENT, "public wrapper rejects self uinput");
    }

    /* A2: Virtual event9 + event0 alongside real physical event11 -> skips virtual, opens event11 */
    {
        char sr[PATH_MAX];
        snprintf(sr, sizeof(sr), "%s/a2", root);
        CHECK(create_virtual_event(sr, 9, 9, "dijun-headset-media-key\n", "0006\n", "2717\n", "4904\n", false) == 0,
              "a2 virt event9");
        CHECK(create_virtual_event(sr, 0, 0, "Headset\n", "0006\n", "0001\n", "0001\n", true) == 0,
              "a2 2-hop virt event0");
        CHECK(create_phys_event(sr, 11, 11, "xiaomi-dijun-snd-card Headset Jack\n",
                                "0019\n", "0001\n", "0001\n", "REAL") == 0, "a2 phys event11");
        typec_evdev_scan_stats_t st;
        int fd = typec_headset_open_evdev_with_ops(sr, NULL, NULL, &st);
        CHECK(fd >= 0, "opens physical event11");
        char buf[16] = {0};
        CHECK(read(fd, buf, sizeof(buf) - 1u) == 4 && strcmp(buf, "REAL") == 0, "fd points to physical event11");
        close(fd);
        CHECK(st.virtual_rejected == 2u, "rejected event9 and event0 before opening event11");

        /* A6: 8-thread concurrent reconnect scan under TSan */
        pthread_t th[8];
        struct conc_arg ca[8];
        for (int i = 0; i < 8; i++) {
            ca[i].sr = sr;
            ca[i].fails = 0;
            CHECK(pthread_create(&th[i], NULL, conc_scan_thread, &ca[i]) == 0, "spawn conc scan");
        }
        for (int i = 0; i < 8; i++) {
            pthread_join(th[i], NULL);
            CHECK(ca[i].fails == 0, "8-thread concurrent scan zero failures");
        }
    }

    /* A3: Adversarial names, all 5 virtual VID:PIDs, BUS_VIRTUAL, malformed id, 2-hop virtual, self_sysname */
    {
        static const char *k_bad_names[] = {
            "dijun-headset-media-key",
            "DIJUN-Headset",
            "dijun_headset_proxy",
            "uinput-headset",
            "MyUInputHeadsetJack",
            "madera-headset-bridge",
            "Headset_Bridge",
            "",
        };
        for (size_t i = 0u; i < sizeof(k_bad_names) / sizeof(k_bad_names[0]); i++) {
            char sr[PATH_MAX];
            snprintf(sr, sizeof(sr), "%s/a3n_%zu", root, i);
            CHECK(create_phys_event(sr, 9, 9, k_bad_names[i], "0019", "0001", "0001", "BAD") == 0,
                  "create bad name event");
            typec_evdev_scan_stats_t st;
            CHECK(typec_headset_open_evdev_with_ops(sr, NULL, NULL, &st) == -ENOENT, "reject virtual name");
            CHECK(st.virtual_rejected == 1u, "virtual name rejection counted");
        }

        static const struct { const char *v; const char *p; } k_bad_ids[] = {
            { "2717", "4904" }, /* dijun-headset-media-key */
            { "2717", "D14A" }, /* dijun_touch_wake_bridge */
            { "2717", "5f0d" }, /* dijun-fod-wakeup */
            { "2717", "5B7A" }, /* dijun-backtap-input */
            { "18d1", "4e45" }, /* dijun_anco_touch_240hz */
        };
        for (size_t i = 0u; i < sizeof(k_bad_ids) / sizeof(k_bad_ids[0]); i++) {
            char sr[PATH_MAX];
            snprintf(sr, sizeof(sr), "%s/a3id_%zu", root, i);
            CHECK(create_phys_event(sr, 9, 9, "Headset", "0019", k_bad_ids[i].v, k_bad_ids[i].p, "BAD") == 0,
                  "create bad vid:pid");
            typec_evdev_scan_stats_t st;
            CHECK(typec_headset_open_evdev_with_ops(sr, NULL, NULL, &st) == -ENOENT, "reject virtual vid:pid");
            CHECK(st.last_reason == TYPEC_EVDEV_REJ_VIRTUAL_VID_PID, "reason == VIRTUAL_VID_PID");
        }

        /* BUS_VIRTUAL via sysfs id/bustype */
        char sr[PATH_MAX];
        snprintf(sr, sizeof(sr), "%s/a3bus", root);
        CHECK(create_phys_event(sr, 9, 9, "madera Headset", "0006", "0001", "0001", "BAD") == 0, "bus virt");
        typec_evdev_scan_stats_t st;
        CHECK(typec_headset_open_evdev_with_ops(sr, NULL, NULL, &st) == -ENOENT, "reject BUS_VIRTUAL sysfs");
        CHECK(st.last_reason == TYPEC_EVDEV_REJ_BUS_VIRTUAL, "reason == BUS_VIRTUAL");

        /* Malformed & overflow sysfs id/bustype -> Fail-Closed */
        snprintf(sr, sizeof(sr), "%s/a3mal", root);
        CHECK(create_phys_event(sr, 9, 9, "madera Headset", "ZZZZ", "0001", "0001", "BAD") == 0, "mal id");
        CHECK(typec_headset_open_evdev_with_ops(sr, NULL, NULL, &st) == -ENOENT, "reject malformed bustype");
        CHECK(st.probe_failed == 1u, "probe_failed incremented on malformed id");

        snprintf(sr, sizeof(sr), "%s/a3ovf", root);
        CHECK(create_phys_event(sr, 9, 9, "madera Headset", "10000", "0001", "0001", "BAD") == 0, "ovf id");
        CHECK(typec_headset_open_evdev_with_ops(sr, NULL, NULL, &st) == -ENOENT, "reject overflow bustype");
        CHECK(st.probe_failed == 1u, "probe_failed incremented on overflow id");

        /* self_sysname match */
        snprintf(sr, sizeof(sr), "%s/a3self", root);
        CHECK(create_phys_event(sr, 9, 14, "Headset", "0019", "0001", "0001", "SELF") == 0, "self sysname");
        CHECK(typec_headset_open_evdev_with_ops(sr, "input14", NULL, &st) == -ENOENT, "reject self_sysname");
        CHECK(st.last_reason == TYPEC_EVDEV_REJ_SELF_SYSNAME, "reason == SELF_SYSNAME");

        /* 2-hop virtual path disguised with physical name & physical id */
        snprintf(sr, sizeof(sr), "%s/a3_2hop", root);
        CHECK(create_virtual_event(sr, 9, 19, "Headset Jack", "0019", "0001", "0001", true) == 0, "2hop virt");
        CHECK(typec_headset_open_evdev_with_ops(sr, NULL, NULL, &st) == -ENOENT, "reject 2-hop virtual");
        CHECK(st.last_reason == TYPEC_EVDEV_REJ_SYSFS_VIRTUAL, "reason == SYSFS_VIRTUAL");

        /* Non-segment substring "my_uinput_host" in physical path must NOT false-positive */
        CHECK(!typec_path_is_virtual_input_sysfs("../../devices/platform/my_uinput_host/input9/event9"),
              "substring my_uinput_host is NOT segment uinput");
        CHECK(typec_path_is_virtual_input_sysfs("../../devices/platform/uinput/input9/event9"),
              "exact segment uinput IS virtual");
        CHECK(typec_path_is_virtual_input_sysfs("../../devices/virtual/misc/uinput"),
              "misc/uinput IS virtual");
    }

    /* A4: Injected ioctl (EVIOCGID / EVIOCGNAME) & readlink truncation / EACCES / TOCTOU */
    {
        char sr[PATH_MAX];
        snprintf(sr, sizeof(sr), "%s/a4", root);
        CHECK(create_phys_event(sr, 9, 9, "madera Headset", "0019", "0001", "0001", "PHYS") == 0, "a4 phys");
        typec_evdev_scan_stats_t st;

        /* Truncation on hop 1, 2, 3 -> Fail-Closed */
        for (int hop = 1; hop <= 5; hop++) {
            struct mock_ev_cfg mc = { 0, { 0x19, 1, 1, 1 }, 0, "madera Headset", hop };
            typec_evdev_probe_ops_t ops = { mock_get_id, mock_get_name, mock_readlink, &mc };
            CHECK(typec_headset_open_evdev_with_ops(sr, NULL, &ops, &st) == -ENOENT,
                  "readlink truncation/eacces/no-devices Fail-Closed");
            CHECK(st.probe_failed == 1u, "probe_failed == 1");
        }
        /* Hop 6: exact uinput segment -> SYSFS_VIRTUAL */
        {
            struct mock_ev_cfg mc = { 0, { 0x19, 1, 1, 1 }, 0, "madera Headset", 6 };
            typec_evdev_probe_ops_t ops = { mock_get_id, mock_get_name, mock_readlink, &mc };
            CHECK(typec_headset_open_evdev_with_ops(sr, NULL, &ops, &st) == -ENOENT, "uinput segment rejected");
            CHECK(st.last_reason == TYPEC_EVDEV_REJ_SYSFS_VIRTUAL, "uinput segment reason");
        }
        /* ioctl EVIOCGID failure */
        {
            struct mock_ev_cfg mc = { -1, { 0, 0, 0, 0 }, 0, "madera Headset", 0 };
            typec_evdev_probe_ops_t ops = { mock_get_id, mock_get_name, NULL, &mc };
            CHECK(typec_headset_open_evdev_with_ops(sr, NULL, &ops, &st) == -ENOENT, "ioctl id fail rejected");
            CHECK(st.last_reason == TYPEC_EVDEV_REJ_IOCTL_ID, "reason == IOCTL_ID");
        }
        /* ioctl EVIOCGID BUS_VIRTUAL */
        {
            struct mock_ev_cfg mc = { 0, { BUS_VIRTUAL, 1, 1, 1 }, 0, "madera Headset", 0 };
            typec_evdev_probe_ops_t ops = { mock_get_id, mock_get_name, NULL, &mc };
            CHECK(typec_headset_open_evdev_with_ops(sr, NULL, &ops, &st) == -ENOENT, "ioctl BUS_VIRTUAL rejected");
            CHECK(st.last_reason == TYPEC_EVDEV_REJ_BUS_VIRTUAL, "reason == BUS_VIRTUAL");
        }
        /* ioctl EVIOCGID self VID:PID 0x2717:0x4904 */
        {
            struct mock_ev_cfg mc = { 0, { 0x19, 0x2717, 0x4904, 1 }, 0, "madera Headset", 0 };
            typec_evdev_probe_ops_t ops = { mock_get_id, mock_get_name, NULL, &mc };
            CHECK(typec_headset_open_evdev_with_ops(sr, NULL, &ops, &st) == -ENOENT, "ioctl self VID:PID rejected");
            CHECK(st.last_reason == TYPEC_EVDEV_REJ_VIRTUAL_VID_PID, "reason == VIRTUAL_VID_PID");
        }
        /* TOCTOU: sysfs says "madera Headset" but EVIOCGNAME returns "dijun-headset-media-key" */
        {
            struct mock_ev_cfg mc = { 0, { 0x19, 1, 1, 1 }, 0, "dijun-headset-media-key", 0 };
            typec_evdev_probe_ops_t ops = { mock_get_id, mock_get_name, NULL, &mc };
            CHECK(typec_headset_open_evdev_with_ops(sr, NULL, &ops, &st) == -ENOENT, "TOCTOU virtual name rejected");
            CHECK(st.last_reason == TYPEC_EVDEV_REJ_VIRTUAL_NAME, "reason == VIRTUAL_NAME");
        }
        /* TOCTOU: EVIOCGNAME returns non-headset "Power Button" */
        {
            struct mock_ev_cfg mc = { 0, { 0x19, 1, 1, 1 }, 0, "Power Button", 0 };
            typec_evdev_probe_ops_t ops = { mock_get_id, mock_get_name, NULL, &mc };
            CHECK(typec_headset_open_evdev_with_ops(sr, NULL, &ops, &st) == -ENOENT, "TOCTOU non-headset rejected");
            CHECK(st.last_reason == TYPEC_EVDEV_REJ_NAME_MISMATCH, "reason == NAME_MISMATCH");
        }
        /* Valid physical device accepted + KEY_MEDIA(226)->KEY_PLAYPAUSE(164), no loop on 164 */
        {
            struct mock_ev_cfg mc = { 0, { 0x19, 1, 1, 1 }, 0, "madera Headset", 0 };
            typec_evdev_probe_ops_t ops = { mock_get_id, mock_get_name, NULL, &mc };
            int fd = typec_headset_open_evdev_with_ops(sr, NULL, &ops, &st);
            CHECK(fd >= 0 && st.last_reason == TYPEC_EVDEV_ACCEPT, "valid physical evdev accepted");
            close(fd);

            char ui_p[PATH_MAX];
            snprintf(ui_p, sizeof(ui_p), "%s/fake_uinput", root);
            CHECK(write_file_str(ui_p, "") == 0, "create fake uinput reg");
            setenv("DIJUN_UINPUT_PATH", ui_p, 1);
            int ufd = typec_headset_open_uinput(sr);
            CHECK(ufd >= 0, "open fake uinput");
            CHECK(typec_headset_process_input_event(ufd, EV_KEY, 226u, 1) == 1, "KEY_MEDIA forwarded");
            CHECK(typec_headset_process_input_event(ufd, EV_KEY, 164u, 1) == 0, "KEY_PLAYPAUSE not looped");
            typec_headset_close_uinput(ufd);
            unsetenv("DIJUN_UINPUT_PATH");
        }
    }

    /* A5: O_NOFOLLOW symlink rejection + DIJUN_HEADSET_EVDEV_PATH filtering */
    {
        char sr[1536], dev_ev9[PATH_MAX], real_f[PATH_MAX];
        snprintf(sr, sizeof(sr), "%s/a5", root);
        CHECK(create_phys_event(sr, 9, 9, "Headset", "0019", "0001", "0001", "X") == 0, "a5 base");
        snprintf(dev_ev9, sizeof(dev_ev9), "%s/dev/input/event9", sr);
        snprintf(real_f, sizeof(real_f), "%s/real_target", root);
        CHECK(write_file_str(real_f, "SYM") == 0, "real target");
        CHECK(unlink(dev_ev9) == 0 && symlink(real_f, dev_ev9) == 0, "replace event9 with symlink");
        CHECK(typec_headset_open_evdev(sr) == -ENOENT, "O_NOFOLLOW rejects symlink /dev/input/event9");

        setenv("DIJUN_HEADSET_EVDEV_PATH", dev_ev9, 1);
        CHECK(typec_headset_open_evdev(sr) == -ELOOP, "env symlink rejected with -ELOOP");

        char dotdot_p[PATH_MAX];
        snprintf(dotdot_p, sizeof(dotdot_p), "%s/dev/../real_target", sr);
        setenv("DIJUN_HEADSET_EVDEV_PATH", dotdot_p, 1);
        CHECK(typec_headset_open_evdev(sr) == -EPERM, "env dotdot path rejected with -EPERM");

        /* Env pointing to virtual event12 under sysroot */
        CHECK(create_virtual_event(sr, 12, 12, "dijun-headset-media-key", "0006", "2717", "4904", false) == 0,
              "a5 virt event12");
        char dev_ev12[PATH_MAX];
        snprintf(dev_ev12, sizeof(dev_ev12), "%s/dev/input/event12", sr);
        setenv("DIJUN_HEADSET_EVDEV_PATH", dev_ev12, 1);
        CHECK(typec_headset_open_evdev(sr) == -EPERM, "env virtual event12 rejected with -EPERM");

        /* Env pointing to valid physical event7 */
        CHECK(create_phys_event(sr, 7, 7, "Headset", "0019", "0001", "0001", "OK") == 0, "a5 phys event7");
        char dev_ev7[PATH_MAX];
        snprintf(dev_ev7, sizeof(dev_ev7), "%s/dev/input/event7", sr);
        setenv("DIJUN_HEADSET_EVDEV_PATH", dev_ev7, 1);
        int fd = typec_headset_open_evdev(sr);
        CHECK(fd >= 0, "env physical event7 accepted");
        close(fd);

        setenv("DIJUN_HEADSET_EVDEV_PATH", "NONE", 1);
        CHECK(typec_headset_open_evdev(sr) == -ENOENT, "env NONE returns -ENOENT");
        unsetenv("DIJUN_HEADSET_EVDEV_PATH");
    }

    /* A7: Review adversarial regressions (signed hex, id symlink Fail-Closed, env self_sysname without sysfs, relative virtual & fake_devices) */
    {
        uint16_t hv = 0x1234u;
        CHECK(typec_parse_hex_u16("-0\n", &hv) == -1 && hv == 0x1234u, "a7 reject -0 hex");
        CHECK(typec_parse_hex_u16("+0006\n", &hv) == -1, "a7 reject +0006 hex");
        CHECK(typec_parse_hex_u16("-0x0\n", &hv) == -1, "a7 reject -0x0 hex");
        CHECK(typec_parse_hex_u16("0019\n", &hv) == 0 && hv == 0x0019u, "a7 accept 0019 hex");

        CHECK(typec_path_is_virtual_input_sysfs("virtual/input/input14/event14"), "a7 relative virtual/input rejected");
        CHECK(typec_path_is_virtual_input_sysfs("devices/virtual/input"), "a7 bare devices/virtual/input rejected");
        CHECK(!typec_path_has_segment("../../fake_devices/platform/input1/event1", "devices"), "a7 fake_devices segment rejected");

        /* Env path matching self_sysname MUST be rejected even when /sys/class/input/event14 is absent */
        char sr7[1536], devd[PATH_MAX], dev14[PATH_MAX];
        int n7 = snprintf(sr7, sizeof(sr7), "%s/a7", root);
        CHECK(n7 > 0 && (size_t)n7 < sizeof(sr7), "a7 sr7 path");
        n7 = snprintf(devd, sizeof(devd), "%s/dev/input", sr7);
        CHECK(n7 > 0 && (size_t)n7 < sizeof(devd) && mkdir_p(devd) == 0, "a7 mkdir dev/input");
        n7 = snprintf(dev14, sizeof(dev14), "%s/event14", devd);
        CHECK(n7 > 0 && (size_t)n7 < sizeof(dev14) && write_file_str(dev14, "V") == 0, "a7 dev14");
        typec_evdev_scan_stats_t st7;
        setenv("DIJUN_HEADSET_EVDEV_PATH", dev14, 1);
        CHECK(typec_headset_open_evdev_with_ops(sr7, "event14", NULL, &st7) == -EPERM,
              "a7 env self_sysname rejected without sysfs");
        CHECK(st7.last_reason == TYPEC_EVDEV_REJ_SELF_SYSNAME && st7.virtual_rejected == 1u,
              "a7 env self_sysname reason recorded");
        unsetenv("DIJUN_HEADSET_EVDEV_PATH");

        /* Symlinked id/bustype (ELOOP) must Fail-Closed as SYSFS_ID_PROBE, not be skipped as absent */
        CHECK(create_phys_event(sr7, 6, 6, "Headset", "0019", "0001", "0001", "P") == 0, "a7 phys event6");
        char bus_p[PATH_MAX], decoy_p[PATH_MAX];
        n7 = snprintf(decoy_p, sizeof(decoy_p), "%s/decoy_bus", sr7);
        CHECK(n7 > 0 && (size_t)n7 < sizeof(decoy_p) && write_file_str(decoy_p, "0019\n") == 0, "a7 decoy bus");
        n7 = snprintf(bus_p, sizeof(bus_p), "%s/sys/class/input/event6/device/id/bustype", sr7);
        CHECK(n7 > 0 && (size_t)n7 < sizeof(bus_p), "a7 bus path");
        CHECK(unlink(bus_p) == 0 && symlink(decoy_p, bus_p) == 0, "a7 symlink bustype");
        CHECK(typec_headset_open_evdev_with_ops(sr7, NULL, NULL, &st7) == -ENOENT, "a7 symlink bustype rejected");
        CHECK(st7.last_reason == TYPEC_EVDEV_REJ_SYSFS_ID_PROBE && st7.probe_failed >= 1u,
              "a7 symlink bustype recorded probe_failed");

        /* Fake 'fake_devices/' symlink target must be rejected Fail-Closed by typec_probe_sysfs_evdev_kind */
        char fd_link[PATH_MAX], fd_dir[PATH_MAX];
        n7 = snprintf(fd_dir, sizeof(fd_dir), "%s/sys/class/input", sr7);
        CHECK(n7 > 0 && (size_t)n7 < sizeof(fd_dir) && mkdir_p(fd_dir) == 0, "a7 mkdir input");
        n7 = snprintf(fd_link, sizeof(fd_link), "%s/event15", fd_dir);
        CHECK(n7 > 0 && (size_t)n7 < sizeof(fd_link) &&
              symlink("../../fake_devices/platform/input15/event15", fd_link) == 0, "a7 fake_devices symlink");
        CHECK(typec_probe_sysfs_evdev_kind(sr7, "event15", NULL, NULL) == -1,
              "a7 fake_devices target returns -1 (Fail-Closed)");
    }

    remove_tree_bounded(root, 0);
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0;
    CHECK(fd_delta == 0, "zero fd leak");
    printf("ALL PASS [test_fix_r3_typec_audio_router_evdev]: checks=%d fd_delta=%d\n",
           g_checks, fd_delta);
    return 0;
}
