/* SPDX-License-Identifier: Apache-2.0
 * test_r8r9_lane_f_typec_routing_conf.c - 3-mode (O2 / ASan+UBSan+LSan / TSan) regression suite
 * for R8-r9 Lane F4 safe parsing of typec_audio_routing.conf (O_NOFOLLOW + S_ISREG + strict
 * whitelist + Fail-Closed fallback to hardcoded defaults).
 */
#define _GNU_SOURCE
#include "dijun_sidecar_bridge.h"
#define DIJUN_TYPEC_AUDIO_LIB
#include "../src/typec_audio/dijun_typec_audio_router.c"

#include <dirent.h>
#include <pthread.h>
#include <sys/stat.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *e = NULL;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt - 1;
}

static void mk_dir_p(const char *path) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void rm_rf_safe(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *d = opendir(path);
    if (!d) {
        (void)rmdir(path);
        return;
    }
    struct dirent *e = NULL;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", path, e->d_name);
        rm_rf_safe(child);
    }
    closedir(d);
    (void)rmdir(path);
}

static void write_bytes(const char *path, const void *data, size_t len) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = '\0';
        mk_dir_p(dir);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(fd >= 0, "open %s failed errno=%d", path, errno);
    if (fd >= 0) {
        ssize_t w = write(fd, data, len);
        CHECK(w == (ssize_t)len, "short write %s", path);
        close(fd);
    }
}

static void write_str(const char *path, const char *s) {
    write_bytes(path, s, strlen(s));
}

static const char *k_stock_conf =
    "# SPDX-License-Identifier: Apache-2.0\n"
    "[device]\n"
    "platform=dijun_xring_o1\n"
    "analog_switch_dt=fsa4480@42\n"
    "analog_switch_compat=xring,hl5281-i2c\n"
    "analog_switch_sysfs=/sys/bus/i2c/devices/*/audio_sw_switch_mode\n"
    "audio_bridge_sock=/dev/unix/socket/dijun/audio.v1\n"
    "\n"
    "[priority]\n"
    "1=usb_headset_digital\n"
    "2=wired_headset_analog_4pole\n"
    "3=wired_headphone_analog_3pole\n"
    "4=speaker_builtin\n"
    "\n"
    "[route_map]\n"
    "usb_headset_digital.out_id=5\n"
    "usb_headset_digital.in_id=104\n"
    "usb_headset_digital.xml_out=playback primary usb headset\n"
    "usb_headset_digital.xml_in=record primary usb headset mic\n"
    "wired_headset_analog_4pole.out_id=3\n"
    "wired_headset_analog_4pole.in_id=103\n"
    "wired_headset_analog_4pole.xml_out=playback primary wired headset\n"
    "wired_headset_analog_4pole.xml_in=record primary wired headset mic\n"
    "wired_headphone_analog_3pole.out_id=4\n"
    "wired_headphone_analog_3pole.in_id=101\n"
    "wired_headphone_analog_3pole.xml_out=playback primary wired headphone\n"
    "wired_headphone_analog_3pole.xml_in=record primary handset mic\n"
    "speaker_builtin.out_id=1\n"
    "speaker_builtin.in_id=101\n"
    "speaker_builtin.xml_out=playback primary speaker\n"
    "speaker_builtin.xml_in=record primary handset mic\n";

struct LoadArg {
    const char *root;
    int fails;
};

static void *load_worker(void *arg) {
    struct LoadArg *a = (struct LoadArg *)arg;
    for (int i = 0; i < 64; ++i) {
        struct typec_audio_routing_config c;
        if (typec_audio_load_routing_config(a->root, &c) != 0 ||
            c.loaded_from != 1 || c.rejected_fields != 0 || c.valid_fields != 25u) {
            a->fails++;
        }
    }
    return NULL;
}

int main(void) {
    int fd_before = count_open_fds();
    const char *tbase = getenv("DIJUN_TEST_TMPDIR");
    if (!tbase || !tbase[0]) tbase = getenv("TMPDIR");
    if (!tbase || !tbase[0]) {
        fprintf(stderr, "TMPDIR must be set\n");
        return 2;
    }
    char root[PATH_MAX];
    snprintf(root, sizeof(root), "%s/tc_rconf_%ld", tbase, (long)getpid());
    rm_rf_safe(root);
    mk_dir_p(root);

    char data_p[PATH_MAX], vnd_p[PATH_MAX], aux_p[PATH_MAX];
    snprintf(data_p, sizeof(data_p), "%s%s", root, DIJUN_TYPEC_ROUTING_CONF_DATA_REL);
    snprintf(vnd_p, sizeof(vnd_p), "%s%s", root, DIJUN_TYPEC_ROUTING_CONF_VENDOR_REL);

    /* 1. Missing both -> defaults */
    struct typec_audio_routing_config cfg;
    CHECK(typec_audio_load_routing_config(root, &cfg) == 0, "missing returns 0");
    CHECK(cfg.loaded_from == 0 && cfg.valid_fields == 0 && cfg.rejected_fields == 0, "defaults stats");
    CHECK(cfg.out_id[TYPEC_SLOT_USB_DIGITAL] == 5u && cfg.in_id[TYPEC_SLOT_USB_DIGITAL] == 104u, "usb defaults");
    CHECK(strcmp(cfg.audio_bridge_sock, DIJUN_DEFAULT_AUDIO_SOCK) == 0, "default sock");

    /* 2. Vendor fallback & exact stock 25-field parse */
    write_str(vnd_p, k_stock_conf);
    CHECK(typec_audio_load_routing_config(root, &cfg) == 0, "vendor load ok");
    CHECK(cfg.loaded_from == 2 && cfg.valid_fields == 25u && cfg.rejected_fields == 0u,
          "stock conf valid=%u rej=%u src=%d", cfg.valid_fields, cfg.rejected_fields, cfg.loaded_from);

    /* 3. Data overrides vendor & priority swap (4-pole wins over USB) */
    write_str(data_p,
              "[device]\n"
              "audio_bridge_sock=/dev/unix/socket/dijun/audio.v2\n"
              "analog_switch_sysfs=/sys/bus/i2c/devices/3-0042/audio_sw_switch_mode\n"
              "[priority]\n"
              "1=wired_headset_analog_4pole\n"
              "2=usb_headset_digital\n"
              "3=wired_headphone_analog_3pole\n"
              "4=speaker_builtin\n"
              "[route_map]\n"
              "speaker_builtin.out_id=2\n"
              "speaker_builtin.in_id=102\n");
    CHECK(typec_audio_load_routing_config(root, &cfg) == 0, "data load ok");
    CHECK(cfg.loaded_from == 1 && cfg.has_sock_override && cfg.has_exact_i2c_dev, "data flags");
    CHECK(strcmp(cfg.audio_bridge_sock, "/dev/unix/socket/dijun/audio.v2") == 0, "custom sock");
    CHECK(strcmp(cfg.analog_switch_i2c_dev, "3-0042") == 0, "exact i2c dev");
    CHECK(cfg.priority[0] == TYPEC_SLOT_ANALOG_4POLE && cfg.priority[1] == TYPEC_SLOT_USB_DIGITAL, "swapped prio");
    CHECK(cfg.out_id[TYPEC_SLOT_SPEAKER] == 2u && cfg.in_id[TYPEC_SLOT_SPEAKER] == 102u, "custom route ids");

    /* Probe prefers exact 3-0042 over 1-0042 (analog only first, since Type-C shares pins with USB
     * and sync_typec_analog_accessory intentionally switches FSA4480 back to USB_MODE when USB exists). */
    snprintf(aux_p, sizeof(aux_p), "%s/sys/bus/i2c/devices/1-0042/audio_sw_switch_mode", root);
    write_str(aux_p, "1\n");
    snprintf(aux_p, sizeof(aux_p), "%s/sys/bus/i2c/devices/3-0042/audio_sw_switch_mode", root);
    write_str(aux_p, "3\n");
    struct typec_audio_probe_result pr;
    CHECK(typec_audio_probe(root, &pr) == 0, "probe analog ok");
    CHECK(strstr(pr.fsa_sysfs_path, "3-0042/audio_sw_switch_mode") != NULL, "exact i2c chosen: %s", pr.fsa_sysfs_path);
    CHECK(pr.selected_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADSET, "exact 3-0042 headset: %u", pr.selected_out_route);

    /* 3b. Watch-mode hot-reload of analog_switch_sysfs invalidates cached_hw even when need_hw_i2c=false */
    write_str(data_p, "[device]\nanalog_switch_sysfs=/sys/bus/i2c/devices/1-0042/audio_sw_switch_mode\n");
    CHECK(typec_audio_probe(root, &pr) == 0, "probe 1-0042 ok");
    CHECK(pr.fsa_switch_mode == 1, "initial 1-0042 mode=1, got=%d", pr.fsa_switch_mode);
    struct typec_router_watch_state ws;
    typec_router_watch_init(&ws, root, &pr, 1000ull, 1ull);
    write_str(data_p, "[device]\nanalog_switch_sysfs=/sys/bus/i2c/devices/3-0042/audio_sw_switch_mode\n");
    struct typec_audio_probe_result cur;
    (void)typec_router_watch_step_probe(&ws, root, NULL, 0u, 1010ull, true, false, &cur);
    CHECK(cur.fsa_switch_mode == 3 && strstr(cur.fsa_sysfs_path, "3-0042/audio_sw_switch_mode") != NULL,
          "hot-reload re-probed 3-0042: mode=%d path=%s", cur.fsa_switch_mode, cur.fsa_sysfs_path);
    CHECK(ws.cached_hw.fsa_switch_mode == 3, "cached_hw updated to mode=3");
    /* Restore swapped priority config before testing dual h2w + USB priority */
    write_str(data_p,
              "[device]\n"
              "audio_bridge_sock=/dev/unix/socket/dijun/audio.v2\n"
              "analog_switch_sysfs=/sys/bus/i2c/devices/3-0042/audio_sw_switch_mode\n"
              "[priority]\n"
              "1=wired_headset_analog_4pole\n"
              "2=usb_headset_digital\n"
              "3=wired_headphone_analog_3pole\n"
              "4=speaker_builtin\n"
              "[route_map]\n"
              "speaker_builtin.out_id=2\n"
              "speaker_builtin.in_id=102\n");

    /* With both independent h2w 4-pole headset and USB DAC present, swapped priority picks 4-pole over USB */
    snprintf(aux_p, sizeof(aux_p), "%s/sys/class/switch/h2w/state", root);
    write_str(aux_p, "1\n");
    snprintf(aux_p, sizeof(aux_p), "%s/proc/asound/cards", root);
    write_str(aux_p, " 1 [DAC ]: USB-Audio - Test DAC\n");
    snprintf(aux_p, sizeof(aux_p), "%s/proc/asound/card1/usbid", root);
    write_str(aux_p, "1234:5678\n");
    CHECK(typec_audio_probe(root, &pr) == 0, "probe dual ok");
    CHECK(pr.selected_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADSET, "4pole won over usb: %u", pr.selected_out_route);

    /* 4. Hostile values rejected; valid sibling preserved */
    write_str(data_p,
              "[evil]\n"
              "cmd=sh -c id\n"
              "[device]\n"
              "audio_bridge_sock=/var/run/evil.sock\n"
              "audio_bridge_sock=/dev/unix/socket/dijun/../evil\n"
              "audio_bridge_sock=/dev/unix/socket/dijun/a;rm\n"
              "audio_bridge_sock=/dev/unix/socket/dijun/sub/x\n"
              "analog_switch_sysfs=/etc/passwd\n"
              "analog_switch_sysfs=/sys/bus/i2c/devices/../evil/audio_sw_switch_mode\n"
              "analog_switch_sysfs=/sys/bus/i2c/devices/3-0042;id/audio_sw_switch_mode\n"
              "unknown_key=1\n"
              "platform=ok_plat\n"
              "[priority]\n"
              "1=usb_headset_digital\n"
              "2=usb_headset_digital\n"
              "3=wired_headphone_analog_3pole\n"
              "4=speaker_builtin\n"
              "[route_map]\n"
              "usb_headset_digital.out_id=6\n"
              "usb_headset_digital.out_id=7\n"
              "usb_headset_digital.out_id=999\n"
              "usb_headset_digital.in_id=105\n"
              "usb_headset_digital.in_id=0\n"
              "usb_headset_digital.xml_out=bad;cmd\n"
              "no_equals_line\n");
    CHECK(typec_audio_load_routing_config(root, &cfg) == 0, "hostile values parsed safely");
    CHECK(!cfg.has_sock_override && strcmp(cfg.audio_bridge_sock, DIJUN_DEFAULT_AUDIO_SOCK) == 0, "sock rejected");
    CHECK(!cfg.has_exact_i2c_dev, "i2c rejected");
    CHECK(cfg.priority[0] == TYPEC_SLOT_USB_DIGITAL && cfg.priority[1] == TYPEC_SLOT_ANALOG_4POLE, "dup prio -> default");
    CHECK(cfg.out_id[TYPEC_SLOT_USB_DIGITAL] == 5u && cfg.in_id[TYPEC_SLOT_USB_DIGITAL] == 104u, "bad ids -> default");
    CHECK(cfg.rejected_fields >= 16u, "rejected_fields=%u", cfg.rejected_fields);

    /* Partial priority (only 2 ranks) -> Fail-Closed default */
    write_str(data_p, "[priority]\n1=speaker_builtin\n2=usb_headset_digital\n");
    CHECK(typec_audio_load_routing_config(root, &cfg) == 0, "partial prio parsed");
    CHECK(cfg.priority[0] == TYPEC_SLOT_USB_DIGITAL && cfg.rejected_fields >= 1u, "partial prio -> default");

    /* speaker_builtin promoted above rank 4 -> Fail-Closed default (speaker is strictly fallback) */
    write_str(data_p,
              "[priority]\n"
              "1=speaker_builtin\n"
              "2=usb_headset_digital\n"
              "3=wired_headset_analog_4pole\n"
              "4=wired_headphone_analog_3pole\n");
    CHECK(typec_audio_load_routing_config(root, &cfg) == 0, "speaker-first prio parsed");
    CHECK(cfg.priority[0] == TYPEC_SLOT_USB_DIGITAL && cfg.priority[3] == TYPEC_SLOT_SPEAKER &&
          cfg.rejected_fields >= 1u, "speaker-first prio -> default, p0=%u rej=%u",
          cfg.priority[0], cfg.rejected_fields);

    /* 5. Symlink / FIFO / dir / oversize / NUL byte -> Fail-Closed to defaults (NO fallback to vendor!) */
    snprintf(aux_p, sizeof(aux_p), "%s/target.conf", root);
    write_str(aux_p, k_stock_conf);
    (void)unlink(data_p);
    CHECK(symlink(aux_p, data_p) == 0, "symlink");
    CHECK(typec_audio_load_routing_config(root, &cfg) < 0 && cfg.loaded_from == 0, "symlink rejected");
    (void)unlink(data_p);

    CHECK(mkfifo(data_p, 0644) == 0, "mkfifo");
    CHECK(typec_audio_load_routing_config(root, &cfg) < 0 && cfg.loaded_from == 0, "fifo rejected");
    (void)unlink(data_p);

    CHECK(mkdir(data_p, 0755) == 0, "mkdir");
    CHECK(typec_audio_load_routing_config(root, &cfg) < 0 && cfg.loaded_from == 0, "dir rejected");
    (void)rmdir(data_p);

    char big[DIJUN_TYPEC_ROUTING_CONF_MAX_BYTES + 16u];
    memset(big, '#', sizeof(big));
    write_bytes(data_p, big, DIJUN_TYPEC_ROUTING_CONF_MAX_BYTES + 1u);
    CHECK(typec_audio_load_routing_config(root, &cfg) == -EFBIG && cfg.loaded_from == 0, "oversize rejected");

    const char nul_buf[] = "[device]\0platform=x\n";
    write_bytes(data_p, nul_buf, sizeof(nul_buf) - 1u);
    CHECK(typec_audio_load_routing_config(root, &cfg) < 0 && cfg.loaded_from == 0, "nul rejected");

    /* 6. Concurrent TSan load stress */
    write_str(data_p, k_stock_conf);
    struct LoadArg a1 = { root, 0 }, a2 = { root, 0 };
    pthread_t t1, t2;
    CHECK(pthread_create(&t1, NULL, load_worker, &a1) == 0, "t1");
    CHECK(pthread_create(&t2, NULL, load_worker, &a2) == 0, "t2");
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    CHECK(a1.fails == 0 && a2.fails == 0, "concurrent load fails=%d/%d", a1.fails, a2.fails);

    rm_rf_safe(root);
    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "fd leak before=%d after=%d", fd_before, fd_after);
    printf("TEST_R8R9_LANE_F_TYPEC_ROUTING_CONF=%s PASS=%d FAIL=%d fd_delta=%d\n",
           g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return g_fail == 0 ? 0 : 1;
}
