/* SPDX-License-Identifier: Apache-2.0
 * dijun_typec_audio_router.c - + Type-C Wired Headset (fsa4480/hl5281 Analog +
 * CTIA/OMTP detection + non-exclusive event9 KEY_MEDIA(226)->uinput KEY_PLAYPAUSE(164) forwarding +
 * 30ms zero-pop pre-route mute handshake), External USB Audio Class DAC/ADC Bit-Perfect capability
 * probe, 6-field HDF Audio PNP state publisher, and DisplayPort DP-1 (MI2S0) Auto-Probe, Policy
 * Arbitration & HPD Debounce Switcher for dijun_sidecar_bridge.
 *
 * Hard Invariants:
 *   - BUG-USB-2A: Publishes complete PnP state (output + input has_mic + card_idx) consumed by
 *     libhdi_audio_pnp_server.z.so to emit .115 6-field semicolon strings for analog (3/4) & USB (22).
 *   - BUG-USB-2B: STRICTLY ZERO writes to /sys/class/typec/port0/data_role and ZERO vbus=1 early-return,
 *     preserving PD-powered Type-C hubs and 2-in-1 charge+listen adapters alongside wired hdc & 80% bypass.
 *   - BUG-USB-2C: Probes USB capture (pcmC<N>D0c / pcm0c / stream0 "Capture:") -> DIJUN_AUDIO_ROUTE_USB_MIC(104)
 *     and analog 4-pole headset -> DIJUN_AUDIO_ROUTE_HEADSET_MIC(103).
 *   - BUG-USB-2D: Non-exclusive open of /dev/input/event9 ("Headset", ZERO EVIOCGRAB) in blocking poll(-1),
 *     translating KEY_MEDIA(226) -> KEY_PLAYPAUSE(164) via /dev/uinput while leaving Vol+/Vol- direct.
 *   - Pure POSIX/C11, zero abort(), zero fchmod(), zero emutls, PAC+BTI clean.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/input.h>
#ifdef __OHOS__
#ifndef AF_NETLINK
#define AF_NETLINK 16
#endif
#ifndef NETLINK_KOBJECT_UEVENT
#define NETLINK_KOBJECT_UEVENT 15
#endif
struct sockaddr_nl {
    sa_family_t nl_family;
    unsigned short nl_pad;
    uint32_t nl_pid;
    uint32_t nl_groups;
};
_Static_assert(sizeof(struct sockaddr_nl) == 12u, "Linux sockaddr_nl ABI must be 12 bytes");
#else
#include <linux/netlink.h>
#endif
#include <linux/uinput.h>
#include <sys/inotify.h>
#endif

#ifndef DIJUN_SIDECAR_PROTOCOL_H
#define DIJUN_SC_MAGIC                  0x444A5343u /* "DJSC" */
#define DIJUN_SC_VERSION                0x0001u
#define DIJUN_SUBSYS_AUDIO              4u
#define DIJUN_MSG_REQ                   1u
#define DIJUN_MSG_RESP                  2u
#define DIJUN_AUDIO_OP_STATUS           0x0001u
#define DIJUN_AUDIO_OP_SET_ROUTE        0x0020u
#define DIJUN_AUDIO_OP_PRE_ROUTE_MUTE   0x0042u
#define DIJUN_AUDIO_MODE_IN_CALL        2u
#endif
#define DIJUN_DEFAULT_AUDIO_SOCK        "/dev/unix/socket/dijun/audio.v1"

#define DIJUN_DP_AUDIO_STATE_REL        "/data/vendor/dijun/dp_audio.state"
#define DIJUN_DP_AUDIO_STATE_FB_REL     "/data/vendor/dijun/dp_audio.state.fallback"
#define DIJUN_DP_AUDIO_POLICY_REL       "/data/vendor/dijun/dp_audio_policy.conf"
#define DIJUN_TYPEC_ROUTING_CONF_DATA_REL   "/data/vendor/dijun/typec_audio_routing.conf"
#define DIJUN_TYPEC_ROUTING_CONF_VENDOR_REL "/vendor/etc/dijun/typec_audio_routing.conf"
#define DIJUN_TYPEC_ROUTING_CONF_MAX_BYTES  4096u
#define DIJUN_TYPEC_AUDIO_SOCK_PREFIX       "/dev/unix/socket/dijun/"
#define DIJUN_TYPEC_I2C_SYSFS_PREFIX        "/sys/bus/i2c/devices/"
#define DIJUN_TYPEC_I2C_SYSFS_SUFFIX        "/audio_sw_switch_mode"
#define DIJUN_AUDIO_PNP_STATE_REL       "/data/vendor/dijun/audio_pnp.state"
#define DIJUN_AUDIO_RUNTIME_STATE_REL   "/data/vendor/dijun/audio_runtime.state"
#define DIJUN_TYPEC_ROUTER_LOCK_REL     "/data/vendor/dijun/typec_audio_router.lock"
#define DIJUN_DP_AUDIO_CONF_DIR_REL     "/data/vendor/dijun"
#define DIJUN_DP_HPD_DEBOUNCE_DEFAULT_MS 250u
#define DIJUN_DP_HPD_DEBOUNCE_MAX_MS    5000u
#define DIJUN_HEADSET_MUTE_RAMP_MS      30u
#define TYPEC_ROUTER_RESCAN_SHOTS       7
#define TYPEC_ROUTER_I2C_THROTTLE_MS    40ull
#define TYPEC_ROUTER_DETACH_SUPPRESS_MS 250ull

uint64_t typec_audio_rescan_delay_ms(int shot_idx);
uint64_t typec_audio_rescan_delay_ms(int shot_idx) {
    /* R8-r7: Keep front-loaded 15/30/60/200ms shots (first two in 45ms) and extend the strictly
     * bounded tail (250/350/450ms; total 1355ms) to cover XRING O1 DRD host-switch ~250ms bounce
     * plus ~925ms USB-Audio enumeration before converging back to poll(-1). */
    static const uint64_t k_delays[TYPEC_ROUTER_RESCAN_SHOTS] = {
        15ull, 30ull, 60ull, 200ull, 250ull, 350ull, 450ull
    };
    if (shot_idx < 0 || shot_idx >= TYPEC_ROUTER_RESCAN_SHOTS) return 0ull;
    return k_delays[shot_idx];
}

bool typec_audio_parse_runtime_unplug_hint(const char *sysroot,
                                           uint64_t *out_fallbacks,
                                           int *out_usb_conn,
                                           uint32_t *out_route);

#ifndef DIJUN_SIDECAR_PROTOCOL_H
enum dijun_audio_route_id {
    DIJUN_AUDIO_ROUTE_SPEAKER       = 1,
    DIJUN_AUDIO_ROUTE_EARPIECE      = 2,
    DIJUN_AUDIO_ROUTE_WIRED_HEADSET = 3,
    DIJUN_AUDIO_ROUTE_WIRED_HEADPHN = 4,
    DIJUN_AUDIO_ROUTE_USB_HEADSET   = 5,
    DIJUN_AUDIO_ROUTE_BT_SCO        = 6,
    DIJUN_AUDIO_ROUTE_BT_A2DP       = 7,
    DIJUN_AUDIO_ROUTE_DP_AUX        = 8,
    DIJUN_AUDIO_ROUTE_BUILTIN_MIC   = 101,
    DIJUN_AUDIO_ROUTE_BACK_MIC      = 102,
    DIJUN_AUDIO_ROUTE_HEADSET_MIC   = 103,
    DIJUN_AUDIO_ROUTE_USB_MIC       = 104,
    DIJUN_AUDIO_ROUTE_BT_SCO_MIC    = 105,
};
#endif

enum dijun_dp_audio_policy_mode {
    DP_POLICY_AUTO          = 0,
    DP_POLICY_DP_SINK       = 1,
    DP_POLICY_PHONE_SPEAKER = 2,
};

enum dijun_headset_pole_std {
    POLE_STD_UNKNOWN = 0,
    POLE_STD_CTIA    = 1, /* LRGM (default modern) */
    POLE_STD_OMTP    = 2, /* LRMG (swapped GND/MIC) */
};

/* Inline 3-button headset remote action IDs mapped from Linux KEY_* */
enum dijun_headset_button_action {
    DIJUN_HS_BTN_NONE         = 0,
    DIJUN_HS_BTN_PLAY_PAUSE   = 1, /* KEY_PLAYPAUSE(164) / KEY_MEDIA(226) / KEY_HEADSETHOOK */
    DIJUN_HS_BTN_VOL_UP       = 2, /* KEY_VOLUMEUP(115) */
    DIJUN_HS_BTN_VOL_DOWN     = 3, /* KEY_VOLUMEDOWN(114) */
    DIJUN_HS_BTN_VOICE_ASSIST = 4, /* KEY_VOICECOMMAND(582) */
};

#ifndef DIJUN_SIDECAR_PROTOCOL_H
struct dijun_sc_hdr {
    uint32_t magic;
    uint16_t version;
    uint8_t  subsys;
    uint8_t  msg_type;
    uint16_t opcode;
    uint16_t fd_count;
    uint32_t req_id;
    uint32_t payload_len;
    int32_t  status;
} __attribute__((packed));

struct dijun_audio_route_req {
    uint32_t route_id;
    uint32_t call_mode;
};

struct dijun_audio_preroute_mute_req {
    uint32_t ramp_ms;
    uint32_t next_route_id;
    uint32_t flags;
    uint32_t reserved;
} __attribute__((packed));

struct dijun_audio_status_resp {
    uint32_t backend_ready;
    uint32_t smartpa_protected;
    uint32_t capture_ready;
    uint32_t call_mode;
    uint32_t active_out_route;
    uint32_t active_in_route;
    uint32_t fk_incall_active;
    uint32_t mic_muted;
};
#endif

enum typec_audio_route_slot {
    TYPEC_SLOT_USB_DIGITAL  = 0,
    TYPEC_SLOT_ANALOG_4POLE = 1,
    TYPEC_SLOT_ANALOG_3POLE = 2,
    TYPEC_SLOT_SPEAKER      = 3,
    TYPEC_SLOT_COUNT        = 4,
};

struct typec_audio_routing_config {
    int      loaded_from; /* 0=defaults, 1=/data/vendor/dijun, 2=/vendor/etc/dijun */
    uint32_t valid_fields;
    uint32_t rejected_fields;
    uint8_t  priority[TYPEC_SLOT_COUNT];
    uint32_t out_id[TYPEC_SLOT_COUNT];
    uint32_t in_id[TYPEC_SLOT_COUNT];
    char     audio_bridge_sock[108];
    char     analog_switch_sysfs[128];
    char     analog_switch_i2c_dev[32];
    bool     has_sock_override;
    bool     has_exact_i2c_dev;
};

struct typec_audio_probe_result {
    int      usb_card_idx;
    int      usb_has_playback;
    int      usb_has_capture;
    int      usb_dev_node_ready; /* R3.5.6-C + R2 P2-1: bit0=pcmC<N>D0p ready, bit1=pcmC<N>D0c ready */
    uint32_t usb_dac_max_rate_hz;
    int      usb_dac_bit_perfect_ready;
    int      usb_dac_supports_dsd;
    char     usb_card_name[64];

    int      fsa_switch_mode;    /* 0=unknown, 1=NOT_CONNECTED, 2=USB_MODE, 3=HEADSET_MODE */
    int      pole_standard;      /* enum dijun_headset_pole_std */
    char     fsa_sysfs_path[PATH_MAX];

    int      extcon_headphone;
    int      extcon_microphone;
    int      h2w_state;          /* 0=none, 1=headset(4-pole), 2=headphone(3-pole) */

    int      dp_connected;
    int      dp_audio_sink;
    int      dp_sad_count;
    int      dp_max_channels;
    uint32_t dp_sample_rates_mask;
    int      dp_policy;
    int      dp_bit_exact_lpcm;
    uint32_t dp_hpd_debounce_ms;

    uint32_t pre_mute_sent;
    uint32_t selected_out_route;
    uint32_t selected_in_route;
    char     reason[64];

    int      typec_accessory_audio;
    int      typec_host_active;
    struct typec_audio_routing_config routing_cfg;
};

struct typec_dp_debouncer {
    bool     initialized;
    bool     committed_ready;
    bool     pending_active;
    bool     pending_target;
    uint64_t pending_since_ms;
    uint32_t debounce_ms;
};

#ifndef DIJUN_TYPEC_AUDIO_LIB
static volatile sig_atomic_t g_router_stop = 0;

static void on_router_sig(int sig) {
    (void)sig;
    g_router_stop = 1;
}

static uint64_t router_now_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000l);
    }
    return 0ull;
}
#endif

static bool path_has_dotdot(const char *path) {
    if (!path) return true;
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *seg = p;
        while (*p != '\0' && *p != '/') p++;
        if ((size_t)(p - seg) == 2u && seg[0] == '.' && seg[1] == '.') {
            return true;
        }
    }
    return false;
}

static int join_root(char *out, size_t out_sz, const char *sysroot, const char *rel) {
    if (!out || out_sz == 0 || !rel || rel[0] == '\0') return -EINVAL;
    if (path_has_dotdot(rel)) return -EPERM;
    if (sysroot && sysroot[0] && path_has_dotdot(sysroot)) return -EPERM;
    if (!sysroot || !sysroot[0] || strcmp(sysroot, "/") == 0) {
        int n = snprintf(out, out_sz, "%s", rel);
        return (n > 0 && (size_t)n < out_sz) ? 0 : -ENAMETOOLONG;
    }
    size_t slen = strlen(sysroot);
    while (slen > 1 && sysroot[slen - 1] == '/') --slen;
    int n = snprintf(out, out_sz, "%.*s%s", (int)slen, sysroot, rel);
    return (n > 0 && (size_t)n < out_sz) ? 0 : -ENAMETOOLONG;
}

static bool parse_long_strict(const char *s, long *out) {
    if (!s || !out) return false;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0') return false;
    char *endp = NULL;
    errno = 0;
    long v = strtol(s, &endp, 10);
    if (errno == ERANGE || endp == s) return false;
    while (*endp == ' ' || *endp == '\t' || *endp == '\r' || *endp == '\n') endp++;
    if (*endp != '\0') return false;
    *out = v;
    return true;
}

static int open_parent_opath(const char *path, char *leaf_out, size_t leaf_cap, bool create_parents) {
    if (!path || path[0] == '\0' || !leaf_out || leaf_cap < 2u) return -EINVAL;
    size_t plen = strlen(path);
    if (path[plen - 1u] == '/') return -EISDIR;

    const char *p = path;
    bool is_abs = (*p == '/');
    while (*p == '/') p++;
    if (*p == '\0') return -EISDIR;

    int cur_fd = open(is_abs ? "/" : ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (cur_fd < 0) return -errno;

    for (;;) {
        const char *seg = p;
        while (*p != '\0' && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        const char *next = p;
        while (*next == '/') next++;
        bool is_last = (*next == '\0');

        if (slen == 0u) {
            close(cur_fd);
            return -EINVAL;
        }
        if (slen == 2u && seg[0] == '.' && seg[1] == '.') {
            close(cur_fd);
            return -EPERM;
        }
        if (slen == 1u && seg[0] == '.') {
            if (is_last) {
                close(cur_fd);
                return -EISDIR;
            }
            p = next;
            continue;
        }
        if (slen > NAME_MAX || slen >= 256u) {
            close(cur_fd);
            return -ENAMETOOLONG;
        }
        if (is_last) {
            if (slen >= leaf_cap) {
                close(cur_fd);
                return -ENAMETOOLONG;
            }
            memcpy(leaf_out, seg, slen);
            leaf_out[slen] = '\0';
            return cur_fd;
        }
        char comp[256];
        memcpy(comp, seg, slen);
        comp[slen] = '\0';
        int nfd = openat(cur_fd, comp, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (nfd < 0 && errno == ENOENT && create_parents) {
            if (mkdirat(cur_fd, comp, 0775) == 0 || errno == EEXIST) {
                nfd = openat(cur_fd, comp, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            }
        }
        int err = (nfd < 0) ? -errno : 0;
        close(cur_fd);
        if (nfd < 0) return err ? err : -ENOENT;
        cur_fd = nfd;
        p = next;
    }
}

static int read_fd_small(int fd, char *buf, size_t buf_sz) {
    size_t got = 0u;
    while (got + 1u < buf_sz) {
        ssize_t n = read(fd, buf + got, buf_sz - 1u - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        return (got > 0u) ? (buf[got] = '\0', 0) : -errno;
    }
    buf[got] = '\0';
    return 0;
}

static int write_fd_all(int fd, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        return (w < 0) ? -errno : -EIO;
    }
    return 0;
}

/* Sysfs/procfs reader: allows kernel intermediate symlinks (e.g. /sys/class/input/event9/device),
 * enforces leaf O_NOFOLLOW | O_NONBLOCK + S_ISREG (blocks FIFOs) and rejects '..'. */
static int read_small_file(const char *path, char *buf, size_t buf_sz) {
    if (!path || !buf || buf_sz < 2u) return -EINVAL;
    size_t plen = strlen(path);
    if (plen == 0u || path[plen - 1u] == '/' || path_has_dotdot(path)) return -EPERM;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    int rc = read_fd_small(fd, buf, buf_sz);
    close(fd);
    return rc;
}

/* Strict reader for /data/vendor/dijun state/policy files: walks every ancestor directory
 * with O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC (safe on 0711/0771 +x-only parents). */
static int read_small_file_strict(const char *path, char *buf, size_t buf_sz) {
    if (!path || !buf || buf_sz < 2u) return -EINVAL;
    char leaf[256];
    int dfd = open_parent_opath(path, leaf, sizeof(leaf), false);
    if (dfd < 0) return dfd;
    int fd = openat(dfd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int oerr = (fd < 0) ? -errno : 0;
    close(dfd);
    if (fd < 0) return oerr ? oerr : -ENOENT;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    int rc = read_fd_small(fd, buf, buf_sz);
    close(fd);
    return rc;
}

static int write_small_file(const char *path, const char *txt) {
    if (!path || !txt) return -EINVAL;
    size_t plen = strlen(path);
    if (plen == 0u || path[plen - 1u] == '/' || path_has_dotdot(path)) return -EPERM;
    int fd = open(path, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    int rc = write_fd_all(fd, txt, strlen(txt));
    close(fd);
    return rc;
}

#ifndef DIJUN_TYPEC_AUDIO_LIB
static int open_reg_strict_rw(const char *path, int flags, mode_t mode, bool create_parents) {
    char leaf[256];
    int dfd = open_parent_opath(path, leaf, sizeof(leaf), create_parents);
    if (dfd < 0) return dfd;
    int fd = openat(dfd, leaf, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, mode);
    int oerr = (fd < 0) ? -errno : 0;
    close(dfd);
    if (fd < 0) return oerr ? oerr : -ENOENT;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    return fd;
}
#endif

static bool file_exists_under(const char *sysroot, const char *rel) {
    char p[PATH_MAX];
    if (join_root(p, sizeof(p), sysroot, rel) != 0) return false;
    return access(p, F_OK) == 0;
}

static void trim_kv_token(char *s) {
    if (!s) return;
    char *hash = strchr(s, '#');
    if (hash) *hash = '\0';
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n')) {
        s[--len] = '\0';
    }
}

uint32_t typec_audio_map_remote_keycode(uint16_t linux_keycode) {
    switch (linux_keycode) {
    case 164u: /* KEY_PLAYPAUSE */
    case 226u: /* KEY_MEDIA (Android/Linux headset hook) */
    case 200u: /* KEY_PLAYCD */
    case 201u: /* KEY_PAUSECD */
        return DIJUN_HS_BTN_PLAY_PAUSE;
    case 115u: /* KEY_VOLUMEUP */
        return DIJUN_HS_BTN_VOL_UP;
    case 114u: /* KEY_VOLUMEDOWN */
        return DIJUN_HS_BTN_VOL_DOWN;
    case 582u: /* KEY_VOICECOMMAND */
        return DIJUN_HS_BTN_VOICE_ASSIST;
    default:
        return DIJUN_HS_BTN_NONE;
    }
}

#ifdef __linux__
#ifndef BUS_VIRTUAL
#define BUS_VIRTUAL 0x06
#endif

#define TYPEC_SELF_UINPUT_NAME       "dijun-headset-media-key"
#define TYPEC_SELF_UINPUT_VENDOR_ID  0x2717u
#define TYPEC_SELF_UINPUT_PRODUCT_ID 0x4904u

typedef enum {
    TYPEC_EVDEV_ACCEPT = 0,
    TYPEC_EVDEV_REJ_NAME_MISMATCH = 1,
    TYPEC_EVDEV_REJ_VIRTUAL_NAME = 2,
    TYPEC_EVDEV_REJ_SYSFS_ID_PROBE = 3,
    TYPEC_EVDEV_REJ_BUS_VIRTUAL = 4,
    TYPEC_EVDEV_REJ_VIRTUAL_VID_PID = 5,
    TYPEC_EVDEV_REJ_SELF_SYSNAME = 6,
    TYPEC_EVDEV_REJ_SYSFS_VIRTUAL = 7,
    TYPEC_EVDEV_REJ_SYSFS_PROBE = 8,
    TYPEC_EVDEV_REJ_OPEN_FAIL = 9,
    TYPEC_EVDEV_REJ_IOCTL_ID = 10,
    TYPEC_EVDEV_REJ_IOCTL_NAME = 11,
} typec_evdev_reject_reason_t;

typedef struct {
    int     (*get_id)(int fd, struct input_id *out, void *user);
    int     (*get_name)(int fd, char *buf, size_t cap, void *user);
    ssize_t (*readlink_fn)(const char *path, char *buf, size_t cap, void *user);
    void     *user;
} typec_evdev_probe_ops_t;

typedef struct {
    uint64_t virtual_rejected;
    uint64_t probe_failed;
    typec_evdev_reject_reason_t last_reason;
} typec_evdev_scan_stats_t;

static int typec_evdev_ioctl_ptr(int fd, uint32_t req, void *arg) {
#if defined(__GLIBC__)
    return ioctl(fd, (unsigned long)req, arg);
#else
    return ioctl(fd, (int)req, arg);
#endif
}

static unsigned char typec_ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

static bool typec_starts_with_icase(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    while (*prefix) {
        if (*s == '\0' ||
            typec_ascii_lower((unsigned char)*s) != typec_ascii_lower((unsigned char)*prefix)) {
            return false;
        }
        s++;
        prefix++;
    }
    return true;
}

static bool typec_ends_with_icase(const char *s, const char *suffix) {
    if (!s || !suffix) return false;
    size_t slen = strlen(s);
    size_t xlen = strlen(suffix);
    if (xlen == 0u || slen < xlen) return false;
    return typec_starts_with_icase(s + (slen - xlen), suffix);
}

static bool typec_contains_icase(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; ++p) {
        size_t i = 0u;
        while (i < nlen && p[i] != '\0' &&
               typec_ascii_lower((unsigned char)p[i]) ==
                   typec_ascii_lower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static bool typec_has_prefixed_digits(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    size_t plen = strlen(prefix);
    if (strncmp(s, prefix, plen) != 0) return false;
    if (s[plen] < '0' || s[plen] > '9') return false;
    for (size_t i = plen + 1u; s[i] != '\0'; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
    }
    return true;
}

static void typec_trim_trailing_ws(char *s) {
    if (!s) return;
    size_t len = strlen(s);
    while (len > 0u &&
           (s[len - 1u] == '\n' || s[len - 1u] == '\r' ||
            s[len - 1u] == ' ' || s[len - 1u] == '\t')) {
        s[--len] = '\0';
    }
}

static bool typec_is_known_virtual_vid_pid(const struct input_id *id) {
    if (!id) return true;
    if (id->vendor == 0x2717u &&
        (id->product == TYPEC_SELF_UINPUT_PRODUCT_ID || /* dijun-headset-media-key */
         id->product == 0xD14Au ||                      /* dijun_touch_wake_bridge */
         id->product == 0x5F0Du ||                      /* dijun-fod-wakeup */
         id->product == 0x5B7Au)) {                     /* dijun-backtap-input */
        return true;
    }
    if (id->vendor == 0x18D1u && id->product == 0x4E45u) {
        return true; /* dijun_anco_touch_240hz */
    }
    return false;
}

static bool typec_is_virtual_input_name(const char *name) {
    if (!name || !name[0]) return true;
    if (strcmp(name, TYPEC_SELF_UINPUT_NAME) == 0) return true;
    if (typec_starts_with_icase(name, "dijun-") ||
        typec_starts_with_icase(name, "dijun_") ||
        typec_starts_with_icase(name, "uinput") ||
        typec_contains_icase(name, "uinput")) {
        return true;
    }
    if (typec_ends_with_icase(name, "-bridge") ||
        typec_ends_with_icase(name, "_bridge")) {
        return true;
    }
    return false;
}

static bool typec_name_matches_headset(const char *name) {
    if (!name || !name[0]) return false;
    if (typec_is_virtual_input_name(name)) return false;
    return (strstr(name, "Headset") != NULL ||
            strstr(name, "headset") != NULL ||
            strstr(name, "madera") != NULL ||
            strstr(name, "Jack") != NULL);
}

static bool typec_path_has_segment(const char *path, const char *seg) {
    if (!path || !seg || !seg[0]) return false;
    size_t slen = strlen(seg);
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != '/') p++;
        if ((size_t)(p - start) == slen && memcmp(start, seg, slen) == 0) {
            return true;
        }
    }
    return false;
}

static bool typec_path_is_virtual_input_sysfs(const char *target) {
    if (!target || !target[0]) return false;
    return (strstr(target, "devices/virtual/input/") != NULL ||
            strstr(target, "/virtual/input/") != NULL ||
            strncmp(target, "virtual/input/", 14u) == 0 ||
            strcmp(target, "devices/virtual/input") == 0 ||
            strstr(target, "devices/virtual/misc/uinput") != NULL ||
            typec_path_has_segment(target, "uinput"));
}

static bool typec_extract_input_leaf(const char *target, char *out, size_t cap) {
    if (!target || !out || cap < 8u) return false;
    const char *sl = strrchr(target, '/');
    const char *leaf = sl ? (sl + 1) : target;
    if (!typec_has_prefixed_digits(leaf, "input")) return false;
    int n = snprintf(out, cap, "%s", leaf);
    return (n > 0 && (size_t)n < cap);
}

/* Returns >0 link len, -1 readlink error (sets *out_errno), -2 truncation (Fail-Closed). */
static ssize_t typec_do_readlink(const char *path, char *buf, size_t cap,
                                 const typec_evdev_probe_ops_t *ops,
                                 int *out_errno) {
    if (out_errno) *out_errno = 0;
    if (!path || !buf || cap < 2u) {
        if (out_errno) *out_errno = EINVAL;
        return -1;
    }
    errno = 0;
    ssize_t rl = (ops && ops->readlink_fn)
                     ? ops->readlink_fn(path, buf, cap - 1u, ops->user)
                     : readlink(path, buf, cap - 1u);
    if (rl <= 0) {
        if (out_errno) *out_errno = (rl < 0) ? errno : EINVAL;
        buf[0] = '\0';
        return -1;
    }
    if ((size_t)rl >= (cap - 1u)) {
        buf[0] = '\0';
        return -2; /* Truncation -> immediate Fail-Closed without fallback */
    }
    buf[rl] = '\0';
    return rl;
}

/* Classify <sysroot>/sys/class/input/<ev_name> via 2-hop readlink (aligned with #246).
 * Returns:
 *   1  = physical sysfs path (contains devices/, non-virtual)
 *   0  = virtual (/devices/virtual/input/, /virtual/input/, misc/uinput, uinput segment)
 *  -2  = matches self_sysname
 *  -3  = readlink truncation (strict Fail-Closed even for S_ISREG test fixtures)
 *  -4  = plain directory fixture (all existing readlinks returned EINVAL)
 *  -1  = probe failed (missing, EACCES, ambiguous non-devices target, or path too long) */
static int typec_probe_sysfs_evdev_kind(const char *sysroot, const char *ev_name,
                                        const char *self_sysname,
                                        const typec_evdev_probe_ops_t *ops) {
    if (!ev_name || !typec_has_prefixed_digits(ev_name, "event")) return -1;
    if (self_sysname && self_sysname[0] && strcmp(ev_name, self_sysname) == 0) {
        return -2;
    }

    char rel_ev[96], rel_dev[96], rel_inp[96];
    char p_ev[PATH_MAX], p_dev[PATH_MAX], p_inp[PATH_MAX];
    char l_ev[512], l_dev[512], l_inp[512];
    l_ev[0] = '\0';
    l_dev[0] = '\0';
    l_inp[0] = '\0';

    int n1 = snprintf(rel_ev, sizeof(rel_ev), "/sys/class/input/%s", ev_name);
    int n2 = snprintf(rel_dev, sizeof(rel_dev), "/sys/class/input/%s/device", ev_name);
    if (n1 <= 0 || (size_t)n1 >= sizeof(rel_ev) ||
        n2 <= 0 || (size_t)n2 >= sizeof(rel_dev)) {
        return -1;
    }
    if (join_root(p_ev, sizeof(p_ev), sysroot, rel_ev) != 0 ||
        join_root(p_dev, sizeof(p_dev), sysroot, rel_dev) != 0) {
        return -1;
    }

    int e_ev = 0, e_dev = 0, e_inp = 0;
    ssize_t r_ev = typec_do_readlink(p_ev, l_ev, sizeof(l_ev), ops, &e_ev);
    if (r_ev == -2) return -3;
    ssize_t r_dev = typec_do_readlink(p_dev, l_dev, sizeof(l_dev), ops, &e_dev);
    if (r_dev == -2) return -3;
    bool got_ev = (r_ev > 0);
    bool got_dev = (r_dev > 0);
    bool got_inp = false;

    if (got_dev && !typec_path_has_segment(l_dev, "devices")) {
        char in_leaf[64];
        if (typec_extract_input_leaf(l_dev, in_leaf, sizeof(in_leaf))) {
            int n3 = snprintf(rel_inp, sizeof(rel_inp), "/sys/class/input/%s", in_leaf);
            if (n3 > 0 && (size_t)n3 < sizeof(rel_inp) &&
                join_root(p_inp, sizeof(p_inp), sysroot, rel_inp) == 0) {
                ssize_t r_inp = typec_do_readlink(p_inp, l_inp, sizeof(l_inp), ops, &e_inp);
                if (r_inp == -2) return -3;
                got_inp = (r_inp > 0);
            }
        }
    }

    if (!got_ev && !got_dev && !got_inp) {
        if ((e_ev == EINVAL || e_dev == EINVAL) && e_ev != EACCES && e_dev != EACCES) {
            return -4;
        }
        return -1;
    }

    if (self_sysname && self_sysname[0]) {
        if ((got_ev && typec_path_has_segment(l_ev, self_sysname)) ||
            (got_dev && typec_path_has_segment(l_dev, self_sysname)) ||
            (got_inp && typec_path_has_segment(l_inp, self_sysname))) {
            return -2;
        }
    }

    if ((got_ev && typec_path_is_virtual_input_sysfs(l_ev)) ||
        (got_dev && typec_path_is_virtual_input_sysfs(l_dev)) ||
        (got_inp && typec_path_is_virtual_input_sysfs(l_inp))) {
        return 0;
    }

    bool has_devices = (got_ev && typec_path_has_segment(l_ev, "devices")) ||
                       (got_dev && typec_path_has_segment(l_dev, "devices")) ||
                       (got_inp && typec_path_has_segment(l_inp, "devices"));
    return has_devices ? 1 : -1;
}

static int typec_parse_hex_u16(const char *s, uint16_t *out) {
    if (!s || !out) return -1;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0' || *s == '-' || *s == '+') return -1;
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 16);
    if (errno != 0 || end == s || v > 0xFFFFul) return -1;
    while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') end++;
    if (*end != '\0') return -1;
    *out = (uint16_t)v;
    return 0;
}

/* Check optional sysfs id/{bustype,vendor,product} files when present.
 * Returns TYPEC_EVDEV_ACCEPT if absent or physical, otherwise rejection reason. */
static typec_evdev_reject_reason_t typec_check_sysfs_input_id(const char *sysroot,
                                                              const char *ev_name) {
    char rel[112], path[PATH_MAX], buf[64];
    struct input_id id;
    memset(&id, 0, sizeof(id));
    bool has_bus = false, has_ven = false, has_prod = false;

    int nb = snprintf(rel, sizeof(rel), "/sys/class/input/%s/device/id/bustype", ev_name);
    if (nb > 0 && (size_t)nb < sizeof(rel) &&
        join_root(path, sizeof(path), sysroot, rel) == 0) {
        int rrc = read_small_file(path, buf, sizeof(buf));
        if (rrc == 0) {
            if (typec_parse_hex_u16(buf, &id.bustype) != 0) {
                return TYPEC_EVDEV_REJ_SYSFS_ID_PROBE;
            }
            has_bus = true;
        } else if (rrc != -ENOENT && rrc != -ENOTDIR) {
            return TYPEC_EVDEV_REJ_SYSFS_ID_PROBE;
        }
    }
    int nv = snprintf(rel, sizeof(rel), "/sys/class/input/%s/device/id/vendor", ev_name);
    if (nv > 0 && (size_t)nv < sizeof(rel) &&
        join_root(path, sizeof(path), sysroot, rel) == 0) {
        int rrc = read_small_file(path, buf, sizeof(buf));
        if (rrc == 0) {
            if (typec_parse_hex_u16(buf, &id.vendor) != 0) {
                return TYPEC_EVDEV_REJ_SYSFS_ID_PROBE;
            }
            has_ven = true;
        } else if (rrc != -ENOENT && rrc != -ENOTDIR) {
            return TYPEC_EVDEV_REJ_SYSFS_ID_PROBE;
        }
    }
    int np = snprintf(rel, sizeof(rel), "/sys/class/input/%s/device/id/product", ev_name);
    if (np > 0 && (size_t)np < sizeof(rel) &&
        join_root(path, sizeof(path), sysroot, rel) == 0) {
        int rrc = read_small_file(path, buf, sizeof(buf));
        if (rrc == 0) {
            if (typec_parse_hex_u16(buf, &id.product) != 0) {
                return TYPEC_EVDEV_REJ_SYSFS_ID_PROBE;
            }
            has_prod = true;
        } else if (rrc != -ENOENT && rrc != -ENOTDIR) {
            return TYPEC_EVDEV_REJ_SYSFS_ID_PROBE;
        }
    }
    if (has_bus && id.bustype == BUS_VIRTUAL) {
        return TYPEC_EVDEV_REJ_BUS_VIRTUAL;
    }
    if (has_ven && has_prod && typec_is_known_virtual_vid_pid(&id)) {
        return TYPEC_EVDEV_REJ_VIRTUAL_VID_PID;
    }
    return TYPEC_EVDEV_ACCEPT;
}

static void typec_record_evdev_reject(typec_evdev_scan_stats_t *stats,
                                      typec_evdev_reject_reason_t reason) {
    if (!stats) return;
    stats->last_reason = reason;
    switch (reason) {
    case TYPEC_EVDEV_REJ_VIRTUAL_NAME:
    case TYPEC_EVDEV_REJ_BUS_VIRTUAL:
    case TYPEC_EVDEV_REJ_VIRTUAL_VID_PID:
    case TYPEC_EVDEV_REJ_SELF_SYSNAME:
    case TYPEC_EVDEV_REJ_SYSFS_VIRTUAL:
        stats->virtual_rejected++;
        break;
    case TYPEC_EVDEV_REJ_SYSFS_ID_PROBE:
    case TYPEC_EVDEV_REJ_SYSFS_PROBE:
    case TYPEC_EVDEV_REJ_IOCTL_ID:
    case TYPEC_EVDEV_REJ_IOCTL_NAME:
        stats->probe_failed++;
        break;
    default:
        break;
    }
}

static int open_evdev_node_safe(const char *path, bool *out_is_chr) {
    if (out_is_chr) *out_is_chr = false;
    char leaf[256];
    int dfd = open_parent_opath(path, leaf, sizeof(leaf), false);
    if (dfd < 0) return dfd;
    int fd = openat(dfd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int oerr = (fd < 0) ? -errno : 0;
    close(dfd);
    if (fd < 0) return oerr ? oerr : -ENOENT;
    struct stat st;
    if (fstat(fd, &st) != 0 || (!S_ISCHR(st.st_mode) && !S_ISREG(st.st_mode))) {
        close(fd);
        return -EINVAL;
    }
    if (out_is_chr) *out_is_chr = S_ISCHR(st.st_mode);
    return fd;
}

static typec_evdev_reject_reason_t typec_validate_open_evdev_fd(int fd, bool is_chr,
                                                                bool require_headset_name,
                                                                const typec_evdev_probe_ops_t *ops) {
    bool check_id = is_chr || (ops && ops->get_id != NULL);
    bool check_name = is_chr || (ops && ops->get_name != NULL);

    if (check_id) {
        struct input_id id;
        memset(&id, 0, sizeof(id));
        int irc = (ops && ops->get_id)
                      ? ops->get_id(fd, &id, ops->user)
                      : typec_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGID, &id);
        if (irc < 0) return TYPEC_EVDEV_REJ_IOCTL_ID;
        if (id.bustype == BUS_VIRTUAL) return TYPEC_EVDEV_REJ_BUS_VIRTUAL;
        if (typec_is_known_virtual_vid_pid(&id)) return TYPEC_EVDEV_REJ_VIRTUAL_VID_PID;
    }
    if (check_name) {
        char ioctl_name[128];
        memset(ioctl_name, 0, sizeof(ioctl_name));
        int nrc = (ops && ops->get_name)
                      ? ops->get_name(fd, ioctl_name, sizeof(ioctl_name) - 1u, ops->user)
                      : typec_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGNAME(sizeof(ioctl_name) - 1u), ioctl_name);
        ioctl_name[sizeof(ioctl_name) - 1u] = '\0';
        if (nrc < 0) return TYPEC_EVDEV_REJ_IOCTL_NAME;
        typec_trim_trailing_ws(ioctl_name);
        if (typec_is_virtual_input_name(ioctl_name)) return TYPEC_EVDEV_REJ_VIRTUAL_NAME;
        if (require_headset_name && !typec_name_matches_headset(ioctl_name)) {
            return TYPEC_EVDEV_REJ_NAME_MISMATCH;
        }
    }
    return TYPEC_EVDEV_ACCEPT;
}

static int try_open_headset_evdev_idx(const char *sysroot, int idx,
                                      const char *self_sysname,
                                      const typec_evdev_probe_ops_t *ops,
                                      typec_evdev_scan_stats_t *stats) {
    if (idx < 0 || idx >= 1024) return -EINVAL;
    char ev_name[24], rel_n[80], rel_d[64];
    char name_p[PATH_MAX], dev_p[PATH_MAX], nbuf[128];

    int ne = snprintf(ev_name, sizeof(ev_name), "event%d", idx);
    int nn = snprintf(rel_n, sizeof(rel_n), "/sys/class/input/event%d/device/name", idx);
    int nd = snprintf(rel_d, sizeof(rel_d), "/dev/input/event%d", idx);
    if (ne <= 0 || (size_t)ne >= sizeof(ev_name) ||
        nn <= 0 || (size_t)nn >= sizeof(rel_n) ||
        nd <= 0 || (size_t)nd >= sizeof(rel_d)) {
        typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_SYSFS_PROBE);
        return -ENAMETOOLONG;
    }
    if (join_root(name_p, sizeof(name_p), sysroot, rel_n) != 0) return -ENAMETOOLONG;
    if (read_small_file(name_p, nbuf, sizeof(nbuf)) != 0) return -ENOENT;
    typec_trim_trailing_ws(nbuf);

    if (typec_is_virtual_input_name(nbuf)) {
        typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_VIRTUAL_NAME);
        return -EPERM;
    }
    if (!typec_name_matches_headset(nbuf)) {
        return -ENOENT;
    }

    typec_evdev_reject_reason_t id_rej = typec_check_sysfs_input_id(sysroot, ev_name);
    if (id_rej != TYPEC_EVDEV_ACCEPT) {
        typec_record_evdev_reject(stats, id_rej);
        return -EPERM;
    }

    int skind = typec_probe_sysfs_evdev_kind(sysroot, ev_name, self_sysname, ops);
    if (skind == -2) {
        typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_SELF_SYSNAME);
        return -EPERM;
    }
    if (skind == 0) {
        typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_SYSFS_VIRTUAL);
        return -EPERM;
    }
    if (skind == -3 || skind == -1) {
        typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_SYSFS_PROBE);
        return -EPERM;
    }

    if (join_root(dev_p, sizeof(dev_p), sysroot, rel_d) != 0) return -ENAMETOOLONG;
    bool is_chr = false;
    int fd = open_evdev_node_safe(dev_p, &is_chr);
    if (fd < 0) return fd;

    /* Plain-directory sysfs fixtures (-4) are only accepted for S_ISREG host tests;
     * real S_ISCHR evdev nodes require verified physical sysfs symlinks (Fail-Closed). */
    if (skind == -4 && (is_chr || (ops && ops->readlink_fn != NULL))) {
        close(fd);
        typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_SYSFS_PROBE);
        return -EPERM;
    }

    typec_evdev_reject_reason_t fd_rej = typec_validate_open_evdev_fd(fd, is_chr, true, ops);
    if (fd_rej != TYPEC_EVDEV_ACCEPT) {
        close(fd);
        typec_record_evdev_reject(stats, fd_rej);
        return -EPERM;
    }
    if (stats) stats->last_reason = TYPEC_EVDEV_ACCEPT;
    return fd;
}

/* BUG-USB-2D + R3-M: Non-exclusive open of physical Madera/Headset input event node
 * (ZERO EVIOCGRAB, O_NOFOLLOW, 5-layer virtual/uinput anti-self-match filter). */
__attribute__((unused))
static int typec_headset_open_evdev_with_ops(const char *sysroot,
                                             const char *self_sysname,
                                             const typec_evdev_probe_ops_t *ops,
                                             typec_evdev_scan_stats_t *stats) {
    if (stats) memset(stats, 0, sizeof(*stats));

    const char *env_ev = getenv("DIJUN_HEADSET_EVDEV_PATH");
    if (env_ev && env_ev[0] != '\0') {
        if (strcmp(env_ev, "NONE") == 0) return -ENOENT;
        if (path_has_dotdot(env_ev)) return -EPERM;
        const char *sl = strrchr(env_ev, '/');
        const char *leaf = sl ? (sl + 1) : env_ev;
        int skind = 1;
        if (self_sysname && self_sysname[0] && strcmp(leaf, self_sysname) == 0) {
            typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_SELF_SYSNAME);
            return -EPERM;
        }
        if (typec_has_prefixed_digits(leaf, "event")) {
            char rel_n[80], name_p[PATH_MAX], nbuf[128];
            int nn = snprintf(rel_n, sizeof(rel_n), "/sys/class/input/%s/device/name", leaf);
            if (nn > 0 && (size_t)nn < sizeof(rel_n) &&
                join_root(name_p, sizeof(name_p), sysroot, rel_n) == 0 &&
                read_small_file(name_p, nbuf, sizeof(nbuf)) == 0) {
                typec_trim_trailing_ws(nbuf);
                if (typec_is_virtual_input_name(nbuf)) {
                    typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_VIRTUAL_NAME);
                    return -EPERM;
                }
            }
            typec_evdev_reject_reason_t id_rej = typec_check_sysfs_input_id(sysroot, leaf);
            if (id_rej != TYPEC_EVDEV_ACCEPT) {
                typec_record_evdev_reject(stats, id_rej);
                return -EPERM;
            }
            char rel_ev[80], ev_p[PATH_MAX];
            int ne = snprintf(rel_ev, sizeof(rel_ev), "/sys/class/input/%s", leaf);
            if (ne > 0 && (size_t)ne < sizeof(rel_ev) &&
                join_root(ev_p, sizeof(ev_p), sysroot, rel_ev) == 0) {
                struct stat est;
                errno = 0;
                int lrc = lstat(ev_p, &est);
                int lerr = (lrc != 0) ? errno : 0;
                if (lrc == 0 || (ops && ops->readlink_fn != NULL)) {
                    skind = typec_probe_sysfs_evdev_kind(sysroot, leaf, self_sysname, ops);
                    if (skind == -2) {
                        typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_SELF_SYSNAME);
                        return -EPERM;
                    }
                    if (skind == 0) {
                        typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_SYSFS_VIRTUAL);
                        return -EPERM;
                    }
                    if (skind == -3 || skind == -1) {
                        typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_SYSFS_PROBE);
                        return -EPERM;
                    }
                } else if (lerr != ENOENT && lerr != ENOTDIR) {
                    typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_SYSFS_PROBE);
                    return -EPERM;
                }
            }
        }
        bool is_chr = false;
        int fd = open_evdev_node_safe(env_ev, &is_chr);
        if (fd < 0) return fd;
        if (skind == -4 && (is_chr || (ops && ops->readlink_fn != NULL))) {
            close(fd);
            typec_record_evdev_reject(stats, TYPEC_EVDEV_REJ_SYSFS_PROBE);
            return -EPERM;
        }
        typec_evdev_reject_reason_t fd_rej = typec_validate_open_evdev_fd(fd, is_chr, false, ops);
        if (fd_rej != TYPEC_EVDEV_ACCEPT) {
            close(fd);
            typec_record_evdev_reject(stats, fd_rej);
            return -EPERM;
        }
        if (stats) stats->last_reason = TYPEC_EVDEV_ACCEPT;
        return fd;
    }

    /* Check event9 first (preferred Madera/Headset Jack slot), then event0..31 */
    int fd = -1;
    static const int k_pref_ev[2] = { 7, 9 };
    for (size_t pi = 0u; pi < 2u; ++pi) {
        fd = try_open_headset_evdev_idx(sysroot, k_pref_ev[pi], self_sysname, ops, stats);
        if (fd >= 0) return fd;
    }

    for (int idx = 0; idx < 32; idx++) {
        if (idx == 7 || idx == 9) continue;
        fd = try_open_headset_evdev_idx(sysroot, idx, self_sysname, ops, stats);
        if (fd >= 0) return fd;
    }
    return -ENOENT;
}

int typec_headset_open_evdev(const char *sysroot) {
    return typec_headset_open_evdev_with_ops(sysroot, NULL, NULL, NULL);
}

int typec_headset_open_uinput(const char *sysroot) {
    const char *env_ui = getenv("DIJUN_UINPUT_PATH");
    char ui_path[PATH_MAX];
    if (env_ui && env_ui[0] != '\0') {
        if (strcmp(env_ui, "NONE") == 0) return -ENOENT;
        int n = snprintf(ui_path, sizeof(ui_path), "%s", env_ui);
        if (n <= 0 || (size_t)n >= sizeof(ui_path)) return -ENAMETOOLONG;
    } else {
        if (join_root(ui_path, sizeof(ui_path), sysroot, "/dev/uinput") != 0) return -ENAMETOOLONG;
    }

    char leaf[256];
    int dfd = open_parent_opath(ui_path, leaf, sizeof(leaf), false);
    if (dfd < 0) return dfd;
    int fd = openat(dfd, leaf, O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int oerr = (fd < 0) ? -errno : 0;
    close(dfd);
    if (fd < 0) return oerr ? oerr : -ENOENT;

    struct stat st;
    if (fstat(fd, &st) != 0 || (!S_ISCHR(st.st_mode) && !S_ISREG(st.st_mode))) {
        close(fd);
        return -EINVAL;
    }
    if (S_ISCHR(st.st_mode)) {
        (void)ioctl(fd, UI_SET_EVBIT, EV_KEY);
        (void)ioctl(fd, UI_SET_EVBIT, EV_SYN);
        (void)ioctl(fd, UI_SET_KEYBIT, 164); /* KEY_PLAYPAUSE */
        (void)ioctl(fd, UI_SET_KEYBIT, 163); /* KEY_NEXTSONG */
        (void)ioctl(fd, UI_SET_KEYBIT, 165); /* KEY_PREVIOUSSONG */
        (void)ioctl(fd, UI_SET_KEYBIT, 582); /* KEY_VOICECOMMAND */

        struct uinput_user_dev udev;
        memset(&udev, 0, sizeof(udev));
        snprintf(udev.name, sizeof(udev.name), "%s", TYPEC_SELF_UINPUT_NAME);
        udev.id.bustype = BUS_VIRTUAL;
        udev.id.vendor  = TYPEC_SELF_UINPUT_VENDOR_ID;
        udev.id.product = TYPEC_SELF_UINPUT_PRODUCT_ID;
        udev.id.version = 1u;
        if (write(fd, &udev, sizeof(udev)) < 0 || ioctl(fd, UI_DEV_CREATE) < 0) {
            int e = -errno;
            close(fd);
            return e ? e : -EIO;
        }
    }
    return fd;
}

void typec_headset_close_uinput(int uinput_fd) {
    if (uinput_fd < 0) return;
    struct stat st;
    if (fstat(uinput_fd, &st) == 0 && S_ISCHR(st.st_mode)) {
        (void)ioctl(uinput_fd, UI_DEV_DESTROY);
    }
    close(uinput_fd);
}

/* Forward KEY_MEDIA(226) -> KEY_PLAYPAUSE(164) via uinput; leave Vol+/Vol- untouched for MMI */
int typec_headset_process_input_event(int uinput_fd, uint16_t ev_type, uint16_t ev_code, int32_t ev_value) {
    if (ev_type != EV_KEY) return 0;
    uint32_t action = typec_audio_map_remote_keycode(ev_code);
    if (action == DIJUN_HS_BTN_PLAY_PAUSE && ev_code != 164u) {
        if (uinput_fd < 0) return -EBADF;
        struct input_event out[2];
        memset(out, 0, sizeof(out));
        out[0].type  = EV_KEY;
        out[0].code  = 164u; /* KEY_PLAYPAUSE */
        out[0].value = ev_value;
        out[1].type  = EV_SYN;
        out[1].code  = SYN_REPORT;
        out[1].value = 0;
        ssize_t w;
        do {
            w = write(uinput_fd, out, sizeof(out));
        } while (w < 0 && errno == EINTR);
        if (w == (ssize_t)sizeof(out)) return 1;
        return (w < 0 && errno != 0) ? -errno : -EIO;
    }
    return 0;
}
#endif

static void probe_usb_dac_stream0_summary(const char *sysroot, int card_num, struct typec_audio_probe_result *res) {
    char rel[64], p[PATH_MAX], buf[4096];
    snprintf(rel, sizeof(rel), "/proc/asound/card%d/stream0", card_num);
    if (join_root(p, sizeof(p), sysroot, rel) != 0) return;
    if (read_small_file(p, buf, sizeof(buf)) != 0) return;

    if (strstr(buf, "Playback:") != NULL) {
        res->usb_has_playback = 1;
        res->usb_dac_bit_perfect_ready = 1;
    }
    if (strstr(buf, "Capture:") != NULL) {
        res->usb_has_capture = 1;
    }
    uint32_t max_r = 48000u;
    if (strstr(buf, "768000")) max_r = 768000u;
    else if (strstr(buf, "705600")) max_r = 705600u;
    else if (strstr(buf, "384000")) max_r = 384000u;
    else if (strstr(buf, "352800")) max_r = 352800u;
    else if (strstr(buf, "192000")) max_r = 192000u;
    else if (strstr(buf, "176400")) max_r = 176400u;
    else if (strstr(buf, "96000")) max_r = 96000u;
    else if (strstr(buf, "88200")) max_r = 88200u;
    else if (strstr(buf, "48000")) max_r = 48000u;
    else if (strstr(buf, "44100")) max_r = 44100u;
    res->usb_dac_max_rate_hz = max_r;
    if (strstr(buf, "DSD_U32") != NULL || strstr(buf, "DSD_U16") != NULL ||
        strstr(buf, "DSD") != NULL || strstr(buf, "SPECIAL") != NULL ||
        (max_r >= 176400u && (strstr(buf, "S24") != NULL || strstr(buf, "S32") != NULL))) {
        res->usb_dac_supports_dsd = 1;
    }
}

static void probe_usb_audio_cards(const char *sysroot, struct typec_audio_probe_result *res) {
    char p[PATH_MAX];
    char buf[4096];
    res->usb_card_idx = -1;
    res->usb_has_playback = 0;
    res->usb_has_capture = 0;
    res->usb_dev_node_ready = 0;
    res->usb_dac_max_rate_hz = 0u;
    res->usb_dac_bit_perfect_ready = 0;
    res->usb_dac_supports_dsd = 0;
    res->usb_card_name[0] = '\0';

    if (join_root(p, sizeof(p), sysroot, "/proc/asound/cards") != 0) return;
    if (read_small_file(p, buf, sizeof(buf)) != 0) return;

    char *saveptr = NULL;
    char *line = strtok_r(buf, "\n", &saveptr);
    while (line != NULL) {
        while (*line == ' ' || *line == '\t') ++line;
        if (isdigit((unsigned char)*line)) {
            char *endp = NULL;
            errno = 0;
            long card_num = strtol(line, &endp, 10);
            if (errno != ERANGE && endp != line && card_num >= 1 && card_num <= 31) {
                char usbid_rel[64];
                snprintf(usbid_rel, sizeof(usbid_rel), "/proc/asound/card%ld/usbid", card_num);
                bool has_usbid = file_exists_under(sysroot, usbid_rel);
                bool is_dp_hdmi = (strstr(line, "HDMI") != NULL ||
                                   strstr(line, "DisplayPort") != NULL ||
                                   strstr(line, "DP-Audio") != NULL ||
                                   strstr(line, "xring-dp") != NULL);
                bool is_usb = !is_dp_hdmi &&
                              (has_usbid ||
                               strstr(line, "USB-Audio") != NULL ||
                               strstr(line, "USB Audio") != NULL ||
                               strstr(line, "USB") != NULL ||
                               strstr(line, "Type-C") != NULL ||
                               strstr(line, "Headset") != NULL ||
                               strstr(line, "DAC") != NULL);
                char pcm_p[64], pcm_c[64], proc_p[64], proc_c[64];
                snprintf(pcm_p, sizeof(pcm_p), "/dev/snd/pcmC%ldD0p", card_num);
                snprintf(pcm_c, sizeof(pcm_c), "/dev/snd/pcmC%ldD0c", card_num);
                snprintf(proc_p, sizeof(proc_p), "/proc/asound/card%ld/pcm0p", card_num);
                snprintf(proc_c, sizeof(proc_c), "/proc/asound/card%ld/pcm0c", card_num);
                bool has_dev_p = file_exists_under(sysroot, pcm_p);
                bool has_dev_c = file_exists_under(sysroot, pcm_c);
                bool has_p = has_dev_p || file_exists_under(sysroot, proc_p);
                bool has_c = has_dev_c || file_exists_under(sysroot, proc_c);
                if (is_usb) {
                    res->usb_card_idx = (int)card_num;
                    res->usb_has_playback = has_p ? 1 : 0;
                    res->usb_has_capture = has_c ? 1 : 0;
                    res->usb_dev_node_ready = (has_dev_p ? 1 : 0) | (has_dev_c ? 2 : 0);
                    const char *colon = strchr(line, ':');
                    const char *name = colon ? colon + 1 : line;
                    while (*name == ' ' || *name == '\t') ++name;
                    snprintf(res->usb_card_name, sizeof(res->usb_card_name), "%s", name);
                    probe_usb_dac_stream0_summary(sysroot, (int)card_num, res);
                    /* Fallback only if neither /dev/snd nor stream0 gave any direction clue */
                    if (!res->usb_has_playback && !res->usb_has_capture) {
                        res->usb_has_playback = 1;
                    }
                    return;
                }
            }
        }
        line = strtok_r(NULL, "\n", &saveptr);
    }
}

static void typec_audio_routing_config_init_defaults(struct typec_audio_routing_config *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->loaded_from = 0;
    cfg->priority[0] = TYPEC_SLOT_USB_DIGITAL;
    cfg->priority[1] = TYPEC_SLOT_ANALOG_4POLE;
    cfg->priority[2] = TYPEC_SLOT_ANALOG_3POLE;
    cfg->priority[3] = TYPEC_SLOT_SPEAKER;
    cfg->out_id[TYPEC_SLOT_USB_DIGITAL]  = DIJUN_AUDIO_ROUTE_USB_HEADSET;
    cfg->in_id[TYPEC_SLOT_USB_DIGITAL]   = DIJUN_AUDIO_ROUTE_USB_MIC;
    cfg->out_id[TYPEC_SLOT_ANALOG_4POLE] = DIJUN_AUDIO_ROUTE_WIRED_HEADSET;
    cfg->in_id[TYPEC_SLOT_ANALOG_4POLE]  = DIJUN_AUDIO_ROUTE_HEADSET_MIC;
    cfg->out_id[TYPEC_SLOT_ANALOG_3POLE] = DIJUN_AUDIO_ROUTE_WIRED_HEADPHN;
    cfg->in_id[TYPEC_SLOT_ANALOG_3POLE]  = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
    cfg->out_id[TYPEC_SLOT_SPEAKER]      = DIJUN_AUDIO_ROUTE_SPEAKER;
    cfg->in_id[TYPEC_SLOT_SPEAKER]       = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
    snprintf(cfg->audio_bridge_sock, sizeof(cfg->audio_bridge_sock), "%s", DIJUN_DEFAULT_AUDIO_SOCK);
    snprintf(cfg->analog_switch_sysfs, sizeof(cfg->analog_switch_sysfs), "%s*%s",
             DIJUN_TYPEC_I2C_SYSFS_PREFIX, DIJUN_TYPEC_I2C_SYSFS_SUFFIX);
}

static bool typec_routing_is_safe_label(const char *s, size_t max_len, bool allow_space, bool allow_at_comma) {
    if (!s || s[0] == '\0') return false;
    size_t n = 0u;
    for (; s[n] != '\0'; ++n) {
        if (n >= max_len) return false;
        unsigned char c = (unsigned char)s[n];
        bool ok = (isalnum(c) != 0 || c == '.' || c == '_' || c == '-');
        if (allow_space && c == ' ') ok = true;
        if (allow_at_comma && (c == '@' || c == ',')) ok = true;
        if (!ok) return false;
    }
    return n > 0u;
}

static bool typec_routing_validate_sock(const char *val) {
    if (!val) return false;
    const size_t pfx_len = strlen(DIJUN_TYPEC_AUDIO_SOCK_PREFIX);
    size_t vlen = strlen(val);
    if (vlen <= pfx_len || vlen >= 108u) return false;
    if (memcmp(val, DIJUN_TYPEC_AUDIO_SOCK_PREFIX, pfx_len) != 0) return false;
    if (path_has_dotdot(val)) return false;
    const char *leaf = val + pfx_len;
    if (leaf[0] == '\0' || strcmp(leaf, ".") == 0) return false;
    for (size_t i = 0u; leaf[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)leaf[i];
        if (!(isalnum(c) != 0 || c == '.' || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

static bool typec_routing_validate_i2c_sysfs(const char *val, char *dev_out, size_t dev_cap, bool *is_exact) {
    if (!val || !dev_out || dev_cap == 0u || !is_exact) return false;
    dev_out[0] = '\0';
    *is_exact = false;
    const size_t pfx_len = strlen(DIJUN_TYPEC_I2C_SYSFS_PREFIX);
    const size_t sfx_len = strlen(DIJUN_TYPEC_I2C_SYSFS_SUFFIX);
    size_t vlen = strlen(val);
    if (vlen <= pfx_len + sfx_len || vlen >= 128u) return false;
    if (memcmp(val, DIJUN_TYPEC_I2C_SYSFS_PREFIX, pfx_len) != 0) return false;
    if (memcmp(val + vlen - sfx_len, DIJUN_TYPEC_I2C_SYSFS_SUFFIX, sfx_len) != 0) return false;
    if (path_has_dotdot(val)) return false;
    const char *mid = val + pfx_len;
    size_t mlen = vlen - pfx_len - sfx_len;
    if (mlen == 1u && mid[0] == '*') {
        return true;
    }
    /* Strict <bus:1..4 dec>-<addr:4 hex> */
    size_t dash = 0u;
    while (dash < mlen && mid[dash] != '-') {
        if (!isdigit((unsigned char)mid[dash])) return false;
        dash++;
    }
    if (dash < 1u || dash > 4u || dash >= mlen) return false;
    size_t addr_len = mlen - dash - 1u;
    if (addr_len != 4u) return false;
    for (size_t i = dash + 1u; i < mlen; ++i) {
        if (!isxdigit((unsigned char)mid[i])) return false;
    }
    if (mlen >= dev_cap) return false;
    memcpy(dev_out, mid, mlen);
    dev_out[mlen] = '\0';
    *is_exact = true;
    return true;
}

static int typec_routing_slot_from_name(const char *name, size_t nlen) {
    if (nlen == 19u && memcmp(name, "usb_headset_digital", 19u) == 0) return TYPEC_SLOT_USB_DIGITAL;
    if (nlen == 26u && memcmp(name, "wired_headset_analog_4pole", 26u) == 0) return TYPEC_SLOT_ANALOG_4POLE;
    if (nlen == 28u && memcmp(name, "wired_headphone_analog_3pole", 28u) == 0) return TYPEC_SLOT_ANALOG_3POLE;
    if (nlen == 15u && memcmp(name, "speaker_builtin", 15u) == 0) return TYPEC_SLOT_SPEAKER;
    return -1;
}

static bool typec_routing_valid_out_id(long v) {
    return (v == DIJUN_AUDIO_ROUTE_SPEAKER ||
            v == DIJUN_AUDIO_ROUTE_EARPIECE ||
            v == DIJUN_AUDIO_ROUTE_WIRED_HEADSET ||
            v == DIJUN_AUDIO_ROUTE_WIRED_HEADPHN ||
            v == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
            v == DIJUN_AUDIO_ROUTE_DP_AUX);
}

static bool typec_routing_valid_in_id(long v) {
    return (v == DIJUN_AUDIO_ROUTE_BUILTIN_MIC ||
            v == DIJUN_AUDIO_ROUTE_BACK_MIC ||
            v == DIJUN_AUDIO_ROUTE_HEADSET_MIC ||
            v == DIJUN_AUDIO_ROUTE_USB_MIC);
}

/* Fail-Closed regular-file reader for routing config: rejects symlinks on every component,
 * non-regular nodes (FIFO/dir/chr), files > DIJUN_TYPEC_ROUTING_CONF_MAX_BYTES, and NUL bytes. */
static int read_routing_conf_strict(const char *path, char *buf, size_t buf_cap) {
    if (!path || !buf || buf_cap < DIJUN_TYPEC_ROUTING_CONF_MAX_BYTES + 2u) return -EINVAL;
    char leaf[256];
    int dfd = open_parent_opath(path, leaf, sizeof(leaf), false);
    if (dfd < 0) return dfd;
    int fd = openat(dfd, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int oerr = (fd < 0) ? -errno : 0;
    close(dfd);
    if (fd < 0) return oerr ? oerr : -ENOENT;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)DIJUN_TYPEC_ROUTING_CONF_MAX_BYTES) {
        close(fd);
        return -EFBIG;
    }
    size_t got = 0u;
    size_t limit = DIJUN_TYPEC_ROUTING_CONF_MAX_BYTES + 1u;
    while (got < limit) {
        ssize_t n = read(fd, buf + got, limit - got);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        int rerr = -errno;
        close(fd);
        return rerr ? rerr : -EIO;
    }
    close(fd);
    if (got > DIJUN_TYPEC_ROUTING_CONF_MAX_BYTES) return -EFBIG;
    if (got > 0u && memchr(buf, '\0', got) != NULL) return -EINVAL;
    buf[got] = '\0';
    return 0;
}

int typec_audio_load_routing_config(const char *sysroot, struct typec_audio_routing_config *cfg);
int typec_audio_load_routing_config(const char *sysroot, struct typec_audio_routing_config *cfg) {
    if (!cfg) return -EINVAL;
    typec_audio_routing_config_init_defaults(cfg);

    char p[PATH_MAX];
    char buf[DIJUN_TYPEC_ROUTING_CONF_MAX_BYTES + 2u];
    int src_kind = 0;
    int rc = join_root(p, sizeof(p), sysroot, DIJUN_TYPEC_ROUTING_CONF_DATA_REL);
    if (rc == 0) {
        rc = read_routing_conf_strict(p, buf, sizeof(buf));
        if (rc == 0) {
            src_kind = 1;
        } else if (rc == -ENOENT || rc == -ENOTDIR) {
            rc = join_root(p, sizeof(p), sysroot, DIJUN_TYPEC_ROUTING_CONF_VENDOR_REL);
            if (rc == 0) {
                rc = read_routing_conf_strict(p, buf, sizeof(buf));
                if (rc == 0) {
                    src_kind = 2;
                } else if (rc != -ENOENT && rc != -ENOTDIR) {
                    cfg->rejected_fields++;
                    return rc;
                }
            }
        } else {
            /* Existing /data config is symlink, FIFO, dir, oversized, or contains NUL: Fail-Closed. */
            cfg->rejected_fields++;
            return rc;
        }
    }
    if (src_kind == 0) {
        return 0;
    }
    cfg->loaded_from = src_kind;

    enum { SEC_NONE = 0, SEC_DEVICE = 1, SEC_PRIORITY = 2, SEC_ROUTE_MAP = 3, SEC_UNKNOWN = 4 } sec = SEC_NONE;
    uint8_t pending_prio[TYPEC_SLOT_COUNT];
    memcpy(pending_prio, cfg->priority, sizeof(pending_prio));
    uint32_t seen_rank = 0u;
    uint32_t seen_slot = 0u;
    bool prio_bad = false;

    char *cur = buf;
    while (*cur != '\0') {
        char *nl = cur;
        while (*nl != '\0' && *nl != '\n') nl++;
        size_t raw_len = (size_t)(nl - cur);
        bool had_nl = (*nl == '\n');
        if (had_nl) *nl = '\0';
        char *next = had_nl ? (nl + 1) : nl;

        if (raw_len > 256u) {
            cfg->rejected_fields++;
            cur = next;
            continue;
        }
        char *line = cur;
        while (*line == ' ' || *line == '\t') line++;
        trim_kv_token(line);
        if (*line == '\0') {
            cur = next;
            continue;
        }
        if (*line == '[') {
            size_t llen = strlen(line);
            if (llen >= 3u && line[llen - 1u] == ']') {
                if (strcmp(line, "[device]") == 0) sec = SEC_DEVICE;
                else if (strcmp(line, "[priority]") == 0) sec = SEC_PRIORITY;
                else if (strcmp(line, "[route_map]") == 0) sec = SEC_ROUTE_MAP;
                else {
                    sec = SEC_UNKNOWN;
                    cfg->rejected_fields++;
                }
            } else {
                sec = SEC_UNKNOWN;
                cfg->rejected_fields++;
            }
            cur = next;
            continue;
        }
        char *eq = strchr(line, '=');
        if (!eq) {
            cfg->rejected_fields++;
            cur = next;
            continue;
        }
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim_kv_token(key);
        while (*val == ' ' || *val == '\t') val++;
        trim_kv_token(val);

        if (sec == SEC_DEVICE) {
            if (strcmp(key, "audio_bridge_sock") == 0) {
                if (typec_routing_validate_sock(val)) {
                    snprintf(cfg->audio_bridge_sock, sizeof(cfg->audio_bridge_sock), "%s", val);
                    cfg->has_sock_override = true;
                    cfg->valid_fields++;
                } else {
                    cfg->rejected_fields++;
                }
            } else if (strcmp(key, "analog_switch_sysfs") == 0) {
                char dev_tmp[32];
                bool exact = false;
                if (typec_routing_validate_i2c_sysfs(val, dev_tmp, sizeof(dev_tmp), &exact)) {
                    snprintf(cfg->analog_switch_sysfs, sizeof(cfg->analog_switch_sysfs), "%s", val);
                    snprintf(cfg->analog_switch_i2c_dev, sizeof(cfg->analog_switch_i2c_dev), "%s", dev_tmp);
                    cfg->has_exact_i2c_dev = exact;
                    cfg->valid_fields++;
                } else {
                    cfg->rejected_fields++;
                }
            } else if (strcmp(key, "platform") == 0 ||
                       strcmp(key, "analog_switch_dt") == 0 ||
                       strcmp(key, "analog_switch_compat") == 0) {
                if (typec_routing_is_safe_label(val, 64u, false, true)) {
                    cfg->valid_fields++;
                } else {
                    cfg->rejected_fields++;
                }
            } else {
                cfg->rejected_fields++;
            }
        } else if (sec == SEC_PRIORITY) {
            long rank = 0l;
            int slot = typec_routing_slot_from_name(val, strlen(val));
            if (parse_long_strict(key, &rank) && rank >= 1l && rank <= (long)TYPEC_SLOT_COUNT && slot >= 0) {
                uint32_t rbit = 1u << (uint32_t)(rank - 1l);
                uint32_t sbit = 1u << (uint32_t)slot;
                if ((seen_rank & rbit) != 0u || (seen_slot & sbit) != 0u) {
                    prio_bad = true;
                    cfg->rejected_fields++;
                } else {
                    seen_rank |= rbit;
                    seen_slot |= sbit;
                    pending_prio[rank - 1l] = (uint8_t)slot;
                    cfg->valid_fields++;
                }
            } else {
                prio_bad = true;
                cfg->rejected_fields++;
            }
        } else if (sec == SEC_ROUTE_MAP) {
            char *dot = strchr(key, '.');
            int slot = dot ? typec_routing_slot_from_name(key, (size_t)(dot - key)) : -1;
            const char *field = dot ? (dot + 1) : "";
            long rv = 0l;
            if (slot >= 0 && strcmp(field, "out_id") == 0 && parse_long_strict(val, &rv) &&
                typec_routing_valid_out_id(rv)) {
                cfg->out_id[slot] = (uint32_t)rv;
                cfg->valid_fields++;
            } else if (slot >= 0 && strcmp(field, "in_id") == 0 && parse_long_strict(val, &rv) &&
                       typec_routing_valid_in_id(rv)) {
                cfg->in_id[slot] = (uint32_t)rv;
                cfg->valid_fields++;
            } else if (slot >= 0 && (strcmp(field, "xml_out") == 0 || strcmp(field, "xml_in") == 0) &&
                       typec_routing_is_safe_label(val, 64u, true, false)) {
                cfg->valid_fields++;
            } else {
                cfg->rejected_fields++;
            }
        } else {
            cfg->rejected_fields++;
        }
        cur = next;
    }

    if (!prio_bad && seen_rank == 0x0Fu && seen_slot == 0x0Fu &&
        pending_prio[TYPEC_SLOT_COUNT - 1u] == TYPEC_SLOT_SPEAKER) {
        memcpy(cfg->priority, pending_prio, sizeof(cfg->priority));
    } else if (seen_rank != 0u && !prio_bad) {
        cfg->rejected_fields++;
    }
    return 0;
}

static bool probe_fsa4480_try_entry(const char *dir_path, const char *ent_name,
                                    struct typec_audio_probe_result *res) {
    char fpath[PATH_MAX];
    char buf[128];
    int n = snprintf(fpath, sizeof(fpath), "%s/%s/audio_sw_switch_mode", dir_path, ent_name);
    if (n <= 0 || (size_t)n >= sizeof(fpath)) return false;
    if (read_small_file(fpath, buf, sizeof(buf)) != 0) return false;
    snprintf(res->fsa_sysfs_path, sizeof(res->fsa_sysfs_path), "%s", fpath);
    trim_kv_token(buf);
    if (strstr(buf, "HEADSET_MODE") != NULL || strstr(buf, ": 3") != NULL || strcmp(buf, "3") == 0) {
        res->fsa_switch_mode = 3;
        res->pole_standard = POLE_STD_CTIA;
        if (strstr(buf, "OMTP") != NULL) {
            res->pole_standard = POLE_STD_OMTP;
        } else {
            char ppath[PATH_MAX], pbuf[64];
            int pn = snprintf(ppath, sizeof(ppath), "%s/%s/mic_gnd_swap", dir_path, ent_name);
            long swap_v = 0l;
            if (pn > 0 && (size_t)pn < sizeof(ppath) &&
                read_small_file(ppath, pbuf, sizeof(pbuf)) == 0 &&
                parse_long_strict(pbuf, &swap_v) && swap_v != 0l) {
                res->pole_standard = POLE_STD_OMTP;
            }
        }
    } else if (strstr(buf, "USB_MODE") != NULL || strstr(buf, ": 2") != NULL || strcmp(buf, "2") == 0) {
        res->fsa_switch_mode = 2;
    } else if (strstr(buf, "NOT_CONNECTED") != NULL || strstr(buf, ": 1") != NULL || strcmp(buf, "1") == 0) {
        res->fsa_switch_mode = 1;
    }
    return true;
}

static void probe_fsa4480_switch(const char *sysroot, struct typec_audio_probe_result *res) {
    char dir_path[PATH_MAX];
    res->fsa_switch_mode = 0;
    res->pole_standard = POLE_STD_UNKNOWN;
    res->fsa_sysfs_path[0] = '\0';

    if (join_root(dir_path, sizeof(dir_path), sysroot, "/sys/bus/i2c/devices") != 0) return;
    if (res->routing_cfg.has_exact_i2c_dev && res->routing_cfg.analog_switch_i2c_dev[0] != '\0') {
        if (probe_fsa4480_try_entry(dir_path, res->routing_cfg.analog_switch_i2c_dev, res)) {
            return;
        }
    }
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *ent = NULL;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (probe_fsa4480_try_entry(dir_path, ent->d_name, res)) {
            break;
        }
    }
    closedir(d);
}

static void probe_extcon_and_h2w(const char *sysroot, struct typec_audio_probe_result *res) {
    res->extcon_headphone = 0;
    res->extcon_microphone = 0;
    res->h2w_state = 0;
    res->typec_host_active = 0;

    char ext_dir[PATH_MAX];
    if (join_root(ext_dir, sizeof(ext_dir), sysroot, "/sys/class/extcon") == 0) {
        DIR *d = opendir(ext_dir);
        if (d) {
            struct dirent *ent = NULL;
            while ((ent = readdir(d)) != NULL) {
                if (ent->d_name[0] == '.') continue;
                char spath[PATH_MAX];
                char buf[512];
                int n = snprintf(spath, sizeof(spath), "%s/%s/state", ext_dir, ent->d_name);
                if (n <= 0 || (size_t)n >= sizeof(spath)) continue;
                if (read_small_file(spath, buf, sizeof(buf)) == 0) {
                    if (strstr(buf, "HEADPHONE=1") != NULL || strstr(buf, "LINE-OUT=1") != NULL) {
                        res->extcon_headphone = 1;
                    }
                    if (strstr(buf, "MICROPHONE=1") != NULL) {
                        res->extcon_microphone = 1;
                    }
                    if (strstr(buf, "USB-HOST=1") != NULL || strstr(buf, "USB_HOST=1") != NULL) {
                        res->typec_host_active = 1;
                    }
                }
            }
            closedir(d);
        }
    }

    char h2w_path[PATH_MAX];
    char hbuf[64];
    long h2w_v = 0l;
    if (join_root(h2w_path, sizeof(h2w_path), sysroot, "/sys/class/switch/h2w/state") == 0 &&
        read_small_file(h2w_path, hbuf, sizeof(hbuf)) == 0 &&
        parse_long_strict(hbuf, &h2w_v) && h2w_v >= 0l && h2w_v <= 16l) {
        res->h2w_state = (int)h2w_v;
    }
    /* BUG-USB-2B: strictly read-only fallback when Linux 6.18 reports host role via typec class
     * without an extcon USB-HOST=1 entry (never writes data_role). */
    if (!res->typec_host_active) {
        char dr_path[PATH_MAX];
        char dr_buf[64];
        if (join_root(dr_path, sizeof(dr_path), sysroot, "/sys/class/typec/port0/data_role") == 0 &&
            read_small_file(dr_path, dr_buf, sizeof(dr_buf)) == 0 &&
            strstr(dr_buf, "[host]") != NULL) {
            res->typec_host_active = 1;
        }
    }
}

/* BUG-USB-2B + R3P3-B Layer C: Multi-source Type-C analog audio accessory sync.
 *   - Fixes Linux 6.18 sysfs path (/sys/class/typec/port0-partner/accessory_mode)
 *     and adds Xiaomi MCA /sys/class/xm_power/typec/{typec_mode==8,typec_accessory_mode==1};
 *   - Switches fsa4480 to HEADSET_MODE("3") ONLY when analog audio accessory is active
 *     and NO digital USB audio card is present (never disrupts digital USB/DSD DACs);
 *   - Fixes unplug restore: reliably switches fsa4480 back to USB_MODE("2") whenever
 *     all analog sources clear (no longer gated on non-existent port0/accessory_mode=="none"). */
static void sync_typec_analog_accessory(const char *sysroot, struct typec_audio_probe_result *res) {
    char p[PATH_MAX], buf[64] = {0};
    bool any_sysfs_seen = false;
    res->typec_accessory_audio = 0;

    static const char *const kAccPaths[3] = {
        "/sys/class/typec/port0-partner/accessory_mode",
        "/sys/class/typec/port0/accessory_mode",
        "/sys/class/typec/port0/port0-partner/accessory_mode",
    };
    for (size_t i = 0u; i < 3u; ++i) {
        buf[0] = '\0';
        if (join_root(p, sizeof(p), sysroot, kAccPaths[i]) == 0 &&
            read_small_file(p, buf, sizeof(buf)) == 0) {
            any_sysfs_seen = true;
            trim_kv_token(buf);
            if (strstr(buf, "audio") != NULL) {
                res->typec_accessory_audio = 1;
            }
        }
    }

    long lv = 0l;
    buf[0] = '\0';
    if (join_root(p, sizeof(p), sysroot, "/sys/class/xm_power/typec/typec_mode") == 0 &&
        read_small_file(p, buf, sizeof(buf)) == 0) {
        any_sysfs_seen = true;
        trim_kv_token(buf);
        if (parse_long_strict(buf, &lv) && lv == 8l) {
            res->typec_accessory_audio = 1;
        }
    }
    buf[0] = '\0';
    if (join_root(p, sizeof(p), sysroot, "/sys/class/xm_power/typec/typec_accessory_mode") == 0 &&
        read_small_file(p, buf, sizeof(buf)) == 0) {
        any_sysfs_seen = true;
        trim_kv_token(buf);
        if (parse_long_strict(buf, &lv) && lv == 1l) {
            res->typec_accessory_audio = 1;
        }
    }

    bool digital_usb_present = (res->usb_card_idx >= 1);
    if (res->typec_accessory_audio && !digital_usb_present) {
        if (res->fsa_sysfs_path[0] != '\0' && res->fsa_switch_mode != 3) {
            if (write_small_file(res->fsa_sysfs_path, "3") == 0) {
                probe_fsa4480_switch(sysroot, res);
                if (res->fsa_switch_mode != 3) {
                    res->fsa_switch_mode = 3;
                    if (res->pole_standard == POLE_STD_UNKNOWN) res->pole_standard = POLE_STD_CTIA;
                }
            }
        }
    } else if (res->fsa_sysfs_path[0] != '\0' && res->fsa_switch_mode == 3 &&
               (digital_usb_present ||
                (any_sysfs_seen && !res->typec_accessory_audio &&
                 res->extcon_headphone == 0 && res->h2w_state == 0))) {
        if (write_small_file(res->fsa_sysfs_path, "2") == 0) {
            res->fsa_switch_mode = 2;
            res->pole_standard = POLE_STD_UNKNOWN;
        }
    }
}

static void probe_dp_audio_state(const char *sysroot, struct typec_audio_probe_result *res) {
    char p[PATH_MAX];
    char buf[1024];
    res->dp_connected = 0;
    res->dp_audio_sink = 0;
    res->dp_sad_count = 0;
    res->dp_max_channels = 0;
    res->dp_sample_rates_mask = 0u;

    bool loaded = false;
    if (join_root(p, sizeof(p), sysroot, DIJUN_DP_AUDIO_STATE_REL) == 0 &&
        read_small_file_strict(p, buf, sizeof(buf)) == 0) {
        loaded = true;
    } else if (join_root(p, sizeof(p), sysroot, DIJUN_DP_AUDIO_STATE_FB_REL) == 0 &&
               read_small_file_strict(p, buf, sizeof(buf)) == 0) {
        loaded = true;
    }
    if (!loaded) return;

    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\r\n", &saveptr); line != NULL;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        while (*line == ' ' || *line == '\t') ++line;
        if (*line == '#' || *line == '\0') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim_kv_token(key);
        while (*val == ' ' || *val == '\t') ++val;
        trim_kv_token(val);

        long lv = 0l;
        if (strcmp(key, "connected") == 0) {
            if (parse_long_strict(val, &lv)) res->dp_connected = (lv != 0l) ? 1 : 0;
        } else if (strcmp(key, "audio_sink") == 0) {
            if (parse_long_strict(val, &lv)) res->dp_audio_sink = (lv != 0l) ? 1 : 0;
        } else if (strcmp(key, "sad_count") == 0) {
            if (parse_long_strict(val, &lv) && lv >= 0l && lv <= 64l) res->dp_sad_count = (int)lv;
        } else if (strcmp(key, "max_channels") == 0) {
            if (parse_long_strict(val, &lv) && lv >= 0l && lv <= 32l) res->dp_max_channels = (int)lv;
        } else if (strcmp(key, "sample_rates_mask") == 0) {
            char *endp = NULL;
            errno = 0;
            unsigned long uv = strtoul(val, &endp, 0);
            if (errno != ERANGE && endp != val && *endp == '\0' && uv <= UINT32_MAX) {
                res->dp_sample_rates_mask = (uint32_t)uv;
            }
        }
    }
}

static void probe_dp_audio_policy(const char *sysroot, struct typec_audio_probe_result *res) {
    char p[PATH_MAX];
    char buf[1024];
    res->dp_policy = DP_POLICY_AUTO;
    res->dp_bit_exact_lpcm = 1;
    res->dp_hpd_debounce_ms = DIJUN_DP_HPD_DEBOUNCE_DEFAULT_MS;

    if (join_root(p, sizeof(p), sysroot, DIJUN_DP_AUDIO_POLICY_REL) != 0) return;
    if (read_small_file_strict(p, buf, sizeof(buf)) != 0) return;

    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\r\n", &saveptr); line != NULL;
         line = strtok_r(NULL, "\r\n", &saveptr)) {
        while (*line == ' ' || *line == '\t') ++line;
        if (*line == '#' || *line == '\0') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim_kv_token(key);
        while (*val == ' ' || *val == '\t') ++val;
        trim_kv_token(val);

        long lv = 0l;
        if (strcmp(key, "policy") == 0) {
            if (strcmp(val, "dp_sink") == 0) res->dp_policy = DP_POLICY_DP_SINK;
            else if (strcmp(val, "phone_speaker") == 0) res->dp_policy = DP_POLICY_PHONE_SPEAKER;
            else if (strcmp(val, "auto") == 0) res->dp_policy = DP_POLICY_AUTO;
        } else if (strcmp(key, "bit_exact_lpcm") == 0) {
            if (parse_long_strict(val, &lv)) res->dp_bit_exact_lpcm = (lv != 0l) ? 1 : 0;
        } else if (strcmp(key, "hpd_debounce_ms") == 0) {
            if (parse_long_strict(val, &lv)) {
                if (lv < 0l) lv = 0l;
                if (lv > (long)DIJUN_DP_HPD_DEBOUNCE_MAX_MS) lv = (long)DIJUN_DP_HPD_DEBOUNCE_MAX_MS;
                res->dp_hpd_debounce_ms = (uint32_t)lv;
            }
        }
    }
}

void typec_dp_debouncer_init(struct typec_dp_debouncer *db, bool initial_dp_ready, uint32_t debounce_ms) {
    if (!db) return;
    memset(db, 0, sizeof(*db));
    db->initialized = true;
    db->committed_ready = initial_dp_ready;
    db->pending_active = false;
    db->pending_target = initial_dp_ready;
    db->pending_since_ms = 0ull;
    db->debounce_ms = debounce_ms > DIJUN_DP_HPD_DEBOUNCE_MAX_MS ? DIJUN_DP_HPD_DEBOUNCE_MAX_MS : debounce_ms;
}

bool typec_dp_debouncer_update(struct typec_dp_debouncer *db, bool raw_dp_ready, uint64_t now_ms,
                               uint32_t debounce_ms, bool *out_effective_ready) {
    if (!db) {
        if (out_effective_ready) *out_effective_ready = raw_dp_ready;
        return false;
    }
    uint32_t eff_ms = debounce_ms > DIJUN_DP_HPD_DEBOUNCE_MAX_MS ? DIJUN_DP_HPD_DEBOUNCE_MAX_MS : debounce_ms;
    db->debounce_ms = eff_ms;
    if (!db->initialized) {
        typec_dp_debouncer_init(db, raw_dp_ready, eff_ms);
        if (out_effective_ready) *out_effective_ready = db->committed_ready;
        return true;
    }
    if (raw_dp_ready == db->committed_ready) {
        db->pending_active = false;
        db->pending_target = db->committed_ready;
        if (out_effective_ready) *out_effective_ready = db->committed_ready;
        return false;
    }
    if (!db->pending_active || db->pending_target != raw_dp_ready) {
        db->pending_active = true;
        db->pending_target = raw_dp_ready;
        db->pending_since_ms = now_ms;
    }
    if (eff_ms == 0u || (now_ms >= db->pending_since_ms && (now_ms - db->pending_since_ms) >= (uint64_t)eff_ms)) {
        db->committed_ready = raw_dp_ready;
        db->pending_active = false;
        if (out_effective_ready) *out_effective_ready = db->committed_ready;
        return true;
    }
    if (out_effective_ready) *out_effective_ready = db->committed_ready;
    return false;
}

int typec_dp_debouncer_next_timeout_ms(const struct typec_dp_debouncer *db, uint64_t now_ms, int default_ms) {
    if (!db || !db->initialized || !db->pending_active) return default_ms;
    uint64_t elapsed = (now_ms >= db->pending_since_ms) ? (now_ms - db->pending_since_ms) : 0ull;
    if (elapsed >= (uint64_t)db->debounce_ms) return 10;
    uint64_t rem = (uint64_t)db->debounce_ms - elapsed;
    if (default_ms >= 0 && rem > (uint64_t)default_ms) return default_ms;
    return (rem < 10ull) ? 10 : (int)rem;
}

static void select_hardware_route(struct typec_audio_probe_result *res, bool dp_ready_effective) {
    struct typec_audio_routing_config def_cfg;
    const struct typec_audio_routing_config *cfg = &res->routing_cfg;
    if (cfg->out_id[TYPEC_SLOT_SPEAKER] == 0u) {
        typec_audio_routing_config_init_defaults(&def_cfg);
        cfg = &def_cfg;
    }
    bool usb_active = (res->usb_card_idx >= 1 && res->usb_has_playback);
    bool analog_present = (res->fsa_switch_mode == 3 || res->extcon_headphone ||
                           res->h2w_state == 1 || res->h2w_state == 2);
    bool has_mic = analog_present &&
                   (res->extcon_microphone != 0 || res->h2w_state == 1 ||
                    (res->fsa_switch_mode == 3 && res->h2w_state != 2));

    for (size_t i = 0u; i < TYPEC_SLOT_COUNT; ++i) {
        uint8_t slot = cfg->priority[i];
        if (slot == TYPEC_SLOT_USB_DIGITAL && usb_active) {
            res->selected_out_route = cfg->out_id[TYPEC_SLOT_USB_DIGITAL];
            res->selected_in_route = res->usb_has_capture
                                         ? cfg->in_id[TYPEC_SLOT_USB_DIGITAL]
                                         : cfg->in_id[TYPEC_SLOT_SPEAKER];
            snprintf(res->reason, sizeof(res->reason),
                     res->usb_dac_bit_perfect_ready ? "usb_dac_bitperfect_card%d" : "digital_usb_audio_card%d",
                     res->usb_card_idx);
            return;
        }
        if (slot == TYPEC_SLOT_ANALOG_4POLE && analog_present && has_mic) {
            res->selected_out_route = cfg->out_id[TYPEC_SLOT_ANALOG_4POLE];
            res->selected_in_route = cfg->in_id[TYPEC_SLOT_ANALOG_4POLE];
            snprintf(res->reason, sizeof(res->reason), "analog_fsa4480_4pole_%s",
                     res->pole_standard == POLE_STD_OMTP ? "omtp" : "ctia");
            return;
        }
        if (slot == TYPEC_SLOT_ANALOG_3POLE && analog_present && !has_mic) {
            res->selected_out_route = cfg->out_id[TYPEC_SLOT_ANALOG_3POLE];
            res->selected_in_route = cfg->in_id[TYPEC_SLOT_ANALOG_3POLE];
            snprintf(res->reason, sizeof(res->reason), "analog_fsa4480_3pole_headphone");
            return;
        }
    }

    if (dp_ready_effective && res->dp_policy != DP_POLICY_PHONE_SPEAKER) {
        res->selected_out_route = DIJUN_AUDIO_ROUTE_DP_AUX;
        res->selected_in_route = cfg->in_id[TYPEC_SLOT_SPEAKER];
        snprintf(res->reason, sizeof(res->reason), "%s",
                 res->dp_policy == DP_POLICY_DP_SINK ? "dp1_mi2s0_policy_dp_sink" : "dp1_mi2s0_auto");
    } else {
        res->selected_out_route = cfg->out_id[TYPEC_SLOT_SPEAKER];
        res->selected_in_route = cfg->in_id[TYPEC_SLOT_SPEAKER];
        snprintf(res->reason, sizeof(res->reason), "%s",
                 (dp_ready_effective && res->dp_policy == DP_POLICY_PHONE_SPEAKER)
                     ? "dp1_policy_phone_speaker"
                     : "no_wired_headset_fallback_speaker");
    }
}

static void map_route_to_pnp_fields(uint32_t out_route, uint32_t in_route, int usb_card_idx,
                                    int *out_pnp_dev, int *out_ohos_dev, int *out_has_mic,
                                    int *out_card_idx, const char **out_ev_name) {
    switch (out_route) {
    case DIJUN_AUDIO_ROUTE_WIRED_HEADSET:
        *out_pnp_dev = 4; *out_ohos_dev = 3; *out_has_mic = 1;
        *out_card_idx = 0; *out_ev_name = "headset";
        break;
    case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN:
        *out_pnp_dev = 2; *out_ohos_dev = 4; *out_has_mic = 0;
        *out_card_idx = 0; *out_ev_name = "headphone";
        break;
    case DIJUN_AUDIO_ROUTE_USB_HEADSET:
        *out_pnp_dev = 8; *out_ohos_dev = 22;
        *out_has_mic = (in_route == DIJUN_AUDIO_ROUTE_USB_MIC) ? 1 : 0;
        *out_card_idx = (usb_card_idx >= 1) ? usb_card_idx : 1;
        *out_ev_name = "usb_headset";
        break;
    case DIJUN_AUDIO_ROUTE_DP_AUX:
        *out_pnp_dev = 1024; *out_ohos_dev = 27; *out_has_mic = 0;
        *out_card_idx = 0; *out_ev_name = "dp_audio";
        break;
    default:
        *out_pnp_dev = 0; *out_ohos_dev = 2; *out_has_mic = 0;
        *out_card_idx = 0; *out_ev_name = "speaker";
        break;
    }
}

int typec_audio_publish_pnp_state(const char *sysroot,
                                  const struct typec_audio_probe_result *res,
                                  uint32_t prev_out_route,
                                  uint32_t prev_in_route,
                                  int prev_usb_card,
                                  uint64_t seq) {
    if (!res) return -EINVAL;
    int pnp_dev = 0, ohos_dev = 2, has_mic = 0, card_idx = 0;
    const char *ev_name = "headset";
    int ev_type = 2; /* 1=ADD, 2=REMOVE */

    map_route_to_pnp_fields(res->selected_out_route, res->selected_in_route, res->usb_card_idx,
                            &pnp_dev, &ohos_dev, &has_mic, &card_idx, &ev_name);
    if (pnp_dev != 0) {
        ev_type = 1;
    } else {
        int prev_pnp = 0, prev_ohos = 0, prev_mic = 0, prev_card = 0;
        const char *prev_name = "headset";
        map_route_to_pnp_fields(prev_out_route, prev_in_route, prev_usb_card,
                                &prev_pnp, &prev_ohos, &prev_mic, &prev_card, &prev_name);
        pnp_dev  = (prev_pnp != 0) ? prev_pnp : 4;
        ohos_dev = (prev_ohos != 0) ? prev_ohos : 3;
        has_mic  = (prev_pnp != 0) ? prev_mic : 0;
        card_idx = (prev_pnp != 0) ? prev_card : 0;
        ev_name  = (prev_pnp != 0) ? prev_name : "headset";
        ev_type  = 2;
    }

    char state_p[PATH_MAX];
    int jrc = join_root(state_p, sizeof(state_p), sysroot, DIJUN_AUDIO_PNP_STATE_REL);
    if (jrc != 0) return jrc;

    char leaf[256], tmp_leaf[256];
    int dfd = open_parent_opath(state_p, leaf, sizeof(leaf), true);
    if (dfd < 0) return dfd;
    int tn = snprintf(tmp_leaf, sizeof(tmp_leaf), "%s.tmp", leaf);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_leaf)) {
        close(dfd);
        return -ENAMETOOLONG;
    }

    int fd = openat(dfd, tmp_leaf, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
    if (fd < 0) {
        int e = -errno;
        close(dfd);
        return e ? e : -EIO;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        close(dfd);
        return -EINVAL;
    }
    char body[512];
    int n = snprintf(body, sizeof(body),
                     "event_type=%d\n"
                     "pnp_device_type=%d\n"
                     "ohos_device_type=%d\n"
                     "has_mic=%d\n"
                     "card_idx=%d\n"
                     "dev_idx=0\n"
                     "route_id=%u\n"
                     "in_route_id=%u\n"
                     "seq=%llu\n"
                     "name=%s\n"
                     "usb_max_rate_hz=%u\n"
                     "usb_dsd=%d\n"
                     "usb_bit_perfect=%d\n",
                     ev_type, pnp_dev, ohos_dev, has_mic, card_idx,
                     res->selected_out_route, res->selected_in_route,
                     (unsigned long long)seq, ev_name,
                     res->usb_dac_max_rate_hz,
                     res->usb_dac_supports_dsd ? 1 : 0,
                     res->usb_dac_bit_perfect_ready ? 1 : 0);
    int wrc = (n > 0 && (size_t)n < sizeof(body)) ? write_fd_all(fd, body, (size_t)n) : -ENOSPC;
    close(fd);
    if (wrc != 0) {
        (void)unlinkat(dfd, tmp_leaf, 0);
        close(dfd);
        return wrc;
    }
    int rrc = (renameat(dfd, tmp_leaf, dfd, leaf) == 0) ? 0 : -errno;
    if (rrc != 0) {
        (void)unlinkat(dfd, tmp_leaf, 0);
    }
    close(dfd);
    return rrc;
}

static int typec_audio_probe_ex(const char *sysroot, struct typec_audio_probe_result *res,
                                bool probe_hw_i2c, const struct typec_audio_probe_result *cached_hw) {
    if (!res) return -EINVAL;
    memset(res, 0, sizeof(*res));
    (void)typec_audio_load_routing_config(sysroot, &res->routing_cfg);
    probe_usb_audio_cards(sysroot, res);
    bool i2c_cfg_changed = (cached_hw != NULL &&
                            (res->routing_cfg.has_exact_i2c_dev != cached_hw->routing_cfg.has_exact_i2c_dev ||
                             strcmp(res->routing_cfg.analog_switch_i2c_dev,
                                    cached_hw->routing_cfg.analog_switch_i2c_dev) != 0));
    bool do_probe_i2c = (probe_hw_i2c || !cached_hw || i2c_cfg_changed);
    if (do_probe_i2c) {
        probe_fsa4480_switch(sysroot, res);
    } else {
        res->fsa_switch_mode = cached_hw->fsa_switch_mode;
        res->pole_standard = cached_hw->pole_standard;
        snprintf(res->fsa_sysfs_path, sizeof(res->fsa_sysfs_path), "%s", cached_hw->fsa_sysfs_path);
    }
    probe_extcon_and_h2w(sysroot, res);
    if (do_probe_i2c) {
        sync_typec_analog_accessory(sysroot, res);
    }
    probe_dp_audio_state(sysroot, res);
    probe_dp_audio_policy(sysroot, res);

    bool dp_ready = (res->dp_connected != 0 && res->dp_audio_sink != 0);
    select_hardware_route(res, dp_ready);
    return 0;
}

int typec_audio_probe(const char *sysroot, struct typec_audio_probe_result *res) {
    return typec_audio_probe_ex(sysroot, res, true, NULL);
}

static inline bool uevent_tok_eq(const char *tok, size_t tlen, const char *lit, size_t lit_len) {
    return tlen == lit_len && memcmp(tok, lit, lit_len) == 0;
}

static bool typec_audio_uevent_needs_i2c(const char *buf, size_t len) {
    if (!buf || len == 0u) return false;
    bool i2c_subsys = false;
    bool action_hit = false;
    size_t pos = 0u;
    while (pos < len) {
        const char *tok = buf + pos;
        size_t tlen = strnlen(tok, len - pos);
        if (uevent_tok_eq(tok, tlen, "SUBSYSTEM=sound", 15u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=extcon", 16u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=typec", 15u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=usb", 13u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=usb_device", 20u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=switch", 16u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=power_supply", 22u)) {
            i2c_subsys = true;
        }
        if (uevent_tok_eq(tok, tlen, "ACTION=add", 10u) ||
            uevent_tok_eq(tok, tlen, "ACTION=remove", 13u) ||
            uevent_tok_eq(tok, tlen, "ACTION=change", 13u)) {
            action_hit = true;
        }
        if (tlen >= len - pos) break;
        pos += tlen + 1u;
    }
    return i2c_subsys && action_hit;
}

#ifndef DIJUN_TYPEC_AUDIO_LIB
static int open_router_inotify(const char *sysroot) {
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) return -1;
    char cdir[PATH_MAX];
    char leaf_tmp[256];
    int wd = -1;
    if (join_root(cdir, sizeof(cdir), sysroot, DIJUN_DP_AUDIO_CONF_DIR_REL) == 0) {
        int pfd = open_parent_opath(cdir, leaf_tmp, sizeof(leaf_tmp), true);
        if (pfd >= 0) {
            (void)mkdirat(pfd, leaf_tmp, 0775);
            int cfd = openat(pfd, leaf_tmp, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            close(pfd);
            if (cfd >= 0) {
                close(cfd);
                wd = inotify_add_watch(fd, cdir,
                                       IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE |
                                       IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF |
                                       IN_ONLYDIR | IN_DONT_FOLLOW);
            }
        }
    }
    if (wd < 0) {
        close(fd);
        return -1;
    }
    return fd;
}
#endif

bool typec_audio_uevent_is_input(const char *buf, size_t len) {
    if (!buf || len == 0u) return false;
    size_t pos = 0u;
    while (pos < len) {
        const char *tok = buf + pos;
        size_t tlen = strnlen(tok, len - pos);
        if (uevent_tok_eq(tok, tlen, "SUBSYSTEM=input", 15u)) {
            return true;
        }
        if (tlen >= len - pos) break;
        pos += tlen + 1u;
    }
    return false;
}

bool typec_audio_parse_runtime_unplug_hint(const char *sysroot,
                                           uint64_t *out_fallbacks,
                                           int *out_usb_conn,
                                           uint32_t *out_route) {
    char p[PATH_MAX];
    char buf[2048];
    if (out_fallbacks) *out_fallbacks = 0ull;
    if (out_usb_conn) *out_usb_conn = 1;
    if (out_route) *out_route = 0u;
    if (join_root(p, sizeof(p), sysroot, DIJUN_AUDIO_RUNTIME_STATE_REL) != 0) return false;
    if (read_small_file_strict(p, buf, sizeof(buf)) != 0) return false;

    bool found_fb = false;
    char *saveptr = NULL;
    char *line = strtok_r(buf, "\n", &saveptr);
    while (line) {
        if (strncmp(line, "usb_inline_fallbacks=", 21u) == 0) {
            const char *val = line + 21u;
            if (val[0] >= '0' && val[0] <= '9') {
                char *ep = NULL;
                errno = 0;
                unsigned long long v = strtoull(val, &ep, 10);
                if (errno != ERANGE && ep != val && (*ep == '\0' || *ep == '\r' || *ep == ' ')) {
                    if (out_fallbacks) *out_fallbacks = (uint64_t)v;
                    found_fb = true;
                }
            }
        } else if (strncmp(line, "usb_dac_connected=", 18u) == 0) {
            long lv = 0l;
            if (parse_long_strict(line + 18u, &lv) && out_usb_conn) {
                *out_usb_conn = (lv != 0l) ? 1 : 0;
            }
        } else if (strncmp(line, "active_out_route=", 17u) == 0) {
            long lv = 0l;
            if (parse_long_strict(line + 17u, &lv) && lv >= 0l && lv <= 255l && out_route) {
                *out_route = (uint32_t)lv;
            }
        }
        line = strtok_r(NULL, "\n", &saveptr);
    }
    return found_fb;
}

bool typec_audio_uevent_is_usb_audio_add(const char *buf, size_t len);
bool typec_audio_uevent_is_usb_audio_add(const char *buf, size_t len) {
    if (!buf || len == 0u) return false;
    bool is_add = false;
    bool is_usb_or_sound = false;
    size_t pos = 0u;
    while (pos < len) {
        const char *tok = buf + pos;
        size_t tlen = strnlen(tok, len - pos);
        if (uevent_tok_eq(tok, tlen, "ACTION=add", 10u)) {
            is_add = true;
        } else if (uevent_tok_eq(tok, tlen, "SUBSYSTEM=sound", 15u) ||
                   uevent_tok_eq(tok, tlen, "SUBSYSTEM=usb", 13u) ||
                   uevent_tok_eq(tok, tlen, "SUBSYSTEM=usb_device", 20u)) {
            is_usb_or_sound = true;
        }
        if (tlen >= len - pos) break;
        pos += tlen + 1u;
    }
    return is_add && is_usb_or_sound;
}

bool typec_audio_uevent_is_add(const char *buf, size_t len);
bool typec_audio_uevent_is_add(const char *buf, size_t len) {
    return typec_audio_uevent_is_usb_audio_add(buf, len);
}

bool typec_audio_uevent_is_relevant(const char *buf, size_t len) {
    if (!buf || len == 0u) return false;
    bool subsys_hit = false;
    bool action_hit = false;
    size_t pos = 0u;
    while (pos < len) {
        const char *tok = buf + pos;
        size_t tlen = strnlen(tok, len - pos);
        if (uevent_tok_eq(tok, tlen, "SUBSYSTEM=sound", 15u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=extcon", 16u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=typec", 15u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=usb", 13u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=usb_device", 20u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=power_supply", 22u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=switch", 16u) ||
            uevent_tok_eq(tok, tlen, "SUBSYSTEM=drm", 13u)) {
            subsys_hit = true;
        }
        if (uevent_tok_eq(tok, tlen, "ACTION=add", 10u) ||
            uevent_tok_eq(tok, tlen, "ACTION=remove", 13u) ||
            uevent_tok_eq(tok, tlen, "ACTION=change", 13u)) {
            action_hit = true;
        }
        if (tlen >= len - pos) break;
        pos += tlen + 1u;
    }
    return subsys_hit && action_hit;
}

static int typec_connect_audio_sock(const char *sock_path) {
    if (!sock_path || !sock_path[0]) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    return fd;
}

static void typec_audio_sleep_ms(uint32_t ms) {
    if (ms == 0u) return;
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)((ms % 1000u) * 1000000l);
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {
    }
}

static ssize_t typec_recv_seqpacket_msg(int fd, void *buf, size_t cap) {
    if (fd < 0 || !buf || cap < sizeof(struct dijun_sc_hdr)) return -EINVAL;
    ssize_t rd;
    do {
        rd = recv(fd, buf, cap, MSG_TRUNC);
    } while (rd < 0 && errno == EINTR);
    if (rd < 0) return -errno;
    if (rd == 0) return -ECONNRESET;
    if ((size_t)rd > cap || (size_t)rd < sizeof(struct dijun_sc_hdr)) return -EPROTO;
    struct dijun_sc_hdr hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.payload_len > cap - sizeof(struct dijun_sc_hdr)) return -EPROTO;
    if ((size_t)rd != sizeof(struct dijun_sc_hdr) + (size_t)hdr.payload_len) return -EPROTO;
    return rd;
}

static int typec_audio_send_pre_mute_ex(const char *sock_path, uint32_t next_route_id,
                                        uint32_t ramp_ms, uint32_t req_id,
                                        uint32_t *out_drain_ms) {
    if (out_drain_ms) *out_drain_ms = 0u;
    int fd = typec_connect_audio_sock(sock_path);
    if (fd < 0) return fd;

    struct {
        struct dijun_sc_hdr hdr;
        struct dijun_audio_preroute_mute_req body;
    } __attribute__((packed)) pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.hdr.magic = DIJUN_SC_MAGIC;
    pkt.hdr.version = DIJUN_SC_VERSION;
    pkt.hdr.subsys = DIJUN_SUBSYS_AUDIO;
    pkt.hdr.msg_type = DIJUN_MSG_REQ;
    pkt.hdr.opcode = DIJUN_AUDIO_OP_PRE_ROUTE_MUTE;
    pkt.hdr.req_id = req_id;
    pkt.hdr.payload_len = sizeof(pkt.body);
    pkt.body.ramp_ms = ramp_ms ? ramp_ms : DIJUN_HEADSET_MUTE_RAMP_MS;
    pkt.body.next_route_id = next_route_id;
    pkt.body.flags = 1u; /* mute down prior to physical relay/mux switch */

    ssize_t wr;
    do {
        wr = send(fd, &pkt, sizeof(pkt), MSG_NOSIGNAL);
    } while (wr < 0 && errno == EINTR);
    if (wr != (ssize_t)sizeof(pkt)) {
        int e = (wr < 0) ? -errno : -EIO;
        close(fd);
        return e;
    }
    struct {
        struct dijun_sc_hdr hdr;
        uint32_t drain_ms;
    } __attribute__((packed)) rbuf;
    memset(&rbuf, 0, sizeof(rbuf));
    ssize_t rd = typec_recv_seqpacket_msg(fd, &rbuf, sizeof(rbuf));
    close(fd);
    if (rd < 0) return (int)rd;
    if (rbuf.hdr.magic != DIJUN_SC_MAGIC || rbuf.hdr.msg_type != DIJUN_MSG_RESP) return -EPROTO;
    if (rbuf.hdr.payload_len != 0u && rbuf.hdr.payload_len != sizeof(rbuf.drain_ms)) return -EPROTO;
    if (rbuf.hdr.status == 0 && out_drain_ms && rbuf.hdr.payload_len == sizeof(rbuf.drain_ms)) {
        *out_drain_ms = rbuf.drain_ms;
    }
    return rbuf.hdr.status;
}

int typec_audio_send_pre_mute(const char *sock_path, uint32_t next_route_id, uint32_t ramp_ms, uint32_t req_id) {
    return typec_audio_send_pre_mute_ex(sock_path, next_route_id, ramp_ms, req_id, NULL);
}

int typec_audio_send_route(const char *sock_path, uint32_t route_id, uint32_t call_mode, uint32_t req_id) {
    int fd = typec_connect_audio_sock(sock_path);
    if (fd < 0) return fd;

    struct {
        struct dijun_sc_hdr hdr;
        struct dijun_audio_route_req body;
    } __attribute__((packed)) pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.hdr.magic = DIJUN_SC_MAGIC;
    pkt.hdr.version = DIJUN_SC_VERSION;
    pkt.hdr.subsys = DIJUN_SUBSYS_AUDIO;
    pkt.hdr.msg_type = DIJUN_MSG_REQ;
    pkt.hdr.opcode = DIJUN_AUDIO_OP_SET_ROUTE;
    pkt.hdr.req_id = req_id;
    pkt.hdr.payload_len = sizeof(pkt.body);
    pkt.body.route_id = route_id;
    pkt.body.call_mode = call_mode;

    ssize_t wr;
    do {
        wr = send(fd, &pkt, sizeof(pkt), MSG_NOSIGNAL);
    } while (wr < 0 && errno == EINTR);
    if (wr != (ssize_t)sizeof(pkt)) {
        int e = (wr < 0) ? -errno : -EIO;
        close(fd);
        return e;
    }

    struct dijun_sc_hdr resp;
    memset(&resp, 0, sizeof(resp));
    ssize_t rd = typec_recv_seqpacket_msg(fd, &resp, sizeof(resp));
    close(fd);
    if (rd < 0) return (int)rd;
    if (resp.magic != DIJUN_SC_MAGIC || resp.msg_type != DIJUN_MSG_RESP) return -EPROTO;
    return resp.status;
}

static int typec_audio_query_status(const char *sock_path, struct dijun_audio_status_resp *st) {
    if (!st) return -EINVAL;
    memset(st, 0, sizeof(*st));
    int fd = typec_connect_audio_sock(sock_path);
    if (fd < 0) return fd;

    struct dijun_sc_hdr hdr = {
        .magic = DIJUN_SC_MAGIC,
        .version = DIJUN_SC_VERSION,
        .subsys = DIJUN_SUBSYS_AUDIO,
        .msg_type = DIJUN_MSG_REQ,
        .opcode = DIJUN_AUDIO_OP_STATUS,
        .fd_count = 0,
        .req_id = 99u,
        .payload_len = 0,
        .status = 0,
    };
    ssize_t wr;
    do {
        wr = send(fd, &hdr, sizeof(hdr), MSG_NOSIGNAL);
    } while (wr < 0 && errno == EINTR);
    if (wr != (ssize_t)sizeof(hdr)) {
        close(fd);
        return -EIO;
    }

    struct {
        struct dijun_sc_hdr rhdr;
        struct dijun_audio_status_resp body;
    } __attribute__((packed)) rbuf;
    memset(&rbuf, 0, sizeof(rbuf));
    ssize_t rd = typec_recv_seqpacket_msg(fd, &rbuf, sizeof(rbuf));
    close(fd);
    if (rd != (ssize_t)sizeof(rbuf) || rbuf.rhdr.magic != DIJUN_SC_MAGIC ||
        rbuf.rhdr.msg_type != DIJUN_MSG_RESP || rbuf.rhdr.status != 0 ||
        rbuf.rhdr.payload_len != sizeof(rbuf.body)) {
        return -EPROTO;
    }
    *st = rbuf.body;
    return 0;
}

static int apply_arbitrated_route(const char *sock_path, uint32_t call_mode,
                                  struct typec_audio_probe_result *res) {
    struct dijun_audio_status_resp st;
    memset(&st, 0, sizeof(st));
    bool st_ok = (typec_audio_query_status(sock_path, &st) == 0 && st.backend_ready != 0u);
    uint32_t eff_call_mode = call_mode;
    if (st_ok && eff_call_mode == 0u) eff_call_mode = st.call_mode;

    uint32_t out_route = res->selected_out_route;
    bool is_wired_or_usb = (out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
                            out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADSET ||
                            out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADPHN);
    bool in_call = (eff_call_mode == DIJUN_AUDIO_MODE_IN_CALL) ||
                   (st_ok && (st.call_mode == DIJUN_AUDIO_MODE_IN_CALL || st.fk_incall_active != 0u));

    /* Priority 1 (hard redline): Active voice call (IN_CALL / fk_incall_active)
     * NEVER route cellular call onto DP-1 MI2S0 or overwrite active earpiece/speaker/BT_SCO! */
    if (in_call && !is_wired_or_usb) {
        if (st_ok) {
            if (st.active_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADSET ||
                st.active_out_route == DIJUN_AUDIO_ROUTE_WIRED_HEADPHN ||
                st.active_out_route == DIJUN_AUDIO_ROUTE_USB_HEADSET ||
                st.active_out_route == DIJUN_AUDIO_ROUTE_DP_AUX) {
                bool was_dp = (st.active_out_route == DIJUN_AUDIO_ROUTE_DP_AUX);
                out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
                res->selected_out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
                res->selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
                snprintf(res->reason, sizeof(res->reason), "%s",
                         was_dp ? "incall_leave_dp_fallback_earpiece"
                                : "incall_unplug_restore_earpiece");
            } else {
                res->selected_out_route = st.active_out_route;
                res->selected_in_route = st.active_in_route;
                snprintf(res->reason, sizeof(res->reason), "incall_preserve_active_route");
                return 0;
            }
        } else {
            out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
            res->selected_out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
            res->selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
            snprintf(res->reason, sizeof(res->reason), "incall_block_dp_fallback_earpiece");
        }
    } else if (!is_wired_or_usb && st_ok) {
        bool bt_active = (st.active_out_route == DIJUN_AUDIO_ROUTE_BT_A2DP ||
                          st.active_out_route == DIJUN_AUDIO_ROUTE_BT_SCO);
        if (bt_active) {
            if (out_route == DIJUN_AUDIO_ROUTE_DP_AUX && res->dp_policy == DP_POLICY_DP_SINK) {
                snprintf(res->reason, sizeof(res->reason), "dp1_policy_dp_sink_override_bt");
            } else {
                res->selected_out_route = st.active_out_route;
                res->selected_in_route = st.active_in_route;
                snprintf(res->reason, sizeof(res->reason), "preserve_bt_over_dp_or_spk");
                return 0;
            }
        } else if (out_route == DIJUN_AUDIO_ROUTE_SPEAKER &&
                   st.active_out_route == DIJUN_AUDIO_ROUTE_EARPIECE) {
            res->selected_out_route = DIJUN_AUDIO_ROUTE_EARPIECE;
            snprintf(res->reason, sizeof(res->reason), "preserve_earpiece_route");
            return 0;
        }
    }

    /* R3.5.7-C / R8-r5 Anti-Pop Handshake: send >=30ms pre-route mute ramp whenever output route
     * changes, and honor any remaining drain_ms returned by sidecar before sending SET_ROUTE. */
    if (!st_ok || st.active_out_route != out_route) {
        uint32_t drain_ms = 0u;
        if (typec_audio_send_pre_mute_ex(sock_path, out_route, DIJUN_HEADSET_MUTE_RAMP_MS, 10u, &drain_ms) == 0) {
            res->pre_mute_sent = 1u;
            if (drain_ms > 100u) drain_ms = 100u;
            if (drain_ms > 0u) {
                typec_audio_sleep_ms(drain_ms);
            }
        }
    }

    int rc = typec_audio_send_route(sock_path, out_route, eff_call_mode, 1u);
    if (rc != 0) return rc;
    return typec_audio_send_route(sock_path, res->selected_in_route, eff_call_mode, 2u);
}

int typec_audio_apply_auto(const char *sysroot, const char *sock_path, uint32_t call_mode,
                           struct typec_audio_probe_result *out_res) {
    struct typec_audio_probe_result local;
    struct typec_audio_probe_result *res = out_res ? out_res : &local;
    int rc = typec_audio_probe(sysroot, res);
    if (rc != 0) return rc;
    rc = apply_arbitrated_route(sock_path, call_mode, res);
    if (rc == 0) {
        (void)typec_audio_publish_pnp_state(sysroot, res, 0u, 0u, -1, 1ull);
    }
    return rc;
}

int typec_audio_apply_auto_debounced(const char *sysroot, const char *sock_path, uint32_t call_mode,
                                     struct typec_dp_debouncer *db, uint64_t now_ms,
                                     struct typec_audio_probe_result *out_res) {
    struct typec_audio_probe_result local;
    struct typec_audio_probe_result *res = out_res ? out_res : &local;
    int rc = typec_audio_probe(sysroot, res);
    if (rc != 0) return rc;

    bool raw_dp_ready = (res->dp_connected != 0 && res->dp_audio_sink != 0);
    bool eff_dp_ready = raw_dp_ready;
    if (db) {
        (void)typec_dp_debouncer_update(db, raw_dp_ready, now_ms, res->dp_hpd_debounce_ms, &eff_dp_ready);
    }
    select_hardware_route(res, eff_dp_ready);
    rc = apply_arbitrated_route(sock_path, call_mode, res);
    if (rc == 0) {
        (void)typec_audio_publish_pnp_state(sysroot, res, 0u, 0u, -1, 1ull);
    }
    return rc;
}

/* ---------------------------------------------------------------------------------------------
 * R3.5.7-C shared watch state machine (compiled into BOTH daemon binary and DIJUN_TYPEC_AUDIO_LIB
 * so host/TSan tests exercise the EXACT production unplug/suppression/retry/poll(-1) logic).
 * --------------------------------------------------------------------------------------------- */
struct typec_router_watch_state {
    struct typec_dp_debouncer db;
    struct typec_audio_probe_result cached_hw;
    uint64_t last_hw_i2c_ms;
    uint64_t pnp_seq;
    uint32_t last_out;
    uint32_t last_in;
    int last_usb_card;
    int last_usb_dev_ready;
    int last_pol;
    int rescan_shot_idx;
    int rescan_shots_left;
    uint64_t rescan_deadline_ms;
    bool pending_sidecar_sync;
    int sidecar_retry_count;
    uint64_t last_seen_fb;
    int detached_usb_card;
    uint64_t detached_until_ms;
};

void typec_router_watch_init(struct typec_router_watch_state *ws,
                             const char *sysroot,
                             const struct typec_audio_probe_result *init_res,
                             uint64_t now_ms,
                             uint64_t next_pnp_seq);
void typec_router_watch_init(struct typec_router_watch_state *ws,
                             const char *sysroot,
                             const struct typec_audio_probe_result *init_res,
                             uint64_t now_ms,
                             uint64_t next_pnp_seq) {
    if (!ws) return;
    memset(ws, 0, sizeof(*ws));
    ws->last_hw_i2c_ms = now_ms;
    ws->pnp_seq = next_pnp_seq ? next_pnp_seq : 1ull;
    ws->last_usb_card = -1;
    ws->detached_usb_card = -1;
    if (init_res) {
        ws->cached_hw = *init_res;
        ws->last_out = init_res->selected_out_route;
        ws->last_in = init_res->selected_in_route;
        ws->last_usb_card = init_res->usb_card_idx;
        ws->last_usb_dev_ready = init_res->usb_dev_node_ready;
        ws->last_pol = init_res->dp_policy;
    }
    (void)typec_audio_parse_runtime_unplug_hint(sysroot, &ws->last_seen_fb, NULL, NULL);
}

int typec_router_watch_next_timeout_ms(const struct typec_router_watch_state *ws,
                                       uint64_t now_ms,
                                       bool want_inot_retry,
                                       int inot_backoff_ms);
int typec_router_watch_next_timeout_ms(const struct typec_router_watch_state *ws,
                                       uint64_t now_ms,
                                       bool want_inot_retry,
                                       int inot_backoff_ms) {
    if (!ws) return -1;
    int timeout_ms = ws->db.pending_active
                         ? typec_dp_debouncer_next_timeout_ms(&ws->db, now_ms, 2000)
                         : -1;
    if (ws->rescan_shots_left > 0 && ws->rescan_deadline_ms > 0ull) {
        int rem_rs = (now_ms < ws->rescan_deadline_ms)
                         ? (int)(ws->rescan_deadline_ms - now_ms)
                         : 1;
        if (rem_rs < 1) rem_rs = 1;
        if (timeout_ms < 0 || rem_rs < timeout_ms) timeout_ms = rem_rs;
    }
    if (want_inot_retry && inot_backoff_ms > 0) {
        if (timeout_ms < 0 || inot_backoff_ms < timeout_ms) timeout_ms = inot_backoff_ms;
    }
    return timeout_ms;
}

void typec_router_watch_on_uevent(struct typec_router_watch_state *ws,
                                  const char *ubuf,
                                  size_t ulen,
                                  bool *io_triggered,
                                  bool *io_need_hw_i2c);
void typec_router_watch_on_uevent(struct typec_router_watch_state *ws,
                                  const char *ubuf,
                                  size_t ulen,
                                  bool *io_triggered,
                                  bool *io_need_hw_i2c) {
    if (!ws || !ubuf || ulen == 0u) return;
    if (typec_audio_uevent_is_relevant(ubuf, ulen)) {
        if (io_triggered) *io_triggered = true;
        /* R2 P1-3: Only clear detached_usb_card suppression on real USB/sound ACTION=add;
         * ignore unrelated power_supply/extcon/typec/drm/switch ACTION=add during unplug. */
        if (typec_audio_uevent_is_usb_audio_add(ubuf, ulen)) {
            ws->detached_usb_card = -1;
            ws->detached_until_ms = 0ull;
        }
        if (typec_audio_uevent_needs_i2c(ubuf, ulen) && io_need_hw_i2c) {
            *io_need_hw_i2c = true;
        }
    }
}

static void typec_router_watch_arm_sidecar_retry(struct typec_router_watch_state *ws,
                                                 uint64_t now_ms) {
    static const uint64_t k_sc_backoff_ms[5] = { 100ull, 250ull, 1000ull, 2000ull, 4000ull };
    if (!ws) return;
    if (ws->pending_sidecar_sync && ws->rescan_shots_left == 0 && ws->sidecar_retry_count < 5) {
        ws->rescan_shots_left = 1;
        ws->rescan_shot_idx = TYPEC_ROUTER_RESCAN_SHOTS;
        ws->rescan_deadline_ms = now_ms + k_sc_backoff_ms[ws->sidecar_retry_count];
        ws->sidecar_retry_count++;
    }
}

bool typec_router_watch_handle_runtime_unplug(struct typec_router_watch_state *ws,
                                              const char *sysroot,
                                              const char *sock_path,
                                              uint32_t call_mode,
                                              uint64_t now_ms,
                                              struct typec_audio_probe_result *out_cur);
bool typec_router_watch_handle_runtime_unplug(struct typec_router_watch_state *ws,
                                              const char *sysroot,
                                              const char *sock_path,
                                              uint32_t call_mode,
                                              uint64_t now_ms,
                                              struct typec_audio_probe_result *out_cur) {
    if (!ws || ws->last_usb_card < 1) return false;
    uint64_t cur_fb = 0ull;
    int rt_usb_conn = 1;
    uint32_t rt_out = 0u;
    if (!typec_audio_parse_runtime_unplug_hint(sysroot, &cur_fb, &rt_usb_conn, &rt_out)) {
        return false;
    }
    /* R2 P1-2: Self-heal if dijun_sidecar_bridge restarted and reset usb_inline_fallbacks. */
    if (cur_fb < ws->last_seen_fb) {
        ws->last_seen_fb = 0ull;
    }
    if (cur_fb <= ws->last_seen_fb) {
        return false;
    }
    ws->last_seen_fb = cur_fb;
    if (rt_usb_conn != 0 || rt_out == DIJUN_AUDIO_ROUTE_USB_HEADSET) {
        return false;
    }

    ws->detached_usb_card = ws->last_usb_card;
    ws->detached_until_ms = now_ms + TYPEC_ROUTER_DETACH_SUPPRESS_MS;

    struct typec_audio_probe_result cur;
    if (typec_audio_probe_ex(sysroot, &cur, false, &ws->cached_hw) != 0) {
        return false;
    }
    if (cur.usb_card_idx == ws->detached_usb_card) {
        cur.usb_card_idx = -1;
        cur.usb_has_playback = 0;
        cur.usb_has_capture = 0;
        cur.usb_dev_node_ready = 0;
        cur.usb_card_name[0] = '\0';
    } else {
        ws->detached_usb_card = -1;
        ws->detached_until_ms = 0ull;
    }

    bool raw_dp = (cur.dp_connected != 0 && cur.dp_audio_sink != 0);
    bool eff_dp = raw_dp;
    (void)typec_dp_debouncer_update(&ws->db, raw_dp, now_ms, cur.dp_hpd_debounce_ms, &eff_dp);
    select_hardware_route(&cur, eff_dp);
    if (cur.selected_out_route == DIJUN_AUDIO_ROUTE_SPEAKER &&
        (rt_out == DIJUN_AUDIO_ROUTE_EARPIECE ||
         rt_out == DIJUN_AUDIO_ROUTE_BT_A2DP ||
         rt_out == DIJUN_AUDIO_ROUTE_BT_SCO)) {
        cur.selected_out_route = rt_out;
        if (rt_out == DIJUN_AUDIO_ROUTE_EARPIECE) {
            cur.selected_in_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;
        } else if (rt_out == DIJUN_AUDIO_ROUTE_BT_SCO) {
            cur.selected_in_route = DIJUN_AUDIO_ROUTE_BT_SCO_MIC;
        }
    }

    uint32_t prev_out = ws->last_out;
    uint32_t prev_in = ws->last_in;
    int prev_card = ws->last_usb_card;

    /* R2 P0-3: Keep sidecar in strict lockstep when output differs from inline fallback
     * (e.g., DP_AUX present alongside unplugged USB headset) or when input route leaves
     * USB_MIC(104) -> BUILTIN_MIC(101), without sending a redundant SET_ROUTE(SPEAKER). */
    bool need_out_sync = (cur.selected_out_route != rt_out);
    bool need_in_sync = (prev_in != cur.selected_in_route);
    int sync_rc = 0;
    if (sock_path && sock_path[0]) {
        if (need_out_sync) {
            sync_rc = apply_arbitrated_route(sock_path, call_mode, &cur);
        } else if (need_in_sync) {
            sync_rc = typec_audio_send_route(sock_path, cur.selected_in_route, call_mode, 2u);
        }
    }
    if (need_out_sync || need_in_sync) {
        ws->pending_sidecar_sync = (sync_rc != 0);
        if (!ws->pending_sidecar_sync) {
            ws->sidecar_retry_count = 0;
        }
    }

    ws->last_out = cur.selected_out_route;
    ws->last_in = cur.selected_in_route;
    ws->last_usb_card = cur.usb_card_idx;
    ws->last_usb_dev_ready = cur.usb_dev_node_ready;
    ws->last_pol = cur.dp_policy;
    (void)typec_audio_publish_pnp_state(sysroot, &cur, prev_out, prev_in,
                                        prev_card, ws->pnp_seq++);
    ws->rescan_shots_left = 0;
    ws->rescan_deadline_ms = 0ull;
    if (ws->pending_sidecar_sync) {
        typec_router_watch_arm_sidecar_retry(ws, now_ms);
    }
    if (out_cur) *out_cur = cur;
    return true;
}

bool typec_router_watch_step_probe(struct typec_router_watch_state *ws,
                                   const char *sysroot,
                                   const char *sock_path,
                                   uint32_t call_mode,
                                   uint64_t now_ms,
                                   bool triggered,
                                   bool need_hw_i2c,
                                   struct typec_audio_probe_result *out_cur);
bool typec_router_watch_step_probe(struct typec_router_watch_state *ws,
                                   const char *sysroot,
                                   const char *sock_path,
                                   uint32_t call_mode,
                                   uint64_t now_ms,
                                   bool triggered,
                                   bool need_hw_i2c,
                                   struct typec_audio_probe_result *out_cur) {
    if (!ws) return false;
    bool rescan_due = (ws->rescan_shots_left > 0 && ws->rescan_deadline_ms > 0ull &&
                       now_ms >= ws->rescan_deadline_ms);
    if (triggered) {
        /* R3.5.7-C: Arm front-loaded bounded 4-shot rescan (15/30/60/200ms) after hotplug uevent */
        ws->rescan_shot_idx = 0;
        ws->rescan_shots_left = TYPEC_ROUTER_RESCAN_SHOTS;
        ws->rescan_deadline_ms = now_ms + typec_audio_rescan_delay_ms(0);
        ws->sidecar_retry_count = 0;
    } else if (rescan_due) {
        ws->rescan_shots_left--;
        ws->rescan_shot_idx++;
        if (ws->rescan_shots_left > 0 && ws->rescan_shot_idx < TYPEC_ROUTER_RESCAN_SHOTS) {
            ws->rescan_deadline_ms = now_ms + typec_audio_rescan_delay_ms(ws->rescan_shot_idx);
        } else {
            ws->rescan_shots_left = 0;
            ws->rescan_deadline_ms = 0ull;
        }
    }
    if (!triggered && !rescan_due && !ws->db.pending_active) {
        return false;
    }

    bool do_i2c = false;
    if (need_hw_i2c || rescan_due) {
        if (now_ms < ws->last_hw_i2c_ms ||
            (now_ms - ws->last_hw_i2c_ms) >= TYPEC_ROUTER_I2C_THROTTLE_MS) {
            do_i2c = true;
            ws->last_hw_i2c_ms = now_ms;
        }
    }
    struct typec_audio_probe_result cur;
    if (typec_audio_probe_ex(sysroot, &cur, do_i2c, &ws->cached_hw) != 0) {
        return false;
    }
    bool i2c_cfg_changed = (cur.routing_cfg.has_exact_i2c_dev != ws->cached_hw.routing_cfg.has_exact_i2c_dev ||
                            strcmp(cur.routing_cfg.analog_switch_i2c_dev,
                                   ws->cached_hw.routing_cfg.analog_switch_i2c_dev) != 0);
    if (do_i2c || i2c_cfg_changed) {
        ws->cached_hw = cur;
    }
    if (ws->detached_usb_card >= 1) {
        if (cur.usb_card_idx != ws->detached_usb_card || now_ms >= ws->detached_until_ms) {
            ws->detached_usb_card = -1;
            ws->detached_until_ms = 0ull;
        } else {
            cur.usb_card_idx = -1;
            cur.usb_has_playback = 0;
            cur.usb_has_capture = 0;
            cur.usb_dev_node_ready = 0;
            cur.usb_card_name[0] = '\0';
        }
    }
    bool raw_dp = (cur.dp_connected != 0 && cur.dp_audio_sink != 0);
    bool eff_dp = raw_dp;
    bool dp_changed = typec_dp_debouncer_update(&ws->db, raw_dp, now_ms,
                                                cur.dp_hpd_debounce_ms, &eff_dp);
    select_hardware_route(&cur, eff_dp);
    bool hw_changed = (dp_changed || cur.selected_out_route != ws->last_out ||
                       cur.selected_in_route != ws->last_in ||
                       cur.usb_card_idx != ws->last_usb_card ||
                       cur.dp_policy != ws->last_pol);
    /* R3.5.6-C + R2 P2-1: Re-trigger sidecar SET_ROUTE whenever either playback (bit0)
     * or capture (bit1) /dev/snd/pcmC<N>D0[pc] transitions 0->1 without duplicate PnP. */
    bool usb_node_ready_edge = (cur.usb_card_idx >= 1 &&
                                (cur.usb_dev_node_ready & ~ws->last_usb_dev_ready) != 0);
    bool emitted_event = false;
    if (hw_changed || usb_node_ready_edge || ws->pending_sidecar_sync) {
        uint32_t prev_out = ws->last_out;
        uint32_t prev_in  = ws->last_in;
        int prev_card     = ws->last_usb_card;
        int arc = apply_arbitrated_route(sock_path, call_mode, &cur);
        ws->pending_sidecar_sync = (arc != 0);
        if (!ws->pending_sidecar_sync) {
            ws->sidecar_retry_count = 0;
        }
        /* Decouple audio_pnp.state publication from transient sidecar RPC errors
         * so audio_hdi_pnp_server NEVER stalls at seq=1 on USB/analog hotplug! */
        if (hw_changed) {
            if (cur.usb_card_idx >= 1 && prev_card < 1) {
                /* R2 P1-2: Unconditionally adopt runtime fallback baseline on fresh USB attach
                 * so a sidecar_bridge restart (counter reset to 0) never stalls fast unplug. */
                uint64_t fb_snap = 0ull;
                if (typec_audio_parse_runtime_unplug_hint(sysroot, &fb_snap, NULL, NULL)) {
                    ws->last_seen_fb = fb_snap;
                }
            }
            ws->last_out = cur.selected_out_route;
            ws->last_in = cur.selected_in_route;
            ws->last_usb_card = cur.usb_card_idx;
            ws->last_usb_dev_ready = cur.usb_dev_node_ready;
            ws->last_pol = cur.dp_policy;
            (void)typec_audio_publish_pnp_state(sysroot, &cur, prev_out, prev_in,
                                                prev_card, ws->pnp_seq++);
            emitted_event = true;
        } else if (usb_node_ready_edge) {
            ws->last_usb_dev_ready = cur.usb_dev_node_ready;
            emitted_event = true;
        }
        /* Strictly bounded retry (max 5 attempts) before returning to poll(-1) */
        typec_router_watch_arm_sidecar_retry(ws, now_ms);
    } else {
        ws->last_usb_dev_ready = cur.usb_dev_node_ready;
    }
    /* Early-converge back to poll(-1) once ALL probed USB directions' /dev/snd nodes exist,
     * or after unplug has settled with no USB card present (zero #10B periodic wakeups). */
    int expected_usb_mask = (cur.usb_has_playback ? 1 : 0) | (cur.usb_has_capture ? 2 : 0);
    if (!ws->pending_sidecar_sync && !hw_changed && !usb_node_ready_edge && ws->rescan_shots_left > 0) {
        bool usb_ready = (cur.usb_card_idx >= 1 && expected_usb_mask != 0 &&
                          (cur.usb_dev_node_ready & expected_usb_mask) == expected_usb_mask);
        bool unplug_settled = (!cur.typec_host_active && cur.usb_card_idx < 1 &&
                               ws->last_usb_card < 1 && ws->detached_usb_card < 1 &&
                               ws->rescan_shot_idx >= 2);
        if (usb_ready || unplug_settled) {
            ws->rescan_shots_left = 0;
            ws->rescan_deadline_ms = 0ull;
        }
    }
    if (out_cur) *out_cur = cur;
    return emitted_event;
}

#ifndef DIJUN_TYPEC_AUDIO_LIB
static const char *route_name(uint32_t r) {
    switch (r) {
    case DIJUN_AUDIO_ROUTE_SPEAKER:       return "SPEAKER";
    case DIJUN_AUDIO_ROUTE_EARPIECE:      return "EARPIECE";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADSET: return "WIRED_HEADSET";
    case DIJUN_AUDIO_ROUTE_WIRED_HEADPHN: return "WIRED_HEADPHONE";
    case DIJUN_AUDIO_ROUTE_USB_HEADSET:   return "USB_HEADSET";
    case DIJUN_AUDIO_ROUTE_BT_SCO:        return "BT_SCO";
    case DIJUN_AUDIO_ROUTE_BT_A2DP:       return "BT_A2DP";
    case DIJUN_AUDIO_ROUTE_DP_AUX:        return "DP_AUX";
    case DIJUN_AUDIO_ROUTE_BUILTIN_MIC:   return "BUILTIN_MIC";
    case DIJUN_AUDIO_ROUTE_BACK_MIC:      return "BACK_MIC";
    case DIJUN_AUDIO_ROUTE_HEADSET_MIC:   return "HEADSET_MIC";
    case DIJUN_AUDIO_ROUTE_USB_MIC:       return "USB_MIC";
    case DIJUN_AUDIO_ROUTE_BT_SCO_MIC:    return "BT_SCO_MIC";
    default:                              return "UNKNOWN";
    }
}

static const char *policy_name(int pol) {
    switch (pol) {
    case DP_POLICY_DP_SINK:       return "dp_sink";
    case DP_POLICY_PHONE_SPEAKER: return "phone_speaker";
    default:                      return "auto";
    }
}

static const char *pole_name(int pole) {
    if (pole == POLE_STD_CTIA) return "ctia";
    if (pole == POLE_STD_OMTP) return "omtp";
    return "unknown";
}

static void sanitize_json_str(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0u) return;
    size_t o = 0u;
    for (size_t i = 0u; src && src[i] != '\0' && o + 1u < cap; i++) {
        unsigned char ch = (unsigned char)src[i];
        if (ch == '"' || ch == '\\') {
            if (o + 2u >= cap) break;
            dst[o++] = '\\';
            dst[o++] = (char)ch;
        } else if (ch < 0x20u || ch > 0x7Eu) {
            dst[o++] = ' ';
        } else {
            dst[o++] = (char)ch;
        }
    }
    dst[o] = '\0';
}

static void print_probe(const struct typec_audio_probe_result *r, bool as_json) {
    if (as_json) {
        char safe_name[128];
        sanitize_json_str(r->usb_card_name, safe_name, sizeof(safe_name));
        printf("{\"usb_card\":%d,\"usb_pb\":%d,\"usb_cap\":%d,\"usb_name\":\"%s\","
               "\"usb_dac_bp\":%d,\"usb_dac_max_hz\":%u,\"usb_dac_dsd\":%d,"
               "\"fsa_mode\":%d,\"pole\":\"%s\",\"extcon_hp\":%d,\"extcon_mic\":%d,\"h2w\":%d,"
               "\"dp_conn\":%d,\"dp_sink\":%d,\"dp_policy\":\"%s\",\"dp_debounce_ms\":%u,"
               "\"pre_mute\":%u,\"out_route\":%u,\"out_name\":\"%s\",\"in_route\":%u,\"in_name\":\"%s\","
               "\"reason\":\"%s\"}\n",
               r->usb_card_idx, r->usb_has_playback, r->usb_has_capture, safe_name,
               r->usb_dac_bit_perfect_ready, r->usb_dac_max_rate_hz, r->usb_dac_supports_dsd,
               r->fsa_switch_mode, pole_name(r->pole_standard),
               r->extcon_headphone, r->extcon_microphone, r->h2w_state,
               r->dp_connected, r->dp_audio_sink, policy_name(r->dp_policy), r->dp_hpd_debounce_ms,
               r->pre_mute_sent,
               r->selected_out_route, route_name(r->selected_out_route),
               r->selected_in_route, route_name(r->selected_in_route), r->reason);
    } else {
        printf("typec_audio out=%s(%u) in=%s(%u) usb_card=%d dac_bp=%d dac_max=%uHz fsa=%d pole=%s "
               "pre_mute=%u dp=%d/%d pol=%s deb=%ums reason=%s\n",
               route_name(r->selected_out_route), r->selected_out_route,
               route_name(r->selected_in_route), r->selected_in_route,
               r->usb_card_idx, r->usb_dac_bit_perfect_ready, r->usb_dac_max_rate_hz,
               r->fsa_switch_mode, pole_name(r->pole_standard), r->pre_mute_sent,
               r->dp_connected, r->dp_audio_sink, policy_name(r->dp_policy),
               r->dp_hpd_debounce_ms, r->reason);
    }
    fflush(stdout);
}

static double router_proc_cpu_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) return 0.0;
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static void router_write_metrics(const char *path, uint64_t loops, double cpu_ms) {
    if (!path || !path[0]) return;
    int fd = open_reg_strict_rw(path, O_WRONLY | O_CREAT | O_TRUNC, 0644, false);
    if (fd < 0) return;
    char buf[160];
    int n = snprintf(buf, sizeof(buf),
                     "daemon=dijun_typec_audio_router\nloop_iterations=%llu\ncpu_time_ms=%.3f\n",
                     (unsigned long long)loops, cpu_ms);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)write_fd_all(fd, buf, (size_t)n);
    }
    close(fd);
}

#ifdef __linux__
static bool is_dp_audio_watched_file(const char *name) {
    if (!name || !name[0]) return false;
    return (strcmp(name, "dp_audio.state") == 0 ||
            strcmp(name, "dp_audio.state.fallback") == 0 ||
            strcmp(name, "dp_audio_policy.conf") == 0 ||
            strcmp(name, "typec_audio_routing.conf") == 0);
}

static bool drain_router_inotify(int inot_fd, bool *out_dead, bool *out_runtime_changed) {
    bool hit = false;
    if (out_runtime_changed) *out_runtime_changed = false;
    char ibuf[1024] __attribute__((aligned(__alignof__(struct inotify_event))));
    for (;;) {
        ssize_t n = read(inot_fd, ibuf, sizeof(ibuf));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK && out_dead) {
                *out_dead = true;
            }
            break;
        }
        if (n == 0) {
            if (out_dead) *out_dead = true;
            break;
        }
        size_t off = 0U;
        while (off + sizeof(struct inotify_event) <= (size_t)n) {
            const struct inotify_event *ev = (const struct inotify_event *)(const void *)(ibuf + off);
            size_t rem = (size_t)n - off - sizeof(struct inotify_event);
            if (ev->len > rem) {
                break;
            }
            if ((ev->mask & IN_Q_OVERFLOW) != 0U) {
                hit = true;
            }
            if ((ev->mask & (IN_IGNORED | IN_UNMOUNT | IN_DELETE_SELF | IN_MOVE_SELF)) != 0U && out_dead) {
                *out_dead = true;
            }
            if (ev->len > 0U && strnlen(ev->name, ev->len) < ev->len) {
                if (is_dp_audio_watched_file(ev->name)) {
                    hit = true;
                } else if (strcmp(ev->name, "audio_runtime.state") == 0 && out_runtime_changed) {
                    *out_runtime_changed = true;
                }
            }
            off += sizeof(struct inotify_event) + ev->len;
        }
    }
    return hit;
}
#endif

int main(int argc, char **argv) {
    const char *sysroot = "/";
    const char *sock_path = DIJUN_DEFAULT_AUDIO_SOCK;
    bool sock_explicit = false;
    char cfg_sock_buf[108];
    const char *metrics_out = getenv("DIJUN_DAEMON_METRICS_OUT");
    bool do_apply = false;
    bool do_watch = false;
    bool as_json = false;
    uint32_t call_mode = 0u;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) sysroot = argv[++i];
        else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) { sock_path = argv[++i]; sock_explicit = true; }
        else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) metrics_out = argv[++i];
        else if (strcmp(argv[i], "--call-mode") == 0 && i + 1 < argc) {
            long cmv = 0l;
            if (!parse_long_strict(argv[++i], &cmv) || cmv < 0l || cmv > 16l) {
                fprintf(stderr, "ERR: invalid --call-mode\n");
                return 2;
            }
            call_mode = (uint32_t)cmv;
        }
        else if (strcmp(argv[i], "--apply-auto") == 0) do_apply = true;
        else if (strcmp(argv[i], "--watch") == 0) { do_watch = true; do_apply = true; }
        else if (strcmp(argv[i], "--probe") == 0) do_apply = false;
        else if (strcmp(argv[i], "--json") == 0) as_json = true;
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: dijun_typec_audio_router [--sysroot DIR] [--sock PATH] [--probe|--apply-auto|--watch] [--json]\n");
            return 0;
        } else {
            fprintf(stderr, "ERR: unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    struct sigaction sa_sig;
    memset(&sa_sig, 0, sizeof(sa_sig));
    sa_sig.sa_handler = on_router_sig;
    (void)sigaction(SIGTERM, &sa_sig, NULL);
    (void)sigaction(SIGINT, &sa_sig, NULL);
    signal(SIGPIPE, SIG_IGN);

    double cpu0_ms = router_proc_cpu_ms();
    uint64_t loop_iters = 0ull;

    struct typec_audio_probe_result res;
    if (!sock_explicit) {
        struct typec_audio_routing_config boot_cfg;
        if (typec_audio_load_routing_config(sysroot, &boot_cfg) == 0 && boot_cfg.has_sock_override) {
            snprintf(cfg_sock_buf, sizeof(cfg_sock_buf), "%s", boot_cfg.audio_bridge_sock);
            sock_path = cfg_sock_buf;
        }
    }
    if (!do_watch) {
        int rc = do_apply ? typec_audio_apply_auto(sysroot, sock_path, call_mode, &res)
                          : typec_audio_probe(sysroot, &res);
        print_probe(&res, as_json);
        router_write_metrics(metrics_out, 1ull, router_proc_cpu_ms() - cpu0_ms);
        return (rc == 0) ? 0 : 1;
    }

#ifdef __linux__
    int router_lock_fd = -1;
    {
        char lock_p[PATH_MAX];
        if (join_root(lock_p, sizeof(lock_p), sysroot, DIJUN_TYPEC_ROUTER_LOCK_REL) == 0) {
            router_lock_fd = open_reg_strict_rw(lock_p, O_RDWR | O_CREAT, 0644, true);
            if (router_lock_fd >= 0 && flock(router_lock_fd, LOCK_EX | LOCK_NB) != 0) {
                close(router_lock_fd);
                return 0;
            }
        }
    }

    int nl = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (nl >= 0) {
        struct sockaddr_nl sa;
        memset(&sa, 0, sizeof(sa));
        sa.nl_family = AF_NETLINK;
        sa.nl_groups = 1u;
        if (bind(nl, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
            close(nl);
            nl = -1;
            if (strcmp(sysroot, "/") == 0) {
                if (router_lock_fd >= 0) close(router_lock_fd);
                return 1;
            }
        }
    } else if (strcmp(sysroot, "/") == 0) {
        if (router_lock_fd >= 0) close(router_lock_fd);
        return 1;
    }

    int inot_fd = open_router_inotify(sysroot);
    static const int k_inot_backoff_ms[7] = { 500, 1000, 2000, 4000, 8000, 16000, 30000 };
    size_t inot_retry_idx = 0u;

    int hs_ev_fd = typec_headset_open_evdev(sysroot);
    int uinput_fd = -1;

    uint64_t now0 = router_now_ms();
    struct typec_router_watch_state ws;
    memset(&ws, 0, sizeof(ws));
    (void)typec_audio_apply_auto_debounced(sysroot, sock_path, call_mode, &ws.db, now0, &res);
    (void)typec_audio_publish_pnp_state(sysroot, &res, 0u, 0u, -1, 1ull);
    /* R3.5.7-C: Front-loaded bounded 4-shot rescan ladder (15/30/60/200ms) after USB/Type-C
     * hotplug catches snd-usb-audio /proc/asound/cardN/stream0 and /dev/snd/pcmCND0p quickly,
     * cancels early once ready, and returns strictly to poll(-1) (zero #10B wakeups). */
    struct typec_dp_debouncer saved_db = ws.db;
    typec_router_watch_init(&ws, sysroot, &res, now0, 2ull);
    ws.db = saved_db;
    print_probe(&res, as_json);

    char ubuf[4096];
    while (!g_router_stop) {
        loop_iters++;
        struct pollfd pfds[3];
        nfds_t nfds = 0;
        int nl_idx = -1;
        int inot_idx = -1;
        int ev_idx = -1;
        if (nl >= 0) {
            nl_idx = (int)nfds;
            pfds[nfds++] = (struct pollfd){ .fd = nl, .events = POLLIN, .revents = 0 };
        }
        if (inot_fd >= 0) {
            inot_idx = (int)nfds;
            pfds[nfds++] = (struct pollfd){ .fd = inot_fd, .events = POLLIN, .revents = 0 };
            inot_retry_idx = 0u;
        }
        if (hs_ev_fd >= 0) {
            ev_idx = (int)nfds;
            pfds[nfds++] = (struct pollfd){ .fd = hs_ev_fd, .events = POLLIN, .revents = 0 };
        }

        /* Pure event-driven block (-1) whenever DP debouncer, bounded rescan & inotify are steady */
        uint64_t start_ms = router_now_ms();
        bool want_inot_retry = (inot_fd < 0 &&
                                inot_retry_idx < (sizeof(k_inot_backoff_ms) / sizeof(k_inot_backoff_ms[0])));
        int inot_bms = want_inot_retry ? k_inot_backoff_ms[inot_retry_idx] : 0;
        int timeout_ms = typec_router_watch_next_timeout_ms(&ws, start_ms, want_inot_retry, inot_bms);
        uint64_t deadline_ms = (timeout_ms > 0) ? (start_ms + (uint64_t)timeout_ms) : 0ull;

        bool triggered = false;
        bool need_hw_i2c = false;
        bool runtime_unplug_check = false;
        if (nfds == 0) {
            int pr0 = poll(NULL, 0, timeout_ms);
            if (pr0 == 0 && want_inot_retry) {
                inot_fd = open_router_inotify(sysroot);
                if (inot_fd >= 0) {
                    inot_retry_idx = 0u;
                    triggered = true;
                } else {
                    inot_retry_idx++;
                }
            }
            if (!triggered && !ws.db.pending_active && ws.rescan_shots_left == 0) continue;
        }
        for (;;) {
            if (g_router_stop || nfds == 0) break;
            int wait_ms = timeout_ms;
            if (timeout_ms > 0) {
                uint64_t cur_ms = router_now_ms();
                wait_ms = (cur_ms < deadline_ms) ? (int)(deadline_ms - cur_ms) : 0;
            }
            for (nfds_t j = 0; j < nfds; ++j) pfds[j].revents = 0;
            int pr = poll(pfds, nfds, wait_ms);
            if (pr < 0) {
                if (errno == EINTR && !g_router_stop) continue;
                break;
            }
            if (pr == 0) {
                if (want_inot_retry) {
                    inot_fd = open_router_inotify(sysroot);
                    if (inot_fd >= 0) {
                        inot_retry_idx = 0u;
                        triggered = true;
                    } else {
                        inot_retry_idx++;
                    }
                }
                break;
            }
            if (ev_idx >= 0 && pfds[ev_idx].revents != 0) {
                if ((pfds[ev_idx].revents & POLLIN) != 0) {
                    struct input_event iev;
                    for (;;) {
                        ssize_t en = read(hs_ev_fd, &iev, sizeof(iev));
                        if (en != (ssize_t)sizeof(iev)) {
                            if (en < 0 && errno == EINTR) continue;
                            if (en == 0 || (en < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                                close(hs_ev_fd);
                                hs_ev_fd = -1;
                            }
                            break;
                        }
                        if (iev.type == EV_KEY &&
                            typec_audio_map_remote_keycode(iev.code) == DIJUN_HS_BTN_PLAY_PAUSE &&
                            iev.code != 164u) {
                            if (uinput_fd < 0) {
                                uinput_fd = typec_headset_open_uinput(sysroot);
                            }
                            if (uinput_fd >= 0) {
                                int uirc = typec_headset_process_input_event(uinput_fd, iev.type, iev.code, iev.value);
                                if (uirc == -EBADF || uirc == -ENODEV) {
                                    close(uinput_fd);
                                    uinput_fd = -1;
                                }
                            }
                        }
                    }
                }
                if (hs_ev_fd >= 0 && (pfds[ev_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    close(hs_ev_fd);
                    hs_ev_fd = -1;
                    break;
                }
            }
            if (nl_idx >= 0 && pfds[nl_idx].revents != 0) {
                if ((pfds[nl_idx].revents & (POLLHUP | POLLNVAL)) != 0) {
                    close(nl);
                    nl = -1;
                    break;
                }
                if ((pfds[nl_idx].revents & POLLERR) != 0) {
                    int so_err = 0;
                    socklen_t so_len = sizeof(so_err);
                    if (getsockopt(nl, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0 &&
                        (so_err == ENOBUFS || so_err == 0 || so_err == EAGAIN)) {
                        if (so_err == ENOBUFS) {
                            triggered = true;
                            need_hw_i2c = true;
                        }
                    } else if ((pfds[nl_idx].revents & POLLIN) == 0) {
                        close(nl);
                        nl = -1;
                        break;
                    }
                }
                for (;;) {
                    ssize_t n = recv(nl, ubuf, sizeof(ubuf) - 1, 0);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno == ENOBUFS) {
                            triggered = true;
                            need_hw_i2c = true;
                            continue;
                        }
                        if (errno != EAGAIN && errno != EWOULDBLOCK) {
                            close(nl);
                            nl = -1;
                        }
                        break;
                    }
                    if (n == 0) break;
                    ubuf[n] = '\0';
                    if (hs_ev_fd < 0 && typec_audio_uevent_is_input(ubuf, (size_t)n)) {
                        hs_ev_fd = typec_headset_open_evdev(sysroot);
                    }
                    typec_router_watch_on_uevent(&ws, ubuf, (size_t)n, &triggered, &need_hw_i2c);
                }
            }
            if (inot_idx >= 0 && pfds[inot_idx].revents != 0) {
                bool dead = ((pfds[inot_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0);
                bool rt_chg = false;
                if ((pfds[inot_idx].revents & POLLIN) != 0) {
                    if (drain_router_inotify(inot_fd, &dead, &rt_chg)) {
                        triggered = true;
                    }
                    if (rt_chg && ws.last_usb_card >= 1) {
                        runtime_unplug_check = true;
                    }
                }
                if (dead) {
                    close(inot_fd);
                    inot_fd = -1;
                    inot_retry_idx = 0u;
                    break;
                }
            }
            if (triggered || runtime_unplug_check || (nl_idx >= 0 && nl < 0) ||
                (ev_idx >= 0 && hs_ev_fd < 0) || (ev_idx < 0 && hs_ev_fd >= 0)) {
                break;
            }
        }

        uint64_t now_ms = router_now_ms();
        if (triggered && !sock_explicit) {
            struct typec_audio_routing_config rel_cfg;
            (void)typec_audio_load_routing_config(sysroot, &rel_cfg);
            const char *next_sock = rel_cfg.has_sock_override
                                        ? rel_cfg.audio_bridge_sock
                                        : DIJUN_DEFAULT_AUDIO_SOCK;
            if (!sock_path || strcmp(sock_path, next_sock) != 0) {
                ws.pending_sidecar_sync = true;
            }
            snprintf(cfg_sock_buf, sizeof(cfg_sock_buf), "%s", next_sock);
            sock_path = cfg_sock_buf;
        }
        /* R3.5.7-C (3a): Fast unplug propagation (<10ms instead of 50-90ms netlink/udev lag).
         * Only inspected when last_usb_card >= 1 (zero wakeups when idle / #10B deep sleep). */
        if (runtime_unplug_check && ws.last_usb_card >= 1) {
            struct typec_audio_probe_result cur;
            if (typec_router_watch_handle_runtime_unplug(&ws, sysroot, sock_path,
                                                         call_mode, now_ms, &cur)) {
                print_probe(&cur, as_json);
            }
        }
        {
            struct typec_audio_probe_result cur;
            if (typec_router_watch_step_probe(&ws, sysroot, sock_path, call_mode,
                                              now_ms, triggered, need_hw_i2c, &cur)) {
                print_probe(&cur, as_json);
            }
        }
    }
    typec_headset_close_uinput(uinput_fd);
    if (hs_ev_fd >= 0) close(hs_ev_fd);
    if (inot_fd >= 0) close(inot_fd);
    if (nl >= 0) close(nl);
    if (router_lock_fd >= 0) close(router_lock_fd);
    router_write_metrics(metrics_out, loop_iters, router_proc_cpu_ms() - cpu0_ms);
#endif
    return 0;
}
#endif
