/* SPDX-License-Identifier: Apache-2.0
 * dijun_touch_gesture_guard_main.c - Event-Driven /dev/xiaomi-touch & 5s 1Hz AOD Guard
 *
 * BH#13 & #09 (WS-B) Design:
 *   - Pure blocking poll(-1) when settled (no pending backoff, no active timer) -> 0 wakeups (#10B).
 *   - Event-driven inotify watches vendor_dir {aod_gesture.conf, aod.conf, touch_profile.conf,
 *     sensor_als_prox.state} + tp_host_dir {tp_feature.state} + parent dirs for directory recreation
 *     and atomic rename (IN_MOVED_TO | IN_CLOSE_WRITE), never self-triggering on touch_aod.state.
 *   - Sole /dev/xiaomi-touch mode writer (Option A relay); does NOT consume KEY_GOTO (354)
 *     (owned solely by dijun_smart_aod_daemon).
 *   - Rejects regular sysfs files & symlinks from poll(); evicts closed/errored fds immediately.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "touch_aod_core.h"
#include "touch_hand_status.h"
#if defined(DIJUN_TOUCH_GUARD_HOST_TEST) && !defined(DIJUN_TOUCH_HAND_STATUS_SEPARATE_TU)
#include "touch_hand_status.c"
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/socket.h>
#if defined(__OHOS__) && !defined(_UAPI_LINUX_SOCKET_H)
#define _UAPI_LINUX_SOCKET_H
typedef sa_family_t __kernel_sa_family_t;
#endif
#include <linux/input.h>
#include <linux/netlink.h>
#include <linux/uinput.h>
#include <poll.h>
#include <stdbool.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define TOUCH_GUARD_MAX_EV_FDS 32
#define TOUCH_GUARD_BUILD_TAG  "r3p5-a2-touch-gesture-guard-20261208"

#ifndef BUS_VIRTUAL
#define BUS_VIRTUAL 0x06
#endif
#ifndef INPUT_PROP_DIRECT
#define INPUT_PROP_DIRECT 0x01
#endif
#ifndef INPUT_PROP_MAX
#define INPUT_PROP_MAX 0x1f
#endif
#ifndef EVIOCGPROP
#define EVIOCGPROP(len) _IOC(_IOC_READ, 'E', 0x09, len)
#endif

typedef enum {
    TOUCH_EVDEV_ACCEPT = 0,
    TOUCH_EVDEV_REJ_IOCTL_ID = 1,
    TOUCH_EVDEV_REJ_BUS_VIRTUAL = 2,
    TOUCH_EVDEV_REJ_SELF_ID = 3,
    TOUCH_EVDEV_REJ_IOCTL_NAME = 4,
    TOUCH_EVDEV_REJ_VIRTUAL_NAME = 5,
    TOUCH_EVDEV_REJ_SELF_SYSNAME = 6,
    TOUCH_EVDEV_REJ_SYSFS_PROBE = 7,
    TOUCH_EVDEV_REJ_SYSFS_VIRTUAL = 8,
} touch_evdev_reject_reason_t;

typedef enum {
    TOUCH_DISP_PWR_OFF  = 0,
    TOUCH_DISP_PWR_DOZE = 1,
    TOUCH_DISP_PWR_ON   = 2,
} touch_disp_pwr_t;

typedef struct {
    int     (*get_id)(int fd, struct input_id *out, void *user);
    int     (*get_name)(int fd, char *buf, size_t cap, void *user);
    int     (*get_phys)(int fd, char *buf, size_t cap, void *user);
    int     (*get_prop)(int fd, unsigned char *buf, size_t cap, void *user);
    int     (*get_abs_bits)(int fd, unsigned char *buf, size_t cap, void *user);
    ssize_t (*readlink_fn)(const char *path, char *buf, size_t cap, void *user);
    void     *user;
} touch_evdev_probe_ops_t;

typedef struct {
    uint64_t virtual_rejected;
    uint64_t probe_failed;
} touch_evdev_scan_stats_t;

typedef struct {
    int (*open_fn)(const char *path, int flags, void *user);
    int (*ioctl_ulong_fn)(int fd, unsigned long req, unsigned long arg, void *user);
    int (*ioctl_ptr_fn)(int fd, unsigned long req, void *arg, void *user);
    int (*close_fn)(int fd, void *user);
    void *user;
} touch_uinput_setup_ops_t;

typedef struct {
    int                  ufd;
    bool                 is_real_uinput;
    char                 sysname[64];
    const char          *sysfs_root;
    touch_rate_limiter_t wake_limiter;
    touch_rate_limiter_t sleep_limiter;
    touch_aod_ctx_t     *ctx;
    uint64_t           (*now_ms_fn)(void *user);
    void                *now_ms_user;
    bool                 sync_now_valid;
    uint64_t             sync_now_ms;
    uint64_t             power_wake_settle_ms;
    uint8_t              last_power_wake_valid;
    uint64_t             last_power_wake_ms;
    uint64_t             phys_pwrkey_guard_ms;
    uint8_t              last_phys_pwrkey_valid;
    uint64_t             last_phys_pwrkey_ms;
    uint64_t             phys_pwrkey_guard_drops;
    uint64_t             power_on_guard_drops;
} touch_uinput_egress_t;

static volatile sig_atomic_t g_stop_flag = 0;

static void on_sigterm(int sig) {
    (void)sig;
    g_stop_flag = 1;
}

static uint64_t mono_ms_now(void) {
    struct timespec ts = {0, 0};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static double touch_proc_cpu_ms(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) return 0.0;
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static void touch_write_metrics(const char *path, uint64_t loops, double cpu_ms) {
    if (!path || !path[0]) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char buf[160];
    int n = snprintf(buf, sizeof(buf),
                     "daemon=dijun_touch_gesture_guard\nloop_iterations=%llu\ncpu_time_ms=%.3f\n",
                     (unsigned long long)loops, cpu_ms);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    close(fd);
}

static bool is_touch_policy_filename(const char *name) {
    if (!name || !name[0]) return false;
    return (strcmp(name, "aod_gesture.conf") == 0 ||
            strcmp(name, "aod.conf") == 0 ||
            strcmp(name, "touch_profile.conf") == 0 ||
            strcmp(name, "unattended_mode") == 0);
}

static bool is_touch_sensor_filename(const char *name) {
    if (!name || !name[0]) return false;
    return (strcmp(name, TOUCH_SENSOR_STATE_FILENAME) == 0);
}

static bool is_touch_tphost_filename(const char *name) {
    if (!name || !name[0]) return false;
    return (strcmp(name, TOUCH_TP_FEATURE_FILENAME) == 0);
}

static bool split_parent_base(const char *dir_path, char *parent_out, size_t pcap,
                              char *base_out, size_t bcap) {
    if (!dir_path || dir_path[0] != '/' || !parent_out || !base_out) return false;
    size_t len = strlen(dir_path);
    while (len > 1U && dir_path[len - 1U] == '/') len--;
    if (len <= 1U) return false;
    const char *last_sl = NULL;
    for (size_t i = 0U; i < len; ++i) {
        if (dir_path[i] == '/') last_sl = dir_path + i;
    }
    if (!last_sl) return false;
    size_t plen = (last_sl == dir_path) ? 1U : (size_t)(last_sl - dir_path);
    size_t blen = (size_t)((dir_path + len) - (last_sl + 1));
    if (blen == 0U || plen >= pcap || blen >= bcap) return false;
    memcpy(parent_out, dir_path, plen);
    parent_out[plen] = '\0';
    memcpy(base_out, last_sl + 1, blen);
    base_out[blen] = '\0';
    return (strcmp(base_out, ".") != 0 && strcmp(base_out, "..") != 0);
}

typedef struct {
    int  fd;
    char vendor_dir[256];
    char vendor_parent[256];
    char vendor_base[128];
    int  wd_vendor;
    int  wd_vendor_parent;

    bool watch_tphost;
    char tphost_dir[256];
    char tphost_parent[256];
    char tphost_base[128];
    int  wd_tphost;
    int  wd_tphost_parent;
} touch_ino_set_t;

#define TOUCH_DIR_WATCH_MASK \
    (IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR | IN_DONT_FOLLOW)
#define TOUCH_PARENT_WATCH_MASK \
    (IN_CREATE | IN_MOVED_TO | IN_ONLYDIR | IN_DONT_FOLLOW)

#define TOUCH_INO_POLICY  (1U << 0)
#define TOUCH_INO_SENSOR  (1U << 1)
#define TOUCH_INO_TPHOST  (1U << 2)

static void touch_ino_attach_dirs(touch_ino_set_t *iset, unsigned int *dirty_out) {
    if (!iset || iset->fd < 0) return;
    if (iset->wd_vendor < 0 && iset->vendor_dir[0]) {
        int wd = inotify_add_watch(iset->fd, iset->vendor_dir, TOUCH_DIR_WATCH_MASK);
        if (wd >= 0) {
            iset->wd_vendor = wd;
            if (dirty_out) *dirty_out |= (TOUCH_INO_POLICY | TOUCH_INO_SENSOR);
        }
    }
    if (iset->wd_vendor_parent < 0 && iset->vendor_parent[0]) {
        iset->wd_vendor_parent = inotify_add_watch(iset->fd, iset->vendor_parent,
                                                   TOUCH_PARENT_WATCH_MASK);
    }
    if (iset->watch_tphost) {
        if (iset->wd_tphost < 0 && iset->tphost_dir[0]) {
            int wd = inotify_add_watch(iset->fd, iset->tphost_dir, TOUCH_DIR_WATCH_MASK);
            if (wd >= 0) {
                iset->wd_tphost = wd;
                if (dirty_out) *dirty_out |= TOUCH_INO_TPHOST;
            }
        }
        if (iset->wd_tphost_parent < 0 && iset->tphost_parent[0]) {
            iset->wd_tphost_parent = inotify_add_watch(iset->fd, iset->tphost_parent,
                                                       TOUCH_PARENT_WATCH_MASK);
        }
    }
}

static void strip_single_trailing_slash(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    if (n > 1U && s[n - 1U] == '/' && s[n - 2U] != '/') {
        s[n - 1U] = '\0';
    }
}

static void touch_ino_init(touch_ino_set_t *iset, const char *vendor_dir,
                           const char *tphost_dir, bool watch_tphost) {
    memset(iset, 0, sizeof(*iset));
    iset->fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    iset->wd_vendor = -1;
    iset->wd_vendor_parent = -1;
    iset->wd_tphost = -1;
    iset->wd_tphost_parent = -1;
    iset->watch_tphost = watch_tphost;
    if (vendor_dir && vendor_dir[0]) {
        snprintf(iset->vendor_dir, sizeof(iset->vendor_dir), "%s", vendor_dir);
        strip_single_trailing_slash(iset->vendor_dir);
        (void)split_parent_base(iset->vendor_dir, iset->vendor_parent, sizeof(iset->vendor_parent),
                                iset->vendor_base, sizeof(iset->vendor_base));
    }
    if (watch_tphost && tphost_dir && tphost_dir[0]) {
        snprintf(iset->tphost_dir, sizeof(iset->tphost_dir), "%s", tphost_dir);
        strip_single_trailing_slash(iset->tphost_dir);
        (void)split_parent_base(iset->tphost_dir, iset->tphost_parent, sizeof(iset->tphost_parent),
                                iset->tphost_base, sizeof(iset->tphost_base));
    }
    if (iset->fd >= 0) {
        touch_ino_attach_dirs(iset, NULL);
        if (iset->wd_vendor < 0 && iset->wd_vendor_parent < 0 &&
            iset->wd_tphost < 0 && iset->wd_tphost_parent < 0) {
            close(iset->fd);
            iset->fd = -1;
        }
    }
}

static void touch_ino_close(touch_ino_set_t *iset) {
    if (!iset) return;
    if (iset->fd >= 0) {
        close(iset->fd);
        iset->fd = -1;
    }
    iset->wd_vendor = -1;
    iset->wd_vendor_parent = -1;
    iset->wd_tphost = -1;
    iset->wd_tphost_parent = -1;
}

static unsigned int drain_touch_inotify(touch_ino_set_t *iset, bool *out_dead) {
    unsigned int flags = 0U;
    if (!iset || iset->fd < 0) return 0U;
    char ibuf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    bool reattach = false;

    for (int iter = 0; iter < 64; ++iter) {
        ssize_t n = read(iset->fd, ibuf, sizeof(ibuf));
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
            const struct inotify_event *ev =
                (const struct inotify_event *)(const void *)(ibuf + off);
            size_t step = sizeof(struct inotify_event) + (size_t)ev->len;
            if (step > (size_t)n - off) break;

            if ((ev->mask & IN_Q_OVERFLOW) != 0U) {
                flags |= TOUCH_INO_POLICY | TOUCH_INO_SENSOR;
                if (iset->watch_tphost) flags |= TOUCH_INO_TPHOST;
                reattach = true;
                off += step;
                continue;
            }

            const char *ename = (ev->len > 0U && ev->name[0] != '\0') ? ev->name : NULL;
            if (ev->len > 0U && memchr(ev->name, '\0', ev->len) == NULL) {
                ename = NULL;
            }

            if (ev->wd == iset->wd_vendor && iset->wd_vendor >= 0) {
                if ((ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED | IN_UNMOUNT)) != 0U) {
                    if ((ev->mask & IN_IGNORED) == 0U) {
                        (void)inotify_rm_watch(iset->fd, iset->wd_vendor);
                    }
                    iset->wd_vendor = -1;
                    reattach = true;
                }
                if (ename && (ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE)) != 0U) {
                    if (is_touch_policy_filename(ename)) {
                        flags |= TOUCH_INO_POLICY;
                    } else if ((ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO)) != 0U &&
                               is_touch_sensor_filename(ename)) {
                        flags |= TOUCH_INO_SENSOR;
                    }
                }
            }

            if (iset->watch_tphost && ev->wd == iset->wd_tphost && iset->wd_tphost >= 0) {
                if ((ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED | IN_UNMOUNT)) != 0U) {
                    if ((ev->mask & IN_IGNORED) == 0U) {
                        (void)inotify_rm_watch(iset->fd, iset->wd_tphost);
                    }
                    iset->wd_tphost = -1;
                    reattach = true;
                }
                if (ename && (ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO)) != 0U) {
                    if (is_touch_tphost_filename(ename)) {
                        flags |= TOUCH_INO_TPHOST;
                    }
                }
            }

            /* Parent watches share the same wd when vendor_dir & tphost_dir share a parent */
            if (ev->wd == iset->wd_vendor_parent && iset->wd_vendor_parent >= 0) {
                if ((ev->mask & (IN_IGNORED | IN_UNMOUNT)) != 0U) {
                    iset->wd_vendor_parent = -1;
                } else if (ename && (ev->mask & (IN_CREATE | IN_MOVED_TO)) != 0U &&
                           strcmp(ename, iset->vendor_base) == 0) {
                    if (iset->wd_vendor >= 0) {
                        (void)inotify_rm_watch(iset->fd, iset->wd_vendor);
                        iset->wd_vendor = -1;
                    }
                    reattach = true;
                }
            }
            if (iset->watch_tphost && ev->wd == iset->wd_tphost_parent &&
                iset->wd_tphost_parent >= 0) {
                if ((ev->mask & (IN_IGNORED | IN_UNMOUNT)) != 0U) {
                    iset->wd_tphost_parent = -1;
                } else if (ename && (ev->mask & (IN_CREATE | IN_MOVED_TO)) != 0U &&
                           strcmp(ename, iset->tphost_base) == 0) {
                    if (iset->wd_tphost >= 0) {
                        (void)inotify_rm_watch(iset->fd, iset->wd_tphost);
                        iset->wd_tphost = -1;
                    }
                    reattach = true;
                }
            }

            off += step;
        }
    }

    if (reattach && (!out_dead || !*out_dead)) {
        touch_ino_attach_dirs(iset, &flags);
        if (iset->wd_vendor < 0 && iset->wd_vendor_parent < 0 &&
            iset->wd_tphost < 0 && iset->wd_tphost_parent < 0 && out_dead) {
            *out_dead = true;
        }
    }
    return flags;
}

static bool drain_touch_uevent(int nlfd, bool *out_dead, bool *out_input_added) {
    bool relevant = false;
    char ubuf[8192];
    for (int iter = 0; iter < 64; ++iter) {
        ssize_t n = recv(nlfd, ubuf, sizeof(ubuf), MSG_TRUNC);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOBUFS) {
                relevant = true;
                if (out_input_added) *out_input_added = true;
                continue;
            }
            if (errno != EAGAIN && errno != EWOULDBLOCK && out_dead) {
                *out_dead = true;
            }
            break;
        }
        if (n == 0) break;
        size_t avail = (size_t)n;
        if (avail > sizeof(ubuf)) {
            /* Truncated netlink datagram: conservatively trigger rescan & env refresh */
            avail = sizeof(ubuf);
            relevant = true;
            if (out_input_added) *out_input_added = true;
        }
        size_t pos = 0U;
        while (pos < avail) {
            const char *tok = ubuf + pos;
            size_t tlen = strnlen(tok, avail - pos);
            if (tlen >= 22U && memcmp(tok, "SUBSYSTEM=power_supply", 22U) == 0) {
                relevant = true;
            } else if (tlen >= 19U && memcmp(tok, "SUBSYSTEM=backlight", 19U) == 0) {
                relevant = true;
            } else if (tlen >= 13U && memcmp(tok, "SUBSYSTEM=drm", 13U) == 0) {
                relevant = true;
            } else if (tlen >= 15U && memcmp(tok, "SUBSYSTEM=input", 15U) == 0 && out_input_added) {
                *out_input_added = true;
            }
            pos += tlen + 1U;
        }
    }
    return relevant;
}

static int touch_evdev_ioctl_ptr(int fd, uint32_t req, void *arg) {
#if defined(__GLIBC__)
    return ioctl(fd, (unsigned long)req, arg);
#else
    return ioctl(fd, (int)req, arg);
#endif
}

static unsigned char touch_ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

static bool touch_starts_with_icase(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    while (*prefix) {
        if (*s == '\0' || touch_ascii_lower((unsigned char)*s) != touch_ascii_lower((unsigned char)*prefix)) {
            return false;
        }
        s++;
        prefix++;
    }
    return true;
}

static bool touch_ends_with_icase(const char *s, const char *suffix) {
    if (!s || !suffix) return false;
    size_t slen = strlen(s);
    size_t xlen = strlen(suffix);
    if (xlen == 0U || slen < xlen) return false;
    return touch_starts_with_icase(s + (slen - xlen), suffix);
}

static bool touch_eq_icase(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (touch_ascii_lower((unsigned char)*a) != touch_ascii_lower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static bool touch_has_prefixed_digits(const char *s, const char *prefix) {
    if (!s || !prefix) return false;
    size_t plen = strlen(prefix);
    if (strncmp(s, prefix, plen) != 0) return false;
    if (s[plen] < '0' || s[plen] > '9') return false;
    for (size_t i = plen + 1U; s[i] != '\0'; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
    }
    return true;
}

static bool touch_is_known_virtual_vid_pid(const struct input_id *id) {
    if (!id) return true;
    if (id->vendor == TOUCH_UINPUT_VENDOR_ID &&
        (id->product == TOUCH_UINPUT_PRODUCT_ID || /* dijun_touch_wake_bridge */
         id->product == 0x5F0DU ||                 /* dijun-fod-wakeup */
         id->product == 0x5B7AU ||                 /* dijun-backtap-input */
         id->product == 0x4904U)) {                /* dijun-headset-media-key */
        return true;
    }
    if (id->vendor == 0x18D1U &&
        (id->product == 0x4E45U ||                 /* dijun_anco_touch_240hz */
         id->product == TOUCH_HAND_UINPUT_PRODUCT_ID)) { /* hand_status_dev */
        return true;
    }
    return false;
}

static bool touch_contains_icase(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; ++p) {
        size_t i = 0U;
        while (i < nlen && p[i] != '\0' &&
               touch_ascii_lower((unsigned char)p[i]) == touch_ascii_lower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static bool touch_is_virtual_bridge_name(const char *name) {
    if (!name || !name[0]) return true;
    if (strcmp(name, TOUCH_UINPUT_BRIDGE_NAME) == 0) return true;
    if (strcmp(name, TOUCH_HAND_DEV_NAME) == 0) return true;
    if (touch_starts_with_icase(name, "dijun_") ||
        touch_starts_with_icase(name, "dijun-") ||
        touch_starts_with_icase(name, "uinput") ||
        touch_contains_icase(name, "uinput")) {
        return true;
    }
    if (touch_ends_with_icase(name, "_bridge") ||
        touch_ends_with_icase(name, "-bridge")) {
        return true;
    }
    return false;
}

static bool touch_path_has_segment(const char *path, const char *seg) {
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

static bool touch_path_is_virtual_input_sysfs(const char *target) {
    if (!target || !target[0]) return false;
    return (strstr(target, "devices/virtual/input/") != NULL ||
            strstr(target, "/virtual/input/") != NULL ||
            strstr(target, "devices/virtual/misc/uinput") != NULL ||
            touch_path_has_segment(target, "uinput"));
}

static bool touch_extract_input_leaf(const char *target, char *out, size_t cap) {
    if (!target || !out || cap < 8U) return false;
    const char *sl = strrchr(target, '/');
    const char *leaf = sl ? (sl + 1) : target;
    if (!touch_has_prefixed_digits(leaf, "input")) return false;
    int n = snprintf(out, cap, "%s", leaf);
    return (n > 0 && (size_t)n < cap);
}

static ssize_t touch_do_readlink(const char *path, char *buf, size_t cap,
                                 const touch_evdev_probe_ops_t *ops) {
    if (!path || !buf || cap < 2U) return -1;
    ssize_t rl = (ops && ops->readlink_fn)
                     ? ops->readlink_fn(path, buf, cap - 1U, ops->user)
                     : readlink(path, buf, cap - 1U);
    if (rl <= 0) {
        buf[0] = '\0';
        return -1;
    }
    if ((size_t)rl >= (cap - 1U)) {
        buf[0] = '\0';
        return -2; /* Truncation -> immediate Fail-Closed without fallback */
    }
    buf[rl] = '\0';
    return rl;
}

/* Classify /sys/class/input/<ev_name> strictly via readlink (zero /proc access).
 * Returns: 1=physical, 0=virtual (/devices/virtual/input/), -1=probe failed, -2=self_sysname */
static int touch_probe_sysfs_evdev_kind(const char *sysfs_root, const char *ev_name,
                                        const char *self_sysname,
                                        const touch_evdev_probe_ops_t *ops) {
    if (!sysfs_root || !sysfs_root[0] || !ev_name || !ev_name[0]) return -1;
    if (self_sysname && self_sysname[0] && strcmp(ev_name, self_sysname) == 0) {
        return -2;
    }

    char p_ev[512], p_dev[512], p_inp[512];
    char l_ev[512], l_dev[512], l_inp[512];
    l_ev[0] = '\0';
    l_dev[0] = '\0';
    l_inp[0] = '\0';

    int n1 = snprintf(p_ev, sizeof(p_ev), "%s/class/input/%s", sysfs_root, ev_name);
    int n2 = snprintf(p_dev, sizeof(p_dev), "%s/class/input/%s/device", sysfs_root, ev_name);
    if (n1 <= 0 || (size_t)n1 >= sizeof(p_ev) || n2 <= 0 || (size_t)n2 >= sizeof(p_dev)) {
        return -1;
    }

    ssize_t r_ev = touch_do_readlink(p_ev, l_ev, sizeof(l_ev), ops);
    if (r_ev == -2) return -1;
    ssize_t r_dev = touch_do_readlink(p_dev, l_dev, sizeof(l_dev), ops);
    if (r_dev == -2) return -1;
    bool got_ev = (r_ev > 0);
    bool got_dev = (r_dev > 0);
    bool got_inp = false;

    if (got_dev && strstr(l_dev, "devices/") == NULL) {
        char in_leaf[64];
        if (touch_extract_input_leaf(l_dev, in_leaf, sizeof(in_leaf))) {
            int n3 = snprintf(p_inp, sizeof(p_inp), "%s/class/input/%s", sysfs_root, in_leaf);
            if (n3 > 0 && (size_t)n3 < sizeof(p_inp)) {
                ssize_t r_inp = touch_do_readlink(p_inp, l_inp, sizeof(l_inp), ops);
                if (r_inp == -2) return -1;
                got_inp = (r_inp > 0);
            }
        }
    }

    if (!got_ev && !got_dev && !got_inp) {
        return -1; /* Fail-Closed when sysfs entry is missing or unreadable */
    }

    if (self_sysname && self_sysname[0]) {
        if ((got_ev && touch_path_has_segment(l_ev, self_sysname)) ||
            (got_dev && touch_path_has_segment(l_dev, self_sysname)) ||
            (got_inp && touch_path_has_segment(l_inp, self_sysname))) {
            return -2;
        }
    }

    if ((got_ev && touch_path_is_virtual_input_sysfs(l_ev)) ||
        (got_dev && touch_path_is_virtual_input_sysfs(l_dev)) ||
        (got_inp && touch_path_is_virtual_input_sysfs(l_inp))) {
        return 0;
    }

    bool has_devices = (got_ev && strstr(l_ev, "devices/") != NULL) ||
                       (got_dev && strstr(l_dev, "devices/") != NULL) ||
                       (got_inp && strstr(l_inp, "devices/") != NULL);
    return has_devices ? 1 : -1;
}

static bool touch_has_abs_mt_xy(const unsigned char abs_bits[(ABS_MAX + 7) / 8]) {
    bool has_x = ((abs_bits[ABS_MT_POSITION_X / 8] & (1U << (ABS_MT_POSITION_X % 8))) != 0U);
    bool has_y = ((abs_bits[ABS_MT_POSITION_Y / 8] & (1U << (ABS_MT_POSITION_Y % 8))) != 0U);
    return has_x && has_y;
}

static bool touch_fd_get_abs_bits(int fd, unsigned char abs_bits[(ABS_MAX + 7) / 8],
                                  const touch_evdev_probe_ops_t *ops) {
    memset(abs_bits, 0, (ABS_MAX + 7) / 8);
    if (ops && ops->get_abs_bits) {
        return (ops->get_abs_bits(fd, abs_bits, (ABS_MAX + 7) / 8, ops->user) >= 0);
    }
    return (touch_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGBIT(EV_ABS, (ABS_MAX + 7) / 8), abs_bits) >= 0);
}

/* Narrow real-silicon exception for Xiaomi 15S Pro xiaomi_touch_dijun.ko kernel touchscreen
 * wrapper: registers Xiaomi_Touch_Input_0 with dev.parent==NULL (/devices/virtual/input/input3),
 * Bus=0x0000, Vendor=0x06c2 (1730), Product=0x0040 (64), Phys=Xiaomi_Touch_Device_0,
 * INPUT_PROP_DIRECT, and MT-B ABS_MT_POSITION_X/Y. */
static bool touch_is_xiaomi_kernel_touch_wrapper(int fd, const struct input_id *id,
                                                 const char *name,
                                                 bool got_abs,
                                                 const unsigned char abs_bits[(ABS_MAX + 7) / 8],
                                                 const touch_evdev_probe_ops_t *ops) {
    if (!id || !name || !got_abs) return false;
    if (id->bustype != XM_KERNEL_TOUCH_BUS_TYPE ||
        id->vendor != XM_KERNEL_TOUCH_VENDOR_ID ||
        id->product != XM_KERNEL_TOUCH_PRODUCT_ID ||
        id->version != 0x0000U) {
        return false;
    }
    if (!touch_has_prefixed_digits(name, "Xiaomi_Touch_Input_")) {
        return false;
    }
    if (!touch_has_abs_mt_xy(abs_bits)) {
        return false;
    }
    char phys[128];
    memset(phys, 0, sizeof(phys));
    int prc = (ops && ops->get_phys)
                  ? ops->get_phys(fd, phys, sizeof(phys) - 1U, ops->user)
                  : touch_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGPHYS(sizeof(phys) - 1U), phys);
    phys[sizeof(phys) - 1U] = '\0';
    if (prc < 0 || !touch_has_prefixed_digits(phys, "Xiaomi_Touch_Device_")) {
        return false;
    }
    /* Name and phys numeric touch_id suffix must match exactly (e.g. _0 == _0) */
    if (strcmp(name + 19, phys + 20) != 0) {
        return false;
    }
    unsigned char prop_bits[(INPUT_PROP_MAX + 7) / 8];
    memset(prop_bits, 0, sizeof(prop_bits));
    int gprc = (ops && ops->get_prop)
                   ? ops->get_prop(fd, prop_bits, sizeof(prop_bits), ops->user)
                   : touch_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGPROP(sizeof(prop_bits)), prop_bits);
    if (gprc < 0) {
        return false;
    }
    return ((prop_bits[INPUT_PROP_DIRECT / 8] & (1U << (INPUT_PROP_DIRECT % 8))) != 0U);
}

/* Multi-layer Fail-Closed evdev filter blocking self/virtual uinput echo loops. */
static bool touch_evdev_should_accept(int fd, const char *sysfs_root, const char *ev_name,
                                      const char *self_sysname,
                                      const touch_evdev_probe_ops_t *ops,
                                      touch_evdev_reject_reason_t *reason_out,
                                      bool *is_touch_out) {
    if (is_touch_out) *is_touch_out = false;
    if (reason_out) *reason_out = TOUCH_EVDEV_REJ_IOCTL_ID;

    /* Layer 1: EVIOCGID (Fail-Closed on failure; reject BUS_VIRTUAL & known virtual VID:PID) */
    struct input_id id;
    memset(&id, 0, sizeof(id));
    int irc = (ops && ops->get_id)
                  ? ops->get_id(fd, &id, ops->user)
                  : touch_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGID, &id);
    if (irc < 0) {
        if (reason_out) *reason_out = TOUCH_EVDEV_REJ_IOCTL_ID;
        return false;
    }
    if (id.bustype == BUS_VIRTUAL) {
        if (reason_out) *reason_out = TOUCH_EVDEV_REJ_BUS_VIRTUAL;
        return false;
    }
    if (touch_is_known_virtual_vid_pid(&id)) {
        if (reason_out) *reason_out = TOUCH_EVDEV_REJ_SELF_ID;
        return false;
    }

    /* Layer 2: EVIOCGNAME (Fail-Closed on failure/empty; reject self & virtual bridge names) */
    char name[128];
    memset(name, 0, sizeof(name));
    int nrc = (ops && ops->get_name)
                  ? ops->get_name(fd, name, sizeof(name) - 1U, ops->user)
                  : touch_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGNAME(sizeof(name) - 1U), name);
    name[sizeof(name) - 1U] = '\0';
    if (nrc < 0 || name[0] == '\0') {
        if (reason_out) *reason_out = TOUCH_EVDEV_REJ_IOCTL_NAME;
        return false;
    }
    if (touch_is_virtual_bridge_name(name)) {
        if (reason_out) *reason_out = TOUCH_EVDEV_REJ_VIRTUAL_NAME;
        return false;
    }

    /* Layer 3 & 4: Self UI_GET_SYSNAME + sysfs /devices/virtual/input/ check (Fail-Closed) */
    int skind = touch_probe_sysfs_evdev_kind(sysfs_root, ev_name, self_sysname, ops);
    if (skind == -2) {
        if (reason_out) *reason_out = TOUCH_EVDEV_REJ_SELF_SYSNAME;
        return false;
    }
    if (skind < 0) {
        if (reason_out) *reason_out = TOUCH_EVDEV_REJ_SYSFS_PROBE;
        return false;
    }

    unsigned char abs_bits[(ABS_MAX + 7) / 8];
    bool got_abs = touch_fd_get_abs_bits(fd, abs_bits, ops);
    if (skind == 0) {
        if (!touch_is_xiaomi_kernel_touch_wrapper(fd, &id, name, got_abs, abs_bits, ops)) {
            if (reason_out) *reason_out = TOUCH_EVDEV_REJ_SYSFS_VIRTUAL;
            return false;
        }
    }

    if (is_touch_out) {
        *is_touch_out = got_abs &&
                        ((abs_bits[ABS_MT_POSITION_X / 8] & (1U << (ABS_MT_POSITION_X % 8))) != 0U);
    }
    if (reason_out) *reason_out = TOUCH_EVDEV_ACCEPT;
    return true;
}

static bool is_strict_event_node_name(const char *name) {
    if (!name || strncmp(name, "event", 5) != 0) return false;
    if (name[5] < '0' || name[5] > '9') return false;
    for (size_t i = 6U; name[i] != '\0'; ++i) {
        if (name[i] < '0' || name[i] > '9') return false;
    }
    return true;
}

static uint32_t rescan_input_evdevs_ex(const char *in_dir,
                                       const char *sysfs_root,
                                       const char *self_sysname,
                                       const touch_evdev_probe_ops_t *ops,
                                       touch_evdev_scan_stats_t *stats_io,
                                       int ev_fds[TOUCH_GUARD_MAX_EV_FDS],
                                       dev_t ev_devs[TOUCH_GUARD_MAX_EV_FDS],
                                       ino_t ev_inos[TOUCH_GUARD_MAX_EV_FDS],
                                       bool ev_is_touch[TOUCH_GUARD_MAX_EV_FDS],
                                       int *ev_cnt_io) {
    if (!in_dir || !ev_cnt_io) return 0U;
    bool allow_sandbox_fifo = (strcmp(in_dir, "/dev/input") != 0);
    const char *sroot = (sysfs_root && sysfs_root[0]) ? sysfs_root : "/sys";
    DIR *idir = opendir(in_dir);
    if (idir) {
        int idfd = dirfd(idir);
        struct dirent *de;
        while (idfd >= 0 && (de = readdir(idir)) != NULL) {
            if (!is_strict_event_node_name(de->d_name)) continue;
            struct stat st;
            if (fstatat(idfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
            /* Strictly forbid symlinks and regular files; FIFOs permitted ONLY in host sandboxes */
            bool mode_ok = S_ISCHR(st.st_mode) || (allow_sandbox_fifo && S_ISFIFO(st.st_mode));
            if (!mode_ok) continue;

            bool already = false;
            int free_slot = -1;
            for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
                if (ev_fds[i] >= 0 && ev_devs[i] == st.st_dev && ev_inos[i] == st.st_ino) {
                    already = true;
                    break;
                }
                if (ev_fds[i] < 0 && free_slot < 0) {
                    free_slot = i;
                }
            }
            if (already || free_slot < 0) continue;

            int efd = openat(idfd, de->d_name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
            if (efd >= 0) {
                struct stat fst;
                bool dup_after_open = false;
                bool fmode_ok = (fstat(efd, &fst) == 0) &&
                                (S_ISCHR(fst.st_mode) || (allow_sandbox_fifo && S_ISFIFO(fst.st_mode)));
                if (fmode_ok) {
                    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
                        if (ev_fds[i] >= 0 && ev_devs[i] == fst.st_dev && ev_inos[i] == fst.st_ino) {
                            dup_after_open = true;
                            break;
                        }
                    }
                    bool accepted = false;
                    bool is_touch = false;
                    if (!dup_after_open) {
                        if (S_ISCHR(fst.st_mode) || ops != NULL) {
                            touch_evdev_reject_reason_t reason = TOUCH_EVDEV_ACCEPT;
                            accepted = touch_evdev_should_accept(efd, sroot, de->d_name,
                                                                 self_sysname, ops,
                                                                 &reason, &is_touch);
                            if (!accepted && stats_io) {
                                if (reason == TOUCH_EVDEV_REJ_IOCTL_ID ||
                                    reason == TOUCH_EVDEV_REJ_IOCTL_NAME ||
                                    reason == TOUCH_EVDEV_REJ_SYSFS_PROBE) {
                                    stats_io->probe_failed++;
                                } else {
                                    stats_io->virtual_rejected++;
                                }
                            }
                        } else {
                            /* Host sandbox FIFO without ioctl mock: enforce sysfs virtual filter
                             * whenever an explicit sandbox sysfs_root (!= "/sys") provides a
                             * matching class/input/eventN node (never leak host /sys into FIFO tests). */
                            char p_chk[512];
                            struct stat sst;
                            bool has_custom_sys = (strcmp(sroot, "/sys") != 0);
                            int pn = has_custom_sys
                                         ? snprintf(p_chk, sizeof(p_chk), "%s/class/input/%s", sroot, de->d_name)
                                         : -1;
                            if (pn > 0 && (size_t)pn < sizeof(p_chk) && lstat(p_chk, &sst) == 0) {
                                int sk = touch_probe_sysfs_evdev_kind(sroot, de->d_name, self_sysname, NULL);
                                if (sk == 1) {
                                    accepted = true;
                                } else if (stats_io) {
                                    if (sk == -1) stats_io->probe_failed++;
                                    else stats_io->virtual_rejected++;
                                }
                            } else if (self_sysname && self_sysname[0] &&
                                       strcmp(de->d_name, self_sysname) == 0) {
                                if (stats_io) stats_io->virtual_rejected++;
                            } else {
                                accepted = true;
                            }
                        }
                    }
                    if (accepted) {
                        ev_fds[free_slot] = efd;
                        ev_devs[free_slot] = fst.st_dev;
                        ev_inos[free_slot] = fst.st_ino;
                        ev_is_touch[free_slot] = is_touch;
                    } else {
                        close(efd);
                    }
                } else {
                    close(efd);
                }
            }
        }
        closedir(idir);
    }

    int high = 0;
    uint32_t touch_cnt = 0U;
    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
        if (ev_fds[i] >= 0) {
            high = i + 1;
            if (ev_is_touch[i]) touch_cnt++;
        }
    }
    *ev_cnt_io = high;
    return touch_cnt;
}

#ifdef DIJUN_TOUCH_GUARD_HOST_TEST
__attribute__((unused))
static uint32_t rescan_input_evdevs(const char *in_dir,
                                    int ev_fds[TOUCH_GUARD_MAX_EV_FDS],
                                    dev_t ev_devs[TOUCH_GUARD_MAX_EV_FDS],
                                    ino_t ev_inos[TOUCH_GUARD_MAX_EV_FDS],
                                    bool ev_is_touch[TOUCH_GUARD_MAX_EV_FDS],
                                    int *ev_cnt_io) {
    return rescan_input_evdevs_ex(in_dir, "/sys", NULL, NULL, NULL,
                                  ev_fds, ev_devs, ev_inos, ev_is_touch, ev_cnt_io);
}
#endif

static bool reload_sensor_als_prox_file(touch_aod_ctx_t *ctx, const char *vendor_dir,
                                        uint8_t screen_on) {
    if (!ctx || !vendor_dir || !vendor_dir[0]) return false;
    char sp[384], sbuf[2048];
    int pn = snprintf(sp, sizeof(sp), "%s/%s", vendor_dir, TOUCH_SENSOR_STATE_FILENAME);
    if (pn <= 0 || (size_t)pn >= sizeof(sp)) return false;
    size_t slen = 0U;
    int rrc = touch_aod_read_file_safe(sp, sbuf, sizeof(sbuf), &slen);
    if (rrc == -ENOENT) return false;
    if (rrc != 0 || slen == 0U) {
        ctx->malformed_state_reads++;
        return false;
    }
    uint8_t prox = ctx->prox_near;
    float lux = ctx->ambient_lux;
    uint64_t mms = ctx->sensor_mono_ms;
    uint8_t got_p = 0U, got_l = 0U;
    int prc = touch_aod_parse_sensor_state_text(sbuf, slen, &prox, &lux, &mms, &got_p, &got_l);
    if (prc != 0 && !got_p && !got_l) {
        ctx->malformed_state_reads++;
        return false;
    }
    if (prc == -EBADMSG) {
        ctx->malformed_state_reads++;
    }
    ctx->sensor_mono_ms = mms;
    uint8_t prev_occ = (uint8_t)touch_aod_is_pocket_occluded(ctx);
    touch_aod_update_environment(ctx, prox, lux, screen_on, ctx->on_lockscreen);
    if ((uint8_t)touch_aod_is_pocket_occluded(ctx) != prev_occ) {
        ctx->hw_sync_next_retry_ms = 0ULL;
    }
    return true;
}

static bool reload_tp_feature_file(touch_aod_ctx_t *ctx, const char *tphost_dir, uint64_t now_ms) {
    if (!ctx || !tphost_dir || !tphost_dir[0]) return false;
    char tp[384], tbuf[2048];
    int pn = snprintf(tp, sizeof(tp), "%s/%s", tphost_dir, TOUCH_TP_FEATURE_FILENAME);
    if (pn <= 0 || (size_t)pn >= sizeof(tp)) return false;
    size_t tlen = 0U;
    int rrc = touch_aod_read_file_safe(tp, tbuf, sizeof(tbuf), &tlen);
    if (rrc == -ENOENT) return false;
    if (rrc != 0 || tlen == 0U) {
        ctx->malformed_state_reads++;
        return false;
    }
    return (touch_aod_apply_tp_feature_text(ctx, tbuf, tlen, now_ms) == 0);
}

static int read_sysfs_int(const char *sysfs_root, const char *rel, int def_val);
static int read_sysfs_token(const char *sysfs_root, const char *rel, char *buf, size_t cap);

static void inspect_drm_dsi_connector(const char *sysfs_root,
                                      const char *conn_name,
                                      bool *any_known_io,
                                      bool *any_off_out,
                                      bool *any_on_out,
                                      bool *any_doze_out,
                                      bool *any_dpms_off_out,
                                      bool *any_dpms_on_disabled_out) {
    char rel[256];
    char tok[64];
    bool c_on = false;
    bool c_dpms_on = false;
    bool c_off = false;
    bool c_doze = false;
    bool c_dpms_off = false;
    bool c_disabled = false;
    int rn = snprintf(rel, sizeof(rel), "class/drm/%s/dpms", conn_name);
    if (rn > 0 && (size_t)rn < sizeof(rel) &&
        read_sysfs_token(sysfs_root, rel, tok, sizeof(tok)) > 0) {
        if (touch_eq_icase(tok, "on")) {
            if (any_known_io) *any_known_io = true;
            c_on = true;
            c_dpms_on = true;
        } else if (touch_eq_icase(tok, "standby") || touch_eq_icase(tok, "suspend")) {
            if (any_known_io) *any_known_io = true;
            c_doze = true;
            c_off = true;
        } else if (touch_eq_icase(tok, "off")) {
            if (any_known_io) *any_known_io = true;
            c_dpms_off = true;
            c_off = true;
        }
    }
    rn = snprintf(rel, sizeof(rel), "class/drm/%s/enabled", conn_name);
    if (rn > 0 && (size_t)rn < sizeof(rel) &&
        read_sysfs_token(sysfs_root, rel, tok, sizeof(tok)) > 0) {
        if (touch_eq_icase(tok, "enabled")) {
            if (any_known_io) *any_known_io = true;
            c_on = true;
        } else if (touch_eq_icase(tok, "disabled")) {
            if (any_known_io) *any_known_io = true;
            c_disabled = true;
            c_off = true;
        }
    }
    /* Per-connector semantics (R2-K9 + R3.5 Track A/A2): a connector is actively ON iff
     * at least one flag reports ON and neither flag explicitly reports Off/Standby/Suspend/disabled.
     * Track dpms=Standby|Suspend (hardware DOZE) and dpms=Off (explicit blank) separately from
     * dpms=On+disabled so mid-modeset dpms=Off beats latched o2s doze_brightness=2 without
     * masking an active connector's dpms=On+disabled DOZE. */
    if (c_off) {
        if (any_off_out) *any_off_out = true;
        if (c_doze && any_doze_out) *any_doze_out = true;
        if (c_dpms_off && any_dpms_off_out) *any_dpms_off_out = true;
        if (c_dpms_on && c_disabled && any_dpms_on_disabled_out) *any_dpms_on_disabled_out = true;
    } else if (c_on) {
        if (any_on_out) *any_on_out = true;
    }
}

static void query_drm_dsi_power_flags(const char *sysfs_root,
                                      bool *any_known_io,
                                      bool *any_off_out,
                                      bool *any_on_out,
                                      bool *any_doze_out,
                                      bool *explicit_off_out) {
    if (any_off_out) *any_off_out = false;
    if (any_on_out) *any_on_out = false;
    if (any_doze_out) *any_doze_out = false;
    if (explicit_off_out) *explicit_off_out = false;
    if (!sysfs_root || !sysfs_root[0]) return;

    bool any_dpms_off = false;
    bool any_dpms_on_disabled = false;

    inspect_drm_dsi_connector(sysfs_root, "card0-DSI-1", any_known_io,
                              any_off_out, any_on_out, any_doze_out,
                              &any_dpms_off, &any_dpms_on_disabled);

    char drm_dir[384];
    int dn = snprintf(drm_dir, sizeof(drm_dir), "%s/class/drm", sysfs_root);
    if (dn > 0 && (size_t)dn < sizeof(drm_dir)) {
        DIR *d = opendir(drm_dir);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strncmp(de->d_name, "card", 4) != 0 || strstr(de->d_name, "-DSI-") == NULL) {
                    continue;
                }
                if (strcmp(de->d_name, "card0-DSI-1") == 0) {
                    continue;
                }
                inspect_drm_dsi_connector(sysfs_root, de->d_name, any_known_io,
                                          any_off_out, any_on_out, any_doze_out,
                                          &any_dpms_off, &any_dpms_on_disabled);
            }
            closedir(d);
        }
    }
    if (explicit_off_out) {
        *explicit_off_out = any_dpms_off && !any_dpms_on_disabled;
    }
}

/* Distinguish true screen OFF / true hardware 1Hz AOD DOZE / normal PWR_ON (including low
 * interactive brightness 1..327 AND ramping-up panels where DRM dpms=="On" / enabled=="enabled"
 * / mi_display power_state==0 while backlight is still 0!). Aligned with R3.5 Track A (#430)
 * single-source-of-truth: authoritative DRM DSI state & backlight bl_power always beat
 * permanently latched XRING O1 o2s doze_brightness=2. Exposes state_known_out so KEY_POWER
 * egress fails closed when display sysfs is unreadable. */
static touch_disp_pwr_t query_display_power_state_checked(const char *sysfs_root,
                                                          int *bri_out,
                                                          bool *state_known_out) {
    if (state_known_out) *state_known_out = false;
    int bri_actual = read_sysfs_int(sysfs_root, "class/backlight/panel0-backlight/actual_brightness", -1);
    int bri_req = read_sysfs_int(sysfs_root, "class/backlight/panel0-backlight/brightness", -1);
    bool bri_actual_ok = (bri_actual >= 0);
    bool bri_req_ok = (bri_req >= 0);
    bool have_bri = (bri_actual_ok || bri_req_ok);
    int bri = 0;
    if (bri_actual_ok && bri_req_ok) {
        bri = (bri_actual > bri_req) ? bri_actual : bri_req;
    } else if (bri_actual_ok) {
        bri = bri_actual;
    } else if (bri_req_ok) {
        bri = bri_req;
    }
    if (bri_out) *bri_out = bri;

    bool any_known = have_bri;
    bool mi_doze_bl_pos = false;
    bool explicit_aod = false;
    bool mi_power_doze = false;
    bool mi_power_on = false;
    bool mi_power_off = false;

    /* R3.5 Track A2 (aligned with #430 dijun_fod_touch_bridge.c):
     * On XRING O1 o2s silicon (hwc_set_doze_brightness / panel+0x899==1), the kernel
     * permanently latches /sys/class/mi_display/disp-DSI-0/doze_brightness=2 after the
     * first AOD/blank cycle and silently ignores userspace writes of 0. Therefore we MUST
     * query authoritative DRM DSI state (dpms/enabled) and backlight bl_power FIRST and
     * NEVER allow latched doze_brightness=1|2 to override a real lit screen! */
    bool drm_off = false;
    bool drm_on = false;
    bool drm_doze = false;
    bool drm_explicit_off = false;
    query_drm_dsi_power_flags(sysfs_root, &any_known, &drm_off, &drm_on, &drm_doze, &drm_explicit_off);

    int bl_power = read_sysfs_int(sysfs_root, "class/backlight/panel0-backlight/bl_power", -1);
    if (bl_power >= 0) any_known = true;
    bool bl_powerdown = (bl_power > 0);

    char tok[64];
    if (read_sysfs_token(sysfs_root, "class/mi_display/disp-DSI-0/aod_state", tok, sizeof(tok)) > 0) {
        if (strcmp(tok, "1") == 0 || touch_eq_icase(tok, "on") || touch_eq_icase(tok, "doze")) {
            any_known = true;
            explicit_aod = true;
        } else if (strcmp(tok, "0") == 0 || touch_eq_icase(tok, "off")) {
            any_known = true;
        }
    }
    if (read_sysfs_token(sysfs_root, "class/mi_display/disp-DSI-0/power_state", tok, sizeof(tok)) > 0) {
        /* Per mi_disp.h enum disp_power_state:
         * 0=MI_DISP_POWER_ON, 1=LP1, 2=LP2, 3=STANDBY, 4=SUSPEND, 5=OFF.
         * Never treat numeric "0" as OFF! Only recognized tokens mark state known (R2-K2). */
        if (strcmp(tok, "1") == 0 || strcmp(tok, "2") == 0 ||
            touch_eq_icase(tok, "doze") || touch_eq_icase(tok, "doze_suspend") ||
            touch_eq_icase(tok, "lp1") || touch_eq_icase(tok, "lp2")) {
            any_known = true;
            mi_power_doze = true;
        } else if (strcmp(tok, "3") == 0 || strcmp(tok, "4") == 0 || strcmp(tok, "5") == 0 ||
                   touch_eq_icase(tok, "off") || touch_eq_icase(tok, "power_off") ||
                   touch_eq_icase(tok, "powerdown") || touch_eq_icase(tok, "standby") ||
                   touch_eq_icase(tok, "suspend")) {
            any_known = true;
            mi_power_off = true;
        } else if (strcmp(tok, "0") == 0 || touch_eq_icase(tok, "on")) {
            any_known = true;
            mi_power_on = true;
        }
    }
    /* Note: doze_brightness alone NEVER marks state_known=true (Fail-Closed on o2s latch
     * when DRM and backlight sysfs are both missing/unreadable). */
    int doze_bl = read_sysfs_int(sysfs_root, "class/mi_display/disp-DSI-0/doze_brightness", -1);
    if (doze_bl > 0) {
        mi_doze_bl_pos = true;
    }

    /* 1. Explicit backlight hardware power-down (bl_power > 0, e.g. FB_BLANK_POWERDOWN=4, R2-K9) */
    if (bl_powerdown) {
        if (state_known_out) *state_known_out = true;
        return TOUCH_DISP_PWR_OFF;
    }

    /* 2. Non-latched explicit hardware DOZE indicators (absent on o2s silicon, never poisoned
     *    by latched doze_brightness=2):
     *    - mi_power_doze (power_state=1/2/lp1/lp2/doze/doze_suspend) is symmetric with mi_power_off (R2-K1).
     *    - explicit_aod (aod_state=1) guards against high normal brightness (>327) on active DRM ON. */
    if (mi_power_doze ||
        (explicit_aod && !(drm_on && have_bri && bri > (int)AOD_HW_MAX_BRIGHTNESS))) {
        if (state_known_out) *state_known_out = true;
        return TOUCH_DISP_PWR_DOZE;
    }

    /* 3. Authoritative DRM Screen-ON (dpms=="On" && enabled=="enabled" && !bl_powerdown && !mi_power_off):
     *    Unconditionally beats permanently latched o2s doze_brightness=1|2 at ALL brightness
     *    levels (including bri==0 post-power-key wake ramp) so lit-screen events NEVER fire KEY_POWER! */
    if (drm_on && !mi_power_off) {
        if (state_known_out) *state_known_out = true;
        return TOUCH_DISP_PWR_ON;
    }

    /* 4. Authoritative DRM Hardware DOZE (dpms=="Standby"|"Suspend") -> DOZE */
    if (drm_doze) {
        if (state_known_out) *state_known_out = true;
        return TOUCH_DISP_PWR_DOZE;
    }

    /* 5. Authoritative DRM OFF or explicit mi_display OFF (R2-K6/R2-K9):
     *    - Explicit blank (dpms=="Off") returns OFF even with stale actual_brightness=104 or
     *      latched o2s doze_brightness=2.
     *    - Non-ON DSI connector with positive doze_brightness and non-bright panel (e.g.
     *      dpms=="On" + enabled=="disabled" + bri<=327) reports DOZE for hardware AOD DT2W. */
    if (drm_off || mi_power_off) {
        if (state_known_out) *state_known_out = true;
        if (drm_off && mi_doze_bl_pos && !drm_explicit_off &&
            (!have_bri || bri <= (int)AOD_HW_MAX_BRIGHTNESS)) {
            return TOUCH_DISP_PWR_DOZE;
        }
        return TOUCH_DISP_PWR_OFF;
    }

    /* 6. Fallback when DRM sysfs is completely absent:
     *    Active backlight > 0 or mi_power_on beats latched doze_brightness=1|2 -> ON;
     *    explicit bri==0 + positive doze_brightness -> DOZE; unreadable DRM+BL stays Fail-Closed. */
    if ((have_bri && bri > 0) || mi_power_on) {
        if (state_known_out) *state_known_out = true;
        return TOUCH_DISP_PWR_ON;
    }
    if (have_bri && mi_doze_bl_pos) {
        if (state_known_out) *state_known_out = true;
        return TOUCH_DISP_PWR_DOZE;
    }

    if (state_known_out) *state_known_out = any_known;
    return TOUCH_DISP_PWR_OFF;
}

static touch_disp_pwr_t query_display_power_state(const char *sysfs_root, int *bri_out) {
    return query_display_power_state_checked(sysfs_root, bri_out, NULL);
}

static uint8_t query_screen_on_pwr_on(const char *sysfs_root, int *bri_out) {
    return (query_display_power_state(sysfs_root, bri_out) == TOUCH_DISP_PWR_ON) ? 1U : 0U;
}

static int read_sysfs_token(const char *sysfs_root, const char *rel, char *buf, size_t cap) {
    if (!sysfs_root || !sysfs_root[0] || !rel || !buf || cap < 2U) return -1;
    buf[0] = '\0';
    char p[384];
    int pn = snprintf(p, sizeof(p), "%s/%s", sysfs_root, rel);
    if (pn <= 0 || (size_t)pn >= sizeof(p)) return -1;
    int fd = open(p, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n <= 0) {
        buf[0] = '\0';
        return -1;
    }
    buf[n] = '\0';
    size_t start = 0U;
    while (start < (size_t)n && (buf[start] == ' ' || buf[start] == '\t' ||
                                 buf[start] == '\r' || buf[start] == '\n')) {
        start++;
    }
    size_t end = (size_t)n;
    while (end > start && (buf[end - 1U] == ' ' || buf[end - 1U] == '\t' ||
                           buf[end - 1U] == '\r' || buf[end - 1U] == '\n')) {
        end--;
    }
    size_t out_len = end - start;
    if (start > 0U && out_len > 0U) {
        memmove(buf, buf + start, out_len);
    }
    buf[out_len] = '\0';
    return (out_len > 0U) ? (int)out_len : -1;
}

static int read_sysfs_int(const char *sysfs_root, const char *rel, int def_val) {
    char buf[32];
    if (read_sysfs_token(sysfs_root, rel, buf, sizeof(buf)) <= 0) return def_val;
    errno = 0;
    char *ep = NULL;
    long v = strtol(buf, &ep, 10);
    if (errno == ERANGE || ep == buf || *ep != '\0' ||
        v < (long)INT_MIN || v > (long)INT_MAX) {
        return def_val;
    }
    return (int)v;
}

static int touch_uinput_ioctl_ulong(int fd, unsigned long req, unsigned long arg,
                                    const touch_uinput_setup_ops_t *ops) {
    if (ops && ops->ioctl_ulong_fn) {
        return ops->ioctl_ulong_fn(fd, req, arg, ops->user);
    }
#if defined(__GLIBC__)
    return ioctl(fd, req, arg);
#else
    return ioctl(fd, (int)(uint32_t)req, arg);
#endif
}

static int touch_uinput_ioctl_ptr(int fd, unsigned long req, void *arg,
                                  const touch_uinput_setup_ops_t *ops) {
    if (ops && ops->ioctl_ptr_fn) {
        return ops->ioctl_ptr_fn(fd, req, arg, ops->user);
    }
#if defined(__GLIBC__)
    return ioctl(fd, req, arg);
#else
    return ioctl(fd, (int)(uint32_t)req, arg);
#endif
}

static void touch_uinput_close_fd(int fd, const touch_uinput_setup_ops_t *ops) {
    if (fd < 0) return;
    if (ops && ops->close_fn) {
        (void)ops->close_fn(fd, ops->user);
    } else {
        close(fd);
    }
}

/* R3.2-A: Register ONLY KEY_POWER (116) + KEY_SLEEP (142) on dijun_touch_wake_bridge;
 * ZERO KEY_WAKEUP (143) registration so HarmonyOS MMI receives standard power-key wake. */
static int setup_uinput_wakeup_ex(char *sysname_out, size_t sysname_cap,
                                  const touch_uinput_setup_ops_t *ops) {
    if (sysname_out && sysname_cap > 0U) sysname_out[0] = '\0';
    int open_flags = O_WRONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC;
    int fd = (ops && ops->open_fn)
                 ? ops->open_fn("/dev/uinput", open_flags, ops->user)
                 : open("/dev/uinput", open_flags);
    if (fd < 0) return -1;

    if (touch_uinput_ioctl_ulong(fd, (unsigned long)UI_SET_EVBIT, (unsigned long)EV_KEY, ops) != 0 ||
        touch_uinput_ioctl_ulong(fd, (unsigned long)UI_SET_EVBIT, (unsigned long)EV_SYN, ops) != 0 ||
        touch_uinput_ioctl_ulong(fd, (unsigned long)UI_SET_KEYBIT, (unsigned long)TOUCH_KEY_POWER, ops) != 0 ||
        touch_uinput_ioctl_ulong(fd, (unsigned long)UI_SET_KEYBIT, (unsigned long)TOUCH_KEY_SLEEP, ops) != 0) {
        touch_uinput_close_fd(fd, ops);
        return -1;
    }

    struct uinput_setup us;
    memset(&us, 0, sizeof(us));
    us.id.bustype = BUS_VIRTUAL;
    us.id.vendor = TOUCH_UINPUT_VENDOR_ID;
    us.id.product = TOUCH_UINPUT_PRODUCT_ID;
    us.id.version = 3;
    snprintf(us.name, sizeof(us.name), "%s", TOUCH_UINPUT_BRIDGE_NAME);
    if (touch_uinput_ioctl_ptr(fd, (unsigned long)UI_DEV_SETUP, &us, ops) != 0 ||
        touch_uinput_ioctl_ulong(fd, (unsigned long)UI_DEV_CREATE, 0UL, ops) != 0) {
        touch_uinput_close_fd(fd, ops);
        return -1;
    }
#ifdef UI_GET_SYSNAME
    if (sysname_out && sysname_cap > 1U) {
        memset(sysname_out, 0, sysname_cap);
        int grc = (ops && ops->ioctl_ptr_fn)
                      ? ops->ioctl_ptr_fn(fd, (unsigned long)UI_GET_SYSNAME(sysname_cap - 1U),
                                          sysname_out, ops->user)
                      : touch_evdev_ioctl_ptr(fd, (uint32_t)UI_GET_SYSNAME(sysname_cap - 1U),
                                              sysname_out);
        if (grc < 0) {
            sysname_out[0] = '\0';
        } else {
            sysname_out[sysname_cap - 1U] = '\0';
        }
    }
#endif
    return fd;
}

static int setup_uinput_wakeup(char *sysname_out, size_t sysname_cap) {
    return setup_uinput_wakeup_ex(sysname_out, sysname_cap, NULL);
}

static void sync_uinput_egress_device(touch_uinput_egress_t *eg, bool allow_uinput, bool want_open) {
    if (!eg) return;
    if (allow_uinput && want_open) {
        if (eg->ufd < 0) {
            int fd = setup_uinput_wakeup(eg->sysname, sizeof(eg->sysname));
            if (fd >= 0) {
                eg->ufd = fd;
                eg->is_real_uinput = true;
            }
        }
    } else if (eg->ufd >= 0 && eg->is_real_uinput) {
#if defined(__GLIBC__)
        (void)ioctl(eg->ufd, (unsigned long)UI_DEV_DESTROY, 0UL);
#else
        (void)ioctl(eg->ufd, (int)(uint32_t)UI_DEV_DESTROY, 0UL);
#endif
        close(eg->ufd);
        eg->ufd = -1;
        eg->is_real_uinput = false;
        eg->sysname[0] = '\0';
    }
}

static int write_all_uinput(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static void sleep_ms_eintr_safe(long ms) {
    if (ms <= 0L) return;
    struct timespec req = { ms / 1000L, (ms % 1000L) * 1000000L };
    struct timespec rem = { 0, 0 };
    while (nanosleep(&req, &rem) != 0 && errno == EINTR) {
        req = rem;
    }
}

static void touch_guard_note_phys_pwrkey(touch_uinput_egress_t *eg, uint64_t ev_now) {
    if (!eg) return;
    eg->last_phys_pwrkey_valid = 1U;
    eg->last_phys_pwrkey_ms = ev_now;
}

static bool touch_guard_in_phys_pwrkey_window(const touch_uinput_egress_t *eg, uint64_t now_ms) {
    if (!eg || !eg->last_phys_pwrkey_valid) return false;
    uint64_t win_ms = eg->phys_pwrkey_guard_ms ? eg->phys_pwrkey_guard_ms : TOUCH_PHYS_PWRKEY_GUARD_MS;
    if (now_ms < eg->last_phys_pwrkey_ms) return true; /* Fail-Closed on non-monotonic clock */
    return (now_ms - eg->last_phys_pwrkey_ms) < win_ms;
}

/* Independent egress-side safety gate + CLOCK_MONOTONIC cooldown (>=400ms) + 8/10s fuse:
 *   1. Hard-ban TOUCH_KEY_WAKEUP (143) egress (-EINVAL)
 *   2. For TOUCH_KEY_POWER (116):
 *      - Enforce 1500ms post-physical-power-key suppression window
 *      - Enforce optional post-KEY_POWER panel ramp settle window (1200ms in live daemon)
 *      - Re-verify display sysfs is strictly OFF or DOZE (NEVER PWR_ON, Fail-Closed if unknown)
 *   3. Emit standard 2-frame EV_KEY + SYN_REPORT press/release sequence */
static int uinput_emit_key_at(touch_uinput_egress_t *eg, uint16_t key_code, uint64_t now_ms) {
    if (!eg || eg->ufd < 0) return -1;
    if (key_code != TOUCH_KEY_POWER && key_code != TOUCH_KEY_SLEEP) {
        if (eg->ctx) {
            eg->ctx->uinput_egress_drops++;
        }
        return -EINVAL;
    }
    if (key_code == TOUCH_KEY_POWER) {
        if (touch_guard_in_phys_pwrkey_window(eg, now_ms)) {
            eg->phys_pwrkey_guard_drops++;
            eg->power_on_guard_drops++;
            if (eg->ctx) {
                eg->ctx->phys_pwrkey_guard_drops++;
                eg->ctx->power_on_guard_drops++;
                eg->ctx->uinput_egress_drops++;
            }
            return -EBUSY;
        }
        const char *sroot = (eg->sysfs_root && eg->sysfs_root[0])
                                ? eg->sysfs_root
                                : ((eg->ctx && eg->ctx->sysfs_root[0]) ? eg->ctx->sysfs_root : NULL);
        if (!sroot) {
            eg->power_on_guard_drops++;
            if (eg->ctx) {
                eg->ctx->power_on_guard_drops++;
                eg->ctx->uinput_egress_drops++;
            }
            return -EBUSY;
        }
        int bri_cur = 0;
        bool state_known = false;
        touch_disp_pwr_t pwr = query_display_power_state_checked(sroot, &bri_cur, &state_known);
        if (pwr == TOUCH_DISP_PWR_ON) {
            eg->last_power_wake_valid = 0U;
            eg->power_on_guard_drops++;
            if (eg->ctx) {
                eg->ctx->power_on_guard_drops++;
                eg->ctx->uinput_egress_drops++;
            }
            return -EBUSY;
        }
        if (!state_known) {
            eg->power_on_guard_drops++;
            if (eg->ctx) {
                eg->ctx->power_on_guard_drops++;
                eg->ctx->uinput_egress_drops++;
            }
            return -EBUSY;
        }
        if (eg->power_wake_settle_ms > 0ULL && eg->last_power_wake_valid) {
            if (now_ms < eg->last_power_wake_ms ||
                (now_ms - eg->last_power_wake_ms) < eg->power_wake_settle_ms) {
                eg->power_on_guard_drops++;
                if (eg->ctx) {
                    eg->ctx->power_on_guard_drops++;
                    eg->ctx->uinput_egress_drops++;
                }
                return -EBUSY;
            }
        }
    }
    touch_rate_limiter_t *lim = (key_code == TOUCH_KEY_SLEEP) ? &eg->sleep_limiter : &eg->wake_limiter;
    int rrc = touch_aod_rate_limiter_check(lim, now_ms,
                                           TOUCH_WAKEUP_COOLDOWN_MS,
                                           TOUCH_WAKEUP_RATE_WINDOW_MS,
                                           TOUCH_WAKEUP_RATE_MAX_IN_WINDOW,
                                           TOUCH_WAKEUP_FUSE_LOCKOUT_MS);
    if (rrc != TOUCH_RATE_ALLOW) {
        if (eg->ctx) {
            eg->ctx->uinput_egress_drops++;
        }
        return -EAGAIN;
    }
    struct input_event press_ev[2];
    struct input_event rel_ev[2];
    memset(press_ev, 0, sizeof(press_ev));
    memset(rel_ev, 0, sizeof(rel_ev));
    press_ev[0].type = EV_KEY; press_ev[0].code = key_code;   press_ev[0].value = 1;
    press_ev[1].type = EV_SYN; press_ev[1].code = SYN_REPORT; press_ev[1].value = 0;
    rel_ev[0].type   = EV_KEY; rel_ev[0].code   = key_code;   rel_ev[0].value   = 0;
    rel_ev[1].type   = EV_SYN; rel_ev[1].code   = SYN_REPORT; rel_ev[1].value   = 0;
    if (write_all_uinput(eg->ufd, press_ev, sizeof(press_ev)) != 0) {
        return -1;
    }
    if (eg->is_real_uinput) {
        sleep_ms_eintr_safe(15L);
    }
    if (write_all_uinput(eg->ufd, rel_ev, sizeof(rel_ev)) != 0) {
        return -1;
    }
    if (key_code == TOUCH_KEY_POWER) {
        eg->last_power_wake_valid = 1U;
        eg->last_power_wake_ms = now_ms;
    }
    return 0;
}

static int uinput_emit_key_cb(uint16_t key_code, void *user) {
    touch_uinput_egress_t *eg = (touch_uinput_egress_t *)user;
    if (!eg) return -1;
    uint64_t now_ms = eg->now_ms_fn
                          ? eg->now_ms_fn(eg->now_ms_user)
                          : (eg->sync_now_valid ? eg->sync_now_ms : mono_ms_now());
    return uinput_emit_key_at(eg, key_code, now_ms);
}

static int touch_guard_handle_wakeup_event(touch_aod_ctx_t *ctx,
                                           touch_uinput_egress_t *eg,
                                           const char *sysfs_root,
                                           uint16_t key_code,
                                           uint64_t ev_now) {
    if (!ctx || !eg || key_code != TOUCH_KEY_WAKEUP) return -1;
    if (touch_guard_in_phys_pwrkey_window(eg, ev_now)) {
        eg->phys_pwrkey_guard_drops++;
        eg->power_on_guard_drops++;
        ctx->phys_pwrkey_guard_drops++;
        ctx->power_on_guard_drops++;
        return 4;
    }
    int bri_cur = 0;
    bool state_known = false;
    touch_disp_pwr_t pwr = query_display_power_state_checked(sysfs_root, &bri_cur, &state_known);
    if (pwr == TOUCH_DISP_PWR_ON) {
        eg->last_power_wake_valid = 0U;
        touch_aod_update_environment(ctx, ctx->prox_near, ctx->ambient_lux, 1U, ctx->on_lockscreen);
        eg->power_on_guard_drops++;
        ctx->power_on_guard_drops++;
        return 4;
    }
    if (!state_known) {
        eg->power_on_guard_drops++;
        ctx->power_on_guard_drops++;
        return 4;
    }
    touch_aod_update_environment(ctx, ctx->prox_near, ctx->ambient_lux, 0U, ctx->on_lockscreen);
    eg->sync_now_ms = ev_now;
    eg->sync_now_valid = true;
    int rc = touch_aod_handle_gesture_key(ctx, key_code, ev_now);
    eg->sync_now_valid = false;
    return rc;
}

static int self_test_key_capture_cb(uint16_t key_code, void *user) {
    uint16_t *out = (uint16_t *)user;
    if (out) *out = key_code;
    return 0;
}

static int touch_guard_tick_and_mark_dirty(touch_aod_ctx_t *ctx,
                                           uint64_t now_ms, bool *snap_dirty) {
    aod_disp_state_t prev_disp = ctx->disp_state;
    uint64_t prev_ticks = ctx->aod_1hz_ticks;
    uint64_t prev_sleeps = ctx->aod_auto_sleeps;
    uint32_t prev_bri = ctx->last_written_bri;
    int timeout_ms = touch_aod_tick(ctx, now_ms);
    if (timeout_ms >= 0 || ctx->disp_state != prev_disp ||
        ctx->aod_1hz_ticks != prev_ticks || ctx->aod_auto_sleeps != prev_sleeps ||
        ctx->last_written_bri != prev_bri) {
        if (snap_dirty) *snap_dirty = true;
    }
    return timeout_ms;
}

#ifdef DIJUN_TOUCH_GUARD_HOST_TEST
int dijun_touch_guard_main(int argc, char **argv) {
#else
int main(int argc, char **argv) {
#endif
    const char *vendor_dir = "/data/vendor/dijun";
    const char *tphost_dir_opt = getenv("DIJUN_TP_HOST_DIR");
    const char *sysfs_root = "/sys";
    const char *xm_dev = "/dev/xiaomi-touch";
    const char *input_dir_opt = NULL;
    const char *metrics_out = getenv("DIJUN_DAEMON_METRICS_OUT");
    int no_uinput = 0;
    int self_test = 0;
    int forward_wakeup_cli = -1;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--vendor-dir") == 0 && i + 1 < argc) {
            vendor_dir = argv[++i];
        } else if (strcmp(argv[i], "--tp-host-dir") == 0 && i + 1 < argc) {
            tphost_dir_opt = argv[++i];
        } else if (strcmp(argv[i], "--sysfs-root") == 0 && i + 1 < argc) {
            sysfs_root = argv[++i];
        } else if (strcmp(argv[i], "--xm-touch") == 0 && i + 1 < argc) {
            xm_dev = argv[++i];
        } else if (strcmp(argv[i], "--input-dir") == 0 && i + 1 < argc) {
            input_dir_opt = argv[++i];
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            metrics_out = argv[++i];
        } else if (strcmp(argv[i], "--forward-wakeup-uinput") == 0 && i + 1 < argc) {
            const char *fv = argv[++i];
            if (strcmp(fv, "0") == 0) forward_wakeup_cli = 0;
            else if (strcmp(fv, "1") == 0) forward_wakeup_cli = 1;
        } else if (strncmp(argv[i], "--forward-wakeup-uinput=", 24) == 0) {
            const char *fv = argv[i] + 24;
            if (strcmp(fv, "0") == 0) forward_wakeup_cli = 0;
            else if (strcmp(fv, "1") == 0) forward_wakeup_cli = 1;
        } else if (strcmp(argv[i], "--no-uinput") == 0) {
            no_uinput = 1;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            self_test = 1;
        } else if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_touch_gesture_guard %s\n", TOUCH_GUARD_BUILD_TAG);
            return 0;
        }
    }

    char derived_tphost[320];
    const char *tphost_dir = TOUCH_DEFAULT_TP_HOST_DIR;
    bool watch_tphost = true;
    if (tphost_dir_opt && tphost_dir_opt[0]) {
        tphost_dir = tphost_dir_opt;
    } else if (strcmp(vendor_dir, "/data/vendor/dijun") != 0) {
        char vp[256], vb[128];
        if (split_parent_base(vendor_dir, vp, sizeof(vp), vb, sizeof(vb))) {
            snprintf(derived_tphost, sizeof(derived_tphost), "%s/tp_host", vp);
            tphost_dir = derived_tphost;
        } else {
            watch_tphost = false;
        }
    }

    double cpu0_ms = touch_proc_cpu_ms();
    uint64_t loop_iters = 0ULL;

    touch_aod_ctx_t ctx;
    touch_aod_init(&ctx, vendor_dir, sysfs_root, xm_dev);
    (void)touch_aod_reload_policy(&ctx);
    if (forward_wakeup_cli >= 0) {
        ctx.policy.forward_wakeup_uinput = (uint8_t)forward_wakeup_cli;
    }

    if (self_test) {
        uint16_t emitted_code = 0U;
        ctx.key_hook = self_test_key_capture_cb;
        ctx.key_user = &emitted_code;
        touch_aod_update_environment(&ctx, 1U, 4.5f, 0U, 1U);
        int r1 = touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, 1000ULL);
        touch_aod_update_environment(&ctx, 0U, 15.0f, 0U, 1U);
        int r2 = touch_aod_handle_gesture_key(&ctx, TOUCH_KEY_WAKEUP, 2000ULL);
        int r3 = touch_aod_is_valid_report_rate(300) && touch_aod_is_valid_report_rate(240) &&
                 !touch_aod_is_valid_report_rate(2);
        touch_hand_ctx_t htest;
        touch_hand_ctx_init(&htest, TOUCH_HAND_DEFAULT_WIDTH, TOUCH_HAND_DEFAULT_HEIGHT, false, NULL);
        touch_hand_set_screen_on(&htest, true);
        const struct input_event hseq[] = {
            { {0, 0}, EV_ABS, ABS_MT_SLOT, 0 },
            { {0, 0}, EV_ABS, ABS_MT_TRACKING_ID, 1 },
            { {0, 0}, EV_ABS, ABS_MT_POSITION_X, 1280 },
            { {0, 0}, EV_ABS, ABS_MT_POSITION_Y, 2100 },
            { {0, 0}, EV_ABS, ABS_MT_TOUCH_MAJOR, 18 },
            { {0, 0}, EV_ABS, ABS_MT_TOUCH_MINOR, 10 },
            { {0, 0}, EV_SYN, SYN_REPORT, 0 },
            { {0, 0}, EV_ABS, ABS_MT_POSITION_X, 980 },
            { {0, 0}, EV_ABS, ABS_MT_POSITION_Y, 1950 },
            { {0, 0}, EV_SYN, SYN_REPORT, 0 },
            { {0, 0}, EV_ABS, ABS_MT_TRACKING_ID, -1 },
            { {0, 0}, EV_SYN, SYN_REPORT, 0 },
        };
        int32_t h_out = TOUCH_HAND_STATUS_UNKNOWN;
        bool h_emitted = false;
        for (size_t hi = 0U; hi < sizeof(hseq) / sizeof(hseq[0]); ++hi) {
            if (touch_hand_feed_evdev(&htest, &hseq[hi], 3000ULL + (uint64_t)hi * 10ULL, &h_out)) {
                h_emitted = true;
            }
        }
        touch_hand_ctx_destroy(&htest);
        if (r1 == 1 && r2 == 0 && r3 == 1 && ctx.disp_state == AOD_DISP_SCREEN_ON &&
            emitted_code == TOUCH_KEY_POWER && h_emitted && h_out == TOUCH_HAND_STATUS_RIGHT) {
            printf("TOUCH_AOD_SELF_TEST_OK pocket_blocks=1 dt2w_ok=1 wakeup_key=116 rate62_ok=1 hand_status_ok=1\n");
            return 0;
        }
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigterm;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    bool allow_real_uinput = (!no_uinput && strcmp(sysfs_root, "/sys") == 0);
    touch_uinput_egress_t egress;
    memset(&egress, 0, sizeof(egress));
    egress.ufd = -1;
    egress.ctx = &ctx;
    egress.sysfs_root = sysfs_root;
    egress.power_wake_settle_ms = TOUCH_POWER_WAKE_SETTLE_MS;
    egress.phys_pwrkey_guard_ms = TOUCH_PHYS_PWRKEY_GUARD_MS;
    sync_uinput_egress_device(&egress, allow_real_uinput, ctx.policy.forward_wakeup_uinput != 0U);
    ctx.key_hook = uinput_emit_key_cb;
    ctx.key_user = &egress;

    touch_hand_ctx_t hand_ctx;
    touch_hand_ctx_init(&hand_ctx, TOUCH_HAND_DEFAULT_WIDTH, TOUCH_HAND_DEFAULT_HEIGHT,
                        allow_real_uinput, NULL);

    touch_ino_set_t iset;
    touch_ino_init(&iset, ctx.vendor_dir, tphost_dir, watch_tphost);
    const char *vdir_clean = ctx.vendor_dir;
    const char *tpdir_clean = iset.tphost_dir[0] ? iset.tphost_dir : tphost_dir;

    int nlfd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    if (nlfd >= 0) {
        int rcvbuf = 65536;
        (void)setsockopt(nlfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
        struct sockaddr_nl nla;
        memset(&nla, 0, sizeof(nla));
        nla.nl_family = AF_NETLINK;
        nla.nl_groups = 1U;
        if (bind(nlfd, (struct sockaddr *)&nla, sizeof(nla)) != 0) {
            close(nlfd);
            nlfd = -1;
        }
    }

    int ev_fds[TOUCH_GUARD_MAX_EV_FDS];
    dev_t ev_devs[TOUCH_GUARD_MAX_EV_FDS];
    ino_t ev_inos[TOUCH_GUARD_MAX_EV_FDS];
    bool ev_is_touch[TOUCH_GUARD_MAX_EV_FDS];
    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
        ev_fds[i] = -1;
        ev_devs[i] = 0;
        ev_inos[i] = 0;
        ev_is_touch[i] = false;
    }
    int ev_cnt = 0;
    const char *in_dir = "/dev/input";
    char custom_in_dir[384];
    if (input_dir_opt && input_dir_opt[0]) {
        in_dir = input_dir_opt;
    } else if (strcmp(sysfs_root, "/sys") != 0) {
        char sp[256], sb[128];
        if (split_parent_base(sysfs_root, sp, sizeof(sp), sb, sizeof(sb))) {
            snprintf(custom_in_dir, sizeof(custom_in_dir), "%s/dev/input", sp);
        } else {
            snprintf(custom_in_dir, sizeof(custom_in_dir), "/dev/input");
        }
        in_dir = custom_in_dir;
    }
    touch_evdev_scan_stats_t scan_stats = {0ULL, 0ULL};
    ctx.evdev_touch_fds = rescan_input_evdevs_ex(in_dir, ctx.sysfs_root, egress.sysname,
                                                 NULL, &scan_stats,
                                                 ev_fds, ev_devs, ev_inos, ev_is_touch, &ev_cnt);
    ctx.evdev_virtual_rejected = scan_stats.virtual_rejected;
    ctx.evdev_probe_failed = scan_stats.probe_failed;

    uint64_t daemon_start_ms = mono_ms_now();
    int wired = read_sysfs_int(sysfs_root, "class/power_supply/usb/online", 0);
    int wless = read_sysfs_int(sysfs_root, "class/power_supply/wireless/online", 0);
    int bri_init = 0;
    uint8_t scr_init = query_screen_on_pwr_on(sysfs_root, &bri_init);
    touch_hand_set_screen_on(&hand_ctx, scr_init != 0U);
    touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux, scr_init, ctx.on_lockscreen);
    (void)reload_sensor_als_prox_file(&ctx, vdir_clean, scr_init);
    if (watch_tphost) {
        (void)reload_tp_feature_file(&ctx, tpdir_clean, daemon_start_ms);
    }
    if (bri_init > 0 && scr_init) {
        (void)touch_aod_coldboot_health_sync(&ctx, daemon_start_ms);
    } else {
        /* Even when started while screen is OFF, disable kernel sensorhub_nonui_enable
         * immediately so AP IRQ 223 + irq_wake remain live for screen-off DT2W & FOD. */
        (void)touch_aod_disable_sensorhub_nonui(&ctx);
    }
    (void)touch_aod_sync_hw_modes_at(&ctx, wired, wless, daemon_start_ms);
    (void)touch_aod_write_state_snapshot(&ctx);
    bool snap_dirty = false;

    while (!g_stop_flag) {
        loop_iters++;
        uint64_t now0 = mono_ms_now();

        /* DEF-02: Bounded coldboot touch health sync on first screen-on
         * plus at most one 2500ms idempotent re-check if no touch packet arrived yet.
         * Never polls once settled (returns to infinite poll(-1) deep-sleep wait). */
        int coldboot_wait_ms = -1;
        if (!ctx.first_touch_seen && ctx.coldboot_sync_attempts < 2U) {
            uint64_t up_ms = (now0 >= daemon_start_ms) ? (now0 - daemon_start_ms) : 0ULL;
            if (ctx.coldboot_sync_attempts == 0U) {
                int bri_chk = 0;
                uint8_t scr_chk = query_screen_on_pwr_on(sysfs_root, &bri_chk);
                if (bri_chk > 0 && scr_chk) {
                    ctx.evdev_touch_fds = rescan_input_evdevs_ex(in_dir, ctx.sysfs_root, egress.sysname,
                                                                 NULL, &scan_stats,
                                                                 ev_fds, ev_devs, ev_inos,
                                                                 ev_is_touch, &ev_cnt);
                    ctx.evdev_virtual_rejected = scan_stats.virtual_rejected;
                    ctx.evdev_probe_failed = scan_stats.probe_failed;
                    touch_hand_set_screen_on(&hand_ctx, scr_chk != 0U);
                    touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux,
                                                 scr_chk, ctx.on_lockscreen);
                    (void)touch_aod_coldboot_health_sync(&ctx, now0);
                    (void)touch_aod_sync_hw_modes_at(&ctx, wired, wless, now0);
                    snap_dirty = true;
                    coldboot_wait_ms = 2500;
                } else if (up_ms < 30000ULL && !(ctx.policy.force_aod_off || !ctx.policy.aod_enabled)) {
                    touch_hand_set_screen_on(&hand_ctx, false);
                    coldboot_wait_ms = 1000;
                }
            } else if (ctx.coldboot_sync_attempts == 1U) {
                uint64_t since_on = (now0 >= ctx.first_screen_on_ms) ? (now0 - ctx.first_screen_on_ms) : 0ULL;
                if (since_on >= 2500ULL) {
                    int bri_chk = 0;
                    uint8_t scr_chk = query_screen_on_pwr_on(sysfs_root, &bri_chk);
                    if (bri_chk > 0 && scr_chk) {
                        ctx.evdev_touch_fds = rescan_input_evdevs_ex(in_dir, ctx.sysfs_root, egress.sysname,
                                                                     NULL, &scan_stats,
                                                                     ev_fds, ev_devs, ev_inos,
                                                                     ev_is_touch, &ev_cnt);
                        ctx.evdev_virtual_rejected = scan_stats.virtual_rejected;
                        ctx.evdev_probe_failed = scan_stats.probe_failed;
                        touch_hand_set_screen_on(&hand_ctx, scr_chk != 0U);
                        touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux,
                                                     scr_chk, ctx.on_lockscreen);
                        (void)touch_aod_coldboot_health_sync(&ctx, now0);
                    } else {
                        /* Panel already left PWR_ON; do not send DATA_MODE_62 while off or spin */
                        touch_hand_set_screen_on(&hand_ctx, false);
                        ctx.coldboot_sync_attempts = 2U;
                    }
                    snap_dirty = true;
                } else {
                    coldboot_wait_ms = (int)(2500ULL - since_on);
                }
            }
        }

        /* Exponential retry backoff (500ms -> 2s -> 5s); returns -1 once synced.
         * Refresh screen_on / charger sysfs right before retry so DATA_MODE_62 is never sent
         * on stale PWR_ON state (e.g. immediately after KEY_WAKEUP or screen-off transition). */
        int retry_ms = touch_aod_next_retry_timeout_ms(&ctx, now0);
        if (retry_ms == 0) {
            wired = read_sysfs_int(sysfs_root, "class/power_supply/usb/online", 0);
            wless = read_sysfs_int(sysfs_root, "class/power_supply/wireless/online", 0);
            int bri_rt = 0;
            uint8_t scr_rt = query_screen_on_pwr_on(sysfs_root, &bri_rt);
            touch_hand_set_screen_on(&hand_ctx, scr_rt != 0U);
            touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux,
                                         scr_rt, ctx.on_lockscreen);
            (void)touch_aod_sync_hw_modes_at(&ctx, wired, wless, now0);
            retry_ms = touch_aod_next_retry_timeout_ms(&ctx, now0);
            snap_dirty = true;
        }

        int timeout_ms = touch_guard_tick_and_mark_dirty(&ctx, now0, &snap_dirty);
        if (coldboot_wait_ms > 0 && (timeout_ms < 0 || coldboot_wait_ms < timeout_ms)) {
            timeout_ms = coldboot_wait_ms;
        }
        if (retry_ms > 0 && (timeout_ms < 0 || retry_ms < timeout_ms)) {
            timeout_ms = retry_ms;
        }
        if (snap_dirty) {
            (void)touch_aod_write_state_snapshot(&ctx);
            snap_dirty = false;
        }

        struct pollfd pfds[TOUCH_GUARD_MAX_EV_FDS + 4];
        int ev_map[TOUCH_GUARD_MAX_EV_FDS];
        int nfds = 0;
        int ino_idx = -1;
        int nl_idx = -1;
        if (iset.fd >= 0) {
            ino_idx = nfds;
            pfds[nfds].fd = iset.fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (nlfd >= 0) {
            nl_idx = nfds;
            pfds[nfds].fd = nlfd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        int ev_base = nfds;
        int mapped_ev = 0;
        for (int i = 0; i < ev_cnt; ++i) {
            if (ev_fds[i] < 0) continue;
            ev_map[mapped_ev++] = i;
            pfds[nfds].fd = ev_fds[i];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        if (nfds == 0) {
            (void)poll(NULL, 0, (timeout_ms > 0 && timeout_ms < 60000) ? timeout_ms : 60000);
            continue;
        }

        uint64_t deadline_ms = (timeout_ms > 0) ? (now0 + (uint64_t)timeout_ms) : 0ULL;
        for (;;) {
            if (g_stop_flag) break;
            int wait_ms = timeout_ms;
            if (timeout_ms > 0) {
                uint64_t cur_ms = mono_ms_now();
                if (cur_ms >= deadline_ms) break;
                wait_ms = (int)(deadline_ms - cur_ms);
            }
            for (int j = 0; j < nfds; ++j) pfds[j].revents = 0;
            int pr = poll(pfds, (nfds_t)nfds, wait_ms);
            if (pr <= 0) {
                break; /* 1Hz AOD tick / coldboot sync timeout or signal */
            }

            uint64_t now = mono_ms_now();
            unsigned int ino_flags = 0U;
            bool env_dirty = false;
            bool input_added = false;
            bool ev_handled = false;
            bool fd_changed = false;

            if (ino_idx >= 0 && pfds[ino_idx].revents != 0) {
                bool dead = ((pfds[ino_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0);
                if ((pfds[ino_idx].revents & POLLIN) != 0) {
                    ino_flags = drain_touch_inotify(&iset, &dead);
                }
                if (dead) {
                    touch_ino_close(&iset);
                    fd_changed = true;
                }
            }

            if (nl_idx >= 0 && pfds[nl_idx].revents != 0) {
                /* On AF_NETLINK, ENOBUFS can surface as POLLERR without POLLIN; drain recv()
                 * first so transient overflow clears sk_err and triggers rescan without closing nlfd! */
                bool dead = ((pfds[nl_idx].revents & (POLLHUP | POLLNVAL)) != 0);
                if (!dead && (pfds[nl_idx].revents & (POLLIN | POLLERR)) != 0) {
                    env_dirty = drain_touch_uevent(nlfd, &dead, &input_added);
                }
                if (dead) {
                    close(nlfd);
                    nlfd = -1;
                    fd_changed = true;
                }
            }

            if (input_added) {
                ctx.evdev_touch_fds = rescan_input_evdevs_ex(in_dir, ctx.sysfs_root, egress.sysname,
                                                             NULL, &scan_stats,
                                                             ev_fds, ev_devs, ev_inos,
                                                             ev_is_touch, &ev_cnt);
                ctx.evdev_virtual_rejected = scan_stats.virtual_rejected;
                ctx.evdev_probe_failed = scan_stats.probe_failed;
                fd_changed = true;
            }

            for (int m = 0; m < mapped_ev; ++m) {
                short rev = pfds[ev_base + m].revents;
                if (rev == 0) continue;
                int slot = ev_map[m];
                int fd = ev_fds[slot];
                if (fd < 0) continue;
                if ((rev & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (rev & POLLIN) == 0) {
                    close(fd);
                    ev_fds[slot] = -1;
                    ev_devs[slot] = 0;
                    ev_inos[slot] = 0;
                    if (ev_is_touch[slot]) {
                        if (ctx.evdev_touch_fds > 0U) ctx.evdev_touch_fds--;
                        touch_hand_reset_active_strokes(&hand_ctx);
                    }
                    ev_is_touch[slot] = false;
                    fd_changed = true;
                    continue;
                }
                struct input_event ev[16];
                for (int riter = 0; riter < 64; ++riter) {
                    ssize_t n = read(fd, ev, sizeof(ev));
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno != EAGAIN && errno != EWOULDBLOCK) {
                            close(fd);
                            ev_fds[slot] = -1;
                            ev_devs[slot] = 0;
                            ev_inos[slot] = 0;
                            if (ev_is_touch[slot]) {
                                if (ctx.evdev_touch_fds > 0U) ctx.evdev_touch_fds--;
                                touch_hand_reset_active_strokes(&hand_ctx);
                            }
                            ev_is_touch[slot] = false;
                            fd_changed = true;
                        }
                        break;
                    }
                    if (n == 0) {
                        close(fd);
                        ev_fds[slot] = -1;
                        ev_devs[slot] = 0;
                        ev_inos[slot] = 0;
                        if (ev_is_touch[slot]) {
                            if (ctx.evdev_touch_fds > 0U) ctx.evdev_touch_fds--;
                            touch_hand_reset_active_strokes(&hand_ctx);
                        }
                        ev_is_touch[slot] = false;
                        fd_changed = true;
                        break;
                    }
                    if (n < (ssize_t)sizeof(struct input_event)) break;
                    size_t cnt = (size_t)n / sizeof(struct input_event);
                    for (size_t k = 0U; k < cnt; ++k) {
                        /* R3.3-A: Record physical power-key press/release (all virtual/uinput
                         * nodes are already rejected by touch_evdev_should_accept) to arm the
                         * 1500ms suppression window against delayed KEY_WAKEUP re-sleep. */
                        if (ev[k].type == EV_KEY && ev[k].code == TOUCH_KEY_POWER &&
                            (ev[k].value == 0 || ev[k].value == 1)) {
                            touch_guard_note_phys_pwrkey(&egress, mono_ms_now());
                            ev_handled = true;
                            continue;
                        }
                        /* #09 single-consumer rule: ONLY handle KEY_WAKEUP (143) here;
                         * KEY_GOTO (354) single-tap AOD is consumed solely by dijun_smart_aod_daemon. */
                        if (ev[k].type == EV_KEY && ev[k].value == 1 &&
                            ev[k].code == TOUCH_KEY_WAKEUP) {
                            uint64_t ev_now = mono_ms_now();
                            (void)touch_guard_handle_wakeup_event(&ctx, &egress, sysfs_root,
                                                                  ev[k].code, ev_now);
                            ev_handled = true;
                        } else if ((ev[k].type == EV_KEY && ev[k].code == BTN_TOUCH && ev[k].value == 1) ||
                                   (ev[k].type == EV_ABS && ev[k].code == ABS_MT_TRACKING_ID && ev[k].value >= 0)) {
                            touch_aod_note_touch_activity(&ctx);
                            int bri_cur = 0;
                            uint8_t scr_on = query_screen_on_pwr_on(sysfs_root, &bri_cur);
                            if (scr_on) {
                                egress.last_power_wake_valid = 0U;
                                touch_hand_set_screen_on(&hand_ctx, true);
                                if (ctx.disp_state != AOD_DISP_SCREEN_ON) {
                                    env_dirty = true; /* Flush deferred DATA_MODE_62 on PWR_ON wake */
                                }
                                (void)touch_aod_notify_touch_boost(&ctx, now);
                            } else {
                                touch_hand_set_screen_on(&hand_ctx, false);
                            }
                        } else if (ev[k].type == EV_ABS &&
                                   (ev[k].code == ABS_MT_POSITION_X || ev[k].code == ABS_MT_POSITION_Y)) {
                            touch_aod_note_touch_activity(&ctx);
                        }
                        if (ev_is_touch[slot] && hand_ctx.screen_on) {
                            (void)touch_hand_feed_evdev(&hand_ctx, &ev[k], now, NULL);
                        }
                    }
                }
            }

            bool state_dirty = (ino_flags != 0U) || env_dirty;
            if (state_dirty) {
                if ((ino_flags & TOUCH_INO_POLICY) != 0U) {
                    (void)touch_aod_reload_policy(&ctx);
                    if (forward_wakeup_cli >= 0) {
                        ctx.policy.forward_wakeup_uinput = (uint8_t)forward_wakeup_cli;
                    }
                    sync_uinput_egress_device(&egress, allow_real_uinput,
                                              ctx.policy.forward_wakeup_uinput != 0U);
                }
                wired = read_sysfs_int(sysfs_root, "class/power_supply/usb/online", 0);
                wless = read_sysfs_int(sysfs_root, "class/power_supply/wireless/online", 0);
                int bri_cur = 0;
                uint8_t scr_on = query_screen_on_pwr_on(sysfs_root, &bri_cur);
                touch_hand_set_screen_on(&hand_ctx, scr_on != 0U);
                if (scr_on) {
                    egress.last_power_wake_valid = 0U;
                }
                touch_aod_update_environment(&ctx, ctx.prox_near, ctx.ambient_lux,
                                             scr_on, ctx.on_lockscreen);
                if ((ino_flags & TOUCH_INO_SENSOR) != 0U) {
                    (void)reload_sensor_als_prox_file(&ctx, vdir_clean, scr_on);
                }
                if (watch_tphost && (ino_flags & TOUCH_INO_TPHOST) != 0U) {
                    (void)reload_tp_feature_file(&ctx, tpdir_clean, now);
                }
                if (bri_cur > 0 && scr_on && ctx.coldboot_sync_attempts == 0U) {
                    ctx.evdev_touch_fds = rescan_input_evdevs_ex(in_dir, ctx.sysfs_root, egress.sysname,
                                                                 NULL, &scan_stats,
                                                                 ev_fds, ev_devs, ev_inos,
                                                                 ev_is_touch, &ev_cnt);
                    ctx.evdev_virtual_rejected = scan_stats.virtual_rejected;
                    ctx.evdev_probe_failed = scan_stats.probe_failed;
                    (void)touch_aod_coldboot_health_sync(&ctx, now);
                }
                if (env_dirty) {
                    ctx.hw_sync_next_retry_ms = 0ULL;
                }
                (void)touch_aod_sync_hw_modes_at(&ctx, wired, wless, now);
            }

            if (state_dirty || ev_handled || fd_changed) {
                snap_dirty = true;
                break;
            }
            /* Ignored non-config inotify / non-power uevents drained -> zero sysfs/disk churn! */
        }
    }

    for (int i = 0; i < TOUCH_GUARD_MAX_EV_FDS; ++i) {
        if (ev_fds[i] >= 0) close(ev_fds[i]);
    }
    if (nlfd >= 0) close(nlfd);
    touch_ino_close(&iset);
    touch_hand_ctx_destroy(&hand_ctx);
    sync_uinput_egress_device(&egress, false, false);
    if (egress.ufd >= 0) {
        close(egress.ufd);
        egress.ufd = -1;
    }
    touch_write_metrics(metrics_out, loop_iters, touch_proc_cpu_ms() - cpu0_ms);
    return 0;
}
