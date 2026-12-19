/* SPDX-License-Identifier: Apache-2.0
 * dijun_smart_aod_daemon.c - Event-Driven 5s 1Hz Smart AOD Backend Daemon
 *
 * Target: /vendor/bin/dijun_smart_aod_daemon (OHOS musl PIE, reuses dijun_oled_guard domain).
 * - Blocks in poll(..., -1) whenever AOD is OFF -> zero s2idle wakeups & zero CPU spin.
 * - Watches /data/vendor/dijun (and parent for directory recreation) via inotify strictly
 *   filtered to {smart_aod.conf, aod_default.conf, aod_gesture.conf, aod.conf, sensor_als_prox.state}.
 * - SOLE consumer of KEY_GOTO(354) single-tap AOD wake; expands ev_fds to 32 with (st_dev, st_ino)
 *   dedup + netlink_kobject_uevent_socket hot-rescan for late-arriving input/event* nodes.
 * - Strictly aligns with 32-byte dijun_aod_ipc_msg wire ABI (MOD09-WS-A).
 * - Safe >=5000ms backoff when no watchable fds exist; immediate fd eviction on EOF/POLLERR.
 * - Always enforces BRI=0 + doze_brightness=0 on --force-off, SIGTERM, or SIGINT.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_smart_aod_core.h"
#include "../../../display-vdi/src/composer_vdi/dijun_aod_ipc.h"

/* Wire-ABI fallback for standalone compilation without #565 dijun_aod_ipc.h enum update */
#ifndef DIJUN_AOD_CMD_FP_PRESS
#define DIJUN_AOD_CMD_FP_PRESS     8U
#endif
#ifndef DIJUN_AOD_CMD_FP_RELEASE
#define DIJUN_AOD_CMD_FP_RELEASE   9U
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
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SMART_AOD_MAX_EV_FDS        32
#define SMART_AOD_STATE_MAX_LINE    256U
#define SMART_AOD_MAX_LUX_VAL       100000.0f
#define SMART_AOD_TAP_COOLDOWN_MS   400ULL
#define SMART_AOD_TAP_WINDOW_MS     10000ULL
#define SMART_AOD_TAP_MAX_WINDOW    8U
#define SMART_AOD_TAP_LOCKOUT_MS    15000ULL
#define SMART_AOD_HW_MAX_BRIGHTNESS 327L
#define SMART_AOD_BUILD_TAG         "r4p8-d1-smart-aod-20261211"
#define SMART_AOD_FP_MAX_MT_SLOTS   10
#define SMART_AOD_FP_LPWG_SLOT      9
#define SMART_AOD_FP_SCREEN_W       1440
#define SMART_AOD_FP_SCREEN_H       3200

typedef enum {
    AOD_DISP_PWR_OFF  = 0,
    AOD_DISP_PWR_DOZE = 1,
    AOD_DISP_PWR_ON   = 2
} aod_disp_pwr_t;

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

typedef struct {
    int     (*get_id)(int fd, struct input_id *out, void *user);
    int     (*get_name)(int fd, char *buf, size_t cap, void *user);
    int     (*get_phys)(int fd, char *buf, size_t cap, void *user);
    int     (*get_prop)(int fd, unsigned char *buf, size_t cap, void *user);
    int     (*get_abs_bits)(int fd, unsigned char *buf, size_t cap, void *user);
    ssize_t (*readlink_fn)(const char *path, char *buf, size_t cap, void *user);
    void     *user;
} aod_evdev_probe_ops_t;

typedef struct {
    uint8_t  has_last;
    uint8_t  window_count;
    uint64_t last_ms;
    uint64_t lockout_until_ms;
    uint64_t window_ts[SMART_AOD_TAP_MAX_WINDOW];
    uint64_t debounce_drops;
    uint64_t fuse_trips;
    uint64_t fuse_drops;
} aod_tap_rate_limiter_t;

_Static_assert(sizeof(struct dijun_aod_ipc_msg) == 32U,
               "dijun_smart_aod_daemon requires 32-byte dijun_aod_ipc_msg ABI");
_Static_assert((uint16_t)DIJUN_AOD_CMD_FP_PRESS == 8U,
               "DIJUN_AOD_CMD_FP_PRESS must equal 8");
_Static_assert((uint16_t)DIJUN_AOD_CMD_FP_RELEASE == 9U,
               "DIJUN_AOD_CMD_FP_RELEASE must equal 9");

typedef struct {
    int32_t blind_unlock;
    int32_t low_bat_cutoff_pct;
    int32_t release_debounce_ms;
} aod_fp_mode_conf_t;

typedef struct {
    int32_t tracking_id;
    int32_t raw_x;
    int32_t raw_y;
    bool    active;
    bool    has_x;
    bool    has_y;
} aod_fp_mt_slot_t;

typedef struct {
    bool             bound;
    dev_t            bound_dev;
    ino_t            bound_ino;
    int32_t          abs_x_min;
    int32_t          abs_x_max;
    int32_t          abs_y_min;
    int32_t          abs_y_max;
    int32_t          cur_slot;
    bool             cur_slot_ignored;
    bool             btn_info_down;
    bool             mt_fod_hit_aod;
    bool             mt_fod_hit_lpwg;
    aod_fp_mt_slot_t slots[SMART_AOD_FP_MAX_MT_SLOTS];
} aod_fp_evdev_state_t;

typedef struct {
    bool     anim_sent;
    bool     started_in_aod;
    bool     latched_until_lift;
    bool     release_pending;
    uint64_t anim_start_ms;
    uint64_t last_guard_check_ms;
    uint64_t release_debounce_ms;
    uint64_t release_due_ms;
    int      active_ev_slot;
    uint64_t press_sent_count;
    uint64_t release_sent_count;
    uint64_t watchdog_releases;
    uint64_t send_no_peer;
    uint64_t blocked_screen_on;
    uint64_t blocked_oled_lock;
    uint64_t blocked_force_off;
    uint64_t blocked_pocket;
    uint64_t blocked_blind_off;
    uint64_t blocked_low_bat;
    uint64_t dedup_suppressed;
    uint64_t debounce_absorbed_count;
    uint64_t debounce_deferred_releases;
} aod_fp_sender_t;

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static double proc_cpu_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) {
        return 0.0;
    }
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static void write_metrics_file(const char *path, uint64_t loops, double cpu_ms)
{
    if (!path || !path[0]) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char buf[160];
    int n = snprintf(buf, sizeof(buf),
                     "daemon=dijun_smart_aod_daemon\nloop_iterations=%llu\ncpu_time_ms=%.3f\n",
                     (unsigned long long)loops, cpu_ms);
    if (n > 0) {
        ssize_t w = write(fd, buf, (size_t)n);
        (void)w;
    }
    close(fd);
}

static bool is_aod_policy_filename(const char *name)
{
    if (!name || !name[0]) return false;
    return (strcmp(name, "smart_aod.conf") == 0 ||
            strcmp(name, "aod_default.conf") == 0 ||
            strcmp(name, "aod_gesture.conf") == 0 ||
            strcmp(name, "aod.conf") == 0 ||
            strcmp(name, "unattended_mode") == 0);
}

static bool is_aod_sensor_filename(const char *name)
{
    if (!name || !name[0]) return false;
    return (strcmp(name, "sensor_als_prox.state") == 0);
}

static bool is_aod_fp_guard_filename(const char *name)
{
    if (!name || !name[0]) return false;
    return (strcmp(name, "oled_blank.lock") == 0 ||
            strcmp(name, "fp_mode.conf") == 0);
}

static bool aod_parse_ascii_nonneg_float(const char *s, size_t len, float *out)
{
    if (!s || !out || len == 0U) return false;
    size_t i = 0U;
    while (i < len && (s[i] == ' ' || s[i] == '\t')) i++;
    size_t end = len;
    while (end > i && (s[end - 1U] == ' ' || s[end - 1U] == '\t')) end--;
    if (i >= end || (end - i) > 48U || s[i] == '-' || s[i] == '+') return false;
    double ip = 0.0, fp = 0.0, fs = 0.1;
    bool has_d = false;
    while (i < end && s[i] >= '0' && s[i] <= '9') {
        has_d = true;
        if (ip >= 1e12) return false;
        ip = ip * 10.0 + (double)(s[i] - '0');
        i++;
    }
    if (i < end && s[i] == '.') {
        i++;
        while (i < end && s[i] >= '0' && s[i] <= '9') {
            has_d = true;
            if (fs >= 1e-12) {
                fp += (double)(s[i] - '0') * fs;
                fs *= 0.1;
            }
            i++;
        }
    }
    if (!has_d) return false;
    int exp_v = 0;
    bool exp_neg = false;
    if (i < end && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        if (i < end && (s[i] == '+' || s[i] == '-')) {
            exp_neg = (s[i] == '-');
            i++;
        }
        bool has_e = false;
        while (i < end && s[i] >= '0' && s[i] <= '9') {
            has_e = true;
            if (exp_v >= 100) return false;
            exp_v = exp_v * 10 + (s[i] - '0');
            i++;
        }
        if (!has_e || exp_v > 38) return false;
    }
    if (i != end) return false;
    double val = ip + fp;
    if (val > 0.0 && exp_v > 0) {
        for (int e = 0; e < exp_v; ++e) {
            val = exp_neg ? (val * 0.1) : (val * 10.0);
            if (!isfinite(val) || (!exp_neg && val > 1e7)) return false;
        }
    }
    if (!isfinite(val) || val < 0.0 || val > 1e7) return false;
    float fv = (float)val;
    if (!isfinite(fv) || fv < 0.0f) return false;
    *out = (fv > SMART_AOD_MAX_LUX_VAL) ? SMART_AOD_MAX_LUX_VAL : fv;
    return true;
}

static bool aod_parse_ascii_u64(const char *s, size_t len, uint64_t *out)
{
    if (!s || !out || len == 0U) return false;
    size_t i = 0U;
    while (i < len && (s[i] == ' ' || s[i] == '\t')) i++;
    size_t end = len;
    while (end > i && (s[end - 1U] == ' ' || s[end - 1U] == '\t')) end--;
    if (i >= end || (end - i) > 20U) return false;
    uint64_t acc = 0ULL;
    for (; i < end; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (acc > (UINT64_MAX - d) / 10ULL) return false;
        acc = acc * 10ULL + d;
    }
    *out = acc;
    return true;
}

static int aod_open_parent_nofollow(const char *path, char *base_out, size_t base_cap)
{
    if (!path || !base_out || base_cap < 2U) return -EINVAL;
    size_t len = strnlen(path, 512U);
    if (len < 2U || len >= 512U || path[0] != '/' || path[len - 1U] == '/') return -EINVAL;
    for (size_t k = 0U; k < len; ++k) {
        unsigned char ch = (unsigned char)path[k];
        if (ch < 0x20U || ch == 0x7FU) return -EINVAL;
    }
    int dfd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return -errno;
    size_t pos = 1U;
    while (pos < len) {
        const char *sl = (const char *)memchr(path + pos, '/', len - pos);
        size_t seg_len = sl ? (size_t)(sl - (path + pos)) : (len - pos);
        if (seg_len == 0U || seg_len > 255U ||
            (seg_len == 1U && path[pos] == '.') ||
            (seg_len == 2U && path[pos] == '.' && path[pos + 1U] == '.')) {
            close(dfd);
            return -EINVAL;
        }
        if (!sl) {
            if (seg_len >= base_cap) {
                close(dfd);
                return -ENAMETOOLONG;
            }
            memcpy(base_out, path + pos, seg_len);
            base_out[seg_len] = '\0';
            return dfd;
        }
        char seg[256];
        memcpy(seg, path + pos, seg_len);
        seg[seg_len] = '\0';
        int nfd = openat(dfd, seg, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved = errno;
        if (nfd < 0) {
            if (saved == ENOTDIR) {
                struct stat lst;
                if (fstatat(dfd, seg, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode)) {
                    saved = ELOOP;
                }
            }
            close(dfd);
            return saved ? -saved : -EIO;
        }
        close(dfd);
        dfd = nfd;
        pos += seg_len + 1U;
    }
    close(dfd);
    return -EINVAL;
}

static int aod_read_reg_file_safe(const char *path, char *buf, size_t cap, size_t *out_len)
{
    if (out_len) *out_len = 0U;
    if (!path || !buf || cap < 2U) return -EINVAL;
    buf[0] = '\0';
    char base[256];
    int dfd = aod_open_parent_nofollow(path, base, sizeof(base));
    if (dfd < 0) return dfd;
    int fd = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int saved = errno;
    close(dfd);
    if (fd < 0) return saved ? -saved : -EIO;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        saved = errno;
        close(fd);
        return saved ? -saved : -EIO;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size >= (uint64_t)cap) {
        close(fd);
        return -EFBIG;
    }
    size_t total = 0U;
    while (total < cap) {
        ssize_t n = read(fd, buf + total, cap - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            saved = errno;
            close(fd);
            buf[0] = '\0';
            return saved ? -saved : -EIO;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    if (total >= cap || (total > 0U && memchr(buf, '\0', total) != NULL)) {
        buf[0] = '\0';
        return -EINVAL;
    }
    buf[total] = '\0';
    if (out_len) *out_len = total;
    return 0;
}

/* Sysfs nodes under /sys may traverse kernel symlinks (e.g. /sys/class/backlight -> /sys/devices),
 * so use O_NONBLOCK + O_CLOEXEC + S_ISREG for sysfs, while state files use aod_read_reg_file_safe. */
static int read_small_text_daemon(const char *path, char *buf, size_t cap)
{
    if (!path || !path[0] || !buf || cap < 2U) return -1;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    size_t total = 0U;
    int eintr_left = 8;
    while (total < cap - 1U) {
        ssize_t n = read(fd, buf + total, cap - 1U - total);
        if (n < 0) {
            if (errno == EINTR && eintr_left > 0) {
                eintr_left--;
                continue;
            }
            close(fd);
            buf[0] = '\0';
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    if (total >= cap - 1U) {
        char extra = '\0';
        if (read(fd, &extra, 1U) > 0) {
            (void)fprintf(stderr, "smart_aod: text truncated path=%s cap=%zu\n",
                          path, cap - 1U);
        }
    }
    close(fd);
    if (total == 0U) {
        buf[0] = '\0';
        return -1;
    }
    buf[total] = '\0';
    return (int)total;
}

static bool aod_parse_sensor_state_buf(const char *buf, size_t len,
                                       uint8_t *prox_io, float *lux_io,
                                       uint8_t *screen_on_io)
{
    if (!buf || len == 0U || len > DIJUN_SMART_AOD_CONF_BUF_BYTES) return false;
    if (memchr(buf, '\0', len) != NULL) return false;
    uint8_t tmp_prox = prox_io ? *prox_io : 0U;
    float tmp_lux = lux_io ? *lux_io : 0.0f;
    uint8_t tmp_scr = screen_on_io ? *screen_on_io : 0U;
    bool got_prox = false, got_amb_lux = false, got_fb_lux = false, got_scr = false;

    size_t pos = 0U;
    while (pos < len) {
        size_t eol = pos;
        while (eol < len && buf[eol] != '\n' && buf[eol] != '\r') {
            if ((eol - pos) >= SMART_AOD_STATE_MAX_LINE) return false;
            unsigned char ch = (unsigned char)buf[eol];
            if ((ch < 0x20U && ch != '\t') || ch == 0x7FU) return false;
            eol++;
        }
        size_t ls = pos;
        while (ls < eol && (buf[ls] == ' ' || buf[ls] == '\t')) ls++;
        if (ls < eol && buf[ls] != '#') {
            const char *eq = (const char *)memchr(buf + ls, '=', eol - ls);
            if (eq) {
                size_t klen = (size_t)(eq - (buf + ls));
                const char *vs = eq + 1;
                size_t vlen = (size_t)((buf + eol) - vs);
                while (klen > 0U && (buf[ls + klen - 1U] == ' ' || buf[ls + klen - 1U] == '\t')) {
                    klen--;
                }
                if (klen == 9U && memcmp(buf + ls, "prox_near", 9U) == 0) {
                    uint64_t pv = 0ULL;
                    if (aod_parse_ascii_u64(vs, vlen, &pv) && (pv == 0ULL || pv == 1ULL)) {
                        tmp_prox = (uint8_t)pv;
                        got_prox = true;
                    }
                } else if (klen == 11U && memcmp(buf + ls, "ambient_lux", 11U) == 0) {
                    float lv = 0.0f;
                    if (aod_parse_ascii_nonneg_float(vs, vlen, &lv)) {
                        tmp_lux = lv;
                        got_amb_lux = true;
                    }
                } else if (klen == 3U && memcmp(buf + ls, "lux", 3U) == 0 && !got_amb_lux) {
                    float lv = 0.0f;
                    if (aod_parse_ascii_nonneg_float(vs, vlen, &lv)) {
                        tmp_lux = lv;
                        got_fb_lux = true;
                    }
                } else if (klen == 9U && memcmp(buf + ls, "screen_on", 9U) == 0) {
                    uint64_t sv = 0ULL;
                    if (aod_parse_ascii_u64(vs, vlen, &sv) && (sv == 0ULL || sv == 1ULL)) {
                        tmp_scr = (uint8_t)sv;
                        got_scr = true;
                    }
                }
            }
        }
        pos = eol;
        while (pos < len && (buf[pos] == '\r' || buf[pos] == '\n')) pos++;
    }
    if (got_prox && prox_io) *prox_io = tmp_prox;
    if ((got_amb_lux || got_fb_lux) && lux_io) *lux_io = tmp_lux;
    if (got_scr && screen_on_io) *screen_on_io = tmp_scr;
    return (got_prox || got_amb_lux || got_fb_lux || got_scr);
}

static unsigned char aod_ascii_lower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

static bool aod_starts_with_icase(const char *s, const char *prefix)
{
    if (!s || !prefix) return false;
    while (*prefix) {
        if (*s == '\0' || aod_ascii_lower((unsigned char)*s) != aod_ascii_lower((unsigned char)*prefix)) {
            return false;
        }
        s++;
        prefix++;
    }
    return true;
}

static bool aod_ends_with_icase(const char *s, const char *suffix)
{
    if (!s || !suffix) return false;
    size_t slen = strlen(s);
    size_t xlen = strlen(suffix);
    if (xlen == 0U || slen < xlen) return false;
    return aod_starts_with_icase(s + (slen - xlen), suffix);
}

static bool aod_contains_icase(const char *hay, const char *needle)
{
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p != '\0'; ++p) {
        size_t i = 0U;
        while (i < nlen && p[i] != '\0' &&
               aod_ascii_lower((unsigned char)p[i]) == aod_ascii_lower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static bool aod_eq_icase(const char *a, const char *b)
{
    if (!a || !b) return false;
    while (*a && *b) {
        if (aod_ascii_lower((unsigned char)*a) != aod_ascii_lower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static int aod_read_sysfs_token(const char *path, char *buf, size_t cap)
{
    int r = read_small_text_daemon(path, buf, cap);
    if (r <= 0 || (size_t)r >= cap - 1U || memchr(buf, '\0', (size_t)r) != NULL) {
        if (buf && cap > 0U) buf[0] = '\0';
        return -1;
    }
    size_t start = 0U;
    while (start < (size_t)r && (buf[start] == ' ' || buf[start] == '\t' ||
                                 buf[start] == '\r' || buf[start] == '\n')) {
        start++;
    }
    size_t end = (size_t)r;
    while (end > start && (buf[end - 1U] == ' ' || buf[end - 1U] == '\t' ||
                           buf[end - 1U] == '\r' || buf[end - 1U] == '\n')) {
        end--;
    }
    size_t len = end - start;
    if (start > 0U && len > 0U) {
        memmove(buf, buf + start, len);
    }
    buf[len] = '\0';
    return (len > 0U) ? (int)len : -1;
}

static bool aod_read_sysfs_long(const char *path, long *out_val)
{
    char buf[64];
    if (!out_val || aod_read_sysfs_token(path, buf, sizeof(buf)) <= 0) return false;
    if (buf[0] < '0' || buf[0] > '9') return false;
    errno = 0;
    char *ep = NULL;
    long v = strtol(buf, &ep, 10);
    if (errno == ERANGE || ep == buf || *ep != '\0' || v < 0L) return false;
    *out_val = v;
    return true;
}

static bool aod_join_sysfs_path(char *out, size_t cap, const char *sroot, const char *rel_abs)
{
    if (!out || cap == 0U || !rel_abs || rel_abs[0] != '/') return false;
    size_t rlen = strlen(rel_abs);
    if (!sroot || !sroot[0]) {
        if (rlen >= cap) return false;
        memcpy(out, rel_abs, rlen + 1U);
        return true;
    }
    size_t slen = strlen(sroot);
    while (slen > 0U && sroot[slen - 1U] == '/') slen--;
    if (slen + rlen >= cap) return false;
    if (slen > 0U) memcpy(out, sroot, slen);
    memcpy(out + slen, rel_abs, rlen + 1U);
    return true;
}

static void aod_inspect_drm_dsi_connector(const char *sr,
                                          const char *conn_name,
                                          bool *any_off_out,
                                          bool *any_on_out,
                                          bool *any_doze_out,
                                          bool *any_dpms_off_out,
                                          bool *any_dpms_on_disabled_out)
{
    char rel[256], p[384], tok[64];
    bool c_on = false;
    bool c_dpms_on = false;
    bool c_off = false;
    bool c_doze = false;
    bool c_dpms_off = false;
    bool c_disabled = false;

    int rn = snprintf(rel, sizeof(rel), "/sys/class/drm/%s/dpms", conn_name);
    if (rn > 0 && (size_t)rn < sizeof(rel) &&
        aod_join_sysfs_path(p, sizeof(p), sr, rel) &&
        aod_read_sysfs_token(p, tok, sizeof(tok)) > 0) {
        if (aod_eq_icase(tok, "on")) {
            c_on = true;
            c_dpms_on = true;
        } else if (aod_eq_icase(tok, "standby") || aod_eq_icase(tok, "suspend")) {
            c_doze = true;
            c_off = true;
        } else if (aod_eq_icase(tok, "off")) {
            c_dpms_off = true;
            c_off = true;
        }
    }
    rn = snprintf(rel, sizeof(rel), "/sys/class/drm/%s/enabled", conn_name);
    if (rn > 0 && (size_t)rn < sizeof(rel) &&
        aod_join_sysfs_path(p, sizeof(p), sr, rel) &&
        aod_read_sysfs_token(p, tok, sizeof(tok)) > 0) {
        if (aod_eq_icase(tok, "enabled")) {
            c_on = true;
        } else if (aod_eq_icase(tok, "disabled")) {
            c_disabled = true;
            c_off = true;
        }
    }
    /* Per-connector semantics aligned with R3.5 Track A/A2 (#430/#433) + R2-M1:
     * A connector is actively ON iff >=1 flag reports ON and neither explicitly reports
     * Off/Standby/Suspend/disabled. */
    if (c_off) {
        if (any_off_out) *any_off_out = true;
        if (c_doze && any_doze_out) *any_doze_out = true;
        if (c_dpms_off && any_dpms_off_out) *any_dpms_off_out = true;
        if (c_dpms_on && c_disabled && any_dpms_on_disabled_out) *any_dpms_on_disabled_out = true;
    } else if (c_on) {
        if (any_on_out) *any_on_out = true;
    }
}

static void aod_query_drm_dsi_power_flags(const char *sr,
                                          bool *any_off_out,
                                          bool *any_on_out,
                                          bool *any_doze_out,
                                          bool *explicit_off_out,
                                          bool *dpms_on_disabled_out)
{
    if (any_off_out) *any_off_out = false;
    if (any_on_out) *any_on_out = false;
    if (any_doze_out) *any_doze_out = false;
    if (explicit_off_out) *explicit_off_out = false;
    if (dpms_on_disabled_out) *dpms_on_disabled_out = false;

    bool any_dpms_off = false;
    bool any_dpms_on_disabled = false;

    aod_inspect_drm_dsi_connector(sr, "card0-DSI-1",
                                  any_off_out, any_on_out, any_doze_out,
                                  &any_dpms_off, &any_dpms_on_disabled);

    char drm_dir[384];
    if (aod_join_sysfs_path(drm_dir, sizeof(drm_dir), sr, "/sys/class/drm")) {
        DIR *d = opendir(drm_dir);
        if (d) {
            struct dirent *de = NULL;
            while ((de = readdir(d)) != NULL) {
                if (strncmp(de->d_name, "card", 4U) != 0 ||
                    strstr(de->d_name, "-DSI-") == NULL) {
                    continue;
                }
                if (strcmp(de->d_name, "card0-DSI-1") == 0 ||
                    strchr(de->d_name, '/') != NULL ||
                    strstr(de->d_name, "..") != NULL) {
                    continue;
                }
                aod_inspect_drm_dsi_connector(sr, de->d_name,
                                              any_off_out, any_on_out, any_doze_out,
                                              &any_dpms_off, &any_dpms_on_disabled);
            }
            closedir(d);
        }
    }
    if (explicit_off_out) {
        *explicit_off_out = any_dpms_off && !any_dpms_on_disabled;
    }
    if (dpms_on_disabled_out) {
        *dpms_on_disabled_out = any_dpms_on_disabled;
    }
}

/* R3.5 Track A3 single-source-of-truth display power classifier (aligned with #430/#433 + R2-M1):
 * Authoritative DRM DSI state & backlight bl_power always beat permanently latched XRING O1
 * (o2s) /sys/class/mi_display/disp-DSI-0/doze_brightness=1|2 across all brightness levels
 * (including bri==0 post-power-key wake ramp). Isolated latched doze_brightness or garbage
 * sysfs tokens never mark state_known=true (Fail-Closed). */
static aod_disp_pwr_t aod_query_display_power_state_checked(const char *sroot,
                                                            bool *state_known_out)
{
    if (state_known_out) *state_known_out = false;
    const char *sr = (sroot && sroot[0]) ? sroot : "";
    char p[384], tok[64];

    bool drm_off = false;
    bool drm_on = false;
    bool drm_doze = false;
    bool drm_explicit_off = false;
    bool drm_dpms_on_disabled = false;
    aod_query_drm_dsi_power_flags(sr, &drm_off, &drm_on, &drm_doze,
                                  &drm_explicit_off, &drm_dpms_on_disabled);

    long bri_actual = -1L;
    long bri_req = -1L;
    bool bri_actual_ok = (aod_join_sysfs_path(p, sizeof(p), sr,
                                              "/sys/class/backlight/panel0-backlight/actual_brightness") &&
                          aod_read_sysfs_long(p, &bri_actual) && bri_actual >= 0L);
    bool bri_req_ok = (aod_join_sysfs_path(p, sizeof(p), sr,
                                           "/sys/class/backlight/panel0-backlight/brightness") &&
                       aod_read_sysfs_long(p, &bri_req) && bri_req >= 0L);
    bool have_bri = (bri_actual_ok || bri_req_ok);
    long bri = 0L;
    if (bri_actual_ok && bri_req_ok) {
        bri = (bri_actual > bri_req) ? bri_actual : bri_req;
    } else if (bri_actual_ok) {
        bri = bri_actual;
    } else if (bri_req_ok) {
        bri = bri_req;
    }

    long blp = -1L;
    bool bl_power_ok = (aod_join_sysfs_path(p, sizeof(p), sr,
                                            "/sys/class/backlight/panel0-backlight/bl_power") &&
                        aod_read_sysfs_long(p, &blp) && blp >= 0L);
    bool bl_powerdown = (bl_power_ok && blp > 0L);

    bool explicit_aod = false;
    bool mi_power_doze = false;
    bool mi_power_off = false;
    bool mi_power_on = false;
    bool mi_doze_bl_pos = false;

    if (aod_join_sysfs_path(p, sizeof(p), sr, "/sys/class/mi_display/disp-DSI-0/aod_state") &&
        aod_read_sysfs_token(p, tok, sizeof(tok)) > 0) {
        if (strcmp(tok, "1") == 0 || aod_eq_icase(tok, "on") || aod_eq_icase(tok, "doze")) {
            explicit_aod = true;
        }
    }
    if (aod_join_sysfs_path(p, sizeof(p), sr, "/sys/class/mi_display/disp-DSI-0/power_state") &&
        aod_read_sysfs_token(p, tok, sizeof(tok)) > 0) {
        /* Per mi_disp.h enum disp_power_state:
         * 0=MI_DISP_POWER_ON, 1=LP1, 2=LP2, 3=STANDBY, 4=SUSPEND, 5=OFF.
         * Never treat numeric "0" as OFF! Only recognized tokens mark state known (R2-K2). */
        if (strcmp(tok, "1") == 0 || strcmp(tok, "2") == 0 ||
            aod_eq_icase(tok, "doze") || aod_eq_icase(tok, "doze_suspend") ||
            aod_eq_icase(tok, "lp1") || aod_eq_icase(tok, "lp2")) {
            mi_power_doze = true;
        } else if (strcmp(tok, "3") == 0 || strcmp(tok, "4") == 0 || strcmp(tok, "5") == 0 ||
                   aod_eq_icase(tok, "off") || aod_eq_icase(tok, "power_off") ||
                   aod_eq_icase(tok, "powerdown") || aod_eq_icase(tok, "standby") ||
                   aod_eq_icase(tok, "suspend")) {
            mi_power_off = true;
        } else if (strcmp(tok, "0") == 0 || aod_eq_icase(tok, "on")) {
            mi_power_on = true;
        }
    }
    /* Isolated latched o2s doze_brightness=1|2 NEVER marks state_known=true! */
    long dv = -1L;
    if (aod_join_sysfs_path(p, sizeof(p), sr, "/sys/class/mi_display/disp-DSI-0/doze_brightness") &&
        aod_read_sysfs_long(p, &dv) && dv > 0L) {
        mi_doze_bl_pos = true;
    }

    /* 1. Explicit backlight hardware power-down (bl_power > 0, e.g. FB_BLANK_POWERDOWN=4, R2-K9) */
    if (bl_powerdown) {
        if (state_known_out) *state_known_out = true;
        return AOD_DISP_PWR_OFF;
    }

    /* 2. Non-latched explicit mi_display power_state OFF / DOZE (symmetric per R2-K1 & R2-M1) */
    if (mi_power_off) {
        if (state_known_out) *state_known_out = true;
        return AOD_DISP_PWR_OFF;
    }
    if (mi_power_doze ||
        (explicit_aod && !(drm_on && have_bri && bri > SMART_AOD_HW_MAX_BRIGHTNESS))) {
        if (state_known_out) *state_known_out = true;
        return AOD_DISP_PWR_DOZE;
    }

    /* 3. Authoritative DRM Screen-ON (dpms=On && enabled=enabled && !bl_powerdown && !mi_power_off):
     *    Unconditionally beats latched o2s doze_brightness=1|2 across all brightness levels
     *    (including bri==0 post-power-key wake ramp)! */
    if (drm_on) {
        if (state_known_out) *state_known_out = true;
        return AOD_DISP_PWR_ON;
    }

    /* 4. Authoritative DRM Hardware DOZE (dpms=Standby|Suspend) */
    if (drm_doze) {
        if (state_known_out) *state_known_out = true;
        return AOD_DISP_PWR_DOZE;
    }

    /* 5. Authoritative DRM OFF (R2-K4 / R2-K9 / R2-M1):
     *    - Explicit blank (dpms=Off) or lone enabled=disabled without dpms=On -> OFF.
     *    - Non-ON DSI connector with explicit dpms=On+enabled=disabled + doze_brightness>0 +
     *      bri<=327 -> DOZE. */
    if (drm_off) {
        if (state_known_out) *state_known_out = true;
        if (mi_doze_bl_pos && !drm_explicit_off && drm_dpms_on_disabled &&
            (!have_bri || bri <= SMART_AOD_HW_MAX_BRIGHTNESS)) {
            return AOD_DISP_PWR_DOZE;
        }
        return AOD_DISP_PWR_OFF;
    }

    /* 6. Fallback when DRM sysfs is completely absent:
     *    - Active backlight > 0 or mi_power_on beats latched doze_brightness=1|2 -> ON.
     *    - Explicit bri==0 + positive doze_brightness -> DOZE; explicit bri==0 -> OFF.
     *    - Missing/corrupt sysfs or isolated latched doze_brightness=2 -> Fail-Closed (known=false). */
    if ((have_bri && bri > 0L) || mi_power_on) {
        if (state_known_out) *state_known_out = true;
        return AOD_DISP_PWR_ON;
    }
    if (have_bri && mi_doze_bl_pos) {
        if (state_known_out) *state_known_out = true;
        return AOD_DISP_PWR_DOZE;
    }
    if (have_bri) {
        if (state_known_out) *state_known_out = true;
        return AOD_DISP_PWR_OFF;
    }

    if (state_known_out) *state_known_out = false;
    return AOD_DISP_PWR_OFF;
}

__attribute__((unused))
static uint8_t aod_query_screen_on_pwr_on(const char *sroot)
{
    bool known = false;
    aod_disp_pwr_t pwr = aod_query_display_power_state_checked(sroot, &known);
    return (known && pwr == AOD_DISP_PWR_ON) ? 1U : 0U;
}

static bool aod_tap_rate_allow(aod_tap_rate_limiter_t *lim, uint64_t now_ms)
{
    if (!lim) return false;
    if (lim->lockout_until_ms > 0ULL) {
        if (now_ms < lim->lockout_until_ms) {
            lim->fuse_drops++;
            return false;
        }
        lim->lockout_until_ms = 0ULL;
    }
    if (lim->has_last) {
        if (now_ms < lim->last_ms || (now_ms - lim->last_ms) < SMART_AOD_TAP_COOLDOWN_MS) {
            lim->debounce_drops++;
            return false;
        }
    }
    uint8_t kept = 0U;
    uint8_t cur = (lim->window_count <= SMART_AOD_TAP_MAX_WINDOW)
                      ? lim->window_count : SMART_AOD_TAP_MAX_WINDOW;
    for (uint8_t i = 0U; i < cur; ++i) {
        uint64_t ts = lim->window_ts[i];
        if (now_ms < ts || (now_ms - ts) < SMART_AOD_TAP_WINDOW_MS) {
            lim->window_ts[kept++] = ts;
        }
    }
    lim->window_count = kept;
    if (kept >= SMART_AOD_TAP_MAX_WINDOW) {
        lim->lockout_until_ms = (UINT64_MAX - now_ms < SMART_AOD_TAP_LOCKOUT_MS)
                                    ? UINT64_MAX : (now_ms + SMART_AOD_TAP_LOCKOUT_MS);
        lim->fuse_trips++;
        lim->fuse_drops++;
        return false;
    }
    lim->window_ts[lim->window_count++] = now_ms;
    lim->last_ms = now_ms;
    lim->has_last = 1U;
    return true;
}

/* Pure read-only live ALS/proximity/sensor-state sampler (zero ctx mutation, zero IPC). */
static void aod_sample_live_prox_lux(const char *sroot,
                                     const char *vdir,
                                     bool *got_prox_out,
                                     uint8_t *prox_out,
                                     bool *got_lux_out,
                                     float *lux_out,
                                     bool *got_scr_out,
                                     uint8_t *scr_out)
{
    bool got_lux = false;
    bool got_prox = false;
    bool got_scr = false;
    float lux = 0.0f;
    uint8_t prox = 0U;
    uint8_t scr = 2U;
    char p[384], buf[DIJUN_SMART_AOD_CONF_BUF_BYTES];
    const char *sr = (sroot && sroot[0] && strcmp(sroot, "/") != 0) ? sroot : "";

    snprintf(p, sizeof(p), "%s/sys/bus/iio/devices", sr);
    DIR *id = opendir(p);
    if (id) {
        struct dirent *de = NULL;
        while ((de = readdir(id)) != NULL && (!got_lux || !got_prox)) {
            if (strncmp(de->d_name, "iio:device", 10) != 0) continue;
            char attr[448];
            if (!got_lux) {
                int r = -1;
                snprintf(attr, sizeof(attr), "%s/%s/in_illuminance_input", p, de->d_name);
                r = read_small_text_daemon(attr, buf, sizeof(buf));
                if (r <= 0) {
                    snprintf(attr, sizeof(attr), "%s/%s/in_illuminance_raw", p, de->d_name);
                    r = read_small_text_daemon(attr, buf, sizeof(buf));
                }
                if (r > 0) {
                    size_t ln = (size_t)r;
                    while (ln > 0U && (buf[ln - 1U] == '\n' || buf[ln - 1U] == '\r')) ln--;
                    float lv = 0.0f;
                    if (aod_parse_ascii_nonneg_float(buf, ln, &lv)) {
                        lux = lv;
                        got_lux = true;
                    }
                }
            }
            if (!got_prox) {
                int r = -1;
                snprintf(attr, sizeof(attr), "%s/%s/in_proximity_raw", p, de->d_name);
                r = read_small_text_daemon(attr, buf, sizeof(buf));
                if (r <= 0) {
                    snprintf(attr, sizeof(attr), "%s/%s/in_proximity_input", p, de->d_name);
                    r = read_small_text_daemon(attr, buf, sizeof(buf));
                }
                if (r > 0) {
                    char *ep = NULL;
                    long pv = strtol(buf, &ep, 10);
                    if (ep != buf) {
                        prox = (pv > 0L) ? 1U : 0U;
                        got_prox = true;
                    }
                }
            }
        }
        closedir(id);
    }

    if (!got_prox) {
        snprintf(p, sizeof(p), "%s/sys/class/sensors/proximity_sensor/state", sr);
        if (read_small_text_daemon(p, buf, sizeof(buf)) > 0) {
            prox = (strtol(buf, NULL, 10) > 0L) ? 1U : 0U;
            got_prox = true;
        }
    }
    if (vdir && vdir[0]) {
        snprintf(p, sizeof(p), "%s/sensor_als_prox.state", vdir);
        size_t slen = 0U;
        if (aod_read_reg_file_safe(p, buf, sizeof(buf), &slen) == 0 && slen > 0U) {
            uint8_t sp = 2U;
            float sl = -1.0f;
            uint8_t ss = 2U;
            (void)aod_parse_sensor_state_buf(buf, slen, &sp, &sl, &ss);
            if (sp == 0U || sp == 1U) {
                prox = sp;
                got_prox = true;
            }
            if (sl >= 0.0f && isfinite(sl)) {
                lux = sl;
                got_lux = true;
            }
            if (ss == 0U || ss == 1U) {
                scr = ss;
                got_scr = true;
            }
        }
    }

    if (got_prox_out) *got_prox_out = got_prox;
    if (prox_out && got_prox) *prox_out = prox;
    if (got_lux_out) *got_lux_out = got_lux;
    if (lux_out && got_lux) *lux_out = lux;
    if (got_scr_out) *got_scr_out = got_scr;
    if (scr_out && got_scr) *scr_out = scr;
}

/* AOD-BUG-05 & #09 WS-B: Sample ALS (ambient_lux) & Proximity (prox_near)
 * from IIO / sysfs or <vendor_dir>/sensor_als_prox.state (strict O_NOFOLLOW + ASCII parser).
 * When preserve_off_for_fp_anim is true, keep screen_on=0 so our own FP_PRESS CRTC DOZE
 * activation at bri<=327 never wipes SMART_AOD_STATE_ACTIVE_1HZ or triggers self-cancel. */
static void refresh_als_and_proximity_ex(smart_aod_ctx_t *ctx, bool preserve_off_for_fp_anim)
{
    if (!ctx) return;
    pthread_mutex_lock(&ctx->mu);
    float lux = ctx->ambient_lux;
    uint8_t prox = ctx->prox_near;
    bool was_on = (ctx->state == SMART_AOD_STATE_SCREEN_ON);
    char vdir_copy[256];
    char sroot_copy[256];
    memcpy(vdir_copy, ctx->vendor_dir, sizeof(vdir_copy));
    memcpy(sroot_copy, ctx->sysfs_root, sizeof(sroot_copy));
    pthread_mutex_unlock(&ctx->mu);

    const char *sroot = (sroot_copy[0] && strcmp(sroot_copy, "/") != 0) ? sroot_copy : "";

    /* 1. Check current hardware display state (Fail-Closed: keep was_on if sysfs unreadable) */
    bool disp_known = false;
    aod_disp_pwr_t disp_pwr = aod_query_display_power_state_checked(sroot, &disp_known);
    uint8_t screen_on = disp_known ? ((disp_pwr == AOD_DISP_PWR_ON) ? 1U : 0U)
                                   : (was_on ? 1U : 0U);

    bool got_prox = false, got_lux = false, got_scr = false;
    uint8_t live_prox = prox, live_scr = screen_on;
    float live_lux = lux;
    aod_sample_live_prox_lux(sroot, vdir_copy,
                             &got_prox, &live_prox,
                             &got_lux, &live_lux,
                             &got_scr, &live_scr);
    if (got_prox) prox = live_prox;
    if (got_lux) lux = live_lux;
    if (got_scr) screen_on = live_scr;
    if (preserve_off_for_fp_anim && !(got_scr && live_scr == 1U)) {
        screen_on = 0U;
    }

    smart_aod_update_env(ctx, prox, lux, screen_on);
}

static void refresh_als_and_proximity(smart_aod_ctx_t *ctx)
{
    refresh_als_and_proximity_ex(ctx, false);
}

static bool aod_split_parent_base(const char *dir_path, char *parent_out, size_t pcap,
                                  char *base_out, size_t bcap)
{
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
    int  wd_parent;
} aod_ino_watch_t;

#define AOD_DIR_WATCH_MASK \
    (IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR | IN_DONT_FOLLOW)
#define AOD_PARENT_WATCH_MASK \
    (IN_CREATE | IN_MOVED_TO | IN_ONLYDIR | IN_DONT_FOLLOW)

static void aod_ino_attach(aod_ino_watch_t *iw, unsigned int *flags_out)
{
    if (!iw || iw->fd < 0) return;
    if (iw->wd_vendor < 0 && iw->vendor_dir[0]) {
        int wd = inotify_add_watch(iw->fd, iw->vendor_dir, AOD_DIR_WATCH_MASK);
        if (wd >= 0) {
            iw->wd_vendor = wd;
            if (flags_out) *flags_out |= 7U;
        }
    }
    if (iw->wd_parent < 0 && iw->vendor_parent[0]) {
        iw->wd_parent = inotify_add_watch(iw->fd, iw->vendor_parent, AOD_PARENT_WATCH_MASK);
    }
}

static void aod_ino_init(aod_ino_watch_t *iw, const char *vendor_dir)
{
    memset(iw, 0, sizeof(*iw));
    iw->fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    iw->wd_vendor = -1;
    iw->wd_parent = -1;
    if (vendor_dir && vendor_dir[0]) {
        snprintf(iw->vendor_dir, sizeof(iw->vendor_dir), "%s", vendor_dir);
        size_t n = strlen(iw->vendor_dir);
        if (n > 1U && iw->vendor_dir[n - 1U] == '/' && iw->vendor_dir[n - 2U] != '/') {
            iw->vendor_dir[n - 1U] = '\0';
        }
        (void)aod_split_parent_base(iw->vendor_dir, iw->vendor_parent, sizeof(iw->vendor_parent),
                                    iw->vendor_base, sizeof(iw->vendor_base));
    }
    if (iw->fd >= 0) {
        aod_ino_attach(iw, NULL);
        if (iw->wd_vendor < 0 && iw->wd_parent < 0) {
            close(iw->fd);
            iw->fd = -1;
        }
    }
}

static void aod_ino_close(aod_ino_watch_t *iw)
{
    if (!iw) return;
    if (iw->fd >= 0) {
        close(iw->fd);
        iw->fd = -1;
    }
    iw->wd_vendor = -1;
    iw->wd_parent = -1;
}

/* Drain all pending inotify events; return bit0=policy_changed, bit1=sensor_changed.
 * Handles atomic rename (IN_MOVED_TO), IN_CLOSE_WRITE, IN_Q_OVERFLOW, and dir recreation. */
static unsigned int drain_aod_inotify(aod_ino_watch_t *iw, bool *out_dead)
{
    unsigned int flags = 0U;
    if (!iw || iw->fd < 0) return 0U;
    char ibuf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    bool reattach = false;

    for (int iter = 0; iter < 64; ++iter) {
        ssize_t n = read(iw->fd, ibuf, sizeof(ibuf));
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
                flags |= 7U;
                reattach = true;
                off += step;
                continue;
            }
            const char *ename = (ev->len > 0U && ev->name[0] != '\0') ? ev->name : NULL;
            if (ev->len > 0U && memchr(ev->name, '\0', ev->len) == NULL) {
                ename = NULL;
            }

            if (ev->wd == iw->wd_vendor && iw->wd_vendor >= 0) {
                if ((ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED | IN_UNMOUNT)) != 0U) {
                    if ((ev->mask & IN_IGNORED) == 0U) {
                        (void)inotify_rm_watch(iw->fd, iw->wd_vendor);
                    }
                    iw->wd_vendor = -1;
                    reattach = true;
                }
                if (ename && (ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE)) != 0U) {
                    if (is_aod_policy_filename(ename)) {
                        flags |= 1U;
                    } else if ((ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO)) != 0U &&
                               is_aod_sensor_filename(ename)) {
                        flags |= 2U;
                    } else if (is_aod_fp_guard_filename(ename)) {
                        flags |= 4U;
                    }
                }
            }
            if (ev->wd == iw->wd_parent && iw->wd_parent >= 0) {
                if ((ev->mask & (IN_IGNORED | IN_UNMOUNT)) != 0U) {
                    iw->wd_parent = -1;
                } else if (ename && (ev->mask & (IN_CREATE | IN_MOVED_TO)) != 0U &&
                           strcmp(ename, iw->vendor_base) == 0) {
                    if (iw->wd_vendor >= 0) {
                        (void)inotify_rm_watch(iw->fd, iw->wd_vendor);
                        iw->wd_vendor = -1;
                    }
                    reattach = true;
                }
            }
            off += step;
        }
    }
    if (reattach && (!out_dead || !*out_dead)) {
        aod_ino_attach(iw, &flags);
        if (iw->wd_vendor < 0 && iw->wd_parent < 0 && out_dead) {
            *out_dead = true;
        }
    }
    return flags;
}

/* Drain netlink_kobject_uevent_socket with MSG_TRUNC & ENOBUFS safety */
static void drain_aod_uevent(int nlfd, bool *out_dead,
                             bool *out_input_rescan, bool *out_env_dirty)
{
    char ubuf[8192];
    for (int iter = 0; iter < 64; ++iter) {
        ssize_t n = recv(nlfd, ubuf, sizeof(ubuf), MSG_TRUNC);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOBUFS) {
                if (out_input_rescan) *out_input_rescan = true;
                if (out_env_dirty) *out_env_dirty = true;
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
            /* Datagram exceeded buffer: conservatively trigger rescan & env check */
            avail = sizeof(ubuf);
            if (out_input_rescan) *out_input_rescan = true;
            if (out_env_dirty) *out_env_dirty = true;
        }
        size_t pos = 0U;
        while (pos < avail) {
            const char *tok = ubuf + pos;
            size_t tlen = strnlen(tok, avail - pos);
            if (tlen >= 15U && memcmp(tok, "SUBSYSTEM=input", 15U) == 0) {
                if (out_input_rescan) *out_input_rescan = true;
            } else if ((tlen >= 19U && memcmp(tok, "SUBSYSTEM=backlight", 19U) == 0) ||
                       (tlen >= 13U && memcmp(tok, "SUBSYSTEM=drm", 13U) == 0)) {
                if (out_env_dirty) *out_env_dirty = true;
            }
            pos += tlen + 1U;
        }
    }
}

static int aod_evdev_ioctl_ptr(int fd, uint32_t req, void *arg)
{
#if defined(__GLIBC__)
    return ioctl(fd, (unsigned long)req, arg);
#else
    return ioctl(fd, (int)req, arg);
#endif
}

static bool aod_has_prefixed_digits(const char *s, const char *prefix)
{
    if (!s || !prefix) return false;
    size_t plen = strlen(prefix);
    if (strncmp(s, prefix, plen) != 0) return false;
    if (s[plen] < '0' || s[plen] > '9') return false;
    for (size_t i = plen + 1U; s[i] != '\0'; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
    }
    return true;
}

static bool aod_path_has_segment(const char *path, const char *seg)
{
    if (!path || !seg || !seg[0]) return false;
    size_t slen = strlen(seg);
    const char *p = path;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != '/') p++;
        if ((size_t)(p - start) == slen && memcmp(start, seg, slen) == 0) return true;
    }
    return false;
}

static bool aod_is_virtual_sysfs_target(const char *target)
{
    if (!target || !target[0]) return false;
    return (strstr(target, "devices/virtual/input/") != NULL ||
            strstr(target, "/virtual/input/") != NULL ||
            strstr(target, "devices/virtual/misc/uinput") != NULL ||
            aod_path_has_segment(target, "uinput"));
}

static ssize_t aod_do_readlink(const char *path, char *buf, size_t cap,
                               const aod_evdev_probe_ops_t *ops)
{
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
        return -2; /* Truncation -> immediate Fail-Closed */
    }
    buf[rl] = '\0';
    return rl;
}

/* 1=physical, 0=virtual (/devices/virtual/input/), -1=probe failed (Fail-Closed) */
static int aod_probe_sysfs_evdev_kind(const char *sroot, const char *ev_name,
                                      const aod_evdev_probe_ops_t *ops)
{
    if (!ev_name || !ev_name[0]) return -1;
    const char *sr = (sroot && sroot[0] && strcmp(sroot, "/") != 0) ? sroot : "";
    char p_ev[512], p_dev[512], p_inp[512];
    char l_ev[512], l_dev[512], l_inp[512];
    l_ev[0] = '\0'; l_dev[0] = '\0'; l_inp[0] = '\0';
    int n1 = snprintf(p_ev, sizeof(p_ev), "%s/sys/class/input/%s", sr, ev_name);
    int n2 = snprintf(p_dev, sizeof(p_dev), "%s/sys/class/input/%s/device", sr, ev_name);
    if (n1 <= 0 || (size_t)n1 >= sizeof(p_ev) || n2 <= 0 || (size_t)n2 >= sizeof(p_dev)) return -1;
    ssize_t r_ev = aod_do_readlink(p_ev, l_ev, sizeof(l_ev), ops);
    if (r_ev == -2) return -1;
    ssize_t r_dev = aod_do_readlink(p_dev, l_dev, sizeof(l_dev), ops);
    if (r_dev == -2) return -1;
    bool got_ev = (r_ev > 0);
    bool got_dev = (r_dev > 0);
    bool got_inp = false;
    if (got_dev && strstr(l_dev, "devices/") == NULL) {
        const char *sl = strrchr(l_dev, '/');
        const char *leaf = sl ? (sl + 1) : l_dev;
        if (aod_has_prefixed_digits(leaf, "input")) {
            int n3 = snprintf(p_inp, sizeof(p_inp), "%s/sys/class/input/%s", sr, leaf);
            if (n3 > 0 && (size_t)n3 < sizeof(p_inp)) {
                ssize_t r_inp = aod_do_readlink(p_inp, l_inp, sizeof(l_inp), ops);
                if (r_inp == -2) return -1;
                got_inp = (r_inp > 0);
            }
        }
    }
    if (!got_ev && !got_dev && !got_inp) return -1;
    if ((got_ev && aod_is_virtual_sysfs_target(l_ev)) ||
        (got_dev && aod_is_virtual_sysfs_target(l_dev)) ||
        (got_inp && aod_is_virtual_sysfs_target(l_inp))) {
        return 0;
    }
    bool has_dev = (got_ev && strstr(l_ev, "devices/") != NULL) ||
                   (got_dev && strstr(l_dev, "devices/") != NULL) ||
                   (got_inp && strstr(l_inp, "devices/") != NULL);
    return has_dev ? 1 : -1;
}

static bool aod_evdev_should_accept(int fd, const char *sroot, const char *ev_name,
                                    const aod_evdev_probe_ops_t *ops)
{
    struct input_id id;
    memset(&id, 0, sizeof(id));
    int irc = (ops && ops->get_id)
                  ? ops->get_id(fd, &id, ops->user)
                  : aod_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGID, &id);
    if (irc < 0 || id.bustype == BUS_VIRTUAL) return false;
    if ((id.vendor == 0x2717U && (id.product == 0xD14AU || id.product == 0x5F0DU ||
                                  id.product == 0x5B7AU || id.product == 0x4904U)) ||
        (id.vendor == 0x18D1U && id.product == 0x4E45U)) {
        return false;
    }

    char name[128];
    memset(name, 0, sizeof(name));
    int nrc = (ops && ops->get_name)
                  ? ops->get_name(fd, name, sizeof(name) - 1U, ops->user)
                  : aod_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGNAME(sizeof(name) - 1U), name);
    name[sizeof(name) - 1U] = '\0';
    if (nrc < 0 || name[0] == '\0') return false;
    if (aod_starts_with_icase(name, "dijun_") ||
        aod_starts_with_icase(name, "dijun-") ||
        aod_starts_with_icase(name, "uinput") ||
        aod_contains_icase(name, "uinput") ||
        aod_ends_with_icase(name, "_bridge") ||
        aod_ends_with_icase(name, "-bridge")) {
        return false;
    }

    int skind = aod_probe_sysfs_evdev_kind(sroot, ev_name, ops);
    if (skind < 0) return false;
    if (skind == 0) {
        /* Narrow real-silicon exception: xiaomi_touch_dijun.ko Xiaomi_Touch_Input_0 (Bus=0, 06c2:0040, ver=0) */
        if (id.bustype != 0x0000U || id.vendor != 0x06C2U || id.product != 0x0040U ||
            id.version != 0x0000U ||
            !aod_has_prefixed_digits(name, "Xiaomi_Touch_Input_")) {
            return false;
        }
        char phys[128];
        memset(phys, 0, sizeof(phys));
        int prc = (ops && ops->get_phys)
                      ? ops->get_phys(fd, phys, sizeof(phys) - 1U, ops->user)
                      : aod_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGPHYS(sizeof(phys) - 1U), phys);
        phys[sizeof(phys) - 1U] = '\0';
        if (prc < 0 || !aod_has_prefixed_digits(phys, "Xiaomi_Touch_Device_") ||
            strcmp(name + 19, phys + 20) != 0) {
            return false;
        }
        unsigned char prop_bits[(INPUT_PROP_MAX + 7) / 8];
        memset(prop_bits, 0, sizeof(prop_bits));
        int gprc = (ops && ops->get_prop)
                       ? ops->get_prop(fd, prop_bits, sizeof(prop_bits), ops->user)
                       : aod_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGPROP(sizeof(prop_bits)), prop_bits);
        if (gprc < 0 || (prop_bits[INPUT_PROP_DIRECT / 8] & (1U << (INPUT_PROP_DIRECT % 8))) == 0U) {
            return false;
        }
        unsigned char abs_bits[(ABS_MAX + 7) / 8];
        memset(abs_bits, 0, sizeof(abs_bits));
        int arc = (ops && ops->get_abs_bits)
                      ? ops->get_abs_bits(fd, abs_bits, sizeof(abs_bits), ops->user)
                      : aod_evdev_ioctl_ptr(fd, (uint32_t)EVIOCGBIT(EV_ABS, sizeof(abs_bits)), abs_bits);
        if (arc < 0) return false;
        bool has_x = ((abs_bits[ABS_MT_POSITION_X / 8] & (1U << (ABS_MT_POSITION_X % 8))) != 0U);
        bool has_y = ((abs_bits[ABS_MT_POSITION_Y / 8] & (1U << (ABS_MT_POSITION_Y % 8))) != 0U);
        if (!has_x || !has_y) return false;
    }
    return true;
}

static bool aod_is_strict_event_node_name(const char *name)
{
    if (!name || strncmp(name, "event", 5) != 0) return false;
    if (name[5] < '0' || name[5] > '9') return false;
    for (size_t i = 6U; name[i] != '\0'; ++i) {
        if (name[i] < '0' || name[i] > '9') return false;
    }
    return true;
}

/* Scan in_dir for input/event* (max 32 fds), Fail-Closed filtering virtual uinput devices. */
static int aod_rescan_input_evdevs_ex(const char *in_dir,
                                      const char *sroot,
                                      const aod_evdev_probe_ops_t *ops,
                                      int ev_fds[SMART_AOD_MAX_EV_FDS],
                                      dev_t ev_devs[SMART_AOD_MAX_EV_FDS],
                                      ino_t ev_inos[SMART_AOD_MAX_EV_FDS],
                                      int *ev_cnt_io)
{
    int added = 0;
    if (!in_dir || !ev_cnt_io) return 0;
    bool allow_sandbox_fifo = (strcmp(in_dir, "/dev/input") != 0);
    const char *sr = (sroot && sroot[0] && strcmp(sroot, "/") != 0) ? sroot : "";
    DIR *d = opendir(in_dir);
    if (d) {
        int idfd = dirfd(d);
        struct dirent *de = NULL;
        while (idfd >= 0 && (de = readdir(d)) != NULL) {
            if (!aod_is_strict_event_node_name(de->d_name)) continue;

            struct stat lst;
            if (fstatat(idfd, de->d_name, &lst, AT_SYMLINK_NOFOLLOW) != 0) continue;
            if (!S_ISCHR(lst.st_mode) && !(allow_sandbox_fifo && S_ISFIFO(lst.st_mode))) continue;

            bool already = false;
            int free_slot = -1;
            for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
                if (ev_fds[i] >= 0 && ev_devs[i] == lst.st_dev && ev_inos[i] == lst.st_ino) {
                    already = true;
                    break;
                }
                if (ev_fds[i] < 0 && free_slot < 0) {
                    free_slot = i;
                }
            }
            if (already || free_slot < 0) continue;

            int fd = openat(idfd, de->d_name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) {
                struct stat fst;
                bool dup_after = false;
                bool fmode_ok = (fstat(fd, &fst) == 0) &&
                                (S_ISCHR(fst.st_mode) || (allow_sandbox_fifo && S_ISFIFO(fst.st_mode)));
                if (fmode_ok) {
                    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
                        if (ev_fds[i] >= 0 && ev_devs[i] == fst.st_dev && ev_inos[i] == fst.st_ino) {
                            dup_after = true;
                            break;
                        }
                    }
                    bool accepted = false;
                    if (!dup_after) {
                        if (S_ISCHR(fst.st_mode) || ops != NULL) {
                            accepted = aod_evdev_should_accept(fd, sr, de->d_name, ops);
                        } else {
                            /* Host sandbox FIFO without ioctl mock: probe only explicit sandbox sysroot. */
                            char p_chk[512];
                            struct stat sst;
                            int pn = (sr[0] != '\0')
                                         ? snprintf(p_chk, sizeof(p_chk), "%s/sys/class/input/%s", sr, de->d_name)
                                         : -1;
                            if (pn > 0 && (size_t)pn < sizeof(p_chk) && lstat(p_chk, &sst) == 0) {
                                accepted = (aod_probe_sysfs_evdev_kind(sr, de->d_name, NULL) == 1);
                            } else {
                                accepted = true;
                            }
                        }
                    }
                    if (accepted) {
                        ev_fds[free_slot] = fd;
                        ev_devs[free_slot] = fst.st_dev;
                        ev_inos[free_slot] = fst.st_ino;
                        added++;
                    } else {
                        close(fd);
                    }
                } else {
                    close(fd);
                }
            }
        }
        closedir(d);
    }

    int high = 0;
    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
        if (ev_fds[i] >= 0) high = i + 1;
    }
    *ev_cnt_io = high;
    return added;
}

static void aod_drain_stale_evdevs(int ev_fds[SMART_AOD_MAX_EV_FDS], int ev_cnt)
{
    if (!ev_fds || ev_cnt <= 0) return;
    int lim = (ev_cnt < SMART_AOD_MAX_EV_FDS) ? ev_cnt : SMART_AOD_MAX_EV_FDS;
    struct input_event ev[64];
    for (int i = 0; i < lim; ++i) {
        if (ev_fds[i] < 0) continue;
        for (int iter = 0; iter < 1024; ++iter) {
            ssize_t n = read(ev_fds[i], ev, sizeof(ev));
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
        }
    }
}

#ifdef DIJUN_SMART_AOD_DAEMON_HOST_TEST
__attribute__((unused))
static int aod_rescan_input_evdevs(const char *in_dir,
                                   int ev_fds[SMART_AOD_MAX_EV_FDS],
                                   dev_t ev_devs[SMART_AOD_MAX_EV_FDS],
                                   ino_t ev_inos[SMART_AOD_MAX_EV_FDS],
                                   int *ev_cnt_io)
{
    return aod_rescan_input_evdevs_ex(in_dir, "", NULL, ev_fds, ev_devs, ev_inos, ev_cnt_io);
}
#endif

static void refresh_clock_and_battery(smart_aod_ctx_t *ctx)
{
    time_t now = time(NULL);
    struct tm lt;
    memset(&lt, 0, sizeof(lt));
    (void)localtime_r(&now, &lt);

    uint32_t cap = 80U;
    char p[320], buf[32];
    if (ctx->sysfs_root[0] && strcmp(ctx->sysfs_root, "/") != 0) {
        snprintf(p, sizeof(p), "%s/sys/class/power_supply/battery/capacity", ctx->sysfs_root);
    } else {
        snprintf(p, sizeof(p), "/sys/class/power_supply/battery/capacity");
    }
    if (read_small_text_daemon(p, buf, sizeof(buf)) > 0) {
        unsigned long v = strtoul(buf, NULL, 10);
        if (v <= 100UL) cap = (uint32_t)v;
    }
    smart_aod_update_metadata(ctx, (uint32_t)lt.tm_hour, (uint32_t)lt.tm_min, cap, 0U);
}

/* =========================================================================
 * Alpha R4-B1.5 (R4-08B): Off-screen / AOD Fingerprint Glow Animation Sender
 *   - Sends 32B aod_ipc.sock DIJUN_AOD_CMD_FP_PRESS(8) / FP_RELEASE(9).
 *   - Strictly gated off on lit screen (AOD_DISP_PWR_ON), oled_blank.lock,
 *     force_aod_off, pocket occlusion (smart_aod latch OR prox_near && nonui==2),
 *     blind_unlock=0 (pure screen-off), and battery < low_bat_cutoff_pct (def 15%).
 *   - Symmetric release guarantee on BTN_INFO=0, MT lift/exit/multi-finger,
 *     SYN_DROPPED, evdev disconnect, screen-on edge, guard trip, teardown,
 *     and 3000ms client watchdog (with latched_until_lift burn-in protection).
 * ========================================================================= */

static bool aod_is_oled_blank_locked(const char *vendor_dir)
{
    if (!vendor_dir || !vendor_dir[0]) return false;
    char path[384];
    int pn = snprintf(path, sizeof(path), "%s/oled_blank.lock", vendor_dir);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) return true; /* Fail-Closed */
    char base[256];
    int dfd = aod_open_parent_nofollow(path, base, sizeof(base));
    if (dfd < 0) {
        return (dfd == -ENOENT) ? false : true;
    }
    int fd = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int saved = errno;
    close(dfd);
    if (fd < 0) {
        return (saved == ENOENT) ? false : true;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return true; /* Fail-Closed */
    }
    char buf[64];
    if (st.st_size <= 0 || st.st_size >= (off_t)sizeof(buf)) {
        close(fd);
        return true; /* Empty touch or oversized file -> Fail-Closed LOCKED */
    }
    size_t off = 0U;
    while (off < sizeof(buf)) {
        ssize_t n = read(fd, buf + off, sizeof(buf) - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return true;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    if (off == 0U || off >= sizeof(buf)) return true;
    if (memchr(buf, '\0', off) != NULL) return true;
    buf[off] = '\0';
    const char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p == '0') {
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '\0') return false;
    }
    return true;
}

static bool aod_fp_parse_strict_i32_line(const char *s, int32_t *out_val)
{
    if (!s || !out_val) return false;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0') return false;
    errno = 0;
    char *ep = NULL;
    long v = strtol(s, &ep, 10);
    if (errno == ERANGE || ep == s || v < (long)INT32_MIN || v > (long)INT32_MAX) {
        return false;
    }
    while (*ep == ' ' || *ep == '\t' || *ep == '\r' || *ep == '\n') ep++;
    if (*ep != '\0' && *ep != '#') return false;
    *out_val = (int32_t)v;
    return true;
}

static bool aod_fp_parse_bool_line(const char *s, int32_t *out_val)
{
    if (!s || !out_val) return false;
    int32_t iv = 0;
    if (aod_fp_parse_strict_i32_line(s, &iv)) {
        *out_val = (iv != 0) ? 1 : 0;
        return true;
    }
    while (*s == ' ' || *s == '\t') s++;
    const char *end = s;
    while (*end && *end != ' ' && *end != '\t' && *end != '\r' && *end != '\n' && *end != '#') {
        end++;
    }
    size_t tok_len = (size_t)(end - s);
    const char *trail = end;
    while (*trail == ' ' || *trail == '\t' || *trail == '\r' || *trail == '\n') trail++;
    if (*trail != '\0' && *trail != '#') return false;
    if ((tok_len == 4U && aod_starts_with_icase(s, "true")) ||
        (tok_len == 2U && aod_starts_with_icase(s, "on"))) {
        *out_val = 1;
        return true;
    }
    if ((tok_len == 5U && aod_starts_with_icase(s, "false")) ||
        (tok_len == 3U && aod_starts_with_icase(s, "off"))) {
        *out_val = 0;
        return true;
    }
    return false;
}

static void aod_fp_parse_mode_conf(const char *vendor_dir, aod_fp_mode_conf_t *out)
{
    if (!out) return;
    out->blind_unlock = 1;
    out->low_bat_cutoff_pct = DIJUN_SMART_AOD_FP_LOW_BAT_DEF;
    out->release_debounce_ms = (int32_t)DIJUN_SMART_AOD_FP_RELEASE_DEBOUNCE_MS;
    if (!vendor_dir || !vendor_dir[0]) return;
    char path[384], buf[DIJUN_SMART_AOD_CONF_BUF_BYTES];
    int pn = snprintf(path, sizeof(path), "%s/fp_mode.conf", vendor_dir);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) return;
    size_t slen = 0U;
    int rc = aod_read_reg_file_safe(path, buf, sizeof(buf), &slen);
    if (rc == -ENOENT || (rc == 0 && slen == 0U)) {
        return; /* Missing or empty file defaults to blind_unlock=1, cutoff=15%, debounce=100ms */
    }
    if (rc != 0) {
        /* Symlink/non-regular/corrupt fp_mode.conf: Fail-Closed blind_unlock=0 */
        out->blind_unlock = 0;
        return;
    }
    const char *p = buf;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[256];
        if (len >= sizeof(line)) len = sizeof(line) - 1U;
        memcpy(line, p, len);
        line[len] = '\0';
        const char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (*s != '#' && *s != '\0') {
            int32_t v = 0;
            if (strncmp(s, "blind_unlock=", 13U) == 0 && aod_fp_parse_bool_line(s + 13U, &v)) {
                out->blind_unlock = v;
            } else if (strncmp(s, "low_bat_cutoff_pct=", 19U) == 0 &&
                       aod_fp_parse_strict_i32_line(s + 19U, &v)) {
                if (v >= 1 && v <= 80) {
                    out->low_bat_cutoff_pct = v;
                }
            } else if ((strncmp(s, "release_debounce_ms=", 20U) == 0 &&
                        aod_fp_parse_strict_i32_line(s + 20U, &v)) ||
                       (strncmp(s, "fp_release_debounce_ms=", 23U) == 0 &&
                        aod_fp_parse_strict_i32_line(s + 23U, &v))) {
                if (v < 0) v = 0;
                if (v > (int32_t)DIJUN_SMART_AOD_FP_RELEASE_DEBOUNCE_MAX_MS) {
                    v = (int32_t)DIJUN_SMART_AOD_FP_RELEASE_DEBOUNCE_MAX_MS;
                }
                out->release_debounce_ms = v;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
}

static bool aod_fp_read_battery_soc(const char *sroot, int32_t *out_soc)
{
    if (!out_soc) return false;
    const char *sr = (sroot && sroot[0] && strcmp(sroot, "/") != 0) ? sroot : "";
    char p[384];
    long v = -1L;
    if (aod_join_sysfs_path(p, sizeof(p), sr, "/sys/class/power_supply/battery/capacity") &&
        aod_read_sysfs_long(p, &v) && v >= 0L && v <= 100L) {
        *out_soc = (int32_t)v;
        return true;
    }
    return false;
}

static int32_t aod_fp_scale_coord(int32_t raw, int32_t rmin, int32_t rmax, int32_t out_max)
{
    if (out_max <= 0) return 0;
    if (rmax <= rmin) {
        if (raw < 0) return 0;
        if (raw >= out_max) return out_max - 1;
        return raw;
    }
    int64_t diff = (int64_t)raw - (int64_t)rmin;
    int64_t den  = (int64_t)rmax - (int64_t)rmin;
    if (diff <= 0) return 0;
    if (diff >= den) return out_max - 1;
    int64_t v = (diff * (int64_t)(out_max - 1)) / den;
    if (v < 0) v = 0;
    if (v >= out_max) v = out_max - 1;
    return (int32_t)v;
}

static bool aod_fp_point_in_target_zone(int32_t x, int32_t y)
{
    if (x < 0 || y < 0 || x >= SMART_AOD_FP_SCREEN_W || y >= SMART_AOD_FP_SCREEN_H) {
        return false;
    }
    if (x >= DIJUN_SMART_AOD_FP_BOX_LEFT_PX && x <= DIJUN_SMART_AOD_FP_BOX_RIGHT_PX &&
        y >= DIJUN_SMART_AOD_FP_BOX_TOP_PX  && y <= DIJUN_SMART_AOD_FP_BOX_BOTTOM_PX) {
        return true;
    }
    int64_t dx = (int64_t)x - (int64_t)DIJUN_SMART_AOD_FP_CX_PX;
    int64_t dy = (int64_t)y - (int64_t)DIJUN_SMART_AOD_FP_CY_PX;
    uint64_t adx = (dx < 0) ? (uint64_t)(-(dx + 1)) + 1ULL : (uint64_t)dx;
    uint64_t ady = (dy < 0) ? (uint64_t)(-(dy + 1)) + 1ULL : (uint64_t)dy;
    uint64_t ur  = (uint64_t)DIJUN_SMART_AOD_FP_HIT_RADIUS_PX;
    return (adx <= ur && ady <= ur && (adx * adx + ady * ady) <= (ur * ur));
}

static void aod_fp_evdev_state_reset_contact(aod_fp_evdev_state_t *es)
{
    if (!es) return;
    es->cur_slot = 0;
    es->cur_slot_ignored = false;
    es->btn_info_down = false;
    es->mt_fod_hit_aod = false;
    es->mt_fod_hit_lpwg = false;
    for (int i = 0; i < SMART_AOD_FP_MAX_MT_SLOTS; ++i) {
        es->slots[i].tracking_id = -1;
        es->slots[i].raw_x = 0;
        es->slots[i].raw_y = 0;
        es->slots[i].active = false;
        es->slots[i].has_x = false;
        es->slots[i].has_y = false;
    }
}

static void aod_fp_evdev_state_init(aod_fp_evdev_state_t *es)
{
    if (!es) return;
    memset(es, 0, sizeof(*es));
    es->abs_x_min = 0;
    es->abs_x_max = SMART_AOD_FP_SCREEN_W - 1;
    es->abs_y_min = 0;
    es->abs_y_max = SMART_AOD_FP_SCREEN_H - 1;
    aod_fp_evdev_state_reset_contact(es);
}

static inline void aod_fp_sender_set_debounce(aod_fp_sender_t *sender, uint64_t release_debounce_ms)
{
    if (!sender) return;
    if (release_debounce_ms > (uint64_t)DIJUN_SMART_AOD_FP_RELEASE_DEBOUNCE_MAX_MS) {
        release_debounce_ms = (uint64_t)DIJUN_SMART_AOD_FP_RELEASE_DEBOUNCE_MAX_MS;
    }
    sender->release_debounce_ms = release_debounce_ms;
}

static void aod_fp_sender_init(aod_fp_sender_t *sender)
{
    if (!sender) return;
    memset(sender, 0, sizeof(*sender));
    sender->active_ev_slot = -1;
}

static void aod_fp_sync_evdev_abs_states(const int ev_fds[SMART_AOD_MAX_EV_FDS],
                                         const dev_t ev_devs[SMART_AOD_MAX_EV_FDS],
                                         const ino_t ev_inos[SMART_AOD_MAX_EV_FDS],
                                         aod_fp_evdev_state_t ev_fp_states[SMART_AOD_MAX_EV_FDS],
                                         int ev_cnt)
{
    int lim = (ev_cnt < SMART_AOD_MAX_EV_FDS) ? ev_cnt : SMART_AOD_MAX_EV_FDS;
    for (int i = 0; i < lim; ++i) {
        if (ev_fds[i] < 0) {
            if (ev_fp_states[i].bound) {
                aod_fp_evdev_state_init(&ev_fp_states[i]);
            }
            continue;
        }
        if (ev_fp_states[i].bound &&
            ev_fp_states[i].bound_dev == ev_devs[i] &&
            ev_fp_states[i].bound_ino == ev_inos[i]) {
            continue;
        }
        aod_fp_evdev_state_init(&ev_fp_states[i]);
        ev_fp_states[i].bound = true;
        ev_fp_states[i].bound_dev = ev_devs[i];
        ev_fp_states[i].bound_ino = ev_inos[i];
        struct stat fst;
        if (fstat(ev_fds[i], &fst) == 0 && S_ISCHR(fst.st_mode)) {
            struct input_absinfo ai;
            memset(&ai, 0, sizeof(ai));
            if (aod_evdev_ioctl_ptr(ev_fds[i], (uint32_t)EVIOCGABS(ABS_MT_POSITION_X), &ai) == 0 &&
                ai.maximum > ai.minimum) {
                ev_fp_states[i].abs_x_min = ai.minimum;
                ev_fp_states[i].abs_x_max = ai.maximum;
            }
            memset(&ai, 0, sizeof(ai));
            if (aod_evdev_ioctl_ptr(ev_fds[i], (uint32_t)EVIOCGABS(ABS_MT_POSITION_Y), &ai) == 0 &&
                ai.maximum > ai.minimum) {
                ev_fp_states[i].abs_y_min = ai.minimum;
                ev_fp_states[i].abs_y_max = ai.maximum;
            }
            memset(&ai, 0, sizeof(ai));
            if (aod_evdev_ioctl_ptr(ev_fds[i], (uint32_t)EVIOCGABS(ABS_MT_SLOT), &ai) == 0 &&
                ai.value >= 0 && ai.value < SMART_AOD_FP_MAX_MT_SLOTS) {
                ev_fp_states[i].cur_slot = ai.value;
            }
        }
    }
    for (int i = lim; i < SMART_AOD_MAX_EV_FDS; ++i) {
        if (ev_fp_states[i].bound) {
            aod_fp_evdev_state_init(&ev_fp_states[i]);
        }
    }
}

static void aod_fp_recompute_slot_mt(aod_fp_evdev_state_t *es)
{
    if (!es) return;
    es->mt_fod_hit_aod = false;
    es->mt_fod_hit_lpwg = false;
    int normal_active = 0;
    int single_normal_idx = -1;
    for (int i = 0; i < SMART_AOD_FP_MAX_MT_SLOTS; ++i) {
        if (i == SMART_AOD_FP_LPWG_SLOT) continue;
        if (es->slots[i].active) {
            normal_active++;
            single_normal_idx = i;
        }
    }
    if (normal_active > 1) {
        /* Multi-finger touch: strictly reject FOD animation trigger */
        return;
    }
    if (normal_active == 1) {
        const aod_fp_mt_slot_t *sl = &es->slots[single_normal_idx];
        if (sl->has_x && sl->has_y) {
            int32_t sx = aod_fp_scale_coord(sl->raw_x, es->abs_x_min, es->abs_x_max, SMART_AOD_FP_SCREEN_W);
            int32_t sy = aod_fp_scale_coord(sl->raw_y, es->abs_y_min, es->abs_y_max, SMART_AOD_FP_SCREEN_H);
            if (aod_fp_point_in_target_zone(sx, sy)) {
                es->mt_fod_hit_aod = true;
            }
        }
        return;
    }
    const aod_fp_mt_slot_t *s9 = &es->slots[SMART_AOD_FP_LPWG_SLOT];
    if (s9->active && s9->has_x && s9->has_y) {
        int32_t sx = aod_fp_scale_coord(s9->raw_x, es->abs_x_min, es->abs_x_max, SMART_AOD_FP_SCREEN_W);
        int32_t sy = aod_fp_scale_coord(s9->raw_y, es->abs_y_min, es->abs_y_max, SMART_AOD_FP_SCREEN_H);
        if (aod_fp_point_in_target_zone(sx, sy)) {
            es->mt_fod_hit_aod = true;
            es->mt_fod_hit_lpwg = true;
        }
    }
}

static void aod_fp_aggregate_contacts(const int ev_fds[SMART_AOD_MAX_EV_FDS],
                                      const aod_fp_evdev_state_t ev_fp_states[SMART_AOD_MAX_EV_FDS],
                                      bool *out_any_btn,
                                      bool *out_any_mt_aod,
                                      bool *out_any_mt_lpwg)
{
    bool any_btn = false;
    bool any_mt_aod = false;
    bool any_mt_lpwg = false;
    if (ev_fds && ev_fp_states) {
        for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
            if (ev_fds[i] < 0) continue;
            if (ev_fp_states[i].btn_info_down) any_btn = true;
            if (ev_fp_states[i].mt_fod_hit_aod) any_mt_aod = true;
            if (ev_fp_states[i].mt_fod_hit_lpwg) any_mt_lpwg = true;
        }
    }
    if (out_any_btn) *out_any_btn = any_btn;
    if (out_any_mt_aod) *out_any_mt_aod = any_mt_aod;
    if (out_any_mt_lpwg) *out_any_mt_lpwg = any_mt_lpwg;
}

static int aod_fp_find_active_ev_slot(const int ev_fds[SMART_AOD_MAX_EV_FDS],
                                      const aod_fp_evdev_state_t ev_fp_states[SMART_AOD_MAX_EV_FDS],
                                      bool started_in_aod)
{
    if (!ev_fds || !ev_fp_states) return -1;
    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
        if (ev_fds[i] < 0) continue;
        bool valid = started_in_aod ? (ev_fp_states[i].btn_info_down || ev_fp_states[i].mt_fod_hit_aod)
                                    : (ev_fp_states[i].btn_info_down || ev_fp_states[i].mt_fod_hit_lpwg);
        if (valid) return i;
    }
    return -1;
}

static bool aod_fp_emit_release(smart_aod_ctx_t *ctx, aod_fp_sender_t *sender, bool latch_until_lift)
{
    if (!ctx || !sender || !sender->anim_sent) return false;
    (void)smart_aod_send_fp_ipc(ctx, false);
    sender->anim_sent = false;
    sender->started_in_aod = false;
    sender->release_pending = false;
    sender->anim_start_ms = 0ULL;
    sender->last_guard_check_ms = 0ULL;
    sender->release_due_ms = 0ULL;
    sender->active_ev_slot = -1;
    sender->release_sent_count++;
    if (latch_until_lift) {
        sender->latched_until_lift = true;
    }
    return true;
}

/* Read raw backlight level (max of actual_brightness and brightness) when available. */
static bool aod_fp_read_raw_backlight(const char *sr_eff, long *out_bri)
{
    if (!out_bri) return false;
    const char *sr = (sr_eff && sr_eff[0] && strcmp(sr_eff, "/") != 0) ? sr_eff : "";
    char p[384];
    long bri_actual = -1L;
    long bri_req = -1L;
    bool ok_actual = (aod_join_sysfs_path(p, sizeof(p), sr,
                                          "/sys/class/backlight/panel0-backlight/actual_brightness") &&
                      aod_read_sysfs_long(p, &bri_actual) && bri_actual >= 0L);
    bool ok_req = (aod_join_sysfs_path(p, sizeof(p), sr,
                                       "/sys/class/backlight/panel0-backlight/brightness") &&
                   aod_read_sysfs_long(p, &bri_req) && bri_req >= 0L);
    if (!ok_actual && !ok_req) return false;
    if (ok_actual && ok_req) {
        *out_bri = (bri_actual > bri_req) ? bri_actual : bri_req;
    } else if (ok_actual) {
        *out_bri = bri_actual;
    } else {
        *out_bri = bri_req;
    }
    return true;
}

/* While FP_PRESS animation is active, composer_vdi intentionally turns on CRTC in
 * DPU_POWER_MODE_DOZE with bri <= DIJUN_PRE_ON_ANIM_HW_BL (300 <= 327). Distinguish
 * our own bounded FP animation panel wake from a true normal lit-screen transition
 * (bri > 327, explicit sensor_als_prox.state screen_on=1, or DRM ON without backlight sysfs). */
static bool aod_fp_is_true_screen_on_during_anim_ex(const char *sr_eff,
                                                    bool have_sensor_scr,
                                                    uint8_t sensor_scr)
{
    if (have_sensor_scr && sensor_scr == 1U) {
        return true;
    }
    bool disp_known = false;
    aod_disp_pwr_t pwr = aod_query_display_power_state_checked(sr_eff, &disp_known);
    if (disp_known && pwr == AOD_DISP_PWR_ON) {
        long bri = -1L;
        if (!aod_fp_read_raw_backlight(sr_eff, &bri)) {
            return true;
        }
        return (bri > SMART_AOD_HW_MAX_BRIGHTNESS);
    }
    return false;
}

static bool aod_fp_is_true_screen_on_during_anim(smart_aod_ctx_t *ctx)
{
    if (!ctx) return true;
    char sroot_cp[256], vdir_cp[256];
    pthread_mutex_lock(&ctx->mu);
    memcpy(sroot_cp, ctx->sysfs_root, sizeof(sroot_cp));
    memcpy(vdir_cp, ctx->vendor_dir, sizeof(vdir_cp));
    pthread_mutex_unlock(&ctx->mu);

    const char *sr_eff = (sroot_cp[0] && strcmp(sroot_cp, "/") != 0) ? sroot_cp : "";
    bool have_sensor_scr = false;
    uint8_t sensor_scr = 2U;
    if (vdir_cp[0]) {
        char sp[384], sbuf[DIJUN_SMART_AOD_CONF_BUF_BYTES];
        size_t slen = 0U;
        uint8_t dp = 0U;
        float dl = 0.0f;
        int sn = snprintf(sp, sizeof(sp), "%s/sensor_als_prox.state", vdir_cp);
        if (sn > 0 && (size_t)sn < sizeof(sp) &&
            aod_read_reg_file_safe(sp, sbuf, sizeof(sbuf), &slen) == 0 && slen > 0U) {
            (void)aod_parse_sensor_state_buf(sbuf, slen, &dp, &dl, &sensor_scr);
            if (sensor_scr == 0U || sensor_scr == 1U) {
                have_sensor_scr = true;
            }
        }
    }
    return aod_fp_is_true_screen_on_during_anim_ex(sr_eff, have_sensor_scr, sensor_scr);
}

/* Classify current display state for FOD gating:
 * Authoritative DRM ON always beats stale sensor_als_prox.state screen_on=0;
 * missing/corrupt sysfs without explicit screen_on=0 fails closed as screen_on=true. */
static void aod_fp_query_disp_snapshot(smart_aod_ctx_t *ctx,
                                       bool *out_screen_on,
                                       bool *out_is_aod_mode,
                                       bool *out_is_off_mode)
{
    if (out_screen_on) *out_screen_on = true;
    if (out_is_aod_mode) *out_is_aod_mode = false;
    if (out_is_off_mode) *out_is_off_mode = false;
    if (!ctx) return;

    char sroot_cp[256], vdir_cp[256];
    pthread_mutex_lock(&ctx->mu);
    memcpy(sroot_cp, ctx->sysfs_root, sizeof(sroot_cp));
    memcpy(vdir_cp, ctx->vendor_dir, sizeof(vdir_cp));
    smart_aod_state_t st = ctx->state;
    pthread_mutex_unlock(&ctx->mu);

    const char *sr_eff = (sroot_cp[0] && strcmp(sroot_cp, "/") != 0) ? sroot_cp : "";
    bool disp_known = false;
    aod_disp_pwr_t pwr = aod_query_display_power_state_checked(sr_eff, &disp_known);

    bool have_sensor_scr = false;
    uint8_t sensor_scr = 2U;
    if (vdir_cp[0]) {
        char sp[384], sbuf[DIJUN_SMART_AOD_CONF_BUF_BYTES];
        size_t slen = 0U;
        uint8_t dp = 0U;
        float dl = 0.0f;
        int sn = snprintf(sp, sizeof(sp), "%s/sensor_als_prox.state", vdir_cp);
        if (sn > 0 && (size_t)sn < sizeof(sp) &&
            aod_read_reg_file_safe(sp, sbuf, sizeof(sbuf), &slen) == 0 && slen > 0U) {
            (void)aod_parse_sensor_state_buf(sbuf, slen, &dp, &dl, &sensor_scr);
            if (sensor_scr == 0U || sensor_scr == 1U) {
                have_sensor_scr = true;
            }
        }
    }

    if (disp_known && pwr == AOD_DISP_PWR_ON) {
        return; /* Authoritative lit screen */
    }
    if (have_sensor_scr && sensor_scr == 1U) {
        return; /* Conservative lit screen */
    }
    if (disp_known && pwr == AOD_DISP_PWR_DOZE) {
        if (out_screen_on) *out_screen_on = false;
        if (out_is_aod_mode) *out_is_aod_mode = true;
        return;
    }
    if (disp_known && pwr == AOD_DISP_PWR_OFF) {
        if (out_screen_on) *out_screen_on = false;
        if (st == SMART_AOD_STATE_ACTIVE_1HZ) {
            if (out_is_aod_mode) *out_is_aod_mode = true;
        } else {
            if (out_is_off_mode) *out_is_off_mode = true;
        }
        return;
    }
    if (!disp_known && have_sensor_scr && sensor_scr == 0U) {
        if (out_screen_on) *out_screen_on = false;
        if (st == SMART_AOD_STATE_ACTIVE_1HZ) {
            if (out_is_aod_mode) *out_is_aod_mode = true;
        } else {
            if (out_is_off_mode) *out_is_off_mode = true;
        }
        return;
    }
    /* Unknown / corrupt display state -> Fail-Closed (keep screen_on=true) */
}

static bool aod_fp_sync_runtime_guards(smart_aod_ctx_t *ctx,
                                       aod_fp_sender_t *sender,
                                       const int ev_fds[SMART_AOD_MAX_EV_FDS],
                                       const aod_fp_evdev_state_t ev_fp_states[SMART_AOD_MAX_EV_FDS])
{
    if (!ctx || !sender || !sender->anim_sent) return false;

    bool any_btn = false, any_mt_aod = false, any_mt_lpwg = false;
    aod_fp_aggregate_contacts(ev_fds, ev_fp_states, &any_btn, &any_mt_aod, &any_mt_lpwg);
    bool any_raw_contact = (any_btn || any_mt_aod);

    char vdir_cp[256], sroot_cp[256];
    pthread_mutex_lock(&ctx->mu);
    memcpy(vdir_cp, ctx->vendor_dir, sizeof(vdir_cp));
    memcpy(sroot_cp, ctx->sysfs_root, sizeof(sroot_cp));
    bool force_off = (ctx->policy.force_aod_off != 0U);
    pthread_mutex_unlock(&ctx->mu);

    bool want_still_valid = sender->started_in_aod ? (any_btn || any_mt_aod)
                                                   : (any_btn || any_mt_lpwg);
    if ((!want_still_valid && !sender->release_pending) ||
        force_off || aod_is_oled_blank_locked(vdir_cp)) {
        return aod_fp_emit_release(ctx, sender, any_raw_contact);
    }

    const char *sr_eff = (sroot_cp[0] && strcmp(sroot_cp, "/") != 0) ? sroot_cp : "";
    bool got_prox = false, got_lux = false, got_scr = false;
    uint8_t live_prox = 0U, live_scr = 2U;
    float live_lux = 0.0f;
    aod_sample_live_prox_lux(sroot_cp, vdir_cp,
                             &got_prox, &live_prox,
                             &got_lux, &live_lux,
                             &got_scr, &live_scr);
    bool true_screen_on = aod_fp_is_true_screen_on_during_anim_ex(sr_eff, got_scr, live_scr);
    bool pocket_blk = smart_aod_is_fp_pocket_blocked_live(ctx, got_prox, live_prox, got_lux, live_lux);

    aod_fp_mode_conf_t fmc;
    aod_fp_parse_mode_conf(vdir_cp, &fmc);
    bool blind_revoked = (!sender->started_in_aod && fmc.blind_unlock == 0);
    int32_t soc = -1;
    bool low_bat_now = (aod_fp_read_battery_soc(sroot_cp, &soc) && soc < fmc.low_bat_cutoff_pct);

    if (true_screen_on || pocket_blk || blind_revoked || low_bat_now) {
        return aod_fp_emit_release(ctx, sender, any_raw_contact);
    }
    return false;
}

static int aod_fp_sender_tick(smart_aod_ctx_t *ctx,
                              aod_fp_sender_t *sender,
                              const int ev_fds[SMART_AOD_MAX_EV_FDS],
                              const aod_fp_evdev_state_t ev_fp_states[SMART_AOD_MAX_EV_FDS],
                              uint64_t now_ms)
{
    if (!ctx || !sender || !sender->anim_sent) return -1;
    if (aod_fp_sync_runtime_guards(ctx, sender, ev_fds, ev_fp_states)) {
        return -1;
    }
    if (sender->release_pending) {
        if (now_ms < sender->anim_start_ms || now_ms >= sender->release_due_ms) {
            (void)aod_fp_emit_release(ctx, sender, false);
            return -1;
        }
    }
    if (now_ms < sender->anim_start_ms ||
        (now_ms - sender->anim_start_ms) >= (uint64_t)DIJUN_SMART_AOD_FP_WATCHDOG_MS) {
        bool any_btn = false, any_mt_aod = false;
        aod_fp_aggregate_contacts(ev_fds, ev_fp_states, &any_btn, &any_mt_aod, NULL);
        sender->watchdog_releases++;
        (void)aod_fp_emit_release(ctx, sender, (any_btn || any_mt_aod));
        return -1;
    }
    uint64_t rem = (uint64_t)DIJUN_SMART_AOD_FP_WATCHDOG_MS - (now_ms - sender->anim_start_ms);
    if (sender->release_pending && sender->release_due_ms > now_ms) {
        uint64_t deb_rem = sender->release_due_ms - now_ms;
        if (deb_rem < rem) rem = deb_rem;
    }
    if (rem == 0ULL) rem = 1ULL;
    if (rem > (uint64_t)DIJUN_SMART_AOD_FP_WATCHDOG_MS) rem = (uint64_t)DIJUN_SMART_AOD_FP_WATCHDOG_MS;
    return (int)rem;
}

static bool aod_fp_on_evdev_disconnect(smart_aod_ctx_t *ctx,
                                       aod_fp_sender_t *sender,
                                       const int ev_fds[SMART_AOD_MAX_EV_FDS],
                                       aod_fp_evdev_state_t ev_fp_states[SMART_AOD_MAX_EV_FDS],
                                       int slot)
{
    bool slot_had_contact = false;
    if (slot >= 0 && slot < SMART_AOD_MAX_EV_FDS && ev_fp_states) {
        slot_had_contact = (ev_fp_states[slot].btn_info_down || ev_fp_states[slot].mt_fod_hit_aod);
        aod_fp_evdev_state_init(&ev_fp_states[slot]);
    }
    if (!ctx || !sender) return false;
    bool any_btn = false, any_mt_aod = false, any_mt_lpwg = false;
    aod_fp_aggregate_contacts(ev_fds, ev_fp_states, &any_btn, &any_mt_aod, &any_mt_lpwg);
    bool any_raw = (any_btn || any_mt_aod);
    if (!any_raw) {
        sender->latched_until_lift = false;
    }
    if (sender->anim_sent) {
        bool want_still_valid = sender->started_in_aod ? (any_btn || any_mt_aod)
                                                       : (any_btn || any_mt_lpwg);
        if (!want_still_valid || (slot_had_contact && sender->active_ev_slot == slot)) {
            return aod_fp_emit_release(ctx, sender, any_raw);
        }
        if (sender->active_ev_slot == slot) {
            sender->active_ev_slot = aod_fp_find_active_ev_slot(ev_fds, ev_fp_states, sender->started_in_aod);
        }
    }
    return false;
}

static bool aod_fp_evaluate_state(smart_aod_ctx_t *ctx,
                                  aod_fp_sender_t *sender,
                                  const int ev_fds[SMART_AOD_MAX_EV_FDS],
                                  const aod_fp_evdev_state_t ev_fp_states[SMART_AOD_MAX_EV_FDS],
                                  int trigger_slot,
                                  uint64_t now_ms)
{
    if (!ctx || !sender) return false;

    bool any_btn = false, any_mt_aod = false, any_mt_lpwg = false;
    aod_fp_aggregate_contacts(ev_fds, ev_fp_states, &any_btn, &any_mt_aod, &any_mt_lpwg);
    bool any_raw_contact = (any_btn || any_mt_aod);

    /* Fast path: no contact anywhere -> zero sysfs syscalls on normal scrolling */
    if (!any_raw_contact) {
        sender->latched_until_lift = false;
        if (sender->anim_sent) {
            if (sender->release_debounce_ms > 0ULL &&
                now_ms >= sender->anim_start_ms &&
                (now_ms - sender->anim_start_ms) < sender->release_debounce_ms) {
                /* R4P8-D1: Absorb short evdev bounce pulses (<100ms) while letting true screen-on
                 * or any safety guard (oled_blank / pocket / force_off / low_bat) preempt in 0ms. */
                if (!sender->release_pending) {
                    sender->release_pending = true;
                    sender->release_due_ms = sender->anim_start_ms + sender->release_debounce_ms;
                    sender->debounce_deferred_releases++;
                }
                if (aod_fp_sync_runtime_guards(ctx, sender, ev_fds, ev_fp_states)) {
                    return true;
                }
                return false;
            }
            return aod_fp_emit_release(ctx, sender, false);
        }
        return false;
    }

    /* Already latched after prior block or watchdog timeout -> stay silent until full lift */
    if (!sender->anim_sent && sender->latched_until_lift) {
        return false;
    }

    if (sender->anim_sent) {
        /* Already sent FP_PRESS: fast in-memory lift/multi-finger check, handoff active_ev_slot,
         * and rate-limit redundant 240Hz sysfs re-polls to >=50ms (inotify/netlink/tick are immediate). */
        bool want_still_valid = sender->started_in_aod ? (any_btn || any_mt_aod)
                                                       : (any_btn || any_mt_lpwg);
        if (!want_still_valid) {
            return aod_fp_emit_release(ctx, sender, any_raw_contact);
        }
        if (sender->release_pending) {
            /* Contact re-established inside debounce window -> absorb glitch without flicker */
            sender->release_pending = false;
            sender->release_due_ms = 0ULL;
            sender->debounce_absorbed_count++;
        }
        int cur_act = sender->active_ev_slot;
        bool cur_act_valid = (cur_act >= 0 && cur_act < SMART_AOD_MAX_EV_FDS &&
                              ev_fds && ev_fp_states && ev_fds[cur_act] >= 0 &&
                              (sender->started_in_aod
                                   ? (ev_fp_states[cur_act].btn_info_down || ev_fp_states[cur_act].mt_fod_hit_aod)
                                   : (ev_fp_states[cur_act].btn_info_down || ev_fp_states[cur_act].mt_fod_hit_lpwg)));
        if (!cur_act_valid) {
            sender->active_ev_slot = aod_fp_find_active_ev_slot(ev_fds, ev_fp_states, sender->started_in_aod);
        }
        if (sender->last_guard_check_ms == 0ULL || now_ms < sender->last_guard_check_ms ||
            (now_ms - sender->last_guard_check_ms) >= 50ULL) {
            sender->last_guard_check_ms = now_ms;
            if (aod_fp_sync_runtime_guards(ctx, sender, ev_fds, ev_fp_states)) {
                return true;
            }
        }
        sender->dedup_suppressed++;
        return false;
    }

    /* Entry gate (!anim_sent): strictly block on ANY lit screen (even low-bri 1..327). */
    bool screen_on = true, is_aod_mode = false, is_off_mode = false;
    aod_fp_query_disp_snapshot(ctx, &screen_on, &is_aod_mode, &is_off_mode);

    if (screen_on || (!is_aod_mode && !is_off_mode)) {
        sender->blocked_screen_on++;
        sender->latched_until_lift = true;
        return false;
    }

    bool want_press = is_aod_mode ? (any_btn || any_mt_aod) : (any_btn || any_mt_lpwg);
    if (!want_press) {
        return false;
    }

    char vdir_cp[256], sroot_cp[256];
    pthread_mutex_lock(&ctx->mu);
    memcpy(vdir_cp, ctx->vendor_dir, sizeof(vdir_cp));
    memcpy(sroot_cp, ctx->sysfs_root, sizeof(sroot_cp));
    bool force_off = (ctx->policy.force_aod_off != 0U);
    pthread_mutex_unlock(&ctx->mu);

    if (aod_is_oled_blank_locked(vdir_cp)) {
        sender->blocked_oled_lock++;
        sender->latched_until_lift = true;
        return false;
    }
    if (force_off) {
        sender->blocked_force_off++;
        sender->latched_until_lift = true;
        return false;
    }

    /* Pure read-only live prox/lux check (zero ctx->state mutation, zero spurious IPC) */
    bool got_prox = false, got_lux = false;
    uint8_t live_prox = 0U;
    float live_lux = 0.0f;
    aod_sample_live_prox_lux(sroot_cp, vdir_cp, &got_prox, &live_prox, &got_lux, &live_lux, NULL, NULL);
    if (smart_aod_is_fp_pocket_blocked_live(ctx, got_prox, live_prox, got_lux, live_lux)) {
        sender->blocked_pocket++;
        sender->latched_until_lift = true;
        return false;
    }

    aod_fp_mode_conf_t fmc;
    aod_fp_parse_mode_conf(vdir_cp, &fmc);
    if (!is_aod_mode && fmc.blind_unlock == 0) {
        sender->blocked_blind_off++;
        sender->latched_until_lift = true;
        return false;
    }

    int32_t soc = -1;
    if (aod_fp_read_battery_soc(sroot_cp, &soc) && soc < fmc.low_bat_cutoff_pct) {
        sender->blocked_low_bat++;
        sender->latched_until_lift = true;
        return false;
    }

    /* Clear stale latched pocket state on ctx + composer_vdi when live proximity is clear */
    (void)smart_aod_clear_stale_fp_pocket(ctx, got_prox, live_prox, got_lux, live_lux);

    int s_rc = smart_aod_send_fp_ipc(ctx, true);
    if (s_rc < 0) {
        sender->blocked_force_off++;
        sender->latched_until_lift = true;
        return false;
    }
    if (s_rc == 0) {
        sender->send_no_peer++;
        sender->latched_until_lift = true;
        return false;
    }
    sender->anim_sent = true;
    sender->started_in_aod = is_aod_mode;
    sender->release_pending = false;
    sender->anim_start_ms = now_ms;
    sender->last_guard_check_ms = now_ms;
    sender->release_due_ms = 0ULL;
    sender->active_ev_slot = trigger_slot;
    sender->press_sent_count++;
    return true;
}

static bool aod_fp_handle_input_event(smart_aod_ctx_t *ctx,
                                      aod_fp_sender_t *sender,
                                      const int ev_fds[SMART_AOD_MAX_EV_FDS],
                                      aod_fp_evdev_state_t ev_fp_states[SMART_AOD_MAX_EV_FDS],
                                      int slot,
                                      const struct input_event *ev,
                                      uint64_t now_ms)
{
    if (!ctx || !sender || !ev_fp_states || !ev || slot < 0 || slot >= SMART_AOD_MAX_EV_FDS) {
        return false;
    }
    aod_fp_evdev_state_t *es = &ev_fp_states[slot];

    if (ev->type == EV_ABS) {
        if (ev->code == ABS_MT_SLOT) {
            if (ev->value >= 0 && ev->value < SMART_AOD_FP_MAX_MT_SLOTS) {
                es->cur_slot = ev->value;
                es->cur_slot_ignored = false;
            } else {
                es->cur_slot_ignored = true;
            }
        } else if (ev->code == ABS_MT_TRACKING_ID) {
            if (!es->cur_slot_ignored && es->cur_slot >= 0 && es->cur_slot < SMART_AOD_FP_MAX_MT_SLOTS) {
                es->slots[es->cur_slot].tracking_id = ev->value;
                es->slots[es->cur_slot].active = (ev->value >= 0);
            }
        } else if (ev->code == ABS_MT_POSITION_X) {
            if (!es->cur_slot_ignored && es->cur_slot >= 0 && es->cur_slot < SMART_AOD_FP_MAX_MT_SLOTS) {
                es->slots[es->cur_slot].raw_x = ev->value;
                es->slots[es->cur_slot].has_x = true;
            }
        } else if (ev->code == ABS_MT_POSITION_Y) {
            if (!es->cur_slot_ignored && es->cur_slot >= 0 && es->cur_slot < SMART_AOD_FP_MAX_MT_SLOTS) {
                es->slots[es->cur_slot].raw_y = ev->value;
                es->slots[es->cur_slot].has_y = true;
            }
        }
        return false;
    }

    if (ev->type == EV_KEY && ev->code == BTN_TOUCH) {
        if (ev->value == 0) {
            for (int i = 0; i < SMART_AOD_FP_MAX_MT_SLOTS; ++i) {
                es->slots[i].active = false;
                es->slots[i].tracking_id = -1;
            }
            es->mt_fod_hit_aod = false;
            es->mt_fod_hit_lpwg = false;
        }
        return false;
    }

    if (ev->type == EV_KEY && ev->code == DIJUN_SMART_AOD_KEY_FP_BTN_INFO) {
        if (ev->value == 2) {
            if (sender->anim_sent) {
                sender->dedup_suppressed++;
            }
            return false; /* Ignore Linux key autorepeat; never synthesize press */
        }
        es->btn_info_down = (ev->value == 1);
        return aod_fp_evaluate_state(ctx, sender, ev_fds, ev_fp_states, slot, now_ms);
    }

    if (ev->type == EV_SYN && ev->code == SYN_DROPPED) {
        bool slot_had_contact = (es->btn_info_down || es->mt_fod_hit_aod);
        aod_fp_evdev_state_reset_contact(es);
        bool any_btn = false, any_mt_aod = false, any_mt_lpwg = false;
        aod_fp_aggregate_contacts(ev_fds, ev_fp_states, &any_btn, &any_mt_aod, &any_mt_lpwg);
        bool any_raw = (any_btn || any_mt_aod);
        if (!any_raw) {
            sender->latched_until_lift = false;
        }
        if (sender->anim_sent) {
            bool want_still_valid = sender->started_in_aod ? (any_btn || any_mt_aod)
                                                           : (any_btn || any_mt_lpwg);
            if (!want_still_valid || (slot_had_contact && sender->active_ev_slot == slot)) {
                return aod_fp_emit_release(ctx, sender, any_raw);
            }
            if (sender->active_ev_slot == slot) {
                sender->active_ev_slot = aod_fp_find_active_ev_slot(ev_fds, ev_fp_states, sender->started_in_aod);
            }
        }
        return false;
    }

    if (ev->type == EV_SYN && ev->code == SYN_REPORT) {
        aod_fp_recompute_slot_mt(es);
        return aod_fp_evaluate_state(ctx, sender, ev_fds, ev_fp_states, slot, now_ms);
    }

    return false;
}

static int aod_fp_run_self_test(void)
{
    if (sizeof(struct dijun_aod_ipc_msg) != 32U ||
        (uint16_t)DIJUN_AOD_CMD_FP_PRESS != 8U ||
        (uint16_t)DIJUN_AOD_CMD_FP_RELEASE != 9U) {
        return 1;
    }
    if (!aod_fp_point_in_target_zone(720, 2502) ||
        !aod_fp_point_in_target_zone(616, 2388) ||
        !aod_fp_point_in_target_zone(824, 2616) ||
        !aod_fp_point_in_target_zone(610, 2502) ||
        aod_fp_point_in_target_zone(615, 2387) ||
        aod_fp_point_in_target_zone(720, 2848) ||
        aod_fp_point_in_target_zone(-1, 2502)) {
        return 2;
    }
    if (aod_fp_scale_coord(720, 0, 1439, 1440) != 720 ||
        aod_fp_scale_coord(2502, 0, 3199, 3200) != 2502 ||
        aod_fp_scale_coord(7200, 0, 14399, 1440) != 719) {
        return 3;
    }
    aod_fp_evdev_state_t es;
    aod_fp_evdev_state_init(&es);
    es.slots[0].active = true;
    es.slots[0].tracking_id = 1;
    es.slots[0].raw_x = 720; es.slots[0].has_x = true;
    es.slots[0].raw_y = 2502; es.slots[0].has_y = true;
    aod_fp_recompute_slot_mt(&es);
    if (!es.mt_fod_hit_aod || es.mt_fod_hit_lpwg) return 4;
    /* 2nd finger rejects FOD hit */
    es.slots[1].active = true;
    es.slots[1].tracking_id = 2;
    es.slots[1].raw_x = 200; es.slots[1].has_x = true;
    es.slots[1].raw_y = 400; es.slots[1].has_y = true;
    aod_fp_recompute_slot_mt(&es);
    if (es.mt_fod_hit_aod || es.mt_fod_hit_lpwg) return 5;
    /* Lone LPWG slot 9 */
    aod_fp_evdev_state_reset_contact(&es);
    es.slots[SMART_AOD_FP_LPWG_SLOT].active = true;
    es.slots[SMART_AOD_FP_LPWG_SLOT].tracking_id = 9;
    es.slots[SMART_AOD_FP_LPWG_SLOT].raw_x = 720; es.slots[SMART_AOD_FP_LPWG_SLOT].has_x = true;
    es.slots[SMART_AOD_FP_LPWG_SLOT].raw_y = 2502; es.slots[SMART_AOD_FP_LPWG_SLOT].has_y = true;
    aod_fp_recompute_slot_mt(&es);
    if (!es.mt_fod_hit_aod || !es.mt_fod_hit_lpwg) return 6;

    printf("SMART_AOD_FP_SELF_TEST_OK abi=32B press_cmd=%u release_cmd=%u "
           "center=%d,%d r=%d box=%d,%d,%d,%d watchdog_ms=%u\n",
           (unsigned)DIJUN_AOD_CMD_FP_PRESS, (unsigned)DIJUN_AOD_CMD_FP_RELEASE,
           DIJUN_SMART_AOD_FP_CX_PX, DIJUN_SMART_AOD_FP_CY_PX,
           DIJUN_SMART_AOD_FP_HIT_RADIUS_PX,
           DIJUN_SMART_AOD_FP_BOX_LEFT_PX, DIJUN_SMART_AOD_FP_BOX_TOP_PX,
           DIJUN_SMART_AOD_FP_BOX_RIGHT_PX, DIJUN_SMART_AOD_FP_BOX_BOTTOM_PX,
           DIJUN_SMART_AOD_FP_WATCHDOG_MS);
    return 0;
}

#ifdef DIJUN_SMART_AOD_DAEMON_HOST_TEST
int dijun_smart_aod_daemon_main(int argc, char **argv)
#else
int main(int argc, char **argv)
#endif
{
    const char *vendor_dir = "/data/vendor/dijun";
    const char *sysfs_root = "";
    const char *input_dir_opt = NULL;
    const char *metrics_out = getenv("DIJUN_DAEMON_METRICS_OUT");
    bool once = false;
    bool force_off_cli = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_smart_aod_daemon %s\n", DIJUN_SMART_AOD_VERSION);
            printf("build_tag=%s\n", SMART_AOD_BUILD_TAG);
            return 0;
        } else if (strcmp(argv[i], "--self-test") == 0) {
            return aod_fp_run_self_test();
        } else if (strcmp(argv[i], "--vendor-dir") == 0 && i + 1 < argc) {
            vendor_dir = argv[++i];
        } else if (strcmp(argv[i], "--sys-root") == 0 && i + 1 < argc) {
            sysfs_root = argv[++i];
        } else if (strcmp(argv[i], "--input-dir") == 0 && i + 1 < argc) {
            input_dir_opt = argv[++i];
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            metrics_out = argv[++i];
        } else if (strcmp(argv[i], "--once") == 0) {
            once = true;
        } else if (strcmp(argv[i], "--force-off") == 0 || strcmp(argv[i], "--aod-off") == 0) {
            force_off_cli = true;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    double cpu0_ms = proc_cpu_ms();
    uint64_t loop_iters = 0ULL;

    smart_aod_ctx_t ctx;
    if (smart_aod_init(&ctx, vendor_dir, sysfs_root) != 0) {
        return 1;
    }
    refresh_clock_and_battery(&ctx);
    refresh_als_and_proximity(&ctx);

    if (force_off_cli) {
        (void)smart_aod_force_off(&ctx, true);
        smart_aod_destroy(&ctx);
        write_metrics_file(metrics_out, 1ULL, proc_cpu_ms() - cpu0_ms);
        return 0;
    }

    if (once) {
        (void)smart_aod_tick(&ctx, mono_ms());
        (void)smart_aod_write_state(&ctx, mono_ms());
        smart_aod_destroy(&ctx);
        write_metrics_file(metrics_out, 1ULL, proc_cpu_ms() - cpu0_ms);
        return 0;
    }

    aod_ino_watch_t iwatch;
    aod_ino_init(&iwatch, vendor_dir);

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

    int ev_fds[SMART_AOD_MAX_EV_FDS];
    dev_t ev_devs[SMART_AOD_MAX_EV_FDS];
    ino_t ev_inos[SMART_AOD_MAX_EV_FDS];
    aod_fp_evdev_state_t ev_fp_states[SMART_AOD_MAX_EV_FDS];
    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
        ev_fds[i] = -1;
        ev_devs[i] = 0;
        ev_inos[i] = 0;
        aod_fp_evdev_state_init(&ev_fp_states[i]);
    }
    aod_fp_mode_conf_t fp_mode_init;
    aod_fp_parse_mode_conf(ctx.vendor_dir, &fp_mode_init);
    aod_fp_sender_t fp_sender;
    aod_fp_sender_init(&fp_sender);
    aod_fp_sender_set_debounce(&fp_sender, (uint64_t)fp_mode_init.release_debounce_ms);
    int ev_cnt = 0;
    char in_dir[320];
    if (input_dir_opt && input_dir_opt[0]) {
        snprintf(in_dir, sizeof(in_dir), "%s", input_dir_opt);
    } else if (ctx.sysfs_root[0] && strcmp(ctx.sysfs_root, "/") != 0) {
        snprintf(in_dir, sizeof(in_dir), "%s/dev/input", ctx.sysfs_root);
    } else {
        snprintf(in_dir, sizeof(in_dir), "/dev/input");
    }
    (void)aod_rescan_input_evdevs_ex(in_dir, ctx.sysfs_root, NULL, ev_fds, ev_devs, ev_inos, &ev_cnt);
    aod_fp_sync_evdev_abs_states(ev_fds, ev_devs, ev_inos, ev_fp_states, ev_cnt);
    aod_tap_rate_limiter_t tap_limiter;
    memset(&tap_limiter, 0, sizeof(tap_limiter));
    bool prev_poll_evdevs = true;
    bool pending_input_rescan = false;
    bool defer_env_refresh = false;

    while (!g_stop) {
        loop_iters++;
        uint64_t now = mono_ms();
        /* Run FP watchdog & guards first; while FP animation owns the panel (<=3000ms),
         * pause 1Hz MINUTE_TICK / DWELL_EXPIRE so smart_aod never tears active FP glow. */
        int fp_timeout_ms = aod_fp_sender_tick(&ctx, &fp_sender, ev_fds, ev_fp_states, now);
        if (!fp_sender.anim_sent && defer_env_refresh) {
            defer_env_refresh = false;
            bool keep_off_post = !aod_fp_is_true_screen_on_during_anim(&ctx);
            refresh_als_and_proximity_ex(&ctx, keep_off_post);
        }
        int timeout_ms = fp_sender.anim_sent ? fp_timeout_ms : smart_aod_tick(&ctx, now);

        pthread_mutex_lock(&ctx.mu);
        bool force_aod_off = (ctx.policy.force_aod_off != 0U);
        bool aod_locked_off = (force_aod_off || ctx.policy.aod_enabled == 0U);
        pthread_mutex_unlock(&ctx.mu);

        aod_fp_mode_conf_t fp_mode_now;
        aod_fp_parse_mode_conf(ctx.vendor_dir, &fp_mode_now);
        aod_fp_sender_set_debounce(&fp_sender, (uint64_t)fp_mode_now.release_debounce_ms);
        bool oled_blank_now = aod_is_oled_blank_locked(ctx.vendor_dir);
        bool fp_blind_watch = (!force_aod_off && !oled_blank_now && fp_mode_now.blind_unlock != 0);
        bool poll_evdevs = (!aod_locked_off) || fp_blind_watch || fp_sender.anim_sent;

        if (poll_evdevs && (!prev_poll_evdevs || pending_input_rescan)) {
            if (!prev_poll_evdevs) {
                aod_drain_stale_evdevs(ev_fds, ev_cnt);
                for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
                    aod_fp_evdev_state_reset_contact(&ev_fp_states[i]);
                }
                if (!fp_sender.anim_sent) {
                    fp_sender.latched_until_lift = false;
                }
            }
            (void)aod_rescan_input_evdevs_ex(in_dir, ctx.sysfs_root, NULL, ev_fds, ev_devs, ev_inos, &ev_cnt);
            aod_fp_sync_evdev_abs_states(ev_fds, ev_devs, ev_inos, ev_fp_states, ev_cnt);
            if (!prev_poll_evdevs) {
                bool keep_off_fp = (fp_sender.anim_sent && !aod_fp_is_true_screen_on_during_anim(&ctx));
                refresh_als_and_proximity_ex(&ctx, keep_off_fp);
            }
            pending_input_rescan = false;
        }
        prev_poll_evdevs = poll_evdevs;

        struct pollfd pfds[SMART_AOD_MAX_EV_FDS + 4];
        int ev_map[SMART_AOD_MAX_EV_FDS];
        nfds_t nfds = 0;
        int ino_idx = -1;
        int nl_idx = -1;
        if (iwatch.fd >= 0) {
            ino_idx = (int)nfds;
            pfds[nfds].fd = iwatch.fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (nlfd >= 0) {
            nl_idx = (int)nfds;
            pfds[nfds].fd = nlfd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        int ev_base = (int)nfds;
        int mapped_ev_cnt = 0;
        /* When hard-locked off (force_aod_off=1, or aod_enabled=0 with blind_unlock=0/oled_blank),
         * do NOT wake on touch input noise! */
        if (poll_evdevs) {
            for (int i = 0; i < ev_cnt; ++i) {
                if (ev_fds[i] < 0) continue;
                ev_map[mapped_ev_cnt++] = i;
                pfds[nfds].fd = ev_fds[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }

        if (nfds == 0) {
            /* Safe >=5000ms blocking backoff (60s, immediately interruptible by SIGTERM/SIGINT) */
            (void)poll(NULL, 0, (timeout_ms > 0 && timeout_ms < 60000) ? timeout_ms : 60000);
            continue;
        }

        /* Deadline-preserving wait so ignored non-config inotify noise never spins the outer loop */
        uint64_t deadline_ms = (timeout_ms > 0) ? (now + (uint64_t)timeout_ms) : 0ULL;
        for (;;) {
            if (g_stop) break;
            int wait_ms = timeout_ms;
            if (timeout_ms > 0) {
                uint64_t cur_ms = mono_ms();
                if (cur_ms >= deadline_ms) break;
                wait_ms = (int)(deadline_ms - cur_ms);
            }
            for (nfds_t j = 0; j < nfds; ++j) pfds[j].revents = 0;
            int prc = poll(pfds, nfds, wait_ms);
            if (prc <= 0) {
                break; /* Timeout or EINTR */
            }

            bool meaningful_wake = false;
            if (ino_idx >= 0 && pfds[ino_idx].revents != 0) {
                bool dead = ((pfds[ino_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0);
                unsigned int ino_flags = 0U;
                if ((pfds[ino_idx].revents & POLLIN) != 0) {
                    ino_flags = drain_aod_inotify(&iwatch, &dead);
                }
                if (dead) {
                    aod_ino_close(&iwatch);
                    meaningful_wake = true;
                }
                if ((ino_flags & 1U) != 0U) {
                    bool prev_aod_locked_off = aod_locked_off;
                    (void)smart_aod_reload_policy(&ctx);
                    pthread_mutex_lock(&ctx.mu);
                    force_aod_off = (ctx.policy.force_aod_off != 0U);
                    aod_locked_off = (force_aod_off || ctx.policy.aod_enabled == 0U);
                    pthread_mutex_unlock(&ctx.mu);
                    if (!prev_aod_locked_off && aod_locked_off && fp_sender.anim_sent) {
                        bool any_btn = false, any_mt_aod = false;
                        aod_fp_aggregate_contacts(ev_fds, ev_fp_states, &any_btn, &any_mt_aod, NULL);
                        (void)aod_fp_emit_release(&ctx, &fp_sender, (any_btn || any_mt_aod));
                    } else {
                        (void)aod_fp_sync_runtime_guards(&ctx, &fp_sender, ev_fds, ev_fp_states);
                    }
                    meaningful_wake = true;
                }
                if ((ino_flags & 4U) != 0U) {
                    (void)aod_fp_sync_runtime_guards(&ctx, &fp_sender, ev_fds, ev_fp_states);
                    meaningful_wake = true;
                }
                if ((ino_flags & 2U) != 0U) {
                    bool fp_rel = aod_fp_sync_runtime_guards(&ctx, &fp_sender, ev_fds, ev_fp_states);
                    if (fp_sender.anim_sent) {
                        /* Defer env IPC until FP_RELEASE: ALS_PROX during active FP anim kills
                         * timed-out AOD panels in composer_vdi (dijun_drm.c:7173) or mutates DOZE BL. */
                        defer_env_refresh = true;
                    } else {
                        bool keep_off_post = (fp_rel && !aod_fp_is_true_screen_on_during_anim(&ctx));
                        defer_env_refresh = false;
                        if (fp_rel) {
                            meaningful_wake = true;
                        }
                        if (!aod_locked_off) {
                            refresh_als_and_proximity_ex(&ctx, keep_off_post);
                            meaningful_wake = true;
                        } else {
                            /* Even while locked OFF, track screen_on edge via sensor_als_prox.state
                             * in case panel backlight writes do not emit netlink uevents. */
                            pthread_mutex_lock(&ctx.mu);
                            bool was_on = (ctx.state == SMART_AOD_STATE_SCREEN_ON);
                            char sr_cp[256], vd_cp[256];
                            memcpy(sr_cp, ctx.sysfs_root, sizeof(sr_cp));
                            memcpy(vd_cp, ctx.vendor_dir, sizeof(vd_cp));
                            pthread_mutex_unlock(&ctx.mu);
                            const char *sr_eff = (sr_cp[0] && strcmp(sr_cp, "/") != 0) ? sr_cp : "";
                            bool disp_known = false;
                            aod_disp_pwr_t disp_pwr = aod_query_display_power_state_checked(sr_eff, &disp_known);
                            uint8_t scr_now = disp_known ? ((disp_pwr == AOD_DISP_PWR_ON) ? 1U : 0U)
                                                         : (was_on ? 1U : 0U);
                            if (vd_cp[0]) {
                                char sp[384], sbuf[DIJUN_SMART_AOD_CONF_BUF_BYTES];
                                size_t slen = 0U;
                                uint8_t dp = 0U;
                                float dl = 0.0f;
                                int sn = snprintf(sp, sizeof(sp), "%s/sensor_als_prox.state", vd_cp);
                                if (sn > 0 && (size_t)sn < sizeof(sp) &&
                                    aod_read_reg_file_safe(sp, sbuf, sizeof(sbuf), &slen) == 0 && slen > 0U) {
                                    (void)aod_parse_sensor_state_buf(sbuf, slen, &dp, &dl, &scr_now);
                                }
                            }
                            if (keep_off_post) scr_now = 0U;
                            if ((scr_now != 0U) != was_on || fp_rel) {
                                refresh_als_and_proximity_ex(&ctx, keep_off_post);
                                if ((scr_now != 0U) != was_on) {
                                    meaningful_wake = true;
                                }
                            }
                        }
                    }
                }
            }

            if (nl_idx >= 0 && pfds[nl_idx].revents != 0) {
                /* Drain recv() on POLLERR as well so transient netlink ENOBUFS clears sk_err */
                bool dead = ((pfds[nl_idx].revents & (POLLHUP | POLLNVAL)) != 0);
                bool input_rescan = false;
                bool env_dirty = false;
                if (!dead && (pfds[nl_idx].revents & (POLLIN | POLLERR)) != 0) {
                    drain_aod_uevent(nlfd, &dead, &input_rescan, &env_dirty);
                }
                if (dead) {
                    close(nlfd);
                    nlfd = -1;
                    meaningful_wake = true;
                }
                if (input_rescan) {
                    if (poll_evdevs) {
                        if (aod_rescan_input_evdevs_ex(in_dir, ctx.sysfs_root, NULL, ev_fds, ev_devs, ev_inos, &ev_cnt) > 0) {
                            aod_fp_sync_evdev_abs_states(ev_fds, ev_devs, ev_inos, ev_fp_states, ev_cnt);
                            meaningful_wake = true;
                        }
                    } else {
                        pending_input_rescan = true;
                    }
                }
                if (env_dirty) {
                    bool fp_rel = aod_fp_sync_runtime_guards(&ctx, &fp_sender, ev_fds, ev_fp_states);
                    if (fp_sender.anim_sent) {
                        defer_env_refresh = true;
                    } else {
                        bool keep_off_post = (fp_rel && !aod_fp_is_true_screen_on_during_anim(&ctx));
                        defer_env_refresh = false;
                        if (fp_rel) {
                            meaningful_wake = true;
                        }
                        if (!aod_locked_off) {
                            refresh_als_and_proximity_ex(&ctx, keep_off_post);
                            meaningful_wake = true;
                        } else {
                            /* Even while AOD is locked OFF, track display ON<->OFF transitions on
                             * backlight/DRM uevents so SCREEN_ON->OFF emits DIJUN_AOD_CMD_FORCE_OFF(1)
                             * to prevent frozen GRAM/DOZE frames and release active FP anim on true ON. */
                            pthread_mutex_lock(&ctx.mu);
                            bool was_on = (ctx.state == SMART_AOD_STATE_SCREEN_ON);
                            char sr_cp[256];
                            memcpy(sr_cp, ctx.sysfs_root, sizeof(sr_cp));
                            pthread_mutex_unlock(&ctx.mu);
                            const char *sr_eff = (sr_cp[0] && strcmp(sr_cp, "/") != 0) ? sr_cp : "";
                            bool disp_known = false;
                            aod_disp_pwr_t disp_pwr = aod_query_display_power_state_checked(sr_eff, &disp_known);
                            bool now_on = keep_off_post ? false : (disp_known ? (disp_pwr == AOD_DISP_PWR_ON) : was_on);
                            if (now_on != was_on || fp_rel) {
                                refresh_als_and_proximity_ex(&ctx, keep_off_post);
                                if (now_on != was_on) {
                                    meaningful_wake = true;
                                }
                            }
                        }
                    }
                }
            }

            for (int m = 0; m < mapped_ev_cnt; ++m) {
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
                    (void)aod_fp_on_evdev_disconnect(&ctx, &fp_sender, ev_fds, ev_fp_states, slot);
                    meaningful_wake = true;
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
                            (void)aod_fp_on_evdev_disconnect(&ctx, &fp_sender, ev_fds, ev_fp_states, slot);
                            meaningful_wake = true;
                        }
                        break;
                    }
                    if (n == 0) {
                        /* EOF on closed pipe/device -> evict immediately to prevent busy poll */
                        close(fd);
                        ev_fds[slot] = -1;
                        ev_devs[slot] = 0;
                        ev_inos[slot] = 0;
                        (void)aod_fp_on_evdev_disconnect(&ctx, &fp_sender, ev_fds, ev_fp_states, slot);
                        meaningful_wake = true;
                        break;
                    }
                    if (n < (ssize_t)sizeof(struct input_event)) break;
                    size_t cnt = (size_t)n / sizeof(struct input_event);
                    uint64_t ev_now = mono_ms();
                    for (size_t k = 0; k < cnt; ++k) {
                        if (!aod_locked_off && !fp_sender.anim_sent &&
                            ev[k].type == EV_KEY && ev[k].value == 1 &&
                            ev[k].code == DIJUN_SMART_AOD_KEY_SINGLE_TAP) {
                            if (aod_tap_rate_allow(&tap_limiter, ev_now)) {
                                refresh_clock_and_battery(&ctx);
                                refresh_als_and_proximity(&ctx);
                                (void)smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, ev_now);
                                meaningful_wake = true;
                            }
                        } else if (ev[k].type == EV_ABS &&
                                   (ev[k].code == ABS_DISTANCE || ev[k].code == ABS_MISC)) {
                            bool fp_rel = aod_fp_sync_runtime_guards(&ctx, &fp_sender, ev_fds, ev_fp_states);
                            if (fp_sender.anim_sent) {
                                defer_env_refresh = true;
                            } else {
                                bool keep_off_post = (fp_rel && !aod_fp_is_true_screen_on_during_anim(&ctx));
                                defer_env_refresh = false;
                                refresh_als_and_proximity_ex(&ctx, keep_off_post);
                                meaningful_wake = true;
                            }
                        } else {
                            bool prev_rel_pending = fp_sender.release_pending;
                            if (aod_fp_handle_input_event(&ctx, &fp_sender, ev_fds, ev_fp_states,
                                                          slot, &ev[k], ev_now) ||
                                fp_sender.release_pending != prev_rel_pending) {
                                meaningful_wake = true;
                            }
                        }
                    }
                }
            }

            if (meaningful_wake) {
                break;
            }
            /* Purely unrelated directory noise was drained; continue sleeping! */
        }
    }

    if (fp_sender.anim_sent) {
        (void)aod_fp_emit_release(&ctx, &fp_sender, false);
    }
    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
        if (ev_fds[i] >= 0) close(ev_fds[i]);
    }
    if (nlfd >= 0) close(nlfd);
    aod_ino_close(&iwatch);
    /* Always guarantee AOD=OFF & BRI=0 on teardown */
    (void)smart_aod_force_off(&ctx, true);
    smart_aod_destroy(&ctx);
    write_metrics_file(metrics_out, loop_iters, proc_cpu_ms() - cpu0_ms);
    return 0;
}
