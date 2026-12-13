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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/netlink.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SMART_AOD_MAX_EV_FDS        32
#define SMART_AOD_STATE_MAX_LINE    256U
#define SMART_AOD_MAX_LUX_VAL       100000.0f

_Static_assert(sizeof(struct dijun_aod_ipc_msg) == 32U,
               "dijun_smart_aod_daemon requires 32-byte dijun_aod_ipc_msg ABI");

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
            strcmp(name, "aod.conf") == 0);
}

static bool is_aod_sensor_filename(const char *name)
{
    if (!name || !name[0]) return false;
    return (strcmp(name, "sensor_als_prox.state") == 0);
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
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

static bool aod_parse_sensor_state_buf(const char *buf, size_t len,
                                       uint8_t *prox_io, float *lux_io,
                                       uint8_t *screen_on_io)
{
    if (!buf || len == 0U || len > 2048U) return false;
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

/* AOD-BUG-05 & #09 WS-B: Sample ALS (ambient_lux) & Proximity (prox_near)
 * from IIO / sysfs or <vendor_dir>/sensor_als_prox.state (strict O_NOFOLLOW + ASCII parser). */
static void refresh_als_and_proximity(smart_aod_ctx_t *ctx)
{
    if (!ctx) return;
    pthread_mutex_lock(&ctx->mu);
    float lux = ctx->ambient_lux;
    uint8_t prox = ctx->prox_near;
    char vdir_copy[256];
    char sroot_copy[256];
    memcpy(vdir_copy, ctx->vendor_dir, sizeof(vdir_copy));
    memcpy(sroot_copy, ctx->sysfs_root, sizeof(sroot_copy));
    pthread_mutex_unlock(&ctx->mu);

    uint8_t screen_on = 0U;
    bool got_lux = false;
    bool got_prox = false;
    char p[384], buf[2048];
    const char *sroot = (sroot_copy[0] && strcmp(sroot_copy, "/") != 0) ? sroot_copy : "";

    /* 1. Check current hardware backlight (> 327 and not in DOZE means normal screen ON) */
    bool in_doze = false;
    snprintf(p, sizeof(p), "%s/sys/class/mi_display/disp-DSI-0/doze_brightness", sroot);
    if (read_small_text_daemon(p, buf, sizeof(buf)) > 0) {
        long dv = strtol(buf, NULL, 10);
        if (dv == 1L || dv == 2L) in_doze = true;
    }
    if (!in_doze) {
        snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/actual_brightness", sroot);
        if (read_small_text_daemon(p, buf, sizeof(buf)) > 0 ||
            (snprintf(p, sizeof(p), "%s/sys/class/backlight/panel0-backlight/brightness", sroot) > 0 &&
             read_small_text_daemon(p, buf, sizeof(buf)) > 0)) {
            unsigned long bv = strtoul(buf, NULL, 10);
            if (bv > DIJUN_SMART_AOD_MAX_HW_BL) {
                screen_on = 1U;
            }
        }
    }

    /* 2. Scan IIO devices for illuminance (ALS) and proximity */
    snprintf(p, sizeof(p), "%s/sys/bus/iio/devices", sroot);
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

    /* 3. Fallback sysfs proximity class & SensorHub atomic state bridge file */
    if (!got_prox) {
        snprintf(p, sizeof(p), "%s/sys/class/sensors/proximity_sensor/state", sroot);
        if (read_small_text_daemon(p, buf, sizeof(buf)) > 0) {
            prox = (strtol(buf, NULL, 10) > 0L) ? 1U : 0U;
            got_prox = true;
        }
    }
    if (vdir_copy[0]) {
        snprintf(p, sizeof(p), "%s/sensor_als_prox.state", vdir_copy);
        size_t slen = 0U;
        if (aod_read_reg_file_safe(p, buf, sizeof(buf), &slen) == 0 && slen > 0U) {
            (void)aod_parse_sensor_state_buf(buf, slen, &prox, &lux, &screen_on);
        }
    }

    smart_aod_update_env(ctx, prox, lux, screen_on);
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
    (IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR | IN_DONT_FOLLOW)
#define AOD_PARENT_WATCH_MASK \
    (IN_CREATE | IN_MOVED_TO | IN_ONLYDIR | IN_DONT_FOLLOW)

static void aod_ino_attach(aod_ino_watch_t *iw, unsigned int *flags_out)
{
    if (!iw || iw->fd < 0) return;
    if (iw->wd_vendor < 0 && iw->vendor_dir[0]) {
        int wd = inotify_add_watch(iw->fd, iw->vendor_dir, AOD_DIR_WATCH_MASK);
        if (wd >= 0) {
            iw->wd_vendor = wd;
            if (flags_out) *flags_out |= 3U;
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
                flags |= 3U;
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
                if (ename && (ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO | IN_DELETE)) != 0U) {
                    if (is_aod_policy_filename(ename)) {
                        flags |= 1U;
                    } else if ((ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO)) != 0U &&
                               is_aod_sensor_filename(ename)) {
                        flags |= 2U;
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

static bool aod_is_strict_event_node_name(const char *name)
{
    if (!name || strncmp(name, "event", 5) != 0) return false;
    if (name[5] < '0' || name[5] > '9') return false;
    for (size_t i = 6U; name[i] != '\0'; ++i) {
        if (name[i] < '0' || name[i] > '9') return false;
    }
    return true;
}

/* Scan in_dir for input/event* (max 32 fds), deduplicated strictly by (st_dev, st_ino). */
static int aod_rescan_input_evdevs(const char *in_dir,
                                   int ev_fds[SMART_AOD_MAX_EV_FDS],
                                   dev_t ev_devs[SMART_AOD_MAX_EV_FDS],
                                   ino_t ev_inos[SMART_AOD_MAX_EV_FDS],
                                   int *ev_cnt_io)
{
    int added = 0;
    if (!in_dir || !ev_cnt_io) return 0;
    DIR *d = opendir(in_dir);
    if (d) {
        int idfd = dirfd(d);
        struct dirent *de = NULL;
        while (idfd >= 0 && (de = readdir(d)) != NULL) {
            if (!aod_is_strict_event_node_name(de->d_name)) continue;

            struct stat lst;
            if (fstatat(idfd, de->d_name, &lst, AT_SYMLINK_NOFOLLOW) != 0) continue;
            if (!S_ISCHR(lst.st_mode) && !S_ISFIFO(lst.st_mode)) continue;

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
                if (fstat(fd, &fst) == 0 && (S_ISCHR(fst.st_mode) || S_ISFIFO(fst.st_mode))) {
                    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
                        if (ev_fds[i] >= 0 && ev_devs[i] == fst.st_dev && ev_inos[i] == fst.st_ino) {
                            dup_after = true;
                            break;
                        }
                    }
                    if (!dup_after) {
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
    int fd = open(p, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        ssize_t n = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
                        ? read(fd, buf, sizeof(buf) - 1U) : -1;
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            unsigned long v = strtoul(buf, NULL, 10);
            if (v <= 100UL) cap = (uint32_t)v;
        }
    }
    smart_aod_update_metadata(ctx, (uint32_t)lt.tm_hour, (uint32_t)lt.tm_min, cap, 0U);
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
            return 0;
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
    for (int i = 0; i < SMART_AOD_MAX_EV_FDS; ++i) {
        ev_fds[i] = -1;
        ev_devs[i] = 0;
        ev_inos[i] = 0;
    }
    int ev_cnt = 0;
    char in_dir[320];
    if (input_dir_opt && input_dir_opt[0]) {
        snprintf(in_dir, sizeof(in_dir), "%s", input_dir_opt);
    } else if (ctx.sysfs_root[0] && strcmp(ctx.sysfs_root, "/") != 0) {
        snprintf(in_dir, sizeof(in_dir), "%s/dev/input", ctx.sysfs_root);
    } else {
        snprintf(in_dir, sizeof(in_dir), "/dev/input");
    }
    (void)aod_rescan_input_evdevs(in_dir, ev_fds, ev_devs, ev_inos, &ev_cnt);
    bool prev_locked_off = false;
    bool pending_input_rescan = false;

    while (!g_stop) {
        loop_iters++;
        uint64_t now = mono_ms();
        int timeout_ms = smart_aod_tick(&ctx, now);

        pthread_mutex_lock(&ctx.mu);
        bool aod_locked_off = (ctx.policy.force_aod_off != 0U || ctx.policy.aod_enabled == 0U);
        pthread_mutex_unlock(&ctx.mu);

        if (!aod_locked_off && (prev_locked_off || pending_input_rescan)) {
            (void)aod_rescan_input_evdevs(in_dir, ev_fds, ev_devs, ev_inos, &ev_cnt);
            if (prev_locked_off) {
                refresh_als_and_proximity(&ctx);
            }
            pending_input_rescan = false;
        }
        prev_locked_off = aod_locked_off;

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
        /* When force_aod_off=1 or aod_enabled=0, do NOT even wake on touch input noise! */
        if (!aod_locked_off) {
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
                    (void)smart_aod_reload_policy(&ctx);
                    pthread_mutex_lock(&ctx.mu);
                    aod_locked_off = (ctx.policy.force_aod_off != 0U || ctx.policy.aod_enabled == 0U);
                    pthread_mutex_unlock(&ctx.mu);
                    meaningful_wake = true;
                }
                if ((ino_flags & 2U) != 0U && !aod_locked_off) {
                    refresh_als_and_proximity(&ctx);
                    meaningful_wake = true;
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
                    if (!aod_locked_off) {
                        if (aod_rescan_input_evdevs(in_dir, ev_fds, ev_devs, ev_inos, &ev_cnt) > 0) {
                            meaningful_wake = true;
                        }
                    } else {
                        pending_input_rescan = true;
                    }
                }
                if (env_dirty && !aod_locked_off) {
                    refresh_als_and_proximity(&ctx);
                    meaningful_wake = true;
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
                        meaningful_wake = true;
                        break;
                    }
                    if (n < (ssize_t)sizeof(struct input_event)) break;
                    size_t cnt = (size_t)n / sizeof(struct input_event);
                    for (size_t k = 0; k < cnt; ++k) {
                        if (ev[k].type == EV_KEY && ev[k].value == 1 &&
                            ev[k].code == DIJUN_SMART_AOD_KEY_SINGLE_TAP) {
                            refresh_clock_and_battery(&ctx);
                            refresh_als_and_proximity(&ctx);
                            (void)smart_aod_trigger(&ctx, SMART_AOD_TRIG_SINGLE_TAP, mono_ms());
                            meaningful_wake = true;
                        } else if (ev[k].type == EV_ABS &&
                                   (ev[k].code == ABS_DISTANCE || ev[k].code == ABS_MISC)) {
                            refresh_als_and_proximity(&ctx);
                            meaningful_wake = true;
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
