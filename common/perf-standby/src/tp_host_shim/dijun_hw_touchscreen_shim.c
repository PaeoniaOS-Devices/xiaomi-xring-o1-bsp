/* SPDX-License-Identifier: Apache-2.0
 * dijun_hw_touchscreen_shim.c - Option A 27-slot libhw_touchscreen.default.so Shim
 *
 * Replaces stock Huawei libhw_touchscreen.default.so for dijun (XRING O1 / Synaptics TCM2)
 * without touching chip_prod_b:/etc/init/hdf_devhost/tp_host.cfg (uid=5000, gid=[5000]) or
 * /dev/xiaomi-touch ownership (0660 system:system).
 *
 * Binary ABI verified against vendor_b:/lib64/libtp_interfaces_service_1.1.z.so &
 * stock libhw_touchscreen.default.so (PLAN-CARD-MOD09 rev2 §4.1.1):
 *   - SONAME: libhw_touchscreen.default.so
 *   - DT_NEEDED: libc.so ONLY (zero libthpinterface.so, zero libhilog.so)
 *   - touchscreen_open(struct touchscreen_device **dev) allocates 0xd8 (216 B) = 27 non-NULL slots
 *   - Slot  0 (+0x00): ts_get_panel_number(void) -> 1
 *   - Slot 13 (+0x68): ts_set_feature_config(int feature, const char *config)
 *       * feature  6 (TP_FEATURE_TAP):     "0" | "1"
 *       * feature  9 (TP_EVENT_REPORT):    "<mode> <x> <y> <w> <h>" (non-neg base-10)
 *       * feature 11 (TP_FEATURE_SUSPEND): "1" | "2"
 *       * feature 14 (foreground app):     "<pkg>[#<type>#<flag>]"
 *       * all other features:              -EOPNOTSUPP (Fail-Closed)
 *   - Slot 22 (+0xb0): ts_set_aft_orientation(int orientation) (0..3)
 *   - Slot 24 (+0xc0): internal close(struct touchscreen_device *dev) -> free(dev); return 0;
 *   - All remaining 22 private/factory/stylus/APTouch slots: Fail-Closed -EOPNOTSUPP
 *
 * Security & Runtime Contracts:
 *   - Atomic tmp + renameat write to /data/vendor/tp_host/tp_feature.state
 *   - Component-by-component openat(..., O_DIRECTORY | O_NOFOLLOW) parent traversal
 *   - Rejects relative paths, trailing slash, double slash (//), . and .. segments, symlinks,
 *     non-regular target files, control chars / newline injection
 *   - ZERO fchmod / fchmodat / chmod / chown / fchown calls (seccomp & policy compliant)
 *   - ZERO __emutls, ZERO abort(), ZERO assert(), ZERO exit(), TSan-clean under g_shim_mu
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define HWTS_DEFAULT_STATE_PATH "/data/vendor/tp_host/tp_feature.state"
#define HWTS_ENV_STATE_PATH     "DIJUN_TP_HOST_STATE_PATH"
#define HWTS_MAX_CONFIG_LEN     300U
#define HWTS_MAX_PATH_LEN       512U
#define HWTS_MAX_PKG_LEN        127U
#define HWTS_TMP_RETRY_MAX      16U

#define HWTS_FEATURE_TAP        6
#define HWTS_FEATURE_RECT       9
#define HWTS_FEATURE_SUSPEND    11
#define HWTS_FEATURE_FG_APP     14

#define HWTS_EXPORT __attribute__((visibility("default")))

struct touchscreen_device {
    int (*get_panel_number)(void);                                               /* +0x00 (slot  0) */
    int (*set_glove_mode)(int enable);                                           /* +0x08 (slot  1) */
    int (*set_cover_mode)(int enable);                                           /* +0x10 (slot  2) */
    int (*set_cover_window_size)(int x0, int y0, int x1, int y1);                /* +0x18 (slot  3) */
    int (*set_roi_enable)(int enable);                                           /* +0x20 (slot  4) */
    int (*get_roi_enable_status)(void);                                          /* +0x28 (slot  5) */
    int (*get_roi_data)(int *buf, int len);                                      /* +0x30 (slot  6) */
    int (*get_chip_info)(char *buf, int len);                                    /* +0x38 (slot  7) */
    int (*set_easy_weakup_gesture)(int mode);                                    /* +0x40 (slot  8) */
    int (*set_easy_weakup_gesture_report_enable)(int enable);                    /* +0x48 (slot  9) */
    int (*get_easy_weakup_guesture_data)(char *buf, int len);                    /* +0x50 (slot 10) */
    int (*set_doze_mode)(int mode);                                              /* +0x58 (slot 11) */
    int (*get_diff_data_frame)(void *buf, int len);                              /* +0x60 (slot 12) */
    int (*set_feature_config)(int feature, const char *config);                  /* +0x68 (slot 13) */
    int (*capacitance_mmi_test)(void *a, void *b);                               /* +0x70 (slot 14) */
    int (*capacitance_running_test)(void *a, void *b);                           /* +0x78 (slot 15) */
    int (*calibration_test)(void *a, void *b);                                   /* +0x80 (slot 16) */
    int (*snr_test)(void *a, void *b);                                           /* +0x88 (slot 17) */
    int (*get_event_data)(void *a, void *b);                                     /* +0x90 (slot 18) */
    int (*get_callback_event)(void *a, void *b);                                 /* +0x98 (slot 19) */
    int (*run_command)(const char *a, const char *b, char *c, int d);            /* +0xa0 (slot 20) */
    int (*set_aft_enable)(int enable);                                           /* +0xa8 (slot 21) */
    int (*set_aft_orientation)(int orientation);                                 /* +0xb0 (slot 22) */
    int (*set_aft_config)(const char *cfg);                                      /* +0xb8 (slot 23) */
    int (*close)(struct touchscreen_device *dev);                                /* +0xc0 (slot 24) */
    int (*excute_aptouch_command)(int cmd, const char *in, char *out, int len);  /* +0xc8 (slot 25) */
    int (*get_touch_pos)(void *a, void *b);                                      /* +0xd0 (slot 26) */
};

_Static_assert(sizeof(struct touchscreen_device) == 0xd8U,
               "touchscreen_device size must equal 0xd8 (216 B, 27 slots)");
_Static_assert(offsetof(struct touchscreen_device, get_panel_number) == 0x00U,
               "slot 0 offset mismatch");
_Static_assert(offsetof(struct touchscreen_device, set_feature_config) == 0x68U,
               "slot 13 offset mismatch");
_Static_assert(offsetof(struct touchscreen_device, set_aft_orientation) == 0xb0U,
               "slot 22 offset mismatch");
_Static_assert(offsetof(struct touchscreen_device, close) == 0xc0U,
               "slot 24 offset mismatch");
_Static_assert(offsetof(struct touchscreen_device, get_touch_pos) == 0xd0U,
               "slot 26 offset mismatch");

typedef struct {
    uint64_t seq;
    uint8_t  has_tap;
    uint8_t  tap;
    uint8_t  has_rect;
    char     rect[64];
    uint8_t  has_tp_power;
    uint8_t  tp_power;
    uint8_t  has_fg_pkg;
    char     fg_pkg[HWTS_MAX_PKG_LEN + 1U];
    uint8_t  has_orientation;
    uint8_t  orientation;
} hwts_state_t;

static pthread_mutex_t g_shim_mu = PTHREAD_MUTEX_INITIALIZER;
static hwts_state_t g_state;
static unsigned long long g_tmp_nonce = 1ULL;

static uint64_t hwts_mono_ms_now(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static const char *hwts_resolve_state_path(void)
{
#ifdef DIJUN_HOST_TEST
    const char *envp = getenv(HWTS_ENV_STATE_PATH);
    if (envp != NULL) {
        return envp;
    }
#endif
    return HWTS_DEFAULT_STATE_PATH;
}

/* Strictly validate canonical absolute path & walk every parent directory with
 * O_DIRECTORY | O_NOFOLLOW. Rejects trailing slash, double slash (//), /./, /../,
 * trailing /. or /.., control bytes, relative paths, and any symlink component. */
static int hwts_open_parent_nofollow(const char *path, char *base_out, size_t base_cap)
{
    if (!path || !base_out || base_cap < 2U) return -EINVAL;
    size_t len = strnlen(path, HWTS_MAX_PATH_LEN);
    if (len < 2U || len >= HWTS_MAX_PATH_LEN) return -EINVAL;
    if (path[0] != '/') return -EINVAL;
    if (path[len - 1U] == '/') return -EINVAL;

    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20U || c == 0x7FU) return -EINVAL;
    }

    int dfd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return errno ? -errno : -EIO;

    size_t seg_count = 0U;
    size_t pos = 1U;
    while (pos < len) {
        const char *sl = (const char *)memchr(path + pos, '/', len - pos);
        size_t slen = sl ? (size_t)(sl - (path + pos)) : (len - pos);
        if (slen == 0U) {
            close(dfd);
            return -EINVAL; /* double slash // */
        }
        if (slen > 255U) {
            close(dfd);
            return -ENAMETOOLONG;
        }
        if ((slen == 1U && path[pos] == '.') ||
            (slen == 2U && path[pos] == '.' && path[pos + 1U] == '.')) {
            close(dfd);
            return -EINVAL; /* . or .. segment */
        }
        seg_count++;

        if (!sl) {
            if (seg_count < 2U) {
                close(dfd);
                return -EINVAL; /* refuse writing directly under / */
            }
            if (slen >= base_cap) {
                close(dfd);
                return -ENAMETOOLONG;
            }
            memcpy(base_out, path + pos, slen);
            base_out[slen] = '\0';
            return dfd;
        }

        char seg[256];
        memcpy(seg, path + pos, slen);
        seg[slen] = '\0';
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
        pos += slen + 1U;
    }

    close(dfd);
    return -EINVAL;
}

static int hwts_check_target_not_symlink(int dfd, const char *base)
{
    struct stat st;
    if (fstatat(dfd, base, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(st.st_mode)) return -ELOOP;
        if (!S_ISREG(st.st_mode)) return -EINVAL;
        return 0;
    }
    if (errno == ENOENT) return 0;
    return errno ? -errno : -EIO;
}

static int hwts_write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return errno ? -errno : -EIO;
        }
        if (w == 0) return -EIO;
        off += (size_t)w;
    }
    return 0;
}

/* Format & atomically persist snapshot via unique O_CREAT|O_EXCL|O_NOFOLLOW tmp + renameat.
 * Strictly zero fchmod/fchmodat/chmod/chown calls; file permissions come from openat mode 0644
 * combined with process umask and setgid directory (2770 tp_host system). */
static int hwts_persist_locked(const hwts_state_t *st)
{
    const char *path = hwts_resolve_state_path();
    char base[256];
    int dfd = hwts_open_parent_nofollow(path, base, sizeof(base));
    if (dfd < 0) return dfd;

    int chk = hwts_check_target_not_symlink(dfd, base);
    if (chk != 0) {
        close(dfd);
        return chk;
    }

    char body[640];
    size_t off = 0U;
    int n = snprintf(body + off, sizeof(body) - off, "seq=%llu\n",
                     (unsigned long long)st->seq);
    if (n <= 0 || (size_t)n >= sizeof(body) - off) {
        close(dfd);
        return -EMSGSIZE;
    }
    off += (size_t)n;

    if (st->has_tap) {
        n = snprintf(body + off, sizeof(body) - off, "tap=%u\n", (unsigned)st->tap);
        if (n <= 0 || (size_t)n >= sizeof(body) - off) { close(dfd); return -EMSGSIZE; }
        off += (size_t)n;
    }
    if (st->has_rect) {
        n = snprintf(body + off, sizeof(body) - off, "rect=%s\n", st->rect);
        if (n <= 0 || (size_t)n >= sizeof(body) - off) { close(dfd); return -EMSGSIZE; }
        off += (size_t)n;
    }
    if (st->has_tp_power) {
        n = snprintf(body + off, sizeof(body) - off, "tp_power=%u\n", (unsigned)st->tp_power);
        if (n <= 0 || (size_t)n >= sizeof(body) - off) { close(dfd); return -EMSGSIZE; }
        off += (size_t)n;
    }
    if (st->has_fg_pkg) {
        n = snprintf(body + off, sizeof(body) - off, "fg_pkg=%s\n", st->fg_pkg);
        if (n <= 0 || (size_t)n >= sizeof(body) - off) { close(dfd); return -EMSGSIZE; }
        off += (size_t)n;
    }
    if (st->has_orientation) {
        n = snprintf(body + off, sizeof(body) - off, "orientation=%u\n",
                     (unsigned)st->orientation);
        if (n <= 0 || (size_t)n >= sizeof(body) - off) { close(dfd); return -EMSGSIZE; }
        off += (size_t)n;
    }
    n = snprintf(body + off, sizeof(body) - off, "mono_ms=%llu\n",
                 (unsigned long long)hwts_mono_ms_now());
    if (n <= 0 || (size_t)n >= sizeof(body) - off) {
        close(dfd);
        return -EMSGSIZE;
    }
    off += (size_t)n;

    char tmp_name[128];
    int tfd = -1;
    int last_err = -EIO;
    unsigned int pid_u = (unsigned int)getpid();
    struct timespec mix_ts;
    memset(&mix_ts, 0, sizeof(mix_ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &mix_ts);
    unsigned long long time_mix =
        (((unsigned long long)mix_ts.tv_sec) << 20) ^ (unsigned long long)mix_ts.tv_nsec;
    for (unsigned int attempt = 0U; attempt < HWTS_TMP_RETRY_MAX; ++attempt) {
        unsigned long long nonce = __atomic_fetch_add(&g_tmp_nonce, 1ULL, __ATOMIC_RELAXED);
        int tn = snprintf(tmp_name, sizeof(tmp_name), ".tp_feat.%u.%llx.%llu.%u.tmp",
                          pid_u, time_mix, nonce, attempt);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
            close(dfd);
            return -ENAMETOOLONG;
        }
        tfd = openat(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (tfd >= 0) break;
        if (errno == EEXIST) {
            last_err = -EEXIST;
            continue;
        }
        last_err = errno ? -errno : -EIO;
        close(dfd);
        return last_err;
    }
    if (tfd < 0) {
        close(dfd);
        return last_err;
    }

    int wrc = hwts_write_all(tfd, body, off);
    int crc = close(tfd);
    int close_err = (crc != 0) ? (errno ? -errno : -EIO) : 0;
    if (wrc != 0 || close_err != 0) {
        (void)unlinkat(dfd, tmp_name, 0);
        close(dfd);
        return (wrc != 0) ? wrc : close_err;
    }

    /* Re-verify destination is not a symlink right before atomic swap */
    chk = hwts_check_target_not_symlink(dfd, base);
    if (chk != 0) {
        (void)unlinkat(dfd, tmp_name, 0);
        close(dfd);
        return chk;
    }

    if (renameat(dfd, tmp_name, dfd, base) != 0) {
        int saved = errno;
        (void)unlinkat(dfd, tmp_name, 0);
        close(dfd);
        return saved ? -saved : -EIO;
    }

    close(dfd);
    return 0;
}

static int hwts_parse_rect(const char *cfg, size_t len, char *out, size_t out_cap)
{
    uint32_t vals[5];
    size_t i = 0U;
    for (int f = 0; f < 5; ++f) {
        if (f > 0) {
            if (i >= len || cfg[i] != ' ') return -EINVAL;
            i++;
        }
        size_t start = i;
        uint64_t acc = 0ULL;
        while (i < len && cfg[i] >= '0' && cfg[i] <= '9') {
            acc = acc * 10ULL + (uint64_t)(cfg[i] - '0');
            if (acc > 65535ULL) return -EINVAL;
            i++;
        }
        if (i == start) return -EINVAL;
        if (f == 0 && acc > 15ULL) return -EINVAL;
        vals[f] = (uint32_t)acc;
    }
    if (i != len) return -EINVAL;
    int n = snprintf(out, out_cap, "%u %u %u %u %u",
                     vals[0], vals[1], vals[2], vals[3], vals[4]);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -EINVAL;
}

static int hwts_parse_fg_pkg(const char *cfg, size_t len, char *out, size_t out_cap)
{
    if (!cfg || len == 0U || !out || out_cap < 2U) return -EINVAL;
    const char *hash = (const char *)memchr(cfg, '#', len);
    size_t plen = hash ? (size_t)(hash - cfg) : len;
    if (plen == 0U || plen > HWTS_MAX_PKG_LEN || plen >= out_cap) return -EINVAL;

    for (size_t i = 0U; i < plen; ++i) {
        unsigned char c = (unsigned char)cfg[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':';
        if (!ok) return -EINVAL;
        if (c == '.' && i + 1U < plen && cfg[i + 1U] == '.') return -EINVAL;
    }
    if (hash) {
        for (size_t i = plen; i < len; ++i) {
            unsigned char c = (unsigned char)cfg[i];
            int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                     (c >= '0' && c <= '9') || c == '#' || c == '.' ||
                     c == '_' || c == '-' || c == '+' || c == ':';
            if (!ok) return -EINVAL;
        }
    }
    memcpy(out, cfg, plen);
    out[plen] = '\0';
    return 0;
}

/* Slot 0 (+0x00): single primary panel on dijun */
HWTS_EXPORT int ts_get_panel_number(void)
{
    return 1;
}

/* Slot 13 (+0x68): SceneBoard / tp_host feature config relay */
HWTS_EXPORT int ts_set_feature_config(int feature, const char *config)
{
    if (!config) return -EINVAL;
    size_t len = strnlen(config, HWTS_MAX_CONFIG_LEN);
    if (len >= HWTS_MAX_CONFIG_LEN) return -EINVAL;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)config[i];
        if (c < 0x20U || c == 0x7FU) return -EINVAL;
    }

    hwts_state_t next;
    pthread_mutex_lock(&g_shim_mu);
    next = g_state;

    int rc = 0;
    switch (feature) {
    case HWTS_FEATURE_TAP:
        if (len != 1U || (config[0] != '0' && config[0] != '1')) {
            rc = -EINVAL;
        } else {
            next.has_tap = 1U;
            next.tap = (uint8_t)(config[0] - '0');
        }
        break;
    case HWTS_FEATURE_RECT: {
        char rect_buf[64];
        rc = hwts_parse_rect(config, len, rect_buf, sizeof(rect_buf));
        if (rc == 0) {
            next.has_rect = 1U;
            memcpy(next.rect, rect_buf, sizeof(next.rect));
        }
        break;
    }
    case HWTS_FEATURE_SUSPEND:
        if (len != 1U || (config[0] != '1' && config[0] != '2')) {
            rc = -EINVAL;
        } else {
            next.has_tp_power = 1U;
            next.tp_power = (uint8_t)(config[0] - '0');
        }
        break;
    case HWTS_FEATURE_FG_APP: {
        char pkg_buf[HWTS_MAX_PKG_LEN + 1U];
        rc = hwts_parse_fg_pkg(config, len, pkg_buf, sizeof(pkg_buf));
        if (rc == 0) {
            next.has_fg_pkg = 1U;
            memcpy(next.fg_pkg, pkg_buf, sizeof(next.fg_pkg));
        }
        break;
    }
    default:
        /* Fail-Closed on unsupported Huawei private features */
        rc = -EOPNOTSUPP;
        break;
    }

    if (rc == 0) {
        next.seq = g_state.seq + 1ULL;
        rc = hwts_persist_locked(&next);
        if (rc == 0) {
            g_state = next;
        }
        /* On write failure, g_state stays rolled back to last persisted snapshot */
    }
    pthread_mutex_unlock(&g_shim_mu);
    return rc;
}

/* Slot 22 (+0xb0): panel orientation (0..3 -> DATA_MODE_8 via single writer) */
HWTS_EXPORT int ts_set_aft_orientation(int orientation)
{
    if (orientation < 0 || orientation > 3) return -EINVAL;
    pthread_mutex_lock(&g_shim_mu);
    hwts_state_t next = g_state;
    next.has_orientation = 1U;
    next.orientation = (uint8_t)orientation;
    next.seq = g_state.seq + 1ULL;
    int rc = hwts_persist_locked(&next);
    if (rc == 0) {
        g_state = next;
    }
    pthread_mutex_unlock(&g_shim_mu);
    return rc;
}

/* Slot 24 (+0xc0): internal close matching stock libhw_touchscreen.default.so @ 0x91e4 */
static int hwts_close(struct touchscreen_device *dev)
{
    if (dev) {
        free(dev);
    }
    return 0;
}

/* Fail-Closed stubs for all 22 unsupported Huawei private/factory/APTouch slots.
 * Typed per slot to keep AArch64 C ABI & BTI-c landing pads exact (zero NULL slots). */
static int hwts_unsup_v(void) { return -EOPNOTSUPP; }
static int hwts_unsup_i(int a) { (void)a; return -EOPNOTSUPP; }
static int hwts_unsup_iiii(int a, int b, int c, int d)
{
    (void)a; (void)b; (void)c; (void)d;
    return -EOPNOTSUPP;
}
static int hwts_unsup_pi(int *a, int b) { (void)a; (void)b; return -EOPNOTSUPP; }
static int hwts_unsup_ci(char *a, int b) { (void)a; (void)b; return -EOPNOTSUPP; }
static int hwts_unsup_vi(void *a, int b) { (void)a; (void)b; return -EOPNOTSUPP; }
static int hwts_unsup_vv(void *a, void *b) { (void)a; (void)b; return -EOPNOTSUPP; }
static int hwts_unsup_s(const char *a) { (void)a; return -EOPNOTSUPP; }
static int hwts_unsup_runcmd(const char *a, const char *b, char *c, int d)
{
    (void)a; (void)b; (void)c; (void)d;
    return -EOPNOTSUPP;
}
static int hwts_unsup_aptouch(int a, const char *b, char *c, int d)
{
    (void)a; (void)b; (void)c; (void)d;
    return -EOPNOTSUPP;
}

/* Sole dynamic UND entry imported by libtp_interfaces_service_1.1.z.so */
HWTS_EXPORT int touchscreen_open(struct touchscreen_device **dev)
{
    if (!dev) return -EINVAL;
    *dev = NULL;

    struct touchscreen_device *d =
        (struct touchscreen_device *)calloc(1U, sizeof(*d));
    if (!d) return -ENOMEM;

    d->get_panel_number                      = ts_get_panel_number;    /* slot  0 (+0x00) */
    d->set_glove_mode                        = hwts_unsup_i;           /* slot  1 (+0x08) */
    d->set_cover_mode                        = hwts_unsup_i;           /* slot  2 (+0x10) */
    d->set_cover_window_size                 = hwts_unsup_iiii;        /* slot  3 (+0x18) */
    d->set_roi_enable                        = hwts_unsup_i;           /* slot  4 (+0x20) */
    d->get_roi_enable_status                 = hwts_unsup_v;           /* slot  5 (+0x28) */
    d->get_roi_data                          = hwts_unsup_pi;          /* slot  6 (+0x30) */
    d->get_chip_info                         = hwts_unsup_ci;          /* slot  7 (+0x38) */
    d->set_easy_weakup_gesture               = hwts_unsup_i;           /* slot  8 (+0x40) */
    d->set_easy_weakup_gesture_report_enable = hwts_unsup_i;           /* slot  9 (+0x48) */
    d->get_easy_weakup_guesture_data         = hwts_unsup_ci;          /* slot 10 (+0x50) */
    d->set_doze_mode                         = hwts_unsup_i;           /* slot 11 (+0x58) */
    d->get_diff_data_frame                   = hwts_unsup_vi;          /* slot 12 (+0x60) */
    d->set_feature_config                    = ts_set_feature_config;  /* slot 13 (+0x68) */
    d->capacitance_mmi_test                  = hwts_unsup_vv;          /* slot 14 (+0x70) */
    d->capacitance_running_test              = hwts_unsup_vv;          /* slot 15 (+0x78) */
    d->calibration_test                      = hwts_unsup_vv;          /* slot 16 (+0x80) */
    d->snr_test                              = hwts_unsup_vv;          /* slot 17 (+0x88) */
    d->get_event_data                        = hwts_unsup_vv;          /* slot 18 (+0x90) */
    d->get_callback_event                    = hwts_unsup_vv;          /* slot 19 (+0x98) */
    d->run_command                           = hwts_unsup_runcmd;      /* slot 20 (+0xa0) */
    d->set_aft_enable                        = hwts_unsup_i;           /* slot 21 (+0xa8) */
    d->set_aft_orientation                   = ts_set_aft_orientation; /* slot 22 (+0xb0) */
    d->set_aft_config                        = hwts_unsup_s;           /* slot 23 (+0xb8) */
    d->close                                 = hwts_close;             /* slot 24 (+0xc0) */
    d->excute_aptouch_command                = hwts_unsup_aptouch;     /* slot 25 (+0xc8) */
    d->get_touch_pos                         = hwts_unsup_vv;          /* slot 26 (+0xd0) */

    *dev = d;
    return 0;
}

#ifdef DIJUN_HOST_TEST
HWTS_EXPORT void dijun_hwts_reset_state_for_test(void)
{
    pthread_mutex_lock(&g_shim_mu);
    memset(&g_state, 0, sizeof(g_state));
    pthread_mutex_unlock(&g_shim_mu);
}
#endif
