/* SPDX-License-Identifier: Apache-2.0
 * touch_aod_core.c - Screen-Off Single-Tap 5s 1Hz AOD, Double-Tap Wake/Sleep,
 * Pocket Guard & /dev/xiaomi-touch 90W/50W Fast-Charge Anti-Noise Implementation.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "touch_aod_core.h"
#include "../../../display-vdi/src/composer_vdi/dijun_aod_ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* Verify exact kernel struct size: 1 + 1 + 2 + 2 + (2 pad) + 256*4 == 1032 bytes */
typedef char check_xm_touch_pkt_size[(sizeof(xm_touch_common_data_t) == 1032U) ? 1 : -1];

#define TOUCH_STATE_MAX_LINE_LEN 256U
#define TOUCH_TP_MAX_LINE_LEN    384U

static const int8_t kOrbitShiftX[8] = {  0,  4,  8,  4,  0, -4, -8, -4 };
static const int8_t kOrbitShiftY[8] = { -8, -4,  0,  4,  8,  4,  0, -4 };

/* OS4 odm:/etc/touch/gameturbotool-control.json + flagship game baseline */
static const char *const kDefaultGamePackages[] = {
    "com.tencent.lolm",
    "com.tencent.tmgp.cf",
    "com.tencent.tmgp.sgame",
    "com.tencent.tmgp.sgamece",
    "com.tencent.tmgp.pubgmhd",
    "com.tencent.tmgp.cod",
    "com.tencent.tmgp.speedmobile",
    "com.tencent.tmgp.dfm",
    "com.miHoYo.Yuanshen",
    "com.miHoYo.hkrpg",
    "com.miHoYo.Nap",
    "com.kurogame.mingchao",
    "com.netease.party",
    "com.hypergryph.arknights",
    NULL
};

static uint64_t core_mono_ms_now(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    return (UINT64_MAX - a < b) ? UINT64_MAX : (a + b);
}

int touch_aod_rate_limiter_check(touch_rate_limiter_t *lim, uint64_t now_ms,
                                 uint64_t cooldown_ms, uint64_t window_ms,
                                 uint8_t max_in_window, uint64_t lockout_ms) {
    if (!lim) return TOUCH_RATE_DROP_FUSE_LOCKED;
    uint8_t cap = max_in_window;
    if (cap == 0U || cap > TOUCH_WAKEUP_RATE_MAX_IN_WINDOW) {
        cap = TOUCH_WAKEUP_RATE_MAX_IN_WINDOW;
    }

    /* Active protective fuse lockout (also holds Fail-Closed on backward clocks) */
    if (lim->lockout_until_ms > 0ULL) {
        if (now_ms < lim->lockout_until_ms) {
            lim->fuse_drops++;
            return TOUCH_RATE_DROP_FUSE_LOCKED;
        }
        lim->lockout_until_ms = 0ULL;
    }

    /* Minimum inter-event cooldown; non-monotonic timestamp is Fail-Closed rejected */
    if (lim->has_last) {
        if (now_ms < lim->last_ms || (now_ms - lim->last_ms) < cooldown_ms) {
            lim->debounce_drops++;
            return TOUCH_RATE_DROP_COOLDOWN;
        }
    }

    /* Prune timestamps strictly outside the sliding window [now_ms - window_ms + 1 .. now_ms] */
    uint8_t kept = 0U;
    uint8_t cur_cnt = (lim->window_count <= TOUCH_WAKEUP_RATE_MAX_IN_WINDOW)
                          ? lim->window_count
                          : TOUCH_WAKEUP_RATE_MAX_IN_WINDOW;
    for (uint8_t i = 0U; i < cur_cnt; ++i) {
        uint64_t ts = lim->window_ts[i];
        if (now_ms < ts || (now_ms - ts) < window_ms) {
            lim->window_ts[kept++] = ts;
        }
    }
    lim->window_count = kept;

    if (kept >= cap) {
        lim->lockout_until_ms = sat_add_u64(now_ms, lockout_ms);
        lim->fuse_trips++;
        lim->fuse_drops++;
        return TOUCH_RATE_DROP_FUSE_TRIPPED;
    }

    lim->window_ts[lim->window_count++] = now_ms;
    lim->last_ms = now_ms;
    lim->has_last = 1U;
    return TOUCH_RATE_ALLOW;
}

int touch_aod_is_valid_report_rate(int32_t hz) {
    return (hz == 60 || hz == 68 || hz == 120 ||
            hz == 135 || hz == 240 || hz == 300) ? 1 : 0;
}

/* Locale-independent strict ASCII non-negative finite float parser.
 * Rejects NaN, Inf, negatives, hex floats, locale commas, and trailing garbage. */
static int parse_ascii_nonneg_float(const char *s, size_t len, float *out) {
    if (!s || !out || len == 0U) return -EINVAL;
    size_t i = 0U;
    while (i < len && (s[i] == ' ' || s[i] == '\t')) i++;
    size_t end = len;
    while (end > i && (s[end - 1U] == ' ' || s[end - 1U] == '\t')) end--;
    if (i >= end || (end - i) > 48U) return -EINVAL;

    /* Reject signs ('-' is negative; '+' disallowed for strict canonical floats) */
    if (s[i] == '-' || s[i] == '+') return -EINVAL;

    double int_part = 0.0;
    double frac_part = 0.0;
    double frac_scale = 0.1;
    int has_digit = 0;

    while (i < end && s[i] >= '0' && s[i] <= '9') {
        has_digit = 1;
        int d = s[i] - '0';
        if (int_part < 1e12) {
            int_part = int_part * 10.0 + (double)d;
        } else {
            return -ERANGE;
        }
        i++;
    }
    if (i < end && s[i] == '.') {
        i++;
        while (i < end && s[i] >= '0' && s[i] <= '9') {
            has_digit = 1;
            int d = s[i] - '0';
            if (frac_scale >= 1e-12) {
                frac_part += (double)d * frac_scale;
                frac_scale *= 0.1;
            }
            i++;
        }
    }
    if (!has_digit) return -EINVAL;

    int exp_val = 0;
    int exp_neg = 0;
    if (i < end && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        if (i < end && (s[i] == '+' || s[i] == '-')) {
            exp_neg = (s[i] == '-');
            i++;
        }
        int has_exp_digit = 0;
        while (i < end && s[i] >= '0' && s[i] <= '9') {
            has_exp_digit = 1;
            if (exp_val < 100) {
                exp_val = exp_val * 10 + (s[i] - '0');
            } else {
                return -ERANGE;
            }
            i++;
        }
        if (!has_exp_digit) return -EINVAL;
        if (exp_val > 38) return -ERANGE;
    }

    if (i != end) return -EINVAL;

    double val = int_part + frac_part;
    if (val > 0.0 && exp_val > 0) {
        for (int e = 0; e < exp_val; ++e) {
            val = exp_neg ? (val * 0.1) : (val * 10.0);
            if (!isfinite(val) || (!exp_neg && val > 1e7)) return -ERANGE;
        }
    }
    if (!isfinite(val) || val < 0.0 || val > 1e7) return -ERANGE;
    float fv = (float)val;
    if (!isfinite(fv) || fv < 0.0f) return -ERANGE;
    *out = fv;
    return 0;
}

static int parse_ascii_u64_strict(const char *s, size_t len, uint64_t *out) {
    if (!s || !out || len == 0U) return -EINVAL;
    size_t i = 0U;
    while (i < len && (s[i] == ' ' || s[i] == '\t')) i++;
    size_t end = len;
    while (end > i && (s[end - 1U] == ' ' || s[end - 1U] == '\t')) end--;
    if (i >= end || (end - i) > 20U) return -EINVAL;
    uint64_t acc = 0ULL;
    for (; i < end; ++i) {
        if (s[i] < '0' || s[i] > '9') return -EINVAL;
        uint64_t d = (uint64_t)(s[i] - '0');
        if (acc > (UINT64_MAX - d) / 10ULL) return -ERANGE;
        acc = acc * 10ULL + d;
    }
    *out = acc;
    return 0;
}

/* Validate strict canonical absolute path and open parent directory component-by-component
 * with O_DIRECTORY | O_NOFOLLOW so symlinks anywhere in the chain fail with -ELOOP. */
static int open_parent_dir_nofollow(const char *path, char *base_out, size_t base_cap) {
    if (!path || !base_out || base_cap < 2U) return -EINVAL;
    size_t len = strnlen(path, 512U);
    if (len < 2U || len >= 512U) return -EINVAL;
    if (path[0] != '/' || path[len - 1U] == '/') return -EINVAL;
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
        if (seg_len == 0U) {
            close(dfd);
            return -EINVAL; /* reject // */
        }
        if (seg_len > 255U) {
            close(dfd);
            return -ENAMETOOLONG;
        }
        if ((seg_len == 1U && path[pos] == '.') ||
            (seg_len == 2U && path[pos] == '.' && path[pos + 1U] == '.')) {
            close(dfd);
            return -EINVAL; /* reject . and .. segments */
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

int touch_aod_read_file_safe(const char *path, char *buf, size_t cap, size_t *out_len) {
    if (out_len) *out_len = 0U;
    if (!path || !buf || cap < 2U) return -EINVAL;
    buf[0] = '\0';

    char base[256];
    int dfd = open_parent_dir_nofollow(path, base, sizeof(base));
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

    if (total >= cap) {
        buf[0] = '\0';
        return -EFBIG;
    }
    if (total > 0U && memchr(buf, '\0', total) != NULL) {
        buf[0] = '\0';
        return -EINVAL;
    }
    buf[total] = '\0';
    if (out_len) *out_len = total;
    return 0;
}

static int read_small_file(const char *path, char *buf, size_t cap) {
    size_t n = 0U;
    if (touch_aod_read_file_safe(path, buf, cap, &n) != 0) return -1;
    return (n > 0U) ? (int)n : -1;
}

static int write_inplace_file(const char *path, const char *body) {
    if (!path || !path[0] || !body) return -1;
    char base[256];
    int dfd = open_parent_dir_nofollow(path, base, sizeof(base));
    if (dfd < 0) return -1;
    int fd = openat(dfd, base, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
    close(dfd);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    size_t len = strlen(body);
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, body + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            close(fd);
            return -2;
        }
        off += (size_t)w;
    }
    if (ftruncate(fd, (off_t)len) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int parse_kv_line_find(const char *txt, const char *key,
                              const char **val_out, size_t *vlen_out) {
    if (!txt || !key || !val_out || !vlen_out) return 0;
    size_t klen = strlen(key);
    const char *p = txt;
    int found = 0;
    while (*p) {
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        const char *ls = p;
        while (ls < eol && (*ls == ' ' || *ls == '\t')) ls++;
        if (ls < eol && *ls != '#' && (size_t)(eol - ls) > klen &&
            strncmp(ls, key, klen) == 0 && ls[klen] == '=') {
            const char *vs = ls + klen + 1U;
            const char *ve = eol;
            while (vs < ve && (*vs == ' ' || *vs == '\t')) vs++;
            while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
            *val_out = vs;
            *vlen_out = (size_t)(ve - vs);
            found = 1;
        }
        p = eol;
        while (*p == '\r' || *p == '\n') p++;
    }
    return found;
}

static uint32_t parse_u32_kv(const char *txt, const char *key, uint32_t def_v) {
    const char *vs = NULL;
    size_t vlen = 0U;
    if (!parse_kv_line_find(txt, key, &vs, &vlen)) return def_v;
    uint64_t v = 0ULL;
    if (parse_ascii_u64_strict(vs, vlen, &v) != 0) return def_v;
    return (v > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)v;
}

static float parse_float_kv(const char *txt, const char *key, float def_v) {
    const char *vs = NULL;
    size_t vlen = 0U;
    if (!parse_kv_line_find(txt, key, &vs, &vlen)) return def_v;
    float fv = def_v;
    if (parse_ascii_nonneg_float(vs, vlen, &fv) != 0) return def_v;
    return fv;
}

static void refresh_pocket_hysteresis(touch_aod_ctx_t *ctx) {
    if (!ctx) return;
    if (!ctx->policy.pocket_guard) {
        ctx->pocket_occluded_latched = 0U;
        return;
    }
    float enter_max = ctx->policy.pocket_lux_max;
    if (!isfinite(enter_max) || enter_max < 0.0f) {
        enter_max = AOD_DEFAULT_POCKET_LUX_MAX;
    }
    float exit_max = enter_max + AOD_POCKET_LUX_HYST_ADD;
    if (!ctx->pocket_occluded_latched) {
        if (ctx->prox_near != 0U && isfinite(ctx->ambient_lux) &&
            ctx->ambient_lux <= enter_max) {
            ctx->pocket_occluded_latched = 1U;
        }
    } else {
        if (ctx->prox_near == 0U ||
            (isfinite(ctx->ambient_lux) && ctx->ambient_lux > exit_max)) {
            ctx->pocket_occluded_latched = 0U;
        }
    }
}

int touch_aod_is_pocket_occluded(const touch_aod_ctx_t *ctx) {
    if (!ctx || !ctx->policy.pocket_guard) return 0;
    return ctx->pocket_occluded_latched ? 1 : 0;
}

static int send_touch_ipc_to(int sfd, const char *sock_path, const struct dijun_aod_ipc_msg *msg) {
    if (sfd < 0 || !sock_path || !sock_path[0] || !msg) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    size_t slen = strlen(sock_path);
    if (slen >= sizeof(sun.sun_path)) return -1;
    memcpy(sun.sun_path, sock_path, slen + 1U);
    ssize_t n = sendto(sfd, msg, sizeof(*msg), MSG_DONTWAIT | MSG_NOSIGNAL,
                       (const struct sockaddr *)&sun, (socklen_t)sizeof(sun));
    return (n == (ssize_t)sizeof(*msg)) ? 0 : -1;
}

static void send_composer_aod_cmd_ex(touch_aod_ctx_t *ctx, uint16_t cmd,
                                     uint8_t force_off_val, uint64_t now_ms) {
    struct dijun_aod_ipc_msg msg;
    memset(&msg, 0, sizeof(msg));
    msg.magic = DIJUN_AOD_IPC_MAGIC;
    msg.version = DIJUN_AOD_IPC_VERSION;
    msg.cmd = cmd;
    if (isfinite(ctx->ambient_lux) && ctx->ambient_lux > 0.0f) {
        msg.ambient_lux = (ctx->ambient_lux >= TOUCH_MAX_LUX_CLAMP)
                              ? (uint32_t)TOUCH_MAX_LUX_CLAMP
                              : (uint32_t)(ctx->ambient_lux + 0.5f);
    } else {
        msg.ambient_lux = 0U;
    }
    msg.prox_near = touch_aod_is_pocket_occluded(ctx) ? 1U : 0U;
    msg.force_off = force_off_val ? 1U : 0U;
    msg.battery_pct = 0xFFU;
    msg.charging = 0xFFU;
    msg.dwell_ms = ctx->policy.aod_duration_ms;
    msg.shift_step = ctx->aod_1hz_ticks;
    msg.timestamp_ns = now_ms * 1000000ULL;

    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sfd < 0) return;
    const char *env_sock = getenv(DIJUN_AOD_IPC_ENV_KEY);
    if (env_sock && env_sock[0]) {
        (void)send_touch_ipc_to(sfd, env_sock, &msg);
    }
    if (ctx->vendor_dir[0]) {
        char vpath[384];
        snprintf(vpath, sizeof(vpath), "%s/aod_ipc.sock", ctx->vendor_dir);
        if (!env_sock || strcmp(env_sock, vpath) != 0) {
            (void)send_touch_ipc_to(sfd, vpath, &msg);
        }
    }
    if (!env_sock || strcmp(env_sock, DIJUN_AOD_IPC_SOCK_DISPLAY) != 0) {
        (void)send_touch_ipc_to(sfd, DIJUN_AOD_IPC_SOCK_DISPLAY, &msg);
    }
    close(sfd);
}

static void send_composer_aod_cmd(touch_aod_ctx_t *ctx, uint16_t cmd, uint64_t now_ms) {
    uint8_t foff = (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) ? 1U : 0U;
    send_composer_aod_cmd_ex(ctx, cmd, foff, now_ms);
}

/* AOD-BUG-04: Never write panel0-backlight or doze_brightness directly!
 * Keep logical shadow state and delegate hardware power/doze state to composer_vdi. */
static int write_backlight_hw(touch_aod_ctx_t *ctx, uint32_t bri_hw, uint16_t ipc_cmd, uint64_t now_ms) {
    ctx->last_written_bri = bri_hw;
    send_composer_aod_cmd(ctx, ipc_cmd, now_ms);
    return 0;
}

int touch_aod_notify_touch_boost(touch_aod_ctx_t *ctx, uint64_t now_ms) {
    if (!ctx) return -1;
    send_composer_aod_cmd(ctx, DIJUN_AOD_CMD_TOUCH_BOOST, now_ms);
    return 0;
}

static int send_xm_touch_mode(touch_aod_ctx_t *ctx, uint16_t mode, int32_t val) {
    xm_touch_common_data_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.touch_id = 0;
    pkt.cmd = XM_TOUCH_OP_SET_CUR_VALUE;
    pkt.mode = mode;
    pkt.data_len = 1U;
    pkt.data_buf[0] = val;

    uint32_t req_sel_u32 = (uint32_t)_IOC(_IOC_NONE, XM_TOUCH_MAGIC, XM_TOUCH_CMD_SELECT_TOUCH_ID, 0);
    uint32_t req_cmd_u32 = (uint32_t)_IOWR(XM_TOUCH_MAGIC, XM_TOUCH_CMD_COMMON_DATA, xm_touch_common_data_t);

    if (ctx->ioctl_hook) {
        ctx->ioctl_calls++;
        return ctx->ioctl_hook((unsigned long)req_cmd_u32, &pkt, ctx->ioctl_user);
    }
    if (!ctx->xm_touch_dev_path[0]) return -ENOENT;
    char dev_base[256];
    int dfd = open_parent_dir_nofollow(ctx->xm_touch_dev_path, dev_base, sizeof(dev_base));
    if (dfd < 0) return dfd;
    int fd = openat(dfd, dev_base, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int open_err = errno;
    close(dfd);
    if (fd < 0) return open_err ? -open_err : -EIO;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode)) {
        close(fd);
        return -ENOTTY;
    }
#if defined(__GLIBC__)
    (void)ioctl(fd, (unsigned long)req_sel_u32, 0UL);
    errno = 0;
    int rc = ioctl(fd, (unsigned long)req_cmd_u32, &pkt);
#else
    (void)ioctl(fd, (int)req_sel_u32, 0UL);
    errno = 0;
    int rc = ioctl(fd, (int)req_cmd_u32, &pkt);
#endif
    int saved_err = errno;
    close(fd);
    ctx->ioctl_calls++;
    if (rc == 0) return 0;
    return (saved_err > 0) ? -saved_err : -EIO;
}

static int emit_key(touch_aod_ctx_t *ctx, uint16_t key_code) {
    if (ctx->key_hook) {
        return ctx->key_hook(key_code, ctx->key_user);
    }
    return 0;
}

void touch_aod_init(touch_aod_ctx_t *ctx, const char *vendor_dir,
                    const char *sysfs_root, const char *xm_touch_dev) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    snprintf(ctx->vendor_dir, sizeof(ctx->vendor_dir), "%s",
             (vendor_dir && vendor_dir[0]) ? vendor_dir : "/data/vendor/dijun");
    /* Strip a single benign trailing slash (preserve // so double-slash attacks still fail) */
    size_t vlen = strlen(ctx->vendor_dir);
    if (vlen > 1U && ctx->vendor_dir[vlen - 1U] == '/' && ctx->vendor_dir[vlen - 2U] != '/') {
        ctx->vendor_dir[vlen - 1U] = '\0';
    }
    snprintf(ctx->sysfs_root, sizeof(ctx->sysfs_root), "%s",
             (sysfs_root && sysfs_root[0]) ? sysfs_root : "/sys");
    size_t slen = strlen(ctx->sysfs_root);
    if (slen > 1U && ctx->sysfs_root[slen - 1U] == '/' && ctx->sysfs_root[slen - 2U] != '/') {
        ctx->sysfs_root[slen - 1U] = '\0';
    }
    snprintf(ctx->xm_touch_dev_path, sizeof(ctx->xm_touch_dev_path), "%s",
             (xm_touch_dev && xm_touch_dev[0]) ? xm_touch_dev : "/dev/xiaomi-touch");

    ctx->policy.aod_enabled = 1U;
    ctx->policy.force_aod_off = 0U;
    ctx->policy.single_tap_aod_5s = 1U;
    ctx->policy.double_tap_wake = 1U;
    ctx->policy.lockscreen_dt2s = 1U;
    ctx->policy.pocket_guard = 1U;
    ctx->policy.aod_duration_ms = AOD_DEFAULT_DURATION_MS;
    ctx->policy.aod_max_bri_hw = AOD_HW_MAX_BRIGHTNESS;
    ctx->policy.edge_reject_level = 2U;
    ctx->policy.game_touch_boost = 0U;
    ctx->policy.fastchg_antinoise_auto = 1U;
    ctx->policy.pocket_lux_max = AOD_DEFAULT_POCKET_LUX_MAX;
    ctx->policy.nonui_pocket_mode = 1U; /* Preserve FOD longpress by default */
    ctx->policy.forward_wakeup_uinput = TOUCH_DEFAULT_FORWARD_WAKEUP;
    ctx->policy.normal_report_rate_hz = XM_TOUCH_DEFAULT_REPORT_RATE;
    ctx->policy.game_report_rate_hz = XM_TOUCH_GAME_REPORT_RATE;
    ctx->policy.extra_game_pkgs[0] = '\0';

    ctx->ambient_lux = 25.0f;
    ctx->pocket_occluded_latched = 0U;
    ctx->tp_host_tap_override = -1;
    ctx->tp_host_power = -1;
    ctx->want_orientation = -1;

    ctx->applied_chg_state = -1;
    ctx->observed_chg_state = -1;
    ctx->applied_edge_level = -1;
    ctx->applied_game_boost = -1;
    ctx->applied_report_rate = -1;
    ctx->applied_single_tap = -1;
    ctx->applied_double_tap = -1;
    ctx->applied_nonui_mode = -1;
    ctx->applied_orientation = -1;
}

int touch_aod_reload_policy(touch_aod_ctx_t *ctx) {
    if (!ctx) return -1;
    char p_aod[384], p_legacy[384], p_tp[384], buf[1024];
    snprintf(p_aod, sizeof(p_aod), "%s/aod_gesture.conf", ctx->vendor_dir);
    snprintf(p_legacy, sizeof(p_legacy), "%s/aod.conf", ctx->vendor_dir);
    snprintf(p_tp, sizeof(p_tp), "%s/touch_profile.conf", ctx->vendor_dir);

    ctx->policy.aod_enabled = 1U;
    ctx->policy.force_aod_off = 0U;
    ctx->policy.single_tap_aod_5s = 1U;
    ctx->policy.double_tap_wake = 1U;
    ctx->policy.lockscreen_dt2s = 1U;
    ctx->policy.pocket_guard = 1U;
    ctx->policy.aod_duration_ms = AOD_DEFAULT_DURATION_MS;
    ctx->policy.aod_max_bri_hw = AOD_HW_MAX_BRIGHTNESS;
    ctx->policy.edge_reject_level = 2U;
    ctx->policy.game_touch_boost = 0U;
    ctx->policy.fastchg_antinoise_auto = 1U;
    ctx->policy.pocket_lux_max = AOD_DEFAULT_POCKET_LUX_MAX;
    ctx->policy.nonui_pocket_mode = 1U;
    ctx->policy.forward_wakeup_uinput = TOUCH_DEFAULT_FORWARD_WAKEUP;
    ctx->policy.normal_report_rate_hz = XM_TOUCH_DEFAULT_REPORT_RATE;
    ctx->policy.game_report_rate_hz = XM_TOUCH_GAME_REPORT_RATE;
    ctx->policy.extra_game_pkgs[0] = '\0';

    if (read_small_file(p_aod, buf, sizeof(buf)) > 0) {
        ctx->policy.aod_enabled = parse_u32_kv(buf, "aod_enabled", 1U) ? 1U : 0U;
        ctx->policy.force_aod_off = parse_u32_kv(buf, "force_aod_off", 0U) ? 1U : 0U;
        if (parse_u32_kv(buf, "force_off", 0U) != 0U) {
            ctx->policy.force_aod_off = 1U;
        }
        ctx->policy.single_tap_aod_5s = parse_u32_kv(buf, "single_tap_aod_5s", 1U) ? 1U : 0U;
        ctx->policy.double_tap_wake = parse_u32_kv(buf, "double_tap_wake", 1U) ? 1U : 0U;
        ctx->policy.lockscreen_dt2s = parse_u32_kv(buf, "lockscreen_dt2s", 1U) ? 1U : 0U;
        ctx->policy.pocket_guard = parse_u32_kv(buf, "pocket_guard", 1U) ? 1U : 0U;
        float plux = parse_float_kv(buf, "pocket_lux_max", AOD_DEFAULT_POCKET_LUX_MAX);
        if (plux > 100.0f) plux = 100.0f;
        ctx->policy.pocket_lux_max = plux;
        uint32_t nonui = parse_u32_kv(buf, "nonui_pocket_mode", 1U);
        ctx->policy.nonui_pocket_mode = (nonui == 2U) ? 2U : 1U;
        ctx->policy.forward_wakeup_uinput =
            parse_u32_kv(buf, "forward_wakeup_uinput", TOUCH_DEFAULT_FORWARD_WAKEUP) ? 1U : 0U;
        uint32_t dur = parse_u32_kv(buf, "aod_duration_ms", 5000U);
        if (dur < 1000U) dur = 1000U;
        if (dur > 15000U) dur = 15000U;
        ctx->policy.aod_duration_ms = dur;
        uint32_t mbri = parse_u32_kv(buf, "aod_max_bri_hw", AOD_HW_MAX_BRIGHTNESS);
        if (mbri > AOD_HW_MAX_BRIGHTNESS) mbri = AOD_HW_MAX_BRIGHTNESS;
        if (mbri < 16U) mbri = 16U;
        ctx->policy.aod_max_bri_hw = mbri;
    }

    /* Honor legacy / seal-off aod.conf override (line-anchored, ignores # comments) */
    if (read_small_file(p_legacy, buf, sizeof(buf)) > 0) {
        const char *vs = NULL;
        size_t vlen = 0U;
        if (parse_u32_kv(buf, "enable", 1U) == 0U ||
            parse_u32_kv(buf, "force_off", 0U) != 0U ||
            parse_u32_kv(buf, "force_aod_off", 0U) != 0U ||
            parse_u32_kv(buf, "AOD", 1U) == 0U ||
            (parse_kv_line_find(buf, "AOD", &vs, &vlen) &&
             vlen == 3U && memcmp(vs, "OFF", 3U) == 0)) {
            ctx->policy.force_aod_off = 1U;
        }
    }

    /* Hard OLED burn-in red-line: unattended_mode=1 unconditionally disarms single-tap AOD */
    {
        char p_unatt[384], ubuf[64];
        snprintf(p_unatt, sizeof(p_unatt), "%s/unattended_mode", ctx->vendor_dir);
        if (read_small_file(p_unatt, ubuf, sizeof(ubuf)) > 0) {
            const char *up = ubuf;
            while (*up == ' ' || *up == '\t' || *up == '\r' || *up == '\n') up++;
            if ((*up == '1' && (up[1] == '\0' || up[1] == '\n' || up[1] == '\r' || up[1] == ' ' || up[1] == '\t')) ||
                (strncmp(up, "true", 4) == 0 && (up[4] == '\0' || up[4] == '\n' || up[4] == '\r' || up[4] == ' ' || up[4] == '\t')) ||
                (strncmp(up, "enable", 6) == 0 && (up[6] == '\0' || up[6] == '\n' || up[6] == '\r' || up[6] == ' ' || up[6] == '\t'))) {
                ctx->policy.force_aod_off = 1U;
            }
        }
    }

    if (read_small_file(p_tp, buf, sizeof(buf)) > 0) {
        const char *vs = NULL;
        size_t vlen = 0U;
        uint32_t edge = parse_u32_kv(buf, "edge_reject_level", 2U);
        ctx->policy.edge_reject_level = (edge > 3U) ? 3U : (uint8_t)edge;
        ctx->policy.game_touch_boost = parse_u32_kv(buf, "game_touch_boost", 0U) ? 1U : 0U;
        ctx->policy.fastchg_antinoise_auto = parse_u32_kv(buf, "fastchg_antinoise_auto", 1U) ? 1U : 0U;
        if (parse_kv_line_find(buf, "pocket_lux_max", &vs, &vlen)) {
            float plux = 0.0f;
            if (parse_ascii_nonneg_float(vs, vlen, &plux) == 0) {
                if (plux > 100.0f) plux = 100.0f;
                ctx->policy.pocket_lux_max = plux;
            }
        }
        if (parse_kv_line_find(buf, "nonui_pocket_mode", &vs, &vlen)) {
            uint64_t nm = 1ULL;
            if (parse_ascii_u64_strict(vs, vlen, &nm) == 0 && (nm == 1ULL || nm == 2ULL)) {
                ctx->policy.nonui_pocket_mode = (uint8_t)nm;
            }
        }
        if (parse_kv_line_find(buf, "forward_wakeup_uinput", &vs, &vlen)) {
            uint64_t fw = TOUCH_DEFAULT_FORWARD_WAKEUP;
            if (parse_ascii_u64_strict(vs, vlen, &fw) == 0 && (fw == 0ULL || fw == 1ULL)) {
                ctx->policy.forward_wakeup_uinput = (uint8_t)fw;
            }
        }
        if (parse_kv_line_find(buf, "normal_report_rate_hz", &vs, &vlen)) {
            uint64_t r = 0ULL;
            if (parse_ascii_u64_strict(vs, vlen, &r) == 0 &&
                r <= 1000ULL && touch_aod_is_valid_report_rate((int32_t)r)) {
                ctx->policy.normal_report_rate_hz = (int32_t)r;
            }
        }
        if (parse_kv_line_find(buf, "game_report_rate_hz", &vs, &vlen)) {
            uint64_t r = 0ULL;
            if (parse_ascii_u64_strict(vs, vlen, &r) == 0 &&
                r <= 1000ULL && touch_aod_is_valid_report_rate((int32_t)r)) {
                ctx->policy.game_report_rate_hz = (int32_t)r;
            }
        }
        if (parse_kv_line_find(buf, "game_packages", &vs, &vlen) &&
            vlen < sizeof(ctx->policy.extra_game_pkgs)) {
            memcpy(ctx->policy.extra_game_pkgs, vs, vlen);
            ctx->policy.extra_game_pkgs[vlen] = '\0';
        }
    }

    if (ctx->tp_host_fg_pkg[0]) {
        ctx->tp_host_game_match =
            touch_aod_is_game_package(ctx->tp_host_fg_pkg, ctx->policy.extra_game_pkgs) ? 1U : 0U;
    }
    refresh_pocket_hysteresis(ctx);
    touch_aod_reset_retry_backoff(ctx);

    /* Immediate post-test safety shutoff: if AOD is forced off while active, drop BRI=0 now */
    uint8_t hard_off = (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) ? 1U : 0U;
    if (hard_off && ctx->disp_state == AOD_DISP_AOD_5S_1HZ) {
        ctx->disp_state = AOD_DISP_SCREEN_OFF;
        if (ctx->tp_host_tap_override >= 0) {
            ctx->last_aod_force_off_valid = 1U;
            ctx->last_aod_force_off_ipc = 1U;
        }
        (void)write_backlight_hw(ctx, 0U, DIJUN_AOD_CMD_FORCE_OFF, 0ULL);
    } else if (ctx->tp_host_tap_override >= 0) {
        uint8_t eff_force_off = (hard_off || ctx->tp_host_tap_override == 0) ? 1U : 0U;
        if (!ctx->last_aod_force_off_valid || ctx->last_aod_force_off_ipc != eff_force_off) {
            ctx->last_aod_force_off_valid = 1U;
            ctx->last_aod_force_off_ipc = eff_force_off;
            send_composer_aod_cmd_ex(ctx, DIJUN_AOD_CMD_FORCE_OFF, eff_force_off,
                                     core_mono_ms_now());
        }
    }
    return 0;
}

void touch_aod_update_environment(touch_aod_ctx_t *ctx, uint8_t prox_near,
                                  float ambient_lux, uint8_t screen_on,
                                  uint8_t on_lockscreen) {
    if (!ctx) return;
    aod_disp_state_t prev_disp = ctx->disp_state;
    ctx->prox_near = prox_near ? 1U : 0U;
    /* Preserve last valid ambient_lux on NaN / Inf / negative inputs */
    if (isfinite(ambient_lux) && ambient_lux >= 0.0f) {
        ctx->ambient_lux = (ambient_lux > TOUCH_MAX_LUX_CLAMP)
                               ? TOUCH_MAX_LUX_CLAMP
                               : ambient_lux;
    }
    ctx->on_lockscreen = on_lockscreen ? 1U : 0U;
    refresh_pocket_hysteresis(ctx);

    if (screen_on) {
        if (prev_disp != AOD_DISP_SCREEN_ON) {
            /* Touch firmware may fall back to 120Hz after suspend; force re-sync on PWR_ON */
            ctx->applied_report_rate = -1;
        }
        ctx->disp_state = AOD_DISP_SCREEN_ON;
    } else if (ctx->disp_state == AOD_DISP_SCREEN_ON) {
        ctx->disp_state = AOD_DISP_SCREEN_OFF;
    }
}

void touch_aod_reset_retry_backoff(touch_aod_ctx_t *ctx) {
    if (!ctx) return;
    ctx->hw_sync_next_retry_ms = 0ULL;
    ctx->hw_sync_retry_stage = 0U;
}

int touch_aod_next_retry_timeout_ms(const touch_aod_ctx_t *ctx, uint64_t now_ms) {
    if (!ctx || !ctx->hw_sync_pending) return -1; /* Infinite sleep (#10B deep-sleep safe) */
    if (now_ms >= ctx->hw_sync_next_retry_ms) return 0;
    uint64_t rem = ctx->hw_sync_next_retry_ms - now_ms;
    return (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
}

int touch_aod_set_orientation(touch_aod_ctx_t *ctx, int32_t orientation) {
    if (!ctx || orientation < 0 || orientation > 3) return -EINVAL;
    if (ctx->want_orientation != orientation) {
        ctx->want_orientation = orientation;
        ctx->hw_sync_next_retry_ms = 0ULL;
    }
    return 0;
}

static uint64_t backoff_delay_for_stage(uint8_t stage) {
    if (stage == 0U) return TOUCH_RETRY_BACKOFF_MIN_MS; /* 500ms */
    if (stage == 1U) return TOUCH_RETRY_BACKOFF_MID_MS; /* 2000ms */
    return TOUCH_RETRY_BACKOFF_MAX_MS;                  /* 5000ms cap */
}

static int apply_one_mode(touch_aod_ctx_t *ctx, uint16_t mode, int32_t want,
                          int32_t *applied_slot, uint64_t *ok_counter,
                          int *any_fail, int *first_err) {
    if (want == *applied_slot) return 0;
    int rc = send_xm_touch_mode(ctx, mode, want);
    if (rc == 0) {
        *applied_slot = want;
        if (ok_counter) (*ok_counter)++;
        return 0;
    }
    /* Strict error handling: NEVER cache failed mode in applied_*! */
    ctx->ioctl_failures++;
    if (!(*any_fail)) {
        *any_fail = 1;
        *first_err = rc;
    }
    return rc;
}

int touch_aod_sync_hw_modes_at(touch_aod_ctx_t *ctx, int wired_online,
                               int wireless_online, uint64_t now_ms) {
    if (!ctx) return -EINVAL;

    int32_t want_chg = XM_CHG_STATE_NONE;
    if (ctx->policy.fastchg_antinoise_auto) {
        if (wireless_online > 0) {
            want_chg = XM_CHG_STATE_WIRELESS_FAST;
        } else if (wired_online > 0) {
            want_chg = XM_CHG_STATE_WIRED_FAST;
        }
    }
    /* OS4 synaptics_tcm2.ko: DATA_MODE_61 (1010) is an unmatched kernel NO-OP
     * (0xbe04 -> 0xbe88 -> return); real anti-noise runs automatically in kernel via
     * xiaomi_power_supply_work -> syna_tcm_set_charge_state. Track telemetry only! */
    if (want_chg != ctx->observed_chg_state) {
        ctx->observed_chg_state = want_chg;
        ctx->chg_noop_telemetry_events++;
        ctx->chg_antinoise_updates++;
    }

    if (ctx->hw_sync_pending && now_ms < ctx->hw_sync_next_retry_ms) {
        return -EAGAIN;
    }
    if (ctx->hw_sync_pending) {
        ctx->ioctl_retries++;
    }

    int32_t want_st = 0;
    if (!ctx->policy.force_aod_off && ctx->policy.aod_enabled) {
        if (ctx->tp_host_tap_override >= 0) {
            want_st = ctx->tp_host_tap_override ? 1 : 0;
        } else {
            want_st = ctx->policy.single_tap_aod_5s ? 1 : 0;
        }
    }
    int32_t want_dt = ctx->policy.double_tap_wake ? 1 : 0;
    int32_t want_edge = (int32_t)ctx->policy.edge_reject_level;
    int32_t want_game = (ctx->policy.game_touch_boost || ctx->tp_host_game_match) ? 1 : 0;
    int32_t want_rate = want_game ? ctx->policy.game_report_rate_hz
                                  : ctx->policy.normal_report_rate_hz;
    if (!touch_aod_is_valid_report_rate(want_rate)) {
        want_rate = want_game ? XM_TOUCH_GAME_REPORT_RATE : XM_TOUCH_DEFAULT_REPORT_RATE;
    }
    int32_t nonui_active_val = (ctx->policy.nonui_pocket_mode == 2U) ? 2 : 1;
    int32_t want_nonui = touch_aod_is_pocket_occluded(ctx) ? nonui_active_val : 0;

    int any_fail = 0;
    int first_err = 0;

    (void)apply_one_mode(ctx, XM_TOUCH_MODE_SINGLE_TAP, want_st,
                         &ctx->applied_single_tap, NULL, &any_fail, &first_err);
    (void)apply_one_mode(ctx, XM_TOUCH_MODE_DOUBLE_TAP, want_dt,
                         &ctx->applied_double_tap, NULL, &any_fail, &first_err);
    if (!ctx->sensorhub_nonui_disabled) {
        /* Keep AP IRQ 223 + irq_wake alive across panel suspend when FOD/DT2W are armed. */
        (void)touch_aod_disable_sensorhub_nonui(ctx);
    }
    (void)apply_one_mode(ctx, XM_TOUCH_MODE_EDGE_FILTER, want_edge,
                         &ctx->applied_edge_level, NULL, &any_fail, &first_err);
    (void)apply_one_mode(ctx, XM_TOUCH_MODE_NONUI, want_nonui,
                         &ctx->applied_nonui_mode, &ctx->nonui_transitions,
                         &any_fail, &first_err);
    if (ctx->want_orientation >= 0 && ctx->want_orientation <= 3) {
        (void)apply_one_mode(ctx, XM_TOUCH_MODE_ORIENTATION, ctx->want_orientation,
                             &ctx->applied_orientation, &ctx->orientation_updates,
                             &any_fail, &first_err);
    }
    (void)apply_one_mode(ctx, XM_TOUCH_MODE_GAME, want_game,
                         &ctx->applied_game_boost, NULL, &any_fail, &first_err);

    /* DATA_MODE_62 (1011): strictly valid 6-tier Hz AND strictly screen_on (PWR_ON) only */
    if (want_rate != ctx->applied_report_rate) {
        if (ctx->disp_state == AOD_DISP_SCREEN_ON) {
            (void)apply_one_mode(ctx, XM_TOUCH_MODE_REPORT_RATE_62, want_rate,
                                 &ctx->applied_report_rate, NULL, &any_fail, &first_err);
        } else {
            ctx->rate_deferred_screen_off++;
        }
    }

    if (any_fail) {
        uint64_t delay = backoff_delay_for_stage(ctx->hw_sync_retry_stage);
        ctx->hw_sync_pending = 1U;
        ctx->hw_sync_next_retry_ms = sat_add_u64(now_ms, delay);
        ctx->hw_sync_last_err = first_err;
        if (ctx->hw_sync_retry_stage < 2U) {
            ctx->hw_sync_retry_stage++;
        }
        return first_err;
    }

    ctx->hw_sync_pending = 0U;
    ctx->hw_sync_retry_stage = 0U;
    ctx->hw_sync_next_retry_ms = 0ULL;
    ctx->hw_sync_last_err = 0;
    return 0;
}

int touch_aod_sync_hw_modes(touch_aod_ctx_t *ctx, int wired_online, int wireless_online) {
    return touch_aod_sync_hw_modes_at(ctx, wired_online, wireless_online, core_mono_ms_now());
}

int touch_aod_is_game_package(const char *pkg, const char *extra_list) {
    if (!pkg || !pkg[0]) return 0;
    size_t plen = 0U;
    while (pkg[plen] && pkg[plen] != '#') {
        if (plen >= 127U) return 0;
        plen++;
    }
    if (plen == 0U) return 0;

    for (size_t i = 0U; kDefaultGamePackages[i] != NULL; ++i) {
        if (strlen(kDefaultGamePackages[i]) == plen &&
            memcmp(kDefaultGamePackages[i], pkg, plen) == 0) {
            return 1;
        }
    }
    if (extra_list && extra_list[0]) {
        const char *p = extra_list;
        while (*p) {
            while (*p == ',' || *p == ' ' || *p == '\t') p++;
            if (!*p) break;
            const char *tok = p;
            while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
            size_t tlen = (size_t)(p - tok);
            if (tlen == plen && memcmp(tok, pkg, plen) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

int touch_aod_parse_sensor_state_text(const char *txt, size_t len,
                                      uint8_t *prox_io, float *lux_io,
                                      uint64_t *mono_ms_out,
                                      uint8_t *got_prox_out, uint8_t *got_lux_out) {
    if (got_prox_out) *got_prox_out = 0U;
    if (got_lux_out) *got_lux_out = 0U;
    if (!txt || len == 0U || len > 4096U) return -EINVAL;
    if (memchr(txt, '\0', len) != NULL) return -EINVAL;

    uint8_t tmp_prox = prox_io ? *prox_io : 0U;
    float tmp_lux = lux_io ? *lux_io : 0.0f;
    uint64_t tmp_mono = 0ULL;
    uint8_t got_prox = 0U;
    uint8_t got_ambient_lux = 0U;
    uint8_t got_fallback_lux = 0U;
    uint8_t got_mono = 0U;
    int bad_field = 0;

    size_t pos = 0U;
    while (pos < len) {
        size_t eol = pos;
        while (eol < len && txt[eol] != '\n' && txt[eol] != '\r') {
            if ((eol - pos) >= TOUCH_STATE_MAX_LINE_LEN) {
                return -EMSGSIZE; /* reject overlong lines */
            }
            unsigned char ch = (unsigned char)txt[eol];
            if (ch < 0x20U && ch != '\t') return -EINVAL;
            if (ch == 0x7FU) return -EINVAL;
            eol++;
        }
        size_t ls = pos;
        while (ls < eol && (txt[ls] == ' ' || txt[ls] == '\t')) ls++;
        if (ls < eol && txt[ls] != '#') {
            const char *eq = (const char *)memchr(txt + ls, '=', eol - ls);
            if (!eq) {
                bad_field = 1;
            } else {
                size_t klen = (size_t)(eq - (txt + ls));
                const char *vs = eq + 1;
                size_t vlen = (size_t)((txt + eol) - vs);
                while (klen > 0U && (txt[ls + klen - 1U] == ' ' || txt[ls + klen - 1U] == '\t')) {
                    klen--;
                }
                if (klen == 9U && memcmp(txt + ls, "prox_near", 9U) == 0) {
                    uint64_t pv = 0ULL;
                    if (parse_ascii_u64_strict(vs, vlen, &pv) == 0 && (pv == 0ULL || pv == 1ULL)) {
                        tmp_prox = (uint8_t)pv;
                        got_prox = 1U;
                    } else {
                        bad_field = 1;
                    }
                } else if (klen == 11U && memcmp(txt + ls, "ambient_lux", 11U) == 0) {
                    float lv = 0.0f;
                    if (parse_ascii_nonneg_float(vs, vlen, &lv) == 0) {
                        tmp_lux = (lv > TOUCH_MAX_LUX_CLAMP) ? TOUCH_MAX_LUX_CLAMP : lv;
                        got_ambient_lux = 1U;
                    } else {
                        bad_field = 1;
                    }
                } else if (klen == 3U && memcmp(txt + ls, "lux", 3U) == 0) {
                    if (!got_ambient_lux) {
                        float lv = 0.0f;
                        if (parse_ascii_nonneg_float(vs, vlen, &lv) == 0) {
                            tmp_lux = (lv > TOUCH_MAX_LUX_CLAMP) ? TOUCH_MAX_LUX_CLAMP : lv;
                            got_fallback_lux = 1U;
                        } else {
                            bad_field = 1;
                        }
                    }
                } else if (klen == 7U && memcmp(txt + ls, "mono_ms", 7U) == 0) {
                    uint64_t mv = 0ULL;
                    if (parse_ascii_u64_strict(vs, vlen, &mv) == 0) {
                        tmp_mono = mv;
                        got_mono = 1U;
                    } else {
                        bad_field = 1;
                    }
                }
            }
        }
        pos = eol;
        while (pos < len && (txt[pos] == '\r' || txt[pos] == '\n')) pos++;
    }

    if (got_prox && prox_io) *prox_io = tmp_prox;
    if ((got_ambient_lux || got_fallback_lux) && lux_io) *lux_io = tmp_lux;
    if (got_mono && mono_ms_out) *mono_ms_out = tmp_mono;
    if (got_prox_out) *got_prox_out = got_prox;
    if (got_lux_out) *got_lux_out = (got_ambient_lux || got_fallback_lux) ? 1U : 0U;
    if (bad_field && !got_prox && !got_ambient_lux && !got_fallback_lux) return -EINVAL;
    return bad_field ? -EBADMSG : ((got_prox || got_ambient_lux || got_fallback_lux) ? 0 : -EINVAL);
}

static int is_safe_pkg_token(const char *s, size_t len) {
    if (!s || len == 0U || len >= 128U) return 0;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':';
        if (!ok) return 0;
        if (c == '.' && i + 1U < len && s[i + 1U] == '.') return 0;
    }
    return 1;
}

static int is_safe_rect_value(const char *s, size_t len) {
    if (!s || len == 0U || len >= 64U) return 0;
    size_t i = 0U;
    for (int f = 0; f < 5; ++f) {
        if (f > 0) {
            if (i >= len || s[i] != ' ') return 0;
            i++;
        }
        size_t start = i;
        uint64_t val = 0ULL;
        while (i < len && s[i] >= '0' && s[i] <= '9') {
            val = val * 10ULL + (uint64_t)(s[i] - '0');
            if (val > 65535ULL) return 0;
            i++;
        }
        if (i == start) return 0;
        if (f == 0 && val > 15ULL) return 0;
    }
    return (i == len) ? 1 : 0;
}

int touch_aod_apply_tp_feature_text(touch_aod_ctx_t *ctx, const char *txt,
                                    size_t len, uint64_t now_ms) {
    if (!ctx || !txt || len == 0U || len > 4096U) {
        if (ctx) ctx->malformed_state_reads++;
        return -EINVAL;
    }
    if (memchr(txt, '\0', len) != NULL) {
        ctx->malformed_state_reads++;
        return -EINVAL;
    }

    int has_seq = 0;
    uint64_t seq = 0ULL;
    int8_t tap = -1;
    int8_t tp_pwr = -1;
    int32_t orient = -1;
    int has_pkg = 0;
    char pkg[128];
    pkg[0] = '\0';
    int has_rect = 0;
    char rect[64];
    rect[0] = '\0';
    int any_valid = 0;

    size_t pos = 0U;
    while (pos < len) {
        size_t eol = pos;
        while (eol < len && txt[eol] != '\n' && txt[eol] != '\r') {
            if ((eol - pos) >= TOUCH_TP_MAX_LINE_LEN) {
                ctx->malformed_state_reads++;
                return -EMSGSIZE;
            }
            unsigned char ch = (unsigned char)txt[eol];
            if ((ch < 0x20U && ch != '\t') || ch == 0x7FU) {
                ctx->malformed_state_reads++;
                return -EINVAL;
            }
            eol++;
        }
        size_t ls = pos;
        while (ls < eol && (txt[ls] == ' ' || txt[ls] == '\t')) ls++;
        if (ls < eol && txt[ls] != '#') {
            const char *eq = (const char *)memchr(txt + ls, '=', eol - ls);
            if (!eq) {
                ctx->malformed_state_reads++;
                return -EINVAL;
            }
            size_t klen = (size_t)(eq - (txt + ls));
            const char *vs = eq + 1;
            size_t vlen = (size_t)((txt + eol) - vs);
            while (vs < txt + eol && (*vs == ' ' || *vs == '\t')) { vs++; vlen--; }
            while (vlen > 0U && (vs[vlen - 1U] == ' ' || vs[vlen - 1U] == '\t')) { vlen--; }

            if (klen == 3U && memcmp(txt + ls, "seq", 3U) == 0) {
                if (parse_ascii_u64_strict(vs, vlen, &seq) != 0) {
                    ctx->malformed_state_reads++;
                    return -EINVAL;
                }
                has_seq = 1;
                any_valid = 1;
            } else if (klen == 3U && memcmp(txt + ls, "tap", 3U) == 0) {
                uint64_t tv = 0ULL;
                if (parse_ascii_u64_strict(vs, vlen, &tv) != 0 || tv > 1ULL) {
                    ctx->malformed_state_reads++;
                    return -EINVAL;
                }
                tap = (int8_t)tv;
                any_valid = 1;
            } else if (klen == 8U && memcmp(txt + ls, "tp_power", 8U) == 0) {
                uint64_t pv = 0ULL;
                if (parse_ascii_u64_strict(vs, vlen, &pv) != 0 || (pv != 1ULL && pv != 2ULL)) {
                    ctx->malformed_state_reads++;
                    return -EINVAL;
                }
                tp_pwr = (int8_t)pv;
                any_valid = 1;
            } else if (klen == 11U && memcmp(txt + ls, "orientation", 11U) == 0) {
                uint64_t ov = 0ULL;
                if (parse_ascii_u64_strict(vs, vlen, &ov) != 0 || ov > 3ULL) {
                    ctx->malformed_state_reads++;
                    return -EINVAL;
                }
                orient = (int32_t)ov;
                any_valid = 1;
            } else if (klen == 6U && memcmp(txt + ls, "fg_pkg", 6U) == 0) {
                if (!is_safe_pkg_token(vs, vlen)) {
                    ctx->malformed_state_reads++;
                    return -EINVAL;
                }
                memcpy(pkg, vs, vlen);
                pkg[vlen] = '\0';
                has_pkg = 1;
                any_valid = 1;
            } else if (klen == 4U && memcmp(txt + ls, "rect", 4U) == 0) {
                if (!is_safe_rect_value(vs, vlen)) {
                    ctx->malformed_state_reads++;
                    return -EINVAL;
                }
                memcpy(rect, vs, vlen);
                rect[vlen] = '\0';
                has_rect = 1;
                any_valid = 1;
            } else if (klen == 7U && memcmp(txt + ls, "mono_ms", 7U) == 0) {
                uint64_t mv = 0ULL;
                if (parse_ascii_u64_strict(vs, vlen, &mv) != 0) {
                    ctx->malformed_state_reads++;
                    return -EINVAL;
                }
            }
        }
        pos = eol;
        while (pos < len && (txt[pos] == '\r' || txt[pos] == '\n')) pos++;
    }

    if (!any_valid) {
        ctx->malformed_state_reads++;
        return -EINVAL;
    }

    ctx->tp_host_has_state = 1U;
    if (has_seq) ctx->tp_host_seq = seq;
    if (tap >= 0) {
        ctx->tp_host_tap_override = tap;
        uint8_t hard_off = (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) ? 1U : 0U;
        uint8_t eff_force_off = (hard_off || tap == 0) ? 1U : 0U;
        if (!ctx->last_aod_force_off_valid || ctx->last_aod_force_off_ipc != eff_force_off) {
            ctx->last_aod_force_off_valid = 1U;
            ctx->last_aod_force_off_ipc = eff_force_off;
            send_composer_aod_cmd_ex(ctx, DIJUN_AOD_CMD_FORCE_OFF, eff_force_off, now_ms);
        }
    }
    if (tp_pwr >= 0) ctx->tp_host_power = tp_pwr;
    if (orient >= 0) ctx->want_orientation = orient;
    if (has_pkg) {
        snprintf(ctx->tp_host_fg_pkg, sizeof(ctx->tp_host_fg_pkg), "%s", pkg);
        ctx->tp_host_game_match =
            touch_aod_is_game_package(ctx->tp_host_fg_pkg, ctx->policy.extra_game_pkgs) ? 1U : 0U;
    }
    if (has_rect) {
        snprintf(ctx->tp_host_rect, sizeof(ctx->tp_host_rect), "%s", rect);
    }
    ctx->tp_host_updates++;
    ctx->hw_sync_next_retry_ms = 0ULL;
    return 0;
}

static int is_pocket_occluded(const touch_aod_ctx_t *ctx) {
    return touch_aod_is_pocket_occluded(ctx);
}

int touch_aod_handle_gesture_key(touch_aod_ctx_t *ctx, uint16_t key_code, uint64_t now_ms) {
    if (!ctx) return -1;
    if (ctx->disp_state == AOD_DISP_SCREEN_ON) return 0;

    if (is_pocket_occluded(ctx)) {
        ctx->pocket_blocks++;
        return 1; /* Pocket guard absorbed accidental gesture */
    }

    if (key_code == TOUCH_KEY_GOTO_SINGLE_TAP) {
        if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled || !ctx->policy.single_tap_aod_5s) {
            ctx->aod_forced_off_blocks++;
            (void)write_backlight_hw(ctx, 0U, DIJUN_AOD_CMD_FORCE_OFF, now_ms);
            return 2; /* Strictly keep BRI=0 when AOD=OFF */
        }
        /* #09 single-consumer contract: NEVER emit TAP_WAKE IPC here!
         * KEY_GOTO (354) hardware AOD activation is owned exclusively by dijun_smart_aod_daemon.
         * Keep pure local shadow state (last_written_bri=0, zero IPC) for API callers. */
        ctx->disp_state = AOD_DISP_AOD_5S_1HZ;
        ctx->aod_start_ms = now_ms;
        ctx->aod_expire_ms = sat_add_u64(now_ms, (uint64_t)ctx->policy.aod_duration_ms);
        ctx->aod_last_1hz_tick_ms = now_ms;
        uint32_t orbit = ctx->aod_1hz_ticks & 7U;
        ctx->pixel_shift_dx = kOrbitShiftX[orbit];
        ctx->pixel_shift_dy = kOrbitShiftY[orbit];
        ctx->aod_1hz_ticks++;
        ctx->aod_activations++;
        ctx->last_written_bri = 0U;
        return 0;
    }

    if (key_code == TOUCH_KEY_WAKEUP) {
        if (!ctx->policy.double_tap_wake) return 2;
        int rrc = touch_aod_rate_limiter_check(&ctx->wakeup_limiter, now_ms,
                                               TOUCH_WAKEUP_COOLDOWN_MS,
                                               TOUCH_WAKEUP_RATE_WINDOW_MS,
                                               TOUCH_WAKEUP_RATE_MAX_IN_WINDOW,
                                               TOUCH_WAKEUP_FUSE_LOCKOUT_MS);
        ctx->wakeup_debounce_drops = ctx->wakeup_limiter.debounce_drops;
        ctx->wakeup_fuse_trips = ctx->wakeup_limiter.fuse_trips;
        ctx->wakeup_fuse_drops = ctx->wakeup_limiter.fuse_drops;
        if (rrc != TOUCH_RATE_ALLOW) {
            return 3; /* Suppressed by 400ms cooldown or 8/10s sliding-window fuse */
        }
        if (ctx->policy.forward_wakeup_uinput) {
            /* R3.2-A: HarmonyOS multimodalinput drops KEY_WAKEUP (143) as Unknown key code;
             * emit KEY_POWER (116) BEFORE mutating disp_state/dt2w_wakeups so egress screen-ON,
             * wake-settle, and rate-limiter refusals stay strictly atomic. */
            int erc = emit_key(ctx, TOUCH_WAKEUP_EMIT_KEY_CODE);
            if (erc == -EAGAIN) {
                return 3;
            }
            if (erc == -EBUSY || erc == -EPERM) {
                return 4;
            }
            if (erc != 0) {
                return -1;
            }
        }
        ctx->disp_state = AOD_DISP_SCREEN_ON;
        ctx->applied_report_rate = -1;
        ctx->dt2w_wakeups++;
        return 0;
    }
    return -1;
}

int touch_aod_handle_lockscreen_tap(touch_aod_ctx_t *ctx, int32_t x_px, int32_t y_px, uint64_t now_ms) {
    if (!ctx) return -1;
    if (!ctx->policy.lockscreen_dt2s || ctx->disp_state != AOD_DISP_SCREEN_ON || !ctx->on_lockscreen) {
        return 0;
    }
    /* Blank lockscreen safe zone on 1440x3200: avoid status bar (<320), side edges (<100/>1340),
     * and ultrasonic FOD + bottom camera/shortcut zone (>2200). */
    if (x_px < 100 || x_px > 1340 || y_px < 320 || y_px > 2200) {
        ctx->last_ls_tap_ms = 0ULL;
        return 0;
    }

    if (ctx->last_ls_tap_ms > 0ULL && now_ms >= ctx->last_ls_tap_ms) {
        uint64_t dt = now_ms - ctx->last_ls_tap_ms;
        int32_t dx = x_px - ctx->last_ls_tap_x;
        int32_t dy = y_px - ctx->last_ls_tap_y;
        if (dx < 0) dx = -dx;
        if (dy < 0) dy = -dy;
        if (dt >= 80ULL && dt <= 360ULL && dx <= 64 && dy <= 64) {
            ctx->last_ls_tap_ms = 0ULL;
            ctx->disp_state = AOD_DISP_SCREEN_OFF;
            ctx->dt2s_sleeps++;
            (void)write_backlight_hw(ctx, 0U, DIJUN_AOD_CMD_DWELL_EXPIRE, now_ms);
            emit_key(ctx, TOUCH_KEY_SLEEP);
            return 1;
        }
    }

    ctx->last_ls_tap_ms = now_ms;
    ctx->last_ls_tap_x = x_px;
    ctx->last_ls_tap_y = y_px;
    return 0;
}

int touch_aod_tick(touch_aod_ctx_t *ctx, uint64_t now_ms) {
    if (!ctx) return -1;
    if (ctx->disp_state != AOD_DISP_AOD_5S_1HZ) {
        return -1; /* Pure infinite sleep when not in 5s AOD window! */
    }
    if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled || is_pocket_occluded(ctx) ||
        now_ms >= ctx->aod_expire_ms) {
        ctx->disp_state = AOD_DISP_SCREEN_OFF;
        ctx->last_written_bri = 0U;
        ctx->aod_auto_sleeps++;
        if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) {
            (void)write_backlight_hw(ctx, 0U, DIJUN_AOD_CMD_FORCE_OFF, now_ms);
        }
        return -1;
    }

    if (now_ms >= sat_add_u64(ctx->aod_last_1hz_tick_ms, AOD_TICK_INTERVAL_MS)) {
        ctx->aod_last_1hz_tick_ms = now_ms;
        uint32_t orbit = ctx->aod_1hz_ticks & 7U;
        ctx->pixel_shift_dx = kOrbitShiftX[orbit];
        ctx->pixel_shift_dy = kOrbitShiftY[orbit];
        ctx->aod_1hz_ticks++;
    }

    uint64_t next_1hz = sat_add_u64(ctx->aod_last_1hz_tick_ms, AOD_TICK_INTERVAL_MS);
    uint64_t due = (next_1hz < ctx->aod_expire_ms) ? next_1hz : ctx->aod_expire_ms;
    return (due > now_ms) ? (int)(due - now_ms) : 1;
}

static int write_sysfs_existing(const char *path, const char *val) {
    if (!path || !path[0] || !val) return -EINVAL;
    int fd = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    size_t len = strlen(val);
    ssize_t w = write(fd, val, len);
    int saved_err = errno;
    close(fd);
    return (w == (ssize_t)len) ? 0 : (saved_err ? -saved_err : -EIO);
}

int touch_aod_disable_sensorhub_nonui(touch_aod_ctx_t *ctx) {
    if (!ctx) return -EINVAL;
    char doze_path[384];
    /* Binary-verified in OS4 synaptics_tcm2.ko::syna_tcm_touch_doze_analysis (0xc428..0xc434):
     * case 11 invokes ONLY xiaomi_set_sensorhub_nonui_enable(0), preventing
     * xiaomi_touch_suspend_work -> xiaomi_notify_sensorhub_enable() from masking AP IRQ 223
     * and disabling irq_wake when Touch_Fod_Enable=1 (which previously killed real-time DT2W & FOD). */
    snprintf(doze_path, sizeof(doze_path), "%s/class/touch/touch_dev/touch_doze_analysis", ctx->sysfs_root);
    int rc = write_sysfs_existing(doze_path, "11\n");
    if (rc == -ENOENT) {
        snprintf(doze_path, sizeof(doze_path), "%s/sys/class/touch/touch_dev/touch_doze_analysis", ctx->sysfs_root);
        rc = write_sysfs_existing(doze_path, "11\n");
    }
    if (rc == 0) {
        ctx->sensorhub_nonui_disabled = 1U;
        ctx->sensorhub_nonui_disables++;
    }
    return rc;
}

int touch_aod_coldboot_health_sync(touch_aod_ctx_t *ctx, uint64_t now_ms) {
    if (!ctx) return -EINVAL;
    char raw_path[384];
    int raw_rc;
    int irq_rc;
    int shub_rc;

    /* Step 1: Unconditionally write "0\n" to enable_touch_raw even if cached value reads 0,
     * forcing syna_tcm_enable_touch_raw(0) -> REPORT_THP=0 + REPORT_TOUCH=1 (LBP) after PWR_ON. */
    snprintf(raw_path, sizeof(raw_path), "%s/class/touch/touch_dev/enable_touch_raw", ctx->sysfs_root);
    raw_rc = write_sysfs_existing(raw_path, "0\n");
    if (raw_rc == -ENOENT) {
        snprintf(raw_path, sizeof(raw_path), "%s/sys/class/touch/touch_dev/enable_touch_raw", ctx->sysfs_root);
        raw_rc = write_sysfs_existing(raw_path, "0\n");
    }
    if (raw_rc == 0) {
        ctx->touch_raw_resets++;
    }

    /* Step 1b: Disable kernel sensorhub_nonui_enable so suspend leaves AP IRQ 223 + irq_wake live. */
    shub_rc = touch_aod_disable_sensorhub_nonui(ctx);

    /* Step 2: Issue DATA_MODE_62 (1011) report_rate=240 via /dev/xiaomi-touch ioctl.
     * Verified in syna_xiaomi_driver.c:1581-1586: sends CMD_MultiFunction + calls ops_enable_irq(true)
     * with zero display blank/flicker and zero dependency on shub_core / DRM_EVENT_BLANK. */
    irq_rc = send_xm_touch_mode(ctx, XM_TOUCH_MODE_REPORT_RATE_62, XM_TOUCH_DEFAULT_REPORT_RATE);
    if (irq_rc == 0) {
        ctx->applied_report_rate = XM_TOUCH_DEFAULT_REPORT_RATE;
        ctx->touch_irq_syncs++;
    }

    if (ctx->first_screen_on_ms == 0ULL && now_ms > 0ULL) {
        ctx->first_screen_on_ms = now_ms;
    }
    if (ctx->coldboot_sync_attempts < 255U) {
        ctx->coldboot_sync_attempts++;
    }
    ctx->coldboot_sync_done = 1U;
    return (raw_rc == 0 || shub_rc == 0 || irq_rc == 0) ? 0 : -ENODEV;
}

void touch_aod_note_touch_activity(touch_aod_ctx_t *ctx) {
    if (!ctx) return;
    ctx->first_touch_seen = 1U;
}

int touch_aod_write_state_snapshot(touch_aod_ctx_t *ctx) {
    if (!ctx) return -1;
    char path[384], body[2048];
    snprintf(path, sizeof(path), "%s/touch_aod.state", ctx->vendor_dir);
    snprintf(body, sizeof(body),
             "disp_state=%u\n"
             "aod_enabled=%u\n"
             "force_aod_off=%u\n"
             "last_written_bri=%u\n"
             "pixel_shift_dx=%d\n"
             "pixel_shift_dy=%d\n"
             "prox_near=%u\n"
             "ambient_lux=%.2f\n"
             "pocket_lux_max=%.2f\n"
             "pocket_occluded=%u\n"
             "applied_chg_state=%d\n"
             "observed_chg_state=%d\n"
             "chg_mode61_status=kernel_auto_noop\n"
             "applied_edge_level=%d\n"
             "applied_game_boost=%d\n"
             "applied_report_rate=%d\n"
             "applied_single_tap=%d\n"
             "applied_double_tap=%d\n"
             "applied_nonui_mode=%d\n"
             "applied_orientation=%d\n"
             "forward_wakeup_uinput=%u\n"
             "tp_host_seq=%llu\n"
             "tp_host_tap_override=%d\n"
             "tp_host_game_match=%u\n"
             "tp_host_fg_pkg=%s\n"
             "hw_sync_pending=%u\n"
             "hw_sync_retry_stage=%u\n"
             "ioctl_calls=%llu\n"
             "ioctl_failures=%llu\n"
             "ioctl_retries=%llu\n"
             "chg_noop_telemetry_events=%llu\n"
             "rate_deferred_screen_off=%llu\n"
             "nonui_transitions=%llu\n"
             "orientation_updates=%llu\n"
             "malformed_state_reads=%llu\n"
             "coldboot_sync_done=%u\n"
             "coldboot_sync_attempts=%u\n"
             "first_touch_seen=%u\n"
             "evdev_touch_fds=%u\n"
             "evdev_virtual_rejected=%llu\n"
             "evdev_probe_failed=%llu\n"
             "touch_raw_resets=%llu\n"
             "touch_irq_syncs=%llu\n"
             "sensorhub_nonui_disabled=%u\n"
             "sensorhub_nonui_disables=%llu\n"
             "pocket_blocks=%llu\n"
             "aod_activations=%llu\n"
             "aod_auto_sleeps=%llu\n"
             "dt2w_wakeups=%llu\n"
             "dt2s_sleeps=%llu\n"
             "wakeup_debounce_drops=%llu\n"
             "wakeup_fuse_trips=%llu\n"
             "wakeup_fuse_drops=%llu\n"
             "uinput_egress_drops=%llu\n"
             "power_on_guard_drops=%llu\n"
             "phys_pwrkey_guard_drops=%llu\n"
             "wakeup_key_code=%u\n",
             (unsigned)ctx->disp_state,
             (unsigned)ctx->policy.aod_enabled,
             (unsigned)ctx->policy.force_aod_off,
             (unsigned)ctx->last_written_bri,
             (int)ctx->pixel_shift_dx,
             (int)ctx->pixel_shift_dy,
             (unsigned)ctx->prox_near,
             (double)ctx->ambient_lux,
             (double)ctx->policy.pocket_lux_max,
             (unsigned)touch_aod_is_pocket_occluded(ctx),
             (int)ctx->applied_chg_state,
             (int)ctx->observed_chg_state,
             (int)ctx->applied_edge_level,
             (int)ctx->applied_game_boost,
             (int)ctx->applied_report_rate,
             (int)ctx->applied_single_tap,
             (int)ctx->applied_double_tap,
             (int)ctx->applied_nonui_mode,
             (int)ctx->applied_orientation,
             (unsigned)ctx->policy.forward_wakeup_uinput,
             (unsigned long long)ctx->tp_host_seq,
             (int)ctx->tp_host_tap_override,
             (unsigned)ctx->tp_host_game_match,
             ctx->tp_host_fg_pkg[0] ? ctx->tp_host_fg_pkg : "none",
             (unsigned)ctx->hw_sync_pending,
             (unsigned)ctx->hw_sync_retry_stage,
             (unsigned long long)ctx->ioctl_calls,
             (unsigned long long)ctx->ioctl_failures,
             (unsigned long long)ctx->ioctl_retries,
             (unsigned long long)ctx->chg_noop_telemetry_events,
             (unsigned long long)ctx->rate_deferred_screen_off,
             (unsigned long long)ctx->nonui_transitions,
             (unsigned long long)ctx->orientation_updates,
             (unsigned long long)ctx->malformed_state_reads,
             (unsigned)ctx->coldboot_sync_done,
             (unsigned)ctx->coldboot_sync_attempts,
             (unsigned)ctx->first_touch_seen,
             (unsigned)ctx->evdev_touch_fds,
             (unsigned long long)ctx->evdev_virtual_rejected,
             (unsigned long long)ctx->evdev_probe_failed,
             (unsigned long long)ctx->touch_raw_resets,
             (unsigned long long)ctx->touch_irq_syncs,
             (unsigned)ctx->sensorhub_nonui_disabled,
             (unsigned long long)ctx->sensorhub_nonui_disables,
             (unsigned long long)ctx->pocket_blocks,
             (unsigned long long)ctx->aod_activations,
             (unsigned long long)ctx->aod_auto_sleeps,
             (unsigned long long)ctx->dt2w_wakeups,
             (unsigned long long)ctx->dt2s_sleeps,
             (unsigned long long)ctx->wakeup_debounce_drops,
             (unsigned long long)ctx->wakeup_fuse_trips,
             (unsigned long long)ctx->wakeup_fuse_drops,
             (unsigned long long)ctx->uinput_egress_drops,
             (unsigned long long)ctx->power_on_guard_drops,
             (unsigned long long)ctx->phys_pwrkey_guard_drops,
             (unsigned)TOUCH_WAKEUP_EMIT_KEY_CODE);
    if (strcmp(ctx->last_snapshot_body, body) == 0) {
        return 0;
    }
    int rc = write_inplace_file(path, body);
    if (rc == 0) {
        snprintf(ctx->last_snapshot_body, sizeof(ctx->last_snapshot_body), "%s", body);
    }
    return rc;
}
