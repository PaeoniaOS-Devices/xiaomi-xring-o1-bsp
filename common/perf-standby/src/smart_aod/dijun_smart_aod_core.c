/* SPDX-License-Identifier: Apache-2.0
 * dijun_smart_aod_core.c - Raise-to-Wake / Single-Tap 5s 1Hz Smart AOD State Machine
 *
 * ZERO DRM device opens, ZERO abort(), ZERO fchmod(), ZERO emutls, TSan-clean.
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
_Static_assert(sizeof(struct dijun_aod_ipc_msg) == 32U,
               "smart_aod_core requires 32-byte dijun_aod_ipc_msg ABI");
_Static_assert((uint16_t)DIJUN_AOD_CMD_FP_PRESS == 8U,
               "DIJUN_AOD_CMD_FP_PRESS must equal 8");
_Static_assert((uint16_t)DIJUN_AOD_CMD_FP_RELEASE == 9U,
               "DIJUN_AOD_CMD_FP_RELEASE must equal 9");

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* #09 (WS-B): Strict separation between interactive light-tap dwell (5000ms)
 * and OLED hardware safety hard-fuse ceiling (180000ms, aligned with aod_default.conf
 * and smart_aod.conf.default).
 * Panel DTS o2s_phone_overlay.dts:500-501: LBM DBV=35 (0x23), HBM DBV=412 (0x19c);
 * safe default HBM ceiling=327 (DIJUN_SMART_AOD_MAX_HW_BL), optional 412 via aod_hbm_dbv=412. */
#define SMART_AOD_SAFETY_FUSE_DEFAULT_MS 180000U
#define SMART_AOD_SAFETY_FUSE_MAX_MS     180000U
#define SMART_AOD_DOZE_LBM_DBV           35U
#define SMART_AOD_DOZE_HBM_DBV_SAFE      327U
#define SMART_AOD_DOZE_HBM_DBV_PANEL     412U
#define SMART_AOD_LUX_HBM_ENTER          1000.0f
#define SMART_AOD_LUX_LBM_ENTER          500.0f
#define SMART_AOD_MAX_LUX_CLAMP          100000.0f
#define SMART_AOD_DEFAULT_POCKET_LUX     5.0f
#define SMART_AOD_POCKET_LUX_HYST_ADD    5.0f
#define SMART_AOD_EXT_SLOTS              32U

typedef struct {
    const smart_aod_ctx_t *owner;
    uint8_t  in_use;
    uint64_t gen;
    uint32_t tap_dwell_ms;
    uint32_t safety_fuse_ms;
    uint8_t  session_active;
    uint64_t session_start_ms;
    uint32_t lbm_dbv_level;
    uint32_t hbm_dbv_level;
    uint32_t doze_dbv_hw;
    uint32_t fuse_trips;
    float    pocket_lux_max;
    uint8_t  pocket_latched;
    uint8_t  prev_locked_off_valid;
    uint8_t  prev_locked_off;
    uint8_t  nonui_pocket_mode;
    uint8_t  fp_cleared_force_off;
} smart_aod_ext_t;

/* Fixed-size side-table preserves smart_aod_ctx_t binary layout in dijun_smart_aod_core.h.
 * Lock order is ALWAYS ctx->mu -> g_ext_mu (leaf lock). Zero heap allocation (LSan-clean). */
static pthread_mutex_t g_ext_mu = PTHREAD_MUTEX_INITIALIZER;
static smart_aod_ext_t g_ext_tbl[SMART_AOD_EXT_SLOTS];
static uint64_t g_ext_gen = 1ULL;

static void ext_init_defaults(smart_aod_ext_t *e, const smart_aod_ctx_t *owner)
{
    memset(e, 0, sizeof(*e));
    e->owner = owner;
    e->in_use = 1U;
    e->gen = 0ULL; /* assigned monotonically by ext_put_copy() under g_ext_mu */
    e->tap_dwell_ms = DIJUN_SMART_AOD_DEFAULT_DUR_MS;
    e->safety_fuse_ms = SMART_AOD_SAFETY_FUSE_DEFAULT_MS;
    e->lbm_dbv_level = SMART_AOD_DOZE_LBM_DBV;
    e->hbm_dbv_level = SMART_AOD_DOZE_HBM_DBV_SAFE;
    e->doze_dbv_hw = SMART_AOD_DOZE_LBM_DBV;
    e->pocket_lux_max = SMART_AOD_DEFAULT_POCKET_LUX;
    e->nonui_pocket_mode = 1U;
}

static smart_aod_ext_t ext_get_copy(const smart_aod_ctx_t *ctx)
{
    smart_aod_ext_t out;
    pthread_mutex_lock(&g_ext_mu);
    for (size_t i = 0U; i < SMART_AOD_EXT_SLOTS; ++i) {
        if (g_ext_tbl[i].in_use && g_ext_tbl[i].owner == ctx) {
            out = g_ext_tbl[i];
            pthread_mutex_unlock(&g_ext_mu);
            return out;
        }
    }
    ext_init_defaults(&out, ctx);
    pthread_mutex_unlock(&g_ext_mu);
    return out;
}

static void ext_put_copy(const smart_aod_ctx_t *ctx, const smart_aod_ext_t *val)
{
    pthread_mutex_lock(&g_ext_mu);
    size_t target = SMART_AOD_EXT_SLOTS;
    size_t oldest_idx = 0U;
    uint64_t oldest_gen = UINT64_MAX;
    for (size_t i = 0U; i < SMART_AOD_EXT_SLOTS; ++i) {
        if (g_ext_tbl[i].in_use && g_ext_tbl[i].owner == ctx) {
            target = i;
            break;
        }
        if (!g_ext_tbl[i].in_use && target == SMART_AOD_EXT_SLOTS) {
            target = i;
        }
        if (g_ext_tbl[i].in_use && g_ext_tbl[i].gen < oldest_gen) {
            oldest_gen = g_ext_tbl[i].gen;
            oldest_idx = i;
        }
    }
    if (target == SMART_AOD_EXT_SLOTS) {
        target = oldest_idx;
    }
    g_ext_tbl[target] = *val;
    g_ext_tbl[target].owner = ctx;
    g_ext_tbl[target].in_use = 1U;
    g_ext_tbl[target].gen = g_ext_gen++;
    pthread_mutex_unlock(&g_ext_mu);
}

static void ext_release(const smart_aod_ctx_t *ctx)
{
    pthread_mutex_lock(&g_ext_mu);
    for (size_t i = 0U; i < SMART_AOD_EXT_SLOTS; ++i) {
        if (g_ext_tbl[i].in_use && g_ext_tbl[i].owner == ctx) {
            memset(&g_ext_tbl[i], 0, sizeof(g_ext_tbl[i]));
            break;
        }
    }
    pthread_mutex_unlock(&g_ext_mu);
}

static uint64_t sat_add_u64(uint64_t a, uint64_t b)
{
    return (UINT64_MAX - a < b) ? UINT64_MAX : (a + b);
}

static void copy_str_safe(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0U) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1U;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* Strict canonical absolute path parent opener with component-by-component O_NOFOLLOW */
static int open_parent_dir_nofollow(const char *path, char *base_out, size_t base_cap)
{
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

static int read_small_file(const char *path, char *buf, size_t cap)
{
    if (!path || !path[0] || !buf || cap < 2U) return -1;
    buf[0] = '\0';
    char base[256];
    int dfd = open_parent_dir_nofollow(path, base, sizeof(base));
    if (dfd < 0) return -1;
    int fd = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(dfd);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return -1;
    }
    if ((uint64_t)st.st_size >= (uint64_t)cap) {
        close(fd);
        (void)fprintf(stderr, "smart_aod: conf oversize/truncated path=%s size=%lld cap=%zu\n",
                      path, (long long)st.st_size, cap - 1U);
        return -1;
    }
    size_t total = 0U;
    while (total < cap) {
        ssize_t n = read(fd, buf + total, cap - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            buf[0] = '\0';
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    if (total >= cap) {
        buf[0] = '\0';
        (void)fprintf(stderr, "smart_aod: conf truncated on read path=%s cap=%zu\n",
                      path, cap - 1U);
        return -1;
    }
    if (total > 0U && memchr(buf, '\0', total) != NULL) {
        buf[0] = '\0';
        return -1;
    }
    buf[total] = '\0';
    return (int)total;
}

static int write_text_inplace(const char *path, const char *text)
{
    if (!path || !path[0] || !text) return -EINVAL;
    char base[256];
    int dfd = open_parent_dir_nofollow(path, base, sizeof(base));
    if (dfd < 0) return dfd;
    int fd = openat(dfd, base, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
    int saved = errno;
    close(dfd);
    if (fd < 0) return saved ? -saved : -EIO;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    size_t len = strlen(text);
    size_t off = 0U;
    while (off < len) {
        ssize_t w = pwrite(fd, text + off, len - off, (off_t)off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            close(fd);
            return -EIO;
        }
        off += (size_t)w;
    }
    if (ftruncate(fd, (off_t)len) != 0) {
        close(fd);
        return -EIO;
    }
    close(fd);
    return 0;
}

static int parse_ascii_nonneg_float_aod(const char *s, size_t len, float *out)
{
    if (!s || !out || len == 0U) return -EINVAL;
    size_t i = 0U;
    while (i < len && (s[i] == ' ' || s[i] == '\t')) i++;
    size_t end = len;
    while (end > i && (s[end - 1U] == ' ' || s[end - 1U] == '\t')) end--;
    if (i >= end || (end - i) > 48U || s[i] == '-' || s[i] == '+') return -EINVAL;
    double ip = 0.0, fp = 0.0, fs = 0.1;
    int has_d = 0;
    while (i < end && s[i] >= '0' && s[i] <= '9') {
        has_d = 1;
        if (ip >= 1e12) return -ERANGE;
        ip = ip * 10.0 + (double)(s[i] - '0');
        i++;
    }
    if (i < end && s[i] == '.') {
        i++;
        while (i < end && s[i] >= '0' && s[i] <= '9') {
            has_d = 1;
            if (fs >= 1e-12) {
                fp += (double)(s[i] - '0') * fs;
                fs *= 0.1;
            }
            i++;
        }
    }
    if (!has_d) return -EINVAL;
    int exp_v = 0, exp_neg = 0;
    if (i < end && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        if (i < end && (s[i] == '+' || s[i] == '-')) {
            exp_neg = (s[i] == '-');
            i++;
        }
        int has_e = 0;
        while (i < end && s[i] >= '0' && s[i] <= '9') {
            has_e = 1;
            if (exp_v >= 100) return -ERANGE;
            exp_v = exp_v * 10 + (s[i] - '0');
            i++;
        }
        if (!has_e || exp_v > 38) return -EINVAL;
    }
    if (i != end) return -EINVAL;
    double val = ip + fp;
    if (val > 0.0 && exp_v > 0) {
        for (int e = 0; e < exp_v; ++e) {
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

static uint64_t mono_ns_now(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int send_dgram_to_path(int sock_fd, const char *sock_path,
                              const struct dijun_aod_ipc_msg *msg)
{
    if (sock_fd < 0 || !sock_path || !sock_path[0] || !msg) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    size_t slen = strlen(sock_path);
    if (slen >= sizeof(sun.sun_path)) return -1;
    memcpy(sun.sun_path, sock_path, slen + 1U);
    ssize_t n = sendto(sock_fd, msg, sizeof(*msg), MSG_DONTWAIT | MSG_NOSIGNAL,
                       (const struct sockaddr *)&sun, (socklen_t)sizeof(sun));
    return (n == (ssize_t)sizeof(*msg)) ? 0 : -1;
}

static int notify_composer_ipc_locked_opts(smart_aod_ctx_t *ctx, uint16_t cmd,
                                           int force_off_override, int prox_near_override,
                                           int zero_dwell)
{
    struct dijun_aod_ipc_msg msg;
    memset(&msg, 0, sizeof(msg));
    msg.magic = DIJUN_AOD_IPC_MAGIC;
    msg.version = DIJUN_AOD_IPC_VERSION;
    msg.cmd = cmd;
    if (isfinite(ctx->ambient_lux) && ctx->ambient_lux > 0.0f) {
        msg.ambient_lux = (ctx->ambient_lux >= SMART_AOD_MAX_LUX_CLAMP)
                              ? (uint32_t)SMART_AOD_MAX_LUX_CLAMP
                              : (uint32_t)(ctx->ambient_lux + 0.5f);
    } else {
        msg.ambient_lux = 0U;
    }
    smart_aod_ext_t ext_ipc = ext_get_copy(ctx);
    if (prox_near_override >= 0) {
        msg.prox_near = prox_near_override ? 1U : 0U;
    } else {
        msg.prox_near = (ctx->policy.pocket_guard && ext_ipc.pocket_latched) ? 1U : 0U;
    }
    if (force_off_override >= 0) {
        msg.force_off = force_off_override ? 1U : 0U;
    } else if (cmd == (uint16_t)DIJUN_AOD_CMD_FP_PRESS || cmd == (uint16_t)DIJUN_AOD_CMD_FP_RELEASE) {
        /* Pure screen-off blind unlock works even when aod_enabled=0; only hard force_aod_off blanks. */
        msg.force_off = ctx->policy.force_aod_off ? 1U : 0U;
    } else {
        msg.force_off = (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) ? 1U : 0U;
    }
    if (zero_dwell != 0 ||
        cmd == (uint16_t)DIJUN_AOD_CMD_FP_PRESS || cmd == (uint16_t)DIJUN_AOD_CMD_FP_RELEASE) {
        msg.dwell_ms = 0U;
    } else if (cmd == (uint16_t)DIJUN_AOD_CMD_TAP_WAKE ||
               (cmd == (uint16_t)DIJUN_AOD_CMD_MINUTE_TICK &&
                ctx->state == SMART_AOD_STATE_ACTIVE_1HZ)) {
        /* Only short tap/raise preview sessions emit tap_dwell_ms (e.g. 5000ms) */
        uint32_t eff_dwell = ext_ipc.tap_dwell_ms ? ext_ipc.tap_dwell_ms : ctx->policy.duration_ms;
        if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ && ctx->aod_expire_ms > ctx->aod_start_ms) {
            uint64_t span = ctx->aod_expire_ms - ctx->aod_start_ms;
            if (span < (uint64_t)eff_dwell) {
                eff_dwell = (uint32_t)span;
            }
        }
        msg.dwell_ms = eff_dwell;
    } else {
        /* R4P8-D1: Non-tap IPC (ALS_PROX / POCKET / FORCE_OFF / DWELL_EXPIRE) MUST emit
         * authoritative total AOD safety_fuse_ms (180000ms), NEVER legacy 5000ms tap dwell. */
        msg.dwell_ms = ext_ipc.safety_fuse_ms ? ext_ipc.safety_fuse_ms
                                              : SMART_AOD_SAFETY_FUSE_DEFAULT_MS;
    }
    msg.battery_pct = (ctx->battery_pct <= 100U) ? (uint8_t)ctx->battery_pct : 0xFFU;
    msg.charging = 0xFFU;
    msg.shift_step = ctx->aod_1hz_ticks;
    msg.timestamp_ns = mono_ns_now();

    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sfd < 0) return -errno;

    int delivered = 0;
    const char *env_sock = getenv(DIJUN_AOD_IPC_ENV_KEY);
    if (env_sock && env_sock[0]) {
        if (send_dgram_to_path(sfd, env_sock, &msg) == 0) delivered = 1;
    }
    if (ctx->vendor_dir[0]) {
        char vpath[384];
        snprintf(vpath, sizeof(vpath), "%s/aod_ipc.sock", ctx->vendor_dir);
        if ((!env_sock || strcmp(env_sock, vpath) != 0) &&
            send_dgram_to_path(sfd, vpath, &msg) == 0) {
            delivered = 1;
        }
    }
    if (!env_sock || strcmp(env_sock, DIJUN_AOD_IPC_SOCK_DISPLAY) != 0) {
        if (send_dgram_to_path(sfd, DIJUN_AOD_IPC_SOCK_DISPLAY, &msg) == 0) {
            delivered = 1;
        }
    }
    close(sfd);
    if (delivered) {
        ctx->ipc_packets_sent++;
    }
    return delivered;
}

static void notify_composer_ipc_locked(smart_aod_ctx_t *ctx, uint16_t cmd)
{
    (void)notify_composer_ipc_locked_opts(ctx, cmd, -1, -1, 0);
}

static uint32_t compute_doze_bl_hysteresis(uint32_t prev_mode, float lux)
{
    /* OS4 o2s hysteresis: >=1000 lux -> HBM(1, DBV 327|412); <500 lux -> LBM(2, DBV 35) */
    uint32_t safe_prev = (prev_mode == 1U) ? 1U : 2U;
    if (!isfinite(lux) || lux < 0.0f) {
        return safe_prev;
    }
    if (lux >= SMART_AOD_LUX_HBM_ENTER) {
        return 1U;
    }
    if (lux < SMART_AOD_LUX_LBM_ENTER) {
        return 2U;
    }
    return safe_prev;
}

static uint32_t doze_dbv_for_mode(const smart_aod_ext_t *ext, uint32_t mode)
{
    if (mode == 1U) {
        return ext->hbm_dbv_level ? ext->hbm_dbv_level : SMART_AOD_DOZE_HBM_DBV_SAFE;
    }
    return ext->lbm_dbv_level ? ext->lbm_dbv_level : SMART_AOD_DOZE_LBM_DBV;
}

static void update_pocket_latch_locked(const smart_aod_ctx_t *ctx, smart_aod_ext_t *ext)
{
    if (!ctx->policy.pocket_guard) {
        ext->pocket_latched = 0U;
        return;
    }
    float enter_max = (isfinite(ext->pocket_lux_max) && ext->pocket_lux_max >= 0.0f)
                          ? ext->pocket_lux_max
                          : SMART_AOD_DEFAULT_POCKET_LUX;
    float exit_max = enter_max + SMART_AOD_POCKET_LUX_HYST_ADD;
    if (!ext->pocket_latched) {
        if (ctx->prox_near != 0U && isfinite(ctx->ambient_lux) && ctx->ambient_lux <= enter_max) {
            ext->pocket_latched = 1U;
        }
    } else {
        if (ctx->prox_near == 0U || (isfinite(ctx->ambient_lux) && ctx->ambient_lux > exit_max)) {
            ext->pocket_latched = 0U;
        }
    }
}

static const int8_t kFpMicroOrbit[8][2] = {
    {  0,  0 }, {  2,  0 }, {  2,  2 }, {  0,  2 },
    { -2,  0 }, { -2, -2 }, {  0, -2 }, {  2, -2 }
};

static int parse_u32_kv(const char *buf, const char *key, uint32_t *out)
{
    if (!buf || !key || !out) return -1;
    size_t klen = strlen(key);
    const char *p = buf;
    int found = 0;
    uint32_t last_val = 0U;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        if (*p != '#' && (size_t)(eol - p) > klen + 1U &&
            strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *v = p + klen + 1U;
            const char *ve = eol;
            while (v < ve && (*v == ' ' || *v == '\t')) v++;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
            size_t n = (size_t)(ve - v);
            if (n > 0U) {
                if ((n == 3U && strncasecmp(v, "off", 3) == 0) ||
                    (n == 5U && strncasecmp(v, "false", 5) == 0)) {
                    last_val = 0U;
                    found = 1;
                } else if ((n == 2U && strncasecmp(v, "on", 2) == 0) ||
                           (n == 4U && strncasecmp(v, "true", 4) == 0)) {
                    last_val = 1U;
                    found = 1;
                } else {
                    uint64_t acc = 0ULL;
                    bool ok = (n <= 20U);
                    for (size_t k = 0U; k < n && ok; ++k) {
                        if (v[k] < '0' || v[k] > '9') {
                            ok = false;
                        } else {
                            uint64_t d = (uint64_t)(v[k] - '0');
                            if (acc > (UINT64_MAX - d) / 10ULL) {
                                acc = UINT64_MAX;
                            } else {
                                acc = acc * 10ULL + d;
                            }
                        }
                    }
                    if (ok) {
                        last_val = (acc > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)acc;
                        found = 1;
                    }
                }
            }
        }
        p = eol;
    }
    if (found) {
        *out = last_val;
        return 0;
    }
    return -1;
}

static int parse_float_kv_aod(const char *buf, const char *key, float *out)
{
    if (!buf || !key || !out) return -1;
    size_t klen = strlen(key);
    const char *p = buf;
    int found = 0;
    float last_val = 0.0f;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        const char *eol = p;
        while (*eol && *eol != '\n' && *eol != '\r') eol++;
        if (*p != '#' && (size_t)(eol - p) > klen + 1U &&
            strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *v = p + klen + 1U;
            float fv = 0.0f;
            if (parse_ascii_nonneg_float_aod(v, (size_t)(eol - v), &fv) == 0) {
                last_val = fv;
                found = 1;
            }
        }
        p = eol;
    }
    if (found) {
        *out = last_val;
        return 0;
    }
    return -1;
}

static uint64_t xorshift64_next(uint64_t *state)
{
    uint64_t x = *state;
    if (x == 0ULL) x = 0x9E3779B97F4A7C15ULL;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void pick_pixel_shift_locked(smart_aod_ctx_t *ctx)
{
    int32_t bound = (int32_t)ctx->policy.pixel_shift_px;
    if (bound <= 0) {
        ctx->shift_dx = 0;
        ctx->shift_dy = 0;
        return;
    }
    if (bound > DIJUN_SMART_AOD_SHIFT_BOUND_PX) {
        bound = DIJUN_SMART_AOD_SHIFT_BOUND_PX;
    }
    int32_t span = 2 * bound + 1;
    uint64_t r1 = xorshift64_next(&ctx->prng_state);
    uint64_t r2 = xorshift64_next(&ctx->prng_state);
    int32_t nx = (int32_t)(r1 % (uint64_t)span) - bound;
    int32_t ny = (int32_t)(r2 % (uint64_t)span) - bound;
    /* Keep even alignment for 1:1 DPU zero-scale crop compatibility */
    nx = (nx / 2) * 2;
    ny = (ny / 2) * 2;
    if (nx == ctx->shift_dx && ny == ctx->shift_dy) {
        nx = (nx + 2 <= bound) ? (nx + 2) : (-bound);
        nx = (nx / 2) * 2;
    }
    if (nx < -DIJUN_SMART_AOD_SHIFT_BOUND_PX) nx = -DIJUN_SMART_AOD_SHIFT_BOUND_PX;
    if (nx > DIJUN_SMART_AOD_SHIFT_BOUND_PX) nx = DIJUN_SMART_AOD_SHIFT_BOUND_PX;
    if (ny < -DIJUN_SMART_AOD_SHIFT_BOUND_PX) ny = -DIJUN_SMART_AOD_SHIFT_BOUND_PX;
    if (ny > DIJUN_SMART_AOD_SHIFT_BOUND_PX) ny = DIJUN_SMART_AOD_SHIFT_BOUND_PX;
    ctx->shift_dx = nx;
    ctx->shift_dy = ny;
    uint32_t fp_idx = ctx->aod_1hz_ticks & 7U;
    ctx->fp_shift_dx = (int32_t)kFpMicroOrbit[fp_idx][0];
    ctx->fp_shift_dy = (int32_t)kFpMicroOrbit[fp_idx][1];
}

static void enforce_hw_blank_locked(smart_aod_ctx_t *ctx, bool force_hw, uint16_t ipc_cmd)
{
    /* AOD-BUG-04: NEVER write panel0-backlight or doze_brightness directly!
     * Converge all hardware panel/backlight transitions through composer_vdi aod_ipc.sock. */
    if (force_hw || !ctx->hw_blank_applied ||
        ctx->last_written_doze != 0U || ctx->last_written_bri != 0U) {
        notify_composer_ipc_locked(ctx, ipc_cmd);
        ctx->hw_blank_applied = 1U;
        ctx->bri0_enforcements++;
    }
    ctx->last_written_doze = 0U;
    ctx->last_written_bri = 0U;
    ctx->shift_dx = 0;
    ctx->shift_dy = 0;
    ctx->fp_shift_dx = 0;
    ctx->fp_shift_dy = 0;
    ctx->aod_start_ms = 0ULL;
    ctx->aod_expire_ms = 0ULL;
    ctx->aod_last_tick_ms = 0ULL;
    smart_aod_ext_t ext = ext_get_copy(ctx);
    ext.session_active = 0U;
    ext.session_start_ms = 0ULL;
    ext_put_copy(ctx, &ext);
}

static void apply_hw_aod_bri_locked(smart_aod_ctx_t *ctx, uint16_t ipc_cmd)
{
    smart_aod_ext_t ext = ext_get_copy(ctx);
    ctx->doze_bl_target = compute_doze_bl_hysteresis(ctx->doze_bl_target, ctx->ambient_lux);
    uint32_t dbv = doze_dbv_for_mode(&ext, ctx->doze_bl_target);
    ext.doze_dbv_hw = dbv;
    ext_put_copy(ctx, &ext);
    ctx->hw_blank_applied = 0U;
    ctx->last_written_doze = ctx->doze_bl_target;
    ctx->last_written_bri = dbv;
    notify_composer_ipc_locked(ctx, ipc_cmd);
}

static bool is_pocket_occluded_locked(const smart_aod_ctx_t *ctx)
{
    if (!ctx->policy.pocket_guard) return false;
    smart_aod_ext_t ext = ext_get_copy(ctx);
    return ext.pocket_latched != 0U;
}

static int write_state_locked(smart_aod_ctx_t *ctx, uint64_t now_ms, bool force_write)
{
    if (!ctx->vendor_dir[0]) return 0;
    char spath[384];
    snprintf(spath, sizeof(spath), "%s/smart_aod.state", ctx->vendor_dir);

    const char *st_str = "OFF";
    const char *mode_str = "OFF";
    uint32_t hz = 0U;
    uint64_t rem_ms = 0ULL;
    uint8_t pocket_occ = is_pocket_occluded_locked(ctx) ? 1U : 0U;
    if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ) {
        st_str = "ACTIVE_1HZ";
        mode_str = "ON";
        hz = ctx->policy.refresh_hz ? ctx->policy.refresh_hz : 1U;
        if (ctx->aod_expire_ms > now_ms) {
            rem_ms = ctx->aod_expire_ms - now_ms;
        }
    } else if (ctx->state == SMART_AOD_STATE_SCREEN_ON) {
        st_str = "SCREEN_ON";
        mode_str = "OFF";
    } else if (pocket_occ) {
        st_str = "POCKET_DARK_OFF";
        mode_str = "OFF";
    }

    smart_aod_ext_t ext = ext_get_copy(ctx);
    uint32_t target_mode = ctx->doze_bl_target ? ctx->doze_bl_target : 2U;
    uint32_t target_dbv = doze_dbv_for_mode(&ext, target_mode);

    char body[896];
    snprintf(body, sizeof(body),
             "version=%s\n"
             "state=%s\n"
             "aod_mode=%s\n"
             "force_aod_off=%u\n"
             "pocket_occluded=%u\n"
             "ambient_lux=%.1f\n"
             "doze_bl_target=%u\n"
             "doze_dbv_hw=%u\n"
             "refresh_hz=%u\n"
             "bri_hw=%u\n"
             "doze_bl=%u\n"
             "shift_dx=%d\n"
             "shift_dy=%d\n"
             "fp_shift_dx=%d\n"
             "fp_shift_dy=%d\n"
             "fp_ring_x_permil=%u\n"
             "fp_ring_y_permil=%u\n"
             "fp_ring_radius_px=%u\n"
             "clock_hhmm=%02u:%02u\n"
             "battery_pct=%u\n"
             "notif_badges=%u\n"
             "duration_ms=%u\n"
             "tap_dwell_ms=%u\n"
             "safety_fuse_ms=%u\n"
             "fuse_trips=%u\n"
             "remaining_ms=%llu\n"
             "last_trigger=%u\n"
             "activations=%llu\n"
             "auto_timeouts=%llu\n"
             "pocket_blocks=%llu\n"
             "forced_off_blocks=%llu\n"
             "bri0_enforcements=%llu\n",
             DIJUN_SMART_AOD_VERSION,
             st_str,
             mode_str,
             (unsigned)ctx->policy.force_aod_off,
             (unsigned)pocket_occ,
             (double)ctx->ambient_lux,
             target_mode,
             target_dbv,
             hz,
             ctx->last_written_bri,
             ctx->last_written_doze,
             ctx->shift_dx,
             ctx->shift_dy,
             ctx->fp_shift_dx,
             ctx->fp_shift_dy,
             DIJUN_SMART_AOD_FP_X_PERMIL,
             DIJUN_SMART_AOD_FP_Y_PERMIL,
             DIJUN_SMART_AOD_FP_RADIUS_PX,
             ctx->clock_hour % 24U,
             ctx->clock_min % 60U,
             ctx->battery_pct <= 100U ? ctx->battery_pct : 100U,
             ctx->notif_badges,
             ctx->policy.duration_ms,
             ext.tap_dwell_ms,
             ext.safety_fuse_ms,
             ext.fuse_trips,
             (unsigned long long)rem_ms,
             (unsigned)ctx->last_trigger,
             (unsigned long long)ctx->activations_total,
             (unsigned long long)ctx->auto_timeouts,
             (unsigned long long)ctx->pocket_blocks,
             (unsigned long long)ctx->forced_off_blocks,
             (unsigned long long)ctx->bri0_enforcements);
    if (!force_write && strcmp(ctx->last_state_snapshot, body) == 0) {
        return 0;
    }
    int rc = write_text_inplace(spath, body);
    if (rc == 0) {
        copy_str_safe(ctx->last_state_snapshot, sizeof(ctx->last_state_snapshot), body);
    }
    return rc;
}

int smart_aod_init(smart_aod_ctx_t *ctx, const char *vendor_dir, const char *sysfs_root)
{
    if (!ctx) return -EINVAL;
    memset(ctx, 0, sizeof(*ctx));
    pthread_mutex_init(&ctx->mu, NULL);
    copy_str_safe(ctx->vendor_dir, sizeof(ctx->vendor_dir),
                  (vendor_dir && vendor_dir[0]) ? vendor_dir : "/data/vendor/dijun");
    size_t vdlen = strlen(ctx->vendor_dir);
    if (vdlen > 1U && ctx->vendor_dir[vdlen - 1U] == '/' && ctx->vendor_dir[vdlen - 2U] != '/') {
        ctx->vendor_dir[vdlen - 1U] = '\0';
    }
    copy_str_safe(ctx->sysfs_root, sizeof(ctx->sysfs_root),
                  (sysfs_root && sysfs_root[0]) ? sysfs_root : "");
    size_t srlen = strlen(ctx->sysfs_root);
    if (srlen > 1U && ctx->sysfs_root[srlen - 1U] == '/' && ctx->sysfs_root[srlen - 2U] != '/') {
        ctx->sysfs_root[srlen - 1U] = '\0';
    }

    /* Default policy per 2026-11-28 decision: 5s 1Hz Smart AOD, BRI<=327, +/-8px */
    ctx->policy.aod_enabled = 1U;
    ctx->policy.force_aod_off = 0U;
    ctx->policy.raise_to_wake_aod = 1U;
    ctx->policy.single_tap_aod_5s = 1U;
    ctx->policy.pocket_guard = 1U;
    ctx->policy.duration_ms = DIJUN_SMART_AOD_DEFAULT_DUR_MS;
    ctx->policy.max_bri_hw = DIJUN_SMART_AOD_MAX_HW_BL;
    ctx->policy.refresh_hz = 1U;
    ctx->policy.pixel_shift_px = DIJUN_SMART_AOD_SHIFT_BOUND_PX;

    ctx->state = SMART_AOD_STATE_OFF;
    ctx->ambient_lux = 50.0f;
    ctx->doze_bl_target = 2U;
    ctx->battery_pct = 80U;
    ctx->prng_state = 0x517CC1B727220A95ULL;
    smart_aod_ext_t ext;
    ext_init_defaults(&ext, ctx);
    ext_put_copy(ctx, &ext);
    (void)smart_aod_reload_policy(ctx);
    return 0;
}

void smart_aod_destroy(smart_aod_ctx_t *ctx)
{
    if (!ctx) return;
    pthread_mutex_lock(&ctx->mu);
    if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ) {
        enforce_hw_blank_locked(ctx, true, DIJUN_AOD_CMD_DWELL_EXPIRE);
        ctx->state = SMART_AOD_STATE_OFF;
    }
    (void)write_state_locked(ctx, 0ULL, false);
    ext_release(ctx);
    pthread_mutex_unlock(&ctx->mu);
    pthread_mutex_destroy(&ctx->mu);
}

int smart_aod_reload_policy(smart_aod_ctx_t *ctx)
{
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);

    char p_smart[384], p_gest[384], p_default[384], p_legacy[384], p_ro[384];
    char buf[DIJUN_SMART_AOD_CONF_BUF_BYTES];
    snprintf(p_smart, sizeof(p_smart), "%s/smart_aod.conf", ctx->vendor_dir);
    snprintf(p_gest, sizeof(p_gest), "%s/aod_gesture.conf", ctx->vendor_dir);
    snprintf(p_default, sizeof(p_default), "%s/aod_default.conf", ctx->vendor_dir);
    snprintf(p_legacy, sizeof(p_legacy), "%s/aod.conf", ctx->vendor_dir);
    snprintf(p_ro, sizeof(p_ro), "/vendor/etc/dijun/smart_aod.conf.default");

    smart_aod_ext_t ext = ext_get_copy(ctx);
    uint8_t saved_session_active = ext.session_active;
    uint64_t saved_session_start = ext.session_start_ms;
    uint32_t saved_fuse_trips = ext.fuse_trips;
    uint8_t saved_pocket_latch = ext.pocket_latched;
    uint8_t saved_locked_valid = ext.prev_locked_off_valid;
    uint8_t saved_locked_off = ext.prev_locked_off;
    uint8_t saved_fp_cleared = ext.fp_cleared_force_off;

    /* Reset defaults before layering configs */
    ctx->policy.aod_enabled = 1U;
    ctx->policy.force_aod_off = 0U;
    ctx->policy.raise_to_wake_aod = 1U;
    ctx->policy.single_tap_aod_5s = 1U;
    ctx->policy.pocket_guard = 1U;
    ctx->policy.duration_ms = DIJUN_SMART_AOD_DEFAULT_DUR_MS;
    ctx->policy.max_bri_hw = DIJUN_SMART_AOD_MAX_HW_BL;
    ctx->policy.refresh_hz = 1U;
    ctx->policy.pixel_shift_px = DIJUN_SMART_AOD_SHIFT_BOUND_PX;

    ext.tap_dwell_ms = DIJUN_SMART_AOD_DEFAULT_DUR_MS;
    ext.safety_fuse_ms = SMART_AOD_SAFETY_FUSE_DEFAULT_MS;
    ext.lbm_dbv_level = SMART_AOD_DOZE_LBM_DBV;
    ext.hbm_dbv_level = SMART_AOD_DOZE_HBM_DBV_SAFE;
    ext.pocket_lux_max = SMART_AOD_DEFAULT_POCKET_LUX;
    ext.nonui_pocket_mode = 1U;
    ext.session_active = saved_session_active;
    ext.session_start_ms = saved_session_start;
    ext.fuse_trips = saved_fuse_trips;
    ext.pocket_latched = saved_pocket_latch;
    ext.prev_locked_off_valid = saved_locked_valid;
    ext.prev_locked_off = saved_locked_off;
    ext.fp_cleared_force_off = saved_fp_cleared;
    bool explicit_hbm_dbv = false;
    bool gest_disabled_aod = false;
    bool gest_forced_off = false;

    const char *files[4] = { p_ro, p_default, p_gest, p_smart };
    for (int i = 0; i < 4; ++i) {
        if (read_small_file(files[i], buf, sizeof(buf)) > 0) {
            uint32_t v = 0U;
            float fv = 0.0f;
            if (parse_u32_kv(buf, "aod_enabled", &v) == 0 ||
                parse_u32_kv(buf, "AOD", &v) == 0 ||
                (i == 1 && parse_u32_kv(buf, "enable", &v) == 0)) {
                ctx->policy.aod_enabled = v ? 1U : 0U;
                if (i == 2 && v == 0U) gest_disabled_aod = true;
            }
            if ((i == 2 || i == 3) && parse_u32_kv(buf, "enable", &v) == 0 && v == 0U) {
                ctx->policy.aod_enabled = 0U;
                if (i == 2) gest_disabled_aod = true;
            }
            if (parse_u32_kv(buf, "force_aod_off", &v) == 0) {
                ctx->policy.force_aod_off = v ? 1U : 0U;
                if (i == 2 && v != 0U) gest_forced_off = true;
            }
            if (parse_u32_kv(buf, "force_off", &v) == 0 && v != 0U) {
                ctx->policy.force_aod_off = 1U;
                if (i == 2) gest_forced_off = true;
            }
            if (parse_u32_kv(buf, "raise_to_wake_aod", &v) == 0) {
                ctx->policy.raise_to_wake_aod = v ? 1U : 0U;
            }
            if (parse_u32_kv(buf, "single_tap_aod_5s", &v) == 0) {
                ctx->policy.single_tap_aod_5s = v ? 1U : 0U;
            }
            if (parse_u32_kv(buf, "pocket_guard", &v) == 0) {
                ctx->policy.pocket_guard = v ? 1U : 0U;
            }
            if (parse_u32_kv(buf, "nonui_pocket_mode", &v) == 0) {
                ext.nonui_pocket_mode = (v == 2U) ? 2U : 1U;
            }
            if (parse_float_kv_aod(buf, "pocket_lux_max", &fv) == 0) {
                if (fv > 100.0f) fv = 100.0f;
                ext.pocket_lux_max = fv;
            }
            /* Strict 5000ms tap dwell vs 180000ms safety hard-fuse separation:
             * - Legacy aod_gesture.conf (i==2) aod_duration_ms=5000 ONLY configures tap_dwell_ms,
             *   NEVER clobbers safety_fuse_ms (180000ms authoritative in smart_aod.conf, i==3).
             * - Values > 15000ms configure safety_fuse_ms without clobbering tap_dwell_ms. */
            if (parse_u32_kv(buf, "aod_duration_ms", &v) == 0 ||
                parse_u32_kv(buf, "duration_ms", &v) == 0) {
                if (v > DIJUN_SMART_AOD_MAX_DUR_MS) {
                    if (v > SMART_AOD_SAFETY_FUSE_MAX_MS) v = SMART_AOD_SAFETY_FUSE_MAX_MS;
                    ext.safety_fuse_ms = v;
                } else {
                    if (v < DIJUN_SMART_AOD_MIN_DUR_MS) v = DIJUN_SMART_AOD_MIN_DUR_MS;
                    ext.tap_dwell_ms = v;
                }
            }
            if (parse_u32_kv(buf, "tap_duration_ms", &v) == 0 ||
                parse_u32_kv(buf, "tap_dwell_ms", &v) == 0 ||
                parse_u32_kv(buf, "single_tap_duration_ms", &v) == 0) {
                if (v < DIJUN_SMART_AOD_MIN_DUR_MS) v = DIJUN_SMART_AOD_MIN_DUR_MS;
                if (v > DIJUN_SMART_AOD_MAX_DUR_MS) v = DIJUN_SMART_AOD_MAX_DUR_MS;
                ext.tap_dwell_ms = v;
            }
            if (parse_u32_kv(buf, "max_dwell_ms", &v) == 0 ||
                parse_u32_kv(buf, "safety_fuse_ms", &v) == 0 ||
                parse_u32_kv(buf, "hard_fuse_ms", &v) == 0) {
                if (v < DIJUN_SMART_AOD_MIN_DUR_MS) v = DIJUN_SMART_AOD_MIN_DUR_MS;
                if (v > SMART_AOD_SAFETY_FUSE_MAX_MS) v = SMART_AOD_SAFETY_FUSE_MAX_MS;
                ext.safety_fuse_ms = v;
            }
            if (parse_u32_kv(buf, "aod_max_bri_hw", &v) == 0 ||
                parse_u32_kv(buf, "max_hw_bl", &v) == 0) {
                uint32_t raw_bl = v;
                if (v < 1U) v = 1U;
                if (v > DIJUN_SMART_AOD_MAX_HW_BL) v = DIJUN_SMART_AOD_MAX_HW_BL;
                ctx->policy.max_bri_hw = v;
                if (!explicit_hbm_dbv) {
                    ext.hbm_dbv_level = (raw_bl >= SMART_AOD_DOZE_HBM_DBV_PANEL)
                                            ? SMART_AOD_DOZE_HBM_DBV_PANEL
                                            : v;
                }
            }
            if (parse_u32_kv(buf, "aod_hbm_dbv", &v) == 0) {
                explicit_hbm_dbv = true;
                if (v >= SMART_AOD_DOZE_HBM_DBV_PANEL) {
                    ext.hbm_dbv_level = SMART_AOD_DOZE_HBM_DBV_PANEL;
                } else if (v <= SMART_AOD_DOZE_LBM_DBV) {
                    ext.hbm_dbv_level = SMART_AOD_DOZE_LBM_DBV;
                } else {
                    ext.hbm_dbv_level = SMART_AOD_DOZE_HBM_DBV_SAFE;
                }
            }
            if (parse_u32_kv(buf, "pixel_shift_px", &v) == 0) {
                if (v > DIJUN_SMART_AOD_SHIFT_BOUND_PX) v = DIJUN_SMART_AOD_SHIFT_BOUND_PX;
                ctx->policy.pixel_shift_px = (uint8_t)v;
            }
        }
    }

    /* Align with composer_vdi dijun_vdi_aod_is_enabled(): explicit hard-off in aod_gesture.conf
     * must never be overwritten back to enabled by the default seeded smart_aod.conf. */
    if (gest_disabled_aod) {
        ctx->policy.aod_enabled = 0U;
    }
    if (gest_forced_off) {
        ctx->policy.force_aod_off = 1U;
    }

    /* Legacy / seal-off burn-in shield:
     * - force_off=1 / force_aod_off=1 unconditionally sets hard force_aod_off=1 (blocks AOD & FP_PRESS).
     * - enable=0 / AOD=0 disables AOD softly (aod_enabled=0) while keeping blind-unlock FP_PRESS
     *   usable via need_unseal_aod (parity with aod_gesture.conf & composer_vdi). */
    if (read_small_file(p_legacy, buf, sizeof(buf)) > 0) {
        uint32_t legacy_en = 1U;
        uint32_t legacy_foff = 0U;
        uint32_t legacy_fuse = 0U;
        if (parse_u32_kv(buf, "max_dwell_ms", &legacy_fuse) == 0 ||
            parse_u32_kv(buf, "safety_fuse_ms", &legacy_fuse) == 0) {
            if (legacy_fuse < DIJUN_SMART_AOD_MIN_DUR_MS) legacy_fuse = DIJUN_SMART_AOD_MIN_DUR_MS;
            if (legacy_fuse > SMART_AOD_SAFETY_FUSE_MAX_MS) legacy_fuse = SMART_AOD_SAFETY_FUSE_MAX_MS;
            ext.safety_fuse_ms = legacy_fuse;
        }
        if ((parse_u32_kv(buf, "enable", &legacy_en) == 0 && legacy_en == 0U) ||
            (parse_u32_kv(buf, "AOD", &legacy_en) == 0 && legacy_en == 0U)) {
            ctx->policy.aod_enabled = 0U;
        }
        if ((parse_u32_kv(buf, "force_off", &legacy_foff) == 0 && legacy_foff != 0U) ||
            (parse_u32_kv(buf, "force_aod_off", &legacy_foff) == 0 && legacy_foff != 0U)) {
            ctx->policy.force_aod_off = 1U;
        }
    }

    /* Hard OLED burn-in red-line: unattended_mode=1 unconditionally forces AOD=OFF & BRI=0 */
    {
        char p_unatt[384], ubuf[256];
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

    if (ext.tap_dwell_ms > ext.safety_fuse_ms) {
        ext.tap_dwell_ms = ext.safety_fuse_ms;
    }
    ctx->policy.duration_ms = ext.tap_dwell_ms;
    ext.lbm_dbv_level = (ctx->policy.max_bri_hw < SMART_AOD_DOZE_LBM_DBV)
                            ? ctx->policy.max_bri_hw
                            : SMART_AOD_DOZE_LBM_DBV;
    ext.doze_dbv_hw = doze_dbv_for_mode(&ext, ctx->doze_bl_target ? ctx->doze_bl_target : 2U);
    update_pocket_latch_locked(ctx, &ext);
    uint8_t now_locked_off = (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) ? 1U : 0U;
    bool newly_locked_off = (now_locked_off != 0U) &&
                            (!saved_locked_valid || saved_locked_off == 0U);
    bool newly_unlocked = (now_locked_off == 0U) &&
                          (saved_locked_valid != 0U && saved_locked_off != 0U);
    ext.prev_locked_off_valid = 1U;
    ext.prev_locked_off = now_locked_off;
    if (now_locked_off && (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ || newly_locked_off)) {
        ext.fp_cleared_force_off = 0U;
    }
    ext_put_copy(ctx, &ext);

    if (now_locked_off) {
        bool was_active = (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ);
        if (was_active) {
            ctx->state = SMART_AOD_STATE_OFF;
        }
        /* Always send DIJUN_AOD_CMD_FORCE_OFF(force_off=1) on 0->1 disable transition even when
         * hw_blank_applied was already set by a prior ALS_PROX sleep event, so composer_vdi exits
         * hardware DOZE/GRAM cleanly instead of freezing the last frame on screen. */
        enforce_hw_blank_locked(ctx, was_active || newly_locked_off, DIJUN_AOD_CMD_FORCE_OFF);
    } else {
        if (newly_unlocked) {
            notify_composer_ipc_locked(ctx, DIJUN_AOD_CMD_FORCE_OFF);
        }
        if (saved_pocket_latch != ext.pocket_latched &&
            ctx->state != SMART_AOD_STATE_SCREEN_ON) {
            notify_composer_ipc_locked(ctx, DIJUN_AOD_CMD_POCKET);
        }
    }
    (void)write_state_locked(ctx, 0ULL, false);
    pthread_mutex_unlock(&ctx->mu);
    return 0;
}

int smart_aod_force_off(smart_aod_ctx_t *ctx, bool lock_off)
{
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    ctx->policy.force_aod_off = lock_off ? 1U : 0U;
    smart_aod_ext_t ext = ext_get_copy(ctx);
    ext.prev_locked_off_valid = 1U;
    ext.prev_locked_off = (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) ? 1U : 0U;
    if (lock_off) {
        ext.fp_cleared_force_off = 0U;
    }
    ext_put_copy(ctx, &ext);
    if (lock_off) {
        if (ctx->state != SMART_AOD_STATE_SCREEN_ON) {
            ctx->state = SMART_AOD_STATE_OFF;
        }
        enforce_hw_blank_locked(ctx, true, DIJUN_AOD_CMD_FORCE_OFF);
    } else {
        notify_composer_ipc_locked(ctx, DIJUN_AOD_CMD_FORCE_OFF);
    }
    (void)write_state_locked(ctx, 0ULL, true);
    pthread_mutex_unlock(&ctx->mu);
    return 0;
}

void smart_aod_update_env(smart_aod_ctx_t *ctx, uint8_t prox_near, float ambient_lux,
                          uint8_t screen_on)
{
    if (!ctx) return;
    pthread_mutex_lock(&ctx->mu);
    smart_aod_ext_t ext = ext_get_copy(ctx);
    uint8_t prev_pocket = (ctx->policy.pocket_guard && ext.pocket_latched) ? 1U : 0U;
    uint32_t prev_doze = ctx->doze_bl_target ? ctx->doze_bl_target : 2U;

    ctx->prox_near = prox_near ? 1U : 0U;
    /* Preserve last valid ambient_lux on NaN / Inf / negative input */
    if (isfinite(ambient_lux) && ambient_lux >= 0.0f) {
        ctx->ambient_lux = (ambient_lux > SMART_AOD_MAX_LUX_CLAMP)
                               ? SMART_AOD_MAX_LUX_CLAMP
                               : ambient_lux;
    }
    ctx->doze_bl_target = compute_doze_bl_hysteresis(prev_doze, ctx->ambient_lux);
    ext.doze_dbv_hw = doze_dbv_for_mode(&ext, ctx->doze_bl_target);
    update_pocket_latch_locked(ctx, &ext);
    uint8_t now_pocket = (ctx->policy.pocket_guard && ext.pocket_latched) ? 1U : 0U;
    if (screen_on) {
        ext.session_active = 0U;
        ext.session_start_ms = 0ULL;
    }
    ext_put_copy(ctx, &ext);

    if (screen_on) {
        ctx->state = SMART_AOD_STATE_SCREEN_ON;
        ctx->hw_blank_applied = 0U;
        ctx->aod_start_ms = 0ULL;
        ctx->aod_expire_ms = 0ULL;
        ctx->shift_dx = 0;
        ctx->shift_dy = 0;
        ctx->fp_shift_dx = 0;
        ctx->fp_shift_dy = 0;
    } else if (ctx->state == SMART_AOD_STATE_SCREEN_ON) {
        uint16_t off_cmd = (ctx->policy.force_aod_off || !ctx->policy.aod_enabled)
                               ? DIJUN_AOD_CMD_FORCE_OFF
                               : DIJUN_AOD_CMD_ALS_PROX;
        ctx->state = SMART_AOD_STATE_OFF;
        enforce_hw_blank_locked(ctx, true, off_cmd);
    } else if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ && now_pocket) {
        ctx->pocket_blocks++;
        ctx->state = SMART_AOD_STATE_OFF;
        enforce_hw_blank_locked(ctx, true, DIJUN_AOD_CMD_POCKET);
        (void)write_state_locked(ctx, 0ULL, true);
    } else if (!screen_on && !ctx->policy.force_aod_off && ctx->policy.aod_enabled) {
        if (now_pocket != prev_pocket) {
            notify_composer_ipc_locked(ctx, DIJUN_AOD_CMD_POCKET);
            (void)write_state_locked(ctx, 0ULL, true);
        } else if (ctx->doze_bl_target != prev_doze) {
            if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ) {
                ctx->last_written_doze = ctx->doze_bl_target;
                ctx->last_written_bri = ext.doze_dbv_hw;
            }
            notify_composer_ipc_locked(ctx, DIJUN_AOD_CMD_ALS_PROX);
            (void)write_state_locked(ctx, 0ULL, true);
        }
    }
    pthread_mutex_unlock(&ctx->mu);
}

void smart_aod_update_metadata(smart_aod_ctx_t *ctx, uint32_t hour, uint32_t min,
                               uint32_t battery_pct, uint32_t notif_badges)
{
    if (!ctx) return;
    pthread_mutex_lock(&ctx->mu);
    ctx->clock_hour = hour % 24U;
    ctx->clock_min = min % 60U;
    ctx->battery_pct = (battery_pct <= 100U) ? battery_pct : 100U;
    ctx->notif_badges = notif_badges;
    pthread_mutex_unlock(&ctx->mu);
}

static int activate_aod_locked(smart_aod_ctx_t *ctx, smart_aod_trigger_t trig, uint64_t now_ms)
{
    if (ctx->state == SMART_AOD_STATE_SCREEN_ON) return 0;
    if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) {
        ctx->forced_off_blocks++;
        enforce_hw_blank_locked(ctx, false, DIJUN_AOD_CMD_FORCE_OFF);
        (void)write_state_locked(ctx, now_ms, false);
        return 0;
    }
    if (trig == SMART_AOD_TRIG_RAISE_WRIST && !ctx->policy.raise_to_wake_aod) return 0;
    if (trig == SMART_AOD_TRIG_SINGLE_TAP && !ctx->policy.single_tap_aod_5s) return 0;
    if (is_pocket_occluded_locked(ctx)) {
        ctx->pocket_blocks++;
        return 0;
    }

    smart_aod_ext_t ext = ext_get_copy(ctx);
    uint32_t tap_ms = ext.tap_dwell_ms ? ext.tap_dwell_ms : ctx->policy.duration_ms;
    uint32_t fuse_ms = ext.safety_fuse_ms ? ext.safety_fuse_ms : SMART_AOD_SAFETY_FUSE_DEFAULT_MS;
    if (fuse_ms > SMART_AOD_SAFETY_FUSE_MAX_MS) fuse_ms = SMART_AOD_SAFETY_FUSE_MAX_MS;
    if (tap_ms > fuse_ms) tap_ms = fuse_ms;

    if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ && ext.session_active) {
        if (now_ms >= ext.session_start_ms &&
            (now_ms - ext.session_start_ms) >= (uint64_t)fuse_ms) {
            /* 180000ms hard safety fuse tripped during continuous re-triggering */
            ext.fuse_trips++;
            ext.session_active = 0U;
            ext.session_start_ms = 0ULL;
            ext_put_copy(ctx, &ext);
            ctx->auto_timeouts++;
            ctx->state = SMART_AOD_STATE_OFF;
            enforce_hw_blank_locked(ctx, true, DIJUN_AOD_CMD_DWELL_EXPIRE);
            (void)write_state_locked(ctx, now_ms, true);
            return 0;
        }
    } else {
        ext.session_active = 1U;
        ext.session_start_ms = now_ms;
    }
    uint64_t hard_deadline = sat_add_u64(ext.session_start_ms, (uint64_t)fuse_ms);
    uint64_t tap_deadline = sat_add_u64(now_ms, (uint64_t)tap_ms);
    if (tap_deadline > hard_deadline) {
        tap_deadline = hard_deadline;
    }
    ext_put_copy(ctx, &ext);

    ctx->prng_state ^= (now_ms + 0x9E3779B97F4A7C15ULL);
    ctx->aod_1hz_ticks = 0U;
    pick_pixel_shift_locked(ctx);
    ctx->state = SMART_AOD_STATE_ACTIVE_1HZ;
    ctx->last_trigger = trig;
    ctx->aod_start_ms = now_ms;
    ctx->aod_expire_ms = tap_deadline;
    ctx->aod_last_tick_ms = now_ms;
    ctx->activations_total++;
    if (trig == SMART_AOD_TRIG_RAISE_WRIST) ctx->activations_raise++;
    if (trig == SMART_AOD_TRIG_SINGLE_TAP) ctx->activations_tap++;

    apply_hw_aod_bri_locked(ctx, DIJUN_AOD_CMD_TAP_WAKE);
    (void)write_state_locked(ctx, now_ms, true);
    return 1;
}

int smart_aod_trigger(smart_aod_ctx_t *ctx, smart_aod_trigger_t trig, uint64_t now_ms)
{
    if (!ctx || trig == SMART_AOD_TRIG_NONE) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    int rc = activate_aod_locked(ctx, trig, now_ms);
    pthread_mutex_unlock(&ctx->mu);
    return rc;
}

int smart_aod_feed_imu(smart_aod_ctx_t *ctx, const smart_aod_imu_sample_t *sample)
{
    if (!ctx || !sample) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    int activated = 0;

    /* lsm6dsvq320x lift-to-wake classifier:
     *   1) Device rested flat/near-flat (pitch <= 15 deg, az >= 7.5 m/s^2)
     *   2) Raised into viewing posture (pitch in [25..78] deg, ay >= 3.5 m/s^2)
     *      within 2500 ms and respecting 1200 ms re-trigger cooldown.
     */
    bool is_flat = (sample->pitch_deg >= -15.0f && sample->pitch_deg <= 15.0f &&
                    sample->az_mps2 >= 7.5f);
    bool is_raised = (sample->pitch_deg >= 25.0f && sample->pitch_deg <= 78.0f &&
                      sample->ay_mps2 >= 3.5f);

    if (is_flat) {
        ctx->imu_was_flat = 1U;
        ctx->imu_flat_ts_ms = sample->ts_ms;
    } else if (ctx->imu_was_flat && is_raised) {
        uint64_t dt = (sample->ts_ms >= ctx->imu_flat_ts_ms)
                          ? (sample->ts_ms - ctx->imu_flat_ts_ms)
                          : 0ULL;
        bool cooldown_ok = (ctx->last_raise_ms == 0ULL) ||
                           (sample->ts_ms >= ctx->last_raise_ms &&
                            (sample->ts_ms - ctx->last_raise_ms) >= 1200ULL);
        ctx->imu_was_flat = 0U;
        if (dt <= 2500ULL && cooldown_ok) {
            ctx->last_raise_ms = sample->ts_ms;
            activated = activate_aod_locked(ctx, SMART_AOD_TRIG_RAISE_WRIST, sample->ts_ms);
        }
    }

    pthread_mutex_unlock(&ctx->mu);
    return activated;
}

int smart_aod_tick(smart_aod_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx) return -1;
    pthread_mutex_lock(&ctx->mu);
    int next_timeout_ms = -1; /* Infinite event-blocking wait -> allows s2idle */

    if (ctx->state == SMART_AOD_STATE_ACTIVE_1HZ) {
        smart_aod_ext_t ext = ext_get_copy(ctx);
        uint32_t fuse_ms = ext.safety_fuse_ms ? ext.safety_fuse_ms : SMART_AOD_SAFETY_FUSE_DEFAULT_MS;
        bool fuse_expired = (ext.session_active && now_ms >= ext.session_start_ms &&
                             (now_ms - ext.session_start_ms) >= (uint64_t)fuse_ms);
        if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled ||
            is_pocket_occluded_locked(ctx) || now_ms >= ctx->aod_expire_ms || fuse_expired) {
            uint16_t end_cmd = DIJUN_AOD_CMD_DWELL_EXPIRE;
            if (ctx->policy.force_aod_off || !ctx->policy.aod_enabled) {
                end_cmd = DIJUN_AOD_CMD_FORCE_OFF;
            } else if (is_pocket_occluded_locked(ctx)) {
                ctx->pocket_blocks++;
                end_cmd = DIJUN_AOD_CMD_POCKET;
            } else {
                if (fuse_expired) {
                    ext.fuse_trips++;
                    ext_put_copy(ctx, &ext);
                }
                ctx->auto_timeouts++;
            }
            ctx->state = SMART_AOD_STATE_OFF;
            enforce_hw_blank_locked(ctx, true, end_cmd);
            (void)write_state_locked(ctx, now_ms, true);
            next_timeout_ms = -1;
        } else {
            if (now_ms >= sat_add_u64(ctx->aod_last_tick_ms, DIJUN_SMART_AOD_TICK_MS)) {
                ctx->aod_last_tick_ms = now_ms;
                ctx->aod_1hz_ticks++;
                pick_pixel_shift_locked(ctx);
                apply_hw_aod_bri_locked(ctx, DIJUN_AOD_CMD_MINUTE_TICK);
                (void)write_state_locked(ctx, now_ms, true);
            }
            uint64_t rem_expire = ctx->aod_expire_ms - now_ms;
            if (ext.session_active) {
                uint64_t hard_dl = sat_add_u64(ext.session_start_ms, (uint64_t)fuse_ms);
                if (hard_dl > now_ms && (hard_dl - now_ms) < rem_expire) {
                    rem_expire = hard_dl - now_ms;
                }
            }
            uint64_t next_1hz = sat_add_u64(ctx->aod_last_tick_ms, DIJUN_SMART_AOD_TICK_MS);
            uint64_t rem_tick = (next_1hz > now_ms) ? (next_1hz - now_ms) : 10ULL;
            uint64_t wait_ms = (rem_expire < rem_tick) ? rem_expire : rem_tick;
            if (wait_ms > DIJUN_SMART_AOD_TICK_MS) wait_ms = DIJUN_SMART_AOD_TICK_MS;
            next_timeout_ms = (int)wait_ms;
        }
    }

    pthread_mutex_unlock(&ctx->mu);
    return next_timeout_ms;
}

int smart_aod_write_state(smart_aod_ctx_t *ctx, uint64_t now_ms)
{
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    int rc = write_state_locked(ctx, now_ms, true);
    pthread_mutex_unlock(&ctx->mu);
    return rc;
}

bool smart_aod_is_fp_pocket_blocked(smart_aod_ctx_t *ctx)
{
    if (!ctx) return true;
    pthread_mutex_lock(&ctx->mu);
    smart_aod_ext_t ext = ext_get_copy(ctx);
    bool blocked = (ctx->policy.pocket_guard && ext.pocket_latched != 0U) ||
                   (ctx->prox_near != 0U && ext.nonui_pocket_mode == 2U);
    pthread_mutex_unlock(&ctx->mu);
    return blocked;
}

bool smart_aod_is_fp_pocket_blocked_live(smart_aod_ctx_t *ctx,
                                         bool prox_valid, uint8_t live_prox_near,
                                         bool lux_valid, float live_ambient_lux)
{
    if (!ctx) return true;
    pthread_mutex_lock(&ctx->mu);
    smart_aod_ext_t ext = ext_get_copy(ctx);
    bool blocked = false;
    if (!prox_valid) {
        blocked = (ctx->policy.pocket_guard && ext.pocket_latched != 0U) ||
                  (ctx->prox_near != 0U && ext.nonui_pocket_mode == 2U);
    } else if (live_prox_near != 0U) {
        float eff_lux = (lux_valid && isfinite(live_ambient_lux) && live_ambient_lux >= 0.0f)
                            ? live_ambient_lux
                            : ctx->ambient_lux;
        float enter_max = (isfinite(ext.pocket_lux_max) && ext.pocket_lux_max >= 0.0f)
                              ? ext.pocket_lux_max
                              : SMART_AOD_DEFAULT_POCKET_LUX;
        float exit_max = enter_max + SMART_AOD_POCKET_LUX_HYST_ADD;
        if (ext.nonui_pocket_mode == 2U) {
            blocked = true;
        } else if (ctx->policy.pocket_guard && isfinite(eff_lux)) {
            if (eff_lux <= enter_max) {
                blocked = true;
            } else if (ext.pocket_latched != 0U && eff_lux <= exit_max) {
                blocked = true;
            }
        }
    }
    pthread_mutex_unlock(&ctx->mu);
    return blocked;
}

uint8_t smart_aod_get_nonui_pocket_mode(smart_aod_ctx_t *ctx)
{
    if (!ctx) return 1U;
    pthread_mutex_lock(&ctx->mu);
    smart_aod_ext_t ext = ext_get_copy(ctx);
    uint8_t mode = (ext.nonui_pocket_mode == 2U) ? 2U : 1U;
    pthread_mutex_unlock(&ctx->mu);
    return mode;
}

int smart_aod_clear_stale_fp_pocket(smart_aod_ctx_t *ctx,
                                    bool prox_valid, uint8_t live_prox_near,
                                    bool lux_valid, float live_ambient_lux)
{
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    smart_aod_ext_t ext = ext_get_copy(ctx);
    if (!ext.pocket_latched) {
        pthread_mutex_unlock(&ctx->mu);
        return 0;
    }
    if (!prox_valid) {
        pthread_mutex_unlock(&ctx->mu);
        return 0;
    }
    float enter_max = (isfinite(ext.pocket_lux_max) && ext.pocket_lux_max >= 0.0f)
                          ? ext.pocket_lux_max
                          : SMART_AOD_DEFAULT_POCKET_LUX;
    float exit_max = enter_max + SMART_AOD_POCKET_LUX_HYST_ADD;
    bool clear_now = (live_prox_near == 0U);
    if (!clear_now && ext.nonui_pocket_mode != 2U &&
        lux_valid && isfinite(live_ambient_lux) && live_ambient_lux > exit_max) {
        clear_now = true;
    }
    if (!clear_now) {
        pthread_mutex_unlock(&ctx->mu);
        return 0;
    }
    ctx->prox_near = live_prox_near ? 1U : 0U;
    if (lux_valid && isfinite(live_ambient_lux) && live_ambient_lux >= 0.0f) {
        ctx->ambient_lux = (live_ambient_lux > SMART_AOD_MAX_LUX_CLAMP)
                               ? SMART_AOD_MAX_LUX_CLAMP
                               : live_ambient_lux;
    }
    ext.pocket_latched = 0U;
    ext_put_copy(ctx, &ext);
    /* Explicitly send force_off=0 & prox_near=0 so composer_vdi clears v->aod_pocket_occluded
     * without aborting early on msg->force_off even when aod_enabled==0. */
    int rc = notify_composer_ipc_locked_opts(ctx, DIJUN_AOD_CMD_POCKET, 0, 0, 1);
    pthread_mutex_unlock(&ctx->mu);
    return rc;
}

int smart_aod_send_fp_ipc(smart_aod_ctx_t *ctx, bool pressed)
{
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    if (pressed && ctx->policy.force_aod_off != 0U) {
        ctx->forced_off_blocks++;
        pthread_mutex_unlock(&ctx->mu);
        return -EPERM;
    }
    smart_aod_ext_t ext = ext_get_copy(ctx);
    int rc = 0;
    if (pressed) {
        bool need_unseal_aod = (ctx->policy.aod_enabled == 0U && ctx->policy.force_aod_off == 0U);
        int pre_rc = 0;
        if (need_unseal_aod) {
            /* Temporarily clear composer_vdi v->aod_force_off so blind-unlock FP_PRESS runs;
             * composer_vdi aod_is_enabled_internal() still reads smart_aod.conf aod_enabled=0. */
            pre_rc = notify_composer_ipc_locked_opts(ctx, DIJUN_AOD_CMD_FORCE_OFF, 0, -1, 1);
        }
        rc = notify_composer_ipc_locked_opts(ctx, (uint16_t)DIJUN_AOD_CMD_FP_PRESS, 0, 0, 1);
        if (rc > 0 && need_unseal_aod) {
            ext.fp_cleared_force_off = 1U;
            ext_put_copy(ctx, &ext);
        } else if (pre_rc > 0 && rc <= 0 && need_unseal_aod) {
            /* Roll back unseal if FP_PRESS itself failed to deliver (e.g. transient EAGAIN) */
            (void)notify_composer_ipc_locked_opts(ctx, DIJUN_AOD_CMD_FORCE_OFF, 1, -1, 1);
        }
    } else {
        rc = notify_composer_ipc_locked_opts(ctx, (uint16_t)DIJUN_AOD_CMD_FP_RELEASE,
                                             ctx->policy.force_aod_off ? 1 : 0, -1, 1);
        if (ext.fp_cleared_force_off != 0U) {
            ext.fp_cleared_force_off = 0U;
            ext_put_copy(ctx, &ext);
            if (ctx->policy.aod_enabled == 0U || ctx->policy.force_aod_off != 0U) {
                /* Re-seal composer_vdi v->aod_force_off=1 after restoring OFF (harmless if ON). */
                (void)notify_composer_ipc_locked_opts(ctx, DIJUN_AOD_CMD_FORCE_OFF, 1, -1, 1);
            }
        }
    }
    pthread_mutex_unlock(&ctx->mu);
    return rc;
}
