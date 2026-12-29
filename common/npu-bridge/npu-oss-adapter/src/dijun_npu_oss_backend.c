/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_npu_oss_backend.c - Independent pure C11 reversible dual-backend
 * adapter between mainline dijun_npu_bridge / OHOS NNRT HDI v2.1 and
 * xring-npu-ctl / libxring_npu_nnrt.
 */
#define _GNU_SOURCE
#include "dijun_npu_oss_backend.h"
#include "dijun_npu_ocm.h"
#include "dijun_vdsp_pil.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_DMA_BUF_IOCTL_SYNC       0x40086200u
#define DIJUN_DMA_BUF_SYNC_READ        (1ull << 0)
#define DIJUN_DMA_BUF_SYNC_WRITE       (2ull << 0)
#define DIJUN_DMA_BUF_SYNC_START       (0ull << 2)
#define DIJUN_DMA_BUF_SYNC_END         (1ull << 2)

#define DIJUN_NPU_OPP_LOW_MHZ          177u
#define DIJUN_NPU_OPP_MID_LOW_MHZ      355u
#define DIJUN_NPU_OPP_BALANCED_MHZ     538u
#define DIJUN_NPU_OPP_HIGH_MHZ         855u
#define DIJUN_NPU_OPP_MAX_MHZ          1200u
#define DIJUN_NPU_VIP_SRAM_TOTAL_BYTES (10u * 1024u * 1024u)

struct dijun_npu_dual_slot {
    bool                             in_use;
    uint32_t                         handle;
    uint32_t                         flags;
    uint8_t                         *nbg_copy;
    size_t                           nbg_len;
    struct dijun_npu_oss_model_meta  meta;
    bool                             oss_checked;
    bool                             oss_supported;
    int32_t                          oss_support_rc;
    enum dijun_npu_fallback_reason   fallback_reason;
    bool                             stock_loaded;
    uint32_t                         stock_handle;
};

struct dijun_npu_dual_ctx {
    pthread_mutex_t            lock;
    atomic_uint                mode_atomic;
    bool                       allow_any_hw_target;
    struct dijun_npu_oss_ops   oss_ops;
    struct dijun_npu_stock_ops stock_ops;
    struct dijun_npu_ocm_pool *ocm_pool;
    struct dijun_vdsp_pil_ctx *vdsp_pil;
    uint32_t                   idle_grace_ms;
    uint64_t                   last_activity_us;
    bool                       hw_possibly_awake;
    uint32_t                   current_freq_mhz;
    uint64_t                   stock_calls;
    uint64_t                   oss_calls;
    uint64_t                   oss_success;
    uint64_t                   fallback_calls;
    uint64_t                   fail_closed_rejects;
    uint64_t                   ts_hw_glitches_caught;
    uint32_t                   mode_switches;
    enum dijun_npu_fallback_reason last_fallback_reason_code;
    int32_t                    last_fallback_err;
    uint32_t                   last_fallback_nbg_ver;
    char                       last_fallback_reason[96];
    struct dijun_npu_dual_slot slots[DIJUN_NPU_OSS_MAX_SLOTS];
};

static uint64_t mono_now_us(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000) +
           (uint64_t)ts.tv_nsec / UINT64_C(1000);
}

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int validate_safe_file_path(const char *path)
{
    size_t len;
    if (!path || path[0] == '\0') {
        return -EINVAL;
    }
    len = strlen(path);
    if (len >= 512u) {
        return -ENAMETOOLONG;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7fu) {
            return -EINVAL;
        }
        if (c == '/' && i + 1u < len && path[i + 1u] == '/') {
            return -EINVAL;
        }
        if (c == '.' && i + 1u < len && path[i + 1u] == '.') {
            bool prev_slash = (i == 0u || path[i - 1u] == '/');
            bool next_slash = (i + 2u == len || path[i + 2u] == '/');
            if (prev_slash && next_slash) {
                return -EPERM;
            }
        }
    }
    return 0;
}

static bool is_fallback_eligible_err(int rc)
{
    return (rc == -ENOTSUP || rc == -EPROTONOSUPPORT || rc == -ENODEV);
}

static enum dijun_npu_fallback_reason classify_fallback_reason(int rc, bool engine_missing)
{
    if (engine_missing) return DIJUN_NPU_FB_ENGINE_UNCOMPILED;
    if (rc == -EPROTONOSUPPORT) return DIJUN_NPU_FB_UNSUPPORTED_NBG_VER;
    if (rc == -ENOTSUP) return DIJUN_NPU_FB_UNSUPPORTED_OP;
    if (rc == -ENODEV) return DIJUN_NPU_FB_DEV_NODE_UNAVAILABLE;
    return DIJUN_NPU_FB_NONE;
}

const char *dijun_npu_fallback_reason_name(enum dijun_npu_fallback_reason reason)
{
    switch (reason) {
    case DIJUN_NPU_FB_UNSUPPORTED_OP:       return "unsupported_op";
    case DIJUN_NPU_FB_UNSUPPORTED_NBG_VER:  return "unsupported_nbg_version";
    case DIJUN_NPU_FB_ENGINE_UNCOMPILED:    return "oss_engine_uncompiled";
    case DIJUN_NPU_FB_DEV_NODE_UNAVAILABLE: return "oss_dev_node_unavailable";
    case DIJUN_NPU_FB_NONE:
    default:                                return "none";
    }
}

static void record_fallback_locked(struct dijun_npu_dual_ctx *ctx,
                                   enum dijun_npu_fallback_reason reason,
                                   int32_t err,
                                   uint32_t nbg_ver)
{
    ctx->last_fallback_reason_code = reason;
    ctx->last_fallback_err = err;
    ctx->last_fallback_nbg_ver = nbg_ver;
    snprintf(ctx->last_fallback_reason, sizeof(ctx->last_fallback_reason),
             "reason=%s err=%d nbg_ver=0x%x",
             dijun_npu_fallback_reason_name(reason), err, nbg_ver);
}

int dijun_npu_switch_parse_mode_str(const char *s,
                                    enum dijun_npu_backend_mode *out_mode)
{
    if (!s || !out_mode) return -EINVAL;
    if (strcmp(s, "stock") == 0) {
        *out_mode = DIJUN_NPU_MODE_STOCK_ONLY;
        return 0;
    }
    if (strcmp(s, "oss") == 0 || strcmp(s, "oss-strict") == 0) {
        *out_mode = DIJUN_NPU_MODE_OSS_STRICT;
        return 0;
    }
    if (strcmp(s, "oss-fallback") == 0) {
        *out_mode = DIJUN_NPU_MODE_OSS_WITH_FALLBACK;
        return 0;
    }
    return -EINVAL;
}

struct dijun_npu_switch_cfg dijun_npu_switch_default(void)
{
    struct dijun_npu_switch_cfg sw;
    sw.oss_backend = 0u;
    sw.fallback_stock = 1u;
    return sw;
}

enum dijun_npu_backend_mode dijun_npu_switch_to_mode(struct dijun_npu_switch_cfg sw)
{
    if (sw.oss_backend == 0u) {
        return DIJUN_NPU_MODE_STOCK_ONLY;
    }
    return (sw.fallback_stock != 0u) ? DIJUN_NPU_MODE_OSS_WITH_FALLBACK
                                     : DIJUN_NPU_MODE_OSS_STRICT;
}

struct dijun_npu_switch_cfg dijun_npu_mode_to_switch(enum dijun_npu_backend_mode mode)
{
    struct dijun_npu_switch_cfg sw;
    switch (mode) {
    case DIJUN_NPU_MODE_OSS_STRICT:
        sw.oss_backend = 1u;
        sw.fallback_stock = 0u;
        break;
    case DIJUN_NPU_MODE_OSS_WITH_FALLBACK:
        sw.oss_backend = 1u;
        sw.fallback_stock = 1u;
        break;
    case DIJUN_NPU_MODE_STOCK_ONLY:
    default:
        sw.oss_backend = 0u;
        sw.fallback_stock = 1u;
        break;
    }
    return sw;
}

const char *dijun_npu_mode_name(enum dijun_npu_backend_mode mode)
{
    switch (mode) {
    case DIJUN_NPU_MODE_STOCK_ONLY:        return "stock";
    case DIJUN_NPU_MODE_OSS_STRICT:        return "oss-strict";
    case DIJUN_NPU_MODE_OSS_WITH_FALLBACK: return "oss-fallback";
    default:                               return "unknown";
    }
}

const char *dijun_npu_route_name(enum dijun_npu_exec_route route)
{
    switch (route) {
    case DIJUN_NPU_ROUTE_STOCK:              return "stock";
    case DIJUN_NPU_ROUTE_OSS_DIRECT:         return "oss-direct";
    case DIJUN_NPU_ROUTE_OSS_FALLBACK_STOCK: return "oss-fallback-stock";
    case DIJUN_NPU_ROUTE_NONE:
    default:                                 return "none";
    }
}

uint32_t dijun_npu_oss_perf_to_mhz(enum dijun_npu_oss_perf_level lvl)
{
    switch (lvl) {
    case DIJUN_NPU_OSS_PERF_LOW:      return DIJUN_NPU_OPP_LOW_MHZ;
    case DIJUN_NPU_OSS_PERF_BALANCED: return DIJUN_NPU_OPP_BALANCED_MHZ;
    case DIJUN_NPU_OSS_PERF_HIGH:     return DIJUN_NPU_OPP_HIGH_MHZ;
    case DIJUN_NPU_OSS_PERF_MAX:      return DIJUN_NPU_OPP_MAX_MHZ;
    case DIJUN_NPU_OSS_PERF_IDLE:
    default:                          return 0u;
    }
}

uint32_t dijun_npu_oss_npu_to_ddr_mhz(uint32_t npu_mhz)
{
    /* OS4 libNPURuntime.so verified OPP table: {355/538/855/1200} -> {836/1672/3608/6400} */
    if (npu_mhz <= DIJUN_NPU_OPP_MID_LOW_MHZ) return 836u;
    if (npu_mhz <= DIJUN_NPU_OPP_BALANCED_MHZ) return 1672u;
    if (npu_mhz <= DIJUN_NPU_OPP_HIGH_MHZ) return 3608u;
    return 6400u;
}

static uint64_t decode_nuttx_ts_us(uint64_t raw)
{
    uint32_t sec = (uint32_t)(raw & 0xFFFFFFFFu);
    uint32_t nsec = (uint32_t)(raw >> 32);
    return (uint64_t)sec * UINT64_C(1000000) + (uint64_t)nsec / UINT64_C(1000);
}

static bool nuttx_ts_gt(uint64_t a, uint64_t b)
{
    uint32_t a_sec = (uint32_t)(a & 0xFFFFFFFFu);
    uint32_t a_nsec = (uint32_t)(a >> 32);
    uint32_t b_sec = (uint32_t)(b & 0xFFFFFFFFu);
    uint32_t b_nsec = (uint32_t)(b >> 32);
    return (a_sec > b_sec) || (a_sec == b_sec && a_nsec > b_nsec);
}

uint64_t dijun_npu_oss_sanitize_hw_time_us(uint64_t ts_recv, uint64_t ts_fw,
                                           uint64_t ts_hw,
                                           bool *out_fallback_used)
{
    uint32_t recv_hi = (uint32_t)(ts_recv >> 32);
    uint32_t fw_hi = (uint32_t)(ts_fw >> 32);
    uint32_t hw_hi = (uint32_t)(ts_hw >> 32);
    bool is_nuttx_timespec =
        (hw_hi != 0u && hw_hi < UINT32_C(1000000000)) ||
        (recv_hi != 0u && recv_hi < UINT32_C(1000000000)) ||
        (fw_hi != 0u && fw_hi < UINT32_C(1000000000));

    if (out_fallback_used) {
        *out_fallback_used = false;
    }

    if (is_nuttx_timespec) {
        bool recv_valid = (ts_recv != 0u && recv_hi < UINT32_C(1000000000));
        bool fw_valid = (fw_hi < UINT32_C(1000000000));
        bool hw_bad = (hw_hi >= UINT32_C(1000000000));
        if (recv_valid) {
            if (hw_bad || nuttx_ts_gt(ts_hw, ts_recv)) {
                if (out_fallback_used) {
                    *out_fallback_used = true;
                }
                if (fw_valid && !nuttx_ts_gt(ts_fw, ts_recv)) {
                    return decode_nuttx_ts_us(ts_fw);
                }
                return decode_nuttx_ts_us(ts_recv);
            }
        } else if (ts_fw != 0u && fw_valid &&
                   (hw_bad || nuttx_ts_gt(ts_hw, ts_fw))) {
            if (out_fallback_used) {
                *out_fallback_used = true;
            }
            return decode_nuttx_ts_us(ts_fw);
        }
        return decode_nuttx_ts_us(ts_hw);
    }

    if (ts_fw != 0u && ts_hw >= ts_fw) {
        return ts_hw - ts_fw;
    }
    if (ts_recv != 0u && ts_hw >= ts_recv) {
        return ts_hw - ts_recv;
    }
    return ts_hw;
}

bool dijun_npu_oss_ranges_overlap(uint64_t a_start, uint64_t a_len,
                                  uint64_t b_start, uint64_t b_len)
{
    uint64_t a_end;
    uint64_t b_end;
    if (a_len == 0u || b_len == 0u) {
        return false;
    }
    if (a_start > UINT64_MAX - a_len || b_start > UINT64_MAX - b_len) {
        return true; /* Overflow treated as hazard (Fail-Closed). */
    }
    a_end = a_start + a_len;
    b_end = b_start + b_len;
    return (a_start < b_end) && (b_start < a_end);
}

int dijun_npu_switch_parse_buffer(const char *buf, size_t len,
                                  struct dijun_npu_switch_cfg *out_sw)
{
    struct dijun_npu_switch_cfg sw;
    enum dijun_npu_backend_mode mode_from_key = DIJUN_NPU_MODE_STOCK_ONLY;
    bool seen_mode = false;
    bool seen_oss = false;
    bool seen_fb = false;
    size_t pos = 0u;

    if (!out_sw) {
        return -EINVAL;
    }
    if (!buf && len > 0u) {
        return -EINVAL;
    }
    if (len > DIJUN_NPU_OSS_MAX_SWITCH_BYTES) {
        return -EFBIG;
    }
    for (size_t i = 0u; i < len; i++) {
        if (buf[i] == '\0') {
            return -EINVAL;
        }
    }

    sw = dijun_npu_switch_default();

    while (pos < len) {
        size_t line_start = pos;
        size_t line_end;
        size_t s;
        size_t e;
        size_t eq;

        while (pos < len && buf[pos] != '\n') {
            pos++;
        }
        line_end = pos;
        if (pos < len && buf[pos] == '\n') {
            pos++;
        }
        if (line_end > line_start && buf[line_end - 1u] == '\r') {
            line_end--;
        }

        s = line_start;
        while (s < line_end && (buf[s] == ' ' || buf[s] == '\t')) {
            s++;
        }
        e = line_end;
        while (e > s && (buf[e - 1u] == ' ' || buf[e - 1u] == '\t')) {
            e--;
        }
        if (s == e || buf[s] == '#') {
            continue;
        }

        eq = s;
        while (eq < e && buf[eq] != '=') {
            eq++;
        }
        if (eq == s || eq >= e - 1u) {
            return -EINVAL;
        }

        {
            size_t ks = s;
            size_t ke = eq;
            size_t vs = eq + 1u;
            size_t ve = e;
            size_t klen;
            size_t vlen;
            uint32_t vnum;

            while (ke > ks && (buf[ke - 1u] == ' ' || buf[ke - 1u] == '\t')) {
                ke--;
            }
            while (vs < ve && (buf[vs] == ' ' || buf[vs] == '\t')) {
                vs++;
            }
            klen = ke - ks;
            vlen = ve - vs;
            if (klen == 0u || vlen == 0u) {
                return -EINVAL;
            }

            if (klen == 4u && memcmp(buf + ks, "mode", 4u) == 0) {
                char mstr[32];
                enum dijun_npu_backend_mode pm;
                if (seen_mode || vlen >= sizeof(mstr)) return -EINVAL;
                memcpy(mstr, buf + vs, vlen);
                mstr[vlen] = '\0';
                if (dijun_npu_switch_parse_mode_str(mstr, &pm) != 0) return -EINVAL;
                seen_mode = true;
                mode_from_key = pm;
                continue;
            }

            if (vlen != 1u || (buf[vs] != '0' && buf[vs] != '1')) {
                return -EINVAL;
            }
            vnum = (uint32_t)(buf[vs] - '0');

            if (klen == 11u && memcmp(buf + ks, "oss_backend", 11u) == 0) {
                if (seen_oss) return -EINVAL;
                seen_oss = true;
                sw.oss_backend = vnum;
            } else if (klen == 14u && memcmp(buf + ks, "fallback_stock", 14u) == 0) {
                if (seen_fb) return -EINVAL;
                seen_fb = true;
                sw.fallback_stock = vnum;
            } else {
                return -EINVAL;
            }
        }
    }

    if (seen_mode) {
        struct dijun_npu_switch_cfg msw = dijun_npu_mode_to_switch(mode_from_key);
        if (seen_oss && sw.oss_backend != msw.oss_backend) return -EINVAL;
        if (seen_fb && sw.fallback_stock != msw.fallback_stock) return -EINVAL;
        sw = msw;
    }

    *out_sw = sw;
    return 0;
}

int dijun_npu_switch_resolve(const char *cfg_path,
                             const char *prop_value,
                             struct dijun_npu_switch_cfg *out_sw)
{
    if (!out_sw) return -EINVAL;
    *out_sw = dijun_npu_switch_default();

    /* Read-only property takes precedence when explicitly set and valid. */
    if (prop_value && prop_value[0] != '\0') {
        enum dijun_npu_backend_mode pm;
        if (dijun_npu_switch_parse_mode_str(prop_value, &pm) != 0) {
            return -EINVAL;
        }
        *out_sw = dijun_npu_mode_to_switch(pm);
        return 0;
    }
    if (cfg_path && cfg_path[0] != '\0') {
        return dijun_npu_switch_load_file(cfg_path, out_sw);
    }
    return 0;
}

int dijun_npu_switch_load_file(const char *path,
                               struct dijun_npu_switch_cfg *out_sw)
{
    int fd;
    struct stat st;
    char buf[DIJUN_NPU_OSS_MAX_SWITCH_BYTES + 1u];
    size_t got = 0u;
    int rc;

    if (!out_sw) {
        return -EINVAL;
    }
    rc = validate_safe_file_path(path);
    if (rc != 0) {
        return rc;
    }

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    if (fstat(fd, &st) != 0) {
        rc = -errno;
        close(fd);
        return rc;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if ((st.st_mode & 0002u) != 0u) {
        /* Refuse world-writable switch file (Fail-Closed). */
        close(fd);
        return -EPERM;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > DIJUN_NPU_OSS_MAX_SWITCH_BYTES) {
        close(fd);
        return -EFBIG;
    }

    for (;;) {
        ssize_t n = read(fd, buf + got, sizeof(buf) - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            close(fd);
            return rc;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
        if (got > DIJUN_NPU_OSS_MAX_SWITCH_BYTES) {
            close(fd);
            return -EFBIG;
        }
    }
    close(fd);
    return dijun_npu_switch_parse_buffer(buf, got, out_sw);
}

static int parse_nbg_prefix(const uint8_t *nbg_buf, size_t nbg_len,
                            bool allow_any_hw_target,
                            uint32_t *out_ver, uint32_t *out_hw_target)
{
    uint32_t magic;
    uint32_t ver;
    uint32_t tgt;

    if (!nbg_buf || nbg_len < 76u || nbg_len > DIJUN_NPU_OSS_MAX_NBG_BYTES) {
        return -EINVAL;
    }
    magic = read_le32(nbg_buf + 0u);
    ver = read_le32(nbg_buf + 4u);
    tgt = read_le32(nbg_buf + 8u);
    if (magic != DIJUN_NPU_OSS_NBG_MAGIC_LE) {
        return -EINVAL;
    }
    if (!allow_any_hw_target && tgt != DIJUN_NPU_OSS_HW_TARGET_O1) {
        return -ENODEV;
    }
    if (out_ver) *out_ver = ver;
    if (out_hw_target) *out_hw_target = tgt;
    return 0;
}

int dijun_npu_dual_create(const struct dijun_npu_dual_cfg *cfg,
                          struct dijun_npu_dual_ctx **out_ctx)
{
    struct dijun_npu_dual_ctx *ctx;
    struct dijun_npu_switch_cfg sw;
    enum dijun_npu_backend_mode mode;
    int prc;

    if (!out_ctx) {
        return -EINVAL;
    }
    *out_ctx = NULL;

    ctx = (struct dijun_npu_dual_ctx *)calloc(1u, sizeof(*ctx));
    if (!ctx) {
        return -ENOMEM;
    }
    prc = pthread_mutex_init(&ctx->lock, NULL);
    if (prc != 0) {
        free(ctx);
        return -prc;
    }

    sw = (cfg && cfg->has_explicit_switch) ? cfg->initial_switch
                                           : dijun_npu_switch_default();
    mode = dijun_npu_switch_to_mode(sw);
    atomic_init(&ctx->mode_atomic, (unsigned int)mode);

    if (cfg) {
        ctx->allow_any_hw_target = cfg->allow_any_hw_target;
        ctx->oss_ops = cfg->oss_ops;
        ctx->stock_ops = cfg->stock_ops;
        ctx->ocm_pool = cfg->ocm_pool;
        ctx->vdsp_pil = cfg->vdsp_pil;
        ctx->idle_grace_ms = cfg->idle_grace_ms ? cfg->idle_grace_ms : 1000u;
    } else {
        ctx->idle_grace_ms = 1000u;
    }

    *out_ctx = ctx;
    return 0;
}

void dijun_npu_dual_destroy(struct dijun_npu_dual_ctx *ctx)
{
    if (!ctx) {
        return;
    }

    pthread_mutex_lock(&ctx->lock);
    for (size_t i = 0u; i < DIJUN_NPU_OSS_MAX_SLOTS; i++) {
        struct dijun_npu_dual_slot *sl = &ctx->slots[i];
        if (!sl->in_use) continue;
        if (sl->stock_loaded && ctx->stock_ops.unload_model_fn) {
            (void)ctx->stock_ops.unload_model_fn(ctx->stock_ops.ctx, sl->stock_handle);
        }
        free(sl->nbg_copy);
        memset(sl, 0, sizeof(*sl));
    }
    if (ctx->oss_ops.release_idle_fn) {
        bool rel = false;
        (void)ctx->oss_ops.release_idle_fn(ctx->oss_ops.ctx, true, &rel);
    }
    if (ctx->stock_ops.release_idle_fn) {
        (void)ctx->stock_ops.release_idle_fn(ctx->stock_ops.ctx, true);
    }
    if (ctx->oss_ops.destroy_fn) {
        ctx->oss_ops.destroy_fn(ctx->oss_ops.ctx);
        ctx->oss_ops.ctx = NULL;
    }
    if (ctx->stock_ops.destroy_fn) {
        ctx->stock_ops.destroy_fn(ctx->stock_ops.ctx);
        ctx->stock_ops.ctx = NULL;
    }
    pthread_mutex_unlock(&ctx->lock);
    pthread_mutex_destroy(&ctx->lock);
    free(ctx);
}

int dijun_npu_dual_set_mode(struct dijun_npu_dual_ctx *ctx,
                            enum dijun_npu_backend_mode mode)
{
    if (!ctx) {
        return -EINVAL;
    }
    if ((uint32_t)mode > (uint32_t)DIJUN_NPU_MODE_OSS_WITH_FALLBACK) {
        return -EINVAL;
    }

    pthread_mutex_lock(&ctx->lock);
    if ((enum dijun_npu_backend_mode)atomic_load_explicit(&ctx->mode_atomic, memory_order_relaxed) != mode) {
        atomic_store_explicit(&ctx->mode_atomic, (unsigned int)mode, memory_order_release);
        ctx->mode_switches++;
    }
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

enum dijun_npu_backend_mode dijun_npu_dual_get_mode(const struct dijun_npu_dual_ctx *ctx)
{
    if (!ctx) {
        return DIJUN_NPU_MODE_STOCK_ONLY;
    }
    return (enum dijun_npu_backend_mode)atomic_load_explicit(&ctx->mode_atomic,
                                                             memory_order_acquire);
}

int dijun_npu_dual_reload_switch_file(struct dijun_npu_dual_ctx *ctx,
                                      const char *path)
{
    struct dijun_npu_switch_cfg sw;
    int rc;

    if (!ctx) {
        return -EINVAL;
    }
    rc = dijun_npu_switch_load_file(path, &sw);
    if (rc != 0) {
        return rc;
    }
    return dijun_npu_dual_set_mode(ctx, dijun_npu_switch_to_mode(sw));
}

static uint32_t count_active_slots_locked(const struct dijun_npu_dual_ctx *ctx)
{
    uint32_t n = 0u;
    for (size_t i = 0u; i < DIJUN_NPU_OSS_MAX_SLOTS; i++) {
        if (ctx->slots[i].in_use) n++;
    }
    return n;
}

int dijun_npu_dual_probe(struct dijun_npu_dual_ctx *ctx,
                         struct dijun_npu_dual_probe_resp *out_resp)
{
    struct dijun_npu_dual_probe_resp r;
    enum dijun_npu_backend_mode mode;
    struct dijun_npu_switch_cfg sw;

    if (!ctx || !out_resp) {
        return -EINVAL;
    }
    memset(&r, 0, sizeof(r));
    r.hpc_boot_status = -1;
    r.npu_temp_mc = -1;
    r.core_count = 6u;
    r.peak_tops_int8 = 44u;
    r.max_freq_mhz = DIJUN_NPU_OPP_MAX_MHZ;

    pthread_mutex_lock(&ctx->lock);
    mode = (enum dijun_npu_backend_mode)atomic_load_explicit(&ctx->mode_atomic, memory_order_relaxed);
    sw = dijun_npu_mode_to_switch(mode);
    r.active_mode = mode;
    r.oss_backend_enabled = sw.oss_backend;
    r.fallback_stock_enabled = sw.fallback_stock;
    r.active_models = count_active_slots_locked(ctx);
    r.current_freq_mhz = ctx->current_freq_mhz;

    int oss_probe_rc = 0;
    if (ctx->oss_ops.probe_fn) {
        struct dijun_npu_oss_probe_info oi;
        memset(&oi, 0, sizeof(oi));
        oss_probe_rc = ctx->oss_ops.probe_fn(ctx->oss_ops.ctx, &oi);
        if (oss_probe_rc == 0) {
            r.oss_engine_ready = oi.engine_ready ? 1u : 0u;
            r.dev_open_mask |= oi.dev_open_mask;
            if (oi.core_count > 0u) r.core_count = oi.core_count;
            if (oi.peak_tops_int8 > 0u) r.peak_tops_int8 = oi.peak_tops_int8;
            if (oi.powered_on) r.hpc_boot_status = 1;
            if (oi.temp_mc >= 0) r.npu_temp_mc = oi.temp_mc;
            if (oi.voted_freq_hz > 0u) r.current_freq_mhz = oi.voted_freq_hz / 1000000u;
            if (oi.sysfs_max_freq_hz > 0u) r.max_freq_mhz = oi.sysfs_max_freq_hz / 1000000u;
            r.wakelock_held = oi.wakelock_held;
        }
    }

    /* Strictly zero calls to stock_ops while operating in OSS_STRICT mode. */
    if (mode != DIJUN_NPU_MODE_OSS_STRICT && ctx->stock_ops.probe_fn) {
        uint32_t smask = 0u;
        int32_t sboot = -1;
        int32_t stemp = -1;
        uint32_t sready = 0u;
        if (ctx->stock_ops.probe_fn(ctx->stock_ops.ctx, &smask, &sboot, &stemp, &sready) == 0) {
            r.stock_engine_ready = sready ? 1u : 0u;
            r.dev_open_mask |= smask;
            if (r.hpc_boot_status < 0 && sboot >= 0) r.hpc_boot_status = sboot;
            if (r.npu_temp_mc < 0 && stemp >= 0) r.npu_temp_mc = stemp;
        }
    }

    pthread_mutex_unlock(&ctx->lock);
    *out_resp = r;
    if (mode == DIJUN_NPU_MODE_OSS_STRICT && oss_probe_rc != 0) {
        return oss_probe_rc;
    }
    return 0;
}

static int ensure_stock_slot_loaded_locked(struct dijun_npu_dual_ctx *ctx,
                                           struct dijun_npu_dual_slot *sl)
{
    uint32_t sh = 0u;
    uint32_t sin = 0u;
    uint32_t sout = 0u;
    int rc;

    if (sl->stock_loaded) {
        return 0;
    }
    if (!ctx->stock_ops.load_model_fn) {
        return -ENOSYS;
    }
    rc = ctx->stock_ops.load_model_fn(ctx->stock_ops.ctx,
                                      sl->nbg_copy, sl->nbg_len, sl->flags,
                                      &sh, &sin, &sout);
    if (rc != 0 || sh == 0u) {
        return (rc < 0) ? rc : -EIO;
    }
    if (sin == 0u || sin > DIJUN_NPU_OSS_MAX_IN_TENSORS ||
        sout == 0u || sout > DIJUN_NPU_OSS_MAX_OUT_TENSORS) {
        if (ctx->stock_ops.unload_model_fn) {
            (void)ctx->stock_ops.unload_model_fn(ctx->stock_ops.ctx, sh);
        }
        return -EINVAL;
    }
    sl->stock_loaded = true;
    sl->stock_handle = sh;
    if (sl->meta.input_count == 0u) sl->meta.input_count = sin;
    if (sl->meta.output_count == 0u) sl->meta.output_count = sout;
    return 0;
}

int dijun_npu_dual_load_model(struct dijun_npu_dual_ctx *ctx,
                              const uint8_t *nbg_buf, size_t nbg_len,
                              uint32_t flags,
                              struct dijun_npu_dual_load_resp *out_resp)
{
    uint32_t ver = 0u;
    uint32_t tgt = 0u;
    uint8_t *copy = NULL;
    int rc;
    int slot_idx = -1;
    enum dijun_npu_backend_mode mode;
    struct dijun_npu_dual_slot *sl;

    if (!ctx || !nbg_buf || !out_resp) {
        return -EINVAL;
    }
    memset(out_resp, 0, sizeof(*out_resp));

    rc = parse_nbg_prefix(nbg_buf, nbg_len, ctx->allow_any_hw_target, &ver, &tgt);
    if (rc != 0) {
        return rc;
    }

    copy = (uint8_t *)malloc(nbg_len);
    if (!copy) {
        return -ENOMEM;
    }
    memcpy(copy, nbg_buf, nbg_len);

    pthread_mutex_lock(&ctx->lock);

    for (size_t i = 0u; i < DIJUN_NPU_OSS_MAX_SLOTS; i++) {
        if (!ctx->slots[i].in_use) {
            slot_idx = (int)i;
            break;
        }
    }
    if (slot_idx < 0) {
        pthread_mutex_unlock(&ctx->lock);
        free(copy);
        return -ENOSPC;
    }

    sl = &ctx->slots[slot_idx];
    memset(sl, 0, sizeof(*sl));
    sl->nbg_copy = copy;
    sl->nbg_len = nbg_len;
    sl->flags = flags;
    sl->meta.hw_target = tgt;
    sl->meta.format_ver = ver;

    mode = (enum dijun_npu_backend_mode)atomic_load_explicit(&ctx->mode_atomic, memory_order_relaxed);

    /* Probe OSS model supportability (pure read-only check, zero closed .so). */
    if (ctx->oss_ops.check_model_fn) {
        struct dijun_npu_oss_model_meta ometa;
        memset(&ometa, 0, sizeof(ometa));
        int orc = ctx->oss_ops.check_model_fn(ctx->oss_ops.ctx, copy, nbg_len, &ometa);
        sl->oss_checked = true;
        sl->oss_support_rc = orc;
        if (orc == 0) {
            if (ometa.input_count == 0u || ometa.input_count > DIJUN_NPU_OSS_MAX_IN_TENSORS ||
                ometa.output_count == 0u || ometa.output_count > DIJUN_NPU_OSS_MAX_OUT_TENSORS) {
                sl->oss_supported = false;
                sl->oss_support_rc = -EINVAL;
            } else {
                sl->oss_supported = true;
                sl->meta = ometa;
                if (sl->meta.hw_target == 0u) sl->meta.hw_target = tgt;
                if (sl->meta.format_ver == 0u) sl->meta.format_ver = ver;
            }
        } else {
            sl->oss_supported = false;
        }
    } else {
        sl->oss_checked = false;
        sl->oss_supported = false;
        sl->oss_support_rc = -ENOSYS;
    }

    if (mode == DIJUN_NPU_MODE_OSS_STRICT) {
        if (!ctx->oss_ops.exec_nbg_fn) {
            rc = -ENOSYS;
        } else if (!sl->oss_supported) {
            rc = (sl->oss_support_rc < 0) ? sl->oss_support_rc : -ENOTSUP;
        } else {
            rc = 0;
        }
    } else if (mode == DIJUN_NPU_MODE_STOCK_ONLY) {
        rc = ensure_stock_slot_loaded_locked(ctx, sl);
    } else {
        /* OSS_WITH_FALLBACK: prefer OSS; fall back ONLY on -ENOTSUP/-EPROTONOSUPPORT/-ENODEV
         * (after parse_nbg_prefix already validated VPMN + 0x1000002B), or when OSS engine
         * is uncompiled and check_model_fn was never invoked.
         * Validation / bounds / I/O errors are ALWAYS strict Fail-Closed. */
        if (sl->oss_supported && ctx->oss_ops.exec_nbg_fn) {
            rc = 0;
        } else if (is_fallback_eligible_err(sl->oss_support_rc) ||
                   (!ctx->oss_ops.exec_nbg_fn && !sl->oss_checked)) {
            bool eng_missing = (!ctx->oss_ops.exec_nbg_fn && !sl->oss_checked);
            enum dijun_npu_fallback_reason fb_r = classify_fallback_reason(sl->oss_support_rc, eng_missing);
            rc = ensure_stock_slot_loaded_locked(ctx, sl);
            if (rc == 0) {
                sl->fallback_reason = fb_r;
                record_fallback_locked(ctx, fb_r, sl->oss_support_rc, sl->meta.format_ver);
            }
        } else {
            rc = (sl->oss_support_rc < 0) ? sl->oss_support_rc : -ENOTSUP;
        }
    }

    if (rc != 0) {
        if (sl->stock_loaded && ctx->stock_ops.unload_model_fn) {
            (void)ctx->stock_ops.unload_model_fn(ctx->stock_ops.ctx, sl->stock_handle);
        }
        ctx->fail_closed_rejects++;
        free(sl->nbg_copy);
        memset(sl, 0, sizeof(*sl));
        pthread_mutex_unlock(&ctx->lock);
        return rc;
    }

    sl->in_use = true;
    sl->handle = (uint32_t)(slot_idx + 1);

    out_resp->model_handle = sl->handle;
    out_resp->hw_target = sl->meta.hw_target;
    out_resp->format_ver = sl->meta.format_ver;
    out_resp->input_count = sl->meta.input_count;
    out_resp->output_count = sl->meta.output_count;
    out_resp->nbg_bytes = (uint32_t)sl->nbg_len;
    out_resp->backend_hw = 1u;
    out_resp->oss_supported = sl->oss_supported ? 1u : 0u;
    out_resp->oss_support_rc = sl->oss_support_rc;
    out_resp->fallback_reason = sl->fallback_reason;
    snprintf(out_resp->fallback_reason_tag, sizeof(out_resp->fallback_reason_tag),
             "%s", dijun_npu_fallback_reason_name(sl->fallback_reason));

    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

struct validated_fd_slice {
    int      fd;
    dev_t    dev;
    ino_t    ino;
    uint32_t offset;
    uint32_t bytes;
    size_t   total_map;
};

static int validate_one_tensor_fd(int fd, uint64_t end64, bool need_write, struct stat *out_st)
{
    int fl;
    int acc;
    if (fd < 0) {
        return -EBADF;
    }
    fl = fcntl(fd, F_GETFL);
    if (fl < 0) {
        return -errno;
    }
#ifdef O_PATH
    if ((fl & O_PATH) != 0) {
        return -EBADF;
    }
#endif
    acc = fl & O_ACCMODE;
    if (need_write) {
        if (acc == O_RDONLY) {
            return -EACCES;
        }
    } else {
        if (acc == O_WRONLY) {
            return -EACCES;
        }
    }
    if (fstat(fd, out_st) != 0) {
        return -errno;
    }
    /* Strict whitelist: reject symlink, directory, FIFO, socket, block/char device. */
    if (S_ISLNK(out_st->st_mode) || S_ISDIR(out_st->st_mode) ||
        S_ISFIFO(out_st->st_mode) || S_ISSOCK(out_st->st_mode) ||
        S_ISBLK(out_st->st_mode) || S_ISCHR(out_st->st_mode)) {
        return -EINVAL;
    }
    if (out_st->st_size < 0 || (uint64_t)out_st->st_size < end64) {
        return -EINVAL;
    }
    return 0;
}

static int validate_dmabuf_slices(const struct dijun_npu_dual_slot *sl,
                                  const struct dijun_npu_dual_infer_req *req,
                                  const int *in_fds,
                                  const int *out_fds,
                                  struct validated_fd_slice *in_v,
                                  struct validated_fd_slice *out_v)
{
    uint32_t i;
    uint32_t j;

    if (req->num_inputs == 0u || req->num_inputs > DIJUN_NPU_OSS_MAX_IN_TENSORS ||
        req->num_outputs == 0u || req->num_outputs > DIJUN_NPU_OSS_MAX_OUT_TENSORS) {
        return -EINVAL;
    }
    if ((uint32_t)req->perf_level > (uint32_t)DIJUN_NPU_OSS_PERF_MAX || req->priority > 3u) {
        return -EINVAL;
    }
    if (!in_fds || !out_fds) {
        return -EINVAL;
    }
    if (sl->meta.input_count > 0u && req->num_inputs != sl->meta.input_count) {
        return -EINVAL;
    }
    if (sl->meta.output_count > 0u && req->num_outputs != sl->meta.output_count) {
        return -EINVAL;
    }

    for (i = 0u; i < req->num_inputs; i++) {
        struct stat fst;
        uint64_t end64;
        int vrc;
        if (req->inputs[i].bytes == 0u ||
            req->inputs[i].bytes > DIJUN_NPU_OSS_MAX_TENSOR_BYTES ||
            req->inputs[i].offset > DIJUN_NPU_OSS_MAX_TENSOR_BYTES) {
            return -EINVAL;
        }
        end64 = (uint64_t)req->inputs[i].offset + (uint64_t)req->inputs[i].bytes;
        if (end64 > (uint64_t)DIJUN_NPU_OSS_MAX_TENSOR_BYTES) {
            return -EOVERFLOW;
        }
        if (sl->meta.exact_sizes_known && sl->meta.in_bytes[i] > 0u &&
            (uint64_t)req->inputs[i].bytes != sl->meta.in_bytes[i]) {
            return -EINVAL;
        }
        vrc = validate_one_tensor_fd(in_fds[i], end64, false, &fst);
        if (vrc != 0) {
            return vrc;
        }
        in_v[i].fd = in_fds[i];
        in_v[i].dev = fst.st_dev;
        in_v[i].ino = fst.st_ino;
        in_v[i].offset = req->inputs[i].offset;
        in_v[i].bytes = req->inputs[i].bytes;
        in_v[i].total_map = (size_t)end64;
    }

    for (j = 0u; j < req->num_outputs; j++) {
        struct stat fst;
        uint64_t end64;
        int vrc;
        if (req->outputs[j].bytes == 0u ||
            req->outputs[j].bytes > DIJUN_NPU_OSS_MAX_TENSOR_BYTES ||
            req->outputs[j].offset > DIJUN_NPU_OSS_MAX_TENSOR_BYTES) {
            return -EINVAL;
        }
        end64 = (uint64_t)req->outputs[j].offset + (uint64_t)req->outputs[j].bytes;
        if (end64 > (uint64_t)DIJUN_NPU_OSS_MAX_TENSOR_BYTES) {
            return -EOVERFLOW;
        }
        if (sl->meta.exact_sizes_known && sl->meta.out_bytes[j] > 0u &&
            (uint64_t)req->outputs[j].bytes != sl->meta.out_bytes[j]) {
            return -EINVAL;
        }
        vrc = validate_one_tensor_fd(out_fds[j], end64, true, &fst);
        if (vrc != 0) {
            return vrc;
        }
        out_v[j].fd = out_fds[j];
        out_v[j].dev = fst.st_dev;
        out_v[j].ino = fst.st_ino;
        out_v[j].offset = req->outputs[j].offset;
        out_v[j].bytes = req->outputs[j].bytes;
        out_v[j].total_map = (size_t)end64;
    }

    /* W/W hazard check across output tensor slices. */
    for (i = 0u; i < req->num_outputs; i++) {
        for (j = i + 1u; j < req->num_outputs; j++) {
            bool same_obj = (out_v[i].fd == out_v[j].fd) ||
                            (out_v[i].ino != 0u && out_v[i].dev == out_v[j].dev &&
                             out_v[i].ino == out_v[j].ino);
            if (same_obj && dijun_npu_oss_ranges_overlap(out_v[i].offset, out_v[i].bytes,
                                                         out_v[j].offset, out_v[j].bytes)) {
                return -EINVAL;
            }
        }
    }

    /* R/W hazard check across input vs output tensor slices. */
    for (i = 0u; i < req->num_inputs; i++) {
        for (j = 0u; j < req->num_outputs; j++) {
            bool same_obj = (in_v[i].fd == out_v[j].fd) ||
                            (in_v[i].ino != 0u && in_v[i].dev == out_v[j].dev &&
                             in_v[i].ino == out_v[j].ino);
            if (same_obj && dijun_npu_oss_ranges_overlap(in_v[i].offset, in_v[i].bytes,
                                                         out_v[j].offset, out_v[j].bytes)) {
                return -EINVAL;
            }
        }
    }

    return 0;
}

static bool try_dmabuf_sync(int fd, uint64_t flags)
{
    uint64_t arg = flags;
    return ioctl(fd, (unsigned long)DIJUN_DMA_BUF_IOCTL_SYNC, &arg) == 0;
}

static int pread_exact(int fd, uint8_t *dst, size_t len, uint64_t off)
{
    size_t got = 0u;
    while (got < len) {
        ssize_t n = pread(fd, dst + got, len - got, (off_t)(off + got));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) {
            /* Concurrent ftruncate() caught safely without SIGBUS! */
            return -EIO;
        }
        got += (size_t)n;
    }
    return 0;
}

static int pwrite_exact(int fd, const uint8_t *src, size_t len, uint64_t off)
{
    size_t put = 0u;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        return -errno;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size < off + (uint64_t)len) {
        /* Reject if client shrank file via ftruncate() before writeback. */
        return -EIO;
    }
    while (put < len) {
        ssize_t n = pwrite(fd, src + put, len - put, (off_t)(off + put));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        put += (size_t)n;
    }
    return 0;
}

static int run_oss_dmabuf_locked(struct dijun_npu_dual_ctx *ctx,
                                 const struct dijun_npu_dual_slot *sl,
                                 const struct dijun_npu_dual_infer_req *req,
                                 const struct validated_fd_slice *in_v,
                                 const struct validated_fd_slice *out_v,
                                 struct dijun_npu_dual_infer_resp *out_resp)
{
    uint8_t *in_maps[DIJUN_NPU_OSS_MAX_IN_TENSORS] = { 0 };
    uint8_t *out_maps[DIJUN_NPU_OSS_MAX_OUT_TENSORS] = { 0 };
    uint8_t *in_stage[DIJUN_NPU_OSS_MAX_IN_TENSORS] = { 0 };
    uint8_t *out_stage[DIJUN_NPU_OSS_MAX_OUT_TENSORS] = { 0 };
    bool out_is_dmabuf[DIJUN_NPU_OSS_MAX_OUT_TENSORS] = { 0 };
    bool in_sync_started[DIJUN_NPU_OSS_MAX_IN_TENSORS] = { 0 };
    bool out_sync_started[DIJUN_NPU_OSS_MAX_OUT_TENSORS] = { 0 };
    struct dijun_npu_oss_io_slice in_slices[DIJUN_NPU_OSS_MAX_IN_TENSORS];
    struct dijun_npu_oss_out_slice out_slices[DIJUN_NPU_OSS_MAX_OUT_TENSORS];
    struct dijun_npu_oss_exec_res eres;
    struct dijun_npu_ocm_lease ocm_lease;
    bool has_ocm_lease = false;
    bool use_ocm_data_plane = ((req->flags & DIJUN_NPU_INFER_F_USE_OCM) != 0u);
    int32_t ocm_rpmsg_fd = -1;
    int32_t ocm_heap_idr = 0;
    int32_t ocm_iommu_prot = 0;
    bool dma_reg_in[DIJUN_NPU_OSS_MAX_IN_TENSORS] = { 0 };
    bool dma_reg_out[DIJUN_NPU_OSS_MAX_OUT_TENSORS] = { 0 };
    uint64_t ocm_owner_tag = (uint64_t)(uintptr_t)ctx;
    uint32_t target_mhz;
    uint32_t ddr_mhz;
    uint32_t i;
    uint32_t j;
    int rc = 0;

    if (!sl->oss_supported) {
        return (sl->oss_support_rc < 0) ? sl->oss_support_rc : -ENOTSUP;
    }
    if (use_ocm_data_plane) {
        /* P1-4: never perform unused rpmsg_fd=-1 OCM churn; require real data-plane hooks. */
        if (!ctx->ocm_pool || !ctx->oss_ops.get_ocm_ctx_fn || !ctx->oss_ops.exec_nbg_ocm_fn) {
            return -ENOTSUP;
        }
    } else if (!ctx->oss_ops.exec_nbg_fn) {
        return -ENOSYS;
    }

    memset(in_slices, 0, sizeof(in_slices));
    memset(out_slices, 0, sizeof(out_slices));
    memset(&eres, 0, sizeof(eres));
    memset(&ocm_lease, 0, sizeof(ocm_lease));

    if (ctx->ocm_pool) {
        for (i = 0u; i < req->num_inputs; i++) {
            bool dup_same = false;
            for (uint32_t k = 0u; k < i; k++) {
                if (in_v[k].fd == in_v[i].fd && in_v[k].bytes == in_v[i].bytes) {
                    dup_same = true;
                    break;
                }
            }
            if (!dup_same) {
                int rrc = dijun_npu_ocm_register_dma_ref(ctx->ocm_pool, in_v[i].fd, in_v[i].bytes);
                if (rrc == 0) {
                    dma_reg_in[i] = true;
                } else if (rrc == -EEXIST) {
                    rc = rrc;
                    goto cleanup;
                }
            }
        }
        for (j = 0u; j < req->num_outputs; j++) {
            bool dup_same = false;
            for (uint32_t k = 0u; k < req->num_inputs; k++) {
                if (in_v[k].fd == out_v[j].fd && in_v[k].bytes == out_v[j].bytes) {
                    dup_same = true;
                    break;
                }
            }
            if (!dup_same) {
                for (uint32_t k = 0u; k < j; k++) {
                    if (out_v[k].fd == out_v[j].fd && out_v[k].bytes == out_v[j].bytes) {
                        dup_same = true;
                        break;
                    }
                }
            }
            if (!dup_same) {
                int rrc = dijun_npu_ocm_register_dma_ref(ctx->ocm_pool, out_v[j].fd, out_v[j].bytes);
                if (rrc == 0) {
                    dma_reg_out[j] = true;
                } else if (rrc == -EEXIST) {
                    rc = rrc;
                    goto cleanup;
                }
            }
        }
        if (use_ocm_data_plane) {
            int grc = ctx->oss_ops.get_ocm_ctx_fn(ctx->oss_ops.ctx,
                                                  &ocm_rpmsg_fd,
                                                  &ocm_heap_idr,
                                                  &ocm_iommu_prot);
            if (grc < 0) {
                rc = grc;
                goto cleanup;
            }
            if (ocm_rpmsg_fd < 0 || ocm_heap_idr <= 0) {
                rc = -ENOTSUP;
                goto cleanup;
            }
            rc = dijun_npu_ocm_alloc(ctx->ocm_pool, DIJUN_NPU_OSS_OCM_DEFAULT_BYTES,
                                     ocm_owner_tag, ocm_rpmsg_fd, ocm_heap_idr,
                                     ocm_iommu_prot, &ocm_lease);
            if (rc != 0) {
                goto cleanup;
            }
            has_ocm_lease = true;
        }
    }

    /* Genuine kernel DMA-BUF (DMA_BUF_IOCTL_SYNC succeeds, immutable size -> SIGBUS impossible)
     * maps zero-copy directly; untrusted regular/memfd files use SIGBUS-proof pread/pwrite staging. */
    for (i = 0u; i < req->num_inputs; i++) {
        if (try_dmabuf_sync(in_v[i].fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ)) {
            void *p = mmap(NULL, in_v[i].total_map, PROT_READ, MAP_SHARED, in_v[i].fd, 0);
            if (p == MAP_FAILED) {
                (void)try_dmabuf_sync(in_v[i].fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                rc = -errno;
                goto cleanup;
            }
            in_sync_started[i] = true;
            in_maps[i] = (uint8_t *)p;
            in_slices[i].data = in_maps[i] + in_v[i].offset;
            in_slices[i].len = in_v[i].bytes;
        } else {
            in_stage[i] = (uint8_t *)malloc(in_v[i].bytes);
            if (!in_stage[i]) {
                rc = -ENOMEM;
                goto cleanup;
            }
            rc = pread_exact(in_v[i].fd, in_stage[i], in_v[i].bytes, in_v[i].offset);
            if (rc != 0) {
                goto cleanup;
            }
            in_slices[i].data = in_stage[i];
            in_slices[i].len = in_v[i].bytes;
        }
    }

    for (j = 0u; j < req->num_outputs; j++) {
        if (try_dmabuf_sync(out_v[j].fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE)) {
            void *p = mmap(NULL, out_v[j].total_map, PROT_READ | PROT_WRITE, MAP_SHARED, out_v[j].fd, 0);
            if (p == MAP_FAILED) {
                (void)try_dmabuf_sync(out_v[j].fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                rc = -errno;
                goto cleanup;
            }
            out_is_dmabuf[j] = true;
            out_sync_started[j] = true;
            out_maps[j] = (uint8_t *)p;
            out_slices[j].data = out_maps[j] + out_v[j].offset;
            out_slices[j].len = out_v[j].bytes;
        } else {
            out_stage[j] = (uint8_t *)calloc(1u, out_v[j].bytes);
            if (!out_stage[j]) {
                rc = -ENOMEM;
                goto cleanup;
            }
            out_slices[j].data = out_stage[j];
            out_slices[j].len = out_v[j].bytes;
        }
    }

    target_mhz = dijun_npu_oss_perf_to_mhz(req->perf_level);
    if (target_mhz == 0u) {
        target_mhz = ctx->current_freq_mhz ? ctx->current_freq_mhz : DIJUN_NPU_OPP_BALANCED_MHZ;
    }
    ddr_mhz = dijun_npu_oss_npu_to_ddr_mhz(target_mhz);

    ctx->oss_calls++;
    ctx->hw_possibly_awake = true;
    ctx->last_activity_us = mono_now_us();
    if (has_ocm_lease) {
        rc = ctx->oss_ops.exec_nbg_ocm_fn(ctx->oss_ops.ctx,
                                          sl->nbg_copy, sl->nbg_len,
                                          req->perf_level, req->priority, ddr_mhz,
                                          req->num_inputs, in_slices,
                                          req->num_outputs, out_slices,
                                          ocm_rpmsg_fd, &ocm_lease,
                                          &eres);
    } else {
        rc = ctx->oss_ops.exec_nbg_fn(ctx->oss_ops.ctx,
                                      sl->nbg_copy, sl->nbg_len,
                                      req->perf_level, req->priority, ddr_mhz,
                                      req->num_inputs, in_slices,
                                      req->num_outputs, out_slices,
                                      &eres);
    }

    if (rc == 0) {
        for (j = 0u; j < req->num_outputs; j++) {
            if (!out_is_dmabuf[j] && out_stage[j]) {
                int wrc = pwrite_exact(out_v[j].fd, out_stage[j], out_v[j].bytes, out_v[j].offset);
                if (wrc != 0) {
                    rc = wrc;
                    break;
                }
            }
        }
    }

    for (j = 0u; j < req->num_outputs; j++) {
        if (out_sync_started[j]) {
            (void)try_dmabuf_sync(out_v[j].fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
            out_sync_started[j] = false;
        }
    }
    for (i = 0u; i < req->num_inputs; i++) {
        if (in_sync_started[i]) {
            (void)try_dmabuf_sync(in_v[i].fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            in_sync_started[i] = false;
        }
    }

    if (rc == 0) {
        bool fb_used = false;
        uint64_t safe_hw_us;
        uint32_t total_out = 0u;

        /* Apply #255 ts_hw glitch guard on top of raw firmware telemetry. */
        if (eres.ts_recv != 0u || eres.ts_fw != 0u || eres.ts_hw != 0u) {
            safe_hw_us = dijun_npu_oss_sanitize_hw_time_us(eres.ts_recv, eres.ts_fw,
                                                           eres.ts_hw, &fb_used);
        } else {
            safe_hw_us = eres.hw_time_us;
        }
        if (fb_used) {
            ctx->ts_hw_glitches_caught++;
        }

        ctx->oss_success++;
        ctx->last_activity_us = mono_now_us();
        for (j = 0u; j < req->num_outputs; j++) {
            out_resp->out_tensor_bytes[j] = out_v[j].bytes;
            total_out += out_v[j].bytes;
        }
        out_resp->route = DIJUN_NPU_ROUTE_OSS_DIRECT;
        out_resp->out_bytes_written = total_out;
        out_resp->latency_us = (safe_hw_us > UINT32_MAX) ? UINT32_MAX : (uint32_t)safe_hw_us;
        out_resp->zerocopy_mapped = 1u;
        out_resp->backend_hw = 1u;
        out_resp->inputs_bound = req->num_inputs;
        out_resp->outputs_bound = req->num_outputs;
        out_resp->voted_freq_mhz = eres.voted_freq_hz ? (eres.voted_freq_hz / 1000000u) : target_mhz;
        out_resp->mem_map_flags_used = 0x7u;
        out_resp->stream_id = eres.stream_id;
        out_resp->task_id = eres.task_id;
        out_resp->fw_status = eres.fw_status;
        out_resp->ts_recv = eres.ts_recv;
        out_resp->ts_fw = eres.ts_fw;
        out_resp->ts_hw = eres.ts_hw;
        out_resp->hw_time_us = safe_hw_us;
        out_resp->ts_hw_fallback_used = fb_used;
        out_resp->ocm_idr_used = has_ocm_lease ? (uint32_t)ocm_lease.ocm_idr : 0u;
        out_resp->ocm_alloc_gen = has_ocm_lease ? ocm_lease.alloc_gen : 0u;
        ctx->current_freq_mhz = out_resp->voted_freq_mhz;
    }

cleanup:
    if (has_ocm_lease && ctx->ocm_pool) {
        (void)dijun_npu_ocm_return(ctx->ocm_pool, &ocm_lease, ocm_owner_tag, ocm_rpmsg_fd);
        has_ocm_lease = false;
    }
    if (ctx->ocm_pool) {
        for (j = req->num_outputs; j > 0u; j--) {
            if (dma_reg_out[j - 1u]) {
                (void)dijun_npu_ocm_unregister_dma_ref(ctx->ocm_pool, out_v[j - 1u].fd, out_v[j - 1u].bytes);
            }
        }
        for (i = req->num_inputs; i > 0u; i--) {
            if (dma_reg_in[i - 1u]) {
                (void)dijun_npu_ocm_unregister_dma_ref(ctx->ocm_pool, in_v[i - 1u].fd, in_v[i - 1u].bytes);
            }
        }
    }
    for (j = req->num_outputs; j > 0u; j--) {
        if (out_sync_started[j - 1u]) {
            (void)try_dmabuf_sync(out_v[j - 1u].fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
            out_sync_started[j - 1u] = false;
        }
        if (out_maps[j - 1u]) {
            (void)munmap(out_maps[j - 1u], out_v[j - 1u].total_map);
        }
        free(out_stage[j - 1u]);
    }
    for (i = req->num_inputs; i > 0u; i--) {
        if (in_sync_started[i - 1u]) {
            (void)try_dmabuf_sync(in_v[i - 1u].fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            in_sync_started[i - 1u] = false;
        }
        if (in_maps[i - 1u]) {
            (void)munmap(in_maps[i - 1u], in_v[i - 1u].total_map);
        }
        free(in_stage[i - 1u]);
    }
    return rc;
}

static int run_stock_dmabuf_locked(struct dijun_npu_dual_ctx *ctx,
                                   struct dijun_npu_dual_slot *sl,
                                   const struct dijun_npu_dual_infer_req *req,
                                   const int *in_fds,
                                   const int *out_fds,
                                   enum dijun_npu_exec_route route_tag,
                                   struct dijun_npu_dual_infer_resp *out_resp)
{
    uint32_t lat_us = 0u;
    uint32_t voted_mhz = 0u;
    uint64_t t0;
    uint32_t total_out = 0u;
    int rc;

    rc = ensure_stock_slot_loaded_locked(ctx, sl);
    if (rc != 0) {
        return rc;
    }
    if (!ctx->stock_ops.infer_dmabuf_fn) {
        return -ENOSYS;
    }

    t0 = mono_now_us();
    ctx->stock_calls++;
    ctx->hw_possibly_awake = true;
    ctx->last_activity_us = t0;
    rc = ctx->stock_ops.infer_dmabuf_fn(ctx->stock_ops.ctx,
                                        sl->stock_handle,
                                        in_fds, req->inputs, req->num_inputs,
                                        out_fds, req->outputs, req->num_outputs,
                                        req->perf_level,
                                        &lat_us, &voted_mhz);
    if (rc != 0) {
        return rc;
    }

    for (uint32_t j = 0u; j < req->num_outputs; j++) {
        out_resp->out_tensor_bytes[j] = req->outputs[j].bytes;
        total_out += req->outputs[j].bytes;
    }
    if (lat_us == 0u) {
        uint64_t dt = mono_now_us() - t0;
        lat_us = (dt > UINT32_MAX) ? UINT32_MAX : (uint32_t)dt;
    }
    if (voted_mhz == 0u) {
        voted_mhz = dijun_npu_oss_perf_to_mhz(req->perf_level);
    }

    out_resp->route = route_tag;
    out_resp->out_bytes_written = total_out;
    out_resp->latency_us = lat_us;
    out_resp->zerocopy_mapped = 1u;
    out_resp->backend_hw = 1u;
    out_resp->inputs_bound = req->num_inputs;
    out_resp->outputs_bound = req->num_outputs;
    out_resp->voted_freq_mhz = voted_mhz;
    out_resp->mem_map_flags_used = 0x7u;
    out_resp->hw_time_us = (uint64_t)lat_us;
    ctx->current_freq_mhz = voted_mhz;
    return 0;
}

int dijun_npu_dual_infer_dmabuf(struct dijun_npu_dual_ctx *ctx,
                                const struct dijun_npu_dual_infer_req *req,
                                const int *in_fds,
                                const int *out_fds,
                                struct dijun_npu_dual_infer_resp *out_resp)
{
    struct validated_fd_slice in_v[DIJUN_NPU_OSS_MAX_IN_TENSORS];
    struct validated_fd_slice out_v[DIJUN_NPU_OSS_MAX_OUT_TENSORS];
    struct dijun_npu_dual_slot *sl;
    enum dijun_npu_backend_mode mode;
    int rc;

    if (!ctx || !req || !out_resp) {
        return -EINVAL;
    }
    memset(out_resp, 0, sizeof(*out_resp));

    pthread_mutex_lock(&ctx->lock);

    if (req->model_handle == 0u || req->model_handle > DIJUN_NPU_OSS_MAX_SLOTS) {
        ctx->fail_closed_rejects++;
        pthread_mutex_unlock(&ctx->lock);
        return -ENOENT;
    }
    sl = &ctx->slots[req->model_handle - 1u];
    if (!sl->in_use) {
        ctx->fail_closed_rejects++;
        pthread_mutex_unlock(&ctx->lock);
        return -ENOENT;
    }

    /* Mandatory security, DMA-BUF bounds, and overlap guard BEFORE backend routing. */
    memset(in_v, 0, sizeof(in_v));
    memset(out_v, 0, sizeof(out_v));
    rc = validate_dmabuf_slices(sl, req, in_fds, out_fds, in_v, out_v);
    if (rc != 0) {
        ctx->fail_closed_rejects++;
        pthread_mutex_unlock(&ctx->lock);
        return rc;
    }

    mode = (enum dijun_npu_backend_mode)atomic_load_explicit(&ctx->mode_atomic, memory_order_relaxed);

    if (mode == DIJUN_NPU_MODE_STOCK_ONLY) {
        rc = run_stock_dmabuf_locked(ctx, sl, req, in_fds, out_fds,
                                     DIJUN_NPU_ROUTE_STOCK, out_resp);
    } else if (mode == DIJUN_NPU_MODE_OSS_STRICT) {
        rc = run_oss_dmabuf_locked(ctx, sl, req, in_v, out_v, out_resp);
    } else {
        /* P0-7: OSS_WITH_FALLBACK honors pre-decided load_model fallback (uncompiled
         * engine, missing /dev/hpc-* node, unsupported op/NBG) and eligible OSS errors. */
        bool pre_decided_fallback =
            !sl->oss_supported &&
            (sl->fallback_reason == DIJUN_NPU_FB_ENGINE_UNCOMPILED ||
             sl->fallback_reason == DIJUN_NPU_FB_DEV_NODE_UNAVAILABLE ||
             sl->fallback_reason == DIJUN_NPU_FB_UNSUPPORTED_OP ||
             sl->fallback_reason == DIJUN_NPU_FB_UNSUPPORTED_NBG_VER ||
             (!ctx->oss_ops.exec_nbg_fn && !sl->oss_checked));
        if (pre_decided_fallback) {
            enum dijun_npu_fallback_reason fb_r = sl->fallback_reason;
            bool eng_missing = (!ctx->oss_ops.exec_nbg_fn && !sl->oss_checked);
            if (fb_r == DIJUN_NPU_FB_NONE) {
                fb_r = classify_fallback_reason(sl->oss_support_rc, eng_missing);
            }
            ctx->fallback_calls++;
            record_fallback_locked(ctx, fb_r, sl->oss_support_rc, sl->meta.format_ver);
            rc = run_stock_dmabuf_locked(ctx, sl, req, in_fds, out_fds,
                                         DIJUN_NPU_ROUTE_OSS_FALLBACK_STOCK, out_resp);
            if (rc == 0) {
                out_resp->fallback_reason = fb_r;
                snprintf(out_resp->fallback_reason_tag, sizeof(out_resp->fallback_reason_tag),
                         "%s", dijun_npu_fallback_reason_name(fb_r));
            }
        } else {
            rc = run_oss_dmabuf_locked(ctx, sl, req, in_v, out_v, out_resp);
            if (rc != 0 &&
                (is_fallback_eligible_err(rc) ||
                 (rc == -ENOSYS && !ctx->oss_ops.exec_nbg_fn))) {
                int oss_err = rc;
                bool eng_missing = (oss_err == -ENOSYS && !ctx->oss_ops.exec_nbg_fn);
                enum dijun_npu_fallback_reason fb_r = classify_fallback_reason(oss_err, eng_missing);
                memset(out_resp, 0, sizeof(*out_resp));
                ctx->fallback_calls++;
                record_fallback_locked(ctx, fb_r, oss_err, sl->meta.format_ver);
                rc = run_stock_dmabuf_locked(ctx, sl, req, in_fds, out_fds,
                                             DIJUN_NPU_ROUTE_OSS_FALLBACK_STOCK, out_resp);
                if (rc == 0) {
                    out_resp->fallback_reason = fb_r;
                    snprintf(out_resp->fallback_reason_tag, sizeof(out_resp->fallback_reason_tag),
                             "%s", dijun_npu_fallback_reason_name(fb_r));
                }
            }
        }
    }

    if (rc != 0) {
        ctx->fail_closed_rejects++;
        memset(out_resp, 0, sizeof(*out_resp));
    }

    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

int dijun_npu_dual_unload_model(struct dijun_npu_dual_ctx *ctx,
                                uint32_t model_handle)
{
    struct dijun_npu_dual_slot *sl;

    if (!ctx || model_handle == 0u || model_handle > DIJUN_NPU_OSS_MAX_SLOTS) {
        return -ENOENT;
    }

    pthread_mutex_lock(&ctx->lock);
    sl = &ctx->slots[model_handle - 1u];
    if (!sl->in_use) {
        pthread_mutex_unlock(&ctx->lock);
        return -ENOENT;
    }
    if (sl->stock_loaded && ctx->stock_ops.unload_model_fn) {
        (void)ctx->stock_ops.unload_model_fn(ctx->stock_ops.ctx, sl->stock_handle);
    }
    free(sl->nbg_copy);
    memset(sl, 0, sizeof(*sl));

    if (count_active_slots_locked(ctx) == 0u) {
        bool rel_oss = false;
        ctx->last_activity_us = mono_now_us();
        if (ctx->oss_ops.release_idle_fn) {
            (void)ctx->oss_ops.release_idle_fn(ctx->oss_ops.ctx, false, &rel_oss);
        }
        if (ctx->stock_ops.release_idle_fn) {
            (void)ctx->stock_ops.release_idle_fn(ctx->stock_ops.ctx, false);
        }
        if (ctx->ocm_pool) {
            (void)dijun_npu_ocm_release_idle(ctx->ocm_pool, NULL);
        }
        if (ctx->vdsp_pil) {
            (void)dijun_vdsp_pil_release_idle(ctx->vdsp_pil, NULL);
        }
        if (rel_oss) {
            ctx->hw_possibly_awake = false;
            ctx->current_freq_mhz = 0u;
        }
    }
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int dijun_npu_dual_set_freq(struct dijun_npu_dual_ctx *ctx,
                            enum dijun_npu_oss_perf_level perf_level,
                            uint32_t explicit_mhz,
                            bool query_only,
                            uint32_t *out_applied_mhz)
{
    enum dijun_npu_backend_mode mode;
    int rc = 0;

    if (!ctx) {
        return -EINVAL;
    }
    if ((uint32_t)perf_level > (uint32_t)DIJUN_NPU_OSS_PERF_MAX) {
        return -EINVAL;
    }
    if (explicit_mhz > DIJUN_NPU_OPP_MAX_MHZ) {
        return -EINVAL;
    }

    pthread_mutex_lock(&ctx->lock);
    if (query_only) {
        if (out_applied_mhz) *out_applied_mhz = ctx->current_freq_mhz;
        pthread_mutex_unlock(&ctx->lock);
        return 0;
    }

    mode = (enum dijun_npu_backend_mode)atomic_load_explicit(&ctx->mode_atomic, memory_order_relaxed);
    if (mode == DIJUN_NPU_MODE_OSS_STRICT) {
        if (!ctx->oss_ops.set_freq_fn) {
            rc = -ENOSYS;
        } else {
            uint32_t hz = 0u;
            uint32_t req_hz = explicit_mhz ? (explicit_mhz * 1000000u) : 0u;
            rc = ctx->oss_ops.set_freq_fn(ctx->oss_ops.ctx, perf_level, req_hz, &hz);
            if (rc == 0) {
                ctx->current_freq_mhz = hz / 1000000u;
            }
        }
    } else if (mode == DIJUN_NPU_MODE_OSS_WITH_FALLBACK && ctx->oss_ops.set_freq_fn) {
        uint32_t hz = 0u;
        uint32_t req_hz = explicit_mhz ? (explicit_mhz * 1000000u) : 0u;
        rc = ctx->oss_ops.set_freq_fn(ctx->oss_ops.ctx, perf_level, req_hz, &hz);
        if (rc == 0) {
            ctx->current_freq_mhz = hz / 1000000u;
        }
    } else if (ctx->stock_ops.set_freq_fn) {
        uint32_t mhz = 0u;
        rc = ctx->stock_ops.set_freq_fn(ctx->stock_ops.ctx, perf_level, explicit_mhz, &mhz);
        if (rc == 0) {
            ctx->current_freq_mhz = mhz;
        }
    } else {
        ctx->current_freq_mhz = explicit_mhz ? explicit_mhz : dijun_npu_oss_perf_to_mhz(perf_level);
    }

    if (rc == 0) {
        if (ctx->current_freq_mhz > 0u) {
            ctx->hw_possibly_awake = true;
            ctx->last_activity_us = mono_now_us();
        }
        if (out_applied_mhz) {
            *out_applied_mhz = ctx->current_freq_mhz;
        }
    }
    pthread_mutex_unlock(&ctx->lock);
    return rc;
}

int dijun_npu_dual_release_idle(struct dijun_npu_dual_ctx *ctx,
                                bool force_now,
                                bool *out_released)
{
    bool rel = false;
    int rc = 0;

    if (!ctx) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->lock);
    if (count_active_slots_locked(ctx) == 0u || force_now) {
        if (ctx->oss_ops.release_idle_fn) {
            bool orel = false;
            int orc = ctx->oss_ops.release_idle_fn(ctx->oss_ops.ctx, force_now, &orel);
            if (orc != 0) rc = orc;
            if (orel) rel = true;
        }
        if (ctx->stock_ops.release_idle_fn) {
            int src = ctx->stock_ops.release_idle_fn(ctx->stock_ops.ctx, force_now);
            if (src != 0 && rc == 0) rc = src;
            if (src == 0) rel = true;
        }
        if (ctx->ocm_pool) {
            bool ocm_clean = false;
            int orc2 = dijun_npu_ocm_release_idle(ctx->ocm_pool, &ocm_clean);
            if (orc2 != 0 && rc == 0) rc = orc2;
            if (ocm_clean) rel = true;
        }
        if (ctx->vdsp_pil) {
            bool vdsp_clean = false;
            int vrc = dijun_vdsp_pil_release_idle(ctx->vdsp_pil, &vdsp_clean);
            if (vrc != 0 && rc == 0) rc = vrc;
            if (vdsp_clean) rel = true;
        }
        if (rel || force_now) {
            ctx->current_freq_mhz = 0u;
            ctx->hw_possibly_awake = false;
        }
    }
    pthread_mutex_unlock(&ctx->lock);
    if (out_released) *out_released = rel;
    return rc;
}

int dijun_npu_dual_idle_grace_timeout_ms(struct dijun_npu_dual_ctx *ctx)
{
    uint64_t now_us;
    uint64_t elapsed_ms;
    uint32_t grace_ms;
    int timeout_ms = -1;

    if (!ctx) {
        return -1;
    }
    pthread_mutex_lock(&ctx->lock);
    if (!ctx->hw_possibly_awake || count_active_slots_locked(ctx) > 0u) {
        pthread_mutex_unlock(&ctx->lock);
        return -1;
    }
    now_us = mono_now_us();
    elapsed_ms = (now_us >= ctx->last_activity_us) ? ((now_us - ctx->last_activity_us) / 1000u) : 0u;
    grace_ms = ctx->idle_grace_ms ? ctx->idle_grace_ms : 1000u;

    if (elapsed_ms >= (uint64_t)grace_ms) {
        bool orel = false;
        if (ctx->oss_ops.release_idle_fn) {
            (void)ctx->oss_ops.release_idle_fn(ctx->oss_ops.ctx, false, &orel);
            if (!orel) {
                (void)ctx->oss_ops.release_idle_fn(ctx->oss_ops.ctx, true, &orel);
            }
        }
        if (ctx->stock_ops.release_idle_fn) {
            (void)ctx->stock_ops.release_idle_fn(ctx->stock_ops.ctx, true);
        }
        if (ctx->ocm_pool) {
            (void)dijun_npu_ocm_release_idle(ctx->ocm_pool, NULL);
        }
        if (ctx->vdsp_pil) {
            (void)dijun_vdsp_pil_release_idle(ctx->vdsp_pil, NULL);
        }
        ctx->current_freq_mhz = 0u;
        ctx->hw_possibly_awake = false;
        timeout_ms = -1;
    } else {
        uint64_t rem = (uint64_t)grace_ms - elapsed_ms;
        timeout_ms = (rem == 0u) ? 1 : (rem > 60000u ? 60000 : (int)rem);
    }
    pthread_mutex_unlock(&ctx->lock);
    return timeout_ms;
}

int dijun_npu_dual_get_stats(struct dijun_npu_dual_ctx *ctx,
                             struct dijun_npu_dual_stats *out_stats)
{
    if (!ctx || !out_stats) {
        return -EINVAL;
    }
    memset(out_stats, 0, sizeof(*out_stats));
    pthread_mutex_lock(&ctx->lock);
    out_stats->current_mode = (enum dijun_npu_backend_mode)atomic_load_explicit(&ctx->mode_atomic, memory_order_relaxed);
    out_stats->stock_calls = ctx->stock_calls;
    out_stats->oss_calls = ctx->oss_calls;
    out_stats->oss_success = ctx->oss_success;
    out_stats->fallback_calls = ctx->fallback_calls;
    out_stats->fail_closed_rejects = ctx->fail_closed_rejects;
    out_stats->ts_hw_glitches_caught = ctx->ts_hw_glitches_caught;
    out_stats->active_models = count_active_slots_locked(ctx);
    out_stats->mode_switches = ctx->mode_switches;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

int dijun_npu_dual_get_ext_stats(struct dijun_npu_dual_ctx *ctx,
                                 struct dijun_npu_dual_ext_stats *out_ext)
{
    if (!ctx || !out_ext) {
        return -EINVAL;
    }
    memset(out_ext, 0, sizeof(*out_ext));
    out_ext->struct_version = DIJUN_NPU_DUAL_EXT_STATS_VERSION;
    out_ext->struct_size = (uint32_t)sizeof(*out_ext);
    pthread_mutex_lock(&ctx->lock);
    out_ext->last_fallback_reason_code = ctx->last_fallback_reason_code;
    out_ext->last_fallback_err = ctx->last_fallback_err;
    out_ext->last_fallback_nbg_ver = ctx->last_fallback_nbg_ver;
    memcpy(out_ext->last_fallback_reason, ctx->last_fallback_reason,
           sizeof(out_ext->last_fallback_reason));
    if (ctx->ocm_pool) {
        struct dijun_npu_ocm_stats os;
        if (dijun_npu_ocm_get_stats(ctx->ocm_pool, &os) == 0) {
            out_ext->ocm_active_leases = os.active_leases;
            out_ext->ocm_used_bytes = os.used_bytes;
            out_ext->ocm_power_votes = os.power_vote_count;
            out_ext->ocm_open_fds = os.open_ocm_fds;
            out_ext->ocm_alloc_calls = os.alloc_calls;
            out_ext->ocm_return_calls = os.return_calls;
            out_ext->ocm_aba_rejects = os.aba_rejects;
            out_ext->ocm_unaligned_rejects = os.unaligned_rejects;
            out_ext->ocm_collision_rejects = os.collision_rejects;
        }
    }
    if (ctx->vdsp_pil) {
        struct dijun_vdsp_pil_stats vs;
        if (dijun_vdsp_pil_get_stats(ctx->vdsp_pil, &vs) == 0) {
            out_ext->vdsp_pil_active_plugins = vs.active_plugins;
            out_ext->vdsp_pil_active_maps = vs.active_maps;
            out_ext->vdsp_pil_load_calls = vs.load_calls;
            out_ext->vdsp_pil_exec_calls = vs.exec_calls;
            out_ext->vdsp_pil_unload_calls = vs.unload_calls;
            out_ext->vdsp_pil_siblings_retired = vs.siblings_retired_on_close;
        }
    }
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

bool dijun_npu_dual_is_idle_clean(struct dijun_npu_dual_ctx *ctx)
{
    bool clean;
    if (!ctx) return true;
    pthread_mutex_lock(&ctx->lock);
    clean = (count_active_slots_locked(ctx) == 0u &&
             !ctx->hw_possibly_awake &&
             ctx->current_freq_mhz == 0u);
    if (clean && ctx->ocm_pool) {
        struct dijun_npu_ocm_stats os;
        if (dijun_npu_ocm_get_stats(ctx->ocm_pool, &os) == 0) {
            if (os.active_leases != 0u || os.used_bytes != 0u ||
                os.power_vote_count != 0u || os.open_ocm_fds != 0u ||
                os.quarantined_leases != 0u || os.dev_fd_open) {
                clean = false;
            }
        }
    }
    if (clean && ctx->vdsp_pil) {
        struct dijun_vdsp_pil_stats vs;
        if (dijun_vdsp_pil_get_stats(ctx->vdsp_pil, &vs) == 0) {
            if (vs.active_plugins != 0u || vs.active_maps != 0u ||
                vs.active_ocm_leases != 0u || vs.quarantined_slots != 0u ||
                vs.xvp_fd_open) {
                clean = false;
            }
        }
    }
    pthread_mutex_unlock(&ctx->lock);
    return clean;
}

int dijun_npu_dual_nnrt_query_caps(struct dijun_npu_dual_ctx *ctx,
                                   struct dijun_npu_dual_nnrt_caps *out_caps)
{
    static const char kDevName[] = "XRING-O1-VIP9000-NanoQI-MP6-Dual";
    static const char kVendorName[] = "Xiaomi-XRING";
    struct dijun_npu_dual_probe_resp pr;

    if (!out_caps) {
        return -EINVAL;
    }
    memset(out_caps, 0, sizeof(*out_caps));
    out_caps->hdi_major = 2u;
    out_caps->hdi_minor = 1u;
    memcpy(out_caps->device_name, kDevName, sizeof(kDevName));
    memcpy(out_caps->vendor_name, kVendorName, sizeof(kVendorName));
    out_caps->float16_supported = true;
    out_caps->int4_uint4_supported = true;
    out_caps->model_cache_supported = true;
    out_caps->offline_aot_only = true;
    out_caps->primary_op_count = DIJUN_NPU_OSS_NNRT_PRIMARY_OPS;
    out_caps->custom_op_count = DIJUN_NPU_OSS_NNRT_CUSTOM_OPS;
    out_caps->total_op_count = DIJUN_NPU_OSS_NNRT_TOTAL_OPS;
    out_caps->core_count = 6u;
    out_caps->vip_sram_bytes = DIJUN_NPU_VIP_SRAM_TOTAL_BYTES;
    out_caps->max_freq_hz = DIJUN_NPU_OPP_MAX_MHZ * 1000000u;

    if (ctx && dijun_npu_dual_probe(ctx, &pr) == 0) {
        out_caps->active_mode = pr.active_mode;
        out_caps->core_count = pr.core_count;
        out_caps->max_freq_hz = pr.max_freq_mhz * 1000000u;
        if (pr.active_mode == DIJUN_NPU_MODE_STOCK_ONLY) {
            out_caps->available = (pr.stock_engine_ready != 0u);
        } else if (pr.active_mode == DIJUN_NPU_MODE_OSS_STRICT) {
            out_caps->available = (pr.oss_engine_ready != 0u);
        } else {
            out_caps->available = (pr.oss_engine_ready != 0u || pr.stock_engine_ready != 0u);
        }
    }
    return 0;
}

int dijun_npu_dual_nnrt_get_supported_ops(const uint32_t *op_ids,
                                          size_t count,
                                          bool *out_supported)
{
    if (count == 0u) {
        return 0;
    }
    if (!op_ids || !out_supported) {
        return -EINVAL;
    }
    for (size_t i = 0u; i < count; i++) {
        out_supported[i] = (op_ids[i] < DIJUN_NPU_OSS_NNRT_TOTAL_OPS);
    }
    return 0;
}
