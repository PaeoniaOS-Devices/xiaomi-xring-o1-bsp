/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_vpu_oss_bridge.c - Independent dynamic dlopen/dlsym bridge linking
 * bsp/vpu-bridge to libxring_vpu_vcmd (user-drivers-private@165c27af).
 *
 * Pure C11, thread-safe, zero IPC/socket symbols, zero abort/assert/exit/
 * fchmod/chmod/emutls, zero /dev/dri references.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_oss_bridge.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef DIJUN_VPU_WITH_XRING_HEADERS

struct dijun_vpu_oss_syms {
    const char *(*version_string)(void);

    uint32_t (*enc_stream_abi_version)(void);
    int  (*enc_stream_cfg_default)(struct xring_vpu_enc_stream_cfg *,
                                   enum xring_vpu_enc_codec,
                                   enum xring_vpu_hevc_enc_pix_fmt,
                                   uint32_t, uint32_t, uint32_t,
                                   uint32_t, uint32_t,
                                   enum xring_vpu_rc_mode);
    int  (*enc_stream_open)(const struct xring_vpu_enc_stream_cfg *,
                            xring_vpu_enc_stream_t **);
    int  (*enc_stream_encode)(xring_vpu_enc_stream_t *,
                              const struct xring_vpu_enc_frame_in *,
                              struct xring_vpu_enc_packet *);
    int  (*enc_stream_force_idr)(xring_vpu_enc_stream_t *);
    int  (*enc_stream_reconfigure_rc)(xring_vpu_enc_stream_t *,
                                      const struct xring_vpu_rc_config *);
    int  (*enc_stream_get_stats)(xring_vpu_enc_stream_t *,
                                 struct xring_vpu_rc_stats *, uint64_t *);
    int  (*enc_stream_reset)(xring_vpu_enc_stream_t *);
    void (*enc_stream_close)(xring_vpu_enc_stream_t *);
    void (*enc_packet_free)(struct xring_vpu_enc_packet *);

    void (*drc_init)(struct xring_vpu_drc_fsm *);
    int  (*drc_start)(struct xring_vpu_drc_fsm *,
                      const struct xring_vpu_drc_geom *);
    int  (*drc_check_change)(const struct xring_vpu_drc_fsm *,
                             const struct xring_vpu_drc_geom *, bool *);
    int  (*drc_begin_drain)(struct xring_vpu_drc_fsm *,
                            const struct xring_vpu_drc_geom *);
    int  (*drc_mark_drained)(struct xring_vpu_drc_fsm *, uint32_t, uint32_t);
    int  (*drc_commit_realloc)(struct xring_vpu_drc_fsm *, bool, int,
                               uint32_t, struct xring_vpu_drc_event *);
    int  (*drc_resume_running)(struct xring_vpu_drc_fsm *);
    void (*drc_reset)(struct xring_vpu_drc_fsm *);

    int  (*h264_decode_stream_drc)(const uint8_t *, size_t,
                                   const struct xring_vpu_h264_decode_opts *,
                                   xring_vpu_h264_drc_frame_cb, void *,
                                   struct xring_vpu_h264_stream_result *);
    int  (*hevc_decode_stream_drc)(const uint8_t *, size_t,
                                   const struct xring_vpu_hevc_decode_opts *,
                                   xring_vpu_hevc_drc_frame_cb, void *,
                                   struct xring_vpu_hevc_stream_result *);

    int  (*jpeg_decode_frame)(const uint8_t *, size_t,
                              const struct xring_vpu_jpeg_dec_opts *,
                              uint8_t **, size_t *,
                              struct xring_vpu_jpeg_decode_result *);
    int  (*jpeg_encode_frame)(const uint8_t *, size_t,
                              const struct xring_vpu_jpeg_enc_params *,
                              const struct xring_vpu_jpeg_enc_opts *,
                              uint8_t **, size_t *,
                              struct xring_vpu_jpeg_encode_result *);

    int  (*heif_decode_to_yuv)(const uint8_t *, size_t,
                               const struct xring_vpu_hevc_decode_opts *,
                               uint8_t **, size_t *,
                               struct xring_vpu_heif_decode_result *);
    int  (*heif_encode_from_yuv)(const uint8_t *, size_t,
                                 const struct xring_vpu_heif_encode_params *,
                                 const struct xring_vpu_hevc_encode_opts *,
                                 uint8_t **, size_t *,
                                 struct xring_vpu_heif_encode_result *);
};

#endif /* DIJUN_VPU_WITH_XRING_HEADERS */

struct dijun_vpu_oss_ctx {
    pthread_mutex_t                mu;
    struct dijun_vpu_engine_config cfg;
    void                          *dl_handle;
    char                           loaded_path[DIJUN_VPU_OSS_PATH_MAX];
    bool                           lib_loaded;
    uint32_t                       abi_version;
    char                           oss_version[32];
    uint32_t                       active_sessions;
#ifdef DIJUN_VPU_WITH_XRING_HEADERS
    struct dijun_vpu_oss_syms      syms;
#endif
    uint64_t                       enc_frames;
    uint64_t                       enc_idr_frames;
    uint32_t                       enc_last_qp;
    uint32_t                       enc_min_qp;
    uint64_t                       enc_low_qp_frames;
    uint64_t                       enc_reconfig_count;
    uint64_t                       dec_frames;
    uint64_t                       dec_b_frames;
    uint64_t                       dec_drc_switches;
    uint64_t                       dec_res_sync_count;
    uint64_t                       still_jpeg_dec_ok;
    uint64_t                       still_jpeg_enc_ok;
    uint64_t                       still_heif_dec_ok;
    uint64_t                       still_heif_enc_ok;
    uint64_t                       fallback_count;
    uint64_t                       fail_closed_rejects;
    uint32_t                       last_drc_width;
    uint32_t                       last_drc_height;
    uint64_t                       last_status_write_ns;
    uint32_t                       status_frame_ctr;
    char                           enc_active_str[24];
    char                           dec_active_str[24];
    char                           still_active_str[24];
    char                           last_fallback_reason[DIJUN_VPU_OSS_REASON_MAX];
};

struct dijun_vpu_oss_enc_session {
    dijun_vpu_oss_ctx_t         *ctx;
    pthread_mutex_t              lock;
    struct dijun_vpu_oss_enc_cfg cfg;
    uint8_t                      min_qp_seen;
    uint64_t                     reconfig_count;
#ifdef DIJUN_VPU_WITH_XRING_HEADERS
    xring_vpu_enc_stream_t      *stream;
    struct xring_vpu_rc_config   cur_rc;
#endif
};

struct dijun_vpu_oss_dec_session {
    dijun_vpu_oss_ctx_t          *ctx;
    pthread_mutex_t               lock;
    struct dijun_vpu_oss_dec_cfg  cfg;
    struct dijun_vpu_oss_dec_geom cur_geom;
    enum dijun_vpu_oss_drc_phase  phase;
    uint32_t                      drc_switches;
    uint32_t                      decode_counter;
    bool                          has_geom;
#ifdef DIJUN_VPU_WITH_XRING_HEADERS
    struct xring_vpu_drc_fsm      drc_fsm;
#endif
};

static pthread_mutex_t g_oss_global_mu = PTHREAD_MUTEX_INITIALIZER;
static dijun_vpu_oss_ctx_t *g_oss_global_ctx = NULL;
static char g_oss_conf_override[DIJUN_VPU_OSS_PATH_MAX];
static uint32_t g_status_tmp_seq = 0u;

static void copy_str_safe(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int validate_safe_path(const char *path)
{
    if (!path || path[0] != '/') return -EINVAL;
    size_t len = strlen(path);
    if (len >= DIJUN_VPU_OSS_PATH_MAX) return -ENAMETOOLONG;
    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7fu) return -EINVAL;
        if (c == '/' && i + 1u < len && path[i + 1u] == '/') return -EINVAL;
        if (c == '.' && i + 1u < len && path[i + 1u] == '.') {
            bool prev_s = (i == 0u || path[i - 1u] == '/');
            bool next_s = (i + 2u == len || path[i + 2u] == '/');
            if (prev_s && next_s) return -EPERM;
        }
    }
    return 0;
}

#ifdef DIJUN_VPU_WITH_XRING_HEADERS
static uint32_t align_up_u32(uint32_t v, uint32_t align)
{
    if (align <= 1u) return v;
    uint32_t rem = v % align;
    if (rem == 0u) return v;
    if (v > UINT32_MAX - (align - rem)) return 0u;
    return v + (align - rem);
}

static bool is_pow2_u32(uint32_t v)
{
    return (v != 0u) && ((v & (v - 1u)) == 0u);
}

static uint32_t calc_t6_stride_bytes(uint32_t width, uint32_t bit_depth, uint32_t align)
{
    uint32_t bpp = (bit_depth == 10u) ? 2u : 1u;
    if (width == 0u || width > UINT32_MAX / bpp) return 0u;
    uint32_t row = width * bpp;
    uint32_t eff_align = (align >= 16u && align <= 2048u && is_pow2_u32(align)) ? align : 128u;
    return align_up_u32(row, eff_align);
}
#endif

bool dijun_vpu_oss_is_fallback_eligible(int err)
{
    return (err == -ENOENT || err == -ENOSYS || err == -ENOTSUP ||
            err == -EPROTONOSUPPORT || err == -EPROTO || err == -ELIBACC);
}

const char *dijun_vpu_enc_sel_name(enum dijun_vpu_enc_engine_sel sel)
{
    return (sel == DIJUN_VPU_ENC_SEL_OSS) ? "oss" : "stock";
}

const char *dijun_vpu_dec_sel_name(enum dijun_vpu_dec_engine_sel sel)
{
    switch (sel) {
    case DIJUN_VPU_DEC_SEL_OSS:      return "oss";
    case DIJUN_VPU_DEC_SEL_OSS_H264: return "oss-h264";
    case DIJUN_VPU_DEC_SEL_OSS_HEVC: return "oss-hevc";
    case DIJUN_VPU_DEC_SEL_STOCK:
    default:                         return "stock";
    }
}

const char *dijun_vpu_still_sel_name(enum dijun_vpu_still_engine_sel sel)
{
    return (sel == DIJUN_VPU_STILL_SEL_OSS) ? "oss" : "stock";
}

const char *dijun_vpu_rc_mode_name(enum dijun_vpu_oss_rc_mode mode)
{
    switch (mode) {
    case DIJUN_VPU_OSS_RC_CQP:         return "cqp";
    case DIJUN_VPU_OSS_RC_VBR:         return "vbr";
    case DIJUN_VPU_OSS_RC_LOW_LATENCY: return "low_latency";
    case DIJUN_VPU_OSS_RC_CBR:
    default:                           return "cbr";
    }
}

static int parse_enc_sel(const char *s, size_t n, enum dijun_vpu_enc_engine_sel *out)
{
    if (n == 5u && memcmp(s, "stock", 5u) == 0) { *out = DIJUN_VPU_ENC_SEL_STOCK; return 0; }
    if (n == 3u && memcmp(s, "oss", 3u) == 0)   { *out = DIJUN_VPU_ENC_SEL_OSS; return 0; }
    return -EINVAL;
}

static int parse_dec_sel(const char *s, size_t n, enum dijun_vpu_dec_engine_sel *out)
{
    if (n == 5u && memcmp(s, "stock", 5u) == 0)    { *out = DIJUN_VPU_DEC_SEL_STOCK; return 0; }
    if (n == 3u && memcmp(s, "oss", 3u) == 0)      { *out = DIJUN_VPU_DEC_SEL_OSS; return 0; }
    if (n == 8u && memcmp(s, "oss-h264", 8u) == 0) { *out = DIJUN_VPU_DEC_SEL_OSS_H264; return 0; }
    if (n == 8u && memcmp(s, "oss-hevc", 8u) == 0) { *out = DIJUN_VPU_DEC_SEL_OSS_HEVC; return 0; }
    return -EINVAL;
}

static int parse_still_sel(const char *s, size_t n, enum dijun_vpu_still_engine_sel *out)
{
    if (n == 5u && memcmp(s, "stock", 5u) == 0) { *out = DIJUN_VPU_STILL_SEL_STOCK; return 0; }
    if (n == 3u && memcmp(s, "oss", 3u) == 0)   { *out = DIJUN_VPU_STILL_SEL_OSS; return 0; }
    return -EINVAL;
}

static int parse_rc_mode(const char *s, size_t n, enum dijun_vpu_oss_rc_mode *out)
{
    if (n == 3u && memcmp(s, "cqp", 3u) == 0)          { *out = DIJUN_VPU_OSS_RC_CQP; return 0; }
    if (n == 3u && memcmp(s, "cbr", 3u) == 0)          { *out = DIJUN_VPU_OSS_RC_CBR; return 0; }
    if (n == 3u && memcmp(s, "vbr", 3u) == 0)          { *out = DIJUN_VPU_OSS_RC_VBR; return 0; }
    if (n == 11u && memcmp(s, "low_latency", 11u) == 0){ *out = DIJUN_VPU_OSS_RC_LOW_LATENCY; return 0; }
    return -EINVAL;
}

static int parse_u32_bounded(const char *s, size_t n, uint32_t min_v, uint32_t max_v, uint32_t *out)
{
    if (!s || n == 0u || n > 10u) return -EINVAL;
    uint64_t val = 0u;
    for (size_t i = 0u; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return -EINVAL;
        val = val * 10u + (uint64_t)(s[i] - '0');
        if (val > max_v) return -ERANGE;
    }
    if (val < min_v) return -ERANGE;
    *out = (uint32_t)val;
    return 0;
}

struct dijun_vpu_engine_config dijun_vpu_engine_config_default(void)
{
    struct dijun_vpu_engine_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.enc_engine = DIJUN_VPU_ENC_SEL_STOCK;
    cfg.dec_engine = DIJUN_VPU_DEC_SEL_STOCK;
    cfg.still_engine = DIJUN_VPU_STILL_SEL_STOCK;
    cfg.fallback_stock = 1u;
    cfg.enc_qp_min = 10u;
    cfg.enc_qp_max = 51u;
    cfg.enc_rc_mode = DIJUN_VPU_OSS_RC_CBR;
    copy_str_safe(cfg.oss_lib_path, sizeof(cfg.oss_lib_path), DIJUN_VPU_OSS_DEFAULT_LIB_PATH);
    copy_str_safe(cfg.status_path, sizeof(cfg.status_path), DIJUN_VPU_VENDOR_STATUS_PATH);
    copy_str_safe(cfg.thermal_ceiling_path, sizeof(cfg.thermal_ceiling_path),
                  DIJUN_VPU_THERMAL_CEILING_DEFAULT);
    return cfg;
}

int dijun_vpu_engine_config_parse_buffer(const char *buf, size_t len,
                                         struct dijun_vpu_engine_config *out_cfg)
{
    if (!out_cfg) return -EINVAL;
    if (!buf && len > 0u) return -EINVAL;
    if (len > DIJUN_VPU_ENGINE_CONF_MAX_BYTES) return -EFBIG;
    for (size_t i = 0u; i < len; i++) {
        if (buf[i] == '\0') return -EINVAL;
    }

    struct dijun_vpu_engine_config cfg = dijun_vpu_engine_config_default();
    uint32_t seen_mask = 0u;
    size_t pos = 0u;

    while (pos < len) {
        size_t ls = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t le = pos;
        if (pos < len && buf[pos] == '\n') pos++;
        if (le > ls && buf[le - 1u] == '\r') le--;

        size_t s = ls;
        while (s < le && (buf[s] == ' ' || buf[s] == '\t')) s++;
        size_t e = le;
        while (e > s && (buf[e - 1u] == ' ' || buf[e - 1u] == '\t')) e--;
        if (s == e || buf[s] == '#') continue;

        size_t eq = s;
        while (eq < e && buf[eq] != '=') eq++;
        if (eq == s || eq >= e - 1u) return -EINVAL;

        size_t ks = s, ke = eq, vs = eq + 1u, ve = e;
        while (ke > ks && (buf[ke - 1u] == ' ' || buf[ke - 1u] == '\t')) ke--;
        while (vs < ve && (buf[vs] == ' ' || buf[vs] == '\t')) vs++;
        size_t klen = ke - ks;
        size_t vlen = ve - vs;
        if (klen == 0u || vlen == 0u) return -EINVAL;

        if (klen == 20u && memcmp(buf + ks, "DIJUN_VPU_ENC_ENGINE", 20u) == 0) {
            if (seen_mask & (1u << 0)) return -EINVAL;
            seen_mask |= (1u << 0);
            if (parse_enc_sel(buf + vs, vlen, &cfg.enc_engine) != 0) return -EINVAL;
        } else if (klen == 20u && memcmp(buf + ks, "DIJUN_VPU_DEC_ENGINE", 20u) == 0) {
            if (seen_mask & (1u << 1)) return -EINVAL;
            seen_mask |= (1u << 1);
            if (parse_dec_sel(buf + vs, vlen, &cfg.dec_engine) != 0) return -EINVAL;
        } else if (klen == 22u && memcmp(buf + ks, "DIJUN_VPU_STILL_ENGINE", 22u) == 0) {
            if (seen_mask & (1u << 2)) return -EINVAL;
            seen_mask |= (1u << 2);
            if (parse_still_sel(buf + vs, vlen, &cfg.still_engine) != 0) return -EINVAL;
        } else if (klen == 24u && memcmp(buf + ks, "DIJUN_VPU_FALLBACK_STOCK", 24u) == 0) {
            if (seen_mask & (1u << 3)) return -EINVAL;
            seen_mask |= (1u << 3);
            if (vlen != 1u || (buf[vs] != '0' && buf[vs] != '1')) return -EINVAL;
            cfg.fallback_stock = (uint32_t)(buf[vs] - '0');
        } else if (klen == 20u && memcmp(buf + ks, "DIJUN_VPU_ENC_QP_MIN", 20u) == 0) {
            uint32_t qv = 0u;
            if (seen_mask & (1u << 4)) return -EINVAL;
            seen_mask |= (1u << 4);
            if (parse_u32_bounded(buf + vs, vlen, 0u, 51u, &qv) != 0) return -EINVAL;
            cfg.enc_qp_min = (uint8_t)qv;
        } else if (klen == 20u && memcmp(buf + ks, "DIJUN_VPU_ENC_QP_MAX", 20u) == 0) {
            uint32_t qv = 0u;
            if (seen_mask & (1u << 5)) return -EINVAL;
            seen_mask |= (1u << 5);
            if (parse_u32_bounded(buf + vs, vlen, 0u, 51u, &qv) != 0) return -EINVAL;
            cfg.enc_qp_max = (uint8_t)qv;
        } else if (klen == 21u && memcmp(buf + ks, "DIJUN_VPU_ENC_RC_MODE", 21u) == 0) {
            if (seen_mask & (1u << 6)) return -EINVAL;
            seen_mask |= (1u << 6);
            if (parse_rc_mode(buf + vs, vlen, &cfg.enc_rc_mode) != 0) return -EINVAL;
        } else if (klen == 22u && memcmp(buf + ks, "DIJUN_VPU_OSS_LIB_PATH", 22u) == 0) {
            char tmp[DIJUN_VPU_OSS_PATH_MAX];
            if (seen_mask & (1u << 7)) return -EINVAL;
            seen_mask |= (1u << 7);
            if (vlen >= sizeof(tmp)) return -ENAMETOOLONG;
            memcpy(tmp, buf + vs, vlen);
            tmp[vlen] = '\0';
            if (tmp[0] != '/' || validate_safe_path(tmp) != 0) return -EINVAL;
            copy_str_safe(cfg.oss_lib_path, sizeof(cfg.oss_lib_path), tmp);
        } else if (klen == 21u && memcmp(buf + ks, "DIJUN_VPU_STATUS_PATH", 21u) == 0) {
            char tmp[DIJUN_VPU_OSS_PATH_MAX];
            if (seen_mask & (1u << 8)) return -EINVAL;
            seen_mask |= (1u << 8);
            if (vlen >= sizeof(tmp)) return -ENAMETOOLONG;
            memcpy(tmp, buf + vs, vlen);
            tmp[vlen] = '\0';
            if (tmp[0] != '/' || validate_safe_path(tmp) != 0) return -EINVAL;
            copy_str_safe(cfg.status_path, sizeof(cfg.status_path), tmp);
        } else if (klen == 30u && memcmp(buf + ks, "DIJUN_VPU_THERMAL_CEILING_PATH", 30u) == 0) {
            char tmp[DIJUN_VPU_OSS_PATH_MAX];
            if (seen_mask & (1u << 9)) return -EINVAL;
            seen_mask |= (1u << 9);
            if (vlen >= sizeof(tmp)) return -ENAMETOOLONG;
            memcpy(tmp, buf + vs, vlen);
            tmp[vlen] = '\0';
            if (tmp[0] != '/' || validate_safe_path(tmp) != 0) return -EINVAL;
            /* Hard thermal lock: config file may ONLY select official dijun_xring_thermd paths. */
            if (strcmp(tmp, DIJUN_VPU_THERMAL_CEILING_DEFAULT) != 0 &&
                strcmp(tmp, DIJUN_VPU_THERMAL_CEILING_MIRROR) != 0) {
                return -EINVAL;
            }
            copy_str_safe(cfg.thermal_ceiling_path, sizeof(cfg.thermal_ceiling_path), tmp);
        } else {
            return -EINVAL;
        }
    }

    if (cfg.enc_qp_min > cfg.enc_qp_max) return -EINVAL;
    *out_cfg = cfg;
    return 0;
}

int dijun_vpu_engine_config_load_file(const char *path,
                                      struct dijun_vpu_engine_config *out_cfg)
{
    if (!out_cfg) return -EINVAL;
    int rc = validate_safe_path(path);
    if (rc != 0) return rc;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;

    struct stat st;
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
        close(fd);
        return -EPERM;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > DIJUN_VPU_ENGINE_CONF_MAX_BYTES) {
        close(fd);
        return -EFBIG;
    }

    char buf[DIJUN_VPU_ENGINE_CONF_MAX_BYTES + 1u];
    size_t got = 0u;
    for (;;) {
        ssize_t n = read(fd, buf + got, sizeof(buf) - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            close(fd);
            return rc;
        }
        if (n == 0) break;
        got += (size_t)n;
        if (got > DIJUN_VPU_ENGINE_CONF_MAX_BYTES) {
            close(fd);
            return -EFBIG;
        }
    }
    close(fd);
    return dijun_vpu_engine_config_parse_buffer(buf, got, out_cfg);
}

int dijun_vpu_engine_config_resolve(const char *opt_override_file,
                                    struct dijun_vpu_engine_config *out_cfg)
{
    if (!out_cfg) return -EINVAL;
    struct dijun_vpu_engine_config cfg = dijun_vpu_engine_config_default();

    /* Layer 1: explicit override file -> vendor conf (never /data/local/tmp for non-root/shell). */
    if (opt_override_file && opt_override_file[0] != '\0') {
        int rc = dijun_vpu_engine_config_load_file(opt_override_file, &cfg);
        if (rc != 0) return rc;
    } else {
        char ov[DIJUN_VPU_OSS_PATH_MAX];
        pthread_mutex_lock(&g_oss_global_mu);
        copy_str_safe(ov, sizeof(ov), g_oss_conf_override);
        pthread_mutex_unlock(&g_oss_global_mu);

        if (ov[0] != '\0') {
            int rc = dijun_vpu_engine_config_load_file(ov, &cfg);
            if (rc != 0) return rc;
        } else {
            uid_t euid = geteuid();
            if (dijun_vpu_engine_config_load_file(DIJUN_VPU_ENGINE_CONF_VENDOR_PATH, &cfg) != 0) {
                cfg = dijun_vpu_engine_config_default();
            }
            if (euid == 0u || euid == 2000u) {
                struct dijun_vpu_engine_config dcfg;
                if (dijun_vpu_engine_config_load_file(DIJUN_VPU_ENGINE_CONF_DATA_PATH, &dcfg) == 0) {
                    cfg = dcfg;
                }
            }
        }
    }

    /* Layer 2: Environment variable overrides (strictly validated; invalid value fails closed). */
    const char *env_enc = getenv("DIJUN_VPU_ENC_ENGINE");
    if (env_enc && env_enc[0] != '\0') {
        if (parse_enc_sel(env_enc, strlen(env_enc), &cfg.enc_engine) != 0) return -EINVAL;
    }
    const char *env_dec = getenv("DIJUN_VPU_DEC_ENGINE");
    if (env_dec && env_dec[0] != '\0') {
        if (parse_dec_sel(env_dec, strlen(env_dec), &cfg.dec_engine) != 0) return -EINVAL;
    }
    const char *env_still = getenv("DIJUN_VPU_STILL_ENGINE");
    if (env_still && env_still[0] != '\0') {
        if (parse_still_sel(env_still, strlen(env_still), &cfg.still_engine) != 0) return -EINVAL;
    }
    const char *env_fb = getenv("DIJUN_VPU_FALLBACK_STOCK");
    if (env_fb && env_fb[0] != '\0') {
        if (strlen(env_fb) != 1u || (env_fb[0] != '0' && env_fb[0] != '1')) return -EINVAL;
        cfg.fallback_stock = (uint32_t)(env_fb[0] - '0');
    }
    const char *env_qmin = getenv("DIJUN_VPU_ENC_QP_MIN");
    if (env_qmin && env_qmin[0] != '\0') {
        uint32_t qv = 0u;
        if (parse_u32_bounded(env_qmin, strlen(env_qmin), 0u, 51u, &qv) != 0) return -EINVAL;
        cfg.enc_qp_min = (uint8_t)qv;
    }
    const char *env_qmax = getenv("DIJUN_VPU_ENC_QP_MAX");
    if (env_qmax && env_qmax[0] != '\0') {
        uint32_t qv = 0u;
        if (parse_u32_bounded(env_qmax, strlen(env_qmax), 0u, 51u, &qv) != 0) return -EINVAL;
        cfg.enc_qp_max = (uint8_t)qv;
    }
    const char *env_rc = getenv("DIJUN_VPU_ENC_RC_MODE");
    if (env_rc && env_rc[0] != '\0') {
        if (parse_rc_mode(env_rc, strlen(env_rc), &cfg.enc_rc_mode) != 0) return -EINVAL;
    }
    const char *env_lib = getenv("DIJUN_VPU_OSS_LIB_PATH");
    if (env_lib && env_lib[0] != '\0') {
        if (env_lib[0] != '/' || validate_safe_path(env_lib) != 0) return -EINVAL;
        copy_str_safe(cfg.oss_lib_path, sizeof(cfg.oss_lib_path), env_lib);
    }
    const char *env_stat = getenv("DIJUN_VPU_STATUS_PATH");
    if (env_stat && env_stat[0] != '\0') {
        if (env_stat[0] != '/' || validate_safe_path(env_stat) != 0) return -EINVAL;
        copy_str_safe(cfg.status_path, sizeof(cfg.status_path), env_stat);
    }

    if (cfg.enc_qp_min > cfg.enc_qp_max) return -EINVAL;
    *out_cfg = cfg;
    return 0;
}

enum dijun_vpu_route_decision dijun_vpu_oss_select_enc_route(
    const struct dijun_vpu_engine_config *cfg)
{
    if (!cfg || cfg->enc_engine != DIJUN_VPU_ENC_SEL_OSS) {
        return DIJUN_VPU_ROUTE_STOCK;
    }
    return DIJUN_VPU_ROUTE_OSS;
}

enum dijun_vpu_route_decision dijun_vpu_oss_select_dec_route(
    const struct dijun_vpu_engine_config *cfg,
    uint32_t codec_type)
{
    if (!cfg || cfg->dec_engine == DIJUN_VPU_DEC_SEL_STOCK) {
        return DIJUN_VPU_ROUTE_STOCK;
    }
    switch (codec_type) {
    case DIJUN_VPU_OSS_CODEC_AVC:
        return (cfg->dec_engine == DIJUN_VPU_DEC_SEL_OSS ||
                cfg->dec_engine == DIJUN_VPU_DEC_SEL_OSS_H264)
                   ? DIJUN_VPU_ROUTE_OSS
                   : DIJUN_VPU_ROUTE_STOCK;
    case DIJUN_VPU_OSS_CODEC_HEVC:
        return (cfg->dec_engine == DIJUN_VPU_DEC_SEL_OSS ||
                cfg->dec_engine == DIJUN_VPU_DEC_SEL_OSS_HEVC)
                   ? DIJUN_VPU_ROUTE_OSS
                   : DIJUN_VPU_ROUTE_STOCK;
    case DIJUN_VPU_OSS_CODEC_VP9:
    case DIJUN_VPU_OSS_CODEC_AV1:
    default:
        return DIJUN_VPU_ROUTE_STOCK;
    }
}

enum dijun_vpu_route_decision dijun_vpu_oss_select_still_route(
    const struct dijun_vpu_engine_config *cfg)
{
    if (!cfg || cfg->still_engine != DIJUN_VPU_STILL_SEL_OSS) {
        return DIJUN_VPU_ROUTE_STOCK;
    }
    return DIJUN_VPU_ROUTE_OSS;
}

static void set_fallback_reason_locked(dijun_vpu_oss_ctx_t *ctx, const char *reason)
{
    copy_str_safe(ctx->last_fallback_reason, sizeof(ctx->last_fallback_reason),
                  (reason && reason[0]) ? reason : "unknown");
}

void dijun_vpu_oss_ctx_record_fallback(dijun_vpu_oss_ctx_t *ctx, const char *reason)
{
    if (!ctx) return;
    __atomic_fetch_add(&ctx->fallback_count, 1u, __ATOMIC_RELAXED);
    pthread_mutex_lock(&ctx->mu);
    set_fallback_reason_locked(ctx, reason);
    pthread_mutex_unlock(&ctx->mu);
    dijun_vpu_oss_ctx_maybe_write_status(ctx, true);
}

void dijun_vpu_oss_ctx_record_reject(dijun_vpu_oss_ctx_t *ctx, const char *reason)
{
    if (!ctx) return;
    __atomic_fetch_add(&ctx->fail_closed_rejects, 1u, __ATOMIC_RELAXED);
    pthread_mutex_lock(&ctx->mu);
    set_fallback_reason_locked(ctx, reason);
    pthread_mutex_unlock(&ctx->mu);
}

#ifdef DIJUN_VPU_WITH_XRING_HEADERS
static int load_oss_syms_locked(void *dl, struct dijun_vpu_oss_syms *out)
{
    memset(out, 0, sizeof(*out));
#define LOAD_REQ(field, sym) do { \
        void *p_ = dlsym(dl, sym); \
        if (!p_) return -EPROTO; \
        memcpy(&(out->field), &p_, sizeof(p_)); \
    } while (0)

    LOAD_REQ(version_string,            "xring_vpu_version_string");
    LOAD_REQ(enc_stream_abi_version,    "xring_vpu_enc_stream_abi_version");
    LOAD_REQ(enc_stream_cfg_default,    "xring_vpu_enc_stream_cfg_default");
    LOAD_REQ(enc_stream_open,           "xring_vpu_enc_stream_open");
    LOAD_REQ(enc_stream_encode,         "xring_vpu_enc_stream_encode");
    LOAD_REQ(enc_stream_force_idr,      "xring_vpu_enc_stream_force_idr");
    LOAD_REQ(enc_stream_reconfigure_rc, "xring_vpu_enc_stream_reconfigure_rc");
    LOAD_REQ(enc_stream_get_stats,      "xring_vpu_enc_stream_get_stats");
    LOAD_REQ(enc_stream_reset,          "xring_vpu_enc_stream_reset");
    LOAD_REQ(enc_stream_close,          "xring_vpu_enc_stream_close");
    LOAD_REQ(enc_packet_free,           "xring_vpu_enc_packet_free");
    LOAD_REQ(drc_init,                  "xring_vpu_drc_init");
    LOAD_REQ(drc_start,                 "xring_vpu_drc_start");
    LOAD_REQ(drc_check_change,          "xring_vpu_drc_check_change");
    LOAD_REQ(drc_begin_drain,           "xring_vpu_drc_begin_drain");
    LOAD_REQ(drc_mark_drained,          "xring_vpu_drc_mark_drained");
    LOAD_REQ(drc_commit_realloc,        "xring_vpu_drc_commit_realloc");
    LOAD_REQ(drc_resume_running,        "xring_vpu_drc_resume_running");
    LOAD_REQ(drc_reset,                 "xring_vpu_drc_reset");
    LOAD_REQ(h264_decode_stream_drc,    "xring_vpu_h264_decode_stream_drc");
    LOAD_REQ(hevc_decode_stream_drc,    "xring_vpu_hevc_decode_stream_drc");
    LOAD_REQ(jpeg_decode_frame,         "xring_vpu_jpeg_decode_frame");
    LOAD_REQ(jpeg_encode_frame,         "xring_vpu_jpeg_encode_frame");
    LOAD_REQ(heif_decode_to_yuv,        "xring_vpu_heif_decode_to_yuv");
    LOAD_REQ(heif_encode_from_yuv,      "xring_vpu_heif_encode_from_yuv");
#undef LOAD_REQ
    return 0;
}
#endif

#ifdef DIJUN_VPU_WITH_XRING_HEADERS
static void unload_oss_lib_locked(dijun_vpu_oss_ctx_t *ctx)
{
    if (ctx->dl_handle) {
        dlclose(ctx->dl_handle);
        ctx->dl_handle = NULL;
    }
    memset(&ctx->syms, 0, sizeof(ctx->syms));
    ctx->lib_loaded = false;
    ctx->abi_version = 0u;
    ctx->loaded_path[0] = '\0';
    copy_str_safe(ctx->oss_version, sizeof(ctx->oss_version), "unloaded");
}
#endif

static int ensure_loaded_locked(dijun_vpu_oss_ctx_t *ctx)
{
#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    set_fallback_reason_locked(ctx, "oss_headers_not_compiled");
    return -ENOSYS;
#else
    if (ctx->lib_loaded && ctx->dl_handle &&
        strcmp(ctx->loaded_path, ctx->cfg.oss_lib_path) == 0) {
        return 0;
    }

    if (ctx->dl_handle && ctx->active_sessions > 0u) {
        /* Never unload or swap shared library while live sessions hold pointers into it. */
        return 0;
    }

    int prc = validate_safe_path(ctx->cfg.oss_lib_path);
    if (prc != 0) {
        unload_oss_lib_locked(ctx);
        set_fallback_reason_locked(ctx, "oss_lib_path_invalid");
        return prc;
    }

    struct stat st;
    if (lstat(ctx->cfg.oss_lib_path, &st) != 0) {
        int e = -errno;
        unload_oss_lib_locked(ctx);
        set_fallback_reason_locked(ctx, "oss_lib_missing");
        return (e == -ENOENT) ? -ENOENT : -ELIBACC;
    }
    if (S_ISLNK(st.st_mode)) {
        /* Allow legitimate versioned symlink only if pointing to regular file via stat(). */
        if (stat(ctx->cfg.oss_lib_path, &st) != 0 || !S_ISREG(st.st_mode)) {
            unload_oss_lib_locked(ctx);
            set_fallback_reason_locked(ctx, "oss_lib_missing");
            return -ELIBACC;
        }
    } else if (!S_ISREG(st.st_mode)) {
        unload_oss_lib_locked(ctx);
        set_fallback_reason_locked(ctx, "oss_lib_not_reg");
        return -ELIBACC;
    }
    if ((st.st_mode & 0002u) != 0u) {
        unload_oss_lib_locked(ctx);
        set_fallback_reason_locked(ctx, "oss_lib_world_writable");
        return -EPERM;
    }

    void *dl = dlopen(ctx->cfg.oss_lib_path, RTLD_NOW | RTLD_LOCAL);
    if (!dl) {
        unload_oss_lib_locked(ctx);
        set_fallback_reason_locked(ctx, "oss_dlopen_failed");
        return -ELIBACC;
    }

    struct dijun_vpu_oss_syms syms;
    int src = load_oss_syms_locked(dl, &syms);
    if (src != 0) {
        dlclose(dl);
        unload_oss_lib_locked(ctx);
        set_fallback_reason_locked(ctx, "oss_sym_missing");
        return src;
    }

    uint32_t abi = syms.enc_stream_abi_version();
    if (abi != DIJUN_VPU_OSS_EXPECTED_ENC_ABI) {
        dlclose(dl);
        unload_oss_lib_locked(ctx);
        set_fallback_reason_locked(ctx, "oss_abi_mismatch");
        return -EPROTO;
    }

    const char *ver = syms.version_string();
    /* Keep any previous handle resident only if active_sessions > 0 (checked above). */
    if (ctx->dl_handle) {
        dlclose(ctx->dl_handle);
        ctx->dl_handle = NULL;
    }
    ctx->dl_handle = dl;
    ctx->syms = syms;
    ctx->lib_loaded = true;
    ctx->abi_version = abi;
    copy_str_safe(ctx->loaded_path, sizeof(ctx->loaded_path), ctx->cfg.oss_lib_path);
    copy_str_safe(ctx->oss_version, sizeof(ctx->oss_version), ver ? ver : "unknown");
    return 0;
#endif
}

int dijun_vpu_oss_ctx_create(const struct dijun_vpu_engine_config *opt_cfg,
                             dijun_vpu_oss_ctx_t **out_ctx)
{
    if (!out_ctx) return -EINVAL;
    *out_ctx = NULL;

    dijun_vpu_oss_ctx_t *ctx = (dijun_vpu_oss_ctx_t *)calloc(1u, sizeof(*ctx));
    if (!ctx) return -ENOMEM;

    if (pthread_mutex_init(&ctx->mu, NULL) != 0) {
        free(ctx);
        return -ENOMEM;
    }

    struct dijun_vpu_engine_config cfg;
    if (opt_cfg) {
        if (opt_cfg->enc_qp_min > opt_cfg->enc_qp_max ||
            (opt_cfg->oss_lib_path[0] != '\0' && validate_safe_path(opt_cfg->oss_lib_path) != 0) ||
            (opt_cfg->status_path[0] != '\0' && validate_safe_path(opt_cfg->status_path) != 0)) {
            pthread_mutex_destroy(&ctx->mu);
            free(ctx);
            return -EINVAL;
        }
        cfg = *opt_cfg;
        if (cfg.oss_lib_path[0] == '\0') {
            copy_str_safe(cfg.oss_lib_path, sizeof(cfg.oss_lib_path),
                          DIJUN_VPU_OSS_DEFAULT_LIB_PATH);
        }
        if (cfg.status_path[0] == '\0') {
            copy_str_safe(cfg.status_path, sizeof(cfg.status_path),
                          DIJUN_VPU_VENDOR_STATUS_PATH);
        }
    } else if (dijun_vpu_engine_config_resolve(NULL, &cfg) != 0) {
        cfg = dijun_vpu_engine_config_default();
        copy_str_safe(ctx->last_fallback_reason, sizeof(ctx->last_fallback_reason),
                      "config_invalid_default_stock");
    }

    ctx->cfg = cfg;
    ctx->enc_frames = 0u;
    ctx->enc_idr_frames = 0u;
    ctx->enc_last_qp = 0u;
    ctx->enc_min_qp = 0xFFu;
    ctx->enc_low_qp_frames = 0u;
    ctx->enc_reconfig_count = 0u;
    ctx->dec_frames = 0u;
    ctx->dec_b_frames = 0u;
    ctx->dec_drc_switches = 0u;
    ctx->dec_res_sync_count = 0u;
    ctx->still_jpeg_dec_ok = 0u;
    ctx->still_jpeg_enc_ok = 0u;
    ctx->still_heif_dec_ok = 0u;
    ctx->still_heif_enc_ok = 0u;
    ctx->fallback_count = 0u;
    ctx->fail_closed_rejects = 0u;
    ctx->last_drc_width = 0u;
    ctx->last_drc_height = 0u;
    copy_str_safe(ctx->oss_version, sizeof(ctx->oss_version), "unloaded");
    copy_str_safe(ctx->enc_active_str, sizeof(ctx->enc_active_str), "stock");
    copy_str_safe(ctx->dec_active_str, sizeof(ctx->dec_active_str), "stock");
    copy_str_safe(ctx->still_active_str, sizeof(ctx->still_active_str), "stock");
    if (ctx->last_fallback_reason[0] == '\0') {
        copy_str_safe(ctx->last_fallback_reason, sizeof(ctx->last_fallback_reason), "none");
    }

    *out_ctx = ctx;
    return 0;
}

void dijun_vpu_oss_ctx_destroy(dijun_vpu_oss_ctx_t *ctx)
{
    if (!ctx) return;
    pthread_mutex_lock(&ctx->mu);
    /* Only dlclose once no live sessions hold pointers into the DSO. */
    if (ctx->dl_handle && ctx->active_sessions == 0u) {
        dlclose(ctx->dl_handle);
        ctx->dl_handle = NULL;
    }
    ctx->lib_loaded = false;
    pthread_mutex_unlock(&ctx->mu);
    pthread_mutex_destroy(&ctx->mu);
    free(ctx);
}

int dijun_vpu_oss_ctx_set_config(dijun_vpu_oss_ctx_t *ctx,
                                 const struct dijun_vpu_engine_config *cfg)
{
    if (!ctx || !cfg || cfg->enc_qp_min > cfg->enc_qp_max) return -EINVAL;
    if (cfg->oss_lib_path[0] != '\0' && validate_safe_path(cfg->oss_lib_path) != 0) return -EINVAL;
    if (cfg->status_path[0] != '\0' && validate_safe_path(cfg->status_path) != 0) return -EINVAL;

    pthread_mutex_lock(&ctx->mu);
    ctx->cfg = *cfg;
    if (ctx->cfg.oss_lib_path[0] == '\0') {
        copy_str_safe(ctx->cfg.oss_lib_path, sizeof(ctx->cfg.oss_lib_path),
                      DIJUN_VPU_OSS_DEFAULT_LIB_PATH);
    }
    if (ctx->cfg.status_path[0] == '\0') {
        copy_str_safe(ctx->cfg.status_path, sizeof(ctx->cfg.status_path),
                      DIJUN_VPU_VENDOR_STATUS_PATH);
    }
    pthread_mutex_unlock(&ctx->mu);
    return 0;
}

int dijun_vpu_oss_ctx_get_config(dijun_vpu_oss_ctx_t *ctx,
                                 struct dijun_vpu_engine_config *out_cfg)
{
    if (!ctx || !out_cfg) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    *out_cfg = ctx->cfg;
    pthread_mutex_unlock(&ctx->mu);
    return 0;
}

int dijun_vpu_oss_ctx_reload_file(dijun_vpu_oss_ctx_t *ctx, const char *path)
{
    if (!ctx) return -EINVAL;
    struct dijun_vpu_engine_config cfg;
    int rc = dijun_vpu_engine_config_resolve(path, &cfg);
    if (rc != 0) return rc;
    return dijun_vpu_oss_ctx_set_config(ctx, &cfg);
}

int dijun_vpu_oss_ctx_ensure_loaded(dijun_vpu_oss_ctx_t *ctx)
{
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->mu);
    int rc = ensure_loaded_locked(ctx);
    pthread_mutex_unlock(&ctx->mu);
    return rc;
}

bool dijun_vpu_oss_ctx_is_loaded(dijun_vpu_oss_ctx_t *ctx)
{
    if (!ctx) return false;
    pthread_mutex_lock(&ctx->mu);
    bool ok = ctx->lib_loaded;
    pthread_mutex_unlock(&ctx->mu);
    return ok;
}

int dijun_vpu_oss_ctx_get_telemetry(dijun_vpu_oss_ctx_t *ctx,
                                    struct dijun_vpu_oss_telemetry *out_tel)
{
    if (!ctx || !out_tel) return -EINVAL;
    memset(out_tel, 0, sizeof(*out_tel));

    pthread_mutex_lock(&ctx->mu);
    out_tel->enc_engine_cfg = ctx->cfg.enc_engine;
    out_tel->dec_engine_cfg = ctx->cfg.dec_engine;
    out_tel->still_engine_cfg = ctx->cfg.still_engine;
    out_tel->fallback_stock = ctx->cfg.fallback_stock;
    out_tel->oss_lib_loaded = ctx->lib_loaded;
    out_tel->oss_abi_version = ctx->abi_version;
    copy_str_safe(out_tel->oss_version, sizeof(out_tel->oss_version), ctx->oss_version);
    copy_str_safe(out_tel->enc_engine_active, sizeof(out_tel->enc_engine_active),
                  ctx->enc_active_str);
    copy_str_safe(out_tel->dec_engine_active, sizeof(out_tel->dec_engine_active),
                  ctx->dec_active_str);
    copy_str_safe(out_tel->still_engine_active, sizeof(out_tel->still_engine_active),
                  ctx->still_active_str);
    copy_str_safe(out_tel->last_fallback_reason, sizeof(out_tel->last_fallback_reason),
                  ctx->last_fallback_reason);
    pthread_mutex_unlock(&ctx->mu);

    out_tel->enc_frames = __atomic_load_n(&ctx->enc_frames, __ATOMIC_RELAXED);
    out_tel->enc_idr_frames = __atomic_load_n(&ctx->enc_idr_frames, __ATOMIC_RELAXED);
    out_tel->enc_last_qp = __atomic_load_n(&ctx->enc_last_qp, __ATOMIC_RELAXED);
    {
        uint32_t raw_min_qp = __atomic_load_n(&ctx->enc_min_qp, __ATOMIC_RELAXED);
        out_tel->enc_min_qp = (raw_min_qp == 0xFFu) ? 0u : raw_min_qp;
    }
    out_tel->enc_low_qp_frames = __atomic_load_n(&ctx->enc_low_qp_frames, __ATOMIC_RELAXED);
    out_tel->enc_reconfig_count = __atomic_load_n(&ctx->enc_reconfig_count, __ATOMIC_RELAXED);
    out_tel->dec_frames = __atomic_load_n(&ctx->dec_frames, __ATOMIC_RELAXED);
    out_tel->dec_b_frames = __atomic_load_n(&ctx->dec_b_frames, __ATOMIC_RELAXED);
    out_tel->dec_drc_switches = __atomic_load_n(&ctx->dec_drc_switches, __ATOMIC_RELAXED);
    out_tel->dec_res_sync_count = __atomic_load_n(&ctx->dec_res_sync_count, __ATOMIC_RELAXED);
    out_tel->still_jpeg_dec_ok = __atomic_load_n(&ctx->still_jpeg_dec_ok, __ATOMIC_RELAXED);
    out_tel->still_jpeg_enc_ok = __atomic_load_n(&ctx->still_jpeg_enc_ok, __ATOMIC_RELAXED);
    out_tel->still_heif_dec_ok = __atomic_load_n(&ctx->still_heif_dec_ok, __ATOMIC_RELAXED);
    out_tel->still_heif_enc_ok = __atomic_load_n(&ctx->still_heif_enc_ok, __ATOMIC_RELAXED);
    out_tel->fallback_count = __atomic_load_n(&ctx->fallback_count, __ATOMIC_RELAXED);
    out_tel->fail_closed_rejects = __atomic_load_n(&ctx->fail_closed_rejects, __ATOMIC_RELAXED);
    out_tel->last_drc_width = __atomic_load_n(&ctx->last_drc_width, __ATOMIC_RELAXED);
    out_tel->last_drc_height = __atomic_load_n(&ctx->last_drc_height, __ATOMIC_RELAXED);
    return 0;
}

int dijun_vpu_oss_format_status(const struct dijun_vpu_oss_telemetry *tel,
                                char *out_buf, size_t out_cap, size_t *opt_len)
{
    if (!tel || !out_buf || out_cap == 0u) return -EINVAL;
    int n = snprintf(
        out_buf, out_cap,
        "bridge_version=%s\n"
        "enc_engine_cfg=%s\n"
        "enc_engine_active=%s\n"
        "dec_engine_cfg=%s\n"
        "dec_engine_active=%s\n"
        "still_engine_cfg=%s\n"
        "still_engine_active=%s\n"
        "oss_lib_loaded=%u\n"
        "oss_abi_version=%u\n"
        "oss_version=%s\n"
        "fallback_stock=%u\n"
        "enc_frames=%llu\n"
        "enc_idr_frames=%llu\n"
        "enc_last_qp=%u\n"
        "enc_min_qp=%u\n"
        "enc_low_qp_frames=%llu\n"
        "enc_reconfig_count=%llu\n"
        "dec_frames=%llu\n"
        "dec_b_frames=%llu\n"
        "dec_drc_switches=%llu\n"
        "dec_res_sync_count=%llu\n"
        "still_jpeg_dec_ok=%llu\n"
        "still_jpeg_enc_ok=%llu\n"
        "still_heif_dec_ok=%llu\n"
        "still_heif_enc_ok=%llu\n"
        "fallback_count=%llu\n"
        "fail_closed_rejects=%llu\n"
        "last_fallback_reason=%s\n"
        "last_drc_geom=%ux%u\n",
        DIJUN_VPU_OSS_BRIDGE_VERSION,
        dijun_vpu_enc_sel_name(tel->enc_engine_cfg),
        tel->enc_engine_active,
        dijun_vpu_dec_sel_name(tel->dec_engine_cfg),
        tel->dec_engine_active,
        dijun_vpu_still_sel_name(tel->still_engine_cfg),
        tel->still_engine_active,
        tel->oss_lib_loaded ? 1u : 0u,
        tel->oss_abi_version,
        tel->oss_version[0] ? tel->oss_version : "unloaded",
        tel->fallback_stock,
        (unsigned long long)tel->enc_frames,
        (unsigned long long)tel->enc_idr_frames,
        tel->enc_last_qp,
        tel->enc_min_qp,
        (unsigned long long)tel->enc_low_qp_frames,
        (unsigned long long)tel->enc_reconfig_count,
        (unsigned long long)tel->dec_frames,
        (unsigned long long)tel->dec_b_frames,
        (unsigned long long)tel->dec_drc_switches,
        (unsigned long long)tel->dec_res_sync_count,
        (unsigned long long)tel->still_jpeg_dec_ok,
        (unsigned long long)tel->still_jpeg_enc_ok,
        (unsigned long long)tel->still_heif_dec_ok,
        (unsigned long long)tel->still_heif_enc_ok,
        (unsigned long long)tel->fallback_count,
        (unsigned long long)tel->fail_closed_rejects,
        tel->last_fallback_reason[0] ? tel->last_fallback_reason : "none",
        tel->last_drc_width,
        tel->last_drc_height);
    if (n < 0 || (size_t)n >= out_cap) return -ENOSPC;
    if (opt_len) *opt_len = (size_t)n;
    return 0;
}

int dijun_vpu_oss_write_status_file(dijun_vpu_oss_ctx_t *ctx, const char *opt_path)
{
    if (!ctx) return -EINVAL;
    char target[DIJUN_VPU_OSS_PATH_MAX];
    if (opt_path && opt_path[0] != '\0') {
        copy_str_safe(target, sizeof(target), opt_path);
    } else {
        pthread_mutex_lock(&ctx->mu);
        copy_str_safe(target, sizeof(target), ctx->cfg.status_path);
        pthread_mutex_unlock(&ctx->mu);
    }
    int prc = validate_safe_path(target);
    if (prc != 0) return prc;

    struct dijun_vpu_oss_telemetry tel;
    int rc = dijun_vpu_oss_ctx_get_telemetry(ctx, &tel);
    if (rc != 0) return rc;

    char payload[2048];
    size_t plen = 0u;
    rc = dijun_vpu_oss_format_status(&tel, payload, sizeof(payload), &plen);
    if (rc != 0) return rc;

    char tmp[DIJUN_VPU_OSS_PATH_MAX + 32u];
    unsigned seq = __atomic_fetch_add(&g_status_tmp_seq, 1u, __ATOMIC_RELAXED);
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld.%u", target, (long)getpid(), seq);
    if (tn < 0 || (size_t)tn >= sizeof(tmp)) return -ENAMETOOLONG;

    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;

    size_t off = 0u;
    while (off < plen) {
        ssize_t w = write(fd, payload + off, plen - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            close(fd);
            (void)unlink(tmp);
            return rc;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0) {
        rc = -errno;
        (void)unlink(tmp);
        return rc;
    }
    if (rename(tmp, target) != 0) {
        rc = -errno;
        (void)unlink(tmp);
        return rc;
    }
    return 0;
}

void dijun_vpu_oss_ctx_maybe_write_status(dijun_vpu_oss_ctx_t *ctx, bool force)
{
    if (!ctx) return;
    struct timespec ts;
    uint64_t now_ns = 0u;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    }
    if (!force) {
        uint32_t fc = __atomic_fetch_add(&ctx->status_frame_ctr, 1u, __ATOMIC_RELAXED) + 1u;
        uint64_t prev_ns = __atomic_load_n(&ctx->last_status_write_ns, __ATOMIC_RELAXED);
        bool time_due = (now_ns != 0u && (prev_ns == 0u || now_ns - prev_ns >= 5000000000ULL));
        bool frame_due = ((fc % 60u) == 0u);
        if (!time_due && !frame_due) return;
        if (now_ns != 0u &&
            !__atomic_compare_exchange_n(&ctx->last_status_write_ns, &prev_ns, now_ns,
                                         0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
            if (!frame_due) return;
        }
    } else if (now_ns != 0u) {
        __atomic_store_n(&ctx->last_status_write_ns, now_ns, __ATOMIC_RELAXED);
    }
    (void)dijun_vpu_oss_write_status_file(ctx, NULL);
}

dijun_vpu_oss_ctx_t *dijun_vpu_oss_global_ctx(void)
{
    char ov[DIJUN_VPU_OSS_PATH_MAX];
    pthread_mutex_lock(&g_oss_global_mu);
    dijun_vpu_oss_ctx_t *res = g_oss_global_ctx;
    copy_str_safe(ov, sizeof(ov), g_oss_conf_override);
    pthread_mutex_unlock(&g_oss_global_mu);
    if (res) return res;

    struct dijun_vpu_engine_config cfg;
    if (dijun_vpu_engine_config_resolve(ov[0] ? ov : NULL, &cfg) != 0) {
        cfg = dijun_vpu_engine_config_default();
    }
    dijun_vpu_oss_ctx_t *created = NULL;
    if (dijun_vpu_oss_ctx_create(&cfg, &created) != 0 || !created) {
        return NULL;
    }

    pthread_mutex_lock(&g_oss_global_mu);
    if (!g_oss_global_ctx) {
        g_oss_global_ctx = created;
        created = NULL;
    }
    res = g_oss_global_ctx;
    pthread_mutex_unlock(&g_oss_global_mu);

    if (created) dijun_vpu_oss_ctx_destroy(created);
    return res;
}

void dijun_vpu_oss_global_set_conf_override(const char *path)
{
    pthread_mutex_lock(&g_oss_global_mu);
    copy_str_safe(g_oss_conf_override, sizeof(g_oss_conf_override), path ? path : "");
    pthread_mutex_unlock(&g_oss_global_mu);
}

int dijun_vpu_oss_global_reload(void)
{
    dijun_vpu_oss_ctx_t *ctx = dijun_vpu_oss_global_ctx();
    if (!ctx) return -ENOMEM;
    return dijun_vpu_oss_ctx_reload_file(ctx, NULL);
}

#ifdef DIJUN_VPU_WITH_XRING_HEADERS

static int map_enc_codec(uint32_t codec_type, enum xring_vpu_enc_codec *out)
{
    if (codec_type == DIJUN_VPU_OSS_CODEC_AVC)  { *out = XRING_VPU_ENC_H264; return 0; }
    if (codec_type == DIJUN_VPU_OSS_CODEC_HEVC) { *out = XRING_VPU_ENC_HEVC; return 0; }
    return -EINVAL;
}

static int map_hevc_pix_fmt(uint32_t fmt, enum xring_vpu_hevc_enc_pix_fmt *out)
{
    switch (fmt) {
    case DIJUN_VPU_OSS_FMT_NV12:    *out = XRING_VPU_HEVC_ENC_FMT_NV12; return 0;
    case DIJUN_VPU_OSS_FMT_NV21:    *out = XRING_VPU_HEVC_ENC_FMT_NV21; return 0;
    case DIJUN_VPU_OSS_FMT_P010:    *out = XRING_VPU_HEVC_ENC_FMT_P010; return 0;
    case DIJUN_VPU_OSS_FMT_P010_VU: *out = XRING_VPU_HEVC_ENC_FMT_P010_VU; return 0;
    default:                        return -EINVAL;
    }
}

static int map_hdr_mode(enum dijun_vpu_oss_hdr_mode m, enum xring_vpu_hevc_enc_hdr_mode *out)
{
    if ((uint32_t)m > (uint32_t)DIJUN_VPU_OSS_HDR_VIVID_HLG) return -EINVAL;
    *out = (enum xring_vpu_hevc_enc_hdr_mode)m;
    return 0;
}

static int map_rc_mode(enum dijun_vpu_oss_rc_mode m, enum xring_vpu_rc_mode *out)
{
    if ((uint32_t)m > (uint32_t)DIJUN_VPU_OSS_RC_LOW_LATENCY) return -EINVAL;
    *out = (enum xring_vpu_rc_mode)m;
    return 0;
}

static int map_hevc_out_fmt(uint32_t fmt, enum xring_vpu_hevc_out_fmt *out)
{
    if (fmt == 0u)                        { *out = XRING_VPU_HEVC_OUT_AUTO; return 0; }
    if (fmt == DIJUN_VPU_OSS_FMT_NV12)    { *out = XRING_VPU_HEVC_OUT_NV12; return 0; }
    if (fmt == DIJUN_VPU_OSS_FMT_P010)    { *out = XRING_VPU_HEVC_OUT_P010; return 0; }
    return -EINVAL;
}

static uint32_t unmap_hevc_out_fmt(enum xring_vpu_hevc_out_fmt fmt)
{
    return (fmt == XRING_VPU_HEVC_OUT_P010) ? DIJUN_VPU_OSS_FMT_P010 : DIJUN_VPU_OSS_FMT_NV12;
}

#endif /* DIJUN_VPU_WITH_XRING_HEADERS */

int dijun_vpu_oss_enc_negotiate_caps(const struct dijun_vpu_engine_config *cfg,
                                     uint32_t codec_type,
                                     uint32_t width, uint32_t height,
                                     uint32_t fps, uint32_t bitrate_bps,
                                     uint8_t dyn_hdr_profile,
                                     enum dijun_vpu_route_decision *out_route,
                                     char *out_reason, size_t reason_cap)
{
    if (!out_route) return -EINVAL;
    *out_route = DIJUN_VPU_ROUTE_STOCK;
    if (out_reason && reason_cap > 0u) out_reason[0] = '\0';
    if (!cfg || cfg->enc_engine != DIJUN_VPU_ENC_SEL_OSS) {
        if (out_reason && reason_cap > 0u) copy_str_safe(out_reason, reason_cap, "enc_sel_stock");
        return 0;
    }
    if (codec_type != DIJUN_VPU_OSS_CODEC_AVC && codec_type != DIJUN_VPU_OSS_CODEC_HEVC) {
        if (out_reason && reason_cap > 0u) copy_str_safe(out_reason, reason_cap, "enc_oss_codec_invalid");
        return -EINVAL;
    }
    if (bitrate_bps > DIJUN_VPU_OSS_ENC_MAX_BITRATE_BPS) {
        if (out_reason && reason_cap > 0u) copy_str_safe(out_reason, reason_cap, "enc_oss_bitrate_gt_240m");
        return -EINVAL;
    }
    if (fps > DIJUN_VPU_OSS_ENC_MAX_FPS) {
        if (out_reason && reason_cap > 0u) copy_str_safe(out_reason, reason_cap, "enc_oss_fps_unsupported");
        if (cfg->fallback_stock != 0u) {
            *out_route = DIJUN_VPU_ROUTE_FALLBACK_STK;
            return 0;
        }
        return -ENOTSUP;
    }
    if (dyn_hdr_profile != 0u) {
        if (out_reason && reason_cap > 0u) copy_str_safe(out_reason, reason_cap, "enc_oss_spatial_dap_unsupported");
        if (cfg->fallback_stock != 0u) {
            *out_route = DIJUN_VPU_ROUTE_FALLBACK_STK;
            return 0;
        }
        return -ENOTSUP;
    }
    if (width > DIJUN_VPU_OSS_ENC_MAX_DIM || height > DIJUN_VPU_OSS_ENC_MAX_DIM) {
        if (out_reason && reason_cap > 0u) copy_str_safe(out_reason, reason_cap, "enc_oss_res_gt_4k");
        if (cfg->fallback_stock != 0u) {
            *out_route = DIJUN_VPU_ROUTE_FALLBACK_STK;
            return 0;
        }
        return -ENOTSUP;
    }
    *out_route = DIJUN_VPU_ROUTE_OSS;
    if (out_reason && reason_cap > 0u) copy_str_safe(out_reason, reason_cap, "enc_oss_ok");
    return 0;
}

/* ---- Encoder Adapter ---- */

int dijun_vpu_oss_enc_open(dijun_vpu_oss_ctx_t *ctx,
                           const struct dijun_vpu_oss_enc_cfg *cfg,
                           dijun_vpu_oss_enc_session_t **out_sess)
{
    if (!ctx || !cfg || !out_sess) return -EINVAL;
    *out_sess = NULL;

    if (cfg->qp_min > 51u || cfg->qp_max > 51u || cfg->qp_min > cfg->qp_max) {
        dijun_vpu_oss_ctx_record_reject(ctx, "enc_invalid_qp_range");
        return -EINVAL;
    }
    if (cfg->target_bitrate_bps > DIJUN_VPU_OSS_ENC_MAX_BITRATE_BPS ||
        cfg->max_bitrate_bps > DIJUN_VPU_OSS_ENC_MAX_BITRATE_BPS) {
        dijun_vpu_oss_ctx_record_reject(ctx, "enc_oss_bitrate_gt_240m");
        return -EINVAL;
    }
    {
        uint32_t fden = cfg->fps_den ? cfg->fps_den : 1u;
        uint32_t fnum = cfg->fps_num ? cfg->fps_num : 30u;
        if ((uint64_t)fnum > (uint64_t)DIJUN_VPU_OSS_ENC_MAX_FPS * (uint64_t)fden) {
            dijun_vpu_oss_ctx_record_reject(ctx, "enc_oss_fps_unsupported");
            return -ENOTSUP;
        }
    }
    if (cfg->require_spatial_dap_rpu || cfg->dyn_hdr_profile != 0u) {
        pthread_mutex_lock(&ctx->mu);
        uint32_t fb = ctx->cfg.fallback_stock;
        pthread_mutex_unlock(&ctx->mu);
        if (fb != 0u) dijun_vpu_oss_ctx_record_fallback(ctx, "enc_oss_spatial_dap_unsupported");
        else          dijun_vpu_oss_ctx_record_reject(ctx, "enc_oss_spatial_dap_unsupported");
        return -ENOTSUP;
    }
    if (cfg->width > DIJUN_VPU_OSS_ENC_MAX_DIM || cfg->height > DIJUN_VPU_OSS_ENC_MAX_DIM) {
        pthread_mutex_lock(&ctx->mu);
        uint32_t fb = ctx->cfg.fallback_stock;
        pthread_mutex_unlock(&ctx->mu);
        if (fb != 0u) dijun_vpu_oss_ctx_record_fallback(ctx, "enc_oss_res_gt_4k");
        else          dijun_vpu_oss_ctx_record_reject(ctx, "enc_oss_res_gt_4k");
        return -ENOTSUP;
    }

#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    dijun_vpu_oss_ctx_record_fallback(ctx, "oss_headers_not_compiled");
    return -ENOSYS;
#else
    enum xring_vpu_enc_codec codec;
    enum xring_vpu_hevc_enc_pix_fmt pfmt;
    enum xring_vpu_hevc_enc_hdr_mode hmode;
    enum xring_vpu_rc_mode rmode;
    if (map_enc_codec(cfg->codec_type, &codec) != 0 ||
        map_hevc_pix_fmt(cfg->pix_fmt, &pfmt) != 0 ||
        map_hdr_mode(cfg->hdr_mode, &hmode) != 0 ||
        map_rc_mode(cfg->rc_mode, &rmode) != 0) {
        dijun_vpu_oss_ctx_record_reject(ctx, "enc_invalid_param");
        return -EINVAL;
    }

    pthread_mutex_lock(&ctx->mu);
    int lrc = ensure_loaded_locked(ctx);
    if (lrc != 0) {
        bool count_reject = (!dijun_vpu_oss_is_fallback_eligible(lrc) ||
                             ctx->cfg.fallback_stock == 0u);
        pthread_mutex_unlock(&ctx->mu);
        if (count_reject) {
            __atomic_fetch_add(&ctx->fail_closed_rejects, 1u, __ATOMIC_RELAXED);
        }
        return lrc;
    }
    struct dijun_vpu_oss_syms syms = ctx->syms;
    ctx->active_sessions++;
    pthread_mutex_unlock(&ctx->mu);

    struct xring_vpu_enc_stream_cfg scfg;
    int rc = syms.enc_stream_cfg_default(
        &scfg, codec, pfmt, cfg->width, cfg->height,
        cfg->target_bitrate_bps,
        cfg->fps_num ? cfg->fps_num : 30u,
        cfg->fps_den ? cfg->fps_den : 1u,
        rmode);
    if (rc == 0) {
        scfg.backend_mode = XRING_VPU_ENC_BACKEND_OSS;
        scfg.hdr_mode = hmode;
        scfg.low_latency = cfg->low_latency || (rmode == XRING_VPU_RC_LOW_LATENCY);
        scfg.disable_deblock = cfg->disable_deblock;
        scfg.sao_enable = cfg->sao_enable;
        scfg.verify_loopback = cfg->verify_loopback;
        scfg.mock_mode = cfg->mock_mode;
        scfg.priority = cfg->priority;
        scfg.frequency_hz = cfg->frequency_hz;
        scfg.rc.qp_min = cfg->qp_min;
        scfg.rc.qp_max = cfg->qp_max;
        scfg.rc.init_qp = cfg->init_qp;
        if (cfg->max_bitrate_bps > 0u) scfg.rc.max_bitrate_bps = cfg->max_bitrate_bps;
        if (cfg->gop_size > 0u) scfg.rc.gop_size = cfg->gop_size;
    }

    xring_vpu_enc_stream_t *stream = NULL;
    if (rc == 0) {
        rc = syms.enc_stream_open(&scfg, &stream);
    }
    if (rc != 0 || !stream) {
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        if (rc == 0) rc = -EIO;
        dijun_vpu_oss_ctx_record_reject(ctx, "enc_open_failed");
        return rc;
    }

    dijun_vpu_oss_enc_session_t *sess =
        (dijun_vpu_oss_enc_session_t *)calloc(1u, sizeof(*sess));
    if (!sess) {
        syms.enc_stream_close(stream);
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        return -ENOMEM;
    }
    if (pthread_mutex_init(&sess->lock, NULL) != 0) {
        free(sess);
        syms.enc_stream_close(stream);
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        return -ENOMEM;
    }
    sess->ctx = ctx;
    sess->cfg = *cfg;
    sess->stream = stream;
    sess->cur_rc = scfg.rc;
    sess->min_qp_seen = 0xFFu;

    pthread_mutex_lock(&ctx->mu);
    copy_str_safe(ctx->enc_active_str, sizeof(ctx->enc_active_str), "oss");
    pthread_mutex_unlock(&ctx->mu);
    dijun_vpu_oss_ctx_maybe_write_status(ctx, true);

    *out_sess = sess;
    return 0;
#endif
}

int dijun_vpu_oss_enc_encode(dijun_vpu_oss_enc_session_t *sess,
                             const uint8_t *in_data, size_t in_len,
                             uint64_t pts_us, bool force_idr, uint32_t mad_metric,
                             struct dijun_vpu_oss_enc_pkt *out_pkt)
{
    if (!sess || !out_pkt) return -EINVAL;
    memset(out_pkt, 0, sizeof(*out_pkt));

#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    (void)in_data; (void)in_len; (void)pts_us; (void)force_idr; (void)mad_metric;
    return -ENOSYS;
#else
    if (!in_data || in_len == 0u) return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    struct xring_vpu_enc_frame_in fin;
    memset(&fin, 0, sizeof(fin));
    fin.data = in_data;
    fin.data_len = in_len;
    fin.pts_us = pts_us;
    fin.force_idr = force_idr;
    fin.mad_metric = mad_metric;

    struct xring_vpu_enc_packet xpkt;
    memset(&xpkt, 0, sizeof(xpkt));
    int rc = sess->ctx->syms.enc_stream_encode(sess->stream, &fin, &xpkt);
    if (rc != 0) {
        pthread_mutex_unlock(&sess->lock);
        dijun_vpu_oss_ctx_record_reject(sess->ctx, "enc_frame_failed");
        return rc;
    }

    out_pkt->data = xpkt.data;
    out_pkt->len = xpkt.len;
    out_pkt->pts_us = xpkt.pts_us;
    out_pkt->frame_index = xpkt.frame_index;
    out_pkt->qp_used = xpkt.qp_used;
    out_pkt->is_idr = xpkt.is_idr;
    out_pkt->skipped = xpkt.skipped;
    out_pkt->scene_cut = xpkt.scene_cut;
    out_pkt->swreg5 = xpkt.swreg5;
    out_pkt->swreg7 = xpkt.swreg7;
    out_pkt->mock_audit_passed = xpkt.mock_audit_passed;
    out_pkt->loopback_passed = xpkt.loopback_passed;

    if (!xpkt.skipped) {
        if (xpkt.qp_used < sess->min_qp_seen) sess->min_qp_seen = xpkt.qp_used;
        __atomic_fetch_add(&sess->ctx->enc_frames, 1u, __ATOMIC_RELAXED);
        if (xpkt.is_idr) {
            __atomic_fetch_add(&sess->ctx->enc_idr_frames, 1u, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&sess->ctx->enc_last_qp, (uint32_t)xpkt.qp_used, __ATOMIC_RELAXED);
        uint32_t cur_min = __atomic_load_n(&sess->ctx->enc_min_qp, __ATOMIC_RELAXED);
        while (cur_min == 0xFFu || (uint32_t)xpkt.qp_used < cur_min) {
            if (__atomic_compare_exchange_n(
                    &sess->ctx->enc_min_qp, &cur_min, (uint32_t)xpkt.qp_used,
                    1, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                break;
            }
        }
        if (xpkt.qp_used < 26u) {
            __atomic_fetch_add(&sess->ctx->enc_low_qp_frames, 1u, __ATOMIC_RELAXED);
        }
    }
    pthread_mutex_unlock(&sess->lock);
    dijun_vpu_oss_ctx_maybe_write_status(sess->ctx, false);
    return 0;
#endif
}

void dijun_vpu_oss_enc_pkt_free_ctx(dijun_vpu_oss_ctx_t *ctx,
                                    struct dijun_vpu_oss_enc_pkt *pkt)
{
    if (!pkt) return;
#ifdef DIJUN_VPU_WITH_XRING_HEADERS
    if (ctx && pkt->data) {
        struct xring_vpu_enc_packet xp;
        memset(&xp, 0, sizeof(xp));
        xp.data = pkt->data;
        xp.len = pkt->len;
        pthread_mutex_lock(&ctx->mu);
        void (*fn)(struct xring_vpu_enc_packet *) = ctx->syms.enc_packet_free;
        if (fn) {
            fn(&xp);
            pthread_mutex_unlock(&ctx->mu);
            memset(pkt, 0, sizeof(*pkt));
            return;
        }
        pthread_mutex_unlock(&ctx->mu);
    }
#else
    (void)ctx;
#endif
    free(pkt->data);
    memset(pkt, 0, sizeof(*pkt));
}

void dijun_vpu_oss_enc_pkt_free(struct dijun_vpu_oss_enc_pkt *pkt)
{
    if (!pkt) return;
    pthread_mutex_lock(&g_oss_global_mu);
    dijun_vpu_oss_ctx_t *gctx = g_oss_global_ctx;
    pthread_mutex_unlock(&g_oss_global_mu);
    dijun_vpu_oss_enc_pkt_free_ctx(gctx, pkt);
}

int dijun_vpu_oss_enc_force_idr(dijun_vpu_oss_enc_session_t *sess)
{
    if (!sess) return -EINVAL;
#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    return -ENOSYS;
#else
    pthread_mutex_lock(&sess->lock);
    int rc = sess->ctx->syms.enc_stream_force_idr(sess->stream);
    pthread_mutex_unlock(&sess->lock);
    return rc;
#endif
}

int dijun_vpu_oss_enc_reconfigure_rc(dijun_vpu_oss_enc_session_t *sess,
                                     const struct dijun_vpu_oss_enc_rc_update *upd)
{
    if (!sess || !upd) return -EINVAL;
#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    return -ENOSYS;
#else
    if (upd->qp_min > 51u || upd->qp_max > 51u || upd->qp_min > upd->qp_max) {
        return -EINVAL;
    }
    if (upd->target_bitrate_bps > DIJUN_VPU_OSS_ENC_MAX_BITRATE_BPS ||
        upd->max_bitrate_bps > DIJUN_VPU_OSS_ENC_MAX_BITRATE_BPS) {
        return -EINVAL;
    }
    enum xring_vpu_rc_mode rmode;
    if (map_rc_mode(upd->rc_mode, &rmode) != 0) return -EINVAL;

    pthread_mutex_lock(&sess->lock);
    {
        uint32_t fden = upd->fps_den ? upd->fps_den : sess->cur_rc.fps_den;
        if (fden == 0u) fden = 1u;
        uint32_t fnum = upd->fps_num ? upd->fps_num : sess->cur_rc.fps_num;
        if ((uint64_t)fnum > (uint64_t)DIJUN_VPU_OSS_ENC_MAX_FPS * (uint64_t)fden) {
            pthread_mutex_unlock(&sess->lock);
            return -ENOTSUP;
        }
        uint64_t mb_w = ((uint64_t)sess->cfg.width + 15ULL) / 16ULL;
        uint64_t mb_h = ((uint64_t)sess->cfg.height + 15ULL) / 16ULL;
        uint64_t mbps_num = mb_w * mb_h * (uint64_t)fnum;
        if (mbps_num > 7864320ULL * (uint64_t)fden) {
            pthread_mutex_unlock(&sess->lock);
            return -ERANGE;
        }
    }
    struct xring_vpu_rc_config next = sess->cur_rc;
    next.mode = rmode;
    if (upd->target_bitrate_bps > 0u) next.target_bitrate_bps = upd->target_bitrate_bps;
    if (upd->max_bitrate_bps > 0u) {
        next.max_bitrate_bps = upd->max_bitrate_bps;
    } else if (rmode == XRING_VPU_RC_CBR || rmode == XRING_VPU_RC_LOW_LATENCY) {
        next.max_bitrate_bps = next.target_bitrate_bps;
    } else if (next.max_bitrate_bps < next.target_bitrate_bps) {
        next.max_bitrate_bps = next.target_bitrate_bps;
    }
    if (upd->fps_num > 0u) next.fps_num = upd->fps_num;
    if (upd->fps_den > 0u) next.fps_den = upd->fps_den;
    if (upd->gop_size > 0u) next.gop_size = upd->gop_size;
    next.qp_min = upd->qp_min;
    next.qp_max = upd->qp_max;
    next.init_qp = upd->init_qp;

    int rc = sess->ctx->syms.enc_stream_reconfigure_rc(sess->stream, &next);
    if (rc == 0) {
        sess->cur_rc = next;
        sess->reconfig_count++;
        __atomic_fetch_add(&sess->ctx->enc_reconfig_count, 1u, __ATOMIC_RELAXED);
    }
    pthread_mutex_unlock(&sess->lock);
    return rc;
#endif
}

int dijun_vpu_oss_enc_get_stats(dijun_vpu_oss_enc_session_t *sess,
                                struct dijun_vpu_oss_enc_stats *out_stats)
{
    if (!sess || !out_stats) return -EINVAL;
    memset(out_stats, 0, sizeof(*out_stats));
#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    return -ENOSYS;
#else
    pthread_mutex_lock(&sess->lock);
    struct xring_vpu_rc_stats rs;
    uint64_t npkts = 0u;
    int rc = sess->ctx->syms.enc_stream_get_stats(sess->stream, &rs, &npkts);
    if (rc == 0) {
        out_stats->frames_coded = rs.frames_coded;
        out_stats->frames_skipped = rs.frames_skipped;
        out_stats->idr_frames = rs.idr_frames;
        out_stats->total_bits = rs.total_bits;
        out_stats->avg_bitrate_bps = rs.avg_bitrate_bps;
        out_stats->avg_qp_x100 = rs.avg_qp_x100;
        out_stats->last_qp = rs.last_qp;
        out_stats->min_qp_seen = (sess->min_qp_seen == 0xFFu) ? 0u : sess->min_qp_seen;
        out_stats->packets_emitted = npkts;
        out_stats->reconfig_count = sess->reconfig_count;
    }
    pthread_mutex_unlock(&sess->lock);
    return rc;
#endif
}

int dijun_vpu_oss_enc_reset(dijun_vpu_oss_enc_session_t *sess)
{
    if (!sess) return -EINVAL;
#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    return -ENOSYS;
#else
    pthread_mutex_lock(&sess->lock);
    int rc = sess->ctx->syms.enc_stream_reset(sess->stream);
    pthread_mutex_unlock(&sess->lock);
    return rc;
#endif
}

void dijun_vpu_oss_enc_close(dijun_vpu_oss_enc_session_t *sess)
{
    if (!sess) return;
    dijun_vpu_oss_ctx_t *ctx = sess->ctx;
#ifdef DIJUN_VPU_WITH_XRING_HEADERS
    if (sess->stream && ctx) {
        ctx->syms.enc_stream_close(sess->stream);
        sess->stream = NULL;
    }
#endif
    if (ctx) {
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        dijun_vpu_oss_ctx_maybe_write_status(ctx, true);
    }
    pthread_mutex_destroy(&sess->lock);
    free(sess);
}

/* ---- Decoder Adapter (with T6-aligned DRC & stride sync) ---- */

int dijun_vpu_oss_dec_open(dijun_vpu_oss_ctx_t *ctx,
                           const struct dijun_vpu_oss_dec_cfg *cfg,
                           dijun_vpu_oss_dec_session_t **out_sess)
{
    if (!ctx || !cfg || !out_sess) return -EINVAL;
    *out_sess = NULL;

    if (cfg->codec_type != DIJUN_VPU_OSS_CODEC_AVC &&
        cfg->codec_type != DIJUN_VPU_OSS_CODEC_HEVC) {
        dijun_vpu_oss_ctx_record_reject(ctx, "dec_codec_unsupported");
        return -ENOTSUP;
    }

#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    dijun_vpu_oss_ctx_record_fallback(ctx, "oss_headers_not_compiled");
    return -ENOSYS;
#else
    pthread_mutex_lock(&ctx->mu);
    int lrc = ensure_loaded_locked(ctx);
    if (lrc != 0) {
        bool count_reject = (!dijun_vpu_oss_is_fallback_eligible(lrc) ||
                             ctx->cfg.fallback_stock == 0u);
        pthread_mutex_unlock(&ctx->mu);
        if (count_reject) {
            __atomic_fetch_add(&ctx->fail_closed_rejects, 1u, __ATOMIC_RELAXED);
        }
        return lrc;
    }
    struct dijun_vpu_oss_syms syms = ctx->syms;
    ctx->active_sessions++;
    pthread_mutex_unlock(&ctx->mu);

    dijun_vpu_oss_dec_session_t *sess =
        (dijun_vpu_oss_dec_session_t *)calloc(1u, sizeof(*sess));
    if (!sess) {
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        return -ENOMEM;
    }
    if (pthread_mutex_init(&sess->lock, NULL) != 0) {
        free(sess);
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        return -ENOMEM;
    }
    sess->ctx = ctx;
    sess->cfg = *cfg;
    sess->phase = DIJUN_VPU_OSS_DRC_IDLE;
    syms.drc_init(&sess->drc_fsm);

    if (cfg->width >= 16u && cfg->height >= 16u &&
        cfg->width <= 8192u && cfg->height <= 8192u &&
        (cfg->width & 1u) == 0u && (cfg->height & 1u) == 0u) {
        struct xring_vpu_drc_geom ig;
        memset(&ig, 0, sizeof(ig));
        ig.coded_width = cfg->width;
        ig.coded_height = cfg->height;
        ig.display_width = cfg->width;
        ig.display_height = cfg->height;
        ig.bit_depth = (cfg->out_fmt == DIJUN_VPU_OSS_FMT_P010) ? 10u : 8u;
        ig.chroma_format_idc = 1u;
        ig.max_ref_frames = 4u;
        if (syms.drc_start(&sess->drc_fsm, &ig) == 0) {
            sess->cur_geom.coded_width = ig.coded_width;
            sess->cur_geom.coded_height = ig.coded_height;
            sess->cur_geom.display_width = ig.display_width;
            sess->cur_geom.display_height = ig.display_height;
            sess->cur_geom.bit_depth = ig.bit_depth;
            sess->cur_geom.chroma_format_idc = ig.chroma_format_idc;
            sess->cur_geom.max_ref_frames = ig.max_ref_frames;
            sess->cur_geom.stride_bytes =
                calc_t6_stride_bytes(ig.display_width, ig.bit_depth, cfg->pp0_stride_align);
            sess->cur_geom.slice_height = ig.display_height;
            sess->phase = DIJUN_VPU_OSS_DRC_RUNNING;
            sess->has_geom = true;
        }
    }

    pthread_mutex_lock(&ctx->mu);
    copy_str_safe(ctx->dec_active_str, sizeof(ctx->dec_active_str),
                  (cfg->codec_type == DIJUN_VPU_OSS_CODEC_AVC) ? "oss-h264" : "oss-hevc");
    pthread_mutex_unlock(&ctx->mu);
    dijun_vpu_oss_ctx_maybe_write_status(ctx, true);

    *out_sess = sess;
    return 0;
#endif
}

#ifdef DIJUN_VPU_WITH_XRING_HEADERS

struct dec_cb_trampoline {
    dijun_vpu_oss_dec_session_t *sess;
    dijun_vpu_oss_dec_frame_cb   user_cb;
    void                        *user_ctx;
    uint32_t                     cur_w;
    uint32_t                     cur_h;
    uint32_t                     cur_sb;
    uint32_t                     cur_sh;
    uint32_t                     cur_fmt;
    bool                         has_cur;
    bool                         saw_res_chg;
    uint32_t                     res_sync_count;
};

static int dec_common_emit(struct dec_cb_trampoline *tr,
                           uint32_t display_order,
                           uint32_t decode_order,
                           int32_t poc,
                           uint32_t width,
                           uint32_t height,
                           uint32_t out_fmt,
                           const uint8_t *pixels,
                           size_t pixel_bytes)
{
    if (!pixels || width < 16u || height < 16u || (width & 1u) != 0u || (height & 1u) != 0u) {
        return -EPROTO;
    }
    uint32_t bd = (out_fmt == DIJUN_VPU_OSS_FMT_P010) ? 10u : 8u;
    size_t bpp = (bd == 10u) ? 2u : 1u;
    uint32_t sb = calc_t6_stride_bytes(width, bd, tr->sess->cfg.pp0_stride_align);
    size_t row_bytes = (size_t)width * bpp;
    if (sb == 0u || (size_t)sb < row_bytes) return -EPROTO;
    uint64_t tight_y = (uint64_t)row_bytes * (uint64_t)height;
    uint64_t tight_bytes64 = tight_y + (tight_y / 2u);
    uint64_t strided_y = (uint64_t)sb * (uint64_t)height;
    uint64_t strided_bytes64 = strided_y + (strided_y / 2u);
    if (strided_bytes64 > (uint64_t)SIZE_MAX) return -EPROTO;
    size_t tight_bytes = (size_t)tight_bytes64;
    size_t strided_bytes = (size_t)strided_bytes64;
    bool res_chg = false;

    if (!tr->has_cur) {
        tr->has_cur = true;
        tr->cur_w = width;
        tr->cur_h = height;
        tr->cur_sb = sb;
        tr->cur_sh = height;
        tr->cur_fmt = out_fmt;
    } else if (width != tr->cur_w || height != tr->cur_h || out_fmt != tr->cur_fmt) {
        /* T6 parity: clear stale stride/slice_h immediately before emitting new geometry. */
        tr->cur_sb = 0u;
        tr->cur_w = width;
        tr->cur_h = height;
        tr->cur_sb = sb;
        tr->cur_sh = height;
        tr->cur_fmt = out_fmt;
        tr->res_sync_count++;
        tr->saw_res_chg = true;
        res_chg = true;
        __atomic_fetch_add(&tr->sess->ctx->dec_res_sync_count, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&tr->sess->ctx->last_drc_width, width, __ATOMIC_RELAXED);
        __atomic_store_n(&tr->sess->ctx->last_drc_height, height, __ATOMIC_RELAXED);
    }

    if (!tr->user_cb) return 0;

    struct dijun_vpu_oss_dec_frame_info fi;
    memset(&fi, 0, sizeof(fi));
    fi.display_order = display_order;
    fi.decode_order = decode_order;
    fi.poc = poc;
    fi.width = width;
    fi.height = height;
    fi.stride_bytes = sb;
    fi.slice_height = height;
    fi.out_fmt = out_fmt;
    fi.res_changed = res_chg;

    /* Repack tight PP0-unpacked rows into honest zero-padded strided buffer matching fi.stride_bytes. */
    if ((size_t)sb > row_bytes && pixel_bytes == tight_bytes) {
        uint8_t *strided = (uint8_t *)malloc(strided_bytes);
        if (!strided) return -ENOMEM;
        size_t pad = (size_t)sb - row_bytes;
        const uint8_t *src_y = pixels;
        const uint8_t *src_uv = pixels + (size_t)tight_y;
        uint8_t *dst_y = strided;
        uint8_t *dst_uv = strided + (size_t)strided_y;
        for (uint32_t y = 0u; y < height; y++) {
            uint8_t *drow = dst_y + (size_t)y * (size_t)sb;
            memcpy(drow, src_y + (size_t)y * row_bytes, row_bytes);
            memset(drow + row_bytes, 0, pad);
        }
        uint32_t uv_h = height / 2u;
        for (uint32_t y = 0u; y < uv_h; y++) {
            uint8_t *drow = dst_uv + (size_t)y * (size_t)sb;
            memcpy(drow, src_uv + (size_t)y * row_bytes, row_bytes);
            memset(drow + row_bytes, 0, pad);
        }
        int cb_rc = tr->user_cb(tr->user_ctx, &fi, strided, strided_bytes);
        free(strided);
        return cb_rc;
    }
    if (pixel_bytes == strided_bytes || ((size_t)sb == row_bytes && pixel_bytes == tight_bytes)) {
        return tr->user_cb(tr->user_ctx, &fi, pixels, pixel_bytes);
    }
    return -EPROTO;
}

static int h264_drc_trampoline(void *ctx, uint32_t display_order, uint32_t decode_order,
                               int32_t poc, uint32_t width, uint32_t height,
                               const uint8_t *nv12, size_t nv12_bytes)
{
    return dec_common_emit((struct dec_cb_trampoline *)ctx,
                           display_order, decode_order, poc, width, height,
                           DIJUN_VPU_OSS_FMT_NV12, nv12, nv12_bytes);
}

static int hevc_drc_trampoline(void *ctx, uint32_t display_order, uint32_t decode_order,
                               int32_t poc, uint32_t width, uint32_t height,
                               enum xring_vpu_hevc_out_fmt fmt,
                               const uint8_t *pixels, size_t pixel_bytes)
{
    return dec_common_emit((struct dec_cb_trampoline *)ctx,
                           display_order, decode_order, poc, width, height,
                           unmap_hevc_out_fmt(fmt), pixels, pixel_bytes);
}

#endif /* DIJUN_VPU_WITH_XRING_HEADERS */

int dijun_vpu_oss_dec_decode_stream(dijun_vpu_oss_dec_session_t *sess,
                                    const uint8_t *annexb, size_t annexb_len,
                                    dijun_vpu_oss_dec_frame_cb frame_cb,
                                    void *user_ctx,
                                    struct dijun_vpu_oss_dec_result *out_res)
{
    if (!sess || !annexb || annexb_len == 0u || !out_res) return -EINVAL;
    memset(out_res, 0, sizeof(*out_res));

#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    (void)frame_cb; (void)user_ctx;
    return -ENOSYS;
#else
    pthread_mutex_lock(&sess->lock);

    struct dec_cb_trampoline tr;
    memset(&tr, 0, sizeof(tr));
    tr.sess = sess;
    tr.user_cb = frame_cb;
    tr.user_ctx = user_ctx;
    if (sess->has_geom) {
        tr.has_cur = true;
        tr.cur_w = sess->cur_geom.display_width;
        tr.cur_h = sess->cur_geom.display_height;
        tr.cur_sb = sess->cur_geom.stride_bytes;
        tr.cur_sh = sess->cur_geom.slice_height;
        tr.cur_fmt = (sess->cur_geom.bit_depth == 10u)
                         ? DIJUN_VPU_OSS_FMT_P010
                         : DIJUN_VPU_OSS_FMT_NV12;
    }

    int rc = 0;
    if (sess->cfg.codec_type == DIJUN_VPU_OSS_CODEC_AVC) {
        struct xring_vpu_h264_decode_opts dopts;
        struct xring_vpu_h264_stream_result *sres =
            (struct xring_vpu_h264_stream_result *)calloc(1u, sizeof(*sres));
        if (!sres) {
            pthread_mutex_unlock(&sess->lock);
            return -ENOMEM;
        }
        memset(&dopts, 0, sizeof(dopts));
        dopts.pp0_stride_align = sess->cfg.pp0_stride_align ? sess->cfg.pp0_stride_align : 128u;
        dopts.max_frames = sess->cfg.max_frames;
        dopts.max_reorder_frames = sess->cfg.max_reorder_frames;
        dopts.enable_drc = sess->cfg.enable_drc;
        dopts.mock_mode = sess->cfg.mock_mode;

        rc = sess->ctx->syms.h264_decode_stream_drc(
            annexb, annexb_len, &dopts, h264_drc_trampoline, &tr, sres);
        if (rc == 0) {
            out_res->frames_decoded = sres->frames_decoded;
            out_res->b_frames_decoded = sres->b_frames_decoded;
            out_res->drc_events = sres->drc_events;
            out_res->out_width = sres->out_width;
            out_res->out_height = sres->out_height;
            out_res->out_stride_bytes =
                calc_t6_stride_bytes(sres->out_width, 8u, sess->cfg.pp0_stride_align);
            out_res->out_slice_height = sres->out_height;
            out_res->out_fmt = DIJUN_VPU_OSS_FMT_NV12;
            out_res->all_mock_audits_passed = sres->all_mock_audits_passed;
        }
        free(sres);
    } else {
        enum xring_vpu_hevc_out_fmt req_fmt;
        if (map_hevc_out_fmt(sess->cfg.out_fmt, &req_fmt) != 0) {
            pthread_mutex_unlock(&sess->lock);
            return -EINVAL;
        }
        struct xring_vpu_hevc_decode_opts dopts;
        struct xring_vpu_hevc_stream_result *sres =
            (struct xring_vpu_hevc_stream_result *)calloc(1u, sizeof(*sres));
        if (!sres) {
            pthread_mutex_unlock(&sess->lock);
            return -ENOMEM;
        }
        memset(&dopts, 0, sizeof(dopts));
        dopts.out_fmt = req_fmt;
        dopts.pp0_stride_align = sess->cfg.pp0_stride_align ? sess->cfg.pp0_stride_align : 128u;
        dopts.max_frames = sess->cfg.max_frames;
        dopts.max_reorder_frames = sess->cfg.max_reorder_frames;
        dopts.enable_drc = sess->cfg.enable_drc;
        dopts.mock_mode = sess->cfg.mock_mode;

        rc = sess->ctx->syms.hevc_decode_stream_drc(
            annexb, annexb_len, &dopts, hevc_drc_trampoline, &tr, sres);
        if (rc == 0) {
            uint32_t ofmt = unmap_hevc_out_fmt(sres->out_fmt);
            uint32_t bd = (ofmt == DIJUN_VPU_OSS_FMT_P010) ? 10u : 8u;
            out_res->frames_decoded = sres->frames_decoded;
            out_res->b_frames_decoded = sres->b_frames_decoded;
            out_res->drc_events = sres->drc_events;
            out_res->out_width = sres->out_width;
            out_res->out_height = sres->out_height;
            out_res->out_stride_bytes =
                calc_t6_stride_bytes(sres->out_width, bd, sess->cfg.pp0_stride_align);
            out_res->out_slice_height = sres->out_height;
            out_res->out_fmt = ofmt;
            out_res->all_mock_audits_passed = sres->all_mock_audits_passed;
        }
        free(sres);
    }

    if (rc == 0) {
        sess->decode_counter += out_res->frames_decoded;
        sess->drc_switches += out_res->drc_events;
        if (out_res->out_width >= 16u && out_res->out_height >= 16u) {
            sess->cur_geom.coded_width = out_res->out_width;
            sess->cur_geom.coded_height = out_res->out_height;
            sess->cur_geom.display_width = out_res->out_width;
            sess->cur_geom.display_height = out_res->out_height;
            sess->cur_geom.stride_bytes = out_res->out_stride_bytes;
            sess->cur_geom.slice_height = out_res->out_slice_height;
            sess->cur_geom.bit_depth = (out_res->out_fmt == DIJUN_VPU_OSS_FMT_P010) ? 10u : 8u;
            sess->phase = DIJUN_VPU_OSS_DRC_RUNNING;
            sess->has_geom = true;
            __atomic_store_n(&sess->ctx->last_drc_width, out_res->out_width, __ATOMIC_RELAXED);
            __atomic_store_n(&sess->ctx->last_drc_height, out_res->out_height, __ATOMIC_RELAXED);
        }
        __atomic_fetch_add(&sess->ctx->dec_frames, out_res->frames_decoded, __ATOMIC_RELAXED);
        __atomic_fetch_add(&sess->ctx->dec_b_frames, out_res->b_frames_decoded, __ATOMIC_RELAXED);
        __atomic_fetch_add(&sess->ctx->dec_drc_switches, out_res->drc_events, __ATOMIC_RELAXED);
    } else {
        dijun_vpu_oss_ctx_record_reject(sess->ctx, "dec_stream_failed");
    }

    pthread_mutex_unlock(&sess->lock);
    if (rc == 0) {
        dijun_vpu_oss_ctx_maybe_write_status(sess->ctx, tr.saw_res_chg || out_res->drc_events > 0u);
    }
    return rc;
#endif
}

int dijun_vpu_oss_dec_step_drc(dijun_vpu_oss_dec_session_t *sess,
                               const struct dijun_vpu_oss_dec_geom *new_geom,
                               uint32_t drained_frames,
                               uint32_t remaining_active_refs,
                               bool alloc_succeeded,
                               int alloc_err,
                               bool *out_res_changed)
{
    if (!sess || !new_geom || !out_res_changed) return -EINVAL;
    *out_res_changed = false;

#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    (void)drained_frames; (void)remaining_active_refs;
    (void)alloc_succeeded; (void)alloc_err;
    return -ENOSYS;
#else
    pthread_mutex_lock(&sess->lock);
    const struct dijun_vpu_oss_syms *syms = &sess->ctx->syms;
    struct xring_vpu_drc_geom xg;
    memset(&xg, 0, sizeof(xg));
    xg.coded_width = new_geom->coded_width;
    xg.coded_height = new_geom->coded_height;
    xg.display_width = new_geom->display_width;
    xg.display_height = new_geom->display_height;
    xg.crop_x = new_geom->crop_x;
    xg.crop_y = new_geom->crop_y;
    xg.bit_depth = new_geom->bit_depth ? new_geom->bit_depth : 8u;
    xg.chroma_format_idc = new_geom->chroma_format_idc ? new_geom->chroma_format_idc : 1u;
    xg.max_ref_frames = new_geom->max_ref_frames ? new_geom->max_ref_frames : 4u;

    int rc = 0;
    if (sess->drc_fsm.state == XRING_VPU_DRC_IDLE) {
        rc = syms->drc_start(&sess->drc_fsm, &xg);
        if (rc == 0) {
            sess->cur_geom = *new_geom;
            sess->cur_geom.bit_depth = xg.bit_depth;
            sess->cur_geom.stride_bytes =
                calc_t6_stride_bytes(xg.display_width, xg.bit_depth, sess->cfg.pp0_stride_align);
            sess->cur_geom.slice_height = xg.display_height;
            sess->phase = DIJUN_VPU_OSS_DRC_RUNNING;
            sess->has_geom = true;
            __atomic_store_n(&sess->ctx->last_drc_width, xg.display_width, __ATOMIC_RELAXED);
            __atomic_store_n(&sess->ctx->last_drc_height, xg.display_height, __ATOMIC_RELAXED);
        }
        pthread_mutex_unlock(&sess->lock);
        return rc;
    }

    bool changed = false;
    rc = syms->drc_check_change(&sess->drc_fsm, &xg, &changed);
    if (rc != 0) {
        sess->phase = (enum dijun_vpu_oss_drc_phase)sess->drc_fsm.state;
        pthread_mutex_unlock(&sess->lock);
        return rc;
    }
    if (!changed) {
        pthread_mutex_unlock(&sess->lock);
        return 0;
    }

    rc = syms->drc_begin_drain(&sess->drc_fsm, &xg);
    if (rc != 0) {
        sess->phase = (enum dijun_vpu_oss_drc_phase)sess->drc_fsm.state;
        pthread_mutex_unlock(&sess->lock);
        return rc;
    }

    /* Enforce zero in-flight DPB references before clearing stale stride or reallocating. */
    rc = syms->drc_mark_drained(&sess->drc_fsm, drained_frames, remaining_active_refs);
    if (rc != 0) {
        sess->phase = (enum dijun_vpu_oss_drc_phase)sess->drc_fsm.state;
        pthread_mutex_unlock(&sess->lock);
        return rc;
    }

    /* T6 parity: clear stale stride before committing new geometry (upscale & downscale). */
    sess->cur_geom.stride_bytes = 0u;

    struct xring_vpu_drc_event ev;
    memset(&ev, 0, sizeof(ev));
    rc = syms->drc_commit_realloc(&sess->drc_fsm, alloc_succeeded,
                                  alloc_err, sess->decode_counter, &ev);
    if (rc != 0 || !alloc_succeeded) {
        sess->phase = (enum dijun_vpu_oss_drc_phase)sess->drc_fsm.state;
        pthread_mutex_unlock(&sess->lock);
        dijun_vpu_oss_ctx_maybe_write_status(sess->ctx, true);
        return (rc != 0) ? rc : (alloc_err ? alloc_err : -ENOMEM);
    }

    rc = syms->drc_resume_running(&sess->drc_fsm);
    sess->phase = (enum dijun_vpu_oss_drc_phase)sess->drc_fsm.state;
    if (rc == 0) {
        sess->cur_geom = *new_geom;
        sess->cur_geom.bit_depth = xg.bit_depth;
        sess->cur_geom.stride_bytes =
            calc_t6_stride_bytes(xg.display_width, xg.bit_depth, sess->cfg.pp0_stride_align);
        sess->cur_geom.slice_height = xg.display_height;
        sess->drc_switches++;
        sess->has_geom = true;
        *out_res_changed = true;
        __atomic_fetch_add(&sess->ctx->dec_drc_switches, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&sess->ctx->dec_res_sync_count, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&sess->ctx->last_drc_width, xg.display_width, __ATOMIC_RELAXED);
        __atomic_store_n(&sess->ctx->last_drc_height, xg.display_height, __ATOMIC_RELAXED);
    }
    pthread_mutex_unlock(&sess->lock);
    dijun_vpu_oss_ctx_maybe_write_status(sess->ctx, true);
    return rc;
#endif
}

int dijun_vpu_oss_dec_get_geom(dijun_vpu_oss_dec_session_t *sess,
                               struct dijun_vpu_oss_dec_geom *out_geom,
                               enum dijun_vpu_oss_drc_phase *opt_phase,
                               uint32_t *opt_drc_switches)
{
    if (!sess || !out_geom) return -EINVAL;
    pthread_mutex_lock(&sess->lock);
    *out_geom = sess->cur_geom;
    if (opt_phase) *opt_phase = sess->phase;
    if (opt_drc_switches) *opt_drc_switches = sess->drc_switches;
    pthread_mutex_unlock(&sess->lock);
    return 0;
}

void dijun_vpu_oss_dec_reset(dijun_vpu_oss_dec_session_t *sess)
{
    if (!sess) return;
    pthread_mutex_lock(&sess->lock);
    memset(&sess->cur_geom, 0, sizeof(sess->cur_geom));
    sess->has_geom = false;
    sess->decode_counter = 0u;
    sess->phase = DIJUN_VPU_OSS_DRC_IDLE;
#ifdef DIJUN_VPU_WITH_XRING_HEADERS
    sess->ctx->syms.drc_reset(&sess->drc_fsm);
#endif
    pthread_mutex_unlock(&sess->lock);
}

void dijun_vpu_oss_dec_close(dijun_vpu_oss_dec_session_t *sess)
{
    if (!sess) return;
    dijun_vpu_oss_ctx_t *ctx = sess->ctx;
    if (ctx) {
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        dijun_vpu_oss_ctx_maybe_write_status(ctx, true);
    }
    pthread_mutex_destroy(&sess->lock);
    free(sess);
}

/* ---- Still-Image Direct-Drive Adapter (JPEG / HEIF) ---- */

int dijun_vpu_oss_jpeg_decode(dijun_vpu_oss_ctx_t *ctx,
                              const uint8_t *jpeg_data, size_t jpeg_len,
                              const struct dijun_vpu_oss_jpeg_dec_req *req,
                              uint8_t **out_pix, size_t *out_pix_len,
                              struct dijun_vpu_oss_jpeg_dec_meta *out_meta)
{
    if (!ctx || !jpeg_data || jpeg_len == 0u || !out_pix || !out_pix_len) return -EINVAL;
    *out_pix = NULL;
    *out_pix_len = 0u;
    if (out_meta) memset(out_meta, 0, sizeof(*out_meta));

#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    (void)req;
    dijun_vpu_oss_ctx_record_fallback(ctx, "oss_headers_not_compiled");
    return -ENOSYS;
#else
    enum xring_vpu_jpeg_out_fmt ofmt = XRING_VPU_JPEG_OUT_NV12;
    if (req) {
        if (req->out_fmt == DIJUN_VPU_OSS_FMT_NV12)      ofmt = XRING_VPU_JPEG_OUT_NV12;
        else if (req->out_fmt == DIJUN_VPU_OSS_FMT_NV21) ofmt = XRING_VPU_JPEG_OUT_NV21;
        else if (req->out_fmt == DIJUN_VPU_OSS_FMT_Y400) ofmt = XRING_VPU_JPEG_OUT_Y400;
        else {
            dijun_vpu_oss_ctx_record_reject(ctx, "jpeg_dec_invalid_fmt");
            return -EINVAL;
        }
    }

    pthread_mutex_lock(&ctx->mu);
    int lrc = ensure_loaded_locked(ctx);
    if (lrc != 0) {
        bool count_reject = (!dijun_vpu_oss_is_fallback_eligible(lrc) ||
                             ctx->cfg.fallback_stock == 0u);
        pthread_mutex_unlock(&ctx->mu);
        if (count_reject) {
            __atomic_fetch_add(&ctx->fail_closed_rejects, 1u, __ATOMIC_RELAXED);
        }
        return lrc;
    }
    struct dijun_vpu_oss_syms syms = ctx->syms;
    ctx->active_sessions++;
    pthread_mutex_unlock(&ctx->mu);

    struct xring_vpu_jpeg_dec_opts dopts;
    memset(&dopts, 0, sizeof(dopts));
    dopts.out_fmt = ofmt;
    if (req) {
        dopts.out_width = req->out_width;
        dopts.out_height = req->out_height;
        dopts.stride_align = req->stride_align;
        dopts.afbc_16x16 = req->afbc_16x16;
        dopts.allow_default_dht = req->allow_default_dht;
        dopts.mock_mode = req->mock_mode;
    }

    struct xring_vpu_jpeg_decode_result *jres =
        (struct xring_vpu_jpeg_decode_result *)calloc(1u, sizeof(*jres));
    if (!jres) {
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        return -ENOMEM;
    }

    int rc = syms.jpeg_decode_frame(jpeg_data, jpeg_len, &dopts, out_pix, out_pix_len, jres);
    if (rc == 0) {
        if (out_meta) {
            out_meta->width = jres->layout.out_width;
            out_meta->height = jres->layout.out_height;
            out_meta->ystride = jres->layout.ystride;
            out_meta->cstride = jres->layout.cstride;
            out_meta->out_fmt = req ? req->out_fmt : DIJUN_VPU_OSS_FMT_NV12;
            out_meta->sampling = (uint32_t)jres->info.sampling;
            out_meta->swreg1_irq_status = jres->swreg1_irq_status;
            out_meta->dmabufs_allocated = jres->dmabufs_allocated;
            out_meta->dmabufs_freed = jres->dmabufs_freed;
            out_meta->mock_audit_passed = jres->mock_audit_passed;
        }
        __atomic_fetch_add(&ctx->still_jpeg_dec_ok, 1u, __ATOMIC_RELAXED);
        pthread_mutex_lock(&ctx->mu);
        copy_str_safe(ctx->still_active_str, sizeof(ctx->still_active_str), "oss");
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        dijun_vpu_oss_ctx_maybe_write_status(ctx, false);
    } else {
        free(*out_pix);
        *out_pix = NULL;
        *out_pix_len = 0u;
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        dijun_vpu_oss_ctx_record_reject(ctx, "jpeg_dec_failed");
    }
    free(jres);
    return rc;
#endif
}

int dijun_vpu_oss_jpeg_encode(dijun_vpu_oss_ctx_t *ctx,
                              const uint8_t *raw_in, size_t raw_in_len,
                              const struct dijun_vpu_oss_jpeg_enc_req *req,
                              uint8_t **out_jpeg, size_t *out_jpeg_len,
                              struct dijun_vpu_oss_jpeg_enc_meta *out_meta)
{
    if (!ctx || !raw_in || raw_in_len == 0u || !req || !out_jpeg || !out_jpeg_len) {
        return -EINVAL;
    }
    *out_jpeg = NULL;
    *out_jpeg_len = 0u;
    if (out_meta) memset(out_meta, 0, sizeof(*out_meta));

#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    dijun_vpu_oss_ctx_record_fallback(ctx, "oss_headers_not_compiled");
    return -ENOSYS;
#else
    enum xring_vpu_jpeg_in_fmt ifmt;
    if (req->input_fmt == DIJUN_VPU_OSS_FMT_NV12)      ifmt = XRING_VPU_JPEG_IN_NV12;
    else if (req->input_fmt == DIJUN_VPU_OSS_FMT_NV21) ifmt = XRING_VPU_JPEG_IN_NV21;
    else if (req->input_fmt == DIJUN_VPU_OSS_FMT_YUYV) ifmt = XRING_VPU_JPEG_IN_YUYV;
    else {
        dijun_vpu_oss_ctx_record_reject(ctx, "jpeg_enc_invalid_fmt");
        return -EINVAL;
    }

    pthread_mutex_lock(&ctx->mu);
    int lrc = ensure_loaded_locked(ctx);
    if (lrc != 0) {
        bool count_reject = (!dijun_vpu_oss_is_fallback_eligible(lrc) ||
                             ctx->cfg.fallback_stock == 0u);
        pthread_mutex_unlock(&ctx->mu);
        if (count_reject) {
            __atomic_fetch_add(&ctx->fail_closed_rejects, 1u, __ATOMIC_RELAXED);
        }
        return lrc;
    }
    struct dijun_vpu_oss_syms syms = ctx->syms;
    ctx->active_sessions++;
    pthread_mutex_unlock(&ctx->mu);

    struct xring_vpu_jpeg_enc_params ep;
    memset(&ep, 0, sizeof(ep));
    ep.width = req->width;
    ep.height = req->height;
    ep.quality = req->quality;
    ep.input_fmt = ifmt;
    ep.in_lu_stride = req->in_lu_stride;
    ep.in_ch_stride = req->in_ch_stride;
    ep.restart_interval = req->restart_interval;
    ep.write_jfif = req->write_jfif;
    ep.exif_payload = req->exif_payload;
    ep.exif_len = req->exif_len;

    struct xring_vpu_jpeg_enc_opts eopts;
    memset(&eopts, 0, sizeof(eopts));
    eopts.mock_mode = req->mock_mode;

    struct xring_vpu_jpeg_encode_result *eres =
        (struct xring_vpu_jpeg_encode_result *)calloc(1u, sizeof(*eres));
    if (!eres) {
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        return -ENOMEM;
    }

    int rc = syms.jpeg_encode_frame(raw_in, raw_in_len, &ep, &eopts, out_jpeg, out_jpeg_len, eres);
    if (rc == 0) {
        if (out_meta) {
            out_meta->width = eres->layout.width;
            out_meta->height = eres->layout.height;
            out_meta->swreg9_strm_limit = eres->swreg9_strm_limit;
            out_meta->swreg24 = eres->swreg24;
            out_meta->header_bytes = eres->header_bytes;
            out_meta->total_jpeg_bytes = eres->total_jpeg_bytes;
            out_meta->dmabufs_allocated = eres->dmabufs_allocated;
            out_meta->dmabufs_freed = eres->dmabufs_freed;
            out_meta->mock_audit_passed = eres->mock_audit_passed;
        }
        __atomic_fetch_add(&ctx->still_jpeg_enc_ok, 1u, __ATOMIC_RELAXED);
        pthread_mutex_lock(&ctx->mu);
        copy_str_safe(ctx->still_active_str, sizeof(ctx->still_active_str), "oss");
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        dijun_vpu_oss_ctx_maybe_write_status(ctx, false);
    } else {
        free(*out_jpeg);
        *out_jpeg = NULL;
        *out_jpeg_len = 0u;
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        dijun_vpu_oss_ctx_record_reject(ctx, "jpeg_enc_failed");
    }
    free(eres);
    return rc;
#endif
}

int dijun_vpu_oss_heif_decode(dijun_vpu_oss_ctx_t *ctx,
                              const uint8_t *heif_data, size_t heif_len,
                              const struct dijun_vpu_oss_heif_dec_req *req,
                              uint8_t **out_pix, size_t *out_pix_len,
                              struct dijun_vpu_oss_heif_dec_meta *out_meta)
{
    if (!ctx || !heif_data || heif_len == 0u || !out_pix || !out_pix_len) return -EINVAL;
    *out_pix = NULL;
    *out_pix_len = 0u;
    if (out_meta) memset(out_meta, 0, sizeof(*out_meta));

#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    (void)req;
    dijun_vpu_oss_ctx_record_fallback(ctx, "oss_headers_not_compiled");
    return -ENOSYS;
#else
    enum xring_vpu_hevc_out_fmt ofmt = XRING_VPU_HEVC_OUT_AUTO;
    if (req && map_hevc_out_fmt(req->out_fmt, &ofmt) != 0) {
        dijun_vpu_oss_ctx_record_reject(ctx, "heif_dec_invalid_fmt");
        return -EINVAL;
    }

    pthread_mutex_lock(&ctx->mu);
    int lrc = ensure_loaded_locked(ctx);
    if (lrc != 0) {
        bool count_reject = (!dijun_vpu_oss_is_fallback_eligible(lrc) ||
                             ctx->cfg.fallback_stock == 0u);
        pthread_mutex_unlock(&ctx->mu);
        if (count_reject) {
            __atomic_fetch_add(&ctx->fail_closed_rejects, 1u, __ATOMIC_RELAXED);
        }
        return lrc;
    }
    struct dijun_vpu_oss_syms syms = ctx->syms;
    ctx->active_sessions++;
    pthread_mutex_unlock(&ctx->mu);

    struct xring_vpu_hevc_decode_opts dopts;
    memset(&dopts, 0, sizeof(dopts));
    dopts.out_fmt = ofmt;
    if (req) {
        dopts.pp0_stride_align = req->stride_align;
        dopts.mock_mode = req->mock_mode;
    }

    struct xring_vpu_heif_decode_result *hres =
        (struct xring_vpu_heif_decode_result *)calloc(1u, sizeof(*hres));
    if (!hres) {
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        return -ENOMEM;
    }

    int rc = syms.heif_decode_to_yuv(heif_data, heif_len, &dopts, out_pix, out_pix_len, hres);
    if (rc == 0) {
        if (out_meta) {
            out_meta->tiles_decoded = hres->tiles_decoded;
            out_meta->out_width = hres->out_width;
            out_meta->out_height = hres->out_height;
            out_meta->out_fmt = unmap_hevc_out_fmt(hres->out_fmt);
            out_meta->edge_crop_applied = hres->edge_crop_applied;
            out_meta->all_mock_audits_passed = hres->all_mock_audits_passed;
        }
        __atomic_fetch_add(&ctx->still_heif_dec_ok, 1u, __ATOMIC_RELAXED);
        pthread_mutex_lock(&ctx->mu);
        copy_str_safe(ctx->still_active_str, sizeof(ctx->still_active_str), "oss");
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        dijun_vpu_oss_ctx_maybe_write_status(ctx, false);
    } else {
        free(*out_pix);
        *out_pix = NULL;
        *out_pix_len = 0u;
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        dijun_vpu_oss_ctx_record_reject(ctx, "heif_dec_failed");
    }
    free(hres);
    return rc;
#endif
}

int dijun_vpu_oss_heif_encode(dijun_vpu_oss_ctx_t *ctx,
                              const uint8_t *raw_in, size_t raw_in_len,
                              const struct dijun_vpu_oss_heif_enc_req *req,
                              uint8_t **out_heif, size_t *out_heif_len,
                              struct dijun_vpu_oss_heif_enc_meta *out_meta)
{
    if (!ctx || !raw_in || raw_in_len == 0u || !req || !out_heif || !out_heif_len) {
        return -EINVAL;
    }
    *out_heif = NULL;
    *out_heif_len = 0u;
    if (out_meta) memset(out_meta, 0, sizeof(*out_meta));

#ifndef DIJUN_VPU_WITH_XRING_HEADERS
    dijun_vpu_oss_ctx_record_fallback(ctx, "oss_headers_not_compiled");
    return -ENOSYS;
#else
    enum xring_vpu_hevc_enc_pix_fmt pfmt;
    enum xring_vpu_hevc_enc_hdr_mode hmode;
    if (map_hevc_pix_fmt(req->pix_fmt, &pfmt) != 0 ||
        map_hdr_mode(req->hdr_mode, &hmode) != 0) {
        dijun_vpu_oss_ctx_record_reject(ctx, "heif_enc_invalid_fmt");
        return -EINVAL;
    }

    pthread_mutex_lock(&ctx->mu);
    int lrc = ensure_loaded_locked(ctx);
    if (lrc != 0) {
        bool count_reject = (!dijun_vpu_oss_is_fallback_eligible(lrc) ||
                             ctx->cfg.fallback_stock == 0u);
        pthread_mutex_unlock(&ctx->mu);
        if (count_reject) {
            __atomic_fetch_add(&ctx->fail_closed_rejects, 1u, __ATOMIC_RELAXED);
        }
        return lrc;
    }
    struct dijun_vpu_oss_syms syms = ctx->syms;
    ctx->active_sessions++;
    pthread_mutex_unlock(&ctx->mu);

    struct xring_vpu_heif_encode_params hp;
    memset(&hp, 0, sizeof(hp));
    hp.width = req->width;
    hp.height = req->height;
    hp.qp = req->qp;
    hp.pix_fmt = pfmt;
    hp.hdr_mode = hmode;
    hp.tile_cols = req->tile_cols;
    hp.tile_rows = req->tile_rows;
    hp.rotation_ccw_deg = req->rotation_ccw_deg;
    hp.enable_imir = req->enable_imir;
    hp.mirror_axis = req->mirror_axis;

    struct xring_vpu_hevc_encode_opts eopts;
    memset(&eopts, 0, sizeof(eopts));
    eopts.mock_mode = req->mock_mode;

    struct xring_vpu_heif_encode_result *heres =
        (struct xring_vpu_heif_encode_result *)calloc(1u, sizeof(*heres));
    if (!heres) {
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        return -ENOMEM;
    }

    int rc = syms.heif_encode_from_yuv(raw_in, raw_in_len, &hp, &eopts, out_heif, out_heif_len, heres);
    if (rc == 0) {
        if (out_meta) {
            out_meta->tiles_encoded = heres->tiles_encoded;
            out_meta->tile_cols = heres->tile_cols;
            out_meta->tile_rows = heres->tile_rows;
            out_meta->tile_width = heres->tile_width;
            out_meta->tile_height = heres->tile_height;
            out_meta->hvcc_bytes = heres->hvcc_bytes;
            out_meta->mdat_bytes = heres->mdat_bytes;
            out_meta->heif_bytes = heres->heif_bytes;
            out_meta->all_mock_audits_passed = heres->all_mock_audits_passed;
        }
        __atomic_fetch_add(&ctx->still_heif_enc_ok, 1u, __ATOMIC_RELAXED);
        pthread_mutex_lock(&ctx->mu);
        copy_str_safe(ctx->still_active_str, sizeof(ctx->still_active_str), "oss");
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        dijun_vpu_oss_ctx_maybe_write_status(ctx, false);
    } else {
        free(*out_heif);
        *out_heif = NULL;
        *out_heif_len = 0u;
        pthread_mutex_lock(&ctx->mu);
        if (ctx->active_sessions > 0u) ctx->active_sessions--;
        pthread_mutex_unlock(&ctx->mu);
        dijun_vpu_oss_ctx_record_reject(ctx, "heif_enc_failed");
    }
    free(heres);
    return rc;
#endif
}

void dijun_vpu_oss_buffer_free(void *ptr)
{
    free(ptr);
}
