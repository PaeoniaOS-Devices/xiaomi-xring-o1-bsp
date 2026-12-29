/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_vpu_oss_bridge.h - Reversible, observable bridge connecting
 * bsp/vpu-bridge to open-source libxring_vpu_vcmd (user-drivers-private@165c27af)
 * via dlopen/dlsym with zero hard DT_NEEDED coupling.
 *
 * Hard invariants:
 *   1. All engine switches default to "stock" (100% zero-regression vs b000041 T6).
 *   2. Production UIDs (non-root, non-shell) never probe /data/local/tmp (T6-5).
 *   3. Security/bounds/format/OOM/bad-fd errors are always strict Fail-Closed.
 *   4. Controlled fallback to stock triggers ONLY on missing library, ABI mismatch,
 *      -ENOSYS, or -ENOTSUP when fallback_stock=1.
 *   5. Zero socket/IPC symbols, zero abort/assert/exit/fchmod/chmod/emutls.
 */
#ifndef DIJUN_VPU_OSS_BRIDGE_H
#define DIJUN_VPU_OSS_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef DIJUN_VPU_WITH_XRING_HEADERS
#include "xring_vpu_drc.h"
#include "xring_vpu_enc_session.h"
#include "xring_vpu_h264_decode.h"
#include "xring_vpu_heif.h"
#include "xring_vpu_hevc_decode.h"
#include "xring_vpu_jpeg_decode.h"
#include "xring_vpu_jpeg_encode.h"
#include "xring_vpu_rc.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_VPU_OSS_BRIDGE_VERSION       "1.0.0-p3-1b"
#define DIJUN_VPU_OSS_DEFAULT_LIB_PATH     "/vendor/lib64/libxring_vpu_vcmd.so.1"
#define DIJUN_VPU_ENGINE_CONF_VENDOR_PATH  "/vendor/etc/dijun/vpu_engine.conf"
#define DIJUN_VPU_ENGINE_CONF_DATA_PATH    "/data/vendor/dijun/vpu_engine.conf"
#define DIJUN_VPU_VENDOR_STATUS_PATH       "/data/vendor/dijun/vpu_vendor_status.txt"
#define DIJUN_VPU_ENGINE_CONF_MAX_BYTES    4096u
#define DIJUN_VPU_OSS_PATH_MAX             256u
#define DIJUN_VPU_OSS_REASON_MAX           64u
#define DIJUN_VPU_OSS_EXPECTED_ENC_ABI     1u
#define DIJUN_VPU_OSS_ENC_MAX_DIM          4096u
#define DIJUN_VPU_OSS_ENC_MAX_FPS          240u
#define DIJUN_VPU_OSS_ENC_MAX_BITRATE_BPS  240000000u
#define DIJUN_VPU_THERMAL_CEILING_DEFAULT  "/data/vendor/dijun/thermal_ceiling.conf"
#define DIJUN_VPU_THERMAL_CEILING_MIRROR   "/data/vendor/thermal/thermal_ceiling.conf"

/* Wire codec IDs mirrored from dijun_vpu_proto_v2.h (keeps bridge standalone). */
#define DIJUN_VPU_OSS_CODEC_AVC            1u
#define DIJUN_VPU_OSS_CODEC_HEVC           2u
#define DIJUN_VPU_OSS_CODEC_JPEG           3u
#define DIJUN_VPU_OSS_CODEC_VP9            4u
#define DIJUN_VPU_OSS_CODEC_AV1            5u

/* Pixel formats mirrored for standalone still/video adapter calls. */
#define DIJUN_VPU_OSS_FMT_NV12             0u
#define DIJUN_VPU_OSS_FMT_NV21             1u
#define DIJUN_VPU_OSS_FMT_P010             3u
#define DIJUN_VPU_OSS_FMT_P010_VU          6u
#define DIJUN_VPU_OSS_FMT_YUYV             7u
#define DIJUN_VPU_OSS_FMT_Y400             8u

/* Encoder RC modes matching xring_vpu_rc.h without hard header requirement. */
enum dijun_vpu_oss_rc_mode {
    DIJUN_VPU_OSS_RC_CQP         = 0u,
    DIJUN_VPU_OSS_RC_CBR         = 1u,
    DIJUN_VPU_OSS_RC_VBR         = 2u,
    DIJUN_VPU_OSS_RC_LOW_LATENCY = 3u
};

/* HDR signaling modes matching xring_vpu_hevc_encode.h. */
enum dijun_vpu_oss_hdr_mode {
    DIJUN_VPU_OSS_HDR_NONE      = 0u,
    DIJUN_VPU_OSS_HDR_SDR_BT709 = 1u,
    DIJUN_VPU_OSS_HDR_HDR10_PQ  = 2u,
    DIJUN_VPU_OSS_HDR_HLG       = 3u,
    DIJUN_VPU_OSS_HDR_VIVID_PQ  = 4u,
    DIJUN_VPU_OSS_HDR_VIVID_HLG = 5u
};

enum dijun_vpu_enc_engine_sel {
    DIJUN_VPU_ENC_SEL_STOCK = 0u,
    DIJUN_VPU_ENC_SEL_OSS   = 1u
};

enum dijun_vpu_dec_engine_sel {
    DIJUN_VPU_DEC_SEL_STOCK    = 0u,
    DIJUN_VPU_DEC_SEL_OSS      = 1u,
    DIJUN_VPU_DEC_SEL_OSS_H264 = 2u,
    DIJUN_VPU_DEC_SEL_OSS_HEVC = 3u
};

enum dijun_vpu_still_engine_sel {
    DIJUN_VPU_STILL_SEL_STOCK = 0u,
    DIJUN_VPU_STILL_SEL_OSS   = 1u
};

enum dijun_vpu_route_decision {
    DIJUN_VPU_ROUTE_STOCK        = 0u,
    DIJUN_VPU_ROUTE_OSS          = 1u,
    DIJUN_VPU_ROUTE_FALLBACK_STK = 2u
};

enum dijun_vpu_oss_drc_phase {
    DIJUN_VPU_OSS_DRC_IDLE         = 0u,
    DIJUN_VPU_OSS_DRC_RUNNING      = 1u,
    DIJUN_VPU_OSS_DRC_DETECTED     = 2u,
    DIJUN_VPU_OSS_DRC_DRAINING     = 3u,
    DIJUN_VPU_OSS_DRC_REALLOCATING = 4u,
    DIJUN_VPU_OSS_DRC_RESUMING     = 5u,
    DIJUN_VPU_OSS_DRC_FAULT        = 6u
};

struct dijun_vpu_engine_config {
    enum dijun_vpu_enc_engine_sel   enc_engine;
    enum dijun_vpu_dec_engine_sel   dec_engine;
    enum dijun_vpu_still_engine_sel still_engine;
    uint32_t                        fallback_stock; /* 1 = fallback on missing lib/-ENOSYS/-ENOTSUP */
    uint8_t                         enc_qp_min;     /* 0..51, unlocks < 26 floor */
    uint8_t                         enc_qp_max;     /* enc_qp_min..51 */
    enum dijun_vpu_oss_rc_mode      enc_rc_mode;
    char                            oss_lib_path[DIJUN_VPU_OSS_PATH_MAX];
    char                            status_path[DIJUN_VPU_OSS_PATH_MAX];
    char                            thermal_ceiling_path[DIJUN_VPU_OSS_PATH_MAX];
};

/* Sanitized telemetry snapshot suitable for vpu_vendor_status.txt. */
struct dijun_vpu_oss_telemetry {
    enum dijun_vpu_enc_engine_sel   enc_engine_cfg;
    char                            enc_engine_active[24];
    enum dijun_vpu_dec_engine_sel   dec_engine_cfg;
    char                            dec_engine_active[24];
    enum dijun_vpu_still_engine_sel still_engine_cfg;
    char                            still_engine_active[24];
    bool                            oss_lib_loaded;
    uint32_t                        oss_abi_version;
    char                            oss_version[32];
    uint32_t                        fallback_stock;
    uint64_t                        enc_frames;
    uint64_t                        enc_idr_frames;
    uint32_t                        enc_last_qp;
    uint32_t                        enc_min_qp;
    uint64_t                        enc_low_qp_frames;
    uint64_t                        enc_reconfig_count;
    uint64_t                        dec_frames;
    uint64_t                        dec_b_frames;
    uint64_t                        dec_drc_switches;
    uint64_t                        dec_res_sync_count;
    uint64_t                        still_jpeg_dec_ok;
    uint64_t                        still_jpeg_enc_ok;
    uint64_t                        still_heif_dec_ok;
    uint64_t                        still_heif_enc_ok;
    uint64_t                        fallback_count;
    uint64_t                        fail_closed_rejects;
    uint32_t                        last_drc_width;
    uint32_t                        last_drc_height;
    char                            last_fallback_reason[DIJUN_VPU_OSS_REASON_MAX];
};

/* Encoder adapter configuration & output packet metadata. */
struct dijun_vpu_oss_enc_cfg {
    uint32_t                    codec_type;   /* DIJUN_VPU_OSS_CODEC_AVC / HEVC */
    uint32_t                    pix_fmt;      /* DIJUN_VPU_OSS_FMT_NV12/NV21/P010/P010_VU */
    enum dijun_vpu_oss_hdr_mode hdr_mode;
    uint32_t                    width;
    uint32_t                    height;
    uint32_t                    target_bitrate_bps;
    uint32_t                    max_bitrate_bps;
    uint32_t                    fps_num;
    uint32_t                    fps_den;
    uint32_t                    gop_size;
    enum dijun_vpu_oss_rc_mode  rc_mode;
    uint8_t                     qp_min;       /* 0..51 (allows < 26) */
    uint8_t                     qp_max;       /* qp_min..51 */
    uint8_t                     init_qp;      /* 0..51 or 0xFF auto */
    bool                        low_latency;
    bool                        disable_deblock;
    bool                        sao_enable;
    bool                        verify_loopback;
    bool                        mock_mode;    /* L1/L3 only; false in production */
    uint16_t                    priority;
    uint64_t                    frequency_hz;
    uint8_t                     dyn_hdr_profile;      /* 0=none, 81/84=SpatialDap Vision (unsupported on OSS -> -ENOTSUP) */
    bool                        require_spatial_dap_rpu; /* true forces explicit -ENOTSUP negotiation on OSS */
};

struct dijun_vpu_oss_enc_rc_update {
    uint32_t                   target_bitrate_bps;
    uint32_t                   max_bitrate_bps;
    uint32_t                   fps_num;
    uint32_t                   fps_den;
    uint32_t                   gop_size;
    enum dijun_vpu_oss_rc_mode rc_mode;
    uint8_t                    qp_min;
    uint8_t                    qp_max;
    uint8_t                    init_qp;
};

struct dijun_vpu_oss_enc_pkt {
    uint8_t *data;
    size_t   len;
    uint64_t pts_us;
    uint64_t frame_index;
    uint8_t  qp_used;
    bool     is_idr;
    bool     skipped;
    bool     scene_cut;
    uint32_t swreg5;
    uint32_t swreg7;
    bool     mock_audit_passed;
    bool     loopback_passed;
};

struct dijun_vpu_oss_enc_stats {
    uint64_t frames_coded;
    uint64_t frames_skipped;
    uint64_t idr_frames;
    uint64_t total_bits;
    uint64_t avg_bitrate_bps;
    uint64_t avg_qp_x100;
    uint8_t  last_qp;
    uint8_t  min_qp_seen;
    uint64_t packets_emitted;
    uint64_t reconfig_count;
};

/* Decoder adapter geometry & T6-aligned DRC sync snapshot. */
struct dijun_vpu_oss_dec_geom {
    uint32_t coded_width;
    uint32_t coded_height;
    uint32_t display_width;
    uint32_t display_height;
    uint32_t crop_x;
    uint32_t crop_y;
    uint32_t stride_bytes;
    uint32_t slice_height;
    uint8_t  bit_depth;
    uint8_t  chroma_format_idc;
    uint8_t  max_ref_frames;
};

struct dijun_vpu_oss_dec_frame_info {
    uint32_t display_order;
    uint32_t decode_order;
    int32_t  poc;
    uint32_t width;
    uint32_t height;
    uint32_t stride_bytes;
    uint32_t slice_height;
    uint32_t out_fmt; /* DIJUN_VPU_OSS_FMT_NV12 or P010 */
    bool     res_changed;
};

typedef int (*dijun_vpu_oss_dec_frame_cb)(void *user_ctx,
                                          const struct dijun_vpu_oss_dec_frame_info *info,
                                          const uint8_t *pixels,
                                          size_t pixel_bytes);

struct dijun_vpu_oss_dec_cfg {
    uint32_t codec_type;         /* DIJUN_VPU_OSS_CODEC_AVC or HEVC */
    uint32_t width;
    uint32_t height;
    uint32_t out_fmt;            /* 0 auto, NV12, or P010 */
    uint32_t pp0_stride_align;   /* 0 -> 128 B (aligned with T6 / OHOS surface) */
    uint32_t max_frames;
    uint32_t max_reorder_frames;
    bool     enable_drc;
    bool     mock_mode;          /* L1/L3 only; false in production */
};

struct dijun_vpu_oss_dec_result {
    uint32_t frames_decoded;
    uint32_t b_frames_decoded;
    uint32_t drc_events;
    uint32_t out_width;
    uint32_t out_height;
    uint32_t out_stride_bytes;
    uint32_t out_slice_height;
    uint32_t out_fmt;
    bool     all_mock_audits_passed;
};

/* Still-image JPEG / HEIF request & result structs. */
struct dijun_vpu_oss_jpeg_dec_req {
    uint32_t out_fmt;          /* NV12, NV21, or Y400 */
    uint32_t out_width;        /* 0 -> native */
    uint32_t out_height;       /* 0 -> native */
    uint32_t stride_align;     /* 0 -> 128 */
    bool     afbc_16x16;
    bool     allow_default_dht;
    bool     mock_mode;
};

struct dijun_vpu_oss_jpeg_dec_meta {
    uint32_t width;
    uint32_t height;
    uint32_t ystride;
    uint32_t cstride;
    uint32_t out_fmt;
    uint32_t sampling;
    uint32_t swreg1_irq_status;
    uint32_t dmabufs_allocated;
    uint32_t dmabufs_freed;
    bool     mock_audit_passed;
};

struct dijun_vpu_oss_jpeg_enc_req {
    uint32_t width;
    uint32_t height;
    uint8_t  quality;          /* 1..100 */
    uint32_t input_fmt;        /* NV12, NV21, or YUYV */
    uint32_t in_lu_stride;
    uint32_t in_ch_stride;
    uint16_t restart_interval;
    bool     write_jfif;
    const uint8_t *exif_payload;
    size_t         exif_len;
    bool     mock_mode;
};

struct dijun_vpu_oss_jpeg_enc_meta {
    uint32_t width;
    uint32_t height;
    uint32_t swreg9_strm_limit;
    uint32_t swreg24;
    size_t   header_bytes;
    size_t   total_jpeg_bytes;
    uint32_t dmabufs_allocated;
    uint32_t dmabufs_freed;
    bool     mock_audit_passed;
};

struct dijun_vpu_oss_heif_dec_req {
    uint32_t out_fmt;          /* 0 auto, NV12, or P010 */
    uint32_t stride_align;     /* 0 -> 128 */
    bool     mock_mode;
};

struct dijun_vpu_oss_heif_dec_meta {
    uint32_t tiles_decoded;
    uint32_t out_width;
    uint32_t out_height;
    uint32_t out_fmt;
    bool     edge_crop_applied;
    bool     all_mock_audits_passed;
};

struct dijun_vpu_oss_heif_enc_req {
    uint32_t                    width;
    uint32_t                    height;
    uint32_t                    qp;
    uint32_t                    pix_fmt;     /* NV12, NV21, P010, or P010_VU */
    enum dijun_vpu_oss_hdr_mode hdr_mode;
    uint32_t                    tile_cols;
    uint32_t                    tile_rows;
    uint16_t                    rotation_ccw_deg;
    bool                        enable_imir;
    uint8_t                     mirror_axis;
    bool                        mock_mode;
};

struct dijun_vpu_oss_heif_enc_meta {
    uint32_t tiles_encoded;
    uint32_t tile_cols;
    uint32_t tile_rows;
    uint32_t tile_width;
    uint32_t tile_height;
    size_t   hvcc_bytes;
    size_t   mdat_bytes;
    size_t   heif_bytes;
    bool     all_mock_audits_passed;
};

typedef struct dijun_vpu_oss_ctx         dijun_vpu_oss_ctx_t;
typedef struct dijun_vpu_oss_enc_session dijun_vpu_oss_enc_session_t;
typedef struct dijun_vpu_oss_dec_session dijun_vpu_oss_dec_session_t;

/* ---- Config & Naming Helpers ---- */
const char *dijun_vpu_enc_sel_name(enum dijun_vpu_enc_engine_sel sel);
const char *dijun_vpu_dec_sel_name(enum dijun_vpu_dec_engine_sel sel);
const char *dijun_vpu_still_sel_name(enum dijun_vpu_still_engine_sel sel);
const char *dijun_vpu_rc_mode_name(enum dijun_vpu_oss_rc_mode mode);

struct dijun_vpu_engine_config dijun_vpu_engine_config_default(void);
int dijun_vpu_engine_config_parse_buffer(const char *buf, size_t len,
                                         struct dijun_vpu_engine_config *out_cfg);
int dijun_vpu_engine_config_load_file(const char *path,
                                      struct dijun_vpu_engine_config *out_cfg);
int dijun_vpu_engine_config_resolve(const char *opt_override_file,
                                    struct dijun_vpu_engine_config *out_cfg);

/* Pure route selectors (no I/O, no locking). */
enum dijun_vpu_route_decision dijun_vpu_oss_select_enc_route(
    const struct dijun_vpu_engine_config *cfg);
enum dijun_vpu_route_decision dijun_vpu_oss_select_dec_route(
    const struct dijun_vpu_engine_config *cfg,
    uint32_t codec_type);
enum dijun_vpu_route_decision dijun_vpu_oss_select_still_route(
    const struct dijun_vpu_engine_config *cfg);
int dijun_vpu_oss_enc_negotiate_caps(const struct dijun_vpu_engine_config *cfg,
                                     uint32_t codec_type,
                                     uint32_t width, uint32_t height,
                                     uint32_t fps, uint32_t bitrate_bps,
                                     uint8_t dyn_hdr_profile,
                                     enum dijun_vpu_route_decision *out_route,
                                     char *out_reason, size_t reason_cap);

/* ---- Context Lifecycle, Dynamic Loading & Telemetry ---- */
int  dijun_vpu_oss_ctx_create(const struct dijun_vpu_engine_config *opt_cfg,
                              dijun_vpu_oss_ctx_t **out_ctx);
void dijun_vpu_oss_ctx_destroy(dijun_vpu_oss_ctx_t *ctx);

int  dijun_vpu_oss_ctx_set_config(dijun_vpu_oss_ctx_t *ctx,
                                  const struct dijun_vpu_engine_config *cfg);
int  dijun_vpu_oss_ctx_get_config(dijun_vpu_oss_ctx_t *ctx,
                                  struct dijun_vpu_engine_config *out_cfg);
int  dijun_vpu_oss_ctx_reload_file(dijun_vpu_oss_ctx_t *ctx, const char *path);

int  dijun_vpu_oss_ctx_ensure_loaded(dijun_vpu_oss_ctx_t *ctx);
bool dijun_vpu_oss_ctx_is_loaded(dijun_vpu_oss_ctx_t *ctx);
void dijun_vpu_oss_ctx_record_fallback(dijun_vpu_oss_ctx_t *ctx, const char *reason);
void dijun_vpu_oss_ctx_record_reject(dijun_vpu_oss_ctx_t *ctx, const char *reason);

int  dijun_vpu_oss_ctx_get_telemetry(dijun_vpu_oss_ctx_t *ctx,
                                     struct dijun_vpu_oss_telemetry *out_tel);
int  dijun_vpu_oss_format_status(const struct dijun_vpu_oss_telemetry *tel,
                                 char *out_buf, size_t out_cap, size_t *opt_len);
int  dijun_vpu_oss_write_status_file(dijun_vpu_oss_ctx_t *ctx, const char *opt_path);
void dijun_vpu_oss_ctx_maybe_write_status(dijun_vpu_oss_ctx_t *ctx, bool force);

/* Process-global singleton helper used by Layer C VDI / still-image entrypoints. */
dijun_vpu_oss_ctx_t *dijun_vpu_oss_global_ctx(void);
void dijun_vpu_oss_global_set_conf_override(const char *path);
int  dijun_vpu_oss_global_reload(void);

/* ---- Encoder Adapter (DIJUN_VPU_ENC_ENGINE=oss) ---- */
int  dijun_vpu_oss_enc_open(dijun_vpu_oss_ctx_t *ctx,
                            const struct dijun_vpu_oss_enc_cfg *cfg,
                            dijun_vpu_oss_enc_session_t **out_sess);
int  dijun_vpu_oss_enc_encode(dijun_vpu_oss_enc_session_t *sess,
                              const uint8_t *in_data, size_t in_len,
                              uint64_t pts_us, bool force_idr, uint32_t mad_metric,
                              struct dijun_vpu_oss_enc_pkt *out_pkt);
void dijun_vpu_oss_enc_pkt_free(struct dijun_vpu_oss_enc_pkt *pkt);
void dijun_vpu_oss_enc_pkt_free_ctx(dijun_vpu_oss_ctx_t *ctx,
                                    struct dijun_vpu_oss_enc_pkt *pkt);
int  dijun_vpu_oss_enc_force_idr(dijun_vpu_oss_enc_session_t *sess);
int  dijun_vpu_oss_enc_reconfigure_rc(dijun_vpu_oss_enc_session_t *sess,
                                      const struct dijun_vpu_oss_enc_rc_update *upd);
int  dijun_vpu_oss_enc_get_stats(dijun_vpu_oss_enc_session_t *sess,
                                 struct dijun_vpu_oss_enc_stats *out_stats);
int  dijun_vpu_oss_enc_reset(dijun_vpu_oss_enc_session_t *sess);
void dijun_vpu_oss_enc_close(dijun_vpu_oss_enc_session_t *sess);

/* ---- Decoder Adapter (DIJUN_VPU_DEC_ENGINE=oss|oss-h264|oss-hevc) ---- */
int  dijun_vpu_oss_dec_open(dijun_vpu_oss_ctx_t *ctx,
                            const struct dijun_vpu_oss_dec_cfg *cfg,
                            dijun_vpu_oss_dec_session_t **out_sess);
int  dijun_vpu_oss_dec_decode_stream(dijun_vpu_oss_dec_session_t *sess,
                                     const uint8_t *annexb, size_t annexb_len,
                                     dijun_vpu_oss_dec_frame_cb frame_cb,
                                     void *user_ctx,
                                     struct dijun_vpu_oss_dec_result *out_res);
/* Two-phase T6-aligned DRC transition helper enforcing active_refs==0 & clearing stale stride. */
int  dijun_vpu_oss_dec_step_drc(dijun_vpu_oss_dec_session_t *sess,
                                const struct dijun_vpu_oss_dec_geom *new_geom,
                                uint32_t drained_frames,
                                uint32_t remaining_active_refs,
                                bool alloc_succeeded,
                                int alloc_err,
                                bool *out_res_changed);
int  dijun_vpu_oss_dec_get_geom(dijun_vpu_oss_dec_session_t *sess,
                                struct dijun_vpu_oss_dec_geom *out_geom,
                                enum dijun_vpu_oss_drc_phase *opt_phase,
                                uint32_t *opt_drc_switches);
void dijun_vpu_oss_dec_reset(dijun_vpu_oss_dec_session_t *sess);
void dijun_vpu_oss_dec_close(dijun_vpu_oss_dec_session_t *sess);

/* ---- Still-Image Direct-Drive Adapter (DIJUN_VPU_STILL_ENGINE=oss) ---- */
int  dijun_vpu_oss_jpeg_decode(dijun_vpu_oss_ctx_t *ctx,
                               const uint8_t *jpeg_data, size_t jpeg_len,
                               const struct dijun_vpu_oss_jpeg_dec_req *req,
                               uint8_t **out_pix, size_t *out_pix_len,
                               struct dijun_vpu_oss_jpeg_dec_meta *out_meta);
int  dijun_vpu_oss_jpeg_encode(dijun_vpu_oss_ctx_t *ctx,
                               const uint8_t *raw_in, size_t raw_in_len,
                               const struct dijun_vpu_oss_jpeg_enc_req *req,
                               uint8_t **out_jpeg, size_t *out_jpeg_len,
                               struct dijun_vpu_oss_jpeg_enc_meta *out_meta);
int  dijun_vpu_oss_heif_decode(dijun_vpu_oss_ctx_t *ctx,
                               const uint8_t *heif_data, size_t heif_len,
                               const struct dijun_vpu_oss_heif_dec_req *req,
                               uint8_t **out_pix, size_t *out_pix_len,
                               struct dijun_vpu_oss_heif_dec_meta *out_meta);
int  dijun_vpu_oss_heif_encode(dijun_vpu_oss_ctx_t *ctx,
                               const uint8_t *raw_in, size_t raw_in_len,
                               const struct dijun_vpu_oss_heif_enc_req *req,
                               uint8_t **out_heif, size_t *out_heif_len,
                               struct dijun_vpu_oss_heif_enc_meta *out_meta);
void dijun_vpu_oss_buffer_free(void *ptr);

/* Predicate distinguishing controlled fallback errors from strict Fail-Closed errors. */
bool dijun_vpu_oss_is_fallback_eligible(int err);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_VPU_OSS_BRIDGE_H */
