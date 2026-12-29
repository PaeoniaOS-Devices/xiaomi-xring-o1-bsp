/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_cb1_bridge.h - Read-only CB1 2.4 (CMv4.0 L8/L9/L10 + Look-ahead DTM)
 * bridge for composer_vdi & dyn_hdr_sidecar_bridge.
 *
 * Strictly zero edits to bsp/cb1-dyn_hdr/ and zero extra DT_NEEDED on composer_vdi:
 *   - Reversible switch (enabled=0 by default) preserving existing b000042 color path.
 *   - Optional runtime dlopen("libdijun_cb1_dyn_hdr.so") verified against CB1 2.4 public ABI.
 *   - Pure integer/float CMv4.0 L8/L9/L10 + 2-frame Look-ahead DTM fallback (zero libm)
 *     fed directly by 100ms DPU hardware histogram metrics when dynamic lib is absent.
 */
#ifndef DIJUN_CB1_BRIDGE_H
#define DIJUN_CB1_BRIDGE_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dijun_dyn_hdr_3dlut.h"
#include "dijun_hist_sdr2hdr.h"

#ifdef __cplusplus
extern "C" {
#define DIJUN_CB1B_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define DIJUN_CB1B_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

#define DIJUN_CB1_DEFAULT_LIB_PATH    "/vendor/lib64/libdijun_cb1_dyn_hdr.so"
#define DIJUN_CB1_EXPECTED_ENGINE_STR "CB1 2.4"
#define DIJUN_CB1_DTM_LOOKAHEAD_MAX   2u
#define DIJUN_CB1_DYNAMIC_BINS_ABI    192u

/* Binary-exact ABI mirrors of CB1 2.4 public types (matching bsp/cb1-dyn_hdr/src/dijun_cb1_dyn_hdr.h
 * exact C struct/enum tags for Clang UBSan -fsanitize=function and CFI icall compatibility). */
#ifndef DIJUN_CB1_DYN_HDR_H
enum dijun_cb1_dtm_mode {
	DIJUN_CB1_DTM_OFF                    = 0,
	DIJUN_CB1_DTM_LIBPLACEBO_COMPRESSION = 1,
	DIJUN_CB1_DTM_CB1_COMPRESSION        = 2,
	DIJUN_CB1_DTM_ST2094_10_FIXED        = 3,
	DIJUN_CB1_DTM_ADAPTIVE_HDR           = 4,
};

struct dijun_cb1_dtm_cfg {
	enum dijun_cb1_dtm_mode mode;
	float    target_peak_nits;
	float    black_nits;
	float    threshold_nits;
	float    strength;
	float    fallback_peak_nits;
	float    adaptation_speed;
	uint8_t  lookahead_frames;
	bool     limit_highlights;
};

struct dijun_cb1_dtm_frame_stats {
	uint32_t bins[DIJUN_CB1_DYNAMIC_BINS_ABI];
	float    measured_peak_nits;
	float    measured_avg_nits;
	int64_t  pts_us;
	uint64_t picture_id;
	bool     visible_crop_applied;
};

struct dijun_cb1_dtm_decision {
	float   effective_peak_nits;
	float   effective_avg_nits;
	bool    used_lookahead;
	bool    reused_history;
	uint8_t lookahead_depth;
};

struct dijun_cb1_dtm_ctx;
#endif

/* CMv4.0 L8 / L9 / L10 extended metadata input for composer_vdi 3DLUT generation */
struct dijun_cb1_cmv4_ext_meta {
	uint8_t  has_l8;
	uint8_t  has_l9;
	uint8_t  has_l10;
	uint8_t  l9_primary_index;      /* 0=P3-D65, 1=BT.2020, 2=BT.709 */
	uint8_t  l10_target_index;      /* Target display preset index */
	uint8_t  enable_l8_mid_clip;    /* 1 = apply L8 mid contrast & highlight clip */
	uint8_t  disable_l2_trims;      /* R2.2.1: exclude L2 when authored L8 trims active */
	uint8_t  pad0;
	int16_t  l8_trim_slope;         /* -2048..2047 */
	int16_t  l8_trim_offset;        /* -2048..2047 */
	int16_t  l8_trim_power;         /* -2048..2047 */
	int16_t  l8_trim_chroma_weight; /* -2048..2047 */
	int16_t  l8_trim_sat_gain;      /* -2048..2047 */
	int16_t  l8_mid_contrast;       /* -2048..2047 */
	int16_t  l8_clip_highlight;     /* -2048..2047 */
	uint16_t l10_min_pq;            /* 0..4095 */
	uint16_t l10_max_pq;            /* 0..4095 */
	uint16_t pad1;
};

struct dijun_cb1_lookahead_slot {
	uint64_t picture_id;
	int64_t  pts_us;
	float    peak_nits;
	float    avg_nits;
	uint8_t  valid;
	uint8_t  pad[3];
};

struct dijun_cb1_bridge_report {
	uint8_t  cb1_24_active;
	uint8_t  used_dlopen_lib;
	uint8_t  l8_applied;
	uint8_t  l9_applied;
	uint8_t  l10_applied;
	uint8_t  lookahead_dtm_used;
	uint8_t  lookahead_depth;
	uint8_t  pad0;
	float    effective_peak_nits;
	float    effective_avg_nits;
	uint64_t lut_hash;
};

/* Resolved runtime function pointers from libdijun_cb1_dyn_hdr.so (all optional) */
typedef const char *(*dijun_cb1_fn_engine_str_t)(void);
typedef struct dijun_cb1_dtm_ctx *(*dijun_cb1_fn_dtm_create_t)(
	const struct dijun_cb1_dtm_cfg *cfg);
typedef void  (*dijun_cb1_fn_dtm_destroy_t)(struct dijun_cb1_dtm_ctx *dtm_ctx);
typedef void  (*dijun_cb1_fn_dtm_reset_t)(struct dijun_cb1_dtm_ctx *dtm_ctx);
typedef bool  (*dijun_cb1_fn_dtm_push_t)(struct dijun_cb1_dtm_ctx *dtm_ctx,
	const struct dijun_cb1_dtm_frame_stats *stats);
typedef bool  (*dijun_cb1_fn_dtm_resolve_t)(struct dijun_cb1_dtm_ctx *dtm_ctx,
	uint64_t picture_id, int64_t pts_us,
	const struct dijun_cb1_dtm_frame_stats *fallback_stats,
	struct dijun_cb1_dtm_decision *out_dec);
typedef float (*dijun_cb1_fn_dtm_sample_t)(const struct dijun_cb1_dtm_ctx *dtm_ctx, float nits,
	const struct dijun_cb1_dtm_decision *dec);

struct dijun_cb1_bridge_ctx {
	pthread_mutex_t mu;
	int      initialized;
	int      enabled;        /* Reversible switch: 0 = default OFF */
	int      dlopen_attempted;
	int      dlopen_verified_cb1_24;
	void    *dl_handle;
	struct dijun_cb1_dtm_ctx *dtm_handle;
	char     lib_path_override[256];
	char     engine_tag[32];
	dijun_cb1_fn_engine_str_t  fn_engine_str;
	dijun_cb1_fn_dtm_create_t  fn_dtm_create;
	dijun_cb1_fn_dtm_destroy_t fn_dtm_destroy;
	dijun_cb1_fn_dtm_reset_t   fn_dtm_reset;
	dijun_cb1_fn_dtm_push_t    fn_dtm_push;
	dijun_cb1_fn_dtm_resolve_t fn_dtm_resolve;
	dijun_cb1_fn_dtm_sample_t  fn_dtm_sample;
	float    target_peak_nits;
	float    dtm_cfg_target_peak_nits;
	float    fallback_peak_nits;
	float    smooth_peak_nits;
	float    smooth_avg_nits;
	uint8_t  smooth_init;
	uint8_t  lookahead_head;
	uint8_t  lookahead_count;
	uint8_t  pad0;
	struct dijun_cb1_lookahead_slot lookahead_ring[4];
	uint32_t builds_cb1_24;
	uint32_t builds_fallback;
	uint32_t dtm_frames_pushed;
};

int  dijun_cb1_bridge_init(struct dijun_cb1_bridge_ctx *ctx);
void dijun_cb1_bridge_fini(struct dijun_cb1_bridge_ctx *ctx);
void dijun_cb1_bridge_set_enabled(struct dijun_cb1_bridge_ctx *ctx, int enable);
int  dijun_cb1_bridge_is_enabled(const struct dijun_cb1_bridge_ctx *ctx);
void dijun_cb1_bridge_set_lib_path(struct dijun_cb1_bridge_ctx *ctx, const char *path);
int  dijun_cb1_bridge_probe_runtime(struct dijun_cb1_bridge_ctx *ctx);

/* Feed 100ms DPU hardware histogram metrics into CB1 2.4 Look-ahead DTM */
int dijun_cb1_bridge_push_hist_stats(struct dijun_cb1_bridge_ctx *ctx,
	const struct dijun_hist_metrics *metrics,
	uint64_t picture_id, int64_t pts_us,
	float content_peak_nits);

/* Build 17x17x17 -> 31,216 B hardware 3DLUT applying CB1 2.4 CMv4.0 L8/L9/L10 + Look-ahead DTM */
int dijun_cb1_bridge_build_hw_lut3d(struct dijun_cb1_bridge_ctx *ctx,
	const struct dijun_dyn_hdr_rpu_meta *rpu,
	const struct dijun_cb1_cmv4_ext_meta *cmv4,
	const struct dijun_dyn_hdr_display_cfg *disp_cfg,
	uint64_t picture_id, int64_t pts_us,
	struct dijun_dpu_lut_3d_cfg *out_hw,
	struct dijun_cb1_bridge_report *out_report);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CB1_BRIDGE_H */
