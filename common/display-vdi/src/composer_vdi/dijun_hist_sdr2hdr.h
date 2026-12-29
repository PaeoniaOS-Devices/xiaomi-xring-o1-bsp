/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_hist_sdr2hdr.h - Independent 100ms DPU hardware histogram driven 4x385 LUT
 * open-source SDR2HDR & Adaptive HDR (12-state Lux/Backlight) engine.
 *
 * Aligned with SPEC-02 §3.1 / §3.2 & xring_dpu_color.h:
 *   - 100ms hardware histogram cadence (256-bin uint32_t -> uint64_t overflow-safe analysis)
 *   - 4 contrast-bin presets x 385 uint32_t (257 IGC 16-bit [0..65535] + 128 contrast gain)
 *     = 6160 bytes total (0x1810)
 *   - Anti-flicker temporal step transitions: 2->0 (50 steps), 0->2 (30 steps), other (20 steps)
 *   - Adaptive HDR 12-state Lux + Backlight hysteresis (lux<=49 / lux>=1801, <120 nit bypass)
 *   - Pure integer math (zero libm), thread-safe, reversible switch (default OFF).
 */
#ifndef DIJUN_HIST_SDR2HDR_H
#define DIJUN_HIST_SDR2HDR_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#include "uapi/dijun_drm_uapi.h"

#ifdef __cplusplus
extern "C" {
#define DIJUN_HIST_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define DIJUN_HIST_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

#define DIJUN_HIST_SAMPLE_INTERVAL_MS  100u
#define DIJUN_HIST_BIN_COUNT           256u
#define DIJUN_SDR2HDR_PRESET_COUNT     4u
#define DIJUN_SDR2HDR_IGC_LEN          257u
#define DIJUN_SDR2HDR_GAIN_LEN         128u
#define DIJUN_SDR2HDR_LUT_STRIDE       385u /* 257 IGC + 128 contrast gain */
#define DIJUN_SDR2HDR_TOTAL_ENTRIES    (DIJUN_SDR2HDR_PRESET_COUNT * DIJUN_SDR2HDR_LUT_STRIDE)

#define DIJUN_SDR2HDR_STEPS_2_TO_0     50u
#define DIJUN_SDR2HDR_STEPS_0_TO_2     30u
#define DIJUN_SDR2HDR_STEPS_DEFAULT    20u

/* Adaptive HDR SPEC-02 §3.2 & o2s XML thresholds */
#define DIJUN_ADAPTIVE_HDR_MIN_NITS         120u
#define DIJUN_ADAPTIVE_HDR_LUX_HYST_LO      49u
#define DIJUN_ADAPTIVE_HDR_LUX_HYST_HI      1801u
#define DIJUN_ADAPTIVE_HDR_O2S_DEBOUNCE_MS  2000u
#define DIJUN_ADAPTIVE_HDR_O2S_BL_LO_DBV    640u
#define DIJUN_ADAPTIVE_HDR_O2S_BL_HI_DBV    6920u
#define DIJUN_ADAPTIVE_HDR_TYPE_NONE        0u
#define DIJUN_ADAPTIVE_HDR_TYPE_HDR10_HLG   1u
#define DIJUN_ADAPTIVE_HDR_TYPE_DYN_HDR        2u

DIJUN_HIST_STATIC_ASSERT(DIJUN_SDR2HDR_TOTAL_ENTRIES == 1540u, "4x385 must equal 1540 entries");
DIJUN_HIST_STATIC_ASSERT(DIJUN_SDR2HDR_TOTAL_ENTRIES * sizeof(uint32_t) == 6160u,
	"4x385 LUT table must be exact 6160B (0x1810)");

struct dijun_hist_metrics {
	uint64_t total_pixels;
	uint32_t mean_luma_permille;    /* 0..1000 */
	uint32_t peak_p99_permille;     /* 0..1000 */
	uint32_t contrast_span_permille;/* p95 - p05 in 0..1000 */
	uint32_t dark_ratio_permille;   /* bins [0..31] ratio 0..1000 */
	uint32_t bright_ratio_permille; /* bins [224..255] ratio 0..1000 */
	uint8_t  contrast_bin;          /* 0..3 */
	uint8_t  degenerate;            /* 1 if total_pixels == 0 or uniform */
	uint8_t  o2s_contrast_bin;      /* 0..3 from o2s computeVsdr2hdrHistogram */
	uint8_t  pad0;
	uint64_t o2s_valid_pixels;      /* excl. {0, 253, 254, 255} */
	uint32_t o2s_w_luma;            /* weighted mean over [1..252] */
	uint32_t o2s_h1p5_permille;     /* sum(1..15) / valid * 1000 */
	uint32_t o2s_h1_permille;       /* sum(1..25) / valid * 1000 */
	uint32_t o2s_h2_permille;       /* sum(26..50) / valid * 1000 */
};

struct dijun_adaptive_hdr_cfg {
	uint32_t hdr_lux_levels[3]; /* o2s default: {0, 2, 2000} */
	uint32_t bl_threshold_nits; /* legacy nit-mode high threshold, e.g. 400 */
	uint32_t bl_level0_nits;    /* legacy nit-mode split, e.g. 220 */
	uint8_t  v2_enable;         /* 1 = enable backlight sub-bands */
	uint8_t  use_o2s_dbv;       /* 1 = o2s DBV scale bl_levels[2] */
	uint8_t  pad[2];
	uint32_t bl_levels[2];      /* o2s DBV scale default: {640, 6920} */
	uint32_t debounce_ms;       /* o2s 2000ms debounce when switching active LUT */
};

struct dijun_hist_sdr2hdr_ctx {
	pthread_mutex_t mu;
	int      initialized;
	int      enabled;          /* Reversible switch: 0 = default OFF */
	int      adaptive_hdr_en;  /* Reversible switch: 0 = default OFF */
	uint32_t sample_interval_ms;
	uint64_t last_sample_ms;
	uint32_t presets[DIJUN_SDR2HDR_PRESET_COUNT][DIJUN_SDR2HDR_LUT_STRIDE];
	uint32_t cur_lut[DIJUN_SDR2HDR_LUT_STRIDE];
	uint32_t start_lut[DIJUN_SDR2HDR_LUT_STRIDE];
	uint32_t target_lut[DIJUN_SDR2HDR_LUT_STRIDE];
	uint8_t  cur_bin;
	uint8_t  target_bin;
	uint16_t transition_step;
	uint16_t transition_total;
	uint8_t  has_sample;       /* Independent first-sample flag (fixes now_ms == 0 throttle) */
	uint8_t  pad0;
	uint32_t samples_processed;
	uint32_t bin_transitions;
	uint32_t rate_limited_skips;
	struct dijun_hist_metrics last_metrics;
	/* Adaptive HDR state */
	struct dijun_adaptive_hdr_cfg ahdr_cfg;
	uint32_t ahdr_last_lux;
	uint32_t ahdr_last_bl_nits;
	uint8_t  ahdr_hdr_type;
	int8_t   ahdr_lut_id; /* -1 = inactive, or 2..11 */
	uint8_t  o2s_hist_mode;      /* 1 = o2s computeVsdr2hdrHistogram + 2-frame debounce */
	uint8_t  debounce_cand_bin;
	uint8_t  debounce_streak;
	int8_t   ahdr_pending_lut_id;
	uint8_t  ahdr_pad[2];
	uint64_t ahdr_pending_since_ms;
};

/* Pure offline helpers */
void dijun_sdr2hdr_build_default_presets(
	uint32_t out_presets[DIJUN_SDR2HDR_PRESET_COUNT][DIJUN_SDR2HDR_LUT_STRIDE]);
uint16_t dijun_sdr2hdr_transition_steps(uint8_t from_bin, uint8_t to_bin);
int dijun_hist_analyze_256(const uint32_t bins[DIJUN_HIST_BIN_COUNT],
	uint8_t prev_bin, struct dijun_hist_metrics *out_metrics);
int dijun_hist_analyze_256_o2s(const uint32_t bins[DIJUN_HIST_BIN_COUNT],
	uint8_t prev_bin, struct dijun_hist_metrics *out_metrics);
void dijun_hist_sdr2hdr_set_o2s_mode(struct dijun_hist_sdr2hdr_ctx *ctx, int enable);
int dijun_hist_sdr2hdr_ingest_o2s(struct dijun_hist_sdr2hdr_ctx *ctx,
	const uint32_t bins[DIJUN_HIST_BIN_COUNT],
	uint64_t now_ms, int force,
	struct dijun_hist_metrics *out_metrics);
int dijun_sdr2hdr_lut_to_gamma_cfg(const uint32_t lut_385[DIJUN_SDR2HDR_LUT_STRIDE],
	struct dijun_dpu_gamma_cfg *out_gamma);

/* Lifecycle & thread-safe control */
int  dijun_hist_sdr2hdr_init(struct dijun_hist_sdr2hdr_ctx *ctx);
void dijun_hist_sdr2hdr_fini(struct dijun_hist_sdr2hdr_ctx *ctx);
void dijun_hist_sdr2hdr_set_enabled(struct dijun_hist_sdr2hdr_ctx *ctx, int enable);
int  dijun_hist_sdr2hdr_is_enabled(const struct dijun_hist_sdr2hdr_ctx *ctx);

/* Feed 256-bin hardware histogram at now_ms (enforces 100ms cadence unless force=1).
 * Returns 1 if target bin changed or active transition updated, 0 if skipped/disabled, <0 on error. */
int dijun_hist_sdr2hdr_ingest(struct dijun_hist_sdr2hdr_ctx *ctx,
	const uint32_t bins[DIJUN_HIST_BIN_COUNT],
	uint64_t now_ms, int force,
	struct dijun_hist_metrics *out_metrics);

/* Advance temporal anti-flicker interpolation by 1 step and emit DPU gamma LUT.
 * Returns 1 if curve changed, 0 if steady/disabled, <0 on error. */
int dijun_hist_sdr2hdr_step(struct dijun_hist_sdr2hdr_ctx *ctx,
	struct dijun_dpu_gamma_cfg *out_gamma,
	uint32_t out_lut_385[DIJUN_SDR2HDR_LUT_STRIDE]);

/* Adaptive HDR 12-state Lux + Backlight LUT ID selector (SPEC-02 §3.2) */
void dijun_adaptive_hdr_set_config(struct dijun_hist_sdr2hdr_ctx *ctx,
	const struct dijun_adaptive_hdr_cfg *cfg, int enable);
int  dijun_hist_sdr2hdr_is_adaptive_hdr_enabled(const struct dijun_hist_sdr2hdr_ctx *ctx);
int  dijun_adaptive_hdr_is_o2s_dbv_mode(struct dijun_hist_sdr2hdr_ctx *ctx);
int dijun_adaptive_hdr_select_lut(struct dijun_hist_sdr2hdr_ctx *ctx,
	uint8_t hdr_type, uint32_t ambient_lux, uint32_t bl_nits, int *out_lut_id);

/* Wave H2 B-6 PrePQ AdaptiveHDR selector with mandatory Widevine L1 DRM gate (-EACCES). */
int dijun_b6_select_prepq_hdr_lut_timed(
	struct dijun_hist_sdr2hdr_ctx *ctx,
	uint8_t  is_protected_drm,
	uint8_t  hdr_type,
	uint32_t ambient_lux,
	uint32_t panel_dbv,
	uint64_t now_ms,
	int      force_no_debounce,
	int     *out_prepq_lut_id);
int dijun_b6_select_prepq_hdr_lut(
	struct dijun_hist_sdr2hdr_ctx *ctx,
	uint8_t  is_protected_drm,
	uint8_t  hdr_type,
	uint32_t ambient_lux,
	uint32_t panel_dbv,
	int     *out_prepq_lut_id);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_HIST_SDR2HDR_H */
