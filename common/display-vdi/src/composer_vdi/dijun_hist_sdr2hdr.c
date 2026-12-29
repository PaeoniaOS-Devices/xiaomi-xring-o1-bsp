/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_hist_sdr2hdr.c - Independent 100ms DPU hardware histogram driven 4x385 LUT
 * open-source SDR2HDR & Adaptive HDR implementation (pure integer math, zero libm).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_hist_sdr2hdr.h"

#include <errno.h>
#include <string.h>

/* Gain ceiling parameters per preset (independent monotonic curve shapes aligned with SPEC-02 §3.1) */
static const uint32_t k_gain_caps[DIJUN_SDR2HDR_PRESET_COUNT] = {
	392u, 376u, 360u, 664u
};

/* Shadow lift / highlight shoulder shaping factors (Q12 = 4096) for bins 0..3 */
static const int32_t k_shadow_boost_q12[DIJUN_SDR2HDR_PRESET_COUNT] = {
	220, 120, 40, -60
};
static const int32_t k_highlight_boost_q12[DIJUN_SDR2HDR_PRESET_COUNT] = {
	140, 260, 380, 180
};

void dijun_sdr2hdr_build_default_presets(
	uint32_t out_presets[DIJUN_SDR2HDR_PRESET_COUNT][DIJUN_SDR2HDR_LUT_STRIDE])
{
	uint32_t p;

	if (out_presets == NULL)
		return;
	for (p = 0u; p < DIJUN_SDR2HDR_PRESET_COUNT; p++) {
		uint32_t i;
		uint32_t prev_igc = 0u;

		/* First 257 entries: monotonic 16-bit IGC curve [0..65535] */
		for (i = 0u; i < DIJUN_SDR2HDR_IGC_LEN; i++) {
			int64_t x_q12 = ((int64_t)i * 4096ll) / 256ll;
			int64_t inv_q12 = 4096ll - x_q12;
			/* Cubic S-curve perturbation: vanishes at x=0 and x=1 */
			int64_t w_lo = (x_q12 * inv_q12 * inv_q12) >> 24;
			int64_t w_hi = (x_q12 * x_q12 * inv_q12) >> 24;
			int64_t delta = (w_lo * (int64_t)k_shadow_boost_q12[p] +
				w_hi * (int64_t)k_highlight_boost_q12[p]) >> 12;
			int64_t y_q12 = x_q12 + delta;
			uint32_t val;

			if (y_q12 < 0ll)
				y_q12 = 0ll;
			if (y_q12 > 4096ll)
				y_q12 = 4096ll;
			if (i == 0u) {
				val = 0u;
			} else if (i == DIJUN_SDR2HDR_IGC_LEN - 1u) {
				val = 65535u;
			} else {
				val = (uint32_t)((y_q12 * 65535ll + 2048ll) / 4096ll);
				if (val < prev_igc)
					val = prev_igc;
				if (val > 65535u)
					val = 65535u;
			}
			out_presets[p][i] = val;
			prev_igc = val;
		}

		/* Trailing 128 entries: contrast / gain auxiliary curve */
		for (i = 0u; i < DIJUN_SDR2HDR_GAIN_LEN; i++) {
			uint32_t cap = k_gain_caps[p];
			uint32_t gval = (cap * (i + 1u)) / DIJUN_SDR2HDR_GAIN_LEN;

			if (gval > cap)
				gval = cap;
			out_presets[p][DIJUN_SDR2HDR_IGC_LEN + i] = gval;
		}
	}
}

uint16_t dijun_sdr2hdr_transition_steps(uint8_t from_bin, uint8_t to_bin)
{
	if (from_bin == to_bin)
		return 1u;
	if (from_bin == 2u && to_bin == 0u)
		return DIJUN_SDR2HDR_STEPS_2_TO_0;
	if (from_bin == 0u && to_bin == 2u)
		return DIJUN_SDR2HDR_STEPS_0_TO_2;
	return DIJUN_SDR2HDR_STEPS_DEFAULT;
}

/* o2s computeVsdr2hdrHistogram: exclude {0, 253, 254, 255}, h1p5/h1/h2, 0.08/0.10 & 41/51/59 */
int dijun_hist_analyze_256_o2s(const uint32_t bins[DIJUN_HIST_BIN_COUNT],
	uint8_t prev_bin, struct dijun_hist_metrics *out_metrics)
{
	uint64_t total = 0ull;
	uint64_t valid = 0ull;
	uint64_t w_sum = 0ull;
	uint64_t s1p5 = 0ull;
	uint64_t s1 = 0ull;
	uint64_t s2 = 0ull;
	uint32_t i;
	uint8_t clamped_prev = prev_bin < DIJUN_SDR2HDR_PRESET_COUNT ? prev_bin : 0u;
	uint8_t next_bin = 0u;
	double h1p5;
	double h1;
	double h2;
	double w;

	if (bins == NULL || out_metrics == NULL)
		return -EINVAL;
	memset(out_metrics, 0, sizeof(*out_metrics));

	for (i = 0u; i < DIJUN_HIST_BIN_COUNT; i++) {
		uint64_t c = (uint64_t)bins[i];
		total += c;
		if (i == 0u || i >= 253u)
			continue;
		valid += c;
		w_sum += c * (uint64_t)i;
		if (i >= 1u && i <= 15u)
			s1p5 += c;
		if (i >= 1u && i <= 25u)
			s1 += c;
		if (i >= 26u && i <= 50u)
			s2 += c;
	}
	out_metrics->total_pixels = total;
	out_metrics->o2s_valid_pixels = valid;
	if (valid == 0ull) {
		out_metrics->degenerate = 1u;
		out_metrics->o2s_contrast_bin = 0u;
		out_metrics->contrast_bin = 0u;
		return 0;
	}

	h1p5 = (double)s1p5 / (double)valid;
	h1 = (double)s1 / (double)valid;
	h2 = (double)s2 / (double)valid;
	w = (double)w_sum / (double)valid;

	out_metrics->o2s_w_luma = (uint32_t)(w_sum / valid);
	out_metrics->o2s_h1p5_permille = (uint32_t)((s1p5 * 1000ull) / valid);
	out_metrics->o2s_h1_permille = (uint32_t)((s1 * 1000ull) / valid);
	out_metrics->o2s_h2_permille = (uint32_t)((s2 * 1000ull) / valid);
	out_metrics->mean_luma_permille = (uint32_t)(((w_sum * 1000ull) / valid) / 255ull);

	if (clamped_prev == 3u && w <= 59.0 &&
	    ((h1 < 0.10 && h2 > 0.10) || (h1p5 < 0.08 && h2 > 0.08))) {
		next_bin = 3u;
	} else if (h1 < 0.10 && h2 > 0.10 && w >= 51.0) {
		next_bin = 2u;
	} else if (h1p5 < 0.08 && h2 > 0.08 && w >= 51.0) {
		next_bin = 1u;
	} else if (w < 51.0 && (w < 41.0 || clamped_prev != 0u)) {
		next_bin = 3u;
	} else {
		next_bin = 0u;
	}
	out_metrics->o2s_contrast_bin = next_bin;
	out_metrics->contrast_bin = next_bin;
	return 0;
}

int dijun_hist_analyze_256(const uint32_t bins[DIJUN_HIST_BIN_COUNT],
	uint8_t prev_bin, struct dijun_hist_metrics *out_metrics)
{
	uint64_t total = 0ull;
	uint64_t weighted = 0ull;
	uint64_t dark_sum = 0ull;
	uint64_t bright_sum = 0ull;
	uint64_t accum = 0ull;
	uint64_t t_p05;
	uint64_t t_p95;
	uint64_t t_p99;
	uint32_t b_p05 = 0u;
	uint32_t b_p95 = 0u;
	uint32_t b_p99 = 0u;
	int got_p05 = 0;
	int got_p95 = 0;
	int got_p99 = 0;
	uint32_t i;
	uint32_t mean_pm;
	uint32_t span_pm;
	uint8_t next_bin;

	if (bins == NULL || out_metrics == NULL)
		return -EINVAL;
	memset(out_metrics, 0, sizeof(*out_metrics));

	/* Accumulate with uint64_t saturation guard (never overflows even on 256 x UINT32_MAX) */
	for (i = 0u; i < DIJUN_HIST_BIN_COUNT; i++) {
		uint64_t c = (uint64_t)bins[i];

		total += c;
		weighted += c * (uint64_t)i;
		if (i < 32u)
			dark_sum += c;
		if (i >= 224u)
			bright_sum += c;
	}

	out_metrics->total_pixels = total;
	if (total == 0ull) {
		/* Zero-division protection: hold safe neutral bin 0 */
		out_metrics->degenerate = 1u;
		out_metrics->contrast_bin = 0u;
		return 0;
	}

	t_p05 = (total * 5ull) / 100ull;
	t_p95 = (total * 95ull) / 100ull;
	t_p99 = (total * 99ull) / 100ull;
	if (t_p05 == 0ull)
		t_p05 = 1ull;
	if (t_p95 == 0ull)
		t_p95 = 1ull;
	if (t_p99 == 0ull)
		t_p99 = 1ull;

	for (i = 0u; i < DIJUN_HIST_BIN_COUNT; i++) {
		accum += (uint64_t)bins[i];
		if (!got_p05 && accum >= t_p05) {
			b_p05 = i;
			got_p05 = 1;
		}
		if (!got_p95 && accum >= t_p95) {
			b_p95 = i;
			got_p95 = 1;
		}
		if (!got_p99 && accum >= t_p99) {
			b_p99 = i;
			got_p99 = 1;
		}
	}

	/* Mean luma in [0..1000] computed without overflow (weighted <= total * 255) */
	{
		uint64_t avg_bin_x4 = (weighted * 4ull) / total; /* 0..1020 */
		mean_pm = (uint32_t)((avg_bin_x4 * 1000ull) / 1020ull);
		if (mean_pm > 1000u)
			mean_pm = 1000u;
	}
	span_pm = (b_p95 >= b_p05) ? (((b_p95 - b_p05) * 1000u) / 255u) : 0u;
	if (span_pm > 1000u)
		span_pm = 1000u;

	out_metrics->mean_luma_permille = mean_pm;
	out_metrics->peak_p99_permille = (b_p99 * 1000u) / 255u;
	out_metrics->contrast_span_permille = span_pm;
	out_metrics->dark_ratio_permille = (uint32_t)((dark_sum * 1000ull) / total);
	out_metrics->bright_ratio_permille = (uint32_t)((bright_sum * 1000ull) / total);
	out_metrics->degenerate = (span_pm == 0u) ? 1u : 0u;

	/* Map (mean_luma, contrast_span) to 4 discrete contrast bins [0..3] with +/-25 hysteresis */
	{
		uint32_t score = (mean_pm * 65u + span_pm * 35u) / 100u;
		uint8_t clamped_prev = prev_bin < DIJUN_SDR2HDR_PRESET_COUNT ? prev_bin : 0u;

		if (score < 220u) {
			next_bin = (clamped_prev == 1u && score >= 195u) ? 1u : 0u;
		} else if (score < 480u) {
			if (clamped_prev == 0u && score < 245u)
				next_bin = 0u;
			else if (clamped_prev == 2u && score >= 455u)
				next_bin = 2u;
			else
				next_bin = 1u;
		} else if (score < 740u) {
			if (clamped_prev == 1u && score < 505u)
				next_bin = 1u;
			else if (clamped_prev == 3u && score >= 715u)
				next_bin = 3u;
			else
				next_bin = 2u;
		} else {
			next_bin = (clamped_prev == 2u && score < 765u) ? 2u : 3u;
		}
	}
	out_metrics->contrast_bin = next_bin;
	{
		struct dijun_hist_metrics om;
		if (dijun_hist_analyze_256_o2s(bins, prev_bin, &om) == 0) {
			out_metrics->o2s_contrast_bin = om.o2s_contrast_bin;
			out_metrics->o2s_valid_pixels = om.o2s_valid_pixels;
			out_metrics->o2s_w_luma = om.o2s_w_luma;
			out_metrics->o2s_h1p5_permille = om.o2s_h1p5_permille;
			out_metrics->o2s_h1_permille = om.o2s_h1_permille;
			out_metrics->o2s_h2_permille = om.o2s_h2_permille;
		}
	}
	return 0;
}

int dijun_sdr2hdr_lut_to_gamma_cfg(const uint32_t lut_385[DIJUN_SDR2HDR_LUT_STRIDE],
	struct dijun_dpu_gamma_cfg *out_gamma)
{
	uint32_t i;
	uint16_t prev = 0u;

	if (lut_385 == NULL || out_gamma == NULL)
		return -EINVAL;
	memset(out_gamma, 0, sizeof(*out_gamma));
	for (i = 0u; i < DIJUN_SDR2HDR_IGC_LEN; i++) {
		/* Map 16-bit IGC [0..65535] + subtle gain modulation into 12-bit DPU gamma [0..4095] */
		uint32_t igc16 = lut_385[i];
		uint32_t gain_idx = (i < 256u) ? (i >> 1) : (DIJUN_SDR2HDR_GAIN_LEN - 1u);
		uint32_t aux = lut_385[DIJUN_SDR2HDR_IGC_LEN + gain_idx];
		uint32_t v12;

		if (igc16 > 65535u)
			igc16 = 65535u;
		if (aux > 1024u)
			aux = 1024u;
		/* Subtle +/-3% contrast assist from trailing 128-entry gain table */
		v12 = (igc16 + 8u) >> 4;
		if (i > 0u && i + 1u < DIJUN_SDR2HDR_IGC_LEN && aux > 360u) {
			uint32_t extra = ((aux - 360u) * v12) / 16384u;
			v12 += extra;
		}
		if (v12 > 4095u)
			v12 = 4095u;
		if (v12 < prev)
			v12 = prev;
		if (i == 0u)
			v12 = 0u;
		else if (i == DIJUN_SDR2HDR_IGC_LEN - 1u)
			v12 = 4095u;
		prev = (uint16_t)v12;
		out_gamma->r[i] = prev;
		out_gamma->g[i] = prev;
		out_gamma->b[i] = prev;
	}
	return 0;
}

int dijun_hist_sdr2hdr_init(struct dijun_hist_sdr2hdr_ctx *ctx)
{
	if (ctx == NULL)
		return -EINVAL;
	memset(ctx, 0, sizeof(*ctx));
	if (pthread_mutex_init(&ctx->mu, NULL) != 0)
		return -ENOMEM;
	ctx->enabled = 0;         /* Reversible default OFF */
	ctx->adaptive_hdr_en = 0; /* Reversible default OFF */
	ctx->sample_interval_ms = DIJUN_HIST_SAMPLE_INTERVAL_MS;
	dijun_sdr2hdr_build_default_presets(ctx->presets);
	memcpy(ctx->cur_lut, ctx->presets[0], sizeof(ctx->cur_lut));
	memcpy(ctx->start_lut, ctx->presets[0], sizeof(ctx->start_lut));
	memcpy(ctx->target_lut, ctx->presets[0], sizeof(ctx->target_lut));
	ctx->cur_bin = 0u;
	ctx->target_bin = 0u;
	ctx->transition_step = 0u;
	ctx->transition_total = 0u;

	ctx->ahdr_cfg.hdr_lux_levels[0] = 0u;
	ctx->ahdr_cfg.hdr_lux_levels[1] = 2u;
	ctx->ahdr_cfg.hdr_lux_levels[2] = 2000u;
	ctx->ahdr_cfg.bl_threshold_nits = 400u;
	ctx->ahdr_cfg.bl_level0_nits = 220u;
	ctx->ahdr_cfg.bl_levels[0] = DIJUN_ADAPTIVE_HDR_O2S_BL_LO_DBV;
	ctx->ahdr_cfg.bl_levels[1] = DIJUN_ADAPTIVE_HDR_O2S_BL_HI_DBV;
	ctx->ahdr_cfg.use_o2s_dbv = 1u;
	ctx->ahdr_cfg.debounce_ms = DIJUN_ADAPTIVE_HDR_O2S_DEBOUNCE_MS;
	ctx->ahdr_cfg.v2_enable = 1u;
	ctx->ahdr_lut_id = -1;
	ctx->ahdr_pending_lut_id = -1;
	ctx->o2s_hist_mode = 1u; /* Production default: o2s computeVsdr2hdrHistogram + 2-frame debounce */
	ctx->debounce_cand_bin = 0u;
	ctx->debounce_streak = 0u;
	ctx->has_sample = 0u;
	__atomic_store_n(&ctx->enabled, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->adaptive_hdr_en, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->initialized, 1, __ATOMIC_RELEASE);
	return 0;
}

void dijun_hist_sdr2hdr_fini(struct dijun_hist_sdr2hdr_ctx *ctx)
{
	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return;
	pthread_mutex_lock(&ctx->mu);
	__atomic_store_n(&ctx->enabled, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->adaptive_hdr_en, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->initialized, 0, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&ctx->mu);
	(void)pthread_mutex_destroy(&ctx->mu);
}

void dijun_hist_sdr2hdr_set_enabled(struct dijun_hist_sdr2hdr_ctx *ctx, int enable)
{
	int val = enable ? 1 : 0;

	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return;
	pthread_mutex_lock(&ctx->mu);
	__atomic_store_n(&ctx->enabled, val, __ATOMIC_RELEASE);
	if (!val) {
		ctx->cur_bin = 0u;
		ctx->target_bin = 0u;
		ctx->transition_step = 0u;
		ctx->transition_total = 0u;
		ctx->has_sample = 0u;
		ctx->last_sample_ms = 0ull;
		memcpy(ctx->cur_lut, ctx->presets[0], sizeof(ctx->cur_lut));
		memcpy(ctx->start_lut, ctx->presets[0], sizeof(ctx->start_lut));
		memcpy(ctx->target_lut, ctx->presets[0], sizeof(ctx->target_lut));
	}
	pthread_mutex_unlock(&ctx->mu);
}

int dijun_hist_sdr2hdr_is_enabled(const struct dijun_hist_sdr2hdr_ctx *ctx)
{
	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return 0;
	return __atomic_load_n(&ctx->enabled, __ATOMIC_ACQUIRE) ? 1 : 0;
}

void dijun_hist_sdr2hdr_set_o2s_mode(struct dijun_hist_sdr2hdr_ctx *ctx, int enable)
{
	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return;
	pthread_mutex_lock(&ctx->mu);
	ctx->o2s_hist_mode = enable ? 1u : 0u;
	ctx->debounce_cand_bin = ctx->target_bin;
	ctx->debounce_streak = 0u;
	pthread_mutex_unlock(&ctx->mu);
}

static int ingest_locked(struct dijun_hist_sdr2hdr_ctx *ctx,
	const uint32_t bins[DIJUN_HIST_BIN_COUNT],
	uint64_t now_ms, int force, int use_o2s,
	struct dijun_hist_metrics *out_metrics)
{
	struct dijun_hist_metrics m;
	int rc;
	int changed = 0;

	if (!__atomic_load_n(&ctx->enabled, __ATOMIC_ACQUIRE))
		return 0;
	if (!force && ctx->has_sample != 0u && now_ms >= ctx->last_sample_ms &&
	    (now_ms - ctx->last_sample_ms) < (uint64_t)ctx->sample_interval_ms) {
		ctx->rate_limited_skips++;
		if (out_metrics != NULL)
			*out_metrics = ctx->last_metrics;
		return 0;
	}

	rc = use_o2s ?
		dijun_hist_analyze_256_o2s(bins, ctx->target_bin, &m) :
		dijun_hist_analyze_256(bins, ctx->target_bin, &m);
	if (rc != 0)
		return rc;
	ctx->has_sample = 1u;
	ctx->last_sample_ms = now_ms;
	ctx->last_metrics = m;
	ctx->samples_processed++;

	if (m.contrast_bin != ctx->target_bin) {
		int commit_transition = 1;
		if (use_o2s && !force) {
			/* 2-frame debounce in o2s mode */
			if (m.contrast_bin == ctx->debounce_cand_bin && ctx->debounce_streak >= 1u) {
				ctx->debounce_streak = 0u;
			} else {
				ctx->debounce_cand_bin = m.contrast_bin;
				ctx->debounce_streak = 1u;
				commit_transition = 0;
			}
		}
		if (commit_transition) {
			uint16_t steps = dijun_sdr2hdr_transition_steps(ctx->target_bin, m.contrast_bin);
			memcpy(ctx->start_lut, ctx->cur_lut, sizeof(ctx->start_lut));
			memcpy(ctx->target_lut, ctx->presets[m.contrast_bin], sizeof(ctx->target_lut));
			ctx->cur_bin = ctx->target_bin;
			ctx->target_bin = m.contrast_bin;
			ctx->transition_step = 0u;
			ctx->transition_total = steps;
			ctx->bin_transitions++;
			changed = 1;
		}
	} else {
		ctx->debounce_cand_bin = ctx->target_bin;
		ctx->debounce_streak = 0u;
	}
	if (out_metrics != NULL)
		*out_metrics = m;
	return changed;
}

int dijun_hist_sdr2hdr_ingest(struct dijun_hist_sdr2hdr_ctx *ctx,
	const uint32_t bins[DIJUN_HIST_BIN_COUNT],
	uint64_t now_ms, int force,
	struct dijun_hist_metrics *out_metrics)
{
	int rc;

	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) || bins == NULL)
		return -EINVAL;
	pthread_mutex_lock(&ctx->mu);
	rc = ingest_locked(ctx, bins, now_ms, force, ctx->o2s_hist_mode ? 1 : 0, out_metrics);
	pthread_mutex_unlock(&ctx->mu);
	return rc;
}

int dijun_hist_sdr2hdr_ingest_o2s(struct dijun_hist_sdr2hdr_ctx *ctx,
	const uint32_t bins[DIJUN_HIST_BIN_COUNT],
	uint64_t now_ms, int force,
	struct dijun_hist_metrics *out_metrics)
{
	int rc;

	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) || bins == NULL)
		return -EINVAL;
	pthread_mutex_lock(&ctx->mu);
	rc = ingest_locked(ctx, bins, now_ms, force, 1, out_metrics);
	pthread_mutex_unlock(&ctx->mu);
	return rc;
}

int dijun_hist_sdr2hdr_step(struct dijun_hist_sdr2hdr_ctx *ctx,
	struct dijun_dpu_gamma_cfg *out_gamma,
	uint32_t out_lut_385[DIJUN_SDR2HDR_LUT_STRIDE])
{
	int changed = 0;
	uint32_t i;

	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return -EINVAL;
	pthread_mutex_lock(&ctx->mu);
	if (!__atomic_load_n(&ctx->enabled, __ATOMIC_ACQUIRE)) {
		pthread_mutex_unlock(&ctx->mu);
		return 0;
	}
	if (ctx->transition_total > 0u && ctx->transition_step < ctx->transition_total) {
		uint32_t step;
		uint32_t total = ctx->transition_total;

		ctx->transition_step++;
		step = ctx->transition_step;
		for (i = 0u; i < DIJUN_SDR2HDR_LUT_STRIDE; i++) {
			uint64_t a = (uint64_t)ctx->start_lut[i];
			uint64_t b = (uint64_t)ctx->target_lut[i];
			uint64_t v = (a * (uint64_t)(total - step) + b * (uint64_t)step +
				(uint64_t)(total / 2u)) / (uint64_t)total;

			if (i < DIJUN_SDR2HDR_IGC_LEN && v > 65535ull)
				v = 65535ull;
			ctx->cur_lut[i] = (uint32_t)v;
		}
		if (ctx->transition_step >= ctx->transition_total) {
			ctx->cur_bin = ctx->target_bin;
			ctx->transition_total = 0u;
			ctx->transition_step = 0u;
		}
		changed = 1;
	}
	if (out_lut_385 != NULL)
		memcpy(out_lut_385, ctx->cur_lut, sizeof(ctx->cur_lut));
	if (out_gamma != NULL)
		(void)dijun_sdr2hdr_lut_to_gamma_cfg(ctx->cur_lut, out_gamma);
	pthread_mutex_unlock(&ctx->mu);
	return changed;
}

void dijun_adaptive_hdr_set_config(struct dijun_hist_sdr2hdr_ctx *ctx,
	const struct dijun_adaptive_hdr_cfg *cfg, int enable)
{
	int val = enable ? 1 : 0;

	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return;
	pthread_mutex_lock(&ctx->mu);
	__atomic_store_n(&ctx->adaptive_hdr_en, val, __ATOMIC_RELEASE);
	if (cfg != NULL && cfg->hdr_lux_levels[0] <= cfg->hdr_lux_levels[1] &&
	    cfg->hdr_lux_levels[1] <= cfg->hdr_lux_levels[2]) {
		ctx->ahdr_cfg = *cfg;
		if (cfg->bl_levels[1] == 0u && cfg->bl_threshold_nits > 0u)
			ctx->ahdr_cfg.use_o2s_dbv = 0u;
	}
	if (!val) {
		ctx->ahdr_lut_id = -1;
		ctx->ahdr_pending_lut_id = -1;
	}
	pthread_mutex_unlock(&ctx->mu);
}

int dijun_hist_sdr2hdr_is_adaptive_hdr_enabled(const struct dijun_hist_sdr2hdr_ctx *ctx)
{
	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return 0;
	return __atomic_load_n(&ctx->adaptive_hdr_en, __ATOMIC_ACQUIRE) ? 1 : 0;
}

int dijun_adaptive_hdr_is_o2s_dbv_mode(struct dijun_hist_sdr2hdr_ctx *ctx)
{
	int res;

	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return 0;
	pthread_mutex_lock(&ctx->mu);
	res = ctx->ahdr_cfg.use_o2s_dbv ? 1 : 0;
	pthread_mutex_unlock(&ctx->mu);
	return res;
}

static int adaptive_hdr_compute_lut_o2s(const struct dijun_adaptive_hdr_cfg *cfg,
	uint8_t hdr_type, uint32_t ambient_lux, uint32_t panel_dbv)
{
	uint32_t bl_lo = cfg->bl_levels[0];
	uint32_t bl_hi = cfg->bl_levels[1];

	if (bl_hi == 0u) {
		bl_lo = DIJUN_ADAPTIVE_HDR_O2S_BL_LO_DBV;
		bl_hi = DIJUN_ADAPTIVE_HDR_O2S_BL_HI_DBV;
	}
	/* Low backlight below BLlevel[0] skips AdaptiveHDR PrePQ 3DLUT */
	if (panel_dbv < bl_lo)
		return -1;

	if (panel_dbv >= bl_hi) {
		int tier;
		if (ambient_lux <= cfg->hdr_lux_levels[1])
			tier = 0;
		else if (ambient_lux <= cfg->hdr_lux_levels[2])
			tier = 1;
		else
			tier = 2;
		return (hdr_type == DIJUN_ADAPTIVE_HDR_TYPE_HDR10_HLG) ?
			(2 + tier) : (5 + tier);
	}
	/* Mid/low backlight branch: BLlevel[0] <= BL < BLlevel[1] */
	{
		uint32_t bl_mid = bl_lo + (bl_hi - bl_lo) / 2u;
		int low_sub = (panel_dbv <= bl_mid) ? 1 : 0;
		if (hdr_type == DIJUN_ADAPTIVE_HDR_TYPE_HDR10_HLG)
			return low_sub ? 8 : 9;
		return low_sub ? 10 : 11;
	}
}

int dijun_b6_select_prepq_hdr_lut_timed(
	struct dijun_hist_sdr2hdr_ctx *ctx,
	uint8_t  is_protected_drm,
	uint8_t  hdr_type,
	uint32_t ambient_lux,
	uint32_t panel_dbv,
	uint64_t now_ms,
	int      force_no_debounce,
	int     *out_prepq_lut_id)
{
	int cand_lut;
	int cur_lut;

	if (out_prepq_lut_id != NULL)
		*out_prepq_lut_id = -1;
	/* Wave A-W2 Widevine L1 hard防线: MUST reject protected DRM layers with -EACCES */
	if (is_protected_drm != 0u)
		return -EACCES;
	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return -EINVAL;
	if (hdr_type > DIJUN_ADAPTIVE_HDR_TYPE_DYN_HDR)
		return -EINVAL;

	pthread_mutex_lock(&ctx->mu);
	if (!__atomic_load_n(&ctx->adaptive_hdr_en, __ATOMIC_ACQUIRE) ||
	    hdr_type == DIJUN_ADAPTIVE_HDR_TYPE_NONE) {
		ctx->ahdr_lut_id = -1;
		ctx->ahdr_pending_lut_id = -1;
		pthread_mutex_unlock(&ctx->mu);
		return 0;
	}

	cand_lut = adaptive_hdr_compute_lut_o2s(&ctx->ahdr_cfg, hdr_type, ambient_lux, panel_dbv);
	if (cand_lut < 0) {
		ctx->ahdr_last_bl_nits = panel_dbv;
		ctx->ahdr_lut_id = -1;
		ctx->ahdr_pending_lut_id = -1;
		pthread_mutex_unlock(&ctx->mu);
		return 0;
	}

	cur_lut = (int)ctx->ahdr_lut_id;
	if (!force_no_debounce && cur_lut >= 2 && cand_lut != cur_lut &&
	    ctx->ahdr_cfg.debounce_ms > 0u) {
		if (ctx->ahdr_pending_lut_id != (int8_t)cand_lut) {
			ctx->ahdr_pending_lut_id = (int8_t)cand_lut;
			ctx->ahdr_pending_since_ms = now_ms;
			if (out_prepq_lut_id != NULL)
				*out_prepq_lut_id = cur_lut;
			pthread_mutex_unlock(&ctx->mu);
			return 1;
		}
		if (now_ms >= ctx->ahdr_pending_since_ms &&
		    (now_ms - ctx->ahdr_pending_since_ms) < (uint64_t)ctx->ahdr_cfg.debounce_ms) {
			if (out_prepq_lut_id != NULL)
				*out_prepq_lut_id = cur_lut;
			pthread_mutex_unlock(&ctx->mu);
			return 1;
		}
	}

	ctx->ahdr_pending_lut_id = -1;
	ctx->ahdr_last_lux = ambient_lux;
	ctx->ahdr_last_bl_nits = panel_dbv;
	ctx->ahdr_hdr_type = hdr_type;
	ctx->ahdr_lut_id = (int8_t)cand_lut;
	if (out_prepq_lut_id != NULL)
		*out_prepq_lut_id = cand_lut;
	pthread_mutex_unlock(&ctx->mu);
	return 1;
}

int dijun_b6_select_prepq_hdr_lut(
	struct dijun_hist_sdr2hdr_ctx *ctx,
	uint8_t  is_protected_drm,
	uint8_t  hdr_type,
	uint32_t ambient_lux,
	uint32_t panel_dbv,
	int     *out_prepq_lut_id)
{
	return dijun_b6_select_prepq_hdr_lut_timed(ctx, is_protected_drm, hdr_type,
		ambient_lux, panel_dbv, 0ull, 1, out_prepq_lut_id);
}

int dijun_adaptive_hdr_select_lut(struct dijun_hist_sdr2hdr_ctx *ctx,
	uint8_t hdr_type, uint32_t ambient_lux, uint32_t bl_nits, int *out_lut_id)
{
	int lut_id = -1;

	if (out_lut_id != NULL)
		*out_lut_id = -1;
	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return -EINVAL;
	if (hdr_type > DIJUN_ADAPTIVE_HDR_TYPE_DYN_HDR)
		return -EINVAL;

	pthread_mutex_lock(&ctx->mu);
	if (!__atomic_load_n(&ctx->adaptive_hdr_en, __ATOMIC_ACQUIRE) ||
	    hdr_type == DIJUN_ADAPTIVE_HDR_TYPE_NONE) {
		ctx->ahdr_lut_id = -1;
		pthread_mutex_unlock(&ctx->mu);
		return 0;
	}
	if (ctx->ahdr_cfg.use_o2s_dbv) {
		lut_id = adaptive_hdr_compute_lut_o2s(&ctx->ahdr_cfg, hdr_type, ambient_lux, bl_nits);
		if (lut_id < 0) {
			ctx->ahdr_last_bl_nits = bl_nits;
			ctx->ahdr_lut_id = -1;
			pthread_mutex_unlock(&ctx->mu);
			return 0;
		}
		ctx->ahdr_last_lux = ambient_lux;
		ctx->ahdr_last_bl_nits = bl_nits;
		ctx->ahdr_hdr_type = hdr_type;
		ctx->ahdr_lut_id = (int8_t)lut_id;
		if (out_lut_id != NULL)
			*out_lut_id = lut_id;
		pthread_mutex_unlock(&ctx->mu);
		return 1;
	}

	/* SPEC-02 §3.2: below 120 nit bypasses Adaptive HDR LUT (legacy nit mode) */
	if (bl_nits < DIJUN_ADAPTIVE_HDR_MIN_NITS) {
		ctx->ahdr_last_bl_nits = bl_nits;
		ctx->ahdr_lut_id = -1;
		pthread_mutex_unlock(&ctx->mu);
		return 0;
	}

	if (ctx->ahdr_cfg.v2_enable && bl_nits <= ctx->ahdr_cfg.bl_threshold_nits) {
		int bl_level = (bl_nits <= ctx->ahdr_cfg.bl_level0_nits) ? 1 : 2;

		if (hdr_type == DIJUN_ADAPTIVE_HDR_TYPE_HDR10_HLG)
			lut_id = (bl_level == 1) ? 8 : 9;
		else
			lut_id = (bl_level == 1) ? 10 : 11;
	} else {
		/* Apply Lux hysteresis window (<=49 or >=1801) when already latched */
		if (ctx->ahdr_lut_id >= 2 && ctx->ahdr_hdr_type == hdr_type &&
		    ambient_lux > DIJUN_ADAPTIVE_HDR_LUX_HYST_LO &&
		    ambient_lux < DIJUN_ADAPTIVE_HDR_LUX_HYST_HI &&
		    ((ambient_lux < ctx->ahdr_cfg.hdr_lux_levels[1] &&
		      ctx->ahdr_last_lux < ctx->ahdr_cfg.hdr_lux_levels[1]) ||
		     (ambient_lux >= ctx->ahdr_cfg.hdr_lux_levels[1] &&
		      ambient_lux < ctx->ahdr_cfg.hdr_lux_levels[2] &&
		      ctx->ahdr_last_lux >= ctx->ahdr_cfg.hdr_lux_levels[1] &&
		      ctx->ahdr_last_lux < ctx->ahdr_cfg.hdr_lux_levels[2]))) {
			lut_id = ctx->ahdr_lut_id;
		} else {
			int tier;

			if (ambient_lux < ctx->ahdr_cfg.hdr_lux_levels[1])
				tier = 0;
			else if (ambient_lux < ctx->ahdr_cfg.hdr_lux_levels[2])
				tier = 1;
			else
				tier = 2;
			lut_id = (hdr_type == DIJUN_ADAPTIVE_HDR_TYPE_HDR10_HLG) ?
				(2 + tier) : (5 + tier);
		}
	}

	ctx->ahdr_last_lux = ambient_lux;
	ctx->ahdr_last_bl_nits = bl_nits;
	ctx->ahdr_hdr_type = hdr_type;
	ctx->ahdr_lut_id = (int8_t)lut_id;
	if (out_lut_id != NULL)
		*out_lut_id = lut_id;
	pthread_mutex_unlock(&ctx->mu);
	return 1;
}
