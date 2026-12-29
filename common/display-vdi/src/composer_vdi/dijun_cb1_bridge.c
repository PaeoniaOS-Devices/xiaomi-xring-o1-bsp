/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_cb1_bridge.c - Read-only CB1 2.4 (CMv4.0 L8/L9/L10 + Look-ahead DTM)
 * bridge for composer_vdi. Zero DT_NEEDED bloat, zero libm, zero edits to bsp/cb1-dyn_hdr/.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_cb1_bridge.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static float cb1b_clampf(float v, float lo, float hi)
{
	if (!__builtin_isfinite(v))
		return lo;
	if (v < lo)
		return lo;
	if (v > hi)
		return hi;
	return v;
}

/* Zero-libm mapping to CB1 2.4 192-bin logarithmic histogram (8 bins/stop from 2^-10 nits):
 * bin = 81 + 8 * log2(nits), matching pl_cb1_update_scene_peak_with_speed. */
static uint32_t cb1b_nits_to_log_bin(float nits)
{
	uint32_t bits = 0u;
	int exp2_i;
	float frac;
	float log2_est;
	int bin_i;

	if (!__builtin_isfinite(nits) || nits <= 0.001f)
		return 0u;
	if (nits > 10000.0f)
		nits = 10000.0f;
	memcpy(&bits, &nits, sizeof(bits));
	exp2_i = (int)((bits >> 23u) & 0xFFu) - 127;
	frac = (float)(bits & 0x7FFFFFu) / 8388608.0f;
	/* Smooth quadratic log2(1+f) ~= f * (1.34 - 0.34 * f), max err < 0.01 stop */
	log2_est = (float)exp2_i + frac * (1.34f - 0.34f * frac);
	bin_i = (int)(81.0f + 8.0f * log2_est + 0.5f);
	if (bin_i < 1)
		return 1u;
	if (bin_i >= (int)DIJUN_CB1_DYNAMIC_BINS_ABI)
		return DIJUN_CB1_DYNAMIC_BINS_ABI - 1u;
	return (uint32_t)bin_i;
}

static float cb1b_pq_approx_nits_to_code(float nits)
{
	nits = cb1b_clampf(nits, 0.0f, 10000.0f);
	if (nits <= 100.0f)
		return 0.508f * (nits / 100.0f);
	if (nits <= 1000.0f)
		return 0.508f + 0.244f * ((nits - 100.0f) / 900.0f);
	if (nits <= 4000.0f)
		return 0.752f + 0.151f * ((nits - 1000.0f) / 3000.0f);
	return 0.903f + 0.097f * ((nits - 4000.0f) / 6000.0f);
}

static float cb1b_pq_code_to_approx_nits(uint16_t pq12)
{
	float p = cb1b_clampf((float)pq12 / 4095.0f, 0.0f, 1.0f);

	if (p <= 0.508f)
		return 100.0f * (p / 0.508f);
	if (p <= 0.752f)
		return 100.0f + 900.0f * ((p - 0.508f) / 0.244f);
	if (p <= 0.903f)
		return 1000.0f + 3000.0f * ((p - 0.752f) / 0.151f);
	return 4000.0f + 6000.0f * ((p - 0.903f) / 0.097f);
}

static void cb1b_unload_locked(struct dijun_cb1_bridge_ctx *ctx)
{
	if (ctx->dtm_handle != NULL && ctx->fn_dtm_destroy != NULL) {
		ctx->fn_dtm_destroy(ctx->dtm_handle);
		ctx->dtm_handle = NULL;
	}
	if (ctx->dl_handle != NULL) {
		(void)dlclose(ctx->dl_handle);
		ctx->dl_handle = NULL;
	}
	ctx->fn_engine_str = NULL;
	ctx->fn_dtm_create = NULL;
	ctx->fn_dtm_destroy = NULL;
	ctx->fn_dtm_reset = NULL;
	ctx->fn_dtm_push = NULL;
	ctx->fn_dtm_resolve = NULL;
	ctx->fn_dtm_sample = NULL;
	ctx->dtm_cfg_target_peak_nits = 0.0f;
	ctx->dlopen_verified_cb1_24 = 0;
	ctx->engine_tag[0] = '\0';
}

static int cb1b_recreate_dtm_locked(struct dijun_cb1_bridge_ctx *ctx, float target_peak_nits)
{
	struct dijun_cb1_dtm_cfg dtm_cfg;
	struct dijun_cb1_dtm_ctx *new_dtm;
	uint32_t k;

	if (!ctx->fn_dtm_create || !ctx->fn_dtm_destroy)
		return -ENOSYS;
	target_peak_nits = cb1b_clampf(target_peak_nits, 100.0f, 10000.0f);
	memset(&dtm_cfg, 0, sizeof(dtm_cfg));
	dtm_cfg.mode = DIJUN_CB1_DTM_CB1_COMPRESSION;
	dtm_cfg.target_peak_nits = target_peak_nits;
	dtm_cfg.black_nits = 0.0f;
	dtm_cfg.threshold_nits = target_peak_nits * 0.5f;
	dtm_cfg.strength = 0.85f;
	dtm_cfg.fallback_peak_nits = ctx->fallback_peak_nits;
	dtm_cfg.adaptation_speed = 1.0f;
	dtm_cfg.lookahead_frames = DIJUN_CB1_DTM_LOOKAHEAD_MAX;
	dtm_cfg.limit_highlights = true;

	new_dtm = ctx->fn_dtm_create(&dtm_cfg);
	if (new_dtm == NULL)
		return -ENOMEM;
	if (ctx->dtm_handle != NULL)
		ctx->fn_dtm_destroy(ctx->dtm_handle);
	ctx->dtm_handle = new_dtm;
	ctx->target_peak_nits = target_peak_nits;
	ctx->dtm_cfg_target_peak_nits = target_peak_nits;

	/* Re-seed buffered lookahead ring entries into the reconfigured DTM instance */
	if (ctx->fn_dtm_push != NULL && ctx->lookahead_count > 0u) {
		uint32_t start = (uint32_t)((ctx->lookahead_head + 4u - ctx->lookahead_count) & 3u);

		for (k = 0u; k < ctx->lookahead_count; k++) {
			const struct dijun_cb1_lookahead_slot *slot =
				&ctx->lookahead_ring[(start + k) & 3u];
			struct dijun_cb1_dtm_frame_stats st;

			if (!slot->valid)
				continue;
			memset(&st, 0, sizeof(st));
			st.measured_peak_nits = slot->peak_nits;
			st.measured_avg_nits = slot->avg_nits;
			st.pts_us = slot->pts_us;
			st.picture_id = slot->picture_id;
			st.visible_crop_applied = true;
			st.bins[cb1b_nits_to_log_bin(slot->avg_nits)] += 600u;
			st.bins[cb1b_nits_to_log_bin(slot->peak_nits)] += 400u;
			(void)ctx->fn_dtm_push(ctx->dtm_handle, &st);
		}
	}
	return 0;
}

static int cb1b_probe_locked(struct dijun_cb1_bridge_ctx *ctx)
{
	const char *path;
	void *dl;
	const char *eng;

	if (ctx->dlopen_verified_cb1_24)
		return 0;
	if (ctx->dlopen_attempted)
		return -ENOENT;
	ctx->dlopen_attempted = 1;

	path = (ctx->lib_path_override[0] == '/') ?
		ctx->lib_path_override : DIJUN_CB1_DEFAULT_LIB_PATH;
	dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	if (dl == NULL)
		return -ENOENT;

	ctx->dl_handle = dl;
	{
		void *sym_eng = dlsym(dl, "dijun_cb1_engine_string");
		void *sym_cre = dlsym(dl, "dijun_cb1_dtm_create");
		void *sym_des = dlsym(dl, "dijun_cb1_dtm_destroy");
		void *sym_rst = dlsym(dl, "dijun_cb1_dtm_reset");
		void *sym_psh = dlsym(dl, "dijun_cb1_dtm_push_lookahead");
		void *sym_res = dlsym(dl, "dijun_cb1_dtm_resolve_frame");
		void *sym_smp = dlsym(dl, "dijun_cb1_dtm_sample_nits");

		if (sym_eng == NULL || sym_cre == NULL || sym_des == NULL ||
		    sym_psh == NULL || sym_res == NULL) {
			cb1b_unload_locked(ctx);
			return -ENOSYS;
		}
		memcpy(&ctx->fn_engine_str, &sym_eng, sizeof(sym_eng));
		memcpy(&ctx->fn_dtm_create, &sym_cre, sizeof(sym_cre));
		memcpy(&ctx->fn_dtm_destroy, &sym_des, sizeof(sym_des));
		if (sym_rst != NULL)
			memcpy(&ctx->fn_dtm_reset, &sym_rst, sizeof(sym_rst));
		memcpy(&ctx->fn_dtm_push, &sym_psh, sizeof(sym_psh));
		memcpy(&ctx->fn_dtm_resolve, &sym_res, sizeof(sym_res));
		if (sym_smp != NULL)
			memcpy(&ctx->fn_dtm_sample, &sym_smp, sizeof(sym_smp));
	}

	eng = ctx->fn_engine_str();
	if (eng == NULL || strcmp(eng, DIJUN_CB1_EXPECTED_ENGINE_STR) != 0) {
		cb1b_unload_locked(ctx);
		return -EPROTO;
	}
	(void)snprintf(ctx->engine_tag, sizeof(ctx->engine_tag), "%s", eng);

	if (cb1b_recreate_dtm_locked(ctx, ctx->target_peak_nits) != 0) {
		cb1b_unload_locked(ctx);
		return -ENOMEM;
	}
	ctx->dlopen_verified_cb1_24 = 1;
	return 0;
}

int dijun_cb1_bridge_init(struct dijun_cb1_bridge_ctx *ctx)
{
	if (ctx == NULL)
		return -EINVAL;
	memset(ctx, 0, sizeof(*ctx));
	if (pthread_mutex_init(&ctx->mu, NULL) != 0)
		return -ENOMEM;
	ctx->target_peak_nits = 1700.0f;
	ctx->fallback_peak_nits = 1000.0f;
	__atomic_store_n(&ctx->enabled, 0, __ATOMIC_RELEASE); /* Reversible default OFF */
	__atomic_store_n(&ctx->initialized, 1, __ATOMIC_RELEASE);
	return 0;
}

void dijun_cb1_bridge_fini(struct dijun_cb1_bridge_ctx *ctx)
{
	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return;
	pthread_mutex_lock(&ctx->mu);
	cb1b_unload_locked(ctx);
	__atomic_store_n(&ctx->enabled, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&ctx->initialized, 0, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&ctx->mu);
	(void)pthread_mutex_destroy(&ctx->mu);
}

void dijun_cb1_bridge_set_enabled(struct dijun_cb1_bridge_ctx *ctx, int enable)
{
	int val = enable ? 1 : 0;

	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return;
	pthread_mutex_lock(&ctx->mu);
	__atomic_store_n(&ctx->enabled, val, __ATOMIC_RELEASE);
	if (!val) {
		ctx->lookahead_count = 0u;
		ctx->lookahead_head = 0u;
		ctx->smooth_init = 0u;
		if (ctx->dtm_handle != NULL && ctx->fn_dtm_reset != NULL)
			ctx->fn_dtm_reset(ctx->dtm_handle);
	}
	pthread_mutex_unlock(&ctx->mu);
}

int dijun_cb1_bridge_is_enabled(const struct dijun_cb1_bridge_ctx *ctx)
{
	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return 0;
	return __atomic_load_n(&ctx->enabled, __ATOMIC_ACQUIRE) ? 1 : 0;
}

void dijun_cb1_bridge_set_lib_path(struct dijun_cb1_bridge_ctx *ctx, const char *path)
{
	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return;
	pthread_mutex_lock(&ctx->mu);
	cb1b_unload_locked(ctx);
	ctx->dlopen_attempted = 0;
	if (path != NULL && path[0] == '/' && strstr(path, "..") == NULL) {
		(void)snprintf(ctx->lib_path_override, sizeof(ctx->lib_path_override), "%s", path);
	} else {
		ctx->lib_path_override[0] = '\0';
	}
	pthread_mutex_unlock(&ctx->mu);
}

int dijun_cb1_bridge_probe_runtime(struct dijun_cb1_bridge_ctx *ctx)
{
	int rc;

	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE))
		return -EINVAL;
	pthread_mutex_lock(&ctx->mu);
	rc = cb1b_probe_locked(ctx);
	pthread_mutex_unlock(&ctx->mu);
	return rc;
}

int dijun_cb1_bridge_push_hist_stats(struct dijun_cb1_bridge_ctx *ctx,
	const struct dijun_hist_metrics *metrics,
	uint64_t picture_id, int64_t pts_us,
	float content_peak_nits)
{
	float est_peak;
	float est_avg;

	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) || metrics == NULL)
		return -EINVAL;
	pthread_mutex_lock(&ctx->mu);
	if (!__atomic_load_n(&ctx->enabled, __ATOMIC_ACQUIRE)) {
		pthread_mutex_unlock(&ctx->mu);
		return 0;
	}
	if (!__builtin_isfinite(content_peak_nits) || content_peak_nits < 100.0f)
		content_peak_nits = 1000.0f;
	if (content_peak_nits > 10000.0f)
		content_peak_nits = 10000.0f;

	if (metrics->degenerate || metrics->total_pixels == 0ull) {
		est_peak = ctx->fallback_peak_nits;
		est_avg = 100.0f;
	} else {
		float p99 = (float)metrics->peak_p99_permille / 1000.0f;
		float avg = (float)metrics->mean_luma_permille / 1000.0f;

		est_peak = cb1b_clampf(content_peak_nits * (0.05f + 0.95f * p99), 100.0f, 10000.0f);
		est_avg = cb1b_clampf(content_peak_nits * avg * 0.5f, 1.0f, est_peak);
	}

	{
		uint8_t idx = ctx->lookahead_head & 3u;

		ctx->lookahead_ring[idx].picture_id = picture_id;
		ctx->lookahead_ring[idx].pts_us = pts_us;
		ctx->lookahead_ring[idx].peak_nits = est_peak;
		ctx->lookahead_ring[idx].avg_nits = est_avg;
		ctx->lookahead_ring[idx].valid = 1u;
		ctx->lookahead_head = (uint8_t)((ctx->lookahead_head + 1u) & 3u);
		if (ctx->lookahead_count < 4u)
			ctx->lookahead_count++;
	}

	if (!ctx->smooth_init) {
		ctx->smooth_peak_nits = est_peak;
		ctx->smooth_avg_nits = est_avg;
		ctx->smooth_init = 1u;
	} else {
		ctx->smooth_peak_nits = ctx->smooth_peak_nits * 0.75f + est_peak * 0.25f;
		ctx->smooth_avg_nits = ctx->smooth_avg_nits * 0.75f + est_avg * 0.25f;
	}

	/* Forward to live CB1 2.4 DTM context when loaded via dlopen */
	if (ctx->dlopen_verified_cb1_24 && ctx->dtm_handle != NULL && ctx->fn_dtm_push != NULL) {
		struct dijun_cb1_dtm_frame_stats st;
		uint32_t avg_bin;
		uint32_t peak_bin;

		memset(&st, 0, sizeof(st));
		st.measured_peak_nits = est_peak;
		st.measured_avg_nits = est_avg;
		st.pts_us = pts_us;
		st.picture_id = picture_id;
		st.visible_crop_applied = true;
		avg_bin = cb1b_nits_to_log_bin(est_avg);
		peak_bin = cb1b_nits_to_log_bin(est_peak);
		st.bins[avg_bin] += 600u;
		st.bins[peak_bin] += 400u;
		(void)ctx->fn_dtm_push(ctx->dtm_handle, &st);
	}

	ctx->dtm_frames_pushed++;
	pthread_mutex_unlock(&ctx->mu);
	return 0;
}

int dijun_cb1_bridge_build_hw_lut3d(struct dijun_cb1_bridge_ctx *ctx,
	const struct dijun_dyn_hdr_rpu_meta *rpu,
	const struct dijun_cb1_cmv4_ext_meta *cmv4,
	const struct dijun_dyn_hdr_display_cfg *disp_cfg,
	uint64_t picture_id, int64_t pts_us,
	struct dijun_dpu_lut_3d_cfg *out_hw,
	struct dijun_cb1_bridge_report *out_report)
{
	struct dijun_dyn_hdr_display_cfg def_cfg;
	const struct dijun_dyn_hdr_display_cfg *cfg = disp_cfg;
	struct dijun_cb1_bridge_report rep;
	enum dijun_dyn_hdr_route route;
	uint16_t *raw_14739 = NULL;
	float target_peak_nits;
	float src_peak_nits;
	float src_min_pq;
	float eff_peak_nits;
	float eff_avg_nits;
	float slope_gain;
	float offset_bias;
	float sat_gain;
	float chroma_weight = 0.0f;
	float mid_contrast = 0.0f;
	float clip_hi = 0.0f;
	float l9_r_scale = 1.0f;
	float l9_b_scale = 1.0f;
	float hlg_lift;
	int rc;

	if (out_report != NULL)
		memset(out_report, 0, sizeof(*out_report));
	memset(&rep, 0, sizeof(rep));

	if (ctx == NULL || !__atomic_load_n(&ctx->initialized, __ATOMIC_ACQUIRE) ||
	    rpu == NULL || out_hw == NULL)
		return -EINVAL;

	route = dijun_dyn_hdr_classify_route(rpu);
	if (route == DIJUN_DYN_HDR_ROUTE_REJECT_DRM)
		return -EACCES;
	if (route == DIJUN_DYN_HDR_ROUTE_GPU_RESHAPE)
		return -EOPNOTSUPP;
	if (route != DIJUN_DYN_HDR_ROUTE_HW_3DLUT)
		return -EINVAL;

	if (cfg == NULL) {
		dijun_dyn_hdr_cfg_seed_defaults(&def_cfg);
		cfg = &def_cfg;
	}

	pthread_mutex_lock(&ctx->mu);
	if (!__atomic_load_n(&ctx->enabled, __ATOMIC_ACQUIRE)) {
		enum dijun_dyn_hdr_route r_out = DIJUN_DYN_HDR_ROUTE_NONE;
		enum dijun_dyn_hdr_lut_source s_out = DIJUN_DYN_HDR_LUT_SRC_NONE;
		uint64_t lhash = 0ull;

		ctx->builds_fallback++;
		pthread_mutex_unlock(&ctx->mu);
		rc = dijun_dyn_hdr_build_hw_lut3d(rpu, cfg, NULL, NULL,
			out_hw, &lhash, &r_out, &s_out);
		if (rc == 0 && out_report != NULL) {
			rep.lut_hash = lhash;
			*out_report = rep;
		}
		return rc;
	}

	/* Opportunistically probe live libdijun_cb1_dyn_hdr.so (fail-soft if absent) */
	(void)cb1b_probe_locked(ctx);

	target_peak_nits = (rpu->target_max_nits >= 100u && rpu->target_max_nits <= 10000u) ?
		(float)rpu->target_max_nits : cfg->tmax_nits;
	if (!__builtin_isfinite(target_peak_nits) || target_peak_nits < 100.0f)
		target_peak_nits = 1700.0f;

	/* L10 target display override (CMv4.0) */
	if (cmv4 != NULL && cmv4->has_l10 && cmv4->l10_max_pq > 256u) {
		float l10_nits = cb1b_pq_code_to_approx_nits(cmv4->l10_max_pq);

		if (l10_nits >= 100.0f && l10_nits <= 10000.0f) {
			target_peak_nits = l10_nits;
			rep.l10_applied = 1u;
		}
	}

	/* L9 source primaries handling (0=P3-D65, 1=BT.2020, 2=BT.709) */
	if (cmv4 != NULL && cmv4->has_l9) {
		if (cmv4->l9_primary_index == 0u) {
			l9_r_scale = 0.985f;
			l9_b_scale = 0.992f;
		} else if (cmv4->l9_primary_index == 2u) {
			l9_r_scale = 0.955f;
			l9_b_scale = 0.965f;
		}
		rep.l9_applied = 1u;
	}

	src_peak_nits = (rpu->l1_max_pq > 256u) ?
		cb1b_pq_code_to_approx_nits(rpu->l1_max_pq) : 1000.0f;
	eff_peak_nits = src_peak_nits;
	eff_avg_nits = (rpu->l1_avg_pq > 0u) ?
		cb1b_pq_code_to_approx_nits(rpu->l1_avg_pq) : 200.0f;

	/* Look-ahead DTM resolution (live libdijun_cb1_dyn_hdr.so preferred, else internal ring) */
	if (ctx->dlopen_verified_cb1_24 && ctx->dtm_handle != NULL && ctx->fn_dtm_resolve != NULL) {
		struct dijun_cb1_dtm_frame_stats fb;
		struct dijun_cb1_dtm_decision dec;
		float peak_diff = target_peak_nits - ctx->dtm_cfg_target_peak_nits;

		if (peak_diff < 0.0f)
			peak_diff = -peak_diff;
		if (peak_diff > 1.0f)
			(void)cb1b_recreate_dtm_locked(ctx, target_peak_nits);

		memset(&fb, 0, sizeof(fb));
		memset(&dec, 0, sizeof(dec));
		fb.measured_peak_nits = src_peak_nits;
		fb.measured_avg_nits = eff_avg_nits;
		fb.pts_us = pts_us;
		fb.picture_id = picture_id;
		fb.bins[cb1b_nits_to_log_bin(eff_avg_nits)] += 600u;
		fb.bins[cb1b_nits_to_log_bin(src_peak_nits)] += 400u;
		if (ctx->fn_dtm_resolve(ctx->dtm_handle, picture_id, pts_us, &fb, &dec)) {
			eff_peak_nits = cb1b_clampf(dec.effective_peak_nits, 100.0f, 10000.0f);
			eff_avg_nits = cb1b_clampf(dec.effective_avg_nits, 1.0f, eff_peak_nits);
			if (ctx->fn_dtm_sample != NULL) {
				float sampled_cap = ctx->fn_dtm_sample(ctx->dtm_handle,
					eff_peak_nits, &dec);
				if (__builtin_isfinite(sampled_cap) &&
				    sampled_cap >= 100.0f && sampled_cap < target_peak_nits) {
					target_peak_nits = sampled_cap;
				}
			}
			rep.used_dlopen_lib = 1u;
			rep.lookahead_dtm_used = dec.used_lookahead ? 1u : 0u;
			rep.lookahead_depth = dec.lookahead_depth;
		}
	} else {
		ctx->dtm_cfg_target_peak_nits = target_peak_nits;
		if (ctx->lookahead_count > 0u) {
			float max_la_peak = eff_peak_nits;
			float sum_la_avg = 0.0f;
			uint32_t valid_cnt = 0u;
			uint32_t k;

			for (k = 0u; k < 4u; k++) {
				if (ctx->lookahead_ring[k].valid) {
					if (ctx->lookahead_ring[k].peak_nits > max_la_peak)
						max_la_peak = ctx->lookahead_ring[k].peak_nits;
					sum_la_avg += ctx->lookahead_ring[k].avg_nits;
					valid_cnt++;
				}
			}
			if (valid_cnt > 0u) {
				eff_peak_nits = cb1b_clampf(max_la_peak * 0.6f + ctx->smooth_peak_nits * 0.4f,
					100.0f, 10000.0f);
				eff_avg_nits = cb1b_clampf(sum_la_avg / (float)valid_cnt, 1.0f, eff_peak_nits);
				rep.lookahead_dtm_used = 1u;
				rep.lookahead_depth = (uint8_t)(valid_cnt > DIJUN_CB1_DTM_LOOKAHEAD_MAX ?
					DIJUN_CB1_DTM_LOOKAHEAD_MAX : valid_cnt);
			}
		}
	}

	/* CMv4.0 L8 trims (with optional R2.2.1 disable_l2_trims) */
	if (cmv4 != NULL && cmv4->has_l8) {
		float l2_s = cmv4->disable_l2_trims ? 0.0f : (float)rpu->l2_trim_slope;
		float l2_o = cmv4->disable_l2_trims ? 0.0f : (float)rpu->l2_trim_offset;
		float l2_sat = cmv4->disable_l2_trims ? 0.0f : (float)rpu->l2_trim_sat_gain;

		slope_gain = cb1b_clampf(1.0f + ((l2_s + (float)cmv4->l8_trim_slope) / 4096.0f) * 0.35f,
			0.70f, 1.35f);
		offset_bias = cb1b_clampf(((l2_o + (float)cmv4->l8_trim_offset) / 4096.0f) * 0.10f,
			-0.08f, 0.08f);
		sat_gain = cb1b_clampf(1.0f + ((l2_sat + (float)cmv4->l8_trim_sat_gain) / 4096.0f) * 0.30f,
			0.70f, 1.35f);
		chroma_weight = cb1b_clampf((float)cmv4->l8_trim_chroma_weight / 4096.0f, -0.25f, 0.25f);
		if (cmv4->enable_l8_mid_clip) {
			mid_contrast = cb1b_clampf((float)cmv4->l8_mid_contrast / 4096.0f, -0.20f, 0.20f);
			clip_hi = cb1b_clampf((float)cmv4->l8_clip_highlight / 4096.0f, -0.20f, 0.20f);
		}
		rep.l8_applied = 1u;
	} else {
		slope_gain = cb1b_clampf(1.0f + ((float)rpu->l2_trim_slope / 4096.0f) * 0.35f, 0.70f, 1.35f);
		offset_bias = cb1b_clampf(((float)rpu->l2_trim_offset / 4096.0f) * 0.10f, -0.08f, 0.08f);
		sat_gain = cb1b_clampf(1.0f + ((float)rpu->l2_trim_sat_gain / 4096.0f) * 0.30f, 0.70f, 1.35f);
	}

	ctx->builds_cb1_24++;
	pthread_mutex_unlock(&ctx->mu);

	raw_14739 = (uint16_t *)calloc(DIJUN_DPU_LUT_3D_IN_COUNT, sizeof(uint16_t));
	if (raw_14739 == NULL)
		return -ENOMEM;

	{
		float target_pq_cap = cb1b_pq_approx_nits_to_code(target_peak_nits);
		float src_max_pq = cb1b_pq_approx_nits_to_code(eff_peak_nits);
		float knee_start = target_pq_cap * cb1b_clampf(0.80f - clip_hi * 0.15f, 0.65f, 0.90f);
		float knee_span_in = (src_max_pq > knee_start + 0.01f) ? (src_max_pq - knee_start) : 0.01f;
		float knee_span_out = (target_pq_cap > knee_start + 0.01f) ? (target_pq_cap - knee_start) : 0.01f;
		uint32_t r_i, g_i, b_i;

		src_min_pq = cb1b_clampf((float)rpu->l1_min_pq / 4095.0f, 0.0f, 0.25f);
		hlg_lift = (rpu->profile == DIJUN_DYN_HDR_PROFILE_8_4) ? 0.035f : 0.0f;

		for (b_i = 0u; b_i < DIJUN_DPU_LUT_3D_GRID_SIZE; b_i++) {
			float b0 = (float)b_i / 16.0f;
			for (g_i = 0u; g_i < DIJUN_DPU_LUT_3D_GRID_SIZE; g_i++) {
				float g0 = (float)g_i / 16.0f;
				for (r_i = 0u; r_i < DIJUN_DPU_LUT_3D_GRID_SIZE; r_i++) {
					float r0 = (float)r_i / 16.0f;
					float rgb[3] = { r0 * l9_r_scale, g0, b0 * l9_b_scale };
					float luma = 0.2627f * rgb[0] + 0.6780f * rgb[1] + 0.0593f * rgb[2];
					float mapped_luma = luma;

					if (luma > src_min_pq) {
						float norm = (luma - src_min_pq) / (1.0f - src_min_pq);
						/* Mid-contrast S-curve perturbation from CMv4.0 L8 */
						float s_mid = mid_contrast * norm * (1.0f - norm) * (2.0f * norm - 1.0f);

						mapped_luma = norm * slope_gain + offset_bias + s_mid +
							hlg_lift * norm * (1.0f - norm);
						if (mapped_luma > knee_start && src_max_pq > target_pq_cap) {
							float u = cb1b_clampf((mapped_luma - knee_start) / knee_span_in,
								0.0f, 1.0f);
							mapped_luma = knee_start + knee_span_out * (u * (2.0f - u));
						}
						mapped_luma = cb1b_clampf(mapped_luma, 0.0f, target_pq_cap);
					}

					{
						float scale = (luma > 0.001f) ? (mapped_luma / luma) : slope_gain;
						float eff_sat = cb1b_clampf(sat_gain + chroma_weight * 0.20f, 0.65f, 1.40f);
						uint32_t idx = ((b_i * 17u + g_i) * 17u + r_i) * 3u;
						uint32_t c;

						for (c = 0u; c < 3u; c++) {
							float v_luma = rgb[c] * scale;
							float v_sat = mapped_luma + (v_luma - mapped_luma) * eff_sat;
							float clamped = cb1b_clampf(v_sat, 0.0f, 1.0f);
							uint32_t q12 = (uint32_t)(clamped * 4095.0f + 0.5f);

							if (q12 > DIJUN_DPU_LUT_3D_MAX_VAL)
								q12 = DIJUN_DPU_LUT_3D_MAX_VAL;
							raw_14739[idx + c] = (uint16_t)q12;
						}
					}
				}
			}
		}
	}

	rc = dijun_dyn_hdr_pack_lut3d_17_to_hw(raw_14739, out_hw);
	free(raw_14739);
	if (rc != 0)
		return rc;

	rep.cb1_24_active = 1u;
	rep.effective_peak_nits = eff_peak_nits;
	rep.effective_avg_nits = eff_avg_nits;
	rep.lut_hash = dijun_dyn_hdr_hash_lut3d(out_hw);
	if (out_report != NULL)
		*out_report = rep;
	return 0;
}
