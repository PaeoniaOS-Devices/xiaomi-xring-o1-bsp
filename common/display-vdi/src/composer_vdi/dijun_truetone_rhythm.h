/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * dijun_truetone_rhythm.h - Independent Wave H2 B-6 PCC engines for:
 *   1. TrueTone v2 (dual-ALS fusion, 2000ms touch freeze, Mired 2D bilinear
 *      interpolation, 12-zone hysteresis, 4s/12s quadratic smoothing, cubic PCC
 *      with W_ref/W_mode column scaling & max row-sum normalization)
 *   2. PaperMode + Classic EyeCare (paperCoeff0/1/2, 101-level 50K cct_pcc
 *      linear interpolation, white-point invariance row compensation d_i)
 *   3. Rhythm EyeCare (24h 5-zone piecewise linear schedule, dark-mode blend,
 *      4s quadratic smoothing, cubic RhyD65Coeff PCC & 10-step fade)
 *   4. Unique 7-matrix PCC cascade composer -> Q12 (4096) / CSC (4095) with
 *      mandatory dijun_color_matrix_is_safe() anti-blackout validation.
 *
 * Zero closed-source .so loading, zero host paths, IEEE-754 finite checks on
 * all floating-point inputs, safe C11/C++17 static inline implementation.
 */
#ifndef DIJUN_TRUETONE_RHYTHM_H
#define DIJUN_TRUETONE_RHYTHM_H

#include <errno.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "dijun_color_state.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_TT2_LUX_LEVELS          6u
#define DIJUN_TT2_RCCT_LEVELS         8u
#define DIJUN_TT2_HYST_ZONES          12u
#define DIJUN_TT2_TOUCH_FREEZE_MS     2000ULL
#define DIJUN_TT2_DIMMING_SEC         4.0
#define DIJUN_TT2_LOW_LUX_DIMMING_SEC 12.0
#define DIJUN_TT2_STEP_MS             64u
#define DIJUN_TT2_LOW_LUX_THRESH      50.0
#define DIJUN_TT2_LOW_LUX_CCT_K       5700.0
#define DIJUN_TT2_CCT_MIN_K           4813.243
#define DIJUN_TT2_CCT_MAX_K           7144.800
#define DIJUN_TT2_QUAD_A              11.018
#define DIJUN_TT2_QUAD_OFFSET         176.288
#define DIJUN_TT2_MODE_LERP_STEPS     20u
#define DIJUN_TT2_MODE_LERP_STEP_MS   17u

#define DIJUN_RHY_DIMMING_SEC         4.0
#define DIJUN_RHY_STEP_MS             64u
#define DIJUN_RHY_FADE_STEPS          10u
#define DIJUN_RHY_DARK_TARGET_K       7000.0

#define DIJUN_B6_CCT_PCC_MIN_K        3000.0
#define DIJUN_B6_CCT_PCC_MAX_K        8000.0
#define DIJUN_B6_CCT_PCC_STEP_K       50.0
#define DIJUN_B6_CCT_PCC_LEVELS       101u

static inline int dijun_b6_isfinite_d(double v)
{
	return (v == v) && ((v - v) == 0.0);
}

static inline double dijun_b6_clamp_d(double v, double lo, double hi)
{
	if (!dijun_b6_isfinite_d(v))
		return lo;
	if (v < lo)
		return lo;
	if (v > hi)
		return hi;
	return v;
}

static inline void dijun_b6_mat3_identity(double m[9])
{
	m[0] = 1.0; m[1] = 0.0; m[2] = 0.0;
	m[3] = 0.0; m[4] = 1.0; m[5] = 0.0;
	m[6] = 0.0; m[7] = 0.0; m[8] = 1.0;
}

static inline void dijun_b6_mat3_mul(const double a[9], const double b[9], double out[9])
{
	double r[9];
	int i;
	int j;

	for (i = 0; i < 3; i++) {
		for (j = 0; j < 3; j++) {
			r[i * 3 + j] =
				a[i * 3 + 0] * b[0 * 3 + j] +
				a[i * 3 + 1] * b[1 * 3 + j] +
				a[i * 3 + 2] * b[2 * 3 + j];
		}
	}
	memcpy(out, r, sizeof(r));
}

/* o2s XML TrueTone v2 calibration grid (pure numeric table constants) */
static inline double dijun_tt2_lux_axis(uint32_t j)
{
	static const double k_lux[DIJUN_TT2_LUX_LEVELS] = {
		50.0, 100.0, 500.0, 1000.0, 5000.0, 15000.0
	};
	return k_lux[j < DIJUN_TT2_LUX_LEVELS ? j : (DIJUN_TT2_LUX_LEVELS - 1u)];
}

static inline double dijun_tt2_rcct_axis(uint32_t i)
{
	static const double k_rcct[DIJUN_TT2_RCCT_LEVELS] = {
		400.0, 370.4, 312.5, 250.0, 200.0, 153.8, 125.0, 66.7
	};
	return k_rcct[i < DIJUN_TT2_RCCT_LEVELS ? i : (DIJUN_TT2_RCCT_LEVELS - 1u)];
}

static inline double dijun_tt2_target_rcct_cell(uint32_t i, uint32_t j)
{
	static const double k_tbl[DIJUN_TT2_RCCT_LEVELS][DIJUN_TT2_LUX_LEVELS] = {
		{ 177.380, 178.211, 184.837, 197.013, 201.815, 207.760 },
		{ 176.617, 177.461, 182.971, 188.855, 194.191, 195.513 },
		{ 174.834, 175.334, 179.328, 185.379, 187.441, 189.959 },
		{ 173.122, 174.978, 175.104, 175.260, 176.109, 178.232 },
		{ 167.233, 168.155, 168.394, 168.692, 169.652, 172.053 },
		{ 161.791, 161.859, 162.401, 162.629, 164.452, 166.349 },
		{ 159.147, 159.005, 158.979, 158.946, 158.681, 157.616 },
		{ 153.801, 153.235, 148.701, 148.514, 147.013, 139.962 }
	};
	if (i >= DIJUN_TT2_RCCT_LEVELS)
		i = DIJUN_TT2_RCCT_LEVELS - 1u;
	if (j >= DIJUN_TT2_LUX_LEVELS)
		j = DIJUN_TT2_LUX_LEVELS - 1u;
	return k_tbl[i][j];
}

/* 12-zone hysteresis threshold (K) from cctThresholdZone0..11 */
static inline double dijun_tt2_hysteresis_k(double ref_cct_k)
{
	static const double k_hi[DIJUN_TT2_HYST_ZONES] = {
		5060.0, 5320.0, 5560.0, 5800.0, 6020.0, 6240.0,
		6440.0, 6640.0, 6840.0, 7020.0, 7200.0, 500000.0
	};
	static const double k_thr[DIJUN_TT2_HYST_ZONES] = {
		230.0, 250.0, 270.0, 290.0, 310.0, 330.0,
		350.0, 370.0, 390.0, 410.0, 430.0, 450.0
	};
	uint32_t z;

	if (!dijun_b6_isfinite_d(ref_cct_k) || ref_cct_k < 0.0)
		return k_thr[0];
	for (z = 0u; z < DIJUN_TT2_HYST_ZONES; z++) {
		if (ref_cct_k <= k_hi[z])
			return k_thr[z];
	}
	return k_thr[DIJUN_TT2_HYST_ZONES - 1u];
}

/* Dual-ALS fusion (front vs rear light & CCT sensors) */
static inline int dijun_truetone_fuse_dual_als(
	double front_lux, double front_cct_k,
	double back_lux, double back_cct_k,
	double panel_nits, double c_coeff,
	double *out_lux, double *out_cct_k, int *out_used_back)
{
	int use_back = 0;

	if (out_lux == NULL || out_cct_k == NULL)
		return -EINVAL;
	if (!dijun_b6_isfinite_d(front_lux) || !dijun_b6_isfinite_d(front_cct_k) ||
	    !dijun_b6_isfinite_d(back_lux) || !dijun_b6_isfinite_d(back_cct_k) ||
	    !dijun_b6_isfinite_d(panel_nits) || !dijun_b6_isfinite_d(c_coeff))
		return -EINVAL;
	if (front_lux < 0.0 || back_lux < 0.0 || panel_nits < 0.0 || c_coeff <= 0.0)
		return -EINVAL;

	if (back_lux > 0.0) {
		double denom = back_lux / c_coeff;
		if ((denom > 0.0 && (panel_nits / denom) < 1.0) || back_lux > front_lux)
			use_back = 1;
	}
	if (use_back) {
		if (back_cct_k <= 0.0)
			return -EINVAL;
		*out_lux = back_lux;
		*out_cct_k = back_cct_k;
	} else {
		if (front_cct_k <= 0.0)
			return -EINVAL;
		*out_lux = front_lux;
		*out_cct_k = front_cct_k;
	}
	if (out_used_back != NULL)
		*out_used_back = use_back;
	return 0;
}

/* Mired 2D bilinear interpolation (TrueTone v2) */
static inline int dijun_tt2_target_cct_from_als(double lux, double ambient_cct_k,
	double *out_target_rcct, double *out_target_cct_k, int *out_low_lux_mode)
{
	double l_c;
	double rcct;
	uint32_t j0 = 0u;
	uint32_t i0 = 0u;
	double tx;
	double ty;
	double q00, q01, q10, q11;
	double t_rcct;
	double t_cct;

	if (out_target_cct_k == NULL)
		return -EINVAL;
	if (!dijun_b6_isfinite_d(lux) || !dijun_b6_isfinite_d(ambient_cct_k))
		return -EINVAL;
	if (lux < 0.0 || ambient_cct_k <= 0.0)
		return -EINVAL;

	if (lux < DIJUN_TT2_LOW_LUX_THRESH) {
		if (out_target_rcct != NULL)
			*out_target_rcct = 1000000.0 / DIJUN_TT2_LOW_LUX_CCT_K;
		*out_target_cct_k = DIJUN_TT2_LOW_LUX_CCT_K;
		if (out_low_lux_mode != NULL)
			*out_low_lux_mode = 1;
		return 0;
	}
	if (out_low_lux_mode != NULL)
		*out_low_lux_mode = 0;

	l_c = dijun_b6_clamp_d(lux, dijun_tt2_lux_axis(0u), dijun_tt2_lux_axis(DIJUN_TT2_LUX_LEVELS - 1u));
	rcct = dijun_b6_clamp_d(1000000.0 / ambient_cct_k,
		dijun_tt2_rcct_axis(DIJUN_TT2_RCCT_LEVELS - 1u),
		dijun_tt2_rcct_axis(0u));

	while (j0 + 2u < DIJUN_TT2_LUX_LEVELS && l_c > dijun_tt2_lux_axis(j0 + 1u))
		j0++;
	while (i0 + 2u < DIJUN_TT2_RCCT_LEVELS && rcct < dijun_tt2_rcct_axis(i0 + 1u))
		i0++;

	tx = (l_c - dijun_tt2_lux_axis(j0)) /
		(dijun_tt2_lux_axis(j0 + 1u) - dijun_tt2_lux_axis(j0));
	ty = (dijun_tt2_rcct_axis(i0) - rcct) /
		(dijun_tt2_rcct_axis(i0) - dijun_tt2_rcct_axis(i0 + 1u));

	q00 = dijun_tt2_target_rcct_cell(i0, j0);
	q01 = dijun_tt2_target_rcct_cell(i0, j0 + 1u);
	q10 = dijun_tt2_target_rcct_cell(i0 + 1u, j0);
	q11 = dijun_tt2_target_rcct_cell(i0 + 1u, j0 + 1u);
	t_rcct = (1.0 - tx) * (1.0 - ty) * q00 +
		tx * (1.0 - ty) * q01 +
		(1.0 - tx) * ty * q10 +
		tx * ty * q11;
	if (!dijun_b6_isfinite_d(t_rcct) || t_rcct <= 0.0)
		return -ERANGE;

	t_cct = dijun_b6_clamp_d(1000000.0 / t_rcct, DIJUN_TT2_CCT_MIN_K, DIJUN_TT2_CCT_MAX_K);
	if (out_target_rcct != NULL)
		*out_target_rcct = t_rcct;
	*out_target_cct_k = t_cct;
	return 0;
}

/* Quadratic CCT anti-flicker smoothing (4s normal, 12s low-lux slow ease-out) */
static inline double dijun_b6_quad_smooth_cct(double last_cct, double target_cct,
	double t_sec, int low_lux_12s)
{
	double delta;
	double t;
	double b;

	if (!dijun_b6_isfinite_d(last_cct) || !dijun_b6_isfinite_d(target_cct) ||
	    !dijun_b6_isfinite_d(t_sec))
		return DIJUN_TT2_LOW_LUX_CCT_K;
	delta = target_cct - last_cct;
	if (low_lux_12s) {
		t = dijun_b6_clamp_d(t_sec, 0.0, DIJUN_TT2_LOW_LUX_DIMMING_SEC);
		if (t >= DIJUN_TT2_LOW_LUX_DIMMING_SEC)
			return target_cct;
		return (-(delta / 144.0) * t * t) + ((delta / 6.0) * t) + last_cct;
	}
	t = dijun_b6_clamp_d(t_sec, 0.0, DIJUN_TT2_DIMMING_SEC);
	if (t >= DIJUN_TT2_DIMMING_SEC)
		return target_cct;
	b = (delta - DIJUN_TT2_QUAD_OFFSET) / DIJUN_TT2_DIMMING_SEC;
	return (DIJUN_TT2_QUAD_A * t * t) + (b * t) + last_cct;
}

/* TrueTone v2 dynamic state (touch freeze + 12-zone hysteresis + 4s/12s transition) */
struct dijun_truetone_v2_state {
	uint8_t  initialized;
	uint8_t  touch_active;
	uint8_t  touch_release_valid;
	uint8_t  low_lux_mode;
	uint8_t  transitioning;
	uint8_t  transition_slow_12s;
	uint8_t  pad[2];
	uint64_t touch_release_ms;
	uint64_t transition_start_ms;
	double   last_cct_k;
	double   start_cct_k;
	double   target_cct_k;
	double   cur_cct_k;
	double   mode_wp_start[3];
	double   mode_wp_target[3];
	uint32_t mode_lerp_step;
};

static inline void dijun_tt2_state_init(struct dijun_truetone_v2_state *st)
{
	if (st == NULL)
		return;
	memset(st, 0, sizeof(*st));
	st->initialized = 1u;
	st->last_cct_k = 6500.0;
	st->start_cct_k = 6500.0;
	st->target_cct_k = 6500.0;
	st->cur_cct_k = 6500.0;
	st->mode_wp_start[0] = 4095.0;
	st->mode_wp_start[1] = 4095.0;
	st->mode_wp_start[2] = 4095.0;
	st->mode_wp_target[0] = 4095.0;
	st->mode_wp_target[1] = 4095.0;
	st->mode_wp_target[2] = 4095.0;
	st->mode_lerp_step = DIJUN_TT2_MODE_LERP_STEPS;
}

static inline void dijun_tt2_handle_touch(struct dijun_truetone_v2_state *st,
	int is_down, uint64_t now_ms)
{
	if (st == NULL)
		return;
	if (is_down) {
		st->touch_active = 1u;
		st->touch_release_valid = 0u;
	} else if (st->touch_active != 0u) {
		st->touch_active = 0u;
		st->touch_release_ms = now_ms;
		st->touch_release_valid = 1u;
	}
}

static inline int dijun_tt2_can_update_cct(const struct dijun_truetone_v2_state *st,
	uint64_t now_ms)
{
	if (st == NULL)
		return 0;
	if (st->touch_active != 0u)
		return 0;
	if (st->touch_release_valid != 0u && now_ms >= st->touch_release_ms &&
	    (now_ms - st->touch_release_ms) < DIJUN_TT2_TOUCH_FREEZE_MS)
		return 0;
	return 1;
}

/* Returns 1 if a new transition started, 0 if frozen/within hysteresis, <0 on invalid input */
static inline int dijun_tt2_submit_als(struct dijun_truetone_v2_state *st,
	double lux, double ambient_cct_k, uint64_t now_ms, double *out_cur_cct_k)
{
	double target_cct = 0.0;
	int low_lux = 0;
	int rc;

	if (st == NULL)
		return -EINVAL;
	if (!st->initialized)
		dijun_tt2_state_init(st);
	if (!dijun_tt2_can_update_cct(st, now_ms)) {
		if (out_cur_cct_k != NULL)
			*out_cur_cct_k = st->cur_cct_k;
		return 0;
	}
	rc = dijun_tt2_target_cct_from_als(lux, ambient_cct_k, NULL, &target_cct, &low_lux);
	if (rc != 0)
		return rc;
	{
		double hyst = dijun_tt2_hysteresis_k(st->last_cct_k);
		double diff = fabs(target_cct - st->last_cct_k);
		int mode_edge = (low_lux != (int)st->low_lux_mode) ? 1 : 0;

		if (!mode_edge && diff < hyst) {
			if (out_cur_cct_k != NULL)
				*out_cur_cct_k = st->cur_cct_k;
			return 0;
		}
		st->start_cct_k = st->cur_cct_k;
		st->target_cct_k = target_cct;
		st->last_cct_k = target_cct;
		/* Both entering AND exiting low-lux use the 12s slow quadratic ease curve. */
		st->transition_slow_12s = (low_lux != 0 || st->low_lux_mode != 0u) ? 1u : 0u;
		st->low_lux_mode = (uint8_t)low_lux;
		st->transition_start_ms = now_ms;
		st->transitioning = 1u;
		if (out_cur_cct_k != NULL)
			*out_cur_cct_k = st->cur_cct_k;
		return 1;
	}
}

static inline double dijun_tt2_step_transition(struct dijun_truetone_v2_state *st,
	uint64_t now_ms)
{
	double elapsed_s;
	double dur_s;
	int use_12s;

	if (st == NULL)
		return 6500.0;
	if (!st->transitioning)
		return st->cur_cct_k;
	if (now_ms <= st->transition_start_ms)
		elapsed_s = 0.0;
	else
		elapsed_s = (double)(now_ms - st->transition_start_ms) / 1000.0;
	use_12s = (st->transition_slow_12s != 0u || st->low_lux_mode != 0u) ? 1 : 0;
	dur_s = use_12s ? DIJUN_TT2_LOW_LUX_DIMMING_SEC : DIJUN_TT2_DIMMING_SEC;
	st->cur_cct_k = dijun_b6_quad_smooth_cct(st->start_cct_k, st->target_cct_k,
		elapsed_s, use_12s);
	if (elapsed_s >= dur_s) {
		st->cur_cct_k = st->target_cct_k;
		st->transitioning = 0u;
		st->transition_slow_12s = 0u;
	}
	return st->cur_cct_k;
}

static inline void dijun_tt2_begin_mode_wp_lerp(struct dijun_truetone_v2_state *st,
	const uint16_t target_wp_12b[3])
{
	int c;

	if (st == NULL || target_wp_12b == NULL)
		return;
	for (c = 0; c < 3; c++) {
		double cur = st->mode_wp_start[c] +
			(st->mode_wp_target[c] - st->mode_wp_start[c]) *
			((double)st->mode_lerp_step / (double)DIJUN_TT2_MODE_LERP_STEPS);
		st->mode_wp_start[c] = (cur > 0.0) ? cur : 4095.0;
		st->mode_wp_target[c] = (target_wp_12b[c] > 0u) ? (double)target_wp_12b[c] : 4095.0;
	}
	st->mode_lerp_step = 0u;
}

static inline void dijun_tt2_step_mode_wp_lerp(struct dijun_truetone_v2_state *st,
	double out_wp[3])
{
	int c;
	double t;

	if (st == NULL || out_wp == NULL)
		return;
	if (st->mode_lerp_step < DIJUN_TT2_MODE_LERP_STEPS)
		st->mode_lerp_step++;
	t = (double)st->mode_lerp_step / (double)DIJUN_TT2_MODE_LERP_STEPS;
	for (c = 0; c < 3; c++)
		out_wp[c] = st->mode_wp_start[c] + (st->mode_wp_target[c] - st->mode_wp_start[c]) * t;
}

/* TrueTone v2 cubic polynomial PCC with W_ref / W_mode scaling & max row-sum normalization */
static inline int dijun_tt2_build_pcc_matrix(double target_cct_k, int is_gallery,
	const uint16_t ref_wp_12b[3], const uint16_t mode_wp_12b[3], double out_m[9])
{
	/* o2s XML DefaultCoeff{0,4,8} & GalleryCoeff{0,4,8} */
	static const double k_default_diag[3][4] = {
		{ -8.14028772e-13,  1.97583127e-08, -1.86243362e-04,  1.61621862e+00 },
		{  1.14279064e-12, -2.41674092e-08,  1.61931018e-04,  6.43383933e-01 },
		{  1.81808172e-12, -4.61958032e-08,  4.26642617e-04, -3.27791308e-01 }
	};
	static const double k_gallery_diag[3][4] = {
		{ -8.14028772e-13,  1.97583127e-08, -1.86243362e-04,  1.61621862e+00 },
		{  1.14279064e-12, -2.41674092e-08,  1.61931018e-04,  6.43383933e-01 },
		{  1.81808172e-12, -4.61958032e-08,  4.26642617e-04, -3.27791308e-01 }
	};
	const double (*coeff)[4] = is_gallery ? k_gallery_diag : k_default_diag;
	double x;
	double w_ref[3] = { 4095.0, 4095.0, 4095.0 };
	double w_mode[3] = { 4095.0, 4095.0, 4095.0 };
	double scaled[9];
	double max_rsum = 0.0;
	int r;
	int c;

	if (out_m == NULL || !dijun_b6_isfinite_d(target_cct_k))
		return -EINVAL;
	x = dijun_b6_clamp_d(target_cct_k, DIJUN_TT2_CCT_MIN_K, DIJUN_TT2_CCT_MAX_K);

	if (ref_wp_12b != NULL && ref_wp_12b[0] > 0u && ref_wp_12b[1] > 0u && ref_wp_12b[2] > 0u) {
		for (c = 0; c < 3; c++)
			w_ref[c] = (double)ref_wp_12b[c];
	}
	if (mode_wp_12b != NULL && mode_wp_12b[0] > 0u && mode_wp_12b[1] > 0u && mode_wp_12b[2] > 0u) {
		for (c = 0; c < 3; c++)
			w_mode[c] = (double)mode_wp_12b[c];
	}

	memset(scaled, 0, sizeof(scaled));
	for (r = 0; r < 3; r++) {
		double poly = ((coeff[r][0] * x + coeff[r][1]) * x + coeff[r][2]) * x + coeff[r][3];
		double rsum;

		if (!dijun_b6_isfinite_d(poly) || poly <= 0.0)
			return -ERANGE;
		scaled[r * 3 + r] = poly * (w_ref[r] / w_mode[r]);
		rsum = scaled[r * 3 + 0] + scaled[r * 3 + 1] + scaled[r * 3 + 2];
		if (!dijun_b6_isfinite_d(rsum))
			return -ERANGE;
		if (rsum > max_rsum)
			max_rsum = rsum;
	}
	if (max_rsum <= 0.0 || !dijun_b6_isfinite_d(max_rsum))
		return -ERANGE;
	for (r = 0; r < 9; r++)
		out_m[r] = scaled[r] / max_rsum;
	return 0;
}

/* 101-level 50K cct_pcc linear interpolation (3000K..8000K) from Q12 table */
static inline int dijun_b6_find_cct_pcc_double(const uint16_t tbl_q12[DIJUN_B6_CCT_PCC_LEVELS][3],
	double cct_k, double out_rgb[3])
{
	double c;
	double pos;
	uint32_t idx;
	double t;
	int ch;

	if (out_rgb == NULL || !dijun_b6_isfinite_d(cct_k))
		return -EINVAL;
	if (tbl_q12 == NULL) {
		out_rgb[0] = 1.0;
		out_rgb[1] = 1.0;
		out_rgb[2] = 1.0;
		return 0;
	}
	c = dijun_b6_clamp_d(cct_k, DIJUN_B6_CCT_PCC_MIN_K, DIJUN_B6_CCT_PCC_MAX_K);
	pos = (c - DIJUN_B6_CCT_PCC_MIN_K) / DIJUN_B6_CCT_PCC_STEP_K;
	idx = (uint32_t)pos;
	if (idx >= DIJUN_B6_CCT_PCC_LEVELS - 1u) {
		idx = DIJUN_B6_CCT_PCC_LEVELS - 1u;
		t = 0.0;
	} else {
		t = pos - (double)idx;
	}
	for (ch = 0; ch < 3; ch++) {
		double v0 = (double)tbl_q12[idx][ch] / 4096.0;
		double v1 = (t > 0.0) ? ((double)tbl_q12[idx + 1u][ch] / 4096.0) : v0;
		double val = v0 * (1.0 - t) + v1 * t;
		if (!dijun_b6_isfinite_d(val) || val <= 0.0)
			return -ERANGE;
		out_rgb[ch] = val;
	}
	return 0;
}

/* PaperMode (paperCoeff0/1/2) + Classic EyeCare white-point invariance matrix:
 *   d_i = (pcc_i * Wp_i) / sum_j(P[i,j] * Wp_j), M_final[i,j] = d_i * P[i,j] */
static inline int dijun_papermode_build_matrix(uint8_t paper_mode,
	uint8_t classic_eyecare_en, double classic_eyecare_cct_k,
	const uint16_t wp_12b[3],
	const uint16_t cct_pcc_tbl_q12[DIJUN_B6_CCT_PCC_LEVELS][3],
	double out_m[9], double out_d_comp[3])
{
	static const double k_paper[3][9] = {
		{ 1.0,   0.0,   0.0,
		  0.0,   1.0,   0.0,
		  0.0,   0.0,   1.0 },
		{ 0.686, 0.262, 0.052,
		  0.146, 0.816, 0.038,
		  0.080, 0.268, 0.652 },
		{ 0.218, 0.693, 0.089,
		  0.218, 0.693, 0.089,
		  0.218, 0.693, 0.089 }
	};
	const double *P;
	double pcc[3] = { 1.0, 1.0, 1.0 };
	double wp[3] = { 4095.0, 4095.0, 4095.0 };
	int i;
	int j;
	int rc;

	if (out_m == NULL)
		return -EINVAL;
	if (paper_mode > 2u)
		return -EINVAL;
	P = k_paper[paper_mode];

	if (classic_eyecare_en != 0u) {
		rc = dijun_b6_find_cct_pcc_double(cct_pcc_tbl_q12, classic_eyecare_cct_k, pcc);
		if (rc != 0)
			return rc;
	}
	if (wp_12b != NULL && wp_12b[0] > 0u && wp_12b[1] > 0u && wp_12b[2] > 0u) {
		for (i = 0; i < 3; i++)
			wp[i] = (double)wp_12b[i];
	}
	if (paper_mode == 0u && classic_eyecare_en == 0u) {
		dijun_b6_mat3_identity(out_m);
		if (out_d_comp != NULL) {
			out_d_comp[0] = 1.0;
			out_d_comp[1] = 1.0;
			out_d_comp[2] = 1.0;
		}
		return 0;
	}

	for (i = 0; i < 3; i++) {
		double row_wp = P[i * 3 + 0] * wp[0] + P[i * 3 + 1] * wp[1] + P[i * 3 + 2] * wp[2];
		double d_i;

		if (!dijun_b6_isfinite_d(row_wp) || row_wp <= 0.0)
			return -ERANGE;
		d_i = (pcc[i] * wp[i]) / row_wp;
		if (!dijun_b6_isfinite_d(d_i))
			return -ERANGE;
		if (out_d_comp != NULL)
			out_d_comp[i] = d_i;
		for (j = 0; j < 3; j++)
			out_m[i * 3 + j] = d_i * P[i * 3 + j];
	}
	return 0;
}

/* Rhythm EyeCare 24h 5-zone piecewise linear target CCT (o2s XML exact equations) */
static inline int dijun_rhythm_target_cct(double local_hour_24, uint8_t app_type,
	uint8_t dark_mode, double *out_cct_k)
{
	/* [app_type][0=rise_m,1=rise_b,2=day,3=pm_m,4=pm_b,5=nt_m,6=nt_b,7=night] */
	static const double k_zones[3][8] = {
		{ 2000.0,  -7500.0, 6500.0, -500.0, 15500.0,  -500.0, 15500.0, 4500.0 },
		{ 2000.0,  -7000.0, 7000.0, -500.0, 16000.0,  -500.0, 16000.0, 5000.0 },
		{ 2500.0, -11000.0, 6500.0, -500.0, 15500.0, -1000.0, 26000.0, 4000.0 }
	};
	const double *z;
	double h;
	double cct;

	if (out_cct_k == NULL || app_type > 2u || !dijun_b6_isfinite_d(local_hour_24))
		return -EINVAL;
	h = fmod(local_hour_24, 24.0);
	if (h < 0.0)
		h += 24.0;
	z = k_zones[app_type];

	if (h < 6.0 || h >= 22.0)
		cct = z[7];
	else if (h < 7.0)
		cct = z[0] * h + z[1];
	else if (h < 18.0)
		cct = z[2];
	else if (h < 21.0)
		cct = z[3] * h + z[4];
	else
		cct = z[5] * h + z[6];

	if (dark_mode != 0u)
		cct = 0.2 * cct + 0.8 * DIJUN_RHY_DARK_TARGET_K;
	*out_cct_k = dijun_b6_clamp_d(cct, 3000.0, 8000.0);
	return 0;
}

/* Rhythm EyeCare cubic polynomial PCC (RhyD65Coeff{0,4,8}, clamped <= 1.0) with 10-step fade */
static inline int dijun_rhythm_build_pcc_matrix(double cct_k, uint32_t fade_step, double out_m[9])
{
	static const double k_rhy_diag[3][4] = {
		{ -4.00003450e-12,  5.61951589e-08, -2.57960340e-04,  1.38717750e+00 },
		{ -2.12156257e-12,  1.38284199e-08,  8.51510779e-05,  4.30724319e-01 },
		{ -1.02424070e-12, -1.42681045e-08,  3.70271866e-04, -5.37531216e-01 }
	};
	double x;
	double alpha;
	int r;

	if (out_m == NULL || !dijun_b6_isfinite_d(cct_k))
		return -EINVAL;
	x = dijun_b6_clamp_d(cct_k, 3000.0, 8000.0);
	alpha = (fade_step >= DIJUN_RHY_FADE_STEPS) ? 1.0 :
		((double)fade_step / (double)DIJUN_RHY_FADE_STEPS);

	dijun_b6_mat3_identity(out_m);
	for (r = 0; r < 3; r++) {
		double poly = ((k_rhy_diag[r][0] * x + k_rhy_diag[r][1]) * x +
			k_rhy_diag[r][2]) * x + k_rhy_diag[r][3];
		if (!dijun_b6_isfinite_d(poly))
			return -ERANGE;
		if (poly > 1.0)
			poly = 1.0;
		if (poly < 0.05)
			poly = 0.05;
		out_m[r * 3 + r] = 1.0 + (poly - 1.0) * alpha;
	}
	return 0;
}

/* Rhythm EyeCare runtime state machine: 4s quadratic CCT smoothing + 10-step fade-in/out */
struct dijun_rhythm_state {
	uint8_t  initialized;
	uint8_t  transitioning;
	uint8_t  fade_step;       /* 0..DIJUN_RHY_FADE_STEPS */
	uint8_t  fade_stepped;
	uint8_t  enabled_prev;
	uint8_t  pad[3];
	uint64_t transition_start_ms;
	uint64_t last_fade_ms;
	double   start_cct_k;
	double   target_cct_k;
	double   cur_cct_k;
};

static inline void dijun_rhythm_state_init(struct dijun_rhythm_state *st)
{
	if (st == NULL)
		return;
	memset(st, 0, sizeof(*st));
	st->initialized = 1u;
	st->start_cct_k = 6500.0;
	st->target_cct_k = 6500.0;
	st->cur_cct_k = 6500.0;
}

static inline int dijun_rhythm_state_update(struct dijun_rhythm_state *st,
	uint8_t enable, uint8_t app_type, uint8_t dark_mode, double local_hour_24,
	uint64_t now_ms)
{
	double tgt_cct = 6500.0;
	int rc;

	if (st == NULL)
		return -EINVAL;
	if (!st->initialized)
		dijun_rhythm_state_init(st);
	if (!enable) {
		st->enabled_prev = 0u;
		st->transitioning = 0u;
		return 0;
	}
	rc = dijun_rhythm_target_cct(local_hour_24, app_type, dark_mode, &tgt_cct);
	if (rc != 0)
		return rc;
	if (!st->enabled_prev) {
		st->enabled_prev = 1u;
		st->start_cct_k = st->cur_cct_k;
		st->target_cct_k = tgt_cct;
		st->transition_start_ms = now_ms;
		st->transitioning = 1u;
		if (st->fade_step == 0u)
			st->fade_step = 1u;
		st->last_fade_ms = now_ms;
		st->fade_stepped = 1u;
		return 1;
	}
	if (fabs(tgt_cct - st->target_cct_k) >= 1.0) {
		st->start_cct_k = st->cur_cct_k;
		st->target_cct_k = tgt_cct;
		st->transition_start_ms = now_ms;
		st->transitioning = 1u;
		return 1;
	}
	return 0;
}

static inline int dijun_rhythm_state_step(struct dijun_rhythm_state *st,
	uint8_t enable, uint64_t now_ms, double out_m[9])
{
	double elapsed_s;

	if (st == NULL || out_m == NULL)
		return -EINVAL;
	if (!st->initialized)
		dijun_rhythm_state_init(st);
	if (st->transitioning) {
		elapsed_s = (now_ms <= st->transition_start_ms) ? 0.0 :
			((double)(now_ms - st->transition_start_ms) / 1000.0);
		st->cur_cct_k = dijun_b6_quad_smooth_cct(st->start_cct_k, st->target_cct_k,
			elapsed_s, 0);
		if (elapsed_s >= DIJUN_RHY_DIMMING_SEC) {
			st->cur_cct_k = st->target_cct_k;
			st->transitioning = 0u;
		}
	}
	if (!st->fade_stepped || now_ms < st->last_fade_ms ||
	    (now_ms - st->last_fade_ms) >= (uint64_t)DIJUN_RHY_STEP_MS) {
		if (enable && st->fade_step < DIJUN_RHY_FADE_STEPS) {
			st->fade_step++;
			st->last_fade_ms = now_ms;
			st->fade_stepped = 1u;
		} else if (!enable && st->fade_step > 0u) {
			st->fade_step--;
			st->last_fade_ms = now_ms;
			st->fade_stepped = 1u;
		}
	}
	if (st->fade_step == 0u) {
		dijun_b6_mat3_identity(out_m);
		return 0;
	}
	return dijun_rhythm_build_pcc_matrix(st->cur_cct_k, (uint32_t)st->fade_step, out_m);
}

/* Unified PCC cascade input (matches SPEC-B6-REF.md §4.2 exact ABI) */
struct dijun_pcc_cascade_input {
	/* TrueTone v2 */
	uint8_t  truetone_en;
	uint8_t  truetone_is_gallery;
	float    lux_fused;
	float    cct_ambient_k;
	uint16_t ref_wp_12b[3];
	uint16_t mode_wp_12b[3];
	/* PaperMode + Classic EyeCare */
	uint8_t  paper_mode;
	uint8_t  classic_eyecare_en;
	uint16_t classic_eyecare_cct_k;
	/* Rhythm EyeCare */
	uint8_t  rhythm_en;
	uint8_t  rhythm_app_type;
	uint8_t  rhythm_dark_mode;
	float    local_hour_24;
};

/* Extended 7-matrix PCC cascade composer:
 *   M_total = M_gamut * M_paper * M_truetone * M_rhythm * M_colortemp
 * Scales by 4096 (Q12 MUL) or 4095 (CSC type==0) and enforces dijun_color_matrix_is_safe(). */
static inline int dijun_b6_eval_pcc_cascade_q12_ex(
	const struct dijun_pcc_cascade_input *in,
	const uint16_t cct_pcc_table_q12[DIJUN_B6_CCT_PCC_LEVELS][3],
	const double m_gamut_opt[9],
	const double m_colortemp_opt[9],
	uint32_t rhythm_fade_step,
	int csc_type0,
	int32_t out_matrix_q12[9],
	double *out_event_20000_gamma_row,
	double *out_event_98000_blue_ratio)
{
	double m_gamut[9];
	double m_paper[9];
	double m_tt[9];
	double m_rhy[9];
	double m_ct[9];
	double m_tot[9];
	double scale;
	int32_t zero_off[3] = { 0, 0, 0 };
	int i;
	int rc;

	if (in == NULL || out_matrix_q12 == NULL)
		return -EINVAL;
	if (!dijun_b6_isfinite_d((double)in->lux_fused) ||
	    !dijun_b6_isfinite_d((double)in->cct_ambient_k) ||
	    !dijun_b6_isfinite_d((double)in->local_hour_24))
		return -EINVAL;

	if (m_gamut_opt != NULL) {
		for (i = 0; i < 9; i++) {
			if (!dijun_b6_isfinite_d(m_gamut_opt[i]))
				return -EINVAL;
			m_gamut[i] = m_gamut_opt[i];
		}
	} else {
		dijun_b6_mat3_identity(m_gamut);
	}
	if (m_colortemp_opt != NULL) {
		for (i = 0; i < 9; i++) {
			if (!dijun_b6_isfinite_d(m_colortemp_opt[i]))
				return -EINVAL;
			m_ct[i] = m_colortemp_opt[i];
		}
	} else {
		dijun_b6_mat3_identity(m_ct);
	}

	/* PaperMode + Classic EyeCare */
	if (in->paper_mode != 0u || in->classic_eyecare_en != 0u) {
		rc = dijun_papermode_build_matrix(in->paper_mode, in->classic_eyecare_en,
			(double)in->classic_eyecare_cct_k, in->mode_wp_12b,
			cct_pcc_table_q12, m_paper, NULL);
		if (rc != 0)
			return rc;
	} else {
		dijun_b6_mat3_identity(m_paper);
	}

	/* TrueTone v2 */
	if (in->truetone_en != 0u) {
		double t_cct = 0.0;
		rc = dijun_tt2_target_cct_from_als((double)in->lux_fused,
			(double)in->cct_ambient_k, NULL, &t_cct, NULL);
		if (rc != 0)
			return rc;
		rc = dijun_tt2_build_pcc_matrix(t_cct, in->truetone_is_gallery ? 1 : 0,
			in->ref_wp_12b, in->mode_wp_12b, m_tt);
		if (rc != 0)
			return rc;
	} else {
		dijun_b6_mat3_identity(m_tt);
	}

	/* Rhythm EyeCare */
	if (in->rhythm_en != 0u) {
		double r_cct = 0.0;
		rc = dijun_rhythm_target_cct((double)in->local_hour_24,
			in->rhythm_app_type, in->rhythm_dark_mode, &r_cct);
		if (rc != 0)
			return rc;
		rc = dijun_rhythm_build_pcc_matrix(r_cct, rhythm_fade_step, m_rhy);
		if (rc != 0)
			return rc;
	} else {
		dijun_b6_mat3_identity(m_rhy);
	}

	/* Fixed cascade order: M_gamut * M_paper * M_truetone * M_rhythm * M_colortemp */
	memcpy(m_tot, m_gamut, sizeof(m_tot));
	dijun_b6_mat3_mul(m_tot, m_paper, m_tot);
	dijun_b6_mat3_mul(m_tot, m_tt, m_tot);
	dijun_b6_mat3_mul(m_tot, m_rhy, m_tot);
	dijun_b6_mat3_mul(m_tot, m_ct, m_tot);

	scale = csc_type0 ? 4095.0 : 4096.0;
	for (i = 0; i < 9; i++) {
		double scaled;
		long rounded;

		if (!dijun_b6_isfinite_d(m_tot[i]))
			return -ERANGE;
		scaled = m_tot[i] * scale;
		if (scaled > (double)DIJUN_COLOR_MAT_MAX || scaled < (double)DIJUN_COLOR_MAT_MIN)
			return -ERANGE;
		rounded = (long)round(scaled);
		out_matrix_q12[i] = (int32_t)rounded;
	}
	if (!dijun_color_matrix_is_safe(out_matrix_q12, zero_off))
		return -ERANGE;

	if (out_event_20000_gamma_row != NULL) {
		double rsum = m_tot[0] + m_tot[1] + m_tot[2];
		*out_event_20000_gamma_row = (rsum > 0.0) ? pow(rsum, 1.0 / 2.2) : 0.0;
	}
	if (out_event_98000_blue_ratio != NULL) {
		double rsum_r = m_tot[0] + m_tot[1] + m_tot[2];
		double rsum_b = m_tot[6] + m_tot[7] + m_tot[8];
		*out_event_98000_blue_ratio = (rsum_r > 0.0) ? (rsum_b / rsum_r) : 0.0;
	}
	return 0;
}

/* Primary SPEC-B6-REF.md §4.2 entry point */
static inline int dijun_b6_eval_pcc_cascade_q12(
	const struct dijun_pcc_cascade_input *in,
	const uint16_t cct_pcc_table_q12[DIJUN_B6_CCT_PCC_LEVELS][3],
	int32_t out_matrix_q12[9])
{
	return dijun_b6_eval_pcc_cascade_q12_ex(in, cct_pcc_table_q12,
		NULL, NULL, DIJUN_RHY_FADE_STEPS, 0, out_matrix_q12, NULL, NULL);
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_TRUETONE_RHYTHM_H */
