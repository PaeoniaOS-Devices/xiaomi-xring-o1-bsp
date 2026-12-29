/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * dijun_eyecare_sre_3dlut.h - Independent Wave H2 B-6 17x17x17 (4913-vertex,
 * 12-bit [0..4095]) PostPQ 3DLUT vertex transforms:
 *   1. SRE CIE 1976 Lab/LCH skin-tone protected saturation boost (C* >= 10 -> +2.0)
 *   2. Qingshan 3DLUT EyeCare (4-coeff blue regression, asymmetric 3-zone power
 *      CCT offset, idx % 307 == 0 gray-axis exemption, level < 50 linear blend)
 *
 * Hard invariant:
 *   When both sre_lch_en == 0 and qingshan_en == 0, ZERO vertices are touched
 *   so Xiaomi Multi-Screen Same-Color output remains 0-LSB bit-identical.
 */
#ifndef DIJUN_EYECARE_SRE_3DLUT_H
#define DIJUN_EYECARE_SRE_3DLUT_H

#include <errno.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>

#include "dijun_truetone_rhythm.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_B6_3DLUT_POINTS      4913u /* 17 * 17 * 17 */
#define DIJUN_B6_3DLUT_VALUES      14739u /* 4913 * 3 */
#define DIJUN_B6_3DLUT_GRAY_STRIDE 307u /* 17^2 + 17 + 1 */
#define DIJUN_B6_3DLUT_MAX_12B     4095.0

/* SRE CIE 1976 Lab transfer helpers */
static inline double dijun_sre_lab_f(double t)
{
	const double eps = 0.0088564517;
	if (t > eps)
		return cbrt(t);
	return 7.787037 * t + (16.0 / 116.0);
}

static inline double dijun_sre_lab_f_inv(double t)
{
	const double thresh = 6.0 / 29.0;
	if (t > thresh)
		return t * t * t;
	return (t - (16.0 / 116.0)) / 7.787037;
}

static inline int dijun_sre_is_skin_tone_12b(uint16_t r12, uint16_t g12, uint16_t b12)
{
	double r8 = (double)r12 / 16.0;
	double g8 = (double)g12 / 16.0;
	double b8 = (double)b12 / 16.0;
	double mx;
	double mn;
	double diff;
	double hue;

	if (!(r8 > g8 && g8 > b8))
		return 0;
	if (r8 < 91.0 || g8 < 51.0 || b8 < 31.0)
		return 0;
	if (!((r8 / g8) > 1.0 && (r8 / g8) < 2.0))
		return 0;
	if (!((r8 - g8) > 15.0 && (r8 - g8) < 80.0))
		return 0;

	mx = r8;
	mn = b8;
	diff = mx - mn;
	if (diff <= 0.0)
		return 0;
	hue = 60.0 * fmod((g8 - b8) / diff, 6.0);
	if (hue < 0.0)
		hue += 360.0;
	return (hue > 0.0 && hue <= 40.0) ? 1 : 0;
}

static inline int dijun_3dlut_apply_sre_lch(uint16_t lut_14739[DIJUN_B6_3DLUT_VALUES],
	float delta_c)
{
	/* o2s XML sreMatrixRGB2XYZn / sreMatrixXYZ2RGB & sreWhitePointBL / 500 */
	static const double k_rgb2xyz[3][3] = {
		{ 0.5407, 0.2277, 0.1997 },
		{ 0.2482, 0.6832, 0.0685 },
		{ 0.0002, 0.0491, 1.1776 }
	};
	static const double k_xyz2rgb[3][3] = {
		{  2.5228, -0.9423, -0.4074 },
		{ -0.8390,  1.7829,  0.0239 },
		{  0.0317, -0.0673,  0.8450 }
	};
	static const double k_wp[3] = { 0.968, 1.000, 1.226 };
	double dc = (double)delta_c;
	uint32_t idx;

	if (lut_14739 == NULL)
		return -EINVAL;
	if (!dijun_b6_isfinite_d(dc) || dc < -20.0 || dc > 20.0)
		return -EINVAL;
	if (dc == 0.0)
		return 0;

	for (idx = 0u; idx < DIJUN_B6_3DLUT_POINTS; idx++) {
		uint32_t base = idx * 3u;
		uint16_t r12 = lut_14739[base + 0u];
		uint16_t g12 = lut_14739[base + 1u];
		uint16_t b12 = lut_14739[base + 2u];
		double lin[3];
		double xyz[3];
		double fx, fy, fz;
		double L, a, b, C, h;
		double C2, a2, b2;
		double fy2, fx2, fz2;
		double xyz2[3];
		int ch;

		if (r12 > 4095u) r12 = 4095u;
		if (g12 > 4095u) g12 = 4095u;
		if (b12 > 4095u) b12 = 4095u;
		if (dijun_sre_is_skin_tone_12b(r12, g12, b12))
			continue; /* exact Delta = 0 skin-tone protection */

		lin[0] = pow((double)r12 / DIJUN_B6_3DLUT_MAX_12B, 2.2);
		lin[1] = pow((double)g12 / DIJUN_B6_3DLUT_MAX_12B, 2.2);
		lin[2] = pow((double)b12 / DIJUN_B6_3DLUT_MAX_12B, 2.2);

		for (ch = 0; ch < 3; ch++) {
			xyz[ch] = k_rgb2xyz[ch][0] * lin[0] +
				k_rgb2xyz[ch][1] * lin[1] +
				k_rgb2xyz[ch][2] * lin[2];
		}
		fx = dijun_sre_lab_f(xyz[0] / k_wp[0]);
		fy = dijun_sre_lab_f(xyz[1] / k_wp[1]);
		fz = dijun_sre_lab_f(xyz[2] / k_wp[2]);
		L = 116.0 * fy - 16.0;
		a = 500.0 * (fx - fy);
		b = 200.0 * (fy - fz);
		C = hypot(a, b);
		if (C < 10.0)
			continue;

		h = atan2(b, a);
		C2 = C + dc;
		if (C2 < 0.0)
			C2 = 0.0;
		a2 = C2 * cos(h);
		b2 = C2 * sin(h);
		fy2 = (L + 16.0) / 116.0;
		fx2 = fy2 + a2 / 500.0;
		fz2 = fy2 - b2 / 200.0;
		xyz2[0] = dijun_sre_lab_f_inv(fx2) * k_wp[0];
		xyz2[1] = dijun_sre_lab_f_inv(fy2) * k_wp[1];
		xyz2[2] = dijun_sre_lab_f_inv(fz2) * k_wp[2];

		for (ch = 0; ch < 3; ch++) {
			double out_lin = k_xyz2rgb[ch][0] * xyz2[0] +
				k_xyz2rgb[ch][1] * xyz2[1] +
				k_xyz2rgb[ch][2] * xyz2[2];
			double clamped = dijun_b6_clamp_d(out_lin, 0.0, 1.0);
			double out_d = round(pow(clamped, 1.0 / 2.2) * DIJUN_B6_3DLUT_MAX_12B);
			int32_t out_i = (int32_t)out_d;
			if (out_i < 0)
				out_i = 0;
			else if (out_i > 4095)
				out_i = 4095;
			lut_14739[base + (uint32_t)ch] = (uint16_t)out_i;
		}
	}
	return 0;
}

static inline int dijun_3dlut_apply_qingshan_eyecare(
	uint16_t lut_14739[DIJUN_B6_3DLUT_VALUES],
	uint8_t level,
	uint8_t google_gray_exempt,
	const uint16_t cct_pcc_table_q12[DIJUN_B6_CCT_PCC_LEVELS][3])
{
	/* o2s XML eyeCare constants */
	const double start_level = 50.0;
	const double max_level = 255.0;
	const double min_cct = 4000.0;
	const double max_cct = 5700.0;
	const double gamma_val = 2.2;
	const double inv_gamma = 1.0 / 2.2;
	const double min_blue = -42.08847191;
	const double max_blue = 176.4140532;
	const double low_blue = 50.0;
	const double high_blue = 70.0;
	const double up_bound = 500.0;
	const double low_bound = 100.0;
	const double low_pow = 3.0;
	const double high_pow = 0.333;
	double cct_base;
	uint32_t idx;

	if (lut_14739 == NULL)
		return -EINVAL;
	if (level == 0u)
		return 0;
	if (level >= (uint8_t)start_level) {
		uint32_t num = (uint32_t)(max_cct - min_cct) * (uint32_t)(level - 50u);
		cct_base = max_cct - (double)(num / (uint32_t)(max_level - start_level));
	} else {
		cct_base = max_cct;
	}

	for (idx = 0u; idx < DIJUN_B6_3DLUT_POINTS; idx++) {
		uint32_t base = idx * 3u;
		double c_lin[3];
		double blue;
		double cct_v;
		double pcc[3];
		double c1[3];
		double mx;
		int ch;

		if (google_gray_exempt != 0u && (idx % DIJUN_B6_3DLUT_GRAY_STRIDE) == 0u)
			continue; /* gray-axis diagonal exempt */

		for (ch = 0; ch < 3; ch++) {
			uint16_t raw = lut_14739[base + (uint32_t)ch];
			if (raw > 4095u)
				raw = 4095u;
			c_lin[ch] = 4096.0 * pow((double)raw / DIJUN_B6_3DLUT_MAX_12B, gamma_val);
		}
		blue = 65.10712114 +
			0.02718118 * c_lin[2] -
			0.01309338 * c_lin[1] -
			0.01308381 * c_lin[0];
		if (blue < low_blue) {
			double ratio = dijun_b6_clamp_d((blue - min_blue) / (low_blue - min_blue), 0.0, 1.0);
			cct_v = floor((cct_base + up_bound) - up_bound * pow(ratio, low_pow));
		} else if (blue > high_blue) {
			double ratio = dijun_b6_clamp_d((blue - high_blue) / (max_blue - high_blue), 0.0, 1.0);
			cct_v = floor(cct_base - low_bound * pow(ratio, high_pow));
		} else {
			cct_v = cct_base;
		}
		if (dijun_b6_find_cct_pcc_double(cct_pcc_table_q12, cct_v, pcc) != 0)
			return -ERANGE;

		mx = DIJUN_B6_3DLUT_MAX_12B;
		for (ch = 0; ch < 3; ch++) {
			c1[ch] = pcc[ch] * c_lin[ch];
			if (c1[ch] > mx)
				mx = c1[ch];
		}
		for (ch = 0; ch < 3; ch++) {
			double u_c = floor((floor((c1[ch] / mx) * DIJUN_B6_3DLUT_MAX_12B) / mx) * 4096.0);
			double out_d;
			int32_t out_i;

			if ((double)level < start_level)
				u_c = c_lin[ch] + (u_c - c_lin[ch]) * ((double)level / start_level);
			u_c = dijun_b6_clamp_d(u_c, 0.0, 4096.0);
			out_d = floor(DIJUN_B6_3DLUT_MAX_12B * pow(u_c / 4096.0, inv_gamma));
			out_i = (int32_t)out_d;
			if (out_i < 0)
				out_i = 0;
			else if (out_i > 4095)
				out_i = 4095;
			lut_14739[base + (uint32_t)ch] = (uint16_t)out_i;
		}
	}
	return 0;
}

/* Primary SPEC-B6-REF.md §4.2 3DLUT hook (strictly 0-LSB no-op when both disabled) */
static inline int dijun_b6_transform_3dlut_inplace(
	uint16_t lut_14739[DIJUN_B6_3DLUT_VALUES],
	uint8_t sre_lch_en,
	float sre_delta_c,
	uint8_t qingshan_en,
	uint8_t qingshan_level,
	uint8_t google_gray_exempt,
	const uint16_t cct_pcc_table_q12[DIJUN_B6_CCT_PCC_LEVELS][3])
{
	int rc;

	if (lut_14739 == NULL)
		return -EINVAL;
	if (sre_lch_en == 0u && (qingshan_en == 0u || qingshan_level == 0u))
		return 0; /* 0-LSB bit-exact passthrough for Xiaomi Multi-Screen Same-Color */

	if (sre_lch_en != 0u) {
		rc = dijun_3dlut_apply_sre_lch(lut_14739, sre_delta_c);
		if (rc != 0)
			return rc;
	}
	if (qingshan_en != 0u && qingshan_level != 0u) {
		rc = dijun_3dlut_apply_qingshan_eyecare(lut_14739, qingshan_level,
			google_gray_exempt, cct_pcc_table_q12);
		if (rc != 0)
			return rc;
	}
	return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_EYECARE_SRE_3DLUT_H */
