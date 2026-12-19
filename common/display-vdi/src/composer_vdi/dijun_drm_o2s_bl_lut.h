/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pure-integer piecewise-linear backlight calibration LUT for Xiaomi 15S Pro
 * (dijun / XRING O1 / o2s_42_02_0a_cmd_mode_dsc_dsi_panel).
 *
 * Grounded in OS4.0.5.0 odm/etc/display/xiaomi_o2s_42_02_0a_cmd_mode_dsc_dsi_panel_bl.json
 * (41 measured TargetNit <-> PanelBrCl points, 15..12285; note upstream Xiaomi JSON carries
 *  "product":"xuanyuan" template metadata while residing inside stock dijun odm.img) and
 * display_id_0.xml screenBrightnessMap (16383 -> 3200.0 nit APL peak), plus kernel DTSI
 * dsi-panel-brightness-min-level = <15> (dsi_display.c clamps nonzero 1..14 to 15).
 *
 * Units: nit_mnit = milli-nits (0.001 nit). Zero floating point, zero libm dependency.
 */
#ifndef DIJUN_DRM_O2S_BL_LUT_H
#define DIJUN_DRM_O2S_BL_LUT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct dijun_o2s_bl_pt {
	uint32_t nit_mnit;
	uint32_t dbv;
};

/* 41 calibrated points from odm_o2s_bl.json (indices 0..40) + 16383 APL peak anchor (index 41) */
#define DIJUN_O2S_BL_CAL_POINTS       41u
#define DIJUN_O2S_BL_LUT_COUNT        42u
#define DIJUN_O2S_BL_MIN_NIT_MNIT     2000u    /* DBV 15 */
#define DIJUN_O2S_BL_NORM_MAX_MNIT    740826u  /* DBV 5460 (interpolated between 4779 and 5461) */
#define DIJUN_O2S_BL_HBM_MIN_MNIT     740965u  /* DBV 5461 */
#define DIJUN_O2S_BL_CAL_MAX_MNIT     1664664u /* DBV 12285 */
#define DIJUN_O2S_BL_PEAK_MAX_MNIT    3200000u /* DBV 16383 */

static inline const struct dijun_o2s_bl_pt *dijun_o2s_bl_lut_table(void)
{
	static const struct dijun_o2s_bl_pt k_lut[DIJUN_O2S_BL_LUT_COUNT] = {
		{    2000u,    15u },
		{    3238u,    26u },
		{    3756u,    29u },
		{    6566u,    49u },
		{   11322u,    83u },
		{   14816u,   115u },
		{   18573u,   144u },
		{   28453u,   206u },
		{   41869u,   311u },
		{   48879u,   360u },
		{   56552u,   411u },
		{   68758u,   548u },
		{   72298u,   600u },
		{   81262u,   685u },
		{   96804u,   821u },
		{  115691u,   958u },
		{  136153u,  1094u },
		{  160044u,  1231u },
		{  185974u,  1367u },
		{  210259u,  1640u },
		{  237818u,  1913u },
		{  267306u,  2186u },
		{  300856u,  2459u },
		{  336586u,  2732u },
		{  374205u,  3005u },
		{  416138u,  3278u },
		{  459825u,  3551u },
		{  508977u,  3824u },
		{  561212u,  4095u },
		{  646503u,  4779u },
		{  740965u,  5461u },
		{  814434u,  6144u },
		{  889758u,  6826u },
		{  974762u,  7508u },
		{ 1059521u,  8191u },
		{ 1149301u,  8873u },
		{ 1248830u,  9556u },
		{ 1344864u, 10238u },
		{ 1446793u, 10920u },
		{ 1548454u, 11603u },
		{ 1664664u, 12285u },
		{ 3200000u, 16383u },
	};
	return k_lut;
}

static inline uint32_t dijun_o2s_nit_to_dbv(uint32_t nit_mnit)
{
	const struct dijun_o2s_bl_pt *lut = dijun_o2s_bl_lut_table();
	uint32_t i;

	if (nit_mnit <= lut[0].nit_mnit)
		return lut[0].dbv;
	if (nit_mnit >= lut[DIJUN_O2S_BL_LUT_COUNT - 1u].nit_mnit)
		return lut[DIJUN_O2S_BL_LUT_COUNT - 1u].dbv;
	for (i = 1u; i < DIJUN_O2S_BL_LUT_COUNT; i++) {
		if (nit_mnit <= lut[i].nit_mnit) {
			uint64_t dn = (uint64_t)(nit_mnit - lut[i - 1u].nit_mnit);
			uint64_t sn = (uint64_t)(lut[i].nit_mnit - lut[i - 1u].nit_mnit);
			uint64_t sd = (uint64_t)(lut[i].dbv - lut[i - 1u].dbv);

			if (sn == 0u)
				return lut[i].dbv;
			return lut[i - 1u].dbv + (uint32_t)((dn * sd + sn / 2u) / sn);
		}
	}
	return lut[DIJUN_O2S_BL_LUT_COUNT - 1u].dbv;
}

static inline uint32_t dijun_o2s_dbv_to_nit(uint32_t dbv)
{
	const struct dijun_o2s_bl_pt *lut = dijun_o2s_bl_lut_table();
	uint32_t i;

	if (dbv <= lut[0].dbv)
		return lut[0].nit_mnit;
	if (dbv >= lut[DIJUN_O2S_BL_LUT_COUNT - 1u].dbv)
		return lut[DIJUN_O2S_BL_LUT_COUNT - 1u].nit_mnit;
	for (i = 1u; i < DIJUN_O2S_BL_LUT_COUNT; i++) {
		if (dbv <= lut[i].dbv) {
			uint64_t dd = (uint64_t)(dbv - lut[i - 1u].dbv);
			uint64_t sd = (uint64_t)(lut[i].dbv - lut[i - 1u].dbv);
			uint64_t sn = (uint64_t)(lut[i].nit_mnit - lut[i - 1u].nit_mnit);

			if (sd == 0u)
				return lut[i].nit_mnit;
			return lut[i - 1u].nit_mnit + (uint32_t)((dd * sn + sd / 2u) / sd);
		}
	}
	return lut[DIJUN_O2S_BL_LUT_COUNT - 1u].nit_mnit;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_DRM_O2S_BL_LUT_H */
