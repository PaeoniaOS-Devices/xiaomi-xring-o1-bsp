/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * BYOF (Bring-Your-Own-Files) wrapper for integer piecewise-linear display
 * backlight calibration LUT.
 *
 * No measured OEM panel calibration table is stored in this public repository.
 * Generate `dijun_drm_o2s_bl_lut_byof.h` locally from your own device's panel
 * calibration JSON:
 *
 *   python3 tools/byof/generate_byof_configs.py bl-lut-header \
 *       --panel-json /path/to/panel_bl.json \
 *       --out-header common/display-vdi/src/composer_vdi/dijun_drm_o2s_bl_lut_byof.h
 *
 * When absent, this header falls back cleanly to a generic 4-anchor linear
 * range table (zero floating point, zero libm dependency, zero OEM data).
 */
#ifndef DIJUN_DRM_O2S_BL_LUT_H
#define DIJUN_DRM_O2S_BL_LUT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef DIJUN_O2S_BL_PT_DEFINED
#define DIJUN_O2S_BL_PT_DEFINED
struct dijun_o2s_bl_pt {
	uint32_t nit_mnit;
	uint32_t dbv;
};
#endif

#if defined(__has_include) && __has_include("dijun_drm_o2s_bl_lut_byof.h")
#include "dijun_drm_o2s_bl_lut_byof.h"
#ifndef DIJUN_DRM_O2S_BL_LUT_BYOF_PRESENT
#define DIJUN_DRM_O2S_BL_LUT_BYOF_PRESENT 1
#endif
#else
#define DIJUN_DRM_O2S_BL_LUT_BYOF_PRESENT 0

#define DIJUN_O2S_BL_CAL_POINTS       0u
#define DIJUN_O2S_BL_LUT_COUNT        4u
#define DIJUN_O2S_BL_MIN_NIT_MNIT     2000u    /* Generic 2.0 nit floor */
#define DIJUN_O2S_BL_NORM_MAX_MNIT    750000u  /* Generic 750.0 nit SDR ceiling */
#define DIJUN_O2S_BL_HBM_MIN_MNIT     750100u  /* Generic HBM start */
#define DIJUN_O2S_BL_CAL_MAX_MNIT     3200000u
#define DIJUN_O2S_BL_PEAK_MAX_MNIT    3200000u /* Generic 3200.0 nit peak ceiling */

static inline const struct dijun_o2s_bl_pt *dijun_o2s_bl_lut_table(void)
{
	static const struct dijun_o2s_bl_pt k_generic_lut[DIJUN_O2S_BL_LUT_COUNT] = {
		{ DIJUN_O2S_BL_MIN_NIT_MNIT,     15u },
		{ DIJUN_O2S_BL_NORM_MAX_MNIT,  5460u },
		{ DIJUN_O2S_BL_HBM_MIN_MNIT,   5461u },
		{ DIJUN_O2S_BL_PEAK_MAX_MNIT, 16383u },
	};
	return k_generic_lut;
}
#endif /* __has_include("dijun_drm_o2s_bl_lut_byof.h") */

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
