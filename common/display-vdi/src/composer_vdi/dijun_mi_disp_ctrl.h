/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * dijun_mi_disp_ctrl.h - Kernel-verified Xiaomi mi_disp feature control module
 * for GIR (19), DC (8), DC_BACKLIGHT (18), and DBI (20) thermal drift compensation.
 *
 * Grounded in XRING O1 kernel mi_disp.h & mi_dsi_panel.c (O2S_PANEL_PA):
 *   - DISP_FEATURE_DC (8):            0=off, 1=on (mi_dsi_panel.c:1735)
 *   - DISP_FEATURE_DC_BACKLIGHT (18): 0..16383, gated on dc_mode==1 && ON && BRI>0
 *   - DISP_FEATURE_GIR (19):          enum gir_mode {0=OFF, 1=ON}, optional low-bl auto mode
 *   - DISP_FEATURE_DBI (20):          0=off or 20..52 degC (O2S_PANEL_PA live 5 bands:
 *                                     <32=OFF, 32..35=32, 36..39=36, 40..44=40, >=45=45)
 *
 * Strict invariants:
 *   - Out-of-range values rejected with -EINVAL (zero invalid emission to kernel).
 *   - Power/backlight guard: zero non-zero emission when external, powered_off,
 *     DOZE/DOZE_SUSPEND, or BRI==0 (for DC/DC_BACKLIGHT/GIR).
 *   - -EINVAL / -EOPNOTSUPP / -ENOTTY latches per-feature unsupported bit once.
 *   - Zero libm, zero chmod/fchmod/abort/assert/exit; all hot paths static inline so
 *     legacy display-vdi build harnesses remain 100% link-compatible.
 */
#ifndef DIJUN_MI_DISP_CTRL_H
#define DIJUN_MI_DISP_CTRL_H

#include <errno.h>
#include <stdint.h>

#include "uapi/dijun_drm_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Unsupported feature latch bits inside struct dijun_vdi::mi_disp_feat_unsupported_mask
 * (bits 0 and 1 are reserved for PEAK_HDR_MODE=27 and SPATIAL_DAP_STATUS=34). */
#define DIJUN_MI_DISP_LATCH_DC            (1u << 2)
#define DIJUN_MI_DISP_LATCH_DC_BACKLIGHT  (1u << 3)
#define DIJUN_MI_DISP_LATCH_GIR           (1u << 4)
#define DIJUN_MI_DISP_LATCH_DBI           (1u << 5)

/* GIR low-brightness auto hysteresis thresholds (anchored at o2s IC dimming DBV 411) */
#define DIJUN_MI_DISP_GIR_LOW_BL_ON_DBV   411u
#define DIJUN_MI_DISP_GIR_LOW_BL_OFF_DBV  460u

enum dijun_mi_disp_gir_policy {
	DIJUN_MI_DISP_GIR_POLICY_OFF     = 0, /* Explicit OFF (default Fail-Closed) */
	DIJUN_MI_DISP_GIR_POLICY_ON      = 1, /* Explicit ON when panel ON & BRI > 0 */
	DIJUN_MI_DISP_GIR_POLICY_AUTO_BL = 2, /* Auto ON for 0 < DBV <= 411, OFF > 460 */
};

/* Kernel O2S_PANEL_PA DBI temperature bands (mi_dsi_panel.c:1263-1273) */
enum dijun_mi_disp_dbi_band {
	DIJUN_MI_DISP_DBI_BAND_OFF   = 0, /* < 32 C -> emit 0 */
	DIJUN_MI_DISP_DBI_BAND_32_36 = 1, /* 32..35 C -> emit 32 */
	DIJUN_MI_DISP_DBI_BAND_36_40 = 2, /* 36..39 C -> emit 36 */
	DIJUN_MI_DISP_DBI_BAND_40_44 = 3, /* 40..44 C -> emit 40 */
	DIJUN_MI_DISP_DBI_BAND_45_UP = 4, /* >= 45 C -> emit 45 */
};

struct dijun_mi_disp_ctrl_state {
	uint8_t dc_desired;          /* 0 or 1 */
	uint8_t dc_hw_active;        /* 0 or 1 */
	uint8_t dc_known;
	uint8_t gir_policy;          /* enum dijun_mi_disp_gir_policy */
	uint8_t gir_hw_active;       /* 0 or 1 */
	uint8_t gir_known;
	uint8_t dbi_enabled;         /* 0 or 1 */
	uint8_t dbi_band;            /* enum dijun_mi_disp_dbi_band */
	uint32_t dc_bl_desired;      /* 0..16383 */
	uint32_t dc_bl_hw_last;      /* 0..16383 */
	uint8_t dc_bl_known;
	uint8_t dbi_known;
	uint16_t dbi_hw_val;         /* 0 or 20..52 */
	int32_t dbi_last_temp_c;
	uint32_t dc_writes;
	uint32_t dc_bl_writes;
	uint32_t gir_writes;
	uint32_t dbi_writes;
};

/* Strict per-feature value validator shared by disp_param sysfs & ioctl paths */
static inline int dijun_mi_disp_ctrl_validate_param(uint32_t feature_id, uint32_t val)
{
	switch (feature_id) {
	case DIJUN_DISP_FEATURE_DC:
		return (val == 0u || val == 1u) ? 0 : -EINVAL;
	case DIJUN_DISP_FEATURE_DC_BACKLIGHT:
		return (val <= 16383u) ? 0 : -EINVAL;
	case DIJUN_DISP_FEATURE_GIR:
		return (val == DIJUN_MI_DISP_GIR_OFF || val == DIJUN_MI_DISP_GIR_ON) ? 0 : -EINVAL;
	case DIJUN_DISP_FEATURE_DBI:
		if (val == DIJUN_MI_DISP_DBI_OFF)
			return 0;
		return (val >= DIJUN_MI_DISP_DBI_TEMP_MIN && val <= DIJUN_MI_DISP_DBI_TEMP_MAX) ?
			0 : -EINVAL;
	default:
		return -EINVAL;
	}
}

/* Compute target GIR hardware state (0|1) given policy, panel ON+BRI>0, and hw_bl */
static inline uint32_t dijun_mi_disp_ctrl_compute_gir(uint8_t policy,
	int panel_on_active, uint32_t hw_bl, uint8_t cur_hw_gir)
{
	if (!panel_on_active || hw_bl == 0u)
		return DIJUN_MI_DISP_GIR_OFF;
	if (policy == DIJUN_MI_DISP_GIR_POLICY_ON)
		return DIJUN_MI_DISP_GIR_ON;
	if (policy == DIJUN_MI_DISP_GIR_POLICY_AUTO_BL) {
		if (hw_bl <= DIJUN_MI_DISP_GIR_LOW_BL_ON_DBV)
			return DIJUN_MI_DISP_GIR_ON;
		if (hw_bl > DIJUN_MI_DISP_GIR_LOW_BL_OFF_DBV)
			return DIJUN_MI_DISP_GIR_OFF;
		return cur_hw_gir ? DIJUN_MI_DISP_GIR_ON : DIJUN_MI_DISP_GIR_OFF;
	}
	return DIJUN_MI_DISP_GIR_OFF;
}

/* Map temperature (degC) to O2S_PANEL_PA DBI band with 2 degC downward hysteresis */
static inline uint8_t dijun_mi_disp_ctrl_dbi_band_for_temp(int32_t temp_c, uint8_t prev_band)
{
	uint8_t band = prev_band;

	if (band > DIJUN_MI_DISP_DBI_BAND_45_UP)
		band = DIJUN_MI_DISP_DBI_BAND_OFF;

	/* Upward transitions hit exact kernel thresholds: 32, 36, 40, 45 C */
	if (temp_c >= 45)
		return DIJUN_MI_DISP_DBI_BAND_45_UP;
	if (temp_c >= 40) {
		if (band == DIJUN_MI_DISP_DBI_BAND_45_UP && temp_c >= 43)
			return DIJUN_MI_DISP_DBI_BAND_45_UP;
		return DIJUN_MI_DISP_DBI_BAND_40_44;
	}
	if (temp_c >= 36) {
		if (band >= DIJUN_MI_DISP_DBI_BAND_40_44 && temp_c >= 38)
			return DIJUN_MI_DISP_DBI_BAND_40_44;
		return DIJUN_MI_DISP_DBI_BAND_36_40;
	}
	if (temp_c >= 32) {
		if (band >= DIJUN_MI_DISP_DBI_BAND_36_40 && temp_c >= 34)
			return DIJUN_MI_DISP_DBI_BAND_36_40;
		return DIJUN_MI_DISP_DBI_BAND_32_36;
	}
	/* Below 32 C: hold band 32_36 until <= 29 C (2 degC hysteresis below 32) */
	if (band >= DIJUN_MI_DISP_DBI_BAND_32_36 && temp_c >= 30)
		return DIJUN_MI_DISP_DBI_BAND_32_36;
	return DIJUN_MI_DISP_DBI_BAND_OFF;
}

/* Canonical kernel feature_val emitted for each O2S_PANEL_PA DBI band */
static inline uint32_t dijun_mi_disp_ctrl_dbi_val_for_band(uint8_t band)
{
	switch (band) {
	case DIJUN_MI_DISP_DBI_BAND_32_36:
		return 32u;
	case DIJUN_MI_DISP_DBI_BAND_36_40:
		return 36u;
	case DIJUN_MI_DISP_DBI_BAND_40_44:
		return 40u;
	case DIJUN_MI_DISP_DBI_BAND_45_UP:
		return 45u;
	case DIJUN_MI_DISP_DBI_BAND_OFF:
	default:
		return DIJUN_MI_DISP_DBI_OFF;
	}
}

/* Standalone compilation unit anchor exported from dijun_mi_disp_ctrl.c */
const char *dijun_mi_disp_ctrl_module_tag(void);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_MI_DISP_CTRL_H */
