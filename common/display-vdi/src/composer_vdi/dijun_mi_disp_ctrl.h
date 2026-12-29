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
#define DIJUN_MI_DISP_LATCH_APL_DIMMING   (1u << 6)
#define DIJUN_MI_DISP_LATCH_HBM           (1u << 7)
#define DIJUN_MI_DISP_LATCH_FLAT_MODE     (1u << 8)

/* o2s board_sensor_temp hysteresis & APL_DIMMING(36) 16ms stepping constants */
#define DIJUN_MI_DISP_BOARD_TEMP_THRESH_MC 25000
#define DIJUN_MI_DISP_BOARD_TEMP_HYST_MC   251
#define DIJUN_MI_DISP_BOARD_DBI_COLD_VAL   20u
#define DIJUN_MI_DISP_BOARD_DBI_WARM_VAL   25u
#define DIJUN_MI_DISP_APL_STEP_MS          16u
#define DIJUN_MI_DISP_APL_MIN              0u
#define DIJUN_MI_DISP_APL_MAX              254u

/* Explicit caller override bits so runtime boot defaults never clobber explicit setter calls */
#define DIJUN_MI_DISP_OVERRIDE_DC         (1u << 0)
#define DIJUN_MI_DISP_OVERRIDE_DC_BL      (1u << 1)
#define DIJUN_MI_DISP_OVERRIDE_GIR        (1u << 2)
#define DIJUN_MI_DISP_OVERRIDE_DBI        (1u << 3)

#define DIJUN_MI_DISP_POLICY_PATH_DEFAULT "/data/vendor/display/mi_disp_policy.conf"
#define DIJUN_MI_DISP_POLICY_ENV_KEY      "DIJUN_MI_DISP_POLICY_PATH"
#define DIJUN_MI_DISP_THERMAL_ENV_KEY     "DIJUN_MI_DISP_THERMAL_PATH"
#define DIJUN_MI_DISP_BOARD_TEMP_ENV_KEY  "DIJUN_MI_DISP_BOARD_TEMP_PATH"
#define DIJUN_MI_DISP_BOARD_TEMP_PATH_DEF "/sys/class/thermal/thermal_message/board_sensor_temp"
#define DIJUN_MI_DISP_THERMAL_CLASS_DIR   "/sys/class/thermal"
#define DIJUN_MI_DISP_THERMAL_TARGET_TYPE "shell-thermal"
#define DIJUN_MI_DISP_THERMAL_MAX_ZONES   96u
#define DIJUN_MI_DISP_THERMAL_POLL_MS     5000ULL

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
	uint8_t override_mask;       /* DIJUN_MI_DISP_OVERRIDE_* explicit caller overrides */
	uint8_t prod_policy_applied; /* 1 once production defaults/policy loaded on boot/power_on */
	uint8_t dbi_temp_valid;      /* 1 once a real thermal sensor reading has been observed */
	uint8_t dc_auto_low_bl;      /* 1 = default auto low-DBV (<=411/460) DC dimming when no override */
	uint64_t dbi_last_poll_ms;
	uint32_t prod_sync_calls;
	uint32_t dc_setter_calls;
	uint32_t dc_bl_setter_calls;
	uint32_t gir_setter_calls;
	uint32_t dbi_en_setter_calls;
	uint32_t dbi_raw_setter_calls;
	uint8_t dbi_thermal_zone_cached; /* 0 = uncached; 1..96 = matched shell-thermal zone + 1 */
	uint8_t sync_in_progress;        /* Re-entrancy guard for sync_all / setter dispatch */
	uint16_t dbi_raw_override_val;   /* 0 = auto thermal band; 20..52 = explicit manual raw override */
	uint32_t dedup_skips;            /* Idempotent identical-state setter/sync skips */
	uint32_t reentrant_skips;        /* Blocked re-entrant sync/setter attempts */
	uint32_t error_degradations;     /* Non-fatal hardware emit failures degraded safely */
	/* Wave H2 B-6 o2s board_sensor_temp (25000mC/251mC) & APL_DIMMING(36) 16ms state */
	int32_t  board_temp_mc;
	uint8_t  board_temp_valid;
	uint8_t  board_dbi_warm;
	uint8_t  apl_initialized;
	uint8_t  apl_cur_val;            /* 0=ON .. 254=OFF */
	uint8_t  apl_target_val;
	uint8_t  apl_stepped;
	uint8_t  b6_pad[2];
	uint64_t apl_last_step_ms;
	uint32_t apl_writes;
	uint32_t silent_unhandled_skips;
};

enum dijun_mi_disp_setter_op {
	DIJUN_MI_DISP_SETTER_DC           = 1u, /* DISP_FEATURE_DC (8) */
	DIJUN_MI_DISP_SETTER_DC_BACKLIGHT = 2u, /* DISP_FEATURE_DC_BACKLIGHT (18) */
	DIJUN_MI_DISP_SETTER_GIR_POLICY   = 3u, /* DISP_FEATURE_GIR (19) */
	DIJUN_MI_DISP_SETTER_DBI_ENABLE   = 4u, /* DISP_FEATURE_DBI (20) auto enable */
	DIJUN_MI_DISP_SETTER_DBI_RAW      = 5u, /* DISP_FEATURE_DBI (20) manual raw value */
};

struct dijun_mi_disp_ctrl_ops {
	int (*emit_feat)(void *user, uint32_t feat_id, uint32_t val, uint32_t latch_bit);
	void (*on_hw_changed)(void *user, const struct dijun_mi_disp_ctrl_state *st, uint32_t hw_bl);
};

/* Kernel-unhandled notification features (GAMUT=32, COLORMODE_NOTIFY=33, SPATIAL_DAP_STATUS=34):
 * keep silent / single-latched with zero false error logs. */
static inline int dijun_mi_disp_is_unhandled_kernel_feat(uint32_t feature_id)
{
	return (feature_id == DIJUN_DISP_FEATURE_GAMUT ||
		feature_id == DIJUN_DISP_FEATURE_COLORMODE_NOTIFY ||
		feature_id == DIJUN_DISP_FEATURE_SPATIAL_DAP_STATUS) ? 1 : 0;
}

/* Strict per-feature value validator shared by disp_param sysfs & ioctl paths */
static inline int dijun_mi_disp_ctrl_validate_param(uint32_t feature_id, uint32_t val)
{
	switch (feature_id) {
	case DIJUN_DISP_FEATURE_HBM:
	case DIJUN_DISP_FEATURE_FLAT_MODE:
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
	case DIJUN_DISP_FEATURE_APL_DIMMING:
		return (val <= DIJUN_MI_DISP_APL_MAX) ? 0 : -EINVAL;
	default:
		return -EINVAL;
	}
}

/* Compute auto low-brightness DC dimming state (0|1) anchored at o2s DBV 411/460 hysteresis */
static inline uint32_t dijun_mi_disp_ctrl_compute_dc_auto(int panel_on_active,
	uint32_t hw_bl, uint8_t cur_hw_dc)
{
	if (!panel_on_active || hw_bl == 0u)
		return 0u;
	if (hw_bl <= DIJUN_MI_DISP_GIR_LOW_BL_ON_DBV)
		return 1u;
	if (hw_bl > DIJUN_MI_DISP_GIR_LOW_BL_OFF_DBV)
		return 0u;
	return cur_hw_dc ? 1u : 0u;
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

/* Standalone compilation unit & production dispatcher exported from dijun_mi_disp_ctrl.c */
const char *dijun_mi_disp_ctrl_module_tag(void);
int dijun_mi_disp_ctrl_sync_all(struct dijun_mi_disp_ctrl_state *st,
	int panel_on_active, uint32_t hw_bl, uint32_t bl_max,
	const struct dijun_mi_disp_ctrl_ops *ops, void *user);
int dijun_mi_disp_ctrl_dispatch_setter(struct dijun_mi_disp_ctrl_state *st,
	enum dijun_mi_disp_setter_op op, uint32_t val,
	int panel_on_active, uint32_t hw_bl, uint32_t bl_max,
	const struct dijun_mi_disp_ctrl_ops *ops, void *user);

/* Wave H2 B-6 o2s board_sensor_temp (25000 mC / 251 mC deadband) -> DBI(20) 20/25
 * and 16ms single-step APL_DIMMING(36) [0..254] state machine. */
int dijun_mi_disp_ctrl_update_board_temp_mc(struct dijun_mi_disp_ctrl_state *st,
	int32_t temp_mc, int panel_on_active,
	const struct dijun_mi_disp_ctrl_ops *ops, void *user);
int dijun_mi_disp_ctrl_step_apl_dimming(struct dijun_mi_disp_ctrl_state *st,
	uint64_t now_ms, int panel_on_active,
	const struct dijun_mi_disp_ctrl_ops *ops, void *user);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_MI_DISP_CTRL_H */
