/* SPDX-License-Identifier: Apache-2.0
 * dijun_mi_disp_ctrl.c - Production Xiaomi mi_disp feature control dispatcher
 * for DC(8) / DC_BACKLIGHT(18) / GIR(19) / DBI_ENABLE(20) / DBI_RAW(20).
 *
 * Guarantees:
 *   - Strict parameter range validation (zero invalid ioctl/sysfs emission).
 *   - Idempotent dedup: repeated identical desired+hardware state skips kernel writes.
 *   - Re-entrancy guard: nested sync/setter entry is blocked safely (-EALREADY / skip).
 *   - Non-fatal error degradation: transient emit errors preserve clean state without crashing.
 *   - Zero libm, zero abort/assert/exit/chmod/chown.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_mi_disp_ctrl.h"

#include <stddef.h>

static const char g_mi_disp_ctrl_build_tag[] __attribute__((used)) =
	"dijun-mi-disp-ctrl-p2-1a-20261224";

const char *dijun_mi_disp_ctrl_module_tag(void)
{
	return g_mi_disp_ctrl_build_tag;
}

int dijun_mi_disp_ctrl_sync_all(struct dijun_mi_disp_ctrl_state *st,
	int panel_on_active, uint32_t hw_bl, uint32_t bl_max,
	const struct dijun_mi_disp_ctrl_ops *ops, void *user)
{
	int bri_nonzero;
	int any_write = 0;
	uint32_t want_dc;
	uint32_t want_gir;
	uint32_t want_dbi;
	int rc;

	if (st == NULL || ops == NULL || ops->emit_feat == NULL)
		return -EINVAL;
	if (bl_max == 0u || bl_max > 16383u)
		bl_max = 16383u;
	if (st->sync_in_progress != 0u) {
		st->reentrant_skips++;
		return -EALREADY;
	}
	st->sync_in_progress = 1u;
	st->prod_sync_calls++;
	bri_nonzero = (panel_on_active && hw_bl > 0u) ? 1 : 0;

	/* 1. DISP_FEATURE_DC (8): gated on panel ON && BRI > 0 */
	if (st->dc_auto_low_bl != 0u && (st->override_mask & DIJUN_MI_DISP_OVERRIDE_DC) == 0u)
		want_dc = dijun_mi_disp_ctrl_compute_dc_auto(panel_on_active, hw_bl, st->dc_hw_active);
	else
		want_dc = (bri_nonzero && st->dc_desired != 0u) ? 1u : 0u;
	if (want_dc != st->dc_hw_active || (want_dc != 0u && !st->dc_known)) {
		rc = ops->emit_feat(user, DIJUN_DISP_FEATURE_DC, want_dc, DIJUN_MI_DISP_LATCH_DC);
		if (rc == 0) {
			st->dc_hw_active = (uint8_t)want_dc;
			st->dc_known = 1u;
			st->dc_writes++;
			any_write = 1;
		} else {
			st->error_degradations++;
			if (want_dc == 0u)
				st->dc_hw_active = 0u;
		}
	} else {
		st->dedup_skips++;
	}

	/* 2. DISP_FEATURE_DC_BACKLIGHT (18): strictly gated on dc_hw_active && ON && BRI > 0 */
	if (bri_nonzero && st->dc_hw_active != 0u) {
		uint32_t target_dc_bl = st->dc_bl_desired > 0u ? st->dc_bl_desired : hw_bl;

		if (target_dc_bl > bl_max)
			target_dc_bl = bl_max;
		if (!st->dc_bl_known || st->dc_bl_hw_last != target_dc_bl) {
			rc = ops->emit_feat(user, DIJUN_DISP_FEATURE_DC_BACKLIGHT,
				target_dc_bl, DIJUN_MI_DISP_LATCH_DC_BACKLIGHT);
			if (rc == 0) {
				st->dc_bl_hw_last = target_dc_bl;
				st->dc_bl_known = 1u;
				st->dc_bl_writes++;
				any_write = 1;
			} else {
				st->error_degradations++;
			}
		} else {
			st->dedup_skips++;
		}
	} else if (st->dc_bl_known && st->dc_bl_hw_last != 0u) {
		rc = ops->emit_feat(user, DIJUN_DISP_FEATURE_DC_BACKLIGHT,
			0u, DIJUN_MI_DISP_LATCH_DC_BACKLIGHT);
		if (rc == 0) {
			st->dc_bl_writes++;
			any_write = 1;
		} else {
			st->error_degradations++;
		}
		st->dc_bl_hw_last = 0u;
		st->dc_bl_known = 0u;
	} else {
		st->dedup_skips++;
	}

	/* 3. DISP_FEATURE_GIR (19): gated on panel ON && BRI > 0 */
	want_gir = dijun_mi_disp_ctrl_compute_gir(st->gir_policy, panel_on_active,
		hw_bl, st->gir_hw_active);
	if (want_gir != st->gir_hw_active || (want_gir != 0u && !st->gir_known)) {
		rc = ops->emit_feat(user, DIJUN_DISP_FEATURE_GIR, want_gir, DIJUN_MI_DISP_LATCH_GIR);
		if (rc == 0) {
			st->gir_hw_active = (uint8_t)want_gir;
			st->gir_known = 1u;
			st->gir_writes++;
			any_write = 1;
		} else {
			st->error_degradations++;
			if (want_gir == 0u)
				st->gir_hw_active = 0u;
		}
	} else {
		st->dedup_skips++;
	}

	/* 4. DISP_FEATURE_DBI (20): manual raw override takes precedence until cleared */
	if (panel_on_active && st->dbi_raw_override_val >= DIJUN_MI_DISP_DBI_TEMP_MIN)
		want_dbi = (uint32_t)st->dbi_raw_override_val;
	else
		want_dbi = (panel_on_active && st->dbi_enabled != 0u) ?
			dijun_mi_disp_ctrl_dbi_val_for_band(st->dbi_band) : DIJUN_MI_DISP_DBI_OFF;
	if (want_dbi != (uint32_t)st->dbi_hw_val || (want_dbi != 0u && !st->dbi_known)) {
		rc = ops->emit_feat(user, DIJUN_DISP_FEATURE_DBI, want_dbi, DIJUN_MI_DISP_LATCH_DBI);
		if (rc == 0) {
			st->dbi_hw_val = (uint16_t)want_dbi;
			st->dbi_known = 1u;
			st->dbi_writes++;
			any_write = 1;
		} else {
			st->error_degradations++;
			if (want_dbi == DIJUN_MI_DISP_DBI_OFF)
				st->dbi_hw_val = DIJUN_MI_DISP_DBI_OFF;
		}
	} else {
		st->dedup_skips++;
	}

	st->sync_in_progress = 0u;
	if (any_write && ops->on_hw_changed != NULL)
		ops->on_hw_changed(user, st, hw_bl);
	return 0;
}

int dijun_mi_disp_ctrl_dispatch_setter(struct dijun_mi_disp_ctrl_state *st,
	enum dijun_mi_disp_setter_op op, uint32_t val,
	int panel_on_active, uint32_t hw_bl, uint32_t bl_max,
	const struct dijun_mi_disp_ctrl_ops *ops, void *user)
{
	int rc;

	if (st == NULL || ops == NULL || ops->emit_feat == NULL)
		return -EINVAL;
	if (bl_max == 0u || bl_max > 16383u)
		bl_max = 16383u;
	if (st->sync_in_progress != 0u) {
		st->reentrant_skips++;
		return -EALREADY;
	}

	switch (op) {
	case DIJUN_MI_DISP_SETTER_DC:
		if (val > 1u)
			return -EINVAL;
		st->dc_setter_calls++;
		if ((st->override_mask & DIJUN_MI_DISP_OVERRIDE_DC) != 0u &&
		    st->dc_auto_low_bl == 0u && st->dc_desired == (uint8_t)val &&
		    st->dc_known != 0u &&
		    st->dc_hw_active == (uint8_t)((panel_on_active && hw_bl > 0u && val != 0u) ? 1u : 0u)) {
			st->dedup_skips++;
			return 0;
		}
		st->override_mask |= DIJUN_MI_DISP_OVERRIDE_DC;
		st->dc_auto_low_bl = 0u;
		st->dc_desired = (uint8_t)val;
		(void)dijun_mi_disp_ctrl_sync_all(st, panel_on_active, hw_bl, bl_max, ops, user);
		return 0;

	case DIJUN_MI_DISP_SETTER_DC_BACKLIGHT:
		if (val > bl_max)
			return -EINVAL;
		st->dc_bl_setter_calls++;
		if ((st->override_mask & DIJUN_MI_DISP_OVERRIDE_DC_BL) != 0u &&
		    st->dc_bl_desired == val &&
		    ((!panel_on_active || hw_bl == 0u || st->dc_hw_active == 0u) ?
		     (!st->dc_bl_known || st->dc_bl_hw_last == 0u) :
		     (st->dc_bl_known != 0u && st->dc_bl_hw_last == (val > 0u ? val : hw_bl)))) {
			st->dedup_skips++;
			return 0;
		}
		st->override_mask |= DIJUN_MI_DISP_OVERRIDE_DC_BL;
		st->dc_bl_desired = val;
		(void)dijun_mi_disp_ctrl_sync_all(st, panel_on_active, hw_bl, bl_max, ops, user);
		return 0;

	case DIJUN_MI_DISP_SETTER_GIR_POLICY:
		if (val > DIJUN_MI_DISP_GIR_POLICY_AUTO_BL)
			return -EINVAL;
		st->gir_setter_calls++;
		if ((st->override_mask & DIJUN_MI_DISP_OVERRIDE_GIR) != 0u &&
		    st->gir_policy == (uint8_t)val && st->gir_known != 0u &&
		    st->gir_hw_active == (uint8_t)dijun_mi_disp_ctrl_compute_gir(
		        (uint8_t)val, panel_on_active, hw_bl, st->gir_hw_active)) {
			st->dedup_skips++;
			return 0;
		}
		st->override_mask |= DIJUN_MI_DISP_OVERRIDE_GIR;
		st->gir_policy = (uint8_t)val;
		(void)dijun_mi_disp_ctrl_sync_all(st, panel_on_active, hw_bl, bl_max, ops, user);
		return 0;

	case DIJUN_MI_DISP_SETTER_DBI_ENABLE:
		if (val > 1u)
			return -EINVAL;
		st->dbi_en_setter_calls++;
		st->override_mask |= DIJUN_MI_DISP_OVERRIDE_DBI;
		st->dbi_enabled = (uint8_t)val;
		st->dbi_raw_override_val = 0u;
		if (val == 0u)
			st->dbi_band = DIJUN_MI_DISP_DBI_BAND_OFF;
		(void)dijun_mi_disp_ctrl_sync_all(st, panel_on_active, hw_bl, bl_max, ops, user);
		return 0;

	case DIJUN_MI_DISP_SETTER_DBI_RAW:
		if (dijun_mi_disp_ctrl_validate_param(DIJUN_DISP_FEATURE_DBI, val) != 0)
			return -EINVAL;
		if (!panel_on_active && val != DIJUN_MI_DISP_DBI_OFF)
			return -EAGAIN;
		st->dbi_raw_setter_calls++;
		if (val >= DIJUN_MI_DISP_DBI_TEMP_MIN)
			st->dbi_raw_override_val = (uint16_t)val;
		else if (panel_on_active)
			st->dbi_raw_override_val = 0u;
		if (st->dbi_known && st->dbi_hw_val == (uint16_t)val) {
			st->dedup_skips++;
			return 0;
		}
		st->sync_in_progress = 1u;
		rc = ops->emit_feat(user, DIJUN_DISP_FEATURE_DBI, val, DIJUN_MI_DISP_LATCH_DBI);
		if (rc == 0) {
			st->dbi_hw_val = (uint16_t)val;
			st->dbi_known = 1u;
			st->dbi_writes++;
		} else {
			st->error_degradations++;
		}
		st->sync_in_progress = 0u;
		if (rc == 0 && ops->on_hw_changed != NULL)
			ops->on_hw_changed(user, st, hw_bl);
		return rc;

	default:
		return -EINVAL;
	}
}

int dijun_mi_disp_ctrl_update_board_temp_mc(struct dijun_mi_disp_ctrl_state *st,
	int32_t temp_mc, int panel_on_active,
	const struct dijun_mi_disp_ctrl_ops *ops, void *user)
{
	int next_warm;
	uint32_t want_dbi;
	int rc = 0;

	if (st == NULL || temp_mc < -40000 || temp_mc > 120000)
		return -EINVAL;
	if (!st->apl_initialized) {
		st->apl_initialized = 1u;
		st->apl_cur_val = (uint8_t)DIJUN_MI_DISP_APL_OFF;
		st->apl_target_val = (uint8_t)DIJUN_MI_DISP_APL_OFF;
	}
	st->board_temp_mc = temp_mc;
	if (!st->board_temp_valid) {
		next_warm = (temp_mc >= DIJUN_MI_DISP_BOARD_TEMP_THRESH_MC) ? 1 : 0;
		st->board_temp_valid = 1u;
	} else {
		next_warm = st->board_dbi_warm ? 1 : 0;
		if (!next_warm &&
		    temp_mc >= (DIJUN_MI_DISP_BOARD_TEMP_THRESH_MC + DIJUN_MI_DISP_BOARD_TEMP_HYST_MC))
			next_warm = 1;
		else if (next_warm &&
		         temp_mc <= (DIJUN_MI_DISP_BOARD_TEMP_THRESH_MC - DIJUN_MI_DISP_BOARD_TEMP_HYST_MC))
			next_warm = 0;
	}
	st->board_dbi_warm = (uint8_t)next_warm;
	st->apl_target_val = next_warm ?
		(uint8_t)DIJUN_MI_DISP_APL_OFF : (uint8_t)DIJUN_MI_DISP_APL_ON;
	want_dbi = panel_on_active ?
		(next_warm ? DIJUN_MI_DISP_BOARD_DBI_WARM_VAL : DIJUN_MI_DISP_BOARD_DBI_COLD_VAL) :
		DIJUN_MI_DISP_DBI_OFF;

	/* Preserve explicit manual dbi_raw overrides and active >=32C shell-thermal bands. */
	if (ops != NULL && ops->emit_feat != NULL &&
	    st->dbi_raw_override_val < DIJUN_MI_DISP_DBI_TEMP_MIN &&
	    !(st->dbi_temp_valid && st->dbi_band != DIJUN_MI_DISP_DBI_BAND_OFF) &&
	    (!st->dbi_known || (uint32_t)st->dbi_hw_val != want_dbi)) {
		rc = ops->emit_feat(user, DIJUN_DISP_FEATURE_DBI, want_dbi, DIJUN_MI_DISP_LATCH_DBI);
		if (rc == 0) {
			st->dbi_hw_val = (uint16_t)want_dbi;
			st->dbi_known = 1u;
			st->dbi_writes++;
		} else {
			st->error_degradations++;
		}
	}
	return rc;
}

int dijun_mi_disp_ctrl_step_apl_dimming(struct dijun_mi_disp_ctrl_state *st,
	uint64_t now_ms, int panel_on_active,
	const struct dijun_mi_disp_ctrl_ops *ops, void *user)
{
	uint8_t target;
	uint8_t next;
	int rc;

	if (st == NULL)
		return -EINVAL;
	if (!st->apl_initialized) {
		st->apl_initialized = 1u;
		st->apl_cur_val = (uint8_t)DIJUN_MI_DISP_APL_OFF;
		st->apl_target_val = (uint8_t)DIJUN_MI_DISP_APL_OFF;
	}
	target = panel_on_active ? st->apl_target_val : (uint8_t)DIJUN_MI_DISP_APL_OFF;
	if (st->apl_cur_val == target)
		return 0;
	if (st->apl_stepped != 0u && now_ms >= st->apl_last_step_ms &&
	    (now_ms - st->apl_last_step_ms) < (uint64_t)DIJUN_MI_DISP_APL_STEP_MS)
		return 0;
	next = (st->apl_cur_val < target) ?
		(uint8_t)(st->apl_cur_val + 1u) : (uint8_t)(st->apl_cur_val - 1u);
	if (ops != NULL && ops->emit_feat != NULL) {
		rc = ops->emit_feat(user, DIJUN_DISP_FEATURE_APL_DIMMING,
			(uint32_t)next, DIJUN_MI_DISP_LATCH_APL_DIMMING);
		if (rc != 0) {
			st->error_degradations++;
			return rc;
		}
		st->apl_writes++;
	}
	st->apl_cur_val = next;
	st->apl_last_step_ms = now_ms;
	st->apl_stepped = 1u;
	return 1;
}
