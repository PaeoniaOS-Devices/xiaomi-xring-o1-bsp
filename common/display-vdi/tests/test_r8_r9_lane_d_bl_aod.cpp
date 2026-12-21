/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Host 3-mode unit test for R8-r9 Lane D BYOF/generic backlight LUT & AOD gate:
 *   - Exhaustive forward monotonicity over all level in [0..65535]
 *   - Exhaustive inverse monotonicity over all hw in [0..16383]
 *   - Dynamic LUT anchor calibration round-trips (4-anchor linear fallback or local BYOF header)
 *   - Exact endpoints (0->0, 1->15, 57800->5460, 57801->5461, 65535->16383)
 *   - Reduced/edge hw_max scaling & clamping (0, 10, 15, 1000, 4095, 5460, 8191, 16383, 99999)
 *   - AOD gate precedence (force_off, oled_blank.lock, pocket_guard, enable=, persist.dijun.aod.enable)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_drm.h"
#include "dijun_drm_o2s_bl_lut.h"
#include "mock_state.h"

extern "C" struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t dev_id);

namespace {

int g_pass = 0;
int g_fail = 0;

void Check(bool cond, const char *msg)
{
	if (cond) {
		++g_pass;
	} else {
		++g_fail;
		std::fprintf(stderr, "FAIL: %s\n", msg);
	}
}

void TestBacklightLut()
{
	const struct dijun_o2s_bl_pt *lut = dijun_o2s_bl_lut_table();
	bool lut_strict = (DIJUN_O2S_BL_LUT_COUNT >= 2u);
	for (uint32_t i = 1u; i < DIJUN_O2S_BL_LUT_COUNT; ++i) {
		if (lut[i].nit_mnit <= lut[i - 1u].nit_mnit || lut[i].dbv <= lut[i - 1u].dbv) {
			lut_strict = false;
			break;
		}
	}
	Check(lut_strict && lut[0].dbv == 15u &&
	      lut[DIJUN_O2S_BL_LUT_COUNT - 1u].dbv == 16383u,
		"B1: LUT strictly increasing with exact dynamic 15..16383 endpoints (zero OOB)");

	bool anchor_ok = true;
	for (uint32_t i = 0u; i < DIJUN_O2S_BL_LUT_COUNT; ++i) {
		if (dijun_o2s_nit_to_dbv(lut[i].nit_mnit) != lut[i].dbv ||
		    dijun_o2s_dbv_to_nit(lut[i].dbv) != lut[i].nit_mnit) {
			anchor_ok = false;
			break;
		}
	}
	Check(anchor_ok, "B1b: every LUT anchor round-trips nit <-> dbv exactly");

	/* Exact map_to_hw endpoints */
	Check(DIJUN_BL_NORMAL_MIN == 15u, "B2: DIJUN_BL_NORMAL_MIN == 15u (o2s DTSI)");
	Check(dijun_vdi_backlight_map_to_hw(0u, 16383u) == 0u, "B2: 0 -> 0");
	Check(dijun_vdi_backlight_map_to_hw(1u, 16383u) == 15u, "B2: 1 -> 15");
	Check(dijun_vdi_backlight_map_to_hw(57800u, 16383u) == 5460u, "B2: 57800 -> 5460");
	Check(dijun_vdi_backlight_map_to_hw(57801u, 16383u) == 5461u, "B2: 57801 -> 5461");
	Check(dijun_vdi_backlight_map_to_hw(65535u, 16383u) == 16383u, "B2: 65535 -> 16383");
	Check(dijun_vdi_backlight_map_to_hw(100000u, 16383u) == 16383u, "B2: >65535 clamped -> 16383");

	const uint32_t mid_hw = dijun_vdi_backlight_map_to_hw(28900u, 16383u);
	const uint32_t hbm_mid_hw = dijun_vdi_backlight_map_to_hw(61668u, 16383u);
#if DIJUN_DRM_O2S_BL_LUT_BYOF_PRESENT
	Check(DIJUN_O2S_BL_CAL_POINTS >= 2u, "B1c: BYOF header defines >= 2 calibration points");
	const uint32_t norm_dbv_rt = dijun_o2s_nit_to_dbv(DIJUN_O2S_BL_NORM_MAX_MNIT);
	const uint32_t norm_nit_rt = dijun_o2s_dbv_to_nit(5460u);
	const uint32_t norm_nit_diff = (norm_nit_rt >= DIJUN_O2S_BL_NORM_MAX_MNIT)
		? (norm_nit_rt - DIJUN_O2S_BL_NORM_MAX_MNIT)
		: (DIJUN_O2S_BL_NORM_MAX_MNIT - norm_nit_rt);
	Check(norm_dbv_rt >= 5459u && norm_dbv_rt <= 5461u && norm_nit_diff <= 200u,
		"B1d: BYOF normal-max anchor consistent near DBV 5460");
	Check(mid_hw > 15u && mid_hw < 5460u,
		"B3: BYOF midpoint strictly inside normal range (15, 5460)");
	Check(hbm_mid_hw > 5461u && hbm_mid_hw < 16383u,
		"B3b: BYOF HBM midpoint strictly inside HBM range (5461, 16383)");
#else
	Check(DIJUN_O2S_BL_CAL_POINTS == 0u && DIJUN_O2S_BL_LUT_COUNT == 4u &&
	      lut[1].dbv == 5460u && lut[2].dbv == 5461u,
		"B1c: generic fallback uses exact 4-anchor linear table (15/5460/5461/16383)");
	Check(dijun_o2s_nit_to_dbv(DIJUN_O2S_BL_NORM_MAX_MNIT) == 5460u &&
	      dijun_o2s_dbv_to_nit(5460u) == DIJUN_O2S_BL_NORM_MAX_MNIT,
		"B1d: generic normal-max anchor round-trips DBV 5460 exactly");
	Check(mid_hw >= 2736u && mid_hw <= 2739u,
		"B3: generic linear midpoint matches 15..5460 interpolation (~2737)");
	Check(hbm_mid_hw >= 10920u && hbm_mid_hw <= 10924u,
		"B3b: generic linear HBM midpoint matches 5461..16383 interpolation (~10922)");
#endif

	/* Exhaustive forward & inverse monotonicity for multiple hw_max values */
	const uint32_t hw_maxes[] = { 1u, 10u, 15u, 1000u, 4095u, 5460u, 8191u, 16383u, 99999u };
	for (uint32_t hm : hw_maxes) {
		uint32_t prev = 0u;
		bool fwd_ok = true;
		const uint32_t eff_max = hm > 16383u ? 16383u : hm;
		for (uint32_t lvl = 0u; lvl <= 65535u; ++lvl) {
			uint32_t hw = dijun_vdi_backlight_map_to_hw(lvl, hm);
			if (lvl == 0u && hw != 0u) fwd_ok = false;
			if (lvl > 0u && hw == 0u) fwd_ok = false;
			if (hw < prev || hw > eff_max) fwd_ok = false;
			prev = hw;
		}
		if (dijun_vdi_backlight_map_to_hw(65535u, hm) != eff_max) fwd_ok = false;
		Check(fwd_ok, "B4: exhaustive forward monotonicity across 0..65535");

		prev = 0u;
		bool inv_ok = true;
		for (uint32_t hw = 0u; hw <= eff_max; ++hw) {
			uint32_t lvl = dijun_vdi_backlight_map_from_hw(hw, hm);
			if (hw == 0u && lvl != 0u) inv_ok = false;
			if (hw > 0u && lvl == 0u) inv_ok = false;
			if (lvl < prev || lvl > 65535u) inv_ok = false;
			prev = lvl;
		}
		Check(inv_ok, "B5: exhaustive inverse monotonicity across 0..eff_max");
	}
	Check(dijun_vdi_backlight_map_to_hw(100u, 0u) == 0u &&
	      dijun_vdi_backlight_map_from_hw(100u, 0u) == 0u, "B6: hw_max=0 -> 0");

	/* Inverse -> forward exact round-trip for every valid hw DBV in [15..16383] */
	uint32_t max_err = 0u;
	for (uint32_t hw = 15u; hw <= 16383u; ++hw) {
		uint32_t lvl = dijun_vdi_backlight_map_from_hw(hw, 16383u);
		uint32_t hw2 = dijun_vdi_backlight_map_to_hw(lvl, 16383u);
		uint32_t err = (hw2 >= hw) ? (hw2 - hw) : (hw - hw2);
		if (err > max_err) max_err = err;
	}
	Check(max_err <= 2u, "B7: full-range hw -> level -> hw round-trip error <= 2 DBV");
}

void TestAodGateAndNativeFrame()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_o2s_10modes = 1;
	mock_set_now_ms(50000);
	std::vector<OHOS::HDI::Display::Composer::V1_0::DisplayModeInfo> modes;
	Check(OHOS::HDI::Display::Composer::GetDisplaySupportedModes(0u, modes) == 0 && !modes.empty(),
		"A1: GetDisplaySupportedModes ok");
	struct dijun_vdi *v = dijun_vdi_get_kms_for_test(0u);
	Check(v != nullptr, "A1b: dijun_vdi_get_kms_for_test(0) ok");
	if (!v) return;
	v->settle_ms = 0u;

	/* Default omitted enable= without native frame -> stays OFF */
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"force_off=0\nmax_hw_bl=327\nmax_dwell_ms=180000\ndoze_mode=lbm\n");
	g_mock.mock_aod_enable_param_present = 0;
	g_mock.mock_oled_blank_lock_present = 0;
	mock_set_native_aod_disable(0);
	v->native_aod_frame_active = 0u;
	Check(dijun_vdi_aod_is_enabled(v) == 0, "A2: omitted enable= without native frame is OFF");

	/* force_off=1 overrides everything including native frame */
	v->native_aod_frame_active = 1u;
	Check(dijun_vdi_aod_is_enabled(v) == 1, "A3: native_aod_frame_active enables AOD when enable= omitted");
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"force_off=1\nmax_hw_bl=327\n");
	Check(dijun_vdi_aod_is_enabled(v) == 0, "A4: force_off=1 strictly blocks native AOD");

	/* oled_blank.lock overrides everything */
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"force_off=0\nmax_hw_bl=327\n");
	g_mock.mock_oled_blank_lock_present = 1;
	Check(dijun_vdi_aod_is_enabled(v) == 0, "A5: oled_blank.lock strictly blocks native AOD");
	g_mock.mock_oled_blank_lock_present = 0;

	/* persist.dijun.aod.enable=0 blocks even with native_aod_frame_active */
	g_mock.mock_aod_enable_param_present = 1;
	std::snprintf(g_mock.mock_aod_enable_param_val, sizeof(g_mock.mock_aod_enable_param_val), "0");
	Check(dijun_vdi_aod_is_enabled(v) == 0, "A6: persist.dijun.aod.enable=0 blocks native AOD");
	g_mock.mock_aod_enable_param_present = 0;

	/* pocket_guard blocks enter_hw_aod_gram even with native frame */
	v->aod_pocket_occluded = 1u;
	struct dijun_aod_ipc_msg msg {};
	msg.magic = DIJUN_AOD_IPC_MAGIC;
	msg.version = DIJUN_AOD_IPC_VERSION;
	msg.cmd = DIJUN_AOD_CMD_NATIVE_FRAME;
	msg.shift_step = 7u;
	(void)dijun_vdi_aod_apply_ipc(v, &msg);
	Check(std::strstr(g_mock.last_hilog_mirror, "aod-native-frame-drop") != nullptr,
		"A7: pocket_guard drops NATIVE_FRAME and emits mirror log");
	v->aod_pocket_occluded = 0u;
	v->native_aod_frame_active = 0u;
}

} // namespace

int main()
{
	TestBacklightLut();
	TestAodGateAndNativeFrame();
	std::printf("LANE_D_BL_AOD pass=%d fail=%d\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
