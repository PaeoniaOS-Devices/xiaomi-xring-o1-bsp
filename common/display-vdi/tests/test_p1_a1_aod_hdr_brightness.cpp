/* SPDX-License-Identifier: Apache-2.0
 *
 * P1-A1 anti-regression suite (Normal / ASan+UBSan+LSan / TSan):
 *   1. AOD HBM (60 nit, 51 3F FF) default & legacy factory v2 promotion,
 *      while preserving explicit non-factory doze_mode=lbm / doze_mode=lbm_force.
 *   2. AOD DOZE / DOZE_SUSPEND -> OFF eliminates pre-off brightness=0 in DOZE
 *      ("[W]not allow set backlight zero in DOZE") and post-off spurious writes
 *      ("[E]panel is not initialized!" / "failed to set backlight, panel is uninitialized"),
 *      while still enforcing strict BRI=0 retry on any non-zero residual.
 *   3. Per-frame HDR metadata un-latch on SDR return (HdrHeadroom=1.0, empty
 *      GainmapMetadata / HdrDynamicMetadata / HdrStaticMetadata, MetadataType=0,
 *      BrightnessNit=0).
 *   4. Async direct-unlocked SetDisplayBacklight updates kms.cur_backlight_level
 *      and kms.last_hw_bl_dbv immediately (no stale brightness jump).
 */
#include <cmath>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_drm.h"
#include "mock_state.h"

extern "C" {
struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t devId);
int32_t dijun_vdi_get_layer_is_hdr_for_test(uint32_t devId, uint32_t layerId);
}

using namespace OHOS::HDI::Display::Composer;

namespace {

int g_pass = 0;
int g_fail = 0;

void Check(bool cond, const char *label)
{
	if (cond) {
		g_pass++;
	} else {
		g_fail++;
		std::fprintf(stderr, "[FAIL] %s\n", label);
	}
}

std::vector<int8_t> PackFloat(float f)
{
	std::vector<int8_t> v(sizeof(float));
	std::memcpy(v.data(), &f, sizeof(float));
	return v;
}

std::vector<int8_t> PackI32(int32_t x)
{
	std::vector<int8_t> v(sizeof(int32_t));
	std::memcpy(v.data(), &x, sizeof(int32_t));
	return v;
}

std::vector<int8_t> PackU32(uint32_t x)
{
	std::vector<int8_t> v(sizeof(uint32_t));
	std::memcpy(v.data(), &x, sizeof(uint32_t));
	return v;
}

void TestAodHbmDefaultAndCleanExit()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_o2s_10modes = 1;
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 0; /* 6.18 xring-modules direct doze_brightness sysfs */
	mock_set_now_ms(100000);

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T1a: init & power_on");
	v.settle_ms = 0u;
	v.aod_settle_us = 100u;
	v.wake_bl_gate_armed = 0u;
	v.bootanim_window_closed = 1;

	/* T1a: Untouched r4p9_hw_aod_ondemand_v2 factory aod.conf promotes LBM -> HBM (60 nit) */
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"version=r4p9_hw_aod_ondemand_v2\nforce_off=0\nmax_hw_bl=327\nmax_dwell_ms=180000\ndoze_mode=lbm\n");
	v.native_aod_frame_active = 1u;
	Check(dijun_vdi_aod_is_enabled(&v) == 1 &&
		v.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM,
		"T1a: untouched r4p9_hw_aod_ondemand_v2 factory aod.conf promotes to HBM (60 nit)");

	/* T1b: Explicit doze_mode=lbm_force overrides to LBM (5 nit) */
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"version=r4p9_hw_aod_ondemand_v2\nforce_off=0\nmax_hw_bl=327\nmax_dwell_ms=180000\ndoze_mode=lbm_force\n");
	Check(dijun_vdi_aod_is_enabled(&v) == 1 &&
		v.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_LBM,
		"T1b: explicit doze_mode=lbm_force honors LBM (5 nit)");

	/* T1c: Non-factory user aod.conf with enable=1 + doze_mode=lbm honors LBM */
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=1\nforce_off=0\nmax_hw_bl=327\nmax_dwell_ms=180000\ndoze_mode=lbm\n");
	Check(dijun_vdi_aod_is_enabled(&v) == 1 &&
		v.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_LBM,
		"T1c: explicit enable=1 + doze_mode=lbm honors LBM");

	/* T1d: Omitted doze_mode defaults to HBM (60 nit) */
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=1\nforce_off=0\nmax_hw_bl=327\nmax_dwell_ms=180000\n");
	Check(dijun_vdi_aod_is_enabled(&v) == 1 &&
		v.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM,
		"T1d: omitted doze_mode defaults to HBM (60 nit)");

	/* T2a: Enter 1Hz GRAM DOZE_SUSPEND in HBM -> clean exit via power_off emits 0 bl writes
	 * in DOZE and 0 post-off panel-uninitialized writes (0 retries, 0 warnings). */
	Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 && g_mock.backlight_hw == 0u,
		"T2a: screen-off sets backlight_hw=0 before DOZE");
	Check(dijun_vdi_enter_hw_aod_gram(&v) == 0 &&
		v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM &&
		g_mock.backlight_hw == 0u,
		"T2a: entered 1Hz GRAM DOZE_SUSPEND in HBM (60 nit)");

	/* T1e (P1-4): Indoor ALS_PROX (50 lux / 200 lux) from dijun_smart_aod_daemon MUST NOT
	 * downgrade AOD to 5 nit LBM unless doze_mode=lbm_force is explicitly configured! */
	{
		struct dijun_aod_ipc_msg als50{};
		als50.magic = DIJUN_AOD_IPC_MAGIC;
		als50.version = DIJUN_AOD_IPC_VERSION;
		als50.cmd = DIJUN_AOD_CMD_ALS_PROX;
		als50.ambient_lux = 50u;
		Check(dijun_vdi_aod_apply_ipc(&v, &als50) == 0 &&
			v.aod_ambient_lux == 50u &&
			v.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM &&
			g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM,
			"T1e: indoor ALS_PROX 50 lux preserves 60 nit HBM (no 5 nit blue-purple drop)");

		als50.ambient_lux = 200u;
		Check(dijun_vdi_aod_apply_ipc(&v, &als50) == 0 &&
			v.aod_ambient_lux == 200u &&
			v.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM &&
			g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM,
			"T1e: indoor ALS_PROX 200 lux preserves 60 nit HBM");
	}

	const int blWritesBefore = g_mock.backlight_writes;
	const int offWritesBefore = g_mock.backlight_writes_while_panel_off;
	const uint32_t retriesBefore = v.post_off_bl_retry_count;
	const uint32_t warnsBefore = v.post_off_bl_residual_warn_count;

	Check(dijun_vdi_power_off(&v) == 0 &&
		v.power_mode == DPU_POWER_MODE_OFF &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL &&
		g_mock.backlight_hw == 0u,
		"T2a: DOZE_SUSPEND -> OFF completed cleanly");
	Check(g_mock.backlight_writes == blWritesBefore,
		"T2a: zero doomed brightness=0 writes while in DOZE/DOZE_SUSPEND");
	Check(g_mock.backlight_writes_while_panel_off == offWritesBefore,
		"T2a: zero post-off panel-uninitialized brightness writes when readback already 0");
	Check(v.post_off_bl_retry_count == retriesBefore &&
		v.post_off_bl_residual_warn_count == warnsBefore,
		"T2a: zero post-off retry / residual warn on clean DOZE_SUSPEND -> OFF");

	/* T2b: IPC DWELL_EXPIRE from DOZE_SUSPEND also has zero pre-off & post-off bl writes */
	Check(dijun_vdi_power_on(&v) == 0 &&
		dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		dijun_vdi_enter_hw_aod_gram(&v) == 0 &&
		v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND,
		"T2b: re-enter DOZE_SUSPEND in HBM");
	const int blWritesIpc = g_mock.backlight_writes;
	const int offWritesIpc = g_mock.backlight_writes_while_panel_off;
	struct dijun_aod_ipc_msg expMsg{};
	expMsg.magic = DIJUN_AOD_IPC_MAGIC;
	expMsg.version = DIJUN_AOD_IPC_VERSION;
	expMsg.cmd = DIJUN_AOD_CMD_DWELL_EXPIRE;
	Check(dijun_vdi_aod_apply_ipc(&v, &expMsg) == 0 &&
		v.power_mode == DPU_POWER_MODE_OFF &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL &&
		g_mock.backlight_hw == 0u &&
		g_mock.backlight_writes == blWritesIpc &&
		g_mock.backlight_writes_while_panel_off == offWritesIpc,
		"T2b: DWELL_EXPIRE exits DOZE_SUSPEND cleanly with 0 spurious bl writes");

	/* T2c: Safety redline: if residual backlight_hw != 0 survives OFF, verify_post_off_backlight_zero
	 * MUST still catch it and force it back to 0! */
	Check(dijun_vdi_power_on(&v) == 0 &&
		dijun_vdi_enter_hw_aod_gram(&v) == 0,
		"T2c: re-enter DOZE_SUSPEND for residual redline check");
	g_mock.backlight_hw = 300u; /* simulate stuck non-zero residual */
	Check(dijun_vdi_power_off(&v) == 0 &&
		g_mock.backlight_hw == 0u &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
		"T2c: stuck residual backlight_hw=300 is strictly detected and cleared to 0");

	/* T1f (P1-4): Untouched factory v2 aod.conf also resists indoor ALS_PROX 50 lux drop,
	 * while explicit doze_mode=lbm_force STILL permits 1600 lux -> HBM -> 50 lux -> LBM. */
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"version=r4p9_hw_aod_ondemand_v2\nforce_off=0\nmax_hw_bl=327\nmax_dwell_ms=180000\ndoze_mode=lbm\n");
	v.native_aod_frame_active = 1u;
	Check(dijun_vdi_power_on(&v) == 0 &&
		dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		dijun_vdi_enter_hw_aod_gram(&v) == 0 &&
		v.aod_explicit_lbm_force == 0u &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM,
		"T1f: factory v2 template enters DOZE_SUSPEND in HBM with lbm_force=0");
	{
		struct dijun_aod_ipc_msg als{};
		als.magic = DIJUN_AOD_IPC_MAGIC;
		als.version = DIJUN_AOD_IPC_VERSION;
		als.cmd = DIJUN_AOD_CMD_ALS_PROX;
		als.ambient_lux = 50u;
		Check(dijun_vdi_aod_apply_ipc(&v, &als) == 0 &&
			v.aod_pref_doze_bl_mode == DIJUN_DOZE_BL_HBM &&
			g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM,
			"T1f: factory v2 + ALS_PROX 50 lux stays HBM (60 nit)");
	}
	Check(dijun_vdi_power_off(&v) == 0, "T1f: power_off factory v2");

	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"version=r4p9_hw_aod_ondemand_v2\nforce_off=0\nmax_hw_bl=327\nmax_dwell_ms=180000\ndoze_mode=lbm_force\n");
	Check(dijun_vdi_power_on(&v) == 0 &&
		dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		dijun_vdi_enter_hw_aod_gram(&v) == 0 &&
		v.aod_explicit_lbm_force == 1u &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM,
		"T1f: explicit doze_mode=lbm_force sets lbm_force=1 and starts in LBM");
	{
		struct dijun_aod_ipc_msg als{};
		als.magic = DIJUN_AOD_IPC_MAGIC;
		als.version = DIJUN_AOD_IPC_VERSION;
		als.cmd = DIJUN_AOD_CMD_ALS_PROX;
		als.ambient_lux = 1600u;
		Check(dijun_vdi_aod_apply_ipc(&v, &als) == 0 &&
			g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM,
			"T1f: lbm_force outdoor 1600 lux promotes to HBM");
		als.ambient_lux = 50u;
		Check(dijun_vdi_aod_apply_ipc(&v, &als) == 0 &&
			g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM,
			"T1f: lbm_force indoor 50 lux returns to LBM as explicitly opted in");
	}
	Check(dijun_vdi_power_off(&v) == 0, "T1f: power_off lbm_force");

	dijun_vdi_fini(&v);
}

void TestHdrUnlatchAndAsyncBacklightSync()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_o2s_10modes = 1;
	mock_set_now_ms(200000);

	std::vector<V1_0::DisplayModeInfo> modes;
	Check(GetDisplaySupportedModes(0u, modes) == 0 && !modes.empty(), "T3: GetDisplaySupportedModes");
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T3: SetDisplayPowerStatus(ON)");
	struct dijun_vdi *kms = dijun_vdi_get_kms_for_test(0u);
	Check(kms != nullptr, "T3: dijun_vdi_get_kms_for_test(0)");
	if (!kms)
		return;
	kms->wake_bl_gate_armed = 0u;
	kms->bootanim_window_closed = 1;

	V1_0::LayerInfo linfo{};
	linfo.width = 1440;
	linfo.height = 3200;
	linfo.type = V1_0::LAYER_TYPE_GRAPHIC;
	linfo.bpp = 32;
	linfo.pixFormat = V1_0::PIXEL_FMT_RGBA_8888;
	uint32_t lid = 0u;
	Check(CreateLayer(0u, linfo, lid) == 0, "T3: CreateLayer");

	/* T3a: HdrHeadroom=4.0f latches HDR, HdrHeadroom=1.0f cleanly un-latches back to SDR */
	Check(SetLayerPerFrameParameter(0u, lid, "HdrHeadroom", PackFloat(4.0f)) == 0 &&
		kms->hdr_meta_active == 1 && kms->peak_hdr_mode != 0u,
		"T3a: HdrHeadroom=4.0f activates HDR metadata & peak HDR");
	Check(SetLayerPerFrameParameter(0u, lid, "HdrHeadroom", PackFloat(1.0f)) == 0 &&
		kms->hdr_meta_active == 0 && kms->peak_hdr_mode == 0u &&
		kms->ultrahdr_headroom == 1.0f,
		"T3a: HdrHeadroom=1.0f cleanly clears HDR metadata back to SDR");

	/* T3b: Non-empty GainmapMetadata latches, empty GainmapMetadata clears */
	std::vector<int8_t> gmPayload = { 1, 2, 3, 4, 5, 6 };
	std::vector<int8_t> emptyVec;
	Check(SetLayerPerFrameParameter(0u, lid, "GainmapMetadata", gmPayload) == 0 &&
		kms->hdr_meta_active == 1,
		"T3b: non-empty GainmapMetadata activates HDR");
	Check(SetLayerPerFrameParameter(0u, lid, "GainmapMetadata", emptyVec) == 0 &&
		kms->hdr_meta_active == 0 && kms->peak_hdr_mode == 0u,
		"T3b: empty GainmapMetadata cleanly clears HDR");

	/* T3c: Non-empty HdrDynamicMetadata latches, empty HdrDynamicMetadata clears (no ST2084 leak) */
	std::vector<int8_t> dynPayload = { 0x26, 0x00, 0x04, 0x01, 0x02 };
	Check(SetLayerPerFrameParameter(0u, lid, "HdrDynamicMetadata", dynPayload) == 0 &&
		kms->hdr_meta_active == 1 && kms->hdr_vivid_active == 1,
		"T3c: HdrDynamicMetadata (CUVA Vivid) activates HDR");
	Check(SetLayerPerFrameParameter(0u, lid, "HdrDynamicMetadata", emptyVec) == 0 &&
		kms->hdr_meta_active == 0 && kms->hdr_vivid_active == 0,
		"T3c: empty HdrDynamicMetadata clears HDR without fabricating ST2084");

	/* T3d: HdrStaticMetadata (12 floats) latches, empty HdrStaticMetadata clears */
	float static12[12] = { 0.708f, 0.170f, 0.131f, 0.3127f, 0.292f, 0.797f, 0.046f, 0.329f,
		2000.0f, 0.0005f, 1500.0f, 400.0f };
	std::vector<int8_t> stBytes(sizeof(static12));
	std::memcpy(stBytes.data(), static12, sizeof(static12));
	Check(SetLayerPerFrameParameter(0u, lid, "HdrStaticMetadata", stBytes) == 0 &&
		kms->hdr_meta_active == 1,
		"T3d: HdrStaticMetadata activates HDR");
	Check(SetLayerPerFrameParameter(0u, lid, "HdrStaticMetadata", emptyVec) == 0 &&
		kms->hdr_meta_active == 0,
		"T3d: empty HdrStaticMetadata clears HDR");

	/* T3e: MetadataType=0 + BrightnessNit=0 clears HDR cleanly */
	Check(SetLayerPerFrameParameter(0u, lid, "MetadataType", PackI32(3)) == 0 &&
		SetLayerPerFrameParameter(0u, lid, "HdrDynamicMetadata", dynPayload) == 0 &&
		SetLayerPerFrameParameter(0u, lid, "BrightnessNit", PackU32(1800u)) == 0 &&
		kms->hdr_meta_active == 1,
		"T3e: MetadataType+Dyn+BrightnessNit activates HDR");
	Check(SetLayerPerFrameParameter(0u, lid, "HdrDynamicMetadata", emptyVec) == 0 &&
		kms->hdr_meta_active == 1,
		"T3e: clearing dyn while BrightnessNit=1800 keeps HDR active");
	Check(SetLayerPerFrameParameter(0u, lid, "BrightnessNit", PackU32(0u)) == 0 &&
		SetLayerPerFrameParameter(0u, lid, "MetadataType", PackI32(0)) == 0 &&
		kms->hdr_meta_active == 0 &&
		dijun_vdi_get_layer_is_hdr_for_test(0u, lid) == 0,
		"T3e: BrightnessNit=0 + MetadataType=0 clears HDR & layer.isHdrLayer");

	/* T3f (P0-2): Multi-layer HDR + SDR coexistence in same frame:
	 * SDR sibling overlay sending HdrHeadroom=1.0, empty static/dyn/gainmap,
	 * MetadataType=0, BrightnessNit=0 MUST NOT clear active HDR from L1! */
	uint32_t sdrLid = 0u;
	Check(CreateLayer(0u, linfo, sdrLid) == 0 && sdrLid != lid, "T3f: CreateLayer SDR sibling");
	Check(SetLayerPerFrameParameter(0u, lid, "HdrHeadroom", PackFloat(3.5f)) == 0 &&
		SetLayerPerFrameParameter(0u, lid, "HdrDynamicMetadata", dynPayload) == 0 &&
		kms->hdr_meta_active == 1 && kms->ultrahdr_headroom == 3.5f &&
		dijun_vdi_get_layer_is_hdr_for_test(0u, lid) == 1,
		"T3f: HDR layer L1 active with headroom=3.5 + CUVA dyn");
	Check(SetLayerPerFrameParameter(0u, sdrLid, "HdrHeadroom", PackFloat(1.0f)) == 0 &&
		SetLayerPerFrameParameter(0u, sdrLid, "HdrStaticMetadata", emptyVec) == 0 &&
		SetLayerPerFrameParameter(0u, sdrLid, "HdrDynamicMetadata", emptyVec) == 0 &&
		SetLayerPerFrameParameter(0u, sdrLid, "GainmapMetadata", emptyVec) == 0 &&
		SetLayerPerFrameParameter(0u, sdrLid, "MetadataType", PackI32(0)) == 0 &&
		SetLayerPerFrameParameter(0u, sdrLid, "BrightnessNit", PackU32(0u)) == 0,
		"T3f: SDR sibling L2 sends all 6 SDR reset keys");
	Check(kms->hdr_meta_active == 1 && kms->hdr_vivid_active == 1 &&
		kms->ultrahdr_headroom == 3.5f &&
		dijun_vdi_get_layer_is_hdr_for_test(0u, lid) == 1 &&
		dijun_vdi_get_layer_is_hdr_for_test(0u, sdrLid) == 0,
		"T3f: SDR sibling L2 NEVER clears global HDR while HDR layer L1 remains active");

	/* T3g (P0-2): Destroying the last HDR layer via DestroyLayer immediately un-latches HDR */
	Check(DestroyLayer(0u, lid) == 0 &&
		kms->hdr_meta_active == 0 &&
		kms->peak_hdr_mode == 0u &&
		kms->ultrahdr_headroom == 1.0f,
		"T3g: DestroyLayer on last HDR layer immediately un-latches global HDR");
	Check(CreateLayer(0u, linfo, lid) == 0, "T3g: recreate layer for P1-5 checks");

	/* T3h (P1-5 #1): MetadataType <= 0 clears layer.isHdrLayer synchronously */
	Check(SetLayerPerFrameParameter(0u, lid, "MetadataType", PackI32(3)) == 0 &&
		dijun_vdi_get_layer_is_hdr_for_test(0u, lid) == 1,
		"T3h: MetadataType=3 sets layer.isHdrLayer=1");
	Check(SetLayerPerFrameParameter(0u, lid, "MetadataType", PackI32(0)) == 0 &&
		dijun_vdi_get_layer_is_hdr_for_test(0u, lid) == 0 &&
		kms->hdr_meta_active == 0,
		"T3h: MetadataType=0 clears layer.isHdrLayer=0");
	Check(SetLayerPerFrameParameter(0u, lid, "MetadataType", PackI32(1)) == 0 &&
		dijun_vdi_get_layer_is_hdr_for_test(0u, lid) == 1 &&
		SetLayerPerFrameParameter(0u, lid, "MetadataType", PackI32(-1)) == 0 &&
		dijun_vdi_get_layer_is_hdr_for_test(0u, lid) == 0,
		"T3h: negative MetadataType=-1 clears layer.isHdrLayer=0");

	/* T3i (P1-5 #2): Non-finite HdrHeadroom (NaN / +Inf / -Inf) is clamped safely to 1.0f */
	const float qnan = std::numeric_limits<float>::quiet_NaN();
	const float pinf = std::numeric_limits<float>::infinity();
	const float ninf = -std::numeric_limits<float>::infinity();
	Check(SetLayerPerFrameParameter(0u, lid, "HdrHeadroom", PackFloat(qnan)) == 0 &&
		std::isfinite(kms->ultrahdr_headroom) && kms->ultrahdr_headroom == 1.0f &&
		kms->hdr_meta_active == 0 &&
		dijun_vdi_get_layer_is_hdr_for_test(0u, lid) == 0,
		"T3i: HdrHeadroom=NaN safely clamped to 1.0f without activating HDR");
	Check(SetLayerPerFrameParameter(0u, lid, "HdrHeadroom", PackFloat(pinf)) == 0 &&
		std::isfinite(kms->ultrahdr_headroom) && kms->ultrahdr_headroom == 1.0f &&
		kms->hdr_meta_active == 0,
		"T3i: HdrHeadroom=+Inf safely clamped to 1.0f");
	Check(SetLayerPerFrameParameter(0u, lid, "HdrHeadroom", PackFloat(ninf)) == 0 &&
		std::isfinite(kms->ultrahdr_headroom) && kms->ultrahdr_headroom == 1.0f &&
		kms->hdr_meta_active == 0,
		"T3i: HdrHeadroom=-Inf safely clamped to 1.0f");
	Check(SetDisplayPerFrameParameter(0u, "HdrHeadroom", PackFloat(qnan)) == 0 &&
		std::isfinite(kms->ultrahdr_headroom) && kms->ultrahdr_headroom == 1.0f &&
		kms->hdr_meta_active == 0,
		"T3i: Display-level HdrHeadroom=NaN safely clamped to 1.0f");

	/* T4: Async direct-unlocked SetDisplayBacklight immediately syncs cur_backlight_level & last_hw_bl_dbv */
	Check(SetDisplayBacklight(0u, 20000u) == 0, "T4: SetDisplayBacklight(20000)");
	Check(kms->cur_backlight_level == 20000u &&
		kms->cur_backlight_known == 1 &&
		kms->pending_backlight_restore == 0 &&
		kms->last_hw_bl_dbv == dijun_vdi_backlight_map_to_hw(20000u, DIJUN_BL_AUTO_MAX),
		"T4: direct-unlocked 20000 synced cur_backlight_level & last_hw_bl_dbv");

	Check(SetDisplayBacklight(0u, 45000u) == 0, "T4: SetDisplayBacklight(45000)");
	Check(kms->cur_backlight_level == 45000u &&
		kms->last_hw_bl_dbv == dijun_vdi_backlight_map_to_hw(45000u, DIJUN_BL_AUTO_MAX),
		"T4: direct-unlocked 45000 updated cur_backlight_level & last_hw_bl_dbv");

	Check(SetDisplayBacklight(0u, 8000u) == 0, "T4: SetDisplayBacklight(8000)");
	const uint32_t savedDbv = dijun_vdi_backlight_map_to_hw(8000u, DIJUN_BL_AUTO_MAX);
	Check(kms->cur_backlight_level == 8000u &&
		kms->last_hw_bl_dbv == savedDbv,
		"T4: direct-unlocked 8000 updated cur_backlight_level & last_hw_bl_dbv (no stale jump)");

	/* T4b (P1-5 #3): Sysfs write failure on runDirectUnlocked MUST NOT corrupt cur_backlight_level/last_hw_bl_dbv */
	g_mock.mock_panel_uninit_fail_bl_writes = 1;
	Check(SetDisplayBacklight(0u, 52000u) != 0 &&
		kms->cur_backlight_level == 8000u &&
		kms->last_hw_bl_dbv == savedDbv,
		"T4b: direct-unlocked sysfs write failure preserves prior cur_backlight_level & last_hw_bl_dbv");
	g_mock.mock_panel_uninit_fail_bl_writes = 0;
	Check(SetDisplayBacklight(0u, 30000u) == 0 &&
		kms->cur_backlight_level == 30000u &&
		kms->last_hw_bl_dbv == dijun_vdi_backlight_map_to_hw(30000u, DIJUN_BL_AUTO_MAX),
		"T4b: subsequent valid direct-unlocked write recovers cleanly");

	Check(DestroyLayer(0u, sdrLid) == 0, "T3/T4: DestroyLayer SDR sibling");
	Check(DestroyLayer(0u, lid) == 0, "T3/T4: DestroyLayer");
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "T3/T4: power off cleanup");
}

} // namespace

int main()
{
	TestAodHbmDefaultAndCleanExit();
	TestHdrUnlatchAndAsyncBacklightSync();
	std::printf("TEST_P1_A1_AOD_HDR_BRIGHTNESS=%s pass=%d fail=%d\n",
		g_fail == 0 ? "PASS" : "FAIL", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
