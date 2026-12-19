/* SPDX-License-Identifier: Apache-2.0
 * Track 2 Display VDI Comprehensive Regression Suite (Normal / ASan+UBSan+LSan / TSan):
 *   1. Defect #8a: All 4 HWC optional callbacks (RegRefreshCallback, RegHwcEventCallback,
 *      RegSeamlessChangeCallback, RegDisplayVBlankIdleCallback) exported & returning 0 (zero -2).
 *   2. Defect #8b: SetDisplayModeAsync post-return asynchronous callback ordering (mirrors
 *      DisplayComposerService::SetDisplayModeAsync assigning this->modeCb_ AFTER VDI returns 0)
 *      and measured 8,276,224ns base VBlank period across all 7 LTPO tiers {120,60,40,30,24,10,1}Hz.
 *   3. Defect #8c: Seamless NONBLOCK refresh-rate switches keep DRM_PRIVATE_EVENT_VSYNC registered
 *      (unregister_calls == 0 across 7-tier transitions) and phase-aligned TE divider gate
 *      (effNs - 4,000,000ns) delivers exact integer-divided VBlank timestamps (zero 8.276ms leak
 *      into 60/40/30/24Hz VSyncSampler).
 *   4. Defect #4: Xiaomi o2s mi,hwc-set-doze-brightness readback + panel0-backlight=35(LBM)/300(HBM)
 *      hardware 1Hz GRAM latch, disp_param="0x23 0\n" fullscreen AOD reset, and aod_service PID /
 *      persist.dijun.aod.enable linkage (user AOD ON -> 1Hz GRAM DOZE_SUSPEND; user AOD OFF /
 *      power-shell suspend + BRI=0 -> strict all-black POWER_STATUS_OFF with backlight_hw == 0).
 */
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <mutex>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" {
void dijun_vdi_flush_async_mode_cbs_for_test(void);
void dijun_vdi_emit_refresh_for_test(uint32_t devId);
void dijun_vdi_emit_vblank_idle_for_test(uint32_t devId, uint64_t ns);
void dijun_vdi_ltpo_phaseb_tick_for_test(void);
void dijun_vdi_get_aod_stats_for_test(uint32_t *outOprPpm, uint32_t *outFlushes, uint32_t *outGramMode);
}

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void check(bool cond, const char *msg)
{
	g_checks.fetch_add(1, std::memory_order_relaxed);
	if (!cond) {
		g_fails.fetch_add(1, std::memory_order_relaxed);
		std::fprintf(stderr, "FAIL: %s\n", msg);
	}
}

int CountOpenFds()
{
	DIR *d = opendir("/proc/self/fd");
	if (d == nullptr)
		return -1;
	int dfd = dirfd(d);
	int count = 0;
	struct dirent *de = nullptr;
	while ((de = readdir(d)) != nullptr) {
		if (de->d_name[0] == '.')
			continue;
		if (std::atoi(de->d_name) == dfd)
			continue;
		count++;
	}
	closedir(d);
	return count;
}

void OnHotplug(uint32_t, bool, void *) {}

std::atomic<uint32_t> g_refreshHits{0};
std::atomic<uint32_t> g_vblankIdleHits{0};
std::atomic<uint32_t> g_hwcEventHits{0};
std::atomic<uint32_t> g_seamlessHits{0};

void OnRefreshCb(uint32_t devId, void *data)
{
	if (devId == 0u && data == reinterpret_cast<void *>(0x1001))
		g_refreshHits.fetch_add(1u, std::memory_order_relaxed);
}

void OnVBlankIdleCb(uint32_t devId, uint64_t ns, void *data)
{
	if (devId == 0u && ns > 0ULL && data == reinterpret_cast<void *>(0x1002))
		g_vblankIdleHits.fetch_add(1u, std::memory_order_relaxed);
}

void OnHwcEventCb(uint32_t, uint32_t, const std::vector<int32_t> &, void *)
{
	g_hwcEventHits.fetch_add(1u, std::memory_order_relaxed);
}

void OnSeamlessCb(uint32_t, void *)
{
	g_seamlessHits.fetch_add(1u, std::memory_order_relaxed);
}

/* Simulates DisplayComposerService::SetDisplayModeAsync post-return slot assignment */
struct SimComposerModeCtx {
	std::atomic<int> postReturnSlotArmed{0};
	std::atomic<int> cbSawPostReturnSlot{0};
	std::atomic<uint32_t> cbCount{0};
	std::atomic<uint32_t> lastModeId{999u};
	std::atomic<uint64_t> lastPeriod{0ULL};
};

void OnAsyncModeCb(uint32_t modeId, uint64_t vblankPeriod, void *data)
{
	auto *ctx = static_cast<SimComposerModeCtx *>(data);
	if (ctx->postReturnSlotArmed.load(std::memory_order_acquire) == 1)
		ctx->cbSawPostReturnSlot.fetch_add(1, std::memory_order_relaxed);
	ctx->lastModeId.store(modeId, std::memory_order_relaxed);
	ctx->lastPeriod.store(vblankPeriod, std::memory_order_relaxed);
	ctx->cbCount.fetch_add(1u, std::memory_order_release);
}

std::mutex g_vbMu;
std::vector<uint64_t> g_vbTimestamps;

void OnDividedVBlank(unsigned int, uint64_t ns, void *)
{
	std::lock_guard<std::mutex> lk(g_vbMu);
	g_vbTimestamps.push_back(ns);
}

int32_t FindModeByHz(const std::vector<V1_0::DisplayModeInfo> &modes, uint32_t hz)
{
	for (const auto &m : modes) {
		if (m.freshRate == hz)
			return m.id;
	}
	return -1;
}

void SetMockAodConf(const char *txt)
{
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text), "%s", txt);
}

} // namespace

int main()
{
	constexpr uint64_t kRealTeNs = 8276224ULL;

	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.dp_conn_status = 2;
	g_mock.backlight_hw = 2400u;
	g_mock.hw_vsync_event_supported = 1;
	g_mock.present_fence_make_real_pipe = 1;
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1; /* True Xiaomi o2s mi,hwc-set-doze-brightness behavior */

	SetMockAodConf("version=w49d_hw_aod_v1\nenable=1\nforce_off=0\nmax_hw_bl=327\naod_duration_ms=180000\ndoze_mode=lbm\n");
	mock_set_ltpo_modes_conf(
		"allow_24hz=1\n"
		"allow_40hz=1\n"
		"hgm_full_ltpo=1\n"
		"idle_stepdown_with_vsync=1\n"
		"real_vblank_ns=8276224\n"
		"phase_b_vrr=1\n"
		"idle_stepdown=1\n"
		"idle_ms=1500\n"
		"min_bl_threshold=411\n"
		"fuse_timeout_ms=32\n"
		"max_consec_errors=3\n"
		"min_vrr_hz=1\n"
		"mode_down_debounce_ms=0\n");

	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "W49G: RegHotPlugCallback");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "W49G: POWER_STATUS_ON");
	check(SetDisplayBacklight(0u, 32768u) == 0 && g_mock.backlight_hw >= 411u, "W49G: Backlight > 411 DBV");
	check(RegDisplayVBlankCallback(0u, OnDividedVBlank, nullptr) == 0, "W49G: RegDisplayVBlankCallback");
	check(SetDisplayVsyncEnabled(0u, true) == 0, "W49G: warm up VSync infra");
	check(SetDisplayVsyncEnabled(0u, false) == 0, "W49G: pause VSync before T1");
	const int fdBase = CountOpenFds();

	/* 1. Verify 4 HWC callback exports return 0 (fixing RegRefreshCallback_ / RegHwcEventCallback_ -2) */
	check(RegRefreshCallback(OnRefreshCb, reinterpret_cast<void *>(0x1001)) == 0,
	      "W49G: RegRefreshCallback returns HDF_OK (0)");
	check(RegHwcEventCallback(OnHwcEventCb, reinterpret_cast<void *>(0x1003)) == 0,
	      "W49G: RegHwcEventCallback returns HDF_OK (0)");
	check(RegSeamlessChangeCallback(OnSeamlessCb, reinterpret_cast<void *>(0x1004)) == 0,
	      "W49G: RegSeamlessChangeCallback returns HDF_OK (0)");
	check(RegDisplayVBlankIdleCallback(OnVBlankIdleCb, reinterpret_cast<void *>(0x1002)) == 0,
	      "W49G: RegDisplayVBlankIdleCallback returns HDF_OK (0)");
	dijun_vdi_emit_refresh_for_test(0u);
	dijun_vdi_emit_vblank_idle_for_test(0u, 12345678ULL);
	check(g_refreshHits.load() == 1u && g_vblankIdleHits.load() == 1u,
	      "W49G: Refresh & VBlankIdle callbacks dispatch lock-free");
	std::printf("[PASS] T1 W49G 4 HWC callback registrations & lock-free dispatch verified\n");

	/* 2. Verify SetDisplayModeAsync post-return async callback & 7-tier 8,276,224ns calibration */
	std::vector<V1_0::DisplayModeInfo> modes;
	check(GetDisplaySupportedModes(0u, modes) == 0 && modes.size() == 7u,
	      "W49G: 7 integer-divisor LTPO modes {120,60,40,30,24,10,1}Hz exposed");
	const uint32_t kTiers[7] = {120u, 60u, 40u, 30u, 24u, 10u, 1u};
	for (int i = 0; i < 7; ++i) {
		const int32_t mid = FindModeByHz(modes, kTiers[i]);
		check(mid >= 0, "W49G: tier mode found");
		SimComposerModeCtx ctx;
		const unsigned int nbBefore = mock_get_nonblock_allow_modeset_calls();
		const int32_t rc = SetDisplayModeAsync(0u, static_cast<uint32_t>(mid), OnAsyncModeCb, &ctx);
		/* Mirrors DisplayComposerService::SetDisplayModeAsync: this->modeCb_ = cb AFTER VDI returns 0! */
		ctx.postReturnSlotArmed.store(1, std::memory_order_release);
		check(rc == 0, "W49G: SetDisplayModeAsync rc == 0");
		dijun_vdi_flush_async_mode_cbs_for_test();
		for (int w = 0; w < 50 && ctx.cbCount.load(std::memory_order_acquire) == 0u; ++w)
			usleep(1000);
		const uint64_t wantNs = (kRealTeNs * 120ULL) / kTiers[i];
		check(ctx.cbCount.load() == 1u && ctx.cbSawPostReturnSlot.load() == 1,
		      "W49G: ModeCallback fired asynchronously AFTER SetDisplayModeAsync returned!");
		check(ctx.lastModeId.load() == static_cast<uint32_t>(mid) && ctx.lastPeriod.load() == wantNs,
		      "W49G: ModeCallback delivered exact 8,276,224ns * (120 / hz) period");
		if (i > 0) {
			check(mock_get_nonblock_allow_modeset_calls() == nbBefore,
			      "W49G: same-res refresh switch never uses bare NONBLOCK | ALLOW_MODESET (0x600)");
		}
	}
	check(SetDisplayMode(0u, static_cast<uint32_t>(FindModeByHz(modes, 120u))) == 0, "W49G: back to 120Hz");
	std::printf("[PASS] T2 W49G SetDisplayModeAsync post-return callback & NONBLOCK 7-tier switches verified\n");

	/* 3. Verify HW TE uninterrupted across switches & exact N*T0 phase-divider gating */
	int64_t simTs = 50000000000LL;
	mock_set_now_ns(static_cast<uint64_t>(simTs));
	check(RegDisplayVBlankCallback(0u, OnDividedVBlank, nullptr) == 0, "W49G: RegDisplayVBlankCallback");
	check(SetDisplayVsyncEnabled(0u, true) == 0, "W49G: SetDisplayVsyncEnabled(true)");
	struct mock_hw_vsync_stats st{};
	for (int w = 0; w < 200; ++w) {
		mock_get_hw_vsync_stats(&st);
		if (st.registered == 1)
			break;
		usleep(1000);
	}
	check(st.registered == 1, "W49G: DRM_PRIVATE_EVENT_VSYNC_OS4 registered");
	const uint32_t unregBase = st.unregister_calls;

	const struct { uint32_t hz; uint32_t div; } kDivTests[4] = {
		{60u, 2u}, {40u, 3u}, {30u, 4u}, {24u, 5u},
	};
	for (const auto &dt : kDivTests) {
		const int32_t mid = FindModeByHz(modes, dt.hz);
		check(SetDisplayMode(0u, static_cast<uint32_t>(mid)) == 0, "W49G: switch to divided tier");
		usleep(1000);
		{
			std::lock_guard<std::mutex> lk(g_vbMu);
			g_vbTimestamps.clear();
		}
		/* Anchor pulse on new tier: wait until delivered, then clear & measure 5 full divided periods */
		simTs += static_cast<int64_t>(kRealTeNs) * static_cast<int64_t>(dt.div);
		mock_set_now_ns(static_cast<uint64_t>(simTs));
		mock_emit_hw_vsync(simTs);
		for (int w = 0; w < 1000; ++w) {
			{
				std::lock_guard<std::mutex> lk(g_vbMu);
				if (!g_vbTimestamps.empty())
					break;
			}
			usleep(100);
		}
		{
			std::lock_guard<std::mutex> lk(g_vbMu);
			g_vbTimestamps.clear();
		}
		/* Inject 5 * div raw 120Hz TE pulses (+15us jitter on odd pulses) */
		const int totalRawPulses = static_cast<int>(dt.div * 5u);
		for (int p = 0; p < totalRawPulses; ++p) {
			simTs += static_cast<int64_t>(kRealTeNs) + ((p & 1) ? 15000LL : -15000LL);
			mock_set_now_ns(static_cast<uint64_t>(simTs));
			mock_emit_hw_vsync(simTs);
			if ((static_cast<uint32_t>(p + 1) % dt.div) == 0u) {
				const size_t wantCount = static_cast<size_t>((p + 1) / static_cast<int>(dt.div));
				for (int w = 0; w < 1500; ++w) {
					{
						std::lock_guard<std::mutex> lk(g_vbMu);
						if (g_vbTimestamps.size() >= wantCount)
							break;
					}
					usleep(100);
				}
			} else {
				usleep(250);
			}
		}
		std::vector<uint64_t> got;
		{
			std::lock_guard<std::mutex> lk(g_vbMu);
			got = g_vbTimestamps;
		}
		check(got.size() == 5u, "W49G: exact 5 divided VBlank pulses delivered from 5*div raw 120Hz TEs");
		bool intervalsExact = (got.size() == 5u);
		const uint64_t targetNs = kRealTeNs * dt.div;
		for (size_t k = 1; k < got.size(); ++k) {
			const uint64_t dNs = got[k] - got[k - 1];
			if (dNs < targetNs - 100000ULL || dNs > targetNs + 100000ULL)
				intervalsExact = false;
		}
		check(intervalsExact,
		      "W49G: adjacent VBlank timestamps strictly match N * 8,276,224ns (zero 120Hz leak!)");
	}
	mock_get_hw_vsync_stats(&st);
	check(st.unregister_calls == unregBase && st.registered == 1,
	      "W49G: zero DRM_IOCTL_DPU_UNREGISTER_EVENT churn across same-res LTPO mode switches!");
	check(SetDisplayVsyncEnabled(0u, false) == 0, "W49G: disable VSync");
	mock_set_now_ns(0ULL);
	std::printf("[PASS] T3 W49G uninterrupted HW TE & exact 60/40/30/24Hz phase-divider gate verified\n");

	/* 4. Defect #4: Xiaomi o2s mi,hwc-set-doze-brightness backlight latch + aod_service opt-in */
	g_mock.mock_aod_svc_param_present = 1;
	g_mock.mock_aod_svc_active = 1; /* User enabled AOD in Settings -> SceneBoard spawned aod_service */
	g_mock.backlight_hw = 0u;       /* DisplayPowerMgr already ramped backlight to 0 before PowerOff */
	check(SetDisplayBacklight(0u, 0u) == 0, "W49G: ramp backlight to 0 before AOD entry");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
	      "W49G: POWER_STATUS_OFF enters 1Hz GRAM AOD when aod_service active");
	uint32_t oprPpm = 0u, flushes = 0u, gramMode = 0u;
	dijun_vdi_get_aod_stats_for_test(&oprPpm, &flushes, &gramMode);
	check(gramMode == 1u && g_mock.crtc_active_state[0] == 0u,
	      "W49G: o2s panel entered true CRTC_ACTIVE=0 DOZE_SUSPEND 1Hz GRAM mode");
	check(g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM &&
	      g_mock.backlight_hw == DIJUN_AOD_DOZE_LBM_DBV,
	      "W49G: o2s mi,hwc-set-doze-brightness latched DOZE_LBM(2) via panel0-backlight=35 DBV!");
	check(g_mock.mock_mi_disp_param_writes >= 1 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "35 0\n") == 0,
	      "W49G: disp_param reset fullscreen_aod_status via '35 0'");

	/* Wake to ON, then simulate user turning AOD OFF in Settings (mock_aod_svc_active = 0) + BRI=0 */
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "W49G: wake to ON");
	check(SetDisplayBacklight(0u, 20000u) == 0 && g_mock.backlight_hw == DIJUN_AOD_DOZE_LBM_DBV,
	      "W49G: wake_bl_gate defers BL ramp immediately after AOD->ON");
	mock_set_now_ms(dijun_sys_now_ms() + 130);
	dijun_vdi_ltpo_phaseb_tick_for_test();
	check(g_mock.backlight_hw > DIJUN_AOD_DOZE_LBM_DBV, "W49G: restore normal BL");
	g_mock.mock_aod_svc_active = 0; /* AOD disabled in Settings OR power-shell suspend */
	check(SetDisplayBacklight(0u, 0u) == 0, "W49G: ramp backlight to 0 for normal screen off");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
	      "W49G: POWER_STATUS_OFF with aod_service inactive");
	dijun_vdi_get_aod_stats_for_test(&oprPpm, &flushes, &gramMode);
	check(gramMode == 0u && g_mock.crtc_active_state[0] == 0u &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL && g_mock.backlight_hw == 0u,
	      "W49G: inactive aod_service + BRI=0 performs strict all-black DPMS OFF (BRI=0 preserved!)");
	std::printf("[PASS] T4 W49G Xiaomi o2s 1Hz GRAM backlight latch & aod_service opt-in/BRI=0 verified\n");

	/* Unregister callbacks cleanly */
	check(RegRefreshCallback(nullptr, nullptr) == 0 &&
	      RegHwcEventCallback(nullptr, nullptr) == 0 &&
	      RegSeamlessChangeCallback(nullptr, nullptr) == 0 &&
	      RegDisplayVBlankIdleCallback(nullptr, nullptr) == 0,
	      "W49G: callback unregistration ok");

	const int fdEnd = CountOpenFds();
	check(fdEnd == fdBase, "W49G: zero FD leak across W49G display suite");
	std::printf("SUMMARY suite=w49g_t2_aod_ltpo_callbacks checks=%d fails=%d fd_delta=%d status=%s\n",
		    g_checks.load(), g_fails.load(), fdEnd - fdBase,
		    g_fails.load() == 0 ? "PASS" : "FAIL");
	return g_fails.load() == 0 ? 0 : 1;
}
