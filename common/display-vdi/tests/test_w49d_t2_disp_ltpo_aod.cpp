/* SPDX-License-Identifier: Apache-2.0
 * Track B Comprehensive Host Unit Test Suite (Normal / ASan+UBSan+LSan / TSan):
 *   - DEF-01: Coldboot first primary DSI-1 handoff startup backlight boost (2400) when HW BL==0,
 *             OLED_BLANK=1 RO EROFS & /data/vendor/dijun/oled_blank.lock hard protection,
 *             and strict non-interference with subsequent powermgr SetDisplayBacklight(0) / BRI=0 seal.
 *   - DEF-15: GetDisplayProperty(SKIP_VALIDATE=1 -> 0, ADAPTIVE_SYNC=3 -> 1) returning HDF_OK,
 *             zero mode_down_debounce_ms immediate LTPO 120->60->40->30->24->120 switching &
 *             immediate GetDisplayVBlankPeriod alignment, and zero CRTC collision when HGM VSync is active.
 *   - DEF-17: Real 4-step Xiaomi o2s DOZE(1, 30Hz) -> mi_disp doze_brightness(LBM=2/HBM=1) ->
 *             DOZE_SUSPEND(2, CRTC_ACTIVE=0, planes=0, DDR BW=0) hardware AOD with aod.conf enable=1
 *             (zero panel0-backlight clobber), rapid wake convergence, and hard force_off=1 seal.
 */
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" {
void dijun_vdi_ltpo_daily_step_for_test(void);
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
void OnVBlank(unsigned int, uint64_t, void *) {}

void SetMockAodConf(const char *txt)
{
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text), "%s", txt);
}

int32_t FindModeByHz(const std::vector<V1_0::DisplayModeInfo> &modes, uint32_t hz)
{
	for (const auto &m : modes) {
		if (m.freshRate == hz)
			return m.id;
	}
	return -1;
}

/* Part 1B/1C: Direct dijun_drm coldboot OLED_BLANK guards (lock file + RO EROFS) */
void TestDef01OledBlankGuardsDirect()
{
	/* Case 1B: /data/vendor/dijun/oled_blank.lock present -> strictly stays 0 */
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.backlight_hw = 0u;
	g_mock.mock_oled_blank_lock_present = 1;
	g_mock.mock_backlight_ro_erofs = 0;
	{
		struct dijun_vdi v{};
		check(dijun_vdi_init(&v) == 0, "DEF01-1B: dijun_vdi_init");
		check(dijun_vdi_power_on(&v) == 0, "DEF01-1B: dijun_vdi_power_on");
		check(g_mock.backlight_hw == 0u, "DEF01-1B: oled_blank.lock strictly preserves HW BL == 0");
		dijun_vdi_fini(&v);
	}

	/* Case 1C: OLED_BLANK=1 RO bind-mount (-EROFS) -> stays 0 cleanly */
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.backlight_hw = 0u;
	g_mock.mock_oled_blank_lock_present = 0;
	g_mock.mock_backlight_ro_erofs = 1;
	{
		struct dijun_vdi v{};
		check(dijun_vdi_init(&v) == 0, "DEF01-1C: dijun_vdi_init");
		check(dijun_vdi_power_on(&v) == 0, "DEF01-1C: dijun_vdi_power_on under EROFS");
		check(g_mock.backlight_hw == 0u, "DEF01-1C: EROFS RO bind-mount keeps HW BL == 0");
		dijun_vdi_fini(&v);
	}
	std::printf("[PASS] T1-BC DEF-01 OLED_BLANK lockfile & RO EROFS guards verified\n");
}

} // namespace

int main()
{
	TestDef01OledBlankGuardsDirect();

	/* Full Composer VDI Singleton Session: DEF-01 (1A) -> DEF-15 -> DEF-17 -> BRI=0 seal */
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.dp_conn_status = 2; /* Handheld DSI-1 mode */
	g_mock.backlight_hw = 0u;  /* Simulate coldboot blank panel */
	g_mock.mock_oled_blank_lock_present = 0;
	g_mock.mock_backlight_ro_erofs = 0;
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_NORMAL;
	g_mock.present_fence_make_real_pipe = 1;
	g_mock.vblank_auto_emit = 1;
	g_mock.strict_kernel_vblank_gate = 1;

	/* Even if AOD is disabled, coldboot bootanimation MUST receive startup backlight! */
	SetMockAodConf("enable=0\nforce_off=0\n");
	mock_set_ltpo_modes_conf(
		"allow_24hz=1\n"
		"allow_40hz=1\n"
		"phase_b_vrr=1\n"
		"idle_stepdown=1\n"
		"idle_ms=1500\n"
		"min_bl_threshold=411\n"
		"mode_down_debounce_ms=0\n");

	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "DEF01-1A: RegHotPlugCallback");

	/* T1-A: First POWER_STATUS_ON boosts HW BL from 0 -> 2400 once */
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "DEF01-1A: first POWER_STATUS_ON");
	check(g_mock.backlight_hw == DIJUN_COLDBOOT_STARTUP_HW_BL,
	      "DEF01-1A: coldboot handoff boosts HW BL from 0 to 2400 even when AOD=0");

	/* Subsequent powermgr SetDisplayBacklight(0) + POWER_STATUS_OFF strictly seals BRI=0,
	 * and second POWER_STATUS_ON must NOT re-trigger one-shot coldboot boost */
	check(SetDisplayBacklight(0u, 0u) == 0, "DEF01-1A: SetDisplayBacklight(0)");
	check(g_mock.backlight_hw == 0u, "DEF01-1A: HW BL drops to 0");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "DEF01-1A: POWER_STATUS_OFF");
	check(g_mock.backlight_hw == 0u, "DEF01-1A: HW BL stays 0 after OFF");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "DEF01-1A: second POWER_STATUS_ON");
	check(g_mock.backlight_hw == 0u, "DEF01-1A: one-shot boost never overrides explicit BRI=0");
	std::printf("[PASS] T1-A DEF-01 one-shot coldboot BL boost & BRI=0 non-interference verified\n");

	/* T2: DEF-15 GetDisplayProperty(1/3), 0ms debounce LTPO tiers & HGM VSync non-collision */
	check(SetDisplayBacklight(0u, 32768u) == 0 && g_mock.backlight_hw == 0u,
	      "DEF15: wake_bl_gate defers BL immediately after OFF->ON");
	mock_set_now_ms(dijun_sys_now_ms() + 130);
	dijun_vdi_ltpo_phaseb_tick_for_test();
	check(g_mock.backlight_hw >= 411u,
	      "DEF15: restore normal BL > 411 DBV threshold");

	uint64_t propSkip = 999u, propAs = 999u;
	check(GetDisplayProperty(0u, DIJUN_DISP_PROP_SKIP_VALIDATE, propSkip) == 0 && propSkip == 0u,
	      "DEF15: GetDisplayProperty(SKIP_VALIDATE=1) returns HDF_OK & 0");
	check(GetDisplayProperty(0u, DIJUN_DISP_PROP_ADAPTIVE_SYNC, propAs) == 0 && propAs == 1u,
	      "DEF15: GetDisplayProperty(ADAPTIVE_SYNC=3) returns HDF_OK & 1");

	std::vector<V1_0::DisplayModeInfo> modes;
	check(GetDisplaySupportedModes(0u, modes) == 0, "DEF15: GetDisplaySupportedModes");
	const int32_t m120 = FindModeByHz(modes, 120);
	const int32_t m60 = FindModeByHz(modes, 60);
	const int32_t m40 = FindModeByHz(modes, 40);
	const int32_t m30 = FindModeByHz(modes, 30);
	const int32_t m24 = FindModeByHz(modes, 24);
	check(m120 >= 0 && m60 >= 0 && m40 >= 0 && m30 >= 0 && m24 >= 0,
	      "DEF15: all 120/60/40/30/24Hz modes exposed");

	const int32_t seqIds[5] = { m60, m40, m30, m24, m120 };
	const uint64_t expectedNs[5] = {
		1000000000ULL / 60ULL,
		1000000000ULL / 40ULL,
		1000000000ULL / 30ULL,
		1000000000ULL / 24ULL,
		1000000000ULL / 120ULL,
	};
	for (int i = 0; i < 5; ++i) {
		check(SetDisplayMode(0u, static_cast<uint32_t>(seqIds[i])) == 0,
		      "DEF15: SetDisplayMode succeeds immediately with mode_down_debounce_ms=0");
		uint32_t activeMode = 999u;
		check(GetDisplayMode(0u, activeMode) == 0 && activeMode == static_cast<uint32_t>(seqIds[i]),
		      "DEF15: GetDisplayMode matches requested tier immediately");
		uint64_t period = 0ULL;
		check(GetDisplayVBlankPeriod(0u, period) == 0, "DEF15: GetDisplayVBlankPeriod");
		const int64_t diff = static_cast<int64_t>(period) - static_cast<int64_t>(expectedNs[i]);
		check(diff >= -10 && diff <= 10,
		      "DEF15: VBlankPeriod aligns immediately to requested tier (zero 1.2s UpdatePeriodLocked lag)");
	}

	/* When HGM VSync is enabled, autonomous RunLtpoDailyIdleStepdown must yield CRTC ownership */
	check(RegDisplayVBlankCallback(0u, OnVBlank, nullptr) == 0, "DEF15: RegDisplayVBlankCallback");
	check(SetDisplayVsyncEnabled(0u, true) == 0, "DEF15: SetDisplayVsyncEnabled(true)");
	const int fdBase = CountOpenFds(); /* All singleton worker threads (HPD + LTPO + VSync) active */
	mock_advance_now_ms(5000);
	dijun_vdi_ltpo_daily_step_for_test();
	uint32_t modeAfterStep = 999u;
	check(GetDisplayMode(0u, modeAfterStep) == 0 && modeAfterStep == static_cast<uint32_t>(m120),
	      "DEF15: RunLtpoDailyIdleStepdown yields CRTC ownership while HGM VSync is active");
	check(SetDisplayVsyncEnabled(0u, false) == 0, "DEF15: SetDisplayVsyncEnabled(false)");
	std::printf("[PASS] T2 DEF-15 GetDisplayProperty(1/3), 0ms debounce LTPO & HGM VSync non-collision verified\n");

	/* T3: DEF-17 Real Hardware 1Hz GRAM AOD vs force_off=1 seal-off */
	SetMockAodConf("version=w49d_hw_aod_v1\nenable=1\nforce_off=0\nmax_hw_bl=327\nmax_dwell_ms=180000\ndoze_mode=lbm\n");
	mock_set_now_ms(60000);
	const int blWritesBefore = g_mock.backlight_writes;
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
	      "DEF17: POWER_STATUS_OFF with aod.conf enable=1 enters real hardware 1Hz GRAM AOD");
	uint32_t oprPpm = 0u, flushes = 0u, gramMode = 0u;
	dijun_vdi_get_aod_stats_for_test(&oprPpm, &flushes, &gramMode);
	check(gramMode == 1u, "DEF17: entered DOZE_SUSPEND 1Hz GRAM mode");
	check(oprPpm > 0u && oprPpm < 8000u, "DEF17: pure-black <0.8% OPR self-rendered AOD frame");
	check(g_mock.crtc_active_state[0] == 0u, "DEF17: CRTC_ACTIVE == 0 in DOZE_SUSPEND 1Hz GRAM");
	check(g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM, "DEF17: mi_disp doze_brightness == LBM(2)");
	check(g_mock.backlight_writes == blWritesBefore,
	      "DEF17: ZERO panel0-backlight writes during DOZE -> DOZE_SUSPEND (GRAM preserved)");

	/* Wake back to ON cleanly */
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "DEF17: wake from hardware AOD to ON");
	check(g_mock.crtc_active_state[0] == 1u, "DEF17: CRTC_ACTIVE == 1 after wake");
	check(g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL, "DEF17: doze_brightness == 0 on wake");

	/* Seal off via force_off=1 in aod.conf (even when enable=1!) */
	SetMockAodConf("version=w49d_hw_aod_v1\nenable=1\nforce_off=1\nmax_hw_bl=327\nmax_dwell_ms=180000\ndoze_mode=lbm\n");
	check(SetDisplayBacklight(0u, 0u) == 0, "DEF17: seal BRI=0");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "DEF17: seal POWER_STATUS_OFF");
	dijun_vdi_get_aod_stats_for_test(&oprPpm, &flushes, &gramMode);
	check(gramMode == 0u, "DEF17: force_off=1 strictly blocks hardware AOD (gramMode == 0)");
	check(g_mock.crtc_active_state[0] == 0u, "DEF17: CRTC_ACTIVE == 0 after seal");
	check(g_mock.backlight_hw == 0u, "DEF17: HW BL == 0 after seal");
	check(g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL, "DEF17: doze_brightness == 0 after seal");
	std::printf("[PASS] T3 DEF-17 real 1Hz GRAM AOD vs force_off=1 BRI=0 seal verified\n");

	const int fdEnd = CountOpenFds();
	check(fdEnd == fdBase, "zero FD leak across Track B display suite");
	std::printf("SUMMARY suite=w49d_t2_disp_ltpo_aod checks=%d fails=%d fd_delta=%d status=%s\n",
		    g_checks.load(), g_fails.load(), fdEnd - fdBase,
		    g_fails.load() == 0 ? "PASS" : "FAIL");
	return g_fails.load() == 0 ? 0 : 1;
}
