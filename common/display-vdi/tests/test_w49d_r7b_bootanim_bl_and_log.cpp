/* SPDX-License-Identifier: Apache-2.0
 * baseline-R7B Display & Boot-Animation Window Sustained Backlight + Service UID Gate Suite:
 *   1. Pre-bootanim early dsi_backlight_set uninitialized retry (both write EIO & actual_brightness==0)
 *      plus active bootanim window (started==true && finished==false) <1800 -> 2400 floor clamp & restore.
 *   2. Immediate permanent handoff on bootevent.bootanimation.finished==true (restoring cached user BL
 *      and strictly never interfering with subsequent auto-brightness or BRI=0 seal).
 *   3. Hard 60s safety ceiling if bootanimation hangs without setting finished==true.
 *   4. Hard OLED_BLANK guards (/data/vendor/dijun/oled_blank.lock, RO EROFS, explicit level==0 / OFF).
 *   5. Service UID (composer_host, non-root/non-shell) zero /data/local/tmp probe guarantee
 *      (eliminating dac_override / dac_read_search AVCs while routing wait-state to /data/vendor/display).
 */
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <unistd.h>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"

using namespace OHOS::HDI::Display::Composer;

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

void InitStandardO2sMock()
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.dp_conn_status = 2;
	g_mock.backlight_hw = 0u;
	g_mock.mock_actual_bl_present = 1;
	g_mock.mock_actual_bl_hw = 0u;
	g_mock.mock_oled_blank_lock_present = 0;
	g_mock.mock_backlight_ro_erofs = 0;
	g_mock.mock_bootanim_param_present = 1;
	g_mock.mock_bootanim_started = 0;
	g_mock.mock_bootanim_finished = 0;
	mock_set_now_ms(10000);
}

void TestEarlyPanelUninitRetryAndMidWindowClamp()
{
	InitStandardO2sMock();
	g_mock.mock_panel_uninit_fail_bl_writes = 2;

	struct dijun_vdi v{};
	check(dijun_vdi_init(&v) == 0, "T1: dijun_vdi_init");
	check(dijun_vdi_power_on(&v) == 0, "T1: dijun_vdi_power_on");
	check(g_mock.mock_panel_uninit_fail_bl_writes == 1 && g_mock.mock_actual_bl_hw == 0u,
	      "T1: first early write fails on panel uninitialized");

	/* Within 250ms throttle window: commit tick does not hammer sysfs */
	mock_advance_now_ms(100);
	dijun_vdi_bootanim_backlight_tick(&v, 1);
	check(g_mock.mock_panel_uninit_fail_bl_writes == 1,
	      "T1: commit tick throttled inside 250ms window");

	/* At +300ms: second attempt consumes second transient EIO */
	mock_advance_now_ms(200);
	dijun_vdi_bootanim_backlight_tick(&v, 1);
	check(g_mock.mock_panel_uninit_fail_bl_writes == 0 && g_mock.mock_actual_bl_hw == 0u,
	      "T1: second retry attempted after >=250ms");

	/* At +600ms: panel ready, retry succeeds and lifts actual_brightness to 2400 */
	mock_advance_now_ms(300);
	dijun_vdi_bootanim_backlight_tick(&v, 1);
	check(g_mock.backlight_hw == DIJUN_COLDBOOT_STARTUP_HW_BL &&
	      g_mock.mock_actual_bl_hw == DIJUN_COLDBOOT_STARTUP_HW_BL,
	      "T1: third tick lifts HW & actual brightness to 2400");

	/* Kernel silent drop case: brightness==2400 while actual_brightness==0 right as bootanim starts */
	g_mock.mock_actual_bl_hw = 0u;
	g_mock.mock_bootanim_started = 1;
	mock_advance_now_ms(50); /* Even <250ms after pre-bootanim check, started 0->1 checks immediately */
	dijun_vdi_bootanim_backlight_tick(&v, 1);
	check(g_mock.mock_actual_bl_hw == DIJUN_COLDBOOT_STARTUP_HW_BL,
	      "T1: started 0->1 immediately retries when actual_brightness==0");

	/* Mid-animation dimming (reproducing t=46.5s DisplayPowerMgr 210 nit drop):
	 * HDI level 300 maps well below 1800 on max_brightness=16383; must clamp to 2400 while caching 300 */
	check(dijun_vdi_backlight_set_for_vdi(&v, 300u) == 0, "T1: mid-bootanim low SetDisplayBacklight(300)");
	check(g_mock.backlight_hw == DIJUN_COLDBOOT_STARTUP_HW_BL &&
	      g_mock.mock_actual_bl_hw == DIJUN_COLDBOOT_STARTUP_HW_BL,
	      "T1: mid-bootanim low SetDisplayBacklight clamped to 2400 floor");
	check(v.bootanim_clamped_user_bl == 1 && v.cur_backlight_level == 300u,
	      "T1: requested user level 300 cached for post-bootanim handoff");

	/* External sysfs brightness drop to 210 during active bootanim window */
	g_mock.backlight_hw = 210u;
	g_mock.mock_actual_bl_hw = 210u;
	mock_advance_now_ms(100);
	dijun_vdi_bootanim_backlight_tick(&v, 1);
	check(g_mock.mock_actual_bl_hw == 210u, "T1: external drop throttled at +100ms");
	mock_advance_now_ms(200);
	dijun_vdi_bootanim_backlight_tick(&v, 1);
	check(g_mock.backlight_hw == DIJUN_COLDBOOT_STARTUP_HW_BL &&
	      g_mock.mock_actual_bl_hw == DIJUN_COLDBOOT_STARTUP_HW_BL,
	      "T1: external 210 drop restored to 2400 at >=250ms");

	/* Animation finishes: immediately closes window and restores cached level 300 (<1800) */
	g_mock.mock_bootanim_finished = 1;
	mock_advance_now_ms(50);
	dijun_vdi_bootanim_backlight_tick(&v, 1);
	check(v.bootanim_window_closed == 1 && v.bootanim_clamped_user_bl == 0,
	      "T1: finished==1 permanently closes bootanim window");
	check(g_mock.backlight_hw > 0u && g_mock.backlight_hw < DIJUN_BOOTANIM_MIN_HW_BL,
	      "T1: finished==1 immediately hands back cached user brightness (300)");

	/* Post-bootanim non-interference: further low brightness & BRI=0 stay untouched */
	const uint32_t postBl = g_mock.backlight_hw;
	mock_advance_now_ms(1000);
	dijun_vdi_bootanim_backlight_tick(&v, 1);
	check(g_mock.backlight_hw == postBl, "T1: zero interference after finished==1");
	check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 && g_mock.backlight_hw == 0u,
	      "T1: BRI=0 seal works cleanly after bootanim");
	dijun_vdi_fini(&v);
	std::printf("[PASS] R7B-T1 early panel-uninit retry, 210->2400 clamp/restore & finished handoff verified\n");
}

void TestMax60sSafetyCeiling()
{
	InitStandardO2sMock();
	g_mock.mock_bootanim_started = 1;
	g_mock.mock_bootanim_finished = 0;

	struct dijun_vdi v{};
	check(dijun_vdi_init(&v) == 0, "T2: dijun_vdi_init");
	check(dijun_vdi_power_on(&v) == 0, "T2: dijun_vdi_power_on");
	check(dijun_vdi_backlight_set_for_vdi(&v, 400u) == 0, "T2: low BL request during started==1");
	check(g_mock.backlight_hw == DIJUN_COLDBOOT_STARTUP_HW_BL, "T2: clamped at t=0s");

	mock_advance_now_ms(59000);
	g_mock.backlight_hw = 210u;
	g_mock.mock_actual_bl_hw = 210u;
	dijun_vdi_bootanim_backlight_tick(&v, 1);
	check(g_mock.backlight_hw == DIJUN_COLDBOOT_STARTUP_HW_BL && v.bootanim_window_closed == 0,
	      "T2: still protected at t=59s (<60s)");

	mock_advance_now_ms(1001); /* t=60.001s >= 60s ceiling */
	dijun_vdi_bootanim_backlight_tick(&v, 1);
	check(v.bootanim_window_closed == 1, "T2: hard 60s ceiling closes bootanim window");
	check(g_mock.backlight_hw > 0u && g_mock.backlight_hw < DIJUN_BOOTANIM_MIN_HW_BL,
	      "T2: 60s ceiling restores cached user brightness");
	dijun_vdi_fini(&v);
	std::printf("[PASS] R7B-T2 60s maximum bootanim window safety ceiling verified\n");
}

void TestOledBlankAndBriZeroHardSeals()
{
	/* Case A: oled_blank.lock present even when started==1 */
	InitStandardO2sMock();
	g_mock.mock_oled_blank_lock_present = 1;
	g_mock.mock_bootanim_started = 1;
	{
		struct dijun_vdi v{};
		check(dijun_vdi_init(&v) == 0, "T3A: init");
		check(dijun_vdi_power_on(&v) == 0, "T3A: power_on");
		mock_advance_now_ms(500);
		dijun_vdi_bootanim_backlight_tick(&v, 1);
		check(g_mock.backlight_hw == 0u && g_mock.backlight_writes == 0,
		      "T3A: oled_blank.lock strictly blocks all bootanim BL writes");
		dijun_vdi_fini(&v);
	}

	/* Case B: RO EROFS bind-mount (-EROFS) */
	InitStandardO2sMock();
	g_mock.mock_backlight_ro_erofs = 1;
	g_mock.mock_bootanim_started = 1;
	{
		struct dijun_vdi v{};
		check(dijun_vdi_init(&v) == 0, "T3B: init");
		check(dijun_vdi_power_on(&v) == 0, "T3B: power_on");
		check(g_mock.backlight_hw == 0u && v.bootanim_window_closed == 1,
		      "T3B: EROFS immediately closes bootanim window with HW BL==0");
		dijun_vdi_fini(&v);
	}

	/* Case C: Explicit SetDisplayBacklight(0) during active animation never blocked */
	InitStandardO2sMock();
	g_mock.mock_bootanim_started = 1;
	{
		struct dijun_vdi v{};
		check(dijun_vdi_init(&v) == 0, "T3C: init");
		check(dijun_vdi_power_on(&v) == 0, "T3C: power_on");
		check(g_mock.backlight_hw == DIJUN_COLDBOOT_STARTUP_HW_BL, "T3C: initial 2400");
		check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0, "T3C: explicit level==0");
		check(g_mock.backlight_hw == 0u && v.bootanim_window_closed == 1,
		      "T3C: explicit level==0 drops BL to 0 and closes bootanim window");
		mock_advance_now_ms(500);
		dijun_vdi_bootanim_backlight_tick(&v, 1);
		check(g_mock.backlight_hw == 0u, "T3C: stays 0 on subsequent ticks");
		dijun_vdi_fini(&v);
	}
	std::printf("[PASS] R7B-T3 OLED_BLANK lockfile, RO EROFS & explicit BRI=0 seals verified\n");
}

void TestComposerHostUidZeroLocalTmpProbes()
{
	InitStandardO2sMock();
	g_mock.mock_uid_override = 3036; /* composer_host service UID (non-root, non-shell) */
	g_mock.conn_flip_after = 2;      /* Force disconnected -> connected transition to exercise wait.state */
	g_mock.mock_aod_conf_present = 0;

	struct dijun_vdi v{};
	check(dijun_vdi_init(&v) == 0, "T4: dijun_vdi_init under composer_host UID 3036");
	check(dijun_vdi_power_on(&v) == 0, "T4: dijun_vdi_power_on under UID 3036");
	check(dijun_vdi_power_off(&v) == 0, "T4: dijun_vdi_power_off under UID 3036");
	dijun_vdi_fini(&v);

	check(g_mock.mock_local_tmp_open_attempts == 0,
	      "T4: ZERO /data/local/tmp/* open/access probes under composer_host UID (zero dac_* AVC)");
	check(g_mock.mock_vendor_wait_state_opens > 0 && g_mock.wait_state_writes > 0,
	      "T4: wait-state persisted via /data/vendor/display/dijun-vdi-wait.state");
	std::printf("[PASS] R7B-T4 composer_host UID zero /data/local/tmp probes & vendor wait.state verified\n");
}

} // namespace

int main()
{
	TestEarlyPanelUninitRetryAndMidWindowClamp();
	TestMax60sSafetyCeiling();
	TestOledBlankAndBriZeroHardSeals();
	TestComposerHostUidZeroLocalTmpProbes();

	/* T5: Full HDI Singleton Entry Verification + FD Leak Audit */
	InitStandardO2sMock();
	g_mock.mock_uid_override = 3036;
	g_mock.mock_bootanim_started = 1;
	g_mock.mock_bootanim_finished = 0;

	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "T5: RegHotPlugCallback");
	const int fdBase = CountOpenFds();

	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T5: POWER_STATUS_ON");
	check(g_mock.backlight_hw == DIJUN_COLDBOOT_STARTUP_HW_BL, "T5: HDI singleton coldboot 2400");
	check(SetDisplayBacklight(0u, 250u) == 0, "T5: HDI SetDisplayBacklight(250) during bootanim");
	check(g_mock.backlight_hw == DIJUN_COLDBOOT_STARTUP_HW_BL, "T5: HDI singleton clamps 250 -> 2400");

	g_mock.mock_bootanim_finished = 1;
	check(SetDisplayBacklight(0u, 250u) == 0, "T5: HDI SetDisplayBacklight(250) after finished==1");
	check(g_mock.backlight_hw > 0u && g_mock.backlight_hw < DIJUN_BOOTANIM_MIN_HW_BL,
	      "T5: HDI singleton hands control back to DisplayPowerMgr");
	check(SetDisplayBacklight(0u, 0u) == 0 && g_mock.backlight_hw == 0u, "T5: HDI BRI=0");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "T5: HDI POWER_STATUS_OFF");
	check(g_mock.mock_local_tmp_open_attempts == 0, "T5: HDI singleton zero /data/local/tmp probes");

	const int fdEnd = CountOpenFds();
	check(fdEnd == fdBase, "T5: zero FD leak across R7B HDI singleton session");
	std::printf("SUMMARY suite=w49d_r7b_bootanim_bl_and_log checks=%d fails=%d fd_delta=%d status=%s\n",
		    g_checks.load(), g_fails.load(), fdEnd - fdBase,
		    g_fails.load() == 0 ? "PASS" : "FAIL");
	return g_fails.load() == 0 ? 0 : 1;
}
