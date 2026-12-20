/* SPDX-License-Identifier: Apache-2.0
 * Cold-Boot One-Shot Frame-90 Splash Handoff & Zero-Leak / Zero-Daily-Wake Pollution Suite:
 *   1. Real /vendor/etc/dijun/boot_splash.uobp (or synthetic lossless QOI-RGB UOB1) decodes cleanly
 *      on primary DSI-1 cold-boot handoff_sequence(): fb_id[0..1] remain pure black 0x00000000 while
 *      splash_fb_id[0..1] scan out exact XRGB8888 ROI pixels across all 5 handoff commits.
 *   2. Pre-RenderService live SetDisplayMode(60Hz -> 120Hz) attaches splash_fb_id[0] (never flashing black).
 *   3. Automatic 17.6 MB GEM/FB reclamation once frame_commit_count >= 2 (live_dumb_handles drops 3 -> 2).
 *   4. Subsequent daily screen power_off -> power_on resume scans out pure black fb_id[0] (zero boot logo flash).
 *   5. Guardrails: DP-1 external monitor, bootevent.bootanimation.finished==true, oled_blank.lock,
 *      boot_splash=0 overlay conf, and corrupt/truncated UOB1 inputs all fail-safe cleanly with 0 leaks.
 */
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/eventfd.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" void dijun_vdi_ltpo_phaseb_tick_for_test(void);
extern "C" void dijun_vdi_notify_hpd_event_for_test(void);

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

void put_u16(std::vector<uint8_t> &v, uint16_t x)
{
	v.push_back(static_cast<uint8_t>(x & 0xFFu));
	v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
}

void put_u32(std::vector<uint8_t> &v, uint32_t x)
{
	v.push_back(static_cast<uint8_t>(x & 0xFFu));
	v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
	v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFu));
	v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFu));
}

/* Build deterministic 1-frame UOB1 with lossless QOI_OP_RGB pixels on 1440x3200 canvas */
std::vector<uint8_t> BuildSyntheticSplashUobp(uint16_t cw, uint16_t ch,
	uint16_t dx, uint16_t dy, uint16_t rw, uint16_t rh, uint32_t *out_expected_nz)
{
	std::vector<uint8_t> qoi;
	uint32_t nz = 0u;
	for (uint16_t y = 0; y < rh; y++) {
		for (uint16_t x = 0; x < rw; x++) {
			uint8_t r = static_cast<uint8_t>((x + y) & 1u ? 212u : 0u);
			uint8_t g = static_cast<uint8_t>((x + y) & 1u ? 216u : 0u);
			uint8_t b = static_cast<uint8_t>((x + y) & 1u ? 224u : 0u);
			qoi.push_back(0xFEu);
			qoi.push_back(r);
			qoi.push_back(g);
			qoi.push_back(b);
			if ((r | g | b) != 0u)
				nz++;
		}
	}
	if (out_expected_nz != nullptr)
		*out_expected_nz = nz;

	std::vector<uint8_t> out;
	out.push_back('U');
	out.push_back('O');
	out.push_back('B');
	out.push_back('1');
	put_u16(out, cw);
	put_u16(out, ch);
	put_u16(out, 120u);
	put_u16(out, 0u);
	put_u32(out, 1u);
	put_u32(out, 0u);
	put_u16(out, rw);
	put_u16(out, rh);
	put_u32(out, 0u);
	put_u32(out, 0u);

	put_u16(out, dx);
	put_u16(out, dy);
	put_u16(out, rw);
	put_u16(out, rh);
	put_u32(out, 48u);
	put_u32(out, static_cast<uint32_t>(qoi.size()));
	out.insert(out.end(), qoi.begin(), qoi.end());
	return out;
}

void InitMockForSplash()
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.mock_uid_override = 3036; /* composer_host UID */
	g_mock.backlight_hw = 0u;
	g_mock.mock_actual_bl_present = 1;
	g_mock.mock_actual_bl_hw = 0u;
	g_mock.mock_bootanim_param_present = 1;
	g_mock.mock_bootanim_started = 0;
	g_mock.mock_bootanim_finished = 0;
	mock_set_overlay_conf("boot_splash=1\n");
	mock_set_now_ms(24500);
}

void TestColdBootSplashHandoffReclaimAndDailyWakeClean()
{
	InitMockForSplash();
	uint32_t exp_nz = 0u;
	std::vector<uint8_t> uobp = BuildSyntheticSplashUobp(1440u, 3200u, 520u, 1124u, 24u, 20u, &exp_nz);
	mock_set_boot_splash_ro(uobp.data(), static_cast<uint32_t>(uobp.size()));

	struct dijun_vdi v{};
	v.settle_ms = 0u;
	check(dijun_vdi_init(&v) == 0, "S1: dijun_vdi_init");
	check(dijun_vdi_power_on(&v) == 0, "S1: cold-boot power_on");

	check(v.splash_loaded_count == 1u && v.splash_done == 1u, "S1: splash loaded once");
	check(v.splash_nonzero_pixels == exp_nz && g_mock.last_mmap_nonzero_u32 == exp_nz,
	      "S1: exact non-zero metallic ROI pixels blitted into splash dumb FB");
	check(g_mock.last_mmap_max_r == 212u, "S1: exact R=212 channel decoded into XRGB8888 [23:16]");
	check(v.splash_fb_id[0] != 0u && v.splash_fb_id[1] != 0u &&
	      v.splash_fb_id[0] != v.splash_fb_id[1], "S1: distinct splash_fb_id[0..1] on shared GEM");
	check(g_mock.live_dumb_handles == 3, "S1: 3 live dumb handles during 3.5s handoff (fb0, fb1, splash)");
	check(g_mock.last_dsi_commit.plane_fb == v.splash_fb_id[0] ||
	      g_mock.last_dsi_commit.plane_fb == v.splash_fb_id[1],
	      "S1: CRTC-0 scanning out splash_fb_id after handoff_sequence");
	check(g_mock.mock_local_tmp_open_attempts == 0, "S1: zero /data/local/tmp probes under UID 3036");

	/* Pre-RenderService mode-switch (e.g. SetDisplayMode 60Hz before Frame 1) keeps splash_fb_id[0]! */
	uint32_t mode_60 = 0u;
	for (uint32_t i = 0; i < v.mode_count; i++) {
		if (v.modes[i].refresh == 60u) {
			mode_60 = i;
			break;
		}
	}
	v.mode_down_debounce_ms = 0u;
	v.mode_down_debounce_configured = 1;
	check(dijun_vdi_set_mode(&v, mode_60) == 0, "S1: pre-client SetDisplayMode(60Hz)");
	check(g_mock.last_dsi_commit.plane_fb == v.splash_fb_id[0],
	      "S1: pre-client modeset preserves splash_fb_id[0] without black flash");

	/* Frame 1 from RenderService / paeonia-bootanim: splash kept until 2nd frame latches */
	struct dijun_vdi_client_buffer cb{};
	cb.fd = 99;
	cb.width = 1440;
	cb.height = 3200;
	cb.stride = 1440 * 4;
	cb.format = 12; /* RGBA_8888 */
	int32_t fence = -1;
	check(dijun_vdi_commit_client(&v, &cb, &fence) == 0, "S1: client commit #1");
	if (fence >= 0)
		dijun_vdi_close_owned_fence(fence);
	check(v.splash_gem_handle != 0u && g_mock.live_dumb_handles == 3,
	      "S1: splash retained across commit #1 transition");

	/* Frame 2 from RenderService: splash_fb_id[0..1] & 17.6 MB splash_gem_handle reclaimed! */
	fence = -1;
	check(dijun_vdi_commit_client(&v, &cb, &fence) == 0, "S1: client commit #2");
	if (fence >= 0)
		dijun_vdi_close_owned_fence(fence);
	check(v.splash_gem_handle == 0u && v.splash_fb_id[0] == 0u && v.splash_fb_id[1] == 0u &&
	      v.splash_reclaimed_count == 1u && g_mock.live_dumb_handles == 2,
	      "S1: splash dumb FB & GEM reclaimed immediately at frame_commit_count == 2");

	/* Subsequent daily screen wake-up (power_off -> power_on) MUST scan out pure-black fb_id[0]! */
	g_mock.mock_bootanim_finished = 1;
	check(dijun_vdi_power_off(&v) == 0, "S1: daily power_off");
	check(dijun_vdi_power_on(&v) == 0, "S1: daily power_on resume");
	check(v.splash_loaded_count == 1u && g_mock.live_dumb_handles == 2 &&
	      g_mock.last_dsi_commit.plane_fb == v.fb_id[0],
	      "S1: daily wake-up scans out pure-black fb_id[0], zero boot logo flash");

	dijun_vdi_fini(&v);
	check(g_mock.live_fb_count == 0 && g_mock.live_dumb_handles == 0 && g_mock.live_gem_handles == 0,
	      "S1: zero FB/Dumb/GEM leak after dijun_vdi_fini");
	std::printf("[PASS] W49H-S1 cold-boot splash handoff, mode-switch guard, 2-frame reclaim & daily wake verified\n");
}

void TestExternalDpPostBootOledLockAndCorruptInputs()
{
	uint32_t exp_nz = 0u;
	std::vector<uint8_t> uobp = BuildSyntheticSplashUobp(1440u, 3200u, 520u, 1124u, 16u, 16u, &exp_nz);

	/* Case A: Post-boot composer_host restart (bootevent.bootanimation.finished == true) skips splash */
	InitMockForSplash();
	g_mock.mock_bootanim_finished = 1;
	mock_set_boot_splash_ro(uobp.data(), static_cast<uint32_t>(uobp.size()));
	{
		struct dijun_vdi v{};
		check(dijun_vdi_init(&v) == 0, "S2A: init");
		check(dijun_vdi_power_on(&v) == 0, "S2A: power_on when bootanimation.finished==true");
		check(v.splash_loaded_count == 0u && g_mock.live_dumb_handles == 2 &&
		      g_mock.last_dsi_commit.plane_fb == v.fb_id[0],
		      "S2A: post-boot restart skips splash cleanly");
		dijun_vdi_fini(&v);
	}

	/* Case B: DP-1 external monitor NEVER loads phone boot splash */
	InitMockForSplash();
	g_mock.dp_conn_status = 1; /* CONNECTED */
	mock_set_boot_splash_ro(uobp.data(), static_cast<uint32_t>(uobp.size()));
	{
		struct dijun_vdi pri{};
		struct dijun_vdi dp{};
		check(dijun_vdi_init(&pri) == 0, "S2B: primary init");
		check(dijun_vdi_init_external(&dp, &pri, 61u) == 0, "S2B: dp init");
		check(dijun_vdi_power_on(&dp) == 0, "S2B: dp power_on");
		check(dp.splash_loaded_count == 0u && dp.splash_gem_handle == 0u,
		      "S2B: DP-1 external connector never loads boot splash");
		dijun_vdi_detach_external(&dp);
		dijun_vdi_fini(&pri);
	}

	/* Case C: oled_blank.lock and boot_splash=0 overlay conf disable splash */
	InitMockForSplash();
	g_mock.mock_oled_blank_lock_present = 1;
	mock_set_boot_splash_ro(uobp.data(), static_cast<uint32_t>(uobp.size()));
	{
		struct dijun_vdi v{};
		check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "S2C: oled_blank.lock power_on");
		check(v.splash_loaded_count == 0u && g_mock.live_dumb_handles == 2,
		      "S2C: oled_blank.lock skips splash");
		dijun_vdi_fini(&v);
	}

	InitMockForSplash();
	mock_set_overlay_conf("boot_splash=0\n");
	mock_set_boot_splash_ro(uobp.data(), static_cast<uint32_t>(uobp.size()));
	{
		struct dijun_vdi v{};
		check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "S2D: boot_splash=0 power_on");
		check(v.splash_loaded_count == 0u && g_mock.live_dumb_handles == 2,
		      "S2D: boot_splash=0 disables splash");
		dijun_vdi_fini(&v);
	}

	/* Default (no boot_splash=1 in overlay.conf): pure black handoff straight into pure PaeoniaOS */
	InitMockForSplash();
	mock_set_overlay_conf("");
	mock_set_boot_splash_ro(uobp.data(), static_cast<uint32_t>(uobp.size()));
	{
		struct dijun_vdi v{};
		check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "S2D2: default-off splash power_on");
		check(v.splash_loaded_count == 0u && g_mock.live_dumb_handles == 2 &&
		      g_mock.last_dsi_commit.plane_fb == v.fb_id[0],
		      "S2D2: default without boot_splash=1 skips 15th splash cleanly");
		dijun_vdi_fini(&v);
	}

	/* Case E: Truncated / corrupt UOB1 fails safe to pure black with 0 leaks */
	InitMockForSplash();
	std::vector<uint8_t> bad = uobp;
	bad.resize(54u); /* Truncate mid-QOI stream */
	mock_set_boot_splash_ro(bad.data(), static_cast<uint32_t>(bad.size()));
	{
		struct dijun_vdi v{};
		check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "S2E: truncated UOB1 power_on");
		check(v.splash_loaded_count == 0u && v.splash_gem_handle == 0u && g_mock.live_dumb_handles == 2,
		      "S2E: truncated UOB1 falls back cleanly to pure-black fb_id");
		dijun_vdi_fini(&v);
		check(g_mock.live_fb_count == 0 && g_mock.live_dumb_handles == 0, "S2E: zero leak");
	}

	/* Case F: Real production boot_splash.uobp (if present via env DIJUN_REAL_BOOT_SPLASH) */
	const char *real_path = std::getenv("DIJUN_REAL_BOOT_SPLASH");
	if (real_path != nullptr && real_path[0] != '\0') {
		std::FILE *fp = std::fopen(real_path, "rb");
		check(fp != nullptr, "S2F: open real boot_splash.uobp");
		if (fp != nullptr) {
			std::vector<uint8_t> real_bytes(131072u);
			size_t n = std::fread(real_bytes.data(), 1u, real_bytes.size(), fp);
			std::fclose(fp);
			real_bytes.resize(n);
			InitMockForSplash();
			mock_set_boot_splash_ro(real_bytes.data(), static_cast<uint32_t>(real_bytes.size()));
			struct dijun_vdi v{};
			check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0,
			      "S2F: real boot_splash.uobp power_on");
			check(v.splash_loaded_count == 1u && v.splash_nonzero_pixels == 51440u,
			      "S2F: real boot_splash.uobp decodes exact 51440 metallic pixels");
			dijun_vdi_fini(&v);
		}
	}
	std::printf("[PASS] W49H-S2 DP-1, post-boot, oled_blank, boot_splash=0 & corrupt UOB1 guards verified\n");
}

void WakeTestHotplugCb(uint32_t, bool, void *) {}

void TestWakeBacklightGateAllCases()
{
	/* Full VDI entry verification for Module #02.5 wake_bl_gate:
	 *   Case 1: Normal 2-frame Commit release (1st frame stays dark, 2nd frame lights up)
	 *   Case 2: Zero-commit 120ms deadline auto-release via RunLtpoPhaseBStep (0% deadlock)
	 *   Case 3: Single-commit then static screen still auto-releases at 120ms deadline
	 *   Case 4: Backlight(0) and POWER_STATUS_OFF disarm gate cleanly (zero ghost wake light)
	 *   Case 5: External DP-1 power cycle never arms or blocks primary backlight gate
	 */
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.mock_uid_override = 3036;
	g_mock.mock_bootanim_param_present = 1;
	g_mock.mock_bootanim_started = 1;
	g_mock.mock_bootanim_finished = 1;
	g_mock.dp_conn_status = 1; /* DP-1 connected for Case 5 */
	mock_set_overlay_conf("");
	mock_set_now_ms(50000);

	check(RegHotPlugCallback(WakeTestHotplugCb, nullptr) == 0, "WBG: RegHotPlugCallback");
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "WBG: cold-boot POWER_STATUS_ON");
	check(SetDisplayBacklight(0, 32000) == 0 && g_mock.backlight_hw > 0u,
	      "WBG: cold-boot SetDisplayBacklight lights immediately (handoff_done was 0)");

	int dmabufFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	check(dmabufFd >= 0, "WBG: create mock dmabuf fd");
	BufferHandle bh{};
	bh.fd = dmabufFd;
	bh.width = 1440;
	bh.height = 3200;
	bh.stride = 1440 * 4;
	bh.format = V1_0::PIXEL_FMT_RGBA_8888;
	bh.size = 1440 * 3200 * 4;
	bh.usage = 0;

	/* Case 1: OFF -> ON -> SetDisplayBacklight(32000) -> Commit #1 stays dark -> Commit #2 lights */
	mock_set_now_ms(60000);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C1: POWER_STATUS_OFF zeros backlight");
	mock_set_now_ms(61000);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C1: POWER_STATUS_ON arms wake_bl_gate without lighting stale frame");
	mock_set_now_ms(61005);
	check(SetDisplayBacklight(0, 32000) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C1: early SetDisplayBacklight(>0) deferred while wake_bl_gate armed");

	check(SetDisplayClientBuffer(0, bh, -1) == 0, "WBG-C1: SetDisplayClientBuffer #1");
	int32_t f1 = -1;
	mock_set_now_ms(61016);
	check(Commit(0, f1) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C1: 1st Commit decrements gate (2->1) and still keeps backlight dark");
	if (f1 >= 0)
		dijun_vdi_close_owned_fence(f1);

	check(SetDisplayClientBuffer(0, bh, -1) == 0, "WBG-C1: SetDisplayClientBuffer #2");
	int32_t f2 = -1;
	mock_set_now_ms(61025);
	check(Commit(0, f2) == 0 && g_mock.backlight_hw > 0u,
	      "WBG-C1: 2nd Commit opens gate (1->0) and lights deferred backlight immediately");
	if (f2 >= 0)
		dijun_vdi_close_owned_fence(f2);

	/* Case 2: Zero Commit -> 119ms stays dark -> 120ms timeout auto-releases via RunLtpoPhaseBStep */
	mock_set_now_ms(65000);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C2: POWER_STATUS_OFF");
	mock_set_now_ms(66000);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "WBG-C2: POWER_STATUS_ON");
	check(SetDisplayBacklight(0, 28000) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C2: SetDisplayBacklight(28000) deferred");
	mock_set_now_ms(66119);
	dijun_vdi_ltpo_phaseb_tick_for_test();
	check(g_mock.backlight_hw == 0u, "WBG-C2: +119ms before 120ms deadline stays dark");
	mock_set_now_ms(66120);
	dijun_vdi_ltpo_phaseb_tick_for_test();
	check(g_mock.backlight_hw > 0u, "WBG-C2: +120ms deadline auto-releases backlight with zero Commits");

	/* Case 3: Single Commit then static screen still releases cleanly at +120ms */
	mock_set_now_ms(70000);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C3: POWER_STATUS_OFF");
	mock_set_now_ms(71000);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "WBG-C3: POWER_STATUS_ON");
	check(SetDisplayBacklight(0, 30000) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C3: SetDisplayBacklight(30000) deferred");
	check(SetDisplayClientBuffer(0, bh, -1) == 0, "WBG-C3: SetDisplayClientBuffer single");
	int32_t f3 = -1;
	mock_set_now_ms(71010);
	check(Commit(0, f3) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C3: 1st Commit keeps dark");
	if (f3 >= 0)
		dijun_vdi_close_owned_fence(f3);
	mock_set_now_ms(71120);
	dijun_vdi_ltpo_phaseb_tick_for_test();
	check(g_mock.backlight_hw > 0u, "WBG-C3: static after 1st Commit releases at +120ms");

	/* Case 4a: SetDisplayBacklight(0) disarms gate & clears pending restore */
	mock_set_now_ms(75000);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C4a: POWER_STATUS_OFF");
	mock_set_now_ms(76000);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "WBG-C4a: POWER_STATUS_ON");
	check(SetDisplayBacklight(0, 26000) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C4a: deferred BL");
	check(SetDisplayBacklight(0, 0) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C4a: SetDisplayBacklight(0) clears gate & pending");
	mock_set_now_ms(76200);
	dijun_vdi_ltpo_phaseb_tick_for_test();
	check(g_mock.backlight_hw == 0u, "WBG-C4a: +200ms after BL=0 never ghost-lights");

	/* Case 4b: POWER_STATUS_OFF while armed clears gate cleanly */
	mock_set_now_ms(80000);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0, "WBG-C4b: OFF");
	mock_set_now_ms(81000);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "WBG-C4b: ON");
	check(SetDisplayBacklight(0, 26000) == 0 && g_mock.backlight_hw == 0u, "WBG-C4b: deferred");
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0 && g_mock.backlight_hw == 0u,
	      "WBG-C4b: immediate OFF disarms gate");
	mock_set_now_ms(81200);
	dijun_vdi_ltpo_phaseb_tick_for_test();
	check(g_mock.backlight_hw == 0u, "WBG-C4b: +200ms while OFF never ghost-lights");

	/* Case 5: External DP-1 power cycle never interferes with primary backlight */
	mock_set_now_ms(85000);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "WBG-C5: primary ON");
	check(SetDisplayBacklight(0, 32000) == 0, "WBG-C5: primary deferred BL");
	mock_set_now_ms(85130);
	dijun_vdi_ltpo_phaseb_tick_for_test();
	const uint32_t priBl = g_mock.backlight_hw;
	check(priBl > 0u, "WBG-C5: primary lit");
	dijun_vdi_notify_hpd_event_for_test();
	check(SetDisplayPowerStatus(1, V1_0::POWER_STATUS_ON) == 0, "WBG-C5: DP-1 ON");
	check(SetDisplayPowerStatus(1, V1_0::POWER_STATUS_OFF) == 0, "WBG-C5: DP-1 OFF");
	check(SetDisplayPowerStatus(1, V1_0::POWER_STATUS_ON) == 0, "WBG-C5: DP-1 re-ON");
	check(SetDisplayBacklight(0, 40000) == 0 && g_mock.backlight_hw > priBl,
	      "WBG-C5: DP-1 wake never arms primary wake_bl_gate (primary BL updates immediately)");

	if (dmabufFd >= 0)
		::close(dmabufFd);
	std::printf("[PASS] W49H-S3 Module #02.5 wake_bl_gate (2-commit, 120ms timeout, static-after-1, BL=0/OFF clear, DP-1 exempt) verified\n");
}

} /* namespace */

int main()
{
	TestColdBootSplashHandoffReclaimAndDailyWakeClean();
	TestExternalDpPostBootOledLockAndCorruptInputs();
	TestWakeBacklightGateAllCases();
	if (g_fails.load() != 0) {
		std::fprintf(stderr, "TOTAL FAILS: %d / %d\n", g_fails.load(), g_checks.load());
		return 1;
	}
	std::printf("ALL %d CHECKS PASSED\n", g_checks.load());
	return 0;
}
