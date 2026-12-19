/* SPDX-License-Identifier: Apache-2.0 */
/*
 * R3.2-C Dedicated Host Unit Test Suite:
 *   - T1: Non-16-aligned RGB/RGBA AFBC trailing padding-row edge bleed guard (Issue 9)
 *   - T2: LTPO Phase-B short-dwell thrash hysteresis, exponential cooldown & decay (Issue 4)
 *   - T3: High-frequency SetDisplayMode flip-flop oscillation debounce guard (Issue 4)
 *   - T4: CreateLayer/DestroyLayer surface churn LTPO activity notification (Issue 4)
 *   - T5: Multi-threaded TSan stress + fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <pthread.h>
#include <string>
#include <sys/eventfd.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" {
void dijun_vdi_ltpo_phaseb_tick_for_test(void);
void dijun_vdi_ltpo_daily_step_for_test(void);
}

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

constexpr uint64_t kAfbc16x16Rgb = DIJUN_MOD_AFBC_16x16_SPLIT_YTR;
constexpr uint64_t kAfbc32x8Rgb =
	((uint64_t)DRM_FORMAT_MOD_VENDOR_ARM << 56) |
	((uint64_t)DRM_FORMAT_MOD_ARM_TYPE_AFBC << 52) |
	AFBC_FORMAT_MOD_BLOCK_SIZE_32x8 | AFBC_FORMAT_MOD_YTR | AFBC_FORMAT_MOD_SPLIT;

void Check(bool cond, const char *msg)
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
	int count = 0;
	struct dirent *de = nullptr;
	while ((de = readdir(d)) != nullptr) {
		if (de->d_name[0] != '.')
			count++;
	}
	(void)closedir(d);
	return count;
}

int32_t FindModeByHz(const std::vector<V1_0::DisplayModeInfo> &modes, uint32_t hz)
{
	for (const auto &m : modes) {
		if (m.freshRate == hz)
			return m.id;
	}
	return -1;
}

BufferHandle *MakeMockAfbcHandle(int32_t w, int32_t h, int32_t fmt, uint64_t mod)
{
	const size_t bytes = sizeof(BufferHandle) + 4u * sizeof(int32_t);
	auto *bh = static_cast<BufferHandle *>(std::calloc(1u, bytes));
	bh->fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	bh->width = w;
	bh->height = h;
	bh->stride = w * 4;
	bh->size = w * h * 4;
	bh->format = fmt;
	bh->reserveInts = 4;
	bh->reserve[0] = static_cast<int32_t>(0x444A4D44u); /* DIJUN_BH_RESERVE_MOD_MAGIC */
	bh->reserve[1] = static_cast<int32_t>(static_cast<uint32_t>(mod & 0xFFFFFFFFull));
	bh->reserve[2] = static_cast<int32_t>(static_cast<uint32_t>((mod >> 32) & 0xFFFFFFFFull));
	bh->reserve[3] = 4096;
	return bh;
}

void FreeMockHandle(BufferHandle *bh)
{
	if (bh == nullptr)
		return;
	if (bh->fd >= 0)
		(void)close(bh->fd);
	std::free(bh);
}

void RunT1RgbAfbcEdgeGuard()
{
	struct dijun_vdi v{};
	v.fb_width = 1440u;
	v.fb_height = 3200u;

	/* 1. RosenWeb 1440x2740 (2740 % 16 == 4) scaled down -> insets bottom by 2px (2738), idempotent! */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1440; lc.height = 2740; lc.format = 12; /* RGBA_8888 */
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1440; lc.src_h = 2740;
		lc.dst_x = 0; lc.dst_y = 200; lc.dst_w = 1080; lc.dst_h = 2055;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_x == 0 && lc.src_w == 1440 &&
		      lc.src_y == 0 && lc.src_h == 2738,
		      "T1.1: RosenWeb 1440x2740 scaled down insets bottom 2px to 2738");
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_w == 1440 && lc.src_h == 2738,
		      "T1.1b: second call is strictly idempotent (2738 unchanged)");
	}

	/* 2. RosenWeb 1440x2740 upscaled -> insets bottom by 2px (2738) */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1440; lc.height = 2740; lc.format = 12;
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1440; lc.src_h = 2740;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 1440; lc.dst_h = 2800;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_w == 1440 && lc.src_h == 2738,
		      "T1.2: RosenWeb 1440x2740 upscaled insets bottom 2px to 2738");
	}

	/* 3. RosenWeb 1440x2740 1:1 unscaled (SCL_EN=0) -> untouched, zero scaling jitter */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1440; lc.height = 2740; lc.format = 12;
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1440; lc.src_h = 2740;
		lc.dst_x = 0; lc.dst_y = 232; lc.dst_w = 1440; lc.dst_h = 2740;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_w == 1440 && lc.src_h == 2740 &&
		      lc.dst_w == 1440 && lc.dst_h == 2740,
		      "T1.3: RosenWeb 1440x2740 1:1 unscaled remains exact 1:1 untouched");
	}

	/* 4. Single-axis X-downscale on 1440x2740 (shared Lanczos3 low-pass LUT has 5 Y taps) -> insets Y! */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1440; lc.height = 2740; lc.format = 12;
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1440; lc.src_h = 2740;
		lc.dst_x = 0; lc.dst_y = 200; lc.dst_w = 1080; lc.dst_h = 2740;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_w == 1440 && lc.src_h == 2738,
		      "T1.4: Single-axis X-downscale on 1440x2740 insets unaligned Y to 2738");
	}

	/* 5. Single-axis X-upscale on 640x2740 (Kronecker delta on Y) -> Y untouched! */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 640; lc.height = 2740; lc.format = 12;
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 640; lc.src_h = 2740;
		lc.dst_x = 0; lc.dst_y = 200; lc.dst_w = 960; lc.dst_h = 2740;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_w == 640 && lc.src_h == 2740,
		      "T1.5: Single-axis X-upscale keeps Y untouched (identity phase 0)");
	}

	/* 6. Pre-aligned 1440x2752 AFBC buffer with 1440x2740 crop (12px pad margin) scaled -> insets to 2738 */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1440; lc.height = 2752; lc.format = 12;
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1440; lc.src_h = 2740;
		lc.dst_x = 0; lc.dst_y = 200; lc.dst_w = 1080; lc.dst_h = 2055;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_w == 1440 && lc.src_h == 2738,
		      "T1.6: Pre-aligned 1440x2752 with 2740 crop scaled insets to 2738");
	}

	/* 7. Fullscreen 1440x3200 (16-aligned) scaled & 1:1 -> 100% untouched */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1440; lc.height = 3200; lc.format = 12;
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1440; lc.src_h = 3200;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 720; lc.dst_h = 1600;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_w == 1440 && lc.src_h == 3200,
		      "T1.7a: Fullscreen 1440x3200 16-aligned scaled remains untouched");

		/* Sub-crop far from bottom edge (bottom_margin=360 >= 16) -> untouched */
		lc.src_x = 0; lc.src_y = 100; lc.src_w = 1440; lc.src_h = 2740;
		lc.dst_w = 1080; lc.dst_h = 2055;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_y == 100 && lc.src_h == 2740,
		      "T1.7b: Fullscreen 1440x3200 interior sub-crop untouched");
	}

	/* 8. Both X and Y non-16-aligned (1080x2740) scaled -> insets both X & Y by 2px */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1080; lc.height = 2740; lc.format = 12;
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1080; lc.src_h = 2740;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 720; lc.dst_h = 1826;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_w == 1078 && lc.src_h == 2738,
		      "T1.8: Dual-axis non-16-aligned 1080x2740 insets to 1078x2738");
	}

	/* 9. Rot90 non-16-aligned RGB AFBC (1920x1080 -> 1080x1360) -> insets Y to 1078 */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1920; lc.height = 1080; lc.format = 12;
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1920; lc.src_h = 1080;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 1080; lc.dst_h = 1360;
		lc.rotation = DRM_MODE_ROTATE_90;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_w == 1920 && lc.src_h == 1078,
		      "T1.9: Rot90 RGB AFBC 1920x1080->1080x1360 insets unaligned Y to 1078");
	}

	/* 10. AFBC 32x8: 1440x2740 (2740%8=4 -> inset 2738) vs 1440x2744 (2744%8=0 -> untouched) */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1440; lc.height = 2740; lc.format = 12;
		lc.modifier = kAfbc32x8Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1440; lc.src_h = 2740;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 1080; lc.dst_h = 2055;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 && lc.src_h == 2738,
		      "T1.10a: AFBC 32x8 1440x2740 scaled insets to 2738");

		lc.height = 2744; lc.src_h = 2744;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 && lc.src_h == 2744,
		      "T1.10b: AFBC 32x8 1440x2744 (8-aligned) remains untouched");
	}

	/* 11. Tiny (<64px) scaled non-16-aligned RGB AFBC -> fail-closed -EINVAL (GPU fallback) */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 48; lc.height = 44; lc.format = 12;
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 48; lc.src_h = 44;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 96; lc.dst_h = 88;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == -EINVAL,
		      "T1.11: Tiny scaled non-16-aligned AFBC (<64px) falls back to GPU (-EINVAL)");
	}

	/* 12. Exact 8x upscale boundary (100x100 -> 800x800, 100%16=4) -> 98*8=784<800 -> -EINVAL */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 100; lc.height = 100; lc.format = 12;
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 100; lc.src_h = 100;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 800; lc.dst_h = 800;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == -EINVAL,
		      "T1.12: Post-inset >8x upscale caught safely by scale_size_check (-EINVAL)");
	}

	/* 13. Linear non-16-aligned RGB (modifier==0) -> untouched */
	{
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1440; lc.height = 2740; lc.format = 12;
		lc.modifier = 0ull;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = 1440; lc.src_h = 2740;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 1080; lc.dst_h = 2055;
		lc.rotation = DRM_MODE_ROTATE_0;
		Check(dijun_vdi_sanitize_layer_rects(&v, &lc) == 0 &&
		      lc.src_w == 1440 && lc.src_h == 2740,
		      "T1.13: Linear RGB 1440x2740 scaled remains untouched");
	}
}

void RunT2T3T4HdiTests()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_o2s_10modes = 1;
	g_mock.allow_seamless_vrr_nonblock = 1;
	mock_set_now_ms(10000);
	mock_set_ltpo_ro_modes_conf(
		"allow_24hz=1\nallow_40hz=1\nphase_b_vrr=1\nidle_stepdown=1\n"
		"idle_ms=1500\nmin_bl_threshold=411\nmode_down_debounce_ms=0\n");

	std::vector<V1_0::DisplayModeInfo> modes;
	Check(GetDisplaySupportedModes(0u, modes) == 0 && modes.size() >= 5u,
	      "HDI init & supported modes loaded");
	const int32_t m120 = FindModeByHz(modes, 120u);
	const int32_t m60 = FindModeByHz(modes, 60u);
	const int32_t m40 = FindModeByHz(modes, 40u);
	const int32_t m30 = FindModeByHz(modes, 30u);
	const int32_t m24 = FindModeByHz(modes, 24u);
	Check(m120 >= 0 && m60 >= 0 && m40 >= 0 && m30 >= 0 && m24 >= 0,
	      "All 120/60/40/30/24Hz modes present");

	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "Power ON");
	Check(SetDisplayBacklight(0u, 32768u) == 0, "Set BL");
	mock_advance_now_ms(200);
	dijun_vdi_ltpo_phaseb_tick_for_test();
	Check(g_mock.backlight_hw >= 411u, "HW BL >= 411 ready");

	/* Commit one RosenWeb 1440x2740 scaled AFBC layer end-to-end to finish handoff & prove T1 E2E */
	{
		V1_0::LayerInfo li{1440, 2740, V1_0::LAYER_TYPE_GRAPHIC, 0, V1_0::PIXEL_FMT_RGBA_8888};
		uint32_t lid = 0u;
		Check(CreateLayer(0u, li, lid) == 0 && lid > 0u, "T1-E2E: CreateLayer RosenWeb 1440x2740");
		BufferHandle *bh = MakeMockAfbcHandle(1440, 2740, 12, kAfbc16x16Rgb);
		V1_0::IRect crop{0, 0, 1440, 2740};
		V1_0::IRect dst{0, 200, 1080, 2055};
		Check(SetLayerBuffer(0u, lid, *bh, -1) == 0, "T1-E2E: SetLayerBuffer");
		Check(SetLayerCrop(0u, lid, crop) == 0, "T1-E2E: SetLayerCrop");
		Check(SetLayerRegion(0u, lid, dst) == 0, "T1-E2E: SetLayerRegion");
		bool needFlush = true;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
		      "T1-E2E: RosenWeb 1440x2740 scaled stays COMPOSITION_DEVICE");
		int32_t fence = -1;
		Check(Commit(0u, fence) == 0, "T1-E2E: Commit succeeds");
		Check(g_mock.last_dsi_commit.plane_count == 1u &&
		      g_mock.last_dsi_commit.plane_src_w[0] == 1440u &&
		      g_mock.last_dsi_commit.plane_src_h[0] == 2738u,
		      "T1-E2E: DRM atomic plane received exact sanitized src_w=1440 src_h=2738");
		if (fence >= 0)
			(void)close(fence);

		/* Now 1:1 unscaled RosenWeb 1440x2740 -> exact 2740 */
		V1_0::IRect dst11{0, 232, 1440, 2740};
		Check(SetLayerRegion(0u, lid, dst11) == 0, "T1-E2E: SetLayerRegion 1:1");
		needFlush = true;
		Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
		      "T1-E2E: RosenWeb 1440x2740 1:1 stays COMPOSITION_DEVICE");
		fence = -1;
		Check(Commit(0u, fence) == 0, "T1-E2E: Commit 1:1 succeeds");
		Check(g_mock.last_dsi_commit.plane_count == 1u &&
		      g_mock.last_dsi_commit.plane_src_w[0] == 1440u &&
		      g_mock.last_dsi_commit.plane_src_h[0] == 2740u,
		      "T1-E2E: DRM atomic 1:1 plane preserved exact src_w=1440 src_h=2740");
		if (fence >= 0)
			(void)close(fence);

		Check(DestroyLayer(0u, lid) == 0, "T1-E2E: DestroyLayer");
		FreeMockHandle(bh);
	}

	/* T3: High-frequency SetDisplayMode flip-flop guard (with mode_down_debounce_ms=0) */
	{
		mock_set_now_ms(20000);
		/* Monotonic down-step 120->60->40->30->24->120 must still be 0ms immediate */
		const int32_t mono[5] = { m60, m40, m30, m24, m120 };
		for (int i = 0; i < 5; i++) {
			Check(SetDisplayMode(0u, static_cast<uint32_t>(mono[i])) == 0,
			      "T3.1: monotonic SetDisplayMode ok");
			uint32_t cur = 999u;
			Check(GetDisplayMode(0u, cur) == 0 && cur == static_cast<uint32_t>(mono[i]),
			      "T3.1: monotonic tier immediate at 0ms");
		}
		const uint32_t execBeforeOsc = g_mock.commit_count;

		/* Advance past 2000ms window so oscillation state is fresh */
		mock_set_now_ms(25000);
		/* Rapid 120 -> 60 -> 120 -> 60 -> 120 flip-flop within 200ms */
		Check(SetDisplayMode(0u, static_cast<uint32_t>(m60)) == 0, "T3.2: drop1");
		mock_advance_now_ms(30);
		Check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0, "T3.2: up1 (rev=1)");
		mock_advance_now_ms(30);
		Check(SetDisplayMode(0u, static_cast<uint32_t>(m60)) == 0, "T3.2: drop2 (rev=2)");
		mock_advance_now_ms(30);
		Check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0, "T3.2: up2 (rev=3, immediate!)");
		const uint32_t execAfterUp2 = g_mock.commit_count;
		Check(execAfterUp2 > execBeforeOsc, "T3.2: initial flips executed");

		/* Now rapid drop3 (120 -> 60) inside oscillation window MUST be coalesced (no immediate commit!) */
		mock_advance_now_ms(30);
		Check(SetDisplayMode(0u, static_cast<uint32_t>(m60)) == 0, "T3.3: drop3 coalesced");
		Check(g_mock.commit_count == execAfterUp2,
		      "T3.3: rapid oscillation drop3 deferred (ZERO modeset flicker!)");

		/* Bouncing back to 120Hz within 400ms cancels pending down-shift with ZERO modeset! */
		mock_advance_now_ms(100);
		Check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0, "T3.4: bounce back 120Hz");
		Check(g_mock.commit_count == execAfterUp2,
		      "T3.4: bounce back 120Hz cancelled pending down-shift with ZERO modeset!");

		/* Sustained 3-second bounce storm (15 cycles x 200ms = 3000ms > 2000ms window):
		 * R2-Kill #4B verifies guard refreshes on caught bounce-back and NEVER leaks raw flickers! */
		for (int c = 0; c < 15; c++) {
			mock_advance_now_ms(100);
			Check(SetDisplayMode(0u, static_cast<uint32_t>(m60)) == 0, "T3.4b: storm drop coalesced");
			mock_advance_now_ms(100);
			Check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0, "T3.4b: storm bounce cancels");
		}
		Check(g_mock.commit_count == execAfterUp2,
		      "T3.4b: 3000ms continuous 120<->60 storm produced ZERO hardware modesets!");

		/* After >2000ms calm window, oscillation state decays and down-shift is 0ms immediate again */
		mock_advance_now_ms(2500);
		const uint32_t execCalm = g_mock.commit_count;
		Check(SetDisplayMode(0u, static_cast<uint32_t>(m60)) == 0 &&
		      g_mock.commit_count > execCalm,
		      "T3.5: after >2000ms calm, single down-shift returns to 0ms immediate");
		Check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0, "T3.5: restore 120Hz");
	}

	/* T2: LTPO Phase-B short-dwell thrash hysteresis, cooldown cap & decay */
	{
		mock_set_now_ms(40000);
		/* Ensure fresh activity at t=40000 */
		V1_0::LayerInfo li{1440, 2740, V1_0::LAYER_TYPE_GRAPHIC, 0, V1_0::PIXEL_FMT_RGBA_8888};
		uint32_t lid = 0u;
		Check(CreateLayer(0u, li, lid) == 0, "T2: note activity via CreateLayer");
		Check(DestroyLayer(0u, lid) == 0, "T2: DestroyLayer");

		/* 1. First clean idle >= 1500ms enters Phase-B immediately (zero drift) */
		mock_set_now_ms(41600);
		dijun_vdi_ltpo_phaseb_tick_for_test();
		char stbuf[512]{};
		Check(mock_get_ltpo_phaseb_state(stbuf, sizeof(stbuf)) > 0 &&
		      std::strstr(stbuf, "phase_b_active=1") != nullptr &&
		      std::strstr(stbuf, "thrash_level=0") != nullptr,
		      "T2.1: first idle (1600ms) enters Phase-B with thrash_level=0");

		/* 2. Short dwell (400ms < 3000ms) leave via CreateLayer + tick -> thrash_level=1! */
		mock_set_now_ms(42000);
		Check(CreateLayer(0u, li, lid) == 0, "T2.2: CreateLayer wakes activity at 42000");
		Check(DestroyLayer(0u, lid) == 0, "T2.2: DestroyLayer");
		dijun_vdi_ltpo_phaseb_tick_for_test();
		Check(mock_get_ltpo_phaseb_state(stbuf, sizeof(stbuf)) > 0 &&
		      std::strstr(stbuf, "phase_b_active=0") != nullptr &&
		      std::strstr(stbuf, "thrash_level=1") != nullptr,
		      "T2.2: short dwell (400ms) LEAVE increments thrash_level=1");

		/* 3. At 1600ms idle (t=43600) -> BLOCKED by 2x (3000ms) thrash cooldown! */
		mock_set_now_ms(43600);
		dijun_vdi_ltpo_phaseb_tick_for_test();
		Check(mock_get_ltpo_phaseb_state(stbuf, sizeof(stbuf)) > 0 &&
		      std::strstr(stbuf, "phase_b_active=0") != nullptr,
		      "T2.3: 1600ms idle blocked by thrash_level=1 (3000ms cooldown)");

		/* 4. At 3100ms idle (t=45100) -> enters Phase-B! */
		mock_set_now_ms(45100);
		dijun_vdi_ltpo_phaseb_tick_for_test();
		Check(mock_get_ltpo_phaseb_state(stbuf, sizeof(stbuf)) > 0 &&
		      std::strstr(stbuf, "phase_b_active=1") != nullptr,
		      "T2.4: 3100ms idle passes 2x cooldown and enters Phase-B");

		/* 5. Sustained dwell >= 3000ms (t=48500, dwell=3400ms) -> LEAVE resets thrash_level=0! */
		mock_set_now_ms(48500);
		Check(CreateLayer(0u, li, lid) == 0 && DestroyLayer(0u, lid) == 0, "T2.5: wake after sustained dwell");
		dijun_vdi_ltpo_phaseb_tick_for_test();
		Check(mock_get_ltpo_phaseb_state(stbuf, sizeof(stbuf)) > 0 &&
		      std::strstr(stbuf, "phase_b_active=0") != nullptr &&
		      std::strstr(stbuf, "thrash_level=0") != nullptr,
		      "T2.5: sustained dwell (>=3000ms) resets thrash_level=0");

		/* 6. Thrash decay after >= 15000ms without thrash */
		mock_set_now_ms(50100);
		dijun_vdi_ltpo_phaseb_tick_for_test(); /* enter */
		mock_set_now_ms(50400);
		Check(CreateLayer(0u, li, lid) == 0 && DestroyLayer(0u, lid) == 0, "T2.6: short dwell wake");
		dijun_vdi_ltpo_phaseb_tick_for_test(); /* leave -> thrash_level=1 at 50400 */
		Check(mock_get_ltpo_phaseb_state(stbuf, sizeof(stbuf)) > 0 &&
		      std::strstr(stbuf, "thrash_level=1") != nullptr,
		      "T2.6a: thrash_level=1 after short dwell");
		/* Keep active past 15000ms decay window (t=66000) */
		mock_set_now_ms(66000);
		Check(CreateLayer(0u, li, lid) == 0 && DestroyLayer(0u, lid) == 0, "T2.6b: activity at 66000");
		mock_set_now_ms(67600); /* 1600ms idle, >15s since 50400 */
		dijun_vdi_ltpo_phaseb_tick_for_test();
		Check(mock_get_ltpo_phaseb_state(stbuf, sizeof(stbuf)) > 0 &&
		      std::strstr(stbuf, "phase_b_active=1") != nullptr &&
		      std::strstr(stbuf, "thrash_level=0") != nullptr,
		      "T2.6c: thrash_level decayed to 0 after >=15000ms calm");
	}

	/* T4: Surface churn (CreateLayer/DestroyLayer every 800ms during BufferQueue starvation) blocks Phase-B */
	{
		mock_set_now_ms(80000);
		V1_0::LayerInfo li{1440, 2740, V1_0::LAYER_TYPE_GRAPHIC, 0, V1_0::PIXEL_FMT_RGBA_8888};
		uint32_t lid = 0u;
		Check(CreateLayer(0u, li, lid) == 0 && DestroyLayer(0u, lid) == 0, "T4: wake");
		dijun_vdi_ltpo_phaseb_tick_for_test();
		bool stayedNormal = true;
		for (int step = 0; step < 6; step++) {
			mock_advance_now_ms(800);
			Check(CreateLayer(0u, li, lid) == 0 && DestroyLayer(0u, lid) == 0,
			      "T4: surface churn Create/Destroy");
			dijun_vdi_ltpo_phaseb_tick_for_test();
			char stbuf[512]{};
			if (mock_get_ltpo_phaseb_state(stbuf, sizeof(stbuf)) > 0 &&
			    std::strstr(stbuf, "phase_b_active=1") != nullptr) {
				stayedNormal = false;
			}
		}
		Check(stayedNormal,
		      "T4: rapid Surface churn (every 800ms, zero Commit) prevents premature Phase-B flicker");
	}
}

void *TsanWorker(void *arg)
{
	const int tid = *static_cast<int *>(arg);
	struct dijun_vdi v{};
	v.fb_width = 1440u;
	v.fb_height = 3200u;

	for (int i = 0; i < 150; i++) {
		struct dijun_vdi_layer_commit lc{};
		lc.width = 1440;
		lc.height = (i & 1) ? 2740 : 3200;
		lc.format = 12;
		lc.modifier = kAfbc16x16Rgb;
		lc.src_x = 0; lc.src_y = 0; lc.src_w = lc.width; lc.src_h = lc.height;
		lc.dst_x = 0; lc.dst_y = 0; lc.dst_w = 1080; lc.dst_h = 2055;
		lc.rotation = DRM_MODE_ROTATE_0;
		const int rc = dijun_vdi_sanitize_layer_rects(&v, &lc);
		if (rc != 0 || ((i & 1) ? (lc.src_h != 2738) : (lc.src_h != 3200)))
			Check(false, "T5: concurrent sanitize mismatch");

		if ((i % 15) == 0) {
			V1_0::LayerInfo li{1440, 2740, V1_0::LAYER_TYPE_GRAPHIC, 0, V1_0::PIXEL_FMT_RGBA_8888};
			uint32_t lid = 0u;
			if (CreateLayer(0u, li, lid) == 0)
				(void)DestroyLayer(0u, lid);
		}
		if ((i % 20) == 0 && tid == 0)
			dijun_vdi_ltpo_phaseb_tick_for_test();
	}
	return nullptr;
}

void RunT5TsanStress()
{
	const int fdBase = CountOpenFds();
	pthread_t ths[4];
	int tids[4] = {0, 1, 2, 3};
	for (int i = 0; i < 4; i++)
		Check(pthread_create(&ths[i], nullptr, TsanWorker, &tids[i]) == 0, "T5: pthread_create");
	for (int i = 0; i < 4; i++)
		pthread_join(ths[i], nullptr);
	const int fdAfter = CountOpenFds();
	Check(fdAfter == fdBase, "T5: fd_delta == 0 after concurrent stress");
}

} // namespace

int main()
{
	RunT1RgbAfbcEdgeGuard();
	RunT2T3T4HdiTests();
	RunT5TsanStress();

	const int checks = g_checks.load();
	const int fails = g_fails.load();
	std::printf("GOAL23_DISPLAY_VDI_TESTS checks=%d fails=%d\n", checks, fails);
	return fails == 0 ? 0 : 1;
}
