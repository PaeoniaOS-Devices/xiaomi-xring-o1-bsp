/* SPDX-License-Identifier: Apache-2.0 */
/*
 * R3.5.6 WS-A (P1-1 DP-1 mirror/extended Letterbox + PrePQ + alpha/blend + dup fence,
 * and 1f camera zoom prepare_rot_fallback benign regression) host verification suite.
 */
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <mutex>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" void dijun_vdi_notify_hpd_event_for_test(void);

namespace {

constexpr uint32_t kBhModMagic = 0x444A4D44u;
constexpr uint64_t kAfbcRgbMod =
	(static_cast<uint64_t>(DRM_FORMAT_MOD_VENDOR_ARM) << 56) |
	(static_cast<uint64_t>(DRM_FORMAT_MOD_ARM_TYPE_AFBC) << 52) |
	AFBC_FORMAT_MOD_BLOCK_SIZE_16x16 | AFBC_FORMAT_MOD_YTR | AFBC_FORMAT_MOD_SPARSE;

int g_checks = 0;
int g_failures = 0;

void check(bool cond, const char *what)
{
	g_checks++;
	if (cond) {
		std::printf("PASS %s\n", what);
		return;
	}
	g_failures++;
	std::printf("FAIL %s\n", what);
}

int CountOpenFds(void)
{
	DIR *dir = opendir("/proc/self/fd");
	if (dir == nullptr)
		return -1;
	int count = 0;
	int dirFd = dirfd(dir);
	struct dirent *de = nullptr;
	while ((de = readdir(dir)) != nullptr) {
		if (de->d_name[0] == '.')
			continue;
		int fd = std::atoi(de->d_name);
		if (fd == dirFd)
			continue;
		count++;
	}
	closedir(dir);
	return count;
}

struct ScopedBh {
	BufferHandle *p;
	ScopedBh(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt, uint64_t mod = 0ULL)
	{
		size_t sz = sizeof(BufferHandle) + 4u * sizeof(int32_t);
		p = static_cast<BufferHandle *>(std::calloc(1, sz));
		p->fd = fd;
		p->width = w;
		p->height = h;
		p->stride = stride;
		p->size = stride * h * 2;
		p->format = fmt;
		p->reserveFds = 0;
		p->reserveInts = 4;
		p->reserve[0] = static_cast<int32_t>(kBhModMagic);
		p->reserve[1] = static_cast<int32_t>(mod & 0xFFFFFFFFull);
		p->reserve[2] = static_cast<int32_t>((mod >> 32u) & 0xFFFFFFFFull);
		p->reserve[3] = 0;
	}
	~ScopedBh()
	{
		std::free(p);
	}
};

std::mutex g_hpMu;
std::vector<std::pair<uint32_t, bool>> g_hpList;

void OnHotplug(uint32_t devId, bool connected, void *data)
{
	(void)data;
	std::lock_guard<std::mutex> lk(g_hpMu);
	g_hpList.push_back({devId, connected});
}

void WaitDpAudioToken(const char *needle)
{
	char txt[256];
	for (int i = 0; i < 80; i++) {
		std::memset(txt, 0, sizeof(txt));
		(void)mock_get_dp_audio_state(txt, sizeof(txt));
		if (std::strstr(txt, needle) != nullptr)
			return;
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
	}
}

void DrainReleaseFences(uint32_t devId)
{
	std::vector<uint32_t> rl;
	std::vector<int32_t> rf;
	if (GetDisplayReleaseFence(devId, rl, rf) == 0) {
		for (int32_t f : rf) {
			if (f >= 0)
				(void)dijun_sys_close(f);
		}
	}
}

bool VerifyScalerstage1_alt_loaderms(const struct dijun_dpu_2d_scaler_cfg &sc)
{
	if (sc.interp_method != DIJUN_SCALER_2D_LANCZOS3)
		return false;
	for (uint32_t i = 0; i < 64u; i++) {
		int32_t sum =
			static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_0_5[i]) +
			static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_1_4[i]) +
			static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_2_3[i]) +
			static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_2_3[128u - i]) +
			static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_1_4[128u - i]) +
			static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_0_5[128u - i]);
		if (sum != 1024)
			return false;
	}
	int32_t mid =
		static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_0_5[64]) +
		static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_1_4[64]) +
		static_cast<int32_t>(sc.lanczos3_kernel.lanczos3_kernel_2_3[64]);
	return mid == 512;
}

bool IsVideoRch(uint32_t rch)
{
	return rch < DIJUN_RCH_COUNT && (((DIJUN_DPU_VIDEO_RCH_MASK >> rch) & 1u) != 0u);
}

void TestLetterboxMath(void)
{
	int32_t x = -1, y = -1, w = -1, h = -1;

	/* Portrait 4K60 */
	check(dijun_vdi_compute_mirror_letterbox(1440, 3200, 3840, 2160, &x, &y, &w, &h) == 0 &&
	      x == 1434 && y == 0 && w == 972 && h == 2160,
	      "letterbox portrait 1440x3200 -> 3840x2160 == 972x2160@(1434,0)");

	/* Landscape 4K60 */
	check(dijun_vdi_compute_mirror_letterbox(3200, 1440, 3840, 2160, &x, &y, &w, &h) == 0 &&
	      x == 0 && y == 216 && w == 3840 && h == 1728,
	      "letterbox landscape 3200x1440 -> 3840x2160 == 3840x1728@(0,216)");

	/* Portrait 1080p60 */
	check(dijun_vdi_compute_mirror_letterbox(1440, 3200, 1920, 1080, &x, &y, &w, &h) == 0 &&
	      x == 716 && y == 0 && w == 486 && h == 1080,
	      "letterbox portrait 1440x3200 -> 1920x1080 == 486x1080@(716,0)");

	/* Landscape 1080p60 */
	check(dijun_vdi_compute_mirror_letterbox(3200, 1440, 1920, 1080, &x, &y, &w, &h) == 0 &&
	      x == 0 && y == 108 && w == 1920 && h == 864,
	      "letterbox landscape 3200x1440 -> 1920x1080 == 1920x864@(0,108)");

	/* Portrait 2K60 & UWQHD */
	check(dijun_vdi_compute_mirror_letterbox(1440, 3200, 2560, 1440, &x, &y, &w, &h) == 0 &&
	      x == 956 && y == 0 && w == 648 && h == 1440,
	      "letterbox portrait 1440x3200 -> 2560x1440 == 648x1440@(956,0)");
	check(dijun_vdi_compute_mirror_letterbox(1440, 3200, 3440, 1440, &x, &y, &w, &h) == 0 &&
	      x == 1396 && y == 0 && w == 648 && h == 1440,
	      "letterbox portrait 1440x3200 -> 3440x1440 == 648x1440@(1396,0)");

	/* 1:1 native fast path */
	check(dijun_vdi_compute_mirror_letterbox(3840, 2160, 3840, 2160, &x, &y, &w, &h) == 0 &&
	      x == 0 && y == 0 && w == 3840 && h == 2160,
	      "letterbox 1:1 3840x2160 -> 3840x2160");

	/* >4x downscale returns -ERANGE; center-cropped 1440x2880 -> 1280x720 succeeds cleanly */
	check(dijun_vdi_compute_mirror_letterbox(1440, 3200, 1280, 720, &x, &y, &w, &h) == -ERANGE,
	      "letterbox 1440x3200 -> 1280x720 rejects >4x downscale with -ERANGE");
	check(dijun_vdi_compute_mirror_letterbox(1440, 2880, 1280, 720, &x, &y, &w, &h) == 0 &&
	      x == 460 && y == 0 && w == 360 && h == 720,
	      "letterbox cropped 1440x2880 -> 1280x720 == 360x720@(460,0)");

	/* Boundary 4.0x odd-round guard */
	check(dijun_vdi_compute_mirror_letterbox(1442, 2880, 1280, 720, &x, &y, &w, &h) == 0 &&
	      w == 362 && h == 720 && static_cast<int64_t>(w) * 4ll >= 1442ll &&
	      x >= 0 && x + w <= 1280,
	      "letterbox boundary 1442x2880 -> 1280x720 guards 4x even-round");

	/* >8x upscale capped cleanly at 8x centered */
	check(dijun_vdi_compute_mirror_letterbox(200, 100, 3840, 2160, &x, &y, &w, &h) == 0 &&
	      w == 1600 && h == 800 && x == 1120 && y == 680,
	      "letterbox tiny 200x100 -> 3840x2160 caps at 8x centered 1600x800@(1120,680)");

	/* Invalid / out-of-range inputs */
	check(dijun_vdi_compute_mirror_letterbox(0, 3200, 3840, 2160, &x, &y, &w, &h) == -EINVAL &&
	      dijun_vdi_compute_mirror_letterbox(1440, 3200, 3840, 2160, nullptr, &y, &w, &h) == -EINVAL &&
	      dijun_vdi_compute_mirror_letterbox(8, 8, 3840, 2160, &x, &y, &w, &h) == -ERANGE,
	      "letterbox rejects invalid/sub-min dims");

	/* Sweep arbitrary odd/even resolutions verifying invariants */
	const int32_t srcs[][2] = {
		{1440, 3200}, {3200, 1440}, {1080, 2400}, {1920, 1080},
		{1916, 1076}, {1281, 721}, {721, 1281}, {2560, 1440},
		{3840, 2160}, {640, 480}, {320, 180}, {1442, 2880},
	};
	const int32_t crtcs[][2] = {
		{3840, 2160}, {2560, 1440}, {1920, 1080}, {1921, 1081},
		{1366, 768}, {1280, 720}, {3440, 1440}, {1600, 900},
		{1024, 768}, {801, 601},
	};
	bool sweepOk = true;
	for (const auto &s : srcs) {
		for (const auto &c : crtcs) {
			int32_t lx = 0, ly = 0, lw = 0, lh = 0;
			int rc = dijun_vdi_compute_mirror_letterbox(s[0], s[1], c[0], c[1],
				&lx, &ly, &lw, &lh);
			if (rc == 0) {
				const bool oneToOne = (s[0] == c[0] && s[1] == c[1]);
				if (lx < 0 || ly < 0 || lw < 4 || lh < 4 ||
				    lx + lw > c[0] || ly + lh > c[1])
					sweepOk = false;
				if (!oneToOne && (((lx | ly | lw | lh) & 1) != 0))
					sweepOk = false;
				if ((s[0] != lw || s[1] != lh) &&
				    (static_cast<int64_t>(s[0]) > static_cast<int64_t>(lw) * 4ll ||
				     static_cast<int64_t>(s[1]) > static_cast<int64_t>(lh) * 4ll ||
				     static_cast<int64_t>(lw) > static_cast<int64_t>(s[0]) * 8ll ||
				     static_cast<int64_t>(lh) > static_cast<int64_t>(s[1]) * 8ll))
					sweepOk = false;
			} else if (rc != -ERANGE) {
				sweepOk = false;
			}
		}
	}
	check(sweepOk, "letterbox 120-case odd/even invariant sweep");
}

void TestDirectExtClientRch(void)
{
	/* Standalone low-level verification of dijun_vdi_commit_client_rch on 1080p60 & 720p60 */
	struct dijun_vdi pri, dp;
	std::memset(&pri, 0, sizeof(pri));
	std::memset(&dp, 0, sizeof(dp));
	pri.fd = -1;
	dp.fd = -1;
	dp.shared_fd = 1;
	dp.is_external = 1;
	check(dijun_vdi_init(&pri) == 0 && dijun_vdi_init_external(&dp, &pri, 61u) == 0,
	      "direct-ext init pri + dp(conn=61) ok");

	uint32_t m1080 = dp.selected_mode;
	for (uint32_t mi = 0; mi < dp.mode_count; mi++) {
		if (dp.modes[mi].width == 1920u && dp.modes[mi].height == 1080u)
			m1080 = mi;
	}
	check(dijun_vdi_set_mode(&dp, m1080) == 0 && dijun_vdi_power_on(&dp) == 0,
	      "direct-ext switch to 1080p60 and power_on ok");

	int dfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	struct dijun_vdi_client_buffer cbuf{dfd, 1440, 3200, 1440 * 4, 12};
	int32_t pf = -1;
	check(dijun_vdi_commit_client_rch(&dp, &cbuf, -1, 0ULL, -1, &pf) == 0,
	      "direct-ext 1440x3200 -> 1920x1080 commit_client_rch ok");
	dijun_vdi_close_owned_fence(pf);
	check(g_mock.last_dp_commit.plane_dst_x[0] == 716 &&
	      g_mock.last_dp_commit.plane_dst_y[0] == 0 &&
	      g_mock.last_dp_commit.plane_dst_w[0] == 486u &&
	      g_mock.last_dp_commit.plane_dst_h[0] == 1080u &&
	      g_mock.last_dp_commit.plane_scaler_en[0] == 1u &&
	      g_mock.last_dp_commit.plane_alpha_seen[0] == 1 &&
	      g_mock.last_dp_commit.plane_alpha[0] == 65535u &&
	      g_mock.last_dp_commit.plane_blend_mode_seen[0] == 1 &&
	      g_mock.last_dp_commit.plane_blend_mode[0] == DRM_MODE_BLEND_PIXEL_NONE,
	      "direct-ext 1080p60 produces 486x1080@(716,0) + scaler + alpha + blend");

	/* Synthetic 720p60 external sink (>4x downscale -> center-crop 1440x2880@(0,160) -> 360x720@(460,0)) */
	dp.fb_width = 1280u;
	dp.fb_height = 720u;
	pf = -1;
	check(dijun_vdi_commit_client_rch(&dp, &cbuf, -1, 0ULL, -1, &pf) == 0,
	      "direct-ext 1440x3200 -> 1280x720 center-crop fallback ok");
	dijun_vdi_close_owned_fence(pf);
	check(g_mock.last_dp_commit.plane_src_y[0] == 160u &&
	      g_mock.last_dp_commit.plane_src_h[0] == 2880u &&
	      g_mock.last_dp_commit.plane_dst_x[0] == 460 &&
	      g_mock.last_dp_commit.plane_dst_w[0] == 360u &&
	      g_mock.last_dp_commit.plane_dst_h[0] == 720u &&
	      g_mock.last_dp_commit.plane_scaler_en[0] == 1u,
	      "direct-ext 720p60 center-crops to 1440x2880@(0,160) -> 360x720@(460,0)");

	(void)close(dfd);
	dijun_vdi_detach_external(&dp);
	dijun_vdi_fini(&pri);
}

void TestDp1MirrorAndCamera1fViaHdi(void)
{
	/* Plug DP-1 (4K60 mirror mode + CEA audio) */
	g_mock.dp_mode_profile = 0; /* 4K60 default */
	g_mock.dp_edid_has_cea_audio = 1;
	mock_set_dp_extended_conf("extended=0\n");
	mock_emit_dp_uevent(1);
	dijun_vdi_notify_hpd_event_for_test();
	WaitDpAudioToken("connected=1");
	check(std::strstr(g_mock.dp_audio_state_text, "connected=1") != nullptr,
	      "hdi DP-1 plug sets dp_audio connected=1");

	/* 1) Client-composition path: portrait 1440x3200 RGBA_8888 + real acquire fence */
	LayerInfo li{};
	li.width = 1440;
	li.height = 3200;
	li.type = V1_0::LAYER_TYPE_GRAPHIC;
	li.bpp = 32;
	li.pixFormat = static_cast<V1_0::PixelFormat>(12);
	IRect fullRect{0, 0, 1440, 3200};
	LayerAlpha opaqueAlpha{true, false, 255, 255, 0};

	uint32_t cliOnlyLid = 0;
	check(CreateLayer(0u, li, cliOnlyLid) == 0, "client-mirror CreateLayer ok");
	(void)SetLayerRegion(0u, cliOnlyLid, fullRect);
	(void)SetLayerCrop(0u, cliOnlyLid, fullRect);
	(void)SetLayerZorder(0u, cliOnlyLid, 0u);
	(void)SetLayerAlpha(0u, cliOnlyLid, opaqueAlpha);
	(void)SetLayerCompositionType(0u, cliOnlyLid, V1_0::COMPOSITION_CLIENT);
	int tmpLayerFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh tmpLayerBh(tmpLayerFd, 1440, 3200, 1440 * 4, 12, 0ULL);
	(void)SetLayerBuffer(0u, cliOnlyLid, *tmpLayerBh.p, -1);
	(void)close(tmpLayerFd);

	bool needFlush = false;
	check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
	      "client-mirror PrepareDisplayLayers enters client path");

	const int fdsBeforeCommit1 = CountOpenFds();
	int bufFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	int acqFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh bh(bufFd, 1440, 3200, 1440 * 4, 12, 0ULL);
	check(SetDisplayClientBuffer(0u, *bh.p, acqFd) == 0, "client-mirror SetDisplayClientBuffer portrait");
	(void)close(bufFd);
	/* acqFd ownership transferred to SetDisplayClientBuffer */

	int32_t presentFence = -1;
	check(Commit(0u, presentFence) == 0, "client-mirror Commit(0) portrait ok");
	if (presentFence >= 0)
		(void)dijun_sys_close(presentFence);
	DrainReleaseFences(0u);
	/* First SetDisplayClientBuffer retains 1 dup'd client buffer fd; acqFd + duped DP fence both closed */
	check(CountOpenFds() == fdsBeforeCommit1 + 1,
	      "client-mirror portrait consumes primary & duped DP fences with zero leak");

	const struct mock_commit dpC = g_mock.last_dp_commit;
	const struct mock_commit dsiC = g_mock.last_dsi_commit;
	check(dpC.crtc_obj == 104u && dpC.plane_count == 1u && dpC.plane_ids[0] == 105u,
	      "client-mirror DP-1 committed on crtc=104 plane=105");
	check(dpC.plane_src_w[0] == 1440u && dpC.plane_src_h[0] == 3200u &&
	      dpC.plane_dst_x[0] == 1434 && dpC.plane_dst_y[0] == 0 &&
	      dpC.plane_dst_w[0] == 972u && dpC.plane_dst_h[0] == 2160u,
	      "client-mirror portrait 1440x3200 -> 972x2160@(1434,0) on 4K60");
	check(dpC.plane_scaler_en[0] == 1u && dpC.plane_scaler_blob[0] != 0u &&
	      g_mock.scaler_blob_created_seen == 1,
	      "client-mirror enables prepq_scaler_en=1 with valid scaler blob");
	const struct dijun_dpu_2d_scaler_cfg sc = g_mock.last_scaler_blob_data;
	const int64_t stepDiff = static_cast<int64_t>(sc.x_step) - static_cast<int64_t>(sc.y_step);
	check(sc.stripe_width_in == 1440u && sc.stripe_height_in == 3200u &&
	      sc.stripe_width_out == 972u && sc.stripe_height_out == 2160u &&
	      stepDiff >= -2 && stepDiff <= 2 && VerifyScalerstage1_alt_loaderms(sc),
	      "client-mirror 1392B 2D scaler blob has isotropic x_step==y_step and exact tap sums");
	check(dpC.plane_alpha_seen[0] == 1 && dpC.plane_alpha[0] == 65535u &&
	      dpC.plane_blend_mode_seen[0] == 1 &&
	      dpC.plane_blend_mode[0] == DRM_MODE_BLEND_PIXEL_NONE,
	      "client-mirror programs alpha=65535 and blend_mode=PIXEL_NONE");
	check(dpC.plane_acquire_fences[0] >= 0,
	      "client-mirror forwards dup(acquire_fence) instead of -1");
	check(dpC.plane_cmdlist_seen[0] == 1 && IsVideoRch(dpC.plane_cmdlist_rch[0]) &&
	      g_mock.rch_collision_einvals == 0u &&
	      (!dsiC.plane_cmdlist_seen[0] || dpC.plane_cmdlist_rch[0] != dsiC.plane_cmdlist_rch[0]),
	      "client-mirror uses non-colliding Video RCH");
	check(dsiC.plane_alpha_seen[0] == 1 && dsiC.plane_alpha[0] == 65535u &&
	      dsiC.plane_blend_mode_seen[0] == 1 &&
	      dsiC.plane_blend_mode[0] == DRM_MODE_BLEND_PIXEL_NONE,
	      "primary client commit also explicitly sets alpha=65535 and blend_mode=PIXEL_NONE");

	/* 2) Client-composition landscape 3200x1440 BGRA_8888 (fmt=20) -> 3840x1728@(0,216), bypasses RCH_V_0 */
	int bufFd2 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	int acqFd2 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh bh2(bufFd2, 3200, 1440, 3200 * 4, 20, 0ULL);
	check(SetDisplayClientBuffer(0u, *bh2.p, acqFd2) == 0, "client-mirror SetDisplayClientBuffer landscape");
	(void)close(bufFd2);
	presentFence = -1;
	check(Commit(0u, presentFence) == 0, "client-mirror Commit(0) landscape ok");
	if (presentFence >= 0)
		(void)dijun_sys_close(presentFence);
	DrainReleaseFences(0u);
	check(g_mock.last_dp_commit.plane_dst_x[0] == 0 &&
	      g_mock.last_dp_commit.plane_dst_y[0] == 216 &&
	      g_mock.last_dp_commit.plane_dst_w[0] == 3840u &&
	      g_mock.last_dp_commit.plane_dst_h[0] == 1728u &&
	      g_mock.last_dp_commit.plane_scaler_en[0] == 1u &&
	      g_mock.last_dp_commit.plane_cmdlist_rch[0] != DIJUN_RCH_V_0 &&
	      IsVideoRch(g_mock.last_dp_commit.plane_cmdlist_rch[0]),
	      "client-mirror landscape 3200x1440 -> 3840x1728@(0,216) bypasses RCH_V_0");

	/* 3) Inject atomic failure on DP-1 mirror commit -> primary succeeds, fd_delta == 0 */
	const int fdsBeforeFail = CountOpenFds();
	int bufFd3 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	int acqFd3 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh bh3(bufFd3, 1440, 3200, 1440 * 4, 12, 0ULL);
	check(SetDisplayClientBuffer(0u, *bh3.p, acqFd3) == 0, "client-mirror fail-inject buffer");
	(void)close(bufFd3);
	g_mock.atomic_fail_from = static_cast<int>(g_mock.atomic_attempts) + 2;
	presentFence = -1;
	check(Commit(0u, presentFence) == 0, "client-mirror primary succeeds even when DP mirror commit fails");
	if (presentFence >= 0)
		(void)dijun_sys_close(presentFence);
	DrainReleaseFences(0u);
	g_mock.atomic_fail_from = 0;
	check(CountOpenFds() == fdsBeforeFail,
	      "client-mirror injected commit failure closes primary & duped DP fences (fd_delta==0)");

	(void)DestroyLayer(0u, cliOnlyLid);

	/* 4) Overlay SOLID_COLOR at zpos=0 + AFBC RGBA fullscreen at zpos=1 -> mirrors AFBC layer */
	uint32_t solidLid = 0, afbcLid = 0;
	check(CreateLayer(0u, li, solidLid) == 0 && CreateLayer(0u, li, afbcLid) == 0,
	      "overlay-mirror CreateLayer solid + afbc");
	LayerColor black{0, 0, 0, 255};
	(void)SetLayerRegion(0u, solidLid, fullRect);
	(void)SetLayerCrop(0u, solidLid, fullRect);
	(void)SetLayerZorder(0u, solidLid, 0u);
	(void)SetLayerAlpha(0u, solidLid, opaqueAlpha);
	(void)SetLayerCompositionType(0u, solidLid,
		static_cast<V1_0::CompositionType>(COMPOSITION_SOLID_COLOR));
	(void)SetLayerColor(0u, solidLid, black);

	(void)SetLayerRegion(0u, afbcLid, fullRect);
	(void)SetLayerCrop(0u, afbcLid, fullRect);
	(void)SetLayerZorder(0u, afbcLid, 1u);
	(void)SetLayerAlpha(0u, afbcLid, opaqueAlpha);
	(void)SetLayerBlendType(0u, afbcLid, V1_0::BLEND_SRCOVER);
	(void)SetLayerCompositionType(0u, afbcLid, V1_0::COMPOSITION_DEVICE);

	int afbcFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	int afbcAcq = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh afbcBh(afbcFd, 1440, 3200, 1440 * 4, 12, kAfbcRgbMod);
	check(SetLayerBuffer(0u, afbcLid, *afbcBh.p, afbcAcq) == 0, "overlay-mirror SetLayerBuffer AFBC");
	(void)close(afbcFd);
	/* afbcAcq ownership transferred to SetLayerBuffer */

	const int fdsBeforeAfbc = CountOpenFds();
	needFlush = false;
	check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
	      "overlay-mirror PrepareDisplayLayers solid+afbc direct overlay");
	int32_t pf = -1;
	check(Commit(0u, pf) == 0, "overlay-mirror Commit(0) solid+afbc ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	check(CountOpenFds() == fdsBeforeAfbc - 1,
	      "overlay-mirror solid+afbc closes primary + duped DP acquire fences cleanly");
	check(g_mock.last_dp_commit.plane_src_w[0] == 1440u &&
	      g_mock.last_dp_commit.plane_src_h[0] == 3200u &&
	      g_mock.last_dp_commit.plane_dst_x[0] == 1434 &&
	      g_mock.last_dp_commit.plane_dst_w[0] == 972u &&
	      g_mock.last_dp_commit.plane_dst_h[0] == 2160u &&
	      g_mock.last_dp_commit.plane_scaler_en[0] == 1u &&
	      g_mock.last_dp_commit.plane_alpha[0] == 65535u &&
	      g_mock.last_dp_commit.plane_blend_mode[0] == DRM_MODE_BLEND_PIXEL_NONE &&
	      g_mock.last_dp_commit.plane_acquire_fences[0] >= 0 &&
	      g_mock.addfb_mod_einvals == 0u,
	      "overlay-mirror skips SOLID_COLOR prebuilt FB and mirrors AFBC layer with scaler+fence");

	/* 5) YUV NV12 overlay (fmt=24) -> verifies PrePQ Y2R + Scaler + alpha/blend on DP-1 */
	(void)DestroyLayer(0u, solidLid);
	(void)DestroyLayer(0u, afbcLid);
	LayerInfo yuvLi{};
	yuvLi.width = 1920;
	yuvLi.height = 1080;
	yuvLi.type = V1_0::LAYER_TYPE_GRAPHIC;
	yuvLi.bpp = 12;
	yuvLi.pixFormat = static_cast<V1_0::PixelFormat>(24); /* NV12 */
	uint32_t yuvLid = 0;
	check(CreateLayer(0u, yuvLi, yuvLid) == 0, "overlay-mirror CreateLayer YUV NV12");
	IRect yuvSrc{0, 0, 1920, 1080};
	IRect yuvDst{0, 600, 1440, 810};
	(void)SetLayerRegion(0u, yuvLid, yuvDst);
	(void)SetLayerCrop(0u, yuvLid, yuvSrc);
	(void)SetLayerZorder(0u, yuvLid, 0u);
	(void)SetLayerAlpha(0u, yuvLid, opaqueAlpha);
	(void)SetLayerBlendType(0u, yuvLid, V1_0::BLEND_NONE);
	(void)SetLayerCompositionType(0u, yuvLid, V1_0::COMPOSITION_DEVICE);
	int yuvFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh yuvBh(yuvFd, 1920, 1080, 1920, 24, 0ULL);
	check(SetLayerBuffer(0u, yuvLid, *yuvBh.p, -1) == 0, "overlay-mirror SetLayerBuffer NV12");
	(void)close(yuvFd);

	needFlush = false;
	check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
	      "overlay-mirror PrepareDisplayLayers NV12");
	pf = -1;
	check(Commit(0u, pf) == 0, "overlay-mirror Commit(0) NV12 ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	check(g_mock.last_dp_commit.plane_y2r_en[0] == 1u &&
	      g_mock.last_dp_commit.plane_y2r_blob[0] != 0u &&
	      g_mock.last_dp_commit.plane_scaler_en[0] == 1u &&
	      g_mock.last_dp_commit.plane_scaler_blob[0] != 0u &&
	      g_mock.last_dp_commit.plane_dst_x[0] == 0 &&
	      g_mock.last_dp_commit.plane_dst_y[0] == 0 &&
	      g_mock.last_dp_commit.plane_dst_w[0] == 3840u &&
	      g_mock.last_dp_commit.plane_dst_h[0] == 2160u,
	      "overlay-mirror NV12 1920x1080 enables PrePQ Y2R + 2x Scaler to 3840x2160");

	/* 6) Mixed composition (1 HW overlay + 1 forced CLIENT layer) -> mirrors GPU client target */
	uint32_t cliLid = 0;
	check(CreateLayer(0u, li, cliLid) == 0, "overlay-mirror CreateLayer mixed client");
	(void)SetLayerRegion(0u, cliLid, fullRect);
	(void)SetLayerCrop(0u, cliLid, fullRect);
	(void)SetLayerZorder(0u, cliLid, 1u);
	(void)SetLayerAlpha(0u, cliLid, opaqueAlpha);
	(void)SetLayerCompositionType(0u, cliLid, V1_0::COMPOSITION_CLIENT);
	int cliLayerFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh cliLayerBh(cliLayerFd, 1440, 3200, 1440 * 4, 12, 0ULL);
	(void)SetLayerBuffer(0u, cliLid, *cliLayerBh.p, -1);
	(void)close(cliLayerFd);

	const int fdsBeforeMixed = CountOpenFds();
	int cliTargetFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	int cliTargetAcq = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh cliTargetBh(cliTargetFd, 1440, 3200, 1440 * 4, 12, 0ULL);
	check(SetDisplayClientBuffer(0u, *cliTargetBh.p, cliTargetAcq) == 0,
	      "overlay-mirror SetDisplayClientBuffer mixed");
	(void)close(cliTargetFd);

	needFlush = false;
	check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
	      "overlay-mirror PrepareDisplayLayers mixed sets needFlush=true");
	pf = -1;
	check(Commit(0u, pf) == 0, "overlay-mirror Commit(0) mixed ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	check(CountOpenFds() == fdsBeforeMixed,
	      "overlay-mirror mixed closes clientAcquireFence + duped DP fence (fd_delta==0)");
	check(g_mock.last_dp_commit.plane_src_w[0] == 1440u &&
	      g_mock.last_dp_commit.plane_src_h[0] == 3200u &&
	      g_mock.last_dp_commit.plane_dst_x[0] == 1434 &&
	      g_mock.last_dp_commit.plane_dst_w[0] == 972u &&
	      g_mock.last_dp_commit.plane_dst_h[0] == 2160u &&
	      g_mock.last_dp_commit.plane_y2r_en[0] == 0u &&
	      g_mock.last_dp_commit.plane_scaler_en[0] == 1u &&
	      g_mock.last_dp_commit.plane_acquire_fences[0] >= 0,
	      "overlay-mirror mixed mirrors composited client plane (not bare YUV layer)");

	/* 7) Hot-unplug DP-1 -> zero leaked blobs/FBs, RCH cleared, DP audio cleared, re-plug clean */
	const int blobsBeforeUnplug = g_mock.live_blob_count;
	const int fbsBeforeUnplug = g_mock.live_fb_count;
	mock_emit_dp_uevent(0);
	dijun_vdi_notify_hpd_event_for_test();
	WaitDpAudioToken("connected=0");

	check(std::strstr(g_mock.dp_audio_state_text, "connected=0") != nullptr,
	      "hot-unplug clears DP EDID audio state (connected=0)");
	check(g_mock.crtc_active_state[1] == 0u && g_mock.active_crtc_rch_mask[1] == 0u,
	      "hot-unplug disables CRTC-1 and releases DP-1 RCH mask");
	check(g_mock.live_blob_count < blobsBeforeUnplug && g_mock.live_fb_count < fbsBeforeUnplug,
	      "hot-unplug destroys DP-1 PrePQ scaler/mode blobs and FBs");

	/* Re-plug DP-1 and commit again */
	mock_emit_dp_uevent(1);
	dijun_vdi_notify_hpd_event_for_test();
	WaitDpAudioToken("connected=1");
	int rFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh rBh(rFd, 1440, 3200, 1440 * 4, 12, 0ULL);
	(void)SetDisplayClientBuffer(0u, *rBh.p, -1);
	(void)close(rFd);
	pf = -1;
	check(Commit(0u, pf) == 0, "hot-replug Commit(0) re-lights DP-1 mirror cleanly");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	check(g_mock.crtc_active_state[1] == 1u &&
	      g_mock.last_dp_commit.plane_scaler_en[0] == 1u &&
	      g_mock.last_dp_commit.plane_dst_x[0] == 1434 &&
	      g_mock.last_dp_commit.plane_dst_w[0] == 972u &&
	      g_mock.rch_collision_einvals == 0u,
	      "hot-replug restores 4K60 Letterbox + PrePQ scaler cleanly with zero RCH collisions");

	/* Disconnect DP-1 before 1f camera regression */
	(void)DestroyLayer(0u, yuvLid);
	(void)DestroyLayer(0u, cliLid);
	mock_emit_dp_uevent(0);
	dijun_vdi_notify_hpd_event_for_test();
	WaitDpAudioToken("connected=0");

	/* 8) 1f Camera zoom prepare_rot_fallback benign regression (#511 dijun-vdi.log:517,520,523) */
	const struct {
		int32_t sw, sh, dw, dh;
		const char *label;
	} cases[] = {
		{1916, 1076, 1440, 2560, "1f-rot 1916x1076->1440x2560 linear rot270"},
		{1920, 1440, 1440, 1920, "1f-rot 1920x1440->1440x1920 linear rot270"},
	};

	for (const auto &tc : cases) {
		LayerInfo camLi{};
		camLi.width = tc.sw;
		camLi.height = tc.sh;
		camLi.type = V1_0::LAYER_TYPE_GRAPHIC;
		camLi.bpp = 32;
		camLi.pixFormat = static_cast<V1_0::PixelFormat>(12);
		uint32_t lid = 0;
		check(CreateLayer(0u, camLi, lid) == 0, tc.label);
		IRect src{0, 0, tc.sw, tc.sh};
		IRect dst{0, 320, tc.dw, tc.dh};
		(void)SetLayerRegion(0u, lid, dst);
		(void)SetLayerCrop(0u, lid, src);
		(void)SetLayerZorder(0u, lid, 0u);
		(void)SetLayerAlpha(0u, lid, opaqueAlpha);
		(void)SetLayerTransformMode(0u, lid, V1_0::ROTATE_270);
		(void)SetLayerCompositionType(0u, lid, V1_0::COMPOSITION_DEVICE);

		int lfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh lbh(lfd, tc.sw, tc.sh, tc.sw * 4, 12, 0ULL); /* linear mod=0 */
		(void)SetLayerBuffer(0u, lid, *lbh.p, -1);
		(void)close(lfd);

		needFlush = false;
		check(PrepareDisplayLayers(0u, needFlush) == 0 && needFlush,
		      "1f-rot linear rot270 safely falls back to COMPOSITION_CLIENT (needFlush=true)");
		std::vector<uint32_t> chgL;
		std::vector<int32_t> chgT;
		check(GetDisplayCompChange(0u, chgL, chgT) == 0 &&
		      chgL.size() == 1u && chgL[0] == lid &&
		      chgT[0] == static_cast<int32_t>(V1_0::COMPOSITION_CLIENT),
		      "1f-rot GetDisplayCompChange reports COMPOSITION_CLIENT cleanly");

		int cfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh cbh(cfd, 1440, 3200, 1440 * 4, 12, 0ULL);
		(void)SetDisplayClientBuffer(0u, *cbh.p, -1);
		(void)close(cfd);

		pf = -1;
		check(Commit(0u, pf) == 0, "1f-rot subsequent client Commit(0) succeeds cleanly");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
		check(g_mock.last_dsi_commit.plane_count >= 1u &&
		      g_mock.last_dsi_commit.plane_fbs[0] != 0u &&
		      (g_mock.last_dsi_commit.plane_count == 1u ||
		       g_mock.last_dsi_commit.plane_fbs[1] == 0u) &&
		      g_mock.last_dsi_commit.plane_alpha_seen[0] == 1 &&
		      g_mock.last_dsi_commit.plane_alpha[0] == 65535u &&
		      g_mock.last_dsi_commit.plane_blend_mode_seen[0] == 1 &&
		      g_mock.last_dsi_commit.plane_blend_mode[0] == DRM_MODE_BLEND_PIXEL_NONE,
		      "1f-rot client fallback scans out cleanly with opaque alpha/blend");

		(void)DestroyLayer(0u, lid);
	}

	check(std::strstr(mock_logs(), "prepare_rot_fallback") != nullptr,
	      "1f-rot logs expected prepare_rot_fallback diagnostic");
}

} // namespace

int main(void)
{
	TestLetterboxMath();

	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.dp_conn_status = DRM_MODE_CONNECTED;
	g_mock.present_fence_make_real_pipe = 1;
	TestDirectExtClientRch();

	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.present_fence_make_real_pipe = 1;
	{
		std::lock_guard<std::mutex> lk(g_hpMu);
		g_hpList.clear();
	}
	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "hdi RegHotPlugCallback ok");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "hdi DSI-1 POWER_STATUS_ON ok");
	check(SetDisplayBacklight(0u, 128u) == 0, "hdi DSI-1 backlight ok");
	TestDp1MirrorAndCamera1fViaHdi();

	std::printf("SUMMARY checks=%d failures=%d\n", g_checks, g_failures);
	return g_failures == 0 ? 0 : 1;
}
