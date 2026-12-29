/* SPDX-License-Identifier: Apache-2.0 */
/*
 * R3.5.7 WS-A host verification suite:
 *   1) Open-source 6.18.32-4k xring_drm.ko dual plane property write ("rch_id" + "cmdlist_node_id")
 *      across DSI-1 primary, DP-1 mirror/extended, multi-layer YUV/scale/rotate, WB1, and LTPO Phase B,
 *      plus OS4 closed-source fail-soft single-log compatibility.
 *   2) POWER_STATUS_PRE_ON (5) pre-bright scanout state machine (OFF/DOZE_SUSPEND -> PRE_ON -> ON/OFF)
 *      with strict OLED blanking redline enforcement and zero redundant modeset.
 */
#include <atomic>
#include <cerrno>
#include <chrono>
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
extern "C" void dijun_vdi_ltpo_daily_step_for_test(void);
extern "C" void dijun_vdi_ltpo_phaseb_tick_for_test(void);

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

int CountSubstr(const char *haystack, const char *needle)
{
	if (haystack == nullptr || needle == nullptr || needle[0] == '\0')
		return 0;
	int n = 0;
	const char *p = haystack;
	const size_t len = std::strlen(needle);
	while ((p = std::strstr(p, needle)) != nullptr) {
		n++;
		p += len;
	}
	return n;
}

bool IsVideoRch(uint32_t rch)
{
	return rch < DIJUN_RCH_COUNT && (((DIJUN_DPU_VIDEO_RCH_MASK >> rch) & 1u) != 0u);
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

void TestOpenSourceRchIdDirectDrm(void)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.mock_expose_open_source_rch_id = 1;
	g_mock.dp_conn_status = DRM_MODE_CONNECTED;
	g_mock.present_fence_make_real_pipe = 1;

	struct dijun_vdi pri, dp;
	struct dijun_wb_engine wb;
	std::memset(&pri, 0, sizeof(pri));
	std::memset(&dp, 0, sizeof(dp));
	std::memset(&wb, 0, sizeof(wb));
	pri.fd = -1;
	dp.fd = -1;
	dp.shared_fd = 1;
	dp.is_external = 1;

	check(dijun_vdi_init(&pri) == 0 && dijun_vdi_init_external(&dp, &pri, 61u) == 0,
	      "oss-direct init pri + dp(conn=61) with rch_id+cmdlist props ok");
	check(pri.hw_plane_count >= 4u && pri.hw_planes[0].rch_id_prop == 115u &&
	      pri.hw_planes[0].cmdlist_node_id_prop == 140u && pri.has_cmdlist_rch_pool == 1,
	      "oss-direct DSI-1 caches rch_id_prop=115 and cmdlist_node_id_prop=140");
	check(dp.hw_plane_count >= 1u && dp.hw_planes[0].rch_id_prop == 115u &&
	      dp.hw_planes[0].cmdlist_node_id_prop == 140u && dp.has_cmdlist_rch_pool == 1,
	      "oss-direct DP-1 caches rch_id_prop=115 and cmdlist_node_id_prop=140");
	check(CountSubstr(mock_logs(), "plane-rch-id-prop absent") == 0,
	      "oss-direct does not log plane-rch-id-prop absent when prop 115 exists");

	/* Primary power-on dual-writes rch_id + cmdlist_node_id */
	check(dijun_vdi_power_on(&pri) == 0, "oss-direct DSI-1 power_on ok");
	check(g_mock.last_dsi_commit.plane_rch_id_seen[0] == 1 &&
	      g_mock.last_dsi_commit.plane_cmdlist_seen[0] == 1 &&
	      g_mock.last_dsi_commit.plane_rch_id_val[0] == g_mock.last_dsi_commit.plane_cmdlist_rch[0],
	      "oss-direct DSI-1 power_on dual-writes matching rch_id and cmdlist_node_id");

	/* External DP-1 power-on on non-conflicting GFX RCH + scaled commit on Video RCH_V_2 (7) */
	dp.last_client_rch_id = DIJUN_RCH_G_1;
	check(dijun_vdi_power_on(&dp) == 0, "oss-direct DP-1 power_on ok");
	check(g_mock.last_dp_commit.plane_rch_id_seen[0] == 1 &&
	      g_mock.last_dp_commit.plane_cmdlist_seen[0] == 1 &&
	      g_mock.last_dp_commit.plane_rch_id_val[0] == DIJUN_RCH_G_1 &&
	      g_mock.last_dp_commit.plane_cmdlist_rch[0] == DIJUN_RCH_G_1,
	      "oss-direct DP-1 power_on dual-writes rch_id=2 (RCH_G_1) and cmdlist_node_id");

	int dfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	struct dijun_vdi_client_buffer cbuf{dfd, 1440, 3200, 1440 * 4, 12};
	int32_t pf = -1;
	check(dijun_vdi_commit_client_rch(&dp, &cbuf, -1, 0ULL, DIJUN_RCH_V_2, &pf) == 0,
	      "oss-direct DP-1 scaled 1440x3200->972x2160 on RCH_V_2(7) ok");
	dijun_vdi_close_owned_fence(pf);
	check(g_mock.last_dp_commit.plane_rch_id_seen[0] == 1 &&
	      g_mock.last_dp_commit.plane_cmdlist_seen[0] == 1 &&
	      g_mock.last_dp_commit.plane_rch_id_val[0] == DIJUN_RCH_V_2 &&
	      g_mock.last_dp_commit.plane_cmdlist_rch[0] == DIJUN_RCH_V_2 &&
	      g_mock.last_dp_commit.plane_scaler_en[0] == 1u &&
	      g_mock.rch_cap_einvals == 0u && g_mock.rch_collision_einvals == 0u,
	      "oss-direct DP-1 scaled commit dual-writes rch_id=7 with zero RCH cap/collision EINVAL");

	/* Negative proof-of-bug gate: dropping rch_id_prop reproduces 3c EINVAL on open-source ko */
	const uint32_t savedRchProp = dp.hw_planes[0].rch_id_prop;
	dp.hw_planes[0].rch_id_prop = 0u;
	pf = -1;
	int bugRc = dijun_vdi_commit_client_rch(&dp, &cbuf, -1, 0ULL, DIJUN_RCH_V_2, &pf);
	dijun_vdi_close_owned_fence(pf);
	check(bugRc != 0 && g_mock.rch_cap_einvals >= 1u &&
	      CountSubstr(mock_logs(), "plane-rch-id-prop absent on commit") == 1,
	      "oss-direct proof-of-bug: omitting rch_id_prop triggers open-source RCH_G_1 scaler EINVAL");
	dp.hw_planes[0].rch_id_prop = savedRchProp;
	g_mock.rch_cap_einvals = 0u;

	/* Negative gate (P0-2 + P1-4): First verify cross-CRTC Pair 0 protection rejects DP-1
	 * pinning RCH_V_0 (1) while DSI-1 holds RCH_G_0 (0); then park DSI-1 on RCH_G_2 (4, Pair 2)
	 * so Pair 0 is free and RCH_V_0 (1) enforces its 3000px scaler width ceiling in mock DRM. */
	int wideFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	struct dijun_vdi_layer_commit wideLayer;
	std::memset(&wideLayer, 0, sizeof(wideLayer));
	wideLayer.plane_index = 0u;
	wideLayer.fd = wideFd;
	wideLayer.acquire_fence_fd = -1;
	wideLayer.width = 3200;
	wideLayer.height = 1440;
	wideLayer.stride = 3200 * 4;
	wideLayer.format = 12;
	wideLayer.src_w = 3200;
	wideLayer.src_h = 1440;
	wideLayer.dst_w = 3840;
	wideLayer.dst_h = 1728;
	wideLayer.alpha = 65535u;
	wideLayer.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
	wideLayer.rotation = DRM_MODE_ROTATE_0;
	wideLayer.assigned_rch_id = DIJUN_RCH_V_0;
	pf = -1;
	int pairBusyRc = dijun_vdi_commit_layers_fences(&dp, &wideLayer, 1u, &pf, nullptr);
	dijun_vdi_close_owned_fence(pf);
	check(pairBusyRc == -EBUSY,
	      "oss-direct cross-CRTC Pair 0 guard rejects DP-1 RCH_V_0(1) while DSI-1 holds RCH_G_0(0)");
	pf = -1;
	check(dijun_vdi_commit_client_rch(&pri, &cbuf, -1, 0ULL, DIJUN_RCH_G_2, &pf) == 0,
	      "oss-direct move DSI-1 to RCH_G_2(4, Pair 2) freeing Pair 0 for RCH_V_0 cap test");
	dijun_vdi_close_owned_fence(pf);
	pf = -1;
	int v0WideRc = dijun_vdi_commit_layers_fences(&dp, &wideLayer, 1u, &pf, nullptr);
	dijun_vdi_close_owned_fence(pf);
	check(v0WideRc != 0 && g_mock.rch_cap_einvals >= 1u,
	      "oss-direct RCH_V_0(1) rejects 3200px wide scale with -EINVAL");
	g_mock.rch_cap_einvals = 0u;
	wideLayer.assigned_rch_id = DIJUN_RCH_V_2;
	pf = -1;
	check(dijun_vdi_commit_layers_fences(&dp, &wideLayer, 1u, &pf, nullptr) == 0 &&
	      g_mock.last_dp_commit.plane_rch_id_val[0] == DIJUN_RCH_V_2 &&
	      g_mock.rch_cap_einvals == 0u,
	      "oss-direct RCH_V_2(7) accepts 3200px wide scale cleanly");
	dijun_vdi_close_owned_fence(pf);
	(void)close(wideFd);

	/* Out-of-range rch_id >= DIJUN_RCH_COUNT must return -EINVAL rather than silent skip */
	pf = -1;
	int oobClientRc = dijun_vdi_commit_client_rch(&dp, &cbuf, -1, 0ULL, 12, &pf);
	dijun_vdi_close_owned_fence(pf);
	check(oobClientRc == -EINVAL,
	      "oss-direct out-of-range rch_id=12 returns -EINVAL (no silent skip)");

	/* WB1 offline composition dual-writes rch_id + cmdlist_node_id without CRTC RCH collision */
	check(dijun_vdi_wb_init(&wb, pri.fd) == 0 && wb.hw_plane_count >= 1u &&
	      wb.hw_planes[0].rch_id_prop == 115u,
	      "oss-direct WB1 init caches rch_id_prop=115");
	struct dijun_vdi_layer_commit wbSrc;
	std::memset(&wbSrc, 0, sizeof(wbSrc));
	wbSrc.plane_index = 0u;
	wbSrc.fd = dfd;
	wbSrc.acquire_fence_fd = -1;
	wbSrc.width = 1440;
	wbSrc.height = 3200;
	wbSrc.stride = 1440 * 4;
	wbSrc.format = 12;
	wbSrc.src_w = 1440;
	wbSrc.src_h = 3200;
	wbSrc.dst_w = 1920;
	wbSrc.dst_h = 1080;
	wbSrc.alpha = 65535u;
	wbSrc.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
	wbSrc.rotation = DRM_MODE_ROTATE_0;
	wbSrc.assigned_rch_id = -1;
	int wbOutFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	struct dijun_vdi_client_buffer wbOut{wbOutFd, 1920, 1080, 1920 * 4, 12};
	int32_t wbFence = -1;
	uint16_t busyMask = static_cast<uint16_t>(pri.active_rch_mask | dp.active_rch_mask);
	check(dijun_vdi_wb_commit_offline(&wb, &pri, &wbSrc, 1u, busyMask, &wbOut, 0ULL, &wbFence) == 0,
	      "oss-direct WB1 offline scaled commit ok");
	dijun_vdi_close_owned_fence(wbFence);
	check(g_mock.last_wb_commit.plane_rch_id_seen[0] == 1 &&
	      g_mock.last_wb_commit.plane_cmdlist_seen[0] == 1 &&
	      g_mock.last_wb_commit.plane_rch_id_val[0] == g_mock.last_wb_commit.plane_cmdlist_rch[0] &&
	      IsVideoRch(g_mock.last_wb_commit.plane_rch_id_val[0]) &&
	      ((busyMask >> g_mock.last_wb_commit.plane_rch_id_val[0]) & 1u) == 0u &&
	      g_mock.rch_cap_einvals == 0u && g_mock.rch_collision_einvals == 0u,
	      "oss-direct WB1 dual-writes Video rch_id + cmdlist_node_id disjoint from DSI-1 & DP-1");

	(void)close(wbOutFd);
	(void)close(dfd);
	dijun_vdi_wb_release_session(&wb, &pri);
	dijun_vdi_wb_fini(&wb, pri.fd);
	dijun_vdi_detach_external(&dp);
	dijun_vdi_fini(&pri);
	check(g_mock.live_gem_handles == 0 && g_mock.live_fb_count == 0,
	      "oss-direct cleanup leaves zero GEM handles and zero FBs");

	/* LTPO Phase B async job: enable o2s LTPO10 DDIC modes + open-source rch_id,
	 * verify pre_on_active blocks ENTER and normal idle ENTER dual-writes rch_id + cmdlist_node_id */
	{
		struct dijun_vdi ltpo;
		std::memset(&ltpo, 0, sizeof(ltpo));
		ltpo.fd = -1;
		mock_reset();
		mock_enable_o2s_ltpo10();
		mock_enable_os4_618_d1p();
		g_mock.expose_o2s_10modes = 1;
		g_mock.allow_seamless_vrr_nonblock = 1;
		g_mock.conn_mode_count = 10;
		g_mock.mock_expose_open_source_rch_id = 1;
		g_mock.present_fence_make_real_pipe = 1;
		check(dijun_vdi_init(&ltpo) == 0 && dijun_vdi_power_on(&ltpo) == 0 &&
		      ltpo.ddic_mode_count > 0u,
		      "oss-phaseb init o2s LTPO10 with open-source rch_id ok");
		struct dijun_vdi_phaseb_env pbEnv;
		std::memset(&pbEnv, 0, sizeof(pbEnv));
		pbEnv.conf.conf_present = 1;
		pbEnv.conf.phase_b_vrr = 1;
		pbEnv.conf.idle_ms = 1u;
		pbEnv.conf.min_bl_threshold = 411u;
		pbEnv.conf.fuse_timeout_ms = 500u;
		pbEnv.conf.max_consec_errors = 3u;
		pbEnv.conf.min_vrr_hz = 10u;
		pbEnv.bl_readable = 1;
		pbEnv.hw_backlight = 2000u;
		ltpo.cur_backlight_known = 1;
		ltpo.cur_backlight_level = 200u;
		ltpo.phase_b_last_activity_ms = 100ull;
		g_mock.now_ms = 5000;

		struct dijun_vdi_phaseb_job job;
		std::memset(&job, 0, sizeof(job));
		ltpo.pre_on_active = 1u;
		check(dijun_vdi_phaseb_prepare_job(&ltpo, &pbEnv, 0, 0, &job) == DIJUN_PHASEB_ACTION_NONE &&
		      job.action == DIJUN_PHASEB_ACTION_NONE,
		      "oss-phaseb refuses idle stepdown while pre_on_active==1");

		ltpo.pre_on_active = 0u;
		int pbAct = dijun_vdi_phaseb_prepare_job(&ltpo, &pbEnv, 0, 0, &job);
		bool sawRch = false;
		bool sawCmd = false;
		uint64_t rchVal = 999u;
		uint64_t cmdVal = 0u;
		for (int i = 0; i < job.req.prop_count; i++) {
			if (job.req.props[i] == 115u) {
				sawRch = true;
				rchVal = job.req.values[i];
			} else if (job.req.props[i] == 140u) {
				sawCmd = true;
				cmdVal = job.req.values[i];
			}
		}
		check(pbAct == DIJUN_PHASEB_ACTION_ENTER && sawRch && sawCmd &&
		      rchVal == (cmdVal >> 32u),
		      "oss-phaseb ENTER atomic job dual-writes matching rch_id and cmdlist_node_id");
		dijun_vdi_fini(&ltpo);
		check(g_mock.live_gem_handles == 0 && g_mock.live_fb_count == 0,
		      "oss-phaseb cleanup leaves zero GEM handles and zero FBs");
	}
}

void TestOs4ClosedSourceFailSoft(void)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.mock_expose_open_source_rch_id = 0; /* OS4 closed ko: cmdlist_node_id only */
	g_mock.dp_conn_status = DRM_MODE_CONNECTED;
	g_mock.present_fence_make_real_pipe = 1;

	struct dijun_vdi pri, dp;
	std::memset(&pri, 0, sizeof(pri));
	std::memset(&dp, 0, sizeof(dp));
	pri.fd = -1;
	dp.fd = -1;
	dp.shared_fd = 1;
	dp.is_external = 1;

	check(dijun_vdi_init(&pri) == 0 && dijun_vdi_init_external(&dp, &pri, 61u) == 0,
	      "os4-failsoft init pri + dp ok");
	check(pri.hw_planes[0].rch_id_prop == 0u && dp.hw_planes[0].rch_id_prop == 0u &&
	      pri.hw_planes[0].cmdlist_node_id_prop == 140u,
	      "os4-failsoft detects rch_id_prop==0 and cmdlist_node_id_prop==140");
	check(CountSubstr(mock_logs(), "plane-rch-id-prop absent") == 2,
	      "os4-failsoft logs plane-rch-id-prop absent once per VDI instance (DSI-1 + DP-1)");

	check(dijun_vdi_power_on(&pri) == 0 && dijun_vdi_power_on(&dp) == 0,
	      "os4-failsoft power_on DSI-1 and DP-1 ok");
	int dfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	struct dijun_vdi_client_buffer cbuf{dfd, 1440, 3200, 1440 * 4, 12};
	for (int f = 0; f < 5; f++) {
		int32_t pf = -1;
		check(dijun_vdi_commit_client_rch(&dp, &cbuf, -1, 0ULL, DIJUN_RCH_V_2, &pf) == 0,
		      "os4-failsoft repeated DP-1 scaled commit ok");
		dijun_vdi_close_owned_fence(pf);
	}
	check(g_mock.last_dp_commit.plane_rch_id_seen[0] == 0 &&
	      g_mock.last_dp_commit.plane_cmdlist_seen[0] == 1 &&
	      g_mock.last_dp_commit.plane_cmdlist_rch[0] == DIJUN_RCH_V_2 &&
	      CountSubstr(mock_logs(), "plane-rch-id-prop absent") == 2 &&
	      g_mock.rch_cap_einvals == 0u && g_mock.rch_collision_einvals == 0u,
	      "os4-failsoft skips rch_id write silently across frames without log spam");

	(void)close(dfd);
	dijun_vdi_detach_external(&dp);
	dijun_vdi_fini(&pri);
}

void TestPreOnDirectStateMachineAndOledRedline(void)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.mock_expose_open_source_rch_id = 1;
	g_mock.present_fence_make_real_pipe = 1;
	g_mock.mock_aod_control_present = 1;
	g_mock.mock_aod_control_enabled = 0;
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_NORMAL;

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0,
	      "preon-direct init + initial power_on ok");
	v.bootanim_window_closed = 1;
	check(dijun_vdi_backlight_set_for_vdi(&v, 180u) == 0 && g_mock.backlight_hw > 0u,
	      "preon-direct normal ON sets nonzero backlight");

	/* Enter OFF (AOD disabled) */
	check(dijun_vdi_set_power_status(&v, 3) == 0 && v.powered_on == 0 &&
	      v.power_mode == DPU_POWER_MODE_OFF && g_mock.backlight_hw == 0u,
	      "preon-direct ON -> OFF blanks OLED and zeroes backlight");

	/* 1) OFF -> PRE_ON(5) -> PRE_ON(5) idempotent -> 1-frame wake_bl_gate -> ON(0) */
	check(dijun_vdi_set_power_status(&v, 5) == 0, "preon-direct OFF -> PRE_ON(5) ok");
	int32_t st = -1;
	check(dijun_vdi_get_power(&v, &st) == 0 && st == 5 &&
	      v.powered_on == 1 && v.power_mode == DPU_POWER_MODE_ON &&
	      v.pre_on_active == 1u && v.wake_bl_gate_armed == 1u &&
	      v.wake_bl_gate_commits_left == 1u &&
	      g_mock.crtc_active_state[0] == 1u,
	      "preon-direct PRE_ON activates CRTC scanout, sets status=5 and arms 1-frame wake_bl_gate");

	/* Regression guard: clear_hdr_metadata must NOT clear pre_on_active */
	dijun_vdi_clear_hdr_metadata(&v);
	check(v.pre_on_active == 1u,
	      "preon-direct clear_hdr_metadata preserves pre_on_active==1");

	const uint32_t commitsAfterPreOn = v.commit_count;
	check(dijun_vdi_set_power_status(&v, 5) == 0 && v.commit_count == commitsAfterPreOn &&
	      v.pre_on_active == 1u,
	      "preon-direct PRE_ON -> PRE_ON is idempotent with 0 extra commits");

	/* P0-1: PRE_ON tightens wake_bl_gate to 1 FOD animation frame so 182ms unlock window is not eaten */
	check(dijun_vdi_backlight_set_for_vdi(&v, 200u) == 0 &&
	      g_mock.backlight_hw == 0u && v.pending_backlight_restore == 1,
	      "preon-direct SetBacklight during PRE_ON defers until first FOD frame");
	check(dijun_vdi_flush_wake_backlight_if_ready(&v, 1) == 0 &&
	      g_mock.backlight_hw > 0u && v.wake_bl_gate_armed == 0u,
	      "preon-direct frame 1 immediately releases wake_bl_gate and lights FOD anim backlight");

	/* Promote PRE_ON -> ON without redundant modeset */
	const uint32_t commitsBeforePromote = v.commit_count;
	check(dijun_vdi_set_power_status(&v, 0) == 0 &&
	      dijun_vdi_get_power(&v, &st) == 0 && st == 0 &&
	      v.pre_on_active == 0u && v.commit_count == commitsBeforePromote,
	      "preon-direct PRE_ON -> ON promotes cleanly with 0 extra modeset commits");

	/* ON -> PRE_ON does not regress back to PRE_ON */
	check(dijun_vdi_set_power_status(&v, 5) == 0 &&
	      dijun_vdi_get_power(&v, &st) == 0 && st == 0 && v.pre_on_active == 0u,
	      "preon-direct ON -> PRE_ON is noop and keeps status=ON(0)");

	/* 2) P0-1 no-SetBacklight FOD anim visibility + 0-frame timeout safety + OFF redline */
	check(dijun_vdi_set_power_status(&v, 3) == 0 && g_mock.backlight_hw == 0u,
	      "preon-direct return to OFF ok");
	v.cur_backlight_level = 0u;
	v.pending_backlight_restore = 0;
	check(dijun_vdi_set_power_status(&v, 5) == 0 && v.pre_on_active == 1u &&
	      g_mock.backlight_hw == 0u,
	      "preon-direct OFF -> PRE_ON without SetBacklight starts dark before frame");
	/* Timeout with 0 frames committed must NOT prematurely light up backlight */
	g_mock.now_ms += 60;
	check(dijun_vdi_flush_wake_backlight_if_ready(&v, 0) == 0 &&
	      g_mock.backlight_hw == 0u && v.pre_on_bl_fallback_applied == 0u,
	      "preon-direct 0-frame timeout never lights OLED prematurely");
	/* First real FOD animation frame triggers bounded visible DBV fallback */
	check(dijun_vdi_flush_wake_backlight_if_ready(&v, 1) == 0 &&
	      g_mock.backlight_hw == DIJUN_PRE_ON_ANIM_HW_BL &&
	      v.pre_on_bl_fallback_applied == 1u,
	      "preon-direct first FOD frame without SetBacklight raises visible fallback DBV");
	/* FOD cancel -> OFF must unconditionally blank OLED & BRI=0 */
	check(dijun_vdi_set_power_status(&v, 3) == 0 &&
	      dijun_vdi_get_power(&v, &st) == 0 && st == 3 &&
	      v.powered_on == 0 && v.power_mode == DPU_POWER_MODE_OFF &&
	      v.pre_on_active == 0u && v.pre_on_bl_fallback_applied == 0u &&
	      v.wake_bl_gate_armed == 0u && v.pending_backlight_restore == 0 &&
	      g_mock.crtc_active_state[0] == 0u && g_mock.backlight_hw == 0u,
	      "preon-direct PRE_ON -> OFF (cancel) enforces OLED blanking and BRI=0");

	/* 2b) oled_blank.lock blocks PRE_ON fallback backlight even on frame commit */
	g_mock.mock_oled_blank_lock_present = 1;
	check(dijun_vdi_set_power_status(&v, 5) == 0 &&
	      dijun_vdi_flush_wake_backlight_if_ready(&v, 1) == 0 &&
	      g_mock.backlight_hw == 0u && v.pre_on_bl_fallback_applied == 0u &&
	      dijun_vdi_set_power_status(&v, 3) == 0 && g_mock.backlight_hw == 0u,
	      "preon-direct oled_blank.lock suppresses PRE_ON fallback DBV completely");
	g_mock.mock_oled_blank_lock_present = 0;

	/* 3) P0-1 AOD DOZE_SUSPEND -> PRE_ON smooth bridge (zero 0-DBV flash vacuum) */
	g_mock.mock_aod_control_enabled = 1;
	check(dijun_vdi_set_power_status(&v, 0) == 0 &&
	      dijun_vdi_set_power_status(&v, 8) == 0 &&
	      v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND && v.aod_active == 1u,
	      "preon-direct enter AOD DOZE_SUSPEND ok");
	g_mock.backlight_hw = 0u;
	g_mock.mock_mi_doze_reset_bl_snapshot = 0u;
	check(dijun_vdi_set_power_status(&v, 5) == 0 &&
	      dijun_vdi_get_power(&v, &st) == 0 && st == 5 &&
	      v.aod_active == 0u && v.pre_on_active == 1u &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL &&
	      g_mock.mock_mi_doze_reset_bl_snapshot > 0u,
	      "preon-direct DOZE_SUSPEND -> PRE_ON bridges DBV before doze_brightness=0 (no dark flash)");
	check(dijun_vdi_set_power_status(&v, 3) == 0 &&
	      v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
	      v.pre_on_active == 0u && v.wake_bl_gate_armed == 0u,
	      "preon-direct PRE_ON -> OFF with AOD returns to DOZE_SUSPEND and disarms wake_bl_gate");

	/* 4) oled_blank.lock overrides AOD on PRE_ON -> OFF */
	check(dijun_vdi_set_power_status(&v, 5) == 0 && v.pre_on_active == 1u,
	      "preon-direct DOZE_SUSPEND -> PRE_ON before oled_blank.lock ok");
	g_mock.mock_oled_blank_lock_present = 1;
	check(dijun_vdi_set_power_status(&v, 3) == 0 &&
	      v.powered_on == 0 && v.power_mode == DPU_POWER_MODE_OFF &&
	      v.pre_on_active == 0u && g_mock.crtc_active_state[0] == 0u &&
	      g_mock.backlight_hw == 0u,
	      "preon-direct PRE_ON -> OFF under oled_blank.lock forces physical OFF + BRI=0");

	dijun_vdi_fini(&v);
}

void TestHdiEndToEndOpenSourceDp1AndPrimaryScaleAndPreOn(void)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.mock_expose_open_source_rch_id = 1;
	g_mock.present_fence_make_real_pipe = 1;
	g_mock.mock_aod_control_present = 1;
	g_mock.mock_aod_control_enabled = 0;
	g_mock.mock_bootanim_param_present = 1;
	g_mock.mock_bootanim_started = 1;
	g_mock.mock_bootanim_finished = 1;
	{
		std::lock_guard<std::mutex> lk(g_hpMu);
		g_hpList.clear();
	}

	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "hdi-e2e RegHotPlugCallback ok");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "hdi-e2e DSI-1 ON ok");
	check(SetDisplayBacklight(0u, 150u) == 0, "hdi-e2e DSI-1 initial backlight ok");

	/* Plug DP-1 4K60 mirror */
	g_mock.dp_mode_profile = 0;
	g_mock.dp_edid_has_cea_audio = 1;
	mock_set_dp_extended_conf("extended=0\n");
	mock_emit_dp_uevent(1);
	dijun_vdi_notify_hpd_event_for_test();
	WaitDpAudioToken("connected=1");

	/* Warm up client buffer slot before strict fd_delta==0 measurement */
	{
		int wfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh wbh(wfd, 1440, 3200, 1440 * 4, 12, 0ULL);
		(void)SetDisplayClientBuffer(0u, *wbh.p, -1);
		(void)close(wfd);
	}
	const int fdsMirrorBefore = CountOpenFds();

	/* 1) Portrait client commit on DSI-1 -> DP-1 4K60 mirror with open-source rch_id dual-write */
	int cfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	int acq = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh cbh(cfd, 1440, 3200, 1440 * 4, 12, 0ULL);
	check(SetDisplayClientBuffer(0u, *cbh.p, acq) == 0, "hdi-e2e SetDisplayClientBuffer portrait ok");
	(void)close(cfd);

	int32_t pf = -1;
	check(Commit(0u, pf) == 0, "hdi-e2e Commit(0) portrait + DP-1 mirror ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	check(CountOpenFds() == fdsMirrorBefore,
	      "hdi-e2e portrait + DP-1 mirror closes acquire/present/release fences (fd_delta == 0)");
	check(g_mock.last_dsi_commit.plane_rch_id_seen[0] == 1 &&
	      g_mock.last_dsi_commit.plane_cmdlist_seen[0] == 1 &&
	      g_mock.last_dsi_commit.plane_rch_id_val[0] == g_mock.last_dsi_commit.plane_cmdlist_rch[0],
	      "hdi-e2e DSI-1 client commit dual-writes matching rch_id and cmdlist_node_id");
	check(g_mock.last_dp_commit.plane_rch_id_seen[0] == 1 &&
	      g_mock.last_dp_commit.plane_cmdlist_seen[0] == 1 &&
	      g_mock.last_dp_commit.plane_rch_id_val[0] == g_mock.last_dp_commit.plane_cmdlist_rch[0] &&
	      IsVideoRch(g_mock.last_dp_commit.plane_rch_id_val[0]) &&
	      g_mock.last_dp_commit.plane_scaler_en[0] == 1u &&
	      g_mock.last_dp_commit.plane_dst_x[0] == 1434 &&
	      g_mock.last_dp_commit.plane_dst_w[0] == 972u &&
	      g_mock.last_dp_commit.plane_dst_h[0] == 2160u &&
	      (g_mock.active_crtc_rch_mask[0] & g_mock.active_crtc_rch_mask[1]) == 0u &&
	      g_mock.rch_cap_einvals == 0u && g_mock.rch_collision_einvals == 0u,
	      "hdi-e2e DP-1 portrait mirror dual-writes Video rch_id, scales 972x2160@(1434,0), zero conflict");

	/* 2) Landscape wide source 3200x1440 -> DP-1 3840x1728@(0,216) must bypass RCH_V_0 (1) */
	int lfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh lbh(lfd, 3200, 1440, 3200 * 4, 12, 0ULL);
	LayerInfo liWide{};
	liWide.width = 3200;
	liWide.height = 1440;
	liWide.type = V1_0::LAYER_TYPE_GRAPHIC;
	liWide.bpp = 32;
	liWide.pixFormat = static_cast<V1_0::PixelFormat>(12);
	uint32_t wideLid = 0;
	check(CreateLayer(0u, liWide, wideLid) == 0, "hdi-e2e CreateLayer wide 3200x1440 ok");
	IRect wideSrc{0, 0, 3200, 1440};
	IRect wideDst{0, 880, 1440, 1440};
	LayerAlpha opaqueAlpha{true, false, 255, 0, 255};
	(void)SetLayerRegion(0u, wideLid, wideDst);
	(void)SetLayerCrop(0u, wideLid, wideSrc);
	(void)SetLayerZorder(0u, wideLid, 0u);
	(void)SetLayerAlpha(0u, wideLid, opaqueAlpha);
	(void)SetLayerBlendType(0u, wideLid, V1_0::BLEND_NONE);
	(void)SetLayerCompositionType(0u, wideLid, V1_0::COMPOSITION_DEVICE);
	(void)SetLayerBuffer(0u, wideLid, *lbh.p, -1);
	(void)close(lfd);

	bool needFlush = false;
	check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
	      "hdi-e2e PrepareDisplayLayers wide 3200x1440 direct HW overlay ok");
	pf = -1;
	check(Commit(0u, pf) == 0, "hdi-e2e Commit(0) wide 3200x1440 + DP-1 mirror ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	check(g_mock.last_dsi_commit.plane_rch_id_seen[0] == 1 &&
	      IsVideoRch(g_mock.last_dsi_commit.plane_rch_id_val[0]) &&
	      g_mock.last_dsi_commit.plane_rch_id_val[0] != DIJUN_RCH_V_0 &&
	      g_mock.last_dp_commit.plane_rch_id_seen[0] == 1 &&
	      IsVideoRch(g_mock.last_dp_commit.plane_rch_id_val[0]) &&
	      g_mock.last_dp_commit.plane_rch_id_val[0] != DIJUN_RCH_V_0 &&
	      g_mock.last_dp_commit.plane_dst_x[0] == 0 &&
	      g_mock.last_dp_commit.plane_dst_y[0] == 216 &&
	      g_mock.last_dp_commit.plane_dst_w[0] == 3840u &&
	      g_mock.last_dp_commit.plane_dst_h[0] == 1728u &&
	      (g_mock.active_crtc_rch_mask[0] & g_mock.active_crtc_rch_mask[1]) == 0u,
	      "hdi-e2e 3200x1440 DSI-1 & DP-1 both select non-V0 Video RCH and stay disjoint");
	(void)DestroyLayer(0u, wideLid);

	/* 3) 2b Root Cause 1: DSI-1 multi-layer (1:1 BG + scaled NV12 YUV + scaled AFBC ROT90) + DP-1 mirror */
	LayerInfo bgLi{1440, 3200, V1_0::LAYER_TYPE_GRAPHIC, 32, static_cast<V1_0::PixelFormat>(12)};
	LayerInfo yuvLi{1920, 1080, V1_0::LAYER_TYPE_GRAPHIC, 12, static_cast<V1_0::PixelFormat>(24)};
	LayerInfo rotLi{1080, 1440, V1_0::LAYER_TYPE_GRAPHIC, 32, static_cast<V1_0::PixelFormat>(12)};
	uint32_t bgLid = 0, yuvLid = 0, rotLid = 0;
	check(CreateLayer(0u, bgLi, bgLid) == 0 &&
	      CreateLayer(0u, yuvLi, yuvLid) == 0 &&
	      CreateLayer(0u, rotLi, rotLid) == 0,
	      "hdi-e2e CreateLayer 3-layer (BG + NV12 + AFBC rot90) ok");

	int bgFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	int yuvFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	int rotFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh bgBh(bgFd, 1440, 3200, 1440 * 4, 12, 0ULL);
	ScopedBh yuvBh(yuvFd, 1920, 1080, 1920, 24, 0ULL);
	ScopedBh rotBh(rotFd, 1080, 1440, 1080 * 4, 12, kAfbcRgbMod);

	IRect fullR{0, 0, 1440, 3200};
	(void)SetLayerRegion(0u, bgLid, fullR);
	(void)SetLayerCrop(0u, bgLid, fullR);
	(void)SetLayerZorder(0u, bgLid, 0u);
	(void)SetLayerAlpha(0u, bgLid, opaqueAlpha);
	(void)SetLayerBlendType(0u, bgLid, V1_0::BLEND_NONE);
	(void)SetLayerCompositionType(0u, bgLid, V1_0::COMPOSITION_DEVICE);
	(void)SetLayerBuffer(0u, bgLid, *bgBh.p, -1);

	IRect yuvSrc{0, 0, 1920, 1080};
	IRect yuvDst{0, 400, 1440, 810};
	(void)SetLayerRegion(0u, yuvLid, yuvDst);
	(void)SetLayerCrop(0u, yuvLid, yuvSrc);
	(void)SetLayerZorder(0u, yuvLid, 1u);
	(void)SetLayerAlpha(0u, yuvLid, opaqueAlpha);
	(void)SetLayerBlendType(0u, yuvLid, V1_0::BLEND_NONE);
	(void)SetLayerCompositionType(0u, yuvLid, V1_0::COMPOSITION_DEVICE);
	(void)SetLayerBuffer(0u, yuvLid, *yuvBh.p, -1);

	IRect rotSrc{0, 0, 1080, 1440};
	IRect rotDst{360, 1400, 720, 540};
	(void)SetLayerRegion(0u, rotLid, rotDst);
	(void)SetLayerCrop(0u, rotLid, rotSrc);
	(void)SetLayerZorder(0u, rotLid, 2u);
	(void)SetLayerAlpha(0u, rotLid, opaqueAlpha);
	(void)SetLayerBlendType(0u, rotLid, V1_0::BLEND_SRCOVER);
	(void)SetLayerTransformMode(0u, rotLid, V1_0::ROTATE_90);
	(void)SetLayerCompositionType(0u, rotLid, V1_0::COMPOSITION_DEVICE);
	(void)SetLayerBuffer(0u, rotLid, *rotBh.p, -1);

	(void)close(bgFd);
	(void)close(yuvFd);
	(void)close(rotFd);

	needFlush = false;
	check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
	      "hdi-e2e 3-layer (BG + scaled NV12 + scaled AFBC rot90) passes TEST_ONLY direct HW");
	pf = -1;
	check(Commit(0u, pf) == 0, "hdi-e2e 3-layer DSI-1 + DP-1 mirror Commit ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	{
		bool allDual = true;
		uint16_t seenMask = 0u;
		int vidCount = 0;
		for (int pi = 0; pi < 3; pi++) {
			const int rSeen = g_mock.last_dsi_commit.plane_rch_id_seen[pi];
			const int cSeen = g_mock.last_dsi_commit.plane_cmdlist_seen[pi];
			const uint32_t rVal = g_mock.last_dsi_commit.plane_rch_id_val[pi];
			const uint32_t cVal = g_mock.last_dsi_commit.plane_cmdlist_rch[pi];
			if (!rSeen || !cSeen || rVal != cVal || rVal >= DIJUN_RCH_COUNT)
				allDual = false;
			if (rVal < DIJUN_RCH_COUNT) {
				if ((seenMask & (1u << rVal)) != 0u)
					allDual = false;
				seenMask |= static_cast<uint16_t>(1u << rVal);
				if (IsVideoRch(rVal))
					vidCount++;
			}
		}
		check(allDual && vidCount >= 2 &&
		      g_mock.last_dp_commit.plane_rch_id_seen[0] == 1 &&
		      IsVideoRch(g_mock.last_dp_commit.plane_rch_id_val[0]) &&
		      (seenMask & g_mock.active_crtc_rch_mask[1]) == 0u &&
		      g_mock.rch_cap_einvals == 0u && g_mock.rch_collision_einvals == 0u,
		      "hdi-e2e 2b-RC1: all 3 DSI-1 planes + DP-1 dual-write unique RCHs, >=2 Video RCH on DSI-1, 0 EINVAL");
	}
	(void)DestroyLayer(0u, bgLid);
	(void)DestroyLayer(0u, yuvLid);
	(void)DestroyLayer(0u, rotLid);

	/* 4) HDI 2a POWER_STATUS_PRE_ON (5) + P0-2 DP-1 mirror zero-wakeup guard */
	/* Re-plug DP-1 into fresh mirror standby (powered_on==0) to verify PRE_ON never wakes DP-1 */
	mock_emit_dp_uevent(0);
	dijun_vdi_notify_hpd_event_for_test();
	WaitDpAudioToken("connected=0");
	mock_emit_dp_uevent(1);
	dijun_vdi_notify_hpd_event_for_test();
	WaitDpAudioToken("connected=1");
	check(g_mock.crtc_active_state[1] == 0u,
	      "hdi-e2e DP-1 freshly plugged in mirror standby (CRTC-1 ACTIVE==0)");

	const int fdsPreOnBefore = CountOpenFds();
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "hdi-e2e DSI-1 -> OFF ok");
	V1_0::DispPowerStatus pst = V1_0::POWER_STATUS_ON;
	V1_4::PanelPowerStatus panelSt = V1_4::PANEL_POWER_STATUS_ON;
	check(GetDisplayPowerStatus(0u, pst) == 0 && pst == V1_0::POWER_STATUS_OFF &&
	      GetPanelPowerStatus(0u, panelSt) == 0 && panelSt == V1_4::PANEL_POWER_STATUS_OFF &&
	      g_mock.backlight_hw == 0u,
	      "hdi-e2e OFF reports DispPowerStatus=3, PanelPowerStatus=OFF, BRI=0");

	const auto kPowerPreOn = static_cast<V1_0::DispPowerStatus>(5);
	const unsigned int dpCommitsBeforePreOn = g_mock.dp_commit_count;
	check(SetDisplayPowerStatus(0u, kPowerPreOn) == 0,
	      "hdi-e2e SetDisplayPowerStatus(0, POWER_STATUS_PRE_ON=5) returns HDF_SUCCESS");
	check(GetDisplayPowerStatus(0u, pst) == 0 && static_cast<int32_t>(pst) == 5 &&
	      GetPanelPowerStatus(0u, panelSt) == 0 && panelSt == V1_4::PANEL_POWER_STATUS_ON &&
	      g_mock.crtc_active_state[0] == 1u,
	      "hdi-e2e PRE_ON reports DispPowerStatus=5, PanelPowerStatus=ON, CRTC ACTIVE=1");

	/* P0-1 + P0-2: Single FOD frame without SetDisplayBacklight lights visible DBV & NEVER wakes DP-1 */
	const unsigned int commitsBeforeFod = g_mock.commit_count;
	{
		int ffd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh fbh(ffd, 1440, 3200, 1440 * 4, 12, 0ULL);
		check(SetDisplayClientBuffer(0u, *fbh.p, -1) == 0, "hdi-e2e FOD frame 1 SetDisplayClientBuffer ok");
		(void)close(ffd);
		pf = -1;
		check(Commit(0u, pf) == 0, "hdi-e2e FOD frame 1 Commit during PRE_ON ok");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
	}
	check(g_mock.commit_count == commitsBeforeFod + 1u &&
	      g_mock.dp_commit_count == dpCommitsBeforePreOn &&
	      g_mock.crtc_active_state[1] == 0u &&
	      g_mock.last_dsi_commit.plane_fbs[0] != 0u &&
	      g_mock.backlight_hw == DIJUN_PRE_ON_ANIM_HW_BL,
	      "hdi-e2e P0-1/P0-2: PRE_ON frame 1 lights FOD DBV and sends 0 commits to DP-1 mirror");

	/* Explicit SetDisplayBacklight during PRE_ON smoothly overrides fallback DBV */
	check(SetDisplayBacklight(0u, 20000u) == 0 && g_mock.backlight_hw > DIJUN_PRE_ON_ANIM_HW_BL,
	      "hdi-e2e SetDisplayBacklight(20000) during PRE_ON overrides fallback DBV smoothly");
	/* Explicit SetDisplayBacklight(0) during PRE_ON is respected and never overridden by fallback */
	check(SetDisplayBacklight(0u, 0u) == 0 && g_mock.backlight_hw == 0u,
	      "hdi-e2e SetDisplayBacklight(0) during PRE_ON zeroes backlight");
	{
		int ffd2 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh fbh2(ffd2, 1440, 3200, 1440 * 4, 12, 0ULL);
		(void)SetDisplayClientBuffer(0u, *fbh2.p, -1);
		(void)close(ffd2);
		pf = -1;
		(void)Commit(0u, pf);
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
	}
	check(g_mock.backlight_hw == 0u && g_mock.dp_commit_count == dpCommitsBeforePreOn,
	      "hdi-e2e explicit SetDisplayBacklight(0) in PRE_ON stays 0 on next frame and DP-1 stays idle");

	/* LTPO idle stepdown must NOT touch mode during PRE_ON */
	const unsigned int commitsBeforeIdle = g_mock.commit_count;
	dijun_vdi_ltpo_daily_step_for_test();
	check(g_mock.commit_count == commitsBeforeIdle,
	      "hdi-e2e RunLtpoDailyIdleStepdown skips stepdown during PRE_ON");

	/* PRE_ON -> OFF (finger lifted without unlock) must enforce OLED blanking & keep DP-1 off */
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
	      GetDisplayPowerStatus(0u, pst) == 0 && pst == V1_0::POWER_STATUS_OFF &&
	      GetPanelPowerStatus(0u, panelSt) == 0 && panelSt == V1_4::PANEL_POWER_STATUS_OFF &&
	      g_mock.crtc_active_state[0] == 0u && g_mock.crtc_active_state[1] == 0u &&
	      g_mock.dp_commit_count == dpCommitsBeforePreOn &&
	      g_mock.backlight_hw == 0u,
	      "hdi-e2e PRE_ON -> OFF blanks OLED (ACTIVE=0, BRI=0) and keeps DP-1 mirror untouched");

	/* OFF -> PRE_ON -> ON promotes without redundant modeset; normal ON frame resumes DP-1 mirror */
	check(SetDisplayPowerStatus(0u, kPowerPreOn) == 0, "hdi-e2e second OFF -> PRE_ON ok");
	const unsigned int commitsBeforeOn = g_mock.commit_count;
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0 &&
	      GetDisplayPowerStatus(0u, pst) == 0 && pst == V1_0::POWER_STATUS_ON &&
	      g_mock.commit_count == commitsBeforeOn,
	      "hdi-e2e PRE_ON -> ON promotes to ON(0) with zero extra DRM commits");
	{
		int nfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh nbh(nfd, 1440, 3200, 1440 * 4, 12, 0ULL);
		(void)SetDisplayClientBuffer(0u, *nbh.p, -1);
		(void)close(nfd);
		pf = -1;
		check(Commit(0u, pf) == 0, "hdi-e2e normal ON Commit after PRE_ON->ON ok");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0u);
	}
	check(g_mock.dp_commit_count > dpCommitsBeforePreOn &&
	      g_mock.crtc_active_state[1] == 1u &&
	      g_mock.last_dp_commit.plane_rch_id_seen[0] == 1,
	      "hdi-e2e normal ON frame resumes DP-1 mirror with rch_id dual-write");
	check(CountOpenFds() == fdsPreOnBefore,
	      "hdi-e2e PRE_ON FOD animation & OFF/ON state machine has fd_delta == 0");

	/* P1-4 TSan multi-threaded concurrency stress on PRE_ON / ON / OFF / LTPO ticks */
	{
		std::atomic<bool> stopStress{false};
		std::thread tReader([&]() {
			while (!stopStress.load(std::memory_order_relaxed)) {
				V1_0::DispPowerStatus ps = V1_0::POWER_STATUS_OFF;
				V1_4::PanelPowerStatus pps = V1_4::PANEL_POWER_STATUS_OFF;
				(void)GetDisplayPowerStatus(0u, ps);
				(void)GetPanelPowerStatus(0u, pps);
				dijun_vdi_ltpo_daily_step_for_test();
				dijun_vdi_ltpo_phaseb_tick_for_test();
			}
		});
		bool stressOk = true;
		for (int iter = 0; iter < 8; iter++) {
			if (SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) != 0)
				stressOk = false;
			if (SetDisplayPowerStatus(0u, kPowerPreOn) != 0)
				stressOk = false;
			int sfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			ScopedBh sbh(sfd, 1440, 3200, 1440 * 4, 12, 0ULL);
			(void)SetDisplayClientBuffer(0u, *sbh.p, -1);
			(void)close(sfd);
			int32_t spf = -1;
			if (Commit(0u, spf) != 0)
				stressOk = false;
			if (spf >= 0)
				(void)dijun_sys_close(spf);
			DrainReleaseFences(0u);
			if (SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) != 0)
				stressOk = false;
		}
		stopStress.store(true, std::memory_order_relaxed);
		tReader.join();
		check(stressOk, "hdi-e2e TSan concurrent PRE_ON/ON/OFF + LTPO tick stress ok");
	}

	/* Alpha R4-B1: status 4 (POWER_STATUS_OFF_FAKE) is now supported (strict BRI=0);
	 * unsupported power statuses (6, 9, -1) and virtual display remain rejected with HDF_NOT_SUPPORT (-5). */
	check(SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(4)) == 0 &&
	      g_mock.backlight_hw == 0u &&
	      SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0 &&
	      SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(6)) == -5 &&
	      SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(9)) == -5 &&
	      SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(-1)) == -5,
	      "hdi-e2e OFF_FAKE(4)->0(BRI=0) and unsupported statuses (6,9,-1) return HDF_NOT_SUPPORT(-5)");

	uint32_t vdev = 0u;
	int32_t vfmt = 12;
	check(CreateVirtualDisplay(1920u, 1080u, vfmt, vdev) == 0 &&
	      SetDisplayPowerStatus(vdev, kPowerPreOn) == -5 &&
	      DestroyVirtualDisplay(vdev) == 0,
	      "hdi-e2e virtual display rejects PRE_ON(5) with HDF_NOT_SUPPORT(-5)");

	/* External DP-1 extended mode PRE_ON(5) lifecycle (wait async HPD thread to expose devId=1) */
	{
		std::lock_guard<std::mutex> lk(g_hpMu);
		g_hpList.clear();
	}
	mock_set_dp_extended_conf("extended=1\n");
	dijun_vdi_notify_hpd_event_for_test();
	bool dpExtConnected = false;
	for (int i = 0; i < 80 && !dpExtConnected; i++) {
		{
			std::lock_guard<std::mutex> lk(g_hpMu);
			for (const auto &ev : g_hpList) {
				if (ev.first == 1u && ev.second)
					dpExtConnected = true;
			}
		}
		if (!dpExtConnected)
			std::this_thread::sleep_for(std::chrono::milliseconds(5));
	}
	check(dpExtConnected, "hdi-e2e async HPD exposes extended DP-1 (devId=1)");
	const int fdsExtBefore = CountOpenFds();
	check(SetDisplayPowerStatus(1u, V1_0::POWER_STATUS_OFF) == 0 &&
	      SetDisplayPowerStatus(1u, kPowerPreOn) == 0 &&
	      GetDisplayPowerStatus(1u, pst) == 0 && static_cast<int32_t>(pst) == 5 &&
	      g_mock.last_dp_commit.plane_rch_id_seen[0] == 1 &&
	      g_mock.last_dp_commit.plane_cmdlist_seen[0] == 1 &&
	      SetDisplayPowerStatus(1u, V1_0::POWER_STATUS_ON) == 0 &&
	      GetDisplayPowerStatus(1u, pst) == 0 && pst == V1_0::POWER_STATUS_ON &&
	      SetDisplayPowerStatus(1u, V1_0::POWER_STATUS_OFF) == 0,
	      "hdi-e2e external DP-1 OFF -> PRE_ON(5) -> ON(0) -> OFF(3) lifecycle & rch_id dual-write ok");
	check(CountOpenFds() == fdsExtBefore,
	      "hdi-e2e external DP-1 PRE_ON lifecycle has fd_delta == 0");

	/* P1-1: DP-1 extended occupies RCH_G_0 (0) while DSI-1 is OFF -> DSI-1 entering AOD DOZE avoids G_0 */
	g_mock.mock_aod_control_enabled = 0;
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
	      SetDisplayPowerStatus(1u, V1_0::POWER_STATUS_ON) == 0 &&
	      (g_mock.active_crtc_rch_mask[1] & (1u << DIJUN_RCH_G_0)) != 0u,
	      "hdi-e2e P1-1 setup: DP-1 extended claims RCH_G_0(0) while DSI-1 is OFF");
	g_mock.mock_aod_control_enabled = 1;
	g_mock.mock_mi_doze_present = 1;
	check(SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(7)) == 0 &&
	      g_mock.last_dsi_commit.plane_rch_id_seen[0] == 1 &&
	      g_mock.last_dsi_commit.plane_rch_id_val[0] != DIJUN_RCH_G_0 &&
	      (g_mock.active_crtc_rch_mask[0] & g_mock.active_crtc_rch_mask[1]) == 0u &&
	      g_mock.rch_collision_einvals == 0u,
	      "hdi-e2e P1-1: DSI-1 AOD DOZE avoids DP-1 RCH_G_0(0) with zero -EBUSY collision");
	g_mock.mock_aod_control_enabled = 0;
	(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON);
	(void)SetDisplayPowerStatus(1u, V1_0::POWER_STATUS_OFF);

	/* Unplug DP-1 */
	mock_emit_dp_uevent(0);
	dijun_vdi_notify_hpd_event_for_test();
	WaitDpAudioToken("connected=0");

	check(g_mock.rch_cap_einvals == 0u && g_mock.rch_collision_einvals == 0u,
	      "hdi-e2e zero RCH capability or cross-CRTC collision EINVALs");
}

} // namespace

int main(void)
{
	const int fdsGlobalBefore = CountOpenFds();

	TestOpenSourceRchIdDirectDrm();
	TestOs4ClosedSourceFailSoft();
	TestPreOnDirectStateMachineAndOledRedline();
	TestHdiEndToEndOpenSourceDp1AndPrimaryScaleAndPreOn();

	const int fdsGlobalAfter = CountOpenFds();
	/* Note: RegHotPlugCallback spawns persistent monitor/pipe fds for the HDI singleton;
	 * per-flow fd_delta == 0 is verified inside TestHdiEndToEndOpenSourceDp1AndPrimaryScaleAndPreOn. */
	std::printf("SUMMARY suite=fix_r3p5p7_a_dp1_rchid_and_preon checks=%d failures=%d fd_global=%d->%d\n",
		g_checks, g_failures, fdsGlobalBefore, fdsGlobalAfter);
	return g_failures == 0 ? 0 : 1;
}
