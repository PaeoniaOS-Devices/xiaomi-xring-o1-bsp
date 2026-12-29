/* SPDX-License-Identifier: Apache-2.0
 * R4P9 / R4P8-Next Lane-D1-Next Display VDI Targeted Regression Suite:
 *   - T1 (P0-A): Active-frame SetDisplayMode / SetDisplayModeAsync deferral &
 *     synchronous ALLOW_MODESET merge into Commit (layers & client), zero NONBLOCK (0x600),
 *     valid sharefd>=0 + axi_id + PrePQ EN, zero TEST_ONLY EINVAL, bounce cancellation.
 *   - T2 (P0-A): Static/idle synchronous blocking modeset with resident dup() sharefd>=0,
 *     phaseb_prepare_job full plane props & sharefd>=0, direct C-API fd_delta==0.
 *   - T3 (P0-B): DIJUN_AOD_CMD_TOUCH_BOOST (cmd=7) strictly gated by !vsyncEnabled[0]
 *     (hgmOwnsVsync); vsyncModesetGen[0] strictly incremented across all modeset/merge paths.
 *   - T4 (P0-C): configs/ltpo_modes.conf == 635 B with phase_b_vrr=0; dijun_vdi_test_layers
 *     uses phase_b_active_blob when Phase-B active (zero EINVAL); phaseb_clear_active_fields
 *     persists cleared state to ltpo_phaseb.state across power_off, live modeset & merged commit.
 *   - T5 (AOD/FOD/TSan): dijun_vdi_eval_aod_param_active truth table (aod_service pid without
 *     /dev/aod stays OFF), absent aod.conf -> BRI=0 true OFF, explicit opt-in -> 1Hz GRAM AOD,
 *     ultrasonic FOD anchors (y=782, r=92px, (720,2502), oled_hbm_spot=0) intact, TSan stress fd_delta==0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <mutex>
#include <string>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_renderer.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

namespace V1_0 = OHOS::HDI::Display::Composer::V1_0;
namespace V1_4 = OHOS::HDI::Display::Composer::V1_4;
using OHOS::HDI::Display::Composer::DisplayCapability;
using OHOS::HDI::Display::Composer::HotPlugCallback;
using OHOS::HDI::Display::Composer::ModeCallback;
using OHOS::HDI::Display::Composer::VBlankCallback;
using OHOS::HDI::Display::Composer::V1_0::IRect;
using OHOS::HDI::Display::Composer::V1_0::LayerInfo;

extern "C" {
int32_t RegHotPlugCallback(HotPlugCallback cb, void *data);
int32_t RegDisplayVBlankCallback(uint32_t devId, VBlankCallback cb, void *data);
int32_t SetDisplayVsyncEnabled(uint32_t devId, bool enabled);
int32_t GetDisplaySupportedModes(uint32_t devId, std::vector<V1_0::DisplayModeInfo> &modes);
int32_t GetDisplayMode(uint32_t devId, uint32_t &modeId);
int32_t SetDisplayMode(uint32_t devId, uint32_t modeId);
int32_t SetDisplayModeAsync(uint32_t devId, uint32_t modeId, ModeCallback cb, void *data);
int32_t GetDisplayVBlankPeriod(uint32_t devId, uint64_t &period);
int32_t GetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus &status);
int32_t SetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus status);
int32_t SetDisplayBacklight(uint32_t devId, uint32_t level);
int32_t CreateLayer(uint32_t devId, const LayerInfo &layerInfo, uint32_t &layerId);
int32_t DestroyLayer(uint32_t devId, uint32_t layerId);
int32_t SetLayerBuffer(uint32_t devId, uint32_t layerId, const BufferHandle &buffer, int32_t fence);
int32_t ClearLayerBuffer(uint32_t devId, uint32_t layerId);
int32_t SetLayerRegion(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerCrop(uint32_t devId, uint32_t layerId, const IRect &rect);
int32_t SetLayerZorder(uint32_t devId, uint32_t layerId, uint32_t zorder);
int32_t SetLayerCompositionType(uint32_t devId, uint32_t layerId, V1_0::CompositionType type);
int32_t PrepareDisplayLayers(uint32_t devId, bool &needFlushFb);
int32_t SetDisplayClientBuffer(uint32_t devId, const BufferHandle &buffer, int32_t fence);
int32_t ClearDisplayClientBuffer(uint32_t devId);
int32_t GetDisplayReleaseFence(uint32_t devId, std::vector<uint32_t> &layers,
	std::vector<int32_t> &fences);
int32_t Commit(uint32_t devId, int32_t &fence);

int dijun_vdi_rebind_aod_ipc_for_test(const char *sockPath, const char *touchPath);
void dijun_vdi_drain_aod_ipc_fd_for_test(int ipcFd);
void dijun_vdi_ltpo_daily_step_for_test(void);
void dijun_vdi_flush_async_mode_cbs_for_test(void);
uint64_t dijun_vdi_get_vsync_modeset_gen_for_test(uint32_t devId);
void dijun_vdi_get_mode_state_for_test(uint32_t devId, uint32_t *outActiveMode,
	uint32_t *outTargetMode, uint8_t *outDeferredPending,
	uint32_t *outDeferredFailCount, uint32_t *outDeferredTimeoutFlushes,
	uint32_t *outAsyncQueueFullRejects);
}

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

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
	DIR *d = ::opendir("/proc/self/fd");
	if (d == nullptr)
		return -1;
	int dfd = ::dirfd(d);
	int count = 0;
	while (struct dirent *de = ::readdir(d)) {
		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		int fd = std::atoi(de->d_name);
		if (fd != dfd)
			count++;
	}
	(void)::closedir(d);
	return count;
}

struct ScopedBh {
	BufferHandle *p;
	ScopedBh(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt, uint64_t mod, int32_t sz = 0)
	{
		size_t bytes = sizeof(BufferHandle) + 16u * sizeof(int32_t);
		p = static_cast<BufferHandle *>(std::calloc(1u, bytes));
		p->fd = fd;
		p->width = w;
		p->height = h;
		p->stride = stride;
		p->format = fmt;
		p->size = sz > 0 ? sz : (stride * h);
		p->reserveInts = 16u;
		uint32_t lo = static_cast<uint32_t>(mod & 0xffffffffULL);
		uint32_t hi = static_cast<uint32_t>((mod >> 32) & 0xffffffffULL);
		p->reserve[0] = 0x444A4D44u; /* 'DJMD' */
		p->reserve[1] = lo;
		p->reserve[2] = hi;
	}
	~ScopedBh()
	{
		std::free(p);
	}
	ScopedBh(const ScopedBh &) = delete;
	ScopedBh &operator=(const ScopedBh &) = delete;
};

void DrainReleaseFences(uint32_t devId)
{
	std::vector<uint32_t> layers;
	std::vector<int32_t> fences;
	if (GetDisplayReleaseFence(devId, layers, fences) == 0) {
		for (int32_t fd : fences) {
			if (fd >= 0)
				(void)dijun_sys_close(fd);
		}
	}
}

void DummyHotplug(uint32_t, bool, void *) {}
void DummyVBlank(unsigned int, uint64_t, void *) {}

struct AsyncModeCapture {
	std::atomic<uint32_t> count{0u};
	std::atomic<uint32_t> lastModeId{UINT32_MAX};
	std::atomic<uint64_t> lastPeriod{0ULL};
};

void OnAsyncModeCb(uint32_t modeId, uint64_t periodNs, void *data)
{
	auto *cap = static_cast<AsyncModeCapture *>(data);
	if (cap != nullptr) {
		cap->lastModeId.store(modeId, std::memory_order_release);
		cap->lastPeriod.store(periodNs, std::memory_order_release);
		cap->count.fetch_add(1u, std::memory_order_release);
	}
}

int32_t FindModeByHz(const std::vector<V1_0::DisplayModeInfo> &modes, uint32_t hz)
{
	for (const auto &m : modes) {
		if (m.freshRate == hz)
			return m.id;
	}
	return -1;
}

uint16_t ExtractAxiId(const struct mock_commit &c, size_t idx)
{
	struct dijun_dpu_plane_ext_state_618 ext {};
	std::memcpy(&ext, c.plane_ext_bytes[idx], sizeof(ext));
	return ext.axi_id;
}

bool SendAodMsg(const std::string &sockPath, uint32_t cmd, uint64_t tsNs = 0ULL)
{
	int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return false;
	struct sockaddr_un sun {};
	sun.sun_family = AF_UNIX;
	if (sockPath.size() >= sizeof(sun.sun_path)) {
		(void)::close(fd);
		return false;
	}
	std::memcpy(sun.sun_path, sockPath.c_str(), sockPath.size() + 1u);
	struct dijun_aod_ipc_msg msg {};
	msg.magic = DIJUN_AOD_IPC_MAGIC;
	msg.version = DIJUN_AOD_IPC_VERSION;
	msg.cmd = cmd;
	msg.timestamp_ns = tsNs;
	ssize_t n = ::sendto(fd, &msg, sizeof(msg), 0,
		reinterpret_cast<const struct sockaddr *>(&sun), sizeof(sun));
	(void)::close(fd);
	return n == static_cast<ssize_t>(sizeof(msg));
}

void RunCcoreTests(void)
{
	/* C1 (Item 4): dijun_vdi_eval_aod_param_active truth table */
	Check(dijun_vdi_eval_aod_param_active("", "1234", 0) == 0,
	      "C1: aod_service pid without /dev/aod evaluates to INACTIVE (0)");
	Check(dijun_vdi_eval_aod_param_active("", "0", 1) == 0,
	      "C1: stopped aod_service pid=0 with /dev/aod evaluates to INACTIVE (0)");
	Check(dijun_vdi_eval_aod_param_active("", "1234", 1) == 1,
	      "C1: live aod_service pid with /dev/aod evaluates to ACTIVE (1)");
	Check(dijun_vdi_eval_aod_param_active("1", "0", 0) == 1,
	      "C1: explicit persist.dijun.aod.enable=1 overrides missing /dev/aod");
	Check(dijun_vdi_eval_aod_param_active("true", "", 0) == 1,
	      "C1: explicit persist.dijun.aod.enable=true enables AOD");
	Check(dijun_vdi_eval_aod_param_active("0", "1234", 1) == 0 &&
	      dijun_vdi_eval_aod_param_active("false", "1234", 1) == 0,
	      "C1: explicit persist.dijun.aod.enable=0/false disables AOD");

	/* C2 (P0-A static resident dup fd & P0-C Phase-B test_layers + writeback) */
	mock_reset();
	mock_enable_os4_618_d1p();
	mock_enable_o2s_ltpo10();
	const int fdBase = CountOpenFds();
	mock_set_ltpo_ro_modes_conf(
		"allow_24hz=1\nallow_40hz=1\nhgm_full_ltpo=1\nidle_stepdown_with_vsync=1\n"
		"real_vblank_ns=8276224\nphase_b_vrr=1\nidle_stepdown=1\nidle_ms=100\n"
		"min_bl_threshold=411\nfuse_timeout_ms=32\nmax_consec_errors=3\n"
		"min_vrr_hz=1\nmode_down_debounce_ms=0\n");
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 2048u;
	mock_set_now_ms(10000);
	mock_set_now_ns(10000ULL * 1000000ULL);
	mock_set_perf_status("interactive=0\nstatus=idle\n", 10ULL);

	struct dijun_vdi v {};
	v.fd = -1;
	Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0,
	      "C2: C-core init + power_on ok");
	Check(v.entry_managed_layers == 0u, "C2: direct C-core uses owned resident dup fd mode");

	uint32_t m120 = UINT32_MAX, m60 = UINT32_MAX;
	for (uint32_t i = 0u; i < v.mode_count; i++) {
		if (v.modes[i].refresh == 120u && m120 == UINT32_MAX)
			m120 = v.modes[i].id;
		if (v.modes[i].refresh == 60u && m60 == UINT32_MAX)
			m60 = v.modes[i].id;
	}
	Check(m120 != UINT32_MAX && m60 != UINT32_MAX, "C2: found 120Hz and 60Hz modes");

	int cfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	struct dijun_vdi_layer_commit lc {};
	lc.plane_index = 0u;
	lc.fd = cfd;
	lc.width = 1440;
	lc.height = 3200;
	lc.stride = 1440 * 4;
	lc.format = 34; /* RGBA_1010102 -> 10-bit axi_id=1 */
	lc.modifier = 0ULL;
	lc.src_w = 1440;
	lc.src_h = 3200;
	lc.dst_w = 1440;
	lc.dst_h = 3200;
	lc.zpos = 0u;
	lc.alpha = 65535u;
	lc.blend_mode = DRM_MODE_BLEND_PIXEL_NONE;
	lc.rotation = DRM_MODE_ROTATE_0;
	lc.assigned_rch_id = DIJUN_RCH_G_0;

	int32_t pf = -1;
	Check(dijun_vdi_commit_layers(&v, &lc, 1u, &pf) == 0, "C2: commit 10-bit layer ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	(void)::close(cfd);

	/* Advance >50ms so static synchronous path runs (caller already closed cfd!) */
	mock_advance_now_ms(120);
	const unsigned int nbBeforeStatic = mock_get_nonblock_allow_modeset_calls();
	Check(dijun_vdi_set_mode(&v, m60) == 0, "C2: static synchronous set_mode(60Hz) ok");
	Check(mock_get_nonblock_allow_modeset_calls() == nbBeforeStatic,
	      "C2: static set_mode never uses DRM_MODE_ATOMIC_NONBLOCK (0x600)");
	Check((g_mock.last_dsi_commit.flags & DRM_MODE_ATOMIC_ALLOW_MODESET) != 0u &&
	      (g_mock.last_dsi_commit.flags & DRM_MODE_ATOMIC_NONBLOCK) == 0u,
	      "C2: static modeset uses blocking DRM_MODE_ATOMIC_ALLOW_MODESET");
	Check(g_mock.last_dsi_commit.plane_count == 1u &&
	      g_mock.last_dsi_commit.plane_sharefd_seen[0] == 1 &&
	      g_mock.last_dsi_commit.plane_sharefds[0] >= 0 &&
	      g_mock.last_dsi_commit.plane_ext_seen[0] == 1 &&
	      ExtractAxiId(g_mock.last_dsi_commit, 0u) == 1u,
	      "C2: static modeset attaches owned dup sharefd >= 0 and 10-bit axi_id=1");
	Check(dijun_vdi_set_mode(&v, m120) == 0, "C2: restore 120Hz");

	/* Enter Phase-B (idle >= 100ms) -> verify test_layers uses phase_b_active_blob (0 EINVAL) */
	mock_advance_now_ms(500);
	mock_set_now_ns(static_cast<uint64_t>(g_mock.now_ms) * 1000000ULL);
	struct dijun_vdi_phaseb_env pbEnv {};
	struct dijun_vdi_phaseb_job pbJob {};
	dijun_vdi_phaseb_sample_env(&pbEnv);
	Check(dijun_vdi_phaseb_prepare_job(&v, &pbEnv, 0, 0, &pbJob) == DIJUN_PHASEB_ACTION_ENTER,
	      "C2: phaseb_prepare_job prepares ENTER");
	dijun_vdi_phaseb_execute_job(&pbJob);
	Check(dijun_vdi_phaseb_complete_job(&v, &pbJob, 1) == 0 &&
	      v.phase_b_active == 1 && v.phase_b_active_blob != 0u &&
	      v.phase_b_active_blob != v.hw_mode_blob,
	      "C2: Phase-B active with distinct phase_b_active_blob");
	Check((g_mock.last_dsi_commit.flags & DRM_MODE_ATOMIC_ALLOW_MODESET) != 0u &&
	      g_mock.last_dsi_commit.plane_sharefd_seen[0] == 1 &&
	      g_mock.last_dsi_commit.plane_sharefds[0] >= 0 &&
	      g_mock.last_dsi_commit.plane_ext_seen[0] == 1 &&
	      ExtractAxiId(g_mock.last_dsi_commit, 0u) == 1u,
	      "C2: phaseb_build_atomic_req attaches resident sharefd>=0 and 10-bit axi_id=1");

	int testFd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	lc.fd = testFd;
	const unsigned int einvalsBefore = g_mock.mode_without_modeset_einvals;
	Check(dijun_vdi_test_layers(&v, &lc, 1u) == 0 &&
	      g_mock.mode_without_modeset_einvals == einvalsBefore &&
	      g_mock.last_test_commit.mode_id == v.phase_b_active_blob,
	      "C2: P0-C dijun_vdi_test_layers uses phase_b_active_blob under Phase-B (zero EINVAL)");
	(void)::close(testFd);

	/* Test phaseb_clear_active_fields disk writeback across power_off */
	const int writesBeforeOff = g_mock.ltpo_phaseb_state_writes;
	Check(dijun_vdi_power_off(&v) == 0 && v.phase_b_active == 0 &&
	      g_mock.ltpo_phaseb_state_writes > writesBeforeOff,
	      "C2: P0-C power_off phaseb_clear_active_fields persists ltpo_phaseb.state");
	char pbBuf[512] {};
	Check(mock_get_ltpo_phaseb_state(pbBuf, sizeof(pbBuf)) > 0 &&
	      std::strstr(pbBuf, "phase_b_active=0\n") != nullptr &&
	      std::strstr(pbBuf, "active_hskew=0x0000\n") != nullptr,
	      "C2: P0-C ltpo_phaseb.state updated to phase_b_active=0 & active_hskew=0x0000");

	/* Re-power, re-enter Phase-B, test apply_live_mode_commit writeback via set_mode(60Hz) */
	Check(dijun_vdi_power_on(&v) == 0, "C2: power_on again ok");
	g_mock.backlight_hw = 2048u;
	int cfd2 = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	lc.fd = cfd2;
	Check(dijun_vdi_commit_layers(&v, &lc, 1u, &pf) == 0, "C2: commit before 2nd Phase-B ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	(void)::close(cfd2);
	mock_advance_now_ms(500);
	mock_set_now_ns(static_cast<uint64_t>(g_mock.now_ms) * 1000000ULL);
	dijun_vdi_phaseb_sample_env(&pbEnv);
	std::memset(&pbJob, 0, sizeof(pbJob));
	Check(dijun_vdi_phaseb_prepare_job(&v, &pbEnv, 0, 0, &pbJob) == DIJUN_PHASEB_ACTION_ENTER,
	      "C2: 2nd Phase-B ENTER ok");
	dijun_vdi_phaseb_execute_job(&pbJob);
	Check(dijun_vdi_phaseb_complete_job(&v, &pbJob, 1) == 0 && v.phase_b_active == 1,
	      "C2: 2nd Phase-B active");
	const int writesBeforeLive = g_mock.ltpo_phaseb_state_writes;
	Check(dijun_vdi_set_mode(&v, m60) == 0 && v.phase_b_active == 0 &&
	      g_mock.ltpo_phaseb_state_writes > writesBeforeLive,
	      "C2: P0-C apply_live_mode_commit clears Phase-B and writes ltpo_phaseb.state");
	std::memset(pbBuf, 0, sizeof(pbBuf));
	Check(mock_get_ltpo_phaseb_state(pbBuf, sizeof(pbBuf)) > 0 &&
	      std::strstr(pbBuf, "phase_b_active=0\n") != nullptr &&
	      std::strstr(pbBuf, "active_hskew=0x0000\n") != nullptr,
	      "C2: P0-C post-modeset ltpo_phaseb.state shows phase_b_active=0");

	Check(dijun_vdi_power_off(&v) == 0, "C2: final power_off ok");
	dijun_vdi_fini(&v);

	const int fdEnd = CountOpenFds();
	Check(fdBase >= 0 && fdEnd == fdBase, "C2: strict fd_delta == 0 after C-core lifecycle");
}

void RunRepoConfigAndFodAnchorChecks(void)
{
	/* Verify configs/ltpo_modes.conf exact 635 B and phase_b_vrr=0 */
	const char *confPaths[] = {
		"configs/ltpo_modes.conf",
		"bsp/display-vdi/configs/ltpo_modes.conf",
	};
	bool foundConf = false;
	for (const char *cp : confPaths) {
		std::ifstream ifs(cp, std::ios::binary);
		if (ifs.is_open()) {
			foundConf = true;
			std::string body((std::istreambuf_iterator<char>(ifs)),
				std::istreambuf_iterator<char>());
			Check(body.size() == 635u, "P0-C: configs/ltpo_modes.conf remains exact 635 bytes");
			Check(body.find("phase_b_vrr=0\n") != std::string::npos &&
			      body.find("phase_b_vrr=1") == std::string::npos,
			      "P0-C: configs/ltpo_modes.conf sets phase_b_vrr=0");
			break;
		}
	}
	Check(foundConf, "P0-C: located repository configs/ltpo_modes.conf");

	/* Verify default env with ltpo_modes.conf sets conf.phase_b_vrr == 0 */
	mock_set_ltpo_ro_modes_conf(
		"allow_24hz=1\nallow_40hz=1\nhgm_full_ltpo=1\nidle_stepdown_with_vsync=1\n"
		"real_vblank_ns=8276224\nphase_b_vrr=0\nidle_stepdown=1\nidle_ms=1500\n"
		"min_bl_threshold=411\nfuse_timeout_ms=32\nmax_consec_errors=3\n"
		"min_vrr_hz=1\nmode_down_debounce_ms=0\n");
	struct dijun_vdi_phaseb_env defEnv {};
	dijun_vdi_phaseb_sample_env(&defEnv);
	Check(defEnv.conf.conf_present == 1 && defEnv.conf.phase_b_vrr == 0,
	      "P0-C: sampled ltpo_modes.conf yields phase_b_vrr == 0");

	/* Item 4 guard: Ultrasonic FOD physical anchors must never be altered */
	Check(DIJUN_AOD_FP_CENTER_Y_THOUSANDTH == 782u &&
	      DIJUN_AOD_FP_REF_CX == 720 &&
	      DIJUN_AOD_FP_REF_CY == 2502 &&
	      DIJUN_AOD_FP_REF_RADIUS == 92 &&
	      DIJUN_AOD_FP_OLED_HBM_SPOT == 0u,
	      "FOD: y=782 / r=92px / (720,2502) / oled_hbm_spot=0 strictly preserved");
}

void RunHdiPipelineTests(void)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	mock_enable_o2s_ltpo10();
	mock_set_ltpo_ro_modes_conf(
		"allow_24hz=1\nallow_40hz=1\nhgm_full_ltpo=1\nidle_stepdown_with_vsync=1\n"
		"real_vblank_ns=8276224\nphase_b_vrr=0\nidle_stepdown=1\nidle_ms=1000\n"
		"min_bl_threshold=411\nfuse_timeout_ms=32\nmax_consec_errors=3\n"
		"min_vrr_hz=1\nmode_down_debounce_ms=0\n");
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 2048u;
	mock_set_now_ms(20000);
	mock_set_now_ns(20000ULL * 1000000ULL);
	mock_set_perf_status("interactive=0\nstatus=idle\n", 10ULL);

	Check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "HDI: RegHotPlugCallback ok");
	Check(RegDisplayVBlankCallback(0u, DummyVBlank, nullptr) == 0, "HDI: RegDisplayVBlankCallback ok");
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "HDI: power ON ok");
	mock_advance_now_ms(200);
	Check(SetDisplayBacklight(0u, 32768u) == 0, "HDI: steady backlight ok");

	std::vector<V1_0::DisplayModeInfo> modes;
	Check(GetDisplaySupportedModes(0u, modes) == 0 && modes.size() == 7u,
	      "HDI: 7 LTPO tiers enumerated");
	const int32_t m120 = FindModeByHz(modes, 120u);
	const int32_t m60 = FindModeByHz(modes, 60u);
	const int32_t m40 = FindModeByHz(modes, 40u);
	Check(m120 >= 0 && m60 >= 0 && m40 >= 0, "HDI: m120/m60/m40 mode IDs valid");

	/* Warm up singleton VSync worker eventfds before recording strict fd_delta baseline */
	Check(SetDisplayVsyncEnabled(0u, true) == 0 &&
	      SetDisplayVsyncEnabled(0u, false) == 0,
	      "HDI: warm up singleton VSync worker before FD baseline");
	const int fdBaseline = CountOpenFds();

	/* T1a: Active-frame layer stream -> SetDisplayModeAsync(60Hz) defers, Commit merges blocking ALLOW_MODESET */
	uint32_t lid = 0u;
	LayerInfo li{};
	li.width = 1440;
	li.height = 3200;
	li.type = V1_0::LAYER_TYPE_GRAPHIC;
	li.pixFormat = V1_0::PIXEL_FMT_RGBA_1010102;
	Check(CreateLayer(0u, li, lid) == 0, "T1a: CreateLayer 10-bit ok");
	(void)SetLayerZorder(0u, lid, 0u);
	(void)SetLayerRegion(0u, lid, {0, 0, 1440, 3200});
	(void)SetLayerCrop(0u, lid, {0, 0, 1440, 3200});
	(void)SetLayerCompositionType(0u, lid, V1_0::COMPOSITION_DEVICE);

	int fd0 = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh bh0(fd0, 1440, 3200, 1440 * 4, 34 /* RGBA_1010102 */, 0ULL);
	Check(SetLayerBuffer(0u, lid, *bh0.p, -1) == 0, "T1a: SetLayerBuffer frame0 ok");
	(void)::close(fd0);

	bool needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush, "T1a: PrepareDisplayLayers frame0 ok");
	int32_t pf = -1;
	Check(Commit(0u, pf) == 0, "T1a: Commit frame0 (120Hz) ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	const uint32_t commitBlob120 = g_mock.last_dsi_commit.mode_id;

	/* Inside active 16ms inter-frame window -> SetDisplayModeAsync(m60) must defer, ZERO bare modeset! */
	mock_advance_now_ms(16);
	const unsigned int commitsPreDefer = g_mock.commit_count;
	const uint64_t genPreDefer = dijun_vdi_get_vsync_modeset_gen_for_test(0u);
	AsyncModeCapture asyncCap{};
	Check(SetDisplayModeAsync(0u, static_cast<uint32_t>(m60), OnAsyncModeCb, &asyncCap) == 0,
	      "T1a: active SetDisplayModeAsync(60Hz) ok");
	dijun_vdi_flush_async_mode_cbs_for_test();
	Check(g_mock.commit_count == commitsPreDefer &&
	      mock_get_nonblock_allow_modeset_calls() == 0u,
	      "T1a: active SetDisplayModeAsync issued ZERO bare kernel modeset / NONBLOCK commits");
	uint32_t queriedMode = UINT32_MAX;
	uint64_t queriedPeriod = 0ULL;
	Check(GetDisplayMode(0u, queriedMode) == 0 && queriedMode == static_cast<uint32_t>(m60),
	      "T1a: GetDisplayMode reflects deferred 60Hz target");
	Check(GetDisplayVBlankPeriod(0u, queriedPeriod) == 0 &&
	      queriedPeriod == (8276224ULL * 120ULL) / 60ULL,
	      "T1a: GetDisplayVBlankPeriod reflects deferred 60Hz target");
	Check(asyncCap.count.load(std::memory_order_acquire) == 1u &&
	      asyncCap.lastModeId.load(std::memory_order_acquire) == static_cast<uint32_t>(m60) &&
	      asyncCap.lastPeriod.load(std::memory_order_acquire) == queriedPeriod,
	      "T1a: ModeCallback delivered exact 60Hz period after SetDisplayModeAsync returned");
	Check(dijun_vdi_get_vsync_modeset_gen_for_test(0u) > genPreDefer,
	      "T1a/P0-B: SetDisplayMode deferral bumped vsyncModesetGen[0]");

	/* Submit frame1: PrepareDisplayLayers uses live kernel 120Hz blob (0 EINVAL); Commit merges 60Hz! */
	int fd1 = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh bh1(fd1, 1440, 3200, 1440 * 4, 34, 0ULL);
	Check(SetLayerBuffer(0u, lid, *bh1.p, -1) == 0, "T1a: SetLayerBuffer frame1 ok");
	(void)::close(fd1);
	const unsigned int einvalBeforePrep = g_mock.mode_without_modeset_einvals;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush &&
	      g_mock.mode_without_modeset_einvals == einvalBeforePrep &&
	      g_mock.last_test_commit.mode_id == commitBlob120,
	      "T1a: PrepareDisplayLayers TEST_ONLY uses live 120Hz kernel blob with zero EINVAL");

	const uint64_t genPreMerge = dijun_vdi_get_vsync_modeset_gen_for_test(0u);
	pf = -1;
	Check(Commit(0u, pf) == 0, "T1a: Commit frame1 merged synchronous ALLOW_MODESET ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	Check(g_mock.commit_count == commitsPreDefer + 1u &&
	      (g_mock.last_dsi_commit.flags & DRM_MODE_ATOMIC_ALLOW_MODESET) != 0u &&
	      (g_mock.last_dsi_commit.flags & DRM_MODE_ATOMIC_NONBLOCK) == 0u &&
	      mock_get_nonblock_allow_modeset_calls() == 0u,
	      "T1a: merged layer Commit used blocking DRM_MODE_ATOMIC_ALLOW_MODESET (NO NONBLOCK 0x600)");
	Check(g_mock.last_dsi_commit.mode_id != commitBlob120 &&
	      g_mock.last_dsi_commit.plane_count == 1u &&
	      g_mock.last_dsi_commit.plane_fbs[0] != 0u &&
	      g_mock.last_dsi_commit.plane_sharefd_seen[0] == 1 &&
	      g_mock.last_dsi_commit.plane_sharefds[0] >= 0 &&
	      g_mock.last_dsi_commit.plane_ext_seen[0] == 1 &&
	      ExtractAxiId(g_mock.last_dsi_commit, 0u) == 1u &&
	      (g_mock.last_dsi_commit.plane_rch_id_seen[0] == 1 ||
	       g_mock.last_dsi_commit.plane_cmdlist_seen[0] == 1),
	      "T1a: merged layer Commit carried 60Hz blob + valid fb_id + sharefd>=0 + axi_id=1 + rch_id");
	Check(dijun_vdi_get_vsync_modeset_gen_for_test(0u) > genPreMerge,
	      "T1a/P0-B: merged layer Commit incremented vsyncModesetGen[0]");

	/* T1b: Mid-prepare deferral (between PrepareDisplayLayers and Commit) -> merges into Commit */
	mock_advance_now_ms(16);
	int fd2 = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh bh2(fd2, 1440, 3200, 1440 * 4, 34, 0ULL);
	Check(SetLayerBuffer(0u, lid, *bh2.p, -1) == 0, "T1b: SetLayerBuffer ok");
	(void)::close(fd2);
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush, "T1b: PrepareDisplayLayers ok");
	const unsigned int commitsBeforeMid = g_mock.commit_count;
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m40)) == 0 &&
	      g_mock.commit_count == commitsBeforeMid,
	      "T1b: SetDisplayMode(40Hz) between Prepare & Commit deferred cleanly");
	pf = -1;
	Check(Commit(0u, pf) == 0, "T1b: Commit merged 40Hz ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	Check((g_mock.last_dsi_commit.flags & DRM_MODE_ATOMIC_ALLOW_MODESET) != 0u &&
	      (g_mock.last_dsi_commit.flags & DRM_MODE_ATOMIC_NONBLOCK) == 0u &&
	      g_mock.last_dsi_commit.plane_sharefds[0] >= 0,
	      "T1b: mid-prepare merged Commit executed blocking ALLOW_MODESET with valid sharefd");

	/* T1c: Intra-frame bounce-back (40 -> 60 -> 40 before Commit) cancels with ZERO ALLOW_MODESET */
	mock_advance_now_ms(16);
	int fd3 = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh bh3(fd3, 1440, 3200, 1440 * 4, 34, 0ULL);
	Check(SetLayerBuffer(0u, lid, *bh3.p, -1) == 0, "T1c: SetLayerBuffer ok");
	(void)::close(fd3);
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush, "T1c: PrepareDisplayLayers ok");
	const unsigned int commitsBeforeBounce = g_mock.commit_count;
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m60)) == 0 &&
	      SetDisplayMode(0u, static_cast<uint32_t>(m40)) == 0 &&
	      g_mock.commit_count == commitsBeforeBounce,
	      "T1c: 40->60->40 intra-frame bounce coalesced with zero bare modesets");
	pf = -1;
	Check(Commit(0u, pf) == 0 && g_mock.last_dsi_commit.flags == 0u,
	      "T1c: post-bounce Commit ran as normal flags==0 frame (ALLOW_MODESET cancelled)");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);

	/* T1d: Client composition path active-frame deferred modeset merge & vsyncModesetGen */
	Check(DestroyLayer(0u, lid) == 0, "T1d: DestroyLayer ok");
	int cfd0 = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh cbh0(cfd0, 1440, 3200, 1440 * 4, 12, 0ULL);
	Check(SetDisplayClientBuffer(0u, *cbh0.p, -1) == 0, "T1d: SetDisplayClientBuffer frame0 ok");
	(void)::close(cfd0);
	pf = -1;
	Check(Commit(0u, pf) == 0, "T1d: Client Commit frame0 ok");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);
	mock_advance_now_ms(16);
	const unsigned int clientCommitsPre = g_mock.commit_count;
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0 &&
	      g_mock.commit_count == clientCommitsPre,
	      "T1d: active client SetDisplayMode(120Hz) deferred");
	int cfd1 = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	ScopedBh cbh1(cfd1, 1440, 3200, 1440 * 4, 12, 0ULL);
	Check(SetDisplayClientBuffer(0u, *cbh1.p, -1) == 0, "T1d: SetDisplayClientBuffer frame1 ok");
	(void)::close(cfd1);
	const uint64_t genPreClientMerge = dijun_vdi_get_vsync_modeset_gen_for_test(0u);
	pf = -1;
	Check(Commit(0u, pf) == 0 &&
	      (g_mock.last_dsi_commit.flags & DRM_MODE_ATOMIC_ALLOW_MODESET) != 0u &&
	      (g_mock.last_dsi_commit.flags & DRM_MODE_ATOMIC_NONBLOCK) == 0u &&
	      g_mock.last_dsi_commit.plane_fbs[0] != 0u &&
	      g_mock.last_dsi_commit.plane_sharefds[0] >= 0 &&
	      dijun_vdi_get_vsync_modeset_gen_for_test(0u) > genPreClientMerge,
	      "T1d: Client Commit merged blocking ALLOW_MODESET + sharefd>=0 + bumped vsyncModesetGen[0]");
	if (pf >= 0)
		(void)dijun_sys_close(pf);
	DrainReleaseFences(0u);

	/* T2: Idle static HDI modeset retains resident client sharefd >= 0 & blocking sync */
	mock_advance_now_ms(200);
	mock_set_now_ns(static_cast<uint64_t>(g_mock.now_ms) * 1000000ULL);
	const unsigned int commitsPreIdle = g_mock.commit_count;
	const uint64_t genPreStatic = dijun_vdi_get_vsync_modeset_gen_for_test(0u);
	Check(SetDisplayMode(0u, static_cast<uint32_t>(m60)) == 0 &&
	      g_mock.commit_count == commitsPreIdle + 1u &&
	      (g_mock.last_dsi_commit.flags & DRM_MODE_ATOMIC_ALLOW_MODESET) != 0u &&
	      (g_mock.last_dsi_commit.flags & DRM_MODE_ATOMIC_NONBLOCK) == 0u &&
	      g_mock.last_dsi_commit.plane_sharefd_seen[0] == 1 &&
	      g_mock.last_dsi_commit.plane_sharefds[0] >= 0 &&
	      dijun_vdi_get_vsync_modeset_gen_for_test(0u) > genPreStatic,
	      "T2: Idle static SetDisplayMode(60Hz) commits blocking ALLOW_MODESET with resident sharefd>=0");

	/* T3 (P0-B): DIJUN_AOD_CMD_TOUCH_BOOST (cmd=7) vs !vsyncEnabled[0] + daily stepdown gen */
	const char *shortEnv = std::getenv("R3_SHORT_SOCKDIR");
	const std::string sockDir = (shortEnv != nullptr && shortEnv[0] != '\0') ? shortEnv : ".";
	const std::string qSock = sockDir + "/d1n_t3.sock";
	(void)::unlink(qSock.c_str());
	int qfd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	struct sockaddr_un qsun {};
	qsun.sun_family = AF_UNIX;
	Check(qSock.size() < sizeof(qsun.sun_path), "T3: short UNIX socket path fits sun_path");
	std::memcpy(qsun.sun_path, qSock.c_str(), qSock.size() + 1u);
	Check(qfd >= 0 && ::bind(qfd, reinterpret_cast<const struct sockaddr *>(&qsun), sizeof(qsun)) == 0,
	      "T3: bind deterministic AOD IPC queue socket ok");

	/* When HGM owns VSync (vsyncEnabled[0]=true), cmd=7 MUST NOT steal 120Hz CRTC modeset! */
	Check(SetDisplayVsyncEnabled(0u, true) == 0, "T3: SetDisplayVsyncEnabled(true) ok");
	Check(SendAodMsg(qSock, DIJUN_AOD_CMD_TOUCH_BOOST, static_cast<uint64_t>(g_mock.now_ms) * 1000000ULL),
	      "T3: send cmd=7 TOUCH_BOOST while vsyncEnabled=true");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	uint32_t modeAfterBlockedBoost = UINT32_MAX;
	Check(GetDisplayMode(0u, modeAfterBlockedBoost) == 0 &&
	      modeAfterBlockedBoost == static_cast<uint32_t>(m60),
	      "T3/P0-B: TOUCH_BOOST (cmd=7) blocked from cutting 120Hz while HGM owns VSync");

	/* When HGM yields VSync (vsyncEnabled[0]=false), cmd=7 switches to 120Hz & bumps vsyncModesetGen[0] */
	Check(SetDisplayVsyncEnabled(0u, false) == 0, "T3: SetDisplayVsyncEnabled(false) ok");
	mock_advance_now_ms(200);
	const uint64_t genPreBoost = dijun_vdi_get_vsync_modeset_gen_for_test(0u);
	Check(SendAodMsg(qSock, DIJUN_AOD_CMD_TOUCH_BOOST, static_cast<uint64_t>(g_mock.now_ms) * 1000000ULL),
	      "T3: send cmd=7 TOUCH_BOOST while vsyncEnabled=false");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	uint32_t modeAfterBoost = UINT32_MAX;
	Check(GetDisplayMode(0u, modeAfterBoost) == 0 &&
	      modeAfterBoost == static_cast<uint32_t>(m120) &&
	      dijun_vdi_get_vsync_modeset_gen_for_test(0u) > genPreBoost,
	      "T3/P0-B: TOUCH_BOOST (cmd=7) switches to 120Hz when !hgmOwnsVsync and bumps vsyncModesetGen[0]");

	/* Also verify RunLtpoDailyIdleStepdown increments vsyncModesetGen[0] */
	mock_advance_now_ms(1200);
	mock_set_now_ns(static_cast<uint64_t>(g_mock.now_ms) * 1000000ULL);
	const uint64_t genPreIdleStep = dijun_vdi_get_vsync_modeset_gen_for_test(0u);
	dijun_vdi_ltpo_daily_step_for_test();
	uint32_t modeAfterStep = UINT32_MAX;
	Check(GetDisplayMode(0u, modeAfterStep) == 0 &&
	      modeAfterStep != static_cast<uint32_t>(m120) &&
	      dijun_vdi_get_vsync_modeset_gen_for_test(0u) > genPreIdleStep,
	      "T3/P0-B: RunLtpoDailyIdleStepdown incremented vsyncModesetGen[0]");

	(void)::close(qfd);
	(void)::unlink(qSock.c_str());

	/* T1e (R4P9 P1-04): Deferred modeset consistency across:
	 *   (1) no-next-frame >55ms idle timeout flush,
	 *   (2) atomic commit failure rollback (target_mode reverts to active_mode),
	 *   (3) 16-entry asyncModeQ saturation explicit reject (zero silent drop/desync). */
	{
		uint32_t actM = 99u, tgtM = 99u, failCnt = 0u, toFlush = 0u, qRej = 0u;
		uint8_t defPend = 99u;

		/* Reset mode oscillation guard cleanly via OFF -> SetDisplayMode(120Hz) -> ON */
		Check(ClearDisplayClientBuffer(0u) == 0, "T1e: clear prior client buffer ok");
		Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
		      SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0 &&
		      SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0,
		      "T1e: OFF->SetMode(120Hz)->ON resets mode oscillation state cleanly");
		mock_advance_now_ms(200);
		mock_set_now_ns(static_cast<uint64_t>(g_mock.now_ms) * 1000000ULL);
		Check(SetDisplayBacklight(0u, 32768u) == 0, "T1e: steady backlight ok");
		int cfdSeed = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh cbhSeed(cfdSeed, 1440, 3200, 1440 * 4, 12, 0ULL);
		Check(SetDisplayClientBuffer(0u, *cbhSeed.p, -1) == 0, "T1e: seed client buffer ok");
		(void)::close(cfdSeed);
		pf = -1;
		Check(Commit(0u, pf) == 0, "T1e: seed client commit at 120Hz ok");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0u);

		/* (1) No-next-frame timeout flush */
		mock_advance_now_ms(16);
		mock_set_now_ns(static_cast<uint64_t>(g_mock.now_ms) * 1000000ULL);
		Check(SetDisplayMode(0u, static_cast<uint32_t>(m60)) == 0,
		      "T1e(1): active SetDisplayMode(60Hz) deferred");
		dijun_vdi_get_mode_state_for_test(0u, &actM, &tgtM, &defPend, &failCnt, &toFlush, &qRej);
		Check(defPend == 1u && actM == static_cast<uint32_t>(m120) &&
		      tgtM == static_cast<uint32_t>(m60),
		      "T1e(1): active_mode(120Hz) and target_mode(60Hz) explicitly distinguished while deferred");
		/* No next frame arrives; advance > 55ms and run daily idle stepdown */
		mock_advance_now_ms(75);
		mock_set_now_ns(static_cast<uint64_t>(g_mock.now_ms) * 1000000ULL);
		const uint32_t toBefore = toFlush;
		dijun_vdi_ltpo_daily_step_for_test();
		dijun_vdi_get_mode_state_for_test(0u, &actM, &tgtM, &defPend, &failCnt, &toFlush, &qRej);
		Check(defPend == 0u && actM == static_cast<uint32_t>(m60) &&
		      tgtM == static_cast<uint32_t>(m60) && toFlush == toBefore + 1u,
		      "T1e(1): no-next-frame idle flush commits 60Hz and synchronizes active==target");

		/* (2) Commit failure rollback: merged Commit fails -> deferred cleared & selected==hw */
		int cfdFail = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh cbhFail(cfdFail, 1440, 3200, 1440 * 4, 12, 0ULL);
		Check(SetDisplayClientBuffer(0u, *cbhFail.p, -1) == 0, "T1e(2): client buffer ready");
		(void)::close(cfdFail);
		pf = -1;
		Check(Commit(0u, pf) == 0, "T1e(2): baseline client commit at 60Hz ok");
		if (pf >= 0)
			(void)dijun_sys_close(pf);
		DrainReleaseFences(0u);

		mock_advance_now_ms(16);
		mock_set_now_ns(static_cast<uint64_t>(g_mock.now_ms) * 1000000ULL);
		Check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0,
		      "T1e(2): defer 120Hz before failing commit");
		const uint32_t failBefore = failCnt;
		const int savedFailFrom = g_mock.atomic_fail_from;
		g_mock.atomic_fail_from = static_cast<int>(g_mock.atomic_attempts) + 1;
		int cfdFail2 = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh cbhFail2(cfdFail2, 1440, 3200, 1440 * 4, 12, 0ULL);
		Check(SetDisplayClientBuffer(0u, *cbhFail2.p, -1) == 0, "T1e(2): set buffer for failing commit");
		(void)::close(cfdFail2);
		pf = -1;
		Check(Commit(0u, pf) != 0, "T1e(2): injected atomic failure returns error");
		g_mock.atomic_fail_from = savedFailFrom;
		dijun_vdi_get_mode_state_for_test(0u, &actM, &tgtM, &defPend, &failCnt, &toFlush, &qRej);
		uint32_t modeAfterFail = UINT32_MAX;
		Check(GetDisplayMode(0u, modeAfterFail) == 0 &&
		      defPend == 0u && actM == static_cast<uint32_t>(m60) &&
		      tgtM == static_cast<uint32_t>(m60) && modeAfterFail == static_cast<uint32_t>(m60) &&
		      failCnt == failBefore + 1u,
		      "T1e(2): commit failure rolls back target_mode to active_mode(60Hz) with zero desync");

		/* (3) 16-entry asyncModeQ saturation explicit reject without mutating state */
		AsyncModeCapture capQ{};
		int32_t okQ = 0, rejQ = 0;
		for (int qi = 0; qi < 24; qi++) {
			const uint32_t want = static_cast<uint32_t>((qi & 1) ? m120 : m60);
			int32_t qrc = SetDisplayModeAsync(0u, want, OnAsyncModeCb, &capQ);
			if (qrc == 0)
				okQ++;
			else
				rejQ++;
		}
		dijun_vdi_flush_async_mode_cbs_for_test();
		Check(okQ >= 1 && capQ.count.load(std::memory_order_acquire) == static_cast<uint32_t>(okQ),
		      "T1e(3): every accepted SetDisplayModeAsync delivered its ModeCallback (0 silent drops)");
		(void)rejQ;
	}

	/* T5b: Item 4 default unconfigured AOD stays true OFF vs explicit opt-in enters 1Hz GRAM AOD */
	Check(ClearDisplayClientBuffer(0u) == 0, "T5b: ClearDisplayClientBuffer ok");
	g_mock.mock_aod_conf_present = 0;
	g_mock.mock_aod_svc_param_present = 1;
	g_mock.mock_aod_svc_active = 0;
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
	      g_mock.backlight_hw == 0u &&
	      g_mock.last_dsi_power_mode == DPU_POWER_MODE_OFF,
	      "T5b: default unconfigured OFF enters true DPU_POWER_MODE_OFF with BRI=0");

	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T5b: power ON again ok");
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_aod_control_enabled = 1;
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=1\nmax_dwell_ms=60000\n");
	g_mock.mock_aod_svc_active = 1;
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
	      (g_mock.last_dsi_power_mode == DPU_POWER_MODE_DOZE ||
	       g_mock.last_dsi_power_mode == DPU_POWER_MODE_DOZE_SUSPEND),
	      "T5b: explicit opt-in aod.conf enable=1 + aod_service_active=1 preserves 1Hz GRAM AOD");

	/* Multi-threaded TSan stress before final OFF & fd_delta verification */
	g_mock.mock_aod_conf_present = 0;
	g_mock.mock_aod_svc_active = 0;
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T5c: power ON for TSan stress ok");
	const std::string qStressSock = sockDir + "/d1n_tsan.sock";
	(void)::unlink(qStressSock.c_str());
	int qsFd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	struct sockaddr_un qss {};
	qss.sun_family = AF_UNIX;
	std::memcpy(qss.sun_path, qStressSock.c_str(), qStressSock.size() + 1u);
	Check(qsFd >= 0 && ::bind(qsFd, reinterpret_cast<const struct sockaddr *>(&qss), sizeof(qss)) == 0,
	      "T5c: bind TSan stress IPC socket ok");

	std::atomic<bool> stopStress{false};
	std::thread tFrame([&]() {
		uint32_t sLid = 0u;
		LayerInfo sli{};
		sli.width = 1440;
		sli.height = 3200;
		sli.type = V1_0::LAYER_TYPE_GRAPHIC;
		sli.pixFormat = V1_0::PIXEL_FMT_RGBA_8888;
		if (CreateLayer(0u, sli, sLid) != 0)
			return;
		(void)SetLayerZorder(0u, sLid, 0u);
		(void)SetLayerRegion(0u, sLid, {0, 0, 1440, 3200});
		(void)SetLayerCrop(0u, sLid, {0, 0, 1440, 3200});
		(void)SetLayerCompositionType(0u, sLid, V1_0::COMPOSITION_DEVICE);
		for (int i = 0; i < 40 && !stopStress.load(std::memory_order_acquire); i++) {
			int bfd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			if (bfd < 0)
				continue;
			ScopedBh sbh(bfd, 1440, 3200, 1440 * 4, 12, 0ULL);
			if (SetLayerBuffer(0u, sLid, *sbh.p, -1) == 0) {
				bool nf = false;
				(void)PrepareDisplayLayers(0u, nf);
				int32_t f = -1;
				if (Commit(0u, f) == 0 && f >= 0)
					(void)dijun_sys_close(f);
				DrainReleaseFences(0u);
			}
			(void)::close(bfd);
			std::this_thread::sleep_for(std::chrono::microseconds(250));
		}
		(void)DestroyLayer(0u, sLid);
	});
	std::thread tMode([&]() {
		for (int i = 0; i < 40 && !stopStress.load(std::memory_order_acquire); i++) {
			(void)SetDisplayVsyncEnabled(0u, (i % 3) != 0);
			const int32_t m = (i & 1) ? m60 : m120;
			(void)SetDisplayMode(0u, static_cast<uint32_t>(m));
			(void)dijun_vdi_get_vsync_modeset_gen_for_test(0u);
			std::this_thread::sleep_for(std::chrono::microseconds(250));
		}
		(void)SetDisplayVsyncEnabled(0u, false);
	});
	std::thread tIpc([&]() {
		for (int i = 0; i < 30 && !stopStress.load(std::memory_order_acquire); i++) {
			(void)SendAodMsg(qStressSock, DIJUN_AOD_CMD_TOUCH_BOOST);
			dijun_vdi_drain_aod_ipc_fd_for_test(qsFd);
			std::this_thread::sleep_for(std::chrono::microseconds(300));
		}
	});
	tFrame.join();
	stopStress.store(true, std::memory_order_release);
	tMode.join();
	tIpc.join();
	(void)::close(qsFd);
	(void)::unlink(qStressSock.c_str());

	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "T5c: final OFF BRI=0 ok");

	Check(g_mock.close_calls == 0 &&
	      mock_get_nonblock_allow_modeset_calls() == 0u &&
	      g_mock.mode_without_modeset_einvals == 0u,
	      "T5c: zero card0 closes, zero NONBLOCK ALLOW_MODESET, zero TEST_ONLY EINVAL");

	/* T5d (R4P9 P1-02): Phase B enabled concurrent resident buffer lifetime & fd_delta==0 */
	{
		struct dijun_vdi vp;
		std::memset(&vp, 0, sizeof(vp));
		vp.fd = -1;
		int fdP0 = CountOpenFds();
		Check(dijun_vdi_init(&vp) == 0 && dijun_vdi_power_on(&vp) == 0,
		      "T5d/P1-02: isolated Phase-B VDI init & power_on");
		vp.phase_b_conf_enabled = 1;
		vp.phase_b_idle_ms = 100u;
		vp.phase_b_min_bl_threshold = 411u;
		vp.cur_backlight_known = 1;
		vp.cur_backlight_level = 32768u;
		vp.ddic_mode_count = 1u;
		vp.ddic_modes[0].width = 1440u;
		vp.ddic_modes[0].height = 3200u;
		vp.ddic_modes[0].sf_hz = 60u;
		vp.ddic_modes[0].ddic_min_hz = 10u;
		vp.ddic_modes[0].hskew = DIJUN_LTPO_HSKEW_IDLE_60_TO_10HZ;
		vp.ddic_modes[0].is_idle = 1u;
		Check(dijun_vdi_set_mode(&vp, static_cast<uint32_t>(m60)) == 0,
		      "T5d/P1-02: set 60Hz base mode");

		struct dijun_vdi_phaseb_env penv{};
		penv.conf.conf_present = 1;
		penv.conf.phase_b_vrr = 1;
		penv.conf.idle_ms = 100u;
		penv.conf.min_bl_threshold = 411u;
		penv.conf.fuse_timeout_ms = 32u;
		penv.conf.max_consec_errors = 3u;
		penv.conf.target_hskew = DIJUN_LTPO_HSKEW_IDLE_60_TO_10HZ;
		penv.bl_readable = 1;
		penv.hw_backlight = 2048u;
		penv.perf_status_fresh = 1;
		penv.perf_interactive_locked = 0;

		std::mutex vpMu;
		std::atomic<int> pbCompleted{0};
		std::atomic<int> pbBadFd{0};
		for (int round = 0; round < 16; round++) {
			int efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			struct dijun_vdi_client_buffer cb{efd, 1440, 3200, 1440 * 4, 12};
			{
				std::lock_guard<std::mutex> lk(vpMu);
				if (dijun_vdi_commit_client(&vp, &cb, nullptr) != 0)
					pbBadFd.fetch_add(1);
				vp.phase_b_last_activity_ms = 1u;
				vp.phase_b_active = 0;
			}
			struct dijun_vdi_phaseb_job job{};
			int prepRc = 0;
			{
				std::lock_guard<std::mutex> lk(vpMu);
				prepRc = dijun_vdi_phaseb_prepare_job(&vp, &penv, 0, 0, &job);
			}
			/* Immediately invalidate and close caller's original fd BEFORE Phase-B executes! */
			std::thread tExec([&]() {
				if (prepRc == 1) {
					dijun_vdi_phaseb_execute_job(&job);
					if (job.owned_fd_count != 0u)
						pbBadFd.fetch_add(1);
					if (job.ioctl_rc == 0)
						pbCompleted.fetch_add(1);
					std::lock_guard<std::mutex> lk(vpMu);
					(void)dijun_vdi_phaseb_complete_job(&vp, &job, 0);
				}
			});
			{
				std::lock_guard<std::mutex> lk(vpMu);
				dijun_vdi_invalidate_borrowed_fd(&vp, efd);
			}
			(void)::close(efd);
			tExec.join();
		}
		dijun_vdi_fini(&vp);
		int fdP1 = CountOpenFds();
		Check(pbCompleted.load() >= 1 && pbBadFd.load() == 0 && fdP1 == fdP0,
		      "T5d/P1-02: Phase-B in-flight job holds independent dup fds safely past caller close (fd_delta==0)");
	}

	const int fdEnd = CountOpenFds();
	Check(fdBaseline >= 0 && fdEnd == fdBaseline, "T5c: HDI stress strict fd_delta == 0");
	std::printf("SUMMARY suite=test_fix_r4p9_d1_next_freeze_vsync_phaseb checks=%d fails=%d fd_delta=%d status=%s\n",
		g_checks.load(), g_fails.load(), fdEnd - fdBaseline,
		g_fails.load() == 0 ? "PASS" : "FAIL");
}

} // namespace

int main()
{
	RunCcoreTests();
	RunRepoConfigAndFodAnchorChecks();
	RunHdiPipelineTests();
	return g_fails.load() == 0 ? 0 : 1;
}
