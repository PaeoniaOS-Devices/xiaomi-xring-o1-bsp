/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Module #09 WS-A Host Unit Test Suite (Normal + ASan/UBSan/LSan + TSan):
 *   T1: dijun_aod_ipc_msg wire ABI compatibility (32 B & exact field offsets)
 *   T2: disp_param base-10 decimal contract (zero 0x), error logging, DOZE "3 1/2"
 *       backup guard, HBM "1 1/0", lux "10 <lux>", flat_mode "6 1/0", and
 *       unconditional suppression of invalid OS4 ioctl 27 / 34
 *   T3: OLED burn-in protection: DOZE/DOZE_SUSPEND -> OFF post-commit BRI=0 and
 *       doze_brightness==0 readback verification + residual retry + ALERT logging
 *   T4: PostPQ triple bug fix (F-06): gamut multi-frame persistence, M_transform * M_gamut
 *       column-vector Q12 two's-complement composition, single-stage anti-squaring,
 *       postpq-off zero DRM blob leak & double-destroy immunity, NaN/Inf rejection
 *   T5: External DP-1 (is_external==1) & WB0 isolation
 *   T6: LTPO W49G ltpo_modes.conf truth, 7 tiers {120,60,40,30,24,10,1}Hz (no 90Hz),
 *       DBV=410 vs 411 boundary & DP/WB downshift inhibit
 *   T7: Split-screen / floating window odd, <16px tiny, 4.03x non-integer scaling
 *       crop fallback & active_rch_mask cleanup on TEST_ONLY reject
 *   T8: BindAodIpcSocketOne gid=1003 + mode 0660 DAC, symlink/file/traversal rejection,
 *       and concurrent TSan IPC + power/PostPQ stress
 *   T9: #04 WB1 C10 retention check & zero card0 close / zero FD leak
 */
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fstream>
#include <limits>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" {
void dijun_vdi_set_max_hw_planes_override_for_test(int val);
int dijun_vdi_rebind_aod_ipc_for_test(const char *sockPath, const char *touchPath);
void dijun_vdi_ltpo_phaseb_tick_for_test(void);
void dijun_vdi_ltpo_daily_step_for_test(void);
void dijun_vdi_get_aod_stats_for_test(uint32_t *outOprPpm, uint32_t *outFlushes, uint32_t *outGramMode);
int32_t dijun_vdi_entry_set_color_transform(uint32_t devId, const float *matrix, uint32_t count);
int dijun_vdi_get_virt_wb_cmdlist_pool_for_test(void);
uint32_t dijun_vdi_get_wb_plane_count_for_test(void);
}

#ifdef MOD09_WRAP_CHOWN
static std::atomic<int> g_wrap_chown_calls{0};
static std::atomic<int64_t> g_wrap_chown_last_uid{-99};
static std::atomic<int64_t> g_wrap_chown_last_gid{-99};
extern "C" int __real_chown(const char *path, uid_t owner, gid_t group);
extern "C" int __wrap_chown(const char *path, uid_t owner, gid_t group)
{
	(void)path;
	g_wrap_chown_calls.fetch_add(1, std::memory_order_relaxed);
	g_wrap_chown_last_uid.store(
		owner == static_cast<uid_t>(-1) ? -1LL : static_cast<int64_t>(owner),
		std::memory_order_relaxed);
	g_wrap_chown_last_gid.store(static_cast<int64_t>(group), std::memory_order_relaxed);
	return 0;
}
#endif

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void check(bool cond, const char *what)
{
	g_checks.fetch_add(1, std::memory_order_relaxed);
	if (cond) {
		std::printf("PASS %s\n", what);
	} else {
		g_fails.fetch_add(1, std::memory_order_relaxed);
		std::fprintf(stderr, "FAIL %s\n", what);
	}
}

int CountOpenFds()
{
	DIR *dir = opendir("/proc/self/fd");
	if (dir == nullptr)
		return -1;
	const int dfd = dirfd(dir);
	int count = 0;
	while (struct dirent *de = readdir(dir)) {
		if (de->d_name[0] == '.')
			continue;
		if (std::atoi(de->d_name) == dfd)
			continue;
		count++;
	}
	closedir(dir);
	return count;
}

void OnHotplug(uint32_t devId, bool connected, void *data)
{
	(void)devId;
	(void)connected;
	(void)data;
}

void DrainReleaseFences(uint32_t devId)
{
	std::vector<uint32_t> ls;
	std::vector<int32_t> fs;
	if (GetDisplayReleaseFence(devId, ls, fs) == 0) {
		for (int32_t f : fs) {
			if (f >= 0)
				(void)dijun_sys_close(f);
		}
	}
}

int MakeDummyDmabufFd()
{
	int fds[2] = {-1, -1};
	if (::pipe(fds) != 0)
		return -1;
	(void)::close(fds[1]);
	return fds[0];
}

struct ScopedBh {
	BufferHandle *p = nullptr;
	ScopedBh(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt, uint64_t mod = 0ULL)
	{
		const size_t bytes = sizeof(BufferHandle) + 4u * sizeof(int32_t);
		p = static_cast<BufferHandle *>(std::calloc(1, bytes));
		p->fd = fd;
		p->width = w;
		p->height = h;
		p->stride = stride;
		p->size = stride * h;
		p->format = fmt;
		p->reserveFds = 0u;
		if (mod != 0ULL) {
			p->reserveInts = 3u;
			p->reserve[0] = static_cast<int32_t>(DIJUN_BH_RESERVE_MOD_MAGIC);
			p->reserve[1] = static_cast<int32_t>(static_cast<uint32_t>(mod & 0xFFFFFFFFULL));
			p->reserve[2] = static_cast<int32_t>(static_cast<uint32_t>((mod >> 32u) & 0xFFFFFFFFULL));
		}
	}
	~ScopedBh()
	{
		if (p != nullptr) {
			if (p->fd >= 0)
				(void)::close(p->fd);
			std::free(p);
		}
	}
};

void AssertNoHexDispParam(const char *s, const char *label)
{
	const bool noHex = (std::strstr(s, "0x") == nullptr && std::strstr(s, "0X") == nullptr);
	check(noHex, label);
}

void ReleaseWakeGate()
{
	mock_set_now_ms(dijun_sys_now_ms() + 150);
	dijun_vdi_ltpo_phaseb_tick_for_test();
}

bool SendAodIpc(const char *sockPath, const struct dijun_aod_ipc_msg &msg)
{
	int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return false;
	struct sockaddr_un addr;
	std::memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sockPath);
	const ssize_t n = ::sendto(fd, &msg, sizeof(msg), 0,
		reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr));
	(void)::close(fd);
	return n == static_cast<ssize_t>(sizeof(msg));
}

void TestT1AodIpcAbi()
{
	check(sizeof(struct dijun_aod_ipc_msg) == 32u, "T1: sizeof(dijun_aod_ipc_msg) == 32");
	check(offsetof(struct dijun_aod_ipc_msg, magic) == 0u &&
	      offsetof(struct dijun_aod_ipc_msg, version) == 4u &&
	      offsetof(struct dijun_aod_ipc_msg, cmd) == 6u &&
	      offsetof(struct dijun_aod_ipc_msg, ambient_lux) == 8u &&
	      offsetof(struct dijun_aod_ipc_msg, prox_near) == 12u &&
	      offsetof(struct dijun_aod_ipc_msg, force_off) == 13u &&
	      offsetof(struct dijun_aod_ipc_msg, battery_pct) == 14u &&
	      offsetof(struct dijun_aod_ipc_msg, charging) == 15u &&
	      offsetof(struct dijun_aod_ipc_msg, dwell_ms) == 16u &&
	      offsetof(struct dijun_aod_ipc_msg, shift_step) == 20u &&
	      offsetof(struct dijun_aod_ipc_msg, timestamp_ns) == 24u,
	      "T1: dijun_aod_ipc_msg field offsets 100% ABI compatible");
	check(DIJUN_AOD_IPC_GRAPHICS_GID == 1003u && DIJUN_AOD_IPC_SOCK_MODE == 0660u,
	      "T1: AOD IPC DAC constants gid=1003 mode=0660");
	check(DIJUN_BL_MANUAL_MAX == 8191u && DIJUN_BL_REMAP_THRESHOLD == 12285u &&
	      DIJUN_BL_AUTO_MAX == 16383u,
	      "T1: OS4 bl.json reference constants aligned");
}

void TestT2DispParamDecimalAndNoIoctl27_34()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 1000u;
	g_mock.now_ms = 1000;

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0, "T2: dijun_vdi_init primary ok");
	check(dijun_vdi_power_on(&v) == 0, "T2: dijun_vdi_power_on primary ok");
	v.wake_bl_gate_armed = 0u;
	v.bootanim_window_closed = 1;

	/* Backlight thermal ceiling <= 16383 even if hw_max > 16383 (symmetric to_hw / from_hw) */
	check(dijun_vdi_backlight_map_to_hw(65535u, 32768u) == DIJUN_BL_AUTO_MAX &&
	      dijun_vdi_backlight_map_from_hw(DIJUN_BL_AUTO_MAX, 32768u) == 65535u,
	      "T2: backlight_map_to_hw & from_hw symmetrically clamp hw_max to 16383");
	check(dijun_vdi_backlight_map_to_hw(57800u, 16383u) == 8191u &&
	      dijun_vdi_backlight_map_to_hw(57801u, 16383u) == 8192u,
	      "T2: normal/HBM boundary 57800->8191, 57801->8192");

	/* HBM decimal disp_param "1 1\n" / "1 0\n" */
	check(dijun_vdi_backlight_set_for_vdi(&v, 57800u) == 0 &&
	      g_mock.mock_mi_disp_param_writes == 0,
	      "T2: normal max DBV=8191 does not trigger HBM disp_param");
	check(dijun_vdi_backlight_set_for_vdi(&v, 57801u) == 0 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "1 1\n") == 0,
	      "T2: DBV=8192 (>8191) emits decimal disp_param '1 1'");
	AssertNoHexDispParam(g_mock.mock_mi_disp_param_last, "T2: HBM on has zero 0x");
	const int wAfterHbmOn = g_mock.mock_mi_disp_param_writes;
	check(dijun_vdi_backlight_set_for_vdi(&v, 65535u) == 0 &&
	      g_mock.mock_mi_disp_param_writes == wAfterHbmOn &&
	      g_mock.backlight_hw == 16383u,
	      "T2: staying in HBM (16383) skips redundant '1 1'");
	check(dijun_vdi_backlight_set_for_vdi(&v, 57800u) == 0 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "1 0\n") == 0,
	      "T2: dropping back to DBV=8191 emits decimal disp_param '1 0'");

	/* sensor_lux decimal disp_param "10 <lux>\n" + dedup + clamp */
	check(dijun_vdi_sync_sensor_lux(&v, 3321u) == 0 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "10 3321\n") == 0,
	      "T2: sync_sensor_lux(3321) emits decimal '10 3321'");
	AssertNoHexDispParam(g_mock.mock_mi_disp_param_last, "T2: lux has zero 0x");
	const int wAfterLux = g_mock.mock_mi_disp_param_writes;
	check(dijun_vdi_sync_sensor_lux(&v, 3321u) == 0 &&
	      g_mock.mock_mi_disp_param_writes == wAfterLux,
	      "T2: identical sensor_lux deduplicated");
	check(dijun_vdi_sync_sensor_lux(&v, 999999u) == 0 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "10 100000\n") == 0,
	      "T2: sensor_lux clamped to 100000");

	/* flat_mode decimal "6 1\n" / "6 0\n" */
	check(dijun_vdi_set_color_gamut(&v, 4 /* SRGB */) == 0 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "6 1\n") == 0,
	      "T2: SetColorGamut(SRGB) emits decimal flat_mode '6 1'");
	check(dijun_vdi_set_color_gamut(&v, 0 /* NATIVE */) == 0 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "6 0\n") == 0,
	      "T2: SetColorGamut(NATIVE) emits decimal flat_mode '6 0'");

	/* fullscreen_aod_status decimal "35 0\n" (replaces buggy "0x23 0\n") */
	dijun_vdi_aod_set_enabled(&v, 1);
	v.aod_pref_doze_bl_mode = DIJUN_DOZE_BL_LBM;
	check(dijun_vdi_set_power_status(&v, 7 /* DOZE */) == 0, "T2: enter DOZE ok");
	check(std::strcmp(g_mock.mock_mi_disp_param_last, "35 0\n") == 0,
	      "T2: DOZE resets fullscreen_aod_status via decimal '35 0' (not 0x23)");
	AssertNoHexDispParam(g_mock.mock_mi_disp_param_last, "T2: AOD reset has zero 0x");

	/* Path 3 backup "3 1\n" / "3 2\n" ONLY in DOZE when Path 2 fails or readback mismatches */
	struct dijun_aod_ipc_msg alsMsg;
	std::memset(&alsMsg, 0, sizeof(alsMsg));
	alsMsg.magic = DIJUN_AOD_IPC_MAGIC;
	alsMsg.version = DIJUN_AOD_IPC_VERSION;
	alsMsg.cmd = DIJUN_AOD_CMD_ALS_PROX;
	alsMsg.ambient_lux = 1500u; /* -> HBM=1 */
	g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_LBM;
	g_mock.mock_panel_uninit_fail_bl_writes = 1; /* Force Path 2 fail in DOZE */
	check(dijun_vdi_aod_apply_ipc(&v, &alsMsg) == 0 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "3 1\n") == 0,
	      "T2: DOZE HBM Path 2 failure triggers decimal '3 1' backup");

	alsMsg.ambient_lux = 200u; /* -> LBM=2 when explicit lbm_force enabled */
	v.aod_explicit_lbm_force = 1u;
	g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_HBM;
	g_mock.mock_panel_uninit_fail_bl_writes = 1;
	check(dijun_vdi_aod_apply_ipc(&v, &alsMsg) == 0 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "3 2\n") == 0,
	      "T2: DOZE LBM Path 2 failure triggers decimal '3 2' backup");
	v.aod_explicit_lbm_force = 0u;

	/* Low aod_max_hw_bl cap (<=150) must NOT bypass cap by escalating to Path 3 '3 1' (HBM 412 DBV) */
	const uint32_t savedAodCap = v.aod_max_hw_bl;
	v.aod_max_hw_bl = 100u;
	alsMsg.ambient_lux = 2000u; /* requests HBM=1, but cap=100<=150 latches LBM(2) */
	g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_NORMAL;
	g_mock.mock_panel_uninit_fail_bl_writes = 0;
	check(dijun_vdi_aod_apply_ipc(&v, &alsMsg) == 0 &&
	      g_mock.backlight_hw == 100u &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "3 1\n") != 0,
	      "T2: aod_max_hw_bl<=150 latches LBM without bypassing cap via disp_param '3 1'");
	v.aod_max_hw_bl = savedAodCap;

	/* MUST NOT send "3 ..." when in DOZE_SUSPEND (or val==0) */
	v.aod_settle_us = 100u;
	check(dijun_vdi_set_power_status(&v, 8 /* DOZE_SUSPEND */) == 0, "T2: enter DOZE_SUSPEND ok");
	alsMsg.ambient_lux = 2500u; /* -> HBM=1 while in DOZE_SUSPEND */
	g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_LBM;
	g_mock.mock_panel_uninit_fail_bl_writes = 1;
	(void)dijun_vdi_aod_apply_ipc(&v, &alsMsg);
	check(std::strcmp(g_mock.mock_mi_disp_param_last, "3 1\n") != 0 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "3 0\n") != 0,
	      "T2: DOZE_SUSPEND never emits disp_param feature 3 (avoids cmd 17)");

	/* Exiting DOZE_SUSPEND -> OFF must never emit "3 0\n" */
	check(dijun_vdi_power_off(&v) == 0, "T2: power_off from DOZE_SUSPEND ok");
	check(std::strcmp(g_mock.mock_mi_disp_param_last, "3 0\n") != 0,
	      "T2: power_off never emits disp_param '3 0'");

	/* Error return checking on missing disp_param node */
	g_mock.mock_mi_disp_param_present = 0;
	g_mock.mock_mi_doze_present = 0;
	const uint32_t errBefore = v.mi_disp_param_err_count;
	check(dijun_vdi_sync_sensor_lux(&v, 4444u) < 0 &&
	      v.mi_disp_param_err_count == errBefore + 1u &&
	      std::strstr(mock_logs(), "mi-disp-param-err") != nullptr,
	      "T2: disp_param write failure checked, counted & logged");

	/* R4P10 P1-09: Unverified mi_disp cmd 27 (PEAK_HDR_MODE) stays default-disabled;
	 * explicit opt-in enforces BRI>0 gate + clean 0 reset on clear_hdr_metadata. */
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_mi_doze_present = 1;
	check(dijun_vdi_power_on(&v) == 0, "T2: re-power ON ok");
	v.wake_bl_gate_armed = 0u;
	check(dijun_vdi_backlight_set_for_vdi(&v, 65535u) == 0, "T2: full HBM backlight ok");
	struct dijun_vdi_hdr_meta_input hdr;
	std::memset(&hdr, 0, sizeof(hdr));
	hdr.eotf = DIJUN_CTA861_EOTF_SMPTE_ST2084;
	hdr.max_lum = 3200.0f;
	hdr.max_cll = 2000.0f;
	hdr.peak_nit = 3200u;
	hdr.dyn_size = 31u;
	hdr.dyn_data[0] = 0x81u;
	hdr.dyn_data[1] = 0x01u;
	hdr.dyn_data[2] = 0x1Bu;
	check(dijun_vdi_set_hdr_metadata(&v, &hdr) == 0, "T2: set_hdr_metadata ok (default disabled)");
	check(g_mock.peak_hdr_ioctl_calls == 0 && v.peak_hdr_hw_enabled == 0,
	      "T2/P1-09: default-disabled state emits ZERO ioctl 27");
	dijun_vdi_set_mi_disp_hdr_feat_optin(&v, 1);
	check(dijun_vdi_set_hdr_metadata(&v, &hdr) == 0, "T2: set_hdr_metadata ok (explicit opt-in)");
	check(g_mock.peak_hdr_ioctl_calls == 1 &&
	      g_mock.peak_hdr_cur_val == 1 &&
	      g_mock.peak_hdr_violation_on_bri0 == 0 &&
	      v.peak_hdr_hw_enabled == 1 &&
	      v.spatial_dap_status_hw_enabled == 0,
	      "T2: opt-in BRI>0 Peak HDR activates ioctl 27=1 with zero BRI=0 violation");
	dijun_vdi_clear_hdr_metadata(&v);
	check(g_mock.peak_hdr_cur_val == 0 && v.peak_hdr_hw_enabled == 0,
	      "T2: clear_hdr_metadata cleanly resets ioctl 27=0");

	dijun_vdi_fini(&v);
}

void TestT3PostCommitPowerOffBacklightGuard()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 2000u;
	g_mock.now_ms = 2000;

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T3: init & power_on ok");
	v.wake_bl_gate_armed = 0u;
	v.bootanim_window_closed = 1;

	/* (a) Clean ON -> OFF preserves zero post-commit panel-off write */
	check(dijun_vdi_backlight_set_for_vdi(&v, 20000u) == 0 && g_mock.backlight_hw > 0u,
	      "T3a: set ON backlight ok");
	check(dijun_vdi_power_off(&v) == 0 &&
	      g_mock.backlight_hw == 0u &&
	      g_mock.mock_mi_doze_mode == 0u &&
	      g_mock.backlight_writes_while_panel_off == 0,
	      "T3a: clean ON->OFF zeroed pre-commit with 0 spurious post-commit writes");

	/* (b) DOZE -> OFF with pre-commit refused + 1st post-commit transient fail -> retry zeroes! */
	check(dijun_vdi_power_on(&v) == 0, "T3b: power_on ok");
	dijun_vdi_aod_set_enabled(&v, 1);
	v.aod_pref_doze_bl_mode = DIJUN_DOZE_BL_LBM;
	check(dijun_vdi_set_power_status(&v, 7 /* DOZE */) == 0, "T3b: enter DOZE ok");
	check(g_mock.backlight_hw == DIJUN_AOD_DOZE_LBM_DBV &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM,
	      "T3b: DOZE latched LBM dbv=35");
	g_mock.mock_panel_uninit_fail_bl_writes = 2; /* 1: pre-commit, 2: first post-commit write */
	check(dijun_vdi_power_off(&v) == 0, "T3b: DOZE->OFF commit ok");
	check(g_mock.backlight_hw == 0u &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL &&
	      v.post_off_bl_retry_count >= 1u &&
	      v.post_off_bl_residual_warn_count == 0u,
	      "T3b: DOZE->OFF post-commit retry cleared residual BRI=35 -> 0");

	/* (c) Idempotent OFF call recovers unexpectedly stuck residual brightness */
	g_mock.backlight_hw = 35u;
	check(dijun_vdi_power_off(&v) == 0 && g_mock.backlight_hw == 0u,
	      "T3c: already-OFF power_off clears stuck residual brightness=35 -> 0");

	/* (d) Persistent write failure exhausts 3 retries and emits ALERT */
	check(dijun_vdi_power_on(&v) == 0, "T3d: power_on ok");
	check(dijun_vdi_set_power_status(&v, 7 /* DOZE */) == 0, "T3d: enter DOZE ok");
	const uint32_t retriesBefore = v.post_off_bl_retry_count;
	const uint32_t warnsBefore = v.post_off_bl_residual_warn_count;
	g_mock.mock_panel_uninit_fail_bl_writes = 16;
	check(dijun_vdi_power_off(&v) == 0, "T3d: power_off still returns 0 without abort");
	check(v.post_off_bl_retry_count == retriesBefore + 3u &&
	      v.post_off_bl_residual_warn_count == warnsBefore + 1u &&
	      std::strstr(mock_logs(), "power-off-post-commit ALERT residual") != nullptr,
	      "T3d: persistent residual brightness retries 3x and logs ALERT");
	g_mock.mock_panel_uninit_fail_bl_writes = 0;
	check(dijun_vdi_power_off(&v) == 0 && g_mock.backlight_hw == 0u,
	      "T3d: recovers to BRI=0 once sysfs writable again");

	/* (e) DOZE_SUSPEND -> FORCE_OFF / DWELL_EXPIRE / POCKET always ends BRI=0 & doze=0 */
	v.aod_settle_us = 100u;
	check(dijun_vdi_enter_hw_aod_gram(&v) == 0 && v.aod_hw_gram_mode == 1u,
	      "T3e: enter 1Hz GRAM DOZE_SUSPEND ok");
	struct dijun_aod_ipc_msg m;
	std::memset(&m, 0, sizeof(m));
	m.magic = DIJUN_AOD_IPC_MAGIC;
	m.version = DIJUN_AOD_IPC_VERSION;
	m.cmd = DIJUN_AOD_CMD_DWELL_EXPIRE;
	g_mock.mock_panel_uninit_fail_bl_writes = 2;
	check(dijun_vdi_aod_apply_ipc(&v, &m) == 0 &&
	      g_mock.backlight_hw == 0u &&
	      g_mock.mock_mi_doze_mode == 0u,
	      "T3e: DWELL_EXPIRE forces post-commit BRI=0 & doze=0 despite 2 initial failures");

	/* (f) dz_bad-only residual (bl==0, doze==LBM) also re-writes brightness=0 for o2s +0x899==1 */
	g_mock.backlight_hw = 0u;
	g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_LBM;
	const int blWritesBeforeDz = g_mock.backlight_writes;
	check(dijun_vdi_power_off(&v) == 0 &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL &&
	      g_mock.backlight_writes > blWritesBeforeDz,
	      "T3f: dz_bad-only residual retries panel0-backlight=0 alongside doze_brightness=0");

	/* (g) Failed power_off & failed DOZE entry in HBM (>5460) restore decimal '1 1' on rollback */
	check(dijun_vdi_power_on(&v) == 0, "T3g: power_on ok");
	v.wake_bl_gate_armed = 0u;
	check(dijun_vdi_backlight_set_for_vdi(&v, 65535u) == 0 &&
	      v.mi_disp_hbm_enabled == 1 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "1 1\n") == 0,
	      "T3g: enter HBM (16383) emits '1 1'");
	g_mock.atomic_fail_from = (int)g_mock.atomic_attempts + 1;
	check(dijun_vdi_power_off(&v) != 0 &&
	      v.mi_disp_hbm_enabled == 1 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "1 1\n") == 0 &&
	      g_mock.backlight_hw == 16383u,
	      "T3g: failed power_off restores HBM DBV & re-emits decimal '1 1'");
	g_mock.atomic_fail_from = (int)g_mock.atomic_attempts + 1;
	check(dijun_vdi_set_power_status(&v, 7 /* DOZE */) != 0 &&
	      v.mi_disp_hbm_enabled == 1 &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "1 1\n") == 0,
	      "T3g: failed DOZE commit restores decimal HBM '1 1'");
	g_mock.atomic_fail_from = 0;

	dijun_vdi_fini(&v);
}

void TestT4PostPqTripleFixAndMath()
{
	/* (a) Direct math verification: column-vector M_total = M_transform * M_gamut (Q12 two's complement) */
	struct dijun_dpu_post_matrix_3x4_cfg t{};
	struct dijun_dpu_post_matrix_3x4_cfg g{};
	struct dijun_dpu_post_matrix_3x4_cfg prod{};
	struct dijun_dpu_post_matrix_3x4_cfg rev{};
	/* Asymmetric non-diagonal warm+tint transform */
	t.matrix[0] = 3891; t.matrix[1] = 205;  t.matrix[2] = 0;
	t.matrix[3] = 0;    t.matrix[4] = 3482; t.matrix[5] = 0;
	t.matrix[6] = -102; t.matrix[7] = 0;    t.matrix[8] = 2867;
	t.offset_tbl[0] = 82; t.offset_tbl[1] = -41; t.offset_tbl[2] = 10;
	/* BT.2020 -> Display-P3 with negative signed Q12 two's-complement coeffs */
	g.matrix[0] = 5018; g.matrix[1] = -922; g.matrix[2] = 0;
	g.matrix[3] = -288; g.matrix[4] = 4384; g.matrix[5] = 0;
	g.matrix[6] = -75;  g.matrix[7] = -393; g.matrix[8] = 4564;
	g.offset_tbl[0] = 16; g.offset_tbl[1] = 0; g.offset_tbl[2] = -16;

	check(dijun_vdi_compose_postpq_matrix(&t, &g, &prod) == 0, "T4a: compose ok");
	check(dijun_vdi_compose_postpq_matrix(&g, &t, &rev) == 0, "T4a: reverse compose ok");
	/* Entry [0,0] = round((3891*5018 + 205*(-288)) / 4096) = round(19465998 / 4096) = 4752 */
	/* Entry [0,1] = round((3891*(-922) + 205*4384) / 4096) = round(-2688782 / 4096) = -656 */
	/* Entry [2,0] = round((-102*5018 + 2867*(-75)) / 4096) = round(-726861 / 4096) = -177 */
	/* Entry [2,2] = round(2867*4564 / 4096) = round(13084988 / 4096) = 3195 */
	check(prod.matrix[0] == 4752 && prod.matrix[1] == -656 &&
	      prod.matrix[6] == -177 && prod.matrix[8] == 3195,
	      "T4a: exact Q12 two's-complement M_transform * M_gamut entries (incl negative coeffs)");
	/* off_total[0] = round(3891*16 / 4096) + 82 = 15 + 82 = 97 */
	/* off_total[2] = round((-102*16 + 2867*(-16)) / 4096) + 10 = -12 + 10 = -2 */
	check(prod.offset_tbl[0] == 97 && prod.offset_tbl[1] == -41 && prod.offset_tbl[2] == -2,
	      "T4a: exact affine offset composition M_transform * off_g + off_t");
	check(prod.matrix[0] != rev.matrix[0] || prod.matrix[1] != rev.matrix[1],
	      "T4a: multiplication order non-commutative (M_t * M_g != M_g * M_t)");
	/* Aliasing safety */
	struct dijun_dpu_post_matrix_3x4_cfg alias = t;
	check(dijun_vdi_compose_postpq_matrix(&alias, &g, &alias) == 0 &&
	      std::memcmp(&alias, &prod, sizeof(prod)) == 0,
	      "T4a: compose handles out == transform aliasing");
	/* Clamping matrix to [-32768, 32767] and offset to [-4096, 4095] (13-bit signed HW reg) */
	struct dijun_dpu_post_matrix_3x4_cfg extreme{};
	extreme.matrix[0] = 999999; extreme.matrix[4] = -999999; extreme.matrix[8] = 4096;
	extreme.offset_tbl[0] = 20000; extreme.offset_tbl[1] = -20000;
	struct dijun_dpu_post_matrix_3x4_cfg clamped{};
	check(dijun_vdi_compose_postpq_matrix(&extreme, nullptr, &clamped) == 0 &&
	      clamped.matrix[0] == 32767 && clamped.matrix[4] == -32768 &&
	      clamped.offset_tbl[0] == 4095 && clamped.offset_tbl[1] == -4096,
	      "T4a: matrix clamped to 16b signed and offset clamped to 13b signed");

	/* (b) Multi-frame persistence, single-stage anti-squaring, zero blob leak & NaN/Inf reject */
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.mock_mi_disp_param_present = 1;
	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T4b: init & power_on ok");
	const int baseLiveBlobs = g_mock.live_blob_count;

	/* Bug 1: gamut must persist across multiple subsequent frame commits */
	check(dijun_vdi_set_color_gamut(&v, 4 /* SRGB */) == 0, "T4b: set SRGB gamut ok");
	check(v.color_transform_en == 1 && v.matrix_blob != 0u && v.color_matrix_blob == 0u,
	      "T4b: SRGB sets color_transform_en=1 and creates ONLY MUL_MATRIX blob");
	check(g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
	      g_mock.last_dsi_commit.color_matrix_enable == 0u,
	      "T4b: Bug 2 fixed - MUL_MATRIX=1 and COLOR_MATRIX=0 (zero double-matrix squaring)");
	check(g_mock.last_matrix_blob_data.matrix[0] == 3378 &&
	      g_mock.last_matrix_blob_data.matrix[1] == 718,
	      "T4b: SRGB->P3 Q12 matrix uploaded");

	bool persistedAll = true;
	for (int f = 0; f < 5; f++) {
		int pfd = MakeDummyDmabufFd();
		struct dijun_vdi_client_buffer cb{pfd, 1440, 3200, 1440 * 4, 12};
		int32_t outFence = -1;
		if (dijun_vdi_commit_client(&v, &cb, &outFence) != 0)
			persistedAll = false;
		if (outFence >= 0)
			(void)dijun_sys_close(outFence);
		(void)::close(pfd);
		if (g_mock.last_dsi_commit.mul_matrix_enable != 1u ||
		    g_mock.last_dsi_commit.color_matrix_enable != 0u ||
		    g_mock.last_dsi_commit.mul_matrix_blob != v.matrix_blob)
			persistedAll = false;
	}
	check(persistedAll, "T4b: Bug 1 fixed - SRGB gamut matrix stays enabled across 5 frames");

	/* Compose night-shift ColorTransform on top of active SRGB gamut */
	const float warm[9] = {
		0.95f, 0.0f,  0.0f,
		0.0f,  0.85f, 0.0f,
		0.0f,  0.0f,  0.70f,
	};
	check(dijun_vdi_set_color_transform(&v, warm, 9u) == 0, "T4b: set warm transform ok");
	/* Expected row 0: round(3891 * 3378 / 4096) = 3209, round(3891 * 718 / 4096) = 682 */
	check(g_mock.last_matrix_blob_data.matrix[0] == 3209 &&
	      g_mock.last_matrix_blob_data.matrix[1] == 682 &&
	      g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
	      g_mock.last_dsi_commit.color_matrix_enable == 0u,
	      "T4b: composed M_transform * M_gamut(SRGB) exact in single MUL_MATRIX stage");

	/* Adversarial NaN / +Inf / -Inf injection must return -EINVAL without mutating active blob */
	const uint32_t blobBeforeBad = v.matrix_blob;
	float badNan[9] = {1.f, 0.f, 0.f, 0.f, std::numeric_limits<float>::quiet_NaN(), 0.f, 0.f, 0.f, 1.f};
	float badInf[9] = {std::numeric_limits<float>::infinity(), 0.f, 0.f, 0.f, 1.f, 0.f, 0.f, 0.f, 1.f};
	float badNegInf[9] = {1.f, 0.f, 0.f, 0.f, 1.f, 0.f, 0.f, 0.f, -std::numeric_limits<float>::infinity()};
	check(dijun_vdi_set_color_transform(&v, badNan, 9u) == -EINVAL &&
	      dijun_vdi_set_color_transform(&v, badInf, 9u) == -EINVAL &&
	      dijun_vdi_set_color_transform(&v, badNegInf, 9u) == -EINVAL &&
	      dijun_vdi_set_color_transform(&v, nullptr, 9u) == -EINVAL &&
	      dijun_vdi_set_color_transform(&v, warm, 4u) == -EINVAL &&
	      v.matrix_blob == blobBeforeBad && v.color_transform_en == 1,
	      "T4b: NaN/+Inf/-Inf/NULL/bad-count rejected with -EINVAL leaving active matrix intact");

	/* Adversarial FLT_MAX + FLT_MAX 4x4 offset must saturate to +4095/-4096 (not wrap/zero) */
	float hugeOff[16] = {
		1.f, 0.f, 0.f, 3.0e38f,
		0.f, 1.f, 0.f, -3.0e38f,
		0.f, 0.f, 1.f, 0.f,
		3.0e38f, -3.0e38f, 0.f, 1.f,
	};
	check(dijun_vdi_set_color_transform(&v, hugeOff, 16u) == 0 &&
	      g_mock.last_matrix_blob_data.offset_tbl[0] == 4095 &&
	      g_mock.last_matrix_blob_data.offset_tbl[1] == -4096,
	      "T4b: 4x4 FLT_MAX+FLT_MAX offset saturates to +4095/-4096 in double (no +Inf->0 bug)");

	/* Clearing ColorTransform via identity keeps SRGB gamut active! */
	const float ident[9] = {1.f, 0.f, 0.f, 0.f, 1.f, 0.f, 0.f, 0.f, 1.f};
	check(dijun_vdi_set_color_transform(&v, ident, 9u) == 0 &&
	      v.color_transform_en == 1 &&
	      g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
	      g_mock.last_matrix_blob_data.matrix[0] == 3378 &&
	      g_mock.last_matrix_blob_data.matrix[1] == 718,
	      "T4b: identity ColorTransform preserves active SRGB gamut matrix");

	/* PostPQ SRGB & decimal flat_mode '6 1' auto-restore across power_off -> power_on */
	check(dijun_vdi_power_off(&v) == 0 && v.mi_disp_flat_mode_known == 0,
	      "T4b: power_off resets mi_disp_flat_mode_known while keeping gamut matrix cached");
	std::memset(g_mock.mock_mi_disp_param_last, 0, sizeof(g_mock.mock_mi_disp_param_last));
	const int flatWritesBefore = g_mock.mock_mi_disp_param_writes;
	check(dijun_vdi_power_on(&v) == 0 &&
	      g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
	      g_mock.last_dsi_commit.color_matrix_enable == 0u &&
	      g_mock.mock_mi_disp_param_writes > flatWritesBefore &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "6 1\n") == 0 &&
	      v.mi_disp_flat_mode_known == 1 && v.mi_disp_flat_mode == 1,
	      "T4b: power_on auto-restores SRGB MUL_MATRIX and decimal flat_mode '6 1'");

	/* Returning gamut to NATIVE disables PostPQ and destroys blob (zero leak) */
	check(dijun_vdi_set_color_gamut(&v, 0 /* NATIVE */) == 0 &&
	      v.color_transform_en == 0 &&
	      v.matrix_blob == 0u && v.color_matrix_blob == 0u &&
	      g_mock.last_dsi_commit.mul_matrix_enable == 0u &&
	      g_mock.live_blob_count == baseLiveBlobs,
	      "T4b: Bug 3 fixed - postpq-off destroys blob cleanly (live_blob_count restored)");

	/* 20 churn cycles + 5 repeated postpq-off calls -> zero leak & zero double-destroy */
	for (int c = 0; c < 20; c++) {
		check(dijun_vdi_set_color_gamut(&v, (c & 1) ? 4 : 7) == 0, "T4b-churn: gamut");
		check(dijun_vdi_set_color_transform(&v, warm, 9u) == 0, "T4b-churn: transform");
		check(dijun_vdi_set_color_transform(&v, nullptr, 0u) == 0, "T4b-churn: clear transform");
		check(dijun_vdi_set_color_gamut(&v, 6 /* DISPLAY_P3 */) == 0, "T4b-churn: clear gamut");
	}
	check(g_mock.live_blob_count == baseLiveBlobs,
	      "T4b: 20 PostPQ churn cycles have exact 0 live blob delta");
	const int destroyBeforeRepeat = g_mock.destroy_blob_calls;
	for (int r = 0; r < 5; r++)
		(void)dijun_vdi_set_postpq_matrix(&v, nullptr, 0);
	check(g_mock.destroy_blob_calls == destroyBeforeRepeat &&
	      v.matrix_blob == 0u && v.color_matrix_blob == 0u,
	      "T4b: repeated postpq-off has zero double-destroy");

	/* (c) Fail-Closed when MUL_MATRIX absent: NEVER upload 48B blob to OS4 1992B stub COLOR_MATRIX */
	const uint32_t savedMulProp = v.crtc_mul_matrix_prop;
	const uint32_t savedMulEn = v.crtc_mul_matrix_en_prop;
	v.crtc_mul_matrix_prop = 0u;
	v.crtc_mul_matrix_en_prop = 0u;
	check(dijun_vdi_set_color_transform(&v, warm, 9u) == 0 &&
	      v.matrix_blob == 0u && v.color_matrix_blob == 0u &&
	      v.color_transform_en == 0 &&
	      g_mock.last_dsi_commit.color_matrix_enable == 0u &&
	      g_mock.live_blob_count == baseLiveBlobs,
	      "T4c: Fail-Closed skips 48B COLOR_MATRIX blob (OS4 expects 1992B stub) with 0 blob leak");
	v.crtc_mul_matrix_prop = savedMulProp;
	v.crtc_mul_matrix_en_prop = savedMulEn;
	check(dijun_vdi_set_color_transform(&v, nullptr, 0u) == 0, "T4c: clear transform state ok");

	/* (d) DOZE AOD bypasses positive offset_tbl to protect pure-black OLED floor; restores on ON */
	const float nightPosOff[16] = {
		0.95f, 0.f,   0.f,   0.f,
		0.f,   0.85f, 0.f,   0.f,
		0.f,   0.f,   0.70f, 0.f,
		0.02f, 0.f,   0.f,   1.f,
	};
	g_mock.mock_mi_doze_present = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 1000u;
	dijun_vdi_aod_set_enabled(&v, 1);
	check(dijun_vdi_set_color_gamut(&v, 4 /* SRGB */) == 0 &&
	      dijun_vdi_set_color_transform(&v, nightPosOff, 16u) == 0 &&
	      g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
	      v.color_transform_cfg.offset_tbl[0] == 82,
	      "T4d: positive offset_tbl active during ON");
	check(dijun_vdi_set_power_status(&v, 7 /* DOZE */) == 0 &&
	      g_mock.last_dsi_commit.mul_matrix_enable == 0u &&
	      v.color_transform_en == 1 && v.matrix_blob != 0u,
	      "T4d: DOZE bypasses positive offset_tbl (OLED black-floor safe) while retaining cached blob");
	check(dijun_vdi_set_color_transform(&v, warm, 9u) == 0 &&
	      g_mock.last_dsi_commit.mul_matrix_enable == 0u,
	      "T4d: DOZE unconditionally bypasses linear MUL_MATRIX too (neutral #FFAFAFAF 1:1:1)");
	check(dijun_vdi_set_color_transform(&v, nightPosOff, 16u) == 0 &&
	      g_mock.last_dsi_commit.mul_matrix_enable == 0u,
	      "T4d: applying positive offset_tbl inside DOZE keeps hardware bypassed");
	v.aod_settle_us = 100u;
	check(dijun_vdi_set_power_status(&v, 8 /* DOZE_SUSPEND */) == 0 &&
	      v.mi_disp_flat_mode_known == 0,
	      "T4d: DOZE_SUSPEND marks flat_mode for re-sync on wake");
	std::memset(g_mock.mock_mi_disp_param_last, 0, sizeof(g_mock.mock_mi_disp_param_last));
	check(dijun_vdi_power_on(&v) == 0 &&
	      g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
	      std::strcmp(g_mock.mock_mi_disp_param_last, "6 1\n") == 0,
	      "T4d: DOZE_SUSPEND->ON immediately restores MUL_MATRIX (+offset) & flat_mode '6 1'");

	/* (e) CREATEPROPBLOB failure rolls back cached gamut & transform without corrupting active blob */
	const int savedFd = v.fd;
	const uint32_t savedBlob = v.matrix_blob;
	const int liveBeforeT4e = g_mock.live_blob_count; /* includes active savedBlob & cached DOZE mode blob */
	g_mock.mi_disp_feat_present = 1;
	const int badIoctlFd = dijun_sys_open(DIJUN_MI_DISP_DEV_PATH, O_RDWR);
	check(badIoctlFd >= 0, "T4e: opened mock non-DRM fd for CREATEPROPBLOB fault injection");
	v.fd = badIoctlFd;
	check(dijun_vdi_set_color_gamut(&v, 7 /* BT2020 */) < 0 &&
	      v.color_gamut == 4 && v.gamut_matrix_active == 1 &&
	      v.gamut_matrix_cfg.matrix[0] == 3378 && v.matrix_blob == savedBlob &&
	      g_mock.live_blob_count == liveBeforeT4e,
	      "T4e: failed CREATEPROPBLOB rolls back color_gamut & gamut_matrix_cfg");
	check(dijun_vdi_set_color_transform(&v, warm, 9u) < 0 &&
	      v.transform_matrix_active == 1 &&
	      v.transform_matrix_cfg.offset_tbl[0] == 82 && v.matrix_blob == savedBlob &&
	      g_mock.live_blob_count == liveBeforeT4e,
	      "T4e: failed CREATEPROPBLOB rolls back transform_matrix_cfg");
	check(dijun_vdi_set_color_transform(&v, nullptr, 0u) < 0 &&
	      v.transform_matrix_active == 1 &&
	      v.transform_matrix_cfg.offset_tbl[0] == 82 && v.matrix_blob == savedBlob &&
	      g_mock.live_blob_count == liveBeforeT4e,
	      "T4e: failed CREATEPROPBLOB on clear-transform rolls back transform_matrix_active");
	v.fd = savedFd;
	if (badIoctlFd >= 0)
		(void)dijun_sys_close(badIoctlFd);
	check(dijun_vdi_set_color_transform(&v, nullptr, 0u) == 0 &&
	      dijun_vdi_set_color_gamut(&v, 0) == 0 &&
	      v.matrix_blob == 0u && v.color_matrix_blob == 0u &&
	      g_mock.live_blob_count == liveBeforeT4e - 1,
	      "T4e: post-rollback cleanup destroys active matrix blob with 0 delta");

	dijun_vdi_fini(&v);
	check(g_mock.live_blob_count == 0, "T4: dijun_vdi_fini leaves exact 0 live DRM blobs");
}

void TestT5ExternalDpIsolation()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.dp_conn_status = 1;
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_hw = 1234u;
	g_mock.mock_mi_doze_mode = 0u;

	struct dijun_vdi pri{};
	struct dijun_vdi ext{};
	pri.fd = -1;
	ext.fd = -1;
	check(dijun_vdi_init(&pri) == 0 && dijun_vdi_power_on(&pri) == 0, "T5: primary init ok");
	uint32_t extConnId = 0u;
	uint32_t extConnType = 0u;
	int extConnected = 0;
	uint32_t extModes = 0u;
	check(dijun_vdi_probe_external_connector(pri.fd, &extConnId, &extConnType,
		      &extConnected, &extModes) == 0 &&
	      extConnected == 1 && extConnId != 0u &&
	      dijun_vdi_init_external(&ext, &pri, extConnId) == 0 &&
	      dijun_vdi_power_on(&ext) == 0,
	      "T5: external DP-1 init ok");

	const int dpBlobsBefore = g_mock.blob_calls;
	const int paramBefore = g_mock.mock_mi_disp_param_writes;
	const int blBefore = g_mock.backlight_writes;
	const int dozeBefore = g_mock.mock_mi_doze_writes;
	const float warm[9] = {0.9f, 0.f, 0.f, 0.f, 0.8f, 0.f, 0.f, 0.f, 0.7f};

	check(dijun_vdi_set_color_gamut(&ext, 4) == 0 &&
	      dijun_vdi_set_color_transform(&ext, warm, 9u) == 0 &&
	      dijun_vdi_sync_sensor_lux(&ext, 12345u) == 0 &&
	      dijun_vdi_backlight_set_for_vdi(&ext, 65535u) == 0,
	      "T5: external DP-1 APIs succeed as isolated no-ops");
	check(g_mock.blob_calls == dpBlobsBefore &&
	      ext.matrix_blob == 0u && ext.color_matrix_blob == 0u &&
	      g_mock.mock_mi_disp_param_writes == paramBefore &&
	      g_mock.backlight_writes == blBefore &&
	      g_mock.mock_mi_doze_writes == dozeBefore &&
	      g_mock.backlight_hw == 1234u,
	      "T5: external DP-1 leaves primary disp_param/backlight/doze untouched & creates 0 PostPQ blobs");

	/* Failed DP-1 client commit with armed WB0 clone clears wb0_clone_pending & wb0_out_fence_ptr */
	{
		int32_t sentinelFence = -77;
		int dpFd = MakeDummyDmabufFd();
		struct dijun_vdi_client_buffer dpCb{dpFd, 1920, 1080, 1920 * 4, 12};
		int32_t outFence = -1;
		ext.wb0_clone_pending = 1;
		ext.wb0_out_fence_ptr = &sentinelFence;
		g_mock.atomic_fail_from = (int)g_mock.atomic_attempts + 1;
		check(dijun_vdi_commit_client(&ext, &dpCb, &outFence) != 0 &&
		      ext.wb0_clone_pending == 0 &&
		      ext.wb0_out_fence_ptr == nullptr &&
		      sentinelFence == -77,
		      "T5: failed DP-1 commit disarms wb0_clone_pending & wb0_out_fence_ptr (no UAR)");
		g_mock.atomic_fail_from = 0;
		(void)::close(dpFd);
	}

	/* DP-1 power_off clears wb0_clone_pending and active_rch_mask without touching primary BL */
	ext.wb0_clone_pending = 1;
	check(dijun_vdi_power_off(&ext) == 0 &&
	      ext.wb0_clone_pending == 0 &&
	      ext.active_rch_mask == 0u &&
	      g_mock.last_dp_commit.mul_matrix_enable == 0u &&
	      g_mock.last_dp_commit.color_matrix_enable == 0u &&
	      g_mock.backlight_hw == 1234u,
	      "T5: DP-1 power_off clears wb0_clone_pending & active_rch_mask without touching DSI-1 BL");

	/* Also check idempotent power_off clears wb0_clone_pending even when already OFF */
	ext.wb0_clone_pending = 1;
	check(dijun_vdi_power_off(&ext) == 0 && ext.wb0_clone_pending == 0,
	      "T5: idempotent DP-1 power_off clears stale wb0_clone_pending");

	dijun_vdi_detach_external(&ext);
	dijun_vdi_fini(&pri);
}

void TestT6LtpoConfAndDbv410_411Boundary()
{
	/* Verify repository configs/ltpo_modes.conf maintains exact 635B W49G truth */
	const char *confPaths[] = {
		"configs/ltpo_modes.conf",
		"bsp/display-vdi/configs/ltpo_modes.conf",
		"src/paeoniaos-bsp/bsp/display-vdi/configs/ltpo_modes.conf",
	};
	bool foundConf = false;
	for (const char *cp : confPaths) {
		std::ifstream ifs(cp, std::ios::binary);
		if (ifs.is_open()) {
			foundConf = true;
			std::string body((std::istreambuf_iterator<char>(ifs)),
				std::istreambuf_iterator<char>());
			check(body.size() == 635u, "T6: ltpo_modes.conf exact 635 B W49G authoritative size");
			check(body.find("hgm_full_ltpo=1") != std::string::npos &&
			      body.find("idle_stepdown_with_vsync=1") != std::string::npos &&
			      body.find("real_vblank_ns=8276224") != std::string::npos &&
			      body.find("min_bl_threshold=411") != std::string::npos &&
			      body.find("min_vrr_hz=1") != std::string::npos &&
			      body.find("mode_down_debounce_ms=0") != std::string::npos,
			      "T6: ltpo_modes.conf contains all W49G authoritative keys");
			break;
		}
	}
	check(foundConf, "T6: located repository configs/ltpo_modes.conf (no silent skip)");

	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_set_ltpo_ro_modes_conf(
		"allow_24hz=1\nallow_40hz=1\nhgm_full_ltpo=1\nidle_stepdown_with_vsync=1\n"
		"real_vblank_ns=8276224\nphase_b_vrr=1\nidle_stepdown=1\nidle_ms=1500\n"
		"min_bl_threshold=411\nfuse_timeout_ms=32\nmax_consec_errors=3\n"
		"min_vrr_hz=1\nmode_down_debounce_ms=0\n");
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 411u;
	g_mock.now_ms = 5000;

	struct dijun_vdi v{};
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T6: o2s LTPO10 init ok");

	uint32_t expectedHz[7] = {120u, 60u, 40u, 30u, 24u, 10u, 1u};
	bool has90 = false;
	uint32_t modeId24 = UINT32_MAX;
	uint32_t modeId10 = UINT32_MAX;
	uint32_t modeId1 = UINT32_MAX;
	uint32_t modeId120 = UINT32_MAX;
	for (uint32_t i = 0; i < v.mode_count; i++) {
		if (v.modes[i].refresh == 90u)
			has90 = true;
		if (v.modes[i].refresh == 24u)
			modeId24 = v.modes[i].id;
		if (v.modes[i].refresh == 10u)
			modeId10 = v.modes[i].id;
		if (v.modes[i].refresh == 1u)
			modeId1 = v.modes[i].id;
		if (v.modes[i].refresh == 120u)
			modeId120 = v.modes[i].id;
	}
	bool all7Found = true;
	for (uint32_t hz : expectedHz) {
		bool found = false;
		for (uint32_t i = 0; i < v.mode_count; i++) {
			if (v.modes[i].refresh == hz)
				found = true;
		}
		if (!found)
			all7Found = false;
	}
	check(all7Found && !has90 && v.real_base_vblank_ns == 8276224u,
	      "T6: 7 LTPO tiers {120,60,40,30,24,10,1}Hz present, 90Hz excluded, vblank=8276224ns");

	/* DBV=410: < 411 IC dimming threshold -> block <30Hz (24/10/1Hz) */
	g_mock.backlight_hw = 410u;
	v.cur_backlight_level = 5000u;
	v.cur_backlight_known = 1;
	const uint32_t blkBefore = v.phase_b_low_bl_blocks;
	check(dijun_vdi_set_mode(&v, modeId24) == 0 &&
	      v.modes[v.hw_mode].refresh >= 60u &&
	      v.phase_b_low_bl_blocks > blkBefore,
	      "T6: DBV=410 blocks 24Hz (clamps >=60Hz)");
	check(dijun_vdi_set_mode(&v, modeId10) == 0 && v.modes[v.hw_mode].refresh >= 60u &&
	      dijun_vdi_set_mode(&v, modeId1) == 0 && v.modes[v.hw_mode].refresh >= 60u,
	      "T6: DBV=410 blocks 10Hz and 1Hz");

	/* Phase-B job check at DBV=410 vs DBV=411 + DP/WB inhibit */
	struct dijun_vdi_phaseb_env env{};
	struct dijun_vdi_phaseb_job job{};
	v.frame_commit_count = 5u;
	v.phase_b_last_activity_ms = 1000u;
	g_mock.now_ms = 5000;
	dijun_vdi_phaseb_sample_env(&env);
	check(dijun_vdi_phaseb_prepare_job(&v, &env, 0, 0, &job) == 0 &&
	      job.action == DIJUN_PHASEB_ACTION_NONE,
	      "T6: Phase-B blocked at DBV=410");

	/* DBV=411: allows 24Hz, 10Hz, 1Hz */
	g_mock.backlight_hw = 411u;
	check(dijun_vdi_set_mode(&v, modeId24) == 0 && v.modes[v.hw_mode].refresh == 24u,
	      "T6: DBV=411 allows 24Hz");
	check(dijun_vdi_set_mode(&v, modeId10) == 0 && v.modes[v.hw_mode].refresh == 10u,
	      "T6: DBV=411 allows 10Hz");
	check(dijun_vdi_set_mode(&v, modeId1) == 0 && v.modes[v.hw_mode].refresh == 1u,
	      "T6: DBV=411 allows 1Hz");
	check(dijun_vdi_set_mode(&v, modeId120) == 0 && v.modes[v.hw_mode].refresh == 120u,
	      "T6: DBV=411 ramps back to 120Hz");
	dijun_vdi_phaseb_sample_env(&env);
	check(dijun_vdi_phaseb_prepare_job(&v, &env, 1, 0, &job) == 0 &&
	      job.action == DIJUN_PHASEB_ACTION_NONE,
	      "T6: Phase-B inhibited when DP-1 active");
	check(dijun_vdi_phaseb_prepare_job(&v, &env, 0, 1, &job) == 0 &&
	      job.action == DIJUN_PHASEB_ACTION_NONE,
	      "T6: Phase-B inhibited when WB active");

	dijun_vdi_fini(&v);
}

void TestT7SplitScreenFloatingCropAndRchCleanup()
{
	/* (a) Direct dijun_vdi_sanitize_layer_rects edge cases */
	struct dijun_vdi v{};
	v.fb_width = 1440u;
	v.fb_height = 3200u;

	auto makeLc = [](int32_t bw, int32_t bh, int32_t fmt, uint64_t mod,
			 int32_t sx, int32_t sy, int32_t sw, int32_t sh,
			 int32_t dx, int32_t dy, int32_t dw, int32_t dh) {
		struct dijun_vdi_layer_commit lc{};
		lc.width = bw;
		lc.height = bh;
		lc.format = fmt;
		lc.modifier = mod;
		lc.src_x = sx;
		lc.src_y = sy;
		lc.src_w = sw;
		lc.src_h = sh;
		lc.dst_x = dx;
		lc.dst_y = dy;
		lc.dst_w = dw;
		lc.dst_h = dh;
		lc.rotation = DRM_MODE_ROTATE_0;
		return lc;
	};

	/* Non-integer 4.03x downscale (403 -> 100) previously bypassed >> 2 truncation! */
	auto lc403 = makeLc(1024, 1024, 12 /* RGBA8888 */, 0ULL, 0, 0, 403, 400, 100, 100, 100, 100);
	check(dijun_vdi_sanitize_layer_rects(&v, &lc403) == -EINVAL,
	      "T7a: 4.03x odd-width downscale (403->100) rejected (no >>2 truncation bypass)");
	auto lc400 = makeLc(1024, 1024, 12, 0ULL, 0, 0, 400, 400, 100, 100, 100, 100);
	check(dijun_vdi_sanitize_layer_rects(&v, &lc400) == 0,
	      "T7a: exact 4.00x downscale (400->100) accepted");
	auto lcUpOver = makeLc(1024, 1024, 12, 0ULL, 0, 0, 100, 100, 0, 0, 801, 800);
	check(dijun_vdi_sanitize_layer_rects(&v, &lcUpOver) == -EINVAL,
	      "T7a: 8.01x upscale (100->801) rejected");

	/* AFBC tiny (<16px) and odd crop rejected cleanly */
	const uint64_t afbcMod = DIJUN_MOD_AFBC_16x16_SPLIT_YTR;
	auto lcAfbcTiny = makeLc(1440, 3200, 12, afbcMod, 0, 0, 14, 32, 0, 0, 14, 32);
	auto lcAfbcTinyDst = makeLc(1440, 3200, 12, afbcMod, 0, 0, 32, 32, 0, 0, 12, 32);
	auto lcAfbcOddW = makeLc(1440, 3200, 12, afbcMod, 0, 0, 321, 240, 0, 0, 321, 240);
	auto lcAfbcOddX = makeLc(1440, 3200, 12, afbcMod, 1, 0, 320, 240, 0, 0, 320, 240);
	auto lcAfbcOffEdge = makeLc(1440, 3200, 12, afbcMod, 0, 0, 200, 200, 1430, 100, 200, 200);
	auto lcAfbcOk = makeLc(1440, 3200, 12, afbcMod, 16, 16, 640, 480, 100, 200, 640, 480);
	check(dijun_vdi_sanitize_layer_rects(&v, &lcAfbcTiny) == -EINVAL &&
	      dijun_vdi_sanitize_layer_rects(&v, &lcAfbcTinyDst) == -EINVAL &&
	      dijun_vdi_sanitize_layer_rects(&v, &lcAfbcOddW) == -EINVAL &&
	      dijun_vdi_sanitize_layer_rects(&v, &lcAfbcOddX) == -EINVAL &&
	      dijun_vdi_sanitize_layer_rects(&v, &lcAfbcOffEdge) == -EINVAL &&
	      dijun_vdi_sanitize_layer_rects(&v, &lcAfbcOk) == 0,
	      "T7a: AFBC <16px / odd-crop / off-screen sliver rejected; valid even >=16px accepted");
	/* Non-AFBC ARM modifier (AFRC type=0x2) must not be misclassified as AFBC by >>56 check */
	const uint64_t armAfrcMod = (0x08ULL << 56) | (0x02ULL << 52) | 0x1ULL;
	auto lcArmNonAfbc = makeLc(1440, 3200, 12, armAfrcMod, 1, 0, 13, 13, 0, 0, 13, 13);
	check(dijun_vdi_sanitize_layer_rects(&v, &lcArmNonAfbc) == 0,
	      "T7a: AFBC guard matches exact ARM_TYPE_AFBC (>>52) without misclassifying other ARM mods");

	/* YUV 4:2:0 tiny (<16px) rejected; odd >=16px aligned to even inside bounds */
	auto lcYuvTiny = makeLc(640, 480, 24 /* NV12 */, 0ULL, 1, 1, 15, 16, 0, 0, 16, 16);
	auto lcYuvTinyDst = makeLc(640, 480, 24, 0ULL, 0, 0, 64, 64, 0, 0, 12, 12);
	auto lcYuvOdd = makeLc(640, 480, 24, 0ULL, 1, 1, 321, 241, 0, 0, 320, 240);
	check(dijun_vdi_sanitize_layer_rects(&v, &lcYuvTiny) == -EINVAL &&
	      dijun_vdi_sanitize_layer_rects(&v, &lcYuvTinyDst) == -EINVAL &&
	      dijun_vdi_sanitize_layer_rects(&v, &lcYuvOdd) == 0 &&
	      (lcYuvOdd.src_x & 1) == 0 && (lcYuvOdd.src_y & 1) == 0 &&
	      (lcYuvOdd.src_w & 1) == 0 && (lcYuvOdd.src_h & 1) == 0 &&
	      lcYuvOdd.src_x + lcYuvOdd.src_w <= 640 &&
	      lcYuvOdd.src_y + lcYuvOdd.src_h <= 480,
	      "T7a: YUV <16px rejected & odd >=16px aligned strictly even within bounds");

	/* (b) Full HDI PrepareDisplayLayers fallback & zero stale FB/GEM/blob on TEST_ONLY reject */
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 1000u;
	dijun_vdi_set_max_hw_planes_override_for_test(8);
	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "T7b: RegHotPlugCallback ok");
	const int hdiFdBase = CountOpenFds();
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "T7b: power ON ok");

	{
		ScopedBh bhOk(MakeDummyDmabufFd(), 1440, 1600, 1440 * 4, 12, afbcMod);
		ScopedBh bhOdd(MakeDummyDmabufFd(), 640, 480, 640 * 4, 12, afbcMod);
		LayerInfo li{1440, 1600, V1_0::LAYER_TYPE_GRAPHIC, 8, V1_0::PIXEL_FMT_RGBA_8888};
		uint32_t lid1 = 0u;
		uint32_t lid2 = 0u;
		check(CreateLayer(0, li, lid1) == 0 && CreateLayer(0, li, lid2) == 0, "T7b: CreateLayer x2 ok");
		SetLayerBuffer(0, lid1, *bhOk.p, -1);
		SetLayerCrop(0, lid1, {0, 0, 1440, 1600});
		SetLayerRegion(0, lid1, {0, 0, 1440, 1600});
		SetLayerZorder(0, lid1, 0);
		SetLayerCompositionType(0, lid1, V1_0::COMPOSITION_DEVICE);

		SetLayerBuffer(0, lid2, *bhOdd.p, -1);
		SetLayerCrop(0, lid2, {1, 0, 321, 240}); /* odd AFBC floating window crop */
		SetLayerRegion(0, lid2, {100, 1700, 321, 240});
		SetLayerZorder(0, lid2, 1);
		SetLayerCompositionType(0, lid2, V1_0::COMPOSITION_DEVICE);

		bool needFlush = false;
		check(PrepareDisplayLayers(0, needFlush) == 0 && needFlush,
		      "T7b: odd AFBC floating layer triggers GPU fallback (needFlushFb=true)");
		std::vector<uint32_t> chLayers;
		std::vector<int32_t> chTypes;
		check(GetDisplayCompChange(0, chLayers, chTypes) == 0 && !chLayers.empty(),
		      "T7b: compChange reports fallback to CLIENT");
		bool oddIsClient = false;
		for (size_t i = 0; i < chLayers.size(); i++) {
			if (chLayers[i] == lid2 && chTypes[i] == V1_0::COMPOSITION_CLIENT)
				oddIsClient = true;
		}
		check(oddIsClient, "T7b: odd AFBC layer marked COMPOSITION_CLIENT");

		/* Now valid split-screen crop, inject TEST_ONLY EINVAL mid-drag */
		SetLayerCrop(0, lid2, {0, 0, 640, 480});
		SetLayerRegion(0, lid2, {100, 1700, 640, 480});
		const int fbBefore = g_mock.live_fb_count;
		const int gemBefore = g_mock.live_gem_handles;
		const int blobBefore = g_mock.live_blob_count;
		g_mock.atomic_test_only_errno = EINVAL;
		needFlush = false;
		check(PrepareDisplayLayers(0, needFlush) == 0 && needFlush,
		      "T7b: TEST_ONLY EINVAL falls back cleanly with needFlushFb=true");
		check(g_mock.live_fb_count == fbBefore &&
		      g_mock.live_gem_handles == gemBefore &&
		      g_mock.live_blob_count == blobBefore,
		      "T7b: TEST_ONLY EINVAL leaks 0 FB / 0 GEM / 0 DRM blobs");
		g_mock.atomic_test_only_errno = 0;
		needFlush = false;
		check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush,
		      "T7b: next valid frame recovers cleanly to COMPOSITION_DEVICE");
		int32_t outFence = -1;
		check(Commit(0, outFence) == 0, "T7b: Commit recovered split-screen ok");
		if (outFence >= 0)
			(void)dijun_sys_close(outFence);
		DrainReleaseFences(0);

		DestroyLayer(0, lid1);
		DestroyLayer(0, lid2);
	}
	const int hdiFdAfterT7 = CountOpenFds();
	check(hdiFdAfterT7 == hdiFdBase, "T7b: exact fd_delta == 0 after split-screen & TEST_ONLY reject");
}

void TestT8AodIpcDacSymlinkAndTsan()
{
	const int hdiFdBase = CountOpenFds();
	const char *baseEnv = std::getenv("MOD09_TEST_TMPDIR");
	std::string dirPath = (baseEnv != nullptr && baseEnv[0] == '/') ?
		std::string(baseEnv) : std::string(".build_tmp/mod09_wsa_ut");
	if (dirPath[0] != '/') {
		char cwd[512]{};
		if (::getcwd(cwd, sizeof(cwd)) != nullptr)
			dirPath = std::string(cwd) + "/" + dirPath;
	}
	(void)::mkdir(dirPath.c_str(), 0700);
	const std::string sockPath = dirPath + "/a.sock";
	const std::string victimPath = dirPath + "/v.txt";
	const std::string symPath = dirPath + "/s.sock";
	const std::string danglePath = dirPath + "/d.sock";
	const std::string regPath = dirPath + "/r.sock";
	check(sockPath.size() < sizeof(sockaddr_un::sun_path),
	      "T8: test sockPath strictly fits sockaddr_un.sun_path (<108 B)");
	(void)::unlink(sockPath.c_str());
	(void)::unlink(victimPath.c_str());
	(void)::unlink(symPath.c_str());
	(void)::unlink(danglePath.c_str());
	(void)::unlink(regPath.c_str());

	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_hw = 1000u;
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "T8: power ON ok");

	/* (a) Bind under restrictive umask(0077) -> chmod MUST produce exact 0660 + chown(-1, 1003) */
	const mode_t oldUmask = ::umask(0077);
#ifdef MOD09_WRAP_CHOWN
	g_wrap_chown_calls.store(0, std::memory_order_relaxed);
	g_wrap_chown_last_uid.store(-99, std::memory_order_relaxed);
	g_wrap_chown_last_gid.store(-99, std::memory_order_relaxed);
#endif
	const int rcBind = dijun_vdi_rebind_aod_ipc_for_test(sockPath.c_str(), nullptr);
	(void)::umask(oldUmask);
	struct stat st{};
	check(rcBind == 0 && ::lstat(sockPath.c_str(), &st) == 0 && S_ISSOCK(st.st_mode),
	      "T8a: BindAodIpcSocketOne creates AF_UNIX socket");
	check((st.st_mode & 0777u) == 0660u,
	      "T8a: aod_ipc.sock exact mode 0660 even under umask(0077)");
#ifdef MOD09_WRAP_CHOWN
	check(g_wrap_chown_calls.load() == 1 &&
	      g_wrap_chown_last_uid.load() == -1LL &&
	      g_wrap_chown_last_gid.load() == 1003LL,
	      "T8a: chown invoked with exact (uid=-1, gid=1003 graphics)");
#else
	const bool chownVerified = (st.st_gid == 1003u) ||
		(std::strstr(mock_logs(), "aod-ipc-chown-warn") != nullptr &&
		 std::strstr(mock_logs(), "gid=1003") != nullptr);
	check(chownVerified, "T8a: chown(path, -1, 1003) verified via st_gid or warn log");
#endif

	/* (b) Rebinding over a stale AF_UNIX socket succeeds */
	check(dijun_vdi_rebind_aod_ipc_for_test(nullptr, nullptr) == 0, "T8b: unbind ok");
	int staleFd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct sockaddr_un sa{};
	sa.sun_family = AF_UNIX;
	std::snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sockPath.c_str());
	check(staleFd >= 0 && ::bind(staleFd, reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) == 0,
	      "T8b: planted stale socket");
	if (staleFd >= 0)
		(void)::close(staleFd);
	check(dijun_vdi_rebind_aod_ipc_for_test(sockPath.c_str(), nullptr) == 0,
	      "T8b: BindAodIpcSocketOne cleanly replaces stale AF_UNIX socket");

	/* (c) Symlink to victim file rejected; victim mode 0600 & content preserved */
	int vfd = ::open(victimPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	check(vfd >= 0 && ::write(vfd, "SAFE", 4) == 4, "T8c: created victim file");
	if (vfd >= 0)
		(void)::close(vfd);
	(void)::chmod(victimPath.c_str(), 0600);
	check(::symlink(victimPath.c_str(), symPath.c_str()) == 0, "T8c: created symlink");
	check(dijun_vdi_rebind_aod_ipc_for_test(symPath.c_str(), nullptr) == -1,
	      "T8c: symlink target rejected (rc=-1)");
	struct stat vst{};
	check(::lstat(victimPath.c_str(), &vst) == 0 && (vst.st_mode & 0777u) == 0600u && vst.st_size == 4,
	      "T8c: victim file untouched (mode=0600, size=4)");

	/* (d) Dangling symlink, regular file, relative path, traversal path all rejected */
	check(::symlink((dirPath + "/nonexistent").c_str(), danglePath.c_str()) == 0, "T8d: dangling symlink");
	check(dijun_vdi_rebind_aod_ipc_for_test(danglePath.c_str(), nullptr) == -1,
	      "T8d: dangling symlink rejected");
	int rfd = ::open(regPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (rfd >= 0)
		(void)::close(rfd);
	check(dijun_vdi_rebind_aod_ipc_for_test(regPath.c_str(), nullptr) == -1,
	      "T8d: existing regular file rejected");
	struct stat rst{};
	check(::lstat(regPath.c_str(), &rst) == 0 && S_ISREG(rst.st_mode),
	      "T8d: regular file not unlinked");
	const std::string overPath = std::string("/") + std::string(120u, 'x') + ".sock";
	const std::string symDirPath = dirPath + "/sd";
	const std::string viaSymDir = symDirPath + "/x.sock";
	(void)::unlink(symDirPath.c_str());
	check(viaSymDir.size() < sizeof(sockaddr_un::sun_path) &&
	      ::symlink(dirPath.c_str(), symDirPath.c_str()) == 0,
	      "T8d: created symlink parent dir (<108 B sun_path)");
	check(dijun_vdi_rebind_aod_ipc_for_test("relative.sock", nullptr) == -1 &&
	      dijun_vdi_rebind_aod_ipc_for_test("/data/vendor/../local/aod.sock", nullptr) == -1 &&
	      dijun_vdi_rebind_aod_ipc_for_test((dirPath + "/").c_str(), nullptr) == -1 &&
	      dijun_vdi_rebind_aod_ipc_for_test(viaSymDir.c_str(), nullptr) == -1 &&
	      dijun_vdi_rebind_aod_ipc_for_test(overPath.c_str(), nullptr) == -1,
	      "T8d: relative, '..' traversal, trailing '/', symlink parent dir & >=108B paths rejected");
	check(std::strstr(mock_logs(), "aod-ipc-reject bad-parent") != nullptr,
	      "T8d: symlink parent rejected specifically by bad-parent lstat guard");
	(void)::unlink(symDirPath.c_str());

	/* (e) Concurrent TSan stress: IPC sender thread vs main power/DOZE/gamut/transform calls */
	check(dijun_vdi_rebind_aod_ipc_for_test(sockPath.c_str(), nullptr) == 0, "T8e: rebind ok");
	std::atomic<bool> stop{false};
	std::atomic<bool> senderStarted{false};
	std::atomic<int> sentOk{0};
	std::thread sender([&]() {
		senderStarted.store(true, std::memory_order_release);
		for (uint32_t i = 0; i < 16u && !stop.load(std::memory_order_relaxed); i++) {
			struct dijun_aod_ipc_msg m{};
			m.magic = DIJUN_AOD_IPC_MAGIC;
			m.version = DIJUN_AOD_IPC_VERSION;
			m.cmd = (i % 4u == 3u) ? DIJUN_AOD_CMD_FORCE_OFF : DIJUN_AOD_CMD_ALS_PROX;
			m.ambient_lux = 200u + (i * 150u);
			m.force_off = (i % 8u == 7u) ? 1u : 0u;
			if (SendAodIpc(sockPath.c_str(), m))
				sentOk.fetch_add(1, std::memory_order_relaxed);
			dijun_vdi_ltpo_daily_step_for_test();
		}
	});
	while (!senderStarted.load(std::memory_order_acquire))
		std::this_thread::yield();
	const float warm[9] = {0.92f, 0.f, 0.f, 0.f, 0.88f, 0.f, 0.f, 0.f, 0.76f};
	ReleaseWakeGate();
	for (int i = 0; i < 8; i++) {
		(void)SetDisplayColorGamut(0, (i & 1) ? V1_0::COLOR_GAMUT_SRGB : V1_0::COLOR_GAMUT_NATIVE);
		(void)dijun_vdi_entry_set_color_transform(0, (i & 1) ? warm : nullptr, (i & 1) ? 9u : 0u);
		(void)SetDisplayBacklight(0, (i & 1) ? 60000u : 20000u);
		if ((i % 4) == 2) {
			(void)SetDisplayPowerStatus(0, static_cast<V1_0::DispPowerStatus>(7));
			(void)SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON);
		}
	}
	for (int spin = 0; spin < 200 && sentOk.load(std::memory_order_relaxed) == 0; spin++)
		std::this_thread::yield();
	stop.store(true, std::memory_order_relaxed);
	sender.join();
	check(sentOk.load() > 0, "T8e: concurrent AOD IPC sender delivered messages cleanly");
	check(dijun_vdi_rebind_aod_ipc_for_test(nullptr, nullptr) == 0, "T8e: unbind after TSan stress");

	/* T9: #04 WB1 C10 retention & PostPQ virtual display isolation check */
	uint32_t vdev = 0u;
	int32_t vfmt = V1_0::PIXEL_FMT_RGBA_8888;
	std::vector<int8_t> ctBytes(sizeof(warm));
	std::memcpy(ctBytes.data(), warm, sizeof(warm));
	check(CreateVirtualDisplay(1440u, 3200u, vfmt, vdev) == 0 &&
	      dijun_vdi_get_wb_plane_count_for_test() > 0u &&
	      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 1 &&
	      SetDisplayPowerStatus(vdev, V1_0::POWER_STATUS_OFF) == -5 &&
	      SetDisplayColorGamut(vdev, V1_0::COLOR_GAMUT_SRGB) == -3 &&
	      SetDisplayPerFrameParameter(vdev, "ColorTransform", ctBytes) == -5 &&
	      DestroyVirtualDisplay(vdev) == 0 &&
	      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 0,
	      "T9: #04 WB1 C10 cmdlist_pool, power_status & PostPQ isolation intact");

	check(g_mock.close_calls == 0, "T9: zero card0 close_calls during active runtime");
	check(CountOpenFds() == hdiFdBase, "T8/T9: exact fd_delta == 0 across IPC, TSan & WB1");

	(void)::unlink(sockPath.c_str());
	(void)::unlink(victimPath.c_str());
	(void)::unlink(symPath.c_str());
	(void)::unlink(danglePath.c_str());
	(void)::unlink(regPath.c_str());
	(void)::rmdir(dirPath.c_str());
}

} // namespace

int main()
{
	setbuf(stdout, nullptr);
	mock_reset();
	const int fdBase = CountOpenFds();
	TestT1AodIpcAbi();
	TestT2DispParamDecimalAndNoIoctl27_34();
	TestT3PostCommitPowerOffBacklightGuard();
	TestT4PostPqTripleFixAndMath();
	TestT5ExternalDpIsolation();
	TestT6LtpoConfAndDbv410_411Boundary();
	mock_reset();
	const int fdCoreEnd = CountOpenFds();
	check(fdCoreEnd == fdBase, "CORE: exact fd_delta == 0 across T1..T6 C-core tests");
	TestT7SplitScreenFloatingCropAndRchCleanup();
	TestT8AodIpcDacSymlinkAndTsan();
	std::printf("SUMMARY suite=mod09_aod_disp_param_postpq checks=%d fails=%d fd_delta=%d status=%s\n",
		    g_checks.load(), g_fails.load(), fdCoreEnd - fdBase,
		    g_fails.load() == 0 ? "PASS" : "FAIL");
	return g_fails.load() == 0 ? 0 : 1;
}
