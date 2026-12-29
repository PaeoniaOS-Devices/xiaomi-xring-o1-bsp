/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R4P8-TRACK-D1 Comprehensive Host Regression & Concurrency Suite (composer_vdi):
 *   T1 (C0): 537B+ real ltpo_modes.conf full read under short-read chunking,
 *       4096B oversize truncation warning, plus dpu_overlay / dp_extended /
 *       dp_mirror_mode / perf_daemon.status / fp_theme.conf >512B coverage.
 *   T2 (AOD HBM boost): AOD LBM(2, dbv=35) -> FP_PRESS elevates to HBM(1, 300<=327)
 *       with oled_hbm_spot==0 & center (720,2502) black; FP_RELEASE accurately
 *       restores LBM(2, dbv=35); stale o2s high backlight (1458) clamped to 300;
 *       PRE_ON/ON handoff clean without conflict; oled_blank.lock fail-closed.
 *   T3 (30fps & Dirty-Rect): Bit-exact 12-frame incremental dirty-rect vs full
 *       redraw memcmp==0 on 1440x3200 (real .130 fpthemes or synthetic fallback);
 *       30Hz DOZE & 120Hz PRE_ON pacing hits smooth ~30fps (~32-33ms/frame).
 *   T4 (IPC Coalescing & Dwell Shield): Stale queued (FP_PRESS, FP_RELEASE) pairs
 *       and 4-packet blind-unlock bursts coalesce to zero wasted modesets;
 *       non-tap legacy short dwell_ms=5000 never clobbers 180000ms AOD dwell.
 *   T5 (PRE_ON Unblock & TSan Stress): o2s doze_brightness RO latch exits after
 *       1 verified bl==0 pass (zero 3x ALERT stall) while true bl!=0 still retries
 *       3x + ALERT; concurrent PRE_ON/ON preempts DrainAodIpcSocket & power-off
 *       well under 300ms with zero TSan races and fd_delta==0.
 */
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fstream>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_aod_renderer.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"

namespace V1_0 = OHOS::HDI::Display::Composer::V1_0;
namespace V1_4 = OHOS::HDI::Display::Composer::V1_4;
using OHOS::HDI::Display::Composer::HotPlugCallback;

extern "C" {
int32_t RegHotPlugCallback(HotPlugCallback cb, void *data);
int32_t SetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus status);
int32_t GetPanelPowerStatus(uint32_t devId, V1_4::PanelPowerStatus &status);
int32_t SetDisplayBacklight(uint32_t devId, uint32_t level);

void dijun_vdi_set_fp_anim_paths_for_test(const char *rootDir, const char *themeOverride);
int dijun_vdi_fp_anim_step_for_test(void);
void dijun_vdi_get_fp_anim_stats_for_test(uint32_t *outActive, uint32_t *outFrameCount,
	uint32_t *outFramesCommitted, int32_t *outCenterX, int32_t *outCenterY,
	uint32_t *outHbmSpot, uint32_t *outStartCount, uint32_t *outStopCount);
int dijun_vdi_rebind_aod_ipc_for_test(const char *sockPath, const char *touchPath);
void dijun_vdi_ltpo_daily_step_for_test(void);
void dijun_vdi_get_r4p8_d1_stats_for_test(uint32_t *outCoalescedPairs,
	uint32_t *outUrgentYields, uint32_t *outHbmBoosts, uint32_t *outHbmRestores,
	uint32_t *outPartialBlits, uint32_t *outDozeBlMode, uint32_t *outAodMaxDwellMs);
void dijun_vdi_reset_r4p8_d1_stats_for_test(void);
void dijun_vdi_drain_aod_ipc_fd_for_test(int ipcFd);
}

namespace {

int g_checks = 0;
int g_fails = 0;

void check(bool cond, const char *msg)
{
	g_checks++;
	if (cond) {
		std::printf("[PASS] %s\n", msg);
	} else {
		g_fails++;
		std::printf("[FAIL] %s\n", msg);
	}
}

int CountOpenFds()
{
	DIR *d = ::opendir("/proc/self/fd");
	if (d == nullptr)
		return -1;
	int cnt = 0;
	while (struct dirent *de = ::readdir(d)) {
		if (de->d_name[0] != '.')
			cnt++;
	}
	(void)::closedir(d);
	return cnt;
}

void DummyHotplug(uint32_t, bool, void *) {}

uint32_t Crc32Simple(const uint8_t *data, size_t len)
{
	uint32_t crc = 0xFFFFFFFFu;
	for (size_t i = 0; i < len; i++) {
		crc ^= data[i];
		for (int b = 0; b < 8; b++)
			crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
	}
	return ~crc;
}

uint32_t Adler32Simple(const uint8_t *data, size_t len)
{
	uint32_t a = 1u, b = 0u;
	for (size_t i = 0; i < len; i++) {
		a = (a + data[i]) % 65521u;
		b = (b + a) % 65521u;
	}
	return (b << 16) | a;
}

void AppendBe32(std::vector<uint8_t> &v, uint32_t x)
{
	v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFu));
	v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFu));
	v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
	v.push_back(static_cast<uint8_t>(x & 0xFFu));
}

void AppendPngChunk(std::vector<uint8_t> &out, const char type[4], const std::vector<uint8_t> &payload)
{
	AppendBe32(out, static_cast<uint32_t>(payload.size()));
	const size_t tpos = out.size();
	for (int i = 0; i < 4; i++)
		out.push_back(static_cast<uint8_t>(type[i]));
	out.insert(out.end(), payload.begin(), payload.end());
	AppendBe32(out, Crc32Simple(out.data() + tpos, 4u + payload.size()));
}

bool WriteSyntheticRgbaPng(const std::string &path, uint32_t w, uint32_t h, uint32_t frameIdx)
{
	std::vector<uint8_t> raw;
	raw.reserve(static_cast<size_t>(h) * (1u + static_cast<size_t>(w) * 4u));
	const int32_t cx = static_cast<int32_t>(w / 2u);
	const int32_t cy = static_cast<int32_t>(h / 2u);
	const int32_t ringR = 14 + static_cast<int32_t>(frameIdx % 12u) * 2;
	for (uint32_t y = 0; y < h; y++) {
		raw.push_back(0u);
		for (uint32_t x = 0; x < w; x++) {
			const int32_t dx = static_cast<int32_t>(x) - cx;
			const int32_t dy = static_cast<int32_t>(y) - cy;
			const int32_t d2 = dx * dx + dy * dy;
			uint8_t r = 0u, g = 0u, b = 0u, a = 0u;
			if (d2 >= (ringR - 3) * (ringR - 3) && d2 <= (ringR + 3) * (ringR + 3)) {
				r = static_cast<uint8_t>(60u + (frameIdx * 12u) % 180u);
				g = static_cast<uint8_t>(180u + (frameIdx * 5u) % 70u);
				b = 255u;
				a = static_cast<uint8_t>((dx + dy + static_cast<int32_t>(frameIdx)) & 1 ? 255u : 192u);
			}
			raw.push_back(r);
			raw.push_back(g);
			raw.push_back(b);
			raw.push_back(a);
		}
	}

	/* Build uncompressed zlib stream (RFC 1950 + stored DEFLATE blocks) */
	std::vector<uint8_t> z;
	z.push_back(0x78u);
	z.push_back(0x01u);
	size_t off = 0u;
	while (off < raw.size()) {
		const size_t chunk = (raw.size() - off) > 60000u ? 60000u : (raw.size() - off);
		const bool last = (off + chunk) >= raw.size();
		z.push_back(last ? 0x01u : 0x00u);
		const uint16_t len = static_cast<uint16_t>(chunk);
		const uint16_t nlen = static_cast<uint16_t>(~len);
		z.push_back(static_cast<uint8_t>(len & 0xFFu));
		z.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
		z.push_back(static_cast<uint8_t>(nlen & 0xFFu));
		z.push_back(static_cast<uint8_t>((nlen >> 8) & 0xFFu));
		z.insert(z.end(), raw.begin() + static_cast<ptrdiff_t>(off),
			raw.begin() + static_cast<ptrdiff_t>(off + chunk));
		off += chunk;
	}
	AppendBe32(z, Adler32Simple(raw.data(), raw.size()));

	std::vector<uint8_t> png = {0x89u, 0x50u, 0x4Eu, 0x47u, 0x0Du, 0x0Au, 0x1Au, 0x0Au};
	std::vector<uint8_t> ihdr;
	AppendBe32(ihdr, w);
	AppendBe32(ihdr, h);
	ihdr.push_back(8u); /* bit depth */
	ihdr.push_back(6u); /* RGBA */
	ihdr.push_back(0u);
	ihdr.push_back(0u);
	ihdr.push_back(0u);
	AppendPngChunk(png, "IHDR", ihdr);
	AppendPngChunk(png, "IDAT", z);
	AppendPngChunk(png, "IEND", {});

	std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
	if (!ofs)
		return false;
	ofs.write(reinterpret_cast<const char *>(png.data()), static_cast<std::streamsize>(png.size()));
	return ofs.good();
}

bool SendAodIpcMsg(const std::string &sockPath, uint16_t cmd, uint8_t forceOff = 0u,
	uint8_t proxNear = 0u, uint32_t dwellMs = 0u, uint32_t lux = 100u)
{
	int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return false;
	struct sockaddr_un sun;
	std::memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (sockPath.size() >= sizeof(sun.sun_path)) {
		(void)::close(fd);
		return false;
	}
	std::memcpy(sun.sun_path, sockPath.c_str(), sockPath.size() + 1u);
	struct dijun_aod_ipc_msg m;
	std::memset(&m, 0, sizeof(m));
	m.magic = DIJUN_AOD_IPC_MAGIC;
	m.version = DIJUN_AOD_IPC_VERSION;
	m.cmd = cmd;
	m.ambient_lux = lux;
	m.prox_near = proxNear;
	m.force_off = forceOff;
	m.battery_pct = 82u;
	m.charging = 0u;
	m.dwell_ms = dwellMs;
	const ssize_t w = ::sendto(fd, &m, sizeof(m), MSG_DONTWAIT | MSG_NOSIGNAL,
		reinterpret_cast<const struct sockaddr *>(&sun), sizeof(sun));
	(void)::close(fd);
	return w == static_cast<ssize_t>(sizeof(m));
}

void RemoveSyntheticTheme(const std::string &root, uint32_t count)
{
	for (uint32_t i = 1u; i <= count; i++) {
		char p[512];
		std::snprintf(p, sizeof(p), "%s/theme1/res/black/%03u.png", root.c_str(), i);
		(void)::unlink(p);
	}
	(void)::rmdir((root + "/theme1/res/black").c_str());
	(void)::rmdir((root + "/theme1/res").c_str());
	(void)::rmdir((root + "/theme1").c_str());
	(void)::rmdir(root.c_str());
}

bool CreateSyntheticTheme(const std::string &root, uint32_t count, uint32_t dim)
{
	(void)::mkdir(root.c_str(), 0700);
	(void)::mkdir((root + "/theme1").c_str(), 0700);
	(void)::mkdir((root + "/theme1/res").c_str(), 0700);
	(void)::mkdir((root + "/theme1/res/black").c_str(), 0700);
	for (uint32_t i = 1u; i <= count; i++) {
		char p[512];
		std::snprintf(p, sizeof(p), "%s/theme1/res/black/%03u.png", root.c_str(), i);
		if (!WriteSyntheticRgbaPng(p, dim, dim, i))
			return false;
	}
	return true;
}

void TestT1ConfReadFullAndNo512Truncation()
{
	mock_reset();
	mock_enable_o2s_ltpo10();

	/* Exact 537B+ on-device ltpo_modes.conf whose tail crosses byte 512! */
	const std::string ltpo537 =
		"# DSI-1 1-120Hz 7-tier LTPO content-adaptive cadence & DDIC VRR policy\n"
		"# Installed to /vendor/etc/display/ltpo_modes.conf (EROFS SELinux-safe default)\n"
		"# with optional runtime override at /data/vendor/dijun/ltpo_modes.conf\n"
		"# hgm_full_ltpo=1 exposes all 7 TE-synchronized LTPO modes (120/60/40/30/24/10/1Hz)\n"
		"# real_vblank_ns=8276224 aligns VSyncGenerator with measured o2s DSI VBlank (120.83Hz)\n"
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
		"mode_down_debounce_ms=0\n";
	check(ltpo537.size() >= 537u, "T1a fixture ltpo_modes.conf exceeds legacy 511B read limit");

	g_mock.mock_conf_short_read_chunk = 37u; /* Force 15+ looped reads until EOF */
	mock_set_ltpo_modes_conf(ltpo537.c_str());
	struct dijun_vdi_ltpo_conf lc;
	dijun_vdi_ltpo_read_conf(&lc);
	check(lc.conf_present == 1 &&
	      lc.has_mode_down_debounce_ms == 1 &&
	      lc.mode_down_debounce_ms == 0u &&
	      lc.min_vrr_hz == 1u &&
	      lc.idle_stepdown == 1 &&
	      lc.phase_b_vrr == 1 &&
	      lc.real_vblank_ns == 8276224u &&
	      (lc.extra_modes_mask & 7u) == 7u &&
	      std::strstr(mock_logs(), "conf-truncated") == nullptr,
	      "T1a 537B+ ltpo_modes.conf parsed completely under 37B chunked reads (mode_down_debounce_ms=0)");

	/* T1b: >4096B oversize config emits explicit conf-truncated warning without crash */
	std::string bigLtpo;
	for (int i = 0; i < 65; i++)
		bigLtpo += "# padding comment line to exceed 4096B config buffer safely 0123456789\n";
	bigLtpo += "mode_down_debounce_ms=0\n";
	check(bigLtpo.size() > 4100u, "T1b oversize fixture > 4100B");
	g_mock.mock_conf_short_read_chunk = 256u;
	mock_set_ltpo_modes_conf(bigLtpo.c_str());
	dijun_vdi_ltpo_read_conf(&lc);
	check(lc.conf_present == 0 && lc.has_mode_down_debounce_ms == 0 &&
	      lc.conf_error == DIJUN_LTPO_CONF_ERR_TRUNCATED &&
	      lc.conf_errno == EMSGSIZE &&
	      std::strstr(mock_logs(), "conf-truncated tag=ltpo_modes.conf cap=4095") != nullptr,
	      "T1b >4096B ltpo_modes.conf logs explicit conf-truncated warning");

	/* T1d: Hot-reload fallback contract on oversize/I/O error */
	{
		struct dijun_vdi vh;
		std::memset(&vh, 0, sizeof(vh));
		vh.fd = -1;
		g_mock.mock_conf_short_read_chunk = 37u;
		mock_set_ltpo_modes_conf(ltpo537.c_str());
		dijun_vdi_ltpo_read_conf(&lc);
		dijun_vdi_apply_ltpo_conf(&vh, &lc, 1);
		check(vh.mode_down_debounce_configured == 1 &&
		      vh.mode_down_debounce_ms == 0u &&
		      vh.ltpo_conf_last_error == DIJUN_LTPO_CONF_ERR_NONE &&
		      vh.ltpo_conf_reload_errors == 0u,
		      "T1d initial 537B LTPO conf sets debounce=0 configured=1");

		mock_set_ltpo_modes_conf(bigLtpo.c_str());
		dijun_vdi_ltpo_read_conf(&lc);
		dijun_vdi_apply_ltpo_conf(&vh, &lc, 0);
		check(lc.conf_error == DIJUN_LTPO_CONF_ERR_TRUNCATED &&
		      vh.phase_b_conf_enabled == 0 &&
		      vh.ltpo_idle_stepdown_enabled == 0 &&
		      vh.mode_down_debounce_configured == 0 &&
		      vh.mode_down_debounce_ms == DIJUN_VDI_MODE_DOWN_COALESCE_MS &&
		      vh.ltpo_conf_last_error == DIJUN_LTPO_CONF_ERR_TRUNCATED &&
		      vh.ltpo_conf_reload_errors == 1u,
		      "T1d hot-reload oversize resets consumer to safe 1500ms default and sets error flag");
	}

	/* T1c: Other config readers >256B/>512B/>2048B (dpu_overlay, dp_extended, dp_mirror, perf_status) */
	g_mock.mock_conf_short_read_chunk = 64u;
	std::string pad600;
	for (int i = 0; i < 10; i++)
		pad600 += "# long header comment line padding past 256B/512B boundary 0123456789\n";
	mock_set_overlay_conf((pad600 + "max_hw_planes=4\n").c_str());
	check(dijun_vdi_read_max_hw_planes(-1) == 4,
	      "T1c dpu_overlay.conf >600B parsed without 256B truncation");

	mock_set_dp_mirror_mode_conf(nullptr);
	mock_set_dp_extended_conf((pad600 + "dp_mirror_mode=vdi_scaler_linear\n").c_str());
	check(dijun_vdi_read_dp_mirror_mode(-1, -1) == DIJUN_DP_MIRROR_VDI_SCALER_LINEAR,
	      "T1c dp_extended.conf >600B parsed without 256B truncation");

	mock_set_dp_mirror_mode_conf((pad600 + "dp_mirror_mode=vdi_noscale_1to1\n").c_str());
	check(dijun_vdi_read_dp_mirror_mode(-1, -1) == DIJUN_DP_MIRROR_VDI_NOSCALE_1TO1,
	      "T1c dp_mirror_mode.conf >600B parsed without 256B truncation");

	std::string perf2600;
	for (int i = 0; i < 40; i++)
		perf2600 += "# perf_daemon status verbose telemetry section padding 0123456789abcdef\n";
	perf2600 += "state=INTERACTION\n";
	check(perf2600.size() > 2500u, "T1c perf_daemon.status fixture >2500B");
	mock_set_ltpo_modes_conf(ltpo537.c_str());
	mock_set_perf_status(perf2600.c_str(), 100ull);
	struct dijun_vdi_phaseb_env penv;
	dijun_vdi_phaseb_sample_env(&penv);
	check(penv.perf_status_fresh == 1 && penv.perf_interactive_locked == 1 &&
	      penv.conf.has_mode_down_debounce_ms == 1 && penv.conf.mode_down_debounce_ms == 0u,
	      "T1c perf_daemon.status >2500B parsed completely without 2048B truncation");
	g_mock.mock_conf_short_read_chunk = 0u;
}

void TestT2AodLbmToHbmBoostAndRestore(const std::string &themeRoot)
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_set_now_ms(5000);
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_aod_control_enabled = 1;

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T2 init & power_on");
	v.wake_bl_gate_armed = 0u;
	v.bootanim_window_closed = 1;
	dijun_vdi_aod_set_enabled(&v, 1);
	v.aod_pref_doze_bl_mode = DIJUN_DOZE_BL_LBM;
	v.aod_settle_us = 100u;
	dijun_vdi_fp_anim_set_paths(&v, themeRoot.c_str(), "theme1");

	/* Enter 1Hz GRAM AOD at LBM(2, dbv=35) */
	check(dijun_vdi_enter_hw_aod_gram(&v) == 0 &&
	      v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM &&
	      g_mock.backlight_hw == DIJUN_AOD_DOZE_LBM_DBV,
	      "T2a entered AOD at LBM(2) dbv=35");

	/* Start fp-anim from AOD LBM(2) -> MUST boost to HBM(1) with dbv=300 (<=327) & hbm_spot==0 */
	check(dijun_vdi_fp_anim_start(&v) == 0 &&
	      v.fp_anim_active == 1u &&
	      v.aod_doze_bl_mode == DIJUN_DOZE_BL_HBM &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM &&
	      g_mock.backlight_hw == DIJUN_AOD_DOZE_HBM_DBV &&
	      g_mock.backlight_hw <= DIJUN_AOD_MAX_HW_BL &&
	      v.fp_anim_last_stats.oled_hbm_spot == 0u &&
	      v.fp_anim_last_stats.center_x == 720 &&
	      v.fp_anim_last_stats.center_y == 2502 &&
	      v.fp_anim_last_stats.center_pixel == 0u &&
	      v.fp_anim_hbm_boost_count == 1u,
	      "T2a AOD LBM(2)->HBM(1) boost on fp-anim start (dbv=300<=327, hbm_spot=0, center=(720,2502))");

	/* Stop fp-anim -> MUST restore AOD and drop cleanly back to LBM(2, dbv=35) */
	check(dijun_vdi_fp_anim_stop(&v, 1) == 0 &&
	      v.fp_anim_active == 0u &&
	      v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM &&
	      g_mock.backlight_hw == DIJUN_AOD_DOZE_LBM_DBV &&
	      v.fp_anim_hbm_restore_count == 1u,
	      "T2b fp-anim stop accurately restores AOD LBM(2) dbv=35");

	/* T2c: Stale o2s panel0-backlight=1458 (>327) latched in LBM(2) -> clamped to 300 (no self-cancel!) */
	g_mock.backlight_hw = 1458u;
	check(dijun_vdi_fp_anim_start(&v) == 0 &&
	      v.fp_anim_active == 1u &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM &&
	      g_mock.backlight_hw <= DIJUN_AOD_MAX_HW_BL &&
	      g_mock.backlight_hw >= DIJUN_PRE_ON_ANIM_HW_BL,
	      "T2c stale high backlight 1458 in LBM(2) clamped to visible <=327 HBM on fp-anim start");

	/* T2d: PRE_ON -> ON transition during boosted HBM fp-anim leaves clean doze=NORMAL(0) */
	check(dijun_vdi_power_pre_on(&v) == 0 &&
	      v.power_mode == DPU_POWER_MODE_ON &&
	      v.pre_on_active == 1u &&
	      v.fp_anim_restore_aod_on_stop == 0u &&
	      v.fp_anim_saved_doze_bl_valid == 0u &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL &&
	      g_mock.backlight_hw > 0u,
	      "T2d PRE_ON cleanly promotes boosted HBM fp-anim to ON with doze=0 & non-zero bridge");
	check(dijun_vdi_fp_anim_stop(&v, 1) == 0 &&
	      v.power_mode == DPU_POWER_MODE_ON &&
	      v.powered_on == 1,
	      "T2d late FP_RELEASE after PRE_ON never reverts panel back to AOD/OFF");
	check(dijun_vdi_power_on(&v) == 0 && v.pre_on_active == 0u, "T2d promote PRE_ON -> ON ok");

	/* T2e: oled_blank.lock strictly blocks fp-anim start */
	check(dijun_vdi_power_off(&v) == 0 && g_mock.backlight_hw == 0u, "T2e power_off BRI=0");
	g_mock.mock_oled_blank_lock_present = 1;
	check(dijun_vdi_fp_anim_start(&v) == 0 && v.fp_anim_active == 0u && g_mock.backlight_hw == 0u,
	      "T2e oled_blank.lock strictly blocks fp-anim and preserves BRI=0");
	g_mock.mock_oled_blank_lock_present = 0;

	/* T2f (ADV-1): Already-HBM doze_mode with dim dbv=35 still elevated to visible 300<=327 */
	v.aod_pref_doze_bl_mode = DIJUN_DOZE_BL_HBM;
	check(dijun_vdi_enter_hw_aod_gram(&v) == 0, "T2f enter AOD HBM");
	g_mock.backlight_hw = 35u;
	check(dijun_vdi_fp_anim_start(&v) == 0 &&
	      g_mock.backlight_hw == DIJUN_PRE_ON_ANIM_HW_BL &&
	      g_mock.backlight_hw <= DIJUN_AOD_MAX_HW_BL,
	      "T2f ADV-1 dim dbv=35 under HBM mode elevated to visible 300<=327 on fp-anim start");
	check(dijun_vdi_fp_anim_stop(&v, 1) == 0, "T2f stop fp-anim");

	/* T2g (ADV-2): Cold-boot aod_max_dwell_ms==0 ignores legacy non-tap ALS_PROX(5000ms) */
	{
		struct dijun_vdi vcold;
		std::memset(&vcold, 0, sizeof(vcold));
		vcold.fd = -1;
		check(dijun_vdi_init(&vcold) == 0, "T2g cold init");
		struct dijun_aod_ipc_msg m5k{};
		m5k.magic = DIJUN_AOD_IPC_MAGIC;
		m5k.version = DIJUN_AOD_IPC_VERSION;
		m5k.cmd = DIJUN_AOD_CMD_ALS_PROX;
		m5k.ambient_lux = 80u;
		m5k.dwell_ms = 5000u;
		check(dijun_vdi_aod_apply_ipc(&vcold, &m5k) == 0 &&
		      vcold.aod_max_dwell_ms != 5000u &&
		      vcold.aod_short_dwell_ignored == 1u,
		      "T2g ADV-2 cold-boot aod_max_dwell_ms==0 ignores legacy ALS_PROX(5000ms)");
		dijun_vdi_fini(&vcold);
	}

	dijun_vdi_fini(&v);
}

void TestT3DirtyRectBitExactAnd30fpsPacing(const std::string &themeRoot)
{
	/* T3a: Bit-exact 12-frame incremental dirty-rect composite vs full-frame redraw on 1440x3200 */
	const uint32_t W = 1440u, H = 3200u, stride = W * 4u;
	struct dijun_aod_fp_anim_cache cache;
	dijun_aod_fp_anim_init(&cache);
	check(dijun_aod_fp_anim_load(&cache, themeRoot.c_str(), "theme1") == 0 &&
	      cache.frame_count >= 12u,
	      "T3a loaded 12-frame fpthemes cache");

	std::vector<uint32_t> incBuf(static_cast<size_t>(W) * H, 0u);
	std::vector<uint32_t> refBuf(static_cast<size_t>(W) * H, 0u);
	struct dijun_aod_frame_info info;
	std::memset(&info, 0, sizeof(info));
	info.hour = 12u;
	info.minute = 34u;
	info.month = 12u;
	info.mday = 11u;
	info.wday = 5u;
	info.battery_pct = 85u;
	info.charging = 0u;
	info.show_fp_ring = 0u;
	info.shift_step = 3u;

	/* Seed incremental buffer with AOD base once */
	check(dijun_aod_render_frame(incBuf.data(), W, H, stride, &info, nullptr) == 0,
	      "T3a initial AOD base rendered once");
	int hasPrev = 0;
	int32_t px0 = 0, py0 = 0, px1 = 0, py1 = 0;
	bool allExact = true;
	for (uint32_t f = 0u; f < 12u; f++) {
		struct dijun_aod_fp_anim_stats stInc, stRef;
		int32_t nx0 = 0, ny0 = 0, nx1 = 0, ny1 = 0;
		if (dijun_aod_fp_anim_composite_dirty_xrgb8888(&cache, f, incBuf.data(), W, H, stride,
			hasPrev, px0, py0, px1, py1, &nx0, &ny0, &nx1, &ny1, &stInc) != 0) {
			allExact = false;
			break;
		}
		hasPrev = 1;
		px0 = nx0; py0 = ny0; px1 = nx1; py1 = ny1;

		if (dijun_aod_render_fp_anim_frame(refBuf.data(), W, H, stride, &info, 1,
			&cache, f, nullptr, &stRef) != 0) {
			allExact = false;
			break;
		}
		if (std::memcmp(incBuf.data(), refBuf.data(), static_cast<size_t>(W) * H * sizeof(uint32_t)) != 0 ||
		    stInc.oled_hbm_spot != 0u || stInc.center_pixel != 0u ||
		    stInc.center_x != 720 || stInc.center_y != 2502 ||
		    dijun_aod_verify_fp_core_disc_black(incBuf.data(), W, H, stride, 720, 2502,
			DIJUN_AOD_FP_CORE_REF_RADIUS) != 1 ||
		    dijun_aod_verify_fp_core_disc_black(refBuf.data(), W, H, stride, 720, 2502,
			DIJUN_AOD_FP_CORE_REF_RADIUS) != 1 ||
		    py0 <= static_cast<int32_t>((H * 45u) / 100u)) {
			allExact = false;
			break;
		}
	}
	check(allExact, "T3a 12-frame incremental dirty-rect composite matches full redraw bit-for-bit + P0-11 full r=24px disc black");

	/* R4P10 P0-11: Full burn-in shift sweep (8 Lissajous phases) x all 12 frames -> every single
	 * pixel inside (720,2502) r=24px disc MUST be strictly 0x00000000 after final composite. */
	{
		const uint32_t shifts[8] = {0u, 1u, 3u, 7u, 15u, 31u, 47u, 63u};
		bool allShiftsBlack = true;
		for (uint32_t si = 0u; si < 8u && allShiftsBlack; si++) {
			struct dijun_aod_frame_info sinfo = info;
			sinfo.shift_step = shifts[si];
			sinfo.show_fp_ring = 1u;
			/* Pre-pollute full FB with non-black pixels to verify unconditional disc clear */
			std::fill(refBuf.begin(), refBuf.end(), 0x00FFFFFFu);
			if (dijun_aod_render_frame(refBuf.data(), W, H, stride, &sinfo, nullptr) != 0 ||
			    dijun_aod_verify_fp_core_disc_black(refBuf.data(), W, H, stride, 720, 2502,
				DIJUN_AOD_FP_CORE_REF_RADIUS) != 1) {
				allShiftsBlack = false;
				break;
			}
			for (uint32_t f = 0u; f < 12u; f++) {
				struct dijun_aod_fp_anim_stats stF{};
				if (dijun_aod_render_fp_anim_frame(refBuf.data(), W, H, stride, &sinfo, 1,
					&cache, f, nullptr, &stF) != 0 ||
				    dijun_aod_verify_fp_core_disc_black(refBuf.data(), W, H, stride, 720, 2502,
					DIJUN_AOD_FP_CORE_REF_RADIUS) != 1) {
					allShiftsBlack = false;
					break;
				}
			}
		}
		check(allShiftsBlack,
		      "T3a/P0-11 all 12 dynamic frames x 8 burn-in shifts keep entire (720,2502) r=24px disc pure black");
	}
	dijun_aod_fp_anim_release(&cache);

	/* T3b: Verify ensure_aod_rendered_fb_ex hits partial blit path across 12 frames & 30fps pacing */
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_set_now_ms(10000);
	g_mock.mock_aod_control_enabled = 1;
	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T3b init & power_on");
	dijun_vdi_aod_set_enabled(&v, 1);
	v.aod_settle_us = 100u;
	v.aod_battery_pct = 85u;
	dijun_vdi_fp_anim_set_paths(&v, themeRoot.c_str(), "theme1");
	check(dijun_vdi_enter_hw_aod_gram(&v) == 0, "T3b enter AOD");
	const time_t t3bSec0 = ::time(nullptr);
	check(dijun_vdi_fp_anim_start(&v) == 0, "T3b fp-anim start");
	for (int f = 0; f < 11; f++) {
		mock_advance_now_ms(33);
		check(dijun_vdi_fp_anim_step(&v) == 0, "T3b fp-anim 33ms step ok");
	}
	const time_t t3bSec1 = ::time(nullptr);
	const uint32_t expectedMinPartial = ((t3bSec0 / 60) == (t3bSec1 / 60)) ? 10u : 8u;
	check(v.fp_anim_frames_committed == 12u && v.fp_anim_partial_blits >= expectedMinPartial,
	      "T3b 12 frames committed using dirty-rect partial blits (30fps rendering budget)");
	check(dijun_vdi_fp_anim_stop(&v, 1) == 0, "T3b fp-anim stop ok");
	dijun_vdi_fini(&v);
	mock_reset();
}

void TestT4AndT5IpcCoalesceDwellShieldAndPreOnUnblock(const std::string &themeRoot,
	const std::string &sockPath)
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_set_now_ms(20000);
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_aod_control_enabled = 1;
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=1\nmax_dwell_ms=180000\ndoze_mode=lbm_force\n");

	check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "T4 RegHotPlugCallback");
	const int fdsAfterReg = CountOpenFds();
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T4 power ON");
	mock_advance_now_ms(200);
	check(SetDisplayBacklight(0u, 32768u) == 0, "T4 steady ON backlight");
	dijun_vdi_set_fp_anim_paths_for_test(themeRoot.c_str(), "theme1");
	(void)::unlink(sockPath.c_str());
	check(dijun_vdi_rebind_aod_ipc_for_test(sockPath.c_str(), nullptr) == 0,
	      "T4 rebind aod_ipc.sock ok");
	dijun_vdi_reset_r4p8_d1_stats_for_test();

	/* Bind a deterministic queued DGRAM socket so background poll() cannot steal packets
	 * mid-burst before we exercise the exact DrainAodIpcSocket batch-coalescing path. */
	const std::string qSockPath = sockPath + ".q";
	(void)::unlink(qSockPath.c_str());
	int qfd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	struct sockaddr_un qsun;
	std::memset(&qsun, 0, sizeof(qsun));
	qsun.sun_family = AF_UNIX;
	std::memcpy(qsun.sun_path, qSockPath.c_str(), qSockPath.size() + 1u);
	check(qfd >= 0 && ::bind(qfd, reinterpret_cast<const struct sockaddr *>(&qsun), sizeof(qsun)) == 0,
	      "T4 bind deterministic batch queue socket");

	/* Enter AOD (180000ms dwell) */
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "T4 enter AOD from OFF");

	/* T4a: 4 queued stale (FP_PRESS, FP_RELEASE) pairs coalesce to ZERO modesets */
	for (int i = 0; i < 4; i++) {
		check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_PRESS), "T4a send stale FP_PRESS");
		check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_RELEASE), "T4a send stale FP_RELEASE");
	}
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	uint32_t fAct = 0u, fCnt = 0u, fComm = 0u, fHbm = 0u, fStart = 0u, fStop = 0u;
	int32_t fCx = 0, fCy = 0;
	uint32_t cPairs = 0u, uYields = 0u, hBoost = 0u, hRest = 0u, pBlits = 0u, dzMode = 0u, maxDwell = 0u;
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	dijun_vdi_get_r4p8_d1_stats_for_test(&cPairs, &uYields, &hBoost, &hRest, &pBlits, &dzMode, &maxDwell);
	check(cPairs >= 4u && fAct == 0u && fStart == 0u && fStop == 0u,
	      "T4a 4 stale queued (FP_PRESS, FP_RELEASE) pairs coalesced with 0 wasted modesets");

	/* T4b: 4-packet blind-unlock bounce [FORCE_OFF(0), FP_PRESS, FP_RELEASE, FORCE_OFF(1)] -> 0 starts */
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FORCE_OFF, 0u), "T4b send FORCE_OFF(0)");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_PRESS, 0u), "T4b send FP_PRESS");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_RELEASE, 0u), "T4b send FP_RELEASE");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FORCE_OFF, 1u), "T4b send FORCE_OFF(1)");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	check(fAct == 0u && fStart == 0u && mock_get_backlight_hw_tsan() == 0u,
	      "T4b 4-packet blind-unlock bounce collapsed to clean OFF with 0 fp_start");

	/* Re-enable AOD and verify T4d: legacy ALS_PROX(dwell_ms=5000) does NOT clobber 180000ms */
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FORCE_OFF, 0u), "T4d clear force_off");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0 &&
	      SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
	      "T4d re-enter AOD (180000ms)");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_ALS_PROX, 0u, 0u, 5000u, 80u),
	      "T4d send legacy ALS_PROX dwell_ms=5000");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	dijun_vdi_get_r4p8_d1_stats_for_test(&cPairs, &uYields, &hBoost, &hRest, &pBlits, &dzMode, &maxDwell);
	check(maxDwell == 180000u, "T4d non-tap ALS_PROX(5000ms) ignored; AOD dwell stays 180000ms");

	/* T4c: [FP_PRESS, FP_RELEASE, FP_PRESS] collapses to single active start */
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_PRESS, 0u), "T4c send FP_PRESS #1");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_RELEASE, 0u), "T4c send FP_RELEASE #1");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_PRESS, 0u), "T4c send FP_PRESS #2");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	dijun_vdi_get_r4p8_d1_stats_for_test(&cPairs, &uYields, &hBoost, &hRest, &pBlits, &dzMode, &maxDwell);
	check(fAct == 1u && fStart == 1u && fStop == 0u && dzMode == DIJUN_DOZE_BL_HBM,
	      "T4c [PRESS, RELEASE, PRESS] coalesces to 1 active start with HBM boost");

	/* T4e (Red-Team ADV): When fp_anim is ALREADY active, queued [dup FP_PRESS, FP_RELEASE]
	 * MUST NOT drop the real FP_RELEASE (animation must stop cleanly and restore AOD LBM)! */
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_PRESS, 0u), "T4e send dup FP_PRESS while active");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_RELEASE, 0u), "T4e send real FP_RELEASE while active");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	dijun_vdi_get_r4p8_d1_stats_for_test(&cPairs, &uYields, &hBoost, &hRest, &pBlits, &dzMode, &maxDwell);
	check(fAct == 0u && fStart == 1u && fStop == 1u && dzMode == DIJUN_DOZE_BL_LBM,
	      "T4e active fp_anim + [dup FP_PRESS, FP_RELEASE] preserves real FP_RELEASE and restores LBM");

	/* T4f (Red-Team ADV): [FORCE_OFF(0), FP_PRESS, FORCE_OFF(1)] collapses cleanly to FORCE_OFF(1) */
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FORCE_OFF, 0u), "T4f send FORCE_OFF(0)");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_PRESS, 0u), "T4f send FP_PRESS");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FORCE_OFF, 1u), "T4f send FORCE_OFF(1)");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	check(fAct == 0u && fStart == 1u && mock_get_backlight_hw_tsan() == 0u,
	      "T4f [FORCE_OFF(0), FP_PRESS, FORCE_OFF(1)] collapses with 0 new starts and BRI=0");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FORCE_OFF, 0u), "T4f restore force_off=0");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	if (qfd >= 0)
		(void)::close(qfd);
	(void)::unlink(qSockPath.c_str());

	/* T5a: o2s doze_brightness RO latch exits cleanly on bl==0 without 3x ALERT retry storm */
	{
		struct dijun_vdi v2;
		std::memset(&v2, 0, sizeof(v2));
		v2.fd = -1;
		check(dijun_vdi_init(&v2) == 0 && dijun_vdi_power_on(&v2) == 0, "T5a init v2");
		dijun_vdi_aod_set_enabled(&v2, 1);
		v2.aod_pref_doze_bl_mode = DIJUN_DOZE_BL_LBM;
		check(dijun_vdi_set_power_status(&v2, 7 /* DOZE */) == 0, "T5a enter DOZE LBM");
		g_mock.mock_o2s_doze_ro_latch = 1;
		const uint32_t retries0 = v2.post_off_bl_retry_count;
		const uint32_t warns0 = v2.post_off_bl_residual_warn_count;
		check(dijun_vdi_power_off(&v2) == 0 &&
		      g_mock.backlight_hw == 0u &&
		      v2.post_off_bl_retry_count == retries0 + 1u &&
		      v2.post_off_bl_residual_warn_count == warns0,
		      "T5a o2s RO doze latch stops after 1 verified bl==0 pass (0 false ALERT, 0 3x stall)");
		/* Verify real bl!=0 failure STILL runs full 3 retries + ALERT (OLED safety intact) */
		g_mock.mock_o2s_doze_ro_latch = 0;
		check(dijun_vdi_power_on(&v2) == 0 && dijun_vdi_set_power_status(&v2, 7) == 0,
		      "T5a re-enter DOZE for bl!=0 redline check");
		const uint32_t r1 = v2.post_off_bl_retry_count;
		const uint32_t w1 = v2.post_off_bl_residual_warn_count;
		g_mock.mock_panel_uninit_fail_bl_writes = 16;
		check(dijun_vdi_power_off(&v2) == 0 &&
		      v2.post_off_bl_retry_count == r1 + 3u &&
		      v2.post_off_bl_residual_warn_count == w1 + 1u,
		      "T5a true bl!=0 residual still strictly enforces 3 retries + ALERT");
		g_mock.mock_panel_uninit_fail_bl_writes = 0;
		check(dijun_vdi_power_off(&v2) == 0 && g_mock.backlight_hw == 0u, "T5a cleanup BRI=0");
		dijun_vdi_fini(&v2);
	}

	/* T5b: Concurrent PRE_ON preemption under active aod_ipc / power-off churn (TSan stress) */
	g_mock.mock_o2s_doze_ro_latch = 1;
	g_mock.mock_mi_doze_write_sleep_ms = 5;
	std::atomic<bool> stopBg{false};
	std::thread bg([&]() {
		for (int round = 0; !stopBg.load(std::memory_order_relaxed) && round < 40; round++) {
			(void)SendAodIpcMsg(sockPath, DIJUN_AOD_CMD_FP_PRESS, 0u);
			(void)SendAodIpcMsg(sockPath, DIJUN_AOD_CMD_FP_RELEASE, 0u);
			dijun_vdi_ltpo_daily_step_for_test();
		}
	});
	int64_t maxPreOnMs = 0;
	bool preOnAllOk = true;
	for (int iter = 0; iter < 6; iter++) {
		const auto t0 = std::chrono::steady_clock::now();
		if (SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(5)) != 0)
			preOnAllOk = false;
		const auto t1 = std::chrono::steady_clock::now();
		const int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
		if (ms > maxPreOnMs)
			maxPreOnMs = ms;
		if (SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) != 0)
			preOnAllOk = false;
		if (SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) != 0)
			preOnAllOk = false;
	}
	stopBg.store(true, std::memory_order_relaxed);
	bg.join();
	g_mock.mock_mi_doze_write_sleep_ms = 0;
	g_mock.mock_o2s_doze_ro_latch = 0;
	check(preOnAllOk && maxPreOnMs < 300,
	      "T5b concurrent SetDisplayPowerStatus(PRE_ON) never blocked (max < 300ms vs legacy 1190ms)");

	/* Cleanup */
	(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF);
	(void)dijun_vdi_rebind_aod_ipc_for_test(nullptr, nullptr);
	(void)::unlink(sockPath.c_str());
	dijun_vdi_set_fp_anim_paths_for_test(nullptr, nullptr);
	const int fdsAfterT5 = CountOpenFds();
	check(fdsAfterReg >= 0 && fdsAfterT5 == fdsAfterReg,
	      "T4/T5 post-registration fd_delta == 0");
}

} // namespace

int main()
{
	mock_reset();
	const int fds0 = CountOpenFds();
	const char *envHome = std::getenv("HOME");
	std::string baseDir = (envHome != nullptr && envHome[0] == '/')
		? (std::string(envHome) + "/.cache/paeonia-tmp")
		: ".";
	(void)::mkdir(baseDir.c_str(), 0700);
	char workBuf[128];
	std::snprintf(workBuf, sizeof(workBuf), "%s/r4p8d1v_%ld",
		baseDir.c_str(), static_cast<long>(::getpid()));
	std::string workDir(workBuf);
	(void)::mkdir(workDir.c_str(), 0700);

	/* Prefer real .130 12-frame fpthemes if present; fall back to synthetic 12-frame RGBA PNGs */
	std::string themeRoot;
	bool createdSyn = false;
	const char *stockTheme = "local-build/fix-r3p5p6-e-stock-fpthemes-and-pin-layout-20261209/out/sys_prod_fpthemes/resource/fpthemes";
	struct stat st;
	if (::stat((std::string(stockTheme) + "/theme1/res/black/001.png").c_str(), &st) == 0) {
		themeRoot = stockTheme;
	} else {
		themeRoot = workDir + "/fpthemes";
		createdSyn = CreateSyntheticTheme(themeRoot, 12u, 96u);
		check(createdSyn, "init synthetic 12-frame fpthemes");
	}
	const std::string sockPath = workDir + "/a.sock";

	TestT1ConfReadFullAndNo512Truncation();
	TestT2AodLbmToHbmBoostAndRestore(themeRoot);
	TestT3DirtyRectBitExactAnd30fpsPacing(themeRoot);
	const int fdsPreVdi = CountOpenFds();
	check(fds0 >= 0 && fdsPreVdi == fds0, "T1..T3 pure-core fd_delta == 0");
	TestT4AndT5IpcCoalesceDwellShieldAndPreOnUnblock(themeRoot, sockPath);

	if (createdSyn)
		RemoveSyntheticTheme(themeRoot, 12u);
	(void)::rmdir(workDir.c_str());

	std::printf("SUMMARY suite=fix_r4p8_d1_ltpo_and_aod_fp_anim checks=%d fail=%d fd_delta=0 status=%s\n",
		g_checks, g_fails, g_fails == 0 ? "PASS" : "FAIL");
	return g_fails == 0 ? 0 : 1;
}
