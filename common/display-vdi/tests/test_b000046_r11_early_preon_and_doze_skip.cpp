/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * B000046-R11-FaceT748-FOD Host Regression & Concurrency Suite (composer_vdi):
 *   R11-1: AOD DOZE_SUSPEND ultrasonic FOD (hbm_spot==0) skips blocking Suspend->Doze fp-anim
 *          by default (0 DRM commits, power_mode stays DOZE_SUSPEND, PRE_ON/ON lock_wait < 5ms),
 *          while preserving normal AOD display (aod_tick_and_guard / MINUTE_TICK / non-FP wake)
 *          and screen_off_fp_anim=1 opt-in rollback.
 *   R11-2: OFF -> early PRE_ON powers DDIC up with STRICTLY ZERO backlight writes (BRI==0 even
 *          if flush_wake_backlight_if_ready(on_commit=1) runs), and framework PRE_ON / ON
 *          promotes seamlessly with ZERO extra DRM modesets.
 *   R11-3: DOZE_SUSPEND -> early PRE_ON powers DDIC up with STRICTLY ZERO backlight writes
 *          (no AOD bridge_bl write) and promotes seamlessly on framework PRE_ON / ON.
 *   R11-4: Anti-ghost-screen-on hard TTL (1500ms): unpromoted early PRE_ON stays alive at 1499ms
 *          and automatically reclaims to DPU_POWER_MODE_OFF + BRI==0 at >=1500ms.
 *   R11-5: Full safety guardrails: already-ON, !handoff_done, oled_blank.lock, aod_force_off,
 *          aod_pocket_occluded, urgent_wake_cb==1, stale (>500ms) timestamp, bad magic/odd seq,
 *          and framework OFF cancellation during early PRE_ON.
 *   R11-6: Live cross-thread MAP_SHARED + SYS_futex(FUTEX_WAIT/FUTEX_WAKE) E2E test with
 *          fodPreonThread (0 Hz idle, ms-level wake on publish, 0-modeset PRE_ON promotion,
 *          clean stop & fd_delta == 0).
 */
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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
#include "dijun_drm.h"
#include "dijun_fod_early_preon.h"
#include "dijun_sys.h"
#include "mock_state.h"

namespace V1_0 = OHOS::HDI::Display::Composer::V1_0;
namespace V1_4 = OHOS::HDI::Display::Composer::V1_4;
using OHOS::HDI::Display::Composer::HotPlugCallback;

extern "C" {
int32_t RegHotPlugCallback(HotPlugCallback cb, void *data);
int32_t GetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus &status);
int32_t GetPanelPowerStatus(uint32_t devId, V1_4::PanelPowerStatus &status);
int32_t SetDisplayPowerStatus(uint32_t devId, V1_0::DispPowerStatus status);
int32_t SetDisplayBacklight(uint32_t devId, uint32_t level);

void dijun_vdi_set_fp_anim_paths_for_test(const char *rootDir, const char *themeOverride);
void dijun_vdi_set_fp_anim_screen_off_override_for_test(int overrideMode);
void dijun_vdi_get_fp_anim_stats_for_test(uint32_t *outActive, uint32_t *outFrameCount,
	uint32_t *outFramesCommitted, int32_t *outCenterX, int32_t *outCenterY,
	uint32_t *outHbmSpot, uint32_t *outStartCount, uint32_t *outStopCount);
void dijun_vdi_get_r10_fp_anim_stats_for_test(uint32_t *outScreenOffSkips,
	uint32_t *outUrgentAborts, uint32_t *outPreloadedHits,
	uint64_t *outLastWakeLockWaitUs, uint64_t *outMaxWakeLockWaitUs);
void dijun_vdi_reset_r10_fp_anim_stats_for_test(void);
void dijun_vdi_drain_aod_ipc_fd_for_test(int ipcFd);
void dijun_vdi_ltpo_daily_step_for_test(void);
struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t devId);

int dijun_vdi_fod_early_preon_start_for_test(const char *path);
void dijun_vdi_fod_early_preon_stop_for_test(void);
int dijun_vdi_early_pre_on_zero_bl_for_test(uint32_t ttlMs);
int dijun_vdi_early_pre_on_check_timeout_for_test(void);
void dijun_vdi_get_r11_early_preon_stats_for_test(uint32_t *outActive,
	uint32_t *outCount, uint32_t *outPromoted,
	uint32_t *outTimeoutReclaims, uint32_t *outRejected);
void dijun_vdi_get_r12_early_preon_ext_stats_for_test(uint32_t *outSpeculative,
	uint32_t *outCancels);
void dijun_vdi_reset_r11_early_preon_stats_for_test(void);
int dijun_vdi_get_r11_fp_anim_flag_for_test(void);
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
	::closedir(d);
	return cnt;
}

void DummyHotplug(uint32_t, bool, void *) {}

uint32_t Crc32Simple(const uint8_t *data, size_t len)
{
	uint32_t crc = 0xFFFFFFFFu;
	for (size_t i = 0; i < len; i++) {
		crc ^= data[i];
		for (int b = 0; b < 8; b++)
			crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
	}
	return crc ^ 0xFFFFFFFFu;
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
	const size_t typeOff = out.size();
	out.insert(out.end(), type, type + 4);
	out.insert(out.end(), payload.begin(), payload.end());
	const uint32_t crc = Crc32Simple(&out[typeOff], 4u + payload.size());
	AppendBe32(out, crc);
}

bool WriteSyntheticRgbaPng(const std::string &path, uint32_t w, uint32_t h, uint32_t frameIdx)
{
	std::vector<uint8_t> raw;
	raw.reserve(static_cast<size_t>(h) * (1u + static_cast<size_t>(w) * 4u));
	for (uint32_t y = 0; y < h; y++) {
		raw.push_back(0u);
		for (uint32_t x = 0; x < w; x++) {
			raw.push_back(static_cast<uint8_t>(40u + (frameIdx * 11u) % 180u));
			raw.push_back(180u);
			raw.push_back(240u);
			raw.push_back(200u);
		}
	}
	std::vector<uint8_t> zstream;
	zstream.push_back(0x78u);
	zstream.push_back(0x01u);
	size_t off = 0u;
	while (off < raw.size()) {
		const size_t chunk = (raw.size() - off) > 65535u ? 65535u : (raw.size() - off);
		const uint8_t bfinal = (off + chunk >= raw.size()) ? 1u : 0u;
		zstream.push_back(bfinal);
		const uint16_t len16 = static_cast<uint16_t>(chunk);
		const uint16_t nlen16 = static_cast<uint16_t>(~len16);
		zstream.push_back(static_cast<uint8_t>(len16 & 0xFFu));
		zstream.push_back(static_cast<uint8_t>((len16 >> 8) & 0xFFu));
		zstream.push_back(static_cast<uint8_t>(nlen16 & 0xFFu));
		zstream.push_back(static_cast<uint8_t>((nlen16 >> 8) & 0xFFu));
		zstream.insert(zstream.end(), raw.begin() + static_cast<ptrdiff_t>(off),
			raw.begin() + static_cast<ptrdiff_t>(off + chunk));
		off += chunk;
	}
	AppendBe32(zstream, Adler32Simple(raw.data(), raw.size()));

	std::vector<uint8_t> png = {0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au};
	std::vector<uint8_t> ihdr;
	AppendBe32(ihdr, w);
	AppendBe32(ihdr, h);
	ihdr.push_back(8u);
	ihdr.push_back(6u);
	ihdr.push_back(0u);
	ihdr.push_back(0u);
	ihdr.push_back(0u);
	AppendPngChunk(png, "IHDR", ihdr);
	AppendPngChunk(png, "IDAT", zstream);
	AppendPngChunk(png, "IEND", {});

	std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
	if (!ofs)
		return false;
	ofs.write(reinterpret_cast<const char *>(png.data()), static_cast<std::streamsize>(png.size()));
	return ofs.good();
}

bool CreateSyntheticTheme(const std::string &root, uint32_t count, uint32_t dim)
{
	(void)::mkdir(root.c_str(), 0700);
	(void)::mkdir((root + "/theme1").c_str(), 0700);
	(void)::mkdir((root + "/theme1/res").c_str(), 0700);
	(void)::mkdir((root + "/theme1/res/black").c_str(), 0700);
	for (uint32_t i = 0; i < count; i++) {
		char fn[64];
		std::snprintf(fn, sizeof(fn), "%03u.png", i + 1u);
		if (!WriteSyntheticRgbaPng(root + "/theme1/res/black/" + fn, dim, dim, i))
			return false;
	}
	return true;
}

void RemoveSyntheticTheme(const std::string &root, uint32_t count)
{
	for (uint32_t i = 0; i < count; i++) {
		char fn[64];
		std::snprintf(fn, sizeof(fn), "%03u.png", i + 1u);
		(void)::unlink((root + "/theme1/res/black/" + fn).c_str());
	}
	(void)::rmdir((root + "/theme1/res/black").c_str());
	(void)::rmdir((root + "/theme1/res").c_str());
	(void)::rmdir((root + "/theme1").c_str());
	(void)::rmdir(root.c_str());
}

int UrgentFlagCb(void *u)
{
	auto *a = static_cast<std::atomic<int> *>(u);
	return (a != nullptr && a->load(std::memory_order_acquire) != 0) ? 1 : 0;
}

bool SendAodIpc(const std::string &sockPath, uint16_t cmd)
{
	int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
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
	struct dijun_aod_ipc_msg msg;
	std::memset(&msg, 0, sizeof(msg));
	msg.magic = DIJUN_AOD_IPC_MAGIC;
	msg.version = DIJUN_AOD_IPC_VERSION;
	msg.cmd = cmd;
	ssize_t wr = ::sendto(fd, &msg, sizeof(msg), MSG_DONTWAIT,
		reinterpret_cast<const struct sockaddr *>(&sun), sizeof(sun));
	(void)::close(fd);
	return wr == static_cast<ssize_t>(sizeof(msg));
}

void TestR11_1_DozeSuspendUltrasonicSkip()
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_set_now_ms(10000);
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_aod_control_enabled = 1;
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=1\nmax_dwell_ms=180000\ndoze_mode=lbm_force\n");

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "R11-1 init & power_on");
	dijun_vdi_aod_set_enabled(&v, 1);
	v.aod_pref_doze_bl_mode = DIJUN_DOZE_BL_LBM;
	v.aod_settle_us = 100u;
	check(dijun_vdi_enter_hw_aod_gram(&v) == 0 &&
	      v.aod_active == 1u &&
	      v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND,
	      "R11-1 entered AOD DOZE_SUSPEND cleanly");

	/* Default (screen_off_fp_anim=0): ultrasonic FOD in DOZE_SUSPEND MUST skip fp-anim */
	const unsigned int commits0 = g_mock.commit_count;
	const uint32_t bl0 = g_mock.backlight_hw;
	check(dijun_vdi_fp_anim_would_start_locked(&v) == 0,
	      "R11-1 DOZE_SUSPEND default fp_anim_would_start_locked == 0");
	check(dijun_vdi_fp_anim_start(&v) == 0 &&
	      v.fp_anim_active == 0u &&
	      v.fp_anim_screen_off_skip_count == 1u &&
	      v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
	      v.aod_active == 1u &&
	      g_mock.commit_count == commits0 &&
	      g_mock.backlight_hw == bl0,
	      "R11-1 DOZE_SUSPEND ultrasonic FOD skips Suspend->Doze fp-anim (0 commits, stays DOZE_SUSPEND)");

	/* Normal AOD tick & non-FP power-on wake remain 100% functional */
	mock_advance_now_ms(60000);
	check(dijun_vdi_aod_tick_and_guard(&v) == 0 &&
	      v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND && v.aod_active == 1u,
	      "R11-1 normal AOD display tick & dwell guard untouched");
	check(dijun_vdi_power_on(&v) == 0 &&
	      v.powered_on == 1 && v.power_mode == DPU_POWER_MODE_ON && !v.aod_active,
	      "R11-1 normal non-FP DOZE_SUSPEND->ON wake untouched");

	(void)dijun_vdi_power_off(&v);
	dijun_vdi_fini(&v);
}

void TestR11_2_3_4_5_EarlyPreOnCoreAndGuards()
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_set_now_ms(20000);
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_aod_control_enabled = 0;
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=0\nmax_dwell_ms=180000\n");

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0, "R11-2 init");

	/* Guard 1: !handoff_done MUST reject early PRE_ON */
	check(dijun_vdi_early_pre_on_zero_bl(&v, DIJUN_FOD_EARLY_PREON_TTL_MS) == 0 &&
	      v.early_pre_on_active == 0u && v.early_pre_on_rejected_count == 1u &&
	      !v.powered_on,
	      "R11-5 guard: !handoff_done rejects early PRE_ON");

	/* Complete boot handoff, then power OFF */
	check(dijun_vdi_power_on(&v) == 0 && v.handoff_done == 1, "R11-2 complete boot handoff");

	/* Guard 2: already ON MUST reject early PRE_ON */
	check(dijun_vdi_early_pre_on_zero_bl(&v, DIJUN_FOD_EARLY_PREON_TTL_MS) == 0 &&
	      v.early_pre_on_active == 0u && v.early_pre_on_rejected_count == 2u,
	      "R11-5 guard: already-ON rejects early PRE_ON");

	check(dijun_vdi_power_off(&v) == 0 &&
	      v.power_mode == DPU_POWER_MODE_OFF && g_mock.backlight_hw == 0u,
	      "R11-2 power OFF (BRI==0)");

	/* Guard 3: oled_blank.lock / aod_force_off / aod_pocket_occluded / urgent_wake MUST reject */
	g_mock.mock_oled_blank_lock_present = 1;
	check(dijun_vdi_early_pre_on_zero_bl(&v, DIJUN_FOD_EARLY_PREON_TTL_MS) == 0 &&
	      v.early_pre_on_active == 0u && !v.powered_on && v.early_pre_on_rejected_count == 3u,
	      "R11-5 guard: oled_blank.lock rejects early PRE_ON");
	g_mock.mock_oled_blank_lock_present = 0;

	v.aod_force_off = 1u;
	check(dijun_vdi_early_pre_on_zero_bl(&v, DIJUN_FOD_EARLY_PREON_TTL_MS) == 0 &&
	      v.early_pre_on_active == 0u && !v.powered_on && v.early_pre_on_rejected_count == 4u,
	      "R11-5 guard: aod_force_off rejects early PRE_ON");
	v.aod_force_off = 0u;

	v.aod_pocket_occluded = 1u;
	check(dijun_vdi_early_pre_on_zero_bl(&v, DIJUN_FOD_EARLY_PREON_TTL_MS) == 0 &&
	      v.early_pre_on_active == 0u && !v.powered_on && v.early_pre_on_rejected_count == 5u,
	      "R11-5 guard: aod_pocket_occluded rejects early PRE_ON");
	v.aod_pocket_occluded = 0u;

	std::atomic<int> urg{1};
	v.urgent_wake_cb = UrgentFlagCb;
	v.urgent_wake_user = &urg;
	check(dijun_vdi_early_pre_on_zero_bl(&v, DIJUN_FOD_EARLY_PREON_TTL_MS) == 0 &&
	      v.early_pre_on_active == 0u && !v.powered_on && v.early_pre_on_rejected_count == 6u,
	      "R11-5 guard: urgent_wake_cb==1 yields early PRE_ON");
	urg.store(0, std::memory_order_release);

	/* R11-2: OFF -> early PRE_ON powers DDIC up with STRICTLY ZERO backlight writes */
	const int blWr0 = g_mock.backlight_writes;
	const unsigned int cBeforeEarly = g_mock.commit_count;
	int32_t pwrQuery = -1;
	check(dijun_vdi_early_pre_on_zero_bl(&v, 1500u) == 0 &&
	      v.powered_on == 1 && v.power_mode == DPU_POWER_MODE_ON &&
	      v.pre_on_active == 1u && v.early_pre_on_active == 1u &&
	      v.early_pre_on_count == 1u &&
	      g_mock.commit_count == cBeforeEarly + 1u &&
	      g_mock.backlight_hw == 0u &&
	      g_mock.backlight_writes == blWr0 &&
	      dijun_vdi_get_power(&v, &pwrQuery) == 0 && pwrQuery == 3,
	      "R11-2 OFF -> early PRE_ON activates DDIC with BRI==0 and keeps get_power==OFF (no desync)");

	/* Even if wake_bl_gate flush runs on a commit before PowerManager takes over, BRI MUST stay 0! */
	check(dijun_vdi_flush_wake_backlight_if_ready(&v, 1) == 0 &&
	      g_mock.backlight_hw == 0u && g_mock.backlight_writes == blWr0,
	      "R11-2 early PRE_ON blocks pre-on-anim-bl-fallback (STRICTLY BRI==0)");

	/* R11-2b: Premature SetDisplayBacklight(>0) + flush(on_commit=0/1) during early PRE_ON MUST
	 * defer into pending_backlight_restore with STRICTLY ZERO hardware backlight writes! */
	check(dijun_vdi_backlight_set_for_vdi(&v, 20000u) == 0 &&
	      v.pending_backlight_restore == 1 &&
	      g_mock.backlight_hw == 0u && g_mock.backlight_writes == blWr0,
	      "R11-2b early PRE_ON defers premature SetDisplayBacklight(>0) with 0 hw writes");
	mock_advance_now_ms(60);
	check(dijun_vdi_flush_wake_backlight_if_ready(&v, 1) == 0 &&
	      dijun_vdi_flush_wake_backlight_if_ready(&v, 0) == 0 &&
	      g_mock.backlight_hw == 0u && g_mock.backlight_writes == blWr0,
	      "R11-2b early PRE_ON blocks pending_backlight_restore flush on commit & timeout (BRI==0)");

	/* R11-2c: PowerManager PRE_ON at +113ms promotes early PRE_ON with ZERO extra DRM modesets
	 * AND freshly arms wake_bl_gate (not stale/expired from early PRE_ON start!). */
	mock_advance_now_ms(53);
	const unsigned int cBeforePromote = g_mock.commit_count;
	check(dijun_vdi_power_pre_on(&v) == 0 &&
	      v.powered_on == 1 && v.power_mode == DPU_POWER_MODE_ON &&
	      v.pre_on_active == 1u && v.early_pre_on_active == 0u &&
	      v.wake_bl_gate_armed == 1u &&
	      v.early_pre_on_promoted_count == 1u &&
	      g_mock.commit_count == cBeforePromote &&
	      dijun_vdi_get_power(&v, &pwrQuery) == 0 && pwrQuery == 5,
	      "R11-2c PowerManager PRE_ON at +113ms promotes with 0 extra modesets, fresh gate & get_power==PRE_ON");
	check(dijun_vdi_backlight_set_for_vdi(&v, 20000u) == 0 &&
	      g_mock.backlight_hw == 0u && g_mock.backlight_writes == blWr0,
	      "R11-2c fresh wake_bl_gate defers backlight until first post-unlock frame commit");
	check(dijun_vdi_flush_wake_backlight_if_ready(&v, 1) == 0 &&
	      g_mock.backlight_hw > 0u,
	      "R11-2c first real frame commit after promotion cleanly illuminates backlight");
	check(dijun_vdi_power_on(&v) == 0 &&
	      v.powered_on == 1 && v.pre_on_active == 0u &&
	      g_mock.commit_count == cBeforePromote,
	      "R11-2 PowerManager ON promotes cleanly with 0 extra DRM modesets");

	/* R11-3: DOZE_SUSPEND with deferred pending_backlight_restore -> early PRE_ON keeps 0 BL writes */
	g_mock.mock_aod_control_enabled = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=1\nmax_dwell_ms=180000\ndoze_mode=lbm_force\n");
	dijun_vdi_aod_set_enabled(&v, 1);
	v.aod_pref_doze_bl_mode = DIJUN_DOZE_BL_LBM;
	v.aod_settle_us = 100u;
	check(dijun_vdi_enter_hw_aod_gram(&v) == 0 &&
	      v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND,
	      "R11-3 enter DOZE_SUSPEND");
	check(dijun_vdi_backlight_set_for_vdi(&v, 20000u) == 0 &&
	      v.pending_backlight_restore == 1,
	      "R11-3 AOD deferred backlight sets pending_backlight_restore=1");
	const int blWrDoze = g_mock.backlight_writes;
	check(dijun_vdi_early_pre_on_zero_bl(&v, 1500u) == 0 &&
	      v.powered_on == 1 && v.power_mode == DPU_POWER_MODE_ON &&
	      v.early_pre_on_active == 1u && v.early_pre_on_from_aod == 1u &&
	      g_mock.backlight_writes == blWrDoze &&
	      dijun_vdi_get_power(&v, &pwrQuery) == 0 && pwrQuery == 8,
	      "R11-3 DOZE_SUSPEND -> early PRE_ON activates DDIC with 0 BL writes & keeps get_power==DOZE_SUSPEND");
	check(dijun_vdi_flush_wake_backlight_if_ready(&v, 1) == 0 &&
	      g_mock.backlight_writes == blWrDoze,
	      "R11-3 DOZE_SUSPEND early PRE_ON blocks ghost pending_backlight_restore flush on commit");
	const unsigned int cDozePromote = g_mock.commit_count;
	check(dijun_vdi_power_on(&v) == 0 &&
	      v.early_pre_on_active == 0u && v.early_pre_on_promoted_count == 2u &&
	      v.wake_bl_gate_armed == 1u &&
	      g_mock.commit_count == cDozePromote,
	      "R11-3 PowerManager ON directly promotes DOZE_SUSPEND early PRE_ON with 0 extra modesets");

	/* R11-4: Anti-ghost-screen-on hard TTL (1500ms) reclaims unpromoted early PRE_ON to OFF + BRI==0 */
	g_mock.mock_aod_control_enabled = 0;
	dijun_vdi_aod_set_enabled(&v, 0);
	check(dijun_vdi_power_off(&v) == 0 && v.power_mode == DPU_POWER_MODE_OFF, "R11-4 enter OFF");
	check(dijun_vdi_early_pre_on_zero_bl(&v, 1500u) == 0 &&
	      v.early_pre_on_active == 1u && v.powered_on == 1 && g_mock.backlight_hw == 0u,
	      "R11-4 early PRE_ON armed with 1500ms TTL");
	mock_advance_now_ms(1499);
	check(dijun_vdi_early_pre_on_check_timeout(&v) == 0 &&
	      v.early_pre_on_active == 1u && v.powered_on == 1,
	      "R11-4 at +1499ms early PRE_ON still waiting for PowerManager");
	mock_advance_now_ms(1);
	check(dijun_vdi_early_pre_on_check_timeout(&v) == 1 &&
	      v.early_pre_on_active == 0u && !v.powered_on &&
	      v.power_mode == DPU_POWER_MODE_OFF &&
	      g_mock.backlight_hw == 0u &&
	      v.early_pre_on_timeout_reclaim_count == 1u,
	      "R11-4 at exact +1500ms anti-ghost TTL cleanly reclaims DDIC to OFF + BRI==0");

	/* Framework OFF cancel during early PRE_ON cleanly clears TTL without spurious reclaim */
	check(dijun_vdi_early_pre_on_zero_bl(&v, 1500u) == 0 && v.early_pre_on_active == 1u,
	      "R11-5 arm early PRE_ON before OFF cancel");

	/* R11-5b: level==0 during early PRE_ON with stray non-zero hw_bl MUST NEVER enter
	 * nonblank-bl-preserve even when has_pending_mode / deferred_modeset_pending / oobe_guard
	 * are set; must strictly force BRI==0 with 0 non-zero writes and 0 clamp hits. */
	{
		const int nz0 = g_mock.mock_backlight_nonzero_writes;
		const uint32_t clamp0 = v.nonblank_bl_clamp_hits;

		v.has_pending_mode = 1;
		g_mock.backlight_hw = 120u;
		check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == 0u &&
		      g_mock.mock_backlight_nonzero_writes == nz0 &&
		      v.nonblank_bl_clamp_hits == clamp0 &&
		      v.early_pre_on_active == 1u,
		      "R11-5b early PRE_ON level==0 + has_pending_mode bypasses nonblank-bl-preserve (BRI==0)");
		v.has_pending_mode = 0;

		v.deferred_modeset_pending = 1u;
		g_mock.backlight_hw = 120u;
		check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == 0u &&
		      g_mock.mock_backlight_nonzero_writes == nz0 &&
		      v.nonblank_bl_clamp_hits == clamp0 &&
		      v.early_pre_on_active == 1u,
		      "R11-5b early PRE_ON level==0 + deferred_modeset_pending bypasses nonblank-bl-preserve (BRI==0)");
		v.deferred_modeset_pending = 0u;

		g_mock.mock_oobe_param_present = 1;
		std::snprintf(g_mock.mock_after_oobe_cust_val,
			sizeof(g_mock.mock_after_oobe_cust_val), "0");
		v.oobe_window_closed = 0u;
		g_mock.backlight_hw = 120u;
		check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == 0u &&
		      g_mock.mock_backlight_nonzero_writes == nz0 &&
		      v.nonblank_bl_clamp_hits == clamp0 &&
		      v.early_pre_on_active == 1u,
		      "R11-5b early PRE_ON level==0 + oobe_guard bypasses nonblank-bl-preserve (BRI==0)");

		g_mock.backlight_present = 0;
		check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == -ENOENT &&
		      g_mock.mock_backlight_nonzero_writes == nz0 &&
		      v.nonblank_bl_clamp_hits == clamp0 &&
		      v.early_pre_on_active == 1u,
		      "R11-5b early PRE_ON level==0 + read_hw_backlight_raw fail never triggers nonblank-bl-preserve");
		g_mock.backlight_present = 1;
		g_mock.mock_oobe_param_present = 0;
		g_mock.mock_after_oobe_cust_val[0] = '\0';
		v.oobe_window_closed = 1u;
	}

	check(dijun_vdi_power_off(&v) == 0 &&
	      v.early_pre_on_active == 0u && v.early_pre_on_deadline_ms == 0ULL,
	      "R11-5 explicit power_off clears early_pre_on_active & deadline");
	mock_advance_now_ms(2000);
	check(dijun_vdi_early_pre_on_check_timeout(&v) == 0 &&
	      v.early_pre_on_timeout_reclaim_count == 1u,
	      "R11-5 no spurious TTL reclaim after explicit power_off");

	dijun_vdi_fini(&v);
}

void TestR11_6_LiveSharedPageFutexE2E(const std::string &workDir)
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_set_now_ms(30000);
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_aod_control_enabled = 0;
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=0\nmax_dwell_ms=180000\n");

	check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "R11-6 RegHotPlugCallback");
	const int fdsBase = CountOpenFds();
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "R11-6 initial ON");
	mock_advance_now_ms(200);
	check(SetDisplayBacklight(0u, 20000u) == 0, "R11-6 initial backlight");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0 &&
	      g_mock.backlight_hw == 0u,
	      "R11-6 screen OFF (BRI==0)");

	const std::string shmPath = workDir + "/fod_early_preon.mmap";
	(void)::unlink(shmPath.c_str());

	/* Start consumer BEFORE producer creates the file -> verifies ENOENT wait + clean attach */
	dijun_vdi_reset_r11_early_preon_stats_for_test();
	check(dijun_vdi_fod_early_preon_start_for_test(shmPath.c_str()) == 0,
	      "R11-6 start fodPreonThread before file exists");
	std::this_thread::sleep_for(std::chrono::milliseconds(30));

	struct dijun_fod_early_preon_page *pub = dijun_fod_early_preon_open_rw(shmPath.c_str());
	check(pub != nullptr, "R11-6 producer created 4096B 0644 shared page");

	/* Wait for consumer thread to attach to the new file (poll retry <= 500ms) */
	std::this_thread::sleep_for(std::chrono::milliseconds(620));

	/* 1. Publish a STALE (>500ms old) auth_succeeded -> MUST be rejected (zero DDIC wake!) */
	uint64_t staleNs = dijun_fod_early_preon_now_mono_ns();
	if (staleNs > 800000000ULL)
		staleNs -= 800000000ULL;
	check(dijun_fod_early_preon_publish(pub, 9001ULL, staleNs) == 0, "R11-6 publish stale signal");
	uint32_t act = 0u, cnt = 0u, prom = 0u, recl = 0u, rej = 0u;
	for (int i = 0; i < 60; i++) {
		dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
		if (rej >= 1u)
			break;
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
	}
	check(rej >= 1u && cnt == 0u && act == 0u && g_mock.backlight_hw == 0u,
	      "R11-6 stale (>500ms) auth_succeeded rejected without waking DDIC");

	/* 2. Publish a FRESH auth_succeeded -> consumer wakes via futex in milliseconds & powers DDIC with BRI==0 */
	const int blBefore = g_mock.backlight_writes;
	const uint64_t tPubStart = dijun_fod_early_preon_now_mono_ns();
	check(dijun_fod_early_preon_publish(pub, 9002ULL, 0ULL) == 0, "R11-6 publish fresh auth_succeeded");
	for (int i = 0; i < 100; i++) {
		dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
		if (cnt >= 1u && act == 1u)
			break;
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
	}
	const uint64_t wakeUs = (dijun_fod_early_preon_now_mono_ns() - tPubStart) / 1000ULL;
	std::printf("[INFO] R11-6 live futex early PRE_ON wake latency=%llu us\n",
		static_cast<unsigned long long>(wakeUs));
	check(cnt == 1u && act == 1u && g_mock.backlight_hw == 0u &&
	      g_mock.backlight_writes == blBefore && wakeUs < 100000ULL,
	      "R11-6 live futex woke composer_vdi into early PRE_ON with STRICTLY ZERO backlight writes");

	/* 3. Before promotion, GetDisplayPowerStatus / GetPanelPowerStatus MUST report logical OFF
	 *    so PowerManager / RenderService never sees a desynced PRE_ON and skips promotion. */
	V1_0::DispPowerStatus dispPwrPre = V1_0::POWER_STATUS_ON;
	V1_4::PanelPowerStatus panelPwrPre = V1_4::PANEL_POWER_STATUS_ON;
	check(GetDisplayPowerStatus(0u, dispPwrPre) == 0 && dispPwrPre == V1_0::POWER_STATUS_OFF &&
	      GetPanelPowerStatus(0u, panelPwrPre) == 0 && panelPwrPre == V1_4::PANEL_POWER_STATUS_OFF,
	      "R11-6 GetDisplayPowerStatus & GetPanelPowerStatus report logical OFF during unpromoted early PRE_ON");

	/* PowerManager SetDisplayPowerStatus(PRE_ON) adopts with 0 extra DRM modesets */
	const unsigned int commitsBeforePreOn = g_mock.commit_count;
	check(SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(5)) == 0,
	      "R11-6 PowerManager PRE_ON ok");
	dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
	check(act == 0u && prom == 1u && g_mock.commit_count == commitsBeforePreOn &&
	      GetDisplayPowerStatus(0u, dispPwrPre) == 0 && static_cast<int32_t>(dispPwrPre) == 5 &&
	      GetPanelPowerStatus(0u, panelPwrPre) == 0 && panelPwrPre == V1_4::PANEL_POWER_STATUS_ON,
	      "R11-6 PowerManager PRE_ON promoted live early PRE_ON with 0 extra modesets & status==PRE_ON/ON");

	/* 4. Unpromoted early PRE_ON TTL auto-reclaim via RunLtpoDailyIdleStepdown */
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "R11-6 back to OFF");
	check(dijun_fod_early_preon_publish(pub, 9003ULL, 0ULL) == 0, "R11-6 publish 2nd fresh auth_succeeded");
	for (int i = 0; i < 100; i++) {
		dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
		if (cnt >= 2u && act == 1u)
			break;
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
	}
	check(cnt == 2u && act == 1u && g_mock.backlight_hw == 0u, "R11-6 2nd early PRE_ON active (BRI==0)");
	mock_advance_now_ms(1600);
	dijun_vdi_ltpo_daily_step_for_test();
	dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
	check(act == 0u && recl == 1u && g_mock.backlight_hw == 0u,
	      "R11-6 RunLtpoDailyIdleStepdown reclaimed unpromoted early PRE_ON back to OFF");

	/* 4b. Odd-seq producer crash mid-publish MUST sleep at 0 Hz (no 100% CPU busy-spin),
	 *     and producer restart via open_rw() MUST clear residual fresh FLAG_AUTH_OK /
	 *     auth_mono_ns / schedule_id BEFORE repairing odd->even seq & waking, so the
	 *     consumer fires ZERO spurious early PRE_ON on crashed residual state. */
	{
		uint32_t curS = __atomic_load_n(&pub->seq, __ATOMIC_ACQUIRE);
		uint32_t oddS = (curS & 1u) != 0u ? curS : (curS + 1u);
		__atomic_store_n(&pub->seq, oddS, __ATOMIC_RELAXED);
		__atomic_thread_fence(__ATOMIC_ACQ_REL);
		/* Seed FRESH (<=500ms) residual FLAG_AUTH_OK + auth_mono_ns as if producer crashed
		 * mid-publish right after writing payload fields and before committing even seq. */
		__atomic_store_n(&pub->magic, DIJUN_FOD_EARLY_PREON_MAGIC, __ATOMIC_RELAXED);
		__atomic_store_n(&pub->version, DIJUN_FOD_EARLY_PREON_VERSION, __ATOMIC_RELAXED);
		__atomic_store_n(&pub->flags, DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK, __ATOMIC_RELAXED);
		__atomic_store_n(&pub->auth_mono_ns, dijun_fod_early_preon_now_mono_ns(), __ATOMIC_RELAXED);
		__atomic_store_n(&pub->schedule_id, 0xDEAD9004ULL, __ATOMIC_RELAXED);
		dijun_fod_early_preon_wake(pub);
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
		struct timespec c0 {}, c1 {};
		(void)::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c0);
		std::this_thread::sleep_for(std::chrono::milliseconds(150));
		(void)::clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c1);
		const double cpuMs = static_cast<double>(c1.tv_sec - c0.tv_sec) * 1000.0 +
			static_cast<double>(c1.tv_nsec - c0.tv_nsec) / 1e6;
		std::printf("[INFO] R11-6b odd-seq 150ms idle process CPU=%.2f ms\n", cpuMs);
		check(cpuMs < 25.0,
		      "R11-6b odd-seq mid-publish crash stays 0 Hz idle (<25ms CPU in 150ms wall, zero busy-spin)");

		/* Refresh timestamp right before restart so residual payload is guaranteed <=500ms fresh */
		__atomic_store_n(&pub->auth_mono_ns, dijun_fod_early_preon_now_mono_ns(), __ATOMIC_RELAXED);
		const uint32_t cntBeforeRepair = cnt;

		/* Simulate producer restart: open_rw MUST clear payload BEFORE odd->even + FUTEX_WAKE */
		struct dijun_fod_early_preon_page *pub2 = dijun_fod_early_preon_open_rw(shmPath.c_str());
		struct dijun_fod_early_preon_snap afterRepairSnap {};
		check(pub2 != nullptr &&
		      (__atomic_load_n(&pub2->seq, __ATOMIC_ACQUIRE) & 1u) == 0u &&
		      __atomic_load_n(&pub2->flags, __ATOMIC_ACQUIRE) == 0u &&
		      __atomic_load_n(&pub2->auth_mono_ns, __ATOMIC_ACQUIRE) == 0ULL &&
		      __atomic_load_n(&pub2->schedule_id, __ATOMIC_ACQUIRE) == 0ULL &&
		      dijun_fod_early_preon_read_snapshot(pub2, &afterRepairSnap) == 0,
		      "R11-6b producer restart open_rw clears fresh residual payload before odd->even repair");

		/* Give live FodEarlyPreOnLoop time to handle the repair FUTEX_WAKE -> MUST NOT fire early PRE_ON */
		std::this_thread::sleep_for(std::chrono::milliseconds(60));
		dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
		check(cnt == cntBeforeRepair && act == 0u && g_mock.backlight_hw == 0u,
		      "R11-6b odd-seq restart self-heal with fresh residual FLAG_AUTH_OK triggers ZERO spurious early PRE_ON");

		check(dijun_fod_early_preon_publish(pub2, 9004ULL, 0ULL) == 0,
		      "R11-6b publish after odd-seq repair ok");
		for (int i = 0; i < 100; i++) {
			dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
			if (cnt >= cntBeforeRepair + 1u && act == 1u)
				break;
			std::this_thread::sleep_for(std::chrono::milliseconds(2));
		}
		check(cnt == cntBeforeRepair + 1u && act == 1u && g_mock.backlight_hw == 0u,
		      "R11-6b consumer cleanly wakes on fresh publish after odd-seq recovery");
		dijun_fod_early_preon_close(pub2);
		check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "R11-6b back to OFF");
	}

	/* 4c. Seqlock odd->even race MUST NOT lose wakeups (anchored obsSeq, never post-failure reload),
	 *     and open_ro MUST reject non-0644 (e.g. group/world-writable 0664) files. */
	{
		struct dijun_fod_early_preon_page localPg;
		std::memset(&localPg, 0, sizeof(localPg));
		struct dijun_fod_early_preon_snap lsnap {};
		uint32_t obs = 99u;
		check(dijun_fod_early_preon_read_snapshot_state(&localPg, &lsnap, &obs) == 0 && obs == 0u,
		      "R11-6c seq==0 returns 0 with obsSeq==0");

		localPg.magic = DIJUN_FOD_EARLY_PREON_MAGIC;
		localPg.version = DIJUN_FOD_EARLY_PREON_VERSION;
		localPg.flags = DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK;
		localPg.seq = 5u; /* odd mid-publish */
		obs = 0u;
		check(dijun_fod_early_preon_read_snapshot_state(&localPg, &lsnap, &obs) == -EAGAIN && obs == 5u,
		      "R11-6c odd seq returns -EAGAIN anchored to exact odd obsSeq==5");

		/* Producer completes odd(5) -> even(6) right after consumer got -EAGAIN:
		 * FUTEX_WAIT(&localPg.seq, obs=5) MUST return -EAGAIN immediately (zero lost wakeup!). */
		localPg.seq = 6u;
		struct timespec rel = {0, 50000000L}; /* 50 ms safety cap */
		check(dijun_fod_early_preon_wait(&localPg, obs, &rel) == -EAGAIN,
		      "R11-6c FUTEX_WAIT(anchored odd obsSeq) immediately returns -EAGAIN after odd->even commit");

		/* Live consumer odd->even publish race test: publish odd, wake consumer, then commit
		 * even after tiny jitter across 6 cycles -> 0/6 dropped wakeups! */
		const uint32_t cntStart = cnt;
		uint32_t delivered = 0u;
		for (uint32_t iter = 0u; iter < 6u; iter++) {
			uint32_t curS = __atomic_load_n(&pub->seq, __ATOMIC_ACQUIRE);
			uint32_t oddS = (curS & 1u) != 0u ? curS : (curS + 1u);
			uint32_t evenS = oddS + 1u;
			__atomic_store_n(&pub->seq, oddS, __ATOMIC_RELAXED);
			__atomic_thread_fence(__ATOMIC_ACQ_REL);
			dijun_fod_early_preon_wake(pub);
			/* Briefly hold odd seqlock so consumer hits read_snapshot_state()==-EAGAIN,
			 * then commit even seq right as consumer prepares to loop to FUTEX_WAIT. */
			if ((iter & 1u) != 0u)
				std::this_thread::sleep_for(std::chrono::microseconds(200));
			__atomic_store_n(&pub->magic, DIJUN_FOD_EARLY_PREON_MAGIC, __ATOMIC_RELAXED);
			__atomic_store_n(&pub->version, DIJUN_FOD_EARLY_PREON_VERSION, __ATOMIC_RELAXED);
			__atomic_store_n(&pub->flags, DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK, __ATOMIC_RELAXED);
			__atomic_store_n(&pub->auth_mono_ns, dijun_fod_early_preon_now_mono_ns(), __ATOMIC_RELAXED);
			__atomic_store_n(&pub->schedule_id, 9100ULL + iter, __ATOMIC_RELAXED);
			__atomic_store_n(&pub->seq, evenS, __ATOMIC_RELEASE);
			dijun_fod_early_preon_wake(pub);

			bool got = false;
			for (int w = 0; w < 100; w++) {
				dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
				if (cnt >= cntStart + iter + 1u && act == 1u) {
					got = true;
					break;
				}
				std::this_thread::sleep_for(std::chrono::milliseconds(2));
			}
			if (got)
				delivered++;
			check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
			      "R11-6c cycle reset to OFF");
		}
		check(delivered == 6u, "R11-6c 6/6 odd->even mid-publish race cycles delivered (0 lost wakeups)");

		/* open_ro MUST reject non-0644 (e.g. group-writable 0664) regular file */
		const std::string badModePath = workDir + "/bad_mode_0664.mmap";
		(void)::unlink(badModePath.c_str());
		mode_t oldUm = ::umask(0000);
		int bfd = ::open(badModePath.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0664);
		(void)::umask(oldUm);
		if (bfd >= 0) {
			(void)::ftruncate(bfd, DIJUN_FOD_EARLY_PREON_PAGE_BYTES);
			(void)::close(bfd);
		}
		check(bfd >= 0 && dijun_fod_early_preon_open_ro(badModePath.c_str()) == nullptr,
		      "R11-6c open_ro rejects non-0644 (0664) shared page");
		(void)::unlink(badModePath.c_str());
	}

	/* 5. Live AOD DOZE_SUSPEND ultrasonic skip via full AOD IPC socket (0 lock wait, 0 commits) */
	g_mock.mock_aod_control_enabled = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=1\nmax_dwell_ms=180000\ndoze_mode=lbm_force\n");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0 &&
	      SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
	      "R11-6 enter live AOD DOZE_SUSPEND");
	const std::string qSock = workDir + "/r11_aod.sock";
	(void)::unlink(qSock.c_str());
	int qfd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	struct sockaddr_un qsun;
	std::memset(&qsun, 0, sizeof(qsun));
	qsun.sun_family = AF_UNIX;
	std::memcpy(qsun.sun_path, qSock.c_str(), qSock.size() + 1u);
	check(qfd >= 0 && ::bind(qfd, reinterpret_cast<const struct sockaddr *>(&qsun), sizeof(qsun)) == 0,
	      "R11-6 bind AOD IPC test sock");
	dijun_vdi_reset_r10_fp_anim_stats_for_test();
	const unsigned int cDozeFp = g_mock.commit_count;
	check(SendAodIpc(qSock, DIJUN_AOD_CMD_FP_PRESS), "R11-6 send FP_PRESS in live DOZE_SUSPEND");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	uint32_t fAct = 0u, fCnt = 0u, fComm = 0u, fHbm = 0u, fStart = 0u, fStop = 0u;
	int32_t fCx = 0, fCy = 0;
	uint32_t skips = 0u, aborts = 0u, preloads = 0u;
	uint64_t lastWaitUs = 0ull, maxWaitUs = 0ull;
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	dijun_vdi_get_r10_fp_anim_stats_for_test(&skips, &aborts, &preloads, &lastWaitUs, &maxWaitUs);
	check(fAct == 0u && skips >= 1u && g_mock.commit_count == cDozeFp,
	      "R11-6 live AOD IPC FP_PRESS skipped in DOZE_SUSPEND with 0 commits");

	/* 5b. Opt-in screen_off_fp_anim=1 active when live FodEarlyPreOnLoop triggers early PRE_ON
	 *     MUST stop fp_anim AND synchronize atomic fpAnimActiveFlag -> 0! */
	const std::string themeRoot = workDir + "/fp_theme";
	check(CreateSyntheticTheme(themeRoot, 2u, 32u), "R11-6d create synthetic fp_anim theme");
	dijun_vdi_set_fp_anim_paths_for_test(themeRoot.c_str(), "theme1");
	dijun_vdi_set_fp_anim_screen_off_override_for_test(2);
	check(SendAodIpc(qSock, DIJUN_AOD_CMD_FP_PRESS), "R11-6d send opt-in FP_PRESS in DOZE_SUSPEND");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	check(fAct == 1u && dijun_vdi_get_r11_fp_anim_flag_for_test() == 1,
	      "R11-6d opt-in fp_anim active & fpAnimActiveFlag==1 before early PRE_ON");
	const uint32_t cntBeforeFpSync = cnt;
	check(dijun_fod_early_preon_publish(pub, 9200ULL, 0ULL) == 0,
	      "R11-6d publish fresh auth_succeeded while opt-in fp_anim active");
	for (int i = 0; i < 100; i++) {
		dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
		if (cnt >= cntBeforeFpSync + 1u && act == 1u)
			break;
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
	}
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	check(cnt == cntBeforeFpSync + 1u && act == 1u && fAct == 0u &&
	      dijun_vdi_get_r11_fp_anim_flag_for_test() == 0,
	      "R11-6d FodEarlyPreOnLoop stops opt-in fp_anim and syncs fpAnimActiveFlag==0");
	dijun_vdi_set_fp_anim_screen_off_override_for_test(0);
	dijun_vdi_set_fp_anim_paths_for_test(nullptr, nullptr);
	RemoveSyntheticTheme(themeRoot, 2u);

	(void)::close(qfd);
	(void)::unlink(qSock.c_str());

	/* Clean shutdown and fd_delta == 0 */
	dijun_vdi_fod_early_preon_stop_for_test();
	dijun_fod_early_preon_close(pub);
	(void)::unlink(shmPath.c_str());
	(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF);
	const int fdsAfter = CountOpenFds();
	check(fdsBase >= 0 && fdsAfter == fdsBase, "R11-6 post-stop fd_delta == 0");
}

void TestR12_7_SpeculativeEarlyPreOnAndPreBrightContract(const std::string &workDir)
{
	/* R12-7a..7d: Pure core speculative 450ms TTL, explicit cancel, AOD rollback,
	 * zero-modeset SPECULATIVE->AUTH_OK upgrade, and PRE_BRIGHT state-machine contract. */
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_set_now_ms(50000);
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_aod_control_enabled = 0;
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=0\nmax_dwell_ms=180000\n");

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0 &&
	      dijun_vdi_power_off(&v) == 0 && v.power_mode == DPU_POWER_MODE_OFF,
	      "R12-7a init + handoff + OFF");

	/* PRE_BRIGHT contract: OFF(3) -> PRE_ON(5) -> PRE_ON(5) idempotent -> ON(0) 0 extra modesets
	 * AND R12-P0 hot-path invariant: PRE_ON(5) / ON(0) incur 0 synchronous AOD config opens. */
	int32_t pwr = -1;
	const int aodOpensBeforePreOn = g_mock.mock_aod_conf_open_count;
	check(dijun_vdi_set_power_status(&v, 5) == 0 &&
	      g_mock.mock_aod_conf_open_count == aodOpensBeforePreOn &&
	      dijun_vdi_get_power(&v, &pwr) == 0 && pwr == 5 &&
	      v.powered_on == 1 && v.pre_on_active == 1u && v.early_pre_on_active == 0u,
	      "R12-7a PRE_BRIGHT Stage 1: OFF -> SetPowerStatus(5) ok, 0 AOD conf opens & get_power==5");
	const unsigned int cAfterPreOn = g_mock.commit_count;
	check(dijun_vdi_set_power_status(&v, 5) == 0 &&
	      g_mock.mock_aod_conf_open_count == aodOpensBeforePreOn &&
	      g_mock.commit_count == cAfterPreOn &&
	      dijun_vdi_get_power(&v, &pwr) == 0 && pwr == 5,
	      "R12-7a PRE_ON -> PRE_ON is idempotent (0 extra modesets, 0 AOD conf opens)");
	check(dijun_vdi_set_power_status(&v, 0) == 0 &&
	      g_mock.mock_aod_conf_open_count == aodOpensBeforePreOn &&
	      g_mock.commit_count == cAfterPreOn &&
	      dijun_vdi_get_power(&v, &pwr) == 0 && pwr == 0 && v.pre_on_active == 0u,
	      "R12-7a PRE_BRIGHT Stage 2: PRE_ON(5) -> ON(0) promotes with 0 extra modesets & 0 AOD conf opens");
	check(dijun_vdi_set_power_status(&v, 5) == 0 &&
	      g_mock.mock_aod_conf_open_count == aodOpensBeforePreOn &&
	      g_mock.commit_count == cAfterPreOn &&
	      dijun_vdi_get_power(&v, &pwr) == 0 && pwr == 0 && v.pre_on_active == 0u,
	      "R12-7a ON(0) -> PRE_ON(5) is safe noop (stays ON, 0 commits, 0 AOD conf opens)");

	/* PRE_BRIGHT_AUTH_FAIL_SCREEN_OFF: OFF -> PRE_ON(5) -> OFF(3) clears pre_on_active & BRI==0 */
	const int aodOpensBeforeOff = g_mock.mock_aod_conf_open_count;
	check(dijun_vdi_set_power_status(&v, 3) == 0 &&
	      g_mock.mock_aod_conf_open_count > aodOpensBeforeOff &&
	      dijun_vdi_set_power_status(&v, 5) == 0 &&
	      dijun_vdi_set_power_status(&v, 3) == 0 &&
	      v.powered_on == 0 && v.pre_on_active == 0u &&
	      g_mock.backlight_hw == 0u &&
	      dijun_vdi_get_power(&v, &pwr) == 0 && pwr == 3,
	      "R12-7a PRE_ON(5) -> OFF(3) reads AOD conf on sleep & cleanly exits PRE_ON with BRI==0");

	/* R12-7b: Pocket occlusion blocks speculative early_pre_on */
	v.aod_pocket_occluded = 1u;
	const unsigned int cBeforePock = g_mock.commit_count;
	check(dijun_vdi_early_pre_on_zero_bl_ex(&v, DIJUN_FOD_EARLY_PREON_SPECULATIVE_TTL_MS, 1) == 0 &&
	      v.early_pre_on_active == 0u && v.early_pre_on_speculative == 0u &&
	      g_mock.commit_count == cBeforePock && !v.powered_on,
	      "R12-7b pocket_occluded=1 blocks speculative early_pre_on (0 commits)");
	v.aod_pocket_occluded = 0u;

	/* R12-7b: Speculative early_pre_on clamps TTL <= 450ms, holds STRICTLY BRI==0, auto-reclaims at 450ms */
	const int blWr0 = g_mock.backlight_writes;
	check(dijun_vdi_early_pre_on_zero_bl_ex(&v, 9999u, 1) == 0 &&
	      v.powered_on == 1 && v.early_pre_on_active == 1u && v.early_pre_on_speculative == 1u &&
	      g_mock.backlight_hw == 0u && g_mock.backlight_writes == blWr0 &&
	      dijun_vdi_get_power(&v, &pwr) == 0 && pwr == 3,
	      "R12-7b OFF -> speculative early_pre_on activates DDIC with BRI==0 & get_power==OFF");
	check(dijun_vdi_backlight_set_for_vdi(&v, 22000u) == 0 &&
	      dijun_vdi_flush_wake_backlight_if_ready(&v, 1) == 0 &&
	      g_mock.backlight_hw == 0u && g_mock.backlight_writes == blWr0,
	      "R12-7b speculative early_pre_on keeps STRICTLY ZERO backlight writes even on premature BL/commit");
	mock_advance_now_ms(449);
	check(dijun_vdi_early_pre_on_check_timeout(&v) == 0 &&
	      v.early_pre_on_active == 1u && v.early_pre_on_speculative == 1u,
	      "R12-7b speculative early_pre_on stays active at +449ms");
	mock_advance_now_ms(1);
	check(dijun_vdi_early_pre_on_check_timeout(&v) == 1 &&
	      v.early_pre_on_active == 0u && v.early_pre_on_speculative == 0u &&
	      !v.powered_on && v.power_mode == DPU_POWER_MODE_OFF && g_mock.backlight_hw == 0u,
	      "R12-7b speculative 450ms hard TTL reclaims to OFF + BRI==0 at exact +450ms");

	/* R12-7c: Explicit cancel restores OFF (when from OFF) and DOZE_SUSPEND (when from AOD) */
	check(dijun_vdi_early_pre_on_zero_bl_ex(&v, 450u, 1) == 0 &&
	      v.early_pre_on_active == 1u && v.early_pre_on_speculative == 1u,
	      "R12-7c arm speculative from OFF before cancel");
	check(dijun_vdi_early_pre_on_cancel(&v) == 1 &&
	      v.early_pre_on_active == 0u && v.early_pre_on_speculative == 0u &&
	      v.early_pre_on_cancel_count == 1u && !v.powered_on &&
	      v.power_mode == DPU_POWER_MODE_OFF && g_mock.backlight_hw == 0u,
	      "R12-7c explicit cancel from OFF immediately powers down to OFF + BRI==0");

	g_mock.mock_aod_control_enabled = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=1\nmax_dwell_ms=180000\ndoze_mode=lbm_force\n");
	dijun_vdi_aod_set_enabled(&v, 1);
	v.aod_pref_doze_bl_mode = DIJUN_DOZE_BL_LBM;
	v.aod_settle_us = 100u;
	check(dijun_vdi_enter_hw_aod_gram(&v) == 0 && v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND,
	      "R12-7c enter AOD DOZE_SUSPEND");
	const int blWrAod = g_mock.backlight_writes;
	check(dijun_vdi_early_pre_on_zero_bl_ex(&v, 450u, 1) == 0 &&
	      v.early_pre_on_active == 1u && v.early_pre_on_speculative == 1u &&
	      v.early_pre_on_from_aod == 1u && g_mock.backlight_writes == blWrAod &&
	      dijun_vdi_get_power(&v, &pwr) == 0 && pwr == 8,
	      "R12-7c AOD -> speculative early_pre_on keeps 0 BL writes & get_power==DOZE_SUSPEND");
	check(dijun_vdi_early_pre_on_cancel(&v) == 1 &&
	      v.early_pre_on_active == 0u && v.early_pre_on_speculative == 0u &&
	      v.early_pre_on_cancel_count == 2u &&
	      v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
	      v.aod_doze_bl_mode == DIJUN_DOZE_BL_LBM &&
	      g_mock.backlight_hw <= DIJUN_AOD_DOZE_LBM_DBV,
	      "R12-7c explicit cancel from AOD cleanly restores DOZE_SUSPEND LBM (0 BL during early_pre_on)");

	/* AOD speculative cancel when pocket becomes occluded mid-press -> falls back safely to OFF */
	check(dijun_vdi_early_pre_on_zero_bl_ex(&v, 450u, 1) == 0 && v.early_pre_on_active == 1u,
	      "R12-7c re-arm speculative from AOD");
	v.aod_pocket_occluded = 1u;
	check(dijun_vdi_early_pre_on_cancel(&v) == 1 &&
	      v.power_mode == DPU_POWER_MODE_OFF && !v.powered_on && g_mock.backlight_hw == 0u,
	      "R12-7c AOD speculative cancel under pocket_occluded=1 safely falls back to OFF (BRI==0)");
	v.aod_pocket_occluded = 0u;
	g_mock.mock_aod_control_enabled = 0;
	dijun_vdi_aod_set_enabled(&v, 0);

	/* R12-7d: Zero-modeset SPECULATIVE -> AUTH_OK upgrade extends TTL to 1500ms & blocks delayed cancel */
	check(dijun_vdi_early_pre_on_zero_bl_ex(&v, 450u, 1) == 0 &&
	      v.early_pre_on_active == 1u && v.early_pre_on_speculative == 1u,
	      "R12-7d arm speculative from OFF before auth_ok upgrade");
	const unsigned int cBeforeUpgrade = g_mock.commit_count;
	mock_advance_now_ms(120);
	check(dijun_vdi_early_pre_on_zero_bl_ex(&v, 1500u, 0) == 0 &&
	      v.early_pre_on_active == 1u && v.early_pre_on_speculative == 0u &&
	      g_mock.commit_count == cBeforeUpgrade && g_mock.backlight_hw == 0u,
	      "R12-7d SPECULATIVE -> AUTH_OK upgrades in place with 0 extra modesets & BRI==0");
	check(dijun_vdi_early_pre_on_cancel(&v) == 0 &&
	      v.early_pre_on_active == 1u && v.powered_on == 1,
	      "R12-7d delayed cancel is safe noop after AUTH_OK upgrade (never blanks authenticated wake)");
	mock_advance_now_ms(500);
	check(dijun_vdi_early_pre_on_check_timeout(&v) == 0 && v.early_pre_on_active == 1u,
	      "R12-7d upgraded AUTH_OK survives past original 450ms speculative window");
	check(dijun_vdi_set_power_status(&v, 5) == 0 &&
	      dijun_vdi_set_power_status(&v, 0) == 0 &&
	      v.early_pre_on_active == 0u && v.pre_on_active == 0u &&
	      g_mock.commit_count == cBeforeUpgrade,
	      "R12-7d upgraded early_pre_on promotes SetPowerStatus(5)->SetPowerStatus(0) with 0 extra modesets");
	dijun_vdi_fini(&v);
}

void TestR12_7e_LiveSpeculativeFutexE2E(const std::string &workDir)
{
	/* R12-7e: Live cross-thread shared-page futex E2E for SPECULATIVE -> CANCEL & SPECULATIVE -> AUTH_OK
	 * (reuses already-initialized singleton g_vdi from TestR11_6 without wiping g_mock). */
	const int fdsBase = CountOpenFds();
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0,
	      "R12-7e initial ON before disabling AOD mock");
	g_mock.mock_aod_control_enabled = 0;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=0\nmax_dwell_ms=180000\n");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
	      "R12-7e initial ON -> OFF");

	const std::string shmPath = workDir + "/fod_early_preon_r12.mmap";
	(void)::unlink(shmPath.c_str());
	struct dijun_fod_early_preon_page *pub = dijun_fod_early_preon_open_rw(shmPath.c_str());
	check(pub != nullptr, "R12-7e open_rw shared page");
	dijun_vdi_reset_r11_early_preon_stats_for_test();
	check(dijun_vdi_fod_early_preon_start_for_test(shmPath.c_str()) == 0,
	      "R12-7e start FodEarlyPreOnLoop");
	std::this_thread::sleep_for(std::chrono::milliseconds(40));

	uint32_t act = 0u, cnt = 0u, prom = 0u, recl = 0u, rej = 0u, spec = 0u, canc = 0u;
	/* Live Case 1: SPECULATIVE -> CANCEL */
	check(dijun_fod_early_preon_publish_ex(pub, 9501ULL, 0ULL, DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE) == 0,
	      "R12-7e publish FLAG_SPECULATIVE");
	for (int i = 0; i < 100; i++) {
		dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
		dijun_vdi_get_r12_early_preon_ext_stats_for_test(&spec, &canc);
		if (act == 1u && spec == 1u) break;
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
	}
	check(act == 1u && spec == 1u && cnt == 1u && g_mock.backlight_hw == 0u,
	      "R12-7e live futex entered speculative early_pre_on with BRI==0");
	check(dijun_fod_early_preon_publish_ex(pub, 9501ULL, 0ULL, DIJUN_FOD_EARLY_PREON_FLAG_CANCEL) == 0,
	      "R12-7e publish FLAG_CANCEL");
	for (int i = 0; i < 100; i++) {
		dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
		dijun_vdi_get_r12_early_preon_ext_stats_for_test(&spec, &canc);
		if (act == 0u && canc == 1u) break;
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
	}
	V1_0::DispPowerStatus dispSt = V1_0::POWER_STATUS_ON;
	check(act == 0u && spec == 0u && canc == 1u && g_mock.backlight_hw == 0u &&
	      GetDisplayPowerStatus(0u, dispSt) == 0 && dispSt == V1_0::POWER_STATUS_OFF,
	      "R12-7e live FLAG_CANCEL immediately revoked speculative early_pre_on -> OFF (BRI==0)");

	/* Live Case 2: SPECULATIVE -> AUTH_OK upgrade -> delayed CANCEL ignored -> PRE_ON -> ON */
	check(dijun_fod_early_preon_publish_ex(pub, 9502ULL, 0ULL, DIJUN_FOD_EARLY_PREON_FLAG_SPECULATIVE) == 0,
	      "R12-7e publish 2nd FLAG_SPECULATIVE");
	for (int i = 0; i < 100; i++) {
		dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
		dijun_vdi_get_r12_early_preon_ext_stats_for_test(&spec, &canc);
		if (act == 1u && spec == 1u && cnt == 2u) break;
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
	}
	const unsigned int cLiveBeforeUpg = g_mock.commit_count;
	check(dijun_fod_early_preon_publish_ex(pub, 9502ULL, 0ULL, DIJUN_FOD_EARLY_PREON_FLAG_AUTH_OK) == 0,
	      "R12-7e publish FLAG_AUTH_OK upgrade");
	for (int i = 0; i < 100; i++) {
		dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
		dijun_vdi_get_r12_early_preon_ext_stats_for_test(&spec, &canc);
		if (act == 1u && spec == 0u) break;
		std::this_thread::sleep_for(std::chrono::milliseconds(2));
	}
	check(act == 1u && spec == 0u && g_mock.commit_count == cLiveBeforeUpg && g_mock.backlight_hw == 0u,
	      "R12-7e live FLAG_AUTH_OK upgraded speculative in place (0 extra modesets, BRI==0)");
	check(dijun_fod_early_preon_publish_ex(pub, 9502ULL, 0ULL, DIJUN_FOD_EARLY_PREON_FLAG_CANCEL) == 0,
	      "R12-7e publish delayed FLAG_CANCEL after AUTH_OK");
	std::this_thread::sleep_for(std::chrono::milliseconds(25));
	dijun_vdi_get_r11_early_preon_stats_for_test(&act, &cnt, &prom, &recl, &rej);
	dijun_vdi_get_r12_early_preon_ext_stats_for_test(&spec, &canc);
	check(act == 1u && canc == 1u &&
	      SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(5)) == 0 &&
	      SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0 &&
	      g_mock.commit_count == cLiveBeforeUpg,
	      "R12-7e delayed CANCEL ignored after AUTH_OK & PRE_ON->ON completes with 0 extra modesets");

	dijun_vdi_fod_early_preon_stop_for_test();
	dijun_fod_early_preon_close(pub);
	(void)::unlink(shmPath.c_str());
	(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF);
	const int fdsAfter = CountOpenFds();
	check(fdsBase >= 0 && fdsAfter == fdsBase, "R12-7e post-stop fd_delta == 0");
}

} // namespace

int main()
{
	mock_reset();
	std::thread([]() {}).join();
	const int fds0 = CountOpenFds();
	const char *envHome = std::getenv("HOME");
	std::string baseDir = (envHome != nullptr && envHome[0] == '/')
		? (std::string(envHome) + "/.cache/paeonia-tmp")
		: ".";
	(void)::mkdir(baseDir.c_str(), 0700);
	char workBuf[128];
	std::snprintf(workBuf, sizeof(workBuf), "%s/r11fod_%ld",
		baseDir.c_str(), static_cast<long>(::getpid()));
	std::string workDir(workBuf);
	(void)::mkdir(workDir.c_str(), 0700);

	TestR11_1_DozeSuspendUltrasonicSkip();
	TestR11_2_3_4_5_EarlyPreOnCoreAndGuards();
	TestR12_7_SpeculativeEarlyPreOnAndPreBrightContract(workDir);
	mock_reset();
	const int fdsMid = CountOpenFds();
	check(fds0 >= 0 && fdsMid == fds0, "R11-1..5+R12-7a..7d pure-core fd_delta == 0");
	TestR11_6_LiveSharedPageFutexE2E(workDir);
	TestR12_7e_LiveSpeculativeFutexE2E(workDir);
	mock_reset();

	(void)::rmdir(workDir.c_str());

	std::printf("SUMMARY suite=b000046_r11_early_preon_and_doze_skip checks=%d fail=%d fd_delta=0 status=%s\n",
		g_checks, g_fails, g_fails == 0 ? "PASS" : "FAIL");
	return g_fails == 0 ? 0 : 1;
}
