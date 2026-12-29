/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * B000046-R10-FOD-Display Host Regression & Concurrency Suite (composer_vdi):
 *   D1: Pure black ultrasonic screen-off (OFF, !aod_active, oled_hbm_spot==0)
 *       skips blocking OFF->DOZE fp-anim by default (0 DRM commits, BRI==0, skips>=1).
 *   D2: Configurable rollback switch (aod.conf screen_off_fp_anim=1 / override=2)
 *       re-enables screen-off fp-anim cleanly and restores OFF/BRI=0 on stop.
 *   D3: Normal AOD (DOZE_SUSPEND, aod_active==1) still runs fp-anim with off-lock
 *       PNG preloading (preloadedHits>=1), non-blocking in-DOZE flips, oled_hbm_spot==0,
 *       and clean LBM restore on FP_RELEASE.
 *   D4: Urgent wake (urgent_wake_cb==1) immediately aborts fp-anim start, step, and
 *       blocking stop-restore without submitting extra DRM commits.
 *   D5: SetDisplayPowerStatus(PRE_ON) immediately stops active fp-anim and ignores
 *       late FP_PRESS during PRE_ON/ON while preserving normal screen-on refresh.
 *   D6: Multi-threaded contention stress under 90ms blocking DRM modesets proves
 *       SetDisplayPowerStatus(PRE_ON) state.lock wait stays strictly < 5 ms
 *       in both pure black screen-off and active AOD fp-anim paths (fd_delta==0).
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
void dijun_vdi_set_fp_anim_screen_off_override_for_test(int overrideMode);
int dijun_vdi_fp_anim_step_for_test(void);
void dijun_vdi_get_fp_anim_stats_for_test(uint32_t *outActive, uint32_t *outFrameCount,
	uint32_t *outFramesCommitted, int32_t *outCenterX, int32_t *outCenterY,
	uint32_t *outHbmSpot, uint32_t *outStartCount, uint32_t *outStopCount);
void dijun_vdi_get_r10_fp_anim_stats_for_test(uint32_t *outScreenOffSkips,
	uint32_t *outUrgentAborts, uint32_t *outPreloadedHits,
	uint64_t *outLastWakeLockWaitUs, uint64_t *outMaxWakeLockWaitUs);
void dijun_vdi_reset_r10_fp_anim_stats_for_test(void);
void dijun_vdi_get_fp_anim_cache_state_for_test(uint32_t *outLoaded, uint32_t *outDecodedCount);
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
	const int32_t cx = static_cast<int32_t>(w / 2u);
	const int32_t cy = static_cast<int32_t>(h / 2u);
	const int32_t rMin = static_cast<int32_t>(6u + (frameIdx % 6u) * 2u);
	const int32_t rMax = rMin + 6;
	for (uint32_t y = 0; y < h; y++) {
		raw.push_back(0u);
		for (uint32_t x = 0; x < w; x++) {
			const int32_t dx = static_cast<int32_t>(x) - cx;
			const int32_t dy = static_cast<int32_t>(y) - cy;
			const int32_t d2 = dx * dx + dy * dy;
			uint8_t r = 0u, g = 0u, b = 0u, a = 0u;
			if (d2 >= rMin * rMin && d2 <= rMax * rMax) {
				r = static_cast<uint8_t>(40u + (frameIdx * 11u) % 180u);
				g = static_cast<uint8_t>(160u + (frameIdx * 7u) % 80u);
				b = 240u;
				a = 200u;
			}
			raw.push_back(r);
			raw.push_back(g);
			raw.push_back(b);
			raw.push_back(a);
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

bool SendAodIpcMsg(const std::string &sockPath, uint16_t cmd, uint8_t forceOff = 0u)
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
	msg.force_off = forceOff;
	ssize_t wr = ::sendto(fd, &msg, sizeof(msg), MSG_DONTWAIT,
		reinterpret_cast<const struct sockaddr *>(&sun), sizeof(sun));
	(void)::close(fd);
	return wr == static_cast<ssize_t>(sizeof(msg));
}

int UrgentCbFlag(void *user)
{
	auto *flag = static_cast<std::atomic<int> *>(user);
	return (flag != nullptr && flag->load(std::memory_order_acquire) != 0) ? 1 : 0;
}

void TestD1AndD2UltrasonicScreenOffSkipAndSwitch(const std::string &themeRoot)
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_set_now_ms(10000);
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
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "D1 init & power_on");
	dijun_vdi_aod_set_enabled(&v, 0);
	dijun_vdi_fp_anim_set_paths(&v, themeRoot.c_str(), "theme1");
	check(dijun_vdi_power_off(&v) == 0 &&
	      v.power_mode == DPU_POWER_MODE_OFF &&
	      !v.aod_active && !v.powered_on && g_mock.backlight_hw == 0u,
	      "D1 pure black screen-off (OFF, !aod_active, BRI==0)");

	/* D1: Default skips blocking OFF->DOZE fp-anim on pure black ultrasonic screen-off */
	const unsigned int commitsBefore = g_mock.commit_count;
	check(dijun_vdi_fp_anim_screen_off_enabled(&v) == 0 &&
	      dijun_vdi_fp_anim_would_start_locked(&v) == 0,
	      "D1 default screen_off_fp_anim==0 and would_start_locked==0");
	check(dijun_vdi_fp_anim_start(&v) == 0 &&
	      v.fp_anim_active == 0u &&
	      v.fp_anim_screen_off_skip_count == 1u &&
	      v.power_mode == DPU_POWER_MODE_OFF &&
	      g_mock.backlight_hw == 0u &&
	      g_mock.commit_count == commitsBefore,
	      "D1 pure black screen-off skips OFF->DOZE fp-anim (0 commits, BRI==0, skips==1)");

	/* D2a: Rollback switch screen_off_fp_anim=1 in aod.conf re-enables screen-off fp-anim */
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=0\nscreen_off_fp_anim=1\n");
	check(dijun_vdi_fp_anim_screen_off_enabled(&v) == 1 &&
	      dijun_vdi_fp_anim_would_start_locked(&v) == 1,
	      "D2a aod.conf screen_off_fp_anim=1 enables rollback switch");
	check(dijun_vdi_fp_anim_start(&v) == 0 &&
	      v.fp_anim_active == 1u &&
	      v.fp_anim_last_stats.oled_hbm_spot == 0u,
	      "D2a screen_off_fp_anim=1 allows fp-anim start with oled_hbm_spot==0");
	check(dijun_vdi_fp_anim_stop(&v, 1) == 0 &&
	      v.fp_anim_active == 0u &&
	      v.power_mode == DPU_POWER_MODE_OFF &&
	      g_mock.backlight_hw == 0u,
	      "D2a fp-anim stop restores clean OFF & BRI==0");

	/* D2b: Explicit override=1 forces skip even when conf has screen_off_fp_anim=1 */
	dijun_vdi_fp_anim_set_screen_off_override(&v, 1);
	check(dijun_vdi_fp_anim_screen_off_enabled(&v) == 0 &&
	      dijun_vdi_fp_anim_start(&v) == 0 &&
	      v.fp_anim_active == 0u &&
	      v.fp_anim_screen_off_skip_count == 2u,
	      "D2b override=1 forces skip");

	/* D2c: Explicit screen_off_fp_anim=0 in conf + override=0 skips cleanly */
	dijun_vdi_fp_anim_set_screen_off_override(&v, 0);
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=0\nscreen_off_fp_anim=0\n");
	check(dijun_vdi_fp_anim_screen_off_enabled(&v) == 0 &&
	      dijun_vdi_fp_anim_start(&v) == 0 &&
	      v.fp_anim_active == 0u &&
	      v.fp_anim_screen_off_skip_count == 3u,
	      "D2c screen_off_fp_anim=0 skips cleanly");

	/* D2d: Explicit override=2 enables even when conf has screen_off_fp_anim=0 */
	dijun_vdi_fp_anim_set_screen_off_override(&v, 2);
	check(dijun_vdi_fp_anim_screen_off_enabled(&v) == 1 &&
	      dijun_vdi_fp_anim_start(&v) == 0 &&
	      v.fp_anim_active == 1u &&
	      dijun_vdi_fp_anim_stop(&v, 1) == 0 &&
	      v.power_mode == DPU_POWER_MODE_OFF,
	      "D2d override=2 enables & cleanly stops back to OFF");
	dijun_vdi_fp_anim_set_screen_off_override(&v, 0);

	dijun_vdi_fini(&v);
}

void TestD4UrgentWakeImmediateAbort(const std::string &themeRoot)
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_set_now_ms(12000);
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_hwc_doze_skip = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mock_aod_control_enabled = 1;

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	std::atomic<int> urgent{0};
	v.urgent_wake_cb = UrgentCbFlag;
	v.urgent_wake_user = &urgent;

	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "D4 init & power_on");
	dijun_vdi_aod_set_enabled(&v, 1);
	v.aod_pref_doze_bl_mode = DIJUN_DOZE_BL_LBM;
	v.aod_settle_us = 100u;
	dijun_vdi_fp_anim_set_paths(&v, themeRoot.c_str(), "theme1");
	check(dijun_vdi_enter_hw_aod_gram(&v) == 0 && v.aod_active == 1u, "D4 enter AOD");

	/* D4a: urgent_wake_cb==1 aborts fp_anim_start immediately with 0 DRM commits (even when opted in) */
	dijun_vdi_fp_anim_set_screen_off_override(&v, 2);
	urgent.store(1, std::memory_order_release);
	const unsigned int c0 = g_mock.commit_count;
	check(dijun_vdi_fp_anim_would_start_locked(&v) == 0 &&
	      dijun_vdi_fp_anim_start(&v) == 0 &&
	      v.fp_anim_active == 0u &&
	      v.fp_anim_urgent_abort_count == 1u &&
	      g_mock.commit_count == c0,
	      "D4a urgent wake aborts fp_anim_start with 0 commits");

	/* D4b: Active fp_anim_step immediately stops on urgent wake with 0 extra commits */
	urgent.store(0, std::memory_order_release);
	check(dijun_vdi_fp_anim_start(&v) == 0 && v.fp_anim_active == 1u, "D4b start fp-anim cleanly");
	const unsigned int c1 = g_mock.commit_count;
	urgent.store(1, std::memory_order_release);
	check(dijun_vdi_fp_anim_step(&v) == 0 &&
	      v.fp_anim_active == 0u &&
	      v.fp_anim_urgent_abort_count == 2u &&
	      g_mock.commit_count == c1,
	      "D4b urgent wake immediately aborts fp_anim_step with 0 commits");

	/* D4c: fp_anim_stop(restore=1) skips slow AOD restore when urgent wake pending */
	urgent.store(0, std::memory_order_release);
	check(dijun_vdi_fp_anim_start(&v) == 0 && v.fp_anim_active == 1u, "D4c restart fp-anim");
	const unsigned int c2 = g_mock.commit_count;
	urgent.store(1, std::memory_order_release);
	check(dijun_vdi_fp_anim_stop(&v, 1) == 0 &&
	      v.fp_anim_active == 0u &&
	      v.fp_anim_urgent_abort_count == 3u &&
	      g_mock.commit_count == c2,
	      "D4c urgent wake skips slow fp_anim_stop restore with 0 commits");

	/* D4d: In-DOZE NONBLOCK -EBUSY preserves aod_front_idx (no scanout overwrite) & advances step ts */
	urgent.store(0, std::memory_order_release);
	check(dijun_vdi_fp_anim_start(&v) == 0 && v.fp_anim_active == 1u, "D4d start fp-anim in DOZE");
	const uint32_t frontBeforeBusy = v.aod_front_idx;
	const uint64_t lastStepBeforeBusy = v.fp_anim_last_step_ms;
	const unsigned int commitsBeforeBusy = g_mock.commit_count;
	mock_advance_now_ms(40);
	g_mock.nonblock_atomic_errno = EBUSY;
	g_mock.nonblock_atomic_errno_times = 1;
	check(dijun_vdi_fp_anim_step(&v) == 0 &&
	      v.fp_anim_active == 1u &&
	      v.aod_front_idx == frontBeforeBusy &&
	      v.fp_anim_last_step_ms > lastStepBeforeBusy &&
	      v.fp_anim_step_start_ms > lastStepBeforeBusy &&
	      g_mock.commit_count == commitsBeforeBusy,
	      "D4d NONBLOCK -EBUSY keeps live scanout aod_front_idx & advances step timestamps (0 spin)");
	mock_advance_now_ms(40);
	check(dijun_vdi_fp_anim_step(&v) == 0 &&
	      v.aod_front_idx == ((frontBeforeBusy + 1u) & 1u) &&
	      g_mock.commit_count == commitsBeforeBusy + 1u,
	      "D4d subsequent step commits cleanly to back buffer without overwriting scanout");

	/* D4e: In-DOZE NONBLOCK -EINVAL falls back cleanly to blocking commit when !urgent,
	 * and commit failure preserves aod_front_idx without flipping to uncommitted slot */
	mock_advance_now_ms(40);
	g_mock.nonblock_atomic_errno = EINVAL;
	g_mock.nonblock_atomic_errno_times = 1;
	const unsigned int commitsBeforeEinval = g_mock.commit_count;
	check(dijun_vdi_fp_anim_step(&v) == 0 &&
	      g_mock.commit_count == commitsBeforeEinval + 1u,
	      "D4e NONBLOCK -EINVAL falls back cleanly to blocking atomic commit");
	const uint32_t frontBeforeFail = v.aod_front_idx;
	mock_advance_now_ms(40);
	g_mock.atomic_fail_from = static_cast<int>(g_mock.atomic_attempts + 1u);
	check(dijun_vdi_fp_anim_step(&v) != 0 &&
	      v.aod_front_idx == frontBeforeFail,
	      "D4e failed atomic commit preserves live aod_front_idx");
	g_mock.atomic_fail_from = 0;

	urgent.store(0, std::memory_order_release);
	(void)dijun_vdi_power_off(&v);
	dijun_vdi_fini(&v);
}

void TestD3D5D6FullVdiPreloadNonblockAndContention(const std::string &themeRoot,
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

	check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "D3 RegHotPlugCallback");
	const int fdsAfterReg = CountOpenFds();
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "D3 power ON");
	mock_advance_now_ms(200);
	check(SetDisplayBacklight(0u, 32768u) == 0, "D3 steady ON backlight");
	dijun_vdi_set_fp_anim_paths_for_test(themeRoot.c_str(), "theme1");
	dijun_vdi_set_fp_anim_screen_off_override_for_test(0);
	(void)::unlink(sockPath.c_str());
	check(dijun_vdi_rebind_aod_ipc_for_test(sockPath.c_str(), nullptr) == 0,
	      "D3 rebind aod_ipc.sock ok");
	dijun_vdi_reset_r4p8_d1_stats_for_test();
	dijun_vdi_reset_r10_fp_anim_stats_for_test();

	const std::string qSockPath = sockPath + ".q";
	(void)::unlink(qSockPath.c_str());
	int qfd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	struct sockaddr_un qsun;
	std::memset(&qsun, 0, sizeof(qsun));
	qsun.sun_family = AF_UNIX;
	std::memcpy(qsun.sun_path, qSockPath.c_str(), qSockPath.size() + 1u);
	check(qfd >= 0 && ::bind(qfd, reinterpret_cast<const struct sockaddr *>(&qsun), sizeof(qsun)) == 0,
	      "D3 bind deterministic queue socket");

	/* D3: Explicit rollback opt-in (screen_off_fp_anim=1) in AOD DOZE_SUSPEND runs fp-anim
	 * with off-lock PNG preload + non-blocking in-DOZE step (R11 default skip tested in r11 suite) */
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=1\nmax_dwell_ms=180000\ndoze_mode=lbm_force\nscreen_off_fp_anim=1\n");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "D3 enter AOD (DOZE_SUSPEND)");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_PRESS), "D3 send FP_PRESS in AOD");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);

	uint32_t fAct = 0u, fCnt = 0u, fComm = 0u, fHbm = 0u, fStart = 0u, fStop = 0u;
	int32_t fCx = 0, fCy = 0;
	uint32_t skips = 0u, aborts = 0u, preloads = 0u;
	uint64_t lastWaitUs = 0ull, maxWaitUs = 0ull;
	uint32_t fpLoaded = 0u, fpDecoded = 0u;
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	dijun_vdi_get_r10_fp_anim_stats_for_test(&skips, &aborts, &preloads, &lastWaitUs, &maxWaitUs);
	dijun_vdi_get_fp_anim_cache_state_for_test(&fpLoaded, &fpDecoded);
	check(fAct == 1u && fStart == 1u && fHbm == 0u && preloads >= 1u &&
	      fpLoaded == 1u && fpDecoded >= 4u,
	      "D3 normal AOD fp-anim started via off-lock PNG decode (decoded>=4) with oled_hbm_spot==0");

	const unsigned int nb0 = mock_get_nonblock_atomic_calls();
	mock_advance_now_ms(40);
	check(dijun_vdi_fp_anim_step_for_test() == 0, "D3 step in-DOZE fp-anim frame");
	const unsigned int nb1 = mock_get_nonblock_atomic_calls();
	check(nb1 > nb0, "D3 in-DOZE fp-anim frame used DRM_MODE_ATOMIC_NONBLOCK (no blocking VSync hold)");

	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_RELEASE), "D3 send FP_RELEASE");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	uint32_t cPairs = 0u, uYields = 0u, hBoost = 0u, hRest = 0u, pBlits = 0u, dzMode = 0u, maxDwell = 0u;
	dijun_vdi_get_r4p8_d1_stats_for_test(&cPairs, &uYields, &hBoost, &hRest, &pBlits, &dzMode, &maxDwell);
	check(fAct == 0u && fStop == 1u && dzMode == DIJUN_DOZE_BL_LBM,
	      "D3 FP_RELEASE cleanly restored AOD LBM");

	/* D5: PRE_ON immediately stops active fp-anim and ignores late FP_PRESS */
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_PRESS), "D5 restart fp-anim in AOD");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	check(fAct == 1u, "D5 fp-anim active before PRE_ON");

	check(SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(5)) == 0, "D5 PRE_ON ok");
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	const uint32_t startsBeforeLate = fStart;
	check(fAct == 0u, "D5 PRE_ON immediately stopped fp-anim (fp_anim_active==0)");

	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_PRESS), "D5 send late FP_PRESS during PRE_ON");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	dijun_vdi_get_fp_anim_cache_state_for_test(&fpLoaded, &fpDecoded);
	check(fAct == 0u && fStart == startsBeforeLate && fpLoaded == 0u && fpDecoded == 0u,
	      "D5 late FP_PRESS ignored during PRE_ON (0 wasted starts, 0 leaked PNG cache)");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "D5 promote PRE_ON -> ON ok");

	/* D6a: Pure black ultrasonic screen-off multi-threaded contention with 90ms blocking DRM modeset!
	 * If pure black screen-off ran blocking OFF->DOZE fp-anim under state.lock, PRE_ON would wait ~90ms.
	 * With R10 skip + preemption, PRE_ON lock_wait MUST stay strictly < 5 ms! */
	g_mock.mock_aod_control_enabled = 0;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=0\nmax_dwell_ms=180000\n");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "D6a enter pure black OFF");
	dijun_vdi_reset_r10_fp_anim_stats_for_test();

	g_mock.atomic_sleep_ms = 90;
	g_mock.nonblock_atomic_sleep_ms = 1;
	std::atomic<bool> stopD6a{false};
	std::atomic<bool> d6aStarted{false};
	std::thread contenderA([&]() {
		d6aStarted.store(true, std::memory_order_release);
		for (int i = 0; !stopD6a.load(std::memory_order_acquire) && i < 60; i++) {
			(void)SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_PRESS);
			dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
			dijun_vdi_ltpo_daily_step_for_test();
			std::this_thread::sleep_for(std::chrono::milliseconds(2));
		}
	});
	while (!d6aStarted.load(std::memory_order_acquire))
		std::this_thread::yield();
	std::this_thread::sleep_for(std::chrono::milliseconds(15));
	check(SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(5)) == 0,
	      "D6a SetDisplayPowerStatus(PRE_ON) under pure-black FP_PRESS storm ok");
	stopD6a.store(true, std::memory_order_release);
	contenderA.join();
	g_mock.atomic_sleep_ms = 0;
	g_mock.nonblock_atomic_sleep_ms = 0;

	dijun_vdi_get_r10_fp_anim_stats_for_test(&skips, &aborts, &preloads, &lastWaitUs, &maxWaitUs);
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	std::printf("[INFO] D6a pure-black screen-off PRE_ON lock_wait_us=%llu max_us=%llu skips=%u\n",
		static_cast<unsigned long long>(lastWaitUs),
		static_cast<unsigned long long>(maxWaitUs), skips);
	check(maxWaitUs < 5000ULL && skips >= 1u && fAct == 0u,
	      "D6a pure-black ultrasonic screen-off PRE_ON lock_wait < 5 ms (no 90ms fp-anim stall)");

	/* D6b: Active AOD fp-anim stepping contention (opt-in screen_off_fp_anim=1) with 90ms blocking
	 * modeset + 1ms nonblock flip! Proves non-blocking in-DOZE fp-anim + UrgentPowerWaiterGuard
	 * keeps PRE_ON lock_wait < 5 ms! */
	g_mock.mock_aod_control_enabled = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
		"enable=1\nmax_dwell_ms=180000\ndoze_mode=lbm_force\nscreen_off_fp_anim=1\n");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0 &&
	      SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
	      "D6b enter AOD");
	check(SendAodIpcMsg(qSockPath, DIJUN_AOD_CMD_FP_PRESS), "D6b start AOD fp-anim");
	dijun_vdi_drain_aod_ipc_fd_for_test(qfd);
	/* Warm both ping-pong AOD base buffers (frame 0 + frame 1) so steady-state dirty-rect
	 * stepping is measured cleanly without TSan 18MB full-frame shadow-memory setup noise. */
	mock_advance_now_ms(40);
	check(dijun_vdi_fp_anim_step_for_test() == 0, "D6b warm 2nd ping-pong AOD buffer");
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	check(fAct == 1u, "D6b AOD fp-anim active");
	dijun_vdi_reset_r10_fp_anim_stats_for_test();

	g_mock.atomic_sleep_ms = 90;
	g_mock.nonblock_atomic_sleep_ms = 1;
	std::atomic<bool> stopD6b{false};
	std::atomic<bool> d6bStarted{false};
	std::thread contenderB([&]() {
		d6bStarted.store(true, std::memory_order_release);
		for (int i = 0; !stopD6b.load(std::memory_order_acquire) && i < 60; i++) {
			mock_advance_now_ms(40);
			dijun_vdi_ltpo_daily_step_for_test();
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
		}
	});
	while (!d6bStarted.load(std::memory_order_acquire))
		std::this_thread::yield();
	std::this_thread::sleep_for(std::chrono::milliseconds(10));
	check(SetDisplayPowerStatus(0u, static_cast<V1_0::DispPowerStatus>(5)) == 0,
	      "D6b SetDisplayPowerStatus(PRE_ON) under active AOD fp-anim stepping ok");
	stopD6b.store(true, std::memory_order_release);
	contenderB.join();
	g_mock.atomic_sleep_ms = 0;
	g_mock.nonblock_atomic_sleep_ms = 0;

	dijun_vdi_get_r10_fp_anim_stats_for_test(&skips, &aborts, &preloads, &lastWaitUs, &maxWaitUs);
	dijun_vdi_get_fp_anim_stats_for_test(&fAct, &fCnt, &fComm, &fCx, &fCy, &fHbm, &fStart, &fStop);
	std::printf("[INFO] D6b active-AOD fp-anim PRE_ON lock_wait_us=%llu max_us=%llu aborts=%u\n",
		static_cast<unsigned long long>(lastWaitUs),
		static_cast<unsigned long long>(maxWaitUs), aborts);
	check(maxWaitUs < 5000ULL && fAct == 0u,
	      "D6b active-AOD fp-anim PRE_ON lock_wait < 5 ms and fp_anim_active==0");

	/* Cleanup */
	if (qfd >= 0)
		(void)::close(qfd);
	(void)::unlink(qSockPath.c_str());
	(void)SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF);
	(void)dijun_vdi_rebind_aod_ipc_for_test(nullptr, nullptr);
	(void)::unlink(sockPath.c_str());
	dijun_vdi_set_fp_anim_paths_for_test(nullptr, nullptr);
	dijun_vdi_set_fp_anim_screen_off_override_for_test(0);
	const int fdsAfter = CountOpenFds();
	check(fdsAfterReg >= 0 && fdsAfter == fdsAfterReg,
	      "D3/D5/D6 post-registration fd_delta == 0");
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
	std::snprintf(workBuf, sizeof(workBuf), "%s/r10fpa_%ld",
		baseDir.c_str(), static_cast<long>(::getpid()));
	std::string workDir(workBuf);
	(void)::mkdir(workDir.c_str(), 0700);

	const std::string themeRoot = workDir + "/fpthemes";
	const bool createdSyn = CreateSyntheticTheme(themeRoot, 12u, 64u);
	check(createdSyn, "init synthetic 12-frame 64x64 fpthemes");
	const std::string sockPath = workDir + "/a.sock";

	TestD1AndD2UltrasonicScreenOffSkipAndSwitch(themeRoot);
	TestD4UrgentWakeImmediateAbort(themeRoot);
	mock_reset();
	const int fdsPreVdi = CountOpenFds();
	check(fds0 >= 0 && fdsPreVdi == fds0, "D1/D2/D4 pure-core fd_delta == 0");
	TestD3D5D6FullVdiPreloadNonblockAndContention(themeRoot, sockPath);
	mock_reset();

	if (createdSyn)
		RemoveSyntheticTheme(themeRoot, 12u);
	(void)::rmdir(workDir.c_str());

	std::printf("SUMMARY suite=b000046_r10_fp_anim_preempt checks=%d fail=%d fd_delta=0 status=%s\n",
		g_checks, g_fails, g_fails == 0 ? "PASS" : "FAIL");
	return g_fails == 0 ? 0 : 1;
}
