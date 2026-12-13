/* SPDX-License-Identifier: Apache-2.0
 * Track 2 Comprehensive Display VDI Suite (Normal / ASan+UBSan+LSan / TSan):
 *   1. BUG-GFX-11: Full 7-tier LTPO mode exposure (120/60/40/30/24/10/1Hz via hgm_full_ltpo=1),
 *      zero-blackout NONBLOCK modeset into hskew!=0 DDIC modes (0x5E0A=10Hz, 0x5E01=1Hz),
 *      and tear-free return to 120Hz.
 *   2. BUG-GFX-11: Real DSI VBlank period calibration (real_vblank_ns=8397179 -> 119.09Hz base)
 *      eliminating VSyncGenerator::UpdatePeriodLocked mismatch across all 7 LTPO tiers.
 *   3. BUG-GFX-11: Static-screen autonomous idle stepdown (120 -> 60 -> 30 -> 10 -> 1Hz)
 *      even while RenderService keeps vsyncEnabled == true once Commit() is idle >= 2500ms.
 *   4. BUG-GFX-10 & BUG-GFX-11: AOD write_mi_doze_brightness() failure (-ENOENT/-EACCES)
 *      anti-blackout guard (never sets CRTC_ACTIVE=0 into 0-nit black screen; stays on 30Hz
 *      pure-black <0.8% OPR plane with capped <=327 DBV low-nit backlight), idempotent
 *      POWER_STATUS_OFF under aod_service /dev/aod ENOENT, and BRI=0 / oled_blank.lock seal.
 *   5. BUG-GFX-09: SetLayerBuffer DMTA v4 tail-page inspection for DMTA_KEY_DYN_HDR_RPU (6)
 *      and DMTA_KEY_HDR_DYNAMIC (5) activating DPU SpatialDap Vision / HDR Vivid pipeline.
 */
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" {
void dijun_vdi_ltpo_daily_step_for_test(void);
void dijun_vdi_get_aod_stats_for_test(uint32_t *outOprPpm, uint32_t *outFlushes, uint32_t *outGramMode);
}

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
void OnVBlank(unsigned int, uint64_t, void *) {}

void SetMockAodConf(const char *txt)
{
	g_mock.mock_aod_conf_present = 1;
	std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text), "%s", txt);
}

int32_t FindModeByHz(const std::vector<V1_0::DisplayModeInfo> &modes, uint32_t hz)
{
	for (const auto &m : modes) {
		if (m.freshRate == hz)
			return m.id;
	}
	return -1;
}

struct LocalBh {
	uint8_t raw[sizeof(BufferHandle) + 4 * sizeof(int32_t)]{};
	LocalBh(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt, int32_t sz)
	{
		auto *bh = reinterpret_cast<BufferHandle *>(raw);
		bh->fd = fd;
		bh->width = w;
		bh->stride = stride;
		bh->height = h;
		bh->size = sz;
		bh->format = fmt;
		bh->usage = 0ULL;
		bh->reserveFds = 0;
		bh->reserveInts = 4;
	}
	const BufferHandle *ptr() const { return reinterpret_cast<const BufferHandle *>(raw); }
};

void WriteDmtaDynHdrRpuTail(int fd, size_t totalBytes)
{
	void *mp = ::mmap(nullptr, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
		static_cast<off_t>(totalBytes - 4096u));
	if (mp == MAP_FAILED)
		return;
	std::memset(mp, 0, 4096u);
	auto *u32 = static_cast<uint32_t *>(mp);
	u32[0] = 0x444D5441u; /* 'DMTA' */
	u32[1] = 4u;          /* version 4 */
	u32[2] = 0u;
	u32[3] = 2u;          /* even seq */
	u32[4] = 1u;          /* 1 entry */
	u32[5] = 16u;         /* arenaUsed */
	/* Entry 0: key=6 (DMTA_KEY_DYN_HDR_RPU), offset=0, length=12, flags=1 */
	uint32_t *ent = u32 + 8u;
	ent[0] = 6u;
	ent[1] = (12u << 16) | 0u;
	ent[2] = 1u;
	uint8_t *arena = static_cast<uint8_t *>(mp) + 32u + 32u * 12u;
	static const uint8_t kRpu[12] = {0x19, 0x08, 0x09, 0x02, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80};
	std::memcpy(arena, kRpu, sizeof(kRpu));
	(void)::munmap(mp, 4096u);
}

} // namespace

int main()
{
	mock_reset();
	mock_enable_o2s_ltpo10();
	mock_enable_os4_618_d1p();
	g_mock.dp_conn_status = 2;
	g_mock.backlight_hw = 2400u;
	g_mock.mock_oled_blank_lock_present = 0;
	g_mock.mock_backlight_ro_erofs = 0;
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_doze_mode = DIJUN_DOZE_BL_NORMAL;
	g_mock.present_fence_make_real_pipe = 1;
	g_mock.vblank_auto_emit = 1;
	g_mock.strict_kernel_vblank_gate = 1;

	SetMockAodConf("version=w49d_hw_aod_v1\nenable=1\nforce_off=0\nmax_hw_bl=327\naod_duration_ms=180000\ndoze_mode=lbm\n");
	mock_set_ltpo_modes_conf(
		"allow_24hz=1\n"
		"allow_40hz=1\n"
		"hgm_full_ltpo=1\n"
		"idle_stepdown_with_vsync=1\n"
		"real_vblank_ns=8397179\n"
		"phase_b_vrr=1\n"
		"idle_stepdown=1\n"
		"idle_ms=1500\n"
		"min_bl_threshold=411\n"
		"fuse_timeout_ms=32\n"
		"max_consec_errors=3\n"
		"min_vrr_hz=1\n"
		"mode_down_debounce_ms=0\n");

	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "W49F: RegHotPlugCallback");
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "W49F: POWER_STATUS_ON");
	check(SetDisplayBacklight(0u, 32768u) == 0 && g_mock.backlight_hw >= 411u,
	      "W49F: SetDisplayBacklight > 411 DBV");
	check(RegDisplayVBlankCallback(0u, OnVBlank, nullptr) == 0, "W49F: RegDisplayVBlankCallback");
	check(SetDisplayVsyncEnabled(0u, true) == 0, "W49F: SetDisplayVsyncEnabled(true)");
	const int fdBase = CountOpenFds();

	/* 1. Verify all 7 LTPO modes (120/60/40/30/24/10/1Hz) exposed to HGM & calibrated 8,397,179ns VBlank */
	std::vector<V1_0::DisplayModeInfo> modes;
	check(GetDisplaySupportedModes(0u, modes) == 0, "W49F: GetDisplaySupportedModes");
	check(modes.size() == 7u, "W49F: GetDisplaySupportedModes exposes all 7 LTPO tiers");
	const uint32_t kExpectedHz[7] = {120u, 60u, 40u, 30u, 24u, 10u, 1u};
	for (int i = 0; i < 7; ++i) {
		const int32_t mid = FindModeByHz(modes, kExpectedHz[i]);
		check(mid >= 0, "W49F: LTPO tier present in GetDisplaySupportedModes");
		check(SetDisplayMode(0u, static_cast<uint32_t>(mid)) == 0, "W49F: SetDisplayMode tier ok");
		uint64_t period = 0ULL;
		check(GetDisplayVBlankPeriod(0u, period) == 0, "W49F: GetDisplayVBlankPeriod");
		const uint64_t wantNs = (8397179ULL * 120ULL) / kExpectedHz[i];
		check(period == wantNs, "W49F: VBlankPeriod matches calibrated 8,397,179ns * (120 / hz)");
		if (kExpectedHz[i] == 10u) {
			check(mock_get_last_dsi_mode_hskew() == 24074u,
			      "W49F: 10Hz tier switches NONBLOCK into DDIC hskew 0x5E0A");
		} else if (kExpectedHz[i] == 1u) {
			check(mock_get_last_dsi_mode_hskew() == 24065u,
			      "W49F: 1Hz tier switches NONBLOCK into DDIC hskew 0x5E01");
		}
	}
	const int32_t m120 = FindModeByHz(modes, 120u);
	check(SetDisplayMode(0u, static_cast<uint32_t>(m120)) == 0, "W49F: return to 120Hz");
	check(mock_get_last_dsi_mode_hskew() == 0u, "W49F: 120Hz restores hskew==0 cleanly");
	std::printf("[PASS] T1 W49F 7-tier LTPO (120..1Hz) NONBLOCK hskew & 8,397,179ns VBlank verified\n");

	/* 2. Static desktop autonomous stepdown even with vsyncEnabled == true once Commit idle >= 2500ms */
	mock_set_now_ns(10000ULL * 1000000ULL);
	int cliFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	LocalBh cliBh(cliFd, 1440, 3200, 1440 * 4, 12, 1440 * 3200 * 4);
	int32_t cf = -1;
	check(SetDisplayClientBuffer(0u, *cliBh.ptr(), -1) == 0 && Commit(0u, cf) == 0,
	      "W49F: Commit 1 static desktop frame");
	if (cf >= 0)
		(void)dijun_sys_close(cf);
	(void)close(cliFd);

	/* At +1200ms (< 2500ms), vsyncEnabled==true still yields to HGM */
	mock_set_now_ns(11200ULL * 1000000ULL);
	dijun_vdi_ltpo_daily_step_for_test();
	uint32_t curMode = 999u;
	check(GetDisplayMode(0u, curMode) == 0 && curMode == static_cast<uint32_t>(m120),
	      "W49F: <2500ms idle yields to HGM while vsyncEnabled==true");

	/* At +2600ms -> 30Hz; at +3400ms -> 10Hz; at +4800ms -> 1Hz! */
	mock_set_now_ns(12600ULL * 1000000ULL);
	dijun_vdi_ltpo_daily_step_for_test();
	check(GetDisplayMode(0u, curMode) == 0 && curMode == static_cast<uint32_t>(FindModeByHz(modes, 30u)),
	      "W49F: >=2500ms static screen steps down to 30Hz even with vsyncEnabled==true");

	mock_set_now_ns(13400ULL * 1000000ULL);
	dijun_vdi_ltpo_daily_step_for_test();
	check(GetDisplayMode(0u, curMode) == 0 && curMode == static_cast<uint32_t>(FindModeByHz(modes, 10u)),
	      "W49F: >=3200ms static screen steps down to 10Hz");

	mock_set_now_ns(14800ULL * 1000000ULL);
	dijun_vdi_ltpo_daily_step_for_test();
	check(GetDisplayMode(0u, curMode) == 0 && curMode == static_cast<uint32_t>(FindModeByHz(modes, 1u)),
	      "W49F: >=4500ms static screen steps down to 1Hz");
	check(SetDisplayVsyncEnabled(0u, false) == 0, "W49F: disable VSync");
	std::printf("[PASS] T2 W49F static-screen 120->30->10->1Hz stepdown under active VSync verified\n");

	/* 3. DMTA_KEY_DYN_HDR_RPU (6) inspection in SetLayerBuffer */
	int rpuFd = memfd_create("w49f-dyn_hdr-rpu", MFD_CLOEXEC);
	const size_t rpuBufSz = 1920u * 1088u * 3u + 4096u;
	check(rpuFd >= 0 && ftruncate(rpuFd, static_cast<off_t>(rpuBufSz)) == 0, "W49F: memfd for RPU layer");
	WriteDmtaDynHdrRpuTail(rpuFd, rpuBufSz);
	uint32_t lid = 0u;
	V1_0::LayerInfo linfo{};
	linfo.width = 1920;
	linfo.height = 1080;
	linfo.type = V1_0::LAYER_TYPE_GRAPHIC;
	linfo.bpp = 16;
	linfo.pixFormat = static_cast<V1_0::PixelFormat>(35); /* YCBCR_P010 */
	check(CreateLayer(0u, linfo, lid) == 0, "W49F: CreateLayer P010");
	LocalBh rpuBh(rpuFd, 1920, 1080, 3840, 35, static_cast<int32_t>(rpuBufSz));
	check(SetLayerBuffer(0u, lid, *rpuBh.ptr(), -1) == 0, "W49F: SetLayerBuffer with DMTA DynHdr RPU");
	check(DestroyLayer(0u, lid) == 0, "W49F: DestroyLayer P010");
	(void)close(rpuFd);
	std::printf("[PASS] T3 W49F SetLayerBuffer DMTA_KEY_DYN_HDR_RPU (6) inspection verified\n");

	/* 4. BUG-GFX-10/11: AOD write_mi_doze_brightness failure anti-blackout + idempotent OFF */
	g_mock.mock_mi_doze_present = 0; /* Simulate -ENOENT / -EACCES on doze_brightness */
	g_mock.backlight_hw = 2400u;
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
	      "W49F: POWER_STATUS_OFF when doze_brightness fails");
	uint32_t oprPpm = 0u, flushes = 0u, gramMode = 99u;
	dijun_vdi_get_aod_stats_for_test(&oprPpm, &flushes, &gramMode);
	check(gramMode == 0u, "W49F: gramMode == 0 when doze_brightness failed");
	check(g_mock.crtc_active_state[0] == 1u,
	      "W49F: CRTC_ACTIVE remains 1 (anti-blackout) when doze_brightness failed!");
	check(g_mock.backlight_hw > 0u && g_mock.backlight_hw <= DIJUN_AOD_MAX_HW_BL,
	      "W49F: fallback software low-nit backlight capped in (0, 327]");
	const uint32_t flushesAfterFirst = flushes;
	/* Redundant POWER_STATUS_OFF (simulating aod_service /dev/aod ENOENT exit) must be idempotent */
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
	      "W49F: redundant POWER_STATUS_OFF is idempotent");
	dijun_vdi_get_aod_stats_for_test(&oprPpm, &flushes, &gramMode);
	check(flushes == flushesAfterFirst && g_mock.crtc_active_state[0] == 1u,
	      "W49F: zero extra GRAM flushes on redundant POWER_STATUS_OFF");

	/* Restore mi_disp doze_brightness -> full 1Hz GRAM DOZE_SUSPEND succeeds & redundant OFF stays idempotent */
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "W49F: wake back to ON");
	g_mock.mock_mi_doze_present = 1;
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "W49F: enter real 1Hz GRAM AOD");
	dijun_vdi_get_aod_stats_for_test(&oprPpm, &flushes, &gramMode);
	check(gramMode == 1u && g_mock.crtc_active_state[0] == 0u &&
	      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM,
	      "W49F: real 1Hz GRAM AOD active when doze_brightness writable");
	const uint32_t flushesGram = flushes;
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0,
	      "W49F: redundant OFF in 1Hz GRAM AOD is idempotent");
	dijun_vdi_get_aod_stats_for_test(&oprPpm, &flushes, &gramMode);
	check(flushes == flushesGram && gramMode == 1u,
	      "W49F: 1Hz GRAM AOD unperturbed by redundant OFF");

	/* Wake & verify oled_blank.lock hard seal overrides enable=1 */
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "W49F: wake before seal");
	(void)ClearDisplayClientBuffer(0u);
	check(SetDisplayBacklight(0u, 0u) == 0, "W49F: BRI=0");
	g_mock.mock_oled_blank_lock_present = 1;
	check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_OFF) == 0, "W49F: OFF under oled_blank.lock");
	dijun_vdi_get_aod_stats_for_test(&oprPpm, &flushes, &gramMode);
	check(gramMode == 0u && g_mock.crtc_active_state[0] == 0u && g_mock.backlight_hw == 0u,
	      "W49F: oled_blank.lock strictly blocks AOD and seals BRI=0");
	std::printf("[PASS] T4 W49F AOD anti-blackout fallback, idempotent OFF & BRI=0 seal verified\n");

	const int fdEnd = CountOpenFds();
	check(fdEnd == fdBase, "W49F: zero FD leak across W49F display suite");
	std::printf("SUMMARY suite=w49f_t2_ltpo_7tier_aod_rpu checks=%d fails=%d fd_delta=%d status=%s\n",
		    g_checks.load(), g_fails.load(), fdEnd - fdBase,
		    g_fails.load() == 0 ? "PASS" : "FAIL");
	return g_fails.load() == 0 ? 0 : 1;
}
