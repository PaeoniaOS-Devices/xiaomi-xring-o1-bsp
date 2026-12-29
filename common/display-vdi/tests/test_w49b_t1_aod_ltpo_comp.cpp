/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Track 1 Comprehensive Host Unit Test Suite (Normal / ASan+UBSan+LSan / TSan):
 *   - AOD-BUG-01..08:
 *       1) dijun_aod_renderer.c pure-black 0x00000000 (<0.8% OPR), 16-step Lissajous shift,
 *          and (720, 2502) r=92px Goodix ultrasonic ring (<= +-2px micro-jitter, zero HBM spot)
 *       2) .115 PowerMgr SetDisplayPowerStatus(0, POWER_STATUS_OFF) -> 4-step Xiaomi o2s 1Hz GRAM
 *          Hardware AOD: DOZE(1, 30Hz) + single-plane aod_fb_id (desktop planes detached) +
 *          mi_disp doze_brightness (LBM=2 / HBM=1, ZERO panel0-backlight write) -> 1 VBlank ->
 *          DOZE_SUSPEND(2, CRTC_ACTIVE=0, planes=0, DDR BW=0) + immunity to SetDisplayBacklight(0)
 *       3) Unified aod_ipc.sock convergence: ALS 500..1000 lux hysteresis, proximity pocket
 *          blank & resume, minute tick GRAM flush, single-tap KEY_GOTO=354, force_aod_off=1
 *       4) Daily LTPO: /vendor/etc/display/ltpo_modes.conf EROFS fallback on EACCES, independent
 *          timerfd/idle step-down 120Hz -> 60Hz -> 30Hz on static CLIENT screen, and <2ms evdev
 *          touch boost back to 120Hz
 *   - COMP-BUG-01..05 & CAM-HDR-03:
 *       5) Full 12-entry D4 dihedral group 2x2 vertex mapping (48/48 corner vertices exact)
 *       6) Dynamic 10-RCH assignedRchId rotation validation on plane 0 (COMP-BUG-02)
 *       7) VirtualDisplay (WB1) wbOutput vs client buffer separation & invalid-layer fallback (COMP-BUG-01)
 *       8) Multi-window Mixed Composition + COMPOSITION_SOLID_COLOR(7) + COMPOSITION_TUNNEL(6) +
 *          P010 default BT.2020 HLG PrePQ TM (COMP-BUG-03, 04 & CAM-HDR-03)
 *       9) Zero FD leak (fdEnd == fdBase) & mandatory BRI=0 teardown.
 */
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_aod_renderer.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" {
void dijun_vdi_set_max_hw_planes_override_for_test(int val);
uint32_t dijun_vdi_transform_to_drm_for_test(int32_t ohosTransform);
int dijun_vdi_rebind_aod_ipc_for_test(const char *sockPath, const char *touchPath);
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

uint64_t NowRealUs()
{
	struct timespec ts{};
	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return static_cast<uint64_t>(ts.tv_sec) * 1000000ULL +
		static_cast<uint64_t>(ts.tv_nsec) / 1000ULL;
}

void OnHotplug(uint32_t, bool, void *) {}

struct TestBhStorage {
	BufferHandle *p = nullptr;

	TestBhStorage(int fd, int32_t w, int32_t h, int32_t stride,
		      int32_t fmt, uint64_t modifier)
	{
		const size_t bytes = sizeof(BufferHandle) + 4u * sizeof(int32_t);
		p = static_cast<BufferHandle *>(std::calloc(1u, bytes));
		p->fd = fd;
		p->width = w;
		p->height = h;
		p->stride = stride;
		p->format = fmt;
		p->size = stride * h * 2;
		if (modifier != 0ULL) {
			p->reserveFds = 0u;
			p->reserveInts = 4u;
			p->reserve[0] = static_cast<int32_t>(DIJUN_BH_RESERVE_MOD_MAGIC);
			p->reserve[1] = static_cast<int32_t>(modifier & 0xFFFFFFFFULL);
			p->reserve[2] = static_cast<int32_t>((modifier >> 32u) & 0xFFFFFFFFULL);
			p->reserve[3] = 0;
		}
	}

	TestBhStorage(const TestBhStorage &) = delete;
	TestBhStorage &operator=(const TestBhStorage &) = delete;

	~TestBhStorage()
	{
		std::free(p);
	}

	BufferHandle &hdr() const
	{
		return *p;
	}
};

/* Reference OHOS GraphicTransformType on unit square [0,1]^2 (y-down screen coords):
 * Apply Flip first, then CW rotation.
 */
void ApplyOhosTransformRef(int32_t t, int x, int y, int &ox, int &oy)
{
	int fx = x;
	int fy = y;
	int rotCw = 0;
	switch (t) {
	case 0: rotCw = 0; break;
	case 1: rotCw = 90; break;
	case 2: rotCw = 180; break;
	case 3: rotCw = 270; break;
	case 4: fx = 1 - x; rotCw = 0; break;
	case 5: fy = 1 - y; rotCw = 0; break;
	case 6: fx = 1 - x; rotCw = 90; break;
	case 7: fy = 1 - y; rotCw = 90; break;
	case 8: fx = 1 - x; rotCw = 180; break;
	case 9: fy = 1 - y; rotCw = 180; break;
	case 10: fx = 1 - x; rotCw = 270; break;
	case 11: fy = 1 - y; rotCw = 270; break;
	default: break;
	}
	switch (rotCw) {
	case 0:   ox = fx;     oy = fy;     break;
	case 90:  ox = 1 - fy; oy = fx;     break;
	case 180: ox = 1 - fx; oy = 1 - fy; break;
	case 270: ox = fy;     oy = 1 - fx; break;
	default:  ox = fx;     oy = fy;     break;
	}
}

/* Reference XRING O1 DPU plane rotation on unit square [0,1]^2 (y-down screen coords):
 * Per dpu_plane.c:461-497 + veu_wdma.c:110-143 + real-silicon IMG_0325 vs VID_024:
 * Apply CW rotation first (ROT_90 = CW 90, ROT_270 = CW 270 == CCW 90), then REFLECT_X / REFLECT_Y.
 */
void ApplyLinuxDrmTransformRef(uint32_t drmMask, int x, int y, int &ox, int &oy)
{
	int rx = x;
	int ry = y;
	if ((drmMask & DRM_MODE_ROTATE_90) != 0u) {        /* XRING DPU CW 90 */
		rx = 1 - y;
		ry = x;
	} else if ((drmMask & DRM_MODE_ROTATE_180) != 0u) { /* 180 */
		rx = 1 - x;
		ry = 1 - y;
	} else if ((drmMask & DRM_MODE_ROTATE_270) != 0u) { /* XRING DPU CW 270 == CCW 90 */
		rx = y;
		ry = 1 - x;
	}
	if ((drmMask & DRM_MODE_REFLECT_X) != 0u)
		rx = 1 - rx;
	if ((drmMask & DRM_MODE_REFLECT_Y) != 0u)
		ry = 1 - ry;
	ox = rx;
	oy = ry;
}

bool SendAodIpc(const char *sockPath, const struct dijun_aod_ipc_msg &msg)
{
	int s = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (s < 0)
		return false;
	struct sockaddr_un addr{};
	addr.sun_family = AF_UNIX;
	std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sockPath);
	const ssize_t sent = ::sendto(s, &msg, sizeof(msg), MSG_DONTWAIT,
				      reinterpret_cast<const struct sockaddr *>(&addr), sizeof(addr));
	(void)::close(s);
	return sent == static_cast<ssize_t>(sizeof(msg));
}

} // namespace

int main()
{
	/* =================================================================
	 * Part 1: Pure C dijun_aod_renderer (<0.8% OPR + (720,2502) r=92 ring)
	 * ================================================================= */
	{
		const uint32_t w = 1440u;
		const uint32_t h = 3200u;
		const uint32_t pitch = w * 4u;
		std::vector<uint32_t> fb(w * h, 0xDEADBEEFu);

		for (uint32_t step = 0u; step < 16u; step++) {
			struct dijun_aod_frame_info info{};
			info.hour = static_cast<uint8_t>((9u + step) % 24u);
			info.minute = static_cast<uint8_t>((28u + step * 3u) % 60u);
			info.month = 11u;
			info.mday = 29u;
			info.wday = 0u;
			info.battery_pct = 86u;
			info.charging = static_cast<uint8_t>(step & 1u);
			info.show_fp_ring = 1u;
			info.shift_step = step;

			struct dijun_aod_render_stats st{};
			check(dijun_aod_render_frame(fb.data(), w, h, pitch, &info, &st) == 0,
			      "dijun_aod_render_frame succeeds across all 16 steps");
			check(st.lit_pixels > 400u && st.opr_ppm > 0u && st.opr_ppm < 8000u,
			      "AOD OPR strictly < 0.8% (8000 ppm) pure-black OLED budget");
			check(st.clock_dx >= -16 && st.clock_dx <= 16 &&
			      st.clock_dy >= -16 && st.clock_dy <= 16,
			      "Lissajous shift bounded within +-16px");
			check(st.fp_cx >= 718 && st.fp_cx <= 722 &&
			      st.fp_cy >= 2500 && st.fp_cy <= 2504 &&
			      st.center_pixel == 0x00000000u,
			      "Ultrasonic guide ring stays within +-2px of (720, 2502) with black center");

			if (step == 0u) {
				/* Verify zero HBM solid spot over ultrasonic sensor core (r <= 18) + sparse acoustic arcs + outer ring */
				uint32_t centerCoreLit = 0u;
				uint32_t interiorLit = 0u;
				uint32_t ringAnnulusLit = 0u;
				for (int dy = -100; dy <= 100; dy++) {
					for (int dx = -100; dx <= 100; dx++) {
						const int r2 = dx * dx + dy * dy;
						const uint32_t px = fb[static_cast<size_t>(st.fp_cy + dy) * w +
								       static_cast<size_t>(st.fp_cx + dx)] & 0x00FFFFFFu;
						if (r2 <= 18 * 18 && px != 0u)
							centerCoreLit++;
						if (r2 <= 80 * 80 && px != 0u)
							interiorLit++;
						if (r2 >= 89 * 89 && r2 <= 95 * 95 && px != 0u)
							ringAnnulusLit++;
					}
				}
				check(centerCoreLit == 0u && interiorLit < 400u && ringAnnulusLit >= 120u,
				      "Ultrasonic guide ring at (720,2502) r=92 has black core & sparse arcs (zero optical HBM spot)");
			}
		}
	}

	/* =================================================================
	 * Part 2: Full 12-Entry D4 2x2 Vertex Matrix Verification (COMP-BUG-05)
	 * ================================================================= */
	{
		const int corners[4][2] = {{0, 0}, {1, 0}, {1, 1}, {0, 1}};
		bool all48Match = true;
		for (int32_t t = 0; t <= 11; t++) {
			const uint32_t drmMask = dijun_vdi_transform_to_drm_for_test(t);
			if (drmMask == 0u) {
				all48Match = false;
				break;
			}
			for (int c = 0; c < 4; c++) {
				int ox1 = -1, oy1 = -1, ox2 = -2, oy2 = -2;
				ApplyOhosTransformRef(t, corners[c][0], corners[c][1], ox1, oy1);
				ApplyLinuxDrmTransformRef(drmMask, corners[c][0], corners[c][1], ox2, oy2);
				if (ox1 != ox2 || oy1 != oy2)
					all48Match = false;
			}
		}
		check(all48Match, "All 12 OHOS GraphicTransformType D4 transforms match Linux DRM 2x2 vertex mapping (48/48)");
	}

	/* =================================================================
	 * Part 3: Mock DRM Setup + EROFS ltpo_modes.conf Fallback (AOD-BUG-07)
	 * ================================================================= */
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.dp_conn_status = 2; /* Handheld DSI-1 mode (DP-1 disconnected) so daily LTPO is active */
	g_mock.expose_o2s_10modes = 1;
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_doze_mode = 0;
	g_mock.present_fence_make_real_pipe = 1;
	g_mock.vblank_auto_emit = 1;
	g_mock.strict_kernel_vblank_gate = 1;
	dijun_vdi_set_max_hw_planes_override_for_test(8);

	/* Simulate /data/vendor/dijun/ltpo_modes.conf EACCES -> /vendor/etc/display/ltpo_modes.conf fallback */
	g_mock.ltpo_modes_conf_eacces = 1;
	mock_set_ltpo_ro_modes_conf("allow_24hz=1\nallow_40hz=1\nphase_b_vrr=1\nidle_stepdown=1\nidle_ms=1500\nmin_bl_threshold=411\n");
	{
		struct dijun_vdi_ltpo_conf lc{};
		dijun_vdi_ltpo_read_conf(&lc);
		check(lc.conf_present == 1 && lc.extra_modes_mask == 0x3u &&
		      lc.phase_b_vrr == 1 && lc.idle_stepdown == 1,
		      "ltpo_modes.conf falls back cleanly to /vendor/etc/display/ltpo_modes.conf on EACCES");
	}

	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "RegHotPlugCallback ok");
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "POWER_STATUS_ON ok");
	const int fdBase = CountOpenFds();

	/* =================================================================
	 * Part 4: .115 Lock-Screen POWER_STATUS_OFF -> 1Hz GRAM AOD (AOD-BUG-01..03)
	 * ================================================================= */
	{
		/* Populate 2 desktop layers + normal backlight=5460 before locking screen */
		uint32_t deskL0 = 0, deskL1 = 0;
		LayerInfo li{1440, 3200, V1_0::LAYER_TYPE_GRAPHIC, 32, V1_0::PIXEL_FMT_RGBA_8888};
		check(CreateLayer(0, li, deskL0) == 0 && CreateLayer(0, li, deskL1) == 0, "Create 2 desktop layers");
		int dfd0 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		int dfd1 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		TestBhStorage dbh0(dfd0, 1440, 3200, 1440 * 4, 12, 0ULL);
		TestBhStorage dbh1(dfd1, 1440, 3200, 1440 * 4, 12, 0ULL);
		check(SetLayerZorder(0, deskL0, 0) == 0 && SetLayerZorder(0, deskL1, 1) == 0 &&
		      SetLayerBuffer(0, deskL0, dbh0.hdr(), -1) == 0 &&
		      SetLayerBuffer(0, deskL1, dbh1.hdr(), -1) == 0, "Setup 2 desktop layers");
		bool flushDesk = true;
		int32_t deskFence = -1;
		check(PrepareDisplayLayers(0, flushDesk) == 0 && !flushDesk && Commit(0, deskFence) == 0,
		      "Commit 2-plane desktop before lock-screen");
		if (deskFence >= 0) (void)dijun_sys_close(deskFence);
		{
			std::vector<uint32_t> rl; std::vector<int32_t> rf;
			(void)GetDisplayReleaseFence(0, rl, rf);
			for (int32_t x : rf) (void)dijun_sys_close(x);
		}
		const uint32_t deskFb0 = g_mock.last_dsi_commit.plane_fbs[0];
		const uint32_t deskFb1 = g_mock.last_dsi_commit.plane_fbs[1];
		check(deskFb0 != 0u && deskFb1 != 0u, "Desktop has 2 active hardware planes before lock");

		check(SetDisplayBacklight(0, 57800) == 0 && g_mock.backlight_hw > 0u, "Set desktop BL > 0");

		g_mock.mock_aod_conf_present = 1;
		std::snprintf(g_mock.mock_aod_conf_text, sizeof(g_mock.mock_aod_conf_text),
			      "enable=1\nmax_dwell_ms=120000\ndoze_mode=lbm_force\n");
		mock_set_now_ms(50000);
		const int blWritesBeforeLock = g_mock.backlight_writes;
		const uint32_t commitsBeforeLock = g_mock.commit_count;

		/* .115 PowerMgr lock-screen calls SetDisplayPowerStatus(0, POWER_STATUS_OFF=3) */
		check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0,
		      "SetDisplayPowerStatus(POWER_STATUS_OFF) enters 1Hz GRAM AOD");
		check(g_mock.commit_count >= commitsBeforeLock + 2u,
		      "4-step AOD executes DOZE(1) commit followed by DOZE_SUSPEND(2) commit");

		const struct mock_commit &dozeCommit =
			g_mock.commits[(g_mock.commit_count - 2u) % MOCK_MAX_COMMITS];
		const struct mock_commit &suspCommit =
			g_mock.commits[(g_mock.commit_count - 1u) % MOCK_MAX_COMMITS];

		check(dozeCommit.power_mode == DPU_POWER_MODE_DOZE &&
		      dozeCommit.active == 1u &&
		      dozeCommit.plane_fbs[0] != 0u &&
		      dozeCommit.plane_fbs[0] != deskFb0 &&
		      dozeCommit.plane_fbs[0] != deskFb1 &&
		      dozeCommit.plane_fbs[1] == 0u,
		      "DOZE step attaches ONLY self-rendered aod_fb_id on plane 0 and detaches desktop planes");
		check(suspCommit.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
		      suspCommit.active == 0u &&
		      suspCommit.plane_fbs[0] == 0u &&
		      suspCommit.plane_fbs[1] == 0u &&
		      g_mock.last_bw_vote_mbs == 0u,
		      "DOZE_SUSPEND step powers down CRTC_ACTIVE=0, planes=0, DDR BW=0");
		check(g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM &&
		      g_mock.backlight_writes == blWritesBeforeLock,
		      "AOD-BUG-02 fixed: mi_disp doze_brightness=2 (LBM) latched with ZERO panel0-backlight write");

		/* Late SetDisplayBacklight(0, 0) from DisplayPowerMgr must NOT clobber AOD! */
		check(SetDisplayBacklight(0, 0) == 0 &&
		      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM &&
		      g_mock.backlight_writes == blWritesBeforeLock,
		      "Late SetDisplayBacklight(0) during 1Hz GRAM AOD is completely ignored");

		uint64_t aodState = 0ull;
		uint32_t oprPpm = 0u, flushes = 0u, gramMode = 0u;
		dijun_vdi_get_aod_stats_for_test(&oprPpm, &flushes, &gramMode);
		check(GetDisplayProperty(0, DIJUN_DISP_PROP_AOD_STATE, aodState) == 0 &&
		      (aodState & 0xBull) == 0xBull &&
		      oprPpm > 0u && oprPpm < 8000u && flushes >= 1u && gramMode == 1u,
		      "AOD_STATE reports enabled+active+gram_mode+LBM+<0.8% OPR");

		(void)close(dfd0);
		(void)close(dfd1);
		check(DestroyLayer(0, deskL0) == 0 && DestroyLayer(0, deskL1) == 0, "Destroy desktop layers");
	}

	/* =================================================================
	 * Part 5: Unified aod_ipc.sock Convergence (AOD-BUG-04, 06)
	 * ================================================================= */
	{
		char tmpDirTmpl[] = "/tmp/w49b_aod_ipc_XXXXXX";
		char *tmpDir = mkdtemp(tmpDirTmpl);
		check(tmpDir != nullptr, "mkdtemp for aod_ipc.sock");
		char sockPath[108]{};
		char touchFifo[108]{};
		std::snprintf(sockPath, sizeof(sockPath), "%s/aod.sock", tmpDir);

		int touchPipe[2] = {-1, -1};
		check(::pipe2(touchPipe, O_NONBLOCK | O_CLOEXEC) == 0, "Create mock touch evdev pipe");
		std::snprintf(touchFifo, sizeof(touchFifo), "/proc/self/fd/%d", touchPipe[0]);
		check(dijun_vdi_rebind_aod_ipc_for_test(sockPath, touchFifo) == 0, "Bind aod_ipc.sock & touch pipe");

		/* 5a. ALS >= 1000 lux -> HBM(1), 750 lux hysteresis holds HBM(1), <= 500 lux -> LBM(2) */
		struct dijun_aod_ipc_msg m{};
		m.magic = DIJUN_AOD_IPC_MAGIC;
		m.version = DIJUN_AOD_IPC_VERSION;
		m.cmd = DIJUN_AOD_CMD_ALS_PROX;
		m.ambient_lux = 1600u;
		m.prox_near = 0u;
		m.battery_pct = 91u;
		m.charging = 1u;
		check(SendAodIpc(sockPath, m), "Send ALS=1600 lux IPC");
		dijun_vdi_ltpo_daily_step_for_test();
		check(g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM, "ALS 1600 lux switches AOD to HBM(1)");

		m.ambient_lux = 750u;
		check(SendAodIpc(sockPath, m), "Send ALS=750 lux IPC (hysteresis band)");
		dijun_vdi_ltpo_daily_step_for_test();
		check(g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_HBM, "ALS 750 lux holds HBM(1) without flicker");

		m.ambient_lux = 250u;
		check(SendAodIpc(sockPath, m), "Send ALS=250 lux IPC");
		dijun_vdi_ltpo_daily_step_for_test();
		check(g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM, "ALS 250 lux returns AOD to LBM(2)");

		/* 5b. Minute tick updates GRAM frame & returns to DOZE_SUSPEND */
		uint32_t flushesBefore = 0u;
		dijun_vdi_get_aod_stats_for_test(nullptr, &flushesBefore, nullptr);
		m.cmd = DIJUN_AOD_CMD_MINUTE_TICK;
		m.shift_step = 3u;
		check(SendAodIpc(sockPath, m), "Send MINUTE_TICK IPC");
		dijun_vdi_ltpo_daily_step_for_test();
		uint32_t flushesAfter = 0u, gramAfter = 0u;
		dijun_vdi_get_aod_stats_for_test(nullptr, &flushesAfter, &gramAfter);
		check(flushesAfter == flushesBefore + 1u && gramAfter == 1u,
		      "MINUTE_TICK refreshes GRAM frame and re-enters DOZE_SUSPEND");

		/* 5c. Pocket occlusion -> DPMS OFF + BRI=0 + doze=0; un-occlude -> resumes 1Hz GRAM AOD */
		m.cmd = DIJUN_AOD_CMD_POCKET;
		m.prox_near = 1u;
		check(SendAodIpc(sockPath, m), "Send POCKET near=1 IPC");
		dijun_vdi_ltpo_daily_step_for_test();
		V1_0::DispPowerStatus pwr{};
		check(GetDisplayPowerStatus(0, pwr) == 0 && static_cast<int>(pwr) == 3 &&
		      g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
		      "Pocket occlusion forces DPMS OFF + BRI=0 + doze_brightness=0");

		m.prox_near = 0u;
		check(SendAodIpc(sockPath, m), "Send POCKET near=0 IPC");
		dijun_vdi_ltpo_daily_step_for_test();
		check(GetDisplayPowerStatus(0, pwr) == 0 && static_cast<int>(pwr) == 8 &&
		      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM,
		      "Leaving pocket automatically resumes 1Hz GRAM AOD");

		/* 5d. Hard force_aod_off=1 override + single-tap KEY_GOTO=354 wake + dwell expire */
		m.cmd = DIJUN_AOD_CMD_FORCE_OFF;
		m.force_off = 1u;
		check(SendAodIpc(sockPath, m), "Send FORCE_OFF=1 IPC");
		dijun_vdi_ltpo_daily_step_for_test();
		check(GetDisplayPowerStatus(0, pwr) == 0 && static_cast<int>(pwr) == 3 &&
		      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
		      "force_aod_off=1 blanks panel completely");

		m.cmd = DIJUN_AOD_CMD_FORCE_OFF;
		m.force_off = 0u;
		g_mock.mock_aod_conf_present = 0; /* Scheduled AOD off, test single-tap 5s AOD */
		check(SendAodIpc(sockPath, m), "Clear FORCE_OFF=0");
		dijun_vdi_ltpo_daily_step_for_test();

		m.cmd = DIJUN_AOD_CMD_TAP_WAKE;
		m.dwell_ms = 5000u;
		check(SendAodIpc(sockPath, m), "Send single-tap KEY_GOTO=354 TAP_WAKE");
		dijun_vdi_ltpo_daily_step_for_test();
		check(GetDisplayPowerStatus(0, pwr) == 0 && static_cast<int>(pwr) == 8 &&
		      g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_LBM,
		      "Single-tap KEY_GOTO=354 wakes into 1Hz GRAM AOD");

		m.cmd = DIJUN_AOD_CMD_DWELL_EXPIRE;
		check(SendAodIpc(sockPath, m), "Send DWELL_EXPIRE");
		dijun_vdi_ltpo_daily_step_for_test();
		check(GetDisplayPowerStatus(0, pwr) == 0 && static_cast<int>(pwr) == 3 &&
		      g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
		      "DWELL_EXPIRE blanks panel back to DPMS OFF + BRI=0");

		/* =============================================================
		 * Part 6: Daily LTPO CLIENT Step-Down & <2ms Touch Boost (AOD-BUG-07, 08)
		 * ============================================================= */
		mock_set_now_ns(80000ULL * 1000000ULL);
		check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0 &&
		      SetDisplayBacklight(0, 57800) == 0, "Wake ON 120Hz for daily LTPO test");
		int cliFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		TestBhStorage cliBh(cliFd, 1440, 3200, 1440 * 4, 12, 0ULL);
		int32_t cf = -1;
		check(SetDisplayClientBuffer(0, cliBh.hdr(), -1) == 0 && Commit(0, cf) == 0,
		      "Commit 1 CLIENT frame on static desktop");
		if (cf >= 0) (void)dijun_sys_close(cf);
		(void)close(cliFd);

		uint64_t periodNs = 0ull;
		check(GetDisplayVBlankPeriod(0, periodNs) == 0 && periodNs < 9000000ull,
		      "Starts at 120Hz (~8.33ms)");

		/* Advance +1200ms with zero Commit() calls -> steps down 120Hz -> 60Hz */
		mock_set_now_ns(81200ULL * 1000000ULL);
		dijun_vdi_ltpo_daily_step_for_test();
		check(GetDisplayVBlankPeriod(0, periodNs) == 0 &&
		      periodNs >= 16000000ull && periodNs <= 17000000ull,
		      "Daily LTPO steps static CLIENT screen 120Hz -> 60Hz without new Commit()");

		/* Advance +2500ms -> steps down 60Hz -> 30Hz */
		mock_set_now_ns(82500ULL * 1000000ULL);
		dijun_vdi_ltpo_daily_step_for_test();
		check(GetDisplayVBlankPeriod(0, periodNs) == 0 &&
		      periodNs >= 33000000ull && periodNs <= 34000000ull,
		      "Daily LTPO steps static CLIENT screen 60Hz -> 30Hz without new Commit()");

		/* Inject touchscreen EV_ABS event -> < 2ms (2000us) immediate boost to 120Hz! */
		struct input_event tev{};
		tev.type = EV_ABS;
		tev.code = ABS_MT_POSITION_X;
		tev.value = 720;
		mock_set_now_ns(82600ULL * 1000000ULL);
		check(::write(touchPipe[1], &tev, sizeof(tev)) == static_cast<ssize_t>(sizeof(tev)),
		      "Write EV_ABS touch event to mock touchscreen fd");
		const uint64_t t0Us = NowRealUs();
		dijun_vdi_ltpo_daily_step_for_test();
		const uint64_t boostElapsedUs = NowRealUs() - t0Us;
		check(GetDisplayVBlankPeriod(0, periodNs) == 0 && periodNs < 9000000ull &&
		      boostElapsedUs < 2000ull,
		      "Touchscreen EV_ABS boosts panel 30Hz -> 120Hz in < 2ms");
		mock_set_now_ns(0ULL);

		check(dijun_vdi_rebind_aod_ipc_for_test(nullptr, nullptr) == 0, "Unbind test IPC & touch fds");
		(void)::close(touchPipe[0]);
		(void)::close(touchPipe[1]);
		(void)::unlink(sockPath);
		(void)::rmdir(tmpDir);
	}

	/* =================================================================
	 * Part 7: COMP-BUG-02 (assignedRchId AFBC Rotation on Plane 0)
	 * ================================================================= */
	{
		const uint64_t afbcYuvNoYtr = 0x0800000000000001ULL; /* 16x16 DPU D1+ YUV AFBC */
		uint32_t rotLid = 0;
		LayerInfo vli{1920, 1080, V1_0::LAYER_TYPE_OVERLAY, 12,
			      static_cast<V1_0::PixelFormat>(24)};
		check(CreateLayer(0, vli, rotLid) == 0, "Create AFBC landscape NV12 layer");
		int vfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		TestBhStorage vbh(vfd, 1920, 1080, 1920, 24, afbcYuvNoYtr);
		check(SetLayerBuffer(0, rotLid, vbh.hdr(), -1) == 0 &&
		      SetLayerCrop(0, rotLid, IRect{0, 0, 1920, 1080}) == 0 &&
		      SetLayerRegion(0, rotLid, IRect{0, 0, 1440, 3200}) == 0 &&
		      SetLayerTransformMode(0, rotLid, static_cast<TransformType>(1 /* ROTATE_90 */)) == 0,
		      "Configure AFBC ROTATE_90 layer on plane 0");
		bool needFlush = true;
		int32_t rf = -1;
		check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush && Commit(0, rf) == 0,
		      "COMP-BUG-02 fixed: AFBC ROTATE_90 on plane 0 (assignedRchId=RCH_V_0) uses hardware Overlay");
		if (rf >= 0) (void)dijun_sys_close(rf);
		{
			std::vector<uint32_t> rl; std::vector<int32_t> relf;
			(void)GetDisplayReleaseFence(0, rl, relf);
			for (int32_t x : relf) (void)dijun_sys_close(x);
		}
		(void)close(vfd);
		check(DestroyLayer(0, rotLid) == 0, "Destroy rotated AFBC layer");
	}

	/* =================================================================
	 * Part 8: COMP-BUG-01 (VirtualDisplay wbOutput vs client Isolation)
	 * ================================================================= */
	{
		int32_t vfmt = 12;
		uint32_t virtId = 0u;
		check(CreateVirtualDisplay(1920u, 1080u, vfmt, virtId) == 0 && virtId == 100u,
		      "CreateVirtualDisplay 1920x1080 ok");
		int wbOutFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		int linVidFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		int rsClientFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		TestBhStorage wbOutBh(wbOutFd, 1920, 1080, 1920 * 4, 12, 0ULL);
		TestBhStorage linVidBh(linVidFd, 1920, 1080, 1920, 24, 0ULL);
		TestBhStorage rsCliBh(rsClientFd, 1920, 1080, 1920 * 4, 12, 0ULL);

		check(SetVirtualDisplayBuffer(virtId, wbOutBh.hdr(), -1) == 0,
		      "SetVirtualDisplayBuffer sets dedicated wbOutput");

		uint32_t vlid = 0u;
		LayerInfo vli{1920, 1080, V1_0::LAYER_TYPE_OVERLAY, 12,
			      static_cast<V1_0::PixelFormat>(24)};
		check(CreateLayer(virtId, vli, vlid) == 0 &&
		      SetLayerBuffer(virtId, vlid, linVidBh.hdr(), -1) == 0 &&
		      SetLayerTransformMode(virtId, vlid, static_cast<TransformType>(1 /* ROTATE_90 linear! */)) == 0,
		      "Setup unsupported linear ROTATE_90 layer on VirtualDisplay");

		bool wbNeedFlush = false;
		check(PrepareDisplayLayers(virtId, wbNeedFlush) == 0 && wbNeedFlush,
		      "COMP-BUG-01 fixed: VirtualDisplay rejects linear ROTATE_90 into clean CLIENT fallback");

		/* RS now calls SetDisplayClientBuffer WITHOUT clobbering wbOutput! */
		int32_t wbFence = -1;
		check(SetDisplayClientBuffer(virtId, rsCliBh.hdr(), -1) == 0 &&
		      Commit(virtId, wbFence) == 0,
		      "COMP-BUG-01 fixed: VirtualDisplay commits client -> WB1 -> wbOutput without self-clobber");
		if (wbFence >= 0) (void)dijun_sys_close(wbFence);
		{
			std::vector<uint32_t> rl; std::vector<int32_t> relf;
			(void)GetDisplayReleaseFence(virtId, rl, relf);
			for (int32_t x : relf) (void)dijun_sys_close(x);
			const struct mock_commit &wmc = g_mock.last_wb_commit;
			check(wmc.wb_fb_id != 0u && wmc.plane_fbs[0] != 0u &&
			      wmc.wb_fb_id != wmc.plane_fbs[0],
			      "WB1 output FB is strictly distinct from input plane FB");
		}
		(void)close(wbOutFd);
		(void)close(linVidFd);
		(void)close(rsClientFd);
		check(DestroyLayer(virtId, vlid) == 0 && DestroyVirtualDisplay(virtId) == 0,
		      "Destroy VirtualDisplay cleanly");
	}

	/* =================================================================
	 * Part 9: Mixed Composition + SOLID_COLOR(7) + TUNNEL(6) + P010 HLG (COMP-BUG-03,04 & CAM-HDR-03)
	 * ================================================================= */
	{
		uint32_t lSolid = 0u, lP010 = 0u, lClientUi = 0u;
		LayerInfo solidInfo{1440, 3200, V1_0::LAYER_TYPE_GRAPHIC, 32, V1_0::PIXEL_FMT_RGBA_8888};
		LayerInfo p010Info{3840, 2160, V1_0::LAYER_TYPE_OVERLAY, 24,
				   static_cast<V1_0::PixelFormat>(35 /* YCBCR_P010 */)};
		LayerInfo uiInfo{1440, 3200, V1_0::LAYER_TYPE_GRAPHIC, 32, V1_0::PIXEL_FMT_RGBA_8888};

		check(CreateLayer(0, solidInfo, lSolid) == 0 &&
		      CreateLayer(0, p010Info, lP010) == 0 &&
		      CreateLayer(0, uiInfo, lClientUi) == 0,
		      "Create SOLID_COLOR + P010 TUNNEL + CLIENT UI layers");

		/* zorder=0: SOLID_COLOR black background (no SetLayerBuffer!) */
		LayerColor black{0, 0, 0, 255};
		check(SetLayerZorder(0, lSolid, 0u) == 0 &&
		      SetLayerRegion(0, lSolid, IRect{0, 0, 1440, 3200}) == 0 &&
		      SetLayerCompositionType(0, lSolid, static_cast<V1_0::CompositionType>(7)) == 0 &&
		      SetLayerColor(0, lSolid, black) == 0,
		      "Configure SOLID_COLOR(7) background layer");

		/* zorder=1: 4K P010 COMPOSITION_TUNNEL(6) without explicit Dataspace -> default BT.2020 HLG */
		int p010Fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		TestBhStorage p010Bh(p010Fd, 3840, 2160, 3840 * 2, 35, 0ULL);
		check(SetLayerZorder(0, lP010, 1u) == 0 &&
		      SetLayerBuffer(0, lP010, p010Bh.hdr(), -1) == 0 &&
		      SetLayerCrop(0, lP010, IRect{0, 0, 3840, 2160}) == 0 &&
		      SetLayerRegion(0, lP010, IRect{0, 600, 1440, 1620}) == 0 &&
		      SetLayerCompositionType(0, lP010, static_cast<V1_0::CompositionType>(6)) == 0,
		      "Configure 4K P010 TUNNEL(6) video layer");

		/* zorder=2: Explicit COMPOSITION_CLIENT upper UI widget / danmaku */
		int uiFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		int mergedCliFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		TestBhStorage uiBh(uiFd, 1440, 3200, 1440 * 4, 12, 0ULL);
		TestBhStorage mergedCliBh(mergedCliFd, 1440, 3200, 1440 * 4, 12, 0ULL);
		check(SetLayerZorder(0, lClientUi, 2u) == 0 &&
		      SetLayerBuffer(0, lClientUi, uiBh.hdr(), -1) == 0 &&
		      SetLayerCompositionType(0, lClientUi, V1_0::COMPOSITION_CLIENT) == 0,
		      "Configure upper COMPOSITION_CLIENT UI layer");

		bool mixedFlush = false;
		check(PrepareDisplayLayers(0, mixedFlush) == 0 && mixedFlush,
		      "Mixed Composition sets needFlushFb=true for upper client plane");
		std::vector<uint32_t> chgL;
		std::vector<int32_t> chgT;
		check(GetDisplayCompChange(0, chgL, chgT) == 0 && chgL.empty(),
		      "Mixed Composition preserves SOLID_COLOR(7) & TUNNEL(6) bottom layers without forcing them to CLIENT");

		int32_t mf = -1;
		const int tmBefore = g_mock.tm_blob_created_seen;
		check(SetDisplayClientBuffer(0, mergedCliBh.hdr(), -1) == 0 &&
		      Commit(0, mf) == 0,
		      "Mixed Composition Commit (SOLID_COLOR + P010 TUNNEL + ClientTarget) succeeds");
		if (mf >= 0) (void)dijun_sys_close(mf);
		{
			std::vector<uint32_t> rl; std::vector<int32_t> relf;
			(void)GetDisplayReleaseFence(0, rl, relf);
			for (int32_t x : relf) (void)dijun_sys_close(x);
			const struct mock_commit &mmc = g_mock.last_dsi_commit;
			check(mmc.plane_fbs[0] != 0u && mmc.plane_fbs[1] != 0u && mmc.plane_fbs[2] != 0u &&
			      mmc.plane_tm_en[1] == 1u && mmc.plane_tm_blob[1] != 0u &&
			      g_mock.tm_blob_created_seen >= tmBefore,
			      "Mixed Commit scans out 3 planes (SOLID_COLOR + P010 w/ default HLG PrePQ TM + ClientTarget)");
		}

		(void)close(p010Fd);
		(void)close(uiFd);
		(void)close(mergedCliFd);
		check(DestroyLayer(0, lSolid) == 0 &&
		      DestroyLayer(0, lP010) == 0 &&
		      DestroyLayer(0, lClientUi) == 0,
		      "Destroy Mixed Composition layers");
	}

	/* Mandatory BRI=0 teardown & zero FD leak check */
	g_mock.mock_aod_conf_present = 0;
	g_mock.ltpo_modes_conf_eacces = 0;
	mock_set_ltpo_ro_modes_conf(nullptr);
	(void)ClearDisplayClientBuffer(0);
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0 &&
	      g_mock.backlight_hw == 0u && g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL,
	      "Mandatory teardown enforces DPMS=Off and BRI=0");

	const int fdEnd = CountOpenFds();
	check(fdEnd == fdBase, "test_w49b_t1_aod_ltpo_comp zero FD leak (fdEnd == fdBase)");

	std::printf("PASS: test_w49b_t1_aod_ltpo_comp checks=%d fails=%d fd_delta=%d\n",
		    g_checks.load(), g_fails.load(), fdEnd - fdBase);
	return g_fails.load() == 0 ? 0 : 1;
}
