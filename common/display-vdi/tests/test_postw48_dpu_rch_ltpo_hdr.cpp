/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_postw48_dpu_rch_ltpo_hdr.cpp - DPU Video Direct Scanout,
 * 1-120Hz LTPO Content Cadence Lock, and 3200 nits Peak HDR / SpatialDap / HDR Vivid /
 * UltraHDR + Co-existing SDR UI Protection Host Verification Suite
 * (Normal + ASan+UBSan+LSan + TSan)
 */
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <string>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

using namespace OHOS::HDI::Display::Composer;

extern "C" void dijun_vdi_set_max_hw_planes_override_for_test(int val);
extern "C" int dijun_vdi_get_virt_wb_cmdlist_pool_for_test(void);
extern "C" uint32_t dijun_vdi_get_wb_plane_count_for_test(void);
extern "C" void dijun_vdi_get_wb_plane_cmdlist_for_test(uint32_t idx, int *outHas, uint32_t *outProp);
extern "C" void dijun_vdi_set_wb_plane_cmdlist_for_test(uint32_t idx, int hasNodeId, uint32_t propId);
extern "C" struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t devId);

namespace {

constexpr uint32_t RCH_MASK_VIDEO_FULL   = 0x18au; /* {1, 3, 7, 8} */
constexpr uint32_t RCH_MASK_GRAPHIC_ONLY = 0x275u; /* {0, 2, 4, 5, 6, 9} */

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void check(bool cond, const char *what)
{
	g_checks.fetch_add(1, std::memory_order_relaxed);
	if (cond) {
		std::printf("PASS %s\n", what);
	} else {
		g_fails.fetch_add(1, std::memory_order_relaxed);
		std::printf("FAIL %s\n", what);
	}
}

int CountOpenFds()
{
	DIR *dir = opendir("/proc/self/fd");
	if (dir == nullptr)
		return -1;
	int dfd = dirfd(dir);
	int count = 0;
	struct dirent *de = nullptr;
	while ((de = readdir(dir)) != nullptr) {
		if (de->d_name[0] == '.')
			continue;
		if (std::atoi(de->d_name) == dfd)
			continue;
		count++;
	}
	closedir(dir);
	return count;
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

struct ScopedBh {
	BufferHandle *p = nullptr;
	int owned_fd = -1;
	ScopedBh(int32_t w, int32_t h, int32_t stride, int32_t fmt, uint64_t mod = 0ull)
	{
		owned_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		size_t bytes = sizeof(BufferHandle) + 4u * sizeof(int32_t);
		p = static_cast<BufferHandle *>(std::calloc(1, bytes));
		p->fd = owned_fd;
		p->width = w;
		p->height = h;
		p->stride = stride;
		p->size = stride * h * 2;
		p->format = fmt;
		p->reserveFds = 0;
		p->reserveInts = 4;
		p->reserve[0] = static_cast<int32_t>(DIJUN_BH_RESERVE_MOD_MAGIC);
		p->reserve[1] = static_cast<int32_t>(mod & 0xFFFFFFFFull);
		p->reserve[2] = static_cast<int32_t>((mod >> 32u) & 0xFFFFFFFFull);
		p->reserve[3] = 0;
	}
	~ScopedBh()
	{
		if (owned_fd >= 0)
			close(owned_fd);
		std::free(p);
	}
};

void DummyHotplug(uint32_t, bool, void *) {}

uint32_t MakeLayer(uint32_t devId, int32_t w, int32_t h,
	int32_t dstX, int32_t dstY, int32_t dstW, int32_t dstH,
	int32_t fmt, uint32_t zpos, const BufferHandle *bh,
	V1_0::TransformType rot = V1_0::ROTATE_NONE)
{
	LayerInfo li{};
	li.width = w;
	li.height = h;
	li.type = V1_0::LAYER_TYPE_GRAPHIC;
	li.bpp = 32;
	li.pixFormat = static_cast<V1_0::PixelFormat>(fmt);
	uint32_t lid = 0;
	if (CreateLayer(devId, li, lid) != 0)
		return 0xFFFFFFFFu;
	IRect src{0, 0, w, h};
	IRect dst{dstX, dstY, dstW, dstH};
	SetLayerCrop(devId, lid, src);
	SetLayerRegion(devId, lid, dst);
	SetLayerZorder(devId, lid, zpos);
	SetLayerCompositionType(devId, lid, V1_0::COMPOSITION_DEVICE);
	SetLayerBlendType(devId, lid, V1_0::BLEND_SRCOVER);
	SetLayerTransformMode(devId, lid, rot);
	LayerAlpha alpha{true, false, 255, 255, 0};
	SetLayerAlpha(devId, lid, alpha);
	SetLayerBuffer(devId, lid, *bh, -1);
	return lid;
}

/* 1. Verify RCH_V_0..3 ({1,3,7,8}) Video Direct Scanout + 4-Pass Priority + W47 0x71->0x31 */
void TestVideoRchDirectScanoutAndPriority()
{
	dijun_vdi_set_max_hw_planes_override_for_test(8);
	SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON);
	SetDisplayBacklight(0, 8192);

	constexpr int32_t FMT_RGBA8888 = 12;
	constexpr int32_t FMT_NV12 = 24;
	constexpr int32_t FMT_P010 = 35;
	constexpr uint64_t MOD_RGB_0x71 = (0x08ULL << 56) | 0x71ULL;

	ScopedBh bh_v0(3840, 2160, 7680, FMT_P010, 0ull);
	ScopedBh bh_v1(1920, 1080, 1920, FMT_NV12, 0ull);
	ScopedBh bh_v2(1280, 720, 1280, FMT_NV12, 0ull);
	ScopedBh bh_v3(1280, 720, 1280, FMT_NV12, 0ull);
	ScopedBh bh_ui0(1440, 3200, 5760, FMT_RGBA8888, MOD_RGB_0x71);
	ScopedBh bh_ui1(1440, 200, 5760, FMT_RGBA8888, MOD_RGB_0x71);

	uint32_t l_v0  = MakeLayer(0, 3840, 2160, 0, 0, 1440, 3200, FMT_P010, 0, bh_v0.p);
	uint32_t l_ui0 = MakeLayer(0, 1440, 3200, 0, 0, 1440, 3200, FMT_RGBA8888, 1, bh_ui0.p);
	uint32_t l_v1  = MakeLayer(0, 1920, 1080, 720, 1800, 640, 360, FMT_NV12, 2, bh_v1.p);
	uint32_t l_v2  = MakeLayer(0, 1280, 720, 40, 200, 480, 270, FMT_NV12, 3, bh_v2.p);
	uint32_t l_v3  = MakeLayer(0, 1280, 720, 40, 500, 480, 270, FMT_NV12, 4, bh_v3.p);
	uint32_t l_ui1 = MakeLayer(0, 1440, 200, 0, 0, 1440, 200, FMT_RGBA8888, 5, bh_ui1.p);

	bool needFlush = true;
	check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush,
	      "PrepareDisplayLayers(4 YUV + 2 UI) accepts all 6 layers as COMPOSITION_DEVICE");
	std::vector<uint32_t> compLayers;
	std::vector<int32_t> compTypes;
	check(GetDisplayCompChange(0, compLayers, compTypes) == 0 && compLayers.empty(),
	      "Zero layers downgraded in 4 YUV + 2 UI scene");

	int32_t fence = -1;
	check(Commit(0, fence) == 0, "Commit(4 YUV + 2 UI direct scanout)");
	if (fence >= 0)
		(void)dijun_sys_close(fence);
	DrainReleaseFences(0);

	const struct mock_commit &cm = g_mock.last_dsi_commit;
	check(cm.plane_count == 6u, "All 6 layers (4 YUV + 2 UI) scanned out by DPU hardware");
	check(g_mock.rch_collision_einvals == 0u && g_mock.rch_cap_einvals == 0u &&
	      g_mock.addfb_mod_einvals == 0u,
	      "Zero RCH collision / capability / AFBC 0x71->0x31 modifier EINVALs");

	uint32_t yuv_rch_mask = 0u;
	uint32_t ui_rch_mask = 0u;
	for (unsigned int i = 0; i < cm.plane_count; i++) {
		uint32_t rch = cm.plane_cmdlist_rch[i];
		if (cm.plane_y2r_en[i]) {
			yuv_rch_mask |= (1u << rch);
		} else {
			ui_rch_mask |= (1u << rch);
		}
	}
	check(yuv_rch_mask == RCH_MASK_VIDEO_FULL,
	      "4 YUV video layers mapped 1:1 onto RCH_V_0..3 ({1,3,7,8}) = 0x18a");
	check((ui_rch_mask & RCH_MASK_VIDEO_FULL) == 0u &&
	      (ui_rch_mask & RCH_MASK_GRAPHIC_ONLY) == ui_rch_mask,
	      "2 RGBA UI/danmaku layers mapped strictly onto RCH_G {0,2,4,5,6,9}");

	DestroyLayer(0, l_ui1);
	DestroyLayer(0, l_v3);
	DestroyLayer(0, l_v2);
	DestroyLayer(0, l_v1);
	DestroyLayer(0, l_ui0);
	DestroyLayer(0, l_v0);
	dijun_vdi_set_max_hw_planes_override_for_test(-1);
}

/* 2. Verify 1-120Hz LTPO Content Cadence Phase-Locked Loop */
void TestLtpoCadencePhaseLock()
{
	mock_set_now_ms(1000);
	SetDisplayBacklight(0, 8192);

	struct dijun_vdi lv{};
	lv.powered_on = 1;
	lv.power_mode = DPU_POWER_MODE_ON;
	lv.cur_backlight_known = 1;
	lv.cur_backlight_level = 8192; /* >= 411 IC dimming DBV threshold */
	const uint32_t full_rates[5] = { 120u, 90u, 60u, 30u, 24u };
	lv.mode_count = 5u;
	for (uint32_t i = 0; i < 5u; i++) {
		lv.modes[i].width = 1440u;
		lv.modes[i].height = 3200u;
		lv.modes[i].refresh = full_rates[i];
	}

	/* (a) Touch boost -> < 8ms instant 120Hz */
	dijun_vdi_ltpo_touch_boost(&lv, 1000ull * 1000000ull);
	check(dijun_vdi_ltpo_recommend_hz(&lv, 1005ull * 1000000ull) == 120u,
	      "LTPO touch boost immediately recommends 120Hz (<8ms)");

	/* (b) Steady 24fps cinema video (41,666,667 ns) over 1800 ms -> locks to 24Hz exact 1:1 cadence */
	uint64_t t_ns = 3000ull * 1000000ull;
	for (int f = 0; f < 48; f++) {
		t_ns += 41666667ull;
		dijun_vdi_ltpo_observe_video_frame(&lv, t_ns);
	}
	uint32_t rec_24 = dijun_vdi_ltpo_recommend_hz(&lv, t_ns);
	mock_set_now_ms(static_cast<int>(t_ns / 1000000ull));
	uint64_t packed_24 = dijun_vdi_ltpo_pack_cadence_state(&lv);
	check(rec_24 == 24u && ((packed_24 >> 8) & 0xFFu) == 24u && ((packed_24 >> 16) & 0xFFu) == 24u,
	      "LTPO steady 24fps (>=1.5s) locks to 24Hz exact 1:1 cadence with zero 3:2 judder");

	/* When 24Hz is omitted from panel modes ({120, 60, 30}), 24fps MUST pick 120Hz (5:5 integer multiple), NEVER 60Hz! */
	lv.mode_count = 3u;
	lv.modes[0].refresh = 120u;
	lv.modes[1].refresh = 60u;
	lv.modes[2].refresh = 30u;
	for (int f = 0; f < 4; f++) {
		t_ns += 41666667ull;
		dijun_vdi_ltpo_observe_video_frame(&lv, t_ns);
	}
	check(dijun_vdi_ltpo_recommend_hz(&lv, t_ns) == 120u,
	      "LTPO steady 24fps on {120,60,30} panel selects 120Hz (5:5) avoiding 60Hz 3:2 judder");

	/* (c) Steady 30fps video (33,333,333 ns) over 1800 ms -> locks to 30Hz */
	t_ns += 600000000ull;
	for (int f = 0; f < 60; f++) {
		t_ns += 33333333ull;
		dijun_vdi_ltpo_observe_video_frame(&lv, t_ns);
	}
	check(dijun_vdi_ltpo_recommend_hz(&lv, t_ns) == 30u,
	      "LTPO steady 30fps (>=1.5s) locks to 30Hz");

	/* (d) Static idle >= 3000 ms -> 10Hz, >= 4500 ms -> 1Hz (when >= 411 DBV); low-DBV blocks 1Hz flicker */
	check(dijun_vdi_ltpo_recommend_hz(&lv, t_ns + 3500ull * 1000000ull) == 10u,
	      "LTPO static idle 3.5s drops to 10Hz");
	check(dijun_vdi_ltpo_recommend_hz(&lv, t_ns + 5000ull * 1000000ull) == 1u,
	      "LTPO static idle 5.0s drops to 1Hz");
	lv.cur_backlight_level = 500; /* < 411 DBV PWM zone -> blocks 1Hz flicker */
	check(dijun_vdi_ltpo_recommend_hz(&lv, t_ns + 5000ull * 1000000ull) == 120u,
	      "LTPO low-brightness (<411 DBV) blocks 1Hz drop to prevent OLED green-tint flicker");

	/* (e) Verify VDI property interface DIJUN_DISP_PROP_LTPO_CADENCE_STATE */
	check(SetDisplayProperty(0, DIJUN_DISP_PROP_LTPO_CADENCE_STATE, 120ull) == 0,
	      "SetDisplayProperty(DIJUN_DISP_PROP_LTPO_CADENCE_STATE, 120)");
	uint64_t prop_val = 0;
	check(GetDisplayProperty(0, DIJUN_DISP_PROP_LTPO_CADENCE_STATE, prop_val) == 0 &&
	      (prop_val & 0xFFu) == 120u,
	      "GetDisplayProperty(DIJUN_DISP_PROP_LTPO_CADENCE_STATE) == 120Hz");
}

/* 3. Verify 3200 nits Peak HDR (SpatialDap feat 34 + CUVA HDR Vivid + UltraHDR) + SDR UI Protection + BRI=0 Reset */
void TestPeakHdr3200SpatialDapVividUltrahdrAndSdrProtection()
{
	SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON);
	SetDisplayBacklight(0, 8192);

	constexpr int32_t FMT_RGBA8888 = 12;
	constexpr int32_t FMT_P010 = 35;
	ScopedBh bh_hdr(3840, 2160, 7680, FMT_P010, 0ull);
	ScopedBh bh_sdr_ui(1440, 400, 5760, FMT_RGBA8888, 0ull);

	uint32_t l_hdr = MakeLayer(0, 3840, 2160, 0, 0, 1440, 3200, FMT_P010, 0, bh_hdr.p);
	uint32_t l_ui  = MakeLayer(0, 1440, 400, 0, 100, 1440, 400, FMT_RGBA8888, 1, bh_sdr_ui.p);

	/* (a) R4P10 P1-09: default-disabled mi_disp cmds 27/34 emit ZERO ioctls; with explicit
	 *     opt-in + SDRBrightnessRatio (< 1.0), SpatialDap Vision activates BOTH feat 27 & feat 34
	 *     and applies PrePQ TM SDR OETF clamp on co-existing l_ui! */
	struct dijun_vdi *kms0 = dijun_vdi_get_kms_for_test(0u);
	std::vector<int8_t> dyn_hdr_vsif(31, 0);
	dyn_hdr_vsif[0] = static_cast<int8_t>(0x81u);
	dyn_hdr_vsif[1] = 0x01;
	dyn_hdr_vsif[2] = 0x1B;
	dyn_hdr_vsif[4] = 0x46;
	dyn_hdr_vsif[5] = static_cast<int8_t>(0xD0u);
	dyn_hdr_vsif[6] = 0x00;
	dyn_hdr_vsif[7] = 0x01;
	check(SetLayerPerFrameParameter(0, l_hdr, "SpatialDapVisionMetadata", dyn_hdr_vsif) == 0,
	      "SetLayerPerFrameParameter(SpatialDapVisionMetadata)");

	const int peakCallsDefault = g_mock.peak_hdr_ioctl_calls;
	const int spatial_dapCallsDefault = g_mock.spatial_dap_status_ioctl_calls;
	bool needFlush = false;
	PrepareDisplayLayers(0, needFlush);
	int32_t fence = -1;
	check(Commit(0, fence) == 0, "Commit(SpatialDap Vision + SDR UI, default disabled)");
	if (fence >= 0) (void)dijun_sys_close(fence);
	DrainReleaseFences(0);
	check(kms0 != nullptr && kms0->mi_disp_unverified_hdr_feat_enabled == 0u &&
	      g_mock.peak_hdr_ioctl_calls == peakCallsDefault &&
	      g_mock.spatial_dap_status_ioctl_calls == spatial_dapCallsDefault &&
	      g_mock.peak_hdr_cur_val == 0 && g_mock.spatial_dap_status_cur_val == 0,
	      "R4P10 P1-09: SpatialDap Vision emits ZERO mi_disp feat 27/34 ioctl by default");

	dijun_vdi_set_mi_disp_hdr_feat_optin(kms0, 1);
	const float sdrRatio = 0.6f;
	std::vector<int8_t> sdrRatioBytes(sizeof(float));
	std::memcpy(sdrRatioBytes.data(), &sdrRatio, sizeof(sdrRatio));
	check(SetDisplayPerFrameParameter(0, "SDRBrightnessRatio", sdrRatioBytes) == 0,
	      "SetDisplayPerFrameParameter(SDRBrightnessRatio=0.6)");
	PrepareDisplayLayers(0, needFlush);
	fence = -1;
	check(Commit(0, fence) == 0, "Commit(SpatialDap Vision + SDR UI)");
	if (fence >= 0) (void)dijun_sys_close(fence);
	DrainReleaseFences(0);

	check(g_mock.peak_hdr_cur_val == 1 && g_mock.spatial_dap_status_cur_val == 1,
	      "SpatialDap Vision Commit enables mi_disp feat 27=1 AND feat 34=1 with opt-in");
	const struct mock_commit &cm_dv = g_mock.last_dsi_commit;
	bool sdr_ui_tm_enabled = false;
	for (unsigned int i = 0; i < cm_dv.plane_count; i++) {
		if (cm_dv.plane_y2r_en[i] == 0u && cm_dv.plane_tm_en[i] == 1u) {
			sdr_ui_tm_enabled = true;
		}
	}
	check(sdr_ui_tm_enabled, "Co-existing SDR UI/danmaku layer protected by PrePQ TM clamp during 3200-nit Peak HDR");

	/* (b) Strict BRI=0 redline: setting backlight to 0 MUST force BOTH feat 27=0 AND feat 34=0! */
	check(SetDisplayBacklight(0, 0) == 0, "SetDisplayBacklight(0)");
	check(g_mock.peak_hdr_cur_val == 0 && g_mock.spatial_dap_status_cur_val == 0 &&
	      g_mock.peak_hdr_violation_on_bri0 == 0 && g_mock.spatial_dap_status_violation_on_bri0 == 0,
	      "BRI=0 immediately zeroes BOTH Peak HDR (feat 27) and SpatialDap Status (feat 34) with 0 violations");

	/* Restore backlight, then test CUVA HDR Vivid T.35 (0x26 / 0x0004) */
	SetDisplayBacklight(0, 8192);
	std::vector<int8_t> empty_dv;
	SetLayerPerFrameParameter(0, l_hdr, "SpatialDapVisionMetadata", empty_dv);
	std::vector<int8_t> cuva_t35 = { 0x26, 0x00, 0x04, 0x00, 0x01, 0x0C, static_cast<int8_t>(0x80u) };
	check(SetLayerPerFrameParameter(0, l_hdr, "HdrVividMetadata", cuva_t35) == 0,
	      "SetLayerPerFrameParameter(HdrVividMetadata CUVA 0x26/0x0004)");
	PrepareDisplayLayers(0, needFlush);
	fence = -1;
	check(Commit(0, fence) == 0, "Commit(HDR Vivid)");
	if (fence >= 0) (void)dijun_sys_close(fence);
	DrainReleaseFences(0);
	check(g_mock.peak_hdr_cur_val == 1 && g_mock.spatial_dap_status_cur_val == 0,
	      "CUVA HDR Vivid enables Peak HDR (feat 27=1) while keeping SpatialDap Status=0");

	/* (c) UltraHDR Gainmap headroom (4.0x linear gain on RGBA photo) */
	std::vector<int8_t> empty_cuva;
	SetLayerPerFrameParameter(0, l_hdr, "HdrVividMetadata", empty_cuva);
	float headroom = 4.0f;
	std::vector<int8_t> hr_bytes(sizeof(float));
	std::memcpy(hr_bytes.data(), &headroom, sizeof(float));
	check(SetLayerPerFrameParameter(0, l_ui, "HdrHeadroom", hr_bytes) == 0,
	      "SetLayerPerFrameParameter(HdrHeadroom = 4.0f UltraHDR)");
	PrepareDisplayLayers(0, needFlush);
	fence = -1;
	check(Commit(0, fence) == 0, "Commit(UltraHDR 4.0x)");
	if (fence >= 0) (void)dijun_sys_close(fence);
	DrainReleaseFences(0);
	check(g_mock.peak_hdr_cur_val == 1, "UltraHDR HdrHeadroom=4.0x triggers Peak HDR 3200 nits");

	/* Power OFF cleans up both features and restore default disabled state */
	SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF);
	check(g_mock.peak_hdr_cur_val == 0 && g_mock.spatial_dap_status_cur_val == 0,
	      "POWER_STATUS_OFF resets feat 27=0 and feat 34=0");
	dijun_vdi_set_mi_disp_hdr_feat_optin(kms0, 0);

	DestroyLayer(0, l_ui);
	DestroyLayer(0, l_hdr);

	/* (d) Verify shipped configs/dp_extended.conf defaults to extended=0 & mode=mirror (Suspend Pool 3) */
	std::ifstream conf("configs/dp_extended.conf");
	if (!conf.is_open()) {
		conf.open("src/display-vdi/configs/dp_extended.conf");
	}
	if (conf.is_open()) {
		std::string all((std::istreambuf_iterator<char>(conf)), std::istreambuf_iterator<char>());
		check(all.find("extended=0") != std::string::npos &&
		      all.find("mode=mirror") != std::string::npos,
		      "dp_extended.conf strictly defaults to extended=0 & mode=mirror");
	}
}

void TestWb1CmdlistRchPoolCapability()
{
	const uint32_t wbCnt = dijun_vdi_get_wb_plane_count_for_test();
	check(wbCnt > 0u && wbCnt <= DIJUN_VDI_MAX_PLANES,
	      "Post-W48 WB1 plane count valid");
	int savedHas[DIJUN_VDI_MAX_PLANES] = {};
	uint32_t savedProp[DIJUN_VDI_MAX_PLANES] = {};
	for (uint32_t i = 0u; i < wbCnt && i < DIJUN_VDI_MAX_PLANES; i++) {
		dijun_vdi_get_wb_plane_cmdlist_for_test(i, &savedHas[i], &savedProp[i]);
		dijun_vdi_set_wb_plane_cmdlist_for_test(i, 0, 0u);
	}
	int32_t vfmt = 12;
	uint32_t vid = 0u;
	check(CreateVirtualDisplay(1920u, 1080u, vfmt, vid) == 0 && vid == 100u &&
	      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 0,
	      "Post-W48 C10: WB1 without has_cmdlist_node_id -> has_cmdlist_rch_pool == 0");
	check(DestroyVirtualDisplay(vid) == 0 &&
	      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 0,
	      "Post-W48 C10: DestroyVirtualDisplay resets pool == 0");

	for (uint32_t i = 0u; i < wbCnt && i < DIJUN_VDI_MAX_PLANES; i++) {
		dijun_vdi_set_wb_plane_cmdlist_for_test(i, savedHas[i], savedProp[i]);
	}
	vid = 0u;
	check(CreateVirtualDisplay(1920u, 1080u, vfmt, vid) == 0 && vid == 100u &&
	      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 1,
	      "Post-W48 C10: WB1 with restored cmdlist_node_id -> has_cmdlist_rch_pool == 1");
	check(DestroyVirtualDisplay(vid) == 0,
	      "Post-W48 C10: DestroyVirtualDisplay(restored) ok");
}

} // namespace

int main()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	check(RegHotPlugCallback(DummyHotplug, nullptr) == 0, "RegHotPlugCallback(OS4_618)");
	SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON);
	SetDisplayBacklight(0, 8192);

	const int fd_baseline = CountOpenFds();
	const int fb_baseline = g_mock.live_fb_count;

	TestVideoRchDirectScanoutAndPriority();
	TestLtpoCadencePhaseLock();
	TestWb1CmdlistRchPoolCapability();
	TestPeakHdr3200SpatialDapVividUltrahdrAndSdrProtection();

	check(g_mock.close_calls == 0, "card0 never closed during runtime (close(card0)==0)");
	check(g_mock.live_gem_handles == 0, "Zero leaked GEM handles");
	check(g_mock.live_fb_count == fb_baseline, "Zero leaked KMS framebuffers");
	const int fd_end = CountOpenFds();
	check(fd_end == fd_baseline, "Zero FD leak across entire Post-W48 DPU suite (fd_delta==0)");

	std::printf("SUMMARY checks=%d fails=%d fd=%d->%d\n",
		g_checks.load(), g_fails.load(), fd_baseline, fd_end);
	return g_fails.load() == 0 ? 0 : 1;
}
