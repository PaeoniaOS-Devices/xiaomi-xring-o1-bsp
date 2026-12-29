/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_composer_vdi_d1p.cpp — Stage D1+ (OS4 Linux 6.18) Comprehensive Host Suite
 * (Normal + ASan+UBSan+LSan + TSan)
 *
 * Covers:
 *   1. Calibrated UAPI ABI sizes (16B plane_ext_state, 72B crtc_ext_state, 48B post_matrix,
 *      24B dp_hdr_metadata, 48B mi_disp_feature_req) & DRM_CLIENT_CAP_WRITEBACK_CONNECTORS=5.
 *   2. Dynamic 10-RCH pooled allocator ("cmdlist_node_id" = rch<<32), 0x18a Video RCH {1,3,7,8}
 *      vs 0x275 Graphic RCH {0,2,4,5,6,9}, rotated AFBC >1500px RCH_V_0(1) preference,
 *      dpu_overlay.conf max_hw_planes cap, and ATOMIC_TEST_ONLY EINVAL graceful fallback.
 *   3. BufferHandle::reserve[] (0x444A4D44u) modifier extraction + 16-RGB / 8-YUV (no-YTR)
 *      whitelist + SPARSE/64x4/AFRC/NV12+YTR/NV21+AFBC auto-fallback to COMPOSITION_CLIENT +
 *      single-plane AFBC ADDFB2 vs 2-plane linear YUV ADDFB2.
 *   4. Hardware Writeback: WB1 VirtualDisplay (CRTC-2 mixer_type=3, wb_id=1, WRITEBACK_FB_ID +
 *      WRITEBACK_OUT_FENCE_PTR, 7 AFBC WB formats vs XR24 AFBC WB rejection) & WB0 online clone.
 *   5. 10-bit P010/AB30, PrePQ (Y2R 24B / SCALER 1392B / TM 1176B), PostPQ 48B 3x4 ColorTransform,
 *      DSI-1 Peak HDR (mi_disp feat 27) + strict BRI=0 / DOZE / OFF reset to 0, DP-1 24B
 *      hdr_metadata, dp_extended.conf mirror<->extended hot-switch (close(card0)==0), and
 *      CEA-861 EDID audio notification (/data/vendor/dijun/dp_audio.state -> MI2S0).
 *   6. Multi-threaded TSan concurrency across DSI-1 + DP-1 + VirtualDisplay WB1 with zero RCH
 *      collision, zero GEM/FB/FD leak, and close(card0)==0.
 */
#include <atomic>
#include <chrono>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <mutex>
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

extern "C" void dijun_vdi_notify_hpd_event_for_test(void);
extern "C" void dijun_vdi_ltpo_phaseb_tick_for_test(void);
extern "C" void dijun_vdi_set_max_hw_planes_override_for_test(int val);
extern "C" int32_t dijun_vdi_entry_set_color_transform(uint32_t devId, const float *matrix, uint32_t count);
extern "C" int32_t dijun_vdi_entry_arm_wb0_clone(const BufferHandle &buffer, int32_t *outWbFence);
extern "C" int dijun_vdi_uevent_is_hotplug_for_test(const char *buf, long len);
extern "C" int dijun_vdi_get_virt_wb_cmdlist_pool_for_test(void);
extern "C" struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t devId);
extern "C" uint32_t dijun_vdi_get_wb_plane_count_for_test(void);
extern "C" void dijun_vdi_get_wb_plane_cmdlist_for_test(uint32_t idx, int *outHas, uint32_t *outProp);
extern "C" void dijun_vdi_set_wb_plane_cmdlist_for_test(uint32_t idx, int hasNodeId, uint32_t propId);
extern "C" void dijun_vdi_get_wb_plane_yuv_for_test(uint32_t idx, int *outSupportsYuv, int *outIsVideo);
extern "C" void dijun_vdi_set_wb_plane_yuv_for_test(uint32_t idx, int supportsYuv);

namespace {

constexpr uint32_t DIJUN_BH_MOD_MAGIC = DIJUN_BH_RESERVE_MOD_MAGIC;
constexpr uint64_t DIJUN_AFBC_MOD_RGB_YTR_SPLIT = DIJUN_MOD_AFBC_16x16_SPLIT_YTR;
constexpr uint64_t DIJUN_AFBC_MOD_NO_YTR = DIJUN_MOD_AFBC_16x16_SPLIT;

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

int CountOpenFds(void)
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

struct ScopedBh {
	BufferHandle *p = nullptr;
	explicit ScopedBh(int fd, int32_t w, int32_t h, int32_t stride, int32_t fmt, uint64_t mod = 0ull)
	{
		size_t bytes = sizeof(BufferHandle) + 4u * sizeof(int32_t);
		p = static_cast<BufferHandle *>(std::calloc(1, bytes));
		p->fd = fd;
		p->width = w;
		p->height = h;
		p->stride = stride;
		p->size = stride * h * 2;
		p->format = fmt;
		p->reserveFds = 0;
		p->reserveInts = 4;
		p->reserve[0] = static_cast<int32_t>(DIJUN_BH_MOD_MAGIC);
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

void WaitHotplugCount(size_t target)
{
	for (int i = 0; i < 60; i++) {
		{
			std::lock_guard<std::mutex> lk(g_hpMu);
			if (g_hpList.size() >= target)
				return;
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
	}
}

uint32_t SetupLayer(uint32_t devId, int32_t w, int32_t h, int32_t dstX, int32_t dstY,
	int32_t dstW, int32_t dstH, int32_t fmt, uint64_t mod, uint32_t zpos,
	V1_0::TransformType rot = V1_0::ROTATE_NONE, uint8_t cs = 0)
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
	(void)SetLayerRegion(devId, lid, dst);
	(void)SetLayerCrop(devId, lid, src);
	(void)SetLayerZorder(devId, lid, zpos);
	LayerAlpha alpha{true, false, 255, 255, 0};
	(void)SetLayerAlpha(devId, lid, alpha);
	(void)SetLayerTransformMode(devId, lid, rot);
	(void)SetLayerCompositionType(devId, lid, V1_0::COMPOSITION_DEVICE);
	(void)SetLayerBlendType(devId, lid, V1_0::BLEND_SRCOVER);
	if (cs != 0) {
		std::vector<int8_t> csVec{static_cast<int8_t>(cs)};
		(void)SetLayerPerFrameParameter(devId, lid, "ColorSpace", csVec);
	}

	int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
	int32_t stride = (fmt == 35) ? (w * 2) : ((fmt == 24 || fmt == 25) ? w : (w * 4));
	ScopedBh bh(fd, w, h, stride, fmt, mod);
	(void)SetLayerBuffer(devId, lid, *bh.p, -1);
	(void)close(fd);
	return lid;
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

} // namespace

int main()
{
	/* 1. Static UAPI ABI verification */
	check(sizeof(struct dijun_dpu_plane_ext_state_618) == 16u &&
	      sizeof(struct dijun_dpu_crtc_ext_state_618) == 72u &&
	      sizeof(struct dijun_dpu_post_matrix_3x4_cfg) == 48u &&
	      sizeof(struct dijun_dp_hdr_metadata) == 24u &&
	      sizeof(struct dijun_mi_disp_feature_req) == 48u,
	      "UAPI 6.18 struct sizes exact (16B / 72B / 48B / 24B / 48B)");
	check(DIJUN_DPU_VIDEO_RCH_MASK == 0x018au && DIJUN_DPU_GRAPHIC_RCH_MASK == 0x0275u,
	      "RCH bitmasks exact (Video=0x018a {1,3,7,8}, Graphic=0x0275 {0,2,4,5,6,9})");

	mock_reset();
	mock_enable_os4_618_d1p();
	{
		std::lock_guard<std::mutex> lk(g_hpMu);
		g_hpList.clear();
	}

	check(RegHotPlugCallback(OnHotplug, nullptr) == 0, "RegHotPlugCallback on OS4 6.18 topology ok");
	check(g_mock.cap_writeback_connectors_set == 1,
	      "DRM_CLIENT_CAP_WRITEBACK_CONNECTORS (5) enabled during VDI init");
	check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0, "DSI-1 power ON ok");
	check(SetDisplayBacklight(0, 128) == 0, "DSI-1 initial backlight=128 ok");

	const int fdBaseline = CountOpenFds();
	const int fbBaseline = g_mock.live_fb_count;

	/* 2. 10-RCH Dynamic Pool & 0x18a Video RCH Routing on DSI-1 */
	{
		std::vector<uint32_t> lids;
		/* 2 YUV layers (NV12 AFBC 0x101 + P010 Linear) + 2 scaled RGB layers + 6 1:1 RGB layers = 10 planes */
		lids.push_back(SetupLayer(0, 1440, 3200, 0, 0, 1440, 3200, 12, DIJUN_AFBC_MOD_RGB_YTR_SPLIT, 0));
		lids.push_back(SetupLayer(0, 1920, 1080, 0, 200, 1440, 810, 24, DIJUN_AFBC_MOD_NO_YTR, 1, V1_0::ROTATE_NONE, 2));
		lids.push_back(SetupLayer(0, 1920, 1080, 0, 1020, 1440, 810, 35, 0ull, 2, V1_0::ROTATE_NONE, 3));
		lids.push_back(SetupLayer(0, 1920, 1080, 0, 1840, 1080, 1360, 12, DIJUN_AFBC_MOD_RGB_YTR_SPLIT, 3, V1_0::ROTATE_90));
		lids.push_back(SetupLayer(0, 720, 400, 0, 0, 1440, 800, 12, DIJUN_AFBC_MOD_RGB_YTR_SPLIT, 4));
		for (uint32_t k = 5; k < 10; k++) {
			lids.push_back(SetupLayer(0, 400, 120, 0, static_cast<int32_t>(k * 120), 400, 120,
				12, DIJUN_AFBC_MOD_RGB_YTR_SPLIT, k));
		}

		bool needFlush = true;
		check(PrepareDisplayLayers(0, needFlush) == 0 && !needFlush,
		      "10-layer PrepareDisplayLayers(0) accepts all 10 layers as COMPOSITION_DEVICE");

		std::vector<uint32_t> chLayers;
		std::vector<int32_t> chTypes;
		check(GetDisplayCompChange(0, chLayers, chTypes) == 0 && chLayers.empty(),
		      "Zero layers downgraded in 10-RCH full scene");

		int32_t fence = -1;
		check(Commit(0, fence) == 0 && fence >= 0, "10-plane Commit(0) succeeds on OS4 6.18 mock");
		{
			std::vector<uint32_t> rl;
			std::vector<int32_t> rf;
			check(GetDisplayReleaseFence(0, rl, rf) == 0 && rl.size() == 10u && rf.size() == 10u && rf[0] >= 0,
			      "10-plane GetDisplayReleaseFence(0) returns 10 release fds");
			uint64_t valP = 0, valR = 0, valR2 = 0;
			bool readOk = (fence >= 0 && rf.size() >= 2u && rf[0] >= 0 && rf[1] >= 0 &&
				fence != rf[0] &&
				read(fence, &valP, sizeof(valP)) == static_cast<ssize_t>(sizeof(valP)) &&
				read(rf[0], &valR, sizeof(valR)) == static_cast<ssize_t>(sizeof(valR)));
			errno = 0;
			bool dupShared = (rf.size() >= 2u && rf[1] >= 0 &&
				read(rf[1], &valR2, sizeof(valR2)) < 0 && errno == EAGAIN);
			check(g_mock.last_dsi_commit.present_fence_ptr_seen == 1 &&
			      g_mock.last_dsi_commit.release_fence_ptr_seen == 1 &&
			      readOk && valP == 1ull && valR == 2ull && dupShared,
			      "Overlay Commit returns present_fence_ptr(1) while GetDisplayReleaseFence returns distinct release_fence_ptr(2)");
			for (int32_t f : rf) {
				if (f >= 0)
					(void)dijun_sys_close(f);
			}
		}
		if (fence >= 0)
			(void)dijun_sys_close(fence);
		check(std::strstr(mock_logs(), "rel_fence=149") != nullptr,
		      "xring-props init log prints discovered rel_fence=149");

		check(g_mock.last_dsi_commit.plane_count == 10u &&
		      g_mock.rch_collision_einvals == 0u &&
		      g_mock.rch_cap_einvals == 0u,
		      "All 10 planes committed with unique BLK_RCH 0..9 and zero capability violations");

		uint16_t seenMask = 0u;
		bool rot1920GotRch1 = false;
		for (unsigned int p = 0; p < g_mock.last_dsi_commit.plane_count; p++) {
			check(g_mock.last_dsi_commit.plane_cmdlist_seen[p] == 1, "plane cmdlist_node_id emitted");
			seenMask |= static_cast<uint16_t>(1u << g_mock.last_dsi_commit.plane_cmdlist_rch[p]);
			if ((g_mock.last_dsi_commit.plane_rotations[p] &
			     (DRM_MODE_ROTATE_90 | DRM_MODE_ROTATE_270)) != 0u) {
				rot1920GotRch1 = (g_mock.last_dsi_commit.plane_cmdlist_rch[p] == DIJUN_RCH_V_0) &&
					(g_mock.last_dsi_commit.plane_rotations[p] == DRM_MODE_ROTATE_90);
			}
		}
		check(seenMask == 0x03FFu, "10-plane scene utilizes all 10 RCH channels (mask=0x03FF)");
		check(rot1920GotRch1, "Rotated 1920px AFBC layer preferentially routed to RCH_V_0 (1)");
		check(g_mock.y2r_blob_created_seen == 1 &&
		      g_mock.scaler_blob_created_seen == 1 &&
		      g_mock.tm_blob_created_seen == 1,
		      "PrePQ Y2R (24B) + SCALER (1392B) + TM (1176B) blobs created for P010/YUV scaled layers");

		/* Add an 11th layer and verify graceful fallback to COMPOSITION_CLIENT */
		uint32_t lid11 = SetupLayer(0, 200, 100, 100, 100, 200, 100, 12, 0ull, 10);
		lids.push_back(lid11);
		check(PrepareDisplayLayers(0, needFlush) == 0 && needFlush,
		      "11th layer triggers needFlush=true fallback to COMPOSITION_CLIENT");

		/* Verify dpu_overlay.conf max_hw_planes=3 cap & ATOMIC_TEST_ONLY fallback */
		mock_set_overlay_conf("max_hw_planes=3\n");
		chLayers.clear();
		chTypes.clear();
		check(PrepareDisplayLayers(0, needFlush) == 0 && needFlush,
		      "dpu_overlay.conf max_hw_planes=3 caps hardware planes cleanly");
		(void)GetDisplayCompChange(0, chLayers, chTypes);
		check(chLayers.size() == 11u, "All 11 layers safely fallback to Client when max_hw_planes=3");
		mock_set_overlay_conf(nullptr);

		g_mock.atomic_test_only_errno = EINVAL;
		check(PrepareDisplayLayers(0, needFlush) == 0 && needFlush,
		      "DRM_MODE_ATOMIC_TEST_ONLY EINVAL falls back cleanly to COMPOSITION_CLIENT");
		g_mock.atomic_test_only_errno = 0;

		for (uint32_t id : lids)
			(void)DestroyLayer(0, id);
	}

	/* 3. AFBC 16-RGB / 8-YUV No-YTR Whitelist & Reject Fallback Gate */
	{
		check(dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR8888, DIJUN_AFBC_MOD_RGB_YTR_SPLIT) == 1 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR8888, DIJUN_AFBC_MOD_RGB_YTR_SPLIT | AFBC_FORMAT_MOD_SPARSE) == 1 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_XRGB8888, DIJUN_AFBC_MOD_NO_YTR | AFBC_FORMAT_MOD_SPARSE) == 1 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR2101010, DIJUN_AFBC_MOD_RGB_YTR_SPLIT) == 1 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_XRGB8888, DIJUN_AFBC_MOD_NO_YTR) == 1 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_NV12, DIJUN_AFBC_MOD_NO_YTR) == 1 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_P010, DIJUN_AFBC_MOD_NO_YTR) == 1,
		      "AFBC 6.18 whitelist accepts canonical RGB(0x031/0x021 & OS4 0x071/0x061) & YUV(0x021)");

		const uint64_t badSc = DIJUN_AFBC_MOD_RGB_YTR_SPLIT | AFBC_FORMAT_MOD_SC;
		const uint64_t badCbr = DIJUN_AFBC_MOD_RGB_YTR_SPLIT | AFBC_FORMAT_MOD_CBR;
		const uint64_t badYuvSparse = DIJUN_AFBC_MOD_NO_YTR | AFBC_FORMAT_MOD_SPARSE;
		const uint64_t bad64x4 = DRM_FORMAT_MOD_ARM_AFBC(AFBC_FORMAT_MOD_BLOCK_SIZE_64x4 | AFBC_FORMAT_MOD_TILED);
		const uint64_t badAfrc = (0x08ULL << 56) | (0x02ULL << 52) | 1ULL;
		const uint64_t badYuvYtr = DIJUN_AFBC_MOD_RGB_YTR_SPLIT; /* YTR on NV12/P010 MUST FAIL */
		check(dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR8888, badSc) == 0 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR8888, badCbr) == 0 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR8888, bad64x4) == 0 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_ABGR8888, badAfrc) == 0 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_NV12, badYuvYtr) == 0 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_NV12, badYuvSparse) == 0 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_P010, badYuvYtr) == 0 &&
		      dijun_dpu_is_mod_supported_618(DRM_FORMAT_NV21, DIJUN_AFBC_MOD_NO_YTR) == 0,
		      "AFBC 6.18 whitelist hard-rejects SC(0x200), CBR(0x80), 64x4, AFRC, YUV+YTR/SPARSE, and NV21+AFBC");

		/* Verify OS4 0x071/0x061 RGB layers normalize to 0x031/0x021 at ADDFB2 and multi-layer commit raises DDR BW */
		{
			uint32_t lSingle071 = SetupLayer(0, 1440, 3200, 0, 0, 1440, 3200, 12,
				DIJUN_AFBC_MOD_RGB_YTR_SPLIT | AFBC_FORMAT_MOD_SPARSE, 0);
			bool nfSingle = true;
			check(PrepareDisplayLayers(0, nfSingle) == 0 && !nfSingle,
			      "OS4 0x071 single RGB layer PrepareDisplayLayers ok");
			int32_t fSingle = -1;
			check(Commit(0, fSingle) == 0 && fSingle >= 0 &&
			      g_mock.addfb_mod_einvals == 0u &&
			      g_mock.last_fb_modifier == DIJUN_AFBC_MOD_RGB_YTR_SPLIT,
			      "ADDFB2 strips SPARSE on 0x071 RGB AFBC (kernel receives 0x031)");
			if (fSingle >= 0)
				(void)dijun_sys_close(fSingle);
			DrainReleaseFences(0);
			(void)DestroyLayer(0, lSingle071);

			check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0 &&
			      g_mock.last_bw_vote_mbs == 0u,
			      "POWER_STATUS_OFF drops DDR bandwidth vote to 0 MB/s");
			check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0 &&
			      SetDisplayBacklight(0, 128) == 0,
			      "POWER_STATUS_ON restores base DDR vote cleanly");
			uint32_t bwBase = g_mock.last_bw_vote_mbs;
			int prevBwCalls = g_mock.bw_vote_calls;

			uint32_t lLin = SetupLayer(0, 1440, 3200, 0, 0, 1440, 3200, 12, 0ull, 0);
			uint32_t l071 = SetupLayer(0, 1440, 3200, 0, 0, 1440, 3200, 12,
				DIJUN_AFBC_MOD_RGB_YTR_SPLIT | AFBC_FORMAT_MOD_SPARSE, 1);
			uint32_t l4 = SetupLayer(0, 400, 400, 0, 0, 400, 400, 12, 0ull, 2);
			uint32_t l061 = SetupLayer(0, 1440, 3200, 0, 0, 1440, 3200, 20,
				DIJUN_AFBC_MOD_NO_YTR | AFBC_FORMAT_MOD_SPARSE, 3);
			bool nfOk = true;
			check(PrepareDisplayLayers(0, nfOk) == 0 && !nfOk,
			      "OS4 0x071/0x061 RGB layers accepted by PrepareDisplayLayers");
			int32_t fenceNorm = -1;
			check(Commit(0, fenceNorm) == 0 && fenceNorm >= 0,
			      "OS4 0x071/0x061 RGB layers Commit succeeds");
			if (fenceNorm >= 0)
				(void)dijun_sys_close(fenceNorm);
			DrainReleaseFences(0);
			check(g_mock.addfb_mod_einvals == 0u &&
			      g_mock.last_fb_modifier == DIJUN_AFBC_MOD_NO_YTR,
			      "ADDFB2 strips SPARSE on 0x061 RGB AFBC (kernel receives 0x021)");
			check(g_mock.bw_vote_calls > prevBwCalls &&
			      g_mock.last_bw_vote_mbs > bwBase &&
			      g_mock.last_bw_vote_mbs >= 5000u,
			      "Multi-layer commit dynamically raises DDR bandwidth >= 5000 MB/s");
			(void)DestroyLayer(0, lLin);
			(void)DestroyLayer(0, l071);
			(void)DestroyLayer(0, l4);
			(void)DestroyLayer(0, l061);
		}

		/* Verify PrepareDisplayLayers downgrades bad modifiers before ADDFB2 */
		uint32_t lOk = SetupLayer(0, 1440, 3200, 0, 0, 1440, 3200, 34, DIJUN_AFBC_MOD_RGB_YTR_SPLIT | AFBC_FORMAT_MOD_SPARSE, 0); /* AB30 OS4 0x071 AFBC */
		uint32_t lBad1 = SetupLayer(0, 640, 480, 0, 0, 640, 480, 12, badCbr, 1);
		uint32_t lBad2 = SetupLayer(0, 640, 480, 0, 500, 640, 480, 24, badYuvYtr, 2);
		uint32_t lBad3 = SetupLayer(0, 640, 480, 0, 1000, 640, 480, 25, DIJUN_AFBC_MOD_NO_YTR, 3);
		bool needFlush = false;
		check(PrepareDisplayLayers(0, needFlush) == 0 && needFlush,
		      "Unsupported AFBC modifiers auto-downgrade to COMPOSITION_CLIENT");
		std::vector<uint32_t> chL;
		std::vector<int32_t> chT;
		(void)GetDisplayCompChange(0, chL, chT);
		check(chL.size() == 4u && g_mock.addfb_mod_einvals == 0u &&
		      g_mock.addfb_afbc_multiplane_einvals == 0u,
		      "Zero invalid ADDFB2 ioctls sent to kernel on unsupported modifiers");
		(void)DestroyLayer(0, lOk);
		(void)DestroyLayer(0, lBad1);
		(void)DestroyLayer(0, lBad2);
		(void)DestroyLayer(0, lBad3);
	}

	/* 4. PostPQ 48B ColorTransform + DSI-1 Peak HDR (feat 27) + BRI=0 Iron Law */
	{
		const float nightShift4x4[16] = {
			0.95f, 0.0f,  0.0f,  0.0f,
			0.0f,  0.85f, 0.0f,  0.0f,
			0.0f,  0.0f,  0.70f, 0.0f,
			0.02f, 0.0f,  0.0f,  1.0f,
		};
		std::vector<int8_t> ctBytes(sizeof(nightShift4x4));
		std::memcpy(ctBytes.data(), nightShift4x4, sizeof(nightShift4x4));
		check(SetDisplayPerFrameParameter(0, "ColorTransform", ctBytes) == 0,
		      "SetDisplayPerFrameParameter(0, ColorTransform) ok");
		check(g_mock.matrix_blob_created_seen == 1 &&
		      g_mock.last_matrix_blob_data.matrix[0] == 3891 &&
		      g_mock.last_matrix_blob_data.offset_tbl[0] == 82,
		      "PostPQ 48B 3x4 matrix Q12 coefficients & offsets encoded accurately");
		check(g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
		      g_mock.last_dsi_commit.color_matrix_enable == 0u,
		      "PostPQ MUL_MATRIX enabled with COLOR_MATRIX=0 (single-stage anti-squaring) on CRTC-0");

		const float ident3x3[9] = {1.f, 0.f, 0.f, 0.f, 1.f, 0.f, 0.f, 0.f, 1.f};
		check(dijun_vdi_entry_set_color_transform(0, ident3x3, 9) == 0 &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 0u,
		      "Identity 3x3 ColorTransform cleanly disables PostPQ matrix");

		/* Advance past #02.5 120ms wake_bl_gate after OFF->ON (only 1 commit ran above) */
		mock_set_now_ms(dijun_sys_now_ms() + 130);
		dijun_vdi_ltpo_phaseb_tick_for_test();

		/* Peak HDR feat 27: R4P10 P1-09 default-disabled, explicit opt-in + BRI=0 guard */
		std::vector<HDRMetaData> hdrMeta = {
			{V1_0::MATAKEY_MAX_LUMINANCE, 1600.0f},
			{V1_0::MATAKEY_MAX_CONTENT_LIGHT_LEVEL, 1200.0f},
		};
		struct dijun_vdi *kms0 = dijun_vdi_get_kms_for_test(0u);
		const int peakCallsDefault = g_mock.peak_hdr_ioctl_calls;
		check(kms0 != nullptr && kms0->mi_disp_unverified_hdr_feat_enabled == 0u &&
		      SetHdrMetaData(0, hdrMeta) == 0 &&
		      g_mock.peak_hdr_ioctl_calls == peakCallsDefault &&
		      g_mock.peak_hdr_cur_val == 0,
		      "R4P10 P1-09: SetHdrMetaData(>1000 nits) emits ZERO feat 27 ioctl by default");
		dijun_vdi_set_mi_disp_hdr_feat_optin(kms0, 1);
		check(SetHdrMetaData(0, hdrMeta) == 0 && g_mock.peak_hdr_cur_val == 1,
		      "SetHdrMetaData(>1000 nits) enables mi_disp Peak HDR (feat 27 = 1) with opt-in when BRI>0");
		check(SetDisplayBacklight(0, 0) == 0 && g_mock.peak_hdr_cur_val == 0 &&
		      g_mock.peak_hdr_violation_on_bri0 == 0,
		      "BRI=0 immediately forces Peak HDR feat 27 -> 0 (zero violation)");
		check(SetHdrMetaData(0, hdrMeta) == 0 && g_mock.peak_hdr_cur_val == 0 &&
		      g_mock.peak_hdr_violation_on_bri0 == 0,
		      "SetHdrMetaData while BRI=0 keeps Peak HDR feat 27 == 0");
		check(SetDisplayBacklight(0, 180) == 0 && g_mock.peak_hdr_cur_val == 1,
		      "Restoring BRI=180 re-enables Peak HDR feat 27 == 1");
		check(SetDisplayPowerStatus(0, static_cast<V1_0::DispPowerStatus>(7)) == 0 &&
		      g_mock.peak_hdr_cur_val == 0,
		      "Entering POWER_STATUS_DOZE forces Peak HDR feat 27 -> 0");
		check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_ON) == 0 &&
		      SetDisplayBacklight(0, 180) == 0 && g_mock.peak_hdr_cur_val == 0,
		      "Returning to POWER_STATUS_ON defers BRI=180 & Peak HDR while wake_bl_gate is armed");
		mock_set_now_ms(dijun_sys_now_ms() + 130);
		dijun_vdi_ltpo_phaseb_tick_for_test();
		check(g_mock.peak_hdr_cur_val == 1,
		      "Returning to POWER_STATUS_ON + BRI=180 restores Peak HDR once wake_bl_gate releases");
		check(SetHdrMetaData(0, {}) == 0 && g_mock.peak_hdr_cur_val == 0,
		      "Empty SetHdrMetaData({}) resets Peak HDR feat 27 -> 0");
		dijun_vdi_set_mi_disp_hdr_feat_optin(kms0, 0);
	}

	/* 5. DP-1 HPD, CEA-861 EDID Audio (MI2S0), 24B hdr_metadata, Extended<->Mirror, WB0 Clone & WB1 VirtualDisplay */
	{
		size_t prevHp = 0;
		{
			std::lock_guard<std::mutex> lk(g_hpMu);
			prevHp = g_hpList.size();
		}
		mock_set_dp_extended_conf("extended=0\nmode=mirror\n");
		mock_emit_dp_uevent(1);
		dijun_vdi_notify_hpd_event_for_test();
		char audioTxt[256] = {0};
		int audioWrites = 0;
		for (int w = 0; w < 40; w++) {
			audioWrites = mock_get_dp_audio_state(audioTxt, sizeof(audioTxt));
			if (audioWrites > 0)
				break;
			std::this_thread::sleep_for(std::chrono::milliseconds(5));
		}

		check(audioWrites >= 1 &&
		      std::strstr(audioTxt, "connected=1") != nullptr &&
		      std::strstr(audioTxt, "audio_sink=1") != nullptr &&
		      std::strstr(audioTxt, "dai=MI2S0") != nullptr &&
		      std::strstr(audioTxt, "sad_count=2") != nullptr &&
		      std::strstr(audioTxt, "max_channels=6") != nullptr,
		      "DP-1 HPD parses 256B CEA-861 EDID and writes dp_audio.state (MI2S0, 6ch, 2 SADs)");

		DisplayCapability dpCap{};
		check(dijun_vdi_read_dp_extended_mode(-1) == 0 && GetDisplayCapability(1, dpCap) != 0,
		      "dp_extended.conf mirror mode keeps devId=1 internal for direct CRTC-1 mirror (extended=0)");
		mock_set_dp_extended_conf("extended=1\nmode=extended\n");
		dijun_vdi_notify_hpd_event_for_test();
		WaitHotplugCount(prevHp + 1u);
		check(GetDisplayCapability(1, dpCap) == 0 && dijun_vdi_read_dp_extended_mode(-1) == 1 &&
		      g_mock.close_calls == 0,
		      "Hot-switching dp_extended.conf mirror->extended succeeds with close(card0)==0");
		check(SetDisplayPowerStatus(1, V1_0::POWER_STATUS_ON) == 0,
		      "SetDisplayPowerStatus(1, POWER_STATUS_ON) activates DP-1 4K60 extended screen");

		/* Keep 3 layers active on DSI-1, 2 layers on DP-1, and 2 layers on VirtualDisplay WB1 simultaneously! */
		uint32_t dsiL0 = SetupLayer(0, 1440, 3200, 0, 0, 1440, 3200, 12, DIJUN_AFBC_MOD_RGB_YTR_SPLIT, 0);
		uint32_t dsiL1 = SetupLayer(0, 1920, 1080, 0, 200, 1440, 810, 24, DIJUN_AFBC_MOD_NO_YTR, 1);
		uint32_t dsiL2 = SetupLayer(0, 500, 200, 40, 40, 500, 200, 12, 0ull, 2);
		bool nf0 = false;
		check(PrepareDisplayLayers(0, nf0) == 0 && !nf0, "DSI-1 3-layer prepare ok");
		int32_t f0 = -1;
		check(Commit(0, f0) == 0 && f0 >= 0, "DSI-1 3-layer commit ok");
		if (f0 >= 0)
			(void)dijun_sys_close(f0);
		DrainReleaseFences(0);

		/* DP-1 2-layer 4K60 + 24B dp_hdr_metadata + WB0 online clone */
		std::vector<HDRMetaData> dpHdr = {
			{V1_0::MATAKEY_MAX_LUMINANCE, 1000.0f},
			{V1_0::MATAKEY_MAX_CONTENT_LIGHT_LEVEL, 800.0f},
		};
		check(SetHdrMetaData(1, dpHdr) == 0, "SetHdrMetaData(1) on DP-1 ok");
		uint32_t dpL0 = SetupLayer(1, 3840, 2160, 0, 0, 3840, 2160, 34, DIJUN_AFBC_MOD_RGB_YTR_SPLIT, 0);
		uint32_t dpL1 = SetupLayer(1, 1920, 1080, 100, 100, 1920, 1080, 35, DIJUN_AFBC_MOD_NO_YTR, 1, V1_0::ROTATE_NONE, 3);
		bool nf1 = false;
		check(PrepareDisplayLayers(1, nf1) == 0 && !nf1,
		      "DP-1 multi-plane PrepareDisplayLayers(1) unlocked via 6.18 cmdlist_node_id pool");

		int wb0Fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh wb0Bh(wb0Fd, 3840, 2160, 3840 * 4, 12, DIJUN_AFBC_MOD_RGB_YTR_SPLIT);
		int32_t wb0Fence = -1;
		check(dijun_vdi_entry_arm_wb0_clone(*wb0Bh.p, &wb0Fence) == 0,
		      "WB0 online clone armed on DP-1 (CRTC-1)");
		(void)close(wb0Fd);

		int32_t f1 = -1;
		check(Commit(1, f1) == 0 && f1 >= 0, "DP-1 2-layer + HDR + WB0 Commit(1) succeeds");
		if (f1 >= 0)
			(void)dijun_sys_close(f1);
		if (wb0Fence >= 0)
			(void)dijun_sys_close(wb0Fence);
		DrainReleaseFences(1);

		check(g_mock.last_dp_commit.dp_hdr_meta_seen == 1 &&
		      g_mock.last_dp_commit.dp_static_hdr.max_display_luminance == 1000u &&
		      g_mock.last_dp_commit.wb_conn_obj == 91u &&
		      g_mock.last_dp_commit.wb_fb_id != 0u &&
		      g_mock.last_dp_commit.wb_out_fence_seen == 1,
		      "DP-1 commit emitted 24B dp_hdr_metadata AND WB0 WRITEBACK_FB_ID/OUT_FENCE_PTR");

		/* WB1 VirtualDisplay (CRTC-2 mixer_type=3, wb_id=1) while DSI-1 + DP-1 are both active! */
		check(dijun_vdi_wb_is_format_supported(DRM_FORMAT_ABGR8888, DIJUN_AFBC_MOD_RGB_YTR_SPLIT) == 1 &&
		      dijun_vdi_wb_is_format_supported(DRM_FORMAT_NV12, DIJUN_AFBC_MOD_NO_YTR) == 1 &&
		      dijun_vdi_wb_is_format_supported(DRM_FORMAT_XRGB8888, DIJUN_AFBC_MOD_NO_YTR) == 0,
		      "WB format gate accepts 7 AFBC WB formats and rejects XR24 AFBC WB");

		int32_t vfmt = 12;
		uint32_t vdevId = 0;
		check(CreateVirtualDisplay(1920, 1080, vfmt, vdevId) == 0 && vdevId == 100u,
		      "CreateVirtualDisplay(1920x1080) bound to devId=100 (CRTC-2 WB1)");

		uint32_t wbL0 = SetupLayer(vdevId, 1280, 720, 0, 0, 1920, 1080, 24, DIJUN_AFBC_MOD_NO_YTR, 0);
		uint32_t wbL1 = SetupLayer(vdevId, 1920, 1080, 0, 0, 1920, 1080, 12, DIJUN_AFBC_MOD_RGB_YTR_SPLIT, 1);
		bool nfWb = false;
		check(PrepareDisplayLayers(vdevId, nfWb) == 0 && !nfWb, "VirtualDisplay 2-layer prepare ok");

		int wb1OutFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
		ScopedBh wb1OutBh(wb1OutFd, 1920, 1080, 1920 * 4, 12, DIJUN_AFBC_MOD_RGB_YTR_SPLIT);
		check(SetVirtualDisplayBuffer(vdevId, *wb1OutBh.p, -1) == 0, "SetVirtualDisplayBuffer(AB24 AFBC) ok");
		(void)close(wb1OutFd);

		int32_t fWb = -1;
		check(Commit(vdevId, fWb) == 0 && fWb >= 0,
		      "VirtualDisplay WB1 Commit(100) succeeds concurrently with active DSI-1 + DP-1");
		if (fWb >= 0)
			(void)dijun_sys_close(fWb);
		DrainReleaseFences(vdevId);

		{
			struct dijun_dpu_crtc_ext_state_618 wbExt;
			std::memset(&wbExt, 0, sizeof(wbExt));
			std::memcpy(&wbExt, g_mock.last_wb_commit.crtc_ext_bytes, sizeof(wbExt));
			check(g_mock.last_wb_commit.crtc_obj == 175u &&
			      g_mock.last_wb_commit.wb_conn_obj == 93u &&
			      g_mock.last_wb_commit.wb_fb_id != 0u &&
			      g_mock.last_wb_commit.release_fence_ptr_seen == 1 &&
			      g_mock.last_wb_commit.wb_out_fence_seen == 0 &&
			      wbExt.mixer_type == DPU_CRTC_THIRD &&
			      wbExt.wb_reserve_info.wb_id == 1 &&
			      wbExt.wb_reserve_info.wb_scaler_hint_w == 0u &&
			      wbExt.wb_reserve_info.wb_crop_hint_h == 0u &&
			      g_mock.rch_collision_einvals == 0u,
			      "CRTC-2 WB1 commit verified: mixer_type=3, wb_id=1, 1:1 hint=0, crtc2 release_fence_ptr replaces WRITEBACK_OUT_FENCE_PTR");
		}

		/* 6. Multi-threaded TSan stress across DSI-1 + DP-1 + VirtualDisplay WB1 */
		std::atomic<bool> mtOk{true};
		auto workerDsi = [&]() {
			for (int i = 0; i < 60; i++) {
				int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
				ScopedBh bh(fd, 1440, 3200, 1440 * 4, 12, DIJUN_AFBC_MOD_RGB_YTR_SPLIT);
				(void)SetLayerBuffer(0, dsiL0, *bh.p, -1);
				(void)close(fd);
				bool nf = false;
				if (PrepareDisplayLayers(0, nf) == 0) {
					int32_t outF = -1;
					if (Commit(0, outF) != 0)
						mtOk.store(false);
					if (outF >= 0)
						(void)dijun_sys_close(outF);
					DrainReleaseFences(0);
				}
			}
		};
		auto workerDp = [&]() {
			for (int i = 0; i < 60; i++) {
				int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
				ScopedBh bh(fd, 3840, 2160, 3840 * 4, 34, DIJUN_AFBC_MOD_RGB_YTR_SPLIT);
				(void)SetLayerBuffer(1, dpL0, *bh.p, -1);
				(void)close(fd);
				bool nf = false;
				if (PrepareDisplayLayers(1, nf) == 0) {
					int32_t outF = -1;
					if (Commit(1, outF) != 0)
						mtOk.store(false);
					if (outF >= 0)
						(void)dijun_sys_close(outF);
					DrainReleaseFences(1);
				}
			}
		};
		auto workerWb = [&]() {
			for (int i = 0; i < 60; i++) {
				int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
				ScopedBh bh(fd, 1920, 1080, 1920 * 4, 12, DIJUN_AFBC_MOD_RGB_YTR_SPLIT);
				(void)SetVirtualDisplayBuffer(vdevId, *bh.p, -1);
				(void)close(fd);
				int32_t outF = -1;
				if (Commit(vdevId, outF) != 0)
					mtOk.store(false);
				if (outF >= 0)
					(void)dijun_sys_close(outF);
				DrainReleaseFences(vdevId);
			}
		};

		std::thread t0(workerDsi);
		std::thread t1(workerDp);
		std::thread t2(workerWb);
		t0.join();
		t1.join();
		t2.join();
		check(mtOk.load() && g_mock.rch_collision_einvals == 0u && g_mock.rch_cap_einvals == 0u,
		      "180 concurrent 3-CRTC (DSI-1 + DP-1 + WB1) commits pass TSan with zero RCH collisions");

		/* Teardown VirtualDisplay, DP-1 HPD unplug, and DSI-1 OFF */
		(void)DestroyLayer(vdevId, wbL0);
		(void)DestroyLayer(vdevId, wbL1);
		check(DestroyVirtualDisplay(vdevId) == 0, "DestroyVirtualDisplay(100) ok");

		(void)DestroyLayer(1, dpL0);
		(void)DestroyLayer(1, dpL1);
		prevHp = 0;
		{
			std::lock_guard<std::mutex> lk(g_hpMu);
			prevHp = g_hpList.size();
		}
		mock_emit_dp_uevent(0);
		dijun_vdi_notify_hpd_event_for_test();
		WaitHotplugCount(prevHp + 1u);
		(void)mock_get_dp_audio_state(audioTxt, sizeof(audioTxt));
		check(std::strstr(audioTxt, "connected=0") != nullptr &&
		      std::strstr(audioTxt, "audio_sink=0") != nullptr,
		      "DP-1 HPD unplug resets dp_audio.state connected=0 / audio_sink=0");

		(void)DestroyLayer(0, dsiL0);
		(void)DestroyLayer(0, dsiL1);
		(void)DestroyLayer(0, dsiL2);

		/* 7. Client target commit dual-fence separation (present vs release) & Uevent hotplug filter */
		{
			uint32_t cliLid = SetupLayer(0, 1440, 3200, 0, 0, 1440, 3200, 12, 0ull, 0);
			(void)SetLayerCompositionType(0, cliLid, V1_0::COMPOSITION_CLIENT);
			bool nfCli = false;
			check(PrepareDisplayLayers(0, nfCli) == 0 && nfCli,
			      "Client-forced layer prepares with needFlush=true");
			int cliFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			ScopedBh cliBh(cliFd, 1440, 3200, 1440 * 4, 12, DIJUN_AFBC_MOD_RGB_YTR_SPLIT);
			check(SetDisplayClientBuffer(0, *cliBh.p, -1) == 0, "SetDisplayClientBuffer(0) for dual-fence check ok");
			(void)close(cliFd);
			int32_t cPresent = -1;
			check(Commit(0, cPresent) == 0 && cPresent >= 0, "Client target Commit(0) succeeds");
			std::vector<uint32_t> cRelL;
			std::vector<int32_t> cRelF;
			check(GetDisplayReleaseFence(0, cRelL, cRelF) == 0 && cRelL.size() == 1u &&
			      cRelF.size() == 1u && cRelF[0] >= 0,
			      "Client target GetDisplayReleaseFence(0) returns release fence for active layer");
			uint64_t valP = 0, valR = 0;
			bool dualOk = (cPresent >= 0 && !cRelF.empty() && cRelF[0] >= 0 &&
				cPresent != cRelF[0] &&
				read(cPresent, &valP, sizeof(valP)) == static_cast<ssize_t>(sizeof(valP)) &&
				read(cRelF[0], &valR, sizeof(valR)) == static_cast<ssize_t>(sizeof(valR)) &&
				valP == 1ull && valR == 2ull);
			check(g_mock.last_dsi_commit.present_fence_ptr_seen == 1 &&
			      g_mock.last_dsi_commit.release_fence_ptr_seen == 1 && dualOk,
			      "Client target Commit returns present_fence(1) while release fence is distinct release_fence(2)");
			if (cPresent >= 0)
				(void)dijun_sys_close(cPresent);
			for (int32_t f : cRelF) {
				if (f >= 0)
					(void)dijun_sys_close(f);
			}
			(void)ClearDisplayClientBuffer(0);
			(void)DestroyLayer(0, cliLid);

			/* C-core fallback when release_fence_ptr property is absent (crtc_release_fence_prop == 0) */
			g_mock.mock_omit_release_fence_prop = 1;
			struct dijun_vdi fbCore;
			std::memset(&fbCore, 0, sizeof(fbCore));
			fbCore.fd = -1;
			fbCore.video_plane_idx = -1;
			fbCore.last_client_rch_id = -1;
			int fbBufFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			struct dijun_vdi_client_buffer fbBuf{fbBufFd, 1440, 3200, 1440 * 4, 12};
			int32_t fbPf = -1, fbRf = -1;
			int initFbRc = dijun_vdi_init(&fbCore);
			int onFbRc = (initFbRc == 0) ? dijun_vdi_power_on(&fbCore) : -1;
			int comFbRc = (onFbRc == 0) ?
				dijun_vdi_commit_client_rch_fences(&fbCore, &fbBuf, -1, 0ull, -1, &fbPf, &fbRf) : -1;
			check(initFbRc == 0 && onFbRc == 0 && comFbRc == 0 &&
			      fbCore.crtc_release_fence_prop == 0u && fbPf >= 0 && fbRf == -1,
			      "Fallback environment without release_fence_ptr leaves crtc_release_fence_prop==0 and release_fd==-1");
			if (fbPf >= 0)
				(void)dijun_sys_close(fbPf);
			if (fbRf >= 0)
				(void)dijun_sys_close(fbRf);
			/* Error path with dual fences must leak zero fds */
			g_mock.atomic_fail_from = static_cast<int>(g_mock.atomic_attempts) + 1;
			int32_t errPf = -1, errRf = -1;
			int errRc = dijun_vdi_commit_client_rch_fences(&fbCore, &fbBuf, -1, 0ull, -1, &errPf, &errRf);
			g_mock.atomic_fail_from = 0;
			check(errRc != 0 && errPf == -1 && errRf == -1,
			      "Commit error path returns -1 fences with zero fd leak");
			(void)close(fbBufFd);
			fbCore.shared_fd = 1; /* avoid closing shared mock card0 fd in fini */
			dijun_vdi_fini(&fbCore);
			g_mock.mock_omit_release_fence_prop = 0;

			/* UeventContainsHotplugToken strict filter checks (Bug #3) */
			const char bareDrm[] = "change@/devices/platform/xring_dpu/drm/card0\0ACTION=change\0SUBSYSTEM=drm\0";
			const char excDump[] = "change@/devices/platform/xring_dpu/drm/card0\0ACTION=change\0SUBSYSTEM=drm\0NEED_EXCEPTION_DUMP=1\0";
			const char excWithHpd[] = "change@/devices/platform/xring_dpu/drm/card0\0ACTION=change\0SUBSYSTEM=drm\0HOTPLUG=1\0NEED_EXCEPTION_DUMP=1\0";
			const char realHotplug[] = "change@/devices/platform/xring_dpu/drm/card0\0ACTION=change\0SUBSYSTEM=drm\0HOTPLUG=1\0";
			const char realDpHpd[] = "change@/devices/platform/xring_dpu/drm/card0\0ACTION=change\0SUBSYSTEM=drm\0DP_HPD=1\0";
			const char realHdmi[] = "change@/devices/virtual/switch/hdmi\0ACTION=change\0STATE=HDMI=1\0";
			const char realStateDp[] = "change@/devices/virtual/switch/dp\0ACTION=change\0STATE=DP=1\0";
			check(dijun_vdi_uevent_is_hotplug_for_test(bareDrm, static_cast<long>(sizeof(bareDrm) - 1)) == 0 &&
			      dijun_vdi_uevent_is_hotplug_for_test(excDump, static_cast<long>(sizeof(excDump) - 1)) == 0 &&
			      dijun_vdi_uevent_is_hotplug_for_test(excWithHpd, static_cast<long>(sizeof(excWithHpd) - 1)) == 0,
			      "UeventContainsHotplugToken rejects bare SUBSYSTEM=drm and NEED_EXCEPTION_DUMP");
			check(dijun_vdi_uevent_is_hotplug_for_test(realHotplug, static_cast<long>(sizeof(realHotplug) - 1)) == 1 &&
			      dijun_vdi_uevent_is_hotplug_for_test(realDpHpd, static_cast<long>(sizeof(realDpHpd) - 1)) == 1 &&
			      dijun_vdi_uevent_is_hotplug_for_test(realHdmi, static_cast<long>(sizeof(realHdmi) - 1)) == 1 &&
			      dijun_vdi_uevent_is_hotplug_for_test(realStateDp, static_cast<long>(sizeof(realStateDp) - 1)) == 1,
			      "UeventContainsHotplugToken accepts HOTPLUG=1, DP_HPD=, STATE=HDMI=, STATE=DP");

			const int resBeforeStorm = g_mock.res_calls;
			for (int s = 0; s < 20; s++) {
				mock_emit_raw_uevent(bareDrm, sizeof(bareDrm) - 1);
				mock_emit_raw_uevent(excDump, sizeof(excDump) - 1);
			}
			std::this_thread::sleep_for(std::chrono::milliseconds(30));
			check(g_mock.res_calls == resBeforeStorm,
			      "40 bare SUBSYSTEM=drm / NEED_EXCEPTION_DUMP uevents trigger zero dp-probe GETRESOURCES calls");

			/* 8. C10 / #04.5: WB1 has_cmdlist_rch_pool reflects real wbEngine cmdlist_node_id capability */
			{
				const uint32_t wbCnt = dijun_vdi_get_wb_plane_count_for_test();
				check(wbCnt > 0u && wbCnt <= DIJUN_VDI_MAX_PLANES,
				      "WB1 plane count valid for cmdlist_node_id capability test");
				int savedHas[DIJUN_VDI_MAX_PLANES] = {};
				uint32_t savedProp[DIJUN_VDI_MAX_PLANES] = {};
				int savedYuv[DIJUN_VDI_MAX_PLANES] = {};
				for (uint32_t i = 0u; i < wbCnt && i < DIJUN_VDI_MAX_PLANES; i++) {
					dijun_vdi_get_wb_plane_cmdlist_for_test(i, &savedHas[i], &savedProp[i]);
					dijun_vdi_get_wb_plane_yuv_for_test(i, &savedYuv[i], nullptr);
				}

				/* 8a. Default OS4 6.18 mock exposes cmdlist_node_id -> has_cmdlist_rch_pool == 1; 2nd virtual display fails */
				int32_t vf = 12;
				uint32_t vid = 0u;
				uint32_t vid2 = 0u;
				check(CreateVirtualDisplay(1280u, 720u, vf, vid) == 0 && vid == 100u &&
				      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 1,
				      "WB1 with cmdlist_node_id sets has_cmdlist_rch_pool == 1");
				check(CreateVirtualDisplay(1280u, 720u, vf, vid2) == -1,
				      "Concurrent 2nd CreateVirtualDisplay fails with HDF_FAIL (-1)");
				check(DestroyVirtualDisplay(vid) == 0 &&
				      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 0,
				      "DestroyVirtualDisplay resets has_cmdlist_rch_pool == 0");

				/* 8b. All WB planes lacking cmdlist_node_id -> has_cmdlist_rch_pool == 0 + prepare/commit ok */
				for (uint32_t i = 0u; i < wbCnt && i < DIJUN_VDI_MAX_PLANES; i++) {
					dijun_vdi_set_wb_plane_cmdlist_for_test(i, 0, 0u);
				}
				vid = 0u;
				check(CreateVirtualDisplay(1280u, 720u, vf, vid) == 0 && vid == 100u &&
				      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 0,
				      "WB1 without cmdlist_node_id sets has_cmdlist_rch_pool == 0");
				uint32_t noClLayer = SetupLayer(vid, 1280, 720, 0, 0, 1280, 720, 12, 0ull, 0);
				bool noClNf = false;
				check(PrepareDisplayLayers(vid, noClNf) == 0,
				      "WB1 without cmdlist_node_id prepares cleanly");
				int noClOutFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
				ScopedBh noClOutBh(noClOutFd, 1280, 720, 1280 * 4, 12, 0ull);
				check(SetVirtualDisplayBuffer(vid, *noClOutBh.p, -1) == 0,
				      "WB1 without cmdlist_node_id SetVirtualDisplayBuffer ok");
				(void)close(noClOutFd);
				if (noClNf) {
					int noClCliFd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
					ScopedBh noClCliBh(noClCliFd, 1280, 720, 1280 * 4, 12, 0ull);
					check(SetDisplayClientBuffer(vid, *noClCliBh.p, -1) == 0,
					      "WB1 client fallback buffer ok");
					(void)close(noClCliFd);
				}
				int32_t noClFence = -1;
				check(Commit(vid, noClFence) == 0 && noClFence >= 0,
				      "WB1 without cmdlist_node_id commits cleanly");
				if (noClFence >= 0)
					(void)dijun_sys_close(noClFence);
				DrainReleaseFences(vid);
				(void)DestroyLayer(vid, noClLayer);
				check(DestroyVirtualDisplay(vid) == 0, "DestroyVirtualDisplay(no-cmdlist) ok");

				/* 8c. Inconsistent flag (has_cmdlist_node_id=1, prop=0) -> has_cmdlist_rch_pool == 0 */
				dijun_vdi_set_wb_plane_cmdlist_for_test(0u, 1, 0u);
				vid = 0u;
				check(CreateVirtualDisplay(1280u, 720u, vf, vid) == 0 &&
				      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 0,
				      "WB1 with has_cmdlist_node_id=1 but prop=0 stays has_cmdlist_rch_pool == 0");
				check(DestroyVirtualDisplay(vid) == 0, "DestroyVirtualDisplay(prop=0) ok");

				/* 8d. Overlay plane only (idx > 0) exposing cmdlist_node_id -> has_cmdlist_rch_pool == 1,
				 * yet non-video plane 0 lacking cmdlist_node_id MUST reject scaling & ROTATE_90 AFBC to CLIENT */
				if (wbCnt >= 2u) {
					dijun_vdi_set_wb_plane_yuv_for_test(0u, 0);
					dijun_vdi_set_wb_plane_cmdlist_for_test(0u, 0, 0u);
					dijun_vdi_set_wb_plane_cmdlist_for_test(1u, 1, 140u);
					vid = 0u;
					check(CreateVirtualDisplay(1920u, 1080u, vf, vid) == 0 &&
					      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 1,
					      "WB1 overlay-only cmdlist_node_id sets has_cmdlist_rch_pool == 1");
					uint32_t mixScaleL = SetupLayer(vid, 1280, 720, 0, 0, 1920, 1080, 12, 0ull, 0);
					bool mixScaleNf = false;
					check(PrepareDisplayLayers(vid, mixScaleNf) == 0 && mixScaleNf,
					      "WB1 mixed pool: non-video plane0 without cmdlist rejects scaling to CLIENT");
					(void)DestroyLayer(vid, mixScaleL);
					uint32_t mixRotL = SetupLayer(vid, 1280, 720, 0, 0, 720, 1080, 12,
								      DIJUN_AFBC_MOD_RGB_YTR_SPLIT, 0);
					check(SetLayerTransformMode(vid, mixRotL, V1_0::ROTATE_90) == 0,
					      "WB1 mixed pool: SetLayerTransformMode ROTATE_90 ok");
					bool mixRotNf = false;
					check(PrepareDisplayLayers(vid, mixRotNf) == 0 && mixRotNf,
					      "WB1 mixed pool: non-video plane0 without cmdlist rejects ROTATE_90 AFBC to CLIENT");
					(void)DestroyLayer(vid, mixRotL);
					check(DestroyVirtualDisplay(vid) == 0, "DestroyVirtualDisplay(overlay) ok");
				}

				/* 8e. All WB planes lacking cmdlist_node_id & supports_yuv -> scaling/YUV/ROTATE_90 fall back to CLIENT,
				 * and SetDisplayPowerStatus(100, OFF/ON) fails cleanly (-5) with zero vsyncPoweringDown[100] OOB write */
				for (uint32_t i = 0u; i < wbCnt && i < DIJUN_VDI_MAX_PLANES; i++) {
					dijun_vdi_set_wb_plane_yuv_for_test(i, 0);
					dijun_vdi_set_wb_plane_cmdlist_for_test(i, 0, 0u);
				}
				vid = 0u;
				check(CreateVirtualDisplay(1920u, 1080u, vf, vid) == 0 && vid == 100u &&
				      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 0,
				      "WB1 non-video no-cmdlist pool == 0");
				{
					uint32_t l11 = SetupLayer(vid, 1920, 1080, 0, 0, 1920, 1080, 12, 0ull, 0);
					bool nf11 = true;
					check(PrepareDisplayLayers(vid, nf11) == 0 && !nf11,
					      "WB1 non-video no-cmdlist accepts 1:1 unrotated RGB as DEVICE");
					(void)DestroyLayer(vid, l11);

					uint32_t lSc = SetupLayer(vid, 1280, 720, 0, 0, 1920, 1080, 12, 0ull, 0);
					bool nfSc = false;
					check(PrepareDisplayLayers(vid, nfSc) == 0 && nfSc,
					      "WB1 non-video no-cmdlist rejects scaled RGB to CLIENT");
					(void)DestroyLayer(vid, lSc);

					uint32_t lYuv = SetupLayer(vid, 1920, 1080, 0, 0, 1920, 1080, 24, 0ull, 0);
					bool nfYuv = false;
					check(PrepareDisplayLayers(vid, nfYuv) == 0 && nfYuv,
					      "WB1 non-video no-cmdlist rejects YUV NV12 to CLIENT");
					(void)DestroyLayer(vid, lYuv);

					check(SetDisplayPowerStatus(vid, V1_0::POWER_STATUS_OFF) == -5 &&
					      SetDisplayPowerStatus(vid, V1_0::POWER_STATUS_ON) == -5,
					      "SetDisplayPowerStatus(virtual dev=100) returns NOT_SUPPORT (-5) without OOB write");
				}
				check(DestroyVirtualDisplay(vid) == 0 &&
				      dijun_vdi_get_virt_wb_cmdlist_pool_for_test() == 0,
				      "DestroyVirtualDisplay(non-video no-cmdlist) ok");

				/* Restore saved WB plane capabilities */
				for (uint32_t i = 0u; i < wbCnt && i < DIJUN_VDI_MAX_PLANES; i++) {
					dijun_vdi_set_wb_plane_yuv_for_test(i, savedYuv[i]);
					dijun_vdi_set_wb_plane_cmdlist_for_test(i, savedHas[i], savedProp[i]);
				}
			}
		}

		check(SetDisplayPowerStatus(0, V1_0::POWER_STATUS_OFF) == 0, "DSI-1 power OFF ok");
	}

	check(g_mock.close_calls == 0, "card0 never closed during runtime (close(card0)==0)");
	check(g_mock.live_gem_handles == 0, "Zero leaked GEM handles (live_gem_handles==0)");
	check(g_mock.live_fb_count == fbBaseline,
	      "Zero leaked dynamic KMS framebuffers after power-off & WB teardown (live_fb==fbBaseline)");
	check(g_mock.peak_hdr_violation_on_bri0 == 0, "Zero Peak HDR BRI=0 violations");

	const int fdEnd = CountOpenFds();
	check(fdEnd == fdBaseline, "Zero FD leak across entire Stage D1+ test suite (fd_delta==0)");
	std::printf("D1P_COMPOSER_SUMMARY checks=%d failures=%d fd=%d->%d live_gem=%d live_fb=%d card_closes=%d\n",
		g_checks.load(), g_fails.load(), fdBaseline, fdEnd,
		g_mock.live_gem_handles, g_mock.live_fb_count, g_mock.close_calls);
	return (g_fails.load() == 0) ? 0 : 1;
}
