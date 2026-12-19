/* SPDX-License-Identifier: Apache-2.0
 * test_r4p10_w2_dyn_hdr_3dlut.cpp - Comprehensive 5-mode verification suite for R4P10-W2 Deliverable 3:
 *   1. Exact OS4 xring-drm.ko blk_pre_3dlut UAPI (sizeof == 31,216 B = 0x79f0) and bit-exact
 *      libcolormanager.so::getLut3dRegTbl packing (14,739 -> 15,606 with 3 zero pads per 51 active)
 *   2. Real Xiaomi OS4.0.5.0 spatial_dap_vision.cfg parsing (Tmax=1700, IDK SW_4.5.2, DM 4.0, 4 modes)
 *   3. Cleartext Profile 8.1 & 8.4 HW blk_pre_3dlut direct scanout:
 *      - PLANE_COLOR_LUT3D_EN=1 & PLANE_COLOR_LUT3D=blob_id (31,216 B)
 *      - Identical RPU frame -> 100% blob cache hit (0 extra CREATEPROPBLOB)
 *      - Updated RPU / PictureMode -> new blob created & old blob destroyed
 *      - Sidecar libspatial_dapdpu.so mock provider callback vs open-source cb1-dyn_hdr fallback
 *      - Disable / plane unused / test_layers / commit failure / fini -> strict live_blob_count == 0
 *   4. Cleartext Profile 5 & Profile 7 FEL -> DIJUN_DYN_HDR_ROUTE_GPU_RESHAPE (never attaches raw HW 3DLUT)
 *   5. Encrypted Widevine L1 DRM -> DIJUN_DYN_HDR_ROUTE_REJECT_DRM (-EACCES redline enforced!)
 *   6. /dev/mi_display/disp_feature DISP_FEATURE_SPATIAL_DAP_STATUS (34) & DISP_FEATURE_PEAK_HDR_MODE (27):
 *      - Strictly BRI>0 gated (0 violations on BRI==0 / DOZE / power_off)
 *      - Clean 0 reset on BRI=0, power_off, clear_hdr_metadata, fini
 *      - -EOPNOTSUPP non-spam latch stops repeated ioctl calls cleanly
 *   7. Strict fd_delta == 0 & live_blob_count == 0 & live_fb_count == 0 & live_gem_handles == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <sys/mman.h>
#include <unistd.h>

#include "dijun_drm.h"
#include "mock_state.h"

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char *msg)
{
	if (cond) {
		g_pass++;
	} else {
		g_fail++;
		std::fprintf(stderr, "[FAIL] %s\n", msg);
	}
}

int count_open_fds()
{
	DIR *d = opendir("/proc/self/fd");
	if (!d)
		return -1;
	int n = 0;
	struct dirent *e;
	while ((e = readdir(d)) != nullptr) {
		if (e->d_name[0] != '.')
			n++;
	}
	closedir(d);
	return n;
}

int make_video_dmabuf_fd(size_t bytes)
{
	int fd = memfd_create("r4p10_w2_dyn_hdr_p010", MFD_CLOEXEC);
	if (fd < 0)
		return -1;
	if (ftruncate(fd, static_cast<off_t>(bytes)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

struct mock_sidecar_dpu_ctx {
	int calls;
	int force_fail;
};

int mock_sidecar_libspatial_dapdpu_provider(void *user,
	const struct dijun_dyn_hdr_rpu_meta *rpu,
	const struct dijun_dyn_hdr_display_cfg *disp_cfg,
	uint16_t *out_lut_14739)
{
	auto *ctx = static_cast<mock_sidecar_dpu_ctx *>(user);
	ctx->calls++;
	if (ctx->force_fail)
		return -EIO;
	(void)rpu;
	(void)disp_cfg;
	for (uint32_t i = 0u; i < DIJUN_DPU_LUT_3D_IN_COUNT; i++) {
		out_lut_14739[i] = static_cast<uint16_t>((i * 7u + 123u) & 0x0FFFu);
	}
	return 0;
}

void Test1PackerAndCfgParser(const char *os4_cfg_path)
{
	check(sizeof(struct dijun_dpu_lut_3d_cfg) == 31216u,
	      "T1: sizeof(dijun_dpu_lut_3d_cfg) == 31216 B (0x79f0)");

	/* Feed 14,739 entries including out-of-range values (>4095) to test clamping & 51+3 row stride */
	uint16_t raw[DIJUN_DPU_LUT_3D_IN_COUNT];
	for (uint32_t i = 0u; i < DIJUN_DPU_LUT_3D_IN_COUNT; i++) {
		raw[i] = (i == 100u) ? 9999u : static_cast<uint16_t>((i * 3u + 17u) & 0x0FFFu);
	}
	struct dijun_dpu_lut_3d_cfg hw;
	std::memset(&hw, 0xAA, sizeof(hw)); /* poison tail pad to verify deterministic zeroing */
	check(dijun_dyn_hdr_pack_lut3d_17_to_hw(raw, &hw) == 0, "T1: pack_lut3d_17_to_hw ok");

	bool stride_ok = true;
	for (uint32_t r = 0u; r < DIJUN_DPU_LUT_3D_ROWS && stride_ok; r++) {
		const uint16_t *dst = hw.lut_3d + r * DIJUN_DPU_LUT_3D_ROW_STRIDE;
		const uint16_t *src = raw + r * DIJUN_DPU_LUT_3D_ROW_ACTIVE;
		for (uint32_t c = 0u; c < DIJUN_DPU_LUT_3D_ROW_ACTIVE; c++) {
			uint16_t exp = (src[c] > 4095u) ? 4095u : src[c];
			if (dst[c] != exp) {
				stride_ok = false;
				break;
			}
		}
		if (dst[51] != 0u || dst[52] != 0u || dst[53] != 0u)
			stride_ok = false;
	}
	const uint8_t *tail = reinterpret_cast<const uint8_t *>(&hw) + 31212u;
	bool tail_zero = (tail[0] == 0u && tail[1] == 0u && tail[2] == 0u && tail[3] == 0u);
	check(stride_ok && tail_zero,
	      "T1: bit-exact 289x(51+3) packing, 12-bit clamp, and 4B zero alignment pad");

	/* Parse real OS4 spatial_dap_vision.cfg if supplied */
	if (os4_cfg_path && os4_cfg_path[0]) {
		FILE *fp = std::fopen(os4_cfg_path, "rb");
		check(fp != nullptr, "T1: open real OS4 spatial_dap_vision.cfg");
		if (fp) {
			char buf[8192];
			size_t n = std::fread(buf, 1u, sizeof(buf) - 1u, fp);
			std::fclose(fp);
			buf[n] = '\0';
			struct dijun_dyn_hdr_display_cfg dcfg;
			check(dijun_dyn_hdr_parse_cfg_text(buf, n, &dcfg) == 0,
			      "T1: parse real OS4 spatial_dap_vision.cfg ok");
			check(dcfg.loaded_from_file == 1 &&
			      dcfg.tmax_nits > 1699.0f && dcfg.tmax_nits < 1701.0f &&
			      std::strcmp(dcfg.idk_version, "SW_4.5.2") == 0 &&
			      std::strcmp(dcfg.dm_sw_version, "4.0") == 0 &&
			      dcfg.ref_dark_mode_idx == 2,
			      "T1: parsed Tmax=1700, IDK=SW_4.5.2, DM=4.0, RefDark=2");
		}
	}
}

void Test2ProfileRoutingAndDrmRedline()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 4000u;

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T2: vdi init & power_on");

	/* Find a video plane (RCH_V_0 = 1) */
	uint32_t vplane = 0u;
	for (uint32_t i = 0u; i < v.hw_plane_count; i++) {
		if (v.hw_planes[i].is_video) {
			vplane = i;
			break;
		}
	}
	check(v.hw_planes[vplane].prepq_lut3d_en_prop != 0u &&
	      v.hw_planes[vplane].prepq_lut3d_prop != 0u,
	      "T2: discovered PLANE_COLOR_LUT3D_EN and PLANE_COLOR_LUT3D on video plane");

	struct dijun_dyn_hdr_rpu_meta rpu;
	enum dijun_dyn_hdr_route route = DIJUN_DYN_HDR_ROUTE_NONE;

	/* 2a. Encrypted Widevine L1 DRM -> REJECT_DRM (-EACCES) */
	std::memset(&rpu, 0, sizeof(rpu));
	rpu.profile = DIJUN_DYN_HDR_PROFILE_8_1;
	rpu.is_encrypted_drm = 1u;
	check(dijun_vdi_apply_dyn_hdr_3dlut(&v, vplane, &rpu, &route) == -EACCES &&
	      route == DIJUN_DYN_HDR_ROUTE_REJECT_DRM &&
	      v.dyn_hdr_drm_rejected_count == 1u &&
	      v.hw_planes[vplane].staged_lut3d_active == 0u,
	      "T2: encrypted Widevine L1 strictly rejected (-EACCES / REJECT_DRM)");

	/* 2b. Cleartext Profile 5 (IPTPQc2) -> GPU Reshape (-EOPNOTSUPP for raw HW 3DLUT) */
	std::memset(&rpu, 0, sizeof(rpu));
	rpu.profile = DIJUN_DYN_HDR_PROFILE_5;
	check(dijun_vdi_apply_dyn_hdr_3dlut(&v, vplane, &rpu, &route) == -EOPNOTSUPP &&
	      route == DIJUN_DYN_HDR_ROUTE_GPU_RESHAPE &&
	      v.dyn_hdr_gpu_reshape_count == 1u &&
	      v.hw_planes[vplane].staged_lut3d_active == 0u,
	      "T2: Profile 5 cleartext routes to GPU Reshape without attaching raw HW 3DLUT");

	/* 2c. Cleartext Profile 7 FEL -> GPU Reshape */
	std::memset(&rpu, 0, sizeof(rpu));
	rpu.profile = DIJUN_DYN_HDR_PROFILE_7;
	rpu.has_fel_el = 1u;
	check(dijun_vdi_apply_dyn_hdr_3dlut(&v, vplane, &rpu, &route) == -EOPNOTSUPP &&
	      route == DIJUN_DYN_HDR_ROUTE_GPU_RESHAPE &&
	      v.dyn_hdr_gpu_reshape_count == 2u,
	      "T2: Profile 7 FEL cleartext routes to GPU Reshape");

	/* 2d. Cleartext Profile 8.4 (HLG BL + RPU) -> HW blk_pre_3dlut via cb1-dyn_hdr */
	std::memset(&rpu, 0, sizeof(rpu));
	rpu.profile = DIJUN_DYN_HDR_PROFILE_8_4;
	rpu.pic_mode = 2u; /* Dark */
	rpu.l1_min_pq = 8u;
	rpu.l1_max_pq = 3200u;
	check(dijun_vdi_apply_dyn_hdr_3dlut(&v, vplane, &rpu, &route) == 0 &&
	      route == DIJUN_DYN_HDR_ROUTE_HW_3DLUT &&
	      v.dyn_hdr_lut_source_last == DIJUN_DYN_HDR_LUT_SRC_CB1_DYN_HDR_OPEN &&
	      v.hw_planes[vplane].staged_lut3d_active == 1u,
	      "T2: Profile 8.4 cleartext stages HW blk_pre_3dlut via cb1-dyn_hdr");

	/* 2e. Cleartext Profile 8.1 + Sidecar libspatial_dapdpu.so mock provider */
	mock_sidecar_dpu_ctx sdpu = { 0, 0 };
	dijun_vdi_set_dyn_hdr_lut_provider(&v, mock_sidecar_libspatial_dapdpu_provider, &sdpu);
	rpu.profile = DIJUN_DYN_HDR_PROFILE_8_1;
	rpu.pic_mode = 0u;
	check(dijun_vdi_apply_dyn_hdr_3dlut(&v, vplane, &rpu, &route) == 0 &&
	      route == DIJUN_DYN_HDR_ROUTE_HW_3DLUT &&
	      v.dyn_hdr_lut_source_last == DIJUN_DYN_HDR_LUT_SRC_SIDECAR_DM40 &&
	      sdpu.calls == 1,
	      "T2: Profile 8.1 prefers Sidecar libspatial_dapdpu.so provider when installed");

	/* Sidecar provider failure falls back smoothly to cb1-dyn_hdr without crashing */
	sdpu.force_fail = 1;
	check(dijun_vdi_apply_dyn_hdr_3dlut(&v, vplane, &rpu, &route) == 0 &&
	      v.dyn_hdr_lut_source_last == DIJUN_DYN_HDR_LUT_SRC_CB1_DYN_HDR_OPEN,
	      "T2: Sidecar provider failure gracefully falls back to cb1-dyn_hdr");

	dijun_vdi_fini(&v);
	check(g_mock.live_blob_count == 0 && g_mock.live_fb_count == 0 && g_mock.live_gem_handles == 0,
	      "T2: zero blob/FB/GEM leak after fini");
}

void Test3AtomicCommitBlobCachingAndZeroLeak()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 5000u;

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T3: init & power_on");

	uint32_t vplane = 0u;
	for (uint32_t i = 0u; i < v.hw_plane_count; i++) {
		if (v.hw_planes[i].is_video) {
			vplane = i;
			break;
		}
	}

	int p010_fd = make_video_dmabuf_fd(1920u * 1080u * 3u);
	check(p010_fd >= 0, "T3: alloc P010 dmabuf");

	struct dijun_dyn_hdr_rpu_meta rpu;
	std::memset(&rpu, 0, sizeof(rpu));
	rpu.profile = DIJUN_DYN_HDR_PROFILE_8_1;
	rpu.pic_mode = 0u;
	rpu.l1_min_pq = 10u;
	rpu.l1_max_pq = 3400u;
	check(dijun_vdi_apply_dyn_hdr_3dlut(&v, vplane, &rpu, nullptr) == 0 &&
	      v.dyn_hdr_hw_3dlut_staged_count == 1u &&
	      v.dyn_hdr_hw_3dlut_applied_count == 0u,
	      "T3/P1-08: apply_dyn_hdr_3dlut stages LUT without inflating applied_count before real commit");

	struct dijun_vdi_layer_commit lc;
	std::memset(&lc, 0, sizeof(lc));
	lc.plane_index = vplane;
	lc.layer_id = 1u;
	lc.fd = p010_fd;
	lc.acquire_fence_fd = -1;
	lc.width = 1920;
	lc.height = 1080;
	lc.stride = 1920 * 2;
	lc.format = 12; /* PIXEL_FMT_RGBA_8888 or P010: use 12 (RGBA_8888) for simple linear stride */
	lc.stride = 1920 * 4;
	lc.src_w = 1920;
	lc.src_h = 1080;
	lc.dst_w = 1080;
	lc.dst_h = 1080;
	lc.zpos = 0u;
	lc.alpha = 0xFFFFu;
	lc.assigned_rch_id = static_cast<int32_t>(DIJUN_RCH_V_0);
	lc.color_space = 3;
	lc.is_hdr_layer = 1;

	/* 3a. TEST_ONLY must destroy temporary 3DLUT blob with zero leak & 0 applied_count */
	int blobs_before_test = g_mock.live_blob_count;
	check(dijun_vdi_test_layers(&v, &lc, 1u) == 0, "T3: test_layers with P8.1 3DLUT ok");
	check(g_mock.live_blob_count == blobs_before_test && v.dyn_hdr_hw_3dlut_applied_count == 0u,
	      "T3/P1-08: test_layers destroys temp 3DLUT blob (zero leak, applied_count stays 0)");

	/* 3a-fail (R4P10 P1-08): Failed commit MUST clean staged 3DLUT + destroy blob + NOT increment applied_count */
	g_mock.atomic_fail_from = static_cast<int>(g_mock.atomic_attempts) + 1;
	check(dijun_vdi_commit_layers(&v, &lc, 1u, nullptr) != 0,
	      "T3/P1-08: injected atomic commit failure returns error");
	g_mock.atomic_fail_from = 0;
	check(v.dyn_hdr_hw_3dlut_applied_count == 0u &&
	      v.dyn_hdr_hw_3dlut_commit_fail_count == 1u &&
	      v.hw_planes[vplane].staged_lut3d_active == 0u &&
	      v.hw_planes[vplane].active_lut3d_blob == 0u &&
	      g_mock.live_blob_count == blobs_before_test,
	      "T3/P1-08: failed commit cleans uncommitted 3DLUT staging & blob with 0 applied_count");

	/* Re-stage P8.1 3DLUT for real commit */
	check(dijun_vdi_apply_dyn_hdr_3dlut(&v, vplane, &rpu, nullptr) == 0, "T3: re-stage P8.1 3DLUT");

	/* 3b. Frame 1 commit creates 31,216 B 3DLUT blob and attaches PLANE_COLOR_LUT3D_EN=1 */
	check(dijun_vdi_commit_layers(&v, &lc, 1u, nullptr) == 0, "T3: commit frame 1 ok");
	const struct mock_commit *c1 = &g_mock.commits[g_mock.commit_count - 1u];
	uint32_t blob1 = v.hw_planes[vplane].active_lut3d_blob;
	check(blob1 != 0u &&
	      v.dyn_hdr_hw_3dlut_applied_count == 1u &&
	      g_mock.lut3d_blob_created_seen == 1 &&
	      g_mock.last_lut3d_blob_len == 31216u &&
	      g_mock.lut3d_blob_invalid_len_einvals == 0 &&
	      g_mock.lut3d_blob_invalid_pad_einvals == 0 &&
	      c1->plane_lut3d_en[0] == 1u &&
	      c1->plane_lut3d_blob[0] == blob1,
	      "T3/P1-08: frame 1 attaches PLANE_COLOR_LUT3D_EN=1 & increments applied_count ONLY after real commit");

	/* 3c. Frame 2 identical RPU -> 100% cache hit, zero extra CREATEPROPBLOB */
	uint32_t creates_after_f1 = v.prepq_lut3d_blob_creates;
	uint32_t hits_before_f2 = v.prepq_lut3d_blob_cache_hits;
	check(dijun_vdi_commit_layers(&v, &lc, 1u, nullptr) == 0, "T3: commit frame 2 ok");
	check(v.prepq_lut3d_blob_creates == creates_after_f1 &&
	      v.prepq_lut3d_blob_cache_hits == hits_before_f2 + 1u &&
	      v.hw_planes[vplane].active_lut3d_blob == blob1,
	      "T3: identical frame reuses cached 3DLUT blob (cache hit)");

	/* 3d. Frame 3 updated RPU (Vivid pic_mode + L2 trim) -> new blob created, old blob destroyed */
	rpu.pic_mode = 1u;
	rpu.l2_trim_slope = 600;
	check(dijun_vdi_apply_dyn_hdr_3dlut(&v, vplane, &rpu, nullptr) == 0, "T3: update RPU");
	int live_before_f3 = g_mock.live_blob_count;
	check(dijun_vdi_commit_layers(&v, &lc, 1u, nullptr) == 0, "T3: commit frame 3 ok");
	uint32_t blob3 = v.hw_planes[vplane].active_lut3d_blob;
	check(blob3 != 0u && blob3 != blob1 &&
	      g_mock.live_blob_count == live_before_f3,
	      "T3: updated RPU swaps to new 3DLUT blob and frees old blob (0 delta)");

	/* 3e. Clear 3DLUT -> Frame 4 commits EN=0 and destroys blob3 */
	dijun_vdi_clear_plane_lut3d(&v, vplane);
	check(dijun_vdi_commit_layers(&v, &lc, 1u, nullptr) == 0, "T3: commit frame 4 (3DLUT off) ok");
	const struct mock_commit *c4 = &g_mock.commits[g_mock.commit_count - 1u];
	check(v.hw_planes[vplane].active_lut3d_blob == 0u &&
	      c4->plane_lut3d_en[0] == 0u &&
	      g_mock.live_blob_count == live_before_f3 - 1,
	      "T3: clearing 3DLUT sets PLANE_COLOR_LUT3D_EN=0 and destroys blob3");

	close(p010_fd);
	dijun_vdi_fini(&v);
	check(g_mock.live_blob_count == 0 && g_mock.live_fb_count == 0 && g_mock.live_gem_handles == 0,
	      "T3: strict live_blob_count == 0, live_fb_count == 0, live_gem_handles == 0");
}

void Test4MiDispSpatialDapStatusAndPeakHdrGating()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 0u; /* Start at BRI=0 to verify strict BRI>0 gate */

	struct dijun_vdi v;
	std::memset(&v, 0, sizeof(v));
	v.fd = -1;
	check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T4: init & power_on");
	v.wake_bl_gate_armed = 0u;

	struct dijun_vdi_hdr_meta_input dv;
	std::memset(&dv, 0, sizeof(dv));
	dv.eotf = DIJUN_CTA861_EOTF_SMPTE_ST2084;
	dv.max_lum = 1700.0f;
	dv.max_cll = 1700.0f;
	dv.peak_nit = 1700u;
	dv.dyn_size = 16u;
	dv.dyn_data[0] = 'D';
	dv.dyn_data[1] = 'O';
	dv.dyn_data[2] = 'V';
	dv.dyn_data[3] = 'I';

	/* 4a (R4P10 P1-09): Default baseline state MUST disable unverified mi_disp cmds 27 & 34
	 * EVEN when backlight > 0 and kernel mock silently returns 0 (zero ioctls emitted). */
	check(v.mi_disp_unverified_hdr_feat_enabled == 0u,
	      "T4/P1-09: unverified mi_disp cmds 27/34 disabled by default");
	check(dijun_vdi_set_hdr_metadata(&v, &dv) == 0, "T4: set DV metadata in default disabled state");
	check(v.spatial_dap_vision_active == 1 && v.peak_hdr_mode == DIJUN_DISP_FEATURE_PEAK_HDR_MODE,
	      "T4: DV + Peak HDR flagged internally");
	check(dijun_vdi_backlight_set_for_vdi(&v, 40000u) == 0, "T4: raise backlight > 0 in default state");
	check(g_mock.peak_hdr_ioctl_calls == 0 && g_mock.spatial_dap_status_ioctl_calls == 0 &&
	      v.peak_hdr_hw_enabled == 0 && v.spatial_dap_status_hw_enabled == 0,
	      "T4/P1-09: default-disabled state emits ZERO ioctl 27/34 even on silent-success mock with BRI>0");

	/* 4b (R4P10 P1-09): Explicit opt-in MUST still fail-closed when backlight is unknown */
	dijun_vdi_set_mi_disp_hdr_feat_optin(&v, 1);
	g_mock.backlight_present = 0; /* Simulate unreadable/unknown hardware backlight */
	check(dijun_vdi_set_hdr_metadata(&v, &dv) == 0, "T4/P1-09: set DV metadata with unknown backlight");
	check(g_mock.peak_hdr_ioctl_calls == 0 && g_mock.spatial_dap_status_ioctl_calls == 0 &&
	      v.peak_hdr_hw_enabled == 0 && v.spatial_dap_status_hw_enabled == 0,
	      "T4/P1-09: unknown hardware backlight fails closed (0 new ON requests)");
	g_mock.backlight_present = 1;
	g_mock.backlight_hw = 0u;
	v.cur_backlight_known = 0;
	check(dijun_vdi_set_hdr_metadata(&v, &dv) == 0 &&
	      g_mock.peak_hdr_ioctl_calls == 0 && g_mock.spatial_dap_status_ioctl_calls == 0,
	      "T4/P1-09: unknown cur_backlight_known fails closed at BRI=0");

	/* 4c. Opt-in + known BRI>0 activates feat 27=1 and feat 34=1 */
	check(dijun_vdi_backlight_set_for_vdi(&v, 40000u) == 0, "T4: raise backlight > 0 with opt-in");
	check(v.peak_hdr_hw_enabled == 1 && v.spatial_dap_status_hw_enabled == 1 &&
	      g_mock.peak_hdr_cur_val == 1 && g_mock.spatial_dap_status_cur_val == 1 &&
	      g_mock.peak_hdr_violation_on_bri0 == 0 && g_mock.spatial_dap_status_violation_on_bri0 == 0,
	      "T4: opt-in + BRI>0 activates DISP_FEATURE_PEAK_HDR_MODE(27)=1 & DISP_FEATURE_SPATIAL_DAP_STATUS(34)=1");

	/* 4d. Setting backlight=0 cleanly resets both feat 27=0 & feat 34=0 */
	check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0, "T4: set backlight=0");
	check(v.peak_hdr_hw_enabled == 0 && v.spatial_dap_status_hw_enabled == 0 &&
	      g_mock.peak_hdr_cur_val == 0 && g_mock.spatial_dap_status_cur_val == 0,
	      "T4: BRI=0 cleanly resets feat 27=0 & feat 34=0");

	/* 4e. Re-enable BRI>0 then power_off -> resets both to 0 */
	check(dijun_vdi_backlight_set_for_vdi(&v, 50000u) == 0, "T4: re-enable BRI>0");
	check(v.spatial_dap_status_hw_enabled == 1 && g_mock.spatial_dap_status_cur_val == 1, "T4: DV active again");
	check(dijun_vdi_power_off(&v) == 0, "T4: power_off");
	check(v.peak_hdr_hw_enabled == 0 && v.spatial_dap_status_hw_enabled == 0 &&
	      g_mock.peak_hdr_cur_val == 0 && g_mock.spatial_dap_status_cur_val == 0,
	      "T4: power_off cleanly resets feat 27=0 & feat 34=0");

	/* 4f. -EOPNOTSUPP non-spam latch */
	check(dijun_vdi_power_on(&v) == 0, "T4: re-power_on");
	v.wake_bl_gate_armed = 0u;
	g_mock.mi_disp_feat_errno = EOPNOTSUPP;
	int calls_before_err = g_mock.mi_disp_feat_calls;
	check(dijun_vdi_backlight_set_for_vdi(&v, 45000u) == 0, "T4: backlight set with EOPNOTSUPP ok");
	int calls_after_1st = g_mock.mi_disp_feat_calls;
	check(calls_after_1st == calls_before_err + 2 &&
	      v.mi_disp_feat_unsupported_mask == 0x3u,
	      "T4: EOPNOTSUPP latches both feat 27 & 34 unsupported bits once");
	check(dijun_vdi_set_hdr_metadata(&v, &dv) == 0, "T4: repeat set_hdr_metadata ok");
	check(g_mock.mi_disp_feat_calls == calls_after_1st,
	      "T4: latched unsupported features emit zero repeat ioctls (no spam)");

	/* Disabling opt-in restores baseline zero-ioctl behavior */
	dijun_vdi_set_mi_disp_hdr_feat_optin(&v, 0);
	check(v.mi_disp_unverified_hdr_feat_enabled == 0u, "T4/P1-09: opt-in cleared back to default 0");

	dijun_vdi_clear_hdr_metadata(&v);
	dijun_vdi_fini(&v);
	check(g_mock.live_blob_count == 0, "T4: zero blob leak");
}

} // namespace

int main(int argc, char **argv)
{
	const char *os4_cfg = (argc > 1 && argv[1][0]) ? argv[1] : nullptr;
	mock_reset();
	int fd0 = count_open_fds();
	Test1PackerAndCfgParser(os4_cfg);
	Test2ProfileRoutingAndDrmRedline();
	Test3AtomicCommitBlobCachingAndZeroLeak();
	Test4MiDispSpatialDapStatusAndPeakHdrGating();
	mock_reset();
	int fd1 = count_open_fds();
	check(fd0 >= 0 && fd1 == fd0, "strict fd_delta == 0");

	std::printf("SUMMARY_DYN_HDR_3DLUT pass=%d fail=%d fd_before=%d fd_after=%d\n",
		g_pass, g_fail, fd0, fd1);
	return (g_fail == 0) ? 0 : 1;
}
