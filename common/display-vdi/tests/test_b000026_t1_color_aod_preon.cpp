/* SPDX-License-Identifier: Apache-2.0
 *
 * b000026 Track-1 Comprehensive Anti-Regression Suite (Normal / ASan+UBSan+LSan / TSan):
 *   T1: OS4 Q12 Y2R 8-table exactness + neutral white/black math + NV12+SDR mixed commit
 *       (no Q10 4x video darkening, SDR UI stays on Graphic RCH with zero PrePQ TM dimming)
 *   T2: PrePQ TM 12-bit oetf_max=4095u, OS4 gain_to_full on true PQ HDR, untagged 10-bit
 *       P010 SDR safety (no PQ EOTF crush), Peak HDR without SDRBrightnessRatio keeps
 *       sdr_ui_oetf_max=4095u, explicit SDRBrightnessRatio clamps >= 2048u, 12-bit telemetry
 *   T3: OHOS .130 CM_HDR_Metadata_Type exhaustive classification:
 *       1=HLG, 2=HDR10/PQ, 3=HDR_VIVID, 5=VIVID_SINGLE, 7=ISO_SINGLE;
 *       4=VIVID_DUAL, 6=ISO_DUAL, 60..63=VIDEO_AI_HDR*, 0/-1/99 -> NEVER force PQ ST2084!
 *   T4: AOD neutral gray #FFAFAFAF maintains R:G:B=1:1:1 through staging + rendering,
 *       DOZE/DOZE_SUSPEND unconditionally bypasses BOTH MUL_MATRIX (even zero-offset!)
 *       AND POSTPQ_3DLUT, and ON immediately restores them
 *   T5: AOD minute refresh optimization: fast CRC32 equivalence, tight bbox staging,
 *       non-modeset live DOZE flip (flags==0), skip redundant doze_brightness writes,
 *       host stage+render latency < 100ms
 *   T6: VSync DRM_PRIVATE_EVENT_VSYNC_LEGACY (0xE0000003u) sticky cache eliminates repeated
 *       0xE0000006 EINVAL ioctl spam
 *   T7: PRE_ON -> ON fast path: defers blocking flat_mode sysfs out of PRE_ON, bridges AOD
 *       DBV, preserves status=5/ON contract, restores flat_mode on PRE_ON -> ON promotion
 */
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <limits>
#include <string>
#include <unistd.h>
#include <fcntl.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_aod_ipc.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "../src/aod_bridge/dijun_native_aod_frame.h"

extern "C" {
struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t devId);
int32_t dijun_vdi_get_layer_is_hdr_for_test(uint32_t devId, uint32_t layerId);
int32_t dijun_vdi_get_layer_color_space_for_test(uint32_t devId, uint32_t layerId);
}

using namespace OHOS::HDI::Display::Composer;

namespace {

int g_pass = 0;
int g_fail = 0;

void Check(bool cond, const char *label)
{
	if (cond) {
		g_pass++;
	} else {
		g_fail++;
		std::fprintf(stderr, "[FAIL] %s\n", label);
	}
}

std::vector<int8_t> PackFloat(float f)
{
	std::vector<int8_t> v(sizeof(float));
	std::memcpy(v.data(), &f, sizeof(float));
	return v;
}

std::vector<int8_t> PackI32(int32_t x)
{
	std::vector<int8_t> v(sizeof(int32_t));
	std::memcpy(v.data(), &x, sizeof(int32_t));
	return v;
}

int MakeDummyDmabuf(size_t sz)
{
	char tmpl[256];
	const char *tmp = std::getenv("TMPDIR");
	if (!tmp || tmp[0] != '/')
		tmp = ".";
	std::snprintf(tmpl, sizeof(tmpl), "%s/.t1_comp_buf_XXXXXX", tmp);
	int fd = mkstemp(tmpl);
	if (fd < 0)
		return -1;
	(void)unlink(tmpl);
	if (ftruncate(fd, static_cast<off_t>(sz)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

uint32_t SetupTestLayer(uint32_t devId, int32_t x, int32_t y, int32_t w, int32_t h,
	int32_t fmt, uint32_t zpos, int &outFd)
{
	V1_0::LayerInfo info{};
	info.width = w;
	info.height = h;
	info.type = V1_0::LAYER_TYPE_GRAPHIC;
	info.bpp = (fmt == 24) ? 12 : 32;
	info.pixFormat = static_cast<V1_0::PixelFormat>(fmt);
	uint32_t lid = 0u;
	Check(CreateLayer(devId, info, lid) == 0, "SetupTestLayer CreateLayer");
	V1_0::IRect src{0, 0, w, h};
	V1_0::IRect dst{x, y, w, h};
	Check(SetLayerCrop(devId, lid, src) == 0, "SetupTestLayer Crop");
	Check(SetLayerRegion(devId, lid, dst) == 0, "SetupTestLayer Region");
	Check(SetLayerZorder(devId, lid, zpos) == 0, "SetupTestLayer Zorder");
	Check(SetLayerCompositionType(devId, lid, V1_0::COMPOSITION_DEVICE) == 0, "SetupTestLayer CompType");
	V1_0::LayerAlpha alpha{};
	alpha.enGlobalAlpha = true;
	alpha.gAlpha = 255;
	Check(SetLayerAlpha(devId, lid, alpha) == 0, "SetupTestLayer Alpha");

	size_t stride = (fmt == 24) ? static_cast<size_t>(w) :
		((fmt == 35) ? static_cast<size_t>(w) * 2u : static_cast<size_t>(w) * 4u);
	size_t sz = (fmt == 24 || fmt == 35) ? (stride * static_cast<size_t>(h) * 3u / 2u) :
		(stride * static_cast<size_t>(h));
	if (sz < 4096u)
		sz = 4096u;
	outFd = MakeDummyDmabuf(sz);
	Check(outFd >= 0, "SetupTestLayer MakeDummyDmabuf");

	BufferHandle *bh = static_cast<BufferHandle *>(std::calloc(1u, sizeof(BufferHandle)));
	bh->fd = outFd;
	bh->width = w;
	bh->height = h;
	bh->stride = static_cast<int32_t>(stride);
	bh->format = fmt;
	bh->size = static_cast<int32_t>(sz);
	Check(SetLayerBuffer(devId, lid, *bh, -1) == 0, "SetupTestLayer SetLayerBuffer");
	std::free(bh);
	return lid;
}

uint64_t NowUs()
{
	struct timespec ts{};
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return static_cast<uint64_t>(ts.tv_sec) * 1000000ull +
		static_cast<uint64_t>(ts.tv_nsec) / 1000ull;
}

void TestT1Y2rQ12AndMixedVideoSdr()
{
	/* T1a: Direct verification of all 8 OS4 Q12 Y2R tables */
	int16_t m[12];
	const int16_t expBt709Lim[12] = {
		4783, 0, 7364, -995, 4783, -876, -2190, 308, 4783, 8678, 0, -1159
	};
	const int16_t expBt709Full[12] = {
		4096, 0, 6450, -806, 4096, -767, -1918, 336, 4096, 7601, 0, -950
	};
	const int16_t expBt601Lim[12] = {
		4783, 0, 6557, -894, 4783, -1616, -3341, 545, 4783, 8282, 0, -1110
	};
	const int16_t expBt601Full[12] = {
		4096, 0, 5743, -718, 4096, -1416, -2926, 543, 4096, 7254, 0, -907
	};
	const int16_t expP3Lim[12] = {
		4783, 0, 7212, -976, 4783, -987, -2387, 347, 4783, 8612, 0, -1151
	};
	const int16_t expP3Full[12] = {
		4096, 0, 6316, -790, 4096, -864, -2091, 369, 4096, 7543, 0, -943
	};
	const int16_t expBt2020Lim[12] = {
		4783, 0, 6896, -937, 4783, -769, -2672, 355, 4783, 8799, 0, -1175
	};
	const int16_t expBt2020Full[12] = {
		4096, 0, 6040, -755, 4096, -674, -2340, 377, 4096, 7706, 0, -963
	};

	dijun_dpu_select_y2r_q12_matrix(0, 0, 0, m);
	Check(std::memcmp(m, expBt709Lim, sizeof(m)) == 0, "T1a: BT.709 LIMITED Q12 matches OS4");
	dijun_dpu_select_y2r_q12_matrix(0, 0, 1, m);
	Check(std::memcmp(m, expBt709Full, sizeof(m)) == 0, "T1a: BT.709 FULL Q12 matches OS4");
	dijun_dpu_select_y2r_q12_matrix(1, 0, 0, m);
	Check(std::memcmp(m, expBt601Lim, sizeof(m)) == 0, "T1a: BT.601 LIMITED Q12 matches OS4");
	dijun_dpu_select_y2r_q12_matrix(1, 0, 1, m);
	Check(std::memcmp(m, expBt601Full, sizeof(m)) == 0, "T1a: BT.601 FULL Q12 matches OS4");
	dijun_dpu_select_y2r_q12_matrix(4, 0, 0, m);
	Check(std::memcmp(m, expP3Lim, sizeof(m)) == 0, "T1a: Display-P3 LIMITED Q12 matches OS4");
	dijun_dpu_select_y2r_q12_matrix(4, 0, 1, m);
	Check(std::memcmp(m, expP3Full, sizeof(m)) == 0, "T1a: Display-P3 FULL Q12 matches OS4");
	dijun_dpu_select_y2r_q12_matrix(2, 0, 0, m);
	Check(std::memcmp(m, expBt2020Lim, sizeof(m)) == 0, "T1a: BT.2020 LIMITED Q12 matches OS4");
	dijun_dpu_select_y2r_q12_matrix(3, 1, 1, m);
	Check(std::memcmp(m, expBt2020Full, sizeof(m)) == 0, "T1a: BT.2020 FULL Q12 matches OS4");

	/* Mathematical pixel check on 10-bit neutral white (Y=940, U=512, V=512) & black (Y=64,512,512) */
	auto evalY2r = [](const int16_t mat[12], int y, int u, int v, int &r, int &g, int &b) {
		r = (mat[0] * y + mat[1] * u + mat[2] * v + mat[3] * 4096) / 4096;
		g = (mat[4] * y + mat[5] * u + mat[6] * v + mat[7] * 4096) / 4096;
		b = (mat[8] * y + mat[9] * u + mat[10] * v + mat[11] * 4096) / 4096;
	};
	int rw, gw, bw, rk, gk, bk;
	evalY2r(expBt709Lim, 940, 512, 512, rw, gw, bw);
	evalY2r(expBt709Lim, 64, 512, 512, rk, gk, bk);
	Check(rw >= 1020 && rw <= 1026 && gw >= 1020 && gw <= 1026 && bw >= 1020 && bw <= 1026 &&
		std::abs(rw - gw) <= 2 && std::abs(gw - bw) <= 2 &&
		rk >= -2 && rk <= 2 && gk >= -2 && gk <= 2 && bk >= -2 && bk <= 2,
		"T1a: BT.709 Q12 maps limited white->~1023 (1:1:1) & black->~0 (zero 4x Q10 darkening)");

	/* T1b: Mixed Gallery/Wizard SDR NV12 video + SDR RGBA UI commit */
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_o2s_10modes = 1;
	mock_set_now_ms(10000);

	std::vector<V1_0::DisplayModeInfo> modes;
	Check(GetDisplaySupportedModes(0u, modes) == 0 && !modes.empty(), "T1b: GetDisplaySupportedModes");
	Check(SetDisplayPowerStatus(0u, V1_0::POWER_STATUS_ON) == 0, "T1b: POWER_STATUS_ON");

	int fdVid = -1, fdUi = -1;
	uint32_t lidVid = SetupTestLayer(0u, 0, 0, 1440, 1600, 24 /* NV12 */, 0u, fdVid);
	uint32_t lidUi = SetupTestLayer(0u, 0, 1600, 1440, 1600, 12 /* RGBA8888 */, 1u, fdUi);

	/* Simulate .130 Gallery/Weather sending AI_HDR MetadataType=60 on SDR video */
	Check(SetLayerPerFrameParameter(0u, lidVid, "MetadataType", PackI32(60)) == 0,
		"T1b: Set MetadataType=60 (CM_VIDEO_AI_HDR)");

	bool needFlush = false;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush,
		"T1b: PrepareDisplayLayers direct overlay");
	int32_t fence = -1;
	Check(Commit(0u, fence) == 0, "T1b: Commit mixed NV12 video + SDR UI");
	if (fence >= 0)
		(void)dijun_sys_close(fence);

	Check(g_mock.y2r_blob_created_seen == 1 &&
		g_mock.last_y2r_blob_data.matrix[0] == 4783 &&
		g_mock.last_y2r_blob_data.matrix[2] == 7364 &&
		g_mock.last_y2r_blob_data.matrix[3] == -995,
		"T1b: NV12 video overlay uploads exact OS4 Q12 BT.709 LIMITED Y2R (4783, NOT 1192)");
	Check(g_mock.tm_blob_created_seen == 0,
		"T1b: SDR NV12 + AI_HDR(60) + SDR UI creates ZERO PQ/dimming PrePQ TM blobs");

	Check(DestroyLayer(0u, lidVid) == 0 && DestroyLayer(0u, lidUi) == 0, "T1b: DestroyLayers");
	if (fdVid >= 0) close(fdVid);
	if (fdUi >= 0) close(fdUi);
}

void TestT2PrePqTm12BitAndGainToFull()
{
	/* T2a: OS4 PQ gain_to_full math */
	Check(dijun_dpu_compute_pq_gain_to_full(1000.0f) == 2560u &&
		dijun_dpu_compute_pq_gain_to_full(400.0f) == 6400u &&
		dijun_dpu_compute_pq_gain_to_full(4000.0f) == 640u &&
		dijun_dpu_compute_pq_gain_to_full(0.0f) == 2560u &&
		dijun_dpu_compute_pq_gain_to_full(std::numeric_limits<float>::quiet_NaN()) == 2560u,
		"T2a: OS4 getGainToFull exact for 400..4000 nits & NaN/0 safe default");

	/* T2b: Untagged 10-bit P010 SDR layer uses identity SRGB->SRGB 4095u (never PQ!) */
	mock_set_now_ms(20000);
	struct dijun_vdi *kms = dijun_vdi_get_kms_for_test(0u);
	Check(kms != nullptr, "T2: kms");
	if (!kms)
		return;
	g_mock.tm_blob_created_seen = 0;
	g_mock.y2r_blob_created_seen = 0;

	/* T2b: Untagged 10-bit P010 defaults to CAM-HDR-03 HLG->SRGB 4095u (NEVER PQ crush!) */
	int fdP010 = -1, fdUi = -1;
	uint32_t lidP010 = SetupTestLayer(0u, 0, 0, 1440, 1600, 35 /* P010 */, 0u, fdP010);
	uint32_t lidUi = SetupTestLayer(0u, 0, 1600, 1440, 1600, 12 /* RGBA8888 */, 1u, fdUi);
	bool needFlush = false;
	int32_t fence = -1;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush && Commit(0u, fence) == 0,
		"T2b: commit untagged P010 + SDR UI");
	if (fence >= 0) (void)dijun_sys_close(fence);
	Check(g_mock.tm_blob_created_seen == 1 &&
		g_mock.last_tm_blob_data.transfer.eotf_mode == DIJUN_TM_HLG &&
		g_mock.last_tm_blob_data.transfer.oetf_mode == DIJUN_TM_SRGB &&
		g_mock.last_tm_blob_data.transfer.oetf_max == DIJUN_TM_OETF_MAX_12BIT &&
		!g_mock.last_tm_blob_data.gain_to_full_en,
		"T2b: untagged 10-bit P010 uses CAM-HDR-03 HLG->SRGB oetf_max=4095u (zero PQ crush)");

	/* T2b2: 10-bit P010 tagged with AI_HDR(60) or SDR(0) uses identity SRGB->SRGB 4095u */
	g_mock.tm_blob_created_seen = 0;
	Check(SetLayerPerFrameParameter(0u, lidP010, "MetadataType", PackI32(60)) == 0 &&
		PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush && Commit(0u, fence) == 0,
		"T2b2: commit AI_HDR(60) 10-bit P010 + SDR UI");
	if (fence >= 0) (void)dijun_sys_close(fence);
	Check(g_mock.tm_blob_created_seen == 1 &&
		g_mock.last_tm_blob_data.transfer.eotf_mode == DIJUN_TM_SRGB &&
		g_mock.last_tm_blob_data.transfer.oetf_mode == DIJUN_TM_SRGB &&
		g_mock.last_tm_blob_data.transfer.oetf_max == DIJUN_TM_OETF_MAX_12BIT &&
		!g_mock.last_tm_blob_data.gain_to_full_en,
		"T2b2: SDR/AI_HDR 10-bit P010 uses identity SRGB->SRGB oetf_max=4095u (zero PQ crush)");

	/* T2c: True HDR10 PQ (MetadataType=2) + 2000 nit static metadata -> PQ + gain_to_full + 4095u,
	 * while co-displayed SDR UI keeps sdr_ui_oetf_max=4095u (zero synthetic 594 dimming!) */
	float static12[12] = { 0.708f, 0.170f, 0.131f, 0.3127f, 0.292f, 0.797f, 0.046f, 0.329f,
		2000.0f, 0.0005f, 1500.0f, 400.0f };
	std::vector<int8_t> stBytes(sizeof(static12));
	std::memcpy(stBytes.data(), static12, sizeof(static12));
	Check(SetLayerPerFrameParameter(0u, lidP010, "MetadataType", PackI32(2)) == 0 &&
		SetLayerPerFrameParameter(0u, lidP010, "HdrStaticMetadata", stBytes) == 0,
		"T2c: set true HDR10 PQ metadata");
	Check(kms->peak_hdr_mode != 0u && kms->sdr_ui_oetf_max == DIJUN_TM_OETF_MAX_12BIT,
		"T2c: Peak HDR without SDRBrightnessRatio preserves sdr_ui_oetf_max=4095u (no 594 crush)");
	const uint64_t packed = dijun_vdi_ltpo_pack_cadence_state(kms);
	Check(((packed >> 48) & 0xFFFu) == DIJUN_TM_OETF_MAX_12BIT,
		"T2c: telemetry cadence state preserves full 12-bit sdr_ui_oetf_max=4095u");

	g_mock.tm_blob_created_seen = 0;
	Check(PrepareDisplayLayers(0u, needFlush) == 0 && !needFlush && Commit(0u, fence) == 0,
		"T2c: commit true HDR10 PQ + SDR UI");
	if (fence >= 0) (void)dijun_sys_close(fence);
	Check(g_mock.tm_blob_created_seen == 1 &&
		g_mock.last_tm_blob_data.transfer.eotf_mode == DIJUN_TM_PQ &&
		g_mock.last_tm_blob_data.transfer.oetf_mode == DIJUN_TM_SRGB &&
		g_mock.last_tm_blob_data.transfer.oetf_max == DIJUN_TM_OETF_MAX_12BIT &&
		g_mock.last_tm_blob_data.gain_to_full_en &&
		g_mock.last_tm_blob_data.gain_to_full == 1280u, /* 10000 / 2000 * 256 */
		"T2c: true HDR10 PQ sets PQ->SRGB + oetf_max=4095u + OS4 gain_to_full=1280");
	/* Verify SDR UI plane (zpos=1) did NOT get TM enabled */
	bool uiTmDisabled = false;
	for (unsigned int i = 0u; i < g_mock.last_dsi_commit.plane_count; i++) {
		if (g_mock.last_dsi_commit.plane_zpos[i] == 1u)
			uiTmDisabled = (g_mock.last_dsi_commit.plane_tm_en[i] == 0u);
	}
	Check(uiTmDisabled, "T2c: SDR UI sibling layer has plane_tm_en=0 (not dimmed by HDR sibling)");

	/* T2d: Explicit SDRBrightnessRatio=0.20f clamps safely at 12-bit floor 2048u (never 128u) */
	Check(SetDisplayPerFrameParameter(0u, "SDRBrightnessRatio", PackFloat(0.20f)) == 0 &&
		kms->sdr_ui_oetf_max == 2048u,
		"T2d: explicit low SDRBrightnessRatio clamps safely to 2048/4095 floor");

	Check(DestroyLayer(0u, lidP010) == 0 && DestroyLayer(0u, lidUi) == 0, "T2: DestroyLayers");
	if (fdP010 >= 0) close(fdP010);
	if (fdUi >= 0) close(fdUi);
}

void TestT3MetadataTypeExhaustive()
{
	mock_set_now_ms(30000);
	struct dijun_vdi *kms = dijun_vdi_get_kms_for_test(0u);
	if (!kms)
		return;
	dijun_vdi_clear_hdr_metadata(kms);

	V1_0::LayerInfo linfo{};
	linfo.width = 1440; linfo.height = 3200;
	linfo.type = V1_0::LAYER_TYPE_GRAPHIC; linfo.bpp = 32;
	linfo.pixFormat = V1_0::PIXEL_FMT_RGBA_8888;
	uint32_t lid = 0u;
	Check(CreateLayer(0u, linfo, lid) == 0, "T3: CreateLayer");

	/* Non-HDR / Dual-layer SDR-base / AI_HDR types MUST NOT trigger PQ ST2084 or HDR */
	const int32_t sdrTypes[] = { 0, 4, 6, 60, 61, 62, 63, -1, 99 };
	bool allSdrSafe = true;
	for (int32_t mt : sdrTypes) {
		if (SetLayerPerFrameParameter(0u, lid, "MetadataType", PackI32(mt)) != 0)
			allSdrSafe = false;
		if (dijun_vdi_get_layer_is_hdr_for_test(0u, lid) != 0 || kms->hdr_meta_active != 0)
			allSdrSafe = false;
	}
	Check(allSdrSafe,
		"T3: MetadataType {0, 4(VIVID_DUAL), 6(ISO_DUAL), 60..63(AI_HDR), -1, 99} stay SDR (never PQ)");

	/* True HLG / HDR_VIVID / VIVID_SINGLE -> isHdrLayer=1 & EOTF=HLG */
	const int32_t hlgTypes[] = { 1, 3, 5 };
	bool allHlgOk = true;
	for (int32_t mt : hlgTypes) {
		if (SetLayerPerFrameParameter(0u, lid, "MetadataType", PackI32(mt)) != 0 ||
		    dijun_vdi_get_layer_is_hdr_for_test(0u, lid) != 1)
			allHlgOk = false;
	}
	Check(allHlgOk, "T3: MetadataType {1(HLG), 3(HDR_VIVID), 5(VIVID_SINGLE)} -> isHdrLayer=1");

	/* True HDR10 / ISO_SINGLE -> isHdrLayer=1 */
	const int32_t pqTypes[] = { 2, 7 };
	bool allPqOk = true;
	for (int32_t mt : pqTypes) {
		if (SetLayerPerFrameParameter(0u, lid, "MetadataType", PackI32(mt)) != 0 ||
		    dijun_vdi_get_layer_is_hdr_for_test(0u, lid) != 1)
			allPqOk = false;
	}
	Check(allPqOk, "T3: MetadataType {2(HDR10), 7(ISO_SINGLE)} -> isHdrLayer=1");

	/* Return to AI_HDR=60 clears prior HDR state cleanly */
	Check(SetLayerPerFrameParameter(0u, lid, "MetadataType", PackI32(60)) == 0 &&
		dijun_vdi_get_layer_is_hdr_for_test(0u, lid) == 0 && kms->hdr_meta_active == 0,
		"T3: switching from HDR10 to AI_HDR(60) clears HDR cleanly");

	Check(DestroyLayer(0u, lid) == 0, "T3: DestroyLayer");

	/* T3b (P0-1): Out-of-order MetadataType=4/6 WITH HdrStaticMetadata payload & headroom<=1.01
	 * MUST NEVER enter PQ ST2084 in EITHER arrival order! */
	float static12[12] = { 0.708f, 0.170f, 0.131f, 0.3127f, 0.292f, 0.797f, 0.046f, 0.329f,
		1600.0f, 0.0005f, 1200.0f, 400.0f };
	std::vector<int8_t> stBytes(sizeof(static12));
	std::memcpy(stBytes.data(), static12, sizeof(static12));
	const uint8_t vividDyn[6] = { 0x26u, 0x00u, 0x04u, 0x01u, 0x02u, 0x03u };
	std::vector<int8_t> vividBytes(sizeof(vividDyn));
	std::memcpy(vividBytes.data(), vividDyn, sizeof(vividDyn));

	for (int order = 0; order < 2; order++) {
		for (int32_t dualMt : { 4, 6 }) {
			int fdDual = -1;
			uint32_t lidDual = SetupTestLayer(0u, 0, 0, 1440, 1600, 35 /* P010 */, 0u, fdDual);
			if (order == 0) {
				/* MetadataType(4/6) first, then HdrStaticMetadata + HdrVividMetadata after */
				Check(SetLayerPerFrameParameter(0u, lidDual, "MetadataType", PackI32(dualMt)) == 0 &&
					SetLayerPerFrameParameter(0u, lidDual, "HdrStaticMetadata", stBytes) == 0 &&
					SetLayerPerFrameParameter(0u, lidDual, "HdrVividMetadata", vividBytes) == 0,
					"T3b: dual-layer MT-first + payload");
			} else {
				/* HdrStaticMetadata + HdrVividMetadata first, then MetadataType(4/6) after */
				Check(SetLayerPerFrameParameter(0u, lidDual, "HdrStaticMetadata", stBytes) == 0 &&
					SetLayerPerFrameParameter(0u, lidDual, "HdrVividMetadata", vividBytes) == 0 &&
					SetLayerPerFrameParameter(0u, lidDual, "MetadataType", PackI32(dualMt)) == 0,
					"T3b: dual-layer payload-first + MT");
			}
			Check(dijun_vdi_get_layer_is_hdr_for_test(0u, lidDual) == 0 &&
				dijun_vdi_get_layer_color_space_for_test(0u, lidDual) == 0,
				"T3b: dual-layer(4/6) with payload & headroom<=1.01 stays SDR (cs=0, isHdr=0)");
			g_mock.tm_blob_created_seen = 0;
			const uint64_t tmHitsBefore = kms->prepq_tm_blob_cache_hits;
			bool nf = false;
			int32_t f = -1;
			Check(PrepareDisplayLayers(0u, nf) == 0 && !nf && Commit(0u, f) == 0,
				"T3b: commit dual-layer P010");
			if (f >= 0) (void)dijun_sys_close(f);
			Check((g_mock.tm_blob_created_seen == 1 ||
				kms->prepq_tm_blob_cache_hits > tmHitsBefore) &&
				g_mock.last_tm_blob_data.transfer.eotf_mode == DIJUN_TM_SRGB &&
				!g_mock.last_tm_blob_data.gain_to_full_en,
				"T3b: dual-layer(4/6) + payload NEVER enters PQ EOTF (strictly SRGB identity)");
			Check(DestroyLayer(0u, lidDual) == 0, "T3b: destroy");
			if (fdDual >= 0) close(fdDual);
		}
	}

	/* T3c (P0-1): HdrStaticMetadata arriving BEFORE MetadataType=1/3/5 MUST yield to HLG (cs=2),
	 * while explicit Dataspace=BT2020_ST2084_FULL + MetadataType=3 preserves PQ (cs=3)! */
	for (int32_t hlgMt : { 1, 3, 5 }) {
		int fdHlg = -1;
		uint32_t lidHlg = SetupTestLayer(0u, 0, 0, 1440, 1600, 35 /* P010 */, 0u, fdHlg);
		Check(SetLayerPerFrameParameter(0u, lidHlg, "HdrStaticMetadata", stBytes) == 0 &&
			SetLayerPerFrameParameter(0u, lidHlg, "MetadataType", PackI32(hlgMt)) == 0,
			"T3c: payload-first then HLG/Vivid MT");
		Check(dijun_vdi_get_layer_is_hdr_for_test(0u, lidHlg) == 1 &&
			dijun_vdi_get_layer_color_space_for_test(0u, lidHlg) == 2,
			"T3c: speculative PQ from earlier payload yields to HLG(cs=2) on MT 1/3/5");
		g_mock.tm_blob_created_seen = 0;
		const uint64_t tmHitsBefore = kms->prepq_tm_blob_cache_hits;
		bool nf = false;
		int32_t f = -1;
		Check(PrepareDisplayLayers(0u, nf) == 0 && !nf && Commit(0u, f) == 0, "T3c: commit HLG");
		if (f >= 0) (void)dijun_sys_close(f);
		Check((g_mock.tm_blob_created_seen == 1 ||
			kms->prepq_tm_blob_cache_hits > tmHitsBefore) &&
			g_mock.last_tm_blob_data.transfer.eotf_mode == DIJUN_TM_HLG,
			"T3c: PrePQ TM uses DIJUN_TM_HLG (not locked into PQ)");
		Check(DestroyLayer(0u, lidHlg) == 0, "T3c: destroy");
		if (fdHlg >= 0) close(fdHlg);
	}
	{
		/* Explicit ColorSpace=3 (BT2020_PQ) + MT=3 preserves PQ */
		int fdPq = -1;
		uint32_t lidPq = SetupTestLayer(0u, 0, 0, 1440, 1600, 35 /* P010 */, 0u, fdPq);
		std::vector<int8_t> cs3 = { 3 };
		Check(SetLayerPerFrameParameter(0u, lidPq, "ColorSpace", cs3) == 0 &&
			SetLayerPerFrameParameter(0u, lidPq, "MetadataType", PackI32(3)) == 0,
			"T3c: explicit ColorSpace=3 + MT=3");
		Check(dijun_vdi_get_layer_color_space_for_test(0u, lidPq) == 3 &&
			dijun_vdi_get_layer_is_hdr_for_test(0u, lidPq) == 1,
			"T3c: explicit ST2084 ColorSpace=3 preserved under HDR_VIVID MT=3");
		Check(DestroyLayer(0u, lidPq) == 0, "T3c: destroy pq");
		if (fdPq >= 0) close(fdPq);
	}

	/* T3d (P0-1): ColorSpace=4 (Display-P3) and ColorSpace=1 (BT.601) on 10-bit P010:
	 * MUST stay SDR (isHdr=0, NEVER PQ!) and select exact OS4 Q12 P3 / BT.601 Y2R! */
	{
		const struct { int8_t cs; int16_t expM2; const char *label; } p010SdrCases[2] = {
			{ 4, 7212, "Display-P3(cs=4)" },
			{ 1, 6557, "BT.601(cs=1)" },
		};
		for (const auto &tc : p010SdrCases) {
			int fdS = -1;
			uint32_t lidS = SetupTestLayer(0u, 0, 0, 1440, 1600, 35 /* P010 */, 0u, fdS);
			std::vector<int8_t> csVec = { tc.cs };
			Check(SetLayerPerFrameParameter(0u, lidS, "ColorSpace", csVec) == 0, tc.label);
			Check(dijun_vdi_get_layer_is_hdr_for_test(0u, lidS) == 0 &&
				dijun_vdi_get_layer_color_space_for_test(0u, lidS) == tc.cs,
				"T3d: cs=4(P3)/cs=1(BT.601) is strictly SDR (isHdr=0)");
			g_mock.tm_blob_created_seen = 0;
			g_mock.y2r_blob_created_seen = 0;
			const uint64_t tmHitsBefore = kms->prepq_tm_blob_cache_hits;
			bool nf = false;
			int32_t f = -1;
			Check(PrepareDisplayLayers(0u, nf) == 0 && !nf && Commit(0u, f) == 0, "T3d: commit P010 SDR");
			if (f >= 0) (void)dijun_sys_close(f);
			Check(g_mock.y2r_blob_created_seen == 1 &&
				g_mock.last_y2r_blob_data.matrix[2] == tc.expM2,
				"T3d: 10-bit P010 P3/BT.601 selects exact OS4 Q12 Y2R (not BT.2020)");
			Check((g_mock.tm_blob_created_seen == 1 ||
				kms->prepq_tm_blob_cache_hits > tmHitsBefore) &&
				g_mock.last_tm_blob_data.transfer.eotf_mode == DIJUN_TM_SRGB &&
				g_mock.last_tm_blob_data.transfer.oetf_max == DIJUN_TM_OETF_MAX_12BIT &&
				!g_mock.last_tm_blob_data.gain_to_full_en,
				"T3d: 10-bit P010 P3/BT.601 uses identity SRGB->SRGB 4095u (NEVER PQ)");
			Check(DestroyLayer(0u, lidS) == 0, "T3d: destroy");
			if (fdS >= 0) close(fdS);
		}
	}

	/* T3e (P0-1): Dual-layer MT=4 + Display-P3(cs=4) + HdrHeadroom=3.0f uses SRGB headroom (not PQ) */
	{
		int fdP3Hr = -1;
		uint32_t lidP3Hr = SetupTestLayer(0u, 0, 0, 1440, 1600, 35 /* P010 */, 0u, fdP3Hr);
		std::vector<int8_t> cs4 = { 4 };
		Check(SetLayerPerFrameParameter(0u, lidP3Hr, "ColorSpace", cs4) == 0 &&
			SetLayerPerFrameParameter(0u, lidP3Hr, "MetadataType", PackI32(4)) == 0 &&
			SetLayerPerFrameParameter(0u, lidP3Hr, "HdrHeadroom", PackFloat(3.0f)) == 0,
			"T3e: dual-layer MT=4 + P3 + headroom=3.0f");
		g_mock.tm_blob_created_seen = 0;
		bool nf = false;
		int32_t f = -1;
		Check(PrepareDisplayLayers(0u, nf) == 0 && !nf && Commit(0u, f) == 0, "T3e: commit");
		if (f >= 0) (void)dijun_sys_close(f);
		Check(g_mock.tm_blob_created_seen == 1 &&
			g_mock.last_tm_blob_data.transfer.eotf_mode == DIJUN_TM_SRGB &&
			g_mock.last_tm_blob_data.gain_to_full_en &&
			g_mock.last_tm_blob_data.gain_to_full == 768u,
			"T3e: P3 dual-layer with headroom=3.0 uses SRGB + gain_to_full=768 (NEVER PQ)");
		Check(DestroyLayer(0u, lidP3Hr) == 0, "T3e: destroy");
		if (fdP3Hr >= 0) close(fdP3Hr);
	}
}

void TestT4AndT5AodPostPqBypassNeutralAndPerf()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 2000u;
	mock_set_now_ms(40000);

	struct dijun_vdi v{};
	v.fd = -1;
	Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T4: init + power_on");

	/* Apply cold-blue skewed zero-offset linear MUL_MATRIX (simulates night/color filter) */
	const float skewed[9] = {
		0.50f, 0.0f,  0.0f,
		0.0f,  0.60f, 0.0f,
		0.0f,  0.0f,  1.00f,
	};
	Check(dijun_vdi_set_color_transform(&v, skewed, 9u) == 0 &&
		g_mock.last_dsi_commit.mul_matrix_enable == 1u,
		"T4: ON enables zero-offset linear MUL_MATRIX");

	/* Create a native AOD frame with neutral gray #FFAFAFAF clock block */
	const char *tmp = std::getenv("TMPDIR");
	if (!tmp || tmp[0] != '/')
		tmp = ".";
	std::string framePath = std::string(tmp) + "/t1_neutral_aod_frame.bin";
	std::vector<uint32_t> pixels(DIJUN_NATIVE_AOD_PIXEL_COUNT, 0u);
	for (uint32_t y = 400u; y < 560u; y++) {
		for (uint32_t x = 500u; x < 940u; x++)
			pixels[static_cast<size_t>(y) * DIJUN_NATIVE_AOD_WIDTH + x] = 0x00AFAFAFu;
	}
	struct dijun_native_aod_file_hdr hdr{};
	hdr.magic = DIJUN_NATIVE_AOD_MAGIC;
	hdr.version = DIJUN_NATIVE_AOD_VERSION;
	hdr.width = DIJUN_NATIVE_AOD_WIDTH;
	hdr.height = DIJUN_NATIVE_AOD_HEIGHT;
	hdr.stride_bytes = DIJUN_NATIVE_AOD_STRIDE_BYTES;
	hdr.frame_seq = 1u;
	hdr.pixel_crc32 = dijun_native_aod_crc32_update(0u, pixels.data(), DIJUN_NATIVE_AOD_PIXEL_BYTES);
	hdr.timestamp_ns = dijun_sys_now_ns();
	hdr.lit_pixels = 160u * 440u;
	hdr.opr_ppm = 10500u;
	hdr.flags = DIJUN_NATIVE_AOD_FLAG_FP_CLAMPED;
	hdr.fp_core_radius_px = DIJUN_NATIVE_AOD_FP_CORE_RADIUS;
	hdr.header_crc32 = dijun_native_aod_hdr_crc32(&hdr);

	int fd = open(framePath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
	Check(fd >= 0, "T4: create neutral gray native_aod_frame.bin");
	if (fd >= 0) {
		Check(write(fd, &hdr, sizeof(hdr)) == static_cast<ssize_t>(sizeof(hdr)) &&
			write(fd, pixels.data(), DIJUN_NATIVE_AOD_PIXEL_BYTES) ==
				static_cast<ssize_t>(DIJUN_NATIVE_AOD_PIXEL_BYTES),
			"T4: write native_aod_frame.bin");
		close(fd);
	}

	/* T5a: Stage frame and measure tight bbox + neutral gray R:G:B=1:1:1 + speed (<100ms) */
	struct dijun_native_aod_staged_frame staged{};
	const uint64_t t0 = NowUs();
	int src = dijun_vdi_native_aod_stage_frame_unlocked(framePath.c_str(),
		DIJUN_NATIVE_AOD_OPR_MAX_PPM, DIJUN_NATIVE_AOD_MAX_AGE_NS,
		dijun_sys_now_ns(), &staged);
	const uint64_t stageUs = NowUs() - t0;
	Check(src == 0 && staged.valid == 1u &&
		staged.bbox_valid == 1u &&
		staged.bbox_x0 == 500u && staged.bbox_x1 == 940u &&
		staged.bbox_y0 == 400u && staged.bbox_y1 == 560u,
		"T5a: stage_frame_unlocked succeeds with exact tight bbox (500..940, 400..560)");
	if (staged.pixels) {
		uint32_t samplePx = staged.pixels[450u * DIJUN_NATIVE_AOD_WIDTH + 700u];
		uint32_t r = (samplePx >> 16) & 0xFFu;
		uint32_t g = (samplePx >> 8) & 0xFFu;
		uint32_t b = samplePx & 0xFFu;
		Check(samplePx == 0x00AFAFAFu && r == g && g == b,
			"T4: staged native AOD #FFAFAFAF maintains exact R:G:B = 1:1:1");
	}
#if defined(__SANITIZE_THREAD__)
	Check(stageUs < 1500000ull, "T5a: stage_frame_unlocked TSan-instrumented latency < 1500ms");
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
	Check(stageUs < 1500000ull, "T5a: stage_frame_unlocked TSan-instrumented latency < 1500ms");
#else
	Check(stageUs < 100000ull, "T5a: stage_frame_unlocked latency < 100ms");
#endif
#else
	Check(stageUs < 100000ull, "T5a: stage_frame_unlocked latency < 100ms");
#endif

	/* Enter DOZE and verify MUL_MATRIX + POSTPQ_3DLUT are UNCONDITIONALLY bypassed */
	dijun_vdi_aod_set_enabled(&v, 1);
	dijun_vdi_native_aod_set_paths(&v, framePath.c_str(), nullptr);
	v.native_aod_frame_active = 1u;
	v.native_aod_frame_seq = 1u;
	v.native_aod_staged = &staged;
	v.aod_settle_us = 100u;

	Check(dijun_vdi_set_power_status(&v, 8 /* DOZE_SUSPEND */) == 0 &&
		v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND &&
		v.powered_on == 0 &&
		v.aod_doze_bl_latched == 1u,
		"T4: initial entry reaches DOZE_SUSPEND (powered_on=0) with latched doze_bl");
	/* Verify DOZE commit unconditionally bypassed zero-offset MUL_MATRIX and POSTPQ_3DLUT */
	bool sawBypassedDoze = false;
	for (unsigned int ci = 0u; ci < g_mock.commit_count && ci < MOCK_MAX_COMMITS; ci++) {
		if (g_mock.commits[ci].power_mode == DPU_POWER_MODE_DOZE &&
		    g_mock.commits[ci].active == 1u &&
		    g_mock.commits[ci].mul_matrix_enable == 0u &&
		    g_mock.commits[ci].color_matrix_enable == 0u &&
		    g_mock.commits[ci].post_3dlut_enable == 0u) {
			sawBypassedDoze = true;
		}
	}
	Check(sawBypassedDoze, "T4: DOZE unconditionally bypasses zero-offset MUL_MATRIX and POSTPQ_3DLUT");

	/* T5b (P0-2): Consecutive 2-frame (and 3-frame) live minute ticks starting from DOZE_SUSPEND!
	 *   - Tick 1 (32->33): wakes DOZE_SUSPEND -> DOZE once, releases DDR BW=0, stays in DOZE
	 *     (no redundant doze_bl write, no bounce back to DOZE_SUSPEND).
	 *   - Tick 2 (33->34) & Tick 3 (34->35): ALREADY in DOZE -> flags==0 (ZERO ALLOW_MODESET!),
	 *     ZERO active 0->1 transitions (eliminating dsi_encoder.c:320-327 read_wp_info!),
	 *     ZERO redundant doze_bl writes! */
	const int dozeBlWritesBefore = g_mock.mock_mi_doze_writes;
	struct dijun_aod_ipc_msg tick{};
	tick.magic = DIJUN_AOD_IPC_MAGIC;
	tick.version = DIJUN_AOD_IPC_VERSION;
	tick.cmd = DIJUN_AOD_CMD_NATIVE_FRAME;
	staged.frame_seq = 2u;
	tick.shift_step = 2u;
	tick.timestamp_ns = dijun_sys_now_ns();
	Check(dijun_vdi_aod_apply_ipc(&v, &tick) == 0 &&
		v.power_mode == DPU_POWER_MODE_DOZE &&
		v.powered_on == 1 &&
		v.aod_hw_gram_mode == 1u &&
		g_mock.last_bw_vote_mbs == 0u,
		"T5b: Tick 1 from DOZE_SUSPEND transitions to live DOZE (no DOZE_SUSPEND bounce, BW=0)");
	Check(g_mock.mock_mi_doze_writes == dozeBlWritesBefore,
		"T5b: Tick 1 skips redundant doze_brightness sysfs writes when latched");

	const unsigned int commitsBeforeTick2 = g_mock.commit_count;
	staged.frame_seq = 3u;
	tick.shift_step = 3u;
	tick.timestamp_ns = dijun_sys_now_ns();
	Check(dijun_vdi_aod_apply_ipc(&v, &tick) == 0 &&
		v.power_mode == DPU_POWER_MODE_DOZE &&
		v.powered_on == 1 &&
		g_mock.commit_count == commitsBeforeTick2 + 1u,
		"T5b: Tick 2 (33->34) executes single atomic flip in live DOZE");
	const struct mock_commit &cmTick2 = g_mock.commits[(g_mock.commit_count - 1u) % MOCK_MAX_COMMITS];
	Check(cmTick2.active == 1u &&
		cmTick2.power_mode == DPU_POWER_MODE_DOZE &&
		(cmTick2.flags & DRM_MODE_ATOMIC_ALLOW_MODESET) == 0u &&
		cmTick2.mul_matrix_enable == 0u &&
		cmTick2.post_3dlut_enable == 0u,
		"T5b: Tick 2 commits with flags==0 (ZERO ALLOW_MODESET -> ZERO read_wp_info) & PostPQ bypassed");

	const unsigned int commitsBeforeTick3 = g_mock.commit_count;
	staged.frame_seq = 4u;
	tick.shift_step = 4u;
	tick.timestamp_ns = dijun_sys_now_ns();
	Check(dijun_vdi_aod_apply_ipc(&v, &tick) == 0 &&
		g_mock.commit_count == commitsBeforeTick3 + 1u,
		"T5b: Tick 3 (34->35) executes single atomic flip in live DOZE");
	const struct mock_commit &cmTick3 = g_mock.commits[(g_mock.commit_count - 1u) % MOCK_MAX_COMMITS];
	Check(cmTick3.active == 1u &&
		(cmTick3.flags & DRM_MODE_ATOMIC_ALLOW_MODESET) == 0u &&
		g_mock.mock_mi_doze_writes == dozeBlWritesBefore,
		"T5b: Tick 3 commits with flags==0 and zero redundant doze_brightness writes");

	/* T5c (P0-2): Prior doze_brightness failure MUST NOT be clobbered by enter_hw_aod_gram_ex;
	 * next live tick MUST retry write_mi_doze_brightness and recover cleanly! */
	v.aod_last_doze_bl_rc = -EACCES;
	v.aod_doze_bl_latched = 0u;
	const int writesBeforeRetry = g_mock.mock_mi_doze_writes;
	staged.frame_seq = 5u;
	tick.shift_step = 5u;
	tick.timestamp_ns = dijun_sys_now_ns();
	Check(dijun_vdi_aod_apply_ipc(&v, &tick) == 0 &&
		v.aod_last_doze_bl_rc == 0 &&
		v.aod_doze_bl_latched == 1u &&
		g_mock.mock_mi_doze_writes == writesBeforeRetry + 1,
		"T5c: prior aod_last_doze_bl_rc!=0 is NOT clobbered and triggers exactly 1 retry latch");
	const int writesAfterRecovery = g_mock.mock_mi_doze_writes;
	staged.frame_seq = 6u;
	tick.shift_step = 6u;
	tick.timestamp_ns = dijun_sys_now_ns();
	Check(dijun_vdi_aod_apply_ipc(&v, &tick) == 0 &&
		g_mock.mock_mi_doze_writes == writesAfterRecovery,
		"T5c: subsequent tick after recovery skips redundant doze_brightness writes");

	/* Return to ON restores MUL_MATRIX immediately */
	Check(dijun_vdi_power_on(&v) == 0 &&
		g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
		v.aod_doze_bl_latched == 0u,
		"T4: DOZE -> ON immediately restores MUL_MATRIX and clears aod_doze_bl_latched");

	v.native_aod_staged = nullptr;
	dijun_vdi_native_aod_stage_free(&staged);
	(void)unlink(framePath.c_str());
	dijun_vdi_fini(&v);
}

void TestT6VsyncLegacyStickyCache()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.hw_vsync_event_supported = 1;
	g_mock.hw_vsync_reject_os4_for_legacy_test = 1;

	struct dijun_vdi v{};
	v.fd = -1;
	Check(dijun_vdi_init(&v) == 0, "T6: init ok");

	uint32_t evt = 0u;
	for (int i = 0; i < 10; i++) {
		Check(dijun_vdi_register_hw_vsync_fd(v.fd, v.crtc_id, &evt) == 0 &&
			evt == DRM_PRIVATE_EVENT_VSYNC_LEGACY,
			"T6: register_hw_vsync_fd succeeds with 0xE0000003");
		Check(dijun_vdi_unregister_hw_vsync_fd(v.fd, v.crtc_id, evt) == 0,
			"T6: unregister ok");
	}
	Check(g_mock.hw_vsync_os4_attempts == 1u && g_mock.hw_vsync_legacy_attempts == 10u,
		"T6: OS4 0xE0000006 probed ONCE only; 9 subsequent registers go direct to 0xE0000003");

	dijun_vdi_fini(&v);
}

void TestT7PreOnFastPathAndPromotion()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.mock_mi_doze_present = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 1500u;
	mock_set_now_ms(60000);

	struct dijun_vdi v{};
	v.fd = -1;
	Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "T7: init + ON");
	Check(dijun_vdi_set_color_gamut(&v, 4 /* SRGB */) == 0, "T7: set SRGB gamut");
	dijun_vdi_aod_set_enabled(&v, 1);
	v.aod_settle_us = 100u;
	Check(dijun_vdi_enter_hw_aod_gram(&v) == 0 &&
		v.power_mode == DPU_POWER_MODE_DOZE_SUSPEND,
		"T7: enter DOZE_SUSPEND");

	/* Clear disp_param marker before PRE_ON */
	std::memset(g_mock.mock_mi_disp_param_last, 0, sizeof(g_mock.mock_mi_disp_param_last));
	g_mock.backlight_hw = 0u; /* Simulate zero BL during DOZE_SUSPEND */

	Check(dijun_vdi_set_power_status(&v, 5 /* POWER_STATUS_PRE_ON */) == 0,
		"T7: DOZE_SUSPEND -> PRE_ON(5) ok");
	int32_t st = -1;
	Check(dijun_vdi_get_power(&v, &st) == 0 && st == 5 &&
		v.pre_on_active == 1u &&
		g_mock.backlight_hw > 0u &&
		g_mock.mock_mi_doze_mode == DIJUN_DOZE_BL_NORMAL &&
		std::strcmp(g_mock.mock_mi_disp_param_last, "6 1\n") != 0,
		"T7: PRE_ON bridges non-zero AOD DBV, clears doze_bl, and defers blocking flat_mode");

	/* Promote PRE_ON -> ON immediately restores flat_mode '6 1' with 0 extra modeset */
	const uint32_t commitsBefore = v.commit_count;
	Check(dijun_vdi_set_power_status(&v, 0 /* POWER_STATUS_ON */) == 0 &&
		dijun_vdi_get_power(&v, &st) == 0 && st == 0 &&
		v.pre_on_active == 0u &&
		v.commit_count == commitsBefore &&
		std::strcmp(g_mock.mock_mi_disp_param_last, "6 1\n") == 0,
		"T7: PRE_ON -> ON promotes with 0 extra modeset and immediately restores flat_mode '6 1'");

	dijun_vdi_fini(&v);
}

} // namespace

int main()
{
	TestT1Y2rQ12AndMixedVideoSdr();
	TestT2PrePqTm12BitAndGainToFull();
	TestT3MetadataTypeExhaustive();
	TestT4AndT5AodPostPqBypassNeutralAndPerf();
	TestT6VsyncLegacyStickyCache();
	TestT7PreOnFastPathAndPromotion();
	std::printf("test_b000026_t1_color_aod_preon: pass=%d fail=%d\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
