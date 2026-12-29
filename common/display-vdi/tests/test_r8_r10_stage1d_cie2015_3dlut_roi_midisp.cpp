/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Host 3-mode (normal / ASan+UBSan+LSan / TSan) unit test for R8-r10 Stage 1D:
 *   - Suite A: Xiaomi CIE 2015 persist calibration parser & wp_info panel match (Fail-Closed)
 *   - Suite B: DPU PostPQ 17x17x17 3DLUT (31,216 B) blob dedup, gamut handoff, HDR/DOZE bypass
 *   - Suite C: mi_disp GIR(19), DC(8), DC_BACKLIGHT(18), DBI(20) ranges, hysteresis & guards
 *   - Suite D: (821, 230) ALS ROI linear sampling, AFBC Fail-Closed, WB fallback, 10Hz cap, TSan
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <pthread.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "dijun_als_cwb_roi.h"
#include "dijun_cie2015_3dlut.h"
#include "dijun_drm.h"
#include "dijun_mi_disp_ctrl.h"
#include "mock_state.h"

namespace {

int g_pass = 0;
int g_fail = 0;

void Check(bool cond, const char *msg)
{
	if (cond) {
		++g_pass;
	} else {
		++g_fail;
		std::fprintf(stderr, "FAIL: %s\n", msg);
	}
}

bool WriteTextFile(const std::string &path, const std::string &content)
{
	int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		return false;
	size_t off = 0u;
	while (off < content.size()) {
		ssize_t n = ::write(fd, content.data() + off, content.size() - off);
		if (n <= 0) {
			::close(fd);
			return false;
		}
		off += static_cast<size_t>(n);
	}
	::close(fd);
	return true;
}

std::string MakeSyntheticLutText(uint32_t scale_r_pm, uint32_t scale_g_pm, uint32_t scale_b_pm,
	bool use_crlf, int truncate_lines = 0, bool corrupt_white = false, bool bad_grid = false)
{
	static const uint16_t kGrid[17] = {
		0u, 256u, 512u, 768u, 1024u, 1280u, 1536u, 1792u,
		2048u, 2303u, 2559u, 2815u, 3071u, 3327u, 3583u, 3839u, 4095u
	};
	std::string out;
	out.reserve(160000u);
	const char *eol = use_crlf ? "\r\n" : "\n";
	uint32_t total = 4913u;
	if (truncate_lines > 0 && static_cast<uint32_t>(truncate_lines) < total)
		total -= static_cast<uint32_t>(truncate_lines);
	char line[96];
	for (uint32_t idx = 0u; idx < total; ++idx) {
		uint32_t r = idx % 17u;
		uint32_t g = (idx / 17u) % 17u;
		uint32_t b = idx / 289u;
		uint32_t ir = kGrid[r];
		uint32_t ig = kGrid[g];
		uint32_t ib = kGrid[b];
		if (bad_grid && idx == 100u)
			ir = 999u;
		uint32_t orv = (ir * scale_r_pm) / 1000u;
		uint32_t ogv = (ig * scale_g_pm) / 1000u;
		uint32_t obv = (ib * scale_b_pm) / 1000u;
		if (orv > 4095u) orv = 4095u;
		if (ogv > 4095u) ogv = 4095u;
		if (obv > 4095u) obv = 4095u;
		if (corrupt_white && idx == 4912u) {
			orv = 0u; ogv = 0u; obv = 0u;
		}
		int n = std::snprintf(line, sizeof(line), "%u\t%u\t%u\t%u\t%u\t%u%s",
			ir, ig, ib, orv, ogv, obv, eol);
		out.append(line, static_cast<size_t>(n));
	}
	return out;
}

int CreateLinearRgbaFile(const std::string &path, uint32_t w, uint32_t h,
	uint8_t bg_r, uint8_t bg_g, uint8_t bg_b,
	uint32_t cx, uint32_t cy, uint32_t rad,
	uint8_t roi_r, uint8_t roi_g, uint8_t roi_b)
{
	int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		return -1;
	const size_t stride = static_cast<size_t>(w) * 4u;
	const size_t total = stride * static_cast<size_t>(h);
	if (::ftruncate(fd, static_cast<off_t>(total)) != 0) {
		::close(fd);
		return -1;
	}
	void *m = ::mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (m == MAP_FAILED) {
		::close(fd);
		return -1;
	}
	uint8_t *px = static_cast<uint8_t *>(m);
	/* Paint only ROI bounding box + corners to keep test ultra-fast */
	uint32_t y0 = (cy > rad + 4u) ? (cy - rad - 4u) : 0u;
	uint32_t y1 = (cy + rad + 4u < h) ? (cy + rad + 4u) : (h - 1u);
	uint32_t x0 = (cx > rad + 4u) ? (cx - rad - 4u) : 0u;
	uint32_t x1 = (cx + rad + 4u < w) ? (cx + rad + 4u) : (w - 1u);
	const uint64_t r2 = static_cast<uint64_t>(rad) * static_cast<uint64_t>(rad);
	for (uint32_t y = y0; y <= y1; ++y) {
		uint8_t *row = px + static_cast<size_t>(y) * stride;
		int64_t dy = static_cast<int64_t>(y) - static_cast<int64_t>(cy);
		for (uint32_t x = x0; x <= x1; ++x) {
			int64_t dx = static_cast<int64_t>(x) - static_cast<int64_t>(cx);
			bool in_disk = (static_cast<uint64_t>(dx * dx + dy * dy) <= r2);
			uint8_t *p = row + static_cast<size_t>(x) * 4u;
			p[0] = in_disk ? roi_r : bg_r;
			p[1] = in_disk ? roi_g : bg_g;
			p[2] = in_disk ? roi_b : bg_b;
			p[3] = 255u;
		}
	}
	::munmap(m, total);
	return fd;
}

struct WbMockCtx {
	int calls = 0;
	uint32_t r_q16 = 32768u;
	uint32_t g_q16 = 16384u;
	uint32_t b_q16 = 8192u;
};

int MockWbReadbackCb(void *user, uint32_t cx, uint32_t cy, uint32_t rad,
	struct dijun_als_roi_rgb_sample *out)
{
	auto *ctx = static_cast<WbMockCtx *>(user);
	if (!ctx || !out || cx != 821u || cy != 230u || rad != 30u)
		return -EINVAL;
	ctx->calls++;
	out->lin_r_q16 = ctx->r_q16;
	out->lin_g_q16 = ctx->g_q16;
	out->lin_b_q16 = ctx->b_q16;
	out->apl_q16 = 20000u;
	out->sample_count = 100u;
	out->source_flag = DIJUN_ALS_CWB_FLAG_SRC_WB;
	return 0;
}

void TestSuiteACie2015Parser(const std::string &dir)
{
	const std::string pdir = dir + "/persist_ok";
	(void)::mkdir(pdir.c_str(), 0755);
	const std::string wp_ok = dir + "/wp_info_ok";
	const std::string wp_bad = dir + "/wp_info_mismatch";
	const std::string wp_zero = dir + "/wp_info_zero";

	Check(WriteTextFile(pdir + "/screenColorCal_panelInfo.txt", "A1B2C3D4E5F60718\r\n"),
		"A1: write synthetic screenColorCal_panelInfo.txt");
	Check(WriteTextFile(wp_ok, "a1b2c3d4e5f60718\n"), "A1b: write matching lowercase wp_info");
	Check(WriteTextFile(wp_bad, "deadbeefcafebabe\n"), "A1c: write mismatch wp_info");
	Check(WriteTextFile(wp_zero, "0000000000000000\n"), "A1d: write all-zero wp_info");

	char matched[64] {};
	Check(dijun_cie2015_check_panel_match(pdir.c_str(), wp_ok.c_str(), matched, sizeof(matched)) == 0 &&
	      std::strcmp(matched, "a1b2c3d4e5f60718") == 0,
		"A2: case-insensitive panel match succeeds");
	Check(dijun_cie2015_check_panel_match(pdir.c_str(), wp_bad.c_str(), nullptr, 0u) == -EPROTO,
		"A2b: mismatched wp_info fails closed with -EPROTO (distinct from real -EACCES)");
	Check(dijun_cie2015_check_panel_match(pdir.c_str(), wp_zero.c_str(), nullptr, 0u) == -EBADMSG,
		"A2c: all-zero 00000000 sentinel fails closed");
	Check(dijun_cie2015_check_panel_match((dir + "/no_such_dir").c_str(), wp_ok.c_str(), nullptr, 0u) == -ENOENT,
		"A2d: missing persist dir fails closed");

	/* Symlink must be rejected via O_NOFOLLOW */
	const std::string sym_dir = dir + "/persist_sym";
	(void)::mkdir(sym_dir.c_str(), 0755);
	(void)::symlink((pdir + "/screenColorCal_panelInfo.txt").c_str(),
		(sym_dir + "/screenColorCal_panelInfo.txt").c_str());
	Check(dijun_cie2015_check_panel_match(sym_dir.c_str(), wp_ok.c_str(), nullptr, 0u) != 0,
		"A2e: symlinked screenColorCal_panelInfo.txt rejected Fail-Closed");

	/* Valid CRLF sRGB & LF P3 LUTs */
	const std::string srgb_txt = MakeSyntheticLutText(950u, 980u, 960u, true);
	const std::string p3_txt = MakeSyntheticLutText(990u, 975u, 940u, false);
	Check(WriteTextFile(pdir + "/LUT_sRGB_D65_0.txt", srgb_txt), "A3: write synthetic LUT_sRGB_D65_0.txt");
	Check(WriteTextFile(pdir + "/LUT_P3_D65_0.txt", p3_txt), "A3b: write synthetic LUT_P3_D65_0.txt");

	auto *hw = new struct dijun_dpu_lut_3d_cfg();
	uint64_t h1 = 0ULL, h2 = 0ULL;
	int prof = 0, st = 0;
	Check(dijun_cie2015_load_for_gamut(pdir.c_str(), wp_ok.c_str(), 4, 0, hw, &h1, &prof, &st) == 0 &&
	      prof == DIJUN_CIE2015_PROFILE_SRGB_D65 && st == DIJUN_CIE2015_STATUS_ACTIVE && h1 != 0ULL,
		"A3c: sRGB D65 LUT loads cleanly with valid hash");
	bool pads_zero = true;
	for (uint32_t r = 0u; r < DIJUN_DPU_LUT_3D_ROWS; ++r) {
		const uint16_t *row = hw->lut_3d + r * DIJUN_DPU_LUT_3D_ROW_STRIDE;
		if (row[51] != 0u || row[52] != 0u || row[53] != 0u)
			pads_zero = false;
	}
	Check(pads_zero && sizeof(*hw) == 31216u, "A3d: 31,216 B layout has exact zero row padding");
	Check(dijun_cie2015_load_for_gamut(pdir.c_str(), wp_ok.c_str(), 6, 0, hw, &h2, &prof, &st) == 0 &&
	      prof == DIJUN_CIE2015_PROFILE_P3_D65 && h2 != h1,
		"A3e: P3 D65 LUT loads cleanly with distinct hash");

	/* Negative parser checks: truncated, extra line, blackout white=(0,0,0), bad grid, out-of-range */
	const std::string trunc_txt = MakeSyntheticLutText(950u, 950u, 950u, false, 1);
	const std::string extra_txt = srgb_txt + "4095\t4095\t4095\t4095\t4095\t4095\n";
	const std::string blackout_txt = MakeSyntheticLutText(950u, 950u, 950u, false, 0, true, false);
	const std::string badgrid_txt = MakeSyntheticLutText(950u, 950u, 950u, false, 0, false, true);
	Check(dijun_cie2015_parse_lut_text(trunc_txt.data(), trunc_txt.size(), hw, nullptr) == -EBADMSG,
		"A4a: 4912-line truncated LUT rejected");
	Check(dijun_cie2015_parse_lut_text(extra_txt.data(), extra_txt.size(), hw, nullptr) == -EBADMSG,
		"A4b: 4914-line oversized LUT rejected");
	Check(dijun_cie2015_parse_lut_text(blackout_txt.data(), blackout_txt.size(), hw, nullptr) == -EBADMSG,
		"A4c: anti-blackout white=(0,0,0) LUT rejected");
	Check(dijun_cie2015_parse_lut_text(badgrid_txt.data(), badgrid_txt.size(), hw, nullptr) == -EBADMSG,
		"A4d: corrupted grid coordinate LUT rejected");
	delete hw;
}

void TestSuiteBPostPq3dlut(const std::string &dir)
{
	const std::string pdir = dir + "/persist_ok";
	const std::string wp_ok = dir + "/wp_info_ok";
	const std::string wp_bad = dir + "/wp_info_mismatch";

	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_o2s_10modes = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 2000u;
	mock_set_now_ms(10000);

	struct dijun_vdi v {};
	v.settle_ms = 0u;
	Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "B0: init + power_on ok");
	Check(v.crtc_post_3dlut_prop == 152u && v.crtc_post_3dlut_en_prop == 153u,
		"B0b: DPU_CRTC_POSTPQ_3DLUT + EN props discovered");

	dijun_vdi_set_cie2015_paths(&v, pdir.c_str(), wp_ok.c_str());

	/* B1: SRGB activates 17x17x17 PostPQ 3DLUT and suppresses redundant fallback gamut_matrix
	 * in ONE single atomic commit (P2-3: zero transient double-commit). */
	const unsigned int commits_b1 = g_mock.commit_count;
	Check(dijun_vdi_set_color_gamut(&v, 4) == 0, "B1: set_color_gamut(SRGB) ok");
	Check(g_mock.commit_count == commits_b1 + 1u,
		"B1a-R2: SRGB gamut switch executes exactly ONE atomic commit (zero double-commit)");
	Check(v.post_3dlut_en == 1 && v.post_3dlut_blob != 0u &&
	      v.post_3dlut_dirty == 0 &&
	      v.cie2015_profile_active == DIJUN_CIE2015_PROFILE_SRGB_D65 &&
	      v.cie2015_last_status == DIJUN_CIE2015_STATUS_ACTIVE &&
	      g_mock.last_dsi_commit.post_3dlut_enable == 1u &&
	      g_mock.last_dsi_commit.post_3dlut_blob == v.post_3dlut_blob &&
	      g_mock.lut3d_blob_invalid_len_einvals == 0 &&
	      g_mock.lut3d_blob_invalid_pad_einvals == 0 &&
	      v.color_transform_en == 0,
		"B1b: CIE 2015 3DLUT active (31,216 B, zero pad err) & fallback gamut_matrix suppressed");

	/* B1e-R2 (P2-3): HDR bypass while SRGB CIE 2015 is active MUST NOT enable SDR gamut_matrix! */
	{
		struct dijun_vdi_hdr_meta_input srgb_hmeta {};
		srgb_hmeta.eotf = 2u;
		srgb_hmeta.max_lum = 1000.0f;
		srgb_hmeta.peak_nit = 1000u;
		Check(dijun_vdi_set_hdr_metadata(&v, &srgb_hmeta) == 0, "B1e-R2: enter HDR on SRGB");
		(void)dijun_vdi_refresh_color_postpq(&v);
		Check(v.post_3dlut_hdr_bypassed == 1 &&
		      v.post_3dlut_dirty == 0 &&
		      v.color_transform_en == 0 &&
		      g_mock.last_dsi_commit.post_3dlut_enable == 0u &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 0u,
			"B1e-R2: HDR bypass on SRGB disables 3DLUT without enabling SDR gamut_matrix");
		dijun_vdi_clear_hdr_metadata(&v);
		(void)dijun_vdi_refresh_color_postpq(&v);
		Check(v.post_3dlut_hdr_bypassed == 0 &&
		      v.post_3dlut_dirty == 0 &&
		      v.color_transform_en == 0 &&
		      g_mock.last_dsi_commit.post_3dlut_enable == 1u &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 0u,
			"B1f-R2: leaving HDR on SRGB restores 3DLUT cleanly");
	}

	/* B1c: Color transform matrix still composes on MUL_MATRIX alongside active PostPQ 3DLUT */
	const float warm[9] = { 1.0f, 0.0f, 0.0f, 0.0f, 0.92f, 0.0f, 0.0f, 0.0f, 0.80f };
	Check(dijun_vdi_set_color_transform(&v, warm, 9u) == 0 &&
	      v.color_transform_en == 1 && v.post_3dlut_en == 1 &&
	      g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
	      g_mock.last_dsi_commit.post_3dlut_enable == 1u,
		"B1c: transform_matrix coexists with CIE 2015 PostPQ 3DLUT");
	Check(dijun_vdi_set_color_transform(&v, nullptr, 0u) == 0, "B1d: clear color transform");

	/* B2: Re-applying identical SRGB hits 64-bit hash cache with zero new CREATEPROPBLOB */
	const int creates_before = g_mock.lut3d_blob_create_count;
	const uint32_t hits_before = v.post_3dlut_blob_cache_hits;
	Check(dijun_vdi_set_color_gamut(&v, 4) == 0 &&
	      g_mock.lut3d_blob_create_count == creates_before &&
	      v.post_3dlut_blob_cache_hits == hits_before + 1u,
		"B2: identical CIE 2015 3DLUT hits hash cache (zero duplicate blob)");

	/* B3: Switch SRGB -> DISPLAY_P3 creates new blob and destroys old blob (no leak)
	 * in ONE single atomic commit (zero double-commit). */
	const uint32_t srgb_blob = v.post_3dlut_blob;
	const int live_before = g_mock.live_blob_count;
	const unsigned int commits_b3 = g_mock.commit_count;
	Check(dijun_vdi_set_color_gamut(&v, 6) == 0 &&
	      g_mock.commit_count == commits_b3 + 1u &&
	      v.post_3dlut_blob != 0u && v.post_3dlut_blob != srgb_blob &&
	      v.cie2015_profile_active == DIJUN_CIE2015_PROFILE_P3_D65 &&
	      g_mock.live_blob_count == live_before,
		"B3: SRGB -> DISPLAY_P3 swaps blob in 1 commit cleanly with zero blob leak");

	/* B4: HDR metadata bypasses PostPQ 3DLUT (EN=0), clearing HDR restores it */
	struct dijun_vdi_hdr_meta_input hmeta {};
	hmeta.eotf = 2u;
	hmeta.max_lum = 1000.0f;
	hmeta.peak_nit = 1000u;
	Check(dijun_vdi_set_hdr_metadata(&v, &hmeta) == 0, "B4: enter HDR");
	(void)dijun_vdi_refresh_color_postpq(&v);
	(void)dijun_vdi_flush_deferred_postpq(&v, 1);
	Check(v.post_3dlut_hdr_bypassed == 1 && g_mock.last_dsi_commit.post_3dlut_enable == 0u,
		"B4b: HDR bypasses PostPQ 3DLUT (EN=0)");
	dijun_vdi_clear_hdr_metadata(&v);
	(void)dijun_vdi_refresh_color_postpq(&v);
	(void)dijun_vdi_flush_deferred_postpq(&v, 1);
	Check(v.post_3dlut_hdr_bypassed == 0 && g_mock.last_dsi_commit.post_3dlut_enable == 1u,
		"B4c: leaving HDR restores PostPQ 3DLUT (EN=1)");

	/* B5: NATIVE(0) disables PostPQ 3DLUT and destroys blob */
	Check(dijun_vdi_set_color_gamut(&v, 0) == 0 &&
	      v.post_3dlut_en == 0 && v.post_3dlut_blob == 0u &&
	      g_mock.last_dsi_commit.post_3dlut_enable == 0u,
		"B5: NATIVE gamut disables PostPQ 3DLUT");

	/* B6: Panel mismatch Fail-Closed -> falls back cleanly to sRGB 3x4 gamut matrix */
	dijun_vdi_set_cie2015_paths(&v, pdir.c_str(), wp_bad.c_str());
	Check(dijun_vdi_set_color_gamut(&v, 4) == 0 &&
	      v.post_3dlut_en == 0 &&
	      v.cie2015_last_status == DIJUN_CIE2015_STATUS_PANEL_MISMATCH &&
	      v.cie2015_fallback_count >= 1u &&
	      v.color_transform_en == 1 &&
	      g_mock.last_dsi_commit.mul_matrix_enable == 1u,
		"B6: panel mismatch fails closed and activates fallback sRGB 3x4 PostPQ matrix");

	/* B6b-R2 (P2-3): HDR enter/leave bypasses & restores fallback sRGB gamut matrix even when
	 * transform_matrix_active == 1 (e.g. warm color temp active alongside sRGB fallback) */
	{
		Check(dijun_vdi_set_color_transform(&v, warm, 9u) == 0 &&
		      v.transform_matrix_active == 1 && v.gamut_matrix_active == 1 &&
		      v.gamut_hdr_bypassed == 0,
			"B6b-R2a: arm warm transform + sRGB fallback gamut matrix");
		const struct dijun_dpu_post_matrix_3x4_cfg sdr_composed = v.color_transform_cfg;
		Check(dijun_vdi_set_hdr_metadata(&v, &hmeta) == 0, "B6b-R2b: enter HDR");
		(void)dijun_vdi_refresh_color_postpq(&v);
		(void)dijun_vdi_flush_deferred_postpq(&v, 1);
		Check(v.gamut_hdr_bypassed == 1 && v.color_transform_en == 1 &&
		      std::memcmp(&v.color_transform_cfg, &v.transform_matrix_cfg,
		                  sizeof(v.transform_matrix_cfg)) == 0 &&
		      std::memcmp(&v.color_transform_cfg, &sdr_composed, sizeof(sdr_composed)) != 0,
			"B6b-R2c: HDR bypasses SDR sRGB gamut shrink while keeping warm transform matrix");
		dijun_vdi_clear_hdr_metadata(&v);
		(void)dijun_vdi_refresh_color_postpq(&v);
		(void)dijun_vdi_flush_deferred_postpq(&v, 1);
		Check(v.gamut_hdr_bypassed == 0 && v.color_transform_en == 1 &&
		      std::memcmp(&v.color_transform_cfg, &sdr_composed, sizeof(sdr_composed)) == 0,
			"B6b-R2d: leaving HDR restores composed transform * sRGB gamut matrix");
		Check(dijun_vdi_set_color_transform(&v, nullptr, 0u) == 0,
			"B6b-R2e: clear warm transform after HDR bypass check");
	}

	/* B7c-R2 (P2-3): Valid long wp_info containing 8 internal zeros is NOT rejected */
	{
		char norm_long[64] {};
		char norm_zero8[64] {};
		char norm_zero16[64] {};
		Check(dijun_cie2015_normalize_panel_id("0xA1B200000000C3D4\n", norm_long, sizeof(norm_long)) == 0 &&
		      std::strcmp(norm_long, "a1b200000000c3d4") == 0,
			"B7c-R2: valid long wp_info with 8 internal zeros accepted");
		Check(dijun_cie2015_normalize_panel_id("00000000\n", norm_zero8, sizeof(norm_zero8)) == -EBADMSG &&
		      dijun_cie2015_normalize_panel_id("0000000000000000\n", norm_zero16, sizeof(norm_zero16)) == -EBADMSG,
			"B7c-R2: all-zero wp_info sentinels still rejected Fail-Closed");
	}

	/* B7: Re-enable valid CIE 2015 then verify deferred post_3dlut_dirty clears on frame commit */
	dijun_vdi_set_cie2015_paths(&v, pdir.c_str(), wp_ok.c_str());
	Check(dijun_vdi_set_color_gamut(&v, 4) == 0 && v.post_3dlut_blob != 0u, "B7: re-activate CIE 2015");
	{
		const std::string fb_p3_path = dir + "/fb_p3_dirty.bin";
		int fd_p3 = CreateLinearRgbaFile(fb_p3_path, 1440u, 3200u, 16u, 16u, 16u, 821u, 230u, 30u, 16u, 16u, 16u);
		Check(fd_p3 >= 0, "B7b-R2: create frame for post_3dlut_dirty clear");
		struct dijun_vdi_client_buffer cbuf {};
		cbuf.fd = fd_p3;
		cbuf.width = 1440;
		cbuf.height = 3200;
		cbuf.stride = 1440 * 4;
		cbuf.format = 12;
		int32_t pf = -1;
		/* Commit 1st frame to enter real active frame stream */
		Check(dijun_vdi_commit_client_ex(&v, &cbuf, -1, DRM_FORMAT_MOD_LINEAR, &pf) == 0,
			"B7b-R2: 1st client frame establishes active stream");
		if (pf >= 0) { dijun_vdi_close_owned_fence(pf); pf = -1; }
		Check(dijun_vdi_set_color_gamut(&v, 6) == 0 && v.post_3dlut_dirty == 1,
			"B7b-R2: active frame stream defers post_3dlut_dirty=1");
		/* Commit 2nd frame -> MUST flush PostPQ 3DLUT and clear post_3dlut_dirty=0 */
		Check(dijun_vdi_commit_client_ex(&v, &cbuf, -1, DRM_FORMAT_MOD_LINEAR, &pf) == 0 &&
		      v.post_3dlut_dirty == 0 && g_mock.last_dsi_commit.post_3dlut_enable == 1u,
			"B7b-R2: client frame commit flushes and clears post_3dlut_dirty=0");
		if (pf >= 0) dijun_vdi_close_owned_fence(pf);
		::close(fd_p3);
		(void)::unlink(fb_p3_path.c_str());
	}
	dijun_vdi_fini(&v);
	Check(g_mock.live_blob_count == 0, "B7b: dijun_vdi_fini destroys PostPQ 3DLUT blob (live_blob_count==0)");

	/* B8: Kernel without DPU_CRTC_POSTPQ_3DLUT props fails closed safely to 3x4 gamut matrix */
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.mock_omit_post_3dlut_props = 1;
	g_mock.mock_mi_disp_param_present = 1;
	mock_set_now_ms(12000);
	struct dijun_vdi v2 {};
	v2.settle_ms = 0u;
	Check(dijun_vdi_init(&v2) == 0 && dijun_vdi_power_on(&v2) == 0, "B8: init without 3DLUT props");
	dijun_vdi_set_cie2015_paths(&v2, pdir.c_str(), wp_ok.c_str());
	Check(dijun_vdi_set_color_gamut(&v2, 4) == 0 &&
	      v2.post_3dlut_en == 0 &&
	      v2.cie2015_last_status == DIJUN_CIE2015_STATUS_NO_DRM_PROP &&
	      v2.color_transform_en == 1 &&
	      g_mock.lut3d_blob_create_count == 0,
		"B8b: absent DRM 3DLUT prop fails closed without creating blob");
	dijun_vdi_fini(&v2);
}

void TestSuiteCMiDispCtrl()
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_o2s_10modes = 1;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.mi_disp_feat_present = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 0u;
	mock_set_now_ms(20000);

	struct dijun_vdi v {};
	v.settle_ms = 0u;
	v.bootanim_window_closed = 1; /* Keep BRI == 0 deterministic without cold-boot boost */
	Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "C0: init + power_on ok");

	/* C1: Strict out-of-range rejection */
	Check(dijun_vdi_set_mi_disp_dc(&v, 2) == -EINVAL &&
	      dijun_vdi_set_mi_disp_dc_backlight(&v, 16384u) == -EINVAL &&
	      dijun_vdi_set_mi_disp_gir_policy(&v, 9u) == -EINVAL &&
	      dijun_vdi_set_mi_disp_dbi_raw(&v, 1u) == -EINVAL &&
	      dijun_vdi_set_mi_disp_dbi_raw(&v, 19u) == -EINVAL &&
	      dijun_vdi_set_mi_disp_dbi_raw(&v, 53u) == -EINVAL &&
	      g_mock.mock_mi_dc_writes == 0 && g_mock.mock_mi_dc_bl_writes == 0 &&
	      g_mock.mock_mi_gir_writes == 0 && g_mock.mock_mi_dbi_writes == 0,
		"C1: invalid DC/DC_BACKLIGHT/GIR/DBI values strictly rejected with -EINVAL (zero writes)");

	/* C2: DC(8) & DC_BACKLIGHT(18) gated on BRI > 0 and panel ON */
	Check(dijun_vdi_set_mi_disp_dc(&v, 1) == 0 &&
	      g_mock.mock_mi_dc_writes == 0 && v.mi_disp_ctrl.dc_hw_active == 0u,
		"C2a: DC=1 while BRI==0 emits zero ON writes");
	Check(dijun_vdi_backlight_set_for_vdi(&v, 10000u) == 0 &&
	      v.mi_disp_ctrl.dc_hw_active == 1u &&
	      g_mock.mock_mi_dc_last == 1 &&
	      g_mock.mock_mi_dc_bl_writes >= 1 &&
	      g_mock.mock_mi_dc_bl_last == static_cast<int32_t>(g_mock.backlight_hw),
		"C2b: BRI>0 activates DC(8)=1 and DC_BACKLIGHT(18)=hw_bl");
	Check(dijun_vdi_set_mi_disp_dc_backlight(&v, 1200u) == 0 &&
	      g_mock.mock_mi_dc_bl_last == 1200,
		"C2c: explicit DC_BACKLIGHT(18) updates cleanly");
	Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
	      v.mi_disp_ctrl.dc_hw_active == 0u &&
	      g_mock.mock_mi_dc_last == 0 &&
	      g_mock.mock_mi_dc_bl_last == 0,
		"C2d: BRI==0 cleanly resets DC(8)=0 and DC_BACKLIGHT(18)=0");

	/* C3: GIR(19) AUTO_BL low-brightness hysteresis around DBV 411..460 */
	Check(dijun_vdi_set_mi_disp_dc(&v, 0) == 0 &&
	      dijun_vdi_set_mi_disp_gir_policy(&v, DIJUN_MI_DISP_GIR_POLICY_AUTO_BL) == 0,
		"C3a: arm GIR AUTO_BL");
	/* Map level 2000 -> low DBV (~200 <= 411) */
	Check(dijun_vdi_backlight_set_for_vdi(&v, 2000u) == 0 &&
	      g_mock.backlight_hw <= DIJUN_MI_DISP_GIR_LOW_BL_ON_DBV &&
	      v.mi_disp_ctrl.gir_hw_active == 1u && g_mock.mock_mi_gir_last == 1,
		"C3b: low DBV (<=411) turns GIR(19) ON");
	/* Raise into hysteresis band (~435, between 411 and 460) -> must stay ON */
	const uint32_t hyst_level = dijun_vdi_backlight_map_from_hw(435u, DIJUN_BL_AUTO_MAX);
	Check(dijun_vdi_backlight_set_for_vdi(&v, hyst_level) == 0 &&
	      g_mock.backlight_hw > 411u && g_mock.backlight_hw <= 460u &&
	      v.mi_disp_ctrl.gir_hw_active == 1u,
		"C3c: rising inside 411..460 hysteresis band holds GIR ON");
	/* Raise above 460 -> turns OFF */
	Check(dijun_vdi_backlight_set_for_vdi(&v, 10000u) == 0 &&
	      g_mock.backlight_hw > 460u &&
	      v.mi_disp_ctrl.gir_hw_active == 0u && g_mock.mock_mi_gir_last == 0,
		"C3d: high DBV (>460) turns GIR(19) OFF");
	/* Drop back into 411..460 -> stays OFF (hysteresis prevents chatter) */
	Check(dijun_vdi_backlight_set_for_vdi(&v, hyst_level) == 0 &&
	      v.mi_disp_ctrl.gir_hw_active == 0u,
		"C3e: falling inside 411..460 hysteresis band holds GIR OFF");

	/* C4: DBI(20) O2S_PANEL_PA 5-band thermal drift compensation + 2C hysteresis + power sync */
	Check(dijun_vdi_set_mi_disp_dbi_enable(&v, 1) == 0, "C4a: enable DBI");
	Check(dijun_vdi_update_mi_disp_dbi_temp(&v, 28) == 0 && v.mi_disp_ctrl.dbi_hw_val == 0u,
		"C4b: 28C -> DBI OFF (0)");
	Check(dijun_vdi_update_mi_disp_dbi_temp(&v, 32) == 0 && g_mock.mock_mi_dbi_last == 32,
		"C4c: 32C -> DBI band 32");
	Check(dijun_vdi_update_mi_disp_dbi_temp(&v, 31) == 0 && g_mock.mock_mi_dbi_last == 32,
		"C4d: 31C holds band 32 (2C hysteresis)");
	Check(dijun_vdi_update_mi_disp_dbi_temp(&v, 29) == 0 && g_mock.mock_mi_dbi_last == 0,
		"C4e: 29C drops cleanly to DBI OFF (0)");
	Check(dijun_vdi_update_mi_disp_dbi_temp(&v, 36) == 0 && g_mock.mock_mi_dbi_last == 36 &&
	      dijun_vdi_update_mi_disp_dbi_temp(&v, 40) == 0 && g_mock.mock_mi_dbi_last == 40 &&
	      dijun_vdi_update_mi_disp_dbi_temp(&v, 45) == 0 && g_mock.mock_mi_dbi_last == 45 &&
	      dijun_vdi_update_mi_disp_dbi_temp(&v, 43) == 0 && g_mock.mock_mi_dbi_last == 45 &&
	      dijun_vdi_update_mi_disp_dbi_temp(&v, 42) == 0 && g_mock.mock_mi_dbi_last == 40,
		"C4f: DBI 36/40/45 bands & 43C hold / 42C drop match O2S_PANEL_PA");
	Check(dijun_vdi_power_off(&v) == 0 && g_mock.mock_mi_dbi_last == 0 &&
	      v.mi_disp_ctrl.dbi_hw_val == 0u,
		"C4g: power_off resets DBI(20) to 0");
	Check(dijun_vdi_power_on(&v) == 0 && g_mock.mock_mi_dbi_last == 40 &&
	      v.mi_disp_ctrl.dbi_hw_val == 40u,
		"C4h: power_on automatically restores DBI(20) band 40");

	/* C5: Unsupported errno latches bit once without spam */
	g_mock.mock_mi_disp_param_errno = EOPNOTSUPP;
	const int gir_before = g_mock.mock_mi_gir_writes;
	Check(dijun_vdi_set_mi_disp_gir_policy(&v, DIJUN_MI_DISP_GIR_POLICY_ON) == 0 &&
	      (v.mi_disp_feat_unsupported_mask & DIJUN_MI_DISP_LATCH_GIR) != 0u &&
	      g_mock.mock_mi_gir_writes == gir_before,
		"C5: -EOPNOTSUPP latches DIJUN_MI_DISP_LATCH_GIR cleanly");
	g_mock.mock_mi_disp_param_errno = 0;

	/* C6: Fallback to /dev/mi_display/disp_feature ioctl when sysfs disp_param is absent */
	g_mock.mock_mi_disp_param_present = 0;
	g_mock.mock_mi_doze_present = 0;
	const int ioctl_before = g_mock.mi_disp_feat_calls;
	Check(dijun_vdi_update_mi_disp_dbi_temp(&v, 46) == 0 &&
	      g_mock.mi_disp_feat_calls == ioctl_before + 1 &&
	      g_mock.mock_mi_dbi_last == 45,
		"C6: ioctl fallback emits DBI(20)=45 when disp_param sysfs unavailable");

	dijun_vdi_fini(&v);
}

void TestSuiteDAlsRoiProducerAndTsan(const std::string &dir)
{
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_o2s_10modes = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 4095u;
	mock_set_now_ms(30000);
	mock_set_now_ns(30000ULL * 1000000ULL);

	const std::string shm_path = dir + "/als_cwb_roi.bin";
	const std::string fb_white_path = dir + "/fb_white.bin";
	const std::string fb_red_path = dir + "/fb_red.bin";
	const std::string fb_black_path = dir + "/fb_black.bin";

	int fd_white = CreateLinearRgbaFile(fb_white_path, 1440u, 3200u, 0u, 0u, 0u, 821u, 230u, 30u, 255u, 255u, 255u);
	int fd_red = CreateLinearRgbaFile(fb_red_path, 1440u, 3200u, 0u, 0u, 0u, 821u, 230u, 30u, 255u, 0u, 0u);
	int fd_black = CreateLinearRgbaFile(fb_black_path, 1440u, 3200u, 255u, 255u, 255u, 821u, 230u, 30u, 0u, 0u, 0u);
	Check(fd_white >= 0 && fd_red >= 0 && fd_black >= 0, "D0: create synthetic 1440x3200 linear RGB buffers");

	struct dijun_vdi v {};
	v.settle_ms = 0u;
	Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "D0b: init + power_on ok");
	Check(dijun_vdi_backlight_set_for_vdi(&v, 25000u) == 0, "D0c: set backlight ok");

	dijun_vdi_als_roi_set_paths(&v, shm_path.c_str(), nullptr);
	dijun_vdi_als_roi_set_enabled(&v, 1);

	/* D0-R2 (P0-1 + P2-7): Verify cross-namespace default path, mode 0644, and checked-in conf template */
	Check(std::strcmp(DIJUN_ALS_CWB_ROI_PATH, "/data/vendor/dijun/als_cwb_roi.bin") == 0,
		"D0-R2: DIJUN_ALS_CWB_ROI_PATH unified to /data/vendor/dijun/als_cwb_roi.bin");
	{
		char abs_tmpl[512] {};
		struct stat tst {};
		if (::realpath("bsp/display-vdi/configs/als_cwb_roi.conf", abs_tmpl) != nullptr &&
		    ::stat(abs_tmpl, &tst) == 0) {
			uint8_t en = 1u;
			uint16_t cx = 0u, cy = 0u, rad = 0u;
			Check(tst.st_size > 0 && tst.st_size <= 511 &&
			      dijun_als_roi_parse_conf_file(abs_tmpl, &en, &cx, &cy, &rad) == 0 &&
			      en == 1u && cx == 821u && cy == 230u && rad == 30u,
				"D0-R2 (P2-7 + b000028 T3): checked-in als_cwb_roi.conf parses cleanly (<=511B, enable=1, 821,230,r30)");
		}
	}

	/* D1: Linear RGB commit publishes valid 64B seqlock white ROI */
	struct dijun_vdi_client_buffer buf {};
	buf.fd = fd_white;
	buf.width = 1440;
	buf.height = 3200;
	buf.stride = 1440 * 4;
	buf.format = 12; /* OHOS PIXEL_FMT_RGBA_8888 -> DRM_FORMAT_ABGR8888 */
	int32_t pf = -1;
	Check(dijun_vdi_commit_client_ex(&v, &buf, -1, DRM_FORMAT_MOD_LINEAR, &pf) == 0, "D1: linear commit ok");
	if (pf >= 0) dijun_vdi_close_owned_fence(pf);
	{
		struct stat sst {};
		Check(::lstat(shm_path.c_str(), &sst) == 0 && (sst.st_mode & 0777) == 0644,
			"D1-R2 (P0-1): als_cwb_roi.bin created with mode 0644 for cross-namespace Sidecar read");
	}

	struct dijun_als_cwb_roi_v1 rec {};
	Check(v.als_roi.shm_page != nullptr &&
	      dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
	      (rec.flags & (DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR)) ==
	          (DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR) &&
	      rec.center_x == 821u && rec.center_y == 230u && rec.radius_px == 30u &&
	      rec.lin_r_q16 == 65536u && rec.lin_g_q16 == 65536u && rec.lin_b_q16 == 65536u &&
	      rec.dbv_raw == g_mock.backlight_hw,
		"D1b: white disk at (821,230) r=30 publishes exact 65536/65536/65536 + CRC32");

	/* D2: 10 Hz rate limit skips commit at +50 ms, publishes at +120 ms */
	const uint32_t seq1 = rec.seq;
	mock_set_now_ms(30050);
	mock_set_now_ns(30050ULL * 1000000ULL);
	buf.fd = fd_red;
	Check(dijun_vdi_commit_client_ex(&v, &buf, -1, DRM_FORMAT_MOD_LINEAR, &pf) == 0, "D2a: +50ms commit ok");
	if (pf >= 0) dijun_vdi_close_owned_fence(pf);
	Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
	      rec.seq == seq1 && v.als_roi.rate_skip_count == 1u,
		"D2b: +50ms commit skipped by <=10Hz rate limiter");

	mock_set_now_ms(30120);
	mock_set_now_ns(30120ULL * 1000000ULL);
	Check(dijun_vdi_commit_client_ex(&v, &buf, -1, DRM_FORMAT_MOD_LINEAR, &pf) == 0, "D2c: +120ms red commit ok");
	if (pf >= 0) dijun_vdi_close_owned_fence(pf);
	Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
	      rec.seq > seq1 &&
	      rec.lin_r_q16 == 65536u && rec.lin_g_q16 == 0u && rec.lin_b_q16 == 0u,
		"D2d: +120ms pure-red ROI publishes exact (65536, 0, 0)");

	/* D3: Black disk surrounded by white background -> exact (0, 0, 0) */
	mock_set_now_ms(30250);
	mock_set_now_ns(30250ULL * 1000000ULL);
	buf.fd = fd_black;
	Check(dijun_vdi_commit_client_ex(&v, &buf, -1, DRM_FORMAT_MOD_LINEAR, &pf) == 0, "D3a: black ROI commit ok");
	if (pf >= 0) dijun_vdi_close_owned_fence(pf);
	Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
	      rec.lin_r_q16 == 0u && rec.lin_g_q16 == 0u && rec.lin_b_q16 == 0u &&
	      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) != 0u,
		"D3b: black disk ROI publishes exact (0, 0, 0) with VALID=1");

	/* D4: AFBC without WB callback -> Fail-Closed clears VALID, commit still succeeds */
	mock_set_now_ms(30400);
	mock_set_now_ns(30400ULL * 1000000ULL);
	Check(dijun_vdi_commit_client_ex(&v, &buf, -1, DIJUN_MOD_AFBC_16x16_SPLIT_YTR, &pf) == 0,
		"D4a: AFBC commit succeeds without blocking");
	if (pf >= 0) dijun_vdi_close_owned_fence(pf);
	Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
	      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) == 0u &&
	      v.als_roi.afbc_failclosed_count >= 1u,
		"D4b: AFBC without WB callback fails closed (VALID cleared)");

	/* D5: AFBC WITH WB readback callback -> succeeds with SRC_WB */
	WbMockCtx wb_ctx {};
	dijun_vdi_als_roi_set_wb_callback(&v, MockWbReadbackCb, &wb_ctx);
	mock_set_now_ms(30550);
	mock_set_now_ns(30550ULL * 1000000ULL);
	Check(dijun_vdi_commit_client_ex(&v, &buf, -1, DIJUN_MOD_AFBC_16x16_SPLIT_YTR, &pf) == 0,
		"D5a: AFBC commit with WB callback ok");
	if (pf >= 0) dijun_vdi_close_owned_fence(pf);
	Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
	      (rec.flags & (DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_WB)) ==
	          (DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_WB) &&
	      rec.lin_r_q16 == 32768u && rec.lin_g_q16 == 16384u && rec.lin_b_q16 == 8192u &&
	      wb_ctx.calls == 1 && v.als_roi.wb_fallback_count == 1u,
		"D5b: WB fallback publishes VALID|SRC_WB cleanly");
	dijun_vdi_als_roi_set_wb_callback(&v, nullptr, nullptr);

	/* D6: High load (jank streak >= 2) and power_off clear VALID immediately */
	mock_set_now_ms(30700);
	mock_set_now_ns(30700ULL * 1000000ULL);
	v.frame_telemetry_jank_streak = 2u;
	buf.fd = fd_white;
	Check(dijun_vdi_commit_client_ex(&v, &buf, -1, DRM_FORMAT_MOD_LINEAR, &pf) == 0, "D6a: high-load commit ok");
	if (pf >= 0) dijun_vdi_close_owned_fence(pf);
	Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
	      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) == 0u,
		"D6b: high load (jank_streak>=2) pauses sampling and clears VALID");
	v.frame_telemetry_jank_streak = 0u;

	mock_set_now_ms(30850);
	mock_set_now_ns(30850ULL * 1000000ULL);
	Check(dijun_vdi_commit_client_ex(&v, &buf, -1, DRM_FORMAT_MOD_LINEAR, &pf) == 0, "D6c: resume linear commit");
	if (pf >= 0) dijun_vdi_close_owned_fence(pf);
	Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
	      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) != 0u, "D6d: VALID resumes when load clears");
	mock_set_now_ms(31000);
	mock_set_now_ns(31000ULL * 1000000ULL);
	Check(dijun_vdi_power_off(&v) == 0 &&
	      dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
	      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) == 0u,
		"D6e: power_off immediately clears VALID");

	/* D6f-R2 (P0-2): Direct dijun_vdi_commit_layers_fences multi-layer composition matrix */
	Check(dijun_vdi_power_on(&v) == 0, "D6f-R2: power_on for multi-layer commit matrix");
	{
		auto make_layer = [](uint32_t plane_idx, uint32_t lid, int fd, int32_t fmt,
				     uint32_t zpos, uint32_t alpha, uint32_t blend,
				     int32_t dx, int32_t dy, int32_t dw, int32_t dh,
				     uint32_t rot = DRM_MODE_ROTATE_0) {
			struct dijun_vdi_layer_commit lc {};
			lc.plane_index = plane_idx;
			lc.layer_id = lid;
			lc.fd = fd;
			lc.acquire_fence_fd = -1;
			lc.width = 1440;
			lc.height = 3200;
			lc.stride = 1440 * 4;
			lc.format = fmt;
			lc.modifier = DRM_FORMAT_MOD_LINEAR;
			lc.src_x = 0;
			lc.src_y = 0;
			lc.src_w = (dw > 0) ? dw : 1440;
			lc.src_h = (dh > 0) ? dh : 3200;
			lc.dst_x = dx;
			lc.dst_y = dy;
			lc.dst_w = (dw > 0) ? dw : 1440;
			lc.dst_h = (dh > 0) ? dh : 3200;
			lc.zpos = zpos;
			lc.alpha = alpha;
			lc.blend_mode = blend;
			static const int32_t kRchByPlane[4] = {
				DIJUN_RCH_V_1, DIJUN_RCH_G_0, DIJUN_RCH_G_2, DIJUN_RCH_V_2
			};
			lc.rotation = rot;
			lc.assigned_rch_id = kRchByPlane[plane_idx % 4u];
			return lc;
		};
		int32_t lpf = -1;
		int32_t lrf = -1;

		/* L1: Semi-transparent top layer (16-bit DRM alpha=255 << 65535) MUST Fail-Closed (NOT read black top!) */
		mock_set_now_ms(31200);
		mock_set_now_ns(31200ULL * 1000000ULL);
		struct dijun_vdi_layer_commit l_dim[2] = {
			make_layer(0u, 10u, fd_white, 12, 0u, 65535u, DRM_MODE_BLEND_PIXEL_NONE, 0, 0, 1440, 3200),
			make_layer(1u, 11u, fd_black, 12, 1u, 255u,   DRM_MODE_BLEND_PIXEL_NONE, 0, 0, 1440, 3200),
		};
		Check(dijun_vdi_commit_layers_fences(&v, l_dim, 2u, &lpf, &lrf) == 0,
			"D6f-L1a: commit_layers_fences with 16-bit alpha=255 overlay ok");
		if (lpf >= 0) { dijun_vdi_close_owned_fence(lpf); lpf = -1; }
		if (lrf >= 0) { dijun_vdi_close_owned_fence(lrf); lrf = -1; }
		Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
		      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) == 0u,
			"D6f-L1b: 16-bit alpha=255 top layer fails closed (VALID=0, not misread as opaque black)");

		/* L2: Full-screen alpha=65535 + RGBA8888 PREMULTIPLIED statusbar/round-corner overlay
		 * (also tested in reverse array order [zpos=1, zpos=0]) MUST Fail-Closed / use WB callback */
		mock_set_now_ms(31400);
		mock_set_now_ns(31400ULL * 1000000ULL);
		struct dijun_vdi_layer_commit l_premul[2] = {
			make_layer(1u, 12u, fd_black, 12 /* RGBA8888 */, 1u, 65535u, DRM_MODE_BLEND_PREMULTI,   0, 0, 1440, 3200),
			make_layer(0u, 10u, fd_white, 12 /* RGBA8888 */, 0u, 65535u, DRM_MODE_BLEND_PIXEL_NONE, 0, 0, 1440, 3200),
		};
		Check(dijun_vdi_commit_layers_fences(&v, l_premul, 2u, &lpf, &lrf) == 0,
			"D6f-L2a: commit_layers_fences with RGBA8888 PREMULTIPLIED overlay ok");
		if (lpf >= 0) { dijun_vdi_close_owned_fence(lpf); lpf = -1; }
		if (lrf >= 0) { dijun_vdi_close_owned_fence(lrf); lrf = -1; }
		Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
		      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) == 0u,
			"D6f-L2b: alpha=65535 RGBA8888 PREMULTIPLIED overlay fails closed (VALID=0)");

		/* L2c: Same PREMULTIPLIED overlay WITH WB callback -> invokes WB fallback */
		WbMockCtx wb_layer {};
		dijun_vdi_als_roi_set_wb_callback(&v, MockWbReadbackCb, &wb_layer);
		mock_set_now_ms(31600);
		mock_set_now_ns(31600ULL * 1000000ULL);
		Check(dijun_vdi_commit_layers_fences(&v, l_premul, 2u, &lpf, &lrf) == 0,
			"D6f-L2c: commit_layers_fences with PREMULTIPLIED + WB cb ok");
		if (lpf >= 0) { dijun_vdi_close_owned_fence(lpf); lpf = -1; }
		if (lrf >= 0) { dijun_vdi_close_owned_fence(lrf); lrf = -1; }
		Check(wb_layer.calls == 1 &&
		      dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
		      (rec.flags & (DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_WB)) ==
		          (DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_WB),
			"D6f-L2d: PREMULTIPLIED overlay routes to WB callback when registered");
		dijun_vdi_als_roi_set_wb_callback(&v, nullptr, nullptr);

		/* L3: Partial-coverage opaque top pill intersecting ROI [791..851] without full cover -> Fail-Closed */
		mock_set_now_ms(31800);
		mock_set_now_ns(31800ULL * 1000000ULL);
		struct dijun_vdi_layer_commit l_partial[2] = {
			make_layer(0u, 10u, fd_white, 12, 0u, 65535u, DRM_MODE_BLEND_PIXEL_NONE, 0, 0, 1440, 3200),
			make_layer(1u, 13u, fd_red,   12, 1u, 65535u, DRM_MODE_BLEND_PIXEL_NONE, 800, 200, 40, 40),
		};
		Check(dijun_vdi_commit_layers_fences(&v, l_partial, 2u, &lpf, &lrf) == 0,
			"D6f-L3a: commit_layers_fences with partial-ROI pill ok");
		if (lpf >= 0) { dijun_vdi_close_owned_fence(lpf); lpf = -1; }
		if (lrf >= 0) { dijun_vdi_close_owned_fence(lrf); lrf = -1; }
		Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
		      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) == 0u,
			"D6f-L3b: partial-coverage top layer fails closed (VALID=0)");

		/* L4: True full-cover opaque top layer (PIXEL_NONE, alpha=65535) above translucent bottom -> direct read OK */
		mock_set_now_ms(32000);
		mock_set_now_ns(32000ULL * 1000000ULL);
		v.post_3dlut_dirty = 1;
		struct dijun_vdi_layer_commit l_opaque[2] = {
			make_layer(0u, 10u, fd_black, 12, 0u, 32768u, DRM_MODE_BLEND_PREMULTI,   0, 0, 1440, 3200),
			make_layer(1u, 14u, fd_red,   12, 1u, 65535u, DRM_MODE_BLEND_PIXEL_NONE, 0, 0, 1440, 3200),
		};
		Check(dijun_vdi_commit_layers_fences(&v, l_opaque, 2u, &lpf, &lrf) == 0 &&
		      v.post_3dlut_dirty == 0,
			"D6f-L4a: commit_layers_fences opaque top ok & clears post_3dlut_dirty=0");
		if (lpf >= 0) { dijun_vdi_close_owned_fence(lpf); lpf = -1; }
		if (lrf >= 0) { dijun_vdi_close_owned_fence(lrf); lrf = -1; }
		Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
		      (rec.flags & (DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR)) ==
		          (DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR) &&
		      rec.lin_r_q16 == 65536u && rec.lin_g_q16 == 0u && rec.lin_b_q16 == 0u,
			"D6f-L4b: full-cover PIXEL_NONE alpha=65535 top layer reads exact red ROI");

		/* L5: True full-cover alpha-less format (PIXEL_FMT_RGBX_8888=11 -> XBGR8888) with PREMULTI -> direct read OK */
		mock_set_now_ms(32200);
		mock_set_now_ns(32200ULL * 1000000ULL);
		struct dijun_vdi_layer_commit l_xbgr[1] = {
			make_layer(0u, 15u, fd_white, 11 /* RGBX_8888 -> XBGR8888 */, 0u, 65535u, DRM_MODE_BLEND_PREMULTI, 0, 0, 1440, 3200),
		};
		Check(dijun_vdi_commit_layers_fences(&v, l_xbgr, 1u, &lpf, &lrf) == 0,
			"D6f-L5a: commit_layers_fences XBGR8888 full-cover ok");
		if (lpf >= 0) { dijun_vdi_close_owned_fence(lpf); lpf = -1; }
		if (lrf >= 0) { dijun_vdi_close_owned_fence(lrf); lrf = -1; }
		Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
		      (rec.flags & (DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR)) ==
		          (DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR) &&
		      rec.lin_r_q16 == 65536u && rec.lin_g_q16 == 65536u && rec.lin_b_q16 == 65536u,
			"D6f-L5b: alpha-less XBGR8888 full-cover reads exact white ROI even under PREMULTIPLIED");

		/* L6: Rotated / reflected top layers (ROTATE_90, ROTATE_0|REFLECT_X) MUST Fail-Closed
		 * while real HWC unrotated DRM_MODE_ROTATE_0 (1u) succeeds directly */
		mock_set_now_ms(32400);
		mock_set_now_ns(32400ULL * 1000000ULL);
		struct dijun_vdi_layer_commit l_rot90[1] = {
			make_layer(0u, 16u, fd_red, 12, 0u, 65535u, DRM_MODE_BLEND_PIXEL_NONE,
				0, 0, 1440, 3200, DRM_MODE_ROTATE_90),
		};
		Check(dijun_vdi_commit_layers_fences(&v, l_rot90, 1u, &lpf, &lrf) == 0,
			"D6f-L6a: commit_layers_fences with ROTATE_90 ok");
		if (lpf >= 0) { dijun_vdi_close_owned_fence(lpf); lpf = -1; }
		if (lrf >= 0) { dijun_vdi_close_owned_fence(lrf); lrf = -1; }
		Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
		      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) == 0u,
			"D6f-L6b: ROTATE_90 top layer fails closed (VALID=0)");

		mock_set_now_ms(32600);
		mock_set_now_ns(32600ULL * 1000000ULL);
		struct dijun_vdi_layer_commit l_refl[1] = {
			make_layer(0u, 17u, fd_red, 12, 0u, 65535u, DRM_MODE_BLEND_PIXEL_NONE,
				0, 0, 1440, 3200, DRM_MODE_ROTATE_0 | DRM_MODE_REFLECT_X),
		};
		Check(dijun_vdi_commit_layers_fences(&v, l_refl, 1u, &lpf, &lrf) == 0,
			"D6f-L6c: commit_layers_fences with ROTATE_0|REFLECT_X ok");
		if (lpf >= 0) { dijun_vdi_close_owned_fence(lpf); lpf = -1; }
		if (lrf >= 0) { dijun_vdi_close_owned_fence(lrf); lrf = -1; }
		Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
		      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) == 0u,
			"D6f-L6d: ROTATE_0|REFLECT_X top layer fails closed (VALID=0)");

		/* L7: Off-ROI HDR layer (below ROI y=230) MUST still pause ROI sampling (VALID=0) */
		mock_set_now_ms(32800);
		mock_set_now_ns(32800ULL * 1000000ULL);
		struct dijun_vdi_layer_commit l_offhdr[2] = {
			make_layer(0u, 10u, fd_white, 12, 0u, 65535u, DRM_MODE_BLEND_PIXEL_NONE, 0, 0, 1440, 3200),
			make_layer(1u, 18u, fd_red,   12, 1u, 65535u, DRM_MODE_BLEND_PIXEL_NONE, 0, 1200, 1440, 1000),
		};
		l_offhdr[1].is_hdr_layer = 1;
		Check(dijun_vdi_commit_layers_fences(&v, l_offhdr, 2u, &lpf, &lrf) == 0,
			"D6f-L7a: commit_layers_fences with off-ROI HDR layer ok");
		if (lpf >= 0) { dijun_vdi_close_owned_fence(lpf); lpf = -1; }
		if (lrf >= 0) { dijun_vdi_close_owned_fence(lrf); lrf = -1; }
		Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
		      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) == 0u,
			"D6f-L7b: off-ROI HDR layer pauses ALS ROI sampling (VALID=0)");

		/* L8: Translucent overlay just outside ROI right edge (x0=852 > roi_x1=851) does not
		 * block white opaque layer, while x0=851 touching ROI edge DOES Fail-Closed (VALID=0) */
		mock_set_now_ms(33000);
		mock_set_now_ns(33000ULL * 1000000ULL);
		struct dijun_vdi_layer_commit l_outside[2] = {
			make_layer(0u, 10u, fd_white, 12, 0u, 65535u, DRM_MODE_BLEND_PIXEL_NONE, 0, 0, 1440, 3200),
			make_layer(1u, 19u, fd_black, 12, 1u, 65535u, DRM_MODE_BLEND_PREMULTI, 852, 200, 100, 100),
		};
		Check(dijun_vdi_commit_layers_fences(&v, l_outside, 2u, &lpf, &lrf) == 0,
			"D6f-L8a: commit_layers_fences with non-overlapping overlay at x0=852 ok");
		if (lpf >= 0) { dijun_vdi_close_owned_fence(lpf); lpf = -1; }
		if (lrf >= 0) { dijun_vdi_close_owned_fence(lrf); lrf = -1; }
		Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
		      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) != 0u &&
		      rec.lin_r_q16 == 65536u && rec.lin_g_q16 == 65536u && rec.lin_b_q16 == 65536u,
			"D6f-L8b: non-overlapping overlay at x0=852 leaves opaque white ROI VALID=1");

		mock_set_now_ms(33200);
		mock_set_now_ns(33200ULL * 1000000ULL);
		struct dijun_vdi_layer_commit l_edge[2] = {
			make_layer(0u, 10u, fd_white, 12, 0u, 65535u, DRM_MODE_BLEND_PIXEL_NONE, 0, 0, 1440, 3200),
			make_layer(1u, 20u, fd_black, 12, 1u, 65535u, DRM_MODE_BLEND_PREMULTI, 851, 200, 100, 100),
		};
		Check(dijun_vdi_commit_layers_fences(&v, l_edge, 2u, &lpf, &lrf) == 0,
			"D6f-L8c: commit_layers_fences with ROI-edge-touching overlay at x0=851 ok");
		if (lpf >= 0) { dijun_vdi_close_owned_fence(lpf); lpf = -1; }
		if (lrf >= 0) { dijun_vdi_close_owned_fence(lrf); lrf = -1; }
		Check(dijun_als_cwb_read_seqlock(v.als_roi.shm_page, &rec) == 0 &&
		      (rec.flags & DIJUN_ALS_CWB_FLAG_VALID) == 0u,
			"D6f-L8d: translucent overlay touching ROI boundary x0=851 fails closed (VALID=0)");

		/* L9: Duplicate zpos layers are strictly rejected (-EINVAL) by commit_layers_fences */
		mock_set_now_ms(33400);
		mock_set_now_ns(33400ULL * 1000000ULL);
		struct dijun_vdi_layer_commit l_dupz[2] = {
			make_layer(0u, 21u, fd_white, 12, 2u, 65535u, DRM_MODE_BLEND_PIXEL_NONE, 0, 0, 1440, 3200),
			make_layer(1u, 22u, fd_red,   12, 2u, 65535u, DRM_MODE_BLEND_PIXEL_NONE, 0, 0, 1440, 3200),
		};
		Check(dijun_vdi_commit_layers_fences(&v, l_dupz, 2u, &lpf, &lrf) == -EINVAL,
			"D6f-L9: duplicate zpos layers rejected upstream with -EINVAL");
	}
	mock_set_now_ns(0ULL);

	/* D7: Concurrent lockless seqlock TSan stress test (2000 writes vs reader thread) */
	struct dijun_als_cwb_roi_v1 shared_slot {};
	std::atomic<bool> done { false };
	std::atomic<int> bad_crc { 0 };
	std::atomic<int> good_reads { 0 };
	std::thread writer([&]() {
		for (uint32_t k = 1u; k <= 2000u; ++k) {
			struct dijun_als_cwb_roi_v1 w {};
			w.flags = DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR;
			w.center_x = 821u;
			w.center_y = 230u;
			w.radius_px = 30u;
			w.dbv_raw = static_cast<uint16_t>(k % 16384u);
			w.mono_ts_ns = 1000000ULL * k;
			w.lin_r_q16 = (k * 31u) % 65537u;
			w.lin_g_q16 = (k * 17u) % 65537u;
			w.lin_b_q16 = (k * 13u) % 65537u;
			dijun_als_cwb_write_seqlock(&shared_slot, &w);
		}
		done.store(true, std::memory_order_release);
	});
	std::thread reader([&]() {
		while (!done.load(std::memory_order_acquire)) {
			struct dijun_als_cwb_roi_v1 r {};
			int rc = dijun_als_cwb_read_seqlock(&shared_slot, &r);
			if (rc == 0) {
				if (r.center_x != 821u || r.center_y != 230u)
					bad_crc.fetch_add(1, std::memory_order_relaxed);
				good_reads.fetch_add(1, std::memory_order_relaxed);
			} else if (rc == -EBADMSG) {
				bad_crc.fetch_add(1, std::memory_order_relaxed);
			}
		}
	});
	writer.join();
	reader.join();
	Check(bad_crc.load() == 0 && good_reads.load() >= 1,
		"D7: concurrent seqlock stress has zero torn reads / zero CRC errors / zero TSan races");

	/* D8-R2 (P1-1): Reader retries transient CRC mismatch and returns -EBADMSG on persistent corruption */
	{
		struct dijun_als_cwb_roi_v1 corrupt_slot {};
		struct dijun_als_cwb_roi_v1 w {};
		struct dijun_als_cwb_roi_v1 r {};
		w.flags = DIJUN_ALS_CWB_FLAG_VALID | DIJUN_ALS_CWB_FLAG_SRC_LINEAR;
		w.center_x = 821u;
		w.center_y = 230u;
		w.radius_px = 30u;
		w.dbv_raw = 4095u;
		w.mono_ts_ns = 9000000ULL;
		w.lin_r_q16 = 32768u;
		w.lin_g_q16 = 32768u;
		w.lin_b_q16 = 32768u;
		dijun_als_cwb_write_seqlock(&corrupt_slot, &w);
		uint32_t *cw = reinterpret_cast<uint32_t *>(&corrupt_slot);
		__atomic_store_n(&cw[5], __atomic_load_n(&cw[5], __ATOMIC_RELAXED) ^ 0xDEADBEEFu, __ATOMIC_RELEASE);
		Check(dijun_als_cwb_read_seqlock(&corrupt_slot, &r) == -EBADMSG,
			"D8a-R2: persistent CRC32 mismatch returns -EBADMSG after retry budget exhausted");

		/* High-concurrency tear + heal stress: writer alternates valid writes while injecting brief
		 * torn-payload windows; reader MUST retry and never observe a bogus struct or false CRC failure. */
		dijun_als_cwb_write_seqlock(&corrupt_slot, &w);
		std::atomic<bool> tear_done { false };
		std::atomic<int> tear_recovered { 0 };
		std::atomic<int> tear_corrupt { 0 };
		std::thread tear_writer([&]() {
			for (uint32_t k = 1u; k <= 4000u; ++k) {
				struct dijun_als_cwb_roi_v1 nw = w;
				nw.mono_ts_ns = 9000000ULL + k;
				nw.lin_r_q16 = (k * 257u) % 65537u;
				nw.lin_g_q16 = nw.lin_r_q16;
				nw.lin_b_q16 = nw.lin_r_q16;
				dijun_als_cwb_write_seqlock(&corrupt_slot, &nw);
			}
			tear_done.store(true, std::memory_order_release);
		});
		std::thread tear_reader([&]() {
			while (!tear_done.load(std::memory_order_acquire)) {
				struct dijun_als_cwb_roi_v1 out {};
				int rc = dijun_als_cwb_read_seqlock(&corrupt_slot, &out);
				if (rc == 0) {
					if (out.lin_r_q16 != out.lin_g_q16 || out.lin_r_q16 != out.lin_b_q16)
						tear_corrupt.fetch_add(1, std::memory_order_relaxed);
					tear_recovered.fetch_add(1, std::memory_order_relaxed);
				} else if (rc == -EBADMSG) {
					tear_corrupt.fetch_add(1, std::memory_order_relaxed);
				}
			}
		});
		tear_writer.join();
		tear_reader.join();
		Check(tear_corrupt.load() == 0 && tear_recovered.load() >= 1,
			"D8b-R2: 4000-write concurrent seqlock stress has zero field tears and zero -EBADMSG");

		/* D8c-R2: Explicit transient even-seq CRC corruption + immediate heal stress.
		 * Reader MUST NEVER return rc==0 with inconsistent fields and MUST recover valid reads. */
		dijun_als_cwb_write_seqlock(&corrupt_slot, &w);
		std::atomic<bool> crc_done { false };
		std::atomic<int> crc_ok_reads { 0 };
		std::atomic<int> crc_bogus_ok { 0 };
		std::thread crc_writer([&]() {
			for (uint32_t k = 1u; k <= 2000u; ++k) {
				struct dijun_als_cwb_roi_v1 nw = w;
				nw.mono_ts_ns = 12000000ULL + k;
				nw.lin_r_q16 = (k * 131u) % 65537u;
				nw.lin_g_q16 = nw.lin_r_q16;
				nw.lin_b_q16 = nw.lin_r_q16;
				/* Briefly corrupt payload word on an even seq (genuine CRC mismatch) */
				uint32_t orig = __atomic_load_n(&cw[5], __ATOMIC_RELAXED);
				__atomic_store_n(&cw[5], orig ^ 0xA5A55A5Au, __ATOMIC_RELEASE);
				/* Immediately heal via full seqlock write */
				dijun_als_cwb_write_seqlock(&corrupt_slot, &nw);
			}
			crc_done.store(true, std::memory_order_release);
		});
		std::thread crc_reader([&]() {
			while (!crc_done.load(std::memory_order_acquire)) {
				struct dijun_als_cwb_roi_v1 out {};
				int rc = dijun_als_cwb_read_seqlock(&corrupt_slot, &out);
				if (rc == 0) {
					if (out.lin_r_q16 != out.lin_g_q16 || out.lin_r_q16 != out.lin_b_q16 ||
					    out.center_x != 821u || out.center_y != 230u)
						crc_bogus_ok.fetch_add(1, std::memory_order_relaxed);
					crc_ok_reads.fetch_add(1, std::memory_order_relaxed);
				}
			}
		});
		crc_writer.join();
		crc_reader.join();
		Check(crc_bogus_ok.load() == 0 && crc_ok_reads.load() >= 1,
			"D8c-R2: transient even-seq CRC corruption + heal yields zero bogus reads and clean recovery");
	}

	dijun_vdi_fini(&v);
	::close(fd_white);
	::close(fd_red);
	::close(fd_black);
	(void)::unlink(shm_path.c_str());
	(void)::unlink(fb_white_path.c_str());
	(void)::unlink(fb_red_path.c_str());
	(void)::unlink(fb_black_path.c_str());
}

void CleanupDirFiles(const std::string &dir)
{
	const char *files[] = {
		"/persist_ok/screenColorCal_panelInfo.txt",
		"/persist_ok/LUT_sRGB_D65_0.txt",
		"/persist_ok/LUT_P3_D65_0.txt",
		"/persist_sym/screenColorCal_panelInfo.txt",
		"/wp_info_ok",
		"/wp_info_mismatch",
		"/wp_info_zero",
	};
	for (const char *f : files)
		(void)::unlink((dir + f).c_str());
	(void)::rmdir((dir + "/persist_ok").c_str());
	(void)::rmdir((dir + "/persist_sym").c_str());
	(void)::rmdir(dir.c_str());
}

} // namespace

int main()
{
	const char *tmp = std::getenv("TMPDIR");
	std::string base_dir;
	if (tmp != nullptr && tmp[0] == '/') {
		base_dir = tmp;
	} else {
		char cwd[512] {};
		base_dir = (::getcwd(cwd, sizeof(cwd)) != nullptr && cwd[0] == '/') ? std::string(cwd) : std::string("/tmp");
	}
	const std::string dir = base_dir + "/r8_r10_1d_disp_" + std::to_string(::getpid());
	(void)::mkdir(dir.c_str(), 0755);

	TestSuiteACie2015Parser(dir);
	TestSuiteBPostPq3dlut(dir);
	TestSuiteCMiDispCtrl();
	TestSuiteDAlsRoiProducerAndTsan(dir);
	CleanupDirFiles(dir);

	std::printf("R8_R10_STAGE1D_DISP pass=%d fail=%d\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
