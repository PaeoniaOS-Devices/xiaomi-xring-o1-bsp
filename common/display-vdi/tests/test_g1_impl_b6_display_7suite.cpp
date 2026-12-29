/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_g1_impl_b6_display_7suite.cpp - Comprehensive 3-mode verification suite
 * (Normal + ASan+UBSan+LSan + TSan) for dijun Wave G1-IMPL (Decision 1AB:
 * Wave H2 B-6 display advanced 7-suite pure OSS + reversible SEEDED asset split).
 *
 * Covers:
 *   - ABI zero-break check on struct dijun_color_effect_state (80 B) & new flags
 *   - TV-1: TrueTone v2 (Mired 2D bilinear, cubic PCC, W_ref/W_mode, dual-ALS,
 *           2000ms touch freeze, 12-zone hysteresis, 4s/12s quadratic smoothing)
 *   - TV-2: PaperMode + Classic EyeCare (paperCoeff1, real cct_pcc.txt, WP inv < 1e-9)
 *   - TV-3: Qingshan 3DLUT EyeCare (PureRed/MidGray/PureBlue, gray exempt, level<50)
 *   - TV-4: Rhythm EyeCare (24h 5-zone, dark mode, 4s midpoint, steady Q12, 10-step fade)
 *   - TV-5: SRE CIE 1976 Lab/LCH (skin-tone Delta=0 exempt & cyan boost)
 *   - TV-6: AdaptiveHDR 12-state (PrepqLut 4/6/8, 2.0s debounce) & SRE hist (0x500f140f)
 *   - o2s SDR2HDR histogram (excl {0,253..255}, 0.08/0.10, 41/51/59, 2-frame debounce)
 *   - PCC 7-matrix cascade order, CSC 4095 vs MUL 4096, PostPQ Dither(0x73)
 *   - Xiaomi Multi-Screen Same-Color 0-LSB lossless passthrough on real miLut_2.txt
 *   - Wave A-W2 Widevine L1 protected-layer -EACCES gate across PrePQ/asset/hist paths
 *   - mi_disp latch bits (6/7/8), board_sensor_temp 25000/251 mC, 16ms APL_DIMMING(36),
 *     silent unhandled GAMUT(32)/COLORMODE_NOTIFY(33)/SPATIAL_DAP_STATUS(34)
 *   - Reversible SEEDED <-> oss_analytic asset modes, ACAD fuzzy blend + log10 0.9x hyst,
 *     symlink/prefix/CRC/blackout/traversal Fail-Closed rejection, NaN/Inf guards & fd_delta==0.
 */
#include <atomic>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits>
#include <string>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "dijun_b6_assets.h"
#include "dijun_cie2015_3dlut.h"
#include "dijun_color_state.h"
#include "dijun_drm.h"
#include "dijun_eyecare_sre_3dlut.h"
#include "dijun_hist_sdr2hdr.h"
#include "dijun_mi_disp_ctrl.h"
#include "dijun_sys.h"
#include "dijun_truetone_rhythm.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void Check(bool cond, const char *label)
{
	g_checks.fetch_add(1, std::memory_order_relaxed);
	if (cond) {
		std::printf("PASS %s\n", label);
	} else {
		g_fails.fetch_add(1, std::memory_order_relaxed);
		std::printf("FAIL %s\n", label);
	}
}

int CountOpenFds(void)
{
	DIR *dir = opendir("/proc/self/fd");
	if (!dir)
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

std::string ResolveAssetsDir(void)
{
	const char *env = std::getenv("DIJUN_TEST_ASSETS_DIR");
	if (env && env[0] != '\0')
		return std::string(env);
	return "configs/o2s_42_02_0a";
}

std::string MakeTempDir(void)
{
	const char *base = std::getenv("TMPDIR");
	if (!base || base[0] == '\0')
		base = ".";
	std::string tmpl = std::string(base) + "/dijun_g1_impl_XXXXXX";
	std::vector<char> buf(tmpl.begin(), tmpl.end());
	buf.push_back('\0');
	char *res = mkdtemp(buf.data());
	return res ? std::string(res) : std::string();
}

void WriteBytes(const std::string &path, const void *data, size_t len)
{
	int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0)
		return;
	size_t off = 0u;
	const uint8_t *p = static_cast<const uint8_t *>(data);
	while (off < len) {
		ssize_t w = write(fd, p + off, len - off);
		if (w <= 0)
			break;
		off += static_cast<size_t>(w);
	}
	close(fd);
}

void RemoveTempFile(const std::string &path)
{
	(void)unlink(path.c_str());
}

bool CopyFile(const std::string &src, const std::string &dst)
{
	int sfd = open(src.c_str(), O_RDONLY | O_CLOEXEC);
	if (sfd < 0)
		return false;
	struct stat st{};
	if (fstat(sfd, &st) != 0 || st.st_size <= 0) {
		close(sfd);
		return false;
	}
	std::vector<uint8_t> buf(static_cast<size_t>(st.st_size));
	size_t got = 0u;
	while (got < buf.size()) {
		ssize_t r = read(sfd, buf.data() + got, buf.size() - got);
		if (r <= 0)
			break;
		got += static_cast<size_t>(r);
	}
	close(sfd);
	if (got != buf.size())
		return false;
	WriteBytes(dst, buf.data(), buf.size());
	return true;
}

struct MockBoardOpsCtx {
	int dbi_emits = 0;
	uint32_t last_dbi = 0;
	int apl_emits = 0;
	uint32_t last_apl = 0;
	int other_emits = 0;
};

int MockBoardEmit(void *user, uint32_t feat_id, uint32_t val, uint32_t latch_bit)
{
	auto *c = static_cast<MockBoardOpsCtx *>(user);
	(void)latch_bit;
	if (feat_id == DIJUN_DISP_FEATURE_DBI) {
		c->dbi_emits++;
		c->last_dbi = val;
	} else if (feat_id == DIJUN_DISP_FEATURE_APL_DIMMING) {
		c->apl_emits++;
		c->last_apl = val;
	} else {
		c->other_emits++;
	}
	return 0;
}

} // namespace

int main()
{
	int fdStart = CountOpenFds();
	std::string assetsDir = ResolveAssetsDir();

	/* 1. ABI & new flag bits */
	{
		struct dijun_color_effect_state st{};
		st.magic = DIJUN_COLOR_STATE_MAGIC;
		st.version = DIJUN_COLOR_STATE_VERSION;
		st.flags = DIJUN_COLOR_FLAG_RHYTHM_EYECARE | DIJUN_COLOR_FLAG_QINGSHAN_3DLUT;
		st.matrix[0] = 4096;
		st.matrix[4] = 4096;
		st.matrix[8] = 4096;
		st.crc32 = dijun_color_state_crc32(&st);
		Check(sizeof(st) == 80u &&
		      offsetof(struct dijun_color_effect_state, crc32) == 72u &&
		      DIJUN_COLOR_FLAG_RHYTHM_EYECARE == (1u << 5) &&
		      DIJUN_COLOR_FLAG_QINGSHAN_3DLUT == (1u << 6) &&
		      dijun_color_state_is_valid(&st) == 1,
		      "ABI-1: dijun_color_effect_state==80B & new flags (1<<5,1<<6) valid");
	}

	/* Load real o2s cct_pcc.txt */
	struct dijun_cct_pcc_table cctTbl{};
	uint16_t cctMatQ12[DIJUN_B6_CCT_PCC_LEVELS][3]{};
	std::string cctPath = assetsDir + "/cct_pcc.txt";
	Check(dijun_cct_pcc_load_file(cctPath.c_str(), &cctTbl) == 0 && cctTbl.loaded == 1u,
	      "ASSET-0: load real o2s cct_pcc.txt (101 levels 3000K..8000K)");
	dijun_cct_pcc_to_matrix_q12(&cctTbl, cctMatQ12);

	/* 2. TV-1: TrueTone v2 exact golden vector + dynamic state machine */
	{
		double trcct = 0.0, tcct = 0.0;
		int lowLux = -1;
		Check(dijun_tt2_target_cct_from_als(750.0, 3500.0, &trcct, &tcct, &lowLux) == 0 &&
		      lowLux == 0 &&
		      std::fabs(trcct - 179.280000) < 1e-4 &&
		      std::fabs(tcct - 5577.867) < 0.02,
		      "TV-1a: TrueTone v2 Mired bilinear (750lux, 3500K) -> 179.280 / 5577.867K");

		struct dijun_pcc_cascade_input in{};
		in.truetone_en = 1u;
		in.lux_fused = 750.0f;
		in.cct_ambient_k = 3500.0f;
		in.ref_wp_12b[0] = 4037u; in.ref_wp_12b[1] = 4052u; in.ref_wp_12b[2] = 4085u;
		in.mode_wp_12b[0] = 4095u; in.mode_wp_12b[1] = 4039u; in.mode_wp_12b[2] = 3943u;
		int32_t q12[9]{};
		Check(dijun_b6_eval_pcc_cascade_q12(&in, cctMatQ12, q12) == 0 &&
		      std::abs(q12[0] - 4096) <= 1 && std::abs(q12[4] - 3939) <= 1 &&
		      std::abs(q12[8] - 3810) <= 1 &&
		      q12[1] == 0 && q12[2] == 0 && q12[3] == 0 &&
		      q12[5] == 0 && q12[6] == 0 && q12[7] == 0,
		      "TV-1b: TrueTone v2 Q12 MULMatrix [4096,0,0, 0,3939,0, 0,0,3810] <= 1 LSB");

		/* Dual-ALS fusion */
		double fl = 0.0, fc = 0.0;
		int usedBack = -1;
		Check(dijun_truetone_fuse_dual_als(200.0, 4000.0, 500.0, 6200.0, 100.0, 1.0,
		      &fl, &fc, &usedBack) == 0 && usedBack == 1 && fc == 6200.0 &&
		      dijun_truetone_fuse_dual_als(500.0, 4100.0, 50.0, 6200.0, 300.0, 1.0,
		      &fl, &fc, &usedBack) == 0 && usedBack == 0 && fc == 4100.0,
		      "TV-1c: TrueTone dual-ALS front/back selection rule");

		/* Touch 2000ms freeze + 12-zone hysteresis + 12s low-lux slow curve */
		struct dijun_truetone_v2_state ts{};
		dijun_tt2_state_init(&ts);
		dijun_tt2_handle_touch(&ts, 1, 1000ULL);
		double curCct = 0.0;
		Check(dijun_tt2_submit_als(&ts, 750.0, 3500.0, 1200ULL, &curCct) == 0,
		      "TV-1d: Touch down freezes CCT update");
		dijun_tt2_handle_touch(&ts, 0, 2000ULL);
		Check(dijun_tt2_submit_als(&ts, 750.0, 3500.0, 3999ULL, &curCct) == 0 &&
		      dijun_tt2_submit_als(&ts, 750.0, 3500.0, 4000ULL, &curCct) == 1,
		      "TV-1e: Touch release holds 2000ms anti-jump freeze then unlocks");
		Check(dijun_tt2_hysteresis_k(5000.0) == 230.0 &&
		      dijun_tt2_hysteresis_k(5100.0) == 250.0 &&
		      dijun_tt2_hysteresis_k(7500.0) == 450.0,
		      "TV-1f: 12-zone hysteresis table (230K..450K)");
		/* Low-lux <50 locks 5700K & 12s slow curve */
		dijun_tt2_state_init(&ts);
		ts.cur_cct_k = 6900.0;
		ts.last_cct_k = 6900.0;
		Check(dijun_tt2_submit_als(&ts, 20.0, 3000.0, 1000ULL, &curCct) == 1 &&
		      ts.low_lux_mode == 1u && ts.transition_slow_12s == 1u &&
		      ts.target_cct_k == 5700.0 &&
		      std::fabs(dijun_tt2_step_transition(&ts, 7000ULL) - 6000.0) < 0.01 &&
		      std::fabs(dijun_tt2_step_transition(&ts, 13000ULL) - 5700.0) < 0.01 &&
		      ts.transition_slow_12s == 0u,
		      "TV-1g: Low-lux (<50) locks 5700K with 12s quadratic slow curve");

		/* P1-1: Exiting low-lux (<50 -> >=50) MUST ALSO use 12s slow curve */
		Check(dijun_tt2_submit_als(&ts, 750.0, 3500.0, 14000ULL, &curCct) == 1 &&
		      ts.low_lux_mode == 0u && ts.transition_slow_12s == 1u &&
		      std::fabs(ts.target_cct_k - 5577.867) < 0.01 &&
		      std::fabs(dijun_tt2_step_transition(&ts, 18000ULL) - ts.target_cct_k) > 10.0 &&
		      ts.transitioning == 1u &&
		      std::fabs(dijun_tt2_step_transition(&ts, 26000ULL) - ts.target_cct_k) < 0.01 &&
		      ts.transitioning == 0u && ts.transition_slow_12s == 0u,
		      "TV-1g2 (P1-1): Exiting low-lux also runs 12s slow curve until completion");

		/* P2-1: Touch release at now_ms == 0 still enforces 2000ms anti-jump freeze */
		dijun_tt2_state_init(&ts);
		dijun_tt2_handle_touch(&ts, 1, 0ULL);
		dijun_tt2_handle_touch(&ts, 0, 0ULL);
		Check(ts.touch_release_valid == 1u &&
		      dijun_tt2_submit_als(&ts, 750.0, 3500.0, 1999ULL, &curCct) == 0 &&
		      dijun_tt2_submit_als(&ts, 750.0, 3500.0, 2000ULL, &curCct) == 1,
		      "TV-1e2 (P2-1): Touch release at now_ms==0 still holds 2000ms freeze");

		/* 20-step mode white-point lerp */
		uint16_t tgtWp[3] = { 4095u, 4039u, 3943u };
		double lerped[3]{};
		dijun_tt2_begin_mode_wp_lerp(&ts, tgtWp);
		for (int s = 0; s < 20; s++)
			dijun_tt2_step_mode_wp_lerp(&ts, lerped);
		Check(std::fabs(lerped[1] - 4039.0) < 1e-6 && std::fabs(lerped[2] - 3943.0) < 1e-6,
		      "TV-1h: Mode white-point 20-step linear interpolation converges");
	}

	/* 3. TV-2: PaperMode + Classic EyeCare + white-point invariance < 1e-9 */
	{
		struct dijun_pcc_cascade_input in{};
		in.paper_mode = 1u;
		in.classic_eyecare_en = 1u;
		in.classic_eyecare_cct_k = 4800u;
		in.mode_wp_12b[0] = 4095u; in.mode_wp_12b[1] = 4039u; in.mode_wp_12b[2] = 3943u;

		double mD[9]{}, dComp[3]{}, pcc[3]{};
		Check(dijun_b6_find_cct_pcc_double(cctMatQ12, 4800.0, pcc) == 0 &&
		      dijun_papermode_build_matrix(1u, 1u, 4800.0, in.mode_wp_12b, cctMatQ12, mD, dComp) == 0,
		      "TV-2a: PaperMode+EyeCare build matrix succeeds");

		double maxWpErr = 0.0;
		for (int i = 0; i < 3; i++) {
			double got = mD[i * 3 + 0] * 4095.0 + mD[i * 3 + 1] * 4039.0 + mD[i * 3 + 2] * 3943.0;
			double want = pcc[i] * static_cast<double>(in.mode_wp_12b[i]);
			maxWpErr = std::fmax(maxWpErr, std::fabs(got - want));
		}
		int32_t q12[9]{};
		const int32_t wantQ12[9] = { 2825, 1079, 214, 527, 2945, 137, 211, 707, 1721 };
		bool q12Ok = (dijun_b6_eval_pcc_cascade_q12(&in, cctMatQ12, q12) == 0);
		for (int k = 0; k < 9; k++)
			if (std::abs(q12[k] - wantQ12[k]) > 1)
				q12Ok = false;
		Check(q12Ok && maxWpErr < 1e-9 &&
		      std::fabs(dComp[0] - 1.005544) < 1e-3 &&
		      std::fabs(dComp[1] - 0.881212) < 1e-3 &&
		      std::fabs(dComp[2] - 0.644507) < 1e-3,
		      "TV-2b: PaperMode Q12 [2825..1721] <= 1 LSB & WP invariance err < 1e-9");
	}

	/* 4. TV-3: Qingshan 3DLUT EyeCare (PureRed, MidGray, PureBlue + gray exempt + level<50) */
	{
		std::vector<uint16_t> lut(DIJUN_B6_3DLUT_VALUES, 0u);
		/* idx 1 = PureRed, idx 307 = gray diagonal, idx 2 = MidGray, idx 3 = PureBlue */
		lut[1u * 3u + 0u] = 4095u; lut[1u * 3u + 1u] = 0u;    lut[1u * 3u + 2u] = 0u;
		lut[2u * 3u + 0u] = 2048u; lut[2u * 3u + 1u] = 2048u; lut[2u * 3u + 2u] = 2048u;
		lut[3u * 3u + 0u] = 0u;    lut[3u * 3u + 1u] = 0u;    lut[3u * 3u + 2u] = 4095u;
		lut[307u * 3u + 0u] = 2048u; lut[307u * 3u + 1u] = 2048u; lut[307u * 3u + 2u] = 2048u;
		lut[4912u * 3u + 0u] = 4095u; lut[4912u * 3u + 1u] = 4095u; lut[4912u * 3u + 2u] = 4095u;

		Check(dijun_b6_transform_3dlut_inplace(lut.data(), 0u, 0.0f, 1u, 150u, 1u, cctMatQ12) == 0 &&
		      std::abs(static_cast<int>(lut[1u * 3u + 0u]) - 4094) <= 1 &&
		      lut[1u * 3u + 1u] == 0u && lut[1u * 3u + 2u] == 0u &&
		      std::abs(static_cast<int>(lut[2u * 3u + 0u]) - 2047) <= 1 &&
		      std::abs(static_cast<int>(lut[2u * 3u + 1u]) - 1942) <= 1 &&
		      std::abs(static_cast<int>(lut[2u * 3u + 2u]) - 1703) <= 1 &&
		      lut[3u * 3u + 0u] == 0u && lut[3u * 3u + 1u] == 0u &&
		      std::abs(static_cast<int>(lut[3u * 3u + 2u]) - 3353) <= 1 &&
		      lut[307u * 3u + 0u] == 2048u && lut[307u * 3u + 1u] == 2048u &&
		      lut[307u * 3u + 2u] == 2048u,
		      "TV-3a: Qingshan 3DLUT PureRed/MidGray/PureBlue exact & idx%307==0 gray exempt");

		/* level < 50 linear blend */
		std::vector<uint16_t> lut25(DIJUN_B6_3DLUT_VALUES, 0u);
		std::vector<uint16_t> lut50(DIJUN_B6_3DLUT_VALUES, 0u);
		lut25[3u * 3u + 2u] = 4095u;
		lut50[3u * 3u + 2u] = 4095u;
		Check(dijun_3dlut_apply_qingshan_eyecare(lut25.data(), 25u, 0u, cctMatQ12) == 0 &&
		      dijun_3dlut_apply_qingshan_eyecare(lut50.data(), 50u, 0u, cctMatQ12) == 0 &&
		      lut25[3u * 3u + 2u] > lut50[3u * 3u + 2u] && lut25[3u * 3u + 2u] < 4095u,
		      "TV-3b: Qingshan level=25 linearly blends between identity and level=50");
	}

	/* 5. TV-4: Rhythm EyeCare */
	{
		double tgtCct = 0.0, darkCct = 0.0;
		Check(dijun_rhythm_target_cct(21.5, 2u, 0u, &tgtCct) == 0 &&
		      std::fabs(tgtCct - 4500.0) < 1e-6 &&
		      dijun_rhythm_target_cct(21.5, 2u, 1u, &darkCct) == 0 &&
		      std::fabs(darkCct - 6500.0) < 1e-6,
		      "TV-4a: Rhythm EyeCare 21.5h reading=4500K & dark_mode=6500K");
		double midCct = dijun_b6_quad_smooth_cct(6500.0, 4500.0, 2.0, 0);
		double endCct = dijun_b6_quad_smooth_cct(6500.0, 4500.0, 4.0, 0);
		Check(std::fabs(midCct - 5455.928) < 1e-3 && std::fabs(endCct - 4500.0) < 1e-6,
		      "TV-4b: Rhythm 4s quadratic smooth mid=5455.928K end=4500.000K");

		struct dijun_pcc_cascade_input in{};
		in.rhythm_en = 1u;
		in.rhythm_app_type = 2u;
		in.local_hour_24 = 21.5f;
		int32_t q12[9]{};
		double rhyFade0[9]{}, rhyFade5[9]{}, rhyFade10[9]{};
		Check(dijun_b6_eval_pcc_cascade_q12(&in, cctMatQ12, q12) == 0 &&
		      std::abs(q12[0] - 4095) <= 1 && std::abs(q12[4] - 3689) <= 1 &&
		      std::abs(q12[8] - 3057) <= 1 &&
		      dijun_rhythm_build_pcc_matrix(4500.0, 0u, rhyFade0) == 0 &&
		      dijun_rhythm_build_pcc_matrix(4500.0, 5u, rhyFade5) == 0 &&
		      dijun_rhythm_build_pcc_matrix(4500.0, 10u, rhyFade10) == 0 &&
		      std::fabs(rhyFade0[8] - 1.0) < 1e-9 &&
		      rhyFade5[8] < 1.0 && rhyFade5[8] > rhyFade10[8],
		      "TV-4c: Rhythm steady Q12 [4095,3689,3057] <= 1 LSB & 10-step fade");
	}

	/* 6. TV-5: SRE CIE 1976 Lab/LCH skin-tone protection & cyan boost */
	{
		std::vector<uint16_t> lut(DIJUN_B6_3DLUT_VALUES, 0u);
		/* Case 5a: skin tone */
		lut[0] = 3200u; lut[1] = 2400u; lut[2] = 1800u;
		/* Case 5b: cyan */
		lut[3] = 800u;  lut[4] = 3200u; lut[5] = 3600u;
		Check(dijun_b6_transform_3dlut_inplace(lut.data(), 1u, 2.0f, 0u, 0u, 0u, cctMatQ12) == 0 &&
		      lut[0] == 3200u && lut[1] == 2400u && lut[2] == 1800u &&
		      lut[3] == 0u &&
		      std::abs(static_cast<int>(lut[4]) - 3218) <= 1 &&
		      std::abs(static_cast<int>(lut[5]) - 3626) <= 1,
		      "TV-5: SRE Lab/LCH skin Delta=0 exempt & cyan -> (0,3218,3626) <= 1 LSB");
	}

	/* 7. TV-6: AdaptiveHDR 12-state + SRE histogram 0x500f140f + o2s SDR2HDR */
	{
		struct dijun_hist_sdr2hdr_ctx hc{};
		Check(dijun_hist_sdr2hdr_init(&hc) == 0, "TV-6.0: init hist_sdr2hdr o2s defaults");
		dijun_adaptive_hdr_set_config(&hc, nullptr, 1);
		int id4 = -1, id6 = -1, id8 = -1, idLow = -1;
		Check(dijun_b6_select_prepq_hdr_lut(&hc, 0u, 1u, 2500u, 8000u, &id4) == 1 && id4 == 4 &&
		      dijun_b6_select_prepq_hdr_lut(&hc, 0u, 2u, 100u, 8000u, &id6) == 1 && id6 == 6 &&
		      dijun_b6_select_prepq_hdr_lut(&hc, 0u, 1u, 100u, 2000u, &id8) == 1 && id8 == 8 &&
		      dijun_b6_select_prepq_hdr_lut(&hc, 0u, 1u, 100u, 500u, &idLow) == 0 && idLow == -1,
		      "TV-6a: AdaptiveHDR 12-state PrepqLutId = 4 / 6 / 8 & low-DBV bypass");

		/* 2.0s debounce */
		int idDeb = -1;
		Check(dijun_b6_select_prepq_hdr_lut_timed(&hc, 0u, 1u, 2500u, 8000u, 1000ull, 0, &idDeb) == 1 &&
		      idDeb == 4 &&
		      dijun_b6_select_prepq_hdr_lut_timed(&hc, 0u, 1u, 100u, 2000u, 1500ull, 0, &idDeb) == 1 &&
		      idDeb == 4 &&
		      dijun_b6_select_prepq_hdr_lut_timed(&hc, 0u, 1u, 100u, 2000u, 3499ull, 0, &idDeb) == 1 &&
		      idDeb == 4 &&
		      dijun_b6_select_prepq_hdr_lut_timed(&hc, 0u, 1u, 100u, 2000u, 3500ull, 0, &idDeb) == 1 &&
		      idDeb == 8,
		      "TV-6a2: AdaptiveHDR 2.0s debounce holds then transitions at +2000ms");

		/* Wave A-W2 Widevine L1 DRM gate */
		int idDrm = 99;
		Check(dijun_b6_select_prepq_hdr_lut(&hc, 1u, 1u, 2500u, 8000u, &idDrm) == -EACCES &&
		      idDrm == -1,
		      "DRM-1: dijun_b6_select_prepq_hdr_lut rejects protected layer (-EACCES)");

		/* TV-6b: SRE histogram 0x500f140f */
		uint32_t h[256] = {0};
		h[0] = 50000u; h[15] = 30000u; h[40] = 40000u;
		h[65] = 30000u; h[120] = 100000u; h[255] = 10000u;
		struct dijun_b6_sre_hist_state ss{};
		uint32_t packed = 0u;
		Check(dijun_b6_compute_sre_histogram(h, &ss, &packed) == 1 &&
		      ss.last_sre_use == 200000ULL && packed == 0x500f140fu,
		      "TV-6b: SRE histogram packer -> 0x500f140f (exact bit match)");

		uint32_t hHiWhite[256] = {0};
		hHiWhite[120] = 30000u; hHiWhite[255] = 70000u; /* 70% > 64% */
		uint32_t pHold = 0u;
		Check(dijun_b6_compute_sre_histogram(hHiWhite, &ss, &pHold) == 0 &&
		      pHold == 0x500f140fu,
		      "TV-6b2: SRE rejects h[255]/total > 0.64 and holds stable value");

		/* o2s SDR2HDR decision tree + 2-frame debounce */
		uint32_t hBin2[256] = {0};
		hBin2[35] = 30000u; hBin2[80] = 70000u; /* h1=0, h2=0.30>0.10, w=66.5>=51 -> bin 2 */
		struct dijun_hist_metrics hm{};
		Check(dijun_hist_analyze_256_o2s(hBin2, 0u, &hm) == 0 && hm.o2s_contrast_bin == 2u,
		      "TV-6c: o2s SDR2HDR decision tree classifies bin 2");
		dijun_hist_sdr2hdr_set_enabled(&hc, 1);
		Check(dijun_hist_sdr2hdr_ingest_o2s(&hc, hBin2, 1000ull, 0, nullptr) == 0 &&
		      dijun_hist_sdr2hdr_ingest_o2s(&hc, hBin2, 1100ull, 0, nullptr) == 1 &&
		      hc.target_bin == 2u && hc.transition_total == 30u,
		      "TV-6d: o2s SDR2HDR 2-frame debounce & 0->2 30-step transition");
		dijun_hist_sdr2hdr_fini(&hc);
	}

	/* 8. PCC cascade order, CSC 4095 vs MUL 4096 & 0-LSB Xiaomi Multi-Screen Same-Color */
	{
		std::string lut2Path = assetsDir + "/miLut_2.txt";
		struct dijun_dpu_lut_3d_cfg hwBase{}, hwB6Off{};
		uint64_t hBase = 0ULL, hB6Off = 0ULL;
		uint16_t refWp[3]{};
		Check(dijun_cie2015_load_lut_file(lut2Path.c_str(), &hwBase, &hBase) == 0 &&
		      dijun_cie2015_load_lut_file_b6(lut2Path.c_str(), 0u, 0.0f, 0u, 0u, 0u,
		          cctMatQ12, &hwB6Off, &hB6Off) == 0 &&
		      std::memcmp(&hwBase, &hwB6Off, sizeof(hwBase)) == 0 &&
		      hBase == hB6Off &&
		      dijun_cie2015_extract_ref_wp_12b(&hwBase, refWp) == 0 &&
		      refWp[0] == 4046u && refWp[1] == 4060u && refWp[2] == 4095u,
		      "SAME-COLOR-0LSB: miLut_2.txt 0-LSB bit-exact passthrough & W_ref extract");

		/* CSC 4095 vs MUL 4096 & combined cascade */
		struct dijun_pcc_cascade_input in{};
		in.paper_mode = 1u;
		in.classic_eyecare_en = 1u;
		in.classic_eyecare_cct_k = 5000u;
		in.truetone_en = 1u;
		in.lux_fused = 500.0f;
		in.cct_ambient_k = 4000.0f;
		in.rhythm_en = 1u;
		in.rhythm_app_type = 0u;
		in.local_hour_24 = 22.0f;
		std::memcpy(in.ref_wp_12b, refWp, sizeof(refWp));
		in.mode_wp_12b[0] = 4095u; in.mode_wp_12b[1] = 4039u; in.mode_wp_12b[2] = 3943u;
		int32_t qMul[9]{}, qCsc[9]{};
		double ev20k = 0.0, ev98k = 0.0;
		Check(dijun_b6_eval_pcc_cascade_q12_ex(&in, cctMatQ12, nullptr, nullptr, 10u, 0,
		          qMul, &ev20k, &ev98k) == 0 &&
		      dijun_b6_eval_pcc_cascade_q12_ex(&in, cctMatQ12, nullptr, nullptr, 10u, 1,
		          qCsc, nullptr, nullptr) == 0 &&
		      ev20k > 0.0 && ev98k > 0.0 && qCsc[0] <= qMul[0],
		      "PCC-CASCADE: combined 7-matrix safe, CSC(4095) <= MUL(4096) & telemetry");
	}

	/* 9. mi_disp control bits, 25000mC/251mC board_sensor_temp, 16ms APL_DIMMING(36) & silent unhandled */
	{
		struct dijun_mi_disp_ctrl_state st{};
		MockBoardOpsCtx ctx{};
		struct dijun_mi_disp_ctrl_ops ops{ MockBoardEmit, nullptr };
		Check(DIJUN_MI_DISP_LATCH_APL_DIMMING == (1u << 6) &&
		      DIJUN_MI_DISP_LATCH_HBM == (1u << 7) &&
		      DIJUN_MI_DISP_LATCH_FLAT_MODE == (1u << 8) &&
		      dijun_mi_disp_is_unhandled_kernel_feat(DIJUN_DISP_FEATURE_GAMUT) == 1 &&
		      dijun_mi_disp_is_unhandled_kernel_feat(DIJUN_DISP_FEATURE_COLORMODE_NOTIFY) == 1 &&
		      dijun_mi_disp_is_unhandled_kernel_feat(DIJUN_DISP_FEATURE_SPATIAL_DAP_STATUS) == 1 &&
		      dijun_mi_disp_ctrl_validate_param(DIJUN_DISP_FEATURE_APL_DIMMING, 254u) == 0 &&
		      dijun_mi_disp_ctrl_validate_param(DIJUN_DISP_FEATURE_APL_DIMMING, 255u) == -EINVAL,
		      "MIDISP-1: latch bits 6/7/8, unhandled 32/33/34 & APL_DIMMING bounds");

		Check(dijun_mi_disp_ctrl_update_board_temp_mc(&st, 24999, 1, &ops, &ctx) == 0 &&
		      ctx.last_dbi == 20u && st.apl_target_val == 0u &&
		      dijun_mi_disp_ctrl_update_board_temp_mc(&st, 25200, 1, &ops, &ctx) == 0 &&
		      ctx.last_dbi == 20u &&
		      dijun_mi_disp_ctrl_update_board_temp_mc(&st, 25251, 1, &ops, &ctx) == 0 &&
		      ctx.last_dbi == 25u && st.apl_target_val == 254u &&
		      dijun_mi_disp_ctrl_update_board_temp_mc(&st, 24800, 1, &ops, &ctx) == 0 &&
		      ctx.last_dbi == 25u &&
		      dijun_mi_disp_ctrl_update_board_temp_mc(&st, 24749, 1, &ops, &ctx) == 0 &&
		      ctx.last_dbi == 20u && st.apl_target_val == 0u,
		      "MIDISP-2: board_sensor_temp 25000mC/251mC hysteresis -> DBI 20/25");

		/* APL 16ms step including now_ms == 0 boundary */
		Check(dijun_mi_disp_ctrl_step_apl_dimming(&st, 0ULL, 1, &ops, &ctx) == 1 &&
		      st.apl_cur_val == 253u &&
		      dijun_mi_disp_ctrl_step_apl_dimming(&st, 10ULL, 1, &ops, &ctx) == 0 &&
		      st.apl_cur_val == 253u &&
		      dijun_mi_disp_ctrl_step_apl_dimming(&st, 16ULL, 1, &ops, &ctx) == 1 &&
		      st.apl_cur_val == 252u,
		      "MIDISP-3: APL_DIMMING(36) 16ms single-step from 254 -> 253 -> 252 (now_ms==0 safe)");
	}

	/* 10. Reversible SEEDED <-> oss_analytic assets & adversarial security checks */
	{
		std::string tmpDir = MakeTempDir();
		Check(!tmpDir.empty(), "SEED-0: create NVMe temp dir");
		if (!tmpDir.empty()) {
			Check(dijun_b6_resolve_asset_mode("DIJUN_B6_UNSET_ENV_FOR_TEST", -1) ==
			          DIJUN_B6_ASSET_MODE_SEEDED_O2S &&
			      dijun_b6_resolve_asset_mode("DIJUN_B6_UNSET_ENV_FOR_TEST",
			          DIJUN_B6_ASSET_MODE_OSS_ANALYTIC) ==
			          DIJUN_B6_ASSET_MODE_OSS_ANALYTIC,
			      "SEED-0b (P1-3): Default resolves to seeded_o2s; explicit oss_analytic overrides");

			/* P0-3: Exact non-NUL heap buffers for truncated / no-newline / huge-size ASan checks */
			{
				const char *cases[] = { "TIT", "LUT_3D_", "DOMAIN_M", "1024 2048 307", "3000 1.0 0.63 0.2" };
				struct dijun_dpu_lut_3d_cfg tmpHw{};
				struct dijun_cct_pcc_table tmpTbl{};
				bool allSafe = true;
				for (size_t ci = 0; ci < 5u; ci++) {
					size_t len = std::strlen(cases[ci]);
					char *rawNoNul = static_cast<char *>(std::malloc(len));
					if (rawNoNul == nullptr) { allSafe = false; break; }
					std::memcpy(rawNoNul, cases[ci], len);
					if (ci < 4u) {
						if (dijun_cie2015_parse_lut_text_b6(rawNoNul, len, 0u, 0.0f, 0u, 0u, 0u,
						    nullptr, &tmpHw, nullptr) == 0)
							allSafe = false;
					} else {
						if (dijun_cct_pcc_parse_text(rawNoNul, len, &tmpTbl) == 0)
							allSafe = false;
					}
					std::free(rawNoNul);
				}
				if (dijun_cie2015_parse_lut_text_b6("0", DIJUN_CIE2015_MAX_LUT_FILE_BYTES + 1u,
				    0u, 0.0f, 0u, 0u, 0u, nullptr, &tmpHw, nullptr) != -EFBIG)
					allSafe = false;
				Check(allSafe, "SEC-P03: Non-NUL truncated/no-newline/huge buffers stay bounds-safe");
			}

			/* Build valid seeded_acad_ltm.bin */
			struct dijun_b6_acad_ltm_data analytic{};
			dijun_b6_build_analytic_acad_ltm(&analytic);
			struct dijun_b6_acad_ltm_payload pay{};
			std::memcpy(pay.acad_curves, analytic.acad_curves, sizeof(pay.acad_curves));
			std::memcpy(pay.ltm_eotf, analytic.ltm_eotf, sizeof(pay.ltm_eotf));
			std::memcpy(pay.ltm_oetf, analytic.ltm_oetf, sizeof(pay.ltm_oetf));
			struct dijun_b6_acad_ltm_file_hdr hdr{};
			hdr.magic = DIJUN_B6_ACAD_LTM_MAGIC;
			hdr.version = DIJUN_B6_ASSET_VERSION;
			hdr.payload_bytes = static_cast<uint32_t>(sizeof(pay));
			hdr.crc32 = dijun_b6_crc32(&pay, sizeof(pay));
			std::vector<uint8_t> bin(sizeof(hdr) + sizeof(pay));
			std::memcpy(bin.data(), &hdr, sizeof(hdr));
			std::memcpy(bin.data() + sizeof(hdr), &pay, sizeof(pay));
			std::string acadPath = tmpDir + "/" + DIJUN_B6_ACAD_LTM_FILENAME;
			WriteBytes(acadPath, bin.data(), bin.size());

			struct dijun_b6_acad_ltm_data loaded{};
			int usedSeed = 0;
			Check(dijun_b6_load_acad_ltm_assets(DIJUN_B6_ASSET_MODE_SEEDED_O2S,
			          tmpDir.c_str(), &loaded, &usedSeed) == 0 && usedSeed == 1 &&
			      dijun_b6_load_acad_ltm_assets(DIJUN_B6_ASSET_MODE_OSS_ANALYTIC,
			          tmpDir.c_str(), &loaded, &usedSeed) == 0 && usedSeed == 0,
			      "SEED-1: ACAD/LTM reversible seeded_o2s <-> oss_analytic switch");

			/* Corrupt CRC32 -> Fail-Closed downgrade to analytic */
			bin[sizeof(hdr) + 10u] ^= 0xFFu;
			WriteBytes(acadPath, bin.data(), bin.size());
			Check(dijun_b6_load_acad_ltm_assets(DIJUN_B6_ASSET_MODE_SEEDED_O2S,
			          tmpDir.c_str(), &loaded, &usedSeed) == 0 && usedSeed == 0,
			      "SEED-2: Corrupt ACAD/LTM CRC32 fails closed to analytic");

			/* Symlink attack -> rejected (-ELOOP) */
			RemoveTempFile(acadPath);
			std::string symTarget = tmpDir + "/real_target.bin";
			WriteBytes(symTarget, bin.data(), bin.size());
			(void)symlink(symTarget.c_str(), acadPath.c_str());
			uint8_t *rawOut = nullptr;
			size_t rawLen = 0u;
			Check(dijun_b6_read_asset_safe(tmpDir.c_str(), DIJUN_B6_ACAD_LTM_FILENAME,
			          4096u, &rawOut, &rawLen) == -ELOOP && rawOut == nullptr,
			      "SEC-1: Symlink asset rejected with -ELOOP");
			RemoveTempFile(acadPath);
			RemoveTempFile(symTarget);

			/* Path traversal & valid/corrupt PrepqLut4.txt + DRM -EACCES */
			std::string prepq4 = tmpDir + "/PrepqLut4.txt";
			Check(CopyFile(assetsDir + "/miLut_2.txt", prepq4), "SEED-3a: stage PrepqLut4.txt");
			struct dijun_dpu_lut_3d_cfg hwPrep{};
			Check(dijun_b6_load_prepq_lut_asset(DIJUN_B6_ASSET_MODE_SEEDED_O2S,
			          tmpDir.c_str(), 4, 0u, &hwPrep, &usedSeed) == 0 && usedSeed == 1 &&
			      dijun_b6_load_prepq_lut_asset(DIJUN_B6_ASSET_MODE_OSS_ANALYTIC,
			          tmpDir.c_str(), 4, 0u, &hwPrep, &usedSeed) == 0 && usedSeed == 0 &&
			      dijun_b6_load_prepq_lut_asset(DIJUN_B6_ASSET_MODE_SEEDED_O2S,
			          tmpDir.c_str(), 4, 1u, &hwPrep, &usedSeed) == -EACCES &&
			      dijun_b6_read_asset_safe(tmpDir.c_str(), "../evil", 4096u, &rawOut, &rawLen) == -EINVAL,
			      "SEED-3b: PrepqLut4 seeded/analytic switch, DRM -EACCES & traversal blocked");
			/* P0-3: Verify safe asset reader always NUL-terminates buf[len] */
			{
				uint8_t *tbuf = nullptr;
				size_t tlen = 0u;
				Check(dijun_b6_read_asset_safe(tmpDir.c_str(), "PrepqLut4.txt",
				          DIJUN_CIE2015_MAX_LUT_FILE_BYTES, &tbuf, &tlen) == 0 &&
				      tbuf != nullptr && tlen > 0u && tbuf[tlen] == '\0',
				      "SEC-P03b: dijun_b6_read_asset_safe NUL-terminates buf[len]");
				std::free(tbuf);
			}
			RemoveTempFile(prepq4);

			/* Valid vs corrupt sdr2hdr_4x385.bin */
			uint32_t presets[4][385]{};
			dijun_sdr2hdr_build_default_presets(presets);
			struct dijun_b6_sdr2hdr_file_hdr shdr{};
			shdr.magic = DIJUN_B6_SDR2HDR_MAGIC;
			shdr.version = DIJUN_B6_ASSET_VERSION;
			shdr.payload_bytes = static_cast<uint32_t>(sizeof(presets));
			shdr.crc32 = dijun_b6_crc32(presets, sizeof(presets));
			std::vector<uint8_t> sbin(sizeof(shdr) + sizeof(presets));
			std::memcpy(sbin.data(), &shdr, sizeof(shdr));
			std::memcpy(sbin.data() + sizeof(shdr), presets, sizeof(presets));
			std::string sPath = tmpDir + "/" + DIJUN_B6_SDR2HDR_FILENAME;
			WriteBytes(sPath, sbin.data(), sbin.size());
			uint32_t loadedP[4][385]{};
			Check(dijun_b6_load_sdr2hdr_4x385_asset(DIJUN_B6_ASSET_MODE_SEEDED_O2S,
			          tmpDir.c_str(), loadedP, &usedSeed) == 0 && usedSeed == 1,
			      "SEED-4: Valid sdr2hdr_4x385.bin loads cleanly");
			/* Blackout preset (igc[256] == 0) rejected even with valid CRC32 */
			presets[0][256] = 0u;
			shdr.crc32 = dijun_b6_crc32(presets, sizeof(presets));
			std::memcpy(sbin.data(), &shdr, sizeof(shdr));
			std::memcpy(sbin.data() + sizeof(shdr), presets, sizeof(presets));
			WriteBytes(sPath, sbin.data(), sbin.size());
			Check(dijun_b6_load_sdr2hdr_4x385_asset(DIJUN_B6_ASSET_MODE_SEEDED_O2S,
			          tmpDir.c_str(), loadedP, &usedSeed) == -ENOENT && usedSeed == 0,
			      "SEED-5: Blackout sdr2hdr_4x385.bin rejected fail-closed");
			RemoveTempFile(sPath);
			(void)rmdir(tmpDir.c_str());

			/* ACAD CDF + log10(lux) 0.9x hysteresis */
			struct dijun_b6_acad_state as{};
			uint32_t hDark[256] = {0};
			hDark[20] = 50000u; hDark[120] = 50000u;
			uint16_t curve[DIJUN_B6_ACAD_POINTS]{};
			Check(dijun_b6_acad_eval_and_dim(&as, &analytic, hDark, 10000.0, 10000.0, 1u, curve) == 0 &&
			      as.outdoor_active == 1u &&
			      dijun_b6_acad_eval_and_dim(&as, &analytic, hDark, 5000.0, 10000.0, 1u, curve) == 0 &&
			      as.outdoor_active == 1u && /* log10(5000)=3.699 >= 0.9*4.0=3.6 */
			      dijun_b6_acad_eval_and_dim(&as, &analytic, hDark, 3000.0, 10000.0, 1u, curve) == 0 &&
			      as.outdoor_active == 0u,   /* log10(3000)=3.477 < 3.6 */
			      "ACAD-1: log10(lux) 0.9x hysteresis & fuzzy CDF blending");
		}
	}

	/* 11. VDI integration: Dither(0x73), Widevine L1 layer & histogram block */
	int fdAssetsEnd = CountOpenFds();
	Check(fdStart == fdAssetsEnd, "RES-0: B-6 asset/LUT/config loaders fd_delta == 0");
	int fdVdiDelta = 0;
	{
		mock_reset();
		mock_enable_os4_618_d1p();
		g_mock.expose_p2_1a_postpq_hist_gamma = 1;
		g_mock.expose_rch_protected_prop = 1;
		int fdVdiStart = CountOpenFds();
		struct dijun_vdi v{};
		Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0,
		      "VDI-0: init & power_on isolated dijun_vdi");
		Check(v.hist_sdr2hdr.o2s_hist_mode == 1u,
		      "VDI-0b (P0-2): Production hist_sdr2hdr defaults to o2s_hist_mode==1");

		/* P0-1: PostPQ Dither(0x73) commits DPU_CRTC_POSTPQ_DITHER_EN to DRM atomic */
		Check(dijun_vdi_set_postpq_dither(&v, 1) == 0 && v.post_dither_en == 1 &&
		      g_mock.last_dsi_commit.post_dither_en_seen == 1 &&
		      g_mock.last_dsi_commit.post_dither_enable == 1u &&
		      dijun_vdi_set_postpq_dither(&v, 0) == 0 && v.post_dither_en == 0 &&
		      g_mock.last_dsi_commit.post_dither_enable == 0u,
		      "VDI-1 (P0-1): PostPQ Dither(0x73) toggles & commits to DRM atomic");

		/* P2-1: Cached raw 4913 3DLUT vertices survive file unlink (zero repeat disk IO) */
		{
			std::string cacheDir = MakeTempDir();
			std::string cacheLut = cacheDir + "/LUT_P3_D75_0.txt";
			std::string wpFile = cacheDir + "/wp_info";
			std::string panelInfo = cacheDir + "/screenColorCal_panelInfo.txt";
			WriteBytes(wpFile, "1122334455667788\n", 17u);
			WriteBytes(panelInfo, "1122334455667788\n", 17u);
			(void)CopyFile(assetsDir + "/miLut_2.txt", cacheLut);
			(void)snprintf(v.cie2015_persist_dir_override,
				sizeof(v.cie2015_persist_dir_override), "%s", cacheDir.c_str());
			(void)snprintf(v.cie2015_wp_info_path_override,
				sizeof(v.cie2015_wp_info_path_override), "%s", wpFile.c_str());
			v.color_gamut = 6;
			int arc = dijun_vdi_apply_cie2015_for_gamut(&v, 6, 1);
			uint64_t origHash = v.post_3dlut_hash;
			RemoveTempFile(cacheLut);
			dijun_vdi_set_b6_3dlut_effects(&v, 1u, 2.0f, 1u, 150u, 1u);
			uint64_t fxHash = v.post_3dlut_hash;
			dijun_vdi_set_b6_3dlut_effects(&v, 0u, 2.0f, 0u, 0u, 1u);
			uint64_t restoredHash = v.post_3dlut_hash;
			Check(arc == 0 && v.cie2015_cached_raw_valid == 1u &&
			      (v.effect_flags & DIJUN_COLOR_FLAG_QINGSHAN_3DLUT) == 0u &&
			      fxHash != origHash && restoredHash == origHash,
			      "VDI-2 (P0-1/P2-1): Cached raw 3DLUT applies SRE+Qingshan & 0-LSB restore after unlink");
			RemoveTempFile(panelInfo);
			RemoveTempFile(wpFile);
			(void)rmdir(cacheDir.c_str());
		}

		/* P0-1 / P1-2: Rhythm 10-step fade, 4s smooth, HDR bypass & PaperMode commit */
		dijun_vdi_set_b6_rhythm_eyecare(&v, 1u, 2u, 0u, 21.5f);
		Check((v.effect_flags & DIJUN_COLOR_FLAG_RHYTHM_EYECARE) != 0u &&
		      v.rhythm_state.fade_step == 1u &&
		      v.color_transform_en == 1 &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 1u,
		      "VDI-3a (P0-1/P1-2): Rhythm starts at fade_step=1 & commits MUL_MATRIX");
		uint64_t rBaseMs = v.rhythm_state.transition_start_ms;
		for (int step = 1; step <= 12; step++)
			(void)dijun_vdi_step_b6_dynamic_color(&v, rBaseMs + static_cast<uint64_t>(step) * 400ULL);
		Check(v.rhythm_state.fade_step == DIJUN_RHY_FADE_STEPS &&
		      v.rhythm_state.transitioning == 0u &&
		      std::fabs(v.rhythm_state.cur_cct_k - 4500.0) < 0.01,
		      "VDI-3b (P1-2): Rhythm steps cleanly through 4s smooth & 10-step fade");
		v.hdr_meta_active = 1;
		Check(dijun_vdi_refresh_color_postpq(&v) == 0 && v.rhythm_hdr_bypassed == 1u,
		      "VDI-3c (P1-2): HDR active bypasses Rhythm via refresh_color_postpq");
		v.hdr_meta_active = 0;
		Check(dijun_vdi_refresh_color_postpq(&v) == 0 && v.rhythm_hdr_bypassed == 0u &&
		      v.rhythm_state.fade_step == DIJUN_RHY_FADE_STEPS,
		      "VDI-3d (P1-2): HDR exit restores Rhythm without losing fade state");
		dijun_vdi_set_b6_rhythm_eyecare(&v, 0u, 2u, 0u, 21.5f);
		for (int step = 1; step <= 12; step++)
			(void)dijun_vdi_step_b6_dynamic_color(&v, rBaseMs + 6000ULL + static_cast<uint64_t>(step) * 80ULL);
		Check(v.rhythm_state.fade_step == 0u,
		      "VDI-3e (P1-2): Rhythm fade-out returns to fade_step=0");

		Check(dijun_vdi_set_b6_paper_mode(&v, 1u, 0u, 6500u) == 0 &&
		      v.color_transform_en == 1 &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
		      dijun_vdi_set_b6_paper_mode(&v, 0u, 0u, 6500u) == 0,
		      "VDI-3f (P0-1): PaperMode setter immediately commits & clears MUL_MATRIX");

		Check(dijun_vdi_set_b6_truetone_v2(&v, 1u, 0u) == 0 &&
		      dijun_vdi_submit_tt2_dual_als(&v, 50.0, 5000.0, 750.0, 3500.0, 200.0, 5000ULL) == 0 &&
		      v.b6_tt2_used_back_als == 1u &&
		      dijun_vdi_step_b6_dynamic_color(&v, 9000ULL) == 1 &&
		      v.truetone_active == 1u &&
		      dijun_vdi_set_b6_truetone_v2(&v, 0u, 0u) == 0,
		      "VDI-3g (P0-1): TrueTone v2 dual-ALS fuses, steps 4s & commits MUL_MATRIX");

		Check(dijun_vdi_poll_board_thermal_and_apl(&v, 24999, 1, 100ULL) == 1 &&
		      v.mi_disp_ctrl.dbi_hw_val == 20u &&
		      v.mi_disp_ctrl.apl_target_val == 0u &&
		      v.mi_disp_ctrl.apl_cur_val == 253u,
		      "VDI-3h (P0-1): Board thermal + APL_DIMMING(36) wired cleanly");

		dijun_vdi_set_b6_asset_modes(&v, DIJUN_B6_ASSET_MODE_OSS_ANALYTIC,
			DIJUN_B6_ASSET_MODE_OSS_ANALYTIC);
		Check(v.b6_sdr2hdr_presets_seeded == 0u && v.acad_ltm_data.from_seeded == 0u,
		      "VDI-3i: dijun_vdi_set_b6_asset_modes clean oss_analytic toggle");

		/* P0-2: AdaptiveHDR o2s DBV scale reaches ALL PrepqLut2..11 & <640 bypass */
		dijun_adaptive_hdr_set_config(&v.hist_sdr2hdr, nullptr, 1);
		{
			bool saw[12] = {};
			int lowBypass = 0;
			const uint32_t dbvs[] = { 500u, 3000u, 5000u, 8000u };
			const uint32_t luxs[] = { 1u, 500u, 3000u };
			v.truetone_sample_valid = 1u;
			for (int ht = 0; ht < 2; ht++) {
				v.spatial_dap_vision_active = (ht == 1) ? 1 : 0;
				v.hdr_meta_active = (ht == 0) ? 1 : 0;
				for (uint32_t d : dbvs) {
					for (uint32_t l : luxs) {
						v.last_hw_bl_dbv = d;
						v.truetone_last_lux = l;
						v.hist_sdr2hdr.ahdr_lut_id = -1;
						int got = dijun_vdi_update_adaptive_hdr_state(&v);
						if (d < 640u && got == -1)
							lowBypass++;
						else if (got >= 2 && got <= 11)
							saw[got] = true;
					}
				}
			}
			v.spatial_dap_vision_active = 0;
			v.hdr_meta_active = 0;
			bool all10 = (lowBypass == 6);
			for (int id = 2; id <= 11; id++)
				all10 = all10 && saw[id];
			Check(all10, "VDI-3j (P0-2): Production DBV scale reaches all PrepqLut2..11 & <640 bypass");
		}

		/* P1-3: Production PrePQ selector enforces 2.0s debounce */
		{
			int idA = -1, idB = -1;
			v.hist_sdr2hdr.ahdr_lut_id = -1;
			v.hist_sdr2hdr.ahdr_pending_lut_id = -1;
			Check(dijun_vdi_select_prepq_hdr_lut_for_layer(&v, nullptr, nullptr, 1u, 2500u, 8000u, &idA) == 1 &&
			      idA == 4 &&
			      dijun_vdi_select_prepq_hdr_lut_for_layer(&v, nullptr, nullptr, 1u, 100u, 8000u, &idB) == 1 &&
			      idB == 4,
			      "VDI-4a (P1-3): dijun_vdi_select_prepq_hdr_lut_for_layer enforces 2.0s debounce");
		}

		struct dijun_vdi_layer_commit protLayer{};
		protLayer.is_protected = 1u;
		struct dijun_dyn_hdr_rpu_meta drmRpu{};
		drmRpu.is_encrypted_drm = 1u;
		int lid = 99;
		Check(dijun_vdi_select_prepq_hdr_lut_for_layer(&v, &protLayer, nullptr, 1u, 2500u, 8000u, &lid) == -EACCES &&
		      dijun_vdi_select_prepq_hdr_lut_for_layer(&v, nullptr, &drmRpu, 1u, 2500u, 8000u, &lid) == -EACCES,
		      "VDI-4b: Protected layer & DRM RPU force -EACCES on PrePQ HDR selector");

		/* P0-4: Real DRM atomic commit blocks HIST, USR_GAMMA & PLANE_COLOR_LUT3D on protected frames */
		{
			struct dijun_dpu_gamma_cfg gcfg{};
			for (uint32_t gi = 0; gi < 257u; gi++)
				gcfg.r[gi] = gcfg.g[gi] = gcfg.b[gi] = static_cast<uint16_t>(gi * 15u);
			dijun_hist_sdr2hdr_set_enabled(&v.hist_sdr2hdr, 1);
			Check(dijun_vdi_sync_hist_hw_enable(&v) == 0 &&
			      dijun_vdi_set_postpq_gamma(&v, &gcfg, 1) == 0,
			      "VDI-5a: arm HIST & USR_GAMMA before protected commit");

			uint32_t pidx = 0u;
			for (uint32_t pi = 0u; pi < v.hw_plane_count; pi++) {
				if (v.hw_planes[pi].prepq_lut3d_en_prop != 0u &&
				    v.hw_planes[pi].prepq_lut3d_prop != 0u) {
					pidx = pi;
					break;
				}
			}
			if (v.hw_planes[pidx].staged_lut3d_cfg == nullptr)
				v.hw_planes[pidx].staged_lut3d_cfg = static_cast<struct dijun_dpu_lut_3d_cfg *>(
					std::calloc(1u, sizeof(struct dijun_dpu_lut_3d_cfg)));
			v.hw_planes[pidx].staged_lut3d_active = 1u;
			v.hw_planes[pidx].staged_lut3d_hash = 0x123456789ABCDEF0ULL;

			int lfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			struct dijun_vdi_layer_commit lc{};
			lc.plane_index = pidx;
			lc.layer_id = 1u;
			lc.assigned_rch_id = static_cast<int32_t>(DIJUN_RCH_V_0);
			lc.fd = lfd;
			lc.width = 1440; lc.height = 3200; lc.stride = 1440 * 4;
			lc.format = 12; /* BGRA8888 */
			lc.src_w = 1440; lc.src_h = 3200;
			lc.dst_w = 1440; lc.dst_h = 3200;
			lc.alpha = 65535u;
			lc.rotation = DRM_MODE_ROTATE_0;
			lc.acquire_fence_fd = -1;
			lc.is_protected = 0u;
			int32_t pf = -1;
			int rcOpen = dijun_vdi_commit_layers_fences(&v, &lc, 1u, &pf, nullptr);
			if (pf >= 0) (void)dijun_sys_close(pf);
			bool openOk = (rcOpen == 0 &&
				g_mock.last_dsi_commit.post_hist_read_mode == DIJUN_HIST_READ_ALWAYS &&
				g_mock.last_dsi_commit.post_gamma_enable == 1u &&
				g_mock.last_dsi_commit.plane_lut3d_en[pidx] == 1u);

			lc.is_protected = 1u;
			pf = -1;
			int rcProt = dijun_vdi_commit_layers_fences(&v, &lc, 1u, &pf, nullptr);
			if (pf >= 0) (void)dijun_sys_close(pf);
			bool protBlocked = (rcProt == 0 &&
				g_mock.last_dsi_commit.post_hist_read_mode_seen == 1 &&
				g_mock.last_dsi_commit.post_hist_read_mode == DIJUN_HIST_READ_DISABLE &&
				g_mock.last_dsi_commit.post_gamma_en_seen == 1 &&
				g_mock.last_dsi_commit.post_gamma_enable == 0u &&
				g_mock.last_dsi_commit.plane_lut3d_en[pidx] == 0u &&
				v.post_hist_dirty == 1 && v.post_gamma_dirty == 1);

			/* Next unprotected frame re-arms HIST & USR_GAMMA cleanly */
			lc.is_protected = 0u;
			pf = -1;
			int rcRestore = dijun_vdi_commit_layers_fences(&v, &lc, 1u, &pf, nullptr);
			if (pf >= 0) (void)dijun_sys_close(pf);
			bool restoreOk = (rcRestore == 0 &&
				g_mock.last_dsi_commit.post_hist_read_mode == DIJUN_HIST_READ_ALWAYS &&
				g_mock.last_dsi_commit.post_gamma_enable == 1u);
			(void)close(lfd);
			if (!(openOk && protBlocked && restoreOk)) {
				std::printf("DBG VDI-5b pidx=%u rcOpen=%d openOk=%d rcProt=%d protBlocked=%d rcRestore=%d restoreOk=%d\n",
					pidx, rcOpen, openOk ? 1 : 0, rcProt, protBlocked ? 1 : 0, rcRestore, restoreOk ? 1 : 0);
			}
			Check(openOk && protBlocked && restoreOk,
			      "VDI-5b (P0-4): Protected commit gates HIST=0, USR_GAMMA=0, PLANE_LUT3D=0 & restores");
		}

		uint32_t dummyBins[256] = {0};
		v.last_layer_count = 1u;
		v.last_layers[0].is_protected = 1u;
		Check(dijun_vdi_ingest_dpu_histogram(&v, dummyBins, 1000ull, 1) == -EACCES &&
		      dijun_vdi_update_adaptive_hdr_state(&v) == -EACCES,
		      "VDI-5c: Active protected layer blocks histogram ingest & AdaptiveHDR (-EACCES)");
		v.last_layers[0].is_protected = 0u;
		v.last_layer_count = 0u;
		dummyBins[100] = 50000u; dummyBins[200] = 50000u;
		Check(dijun_vdi_ingest_dpu_histogram(&v, dummyBins, 1200ull, 1) == 0 &&
		      v.b6_sre_hist_packed != 0u,
		      "VDI-5d (P0-1): Unprotected histogram ingest populates b6_sre_hist_packed & ACAD");

		/* ===== R3 Production Closure Regression Suite (P0-1, P0-2, P1-1, P2-1, P2-2) ===== */
		{
			/* R3-P0-1a: update_ambient_cct_sample routes into TrueTone v2 (no legacy 1D overwrite)
			 * with genuine W_ref != W_mode (natureWritePoint vs miLut_3 fallback) matching TV-1 Q12. */
			v.cie2015_cached_ref_wp_valid = 0u;
			v.color_mode_preset = DIJUN_COLOR_MODE_PRO_CIE2015;
			v.cie2015_prefer_d75 = 0;
			dijun_tt2_state_init(&v.tt2_state);
			Check(dijun_vdi_set_b6_truetone_v2(&v, 1u, 0u) == 0, "R3-P0-1a0: enable TrueTone v2");
			struct dijun_truetone_ambient_sample ttSample{};
			ttSample.valid = 1u;
			ttSample.lux = 750u;
			ttSample.cct_kelvin = 3500u;
			ttSample.timestamp_ns = 10000ULL * 1000000ULL;
			int uRc = dijun_vdi_update_ambient_cct_sample(&v, &ttSample);
			(void)dijun_vdi_step_b6_dynamic_color(&v, 14000ULL);
			bool wpDistinct = (v.b6_tt2_last_mode_wp_valid == 1u &&
				(v.b6_tt2_last_ref_wp_12b[0] != v.b6_tt2_last_mode_wp_12b[0] ||
				 v.b6_tt2_last_ref_wp_12b[1] != v.b6_tt2_last_mode_wp_12b[1] ||
				 v.b6_tt2_last_ref_wp_12b[2] != v.b6_tt2_last_mode_wp_12b[2]));
			bool tv1ProdMatch = (std::abs(v.truetone_matrix_cfg.matrix[0] - 4096) <= 1 &&
				std::abs(v.truetone_matrix_cfg.matrix[4] - 3939) <= 1 &&
				std::abs(v.truetone_matrix_cfg.matrix[8] - 3810) <= 1);
			Check(uRc == 0 && wpDistinct && tv1ProdMatch &&
			      std::fabs(v.tt2_state.target_cct_k - 5577.867) < 0.01,
			      "R3-P0-1a: update_ambient_cct_sample -> TrueTone v2 with W_ref!=W_mode matches TV-1 Q12");

			/* R3-P0-1b: Touch boost arms 2000ms freeze; poll_ambient_cct respects freeze then unlocks */
			std::string ttDir = MakeTempDir();
			std::string statePath = ttDir + "/ambient_cct.state";
			dijun_vdi_set_ambient_cct_state_path(&v, statePath.c_str());
			dijun_vdi_ltpo_touch_boost(&v, 20000ULL * 1000000ULL);
			std::string sFrozen = "valid=1\nlux=750\ncct_kelvin=7000\ntimestamp_ns=20500000000\n";
			WriteBytes(statePath, sFrozen.data(), sFrozen.size());
			(void)dijun_vdi_poll_ambient_cct(&v, 1);
			double cctWhileFrozen = v.tt2_state.target_cct_k;
			std::string sUnlocked = "valid=1\nlux=750\ncct_kelvin=7000\ntimestamp_ns=22500000000\n";
			WriteBytes(statePath, sUnlocked.data(), sUnlocked.size());
			(void)dijun_vdi_poll_ambient_cct(&v, 1);
			double cctAfterUnlock = v.tt2_state.target_cct_k;
			Check(std::fabs(cctWhileFrozen - 5577.867) < 0.01 &&
			      cctAfterUnlock > 6000.0,
			      "R3-P0-1b: poll_ambient_cct honors 2000ms touch freeze via ltpo_touch_boost then unlocks");
			/* Switching to VIVID switches mode_wp to AcNormalWritePoint [4045,4093,4085] */
			(void)dijun_vdi_set_color_mode_preset(&v, DIJUN_COLOR_MODE_VIVID);
			for (int ls = 0; ls < 22; ls++)
				(void)dijun_vdi_step_b6_dynamic_color(&v, 23000ULL + static_cast<uint64_t>(ls) * 20ULL);
			Check(v.b6_tt2_last_mode_wp_12b[0] == 4045u &&
			      v.b6_tt2_last_mode_wp_12b[1] == 4093u &&
			      v.b6_tt2_last_mode_wp_12b[2] == 4085u,
			      "R3-P0-1c: ColorMode VIVID transitions mode_wp to AcNormalWritePoint [4045,4093,4085]");
			(void)dijun_vdi_set_b6_truetone_v2(&v, 0u, 0u);
			dijun_vdi_set_ambient_cct_state_path(&v, nullptr);
			RemoveTempFile(statePath);
			(void)rmdir(ttDir.c_str());

			/* R3-P0-2a: Real poll_mi_disp_dbi_thermal reads board_sensor_temp (25000mC/251mC)
			 * and emits DISP_FEATURE_APL_DIMMING(36) step-by-step every 16ms. */
			std::string thDir = MakeTempDir();
			std::string boardPath = thDir + "/board_sensor_temp";
			g_mock.mock_mi_disp_param_present = 1;
			g_mock.mock_mi_apl_writes = 0;
			g_mock.mock_mi_apl_last = -1;
			std::memset(&v.mi_disp_ctrl, 0, sizeof(v.mi_disp_ctrl));
			v.mi_disp_ctrl.dbi_enabled = 1u;
			dijun_vdi_set_mi_disp_policy_paths(&v, nullptr, thDir.c_str());
			dijun_vdi_set_mi_disp_board_temp_path(&v, boardPath.c_str());
			mock_set_now_ms(50000);
			WriteBytes(boardPath, "24999\n", 6u);
			int tp1 = dijun_vdi_poll_mi_disp_dbi_thermal(&v, 1);
			bool coldOk = (tp1 == 0 && v.mi_disp_ctrl.apl_initialized == 1u &&
				v.mi_disp_ctrl.dbi_hw_val == 20u &&
				v.mi_disp_ctrl.apl_target_val == 0u &&
				g_mock.mock_mi_apl_writes == 1 &&
				g_mock.mock_mi_apl_last == 253);
			mock_advance_now_ms(20);
			(void)dijun_vdi_poll_mi_disp_dbi_thermal(&v, 0);
			bool step2Ok = (g_mock.mock_mi_apl_writes == 2 && g_mock.mock_mi_apl_last == 252);
			WriteBytes(boardPath, "25200\n", 6u); /* within +251mC deadband -> stay cold */
			mock_advance_now_ms(20);
			(void)dijun_vdi_poll_mi_disp_dbi_thermal(&v, 1);
			bool hystOk = (v.mi_disp_ctrl.dbi_hw_val == 20u && v.mi_disp_ctrl.apl_target_val == 0u);
			WriteBytes(boardPath, "25251\n", 6u); /* >= 25251mC -> switch warm */
			mock_advance_now_ms(20);
			(void)dijun_vdi_poll_mi_disp_dbi_thermal(&v, 1);
			bool warmOk = (v.mi_disp_ctrl.dbi_hw_val == 25u && v.mi_disp_ctrl.apl_target_val == 254u);
			Check(coldOk && step2Ok && hystOk && warmOk,
			      "R3-P0-2a: poll_mi_disp_dbi_thermal reads board_sensor_temp & drives APL_DIMMING(36)");
			dijun_vdi_set_mi_disp_board_temp_path(&v, nullptr);
			dijun_vdi_set_mi_disp_policy_paths(&v, nullptr, nullptr);
			RemoveTempFile(boardPath);
			(void)rmdir(thDir.c_str());

			/* R3-P0-2b: Real HDR frame commit auto-binds PrepqLut4 via select + load + set_plane_lut3d,
			 * while protected HDR commit strictly forces PLANE_COLOR_LUT3D_EN=0, HIST=0, USR_GAMMA=0. */
			std::string prepDir = MakeTempDir();
			std::string prepFile = prepDir + "/PrepqLut4.txt";
			(void)CopyFile(assetsDir + "/miLut_2.txt", prepFile);
			dijun_vdi_set_b6_asset_modes_dir(&v, DIJUN_B6_ASSET_MODE_OSS_ANALYTIC,
				DIJUN_B6_ASSET_MODE_SEEDED_O2S, prepDir.c_str());
			dijun_adaptive_hdr_set_config(&v.hist_sdr2hdr, nullptr, 1);
			v.hist_sdr2hdr.ahdr_lut_id = -1;
			v.hist_sdr2hdr.ahdr_pending_lut_id = -1;
			v.last_hw_bl_dbv = 8000u;
			v.truetone_sample_valid = 1u;
			v.truetone_last_lux = 2500u;
			v.spatial_dap_vision_active = 0;
			uint32_t hdrPidx = 0u;
			dijun_vdi_clear_plane_lut3d(&v, hdrPidx);
			int hfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
			struct dijun_vdi_layer_commit hlc{};
			hlc.plane_index = hdrPidx;
			hlc.layer_id = 2u;
			hlc.assigned_rch_id = static_cast<int32_t>(DIJUN_RCH_V_0);
			hlc.fd = hfd;
			hlc.width = 1440; hlc.height = 3200; hlc.stride = 1440 * 4;
			hlc.format = 12;
			hlc.src_w = 1440; hlc.src_h = 3200;
			hlc.dst_w = 1440; hlc.dst_h = 3200;
			hlc.alpha = 65535u;
			hlc.rotation = DRM_MODE_ROTATE_0;
			hlc.acquire_fence_fd = -1;
			hlc.is_hdr_layer = 1;
			hlc.is_protected = 0u;
			int32_t hpf = -1;
			int hrcOpen = dijun_vdi_commit_layers_fences(&v, &hlc, 1u, &hpf, nullptr);
			if (hpf >= 0) (void)dijun_sys_close(hpf);
			bool hdrBoundOk = (hrcOpen == 0 &&
				v.adaptive_hdr_last_lut_id == 4 &&
				v.b6_prepq_last_used_seeded == 1u &&
				g_mock.last_dsi_commit.plane_lut3d_en[hdrPidx] == 1u &&
				g_mock.last_dsi_commit.plane_lut3d_blob[hdrPidx] != 0u);
			/* Protected HDR layer MUST reject PrePQ 3DLUT and gate HIST/USR_GAMMA off */
			hlc.is_protected = 1u;
			hpf = -1;
			int hrcProt = dijun_vdi_commit_layers_fences(&v, &hlc, 1u, &hpf, nullptr);
			if (hpf >= 0) (void)dijun_sys_close(hpf);
			bool hdrProtOk = (hrcProt == 0 &&
				g_mock.last_dsi_commit.plane_lut3d_en[hdrPidx] == 0u &&
				g_mock.last_dsi_commit.post_hist_read_mode == DIJUN_HIST_READ_DISABLE &&
				g_mock.last_dsi_commit.post_gamma_enable == 0u);
			(void)close(hfd);
			Check(hdrBoundOk && hdrProtOk,
			      "R3-P0-2b: HDR commit auto-binds seeded PrepqLut4 to PLANE_COLOR_LUT3D; protected HDR forces 0");
			dijun_vdi_set_b6_asset_modes_dir(&v, DIJUN_B6_ASSET_MODE_OSS_ANALYTIC,
				DIJUN_B6_ASSET_MODE_OSS_ANALYTIC, nullptr);
			RemoveTempFile(prepFile);
			(void)rmdir(prepDir.c_str());

			/* R3-P1-1: Deferred PostPQ Dither during active frame stream flushes when stream goes idle */
			mock_set_now_ms(60000);
			v.last_frame_commit_ms = 60000;
			v.post_dither_en = 0;
			v.post_dither_dirty = 0;
			v.color_transform_dirty = 0;
			v.post_3dlut_dirty = 0;
			Check(dijun_vdi_set_postpq_dither(&v, 1) == 0 && v.post_dither_dirty == 1,
			      "R3-P1-1a: Dither toggle during active stream defers cleanly with post_dither_dirty=1");
			mock_advance_now_ms(200);
			g_mock.last_dsi_commit.post_dither_en_seen = 0;
			g_mock.last_dsi_commit.post_dither_enable = 0u;
			Check(dijun_vdi_flush_deferred_postpq(&v, 0) == 0 &&
			      v.post_dither_dirty == 0 &&
			      g_mock.last_dsi_commit.post_dither_en_seen == 1 &&
			      g_mock.last_dsi_commit.post_dither_enable == 1u,
			      "R3-P1-1b: flush_deferred_postpq commits deferred Dither(0x73) & clears dirty bit");
			(void)dijun_vdi_set_postpq_dither(&v, 0);

			/* R3-P2-2: Entering HDR during Rhythm fade-out (rhythm_eyecare_en==0 && fade_step>0)
			 * triggers rhythm_hdr_bypassed=1 via refresh_color_postpq and restores on HDR exit. */
			v.hdr_meta_active = 0;
			v.spatial_dap_vision_active = 0;
			dijun_vdi_set_b6_rhythm_eyecare(&v, 1u, 2u, 0u, 21.5f);
			uint64_t r0 = v.rhythm_state.transition_start_ms;
			for (int s = 1; s <= 5; s++)
				(void)dijun_vdi_step_b6_dynamic_color(&v, r0 + static_cast<uint64_t>(s) * 100ULL);
			dijun_vdi_set_b6_rhythm_eyecare(&v, 0u, 2u, 0u, 21.5f); /* now en==0, fade_step > 0 */
			uint8_t midFade = v.rhythm_state.fade_step;
			v.hdr_meta_active = 1;
			int rf1 = dijun_vdi_refresh_color_postpq(&v);
			bool bypassDuringFadeOut = (midFade > 0u && rf1 == 0 &&
				v.rhythm_hdr_bypassed == 1u && v.color_transform_en == 0);
			v.hdr_meta_active = 0;
			int rf2 = dijun_vdi_refresh_color_postpq(&v);
			bool restoreFadeOut = (rf2 == 0 && v.rhythm_hdr_bypassed == 0u);
			Check(bypassDuringFadeOut && restoreFadeOut,
			      "R3-P2-2: HDR entry during Rhythm fade-out sets rhythm_hdr_bypassed=1 & restores cleanly");

			/* R3-P2-1: Mutex-protected use_o2s_dbv helper returns consistent state */
			Check(dijun_adaptive_hdr_is_o2s_dbv_mode(&v.hist_sdr2hdr) == 1 &&
			      dijun_hist_sdr2hdr_is_adaptive_hdr_enabled(&v.hist_sdr2hdr) == 1,
			      "R3-P2-1: Mutex/atomic AdaptiveHDR mode helpers report consistent state");
		}
		dijun_vdi_fini(&v);
		int fdVdiEnd = CountOpenFds();
		fdVdiDelta = fdVdiEnd - fdVdiStart;
		Check(fdVdiDelta == 0, "RES-VDI: dijun_vdi init/fini fd_delta == 0");
	}

	/* 12. Negative safety guards (NaN / Inf / negative lux / zero div) */
	{
		double nanV = std::numeric_limits<double>::quiet_NaN();
		double infV = std::numeric_limits<double>::infinity();
		double ox = 0.0, oy = 0.0;
		struct dijun_pcc_cascade_input badIn{};
		badIn.truetone_en = 1u;
		badIn.lux_fused = static_cast<float>(nanV);
		badIn.cct_ambient_k = 4000.0f;
		int32_t q[9]{};
		std::vector<uint16_t> tiny(DIJUN_B6_3DLUT_VALUES, 0u);
		Check(dijun_truetone_fuse_dual_als(nanV, 4000.0, 10.0, 5000.0, 100.0, 1.0, &ox, &oy, nullptr) == -EINVAL &&
		      dijun_truetone_fuse_dual_als(10.0, 4000.0, 10.0, 5000.0, 100.0, 0.0, &ox, &oy, nullptr) == -EINVAL &&
		      dijun_tt2_target_cct_from_als(-1.0, 4000.0, nullptr, &ox, nullptr) == -EINVAL &&
		      dijun_tt2_target_cct_from_als(100.0, 0.0, nullptr, &ox, nullptr) == -EINVAL &&
		      dijun_b6_eval_pcc_cascade_q12(&badIn, cctMatQ12, q) == -EINVAL &&
		      dijun_3dlut_apply_sre_lch(tiny.data(), static_cast<float>(infV)) == -EINVAL &&
		      dijun_3dlut_apply_sre_lch(tiny.data(), 99.0f) == -EINVAL &&
		      dijun_rhythm_target_cct(nanV, 0u, 0u, &ox) == -EINVAL,
		      "NEG-1: NaN/Inf/negative lux/zero divisor/oob all return -EINVAL");
	}

	int fdAssetsDelta = fdAssetsEnd - fdStart;
	Check(fdAssetsDelta == 0 && fdVdiDelta == 0, "RES-1: total B-6 + VDI fd_delta == 0");

	std::printf("SUMMARY checks=%d fails=%d fd_delta=%d\n",
		g_checks.load(), g_fails.load(), fdAssetsDelta + fdVdiDelta);
	return g_fails.load() == 0 ? 0 : 1;
}
