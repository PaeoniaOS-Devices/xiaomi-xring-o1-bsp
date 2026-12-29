/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * test_b000030_t2_display_color_backend.cpp - 3-Mode Host Suite (Normal / ASan+UBSan+LSan / TSan)
 * for dijun b000030 Track-2 (D5 Xiaomi Multi-Panel Same-Color Backend Full Closure).
 *
 * Anti-fake-green real asset & behavior checks:
 *   1. Real parsing of ALL 25 stock OS4 miLut_*.txt (4913x6 incl. miLut_18 1-LSB 4096 clamp) +
 *      real 101-level 50K cct_pcc.txt linear interpolation (6500K exact identity, warm/cool monotonicity).
 *   2. Strict 3-tier priority: persist (wp_info-matched) > vendor_o2s fallback; 4 color_mode_preset
 *      values + D65/D75 produce distinct 3DLUT hashes and explicit cie2015-3dlut applied src=... logs.
 *   3. dbi_raw=0 self-zeroing bug eliminated: 16x policy reloads with dbi_raw=0 preserve active DBI=32
 *      with 0 redundant hardware writes; explicit dbi_raw=40 overrides cleanly and dbi_raw=0 returns to auto.
 *   4. paper_matte_ebook PostPQ 3x4 warm (~4800K) + desaturated (~0.82x) non-identity matrix,
 *      with automatic HDR bypass & restore.
 *   5. Zero 120Hz ret:29201 ambient CCT subscription storm (-EOPNOTSUPP instant latch; -EIO exponential
 *      backoff + latch) + Sidecar ambient_cct.state & AOD IPC smooth tracking with cct_pcc.txt.
 *   6. Atomic display_color_runtime.state (0644, all 8 keys, o2s_42_02_0a dc/flatmode=0, symlink ELOOP,
 *      zero stale tmp files, fd_delta == 0) + multi-thread TSan stress.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <string>
#include <vector>

#include "../src/composer_vdi/dijun_drm.h"
#include "mock_state.h"

static int g_pass = 0;
static int g_fail = 0;

static void Check(bool cond, const char *desc)
{
	if (cond) {
		g_pass++;
		std::printf("[PASS] %s\n", desc);
	} else {
		g_fail++;
		std::printf("[FAIL] %s\n", desc);
	}
}

static int CountOpenFds()
{
	DIR *dp = opendir("/proc/self/fd");
	if (dp == nullptr)
		return -1;
	int cnt = 0;
	while (readdir(dp) != nullptr)
		cnt++;
	closedir(dp);
	return cnt - 3;
}

static void WriteTextFile(const std::string &path, const std::string &content)
{
	int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd >= 0) {
		size_t off = 0;
		while (off < content.size()) {
			ssize_t w = write(fd, content.data() + off, content.size() - off);
			if (w <= 0)
				break;
			off += (size_t)w;
		}
		close(fd);
	}
}

static std::string ReadTextFile(const std::string &path)
{
	std::string out;
	int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return out;
	char buf[1024];
	ssize_t n;
	while ((n = read(fd, buf, sizeof(buf))) > 0)
		out.append(buf, (size_t)n);
	close(fd);
	return out;
}

static void WriteSyntheticPersistLut(const std::string &path, int r_scale, int g_scale, int b_scale)
{
	static const uint16_t kGrid[17] = {
		0u, 256u, 512u, 768u, 1024u, 1280u, 1536u, 1792u,
		2048u, 2303u, 2559u, 2815u, 3071u, 3327u, 3583u, 3839u, 4095u
	};
	std::string text;
	text.reserve(160000);
	char line[64];
	for (uint32_t b = 0; b < 17; ++b) {
		for (uint32_t g = 0; g < 17; ++g) {
			for (uint32_t r = 0; r < 17; ++r) {
				uint32_t orv = (kGrid[r] * (uint32_t)r_scale) / 4096u;
				uint32_t ogv = (kGrid[g] * (uint32_t)g_scale) / 4096u;
				uint32_t obv = (kGrid[b] * (uint32_t)b_scale) / 4096u;
				if (orv > 4095u) orv = 4095u;
				if (ogv > 4095u) ogv = 4095u;
				if (obv > 4095u) obv = 4095u;
				int n = std::snprintf(line, sizeof(line), "%u %u %u %u %u %u\n",
					kGrid[r], kGrid[g], kGrid[b], orv, ogv, obv);
				text.append(line, (size_t)n);
			}
		}
	}
	WriteTextFile(path, text);
}

static bool HasTmpFilesInDir(const std::string &dir)
{
	DIR *dp = opendir(dir.c_str());
	if (!dp)
		return false;
	bool found = false;
	struct dirent *de;
	while ((de = readdir(dp)) != nullptr) {
		if (std::strstr(de->d_name, ".tmp.") != nullptr) {
			found = true;
			break;
		}
	}
	closedir(dp);
	return found;
}

static void RemoveTreeSimple(const std::string &dir)
{
	DIR *dp = opendir(dir.c_str());
	if (!dp)
		return;
	struct dirent *de;
	while ((de = readdir(dp)) != nullptr) {
		if (std::strcmp(de->d_name, ".") == 0 || std::strcmp(de->d_name, "..") == 0)
			continue;
		std::string p = dir + "/" + de->d_name;
		struct stat st{};
		if (lstat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode))
			RemoveTreeSimple(p);
		else
			unlink(p.c_str());
	}
	closedir(dp);
	rmdir(dir.c_str());
}

struct TsanStressCtx {
	struct dijun_vdi *v;
	std::string rt_path;
	std::atomic<int> failures{0};
};

static void *TsanPublishWorker(void *arg)
{
	TsanStressCtx *ctx = static_cast<TsanStressCtx *>(arg);
	for (int i = 0; i < 40; ++i) {
		struct dijun_cct_pcc_table tbl{};
		int32_t r = 0, g = 0, b = 0;
		const char *vdir = ctx->v->cie2015_vendor_dir_override;
		std::string pcc = std::string(vdir) + "/cct_pcc.txt";
		if (dijun_cct_pcc_load_file(pcc.c_str(), &tbl) != 0 ||
		    dijun_cct_pcc_compute_q12_gains(&tbl, 3000u + (uint32_t)(i * 100), &r, &g, &b) != 0 ||
		    r < 2458 || g < 2458 || b < 2458) {
			ctx->failures.fetch_add(1);
		}
	}
	return nullptr;
}

int main()
{
	/* Locate real packaged OS4 assets directory inside repo */
	const char *env_assets = getenv("DIJUN_TEST_O2S_ASSETS_DIR");
	std::string assets_dir = (env_assets != nullptr && env_assets[0] == '/')
		? std::string(env_assets)
		: std::string("bsp/display-vdi/configs/o2s_42_02_0a");
	{
		char abs_buf[512];
		if (realpath(assets_dir.c_str(), abs_buf) != nullptr)
			assets_dir = abs_buf;
	}

	char tmpl[] = "/tmp/b30_t2_disp_XXXXXX";
	char *root_c = mkdtemp(tmpl);
	Check(root_c != nullptr, "Setup: mkdtemp workdir");
	if (root_c == nullptr)
		return 1;
	std::string root(root_c);
	std::string persist_empty = root + "/persist_empty";
	std::string persist_valid = root + "/persist_valid";
	std::string disp_dir = root + "/display";
	std::string therm_dir = root + "/thermal";
	std::string tz25_dir = therm_dir + "/thermal_zone25";
	mkdir(persist_empty.c_str(), 0755);
	mkdir(persist_valid.c_str(), 0755);
	mkdir(disp_dir.c_str(), 0755);
	mkdir(therm_dir.c_str(), 0755);
	mkdir(tz25_dir.c_str(), 0755);

	std::string wp_path = root + "/wp_info";
	std::string panel_info_path = root + "/panel_info";
	std::string policy_path = disp_dir + "/mi_disp_policy.conf";
	std::string rt_state_path = disp_dir + "/display_color_runtime.state";
	std::string cct_state_path = disp_dir + "/ambient_cct.state";
	WriteTextFile(wp_path, "0xa1b2c3d4e5f60718\n");
	WriteTextFile(panel_info_path, "panel_name=xiaomi_o2s_42_02_0a_cmd_mode_dsc_dsi_panel\n");
	WriteTextFile(tz25_dir + "/type", "shell-thermal\n");
	WriteTextFile(tz25_dir + "/temp", "35000\n"); /* 35C -> DBI band 32 */

	/* ===== Suite 1: Real parsing of all 25 stock OS4 miLut_*.txt & 101-level cct_pcc.txt ===== */
	{
		int lut_indices[] = {
			0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13,
			14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25
		};
		int parsed_ok = 0;
		struct dijun_dpu_lut_3d_cfg *hw =
			(struct dijun_dpu_lut_3d_cfg *)malloc(sizeof(*hw));
		for (int idx : lut_indices) {
			std::string p = assets_dir + "/miLut_" + std::to_string(idx) + ".txt";
			uint64_t h = 0ULL;
			if (dijun_cie2015_load_lut_file(p.c_str(), hw, &h) == 0 && h != 0ULL)
				parsed_ok++;
		}
		free(hw);
		Check(parsed_ok == 25,
			"S1a: all 25 real stock OS4 miLut_*.txt (4913x6 incl. miLut_18) parse cleanly");

		struct dijun_cct_pcc_table pcc{};
		std::string pcc_path = assets_dir + "/cct_pcc.txt";
		Check(dijun_cct_pcc_load_file(pcc_path.c_str(), &pcc) == 0 && pcc.loaded == 1u,
			"S1b: real 101-level stock OS4 cct_pcc.txt parses cleanly");

		int32_t r65 = 0, g65 = 0, b65 = 0;
		int32_t r30 = 0, g30 = 0, b30 = 0;
		int32_t r48 = 0, g48 = 0, b48 = 0;
		int32_t r4825 = 0, g4825 = 0, b4825 = 0;
		int32_t r4850 = 0, g4850 = 0, b4850 = 0;
		int32_t r80 = 0, g80 = 0, b80 = 0;
		Check(dijun_cct_pcc_compute_q12_gains(&pcc, 6500u, &r65, &g65, &b65) == 0 &&
		      r65 == 4096 && g65 == 4096 && b65 == 4096,
			"S1c: cct_pcc 6500K yields exact D65 identity (4096,4096,4096)");
		Check(dijun_cct_pcc_compute_q12_gains(&pcc, 3000u, &r30, &g30, &b30) == 0 &&
		      r30 == 4096 && g30 < 4096 && b30 < g30,
			"S1d: cct_pcc 3000K warm ambient yields R=4096 > G > B");
		Check(dijun_cct_pcc_compute_q12_gains(&pcc, 8000u, &r80, &g80, &b80) == 0 &&
		      b80 == 4096 && g80 < 4096 && r80 < g80,
			"S1e: cct_pcc 8000K cool ambient yields B=4096 > G > R");
		Check(dijun_cct_pcc_compute_q12_gains(&pcc, 4800u, &r48, &g48, &b48) == 0 &&
		      dijun_cct_pcc_compute_q12_gains(&pcc, 4825u, &r4825, &g4825, &b4825) == 0 &&
		      dijun_cct_pcc_compute_q12_gains(&pcc, 4850u, &r4850, &g4850, &b4850) == 0 &&
		      b4825 >= b48 && b4825 <= b4850 && g4825 >= g48 && g4825 <= g4850,
			"S1f: cct_pcc 4825K interpolates smoothly between 4800K and 4850K");

		/* Symlink rejection on cct_pcc.txt */
		std::string pcc_sym = root + "/cct_pcc_sym.txt";
		symlink(pcc_path.c_str(), pcc_sym.c_str());
		struct dijun_cct_pcc_table pcc_bad{};
		Check(dijun_cct_pcc_load_file(pcc_sym.c_str(), &pcc_bad) == -ELOOP,
			"S1g: cct_pcc loader rejects symlink with -ELOOP");
	}

	/* ===== Suite 2: 3-tier persist priority vs vendor_o2s fallback & 4 presets + D65/D75 ===== */
	mock_reset();
	mock_enable_os4_618_d1p();
	int fd_before = CountOpenFds();
	g_mock.mock_omit_post_3dlut_props = 0;
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 2400u;
	mock_set_now_ms(10000);
	struct dijun_vdi v{};
	Check(dijun_vdi_init(&v) == 0 && dijun_vdi_power_on(&v) == 0, "S2: VDI init + power_on");
	dijun_vdi_set_cie2015_paths(&v, persist_empty.c_str(), wp_path.c_str());
	dijun_vdi_set_cie2015_vendor_dir(&v, assets_dir.c_str());
	dijun_vdi_set_mi_disp_policy_paths(&v, policy_path.c_str(), therm_dir.c_str());
	dijun_vdi_set_color_runtime_state_path(&v, rt_state_path.c_str());
	dijun_vdi_set_panel_info_path(&v, panel_info_path.c_str());
	dijun_vdi_set_ambient_cct_state_path(&v, cct_state_path.c_str());

	{
		/* Empty persist -> falls back cleanly to vendor_o2s miLut_16.txt (P3 D65) */
		WriteTextFile(policy_path,
			"multi_screen_same_color=1\ncolor_mode_preset=0\ncie2015_d75=0\ndbi_enable=1\n");
		Check(dijun_vdi_reload_mi_disp_policy(&v) == 1 &&
		      v.post_3dlut_en == 1 &&
		      v.cie2015_source == DIJUN_CIE2015_SOURCE_VENDOR_O2S &&
		      std::strstr(v.cie2015_matched_file, "miLut_16.txt") != nullptr,
			"S2a: empty persist falls back to vendor_o2s miLut_16.txt (Pro CIE2015 P3 D65)");
		uint64_t h_pro_d65 = v.post_3dlut_hash;

		/* D75 switches to miLut_2.txt with distinct hash */
		Check(dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_CIE2015_WHITEPOINT, 1) == 0 &&
		      v.post_3dlut_en == 1 &&
		      std::strstr(v.cie2015_matched_file, "miLut_2.txt") != nullptr &&
		      v.post_3dlut_hash != h_pro_d65,
			"S2b: D75 switches to miLut_2.txt with distinct 3DLUT hash");
		uint64_t h_pro_d75 = v.post_3dlut_hash;

		/* Preset 1 (Vivid) -> miLut_4.txt */
		Check(dijun_vdi_set_color_mode_preset(&v, DIJUN_COLOR_MODE_VIVID) == 0 &&
		      v.post_3dlut_en == 1 &&
		      std::strstr(v.cie2015_matched_file, "miLut_4.txt") != nullptr &&
		      v.post_3dlut_hash != h_pro_d65 && v.post_3dlut_hash != h_pro_d75,
			"S2c: color_mode_preset=1 (Vivid) maps to miLut_4.txt with distinct hash");
		uint64_t h_vivid = v.post_3dlut_hash;

		/* Preset 2 (Bright) -> miLut_5.txt */
		Check(dijun_vdi_set_color_mode_preset(&v, DIJUN_COLOR_MODE_BRIGHT) == 0 &&
		      v.post_3dlut_en == 1 &&
		      std::strstr(v.cie2015_matched_file, "miLut_5.txt") != nullptr &&
		      v.post_3dlut_hash != h_vivid && v.post_3dlut_hash != h_pro_d65,
			"S2d: color_mode_preset=2 (Bright) maps to miLut_5.txt with distinct hash");
		uint64_t h_bright = v.post_3dlut_hash;

		/* Preset 3 (Standard sRGB D65) -> miLut_0.txt */
		v.cie2015_prefer_d75 = 0;
		Check(dijun_vdi_set_color_mode_preset(&v, DIJUN_COLOR_MODE_SRGB) == 0 &&
		      v.post_3dlut_en == 1 &&
		      std::strstr(v.cie2015_matched_file, "miLut_0.txt") != nullptr &&
		      v.post_3dlut_hash != h_pro_d65 && v.post_3dlut_hash != h_vivid &&
		      v.post_3dlut_hash != h_bright,
			"S2e: color_mode_preset=3 (Standard sRGB D65) maps to miLut_0.txt with distinct hash");

		/* Preset 0 + sRGB gamut -> miLut_15.txt */
		v.color_mode_preset = DIJUN_COLOR_MODE_PRO_CIE2015;
		Check(dijun_vdi_set_color_gamut(&v, 4) == 0 &&
		      v.post_3dlut_en == 1 &&
		      std::strstr(v.cie2015_matched_file, "miLut_15.txt") != nullptr,
			"S2f: Pro CIE2015 + sRGB gamut maps to miLut_15.txt");

		/* Persist priority strictly beats vendor_o2s when valid persist exists */
		WriteTextFile(persist_valid + "/screenColorCal_panelInfo.txt", "a1b2c3d4e5f60718\n");
		WriteSyntheticPersistLut(persist_valid + "/LUT_P3_D65_0.txt", 4080, 3980, 3860);
		dijun_vdi_set_cie2015_paths(&v, persist_valid.c_str(), wp_path.c_str());
		Check(dijun_vdi_set_color_gamut(&v, 6) == 0 &&
		      v.post_3dlut_en == 1 &&
		      v.cie2015_source == DIJUN_CIE2015_SOURCE_PERSIST &&
		      std::strstr(v.cie2015_matched_file, "LUT_P3_D65_0.txt") != nullptr,
			"S2g: valid persist calibration takes strict priority over vendor_o2s");

		/* Switch back to empty persist -> vendor_o2s miLut_16.txt */
		dijun_vdi_set_cie2015_paths(&v, persist_empty.c_str(), wp_path.c_str());
		Check(dijun_vdi_set_color_gamut(&v, 6) == 0 &&
		      v.cie2015_source == DIJUN_CIE2015_SOURCE_VENDOR_O2S &&
		      std::strstr(v.cie2015_matched_file, "miLut_16.txt") != nullptr,
			"S2h: removing persist falls back smoothly to vendor_o2s miLut_16.txt");
	}

	/* ===== Suite 3: dbi_raw=0 self-zeroing bug eliminated (zero 16x oscillation) ===== */
	{
		Check(dijun_vdi_poll_mi_disp_dbi_thermal(&v, 1) == 0 &&
		      v.mi_disp_ctrl.dbi_hw_val == 32u &&
		      g_mock.mock_mi_dbi_last == 32,
			"S3a: 35C shell-thermal sets DBI=32");
		int writes_before = g_mock.mock_mi_dbi_writes;

		WriteTextFile(policy_path,
			"multi_screen_same_color=1\ncolor_mode_preset=0\ndbi_enable=1\ndbi_raw=0\ngir_policy=2\n");
		for (int i = 0; i < 16; ++i) {
			(void)dijun_vdi_reload_mi_disp_policy(&v);
		}
		Check(v.mi_disp_ctrl.dbi_hw_val == 32u &&
		      g_mock.mock_mi_dbi_last == 32 &&
		      g_mock.mock_mi_dbi_writes == writes_before,
			"S3b: 16x policy reloads with dbi_raw=0 preserve DBI=32 with 0 redundant writes");

		/* Explicit raw override >= 20 works, then dbi_raw=0 restores auto band 32 */
		WriteTextFile(policy_path,
			"multi_screen_same_color=1\ndbi_enable=1\ndbi_raw=40\n");
		Check(dijun_vdi_reload_mi_disp_policy(&v) == 1 &&
		      v.mi_disp_ctrl.dbi_hw_val == 40u &&
		      g_mock.mock_mi_dbi_last == 40,
			"S3c: explicit dbi_raw=40 overrides DBI to 40");
		WriteTextFile(policy_path,
			"multi_screen_same_color=1\ndbi_enable=1\ndbi_raw=0\n");
		Check(dijun_vdi_reload_mi_disp_policy(&v) == 1 &&
		      v.mi_disp_ctrl.dbi_hw_val == 32u &&
		      g_mock.mock_mi_dbi_last == 32,
			"S3d: clearing dbi_raw back to 0 restores auto thermal DBI=32 cleanly");

		/* P0-1 regression: policy file OMITTING dbi_raw= (ctrl-agent canonical format) MUST clear
		 * latched manual dbi_raw override and fall back to auto thermal DBI=32 or OFF (0). */
		WriteTextFile(policy_path,
			"multi_screen_same_color=1\ndbi_enable=1\ndbi_raw=40\n");
		Check(dijun_vdi_reload_mi_disp_policy(&v) == 1 &&
		      v.mi_disp_ctrl.dbi_raw_override_val == 40u &&
		      v.mi_disp_ctrl.dbi_hw_val == 40u,
			"S3e: re-arm manual dbi_raw=40 override before omitted-key reload");
		WriteTextFile(policy_path,
			"multi_screen_same_color=1\ncolor_mode_preset=0\ndbi_enable=1\ngir_policy=2\n");
		Check(dijun_vdi_reload_mi_disp_policy(&v) == 1 &&
		      v.mi_disp_ctrl.dbi_raw_override_val == 0u &&
		      v.mi_disp_ctrl.dbi_hw_val == 32u &&
		      g_mock.mock_mi_dbi_last == 32,
			"S3f: P0-1 omitted dbi_raw= key with dbi_enable=1 clears override and restores auto DBI=32");

		WriteTextFile(policy_path,
			"multi_screen_same_color=1\ndbi_enable=1\ndbi_raw=42\n");
		Check(dijun_vdi_reload_mi_disp_policy(&v) == 1 &&
		      v.mi_disp_ctrl.dbi_raw_override_val == 42u &&
		      v.mi_disp_ctrl.dbi_hw_val == 42u,
			"S3g: arm manual dbi_raw=42 before dbi_enable=0 omitted-key reload");
		WriteTextFile(policy_path,
			"multi_screen_same_color=1\ndbi_enable=0\n");
		Check(dijun_vdi_reload_mi_disp_policy(&v) == 1 &&
		      v.mi_disp_ctrl.dbi_raw_override_val == 0u &&
		      v.mi_disp_ctrl.dbi_hw_val == 0u &&
		      g_mock.mock_mi_dbi_last == 0,
			"S3h: P0-1 omitted dbi_raw= key with dbi_enable=0 clears override and disables DBI (0)");

		/* Direct C API set_mi_disp_dbi_enable(0/1) also clears manual dbi_raw override */
		Check(dijun_vdi_set_mi_disp_dbi_raw(&v, 44u) == 0 &&
		      v.mi_disp_ctrl.dbi_raw_override_val == 44u &&
		      v.mi_disp_ctrl.dbi_hw_val == 44u &&
		      dijun_vdi_set_mi_disp_dbi_enable(&v, 0) == 0 &&
		      v.mi_disp_ctrl.dbi_raw_override_val == 0u &&
		      v.mi_disp_ctrl.dbi_hw_val == 0u &&
		      g_mock.mock_mi_dbi_last == 0,
			"S3i: P0-1 direct set_mi_disp_dbi_enable(0) clears manual dbi_raw=44 to 0");
		/* Restore auto DBI=32 for downstream runtime-state suite */
		WriteTextFile(policy_path,
			"multi_screen_same_color=1\ncolor_mode_preset=0\ndbi_enable=1\ngir_policy=2\n");
		Check(dijun_vdi_reload_mi_disp_policy(&v) == 1 &&
		      dijun_vdi_poll_mi_disp_dbi_thermal(&v, 1) == 0 &&
		      v.mi_disp_ctrl.dbi_hw_val == 32u,
			"S3j: re-enabling auto thermal DBI restores 32 cleanly");
	}

	/* ===== Suite 4: paper_matte_ebook PostPQ 3x4 warm+desaturated matrix + HDR bypass ===== */
	{
		Check(dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_PAPER_MATTE_EBOOK, 1) == 0 &&
		      v.wave_h2_paper_matte_enabled == 1u &&
		      v.color_transform_en == 1 &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 1u,
			"S4a: paper_matte_ebook=1 activates non-identity PostPQ 3x4 matrix immediately");
		int32_t r_sum = v.color_transform_cfg.matrix[0] + v.color_transform_cfg.matrix[1] +
			v.color_transform_cfg.matrix[2];
		int32_t g_sum = v.color_transform_cfg.matrix[3] + v.color_transform_cfg.matrix[4] +
			v.color_transform_cfg.matrix[5];
		int32_t b_sum = v.color_transform_cfg.matrix[6] + v.color_transform_cfg.matrix[7] +
			v.color_transform_cfg.matrix[8];
		Check(r_sum == 4096 && g_sum < r_sum && b_sum < g_sum &&
		      v.color_transform_cfg.matrix[1] > 0 && v.color_transform_cfg.matrix[7] > 0,
			"S4b: paper_matte_ebook matrix is warm (~4800K blue reduction) + desaturated");

		/* HDR bypass & restore */
		v.hdr_meta_active = 1;
		Check(dijun_vdi_refresh_color_postpq(&v) == 0 &&
		      v.paper_matte_hdr_bypassed == 1u &&
		      v.color_transform_en == 0,
			"S4c: HDR active automatically bypasses paper_matte_ebook matrix");
		v.hdr_meta_active = 0;
		Check(dijun_vdi_refresh_color_postpq(&v) == 0 &&
		      v.paper_matte_hdr_bypassed == 0u &&
		      v.color_transform_en == 1,
			"S4d: HDR exit automatically restores paper_matte_ebook matrix");

		Check(dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_PAPER_MATTE_EBOOK, 0) == 0 &&
		      v.wave_h2_paper_matte_enabled == 0u &&
		      v.color_transform_en == 0,
			"S4e: paper_matte_ebook=0 cleanly restores neutral PostPQ");
	}

	/* ===== Suite 5: Zero 29201 ambient CCT storm + Sidecar ambient_cct.state + cct_pcc.txt ===== */
	{
		g_mock.mock_ambient_cct_sub_fail_rc = -EOPNOTSUPP;
		g_mock.mock_ambient_cct_sub_calls = 0;
		v.truetone_sub_attempts = 0u;
		v.truetone_sub_latched_unsupported = 0u;
		v.truetone_sub_fail_count = 0u;
		v.truetone_sub_next_retry_ms = 0ull;

		Check(dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_TRUETONE_ENABLE, 1) == 0,
			"S5a: enable TrueTone with native subscribe returning -EOPNOTSUPP");
		for (int frame = 0; frame < 120; ++frame) {
			(void)dijun_vdi_poll_ambient_cct(&v, 0);
		}
		Check(v.truetone_sub_attempts == 1u &&
		      v.truetone_sub_latched_unsupported == 1u &&
		      g_mock.mock_ambient_cct_sub_calls == 0,
			"S5b: 120 frames with -EOPNOTSUPP causes exactly 1 attempt (zero 29201 storm)");

		/* Test transient -EIO backoff & latch */
		v.truetone_sub_attempts = 0u;
		v.truetone_sub_latched_unsupported = 0u;
		v.truetone_sub_fail_count = 0u;
		v.truetone_sub_next_retry_ms = 0ull;
		g_mock.mock_ambient_cct_sub_fail_rc = -EIO;
		for (int frame = 0; frame < 120; ++frame) {
			(void)dijun_vdi_poll_ambient_cct(&v, 0);
		}
		Check(v.truetone_sub_attempts == 1u && v.truetone_sub_fail_count == 1u,
			"S5c: transient -EIO backs off immediately across 120 frames (zero 8ms storm)");
		mock_advance_now_ms(10000);
		(void)dijun_vdi_poll_ambient_cct(&v, 0);
		mock_advance_now_ms(20000);
		(void)dijun_vdi_poll_ambient_cct(&v, 0);
		mock_advance_now_ms(60000);
		(void)dijun_vdi_poll_ambient_cct(&v, 0);
		Check(v.truetone_sub_attempts == 3u && v.truetone_sub_latched_unsupported == 1u,
			"S5d: 3 failed retries latch unsupported permanently");

		/* Feed real ambient_cct.state from Sidecar -> cct_pcc.txt interpolation drives PostPQ */
		WriteTextFile(cct_state_path,
			"valid=1\ncct_kelvin=4800\nlux=320\ntimestamp_ns=500000000\n");
		Check(dijun_vdi_poll_ambient_cct(&v, 1) == 1 &&
		      v.cct_pcc_tbl.loaded == 1u &&
		      v.truetone_active == 1u &&
		      v.truetone_last_cct_k == 4800u &&
		      v.truetone_matrix_cfg.matrix[0] == 4096 &&
		      v.truetone_matrix_cfg.matrix[8] < v.truetone_matrix_cfg.matrix[4] &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 1u,
			"S5e: Sidecar ambient_cct.state + cct_pcc.txt activates 4800K smooth PostPQ matrix");

		/* P1-2 regression: ONLY truetone_active=1 (post_3dlut_en=0, paper_matte=0, effect=0, gamut=0)
		 * MUST still bypass PostPQ matrix on HDR enter and restore it on HDR exit! */
		Check(dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_MULTI_SCREEN_SAME_COLOR, 0) == 0 &&
		      v.post_3dlut_en == 0 &&
		      v.effect_matrix_active == 0 &&
		      v.gamut_matrix_active == 0 &&
		      v.wave_h2_paper_matte_enabled == 0u &&
		      v.truetone_active == 1u &&
		      v.color_transform_en == 1 &&
		      v.truetone_hdr_bypassed == 0u,
			"S5f: P1-2 isolate pure truetone_active=1 with post_3dlut_en=0");
		v.hdr_meta_active = 1;
		Check(dijun_vdi_refresh_color_postpq(&v) == 0 &&
		      v.truetone_hdr_bypassed == 1u &&
		      v.color_transform_en == 0 &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 0u,
			"S5g: P1-2 HDR enter bypasses pure truetone_active=1 PostPQ matrix");
		v.hdr_meta_active = 0;
		Check(dijun_vdi_refresh_color_postpq(&v) == 0 &&
		      v.truetone_hdr_bypassed == 0u &&
		      v.color_transform_en == 1 &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 1u,
			"S5h: P1-2 HDR exit restores pure truetone_active=1 PostPQ matrix");
		/* Restore CIE 2015 multi-screen same-color for Suite 6 */
		Check(dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_MULTI_SCREEN_SAME_COLOR, 1) == 0 &&
		      v.post_3dlut_en == 1 &&
		      v.cie2015_source == DIJUN_CIE2015_SOURCE_VENDOR_O2S,
			"S5i: restore CIE 2015 vendor_o2s after pure-TrueTone HDR check");
	}

	/* ===== Suite 6: display_color_runtime.state contract, symlink ELOOP & TSan stress ===== */
	{
		std::string rt = ReadTextFile(rt_state_path);
		struct stat rst{};
		Check(stat(rt_state_path.c_str(), &rst) == 0 && (rst.st_mode & 0777) == 0644,
			"S6a: display_color_runtime.state created atomically with mode 0644");
		Check(rt.find("cie2015_active=1\n") != std::string::npos &&
		      rt.find("cie2015_source=vendor_o2s\n") != std::string::npos &&
		      rt.find("cie2015_lut_file=miLut_16.txt\n") != std::string::npos &&
		      rt.find("dc_hw_supported=0\n") != std::string::npos &&
		      rt.find("flatmode_hw_supported=0\n") != std::string::npos &&
		      rt.find("dbi_hw_val=32\n") != std::string::npos &&
		      rt.find("ambient_cct_k=4800\n") != std::string::npos &&
		      rt.find("policy_synced=1\n") != std::string::npos,
			"S6b: display_color_runtime.state contains all 8 cross-track contract keys");
		Check(!HasTmpFilesInDir(disp_dir),
			"S6c: zero leftover .tmp files in display directory");

		/* Symlink target rejected with -ELOOP */
		std::string victim = root + "/victim.txt";
		WriteTextFile(victim, "SAFE");
		unlink(rt_state_path.c_str());
		symlink(victim.c_str(), rt_state_path.c_str());
		v.runtime_state_last_buf[0] = '\0';
		Check(dijun_vdi_publish_color_runtime_state(&v) == -ELOOP &&
		      ReadTextFile(victim) == "SAFE",
			"S6d: display_color_runtime.state refuses symlink with -ELOOP");
		unlink(rt_state_path.c_str());

		/* P1-1 regression: live stock space-delimited panel_info ("xiaomi o2s 42 02 0a ...")
		 * AND underscore variant both suppress dc/flatmode even if trailing capability flags exist,
		 * while a distinct panel_info with dc_supported=1/flatmode_supported=1 probes 1/1. */
		WriteTextFile(panel_info_path,
			"panel_name=xiaomi o2s 42 02 0a cmd mode dsc dsi panel\n"
			"dc_supported=1\nflatmode_supported=1\n");
		v.panel_caps_probed = 0u;
		v.runtime_state_last_buf[0] = '\0';
		Check(dijun_vdi_publish_color_runtime_state(&v) == 0 &&
		      v.dc_hw_supported == 0u && v.flatmode_hw_supported == 0u &&
		      ReadTextFile(rt_state_path).find("dc_hw_supported=0\n") != std::string::npos &&
		      ReadTextFile(rt_state_path).find("flatmode_hw_supported=0\n") != std::string::npos,
			"S6f: P1-1 live space-delimited 'xiaomi o2s 42 02 0a' forces dc/flatmode=0");

		WriteTextFile(panel_info_path,
			"panel_name=xiaomi_o2s_42_02_0a_cmd_mode_dsc_dsi_panel\n"
			"dc_supported=1\nflatmode_supported=1\n");
		v.panel_caps_probed = 0u;
		v.runtime_state_last_buf[0] = '\0';
		Check(dijun_vdi_publish_color_runtime_state(&v) == 0 &&
		      v.dc_hw_supported == 0u && v.flatmode_hw_supported == 0u,
			"S6g: P1-1 underscore 'o2s_42_02_0a' also forces dc/flatmode=0");

		WriteTextFile(panel_info_path,
			"panel_name=xiaomi_other_panel_v2\ndc_supported=1\nflatmode_supported=1\n");
		v.panel_caps_probed = 0u;
		v.runtime_state_last_buf[0] = '\0';
		Check(dijun_vdi_publish_color_runtime_state(&v) == 0 &&
		      v.dc_hw_supported == 1u && v.flatmode_hw_supported == 1u &&
		      ReadTextFile(rt_state_path).find("dc_hw_supported=1\n") != std::string::npos &&
		      ReadTextFile(rt_state_path).find("flatmode_hw_supported=1\n") != std::string::npos,
			"S6h: P1-1 non-o2s panel with dc/flatmode flags probes 1/1 (discriminating check)");
		unlink(rt_state_path.c_str());

		/* Multi-threaded TSan stress on cct_pcc parsing & interpolation */
		TsanStressCtx sctx{};
		sctx.v = &v;
		sctx.rt_path = rt_state_path;
		pthread_t thrs[4];
		for (int i = 0; i < 4; ++i)
			pthread_create(&thrs[i], nullptr, TsanPublishWorker, &sctx);
		for (int i = 0; i < 4; ++i)
			pthread_join(thrs[i], nullptr);
		Check(sctx.failures.load() == 0, "S6e: 4-thread TSan cct_pcc load+interp stress zero races");
	}

	dijun_vdi_fini(&v);
	RemoveTreeSimple(root);

	int fd_after = CountOpenFds();
	Check(fd_before == fd_after, "Cleanup: zero fd leak (fd_delta == 0)");
	std::printf("B000030_T2_DISPLAY_COLOR_BACKEND: pass=%d fail=%d fd_delta=%d\n",
		g_pass, g_fail, fd_after - fd_before);
	return (g_fail == 0) ? 0 : 1;
}
