/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * b000027 Track-3 Four-in-One Integration Unit Test (Normal + ASan/UBSan/LSan + TSan):
 *   Suite 1: Xiaomi multipanel color base 1 (Stage 1D CIE 2015 /mnt/vendor/persist/display,
 *            boot activation, -EACCES PERM_DENIED vs -EPROTO PANEL_MISMATCH, 3DLUT handoff)
 *   Suite 2: Xiaomi multipanel color base 2 (all 5 mi_disp setters dc/dc_bl/gir/dbi_en/dbi_raw
 *            actively wired in production lifecycle, real thermal polling, fail-closed True Tone
 *            ambient CCT & Wave H2 B-6 7-feature production interfaces)
 *   Suite 3: Settings color adjustment end-to-end (.130 0xcd dimming GMP 0x00100001 Vivid,
 *            0x00000001 Standard, 0xcd XCC 48B color-temp wheel with real_mode=1 -> display_color.state
 *            -> composer_vdi PostPQ MUL_MATRIX + flat_mode/CIE 2015 coordination)
 *   Suite 4: Non-blanking backlight floor clamp [15, 16383] vs real screen-off BRI=0 + fd_delta==0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "dijun_cie2015_3dlut.h"
#include "dijun_color_state.h"
#include "dijun_drm.h"
#include "dijun_mi_disp_ctrl.h"
#include "../display_engine_bridge/dijun_color_math.h"
#include "mock_state.h"

extern "C" {
int32_t SetDisplayPowerStatus(uint32_t devId, uint32_t status);
int32_t SetDisplayBacklight(uint32_t devId, uint32_t level);
struct dijun_vdi *dijun_vdi_get_kms_for_test(uint32_t devId);
}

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

int CountOpenFds()
{
	DIR *d = opendir("/proc/self/fd");
	if (!d)
		return -1;
	int n = 0;
	while (struct dirent *e = readdir(d)) {
		if (e->d_name[0] != '.')
			n++;
	}
	closedir(d);
	return n;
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

std::string MakeSyntheticLutText(uint32_t scale_r_pm, uint32_t scale_g_pm, uint32_t scale_b_pm)
{
	static const uint16_t kGrid[17] = {
		0u, 256u, 512u, 768u, 1024u, 1280u, 1536u, 1792u,
		2048u, 2303u, 2559u, 2815u, 3071u, 3327u, 3583u, 3839u, 4095u
	};
	std::string out;
	out.reserve(160000u);
	char line[96];
	for (uint32_t idx = 0u; idx < 4913u; ++idx) {
		uint32_t r = idx % 17u;
		uint32_t g = (idx / 17u) % 17u;
		uint32_t b = idx / 289u;
		uint32_t ir = kGrid[r], ig = kGrid[g], ib = kGrid[b];
		uint32_t orv = (ir * scale_r_pm) / 1000u;
		uint32_t ogv = (ig * scale_g_pm) / 1000u;
		uint32_t obv = (ib * scale_b_pm) / 1000u;
		if (orv > 4095u) orv = 4095u;
		if (ogv > 4095u) ogv = 4095u;
		if (obv > 4095u) obv = 4095u;
		int n = std::snprintf(line, sizeof(line), "%u\t%u\t%u\t%u\t%u\t%u\n",
			ir, ig, ib, orv, ogv, obv);
		out.append(line, static_cast<size_t>(n));
	}
	return out;
}

std::vector<uint8_t> WrapDimming(const std::vector<uint8_t> &payload, uint32_t real_mode)
{
	std::vector<uint8_t> v = payload;
	uint32_t tail[4] = { real_mode, 1u, 10u, 0u };
	size_t off = v.size();
	v.resize(off + 16u);
	std::memcpy(v.data() + off, tail, 16u);
	return v;
}

std::vector<uint8_t> MakeXccQ15(const int32_t rows[12])
{
	std::vector<uint8_t> v(48u, 0u);
	std::memcpy(v.data(), rows, 48u);
	return v;
}

void CleanupFile(const std::string &p)
{
	(void)::unlink(p.c_str());
}

} // namespace

int main()
{
	int fdPreSuite1 = CountOpenFds();

	const char *tmpEnv = std::getenv("TMPDIR");
	std::string baseDir;
	if (tmpEnv && tmpEnv[0] == '/') {
		baseDir = tmpEnv;
	} else {
		char cwdBuf[512]{};
		baseDir = (::getcwd(cwdBuf, sizeof(cwdBuf)) != nullptr) ? std::string(cwdBuf) : std::string("/tmp");
	}
	std::string workDir = baseDir +
		"/b000027_t3_disp_" + std::to_string(static_cast<long>(getpid()));
	std::string persistDir = workDir + "/persist_display";
	(void)::mkdir(workDir.c_str(), 0755);
	(void)::mkdir(persistDir.c_str(), 0755);

	std::string wpPath = workDir + "/wp_info";
	std::string lutP3Path = persistDir + "/LUT_P3_D65_0.txt";
	std::string lutP3D75Path = persistDir + "/LUT_P3_D75_0.txt";
	std::string lutSrgbPath = persistDir + "/LUT_sRGB_D65_0.txt";
	std::string caliPath = persistDir + "/screenColorCal_panelInfo.txt";
	std::string policyPath = workDir + "/mi_disp_policy.conf";
	std::string thermDir = workDir + "/sys_thermal";
	std::string tz0Dir = thermDir + "/thermal_zone0";
	std::string tz25Dir = thermDir + "/thermal_zone25";
	std::string tz0Type = tz0Dir + "/type";
	std::string tz0Temp = tz0Dir + "/temp";
	std::string tz25Type = tz25Dir + "/type";
	std::string tz25Temp = tz25Dir + "/temp";
	std::string colorStatePath = workDir + "/display_color.state";

	(void)::mkdir(thermDir.c_str(), 0755);
	(void)::mkdir(tz0Dir.c_str(), 0755);
	(void)::mkdir(tz25Dir.c_str(), 0755);

	Check(WriteTextFile(wpPath, "a1b2c3d4e5f60718\n"),
		"setup wp_info");
	Check(WriteTextFile(caliPath, "A1B2C3D4E5F60718\n"),
		"setup matching screenColorCal_panelInfo.txt");
	Check(WriteTextFile(lutP3Path, MakeSyntheticLutText(980u, 995u, 960u)),
		"setup CIE2015 P3 3DLUT");
	Check(WriteTextFile(lutP3D75Path, MakeSyntheticLutText(960u, 992u, 998u)),
		"setup CIE2015 P3 D75 3DLUT");
	Check(WriteTextFile(lutSrgbPath, MakeSyntheticLutText(950u, 990u, 940u)),
		"setup CIE2015 sRGB 3DLUT");
	Check(WriteTextFile(policyPath,
		"dc_enable=1\ngir_policy=1\ndbi_enable=1\n"),
		"setup mi_disp_policy.conf (valid keys only)");
	Check(WriteTextFile(tz0Type, "cpu-crg\n") && WriteTextFile(tz0Temp, "75000\n"),
		"setup thermal_zone0 = cpu-crg 75.0C (must be ignored)");
	Check(WriteTextFile(tz25Type, "shell-thermal\n") && WriteTextFile(tz25Temp, "38500\n"),
		"setup thermal_zone25 = shell-thermal 38.5C");

	/* ===== Suite 1: CIE 2015 error classification (-EPROTO vs -EACCES) & boot activation ===== */
	{
		/* 1a. Panel mismatch returns -EPROTO (never conflated with -EACCES) */
		std::string badDir = workDir + "/bad_persist";
		(void)::mkdir(badDir.c_str(), 0755);
		WriteTextFile(badDir + "/screenColorCal_panelInfo.txt", "deadbeef00112233\n");
		WriteTextFile(badDir + "/LUT_P3_D65_0.txt", MakeSyntheticLutText(980u, 995u, 960u));
		auto *cfg = new struct dijun_dpu_lut_3d_cfg();
		uint64_t hash = 0ull;
		int prof = 0;
		int status = 0;
		int rc = dijun_cie2015_load_for_gamut(badDir.c_str(), wpPath.c_str(),
			6 /* DISPLAY_P3 */, 0, cfg, &hash, &prof, &status);
		Check(rc == -EPROTO && status == DIJUN_CIE2015_STATUS_PANEL_MISMATCH &&
		      std::strcmp(dijun_cie2015_status_name(status), "PANEL_MISMATCH") == 0,
		      "S1a: panel mismatch returns -EPROTO -> STATUS_PANEL_MISMATCH");

		/* 1b. Permission denied (-EACCES) classifies distinctly as STATUS_PERM_DENIED (when non-root) */
		if (geteuid() != 0) {
			std::string eaccesDir = workDir + "/eacces_persist";
			(void)::mkdir(eaccesDir.c_str(), 0755);
			std::string eaccesLut = eaccesDir + "/LUT_P3_D65_0.txt";
			WriteTextFile(eaccesDir + "/screenColorCal_panelInfo.txt", "A1B2C3D4E5F60718\n");
			WriteTextFile(eaccesLut, MakeSyntheticLutText(980u, 995u, 960u));
			(void)::chmod(eaccesLut.c_str(), 0000);
			int permProf = 0;
			int permStatus = 0;
			int prc = dijun_cie2015_load_for_gamut(eaccesDir.c_str(), wpPath.c_str(),
				6 /* DISPLAY_P3 */, 0, cfg, &hash, &permProf, &permStatus);
			(void)::chmod(eaccesLut.c_str(), 0644);
			Check(prc == -EACCES && permStatus == DIJUN_CIE2015_STATUS_PERM_DENIED &&
			      std::strcmp(dijun_cie2015_status_name(permStatus), "PERM_DENIED") == 0,
			      "S1b: real -EACCES classifies strictly as STATUS_PERM_DENIED (not panel_mismatch)");
			CleanupFile(eaccesDir + "/screenColorCal_panelInfo.txt");
			CleanupFile(eaccesLut);
			(void)::rmdir(eaccesDir.c_str());
		} else {
			Check(std::strcmp(dijun_cie2015_status_name(DIJUN_CIE2015_STATUS_PERM_DENIED),
				"PERM_DENIED") == 0,
				"S1b: STATUS_PERM_DENIED name verified (root bypasses DAC 0000)");
		}
		delete cfg;
		CleanupFile(badDir + "/screenColorCal_panelInfo.txt");
		CleanupFile(badDir + "/LUT_P3_D65_0.txt");
		(void)::rmdir(badDir.c_str());
		Check(CountOpenFds() == fdPreSuite1, "S1c-fd: CIE 2015 loader fd_delta == 0");
	}

	/* ===== Suite 1c + Suite 2 + Suite 3 + Suite 4 on full OS4 6.18 mock DPU ===== */
	mock_reset();
	mock_enable_os4_618_d1p();
	int fdBase = CountOpenFds();
	g_mock.mock_mi_disp_param_present = 1;
	g_mock.backlight_present = 1;
	g_mock.backlight_max = 16383u;
	g_mock.backlight_hw = 5460u;

	struct dijun_vdi v{};
	Check(dijun_vdi_init(&v) == 0, "VDI init ok");
	dijun_vdi_set_cie2015_paths(&v, persistDir.c_str(), wpPath.c_str());
	dijun_vdi_set_mi_disp_policy_paths(&v, policyPath.c_str(), thermDir.c_str());
	dijun_vdi_set_color_state_path(&v, colorStatePath.c_str());

	/* Boot / power_on must activate CIE 2015 3DLUT AND call all 5 mi_disp setters in production */
	Check(dijun_vdi_power_on(&v) == 0, "S1c/S2a: power_on ok");
	Check(v.cie2015_boot_attempted == 1 &&
	      v.cie2015_last_status == DIJUN_CIE2015_STATUS_ACTIVE &&
	      v.cie2015_active_count >= 1u &&
	      v.post_3dlut_en == 1 &&
	      g_mock.last_dsi_commit.post_3dlut_enable == 1u &&
	      g_mock.last_dsi_commit.post_3dlut_blob != 0u,
	      "S1c: boot power_on automatically loads CIE 2015 persist 17x17x17 3DLUT into DPU");

	/* Backlight set updates dc_backlight(18) + throttled thermal check */
	Check(dijun_vdi_backlight_set_for_vdi(&v, 180u) == 0, "S2a: backlight_set_for_vdi ok");

	/* Verify ALL 5 mi_disp setters had real production invocations & matched thermal_zone25 shell-thermal */
	Check(v.mi_disp_ctrl.prod_policy_applied == 1 &&
	      v.mi_disp_ctrl.dc_setter_calls >= 1u &&
	      v.mi_disp_ctrl.dc_bl_setter_calls >= 1u &&
	      v.mi_disp_ctrl.gir_setter_calls >= 1u &&
	      v.mi_disp_ctrl.dbi_en_setter_calls >= 1u &&
	      v.mi_disp_ctrl.dbi_temp_valid == 1 &&
	      v.mi_disp_ctrl.dbi_last_temp_c == 38 &&
	      v.mi_disp_ctrl.dbi_thermal_zone_cached == 26u &&
	      g_mock.mock_mi_dc_writes >= 1 && g_mock.mock_mi_dc_last == 1 &&
	      g_mock.mock_mi_dc_bl_writes >= 1 && g_mock.mock_mi_dc_bl_last > 0 &&
	      g_mock.mock_mi_gir_writes >= 1 && g_mock.mock_mi_gir_last == 1 &&
	      g_mock.mock_mi_dbi_writes >= 1 && g_mock.mock_mi_dbi_last == 36,
	      "S2a: power_on + backlight_set wired dc/dc_bl/gir/dbi_en and matched shell-thermal tz25 (38C->36, skipped cpu-crg 75C)");

	/* Update real shell-thermal file to 42.5C -> DBI band transitions 36 -> 40 */
	WriteTextFile(tz25Temp, "42500\n");
	Check(dijun_vdi_poll_mi_disp_dbi_thermal(&v, 1) == 0 &&
	      v.mi_disp_ctrl.dbi_last_temp_c == 42 &&
	      g_mock.mock_mi_dbi_last == 40,
	      "S2b: real shell-thermal polling 42.5C advances DBI band to 40");

	/* Directory with only cpu-crg (no shell-thermal) -> fail-closed (never falls back to thermal_zone0!) */
	std::string cpuOnlyDir = workDir + "/sys_thermal_cpu_only";
	std::string cpuOnlyTz0 = cpuOnlyDir + "/thermal_zone0";
	(void)::mkdir(cpuOnlyDir.c_str(), 0755);
	(void)::mkdir(cpuOnlyTz0.c_str(), 0755);
	WriteTextFile(cpuOnlyTz0 + "/type", "cpu-crg\n");
	WriteTextFile(cpuOnlyTz0 + "/temp", "72000\n");
	dijun_vdi_set_mi_disp_policy_paths(&v, policyPath.c_str(), cpuOnlyDir.c_str());
	Check(dijun_vdi_poll_mi_disp_dbi_thermal(&v, 1) == -ENOENT &&
	      v.mi_disp_ctrl.dbi_temp_valid == 0,
	      "S2c: missing shell-thermal fails closed and never falls back to thermal_zone0 cpu-crg");
	CleanupFile(cpuOnlyTz0 + "/type");
	CleanupFile(cpuOnlyTz0 + "/temp");
	(void)::rmdir(cpuOnlyTz0.c_str());
	(void)::rmdir(cpuOnlyDir.c_str());
	dijun_vdi_set_mi_disp_policy_paths(&v, policyPath.c_str(), thermDir.c_str());

	/* ===== Suite 2d: Fail-closed True Tone ambient CCT & Wave H2 B-6 7 features ===== */
	{
		struct dijun_truetone_ambient_sample badSample{};
		badSample.valid = 0u;
		badSample.cct_kelvin = 4000u;
		Check(dijun_vdi_apply_truetone_ambient_cct(&v, 1, &badSample) == -ENODATA &&
		      v.truetone_active == 0,
		      "S2d: True Tone rejects invalid/missing sensor sample fail-closed");

		struct dijun_truetone_ambient_sample oobSample{};
		oobSample.valid = 1u;
		oobSample.cct_kelvin = 1500u;
		Check(dijun_vdi_apply_truetone_ambient_cct(&v, 1, &oobSample) == -EINVAL &&
		      v.truetone_active == 0,
		      "S2d: True Tone rejects out-of-range 1500K sample");

		struct dijun_truetone_ambient_sample warmSample{};
		warmSample.valid = 1u;
		warmSample.lux = 250u;
		warmSample.cct_kelvin = 3000u;
		warmSample.timestamp_ns = 123456789ull;
		Check(dijun_vdi_apply_truetone_ambient_cct(&v, 1, &warmSample) == 0 &&
		      v.truetone_active == 1 &&
		      v.truetone_last_cct_k == 3000u &&
		      v.truetone_matrix_cfg.matrix[0] == 4096 &&
		      v.truetone_matrix_cfg.matrix[8] < v.truetone_matrix_cfg.matrix[4] &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 1u,
		      "S2d: True Tone 3000K warm real CCT applies bounded warm Q12 matrix to PostPQ");

		struct dijun_truetone_ambient_sample coolSample{};
		coolSample.valid = 1u;
		coolSample.lux = 800u;
		coolSample.cct_kelvin = 9000u;
		Check(dijun_vdi_apply_truetone_ambient_cct(&v, 1, &coolSample) == 0 &&
		      v.truetone_active == 1 &&
		      v.truetone_matrix_cfg.matrix[0] < 4096 &&
		      v.truetone_matrix_cfg.matrix[8] == 4096,
		      "S2d: True Tone 9000K cool real CCT applies bounded cool Q12 matrix");

		Check(dijun_vdi_apply_truetone_ambient_cct(&v, 0, nullptr) == 0 &&
		      v.truetone_active == 0 && v.truetone_enabled == 0,
		      "S2d: True Tone disable cleanly restores neutral PostPQ");

		/* Wave H2 B-6 7 features */
		Check(dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_DC_DIMMING, 1) == 0 &&
		      dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_GIR_UNIFORMITY, 2) == 0 &&
		      dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_DBI_THERMAL_COMP, 1) == 0 &&
		      dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_CIE2015_WHITEPOINT, 1) == 0 &&
		      v.cie2015_profile_active == DIJUN_CIE2015_PROFILE_P3_D75 &&
		      dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_CIE2015_WHITEPOINT, 0) == 0 &&
		      v.cie2015_profile_active == DIJUN_CIE2015_PROFILE_P3_D65 &&
		      dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_TRUETONE_ENABLE, 0) == 0 &&
		      dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_ULTRA_DARK_FLOOR, 15) == 0 &&
		      dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_PAPER_MATTE_EBOOK, 1) == 0 &&
		      v.wave_h2_paper_matte_enabled == 1 &&
		      dijun_vdi_set_wave_h2_display_feature(&v, DIJUN_WAVE_H2_FEAT_PAPER_MATTE_EBOOK, 0) == 0 &&
		      dijun_vdi_set_wave_h2_display_feature(&v, 99u, 1) == -ENOTSUP,
		      "S2e: Wave H2 B-6 all 7 production features validated and unknown rejected");
	}

	/* ===== Suite 3: Settings Color Mode (.130 0xcd Vivid / Standard / ColorTemp wheel) ===== */
	{
		dijun_color_pipeline pipe{};
		dijun_color_pipeline_init(&pipe);
		dijun_color_effect_state st{};
		int changed = 0;

		/* 3a: .130 Vivid mode sends MODE_DIMMING (0xcd) with real_mode = 0x00100001 */
		auto vividDim = WrapDimming({}, 0x00100001u);
		Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_DIMMING,
			vividDim.data(), vividDim.size(), &st, &changed) == 1 &&
		      changed == 1 &&
		      (st.flags & (DIJUN_COLOR_FLAG_ACTIVE | DIJUN_COLOR_FLAG_HAS_GMP)) ==
		          (DIJUN_COLOR_FLAG_ACTIVE | DIJUN_COLOR_FLAG_HAS_GMP) &&
		      st.matrix[0] == 4580 && st.matrix[4] == 4272 && st.matrix[8] == 4666,
		      "S3a: .130 0xcd dimming GMP 0x00100001 activates kVivid matrix (not wiped by low byte 1)");

		int ipcRc = 0;
		Check(dijun_color_publish_state_and_notify(&st, colorStatePath.c_str(), nullptr, &ipcRc) == 0,
			"S3a: publish Vivid display_color.state ok");
		Check(dijun_vdi_reload_color_effect_state(&v) == 0 &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 1u &&
		      g_mock.last_matrix_blob_data.matrix[0] == 4580 &&
		      v.post_3dlut_en == 0 &&
		      std::strcmp(g_mock.mock_mi_disp_param_last, "6 0\n") == 0,
		      "S3a: Vivid switches DPU MUL_MATRIX=kVivid, flat_mode=0, 3DLUT bypassed");

		/* 3b: .130 Color Temp wheel sends MODE_DIMMING (0xcd) XCC real_mode=0x00000001 + 48B warm Q15 */
		const int32_t warmRows[12] = {
			0, 32768, 0, 0,
			0, 0, 28672, 0,
			0, 0, 0, 24576
		};
		auto warmDim = WrapDimming(MakeXccQ15(warmRows), 0x00000001u);
		Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_DIMMING,
			warmDim.data(), warmDim.size(), &st, &changed) == 1 &&
		      changed == 1 &&
		      (st.flags & DIJUN_COLOR_FLAG_HAS_XCC) != 0u &&
		      st.matrix[0] == 4580 && st.matrix[8] < 4000,
		      "S3b: .130 0xcd dimming XCC 48B warm payload with real_mode=1 composes over Vivid");

		/* 3c: Reset XCC via 0xcd real_mode=1 + 48B zeros, then switch back to Standard (0x00000001) */
		const int32_t zeroRows[12] = {};
		auto zeroXccDim = WrapDimming(MakeXccQ15(zeroRows), 0x00000001u);
		Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_XCC, DIJUN_DE_MODE_DIMMING,
			zeroXccDim.data(), zeroXccDim.size(), &st, &changed) == 1 &&
		      (st.flags & DIJUN_COLOR_FLAG_HAS_XCC) == 0u,
		      "S3c: 0xcd XCC real_mode=1 with 48B zeros resets XCC cleanly");

		auto stdDim = WrapDimming({}, 0x00000001u);
		Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_DIMMING,
			stdDim.data(), stdDim.size(), &st, &changed) == 1 &&
		      changed == 1 &&
		      (st.flags & DIJUN_COLOR_FLAG_ACTIVE) == 0u,
		      "S3c: .130 0xcd dimming GMP 0x00000001 restores Standard identity");

		Check(dijun_color_publish_state_and_notify(&st, colorStatePath.c_str(), nullptr, &ipcRc) == 0,
			"S3c: publish Standard display_color.state ok");
		Check(dijun_vdi_reload_color_effect_state(&v) == 0 &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 0u &&
		      v.post_3dlut_en == 1 &&
		      g_mock.last_dsi_commit.post_3dlut_enable == 1u &&
		      std::strcmp(g_mock.mock_mi_disp_param_last, "6 1\n") == 0,
		      "S3c: Standard restores flat_mode=1 + CIE 2015 17x17x17 3DLUT and clears MUL_MATRIX");
	}

	/* ===== Suite 4: Production non-blanking backlight clamp vs real screen-off BRI=0 ===== */
	{
		Check(dijun_vdi_clamp_nonblank_hw_bl(&v, 0u, 16383u, 0) == 15u &&
		      dijun_vdi_clamp_nonblank_hw_bl(&v, 7u, 16383u, 0) == 15u &&
		      dijun_vdi_clamp_nonblank_hw_bl(&v, 15u, 16383u, 0) == 15u &&
		      dijun_vdi_clamp_nonblank_hw_bl(&v, 5460u, 16383u, 0) == 5460u &&
		      dijun_vdi_clamp_nonblank_hw_bl(&v, 20000u, 16383u, 0) == 16383u &&
		      dijun_vdi_clamp_nonblank_hw_bl(&v, 0u, 16383u, 1) == 0u,
		      "S4a: non-blanking clamp enforces [15, 16383] while real blanking strictly preserves 0");

		/* Production slow-path low input & active mode-switch transient level=0 clamp */
		v.bootanim_window_closed = 1;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 1u) == 0 && g_mock.backlight_hw >= 15u,
			"S4a-prod1: production backlight_set_for_vdi(1) clamps >= 15");
		v.has_pending_mode = 1;
		const uint32_t hitsBefore = v.nonblank_bl_clamp_hits;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == 15u &&
		      v.nonblank_bl_clamp_hits == hitsBefore + 1u,
		      "S4a-prod2: active mode-switch transient level=0 clamps to floor 15 (zero black flash)");
		v.has_pending_mode = 0;

		/* Steady non-modeset level=0 and power_off strictly write hardware BRI=0 */
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 && g_mock.backlight_hw == 0u,
			"S4a-prod3: steady level=0 writes real BRI=0");

		/* Power off triggers dbi_raw(20 -> OFF) and preserves real screen-off BRI=0 */
		Check(dijun_vdi_power_off(&v) == 0 &&
		      v.mi_disp_ctrl.dbi_raw_setter_calls >= 1u &&
		      g_mock.mock_mi_dbi_last == 0 &&
		      g_mock.backlight_hw == 0u,
		      "S4b: power_off wires dbi_raw(0) and enforces real screen-off BRI=0");
	}

	dijun_vdi_fini(&v);

	int fdAfter = CountOpenFds();
	Check(fdAfter == fdBase, "S4c: fd_delta == 0");

	/* ===== Suite 5: End-to-End VDI Production Entry WITHOUT mi_disp_policy.conf (Fast + Slow Path) ===== */
	{
		std::string absentPolicy = workDir + "/absent_policy.conf";
		CleanupFile(absentPolicy);
		WriteTextFile(tz25Temp, "38500\n");
		::setenv(DIJUN_MI_DISP_POLICY_ENV_KEY, absentPolicy.c_str(), 1);
		::setenv(DIJUN_MI_DISP_THERMAL_ENV_KEY, thermDir.c_str(), 1);

		mock_reset();
		mock_enable_os4_618_d1p();
		g_mock.mock_mi_disp_param_present = 1;
		g_mock.backlight_present = 1;
		g_mock.backlight_max = 16383u;
		g_mock.backlight_hw = 0u;
		mock_set_now_ms(40000);

		Check(SetDisplayPowerStatus(0u, 0u /* POWER_STATUS_ON */) == 0,
			"S5a: SetDisplayPowerStatus(ON) without policy file");
		struct dijun_vdi *kms = dijun_vdi_get_kms_for_test(0u);
		Check(kms != nullptr, "S5a: dijun_vdi_get_kms_for_test(0) non-null");
		if (kms != nullptr) {
			kms->bootanim_window_closed = 1;
			kms->wake_bl_gate_armed = 0u;
		}
		int fdS5Start = CountOpenFds();

		/* Drive steady state lock-free fast path SetDisplayBacklight(2000 -> low DBV <= 411) */
		Check(SetDisplayBacklight(0u, 2000u) == 0 &&
		      g_mock.backlight_hw >= 15u &&
		      g_mock.backlight_hw <= DIJUN_MI_DISP_GIR_LOW_BL_ON_DBV &&
		      g_mock.mock_mi_dc_writes >= 1 && g_mock.mock_mi_dc_last == 1 &&
		      g_mock.mock_mi_dc_bl_writes >= 1 && g_mock.mock_mi_dc_bl_last == static_cast<int32_t>(g_mock.backlight_hw) &&
		      g_mock.mock_mi_gir_writes >= 1 && g_mock.mock_mi_gir_last == 1 &&
		      g_mock.mock_mi_dbi_writes >= 1 && g_mock.mock_mi_dbi_last == 36,
		      "S5b: default production SetDisplayBacklight(2000) fires dc(8)=1, dc_bl(18)=hw, gir(19)=1, dbi(20)=36 with ZERO policy file");

		/* Second fast-path low-DBV step updates dc_backlight(18) smoothly */
		const int dcBlBefore = g_mock.mock_mi_dc_bl_writes;
		Check(SetDisplayBacklight(0u, 1000u) == 0 &&
		      g_mock.backlight_hw >= 15u &&
		      g_mock.mock_mi_dc_bl_writes > dcBlBefore &&
		      g_mock.mock_mi_dc_bl_last == static_cast<int32_t>(g_mock.backlight_hw),
		      "S5c: lock-free fast path SetDisplayBacklight(1000) dynamically syncs dc_backlight(18)");

		/* Raise brightness above 460 -> DC & GIR cleanly disengage */
		Check(SetDisplayBacklight(0u, 10000u) == 0 &&
		      g_mock.backlight_hw > DIJUN_MI_DISP_GIR_LOW_BL_OFF_DBV &&
		      g_mock.mock_mi_dc_last == 0 &&
		      g_mock.mock_mi_dc_bl_last == 0 &&
		      g_mock.mock_mi_gir_last == 0,
		      "S5d: SetDisplayBacklight(10000) > 460 DBV disengages DC/DC_BL/GIR cleanly");

		/* Production SetDisplayBacklight(1) enforces >= 15 floor on fast path */
		Check(SetDisplayBacklight(0u, 1u) == 0 && g_mock.backlight_hw >= 15u,
			"S5e: fast-path SetDisplayBacklight(1) enforces non-blank floor >= 15");

		/* Production SetDisplayPowerStatus(OFF) emits DBI=0 and strictly enforces BRI=0 */
		Check(SetDisplayPowerStatus(0u, 3u /* POWER_STATUS_OFF */) == 0 &&
		      kms != nullptr &&
		      kms->mi_disp_ctrl.dc_setter_calls >= 1u &&
		      kms->mi_disp_ctrl.dc_bl_setter_calls >= 1u &&
		      kms->mi_disp_ctrl.gir_setter_calls >= 1u &&
		      kms->mi_disp_ctrl.dbi_en_setter_calls >= 1u &&
		      kms->mi_disp_ctrl.dbi_raw_setter_calls >= 1u &&
		      g_mock.mock_mi_dbi_last == 0 &&
		      g_mock.backlight_hw == 0u,
		      "S5f: SetDisplayPowerStatus(OFF) proves all 5 setters called with ZERO policy file & real BRI=0");

		Check(CountOpenFds() == fdS5Start, "S5g: production VDI steady-state fd_delta == 0");

		::unsetenv(DIJUN_MI_DISP_POLICY_ENV_KEY);
		::unsetenv(DIJUN_MI_DISP_THERMAL_ENV_KEY);
	}

	CleanupFile(wpPath);
	CleanupFile(caliPath);
	CleanupFile(lutP3Path);
	CleanupFile(lutP3D75Path);
	CleanupFile(lutSrgbPath);
	CleanupFile(policyPath);
	CleanupFile(tz0Type);
	CleanupFile(tz0Temp);
	CleanupFile(tz25Type);
	CleanupFile(tz25Temp);
	CleanupFile(colorStatePath);
	(void)::rmdir(tz0Dir.c_str());
	(void)::rmdir(tz25Dir.c_str());
	(void)::rmdir(thermDir.c_str());
	(void)::rmdir(persistDir.c_str());
	(void)::rmdir(workDir.c_str());

	std::printf("B000027_T3_DISPLAY_MULTIPANEL_COLOR_AOD pass=%d fail=%d\n", g_pass, g_fail);
	return g_fail == 0 ? 0 : 1;
}
