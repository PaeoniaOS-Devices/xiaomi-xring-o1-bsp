/* SPDX-License-Identifier: Apache-2.0 */
/*
 * R3.3-C Dedicated Host Unit Test Suite (Issues 3A LUT, 3C HGM & Hold, 3D fps=0):
 *   - T1: engine_brightness_mapping_lut.xml full parser & CheckBrightnessLut 4-invariant verifier
 *   - T2: hgm_policy_config.xml performance_config (pluseNum / piplineDelayModeEnable) & totemweather 120Hz lock
 *   - T4: composer_vdi DIJUN_BL_NORMAL_MIN=15 (o2s DTSI min-level=15; BRI=0->0, BRI=1->15, HBM intact), fps=0 guard,
 *         and transient 0-layer EGL/Vulkan rebuild anti-flicker hold
 *   - T5: fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/eventfd.h>
#include <unistd.h>
#include <vector>

#include "composer_exports.h"
#include "dijun_drm.h"
#include "dijun_sys.h"
#include "mock_state.h"
#include "uapi/dijun_drm_uapi.h"

using namespace OHOS::HDI::Display::Composer;

namespace {

std::atomic<int> g_checks{0};
std::atomic<int> g_fails{0};

void Check(bool cond, const char *msg)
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
	if (d == nullptr) return -1;
	int n = 0;
	struct dirent *de = nullptr;
	while ((de = readdir(d)) != nullptr) {
		if (de->d_name[0] != '.') ++n;
	}
	(void)closedir(d);
	return n;
}

std::string ReadFileAll(const std::string &path)
{
	int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
	if (fd < 0) return {};
	std::string out;
	char buf[8192];
	for (;;) {
		ssize_t n = read(fd, buf, sizeof(buf));
		if (n <= 0) break;
		out.append(buf, static_cast<size_t>(n));
	}
	(void)close(fd);
	return out;
}

std::vector<uint32_t> ParseUintCsv(const std::string &s)
{
	std::vector<uint32_t> vals;
	vals.reserve(65536u);
	const char *p = s.c_str();
	const char *end = p + s.size();
	while (p < end) {
		while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',')) ++p;
		if (p >= end) break;
		char *ep = nullptr;
		unsigned long v = std::strtoul(p, &ep, 10);
		if (ep == p) break;
		vals.push_back(static_cast<uint32_t>(v));
		p = ep;
	}
	return vals;
}

std::vector<double> ParseFloatCsv(const std::string &s)
{
	std::vector<double> vals;
	const char *p = s.c_str();
	const char *end = p + s.size();
	while (p < end) {
		while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',')) ++p;
		if (p >= end) break;
		char *ep = nullptr;
		double v = std::strtod(p, &ep);
		if (ep == p) break;
		vals.push_back(v);
		p = ep;
	}
	return vals;
}

std::string ExtractParamInner(const std::string &src, const std::string &name, size_t start_pos = 0u)
{
	const std::string open_t = "<param name=\"" + name + "\">";
	const std::string close_t = "</param>";
	size_t a = src.find(open_t, start_pos);
	if (a == std::string::npos) return {};
	a += open_t.size();
	size_t b = src.find(close_t, a);
	if (b == std::string::npos) return {};
	return src.substr(a, b - a);
}

/* T1: Verify engine_brightness_mapping_lut.xml against all 4 CheckBrightnessLut invariants */
void RunT1BrightnessLutXml(const std::string &cfg_dir)
{
	const std::string lut_path = cfg_dir + "/engine_brightness_mapping_lut.xml";
	if (access(lut_path.c_str(), F_OK) != 0) {
		std::printf("[SKIP-BYOF] %s absent; generate locally via tools/byof/generate_byof_configs.py display-lut\n",
			    lut_path.c_str());
		return;
	}
	const std::string xml = ReadFileAll(lut_path);
	Check(!xml.empty() && xml.size() > 500000u, "T1.1: engine_brightness_mapping_lut.xml readable & non-empty");
	if (xml.empty()) return;

	const char *modes[2] = {"MODE_DC_BRIGHTNESS_ON", "MODE_DC_BRIGHTNESS_OFF"};
	const uint32_t expect_min[2] = {15u, 15u};
	for (int mi = 0; mi < 2; ++mi) {
		const std::string marker = std::string("<mode name=\"") + modes[mi] + "\">";
		size_t mpos = xml.find(marker);
		Check(mpos != std::string::npos, "T1.2: BRIGHTNESS_LUT mode section present");
		if (mpos == std::string::npos) continue;
		size_t mend = xml.find("</mode>", mpos);
		Check(mend != std::string::npos, "T1.2b: BRIGHTNESS_LUT mode closes cleanly");
		const std::string sub = xml.substr(mpos, mend - mpos);

		auto dbv = ParseUintCsv(ExtractParamInner(sub, "to_dbv_lut"));
		auto alpha = ParseUintCsv(ExtractParamInner(sub, "to_alpha_lut"));

		Check(dbv.size() == 65535u, "T1.3: to_dbv_lut has exact 65535 entries");
		Check(alpha.size() == 65535u, "T1.3b: to_alpha_lut has exact 65535 entries");
		if (mi == 1) {
			auto half_dbv = ParseUintCsv(ExtractParamInner(sub, "to_half_aod_dbv_Lut"));
			auto half_alpha = ParseUintCsv(ExtractParamInner(sub, "to_half_aod_alpha_Lut"));
			Check(half_dbv.size() == 3u && half_alpha.size() == 3u &&
			      half_dbv[0] == 15u && half_dbv[1] == 5460u && half_dbv[2] == 16383u &&
			      half_alpha[0] == 10000u,
			      "T1.3c: MODE_DC_BRIGHTNESS_OFF half_aod LUT params aligned [15, 5460, 16383]");
		}
		if (dbv.size() == 65535u && alpha.size() == 65535u) {
			bool mono_dbv = true;
			for (size_t i = 1; i < dbv.size(); ++i) {
				if (dbv[i] < dbv[i - 1]) {
					mono_dbv = false;
					break;
				}
			}
			Check(mono_dbv, "T1.4: to_dbv_lut strictly monotonically non-decreasing (CheckBrightnessLut)");
			Check(dbv[0] == 0u && dbv[1] == expect_min[mi] &&
			      dbv[57800] == 5460u && dbv[57801] == 5461u && dbv[65534] == 16383u,
			      "T1.5: to_dbv_lut endpoints match dijun o2s OLED [0, 15, 5460, 5461, 16383]");
			Check(alpha[0] != 0u && alpha[65534] <= 10000u && alpha[65534] == 10000u,
			      "T1.6: to_alpha_lut satisfies alpha[0]!=0 and alpha[65534]<=10000");
		}
	}

	/* Verify BRIGHTNESS_NIT, BRIGHTNESS_DBV_TO_NIT, and DC_GRADUAL_DIMMING */
	Check(xml.find("<feature name=\"BRIGHTNESS_NIT\">") != std::string::npos, "T1.7: BRIGHTNESS_NIT present");
	size_t d2n_pos = xml.find("<feature name=\"BRIGHTNESS_DBV_TO_NIT\">");
	Check(d2n_pos != std::string::npos, "T1.8: BRIGHTNESS_DBV_TO_NIT present");
	if (d2n_pos != std::string::npos) {
		auto in_dbv = ParseUintCsv(ExtractParamInner(xml, "low_apl_dbv", d2n_pos));
		auto out_nit = ParseFloatCsv(ExtractParamInner(xml, "low_apl_nit", d2n_pos));
		Check(in_dbv.size() >= 40u && in_dbv.size() == out_nit.size() &&
		      in_dbv.front() == 0u && in_dbv[1] == 15u && in_dbv.back() == 16383u &&
		      out_nit.front() == 0.0 && out_nit[1] == 2.0 && out_nit.back() == 3200.0,
		      "T1.8b: low_apl_dbv / low_apl_nit aligned o2s 0/15..16383 -> 0/2..3200 nit");
	}
	Check(xml.find("<feature name=\"DC_GRADUAL_DIMMING\">") != std::string::npos &&
	      xml.find("<Enable>false</Enable>") != std::string::npos,
	      "T1.9: DC_GRADUAL_DIMMING section present and safe");
}

/* T2: Verify hgm_policy_config.xml performance_config + totemweather 120Hz lock */
void RunT2HgmPolicyXml(const std::string &cfg_dir)
{
	const std::string xml = ReadFileAll(cfg_dir + "/hgm_policy_config.xml");
	Check(!xml.empty(), "T2.1: hgm_policy_config.xml readable");
	if (xml.empty()) return;

	size_t perf_cat_cnt = 0u;
	size_t pluse_cnt = 0u;
	size_t pipe_cnt = 0u;
	size_t pos = 0u;
	while ((pos = xml.find("name=\"performance_config\"", pos)) != std::string::npos) {
		++perf_cat_cnt;
		size_t end_cat = xml.find("</Category>", pos);
		Check(end_cat != std::string::npos, "T2.2: performance_config Category closes cleanly");
		if (end_cat != std::string::npos) {
			const std::string block = xml.substr(pos, end_cat - pos);
			if (block.find("name=\"pluseNum\" value=\"2\"") != std::string::npos) ++pluse_cnt;
			if (block.find("name=\"piplineDelayModeEnable\" value=\"0\"") != std::string::npos) ++pipe_cnt;
		}
		pos += 24u;
	}
	/* Count total <Setting id= blocks to confirm 100% coverage */
	size_t setting_cnt = 0u;
	for (size_t sp = 0u; (sp = xml.find("<Setting id=", sp)) != std::string::npos; sp += 12u) {
		++setting_cnt;
	}
	Check(setting_cnt >= 10u && perf_cat_cnt == setting_cnt &&
	      pluse_cnt == perf_cat_cnt && pipe_cnt == perf_cat_cnt,
	      "T2.3: Every LTPO screen/mode Setting defines performance_config pluseNum=2 & piplineDelayModeEnable=0");

	/* totemweather locked to constant 120Hz (strategy 39 in -1, strategy 33 in 2) */
	Check(xml.find("name=\"com.huawei.hmsapp.totemweather\" strategy=\"39\"") != std::string::npos,
	      "T2.4: totemweather locked to constant 120Hz strategy 39 in auto mode (-1)");
	Check(xml.find("name=\"com.huawei.hmsapp.totemweather\" strategy=\"33\"") != std::string::npos,
	      "T2.5: totemweather locked to constant 120Hz strategy 33 in high mode (2)");
}

/* T4: composer_vdi dark DBV=15 (o2s DTSI min-level), fps=0 guard, and transient 0-layer anti-flicker hold */
void RunT4ComposerDarkDbvFps0AndHold()
{
	/* 4a: Backlight DBV curve (BRI=0 -> 0, BRI=1 -> DIJUN_BL_NORMAL_MIN=15, HBM boundary 57800/57801 intact) */
	Check(dijun_vdi_backlight_map_to_hw(0u, DIJUN_BL_AUTO_MAX) == 0u,
	      "T4.1: HDI level 0 -> true DBV 0 (OLED off)");
	Check(dijun_vdi_backlight_map_to_hw(1u, DIJUN_BL_AUTO_MAX) == DIJUN_BL_NORMAL_MIN,
	      "T4.2: HDI level 1 -> o2s DTSI min DBV 15");
	Check(dijun_vdi_backlight_map_to_hw(57800u, DIJUN_BL_AUTO_MAX) == DIJUN_BL_NORMAL_MAX,
	      "T4.3: HDI level 57800 -> exact normal ceiling");
	Check(dijun_vdi_backlight_map_to_hw(57801u, DIJUN_BL_AUTO_MAX) == DIJUN_BL_HBM_MIN,
	      "T4.4: HDI level 57801 -> exact HBM start");
	Check(dijun_vdi_backlight_map_to_hw(65535u, DIJUN_BL_AUTO_MAX) == DIJUN_BL_AUTO_MAX,
	      "T4.5: HDI level 65535 -> 16383 max");

	/* 4b: fps=0 sanitization */
	struct dijun_vdi dv{};
	dv.selected_mode = 0u;
	dv.mode_count = 1u;
	dv.modes[0].refresh = 120u;
	dv.modes[0].vblank_hz = 120u;
	Check(dijun_vdi_sanitize_refresh_hz(&dv, 0u) == 120u, "T4.6: fps=0 sanitized to active 120Hz");
	Check(dijun_vdi_sanitize_refresh_hz(&dv, 999u) == 120u, "T4.6b: absurd fps=999 sanitized to 120Hz");
	Check(dijun_vdi_sanitize_refresh_hz(&dv, 60u) == 60u, "T4.6c: valid 60Hz preserved");
	Check(dijun_vdi_get_vblank_period_ns(&dv) == 8333333ULL, "T4.6d: vblank period exact 120Hz ns");
	dv.modes[0].refresh = 0u;
	dv.modes[0].vblank_hz = 0u;
	Check(dijun_vdi_get_vblank_period_ns(&dv) == 8333333ULL, "T4.6e: zero active_refresh_hz falls back to 120Hz");

	/* 4c: Transient 0-layer EGL/Vulkan surface rebuild hold (Issue 3C anti-flicker) */
	mock_reset();
	mock_enable_os4_618_d1p();
	g_mock.expose_ltpo_modes = 1;
	g_mock.expose_o2s_10modes = 1;
	mock_set_now_ms(10000);

	const uint32_t devId = 0u;
	std::vector<V1_0::DisplayModeInfo> modes;
	Check(GetDisplaySupportedModes(devId, modes) == 0 && !modes.empty(), "T4.7: HDI modes ready");
	Check(SetDisplayPowerStatus(devId, V1_0::POWER_STATUS_ON) == 0, "T4.7b: power ON");
	Check(SetDisplayBacklight(devId, 1u) == 0 && g_mock.backlight_hw == DIJUN_BL_NORMAL_MIN,
	      "T4.7c: HDI SetDisplayBacklight(1) writes o2s DTSI min DBV=15");
	Check(SetDisplayBacklight(devId, 0u) == 0 && g_mock.backlight_hw == 0u,
	      "T4.7d: HDI SetDisplayBacklight(0) writes true OLED off DBV=0");
	Check(SetDisplayBacklight(devId, 32768u) == 0 && g_mock.backlight_hw > 1000u,
	      "T4.7e: HDI SetDisplayBacklight(32768) restores normal brightness");

	/* Commit a valid client buffer first so scanned-out frame is active */
	auto *bh = static_cast<BufferHandle *>(std::calloc(1u, sizeof(BufferHandle)));
	bh->fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	bh->width = 1440;
	bh->height = 3200;
	bh->stride = 1440 * 4;
	bh->size = 1440 * 3200 * 4;
	bh->format = 12;
	Check(SetDisplayClientBuffer(devId, *bh, -1) == 0, "T4.8: SetDisplayClientBuffer valid frame");
	int32_t rel_fence = -99;
	Check(Commit(devId, rel_fence) == 0, "T4.8b: Commit valid frame");
	if (rel_fence >= 0) (void)close(rel_fence);
	const int fd_after_warmup = CountOpenFds();
	const unsigned int commits_after_valid = g_mock.commit_count;

	/* Now simulate transient 0-layer Prepare -> Commit (no new client buffer submitted!) */
	for (int iter = 0; iter < 5; ++iter) {
		bool need_flush = true;
		Check(PrepareDisplayLayers(devId, need_flush) == 0, "T4.9: PrepareDisplayLayers with 0 layers");
		int32_t hold_fence = -99;
		Check(Commit(devId, hold_fence) == 0 && hold_fence == -1,
		      "T4.9b: 0-layer Commit holds previous frame (rc=0, fence=-1)");
		Check(g_mock.commit_count == commits_after_valid,
		      "T4.9c: 0-layer Commit performed ZERO destructive blank atomic commits");
	}

	/* Subsequent explicit SetDisplayClientBuffer + Commit resumes normal commits immediately */
	Check(SetDisplayClientBuffer(devId, *bh, -1) == 0, "T4.10: fresh client buffer resumes");
	int32_t resume_fence = -99;
	Check(Commit(devId, resume_fence) == 0, "T4.10b: fresh client Commit succeeds");
	if (resume_fence >= 0) (void)close(resume_fence);
	Check(g_mock.commit_count > commits_after_valid,
	      "T4.10c: fresh client Commit resumed real atomic commit");

	const int fd_after_run = CountOpenFds();
	Check(fd_after_warmup >= 0 && fd_after_run == fd_after_warmup,
	      "T5: zero FD leaks across 5x 0-layer hold + resume commits (fd_delta == 0)");
	if (bh->fd >= 0) (void)close(bh->fd);
	std::free(bh);
}

} // namespace

int main(int argc, char **argv)
{
	const std::string cfg_dir = (argc >= 2 && argv[1] && argv[1][0])
					    ? std::string(argv[1])
					    : std::string("bsp/display-vdi/configs");
	const int fd_xml_start = CountOpenFds();
	RunT1BrightnessLutXml(cfg_dir);
	RunT2HgmPolicyXml(cfg_dir);
	const int fd_xml_end = CountOpenFds();
	Check(fd_xml_start >= 0 && fd_xml_end == fd_xml_start, "T5-XML: zero FD leaks parsing XMLs");
	RunT4ComposerDarkDbvFps0AndHold();

	std::printf("TEST_FIX_R3P3_C_DISPLAY_ALL: checks=%d fails=%d fd_delta=%d\n",
		    g_checks.load(), g_fails.load(), fd_xml_end - fd_xml_start);
	return (g_fails.load() == 0) ? 0 : 1;
}
