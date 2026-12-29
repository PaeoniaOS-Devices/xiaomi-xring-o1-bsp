/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host 3-mode (Normal / ASan+UBSan+LSan / TSan) regression unit tests for
 * b000028 Track-3 display/brightness/color/OOBE fixes:
 *   Suite A: OOBE transient backlight=0 anti-flicker guard (DBV=15 floor, real POWER_OFF=0)
 *   Suite B: Natural Color Temperature (0x400001 / 0x47) real-time ambient CCT wiring
 *            (strictly identity when no sample; zero static yellowing; live CCT update & reset)
 *   Suite C: 0x00800000 (DIJUN_DE_MODE_GMP_PLUS) decoupling from kVivid / flat_mode / 3DLUT
 *   Suite D: CIE 2015 persist directory auto-scanning (case-varied, <wp_id>/ subdir,
 *            <wp_id>-tagged filename, 3-col format, mismatch -EPROTO, symlink rejection,
 *            exact matched filename logging, missing scan diagnostic, fd_delta == 0)
 *   Suite E: Shared mi_disp_policy.conf multi_screen_same_color & live IPC reload contract
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <vector>

#include "mock_state.h"
#include "../src/composer_vdi/dijun_aod_ipc.h"
#include "../src/composer_vdi/dijun_cie2015_3dlut.h"
#include "../src/composer_vdi/dijun_color_state.h"
#include "../src/composer_vdi/dijun_drm.h"
#include "../src/display_engine_bridge/dijun_color_math.h"

namespace {

int g_checks = 0;
int g_fails = 0;

void Check(bool cond, const char *msg)
{
	g_checks++;
	if (cond) {
		std::printf("[PASS] %s\n", msg);
	} else {
		g_fails++;
		std::printf("[FAIL] %s\n", msg);
	}
}

int CountOpenFds()
{
	DIR *d = opendir("/proc/self/fd");
	if (d == nullptr)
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

void RmPath(const std::string &p)
{
	(void)::unlink(p.c_str());
}

std::string MakeSyntheticLut6Col(uint32_t r_scale_pm, uint32_t g_scale_pm, uint32_t b_scale_pm)
{
	static const uint16_t kGrid[17] = {
		0u, 256u, 512u, 768u, 1024u, 1280u, 1536u, 1792u,
		2048u, 2303u, 2559u, 2815u, 3071u, 3327u, 3583u, 3839u, 4095u
	};
	std::string out;
	out.reserve(4913u * 32u);
	char line[96];
	for (uint32_t ib = 0u; ib < 17u; ++ib) {
		for (uint32_t ig = 0u; ig < 17u; ++ig) {
			for (uint32_t ir = 0u; ir < 17u; ++ir) {
				uint32_t or_ = (static_cast<uint32_t>(kGrid[ir]) * r_scale_pm) / 1000u;
				uint32_t og_ = (static_cast<uint32_t>(kGrid[ig]) * g_scale_pm) / 1000u;
				uint32_t ob_ = (static_cast<uint32_t>(kGrid[ib]) * b_scale_pm) / 1000u;
				if (or_ > 4095u) or_ = 4095u;
				if (og_ > 4095u) og_ = 4095u;
				if (ob_ > 4095u) ob_ = 4095u;
				int n = std::snprintf(line, sizeof(line), "%u\t%u\t%u\t%u\t%u\t%u\n",
					static_cast<unsigned>(kGrid[ir]),
					static_cast<unsigned>(kGrid[ig]),
					static_cast<unsigned>(kGrid[ib]),
					or_, og_, ob_);
				out.append(line, static_cast<size_t>(n));
			}
		}
	}
	return out;
}

std::string MakeSyntheticLut3Col(uint32_t r_scale_pm, uint32_t g_scale_pm, uint32_t b_scale_pm)
{
	static const uint16_t kGrid[17] = {
		0u, 256u, 512u, 768u, 1024u, 1280u, 1536u, 1792u,
		2048u, 2303u, 2559u, 2815u, 3071u, 3327u, 3583u, 3839u, 4095u
	};
	std::string out = "# Xiaomi 15S Pro factory 3-column 17x17x17 CIE2015 LUT\nLUT_3D_SIZE 17\n";
	out.reserve(4913u * 18u + 128u);
	char line[64];
	for (uint32_t ib = 0u; ib < 17u; ++ib) {
		for (uint32_t ig = 0u; ig < 17u; ++ig) {
			for (uint32_t ir = 0u; ir < 17u; ++ir) {
				uint32_t or_ = (static_cast<uint32_t>(kGrid[ir]) * r_scale_pm) / 1000u;
				uint32_t og_ = (static_cast<uint32_t>(kGrid[ig]) * g_scale_pm) / 1000u;
				uint32_t ob_ = (static_cast<uint32_t>(kGrid[ib]) * b_scale_pm) / 1000u;
				if (or_ > 4095u) or_ = 4095u;
				if (og_ > 4095u) og_ = 4095u;
				if (ob_ > 4095u) ob_ = 4095u;
				int n = std::snprintf(line, sizeof(line), "%u %u %u\n", or_, og_, ob_);
				out.append(line, static_cast<size_t>(n));
			}
		}
	}
	return out;
}

std::vector<uint8_t> WrapDimming(const std::vector<uint8_t> &payload, uint32_t real_mode)
{
	std::vector<uint8_t> out = payload;
	uint32_t desc[4] = { real_mode, 1u, 1u, 0u };
	const auto *p = reinterpret_cast<const uint8_t *>(desc);
	out.insert(out.end(), p, p + sizeof(desc));
	return out;
}

} // namespace

int main()
{
	const int fdStart = CountOpenFds();
	char tmpl[] = "/tmp/dijun_b28_t3_XXXXXX";
	char *rootDirC = ::mkdtemp(tmpl);
	Check(rootDirC != nullptr, "setup temp work dir");
	if (rootDirC == nullptr)
		return 1;
	const std::string workDir(rootDirC);
	const std::string wpPath = workDir + "/wp_info";
	const std::string colorStatePath = workDir + "/display_color.state";
	const std::string policyPath = workDir + "/mi_disp_policy.conf";
	const std::string thermDir = workDir + "/sys_thermal";
	const std::string tz0 = thermDir + "/thermal_zone0";
	(void)::mkdir(thermDir.c_str(), 0755);
	(void)::mkdir(tz0.c_str(), 0755);
	WriteTextFile(wpPath, "A1B2C3D4E5F60718\n");
	WriteTextFile(tz0 + "/type", "shell-thermal\n");
	WriteTextFile(tz0 + "/temp", "36000\n");

	/* ===== Suite A: OOBE Anti-Flicker (Real HMOS 7.0 oobe_prefs_sync.status + SLEEP/DOZE/OFF BRI=0) ===== */
	{
		const std::string oobeStatusPath = workDir + "/oobe_prefs_sync.status";
		WriteTextFile(oobeStatusPath,
			"oobe_done_in_db=0\ndevice_provisioned=0\nuser_setup_complete=0\n");

		mock_reset();
		mock_enable_os4_618_d1p();
		g_mock.backlight_present = 1;
		g_mock.backlight_max = 16383u;
		g_mock.backlight_hw = 2400u;
		g_mock.mock_mi_disp_param_present = 1;
		g_mock.mock_bootanim_param_present = 1;
		g_mock.mock_bootanim_started = 1;
		g_mock.mock_bootanim_finished = 0;
		g_mock.mock_oobe_param_present = 1;
		/* Real b000027 timeline: bootevent.boot.completed=true fires BEFORE OOBE finishes! */
		std::snprintf(g_mock.mock_boot_completed_val, sizeof(g_mock.mock_boot_completed_val), "true");
		std::snprintf(g_mock.mock_bootanim_finished_val, sizeof(g_mock.mock_bootanim_finished_val), "true");

		struct dijun_vdi v{};
		Check(dijun_vdi_init(&v) == 0, "A0a: init ok");
		dijun_vdi_set_oobe_status_path(&v, oobeStatusPath.c_str());
		Check(dijun_vdi_power_on(&v) == 0, "A0b: power_on ok");
		const uint32_t hits0 = v.nonblank_bl_clamp_hits;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == 2400u &&
		      v.oobe_window_closed == 0u &&
		      v.nonblank_bl_clamp_hits == hits0 + 1u,
		      "A1: oobe_done_in_db=0 stays active AFTER bootevent.boot.completed=true and preserves current DBV=2400 (no dim to 15)");

		/* Bootanim transitions to finished while OOBE is still active -> keeps floor >= 15 */
		g_mock.mock_bootanim_finished = 1;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 1u) == 0 &&
		      g_mock.backlight_hw >= 15u &&
		      v.bootanim_window_closed == 1 &&
		      v.nonblank_bl_floor_hw >= 15u,
		      "A2: bootanim finish during OOBE keeps nonblank_bl_floor_hw >= 15");

		/* oled_blank.lock overrides OOBE floor for explicit blank */
		g_mock.mock_oled_blank_lock_present = 1;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 && g_mock.backlight_hw == 0u,
		      "A3: oled_blank.lock still allows real BRI=0 during OOBE");
		g_mock.mock_oled_blank_lock_present = 0;

		/* Real POWER_OFF / SLEEP (DOZE_SUSPEND) / DOZE NEVER intercept BRI=0 during OOBE */
		Check(dijun_vdi_backlight_set_for_vdi(&v, 2000u) == 0 && g_mock.backlight_hw > 15u,
		      "A4a: restore normal backlight during OOBE");
		v.power_mode = DPU_POWER_MODE_DOZE;
		v.aod_enabled = 0u;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 && g_mock.backlight_hw == 0u,
		      "A4b: DOZE (AOD off) during OOBE allows BRI=0 unimpeded");
		Check(dijun_vdi_backlight_set_for_vdi(&v, 2000u) == 0, "A4c: restore bl before SLEEP");
		v.power_mode = DPU_POWER_MODE_DOZE_SUSPEND;
		v.aod_enabled = 0u;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 && g_mock.backlight_hw == 0u,
		      "A4d: SLEEP/DOZE_SUSPEND (AOD off) during OOBE allows BRI=0 unimpeded");
		v.power_mode = DPU_POWER_MODE_ON;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 2000u) == 0 && g_mock.backlight_hw > 15u,
		      "A4e: restore ON backlight before POWER_OFF");
		Check(dijun_vdi_power_off(&v) == 0 && g_mock.backlight_hw == 0u,
		      "A4f: real POWER_OFF writes hardware BRI=0 during OOBE");

		/* Once oobe_prefs_sync.status latches oobe_done_in_db=1, steady level=0 writes real 0 */
		Check(dijun_vdi_power_on(&v) == 0, "A5a: power_on again");
		WriteTextFile(oobeStatusPath,
			"oobe_done_in_db=1\ndevice_provisioned=1\nuser_setup_complete=1\n");
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == 0u &&
		      v.oobe_window_closed == 1u,
		      "A5b: oobe_done_in_db=1 permanently closes OOBE guard and writes real BRI=0");

		/* Secondary real HMOS 7.0 parameter fallback when status file absent */
		RmPath(oobeStatusPath);
		dijun_vdi_set_oobe_status_path(&v, oobeStatusPath.c_str());
		Check(dijun_vdi_backlight_set_for_vdi(&v, 2400u) == 0 && g_mock.backlight_hw > 15u,
		      "A6-pre: restore active brightness before fallback checks");
		const uint32_t activeBeforeFallback = g_mock.backlight_hw;
		std::snprintf(g_mock.mock_after_oobe_cust_val, sizeof(g_mock.mock_after_oobe_cust_val), "0");
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 && g_mock.backlight_hw == activeBeforeFallback,
		      "A6a: persist.edc.after_oobe_customization_status=0 preserves active brightness (no clamp to 15)");
		std::snprintf(g_mock.mock_after_oobe_cust_val, sizeof(g_mock.mock_after_oobe_cust_val), "1");
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == 0u && v.oobe_window_closed == 1u,
		      "A6b: persist.edc.after_oobe_customization_status=1 closes OOBE guard");

		/* b000029 T4: bootevent.boot.completed=true alone NEVER closes guard before launcher.ready=true;
		 * also verify companion oobe_datashare_guard.status integration. */
		v.oobe_window_closed = 0u;
		g_mock.mock_after_oobe_cust_val[0] = '\0';
		g_mock.mock_vtp_oobe_val[0] = '\0';
		g_mock.mock_launcher_ready_val[0] = '\0';
		std::snprintf(g_mock.mock_boot_completed_val, sizeof(g_mock.mock_boot_completed_val), "true");
		Check(dijun_vdi_backlight_set_for_vdi(&v, 3200u) == 0 && g_mock.backlight_hw > 15u,
		      "A7a: set active brightness for boot.completed-without-launcher check");
		const uint32_t hwA7 = g_mock.backlight_hw;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == hwA7 && v.oobe_window_closed == 0u,
		      "A7b: boot.completed=true without launcher.ready keeps OOBE guard active & preserves brightness");
		std::snprintf(g_mock.mock_launcher_ready_val, sizeof(g_mock.mock_launcher_ready_val), "true");
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == 0u && v.oobe_window_closed == 1u,
		      "A7c: bootevent.launcher.ready=true closes OOBE guard and allows real BRI=0");

		/* Companion oobe_datashare_guard.status (written by dijun_oobe_datashare_guard) */
		const std::string guardStatusPath = workDir + "/oobe_datashare_guard.status";
		WriteTextFile(guardStatusPath, "oobe_done_in_db=0\nmeta_state=ok\n");
		v.oobe_window_closed = 0u;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 2800u) == 0 && g_mock.backlight_hw > 15u,
		      "A8a: set active brightness for oobe_datashare_guard.status check");
		const uint32_t hwA8 = g_mock.backlight_hw;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == hwA8 && v.oobe_window_closed == 0u,
		      "A8b: oobe_datashare_guard.status oobe_done_in_db=0 keeps guard active & preserves brightness");
		WriteTextFile(guardStatusPath, "oobe_done_in_db=1\nmeta_state=ok\n");
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == 0u && v.oobe_window_closed == 1u,
		      "A8c: oobe_datashare_guard.status oobe_done_in_db=1 closes guard cleanly");
		RmPath(guardStatusPath);

		/* b000029 T4 P0-2: CLOCK_MONOTONIC upper-bound timeout prevents permanent deadlock
		 * when status files are missing OR permanently stuck at 0 and launcher.ready stays unset. */
		v.oobe_window_closed = 0u;
		v.oobe_guard_start_ms = 0ULL;
		v.oobe_guard_timeout_ms = 0ULL;
		g_mock.mock_after_oobe_cust_val[0] = '\0';
		g_mock.mock_vtp_oobe_val[0] = '\0';
		g_mock.mock_launcher_ready_val[0] = '\0';
		std::snprintf(g_mock.mock_boot_completed_val, sizeof(g_mock.mock_boot_completed_val), "true");
		mock_set_now_ms(10000);
		Check(dijun_vdi_backlight_set_for_vdi(&v, 3000u) == 0 && g_mock.backlight_hw > 15u,
		      "A9a: set active brightness before monotonic timeout test (missing status)");
		const uint32_t hwA9 = g_mock.backlight_hw;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == hwA9 && v.oobe_window_closed == 0u,
		      "A9b: at t=10s OOBE guard active and preserves active brightness");
		mock_set_now_ms(189000); /* +179s < 180s ceiling */
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == hwA9 && v.oobe_window_closed == 0u,
		      "A9c: at t=189s (elapsed=179s < 180s) guard remains active");
		mock_set_now_ms(191000); /* +181s >= 180s ceiling */
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == 0u && v.oobe_window_closed == 1u,
		      "A9d: at t=191s (elapsed=181s >= 180s) CLOCK_MONOTONIC ceiling closes guard -> BRI=0");

		/* Also verify timeout escapes permanently stuck oobe_done_in_db=0 status file */
		WriteTextFile(guardStatusPath, "oobe_done_in_db=0\nmeta_state=stuck\n");
		v.oobe_window_closed = 0u;
		v.oobe_guard_start_ms = 0ULL;
		v.oobe_guard_timeout_ms = 5000ULL;
		mock_set_now_ms(200000);
		Check(dijun_vdi_backlight_set_for_vdi(&v, 2600u) == 0 && g_mock.backlight_hw > 15u,
		      "A9e: set active brightness for stuck oobe_done_in_db=0 timeout test");
		const uint32_t hwA9Stuck = g_mock.backlight_hw;
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == hwA9Stuck && v.oobe_window_closed == 0u,
		      "A9f: stuck oobe_done_in_db=0 guarded before timeout");
		mock_set_now_ms(206000); /* +6s >= 5s custom ceiling */
		Check(dijun_vdi_backlight_set_for_vdi(&v, 0u) == 0 &&
		      g_mock.backlight_hw == 0u && v.oobe_window_closed == 1u,
		      "A9g: stuck oobe_done_in_db=0 escapes via CLOCK_MONOTONIC timeout -> BRI=0");
		v.oobe_guard_timeout_ms = 0ULL;
		RmPath(guardStatusPath);
		dijun_vdi_fini(&v);
	}
	/* Baseline open FDs after one-time lazy logger init; subsequent suites must hold fd_delta == 0 */
	const int fdPostWarmup = CountOpenFds();

	/* ===== Suite B & C: Natural Color Temp real-time CCT + 0x00800000 decoupling ===== */
	{
		std::string pdirCanon = workDir + "/persist_canon";
		(void)::mkdir(pdirCanon.c_str(), 0755);
		WriteTextFile(pdirCanon + "/screenColorCal_panelInfo.txt", "A1B2C3D4E5F60718\n");
		WriteTextFile(pdirCanon + "/LUT_P3_D65_0.txt", MakeSyntheticLut6Col(980u, 990u, 960u));

		mock_reset();
		mock_enable_os4_618_d1p();
		g_mock.backlight_present = 1;
		g_mock.backlight_max = 16383u;
		g_mock.backlight_hw = 5460u;
		g_mock.mock_mi_disp_param_present = 1;

		struct dijun_vdi v{};
		const std::string cctStatePath = workDir + "/ambient_cct.state";
		Check(dijun_vdi_init(&v) == 0, "BC0: init ok");
		dijun_vdi_set_cie2015_paths(&v, pdirCanon.c_str(), wpPath.c_str());
		dijun_vdi_set_mi_disp_policy_paths(&v, policyPath.c_str(), thermDir.c_str());
		dijun_vdi_set_color_state_path(&v, colorStatePath.c_str());
		dijun_vdi_set_ambient_cct_state_path(&v, cctStatePath.c_str());
		Check(dijun_vdi_power_on(&v) == 0 && v.post_3dlut_en == 1, "BC0b: power_on with CIE2015 active");

		dijun_color_pipeline pipe{};
		dijun_color_pipeline_init(&pipe);
		dijun_color_effect_state st{};
		int changed = 0;
		int ipcRc = 0;

		/* B1: 0xcd dimming 0x400001 (Natural Tone) produces identity matrix (zero static yellow) */
		auto natDim = WrapDimming({}, 0x00400001u);
		Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_DIMMING,
			natDim.data(), natDim.size(), &st, &changed) == 1 &&
		      changed == 1 &&
		      (st.flags & DIJUN_COLOR_FLAG_NATURAL_TONE) != 0u &&
		      (st.flags & DIJUN_COLOR_FLAG_ACTIVE) == 0u &&
		      st.matrix[0] == 4096 && st.matrix[4] == 4096 && st.matrix[8] == 4096,
		      "B1: 0x400001 natural tone emits NATURAL_TONE flag with strict identity matrix (no static yellow)");

		/* B2: Reload into VDI without ambient CCT sample subscribes sensor & keeps identity (zero yellowing) */
		Check(dijun_color_publish_state_and_notify(&st, colorStatePath.c_str(), nullptr, &ipcRc) == 0 &&
		      dijun_vdi_reload_color_effect_state(&v) == 0 &&
		      v.truetone_enabled == 1u &&
		      v.truetone_cct_subscribed == 1u &&
		      g_mock.mock_ambient_cct_subscribed == 1 &&
		      g_mock.mock_ambient_cct_sub_calls >= 1u &&
		      v.truetone_active == 0u &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 0u,
		      "B2: natural tone subscribes live color sensor and stays identity until real sample arrives");

		/* B2b: Live sensor callback -> poll/EMA smooth tracking -> converges to D65 identity */
		mock_emit_ambient_cct(3000u, 150u, 1000000ull);
		Check(dijun_vdi_poll_ambient_cct(&v, 1) == 1 &&
		      v.truetone_sample_valid == 1u &&
		      v.truetone_active == 1u &&
		      v.truetone_last_cct_k == 3000u &&
		      v.truetone_cct_samples_applied >= 1u &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 1u,
		      "B2b: production sensor callback activates real-time 3000K PostPQ adaptation");

		/* Sudden jump 3000K -> 6500K smoothly steps (<= 300K/step), then converges to identity */
		mock_emit_ambient_cct(6500u, 450u, 2000000ull);
		Check(dijun_vdi_poll_ambient_cct(&v, 1) == 1 &&
		      v.truetone_last_cct_k == 3300u &&
		      v.truetone_active == 1u,
		      "B2c: sudden CCT step 3000K->6500K clamps smoothly to +300K (3300K)");
		for (int step = 0; step < 16; ++step) {
			mock_emit_ambient_cct(6500u, 450u, 3000000ull + static_cast<uint64_t>(step) * 1000000ull);
			(void)dijun_vdi_poll_ambient_cct(&v, 1);
		}
		Check(v.truetone_last_cct_k == 6500u &&
		      v.truetone_active == 0u &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 0u,
		      "B2d: smooth EMA converges to 6500K D65 strict identity");

		/* B2e: DIJUN_AOD_CMD_AMBIENT_CCT IPC drives adaptation without corrupting aod_max_dwell_ms */
		v.aod_max_dwell_ms = 10000u;
		struct dijun_aod_ipc_msg cctMsg{};
		cctMsg.magic = DIJUN_AOD_IPC_MAGIC;
		cctMsg.version = DIJUN_AOD_IPC_VERSION;
		cctMsg.cmd = DIJUN_AOD_CMD_AMBIENT_CCT;
		cctMsg.ambient_lux = 120u;
		cctMsg.dwell_ms = 3600u;
		cctMsg.battery_pct = 0xFFu;
		cctMsg.charging = 0xFFu;
		cctMsg.timestamp_ns = 25000000ull;
		Check(dijun_vdi_aod_apply_ipc(&v, &cctMsg) == 0 &&
		      v.aod_max_dwell_ms == 10000u &&
		      v.truetone_active == 1u &&
		      v.truetone_last_cct_k == 6200u,
		      "B2e: DIJUN_AOD_CMD_AMBIENT_CCT smoothly tracks CCT without mutating aod_max_dwell_ms");

		/* B2f: ambient_cct.state file fallback + valid=0 Fail-Closed reset to identity */
		WriteTextFile(cctStatePath, "valid=1\ncct_kelvin=5900\nlux=200\ntimestamp_ns=30000000\n");
		Check(dijun_vdi_poll_ambient_cct(&v, 1) == 1 &&
		      v.truetone_active == 1u &&
		      v.truetone_last_cct_k == 6125u,
		      "B2f: ambient_cct.state file fallback smoothly updates CCT");
		WriteTextFile(cctStatePath, "valid=0\n");
		Check(dijun_vdi_poll_ambient_cct(&v, 1) == 1 &&
		      v.truetone_sample_valid == 0u &&
		      v.truetone_active == 0u &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 0u,
		      "B2g: ambient_cct.state valid=0 fails closed back to strict identity");
		RmPath(cctStatePath);

		/* B2h: Power-off unsubscribes sensor cleanly; power-on re-subscribes while enabled */
		const uint32_t unsubBefore = g_mock.mock_ambient_cct_unsub_calls;
		Check(dijun_vdi_power_off(&v) == 0 &&
		      v.truetone_cct_subscribed == 0u &&
		      g_mock.mock_ambient_cct_subscribed == 0 &&
		      g_mock.mock_ambient_cct_unsub_calls == unsubBefore + 1u,
		      "B2h: power_off cleanly unsubscribes ambient CCT sensor");
		Check(dijun_vdi_power_on(&v) == 0 &&
		      v.truetone_cct_subscribed == 1u &&
		      g_mock.mock_ambient_cct_subscribed == 1,
		      "B2i: power_on re-subscribes ambient CCT sensor while natural tone enabled");

		/* B3: Feed real warm 3200K ambient CCT sample -> real-time adaptation activates */
		struct dijun_truetone_ambient_sample warm{};
		warm.valid = 1u;
		warm.lux = 180u;
		warm.cct_kelvin = 3200u;
		warm.timestamp_ns = 1000000ull;
		Check(dijun_vdi_update_ambient_cct_sample(&v, &warm) == 0 &&
		      v.truetone_active == 1u &&
		      v.truetone_matrix_cfg.matrix[0] == 4096 &&
		      v.truetone_matrix_cfg.matrix[8] < v.truetone_matrix_cfg.matrix[4] &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 1u,
		      "B3: real 3200K ambient CCT adapts PostPQ dynamically");

		/* B4: Feed neutral 6500K sample -> returns to identity */
		struct dijun_truetone_ambient_sample d65{};
		d65.valid = 1u;
		d65.lux = 500u;
		d65.cct_kelvin = 6500u;
		Check(dijun_vdi_update_ambient_cct_sample(&v, &d65) == 0 &&
		      v.truetone_active == 0u &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 0u,
		      "B4: real 6500K D65 ambient CCT yields identity matrix");

		/* B5: Disable Natural Tone (0x48) -> clears flag, truetone_enabled & unsubscribes sensor */
		Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_NATURAL_TONE_DISABLE,
			nullptr, 0u, &st, &changed) == 1 &&
		      (st.flags & DIJUN_COLOR_FLAG_NATURAL_TONE) == 0u &&
		      dijun_color_publish_state_and_notify(&st, colorStatePath.c_str(), nullptr, &ipcRc) == 0 &&
		      dijun_vdi_reload_color_effect_state(&v) == 0 &&
		      v.truetone_enabled == 0u && v.truetone_active == 0u &&
		      v.truetone_cct_subscribed == 0u && g_mock.mock_ambient_cct_subscribed == 0,
		      "B5: NATURAL_TONE_DISABLE cleanly turns off real-time CCT adaptation and unsubscribes sensor");

		/* B6: Re-enable 0x400001 while valid cached warm 3500K sample exists -> applies immediately */
		struct dijun_truetone_ambient_sample warm2{};
		warm2.valid = 1u;
		warm2.lux = 220u;
		warm2.cct_kelvin = 3500u;
		Check(dijun_vdi_update_ambient_cct_sample(&v, &warm2) == 0 && v.truetone_active == 0u,
		      "B6a: cached warm CCT sample while disabled does not tint display");
		Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_DIMMING,
			natDim.data(), natDim.size(), &st, &changed) == 1 &&
		      dijun_color_publish_state_and_notify(&st, colorStatePath.c_str(), nullptr, &ipcRc) == 0 &&
		      dijun_vdi_reload_color_effect_state(&v) == 0 &&
		      v.truetone_enabled == 1u && v.truetone_active == 1u &&
		      v.truetone_last_cct_k == 3500u &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 1u,
		      "B6b: enabling 0x400001 with cached 3500K real sample applies CCT immediately");
		/* Clear natural tone before Suite C */
		auto stdDim = WrapDimming({}, 0x00000001u);
		(void)dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_DIMMING,
			stdDim.data(), stdDim.size(), &st, &changed);
		(void)dijun_color_publish_state_and_notify(&st, colorStatePath.c_str(), nullptr, &ipcRc);
		(void)dijun_vdi_reload_color_effect_state(&v);

		/* C1: 0x00800000 (DIJUN_DE_MODE_GMP_PLUS) decoupled from kVivid, flat_mode, and 3DLUT */
		auto gmpPlusDim = WrapDimming({}, 0x00800001u);
		Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_DIMMING,
			gmpPlusDim.data(), gmpPlusDim.size(), &st, &changed) == 1 &&
		      (st.flags & DIJUN_COLOR_FLAG_HAS_GMP) == 0u &&
		      (st.flags & DIJUN_COLOR_FLAG_ACTIVE) == 0u &&
		      st.matrix[0] == 4096 && st.matrix[4] == 4096 && st.matrix[8] == 4096,
		      "C1a: 0x00800001 (GMP_PLUS) decoupled from kVivid oversaturation matrix");
		Check(dijun_color_publish_state_and_notify(&st, colorStatePath.c_str(), nullptr, &ipcRc) == 0 &&
		      dijun_vdi_reload_color_effect_state(&v) == 0 &&
		      v.post_3dlut_en == 1 &&
		      g_mock.last_dsi_commit.post_3dlut_enable == 1u &&
		      g_mock.last_dsi_commit.mul_matrix_enable == 0u &&
		      std::strcmp(g_mock.mock_mi_disp_param_last, "6 1\n") == 0,
		      "C1b: 0x00800001 keeps flat_mode=1 and CIE 2015 3DLUT active");

		/* C2: Real Vivid 0x00100001 still activates kVivid and turns off flat_mode/3DLUT */
		auto vividDim = WrapDimming({}, 0x00100001u);
		Check(dijun_color_pipeline_apply(&pipe, DIJUN_DE_FEATURE_GMP, DIJUN_DE_MODE_DIMMING,
			vividDim.data(), vividDim.size(), &st, &changed) == 1 &&
		      st.matrix[0] == 4580 &&
		      dijun_color_publish_state_and_notify(&st, colorStatePath.c_str(), nullptr, &ipcRc) == 0 &&
		      dijun_vdi_reload_color_effect_state(&v) == 0 &&
		      v.post_3dlut_en == 0 &&
		      std::strcmp(g_mock.mock_mi_disp_param_last, "6 0\n") == 0,
		      "C2: real Vivid 0x00100001 still activates kVivid and disables flat_mode/3DLUT");

		/* Suite E: Shared mi_disp_policy.conf multi_screen_same_color toggle + P1-8 same-second IPC reload */
		WriteTextFile(policyPath, "dc_enable=0\ngir_policy=2\ndbi_enable=1\nmulti_screen_same_color=0\n");
		Check(dijun_vdi_reload_mi_disp_policy(&v) == 1 &&
		      v.cie2015_policy_disabled == 1u &&
		      v.post_3dlut_en == 0,
		      "E1: mi_disp_policy.conf multi_screen_same_color=0 disables CIE 2015 3DLUT");
		WriteTextFile(policyPath, "dc_enable=0\ngir_policy=2\ndbi_enable=1\nmulti_screen_same_color=1\ncie2015_d75=0\n");
		Check(dijun_vdi_reload_mi_disp_policy(&v) == 1 &&
		      v.cie2015_policy_disabled == 0u &&
		      v.post_3dlut_en == 1 &&
		      std::strstr(v.cie2015_matched_file, "LUT_P3_D65_0.txt") != nullptr,
		      "E2: mi_disp_policy.conf multi_screen_same_color=1 restores CIE 2015 3DLUT & records matched file");

		/* E3 (P1-8): Rapid same-second, identical-size, identical-st_mtime toggles via COLOR_UPDATE IPC */
		{
			struct timespec fixedTs[2];
			fixedTs[0].tv_sec = 1797724800;
			fixedTs[0].tv_nsec = 123456789;
			fixedTs[1] = fixedTs[0];

			struct dijun_aod_ipc_msg colMsg{};
			colMsg.magic = DIJUN_AOD_IPC_MAGIC;
			colMsg.version = DIJUN_AOD_IPC_VERSION;
			colMsg.cmd = DIJUN_AOD_CMD_COLOR_UPDATE;
			colMsg.battery_pct = 0xFFu;
			colMsg.charging = 0xFFu;

			/* Toggle 1 -> 0 with exact same size and exact same mtime sec+nsec */
			WriteTextFile(policyPath, "dc_enable=0\ngir_policy=2\ndbi_enable=1\nmulti_screen_same_color=0\ncie2015_d75=0\n");
			(void)::utimensat(AT_FDCWD, policyPath.c_str(), fixedTs, 0);
			v.mi_disp_policy_mtime_sec = fixedTs[1].tv_sec;
			v.mi_disp_policy_mtime_nsec = fixedTs[1].tv_nsec;
			Check(dijun_vdi_aod_apply_ipc(&v, &colMsg) == 0 &&
			      v.cie2015_policy_disabled == 1u &&
			      v.post_3dlut_en == 0,
			      "E3a: COLOR_UPDATE IPC reloads same-second same-size toggle 1->0 without skipping");

			/* Toggle 0 -> 1 in the very same second with exact same size and mtime */
			WriteTextFile(policyPath, "dc_enable=0\ngir_policy=2\ndbi_enable=1\nmulti_screen_same_color=1\ncie2015_d75=0\n");
			(void)::utimensat(AT_FDCWD, policyPath.c_str(), fixedTs, 0);
			Check(dijun_vdi_aod_apply_ipc(&v, &colMsg) == 0 &&
			      v.cie2015_policy_disabled == 0u &&
			      v.post_3dlut_en == 1,
			      "E3b: COLOR_UPDATE IPC reloads same-second same-size toggle 0->1 without skipping");
		}

		dijun_vdi_fini(&v);
		Check(g_mock.mock_ambient_cct_subscribed == 0, "E4: dijun_vdi_fini leaves ambient CCT sensor unsubscribed");
		RmPath(pdirCanon + "/screenColorCal_panelInfo.txt");
		RmPath(pdirCanon + "/LUT_P3_D65_0.txt");
		(void)::rmdir(pdirCanon.c_str());
	}

	/* ===== Suite D: CIE 2015 persist directory auto-scanning ===== */
	{
		const int fdBeforeScan = CountOpenFds();
		auto *hw = new struct dijun_dpu_lut_3d_cfg();
		uint64_t hash = 0ull;
		int prof = 0;
		int status = 0;
		char matched[384] {};
		char diag[256] {};

		/* D1: Case-varied panelInfo + Xiaomi o2s named 6-col LUT file */
		std::string d1 = workDir + "/persist_case";
		(void)::mkdir(d1.c_str(), 0755);
		WriteTextFile(d1 + "/ScreenColorCal_PanelInfo.txt", "a1b2c3d4e5f60718\n");
		WriteTextFile(d1 + "/o2s_cie2015_P3_D65_cal.txt", MakeSyntheticLut6Col(970u, 985u, 955u));
		int rc = dijun_cie2015_load_for_gamut_ex(d1.c_str(), wpPath.c_str(), 6, 0,
			hw, &hash, &prof, &status, matched, sizeof(matched), diag, sizeof(diag));
		Check(rc == 0 && status == DIJUN_CIE2015_STATUS_ACTIVE &&
		      prof == DIJUN_CIE2015_PROFILE_P3_D65 &&
		      std::strstr(matched, "o2s_cie2015_P3_D65_cal.txt") != nullptr,
		      "D1: auto-scan matches case-varied PanelInfo + o2s_cie2015_P3_D65_cal.txt");
		RmPath(d1 + "/ScreenColorCal_PanelInfo.txt");
		RmPath(d1 + "/o2s_cie2015_P3_D65_cal.txt");
		(void)::rmdir(d1.c_str());

		/* D2: <wp_id>/ subdirectory + 3-column output-only LUT with leading comments */
		std::string d2 = workDir + "/persist_subdir";
		std::string d2sub = d2 + "/a1b2c3d4e5f60718";
		(void)::mkdir(d2.c_str(), 0755);
		(void)::mkdir(d2sub.c_str(), 0755);
		WriteTextFile(d2sub + "/factory_p3_d65.lut", MakeSyntheticLut3Col(965u, 980u, 950u));
		rc = dijun_cie2015_load_for_gamut_ex(d2.c_str(), wpPath.c_str(), 6, 0,
			hw, &hash, &prof, &status, matched, sizeof(matched), diag, sizeof(diag));
		Check(rc == 0 && status == DIJUN_CIE2015_STATUS_ACTIVE &&
		      std::strstr(matched, "factory_p3_d65.lut") != nullptr,
		      "D2: auto-scan descends <wp_id>/ subdir & parses 3-column factory_p3_d65.lut");
		RmPath(d2sub + "/factory_p3_d65.lut");
		(void)::rmdir(d2sub.c_str());
		(void)::rmdir(d2.c_str());

		/* D3: <wp_id>-tagged filename without separate panelInfo.txt */
		std::string d3 = workDir + "/persist_wptag";
		(void)::mkdir(d3.c_str(), 0755);
		WriteTextFile(d3 + "/A1B2C3D4E5F60718_LUT_sRGB_D65.txt", MakeSyntheticLut6Col(960u, 970u, 950u));
		rc = dijun_cie2015_load_for_gamut_ex(d3.c_str(), wpPath.c_str(), 4, 0,
			hw, &hash, &prof, &status, matched, sizeof(matched), diag, sizeof(diag));
		Check(rc == 0 && status == DIJUN_CIE2015_STATUS_ACTIVE &&
		      prof == DIJUN_CIE2015_PROFILE_SRGB_D65 &&
		      std::strstr(matched, "A1B2C3D4E5F60718_LUT_sRGB_D65.txt") != nullptr,
		      "D3: auto-scan matches <wp_id>-tagged LUT_sRGB_D65 without panelInfo.txt");
		/* Opposite WP (asking D75 when only D65 exists) must NOT cross-load */
		rc = dijun_cie2015_load_for_gamut_ex(d3.c_str(), wpPath.c_str(), 4, 1,
			hw, &hash, &prof, &status, matched, sizeof(matched), diag, sizeof(diag));
		Check(rc == -ENOENT && status == DIJUN_CIE2015_STATUS_NO_PERSIST &&
		      std::strstr(diag, "A1B2C3D4E5F60718_LUT_sRGB_D65.txt") != nullptr,
		      "D4: opposite WP miss fails closed & reports scanned entries in diag");
		RmPath(d3 + "/A1B2C3D4E5F60718_LUT_sRGB_D65.txt");
		(void)::rmdir(d3.c_str());

		/* D5: Symlinked LUT in scanned dir is strictly rejected */
		std::string d5 = workDir + "/persist_symlut";
		std::string targetLut = workDir + "/outside_p3.txt";
		(void)::mkdir(d5.c_str(), 0755);
		WriteTextFile(targetLut, MakeSyntheticLut6Col(980u, 980u, 980u));
		WriteTextFile(d5 + "/panel_info.txt", "a1b2c3d4e5f60718\n");
		(void)::symlink(targetLut.c_str(), (d5 + "/o2s_p3_d65.txt").c_str());
		rc = dijun_cie2015_load_for_gamut_ex(d5.c_str(), wpPath.c_str(), 6, 0,
			hw, &hash, &prof, &status, matched, sizeof(matched), diag, sizeof(diag));
		Check(rc != 0 && status == DIJUN_CIE2015_STATUS_NO_PERSIST,
		      "D5: symlinked LUT candidate skipped Fail-Closed during directory scan");
		RmPath(d5 + "/o2s_p3_d65.txt");
		RmPath(d5 + "/panel_info.txt");
		RmPath(targetLut);
		(void)::rmdir(d5.c_str());

		delete hw;
		Check(CountOpenFds() == fdBeforeScan, "D6: persist directory scanner fd_delta == 0");
	}

	RmPath(wpPath);
	RmPath(colorStatePath);
	RmPath(policyPath);
	RmPath(tz0 + "/type");
	RmPath(tz0 + "/temp");
	(void)::rmdir(tz0.c_str());
	(void)::rmdir(thermDir.c_str());
	(void)::rmdir(workDir.c_str());

	Check(CountOpenFds() == fdPostWarmup && fdStart >= 0, "Z1: steady-state suites fd_delta == 0");
	std::printf("=== test_b000028_t3_display_brightness_color_oobe: %d checks, %d failed ===\n",
		g_checks, g_fails);
	return g_fails == 0 ? 0 : 1;
}
