#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Mock-only unit tests for tools/byof/generate_byof_configs.py."""

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[3]
GEN_SCRIPT = REPO_ROOT / "tools/byof/generate_byof_configs.py"
NFC_INC_DIR = REPO_ROOT / "common/peripherals/nfc_ese/include"
DISP_INC_DIR = REPO_ROOT / "common/display-vdi/src/composer_vdi"


def _extract_param_list(xml_text: str, xpath: str, name: str) -> list[str]:
    root = ET.fromstring(xml_text)
    node = root.find(f"{xpath}/param[@name='{name}']")
    assert node is not None and node.text is not None
    return [tok.strip() for tok in node.text.split(",") if tok.strip()]


class TestGenerateByofConfigs(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="byof_test_")
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _run_gen(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run(
            [sys.executable, str(GEN_SCRIPT), *args],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_nfc_generate_and_c_compile_with_and_without_byof(self) -> None:
        nxp = self.tmp / "libnfc-nxp.conf"
        rf = self.tmp / "libnfc-nxp_RF.conf"
        nci = self.tmp / "libnfc-nci.conf"
        out_hdr_dir = self.tmp / "gen_inc"
        out_hdr = out_hdr_dir / "dijun_sn220u_rf_cfg.h"
        out_conf_dir = self.tmp / "staged"

        nxp.write_text(
            "# synthetic test config\n"
            "NXP_ACT_PROP_EXTN={2F, 02, 00}\n"
            "NXP_CORE_CONF={20, 02, 04, 01, 28, 01, 00}\n",
            encoding="utf-8",
        )
        rf.write_text(
            "NXP_SYS_CLK_SRC_SEL=0x02\n"
            "NXP_SYS_CLK_FREQ_SEL=0x05\n"
            "NXP_RF_CONF_BLK_1={20, 02, 05, 01, A0, 01, 01, 00}\n"
            "NXP_RF_CONF_BLK_2={20, 02, 05, 01, A0, 02, 01, 01}\n",
            encoding="utf-8",
        )
        nci.write_text("NFC_DEBUG_ENABLED=0\n", encoding="utf-8")

        cp = self._run_gen(
            "nfc",
            "--nxp-conf", str(nxp),
            "--rf-conf", str(rf),
            "--nci-conf", str(nci),
            "--out-header", str(out_hdr),
            "--out-conf-dir", str(out_conf_dir),
        )
        self.assertEqual(cp.returncode, 0, msg=cp.stderr)
        payload = json.loads(cp.stdout)
        self.assertEqual(payload["rf_blocks"], 2)
        self.assertEqual(payload["cmd_count"], 5)
        self.assertIn("libnfc-nxp.conf", payload["staged_confs"])
        self.assertIn("libnfc-nci.conf", payload["staged_confs"])

        hdr_txt = out_hdr.read_text(encoding="utf-8")
        self.assertIn("kSn220u_NXP_RF_CONF_BLK_1", hdr_txt)
        self.assertIn("kSn220u_NXP_RF_CONF_BLK_2", hdr_txt)
        self.assertIn("0x20U, 0x02U, 0x09U, 0x02U", hdr_txt)
        self.assertNotIn("\u00b7", hdr_txt)

        cc = shutil.which("gcc")
        if cc:
            c_src = self.tmp / "probe_byof.c"
            c_src.write_text(
                '#include <assert.h>\n'
                '#include <stdint.h>\n'
                '#include "dijun_sn220u_rf_cfg_byof.h"\n'
                'int main(void) {\n'
                '    const uint8_t sn110[] = {0x20,0x02,0x0A,0x01,0xA0,0x0D,0x06,0x8E,0x23,0x35,0x00,0x00,0x00};\n'
                '    const uint8_t std_cmd[] = {0x20,0x02,0x05,0x01,0x00,0x02,0x01,0xF4};\n'
                '    assert(dijun_nci_is_kirin_sn110_rf_cfg(sn110, sizeof(sn110)) == 1);\n'
                '    assert(dijun_nci_is_kirin_sn110_rf_cfg(std_cmd, sizeof(std_cmd)) == 0);\n'
                '#if DIJUN_SN220U_RF_CFG_BYOF_PRESENT\n'
                '    assert(DIJUN_SN220U_POST_INIT_CMD_COUNT == 5U);\n'
                '    assert(kDijunSn220uPostInitCmds[0].len == 3U);\n'
                '#else\n'
                '    assert(DIJUN_SN220U_POST_INIT_CMD_COUNT == 0U);\n'
                '#endif\n'
                '    return 0;\n'
                '}\n',
                encoding="utf-8",
            )
            bin_absent = self.tmp / "probe_absent"
            subprocess.check_call([
                cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
                f"-I{NFC_INC_DIR}", str(c_src), "-o", str(bin_absent),
            ])
            subprocess.check_call([str(bin_absent)])

            bin_present = self.tmp / "probe_present"
            subprocess.check_call([
                cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
                f"-I{out_hdr_dir}", f"-I{NFC_INC_DIR}", str(c_src), "-o", str(bin_present),
            ])
            subprocess.check_call([str(bin_present)])

    def test_nfc_rejects_malformed_oversized_and_same_file(self) -> None:
        bad = self.tmp / "bad.conf"
        bad.write_text("NXP_ACT_PROP_EXTN={2F, 02, ZZ}\n", encoding="utf-8")
        cp = self._run_gen("nfc", "--nxp-conf", str(bad), "--out-header", str(self.tmp / "o.h"))
        self.assertEqual(cp.returncode, 2)
        self.assertIn("BYOF_ERROR", cp.stderr)

        bad_len = self.tmp / "bad_len.conf"
        bad_len.write_text("NXP_ACT_PROP_EXTN={2F, 02, 05}\n", encoding="utf-8")
        cp2 = self._run_gen("nfc", "--nxp-conf", str(bad_len), "--out-header", str(self.tmp / "o2.h"))
        self.assertEqual(cp2.returncode, 2)
        self.assertIn("length mismatch", cp2.stderr)

        # 70000-byte blob must be rejected with rc=2 (uint16_t overflow protection)
        huge = self.tmp / "huge.conf"
        huge_body = ",".join(["AA"] * 70000)
        huge.write_text(
            "NXP_ACT_PROP_EXTN={2F, 02, 00}\n"
            f"NXP_RF_CONF_BLK_1={{{huge_body}}}\n",
            encoding="utf-8",
        )
        cp_huge = self._run_gen("nfc", "--nxp-conf", str(huge), "--out-header", str(self.tmp / "oh.h"))
        self.assertEqual(cp_huge.returncode, 2)
        self.assertIn("uint16_t max", cp_huge.stderr)

        # Copying file onto itself must fail cleanly with rc=2 without truncating source
        same_dir = self.tmp / "same_dir"
        same_dir.mkdir()
        same_nxp = same_dir / "libnfc-nxp.conf"
        orig_text = (
            "NXP_ACT_PROP_EXTN={2F, 02, 00}\n"
            "NXP_RF_CONF_BLK_1={20, 02, 05, 01, A0, 01, 01, 00}\n"
        )
        same_nxp.write_text(orig_text, encoding="utf-8")
        cp_same = self._run_gen(
            "nfc",
            "--nxp-conf", str(same_nxp),
            "--out-header", str(same_dir / "out.h"),
            "--out-conf-dir", str(same_dir),
        )
        self.assertEqual(cp_same.returncode, 2)
        self.assertIn("onto itself", cp_same.stderr)
        self.assertEqual(same_nxp.read_text(encoding="utf-8"), orig_text)

    def test_display_lut_monotonic_with_custom_min_nit_and_no_oem_constants(self) -> None:
        for min_nit, peak_nit in ((2.0, 3200.0), (5.0, 2400.0), (12.5, 1800.0)):
            out_xml = self.tmp / f"lut_{min_nit}.xml"
            cp = self._run_gen(
                "display-lut",
                "--mode", "synthetic",
                "--min-nit", str(min_nit),
                "--peak-nit", str(peak_nit),
                "--out", str(out_xml),
            )
            self.assertEqual(cp.returncode, 0, msg=cp.stderr)
            txt = out_xml.read_text(encoding="utf-8")
            nits = [float(x) for x in _extract_param_list(txt, "./feature[@name='BRIGHTNESS_NIT']/mode[@name='SUPHDR']", "NIT_LUT")]
            lvls = [int(x) for x in _extract_param_list(txt, "./feature[@name='BRIGHTNESS_NIT']/mode[@name='SUPHDR']", "LEVEL_LUT")]
            stat_r = [float(x) for x in _extract_param_list(txt, "./feature[@name='BRIGHTNESS_DBV_TO_NIT']/mode[@name='DEFAULT']", "stat_range")]
            self.assertEqual(len(nits), len(lvls))
            self.assertTrue(all(math.isfinite(v) for v in nits))
            self.assertTrue(all(nits[i] >= nits[i - 1] for i in range(1, len(nits))))
            self.assertEqual(nits[0], 0.0)
            self.assertAlmostEqual(nits[1], min_nit, places=2)
            self.assertAlmostEqual(nits[-1], peak_nit, places=2)
            self.assertTrue(all(stat_r[i] >= stat_r[i - 1] for i in range(1, len(stat_r))))
            self.assertNotIn("\u00b7", txt)

        # Confirm zero copied OEM LUT literals remain in generator source
        gen_src = GEN_SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("_DEFAULT_STAT_RANGE", gen_src)
        self.assertNotIn("_DEFAULT_LEVEL_LUT", gen_src)
        self.assertNotIn("2.1, 5.4, 8.7", gen_src)
        self.assertNotIn("0,1.3,1.9,3,6,10", gen_src)

    def test_display_lut_panel_json_drives_interpolation_and_rejects_bad_inputs(self) -> None:
        # Two distinct curves must produce distinct interpolated midpoint values in to_dbv_lut
        p_lin = self.tmp / "panel_lin.json"
        p_bow = self.tmp / "panel_bow.json"
        lin_pts = [
            {"TargetNit": 2.0, "PanelBrCl": 15},
            {"TargetNit": 370.0, "PanelBrCl": 2737},
            {"TargetNit": 740.0, "PanelBrCl": 5460},
            {"TargetNit": 741.0, "PanelBrCl": 5461},
            {"TargetNit": 3200.0, "PanelBrCl": 16383},
        ]
        bow_pts = [
            {"TargetNit": 2.0, "PanelBrCl": 15},
            {"TargetNit": 370.0, "PanelBrCl": 4500},
            {"TargetNit": 740.0, "PanelBrCl": 5460},
            {"TargetNit": 741.0, "PanelBrCl": 5461},
            {"TargetNit": 3200.0, "PanelBrCl": 16383},
        ]
        p_lin.write_text(json.dumps(lin_pts), encoding="utf-8")
        p_bow.write_text(json.dumps(bow_pts), encoding="utf-8")
        out_lin = self.tmp / "lut_lin.xml"
        out_bow = self.tmp / "lut_bow.xml"

        self.assertEqual(self._run_gen("display-lut", "--panel-json", str(p_lin), "--out", str(out_lin)).returncode, 0)
        self.assertEqual(self._run_gen("display-lut", "--panel-json", str(p_bow), "--out", str(out_bow)).returncode, 0)
        dbv_lin = [int(x) for x in _extract_param_list(out_lin.read_text(encoding="utf-8"), "./feature[@name='BRIGHTNESS_LUT']/mode[@name='MODE_DC_BRIGHTNESS_ON']", "to_dbv_lut")]
        dbv_bow = [int(x) for x in _extract_param_list(out_bow.read_text(encoding="utf-8"), "./feature[@name='BRIGHTNESS_LUT']/mode[@name='MODE_DC_BRIGHTNESS_ON']", "to_dbv_lut")]
        self.assertEqual(len(dbv_lin), 65535)
        self.assertNotEqual(dbv_lin[28900], dbv_bow[28900])
        self.assertGreater(dbv_bow[28900], dbv_lin[28900] + 1000)

        # Negative cases must all return rc=2 with BYOF_ERROR (never unhandled rc=1)
        bad_cases = {
            "non_mono.json": json.dumps([[0, 0], [10, 100], [5, 80]]),
            "nan.json": '[{"TargetNit": NaN, "PanelBrCl": 15}, {"TargetNit": 100, "PanelBrCl": 500}]',
            "inf.json": '[{"TargetNit": 2.0, "PanelBrCl": 15}, {"TargetNit": Infinity, "PanelBrCl": 500}]',
            "neg.json": '[[-1.0, 15], [100.0, 500]]',
            "neg_dbv.json": '[[1.0, -5], [100.0, 500]]',
            "bool.json": '[[true, 15], [100.0, 500]]',
            "corrupt.json": "{not json",
        }
        for fname, body in bad_cases.items():
            fp = self.tmp / fname
            fp.write_text(body, encoding="utf-8")
            cp = self._run_gen("display-lut", "--panel-json", str(fp), "--out", str(self.tmp / "x.xml"))
            self.assertEqual(cp.returncode, 2, msg=f"{fname}: rc={cp.returncode} stderr={cp.stderr}")
            self.assertIn("BYOF_ERROR", cp.stderr, msg=fname)

        # Auto mode without input fails closed
        cp_auto = self._run_gen("display-lut", "--out", str(self.tmp / "auto.xml"))
        self.assertEqual(cp_auto.returncode, 2)

        # Invalid CLI numeric bounds
        cp_bounds = self._run_gen("display-lut", "--mode", "synthetic", "--min-nit", "5000", "--peak-nit", "3200", "--out", str(self.tmp / "b.xml"))
        self.assertEqual(cp_bounds.returncode, 2)

    def test_bl_lut_header_generate_and_c_compile(self) -> None:
        pjson = self.tmp / "mock_bl.json"
        pts = [
            {"TargetNit": 2.0, "PanelBrCl": 15},
            {"TargetNit": 200.0, "PanelBrCl": 1500},
            {"TargetNit": 760.0, "PanelBrCl": 5461},
            {"TargetNit": 1600.0, "PanelBrCl": 12000},
        ]
        pjson.write_text(json.dumps(pts), encoding="utf-8")
        gen_dir = self.tmp / "bl_inc"
        gen_hdr = gen_dir / "dijun_drm_o2s_bl_lut_byof.h"

        cp = self._run_gen("bl-lut-header", "--panel-json", str(pjson), "--out-header", str(gen_hdr))
        self.assertEqual(cp.returncode, 0, msg=cp.stderr)
        info = json.loads(cp.stdout)
        self.assertEqual(info["cal_points"], 4)
        self.assertEqual(info["lut_count"], 5)  # 4 + 16383 peak anchor

        cc = shutil.which("gcc")
        if cc:
            c_src = self.tmp / "probe_bl.c"
            c_src.write_text(
                '#include <assert.h>\n'
                '#include <stdint.h>\n'
                '#include "dijun_drm_o2s_bl_lut.h"\n'
                'int main(void) {\n'
                '    const struct dijun_o2s_bl_pt *t = dijun_o2s_bl_lut_table();\n'
                '    assert(DIJUN_O2S_BL_LUT_COUNT >= 4u);\n'
                '    for (uint32_t i = 1u; i < DIJUN_O2S_BL_LUT_COUNT; ++i) {\n'
                '        assert(t[i].nit_mnit >= t[i - 1u].nit_mnit);\n'
                '        assert(t[i].dbv >= t[i - 1u].dbv);\n'
                '    }\n'
                '    assert(dijun_o2s_nit_to_dbv(DIJUN_O2S_BL_MIN_NIT_MNIT) == 15u);\n'
                '    assert(dijun_o2s_dbv_to_nit(16383u) == DIJUN_O2S_BL_PEAK_MAX_MNIT);\n'
                '#if DIJUN_DRM_O2S_BL_LUT_BYOF_PRESENT\n'
                '    assert(DIJUN_O2S_BL_CAL_POINTS == 4u);\n'
                '    assert(dijun_o2s_dbv_to_nit(1500u) == 200000u);\n'
                '#else\n'
                '    assert(DIJUN_O2S_BL_CAL_POINTS == 0u);\n'
                '    assert(DIJUN_O2S_BL_LUT_COUNT == 4u);\n'
                '#endif\n'
                '    return 0;\n'
                '}\n',
                encoding="utf-8",
            )
            bin_abs = self.tmp / "probe_bl_abs"
            subprocess.check_call([
                cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
                f"-I{DISP_INC_DIR}", str(c_src), "-o", str(bin_abs),
            ])
            subprocess.check_call([str(bin_abs)])

            bin_pre = self.tmp / "probe_bl_pre"
            subprocess.check_call([
                cc, "-std=c11", "-Wall", "-Wextra", "-Werror",
                f"-I{gen_dir}", f"-I{DISP_INC_DIR}", str(c_src), "-o", str(bin_pre),
            ])
            subprocess.check_call([str(bin_pre)])

    def test_gamesched_patch_and_error_handling(self) -> None:
        in_xml = self.tmp / "gs_in.xml"
        out_xml = self.tmp / "gs_out.xml"
        in_xml.write_text(
            '<?xml version="1.0" encoding="utf-8"?>\n'
            "<gamesched><p>/sys/class/devfreq/ddrfreq/cur_freq</p></gamesched>\n",
            encoding="utf-8",
        )
        cp = self._run_gen("gamesched", "--input", str(in_xml), "--out", str(out_xml))
        self.assertEqual(cp.returncode, 0, msg=cp.stderr)
        info = json.loads(cp.stdout)
        self.assertEqual(info["ddrfreq_paths_fixed"], 1)
        out_txt = out_xml.read_text(encoding="utf-8")
        self.assertNotIn("/devfreq/ddrfreq/", out_txt)
        self.assertIn("/devfreq/ddr_devfreq/cur_freq", out_txt)

        bad_xml = self.tmp / "gs_bad.xml"
        bad_xml.write_text("<gamesched><broken></gamesched>", encoding="utf-8")
        cp_bad = self._run_gen("gamesched", "--input", str(bad_xml), "--out", str(self.tmp / "gs_out2.xml"))
        self.assertEqual(cp_bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
