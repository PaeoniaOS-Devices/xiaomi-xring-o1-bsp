#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Positive & negative unit tests for shared mi_disp_policy.conf contract & Settings.hap audit."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
TOOLS_DIR = TESTS_DIR.parent / "tools"
sys.path.insert(0, str(TOOLS_DIR))
import mi_disp_policy_contract as contract  # noqa: E402


class TestB000028T3MiDispPolicyContract(unittest.TestCase):
    def test_01_roundtrip_all_shared_keys_and_aliases(self) -> None:
        sample = {
            "dc_enable": 1,
            "dc_backlight": 5460,
            "gir_policy": 2,
            "dbi_enable": 1,
            "dbi_raw": 36,
            "multi_screen_same_color": 1,
            "color_mode_preset": 2,
            "cie2015_d75": 0,
            "truetone_enable": 1,
            "nonblank_bl_floor_hw": 15,
            "paper_matte_ebook": 0,
        }
        with tempfile.TemporaryDirectory(prefix="b28_policy_") as td:
            p = Path(td) / "mi_disp_policy.conf"
            contract.write_policy_atomic(p, sample)
            self.assertEqual(p.stat().st_mode & 0o777, 0o644)
            parsed = contract.parse_policy_text(p.read_text(encoding="utf-8"))
            self.assertEqual(parsed, sample)

        # Verify legacy aliases dc= and cie2015_enable= and backward compatibility without color_mode_preset
        aliased = contract.parse_policy_text("dc=1\ncie2015_enable=0\n")
        self.assertEqual(aliased, {"dc_enable": 1, "multi_screen_same_color": 0})

    def test_02_rejects_invalid_keys_and_oob_values(self) -> None:
        bad_cases = [
            {"unknown_key": 1},
            {"gir_policy": 3},
            {"multi_screen_same_color": 2},
            {"color_mode_preset": -1},
            {"color_mode_preset": 4},
            {"cie2015_d75": -1},
            {"dbi_raw": 10},       # must be 0 or 20..52
            {"dbi_raw": 53},
            {"nonblank_bl_floor_hw": 10},  # must be 0 or 15..411
            {"nonblank_bl_floor_hw": 412},
            {"dc_backlight": 16384},
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    contract.validate_policy_dict(bad)

    def _build_synthetic_hap(self, path: Path, include_color_external: bool) -> None:
        pages = {
            "pageInfos": [
                {"entryKey": "display_settings", "parentKey": "", "isVisible": True, "permission": ""},
                {"entryKey": "color_adjustment_and_color_temperature_entry", "parentKey": "display_settings", "isVisible": True, "permission": ""},
                {"entryKey": "advanced_setting_entry", "parentKey": "display_settings", "isVisible": True, "permission": ""},
                {"entryKey": "hdr_pic_switch_entry", "parentKey": "advanced_setting_entry", "isVisible": True, "permission": ""},
                {"entryKey": "forced_landscape", "parentKey": "display_settings", "isVisible": True, "permission": ""},
            ]
        }
        exts = {
            "externalInfos": [
                {"bundleName": "com.ohos.sceneboard", "moduleName": "phone_sceneboard", "entryKey": ["forced_landscape"]},
            ]
        }
        if include_color_external:
            exts["externalInfos"].append({
                "bundleName": "org.paeoniaos.device.services",
                "moduleName": "entry",
                "entryKey": ["color_adjustment_and_color_temperature_entry"],
            })
        spages = {
            "searchPages": [
                {
                    "entryKey": "color_adjustment_and_color_temperature_entry",
                    "pageTitle": "$string:color_adjustment_and_color_temperature_title",
                    "searchItems": [{"itemName": "vivid_color_title"}, {"itemName": "standard_color_title"}],
                }
            ]
        }
        items = [
            {
                "itemName": "color_mode",
                "itemDesc": "色彩调节",
                "itemType": "Select",
                "itemValues": ["standard", "bright"],
                "parentKey": "color_adjustment_and_color_temperature_entry",
            },
            {
                "itemName": "color_temperature",
                "itemDesc": "色温调节",
                "itemType": "Select",
                "itemValues": ["default", "warm", "cold", "nature"],
                "parentKey": "color_adjustment_and_color_temperature_entry",
            },
        ]
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("ets/modules.abc", b"PANDA_SYNTHETIC")
            zf.writestr("resources/rawfile/searchConfig/pageInfo.json", json.dumps(pages))
            zf.writestr("resources/rawfile/searchConfig/externalInfo.json", json.dumps(exts))
            zf.writestr("resources/rawfile/searchConfig/phone/searchPage.json", json.dumps(spages))
            zf.writestr("resources/rawfile/settings_item_config.json", json.dumps(items))

    def test_03_synthetic_hap_positive_and_negative_schema_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="b28_hap_fixture_") as td:
            neg_hap = Path(td) / "Settings_neg.hap"
            pos_hap = Path(td) / "Settings_pos.hap"
            self._build_synthetic_hap(neg_hap, include_color_external=False)
            self._build_synthetic_hap(pos_hap, include_color_external=True)

            rep_neg = contract.audit_settings_hap_display_hooks(neg_hap)
            self.assertEqual(rep_neg["display_subtree_page_count"], 5)
            self.assertEqual(rep_neg["display_or_color_pages"], 5)
            self.assertEqual(len(rep_neg["color_pages"]), 1)
            self.assertEqual(rep_neg["color_pages"][0]["entryKey"], "color_adjustment_and_color_temperature_entry")
            self.assertEqual(len(rep_neg["display_external_entries"]), 1)
            self.assertEqual(rep_neg["display_external_entries"][0]["bundleName"], "com.ohos.sceneboard")
            self.assertEqual(len(rep_neg["color_external_entries"]), 0)
            self.assertFalse(rep_neg["has_dormant_color_adjust_external_slot"])
            self.assertEqual(len(rep_neg["color_search_pages"]), 1)
            self.assertEqual(len(rep_neg["color_settings_items"]), 2)

            rep_pos = contract.audit_settings_hap_display_hooks(pos_hap)
            self.assertEqual(len(rep_pos["color_external_entries"]), 1)
            self.assertEqual(rep_pos["color_external_entries"][0]["bundleName"], "org.paeoniaos.device.services")
            self.assertTrue(rep_pos["has_dormant_color_adjust_external_slot"])

    def test_04_audit_staged_settings_hap_if_present(self) -> None:
        hap = Path.home() / ".cache/paeonia-tmp/b000027-rename/staged_haps/Settings.hap"
        if not hap.is_file():
            self.skipTest("Staged Settings.hap not present in local cache")
        rep = contract.audit_settings_hap_display_hooks(hap)
        self.assertTrue(rep["has_ets_modules_abc"])
        self.assertEqual(rep["external_info_total"], 54)
        self.assertEqual(rep["page_info_total"], 301)
        self.assertEqual(rep["display_subtree_page_count"], 20)
        self.assertGreaterEqual(rep["display_or_color_pages"], 20)
        self.assertEqual(len(rep["color_pages"]), 1)
        self.assertEqual(rep["color_pages"][0]["entryKey"], "color_adjustment_and_color_temperature_entry")
        self.assertEqual(len(rep["display_external_entries"]), 4)
        self.assertEqual(len(rep["color_external_entries"]), 0)
        self.assertEqual(len(rep["color_search_pages"]), 3)
        self.assertEqual(len(rep["color_settings_items"]), 2)
        self.assertFalse(rep["has_dormant_color_adjust_external_slot"])

    def test_05_o2s_display_assets_manifest_and_installer(self) -> None:
        import install_o2s_display_assets as installer
        rep = installer.verify_repo_assets()
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["file_count"], 28)
        self.assertEqual(rep["secontext"], "u:object_r:vendor_etc_file:s0")
        with tempfile.TemporaryDirectory(prefix="b30_o2s_assets_") as td:
            vroot = Path(td) / "vendor"
            fc = Path(td) / "file_contexts"
            fc.write_text("/vendor/etc/param(/.*)? u:object_r:vendor_etc_file:s0\n", encoding="utf-8")
            inst = installer.install_into_vendor_root(vroot)
            self.assertEqual(inst["file_count"], 28)
            self.assertTrue((vroot / "etc/display/o2s_42_02_0a/miLut_16.txt").is_file())
            self.assertTrue((vroot / "etc/display/o2s_42_02_0a/cct_pcc.txt").is_file())
            self.assertEqual((vroot / "etc/display/o2s_42_02_0a/miLut_16.txt").stat().st_mode & 0o777, 0o644)
            self.assertTrue(installer.merge_file_contexts_delta(fc))
            self.assertFalse(installer.merge_file_contexts_delta(fc))
            self.assertIn("/vendor/etc/display/o2s_42_02_0a(/.*)?", fc.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
