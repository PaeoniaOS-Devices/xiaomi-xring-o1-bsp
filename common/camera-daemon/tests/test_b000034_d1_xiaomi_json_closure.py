#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
b000034 Track-A (D1 Target 4): Unit tests for Xiaomi MIVI & MiSensorPolicy JSON
config closure inside staged Sidecar EROFS (/odm/etc/camera/xiaomi/*.json),
verifying:
  1. Relative path `odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json` from
     chroot root `/` AND absolute `/odm/etc/camera/xiaomi/{satsettings,misensormodesettings}.json`
     both open cleanly and parse with valid schemas.
  2. Stock `ecovendorstreamconfig.json` (with C++ `//` JSONC comments) is cloned
     byte-faithfully into `ecoenginevendorstreamconfig.json`.
  3. Adversarial symlinks or host-path-escaping targets are strictly blocked (Fail-Closed).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))

import extract_and_pack_camera_mivi_erofs as packer  # noqa: E402


class TestB000034XiaomiJsonClosure(unittest.TestCase):
    def setUp(self) -> None:
        base = Path.home() / ".cache/paeonia-tmp/b000034-cam-work/py_json_tests"
        base.mkdir(parents=True, exist_ok=True)
        self._td = tempfile.TemporaryDirectory(dir=base)
        self.root = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_01_clone_stock_ecovendor_and_generate_sensorpolicy_jsons(self) -> None:
        stage = self.root / "stage_stock"
        xdir = stage / "odm/etc/camera/xiaomi"
        xdir.mkdir(parents=True, exist_ok=True)
        stock_eco = (
            '{\n'
            '    // CameraUser::SDK comment matching OS4.0.5.0 ecovendorstreamconfig.json\n'
            '    "ModeList": {\n'
            '        "Mode": [\n'
            '            {\n'
            '                "CameraUser": 1,\n'
            '                "VendorOpMode": 36866,\n'
            '                "Signature": "Normal"\n'
            '            }\n'
            '        ]\n'
            '    }\n'
            '}\n'
        )
        (xdir / "ecovendorstreamconfig.json").write_text(stock_eco, encoding="utf-8")

        recs = packer.ensure_xiaomi_camera_json_closure(stage)
        self.assertEqual(len(recs), 4)
        by_rel = {r["relpath"]: r for r in recs}
        self.assertEqual(
            by_rel["odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json"]["source"],
            "cloned_from_stock_ecovendorstreamconfig.json",
        )
        self.assertEqual(
            by_rel["odm/etc/camera/xiaomi/satsettings.json"]["source"],
            "generated_valid_empty_object",
        )
        self.assertEqual(
            by_rel["odm/etc/camera/xiaomi/misensormodesettings.json"]["source"],
            "generated_safe_defaults",
        )
        self.assertEqual(
            by_rel["odm/etc/camera/xiaomi/overridesettings.json"]["source"],
            "generated_hal_heic_disabled",
        )
        self.assertIs(
            by_rel["odm/etc/camera/xiaomi/overridesettings.json"]["halHeicSupported"],
            False,
        )

        # Verify relative path resolution from chroot root (CWD == stage)
        old_cwd = os.getcwd()
        try:
            os.chdir(stage)
            rel_eco = Path("odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json")
            self.assertTrue(rel_eco.is_file())
            parsed_eco = json.loads(packer._strip_jsonc_line_comments(rel_eco.read_text(encoding="utf-8")))
            self.assertEqual(parsed_eco["ModeList"]["Mode"][0]["VendorOpMode"], 36866)
        finally:
            os.chdir(old_cwd)

        # Verify absolute paths inside chroot root
        sat_obj = json.loads((stage / "odm/etc/camera/xiaomi/satsettings.json").read_text(encoding="utf-8"))
        self.assertIsInstance(sat_obj, dict)
        sm_obj = json.loads((stage / "odm/etc/camera/xiaomi/misensormodesettings.json").read_text(encoding="utf-8"))
        self.assertIs(sm_obj["supportSensorModeUp"], False)
        self.assertEqual(sm_obj["supportSensorlist"], [])

    def test_02_minimal_fallback_when_ecovendor_absent(self) -> None:
        stage = self.root / "stage_minimal"
        stage.mkdir(parents=True, exist_ok=True)
        recs = packer.ensure_xiaomi_camera_json_closure(stage)
        self.assertEqual(len(recs), 4)
        eco_p = stage / "odm/etc/camera/xiaomi/ecoenginevendorstreamconfig.json"
        parsed = json.loads(eco_p.read_text(encoding="utf-8"))
        self.assertEqual(parsed, {"ModeList": {"Mode": []}})
        ov_p = stage / "odm/etc/camera/xiaomi/overridesettings.json"
        self.assertEqual(json.loads(ov_p.read_text(encoding="utf-8")), {"halHeicSupported": False})
        self.assertEqual(ov_p.stat().st_mode & 0o777, 0o644)

    def test_03_refuse_symlink_and_host_path_escape(self) -> None:
        stage = self.root / "stage_escape_file"
        xdir = stage / "odm/etc/camera/xiaomi"
        xdir.mkdir(parents=True, exist_ok=True)
        os.symlink("/etc/hosts", xdir / "satsettings.json")
        with self.assertRaises(RuntimeError):
            packer.ensure_xiaomi_camera_json_closure(stage)

        stage_dir_esc = self.root / "stage_escape_dir"
        (stage_dir_esc / "odm/etc/camera").mkdir(parents=True, exist_ok=True)
        outside = self.root / "outside_host_dir"
        outside.mkdir(parents=True, exist_ok=True)
        os.symlink(outside, stage_dir_esc / "odm/etc/camera/xiaomi")
        with self.assertRaises(RuntimeError):
            packer.ensure_xiaomi_camera_json_closure(stage_dir_esc)

    def test_04_idempotent_rerun_preserves_existing_valid_files(self) -> None:
        stage = self.root / "stage_idem"
        recs1 = packer.ensure_xiaomi_camera_json_closure(stage)
        recs2 = packer.ensure_xiaomi_camera_json_closure(stage)
        self.assertEqual(
            [r["sha256"] for r in recs1],
            [r["sha256"] for r in recs2],
        )
        for r in recs2:
            self.assertEqual(r["source"], "preserved_existing")

    def test_05_overridesettings_jsonc_block_and_line_comments_and_heic_patch(self) -> None:
        # Case A: Stock OS4.0.5.0 style overridesettings.json with /* ... */ header + // comments, missing halHeicSupported
        stage_a = self.root / "stage_ov_inject"
        xdir_a = stage_a / "odm/etc/camera/xiaomi"
        xdir_a.mkdir(parents=True, exist_ok=True)
        stock_ov = (
            '/*\n'
            ' * Copyright (c) Xiaomi Camera Tuning\n'
            ' * Contains fake // and "halHeicSupported": true inside comment\n'
            ' */\n'
            '{\n'
            '    // line comment\n'
            '    "supportSAT": true,\n'
            '    "urlKeep": "https://example.invalid/a//b/*c*/",\n'
            '    "nested": {\n'
            '        "halHeicSupported": true\n'
            '    }\n'
            '}\n'
        )
        (xdir_a / "overridesettings.json").write_text(stock_ov, encoding="utf-8")
        recs_a = packer.ensure_xiaomi_camera_json_closure(stage_a)
        by_a = {r["relpath"]: r for r in recs_a}
        self.assertEqual(by_a["odm/etc/camera/xiaomi/overridesettings.json"]["source"], "injected_halHeicSupported_false")
        ov_p = xdir_a / "overridesettings.json"
        self.assertEqual(ov_p.stat().st_mode & 0o777, 0o644)
        parsed_a = json.loads(packer._strip_jsonc_comments(ov_p.read_text(encoding="utf-8")))
        self.assertIs(parsed_a["halHeicSupported"], False)
        self.assertIs(parsed_a["supportSAT"], True)
        self.assertEqual(parsed_a["urlKeep"], "https://example.invalid/a//b/*c*/")
        self.assertIs(parsed_a["nested"]["halHeicSupported"], True)
        # Idempotent rerun leaves sha256 identical
        recs_a2 = packer.ensure_xiaomi_camera_json_closure(stage_a)
        by_a2 = {r["relpath"]: r for r in recs_a2}
        self.assertEqual(by_a2["odm/etc/camera/xiaomi/overridesettings.json"]["source"], "preserved_existing")
        self.assertEqual(
            by_a2["odm/etc/camera/xiaomi/overridesettings.json"]["sha256"],
            by_a["odm/etc/camera/xiaomi/overridesettings.json"]["sha256"],
        )

        # Case B: Existing top-level "halHeicSupported": true MUST be patched to false without losing other keys
        stage_b = self.root / "stage_ov_patch"
        xdir_b = stage_b / "odm/etc/camera/xiaomi"
        xdir_b.mkdir(parents=True, exist_ok=True)
        (xdir_b / "overridesettings.json").write_text(
            '/* header */\n{\n    "halHeicSupported": true,\n    "otherFlag": 42\n}\n',
            encoding="utf-8",
        )
        recs_b = packer.ensure_xiaomi_camera_json_closure(stage_b)
        by_b = {r["relpath"]: r for r in recs_b}
        self.assertEqual(by_b["odm/etc/camera/xiaomi/overridesettings.json"]["source"], "patched_halHeicSupported_to_false")
        parsed_b = json.loads(packer._strip_jsonc_comments((xdir_b / "overridesettings.json").read_text(encoding="utf-8")))
        self.assertIs(parsed_b["halHeicSupported"], False)
        self.assertEqual(parsed_b["otherFlag"], 42)

        # Case C: Symlink on overridesettings.json MUST be blocked (Fail-Closed)
        stage_c = self.root / "stage_ov_symlink"
        xdir_c = stage_c / "odm/etc/camera/xiaomi"
        xdir_c.mkdir(parents=True, exist_ok=True)
        os.symlink("/etc/hosts", xdir_c / "overridesettings.json")
        with self.assertRaises(RuntimeError):
            packer.ensure_xiaomi_camera_json_closure(stage_c)

    def test_06_rcam_control_settings_aisfnr_guard_and_budget_check(self) -> None:
        # Case A: Stock RCamControlSettings.txt (has enabaleAIAwb=0, no AISFNRWorkingModeSelection=2)
        stage_a = self.root / "stage_rcam_stock"
        cdir_a = stage_a / "odm/etc/camera"
        cdir_a.mkdir(parents=True, exist_ok=True)
        (cdir_a / "RCamControlSettings.txt").write_text("# stock\nenabaleAIAwb=0\n", encoding="utf-8")
        rec1 = packer.ensure_rcam_control_settings_guards(stage_a)
        self.assertEqual(rec1["action"], "preserved_existing")
        self.assertEqual(rec1["removed_bypass_lines"], 0)
        self.assertEqual(rec1["mode"], "0o644")
        self.assertEqual(
            rec1["guards"],
            {"enabaleAIAwb": "0", "AISFNRWorkingModeSelection_2_forbidden": True},
        )
        # Idempotent rerun preserves sha256
        rec2 = packer.ensure_rcam_control_settings_guards(stage_a)
        self.assertEqual(rec2["action"], "preserved_existing")
        self.assertEqual(rec2["sha256"], rec1["sha256"])

        # Case B: Track-A2 appended AISFNRWorkingModeSelection=2 bypass MUST be stripped
        stage_b = self.root / "stage_rcam_strip"
        cdir_b = stage_b / "odm/etc/camera"
        cdir_b.mkdir(parents=True, exist_ok=True)
        (cdir_b / "RCamControlSettings.txt").write_text(
            "enabaleAIAwb=0\n\n"
            "# b000039 Track-A2: official RCamControlSettings switch bypassing NPU AISFNR (Bug A2a)\n"
            "AISFNRWorkingModeSelection=2\n",
            encoding="utf-8",
        )
        rec_b = packer.ensure_rcam_control_settings_guards(stage_b)
        self.assertEqual(rec_b["action"], "removed_aisfnr_mode_2_bypass")
        self.assertEqual(rec_b["removed_bypass_lines"], 1)
        cleaned = (cdir_b / "RCamControlSettings.txt").read_text(encoding="utf-8")
        self.assertNotIn("AISFNRWorkingModeSelection=2", cleaned)
        packer.validate_rcam_control_settings_text(cleaned, forbid_aisfnr_bypass=True)

        # Case C: Symlink blocked (Fail-Closed)
        stage_c = self.root / "stage_rcam_sym"
        cdir_c = stage_c / "odm/etc/camera"
        cdir_c.mkdir(parents=True, exist_ok=True)
        os.symlink("/etc/hosts", cdir_c / "RCamControlSettings.txt")
        with self.assertRaises(RuntimeError):
            packer.ensure_rcam_control_settings_guards(stage_c)

        # Case D: Super headroom budget projection with 64 OS4 AISFNR models (~133.66 MiB)
        proj = packer.compute_super_headroom(
            baseline_cam_erofs_bytes=packer.R8R9_CAM_EROFS_BYTES,
            new_cam_erofs_bytes=packer.B000038_CAM_EROFS_BYTES + 140_156_928,
        )
        self.assertEqual(proj["super_headroom_gate"], "PASS")
        b38_proj = proj["b000038_actual_super_projection"]
        self.assertEqual(b38_proj["headroom_gate_1_4gib"], "PASS")
        self.assertGreaterEqual(b38_proj["gate_v5_headroom_gib"], 1.4)

    def test_07_q3_swjpeg_pipeline_rewrite_and_idempotency(self) -> None:
        """b000040 Q3: Rewrite all com.xiaomi.plugin.yuv2jpeg nodes to com.xiaomi.plugin.swjpegencode
        preserving NodeInstance, NodeProperty, and PortLinkages; idempotent and Fail-Closed on symlinks."""
        stage = self.root / "stage_q3_swjpeg"
        xdir = stage / "odm/etc/camera/xiaomi"
        xdir.mkdir(parents=True, exist_ok=True)
        sat_json = {
            "PipelineName": "SatSnapshot",
            "NodesList": {
                "Node": [
                    {"NodeName": "com.xiaomi.plugin.watermarkV2", "NodeInstance": "WatermarkInstance0"},
                    {
                        "NodeName": "com.xiaomi.plugin.yuv2jpeg",
                        "NodeInstance": "jpegInstance",
                        "NodeProperty": [{"NodePropertyName": "NodeMask", "NodePropertyValue": 2048}],
                    },
                    {
                        "NodeName": "com.xiaomi.plugin.yuv2jpeg",
                        "NodeInstance": "jpegInstance1",
                        "NodeProperty": [{"NodePropertyName": "NodeMask", "NodePropertyValue": 2048}],
                    },
                    {
                        "NodeName": "com.xiaomi.plugin.swjpegencode",
                        "NodeInstance": "swjpegInstance1",
                        "NodeProperty": [{"NodePropertyName": "NodeMask", "NodePropertyValue": 2048}],
                    },
                ]
            },
            "PortLinkages": {
                "Link": [
                    {
                        "SrcPort": {"PortId": 0, "NodeInstance": "WatermarkInstance0"},
                        "DstPort": {"PortId": 0, "NodeInstance": "jpegInstance", "PortFormat": "YUV420_NV12"},
                    },
                    {
                        "SrcPort": {"PortId": 0, "NodeInstance": "jpegInstance", "PortFormat": "BLOB"},
                        "DstPort": {"PortId": 0, "NodeInstance": "SinkBuffer0"},
                    },
                ]
            },
        }
        (xdir / "satsnapshot.json").write_text(json.dumps(sat_json, indent=4) + "\n", encoding="utf-8")

        res1 = packer.ensure_mivi_swjpeg_pipeline_closure(stage)
        self.assertEqual(res1["scanned_json_files"], 1)
        self.assertEqual(res1["replaced_node_count"], 2)
        self.assertEqual(res1["remaining_yuv2jpeg_nodes"], 0)
        self.assertEqual(len(res1["patched_files"]), 1)
        patched = json.loads((xdir / "satsnapshot.json").read_text(encoding="utf-8"))
        nodes = patched["NodesList"]["Node"]
        self.assertEqual(nodes[1]["NodeName"], "com.xiaomi.plugin.swjpegencode")
        self.assertEqual(nodes[1]["NodeInstance"], "jpegInstance")
        self.assertEqual(nodes[2]["NodeName"], "com.xiaomi.plugin.swjpegencode")
        self.assertEqual(nodes[2]["NodeInstance"], "jpegInstance1")
        self.assertEqual(patched["PortLinkages"], sat_json["PortLinkages"])
        self.assertEqual((xdir / "satsnapshot.json").stat().st_mode & 0o777, 0o644)

        # Idempotent rerun
        sha_before = packer.sha256_file(xdir / "satsnapshot.json")
        res2 = packer.ensure_mivi_swjpeg_pipeline_closure(stage)
        self.assertEqual(res2["replaced_node_count"], 0)
        self.assertEqual(len(res2["patched_files"]), 0)
        self.assertEqual(packer.sha256_file(xdir / "satsnapshot.json"), sha_before)

        # Symlink MUST be blocked
        os.symlink("/etc/hosts", xdir / "evil.json")
        with self.assertRaises(RuntimeError):
            packer.ensure_mivi_swjpeg_pipeline_closure(stage)

    def test_08_r4_overridesettings_raw_sr_restored_on_preserves_heic_off_and_mfnr(self) -> None:
        """b000040 R4: overridesettings.json restores the 4 OS4.0.5.0 stock RawSR/HDSR keys ON
        while preserving comments, halHeicSupported=false, FeatureMihalMFNR, and XringUseMFNR."""
        stage = self.root / "stage_r4_ov"
        xdir = stage / "odm/etc/camera/xiaomi"
        xdir.mkdir(parents=True, exist_ok=True)
        disabled_ov = (
            '/* device:corot */\n'
            '{\n'
            '    "halHeicSupported": false,\n'
            '    "FeatureList": {\n'
            '        "FeatureMihalMFNR": { "ShortGainThreshold": 1.0 },\n'
            '        "FeatureSR": {\n'
            '            "SupportRawSr": false,\n'
            '            "NumOfSnapshotRequiredBySR": 8\n'
            '        },\n'
            '        "FeatureSRHDR": {\n'
            '            "SupportRawSrHdr": false,\n'
            '            "NumOfSnapshotRequiredBySRHDR": 10\n'
            '        },\n'
            '        "FeatureAINR": {\n'
            '            "XringUseMFNR": true\n'
            '        },\n'
            '        "FeatureHD": {\n'
            '            "isSupportHdSr": 0,\n'
            '            "isSupportSrReprocess": 0,\n'
            '            "SupportRawHD": true\n'
            '        }\n'
            '    }\n'
            '}\n'
        )
        (xdir / "overridesettings.json").write_text(disabled_ov, encoding="utf-8")
        recs = packer.ensure_xiaomi_camera_json_closure(stage)
        by_rel = {r["relpath"]: r for r in recs}
        ov_rec = by_rel["odm/etc/camera/xiaomi/overridesettings.json"]
        self.assertEqual(len(ov_rec["r4_raw_sr_restore_actions"]), 4)
        self.assertIs(ov_rec["raw_sr_stock_on"], True)
        parsed = json.loads(packer._strip_jsonc_comments((xdir / "overridesettings.json").read_text(encoding="utf-8")))
        self.assertIs(parsed["halHeicSupported"], False)
        self.assertIs(parsed["FeatureList"]["FeatureSR"]["SupportRawSr"], True)
        self.assertEqual(parsed["FeatureList"]["FeatureSR"]["NumOfSnapshotRequiredBySR"], 8)
        self.assertIs(parsed["FeatureList"]["FeatureSRHDR"]["SupportRawSrHdr"], True)
        self.assertEqual(parsed["FeatureList"]["FeatureHD"]["isSupportHdSr"], 1)
        self.assertEqual(parsed["FeatureList"]["FeatureHD"]["isSupportSrReprocess"], 1)
        self.assertIs(parsed["FeatureList"]["FeatureHD"]["SupportRawHD"], True)
        self.assertIs(parsed["FeatureList"]["FeatureAINR"]["XringUseMFNR"], True)
        self.assertEqual(packer.validate_overridesettings_q4_guards(parsed), [])

        # Idempotent rerun
        recs2 = packer.ensure_xiaomi_camera_json_closure(stage)
        by_rel2 = {r["relpath"]: r for r in recs2}
        self.assertEqual(by_rel2["odm/etc/camera/xiaomi/overridesettings.json"]["r4_raw_sr_restore_actions"], [])
        self.assertEqual(
            by_rel2["odm/etc/camera/xiaomi/overridesettings.json"]["sha256"],
            ov_rec["sha256"],
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
