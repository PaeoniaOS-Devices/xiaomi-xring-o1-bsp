#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""R2-hardened regression tests for CS40L26 205-file RTP contract (195 non-empty + 10 empty id=11..20)."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

MOD_ROOT = Path(__file__).resolve().parents[1]
EXTRACT_PY = MOD_ROOT / "scripts" / "extract_odm_rtp_library.py"
CONTRACT_JSON = MOD_ROOT / "configs" / "rtp_205_contract.json"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _load_extractor():
    spec = importlib.util.spec_from_file_location("extract_odm_rtp_library", str(EXTRACT_PY))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ext = _load_extractor()


def _make_synthetic_205_manifest(contract: dict) -> dict:
    ph_ids = {e["effect_id"]: e["filename"] for e in contract["placeholder_entries"]}
    entries = []
    total_bytes = 0
    for eid in range(205):
        if eid in ph_ids:
            entries.append({
                "effect_id": eid,
                "filename": ph_ids[eid],
                "byte_size": 0,
                "sample_rate_hz": 24000,
                "duration_ms": 0.0,
                "peak_abs": 0,
                "rms": 0.0,
                "dominant_freq_hz": 0.0,
                "is_placeholder": True,
                "sha256": EMPTY_SHA256,
            })
        else:
            bsize = 240
            total_bytes += bsize
            entries.append({
                "effect_id": eid,
                "filename": f"{eid}_synth_P_RTP.bin",
                "byte_size": bsize,
                "sample_rate_hz": 24000,
                "duration_ms": 10.0,
                "peak_abs": 64,
                "rms": 32.0,
                "dominant_freq_hz": 125.0,
                "is_placeholder": False,
                "sha256": "a" * 64,
            })
    return {
        "schema_version": "dijun-cs40l26-odm-rtp-manifest/v1",
        "rtp_total_count": 205,
        "rtp_non_empty_count": 195,
        "rtp_placeholder_zero_byte_count": 10,
        "rtp_total_bytes": total_bytes,
        "cirrus_f_track_base_count": 9,
        "cirrus_f_track_base_verified": True,
        "cirrus_f_track_base": [
            {"filename": b["filename"], "byte_size": b["byte_size"], "sha256": b["sha256"]}
            for b in contract["cirrus_f_track_base"]
        ],
        "entries": entries,
    }


class TestWaveH1BRtp205Contract(unittest.TestCase):
    def setUp(self) -> None:
        self.contract = json.loads(CONTRACT_JSON.read_text(encoding="utf-8"))

    def test_01_contract_and_script_hygiene(self) -> None:
        self.assertEqual(self.contract["rtp_total_count"], 205)
        self.assertEqual(self.contract["rtp_non_empty_count"], 195)
        self.assertEqual(self.contract["rtp_placeholder_zero_byte_count"], 10)
        self.assertEqual(
            [e["effect_id"] for e in self.contract["placeholder_entries"]],
            list(range(11, 21)),
        )
        self.assertEqual(self.contract["cirrus_f_track_base_count"], 9)
        self.assertEqual(len(self.contract["cirrus_f_track_base"]), 9)

        ext_txt = EXTRACT_PY.read_text(encoding="utf-8")
        self.assertNotIn("11..15_ringTone4_RTP.bin", ext_txt)
        self.assertIn("11..20_ringTone4_RTP.bin", ext_txt)
        banned_prefixes = ("/" + "home" + "/", "/" + "Users" + "/")
        # P1-2: Enforce zero host-home leak across CONTRACT_JSON, EXTRACT_PY, and this test file
        for p in (CONTRACT_JSON, EXTRACT_PY, Path(__file__)):
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", txt, f"U+00B7 in {p}")
            self.assertNotIn("\u30fb", txt, f"U+30FB in {p}")
            for bp in banned_prefixes:
                self.assertNotIn(bp, txt, f"Host path {bp} found in {p}")

    def test_02_zero_byte_and_div_by_zero_and_filename_traversal_guards(self) -> None:
        st0 = ext.analyze_pcm_s8(b"", 24000)
        self.assertTrue(st0["is_placeholder"])
        self.assertEqual(st0["byte_size"], 0)
        self.assertEqual(st0["duration_ms"], 0.0)
        self.assertEqual(st0["dominant_freq_hz"], 0.0)
        with self.assertRaises(ValueError):
            ext.analyze_pcm_s8(b"\x01\xff", 0)
        with self.assertRaises(ValueError):
            ext.analyze_pcm_s8(b"", -24000)
        with self.assertRaises(ValueError):
            ext.analyze_pcm_s8(b"\x01", True)  # bool rejected

        # P0-4 hostile probes ADV H1B-1 / H1B-2: path traversal filenames MUST return None
        for bad_name in (
            "0_../../etc/evil_RTP.bin",
            "0_a/b_RTP.bin",
            "0_a\\b_RTP.bin",
            ".hidden_RTP.bin",
            "0_foo..bar_RTP.bin",
            "../0_click_RTP.bin",
        ):
            self.assertIsNone(ext.parse_rtp_filename(bad_name), f"Failed to reject {bad_name!r}")
        self.assertEqual(ext.parse_rtp_filename("404_RTP.bin")["effect_id"], 404)
        self.assertEqual(ext.parse_rtp_filename("0_click_P_RTP.bin")["name"], "click")

    def test_03_git_repo_write_guard_and_missing_odm_env(self) -> None:
        # Without DIJUN_ODM_IMG and --odm-img, extraction fails rc=2 cleanly
        env_clean = {k: v for k, v in os.environ.items() if k != "DIJUN_ODM_IMG"}
        with tempfile.TemporaryDirectory(prefix="rtp_noimg_") as td:
            r_noimg = subprocess.run(
                [sys.executable, str(EXTRACT_PY), "--out-dir", td],
                env=env_clean, capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_noimg.returncode, 2, r_noimg.stderr)

        with tempfile.TemporaryDirectory(prefix="rtp_gitguard_", dir=str(MOD_ROOT)) as td:
            fake_odm = Path(td) / "fake_odm.img"
            fake_odm.write_bytes(b"")
            r = subprocess.run(
                [sys.executable, str(EXTRACT_PY), "--odm-img", str(fake_odm), "--out-dir", td],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r.returncode, 3, r.stdout + r.stderr)

    def test_04_verify_manifest_positive_and_all_6_hostile_probes(self) -> None:
        good = _make_synthetic_205_manifest(self.contract)
        self.assertEqual(
            ext.verify_manifest_obj(
                good,
                expected_placeholder_ids=list(range(11, 21)),
                contract=self.contract,
            ),
            [],
        )

        # Legacy stale 241 count rejected
        bad_241 = json.loads(json.dumps(good))
        bad_241["rtp_total_count"] = 241
        self.assertTrue(any("241" in e for e in ext.verify_manifest_obj(bad_241)))

        # Zero-byte placeholder wrongly marked non-placeholder rejected
        bad_ph = json.loads(json.dumps(good))
        bad_ph["entries"][11]["is_placeholder"] = False
        self.assertTrue(any("is_placeholder=false" in e for e in ext.verify_manifest_obj(bad_ph)))

        # ADV H1B-4: Non-hex sha256 rejected
        bad_hex = json.loads(json.dumps(good))
        bad_hex["entries"][0]["sha256"] = "Z" * 64
        self.assertTrue(any("sha256" in e for e in ext.verify_manifest_obj(bad_hex)))

        # ADV H1B-5: 0-byte placeholder sha256 must equal EMPTY_SHA256
        bad_empty_sha = json.loads(json.dumps(good))
        bad_empty_sha["entries"][11]["sha256"] = "0" * 64
        self.assertTrue(any("EMPTY_SHA256" in e for e in ext.verify_manifest_obj(bad_empty_sha)))

        # ADV H1B-6: Traversal filename in manifest rejected
        bad_fname = json.loads(json.dumps(good))
        bad_fname["entries"][0]["filename"] = "../../etc/passwd"
        self.assertTrue(any("filename" in e for e in ext.verify_manifest_obj(bad_fname)))

        # ADV H1B-7: Duplicate/negative/corrupted Cirrus base + string "false" verified flag rejected
        bad_base = json.loads(json.dumps(good))
        bad_base["cirrus_f_track_base_verified"] = "false"
        bad_base["cirrus_f_track_base"] = [
            {"filename": "cs40l26.wmfw", "byte_size": -1, "sha256": "CORRUPTED"}
        ] * 8 + [{"filename": "cs40l26.bin", "byte_size": 0, "sha256": "BAD"}]
        b_errs = ext.verify_manifest_obj(bad_base, contract=self.contract)
        self.assertTrue(any("strict boolean True" in e for e in b_errs), b_errs)
        self.assertTrue(any("duplicate cirrus_f_track_base" in e for e in b_errs), b_errs)
        self.assertTrue(any("invalid byte_size" in e for e in b_errs), b_errs)
        self.assertTrue(any("invalid sha256" in e for e in b_errs), b_errs)
        self.assertTrue(any("do not match contract" in e for e in b_errs), b_errs)

        # ADV H1B-8: Boolean duration_ms=False on 0-byte placeholder rejected
        bad_bool_dur = json.loads(json.dumps(good))
        bad_bool_dur["entries"][11]["duration_ms"] = False
        self.assertTrue(any("duration_ms" in e for e in ext.verify_manifest_obj(bad_bool_dur)))

        # Duplicate effect_id rejected
        bad_dup = json.loads(json.dumps(good))
        bad_dup["entries"][1]["effect_id"] = 0
        self.assertTrue(any("duplicate effect_id" in e for e in ext.verify_manifest_obj(bad_dup)))

        # Missing Cirrus F-track base firmware rejected
        bad_miss_base = json.loads(json.dumps(good))
        bad_miss_base["cirrus_f_track_base"].pop()
        self.assertTrue(any("cirrus_f_track_base" in e for e in ext.verify_manifest_obj(bad_miss_base)))

        # Contract base hash mismatch rejected
        bad_base_sha = json.loads(json.dumps(good))
        bad_base_sha["cirrus_f_track_base"][0]["sha256"] = "f" * 64
        self.assertTrue(any("do not match contract" in e for e in ext.verify_manifest_obj(bad_base_sha, contract=self.contract)))

        # CLI --verify-manifest --contract round-trip
        with tempfile.TemporaryDirectory(prefix="rtp_ver_") as td:
            mp = Path(td) / "rtp_manifest.json"
            mp.write_text(json.dumps(good), encoding="utf-8")
            rok = subprocess.run(
                [sys.executable, str(EXTRACT_PY), "--verify-manifest", str(mp), "--contract", str(CONTRACT_JSON)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(rok.returncode, 0, rok.stdout + rok.stderr)
            self.assertIn("ODM_RTP_MANIFEST_OK", rok.stdout)

            mp.write_text(json.dumps(bad_241), encoding="utf-8")
            rbad = subprocess.run(
                [sys.executable, str(EXTRACT_PY), "--verify-manifest", str(mp), "--contract", str(CONTRACT_JSON)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(rbad.returncode, 1, rbad.stdout + rbad.stderr)

    def test_05_optional_external_manifest_matches_contract(self) -> None:
        ext_mp = os.environ.get("DIJUN_RTP_MANIFEST_JSON", "")
        if not ext_mp:
            self.skipTest("Set DIJUN_RTP_MANIFEST_JSON to run real extracted manifest parity check")
        doc = json.loads(Path(ext_mp).read_text(encoding="utf-8"))
        errs = ext.verify_manifest_obj(
            doc,
            expect_total=self.contract["rtp_total_count"],
            expect_non_empty=self.contract["rtp_non_empty_count"],
            expect_placeholders=self.contract["rtp_placeholder_zero_byte_count"],
            expect_cirrus_base=self.contract["cirrus_f_track_base_count"],
            expect_total_bytes=self.contract["rtp_total_bytes"],
            expected_placeholder_ids=[e["effect_id"] for e in self.contract["placeholder_entries"]],
            contract=self.contract,
        )
        self.assertEqual(errs, [], errs)
        self.assertEqual(doc["odm_firmware_total_files"], self.contract["odm_firmware_total_files"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
