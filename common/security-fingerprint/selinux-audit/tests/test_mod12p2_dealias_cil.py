#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit & adversarial negative-control tests for #12.2 6-pair typealiasactual de-aliasing."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True


def _resolve_workspace(start: Path) -> Path:
    for anc in (start, *start.parents):
        if (anc / "AGENTS.md").is_file() and (anc / "src/xiaomi-dijun-bsp").is_dir():
            return anc
    return start.parents[2]


TESTS_DIR = Path(__file__).resolve().parent
OUT_ROOT = TESTS_DIR.parent
WORKSPACE = _resolve_workspace(TESTS_DIR)
MOD12_OUT_DIR = Path(
    os.environ.get(
        "DIJUN_MOD12_OUT_DIR",
        str(WORKSPACE / "local-build/mainline-final-bsp-merge-20261206/out/selinux_mod12"),
    )
)
sys.path.insert(0, str(OUT_ROOT / "scripts"))

import mod12p2_dealias_compile_and_audit as m12  # noqa: E402


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


class TestMod12P2DealiasCil(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.work = WORKSPACE / ".build_tmp/mainline-final-bsp-merge/ut_dealias"
        if cls.work.exists():
            shutil.rmtree(cls.work)
        cls.work.mkdir(parents=True, exist_ok=True)
        cls.summary_path = MOD12_OUT_DIR / "mod12p2_dealias_audit_summary.json"
        if not cls.summary_path.is_file():
            raise RuntimeError(f"Run scripts/mod12p2_dealias_compile_and_audit.py first; missing {cls.summary_path}")
        cls.summary = json.loads(cls.summary_path.read_text(encoding="utf-8"))

        # Compile standalone libsepol-3.10 verifier for live negative self-tests
        ver_c = cls.work / "ut_libsepol_verify.c"
        cls.ver_bin = cls.work / "ut_libsepol_verify"
        ver_c.write_text(m12.LIBSEPOL_VERIFIER_C, encoding="utf-8")
        subprocess.run(
            ["gcc", "-O2", "-Wall", "-Wextra", f"-I{m12.SEPOL_INC}", str(ver_c), str(m12.LIBSEPOL_A), "-o", str(cls.ver_bin)],
            check=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.work.exists():
            shutil.rmtree(cls.work, ignore_errors=True)

    def test_01_sanitize_vendor_common_strips_all_aliases_probe_and_pollution(self) -> None:
        sample = "\n".join([
            "; comment mentioning dijun_selinux_probe and (typealias foo)",
            "(typealias vendor_modprobe)",
            "(typealiasactual vendor_modprobe modem_driver)",
            "(typealias dijun_wlan_init)",
            "(typealiasactual dijun_wlan_init dijun_bt_bridge)",
            "(typealias dijun_fod_bridge)",
            "(typealiasactual dijun_fod_bridge dijun_oled_guard)",
            "(typealias dijun_anco_mounter)",
            "(typealiasactual dijun_anco_mounter dijun_vfs_share_mounter)",
            "(typealias dijun_init_sh)",
            "(typealiasactual dijun_init_sh chipset_init)",
            "(typealias dijun_oobe_seeder)",
            "(typealiasactual dijun_oobe_seeder dijun_selinux_probe)",
            "(typeattributeset dijun_selinux_toggle_exempt (dijun_selinux_probe kernel_40))",
            "(typeattributeset mlstrustedsubject (dijun_bt_bridge dijun_selinux_probe))",
            "(allow dijun_selinux_probe unlabeled_40 (dir (read)))",
            "(allow dijun_bt_bridge dijun_nvdata_file (file (getattr open read)))",
            "(allow dijun_oled_guard dijun_sidecar_fp (unix_stream_socket (connectto getattr read write)))",
            "(allow dijun_sidecar_init unlabeled_40 (dir (mounton)))",
            "(allow dijun_bt_bridge dev_mt6639_stpbt (chr_file (open read write ioctl getattr)))",
        ])
        cleaned, stats = m12.sanitize_vendor_common_strict(sample)
        self.assertEqual(stats["typealias_lines_removed"], 12)
        self.assertEqual(stats["probe_noncomment_rewritten"], 2)
        self.assertEqual(stats["cross_polluted_host_rules_removed"], 3)
        self.assertIn("(typeattributeset dijun_selinux_toggle_exempt (kernel_40))", cleaned)
        self.assertIn("(typeattributeset mlstrustedsubject (dijun_bt_bridge))", cleaned)
        self.assertIn("(allow dijun_bt_bridge dev_mt6639_stpbt (chr_file (open read write ioctl getattr)))", cleaned)
        active = [l.strip() for l in cleaned.splitlines() if l.strip() and not l.strip().startswith(";")]
        self.assertFalse(any("dijun_selinux_probe" in l for l in active))
        self.assertFalse(any("(typealias" in l for l in active))

    def test_02_all_8_policies_present_deterministic_and_strict_na_zero_drift(self) -> None:
        na = self.summary["strict_neverallow"]
        self.assertEqual(na["baseline_norm"], 379)
        self.assertEqual(na["baseline_dev"], 653)
        self.assertEqual(na["option_a_norm"], 379)
        self.assertEqual(na["option_a_dev"], 653)
        self.assertEqual(na["option_b_norm"], 379)
        self.assertEqual(na["option_b_dev"], 653)
        self.assertEqual(na["option_a_norm_delta"], 0)
        self.assertEqual(na["option_b_norm_delta"], 0)
        # All 3 negative controls MUST trip strict neverallow
        self.assertGreater(na["neg_ctrl_unlabeled"], 379)
        self.assertGreater(na["neg_ctrl_shexec"], 379)
        self.assertGreater(na["neg_ctrl_dac_override"], 379)

        expected_files = (
            ("policy.31.mod12", False),
            ("policy.31.mod12.nodontaudit", True),
            ("developer_policy.mod12", False),
            ("developer_policy.mod12.nodontaudit", True),
        )
        for opt in ("option_a", "option_b"):
            for fn, is_noda in expected_files:
                p = MOD12_OUT_DIR / opt / fn
                self.assertTrue(p.is_file(), f"Missing compiled policy: {p}")
                det = self.summary["deterministic_builds"][opt][fn]
                self.assertTrue(det["r1_eq_r2"])
                self.assertEqual(p.stat().st_size, det["size_bytes"])
                self.assertEqual(sha256_file(p), det["sha256"])

                lv = self.summary["libsepol_verification"][opt][fn]
                self.assertEqual(lv["TOTAL_FAILS"], 0)
                self.assertEqual(lv["perm"], 0)
                self.assertEqual(lv["vers"], 31)
                self.assertEqual(lv["mls"], 1)
                if is_noda:
                    self.assertEqual(lv["auditdeny"], 0)
                    self.assertEqual(lv["xdontaudit"], 0)
                else:
                    self.assertGreater(lv["auditdeny"], 0)

    def test_03_libsepol_negative_falsification_proves_isolation_and_verifier_soundness(self) -> None:
        """Feed intentionally FALSE assertions to real libsepol-3.10 binary and verify every single one FAILS."""
        pol_a = MOD12_OUT_DIR / "option_a/policy.31.mod12"
        pol_b = MOD12_OUT_DIR / "option_b/policy.31.mod12"

        false_probes = [
            (pol_b, "AV dijun_init_sh sh_exec file execute ALLOW\n"),
            (pol_b, "AV dijun_init_sh unlabeled dir relabelfrom ALLOW\n"),
            (pol_b, "AV dijun_bt_bridge dijun_nvdata_file file read ALLOW\n"),
            (pol_b, "AV dijun_bt_bridge data_service_el1_file file write ALLOW\n"),
            (pol_b, "AV dijun_wlan_init dev_mt6639_stpbt chr_file write ALLOW\n"),
            (pol_b, "AV dijun_wlan_init vendor_bin_file file entrypoint ALLOW\n"),
            (pol_b, "AV dijun_oled_guard dijun_sidecar_fp unix_stream_socket connectto ALLOW\n"),
            (pol_b, "AV dijun_fod_bridge dijun_oled_guard_exec file entrypoint ALLOW\n"),
            (pol_b, "AV dijun_fod_bridge sysfs_backlight file write ALLOW\n"),
            (pol_b, "AV dijun_fod_bridge composer_host unix_dgram_socket sendto ALLOW\n"),
            (pol_b, "AV dijun_vfs_share_mounter unlabeled file read ALLOW\n"),
            (pol_b, "AV dijun_sidecar_init file_data_update_migrate file write ALLOW\n"),
            (pol_b, "AV dijun_sidecar_init unlabeled dir mounton ALLOW\n"),
            (pol_b, "AV dijun_oobe_seeder dijun_sidecar_data_file file write ALLOW\n"),
            (pol_b, "AV dijun_oobe_seeder dijun_sidecar_exec file entrypoint ALLOW\n"),
            (pol_b, "AV modem_driver sys_file file write ALLOW\n"),
            (pol_b, "TRANS_CHECK init dijun_fod_bridge_exec process dijun_oled_guard\n"),
            (pol_b, "CTX_STRICT u:r:dijun_selinux_probe:s0\n"),
            (pol_b, "CTX_STRICT u:r:dijun_anco_mounter:s0\n"),
            (pol_b, "CTX_STRICT u:r:vendor_modprobe:s0\n"),
            (pol_a, "AV init vendor_file system module_load ALLOW\n"),
            (pol_a, "AV vendor_modprobe dev_file file create ALLOW\n"),
            (pol_b, "AV dijun_ctrl_agent updater_block_file blk_file write ALLOW\n"),
            (pol_b, "AV normal_hap dijun_sidecar_ril unix_stream_socket connectto ALLOW\n"),
        ]
        for pol, probe in false_probes:
            r = subprocess.run([str(self.ver_bin), str(pol)], input=probe, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0, f"Verifier unexpectedly PASSED false probe {probe!r} on {pol.name}!")

    def test_04_cil_files_zero_active_typealias_and_zero_selinux_probe(self) -> None:
        for cil in sorted((OUT_ROOT / "cil").glob("*.cil")):
            active = [l.strip() for l in cil.read_text(encoding="utf-8").splitlines() if l.strip() and not l.strip().startswith(";")]
            self.assertFalse(any("(typealias" in l for l in active), f"Unexpected typealias in {cil.name}")
            self.assertFalse(any("dijun_selinux_probe" in l for l in active), f"Unexpected dijun_selinux_probe in {cil.name}")
            self.assertFalse(any("(typepermissive" in l for l in active), f"Unexpected typepermissive in {cil.name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
