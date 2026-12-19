#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Self-contained offline regression tests for CAM-S1 MIVI DT_NEEDED closure gate
and super.img headroom gate (synthesizes real minimal ELF shared libraries via
host compiler so the suite runs anywhere without requiring closed-source blobs,
AND optionally validates the extracted NVMe staging tree when present).
"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = BSP_ROOT / "bsp/camera-daemon/scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import extract_and_pack_camera_mivi_erofs as packer  # noqa: E402
import verify_camera_mivi_closure_gate as gate  # noqa: E402


def _scratch_root() -> Path:
    env = os.environ.get("DIJUN_CAM_S1_TEST_SCRATCH")
    base = Path(env) if env else (Path.home() / ".cache/paeonia-tmp/r8_r10_cam_s1/py_ut_scratch")
    base.mkdir(parents=True, exist_ok=True)
    return base


class TestCamS1MiviClosureGate(unittest.TestCase):
    def setUp(self) -> None:
        self.work = _scratch_root() / self._testMethodName
        packer.safe_clean_dir(self.work)
        self.work.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        packer.safe_clean_dir(self.work)

    def _compile_dso(self, out_so: Path, soname: str, code: str, link_libs: list[Path] | None = None) -> None:
        src = self.work / f"{soname}.c"
        src.write_text(code, encoding="utf-8")
        out_so.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            "clang", "-shared", "-fPIC", "-O2",
            f"-Wl,-soname,{soname}",
            str(src),
            "-o", str(out_so),
        ]
        if link_libs:
            for lp in link_libs:
                cmd.extend(["-L", str(lp.parent), f"-l:{lp.name}", "-Wl,--no-as-needed"])
        r = subprocess.run(cmd, capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, f"clang failed: {r.stderr}")

    def test_01_recursive_dt_needed_positive_and_drop_one_negative(self) -> None:
        cam_root = self.work / "cam_stage"
        sc_root = self.work / "sidecar_stage"
        (sc_root / "system/lib64").mkdir(parents=True, exist_ok=True)

        # Synthetic 3-level chain: plugin -> libmid.so -> libleaf.so (plus libc.so.6 provided by sidecar)
        leaf = cam_root / "odm/lib64/libleaf_test.so"
        mid = cam_root / "odm/lib64/libmid_test.so"
        plug = cam_root / "odm/lib64/camera/plugins/com.xiaomi.plugin.test.so"

        self._compile_dso(leaf, "libleaf_test.so", "int leaf_fn(void) { return 42; }\n")
        self._compile_dso(mid, "libmid_test.so", "extern int leaf_fn(void); int mid_fn(void) { return leaf_fn() + 1; }\n", [leaf])
        self._compile_dso(plug, "com.xiaomi.plugin.test.so", "extern int mid_fn(void); int plug_fn(void) { return mid_fn() + 1; }\n", [mid])

        # Provide host libc soname(s) seen in DT_NEEDED in synthetic sidecar root
        host_deps = set()
        for p in (leaf, mid, plug):
            for d in packer.readelf_dt_needed(p):
                if d not in ("libleaf_test.so", "libmid_test.so"):
                    host_deps.add(d)
        for d in host_deps:
            (sc_root / "system/lib64" / d).write_bytes(b"stub")

        # Positive: complete chain passes with 0 missing
        pos = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
        )
        self.assertTrue(pos["gate_pass"], f"Expected PASS, got {pos}")
        self.assertEqual(pos["missing_dt_needed_count"], 0)
        self.assertEqual(pos["elf_count"], 3)

        # Negative: drop leaf library -> gate MUST fail and identify libleaf_test.so
        leaf.unlink()
        neg = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
        )
        self.assertFalse(neg["gate_pass"])
        self.assertEqual(neg["missing_dt_needed_count"], 1)
        self.assertIn("libleaf_test.so", neg["missing_dt_needed"])
        self.assertIn("odm/lib64/libmid_test.so", neg["missing_dt_needed"]["libleaf_test.so"])

    def test_02_sidecar_camera_subdirs_excluded_from_runtime_fallback(self) -> None:
        """Prove that camera libs left in sidecar/odm/lib64/camera do NOT mask missing libs in cam_root."""
        cam_root = self.work / "cam_stage"
        sc_root = self.work / "sidecar_stage"
        leaf = sc_root / "odm/lib64/camera/suite/librcam.suite.fake.so"
        plug = cam_root / "odm/lib64/camera/plugins/com.xiaomi.plugin.uses_suite.so"
        self._compile_dso(leaf, "librcam.suite.fake.so", "int suite_fn(void) { return 7; }\n")
        self._compile_dso(plug, "com.xiaomi.plugin.uses_suite.so", "extern int suite_fn(void); int p(void) { return suite_fn(); }\n", [leaf])

        for d in packer.readelf_dt_needed(plug):
            if d != "librcam.suite.fake.so":
                p = sc_root / "system/lib64" / d
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"stub")

        # Because odm/lib64/camera is scheduled for R10-P2-2 pruning from sidecar,
        # gate MUST flag librcam.suite.fake.so as missing when absent from cam_root!
        res = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
        )
        self.assertFalse(res["gate_pass"])
        self.assertIn("librcam.suite.fake.so", res["missing_dt_needed"])

    def test_03_super_headroom_gate_positive_and_negative(self) -> None:
        # Baseline +600 MiB compressed delta stays safely above 2.0 GiB headroom (~2.63 GiB)
        ok_b = packer.compute_super_headroom(
            baseline_cam_erofs_bytes=197_828_608,
            new_cam_erofs_bytes=197_828_608 + 600 * 1048576,
        )
        self.assertEqual(ok_b["super_headroom_gate"], "PASS")
        self.assertGreaterEqual(ok_b["net_headroom_after_64m_gib"], 2.0)

        # Over-budget (+1.5 GiB delta -> ~1.72 GiB < 2.0 GiB) MUST be rejected
        bad_b = gate.run_super_overbudget_negative_test(197_828_608)
        self.assertTrue(bad_b["negative_intercept_pass"])
        self.assertEqual(bad_b["super_headroom_gate"], "FAIL")

    def test_04_nvme_and_git_repo_isolation_guards(self) -> None:
        with self.assertRaises(ValueError):
            packer.guard_nvme_path(Path("/tmp/bad_cam_pack"), "tmp")
        with self.assertRaises(ValueError):
            packer.guard_nvme_path(Path("/dev/shm/bad_cam_pack"), "shm")
        with self.assertRaises(ValueError):
            packer.guard_not_in_git_repo(BSP_ROOT / "bsp/camera-daemon/out.erofs", "git")

    def test_05_canonical_lists_integrity(self) -> None:
        self.assertEqual(len(packer.CANONICAL_27_DT_NEEDED), 27)
        self.assertEqual(len(set(packer.CANONICAL_27_DT_NEEDED)), 27)
        self.assertEqual(len(packer.CANONICAL_15_SUITE), 15)
        self.assertEqual(len(set(packer.CANONICAL_15_SUITE)), 15)
        self.assertEqual(len(packer.SLIM_EXCLUDED_PLUGINS), 6)
        # Verify slim excluded paths match real supplement layout when present
        supp = Path(
            "${PAEONIA_WORKSPACE:-${UNIOHOS_WORKSPACE:-.}}/outputs/"
            "closed-source-inventory-20261208/userspace-closed-source/07-os4-supplement-camera-full-stack"
        )
        if supp.is_dir():
            for rel in packer.SLIM_EXCLUDED_PLUGINS:
                self.assertTrue((supp / rel).is_file(), f"SLIM_EXCLUDED_PLUGINS path missing on disk: {rel}")

    def test_06_bionic_ld_config_namespace_visibility_positive_and_negative(self) -> None:
        cam_root = self.work / "cam_ns"
        sc_root = self.work / "sc_ns"
        (sc_root / "system/lib64").mkdir(parents=True, exist_ok=True)
        unlinked_sys = sc_root / "system/lib64/libunlinked_sys_only.so"
        self._compile_dso(unlinked_sys, "libunlinked_sys_only.so", "int sfn(void) { return 9; }\n")
        plug = cam_root / "odm/lib64/camera/plugins/common/com.xiaomi.plugin.ns_test.so"
        self._compile_dso(
            plug,
            "com.xiaomi.plugin.ns_test.so",
            "extern int sfn(void); int pf(void) { return sfn(); }\n",
            [unlinked_sys],
        )
        # Provide host libc under system/lib64
        for d in packer.readelf_dt_needed(plug):
            if d != "libunlinked_sys_only.so":
                (sc_root / "system/lib64" / d).write_bytes(b"stub")

        ld_cfg = gate.parse_sidecar_ld_config_from_source(BSP_ROOT / "bsp/sidecar-init/dijun_sidecar_init.c")
        self.assertIn("/odm/lib64/camera/plugins/common", ld_cfg["vendor_search"])
        self.assertIn("/odm/lib64/camera/zsl", ld_cfg["vendor_search"])

        # Negative: libunlinked_sys_only.so lives in /system/lib64 but is NOT in link.system.shared_libs
        # -> Bionic isolated namespace MUST flag it as blocked!
        res_neg = gate.verify_bionic_ld_config_visibility(cam_root, sc_root, ld_cfg)
        self.assertFalse(res_neg["pass"])
        self.assertIn("libunlinked_sys_only.so", res_neg["bionic_ns_blocked"])

        # Positive: once moved into vendor-searchable /odm/lib64, visibility passes
        odm_copy = cam_root / "odm/lib64/libunlinked_sys_only.so"
        odm_copy.parent.mkdir(parents=True, exist_ok=True)
        odm_copy.write_bytes(unlinked_sys.read_bytes())
        ld_cfg_with_host = dict(ld_cfg)
        host_deps = [d for d in packer.readelf_dt_needed(plug) if d != "libunlinked_sys_only.so"]
        ld_cfg_with_host["vendor_link_sys"] = list(set(ld_cfg["vendor_link_sys"]) | set(host_deps))
        res_pos = gate.verify_bionic_ld_config_visibility(cam_root, sc_root, ld_cfg_with_host)
        self.assertTrue(res_pos["pass"], f"Expected PASS, got {res_pos}")

    def test_07_rcam_aiawb_guard_and_erofs_symlink_chase(self) -> None:
        # P2-4: RCamControlSettings.txt MUST explicitly contain active enabaleAIAwb=0
        packer.validate_rcam_control_settings_text("# comment\nenabaleAIAwb=0\n", "ok.txt")
        packer.validate_rcam_control_settings_text("enabaleAIAwb = 0 # S5-CAMERA-R10\n", "ok2.txt")
        for bad_txt in (
            "# enabaleAIAwb=0\n",
            "enabaleAIAwb=1\n",
            "enabaleAIAwb=0\nenabaleAIAwb=1\n",
            "otherKey=0\n",
            "enabaleAIAwb=01\n",
        ):
            with self.assertRaises(RuntimeError):
                packer.validate_rcam_control_settings_text(bad_txt, "bad.txt")

        # P2-4: erofs_index_lib64 symlink (ftyp==7) resolution & error guards
        dummy_img = self.work / "odm.img"
        ftyp_map = {
            "/lib64/libreal.so.1.0": 1,
            "/lib64/libreal.so.1": 7,
            "/lib64/libreal.so": 7,
            "/lib64/libabs_ok.so": 7,
            "/lib64/libdangling.so": 7,
            "/lib64/libcyc_a.so": 7,
            "/lib64/libcyc_b.so": 7,
            "/lib64/libcross.so": 7,
            "/lib64/sub/libescape.so": 7,
            "/etc/passwd": 1,
        }
        links = {
            "/lib64/libreal.so": "libreal.so.1",
            "/lib64/libreal.so.1": "./libreal.so.1.0",
            "/lib64/libabs_ok.so": "/odm/lib64/libreal.so.1.0",
            "/lib64/libdangling.so": "libmissing.so",
            "/lib64/libcyc_a.so": "libcyc_b.so",
            "/lib64/libcyc_b.so": "libcyc_a.so",
            "/lib64/libcross.so": "/system/lib64/libfoo.so",
            "/lib64/sub/libescape.so": "../../etc/passwd",
        }
        self.assertEqual(
            packer.resolve_erofs_entry_for_extract(
                dummy_img, "odm", "/lib64/libreal.so.1.0", 1, ftyp_map, read_link_fn=links.__getitem__
            ),
            "/lib64/libreal.so.1.0",
        )
        self.assertEqual(
            packer.resolve_erofs_entry_for_extract(
                dummy_img, "odm", "/lib64/libreal.so", 7, ftyp_map, read_link_fn=links.__getitem__
            ),
            "/lib64/libreal.so.1.0",
        )
        self.assertEqual(
            packer.resolve_erofs_entry_for_extract(
                dummy_img, "odm", "/lib64/libabs_ok.so", 7, ftyp_map, read_link_fn=links.__getitem__
            ),
            "/lib64/libreal.so.1.0",
        )
        for bad_ep in ("/lib64/libdangling.so", "/lib64/libcyc_a.so", "/lib64/libcross.so", "/lib64/sub/libescape.so"):
            with self.assertRaises(RuntimeError):
                packer.resolve_erofs_entry_for_extract(
                    dummy_img, "odm", bad_ep, 7, ftyp_map, read_link_fn=links.__getitem__
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
