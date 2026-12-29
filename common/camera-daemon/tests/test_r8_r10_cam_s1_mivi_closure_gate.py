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
            require_vendor_dlopen_mandatory=False,
        )
        self.assertTrue(pos["gate_pass"], f"Expected PASS, got {pos}")
        self.assertEqual(pos["missing_dt_needed_count"], 0)
        self.assertEqual(pos["elf_count"], 3)

        # Negative: drop leaf library -> gate MUST fail and identify libleaf_test.so
        leaf.unlink()
        neg = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False,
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
            require_vendor_dlopen_mandatory=False,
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
        main_ws = Path(os.environ.get("DIJUN_MAIN_WS", str(Path.home() / "uniohos-workspace")))
        supp = (
            main_ws
            / "outputs/closed-source-inventory-20261208/userspace-closed-source/07-os4-supplement-camera-full-stack"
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
        # P2-4 + b000039 Track A2-Full: RCamControlSettings.txt MUST explicitly contain active
        # enabaleAIAwb=0 and MUST NOT contain active AISFNRWorkingModeSelection=2 (default strict mode).
        packer.validate_rcam_control_settings_text("# comment\nenabaleAIAwb=0\n", "ok.txt")
        packer.validate_rcam_control_settings_text(
            "enabaleAIAwb = 0 # S5-CAMERA-R10\n# AISFNRWorkingModeSelection=2\n", "ok2.txt"
        )
        packer.validate_rcam_control_settings_text(
            "enabaleAIAwb=0\nAISFNRWorkingModeSelection=0\n", "ok3.txt"
        )
        # Pre-strip check mode (forbid_aisfnr_bypass=False) allows incoming bypass file before stripping
        packer.validate_rcam_control_settings_text(
            "enabaleAIAwb=0\nAISFNRWorkingModeSelection=2\n", "prestrip_ok.txt", forbid_aisfnr_bypass=False
        )
        for bad_txt in (
            "# enabaleAIAwb=0\n",
            "enabaleAIAwb=1\n",
            "enabaleAIAwb=0\nenabaleAIAwb=1\n",
            "otherKey=0\n",
            "enabaleAIAwb=01\n",
            "enabaleAIAwb=0\nAISFNRWorkingModeSelection=2\n",
            "enabaleAIAwb=0\nAISFNRWorkingModeSelection = 2 # leftover\n",
            "enabaleAIAwb=0\nAISFNRWorkingModeSelection=0\nAISFNRWorkingModeSelection=2\n",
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

    def test_08_bionic_symbol_abi_mismatch_intercepted(self) -> None:
        """
        Regression test for b000027 root cause: SDK 37 /system/lib64 caller must resolve
        against SDK 37 /system/lib64 dependency and NOT be redirected to an older SDK 35
        /vendor/lib64 copy missing newer symbols.
        """
        cam_root = self.work / "cam_sym"
        sc_root = self.work / "sc_sym"
        vnd_dep = sc_root / "vendor/lib64/libabi_dep_test.so"
        sys_dep = cam_root / "system/lib64/libabi_dep_test.so"
        sys_caller = cam_root / "system/lib64/libabi_caller_test.so"

        # Compile pure freestanding DSOs (-nostdlib) so EVERY DT_NEEDED is a real ELF
        def _compile_freestanding(out_so: Path, soname: str, code: str, link_libs: list[Path] | None = None) -> None:
            src = self.work / f"fs_{out_so.parent.parent.name}_{soname}.c"
            src.write_text(code, encoding="utf-8")
            out_so.parent.mkdir(parents=True, exist_ok=True)
            cmd = [
                "clang", "-shared", "-fPIC", "-O2", "-nostdlib",
                f"-Wl,-soname,{soname}", str(src), "-o", str(out_so),
            ]
            if link_libs:
                for lp in link_libs:
                    cmd.extend(["-L", str(lp.parent), f"-l:{lp.name}", "-Wl,--no-as-needed"])
            r = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"clang freestanding failed: {r.stderr}")

        _compile_freestanding(vnd_dep, "libabi_dep_test.so", "int old_sym(void) { return 1; }\n")
        _compile_freestanding(
            sys_dep,
            "libabi_dep_test.so",
            "int old_sym(void) { return 1; }\nint sdk37_new_sym(void) { return 37; }\n",
        )
        _compile_freestanding(
            sys_caller,
            "libabi_caller_test.so",
            "extern int sdk37_new_sym(void); int caller_fn(void) { return sdk37_new_sym() + 1; }\n",
            [sys_dep],
        )

        # Case 1 (b000027 bug): sys_link_vendor contaminates libabi_dep_test.so -> MUST FAIL with sdk37_new_sym
        ld_bad = {
            "vendor_search": ["/vendor/lib64", "/odm/lib64"],
            "vendor_link_sys": ["libc.so"],
            "sys_search": ["/system/lib64", "/system_ext/lib64"],
            "sys_link_vendor": ["libc.so", "libabi_dep_test.so"],
        }
        bad_res = gate.verify_bionic_symbol_closure(cam_root, sc_root, ld_bad)
        self.assertFalse(bad_res["pass"], f"Expected contaminated namespace to fail: {bad_res}")
        self.assertGreaterEqual(bad_res["unresolved_strong_symbols_count"], 1)
        self.assertIn("sdk37_new_sym", bad_res["unresolved_strong_symbols"].get("system:libabi_caller_test.so", []))

        # Case 2 (b000028 fix): clean sys_link_vendor -> resolves to SDK 37 /system/lib64/libabi_dep_test.so -> PASS
        ld_good = {
            "vendor_search": ["/vendor/lib64", "/odm/lib64"],
            "vendor_link_sys": ["libc.so"],
            "sys_search": ["/system/lib64", "/system_ext/lib64"],
            "sys_link_vendor": ["libc.so", "libm.so", "libdl.so"],
        }
        good_res = gate.verify_bionic_symbol_closure(cam_root, sc_root, ld_good)
        self.assertTrue(good_res["pass"], f"Expected clean namespace to pass: {good_res}")
        self.assertEqual(good_res["unresolved_strong_symbols_count"], 0)

        # Case 3: missing SDK 37 /system/lib64/libabi_dep_test.so under clean ld.config -> MUST FAIL
        sys_dep.unlink()
        miss_res = gate.verify_bionic_symbol_closure(cam_root, sc_root, ld_good)
        self.assertFalse(miss_res["pass"], f"Expected missing system lib to fail: {miss_res}")
        self.assertGreaterEqual(miss_res["missing_linked_libs_count"], 1)

    def test_09_runtime_dlopen_rodata_and_config_closure_positive_and_negative(self) -> None:
        """
        Regression test for b000028-r2 boot_dmesg[136.037s] root cause:
        ELF calling dlopen("libdyn_dsac_sim.so") + camera JSON config referencing
        /vendor/lib64/libcfg_hook_sim.so + transitive DT_NEEDED of dlopen target
        MUST all be enforced by dual DT_NEEDED + dlopen closure gate.
        """
        cam_root = self.work / "cam_dlopen"
        sc_root = self.work / "sc_dlopen"
        (sc_root / "system/lib64").mkdir(parents=True, exist_ok=True)

        dyn_leaf = cam_root / "vendor/lib64/libdyn_leaf_sim.so"
        dyn_mid = cam_root / "vendor/lib64/libdyn_dsac_sim.so"
        cfg_hook = cam_root / "vendor/lib64/libcfg_hook_sim.so"
        hal_core = cam_root / "vendor/lib64/libhal_core_sim.so"

        self._compile_dso(dyn_leaf, "libdyn_leaf_sim.so", "int leaf_dsac(void) { return 99; }\n")
        self._compile_dso(
            dyn_mid,
            "libdyn_dsac_sim.so",
            "extern int leaf_dsac(void); int dsac_ops(void) { return leaf_dsac(); }\n",
            [dyn_leaf],
        )
        self._compile_dso(cfg_hook, "libcfg_hook_sim.so", "int hook_fn(void) { return 1; }\n")
        # Caller references libdyn_dsac_sim.so ONLY via dlopen() string literal (zero DT_NEEDED!)
        src_core = self.work / "libhal_core_sim.c"
        src_core.write_text(
            '#include <dlfcn.h>\n'
            'void *open_dsac(void) { return dlopen("libdyn_dsac_sim.so", RTLD_NOW); }\n',
            encoding="utf-8",
        )
        hal_core.parent.mkdir(parents=True, exist_ok=True)
        r = subprocess.run(
            ["clang", "-shared", "-fPIC", "-O2", "-Wl,-soname,libhal_core_sim.so", str(src_core), "-ldl", "-o", str(hal_core)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, f"clang dlopen caller failed: {r.stderr}")

        cfg_json = cam_root / "odm/etc/camera/immunesystem_hook_case.json"
        cfg_json.parent.mkdir(parents=True, exist_ok=True)
        cfg_json.write_text('{"target_lib_name": "/vendor/lib64/libcfg_hook_sim.so"}\n', encoding="utf-8")

        # Provide host libc/libdl stubs in sidecar
        host_deps = set()
        for p in (dyn_leaf, dyn_mid, cfg_hook, hal_core):
            for d in packer.readelf_dt_needed(p):
                if d not in ("libdyn_leaf_sim.so", "libdyn_dsac_sim.so", "libcfg_hook_sim.so"):
                    host_deps.add(d)
        for d in host_deps:
            (sc_root / "system/lib64" / d).write_bytes(b"stub")

        # Synthetic OS4 donor index knowing all three runtime targets
        fake_os4 = {
            "libdyn_dsac_sim.so": [("vendor", "/lib64/libdyn_dsac_sim.so", 1)],
            "libdyn_leaf_sim.so": [("vendor", "/lib64/libdyn_leaf_sim.so", 1)],
            "libcfg_hook_sim.so": [("vendor", "/lib64/libcfg_hook_sim.so", 1)],
        }

        # Positive: all DT_NEEDED + dlopen + config targets present -> PASS
        pos = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, os4_known_libs=fake_os4,
        )
        self.assertTrue(pos["gate_pass"], f"Expected dual closure PASS, got {pos}")
        self.assertEqual(pos["missing_dt_needed_count"], 0)
        self.assertEqual(pos["missing_dlopen_count"], 0)

        # Negative 1: drop dlopen target libdyn_dsac_sim.so -> DT_NEEDED alone sees 0,
        #             but dual closure gate MUST fail and report libdyn_dsac_sim.so!
        saved_mid = dyn_mid.read_bytes()
        dyn_mid.unlink()
        neg1 = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, os4_known_libs=fake_os4,
        )
        self.assertFalse(neg1["gate_pass"])
        self.assertEqual(neg1["missing_dt_needed_count"], 0)
        self.assertEqual(neg1["missing_dlopen_count"], 1)
        self.assertIn("libdyn_dsac_sim.so", neg1["missing_dlopen"])
        self.assertIn("vendor/lib64/libhal_core_sim.so", neg1["missing_dlopen"]["libdyn_dsac_sim.so"])
        dyn_mid.write_bytes(saved_mid)

        # Negative 2: drop JSON config referenced libcfg_hook_sim.so -> MUST FAIL!
        saved_hook = cfg_hook.read_bytes()
        cfg_hook.unlink()
        neg2 = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, os4_known_libs=fake_os4,
        )
        self.assertFalse(neg2["gate_pass"])
        self.assertIn("abs_path:/vendor/lib64/libcfg_hook_sim.so", neg2["missing_dlopen"])
        self.assertIn(
            "cfg:odm/etc/camera/immunesystem_hook_case.json",
            neg2["missing_dlopen"]["abs_path:/vendor/lib64/libcfg_hook_sim.so"],
        )
        cfg_hook.write_bytes(saved_hook)

        # Negative 3: drop transitive DT_NEEDED leaf of dlopen target -> MUST FAIL!
        saved_leaf = dyn_leaf.read_bytes()
        dyn_leaf.unlink()
        neg3 = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, os4_known_libs=fake_os4,
        )
        self.assertFalse(neg3["gate_pass"])
        self.assertIn("libdyn_leaf_sim.so", neg3["missing_dt_needed"])
        dyn_leaf.write_bytes(saved_leaf)

        # Negative 4: move libdyn_dsac_sim.so to unreachable /system/lib64 -> Bionic NS gate MUST FAIL!
        ld_cfg = gate.parse_sidecar_ld_config_from_source(BSP_ROOT / "bsp/sidecar-init/dijun_sidecar_init.c")
        ld_cfg_host = dict(ld_cfg)
        ld_cfg_host["vendor_link_sys"] = list(set(ld_cfg["vendor_link_sys"]) | host_deps)
        dyn_mid.unlink()
        sys_misplaced = cam_root / "system/lib64/libdyn_dsac_sim.so"
        sys_misplaced.parent.mkdir(parents=True, exist_ok=True)
        sys_misplaced.write_bytes(saved_mid)
        ns_neg = gate.verify_bionic_ld_config_visibility(
            cam_root, sc_root, ld_cfg_host, dlopen_targets_to_check={"libdyn_dsac_sim.so"}
        )
        self.assertFalse(ns_neg["pass"])
        self.assertIn("dlopen:libdyn_dsac_sim.so", ns_neg["bionic_ns_blocked"])

    def test_10_audited_dlopen_allowlist_and_canonical_mandatory_integrity(self) -> None:
        self.assertIn("libcom.xiaomi.dsac.so", packer.CANONICAL_VENDOR_DLOPEN_MANDATORY)
        self.assertEqual(len(packer.CANONICAL_VENDOR_DLOPEN_MANDATORY), len(set(packer.CANONICAL_VENDOR_DLOPEN_MANDATORY)))
        # Mandatory list and audited non-camera allowlist MUST be strictly disjoint
        overlap = set(packer.CANONICAL_VENDOR_DLOPEN_MANDATORY) & set(packer.AUDITED_DLOPEN_NON_CAMERA_ALLOWLIST.keys())
        self.assertEqual(overlap, set(), f"Mandatory and allowlist overlap: {overlap}")
        # Allowlist entries MUST carry explicit non-empty audit justification and zero wildcards
        for lib, reason in packer.AUDITED_DLOPEN_NON_CAMERA_ALLOWLIST.items():
            self.assertNotIn("*", lib)
            self.assertNotIn("?", lib)
            self.assertTrue(lib.endswith(".so") or ".so." in lib, f"Invalid allowlist entry: {lib}")
            self.assertGreaterEqual(len(reason.strip()), 12, f"Missing rationale for {lib}")

    def test_11_bionic_symbol_closure_covers_dlopen_and_plugin_seeds(self) -> None:
        """Verify verify_bionic_symbol_closure audits MIVI plugins and CANONICAL_VENDOR_DLOPEN_MANDATORY seeds."""
        cam_root = self.work / "cam_plug_sym"
        sc_root = self.work / "sc_plug_sym"

        def _compile_fs(out_so: Path, soname: str, code: str, link_libs: list[Path] | None = None) -> None:
            src = self.work / f"fs_p_{soname}.c"
            src.write_text(code, encoding="utf-8")
            out_so.parent.mkdir(parents=True, exist_ok=True)
            cmd = [
                "clang", "-shared", "-fPIC", "-O2", "-nostdlib",
                f"-Wl,-soname,{soname}", str(src), "-o", str(out_so),
            ]
            if link_libs:
                for lp in link_libs:
                    cmd.extend(["-L", str(lp.parent), f"-l:{lp.name}", "-Wl,--no-as-needed"])
            r = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"clang freestanding failed: {r.stderr}")

        dep_ok = cam_root / "vendor/lib64/libdsac_helper_sim.so"
        dsac_so = cam_root / "vendor/lib64/libcom.xiaomi.dsac.so"
        plug_so = cam_root / "odm/lib64/camera/plugins/com.xiaomi.plugin.symtest.so"

        _compile_fs(dep_ok, "libdsac_helper_sim.so", "int helper_v1(void) { return 1; }\nint helper_v2(void) { return 2; }\n")
        _compile_fs(dsac_so, "libcom.xiaomi.dsac.so", "extern int helper_v2(void); int DSAC_GetServerOps(void) { return helper_v2(); }\n", [dep_ok])
        _compile_fs(plug_so, "com.xiaomi.plugin.symtest.so", "extern int DSAC_GetServerOps(void); int run(void) { return DSAC_GetServerOps(); }\n", [dsac_so])

        ld_cfg = {
            "vendor_search": ["/odm/lib64/camera/plugins", "/vendor/lib64"],
            "vendor_link_sys": ["libc.so"],
            "sys_search": ["/system/lib64"],
            "sys_link_vendor": ["libc.so"],
        }
        good = gate.verify_bionic_symbol_closure(cam_root, sc_root, ld_cfg)
        self.assertTrue(good["pass"], f"Expected plugin+dsac symbol closure PASS: {good}")
        self.assertGreaterEqual(good["checked_seeds"], 2)

        # Replace helper with older ABI missing helper_v2 -> MUST FAIL on vendor:libcom.xiaomi.dsac.so!
        _compile_fs(dep_ok, "libdsac_helper_sim.so", "int helper_v1(void) { return 1; }\n")
        bad = gate.verify_bionic_symbol_closure(cam_root, sc_root, ld_cfg)
        self.assertFalse(bad["pass"], f"Expected missing symbol in libcom.xiaomi.dsac.so to FAIL: {bad}")
        self.assertIn("helper_v2", bad["unresolved_strong_symbols"].get("vendor:libcom.xiaomi.dsac.so", []))

    def test_12_safe_clean_dir_handles_unix_socket_and_fifo(self) -> None:
        """Verify safe_clean_dir cleans Unix domain sockets and FIFOs (e.g. ec_op_server_socket)."""
        import socket as pysock

        d = self.work / "sock_fifo_dir"
        sub = d / "data/vendor/camera"
        sub.mkdir(parents=True, exist_ok=True)
        fifo_p = sub / "test.fifo"
        os.mkfifo(fifo_p)
        sock_p = sub / "ec_op_server_socket"
        old_cwd = os.getcwd()
        s = pysock.socket(pysock.AF_UNIX, pysock.SOCK_STREAM)
        try:
            os.chdir(sub)
            s.bind("ec_op_server_socket")
        finally:
            os.chdir(old_cwd)
            s.close()
        self.assertTrue(fifo_p.exists() and sock_p.exists())
        packer.safe_clean_dir(d)
        self.assertFalse(d.exists())

    def test_13_work_dir_cache_sha256_invalidation_reunpack(self) -> None:
        """P1-1: Verify ensure_unpacked_erofs_cache validates source SHA-256 and wipes stale cache on mismatch."""
        from unittest import mock

        cache_root = self.work / "cache_sha_test"
        cache_root.mkdir(parents=True, exist_ok=True)
        fake_img = cache_root / "sidecar.erofs"
        unpack_dir = cache_root / "unpack_sidecar"
        log_p = cache_root / "unpack.log"
        fake_img.write_bytes(b"SIDECAR_BASELINE_R8R9_V1")

        extract_calls: list[bytes] = []

        def _fake_extract(img: Path, dst: Path, _lp: Path) -> None:
            packer.safe_clean_dir(dst)
            dst.mkdir(parents=True, exist_ok=True)
            data = img.read_bytes()
            extract_calls.append(data)
            (dst / "extracted_payload.txt").write_bytes(data)

        with mock.patch.object(packer, "verify_fsck_extract", side_effect=_fake_extract):
            # 1. Cold miss -> extracts and records stamp OUTSIDE unpack_dir
            sha1, hit1 = packer.ensure_unpacked_erofs_cache(fake_img, unpack_dir, log_p)
            self.assertFalse(hit1)
            self.assertEqual(len(extract_calls), 1)
            self.assertEqual((unpack_dir / "extracted_payload.txt").read_bytes(), b"SIDECAR_BASELINE_R8R9_V1")
            self.assertEqual(list(unpack_dir.glob(".*sha256*")), [], "Stamp file must NOT pollute unpack_dir")

            # Add stale sentinel inside unpack_dir
            stale_marker = unpack_dir / "stale_r8r9_only.so"
            stale_marker.write_bytes(b"stale")

            # 2. Same source SHA-256 -> cache hit, no re-extract
            sha2, hit2 = packer.ensure_unpacked_erofs_cache(fake_img, unpack_dir, log_p)
            self.assertTrue(hit2)
            self.assertEqual(sha1, sha2)
            self.assertEqual(len(extract_calls), 1)
            self.assertTrue(stale_marker.exists())

            # 3. Swap source image to b000028-r2 baseline (SHA-256 changes) -> MUST wipe stale_marker and re-extract
            fake_img.write_bytes(b"SIDECAR_BASELINE_B000028_R2_V2")
            sha3, hit3 = packer.ensure_unpacked_erofs_cache(fake_img, unpack_dir, log_p)
            self.assertFalse(hit3)
            self.assertNotEqual(sha1, sha3)
            self.assertEqual(len(extract_calls), 2)
            self.assertFalse(stale_marker.exists(), "Stale file from previous baseline must be wiped")
            self.assertEqual((unpack_dir / "extracted_payload.txt").read_bytes(), b"SIDECAR_BASELINE_B000028_R2_V2")

            # 4. Corrupt/missing stamp -> MUST force re-extract
            stamp_p = unpack_dir.parent / f".{unpack_dir.name}.sha256"
            stamp_p.write_text("deadbeef\n", encoding="utf-8")
            sha4, hit4 = packer.ensure_unpacked_erofs_cache(fake_img, unpack_dir, log_p)
            self.assertFalse(hit4)
            self.assertEqual(sha4, sha3)
            self.assertEqual(len(extract_calls), 3)

    def test_14_dlopen_exact_abs_path_and_wrong_domain_intercepted(self) -> None:
        """
        P1-4: Verify BOTH:
          (a) Exact absolute path check: moving /odm/lib64/libexact_his.so to /vendor/lib64/libexact_his.so
              (same basename, wrong absolute path) MUST FAIL both scan_dir_elf_dlopen_closure and
              verify_bionic_ld_config_visibility;
          (b) Domain-separated dedup & closure: placing a vendor dlopen target in /system/lib64/
              (wrong domain, not in vendor_link_sys) MUST FAIL closure & Bionic visibility AND
              is_lib_available_in_domain(..., require_system_ns=False) MUST return False.
        """
        cam_root = self.work / "cam_p1_4"
        sc_root = self.work / "sc_p1_4"
        sc_root.mkdir(parents=True, exist_ok=True)
        self._compile_dso(
            cam_root / "vendor/lib64/libcaller_abs_dom.so",
            "libcaller_abs_dom.so",
            (
                '#include <dlfcn.h>\n'
                'void *call_both(void) {\n'
                '  void *a = dlopen("/odm/lib64/libexact_his_sim.so", RTLD_NOW);\n'
                '  void *b = dlopen("libvendor_dom_sim.so", RTLD_NOW);\n'
                '  return a ? a : b;\n'
                '}\n'
            ),
        )
        self._compile_dso(cam_root / "odm/lib64/libexact_his_sim.so", "libexact_his_sim.so", "int ex_fn(void){return 1;}\n")
        self._compile_dso(cam_root / "vendor/lib64/libvendor_dom_sim.so", "libvendor_dom_sim.so", "int dom_fn(void){return 2;}\n")

        (sc_root / "system/lib64").mkdir(parents=True, exist_ok=True)
        (sc_root / "system/lib64/libc.so.6").write_bytes(b"\x7fELF")
        ld_cfg = {
            "vendor_search": ["/odm/lib64", "/vendor/lib64"],
            "vendor_link_sys": ["libc.so", "libc.so.6", "libm.so", "libdl.so"],
            "sys_search": ["/system/lib64"],
            "sys_link_vendor": ["libc.so", "libc.so.6"],
        }
        known = {
            "libexact_his_sim.so": [("odm", "/lib64/libexact_his_sim.so", 1)],
            "libvendor_dom_sim.so": [("vendor", "/lib64/libvendor_dom_sim.so", 1)],
        }

        # Positive: exact abs path + correct vendor domain -> PASS
        pos_dl = packer.scan_dir_elf_dlopen_closure(
            cam_root, set(), os4_known_libs=known, require_canonical_mandatory=False,
            sidecar_root=sc_root, vendor_link_sys_names=set(ld_cfg["vendor_link_sys"]),
        )
        self.assertEqual(pos_dl["missing_dlopen_count"], 0, f"Positive failed: {pos_dl}")
        pos_ns = gate.verify_bionic_ld_config_visibility(
            cam_root, sc_root, ld_cfg, dlopen_targets_to_check={"libexact_his_sim.so", "libvendor_dom_sim.so"}
        )
        self.assertTrue(pos_ns["pass"], f"Positive Bionic NS failed: {pos_ns}")

        # Negative A: relocate /odm/lib64/libexact_his_sim.so -> /vendor/lib64/libexact_his_sim.so (wrong abs path!)
        saved_exact = (cam_root / "odm/lib64/libexact_his_sim.so").read_bytes()
        (cam_root / "odm/lib64/libexact_his_sim.so").unlink()
        (cam_root / "vendor/lib64/libexact_his_sim.so").write_bytes(saved_exact)

        neg_abs_dl = packer.scan_dir_elf_dlopen_closure(
            cam_root, set(), os4_known_libs=known, require_canonical_mandatory=False,
            sidecar_root=sc_root, vendor_link_sys_names=set(ld_cfg["vendor_link_sys"]),
        )
        self.assertGreater(neg_abs_dl["missing_dlopen_count"], 0)
        self.assertIn("abs_path:/odm/lib64/libexact_his_sim.so", neg_abs_dl["missing_dlopen"])
        neg_abs_ns = gate.verify_bionic_ld_config_visibility(
            cam_root, sc_root, ld_cfg, dlopen_targets_to_check={"libexact_his_sim.so", "libvendor_dom_sim.so"}
        )
        self.assertFalse(neg_abs_ns["pass"])
        self.assertIn("dlopen_abs:/odm/lib64/libexact_his_sim.so", neg_abs_ns["bionic_ns_blocked"])

        # Step-8 BFS predicate MUST return False for wrong exact_abs_path even when basename is in vendor
        self.assertFalse(
            packer.is_lib_available_in_domain(
                "libexact_his_sim.so", False, set(), {"libexact_his_sim.so"},
                {"/vendor/lib64/libexact_his_sim.so"}, set(ld_cfg["vendor_link_sys"]),
                exact_abs_path="/odm/lib64/libexact_his_sim.so",
            )
        )

        # Restore exact path; Negative B: relocate libvendor_dom_sim.so -> /system/lib64/ (wrong domain!)
        (cam_root / "vendor/lib64/libexact_his_sim.so").unlink()
        (cam_root / "odm/lib64/libexact_his_sim.so").write_bytes(saved_exact)
        saved_dom = (cam_root / "vendor/lib64/libvendor_dom_sim.so").read_bytes()
        (cam_root / "vendor/lib64/libvendor_dom_sim.so").unlink()
        sys_wrong = cam_root / "system/lib64/libvendor_dom_sim.so"
        sys_wrong.parent.mkdir(parents=True, exist_ok=True)
        sys_wrong.write_bytes(saved_dom)

        neg_dom_dl = packer.scan_dir_elf_dlopen_closure(
            cam_root, set(), os4_known_libs=known, require_canonical_mandatory=False,
            sidecar_root=sc_root, vendor_link_sys_names=set(ld_cfg["vendor_link_sys"]),
        )
        self.assertGreater(neg_dom_dl["missing_dlopen_count"], 0)
        self.assertIn("libvendor_dom_sim.so", neg_dom_dl["missing_dlopen"])
        self.assertIn("wrong_domain:libvendor_dom_sim.so", neg_dom_dl["wrong_domain"])
        neg_dom_ns = gate.verify_bionic_ld_config_visibility(
            cam_root, sc_root, ld_cfg, dlopen_targets_to_check={"libexact_his_sim.so", "libvendor_dom_sim.so"}
        )
        self.assertFalse(neg_dom_ns["pass"])
        self.assertIn("dlopen:libvendor_dom_sim.so", neg_dom_ns["bionic_ns_blocked"])

        # Step-8 BFS predicate MUST return False when lib only exists in /system/lib64 and is NOT linked
        self.assertFalse(
            packer.is_lib_available_in_domain(
                "libvendor_dom_sim.so", False, {"libvendor_dom_sim.so"}, set(),
                {"/system/lib64/libvendor_dom_sim.so"}, set(ld_cfg["vendor_link_sys"]),
            )
        )
        # But MUST return True when lib IS in vendor_link_sys (e.g. libc.so)
        self.assertTrue(
            packer.is_lib_available_in_domain(
                "libc.so", False, {"libc.so"}, set(),
                {"/system/lib64/libc.so"}, set(ld_cfg["vendor_link_sys"]),
            )
        )

    def test_15_b000028_headroom_three_conventions_exact_math(self) -> None:
        """P1-3: Verify exact byte/MiB alignment across Gate-V5, -8MiB LP align, and -8-64MiB conventions."""
        b = packer.compute_super_headroom(
            baseline_cam_erofs_bytes=packer.R8R9_CAM_EROFS_BYTES,
            new_cam_erofs_bytes=880_173_056,
        )
        proj = b["b000028_actual_super_projection"]
        self.assertEqual(proj["delta_vs_b000028_bytes"], 14_700_544)
        self.assertEqual(proj["delta_vs_b000028_mib"], 14.02)
        self.assertEqual(proj["gate_v5_headroom_mib"], 1723.83)
        self.assertEqual(proj["net_headroom_after_8m_lp_align_mib"], 1715.83)
        self.assertEqual(proj["net_headroom_after_8m_lp_and_64m_reserve_mib"], 1651.83)
        self.assertEqual(
            proj["gate_v5_headroom_bytes"] - proj["net_headroom_after_8m_lp_align_bytes"],
            packer.LP_ALIGN_OVERHEAD_BYTES,
        )
        self.assertEqual(
            proj["net_headroom_after_8m_lp_align_bytes"] - proj["net_headroom_after_8m_lp_and_64m_reserve_bytes"],
            packer.RESERVE_64M_BYTES,
        )

    def test_16_gcb_service_binary_vintf_and_libgcbcore_closure(self) -> None:
        """b000033 D1: Verify GCB binary, gcb.xml VINTF manifest, and libgcbcore.so closure + negative drops."""
        self.assertIn("libgcbcore.so", packer.CANONICAL_VENDOR_DLOPEN_MANDATORY)
        gcb_rels = {rel for _, _, rel, _ in packer.CANONICAL_GCB_SERVICE_ASSETS}
        self.assertIn("vendor/bin/hw/vendor.xring.graphics.gcb-service-default", gcb_rels)
        self.assertIn("vendor/etc/vintf/manifest/gcb.xml", gcb_rels)
        packer_src = Path(packer.__file__).read_text(encoding="utf-8")
        self.assertIn('"gcb_service_assets_added": len(gcb_assets_added)', packer_src)
        self.assertIn('"gcb_assets_added": gcb_assets_added', packer_src)

        cam_root = self.work / "cam_gcb_gate"
        sc_root = self.work / "sc_gcb_gate"
        (cam_root / "vendor/bin/hw").mkdir(parents=True, exist_ok=True)
        (cam_root / "vendor/etc/vintf/manifest").mkdir(parents=True, exist_ok=True)
        (cam_root / "vendor/lib64").mkdir(parents=True, exist_ok=True)
        (sc_root / "vendor/lib64").mkdir(parents=True, exist_ok=True)

        # Build minimal valid ELF binary + libgcbcore.so
        src_core = self.work / "gcb_core_stub.c"
        src_core.write_text("int gcb_process(void) { return 0; }\nint gcb_setPowerMode(int m) { return m; }\n", encoding="utf-8")
        gcb_core = cam_root / "vendor/lib64/libgcbcore.so"
        subprocess.run(
            ["clang", "-shared", "-fPIC", "-O2", "-nostdlib", "-Wl,-soname,libgcbcore.so", str(src_core), "-o", str(gcb_core)],
            check=True,
        )
        src_bin = self.work / "gcb_svc_stub.c"
        src_bin.write_text("const char *k = \"libgcbcore.so\"; void _start(void) { for (;;) {} }\n", encoding="utf-8")
        gcb_bin = cam_root / "vendor/bin/hw/vendor.xring.graphics.gcb-service-default"
        subprocess.run(["clang", "-O2", "-nostdlib", str(src_bin), "-o", str(gcb_bin)], check=True)
        os.chmod(gcb_bin, 0o755)
        gcb_xml = cam_root / "vendor/etc/vintf/manifest/gcb.xml"
        gcb_xml.write_text(
            "<manifest version=\"1.0\" type=\"device\"><hal format=\"aidl\">"
            "<name>vendor.xring.graphics.gcb</name><version>2</version>"
            "<fqname>IGcb/default</fqname></hal></manifest>\n",
            encoding="utf-8",
        )

        pos = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=True,
        )
        self.assertTrue(pos["gate_pass"], f"Expected GCB closure PASS: {pos}")
        self.assertTrue(pos["gcb_service_closure"]["pass"])

        # Drop gcb.xml -> MUST FAIL
        gcb_xml.unlink()
        neg_xml = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=True,
        )
        self.assertFalse(neg_xml["gate_pass"])
        self.assertFalse(neg_xml["gcb_service_closure"]["pass"])

        # Restore malformed gcb.xml -> MUST FAIL
        gcb_xml.write_text("<manifest></manifest>\n", encoding="utf-8")
        neg_bad_xml = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=True,
        )
        self.assertFalse(neg_bad_xml["gate_pass"])

        # Restore valid gcb.xml, drop libgcbcore.so -> MUST FAIL
        gcb_xml.write_text(
            "<manifest><hal format=\"aidl\"><name>vendor.xring.graphics.gcb</name>"
            "<fqname>IGcb/default</fqname></hal></manifest>\n",
            encoding="utf-8",
        )
        gcb_core.unlink()
        neg_core = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=True,
        )
        self.assertFalse(neg_core["gate_pass"])

    def test_14_b000039_a2_full_rcam_aisfnr_models_and_heic_gate(self) -> None:
        import hashlib

        cam_root = self.work / "t14_cam"
        sc_root = self.work / "t14_sc"
        aisfnr_dir = cam_root / "vendor/etc/npu/models/aisfnr"
        (cam_root / "odm/etc/camera/xiaomi").mkdir(parents=True, exist_ok=True)
        aisfnr_dir.mkdir(parents=True, exist_ok=True)
        sc_root.mkdir(parents=True, exist_ok=True)

        rcam = cam_root / "odm/etc/camera/RCamControlSettings.txt"
        ov = cam_root / "odm/etc/camera/xiaomi/overridesettings.json"

        # Seed 64 deterministic AISFNR fixtures (63 .nb + 1 unb.bin), mode 0644
        expected_manifest: dict[str, str] = {}
        for idx in range(63):
            fn = f"model_{idx:02d}.nb"
            payload = f"NB_MODEL_{idx:02d}".encode("ascii")
            p = aisfnr_dir / fn
            p.write_bytes(payload)
            os.chmod(p, 0o644)
            expected_manifest[fn] = hashlib.sha256(payload).hexdigest()
        unb_payload = b"CLCC_UNB_FIXTURE"
        unb_p = aisfnr_dir / "unb.bin"
        unb_p.write_bytes(unb_payload)
        os.chmod(unb_p, 0o644)
        expected_manifest["unb.bin"] = hashlib.sha256(unb_payload).hexdigest()

        # Positive: enabaleAIAwb=0 (no AISFNR=2), halHeicSupported=false, 64/64 matching SHA-256 -> PASS
        rcam.write_text("enabaleAIAwb=0\n", encoding="utf-8")
        ov.write_text('/* stock header */\n{\n    "halHeicSupported": false,\n    "k": 1\n}\n', encoding="utf-8")
        pos = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=True,
            expected_aisfnr_manifest=expected_manifest,
        )
        self.assertTrue(pos["gate_pass"], f"Expected Track A2-Full guards PASS: {pos}")
        self.assertTrue(pos["rcam_control_settings_guard"]["pass"])
        self.assertTrue(pos["overridesettings_heic_guard"]["pass"])
        self.assertTrue(pos["aisfnr_models_guard"]["pass"])
        self.assertEqual(pos["aisfnr_models_guard"]["sha256_matched_count"], 64)

        # Negative 1: leftover active AISFNRWorkingModeSelection=2 -> FAIL
        rcam.write_text("enabaleAIAwb=0\nAISFNRWorkingModeSelection=2\n", encoding="utf-8")
        neg1 = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=True,
            expected_aisfnr_manifest=expected_manifest,
        )
        self.assertFalse(neg1["gate_pass"])
        self.assertFalse(neg1["rcam_control_settings_guard"]["pass"])

        # Negative 2: restore RCamControlSettings, set halHeicSupported=true -> FAIL
        rcam.write_text("enabaleAIAwb=0\n", encoding="utf-8")
        ov.write_text('/* header */\n{\n    "halHeicSupported": true\n}\n', encoding="utf-8")
        neg2 = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=True,
            expected_aisfnr_manifest=expected_manifest,
        )
        self.assertFalse(neg2["gate_pass"])
        self.assertFalse(neg2["overridesettings_heic_guard"]["pass"])

        # Negative 3: restore overridesettings, drop unb.bin -> FAIL
        ov.write_text('/* stock header */\n{\n    "halHeicSupported": false\n}\n', encoding="utf-8")
        unb_p.unlink()
        neg3 = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=True,
            expected_aisfnr_manifest=expected_manifest,
        )
        self.assertFalse(neg3["gate_pass"])
        self.assertFalse(neg3["aisfnr_models_guard"]["pass"])
        self.assertIn("unb.bin", neg3["aisfnr_models_guard"]["missing"])

        # Negative 4: corrupt 1 byte of unb.bin -> SHA mismatch FAIL
        unb_p.write_bytes(b"CLCC_UNB_FIXTURX")
        os.chmod(unb_p, 0o644)
        neg4 = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=True,
            expected_aisfnr_manifest=expected_manifest,
        )
        self.assertFalse(neg4["gate_pass"])
        self.assertFalse(neg4["aisfnr_models_guard"]["pass"])
        self.assertTrue(neg4["aisfnr_models_guard"]["sha_mismatch"])

        # Negative 5: restore unb.bin with wrong mode 0600 -> FAIL
        unb_p.write_bytes(unb_payload)
        os.chmod(unb_p, 0o600)
        neg5 = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=True,
            expected_aisfnr_manifest=expected_manifest,
        )
        self.assertFalse(neg5["gate_pass"])
        self.assertFalse(neg5["aisfnr_models_guard"]["pass"])
        self.assertIn("unb.bin:0o600", neg5["aisfnr_models_guard"]["bad_modes"])

        # Negative 6: symlink in AISFNR dir -> FAIL
        os.chmod(unb_p, 0o644)
        unb_p.unlink()
        os.symlink("/etc/hosts", unb_p)
        neg6 = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=True,
            expected_aisfnr_manifest=expected_manifest,
        )
        self.assertFalse(neg6["gate_pass"])
        self.assertFalse(neg6["aisfnr_models_guard"]["pass"])
        self.assertIn("unb.bin", neg6["aisfnr_models_guard"]["bad_entries"])

    def test_15_b000040_q3_swjpeg_and_q4_raw_sr_closure_guards(self) -> None:
        """b000040 Q3+Q4: Closure gate MUST enforce zero residual yuv2jpeg nodes,
        swjpegencode.so presence, and disabled FeatureSR/FeatureSRHDR/FeatureHD RAW SR flags."""
        import hashlib

        cam_root = self.work / "t15_cam"
        sc_root = self.work / "t15_sc"
        aisfnr_dir = cam_root / "vendor/etc/npu/models/aisfnr"
        xdir = cam_root / "odm/etc/camera/xiaomi"
        pdir = cam_root / "odm/lib64/camera/plugins"
        xdir.mkdir(parents=True, exist_ok=True)
        pdir.mkdir(parents=True, exist_ok=True)
        aisfnr_dir.mkdir(parents=True, exist_ok=True)
        sc_root.mkdir(parents=True, exist_ok=True)

        expected_manifest: dict[str, str] = {}
        for idx in range(63):
            fn = f"model_{idx:02d}.nb"
            payload = f"NB_Q34_{idx:02d}".encode("ascii")
            p = aisfnr_dir / fn
            p.write_bytes(payload)
            os.chmod(p, 0o644)
            expected_manifest[fn] = hashlib.sha256(payload).hexdigest()
        unb_payload = b"CLCC_UNB_Q34"
        (aisfnr_dir / "unb.bin").write_bytes(unb_payload)
        os.chmod(aisfnr_dir / "unb.bin", 0o644)
        expected_manifest["unb.bin"] = hashlib.sha256(unb_payload).hexdigest()

        (cam_root / "odm/etc/camera/RCamControlSettings.txt").write_text("enabaleAIAwb=0\n", encoding="utf-8")
        (pdir / "com.xiaomi.plugin.swjpegencode.so").write_bytes(b"stub")
        (xdir / "satsnapshot.json").write_text(
            '{"NodesList":{"Node":[{"NodeName":"com.xiaomi.plugin.swjpegencode","NodeInstance":"jpegInstance"}]}}\n',
            encoding="utf-8",
        )
        (xdir / "overridesettings.json").write_text(
            '{\n'
            '  "halHeicSupported": false,\n'
            '  "FeatureList": {\n'
            '    "FeatureSR": {"SupportRawSr": true},\n'
            '    "FeatureSRHDR": {"SupportRawSrHdr": true},\n'
            '    "FeatureHD": {"isSupportHdSr": 1, "isSupportSrReprocess": 1}\n'
            '  }\n'
            '}\n',
            encoding="utf-8",
        )

        # Positive: all Q3+R4+AISFNR64 guards pass (RawSR/HDSR stock ON + halHeicSupported=false)
        pos = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=True,
            expected_aisfnr_manifest=expected_manifest,
        )
        self.assertTrue(pos["gate_pass"], f"Expected Q3+R4 guards PASS: {pos}")
        self.assertTrue(pos["mivi_swjpeg_pipeline_guard"]["pass"])
        self.assertEqual(pos["mivi_swjpeg_pipeline_guard"]["swjpeg_node_count"], 1)
        self.assertEqual(pos["mivi_swjpeg_pipeline_guard"]["residual_yuv2jpeg_nodes"], [])

        # Negative 1: residual com.xiaomi.plugin.yuv2jpeg -> MUST fail
        neg_yuv = gate.run_yuv2jpeg_leftover_negative_test(cam_root, sc_root, self.work / "scratch_neg")
        self.assertTrue(neg_yuv["negative_intercept_pass"], f"Expected yuv2jpeg negative intercept: {neg_yuv}")

        # Negative 2: FeatureSR.SupportRawSr=false (accidental regression) -> MUST fail
        neg_sr = gate.run_raw_sr_enabled_negative_test(cam_root, sc_root, self.work / "scratch_neg")
        self.assertTrue(neg_sr["negative_intercept_pass"], f"Expected raw_sr disabled negative intercept: {neg_sr}")

    def test_16_b000041_t4_sdsr_version_and_thermal_meta_guard(self) -> None:
        """b000041 Track T4: Verify odm/etc/camera/{sdsr_version.txt,sdsr_params.json,thermalConfig.json}
        positive validation and negative interception (missing, symlink, invalid version, bad JSON)."""
        cam_root = self.work / "t16_cam"
        sc_root = self.work / "t16_sc"
        cdir = cam_root / "odm/etc/camera"
        cdir.mkdir(parents=True, exist_ok=True)
        sc_root.mkdir(parents=True, exist_ok=True)

        sdsr_ver = cdir / "sdsr_version.txt"
        sdsr_params = cdir / "sdsr_params.json"
        thermal_cfg = cdir / "thermalConfig.json"
        sdsr_ver.write_text("1.1.8.4\n# stock version payload\n", encoding="utf-8")
        sdsr_params.write_text('{"version":"1.1.8.4","enabled":true}\n', encoding="utf-8")
        thermal_cfg.write_text("encrypted_data: JC9ic3F5VmonUzsJXAo9QV9GBiQPCREWb0hlFF5VfhJ/\n", encoding="utf-8")
        for p in (sdsr_ver, sdsr_params, thermal_cfg):
            os.chmod(p, 0o644)

        pos = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=False,
            require_sdsr_thermal_meta=True,
        )
        self.assertTrue(pos["gate_pass"], f"Expected T16 ODM meta closure PASS: {pos}")
        self.assertEqual(pos["odm_sdsr_thermal_meta_guard"]["sdsr_version"], "1.1.8.4")
        self.assertEqual(pos["odm_sdsr_thermal_meta_guard"]["checked_count"], 3)

        # Negative 1: missing sdsr_version.txt via helper
        neg_miss = gate.run_missing_sdsr_version_negative_test(cam_root, sc_root, self.work / "scratch_t16")
        self.assertTrue(neg_miss["negative_intercept_pass"], f"Expected missing sdsr_version intercept: {neg_miss}")

        # Negative 2: malformed version header
        sdsr_ver.write_text("not_a_version\n", encoding="utf-8")
        neg_ver = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=False,
            require_sdsr_thermal_meta=True,
        )
        self.assertFalse(neg_ver["gate_pass"])
        self.assertFalse(neg_ver["odm_sdsr_thermal_meta_guard"]["pass"])

        # Negative 3: symlink sdsr_version.txt -> MUST fail
        sdsr_ver.unlink()
        os.symlink("/etc/hosts", sdsr_ver)
        neg_sym = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=False,
            require_sdsr_thermal_meta=True,
        )
        self.assertFalse(neg_sym["gate_pass"])
        self.assertFalse(neg_sym["odm_sdsr_thermal_meta_guard"]["pass"])

        # Negative 4: restore sdsr_version, corrupt thermalConfig.json -> MUST fail
        sdsr_ver.unlink()
        sdsr_ver.write_text("1.1.8.4\n", encoding="utf-8")
        os.chmod(sdsr_ver, 0o644)
        thermal_cfg.write_text("{broken json", encoding="utf-8")
        neg_json = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=False,
            require_sdsr_thermal_meta=True,
        )
        self.assertFalse(neg_json["gate_pass"])
        self.assertFalse(neg_json["odm_sdsr_thermal_meta_guard"]["pass"])

    def test_17_wave_c4_xr_tuning_consolidation_guard(self) -> None:
        """Wave C4 Decision 3B: Verify all 6 canonical xr_tuning/*.bin consolidation positive
        pass, drop-1-bin negative interception, unpruned Sidecar negative interception, and
        bad mode/symlink rejection (leaving unrelated Sidecar audio/VPU assets untouched)."""
        import hashlib

        cam_root = self.work / "t17_cam"
        sc_root = self.work / "t17_sc"
        xr_dir = cam_root / packer.XR_TUNING_STAGE_SUBDIR
        xr_dir.mkdir(parents=True, exist_ok=True)
        (sc_root / "vendor/lib64").mkdir(parents=True, exist_ok=True)
        (sc_root / "vendor/lib64/libaudio_keep.so").write_bytes(b"KEEP_AUDIO")

        expected_manifest: dict[str, str] = {}
        for idx, name in enumerate(packer.CANONICAL_6_XR_TUNING_BINS):
            payload = f"XR_TUNING_WAVE_C4_{idx}_{name}".encode("ascii")
            p = xr_dir / name
            p.write_bytes(payload)
            os.chmod(p, 0o644)
            expected_manifest[name] = hashlib.sha256(payload).hexdigest()

        # Positive: all 6 canonical bins present with 0644 and Sidecar has 0 xr_tuning files
        pos = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=False,
            require_sdsr_thermal_meta=False, require_xr_tuning=True,
            expected_xr_tuning_manifest=expected_manifest,
        )
        self.assertTrue(pos["gate_pass"], f"Expected T17 xr_tuning closure PASS: {pos}")
        self.assertEqual(pos["xr_tuning_consolidation_guard"]["actual_count"], 6)
        self.assertEqual(pos["xr_tuning_consolidation_guard"]["sha256_matched_count"], 6)
        self.assertEqual(pos["xr_tuning_consolidation_guard"]["sidecar_residuals"], [])

        # Negative 1: drop 1 canonical xr_tuning bin -> MUST fail
        neg_drop = gate.run_missing_xr_tuning_bin_negative_test(
            cam_root, sc_root, self.work / "scratch_t17",
            expected_xr_tuning_manifest=expected_manifest,
        )
        self.assertTrue(neg_drop["negative_intercept_pass"], f"Expected missing xr_tuning bin intercept: {neg_drop}")

        # Negative 2: residual xr_tuning/*.bin still sitting in Sidecar -> MUST fail
        sc_xr = sc_root / packer.XR_TUNING_STAGE_SUBDIR
        sc_xr.mkdir(parents=True, exist_ok=True)
        (sc_xr / "xr_default.bin").write_bytes(b"LEFTOVER")
        neg_sc = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=False,
            require_sdsr_thermal_meta=False, require_xr_tuning=True,
            expected_xr_tuning_manifest=expected_manifest,
        )
        self.assertFalse(neg_sc["gate_pass"])
        self.assertIn("xr_default.bin", neg_sc["xr_tuning_consolidation_guard"]["sidecar_residuals"])
        (sc_xr / "xr_default.bin").unlink()

        # Negative 3: SHA-256 tamper -> MUST fail
        orig_default = (xr_dir / "xr_default.bin").read_bytes()
        (xr_dir / "xr_default.bin").write_bytes(b"TAMPERED")
        neg_sha = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=False,
            require_sdsr_thermal_meta=False, require_xr_tuning=True,
            expected_xr_tuning_manifest=expected_manifest,
        )
        self.assertFalse(neg_sha["gate_pass"])
        self.assertTrue(neg_sha["xr_tuning_consolidation_guard"]["sha_mismatch"])
        (xr_dir / "xr_default.bin").write_bytes(orig_default)
        os.chmod(xr_dir / "xr_default.bin", 0o644)

        # Negative 4 (Wave C4 R1 P1-2): non-0644 permission -> MUST fail
        os.chmod(xr_dir / "xr_default.bin", 0o666)
        neg_mode = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=False,
            require_sdsr_thermal_meta=False, require_xr_tuning=True,
            expected_xr_tuning_manifest=expected_manifest,
        )
        self.assertFalse(neg_mode["gate_pass"], f"Expected non-0644 mode intercept: {neg_mode}")
        self.assertIn("xr_default.bin:0o666", neg_mode["xr_tuning_consolidation_guard"]["bad_modes"])
        os.chmod(xr_dir / "xr_default.bin", 0o644)

        # Negative 5 (Wave C4 R1 P1-2): symlink (ft != 1) in staged xr_tuning dir -> MUST fail
        (xr_dir / "xr_default.bin").unlink()
        (xr_dir / "xr_default.bin").symlink_to("xr_dijun_sunny_ov32b_front.bin")
        neg_sym = gate.verify_directory_closure(
            cam_root, sc_root,
            require_canonical_27=False, require_core_79=False, require_suite_15=False,
            require_vendor_dlopen_mandatory=False, enforce_dlopen_rodata_scan=False,
            require_gcb_service=False, require_mivi_a2_guards=False,
            require_sdsr_thermal_meta=False, require_xr_tuning=True,
            expected_xr_tuning_manifest=expected_manifest,
        )
        self.assertFalse(neg_sym["gate_pass"], f"Expected symlink intercept: {neg_sym}")
        self.assertIn("xr_default.bin", neg_sym["xr_tuning_consolidation_guard"]["bad_entries"])
        (xr_dir / "xr_default.bin").unlink()
        (xr_dir / "xr_default.bin").write_bytes(orig_default)
        os.chmod(xr_dir / "xr_default.bin", 0o644)

        # Negative 6 (Wave C4 R1 P1-2): real EROFS ft != 1 (symlink ft=7) rejected by
        # packer.audit_xr_tuning_consolidation_erofs()
        import shutil
        import subprocess
        mkfs_bin = shutil.which("mkfs.erofs")
        dump_bin = shutil.which("dump.erofs")
        self.assertIsNotNone(mkfs_bin, "mkfs.erofs required for real EROFS ft != 1 negative test")
        self.assertIsNotNone(dump_bin, "dump.erofs required for real EROFS ft != 1 negative test")
        erofs_work = self.work / "t17_erofs_ft_neg"
        odm_stage = erofs_work / "odm_stage"
        cam_stage = erofs_work / "cam_stage"
        (odm_stage / "etc/camera/xr_tuning").mkdir(parents=True, exist_ok=True)
        (cam_stage / packer.XR_TUNING_STAGE_SUBDIR).mkdir(parents=True, exist_ok=True)
        for idx, name in enumerate(packer.CANONICAL_6_XR_TUNING_BINS):
            raw = f"SYNTH_EROFS_{idx}_{name}".encode("ascii")
            (odm_stage / "etc/camera/xr_tuning" / name).write_bytes(raw)
            if name == "xr_default.bin":
                (cam_stage / packer.XR_TUNING_STAGE_SUBDIR / name).symlink_to("xr_dijun_sunny_ov32b_front.bin")
            else:
                (cam_stage / packer.XR_TUNING_STAGE_SUBDIR / name).write_bytes(raw)
        odm_img_s = erofs_work / "odm_synth.erofs"
        cam_img_s = erofs_work / "cam_symlink.erofs"
        subprocess.run([mkfs_bin, "-b4096", str(odm_img_s), str(odm_stage)], check=True, capture_output=True)
        subprocess.run([mkfs_bin, "-b4096", str(cam_img_s), str(cam_stage)], check=True, capture_output=True)
        neg_erofs = packer.audit_xr_tuning_consolidation_erofs(odm_img_s, cam_img_s, None)
        self.assertFalse(neg_erofs["pass"], f"Expected real EROFS ft != 1 intercept: {neg_erofs}")
        self.assertTrue(
            any("non-regular cam_erofs xr_tuning entry: xr_default.bin (ft=7, expected 1)" in e for e in neg_erofs["errors"]),
            f"Expected explicit ft=7 rejection error, got: {neg_erofs['errors']}",
        )
        # Confirm unrelated Sidecar asset untouched
        self.assertEqual((sc_root / "vendor/lib64/libaudio_keep.so").read_bytes(), b"KEEP_AUDIO")


if __name__ == "__main__":
    unittest.main(verbosity=2)
