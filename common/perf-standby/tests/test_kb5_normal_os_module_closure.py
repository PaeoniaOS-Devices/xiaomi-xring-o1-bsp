#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Positive & negative unit tests for KB-5 normal-OS 3-image module closure gate
and KB5-P0-BLK1/BLK2/BLK3/P1-HYG4 source invariants."""
from __future__ import annotations

import importlib.util
import json
import re
import struct
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
BSP_ROOT = SCRIPT_DIR.parents[2]
GATE_PY = BSP_ROOT / "bsp/perf-standby/scripts/verify_kb5_normal_os_module_closure.py"
KMOD_CFG = BSP_ROOT / "bsp/perf-standby/configs/00c/init.dijun.kmod.cfg"
TOUCH_INC = BSP_ROOT / "bsp/typec-charging/src/vb/vb_src/src/touch_probe.inc"


def _load_gate_mod():
    spec = importlib.util.spec_from_file_location("kb5_mod_closure", GATE_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_fake_ko(vermagic: str, depends: str = "", signed: bool = True, salt: bytes = b"") -> bytes:
    """Construct a minimal valid ELF64 LE object carrying a .modinfo section and optional PKCS#7 footer."""
    modinfo = f"vermagic={vermagic}\x00depends={depends}\x00".encode("utf-8") + salt
    shstrtab = b"\x00.shstrtab\x00.modinfo\x00"
    # ELF64 header = 64 B, followed by shstrtab, modinfo, then 3 section headers (64 B each)
    shstr_off = 64
    modinfo_off = shstr_off + len(shstrtab)
    shoff = (modinfo_off + len(modinfo) + 7) & ~7
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        1,        # ET_REL
        183,      # EM_AARCH64
        1,        # EV_CURRENT
        0, 0, shoff, 0, 64, 0, 0, 64, 3, 1,
    )
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_str = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    sh_mi = struct.pack("<IIQQQQIIQQ", 11, 1, 0, 0, modinfo_off, len(modinfo), 0, 0, 1, 0)
    pad = b"\x00" * (shoff - (modinfo_off + len(modinfo)))
    raw = ehdr + shstrtab + modinfo + pad + sh_null + sh_str + sh_mi
    if signed:
        fake_sig = b"\x30\x82\x00\x20" + b"\xaa" * 32
        sig_hdr = struct.pack(">BBBBBBBBI", 0, 0, 2, 0, 0, 0, 0, 0, len(fake_sig))
        raw = raw + fake_sig + sig_hdr + b"~Module signature appended~\n"
    return raw


class TestKb5NormalOsModuleClosure(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_gate_mod()
        cls.vm = cls.mod.EXPECTED_VERMAGIC_DEFAULT

    def _make_clean_fixture(self):
        vm = self.vm
        vb: dict[str, bytes] = {}
        vd: dict[str, bytes] = {}
        vn: dict[str, bytes] = {}

        # Build canonical ko bytes per normalized name so cross-partition hashes match
        blobs: dict[str, bytes] = {}
        for m in self.mod.ACTIVE_213_BASELINE:
            deps = "peri-dvfs" if m == "perf_actuator" else ""
            blobs[m] = _make_fake_ko(vm, depends=deps, salt=m.encode("ascii"))
        blobs["peri_dvfs"] = _make_fake_ko(vm, depends="xr-clk,xr_vote_mng", salt=b"peri_dvfs")
        blobs["rust_binder"] = _make_fake_ko(vm, salt=b"rust_binder")

        # Populate vendor_boot with peri-dvfs + perf-actuator + Stage-1 subset
        vb["lib/modules/6.18.67-4k/extra/xring-modules/drivers/clk/peri-dvfs.ko"] = blobs["peri_dvfs"]
        vb["lib/modules/6.18.67-4k/extra/xring-modules/drivers/perf/perf_actuator/perf-actuator.ko"] = blobs["perf_actuator"]
        vb["lib/dijun_hmos_ipc.ko"] = blobs["dijun_hmos_ipc"]
        vb["lib/dijun_hmos_syscompat.ko"] = blobs["dijun_hmos_syscompat"]
        vb["lib/dijun_wdt_pm_guard.ko"] = blobs["dijun_wdt_pm_guard"]

        # Populate vendor with all 13 replacement .ko
        for rel in self.mod.VENDOR_13_KO_RELPATHS:
            nm = self.mod.norm_mod(rel)
            vn[rel] = blobs[nm]

        # Populate vendor_dlkm with all 213 + peri_dvfs + rust_binder + 32 extra non-213 modules = 247
        for m in self.mod.ACTIVE_213_BASELINE:
            fn = "perf-actuator.ko" if m == "perf_actuator" else ("xring-xhci-hcd.ko" if m == "xring_xhci_hcd" else f"{m}.ko")
            vd[f"lib/modules/{fn}"] = blobs[m]
        vd["lib/modules/peri-dvfs.ko"] = blobs["peri_dvfs"]
        vd["lib/modules/rust_binder.ko"] = blobs["rust_binder"]
        extra_idx = 0
        while len(vd) < 247:
            en = f"extra_ok_mod_{extra_idx}"
            vd[f"lib/modules/{en}.ko"] = _make_fake_ko(vm, salt=en.encode("ascii"))
            extra_idx += 1
        return vb, vd, vn

    def test_01_clean_closure_passes(self) -> None:
        vb, vd, vn = self._make_clean_fixture()
        res = self.mod.inspect_closure(vboot_kos=vb, vdlkm_kos=vd, vendor_kos=vn)
        self.assertTrue(res["passed"], res)
        self.assertEqual(res["counts"]["active_baseline_covered"], 213)
        self.assertEqual(res["counts"]["active_baseline_gaps"], 0)
        self.assertEqual(res["counts"]["vendor_dlkm_kos"], 247)
        self.assertEqual(res["counts"]["expected_live_os_modules"], 214)

    def test_02_blk1_missing_peri_dvfs_in_vdlkm_rejected(self) -> None:
        vb, vd, vn = self._make_clean_fixture()
        del vd["lib/modules/peri-dvfs.ko"]
        res = self.mod.inspect_closure(vboot_kos=vb, vdlkm_kos=vd, vendor_kos=vn, expected_vdlkm_count=None)
        self.assertFalse(res["passed"])
        rules = {v["rule"] for v in res["violations"]}
        self.assertIn("KB5-P0-BLK1", rules)

    def test_03_blk1_missing_peri_dvfs_in_vboot_rejected(self) -> None:
        vb, vd, vn = self._make_clean_fixture()
        del vb["lib/modules/6.18.67-4k/extra/xring-modules/drivers/clk/peri-dvfs.ko"]
        res = self.mod.inspect_closure(vboot_kos=vb, vdlkm_kos=vd, vendor_kos=vn)
        self.assertFalse(res["passed"])
        rules = {v["rule"] for v in res["violations"]}
        self.assertIn("KB5-P0-BLK1", rules)

    def test_04_blk2_missing_xhci_in_vendor_or_vdlkm_rejected(self) -> None:
        vb, vd, vn = self._make_clean_fixture()
        del vn["lib/modules/xring-xhci-hcd.ko"]
        res = self.mod.inspect_closure(vboot_kos=vb, vdlkm_kos=vd, vendor_kos=vn)
        self.assertFalse(res["passed"])
        rules = {v["rule"] for v in res["violations"]}
        self.assertIn("KB5-P0-BLK2", rules)
        self.assertIn("KB5-P0-BLK3", rules)

        vb, vd, vn = self._make_clean_fixture()
        del vd["lib/modules/xring-xhci-hcd.ko"]
        res2 = self.mod.inspect_closure(vboot_kos=vb, vdlkm_kos=vd, vendor_kos=vn, expected_vdlkm_count=None)
        self.assertFalse(res2["passed"])
        self.assertIn("KB5-P0-BLK2", {v["rule"] for v in res2["violations"]})

    def test_05_blk3_stale_61832_vendor_shadow_rejected(self) -> None:
        vb, vd, vn = self._make_clean_fixture()
        vn["lib/modules/dijun/wlan_drv_gen4m_eap_6639.ko"] = _make_fake_ko(
            "6.18.32-4k SMP preempt mod_unload modversions aarch64", salt=b"stale"
        )
        res = self.mod.inspect_closure(vboot_kos=vb, vdlkm_kos=vd, vendor_kos=vn)
        self.assertFalse(res["passed"])
        rules = {v["rule"] for v in res["violations"]}
        self.assertIn("KB5-P0-BLK3_LEGACY", rules)
        self.assertIn("VERMAGIC_MISMATCH", rules)
        self.assertIn("CROSS_PARTITION_DRIFT", rules)

    def test_06_hyg4_retired_pps_unlock_rejected(self) -> None:
        vb, vd, vn = self._make_clean_fixture()
        vd["lib/modules/dijun_pps_smartfv_unlock.ko"] = _make_fake_ko(self.vm, salt=b"retired")
        res = self.mod.inspect_closure(vboot_kos=vb, vdlkm_kos=vd, vendor_kos=vn, expected_vdlkm_count=None)
        self.assertFalse(res["passed"])
        self.assertIn("KB5-P1-HYG4_FORBIDDEN", {v["rule"] for v in res["violations"]})

    def test_07_unsigned_ko_and_213_gap_rejected(self) -> None:
        vb, vd, vn = self._make_clean_fixture()
        vd["lib/modules/mali_kbase.ko"] = _make_fake_ko(self.vm, signed=False, salt=b"mali")
        del vd["lib/modules/bluetooth.ko"]
        res = self.mod.inspect_closure(vboot_kos=vb, vdlkm_kos=vd, vendor_kos=vn, expected_vdlkm_count=None)
        self.assertFalse(res["passed"])
        rules = {v["rule"] for v in res["violations"]}
        self.assertIn("UNSIGNED_KO", rules)
        self.assertIn("ACTIVE_213_GAP", rules)

    def test_08_source_invariants_touch_probe_and_kmod_cfg(self) -> None:
        # 1) init.dijun.kmod.cfg preloads peri-dvfs.ko BEFORE start dijun_kmod_loader
        cfg = json.loads(KMOD_CFG.read_text(encoding="utf-8"))
        early = next(j for j in cfg["jobs"] if j["name"] == "early-fs")
        cmds = early["cmds"]
        i_peri = cmds.index("insmod /vendor_dlkm/lib/modules/peri-dvfs.ko")
        i_ldr = cmds.index("start dijun_kmod_loader")
        self.assertLess(i_peri, i_ldr)

        # 2) touch_probe.inc has TT_N_PLAN == 34u and peri_dvfs immediately before perf_actuator
        txt = TOUCH_INC.read_text(encoding="utf-8")
        self.assertRegex(txt, r"#define\s+TT_N_PLAN\s+34u")
        self.assertRegex(txt, r"#define\s+TT_N_GOALS\s+6u")
        entries = re.findall(r'\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*(TT_ROLE_(?:PRE|GOAL))\s*\}', txt)
        self.assertEqual(len(entries), 34)
        names = [e[0] for e in entries]
        self.assertEqual(len(set(names)), 34)
        self.assertEqual(sum(1 for e in entries if e[2] == "TT_ROLE_GOAL"), 6)
        i_p = names.index("peri_dvfs")
        i_pa = names.index("perf_actuator")
        self.assertEqual(i_p + 1, i_pa)
        self.assertEqual(entries[i_p][1], "extra/xring-modules/drivers/clk/peri-dvfs.ko")

    def _make_clean_61870_fixture(self, include_xhee2kvm: bool = True):
        vm = self.mod.EXPECTED_VERMAGIC_61870
        vb: dict[str, bytes] = {}
        vd: dict[str, bytes] = {}
        vn: dict[str, bytes] = {}

        blobs: dict[str, bytes] = {}
        for m in self.mod.ACTIVE_216_BASELINE_61870:
            deps = "peri-dvfs" if m == "perf_actuator" else ""
            blobs[m] = _make_fake_ko(vm, depends=deps, salt=m.encode("ascii"))
        blobs["peri_dvfs"] = _make_fake_ko(vm, depends="xr-clk,xr_vote_mng", salt=b"peri_dvfs")
        blobs["rust_binder"] = _make_fake_ko(vm, salt=b"rust_binder")
        blobs["xhee2kvm"] = _make_fake_ko(vm, salt=b"xhee2kvm_61870")

        vb["lib/modules/6.18.70-4k/extra/xring-modules/drivers/clk/peri-dvfs.ko"] = blobs["peri_dvfs"]
        vb["lib/modules/6.18.70-4k/extra/xring-modules/drivers/perf/perf_actuator/perf-actuator.ko"] = blobs["perf_actuator"]
        vb["lib/dijun_hmos_ipc.ko"] = blobs["dijun_hmos_ipc"]
        vb["lib/dijun_hmos_syscompat.ko"] = blobs["dijun_hmos_syscompat"]
        vb["lib/dijun_wdt_pm_guard.ko"] = blobs["dijun_wdt_pm_guard"]

        for rel in self.mod.VENDOR_13_KO_RELPATHS:
            nm = self.mod.norm_mod(rel)
            vn[rel] = blobs[nm]

        for m in self.mod.ACTIVE_216_BASELINE_61870:
            fn = "perf-actuator.ko" if m == "perf_actuator" else ("xring-xhci-hcd.ko" if m == "xring_xhci_hcd" else f"{m}.ko")
            vd[f"lib/modules/{fn}"] = blobs[m]
        vd["lib/modules/peri-dvfs.ko"] = blobs["peri_dvfs"]
        vd["lib/modules/rust_binder.ko"] = blobs["rust_binder"]
        if include_xhee2kvm:
            vd["lib/modules/xhee2kvm.ko"] = blobs["xhee2kvm"]
        return vb, vd, vn

    def test_09_profile_61870_clean_216_and_ondemand_xhee2kvm_passes(self) -> None:
        vb, vd, vn = self._make_clean_61870_fixture(include_xhee2kvm=True)
        res = self.mod.inspect_closure(
            vboot_kos=vb,
            vdlkm_kos=vd,
            vendor_kos=vn,
            profile="6.18.70",
            require_ondemand_xhee2kvm=True,
        )
        self.assertTrue(res["passed"], res)
        self.assertEqual(res["profile"], "6.18.70")
        self.assertEqual(res["counts"]["active_baseline_total"], 216)
        self.assertEqual(res["counts"]["active_baseline_covered"], 216)
        self.assertEqual(res["counts"]["active_baseline_gaps"], 0)
        self.assertEqual(res["blocker_checks"]["HMK1130_hmos_3ko_covered"], 3)
        self.assertTrue(res["blocker_checks"]["HMK1130_xhee2kvm_in_vdlkm_exact"])
        self.assertEqual(res["blocker_checks"]["HMK1130_xhee2kvm_wrong_partition_hits"], 0)
        self.assertEqual(res["blocker_checks"]["HMK1130_xhee2kvm_autoload_violations"], 0)

    def test_10_profile_61870_missing_new_hmos_3ko_rejected(self) -> None:
        for mod_name in ("dijun_hmos_code_decrypt", "dijun_hmos_ucollection", "dijun_hmos_dubai"):
            with self.subTest(missing=mod_name):
                vb, vd, vn = self._make_clean_61870_fixture(include_xhee2kvm=False)
                del vd[f"lib/modules/{mod_name}.ko"]
                res = self.mod.inspect_closure(
                    vboot_kos=vb, vdlkm_kos=vd, vendor_kos=vn, profile="6.18.70"
                )
                self.assertFalse(res["passed"])
                self.assertIn("ACTIVE_213_GAP", {v["rule"] for v in res["violations"]})
                gap = next(v for v in res["violations"] if v["rule"] == "ACTIVE_213_GAP")
                self.assertIn(mod_name, gap["missing"])

    def test_11_profile_61870_stale_61867_remnant_rejected(self) -> None:
        vb, vd, vn = self._make_clean_61870_fixture(include_xhee2kvm=True)
        vd["lib/modules/dijun_hmos_dubai.ko"] = _make_fake_ko(
            self.mod.EXPECTED_VERMAGIC_DEFAULT, salt=b"stale_61867"
        )
        res = self.mod.inspect_closure(
            vboot_kos=vb, vdlkm_kos=vd, vendor_kos=vn, profile="6.18.70", require_ondemand_xhee2kvm=True
        )
        self.assertFalse(res["passed"])
        rules = {v["rule"] for v in res["violations"]}
        self.assertIn("KB5-P0-BLK3_LEGACY", rules)
        self.assertIn("VERMAGIC_MISMATCH", rules)

    def test_12_xhee2kvm_missing_wrong_partition_and_autoload_rejected(self) -> None:
        import tempfile

        # 1. Missing xhee2kvm.ko when --require-ondemand-xhee2kvm is enabled
        vb, vd, vn = self._make_clean_61870_fixture(include_xhee2kvm=False)
        res_miss = self.mod.inspect_closure(
            vboot_kos=vb, vdlkm_kos=vd, vendor_kos=vn, profile="6.18.70", require_ondemand_xhee2kvm=True
        )
        self.assertFalse(res_miss["passed"])
        self.assertIn("HMK1130_XHEE2KVM_MISSING", {v["rule"] for v in res_miss["violations"]})

        # 2. xhee2kvm.ko placed in vendor_boot or vendor or wrong vendor_dlkm subpath
        for bad_part, bad_rel in (
            ("vendor_boot", "lib/modules/xhee2kvm.ko"),
            ("vendor", "lib/modules/dijun/xhee2kvm.ko"),
            ("vendor_dlkm", "lib/modules/extra/xhee2kvm.ko"),
        ):
            with self.subTest(bad_part=bad_part, bad_rel=bad_rel):
                vb2, vd2, vn2 = self._make_clean_61870_fixture(include_xhee2kvm=False)
                blob = _make_fake_ko(self.mod.EXPECTED_VERMAGIC_61870, salt=b"xhee_bad")
                if bad_part == "vendor_boot":
                    vb2[bad_rel] = blob
                elif bad_part == "vendor":
                    vn2[bad_rel] = blob
                else:
                    vd2[bad_rel] = blob
                res_bad = self.mod.inspect_closure(
                    vboot_kos=vb2, vdlkm_kos=vd2, vendor_kos=vn2, profile="6.18.70"
                )
                self.assertFalse(res_bad["passed"])
                self.assertIn("HMK1130_XHEE2KVM_WRONG_PARTITION", {v["rule"] for v in res_bad["violations"]})

        # 3. Synthetic dijun_kmod_loader.c with xhee2kvm in k_stage2_mods[] or k_late_otg_mods[]
        nvme_base = Path.home() / ".cache/paeonia-tmp/hmk1130-b1-build"
        nvme_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="kb5_xhee_aut_", dir=str(nvme_base)) as td:
            for label, body in (
                (
                    "stage2",
                    'static const struct kmod_spec k_stage2_mods[] = { { 0, "xhee2kvm", "xhee2kvm.ko", "", 0 }, };\n'
                    'static const struct kmod_spec k_late_otg_mods[] = { { 11, "xring_xhci_hcd", "xring-xhci-hcd.ko", "", 0 }, };\n',
                ),
                (
                    "late_otg",
                    'static const struct kmod_spec k_stage2_mods[] = { { 0, "dse", "dse.ko", "", 0 }, };\n'
                    'static const struct kmod_spec k_late_otg_mods[] = { { 11, "xhee2kvm", "xhee2kvm.ko", "", 0 }, };\n',
                ),
            ):
                fake_c = Path(td) / f"bad_{label}.c"
                fake_c.write_text(body, encoding="utf-8")
                vb3, vd3, vn3 = self._make_clean_61870_fixture(include_xhee2kvm=True)
                res_aut = self.mod.inspect_closure(
                    vboot_kos=vb3, vdlkm_kos=vd3, vendor_kos=vn3,
                    profile="6.18.70", require_ondemand_xhee2kvm=True, kmod_loader_c=fake_c,
                )
                self.assertFalse(res_aut["passed"])
                self.assertIn("HMK1130_XHEE2KVM_AUTOLOAD_VIOLATION", {v["rule"] for v in res_aut["violations"]})

        # 4. xhee2kvm injected into active_baseline must be rejected
        vb4, vd4, vn4 = self._make_clean_61870_fixture(include_xhee2kvm=True)
        res_bl = self.mod.inspect_closure(
            vboot_kos=vb4, vdlkm_kos=vd4, vendor_kos=vn4,
            profile="6.18.70",
            active_baseline=self.mod.ACTIVE_216_BASELINE_61870 + ("xhee2kvm",),
        )
        self.assertFalse(res_bl["passed"])
        self.assertIn("HMK1130_XHEE2KVM_IN_ACTIVE_BASELINE", {v["rule"] for v in res_bl["violations"]})


        # 6. P2-1: Fail-Closed when --require-ondemand-xhee2kvm cannot locate kmod_loader_c
        vb6, vd6, vn6 = self._make_clean_61870_fixture(include_xhee2kvm=True)
        missing_c = Path("/nonexistent_hmk1130_path/dijun_kmod_loader.c")
        res6 = self.mod.inspect_closure(
            vboot_kos=vb6, vdlkm_kos=vd6, vendor_kos=vn6, profile="6.18.70",
            require_ondemand_xhee2kvm=True, kmod_loader_c=missing_c,
        )
        self.assertFalse(res6["passed"])
        self.assertIn("HMK1130_XHEE2KVM_AUTOLOAD_VIOLATION", {v["rule"] for v in res6["violations"]})

        orig_def = self.mod.DEFAULT_KMOD_LOADER_C
        try:
            self.mod.DEFAULT_KMOD_LOADER_C = missing_c
            res7 = self.mod.inspect_closure(
                vboot_kos=vb6, vdlkm_kos=vd6, vendor_kos=vn6, profile="6.18.70",
                require_ondemand_xhee2kvm=True, kmod_loader_c=None,
            )
        finally:
            self.mod.DEFAULT_KMOD_LOADER_C = orig_def
        self.assertFalse(res7["passed"])
        self.assertIn("HMK1130_XHEE2KVM_AUTOLOAD_VIOLATION", {v["rule"] for v in res7["violations"]})


if __name__ == "__main__":
    unittest.main(verbosity=2)
