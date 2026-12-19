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


if __name__ == "__main__":
    unittest.main(verbosity=2)
