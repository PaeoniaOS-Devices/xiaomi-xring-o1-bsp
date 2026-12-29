#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Anti-regression tests for disabling oeminfo_nvme_server and stripping
dfx/rrecord/oeminfo/nvme//dev/nve0/sdd19 residue from vendor & system ueventd.config.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

TEST_DIR = Path(__file__).resolve().parent
BSP_ROOT = TEST_DIR.parents[2]
OEMINFO_TOOL = BSP_ROOT / "bsp/perf-standby/scripts/patch_oeminfo_nvme_cfg.py"
BUILD_00C = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
UEV_O1 = BSP_ROOT / "bsp/perf-standby/configs/00c/ueventd.O1_asic.cfg"
VENDOR_UEV = BSP_ROOT / "bsp/r3p5-track-c-typec-otg/configs/vendor_ueventd.config"
SYSTEM_UEV = BSP_ROOT / "bsp/r3p5-track-c-typec-otg/configs/system_ueventd.config"
VENDOR_UEV_TOOL = BSP_ROOT / "bsp/paeonia-linux/tools/patch_vendor_ueventd_b46.py"
DONOR_MERGERS = BSP_ROOT / "bsp/donor-130-rebase/scripts/donor130_s2_text_mergers.py"
MHCSERVER_CFG = BSP_ROOT / "bsp/typec-charging/src/vb/vb_src/mhc/mhcserver.cfg"
TMP_ROOT = Path.home() / ".cache/paeonia-tmp"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


OEM_MOD = _load_mod("_test_patch_oeminfo_nvme_cfg", OEMINFO_TOOL)
BUILD_MOD = _load_mod("_test_build_00c_oeminfo", BUILD_00C)
VND_TOOL = _load_mod("_test_patch_vendor_ueventd_b46", VENDOR_UEV_TOOL)
MERGERS = _load_mod("_test_donor130_s2_text_mergers", DONOR_MERGERS)

SAMPLE_B44_OEMINFO = json.dumps(
    {
        "jobs": [
            {
                "name": "early-fs",
                "cmds": [
                    "wait /dev/block/by-name/proinfo",
                    "mkdir /dev/oeminfo 0750 oeminfo_nvme_server oeminfo_nvme_server",
                    "start oeminfo_nvme_server",
                ],
            }
        ],
        "services": [
            {
                "name": "oeminfo_nvme_server",
                "path": ["/vendor/bin/oeminfo_nvme_server"],
                "uid": "oeminfo_nvme_server",
                "gid": [
                    "oeminfo_nvme_server",
                    "readproc",
                    "hicrypto_server",
                    "efuse_server",
                ],
                "secon": "u:r:oeminfo_nvme:s0",
                "caps": ["CHOWN"],
            }
        ],
    },
    indent=4,
) + "\n"

SAMPLE_DONOR_OEMINFO = json.dumps(
    {
        "jobs": [
            {
                "name": "early-fs",
                "cmds": [
                    "wait /dev/block/by-name/oeminfo",
                    "wait /dev/block/by-name/nvme",
                    "wait /dev/nve0",
                    "chown oeminfo_nvme_server system /dev/nve0",
                    "mkdir /dev/oeminfo 0750 oeminfo_nvme_server oeminfo_nvme_server",
                    "start oeminfo_nvme_server",
                ],
            },
            {
                "name": "post-fs-data",
                "cmds": [
                    "chmod 0660 /dev/unrelated_keep",
                ],
            },
        ],
        "services": [
            {
                "name": "oeminfo_nvme_server",
                "path": ["/vendor/bin/oeminfo_nvme_server"],
                "uid": "oeminfo_nvme_server",
                "gid": ["oeminfo_nvme_server"],
                "secon": "u:r:oeminfo_nvme:s0",
                "critical": [0, 500, 50],
            }
        ],
    },
    indent=4,
) + "\n"


class TestOeminfoNvmeAndUeventdCleanup(unittest.TestCase):
    def setUp(self) -> None:
        TMP_ROOT.mkdir(parents=True, exist_ok=True)
        self._td = tempfile.TemporaryDirectory(prefix="oeminfo-uev-test-", dir=str(TMP_ROOT))
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_01_patch_b44_and_donor_shapes_match_mhcserver_and_idempotent(self) -> None:
        mhc = json.loads(MHCSERVER_CFG.read_text(encoding="utf-8"))
        mhc_svc = mhc["services"][0]

        for label, sample, exp_removed in (
            ("b44", SAMPLE_B44_OEMINFO, 3),
            ("donor", SAMPLE_DONOR_OEMINFO, 6),
        ):
            with self.subTest(shape=label):
                pre = OEM_MOD.verify_oeminfo_nvme_cfg_text(sample)
                self.assertFalse(pre["ok"])
                p1, meta1 = OEM_MOD.patch_oeminfo_nvme_cfg_text(sample)
                self.assertTrue(meta1["changed"])
                self.assertEqual(meta1["removed_cmds_count"], exp_removed)
                self.assertIn("early-fs", meta1["dropped_jobs"])
                self.assertEqual(meta1["updated_services"], ["oeminfo_nvme_server"])
                self.assertTrue(meta1["verify"]["ok"])

                doc = json.loads(p1)
                svc = doc["services"][0]
                for k in ("start-mode", "disabled", "once"):
                    self.assertEqual(svc[k], mhc_svc[k])
                    self.assertIs(type(svc[k]), type(mhc_svc[k]))
                self.assertNotIn("critical", svc)
                if label == "b44":
                    self.assertEqual(doc["jobs"], [])
                else:
                    self.assertEqual(doc["jobs"], [{"name": "post-fs-data", "cmds": ["chmod 0660 /dev/unrelated_keep"]}])

                p2, meta2 = OEM_MOD.patch_oeminfo_nvme_cfg_text(p1)
                self.assertEqual(p1, p2)
                self.assertFalse(meta2["changed"])
                self.assertEqual(meta2["removed_cmds_count"], 0)
                self.assertEqual(meta2["sha256_after"], meta1["sha256_after"])

    def test_02_empty_services_variant_accepted_and_idempotent(self) -> None:
        empty_cfg = json.dumps({"jobs": [], "services": []}, indent=4) + "\n"
        res = OEM_MOD.verify_oeminfo_nvme_cfg_text(empty_cfg)
        self.assertTrue(res["ok"])
        p1, meta = OEM_MOD.patch_oeminfo_nvme_cfg_text(empty_cfg)
        self.assertEqual(p1, empty_cfg)
        self.assertFalse(meta["changed"])

    def test_03_fail_closed_negatives_and_symlink_ban(self) -> None:
        base_ok, _ = OEM_MOD.patch_oeminfo_nvme_cfg_text(SAMPLE_B44_OEMINFO)
        base_doc = json.loads(base_ok)

        bad_cmds = [
            "start oeminfo_nvme_server",
            "reset oeminfo_nvme_server",
            "exec /vendor/bin/oeminfo_nvme_server",
            "syncexec /vendor/bin//oeminfo_nvme_server",
            "exec /system/bin/sh -c '/vendor/bin/oeminfo_nvme_server'",
            "wait /dev/block/by-name/proinfo",
            "wait /dev/block/by-name/oeminfo",
            "wait /dev/block//by-name/oeminfo",
            "wait //dev/block/./by-name/oeminfo/",
            "wait /dev/block/by-name/nvme",
            "wait /dev/block//by-name/nvme/",
            "wait /dev/nve0",
            "wait /dev//nve0/",
            "chown oeminfo_nvme_server system /dev/nve0",
            "chown oeminfo_nvme_server system /dev//nve0/",
            "mkdir /dev/oeminfo 0750 oeminfo_nvme_server oeminfo_nvme_server",
            "mkdir /dev//oeminfo/ 0750 oeminfo_nvme_server oeminfo_nvme_server",
            "symlink /dev/block/by-name/proinfo /dev/block/by-name/oeminfo",
            "symlink /dev/block/by-name/proinfo /dev/block/by-name/oeminfo/",
            "exec /system/bin/ln -s /dev/block/by-name/proinfo /dev/block/by-name/oeminfo",
            "syncexec ln -sf /dev/block/by-name/proinfo /dev/block//by-name/oeminfo/",
            "exec /system/bin/sh -c 'ln -s /dev/block/by-name/proinfo /dev/block/by-name/oeminfo/'",
        ]
        for cmd in bad_cmds:
            with self.subTest(cmd=cmd):
                d = json.loads(base_ok)
                d["jobs"] = [{"name": "early-fs", "cmds": [cmd]}]
                v = OEM_MOD.verify_oeminfo_nvme_cfg_text(json.dumps(d))
                self.assertFalse(v["ok"], f"Verifier failed to reject {cmd!r}")

        # Patcher must strip reset/exec/normalized waits and refuse symlink/ln/exec-ln targeting oeminfo
        for sym_cmd in (
            "symlink /dev/block/by-name/proinfo /dev/block/by-name/oeminfo",
            "symlink /dev/block/by-name/proinfo /dev/block/by-name/oeminfo/",
            "exec /system/bin/ln -s /dev/block/by-name/proinfo /dev/block/by-name/oeminfo",
            "syncexec /system/bin/sh -c 'ln -s /dev/block/by-name/proinfo /dev/block//by-name/oeminfo/'",
        ):
            sym_doc = json.loads(base_ok)
            sym_doc["jobs"] = [{"name": "early-fs", "cmds": [sym_cmd]}]
            with self.assertRaises(ValueError, msg=sym_cmd):
                OEM_MOD.patch_oeminfo_nvme_cfg_text(json.dumps(sym_doc))

        # Patcher must strip reset, exec/syncexec launching oeminfo_nvme_server, and normalized paths
        bypass_doc = json.loads(base_ok)
        bypass_doc["jobs"] = [
            {
                "name": "early-fs",
                "cmds": [
                    "reset oeminfo_nvme_server",
                    "exec /vendor/bin//oeminfo_nvme_server",
                    "syncexec /vendor/bin/oeminfo_nvme_server",
                    "wait /dev/block//by-name/oeminfo/",
                ],
            }
        ]
        bp_text, bp_meta = OEM_MOD.patch_oeminfo_nvme_cfg_text(json.dumps(bypass_doc))
        self.assertEqual(bp_meta["removed_cmds_count"], 4)
        self.assertEqual(json.loads(bp_text)["jobs"], [])

        # Patcher must reject non-string cmds element with ValueError
        nonstr_doc = json.loads(base_ok)
        nonstr_doc["jobs"] = [{"name": "early-fs", "cmds": [123]}]
        with self.assertRaises(ValueError):
            OEM_MOD.patch_oeminfo_nvme_cfg_text(json.dumps(nonstr_doc))
        self.assertFalse(OEM_MOD.verify_oeminfo_nvme_cfg_text(json.dumps(nonstr_doc))["ok"])

        # Disabled/once/start-mode/critical/ondemand invariants
        for mutator in (
            lambda s: s.update({"disabled": 0}),
            lambda s: s.update({"disabled": True}),
            lambda s: s.update({"once": 0}),
            lambda s: s.update({"once": True}),
            lambda s: s.update({"start-mode": "boot"}),
            lambda s: s.update({"critical": [0, 500, 50]}),
            lambda s: s.update({"ondemand": True}),
            lambda s: s.update({"ondemand": 1}),
            lambda s: s.update({"ondemand": "true"}),
            lambda s: s.update({"ondemand": 0}),
        ):
            d = json.loads(json.dumps(base_doc))
            mutator(d["services"][0])
            v = OEM_MOD.verify_oeminfo_nvme_cfg_text(json.dumps(d))
            self.assertFalse(v["ok"], f"Expected FAIL for {d['services'][0]}")
            self.assertFalse(v["service_disabled"])

        # Patcher must strip ondemand even when disabled=1 already
        od_doc = json.loads(json.dumps(base_doc))
        od_doc["services"][0]["ondemand"] = True
        od_patched, od_meta = OEM_MOD.patch_oeminfo_nvme_cfg_text(json.dumps(od_doc))
        self.assertTrue(od_meta["changed"])
        self.assertNotIn("ondemand", json.loads(od_patched)["services"][0])
        self.assertTrue(OEM_MOD.verify_oeminfo_nvme_cfg_text(od_patched)["ok"])

        # Duplicate service names (case-insensitive) rejected by BOTH verifier and patcher
        dup_svc_doc = json.loads(json.dumps(base_doc))
        dup_svc_doc["services"].append(
            {
                "name": "OEMINFO_NVME_SERVER",
                "path": ["/vendor/bin/oeminfo_nvme_server"],
                "start-mode": "boot",
                "disabled": 0,
                "once": 0,
            }
        )
        v_dup_svc = OEM_MOD.verify_oeminfo_nvme_cfg_text(json.dumps(dup_svc_doc))
        self.assertFalse(v_dup_svc["ok"])
        self.assertFalse(v_dup_svc["service_disabled"])
        with self.assertRaises(ValueError):
            OEM_MOD.patch_oeminfo_nvme_cfg_text(json.dumps(dup_svc_doc))

        # Case-variant or alias service executing /vendor/bin/oeminfo_nvme_server (with // or /./)
        for alias_svc in (
            {"name": "OEMINFO_NVME_SERVER", "path": ["/vendor/bin/other"]},
            {"name": "oeminfo_alias", "path": ["/vendor/bin//./oeminfo_nvme_server"]},
        ):
            ad = {"jobs": [], "services": [alias_svc]}
            va = OEM_MOD.verify_oeminfo_nvme_cfg_text(json.dumps(ad))
            self.assertFalse(va["ok"], f"Alias not rejected: {alias_svc}")
            self.assertFalse(va["service_disabled"])
            ap, am = OEM_MOD.patch_oeminfo_nvme_cfg_text(json.dumps(ad))
            self.assertTrue(am["verify"]["ok"])
            self.assertEqual(json.loads(ap)["services"][0]["disabled"], 1)

        # Invalid JSON and missing services must report service_disabled=False
        for broken in ("{not-json", json.dumps({"jobs": []})):
            vb = OEM_MOD.verify_oeminfo_nvme_cfg_text(broken)
            self.assertFalse(vb["ok"])
            self.assertFalse(vb["service_disabled"])

        # Duplicate JSON key & forbidden middle-dot
        dup_json = '{"jobs": [], "jobs": [], "services": []}\n'
        v_dup = OEM_MOD.verify_oeminfo_nvme_cfg_text(dup_json)
        self.assertFalse(v_dup["ok"])
        self.assertFalse(v_dup["service_disabled"])
        with self.assertRaises(ValueError):
            OEM_MOD.patch_oeminfo_nvme_cfg_text(dup_json)

        for md in ("\u00b7", "\u30fb"):
            with_md = base_ok + f"  {md}"
            v_md = OEM_MOD.verify_oeminfo_nvme_cfg_text(with_md)
            self.assertFalse(v_md["ok"])
            self.assertFalse(v_md["service_disabled"])
            with self.assertRaises(ValueError):
                OEM_MOD.patch_oeminfo_nvme_cfg_text(with_md)

    def test_04_cli_modes_and_symlink_reject(self) -> None:
        src = self.tmp / "oeminfo_nvme.cfg"
        out = self.tmp / "oeminfo_nvme.patched.cfg"
        src.write_text(SAMPLE_B44_OEMINFO, encoding="utf-8")

        r_pre = subprocess.run(
            [sys.executable, "-B", str(OEMINFO_TOOL), "--input", str(src), "--verify-only", "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_pre.returncode, 1)
        self.assertFalse(json.loads(r_pre.stdout)["ok"])

        r_out = subprocess.run(
            [sys.executable, "-B", str(OEMINFO_TOOL), "--input", str(src), "--output", str(out), "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_out.returncode, 0, r_out.stderr)
        m1 = json.loads(r_out.stdout)
        self.assertTrue(m1["changed"])

        r_post = subprocess.run(
            [sys.executable, "-B", str(OEMINFO_TOOL), "--input", str(out), "--verify-only"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_post.returncode, 0, r_post.stderr)
        self.assertIn("OEMINFO_NVME_CFG_GATE=PASS", r_post.stdout)

        r_ip = subprocess.run(
            [sys.executable, "-B", str(OEMINFO_TOOL), "--input", str(out), "--in-place", "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_ip.returncode, 0, r_ip.stderr)
        self.assertFalse(json.loads(r_ip.stdout)["changed"])

        sym_in = self.tmp / "sym_in.cfg"
        os.symlink(src, sym_in)
        self.assertNotEqual(
            subprocess.run(
                [sys.executable, "-B", str(OEMINFO_TOOL), "--input", str(sym_in), "--verify-only"],
                capture_output=True, check=False,
            ).returncode,
            0,
        )

        # Direct symlink --output and ancestor symlink directory for both --input and --output
        sym_out = self.tmp / "sym_out.cfg"
        os.symlink(out, sym_out)
        self.assertNotEqual(
            subprocess.run(
                [sys.executable, "-B", str(OEMINFO_TOOL), "--input", str(src), "--output", str(sym_out)],
                capture_output=True, check=False,
            ).returncode,
            0,
        )

        real_dir = self.tmp / "real_dir"
        real_dir.mkdir()
        (real_dir / "sub").mkdir()
        (real_dir / "sub/in.cfg").write_text(SAMPLE_B44_OEMINFO, encoding="utf-8")
        sym_anc = self.tmp / "sym_anc"
        os.symlink(real_dir, sym_anc)

        self.assertNotEqual(
            subprocess.run(
                [sys.executable, "-B", str(OEMINFO_TOOL), "--input", str(sym_anc / "sub/in.cfg"), "--verify-only"],
                capture_output=True, check=False,
            ).returncode,
            0,
        )

        escaped_target = real_dir / "escape_sub/out.cfg"
        self.assertNotEqual(
            subprocess.run(
                [sys.executable, "-B", str(OEMINFO_TOOL), "--input", str(src), "--output", str(sym_anc / "escape_sub/out.cfg")],
                capture_output=True, check=False,
            ).returncode,
            0,
        )
        self.assertFalse(escaped_target.exists())
        self.assertFalse((real_dir / "escape_sub").exists())

    def test_05_build_00c_wiring_and_merge_vendor_ueventd_residue_guard(self) -> None:
        build_src = BUILD_00C.read_text(encoding="utf-8")
        self.assertIn("patch_oeminfo_nvme_cfg_text(", build_src)
        self.assertIn('os.path.join(_SCRIPT_DIR, "patch_oeminfo_nvme_cfg.py")', build_src)
        self.assertEqual(BUILD_MOD.FORBIDDEN_VENDOR_UEVENTD_DEVS, VND_TOOL.FORBIDDEN_RESIDUE_DEVS)
        standalone, _ = OEM_MOD.patch_oeminfo_nvme_cfg_text(SAMPLE_B44_OEMINFO)
        self.assertEqual(BUILD_MOD.patch_oeminfo_nvme_cfg_text(SAMPLE_B44_OEMINFO), standalone)

        o1_txt = UEV_O1.read_text(encoding="utf-8")
        dirty_donor = (
            "[device]\n"
            "/dev/dec 0660 0 1000\n"
            "/dev/block/by-name/dfx 0660 0 0\n"
            "  /dev/block/by-name/rrecord\t0660 0 0\n"
            "/dev/block/by-name/oeminfo 0660 oeminfo_nvme_server oeminfo_nvme_server\n"
            "/dev/block/by-name/nvme 0660 root oeminfo_nvme_server\n"
            "/dev/block/by-name/nvmem 0660 0 1000\n"
            "/dev/nve0 0660 oeminfo_nvme_server system\n"
            "/dev/dev_nve0 0664 0 3090\n"
            "/dev/hisi_mdfx 0660 3036 3036\n"
            "[firmware]\n"
            "/dev/block/by-name/dfx 0660 0 0\n"
        )
        merged = BUILD_MOD.merge_vendor_ueventd_config(dirty_donor, o1_txt)
        for forb in BUILD_MOD.FORBIDDEN_VENDOR_UEVENTD_DEVS:
            self.assertNotIn(forb + " ", merged)
            self.assertNotIn(forb + "\t", merged)
        self.assertIn("/dev/block/by-name/nvmem 0660 0 1000", merged)
        self.assertIn("/dev/block/by-name/proinfo 0660 0 1000", merged)
        self.assertIn("/dev/dma_heap/system 0666 3070 3070", merged)
        self.assertIn("/dev/dma_heap/system-uncached 0666 3070 3070", merged)
        self.assertIn("/dev/mali0 0666 1000 1003", merged)
        self.assertIn("/dev/dec 0666 0 1000", merged)
        self.assertIn("/dev/dev_nve0 0664 0 3090", merged)
        self.assertIn("/dev/hisi_mdfx 0660 3036 3036", merged)

        # Negative: residue injected inside ueventd_o1 must fail closed
        bad_o1 = o1_txt + "/dev/block/by-name/dfx 0660 0 0\n"
        with self.assertRaises(ValueError):
            BUILD_MOD.merge_vendor_ueventd_config("[device]\n/dev/null 0666 0 0\n", bad_o1)

    def test_06_repo_configs_contracts_gid_preserved_and_no_middot(self) -> None:
        vnd_txt = VENDOR_UEV.read_text(encoding="utf-8")
        sys_txt = SYSTEM_UEV.read_text(encoding="utf-8")
        for forb in VND_TOOL.FORBIDDEN_RESIDUE_DEVS:
            self.assertNotIn(forb + " ", vnd_txt)
            self.assertNotIn(forb + "\t", vnd_txt)
        for req in (
            "/dev/dma_heap/system 0666 3070 3070",
            "/dev/dma_heap/system-uncached 0666 3070 3070",
            "/dev/mali0 0666 1000 1003",
            "/dev/dec 0666 0 1000",
            "/dev/block/by-name/proinfo 0660 0 1000",
        ):
            self.assertIn(req, vnd_txt)

        self.assertNotIn("/dev/block/sdd19 ", sys_txt)
        self.assertNotIn("/dev/block/sdd19\t", sys_txt)
        for req in (
            "[device]",
            "/dev/bus/usb/*/* 0660 3023 3023",
            "/dev/block/by-name/misc 0660 update update",
        ):
            self.assertIn(req, sys_txt)

        # Ensure other services' /etc/group gid references remain untouched
        for rel in (
            "bsp/display-vdi/configs/composer_host.cfg",
            "bsp/peripherals/wifi6g-mt6639/configs/wifi_standard.cfg",
        ):
            doc = json.loads((BSP_ROOT / rel).read_text(encoding="utf-8"))
            all_gids = [g for s in doc.get("services", []) for g in (s.get("gid", []) if isinstance(s.get("gid"), list) else [s.get("gid")])]
            self.assertIn("oeminfo_nvme_server", all_gids, f"gid reference unexpectedly removed in {rel}")

        # Zero middle-dot across all modified/added files
        for p in (OEMINFO_TOOL, BUILD_00C, VENDOR_UEV, SYSTEM_UEV, VENDOR_UEV_TOOL, DONOR_MERGERS, Path(__file__)):
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", txt, f"U+00B7 in {p}")
            self.assertNotIn("\u30fb", txt, f"U+30FB in {p}")


def _dry_run_images(vendor_img: Path | None, system_img: Path | None) -> None:
    if vendor_img is not None:
        raw_cfg = subprocess.run(
            ["dump.erofs", "--cat", "--path=/etc/init/oeminfo_nvme.cfg", str(vendor_img)],
            capture_output=True, check=True,
        ).stdout.decode("utf-8")
        c1, mc1 = OEM_MOD.patch_oeminfo_nvme_cfg_text(raw_cfg)
        c2, mc2 = OEM_MOD.patch_oeminfo_nvme_cfg_text(c1)
        assert c1 == c2 and not mc2["changed"] and mc1["verify"]["ok"]

        raw_uev = subprocess.run(
            ["dump.erofs", "--cat", "--path=/etc/ueventd.config", str(vendor_img)],
            capture_output=True, check=True,
        ).stdout.decode("utf-8")
        # 1) Direct b000046 patcher on raw b000044-r5 vendor_b:/etc/ueventd.config fails closed
        #    if legacy /dev/dec 0660 0 1000 is still present (never weaken /dev/dec guard).
        dec_upgraded = raw_uev.replace("/dev/dec 0660 0 1000", "/dev/dec 0666 0 1000")
        u1, mu1 = VND_TOOL.patch_ueventd_text(dec_upgraded)
        u2, mu2 = VND_TOOL.patch_ueventd_text(u1)
        assert u1 == u2 and not mu2["changed"] and mu1["verify"]["ok"]
        assert mu1["removed_count"] >= 5, f"Expected >=5 residue removals, got {mu1}"

        # 2) Full build_00c merge -> patch_vendor_ueventd_b46 pipeline on raw image
        o1_txt = UEV_O1.read_text(encoding="utf-8")
        merged = BUILD_MOD.merge_vendor_ueventd_config(raw_uev, o1_txt)
        m1, mm1 = VND_TOOL.patch_ueventd_text(merged)
        m2, mm2 = VND_TOOL.patch_ueventd_text(m1)
        assert m1 == m2 and not mm2["changed"] and mm1["verify"]["ok"]
        assert mm1["verify"]["forbidden_hits"] == []
        print(
            f"DRYRUN_VENDOR_IMG=PASS cfg_removed={mc1['removed_cmds_count']} "
            f"direct_uev_removed={mu1['removed_count']} direct_uev_inserted={mu1['inserted_count']} "
            f"pipeline_uev_removed={mm1['removed_count']} pipeline_uev_inserted={mm1['inserted_count']}"
        )

    if system_img is not None:
        raw_sys = subprocess.run(
            ["dump.erofs", "--cat", "--path=/system/etc/ueventd.config", str(system_img)],
            capture_output=True, check=True,
        ).stdout.decode("utf-8")

        def _count_dev_tok(text: str, target: str) -> int:
            cnt = 0
            for ln in text.splitlines():
                st = ln.strip()
                if not st or st.startswith("#") or (st.startswith("[") and st.endswith("]")):
                    continue
                if st.split()[0] == target:
                    cnt += 1
            return cnt

        sdd19_before = _count_dev_tok(raw_sys, "/dev/block/sdd19")
        s1 = MERGERS.merge_ueventd_config(raw_sys)
        s2 = MERGERS.merge_ueventd_config(s1)
        sdd19_after = _count_dev_tok(s1, "/dev/block/sdd19")
        sdd19_removed = sdd19_before - sdd19_after
        assert s1 == s2 and sdd19_after == 0, (
            f"sdd19 cleanup failed: before={sdd19_before} after={sdd19_after} idempotent={s1 == s2}"
        )
        assert sdd19_before >= 1, f"Expected system_b.img to contain /dev/block/sdd19, got {sdd19_before}"
        print(
            f"DRYRUN_SYSTEM_IMG=PASS sdd19_before={sdd19_before} "
            f"sdd19_after={sdd19_after} sdd19_removed={sdd19_removed} idempotent=true"
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vendor-img", type=Path, default=None)
    ap.add_argument("--system-img", type=Path, default=None)
    args, rest = ap.parse_known_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestOeminfoNvmeAndUeventdCleanup)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    if not res.wasSuccessful():
        return 1
    _dry_run_images(args.vendor_img, args.system_img)
    print("OEMINFO_NVME_AND_UEVENTD_CLEANUP_TEST=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
