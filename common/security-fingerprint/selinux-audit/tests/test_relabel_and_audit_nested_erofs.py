#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit & adversarial tests for #12.2 nested EROFS xattr auditor & deterministic relabeler."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tarfile
import unittest
import uuid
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

import relabel_and_audit_nested_erofs as ne  # noqa: E402


def build_test_erofs_from_specs(
    dst_img: Path,
    specs: list[dict],
    work: Path,
    extra_mkfs_flags: list[str] | None = None,
) -> None:
    """Create a real EROFS image via PAX tar -> mkfs.erofs --tar=f."""
    tar_p = work / f"{dst_img.stem}.tar"
    with tarfile.open(tar_p, "w", format=tarfile.PAX_FORMAT, encoding="utf-8", errors="surrogateescape") as tf:
        for sp in specs:
            ti = tarfile.TarInfo(name=sp["name"])
            ti.uid = sp.get("uid", 0)
            ti.gid = sp.get("gid", 0)
            ti.mode = sp.get("mode", 0o755 if sp["type"] == "dir" else 0o644)
            ti.mtime = ne.FIXED_MTIME
            pax = {}
            for pk, pv in sp.get("pax", {}).items():
                if isinstance(pv, bytes):
                    pax[pk] = pv.decode("utf-8", errors="surrogateescape")
                else:
                    pax[pk] = pv
            if "selinux" in sp and sp["selinux"] is not None:
                pax["SCHILY.xattr.security.selinux"] = sp["selinux"]
            if pax:
                ti.pax_headers = pax
            if sp["type"] == "dir":
                ti.type = tarfile.DIRTYPE
                ti.size = 0
                tf.addfile(ti)
            elif sp["type"] == "lnk":
                ti.type = tarfile.SYMTYPE
                ti.linkname = sp["target"]
                ti.size = 0
                tf.addfile(ti)
            elif sp["type"] == "fifo":
                ti.type = tarfile.FIFOTYPE
                ti.size = 0
                tf.addfile(ti)
            elif sp["type"] == "reg":
                data = sp.get("data", b"")
                ti.type = tarfile.REGTYPE
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    u = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"ut.{dst_img.stem}"))
    cmd = [
        str(ne.DEFAULT_MKFS),
        "--tar=f",
        "--workers=4",
        "-zlz4hc,level=6",
        "-Eztailpacking",
        f"-T{ne.FIXED_MTIME}",
        f"-U{u}",
        *(extra_mkfs_flags or []),
        str(dst_img),
        str(tar_p),
    ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)


class TestRelabelAndAuditNestedErofs(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.work = WORKSPACE / ".build_tmp/mainline-final-bsp-merge/ut_nested_erofs"
        if cls.work.exists():
            ne.safe_rmtree(cls.work)
        cls.work.mkdir(parents=True, exist_ok=True)
        cls.fc_rules = ne.load_file_contexts([OUT_ROOT / "cil/vendor_file_contexts.mod12p23.delta"])

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.work.exists():
            ne.safe_rmtree(cls.work)

    def test_01_r3_real_6_nested_erofs_audit_report(self) -> None:
        rep_p = MOD12_OUT_DIR / "r3_nested_erofs_audit.json"
        self.assertTrue(rep_p.is_file(), f"Missing {rep_p}; run scripts/relabel_and_audit_nested_erofs.py first")
        rep = json.loads(rep_p.read_text(encoding="utf-8"))
        self.assertEqual(rep["nested_erofs_count"], 6)
        self.assertEqual(rep["outer_vendor_vpu_bridge_ctx"], "u:object_r:dijun_sidecar_exec:s0")
        self.assertEqual(rep["sidecar_m4_vpu_bridge_ctx"], "u:object_r:dijun_sidecar_exec:s0")
        self.assertTrue(rep["sidecar_m4_vpu_bridge_matches_outer"])
        # Confirm 5 other archives had missing xattrs before and 0 after deterministic relabel
        self.assertGreater(rep["total_missing_xattrs_before"], 1600)
        self.assertEqual(len(rep["archives_relabel_verified"]), 6)
        self.assertEqual(rep["total_missing_xattrs_after_relabel"], 0)
        for rk in rep["archives_relabel_verified"]:
            self.assertTrue(rk["r1_eq_r2"])
            self.assertTrue(rk["post_audit"]["audit_pass"])
            self.assertEqual(rk["post_audit"]["xattr_missing_count"], 0)
            self.assertEqual(rk["post_audit"]["unlabeled_count"], 0)

    def test_02_r3p7_mislabeled_vpu_bridge_detected_and_repaired(self) -> None:
        """Simulate R3.7 Finding #3: sidecar_m4_unified.erofs with vpu_bridge=dijun_sidecar_file:s0."""
        bad_img = self.work / "sidecar_m4_r3p7_bad.erofs"
        fixed_img = self.work / "sidecar_m4_r3p7_fixed.erofs"
        vpu_payload = b"\x7fELF\x02\x01\x01\x00" + b"DIJUN_VPU_BRIDGE_PAYLOAD" * 8
        ril_payload = b"\x7fELF\x02\x01\x01\x00" + b"DIJUN_RIL_BRIDGE_PAYLOAD" * 4
        build_test_erofs_from_specs(
            bad_img,
            [
                {"name": ".", "type": "dir", "mode": 0o755, "selinux": "u:object_r:dijun_sidecar_file:s0"},
                {"name": "vendor", "type": "dir", "mode": 0o755, "selinux": "u:object_r:dijun_sidecar_file:s0"},
                {"name": "vendor/bin", "type": "dir", "mode": 0o755, "gid": 2000, "selinux": "u:object_r:dijun_sidecar_file:s0"},
                {"name": "vendor/bin/dijun_vpu_bridge", "type": "reg", "mode": 0o755, "gid": 2000, "data": vpu_payload, "selinux": "u:object_r:dijun_sidecar_file:s0"},
                {"name": "vendor/bin/dijun_ril_bridge", "type": "reg", "mode": 0o755, "gid": 2000, "data": ril_payload, "selinux": "u:object_r:dijun_ril_bridge_exec:s0"},
                {"name": "vendor/bin/xring_cam_host", "type": "reg", "mode": 0o755, "gid": 2000, "data": b"\x7fELF_CAM", "selinux": "u:object_r:dijun_cam_host_exec:s0"},
                {"name": "vendor/bin/dijun_sidecar_thermal_stub", "type": "reg", "mode": 0o755, "gid": 2000, "data": b"\x7fELF_THM", "selinux": "u:object_r:dijun_sidecar_thermal_exec:s0"},
                {"name": "vendor/bin/vpu_link", "type": "lnk", "target": "dijun_vpu_bridge", "selinux": "u:object_r:dijun_sidecar_file:s0"},
            ],
            self.work,
        )

        # Before relabel: audit MUST FAIL and pinpoint dijun_vpu_bridge
        before = ne.audit_single_nested_erofs(bad_img, archive_name="sidecar_m4_unified.erofs")
        self.assertFalse(before["audit_pass"])
        self.assertFalse(before["vpu_bridge_aligned"])
        self.assertEqual(before["vpu_bridge_selinux_ctx"], "u:object_r:dijun_sidecar_file:s0")
        self.assertEqual(before["exec_misaligned_count"], 1)
        self.assertEqual(before["exec_misaligned"][0]["path"], "/vendor/bin/dijun_vpu_bridge")

        # Relabel & verify R1 == R2 + fsck.erofs + ErofsOnDiskReader + SHA256
        rk = ne.relabel_erofs_image(
            bad_img, fixed_img, self.fc_rules, self.work,
            archive_name="sidecar_m4_unified.erofs", workers=4, verify_r1_r2=True,
        )
        self.assertTrue(rk["r1_eq_r2"])
        self.assertEqual(rk["relabeled_inodes"], 1)
        self.assertTrue(rk["post_audit"]["audit_pass"])
        self.assertTrue(rk["post_audit"]["vpu_bridge_aligned"])
        self.assertEqual(rk["post_audit"]["vpu_bridge_selinux_ctx"], "u:object_r:dijun_sidecar_exec:s0")
        # Confirm specialized sibling labels preserved intact
        _, entries = ne.enumerate_erofs_entries(fixed_img)
        emap = {e.path: e.selinux_ctx for e in entries}
        self.assertEqual(emap["/vendor/bin/dijun_ril_bridge"], "u:object_r:dijun_ril_bridge_exec:s0")
        self.assertEqual(emap["/vendor/bin/xring_cam_host"], "u:object_r:dijun_cam_host_exec:s0")
        self.assertEqual(emap["/vendor/bin/dijun_sidecar_thermal_stub"], "u:object_r:dijun_sidecar_thermal_exec:s0")

    def test_03_missing_and_unlabeled_xattr_detected_and_repaired(self) -> None:
        raw_img = self.work / "npu_missing_xattr.erofs"
        fixed_img = self.work / "npu_fixed_xattr.erofs"
        build_test_erofs_from_specs(
            raw_img,
            [
                {"name": ".", "type": "dir", "mode": 0o755},
                {"name": "bin", "type": "dir", "mode": 0o755},
                {"name": "bin/npu_helper", "type": "reg", "mode": 0o755, "data": b"\x7fELF_NPU"},
                {"name": "lib64", "type": "dir", "mode": 0o755},
                {"name": "lib64/libvip.so", "type": "reg", "mode": 0o644, "data": b"\x7fELF_SO", "selinux": "u:object_r:unlabeled:s0"},
            ],
            self.work,
        )
        before = ne.audit_single_nested_erofs(raw_img, archive_name="npu_runtime.erofs")
        self.assertFalse(before["audit_pass"])
        self.assertEqual(before["xattr_missing_count"], 4)
        self.assertEqual(before["unlabeled_count"], 1)

        rk = ne.relabel_erofs_image(
            raw_img, fixed_img, self.fc_rules, self.work,
            archive_name="npu_runtime.erofs", workers=4, verify_r1_r2=True,
        )
        self.assertTrue(rk["post_audit"]["audit_pass"])
        self.assertEqual(rk["post_audit"]["xattr_missing_count"], 0)
        self.assertEqual(rk["post_audit"]["unlabeled_count"], 0)
        _, entries = ne.enumerate_erofs_entries(fixed_img)
        emap = {e.path: e.selinux_ctx for e in entries}
        self.assertEqual(emap["/bin/npu_helper"], "u:object_r:dijun_sidecar_exec:s0")
        self.assertEqual(emap["/lib64/libvip.so"], "u:object_r:vendor_lib_file:s0")

    def test_04_erofs_ondisk_reader_shared_inline_long_prefix_and_extended_64b_inodes(self) -> None:
        """Stress ErofsOnDiskReader against shared xattrs (-x0), multi-xattr, long prefix, and 64B extended inodes (uid>65535)."""
        stress_img = self.work / "xattr_stress.erofs"
        specs = [
            {"name": ".", "type": "dir", "mode": 0o755, "selinux": "u:object_r:dijun_sidecar_file:s0"},
            {"name": "bin", "type": "dir", "mode": 0o755, "selinux": "u:object_r:dijun_sidecar_file:s0"},
            # Extended 64B inode forced by uid=100001 (> uint16_t max) + multiple xattrs on same inode
            {
                "name": "bin/ext64_multi_xattr",
                "type": "reg",
                "mode": 0o755,
                "uid": 100001,
                "gid": 100002,
                "data": b"\x7fELF_EXT64",
                "selinux": "u:object_r:dijun_sidecar_exec:s0",
                "pax": {"SCHILY.xattr.user.dijun_meta": "verified_ok"},
            },
        ]
        # Add 6 files sharing the same xattr so mkfs.erofs -x0 puts it in shared xattr table!
        for idx in range(6):
            specs.append({
                "name": f"bin/shared_{idx}",
                "type": "reg",
                "mode": 0o755,
                "uid": 0,
                "gid": 2000,
                "data": f"SHARED_FILE_{idx}".encode(),
                "selinux": "u:object_r:dijun_sidecar_exec:s0",
            })

        build_test_erofs_from_specs(
            stress_img,
            specs,
            self.work,
            extra_mkfs_flags=["-x0", "--xattr-prefix=security."],
        )
        sb, entries = ne.enumerate_erofs_entries(stress_img)
        self.assertGreaterEqual(sb["long_xattr_prefix_count"], 1, "Expected long xattr prefix in superblock")
        emap = {e.path: e for e in entries}
        ext_e = emap["/bin/ext64_multi_xattr"]
        self.assertEqual(ext_e.uid, 100001)
        self.assertEqual(ext_e.gid, 100002)
        self.assertEqual(ext_e.selinux_ctx, "u:object_r:dijun_sidecar_exec:s0")
        self.assertEqual(ext_e.xattrs.get("user.dijun_meta"), "verified_ok")
        for idx in range(6):
            se = emap[f"/bin/shared_{idx}"]
            self.assertEqual(se.selinux_ctx, "u:object_r:dijun_sidecar_exec:s0")

    def test_05_versioned_so_retired_label_filetype_fc_binary_xattr_and_release_profile(self) -> None:
        """Verify versioned *.so.15 (0755), retired probe stripping, file_contexts -d/--, binary xattr, FIFO, and --profile release."""
        fc_tmp = self.work / "typed_fc.txt"
        fc_tmp.write_text(
            "/vendor/sidecar_npu/special -d u:object_r:vendor_etc_file:s0\n"
            "/vendor/sidecar_npu/special -- u:object_r:dijun_sidecar_data_file:s0\n",
            encoding="utf-8",
        )
        typed_rules = ne.load_file_contexts([fc_tmp])
        self.assertEqual(ne.lookup_file_context(typed_rules, "/vendor/sidecar_npu/special", ftype="dir")[0], "u:object_r:vendor_etc_file:s0")
        self.assertEqual(ne.lookup_file_context(typed_rules, "/vendor/sidecar_npu/special", ftype="reg")[0], "u:object_r:dijun_sidecar_data_file:s0")

        # 20-byte non-UTF8 VFS v2 security.capability binary xattr (contains 0xff, 0x00, 0x80)
        raw_cap = b"\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\xff\x80\x00\x00\x00\x00\x00\x00"
        src_img = self.work / "adv_nested_src.erofs"
        dst_img = self.work / "adv_nested_rel.erofs"
        build_test_erofs_from_specs(
            src_img,
            [
                {"name": ".", "type": "dir", "mode": 0o755, "selinux": "u:object_r:dijun_sidecar_file:s0"},
                {"name": "lib64", "type": "dir", "mode": 0o755},
                # Executable-mode versioned .so.15 MUST be labeled vendor_lib_file, NOT dijun_sidecar_exec!
                {"name": "lib64/libgallium.so.15", "type": "reg", "mode": 0o755, "data": b"\x7fELF_SO15" * 16},
                {"name": "bin", "type": "dir", "mode": 0o755},
                # Retired dijun_selinux_probe_exec MUST be caught and stripped on relabel!
                {
                    "name": "bin/legacy_helper",
                    "type": "reg",
                    "mode": 0o755,
                    "data": b"\x7fELF_BIN" * 16,
                    "selinux": "u:object_r:dijun_selinux_probe_exec:s0",
                    "pax": {"SCHILY.xattr.security.capability": raw_cap},
                },
                {"name": "special", "type": "dir", "mode": 0o755},
                {"name": "pipe0", "type": "fifo", "mode": 0o640},
            ],
            self.work,
        )

        before = ne.audit_single_nested_erofs(src_img, archive_name="npu_runtime.erofs")
        self.assertFalse(before["audit_pass"])
        self.assertEqual(before["retired_label_count"], 1)
        self.assertEqual(before["special_inodes"], 1)

        rk = ne.relabel_erofs_image(
            src_img, dst_img, typed_rules, self.work,
            archive_name="npu_runtime.erofs", workers=4, profile="release", verify_r1_r2=True,
        )
        self.assertEqual(rk["profile"], "release")
        self.assertTrue(rk["r1_eq_r2"])
        self.assertTrue(rk["post_audit"]["audit_pass"])
        self.assertEqual(rk["post_audit"]["retired_label_count"], 0)
        self.assertEqual(rk["post_audit"]["special_inodes"], 1)

        _, ents = ne.enumerate_erofs_entries(dst_img)
        emap = {e.path: e for e in ents}
        self.assertEqual(emap["/lib64/libgallium.so.15"].selinux_ctx, "u:object_r:vendor_lib_file:s0")
        self.assertEqual(emap["/bin/legacy_helper"].selinux_ctx, "u:object_r:dijun_sidecar_exec:s0")
        self.assertEqual(emap["/bin/legacy_helper"].xattrs_raw.get("security.capability"), raw_cap)
        self.assertEqual(emap["/special"].selinux_ctx, "u:object_r:vendor_etc_file:s0")
        self.assertEqual(emap["/pipe0"].ftype, "fifo")
        self.assertEqual(emap["/pipe0"].selinux_ctx, "u:object_r:dijun_sidecar_file:s0")


if __name__ == "__main__":
    unittest.main(verbosity=2)
