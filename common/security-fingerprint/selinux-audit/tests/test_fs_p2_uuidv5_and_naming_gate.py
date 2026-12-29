#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for FS P2 deterministic 10-partition UUIDv5, 4-layer identity & de-waving gate."""
from __future__ import annotations

import json
import os
import shutil
import struct
import sys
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

import fs_p2_uuidv5_and_naming_gate as fsp2  # noqa: E402


class TestFsP2Uuidv5AndNamingGate(unittest.TestCase):
    def test_01_ten_partition_uuidv5_deterministic_rfc4122_and_collision_free(self) -> None:
        r1 = fsp2.generate_all_10_partition_uuids(slot=None)
        r2 = fsp2.generate_all_10_partition_uuids(slot=None)
        self.assertEqual(r1, r2)
        self.assertEqual(len(r1), 10)
        self.assertEqual(tuple(r1.keys()), fsp2.CANONICAL_10_PARTITIONS)

        uuids_agn = {v["uuid"] for v in r1.values()}
        self.assertEqual(len(uuids_agn), 10)
        for p, entry in r1.items():
            u = uuid.UUID(entry["uuid"])
            self.assertEqual(u.version, 5)
            self.assertEqual(u.variant, uuid.RFC_4122)
            self.assertNotEqual(entry["uuid"], fsp2.LEGACY_SHARED_UUID)
            self.assertEqual(entry["mkfs_erofs_flag"], f"-U{entry['uuid']}")

        # Slot A vs Slot B vs Agnostic vs Release-Tagged must all be disjoint & deterministic
        sa = fsp2.generate_all_10_partition_uuids(slot="a")
        sb = fsp2.generate_all_10_partition_uuids(slot="b")
        sr = fsp2.generate_all_10_partition_uuids(slot="b", release_tag="mod12-rc1")
        self.assertTrue({v["uuid"] for v in sa.values()}.isdisjoint({v["uuid"] for v in sb.values()}))
        self.assertTrue({v["uuid"] for v in sb.values()}.isdisjoint(uuids_agn))
        self.assertTrue({v["uuid"] for v in sb.values()}.isdisjoint({v["uuid"] for v in sr.values()}))
        self.assertEqual(fsp2.generate_partition_uuidv5("vendor_b"), sb["vendor_b"]["uuid"])

        # Boundary / invalid inputs rejected
        with self.assertRaises(ValueError):
            fsp2.generate_partition_uuidv5("userdata")
        with self.assertRaises(ValueError):
            fsp2.generate_partition_uuidv5("vendor", slot="c")

    def test_02_real_r3_super_img_collision_detected(self) -> None:
        man_p = MOD12_OUT_DIR / "fs_p2_uuidv5_manifest.json"
        self.assertTrue(man_p.is_file(), f"Missing {man_p}; run scripts/fs_p2_uuidv5_and_naming_gate.py first")
        doc = json.loads(man_p.read_text(encoding="utf-8"))
        sa = doc["r3_super_img_uuid_audit"]
        self.assertTrue(sa["present"])
        self.assertGreaterEqual(sa["lp_slot_count_audited"], 2)
        slot_part_names = [{p["name"] for p in s["partitions"]} for s in sa["slots"]]
        self.assertTrue(any("vendor_a" in ns for ns in slot_part_names), "Expected Slot A audited")
        self.assertTrue(any("vendor_b" in ns for ns in slot_part_names), "Expected Slot B audited")
        self.assertEqual(sa["partition_count"], 10)
        self.assertTrue(sa["has_uuid_collisions"])
        self.assertEqual(sa["legacy_shared_uuid_hits"], 9)
        self.assertFalse(sa["p2_uuid_gate_pass"])

    def test_02b_synthetic_raw_super_img_deterministic_uuidv5_pass_and_random_fail(self) -> None:
        """Build synthetic raw super.img with LP metadata + 10 EROFS superblocks (deterministic vs random UUIDs)."""
        wd = WORKSPACE / ".build_tmp/mainline-final-bsp-merge/ut_fsp2_super"
        if wd.exists():
            shutil.rmtree(wd)
        wd.mkdir(parents=True)
        try:
            def build_raw_super(dst: Path, part_uuids: dict[str, str], zero_first_ext: bool = False) -> None:
                # 10 partitions, each 2 sectors (4 KiB = 8 sectors) starting at sector 64 (32 KiB)
                p_entries = bytearray()
                e_entries = bytearray()
                img = bytearray(1024 * 256)
                for idx, base in enumerate(fsp2.CANONICAL_10_PARTITIONS):
                    pname = f"{base}_b".encode("ascii").ljust(36, b"\x00")
                    p_entries.extend(pname + struct.pack("<IIII", 0, idx, 1, 0))
                    sector = 64 + idx * 16
                    ttype = 1 if (zero_first_ext and idx == 0) else 0
                    e_entries.extend(struct.pack("<QIQI", 16, ttype, 0 if ttype == 1 else sector, 0))
                    if ttype == 0:
                        sb_off = sector * 512 + 1024
                        struct.pack_into("<I", img, sb_off, 0xE0F5E1E2)
                        img[sb_off + 48:sb_off + 64] = uuid.UUID(part_uuids[f"{base}_b"]).bytes
                meta_off = 0x2000
                hdr_sz = 128
                p_off = 0
                e_off = len(p_entries)
                struct.pack_into("<4sHHI", img, meta_off, b"0PLA", 10, 0, hdr_sz)
                struct.pack_into("<III", img, meta_off + 80, p_off, 10, 52)
                struct.pack_into("<III", img, meta_off + 92, e_off, 10, 24)
                img[meta_off + hdr_sz:meta_off + hdr_sz + len(p_entries)] = p_entries
                img[meta_off + hdr_sz + e_off:meta_off + hdr_sz + e_off + len(e_entries)] = e_entries
                dst.write_bytes(bytes(img))

            # Positive: exact deterministic slot-B UUIDv5s -> PASS
            sb_tbl = fsp2.generate_all_10_partition_uuids(slot="b")
            good_p = wd / "good_raw_super.img"
            build_raw_super(good_p, {k: v["uuid"] for k, v in sb_tbl.items()})
            rep_good = fsp2.audit_super_img_uuids(good_p)
            self.assertEqual(rep_good["format"], "raw")
            self.assertTrue(rep_good["p2_uuid_gate_pass"], f"Expected PASS on deterministic raw super: {rep_good}")
            self.assertEqual(rep_good["deterministic_uuidv5_match_count"], 10)

            # Negative 1: 10 unique random UUIDv4s (non-deterministic!) -> MUST FAIL p2_uuid_gate_pass
            rand_p = wd / "rand_raw_super.img"
            build_raw_super(rand_p, {f"{b}_b": str(uuid.uuid4()) for b in fsp2.CANONICAL_10_PARTITIONS})
            rep_rand = fsp2.audit_super_img_uuids(rand_p)
            self.assertFalse(rep_rand["has_uuid_collisions"])
            self.assertEqual(rep_rand["deterministic_uuidv5_match_count"], 0)
            self.assertFalse(rep_rand["p2_uuid_gate_pass"])

            # Negative 2: LP_TARGET_TYPE_ZERO extent on partition 0 -> safely skipped, NOT misread as sector 0
            zero_p = wd / "zero_ext_super.img"
            build_raw_super(zero_p, {k: v["uuid"] for k, v in sb_tbl.items()}, zero_first_ext=True)
            rep_zero = fsp2.audit_super_img_uuids(zero_p)
            self.assertEqual(rep_zero["partitions"][0]["zero_extents"], 1)
            self.assertFalse(rep_zero["partitions"][0]["is_erofs"])
            self.assertFalse(rep_zero["p2_uuid_gate_pass"])
        finally:
            if wd.exists():
                shutil.rmtree(wd)

    def test_03_four_layer_identity_boundaries(self) -> None:
        # Allowed Layer-1 O1_asic hardware contracts
        for ok_path in (
            "vendor_b/etc/fstab.O1_asic",
            "vendor_b/etc/fstab.O1_asic.cal",
            "vendor_b/etc/init.O1_asic.cfg",
            "vendor_b/etc/init.O1_asic.usb.cfg",
            "vendor_b/etc/ueventd.O1_asic.cfg",
            "kernel/arch/arm64/boot/dts/xring/O1_asic.dts",
            "bsp/display-vdi/xring-o1/dpu.cpp",
            "bsp/stage1-boot/dijun-stage1-boot.c",
            "src/paeoniaos-recovery/ui/main.c",
        ):
            self.assertEqual(fsp2.validate_four_layer_identity(ok_path), [], f"False positive on {ok_path}")

        # Forbidden Layer-1 O1_asic misuse, legacy o2s codename leakage, or donor Kirin/M90PM leakage
        for bad_path, expected_rule in (
            ("bsp/display-vdi/O1_asic_panel_helper.cpp", "LAYER1_O1_ASIC_MISUSE"),
            ("vendor_b/bin/dijun_O1_asic_daemon", "LAYER1_O1_ASIC_MISUSE"),
            ("bsp/audio/o2s_mixer_paths.xml", "PLATFORM_CODENAME_DRIFT_O2S"),
            ("vendor_b/etc/kirin_power_profile.xml", "DONOR_PLATFORM_LEAKAGE"),
            ("vendor_b/etc/m90pm_sensor_cfg.json", "DONOR_PLATFORM_LEAKAGE"),
        ):
            viols = fsp2.validate_four_layer_identity(bad_path)
            self.assertTrue(any(v["rule"] == expected_rule for v in viols), f"Missed {expected_rule} on {bad_path}")

        # P2 canonical Stage-1 / Sidecar / Docs path validators
        self.assertTrue(fsp2.validate_stage1_boot_path("/sbin/dijun-stage1-boot")[0])
        self.assertFalse(fsp2.validate_stage1_boot_path("/sbin/hmos-probe")[0])
        self.assertTrue(fsp2.validate_sidecar_rootfs_path("/vendor/sidecar/rootfs")[0])
        self.assertTrue(fsp2.validate_sidecar_rootfs_path("/vendor/sidecar/rootfs/vendor/bin/dijun_vpu_bridge")[0])
        self.assertFalse(fsp2.validate_sidecar_rootfs_path("/vendor/etc/sidecar/sidecar_m4_unified.erofs")[0])
        self.assertTrue(fsp2.validate_doc_path("docs/120-20261206-mod12-retail-seal.md")[0])
        self.assertFalse(fsp2.validate_doc_path("docs/notes_w49.md")[0])

    def test_04_dewaved_init_param_and_artifact_naming(self) -> None:
        # Positive canonical names
        self.assertTrue(fsp2.validate_vendor_init_cfg_name("init.dijun.connectivity.cfg")[0])
        self.assertTrue(fsp2.validate_vendor_init_cfg_name("init.O1_asic.usb.cfg")[0])
        self.assertTrue(fsp2.validate_bootevent_param("bootevent.dijun.wlan.ready")[0])
        self.assertTrue(fsp2.validate_bootevent_param("bootevent.dijun.sec_fp.ready")[0])
        self.assertTrue(fsp2.validate_artifact_name("vendor_b-dijun-mod12-fastdev.img", mode="daily")[0])
        self.assertTrue(fsp2.validate_artifact_name("super-dijun-mod12-release.img", mode="daily")[0])
        self.assertTrue(fsp2.validate_artifact_name("super.img", mode="release")[0])
        self.assertTrue(fsp2.validate_artifact_name("MANIFEST.json", mode="release")[0])

        # Negative legacy wave / non-standard names
        self.assertFalse(fsp2.validate_vendor_init_cfg_name("init.dijun.m4.cfg")[0])
        self.assertFalse(fsp2.validate_vendor_init_cfg_name("init.dijun.postw48_sec_fp.cfg")[0])
        self.assertFalse(fsp2.validate_vendor_init_cfg_name("init.dijun.w49b_t1.cfg")[0])
        self.assertFalse(fsp2.validate_vendor_init_cfg_name("init.dijun.r12_net.cfg")[0])
        self.assertFalse(fsp2.validate_vendor_init_cfg_name("init.dijun.wave_b_fix.cfg")[0])
        self.assertFalse(fsp2.validate_bootevent_param("bootevent.dijun.w49b.ready")[0])
        self.assertFalse(fsp2.validate_bootevent_param("vendor.dijun.r21.ready")[0])
        self.assertFalse(fsp2.validate_artifact_name("cur_dtbo_b.img", mode="daily")[0])
        self.assertFalse(fsp2.validate_artifact_name("vendor_b_v21_r4_fit.img", mode="daily")[0])
        self.assertFalse(fsp2.validate_artifact_name("vendor_b_mod04_r2_fastdev.img", mode="daily")[0])
        self.assertFalse(fsp2.validate_artifact_name("vendor_b_fit.img", mode="release")[0])

        # Path scanner cleanly distinguishes clean P2 tree vs legacy waved tree
        clean_tree = [
            "bsp/stage1-boot/dijun_stage1_boot.c",
            "bsp/system-configs/init/init.dijun.connectivity.cfg",
            "bsp/system-configs/fstab/fstab.O1_asic",
            "bsp/system-configs/selinux/selinux_mod12_dealias.cil",
        ]
        self.assertTrue(fsp2.scan_paths_for_wave_and_identity(clean_tree)["clean_p2_naming_pass"])

        dirty_tree = [
            "bsp/typec-charging/src/vb/vb_src/dijun_init.c",
            "bsp/perf-standby/configs/00c/init.dijun.m4.cfg",
            "bsp/anco-runtime/configs/selinux/file_contexts.postw48_anco",
            "bsp/fs-v2/configs/erofs_tier_rules_super_v21.json",
            "bsp/display-vdi/O1_asic_bad.cpp",
        ]
        rep = fsp2.scan_paths_for_wave_and_identity(dirty_tree)
        self.assertFalse(rep["clean_p2_naming_pass"])
        self.assertGreaterEqual(rep["legacy_wave_hit_count"], 3)
        self.assertEqual(rep["identity_violation_count"], 1)
        self.assertEqual(rep["misplaced_source_count"], 2)
        self.assertEqual(rep["init_cfg_naming_violation_count"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
