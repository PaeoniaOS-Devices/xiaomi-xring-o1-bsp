#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""FS P2 Deterministic 10-Partition UUIDv5 Generator, 4-Layer Identity & De-Waved Naming Gate.

Implements Phase P2 of research/规划-dijun文件系统编排压缩调优与命名标准化路线图-20261204.md:
  1. Deterministic RFC 4122 UUIDv5 generation for all 10 logical partitions in super.img
     (system, vendor, sys_prod, chip_prod, anco_hmos, cust, version, patch, preload, vendor_dlkm)
     with collision-free R1 == R2 cross-host reproducibility.
  2. Read-only Android sparse super.img LP + EROFS superblock UUID collision auditor.
  3. 4-Layer Identity Boundary Validator:
       - Layer 1 (Kernel/Boot HW contract ONLY): O1_asic
       - Layer 2 (SoC / Chipset):                xring-o1
       - Layer 3 (Device / Product):             dijun
       - Layer 4 (Cross-device Common):          uniohos
  4. De-waving Naming & Artifact Standardization Scanner:
       - Flags legacy wave tokens (w47, w48, w49b, postw48, r21, v21, v49b, 00c, 00b, m4, opt4_v331)
       - Validates /vendor/etc/init/init.dijun.<subsystem>.cfg, Stage-1 /sbin/dijun-stage1-boot,
         Sidecar /vendor/sidecar/rootfs/, bootevent.dijun.<event>.ready, and daily/release artifact names.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

def _resolve_workspace(start: Path) -> Path:
    for anc in (start, *start.parents):
        if (anc / "AGENTS.md").is_file() and (anc / "src/xiaomi-dijun-bsp").is_dir():
            return anc
    return start.parents[2]


SCRIPT_DIR = Path(__file__).resolve().parent
OUT_ROOT = SCRIPT_DIR.parent
WORKSPACE = _resolve_workspace(SCRIPT_DIR)

DEFAULT_SUPER_IMG = WORKSPACE / "local-build/wave-b-build-20261206/images/super.img"
DEFAULT_BSP_REPO = WORKSPACE / "src/xiaomi-dijun-bsp"
DEFAULT_BSP_COMMIT = "238e3d7"

# Canonical 10 logical partitions in dijun HarmonyOS super.img (verified on Wave B R3)
CANONICAL_10_PARTITIONS: tuple[str, ...] = (
    "system",
    "vendor",
    "sys_prod",
    "chip_prod",
    "anco_hmos",
    "cust",
    "version",
    "patch",
    "preload",
    "vendor_dlkm",
)

# Legacy hard-coded shared UUID observed across 9/10 partitions in Wave B R3 super.img
LEGACY_SHARED_UUID = "9730aa03-74d0-4faa-bef8-120f6b104128"

# Fixed RFC 4122 namespace UUIDv5 for dijun FS P2 logical partition deterministic UUIDs
DIJUN_FS_P2_NAMESPACE = uuid.uuid5(
    uuid.NAMESPACE_DNS,
    "uniohos.xiaomi.dijun.fs-p2.logical-partition.v1",
)

# 4-Layer Identity Contract
FOUR_LAYER_IDENTITIES = {
    "kernel_boot_hw_contract": "O1_asic",
    "soc_chipset": "xring-o1",
    "device_product": "dijun",
    "common_framework": "uniohos",
}

# Allowed basenames / path markers where O1_asic is explicitly permitted (Layer 1 HW contract ONLY)
O1_ASIC_ALLOWED_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|/)fstab\.O1_asic(\.[a-z0-9_]+)?$"),
    re.compile(r"(^|/)init\.O1_asic(\.[a-z0-9_]+)?\.cfg$"),
    re.compile(r"(^|/)ueventd\.O1_asic\.cfg$"),
    re.compile(r"(^|/)(dts|dtbo|kernel|arch/arm64|boot)/"),
)

# Legacy wave / milestone tokens forbidden in production paths, init cfgs, and params
LEGACY_WAVE_REGEX = re.compile(
    r"(?<![a-zA-Z0-9])("
    r"postw[3-5][0-9]|"
    r"w[3-5][0-9][a-z]?|"
    r"wave[_-]?[a-z0-9]+|"
    r"pkg[_-]?[a-z]|"
    r"v2[0-9](?:r[0-9]+)?|"
    r"v4[0-9][a-z]?|"
    r"r(?:1[0-9]{2}|[1-9][0-9]|[1-9])(?=[._/-]|$)|"
    r"opt4_v331|"
    r"00[a-d]|"
    r"m[1-5](?=[._/-]|$)"
    r")(?![a-zA-Z0-9])",
    re.IGNORECASE,
)

# Standardized target naming regexes (per FS P2 roadmap 2026-12-04)
STD_VENDOR_INIT_CFG_RE = re.compile(r"^init\.(?:dijun\.[a-z][a-z0-9_]*|O1_asic(?:\.[a-z0-9_]+)?)\.cfg$")
STD_BOOTEVENT_PARAM_RE = re.compile(r"^bootevent\.dijun\.[a-z][a-z0-9_.]*\.ready$")
STD_STAGE1_BOOT_PATH = "/sbin/dijun-stage1-boot"
STD_SIDECAR_ROOTFS_PREFIX = "/vendor/sidecar/rootfs"
STD_DOC_PATH_RE = re.compile(r"^(?:.*/)?docs/\d{3}-\d{8}-[a-z0-9][a-z0-9-]*\.md$")
STD_DAILY_IMG_RE = re.compile(
    r"^(?:boot|init_boot|vendor_boot|dtbo|recovery|system|vendor|sys_prod|chip_prod|vendor_dlkm|super)"
    r"(?:_[ab])?-dijun-[a-z0-9]+(?:-[a-z0-9]+)*-(?:fastdev|release)\.img$"
)
STD_RELEASE_FILES = {
    "boot_b.img", "init_boot_b.img", "vendor_boot_b.img", "dtbo_b.img", "recovery_b.img",
    "boot_a.img", "init_boot_a.img", "vendor_boot_a.img", "dtbo_a.img", "recovery_a.img",
    "super.img", "MANIFEST.json", "SHA256SUMS",
}
FORBIDDEN_LEGACY_ARTIFACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^cur_dtbo_[ab]\.img$"),
    re.compile(r"_fit\.img$"),
    re.compile(r"_w4[0-9]"),
    re.compile(r"_v21(?:_r[0-9]+)?\.img$"),
)

# Misplaced source directories explicitly earmarked for P2 relocation
MISPLACED_SOURCE_PATHS: dict[str, str] = {
    "bsp/typec-charging/src/vb/": "bsp/stage1-boot/",
    "bsp/perf-standby/configs/00c/": "bsp/system-configs/{fstab,init,selinux,param}/",
}


def generate_partition_uuidv5(partition_base: str, slot: str | None = None, release_tag: str | None = None) -> str:
    """Deterministically derive an RFC 4122 UUIDv5 for a canonical logical partition."""
    base = partition_base.strip()
    if base.endswith("_a") or base.endswith("_b"):
        if slot is None:
            slot = base[-1]
        base = base[:-2]
    if base not in CANONICAL_10_PARTITIONS:
        raise ValueError(f"Unknown logical partition {partition_base!r}; expected one of {CANONICAL_10_PARTITIONS}")
    if slot is not None and slot not in ("a", "b"):
        raise ValueError(f"Invalid slot {slot!r}; expected 'a', 'b', or None")

    key_parts = ["dijun", "erofs", base]
    if slot is not None:
        key_parts.append(f"slot-{slot}")
    else:
        key_parts.append("slot-agnostic")
    if release_tag:
        key_parts.append(f"rel-{release_tag.strip()}")
    u = uuid.uuid5(DIJUN_FS_P2_NAMESPACE, ":".join(key_parts))
    assert u.version == 5 and u.variant == uuid.RFC_4122
    assert str(u) != LEGACY_SHARED_UUID
    return str(u)


def generate_all_10_partition_uuids(slot: str | None = None, release_tag: str | None = None) -> dict[str, dict[str, Any]]:
    """Generate deterministic UUIDv5 table for all 10 logical partitions & assert zero collisions."""
    table: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    for base in CANONICAL_10_PARTITIONS:
        u1 = generate_partition_uuidv5(base, slot=slot, release_tag=release_tag)
        u2 = generate_partition_uuidv5(base, slot=slot, release_tag=release_tag)
        assert u1 == u2, f"Non-deterministic UUIDv5 for {base}"
        assert u1 not in seen, f"UUIDv5 collision detected on {base}: {u1}"
        seen.add(u1)
        part_name = f"{base}_{slot}" if slot else base
        table[part_name] = {
            "partition_base": base,
            "slot": slot or "agnostic",
            "uuid": u1,
            "rfc4122_version": uuid.UUID(u1).version,
            "mkfs_erofs_flag": f"-U{u1}",
        }
    assert len(table) == 10 and len(seen) == 10
    return table


def _parse_lp_slot_table(
    head_buf: bytes,
    meta_off: int,
    read_logical: Any,
    expected_uuids: dict[str, set[str]],
) -> dict[str, Any]:
    """Parse one LP metadata header (0PLA) and inspect every linear EROFS partition superblock."""
    _mm, maj, minv, hdr_sz = struct.unpack_from("<4sHHI", head_buf, meta_off)
    p_off, p_num, p_esz = struct.unpack_from("<III", head_buf, meta_off + 80)
    e_off, _e_num, e_esz = struct.unpack_from("<III", head_buf, meta_off + 92)
    tbase = meta_off + hdr_sz

    partitions: list[dict[str, Any]] = []
    uuid_to_parts: dict[str, list[str]] = {}
    det_matches = 0
    for i in range(p_num):
        po = tbase + p_off + i * p_esz
        if po + 48 > len(head_buf):
            break
        pname = head_buf[po:po + 36].split(b"\x00", 1)[0].decode("ascii", "ignore")
        _attrs, fext, nexts = struct.unpack_from("<III", head_buf, po + 36)
        tot_bytes = 0
        first_linear_sector: int | None = None
        zero_extents = 0
        for j in range(nexts):
            eo = tbase + e_off + (fext + j) * e_esz
            if eo + 24 > len(head_buf):
                break
            nsec, ttype, tdata, _tsrc = struct.unpack_from("<QIQI", head_buf, eo)
            if ttype == 0:  # LP_TARGET_TYPE_LINEAR
                if first_linear_sector is None:
                    first_linear_sector = tdata
            elif ttype == 1:  # LP_TARGET_TYPE_ZERO
                zero_extents += 1
            tot_bytes += nsec * 512

        part_uuid = None
        vol_name = ""
        is_erofs = False
        if first_linear_sector is not None:
            sb = read_logical(first_linear_sector * 512 + 1024, 128)
            if len(sb) >= 80 and struct.unpack_from("<I", sb, 0)[0] == 0xE0F5E1E2:
                is_erofs = True
                part_uuid = str(uuid.UUID(bytes=sb[48:64]))
                vol_name = sb[64:80].split(b"\x00", 1)[0].decode("ascii", "ignore")
                uuid_to_parts.setdefault(part_uuid, []).append(pname)

        base = pname[:-2] if (pname.endswith("_a") or pname.endswith("_b")) else pname
        matches_det = bool(part_uuid and base in expected_uuids and part_uuid in expected_uuids[base])
        if matches_det:
            det_matches += 1

        partitions.append({
            "name": pname,
            "size_bytes": tot_bytes,
            "is_erofs": is_erofs,
            "zero_extents": zero_extents,
            "uuid": part_uuid,
            "matches_deterministic_uuidv5": matches_det,
            "volume_name": vol_name,
        })

    collisions = {u: ps for u, ps in uuid_to_parts.items() if len(ps) > 1}
    non_empty_parts = [p for p in partitions if p["size_bytes"] > 0]
    erofs_cnt = sum(1 for p in partitions if p["is_erofs"])
    return {
        "meta_offset": meta_off,
        "lp_version": f"{maj}.{minv}",
        "partition_count": len(partitions),
        "non_empty_partition_count": len(non_empty_parts),
        "erofs_partition_count": erofs_cnt,
        "unique_uuid_count": len(uuid_to_parts),
        "deterministic_uuidv5_match_count": det_matches,
        "collision_groups": collisions,
        "has_uuid_collisions": len(collisions) > 0,
        "legacy_shared_uuid_hits": len(uuid_to_parts.get(LEGACY_SHARED_UUID, [])),
        "partitions": partitions,
        "slot_uuid_gate_pass": (
            erofs_cnt == 10
            and len(collisions) == 0
            and len(uuid_to_parts) == 10
            and det_matches == 10
        ),
    }


def audit_super_img_uuids(super_img: Path, release_tag: str | None = None) -> dict[str, Any]:
    """Read Android sparse OR raw super.img LP metadata (ALL slots) and audit EROFS superblock UUIDs."""
    if not super_img.is_file():
        return {"present": False, "path": str(super_img)}

    expected_uuids: dict[str, set[str]] = {}
    for base in CANONICAL_10_PARTITIONS:
        expected_uuids[base] = {
            generate_partition_uuidv5(base, slot=None, release_tag=release_tag),
            generate_partition_uuidv5(base, slot="a", release_tag=release_tag),
            generate_partition_uuidv5(base, slot="b", release_tag=release_tag),
        }

    head_limit = 524288  # 512 KiB covers primary + multi-slot LP metadata headers
    with super_img.open("rb") as f:
        sh = f.read(28)
        if len(sh) < 28:
            raise ValueError(f"Truncated super image: {super_img}")
        smagic = struct.unpack_from("<I", sh, 0)[0]
        is_sparse = (smagic == 0xED26FF3A)

        if is_sparse:
            _sm, _maj, _minv, _fh, _ch, blk_sz, _tblks, total_chunks, _ck = struct.unpack("<IHHHHIIII", sh)
            logical_off = 0
            head_buf = bytearray()
            chunk_map: list[tuple[int, int, int, int, int]] = []
            for _ in range(total_chunks):
                ch_hdr = f.read(12)
                if len(ch_hdr) < 12:
                    break
                ctype, _res, cblks, ctot = struct.unpack("<HHII", ch_hdr)
                dsz = ctot - 12
                foff = f.tell()
                lsz = cblks * blk_sz
                chunk_map.append((logical_off, logical_off + lsz, ctype, foff, dsz))
                if logical_off < head_limit:
                    take = min(lsz, head_limit - logical_off)
                    if ctype == 0xCAC1:
                        head_buf.extend(f.read(min(dsz, take)))
                    elif ctype == 0xCAC3:
                        head_buf.extend(b"\x00" * take)
                    elif ctype == 0xCAC2:
                        fill = f.read(4)
                        head_buf.extend((fill * ((take + 3) // 4))[:take])
                f.seek(foff + dsz)
                logical_off += lsz

            def read_logical(off: int, length: int) -> bytes:
                out_b = bytearray()
                cur, end = off, off + length
                for ls, le, ct, fo, _ds in chunk_map:
                    if le <= cur or ls >= end:
                        continue
                    s0, s1 = max(cur, ls), min(end, le)
                    n = s1 - s0
                    if ct == 0xCAC1:
                        f.seek(fo + (s0 - ls))
                        out_b.extend(f.read(n))
                    elif ct == 0xCAC3:
                        out_b.extend(b"\x00" * n)
                    elif ct == 0xCAC2:
                        f.seek(fo)
                        fill = f.read(4)
                        out_b.extend((fill * ((n + 3) // 4))[:n])
                return bytes(out_b)
        else:
            f.seek(0)
            head_buf = bytearray(f.read(head_limit))

            def read_logical(off: int, length: int) -> bytes:
                f.seek(off)
                return f.read(length)

        # Locate ALL distinct LP metadata headers (0PLA) across slots (deduplicating backup copies)
        meta_offsets: list[int] = []
        scan_pos = 0
        while True:
            idx = head_buf.find(b"0PLA", scan_pos)
            if idx < 0:
                break
            if idx + 104 <= len(head_buf):
                meta_offsets.append(idx)
            scan_pos = idx + 4
        if not meta_offsets:
            raise ValueError(f"No LP metadata header found in {super_img}")

        seen_sigs: set[tuple[tuple[str, int], ...]] = set()
        slot_audits: list[dict[str, Any]] = []
        for moff in meta_offsets:
            s_rep = _parse_lp_slot_table(bytes(head_buf), moff, read_logical, expected_uuids)
            sig = tuple((p["name"], p["size_bytes"]) for p in s_rep["partitions"])
            if sig in seen_sigs or not s_rep["partitions"]:
                continue
            seen_sigs.add(sig)
            slot_audits.append(s_rep)

    # Prefer active/populated B-slot for top-level compatibility view if present, else first populated slot
    primary = next(
        (s for s in slot_audits if any(p["name"].endswith("_b") and p["is_erofs"] for p in s["partitions"])),
        slot_audits[0],
    )
    active_slots = [s for s in slot_audits if s["erofs_partition_count"] > 0]
    all_slots_pass = bool(active_slots) and all(s["slot_uuid_gate_pass"] for s in active_slots)
    any_collisions = any(s["has_uuid_collisions"] for s in active_slots)
    max_legacy_hits = max((s["legacy_shared_uuid_hits"] for s in active_slots), default=0)

    return {
        "present": True,
        "path": str(super_img.relative_to(WORKSPACE)) if super_img.is_relative_to(WORKSPACE) else str(super_img),
        "format": "android_sparse" if is_sparse else "raw",
        "lp_slot_count_audited": len(slot_audits),
        "active_erofs_slot_count": len(active_slots),
        "slots": slot_audits,
        "partition_count": primary["partition_count"],
        "erofs_partition_count": primary["erofs_partition_count"],
        "unique_uuid_count": primary["unique_uuid_count"],
        "deterministic_uuidv5_match_count": primary["deterministic_uuidv5_match_count"],
        "collision_groups": primary["collision_groups"],
        "has_uuid_collisions": any_collisions,
        "legacy_shared_uuid_hits": max_legacy_hits,
        "partitions": primary["partitions"],
        "p2_uuid_gate_pass": all_slots_pass,
    }


def validate_four_layer_identity(path_str: str) -> list[dict[str, str]]:
    """Validate a path against the FS P2 4-Layer Identity boundary."""
    violations: list[dict[str, str]] = []
    norm = path_str.replace("\\", "/")

    # Rule 1: O1_asic strictly restricted to kernel/boot HW contract interfaces
    if "O1_asic" in norm or "o1_asic" in norm.lower():
        if not any(rx.search(norm) for rx in O1_ASIC_ALLOWED_PATTERNS):
            violations.append({
                "rule": "LAYER1_O1_ASIC_MISUSE",
                "path": norm,
                "detail": "O1_asic is restricted strictly to kernel/boot HW contract (fstab/init/ueventd/dtbo); use xring-o1 or dijun instead.",
            })

    # Rule 2: Disallow o2s codename leakage in HarmonyOS userspace paths (use dijun or xring-o1)
    if re.search(r"(?<![a-zA-Z0-9])o2s(?![a-zA-Z0-9])", norm, re.IGNORECASE):
        violations.append({
            "rule": "PLATFORM_CODENAME_DRIFT_O2S",
            "path": norm,
            "detail": "Use chipset 'xring-o1' or device 'dijun' instead of legacy hardware board alias 'o2s'.",
        })

    # Rule 3: Disallow donor Huawei Kirin / M90PM leakage in production paths
    if re.search(r"(?<![a-zA-Z0-9])(?:kirin|m90pm)(?![a-zA-Z0-9])", norm, re.IGNORECASE):
        violations.append({
            "rule": "DONOR_PLATFORM_LEAKAGE",
            "path": norm,
            "detail": "Donor platform token (kirin/m90pm) must not appear in dijun production paths.",
        })

    return violations


def validate_stage1_boot_path(path_str: str) -> tuple[bool, str]:
    norm = path_str.replace("\\", "/").rstrip("/")
    if norm == STD_STAGE1_BOOT_PATH:
        return True, "OK"
    return False, f"Stage-1 boot entrypoint must be {STD_STAGE1_BOOT_PATH!r}, got {norm!r}"


def validate_sidecar_rootfs_path(path_str: str) -> tuple[bool, str]:
    norm = path_str.replace("\\", "/").rstrip("/")
    if norm == STD_SIDECAR_ROOTFS_PREFIX or norm.startswith(STD_SIDECAR_ROOTFS_PREFIX + "/"):
        return True, "OK"
    return False, f"Sidecar rootfs path must live under {STD_SIDECAR_ROOTFS_PREFIX!r}, got {norm!r}"


def validate_doc_path(path_str: str) -> tuple[bool, str]:
    norm = path_str.replace("\\", "/")
    if STD_DOC_PATH_RE.match(norm):
        return True, "OK"
    return False, f"Document path {norm!r} does not match docs/NNN-YYYYMMDD-<slug>.md"


def validate_artifact_name(filename: str, mode: str = "daily") -> tuple[bool, str]:
    """Validate daily or release image artifact name per FS P2 specification."""
    name = os.path.basename(filename)
    for rx in FORBIDDEN_LEGACY_ARTIFACT_PATTERNS:
        if rx.search(name):
            return False, f"Forbidden legacy artifact naming pattern matched: {rx.pattern}"
    if mode == "release":
        if name in STD_RELEASE_FILES:
            return True, "OK"
        return False, f"Release artifact {name!r} not in canonical release set"
    if mode == "daily":
        if STD_DAILY_IMG_RE.match(name):
            return True, "OK"
        return False, f"Daily artifact {name!r} does not match <partition>-dijun-<milestone>-<fastdev|release>.img"
    raise ValueError(f"Invalid mode: {mode}")


def validate_vendor_init_cfg_name(cfg_name: str) -> tuple[bool, str]:
    base = os.path.basename(cfg_name)
    if not STD_VENDOR_INIT_CFG_RE.match(base):
        return False, f"Non-standard vendor init cfg name: {base} (expected init.dijun.<subsystem>.cfg or init.O1_asic*.cfg)"
    m = LEGACY_WAVE_REGEX.search(base)
    if m:
        return False, f"Legacy wave token {m.group(0)!r} in init cfg name: {base}"
    return True, "OK"


def validate_bootevent_param(param_name: str) -> tuple[bool, str]:
    if not STD_BOOTEVENT_PARAM_RE.match(param_name):
        return False, f"Non-standard bootevent param: {param_name} (expected bootevent.dijun.<event>.ready)"
    m = LEGACY_WAVE_REGEX.search(param_name)
    if m:
        return False, f"Legacy wave token {m.group(0)!r} in bootevent param: {param_name}"
    return True, "OK"


def scan_paths_for_wave_and_identity(paths: list[str]) -> dict[str, Any]:
    """Scan a list of repository or filesystem paths for legacy wave tokens, 4-layer misuse, and misplaced dirs."""
    wave_hits: list[dict[str, Any]] = []
    identity_violations: list[dict[str, str]] = []
    misplaced_hits: list[dict[str, str]] = []
    init_cfg_violations: list[dict[str, str]] = []

    for p in sorted(paths):
        norm = p.replace("\\", "/")
        base = os.path.basename(norm)

        # 1) Legacy wave token scan
        tokens = sorted({m.group(0) for m in LEGACY_WAVE_REGEX.finditer(norm)})
        if tokens:
            wave_hits.append({"path": norm, "wave_tokens": tokens})

        # 2) 4-layer identity boundary check
        identity_violations.extend(validate_four_layer_identity(norm))

        # 3) Misplaced source directories
        for old_pfx, target_pfx in MISPLACED_SOURCE_PATHS.items():
            if norm.startswith(old_pfx):
                misplaced_hits.append({"path": norm, "old_prefix": old_pfx, "p2_target": target_pfx})

        # 4) Vendor init cfg naming check (only for dijun/O1_asic init cfgs)
        if base.endswith(".cfg") and (base.startswith("init.dijun.") or base.startswith("init.O1_asic")):
            ok, reason = validate_vendor_init_cfg_name(base)
            if not ok:
                init_cfg_violations.append({"path": norm, "reason": reason})

    return {
        "total_paths_scanned": len(paths),
        "legacy_wave_hit_count": len(wave_hits),
        "legacy_wave_hits_sample": wave_hits[:40],
        "identity_violation_count": len(identity_violations),
        "identity_violations": identity_violations[:40],
        "misplaced_source_count": len(misplaced_hits),
        "misplaced_source_sample": misplaced_hits[:20],
        "init_cfg_naming_violation_count": len(init_cfg_violations),
        "init_cfg_naming_violations": init_cfg_violations,
        "clean_p2_naming_pass": (
            len(wave_hits) == 0
            and len(identity_violations) == 0
            and len(misplaced_hits) == 0
            and len(init_cfg_violations) == 0
        ),
    }


def list_git_tree_paths(repo: Path, commit: str, subdir: str = "bsp") -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(repo), "ls-tree", "-r", "--name-only", commit, "--", subdir],
        text=True,
    )
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def main() -> int:
    ap = argparse.ArgumentParser(description="FS P2 deterministic 10-partition UUIDv5 & 4-layer de-waved naming gate")
    ap.add_argument("--super-img", type=Path, default=DEFAULT_SUPER_IMG)
    ap.add_argument("--bsp-repo", type=Path, default=DEFAULT_BSP_REPO)
    ap.add_argument("--bsp-commit", type=str, default=DEFAULT_BSP_COMMIT)
    ap.add_argument("--release-tag", type=str, default=None)
    ap.add_argument("--out-json", type=Path, default=OUT_ROOT / "out/fs_p2_uuidv5_manifest.json")
    ap.add_argument("--strict", action="store_true", help="Exit 1 if super.img UUID gate or naming gate fails")
    args = ap.parse_args()

    uuids_agnostic = generate_all_10_partition_uuids(slot=None, release_tag=args.release_tag)
    uuids_slot_a = generate_all_10_partition_uuids(slot="a", release_tag=args.release_tag)
    uuids_slot_b = generate_all_10_partition_uuids(slot="b", release_tag=args.release_tag)

    super_audit = audit_super_img_uuids(args.super_img, release_tag=args.release_tag)
    bsp_paths = list_git_tree_paths(args.bsp_repo, args.bsp_commit, "bsp") if args.bsp_repo.is_dir() else []
    naming_audit = scan_paths_for_wave_and_identity(bsp_paths)

    doc = {
        "schema_version": "fs-p2-uuidv5-and-naming-manifest-v2",
        "namespace_uuid": str(DIJUN_FS_P2_NAMESPACE),
        "namespace_seed": "uniohos.xiaomi.dijun.fs-p2.logical-partition.v1",
        "four_layer_identities": FOUR_LAYER_IDENTITIES,
        "canonical_10_partitions": list(CANONICAL_10_PARTITIONS),
        "deterministic_uuids_slot_agnostic": uuids_agnostic,
        "deterministic_uuids_slot_a": uuids_slot_a,
        "deterministic_uuids_slot_b": uuids_slot_b,
        "r3_super_img_uuid_audit": super_audit,
        "bsp_238e3d7_naming_audit": naming_audit,
    }
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"[OK] Generated 10 deterministic UUIDv5 entries (R1==R2, 0 collisions); "
        f"R3 super.img slots={super_audit.get('lp_slot_count_audited')} "
        f"collisions={len(super_audit.get('collision_groups', {}))} "
        f"(legacy_shared_hits={super_audit.get('legacy_shared_uuid_hits')}); "
        f"bsp@{args.bsp_commit} legacy_wave_hits={naming_audit['legacy_wave_hit_count']}, "
        f"identity_violations={naming_audit['identity_violation_count']}, "
        f"misplaced_src={naming_audit['misplaced_source_count']}"
    )
    print("FS_P2_UUIDV5_AND_NAMING_GATE_DONE=1")
    if args.strict:
        super_ok = (not super_audit.get("present")) or bool(super_audit.get("p2_uuid_gate_pass"))
        if not (super_ok and naming_audit["clean_p2_naming_pass"]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
