#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Reversible surgical binary patcher for audio_server HallCoverStateSupervisor shell_frame spam.

Root cause (proven instruction-by-instruction on b000044-r5 system_b.img):
  In /system/lib64/libaudio_policy_ext.z.so (SA 66128, loaded by audio_server),
  const.multimedia.audio.barometer_notify only gates SendBarometerAbnormalEvent (VA 0x8660c)
  and does NOT stop HallCoverStateCommonEventCallBack::OnReceiveEvent (VA 0x8490c..0x84c74)
  from subscribing barometer (type 8, 1 Hz) and accelerometer (type 1, 5 Hz) on CHARGING.
  Once stationary and flat, the barometer callback calls
  realpath("/sys/class/hw_thermal/temp/shell_frame/temp", buf) every second (279x/5min).

Surgical 4-byte fix:
  VA 0x84b64 (file offset 0x83b64, executable PT_LOAD vaddr 0x39364 / offset 0x38364, delta 0x1000):
    Original: 08 01 00 36   (0x36000108: tbz w8, #0x0, 0x84b84)
    Patched:  1f 20 03 d5   (0xd503201f: nop)

Deadlock and CFI safety (proven by disassembly):
  - VA 0x84b54 calls 0x85550 which locks both mutexes 0xc8f78 and 0xc8fa0.
  - Falling through VA 0x84b64 enters VA 0x84b68..0x84b80, which cleanly unlocks BOTH
    0xc8f78 and 0xc8fa0 and branches back to 0x8496c (shared exit with 0x84c78/0x84d08).
  - Global flag 0xc9000 stays 0, so DISCHARGING skips DeactivateSensor/UnsubscribeSensor.
  - Intra-function branch replacement preserves PAC/BTI/CFI and keeps dijun_xring_thermd
    single-writer ownership intact with zero SELinux neverallow delta.

Next system_b sealing hook point:
  Invoke during system_b image staging (before mkfs.erofs) right after extracting
  /system/lib64/libaudio_policy_ext.z.so:
    python3 -B bsp/audio-bt-dac/scripts/patch_hall_cover_shell_frame.py \
      --apply --in <stage>/system/lib64/libaudio_policy_ext.z.so --json
    python3 -B bsp/audio-bt-dac/scripts/patch_hall_cover_shell_frame.py \
      --verify --expect-state patched --in <stage>/system/lib64/libaudio_policy_ext.z.so --json
  Confirm mode=0644, owner=0:0, selinux=u:object_r:system_lib_file:s0 and SHA-256 equals
  R5_PATCHED_SHA256 (b7466fb7f06c7cc35fdd3e19da3b5f9431c055f0e4ffc3d492d5ff1db72e6e2d).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

TARGET_REL_PATH = "/system/lib64/libaudio_policy_ext.z.so"
TARGET_MODE = "0644"
TARGET_OWNER = "0:0"
TARGET_SELINUX_CONTEXT = "u:object_r:system_lib_file:s0"

R5_ORIG_SIZE = 838016
R5_ORIG_SHA256 = "751be9226e68a0cf417d729e883d7557b9a2026d0580f5f980485e77523a1942"
R5_PATCHED_SHA256 = "b7466fb7f06c7cc35fdd3e19da3b5f9431c055f0e4ffc3d492d5ff1db72e6e2d"

PATCH_VA = 0x84B64
PATCH_FILE_OFFSET = 0x83B64
ANCHOR_WINDOW_START = 0x83B54
ANCHOR_PREFIX_LEN = 16
PATCH_LEN = 4
ANCHOR_SUFFIX_LEN = 28

# VA 0x84b54..0x84b60:
#   84b54: 9400027f  bl    0x85550   (lock 0xc8f78 & 0xc8fa0)
#   84b58: d503201f  nop
#   84b5c: 1022253a  adr   x26, 0xc9000
#   84b60: 08dfff48  ldarb w8, [x26]
ANCHOR_PREFIX = bytes.fromhex("7f0200941f2003d53a25221048ffdf08")

# VA 0x84b64:
#   orig: 36000108  tbz w8, #0x0, 0x84b84
#   new:  d503201f  nop
ORIG_INSN_BYTES = bytes.fromhex("08010036")
PATCHED_INSN_BYTES = bytes.fromhex("1f2003d5")

# VA 0x84b68..0x84b80 (full dual-mutex unlock + exit branch coverage):
#   84b68: d503201f  nop
#   84b6c: 10222060  adr x0, 0xc8f78
#   84b70: 9400c0b4  bl  std::__h::mutex::unlock()@plt
#   84b74: d503201f  nop
#   84b78: 10222140  adr x0, 0xc8fa0
#   84b7c: 9400c0b1  bl  std::__h::mutex::unlock()@plt
#   84b80: 17ffff7b  b   0x8496c
ANCHOR_SUFFIX = bytes.fromhex("1f2003d560202210b4c000941f2003d540212210b1c000947bffff17")

ORIG_WINDOW = ANCHOR_PREFIX + ORIG_INSN_BYTES + ANCHOR_SUFFIX
PATCHED_WINDOW = ANCHOR_PREFIX + PATCHED_INSN_BYTES + ANCHOR_SUFFIX

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_DYN = 3
EM_AARCH64 = 183
PT_LOAD = 1
PF_X = 1


class PatchError(RuntimeError):
    """Fail-Closed validation or patching failure."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_elf64_aarch64_mapping(data: bytes) -> dict[str, int]:
    """Verify ELF64 little-endian AArch64 header and exact PT_LOAD VA -> file_off mapping."""
    if len(data) < 64:
        raise PatchError(f"File too small to be ELF64: {len(data)} bytes")
    if data[0:4] != ELF_MAGIC or data[4] != ELFCLASS64 or data[5] != ELFDATA2LSB:
        raise PatchError("Not a valid 64-bit little-endian ELF binary")

    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if e_type != ET_DYN:
        raise PatchError(f"Unexpected e_type={e_type}, expected ET_DYN ({ET_DYN})")
    if e_machine != EM_AARCH64:
        raise PatchError(f"Unexpected e_machine={e_machine}, expected EM_AARCH64 ({EM_AARCH64})")

    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    if e_phentsize < 56 or e_phoff + e_phentsize * e_phnum > len(data):
        raise PatchError("Corrupted ELF program header table")

    mapped_offset = None
    exec_seg_info: dict[str, int] = {}
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type == PT_LOAD and (p_flags & PF_X):
            anchor_va_start = PATCH_VA - ANCHOR_PREFIX_LEN
            anchor_va_end = PATCH_VA + PATCH_LEN + ANCHOR_SUFFIX_LEN
            if p_vaddr <= anchor_va_start and anchor_va_end <= p_vaddr + p_filesz:
                mapped_offset = p_offset + (PATCH_VA - p_vaddr)
                exec_seg_info = {
                    "p_offset": p_offset,
                    "p_vaddr": p_vaddr,
                    "p_filesz": p_filesz,
                    "p_flags": p_flags,
                    "mapped_file_offset": mapped_offset,
                }
                break

    if mapped_offset is None:
        raise PatchError(f"VA 0x{PATCH_VA:x} not covered by any executable PT_LOAD segment")
    if mapped_offset != PATCH_FILE_OFFSET:
        raise PatchError(
            f"VA 0x{PATCH_VA:x} maps to file offset 0x{mapped_offset:x}, "
            f"expected 0x{PATCH_FILE_OFFSET:x}"
        )
    if ANCHOR_WINDOW_START + len(ORIG_WINDOW) > len(data):
        raise PatchError("Anchor window extends past end of file")
    return exec_seg_info


def classify_state(data: bytes) -> str:
    verify_elf64_aarch64_mapping(data)
    window = data[ANCHOR_WINDOW_START : ANCHOR_WINDOW_START + len(ORIG_WINDOW)]
    if window == ORIG_WINDOW:
        return "original"
    if window == PATCHED_WINDOW:
        return "patched"
    raise PatchError(
        f"Anchor window mismatch at 0x{ANCHOR_WINDOW_START:x}: "
        f"got {window.hex()} (refusing to patch/verify unknown binary)"
    )


def atomic_write(path: Path, payload: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.tmp.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def do_apply(
    src_path: Path,
    dst_path: Path,
    *,
    strict_r5_sha256: bool = True,
    allow_already_patched: bool = False,
) -> dict:
    raw = src_path.read_bytes()
    orig_sha = sha256_bytes(raw)
    seg = verify_elf64_aarch64_mapping(raw)
    state = classify_state(raw)

    if state == "patched":
        if not allow_already_patched:
            raise PatchError(
                "Input binary already contains patched bytes at 0x83b64 "
                "(pass --allow-already-patched to accept idempotently)"
            )
        occ_pat = raw.count(PATCHED_WINDOW)
        if occ_pat != 1:
            raise PatchError(
                f"Expected exactly 1 occurrence of patched 48-byte anchor window, found {occ_pat}"
            )
        if strict_r5_sha256:
            if len(raw) != R5_ORIG_SIZE or orig_sha != R5_PATCHED_SHA256:
                raise PatchError(
                    f"Already-patched input fails strict R5 patched SHA-256/size check: "
                    f"got size={len(raw)} sha256={orig_sha}, "
                    f"expected size={R5_ORIG_SIZE} sha256={R5_PATCHED_SHA256}"
                )
        if dst_path.resolve() != src_path.resolve():
            atomic_write(dst_path, raw, 0o644)
        return {
            "action": "apply",
            "status": "already_patched",
            "input_path": str(src_path),
            "output_path": str(dst_path),
            "size": len(raw),
            "patched_sha256": orig_sha,
            "patch_va": f"0x{PATCH_VA:x}",
            "patch_file_offset": f"0x{PATCH_FILE_OFFSET:x}",
            "exec_segment": seg,
        }

    if strict_r5_sha256:
        if len(raw) != R5_ORIG_SIZE or orig_sha != R5_ORIG_SHA256:
            raise PatchError(
                f"Input binary does not match R5 stock SHA-256/size: "
                f"got size={len(raw)} sha256={orig_sha}, "
                f"expected size={R5_ORIG_SIZE} sha256={R5_ORIG_SHA256}"
            )

    occ = raw.count(ORIG_WINDOW)
    if occ != 1:
        raise PatchError(f"Expected exactly 1 occurrence of 48-byte anchor window, found {occ}")

    mut = bytearray(raw)
    mut[PATCH_FILE_OFFSET : PATCH_FILE_OFFSET + PATCH_LEN] = PATCHED_INSN_BYTES
    patched_bytes = bytes(mut)

    if classify_state(patched_bytes) != "patched":
        raise PatchError("Post-patch verification failed unexpectedly")
    if len(patched_bytes) != len(raw):
        raise PatchError("Patched file size changed unexpectedly")

    diff_offsets = [i for i in range(len(raw)) if raw[i] != patched_bytes[i]]
    expected_offsets = list(range(PATCH_FILE_OFFSET, PATCH_FILE_OFFSET + PATCH_LEN))
    if diff_offsets != expected_offsets:
        raise PatchError(f"Unexpected diff offsets: {diff_offsets}")

    patched_sha = sha256_bytes(patched_bytes)
    if strict_r5_sha256 and patched_sha != R5_PATCHED_SHA256:
        raise PatchError(
            f"Unexpected patched SHA-256: got {patched_sha}, expected {R5_PATCHED_SHA256}"
        )

    atomic_write(dst_path, patched_bytes, 0o644)
    return {
        "action": "apply",
        "status": "patched",
        "input_path": str(src_path),
        "output_path": str(dst_path),
        "size": len(patched_bytes),
        "original_sha256": orig_sha,
        "patched_sha256": patched_sha,
        "patch_va": f"0x{PATCH_VA:x}",
        "patch_file_offset": f"0x{PATCH_FILE_OFFSET:x}",
        "orig_insn_hex": ORIG_INSN_BYTES.hex(),
        "patched_insn_hex": PATCHED_INSN_BYTES.hex(),
        "bytes_modified": len(diff_offsets),
        "exec_segment": seg,
    }


def do_verify(
    target_path: Path,
    *,
    expect_state: str = "patched",
    expect_sha256: str | None = None,
    strict_r5_sha256: bool = True,
) -> dict:
    raw = target_path.read_bytes()
    seg = verify_elf64_aarch64_mapping(raw)
    state = classify_state(raw)
    digest = sha256_bytes(raw)
    if state != expect_state:
        raise PatchError(f"State mismatch on {target_path}: got '{state}', expected '{expect_state}'")
    expected_window = PATCHED_WINDOW if state == "patched" else ORIG_WINDOW
    occ = raw.count(expected_window)
    if occ != 1:
        raise PatchError(f"Expected exactly 1 occurrence of 48-byte anchor window, found {occ}")
    if strict_r5_sha256:
        r5_expected = R5_PATCHED_SHA256 if state == "patched" else R5_ORIG_SHA256
        if len(raw) != R5_ORIG_SIZE or digest != r5_expected:
            raise PatchError(
                f"Strict R5 {state} SHA-256/size mismatch on {target_path}: "
                f"got size={len(raw)} sha256={digest}, "
                f"expected size={R5_ORIG_SIZE} sha256={r5_expected}"
            )
    if expect_sha256 and digest != expect_sha256:
        raise PatchError(f"SHA-256 mismatch on {target_path}: got {digest}, expected {expect_sha256}")
    return {
        "action": "verify",
        "status": "ok",
        "state": state,
        "path": str(target_path),
        "size": len(raw),
        "sha256": digest,
        "patch_va": f"0x{PATCH_VA:x}",
        "patch_file_offset": f"0x{PATCH_FILE_OFFSET:x}",
        "insn_hex": raw[PATCH_FILE_OFFSET : PATCH_FILE_OFFSET + PATCH_LEN].hex(),
        "exec_segment": seg,
    }


def do_revert(src_path: Path, dst_path: Path, *, strict_r5_sha256: bool = True) -> dict:
    raw = src_path.read_bytes()
    seg = verify_elf64_aarch64_mapping(raw)
    state = classify_state(raw)
    if state != "patched":
        raise PatchError(f"Refusing to revert binary in state '{state}' (expected 'patched')")

    occ = raw.count(PATCHED_WINDOW)
    if occ != 1:
        raise PatchError(f"Expected exactly 1 occurrence of patched 48-byte anchor window, found {occ}")

    mut = bytearray(raw)
    mut[PATCH_FILE_OFFSET : PATCH_FILE_OFFSET + PATCH_LEN] = ORIG_INSN_BYTES
    reverted_bytes = bytes(mut)

    if classify_state(reverted_bytes) != "original":
        raise PatchError("Post-revert anchor verification failed")

    reverted_sha = sha256_bytes(reverted_bytes)
    if strict_r5_sha256:
        if len(reverted_bytes) != R5_ORIG_SIZE or reverted_sha != R5_ORIG_SHA256:
            raise PatchError(
                f"Reverted SHA-256/size mismatch against R5 stock: "
                f"got size={len(reverted_bytes)} sha256={reverted_sha}, "
                f"expected size={R5_ORIG_SIZE} sha256={R5_ORIG_SHA256}"
            )

    atomic_write(dst_path, reverted_bytes, 0o644)
    return {
        "action": "revert",
        "status": "reverted",
        "input_path": str(src_path),
        "output_path": str(dst_path),
        "size": len(reverted_bytes),
        "patched_sha256": sha256_bytes(raw),
        "reverted_sha256": reverted_sha,
        "matches_r5_stock": (len(reverted_bytes) == R5_ORIG_SIZE and reverted_sha == R5_ORIG_SHA256),
        "patch_va": f"0x{PATCH_VA:x}",
        "patch_file_offset": f"0x{PATCH_FILE_OFFSET:x}",
        "exec_segment": seg,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Reversible surgical binary patcher for HallCoverStateSupervisor shell_frame spam."
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--apply", action="store_true", help="Apply 4-byte tbz->nop surgical patch.")
    mode.add_argument("--verify", action="store_true", help="Verify anchor and patch state.")
    mode.add_argument("--revert", action="store_true", help="Revert 4-byte surgical patch back to stock.")

    ap.add_argument("--in", dest="in_path", required=True, help="Input libaudio_policy_ext.z.so path.")
    ap.add_argument("--out", dest="out_path", help="Output path (defaults to --in for in-place update).")
    ap.add_argument(
        "--expect-state",
        choices=("patched", "original"),
        default="patched",
        help="Expected state for --verify (default: patched).",
    )
    ap.add_argument("--expect-sha256", help="Optional expected SHA-256 for --verify.")
    ap.add_argument(
        "--allow-non-r5-sha256",
        action="store_true",
        help="Skip strict R5 stock SHA-256 check (still enforces ELF + 36-byte anchor Fail-Closed).",
    )
    ap.add_argument(
        "--allow-already-patched",
        action="store_true",
        help="Allow --apply to succeed idempotently if input is already cleanly patched.",
    )
    ap.add_argument("--json", action="store_true", help="Emit JSON output.")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    src_path = Path(args.in_path)
    dst_path = Path(args.out_path) if args.out_path else src_path

    try:
        if not src_path.is_file():
            raise PatchError(f"Input file not found: {src_path}")
        if args.apply:
            res = do_apply(
                src_path,
                dst_path,
                strict_r5_sha256=not args.allow_non_r5_sha256,
                allow_already_patched=args.allow_already_patched,
            )
        elif args.verify:
            res = do_verify(
                src_path,
                expect_state=args.expect_state,
                expect_sha256=args.expect_sha256,
                strict_r5_sha256=not args.allow_non_r5_sha256,
            )
        else:
            res = do_revert(
                src_path,
                dst_path,
                strict_r5_sha256=not args.allow_non_r5_sha256,
            )
    except PatchError as exc:
        err = {"ok": False, "error": str(exc)}
        if args.json:
            print(json.dumps(err, indent=2, sort_keys=True))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    res["ok"] = True
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(
            f"OK [{res['action']}] status={res.get('status')} "
            f"sha256={res.get('patched_sha256') or res.get('reverted_sha256') or res.get('sha256')}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
