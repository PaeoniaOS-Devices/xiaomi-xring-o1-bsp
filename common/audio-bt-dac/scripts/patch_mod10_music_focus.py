#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Reversible surgical binary patcher for dijun #10 Huawei Music audio focus conflict (Path A).

Root cause (proven instruction-by-instruction on R2 system_b.img + Linux 6.18 binder.c):
  In /system/lib64/platformsdk/libmedia_client.z.so,
  OHOS::Media::MediaServiceProxy::GetSubSystemAbilityWithTimeOut (VA 0x7aef8)
  constructs MessageOption(TF_ASYNC=1, TF_WAIT_TIME=8) at VA 0x7af9c (file offset 0x79f9c)
  when sending code=1 (GET_SUBSYSTEM_ASYNC) to media_service.
  On standard Linux 6.18 drivers/android/binder.c:5314-5324, TF_ONE_WAY transactions have
  t->from == NULL, so kernel fills trd->sender_euid = appUid (20020049) while leaving
  trd->sender_pid = 0. Consequently all 4 IPCSkeleton::GetCallingPid() sites in
  media_service receive 0, PlayerServer::appPid_ becomes 0, and AudioRendererPrivate
  (libaudio_renderer.z.so:0x50958 cbz w8) falls back to getpid() (media_service PID),
  causing AudioPolicyService focus collision against foreground com.huawei.hmsapp.music.

Surgical 4-byte fix:
  VA 0x7af9c (file offset 0x79f9c, .text + 0x2df9c):
    Original: 21 00 80 52   (0x52800021: mov w1, #0x1  // MessageOption::TF_ASYNC)
    Patched:  e1 03 1f 2a   (0x2a1f03e1: mov w1, wzr   // MessageOption::TF_SYNC)

Deadlock safety (proven by disassembly):
  - MediaServiceStub::GetSystemAbilityAync (libmedia_service.z.so:0x136e14) ignores
    MessageOption flags and replies to the client via MediaReplyProxy::SendSubSystemAbilityAync
    (0x1351d0), which uses MessageOption::TF_ASYNC (0x135234: mov w1, #0x1, non-blocking).
  - MediaServiceStub::GetSystemAbilityAync returns 0; BinderInvoker::Transaction
    (libipc_single.z.so:0x7c8bc) immediately calls SendReply(empty_reply, 0, 0).
  - MediaReplyStub::SendSubSystemAbilityAync (libmedia_client.z.so:0x79f80) acquires only
    MediaReplyStub::mutex_ (this+0x88) and notifies its condition_variable.
  - Direct AudioRenderer clients (Douyin, Bilibili, voice calls) never call this path.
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

TARGET_REL_PATH = "/system/lib64/platformsdk/libmedia_client.z.so"
TARGET_MODE = "0644"
TARGET_OWNER = "0:0"
TARGET_SELINUX_CONTEXT = "u:object_r:system_lib_file:s0"

R2_ORIG_SIZE = 1554640
R2_ORIG_SHA256 = "595fba79b69930cf9e0a0a029e53674b7da7df5ffcea7a3af86a3a9a5a2f3b68"
R2_PATCHED_SHA256 = "572baf8c1220707491df5b61305ffb4ce339e789eae3d16f37158b22a1c2ba4d"

PATCH_VA = 0x7AF9C
PATCH_FILE_OFFSET = 0x79F9C
ANCHOR_WINDOW_START = 0x79F8C
ANCHOR_PREFIX_LEN = 16
PATCH_LEN = 4
ANCHOR_SUFFIX_LEN = 16

# VA 0x7af8c..0x7af98:
#   7af8c: ad0783e0  stp q0, q0, [sp, #0xf0]
#   7af90: ad0883e0  stp q0, q0, [sp, #0x110]
#   7af94: 94037fff  bl  MessageParcel::MessageParcel()@plt
#   7af98: 910103e0  add x0, sp, #0x40
ANCHOR_PREFIX = bytes.fromhex("e08307ade08308adff7f0394e0030191")

# VA 0x7af9c:
#   orig: 52800021  mov w1, #0x1   (MessageOption::TF_ASYNC)
#   new:  2a1f03e1  mov w1, wzr    (MessageOption::TF_SYNC)
ORIG_INSN_BYTES = bytes.fromhex("21008052")
PATCHED_INSN_BYTES = bytes.fromhex("e1031f2a")

# VA 0x7afa0..0x7afac:
#   7afa0: 52800102  mov w2, #0x8
#   7afa4: f90023ff  str xzr, [sp, #0x40]
#   7afa8: 940380c6  bl  MessageOption::MessageOption(int, int)@plt
#   7afac: f94002c8  ldr x8, [x22]
ANCHOR_SUFFIX = bytes.fromhex("02018052ff2300f9c6800394c80240f9")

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
    strict_r2_sha256: bool = True,
    allow_already_patched: bool = False,
) -> dict:
    raw = src_path.read_bytes()
    orig_sha = sha256_bytes(raw)
    seg = verify_elf64_aarch64_mapping(raw)
    state = classify_state(raw)

    if state == "patched":
        if not allow_already_patched:
            raise PatchError(
                "Input binary already contains patched bytes at 0x79f9c "
                "(pass --allow-already-patched to accept idempotently)"
            )
        occ_pat = raw.count(PATCHED_WINDOW)
        if occ_pat != 1:
            raise PatchError(
                f"Expected exactly 1 occurrence of patched 36-byte anchor window, found {occ_pat}"
            )
        if strict_r2_sha256:
            if len(raw) != R2_ORIG_SIZE or orig_sha != R2_PATCHED_SHA256:
                raise PatchError(
                    f"Already-patched input fails strict R2 patched SHA-256/size check: "
                    f"got size={len(raw)} sha256={orig_sha}, "
                    f"expected size={R2_ORIG_SIZE} sha256={R2_PATCHED_SHA256}"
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

    if strict_r2_sha256:
        if len(raw) != R2_ORIG_SIZE or orig_sha != R2_ORIG_SHA256:
            raise PatchError(
                f"Input binary does not match R2 stock SHA-256/size: "
                f"got size={len(raw)} sha256={orig_sha}, "
                f"expected size={R2_ORIG_SIZE} sha256={R2_ORIG_SHA256}"
            )

    # Confirm uniqueness of the 36-byte anchor window across the entire ELF
    occ = raw.count(ORIG_WINDOW)
    if occ != 1:
        raise PatchError(f"Expected exactly 1 occurrence of 36-byte anchor window, found {occ}")

    mut = bytearray(raw)
    mut[PATCH_FILE_OFFSET : PATCH_FILE_OFFSET + PATCH_LEN] = PATCHED_INSN_BYTES
    patched_bytes = bytes(mut)

    # Post-condition verification before writing
    if classify_state(patched_bytes) != "patched":
        raise PatchError("Post-patch verification failed unexpectedly")
    if len(patched_bytes) != len(raw):
        raise PatchError("Patched file size changed unexpectedly")

    diff_offsets = [i for i in range(len(raw)) if raw[i] != patched_bytes[i]]
    expected_offsets = list(range(PATCH_FILE_OFFSET, PATCH_FILE_OFFSET + PATCH_LEN))
    if diff_offsets != expected_offsets:
        raise PatchError(f"Unexpected diff offsets: {diff_offsets}")

    atomic_write(dst_path, patched_bytes, 0o644)
    return {
        "action": "apply",
        "status": "patched",
        "input_path": str(src_path),
        "output_path": str(dst_path),
        "size": len(patched_bytes),
        "original_sha256": orig_sha,
        "patched_sha256": sha256_bytes(patched_bytes),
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
    strict_r2_sha256: bool = True,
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
        raise PatchError(f"Expected exactly 1 occurrence of 36-byte anchor window, found {occ}")
    if strict_r2_sha256:
        r2_expected = R2_PATCHED_SHA256 if state == "patched" else R2_ORIG_SHA256
        if len(raw) != R2_ORIG_SIZE or digest != r2_expected:
            raise PatchError(
                f"Strict R2 {state} SHA-256/size mismatch on {target_path}: "
                f"got size={len(raw)} sha256={digest}, "
                f"expected size={R2_ORIG_SIZE} sha256={r2_expected}"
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


def do_revert(src_path: Path, dst_path: Path, *, strict_r2_sha256: bool = True) -> dict:
    raw = src_path.read_bytes()
    seg = verify_elf64_aarch64_mapping(raw)
    state = classify_state(raw)
    if state != "patched":
        raise PatchError(f"Refusing to revert binary in state '{state}' (expected 'patched')")

    occ = raw.count(PATCHED_WINDOW)
    if occ != 1:
        raise PatchError(f"Expected exactly 1 occurrence of patched 36-byte anchor window, found {occ}")

    mut = bytearray(raw)
    mut[PATCH_FILE_OFFSET : PATCH_FILE_OFFSET + PATCH_LEN] = ORIG_INSN_BYTES
    reverted_bytes = bytes(mut)

    if classify_state(reverted_bytes) != "original":
        raise PatchError("Post-revert anchor verification failed")

    reverted_sha = sha256_bytes(reverted_bytes)
    if strict_r2_sha256:
        if len(reverted_bytes) != R2_ORIG_SIZE or reverted_sha != R2_ORIG_SHA256:
            raise PatchError(
                f"Reverted SHA-256/size mismatch against R2 stock: "
                f"got size={len(reverted_bytes)} sha256={reverted_sha}, "
                f"expected size={R2_ORIG_SIZE} sha256={R2_ORIG_SHA256}"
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
        "matches_r2_stock": (len(reverted_bytes) == R2_ORIG_SIZE and reverted_sha == R2_ORIG_SHA256),
        "patch_va": f"0x{PATCH_VA:x}",
        "patch_file_offset": f"0x{PATCH_FILE_OFFSET:x}",
        "exec_segment": seg,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Reversible surgical binary patcher for #10 Huawei Music audio focus conflict (Path A)."
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--apply", action="store_true", help="Apply 4-byte TF_ASYNC->TF_SYNC surgical patch.")
    mode.add_argument("--verify", action="store_true", help="Verify anchor and patch state.")
    mode.add_argument("--revert", action="store_true", help="Revert 4-byte surgical patch back to stock.")

    ap.add_argument("--in", dest="in_path", required=True, help="Input libmedia_client.z.so path.")
    ap.add_argument("--out", dest="out_path", help="Output path (defaults to --in for in-place update).")
    ap.add_argument(
        "--expect-state",
        choices=("patched", "original"),
        default="patched",
        help="Expected state for --verify (default: patched).",
    )
    ap.add_argument("--expect-sha256", help="Optional expected SHA-256 for --verify.")
    ap.add_argument(
        "--allow-non-r2-sha256",
        action="store_true",
        help="Skip strict R2 stock SHA-256 check (still enforces ELF + 36-byte anchor Fail-Closed).",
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
                strict_r2_sha256=not args.allow_non_r2_sha256,
                allow_already_patched=args.allow_already_patched,
            )
        elif args.verify:
            res = do_verify(
                src_path,
                expect_state=args.expect_state,
                expect_sha256=args.expect_sha256,
                strict_r2_sha256=not args.allow_non_r2_sha256,
            )
        else:
            res = do_revert(
                src_path,
                dst_path,
                strict_r2_sha256=not args.allow_non_r2_sha256,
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
