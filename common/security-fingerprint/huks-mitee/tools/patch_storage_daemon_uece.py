#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic in-place ARM64 patcher for HarmonyOS 7.0 storage_daemon::UnlockUece.

Root Cause (P0-2, Day-0 PIN 12300101 / ret -38):
  On non-FBEX/UECE platforms (/dev/fbex_uece absent), KeyManager::IsUeceSupport()
  (VA 0x1f10e0) returns false. Both UpdateKeyContext (0xf2550) and
  UpdateKeyContextByKeyType (0x1f93d0) check IsUeceSupport() and skip el5 re-encryption,
  but UnlockUece (0xf7434..0xf7660) omits the IsUeceSupport() check and passes the
  un-updated el5/100/version_0 key to DoDecryptClassE -> HuksHdiFinish (-38
  HKS_ERROR_VERIFICATION_FAILED).

Patch Strategy (zero section resize, zero CFI/BTI/PAC impact, stack-safe):
  1. Reuse 8 redundant HiLog::Debug instructions at 0xf7480..0xf749c (immediately
     after HiLogPrintDictNew already logged UnlockUece entry) as a local trampoline:
       f7480: b    0xf74a0            ; normal entry bypasses trampoline
       f7484: sub  x0, x29, #0xd0     ; restore GetUserElKey arg0..arg3
       f7488: mov  w1, w19
       f748c: mov  w2, #0x5
       f7490: mov  w3, #0x1
       f7494: b    0xf7588            ; call original bl GetUserElKey
       f7498: nop
       f749c: nop
  2. Replace 0xf7570..0xf7584 (immediately before 0xf7588: bl GetUserElKey):
       f7570: strb w23, [x21, #0x20]         ; preserved original store
       f7574: stp  xzr, xzr, [x29, #-0xd0]   ; zero std::shared_ptr<BaseKey> {0, 0}
       f7578: bl   0x1f10e0                  ; w0 = IsUeceSupport()
       f757c: cbz  w0, 0xf758c               ; !UECE -> x21=0 -> cbz x21, 0xf7660 (E_OK=0)
       f7580: b    0xf7484                   ; UECE  -> run original GetUserElKey
       f7584: nop
  3. Patch ReadClassE (0x209c38..0x20a0b8) !IsFBEXSupported() branch at 0x20a07c:
       ReadClassE saves bool *isSupport in x25 at 0x209c78 (mov x25, x4), calls
       IsFBEXSupported() at 0x209cf8, and on false branches exclusively via
       0x209cfc (tbz w0, #0, 0x20a034) without clearing *isSupport (unlike the
       0x20a298 /dev/fbex_uece ENOENT path which executes strb wzr, [x25]).
       Replacing the unused nop at 0x20a07c with strb wzr, [x25] (0x3900033f)
       closes both EncryptClassE and DecryptClassE on non-FBEX platforms.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.dont_write_bytecode = True

VA_TRAMPOLINE = 0x0F7480
VA_GUARD_SITE = 0x0F7570
VA_GET_USER_EL_KEY_CALL = 0x0F7588
VA_IS_UECE_SUPPORT = 0x1F10E0
VA_READ_CLASS_E_PROLOGUE_X25 = 0x209C78
VA_READ_CLASS_E_FBEX_CHECK = 0x209CF8
VA_READ_CLASS_E_CLR_SLOT = 0x20A078

ORIG_TRAMPOLINE_WORDS: tuple[int, ...] = (
    0x900008E0,  # f7480: adrp x0, 0x213000
    0x91242000,  # f7484: add  x0, x0, #0x908
    0xF0FFFD41,  # f7488: adrp x1, 0xa2000
    0x91138C21,  # f748c: add  x1, x1, #0x4e3
    0xAA1503E2,  # f7490: mov  x2, x21
    0x5280EF03,  # f7494: mov  w3, #0x778
    0x2A1303E4,  # f7498: mov  w4, w19
    0x94046689,  # f749c: bl   HiLog::Debug@plt
)

ORIG_GUARD_WORDS: tuple[int, ...] = (
    0xD10343A0,  # f7570: sub  x0, x29, #0xd0
    0x2A1303E1,  # f7574: mov  w1, w19
    0x528000A2,  # f7578: mov  w2, #0x5
    0x52800023,  # f757c: mov  w3, #0x1
    0x390082B7,  # f7580: strb w23, [x21, #0x20]
    0xA9337FBF,  # f7584: stp  xzr, xzr, [x29, #-0xd0]
)

ANCHOR_AFTER_GUARD_WORDS: tuple[int, ...] = (
    0x9403E5C4,  # f7588: bl    0x1f0c98 (GetUserElKey)
    0xF85303B5,  # f758c: ldur  x21, [x29, #-0xd0]
    0x381103BF,  # f7590: sturb wzr, [x29, #-0xf0]
    0xB4000675,  # f7594: cbz   x21, 0xf7660
)

ANCHOR_IS_UECE_PROLOGUE: tuple[int, ...] = (
    0xD503237F,  # 1f10e0: pacibsp
    0xD10103FF,  # 1f10e4: sub sp, sp, #0x40
    0xA9017BFD,  # 1f10e8: stp x29, x30, [sp, #0x10]
)

ANCHOR_READ_CLASS_E_X25: tuple[int, ...] = (
    0xAA0403F9,  # 209c78: mov x25, x4 (bool *isSupport)
)

ANCHOR_READ_CLASS_E_FBEX: tuple[int, ...] = (
    0x940006B5,  # 209cf8: bl  0x20b7cc (IsFBEXSupported)
    0x360019C0,  # 209cfc: tbz w0, #0x0, 0x20a034
)

ORIG_READ_CLASS_E_CLR_WORDS: tuple[int, ...] = (
    0x94001B02,  # 20a078: bl  HiLogPrintDictNew@plt
    0xD503201F,  # 20a07c: nop (unused slot in !IsFBEXSupported branch)
    0x1004C880,  # 20a080: adr x0, 0x213990
)

PATCHED_READ_CLASS_E_CLR_WORDS: tuple[int, ...] = (
    0x94001B02,  # 20a078: bl   HiLogPrintDictNew@plt
    0x3900033F,  # 20a07c: strb wzr, [x25] (*isSupport = false)
    0x1004C880,  # 20a080: adr  x0, 0x213990
)


def encode_b(pc: int, target: int, link: bool = False) -> int:
    delta = target - pc
    if delta % 4 != 0:
        raise ValueError(f"Unaligned branch delta: {delta}")
    imm26 = delta // 4
    if imm26 < -(1 << 25) or imm26 >= (1 << 25):
        raise ValueError(f"Branch delta out of +-128MiB range: {delta}")
    opcode = 0x94000000 if link else 0x14000000
    return opcode | (imm26 & 0x03FFFFFF)


def encode_cbz_w(pc: int, target: int, rt: int = 0) -> int:
    delta = target - pc
    if delta % 4 != 0:
        raise ValueError(f"Unaligned CBZ delta: {delta}")
    imm19 = delta // 4
    if imm19 < -(1 << 18) or imm19 >= (1 << 18):
        raise ValueError(f"CBZ delta out of +-1MiB range: {delta}")
    return 0x34000000 | ((imm19 & 0x7FFFF) << 5) | (rt & 0x1F)


PATCHED_TRAMPOLINE_WORDS: tuple[int, ...] = (
    encode_b(0x0F7480, 0x0F74A0, link=False),  # 0x14000008: b 0xf74a0
    0xD10343A0,                                # f7484: sub x0, x29, #0xd0
    0x2A1303E1,                                # f7488: mov w1, w19
    0x528000A2,                                # f748c: mov w2, #0x5
    0x52800023,                                # f7490: mov w3, #0x1
    encode_b(0x0F7494, 0x0F7588, link=False),  # 0x1400003d: b 0xf7588
    0xD503201F,                                # f7498: nop
    0xD503201F,                                # f749c: nop
)

PATCHED_GUARD_WORDS: tuple[int, ...] = (
    0x390082B7,                                       # f7570: strb w23, [x21, #0x20]
    0xA9337FBF,                                       # f7574: stp  xzr, xzr, [x29, #-0xd0]
    encode_b(0x0F7578, VA_IS_UECE_SUPPORT, link=True),# 0x9403e6da: bl 0x1f10e0 (IsUeceSupport)
    encode_cbz_w(0x0F757C, 0x0F758C, rt=0),           # 0x34000080: cbz w0, 0xf758c
    encode_b(0x0F7580, 0x0F7484, link=False),         # 0x17ffffc1: b 0xf7484
    0xD503201F,                                       # f7584: nop
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def elf64_text_va_to_off_delta(data: bytes) -> int:
    """Parse ELF64 little-endian AArch64 section headers to locate .text VA - file_offset."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("Not an ELF binary")
    if data[4] != 2 or data[5] != 1:
        raise ValueError("Expected ELF64 little-endian binary")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 183:  # EM_AARCH64
        raise ValueError(f"Expected EM_AARCH64 (183), got {e_machine}")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        raise ValueError("Missing ELF section headers")
    shstr_hdr = e_shoff + e_shstrndx * e_shentsize
    shstr_off, shstr_sz = struct.unpack_from("<QQ", data, shstr_hdr + 24)
    shstr = data[shstr_off : shstr_off + shstr_sz]
    for i in range(e_shnum):
        hdr = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from("<I", data, hdr)[0]
        end = shstr.index(0, sh_name)
        name = shstr[sh_name:end].decode("utf-8", errors="replace")
        if name == ".text":
            sh_addr, sh_offset = struct.unpack_from("<QQ", data, hdr + 16)
            return sh_addr - sh_offset
    raise ValueError("ELF binary has no .text section")


def read_words(buf: bytes | bytearray, off: int, count: int) -> tuple[int, ...]:
    if off < 0 or off + count * 4 > len(buf):
        raise ValueError(f"Offset 0x{off:x} (+{count*4}) out of range ({len(buf)})")
    return struct.unpack_from(f"<{count}I", buf, off)


def write_words(buf: bytearray, off: int, words: tuple[int, ...]) -> None:
    struct.pack_into(f"<{len(words)}I", buf, off, *words)


def patch_storage_daemon_bytes(data: bytes) -> tuple[bytes, dict]:
    delta = elf64_text_va_to_off_delta(data)
    off_tramp = VA_TRAMPOLINE - delta
    off_guard = VA_GUARD_SITE - delta
    off_after = VA_GET_USER_EL_KEY_CALL - delta
    off_uece = VA_IS_UECE_SUPPORT - delta
    off_rce_x25 = VA_READ_CLASS_E_PROLOGUE_X25 - delta
    off_rce_fbex = VA_READ_CLASS_E_FBEX_CHECK - delta
    off_rce_clr = VA_READ_CLASS_E_CLR_SLOT - delta

    got_after = read_words(data, off_after, len(ANCHOR_AFTER_GUARD_WORDS))
    if got_after != ANCHOR_AFTER_GUARD_WORDS:
        raise ValueError(
            f"UnlockUece post-guard anchor mismatch at 0x{VA_GET_USER_EL_KEY_CALL:x}: "
            f"got {[hex(w) for w in got_after]}"
        )
    got_uece = read_words(data, off_uece, len(ANCHOR_IS_UECE_PROLOGUE))
    if got_uece != ANCHOR_IS_UECE_PROLOGUE:
        raise ValueError(
            f"IsUeceSupport prologue mismatch at 0x{VA_IS_UECE_SUPPORT:x}: "
            f"got {[hex(w) for w in got_uece]}"
        )
    if read_words(data, off_rce_x25, len(ANCHOR_READ_CLASS_E_X25)) != ANCHOR_READ_CLASS_E_X25:
        raise ValueError("ReadClassE x25=isSupport prologue anchor mismatch at 0x209c78")
    if read_words(data, off_rce_fbex, len(ANCHOR_READ_CLASS_E_FBEX)) != ANCHOR_READ_CLASS_E_FBEX:
        raise ValueError("ReadClassE IsFBEXSupported anchor mismatch at 0x209cf8")

    got_tramp = read_words(data, off_tramp, len(ORIG_TRAMPOLINE_WORDS))
    got_guard = read_words(data, off_guard, len(ORIG_GUARD_WORDS))
    got_rce_clr = read_words(data, off_rce_clr, len(ORIG_READ_CLASS_E_CLR_WORDS))

    if (
        got_tramp == PATCHED_TRAMPOLINE_WORDS
        and got_guard == PATCHED_GUARD_WORDS
        and got_rce_clr == PATCHED_READ_CLASS_E_CLR_WORDS
    ):
        status = "already_patched"
        out = bytes(data)
    elif (
        got_tramp == ORIG_TRAMPOLINE_WORDS
        and got_guard == ORIG_GUARD_WORDS
        and got_rce_clr == ORIG_READ_CLASS_E_CLR_WORDS
    ):
        buf = bytearray(data)
        write_words(buf, off_tramp, PATCHED_TRAMPOLINE_WORDS)
        write_words(buf, off_guard, PATCHED_GUARD_WORDS)
        write_words(buf, off_rce_clr, PATCHED_READ_CLASS_E_CLR_WORDS)
        out = bytes(buf)
        status = "patched"
    else:
        raise ValueError(
            f"Unexpected instruction sequence in UnlockUece/ReadClassE: "
            f"tramp={[hex(w) for w in got_tramp]} guard={[hex(w) for w in got_guard]} "
            f"rce={[hex(w) for w in got_rce_clr]}"
        )

    # Post-verification round-trip on output bytes
    if (
        read_words(out, off_tramp, len(PATCHED_TRAMPOLINE_WORDS)) != PATCHED_TRAMPOLINE_WORDS
        or read_words(out, off_guard, len(PATCHED_GUARD_WORDS)) != PATCHED_GUARD_WORDS
        or read_words(out, off_after, len(ANCHOR_AFTER_GUARD_WORDS)) != ANCHOR_AFTER_GUARD_WORDS
        or read_words(out, off_rce_clr, len(PATCHED_READ_CLASS_E_CLR_WORDS)) != PATCHED_READ_CLASS_E_CLR_WORDS
    ):
        raise RuntimeError("Post-patch verification failed")

    meta = {
        "status": status,
        "text_va_minus_off": delta,
        "input_sha256": sha256_bytes(data),
        "output_sha256": sha256_bytes(out),
        "bytes": len(out),
        "va_trampoline": hex(VA_TRAMPOLINE),
        "va_guard_site": hex(VA_GUARD_SITE),
        "va_is_uece_support": hex(VA_IS_UECE_SUPPORT),
        "va_read_class_e_clr": hex(VA_READ_CLASS_E_CLR_SLOT + 4),
        "patched_trampoline_words": [f"0x{w:08x}" for w in PATCHED_TRAMPOLINE_WORDS],
        "patched_guard_words": [f"0x{w:08x}" for w in PATCHED_GUARD_WORDS],
        "patched_read_class_e_word": f"0x{PATCHED_READ_CLASS_E_CLR_WORDS[1]:08x}",
    }
    return out, meta


def main() -> int:
    ap = argparse.ArgumentParser(description="Patch storage_daemon::UnlockUece with IsUeceSupport() guard.")
    ap.add_argument("--input", required=True, type=Path, help="Input stock storage_daemon binary")
    ap.add_argument("--output", required=True, type=Path, help="Output patched storage_daemon binary")
    ap.add_argument("--report-json", type=Path, default=None, help="Optional JSON report path")
    args = ap.parse_args()

    raw = args.input.read_bytes()
    out, meta = patch_storage_daemon_bytes(raw)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(out)
    args.output.chmod(0o755)
    if args.report_json:
        args.report_json.parent.mkdir(parents=True, exist_ok=True)
        args.report_json.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
