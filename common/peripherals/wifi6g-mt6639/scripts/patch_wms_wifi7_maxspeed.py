#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic, fail-closed AArch64 patcher for libwifi_manager_service.z.so (WiFi 7 V2).

Donor .130 SP10 root causes (2,748,296 B, SHA-256 4d83fb8d5d00c304...):
  1. V1 (11BE max speed table @ 0x1ac48c):
     Function 0x1ac48c(w0=wifiStandard, w1=is11b, w2=channelWidth) calculates
     maxSupported{Rx,Tx}LinkSpeed copied into WifiLinkedInfo by 0x1abc14 / 0x212030.
     In stock .130 SP10, 0x1ac4e8 jumps to the 11ax fallback (0x1ac5e8) for every
     standard > 5, including WiFi 7 (wifiStandard == 7), capping 11BE at 2401 Mbps.
     V1 reuses 0x1ac52c..0x1ac590 (26 slots) for 2SS 4096-QAM 5/6 (10000), div=13600000,
     subcarriers [234, 468, 980, 1960, 1960, 3920] => 344/688/1441/2882/2882/5764 Mbps.
  2. V2 (EHT Operation IE 0x6a 320 MHz channelWidth decode @ 0x172b50..0x172e54):
     In scan-IE parser 0x16fcd8..0x173184, 0x1728b0 stores EHT Operation IE (id=0xff,
     ext=0x6a) InfoElems* at [sp, #0x158], and 0x172c34..0x172c48 only sets [sp, #0x3fc]
     (is11be = 1) before falling through to HE Operation IE (0x172ac4), which tops out at
     channelWidth = 3 (160 MHz). Thus 320 MHz WiFi 7 APs report chwidth=3 and 2882 Mbps.
     V2 installs a pure-PIC, zero-cave post-HE/VHT/HT EHT Op IE decoder in the dead
     debug-HiLog slots 0x172b50..0x172b98 (preserving ERP [sp,#0xe8] -> [sp,#0x40c]=1)
     and 0x172c00..0x172c30, and redirects the 3 convergence branches (0x172d98/dc4/e54)
     from 0x172b9c to 0x172b60:
       - Checks ehtOp != NULL, content != NULL, (int32)size >= 9, content[0] == 0x6a,
         and EHT Operation Parameters bit 0 (EHT Op Info Present, content[1] & 1) == 1.
       - Decodes EHT Op Info Control bits [2:0] (cw = content[6] & 7):
           cw in 0..3 -> channelWidth = cw (20/40/80/160 MHz, never over-reporting 160MHz)
           cw == 4    -> channelWidth = 5  (OHOS WifiChannelWidth::WIDTH_320MHZ -> 5764 Mbps)
           cw > 4 or absent/short IE -> preserves HE/VHT/HT fallback untouched.
     Zero code cave, pacibsp/autibsp intact, zero overlap with patch_wms_6ghz_coex.py.

States recognized by inspect_bytes():
  - UNPATCHED:  V1 stock + V2 stock
  - PATCHED_V1: V1 patched + V2 stock (smoothly upgraded to PATCHED_V2 by patch_bytes)
  - PATCHED_V2: V1 patched + V2 patched (idempotent no-op)
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

TEXT_VMA_DELTA = 0x1000  # .text VMA 0xa5000 - file offset 0xa4000
EXPECTED_ELF_MAGIC = b"\x7fELF"

BRANCH_VMA = 0x1AC4E8
ORIG_BRANCH_U32 = 0x54000801  # b.ne 0x1ac5e8
NEW_BRANCH_U32 = 0x540002A1   # b.ne 0x1ac53c

BLOCK_VMA = 0x1AC52C
ORIG_BLOCK_U32: tuple[int, ...] = (
    0x90FFF366,  # 1ac52c: adrp x6, 0x18000
    0x910DBCC6,  # 1ac530: add  x6, x6, #0x36f
    0x9B0A7D6A,  # 1ac534: mul  x10, x11, x10
    0x6B09019F,  # 1ac538: cmp  w12, w9
    0x5282AC42,  # 1ac53c: mov  w2, #0x1562
    0x1A89B189,  # 1ac540: csel w9, w12, w9, lt
    0x90FFF5A3,  # 1ac544: adrp x3, 0x60000
    0x911ABC63,  # 1ac548: add  x3, x3, #0x6af
    0x93407D29,  # 1ac54c: sxtw x9, w9
    0x52800060,  # 1ac550: mov  w0, #0x3
    0x52800061,  # 1ac554: mov  w1, #0x3
    0x9B097D49,  # 1ac558: mul  x9, x10, x9
    0x52807D0A,  # 1ac55c: mov  w10, #0x3e8
    0x72A1A002,  # 1ac560: movk w2, #0xd00, lsl #16
    0x52801FE7,  # 1ac564: mov  w7, #0xff
    0x9B0A7D29,  # 1ac568: mul  x9, x9, x10
    0x9AC80D34,  # 1ac56c: sdiv x20, x9, x8
    0xF00006C8,  # 1ac570: adrp x8, 0x287000
    0x52801FE9,  # 1ac574: mov  w9, #0xff
    0xF947BD08,  # 1ac578: ldr  x8, [x8, #0xf78]
    0xB9401104,  # 1ac57c: ldr  w4, [x8, #0x10]
    0x90FFF2A8,  # 1ac580: adrp x8, 0x0
    0x910C7108,  # 1ac584: add  x8, x8, #0x31c
    0xB90003E9,  # 1ac588: str  w9, [sp]
    0x4B0800C5,  # 1ac58c: sub  w5, w6, w8
    0x94030094,  # 1ac590: bl   HiLogPrintDictNew@plt
)

NEW_BLOCK_U32: tuple[int, ...] = (
    0x6B09019F,  # 1ac52c: cmp  w12, w9
    0x1A89B189,  # 1ac530: csel w9, w12, w9, lt
    0x93407D29,  # 1ac534: sxtw x9, w9
    0x14000012,  # 1ac538: b    0x1ac580
    0x71001C1F,  # 1ac53c: cmp  w0, #7
    0x54000541,  # 1ac540: b.ne 0x1ac5e8
    0x5290A008,  # 1ac544: mov  w8, #0x8500
    0x72A019E8,  # 1ac548: movk w8, #0xcf, lsl #16 (div=13600000)
    0x2A0103F3,  # 1ac54c: mov  w19, w1
    0x7100085F,  # 1ac550: cmp  w2, #2
    0x540000A8,  # 1ac554: b.hi 0x1ac568
    0x90FFF5E9,  # 1ac558: adrp x9, 0x68000
    0x912D8129,  # 1ac55c: add  x9, x9, #0xb60
    0xF862592B,  # 1ac560: ldr  x11, [x9, w2, uxtw #3]
    0x14000005,  # 1ac564: b    0x1ac578
    0x5280F50B,  # 1ac568: mov  w11, #1960
    0x5281EA09,  # 1ac56c: mov  w9, #3920
    0x7100145F,  # 1ac570: cmp  w2, #5
    0x9A8B012B,  # 1ac574: csel x11, x9, x11, eq
    0x5280004A,  # 1ac578: mov  w10, #2
    0x5284E209,  # 1ac57c: mov  w9, #10000
    0x9B0A7D6A,  # 1ac580: mul  x10, x11, x10
    0x9B097D49,  # 1ac584: mul  x9, x10, x9
    0x52807D0A,  # 1ac588: mov  w10, #1000
    0x9B0A7D29,  # 1ac58c: mul  x9, x9, x10
    0x9AC80D34,  # 1ac590: sdiv x20, x9, x8
)

# V2: EHT Operation IE (0xff ext 0x6a) channelWidth=5 (320 MHz) decoder inside 0x16fcd8
EHT_MAIN_VMA = 0x172B50
ORIG_EHT_MAIN_U32: tuple[int, ...] = (
    0xB00008A9,  # 172b50: adrp x9, 0x287000
    0xF94077E8,  # 172b54: ldr  x8, [sp, #0xe8]
    0xF947BD29,  # 172b58: ldr  x9, [x9, #0xf78]
    0xB9401124,  # 172b5c: ldr  w4, [x9, #0x10]
    0xB4000508,  # 172b60: cbz  x8, 0x172c00
    0xB00008A8,  # 172b64: adrp x8, 0x287000
    0x90FFF586,  # 172b68: adrp x6, 0x22000
    0x9127B0C6,  # 172b6c: add  x6, x6, #0x9ec
    0x5282AC02,  # 172b70: mov  w2, #0x1560
    0x52800060,  # 172b74: mov  w0, #0x3
    0x528000C1,  # 172b78: mov  w1, #0x6
    0xF947C108,  # 172b7c: ldr  x8, [x8, #0xf80]
    0x72A1A002,  # 172b80: movk w2, #0xd00, lsl #16
    0x90FFF763,  # 172b84: adrp x3, 0x5e000
    0x911C1863,  # 172b88: add  x3, x3, #0x706
    0x4B0800C5,  # 172b8c: sub  w5, w6, w8
    0x9403E714,  # 172b90: bl   HiLogPrintDictNew@plt
    0x52800028,  # 172b94: mov  w8, #0x1
    0xB9040FE8,  # 172b98: str  w8, [sp, #0x40c]
)

NEW_EHT_MAIN_U32: tuple[int, ...] = (
    0xF94077E8,  # 172b50: ldr  x8, [sp, #0xe8]      (erpOp)
    0xB4000068,  # 172b54: cbz  x8, 0x172b60
    0x52800028,  # 172b58: mov  w8, #1
    0xB9040FE8,  # 172b5c: str  w8, [sp, #0x40c]     (isErpExist = 1)
    0xF940AFE9,  # 172b60: ldr  x9, [sp, #0x158]     (ehtOp entry)
    0xB40001C9,  # 172b64: cbz  x9, 0x172b9c
    0xF9400528,  # 172b68: ldr  x8, [x9, #0x8]       (ehtOp->content)
    0xB4000188,  # 172b6c: cbz  x8, 0x172b9c
    0xB9401129,  # 172b70: ldr  w9, [x9, #0x10]      (ehtOp->size)
    0x7100253F,  # 172b74: cmp  w9, #9
    0x5400012B,  # 172b78: b.lt 0x172b9c             (signed < 9 => skip)
    0x39400109,  # 172b7c: ldrb w9, [x8]             (content[0])
    0x7101A93F,  # 172b80: cmp  w9, #0x6a            (ext id == 106?)
    0x540000C1,  # 172b84: b.ne 0x172b9c
    0x39400509,  # 172b88: ldrb w9, [x8, #1]         (EHT Op Params)
    0x36000089,  # 172b8c: tbz  w9, #0, 0x172b9c     (EHT Op Info Present bit 0)
    0x39401909,  # 172b90: ldrb w9, [x8, #6]         (EHT Op Info Control)
    0x12000929,  # 172b94: and  w9, w9, #7           (Channel Width bits [2:0])
    0x1400001A,  # 172b98: b    0x172c00
)

EHT_TAIL_VMA = 0x172C00
ORIG_EHT_TAIL_U32: tuple[int, ...] = (
    0xB00008A8,  # 172c00: adrp x8, 0x287000
    0xF0FFF566,  # 172c04: adrp x6, 0x21000
    0x91329CC6,  # 172c08: add  x6, x6, #0xca7
    0x5282AC02,  # 172c0c: mov  w2, #0x1560
    0x52800060,  # 172c10: mov  w0, #0x3
    0x528000C1,  # 172c14: mov  w1, #0x6
    0xF947C108,  # 172c18: ldr  x8, [x8, #0xf80]
    0x72A1A002,  # 172c1c: movk w2, #0xd00, lsl #16
    0x90FFF763,  # 172c20: adrp x3, 0x5e000
    0x911C1863,  # 172c24: add  x3, x3, #0x706
    0x4B0800C5,  # 172c28: sub  w5, w6, w8
    0x9403E6ED,  # 172c2c: bl   HiLogPrintDictNew@plt
    0x17FFFFDB,  # 172c30: b    0x172b9c
)

NEW_EHT_TAIL_U32: tuple[int, ...] = (
    0x7100113F,  # 172c00: cmp  w9, #4
    0x54FFFCC8,  # 172c04: b.hi 0x172b9c             (reserved 5..7 => keep HE/VHT/HT)
    0x1A891529,  # 172c08: cinc w9, w9, eq           (4 -> 5 WIDTH_320MHZ; 0..3 -> 0..3)
    0xB902C7E9,  # 172c0c: str  w9, [sp, #0x2c4]     (channelWidth = w9)
    0x17FFFFE3,  # 172c10: b    0x172b9c             (to stock cleanup)
    0xD503201F,  # 172c14: nop
    0xD503201F,  # 172c18: nop
    0xD503201F,  # 172c1c: nop
    0xD503201F,  # 172c20: nop
    0xD503201F,  # 172c24: nop
    0xD503201F,  # 172c28: nop
    0xD503201F,  # 172c2c: nop
    0xD503201F,  # 172c30: nop
)

EHT_REDIRECTS: tuple[tuple[str, int, int, int], ...] = (
    ("br_rates", 0x172D98, 0x17FFFF81, 0x17FFFF72),  # b 0x172b9c -> b 0x172b60
    ("br_hevht", 0x172DC4, 0x17FFFF76, 0x17FFFF67),  # b 0x172b9c -> b 0x172b60
    ("br_ht",    0x172E54, 0x17FFFF52, 0x17FFFF43),  # b 0x172b9c -> b 0x172b60
)

# Guard anchors outside patch window (must remain untouched)
GUARD_ANCHORS: tuple[tuple[str, int, int], ...] = (
    ("entry_cbnz", 0x1AC48C, 0x35000060),
    ("pacibsp", 0x1AC498, 0xD503237F),
    ("madd_1ac528", 0x1AC528, 0x1B0C344C),
    ("epilogue_cmp", 0x1AC594, 0x71002E9F),
    ("autibsp", 0x1AC5B4, 0xD50323FF),
    ("ax_entry", 0x1AC5E8, 0x5290A008),
    ("scan_pacibsp", 0x16FCD8, 0xD503237F),
    ("eht_cleanup_ldr", 0x172B9C, 0xF9416BE0),
    ("eht_is11be_ldrb", 0x172C34, 0x39400108),
    ("eht_is11be_cmp", 0x172C38, 0x7101A91F),
    ("eht_is11be_str", 0x172C44, 0xB903FFE8),
    ("he6g_cw_str", 0x172E98, 0xB902C7EA),
)

SC_TABLE_11AX_VA = 0x68B60
SC_TABLE_11AX_EXPECT = (234, 468, 980)

assert len(ORIG_BLOCK_U32) == 26
assert len(NEW_BLOCK_U32) == 26
assert len(ORIG_EHT_MAIN_U32) == 19
assert len(NEW_EHT_MAIN_U32) == 19
assert len(ORIG_EHT_TAIL_U32) == 13
assert len(NEW_EHT_TAIL_U32) == 13


class Wifi7PatchError(RuntimeError):
    """Raised when input ELF fails structural or anchor validation."""


def _validate_elf_aarch64(data: bytes) -> None:
    if len(data) < BLOCK_VMA - TEXT_VMA_DELTA + 4 * len(ORIG_BLOCK_U32):
        raise Wifi7PatchError(f"ELF too small: {len(data)} bytes")
    if data[:4] != EXPECTED_ELF_MAGIC or data[4] != 2 or data[5] != 1:
        raise Wifi7PatchError("Not a 64-bit little-endian ELF")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 183:  # EM_AARCH64
        raise Wifi7PatchError(f"Unexpected e_machine={e_machine}, expected 183 (AArch64)")
    for tag, vma, expect in GUARD_ANCHORS:
        got = struct.unpack_from("<I", data, vma - TEXT_VMA_DELTA)[0]
        if got != expect:
            raise Wifi7PatchError(
                f"Guard anchor {tag}@{vma:#x} mismatch: got {got:#010x}, expect {expect:#010x}"
            )
    sc_vals = struct.unpack_from("<3Q", data, SC_TABLE_11AX_VA)
    if sc_vals != SC_TABLE_11AX_EXPECT:
        raise Wifi7PatchError(
            f"11ax subcarrier table@{SC_TABLE_11AX_VA:#x} mismatch: got {sc_vals}, expect {SC_TABLE_11AX_EXPECT}"
        )


def _decode_branch_target(vma: int, ins: int) -> int | None:
    if (ins & 0xFC000000) in (0x14000000, 0x94000000):  # b / bl
        imm = ins & 0x3FFFFFF
        if imm & (1 << 25):
            imm -= 1 << 26
        return vma + (imm << 2)
    if (ins & 0xFF000010) == 0x54000000 or (ins & 0x7E000000) == 0x34000000:  # b.cond / cbz / cbnz
        imm = (ins >> 5) & 0x7FFFF
        if imm & (1 << 18):
            imm -= 1 << 19
        return vma + (imm << 2)
    if (ins & 0x7E000000) == 0x36000000:  # tbz / tbnz
        imm = (ins >> 5) & 0x3FFF
        if imm & (1 << 13):
            imm -= 1 << 14
        return vma + (imm << 2)
    return None


def _check_branch_targets_zero_into_block(data: bytes) -> None:
    """Verify no unexpected branch lands inside V1 or V2 reused instruction windows."""
    # V1 window: 0x1ac52c..0x1ac590 inside 0x1ac48c..0x1ac644
    for vma in range(0x1AC48C, 0x1AC644, 4):
        if BLOCK_VMA <= vma < BLOCK_VMA + 4 * len(ORIG_BLOCK_U32):
            continue
        ins = struct.unpack_from("<I", data, vma - TEXT_VMA_DELTA)[0]
        target = _decode_branch_target(vma, ins)
        if target is not None and BLOCK_VMA < target < BLOCK_VMA + 4 * len(ORIG_BLOCK_U32):
            if not (vma == BRANCH_VMA and target == 0x1AC53C):
                raise Wifi7PatchError(f"Unexpected branch from {vma:#x} into V1 block {target:#x}")

    # V2 windows: 0x172b50..0x172b9c and 0x172c00..0x172c34 inside 0x1726e8..0x172f44
    eht_main_end = EHT_MAIN_VMA + 4 * len(ORIG_EHT_MAIN_U32)
    eht_tail_end = EHT_TAIL_VMA + 4 * len(ORIG_EHT_TAIL_U32)
    allowed_v2 = {
        (0x172B38, 0x172B50),
        (0x172B40, 0x172B50),
        (0x172D98, 0x172B60),
        (0x172DC4, 0x172B60),
        (0x172E54, 0x172B60),
    }
    for vma in range(0x1726E8, 0x172F44, 4):
        if (EHT_MAIN_VMA <= vma < eht_main_end) or (EHT_TAIL_VMA <= vma < eht_tail_end):
            continue
        ins = struct.unpack_from("<I", data, vma - TEXT_VMA_DELTA)[0]
        target = _decode_branch_target(vma, ins)
        if target is None:
            continue
        in_main = EHT_MAIN_VMA <= target < eht_main_end
        in_tail = EHT_TAIL_VMA <= target < eht_tail_end
        if (in_main or in_tail) and (vma, target) not in allowed_v2:
            raise Wifi7PatchError(f"Unexpected branch from {vma:#x} into V2 block {target:#x}")


def inspect_bytes(data: bytes) -> str:
    """Return 'UNPATCHED', 'PATCHED_V1', 'PATCHED_V2', or raise Wifi7PatchError."""
    _validate_elf_aarch64(data)
    _check_branch_targets_zero_into_block(data)

    br = struct.unpack_from("<I", data, BRANCH_VMA - TEXT_VMA_DELTA)[0]
    blk = struct.unpack_from(f"<{len(ORIG_BLOCK_U32)}I", data, BLOCK_VMA - TEXT_VMA_DELTA)
    if br == ORIG_BRANCH_U32 and blk == ORIG_BLOCK_U32:
        v1_state = "UNPATCHED"
    elif br == NEW_BRANCH_U32 and blk == NEW_BLOCK_U32:
        v1_state = "PATCHED"
    else:
        raise Wifi7PatchError(
            f"Unknown/partial V1 patch state: branch={br:#010x}, block0={blk[0]:#010x}"
        )

    eht_main = struct.unpack_from(f"<{len(ORIG_EHT_MAIN_U32)}I", data, EHT_MAIN_VMA - TEXT_VMA_DELTA)
    eht_tail = struct.unpack_from(f"<{len(ORIG_EHT_TAIL_U32)}I", data, EHT_TAIL_VMA - TEXT_VMA_DELTA)
    redir_words = tuple(
        struct.unpack_from("<I", data, vma - TEXT_VMA_DELTA)[0]
        for _, vma, _, _ in EHT_REDIRECTS
    )
    orig_redirs = tuple(orig for _, _, orig, _ in EHT_REDIRECTS)
    new_redirs = tuple(new for _, _, _, new in EHT_REDIRECTS)

    if eht_main == ORIG_EHT_MAIN_U32 and eht_tail == ORIG_EHT_TAIL_U32 and redir_words == orig_redirs:
        v2_state = "UNPATCHED"
    elif eht_main == NEW_EHT_MAIN_U32 and eht_tail == NEW_EHT_TAIL_U32 and redir_words == new_redirs:
        v2_state = "PATCHED"
    else:
        raise Wifi7PatchError(
            f"Unknown/partial V2 EHT patch state: main0={eht_main[0]:#010x}, "
            f"tail0={eht_tail[0]:#010x}, redirs={[hex(w) for w in redir_words]}"
        )

    if v1_state == "UNPATCHED" and v2_state == "UNPATCHED":
        return "UNPATCHED"
    if v1_state == "PATCHED" and v2_state == "UNPATCHED":
        return "PATCHED_V1"
    if v1_state == "PATCHED" and v2_state == "PATCHED":
        return "PATCHED_V2"
    raise Wifi7PatchError(f"Inconsistent hybrid state: v1={v1_state}, v2={v2_state}")


def patch_bytes(data: bytes) -> tuple[bytes, str]:
    """Apply WiFi 7 V2 (11BE max speed + EHT Op IE 0x6a 320 MHz) patch idempotently (fail-closed)."""
    state = inspect_bytes(data)
    if state == "PATCHED_V2":
        return data, "ALREADY_PATCHED"
    out = bytearray(data)
    if state == "UNPATCHED":
        struct.pack_into("<I", out, BRANCH_VMA - TEXT_VMA_DELTA, NEW_BRANCH_U32)
        struct.pack_into(f"<{len(NEW_BLOCK_U32)}I", out, BLOCK_VMA - TEXT_VMA_DELTA, *NEW_BLOCK_U32)
    struct.pack_into(f"<{len(NEW_EHT_MAIN_U32)}I", out, EHT_MAIN_VMA - TEXT_VMA_DELTA, *NEW_EHT_MAIN_U32)
    struct.pack_into(f"<{len(NEW_EHT_TAIL_U32)}I", out, EHT_TAIL_VMA - TEXT_VMA_DELTA, *NEW_EHT_TAIL_U32)
    for _, vma, _, new_w in EHT_REDIRECTS:
        struct.pack_into("<I", out, vma - TEXT_VMA_DELTA, new_w)
    verify_state = inspect_bytes(bytes(out))
    if verify_state != "PATCHED_V2":
        raise Wifi7PatchError(f"Post-patch verification failed: {verify_state}")
    return bytes(out), ("UPGRADED_V1_TO_V2" if state == "PATCHED_V1" else "PATCHED_V2")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Patch donor .130 SP10 libwifi_manager_service.z.so for WiFi 7 V2 (11BE max speed + EHT 320 MHz)"
    )
    ap.add_argument("input", type=Path, help="Input libwifi_manager_service.z.so")
    ap.add_argument("-o", "--output", type=Path, default=None, help="Output file path")
    ap.add_argument("--in-place", action="store_true", help="Atomically replace input file")
    ap.add_argument("--check", action="store_true", help="Check status only (no write)")
    args = ap.parse_args(argv)

    raw = args.input.read_bytes()
    in_sha = hashlib.sha256(raw).hexdigest()
    state = inspect_bytes(raw)
    if args.check:
        print(f"state={state} sha256={in_sha}")
        return 0 if state == "PATCHED_V2" else 2

    if not args.in_place and args.output is None:
        ap.error("Specify -o/--output or --in-place (or --check)")
    patched, status = patch_bytes(raw)
    out_sha = hashlib.sha256(patched).hexdigest()
    dst = args.input if args.in_place else args.output
    assert dst is not None
    if dst == args.input:
        fd, tmp_name = tempfile.mkstemp(prefix=".wms_wifi7_", dir=str(dst.parent))
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(patched)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp_name, dst.stat().st_mode & 0o7777)
            os.replace(tmp_name, dst)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise
    else:
        dst.write_bytes(patched)
    print(f"status={status} in_sha256={in_sha} out_sha256={out_sha} size={len(patched)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
