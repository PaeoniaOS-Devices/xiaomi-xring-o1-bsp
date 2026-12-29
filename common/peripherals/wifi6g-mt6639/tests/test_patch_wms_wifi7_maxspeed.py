#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Instruction-level AArch64 emulation & fail-closed tests for patch_wms_wifi7_maxspeed.py (V2).

Covers:
  - V1 (0x1ac48c): all standards 11a/b/g/n/ac/ax/be & channel widths 20/40/80/160/80+80/320 MHz
  - V2 (0x172aa8..0x172f40): IEEE 802.11be EHT Operation IE (0xff ext 0x6a) channelWidth decode
    for 20/40/80/160/320 MHz, reserved widths 5..7, short/absent EHT Op Info, truncated/negative
    size, missing EHT IE HE/VHT/HT/ERP fallback, and end-to-end 320 MHz -> 5764 Mbps pipeline
  - State machine: UNPATCHED -> PATCHED_V2, PATCHED_V1 -> PATCHED_V2, idempotency, fail-closed
  - Live donor .130 SP10 (4d83fb8d...) verification + bidirectional composition with 6 GHz coex
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))
import patch_wms_wifi7_maxspeed as pw  # noqa: E402


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _u32(v: int) -> int:
    return v & 0xFFFFFFFF


def _u64(v: int) -> int:
    return v & 0xFFFFFFFFFFFFFFFF


def _s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - (1 << 32) if (v & (1 << 31)) else v


def _s64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    return v - (1 << 64) if (v & (1 << 63)) else v


def _decode_bitmask_imm(n_bit: int, imms: int, immr: int, reg_bits: int) -> int:
    """Exact ARMv8 DecodeBitMasks() for logical immediate instructions (AND/ANDS/TST/ORR)."""
    combined = (n_bit << 6) | (~imms & 0x3F)
    length = combined.bit_length() - 1
    assert length >= 1
    esize = 1 << length
    levels = esize - 1
    s = imms & levels
    r = immr & levels
    welem = (1 << (s + 1)) - 1
    # Rotate right by r within esize bits
    if r:
        welem = ((welem >> r) | (welem << (esize - r))) & levels
    # Replicate across reg_bits
    out = 0
    for shift in range(0, reg_bits, esize):
        out |= welem << shift
    return out


def _flags_sub(a: int, b: int, bits: int) -> tuple[int, int, int, int]:
    mask = (1 << bits) - 1
    ua, ub = a & mask, b & mask
    r = (ua - ub) & mask
    n = (r >> (bits - 1)) & 1
    z = 1 if r == 0 else 0
    c = 1 if ua >= ub else 0
    sa = ua - (1 << bits) if (ua >> (bits - 1)) else ua
    sb = ub - (1 << bits) if (ub >> (bits - 1)) else ub
    sr = r - (1 << bits) if (r >> (bits - 1)) else r
    v = 1 if ((sa >= 0 and sb < 0 and sr < 0) or (sa < 0 and sb >= 0 and sr >= 0)) else 0
    return (n, z, c, v)


def _cond(cond: int, nzcv: tuple[int, int, int, int]) -> bool:
    n, z, c, v = nzcv
    base = cond >> 1
    if base == 0:
        res = z == 1
    elif base == 1:
        res = c == 1
    elif base == 2:
        res = n == 1
    elif base == 3:
        res = v == 1
    elif base == 4:
        res = c == 1 and z == 0
    elif base == 5:
        res = n == v
    elif base == 6:
        res = z == 0 and n == v
    else:
        res = True
    return (not res) if (cond & 1) else res


class MiniWifiEmu:
    """Exact AArch64 emulator covering 0x1ac48c..0x1ac644 and 0x172aa8..0x172f44."""

    RET = 0xDEADC0DE00000000

    def __init__(self, elf: bytes) -> None:
        self.elf = elf
        self.x = [0] * 32
        self.ram: dict[int, int] = {}  # byte-addressable virtual RAM
        self.sp = 0x7FFF0000
        self.nzcv = (0, 0, 0, 0)
        self._init_got()

    def _init_got(self) -> None:
        self.ram.clear()
        self._write_u64(0x288518, 0x28F930)
        self._write_u64(0x288520, 0x28F934)
        self._write_u64(0x288528, 0x28F938)
        self._write_u64(0x288530, 0x28F93C)
        for addr, val in ((0x28F930, 4500), (0x28F934, 5000), (0x28F938, 6667), (0x28F93C, 8333)):
            self._write_u32(addr, val)
        # HiLog GOT stubs for unpatched paths
        self._write_u64(0x287F78, 0x28F980)
        self._write_u64(0x287F80, 0x28F990)
        self._write_u32(0x28F990, 0)

    def _write_bytes(self, addr: int, raw: bytes) -> None:
        for i, b in enumerate(raw):
            self.ram[addr + i] = b

    def _write_u32(self, addr: int, val: int) -> None:
        self._write_bytes(addr, struct.pack("<I", _u32(val)))

    def _write_u64(self, addr: int, val: int) -> None:
        self._write_bytes(addr, struct.pack("<Q", _u64(val)))

    def _read_u8(self, addr: int) -> int:
        if addr in self.ram:
            return self.ram[addr]
        if 0 <= addr < len(self.elf):
            return self.elf[addr]
        return 0

    def _read_u32(self, addr: int) -> int:
        return sum(self._read_u8(addr + i) << (8 * i) for i in range(4))

    def _read_u64(self, addr: int) -> int:
        return sum(self._read_u8(addr + i) << (8 * i) for i in range(8))

    def _step(self, pc: int) -> int:
        ins = struct.unpack_from("<I", self.elf, pc - pw.TEXT_VMA_DELTA)[0]
        npc = pc + 4

        if ins in (0xD503201F, 0xD503237F, 0xD50323FF):  # nop/pacibsp/autibsp
            pass
        elif ins == 0xD65F03C0:  # ret
            npc = self.x[30]
        elif (ins & 0xFC000000) == 0x14000000:  # b
            npc = pc + (_sext(ins & 0x3FFFFFF, 26) << 2)
        elif (ins & 0xFC000000) == 0x94000000:  # bl (HiLogPrintDictNew@plt stubbed as no-op)
            self.x[0] = 0
        elif (ins & 0xFF000010) == 0x54000000:  # b.cond
            if _cond(ins & 0xF, self.nzcv):
                npc = pc + (_sext((ins >> 5) & 0x7FFFF, 19) << 2)
        elif (ins & 0x7E000000) == 0x34000000:  # cbz/cbnz
            sf = (ins >> 31) & 1
            rt = ins & 31
            val = _u64(self.x[rt]) if sf else _u32(self.x[rt])
            if (val != 0) if ((ins >> 24) & 1) else (val == 0):
                npc = pc + (_sext((ins >> 5) & 0x7FFFF, 19) << 2)
        elif (ins & 0x7E000000) == 0x36000000:  # tbz/tbnz
            rt = ins & 31
            bit_pos = (((ins >> 31) & 1) << 5) | ((ins >> 19) & 0x1F)
            bit_val = (self.x[rt] >> bit_pos) & 1
            if (bit_val != 0) if ((ins >> 24) & 1) else (bit_val == 0):
                npc = pc + (_sext((ins >> 5) & 0x3FFF, 14) << 2)
        elif (ins & 0x9F000000) == 0x90000000:  # adrp
            imm = (((ins >> 5) & 0x7FFFF) << 2) | ((ins >> 29) & 3)
            self.x[ins & 31] = _u64((pc & ~0xFFF) + (_sext(imm, 21) << 12))
        elif (ins & 0x9F000000) == 0x10000000:  # adr
            imm = (((ins >> 5) & 0x7FFFF) << 2) | ((ins >> 29) & 3)
            self.x[ins & 31] = _u64(pc + _sext(imm, 21))
        elif (ins & 0x7F800000) == 0x52800000:  # movz
            sf = (ins >> 31) & 1
            hw = ((ins >> 21) & 3) * 16
            val = ((ins >> 5) & 0xFFFF) << hw
            self.x[ins & 31] = _u64(val) if sf else _u32(val)
        elif (ins & 0x7F800000) == 0x12800000:  # movn
            sf = (ins >> 31) & 1
            hw = ((ins >> 21) & 3) * 16
            val = ~(((ins >> 5) & 0xFFFF) << hw)
            self.x[ins & 31] = _u64(val) if sf else _u32(val)
        elif (ins & 0x7F800000) == 0x72800000:  # movk
            sf = (ins >> 31) & 1
            hw = ((ins >> 21) & 3) * 16
            imm = (ins >> 5) & 0xFFFF
            cur = self.x[ins & 31]
            cur = (cur & ~(0xFFFF << hw)) | (imm << hw)
            self.x[ins & 31] = _u64(cur) if sf else _u32(cur)
        elif (ins & 0xFF800000) == 0x91000000:  # add x, x, #imm12
            rd, rn = ins & 31, (ins >> 5) & 31
            imm = (ins >> 10) & 0xFFF
            base = self.sp if rn == 31 else self.x[rn]
            val = _u64(base + imm)
            if rd == 31:
                self.sp = val
            else:
                self.x[rd] = val
        elif (ins & 0xFF800000) == 0x11000000:  # add w, w, #imm12
            rd, rn = ins & 31, (ins >> 5) & 31
            imm = (ins >> 10) & 0xFFF
            self.x[rd] = _u32(_u32(self.x[rn]) + imm)
        elif (ins & 0xFF800000) == 0xD1000000:  # sub x, x, #imm12
            rd, rn = ins & 31, (ins >> 5) & 31
            imm = (ins >> 10) & 0xFFF
            base = self.sp if rn == 31 else self.x[rn]
            val = _u64(base - imm)
            if rd == 31:
                self.sp = val
            else:
                self.x[rd] = val
        elif (ins & 0xFF800000) == 0x51000000:  # sub w, w, #imm12
            rd, rn = ins & 31, (ins >> 5) & 31
            imm = (ins >> 10) & 0xFFF
            self.x[rd] = _u32(_u32(self.x[rn]) - imm)
        elif (ins & 0xFF800000) == 0x71000000:  # subs/cmp w, #imm12
            rd, rn = ins & 31, (ins >> 5) & 31
            imm = (ins >> 10) & 0xFFF
            self.nzcv = _flags_sub(self.x[rn], imm, 32)
            if rd != 31:
                self.x[rd] = _u32(self.x[rn] - imm)
        elif (ins & 0x7F200000) == 0x0B000000:  # add shifted reg (w/x)
            sf = (ins >> 31) & 1
            rd, rn, rm = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31
            shift_type = (ins >> 22) & 3
            amt = (ins >> 10) & 0x3F
            bits = 64 if sf else 32
            mask = (1 << bits) - 1
            op2 = self.x[rm] & mask
            if shift_type == 0:
                op2 = (op2 << amt) & mask
            elif shift_type == 1:
                op2 = op2 >> amt
            elif shift_type == 2:
                op2 = (_s64(op2) >> amt) & mask if sf else (_s32(op2) >> amt) & mask
            res = ((self.x[rn] & mask) + op2) & mask
            self.x[rd] = _u64(res) if sf else _u32(res)
        elif (ins & 0xFFE00000) == 0x8B200000:  # add x, x, w/x extended
            rd, rn, rm = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31
            opt = (ins >> 13) & 7
            amt = (ins >> 10) & 7
            if opt == 2:  # uxtw
                op2 = _u32(self.x[rm]) << amt
            elif opt == 6:  # sxtw
                op2 = _s32(self.x[rm]) << amt
            else:
                op2 = _u64(self.x[rm]) << amt
            self.x[rd] = _u64(self.x[rn] + op2)
        elif (ins & 0xFFE0FC00) == 0x4B000000:  # sub w, w, w
            rd, rn, rm = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31
            self.x[rd] = _u32(_u32(self.x[rn]) - _u32(self.x[rm]))
        elif (ins & 0xFFE0FC00) == 0x6B000000:  # subs/cmp w, w
            rd, rn, rm = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31
            self.nzcv = _flags_sub(self.x[rn], self.x[rm], 32)
            if rd != 31:
                self.x[rd] = _u32(self.x[rn] - self.x[rm])
        elif (ins & 0xFFE0FFE0) == 0x2A0003E0:  # orr w, wzr, w (mov w)
            self.x[ins & 31] = _u32(self.x[(ins >> 16) & 31])
        elif (ins & 0x7F800000) in (0x12000000, 0x72000000):  # and / ands / tst imm
            sf = (ins >> 31) & 1
            is_set = ((ins >> 29) & 3) == 3
            bits = 64 if sf else 32
            n_bit = (ins >> 22) & 1
            immr = (ins >> 16) & 0x3F
            imms = (ins >> 10) & 0x3F
            imm = _decode_bitmask_imm(n_bit, imms, immr, bits)
            rd, rn = ins & 31, (ins >> 5) & 31
            mask = (1 << bits) - 1
            r = (self.x[rn] & mask) & imm
            if is_set:
                self.nzcv = ((r >> (bits - 1)) & 1, 1 if r == 0 else 0, 0, 0)
            if rd != 31:
                self.x[rd] = _u64(r) if sf else _u32(r)
        elif (ins & 0xFF200000) == 0x0A000000:  # and w, w, w, shift
            rd, rn, rm = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31
            shift_type = (ins >> 22) & 3
            amt = (ins >> 10) & 0x3F
            op2 = _u32(self.x[rm])
            if shift_type == 0:
                op2 = _u32(op2 << amt)
            elif shift_type == 1:
                op2 = op2 >> amt
            elif shift_type == 2:
                op2 = _u32(_s32(op2) >> amt)
            self.x[rd] = _u32(_u32(self.x[rn]) & op2)
        elif (ins & 0xFFC00000) == 0x53000000:  # ubfm w (lsl/lsr/ubfx)
            rd, rn = ins & 31, (ins >> 5) & 31
            immr = (ins >> 16) & 0x1F
            imms = (ins >> 10) & 0x1F
            src = _u32(self.x[rn])
            if imms >= immr:
                width = imms - immr + 1
                self.x[rd] = _u32((src >> immr) & ((1 << width) - 1))
            else:
                lshift = (32 - immr) & 31
                mask = (1 << (imms + 1)) - 1
                self.x[rd] = _u32((src & mask) << lshift)
        elif (ins & 0x7FE00C00) == 0x1A800000:  # csel
            sf = (ins >> 31) & 1
            rd, rn, rm, cond = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31, (ins >> 12) & 0xF
            v = self.x[rn] if _cond(cond, self.nzcv) else self.x[rm]
            self.x[rd] = _u64(v) if sf else _u32(v)
        elif (ins & 0x7FE00C00) == 0x1A800400:  # csinc (cinc/cset)
            sf = (ins >> 31) & 1
            rd, rn, rm, cond = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31, (ins >> 12) & 0xF
            v = self.x[rn] if _cond(cond, self.nzcv) else (self.x[rm] + 1)
            self.x[rd] = _u64(v) if sf else _u32(v)
        elif (ins & 0x7FE00C00) == 0x5A800400:  # csneg (cneg)
            sf = (ins >> 31) & 1
            rd, rn, rm, cond = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31, (ins >> 12) & 0xF
            v = self.x[rn] if _cond(cond, self.nzcv) else (-self.x[rm])
            self.x[rd] = _u64(v) if sf else _u32(v)
        elif (ins & 0xFFE08000) == 0x1B000000:  # madd w
            rd, rn, rm, ra = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31, (ins >> 10) & 31
            self.x[rd] = _u32(self.x[ra] + self.x[rn] * self.x[rm])
        elif (ins & 0xFFE0FC00) == 0x9B007C00:  # mul x
            rd, rn, rm = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31
            self.x[rd] = _u64(self.x[rn] * self.x[rm])
        elif (ins & 0xFFE0FC00) == 0x9AC00C00:  # sdiv x
            rd, rn, rm = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31
            a, b = _s64(self.x[rn]), _s64(self.x[rm])
            assert b != 0
            self.x[rd] = _u64(int(a / b))
        elif (ins & 0xFFFFFC00) == 0x93407C00:  # sxtw
            rd, rn = ins & 31, (ins >> 5) & 31
            self.x[rd] = _u64(_s32(self.x[rn]))
        elif (ins & 0xFFC00000) == 0xF9400000:  # ldr x, [x/sp, #imm]
            rd, rn = ins & 31, (ins >> 5) & 31
            base = self.sp if rn == 31 else self.x[rn]
            off = ((ins >> 10) & 0xFFF) * 8
            self.x[rd] = self._read_u64(base + off)
        elif (ins & 0xFFC00000) == 0xB9400000:  # ldr w, [x/sp, #imm]
            rd, rn = ins & 31, (ins >> 5) & 31
            base = self.sp if rn == 31 else self.x[rn]
            off = ((ins >> 10) & 0xFFF) * 4
            self.x[rd] = self._read_u32(base + off)
        elif (ins & 0xFFC00000) == 0xB9800000:  # ldrsw x, [x/sp, #imm]
            rd, rn = ins & 31, (ins >> 5) & 31
            base = self.sp if rn == 31 else self.x[rn]
            off = ((ins >> 10) & 0xFFF) * 4
            self.x[rd] = _u64(_s32(self._read_u32(base + off)))
        elif (ins & 0xFFC00000) == 0x39400000:  # ldrb w, [x/sp, #imm]
            rd, rn = ins & 31, (ins >> 5) & 31
            base = self.sp if rn == 31 else self.x[rn]
            off = (ins >> 10) & 0xFFF
            self.x[rd] = self._read_u8(base + off)
        elif (ins & 0xFFE00C00) == 0x38400000:  # ldurb w, [x/sp, #simm9]
            rd, rn = ins & 31, (ins >> 5) & 31
            base = self.sp if rn == 31 else self.x[rn]
            off = _sext((ins >> 12) & 0x1FF, 9)
            self.x[rd] = self._read_u8(base + off)
        elif (ins & 0xFFC00000) == 0xF9000000:  # str x, [x/sp, #imm]
            rt, rn = ins & 31, (ins >> 5) & 31
            base = self.sp if rn == 31 else self.x[rn]
            off = ((ins >> 10) & 0xFFF) * 8
            self._write_u64(base + off, self.x[rt])
        elif (ins & 0xFFC00000) == 0xB9000000:  # str w, [x/sp, #imm]
            rt, rn = ins & 31, (ins >> 5) & 31
            base = self.sp if rn == 31 else self.x[rn]
            off = ((ins >> 10) & 0xFFF) * 4
            self._write_u32(base + off, self.x[rt])
        elif (ins & 0xFFE0FC00) == 0xF8605800:  # ldr x, [x, w, uxtw #3]
            rd, rn, rm = ins & 31, (ins >> 5) & 31, (ins >> 16) & 31
            addr = self.x[rn] + (_u32(self.x[rm]) << 3)
            self.x[rd] = self._read_u64(addr)
        elif (ins & 0xFFC00000) == 0xA9000000:  # stp x, x, [sp, #imm]
            rt, rt2, rn = ins & 31, (ins >> 10) & 31, (ins >> 5) & 31
            off = _sext((ins >> 15) & 0x7F, 7) * 8
            base = self.sp if rn == 31 else self.x[rn]
            self._write_u64(base + off, self.x[rt])
            self._write_u64(base + off + 8, self.x[rt2])
        elif (ins & 0xFFC00000) == 0xA9400000:  # ldp x, x, [sp, #imm]
            rt, rt2, rn = ins & 31, (ins >> 10) & 31, (ins >> 5) & 31
            off = _sext((ins >> 15) & 0x7F, 7) * 8
            base = self.sp if rn == 31 else self.x[rn]
            self.x[rt] = self._read_u64(base + off)
            self.x[rt2] = self._read_u64(base + off + 8)
        else:
            raise AssertionError(f"Unsupported opcode {ins:#010x} @ {pc:#x}")
        self.x[31] = 0
        return npc

    def run(self, w0: int, w1: int, w2: int) -> int:
        self._init_got()
        self.x = [0] * 32
        self.x[0], self.x[1], self.x[2] = _u32(w0), _u32(w1), _u32(w2)
        self.x[30] = self.RET
        self.sp = 0x7FFF0000
        pc = 0x1AC48C
        for _ in range(400):
            if pc == self.RET:
                return _s32(self.x[0])
            pc = self._step(pc)
        raise AssertionError("Instruction limit exceeded in 0x1ac48c")

    def run_ie_channel_width(
        self,
        *,
        eht_bytes: bytes | None = None,
        he_bytes: bytes | None = None,
        vht_bytes: bytes | None = None,
        ht_bytes: bytes | None = None,
        erp_present: bool = False,
        eht_size_override: int | None = None,
        primary_freq: int = 5180,
        init_cw: int = -1,
    ) -> dict[str, int]:
        """Emulate 0x172aa8..0x172b9c (GetChanWidthCenterFreq) on InfoElems stack slots."""
        self._init_got()
        self.x = [0] * 32
        self.sp = 0x7FFF0000
        self.nzcv = (0, 0, 0, 0)

        for off in (0xE0, 0xE8, 0xF0, 0xF8, 0x118, 0x130, 0x158):
            self._write_u64(self.sp + off, 0)
        for off in (0x3FC, 0x400, 0x404, 0x408, 0x40C, 0x410, 0x414, 0x2C8, 0x2CC):
            self._write_u32(self.sp + off, 0)
        self._write_u32(self.sp + 0x2C0, primary_freq)
        self._write_u32(self.sp + 0x2C4, init_cw)

        heap = 0x60000000

        def alloc_ie(stack_off: int, elem_id: int, content: bytes, size_ov: int | None = None) -> None:
            nonlocal heap
            ie_ptr = heap
            heap += 0x20
            buf_ptr = heap
            heap += max(0x20, (len(content) + 15) & ~15)
            self._write_bytes(buf_ptr, content)
            self._write_u32(ie_ptr + 0x0, elem_id)
            self._write_u64(ie_ptr + 0x8, buf_ptr)
            self._write_u32(ie_ptr + 0x10, len(content) if size_ov is None else size_ov)
            self._write_u64(self.sp + stack_off, ie_ptr)

        if eht_bytes is not None:
            alloc_ie(0x158, 0xFF, eht_bytes, eht_size_override)
        if he_bytes is not None:
            alloc_ie(0x130, 0xFF, he_bytes)
        if vht_bytes is not None:
            alloc_ie(0x118, 0xC0, vht_bytes)
        if ht_bytes is not None:
            alloc_ie(0xF8, 0x3D, ht_bytes)
        if erp_present:
            alloc_ie(0xE8, 0x2A, b"\x00")

        pc = 0x172AA8
        for _ in range(400):
            if pc == 0x172B9C:
                return {
                    "is11be": _s32(self._read_u32(self.sp + 0x3FC)),
                    "is11ac": _s32(self._read_u32(self.sp + 0x400)),
                    "is11n": _s32(self._read_u32(self.sp + 0x404)),
                    "is11ax": _s32(self._read_u32(self.sp + 0x408)),
                    "is_erp": _s32(self._read_u32(self.sp + 0x40C)),
                    "channel_width": _s32(self._read_u32(self.sp + 0x2C4)),
                    "center_freq0": _s32(self._read_u32(self.sp + 0x2C8)),
                    "center_freq1": _s32(self._read_u32(self.sp + 0x2CC)),
                }
            pc = self._step(pc)
        raise AssertionError("Instruction limit exceeded in 0x172aa8..0x172b9c")


def _make_he_6ghz_ie(width_code: int, ccfs0: int = 47, ccfs1: int = 0) -> bytes:
    """Build IEEE 802.11ax HE Operation IE (ext=0x24) carrying 6 GHz Operation Info."""
    # content[0]=0x24, [1..3]=HE Op Params (bit1 of [3]=6GHz Op Info Present, bit6 of [2]=0),
    # [4..6]=BSS Color+Basic MCS, [7]=Primary Ch, [8]=Control(width_code & 3), [9]=CCFS0, [10]=CCFS1, [11]=MinRate
    return bytes([0x24, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 37, width_code & 0x3, ccfs0, ccfs1, 0x00])


def _make_eht_op_ie(cw: int, *, info_present: bool = True, ext_id: int = 0x6A, extra_ctrl_bits: int = 0) -> bytes:
    """Build IEEE 802.11be EHT Operation IE (ext=0x6a)."""
    params = 0x01 if info_present else 0x00
    base = bytes([ext_id, params, 0xFF, 0xFF, 0xFF, 0xFF])
    if not info_present:
        return base
    return base + bytes([(extra_ctrl_bits & 0xF8) | (cw & 0x07), 47, 31])


def _synthetic_wms_bytes() -> bytes:
    """Build minimal synthetic AArch64 ELF image for V1 (0x1ac48c) + V2 (0x172aa8..0x172f44)."""
    buf = bytearray(0x1AC700)
    buf[:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    struct.pack_into("<H", buf, 18, 183)  # EM_AARCH64
    struct.pack_into("<3Q", buf, pw.SC_TABLE_11AX_VA, *pw.SC_TABLE_11AX_EXPECT)
    struct.pack_into("<3Q", buf, 0x68B48, 52, 108, 234)

    # V1 function (0x1ac48c..0x1ac644)
    v1_words = {
        0x1AC48C: 0x35000060, 0x1AC490: 0x12800000, 0x1AC494: 0xD65F03C0,
        0x1AC498: 0xD503237F, 0x1AC49C: 0xD100C3FF, 0x1AC4A0: 0xA9017BFD,
        0x1AC4A4: 0xA9024FF4, 0x1AC4A8: 0x910043FD, 0x1AC4AC: 0x51000408,
        0x1AC4B0: 0x71000D1F, 0x1AC4B4: 0x54000142, 0x1AC4B8: 0x900006E9,
        0x1AC4BC: 0x52812008, 0x1AC4C0: 0x2A0103F3, 0x1AC4C4: 0x2A1F03E2,
        0x1AC4C8: 0x5280002A, 0x1AC4CC: 0x5280060B, 0x1AC4D0: 0xF9428D29,
        0x1AC4D4: 0x72A007A8, 0x1AC4D8: 0x14000010, 0x1AC4DC: 0x7100141F,
        0x1AC4E0: 0x540006E0, 0x1AC4E4: 0x7100101F, 0x1AC4E8: pw.ORIG_BRANCH_U32,
        0x1AC4EC: 0x900006E9, 0x1AC4F0: 0x529DD008, 0x1AC4F4: 0x7100005F,
        0x1AC4F8: 0x52800D8A, 0x1AC4FC: 0x5280068B, 0x1AC500: 0x2A0103F3,
        0x1AC504: 0xF9429129, 0x1AC508: 0x72A006C8, 0x1AC50C: 0x1A9F07E2,
        0x1AC510: 0x9A8A016B, 0x1AC514: 0x5280004A, 0x1AC518: 0x12807CCC,
        0x1AC51C: 0x528D870D, 0x1AC520: 0xB9400129, 0x1AC524: 0x72A0002D,
        0x1AC528: 0x1B0C344C,
        0x1AC594: 0x71002E9F, 0x1AC598: 0x52800168, 0x1AC59C: 0x1A88B288,
        0x1AC5A0: 0x7200027F, 0x1AC5A4: 0x1A941100, 0x1AC5A8: 0xA9424FF4,
        0x1AC5AC: 0xA9417BFD, 0x1AC5B0: 0x9100C3FF, 0x1AC5B4: 0xD50323FF,
        0x1AC5B8: 0xD65F03C0, 0x1AC5BC: 0x529DD008, 0x1AC5C0: 0x2A0103F3,
        0x1AC5C4: 0x72A006C8, 0x1AC5C8: 0x7100085F, 0x1AC5CC: 0x54000248,
        0x1AC5D0: 0x90FFF5E9, 0x1AC5D4: 0x912D2129, 0x1AC5D8: 0xF862592B,
        0x1AC5DC: 0xD503201F, 0x1AC5E0: 0x10719AC9, 0x1AC5E4: 0x17FFFFCC,
        0x1AC5E8: 0x5290A008, 0x1AC5EC: 0x2A0103F3, 0x1AC5F0: 0x72A019E8,
        0x1AC5F4: 0x7100085F, 0x1AC5F8: 0x540001A8, 0x1AC5FC: 0x90FFF5E9,
        0x1AC600: 0x912D8129, 0x1AC604: 0xF862592B, 0x1AC608: 0xD503201F,
        0x1AC60C: 0x10719989, 0x1AC610: 0x17FFFFC1, 0x1AC614: 0x900006E9,
        0x1AC618: 0x52800062, 0x1AC61C: 0x5280004A, 0x1AC620: 0x52803A8B,
        0x1AC624: 0xF9429529, 0x1AC628: 0x17FFFFBC, 0x1AC62C: 0x900006E9,
        0x1AC630: 0x52800062, 0x1AC634: 0x5280004A, 0x1AC638: 0x5280F50B,
        0x1AC63C: 0xF9429929, 0x1AC640: 0x17FFFFB6,
    }
    for vma, word in v1_words.items():
        struct.pack_into("<I", buf, vma - pw.TEXT_VMA_DELTA, word)
    struct.pack_into(f"<{len(pw.ORIG_BLOCK_U32)}I", buf, pw.BLOCK_VMA - pw.TEXT_VMA_DELTA, *pw.ORIG_BLOCK_U32)

    # V2 synthetic IE channelWidth dispatcher (0x172aa8..0x172f44) matching donor branch layout
    v2_words = {
        0x16FCD8: 0xD503237F,  # scan_pacibsp guard
        # 0x172aa8..0x172ac0: EHT Op IE check -> 0x172c34
        0x172AA8: 0xF940AFE9, 0x172AAC: 0xB40000C9, 0x172AB0: 0xF9400528,
        0x172AB4: 0xB4000088, 0x172AB8: 0xB9401129, 0x172ABC: 0x7100193F,
        0x172AC0: 0x54000BA2,
        # 0x172ac4..0x172adc: HE Op IE check -> 0x172c4c
        0x172AC4: 0xF9409BE9, 0x172AC8: 0xB40000C9, 0x172ACC: 0xF9400528,
        0x172AD0: 0xB4000088, 0x172AD4: 0xB940112A, 0x172AD8: 0x71001D5F,
        0x172ADC: 0x54000B82,
        # 0x172ae0..0x172af8: VHT Op IE check -> 0x172cc4
        0x172AE0: 0xF9408FE9, 0x172AE4: 0xB40000C9, 0x172AE8: 0xF9400528,
        0x172AEC: 0xB4000088, 0x172AF0: 0xB9401129, 0x172AF4: 0x71000D3F,
        0x172AF8: 0x54000E62,
        # 0x172afc..0x172b14: HT Op IE check -> 0x172ce8
        0x172AFC: 0xF9407FE9, 0x172B00: 0xB40000C9, 0x172B04: 0xF9400528,
        0x172B08: 0xB4000088, 0x172B0C: 0xB9401129, 0x172B10: 0x71000D3F,
        0x172B14: 0x54000EA2,
        # 0x172b18..0x172b4c: rates/extRates skip to 0x172b50
        0x172B18: 0xF9407BE9, 0x172B1C: 0xB40000C9, 0x172B20: 0xF9400528,
        0x172B24: 0xB4000088, 0x172B28: 0xB9801129, 0x172B2C: 0x7100213F,
        0x172B30: 0x54000FA2,
        0x172B34: 0xF94073E9, 0x172B38: 0xB40000C9, 0x172B3C: 0xF9400528,
        0x172B40: 0xB4000088, 0x172B44: 0xB9801129, 0x172B48: 0x7100113F,
        0x172B4C: 0x54001022,
        # 0x172b9c: cleanup anchor
        0x172B9C: 0xF9416BE0,
        # 0x172c34..0x172c48: stock EHT is11be=1
        0x172C34: 0x39400108, 0x172C38: 0x7101A91F, 0x172C3C: 0x54FFF441,
        0x172C40: 0x52800028, 0x172C44: 0xB903FFE8, 0x172C48: 0x17FFFF9F,
        # 0x172c4c..0x172cc0: HE Op IE 6GHz/VHT dispatch
        0x172C4C: 0x3940010A, 0x172C50: 0x7100915F, 0x172C54: 0x54FFF461,
        0x172C58: 0x3940090A, 0x172C5C: 0x5280002D, 0x172C60: 0x39400D0B,
        0x172C64: 0x5280012E, 0x172C68: 0x721A015F, 0x172C6C: 0xB9040BED,
        0x172C70: 0x528000CD, 0x172C74: 0x5302056C, 0x172C78: 0x1A8E01AD,
        0x172C7C: 0xB940112E, 0x172C80: 0x8B4A1DA9, 0x172C84: 0x528000AD,
        0x172C88: 0x0A8C7DAC, 0x172C8C: 0x0B0C012C, 0x172C90: 0x6B0C01DF,
        0x172C94: 0x54FFF26B, 0x172C98: 0x37080E4B, 0x172C9C: 0x3637F22A,
        0x172CA0: 0x39401D0A, 0x172CA4: 0x5280002B, 0x172CA8: 0x39402109,
        0x172CAC: 0x39402508, 0x172CB0: 0xB90403EB, 0x172CB4: 0x3500032A,
        0x172CB8: 0x12800008, 0x172CBC: 0xB902C7E8, 0x172CC0: 0x17FFFF88,
        # 0x172cc4..0x172ce4: VHT Op IE
        0x172CC4: 0x3940010A, 0x172CC8: 0x5280002B, 0x172CCC: 0x39400509,
        0x172CD0: 0x39400908, 0x172CD4: 0xB90403EB, 0x172CD8: 0x3500020A,
        0x172CDC: 0x12800008, 0x172CE0: 0xB902C7E8, 0x172CE4: 0x17FFFF86,
        # 0x172ce8..0x172d20: HT Op IE + VHT width branch
        0x172CE8: 0x39400508, 0x172CEC: 0x72000509, 0x172CF0: 0xB942C3E8,
        0x172CF4: 0x1A9F07EA, 0x172CF8: 0xB902C7EA, 0x172CFC: 0x34000A69,
        0x172D00: 0x71000D3F, 0x172D04: 0x540007E0, 0x172D08: 0x7100053F,
        0x172D0C: 0x540007E1, 0x172D10: 0x11002908, 0x172D14: 0x1400004D,
        0x172D18: 0x35000428, 0x172D1C: 0x5280004A, 0x172D20: 0x14000024,
        # 0x172d98: rates exit redirect
        0x172D98: 0x17FFFF81,
        # 0x172d9c..0x172e04: VHT width/freq + convergence 0x172dc4
        0x172D9C: 0x6B08012A, 0x172DA0: 0x5A8A554A, 0x172DA4: 0x7100215F,
        0x172DA8: 0x5280006A, 0x172DAC: 0x1A8A054A, 0x172DB0: 0xB902C7EA,
        0x172DB4: 0x350000A9, 0x172DB8: 0xB902CBE9, 0x172DBC: 0x35000148,
        0x172DC0: 0xB902CFE8, 0x172DC4: 0x17FFFF76,
        0x172DC8: 0x5100812A, 0x172DCC: 0x7102355F, 0x172DD0: 0x54000448,
        0x172DD4: 0x0B090929, 0x172DD8: 0x5282710A, 0x172DDC: 0x0B0A0129,
        0x172DE0: 0x17FFFFF6,
        0x172DE4: 0x51008109, 0x172DE8: 0x7102353F, 0x172DEC: 0x540006A8,
        0x172DF0: 0x0B080908, 0x172DF4: 0x52827109, 0x172DF8: 0x0B090108,
        0x172DFC: 0x17FFFFF1, 0x172E00: 0x51002908, 0x172E04: 0x14000011,
        # 0x172e44..0x172e5c: HT exit + convergence 0x172e54
        0x172E44: 0x2A1F03E8, 0x172E48: 0xB902CBE8, 0x172E4C: 0x52800028,
        0x172E50: 0xB90407E8, 0x172E54: 0x17FFFF52,
        0x172E58: 0x12800009, 0x172E5C: 0x17FFFFD7,
        # 0x172e60..0x172f40: HE 6GHz Op Info decode (writes [sp,#0x2c4] @ 0x172e98)
        0x172E60: 0x91000508, 0x172E64: 0x8B08012A, 0x172E68: 0x8B294108,
        0x172E6C: 0x3940054A, 0x172E70: 0x39400909, 0x172E74: 0x39400D08,
        0x172E78: 0x1200054A, 0x172E7C: 0x71000D5F, 0x172E80: 0x540000C1,
        0x172E84: 0x6B09010A, 0x172E88: 0x5A8A554A, 0x172E8C: 0x7100215F,
        0x172E90: 0x5280006A, 0x172E94: 0x1A8A054A, 0x172E98: 0xB902C7EA,
        0x172E9C: 0x35000369, 0x172EA0: 0xB902CBE9, 0x172EA4: 0x34FFF8E8,
        0x172EA8: 0x7103A51F, 0x172EAC: 0x540000A8, 0x172EB0: 0x7100091F,
        0x172EB4: 0x540003A1, 0x172EB8: 0x5282E5E8, 0x172EBC: 0x17FFFFC1,
        0x172EC0: 0x12800008, 0x172EC4: 0x17FFFFBF,
        0x172F08: 0x7103A53F, 0x172F0C: 0x540000A8, 0x172F10: 0x7100093F,
        0x172F14: 0x54000101, 0x172F18: 0x5282E5E9, 0x172F1C: 0x17FFFFE1,
        0x172F20: 0x12800009, 0x172F24: 0x17FFFFDF,
        0x172F28: 0x0B080908, 0x172F2C: 0x5282E7C9, 0x172F30: 0x17FFFFB2,
        0x172F34: 0x0B090929, 0x172F38: 0x5282E7CA, 0x172F3C: 0x0B0A0129,
        0x172F40: 0x17FFFFD8,
    }
    for vma, word in v2_words.items():
        struct.pack_into("<I", buf, vma - pw.TEXT_VMA_DELTA, word)
    struct.pack_into(f"<{len(pw.ORIG_EHT_MAIN_U32)}I", buf, pw.EHT_MAIN_VMA - pw.TEXT_VMA_DELTA, *pw.ORIG_EHT_MAIN_U32)
    struct.pack_into(f"<{len(pw.ORIG_EHT_TAIL_U32)}I", buf, pw.EHT_TAIL_VMA - pw.TEXT_VMA_DELTA, *pw.ORIG_EHT_TAIL_U32)
    return bytes(buf)


def _apply_v1_only(orig: bytes) -> bytes:
    """Produce a legacy b000041 PATCHED_V1 image to test V1 -> V2 upgrade."""
    out = bytearray(orig)
    struct.pack_into("<I", out, pw.BRANCH_VMA - pw.TEXT_VMA_DELTA, pw.NEW_BRANCH_U32)
    struct.pack_into(f"<{len(pw.NEW_BLOCK_U32)}I", out, pw.BLOCK_VMA - pw.TEXT_VMA_DELTA, *pw.NEW_BLOCK_U32)
    return bytes(out)


def _expected_stock(std: int, is_11b: int, cw: int) -> int:
    if std == 0:
        return -1
    if 1 <= std <= 3:
        raw = 54
    elif std == 4:
        sc = 52 if cw == 0 else 108
        raw = (sc * 2 * 5000 * 1000) // 3600000
    elif std == 5:
        sc = (52, 108, 234)[cw] if cw <= 2 else 468
        raw = (sc * 2 * 6667 * 1000) // 3600000
    else:
        sc = (234, 468, 980)[cw] if cw <= 2 else 1960
        raw = (sc * 2 * 8333 * 1000) // 13600000
    if is_11b and raw > 11:
        return 11
    return raw


class TestPatchWmsWifi7MaxSpeedV2(unittest.TestCase):
    def _verify_elf(self, orig: bytes) -> None:
        # 0. Confirm stock bug before patching: 320 MHz EHT IE + 6 GHz HE 160 MHz -> stuck at cw=3 (2401 Mbps)
        self.assertEqual(pw.inspect_bytes(orig), "UNPATCHED")
        stock_emu = MiniWifiEmu(orig)
        stock_res = stock_emu.run_ie_channel_width(
            eht_bytes=_make_eht_op_ie(4),
            he_bytes=_make_he_6ghz_ie(3, ccfs0=47, ccfs1=39),
        )
        self.assertEqual(stock_res["is11be"], 1)
        self.assertEqual(stock_res["channel_width"], 3, "Stock .130 drops EHT 320 MHz back to HE 160 MHz (cw=3)")
        self.assertEqual(stock_emu.run(7, 0, stock_res["channel_width"]), 2401)

        # 1. Patch UNPATCHED -> PATCHED_V2
        patched, status = pw.patch_bytes(orig)
        self.assertEqual(status, "PATCHED_V2")
        self.assertEqual(pw.inspect_bytes(patched), "PATCHED_V2")

        # 2. Idempotency on PATCHED_V2
        patched2, status2 = pw.patch_bytes(patched)
        self.assertEqual(status2, "ALREADY_PATCHED")
        self.assertEqual(patched2, patched)

        # 3. Upgrade PATCHED_V1 -> PATCHED_V2 produces byte-identical image
        v1 = _apply_v1_only(orig)
        self.assertEqual(pw.inspect_bytes(v1), "PATCHED_V1")
        v1_emu = MiniWifiEmu(v1)
        v1_res = v1_emu.run_ie_channel_width(
            eht_bytes=_make_eht_op_ie(4),
            he_bytes=_make_he_6ghz_ie(3, ccfs0=47, ccfs1=39),
        )
        self.assertEqual(v1_res["channel_width"], 3)
        self.assertEqual(v1_emu.run(7, 0, v1_res["channel_width"]), 2882)
        upgraded, up_status = pw.patch_bytes(v1)
        self.assertEqual(up_status, "UPGRADED_V1_TO_V2")
        self.assertEqual(upgraded, patched)

        emu = MiniWifiEmu(patched)

        # 4. V1 emulation: all legacy + 11n + 11ac + 11ax unchanged
        for std in (0, 1, 2, 3, 4, 5, 6, 8):
            for is_11b in (0, 1):
                for cw in range(0, 7):
                    got = emu.run(std, is_11b, cw)
                    want = _expected_stock(std, is_11b, cw)
                    self.assertEqual(got, want, f"std={std} 11b={is_11b} cw={cw}: got={got} want={want}")

        # 5. V1 emulation: 11BE (wifiStandard == 7) exact table
        want_be = {0: 344, 1: 688, 2: 1441, 3: 2882, 4: 2882, 5: 5764, 6: 2882}
        for cw, want in want_be.items():
            self.assertEqual(emu.run(7, 0, cw), want, f"11BE cw={cw} 11b=0")
            self.assertEqual(emu.run(7, 1, cw), 11, f"11BE cw={cw} 11b=1 cap")

        # 6. V2 emulation: EHT Op IE 0x6a full bandwidth matrix (20/40/80/160/320 MHz)
        he_6g_160 = _make_he_6ghz_ie(3, ccfs0=47, ccfs1=39)
        eht_matrix = [
            (0, 0, 344),   # 20 MHz
            (1, 1, 688),   # 40 MHz
            (2, 2, 1441),  # 80 MHz
            (3, 3, 2882),  # 160 MHz (MUST NOT over-report as 320 MHz!)
            (4, 5, 5764),  # 320 MHz -> OHOS WIDTH_320MHZ = 5 -> 5764 Mbps!
        ]
        for eht_cw, want_ohos_cw, want_mbps in eht_matrix:
            for hi_bits in (0x00, 0xA8, 0xF8):
                r = emu.run_ie_channel_width(
                    eht_bytes=_make_eht_op_ie(eht_cw, extra_ctrl_bits=hi_bits),
                    he_bytes=he_6g_160,
                )
                self.assertEqual(r["is11be"], 1)
                self.assertEqual(r["is11ax"], 1)
                self.assertEqual(
                    r["channel_width"], want_ohos_cw,
                    f"EHT cw={eht_cw} hi={hi_bits:#x}: got cw={r['channel_width']} want={want_ohos_cw}",
                )
                self.assertEqual(emu.run(7, 0, r["channel_width"]), want_mbps)

        # 7. Reserved EHT width values (5, 6, 7) MUST preserve HE 6 GHz fallback (fail-safe)
        for bad_cw in (5, 6, 7):
            r = emu.run_ie_channel_width(
                eht_bytes=_make_eht_op_ie(bad_cw),
                he_bytes=_make_he_6ghz_ie(2, ccfs0=39, ccfs1=0),
            )
            self.assertEqual(r["is11be"], 1)
            self.assertEqual(r["channel_width"], 2, f"Reserved EHT cw={bad_cw} must preserve HE 80 MHz")

        # 8. EHT Op IE without EHT Op Info Present (6B short form OR bit0=0 with trailing 0x04 byte)
        r_short = emu.run_ie_channel_width(
            eht_bytes=_make_eht_op_ie(4, info_present=False),
            he_bytes=he_6g_160,
        )
        self.assertEqual(r_short["is11be"], 1)
        self.assertEqual(r_short["channel_width"], 3)
        self.assertEqual(emu.run(7, 0, r_short["channel_width"]), 2882)

        r_bit0_off = emu.run_ie_channel_width(
            eht_bytes=bytes([0x6A, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x04, 47, 31]),
            he_bytes=he_6g_160,
        )
        self.assertEqual(r_bit0_off["is11be"], 1)
        self.assertEqual(r_bit0_off["channel_width"], 3, "bit0=0 must ignore content[6]=4 and keep HE 160 MHz")

        # 9. Truncated size=8 and negative size=-1 (signed b.lt guard)
        r_trunc = emu.run_ie_channel_width(
            eht_bytes=_make_eht_op_ie(4),
            eht_size_override=8,
            he_bytes=he_6g_160,
        )
        self.assertEqual(r_trunc["is11be"], 1)
        self.assertEqual(r_trunc["channel_width"], 3)

        r_neg = emu.run_ie_channel_width(
            eht_bytes=_make_eht_op_ie(4),
            eht_size_override=-1,
            he_bytes=he_6g_160,
        )
        self.assertEqual(r_neg["channel_width"], 3)

        # 10. Wrong ext id (0x6b) ignored cleanly
        r_wrong_ext = emu.run_ie_channel_width(
            eht_bytes=_make_eht_op_ie(4, ext_id=0x6B),
            he_bytes=he_6g_160,
        )
        self.assertEqual(r_wrong_ext["is11be"], 0)
        self.assertEqual(r_wrong_ext["channel_width"], 3)

        # 11. Missing EHT IE -> HE 6 GHz 20/40/80/160 MHz (WiFi 6E) intact
        for he_w, ccfs0, ccfs1, want_ax_mbps in (
            (0, 37, 0, 286),
            (1, 35, 0, 573),
            (2, 39, 0, 1200),
            (3, 47, 39, 2401),
        ):
            r_he = emu.run_ie_channel_width(he_bytes=_make_he_6ghz_ie(he_w, ccfs0=ccfs0, ccfs1=ccfs1))
            self.assertEqual(r_he["is11be"], 0)
            self.assertEqual(r_he["is11ax"], 1)
            self.assertEqual(r_he["channel_width"], he_w)
            self.assertEqual(emu.run(6, 0, r_he["channel_width"]), want_ax_mbps)

        # 12. VHT-only (WiFi 5 80/160 MHz), HT-only (WiFi 4 20/40 MHz), ERP-only (11g), EHT-only (320 MHz)
        r_vht80 = emu.run_ie_channel_width(vht_bytes=bytes([1, 42, 0]))
        self.assertEqual((r_vht80["is11ac"], r_vht80["channel_width"]), (1, 2))
        r_vht160 = emu.run_ie_channel_width(vht_bytes=bytes([1, 42, 50]))
        self.assertEqual((r_vht160["is11ac"], r_vht160["channel_width"]), (1, 3))
        r_ht20 = emu.run_ie_channel_width(ht_bytes=bytes([36, 0x00, 0x00]))
        self.assertEqual((r_ht20["is11n"], r_ht20["channel_width"]), (1, 0))
        r_ht40 = emu.run_ie_channel_width(ht_bytes=bytes([36, 0x01, 0x00]))
        self.assertEqual((r_ht40["is11n"], r_ht40["channel_width"]), (1, 1))
        r_erp = emu.run_ie_channel_width(erp_present=True)
        self.assertEqual(r_erp["is_erp"], 1)
        r_eht_only = emu.run_ie_channel_width(eht_bytes=_make_eht_op_ie(4))
        self.assertEqual((r_eht_only["is11be"], r_eht_only["channel_width"]), (1, 5))
        self.assertEqual(emu.run(7, 0, r_eht_only["channel_width"]), 5764)

    def test_01_synthetic_all_standards_and_eht_widths(self) -> None:
        self._verify_elf(_synthetic_wms_bytes())

    def test_02_fail_closed_tamper_rejection(self) -> None:
        base = _synthetic_wms_bytes()
        # Tamper V1 branch
        bad = bytearray(base)
        bad[pw.BRANCH_VMA - pw.TEXT_VMA_DELTA] ^= 1
        with self.assertRaises(pw.Wifi7PatchError):
            pw.patch_bytes(bytes(bad))

        # Tamper V2 EHT main
        bad_eht = bytearray(base)
        bad_eht[pw.EHT_MAIN_VMA - pw.TEXT_VMA_DELTA] ^= 1
        with self.assertRaises(pw.Wifi7PatchError):
            pw.patch_bytes(bytes(bad_eht))

        # Tamper V2 redirect (partial V2 state)
        bad_red = bytearray(base)
        struct.pack_into("<I", bad_red, pw.EHT_REDIRECTS[0][1] - pw.TEXT_VMA_DELTA, pw.EHT_REDIRECTS[0][3])
        with self.assertRaises(pw.Wifi7PatchError):
            pw.patch_bytes(bytes(bad_red))

        # Tamper V2-only without V1 (hybrid forbidden)
        patched_v2, _ = pw.patch_bytes(base)
        bad_hybrid = bytearray(patched_v2)
        struct.pack_into("<I", bad_hybrid, pw.BRANCH_VMA - pw.TEXT_VMA_DELTA, pw.ORIG_BRANCH_U32)
        struct.pack_into(f"<{len(pw.ORIG_BLOCK_U32)}I", bad_hybrid, pw.BLOCK_VMA - pw.TEXT_VMA_DELTA, *pw.ORIG_BLOCK_U32)
        with self.assertRaises(pw.Wifi7PatchError):
            pw.patch_bytes(bytes(bad_hybrid))

        # Tamper guard anchors (epilogue, scan pacibsp, eht cleanup, eht is11be, he6g store, 11ax table)
        for vma in (0x1AC594, 0x16FCD8, 0x172B9C, 0x172C44, 0x172E98):
            bg = bytearray(base)
            struct.pack_into("<I", bg, vma - pw.TEXT_VMA_DELTA, 0xD503201F)
            with self.assertRaises(pw.Wifi7PatchError, msg=f"Guard {vma:#x} must reject tamper"):
                pw.patch_bytes(bytes(bg))

        bad_sc = bytearray(base)
        struct.pack_into("<Q", bad_sc, pw.SC_TABLE_11AX_VA + 16, 999)
        with self.assertRaises(pw.Wifi7PatchError):
            pw.patch_bytes(bytes(bad_sc))

    def test_03_live_b000040_donor130_binary_and_coex_composition(self) -> None:
        b40_ext = os.environ.get("DIJUN_B40_EXTRACT", "")
        if not b40_ext:
            self.skipTest("DIJUN_B40_EXTRACT not set")
        wms = Path(b40_ext) / "libwifi_manager_service.z.so"
        if not wms.is_file():
            self.skipTest(f"missing {wms}")
        raw = wms.read_bytes()
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(),
            "4d83fb8d5d00c3049271a5ae29a3c7d7dac3ac90f3814327bcaedd05e371f2f2",
        )
        self._verify_elf(raw)

        # Verify strict VMA disjointness with all patch_wms_6ghz_coex.py sites & guards
        import patch_wms_6ghz_coex as p6  # noqa: E402

        coex_vmas: set[int] = set()
        for s in (
            p6.BASELINE_W49G_SITES
            + p6.MOD06_CORE_SITES
            + p6.SCORE_PARITY_SITES
            + p6.COUNTRY_CODE_REVERT_SITES
            + p6.COUNTRY_CODE_G2_CAVE_SITES
        ):
            coex_vmas.add(s.vma)
        for g in p6.RESERVED_GUARD_SITES:
            coex_vmas.add(g.vma)

        w7_vmas: set[int] = {pw.BRANCH_VMA}
        w7_vmas.update(range(pw.BLOCK_VMA, pw.BLOCK_VMA + 4 * len(pw.NEW_BLOCK_U32), 4))
        w7_vmas.update(range(pw.EHT_MAIN_VMA, pw.EHT_MAIN_VMA + 4 * len(pw.NEW_EHT_MAIN_U32), 4))
        w7_vmas.update(range(pw.EHT_TAIL_VMA, pw.EHT_TAIL_VMA + 4 * len(pw.NEW_EHT_TAIL_U32), 4))
        w7_vmas.update(vma for _, vma, _, _ in pw.EHT_REDIRECTS)
        w7_vmas.update(vma for _, vma, _ in pw.GUARD_ANCHORS)
        self.assertTrue(
            w7_vmas.isdisjoint(coex_vmas),
            f"WiFi 7 V2 VMAs overlap 6 GHz coex VMAs: {sorted(hex(x) for x in (w7_vmas & coex_vmas))}",
        )

        # Deterministic R1 == R2 check on live donor .130 binary
        p_r1, st_r1 = pw.patch_bytes(raw)
        p_r2, st_r2 = pw.patch_bytes(raw)
        self.assertEqual((st_r1, st_r2), ("PATCHED_V2", "PATCHED_V2"))
        self.assertEqual(hashlib.sha256(p_r1).hexdigest(), hashlib.sha256(p_r2).hexdigest())


if __name__ == "__main__":
    unittest.main(verbosity=2)
