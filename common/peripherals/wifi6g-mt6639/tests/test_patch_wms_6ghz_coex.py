#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Host unit tests for patch_wms_6ghz_coex.py (synthetic ELF + optional real .so)."""
from __future__ import annotations

import hashlib
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))
import patch_wms_6ghz_coex as pw  # noqa: E402


def build_synthetic_aarch64_elf(
    max_vma: int,
    sites: tuple[pw.PatchSite, ...],
    guards: tuple[pw.GuardSite, ...],
    *,
    use_new_for_tags: set[str] | None = None,
    text_delta: int = pw.TEXT_VMA_DELTA,
    e_machine: int = pw.EM_AARCH64,
) -> bytearray:
    """Construct a minimal valid ELF64-LE image with a .text section at given VMA delta."""
    use_new_for_tags = use_new_for_tags or set()
    text_foff = 0x1000
    text_vma = text_foff + text_delta
    body_end = max(max_vma - pw.TEXT_VMA_DELTA + 16, text_foff + 0x1000)
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    shstr_off = (body_end + 7) & ~7
    shoff = (shstr_off + len(shstrtab) + 7) & ~7
    total = shoff + 3 * 64
    buf = bytearray(total)

    # ELF64 header
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16,
                     3, e_machine, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 2)

    buf[shstr_off:shstr_off + len(shstrtab)] = shstrtab
    # Section 1: .text
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 64,
                     1, 1, 6, text_vma, text_foff, body_end - text_foff, 0, 0, 4096, 0)
    # Section 2: .shstrtab
    struct.pack_into("<IIQQQQIIQQ", buf, shoff + 128,
                     7, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)

    for s in sites:
        w = s.new_u32 if s.tag in use_new_for_tags else s.orig_u32
        struct.pack_into("<I", buf, s.vma - pw.TEXT_VMA_DELTA, w)
    for g in guards:
        struct.pack_into("<I", buf, g.vma - pw.TEXT_VMA_DELTA, g.expect_u32)
    return buf


class TestPatchWms6GhzCoex(unittest.TestCase):
    def setUp(self) -> None:
        base_tmp = os.environ.get("DIJUN_TEST_TMPDIR")
        if base_tmp:
            os.makedirs(base_tmp, exist_ok=True)
            self.td = Path(tempfile.mkdtemp(prefix="ut_pwms_", dir=base_tmp))
        else:
            self.td = Path(tempfile.mkdtemp(prefix="ut_pwms_", dir="."))

    def tearDown(self) -> None:
        if self.td.exists():
            shutil.rmtree(self.td)

    def _make_wms_buf(
        self,
        pre_patched_w49g: bool = True,
        with_w38r2_us_hooks: bool = False,
    ) -> bytearray:
        all_sites = (
            pw.BASELINE_W49G_SITES
            + pw.MOD06_CORE_SITES
            + pw.SCORE_PARITY_SITES
            + pw.COUNTRY_CODE_REVERT_SITES
            + pw.COUNTRY_CODE_G2_CAVE_SITES
        )
        max_vma = max([s.vma for s in all_sites] + [g.vma for g in pw.RESERVED_GUARD_SITES])
        pre = {s.tag for s in pw.BASELINE_W49G_SITES} if pre_patched_w49g else set()
        if not with_w38r2_us_hooks:
            pre |= {s.tag for s in pw.COUNTRY_CODE_REVERT_SITES}
            pre |= {s.tag for s in pw.COUNTRY_CODE_G2_CAVE_SITES}
        return build_synthetic_aarch64_elf(max_vma, all_sites, pw.RESERVED_GUARD_SITES, use_new_for_tags=pre)

    def test_anchor_counts_and_uniqueness(self) -> None:
        freq_tags = [
            s.tag for s in pw.BASELINE_W49G_SITES if s.tag.startswith("A")
        ] + [s.tag for s in pw.MOD06_CORE_SITES] + [
            s.tag for s in pw.SCORE_PARITY_SITES
        ] + [g.tag for g in pw.RESERVED_GUARD_SITES if g.tag.startswith("A")]
        self.assertEqual(len(freq_tags), 28, "Must cover exact 28 WMS frequency anchors")
        self.assertEqual(len(pw.COUNTRY_CODE_REVERT_SITES), 5, "Must cover G1(4) + G2(1) country revert words")
        self.assertEqual(len(pw.COUNTRY_CODE_G2_CAVE_SITES), 9, "Must cover 9-word G2 cave stub")
        vmas = (
            [s.vma for s in pw.BASELINE_W49G_SITES]
            + [s.vma for s in pw.MOD06_CORE_SITES]
            + [s.vma for s in pw.SCORE_PARITY_SITES]
            + [s.vma for s in pw.COUNTRY_CODE_REVERT_SITES]
            + [s.vma for s in pw.COUNTRY_CODE_G2_CAVE_SITES]
            + [g.vma for g in pw.RESERVED_GUARD_SITES]
        )
        self.assertEqual(len(vmas), len(set(vmas)), "Duplicate VMA in patch/guard tables")

    def test_exhaustive_uint32_frequency_ranges(self) -> None:
        u32 = lambda x: x & 0xFFFFFFFF
        # A9a/A9b: mov w10, #-7126; add w9, freq, w10; cmn w9, #0x8b1; b.lo out
        a9_old = [f for f in range(10000) if (u32(f - 5900) + 0x3E7) >= (1 << 32)]
        a9_new = [f for f in range(10000) if (u32(f - 7126) + 0x8B1) >= (1 << 32)]
        self.assertEqual((a9_old[0], a9_old[-1], len(a9_old)), (4901, 5899, 999))
        self.assertEqual((a9_new[0], a9_new[-1], len(a9_new)), (4901, 7125, 2225))
        # A7/A8/A10/A12: cmp (freq-4901), #0x8b0; b.hi out
        a_hi = [f for f in range(10000) if u32(f - 4901) <= 0x8B0]
        self.assertEqual((a_hi[0], a_hi[-1], len(a_hi)), (4901, 7125, 2225))
        # A11: mov w9, #0x8b1; ccmp w8, w9, #0, hs; cset lo
        a_lo = [f for f in range(10000) if u32(f - 4901) < 0x8B1]
        self.assertEqual((a_lo[0], a_lo[-1], len(a_lo)), (4901, 7125, 2225))
        # B1/B2a (< 0x84d) and B2b/B3 (<= 0x84c)
        b_lo = [f for f in range(10000) if u32(f - 5001) < 0x84D]
        b_ls = [f for f in range(10000) if u32(f - 5001) <= 0x84C]
        self.assertEqual((b_lo[0], b_lo[-1], len(b_lo)), (5001, 7125, 2125))
        self.assertEqual(b_lo, b_ls)
        # C1..C4 UNII-4 (<= 0x2cb) + magic div by 5
        c_ls = [f for f in range(10000) if u32(f - 5170) <= 0x2CB]
        self.assertEqual((c_ls[0], c_ls[-1], len(c_ls)), (5170, 5885, 716))
        for mhz, exp_ch in ((5180, 36), (5825, 165), (5845, 169), (5865, 173), (5885, 177)):
            ch = 34 + (((mhz - 5170) * 0xCCCD) >> 18)
            self.assertEqual(ch, exp_ch)
        # D1/D2/D3 (< 0x7ae)
        d_lo = [f for f in range(10000) if u32(f - 5160) < 0x7AE]
        self.assertEqual((d_lo[0], d_lo[-1], len(d_lo)), (5160, 7125, 1966))

    def test_default_patch_idempotent_and_r1_eq_r2(self) -> None:
        inp = self.td / "in.so"
        out1 = self.td / "out1.so"
        out2 = self.td / "out2.so"
        out_idem = self.td / "out_idem.so"
        inp.write_bytes(self._make_wms_buf(pre_patched_w49g=True))

        r1 = pw.patch_wms(str(inp), str(out1), quiet=True)
        r2 = pw.patch_wms(str(inp), str(out2), quiet=True)
        self.assertEqual(r1["patched"], 16)
        self.assertEqual(r1["freq_patched"], 16)
        self.assertEqual(r1["country_reverted"], 0)
        self.assertEqual(r1["country_cave_cleared"], 0)
        self.assertEqual(r1["idempotent"], 8 + 5 + 9)
        self.assertEqual(r1["freq_idempotent"], 8)
        self.assertEqual(r1["guards"], 7)  # 4 kept + 1 DFS + D2 + D3
        self.assertEqual(r1["out_sha256"], r2["out_sha256"])

        # Re-run on already patched file must be strictly idempotent
        ri = pw.patch_wms(str(out1), str(out_idem), quiet=True)
        self.assertEqual(ri["patched"], 0)
        self.assertEqual(ri["idempotent"], 24 + 5 + 9)
        self.assertEqual(ri["out_sha256"], r1["out_sha256"])

        # --verify-only passes on patched, fails on unpatched
        self.assertEqual(pw.main(["--verify-only", "--quiet", str(out1)]), 0)
        self.assertNotEqual(pw.main(["--verify-only", "--quiet", str(inp)]), 0)

        # Fresh stock .115 (before w49g-t4, stock G1/G2) produces identical output
        inp_raw = self.td / "in_raw.so"
        out_raw = self.td / "out_raw.so"
        inp_raw.write_bytes(self._make_wms_buf(pre_patched_w49g=False, with_w38r2_us_hooks=False))
        rr = pw.patch_wms(str(inp_raw), str(out_raw), quiet=True)
        self.assertEqual(rr["patched"], 24)
        self.assertEqual(rr["freq_patched"], 24)
        self.assertEqual(rr["country_reverted"], 0)
        self.assertEqual(rr["idempotent"], 5 + 9)
        self.assertEqual(rr["out_sha256"], r1["out_sha256"])

    def test_w38r2_country_code_g1_g2_revert_idempotent_and_fail_closed(self) -> None:
        inp_us = self.td / "in_w38r2_us.so"
        out_cn1 = self.td / "out_cn1.so"
        out_cn2 = self.td / "out_cn2.so"
        out_fail = self.td / "fail_cn.so"
        inp_stock = self.td / "in_stock_cn.so"
        out_stock = self.td / "out_stock_cn.so"

        # 1. Input with legacy w38r2 G1/G2 + cave must revert to byte-identical stock .115 words
        inp_us.write_bytes(self._make_wms_buf(pre_patched_w49g=True, with_w38r2_us_hooks=True))
        inp_stock.write_bytes(self._make_wms_buf(pre_patched_w49g=True, with_w38r2_us_hooks=False))

        # --verify-only MUST reject residual w38r2 G1/G2 hooks
        self.assertNotEqual(pw.main(["--verify-only", "--quiet", str(inp_us)]), 0)

        r1 = pw.patch_wms(str(inp_us), str(out_cn1), quiet=True)
        rs = pw.patch_wms(str(inp_stock), str(out_stock), quiet=True)
        self.assertEqual(r1["freq_patched"], 16)
        self.assertEqual(r1["country_reverted"], 5)
        self.assertEqual(r1["country_cave_cleared"], 9)
        self.assertEqual(r1["patched"], 30)
        self.assertEqual(r1["out_sha256"], rs["out_sha256"])

        raw_out = out_cn1.read_bytes()
        expected_g1 = (0xD0FFF980, 0x910A9400, 0x90FFF981, 0x911DD021)
        for idx, exp_w in enumerate(expected_g1):
            got_w = struct.unpack_from("<I", raw_out, 0x12E1A8 + idx * 4 - pw.TEXT_VMA_DELTA)[0]
            self.assertEqual(got_w, exp_w)
        self.assertEqual(
            struct.unpack_from("<I", raw_out, 0x12DE14 - pw.TEXT_VMA_DELTA)[0],
            0x90FFF9A0,
        )
        for s in pw.COUNTRY_CODE_G2_CAVE_SITES:
            self.assertEqual(struct.unpack_from("<I", raw_out, s.vma - pw.TEXT_VMA_DELTA)[0], 0)

        # 2. Idempotent on already-reverted output & --verify-only passes
        r2 = pw.patch_wms(str(out_cn1), str(out_cn2), quiet=True)
        self.assertEqual(r2["patched"], 0)
        self.assertEqual(r2["country_reverted"], 0)
        self.assertEqual(r2["country_idempotent"], 5)
        self.assertEqual(r2["country_cave_cleared"], 0)
        self.assertEqual(r2["country_cave_idempotent"], 9)
        self.assertEqual(r2["out_sha256"], r1["out_sha256"])
        self.assertEqual(pw.main(["--verify-only", "--quiet", str(out_cn1)]), 0)

        # 3. Unknown byte at G1 or G2 -> fail-closed, no output written
        for bad_vma in (0x12E1A8, 0x12E1B4, 0x12DE14):
            bad = self._make_wms_buf(pre_patched_w49g=True, with_w38r2_us_hooks=True)
            struct.pack_into("<I", bad, bad_vma - pw.TEXT_VMA_DELTA, 0xD503201F)
            bp = self.td / f"bad_{bad_vma:x}.so"
            bp.write_bytes(bad)
            with self.assertRaises(RuntimeError):
                pw.patch_wms(str(bp), str(out_fail), quiet=True)
            self.assertFalse(out_fail.exists())

        # 4. Partial or unknown byte in G2 cave -> fail-closed
        bad_cave = self._make_wms_buf(pre_patched_w49g=True, with_w38r2_us_hooks=True)
        struct.pack_into("<I", bad_cave, 0x0A485C - pw.TEXT_VMA_DELTA, 0x00000000)
        bcp = self.td / "bad_cave_partial.so"
        bcp.write_bytes(bad_cave)
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(bcp), str(out_fail), quiet=True)
        self.assertFalse(out_fail.exists())

        bad_cave2 = self._make_wms_buf(pre_patched_w49g=True, with_w38r2_us_hooks=True)
        struct.pack_into("<I", bad_cave2, 0x0A4860 - pw.TEXT_VMA_DELTA, 0xDEADBEEF)
        bcp2 = self.td / "bad_cave_unknown.so"
        bcp2.write_bytes(bad_cave2)
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(bcp2), str(out_fail), quiet=True)
        self.assertFalse(out_fail.exists())

        # 5. Extra branch referencing G2 cave (0x0a4858) -> fail-closed, refuses to zero cave
        ref_buf = self._make_wms_buf(pre_patched_w49g=True, with_w38r2_us_hooks=True)
        src_vma = 0x100000
        imm26 = ((0x0A4858 - src_vma) // 4) & 0x03FFFFFF
        struct.pack_into("<I", ref_buf, src_vma - pw.TEXT_VMA_DELTA, 0x14000000 | imm26)
        rp = self.td / "extra_cave_ref.so"
        rp.write_bytes(ref_buf)
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(rp), str(out_fail), quiet=True)
        self.assertFalse(out_fail.exists())

        # 5b. Partial/mixed 4-word G1 hook -> fail-closed (no half-reverted writes)
        partial_g1 = self._make_wms_buf(pre_patched_w49g=True, with_w38r2_us_hooks=True)
        struct.pack_into("<I", partial_g1, 0x12E1AC - pw.TEXT_VMA_DELTA, 0x910A9400)
        pg1 = self.td / "partial_g1.so"
        pg1.write_bytes(partial_g1)
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(pg1), str(out_fail), quiet=True)
        self.assertFalse(out_fail.exists())

        # 5c. ADR instruction targeting G2 cave -> fail-closed
        adr_buf = self._make_wms_buf(pre_patched_w49g=True, with_w38r2_us_hooks=True)
        adr_src = 0x0A5010
        adr_imm = 0x0A4858 - adr_src
        adr_w = 0x10000000 | ((adr_imm & 0x3) << 29) | (((adr_imm >> 2) & 0x7FFFF) << 5)
        struct.pack_into("<I", adr_buf, adr_src - pw.TEXT_VMA_DELTA, adr_w)
        ap = self.td / "adr_cave_ref.so"
        ap.write_bytes(adr_buf)
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(ap), str(out_fail), quiet=True)
        self.assertFalse(out_fail.exists())

        # 5d. bc.cond (FEAT_HBC) targeting G2 cave -> fail-closed
        bc_buf = self._make_wms_buf(pre_patched_w49g=True, with_w38r2_us_hooks=True)
        bc_src = 0x0A5020
        bc_imm19 = ((0x0A4858 - bc_src) // 4) & 0x7FFFF
        struct.pack_into("<I", bc_buf, bc_src - pw.TEXT_VMA_DELTA, 0x54000010 | (bc_imm19 << 5))
        bcp_hbc = self.td / "bccond_cave_ref.so"
        bcp_hbc.write_bytes(bc_buf)
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(bcp_hbc), str(out_fail), quiet=True)
        self.assertFalse(out_fail.exists())

        # 6. Orphaned w38r2 cave with G2 already stock -> --verify-only rejects, patch clears all 9 words
        orphan = bytearray(out_cn1.read_bytes())
        for s in pw.COUNTRY_CODE_G2_CAVE_SITES:
            struct.pack_into("<I", orphan, s.vma - pw.TEXT_VMA_DELTA, s.orig_u32)
        op = self.td / "orphan_cave.so"
        op_out = self.td / "orphan_cave_clean.so"
        op.write_bytes(orphan)
        self.assertNotEqual(pw.main(["--verify-only", "--quiet", str(op)]), 0)
        ro = pw.patch_wms(str(op), str(op_out), quiet=True)
        self.assertEqual(ro["country_reverted"], 0)
        self.assertEqual(ro["country_cave_cleared"], 9)
        self.assertEqual(ro["patched"], 9)
        self.assertEqual(ro["out_sha256"], r1["out_sha256"])

    def test_score_parity_ab_and_guard_rejection(self) -> None:
        inp = self.td / "in.so"
        out_sp = self.td / "out_sp.so"
        out_bad = self.td / "out_bad.so"
        inp.write_bytes(self._make_wms_buf(pre_patched_w49g=True))

        rsp = pw.patch_wms(str(inp), str(out_sp), with_score_parity=True, quiet=True)
        self.assertEqual(rsp["patched"], 18)
        self.assertEqual(rsp["guards"], 5)
        self.assertEqual(rsp["bypassed_score_sites"], [])

        # Caved binary (0x11120c -> b 0xa46c4, 0x111338 -> b 0xa46e8) must flag D2/D3 bypassed
        b_cave = self._make_wms_buf(pre_patched_w49g=True)
        struct.pack_into("<I", b_cave, 0x11120C - pw.TEXT_VMA_DELTA, 0x17FE4D2E)
        struct.pack_into("<I", b_cave, 0x111338 - pw.TEXT_VMA_DELTA, 0x17FE4CEC)
        inp_cave = self.td / "in_cave.so"
        out_cave = self.td / "out_cave.so"
        inp_cave.write_bytes(b_cave)
        rcave = pw.patch_wms(str(inp_cave), str(out_cave), with_score_parity=True, quiet=True)
        self.assertEqual(rcave["patched"], 18)
        self.assertEqual(rcave["bypassed_score_sites"], ["D2", "D3"])

        # Running default (without --with-score-parity) on score-parity binary MUST fail-closed
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(out_sp), str(out_bad), with_score_parity=False, quiet=True)
        self.assertFalse(out_bad.exists(), "Failed patch must not write output file")

        # Re-running with --with-score-parity is idempotent
        rsp2 = pw.patch_wms(str(out_sp), str(out_bad), with_score_parity=True, quiet=True)
        self.assertEqual(rsp2["patched"], 0)
        self.assertEqual(rsp2["out_sha256"], rsp["out_sha256"])

    def test_negative_mismatch_and_elf_checks(self) -> None:
        out_fail = self.td / "must_not_exist.so"

        # 1. Corrupt single patch site (A7) -> fail-closed
        b1 = self._make_wms_buf()
        struct.pack_into("<I", b1, 0x0FB6CC - pw.TEXT_VMA_DELTA, 0xD503201F)
        p1 = self.td / "bad_site.so"
        p1.write_bytes(b1)
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(p1), str(out_fail), quiet=True)
        self.assertFalse(out_fail.exists())

        # 2. Corrupt DFS guard -> fail-closed
        b2 = self._make_wms_buf()
        struct.pack_into("<I", b2, 0x129758 - pw.TEXT_VMA_DELTA, 0x7107A93F)
        p2 = self.td / "bad_dfs.so"
        p2.write_bytes(b2)
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(p2), str(out_fail), quiet=True)
        self.assertFalse(out_fail.exists())

        # 3. Wrong .text VMA delta -> fail-closed
        all_sites = pw.BASELINE_W49G_SITES + pw.MOD06_CORE_SITES + pw.SCORE_PARITY_SITES
        max_vma = max([s.vma for s in all_sites] + [g.vma for g in pw.RESERVED_GUARD_SITES])
        b3 = build_synthetic_aarch64_elf(max_vma, all_sites, pw.RESERVED_GUARD_SITES, text_delta=0x2000)
        p3 = self.td / "bad_delta.so"
        p3.write_bytes(b3)
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(p3), str(out_fail), quiet=True)

        # 3b. Site falls outside truncated .text sh_size -> fail-closed
        b3b = self._make_wms_buf()
        e_shoff = struct.unpack_from("<Q", b3b, 40)[0]
        struct.pack_into("<Q", b3b, e_shoff + 64 + 32, 0x1000)  # shrink .text sh_size to 4KB
        p3b = self.td / "small_text.so"
        p3b.write_bytes(b3b)
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(p3b), str(out_fail), quiet=True)
        self.assertFalse(out_fail.exists())

        # 4. Wrong e_machine (x86_64=62) -> fail-closed
        b4 = build_synthetic_aarch64_elf(max_vma, all_sites, pw.RESERVED_GUARD_SITES, e_machine=62)
        p4 = self.td / "bad_arch.so"
        p4.write_bytes(b4)
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(p4), str(out_fail), quiet=True)

        # 5. Truncated / non-ELF -> fail-closed
        p5 = self.td / "tiny.bin"
        p5.write_bytes(b"NOT_AN_ELF")
        with self.assertRaises(RuntimeError):
            pw.patch_wms(str(p5), str(out_fail), quiet=True)

    def test_hal_stock_mlo_passthrough(self) -> None:
        max_vma = max([s.vma for s in pw.HAL_STOCK_MLO_SITES] + [g.vma for g in pw.HAL_STOCK_GUARD_SITES])
        b = build_synthetic_aarch64_elf(max_vma, pw.HAL_STOCK_MLO_SITES, pw.HAL_STOCK_GUARD_SITES)
        inp = self.td / "hal.so"
        out = self.td / "hal_out.so"
        inp.write_bytes(b)

        r1 = pw.patch_hal_stock_mlo(str(inp), str(out), quiet=True)
        self.assertEqual(r1["patched"], 1)
        self.assertEqual(r1["guards"], 3)
        r2 = pw.patch_hal_stock_mlo(str(out), str(out), quiet=True)
        self.assertEqual(r2["patched"], 0)
        self.assertEqual(r2["out_sha256"], r1["out_sha256"])
        # Ensure 0x11724 stayed untouched
        patched_raw = out.read_bytes()
        self.assertEqual(struct.unpack_from("<I", patched_raw, 0x11724 - pw.TEXT_VMA_DELTA)[0], 0x710C791F)
        self.assertEqual(struct.unpack_from("<I", patched_raw, 0x12664 - pw.TEXT_VMA_DELTA)[0], 0xAA0003F3)

    def test_optional_real_wms_if_provided(self) -> None:
        real_wms = os.environ.get("DIJUN_REAL_WMS_SO")
        if real_wms and os.path.isfile(real_wms):
            out1 = self.td / "real_r1.so"
            out2 = self.td / "real_r2.so"
            out_sp = self.td / "real_sp.so"
            r1 = pw.patch_wms(real_wms, str(out1), quiet=True)
            r2 = pw.patch_wms(str(out1), str(out2), quiet=True)
            self.assertEqual(r1["country_reverted"], 5)
            self.assertEqual(r1["country_cave_cleared"], 9)
            self.assertIn(r1["freq_patched"], (0, 16))
            self.assertEqual(r2["patched"], 0)
            self.assertEqual(r1["out_sha256"], r2["out_sha256"])
            self.assertEqual(
                hashlib.sha256(out1.read_bytes()).hexdigest(),
                hashlib.sha256(out2.read_bytes()).hexdigest(),
            )
            self.assertEqual(pw.main(["--verify-only", "--quiet", str(out1)]), 0)
            rsp = pw.patch_wms(real_wms, str(out_sp), with_score_parity=True, quiet=True)
            self.assertEqual(rsp["freq_patched"], r1["freq_patched"] + 2)
            self.assertEqual(rsp["bypassed_score_sites"], ["D2", "D3"])
            self.assertNotEqual(rsp["out_sha256"], r1["out_sha256"])

            # Branch inside .plt (PT_LOAD PF_X outside .text) targeting G2 cave must be rejected
            plt_bad = bytearray(Path(real_wms).read_bytes())
            plt_src = 0x26C440
            plt_imm26 = ((0x0A4858 - plt_src) // 4) & 0x03FFFFFF
            struct.pack_into("<I", plt_bad, plt_src - pw.TEXT_VMA_DELTA, 0x14000000 | plt_imm26)
            plt_in = self.td / "real_plt_ref.so"
            plt_out = self.td / "real_plt_out.so"
            plt_in.write_bytes(plt_bad)
            with self.assertRaises(RuntimeError):
                pw.patch_wms(str(plt_in), str(plt_out), quiet=True)
            self.assertFalse(plt_out.exists())

        stock_wms = os.environ.get("DIJUN_STOCK_WMS_SO")
        if stock_wms and os.path.isfile(stock_wms):
            out_s1 = self.td / "stock_r1.so"
            out_s2 = self.td / "stock_r2.so"
            rs1 = pw.patch_wms(stock_wms, str(out_s1), quiet=True)
            self.assertEqual(rs1["freq_patched"], 24)
            self.assertEqual(rs1["country_reverted"], 0)
            self.assertEqual(rs1["country_idempotent"], 5)
            self.assertEqual(rs1["country_cave_cleared"], 0)
            self.assertEqual(rs1["country_cave_idempotent"], 9)
            rs2 = pw.patch_wms(str(out_s1), str(out_s2), quiet=True)
            self.assertEqual(rs2["patched"], 0)
            self.assertEqual(rs1["out_sha256"], rs2["out_sha256"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
