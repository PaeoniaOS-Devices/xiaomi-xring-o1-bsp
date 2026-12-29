#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for check_kmod_loader_dag.py (positive, negative, ELF64, parser robustness)."""
from __future__ import annotations

import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parent
TOOLS_DIR = TESTS_DIR.parent / "tools"
sys.path.insert(0, str(TOOLS_DIR))
import check_kmod_loader_dag as gate  # noqa: E402


def _make_kmod_c(
    stage2_rows: list[tuple[int, str, str, str, str]],
    late_rows: list[tuple[int, str, str, str, str]] | None = None,
    blacklist: list[str] | None = None,
    extra_comment: str = "",
) -> str:
    bl = blacklist if blacklist is not None else [
        "tcpc_sc660x", "ex_pd_protocol", "protocol_pd_manager", "mca_xring_usb"
    ]
    late = late_rows if late_rows is not None else [
        (11, "xring_xhci_hcd", "xring-xhci-hcd.ko", "", "KMOD_F_NONE")
    ]
    lines = [
        "#define DIJUN_MOD10S_FIRST_WAVE 13u",
        extra_comment,
        "static const char *const k_blacklist[] = {",
    ]
    for b in bl:
        lines.append(f'    "{b}",')
    lines.append("};")
    lines.append("static const struct kmod_spec k_stage2_mods[] = {")
    for w, mn, kf, par, fl in stage2_rows:
        lines.append(f'    {{ {w}, "{mn}", "{kf}", "{par}", {fl} }},')
    lines.append("};")
    lines.append("static const struct kmod_spec k_late_otg_mods[] = {")
    for w, mn, kf, par, fl in late:
        lines.append(f'    {{ {w}, "{mn}", "{kf}", "{par}", {fl} }},')
    lines.append("};")
    return "\n".join(lines) + "\n"


def _build_minimal_ko_elf64(
    modinfo_entries: list[str],
    exports: list[str] | None = None,
    undefs: list[str] | None = None,
) -> bytes:
    """Build a valid bounds-clean ELF64 LE relocatable .ko with .modinfo and optional .symtab."""
    modinfo_blob = b"".join(e.encode("utf-8") + b"\x00" for e in modinfo_entries)
    shstr_parts = [b"\x00", b".shstrtab\x00", b".modinfo\x00"]
    off_shstr = 1
    off_modinfo = off_shstr + len(b".shstrtab\x00")
    include_sym = exports is not None or undefs is not None
    strtab_blob = b"\x00"
    symtab_blob = b"\x00" * 24  # STN_UNDEF
    off_symtab_name = 0
    off_strtab_name = 0
    if include_sym:
        off_symtab_name = off_modinfo + len(b".modinfo\x00")
        shstr_parts.append(b".symtab\x00")
        off_strtab_name = off_symtab_name + len(b".symtab\x00")
        shstr_parts.append(b".strtab\x00")
        for sym in exports or []:
            nm = f"__ksymtab_{sym}".encode("ascii") + b"\x00"
            st_name = len(strtab_blob)
            strtab_blob += nm
            # ELF64_Sym: st_name(I), st_info(B), st_other(B), st_shndx(H), st_value(Q), st_size(Q)
            symtab_blob += struct.pack("<IBBHQQ", st_name, (1 << 4) | 1, 0, 2, 0, 8)
        for sym in undefs or []:
            nm = sym.encode("ascii") + b"\x00"
            st_name = len(strtab_blob)
            strtab_blob += nm
            symtab_blob += struct.pack("<IBBHQQ", st_name, (1 << 4) | 2, 0, 0, 0, 0)
    shstr_blob = b"".join(shstr_parts)

    def _pad8(b: bytearray) -> int:
        while len(b) % 8 != 0:
            b.append(0)
        return len(b)

    buf = bytearray(64)  # ELF header placeholder
    shstr_off = _pad8(buf)
    buf.extend(shstr_blob)
    modinfo_off = _pad8(buf)
    buf.extend(modinfo_blob)
    symtab_off = 0
    strtab_off = 0
    if include_sym:
        symtab_off = _pad8(buf)
        buf.extend(symtab_blob)
        strtab_off = _pad8(buf)
        buf.extend(strtab_blob)

    shoff = _pad8(buf)
    shdrs = [
        b"\x00" * 64,  # SHT_NULL
        struct.pack("<IIQQQQIIQQ", off_shstr, 3, 0, 0, shstr_off, len(shstr_blob), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", off_modinfo, 1, 0, 0, modinfo_off, len(modinfo_blob), 0, 0, 1, 0),
    ]
    if include_sym:
        shdrs.append(struct.pack("<IIQQQQIIQQ", off_symtab_name, 2, 0, 0, symtab_off, len(symtab_blob), 4, 1, 8, 24))
        shdrs.append(struct.pack("<IIQQQQIIQQ", off_strtab_name, 3, 0, 0, strtab_off, len(strtab_blob), 0, 0, 1, 0))
    for sh in shdrs:
        buf.extend(sh)

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 1, 183, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(shdrs), 1,
    )
    buf[:64] = ehdr
    return bytes(buf)


class TestCheckKmodLoaderDag(unittest.TestCase):
    def setUp(self) -> None:
        tbase = os.environ.get("TMPDIR")
        if tbase:
            Path(tbase).mkdir(parents=True, exist_ok=True)
        self.td = Path(tempfile.mkdtemp(prefix="ut_kmod_dag_", dir=tbase or None))

    def tearDown(self) -> None:
        if self.td.exists():
            shutil.rmtree(self.td)

    def _write(self, rel: str, text: str) -> Path:
        p = self.td / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def _write_bytes(self, rel: str, data: bytes) -> Path:
        p = self.td / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def test_01_real_repo_kmod_loader_structural_pass(self) -> None:
        real_c = TESTS_DIR.parent / "src/dijun_kmod_loader.c"
        rep = gate.run_audit(kmod_c=real_c)
        self.assertTrue(rep["pass"], rep)
        self.assertEqual(rep["stage2_count"], 204)
        self.assertEqual(rep["late_otg_count"], 1)
        self.assertEqual(rep["mod10s_first_wave"], 13)

    def test_02_comments_and_escaped_strings_in_c_parser(self) -> None:
        c_src = _make_kmod_c(
            [
                (0, "alpha", "alpha.ko", 'opt=\\"a,b\\" // not a comment /* still str */ {9}', "KMOD_F_NONE"),
                (1, "beta", "beta.ko", "", "KMOD_F_NONE | KMOD_F_NONFATAL"),
            ],
            extra_comment='/* fake table entry: { 0, "xring_xhci_hcd", "xring-xhci-hcd.ko", "", KMOD_F_NONE }, */\n'
                          '// single-line fake k_stage2_mods[] = { { 99, "bad", "bad.ko", "", 0 } };',
        )
        # Also inject comment inside k_stage2_mods[]
        c_src = c_src.replace(
            '{ 1, "beta"',
            '/* { 0, "tcpc_sc660x", "tcpc_sc660x.ko", "", KMOD_F_NONE }, */\n    { 1, "beta"',
        )
        cp = self._write("loader.c", c_src)
        dep = self._write("modules.dep", "beta.ko: \\\n  alpha.ko\n")
        rep = gate.run_audit(kmod_c=cp, dep_files=[dep], check_required_edges=False)
        self.assertTrue(rep["pass"], rep)
        self.assertEqual(rep["stage2_count"], 2)

    def test_03_hard_inversion_dynamic_readahead_and_vi5301(self) -> None:
        cp = self._write(
            "loader.c",
            _make_kmod_c([
                (0, "securelib", "securelib.ko", "", "KMOD_F_NONE"),
                (0, "vi5301", "vi5301.ko", "", "KMOD_F_NONE"),
                (1, "xr_timestamp", "xr_timestamp.ko", "", "KMOD_F_NONE"),
                (13, "dynamic_readahead", "dynamic_readahead.ko", "", "KMOD_F_NONFATAL"),
                (14, "os_cpu_qi", "os_cpu_qi.ko", "", "KMOD_F_NONFATAL"),
            ]),
        )
        dep = self._write(
            "modules.dep",
            "xr_timestamp.ko: securelib.ko\n"
            "vi5301.ko: xr_timestamp.ko securelib.ko\n"
            "dynamic_readahead.ko: os_cpu_qi.ko\n",
        )
        rep = gate.run_audit(kmod_c=cp, dep_files=[dep], check_required_edges=False)
        self.assertFalse(rep["pass"])
        invs = {(x["child"], x["parent"]) for x in rep["hard_inversions_strict"]}
        self.assertEqual(invs, {("vi5301", "xr_timestamp"), ("dynamic_readahead", "os_cpu_qi")})
        sames = {(x["child"], x["parent"]) for x in rep["hard_same_wave_strict"]}
        self.assertEqual(sames, {("vi5301", "securelib")})

    def test_04_same_wave_race_and_runtime_vs_strict_mode(self) -> None:
        cp = self._write(
            "loader.c",
            _make_kmod_c([
                (0, "securelib", "securelib.ko", "", "KMOD_F_NONE"),
                (1, "xr_timestamp", "xr_timestamp.ko", "", "KMOD_F_NONE"),
                (1, "xr_vote_mng", "xr_vote_mng.ko", "", "KMOD_F_NONE"),
            ]),
        )
        dep = self._write(
            "modules.dep",
            "xr_timestamp.ko: securelib.ko\nxr_vote_mng.ko: securelib.ko xr_timestamp.ko\n",
        )
        s1_ok = {"wdt_decls": ["securelib", "xr_timestamp", "xr_vote_mng"]}
        s1_bad = {"wdt_decls": ["securelib", "xr_vote_mng", "xr_timestamp"]}
        rep_strict = gate.run_audit(
            kmod_c=cp, dep_files=[dep], stage1_preloaded_override=s1_ok,
            mode="strict", check_required_edges=False,
        )
        self.assertFalse(rep_strict["pass"])
        self.assertEqual(len(rep_strict["hard_same_wave_strict"]), 1)

        rep_rt_ok = gate.run_audit(
            kmod_c=cp, dep_files=[dep], stage1_preloaded_override=s1_ok,
            mode="runtime", check_required_edges=False,
        )
        self.assertTrue(rep_rt_ok["pass"], rep_rt_ok)

        # If Stage-1 table itself loads xr_vote_mng BEFORE xr_timestamp, runtime mode MUST still fail!
        rep_rt_bad = gate.run_audit(
            kmod_c=cp, dep_files=[dep], stage1_preloaded_override=s1_bad,
            mode="runtime", check_required_edges=False,
        )
        self.assertFalse(rep_rt_bad["pass"])

    def test_05_softdep_pre_aliases_and_reordered_clauses(self) -> None:
        cp = self._write(
            "loader.c",
            _make_kmod_c([
                (0, "xr_hwspinlock", "xr_hwspinlock.ko", "", "KMOD_F_NONE"),
                (1, "xrsp_driver", "xrsp_driver.ko", "", "KMOD_F_NONE"),
                (1, "pinctrl_xr", "pinctrl-xr.ko", "", "KMOD_F_NONE"),
                (13, "dynamic_readahead", "dynamic_readahead.ko", "", "KMOD_F_NONFATAL"),
                (14, "os_cpu_qi", "os_cpu_qi.ko", "", "KMOD_F_NONFATAL"),
            ]),
        )
        sdep = self._write(
            "modules.softdep",
            "# post: before pre: syntax test\n"
            "softdep dynamic_readahead post: unused_mod pre: xr-qi\n"
            "softdep pinctrl_xr pre: xsp1 xring_hwspinlock\n",
        )
        rep = gate.run_audit(kmod_c=cp, softdep_files=[sdep], check_required_edges=False)
        self.assertFalse(rep["pass"])
        pairs = {(x["child"], x["parent"], x["kind"]) for x in rep["soft_pre_violations_strict"]}
        self.assertEqual(
            pairs,
            {
                ("dynamic_readahead", "os_cpu_qi", "inversion"),
                ("pinctrl_xr", "xrsp_driver", "same_wave"),
            },
        )

    def test_06_cycle_detection_hard_and_mixed(self) -> None:
        cp = self._write(
            "loader.c",
            _make_kmod_c([
                (0, "a", "a.ko", "", "KMOD_F_NONE"),
                (1, "b", "b.ko", "", "KMOD_F_NONE"),
                (2, "c", "c.ko", "", "KMOD_F_NONE"),
            ]),
        )
        dep = self._write("modules.dep", "b.ko: a.ko\nc.ko: b.ko\na.ko: c.ko\n")
        rep = gate.run_audit(kmod_c=cp, dep_files=[dep], check_required_edges=False)
        self.assertFalse(rep["pass"])
        self.assertEqual(rep["hard_cycles"], ["a", "b", "c"])

        # Mixed hard + softdep pre cycle: a -> b (hard), b -> a (softdep pre)
        dep2 = self._write("modules2.dep", "b.ko: a.ko\n")
        sdep2 = self._write("modules2.softdep", "softdep a pre: b\n")
        rep2 = gate.run_audit(kmod_c=cp, dep_files=[dep2], softdep_files=[sdep2], check_required_edges=False)
        self.assertFalse(rep2["pass"])
        self.assertEqual(rep2["hard_cycles"], [])
        self.assertEqual(rep2["combined_cycles"], ["a", "b"])

    def test_07_duplicates_and_mismatch(self) -> None:
        cp = self._write(
            "loader.c",
            _make_kmod_c([
                (0, "foo_bar", "foo-bar.ko", "", "KMOD_F_NONE"),
                (1, "foo-bar", "foo_bar.ko", "", "KMOD_F_NONE"),
                (2, "baz", "other.ko", "", "KMOD_F_NONE"),
            ]),
        )
        rep = gate.run_audit(kmod_c=cp, check_required_edges=False)
        self.assertFalse(rep["pass"])
        errs = "\n".join(rep["structural_errors"])
        self.assertIn("Duplicate mod_name", errs)
        self.assertIn("Duplicate ko_file", errs)
        self.assertIn("mod_name/ko_file mismatch", errs)

    def test_08_xhci_early_load_and_missing_late_otg(self) -> None:
        cp = self._write(
            "loader.c",
            _make_kmod_c(
                [(0, "xring_xhci_hcd", "xring-xhci-hcd.ko", "", "KMOD_F_NONE")],
                late_rows=[(11, "dummy", "dummy.ko", "", "KMOD_F_NONE")],
            ),
        )
        rep = gate.run_audit(kmod_c=cp, check_required_edges=False)
        self.assertFalse(rep["pass"])
        errs = "\n".join(rep["structural_errors"])
        self.assertIn("xring_xhci_hcd forbidden in k_stage2_mods[]", errs)
        self.assertIn("xring_xhci_hcd missing from k_late_otg_mods[]", errs)

    def test_09_blacklist_enforcement_and_non_monotonic(self) -> None:
        cp = self._write(
            "loader.c",
            _make_kmod_c(
                [
                    (2, "tcpc_sc660x", "tcpc_sc660x.ko", "", "KMOD_F_NONE"),
                    (1, "alpha", "alpha.ko", "", "KMOD_F_NONE"),
                ],
                late_rows=[
                    (11, "xring_xhci_hcd", "xring-xhci-hcd.ko", "", "KMOD_F_NONE"),
                    (11, "mca_xring_usb", "mca_xring_usb.ko", "", "KMOD_F_NONE"),
                ],
                blacklist=["tcpc_sc660x"],
            ),
        )
        rep = gate.run_audit(kmod_c=cp, check_required_edges=False)
        self.assertFalse(rep["pass"])
        errs = "\n".join(rep["structural_errors"])
        self.assertIn("missing mandatory Type-C PD", errs)
        self.assertIn("Non-monotonic wave", errs)
        self.assertIn("Hard-blacklisted module in k_stage2_mods[]", errs)
        self.assertIn("Hard-blacklisted module in k_late_otg_mods[]", errs)

    def test_10_missing_hard_dep_and_stage1_satisfaction(self) -> None:
        cp = self._write(
            "loader.c",
            _make_kmod_c([(0, "dijun_wdt_pm_guard", "dijun_wdt_pm_guard.ko", "", "KMOD_F_NONE")]),
        )
        dep = self._write("modules.dep", "dijun_wdt_pm_guard.ko: dw_wdt.ko\n")
        rep_fail = gate.run_audit(kmod_c=cp, dep_files=[dep], check_required_edges=False)
        self.assertFalse(rep_fail["pass"])
        self.assertEqual(len(rep_fail["missing_deps"]), 1)

        rep_ok = gate.run_audit(
            kmod_c=cp, dep_files=[dep],
            stage1_preloaded_override={"wdt_decls": ["dw_wdt"]},
            check_required_edges=False,
        )
        self.assertTrue(rep_ok["pass"], rep_ok)

    def test_11_synthetic_elf64_ko_modinfo_and_ksymtab_plus_corrupt_elf(self) -> None:
        ko_dir = self.td / "kos"
        # child declares empty depends= in .modinfo, ONLY ELF __ksymtab/UND catches it!
        self._write_bytes(
            "kos/parent_m.ko",
            _build_minimal_ko_elf64(["name=parent_m", "depends="], exports=["secret_fn"]),
        )
        self._write_bytes(
            "kos/child_m.ko",
            _build_minimal_ko_elf64(["name=child_m", "depends=", "softdep=pre: parent_m"], undefs=["secret_fn"]),
        )
        cp = self._write(
            "loader.c",
            _make_kmod_c([
                (0, "child_m", "child_m.ko", "", "KMOD_F_NONE"),
                (1, "parent_m", "parent_m.ko", "", "KMOD_F_NONE"),
            ]),
        )
        rep = gate.run_audit(
            kmod_c=cp, ko_dirs=[ko_dir], check_elf_syms=True, check_required_edges=False
        )
        self.assertFalse(rep["pass"])
        self.assertEqual(rep["hard_inversions_strict"][0]["origins"], ["elf.ksymtab"])
        self.assertEqual(len(rep["soft_pre_violations_strict"]), 1)

        # Corrupt ELF must fail closed
        self._write_bytes("kos/broken.ko", b"\x7fELF\x02\x01\x01" + b"\x00" * 16)
        rep_bad = gate.run_audit(kmod_c=cp, ko_dirs=[ko_dir], check_required_edges=False)
        self.assertFalse(rep_bad["pass"])
        self.assertEqual(len(rep_bad["bad_elf_files"]), 1)

    def test_12_usb_shared_same_wave_and_softdep_post_2cycle(self) -> None:
        cp = self._write(
            "loader.c",
            _make_kmod_c([
                (0, "perf_actuator", "perf-actuator.ko", "", "KMOD_F_NONE"),
                (4, "xring_usb", "xring_usb.ko", "", "KMOD_F_NONE"),
                (4, "xring_usb_phy", "xring_usb_phy.ko", "", "KMOD_F_NONE"),
                (5, "sched_walt", "sched-walt.ko", "", "KMOD_F_NONE"),
            ]),
        )
        dep = self._write("modules.dep", "sched-walt.ko: perf-actuator.ko\n")
        sdep = self._write(
            "modules.softdep",
            "softdep sched_walt post: perf-actuator\nsoftdep xring_usb_phy post: xring_usb\n",
        )
        rep = gate.run_audit(
            kmod_c=cp, dep_files=[dep], softdep_files=[sdep],
            check_required_edges=False, strict_softdep_post=True,
        )
        self.assertFalse(rep["pass"])
        self.assertTrue(any("USB shared modules same-wave race" in e for e in rep["structural_errors"]))
        by_pair = {(x["first"], x["post"]): x for x in rep["soft_post_findings"]}
        self.assertTrue(by_pair[("sched_walt", "perf_actuator")]["conflicts_with_hard_dep"])
        self.assertFalse(by_pair[("xring_usb_phy", "xring_usb")]["conflicts_with_hard_dep"])

    def test_13_fail_closed_missing_inputs_and_forbidden_middot(self) -> None:
        cp = self._write("loader.c", _make_kmod_c([(0, "a", "a.ko", "", "KMOD_F_NONE")]))
        with self.assertRaises(gate.ParseError):
            gate.run_audit(kmod_c=cp, dep_files=[self.td / "nope.dep"], check_required_edges=False)
        with self.assertRaises(gate.ParseError):
            gate.run_audit(kmod_c=cp, softdep_files=[self.td / "nope.sdep"], check_required_edges=False)
        with self.assertRaises(gate.ParseError):
            gate.run_audit(kmod_c=cp, ko_dirs=[self.td / "nope_dir"], check_required_edges=False)
        with self.assertRaises(gate.ParseError):
            gate.run_audit(kmod_c=cp, override_ko_dirs=[self.td / "nope_ov"], check_required_edges=False)
        bad_c = self._write("bad.c", "/* \u00b7 */\n" + _make_kmod_c([(0, "a", "a.ko", "", "KMOD_F_NONE")]))
        with self.assertRaises(gate.ParseError):
            gate.run_audit(kmod_c=bad_c, check_required_edges=False)
        unterm = self._write("unterm.c", "/* never closed")
        with self.assertRaises(gate.ParseError):
            gate.run_audit(kmod_c=unterm, check_required_edges=False)
        malformed_entry = self._write(
            "bad_entry.c",
            'static const char *const k_blacklist[] = {"tcpc_sc660x"};\n'
            'static const struct kmod_spec k_stage2_mods[] = { { 0, "a", "a.ko", "" } };\n'
            'static const struct kmod_spec k_late_otg_mods[] = { { 11, "xring_xhci_hcd", "xring-xhci-hcd.ko", "", 0 } };\n',
        )
        with self.assertRaises(gate.ParseError):
            gate.run_audit(kmod_c=malformed_entry, check_required_edges=False)

    def test_14_cli_exit_codes(self) -> None:
        cp = self._write("loader.c", _make_kmod_c([(0, "a", "a.ko", "", "KMOD_F_NONE")]))
        jout = self.td / "out.json"
        rc_ok = gate.main(["--kmod-c", str(cp), "--skip-required-edges", "--json-out", str(jout)])
        self.assertEqual(rc_ok, 0)
        self.assertTrue(jout.is_file())
        rc_parse = gate.main(["--kmod-c", str(self.td / "missing.c")])
        self.assertEqual(rc_parse, 2)

    def test_15_crlf_line_comment_continuation_and_nobits_modinfo(self) -> None:
        raw = '// fake \\\r\n{ 0, "tcpc_sc660x", "tcpc_sc660x.ko", "", KMOD_F_NONE },\r\n'
        c_src = _make_kmod_c([(0, "alpha", "alpha.ko", "", "KMOD_F_NONE")]).replace(
            '{ 0, "alpha"', raw + '    { 0, "alpha"'
        )
        cp = self._write("crlf.c", c_src)
        rep = gate.run_audit(kmod_c=cp, check_required_edges=False)
        self.assertTrue(rep["pass"], rep)

        # Patch .modinfo sh_type from SHT_PROGBITS(1) to SHT_NOBITS(8) -> must fail closed
        good_ko = bytearray(_build_minimal_ko_elf64(["name=alpha", "depends="]))
        shoff = struct.unpack_from("<Q", good_ko, 40)[0]
        struct.pack_into("<I", good_ko, shoff + 2 * 64 + 4, 8)  # section 2 is .modinfo
        with self.assertRaises(gate.ParseError):
            gate.parse_ko_elf(bytes(good_ko), "alpha.ko")

    def test_16_ordered_sources_precedence_and_stage1_detail(self) -> None:
        # Earlier dir has child depending on later wave; later dir removes dependency -> PASS
        self._write_bytes("d1/child.ko", _build_minimal_ko_elf64(["name=child", "depends=parent"]))
        self._write_bytes("d1/parent.ko", _build_minimal_ko_elf64(["name=parent", "depends="]))
        self._write_bytes("d2/child.ko", _build_minimal_ko_elf64(["name=child", "depends="]))
        cp = self._write(
            "loader.c",
            _make_kmod_c([
                (0, "child", "child.ko", "", "KMOD_F_NONE"),
                (1, "parent", "parent.ko", "", "KMOD_F_NONE"),
            ]),
        )
        rep_pass = gate.run_audit(
            kmod_c=cp,
            ordered_sources=[("ko_dir", self.td / "d1"), ("ko_dir", self.td / "d2")],
            check_required_edges=False,
        )
        self.assertTrue(rep_pass["pass"], rep_pass)
        rep_fail = gate.run_audit(
            kmod_c=cp,
            ordered_sources=[("ko_dir", self.td / "d2"), ("ko_dir", self.td / "d1")],
            stage1_preloaded_override={"wdt_decls": ["parent", "child"]},
            mode="strict",
            check_required_edges=False,
        )
        self.assertFalse(rep_fail["pass"])
        self.assertEqual(rep_fail["hard_inversions_strict"][0]["stage1_detail"]["parent_table"], "wdt_decls")
        self.assertEqual(rep_fail["hard_inversions_strict"][0]["stage1_detail"]["parent_seq_idx"], 0)
        self.assertEqual(rep_fail["hard_inversions_strict"][0]["stage1_detail"]["child_seq_idx"], 1)

    def test_17_ram_tmp_guard_and_runtime_stderr_mode(self) -> None:
        cp = self._write(
            "loader.c",
            _make_kmod_c([
                (0, "a", "a.ko", "", "KMOD_F_NONE"),
                (1, "b", "b.ko", "", "KMOD_F_NONE"),
            ]),
        )
        dep = self._write("m.dep", "a.ko: b.ko\n")
        import io
        from contextlib import redirect_stderr
        err = io.StringIO()
        with redirect_stderr(err):
            rc = gate.main(["--kmod-c", str(cp), "--modules-dep", str(dep), "--mode", "runtime", "--skip-required-edges"])
        self.assertEqual(rc, 1)
        self.assertIn("[hard_inversions_runtime]", err.getvalue())
        self.assertNotIn("[hard_inversions_strict]", err.getvalue())

    def test_18_elf_shstrtab_nobits_and_non_et_rel_rejected(self) -> None:
        ko_sh = bytearray(_build_minimal_ko_elf64(["name=alpha", "depends="]))
        shoff = struct.unpack_from("<Q", ko_sh, 40)[0]
        struct.pack_into("<I", ko_sh, shoff + 1 * 64 + 4, 8)  # .shstrtab -> SHT_NOBITS
        with self.assertRaises(gate.ParseError):
            gate.parse_ko_elf(bytes(ko_sh), "bad_shstr.ko")

        ko_exec = bytearray(_build_minimal_ko_elf64(["name=alpha", "depends="]))
        struct.pack_into("<H", ko_exec, 16, 2)  # ET_EXEC
        with self.assertRaises(gate.ParseError):
            gate.parse_ko_elf(bytes(ko_exec), "exec.ko")

    def test_19_string_literal_masking_and_octal_escapes(self) -> None:
        c_src = (
            _make_kmod_c([(0, "a", "a.ko", r"\012ok\0", "KMOD_F_NONE")])
            + '\nstatic const char *doc = "k_stage2_mods[] = { 0 };\\n#define DIJUN_MOD10S_FIRST_WAVE 99u\\n";\n'
        )
        cp = self._write("masked.c", c_src)
        parsed = gate.parse_kmod_loader_c(cp)
        self.assertEqual(parsed["stage2"][0]["params"], "\nok\x00")
        self.assertEqual(parsed["mod10s_first_wave"], 13)
        rep = gate.run_audit(kmod_c=cp, check_required_edges=False)
        self.assertTrue(rep["pass"], rep)

    def test_20_prefixed_softdep_alias_and_unloaded_pool_reporting(self) -> None:
        self._write_bytes("p/parent.ko", _build_minimal_ko_elf64(["name=parent", "depends=", "alias=platform:my-parent"]))
        self._write_bytes("p/ghost.ko", _build_minimal_ko_elf64(["name=ghost", "depends="]))
        self._write_bytes(
            "p/child.ko",
            _build_minimal_ko_elf64(["name=child", "depends=", "softdep=pre: platform:my-parent ghost"]),
        )
        cp = self._write(
            "loader.c",
            _make_kmod_c([
                (0, "child", "child.ko", "", "KMOD_F_NONE"),
                (1, "parent", "parent.ko", "", "KMOD_F_NONE"),
            ]),
        )
        rep = gate.run_audit(
            kmod_c=cp,
            ko_dirs=[self.td / "p"],
            stage1_preloaded_override={"wdt_decls": ["parent.ko", "child-mod"]},
            check_required_edges=False,
        )
        self.assertFalse(rep["pass"])
        self.assertEqual(len(rep["soft_pre_violations_strict"]), 1)
        self.assertEqual(rep["soft_pre_violations_strict"][0]["parent"], "parent")
        self.assertIn("stage1_detail", rep["soft_pre_violations_strict"][0])
        self.assertEqual(rep["soft_pre_violations_strict"][0]["stage1_detail"]["parent_table"], "wdt_decls")
        self.assertEqual(len(rep["unloaded_pool_soft_pre"]), 1)
        self.assertEqual(rep["unloaded_pool_soft_pre"][0]["parent"], "ghost")

    def test_21_late_otg_validation_and_bad_ko_filename_rejected(self) -> None:
        self._write_bytes("k/xring-xhci-hcd.ko", _build_minimal_ko_elf64(["name=xring_xhci_hcd", "depends=missing_dep"]))
        cp = self._write(
            "loader.c",
            _make_kmod_c(
                [
                    (0, "alpha", "alpha", "", "KMOD_F_NONE"),
                    (1, "beta", "../beta.ko", "", "KMOD_F_NONE"),
                ],
                late_rows=[
                    (11, "xring_xhci_hcd", "xring-xhci-hcd.ko", "", "KMOD_F_NONE"),
                    (11, "xring_xhci_hcd", "wrong_name.ko", "", "KMOD_F_NONE"),
                ],
            ),
        )
        rep = gate.run_audit(kmod_c=cp, ko_dirs=[self.td / "k"], check_required_edges=False)
        self.assertFalse(rep["pass"])
        errs = "\n".join(rep["structural_errors"])
        self.assertIn("Invalid ko_file in k_stage2_mods[0]", errs)
        self.assertIn("Invalid ko_file in k_stage2_mods[1]", errs)
        self.assertIn("k_late_otg_mods[] mod_name/ko_file mismatch", errs)
        self.assertIn("Duplicate mod_name in k_late_otg_mods[]", errs)
        self.assertEqual(len(rep["missing_deps"]), 1)
        self.assertEqual(rep["missing_deps"][0]["table"], "late_otg")

    def test_22_override_supersedes_stale_base_modules_dep_and_stage1_norm(self) -> None:
        self._write_bytes("base/child.ko", _build_minimal_ko_elf64(["name=child", "depends=parent"]))
        self._write_bytes("base/parent.ko", _build_minimal_ko_elf64(["name=parent", "depends="]))
        dep = self._write("base.dep", "child.ko: parent.ko\n")
        self._write_bytes("ov/child.ko", _build_minimal_ko_elf64(["name=child", "depends="]))
        cp = self._write(
            "loader.c",
            _make_kmod_c([
                (0, "child", "child.ko", "", "KMOD_F_NONE"),
                (1, "parent", "parent.ko", "", "KMOD_F_NONE"),
            ]),
        )
        rep = gate.run_audit(
            kmod_c=cp, ko_dirs=[self.td / "base"], dep_files=[dep],
            override_ko_dirs=[self.td / "ov"], check_required_edges=False,
        )
        self.assertTrue(rep["pass"], rep)

        # Unnormalized stage1_preloaded_override ("parent-mod.ko" -> "parent_mod") must normalize cleanly
        cp2 = self._write(
            "loader2.c",
            _make_kmod_c([
                (0, "child", "child.ko", "", "KMOD_F_NONE"),
                (1, "parent_mod", "parent-mod.ko", "", "KMOD_F_NONE"),
            ]),
        )
        dep2 = self._write("base2.dep", "child.ko: parent-mod.ko\n")
        rep2 = gate.run_audit(
            kmod_c=cp2, dep_files=[dep2],
            stage1_preloaded_override={"wdt_decls": ["parent-mod.ko"]},
            mode="runtime", check_required_edges=False,
        )
        self.assertTrue(rep2["pass"], rep2)

    def test_23_multi_provider_elf_ksymtab_inversion_caught(self) -> None:
        self._write_bytes("m/p1.ko", _build_minimal_ko_elf64(["name=p1", "depends="], exports=["dup_fn"]))
        self._write_bytes("m/p2.ko", _build_minimal_ko_elf64(["name=p2", "depends="], exports=["dup_fn"]))
        self._write_bytes("m/c.ko", _build_minimal_ko_elf64(["name=c", "depends="], undefs=["dup_fn"]))
        cp_bad = self._write(
            "bad.c",
            _make_kmod_c([
                (0, "c", "c.ko", "", "KMOD_F_NONE"),
                (1, "p1", "p1.ko", "", "KMOD_F_NONE"),
                (2, "p2", "p2.ko", "", "KMOD_F_NONE"),
            ]),
        )
        rep_bad = gate.run_audit(kmod_c=cp_bad, ko_dirs=[self.td / "m"], check_elf_syms=True, check_required_edges=False)
        self.assertFalse(rep_bad["pass"])
        self.assertEqual(len(rep_bad["hard_inversions_strict"]), 1)
        self.assertIn("elf.ksymtab.multi:dup_fn", rep_bad["hard_inversions_strict"][0]["origins"])

        cp_ok = self._write(
            "ok.c",
            _make_kmod_c([
                (0, "p1", "p1.ko", "", "KMOD_F_NONE"),
                (1, "c", "c.ko", "", "KMOD_F_NONE"),
                (2, "p2", "p2.ko", "", "KMOD_F_NONE"),
            ]),
        )
        rep_ok = gate.run_audit(kmod_c=cp_ok, ko_dirs=[self.td / "m"], check_elf_syms=True, check_required_edges=False)
        self.assertTrue(rep_ok["pass"], rep_ok)

    def test_24_timesync_eap_depends_on_mtk_pcie_wwan_caught(self) -> None:
        self._write_bytes("t/mtk_pcie_wwan.ko", _build_minimal_ko_elf64(["name=mtk_pcie_wwan", "depends="], exports=["mtk_port_open"]))
        self._write_bytes("t/timesync_eap.ko", _build_minimal_ko_elf64(["name=timesync_eap", "depends=mtk_pcie_wwan"], undefs=["mtk_port_open"]))
        dep = self._write("t.dep", "timesync_eap.ko: mtk_pcie_wwan.ko\n")
        cp_same = self._write("same.c", _make_kmod_c([
            (7, "mtk_pcie_wwan", "mtk_pcie_wwan.ko", "", "KMOD_F_NONE"),
            (7, "timesync_eap", "timesync_eap.ko", "", "KMOD_F_NONE"),
        ]))
        rep_same = gate.run_audit(kmod_c=cp_same, ko_dirs=[self.td / "t"], dep_files=[dep], check_elf_syms=True, check_required_edges=False)
        self.assertFalse(rep_same["pass"])
        self.assertEqual(len(rep_same["hard_same_wave_strict"]), 1)

        cp_inv = self._write("inv.c", _make_kmod_c([
            (6, "timesync_eap", "timesync_eap.ko", "", "KMOD_F_NONE"),
            (7, "mtk_pcie_wwan", "mtk_pcie_wwan.ko", "", "KMOD_F_NONE"),
        ]))
        rep_inv = gate.run_audit(kmod_c=cp_inv, ko_dirs=[self.td / "t"], dep_files=[dep], check_elf_syms=True, check_required_edges=False)
        self.assertFalse(rep_inv["pass"])
        self.assertEqual(len(rep_inv["hard_inversions_strict"]), 1)

        cp_good = self._write("good.c", _make_kmod_c([
            (7, "mtk_pcie_wwan", "mtk_pcie_wwan.ko", "", "KMOD_F_NONE"),
            (8, "timesync_eap", "timesync_eap.ko", "", "KMOD_F_NONE"),
        ]))
        rep_good = gate.run_audit(kmod_c=cp_good, ko_dirs=[self.td / "t"], dep_files=[dep], check_elf_syms=True, check_required_edges=False)
        self.assertTrue(rep_good["pass"], rep_good)

    def test_25_stage1_mali_kbase_depends_on_xring_noc_caught_and_repo_order_valid(self) -> None:
        # 1. Synthetic b000044 Stage-1 inversion: gpu_stage0_auto before shub_stage0_auto MUST fail!
        self._write_bytes("s1/dmd.ko", _build_minimal_ko_elf64(["name=dmd", "depends="]))
        self._write_bytes("s1/xring-noc.ko", _build_minimal_ko_elf64(
            ["name=xring_noc", "depends=dmd"], exports=["noc_register_exception"],
        ))
        self._write_bytes("s1/mali_kbase.ko", _build_minimal_ko_elf64(
            ["name=mali_kbase", "depends=xring-noc"], undefs=["noc_register_exception"],
        ))
        cp = self._write("s1_loader.c", _make_kmod_c([(0, "dmd", "dmd.ko", "", "KMOD_F_NONE")]))
        s1_inverted = {
            "gpu_stage0_auto": ["mali_kbase"],
            "shub_stage0_auto": ["dmd", "xring_noc"],
        }
        rep_bad = gate.run_audit(
            kmod_c=cp, ko_dirs=[self.td / "s1"], stage1_preloaded_override=s1_inverted,
            check_elf_syms=True, check_required_edges=False,
        )
        self.assertFalse(rep_bad["pass"])
        self.assertEqual(len(rep_bad["stage1_hard_inversions"]), 1)
        self.assertEqual(rep_bad["stage1_hard_inversions"][0]["child"], "mali_kbase")
        self.assertEqual(rep_bad["stage1_hard_inversions"][0]["parent"], "xring_noc")

        # 2. Fixed Stage-1 order (shub_stage0_auto before gpu_stage0_auto) MUST pass!
        s1_fixed = {
            "shub_stage0_auto": ["dmd", "xring_noc"],
            "gpu_stage0_auto": ["mali_kbase"],
        }
        rep_ok = gate.run_audit(
            kmod_c=cp, ko_dirs=[self.td / "s1"], stage1_preloaded_override=s1_fixed,
            check_elf_syms=True, check_required_edges=False,
        )
        self.assertTrue(rep_ok["pass"], rep_ok)
        self.assertEqual(rep_ok["stage1_hard_inversions"], [])

        # 3. Verify real repo dijun_init.c invokes shub_stage0_auto before gpu_stage0_auto
        real_s1 = gate.parse_stage1_vb_src(gate.DEFAULT_VB_SRC)
        s1_keys = list(real_s1.keys())
        self.assertLess(s1_keys.index("shub_stage0_auto"), s1_keys.index("gpu_stage0_auto"))
        ok_order, _ = gate._stage1_order_info(real_s1, "xring_noc", "mali_kbase")
        self.assertTrue(ok_order)

    def test_26_xhee2kvm_forbidden_in_stage2_and_late_otg_and_hmos_3ko_wave0(self) -> None:
        real_c = TESTS_DIR.parent / "src/dijun_kmod_loader.c"
        parsed = gate.parse_kmod_loader_c(real_c)
        s2_map = {r["norm_name"]: r["wave"] for r in parsed["stage2"]}
        for m in ("dijun_hmos_code_decrypt", "dijun_hmos_ucollection", "dijun_hmos_dubai"):
            self.assertEqual(s2_map.get(m), 0, f"{m} must reside in the reference baseline")
        self.assertNotIn("xhee2kvm", s2_map)
        self.assertNotIn("xhee2kvm", {r["norm_name"] for r in parsed["late_otg"]})

        cp_s2 = self._write(
            "bad_xhee_s2.c",
            _make_kmod_c([(0, "xhee2kvm", "xhee2kvm.ko", "", "KMOD_F_NONE")]),
        )
        rep_s2 = gate.run_audit(kmod_c=cp_s2, check_required_edges=False)
        self.assertFalse(rep_s2["pass"])
        self.assertIn("xhee2kvm forbidden in k_stage2_mods[]", "\n".join(rep_s2["structural_errors"]))

        cp_late = self._write(
            "bad_xhee_late.c",
            _make_kmod_c(
                [(0, "alpha", "alpha.ko", "", "KMOD_F_NONE")],
                late_rows=[
                    (11, "xring_xhci_hcd", "xring-xhci-hcd.ko", "", "KMOD_F_NONE"),
                    (11, "xhee2kvm", "xhee2kvm.ko", "", "KMOD_F_NONE"),
                ],
            ),
        )
        rep_late = gate.run_audit(kmod_c=cp_late, check_required_edges=False)
        self.assertFalse(rep_late["pass"])
        self.assertIn("xhee2kvm forbidden in k_late_otg_mods[]", "\n".join(rep_late["structural_errors"]))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestCheckKmodLoaderDag)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    if not res.wasSuccessful():
        raise SystemExit(1)
    print(f"TEST_CHECK_KMOD_LOADER_DAG=PASS tests={res.testsRun}")
