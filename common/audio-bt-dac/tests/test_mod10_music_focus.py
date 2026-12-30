#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Host unit & disassembly verification suite for patch_mod10_music_focus.py.

Supports dual offline verification modes:
  1. Strict R2 image mode when local-byof/images/system_b.img + dump.erofs are available;
  2. Standalone synthetic ELF64 AArch64 ET_DYN stub mode when running outside
     the full workspace (or when --force-synthetic / UNIOHOS_MOD10_FORCE_SYNTHETIC=1
     is set), gracefully skipping R2 image comparison without RuntimeError.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True


def _resolve_ws_root() -> Path | None:
    p_ws = os.environ.get("PAEONIA_WORKSPACE")
    u_ws = os.environ.get("UNIOHOS_WORKSPACE")
    if p_ws is not None and p_ws.strip():
        env_key, env_ws = "PAEONIA_WORKSPACE", p_ws
    elif u_ws is not None and u_ws.strip():
        env_key, env_ws = "UNIOHOS_WORKSPACE", u_ws
    elif p_ws is not None:
        raise RuntimeError("PAEONIA_WORKSPACE must not be empty")
    elif u_ws is not None:
        raise RuntimeError("UNIOHOS_WORKSPACE must not be empty")
    else:
        env_key, env_ws = "", None
    if env_ws is not None:
        cleaned = env_ws.strip()
        cand = Path(cleaned).expanduser().resolve()
        if not cand.is_dir() or cand == cand.parent:
            raise RuntimeError(f"{env_key} must name an existing non-root directory: {env_ws!r}")
        return cand

    cur = Path(__file__).resolve()
    for anc in cur.parents:
        if (anc / "AGENTS.md").is_file() and (anc / "outputs").is_dir() and (anc / "src").is_dir():
            return anc
    return None


def _is_ram_tmp(path: Path) -> bool:
    s = path.as_posix()
    return s in ("/tmp", "/dev/shm") or s.startswith(("/tmp/", "/dev/shm/"))


def _resolve_scratch_parent(ws_root: Path | None) -> Path:
    for env_key in ("PAEONIA_MOD10_TMPDIR", "UNIOHOS_MOD10_TMPDIR", "TMPDIR"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            cand = Path(raw).expanduser().resolve()
            if not _is_ram_tmp(cand):
                cand.mkdir(parents=True, exist_ok=True)
                return cand
    if ws_root is not None:
        cand = ws_root / ".build_tmp"
        cand.mkdir(parents=True, exist_ok=True)
        return cand
    cand = Path.home() / ".cache/paeonia-tmp"
    cand.mkdir(parents=True, exist_ok=True)
    return cand


def _resolve_optional_pair(primary_key: str, legacy_key: str, default: Path | None) -> Path | None:
    for env_key in (primary_key, legacy_key):
        raw = os.environ.get(env_key)
        if raw is not None:
            cleaned = raw.strip()
            if not cleaned:
                raise RuntimeError(f"{env_key} must not be empty")
            return Path(cleaned).expanduser().resolve()
    return default


SCRIPT_DIR = Path(__file__).resolve().parent.parent / "scripts"
PATCHER = SCRIPT_DIR / "patch_mod10_music_focus.py"
OUT_PATCHED_ENV = (os.environ.get("PAEONIA_MOD10_PATCHED_SO", "").strip() or os.environ.get("UNIOHOS_MOD10_PATCHED_SO", "").strip())
OUT_PATCHED = Path(OUT_PATCHED_ENV) if OUT_PATCHED_ENV else (Path(__file__).resolve().parent.parent / "out" / "libmedia_client.z.so")
WS_ROOT = _resolve_ws_root()
R2_SYSTEM_IMG = _resolve_optional_pair(
    "PAEONIA_MOD10_SYSTEM_IMG",
    "UNIOHOS_MOD10_SYSTEM_IMG",
    (WS_ROOT / "local-byof/images/system_b.img") if WS_ROOT is not None else None,
)
_which_dump = shutil.which("dump.erofs")
DUMP_EROFS = _resolve_optional_pair(
    "PAEONIA_DUMP_EROFS",
    "UNIOHOS_DUMP_EROFS",
    (WS_ROOT / "uniohos-tools/erofs-utils/bin/dump.erofs")
    if (WS_ROOT is not None and (WS_ROOT / "uniohos-tools/erofs-utils/bin/dump.erofs").is_file())
    else (Path(_which_dump) if _which_dump else None),
)
LLVM_OBJDUMP = Path(os.environ.get("PAEONIA_LLVM_BIN", "").strip() or "/opt/ohos-llvm/bin") / "llvm-objdump"
LLVM_READELF = Path(os.environ.get("PAEONIA_LLVM_BIN", "").strip() or "/opt/ohos-llvm/bin") / "llvm-readelf"

R2_ORIG_SHA256 = "595fba79b69930cf9e0a0a029e53674b7da7df5ffcea7a3af86a3a9a5a2f3b68"
R2_PATCHED_SHA256 = "572baf8c1220707491df5b61305ffb4ce339e789eae3d16f37158b22a1c2ba4d"
R2_ORIG_SIZE = 1554640
PATCH_FILE_OFFSET = 0x79F9C
ANCHOR_WINDOW_START = 0x79F8C

# Synthetic ELF64 AArch64 ET_DYN stub constants matching patch_mod10_music_focus.py anchor layout
STUB_TOTAL_SIZE = 0x7C000
STUB_PT_LOAD_VADDR = 0x1000
STUB_PT_LOAD_SIZE = 0x7B000
STUB_TEXT_OFFSET = 0x4B000
STUB_TEXT_VADDR = STUB_PT_LOAD_VADDR + STUB_TEXT_OFFSET
STUB_TEXT_SIZE = 0x30000
STUB_ORIG_WINDOW = bytes.fromhex(
    "e08307ade08308adff7f0394e0030191"
    "21008052"
    "02018052ff2300f9c6800394c80240f9"
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_patcher(args: list[str], *, expect_rc: int = 0) -> dict:
    proc = subprocess.run(
        [sys.executable, "-B", str(PATCHER), *args, "--json"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
    )
    if proc.returncode != expect_rc:
        raise AssertionError(
            f"Patcher rc={proc.returncode} (want {expect_rc}) for {args}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return json.loads(proc.stdout)


def extract_r2_original(dst: Path) -> None:
    if R2_SYSTEM_IMG is None or not R2_SYSTEM_IMG.is_file() or DUMP_EROFS is None or not DUMP_EROFS.is_file():
        raise FileNotFoundError("system_b.img or dump.erofs missing")
    proc = subprocess.run(
        [str(DUMP_EROFS), "--cat", "--path=/system/lib64/platformsdk/libmedia_client.z.so", str(R2_SYSTEM_IMG)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30,
    )
    if proc.returncode != 0 or len(proc.stdout) != R2_ORIG_SIZE:
        raise RuntimeError(f"dump.erofs extraction failed: rc={proc.returncode}, len={len(proc.stdout)}")
    dst.write_bytes(proc.stdout)
    assert sha256_file(dst) == R2_ORIG_SHA256


def build_synthetic_elf64_stub() -> bytes:
    """Build a valid minimal ELF64 AArch64 ET_DYN binary containing the exact
    36-byte anchor window, pacibsp/autibsp markers, and executable PT_LOAD mapping."""
    buf = bytearray(STUB_TOTAL_SIZE)
    nop_le = bytes.fromhex("1f2003d5")
    for off in range(STUB_TEXT_OFFSET, STUB_TEXT_OFFSET + STUB_TEXT_SIZE, 4):
        buf[off : off + 4] = nop_le

    e_ident = b"\x7fELF" + bytes((2, 1, 1, 0)) + (b"\x00" * 8)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        3,
        183,
        1,
        0x7AEF8,
        64,
        120,
        0,
        64,
        56,
        1,
        64,
        3,
        2,
    )
    buf[0:64] = ehdr

    phdr = struct.pack(
        "<IIQQQQQQ",
        1,
        5,
        0,
        STUB_PT_LOAD_VADDR,
        STUB_PT_LOAD_VADDR,
        STUB_PT_LOAD_SIZE,
        STUB_PT_LOAD_SIZE,
        0x10000,
    )
    buf[64:120] = phdr

    shstrtab_off = 0x300
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    buf[shstrtab_off : shstrtab_off + len(shstrtab)] = shstrtab

    sh_null = b"\x00" * 64
    sh_text = struct.pack(
        "<IIQQQQIIQQ",
        1,
        1,
        6,
        STUB_TEXT_VADDR,
        STUB_TEXT_OFFSET,
        STUB_TEXT_SIZE,
        0,
        0,
        16,
        0,
    )
    sh_str = struct.pack(
        "<IIQQQQIIQQ",
        7,
        3,
        0,
        0,
        shstrtab_off,
        len(shstrtab),
        0,
        0,
        1,
        0,
    )
    buf[120:312] = sh_null + sh_text + sh_str

    buf[0x79EF8:0x79EFC] = bytes.fromhex("7f2303d5")
    buf[ANCHOR_WINDOW_START : ANCHOR_WINDOW_START + len(STUB_ORIG_WINDOW)] = STUB_ORIG_WINDOW
    buf[0x7A498:0x7A4A0] = bytes.fromhex("ff2303d5c0035fd6")
    return bytes(buf)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Unit & disassembly tests for patch_mod10_music_focus.py")
    ap.add_argument(
        "--force-synthetic",
        action="store_true",
        help="Force synthetic ELF64 stub mode even when system_b.img is present.",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    force_synthetic = args.force_synthetic or (
        os.environ.get("PAEONIA_MOD10_FORCE_SYNTHETIC", "").strip() == "1"
        or os.environ.get("UNIOHOS_MOD10_FORCE_SYNTHETIC", "").strip() == "1"
    )
    has_real_r2 = (
        not force_synthetic
        and R2_SYSTEM_IMG is not None
        and R2_SYSTEM_IMG.is_file()
        and DUMP_EROFS is not None
        and DUMP_EROFS.is_file()
    )

    nvme_tmp_root = _resolve_scratch_parent(WS_ROOT)
    td = Path(tempfile.mkdtemp(prefix="test_mod10_music_focus_", dir=str(nvme_tmp_root)))
    try:
        orig_so = td / "libmedia_client.orig.z.so"
        if has_real_r2:
            extract_r2_original(orig_so)
            strict_flags: list[str] = []
            expected_orig_sha = R2_ORIG_SHA256
            expected_size = R2_ORIG_SIZE
            source_mode = "r2_system_img"
            skipped_r2 = False
        else:
            orig_so.write_bytes(build_synthetic_elf64_stub())
            strict_flags = ["--allow-non-r2-sha256"]
            expected_orig_sha = sha256_file(orig_so)
            expected_size = STUB_TOTAL_SIZE
            source_mode = "synthetic_elf64_stub"
            skipped_r2 = True
            assert run_patcher(["--apply", "--in", str(orig_so), "--out", str(td / "strict_rej.so")], expect_rc=1)["ok"] is False
            assert run_patcher(["--verify", "--in", str(orig_so), "--expect-state", "original"], expect_rc=1)["ok"] is False

        v_orig = run_patcher(["--verify", "--in", str(orig_so), "--expect-state", "original", "--expect-sha256", expected_orig_sha, *strict_flags])
        assert v_orig["ok"] is True and v_orig["state"] == "original"
        assert v_orig["insn_hex"] == "21008052"

        v_fail = run_patcher(["--verify", "--in", str(orig_so), "--expect-state", "patched", *strict_flags], expect_rc=1)
        assert v_fail["ok"] is False

        r1_so = td / "patched_r1.so"
        r2_so = td / "patched_r2.so"
        a1 = run_patcher(["--apply", *strict_flags, "--in", str(orig_so), "--out", str(r1_so)])
        a2 = run_patcher(["--apply", *strict_flags, "--in", str(orig_so), "--out", str(r2_so)])
        assert a1["ok"] is True and a2["ok"] is True
        assert a1["bytes_modified"] == 4 and a2["bytes_modified"] == 4
        h1, h2 = sha256_file(r1_so), sha256_file(r2_so)
        assert h1 == h2 and h1 == a1["patched_sha256"] and h1 != expected_orig_sha

        b_orig = orig_so.read_bytes()
        b_r1 = r1_so.read_bytes()
        assert len(b_orig) == len(b_r1) == expected_size
        diffs = [i for i in range(len(b_orig)) if b_orig[i] != b_r1[i]]
        assert diffs == [0x79F9C, 0x79F9D, 0x79F9E, 0x79F9F], diffs
        assert b_r1[0x79F9C:0x79FA0] == bytes.fromhex("e1031f2a")

        if has_real_r2:
            assert h1 == R2_PATCHED_SHA256, f"Patched hash drift: {h1} != {R2_PATCHED_SHA256}"
        v_pat = run_patcher(["--verify", *strict_flags, "--in", str(r1_so), "--expect-state", "patched", "--expect-sha256", h1])
        assert v_pat["ok"] is True and v_pat["insn_hex"] == "e1031f2a"
        if has_real_r2:
            if OUT_PATCHED_ENV:
                assert OUT_PATCHED.is_file(), f"Missing configured UNIOHOS_MOD10_PATCHED_SO artifact: {OUT_PATCHED}"
                assert sha256_file(OUT_PATCHED) == h1, "Configured out/libmedia_client.z.so hash mismatch!"
            elif OUT_PATCHED.is_file():
                assert sha256_file(OUT_PATCHED) == h1, "Delivered out/libmedia_client.z.so hash mismatch!"

        re_fail = run_patcher(["--apply", *strict_flags, "--in", str(r1_so), "--out", str(td / "r3.so")], expect_rc=1)
        assert re_fail["ok"] is False
        re_ok = run_patcher(["--apply", "--allow-already-patched", *strict_flags, "--in", str(r1_so), "--out", str(td / "r3.so")])
        assert re_ok["ok"] is True and re_ok["status"] == "already_patched"
        assert sha256_file(td / "r3.so") == h1

        rev_so = td / "reverted.so"
        rv = run_patcher(["--revert", *strict_flags, "--in", str(r1_so), "--out", str(rev_so)])
        assert rv["ok"] is True
        if has_real_r2:
            assert rv["matches_r2_stock"] is True
        assert sha256_file(rev_so) == expected_orig_sha
        assert rev_so.read_bytes() == b_orig

        rv_fail = run_patcher(["--revert", *strict_flags, "--in", str(orig_so), "--out", str(td / "rev_fail.so")], expect_rc=1)
        assert rv_fail["ok"] is False

        for label, bad_off in [
            ("prefix_start", ANCHOR_WINDOW_START),
            ("prefix_end", PATCH_FILE_OFFSET - 1),
            ("target_insn", PATCH_FILE_OFFSET),
            ("suffix_start", PATCH_FILE_OFFSET + 4),
            ("suffix_end", ANCHOR_WINDOW_START + 35),
        ]:
            tampered = bytearray(b_orig)
            tampered[bad_off] ^= 0xFF
            tp = td / f"tampered_{label}.so"
            tp.write_bytes(tampered)
            out_bad = td / f"tampered_{label}.out.so"
            res_bad = run_patcher(
                ["--apply", "--allow-non-r2-sha256", "--in", str(tp), "--out", str(out_bad)],
                expect_rc=1,
            )
            assert res_bad["ok"] is False, f"{label} unexpectedly succeeded"
            assert not out_bad.exists(), f"{label} unexpectedly wrote output file"

        tampered_far = bytearray(b_orig)
        tampered_far[0x50000] ^= 0x01
        tf_p = td / "tampered_far.so"
        tf_p.write_bytes(tampered_far)
        assert run_patcher(["--apply", "--in", str(tf_p), "--out", str(td / "far.out")], expect_rc=1)["ok"] is False

        dup_win = bytearray(b_orig)
        dup_win[0x50000 : 0x50000 + len(STUB_ORIG_WINDOW)] = STUB_ORIG_WINDOW
        dup_p = td / "dup_anchor.so"
        dup_p.write_bytes(dup_win)
        assert run_patcher(["--apply", "--allow-non-r2-sha256", "--in", str(dup_p), "--out", str(td / "dup.out")], expect_rc=1)["ok"] is False

        junk = td / "junk.so"
        junk.write_bytes(b"NOT_AN_ELF_FILE" * 10)
        assert run_patcher(["--apply", "--allow-non-r2-sha256", "--in", str(junk), "--out", str(td / "junk.out")], expect_rc=1)["ok"] is False

        objdump_bin = LLVM_OBJDUMP if LLVM_OBJDUMP.is_file() else Path(shutil.which("llvm-objdump") or "")
        assert objdump_bin.is_file(), f"llvm-objdump not found (checked {LLVM_OBJDUMP} and PATH)"
        dis_orig = subprocess.check_output(
            [str(objdump_bin), "-d", "--start-address=0x7aef8", "--stop-address=0x7b7b0", str(orig_so)],
            text=True,
        ).splitlines()
        dis_pat = subprocess.check_output(
            [str(objdump_bin), "-d", "--start-address=0x7aef8", "--stop-address=0x7b7b0", str(r1_so)],
            text=True,
        ).splitlines()
        diff_lines = [
            (lo, lp)
            for lo, lp in zip(dis_orig[2:], dis_pat[2:])
            if lo != lp
        ]
        assert len(dis_orig) == len(dis_pat), f"disasm line count mismatch {len(dis_orig)} vs {len(dis_pat)}"
        assert len(diff_lines) == 1, f"expected exactly 1 changed instruction, got {diff_lines}"
        lo, lp = diff_lines[0]
        assert "7af9c:" in lo and ("mov\tw1, #0x1" in lo or "mov\tw1, #1" in lo), lo
        assert "7af9c:" in lp and "mov\tw1, wzr" in lp, lp
        full_text = "\n".join(dis_pat)
        assert "7aef8: d503237f" in full_text and "pacibsp" in full_text
        assert "7b498: d50323ff" in full_text and "autibsp" in full_text
        if has_real_r2:
            assert "7afa8:" in full_text and "MessageOptionC1Eii" in full_text
        else:
            assert "7afa8: 940380c6" in full_text

        readelf_bin = (
            LLVM_READELF
            if LLVM_READELF.is_file()
            else Path(shutil.which("llvm-readelf") or shutil.which("readelf") or "")
        )
        assert readelf_bin.is_file(), f"llvm-readelf/readelf not found (checked {LLVM_READELF} and PATH)"
        re_orig = subprocess.check_output([str(readelf_bin), "-h", "-l", "-d", str(orig_so)], text=True)
        re_pat = subprocess.check_output([str(readelf_bin), "-h", "-l", "-d", str(r1_so)], text=True)
        assert re_orig == re_pat, "ELF headers/segments/dynamic table changed unexpectedly!"

        inplace_so = td / "inplace.so"
        shutil.copy2(orig_so, inplace_so)
        ip_a = run_patcher(["--apply", *strict_flags, "--in", str(inplace_so)])
        assert ip_a["ok"] is True and sha256_file(inplace_so) == h1
        ip_r = run_patcher(["--revert", *strict_flags, "--in", str(inplace_so)])
        assert ip_r["ok"] is True and sha256_file(inplace_so) == expected_orig_sha

        tampered_pat = bytearray(b_r1)
        tampered_pat[0x50000] ^= 0xFF
        tp_pat = td / "tampered_already_patched.so"
        tp_pat.write_bytes(tampered_pat)
        tp_pat_out = td / "tampered_already_patched.out.so"
        re_tamp = run_patcher(
            ["--apply", "--allow-already-patched", "--in", str(tp_pat), "--out", str(tp_pat_out)],
            expect_rc=1,
        )
        assert re_tamp["ok"] is False and not tp_pat_out.exists()

        v_tamp_pat = run_patcher(["--verify", "--in", str(tp_pat), "--expect-state", "patched"], expect_rc=1)
        assert v_tamp_pat["ok"] is False
        v_tamp_orig = run_patcher(["--verify", "--in", str(tf_p), "--expect-state", "original"], expect_rc=1)
        assert v_tamp_orig["ok"] is False
        v_non_r2 = run_patcher(
            ["--verify", "--allow-non-r2-sha256", "--in", str(tp_pat), "--expect-state", "patched"]
        )
        assert v_non_r2["ok"] is True and v_non_r2["state"] == "patched"

        bad_etype = bytearray(b_orig)
        bad_etype[16] = 2
        bad_etype[17] = 0
        et_p = td / "bad_etype.so"
        et_p.write_bytes(bad_etype)
        et_res = run_patcher(
            ["--apply", "--allow-non-r2-sha256", "--in", str(et_p), "--out", str(td / "bad_etype.out.so")],
            expect_rc=1,
        )
        assert et_res["ok"] is False and "ET_DYN" in et_res["error"]

        print(json.dumps({
            "ok": True,
            "tests_passed": 16,
            "source": source_mode,
            "skipped_r2_image_comparison": skipped_r2,
            "orig_sha256": expected_orig_sha,
            "patched_sha256": h1,
            "patch_va": "0x7af9c",
            "patch_file_offset": "0x79f9c",
            "disasm_diff_lines": 1,
        }, indent=2, sort_keys=True))
    finally:
        if td.exists():
            shutil.rmtree(td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
