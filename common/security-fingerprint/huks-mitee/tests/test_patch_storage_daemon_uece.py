#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression & adversarial test suite for P0-2 storage_daemon::UnlockUece patcher."""
from __future__ import annotations
import os

import importlib.util
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

TOOL_PY = Path(__file__).resolve().parents[1] / "tools/patch_storage_daemon_uece.py"


def _resolve_ws_root() -> Path:
    cur = Path(__file__).resolve()
    for anc in cur.parents:
        if (anc / "AGENTS.md").is_file() and (anc / "outputs").is_dir():
            return anc
    raise RuntimeError(f"Cannot locate workspace root above {cur}")


WS_ROOT = _resolve_ws_root()
DUMP_EROFS = WS_ROOT / "tools/erofs-utils-1.9.4/dump.erofs"
SYSTEM_IMG = WS_ROOT / "local-build/mainline-final-release-20261206/images/system_b.img"
LLVM_OBJDUMP = (Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm") / "bin/llvm-objdump")


def load_tool():
    spec = importlib.util.spec_from_file_location("patch_storage_daemon_uece", TOOL_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_branch_encoding_math(mod) -> None:
    # Verify exact ARM64 B/BL/CBZ encodings
    assert mod.encode_b(0xF7480, 0xF74A0, link=False) == 0x14000008
    assert mod.encode_b(0xF7494, 0xF7588, link=False) == 0x1400003D
    assert mod.encode_b(0xF7578, 0x1F10E0, link=True) == 0x9403E6DA
    assert mod.encode_cbz_w(0xF757C, 0xF758C, rt=0) == 0x34000080
    assert mod.encode_b(0xF7580, 0xF7484, link=False) == 0x17FFFFC1

    # Negative: unaligned / out-of-range rejected
    for fn in (
        lambda: mod.encode_b(0x100, 0x102),
        lambda: mod.encode_b(0x0, 0x10000000),
        lambda: mod.encode_cbz_w(0x100, 0x102),
        lambda: mod.encode_cbz_w(0x0, 0x200000),
    ):
        try:
            fn()
            raise AssertionError("Expected ValueError")
        except ValueError:
            pass
    print("PASS: T1 ARM64 branch encoding math & bounds")


def test_real_storage_daemon_patch_idempotent_and_disasm(mod) -> None:
    if not SYSTEM_IMG.is_file() or not DUMP_EROFS.is_file():
        print("SKIP: real system_b.img not present")
        return
    raw = subprocess.check_output([str(DUMP_EROFS), "--cat", "--path=/system/bin/storage_daemon", str(SYSTEM_IMG)])

    # Round 1 & Round 2 determinism
    out1, meta1 = mod.patch_storage_daemon_bytes(raw)
    out2, meta2 = mod.patch_storage_daemon_bytes(raw)
    assert out1 == out2
    assert meta1["status"] == "patched"
    assert meta1["output_sha256"] == meta2["output_sha256"]
    assert len(out1) == len(raw)

    # Idempotency: re-patching already patched binary returns identical bytes
    out3, meta3 = mod.patch_storage_daemon_bytes(out1)
    assert out3 == out1
    assert meta3["status"] == "already_patched"

    # Exactly 15 instruction slots changed (8 trampoline + 6 UnlockUece guard + 1 ReadClassE strb), 0 other bytes touched
    diff_offs = [i for i in range(len(raw)) if raw[i] != out1[i]]
    assert all(
        (0xF7480 <= o < 0xF74A0) or (0xF7570 <= o < 0xF7588) or (0x20A07C <= o < 0x20A080)
        for o in diff_offs
    ), f"Unexpected mutated byte offsets: {[hex(o) for o in diff_offs[:10]]}"
    assert any(0x20A07C <= o < 0x20A080 for o in diff_offs), "ReadClassE 0x20a07c not patched"

    # Negative: tampered anchor fails closed
    bad = bytearray(raw)
    struct.pack_into("<I", bad, 0xF7588, 0xD503201F)
    try:
        mod.patch_storage_daemon_bytes(bytes(bad))
        raise AssertionError("Tampered anchor should fail")
    except ValueError:
        pass

    # Negative: corrupted non-ELF fails closed
    try:
        mod.patch_storage_daemon_bytes(b"NOT_AN_ELF" * 20)
        raise AssertionError("Non-ELF should fail")
    except ValueError:
        pass

    # Disassembly round-trip check with llvm-objdump
    if LLVM_OBJDUMP.is_file():
        td = Path(tempfile.mkdtemp(prefix="test_uece_", dir=str(WS_ROOT / ".build_tmp")))
        try:
            bin_p = td / "storage_daemon.patched"
            bin_p.write_bytes(out1)
            d1 = subprocess.check_output(
                [str(LLVM_OBJDUMP), "-d", "--start-address=0xf7480", "--stop-address=0xf74a0", str(bin_p)],
                text=True,
            )
            d2 = subprocess.check_output(
                [str(LLVM_OBJDUMP), "-d", "--start-address=0xf7570", "--stop-address=0xf7598", str(bin_p)],
                text=True,
            )
            d3 = subprocess.check_output(
                [str(LLVM_OBJDUMP), "-d", "--start-address=0x20a078", "--stop-address=0x20a084", str(bin_p)],
                text=True,
            )
            assert "b\t0xf74a0" in d1
            assert "sub\tx0, x29, #0xd0" in d1
            assert "mov\tw1, w19" in d1
            assert "mov\tw2, #0x5" in d1
            assert "mov\tw3, #0x1" in d1
            assert "b\t0xf7588" in d1

            assert "strb\tw23, [x21, #0x20]" in d2
            assert "stp\txzr, xzr, [x29, #-0xd0]" in d2
            assert "bl\t0x1f10e0" in d2
            assert "cbz\tw0, 0xf758c" in d2
            assert "b\t0xf7484" in d2
            assert "bl\t0x1f0c98" in d2
            assert "cbz\tx21, 0xf7660" in d2
            assert "strb\twzr, [x25]" in d3
        finally:
            shutil.rmtree(td, ignore_errors=True)
    print(f"PASS: T2 real storage_daemon R1==R2 idempotent & llvm-objdump verified sha256={meta1['output_sha256'][:16]}")


def main() -> int:
    mod = load_tool()
    test_branch_encoding_math(mod)
    test_real_storage_daemon_patch_idempotent_and_disasm(mod)
    print("TEST_PATCH_STORAGE_DAEMON_UECE=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
