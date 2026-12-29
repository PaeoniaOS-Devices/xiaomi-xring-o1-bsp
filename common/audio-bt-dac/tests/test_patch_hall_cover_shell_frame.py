#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Offline unit & real-donor regression test for patch_hall_cover_shell_frame.py."""
from __future__ import annotations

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

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "patch_hall_cover_shell_frame.py"
_env_so = os.environ.get("DIJUN_LIBAUDIO_POLICY_EXT")
REAL_SO_CANDIDATES = (
    [Path(_env_so)]
    if _env_so
    else [Path.home() / ".cache" / "paeonia-tmp" / "wave-a2-inspect" / "hall_scan" / "system_b_libaudio_policy_ext.z.so"]
)

# Same layout as libaudio_policy_ext.z.so: exec PT_LOAD offset 0x38364, vaddr 0x39364
ANCHOR_OFF = 0x83B54
PATCH_OFF = 0x83B64
PREFIX = bytes.fromhex("7f0200941f2003d53a25221048ffdf08")
ORIG_INSN = bytes.fromhex("08010036")
PATCHED_INSN = bytes.fromhex("1f2003d5")
SUFFIX = bytes.fromhex("1f2003d560202210b4c000941f2003d540212210b1c000947bffff17")
SYNTH_SIZE = 0x86000


def build_synthetic_elf(e_machine: int = 183, corrupt_anchor: bool = False, dup_anchor: bool = False) -> bytes:
    buf = bytearray(SYNTH_SIZE)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    struct.pack_into("<HH", buf, 16, 3, e_machine)  # ET_DYN, EM_AARCH64
    struct.pack_into("<Q", buf, 32, 64)  # e_phoff
    struct.pack_into("<HH", buf, 54, 56, 1)  # e_phentsize=56, e_phnum=1
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0x38364, 0x39364, 0x39364, 0x4D000, 0x4D000, 0x1000)
    win = bytearray(PREFIX + ORIG_INSN + SUFFIX)
    if corrupt_anchor:
        win[0] ^= 0xFF
    buf[ANCHOR_OFF : ANCHOR_OFF + len(win)] = win
    if dup_anchor:
        buf[0x40000 : 0x40000 + len(win)] = win
    return bytes(buf)


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT), *args, "--json"],
        capture_output=True,
        text=True,
        check=False,
    )


def main() -> int:
    passed = 0
    def check(cond: bool, msg: str) -> None:
        nonlocal passed
        if not cond:
            raise AssertionError(f"FAIL: {msg}")
        passed += 1

    with tempfile.TemporaryDirectory(prefix="wave_a2_hall_test_") as td:
        tmp = Path(td)

        # 1. Synthetic ELF happy path (apply -> verify -> idempotent -> revert)
        syn = tmp / "synth.so"
        syn_out = tmp / "synth_out.so"
        syn_rev = tmp / "synth_rev.so"
        orig_bytes = build_synthetic_elf()
        syn.write_bytes(orig_bytes)

        r = run_cli("--verify", "--expect-state", "original", "--allow-non-r5-sha256", "--in", str(syn))
        check(r.returncode == 0 and json.loads(r.stdout)["state"] == "original", "synth verify original")

        r = run_cli("--apply", "--allow-non-r5-sha256", "--in", str(syn), "--out", str(syn_out))
        check(r.returncode == 0 and json.loads(r.stdout)["bytes_modified"] == 4, "synth apply 4 bytes")
        out_bytes = syn_out.read_bytes()
        check(out_bytes[PATCH_OFF : PATCH_OFF + 4] == PATCHED_INSN, "synth patched insn == nop")
        diffs = [i for i in range(len(orig_bytes)) if orig_bytes[i] != out_bytes[i]]
        check(diffs == list(range(PATCH_OFF, PATCH_OFF + 4)), "synth only 4 bytes changed")

        r = run_cli("--apply", "--allow-non-r5-sha256", "--in", str(syn_out))
        check(r.returncode != 0, "synth double apply without flag must fail closed")

        r = run_cli("--apply", "--allow-non-r5-sha256", "--allow-already-patched", "--in", str(syn_out))
        check(r.returncode == 0 and json.loads(r.stdout)["status"] == "already_patched", "synth idempotent apply")

        r = run_cli("--revert", "--allow-non-r5-sha256", "--in", str(syn_out), "--out", str(syn_rev))
        check(r.returncode == 0 and syn_rev.read_bytes() == orig_bytes, "synth revert exact match")

        # 2. Fail-closed negatives
        bad_arch = tmp / "bad_arch.so"
        bad_arch.write_bytes(build_synthetic_elf(e_machine=62))
        check(run_cli("--apply", "--allow-non-r5-sha256", "--in", str(bad_arch)).returncode != 0, "reject x86_64 ELF")

        bad_anc = tmp / "bad_anc.so"
        bad_anc.write_bytes(build_synthetic_elf(corrupt_anchor=True))
        check(run_cli("--apply", "--allow-non-r5-sha256", "--in", str(bad_anc)).returncode != 0, "reject corrupt anchor")

        dup_anc = tmp / "dup_anc.so"
        dup_anc.write_bytes(build_synthetic_elf(dup_anchor=True))
        check(run_cli("--apply", "--allow-non-r5-sha256", "--in", str(dup_anc)).returncode != 0, "reject duplicate anchor")

        # Strict R5 mode rejects synthetic ELF
        check(run_cli("--apply", "--in", str(syn)).returncode != 0, "strict mode rejects non-R5 SHA256")

        # 3. Real b000044-r5 libaudio_policy_ext.z.so verification (on copy inside tempdir)
        real_so = next((p for p in REAL_SO_CANDIDATES if p.is_file()), None)
        real_tested = False
        if real_so is not None:
            real_tested = True
            rcopy = tmp / "libaudio_policy_ext.z.so"
            rpat = tmp / "libaudio_policy_ext_patched.z.so"
            rrev = tmp / "libaudio_policy_ext_reverted.z.so"
            shutil.copy2(real_so, rcopy)
            orig_sha = hashlib.sha256(rcopy.read_bytes()).hexdigest()

            r = run_cli("--verify", "--expect-state", "original", "--in", str(rcopy))
            check(r.returncode == 0 and json.loads(r.stdout)["sha256"] == orig_sha, "real verify original")

            r = run_cli("--apply", "--in", str(rcopy), "--out", str(rpat))
            j = json.loads(r.stdout)
            check(r.returncode == 0 and j["status"] == "patched" and j["bytes_modified"] == 4, "real apply strict R5")

            r = run_cli("--verify", "--expect-state", "patched", "--in", str(rpat))
            check(r.returncode == 0 and json.loads(r.stdout)["insn_hex"] == "1f2003d5", "real verify patched nop")

            # Verify disassembly if llvm-objdump exists
            objdump = shutil.which("llvm-objdump")
            if objdump:
                od = subprocess.run(
                    [objdump, "-d", "--start-address=0x84b50", "--stop-address=0x84b88", str(rpat)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                check(od.returncode == 0, "llvm-objdump exit 0")
                check("84b64: d503201f" in od.stdout and "nop" in od.stdout, "objdump shows nop at 0x84b64")
                check("unlockEv@plt" in od.stdout and od.stdout.count("unlockEv@plt") == 2,
                      "objdump proves dual mutex unlock intact at 0x84b6c..0x84b80")
                check("84b80: 17ffff7b" in od.stdout, "objdump proves shared exit branch at 0x84b80")

            r = run_cli("--revert", "--in", str(rpat), "--out", str(rrev))
            check(r.returncode == 0 and json.loads(r.stdout)["matches_r5_stock"] is True, "real revert matches stock")
            check(hashlib.sha256(rrev.read_bytes()).hexdigest() == orig_sha, "real revert SHA-256 exact")

        print(f"[PASS] test_patch_hall_cover_shell_frame: checks={passed} real_donor_tested={int(real_tested)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
