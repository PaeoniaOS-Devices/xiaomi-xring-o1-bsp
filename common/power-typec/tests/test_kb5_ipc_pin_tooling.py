#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for gen_ipc_pin_header.py and verify_vboot_ipc_pin.py (Codex P0-06)."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
BSP_ROOT = SCRIPT_DIR.parents[2]
GEN_PY = BSP_ROOT / "bsp/typec-charging/scripts/gen_ipc_pin_header.py"
VER_PY = BSP_ROOT / "bsp/typec-charging/scripts/verify_vboot_ipc_pin.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_fake_ipc_ko(vermagic: str = "6.18.67-4k SMP preempt mod_unload modversions aarch64", signed: bool = True) -> bytes:
    modinfo = f"vermagic={vermagic}\x00parmtype=oneway_sender_pid:bool\x00".encode("utf-8")
    shstrtab = b"\x00.shstrtab\x00.modinfo\x00"
    payload_pad = b"\x55" * 8192
    shstr_off = 64
    modinfo_off = shstr_off + len(shstrtab)
    pad_off = modinfo_off + len(modinfo)
    shoff = (pad_off + len(payload_pad) + 7) & ~7
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        1, 183, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 3, 1,
    )
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_str = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    sh_mi = struct.pack("<IIQQQQIIQQ", 11, 1, 0, 0, modinfo_off, len(modinfo), 0, 0, 1, 0)
    align_pad = b"\x00" * (shoff - (pad_off + len(payload_pad)))
    raw = ehdr + shstrtab + modinfo + payload_pad + align_pad + sh_null + sh_str + sh_mi
    if signed:
        sig = b"\x30\x82\x00\x20" + b"\xcc" * 32
        sh = struct.pack(">BBBBBBBBI", 0, 0, 2, 0, 0, 0, 0, 0, len(sig))
        raw = raw + sig + sh + b"~Module signature appended~\n"
    return raw


def _make_fake_probe_with_pin(ko_bytes: bytes) -> bytes:
    digest = hashlib.sha256(ko_bytes).digest()
    rec = struct.pack("<8sII", b"DJIPCPIN", 1, len(ko_bytes)) + digest
    return b"\x7fELF" + b"\x00" * 256 + rec + b"\x00" * 256


def _pack_newc_cpio(files: list[tuple[str, bytes]]) -> bytes:
    out = bytearray()
    for ino, (name, data) in enumerate(files, start=1):
        nb = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701{ino:08X}{0o100644:08X}{0:08X}{0:08X}{1:08X}{0:08X}"
            f"{len(data):08X}{0:08X}{0:08X}{0:08X}{0:08X}{len(nb):08X}{0:08X}"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(nb)
        while len(out) & 3:
            out.append(0)
        out.extend(data)
        while len(out) & 3:
            out.append(0)
    tr = b"TRAILER!!!\x00"
    out.extend(f"070701{'0'*24}{'1':0>8}{'0'*56}{len(tr):08X}{'0'*8}".encode("ascii"))
    out.extend(tr)
    while len(out) % 512:
        out.append(0)
    return bytes(out)


def _make_fake_vboot4(probe_bytes: bytes, ko_bytes: bytes, cmdline: str) -> bytes:
    cpio = _pack_newc_cpio([
        ("dijun-compat-v1/hmos-probe", probe_bytes),
        ("lib/dijun_hmos_ipc.ko", ko_bytes),
    ])
    lz4_ram = subprocess.run(["lz4", "-l", "-1", "-c"], input=cpio, check=True, capture_output=True).stdout
    page_size = 4096
    hdr_size = 2128
    hdr = bytearray(hdr_size)
    hdr[0:8] = b"VNDRBOOT"
    struct.pack_into("<5I", hdr, 8, 4, page_size, 0, 0, len(lz4_ram))
    cmd_b = cmdline.encode("ascii")
    assert len(cmd_b) < 2048
    hdr[28 : 28 + len(cmd_b)] = cmd_b
    struct.pack_into("<I", hdr, 2096, hdr_size)
    out = bytearray(hdr)
    out.extend(b"\x00" * (page_size - len(out)))
    out.extend(lz4_ram)
    rem = len(out) % page_size
    if rem:
        out.extend(b"\x00" * (page_size - rem))
    return bytes(out)


class TestKb5IpcPinTooling(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.gen = _load("gen_ipc_pin_header", GEN_PY)
        cls.ver = _load("verify_vboot_ipc_pin", VER_PY)

    def test_01_header_generation_exact_and_deterministic(self) -> None:
        ko = _make_fake_ipc_ko()
        h1, m1 = self.gen.generate_pin_header(ko, require_signed=True, expect_vermagic="6.18.67-4k SMP preempt mod_unload modversions aarch64")
        h2, m2 = self.gen.generate_pin_header(ko, require_signed=True)
        self.assertEqual(h1, h2)
        self.assertEqual(m1, m2)
        self.assertEqual(m1["ipc_size"], len(ko))
        self.assertEqual(m1["ipc_sha256"], hashlib.sha256(ko).hexdigest())
        self.assertIn(f"#define DIJUN_IPC_SIZE {len(ko)}u", h1)
        self.assertIn("#define DIJUN_IPC_SHA256_BYTES", h1)

    def test_02_header_generator_rejects_unsigned_and_bad_vermagic(self) -> None:
        ko_u = _make_fake_ipc_ko(signed=False)
        with self.assertRaises(ValueError):
            self.gen.generate_pin_header(ko_u, require_signed=True)
        ko_old = _make_fake_ipc_ko(vermagic="6.18.32-4k SMP preempt mod_unload modversions aarch64")
        with self.assertRaises(ValueError):
            self.gen.generate_pin_header(ko_old, expect_vermagic="6.18.67-4k SMP preempt mod_unload modversions aarch64")

    def test_03_verifier_passes_clean_pair_and_rejects_all_tamper_modes(self) -> None:
        ko = _make_fake_ipc_ko()
        probe = _make_fake_probe_with_pin(ko)
        res = self.ver.verify_pair(probe, ko)
        self.assertTrue(res["passed"], res)
        self.assertTrue(res["size_match"])
        self.assertTrue(res["sha256_match"])
        tamper = self.ver.run_tamper_selftest(probe, ko, cert_der=None)
        self.assertTrue(tamper["all_tamper_rejected"], tamper)

    def test_04_verifier_rejects_zero_digest_and_missing_or_dup_pin(self) -> None:
        ko = _make_fake_ipc_ko()
        zero_rec = struct.pack("<8sII", b"DJIPCPIN", 1, len(ko)) + (b"\x00" * 32)
        res_z = self.ver.verify_pair(b"\x7fELF" + zero_rec, ko)
        self.assertFalse(res_z["passed"])

        res_miss = self.ver.verify_pair(b"\x7fELF" + b"\x11" * 128, ko)
        self.assertFalse(res_miss["passed"])

        good_probe = _make_fake_probe_with_pin(ko)
        res_dup = self.ver.verify_pair(good_probe + good_probe, ko)
        self.assertFalse(res_dup["passed"])

    def test_05_vendor_boot_loop0_gating_controls_exit_code(self) -> None:
        ko = _make_fake_ipc_ko()
        probe = _make_fake_probe_with_pin(ko)
        with tempfile.TemporaryDirectory(prefix="kb5_vboot_loop0_") as td:
            cases = [
                ("ok_loop0", "androidboot.hardware=dijun loop.max_part=0 quiet", 0, True),
                ("bad_loop7", "androidboot.hardware=dijun loop.max_part=7 quiet", 1, False),
                ("missing_loop", "androidboot.hardware=dijun quiet", 1, False),
                ("empty_cmdline", "", 1, False),
                ("dup_conflict", "loop.max_part=0 loop.max_part=7", 1, False),
                ("prefix_spoof", "loop.max_part=07", 1, False),
            ]
            for label, cmdline, exp_rc, exp_ok in cases:
                vb = Path(td) / f"{label}.img"
                vb.write_bytes(_make_fake_vboot4(probe, ko, cmdline))
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = self.ver.main(["--vendor-boot", str(vb)])
                doc = json.loads(buf.getvalue())
                self.assertEqual(rc, exp_rc, f"case={label} doc={doc}")
                self.assertEqual(doc["passed"], exp_ok, f"case={label} doc={doc}")
                self.assertEqual(doc["vendor_boot_cmdline_has_loop0"], exp_ok, f"case={label} doc={doc}")
                if not exp_ok:
                    self.assertIn("vendor_boot_cmdline_missing_loop0", doc["errors"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
