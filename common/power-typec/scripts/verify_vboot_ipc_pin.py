#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Cold-unpack IPC pin & signature verifier for vendor_boot*.img (Codex P0-06).

Unpacks VNDRBOOT v4 -> LZ4 legacy -> newc CPIO, extracts dijun-compat-v1/hmos-probe
and lib/dijun_hmos_ipc.ko, parses the single-source-of-truth DJIPCPIN record embedded
in hmos-probe, and enforces:
  1) Exactly 1 DJIPCPIN record (version == 1, non-zero 32-byte SHA-256).
  2) Embedded ipc_size == actual byte length of lib/dijun_hmos_ipc.ko.
  3) Embedded ipc_sha256 == actual SHA-256 of lib/dijun_hmos_ipc.ko.
  4) Optional PKCS#7 CMS signature verification against --cert <der>.
  5) Optional --tamper-selftest proving 1-bit flip in .ko payload, 1-bit flip in
     embedded DJIPCPIN digest, and 1-byte length drift all fail closed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

DJIPCPIN_MAGIC = b"DJIPCPIN"
DJIPCPIN_STRUCT_SIZE = 48
LZ4_LEGACY_MAGIC = b"\x02\x21\x4c\x18"
MODULE_SIG_MARKER = b"~Module signature appended~\n"


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def parse_djipcpin_record(probe_bytes: bytes) -> dict[str, Any]:
    positions: list[int] = []
    start = 0
    while True:
        idx = probe_bytes.find(DJIPCPIN_MAGIC, start)
        if idx < 0:
            break
        positions.append(idx)
        start = idx + 1
    if len(positions) != 1:
        raise ValueError(f"Expected exactly 1 DJIPCPIN record in hmos-probe, found {len(positions)}")
    off = positions[0]
    if off + DJIPCPIN_STRUCT_SIZE > len(probe_bytes):
        raise ValueError("Truncated DJIPCPIN record at end of hmos-probe")
    magic, version, ipc_size = struct.unpack_from("<8sII", probe_bytes, off)
    digest = probe_bytes[off + 16 : off + 48]
    if magic != DJIPCPIN_MAGIC or version != 1:
        raise ValueError(f"Invalid DJIPCPIN header: magic={magic!r} version={version}")
    if ipc_size < 4096 or ipc_size > 16 * 1024 * 1024:
        raise ValueError(f"DJIPCPIN ipc_size out of range: {ipc_size}")
    if all(b == 0 for b in digest):
        raise ValueError("DJIPCPIN ipc_sha256 is all-zero")
    return {
        "offset": off,
        "version": version,
        "ipc_size": ipc_size,
        "ipc_sha256": digest.hex(),
    }


def verify_cms(ko_bytes: bytes, cert_der: Path) -> tuple[bool, str]:
    if not ko_bytes.endswith(MODULE_SIG_MARKER):
        return False, "missing-pkcs7-marker"
    hdr_off = len(ko_bytes) - len(MODULE_SIG_MARKER) - 12
    if hdr_off < 0:
        return False, "truncated-sig-header"
    _a, _h, id_type, _s, _k, _r1, _r2, _r3, sig_len = struct.unpack_from(">BBBBBBBBI", ko_bytes, hdr_off)
    if id_type != 2 or sig_len == 0 or sig_len > hdr_off:
        return False, f"bad-sig-header id_type={id_type} sig_len={sig_len}"
    payload = ko_bytes[: hdr_off - sig_len]
    sig = ko_bytes[hdr_off - sig_len : hdr_off]
    with tempfile.TemporaryDirectory(prefix="vboot_ipc_cms_") as td:
        p_pay = Path(td) / "ipc.pay"
        p_sig = Path(td) / "ipc.sig"
        p_pay.write_bytes(payload)
        p_sig.write_bytes(sig)
        r = subprocess.run(
            [
                "openssl", "cms", "-verify",
                "-binary",
                "-inform", "DER",
                "-in", str(p_sig),
                "-content", str(p_pay),
                "-certfile", str(cert_der),
                "-nointern",
                "-noverify",
                "-out", os.devnull,
            ],
            capture_output=True,
            text=True,
        )
        if r.returncode == 0:
            return True, "ok"
        return False, (r.stderr.strip() or f"rc={r.returncode}")[:200]


def unpack_probe_and_ipc_from_vboot(vboot_path: Path) -> tuple[bytes, bytes, str]:
    raw = vboot_path.read_bytes()
    if len(raw) < 4096 or raw[:8] != b"VNDRBOOT":
        raise ValueError(f"Not a VNDRBOOT image: {vboot_path}")
    ver, page_size, _ka, _ra, vram_sz = struct.unpack_from("<5I", raw, 8)
    hdr_sz = struct.unpack_from("<I", raw, 2096)[0]
    if ver != 4 or page_size != 4096 or hdr_sz != 2128:
        raise ValueError(f"Unexpected VNDRBOOT header v{ver} page={page_size} hdr={hdr_sz}")
    cmdline = raw[28:2076].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    vram_off = align_up(hdr_sz, page_size)
    vram = raw[vram_off : vram_off + vram_sz]
    if vram[:4] != LZ4_LEGACY_MAGIC:
        raise ValueError("Ramdisk is not legacy LZ4")
    cpio = subprocess.run(["lz4", "-dc"], input=vram, check=True, capture_output=True).stdout
    off = 0
    probe: bytes | None = None
    ipc_ko: bytes | None = None
    while off + 110 <= len(cpio):
        hdr = cpio[off : off + 110]
        if hdr[:6] != b"070701":
            raise ValueError(f"Bad CPIO magic at {off}")
        fsz = int(hdr[54:62], 16)
        nsz = int(hdr[94:102], 16)
        name = cpio[off + 110 : off + 110 + nsz - 1].decode("utf-8", errors="surrogateescape")
        doff = align_up(off + 110 + nsz, 4)
        data = cpio[doff : doff + fsz]
        off = align_up(doff + fsz, 4)
        if name == "TRAILER!!!":
            break
        if name == "dijun-compat-v1/hmos-probe":
            probe = data
        elif name == "lib/dijun_hmos_ipc.ko":
            ipc_ko = data
    if probe is None:
        raise ValueError("Missing dijun-compat-v1/hmos-probe in vendor_boot ramdisk")
    if ipc_ko is None:
        raise ValueError("Missing lib/dijun_hmos_ipc.ko in vendor_boot ramdisk")
    return probe, ipc_ko, cmdline


def verify_pair(
    probe_bytes: bytes,
    ipc_ko_bytes: bytes,
    *,
    cert_der: Path | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    pin: dict[str, Any] | None = None
    try:
        pin = parse_djipcpin_record(probe_bytes)
    except ValueError as exc:
        errors.append(f"pin_parse_error: {exc}")

    actual_size = len(ipc_ko_bytes)
    actual_sha = hashlib.sha256(ipc_ko_bytes).hexdigest()
    size_match = False
    sha_match = False
    if pin is not None:
        size_match = pin["ipc_size"] == actual_size
        sha_match = pin["ipc_sha256"] == actual_sha
        if not size_match:
            errors.append(f"size_mismatch: pin={pin['ipc_size']} actual={actual_size}")
        if not sha_match:
            errors.append(f"sha256_mismatch: pin={pin['ipc_sha256']} actual={actual_sha}")

    cms_ok: bool | None = None
    cms_msg = "skipped"
    if cert_der is not None:
        cms_ok, cms_msg = verify_cms(ipc_ko_bytes, cert_der)
        if not cms_ok:
            errors.append(f"cms_verify_failed: {cms_msg}")

    return {
        "schema_version": "dijun.kb5.vboot_ipc_pin_verify.v1",
        "passed": len(errors) == 0,
        "pin_record": pin,
        "actual_ipc_ko": {
            "bytes": actual_size,
            "sha256": actual_sha,
            "has_pkcs7_marker": ipc_ko_bytes.endswith(MODULE_SIG_MARKER),
        },
        "size_match": size_match,
        "sha256_match": sha_match,
        "cms_verified": cms_ok,
        "cms_detail": cms_msg,
        "errors": errors,
    }


def run_tamper_selftest(probe_bytes: bytes, ipc_ko_bytes: bytes, cert_der: Path | None) -> dict[str, Any]:
    """Mutate 1 bit in .ko payload, 1 bit in embedded DJIPCPIN digest, and 1 byte in .ko length;
    every single tamper case MUST fail closed."""
    base = verify_pair(probe_bytes, ipc_ko_bytes, cert_der=cert_der)
    if not base["passed"]:
        raise AssertionError(f"Base pair failed before tamper selftest: {base['errors']}")
    pin_off = base["pin_record"]["offset"]

    # 1) 1-bit flip in middle of .ko payload
    ko_flip = bytearray(ipc_ko_bytes)
    ko_flip[len(ko_flip) // 2] ^= 0x01
    r_ko_flip = verify_pair(probe_bytes, bytes(ko_flip), cert_der=cert_der)

    # 2) 1-bit flip in embedded DJIPCPIN sha256 byte
    pr_flip = bytearray(probe_bytes)
    pr_flip[pin_off + 16] ^= 0x80
    r_pin_flip = verify_pair(bytes(pr_flip), ipc_ko_bytes, cert_der=cert_der)

    # 3) 1-byte truncated .ko
    r_len_trunc = verify_pair(probe_bytes, ipc_ko_bytes[:-1], cert_der=cert_der)

    # 4) 1-byte appended .ko
    r_len_ext = verify_pair(probe_bytes, ipc_ko_bytes + b"\x00", cert_der=cert_der)

    results = {
        "ko_1bit_flip_rejected": not r_ko_flip["passed"],
        "pin_1bit_flip_rejected": not r_pin_flip["passed"],
        "ko_trunc_1b_rejected": not r_len_trunc["passed"],
        "ko_ext_1b_rejected": not r_len_ext["passed"],
    }
    results["all_tamper_rejected"] = all(results.values())
    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify hmos-probe DJIPCPIN against lib/dijun_hmos_ipc.ko")
    ap.add_argument("--vendor-boot", default="", help="Path to vendor_boot*.img")
    ap.add_argument("--probe", default="", help="Direct path to hmos-probe ELF (with --ko)")
    ap.add_argument("--ko", default="", help="Direct path to dijun_hmos_ipc.ko (with --probe)")
    ap.add_argument("--cert", default="", help="Optional DER cert for CMS verify on dijun_hmos_ipc.ko")
    ap.add_argument("--tamper-selftest", action="store_true", help="Run 1-bit tamper rejection self-test")
    ap.add_argument("--json", default="", help="Optional JSON report output path")
    args = ap.parse_args(argv)

    cert_p = Path(args.cert) if args.cert else None
    cmdline = ""
    if args.vendor_boot:
        probe_b, ko_b, cmdline = unpack_probe_and_ipc_from_vboot(Path(args.vendor_boot))
    elif args.probe and args.ko:
        probe_b = Path(args.probe).read_bytes()
        ko_b = Path(args.ko).read_bytes()
    else:
        ap.error("Provide either --vendor-boot or both --probe and --ko")

    res = verify_pair(probe_b, ko_b, cert_der=cert_p)
    if args.vendor_boot:
        tokens = cmdline.split()
        loop_toks = [t for t in tokens if t.startswith("loop.max_part=")]
        loop0_ok = ("loop.max_part=0" in tokens) and all(t == "loop.max_part=0" for t in loop_toks)
        res["vendor_boot_cmdline_has_loop0"] = loop0_ok
        if not loop0_ok:
            res["passed"] = False
            res["errors"].append("vendor_boot_cmdline_missing_loop0")
    if args.tamper_selftest and res["passed"]:
        res["tamper_selftest"] = run_tamper_selftest(probe_b, ko_b, cert_p)
        if not res["tamper_selftest"]["all_tamper_rejected"]:
            res["passed"] = False
            res["errors"].append("tamper_selftest_failed")

    out_txt = json.dumps(res, indent=2, ensure_ascii=False) + "\n"
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(out_txt, encoding="utf-8")
    print(out_txt, end="")
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
