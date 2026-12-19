#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
"""Deterministic generator and strict verifier for the 4 KiB clean-install
F2FS format sentinel image (DIJUN_F2FS_INIT) consumed by Stage-1 hmos-probe.

Layout (exact 4,096 bytes, little-endian):
  0x0000..0x000F (16 B) : magic        = b"DIJUN_F2FS_INIT\\x00"
  0x0010..0x0013 ( 4 B) : version      = 1
  0x0014..0x0017 ( 4 B) : header_size  = 64
  0x0018..0x001B ( 4 B) : flags        = 0x7 (CLEAN_METADATA_KEYS |
                                              F2FS_INLINECRYPT_ANDROID |
                                              REQUIRE_UFS_GEOM)
  0x001C..0x002B (16 B) : profile_tag  = b"dijun-o1-f2fs17\\x00"
  0x002C..0x003B (16 B) : reserved     = 16 zero bytes
  0x003C..0x003F ( 4 B) : crc32        = IEEE 802.3 CRC32 over bytes 0x00..0x3B
  0x0040..0x0FFF (4032B): tail_zero    = 4,032 zero bytes (0x0400/0x0438 zeroed)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

SENTINEL_SIZE = 4096
HEADER_SIZE = 64
CRC_OFFSET = 60
VERSION = 1
MAGIC = b"DIJUN_F2FS_INIT\x00"
PROFILE_TAG = b"dijun-o1-f2fs17\x00"

FLAG_CLEAN_METADATA_KEYS = 1 << 0
FLAG_F2FS_INLINECRYPT_ANDROID = 1 << 1
FLAG_REQUIRE_UFS_GEOM = 1 << 2
FLAGS_ALL = FLAG_CLEAN_METADATA_KEYS | FLAG_F2FS_INLINECRYPT_ANDROID | FLAG_REQUIRE_UFS_GEOM
FLAGS_DEFAULT = FLAGS_ALL

DET_MTIME = 1717632000


def build_sentinel_bytes(flags: int = FLAGS_DEFAULT) -> bytes:
    if (flags & ~FLAGS_ALL) != 0:
        raise ValueError(f"Unsupported sentinel flag bits: 0x{flags:x}")
    if (flags & FLAG_F2FS_INLINECRYPT_ANDROID) == 0:
        raise ValueError("FLAG_F2FS_INLINECRYPT_ANDROID (BIT 1) must be set")

    buf = bytearray(SENTINEL_SIZE)
    buf[0x00:0x10] = MAGIC
    struct.pack_into("<III", buf, 0x10, VERSION, HEADER_SIZE, flags)
    buf[0x1C:0x2C] = PROFILE_TAG
    # 0x2C..0x3B reserved already zeroed
    crc = zlib.crc32(buf[:CRC_OFFSET]) & 0xFFFFFFFF
    struct.pack_into("<I", buf, CRC_OFFSET, crc)
    # 0x40..0xFFF tail already zeroed
    return bytes(buf)


def verify_sentinel_bytes(raw: bytes) -> dict[str, Any]:
    if len(raw) != SENTINEL_SIZE:
        raise ValueError(f"Invalid length: {len(raw)} != {SENTINEL_SIZE}")
    if raw[0x00:0x10] != MAGIC:
        raise ValueError(f"Invalid magic: {raw[0x00:0x10]!r}")
    version, hdr_size, flags = struct.unpack_from("<III", raw, 0x10)
    if version != VERSION:
        raise ValueError(f"Invalid version: {version} != {VERSION}")
    if hdr_size != HEADER_SIZE:
        raise ValueError(f"Invalid header_size: {hdr_size} != {HEADER_SIZE}")
    if (flags & ~FLAGS_ALL) != 0 or (flags & FLAG_F2FS_INLINECRYPT_ANDROID) == 0:
        raise ValueError(f"Invalid flags: 0x{flags:08x}")
    if raw[0x1C:0x2C] != PROFILE_TAG:
        raise ValueError(f"Invalid profile_tag: {raw[0x1C:0x2C]!r}")
    if any(b != 0 for b in raw[0x2C:0x3C]):
        raise ValueError("Reserved bytes 0x2C..0x3B contain non-zero data")
    stored_crc = struct.unpack_from("<I", raw, CRC_OFFSET)[0]
    calc_crc = zlib.crc32(raw[:CRC_OFFSET]) & 0xFFFFFFFF
    if stored_crc != calc_crc:
        raise ValueError(f"CRC32 mismatch: stored=0x{stored_crc:08x} calc=0x{calc_crc:08x}")
    if any(b != 0 for b in raw[HEADER_SIZE:]):
        raise ValueError("Tail bytes 0x0040..0x0FFF contain non-zero data")
    return {
        "schema_version": "dijun.clean_f2fs_sentinel.v1",
        "size_bytes": len(raw),
        "magic": MAGIC.rstrip(b"\x00").decode("ascii"),
        "version": version,
        "header_size": hdr_size,
        "flags": flags,
        "flags_hex": f"0x{flags:08x}",
        "clean_metadata_keys": bool(flags & FLAG_CLEAN_METADATA_KEYS),
        "f2fs_inlinecrypt_android": bool(flags & FLAG_F2FS_INLINECRYPT_ANDROID),
        "require_ufs_geom": bool(flags & FLAG_REQUIRE_UFS_GEOM),
        "profile_tag": PROFILE_TAG.rstrip(b"\x00").decode("ascii"),
        "crc32_hex": f"0x{stored_crc:08x}",
        "offset_0x0400_u32_hex": f"0x{struct.unpack_from('<I', raw, 0x400)[0]:08x}",
        "offset_0x0438_u16_hex": f"0x{struct.unpack_from('<H', raw, 0x438)[0]:04x}",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "valid": True,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate or verify 4 KiB DIJUN_F2FS_INIT clean-install sentinel")
    ap.add_argument("--out", default="", help="Output path for generated 4,096 B sentinel image")
    ap.add_argument("--verify", default="", help="Verify an existing sentinel image file")
    ap.add_argument("--flags", default=f"0x{FLAGS_DEFAULT:x}", help="Sentinel flags bitmask (default 0x7)")
    ap.add_argument("--json", default="", help="Optional metadata JSON output path")
    args = ap.parse_args(argv)

    if args.verify:
        raw = Path(args.verify).read_bytes()
        meta = verify_sentinel_bytes(raw)
    elif args.out:
        flags = int(args.flags, 0)
        raw = build_sentinel_bytes(flags)
        meta = verify_sentinel_bytes(raw)
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(raw)
        os.chmod(out_p, 0o644)
        os.utime(out_p, (DET_MTIME, DET_MTIME))
    else:
        ap.error("Provide either --out <file> or --verify <file>")

    txt = json.dumps(meta, indent=2, ensure_ascii=False) + "\n"
    if args.json:
        jp = Path(args.json)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(txt, encoding="utf-8")
    print(txt, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
