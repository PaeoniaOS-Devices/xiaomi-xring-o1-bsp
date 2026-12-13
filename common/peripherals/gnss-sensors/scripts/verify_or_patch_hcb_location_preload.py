#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify (and optionally patch) preload byte on existing location_host nodes in hdf_default.hcb.

CRITICAL INVARIANT (MOD07 B1):
  NEVER append/insert duplicate `location` host nodes into hdf_default.hcb.
  Both vendor_b and chip_prod_b hdf_default.hcb already declare all 4 nodes under
  location_host with `preload = 0x02` (lazy on-demand load):
    - location_agnss_device    : preload value byte @ 0x236a
    - location_geofence_device : preload value byte @ 0x242d
    - location_gnss_device     : preload value byte @ 0x24f2
    - location_gnss_ext_device : preload value byte @ 0x25b3 (optional --include-ext)

Default mode is strictly read-only (--check-only).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True

PREFIX_CTX = b"\x02preload\x00\x10"
SUFFIX_CTX = b"\x02moduleName\x00\x14liblocation_"

CORE_TARGETS = (
    ("location_agnss_device", 0x236A, b"liblocation_agnss_hdi_driver.z.so\x00"),
    ("location_geofence_device", 0x242D, b"liblocation_geofence_hdi_driver.z.so\x00"),
    ("location_gnss_device", 0x24F2, b"liblocation_gnss_hdi_driver.z.so\x00"),
)
EXT_TARGET = (
    "location_gnss_ext_device",
    0x25B3,
    b"liblocation_gnss_ext_driver.z.so\x00",
)


def inspect_hcb(data: bytes, include_ext: bool = False) -> dict:
    host_hits = []
    marker = b"\x02hostName\x00\x14location_host\x00"
    pos = 0
    while True:
        idx = data.find(marker, pos)
        if idx < 0:
            break
        host_hits.append(hex(idx))
        pos = idx + 1
    if len(host_hits) != 1:
        raise ValueError(
            f"Expected exactly 1 location_host declaration, found {len(host_hits)}: {host_hits}"
        )
    node_occ = data.count(b"\x01location\x00")
    if node_occ != 1:
        raise ValueError(
            f"Expected exactly 1 location node header (\\x01location\\x00), found {node_occ}"
        )

    targets = list(CORE_TARGETS) + ([EXT_TARGET] if include_ext else [])
    nodes = []
    for name, val_off, mod_bytes in targets:
        p_start = val_off - len(PREFIX_CTX)
        s_start = val_off + 1
        if p_start < 0 or s_start + len(SUFFIX_CTX) > len(data):
            raise ValueError(f"{name}: offset {hex(val_off)} out of range (len={len(data)})")
        if data[p_start:val_off] != PREFIX_CTX:
            raise ValueError(
                f"{name}: prefix mismatch @{hex(val_off)}: got {data[p_start:val_off]!r}"
            )
        if not data[s_start:].startswith(SUFFIX_CTX):
            raise ValueError(
                f"{name}: suffix mismatch @{hex(val_off)}: got {data[s_start:s_start+24]!r}"
            )
        mod_off = s_start + len(b"\x02moduleName\x00\x14")
        if not data[mod_off:].startswith(mod_bytes):
            raise ValueError(
                f"{name}: moduleName mismatch @{hex(mod_off)}: got {data[mod_off:mod_off+40]!r}"
            )
        name_occ = data.count(name.encode("ascii") + b"\x00")
        if name_occ != 1:
            raise ValueError(f"{name}: expected unique node name, found {name_occ} occurrences")
        val = data[val_off]
        if val not in (0x00, 0x01, 0x02):
            raise ValueError(f"{name}: unexpected preload byte {hex(val)} @{hex(val_off)}")
        nodes.append(
            {
                "node": name,
                "preload_attr_off": hex(p_start),
                "preload_val_off": hex(val_off),
                "preload_val": val,
                "module": mod_bytes[:-1].decode("ascii"),
            }
        )

    return {
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "location_host_count": len(host_hits),
        "location_host_offsets": host_hits,
        "nodes": nodes,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("hcb", type=Path, help="Input hdf_default.hcb path")
    ap.add_argument(
        "--patch-preload-zero",
        action="store_true",
        help="Write a patched copy flipping verified preload bytes (0x02 -> 0x00)",
    )
    ap.add_argument(
        "--include-ext",
        action="store_true",
        help="Also verify/patch 4th node location_gnss_ext_device (@0x25b3)",
    )
    ap.add_argument("--out", type=Path, default=None, help="Output path for --patch-preload-zero")
    args = ap.parse_args()

    raw = args.hcb.read_bytes()
    info = inspect_hcb(raw, include_ext=args.include_ext)
    if args.patch_preload_zero:
        if args.out is None:
            ap.error("--patch-preload-zero requires --out <path>")
        if args.out.resolve() == args.hcb.resolve():
            ap.error("--out must differ from input hcb path (refusing in-place overwrite)")
        buf = bytearray(raw)
        changed = 0
        for item in info["nodes"]:
            off = int(item["preload_val_off"], 16)
            if buf[off] == 0x02:
                buf[off] = 0x00
                changed += 1
            elif buf[off] != 0x00:
                raise ValueError(
                    f"Refusing to patch {item['node']} @{hex(off)}: preload={hex(buf[off])}"
                )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(bytes(buf))
        info["patched_out"] = str(args.out)
        info["bytes_flipped"] = changed
        info["patched_sha256"] = hashlib.sha256(buf).hexdigest()

    print(json.dumps(info, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
