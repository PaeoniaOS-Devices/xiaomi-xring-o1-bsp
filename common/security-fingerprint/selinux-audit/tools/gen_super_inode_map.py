#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""#01.3 Deterministic EROFS (part, nid/ino) -> full_path static map generator."""
from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path


def parse_manifest_tsv(part_name: str, mnt_prefix: str, tsv_path: Path) -> list[tuple[str, str, int, str, str, str]]:
    rows: list[tuple[str, str, int, str, str, str]] = []
    with tsv_path.open("r", encoding="utf-8") as fp:
        header = fp.readline()
        if not header:
            return rows
        for raw in fp:
            cols = raw.rstrip("\n").split("\t")
            if len(cols) < 14:
                continue
            rel_hex, nid_s, ftype = cols[0], cols[1], cols[2]
            if not nid_s.isdigit():
                continue
            nid = int(nid_s)
            rel = bytes.fromhex(rel_hex).decode("utf-8", errors="surrogateescape")
            if rel == "/":
                full_path = mnt_prefix if mnt_prefix else "/"
            else:
                full_path = (mnt_prefix + "/" + rel.lstrip("/")).replace("//", "/")
            scon = "-"
            for xpair in cols[13].split(","):
                if "=" in xpair:
                    kh, vh = xpair.split("=", 1)
                    try:
                        k = bytes.fromhex(kh).decode("ascii", errors="ignore")
                        if k == "security.selinux":
                            scon = bytes.fromhex(vh).decode("utf-8", errors="ignore").rstrip("\x00")
                    except ValueError:
                        pass
            rows.append((part_name, mnt_prefix or "/", nid, ftype, scon, full_path))
    rows.sort(key=lambda r: (r[0], r[2], r[5]))
    return rows


def write_inode_map_tsv(all_rows: list[tuple[str, str, int, str, str, str]], out_path: Path) -> int:
    all_rows_sorted = sorted(all_rows, key=lambda r: (r[0], r[2], r[5]))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# part\tmnt_prefix\tnid\ttype\tscon\tfull_path"]
    for part_name, mnt_pfx, nid, ftype, scon, full_path in all_rows_sorted:
        clean_path = full_path.encode("utf-8", errors="replace").decode("utf-8")
        lines.append(f"{part_name}\t{mnt_pfx}\t{nid}\t{ftype}\t{scon}\t{clean_path}")
    txt = "\n".join(lines) + "\n"
    assert "\u00b7" not in txt
    out_path.write_text(txt, encoding="utf-8")
    return len(all_rows_sorted)


def run_selftest() -> int:
    with tempfile.TemporaryDirectory(prefix="inode_map_st_") as td:
        tp = Path(td)
        sample_tsv = tp / "vendor_b.tsv"
        p_hex = b"/bin/dijun_fod_touch_bridge".hex()
        x_hex = b"security.selinux".hex() + "=" + b"u:object_r:dijun_oled_guard_exec:s0".hex()
        sample_tsv.write_text(
            "path_hex\tnid\ttype\tmode\tuid\tgid\tnlink\tsize\tmtime\tmtime_nsec\trdev\tdatalayout\txattr_count\txattrs\tsha256\tlink_target_hex\thardlink_first_hex\n"
            f"{p_hex}\t446\treg\t100755\t0\t2000\t1\t4096\t0\t0\t0\t0\t1\t{x_hex}\t-\t-\t-\n",
            encoding="utf-8",
        )
        rows = parse_manifest_tsv("vendor_b", "/vendor", sample_tsv)
        assert len(rows) == 1 and rows[0][2] == 446 and rows[0][5] == "/vendor/bin/dijun_fod_touch_bridge"
        out_tsv = tp / "super_inode_map.tsv"
        cnt = write_inode_map_tsv(rows, out_tsv)
        assert cnt == 1 and "/vendor/bin/dijun_fod_touch_bridge" in out_tsv.read_text(encoding="utf-8")
    print("GEN_SUPER_INODE_MAP_SELFTEST=PASS")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate static EROFS super_inode_map.tsv")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--erofs-export", type=Path, default=None)
    ap.add_argument("--part", action="append", default=[], help="part_name:mnt_prefix:erofs_img")
    ap.add_argument("--manifest", action="append", default=[], help="part_name:mnt_prefix:tsv_path")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    if args.selftest:
        return run_selftest()
    if args.out is None:
        raise SystemExit("--out is required unless --selftest is set")

    all_rows: list[tuple[str, str, int, str, str, str]] = []
    with tempfile.TemporaryDirectory(prefix="gen_inodemap_") as td:
        tp = Path(td)
        for idx, spec in enumerate(args.part):
            part_name, mnt_pfx, img_s = spec.split(":", 2)
            assert args.erofs_export is not None, "--erofs-export required with --part"
            m_tsv = tp / f"m_{idx}_{part_name}.tsv"
            subprocess.run(
                [str(args.erofs_export), img_s, "--manifest", str(m_tsv)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            all_rows.extend(parse_manifest_tsv(part_name, mnt_pfx, m_tsv))
            m_tsv.unlink()
        for spec in args.manifest:
            part_name, mnt_pfx, tsv_s = spec.split(":", 2)
            all_rows.extend(parse_manifest_tsv(part_name, mnt_pfx, Path(tsv_s)))

    total = write_inode_map_tsv(all_rows, args.out)
    print(f"SUPER_INODE_MAP_OK entries={total} out={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
