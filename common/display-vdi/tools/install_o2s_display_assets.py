#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic installer and verifier for Xiaomi 15S Pro (o2s_42_02_0a) stock OS4
display 3DLUT + 101-level CCT PCC fallback assets into vendor_b:/etc/display/o2s_42_02_0a/.

Used by Step-4 super.img vendor_b staging and offline asset integrity gates.
Zero new SELinux domains or permissions: all 28 files install as 0644 0:0
u:object_r:vendor_etc_file:s0 (already readable by composer_host_40).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

BSP_DISPLAY_DIR = Path(__file__).resolve().parent.parent
MANIFEST_PATH = BSP_DISPLAY_DIR / "configs" / "o2s_42_02_0a_display_assets_manifest.json"
ASSETS_SRC_DIR = BSP_DISPLAY_DIR / "configs" / "o2s_42_02_0a"
FC_DELTA_PATH = BSP_DISPLAY_DIR / "configs" / "file_contexts.o2s_display_assets.delta"
EXPECTED_FILE_COUNT = 28
EXPECTED_SECONTEXT = "u:object_r:vendor_etc_file:s0"
EXPECTED_FC_REGEX = r"/vendor/etc/display/o2s_42_02_0a(/.*)?"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest(path: Path = MANIFEST_PATH) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "dijun.display.o2s_assets_manifest.v1":
        raise ValueError(f"Unexpected manifest schema: {data.get('schema')!r}")
    files = data.get("files", [])
    if len(files) != EXPECTED_FILE_COUNT:
        raise ValueError(f"Expected {EXPECTED_FILE_COUNT} assets in manifest, got {len(files)}")
    return data


def verify_repo_assets(
    manifest_path: Path = MANIFEST_PATH,
    os4_source_dir: Path | None = None,
) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    bsp_root = manifest_path.resolve().parents[2]
    checked: list[dict[str, Any]] = []

    fc_text = FC_DELTA_PATH.read_text(encoding="utf-8")
    if EXPECTED_FC_REGEX not in fc_text or EXPECTED_SECONTEXT not in fc_text:
        raise ValueError(f"file_contexts delta missing expected o2s_42_02_0a rule: {FC_DELTA_PATH}")

    for entry in manifest["files"]:
        repo_file = bsp_root / entry["repo_relpath"]
        if not repo_file.is_file() or repo_file.is_symlink():
            raise FileNotFoundError(f"Missing or symlinked repo asset: {repo_file}")
        sz = repo_file.stat().st_size
        digest = sha256_file(repo_file)
        if sz != entry["bytes"]:
            raise ValueError(f"Size mismatch for {entry['name']}: {sz} != {entry['bytes']}")
        if digest != entry["sha256"]:
            raise ValueError(f"SHA-256 mismatch for {entry['name']}: {digest} != {entry['sha256']}")
        if entry.get("mode") != "0644" or entry.get("uid") != 0 or entry.get("gid") != 0:
            raise ValueError(f"Invalid DAC metadata for {entry['name']}")
        if entry.get("secontext") != EXPECTED_SECONTEXT:
            raise ValueError(f"Invalid SELinux context for {entry['name']}: {entry.get('secontext')!r}")

        if os4_source_dir is not None:
            orig = os4_source_dir / entry["name"]
            if not orig.is_file():
                raise FileNotFoundError(f"OS4 source asset missing: {orig}")
            orig_digest = sha256_file(orig)
            if orig_digest != digest:
                raise ValueError(f"OS4 source SHA-256 drift for {entry['name']}: {orig_digest} != {digest}")

        checked.append({
            "name": entry["name"],
            "bytes": sz,
            "sha256": digest,
            "target_path": entry["target_path"],
            "secontext": entry["secontext"],
        })

    return {
        "ok": True,
        "file_count": len(checked),
        "total_bytes": sum(c["bytes"] for c in checked),
        "os4_source_verified": os4_source_dir is not None,
        "secontext": EXPECTED_SECONTEXT,
        "files": checked,
    }


def install_into_vendor_root(
    vendor_root: Path,
    manifest_path: Path = MANIFEST_PATH,
) -> dict[str, Any]:
    manifest = load_manifest(manifest_path)
    bsp_root = manifest_path.resolve().parents[2]
    dst_dir = vendor_root / manifest["vendor_subdir"]
    dst_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(dst_dir, 0o755)

    installed: list[dict[str, Any]] = []
    for entry in manifest["files"]:
        src = bsp_root / entry["repo_relpath"]
        dst = vendor_root / entry["vendor_relpath"]
        if dst.is_symlink():
            raise RuntimeError(f"Refusing to overwrite symlink: {dst}")
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o644)
        digest = sha256_file(dst)
        if digest != entry["sha256"]:
            raise RuntimeError(f"Installed SHA-256 mismatch for {dst}: {digest} != {entry['sha256']}")
        installed.append({
            "name": entry["name"],
            "dst": str(dst),
            "bytes": dst.stat().st_size,
            "sha256": digest,
            "mode": "0644",
            "secontext": EXPECTED_SECONTEXT,
        })

    return {
        "ok": True,
        "vendor_root": str(vendor_root),
        "target_dir": str(dst_dir),
        "file_count": len(installed),
        "total_bytes": sum(x["bytes"] for x in installed),
        "secontext": EXPECTED_SECONTEXT,
        "file_contexts_rule": f"{EXPECTED_FC_REGEX} {EXPECTED_SECONTEXT}",
    }


def merge_file_contexts_delta(fc_path: Path, delta_path: Path = FC_DELTA_PATH) -> bool:
    """Idempotently append the o2s_42_02_0a vendor_etc_file rule to a target file_contexts."""
    delta_lines = [
        ln.rstrip() for ln in delta_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    if not delta_lines:
        raise ValueError(f"Empty file_contexts delta: {delta_path}")
    existing = fc_path.read_text(encoding="utf-8") if fc_path.exists() else ""
    if EXPECTED_FC_REGEX in existing and EXPECTED_SECONTEXT in existing:
        return False
    suffix = "" if (not existing or existing.endswith("\n")) else "\n"
    fc_path.write_text(existing + suffix + "\n".join(delta_lines) + "\n", encoding="utf-8")
    return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify and install o2s_42_02_0a OS4 display LUT assets")
    ap.add_argument("--vendor-root", type=Path, default=None, help="Target staged vendor_b root directory")
    ap.add_argument("--merge-file-contexts", type=Path, default=None, help="Idempotently merge o2s file_contexts rule into target file_contexts")
    ap.add_argument("--verify-os4-source", type=Path, default=None, help="Verify byte-exact SHA-256 against OS4 inventory dir")
    ap.add_argument("--check-only", action="store_true", help="Verify manifest and repo assets without installing")
    args = ap.parse_args(argv)

    rep = verify_repo_assets(MANIFEST_PATH, args.verify_os4_source)
    if args.vendor_root is not None and not args.check_only:
        rep = install_into_vendor_root(args.vendor_root.resolve(), MANIFEST_PATH)
    if args.merge_file_contexts is not None and not args.check_only:
        rep["file_contexts_appended"] = merge_file_contexts_delta(args.merge_file_contexts.resolve())
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
