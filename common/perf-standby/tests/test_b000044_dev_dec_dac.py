#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Anti-regression test verifying L2 /dev/dec DAC == 0666 0 1000 across all BSP
ueventd sources, overlay merger logic, validator gate, and optional cold vendor_b.img."""
from __future__ import annotations

import argparse
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

BSP_ROOT = Path(__file__).resolve().parents[3]
UEV_O1_PATH = BSP_ROOT / "bsp/perf-standby/configs/00c/ueventd.O1_asic.cfg"
BUILD_00C_PATH = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
VALIDATE_00C_PATH = BSP_ROOT / "bsp/perf-standby/scripts/validate_00c_cfgs_and_sepolicy.py"
VENDOR_UEV_PATH = BSP_ROOT / "bsp/r3p5-track-c-typec-otg/configs/vendor_ueventd.config"
SYSTEM_UEV_PATH = BSP_ROOT / "bsp/r3p5-track-c-typec-otg/configs/system_ueventd.config"

TARGETS = [
    UEV_O1_PATH,
    BUILD_00C_PATH,
    VENDOR_UEV_PATH,
]

DEC_OK_RE = re.compile(r"(?m)^/dev/dec\s+0666\s+0\s+1000\s*$")
DEC_ANY_RE = re.compile(r"(?m)^\s*/dev/dec\b[^\n]*$")
DEC_660_RE = re.compile(r"(?m)^\s*/dev/dec\s+0660\b")


def assert_single_dec_0666(txt: str, label: str) -> None:
    hits_666 = DEC_OK_RE.findall(txt)
    hits_any = DEC_ANY_RE.findall(txt)
    hits_660 = DEC_660_RE.findall(txt)
    assert len(hits_660) == 0, f"{label}: stale '/dev/dec 0660' still present: {hits_660}"
    assert len(hits_666) == 1, f"{label}: expected exactly 1 '/dev/dec 0666 0 1000', got {hits_666}"
    assert len(hits_any) == 1, f"{label}: duplicate or non-0666 '/dev/dec' entries: {hits_any}"


def load_build_00c_module():
    spec = importlib.util.spec_from_file_location("build_00c_configs_and_overlay", BUILD_00C_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_source_files() -> int:
    for p in TARGETS:
        assert p.is_file(), f"Missing target file: {p}"
        txt = p.read_text(encoding="utf-8")
        assert_single_dec_0666(txt, str(p.relative_to(BSP_ROOT)))
        print(f"[PASS] {p.relative_to(BSP_ROOT)}: /dev/dec 0666 0 1000 (unique, zero 0660)")

    # Verify system_ueventd.config does not introduce a shadowing /dev/dec rule
    assert SYSTEM_UEV_PATH.is_file(), f"Missing {SYSTEM_UEV_PATH}"
    sys_txt = SYSTEM_UEV_PATH.read_text(encoding="utf-8")
    sys_dec = DEC_ANY_RE.findall(sys_txt)
    assert len(sys_dec) == 0, f"{SYSTEM_UEV_PATH}: unexpected /dev/dec rule in system ueventd: {sys_dec}"
    print(f"[PASS] {SYSTEM_UEV_PATH.relative_to(BSP_ROOT)}: zero shadowing /dev/dec entries")

    # Verify validate_00c_cfgs_and_sepolicy.py locks both ueventd.O1_asic.cfg and ueventd.config
    val_txt = VALIDATE_00C_PATH.read_text(encoding="utf-8")
    assert "vendor_b/etc/ueventd.O1_asic.cfg" in val_txt
    assert "vendor_b/etc/ueventd.config" in val_txt
    assert "/dev/dec" in val_txt and "0666" in val_txt
    print(f"[PASS] {VALIDATE_00C_PATH.relative_to(BSP_ROOT)}: locks both vendor ueventd files to /dev/dec 0666 0 1000")
    return len(TARGETS) + 2


def test_overlay_merger_logic() -> int:
    mod = load_build_00c_module()
    o1_txt = UEV_O1_PATH.read_text(encoding="utf-8")

    # 1. Donor containing stale /dev/dec 0660 0 1000 (matching b000044 R5 vendor_b:/etc/ueventd.config:56)
    stale_donor = (
        "[device]\n"
        "/dev/code_sign 0660 0 1000\n"
        "/dev/dec 0660 0 1000\n"
        "/dev/exagear 0660 0 1000\n"
    )
    merged_stale = mod.merge_vendor_ueventd_config(stale_donor, o1_txt)
    assert_single_dec_0666(merged_stale, "merged(stale_donor)")
    assert "/dev/exagear 0660 0 1000" in merged_stale

    # 2. Clean donor without /dev/dec
    clean_donor = "[device]\n/dev/null 0666 0 0\n"
    merged_clean = mod.merge_vendor_ueventd_config(clean_donor, o1_txt)
    assert_single_dec_0666(merged_clean, "merged(clean_donor)")

    # 3. Real repo vendor_ueventd.config passed as donor (idempotent convergence)
    real_vnd = VENDOR_UEV_PATH.read_text(encoding="utf-8")
    merged_real = mod.merge_vendor_ueventd_config(real_vnd, o1_txt)
    assert_single_dec_0666(merged_real, "merged(repo_vendor_ueventd)")

    # 4. Negative: missing [device] header must raise ValueError
    try:
        mod.merge_vendor_ueventd_config("/dev/dec 0660 0 1000\n", o1_txt)
        raise AssertionError("Expected ValueError for missing [device] header")
    except ValueError:
        pass

    # 5. Negative: mutated ueventd.O1_asic.cfg with 0660 must raise ValueError
    bad_o1 = o1_txt.replace("/dev/dec 0666 0 1000", "/dev/dec 0660 0 1000")
    try:
        mod.merge_vendor_ueventd_config(clean_donor, bad_o1)
        raise AssertionError("Expected ValueError for mutated 0660 ueventd_o1")
    except ValueError:
        pass

    # 6. Verify assemble_super_overlay routes vendor_b/etc/ueventd.config through the helper
    build_src = BUILD_00C_PATH.read_text(encoding="utf-8")
    assert "merge_vendor_ueventd_config(orig_uev, ueventd_o1)" in build_src
    print("[PASS] build_00c merge_vendor_ueventd_config: stale-0660 strip + idempotent + 2 negatives")
    return 6


def verify_vendor_img(vendor_img: Path) -> int:
    assert vendor_img.is_file(), f"Missing vendor image: {vendor_img}"
    ls_proc = subprocess.run(
        ["dump.erofs", "--ls", "--path=/etc", str(vendor_img)],
        capture_output=True, text=True, check=True,
    )
    uev_files = sorted(
        parts[-1]
        for line in ls_proc.stdout.splitlines()
        for parts in [line.split()]
        if parts and parts[-1].startswith("ueventd")
    )
    assert "ueventd.O1_asic.cfg" in uev_files and "ueventd.config" in uev_files, (
        f"{vendor_img}: missing expected ueventd files, got {uev_files}"
    )
    for fn in uev_files:
        cat_proc = subprocess.run(
            ["dump.erofs", "--cat", f"--path=/etc/{fn}", str(vendor_img)],
            capture_output=True, check=True,
        )
        txt = cat_proc.stdout.decode("utf-8")
        assert_single_dec_0666(txt, f"{vendor_img.name}:/etc/{fn}")
        print(f"[PASS] {vendor_img.name}:/etc/{fn}: /dev/dec 0666 0 1000")
    return len(uev_files)


def verify_vendor_ueventd_dir(uev_dir: Path) -> int:
    assert uev_dir.is_dir(), f"Missing ueventd dir: {uev_dir}"
    uev_files = sorted(p for p in uev_dir.iterdir() if p.is_file() and p.name.startswith("ueventd"))
    names = {p.name for p in uev_files}
    assert "ueventd.O1_asic.cfg" in names and "ueventd.config" in names, (
        f"{uev_dir}: missing expected ueventd files, got {sorted(names)}"
    )
    for p in uev_files:
        assert_single_dec_0666(p.read_text(encoding="utf-8"), str(p))
        print(f"[PASS] {p}: /dev/dec 0666 0 1000")
    return len(uev_files)


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify L2 /dev/dec DAC == 0666 0 1000")
    ap.add_argument("--vendor-img", type=Path, default=None, help="Optional cold vendor_b.img to inspect all /etc/ueventd*")
    ap.add_argument("--vendor-ueventd-dir", type=Path, default=None, help="Optional staged vendor_b/etc directory")
    args = ap.parse_args()

    total = 0
    total += test_source_files()
    total += test_overlay_merger_logic()
    if args.vendor_ueventd_dir is not None:
        total += verify_vendor_ueventd_dir(args.vendor_ueventd_dir)
    if args.vendor_img is not None:
        total += verify_vendor_img(args.vendor_img)
    print(f"ALL_B000044_DEV_DEC_DAC_TESTS_PASS count={total}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
