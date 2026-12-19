#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
CAM-S1 Standalone Recursive `readelf -d` DT_NEEDED Closure & Super Headroom Gate
(with built-in negative-test self-verification: drop-1-lib rejection and super
over-budget rejection).
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import extract_and_pack_camera_mivi_erofs as packer  # noqa: E402


def parse_sidecar_ld_config_from_source(sidecar_init_c: Path) -> dict[str, list[str]]:
    txt = sidecar_init_c.read_text(encoding="utf-8")
    m = re.search(r"static const char k_ld_config_txt\[\] =(.*?);", txt, re.S)
    if not m:
        raise RuntimeError(f"k_ld_config_txt not found in {sidecar_init_c}")
    ld_txt = "".join(re.findall(r'"([^"]*)"', m.group(1))).replace("\\n", "\n")

    def _kv(sec: str, key: str) -> list[str]:
        sm = re.search(rf"\[{sec}\](.*?)(?:\n\[|\Z)", ld_txt, re.S)
        if not sm:
            return []
        km = re.search(rf"^{re.escape(key)}\s*=\s*(.+)$", sm.group(1), re.M)
        return km.group(1).split(":") if km else []

    return {
        "vendor_search": _kv("vendor", "namespace.default.search.paths"),
        "vendor_link_sys": _kv("vendor", "namespace.default.link.system.shared_libs"),
        "sys_search": _kv("vendor", "namespace.system.search.paths"),
    }


def verify_bionic_ld_config_visibility(
    cam_root: Path,
    sidecar_root: Path | None,
    ld_cfg: dict[str, list[str]],
) -> dict:
    """Verify every /vendor and /odm ELF DT_NEEDED is reachable under isolated Bionic ld.config.txt."""
    dir_files: dict[str, set[str]] = {}
    roots = [cam_root] + ([sidecar_root] if (sidecar_root is not None and sidecar_root.is_dir()) else [])
    for root in roots:
        for p in root.rglob("*"):
            if not (p.is_file() or p.is_symlink()):
                continue
            rel = p.relative_to(root).as_posix()
            if root == sidecar_root and any(rel.startswith(sub + "/") for sub in packer.SIDECAR_CAMERA_SUBDIRS):
                continue
            abs_parent = "/" + str(Path(rel).parent).lstrip(".")
            if abs_parent == "/.":
                abs_parent = "/"
            dir_files.setdefault(abs_parent, set()).add(p.name)

    vendor_visible: set[str] = set()
    for d in ld_cfg["vendor_search"]:
        vendor_visible |= dir_files.get(d, set())
    sys_visible: set[str] = set()
    for d in ld_cfg["sys_search"]:
        sys_visible |= dir_files.get(d, set())
    vendor_link_sys = set(ld_cfg["vendor_link_sys"])

    blocked: dict[str, list[str]] = {}
    checked_elfs = 0
    for p in sorted(cam_root.rglob("*")):
        if not packer.is_elf_file(p):
            continue
        rel = "/" + p.relative_to(cam_root).as_posix()
        if not rel.startswith(("/vendor/", "/odm/")):
            continue
        checked_elfs += 1
        for dep in packer.readelf_dt_needed(p):
            if dep in vendor_visible:
                continue
            if dep in sys_visible and dep in vendor_link_sys:
                continue
            blocked.setdefault(dep, []).append(rel)

    return {
        "checked_vendor_odm_elfs": checked_elfs,
        "bionic_ns_blocked_count": len(blocked),
        "bionic_ns_blocked": {k: sorted(v) for k, v in sorted(blocked.items())},
        "pass": len(blocked) == 0,
    }


def verify_directory_closure(
    cam_root: Path,
    sidecar_root: Path | None,
    require_canonical_27: bool = True,
    require_core_79: bool = True,
    require_suite_15: bool = True,
    sidecar_init_c: Path | None = None,
) -> dict:
    sidecar_libs: set[str] = set()
    if sidecar_root is not None and sidecar_root.is_dir():
        for p in sidecar_root.rglob("*.so*"):
            rel = p.relative_to(sidecar_root).as_posix()
            if any(rel.startswith(sub + "/") for sub in packer.SIDECAR_CAMERA_SUBDIRS):
                continue
            if p.is_file() or p.is_symlink():
                sidecar_libs.add(p.name)

    audit = packer.scan_dir_elf_dt_needed_closure(cam_root, sidecar_libs)
    errors: list[str] = []

    if audit["missing_dt_needed_count"] != 0:
        errors.append(f"missing_dt_needed={audit['missing_dt_needed_count']}: {list(audit['missing_dt_needed'].keys())[:10]}")

    present_in_cam = {
        p.name
        for p in cam_root.rglob("*.so*")
        if p.is_file() or p.is_symlink()
    }
    if require_canonical_27:
        miss27 = [n for n in packer.CANONICAL_27_DT_NEEDED if n not in present_in_cam and n not in sidecar_libs]
        if miss27:
            errors.append(f"missing canonical 27 libs: {miss27}")

    if require_suite_15:
        suite_dir = cam_root / "odm/lib64/camera/suite"
        suite_cnt = len([p for p in suite_dir.glob("*.so")]) if suite_dir.is_dir() else 0
        if suite_cnt < 15:
            errors.append(f"suite count {suite_cnt} < 15")

    if require_core_79:
        plug_dir = cam_root / "odm/lib64/camera"
        sub_cnts = {}
        for sub in ("node", "plugins", "plugins/common", "zsl"):
            sd = plug_dir / sub
            sub_cnts[sub] = (
                len([p for p in sd.iterdir() if p.is_file() and not p.is_symlink() and p.name.endswith(".so")])
                if sd.is_dir()
                else 0
            )
        # node has 13 from supplement + 5 consolidated from sidecar = 18
        if sub_cnts["node"] < 13 or sub_cnts["plugins"] < 26 or sub_cnts["plugins/common"] < 27 or sub_cnts["zsl"] < 13:
            errors.append(f"MIVI core subdirs incomplete: {sub_cnts}")
        audit["mivi_subdir_counts"] = sub_cnts

    if sidecar_init_c is not None and sidecar_init_c.is_file():
        ld_cfg = parse_sidecar_ld_config_from_source(sidecar_init_c)
        ns_audit = verify_bionic_ld_config_visibility(cam_root, sidecar_root, ld_cfg)
        audit["bionic_ld_config_audit"] = ns_audit
        if not ns_audit["pass"]:
            errors.append(
                f"bionic_ns_blocked={ns_audit['bionic_ns_blocked_count']}: "
                f"{list(ns_audit['bionic_ns_blocked'].keys())[:10]}"
            )

    audit["gate_pass"] = len(errors) == 0
    audit["errors"] = errors
    return audit


def run_drop_one_lib_negative_test(
    cam_root: Path,
    sidecar_root: Path | None,
    scratch_dir: Path,
    target_lib_rel: str = "odm/lib64/libmiSAT.so",
) -> dict:
    """
    Negative test: clone only a small closed subset (or target plugin + target_lib_rel),
    remove `target_lib_rel`, and assert the gate catches missing_dt_needed >= 1 and
    reports the exact missing library name.
    """
    packer.guard_nvme_path(scratch_dir, "scratch_dir")
    neg_dir = scratch_dir / "neg_drop_one_lib"
    packer.safe_clean_dir(neg_dir)
    neg_dir.mkdir(parents=True, exist_ok=True)

    # Pick a plugin that depends on target_lib_rel (default: librcam.node.sat.so -> libmiSAT.so)
    target_lib = cam_root / target_lib_rel
    if not target_lib.is_file():
        raise RuntimeError(f"Negative test target lib not found: {target_lib}")
    target_name = target_lib.name

    # Build lightweight symlink mirror of cam_root WITHOUT target_lib_rel (zero big data copy!)
    for root, dirs, files in os.walk(cam_root, followlinks=False):
        rp = Path(root)
        rel = rp.relative_to(cam_root)
        out_d = neg_dir / rel
        out_d.mkdir(parents=True, exist_ok=True)
        for fn in files:
            sp = rp / fn
            frel = sp.relative_to(cam_root).as_posix()
            if frel == target_lib_rel:
                continue
            tp = out_d / fn
            if sp.is_symlink():
                os.symlink(os.readlink(sp), tp)
            else:
                # Hardlink when same filesystem, else copy for tiny files
                try:
                    os.link(sp, tp)
                except OSError:
                    shutil.copyfile(sp, tp)

    res = verify_directory_closure(
        neg_dir,
        sidecar_root,
        require_canonical_27=True,
        require_core_79=False,
        require_suite_15=False,
    )
    packer.safe_clean_dir(neg_dir)

    caught = (not res["gate_pass"]) and (target_name in res["missing_dt_needed"])
    return {
        "dropped_relpath": target_lib_rel,
        "dropped_soname": target_name,
        "gate_pass": res["gate_pass"],
        "missing_detected": sorted(res["missing_dt_needed"].keys()),
        "requirers": res["missing_dt_needed"].get(target_name, []),
        "negative_intercept_pass": caught,
    }


def run_super_overbudget_negative_test(baseline_cam_bytes: int) -> dict:
    # Inject a fake 1.60 GiB camera EROFS that breaches 2.0 GiB headroom redline
    fake_oversize = baseline_cam_bytes + int(1.60 * (1024 ** 3))
    budget = packer.compute_super_headroom(
        baseline_cam_erofs_bytes=baseline_cam_bytes,
        new_cam_erofs_bytes=fake_oversize,
    )
    caught = budget["super_headroom_gate"] == "FAIL"
    return {
        "injected_bytes": fake_oversize,
        "projected_headroom_gib": budget["net_headroom_after_64m_gib"],
        "super_headroom_gate": budget["super_headroom_gate"],
        "negative_intercept_pass": caught,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify CAM-S1 recursive DT_NEEDED closure + negative tests")
    ap.add_argument("--cam-root", type=Path, required=True)
    ap.add_argument("--sidecar-root", type=Path, default=None)
    ap.add_argument("--cam-erofs", type=Path, default=None)
    ap.add_argument("--baseline-cam-bytes", type=int, default=197_828_608)
    ap.add_argument("--scratch", type=Path, default=Path.home() / ".cache/paeonia-tmp/r8_r10_cam_s1/gate_scratch")
    ap.add_argument(
        "--sidecar-init-c",
        type=Path,
        default=SCRIPT_DIR.parents[2] / "bsp/sidecar-init/dijun_sidecar_init.c",
    )
    ap.add_argument("--out-json", type=Path, default=None)
    ap.add_argument("--run-negative", action="store_true")
    args = ap.parse_args()

    pos = verify_directory_closure(
        args.cam_root,
        args.sidecar_root,
        sidecar_init_c=args.sidecar_init_c if args.sidecar_init_c.is_file() else None,
    )
    report: dict = {"positive_closure": pos}

    if args.cam_erofs is not None:
        budget = packer.compute_super_headroom(
            baseline_cam_erofs_bytes=args.baseline_cam_bytes,
            new_cam_erofs_bytes=args.cam_erofs.stat().st_size,
        )
        report["super_budget"] = budget
        if budget["super_headroom_gate"] != "PASS":
            pos["gate_pass"] = False
            pos["errors"].append(f"super headroom FAIL: {budget['net_headroom_after_64m_gib']} GiB < 2.0 GiB")

    neg_ok = True
    if args.run_negative:
        neg_lib = run_drop_one_lib_negative_test(args.cam_root, args.sidecar_root, args.scratch)
        neg_sup = run_super_overbudget_negative_test(args.baseline_cam_bytes)
        report["negative_drop_one_lib"] = neg_lib
        report["negative_super_overbudget"] = neg_sup
        neg_ok = bool(neg_lib["negative_intercept_pass"] and neg_sup["negative_intercept_pass"])

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    ok = bool(pos["gate_pass"] and neg_ok)
    print(
        f"CAM_S1_CLOSURE_GATE={'PASS' if ok else 'FAIL'} "
        f"elfs={pos['elf_count']} missing={pos['missing_dt_needed_count']} "
        f"neg_tests={'PASS' if neg_ok else 'FAIL'}"
    )
    if not ok:
        print(json.dumps(report, indent=2), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
