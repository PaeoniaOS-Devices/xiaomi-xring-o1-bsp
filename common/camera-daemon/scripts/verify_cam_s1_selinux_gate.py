#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
CAM-S1 (R10-P1-6) Real Strict NO-N `secilc35` Dual-Policy + AVTAB Gate.

Verifies `bsp/camera-daemon/selinux/selinux_delta_r8r10_camera_provider.cil` in TWO stacks:
  Stack A (Isolated): R8-r9 11 baseline CILs + CAM-S1 CIL
    -> retail policy.31 & developer_policy (dev_strict + dev_clean):
       delta_na == 0, delta_nx == 0, delta_verbose_allow_hits == 0, headers_sha256 identical,
       R1 == R2, split == merged.
  Stack B (Joint with Stage 1B/1D/1E R2 3 CILs): R8-r9 11 baseline CILs + R2 3 CILs + CAM-S1 CIL
    -> retail & developer_policy:
       delta_na == 0, delta_nx == 0, headers_sha256 identical, CAM-S1 own allow_hits == 0,
       R1 == R2, split == merged.
  AVTAB Matrix (both retail & dev):
    -> All CAM-S1 positive tuples ALLOW, all negative security tuples DENY,
       plus full canonical MUST_DENY_87 87/87 DENY.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True

HOME = Path.home().resolve()
MAIN_WS = Path("${PAEONIA_WORKSPACE:-${UNIOHOS_WORKSPACE:-.}}")
HM = MAIN_WS / "local-build"

DEFAULT_SECILC = HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"
DEFAULT_AVTAB = HM / "fix-r3-selinux-day0-enforcing-nosuid-avc-20261207/out/avtab_query"
DEFAULT_CIL_BASE = HOME / ".cache/paeonia-tmp/r8_r10_1bde/face2d/selinux_gate/cils_pre"
DEFAULT_R2_SELINUX_DIR = HM / "r8-r10-1bde-swarm-r2-20261218/selinux"
DEFAULT_Q0B_DIR = HM / "fx-beta-m4-q0b-uasp-gate-l-and-phase2-avc-delta-20261210/scripts"

EXP_BASE_RET_SHA = "258b382e3285b37b201a80e46478542068cefb9a990e35b82d3d99c6917c3a0b"
EXP_BASE_DEV_SHA = "920fbb2622cc7b332fc68922472efff579a91747470bf0204a201efad9493221"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def static_cil_hygiene_check(cil_path: Path) -> None:
    text = cil_path.read_text(encoding="utf-8")
    active_lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith(";")]
    for ln in active_lines:
        if re.search(r"\(\s*dontaudit\b", ln):
            raise AssertionError(f"FORBIDDEN dontaudit in {cil_path}: {ln}")
        if re.search(r"\(\s*typepermissive\b", ln):
            raise AssertionError(f"FORBIDDEN typepermissive in {cil_path}: {ln}")
        if "*" in ln or "~" in ln:
            raise AssertionError(f"FORBIDDEN wildcard in {cil_path}: {ln}")
        if "dac_override" in ln:
            raise AssertionError(f"FORBIDDEN dac_override grant in {cil_path}: {ln}")


def compile_pol(secilc: Path, cils: list[Path], outp: Path, env: dict[str, str]) -> tuple[str, int]:
    r = subprocess.run(
        [str(secilc), "-m", "-M", "true", "-G", "-O", "-N", "-c", "31", "-U", "deny", "-f", "/dev/null", "-o", str(outp)]
        + [str(c) for c in cils],
        env=env, text=True, capture_output=True, check=False,
    )
    if r.returncode != 0:
        raise RuntimeError(f"secilc35 -N failed rc={r.returncode}: {r.stderr[:800]}")
    return sha256_file(outp), outp.stat().st_size


def run_strict_no_n(secilc: Path, q0b, cils: list[Path], outp: Path, env: dict[str, str],
                    max_na: int, max_nx: int) -> dict:
    r = subprocess.run(
        [str(secilc), "-m", "-M", "true", "-G", "-O", "-v", "-c", "31", "-U", "deny", "-f", "/dev/null", "-o", str(outp)]
        + [str(c) for c in cils],
        env=env, text=True, capture_output=True, check=False,
    )
    txt = (r.stdout or "") + "\n" + (r.stderr or "")
    parsed = q0b.parse_secilc_verbose_neverallow_output(txt)
    na = parsed["na"]
    nx = parsed["nx"]
    if na > max_na or nx > max_nx:
        raise AssertionError(f"neverallow budget exceeded: na={na} (max {max_na}), nx={nx} (max {max_nx})")
    allow_pairs = []
    for hdr, _rule, allows in parsed["blocks"]:
        for aln in allows:
            allow_pairs.append((hdr, aln))
    return {
        "na": na,
        "nx": nx,
        "verbose_allow_hits": parsed["verbose_allow_hits"],
        "headers_sha256": parsed["headers_sha256"],
        "allow_pairs": allow_pairs,
        "hdr_set": {hdr for hdr, _, _ in parsed["blocks"]},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="CAM-S1 strict NO-N secilc35 dual-policy & AVTAB gate")
    ap.add_argument(
        "--cam-cil",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "selinux/selinux_delta_r8r10_camera_provider.cil",
    )
    ap.add_argument("--secilc", type=Path, default=DEFAULT_SECILC)
    ap.add_argument("--avtab", type=Path, default=DEFAULT_AVTAB)
    ap.add_argument("--cil-base", type=Path, default=DEFAULT_CIL_BASE)
    ap.add_argument("--r2-selinux-dir", type=Path, default=DEFAULT_R2_SELINUX_DIR)
    ap.add_argument("--work-dir", type=Path, default=HOME / ".cache/paeonia-tmp/r8_r10_cam_s1/selinux_gate")
    ap.add_argument("--out-json", type=Path, default=None)
    ap.add_argument("--log-file", type=Path, default=None)
    args = ap.parse_args()

    log_lines: list[str] = []
    def emit(msg: str) -> None:
        log_lines.append(msg)
        print(msg, flush=True)

    static_cil_hygiene_check(args.cam_cil)
    emit(f"[PASS] Static CIL hygiene (0 dontaudit, 0 typepermissive, 0 wildcard, 0 dac_override): {args.cam_cil.name}")

    sys.path.insert(0, str(DEFAULT_Q0B_DIR))
    import verify_m4_q0b_selinux_stack as q0b  # type: ignore

    pre478, d130_s2, _, _, _ = q0b._load_shared_modules(MAIN_WS)

    work = args.work_dir
    work.mkdir(parents=True, exist_ok=True)
    tmpd = work / "tmp"
    tmpd.mkdir(exist_ok=True)

    env_r1 = dict(os.environ, LC_ALL="C", LANG="C", TZ="UTC", TMPDIR=str(tmpd), SOURCE_DATE_EPOCH="1765929600")
    env_r2 = dict(os.environ, LC_ALL="C", LANG="C", TZ="Etc/GMT-8", TMPDIR=str(tmpd), SOURCE_DATE_EPOCH="1765929600")

    ret_base = [args.cil_base / n for n in d130_s2.RETAIL_CIL_NAMES]
    dev_strict_base = [args.cil_base / n for n in d130_s2.DEV_CIL_NAMES_STRICT]
    dev_clean_base = [args.cil_base / n for n in d130_s2.DEV_CIL_NAMES]

    r2_cils = [
        args.r2_selinux_dir / "selinux_delta_r8r10_face2d_track_a.cil",
        args.r2_selinux_dir / "selinux_delta_r8r10_display_stage1d.cil",
        args.r2_selinux_dir / "selinux_delta_r8r10_ddgr_cache.cil",
    ]
    r2_present = all(p.is_file() for p in r2_cils)

    # Create merged vendor_common.cil copies to verify split == merged
    merged_solo = work / "merged_solo_vendor_common.cil"
    vc_orig = (args.cil_base / "vendor_common.cil").read_text(encoding="utf-8")
    cam_txt = args.cam_cil.read_text(encoding="utf-8")
    merged_solo.write_text(vc_orig + "\n" + cam_txt + "\n", encoding="utf-8")
    ret_merged_solo = [merged_solo if c.name == "vendor_common.cil" else c for c in ret_base]
    dev_merged_solo = [merged_solo if c.name == "vendor_common.cil" else c for c in dev_clean_base]

    joint_deltas = (r2_cils + [args.cam_cil]) if r2_present else [args.cam_cil]
    merged_joint = work / "merged_joint_vendor_common.cil"
    merged_joint.write_text(
        vc_orig + "\n" + "\n".join(p.read_text(encoding="utf-8") for p in joint_deltas) + "\n",
        encoding="utf-8",
    )
    ret_merged_joint = [merged_joint if c.name == "vendor_common.cil" else c for c in ret_base]
    dev_merged_joint = [merged_joint if c.name == "vendor_common.cil" else c for c in dev_clean_base]

    # 1. Parallel deterministic policy compiles (R1==R2 & split==merged)
    pol_jobs = {
        "base_ret": (ret_base, work / "base_ret.31", env_r1),
        "base_dev": (dev_clean_base, work / "base_dev.31", env_r1),
        "solo_ret_r1": (ret_base + [args.cam_cil], work / "solo_ret_r1.31", env_r1),
        "solo_ret_r2": (ret_base + [args.cam_cil], work / "solo_ret_r2.31", env_r2),
        "solo_ret_merged": (ret_merged_solo, work / "solo_ret_merged.31", env_r1),
        "solo_dev_r1": (dev_clean_base + [args.cam_cil], work / "solo_dev_r1.31", env_r1),
        "solo_dev_r2": (dev_clean_base + [args.cam_cil], work / "solo_dev_r2.31", env_r2),
        "solo_dev_merged": (dev_merged_solo, work / "solo_dev_merged.31", env_r1),
        "joint_ret_r1": (ret_base + joint_deltas, work / "joint_ret_r1.31", env_r1),
        "joint_ret_r2": (ret_base + joint_deltas, work / "joint_ret_r2.31", env_r2),
        "joint_ret_merged": (ret_merged_joint, work / "joint_ret_merged.31", env_r1),
        "joint_dev_r1": (dev_clean_base + joint_deltas, work / "joint_dev_r1.31", env_r1),
        "joint_dev_r2": (dev_clean_base + joint_deltas, work / "joint_dev_r2.31", env_r2),
        "joint_dev_merged": (dev_merged_joint, work / "joint_dev_merged.31", env_r1),
    }
    with ThreadPoolExecutor(max_workers=min(len(pol_jobs), os.cpu_count() or 12)) as ex:
        futs = {k: ex.submit(compile_pol, args.secilc, *v) for k, v in pol_jobs.items()}
        pol_res = {k: f.result() for k, f in futs.items()}

    assert pol_res["base_ret"][0] == EXP_BASE_RET_SHA, f"base_ret sha mismatch: {pol_res['base_ret'][0]}"
    assert pol_res["base_dev"][0] == EXP_BASE_DEV_SHA, f"base_dev sha mismatch: {pol_res['base_dev'][0]}"
    assert pol_res["solo_ret_r1"][0] == pol_res["solo_ret_r2"][0] == pol_res["solo_ret_merged"][0], "solo retail R1/R2/merged mismatch"
    assert pol_res["solo_dev_r1"][0] == pol_res["solo_dev_r2"][0] == pol_res["solo_dev_merged"][0], "solo dev R1/R2/merged mismatch"
    assert pol_res["joint_ret_r1"][0] == pol_res["joint_ret_r2"][0] == pol_res["joint_ret_merged"][0], "joint retail R1/R2/merged mismatch"
    assert pol_res["joint_dev_r1"][0] == pol_res["joint_dev_r2"][0] == pol_res["joint_dev_merged"][0], "joint dev R1/R2/merged mismatch"
    emit("[PASS] Compile R1==R2 & split==merged:")
    emit(f"  baseline retail : {pol_res['base_ret'][0]} ({pol_res['base_ret'][1]} B)")
    emit(f"  baseline dev    : {pol_res['base_dev'][0]} ({pol_res['base_dev'][1]} B)")
    emit(f"  solo cam retail : {pol_res['solo_ret_r1'][0]} ({pol_res['solo_ret_r1'][1]} B)")
    emit(f"  solo cam dev    : {pol_res['solo_dev_r1'][0]} ({pol_res['solo_dev_r1'][1]} B)")
    emit(f"  joint 4-CIL ret : {pol_res['joint_ret_r1'][0]} ({pol_res['joint_ret_r1'][1]} B)")
    emit(f"  joint 4-CIL dev : {pol_res['joint_dev_r1'][0]} ({pol_res['joint_dev_r1'][1]} B)")

    # 2. Strict NO-N neverallow checks (solo + joint against pre-R2 & post-R2 baselines)
    na_jobs = {
        "pre_ret": (ret_base, work / "na_pre_ret.31", q0b.EXP_RETAIL_NA, q0b.EXP_RETAIL_NX),
        "solo_ret": (ret_base + [args.cam_cil], work / "na_solo_ret.31", q0b.EXP_RETAIL_NA, q0b.EXP_RETAIL_NX),
        "pre_dev_s": (dev_strict_base, work / "na_pre_dev_s.31", q0b.EXP_DEV_NA, q0b.EXP_DEV_NX),
        "solo_dev_s": (dev_strict_base + [args.cam_cil], work / "na_solo_dev_s.31", q0b.EXP_DEV_NA, q0b.EXP_DEV_NX),
        "pre_dev_c": (dev_clean_base, work / "na_pre_dev_c.31", q0b.EXP_DEV_NA, q0b.EXP_DEV_NX),
        "solo_dev_c": (dev_clean_base + [args.cam_cil], work / "na_solo_dev_c.31", q0b.EXP_DEV_NA, q0b.EXP_DEV_NX),
    }
    if r2_present:
        na_jobs["r2_ret"] = (ret_base + r2_cils, work / "na_r2_ret.31", q0b.EXP_RETAIL_NA, q0b.EXP_RETAIL_NX)
        na_jobs["joint_ret"] = (ret_base + joint_deltas, work / "na_joint_ret.31", q0b.EXP_RETAIL_NA, q0b.EXP_RETAIL_NX)
        na_jobs["r2_dev_s"] = (dev_strict_base + r2_cils, work / "na_r2_dev_s.31", q0b.EXP_DEV_NA, q0b.EXP_DEV_NX)
        na_jobs["joint_dev_s"] = (dev_strict_base + joint_deltas, work / "na_joint_dev_s.31", q0b.EXP_DEV_NA, q0b.EXP_DEV_NX)
        na_jobs["r2_dev_c"] = (dev_clean_base + r2_cils, work / "na_r2_dev_c.31", q0b.EXP_DEV_NA, q0b.EXP_DEV_NX)
        na_jobs["joint_dev_c"] = (dev_clean_base + joint_deltas, work / "na_joint_dev_c.31", q0b.EXP_DEV_NA, q0b.EXP_DEV_NX)

    with ThreadPoolExecutor(max_workers=min(len(na_jobs), os.cpu_count() or 12)) as ex:
        futs = {
            k: ex.submit(run_strict_no_n, args.secilc, q0b, cils, outp, env_r1, mna, mnx)
            for k, (cils, outp, mna, mnx) in na_jobs.items()
        }
        na_res = {k: f.result() for k, f in futs.items()}

    na_summary: dict = {"solo": {}, "joint_over_r2": {}}
    for flv, k0, k1 in (("retail", "pre_ret", "solo_ret"), ("dev_strict", "pre_dev_s", "solo_dev_s"), ("dev_clean", "pre_dev_c", "solo_dev_c")):
        r0, r1 = na_res[k0], na_res[k1]
        assert r1["na"] == r0["na"], f"solo {flv} na delta != 0: {r0['na']}->{r1['na']}"
        assert r1["nx"] == r0["nx"], f"solo {flv} nx delta != 0: {r0['nx']}->{r1['nx']}"
        assert r1["headers_sha256"] == r0["headers_sha256"], f"solo {flv} headers_sha256 changed"
        diff_pairs = list((Counter(r1["allow_pairs"]) - Counter(r0["allow_pairs"])).elements())
        assert len(diff_pairs) == 0, f"solo {flv} unexpected verbose allow hits: {diff_pairs[:5]}"
        na_summary["solo"][flv] = {
            "na": f"{r0['na']}->{r1['na']}",
            "delta_na": 0,
            "nx": f"{r0['nx']}->{r1['nx']}",
            "delta_nx": 0,
            "verbose_allow_hits": f"{r0['verbose_allow_hits']}->{r1['verbose_allow_hits']}",
            "delta_hits": 0,
            "headers_sha256_equal": True,
        }
        emit(f"[PASS] Strict NO-N solo ({flv}): na={r0['na']}->{r1['na']} (+0), nx={r0['nx']}->{r1['nx']} (+0), hits=+0, hdr_eq=True")

    if r2_present:
        for flv, k0, k1 in (("retail", "r2_ret", "joint_ret"), ("dev_strict", "r2_dev_s", "joint_dev_s"), ("dev_clean", "r2_dev_c", "joint_dev_c")):
            r0, r1 = na_res[k0], na_res[k1]
            assert r1["na"] == r0["na"], f"joint {flv} na delta != 0: {r0['na']}->{r1['na']}"
            assert r1["nx"] == r0["nx"], f"joint {flv} nx delta != 0: {r0['nx']}->{r1['nx']}"
            assert r1["headers_sha256"] == r0["headers_sha256"], f"joint {flv} headers_sha256 changed"
            diff_pairs = list((Counter(r1["allow_pairs"]) - Counter(r0["allow_pairs"])).elements())
            assert len(diff_pairs) == 0, f"joint {flv} CAM-S1 added unexpected allow hits over R2: {diff_pairs[:5]}"
            na_summary["joint_over_r2"][flv] = {
                "na": f"{r0['na']}->{r1['na']}",
                "delta_na": 0,
                "nx": f"{r0['nx']}->{r1['nx']}",
                "delta_nx": 0,
                "verbose_allow_hits": f"{r0['verbose_allow_hits']}->{r1['verbose_allow_hits']}",
                "delta_hits_cam_s1": 0,
                "headers_sha256_equal": True,
            }
            emit(f"[PASS] Strict NO-N joint 4-CIL over R2 ({flv}): na={r0['na']}->{r1['na']} (+0), nx={r0['nx']}->{r1['nx']} (+0), cam_s1_hits=+0, hdr_eq=True")

    # 3. AVTAB positive, negative & MUST_DENY_87 verification
    pos_qs = [
        # Isolated binderfs mount/allocate/mount-ns unmount+tmpfs-mounton/teardown & native binder ioctl probe
        ("dijun_sidecar_init", "dijun_sidecar_tmpfs", "dir", "create", ""),
        ("dijun_sidecar_init", "dijun_sidecar_tmpfs", "dir", "mounton", ""),
        ("dijun_sidecar_init", "dijun_sidecar_tmpfs", "file", "mounton", ""),
        ("dijun_sidecar_init", "dijun_sidecar_file", "file", "mounton", ""),
        ("dijun_sidecar_init", "dijun_sidecar_init", "file", "open", ""),
        ("dijun_sidecar_init", "dijun_sidecar_init", "file", "read", ""),
        ("dijun_sidecar_init", "dijun_sidecar_init", "file", "write", ""),
        ("dijun_sidecar_init", "dijun_sidecar_init", "process", "setexec", ""),
        ("dijun_sidecar_init", "dijun_sidecar_sm", "process", "transition", ""),
        ("dijun_sidecar_init", "dijun_sidecar_cam", "process", "transition", ""),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "filesystem", "mount", ""),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "filesystem", "unmount", ""),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "dir", "search", ""),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "dir", "getattr", ""),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "open", ""),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "read", ""),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "write", ""),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "ioctl", ""),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "map", ""),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "setattr", ""),
        ("dijun_sidecar_init", "dijun_sidecar_sm", "binder", "call", ""),
        ("dijun_sidecar_init", "dijun_sidecar_sm", "binder", "transfer", ""),
        ("dijun_sidecar_sm", "dijun_sidecar_init", "binder", "call", ""),
        ("dijun_sidecar_sm", "dijun_sidecar_init", "binder", "transfer", ""),
        ("dijun_sidecar_init", "dijun_cam_provider_socket", "file", "lock", ""),
        ("dijun_sidecar_init", "dijun_sidecar_init", "capability", "kill", ""),
        # Cross-domain process signal/sigkill & config bind/read kernel hooks (P1-6 / P0-1)
        ("dijun_sidecar_init", "dijun_sidecar_sm", "process", "signal", ""),
        ("dijun_sidecar_init", "dijun_sidecar_sm", "process", "sigkill", ""),
        ("dijun_sidecar_init", "dijun_sidecar_cam", "process", "signal", ""),
        ("dijun_sidecar_init", "dijun_sidecar_cam", "process", "sigkill", ""),
        ("dijun_sidecar_init", "vendor_etc_file", "dir", "search", ""),
        ("dijun_sidecar_init", "vendor_etc_file", "file", "open", ""),
        ("dijun_sidecar_init", "vendor_etc_file", "file", "read", ""),
        ("dijun_sidecar_init", "vendor_etc_file", "file", "getattr", ""),
        ("dijun_sidecar_init", "dijun_sidecar_data_file", "dir", "search", ""),
        ("dijun_sidecar_init", "dijun_sidecar_data_file", "file", "open", ""),
        ("dijun_sidecar_init", "dijun_sidecar_data_file", "file", "read", ""),
        ("dijun_sidecar_init", "dijun_sidecar_data_file", "file", "getattr", ""),
        ("dijun_sidecar_init", "data_vendor", "dir", "search", ""),
        ("dijun_sidecar_init", "data_vendor", "file", "open", ""),
        ("dijun_sidecar_init", "data_vendor", "file", "read", ""),
        ("dijun_sidecar_init", "data_vendor", "file", "getattr", ""),
        # Camera Provider & isolated servicemanager binderfs + binder IPC
        ("dijun_sidecar_sm", "dijun_sidecar_sm", "binder", "set_context_mgr", ""),
        ("dijun_sidecar_cam", "dijun_sidecar_sm", "binder", "call", ""),
        ("dijun_sidecar_cam", "dijun_sidecar_sm", "binder", "transfer", ""),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "chr_file", "open", ""),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "chr_file", "ioctl", ""),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "chr_file", "map", ""),
        # Isolated cam_provider.v1 socket creation (init-only) & authorized camera clients
        ("dijun_sidecar_init", "dijun_cam_provider_socket", "sock_file", "create", ""),
        ("dijun_sidecar_init", "dijun_cam_provider_socket", "sock_file", "unlink", ""),
        ("cameradaemon", "dijun_cam_provider_socket", "sock_file", "write", ""),
        ("camera_host", "dijun_cam_provider_socket", "sock_file", "write", ""),
        ("camera_service", "dijun_cam_provider_socket", "sock_file", "write", ""),
        ("dijun_sidecar_cam", "dijun_cam_provider_socket", "sock_file", "write", ""),
        ("cameradaemon", "dijun_sidecar_init", "unix_stream_socket", "connectto", ""),
        ("camera_host", "dijun_sidecar_init", "unix_stream_socket", "connectto", ""),
        ("camera_service", "dijun_sidecar_init", "unix_stream_socket", "connectto", ""),
        ("dijun_sidecar_cam", "dijun_sidecar_init", "unix_stream_socket", "connectto", ""),
        # Read-only camera_provider.conf access + hardware nodes
        ("dijun_sidecar_cam", "vendor_etc_file", "dir", "search", ""),
        ("dijun_sidecar_cam", "vendor_etc_file", "file", "open", ""),
        ("dijun_sidecar_cam", "vendor_etc_file", "file", "read", ""),
        ("dijun_sidecar_cam", "vendor_etc_file", "file", "map", ""),
        ("dijun_sidecar_cam", "dev_xrisp_mgr", "chr_file", "ioctl", ""),
        ("dijun_sidecar_cam", "dev_xr_dmabuf", "chr_file", "ioctl", ""),
        ("dijun_sidecar_cam", "dijun_npu_device", "chr_file", "ioctl", ""),
    ]

    neg_qs = [
        # Non-camera domains MUST NOT reach cam_provider.v1 socket
        ("normal_hap", "dijun_cam_provider_socket", "sock_file", "write", ""),
        ("system_basic_hap", "dijun_cam_provider_socket", "sock_file", "write", ""),
        ("sh", "dijun_cam_provider_socket", "sock_file", "write", ""),
        ("hdcd", "dijun_cam_provider_socket", "sock_file", "write", ""),
        ("audio_host", "dijun_cam_provider_socket", "sock_file", "write", ""),
        ("riladapter_host", "dijun_cam_provider_socket", "sock_file", "write", ""),
        ("dijun_anco_container", "dijun_cam_provider_socket", "sock_file", "write", ""),
        # dijun_sidecar_cam least-privilege boundaries (NO dac_override, NO kill, NO RPMB/FP, NO config write, NO mount)
        ("dijun_sidecar_cam", "dijun_sidecar_cam", "capability", "dac_override", ""),
        ("dijun_sidecar_cam", "dijun_sidecar_cam", "capability", "kill", ""),
        ("dijun_sidecar_cam", "dev_rpmb_file", "chr_file", "open", ""),
        ("dijun_sidecar_cam", "dijun_xiaomi_fp_dev", "chr_file", "open", ""),
        ("dijun_sidecar_cam", "vendor_etc_file", "file", "write", ""),
        ("dijun_sidecar_cam", "vendor_etc_file", "file", "create", ""),
        ("dijun_sidecar_cam", "dijun_cam_asset_file", "file", "write", ""),
        ("dijun_sidecar_cam", "dijun_sidecar_file", "file", "write", ""),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "filesystem", "mount", ""),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "dir", "mounton", ""),
        # P2-3: dijun_sidecar_cam MUST NOT own/create/unlink/lock cam_provider.v1 or accept on init sock
        ("dijun_sidecar_cam", "dijun_cam_provider_socket", "sock_file", "create", ""),
        ("dijun_sidecar_cam", "dijun_cam_provider_socket", "sock_file", "unlink", ""),
        ("dijun_sidecar_cam", "dijun_cam_provider_socket", "file", "create", ""),
        ("dijun_sidecar_cam", "dijun_cam_provider_socket", "file", "lock", ""),
        ("dijun_sidecar_cam", "dijun_sidecar_init", "unix_stream_socket", "accept", ""),
    ]

    avtab_summary = {}
    for label, polp in (
        ("solo_retail", work / "solo_ret_r1.31"),
        ("solo_dev", work / "solo_dev_r1.31"),
        ("joint_retail", work / "joint_ret_r1.31"),
        ("joint_dev", work / "joint_dev_r1.31"),
    ):
        pres = q0b.avtab_batch(args.avtab, polp, pos_qs, env=env_r1, pre478=pre478)
        nres = q0b.avtab_batch(args.avtab, polp, neg_qs, env=env_r1, pre478=pre478)
        mdres = q0b.avtab_batch(args.avtab, polp, d130_s2.MUST_DENY_87, env=env_r1, pre478=pre478)
        bad_p = [(q, r) for q, r in zip(pos_qs, pres) if not r.startswith("ALLOW ")]
        bad_n = [(q, r) for q, r in zip(neg_qs, nres) if not r.startswith(("DENY ", "XDENY "))]
        bad_m = [(q, r) for q, r in zip(d130_s2.MUST_DENY_87, mdres) if not r.startswith(("DENY ", "XDENY "))]
        if bad_p or bad_n or bad_m:
            raise AssertionError(f"AVTAB {label} FAILED: bad_p={bad_p} bad_n={bad_n} bad_m={bad_m[:5]}")
        avtab_summary[label] = {
            "pos": f"{len(pos_qs)}/{len(pos_qs)}",
            "neg": f"{len(neg_qs)}/{len(neg_qs)}",
            "must_deny_87": f"{len(d130_s2.MUST_DENY_87)}/{len(d130_s2.MUST_DENY_87)}",
        }
        emit(f"[PASS] AVTAB ({label}): POS={len(pos_qs)}/{len(pos_qs)} ALLOW, NEG={len(neg_qs)}/{len(neg_qs)} DENY, MUST_DENY=87/87 DENY")

    summary = {
        "schema": "dijun.cam_s1.selinux_gate_summary.v1",
        "cam_cil": str(args.cam_cil.name),
        "cam_cil_sha256": sha256_file(args.cam_cil),
        "r2_joint_tested": r2_present,
        "policies": {
            k: {"sha256": v[0], "size_bytes": v[1]}
            for k, v in pol_res.items()
            if k in ("base_ret", "base_dev", "solo_ret_r1", "solo_dev_r1", "joint_ret_r1", "joint_dev_r1")
        },
        "r1_eq_r2": True,
        "split_eq_merged": True,
        "neverallow": na_summary,
        "avtab": avtab_summary,
    }
    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    emit("CAM_S1_SELINUX_GATE=PASS")
    if args.log_file is not None:
        args.log_file.parent.mkdir(parents=True, exist_ok=True)
        args.log_file.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
