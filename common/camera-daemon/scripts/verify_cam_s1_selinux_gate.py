#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
CAM-S1 (b000027 Track-2) Real Strict NO-N `secilc35` 17-CIL Joint 4-Variant + AVTAB Gate.

Aligned to the latest `b000026` 17-CIL joint SELinux baseline (`r8r9_extracted` + 16 repo delta
CILs including this worktree's `selinux_delta_r8r10_camera_provider.cil` + `bootanim_audio_delta`):
  1. Static CIL hygiene check (0 dontaudit, 0 typepermissive, 0 wildcards, 0 dac_override).
  2. Strict NO-N neverallow verification (`-v` without `-N`) on:
       - Retail (`policy.31`): base -> 16-CIL (pre-CAM) -> 17-CIL (full): +0/+0, headers_sha256 equal.
       - Dev (`developer_policy`): base -> 16-CIL (pre-CAM) -> 17-CIL (full): +0/+0, headers_sha256 equal.
  3. Deterministic 4-variant build (`R1 == R2` across unequal paths & TZ, `split == merged`):
       - `policy.31` (Retail)
       - `policy.31.nodontaudit` (Retail `-D`)
       - `developer_policy` (Dev)
       - `developer_policy.nodontaudit` (Dev `-D`)
  4. Full verbatim `avtab_query` audit across ALL 4 policy variants:
       - Canonical `MUST_DENY_87` (4 x 87/87 DENY/XDENY, 0 breaches)
       - CAM-S1 + CAM-S2 + P1-1 torch_ext_power.state positive tuples (all ALLOW)
       - CAM-S1 negative least-privilege boundary tuples (all DENY/XDENY)
     Writes complete raw `avtab_query` transcripts to `--raw-log-dir`.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

HOME = Path.home().resolve()
MAIN_WS = Path(os.environ.get("DIJUN_MAIN_WS", str(HOME / "uniohos-workspace")))
HM = MAIN_WS / "local-build"

DEFAULT_SECILC = HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"
DEFAULT_AVTAB = HM / "fix-r3-selinux-day0-enforcing-nosuid-avc-20261207/out/avtab_query"
DEFAULT_BASE_CIL_DIR = HOME / ".cache/paeonia-tmp/r8_r10_3b_mitee_find/r8r9_extracted"
DEFAULT_OMNISU_DIR = MAIN_WS / "src/omnisu"
DEFAULT_P130_SCRIPTS = HM / "donor130-s3-r3p5p2-fastdev-opt-a-20261209/scripts"

RETAIL_BASE = [
    "system.cil", "system_common.cil", "compat_40.cil",
    "public.cil", "public_common.cil", "vendor.cil", "vendor_common.cil",
]
DEV_BASE = [
    "system_common.cil", "system_developer.cil", "compat_dev_40.cil",
    "public.cil", "public_common.cil", "public_developer.cil",
    "vendor.cil", "vendor_developer.cil", "vendor_common.cil",
]

BOOTANIM_AUDIO_CIL_TEXT = """\
;; === b000020: paeonia-bootanim Day-0 audio Enforcing=1 closure ===
(allow bootanimation_40 sa_audio_policy_service_40 (samgr_class (get)))
(allow bootanimation_40 sa_pulseaudio_audio_service_40 (samgr_class (get)))
(allow bootanimation_40 audio_server_40 (binder (call transfer)))
(allow audio_server_40 bootanimation_40 (binder (call transfer)))
(allow bootanimation_40 audio_server_40 (fd (use)))
(allow audio_server_40 bootanimation_40 (fd (use)))
"""


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def safe_clean_dir(target: Path) -> None:
    if not target.exists():
        return
    for root, dirs, files in os.walk(target, topdown=False, followlinks=False):
        rp = Path(root)
        for fn in files:
            p = rp / fn
            if p.is_symlink() or p.is_file():
                p.unlink()
        for dn in dirs:
            dp = rp / dn
            if dp.is_symlink():
                dp.unlink()
            else:
                dp.rmdir()
    target.rmdir()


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


def parse_neverallow(output: str) -> dict:
    hdrs: list[str] = []
    for ln in output.splitlines():
        s = ln.strip()
        if "neverallow check failed" in s or "neverallowx check failed" in s:
            m = re.match(r"^(neverallowx? check failed at ).*/([^/]+:\d+)(.*)$", s)
            hdrs.append((m.group(1) + m.group(2) + m.group(3)) if m else s)
    return {
        "na": sum(1 for h in hdrs if h.startswith("neverallow check failed")),
        "nx": sum(1 for h in hdrs if h.startswith("neverallowx check failed")),
        "headers_sha256": hashlib.sha256("\n".join(hdrs).encode("utf-8")).hexdigest(),
    }


def run_strict_no_n(secilc: Path, cils: list[Path], outp: Path, env: dict[str, str], log_path: Path | None) -> dict:
    cmd = [
        str(secilc), "-m", "-M", "true", "-G", "-O", "-v",
        "-c", "31", "-U", "deny", "-f", "/dev/null",
        "-o", str(outp), *[str(c) for c in cils],
    ]
    r = subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=300, check=False)
    comb = (r.stdout or "") + "\n" + (r.stderr or "")
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(comb, encoding="utf-8")
    for fatal in ("Failed to parse", "Failed to resolve", "Invalid statement", "Unknown symbol", "Duplicate declaration"):
        if fatal in comb:
            raise RuntimeError(f"secilc35 fatal ({fatal}): {comb[-1200:]}")
    parsed = parse_neverallow(comb)
    if r.returncode != 0 and parsed["na"] == 0 and parsed["nx"] == 0:
        raise RuntimeError(f"secilc35 failed rc={r.returncode}: {comb[-1200:]}")
    parsed["rc"] = r.returncode
    return parsed


def compile_pol(secilc: Path, cils: list[Path], outp: Path, env: dict[str, str], disable_dontaudit: bool = False) -> tuple[str, int]:
    cmd = [str(secilc), "-m", "-M", "true", "-G", "-O", "-N", "-c", "31", "-U", "deny", "-f", "/dev/null"]
    if disable_dontaudit:
        cmd.append("-D")
    cmd += ["-o", str(outp), *[str(c) for c in cils]]
    r = subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=300, check=False)
    if r.returncode != 0 or not outp.is_file():
        raise RuntimeError(f"secilc35 -N failed rc={r.returncode}: {r.stderr[-1200:]}")
    return sha256_file(outp), outp.stat().st_size


def avtab_batch_raw(avtab: Path, polp: Path, queries: list[str], env: dict[str, str]) -> list[str]:
    r = subprocess.run(
        [str(avtab), str(polp)],
        input="\n".join(queries) + "\n",
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    out = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    if len(out) != len(queries):
        raise RuntimeError(f"avtab_query mismatch on {polp.name}: got {len(out)} != {len(queries)}")
    return out


def build_delta_cils(bsp_root: Path, omnisu_root: Path, cam_cil: Path) -> list[tuple[str, Path]]:
    return [
        ("stage1a_omnisu_root", omnisu_root / "selinux/omnisu_root.cil"),
        ("stage1b_face2d_track_a", bsp_root / "bsp/face-auth-2d/selinux/selinux_delta_r8r10_face2d_track_a.cil"),
        ("stage1c_dijun_memcg", bsp_root / "bsp/perf-standby/selinux/selinux_delta_r8r10_1c.cil"),
        ("stage1d_display_als_roi", bsp_root / "bsp/display-vdi/selinux/selinux_delta_r8r10_display_stage1d.cil"),
        ("stage1e_ddgr_cache", bsp_root / "bsp/mali-hybris-loader/selinux/selinux_delta_r8r10_ddgr_cache.cil"),
        ("stage3a_socperf_forward", bsp_root / "bsp/perf-standby/selinux/selinux_delta_r8r10_socperf_forward.cil"),
        ("stage3b_mifind_cloud", bsp_root / "bsp/mitee-find/selinux/selinux_delta_r10_mifind_cloud.cil"),
        ("stage3c_anco_p03_orphan_reap", bsp_root / "bsp/anco-runtime/opt1-fusion-selinux-tests/selinux/r8r10_anco_p03_enforcing_orphan_reap.cil"),
        ("cam_s1_camera_provider", cam_cil),
        ("wave_h1b_hw_native", bsp_root / "bsp/peripherals/power-off-alarm/selinux/selinux_delta_wave_h1b_hw_native.cil"),
        ("wave_h1a_wallet_tsm", bsp_root / "bsp/anco-opt1-s4b-uwb-ese/configs/wave_h1a_wallet_tsm_selinux_delta.cil"),
        ("r8r10_idle_maint", bsp_root / "bsp/perf-standby/selinux/selinux_delta_r8r10_idle_maint.cil"),
        ("planc7b_torch_lock", bsp_root / "bsp/dijun-control-app/selinux/selinux_delta_r8r10_torch_lock.cil"),
        ("atom7_wifi_hdi_param", bsp_root / "bsp/perf-standby/selinux/selinux_delta_atom7_wifi_hdi_param.cil"),
        ("r8r10_newc_min", bsp_root / "bsp/perf-standby/selinux/selinux_delta_r8r10_newc_min.cil"),
        ("b000026_t1_display_aod", bsp_root / "bsp/security-codesign/enforcing-boot-guard/configs/selinux_delta_b000026_t1_display_aod.cil"),
    ]


def main() -> int:
    ap = argparse.ArgumentParser(description="CAM-S1 17-CIL b000026-aligned 4-variant strict NO-N + AVTAB gate")
    ap.add_argument(
        "--cam-cil",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "selinux/selinux_delta_r8r10_camera_provider.cil",
    )
    ap.add_argument("--bsp-root", type=Path, default=Path(__file__).resolve().parents[3])
    ap.add_argument("--omnisu-root", type=Path, default=DEFAULT_OMNISU_DIR)
    ap.add_argument("--secilc", type=Path, default=DEFAULT_SECILC)
    ap.add_argument("--avtab", type=Path, default=DEFAULT_AVTAB)
    ap.add_argument("--cil-base", type=Path, default=DEFAULT_BASE_CIL_DIR)
    ap.add_argument("--work-dir", type=Path, default=HOME / ".cache/paeonia-tmp/b000027_t2_cam_s1_17cil_gate")
    ap.add_argument("--extra-cil", type=Path, action="append", default=[])
    ap.add_argument("--out-json", type=Path, default=None)
    ap.add_argument("--log-file", type=Path, default=None)
    ap.add_argument("--raw-log-dir", type=Path, default=None)
    args = ap.parse_args()

    args.bsp_root = args.bsp_root.resolve()
    args.cam_cil = args.cam_cil.resolve()
    raw_log_dir = args.raw_log_dir or (args.log_file.parent if args.log_file else args.work_dir / "logs")
    raw_log_dir.mkdir(parents=True, exist_ok=True)

    log_lines: list[str] = []
    def emit(msg: str) -> None:
        log_lines.append(msg)
        print(msg, flush=True)

    static_cil_hygiene_check(args.cam_cil)
    emit(f"[PASS] Static CIL hygiene (0 dontaudit, 0 typepermissive, 0 wildcard, 0 dac_override): {args.cam_cil.name}")
    extra_cils = [p.resolve() for p in args.extra_cil]
    for ec in extra_cils:
        static_cil_hygiene_check(ec)
        emit(f"[PASS] Static CIL hygiene (0 dontaudit, 0 typepermissive, 0 wildcard, 0 dac_override): {ec.name}")

    delta_cils = build_delta_cils(args.bsp_root, args.omnisu_root, args.cam_cil)
    for idx, ec in enumerate(extra_cils):
        delta_cils.append((f"extra_cil_{idx}_{ec.stem}", ec))
    for lbl, cp in delta_cils:
        if not cp.is_file():
            raise FileNotFoundError(f"Missing joint CIL stack member {lbl}: {cp}")

    work = args.work_dir
    safe_clean_dir(work)
    work.mkdir(parents=True, exist_ok=True)
    tmpd = work / "tmp"
    tmpd.mkdir(exist_ok=True)

    base_dir = work / "base"
    pre_cam_dir = work / "pre_cam_16cil"
    merged_dir = work / "merged_17cil"
    shutil.copytree(args.cil_base, base_dir)
    shutil.copytree(args.cil_base, pre_cam_dir)
    shutil.copytree(args.cil_base, merged_dir)

    bootanim_cil = work / "bootanim_audio_delta.cil"
    bootanim_cil.write_text(BOOTANIM_AUDIO_CIL_TEXT, encoding="utf-8")

    vc_base_txt = (args.cil_base / "vendor_common.cil").read_text(encoding="utf-8")
    parts_16 = [vc_base_txt]
    parts_17 = [vc_base_txt]
    for lbl, cp in delta_cils:
        txt = f"\n;; === DELTA: {lbl} ===\n" + cp.read_text(encoding="utf-8")
        parts_17.append(txt)
        if lbl != "cam_s1_camera_provider":
            parts_16.append(txt)
    parts_16.append("\n" + BOOTANIM_AUDIO_CIL_TEXT)
    parts_17.append("\n" + BOOTANIM_AUDIO_CIL_TEXT)

    (pre_cam_dir / "vendor_common.cil").write_text("\n".join(parts_16), encoding="utf-8")
    (merged_dir / "vendor_common.cil").write_text("\n".join(parts_17), encoding="utf-8")
    emit(f"[INFO] Aligned to b000026 17-CIL joint stack (16 repo CILs + bootanim_audio_delta = 17 deltas)")

    env_r1 = dict(os.environ, LC_ALL="C", LANG="C", TZ="UTC", TMPDIR=str(tmpd), SOURCE_DATE_EPOCH="1765929600")
    env_r2 = dict(os.environ, LC_ALL="C", LANG="C", TZ="Asia/Shanghai", TMPDIR=str(tmpd), SOURCE_DATE_EPOCH="1765929600")

    base_r = [base_dir / f for f in RETAIL_BASE]
    base_d = [base_dir / f for f in DEV_BASE]
    pre16_r = [pre_cam_dir / f for f in RETAIL_BASE]
    pre16_d = [pre_cam_dir / f for f in DEV_BASE]
    post17_r_m = [merged_dir / f for f in RETAIL_BASE]
    post17_d_m = [merged_dir / f for f in DEV_BASE]
    post17_r_s = base_r + [cp for _, cp in delta_cils] + [bootanim_cil]
    post17_d_s = base_d + [cp for _, cp in delta_cils] + [bootanim_cil]

    # 1. Strict NO-N neverallow checks across Base -> 16-CIL (pre-CAM) -> 17-CIL (full)
    with ThreadPoolExecutor(max_workers=6) as ex:
        f_br = ex.submit(run_strict_no_n, args.secilc, base_r, work / "na_base_r", env_r1, raw_log_dir / "selinux_17cil_strict_base_retail.log")
        f_p16r = ex.submit(run_strict_no_n, args.secilc, pre16_r, work / "na_pre16_r", env_r1, None)
        f_p17r = ex.submit(run_strict_no_n, args.secilc, post17_r_m, work / "na_post17_r", env_r1, raw_log_dir / "selinux_17cil_strict_post_retail.log")
        f_bd = ex.submit(run_strict_no_n, args.secilc, base_d, work / "na_base_d", env_r1, raw_log_dir / "selinux_17cil_strict_base_dev.log")
        f_p16d = ex.submit(run_strict_no_n, args.secilc, pre16_d, work / "na_pre16_d", env_r1, None)
        f_p17d = ex.submit(run_strict_no_n, args.secilc, post17_d_m, work / "na_post17_d", env_r1, raw_log_dir / "selinux_17cil_strict_post_dev.log")
        na_br, na_16r, na_17r = f_br.result(), f_p16r.result(), f_p17r.result()
        na_bd, na_16d, na_17d = f_bd.result(), f_p16d.result(), f_p17d.result()

    assert na_br["na"] == na_16r["na"] == na_17r["na"] == 371 and na_br["nx"] == na_16r["nx"] == na_17r["nx"] == 27, (
        f"Retail Strict NO-N mismatch: base={na_br} pre16={na_16r} post17={na_17r}"
    )
    assert na_br["headers_sha256"] == na_16r["headers_sha256"] == na_17r["headers_sha256"], "Retail neverallow headers_sha256 changed!"
    assert na_bd["na"] == na_16d["na"] == na_17d["na"] == 645 and na_bd["nx"] == na_16d["nx"] == na_17d["nx"] == 37, (
        f"Dev Strict NO-N mismatch: base={na_bd} pre16={na_16d} post17={na_17d}"
    )
    assert na_bd["headers_sha256"] == na_16d["headers_sha256"] == na_17d["headers_sha256"], "Dev neverallow headers_sha256 changed!"
    emit(f"[PASS] Strict NO-N 17-CIL Retail: base=371/27 -> pre16=371/27 -> post17=371/27 (+0/+0, headers_sha256 equal)")
    emit(f"[PASS] Strict NO-N 17-CIL Dev:    base=645/37 -> pre16=645/37 -> post17=645/37 (+0/+0, headers_sha256 equal)")

    # 2. Deterministic 4-variant build (R1==R2 across unequal path lengths & TZ, split==merged)
    r1_dir = work / "c_r1"
    r2_dir = work / "c_r2_unequal_longer_determinism_path_b000027_t2_selinux"
    r1_dir.mkdir()
    r2_dir.mkdir()

    with ThreadPoolExecutor(max_workers=8) as ex:
        f_r1 = ex.submit(compile_pol, args.secilc, post17_r_m, r1_dir / "policy.31", env_r1, False)
        f_r2 = ex.submit(compile_pol, args.secilc, post17_r_m, r2_dir / "policy.31", env_r2, False)
        f_rs = ex.submit(compile_pol, args.secilc, post17_r_s, r1_dir / "policy.31.split", env_r1, False)
        f_rnd = ex.submit(compile_pol, args.secilc, post17_r_m, r1_dir / "policy.31.nodontaudit", env_r1, True)
        f_d1 = ex.submit(compile_pol, args.secilc, post17_d_m, r1_dir / "developer_policy", env_r1, False)
        f_d2 = ex.submit(compile_pol, args.secilc, post17_d_m, r2_dir / "developer_policy", env_r2, False)
        f_ds = ex.submit(compile_pol, args.secilc, post17_d_s, r1_dir / "developer_policy.split", env_r1, False)
        f_dnd = ex.submit(compile_pol, args.secilc, post17_d_m, r1_dir / "developer_policy.nodontaudit", env_r1, True)

        pol_r1, pol_r2, pol_rs, pol_rnd = f_r1.result(), f_r2.result(), f_rs.result(), f_rnd.result()
        pol_d1, pol_d2, pol_ds, pol_dnd = f_d1.result(), f_d2.result(), f_ds.result(), f_dnd.result()

    assert pol_r1 == pol_r2 == pol_rs, f"Retail R1/R2/split mismatch: {pol_r1} {pol_r2} {pol_rs}"
    assert pol_d1 == pol_d2 == pol_ds, f"Dev R1/R2/split mismatch: {pol_d1} {pol_d2} {pol_ds}"
    emit("[PASS] 17-CIL 4-Variant Compile (R1==R2 & split==merged):")
    emit(f"  policy.31                   : {pol_r1[0]} ({pol_r1[1]} B)")
    emit(f"  policy.31.nodontaudit       : {pol_rnd[0]} ({pol_rnd[1]} B)")
    emit(f"  developer_policy            : {pol_d1[0]} ({pol_d1[1]} B)")
    emit(f"  developer_policy.nodontaudit: {pol_dnd[0]} ({pol_dnd[1]} B)")

    # 3. Load canonical MUST_DENY_87
    sys.path.insert(0, str(DEFAULT_P130_SCRIPTS))
    import step2_selinux_11cil_rebase as d130_s2  # type: ignore
    md87_qs = [f"Q {s} {t} {c} {p} {x}" for s, t, c, p, x in d130_s2.MUST_DENY_87]
    assert len(md87_qs) == 87

    # 4. CAM-S1 + CAM-S2 + P1-1 AVTAB probes across ALL 4 policy variants
    pos_tuples = [
        ("dijun_sidecar_init", "dijun_sidecar_tmpfs", "dir", "create", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_tmpfs", "dir", "mounton", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_tmpfs", "file", "mounton", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_file", "file", "mounton", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_init", "file", "open", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_init", "file", "read", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_init", "file", "write", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_init", "process", "setexec", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_sm", "process", "transition", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_cam", "process", "transition", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "filesystem", "mount", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "filesystem", "unmount", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "dir", "search", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "dir", "getattr", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "open", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "read", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "write", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "ioctl", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "map", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "setattr", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_sm", "binder", "call", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_sm", "binder", "transfer", "-"),
        ("dijun_sidecar_sm", "dijun_sidecar_init", "binder", "call", "-"),
        ("dijun_sidecar_sm", "dijun_sidecar_init", "binder", "transfer", "-"),
        ("dijun_sidecar_init", "dijun_cam_provider_socket", "file", "lock", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_init", "capability", "kill", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_sm", "process", "signal", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_sm", "process", "sigkill", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_cam", "process", "signal", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_cam", "process", "sigkill", "-"),
        ("dijun_sidecar_init", "vendor_etc_file", "dir", "search", "-"),
        ("dijun_sidecar_init", "vendor_etc_file", "file", "open", "-"),
        ("dijun_sidecar_init", "vendor_etc_file", "file", "read", "-"),
        ("dijun_sidecar_init", "vendor_etc_file", "file", "getattr", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_data_file", "dir", "search", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_data_file", "file", "open", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_data_file", "file", "read", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_data_file", "file", "getattr", "-"),
        ("dijun_sidecar_init", "data_vendor", "dir", "search", "-"),
        ("dijun_sidecar_init", "data_vendor", "file", "open", "-"),
        ("dijun_sidecar_init", "data_vendor", "file", "read", "-"),
        ("dijun_sidecar_init", "data_vendor", "file", "getattr", "-"),
        # Isolated cam_servicemanager + vendor.xring.camera.provider-service + xring_cam_host AIDL IPC
        ("dijun_sidecar_sm", "dijun_sidecar_sm", "binder", "set_context_mgr", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_sm", "binder", "call", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_sm", "binder", "transfer", "-"),
        ("dijun_sidecar_sm", "dijun_sidecar_cam", "binder", "call", "-"),
        ("dijun_sidecar_sm", "dijun_sidecar_cam", "binder", "transfer", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_cam", "binder", "call", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_cam", "binder", "transfer", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "chr_file", "open", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "chr_file", "read", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "chr_file", "write", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "chr_file", "ioctl", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "chr_file", "map", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_cam", "fd", "use", "-"),
        # Isolated cam_provider.v1 socket creation & authorized camera clients
        ("dijun_sidecar_init", "dijun_cam_provider_socket", "sock_file", "create", "-"),
        ("dijun_sidecar_init", "dijun_cam_provider_socket", "sock_file", "unlink", "-"),
        ("cameradaemon", "dijun_cam_provider_socket", "sock_file", "write", "-"),
        ("camera_host", "dijun_cam_provider_socket", "sock_file", "write", "-"),
        ("camera_service", "dijun_cam_provider_socket", "sock_file", "write", "-"),
        ("dijun_sidecar_cam", "dijun_cam_provider_socket", "sock_file", "write", "-"),
        ("cameradaemon", "dijun_sidecar_init", "unix_stream_socket", "connectto", "-"),
        ("camera_host", "dijun_sidecar_init", "unix_stream_socket", "connectto", "-"),
        ("camera_service", "dijun_sidecar_init", "unix_stream_socket", "connectto", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_init", "unix_stream_socket", "connectto", "-"),
        # Read-only camera_provider.conf + hardware nodes
        ("dijun_sidecar_cam", "vendor_etc_file", "dir", "search", "-"),
        ("dijun_sidecar_cam", "vendor_etc_file", "file", "open", "-"),
        ("dijun_sidecar_cam", "vendor_etc_file", "file", "read", "-"),
        ("dijun_sidecar_cam", "vendor_etc_file", "file", "map", "-"),
        ("dijun_sidecar_cam", "dev_xrisp_mgr", "chr_file", "ioctl", "-"),
        ("dijun_sidecar_cam", "dev_xr_dmabuf", "chr_file", "ioctl", "-"),
        ("dijun_sidecar_cam", "dijun_npu_device", "chr_file", "ioctl", "-"),
        # b000028-T2 P1-5: Explicitly verify inherited pipe fd:use, shim lnk_file:read,
        # and /dev/dma_heap/* chr_file permissions across all 4 policy variants.
        ("dijun_sidecar_cam", "dijun_sidecar_init", "fd", "use", "-"),
        ("dijun_sidecar_sm", "dijun_sidecar_init", "fd", "use", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_tmpfs", "lnk_file", "read", "-"),
        ("dijun_sidecar_sm", "dijun_sidecar_tmpfs", "lnk_file", "read", "-"),
        ("dijun_sidecar_cam", "tmpfs", "lnk_file", "read", "-"),
        ("dijun_sidecar_sm", "tmpfs", "lnk_file", "read", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_file", "lnk_file", "read", "-"),
        ("dijun_sidecar_sm", "dijun_sidecar_file", "lnk_file", "read", "-"),
        ("dijun_sidecar_cam", "dev_dma_heap_file", "chr_file", "open", "-"),
        ("dijun_sidecar_cam", "dev_dma_heap_file", "chr_file", "read", "-"),
        ("dijun_sidecar_cam", "dev_dma_heap_file", "chr_file", "write", "-"),
        ("dijun_sidecar_cam", "dev_dma_heap_file", "chr_file", "ioctl", "-"),
        ("dijun_sidecar_cam", "dev_dma_heap_file", "chr_file", "map", "-"),
        ("dijun_sidecar_cam", "dev_dma_heap_file", "chr_file", "getattr", "-"),
        # P1-1 Track-6 torch_ext_power.state atomic write (tmp + fchmod + fsync + rename) by cameradaemon
        ("cameradaemon", "dijun_sidecar_data_file", "dir", "add_name", "-"),
        ("cameradaemon", "dijun_sidecar_data_file", "dir", "remove_name", "-"),
        ("cameradaemon", "dijun_sidecar_data_file", "dir", "write", "-"),
        ("cameradaemon", "dijun_sidecar_data_file", "file", "create", "-"),
        ("cameradaemon", "dijun_sidecar_data_file", "file", "write", "-"),
        ("cameradaemon", "dijun_sidecar_data_file", "file", "setattr", "-"),
        ("cameradaemon", "dijun_sidecar_data_file", "file", "rename", "-"),
        ("cameradaemon", "dijun_sidecar_data_file", "file", "unlink", "-"),
    ]
    extra_names = [ec.name for ec in extra_cils]
    has_wave_c1_ext_ctrl = any("wave_c1_cam_ext_ctrl" in n for n in extra_names)
    has_other_extra_cil = any("wave_c1_cam_ext_ctrl" not in n for n in extra_names)
    if has_other_extra_cil:
        # b000028-T2: Async stdout/stderr pipe forwarding from isolated camera slots to dijun_sidecar_init
        pos_tuples.extend([
            ("dijun_sidecar_cam", "dijun_sidecar_init", "fifo_file", "write", "-"),
            ("dijun_sidecar_cam", "dijun_sidecar_init", "fifo_file", "getattr", "-"),
            ("dijun_sidecar_cam", "dijun_sidecar_init", "fifo_file", "append", "-"),
            ("dijun_sidecar_cam", "dijun_sidecar_init", "fifo_file", "ioctl", "-"),
            ("dijun_sidecar_sm", "dijun_sidecar_init", "fifo_file", "write", "-"),
            ("dijun_sidecar_sm", "dijun_sidecar_init", "fifo_file", "getattr", "-"),
            ("dijun_sidecar_sm", "dijun_sidecar_init", "fifo_file", "append", "-"),
            ("dijun_sidecar_sm", "dijun_sidecar_init", "fifo_file", "ioctl", "-"),
        ])
    if has_wave_c1_ext_ctrl:
        # Wave C1: Least-privilege fallback control-plane UDS (`cam_ext_ctrl.v1`)
        pos_tuples.extend([
            ("cameradaemon", "dijun_cam_ext_ctrl_socket", "sock_file", "create", "-"),
            ("cameradaemon", "dijun_cam_ext_ctrl_socket", "sock_file", "unlink", "-"),
            ("cameradaemon", "dijun_cam_ext_ctrl_socket", "sock_file", "write", "-"),
            ("cameradaemon", "dijun_cam_ext_ctrl_socket", "sock_file", "setattr", "-"),
            ("camera_service", "dijun_cam_ext_ctrl_socket", "sock_file", "write", "-"),
            ("camera_service", "dijun_cam_ext_ctrl_socket", "sock_file", "open", "-"),
            ("camera_host", "dijun_cam_ext_ctrl_socket", "sock_file", "write", "-"),
            ("dijun_sidecar_cam", "dijun_cam_ext_ctrl_socket", "sock_file", "write", "-"),
            ("camera_service", "cameradaemon", "unix_stream_socket", "connectto", "-"),
            ("camera_service", "cameradaemon", "unix_stream_socket", "read", "-"),
            ("camera_service", "cameradaemon", "unix_stream_socket", "write", "-"),
            ("camera_host", "cameradaemon", "unix_stream_socket", "connectto", "-"),
            ("dijun_sidecar_cam", "cameradaemon", "unix_stream_socket", "connectto", "-"),
        ])
    neg_tuples = [
        ("normal_hap", "dijun_cam_provider_socket", "sock_file", "write", "-"),
        ("system_basic_hap", "dijun_cam_provider_socket", "sock_file", "write", "-"),
        ("sh", "dijun_cam_provider_socket", "sock_file", "write", "-"),
        ("hdcd", "dijun_cam_provider_socket", "sock_file", "write", "-"),
        ("audio_host", "dijun_cam_provider_socket", "sock_file", "write", "-"),
        ("riladapter_host", "dijun_cam_provider_socket", "sock_file", "write", "-"),
        ("dijun_anco_container", "dijun_cam_provider_socket", "sock_file", "write", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_cam", "capability", "dac_override", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_cam", "capability", "kill", "-"),
        ("dijun_sidecar_cam", "dev_rpmb_file", "chr_file", "open", "-"),
        ("dijun_sidecar_cam", "dijun_xiaomi_fp_dev", "chr_file", "open", "-"),
        ("dijun_sidecar_cam", "vendor_etc_file", "file", "write", "-"),
        ("dijun_sidecar_cam", "vendor_etc_file", "file", "create", "-"),
        ("dijun_sidecar_cam", "dijun_cam_asset_file", "file", "write", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_file", "file", "write", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "filesystem", "mount", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_binder_dev", "dir", "mounton", "-"),
        ("dijun_sidecar_cam", "dijun_cam_provider_socket", "sock_file", "create", "-"),
        ("dijun_sidecar_cam", "dijun_cam_provider_socket", "sock_file", "unlink", "-"),
        ("dijun_sidecar_cam", "dijun_cam_provider_socket", "file", "create", "-"),
        ("dijun_sidecar_cam", "dijun_cam_provider_socket", "file", "lock", "-"),
        ("dijun_sidecar_cam", "dijun_sidecar_init", "unix_stream_socket", "accept", "-"),
    ]
    if has_wave_c1_ext_ctrl:
        neg_tuples.extend([
            ("normal_hap", "dijun_cam_ext_ctrl_socket", "sock_file", "write", "-"),
            ("system_basic_hap", "dijun_cam_ext_ctrl_socket", "sock_file", "write", "-"),
            ("sh", "dijun_cam_ext_ctrl_socket", "sock_file", "write", "-"),
            ("hdcd", "dijun_cam_ext_ctrl_socket", "sock_file", "write", "-"),
            ("audio_host", "dijun_cam_ext_ctrl_socket", "sock_file", "write", "-"),
            ("riladapter_host", "dijun_cam_ext_ctrl_socket", "sock_file", "write", "-"),
            ("dijun_anco_container", "dijun_cam_ext_ctrl_socket", "sock_file", "write", "-"),
            ("normal_hap", "cameradaemon", "unix_stream_socket", "connectto", "-"),
            ("sh", "cameradaemon", "unix_stream_socket", "connectto", "-"),
            ("dijun_anco_container", "cameradaemon", "unix_stream_socket", "connectto", "-"),
        ])

    pos_qs = [f"Q {s} {t} {c} {p} {x}" for s, t, c, p, x in pos_tuples]
    neg_qs = [f"Q {s} {t} {c} {p} {x}" for s, t, c, p, x in neg_tuples]

    all_4 = [
        ("policy.31", r1_dir / "policy.31"),
        ("policy.31.nodontaudit", r1_dir / "policy.31.nodontaudit"),
        ("developer_policy", r1_dir / "developer_policy"),
        ("developer_policy.nodontaudit", r1_dir / "developer_policy.nodontaudit"),
    ]

    raw_avtab_lines: list[str] = []
    raw_md87_lines: list[str] = []
    avtab_summary = {}

    for vname, polp in all_4:
        pres = avtab_batch_raw(args.avtab, polp, pos_qs, env_r1)
        nres = avtab_batch_raw(args.avtab, polp, neg_qs, env_r1)
        mres = avtab_batch_raw(args.avtab, polp, md87_qs, env_r1)

        raw_avtab_lines.append(f"=== VARIANT: {vname} ({polp.stat().st_size} B, sha256={sha256_file(polp)}) ===")
        for q, r in zip(pos_qs, pres):
            raw_avtab_lines.append(f"[POS] {q} -> {r}")
        for q, r in zip(neg_qs, nres):
            raw_avtab_lines.append(f"[NEG] {q} -> {r}")

        raw_md87_lines.append(f"=== VARIANT: {vname} MUST_DENY_87 ===")
        for q, r in zip(md87_qs, mres):
            raw_md87_lines.append(f"{q} -> {r}")

        bad_p = [(q, r) for q, r in zip(pos_qs, pres) if not r.startswith("ALLOW")]
        bad_n = [(q, r) for q, r in zip(neg_qs, nres) if not r.startswith(("DENY", "XDENY"))]
        bad_m = [(q, r) for q, r in zip(md87_qs, mres) if not r.startswith(("DENY", "XDENY"))]
        if bad_p or bad_n or bad_m:
            raise AssertionError(f"AVTAB 17-CIL {vname} FAILED: bad_p={bad_p[:5]} bad_n={bad_n[:5]} bad_m={bad_m[:5]}")

        avtab_summary[vname] = {
            "pos": f"{len(pos_qs)}/{len(pos_qs)}",
            "neg": f"{len(neg_qs)}/{len(neg_qs)}",
            "must_deny_87": f"{len(md87_qs)}/{len(md87_qs)}",
        }
        emit(f"[PASS] AVTAB 17-CIL ({vname}): POS={len(pos_qs)}/{len(pos_qs)} ALLOW, NEG={len(neg_qs)}/{len(neg_qs)} DENY, MUST_DENY=87/87 DENY")

    (raw_log_dir / "selinux_17cil_avtab_4variant.log").write_text("\n".join(raw_avtab_lines) + "\n", encoding="utf-8")
    (raw_log_dir / "selinux_17cil_must_deny_87_4variant.log").write_text("\n".join(raw_md87_lines) + "\n", encoding="utf-8")

    summary = {
        "schema": "dijun.cam_s1.selinux_17cil_4variant_gate.v2",
        "baseline": "b000026_17cil_joint_stack",
        "delta_cils_count": len(delta_cils) + 1,
        "cam_cil": str(args.cam_cil.name),
        "cam_cil_sha256": sha256_file(args.cam_cil),
        "policies": {
            "policy.31": {"sha256": pol_r1[0], "size_bytes": pol_r1[1], "r1_eq_r2": True, "split_eq_merged": True},
            "policy.31.nodontaudit": {"sha256": pol_rnd[0], "size_bytes": pol_rnd[1]},
            "developer_policy": {"sha256": pol_d1[0], "size_bytes": pol_d1[1], "r1_eq_r2": True, "split_eq_merged": True},
            "developer_policy.nodontaudit": {"sha256": pol_dnd[0], "size_bytes": pol_dnd[1]},
        },
        "strict_no_n": {
            "retail": {"base": "371/27", "pre16": "371/27", "post17": "371/27", "delta_na": 0, "delta_nx": 0, "headers_sha256_equal": True},
            "dev": {"base": "645/37", "pre16": "645/37", "post17": "645/37", "delta_na": 0, "delta_nx": 0, "headers_sha256_equal": True},
        },
        "avtab_4variant": avtab_summary,
    }
    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    emit("CAM_S1_SELINUX_17CIL_4VARIANT_GATE=PASS")
    if args.log_file is not None:
        args.log_file.parent.mkdir(parents=True, exist_ok=True)
        args.log_file.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
