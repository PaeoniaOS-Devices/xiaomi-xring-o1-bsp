#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Self-contained packaging & SELinux minimal-privilege gate for bsp/peripherals/uwb."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import pathlib
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

FORBIDDEN_CIL_OPS = (
    "(type ",
    "(typealias ",
    "(typeattribute ",
    "(typeattributeset ",
    "(role ",
    "(genfscon ",
    "(typepermissive ",
)


def check_cfg_and_manifest(uwb_dir: pathlib.Path) -> list[str]:
    errs: list[str] = []
    cfg = json.loads((uwb_dir / "configs/uwb_host.cfg").read_text(encoding="utf-8"))
    svcs = cfg.get("services", [])
    if len(svcs) != 1:
        errs.append(f"uwb_host.cfg expected 1 service, got {len(svcs)}")
    else:
        s = svcs[0]
        if s.get("path") != ["/vendor/bin/hdf_devhost", "-i", "44", "-n", "uwb_host"]:
            errs.append(f"uwb_host.cfg unexpected path: {s.get('path')}")
        if s.get("disabled") != 1 or s.get("once") != 1 or s.get("ondemand") is not True:
            errs.append("uwb_host.cfg must enforce disabled=1, once=1, ondemand=true")
        if s.get("caps"):
            errs.append(f"uwb_host.cfg must have empty caps, got {s.get('caps')}")

    manifest = json.loads(
        (uwb_dir / "configs/dijun_uwb_packaging_manifest.json").read_text(encoding="utf-8")
    )
    sc = manifest.get("sysfs_contract", {})
    if sc.get("path") != "/sys/uwb/uwb_chip_type" or sc.get("trailing_newline") is not False:
        errs.append("manifest sysfs_contract must keep trailing_newline=false on /sys/uwb/uwb_chip_type")
    if sc.get("owner") != "root:root":
        errs.append(f"manifest sysfs_contract owner must be root:root, got {sc.get('owner')}")
    ec = manifest.get("ese_cold_reset_contract", {})
    if ec.get("kernel_filp_open_removed") is not True or ec.get("sr200_ioctl_return") != "-EOPNOTSUPP":
        errs.append("manifest ese_cold_reset_contract must record kernel_filp_open_removed=true and -EOPNOTSUPP")

    entries = {e["path"]: e for e in manifest.get("entries", [])}
    required_paths = {
        "/vendor/bin/dijun_uwb_bridge": ("0755", "u:object_r:dijun_sidecar_exec:s0"),
        "/vendor/bin/dijun_uwb_ble_wake": ("0755", "u:object_r:dijun_sidecar_exec:s0"),
        "/vendor/etc/uwb/ble_wake_whitelist.json": ("0644", "u:object_r:dijun_sidecar_file:s0"),
        "/dev/unix/socket/dijun/uwb.v1": ("0660", "u:object_r:dijun_sidecar_socket:s0"),
        "/dev/sr200": ("0660", "u:object_r:dijun_uwb_sr200_device:s0"),
    }
    for rp, (mode, secon) in required_paths.items():
        if rp not in entries:
            errs.append(f"manifest missing required path {rp}")
        else:
            if entries[rp].get("mode") != mode:
                errs.append(f"manifest mode mismatch for {rp}: {entries[rp].get('mode')} != {mode}")
            if entries[rp].get("secon") != secon:
                errs.append(f"manifest secon mismatch for {rp}: {entries[rp].get('secon')} != {secon}")

    fc_text = (uwb_dir / "configs/file_contexts.uwb.delta").read_text(encoding="utf-8")
    for tok in (
        "/vendor/bin/dijun_uwb_bridge",
        "/vendor/bin/dijun_uwb_ble_wake",
        "/vendor/etc/uwb",
        "/vendor/etc/uwb/ble_wake_whitelist\\.json",
        "/dev/sr200",
        "/dev/unix/socket/dijun/uwb\\.v1",
    ):
        if tok not in fc_text:
            errs.append(f"file_contexts.uwb.delta missing {tok}")
    if "ble_wake_whitelist\\.json" in fc_text:
        for ln in fc_text.splitlines():
            if "/vendor/etc/uwb/ble_wake_whitelist" in ln and "u:object_r:dijun_sidecar_file:s0" not in ln:
                errs.append(f"ble_wake_whitelist must use dijun_sidecar_file label: {ln}")

    for cil_rel in manifest.get("selinux_deltas", []):
        cil_p = uwb_dir / cil_rel
        if not cil_p.is_file():
            errs.append(f"missing CIL file {cil_rel}")
            continue
        for ln in cil_p.read_text(encoding="utf-8").splitlines():
            s = ln.strip()
            if not s or s.startswith(";"):
                continue
            if any(s.startswith(op) for op in FORBIDDEN_CIL_OPS):
                errs.append(f"forbidden declaration in {cil_rel}: {s}")
            if "dac_override" in s or "unlabeled" in s or "dijun_rekernel_device" in s:
                errs.append(f"forbidden privilege/token in {cil_rel}: {s}")
    return errs


def run_secilc_na(secilc: pathlib.Path, cils: list[pathlib.Path], out_pol: pathlib.Path) -> tuple[int, int]:
    r = subprocess.run(
        [str(secilc), "-m", "-M", "true", "-G", "-c", "31", "-v", "-O", "-f", "/dev/null", "-o", str(out_pol)]
        + [str(c) for c in cils],
        text=True,
        capture_output=True,
    )
    na = len(re.findall(r"neverallow check failed", r.stderr))
    xna = len(re.findall(r"neverallowxperm check failed", r.stderr))
    if r.returncode != 0 and na == 0 and xna == 0:
        raise RuntimeError(f"secilc35 failed (rc={r.returncode}): {r.stderr[:800]}")
    return na, xna


def build_pol_n(secilc: pathlib.Path, cils: list[pathlib.Path], out_pol: pathlib.Path) -> None:
    r = subprocess.run(
        [str(secilc), "-m", "-M", "true", "-G", "-c", "31", "-N", "-f", "/dev/null", "-o", str(out_pol)]
        + [str(c) for c in cils],
        text=True,
        capture_output=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"secilc35 -N failed (rc={r.returncode}): {r.stderr[:800]}")


def pick_cil(base_dir: pathlib.Path, *candidates: str) -> pathlib.Path:
    for rel in candidates:
        p = base_dir / rel
        if p.is_file():
            return p
    raise FileNotFoundError(f"Missing required CIL in {base_dir}: one of {candidates}")


def query_av(avq: pathlib.Path, pol: pathlib.Path, queries: list[str]) -> list[str]:
    """Query binary policy via libsepol inspector (p2_1b_av_inspect or Q-format tool)."""
    fmt_lines = []
    for q in queries:
        toks = q.split()
        if len(toks) == 5 and toks[0] == "Q":
            sc, tc, cls, perm = toks[1:5]
        elif len(toks) == 4:
            sc, tc, cls, perm = toks
        else:
            raise ValueError(f"Unsupported query format: {q}")
        fmt_lines.append(f"{sc} {tc} {cls} {perm} -")
    out = subprocess.run(
        [str(avq), str(pol)],
        input="\n".join(fmt_lines) + "\n",
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip().splitlines()
    results: list[str] = []
    for ln in out:
        parts = ln.split()
        if len(parts) >= 8 and parts[0] == "AV":
            results.append(f"{parts[6]} ({parts[7]}) {ln}")
        else:
            results.append(ln)
    if len(results) != len(queries):
        raise RuntimeError(f"av inspector returned {len(results)} lines for {len(queries)} queries")
    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--uwb-dir", required=True)
    ap.add_argument("--s4b-cil", required=True)
    ap.add_argument("--secilc35", required=True)
    ap.add_argument("--avtab-query", required=True)
    ap.add_argument("--base-cil-dir", required=True)
    ap.add_argument("--vendor-cil", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    uwb_dir = pathlib.Path(args.uwb_dir).resolve()
    secilc = pathlib.Path(args.secilc35).resolve()
    avq = pathlib.Path(args.avtab_query).resolve()
    base_dir = pathlib.Path(args.base_cil_dir).resolve()
    vendor_cil = pathlib.Path(args.vendor_cil).resolve()
    s4b_cil = pathlib.Path(args.s4b_cil).resolve()
    work_dir = pathlib.Path(args.work_dir).resolve()

    errs = check_cfg_and_manifest(uwb_dir)
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True)

    c_mod11 = uwb_dir / "configs/mod11_w123_selinux_delta.cil"
    c_w4 = uwb_dir / "configs/w4_uwb_bridge_exec_and_sysfs_selinux_delta.cil"
    c_sr200 = uwb_dir / "configs/w4_uwb_sr200_device_s4b_addon.cil"

    # Full .130 CIL closure: includes public_common, public/public_developer, and vendor/vendor_developer shards
    retail_base = [
        pick_cil(base_dir, "system_common.cil"),
        pick_cil(base_dir, "system.cil"),
        pick_cil(base_dir, "public_common.cil"),
        pick_cil(base_dir, "public.cil"),
        pick_cil(base_dir, "compatible/40.cil", "compat_40.cil"),
        vendor_cil,
        pick_cil(base_dir, "vendor.cil"),
        s4b_cil,
    ]
    dev_base = [
        pick_cil(base_dir, "system_common.cil"),
        pick_cil(base_dir, "system_developer.cil"),
        pick_cil(base_dir, "public_common.cil"),
        pick_cil(base_dir, "public_developer.cil"),
        pick_cil(base_dir, "compatible_developer/40.cil", "compat_dev_40.cil"),
        vendor_cil,
        pick_cil(base_dir, "vendor_developer.cil"),
        s4b_cil,
    ]
    deltas = [c_mod11, c_w4, c_sr200]

    with ThreadPoolExecutor(max_workers=4) as ex:
        f_r0 = ex.submit(run_secilc_na, secilc, retail_base, work_dir / "r0.pol")
        f_r1 = ex.submit(run_secilc_na, secilc, retail_base + deltas, work_dir / "r1.pol")
        f_d0 = ex.submit(run_secilc_na, secilc, dev_base, work_dir / "d0.pol")
        f_d1 = ex.submit(run_secilc_na, secilc, dev_base + deltas, work_dir / "d1.pol")
        r_na0, r_xna0 = f_r0.result()
        r_na1, r_xna1 = f_r1.result()
        d_na0, d_xna0 = f_d0.result()
        d_na1, d_xna1 = f_d1.result()

    if (r_na1 - r_na0) != 0 or (r_xna1 - r_xna0) != 0:
        errs.append(f"Retail neverallow regression: {r_na0}/{r_xna0} -> {r_na1}/{r_xna1}")
    if (d_na1 - d_na0) != 0 or (d_xna1 - d_xna0) != 0:
        errs.append(f"Dev neverallow regression: {d_na0}/{d_xna0} -> {d_na1}/{d_xna1}")

    pol_base = work_dir / "base_retail.pol"
    pol_merged = work_dir / "merged_retail.pol"
    build_pol_n(secilc, retail_base, pol_base)
    build_pol_n(secilc, retail_base + deltas, pol_merged)

    must_allow = [
        "Q hilogd dijun_sidecar_exec file getattr",
        "Q hilogd dijun_sidecar_exec file open",
        "Q hilogd dijun_sidecar_exec file read",
        "Q hilogd dijun_sidecar_exec file map",
        "Q uwb_service sys_file dir search",
        "Q uwb_service sys_file file read",
        "Q uwb_host dijun_sidecar_socket sock_file write",
        "Q uwb_host dijun_sidecar_bridge unix_stream_socket connectto",
        "Q dijun_sidecar_bridge dijun_uwb_sr200_device chr_file ioctl",
        # ble-wake minimal least-privilege runtime closure (zero ohsw_file write, zero vendor_etc_file widen)
        "Q dijun_sidecar_bridge dijun_sidecar_file dir search",
        "Q dijun_sidecar_bridge dijun_sidecar_file file getattr",
        "Q dijun_sidecar_bridge dijun_sidecar_file file open",
        "Q dijun_sidecar_bridge dijun_sidecar_file file read",
        "Q dijun_sidecar_bridge dijun_sidecar_data_file dir search",
        "Q dijun_sidecar_bridge dijun_sidecar_data_file file read",
        "Q dijun_sidecar_bridge proc_random dir search",
        "Q dijun_sidecar_bridge proc_boot_id file read",
        "Q dijun_sidecar_bridge data_vendor sock_file write",
        "Q dijun_sidecar_bridge dijun_anco_freezer_daemon unix_stream_socket connectto",
        "Q dijun_sidecar_bridge dijun_sidecar_socket sock_file create",
        "Q dijun_sidecar_bridge dijun_sidecar_socket sock_file unlink",
    ]
    must_deny = [
        "Q sh dijun_sidecar_exec file getattr",
        "Q sh dijun_sidecar_exec file write",
        "Q sh dijun_sidecar_exec file execute",
        "Q hilogd dijun_sidecar_exec file write",
        "Q hilogd dijun_sidecar_exec file execute",
        "Q uwb_service sys_file file write",
        "Q dijun_sidecar_bridge dijun_uwb_sr200_device chr_file unlink",
        # ble-wake and AnCo S4B hard redlines
        "Q dijun_sidecar_bridge ohsw_file dir write",
        "Q dijun_sidecar_bridge ohsw_file file create",
        "Q dijun_sidecar_bridge ohsw_file file write",
        "Q dijun_sidecar_bridge ohsw_file file rename",
        "Q dijun_sidecar_bridge dijun_sidecar_file file write",
        "Q dijun_sidecar_bridge dijun_sidecar_file file unlink",
        "Q dijun_anco_s4b_uwb_ese dev_dijun_nfc chr_file getattr",
        "Q dijun_anco_s4b_uwb_ese dev_dijun_nfc chr_file open",
        "Q dijun_anco_s4b_uwb_ese dev_dijun_nfc chr_file read",
        "Q dijun_anco_s4b_uwb_ese dev_dijun_nfc chr_file write",
        "Q dijun_anco_s4b_uwb_ese dev_dijun_nfc chr_file ioctl",
    ]

    res_b = query_av(avq, pol_base, must_allow[:4] + [must_allow[8]])
    baseline_denies = sum(1 for ln in res_b if ln.startswith("DENY"))

    res_a = query_av(avq, pol_merged, must_allow)
    for q, out in zip(must_allow, res_a):
        if not out.startswith("ALLOW"):
            errs.append(f"MUST_ALLOW failed: {q} -> {out}")

    res_d = query_av(avq, pol_merged, must_deny)
    for q, out in zip(must_deny, res_d):
        if not out.startswith("DENY"):
            errs.append(f"MUST_DENY failed: {q} -> {out}")

    shutil.rmtree(work_dir)
    rep = {
        "passed": len(errs) == 0,
        "new_domains": 0,
        "new_types": 0,
        "cil_retail_shards": [p.name for p in retail_base],
        "cil_dev_shards": [p.name for p in dev_base],
        "baseline_denied_reproduced": f"{baseline_denies}/5",
        "retail_strict_na": f"{r_na0}/{r_xna0}->{r_na1}/{r_xna1} (+{r_na1-r_na0}/+{r_xna1-r_xna0})",
        "dev_strict_na": f"{d_na0}/{d_xna0}->{d_na1}/{d_xna1} (+{d_na1-d_na0}/+{d_xna1-d_xna0})",
        "must_allow": f"{sum(1 for x in res_a if x.startswith('ALLOW'))}/{len(must_allow)}",
        "must_deny": f"{sum(1 for x in res_d if x.startswith('DENY'))}/{len(must_deny)}",
        "errors": errs,
    }
    if args.json_out:
        pathlib.Path(args.json_out).write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return 0 if not errs else 1


if __name__ == "__main__":
    raise SystemExit(main())
