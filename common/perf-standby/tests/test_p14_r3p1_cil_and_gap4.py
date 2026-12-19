#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline P1-4 verification suite for r3p1_ag_atomic_avc_handoff.cil convergence & GAP-4 parity.

Verifies:
  1. Static hygiene, exact 17-statement (19-rule) inventory, zero forbidden grants, and
     wiring in build_00c_configs_and_overlay.py.
  2. Real .130 secilc35 + avtab_query validation against stripped baseline (proving all 19/19
     rules are true .130 gaps flipping XDENY/DENY -> ALLOW with Retail+Dev neverallow +0/+0,
     R1==R2), full R4P10-r5 idempotent overlay (+0/+0), and combined OOBE+R3.1 overlay (+0/+0).
  3. Negative controls via real secilc35 proving forbidden Treble/data_file/hap rules trigger
     strictly positive neverallow increments and remain excluded from the CIL.
  4. GAP-4 4-directory parity check across .130 donor, R4P8, and R4P10-r5 system_b images
     confirming stock init cfgs already create all 4 directories natively (zero BSP gap).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
CFG00C = BSP_ROOT / "bsp/perf-standby/configs/00c"
BUILD_00C = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
R3P1_CIL = CFG00C / "selinux_delta_r3p1_ag_atomic_avc.cil"
CIL_00C = CFG00C / "selinux_delta_00c_services.cil"

DEFAULT_SECILC = Path(os.environ.get(
    "DIJUN_SECILC",
    str(Path.home() / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"),
))
DEFAULT_AVTAB_QUERY = Path(os.environ.get(
    "DIJUN_AVTAB_QUERY",
    str(Path.home() / "uniohos-workspace/local-build/"
        "fix-r3-selinux-day0-enforcing-nosuid-avc-20261207/out/avtab_query"),
))
DEFAULT_SELINUX_DIR = Path(os.environ.get(
    "DIJUN_130_SELINUX_DIR",
    str(Path.home() / ".cache/paeonia-tmp/p14_oobe_kstate_cil_gap4_work/r4p10_r5_selinux"),
))
DEFAULT_DUMP_EROFS = Path(os.environ.get(
    "DIJUN_DUMP_EROFS",
    str(Path.home() / "uniohos-workspace/tools/erofs-utils-1.9.4/dump.erofs"),
))
DEFAULT_WORK = Path(os.environ.get(
    "DIJUN_130_WORK_DIR",
    str(Path.home() / ".cache/paeonia-tmp/p14_oobe_kstate_cil_gap4_work"),
))

# 19 effective rules corresponding to the 17 CIL statements
R3P1_19_RULES: list[tuple[str, str]] = [
    ("Q accountmgr data_service_el1_file dir ioctl 0xf547", "XDENY"),
    ("Q app_domain_verify_agent data_service_el1_file dir ioctl 0xf547", "XDENY"),
    ("Q atomicservice_ecological_rule_manager data_service_el1_file dir ioctl 0xf547", "XDENY"),
    ("Q cloud_develop_proxy data_service_el1_file dir ioctl 0xf547", "XDENY"),
    ("Q code_protect data_service_el1_public_code_protect_file dir ioctl 0xf547", "XDENY"),
    ("Q dcm_service data_service_el1_public_device_cert_manager_server_file dir ioctl 0xf547", "XDENY"),
    ("Q dcm_service data_service_el1_public_device_cert_manager_server_file file ioctl 0x5413", "XDENY"),
    ("Q dcm_service data_service_el1_public_device_cert_manager_server_file file ioctl 0xf50c", "XDENY"),
    ("Q foundation adv_data_file dir ioctl 0xf547", "XDENY"),
    ("Q foundation reminder_db_file dir ioctl 0xf547", "XDENY"),
    ("Q huaweiid_service data_service_el2_file dir ioctl 0xf547", "XDENY"),
    ("Q init local_code_sign file write", "DENY"),
    ("Q push_manager_service data_service_el1_file dir ioctl 0xf547", "XDENY"),
    ("Q oaid_service data_service_el1_file dir ioctl 0xf547", "XDENY"),
    ("Q dlp_permission_service data_service_el1_file dir ioctl 0xf547", "XDENY"),
    ("Q dlp_credential_service_sa dev_kmsg_file chr_file write", "DENY"),
    ("Q dlp_credential_service_sa sysfs_devices_system_cpu dir open", "DENY"),
    ("Q dlp_credential_service_sa sysfs_devices_system_cpu dir read", "DENY"),
    ("Q device_provision_guard dev_kmsg_file chr_file write", "DENY"),
]

NEGATIVE_CONTROLS: list[tuple[str, str]] = [
    ("quickfix_vendor_etc", "(allow quickfix_engine vendor_etc_file_40 (file (open read)))"),
    ("installs_vendor_etc", "(allow installs_40 vendor_etc_file_40 (file (open read)))"),
    ("foundation_data_file_write", "(allow foundation_40 data_file_40 (file (create write)))"),
    ("normal_hap_cgroup_read", "(allow normal_hap_40 cgroup_40 (file (open read)))"),
]

CHECKS = 0


def ok(msg: str) -> None:
    global CHECKS
    CHECKS += 1
    print(f"PASS [{CHECKS}]: {msg}", flush=True)


def active_cil_lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith(";")]


def extract_oobe_section10(cil_text: str) -> str:
    marker = ";; Section 10: Dedicated Least-Privilege .130 OOBE Appdat-RO Domains (P1-4)"
    idx = cil_text.find(marker)
    assert idx >= 0, "Missing Section 10 in selinux_delta_00c_services.cil"
    return cil_text[idx:].strip() + "\n"


def test_static_and_wiring() -> list[str]:
    txt = R3P1_CIL.read_text(encoding="utf-8")
    assert "\u00b7" not in txt, "Forbidden U+00B7 in selinux_delta_r3p1_ag_atomic_avc.cil"
    assert "unix_seqpacket_socket" not in txt
    stmts = active_cil_lines(txt)
    assert len(stmts) == 17, f"Expected 17 active statements, got {len(stmts)}"
    assert len(stmts) == len(set(stmts)), "Duplicate statements in selinux_delta_r3p1_ag_atomic_avc.cil"
    for s in stmts:
        for forb in (
            "unlabeled", "sh_exec", "hap_domain", "normal_hap", "untrusted_app",
            "vendor_etc_file", "system_usr_file", "typepermissive", "typealias",
        ):
            assert forb not in s, f"Forbidden token {forb!r} in statement: {s}"
    b00_txt = BUILD_00C.read_text(encoding="utf-8")
    assert "selinux_delta_r3p1_ag_atomic_avc.cil" in b00_txt
    ok("T1: selinux_delta_r3p1_ag_atomic_avc.cil static audit (17 statements / 19 rules) & build_00c wiring PASS")
    return stmts


def test_secilc_and_negative_controls(
    scratch: Path, selinux_dir: Path, secilc: Path, avq: Path, stmts: list[str]
) -> None:
    se_work = scratch / "se_r3p1"
    se_work.mkdir(parents=True, exist_ok=True)
    vc_full = selinux_dir / "vendor_common.cil"
    vc_full_lines = vc_full.read_text(encoding="utf-8").splitlines()
    stmt_set = set(stmts)
    stripped_lines = [ln for ln in vc_full_lines if ln.strip() not in stmt_set]
    removed = len(vc_full_lines) - len(stripped_lines)
    assert removed >= 17, f"Expected >=17 lines stripped from R4P10-r5 vendor_common.cil, removed={removed}"

    vc_stripped = se_work / "vendor_common_stripped.cil"
    vc_stripped.write_text("\n".join(stripped_lines) + "\n", encoding="utf-8")

    r3p1_txt = R3P1_CIL.read_text(encoding="utf-8").rstrip() + "\n"
    vc_reapplied = se_work / "vendor_common_reapplied.cil"
    vc_reapplied.write_text(vc_stripped.read_text(encoding="utf-8").rstrip() + "\n\n" + r3p1_txt, encoding="utf-8")

    vc_idemp = se_work / "vendor_common_idemp.cil"
    vc_idemp.write_text(vc_full.read_text(encoding="utf-8").rstrip() + "\n\n" + r3p1_txt, encoding="utf-8")

    sec10 = extract_oobe_section10(CIL_00C.read_text(encoding="utf-8"))
    vc_combined = se_work / "vendor_common_combined_p14.cil"
    vc_combined.write_text(
        vc_stripped.read_text(encoding="utf-8").rstrip() + "\n\n" + sec10 + "\n" + r3p1_txt,
        encoding="utf-8",
    )

    retail_prefix = [
        selinux_dir / "system.cil", selinux_dir / "system_common.cil",
        selinux_dir / "compatible_40.cil", selinux_dir / "public.cil",
        selinux_dir / "public_common.cil", selinux_dir / "vendor.cil",
    ]
    dev_prefix = [
        selinux_dir / "system_common.cil", selinux_dir / "system_developer.cil",
        selinux_dir / "compatible_dev_40.cil", selinux_dir / "public.cil",
        selinux_dir / "public_common.cil", selinux_dir / "public_developer.cil",
        selinux_dir / "vendor.cil", selinux_dir / "vendor_developer.cil",
    ]

    def run_na(cils: list[Path]) -> tuple[int, int]:
        cmd = [str(secilc), "-m", "-M", "true", "-G", "-O", "-c", "31", "-U", "deny", "-o", "/dev/null", "-f", "/dev/null"] + [str(x) for x in cils]
        p = subprocess.run(cmd, capture_output=True, text=True)
        out = p.stdout + "\n" + p.stderr
        return out.count("neverallow check failed"), out.count("neverallowxperm check failed")

    def run_compile(cils: list[Path], out_bin: Path) -> str:
        cmd = [str(secilc), "-m", "-M", "true", "-G", "-N", "-D", "-O", "-c", "31", "-U", "deny", "-o", str(out_bin), "-f", "/dev/null"] + [str(x) for x in cils]
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        return hashlib.sha256(out_bin.read_bytes()).hexdigest()

    pol_stripped = se_work / "policy_stripped.31"
    pol_re_r1 = se_work / "policy_reapplied_r1.31"
    pol_re_r2 = se_work / "policy_reapplied_r2.31"
    pol_comb_r1 = se_work / "policy_combined_r1.31"
    pol_comb_r2 = se_work / "policy_combined_r2.31"

    neg_files: list[tuple[str, Path]] = []
    for tag, bad_rule in NEGATIVE_CONTROLS:
        nf = se_work / f"vc_neg_{tag}.cil"
        nf.write_text(vc_reapplied.read_text(encoding="utf-8") + "\n" + bad_rule + "\n", encoding="utf-8")
        neg_files.append((tag, nf))

    with ThreadPoolExecutor(max_workers=8) as ex:
        f_rs = ex.submit(run_na, retail_prefix + [vc_stripped])
        f_rr = ex.submit(run_na, retail_prefix + [vc_reapplied])
        f_ri = ex.submit(run_na, retail_prefix + [vc_idemp])
        f_rc = ex.submit(run_na, retail_prefix + [vc_combined])
        f_ds = ex.submit(run_na, dev_prefix + [vc_stripped])
        f_dr = ex.submit(run_na, dev_prefix + [vc_reapplied])
        f_dc = ex.submit(run_na, dev_prefix + [vc_combined])
        f_cs = ex.submit(run_compile, retail_prefix + [vc_stripped], pol_stripped)
        f_cr1 = ex.submit(run_compile, retail_prefix + [vc_reapplied], pol_re_r1)
        f_cr2 = ex.submit(run_compile, retail_prefix + [vc_reapplied], pol_re_r2)
        f_cc1 = ex.submit(run_compile, retail_prefix + [vc_combined], pol_comb_r1)
        f_cc2 = ex.submit(run_compile, retail_prefix + [vc_combined], pol_comb_r2)
        f_negs = [(tag, ex.submit(run_na, retail_prefix + [nf])) for tag, nf in neg_files]

        rs_na = f_rs.result()
        rr_na = f_rr.result()
        ri_na = f_ri.result()
        rc_na = f_rc.result()
        ds_na = f_ds.result()
        dr_na = f_dr.result()
        dc_na = f_dc.result()
        _ = f_cs.result()
        h_r1 = f_cr1.result()
        h_r2 = f_cr2.result()
        h_c1 = f_cc1.result()
        h_c2 = f_cc2.result()
        neg_res = [(tag, f.result()) for tag, f in f_negs]

    assert rr_na == rs_na, f"Retail neverallow drift on reapplied R3.1: stripped={rs_na} reapplied={rr_na}"
    assert ri_na == rs_na, f"Retail neverallow drift on idempotent R3.1: stripped={rs_na} idemp={ri_na}"
    assert rc_na == rs_na, f"Retail neverallow drift on combined P1-4: stripped={rs_na} combined={rc_na}"
    assert dr_na == ds_na, f"Dev neverallow drift on reapplied R3.1: stripped={ds_na} reapplied={dr_na}"
    assert dc_na == ds_na, f"Dev neverallow drift on combined P1-4: stripped={ds_na} combined={dc_na}"
    assert h_r1 == h_r2 and h_c1 == h_c2
    print(f"  [.130 Retail NA] stripped={rs_na} reapplied={rr_na} idemp={ri_na} combined_P14={rc_na} (+0/+0) R1==R2 sha={h_r1[:16]} comb_sha={h_c1[:16]}")
    print(f"  [.130 Dev    NA] stripped={ds_na} reapplied={dr_na} combined_P14={dc_na} (+0/+0)")
    ok("T2a: .130 secilc35 Retail+Dev neverallow +0/+0 across stripped/reapplied/idempotent/combined_P14 (R1==R2)")

    # Verify all 19 rules are XDENY/DENY on stripped baseline, and flip 19/19 to ALLOW after applying CIL
    q_in = "\n".join(q for q, _ in R3P1_19_RULES) + "\n"
    p_before = subprocess.run([str(avq), str(pol_stripped)], input=q_in, text=True, capture_output=True, check=True)
    p_after = subprocess.run([str(avq), str(pol_re_r1)], input=q_in, text=True, capture_output=True, check=True)
    before_lines = p_before.stdout.splitlines()
    after_lines = p_after.stdout.splitlines()
    assert len(before_lines) == 19 and len(after_lines) == 19
    xdeny_cnt = 0
    deny_cnt = 0
    for (q, want_before), got_b, got_a in zip(R3P1_19_RULES, before_lines, after_lines):
        hb = got_b.split()[0]
        ha = got_a.split()[0]
        assert hb == want_before, f"Before mismatch for `{q}`: want={want_before} got={got_b!r}"
        assert ha == "ALLOW", f"After mismatch for `{q}`: want=ALLOW got={got_a!r}"
        if hb == "XDENY":
            xdeny_cnt += 1
        else:
            deny_cnt += 1
    ok(f"T2b: avtab_query 19/19 verified true .130 gaps ({xdeny_cnt} XDENY + {deny_cnt} DENY -> 19 ALLOW)")

    # Verify all 4 negative controls trigger neverallow delta > 0
    for tag, (n_na, n_nx) in neg_res:
        delta_na = n_na - rs_na[0]
        delta_nx = n_nx - rs_na[1]
        print(f"  [neg-ctrl {tag:28s}] NA={n_na}/{n_nx} delta=+{delta_na}/+{delta_nx}")
        assert delta_na > 0 or delta_nx > 0, f"Negative control {tag} failed to trigger neverallow increase!"
    ok(f"T3: All {len(neg_res)}/{len(neg_res)} negative controls caught by secilc35 (strictly positive neverallow delta)")


def test_gap4_stock_parity(work_dir: Path, dump_erofs: Path, selinux_dir: Path, avq: Path) -> None:
    imgs = {
        "donor130": work_dir / "donor130_system.img",
        "R4P8": work_dir / "parts_r4p8/system_b.img",
        "R4P10_r5": work_dir / "parts_r4p10_r5/system_b.img",
    }
    if not (dump_erofs.is_file() and all(p.is_file() for p in imgs.values())):
        print("SKIP T4: local donor/R4P8/R4P10-r5 system images not present")
        return

    def cat_img(img: Path, ipath: str) -> bytes:
        return subprocess.run([str(dump_erofs), "--cat", f"--path={ipath}", str(img)], capture_output=True, check=True).stdout

    api_hashes = {}
    atm_hashes = {}
    for label, img in imgs.items():
        api_b = cat_img(img, "/system/etc/init/api_policy_service.cfg")
        atm_b = cat_img(img, "/system/etc/init/atomicservice_ecological_rule_manager.cfg")
        api_hashes[label] = hashlib.sha256(api_b).hexdigest()
        atm_hashes[label] = hashlib.sha256(atm_b).hexdigest()
        api_txt = api_b.decode("utf-8")
        atm_txt = atm_b.decode("utf-8")
        assert "mkdir /data/service/el1/public/apipolicy 0711 api_policy system" in api_txt
        assert "mkdir /data/service/el1/public/atomicservice_ecological_rule_manager 0755 atomicservice_distribution atomicservice_distribution" in atm_txt
        assert "mkdir /data/service/el1/public/hag_serviceability 0755 atomicservice_distribution atomicservice_distribution" in atm_txt
        assert "mkdir /data/service/el1/public/atomicbasicengine_sa 0755 atomicservice_distribution atomicservice_distribution" in atm_txt
        passwd = cat_img(img, "/system/etc/passwd").decode("utf-8")
        group = cat_img(img, "/system/etc/group").decode("utf-8")
        assert re.search(r"^api_policy:x:7900:7900:", passwd, re.M)
        assert re.search(r"^atomicservice_distribution:x:7099:7099:", passwd, re.M)
        assert re.search(r"^api_policy:x:7900:", group, re.M)
        assert re.search(r"^atomicservice_distribution:x:7099:", group, re.M)

    assert len(set(api_hashes.values())) == 1, f"api_policy_service.cfg drift: {api_hashes}"
    assert len(set(atm_hashes.values())) == 1, f"atomicservice_ecological_rule_manager.cfg drift: {atm_hashes}"

    # Verify GAP-4 SELinux permissions in R4P10-r5 policy.31
    pol = selinux_dir / "policy.31"
    if pol.is_file() and avq.is_file():
        gap4_qs = [
            "Q init data_service_el1_file dir create",
            "Q init data_service_el1_file dir setattr",
            "Q init data_service_el1_file dir add_name",
            "Q api_policy data_service_el1_file dir create",
            "Q api_policy data_service_el1_file file write",
            "Q atomicservice_ecological_rule_manager data_service_el1_file dir add_name",
            "Q atomicservice_ecological_rule_manager data_service_el1_file file write",
        ]
        p = subprocess.run([str(avq), str(pol)], input="\n".join(gap4_qs) + "\n", text=True, capture_output=True, check=True)
        for q, got in zip(gap4_qs, p.stdout.splitlines()):
            assert got.startswith("ALLOW "), f"GAP-4 SELinux mismatch `{q}`: {got}"

    print(f"  [GAP-4 byte-parity] donor130==R4P8==R4P10-r5 api_policy_service.cfg={api_hashes['donor130'][:16]} atomicservice_ecological_rule_manager.cfg={atm_hashes['donor130'][:16]}")
    ok("T4: GAP-4 4/4 dirs verified natively present & byte-identical across .130 donor/R4P8/R4P10-r5 (zero BSP gap)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scratch", default=str(Path.home() / ".cache/paeonia-tmp/p14_ut_r3p1_gap4"))
    ap.add_argument("--selinux-dir", default=str(DEFAULT_SELINUX_DIR))
    ap.add_argument("--secilc", default=str(DEFAULT_SECILC))
    ap.add_argument("--avtab-query", default=str(DEFAULT_AVTAB_QUERY))
    ap.add_argument("--dump-erofs", default=str(DEFAULT_DUMP_EROFS))
    ap.add_argument("--work-dir", default=str(DEFAULT_WORK))
    ap.add_argument("--require-secilc", action="store_true")
    args = ap.parse_args()

    scratch = Path(args.scratch)
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        stmts = test_static_and_wiring()
        se_dir = Path(args.selinux_dir)
        secilc = Path(args.secilc)
        avq = Path(args.avtab_query)
        if args.require_secilc or (se_dir.is_dir() and secilc.is_file() and avq.is_file()):
            test_secilc_and_negative_controls(scratch, se_dir, secilc, avq, stmts)
        else:
            print("SKIP T2/T3: .130 secilc35/avtab_query assets not present locally")
        test_gap4_stock_parity(Path(args.work_dir), Path(args.dump_erofs), se_dir, avq)
        print(f"P14_R3P1_CIL_AND_GAP4_SUITE=PASS checks={CHECKS}")
    finally:
        if scratch.exists():
            shutil.rmtree(scratch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
