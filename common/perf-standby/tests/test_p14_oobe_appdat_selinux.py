#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline P1-4 verification suite for OOBE least-privilege appdat-RO domains & CLI EACCES semantics.

Verifies:
  1. Static parity of init.dijun.power_perf.cfg, selinux_delta_00c_services.cil,
     build_00c_configs_and_overlay.py, and vendor/enforcing file_contexts.
  2. Strict least-privilege CIL invariants on dijun_oobe_prefs & dijun_oobe_guard
     (RO appdat, zero appdat write, zero unlabeled, zero sh_exec, zero mlstrustedsubject,
     zero KILL/proc/normal_hap on dijun_oobe_prefs).
  3. Standalone CLI positive + ENOENT + EACCES E2E execution for dijun_oobe_prefs_sync
     and dijun_oobe_datashare_guard under isolated scratch root (zero host side effects).
  4. Real .130 secilc35 Retail+Dev compilation (neverallow delta strictly +0/+0, R1==R2)
     and libsepol avtab_query positive (ALLOW) + negative (DENY) matrix when --selinux-dir
     is provided or default extracted .130 CILs exist.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
CFG00C = BSP_ROOT / "bsp/perf-standby/configs/00c"
BUILD_00C = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
POWER_CFG = CFG00C / "init.dijun.power_perf.cfg"
CIL_00C = CFG00C / "selinux_delta_00c_services.cil"
FC_GUARD = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/file_contexts"
FC_MOD12 = BSP_ROOT / "bsp/security-codesign/selinux-audit/cil/vendor_file_contexts.mod12p23.delta"
SRC_DIR = BSP_ROOT / "bsp/perf-standby/src/init_sh"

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

CHECKS = 0


def ok(msg: str) -> None:
    global CHECKS
    CHECKS += 1
    print(f"PASS [{CHECKS}]: {msg}", flush=True)


def extract_section10(cil_text: str) -> str:
    marker = ";; Section 10: Dedicated Least-Privilege .130 OOBE Appdat-RO Domains (P1-4)"
    idx = cil_text.find(marker)
    assert idx >= 0, "Missing Section 10 OOBE domains block in selinux_delta_00c_services.cil"
    return cil_text[idx:].strip() + "\n"


def test_static_config_and_cil_invariants(scratch: Path) -> str:
    cfg = json.loads(POWER_CFG.read_text(encoding="utf-8"))
    svcs = {s["name"]: s for s in cfg["services"]}
    jobs = {j["name"]: j["cmds"] for j in cfg["jobs"]}

    pfs = jobs["post-fs-data"]
    assert "mkdir /data/vendor/dijun 0775 root system" in pfs
    assert "chown root system /data/vendor/dijun" in pfs
    assert "chmod 0775 /data/vendor/dijun" in pfs
    assert "restorecon /data/vendor/dijun" not in pfs
    assert pfs.index("mkdir /data/vendor/dijun 0775 root system") < pfs.index("start dijun_oobe_prefs_sync")
    assert pfs.index("chown root system /data/vendor/dijun") < pfs.index("start dijun_oobe_prefs_sync")
    assert pfs.index("chmod 0775 /data/vendor/dijun") < pfs.index("start dijun_oobe_prefs_sync")
    assert "start dijun_oobe_datashare_guard" in jobs["boot"]

    ps = svcs["dijun_oobe_prefs_sync"]
    assert ps["secon"] == "u:r:dijun_oobe_prefs:s0"
    assert ps["caps"] == ["DAC_OVERRIDE", "DAC_READ_SEARCH", "CHOWN"]
    assert ps["uid"] == "root" and ps["once"] == 1 and ps["disabled"] == 1

    dg = svcs["dijun_oobe_datashare_guard"]
    assert dg["secon"] == "u:r:dijun_oobe_guard:s0"
    assert dg["caps"] == ["DAC_OVERRIDE", "DAC_READ_SEARCH", "CHOWN", "KILL"]
    assert dg["uid"] == "root" and dg["once"] == 1 and dg["disabled"] == 1
    for forbidden_cap in ("SETUID", "SETGID", "SYS_ADMIN", "NET_ADMIN", "SYS_MODULE", "SYS_PTRACE"):
        assert forbidden_cap not in ps["caps"], f"Forbidden cap {forbidden_cap} in dijun_oobe_prefs_sync"
        assert forbidden_cap not in dg["caps"], f"Forbidden cap {forbidden_cap} in dijun_oobe_datashare_guard"

    # Parity with build_00c_configs_and_overlay.py
    spec = importlib.util.spec_from_file_location("p14_build_00c", BUILD_00C)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    sb_cfg = scratch / "b00c_cfg"
    sb_out = scratch / "b00c_out"
    sb_cfg.mkdir(parents=True, exist_ok=True)
    sb_out.mkdir(parents=True, exist_ok=True)
    mod.CFG00C_DIR = str(sb_cfg)
    mod.OUT_DIR = str(sb_out)
    mod.build_init_configs()
    mod.build_selinux_delta_00c()
    assert (sb_cfg / "init.dijun.power_perf.cfg").read_bytes() == POWER_CFG.read_bytes()
    assert (sb_cfg / "selinux_delta_00c_services.cil").read_bytes() == CIL_00C.read_bytes()

    # File contexts parity across all 3 sources
    b00_txt = BUILD_00C.read_text(encoding="utf-8")
    assert "/vendor/bin/dijun_oobe_prefs_sync    u:object_r:dijun_oobe_prefs_exec:s0" in b00_txt
    assert "/vendor/bin/dijun_oobe_datashare_guard    u:object_r:dijun_oobe_guard_exec:s0" in b00_txt
    for fc_path in (FC_GUARD, FC_MOD12):
        fc_txt = fc_path.read_text(encoding="utf-8")
        assert re.search(r"^/vendor/bin/dijun_oobe_prefs_sync\s+u:object_r:dijun_oobe_prefs_exec:s0$", fc_txt, re.M), fc_path
        assert re.search(r"^/vendor/bin/dijun_oobe_datashare_guard\s+u:object_r:dijun_oobe_guard_exec:s0$", fc_txt, re.M), fc_path

    # CIL Section 10 strict least-privilege static audit
    cil_txt = CIL_00C.read_text(encoding="utf-8")
    assert "\u00b7" not in cil_txt
    sec10 = extract_section10(cil_txt)
    active = [ln.strip() for ln in sec10.splitlines() if ln.strip() and not ln.lstrip().startswith(";")]
    assert len(active) == len(set(active)), "Duplicate active CIL statements in Section 10"
    for ln in active:
        assert "unlabeled" not in ln, f"Forbidden unlabeled rule: {ln}"
        assert "sh_exec" not in ln, f"Forbidden sh_exec rule: {ln}"
        assert "mlstrustedsubject" not in ln, f"Forbidden mlstrustedsubject: {ln}"
        assert "typepermissive" not in ln, f"Forbidden typepermissive: {ln}"
        assert "typealias" not in ln, f"Forbidden typealias: {ln}"
        if "appdat_40" in ln:
            for bad_perm in ("write", "create", "unlink", "rename", "setattr", "append", "add_name", "remove_name"):
                assert not re.search(rf"\b{bad_perm}\b", ln), f"Forbidden appdat write perm {bad_perm}: {ln}"
        if ln.startswith("(allow dijun_oobe_prefs "):
            assert "normal_hap_40" not in ln and "proc_file_40" not in ln, f"Over-privileged dijun_oobe_prefs rule: {ln}"
            assert not re.search(r"\bkill\b", ln), f"dijun_oobe_prefs must not have kill: {ln}"

    ok("T1: Static cfg/CIL/file_contexts parity & least-privilege invariants PASS")
    return sec10


def test_standalone_cli_e2e(scratch: Path) -> None:
    bin_dir = scratch / "cli_bins"
    bin_dir.mkdir(parents=True, exist_ok=True)
    prefs_bin = bin_dir / "dijun_oobe_prefs_sync"
    guard_bin = bin_dir / "dijun_oobe_datashare_guard"
    for src_name, out_bin in (
        ("dijun_oobe_prefs_sync.c", prefs_bin),
        ("dijun_oobe_datashare_guard.c", guard_bin),
    ):
        subprocess.run(
            ["clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             str(SRC_DIR / src_name), "-ldl", "-lpthread", "-o", str(out_bin)],
            check=True,
        )

    # 1. Clean ENOENT empty /data -> rc=0, PASS, access_denied=0
    empty_root = scratch / "cli_empty"
    (empty_root / "data").mkdir(parents=True, exist_ok=True)
    r_p0 = subprocess.run([str(prefs_bin), "--root", str(empty_root)], capture_output=True, text=True, check=True)
    assert "DIJUN_OOBE_PREFS_SYNC=PASS" in r_p0.stdout and "oobe_done=0" in r_p0.stdout and "access_denied=0" in r_p0.stdout
    r_g0 = subprocess.run([str(guard_bin), "--root", str(empty_root), "--watch-sec", "0"], capture_output=True, text=True, check=True)
    assert "DIJUN_OOBE_GUARD=PASS" in r_g0.stdout and "meta=waiting_settingsdata_db" in r_g0.stdout and "access_denied=0" in r_g0.stdout

    # 2. Populated OOBE-done DB + SceneBoard pref + broken meta + mock proc
    root = scratch / "cli_live"
    dr = root / "data"
    sd_pkg = dr / "app/el1/0/database/com.ohos.settingsdata"
    sdb = sd_pkg / "entry/rdb/settingsdata.db"
    sdb.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(sdb))
    conn.execute("CREATE TABLE SETTINGSDATA (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);")
    conn.execute("CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);")
    conn.execute("INSERT INTO SETTINGSDATA (KEYWORD, VALUE) VALUES ('device_provisioned', '1');")
    conn.execute("INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('user_setup_complete', '1');")
    conn.commit()
    conn.close()

    sb_pref = dr / "app/el1/0/base/com.ohos.sceneboard/preferences/OobePreferences_OobeManager"
    sb_pref.parent.mkdir(parents=True, exist_ok=True)
    sb_pref.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n<preferences version="1.0">\n'
        '    <string key="device_provisioned">0</string>\n</preferences>\n',
        encoding="utf-8",
    )

    mdb = dr / "service/el1/public/database/distributeddata/meta/aa/single_ver/main/gen_natural_store.db"
    mdb.parent.mkdir(parents=True, exist_ok=True)
    mconn = sqlite3.connect(str(mdb))
    mconn.execute("CREATE TABLE sync_data (key BLOB PRIMARY KEY, value BLOB, flag INTEGER);")
    mconn.execute("INSERT INTO sync_data VALUES (CAST('KvStoreMetaData###other' AS BLOB), X'7B7D', 0);")
    mconn.commit()
    mconn.close()

    mock_proc = scratch / "cli_proc"
    (mock_proc / "6160").mkdir(parents=True, exist_ok=True)
    (mock_proc / "6160/cmdline").write_bytes(b"com.ohos.settingsdata\x00")

    if os.geteuid() != 0:
        os.chmod(sd_pkg, 0o000)
        try:
            r_pe = subprocess.run([str(prefs_bin), "--root", str(root)], capture_output=True, text=True)
            assert r_pe.returncode == 1 and "DIJUN_OOBE_PREFS_SYNC=FAIL_EACCES" in r_pe.stdout and "access_denied=1" in r_pe.stdout
            r_ge = subprocess.run(
                [str(guard_bin), "--root", str(root), "--proc-root", str(mock_proc),
                 "--watch-sec", "0", "--no-sdb-heal-sec", "0", "--no-real-kill"],
                capture_output=True, text=True,
            )
            assert r_ge.returncode == 1 and "DIJUN_OOBE_GUARD=FAIL_EACCES" in r_ge.stdout
            assert "meta=access_denied_settingsdata" in r_ge.stdout and "restarts=0" in r_ge.stdout
        finally:
            os.chmod(sd_pkg, 0o755)

    # Normal run after permission intact
    r_pok = subprocess.run([str(prefs_bin), "--root", str(root)], capture_output=True, text=True, check=True)
    assert "DIJUN_OOBE_PREFS_SYNC=PASS" in r_pok.stdout and "oobe_done=1" in r_pok.stdout and "prefs_synced=1" in r_pok.stdout
    assert '<string key="device_provisioned">1</string>' in sb_pref.read_text(encoding="utf-8")
    r_gok = subprocess.run(
        [str(guard_bin), "--root", str(root), "--proc-root", str(mock_proc),
         "--watch-sec", "0", "--no-sdb-heal-sec", "0", "--no-real-kill"],
        capture_output=True, text=True, check=True,
    )
    assert "DIJUN_OOBE_GUARD=PASS" in r_gok.stdout and "meta=restarted_settingsdata" in r_gok.stdout and "restarts=1" in r_gok.stdout

    # 3. Snapshot dir symlink (ELOOP) fail-closed with restarts=0
    snap_dir = dr / "vendor/dijun"
    snap_outside = scratch / "cli_snap_outside"
    snap_outside.mkdir(parents=True, exist_ok=True)
    for child in list(snap_dir.iterdir()):
        child.unlink()
    snap_dir.rmdir()
    os.symlink(str(snap_outside), str(snap_dir))
    try:
        r_psym = subprocess.run([str(prefs_bin), "--root", str(root)], capture_output=True, text=True)
        assert r_psym.returncode == 1 and "DIJUN_OOBE_PREFS_SYNC=FAIL" in r_psym.stdout and re.search(r"symlinks_rejected=[1-9]", r_psym.stdout)
        r_gsym = subprocess.run(
            [str(guard_bin), "--root", str(root), "--proc-root", str(mock_proc),
             "--watch-sec", "0", "--no-sdb-heal-sec", "0", "--no-real-kill"],
            capture_output=True, text=True,
        )
        assert r_gsym.returncode == 1 and "DIJUN_OOBE_GUARD=FAIL" in r_gsym.stdout
        assert "meta=snap_error_settingsdata" in r_gsym.stdout and "restarts=0" in r_gsym.stdout and re.search(r"symlinks_rejected=[1-9]", r_gsym.stdout)
    finally:
        snap_dir.unlink()
        snap_dir.mkdir(parents=True, exist_ok=True)

    # 4. Readable main meta DB (stale broken) + chmod 000 -wal (holding healthy row) -> FAIL_EACCES, restarts=0
    if os.geteuid() != 0:
        mconn_w = sqlite3.connect(str(mdb))
        mconn_w.execute("PRAGMA journal_mode=WAL;")
        mconn_w.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        mconn_w.execute("PRAGMA wal_autocheckpoint=0;")
        mconn_w.execute("INSERT INTO sync_data VALUES (CAST('KvStoreMetaData###d0###0###default###com.ohos.settingsdata###settingsdata' AS BLOB), X'7B7D', 0);")
        mconn_w.commit()
        mdb_wal = Path(str(mdb) + "-wal")
        assert mdb_wal.is_file() and mdb_wal.stat().st_size > 0
        os.chmod(mdb_wal, 0o000)
        try:
            r_gw = subprocess.run(
                [str(guard_bin), "--root", str(root), "--proc-root", str(mock_proc),
                 "--watch-sec", "0", "--no-sdb-heal-sec", "0", "--no-real-kill"],
                capture_output=True, text=True,
            )
            assert r_gw.returncode == 1 and "DIJUN_OOBE_GUARD=FAIL_EACCES" in r_gw.stdout
            assert "meta=access_denied_meta" in r_gw.stdout and "restarts=0" in r_gw.stdout
        finally:
            os.chmod(mdb_wal, 0o644)
            mconn_w.close()

    ok("T2: Standalone CLI binaries (-Wall -Wextra -Werror) ENOENT / EACCES / symlink-snap / WAL-EACCES / PASS E2E verified")


def test_real_130_secilc_and_avtab(scratch: Path, selinux_dir: Path, secilc: Path, avq: Path, sec10: str) -> None:
    req_files = [
        "system.cil", "system_common.cil", "system_developer.cil",
        "compatible_40.cil", "compatible_dev_40.cil",
        "public.cil", "public_common.cil", "public_developer.cil",
        "vendor.cil", "vendor_common.cil", "vendor_developer.cil",
    ]
    for fn in req_files:
        assert (selinux_dir / fn).is_file(), f"Missing .130 CIL: {selinux_dir / fn}"
    assert secilc.is_file(), f"Missing secilc35: {secilc}"
    assert avq.is_file(), f"Missing avtab_query: {avq}"

    se_work = scratch / "se_130"
    se_work.mkdir(parents=True, exist_ok=True)
    vc_base = selinux_dir / "vendor_common.cil"
    vc_patched = se_work / "vendor_common_with_oobe.cil"
    vc_patched.write_text(vc_base.read_text(encoding="utf-8").rstrip() + "\n\n" + sec10, encoding="utf-8")

    retail_base = [
        selinux_dir / "system.cil", selinux_dir / "system_common.cil",
        selinux_dir / "compatible_40.cil", selinux_dir / "public.cil",
        selinux_dir / "public_common.cil", selinux_dir / "vendor.cil", vc_base,
    ]
    retail_patch = retail_base[:-1] + [vc_patched]
    dev_base = [
        selinux_dir / "system_common.cil", selinux_dir / "system_developer.cil",
        selinux_dir / "compatible_dev_40.cil", selinux_dir / "public.cil",
        selinux_dir / "public_common.cil", selinux_dir / "public_developer.cil",
        selinux_dir / "vendor.cil", selinux_dir / "vendor_developer.cil", vc_base,
    ]
    dev_patch = dev_base[:-1] + [vc_patched]

    def run_na(cils: list[Path]) -> tuple[int, int]:
        cmd = [str(secilc), "-m", "-M", "true", "-G", "-O", "-c", "31", "-U", "deny", "-o", "/dev/null", "-f", "/dev/null"] + [str(x) for x in cils]
        p = subprocess.run(cmd, capture_output=True, text=True)
        out = p.stdout + "\n" + p.stderr
        return out.count("neverallow check failed"), out.count("neverallowxperm check failed")

    def run_compile(cils: list[Path], out_bin: Path) -> str:
        cmd = [str(secilc), "-m", "-M", "true", "-G", "-N", "-D", "-O", "-c", "31", "-U", "deny", "-o", str(out_bin), "-f", "/dev/null"] + [str(x) for x in cils]
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        return hashlib.sha256(out_bin.read_bytes()).hexdigest()

    r1_bin = se_work / "policy_oobe_r1.31"
    r2_bin = se_work / "policy_oobe_r2.31"
    d1_bin = se_work / "dev_policy_oobe_r1.31"
    with ThreadPoolExecutor(max_workers=6) as ex:
        f_rb = ex.submit(run_na, retail_base)
        f_rp = ex.submit(run_na, retail_patch)
        f_db = ex.submit(run_na, dev_base)
        f_dp = ex.submit(run_na, dev_patch)
        f_r1 = ex.submit(run_compile, retail_patch, r1_bin)
        f_r2 = ex.submit(run_compile, retail_patch, r2_bin)
        f_d1 = ex.submit(run_compile, dev_patch, d1_bin)
        rb_na, rb_nx = f_rb.result()
        rp_na, rp_nx = f_rp.result()
        db_na, db_nx = f_db.result()
        dp_na, dp_nx = f_dp.result()
        h1 = f_r1.result()
        h2 = f_r2.result()
        hd1 = f_d1.result()

    assert (rp_na, rp_nx) == (rb_na, rb_nx), f"Retail neverallow drift: base=({rb_na},{rb_nx}) patch=({rp_na},{rp_nx})"
    assert (dp_na, dp_nx) == (db_na, db_nx), f"Dev neverallow drift: base=({db_na},{db_nx}) patch=({dp_na},{dp_nx})"
    assert h1 == h2 and r1_bin.stat().st_size > 1_000_000 and d1_bin.stat().st_size > 1_000_000
    print(f"  [.130 secilc35 Retail] base_NA={rb_na}/{rb_nx} patch_NA={rp_na}/{rp_nx} (+0/+0) R1==R2 sha={h1[:16]} size={r1_bin.stat().st_size}")
    print(f"  [.130 secilc35 Dev   ] base_NA={db_na}/{db_nx} patch_NA={dp_na}/{dp_nx} (+0/+0) sha={hd1[:16]} size={d1_bin.stat().st_size}")
    ok("T3: Real .130 secilc35 Retail & Dev neverallow delta strictly +0/+0, R1==R2")

    # Full positive (ALLOW) and negative (DENY) avtab_query matrix on compiled .130 policy.31
    expectations: list[tuple[str, str]] = [
        # Type & transition verification
        ("HAS_TYPE dijun_oobe_prefs", "YES"),
        ("HAS_TYPE dijun_oobe_prefs_exec", "YES"),
        ("HAS_TYPE dijun_oobe_guard", "YES"),
        ("HAS_TYPE dijun_oobe_guard_exec", "YES"),
        ("T init dijun_oobe_prefs_exec process dijun_oobe_prefs", "TRANS_OK"),
        ("T init dijun_oobe_guard_exec process dijun_oobe_guard", "TRANS_OK"),
        # Positive ALLOW matrix - dijun_oobe_prefs
        ("Q init dijun_oobe_prefs_exec file execute", "ALLOW"),
        ("Q init dijun_oobe_prefs process transition", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_oobe_prefs_exec file entrypoint", "ALLOW"),
        ("Q dijun_oobe_prefs appdat dir search", "ALLOW"),
        ("Q dijun_oobe_prefs appdat dir read", "ALLOW"),
        ("Q dijun_oobe_prefs appdat file open", "ALLOW"),
        ("Q dijun_oobe_prefs appdat file read", "ALLOW"),
        ("Q dijun_oobe_prefs data_app_el1_database_file dir search", "ALLOW"),
        ("Q dijun_oobe_prefs data_app_el1_database_file file read", "ALLOW"),
        ("Q dijun_oobe_prefs data_app_el1_file dir search", "ALLOW"),
        ("Q dijun_oobe_prefs data_service_el1_file dir search", "ALLOW"),
        ("Q dijun_oobe_prefs data_service_el1_file file read", "ALLOW"),
        ("Q dijun_oobe_prefs sceneboard_hap_data_file dir add_name", "ALLOW"),
        ("Q dijun_oobe_prefs sceneboard_hap_data_file dir remove_name", "ALLOW"),
        ("Q dijun_oobe_prefs sceneboard_hap_data_file file create", "ALLOW"),
        ("Q dijun_oobe_prefs sceneboard_hap_data_file file write", "ALLOW"),
        ("Q dijun_oobe_prefs sceneboard_hap_data_file file rename", "ALLOW"),
        ("Q dijun_oobe_prefs sceneboard_hap_data_file file setattr", "ALLOW"),
        ("Q dijun_oobe_prefs sceneboard_hap_data_file file unlink", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_sidecar_data_file dir create", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_sidecar_data_file dir rmdir", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_sidecar_data_file file write", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_sidecar_data_file file map", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_sidecar_data_file file lock", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_sidecar_data_file file ioctl 0xf546", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_sidecar_data_file file ioctl 0xf547", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_sidecar_data_file file ioctl 0xf50c", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_sidecar_data_file file ioctl 0x5413", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_oobe_prefs capability chown", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_oobe_prefs capability dac_override", "ALLOW"),
        ("Q dijun_oobe_prefs dijun_oobe_prefs capability dac_read_search", "ALLOW"),
        ("Q dijun_oobe_prefs rootfs dir search", "ALLOW"),
        ("Q dijun_oobe_prefs system_lib_file file map", "ALLOW"),
        # Positive ALLOW matrix - dijun_oobe_guard
        ("Q init dijun_oobe_guard_exec file execute", "ALLOW"),
        ("Q init dijun_oobe_guard process transition", "ALLOW"),
        ("Q dijun_oobe_guard dijun_oobe_guard_exec file entrypoint", "ALLOW"),
        ("Q dijun_oobe_guard appdat dir search", "ALLOW"),
        ("Q dijun_oobe_guard appdat file read", "ALLOW"),
        ("Q dijun_oobe_guard data_service_el1_file dir read", "ALLOW"),
        ("Q dijun_oobe_guard data_service_el1_file file read", "ALLOW"),
        ("Q dijun_oobe_guard sceneboard_hap_data_file file write", "ALLOW"),
        ("Q dijun_oobe_guard sceneboard_hap_data_file file setattr", "ALLOW"),
        ("Q dijun_oobe_guard dijun_sidecar_data_file dir rmdir", "ALLOW"),
        ("Q dijun_oobe_guard dijun_sidecar_data_file file ioctl 0xf546", "ALLOW"),
        ("Q dijun_oobe_guard proc_file dir read", "ALLOW"),
        ("Q dijun_oobe_guard proc_file file read", "ALLOW"),
        ("Q dijun_oobe_guard normal_hap dir search", "ALLOW"),
        ("Q dijun_oobe_guard normal_hap file read", "ALLOW"),
        ("Q dijun_oobe_guard normal_hap process signal", "ALLOW"),
        ("Q dijun_oobe_guard dijun_oobe_guard capability chown", "ALLOW"),
        ("Q dijun_oobe_guard dijun_oobe_guard capability dac_override", "ALLOW"),
        ("Q dijun_oobe_guard dijun_oobe_guard capability dac_read_search", "ALLOW"),
        ("Q dijun_oobe_guard dijun_oobe_guard capability kill", "ALLOW"),
        # Negative DENY matrix - strict least-privilege isolation
        ("Q dijun_oobe_prefs appdat file write", "DENY"),
        ("Q dijun_oobe_prefs appdat file create", "DENY"),
        ("Q dijun_oobe_prefs appdat file unlink", "DENY"),
        ("Q dijun_oobe_prefs appdat file setattr", "DENY"),
        ("Q dijun_oobe_prefs appdat dir add_name", "DENY"),
        ("Q dijun_oobe_guard appdat file write", "DENY"),
        ("Q dijun_oobe_guard appdat file create", "DENY"),
        ("Q dijun_oobe_guard appdat file unlink", "DENY"),
        ("Q dijun_oobe_guard appdat file setattr", "DENY"),
        ("Q dijun_oobe_guard appdat dir add_name", "DENY"),
        ("Q dijun_oobe_prefs data_app_el1_file file write", "DENY"),
        ("Q dijun_oobe_guard data_app_el1_file file write", "DENY"),
        ("Q dijun_oobe_prefs data_service_el1_file file write", "DENY"),
        ("Q dijun_oobe_guard data_service_el1_file file write", "DENY"),
        ("Q dijun_oobe_prefs data_vendor dir add_name", "DENY"),
        ("Q dijun_oobe_guard data_vendor dir add_name", "DENY"),
        ("Q dijun_oobe_prefs normal_hap process signal", "DENY"),
        ("Q dijun_oobe_prefs proc_file dir read", "DENY"),
        ("Q dijun_oobe_prefs dijun_oobe_prefs capability kill", "DENY"),
        ("Q dijun_oobe_prefs dijun_oobe_prefs capability setuid", "DENY"),
        ("Q dijun_oobe_prefs dijun_oobe_prefs capability setgid", "DENY"),
        ("Q dijun_oobe_prefs dijun_oobe_prefs capability sys_admin", "DENY"),
        ("Q dijun_oobe_prefs dijun_oobe_prefs capability net_admin", "DENY"),
        ("Q dijun_oobe_guard dijun_oobe_guard capability setuid", "DENY"),
        ("Q dijun_oobe_guard dijun_oobe_guard capability setgid", "DENY"),
        ("Q dijun_oobe_guard dijun_oobe_guard capability sys_admin", "DENY"),
        ("Q dijun_oobe_guard dijun_oobe_guard capability net_admin", "DENY"),
        ("Q dijun_oobe_guard system_core_hap process signal", "DENY"),
        ("Q dijun_oobe_guard system_basic_hap process signal", "DENY"),
        ("Q dijun_oobe_guard sceneboard_hap process signal", "DENY"),
        ("Q dijun_oobe_prefs sh_exec file execute", "DENY"),
        ("Q dijun_oobe_guard sh_exec file execute", "DENY"),
        ("Q dijun_oobe_prefs unlabeled dir getattr", "DENY"),
        ("Q dijun_oobe_guard unlabeled dir getattr", "DENY"),
        ("Q dijun_oobe_prefs selinuxfs file write", "DENY"),
        ("Q dijun_oobe_guard selinuxfs file write", "DENY"),
        ("Q dijun_oobe_prefs kernel security setenforce", "DENY"),
        ("Q dijun_oobe_guard kernel security setenforce", "DENY"),
        ("Q dijun_oobe_prefs bms_db_file file write", "DENY"),
        ("Q dijun_oobe_guard bms_db_file file write", "DENY"),
        ("Q dijun_oobe_prefs account_data_file file read", "DENY"),
        ("Q dijun_oobe_guard account_data_file file read", "DENY"),
        ("Q dijun_oobe_prefs account_data_file file write", "DENY"),
        ("Q dijun_oobe_guard account_data_file file write", "DENY"),
        # Preserved dijun_init_sh isolation (zero over-privilege leakage back into dijun_init_sh)
        ("Q dijun_init_sh appdat file read", "DENY"),
        ("Q dijun_init_sh sceneboard_hap_data_file file write", "DENY"),
        ("Q dijun_init_sh sh_exec file execute", "DENY"),
        ("Q dijun_init_sh dijun_init_sh capability dac_override", "DENY"),
    ]
    q_input = "\n".join(q for q, _ in expectations) + "\n"
    p = subprocess.run([str(avq), str(r1_bin)], input=q_input, text=True, capture_output=True, check=True)
    lines = p.stdout.splitlines()
    assert len(lines) == len(expectations), f"avtab_query line mismatch: {len(lines)} vs {len(expectations)}"
    allow_cnt = 0
    deny_cnt = 0
    for (q, want), got in zip(expectations, lines):
        head = got.split()[0] if got.split() else ""
        assert head == want, f"avtab mismatch for `{q}`: want={want} got={got!r}"
        if want == "ALLOW":
            allow_cnt += 1
        elif want == "DENY":
            deny_cnt += 1
    ok(f"T4: Real .130 avtab_query matrix PASS (total={len(expectations)} allow={allow_cnt} deny={deny_cnt})")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scratch", default=str(Path.home() / ".cache/paeonia-tmp/p14_ut_oobe_appdat"))
    ap.add_argument("--selinux-dir", default=str(DEFAULT_SELINUX_DIR))
    ap.add_argument("--secilc", default=str(DEFAULT_SECILC))
    ap.add_argument("--avtab-query", default=str(DEFAULT_AVTAB_QUERY))
    ap.add_argument("--require-secilc", action="store_true")
    args = ap.parse_args()

    scratch = Path(args.scratch)
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        sec10 = test_static_config_and_cil_invariants(scratch)
        test_standalone_cli_e2e(scratch)
        se_dir = Path(args.selinux_dir)
        secilc = Path(args.secilc)
        avq = Path(args.avtab_query)
        if args.require_secilc or (se_dir.is_dir() and secilc.is_file() and avq.is_file()):
            test_real_130_secilc_and_avtab(scratch, se_dir, secilc, avq, sec10)
        else:
            print("SKIP: .130 secilc35/avtab_query assets not present locally (pass --require-secilc to fail)")
        print(f"P14_OOBE_APPDAT_SELINUX_SUITE=PASS checks={CHECKS}")
    finally:
        if scratch.exists():
            shutil.rmtree(scratch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
