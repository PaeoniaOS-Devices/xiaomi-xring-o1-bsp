#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Comprehensive offline verification suite for Alpha #08 / #07 / #02.4 / 00.C1 / MLD fixes."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True


def _resolve_ws_root() -> Path:
    cur = Path(__file__).resolve()
    for anc in cur.parents:
        if (anc / "AGENTS.md").is_file() and (anc / "outputs").is_dir() and (anc / "src").is_dir():
            return anc
    raise RuntimeError(f"Cannot locate workspace root above {cur}")


WS_ROOT = _resolve_ws_root()
BSP_ROOT = Path(__file__).resolve().parents[3]
CFG00C = BSP_ROOT / "bsp/perf-standby/configs/00c"
BUILD_00C = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
LOC_PARA = BSP_ROOT / "bsp/peripherals/gnss-sensors/configs/location.para"
MOD07_CIL = BSP_ROOT / "bsp/peripherals/gnss-sensors/configs/selinux_delta_mod07.cil"
MOD08_CIL = CFG00C / "selinux_delta_mod08_bio_fscrypt.cil"
MOD12_R3_CIL = CFG00C / "selinux_delta_mod12_r3_avc.cil"
CIL_00C = CFG00C / "selinux_delta_00c_services.cil"
LOC_SEED_SH = BSP_ROOT / "bsp/peripherals/gnss-sensors/scripts/dijun_loc_el2_seed_idempotent.sh"
AOD_SEED_SH = BSP_ROOT / "bsp/perf-standby/scripts/dijun_onemirror_aod_seed.sh"
FP_BRIDGE_C = BSP_ROOT / "bsp/security-codesign/fingerprint-vdi/dijun_fp_sidecar_bridge.c"
SEC_BRIDGE_C = BSP_ROOT / "bsp/security-codesign/huks-mitee/sec_bridge/dijun_sec_fp_bridge.c"
SIDECAR_WAIT_C = BSP_ROOT / "bsp/perf-standby/src/dijun_sidecar_wait.c"
KMOD_LOADER_C = BSP_ROOT / "bsp/perf-standby/src/dijun_kmod_loader.c"
SANDBOX_REPO = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/appdata-sandbox.json"
DUMP_EROFS = Path(os.environ.get("DIJUN_DUMP_EROFS", str(WS_ROOT / "tools/erofs-utils-1.9.4/dump.erofs")))
SYS_IMG_MOD06 = Path(os.environ.get(
    "DIJUN_SYS_IMG",
    str(WS_ROOT / "local-build/mod06-pack-20261205/system_b/system_b_mod06_fastdev.img"),
))
VEN_IMG_MOD06 = Path(os.environ.get(
    "DIJUN_VEN_IMG",
    str(WS_ROOT / "local-build/mod06-pack-20261205/vendor_b/vendor_b_mod06_fastdev.img"),
))
SECILC = Path.home() / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"

checks = 0


def ok(msg: str) -> None:
    global checks
    checks += 1
    print(f"PASS [{checks}]: {msg}", flush=True)


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_build_00c():
    spec = importlib.util.spec_from_file_location("alpha_build_00c", BUILD_00C)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_toybox_sh_hygiene(p: Path) -> None:
    raw = p.read_bytes()
    assert b"\r" not in raw, f"CRLF in {p}"
    assert b"\x00" not in raw, f"NUL in {p}"
    txt = raw.decode("utf-8")
    assert "\u00b7" not in txt, f"Forbidden U+00B7 in {p}"
    assert txt.startswith("#!/bin/sh\n"), f"{p} must start with #!/bin/sh"
    assert os.access(p, os.X_OK), f"{p} must be executable (0755)"
    code = "\n".join(ln for ln in txt.splitlines() if not ln.lstrip().startswith("#"))
    forbidden = [
        (r"\btr\b", "tr"),
        (r"\bawk\b", "awk"),
        (r"\bsed\b", "sed"),
        (r"grep\b[^\n]*\\\|", "grep \\|"),
        (r"<<-?\s*['\"]?[A-Za-z_]", "heredoc <<EOF"),
        (r"(?:^|[;&|]\s*)\[\[\s", "bash [[ ]]"),
        (r"^\s*local\s+", "non-POSIX local"),
        (r"^\s*function\s+\w+", "bash function"),
        (r"set\s+-[^\n]*o\s+pipefail", "bash pipefail"),
        (r"\brm\s+-rf\b", "recursive-remove"),
    ]
    for pat, label in forbidden:
        assert not re.search(pat, code, re.M), f"{p.name}: forbidden toybox pattern {label!r}"
    r = subprocess.run(["/bin/sh", "-n", str(p)], capture_output=True, text=True)
    assert r.returncode == 0, f"sh -n failed on {p}: {r.stderr}"


def make_settings_db(db_path: Path, tables: dict[str, dict[str, str]], wal: bool = True, key_col: str = "KEYWORD") -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        if wal:
            conn.execute("PRAGMA journal_mode=WAL;")
        for tname, kvs in tables.items():
            conn.execute(
                f"CREATE TABLE {tname} (ID INTEGER PRIMARY KEY AUTOINCREMENT, {key_col} TEXT NOT NULL, VALUE TEXT);"
            )
            for k, v in kvs.items():
                conn.execute(f"INSERT INTO {tname} ({key_col}, VALUE) VALUES (?, ?);", (k, v))
        conn.commit()
    finally:
        conn.close()


def read_settings_kv(db_path: Path, table: str, key: str, key_col: str = "KEYWORD") -> str | None:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        cur = conn.execute(f"SELECT VALUE FROM {table} WHERE {key_col}=? LIMIT 1;", (key,))
        row = cur.fetchone()
        return row[0] if row is not None else None
    finally:
        conn.close()


def test_mod08_uid_so_peercred_and_socket(scratch: Path) -> None:
    sec_fp_path = CFG00C / "init.dijun.security_fp.cfg"
    sec_fp = json.loads(sec_fp_path.read_text(encoding="utf-8"))
    svcs = {s["name"]: s for s in sec_fp["services"]}
    fod = svcs["dijun_fod_touch_bridge"]
    assert fod["uid"] == "fingerprint_auth_host", f"Expected uid=fingerprint_auth_host, got {fod['uid']!r}"
    for g in ("system", "fingerprint_auth_host", "input", "uhid"):
        assert g in fod["gid"], f"Missing gid {g} on dijun_fod_touch_bridge"
    assert fod["secon"] == "u:r:dijun_fod_bridge:s0"
    assert fod.get("caps", []) == [], f"Phase-2 dijun_fod_touch_bridge must have zero DAC_OVERRIDE: {fod.get('caps')!r}"
    assert "--diag=/data/vendor/dijun/fod_touch_bridge.log" in fod["path"]
    assert "mkdir /data/vendor/dijun 0775 root system" in (CFG00C / "init.dijun.selinux_audit.cfg").read_text(encoding="utf-8")

    sov = svcs["dijun_sovereign_daemon"]
    assert sov["disabled"] == 1 and sov["start-mode"] == "condition"
    for cfgp in sorted(CFG00C.glob("*.cfg")):
        if cfgp.name == "ueventd.O1_asic.cfg":
            continue
        txt = cfgp.read_text(encoding="utf-8")
        assert "\u00b7" not in txt
        doc = json.loads(txt)
        for j in doc.get("jobs", []):
            for c in j.get("cmds", []):
                assert "dijun_sovereign_daemon" not in c, f"Forbidden start of sovereign daemon in {cfgp.name}: {c}"

    # Verify build_00c sandbox output matches configs/00c byte-for-byte
    sb = scratch / "b00c_sb"
    sb.mkdir(parents=True, exist_ok=True)
    out_sb = scratch / "b00c_out"
    out_sb.mkdir(parents=True, exist_ok=True)
    mod = load_build_00c()
    mod.CFG00C_DIR = str(sb)
    mod.OUT_DIR = str(out_sb)
    cfgs = mod.build_init_configs()
    assert len(cfgs) == 9, f"Expected 9 generated cfgs, got {len(cfgs)}"
    assert "init.dijun.phase1_accept.cfg" not in cfgs
    assert (sb / "init.dijun.security_fp.cfg").read_bytes() == sec_fp_path.read_bytes()
    assert (sb / "init.dijun.connectivity.cfg").read_bytes() == (CFG00C / "init.dijun.connectivity.cfg").read_bytes()
    assert (sb / "init.dijun.power_perf.cfg").read_bytes() == (CFG00C / "init.dijun.power_perf.cfg").read_bytes()
    mod.build_ueventd_and_fstab()
    assert (sb / "fstab.O1_asic").read_bytes() == (CFG00C / "fstab.O1_asic").read_bytes()
    assert (sb / "fstab.O1_asic.cal").read_bytes() == (CFG00C / "fstab.O1_asic.cal").read_bytes()
    data_lines = [
        ln.strip() for ln in (CFG00C / "fstab.O1_asic").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    assert len(data_lines) == 1, f"Expected 1 /data entry in fstab.O1_asic, got {len(data_lines)}"
    dcols = data_lines[0].split()
    assert dcols[1] == "/data" and dcols[2] == "f2fs" and dcols[4] == "wait"
    dopts = dcols[3].split(",")
    assert dopts[0] == "fscrypt=1:aes-256-cts:aes-256-xts" and len(dopts) <= 14
    assert "fscrypt=2" not in dcols[3] and "noload" not in dopts and "discard_unit=segment" in dopts
    for ln in (CFG00C / "fstab.O1_asic.cal").read_text(encoding="utf-8").splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        cols = s.split()
        assert len(cols) >= 5
        assert "noload" in cols[3].split(","), f"fstab.cal col4 missing noload: {ln}"
        assert "noload" not in cols[4].split(","), f"fstab.cal col5 still has noload: {ln}"

    mod.build_selinux_delta_00c()
    assert (sb / "selinux_delta_00c_services.cil").read_bytes() == CIL_00C.read_bytes()

    # Dynamic check of SO_PEERCRED & 0660 socket hardening in fp bridges
    fp_txt = FP_BRIDGE_C.read_text(encoding="utf-8")
    assert "0666" not in fp_txt, "Stale 0666 remains in dijun_fp_sidecar_bridge.c"
    assert "umask(0077)" in fp_txt and "chmod(b->sock_path, 0660)" in fp_txt
    assert "DIJUN_UID_FP_AUTH_HOST" in fp_txt
    assert "sock_lchown_fail" in fp_txt, "Missing lchown failure diagnostic log in dijun_fp_sidecar_bridge.c"
    fp_code = re.sub(r"/\*.*?\*/", "", fp_txt, flags=re.S)
    fp_code = re.sub(r"//[^\n]*", "", fp_code)
    assert not re.search(r"\bfchmod(?:at2?)?\s*\(", fp_code), "Forbidden fchmod call in dijun_fp_sidecar_bridge.c"
    sec_txt = SEC_BRIDGE_C.read_text(encoding="utf-8")
    assert "DIJUN_UID_FP_AUTH_HOST" in sec_txt
    b00_txt = BUILD_00C.read_text(encoding="utf-8")
    assert '"dijun_onemirror_aod_seed"' in b00_txt, "build_00c must stage native C11 dijun_onemirror_aod_seed"
    assert '"dijun_oobe_prefs_sync"' in b00_txt, "build_00c must stage native C11 dijun_oobe_prefs_sync"
    assert '"dijun_oobe_datashare_guard"' in b00_txt, "build_00c must stage native C11 dijun_oobe_datashare_guard"
    assert "/vendor/bin/dijun_onemirror_aod_seed    u:object_r:dijun_init_sh_exec:s0" in b00_txt
    assert "/vendor/bin/dijun_oobe_prefs_sync    u:object_r:dijun_oobe_prefs_exec:s0" in b00_txt
    assert "/vendor/bin/dijun_oobe_datashare_guard    u:object_r:dijun_oobe_guard_exec:s0" in b00_txt
    assert "selinux_delta_mod12_r3_avc.cil" in b00_txt
    assert "elif tok0 not in ven_fc:" not in b00_txt, (
        "build_00c must match exact col0 token (ven_fc_toks) so .sh entries do not shadow native C11 labels!"
    )
    assert "ven_fc_toks" in b00_txt and "elif tok0 not in ven_fc_toks:" in b00_txt
    assert "vendor_b/bin/dijun_loc_el2_seed_idempotent.sh" in b00_txt, "build_00c must stage dijun_loc_el2_seed_idempotent.sh"
    assert "/vendor/bin/dijun_loc_el2_seed_idempotent\\\\.sh" in b00_txt, "build_00c must label dijun_loc_el2_seed_idempotent.sh"
    ok("T1: #08 fod uid=fingerprint_auth_host(1115), build_00c parity+staging, sovereign disabled, fp_sidecar_bridge 0660+lchown_log")


def test_selinux_cil_and_secilc35(scratch: Path, run_secilc: bool) -> None:
    # Ensure zero unix_seqpacket_socket across entire BSP repo .cil files
    seq_hits = []
    for p in BSP_ROOT.rglob("*.cil"):
        txt = p.read_text(encoding="utf-8", errors="replace")
        assert "\u00b7" not in txt or "archive" in p.parts, f"U+00B7 in {p}"
        if "unix_seqpacket_socket" in txt:
            seq_hits.append(str(p))
    assert not seq_hits, f"Invalid SELinux class unix_seqpacket_socket found: {seq_hits}"

    c00 = CIL_00C.read_text(encoding="utf-8")
    assert "(allow dijun_fod_bridge dijun_fod_bridge_exec (file (entrypoint execute getattr map open read)))" in c00
    assert "(allow dijun_fod_bridge dijun_sidecar_fp (unix_stream_socket (connectto getattr read write)))" in c00
    assert "(allow dijun_oled_guard dijun_sidecar_fp (unix_stream_socket (connectto getattr read write)))" not in c00
    c07 = MOD07_CIL.read_text(encoding="utf-8")
    for req in (
        "(allow netsysnative_40 dijun_gnss_bridge (tcp_socket (getattr read write getopt setopt)))",
        "(allow netsysnative_40 dijun_gnss_bridge (udp_socket (getattr read write getopt setopt)))",
        "(allow sensor_host_40 data_vendor_40 (dir (add_name write)))",
        "(allow sensor_host_40 data_vendor_40 (file (append create setattr write)))",
        "(allow dijun_gnss_bridge self (capability (setgid setuid)))",
    ):
        assert req in c07, f"Missing rule in selinux_delta_mod07.cil: {req}"
    c08 = MOD08_CIL.read_text(encoding="utf-8")
    assert "(allow dijun_fod_bridge dijun_sidecar_fp (unix_stream_socket (connectto getattr read write)))" in c08
    assert "dijun_oled_guard dijun_sidecar_fp" not in c08
    assert "(allow dijun_sidecar_fp dijun_sidecar_file (file (entrypoint)))" in c08
    assert "(allow dijun_sidecar_fp init_40 (fd (use)))" in c08
    assert "(allow dijun_sidecar_fp vendor_lib_file_40 (dir (getattr)))" in c08
    assert "(allow dijun_sidecar_fp self (capability (chown)))" in c08
    c12r3 = MOD12_R3_CIL.read_text(encoding="utf-8")
    c12r3_code = "\n".join(ln for ln in c12r3.splitlines() if ln.strip() and not ln.lstrip().startswith(";"))
    assert "unlabeled" not in c12r3_code and "sh_exec" not in c12r3_code
    assert "(allow dijun_sidecar_cam dev_unix_file_40 (sock_file (getattr)))" in c12r3_code
    assert "(allow init_40 data_vendor_40 (file (relabelfrom)))" in c12r3_code
    assert "(type dijun_init_sh_exec)" in c00

    # Ensure build_00c wires Phase 1 Permissive=0 (no enforcing switch)
    b00_txt = BUILD_00C.read_text(encoding="utf-8")
    assert "supl.google.com" not in b00_txt or 'assert "supl.google.com" not in loc_para' in b00_txt
    assert "selinux_delta_mod07.cil" in b00_txt
    assert "selinux_delta_mod08_bio_fscrypt.cil" in b00_txt
    assert "selinux_delta_mod12_r3_avc.cil" in b00_txt
    assert "selinux_delta_r3p1_ag_atomic_avc.cil" in b00_txt
    assert "/vendor/bin/dijun_loc_el2_seed    u:object_r:dijun_gnss_bridge_exec:s0" in b00_txt

    if run_secilc:
        assert SECILC.is_file() and DUMP_EROFS.is_file()
        assert SYS_IMG_MOD06.is_file() and VEN_IMG_MOD06.is_file()
        sdir = scratch / "sepol_test"
        sdir.mkdir(parents=True, exist_ok=True)

        def extract(img: Path, ipath: str, out_name: str) -> Path:
            dst = sdir / out_name
            r = subprocess.run([str(DUMP_EROFS), "--cat", f"--path={ipath}", str(img)], capture_output=True, check=True)
            dst.write_bytes(r.stdout)
            return dst

        sys_cil = extract(SYS_IMG_MOD06, "/system/etc/selinux/system.cil", "system.cil")
        sys_common = extract(SYS_IMG_MOD06, "/system/etc/selinux/system_common.cil", "system_common.cil")
        sys_dev = extract(SYS_IMG_MOD06, "/system/etc/selinux/system_developer.cil", "system_developer.cil")
        compat40 = extract(SYS_IMG_MOD06, "/system/etc/selinux/compatible/40.cil", "compat40.cil")
        compat40_dev = extract(SYS_IMG_MOD06, "/system/etc/selinux/compatible_developer/40.cil", "compat40_dev.cil")
        pub_cil = extract(VEN_IMG_MOD06, "/etc/selinux/public.cil", "public.cil")
        pub_common = extract(VEN_IMG_MOD06, "/etc/selinux/public_common.cil", "public_common.cil")
        pub_dev = extract(VEN_IMG_MOD06, "/etc/selinux/public_developer.cil", "public_developer.cil")
        ven_cil = extract(VEN_IMG_MOD06, "/etc/selinux/vendor.cil", "vendor.cil")
        ven_common_base = extract(VEN_IMG_MOD06, "/etc/selinux/vendor_common.cil", "vendor_common_base.cil")
        ven_dev = extract(VEN_IMG_MOD06, "/etc/selinux/vendor_developer.cil", "vendor_developer.cil")

        initsh_exec_decl = "\n".join(ln for ln in c00.splitlines() if "dijun_init_sh_exec" in ln)
        ven_common_patched = sdir / "vendor_common_patched.cil"
        ven_common_patched.write_text(
            ven_common_base.read_text(encoding="utf-8").rstrip()
            + "\n\n"
            + initsh_exec_decl
            + "\n\n"
            + c07.rstrip()
            + "\n\n"
            + c08.rstrip()
            + "\n\n"
            + c12r3.rstrip()
            + "\n",
            encoding="utf-8",
        )

        # Run baseline & patched neverallow + -N -D R1/R2 in parallel for fast verification
        from concurrent.futures import ThreadPoolExecutor

        def _run_one_mode(mode: str, sys_list: list[Path]) -> str:
            with ThreadPoolExecutor(max_workers=4) as ex:
                f_base = ex.submit(
                    subprocess.run,
                    [str(SECILC), "-m", "-M", "true", "-G", "-O", "-c", "31", "-U", "deny", "-o", "/dev/null", "-f", "/dev/null"]
                    + [str(x) for x in sys_list + [ven_common_base]],
                    capture_output=True, text=True,
                )
                f_patch = ex.submit(
                    subprocess.run,
                    [str(SECILC), "-m", "-M", "true", "-G", "-O", "-c", "31", "-U", "deny", "-o", "/dev/null", "-f", "/dev/null"]
                    + [str(x) for x in sys_list + [ven_common_patched]],
                    capture_output=True, text=True,
                )
                r1 = sdir / f"pol_{mode}_r1.bin"
                r2 = sdir / f"pol_{mode}_r2.bin"
                f_r1 = ex.submit(
                    subprocess.run,
                    [str(SECILC), "-m", "-M", "true", "-G", "-N", "-D", "-O", "-c", "31", "-U", "deny", "-o", str(r1), "-f", "/dev/null"]
                    + [str(x) for x in sys_list + [ven_common_patched]],
                    check=True, capture_output=True, text=True,
                )
                f_r2 = ex.submit(
                    subprocess.run,
                    [str(SECILC), "-m", "-M", "true", "-G", "-N", "-D", "-O", "-c", "31", "-U", "deny", "-o", str(r2), "-f", "/dev/null"]
                    + [str(x) for x in sys_list + [ven_common_patched]],
                    check=True, capture_output=True, text=True,
                )
                base_p = f_base.result()
                patch_p = f_patch.result()
                f_r1.result()
                f_r2.result()
            base_na = (base_p.stdout + "\n" + base_p.stderr).count("neverallow check failed")
            patch_na = (patch_p.stdout + "\n" + patch_p.stderr).count("neverallow check failed")
            assert patch_na == base_na, f"SELinux {mode} neverallow drift: base={base_na} patched={patch_na}"
            h1 = sha256_bytes(r1.read_bytes())
            h2 = sha256_bytes(r2.read_bytes())
            assert h1 == h2 and r1.stat().st_size > 1_000_000
            return f"  [secilc35 {mode}] base_NA={base_na} patched_NA={patch_na} (+0) -D R1==R2 size={r1.stat().st_size} sha={h1[:16]}"

        with ThreadPoolExecutor(max_workers=2) as mex:
            fnorm = mex.submit(_run_one_mode, "normal", [sys_cil, sys_common, compat40, pub_cil, pub_common, ven_cil])
            fdev = mex.submit(_run_one_mode, "developer", [sys_common, sys_dev, compat40_dev, pub_cil, pub_common, pub_dev, ven_cil, ven_dev])
            print(fnorm.result(), flush=True)
            print(fdev.result(), flush=True)
        ok("T2: SELinux CIL static + secilc35 dual-mode (-N -D) compile R1==R2, neverallow +0, 0 unix_seqpacket_socket")
    else:
        ok("T2: SELinux CIL static checks PASS (0 unix_seqpacket_socket, mod07+mod08+00c rules intact)")


def test_mod07_w3_configs() -> None:
    lp = LOC_PARA.read_text(encoding="utf-8")
    assert "\u00b7" not in lp
    assert "supl.google.com" not in lp
    assert 'const.location.agnss_server_addr="supl.bd-caict.com"' in lp
    assert 'const.location.agnss_server_port="7275"' in lp
    assert 'const.location.supl_mode="2"' in lp

    conn = json.loads((CFG00C / "init.dijun.connectivity.cfg").read_text(encoding="utf-8"))
    jobs = {j["name"]: j["cmds"] for j in conn["jobs"]}
    svcs = {s["name"]: s for s in conn["services"]}
    for ev in (
        "param:bootevent.account.ready=true",
        "param:bootevent.boot.completed=true",
        "param:bootevent.user.unlocked=true",
    ):
        assert "start dijun_loc_el2_seed" in jobs[ev], f"Missing dijun_loc_el2_seed on {ev}"
        assert "start dijun_onemirror_aod_seed" in jobs[ev], (
            f"Missing dijun_onemirror_aod_seed on {ev} (R3 #269 daily Kirin OneMirror suppression)"
        )
    for ev in (
        "param:persist.dijun.unattended_mode=1",
        "param:bootevent.boot.completed=true && param:persist.dijun.unattended_mode=1",
    ):
        assert "start dijun_onemirror_aod_seed" in jobs[ev], (
            f"Missing unattended-gated dijun_onemirror_aod_seed on {ev}"
        )
    ls = svcs["dijun_loc_el2_seed"]
    assert ls["once"] == 1 and ls["disabled"] == 1 and ls["secon"] == "u:r:dijun_gnss_bridge:s0"
    assert "180" in ls["path"], "dijun_loc_el2_seed watch window must be 180s for OOBE/unlock"
    assert set(["SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH"]).issubset(set(ls["caps"]))
    aod = svcs["dijun_onemirror_aod_seed"]
    assert aod["once"] == 1 and aod["disabled"] == 1 and aod["secon"] == "u:r:dijun_gnss_bridge:s0"
    assert "180" in aod["path"], "dijun_onemirror_aod_seed watch window must be 180s for OOBE/unlock"
    assert set(["SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH"]).issubset(set(aod["caps"]))

    sw_txt = SIDECAR_WAIT_C.read_text(encoding="utf-8")
    assert '"--seed-once"' not in sw_txt, "dijun_sidecar_wait.c still runs early --seed-once"
    km_txt = KMOD_LOADER_C.read_text(encoding="utf-8")
    assert '"nanosic_platform.ko"' in km_txt and "Nanosic_ADSP_*" in km_txt
    ok("T3: MOD07-W3 location.para (supl.bd-caict.com:7275, mode=2), connectivity.cfg oneshots, sidecar_wait cleanup, nanosic lock")


def test_mod07_el2_seed_script(scratch: Path) -> None:
    check_toybox_sh_hygiene(LOC_SEED_SH)
    sqlite_bin = shutil.which("sqlite3")
    assert sqlite_bin, "host sqlite3 required"

    base = scratch / "loc_seed_case"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)

    # Reject .. traversal & bad flags
    r_bad = subprocess.run(["/bin/sh", str(LOC_SEED_SH), "--data-root", f"{base}/../x"], capture_output=True, text=True)
    assert r_bad.returncode == 2
    r_unk = subprocess.run(["/bin/sh", str(LOC_SEED_SH), "--bogus"], capture_output=True, text=True)
    assert r_unk.returncode == 2
    r_hlp = subprocess.run(["/bin/sh", str(LOC_SEED_SH), "--help"], capture_output=True, text=True)
    assert r_hlp.returncode == 0

    # 1. Empty /data cold start under strict umask 0077
    data1 = base / "data1"
    (data1 / "service/el2/public").mkdir(parents=True)
    r1 = subprocess.run(
        ["/bin/sh", "-c", f'umask 0077; exec /bin/sh "{LOC_SEED_SH}" --apply --data-root "{data1}" --seeder /nonexistent'],
        capture_output=True, text=True, check=True,
    )
    assert "MOD07_EL2_SEED_RESULT=PASS" in r1.stdout
    assert "conf_written=1" in r1.stdout
    wl_conf = data1 / "service/el2/public/location/bt_wifi_white_list.conf"
    st_file = data1 / "vendor/gnss/el2_rdb_seed.status"
    assert wl_conf.is_file() and stat.S_IMODE(wl_conf.stat().st_mode) == 0o640
    assert st_file.is_file() and stat.S_IMODE(st_file.stat().st_mode) == 0o644
    wl_obj = json.loads(wl_conf.read_text(encoding="utf-8"))
    assert "com.huawei.hmsapp.compass" in wl_obj["startScan"]
    assert "com.huawei.hmsapp.totemweather" in wl_obj["startScan"]
    assert "com.huawei.hmos.maps.app" in wl_obj["startScan"]

    # 2. Second run strict idempotency (mtime strictly unchanged)
    mt_wl_1 = wl_conf.stat().st_mtime_ns
    mt_st_1 = st_file.stat().st_mtime_ns
    time.sleep(0.02)
    r2 = subprocess.run(
        ["/bin/sh", str(LOC_SEED_SH), "--apply", "--data-root", str(data1), "--seeder", "/nonexistent"],
        capture_output=True, text=True, check=True,
    )
    assert "conf_unchanged=1" in r2.stdout and "conf_written=0" in r2.stdout and "conf_healed=0" in r2.stdout
    assert wl_conf.stat().st_mtime_ns == mt_wl_1
    assert st_file.stat().st_mtime_ns == mt_st_1

    # 3. Corrupt / truncated bt_wifi_white_list.conf + corrupt status + drifted perm self-heal
    wl_conf.write_text("{truncated", encoding="utf-8")
    os.chmod(wl_conf, 0o666)
    st_file.write_text("CORRUPT_GARBAGE", encoding="utf-8")
    os.chmod(st_file, 0o600)
    r3 = subprocess.run(
        ["/bin/sh", str(LOC_SEED_SH), "--apply", "--data-root", str(data1), "--seeder", "/nonexistent"],
        capture_output=True, text=True, check=True,
    )
    assert "conf_healed=1" in r3.stdout
    assert stat.S_IMODE(wl_conf.stat().st_mode) == 0o640
    assert json.loads(wl_conf.read_text(encoding="utf-8")) == wl_obj
    assert stat.S_IMODE(st_file.stat().st_mode) == 0o644
    assert "status=READY" in st_file.read_text(encoding="utf-8")

    # 4. Permission-only drift self-heal (0666 -> 0640)
    os.chmod(wl_conf, 0o666)
    r4 = subprocess.run(
        ["/bin/sh", str(LOC_SEED_SH), "--apply", "--data-root", str(data1), "--seeder", "/nonexistent"],
        capture_output=True, text=True, check=True,
    )
    assert "conf_healed=1" in r4.stdout and stat.S_IMODE(wl_conf.stat().st_mode) == 0o640

    # 5. Symlink refusal (decoy file untouched)
    decoy = base / "decoy.txt"
    decoy.write_text("KEEP_ME", encoding="utf-8")
    wl_conf.unlink()
    wl_conf.symlink_to(decoy)
    r5 = subprocess.run(
        ["/bin/sh", str(LOC_SEED_SH), "--apply", "--data-root", str(data1), "--seeder", "/nonexistent"],
        capture_output=True, text=True, check=True,
    )
    assert "symlinks_rejected=1" in r5.stdout
    assert decoy.read_text(encoding="utf-8") == "KEEP_ME"
    wl_conf.unlink()

    # 6. sqlite3 fallback: exact whitelist only, preserves user location_switch_enable='0', ignores bak/unrelated DB
    el1_db = data1 / "service/el1/public/database/settingsdata/rdb/settingsdata.db"
    el2_db = data1 / "app/el2/0/database/com.ohos.settingsdata/rdb/settingsdata.db"
    bak_db = data1 / "service/el1/public/database/settingsdata/rdb/settingsdata_bak.db"
    other_db = data1 / "service/el1/public/database/unrelated_app/app.db"
    make_settings_db(el1_db, {"USER_SETTINGSDATA_SECURE_100": {"location_switch_enable": "0"}})
    make_settings_db(el2_db, {"USER_SETTINGSDATA_SECURE_0": {}}, key_col="KEY")
    make_settings_db(bak_db, {"USER_SETTINGSDATA_SECURE_100": {}})
    make_settings_db(other_db, {"USER_SETTINGSDATA_SECURE_100": {}})
    bak_mt = bak_db.stat().st_mtime_ns
    other_mt = other_db.stat().st_mtime_ns
    time.sleep(0.02)
    r6 = subprocess.run(
        [
            "/bin/sh", str(LOC_SEED_SH), "--apply", "--data-root", str(data1),
            "--seeder", "/nonexistent", "--allow-sqlite3-fallback", "--sqlite3", sqlite_bin,
        ],
        capture_output=True, text=True, check=True,
    )
    assert "mode=sqlite3_fallback" in r6.stdout and "dbs_seeded=2" in r6.stdout
    assert read_settings_kv(el1_db, "USER_SETTINGSDATA_SECURE_100", "location_switch_enable") == "0"
    assert "com.huawei.hmsapp.compass" in (read_settings_kv(el1_db, "USER_SETTINGSDATA_SECURE_100", "location_kit_api_control_white_list") or "")
    assert read_settings_kv(el2_db, "USER_SETTINGSDATA_SECURE_0", "location_switch_enable", "KEY") == "1"
    assert bak_db.stat().st_mtime_ns == bak_mt
    assert other_db.stat().st_mtime_ns == other_mt
    assert read_settings_kv(other_db, "USER_SETTINGSDATA_SECURE_100", "location_switch_enable") is None

    # Second fallback run: zero RW open (mtime intact)
    el1_mt = el1_db.stat().st_mtime_ns
    el2_mt = el2_db.stat().st_mtime_ns
    time.sleep(0.02)
    r6b = subprocess.run(
        [
            "/bin/sh", str(LOC_SEED_SH), "--apply", "--data-root", str(data1),
            "--seeder", "/nonexistent", "--allow-sqlite3-fallback", "--sqlite3", sqlite_bin,
        ],
        capture_output=True, text=True, check=True,
    )
    assert "dbs_seeded=0" in r6b.stdout and "dbs_unchanged=2" in r6b.stdout
    assert el1_db.stat().st_mtime_ns == el1_mt and el2_db.stat().st_mtime_ns == el2_mt

    # 7. fscrypt-locked EL2 graceful handling (real ciphertext vs unlocked OHOS snake_case dirs)
    data_lk = base / "data_locked"
    (data_lk / "service/el2/100/AbCdEfGhIjKlMnOpQrStUvWxYz1234").mkdir(parents=True)
    rlk = subprocess.run(
        ["/bin/sh", str(LOC_SEED_SH), "--apply", "--data-root", str(data_lk), "--seeder", "/nonexistent"],
        capture_output=True, text=True, check=True,
    )
    assert "EL2_FSCRYPT_LOCKED=1" in rlk.stdout and "MOD07_EL2_SEED_RESULT=PASS" in rlk.stdout

    # 7b. Real unlocked OHOS snake_case dirs must NEVER trigger false-positive EL2_FSCRYPT_LOCKED=1
    data_unlk = base / "data_unlocked_ohos"
    for d in ("dlp_credential_service", "media_cloud_enhance_service", "object_editor_service"):
        (data_unlk / "service/el2/100" / d).mkdir(parents=True)
    (data_unlk / "service/el2/public").mkdir(parents=True)
    runlk = subprocess.run(
        ["/bin/sh", str(LOC_SEED_SH), "--apply", "--data-root", str(data_unlk), "--seeder", "/nonexistent"],
        capture_output=True, text=True, check=True,
    )
    assert "EL2_FSCRYPT_LOCKED=0" in runlk.stdout and "conf_written=1" in runlk.stdout
    assert (data_unlk / "service/el2/public/location/bt_wifi_white_list.conf").is_file()

    # 7c. Ancestor symlink (${DATA_ROOT}/vendor -> outside) & intermediate rdb symlink refused
    data_sym = base / "data_sym"
    outside_dir = base / "outside_target"
    outside_dir.mkdir(parents=True)
    outside_db = outside_dir / "settingsdata.db"
    make_settings_db(outside_db, {"USER_SETTINGSDATA_SECURE_100": {}})
    out_mt = outside_db.stat().st_mtime_ns
    data_sym.mkdir(parents=True)
    (data_sym / "vendor").symlink_to(outside_dir)
    (data_sym / "service/el1/public/database/settingsdata").mkdir(parents=True)
    (data_sym / "service/el1/public/database/settingsdata/rdb").symlink_to(outside_dir)
    time.sleep(0.02)
    rsym_loc = subprocess.run(
        [
            "/bin/sh", str(LOC_SEED_SH), "--apply", "--data-root", str(data_sym),
            "--seeder", "/nonexistent", "--allow-sqlite3-fallback", "--sqlite3", sqlite_bin,
        ],
        capture_output=True, text=True, check=True,
    )
    assert "symlinks_rejected=" in rsym_loc.stdout and "symlinks_rejected=0" not in rsym_loc.stdout
    assert not (outside_dir / "gnss").exists(), "Ancestor symlink traversal created outside/gnss!"
    assert outside_db.stat().st_mtime_ns == out_mt, "Intermediate dir symlink modified outside DB!"

    # 8. Native seeder delegation + --data-root isolation (NEVER calls native seeder without --sysroot!)
    mock_seeder = base / "mock_seeder"
    mock_log = base / "mock_seeder.log"
    mock_seeder.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$*\" > \"{mock_log}\"\nexit 0\n", encoding="utf-8")
    os.chmod(mock_seeder, 0o755)
    rm = subprocess.run(
        ["/bin/sh", str(LOC_SEED_SH), "--apply", "--sysroot", str(base / "sr"), "--seeder", str(mock_seeder), "--watch-sec", "15", "--poll-ms", "500"],
        capture_output=True, text=True, check=True,
    )
    assert "mode=native" in rm.stdout and "--watch-sec 15 --poll-ms 500" in mock_log.read_text(encoding="utf-8")

    # 8b. Non-/data custom --data-root without --sysroot must NOT invoke native seeder against live /data
    mock_log.unlink()
    rm_iso = subprocess.run(
        ["/bin/sh", str(LOC_SEED_SH), "--apply", "--data-root", str(base / "custom_data_root"), "--seeder", str(mock_seeder)],
        capture_output=True, text=True, check=True,
    )
    assert "mode=none" in rm_iso.stdout and not mock_log.exists(), "Native seeder invoked unsafely without --sysroot!"
    # 8c. <prefix>/data without --sysroot safely derives --sysroot <prefix>
    rm_der = subprocess.run(
        ["/bin/sh", str(LOC_SEED_SH), "--apply", "--data-root", str(base / "sr2/data"), "--seeder", str(mock_seeder)],
        capture_output=True, text=True, check=True,
    )
    assert "mode=native" in rm_der.stdout and f"--sysroot {base / 'sr2'}" in mock_log.read_text(encoding="utf-8")
    ok("T4: #07 dijun_loc_el2_seed_idempotent.sh toybox hygiene + 12 E2E scenarios (cold/idempotent/heal/symlink/ancestor/fscrypt/isolation)")


def test_mod02_onemirror_aod_seed_script(scratch: Path) -> None:
    check_toybox_sh_hygiene(AOD_SEED_SH)
    sqlite_bin = shutil.which("sqlite3")
    assert sqlite_bin

    base = scratch / "aod_seed_case"
    if base.exists():
        shutil.rmtree(base)
    data = base / "data"
    data.mkdir(parents=True)

    # Plant Module #09 hardware 1Hz GRAM AOD configs (must stay byte-identical!)
    hw_cfgs = {}
    vdir = data / "vendor/dijun"
    vdir.mkdir(parents=True)
    for fn, body in [
        ("smart_aod.conf", "enable=1\nhz=1\n"),
        ("aod.conf", "gram_1hz=1\n"),
        ("aod_gesture.conf", "tap_wake=1\n"),
    ]:
        p = vdir / fn
        p.write_text(body, encoding="utf-8")
        hw_cfgs[p] = sha256_bytes(p.read_bytes())

    # 1. Empty /data before any settingsdata.db created -> graceful PASS (matched=0)
    r0 = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--apply", "--data-root", str(data), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    assert "MOD02_ONEMIRROR_AOD_SEED=PASS" in r0.stdout and "matched=0" in r0.stdout

    # 2. First boot el1/0 with pre-populated switch=1, 7 preserved fields, escaped JSON string & nested object
    el1_db = data / "app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db"
    el1_slave = data / "app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata_slave.db"
    unrelated_db = data / "app/el1/0/database/com.other.app/settingsdata.db"
    orig_json = '{"switch":1,"displayMode":2,"startHour":8,"startMinute":30,"endHour":22,"endMinute":15,"displayScreen":1,"aodOperate":3}'
    orig_json_sp = '{"note":"o\'ne \\"switch\\":1","nested":{"switch":1},"displayMode":1, "switch" : true }'
    make_settings_db(el1_db, {"USER_SETTINGSDATA_SECURE_100": {"aod_switch": "1", "settings.sceneboard.aod_state": orig_json}})
    make_settings_db(el1_slave, {"USER_SETTINGSDATA_SECURE_100": {"aod_switch": "1", "settings.sceneboard.aod_state": orig_json_sp}})
    make_settings_db(unrelated_db, {"USER_SETTINGSDATA_SECURE_100": {"aod_switch": "1"}})
    os.chmod(el1_db, 0o660)

    # Dry-run must not modify DB or create sentinel
    el1_mt0 = el1_db.stat().st_mtime_ns
    rdry = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--dry-run", "--data-root", str(data), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    assert "updated=4" in rdry.stdout
    assert read_settings_kv(el1_db, "USER_SETTINGSDATA_SECURE_100", "aod_switch") == "1"
    assert not (vdir / ".onemirror_aod_seeded_v1").exists()
    assert el1_db.stat().st_mtime_ns == el1_mt0

    # Real apply under strict umask 0077
    r1 = subprocess.run(
        ["/bin/sh", "-c", f'umask 0077; exec /bin/sh "{AOD_SEED_SH}" --apply --data-root "{data}" --sqlite3 "{sqlite_bin}"'],
        capture_output=True, text=True, check=True,
    )
    assert "MOD02_ONEMIRROR_AOD_SEED=PASS" in r1.stdout and "updated=4" in r1.stdout and "seeded=2" in r1.stdout
    assert read_settings_kv(el1_db, "USER_SETTINGSDATA_SECURE_100", "aod_switch") == "0"
    new_j = json.loads(read_settings_kv(el1_db, "USER_SETTINGSDATA_SECURE_100", "settings.sceneboard.aod_state") or "")
    assert new_j == {"switch": 0, "displayMode": 2, "startHour": 8, "startMinute": 30, "endHour": 22, "endMinute": 15, "displayScreen": 1, "aodOperate": 3}
    new_j2_raw = read_settings_kv(el1_slave, "USER_SETTINGSDATA_SECURE_100", "settings.sceneboard.aod_state") or ""
    new_j2 = json.loads(new_j2_raw)
    assert new_j2["switch"] == 0 and new_j2["displayMode"] == 1
    assert new_j2["note"] == 'o\'ne "switch":1', f"String value corrupted: {new_j2!r}"
    assert new_j2["nested"] == {"switch": 1}, f"Nested object corrupted: {new_j2!r}"
    assert read_settings_kv(unrelated_db, "USER_SETTINGSDATA_SECURE_100", "aod_switch") == "1"
    assert stat.S_IMODE(el1_db.stat().st_mode) == 0o660
    sentinel = vdir / ".onemirror_aod_seeded_v1"
    assert sentinel.is_file() and stat.S_IMODE(sentinel.stat().st_mode) == 0o644

    # 3. User re-enables aod_switch=1 -> second run MUST respect sentinel & preserve user '1'
    conn = sqlite3.connect(str(el1_db))
    conn.execute("UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='1' WHERE KEYWORD='aod_switch';")
    conn.commit()
    conn.close()
    mt_user = el1_db.stat().st_mtime_ns
    time.sleep(0.02)
    r2 = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--apply", "--data-root", str(data), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    assert "skipped=2" in r2.stdout and "updated=0" in r2.stdout
    assert read_settings_kv(el1_db, "USER_SETTINGSDATA_SECURE_100", "aod_switch") == "1"
    assert el1_db.stat().st_mtime_ns == mt_user

    # 3b. Steady-state boot with --watch-sec 5 on el1-only HarmonyOS layout MUST exit on tick 1 (<1.5s, ZERO 60s spin!)
    t_fast0 = time.monotonic()
    rfast = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--apply", "--data-root", str(data), "--sqlite3", sqlite_bin, "--watch-sec", "5", "--poll-ms", "200"],
        capture_output=True, text=True, check=True,
    )
    t_fast_dt = time.monotonic() - t_fast0
    assert "ticks=1 " in rfast.stdout and t_fast_dt < 1.5, f"Steady-state watch spun unexpectedly: dt={t_fast_dt:.2f}s out={rfast.stdout}"

    # 3c. Unlocked OHOS snake_case dirs under service/el2/100 must NOT falsely set EL2_FSCRYPT_LOCKED=1
    for d in ("dlp_credential_service", "media_cloud_enhance_service", "object_editor_service"):
        (data / "service/el2/100" / d).mkdir(parents=True, exist_ok=True)
    r_unlk_aod = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--apply", "--data-root", str(data), "--sqlite3", sqlite_bin, "--watch-sec", "3", "--poll-ms", "200"],
        capture_output=True, text=True, check=True,
    )
    assert "EL2_FSCRYPT_LOCKED=0" in r_unlk_aod.stdout and "ticks=1 " in r_unlk_aod.stdout

    # 4. Delayed EL2 table creation (via --watch-sec thread): seeds el2/0 while keeping el1/0 user override!
    el2_db = data / "app/el2/0/database/com.ohos.settingsdata/rdb/settingsdata.db"
    # First plant an empty shell DB (no SECURE table yet) to verify watch does NOT exit prematurely
    make_settings_db(el2_db, {"OTHER_TBL": {"k": "v"}})

    def delayed_create_tbl():
        time.sleep(0.35)
        c = sqlite3.connect(str(el2_db))
        c.execute("CREATE TABLE USER_SETTINGSDATA_SECURE_0 (ID INTEGER PRIMARY KEY, KEY TEXT NOT NULL, VALUE TEXT);")
        c.execute("INSERT INTO USER_SETTINGSDATA_SECURE_0 (KEY, VALUE) VALUES ('aod_switch', '1');")
        c.execute("INSERT INTO USER_SETTINGSDATA_SECURE_0 (KEY, VALUE) VALUES ('settings.sceneboard.aod_state', 'BROKEN_JSON');")
        c.commit()
        c.close()

    t = threading.Thread(target=delayed_create_tbl)
    t.start()
    rw = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--apply", "--data-root", str(data), "--sqlite3", sqlite_bin, "--watch-sec", "5", "--poll-ms", "150"],
        capture_output=True, text=True, check=True,
    )
    t.join()
    assert "seeded=1" in rw.stdout and "updated=2" in rw.stdout
    assert read_settings_kv(el2_db, "USER_SETTINGSDATA_SECURE_0", "aod_switch", "KEY") == "0"
    el2_j = json.loads(read_settings_kv(el2_db, "USER_SETTINGSDATA_SECURE_0", "settings.sceneboard.aod_state", "KEY") or "")
    assert el2_j["switch"] == 0 and len(el2_j) == 8
    # User override in el1/0 remains preserved!
    assert read_settings_kv(el1_db, "USER_SETTINGSDATA_SECURE_100", "aod_switch") == "1"

    # 5. --force overrides user '1' back to '0'
    rf = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--apply", "--force", "--data-root", str(data), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    assert "updated=1" in rf.stdout
    assert read_settings_kv(el1_db, "USER_SETTINGSDATA_SECURE_100", "aod_switch") == "0"

    # 6. Corrupt sentinel self-heal
    sentinel.write_text("BAD_HEADER\ngarbage\n", encoding="utf-8")
    rh = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--apply", "--data-root", str(data), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    assert "sentinel_healed=1" in rh.stdout
    assert sentinel.read_text(encoding="utf-8").startswith("# dijun-onemirror-aod-seed-v1\n")

    # 7. --restore restores original switch=1 values from orig_before_mod02.tsv
    rres = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--restore", "--data-root", str(data), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    assert "MOD02_ONEMIRROR_AOD_RESTORE=PASS" in rres.stdout
    assert read_settings_kv(el1_db, "USER_SETTINGSDATA_SECURE_100", "aod_switch") == "1"
    assert read_settings_kv(el1_db, "USER_SETTINGSDATA_SECURE_100", "settings.sceneboard.aod_state") == orig_json

    # 8. Symlink sentinel rejected fail-closed
    decoy = base / "sentinel_decoy"
    decoy.write_text("SAFE", encoding="utf-8")
    sentinel.unlink()
    sentinel.symlink_to(decoy)
    rsym = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--apply", "--data-root", str(data), "--sqlite3", sqlite_bin],
        capture_output=True, text=True,
    )
    assert rsym.returncode == 1 and "FAIL_SENTINEL" in rsym.stdout
    assert decoy.read_text(encoding="utf-8") == "SAFE"

    # 8b. Intermediate dir symlink (rdb -> outside) and ancestor sentinel dir symlink refused
    outside_aod = base / "outside_aod"
    outside_aod.mkdir(parents=True)
    outside_aod_db = outside_aod / "settingsdata.db"
    make_settings_db(outside_aod_db, {"USER_SETTINGSDATA_SECURE_100": {"aod_switch": "1"}})
    data_aod_sym = base / "data_aod_sym"
    (data_aod_sym / "app/el1/0/database/com.ohos.settingsdata").mkdir(parents=True)
    (data_aod_sym / "app/el1/0/database/com.ohos.settingsdata/rdb").symlink_to(outside_aod)
    (data_aod_sym / "vendor").symlink_to(outside_aod)
    rsym_dir = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--apply", "--data-root", str(data_aod_sym), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    assert "symlinks_rejected=" in rsym_dir.stdout and "symlinks_rejected=0" not in rsym_dir.stdout
    assert read_settings_kv(outside_aod_db, "USER_SETTINGSDATA_SECURE_100", "aod_switch") == "1", "Intermediate symlink DB modified!"
    assert not (outside_aod / "dijun").exists(), "Ancestor symlink allowed mkdir outside!"

    # 9. Verify #09 hardware 1Hz GRAM AOD configs 100% untouched
    for p, h in hw_cfgs.items():
        assert sha256_bytes(p.read_bytes()) == h, f"Hardware AOD config modified: {p}"

    # 10. R2-Track1 anti-spin / mksh R59 regression: zero while :;/true, zero escaped quote/brace in "${...}"
    aod_code = "\n".join(ln for ln in AOD_SEED_SH.read_text(encoding="utf-8").splitlines() if not ln.lstrip().startswith("#"))
    assert not re.search(r"\bwhile\s+(?::|true)\b", aod_code), "Unbounded while :;/true in dijun_onemirror_aod_seed.sh"
    assert not re.search(r'"\$\{[^}]*\\[\'"}][^}]*\}"', aod_code), "mksh-unsafe escaped delimiter in ${...} in dijun_onemirror_aod_seed.sh"
    adv_db = base / "data_r2_adv/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db"
    adv_json = '{"a":"o\'ne \\"switch\\":1","b":"tail\\\\\\\\","nested":{"switch":1},"switch":1}'
    make_settings_db(adv_db, {"USER_SETTINGSDATA_SECURE_100": {"aod_switch": "1", "settings.sceneboard.aod_state": adv_json}})
    r_adv = subprocess.run(
        ["/bin/sh", str(AOD_SEED_SH), "--apply", "--data-root", str(base / "data_r2_adv"), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, timeout=10, check=True,
    )
    assert "MOD02_ONEMIRROR_AOD_SEED=PASS" in r_adv.stdout
    adv_out = json.loads(read_settings_kv(adv_db, "USER_SETTINGSDATA_SECURE_100", "settings.sceneboard.aod_state") or "")
    assert adv_out == {"a": 'o\'ne "switch":1', "b": "tail\\\\", "nested": {"switch": 1}, "switch": 0}
    ok("T5: #02.4 dijun_onemirror_aod_seed.sh toybox hygiene + mksh anti-spin + 13 E2E scenarios (wipe/sentinel/no-spin/json-esc/symlink/hw-aod-intact)")


def test_00c1_arkweb_sandbox() -> None:
    mod = load_build_00c()
    if DUMP_EROFS.is_file() and SYS_IMG_MOD06.is_file():
        raw_iso = subprocess.run(
            [str(DUMP_EROFS), "--cat", "--path=/system/etc/sandbox/appdata-sandbox-isolated.json", str(SYS_IMG_MOD06)],
            capture_output=True, check=True,
        ).stdout
        sb_iso = json.loads(raw_iso.decode("utf-8"))
        iso_src = "system_img"
    else:
        sb_iso = {
            "common": [
                {
                    "app-base": [
                        {
                            "mount-paths": [
                                {"src-path": "/dev", "sandbox-path": "/dev", "sandbox-flags": ["bind", "rec"]},
                                {"src-path": "/vendor/lib64", "sandbox-path": "/vendor/lib64", "sandbox-flags": ["bind", "rec"]},
                                {"src-path": "/vendor/etc", "sandbox-path": "/vendor/etc", "sandbox-flags": ["bind", "rec"]},
                                {"src-path": "/chip_prod/lib64/passthrough", "sandbox-path": "/chip_prod/lib64/passthrough", "sandbox-flags": ["bind", "rec"]},
                            ],
                            "mount-files": [],
                        }
                    ]
                }
            ]
        }
        raw_iso = json.dumps(sb_iso).encode("utf-8")
        iso_src = "synthetic_fixture"
    cleaned, removed = mod.sanitize_isolated_sandbox_json(sb_iso)
    assert removed == 0, f"Expected clean stock isolated sandbox, got removed={removed}"
    assert "/data/vendor/dijun" not in json.dumps(cleaned)

    # Negative adversarial test: inject forbidden binds & traversal paths
    mps = cleaned["common"][0]["app-base"][0]["mount-paths"]
    orig_cnt = len(mps)
    mps.extend([
        {"src-path": "/data/vendor/dijun", "sandbox-path": "/data/vendor/dijun", "sandbox-flags": ["bind", "rec"]},
        {"src-path": "//data/vendor/dijun", "sandbox-path": "/mnt/leak_dslash", "sandbox-flags": ["bind"]},
        {"src-path": "/data/vendor/dijun/selinux_audit", "sandbox-path": "/mnt/leak1", "sandbox-flags": ["bind"]},
        {"src-path": "/data/vendor/foo/../dijun", "sandbox-path": "/mnt/leak2", "sandbox-flags": ["bind"]},
        {"src-path": "/data/vendor/dijun_store", "sandbox-path": "/data/vendor/dijun_store", "sandbox-flags": ["bind"]},
        {"src-path": "/data/service/el1/public/dijun_store_helper", "sandbox-path": "/data/service/el1/public/dijun_store_helper", "sandbox-flags": ["bind"]},
    ])
    cleaned["common"][0]["app-base"][0]["mount-files"] = [
        {"src-path": "/data/vendor/dijun/gpu_engine.conf", "sandbox-path": "/data/vendor/dijun/gpu_engine.conf"},
        {"src-path": "/vendor/etc/safe.conf", "sandbox-path": "/vendor/etc/safe.conf"},
    ]
    cleaned2, removed2 = mod.sanitize_isolated_sandbox_json(cleaned)
    assert removed2 == 7 and len(cleaned2["common"][0]["app-base"][0]["mount-paths"]) == orig_cnt
    assert len(cleaned2["common"][0]["app-base"][0]["mount-files"]) == 1
    assert "/data/vendor/dijun" not in json.dumps(cleaned2)

    # Negative Fail-Closed test: drop required /vendor/lib64 GPU mount -> AssertionError
    broken = json.loads(raw_iso.decode("utf-8"))
    broken["common"][0]["app-base"][0]["mount-paths"] = [
        m for m in broken["common"][0]["app-base"][0]["mount-paths"]
        if m.get("sandbox-path") != "/vendor/lib64"
    ]
    failed = False
    try:
        mod.sanitize_isolated_sandbox_json(broken)
    except AssertionError:
        failed = True
    assert failed, "Expected AssertionError when /vendor/lib64 is missing"

    # Repo appdata-sandbox.json syntax & __internal__.com.ohos.render zero /data/vendor/dijun
    sb_main = json.loads(SANDBOX_REPO.read_text(encoding="utf-8"))
    render_txt = json.dumps(sb_main["common"][0].get("__internal__.com.ohos.render", []))
    assert "/data/vendor/dijun" not in render_txt
    ok(f"T6: #00.C1 ArkWeb appdata-sandbox-isolated.json ({iso_src}) zero /data/vendor/dijun + adversarial strip + GPU mount fail-closed")


def test_alpha_stage_manifest_crosscheck(scratch: Path) -> None:
    manifest_p = WS_ROOT / "local-build/alpha-preview/mod07-mod08-pstore/ALPHA-STAGE-MANIFEST.json"
    if not manifest_p.is_file() or not (DUMP_EROFS.is_file() and SYS_IMG_MOD06.is_file() and VEN_IMG_MOD06.is_file()):
        return
    raw_txt = manifest_p.read_text(encoding="utf-8")
    assert "\u00b7" not in raw_txt, "U+00B7 in ALPHA-STAGE-MANIFEST.json"
    m = json.loads(raw_txt)

    # Collect valid SELinux types from system.cil + system_common.cil + vendor_common.cil + deltas
    sys_cil = subprocess.run(
        [str(DUMP_EROFS), "--cat", "--path=/system/etc/selinux/system.cil", str(SYS_IMG_MOD06)],
        capture_output=True, check=True,
    ).stdout.decode("utf-8", errors="replace")
    sys_common_cil = subprocess.run(
        [str(DUMP_EROFS), "--cat", "--path=/system/etc/selinux/system_common.cil", str(SYS_IMG_MOD06)],
        capture_output=True, check=True,
    ).stdout.decode("utf-8", errors="replace")
    ven_cil = subprocess.run(
        [str(DUMP_EROFS), "--cat", "--path=/etc/selinux/vendor_common.cil", str(VEN_IMG_MOD06)],
        capture_output=True, check=True,
    ).stdout.decode("utf-8", errors="replace")
    all_cil = "\n".join([
        sys_cil, sys_common_cil, ven_cil,
        CIL_00C.read_text(encoding="utf-8"),
        MOD07_CIL.read_text(encoding="utf-8"),
        MOD08_CIL.read_text(encoding="utf-8"),
        MOD12_R3_CIL.read_text(encoding="utf-8"),
    ])
    valid_types = set(re.findall(r"\(\s*(?:type|typealias)\s+([A-Za-z0-9_]+)\s*\)", all_cil))

    # Extract nested sidecar_m4_unified.erofs for exact target path check
    sc_img = scratch / "sidecar_m4_unified.erofs"
    sc_img.write_bytes(
        subprocess.run(
            [str(DUMP_EROFS), "--cat", "--path=/etc/sidecar/sidecar_m4_unified.erofs", str(VEN_IMG_MOD06)],
            capture_output=True, check=True,
        ).stdout
    )
    new_alpha_vendor_paths = {
        "/bin/dijun_onemirror_aod_seed.sh",
        "/bin/dijun_onemirror_aod_seed",
        "/bin/dijun_oobe_prefs_sync",
        "/bin/dijun_oobe_datashare_guard",
        "/bin/dijun_hald8_color_cam_arbiter",
        "/bin/dijun_loc_el2_seed_idempotent.sh",
    }

    def check_target(t: str) -> None:
        if t.startswith("vendor_b:"):
            sub = t.split(":", 1)[1]
            if sub in new_alpha_vendor_paths:
                return
            r = subprocess.run([str(DUMP_EROFS), f"--path={sub}", str(VEN_IMG_MOD06)], capture_output=True, text=True)
            assert "Path :" in r.stdout, f"Manifest vendor_b target missing in mod06 image: {t}"
        elif t.startswith("system_b:"):
            sub = t.split(":", 1)[1]
            r = subprocess.run([str(DUMP_EROFS), f"--path={sub}", str(SYS_IMG_MOD06)], capture_output=True, text=True)
            assert "Path :" in r.stdout, f"Manifest system_b target missing in mod06 image: {t}"
        elif t.startswith("sidecar_m4_unified:"):
            sub = t.split(":", 1)[1]
            r = subprocess.run([str(DUMP_EROFS), f"--path={sub}", str(sc_img)], capture_output=True, text=True)
            assert "Path :" in r.stdout, f"Manifest sidecar_m4_unified target missing in EROFS: {t}"

    r2_manifests = sorted(
        (WS_ROOT / "local-build/alpha-preview").glob("r2-*/INTEGRATION-MANIFEST.json")
    )
    post_r2_manifests = [
        p for p in [
            WS_ROOT / "local-build/mod07-closure-20261206/INTEGRATION-MANIFEST.json",
            WS_ROOT / "local-build/mod08-09-stage1ab-20261206/INTEGRATION-MANIFEST.json",
            WS_ROOT / "local-build/mod08p4-mod10s-userspace-20261206/INTEGRATION-MANIFEST.json",
            WS_ROOT / "local-build/wave-d-r4-bsp-premerge-20261206/R4-PREMERGE-MANIFEST.json",
        ]
        if p.is_file()
    ]
    post_r2_superseded: dict[str, dict] = {}
    for pm_p in post_r2_manifests:
        pm_raw = pm_p.read_text(encoding="utf-8")
        assert "\u00b7" not in pm_raw, f"U+00B7 in {pm_p}"
        pm = json.loads(pm_raw)
        for fc_ln in pm.get("vendor_file_contexts_entries", []):
            toks = fc_ln.split()
            if toks and toks[0].startswith("/vendor/"):
                new_alpha_vendor_paths.add(toks[0].removeprefix("/vendor").replace("\\.", "."))
        for sec in ("local_built_artifacts", "repo_staged_configs_and_scripts"):
            for item in pm.get(sec, []):
                src = WS_ROOT / item["source"]
                assert src.is_file(), f"Post-R2 manifest source missing: {src}"
                if sec == "local_built_artifacts":
                    data = src.read_bytes()
                    assert len(data) == item["bytes"], f"Post-R2 bytes mismatch for {item['source']}: {len(data)} != {item['bytes']}"
                    assert sha256_bytes(data) == item["sha256"], f"Post-R2 SHA256 mismatch for {item['source']}"
                se = item.get("selinux_context")
                if se:
                    parts = se.split(":")
                    assert len(parts) == 4 and parts[2] in valid_types, f"Nonexistent SELinux type in post-R2 manifest: {se}"
                post_r2_superseded[item["source"]] = item
        for ditem in pm.get("deliverables", []):
            art = ditem.get("artifact")
            if art and "size_bytes" in ditem and "sha256" in ditem:
                art_p = pm_p.parent / art
                assert art_p.is_file(), f"Post-R2 deliverable artifact missing: {art_p}"
                adata = art_p.read_bytes()
                assert len(adata) == ditem["size_bytes"], f"Post-R2 deliverable bytes mismatch for {art}: {len(adata)} != {ditem['size_bytes']}"
                assert sha256_bytes(adata) == ditem["sha256"], f"Post-R2 deliverable SHA256 mismatch for {art}"
                sp = ditem.get("source_path")
                if sp and not sp.endswith((".c", ".cpp", ".cc", ".h", ".hpp")):
                    post_r2_superseded[sp] = {"source": sp, "bytes": ditem["size_bytes"], "sha256": ditem["sha256"]}
        for aitem in pm.get("artifacts", []):
            hp = aitem.get("host_path")
            if hp and "size_bytes" in aitem and "sha256" in aitem:
                art_p = WS_ROOT / hp
                assert art_p.is_file(), f"Post-R2 artifact host_path missing: {art_p}"
                adata = art_p.read_bytes()
                assert len(adata) == aitem["size_bytes"], f"Post-R2 artifact bytes mismatch for {hp}: {len(adata)} != {aitem['size_bytes']}"
                assert sha256_bytes(adata) == aitem["sha256"], f"Post-R2 artifact SHA256 mismatch for {hp}"
                sp = aitem.get("source_copy")
                if sp and not sp.endswith((".c", ".cpp", ".cc", ".h", ".hpp")):
                    post_r2_superseded[sp] = {"source": sp, "bytes": aitem["size_bytes"], "sha256": aitem["sha256"]}
    for sp, latest_item in post_r2_superseded.items():
        src = WS_ROOT / sp
        assert src.is_file(), f"Post-R2 superseded source missing: {src}"
        sdata = src.read_bytes()
        assert len(sdata) == latest_item["bytes"] and sha256_bytes(sdata) == latest_item["sha256"], (
            f"Post-R2 latest-owner source drift for {sp}: disk={len(sdata)} vs expected={latest_item['bytes']}"
        )

    r2_superseded: dict[str, dict] = dict(post_r2_superseded)
    for r2_manifest_p in r2_manifests:
        r2_raw = r2_manifest_p.read_text(encoding="utf-8")
        assert "\u00b7" not in r2_raw, f"U+00B7 in {r2_manifest_p}"
        r2_m = json.loads(r2_raw)
        for fc_ln in r2_m.get("vendor_file_contexts_entries", []):
            toks = fc_ln.split()
            if toks and toks[0].startswith("/vendor/"):
                new_alpha_vendor_paths.add(toks[0].removeprefix("/vendor").replace("\\.", "."))
        for sec in ("partition_images", "local_built_artifacts", "repo_staged_configs_and_scripts"):
            for item in r2_m.get(sec, []):
                src = WS_ROOT / item["source"]
                assert src.is_file(), f"R2 manifest source missing: {src}"
                data = src.read_bytes()
                if item["source"] in post_r2_superseded:
                    pm_item = post_r2_superseded[item["source"]]
                    assert len(data) == pm_item["bytes"] and sha256_bytes(data) == pm_item["sha256"]
                else:
                    assert len(data) == item["bytes"], f"R2 bytes mismatch for {item['source']}: {len(data)} != {item['bytes']}"
                    assert sha256_bytes(data) == item["sha256"], f"R2 SHA256 mismatch for {item['source']}"
                se = item.get("selinux_context")
                if se:
                    parts = se.split(":")
                    assert len(parts) == 4 and parts[2] in valid_types, f"Nonexistent SELinux type in R2 manifest: {se}"
                for t in item.get("targets", []):
                    check_target(t)
                if item["source"] not in r2_superseded:
                    r2_superseded[item["source"]] = item

    for sec in ("partition_images", "local_built_artifacts", "repo_staged_configs_and_scripts", "upstream_costaged_binaries"):
        for item in m.get(sec, []):
            src = WS_ROOT / item["source"]
            assert src.is_file(), f"Manifest source missing: {src}"
            data = src.read_bytes()
            if item["source"] in r2_superseded:
                r2_item = r2_superseded[item["source"]]
                assert len(data) == r2_item["bytes"] and sha256_bytes(data) == r2_item["sha256"]
            else:
                assert len(data) == item["bytes"], f"Bytes mismatch for {item['source']}: {len(data)} != {item['bytes']}"
                assert sha256_bytes(data) == item["sha256"], f"SHA256 mismatch for {item['source']}"
            se = item.get("selinux_context")
            if se:
                parts = se.split(":")
                assert len(parts) == 4 and parts[2] in valid_types, f"Nonexistent SELinux type in manifest: {se} on {item['source']}"
            for t in item.get("targets", []):
                check_target(t)

    for fc_line in m.get("vendor_file_contexts_entries", []):
        toks = fc_line.split()
        assert len(toks) == 2
        se_type = toks[1].split(":")[2]
        assert se_type in valid_types, f"Nonexistent SELinux type in vendor_file_contexts_entries: {fc_line}"
        assert "/vendor/bin/dijun_oled_guard" != toks[0], "Stale nonexistent /vendor/bin/dijun_oled_guard entry"

    ok("T7: ALPHA-STAGE-MANIFEST.json + R2-Track1 INTEGRATION-MANIFEST.json mechanical crosscheck PASS")


def test_r2_track1_power_perf_ak3_log_agent_and_oobe_guard() -> None:
    pp_cfg = json.loads((CFG00C / "init.dijun.power_perf.cfg").read_text(encoding="utf-8"))
    pp_jobs = {j["name"]: j["cmds"] for j in pp_cfg["jobs"]}
    pp_svcs = {s["name"]: s for s in pp_cfg["services"]}
    assert "start dijun_ak3_boot_guard_mark_good" in pp_jobs["param:bootevent.boot.completed=true"]
    assert pp_svcs["dijun_ak3_boot_guard_mark_good"]["path"] == [
        "/system/bin/sh", "/vendor/bin/dijun_ak3_boot_guard.sh", "--mark-good"
    ]
    assert "start dijun_oobe_prefs_sync" in pp_jobs["post-fs-data"]
    assert "restorecon /data/vendor/dijun" in pp_jobs["post-fs-data"]
    assert pp_jobs["post-fs-data"].index("restorecon /data/vendor/dijun") < pp_jobs["post-fs-data"].index("start dijun_oobe_prefs_sync")
    assert "start dijun_oobe_datashare_guard" in pp_jobs["param:bootevent.account.ready=true"]
    assert "start dijun_oobe_datashare_guard" in pp_jobs["param:bootevent.boot.completed=true"]
    assert pp_svcs["dijun_oobe_prefs_sync"]["path"] == ["/vendor/bin/dijun_oobe_prefs_sync", "--sync-prefs-only"]
    assert pp_svcs["dijun_oobe_prefs_sync"]["secon"] == "u:r:dijun_oobe_prefs:s0"
    assert pp_svcs["dijun_oobe_prefs_sync"]["caps"] == ["DAC_OVERRIDE", "DAC_READ_SEARCH", "CHOWN"]
    assert "KILL" not in pp_svcs["dijun_oobe_prefs_sync"]["caps"]
    assert "20006" in pp_svcs["dijun_oobe_prefs_sync"]["gid"]
    assert pp_svcs["dijun_oobe_datashare_guard"]["path"][0] == "/vendor/bin/dijun_oobe_datashare_guard"
    assert "/system/bin/sh" not in pp_svcs["dijun_oobe_datashare_guard"]["path"]
    assert pp_svcs["dijun_oobe_datashare_guard"]["secon"] == "u:r:dijun_oobe_guard:s0"
    assert pp_svcs["dijun_oobe_datashare_guard"]["caps"] == ["DAC_OVERRIDE", "DAC_READ_SEARCH", "CHOWN", "KILL"]
    assert "ddms" in pp_svcs["dijun_oobe_datashare_guard"]["gid"]
    assert "20006" in pp_svcs["dijun_oobe_datashare_guard"]["gid"]

    sa_cfg = json.loads((CFG00C / "init.dijun.selinux_audit.cfg").read_text(encoding="utf-8"))
    sa_jobs = {j["name"]: j["cmds"] for j in sa_cfg["jobs"]}
    for jname in ("post-fs-data", "param:bootevent.dijun.sidecar.ready=true"):
        cmds = sa_jobs[jname]
        assert "chown root system /data/vendor/dijun" in cmds, f"Missing chown root system in {jname}"
        assert "chmod 0775 /data/vendor/dijun" in cmds, f"Missing chmod 0775 in {jname}"
        assert cmds.index("chown root system /data/vendor/dijun") < cmds.index("chmod 0775 /data/vendor/dijun")
        assert "restorecon /data/vendor/dijun" in cmds
        assert "restorecon /data/vendor/dijun/dpu_overlay.conf" in cmds

    la_cil_p = WS_ROOT / "local-build/alpha-preview/dijun-control/integration/selinux_delta_dijun_log_agent.cil"
    if la_cil_p.is_file():
        la_txt = la_cil_p.read_text(encoding="utf-8")
        assert "\u00b7" not in la_txt and "unix_seqpacket_socket" not in la_txt
        la_lines = [ln.strip() for ln in la_txt.splitlines() if ln.strip() and not ln.lstrip().startswith(";")]
        assert len(la_lines) == len(set(la_lines)), "Duplicate CIL rules in selinux_delta_dijun_log_agent.cil"
        for req in (
            "(allow dijun_log_agent dijun_log_agent_exec (file (entrypoint read getattr map open execute execute_no_trans)))",
            "(allow dijun_log_agent init_40 (process (sigchld)))",
            "(allow dijun_log_agent dev_random_file_40 (chr_file (getattr open read)))",
            "(typeattributeset mlstrustedsubject (dijun_log_agent))",
            "(typeattributeset mlstrustedobject (dijun_log_agent_socket dijun_log_agent_state_file))",
        ):
            assert req in la_lines, f"Missing Gate E rule in selinux_delta_dijun_log_agent.cil: {req}"

    oobe_guard_p = WS_ROOT / "local-build/alpha-preview/r2-track1-oobe-aod-base/out/dijun_oobe_datashare_guard.sh"
    if oobe_guard_p.is_file():
        check_toybox_sh_hygiene(oobe_guard_p)
        og_code = "\n".join(ln for ln in oobe_guard_p.read_text(encoding="utf-8").splitlines() if not ln.lstrip().startswith("#"))
        assert not re.search(r"\bwhile\s+(?::|true)\b", og_code), "Unbounded while :;/true in dijun_oobe_datashare_guard.sh"
        assert "KvStoreMetaData###" in og_code, "dijun_oobe_datashare_guard.sh must query binary-proven KvStoreMetaData### prefix"
        assert not re.search(r"(?<![A-Za-z])StoreMetaData###", og_code), "Stale bogus StoreMetaData### SQL prefix still present!"

    ok("T8: R2-Track1 power_perf.cfg (ak3 --mark-good + OOBE guard) + log_agent 11 CIL rules + OOBE guard hygiene PASS")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scratch", default=str(WS_ROOT / ".build_tmp/alpha_m0708_pstore/ut_seeds"))
    ap.add_argument("--run-secilc35", action="store_true")
    args = ap.parse_args()
    scratch = Path(args.scratch)
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        test_mod08_uid_so_peercred_and_socket(scratch)
        test_selinux_cil_and_secilc35(scratch, args.run_secilc35)
        test_mod07_w3_configs()
        test_mod07_el2_seed_script(scratch)
        test_mod02_onemirror_aod_seed_script(scratch)
        test_00c1_arkweb_sandbox()
        test_r2_track1_power_perf_ak3_log_agent_and_oobe_guard()
        test_alpha_stage_manifest_crosscheck(scratch)
        print(f"ALPHA_MOD07_MOD08_00C1_SUITE=PASS checks={checks}")
    finally:
        if scratch.exists():
            shutil.rmtree(scratch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
