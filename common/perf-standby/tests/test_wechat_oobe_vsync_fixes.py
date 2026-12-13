#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Offline verification & adversarial test suite for the 3 targeted fixes (2026-12-06):
  1. WeChat / QQ libxwebcore.so ICU 74 (ArkWebCoreLegacy.hap) sandbox symlinks + variant isolated delta
  2. #08 OOBE dijun_oobe_datashare_guard.sh (entry/rdb priority, bounded single-level glob, backup skip,
     symlink rejection, >=15s _mdb-without-_sdb self-heal, strictly non-recursive 6-dir chcon relabel)
  3. #09 libchipset_vsync.z.so reversible Cross-DSO-CFI-safe in-place patcher (R1==R2, llvm-objdump,
     --revert round-trip, tamper fail-closed)
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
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
BSP_ROOT = WS_ROOT / "src/xiaomi-dijun-bsp"
DUMP_EROFS = WS_ROOT / "tools/erofs-utils-1.9.4/dump.erofs"
R2_SYS_IMG = WS_ROOT / "local-build/alpha-preview/release-bundle-r2/images/system_b.img"

SB_JSON = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/appdata-sandbox.json"
ISO_JSON = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/appdata-sandbox-isolated.json"
VISO_JSON = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/variant-phone-appdata-sandbox-isolated.json"
SB_TEST = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/tests/test_r2_track5_wechat_sandbox.py"

OOBE_SH = BSP_ROOT / "bsp/perf-standby/scripts/dijun_oobe_datashare_guard.sh"
R2_T1_TEST = WS_ROOT / "local-build/alpha-preview/r2-track1-oobe-aod-base/test_r2_track1_oobe_aod_base.py"

VSYNC_PATCHER = BSP_ROOT / "bsp/perf-standby/scripts/patch_libchipset_vsync.py"

STOCK_VSYNC_SHA = "f6c034c18918ea319aba3aac13bcd321c278b8a4fd707b82dd949a57f304c42d"
PATCHED_VSYNC_SHA = "9dc8848f48494a4925d8c9098569c0e2e70b665824c0f45144a2a8be33490d6c"
CFI_CHECK_SHA = "b3890b3abc1b2eabf23673d6cf11852fdf8685076a52cbea5a78841a82e35a22"

EXPECTED_6_DIRS = [
    ("app/el1/0", "u:object_r:data_app_el1_file:s0"),
    ("app/el1/0/base", "u:object_r:data_app_el1_file:s0"),
    ("app/el1/0/database", "u:object_r:data_app_el1_database_file:s0"),
    ("app/el1/bundle/public/com.ohos.settingsdata", "u:object_r:app_el1_bundle_public:s0"),
    ("app/el2/0", "u:object_r:data_app_el2_file:s0"),
    ("app/el2/0/database", "u:object_r:data_app_el2_database_file:s0"),
]

checks = 0


def ok(msg: str) -> None:
    global checks
    checks += 1
    print(f"PASS [{checks}]: {msg}", flush=True)


def erofs_cat(path: str) -> bytes:
    return subprocess.run(
        [str(DUMP_EROFS), "--cat", f"--path={path}", str(R2_SYS_IMG)],
        capture_output=True,
        check=True,
    ).stdout


def make_settings_db(db_path: Path, dp: str, usc: str) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    con = sqlite3.connect(str(db_path))
    try:
        con.execute("CREATE TABLE SETTINGSDATA (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT)")
        con.execute(
            "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT)"
        )
        con.execute("INSERT INTO SETTINGSDATA (KEYWORD, VALUE) VALUES ('device_provisioned', ?)", (dp,))
        con.execute(
            "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('user_setup_complete', ?)", (usc,)
        )
        con.commit()
    finally:
        con.close()


def make_meta_db(db_path: Path, healthy: bool, empty_schema: bool = False) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    con = sqlite3.connect(str(db_path))
    try:
        if not empty_schema:
            con.execute("CREATE TABLE sync_data (key BLOB PRIMARY KEY, value BLOB, flag INTEGER)")
            con.execute(
                "CREATE TABLE local_data (key BLOB PRIMARY KEY, value BLOB, timestamp INTEGER, hash_key BLOB)"
            )
            con.execute(
                "INSERT INTO sync_data VALUES (?, ?, 0)",
                (b"KvStoreMetaData###dev0###0###default###com.ohos.other###other", b"{}"),
            )
            con.execute(
                "INSERT INTO local_data VALUES (?, ?, 0, ?)",
                (b"KvStoreMetaData###dev0###0###default###com.ohos.other###other###/p", b"{}", b"h0"),
            )
            if healthy:
                con.execute(
                    "INSERT INTO sync_data VALUES (?, ?, 0)",
                    (b"KvStoreMetaData###dev0###0###default###com.ohos.settingsdata###settingsdata", b"{}"),
                )
                con.execute(
                    "INSERT INTO local_data VALUES (?, ?, 0, ?)",
                    (
                        b"KvStoreMetaData###dev0###0###default###com.ohos.settingsdata###settingsdata###/p",
                        b"{}",
                        b"h1",
                    ),
                )
        con.commit()
    finally:
        con.close()


def make_mock_proc(proc_dir: Path, pid: int = 5150) -> None:
    p = proc_dir / str(pid)
    p.mkdir(parents=True, exist_ok=True)
    (p / "comm").write_text("os.settingsdata\n", encoding="utf-8")
    (p / "cmdline").write_bytes(b"com.ohos.settingsdata\x00--worker\x00")
    decoy = proc_dir / str(pid + 1)
    decoy.mkdir(parents=True, exist_ok=True)
    (decoy / "comm").write_text("os.settingsdata\n", encoding="utf-8")
    (decoy / "cmdline").write_bytes(b"com.ohos.settingsdata.decoy\x00")


def write_oobe_pref(data_root: Path, val: str = "0") -> Path:
    pf = data_root / "app/el1/0/base/com.ohos.sceneboard/haps/phone_sceneboard/preferences/OobePreferences_OobeManager"
    pf.parent.mkdir(parents=True, exist_ok=True)
    pf.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>\n<preferences version="1.0">\n    <string key="device_provisioned">{val}</string>\n</preferences>\n',
        encoding="utf-8",
    )
    return pf


def test_task1_wechat_sandbox(scratch: Path) -> None:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run(
        [
            sys.executable,
            "-B",
            str(SB_TEST),
            "--sandbox-json",
            str(SB_JSON),
            "--isolated-json",
            str(ISO_JSON),
            "--variant-isolated-json",
            str(VISO_JSON),
            "--system-img",
            str(R2_SYS_IMG),
            "--dump-erofs",
            str(DUMP_EROFS),
            "--tmp-dir",
            str(scratch),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert "TEST_R2_TRACK5_WECHAT_SANDBOX=PASS" in r.stdout, r.stdout
    ok("T1.1: test_r2_track5_wechat_sandbox.py PASS (8/8 NWeb->ArkWebCoreLegacy, icudt74l SHA-256, 9 web .so 0-ref, BMS 0-dup, 9/9 SELinux)")

    # Exact minimal line diff against R2 system_b.img (6 lines in appdata-sandbox.json, 2 lines in isolated)
    r2_sb_lines = erofs_cat("/system/etc/sandbox/appdata-sandbox.json").decode("utf-8").splitlines()
    new_sb_lines = SB_JSON.read_text(encoding="utf-8").splitlines()
    assert len(r2_sb_lines) == len(new_sb_lines), "appdata-sandbox.json line count changed!"
    changed_sb = [i + 1 for i, (a, b) in enumerate(zip(r2_sb_lines, new_sb_lines)) if a != b]
    assert changed_sb == [553, 558, 1501, 1506, 1798, 1803], f"Unexpected diff lines in appdata-sandbox.json: {changed_sb}"

    r2_iso_lines = erofs_cat("/system/etc/sandbox/appdata-sandbox-isolated.json").decode("utf-8").splitlines()
    new_iso_lines = ISO_JSON.read_text(encoding="utf-8").splitlines()
    assert len(r2_iso_lines) == len(new_iso_lines), "appdata-sandbox-isolated.json line count changed!"
    changed_iso = [i + 1 for i, (a, b) in enumerate(zip(r2_iso_lines, new_iso_lines)) if a != b]
    assert changed_iso == [211, 216], f"Unexpected diff lines in appdata-sandbox-isolated.json: {changed_iso}"
    ok("T1.2: Exact surgical diff vs R2 system_b.img (appdata-sandbox: 6 lines [553,558,1501,1506,1798,1803], isolated: 2 lines [211,216])")

    # Binary proof that libappspawn_sandbox.z.so does NOT implement 'mount-files'
    sb_so = erofs_cat("/system/lib64/appspawn/common/libappspawn_sandbox.z.so")
    assert b"mount-files" not in sb_so, "Unexpected mount-files in libappspawn_sandbox.z.so"
    assert b"symbol-links" in sb_so and b"mount-paths" in sb_so
    assert b"system/etc/hosts" in sb_so and b"system/etc/profile" in sb_so and b"system/etc/sudoers" in sb_so
    ok("T1.3: Binary proof libappspawn_sandbox.z.so lacks mount-files & supports symbol-links")

    # Negative adversarial checks against test_r2_track5_wechat_sandbox.py
    bad_gpu = json.loads(SB_JSON.read_text(encoding="utf-8"))
    bad_gpu["individual"][0]["__internal__.com.ohos.gpu"][0]["symbol-links"][-1]["target-name"] = (
        "/system/app/ArkWebCore/ArkWebCore.hap"
    )
    bad_gpu_p = scratch / "bad_gpu.json"
    bad_gpu_p.write_text(json.dumps(bad_gpu), encoding="utf-8")
    assert subprocess.run([sys.executable, "-B", str(SB_TEST), "--sandbox-json", str(bad_gpu_p)], capture_output=True).returncode != 0

    bad_mf = json.loads(ISO_JSON.read_text(encoding="utf-8"))
    bad_mf["common"][0]["app-base"][0]["mount-files"] = []
    bad_mf_p = scratch / "bad_mf.json"
    bad_mf_p.write_text(json.dumps(bad_mf), encoding="utf-8")
    assert subprocess.run(
        [sys.executable, "-B", str(SB_TEST), "--sandbox-json", str(SB_JSON), "--isolated-json", str(bad_mf_p)],
        capture_output=True,
    ).returncode != 0

    bad_viso = json.loads(VISO_JSON.read_text(encoding="utf-8"))
    bad_viso["common"][0]["app-base"][0]["mount-paths"] = [{"src-path": "/dev", "sandbox-path": "/dev"}]
    bad_viso_p = scratch / "bad_viso.json"
    bad_viso_p.write_text(json.dumps(bad_viso), encoding="utf-8")
    assert subprocess.run(
        [sys.executable, "-B", str(SB_TEST), "--sandbox-json", str(SB_JSON), "--variant-isolated-json", str(bad_viso_p)],
        capture_output=True,
    ).returncode != 0
    ok("T1.4: Negative sandbox tests reject stale gpu icudt77l, unsupported mount-files, and duplicate variant mounts")

    # T1.5: Structural isomorphism of variant-phone-appdata-sandbox-isolated.json vs R2 variant appdata-sandbox.json
    r2_vsb = json.loads(erofs_cat("/system/variant/phone/base/etc/sandbox/appdata-sandbox.json").decode("utf-8"))
    viso_obj = json.loads(VISO_JSON.read_text(encoding="utf-8"))
    assert list(viso_obj.keys()) == list(r2_vsb.keys()) == ["common", "individual", "permission"]
    assert list(viso_obj["common"][0].keys()) == list(r2_vsb["common"][0].keys())
    assert viso_obj["common"][0]["top-sandbox-switch"] == "ON"
    assert b"/appdata-sandbox-isolated.json" in sb_so and b"LoadAppSandboxConfigCJson" in sb_so
    ok("T1.5: variant-phone-appdata-sandbox-isolated.json structurally isomorphic to R2 variant appdata-sandbox.json")


def test_task2_oobe_guard(scratch: Path) -> None:
    sqlite_bin = shutil.which("sqlite3")
    assert sqlite_bin, "host sqlite3 required"

    # Syntax checks across available POSIX shells
    shells = [s for s in ("/bin/sh", shutil.which("bash"), shutil.which("dash"), shutil.which("mksh")) if s and Path(s).is_file()]
    for sh in dict.fromkeys(shells):
        subprocess.run([sh, "-n", str(OOBE_SH)], check=True, capture_output=True)

    # Hygiene: ZERO recursive restorecon / chcon -R / /system/bin/restorecon execution in non-comment lines
    raw_sh = OOBE_SH.read_text(encoding="utf-8")
    code_lines = [ln for ln in raw_sh.splitlines() if not ln.lstrip().startswith("#")]
    code_only = "\n".join(code_lines)
    assert not re.search(r"\brestorecon\b", code_only), "Forbidden restorecon invocation in dijun_oobe_datashare_guard.sh!"
    assert not re.search(r"\bchcon\s+-[A-Za-z]*[rR]", code_only), "Forbidden recursive chcon -R/-r!"
    assert not re.search(r"\bwhile\s+(?::|true)\b", code_only), "Unbounded while :;/true loop!"
    assert not re.search(r'"\$\{[^}]*\\[\'"}][^}]*\}"', code_only), "mksh-unsafe escaped delimiter in ${...}!"
    assert "\u00b7" not in raw_sh, "Forbidden U+00B7 in dijun_oobe_datashare_guard.sh!"
    ok(f"T2.0: dijun_oobe_datashare_guard.sh syntax ({len(dict.fromkeys(shells))} shells) & non-recursive/mksh hygiene PASS")

    # Binary proof that OHOS /system/bin/restorecon unconditionally calls RestoreconRecurse
    rc_bin = erofs_cat("/system/bin/restorecon")
    assert b"RestoreconRecurse" in rc_bin
    sa_so = erofs_cat("/system/lib64/init/libselinuxadp.z.so")
    assert b"RestoreconRecurse" in sa_so and b"\x00Restorecon\x00" not in sa_so
    ok("T2.0b: Binary proof OHOS /system/bin/restorecon & init libselinuxadp.z.so are unconditionally recursive")

    # Replay full existing R2-Track1 Suite B against updated repo script
    if R2_T1_TEST.is_file():
        spec = importlib.util.spec_from_file_location("r2_t1_test", str(R2_T1_TEST))
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.OOBE_GUARD_SH = OOBE_SH
        t1_sub = scratch / "r2_t1_replay"
        t1_sub.mkdir()
        mod.test_suite_b_oobe_datashare_guard(t1_sub)
        ok("T2.1: Existing R2-Track1 Suite B full backward-compatibility replay PASS")

    # Reject invalid --no-sdb-heal-sec
    assert subprocess.run(["/bin/sh", str(OOBE_SH), "--no-sdb-heal-sec", "301"], capture_output=True).returncode == 2
    assert subprocess.run(["/bin/sh", str(OOBE_SH), "--no-sdb-heal-sec", "abc"], capture_output=True).returncode == 2

    # T2.2: entry/rdb/settingsdata.db takes priority over legacy rdb/settingsdata.db
    d_prio = scratch / "t2_entry_prio"
    make_settings_db(d_prio / "app/el1/0/database/com.ohos.settingsdata/entry/rdb/settingsdata.db", "1", "1")
    make_settings_db(d_prio / "app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", "0", "0")
    pf_prio = write_oobe_pref(d_prio, "0")
    rp = subprocess.run(
        ["/bin/sh", str(OOBE_SH), "--sync-prefs-only", "--data-root", str(d_prio), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    assert "oobe_done=1" in rp.stdout and "prefs_synced=1" in rp.stdout, rp.stdout
    assert '>1</string>' in pf_prio.read_text(encoding="utf-8")
    ok("T2.2: entry/rdb/settingsdata.db prioritized over legacy rdb/settingsdata.db")

    # T2.3: Single-level glob discovers custom module subdir/rdb/settingsdata.db
    d_glob = scratch / "t2_glob"
    make_settings_db(d_glob / "app/el1/0/database/com.ohos.settingsdata/phone_entry/rdb/settingsdata.db", "1", "1")
    pf_glob = write_oobe_pref(d_glob, "0")
    rg = subprocess.run(
        ["/bin/sh", str(OOBE_SH), "--sync-prefs-only", "--data-root", str(d_glob), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    assert "oobe_done=1" in rg.stdout and "prefs_synced=1" in rg.stdout, rg.stdout
    assert '>1</string>' in pf_glob.read_text(encoding="utf-8")
    ok("T2.3: Bounded single-level glob finds phone_entry/rdb/settingsdata.db")

    # T2.4: backup/ and hidden .tmp/ subdirs MUST be skipped (and 2-level nested dirs NOT traversed)
    d_bak = scratch / "t2_skip_backup"
    make_settings_db(d_bak / "app/el1/0/database/com.ohos.settingsdata/backup/rdb/settingsdata.db", "1", "1")
    make_settings_db(d_bak / "app/el1/0/database/com.ohos.settingsdata/.hidden/rdb/settingsdata.db", "1", "1")
    make_settings_db(d_bak / "app/el1/0/database/com.ohos.settingsdata/deep/nested/rdb/settingsdata.db", "1", "1")
    pf_bak = write_oobe_pref(d_bak, "0")
    rb = subprocess.run(
        ["/bin/sh", str(OOBE_SH), "--sync-prefs-only", "--data-root", str(d_bak), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    assert "oobe_done=0" in rb.stdout and "prefs_synced=0" in rb.stdout, rb.stdout
    assert '>0</string>' in pf_bak.read_text(encoding="utf-8")
    ok("T2.4: backup/, .hidden/, and depth>1 nested subdirs strictly skipped")

    # T2.5: Symlinked subdir, symlinked rdb/, and symlinked settingsdata.db all rejected with counter++
    d_sym = scratch / "t2_symlinks"
    ext_dir = scratch / "t2_ext_real"
    make_settings_db(ext_dir / "rdb/settingsdata.db", "0", "0")
    sd_root = d_sym / "app/el1/0/database/com.ohos.settingsdata"
    sd_root.mkdir(parents=True)
    os.symlink(str(ext_dir), str(sd_root / "aaa_sym_dir"))
    (sd_root / "bbb_sym_rdb").mkdir()
    os.symlink(str(ext_dir / "rdb"), str(sd_root / "bbb_sym_rdb/rdb"))
    (sd_root / "ccc_sym_file/rdb").mkdir(parents=True)
    os.symlink(str(ext_dir / "rdb/settingsdata.db"), str(sd_root / "ccc_sym_file/rdb/settingsdata.db"))
    make_settings_db(sd_root / "zzz_real/rdb/settingsdata.db", "1", "1")
    pf_sym = write_oobe_pref(d_sym, "0")
    rs = subprocess.run(
        ["/bin/sh", str(OOBE_SH), "--sync-prefs-only", "--data-root", str(d_sym), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    m_sr = re.search(r"symlinks_rejected=(\d+)", rs.stdout)
    assert m_sr and int(m_sr.group(1)) >= 3, rs.stdout
    assert "oobe_done=1" in rs.stdout and "prefs_synced=1" in rs.stdout, rs.stdout
    assert '>1</string>' in pf_sym.read_text(encoding="utf-8")
    ok(f"T2.5: Symlinked subdir/rdb/file rejected (symlinks_rejected={m_sr.group(1)}) and fell through to zzz_real")

    # T2.6: _mdb present + _sdb absent < NO_SDB_HEAL_SEC -> stays waiting_settingsdata_db, restarts=0
    mproc = scratch / "t2_proc"
    make_mock_proc(mproc, 5150)
    klog = scratch / "t2_klog.txt"
    mkill = scratch / "t2_kill.sh"
    mkill.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"{klog}\"\n", encoding="utf-8")
    os.chmod(mkill, 0o755)

    d_wait = scratch / "t2_nosdb_wait"
    mdb_w = d_wait / "service/el1/public/database/distributeddata/meta/h1/single_ver/main/gen_natural_store.db"
    make_meta_db(mdb_w, healthy=False)
    rw = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--heal-boot",
            "--data-root", str(d_wait), "--proc-root", str(mproc),
            "--sqlite3", sqlite_bin, "--kill-cmd", str(mkill),
            "--watch-sec", "0",
        ],
        capture_output=True, text=True, check=True,
    )
    assert "meta=waiting_settingsdata_db" in rw.stdout and "restarts=0" in rw.stdout, rw.stdout
    assert not klog.exists()
    ok("T2.6: _mdb present + _sdb absent below 15s stays waiting_settingsdata_db (restarts=0)")

    # T2.7: _mdb present + _sdb absent >= NO_SDB_HEAL_SEC (real monotonic wait 2s) -> restarts & heals
    d_heal = scratch / "t2_nosdb_heal"
    mdb_h = d_heal / "service/el1/public/database/distributeddata/meta/h1/single_ver/main/gen_natural_store.db"
    make_meta_db(mdb_h, healthy=False)
    hlog = scratch / "t2_hlog.txt"
    hkill = scratch / "t2_hkill.sh"
    hkill.write_text(
        f"#!/bin/sh\n"
        f"printf '%s\\n' \"$1\" >> \"{hlog}\"\n"
        f"\"{sqlite_bin}\" \"{mdb_h}\" \""
        f"INSERT OR REPLACE INTO sync_data VALUES (CAST('KvStoreMetaData###dev0###0###default###com.ohos.settingsdata###settingsdata' AS BLOB), CAST('{{}}' AS BLOB), 0);"
        f"INSERT OR REPLACE INTO local_data VALUES (CAST('KvStoreMetaData###dev0###0###default###com.ohos.settingsdata###settingsdata###/p' AS BLOB), CAST('{{}}' AS BLOB), 0, CAST('h1' AS BLOB));\"\n",
        encoding="utf-8",
    )
    os.chmod(hkill, 0o755)
    t0 = time.monotonic()
    rh = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--heal-boot",
            "--data-root", str(d_heal), "--proc-root", str(mproc),
            "--sqlite3", sqlite_bin, "--kill-cmd", str(hkill),
            "--no-sdb-heal-sec", "2", "--watch-sec", "6", "--poll-ms", "200", "--cooldown-sec", "0",
        ],
        capture_output=True, text=True, timeout=15, check=True,
    )
    dt = time.monotonic() - t0
    assert dt >= 1.90, f"Restart fired too early ({dt:.2f}s < 1.90s for 2s threshold)"
    assert "meta=healed" in rh.stdout and "restarts=1" in rh.stdout, rh.stdout
    assert hlog.read_text(encoding="utf-8").splitlines() == ["5150"]
    ok(f"T2.7: _mdb present + _sdb absent waited {dt:.2f}s (sub-second monotonic >=1.90s for 2s threshold), restarted PID 5150 & healed")

    # T2.8: _mdb present + _sdb absent with empty schema >= threshold triggers restart; healthy exits tick 1
    d_empty = scratch / "t2_nosdb_empty_schema"
    make_meta_db(d_empty / "service/el1/public/database/distributeddata/meta/h1/single_ver/main/gen_natural_store.db", False, empty_schema=True)
    re_out = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--heal-boot",
            "--data-root", str(d_empty), "--proc-root", str(mproc),
            "--sqlite3", sqlite_bin, "--kill-cmd", str(mkill),
            "--no-sdb-heal-sec", "0", "--watch-sec", "0",
        ],
        capture_output=True, text=True, check=True,
    )
    assert "meta=restarted_settingsdata" in re_out.stdout and "restarts=1" in re_out.stdout, re_out.stdout
    assert klog.read_text(encoding="utf-8").splitlines() == ["5150"]
    klog.unlink()

    d_ok = scratch / "t2_nosdb_already_ok"
    make_meta_db(d_ok / "service/el1/public/database/distributeddata/meta/h1/single_ver/main/gen_natural_store.db", True)
    rok = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--heal-boot",
            "--data-root", str(d_ok), "--proc-root", str(mproc),
            "--sqlite3", sqlite_bin, "--kill-cmd", str(mkill),
            "--no-sdb-heal-sec", "0", "--watch-sec", "5", "--poll-ms", "200",
        ],
        capture_output=True, text=True, check=True,
    )
    assert "meta=healthy" in rok.stdout and "restarts=0" in rok.stdout and "ticks=1 " in rok.stdout, rok.stdout
    assert not klog.exists()
    ok("T2.8: _mdb empty-schema restarts at threshold; already-healthy exits tick 1 with 0 restarts")

    # T2.9: Strictly non-recursive 6-dir single-inode relabel (dry-run, partial, idempotent, full 6/6, symlink reject)
    d_lbl = scratch / "t2_relabel"
    for rel, _ in EXPECTED_6_DIRS:
        (d_lbl / rel).mkdir(parents=True, exist_ok=True)
    child_dir = d_lbl / "app/el1/0/base/com.example.app"
    child_dir.mkdir(parents=True, exist_ok=True)
    child_file = d_lbl / "app/el1/0/database/com.ohos.settingsdata/entry/rdb/settingsdata.db"
    make_settings_db(child_file, "0", "0")

    state_json = scratch / "t2_xattr_state.json"
    chcon_log = scratch / "t2_chcon_log.jsonl"
    init_state = {str(d_lbl / rel): "u:object_r:unlabeled:s0" for rel, _ in EXPECTED_6_DIRS}
    init_state[str(d_lbl / "app/el1/0")] = "u:object_r:data_app_el1_file:s0"
    init_state[str(d_lbl / "app/el2/0")] = "u:object_r:data_app_el2_file:s0"
    init_state[str(child_dir)] = "u:object_r:appdat:s0"
    init_state[str(child_file)] = "u:object_r:appdat:s0"
    state_json.write_text(json.dumps(init_state), encoding="utf-8")

    mock_ls = scratch / "mock_ls.py"
    mock_ls.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "assert sys.argv[1] == '-ldZ' and len(sys.argv) == 3, f'bad ls args: {sys.argv}'\n"
        f"st = json.loads(open({str(state_json)!r}).read())\n"
        "p = sys.argv[2]\n"
        "ctx = st.get(p, 'u:object_r:unknown_file:s0')\n"
        "print(f'drwxr-x--x 2 root system {ctx} 4096 2026-12-06 00:00 {p}')\n",
        encoding="utf-8",
    )
    os.chmod(mock_ls, 0o755)

    mock_chcon = scratch / "mock_chcon.py"
    mock_chcon.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "assert len(sys.argv) == 3, f'must be single-inode chcon <ctx> <dir>, got {sys.argv}'\n"
        "assert not any(a.startswith('-') for a in sys.argv[1:]), f'flags forbidden (no -R!): {sys.argv}'\n"
        "ctx, p = sys.argv[1], sys.argv[2]\n"
        f"st = json.loads(open({str(state_json)!r}).read())\n"
        "st[p] = ctx\n"
        f"open({str(state_json)!r}, 'w').write(json.dumps(st))\n"
        f"open({str(chcon_log)!r}, 'a').write(json.dumps([ctx, p]) + '\\n')\n",
        encoding="utf-8",
    )
    os.chmod(mock_chcon, 0o755)

    # Dry-run: counts 4 unlabeled dirs without calling chcon
    rl_dry = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--sync-prefs-only", "--dry-run",
            "--data-root", str(d_lbl), "--sqlite3", sqlite_bin,
            "--ls-cmd", str(mock_ls), "--chcon-cmd", str(mock_chcon),
        ],
        capture_output=True, text=True, check=True,
    )
    assert "dirs_relabeled=4" in rl_dry.stdout, rl_dry.stdout
    assert not chcon_log.exists(), "--dry-run must NOT call chcon!"

    # Live run: relabels exact 4 unlabeled dirs, leaves already-labeled & child appdat:s0 untouched
    rl_live = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--sync-prefs-only",
            "--data-root", str(d_lbl), "--sqlite3", sqlite_bin,
            "--ls-cmd", str(mock_ls), "--chcon-cmd", str(mock_chcon),
        ],
        capture_output=True, text=True, check=True,
    )
    assert "dirs_relabeled=4" in rl_live.stdout, rl_live.stdout
    calls = [tuple(json.loads(l)) for l in chcon_log.read_text(encoding="utf-8").splitlines()]
    assert len(calls) == 4
    post_st = json.loads(state_json.read_text(encoding="utf-8"))
    for rel, want in EXPECTED_6_DIRS:
        assert post_st[str(d_lbl / rel)] == want
    assert post_st[str(child_dir)] == "u:object_r:appdat:s0", "child dir appdat:s0 corrupted!"
    assert post_st[str(child_file)] == "u:object_r:appdat:s0", "child file appdat:s0 corrupted!"
    st_txt = (d_lbl / "vendor/dijun/oobe_datashare_guard.status").read_text(encoding="utf-8")
    assert "dirs_relabeled=4" in st_txt

    # Re-run: 100% idempotent (0 chcon calls)
    chcon_log.unlink()
    rl_idem = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--sync-prefs-only",
            "--data-root", str(d_lbl), "--sqlite3", sqlite_bin,
            "--ls-cmd", str(mock_ls), "--chcon-cmd", str(mock_chcon),
        ],
        capture_output=True, text=True, check=True,
    )
    assert "dirs_relabeled=0" in rl_idem.stdout and not chcon_log.exists(), rl_idem.stdout

    # All 6 unlabeled:s0 + symlink rejection test
    all6_state = {str(d_lbl / rel): "u:object_r:unlabeled:s0" for rel, _ in EXPECTED_6_DIRS}
    all6_state[str(child_dir)] = "u:object_r:appdat:s0"
    state_json.write_text(json.dumps(all6_state), encoding="utf-8")
    rl_all6 = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--sync-prefs-only",
            "--data-root", str(d_lbl), "--sqlite3", sqlite_bin,
            "--ls-cmd", str(mock_ls), "--chcon-cmd", str(mock_chcon),
        ],
        capture_output=True, text=True, check=True,
    )
    assert "dirs_relabeled=6" in rl_all6.stdout, rl_all6.stdout
    calls6 = [tuple(json.loads(l)) for l in chcon_log.read_text(encoding="utf-8").splitlines()]
    assert calls6 == [(want, str(d_lbl / rel)) for rel, want in EXPECTED_6_DIRS], calls6
    assert json.loads(state_json.read_text(encoding="utf-8"))[str(child_dir)] == "u:object_r:appdat:s0"

    # Replace app/el2/0/database with symlink -> rejected, chcon not called on it
    chcon_log.unlink()
    sym_target = scratch / "sym_el2_db_real"
    sym_target.mkdir()
    el2_db = d_lbl / "app/el2/0/database"
    el2_db.rmdir()
    os.symlink(str(sym_target), str(el2_db))
    st_sym = json.loads(state_json.read_text(encoding="utf-8"))
    st_sym[str(el2_db)] = "u:object_r:unlabeled:s0"
    state_json.write_text(json.dumps(st_sym), encoding="utf-8")
    rl_sym = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--sync-prefs-only",
            "--data-root", str(d_lbl), "--sqlite3", sqlite_bin,
            "--ls-cmd", str(mock_ls), "--chcon-cmd", str(mock_chcon),
        ],
        capture_output=True, text=True, check=True,
    )
    assert "dirs_relabeled=0" in rl_sym.stdout and "symlinks_rejected=1" in rl_sym.stdout, rl_sym.stdout
    assert not chcon_log.exists()
    ok("T2.9: 6-dir non-recursive chcon PASS (dry-run 0 writes, exact 6 contexts, child appdat:s0 intact, idempotent, symlink rejected)")

    # T2.10: Transient empty/'?' ls -ldZ output MUST NOT poison LABELED_OOBE_DIRS cache; retries on tick 2
    d_retry = scratch / "t2_ls_retry"
    for rel, _ in EXPECTED_6_DIRS:
        (d_retry / rel).mkdir(parents=True, exist_ok=True)
    make_meta_db(d_retry / "service/el1/public/database/distributeddata/meta/h1/single_ver/main/gen_natural_store.db", healthy=False)
    retry_state = scratch / "t2_retry_state.json"
    retry_calls = scratch / "t2_retry_calls.json"
    retry_state.write_text(json.dumps({str(d_retry / rel): "u:object_r:unlabeled:s0" for rel, _ in EXPECTED_6_DIRS}), encoding="utf-8")
    retry_calls.write_text("0", encoding="utf-8")
    flaky_ls = scratch / "flaky_ls.py"
    flaky_ls.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        f"cf = {str(retry_calls)!r}\n"
        "n = int(open(cf).read()) + 1\n"
        "open(cf, 'w').write(str(n))\n"
        "if n <= 6:\n"
        "    if n % 2 == 1: sys.exit(1)\n"
        "    print(f'drwxr-x--x 2 root system ? 4096 2026-12-06 00:00 {sys.argv[2]}')\n"
        "    sys.exit(0)\n"
        f"st = json.loads(open({str(retry_state)!r}).read())\n"
        "ctx = st.get(sys.argv[2], 'u:object_r:unknown_file:s0')\n"
        "print(f'drwxr-x--x 2 root system {ctx} 4096 2026-12-06 00:00 {sys.argv[2]}')\n",
        encoding="utf-8",
    )
    os.chmod(flaky_ls, 0o755)
    retry_chcon = scratch / "retry_chcon.py"
    retry_chcon.write_text(
        f"#!{sys.executable}\n"
        "import json, sys\n"
        f"st = json.loads(open({str(retry_state)!r}).read())\n"
        "st[sys.argv[2]] = sys.argv[1]\n"
        f"open({str(retry_state)!r}, 'w').write(json.dumps(st))\n",
        encoding="utf-8",
    )
    os.chmod(retry_chcon, 0o755)
    r_ret = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--heal-boot",
            "--data-root", str(d_retry), "--proc-root", str(mproc),
            "--sqlite3", sqlite_bin, "--kill-cmd", str(mkill),
            "--ls-cmd", str(flaky_ls), "--chcon-cmd", str(retry_chcon),
            "--watch-sec", "1", "--poll-ms", "200",
        ],
        capture_output=True, text=True, timeout=10, check=True,
    )
    assert "dirs_relabeled=6" in r_ret.stdout, r_ret.stdout
    post_r = json.loads(retry_state.read_text(encoding="utf-8"))
    for rel, want in EXPECTED_6_DIRS:
        assert post_r[str(d_retry / rel)] == want
    ok("T2.10: Transient empty/'?' ls -ldZ output not cached as labeled; retried & relabeled 6/6 on tick 2")

    # T2.11: find_distributeddata_meta_db_into propagates symlinks_rejected to parent shell
    d_msym = scratch / "t2_meta_sym"
    ext_meta = scratch / "t2_ext_meta"
    make_meta_db(ext_meta / "single_ver/main/gen_natural_store.db", healthy=False)
    meta_root = d_msym / "service/el1/public/database/distributeddata/meta"
    meta_root.mkdir(parents=True)
    os.symlink(str(ext_meta), str(meta_root / "aaa_sym_meta"))
    make_meta_db(meta_root / "zzz_real/single_ver/main/gen_natural_store.db", healthy=True)
    r_msym = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--heal-boot",
            "--data-root", str(d_msym), "--proc-root", str(mproc),
            "--sqlite3", sqlite_bin, "--kill-cmd", str(mkill),
            "--watch-sec", "0",
        ],
        capture_output=True, text=True, check=True,
    )
    assert "meta=healthy" in r_msym.stdout and "symlinks_rejected=1" in r_msym.stdout, r_msym.stdout
    ok("T2.11: find_distributeddata_meta_db_into rejects symlinked meta dir and propagates symlinks_rejected=1")

    # T2.12: Exact R2 file_contexts regex verification for all 6 relabeled directories + missing prefs parent isolation
    fc_txt = erofs_cat("/system/etc/selinux/targeted/contexts/file_contexts").decode("utf-8")
    fc_rules = [
        (ln.split()[0], ln.split()[-1])
        for ln in fc_txt.splitlines()
        if ln.strip() and not ln.strip().startswith("#") and len(ln.split()) >= 2
    ]
    for rel, want_ctx in EXPECTED_6_DIRS:
        full_p = "/data/" + rel
        matched = [ctx for pat, ctx in fc_rules if re.fullmatch(pat, full_p)]
        assert matched and matched[-1] == want_ctx, f"file_contexts mismatch for {full_p}: got {matched[-1] if matched else None}, want {want_ctx}"
    d_newpf = scratch / "t2_new_pf"
    make_settings_db(d_newpf / "app/el1/0/database/com.ohos.settingsdata/entry/rdb/settingsdata.db", "1", "1")
    new_pdir = d_newpf / "app/el1/0/base/com.ohos.sceneboard/haps/entry/preferences"
    new_pdir.mkdir(parents=True)
    r_npf = subprocess.run(
        ["/bin/sh", str(OOBE_SH), "--sync-prefs-only", "--data-root", str(d_newpf), "--sqlite3", sqlite_bin],
        capture_output=True, text=True, check=True,
    )
    assert "prefs_synced=1" in r_npf.stdout and (new_pdir / "OobePreferences_OobeManager").is_file()
    assert not list(new_pdir.parent.glob(".oobe_prefs_sync_tmp.*")), "Stray temp file leaked into parent dir!"
    ok("T2.12: All 6 relabel contexts match R2 file_contexts 100% + missing OobePreferences creates cleanly in target dir")

    # T2.13: Adversarial hardening regressions:
    #   (a) leading-zero octal args rejected at CLI validation (exit 2, no runtime arithmetic crash)
    #   (b) >MAX_PATH_SEGS (66-deep) symlink fails closed (zero escape write)
    #   (c) relative --status-file without '/' writes regular file (not dir)
    #   (d) 2-colon non-SELinux field 5 (e.g. '12:34:56' timestamp) does NOT poison LABELED_OOBE_DIRS
    #   (e) _mdb-without-_sdb enforces cooldown & MAX_RESTARTS=2 cap when meta never heals
    for flag, bad_val in (
        ("--watch-sec", "08"),
        ("--poll-ms", "0500"),
        ("--cooldown-sec", "09"),
        ("--no-sdb-heal-sec", "08"),
        ("--max-restarts", "02"),
    ):
        rc_oct = subprocess.run(["/bin/sh", str(OOBE_SH), flag, bad_val], capture_output=True, text=True)
        assert rc_oct.returncode == 2, f"Expected exit 2 for {flag}={bad_val}, got {rc_oct.returncode}: {rc_oct.stderr}"

    d_deep = scratch / "t2_deep66"
    deep_leaf = d_deep
    for idx in range(66):
        deep_leaf = deep_leaf / f"s{idx}"
    deep_leaf.parent.mkdir(parents=True)
    ext_escape = scratch / "t2_ext_escape"
    ext_escape.mkdir()
    os.symlink(str(ext_escape), str(deep_leaf))
    r_deep = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--sync-prefs-only",
            "--data-root", str(d_deep), "--status-file", str(deep_leaf / "escaped.status"),
            "--sqlite3", sqlite_bin,
        ],
        capture_output=True, text=True, check=True,
    )
    assert not (ext_escape / "escaped.status").exists(), "66-deep symlink escaped DATA_ROOT!"
    assert "DIJUN_OOBE_GUARD=PASS" in r_deep.stdout

    d_rel_cwd = scratch / "t2_rel_cwd"
    d_rel_cwd.mkdir()
    d_rel_data = scratch / "t2_rel_data"
    d_rel_data.mkdir()
    subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--sync-prefs-only",
            "--data-root", str(d_rel_data), "--status-file", "local_guard.status",
            "--sqlite3", sqlite_bin,
        ],
        cwd=str(d_rel_cwd),
        capture_output=True, text=True, check=True,
    )
    assert (d_rel_cwd / "local_guard.status").is_file() and not (d_rel_cwd / "local_guard.status").is_dir()

    d_ts = scratch / "t2_ts_col5"
    (d_ts / "app/el1/0").mkdir(parents=True)
    ts_calls = scratch / "t2_ts_calls.txt"
    ts_calls.write_text("0", encoding="utf-8")
    ts_chcon_cnt = scratch / "t2_ts_chcon.txt"
    ts_chcon_cnt.write_text("0", encoding="utf-8")
    ts_ls = scratch / "ts_ls.py"
    ts_ls.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        f"cf = {str(ts_calls)!r}\n"
        "n = int(open(cf).read()) + 1\n"
        "open(cf, 'w').write(str(n))\n"
        "if n == 1:\n"
        "    print(f'drwxr-x--x 2 root system 12:34:56 4096 2026-12-06 {sys.argv[2]}')\n"
        "else:\n"
        "    print(f'drwxr-x--x 2 root system u:object_r:unlabeled:s0 4096 2026-12-06 {sys.argv[2]}')\n",
        encoding="utf-8",
    )
    os.chmod(ts_ls, 0o755)
    ts_ch = scratch / "ts_chcon.py"
    ts_ch.write_text(
        f"#!{sys.executable}\n"
        f"cf = {str(ts_chcon_cnt)!r}\n"
        "n = int(open(cf).read()) + 1\n"
        "open(cf, 'w').write(str(n))\n",
        encoding="utf-8",
    )
    os.chmod(ts_ch, 0o755)
    r_ts = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--heal-boot",
            "--data-root", str(d_ts), "--proc-root", str(mproc),
            "--sqlite3", sqlite_bin, "--ls-cmd", str(ts_ls), "--chcon-cmd", str(ts_ch),
            "--watch-sec", "1", "--poll-ms", "200",
        ],
        capture_output=True, text=True, timeout=10, check=True,
    )
    assert int(ts_chcon_cnt.read_text(encoding="utf-8")) == 1 and "dirs_relabeled=1" in r_ts.stdout, r_ts.stdout

    d_cap = scratch / "t2_nosdb_cap"
    make_meta_db(d_cap / "service/el1/public/database/distributeddata/meta/h1/single_ver/main/gen_natural_store.db", False)
    cap_log = scratch / "t2_cap_kills.txt"
    cap_kill = scratch / "t2_cap_kill.sh"
    cap_kill.write_text(
        f"#!/bin/sh\n"
        f"{sys.executable} -c 'import time; print(f\"{{time.monotonic():.3f}}\")' >> \"{cap_log}\"\n",
        encoding="utf-8",
    )
    os.chmod(cap_kill, 0o755)
    r_cap = subprocess.run(
        [
            "/bin/sh", str(OOBE_SH), "--heal-boot",
            "--data-root", str(d_cap), "--proc-root", str(mproc),
            "--sqlite3", sqlite_bin, "--kill-cmd", str(cap_kill),
            "--no-sdb-heal-sec", "1", "--cooldown-sec", "2", "--max-restarts", "2",
            "--watch-sec", "5", "--poll-ms", "200",
        ],
        capture_output=True, text=True, timeout=15, check=True,
    )
    ktimes = [float(x) for x in cap_log.read_text(encoding="utf-8").splitlines()]
    assert len(ktimes) == 2 and (ktimes[1] - ktimes[0]) >= 1.90, f"Unexpected kill timings: {ktimes}"
    assert "restarts=2 " in r_cap.stdout and "meta=missing_settingsdata_meta" in r_cap.stdout, r_cap.stdout
    ok(f"T2.13: Hardening PASS (octal exit 2, 66-deep symlink fail-closed, relative status file, 12:34:56 no-poison, cooldown={ktimes[1]-ktimes[0]:.2f}s & max-restarts=2)")


def test_task3_vsync_patcher(scratch: Path) -> None:
    stock_bytes = erofs_cat("/system/lib64/libchipset_vsync.z.so")
    assert len(stock_bytes) == 38_608
    assert hashlib.sha256(stock_bytes).hexdigest() == STOCK_VSYNC_SHA

    stock_p = scratch / "stock.so"
    stock_p.write_bytes(stock_bytes)
    r1_p = scratch / "r1.so"
    r2_p = scratch / "r2.so"
    rev_p = scratch / "reverted.so"
    rep_p = scratch / "report.json"

    def run_p(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-B", str(VSYNC_PATCHER), *args],
            capture_output=True, text=True, check=check,
        )

    # --verify on stock
    v_stock = run_p("--verify", "--expect", "stock", str(stock_p))
    assert "state=stock" in v_stock.stdout
    assert run_p("--verify", "--expect", "patched", str(stock_p), check=False).returncode == 1

    # Double-pass R1 == R2
    run_p("--apply", "--in", str(stock_p), "--out", str(r1_p), "--json-report", str(rep_p))
    run_p("--apply", "--in", str(stock_p), "--out", str(r2_p))
    b1, b2 = r1_p.read_bytes(), r2_p.read_bytes()
    assert b1 == b2, "R1 != R2!"
    assert hashlib.sha256(b1).hexdigest() == PATCHED_VSYNC_SHA
    rep = json.loads(rep_p.read_text(encoding="utf-8"))
    assert rep["patch_window_bytes"] == 16 and rep["bytes_modified"] == 15 and rep["final_state"] == "patched"

    # Every differing byte MUST lie strictly inside the two 8-byte patch windows (0x74c5 is 0x00 in both)
    diffs = [i for i, (a, b) in enumerate(zip(stock_bytes, b1)) if a != b]
    expected_window = set(range(0x740C, 0x7414)) | set(range(0x74C4, 0x74CC))
    assert set(diffs) <= expected_window, f"Diff outside patch windows: {[hex(x) for x in diffs if x not in expected_window]}"
    assert diffs == sorted(expected_window - {0x74C5}), f"Unexpected byte diff offsets: {[hex(x) for x in diffs]}"
    assert stock_bytes[0x74C5] == 0x00 and b1[0x74C5] == 0x00
    assert hashlib.sha256(b1[0x7000:0x740C]).hexdigest() == CFI_CHECK_SHA
    assert b1[0x7584:0x758C] == bytes.fromhex("a2ffff17cfffff17")
    ok("T3.1: R1==R2 patched libchipset_vsync.z.so strictly inside 2x8B window (15/16 bytes flipped, 0x74c5=0x00), __cfi_check & CFI jump table untouched")

    # Idempotent re-apply & verify patched
    r_idem = run_p("--apply", str(r1_p))
    assert "changed=0" in r_idem.stdout
    v_pat = run_p("--verify", "--expect", "patched", str(r1_p))
    assert "state=patched" in v_pat.stdout
    assert run_p("--verify", "--expect", "stock", str(r1_p), check=False).returncode == 1

    # llvm-objdump instruction verification
    def objdump(start: int, stop: int) -> str:
        return subprocess.run(
            ["llvm-objdump", "-d", f"--start-address={hex(start)}", f"--stop-address={hex(stop)}", str(r1_p)],
            capture_output=True, text=True, check=True,
        ).stdout

    d_init = objdump(0x840C, 0x8414)
    d_set = objdump(0x84C4, 0x84CC)
    d_jmp = objdump(0x8584, 0x858C)
    assert "52800000" in d_init and "mov" in d_init and "w0" in d_init and "d65f03c0" in d_init and "ret" in d_init, d_init
    assert "52800000" in d_set and "mov" in d_set and "w0" in d_set and "d65f03c0" in d_set and "ret" in d_set, d_set
    assert "17ffffa2" in d_jmp and "0x840c" in d_jmp and "17ffffcf" in d_jmp and "0x84c4" in d_jmp, d_jmp
    ok("T3.2: llvm-objdump confirms mov w0,#0; ret at 0x840c & 0x84c4 and intact b 0x840c / b 0x84c4 at 0x8584/0x8588")

    # --revert round-trip (copy + in-place) and idempotency
    run_p("--revert", "--in", str(r1_p), "--out", str(rev_p))
    assert hashlib.sha256(rev_p.read_bytes()).hexdigest() == STOCK_VSYNC_SHA
    run_p("--revert", str(r2_p))
    assert hashlib.sha256(r2_p.read_bytes()).hexdigest() == STOCK_VSYNC_SHA
    r_rev_idem = run_p("--revert", str(r2_p))
    assert "changed=0" in r_rev_idem.stdout
    ok("T3.3: --revert copy & in-place round-trip restored exact stock SHA-256 + idempotent")

    # Adversarial fail-closed tamper tests
    tamper_cases = [
        ("text_outside", lambda buf: buf.__setitem__(0x4010, buf[0x4010] ^ 1)),
        ("cfi_check", lambda buf: buf.__setitem__(0x7004, buf[0x7004] ^ 1)),
        ("cfi_jmptab", lambda buf: buf.__setitem__(0x7584, buf[0x7584] ^ 1)),
        ("partial_patch", lambda buf: buf.__setitem__(slice(0x740C, 0x7414), bytes.fromhex("00008052c0035fd6"))),
        ("bad_site_bytes", lambda buf: buf.__setitem__(0x74C4, buf[0x74C4] ^ 0xFF)),
        ("truncated", lambda buf: buf.pop()),
    ]
    for name, mut in tamper_cases:
        buf = bytearray(stock_bytes)
        mut(buf)
        tp = scratch / f"tamper_{name}.so"
        tp.write_bytes(bytes(buf))
        before = tp.read_bytes()
        for flag in ("--verify", "--apply", "--revert"):
            rc = run_p(flag, str(tp), check=False).returncode
            assert rc == 1, f"tamper {name} unexpectedly succeeded under {flag}"
            assert tp.read_bytes() == before, f"tamper {name} mutated input on failure!"

    # Symlink rejection (input & output)
    sym_in = scratch / "sym_in.so"
    os.symlink(str(stock_p), str(sym_in))
    assert run_p("--verify", str(sym_in), check=False).returncode == 1
    sym_out = scratch / "sym_out.so"
    os.symlink(str(rev_p), str(sym_out))
    assert run_p("--apply", "--in", str(stock_p), "--out", str(sym_out), check=False).returncode == 1
    assert hashlib.sha256(rev_p.read_bytes()).hexdigest() == STOCK_VSYNC_SHA
    ok(f"T3.4: {len(tamper_cases)} tamper cases + symlink in/out all fail-closed without mutation")

    # T3.5: Binary proof librender_service.z.so treats w0=0 (!= -1) as success stopping retries + dir/missing fail-closed
    rs_p = scratch / "librender_service.z.so"
    rs_p.write_bytes(erofs_cat("/system/lib64/librender_service.z.so"))
    d_conn = subprocess.run(
        ["llvm-objdump", "-d", "--start-address=0x541088", "--stop-address=0x5410a8", str(rs_p)],
        capture_output=True, text=True, check=True,
    ).stdout
    d_post = subprocess.run(
        ["llvm-objdump", "-d", "--start-address=0x2741b0", "--stop-address=0x2741d0", str(rs_p)],
        capture_output=True, text=True, check=True,
    ).stdout
    assert "3100041f" in d_conn and "cmn" in d_conn and "b.ne" in d_conn, d_conn
    assert "3100041f" in d_post and "cmn" in d_post and "b.ne" in d_post, d_post

    out_dir = scratch / "existing_dir_out"
    out_dir.mkdir()
    r_dir = run_p("--apply", "--in", str(stock_p), "--out", str(out_dir), check=False)
    assert r_dir.returncode == 1 and "PATCH_LIBCHIPSET_VSYNC=FAIL" in r_dir.stderr and "Traceback" not in r_dir.stderr
    r_jdir = run_p("--verify", str(stock_p), "--json-report", str(out_dir), check=False)
    assert r_jdir.returncode == 1 and "PATCH_LIBCHIPSET_VSYNC=FAIL" in r_jdir.stderr and "Traceback" not in r_jdir.stderr
    r_miss = run_p("--verify", str(scratch / "does_not_exist.so"), check=False)
    assert r_miss.returncode == 1 and "PATCH_LIBCHIPSET_VSYNC=FAIL" in r_miss.stderr
    ok("T3.5: Binary proof librender_service.z.so checks cmn w0,#1; b.ne (0 stops retries) + dir/missing fail-closed cleanly")

    # T3.6: Adversarial non-regular FIFO in/out, directory input, --verify --out, and EACCES fail-closed
    fifo_p = scratch / "special_fifo"
    os.mkfifo(fifo_p)
    r_fin = run_p("--verify", str(fifo_p), check=False)
    assert r_fin.returncode == 1 and "non-regular" in r_fin.stderr and "Traceback" not in r_fin.stderr, r_fin.stderr
    r_fout = run_p("--apply", "--in", str(stock_p), "--out", str(fifo_p), check=False)
    assert r_fout.returncode == 1 and "non-regular" in r_fout.stderr and "Traceback" not in r_fout.stderr, r_fout.stderr
    assert fifo_p.is_fifo(), "FIFO output target was destroyed!"
    r_din = run_p("--verify", str(out_dir), check=False)
    assert r_din.returncode == 1 and "directory" in r_din.stderr and "Traceback" not in r_din.stderr, r_din.stderr
    r_vout = run_p("--verify", "--in", str(stock_p), "--out", str(scratch / "nope.so"), check=False)
    assert r_vout.returncode == 2 and not (scratch / "nope.so").exists()
    ro_dir = scratch / "no_perm_dir"
    ro_dir.mkdir()
    os.chmod(ro_dir, 0o000)
    try:
        r_acc_in = run_p("--verify", str(ro_dir / "x.so"), check=False)
        assert r_acc_in.returncode == 1 and "Traceback" not in r_acc_in.stderr
        r_acc_out = run_p("--apply", "--in", str(stock_p), "--out", str(ro_dir / "out.so"), check=False)
        assert r_acc_out.returncode == 1 and "Traceback" not in r_acc_out.stderr
    finally:
        os.chmod(ro_dir, 0o755)
    ok("T3.6: FIFO in/out preserved & rejected, dir input explicit error, --verify --out exit 2, EACCES zero Traceback")


def test_zero_middle_dot_and_no_pyc() -> None:
    for p in (SB_JSON, ISO_JSON, VISO_JSON, SB_TEST, OOBE_SH, VSYNC_PATCHER, Path(__file__)):
        txt = p.read_text(encoding="utf-8")
        assert "\u00b7" not in txt, f"Forbidden U+00B7 found in {p}"
    ok("T4: Zero U+00B7 middle-dot character across all touched/created files")


def main() -> int:
    tmp_parent = WS_ROOT / ".build_tmp"
    tmp_parent.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="wov_test_", dir=str(tmp_parent)))
    try:
        test_task1_wechat_sandbox(scratch)
        test_task2_oobe_guard(scratch)
        test_task3_vsync_patcher(scratch)
        test_zero_middle_dot_and_no_pyc()
        print(f"TEST_WECHAT_OOBE_VSYNC_FIXES=PASS checks={checks}")
        return 0
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
