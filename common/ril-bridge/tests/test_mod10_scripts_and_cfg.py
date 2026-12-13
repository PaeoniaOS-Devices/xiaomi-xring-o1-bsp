#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mod10 Scripts, Configs & Call-Capture Patcher Unit Tests (python3 -B, zero .pyc)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
WS_ROOT = BSP_ROOT.parents[1]
PATCHER = BSP_ROOT / "bsp/ril-bridge/scripts/patch_mod10_call_capture.py"
HW_ONCE = BSP_ROOT / "bsp/perf-standby/scripts/dijun_early_hw_once.sh"
SIDECAR_CFG = BSP_ROOT / "bsp/perf-standby/configs/00c/init.dijun.sidecar.cfg"
POWER_CFG = BSP_ROOT / "bsp/perf-standby/configs/00c/init.dijun.power_perf.cfg"
DAC_FILE = BSP_ROOT / "bsp/perf-standby/configs/00c/dijun_core.para.dac"

R2_SYS_IMG = WS_ROOT / "local-build/alpha-preview/release-bundle-r2/images/system_b.img"
DUMP_EROFS = WS_ROOT / "tools/erofs-utils-1.9.4/dump.erofs"
R2_SO = WS_ROOT / ".build_tmp/mod10_r2_extract/sys/libtel_call_manager.z.so"
R1_SO = WS_ROOT / ".build_tmp/mod10_r2_extract/sys/libtel_call_manager_r1stock.z.so"
R2_CFG = WS_ROOT / ".build_tmp/mod10_r2_extract/sys/foundation.cfg"
R1_CFG = WS_ROOT / ".build_tmp/mod10_r2_extract/sys/foundation_r1stock.cfg"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess:
    e = os.environ.copy() if env is None else env.copy()
    e["PYTHONDONTWRITEBYTECODE"] = "1"
    e["LC_ALL"] = "C"
    proc = subprocess.run(cmd, env=e, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"CMD FAILED rc={proc.returncode}: {cmd}\n{proc.stdout}\n{proc.stderr}")
    return proc


def extract_erofs_file(img: Path, erofs_path: str, dst: Path) -> None:
    proc = subprocess.run(
        [str(DUMP_EROFS), "--cat", f"--path={erofs_path}", str(img)],
        capture_output=True,
    )
    if proc.returncode != 0 or not proc.stdout:
        raise RuntimeError(f"dump.erofs failed for {erofs_path} in {img}: {proc.stderr.decode('utf-8', 'replace')}")
    dst.write_bytes(proc.stdout)


def test_patcher_against_r2_and_r1() -> None:
    assert PATCHER.is_file()
    with tempfile.TemporaryDirectory(prefix="mod10_patch_ut_") as td:
        tdp = Path(td)
        r2_so = R2_SO
        r2_cfg = R2_CFG
        if not r2_so.is_file() or not r2_cfg.is_file():
            assert R2_SYS_IMG.is_file(), f"Missing R2 system_b.img: {R2_SYS_IMG}"
            assert DUMP_EROFS.is_file(), f"Missing dump.erofs: {DUMP_EROFS}"
            r2_so = tdp / "r2_libtel_call_manager.z.so"
            r2_cfg = tdp / "r2_foundation.cfg"
            extract_erofs_file(R2_SYS_IMG, "/system/lib64/libtel_call_manager.z.so", r2_so)
            extract_erofs_file(R2_SYS_IMG, "/system/etc/init/foundation.cfg", r2_cfg)

        tested = 0
        for label, src_so, orig_src, src_cfg in [
            ("r2", r2_so, 7, r2_cfg),
            ("r1_stock", R1_SO, 9, R1_CFG),
        ]:
            if not src_so.is_file() or not src_cfg.is_file():
                continue
            tested += 1
            orig_so_sha = sha256_file(src_so)
            orig_cfg_sha = sha256_file(src_cfg)

            out1_so = tdp / f"{label}_r1.so"
            out2_so = tdp / f"{label}_r2.so"
            out1_cfg = tdp / f"{label}_r1.cfg"
            out2_cfg = tdp / f"{label}_r2.cfg"

            # Apply R1
            run_cmd([
                sys.executable, "-B", str(PATCHER), "--apply",
                "--call-manager-in", str(src_so), "--call-manager-out", str(out1_so),
                "--foundation-in", str(src_cfg), "--foundation-out", str(out1_cfg),
            ])
            # Verify passes on patched outputs
            run_cmd([
                sys.executable, "-B", str(PATCHER), "--verify",
                "--call-manager-in", str(out1_so),
                "--foundation-in", str(out1_cfg),
            ])
            # Check exact byte value at 0x2dd68 == 0x04 and capturerFlags == 0
            b_so = out1_so.read_bytes()
            st_val, fl_val = struct.unpack_from("<II", b_so, 0x2DD68)
            assert st_val == 0x04 and fl_val == 0, f"{label}: bad literal {(st_val, fl_val)}"

            # Check foundation.cfg JSON valid and BOTH permission & permission_acls contain RECORD_VOICE_CALL
            j = json.loads(out1_cfg.read_text(encoding="utf-8"))
            svc = next(s for s in j["services"] if s["name"] == "foundation")
            assert svc["permission"].count("ohos.permission.RECORD_VOICE_CALL") == 1
            assert svc["permission_acls"].count("ohos.permission.RECORD_VOICE_CALL") == 1

            # Idempotent re-apply -> R1 == R2
            run_cmd([
                sys.executable, "-B", str(PATCHER), "--apply",
                "--call-manager-in", str(out1_so), "--call-manager-out", str(out2_so),
                "--foundation-in", str(out1_cfg), "--foundation-out", str(out2_cfg),
            ])
            assert sha256_file(out1_so) == sha256_file(out2_so)
            assert sha256_file(out1_cfg) == sha256_file(out2_cfg)

            # Revert restores EXACT original SHA-256!
            rev_so = tdp / f"{label}_rev.so"
            rev_cfg = tdp / f"{label}_rev.cfg"
            run_cmd([
                sys.executable, "-B", str(PATCHER), "--revert",
                "--orig-source-type", str(orig_src),
                "--call-manager-in", str(out1_so), "--call-manager-out", str(rev_so),
                "--foundation-in", str(out1_cfg), "--foundation-out", str(rev_cfg),
            ])
            assert sha256_file(rev_so) == orig_so_sha, f"{label}: SO revert SHA mismatch"
            assert sha256_file(rev_cfg) == orig_cfg_sha, f"{label}: CFG revert SHA mismatch"

        assert tested >= 1, "No real R2/R1 call-capture inputs were tested!"

        # Negative test: corrupt code anchor must fail closed
        bad_so = tdp / "bad_anchor.so"
        raw = bytearray(r2_so.read_bytes())
        raw[0x62C5C] ^= 0xFF
        bad_so.write_bytes(bytes(raw))
        p = run_cmd([
            sys.executable, "-B", str(PATCHER), "--apply",
            "--call-manager-in", str(bad_so),
        ], check=False)
        assert p.returncode != 0

    print(f"  [PASS] CALL_CAPTURE_PATCHER_R2_R1_REVERT_R1EQ2 (tested={tested})")


def test_early_hw_once_auto_and_hygiene() -> None:
    text = HW_ONCE.read_text(encoding="utf-8")
    lines = text.splitlines()
    assert len(lines) <= 115, f"dijun_early_hw_once.sh has {len(lines)} lines (>115)"
    assert "\u00b7" not in text, "Forbidden middle dot U+00B7 in dijun_early_hw_once.sh"
    run_cmd(["sh", "-n", str(HW_ONCE)])

    code = "\n".join(ln for ln in lines if not ln.lstrip().startswith("#"))
    for pat, lbl in [
        (r"\btr\b", "tr"),
        (r"\bawk\b", "awk"),
        (r"grep\s+[^#\n]*\\\|", "grep \\|"),
        (r"<<\s*['\"]?EOF", "<<EOF"),
        (r"\brm\s+-[a-zA-Z]*rf", "recursive-remove"),
    ]:
        assert not re.search(pat, code), f"Forbidden {lbl} in dijun_early_hw_once.sh"

    with tempfile.TemporaryDirectory(prefix="mod10_hwonce_") as td:
        tdp = Path(td)
        poison = tdp / "poison"
        poison.mkdir()
        plog = tdp / "poison.log"
        for tool in ("adb", "fastboot", "hdc", "tr", "awk", "sed"):
            tp = poison / tool
            tp.write_text(f"#!/bin/sh\necho {tool} >> {plog}\nexit 99\n", encoding="utf-8")
            tp.chmod(0o755)
        env = {"PATH": f"{poison}:/usr/bin:/bin", "LC_ALL": "C"}

        def mk_sr(name: str) -> Path:
            sr = tdp / name
            (sr / "sys/class/xm_power/charger/smart_charge").mkdir(parents=True)
            (sr / "sys/class/xm_power/charger/smart_charge/smart_chg").write_text("0\n")
            (sr / "sys/class/backlight/panel0-backlight").mkdir(parents=True)
            (sr / "sys/class/backlight/panel0-backlight/brightness").write_text("2048\n")
            return sr

        # 1. --mode auto with persisted persist.dijun.unattended_mode=1 -> preserves 1 & arms 5242897
        sr1 = mk_sr("auto_unatt")
        pp = sr1 / "data/service/el1/startup/parameters/public_persist_parameters"
        pp.parent.mkdir(parents=True)
        pp.write_text("persist.dijun.unattended_mode=1\n")
        run_cmd(["sh", str(HW_ONCE), "--sysroot", str(sr1), "--mode", "auto"], env=env)
        assert (sr1 / "data/vendor/dijun/unattended_mode").read_text().strip() == "1"
        assert (sr1 / "sys/class/xm_power/charger/smart_charge/smart_chg").read_text().strip() == "5242897"
        assert (sr1 / "sys/class/backlight/panel0-backlight/brightness").read_text().strip() == "2048"

        # 2. --mode auto with no unattended flag -> daily 0 & 5242896
        sr2 = mk_sr("auto_daily")
        run_cmd(["sh", str(HW_ONCE), "--sysroot", str(sr2), "--mode", "auto"], env=env)
        assert (sr2 / "data/vendor/dijun/unattended_mode").read_text().strip() == "0"
        assert (sr2 / "sys/class/xm_power/charger/smart_charge/smart_chg").read_text().strip() == "5242896"

        # 3. --mode auto with persisted unattended=1 + policy_source=user (bypass=0) -> keeps unattended=1, respects user 5242896
        sr3 = mk_sr("auto_user_override")
        pp3 = sr3 / "data/service/el1/startup/parameters/public_persist_parameters"
        pp3.parent.mkdir(parents=True)
        pp3.write_text("persist.dijun.unattended_mode=1\n")
        pol3 = sr3 / "data/vendor/dijun/charging_policy.conf"
        pol3.parent.mkdir(parents=True)
        pol3.write_text("charge_limit_pct=100\nbypass_80_enabled=0\npolicy_source=user\n")
        run_cmd(["sh", str(HW_ONCE), "--sysroot", str(sr3), "--mode", "auto"], env=env)
        assert (sr3 / "data/vendor/dijun/unattended_mode").read_text().strip() == "1"
        assert (sr3 / "sys/class/xm_power/charger/smart_charge/smart_chg").read_text().strip() == "5242896"

        # 4. --mode auto with persisted unattended=1 + policy_source=seed (bypass=0) -> arms 5242897
        sr4 = mk_sr("auto_seed_override")
        pp4 = sr4 / "data/service/el1/startup/parameters/public_persist_parameters"
        pp4.parent.mkdir(parents=True)
        pp4.write_text("persist.dijun.unattended_mode=1\n")
        pol4 = sr4 / "data/vendor/dijun/charging_policy.conf"
        pol4.parent.mkdir(parents=True)
        pol4.write_text("charge_limit_pct=100\nbypass_80_enabled=0\npolicy_source=seed\n")
        run_cmd(["sh", str(HW_ONCE), "--sysroot", str(sr4), "--mode", "auto"], env=env)
        assert (sr4 / "data/vendor/dijun/unattended_mode").read_text().strip() == "1"
        assert (sr4 / "sys/class/xm_power/charger/smart_charge/smart_chg").read_text().strip() == "5242897"

        # 5. Round-2 adversarial fix: --mode daily with policy_source=seed (bypass=1) -> MUST restore 5242896 (not stuck at 80%!)
        sr5 = mk_sr("daily_seed80_restore")
        pol5 = sr5 / "data/vendor/dijun/charging_policy.conf"
        pol5.parent.mkdir(parents=True)
        pol5.write_text("charge_limit_pct=80\nbypass_80_enabled=1\npolicy_source=seed\n")
        run_cmd(["sh", str(HW_ONCE), "--sysroot", str(sr5), "--mode", "daily"], env=env)
        assert (sr5 / "data/vendor/dijun/unattended_mode").read_text().strip() == "0"
        assert (sr5 / "sys/class/xm_power/charger/smart_charge/smart_chg").read_text().strip() == "5242896"

        # 6. Explicit persist.dijun.unattended_mode=0 MUST override stale /data/vendor/dijun/unattended_mode=1!
        sr6 = mk_sr("auto_explicit_zero_clears_stale")
        pp6 = sr6 / "data/service/el1/startup/parameters/public_persist_parameters"
        pp6.parent.mkdir(parents=True)
        pp6.write_text('persist.dijun.unattended_mode="1"\npersist.dijun.unattended_mode="0"\n')
        um6 = sr6 / "data/vendor/dijun/unattended_mode"
        um6.parent.mkdir(parents=True)
        um6.write_text("1\n")
        run_cmd(["sh", str(HW_ONCE), "--sysroot", str(sr6), "--mode", "auto"], env=env)
        assert um6.read_text().strip() == "0"
        assert (sr6 / "sys/class/xm_power/charger/smart_charge/smart_chg").read_text().strip() == "5242896"

        # 7. Quoted persist_parameters last-line-wins ("0" -> "1")
        sr7 = mk_sr("auto_quoted_last_wins")
        pp7 = sr7 / "data/service/el1/startup/parameters/persist_parameters"
        pp7.parent.mkdir(parents=True)
        pp7.write_text('persist.dijun.unattended_mode="0"\npersist.dijun.unattended_mode="1"\n')
        run_cmd(["sh", str(HW_ONCE), "--sysroot", str(sr7), "--mode", "auto"], env=env)
        assert (sr7 / "data/vendor/dijun/unattended_mode").read_text().strip() == "1"
        assert (sr7 / "sys/class/xm_power/charger/smart_charge/smart_chg").read_text().strip() == "5242897"

        # 8. Mixed charging_policy.conf=seed + charge_policy.cfg=user(auto_bypass=0) with unattended=1 -> respects user 5242896
        sr8 = mk_sr("auto_cfg_user_override")
        pp8 = sr8 / "data/service/el1/startup/parameters/public_persist_parameters"
        pp8.parent.mkdir(parents=True)
        pp8.write_text("persist.dijun.unattended_mode=1\n")
        (sr8 / "data/vendor/dijun").mkdir(parents=True)
        (sr8 / "data/vendor/dijun/charging_policy.conf").write_text(
            "charge_limit_pct=100\nbypass_80_enabled=0\npolicy_source=seed\n"
        )
        (sr8 / "data/vendor/dijun/charge_policy.cfg").write_text(
            "cap_pct=100\nauto_bypass=0\npolicy_source=user\n"
        )
        run_cmd(["sh", str(HW_ONCE), "--sysroot", str(sr8), "--mode", "auto"], env=env)
        assert (sr8 / "data/vendor/dijun/unattended_mode").read_text().strip() == "1"
        assert (sr8 / "sys/class/xm_power/charger/smart_charge/smart_chg").read_text().strip() == "5242896"

        assert not plog.exists(), f"Poisoned tool invoked: {plog.read_text()}"

    print("  [PASS] EARLY_HW_ONCE_AUTO_AND_POSIX_HYGIENE")


def test_init_cfgs_and_dac() -> None:
    sc = json.loads(SIDECAR_CFG.read_text(encoding="utf-8"))
    jobs = {j["name"]: j["cmds"] for j in sc["jobs"]}
    svcs = {s["name"]: s for s in sc["services"]}

    # Verify #07 8aa1ae0 baseline preserved!
    assert "start sensor_host" in jobs["post-fs-data"]
    assert "chown location_host gps /data/vendor/gnss" in jobs["post-fs-data"]
    assert "mkdir /data/service/el1/public/dijun_torch 0755 system system" in jobs["post-fs-data"]

    # Verify Mod10 rild barrier wiring!
    assert "start dijun_ril_wait" in jobs["param:bootevent.dijun.sidecar.ready=true"]
    assert "start riladapter_host" not in jobs["param:bootevent.dijun.sidecar.ready=true"]
    assert jobs["param:startup.service.ctl.dijun_ril_wait=5"] == [
        "start riladapter_host",
        "reset telephony_sa",
    ]
    assert svcs["dijun_ril_wait"]["path"] == ["/vendor/bin/dijun_sidecar_wait", "--wait-rild"]
    assert svcs["dijun_ril_wait"]["once"] == 1
    assert svcs["dijun_ril_wait"]["secon"] == "u:r:dijun_sidecar_init:s0"

    # Verify power_perf.cfg
    pp = json.loads(POWER_CFG.read_text(encoding="utf-8"))
    pp_svcs = {s["name"]: s for s in pp["services"]}
    assert pp_svcs["dijun_early_hw_once"]["path"][-2:] == ["--mode", "auto"]
    assert pp_svcs["dijun_daily_power_restore"]["path"][-2:] == ["--mode", "daily"]

    # Verify dijun_core.para.dac single-key permission ONLY
    dac_lines = [ln.strip() for ln in DAC_FILE.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
    assert 'persist.dijun.="root:system:0775"' in dac_lines
    assert 'persist.dijun.unattended_mode="root:shell:0664"' in dac_lines
    shell_lines = [ln for ln in dac_lines if ":shell:" in ln]
    assert sorted(shell_lines) == [
        'persist.dijun.unattended_mode="root:shell:0664"',
    ], f"Unexpected shell DAC broadening (phase1_accept must be stripped): {shell_lines}"

    print("  [PASS] INIT_CFGS_AND_DAC_SINGLE_KEY_GATE")


def main() -> int:
    test_patcher_against_r2_and_r1()
    test_early_hw_once_auto_and_hygiene()
    test_init_cfgs_and_dac()
    print("TEST_MOD10_SCRIPTS_AND_CFG=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
