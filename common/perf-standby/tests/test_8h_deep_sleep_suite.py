#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
test_8h_deep_sleep_suite.py -- Offline Anti-Regression & Security Gate Suite
for bsp/perf-standby/scripts/verify_8h_deep_sleep_suite.sh (Wave P4-B).

Constraints verified:
  - Zero hardcoded user-home absolute paths (all paths derived from Path(__file__))
  - Zero /tmp or /dev/shm usage (scratch created under repo .build_tmp or DIJUN_TEST_DIR)
  - Zero silent SKIP (every scenario executes and asserts strictly)
  - Poisoned-PATH execution (blocks awk/sed/tr/grep/bc/jq/bash/python/perl/mktemp)
  - Static POSIX sh -n, Toybox compatibility, zero source/eval/injection, zero middle dot
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

PERF_STANDBY_DIR = Path(__file__).resolve().parents[1]
SCRIPT = PERF_STANDBY_DIR / "scripts" / "verify_8h_deep_sleep_suite.sh"
SELF_PATH = Path(__file__).resolve()


def pick_scratch_base() -> Path:
    env_dir = os.environ.get("DIJUN_TEST_DIR", "").strip()
    if env_dir:
        base = Path(env_dir)
    else:
        # Derive repo-relative .build_tmp without hardcoding any user path
        base = PERF_STANDBY_DIR.parents[1] / ".build_tmp"
    resolved = str(base.resolve())
    assert not (resolved == "/tmp" or resolved.startswith("/tmp/")), f"Refusing /tmp scratch: {resolved}"
    assert not (resolved == "/dev/shm" or resolved.startswith("/dev/shm/")), f"Refusing /dev/shm scratch: {resolved}"
    base.mkdir(parents=True, exist_ok=True)
    return base


def write_text(p: Path, txt: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(txt, encoding="utf-8")


def build_poisoned_path(bin_dir: Path, include_rm: bool = False) -> str:
    bin_dir.mkdir(parents=True, exist_ok=True)
    allowed = ["sh", "cat", "date", "mkdir", "sort", "head"]
    if include_rm:
        allowed.extend(["rm", "rmdir"])
    for cmd in allowed:
        real = shutil.which(cmd)
        assert real is not None, f"Host missing required POSIX tool: {cmd}"
        os.symlink(real, bin_dir / cmd)

    poisoned = (
        "awk", "gawk", "mawk", "sed", "tr", "grep", "egrep", "fgrep",
        "python", "python3", "perl", "bc", "jq", "bash", "mktemp", "dmesg",
    )
    for cmd in poisoned:
        p = bin_dir / cmd
        p.write_text(
            f"#!/bin/sh\necho POISONED_TOOL_CALLED:{cmd} >&2\nexit 99\n",
            encoding="utf-8",
        )
        p.chmod(0o755)
    return str(bin_dir)


def static_lint() -> None:
    src = SCRIPT.read_text(encoding="utf-8")
    self_src = SELF_PATH.read_text(encoding="utf-8")

    # 1. Zero middle dot (U+00B7 / U+30FB) in both files
    for label, text in ((SCRIPT.name, src), (SELF_PATH.name, self_src)):
        assert "\u00b7" not in text, f"Forbidden U+00B7 in {label}"
        assert "\u30fb" not in text, f"Forbidden U+30FB in {label}"

    # 2. Shebang & hard safety flags
    assert src.startswith("#!/bin/sh\n"), "Script must start with #!/bin/sh"
    assert "\nset -eu\n" in src, "Script must enable set -eu"
    assert "\nset -f\n" in src, "Script must enable set -f (disable globbing)"

    # 3. Strip pure comment lines before checking code patterns
    code_lines = [ln for ln in src.splitlines() if not ln.lstrip().startswith("#")]
    code = "\n".join(code_lines)

    home_tok = "/" + "home" + "/"
    forbidden_patterns = (
        (re.escape(home_tok), "hardcoded user-home absolute path"),
        (r"\\\|", "grep \\| alternation"),
        (r"<<", "heredoc"),
        (r"\[\[", "bash [[ test"),
        (r"\blocal\b", "non-POSIX local keyword"),
        (r"(^|[;&|\s])source\s+", "bash source command"),
        (r"(^|[;&|\s])\.\s+[\"'/$A-Za-z_]", "POSIX dot-include of external file"),
        (r"(^|[;&|\s])eval\s+", "eval command"),
        (r"\bawk\b", "awk command"),
        (r"\bsed\b", "sed command"),
        (r"\btr\b", "tr command"),
        (r"\bbc\b", "bc command"),
        (r"\bjq\b", "jq command"),
        (r"\bgrep\b", "grep command (use POSIX case)"),
        (r"\bmktemp\b", "mktemp command"),
        (r"rm\s+-rf", "recursive-remove"),
        (r"\bdeclare\b", "bash declare"),
        (r"\btypeset\b", "bash typeset"),
        (r"\bfunction\s+[A-Za-z_]", "bash function keyword"),
    )
    for pat, desc in forbidden_patterns:
        assert not re.search(pat, code), f"Forbidden construct ({desc}) in {SCRIPT.name}"

    # 4. Reject hardcoded user-home prefix anywhere in both files (including comments)
    assert home_tok not in src, f"Hardcoded {home_tok} found in {SCRIPT.name}"
    assert home_tok not in self_src, f"Hardcoded {home_tok} found in {SELF_PATH.name}"

    # 5. Executable bit check & POSIX sh -n syntax check
    mode = SCRIPT.stat().st_mode
    assert bool(mode & stat.S_IXUSR), "Script should be executable (+x)"
    r = subprocess.run(["/bin/sh", "-n", str(SCRIPT)], capture_output=True, text=True)
    assert r.returncode == 0, f"sh -n failed:\n{r.stderr}"

    # 6. Check bash compatibility syntax absence via dash if present
    dash_bin = shutil.which("dash")
    if dash_bin:
        rd = subprocess.run([dash_bin, "-n", str(SCRIPT)], capture_output=True, text=True)
        assert rd.returncode == 0, f"dash -n failed:\n{rd.stderr}"


def seed_full_sysfs(
    root: Path,
    *,
    epoch: int,
    mono_sec: int | None,
    uptime: str,
    cap: int,
    charge_counter: int | None,
    batt_status: str = "Discharging",
    usb_online: int = 0,
    wls_online: int = 0,
    mem_sleep: str = "s2idle [deep]",
    ss_succ: int = 10,
    ss_fail: int = 0,
    ss_last_dev: str = "none",
    dir_suspend_stats: bool = True,
    vm_min: str = "32768",
    vm_extra: str = "65536",
    vm_scale: str = "60",
    vm_boost: str = "0",
    tainted: str = "0",
    rtc_dw: str | None = "enabled",
    rtc_cls: str | None = "enabled",
    rtc_pmic: str | None = "enabled",
    boot_id: str | None = "11111111-2222-3333-4444-555555555555",
    rtc_status_txt: str | None = (
        "rtc0_wakeup_nodes=3\n"
        "rtc0_hctosys=1\n"
        "rtc0_wakealarm_present=1\n"
        "extra_keepalive_daemon=0\n"
    ),
    poa_txt: str | None = "armed=0\n",
    b9_txt: str | None = (
        "state=2 screen_on=0 dual_link_req=0 dual_link_active=0 icmp_guard=1 "
        "game_uids=0 transitions=4 rollbacks=0 err_miicmp=0 err_minet=0 err_miwill=0 err_sla=0\n"
    ),
    dmesg_txt: str | None = "[    1.000000] Booting Linux\n",
    proc_modules: str | None = "sla 16384 0 - Live 0x0\nminet 16384 0 - Live 0x0\nmiicmpfilter 16384 0 - Live 0x0\n",
    ws_entries: list[tuple[str, int, int]] | None = None,
    irq_entries: list[tuple[str, list[int], str]] | None = None,
) -> None:
    write_text(root / "proc/dijun_mock_epoch", f"{epoch}\n")
    mono_p = root / "proc/dijun_mock_mono_sec"
    if mono_sec is not None:
        write_text(mono_p, f"{mono_sec}\n")
    elif mono_p.exists():
        mono_p.unlink()
    write_text(root / "proc/uptime", f"{uptime} 0.00\n")
    write_text(root / "sys/power/mem_sleep", f"{mem_sleep}\n")
    write_text(root / "sys/class/power_supply/battery/capacity", f"{cap}\n")
    cc_p = root / "sys/class/power_supply/battery/charge_counter"
    if charge_counter is not None:
        write_text(cc_p, f"{charge_counter}\n")
    elif cc_p.exists():
        cc_p.unlink()
    write_text(root / "sys/class/power_supply/battery/status", f"{batt_status}\n")
    write_text(root / "sys/class/power_supply/usb/online", f"{usb_online}\n")
    write_text(root / "sys/class/power_supply/wireless/online", f"{wls_online}\n")

    ss_base = root / "sys/power/suspend_stats"
    if ss_base.is_file():
        ss_base.unlink()
    elif ss_base.is_dir():
        for child in ss_base.iterdir():
            child.unlink()
        ss_base.rmdir()
    if dir_suspend_stats:
        write_text(ss_base / "success", f"{ss_succ}\n")
        write_text(ss_base / "fail", f"{ss_fail}\n")
        write_text(ss_base / "failed_freeze", "0\n")
        write_text(ss_base / "failed_prepare", "0\n")
        write_text(ss_base / "failed_suspend", f"{ss_fail}\n")
        write_text(ss_base / "failed_suspend_late", "0\n")
        write_text(ss_base / "failed_suspend_noirq", "0\n")
        write_text(ss_base / "last_failed_dev", f"{ss_last_dev}\n")
        write_text(ss_base / "last_failed_errno", "-16\n" if ss_fail else "0\n")
        write_text(ss_base / "last_failed_step", "suspend\n" if ss_fail else "none\n")
    else:
        write_text(
            ss_base,
            f"success: {ss_succ}\nfail: {ss_fail}\nlast_failed_dev: {ss_last_dev}\n"
            f"last_failed_errno: {-16 if ss_fail else 0}\nlast_failed_step: {'suspend' if ss_fail else 'none'}\n",
        )

    write_text(root / "proc/sys/vm/min_free_kbytes", f"{vm_min}\n")
    write_text(root / "proc/sys/vm/extra_free_kbytes", f"{vm_extra}\n")
    write_text(root / "proc/sys/vm/watermark_scale_factor", f"{vm_scale}\n")
    write_text(root / "proc/sys/vm/watermark_boost_factor", f"{vm_boost}\n")
    write_text(root / "proc/sys/kernel/tainted", f"{tainted}\n")
    bid_p = root / "proc/sys/kernel/random/boot_id"
    if boot_id is not None:
        write_text(bid_p, f"{boot_id}\n")
    elif bid_p.exists():
        bid_p.unlink()

    for rel_p, val in (
        ("sys/devices/platform/soc/e0008000.dw_apb_rtc/power/wakeup", rtc_dw),
        ("sys/class/rtc/rtc0/device/power/wakeup", rtc_cls),
        ("sys/devices/platform/soc/spmi_pmic_rtc/power/wakeup", rtc_pmic),
    ):
        node_p = root / rel_p
        if val is not None:
            write_text(node_p, f"{val}\n")
        elif node_p.exists():
            node_p.unlink()

    rs_p = root / "data/vendor/dijun/rtc0_s2idle.status"
    if rtc_status_txt is not None:
        write_text(rs_p, rtc_status_txt)
    elif rs_p.exists():
        rs_p.unlink()

    poa_p = root / "data/vendor/dijun/power_off_alarm.state"
    if poa_txt is not None:
        write_text(poa_p, poa_txt)
    elif poa_p.exists():
        poa_p.unlink()

    b9_p = root / "data/vendor/dijun/net_sla_status.kv"
    if b9_txt is not None:
        write_text(b9_p, b9_txt)
    elif b9_p.exists():
        b9_p.unlink()

    dm_p = root / "proc/dijun_mock_dmesg"
    if dmesg_txt is not None:
        write_text(dm_p, dmesg_txt)
    elif dm_p.exists():
        dm_p.unlink()

    pm_p = root / "proc/modules"
    if proc_modules is not None:
        write_text(pm_p, proc_modules)
    elif pm_p.exists():
        pm_p.unlink()

    ws_p = root / "sys/kernel/debug/wakeup_sources"
    if ws_entries is None:
        ws_entries = [("ws_rtc", 10, 1), ("ws_wlan", 5, 1)]
    ws_lines = ["name\tactive_count\tevent_count\twakeup_count\texpire_count\tactive_since\ttotal_time\tmax_time\tlast_change\tprevent_suspend_time"]
    for name, tot_ms, wcnt in ws_entries:
        ws_lines.append(f"{name}\t10\t10\t{wcnt}\t0\t0\t{tot_ms}\t50\t100\t0")
    write_text(ws_p, "\n".join(ws_lines) + "\n")

    irq_p = root / "proc/interrupts"
    if irq_entries is None:
        irq_entries = [("101", [10, 2], "rtc0"), ("202", [20, 0], "cldma1q2")]
    irq_lines = ["           CPU0       CPU1"]
    for iid, counts, desc in irq_entries:
        cstr = " ".join(f"{c:10d}" for c in counts)
        irq_lines.append(f"{iid:>4s}: {cstr}   GICv3  {desc}")
    write_text(irq_p, "\n".join(irq_lines) + "\n")


def run_suite(poison_path: str, args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = {"PATH": poison_path, "LC_ALL": "C"}
    return subprocess.run(
        ["/bin/sh", str(SCRIPT), *args],
        env=env,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
    )


def run_three_phase(
    poison_path: str,
    root: Path,
    out_dir: Path,
    pre_kwargs: dict,
    post_kwargs: dict,
    eval_args: list[str] | None = None,
    cwd: Path | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict]:
    seed_full_sysfs(root, **pre_kwargs)
    r_pre = run_suite(poison_path, ["--snapshot-pre", str(out_dir), "--sysroot", str(root)], cwd=cwd)
    assert r_pre.returncode == 0, f"snapshot-pre failed:\n{r_pre.stdout}\n{r_pre.stderr}"
    assert "POISONED_TOOL_CALLED" not in r_pre.stderr, r_pre.stderr

    seed_full_sysfs(root, **post_kwargs)
    r_post = run_suite(poison_path, ["--snapshot-post", str(out_dir), "--sysroot", str(root)], cwd=cwd)
    assert r_post.returncode == 0, f"snapshot-post failed:\n{r_post.stdout}\n{r_post.stderr}"
    assert "POISONED_TOOL_CALLED" not in r_post.stderr, r_post.stderr

    r_eval = run_suite(poison_path, ["--evaluate", str(out_dir), *(eval_args or [])], cwd=cwd)
    assert "POISONED_TOOL_CALLED" not in r_eval.stderr, r_eval.stderr
    vjson_path = out_dir / "verdict.json"
    stxt_path = out_dir / "summary.txt"
    assert vjson_path.is_file(), f"verdict.json missing:\n{r_eval.stdout}\n{r_eval.stderr}"
    assert stxt_path.is_file(), "summary.txt missing"
    data = json.loads(vjson_path.read_text(encoding="utf-8"))
    return r_eval, data


def main() -> int:
    static_lint()
    scratch_base = pick_scratch_base()

    results: list[str] = []
    with tempfile.TemporaryDirectory(prefix="p4b_ut_", dir=str(scratch_base)) as td:
        base = Path(td)
        poison = build_poisoned_path(base / "pbin", include_rm=False)
        poison_st = build_poisoned_path(base / "pbin_st", include_rm=True)

        base_pre = dict(
            epoch=1700000000,
            mono_sec=1000,
            uptime="1000.00",
            cap=92,
            charge_counter=5612000,
            ss_succ=10,
            ss_fail=0,
            ws_entries=[("ws_rtc", 10, 1), ("ws_wlan", 5, 1)],
            irq_entries=[("101", [10, 2], "rtc0"), ("202", [20, 0], "cldma1q2")],
        )
        base_post = dict(
            epoch=1700028800,
            mono_sec=1420,
            uptime="29800.00",
            cap=88,
            charge_counter=5368000,
            ss_succ=130,
            ss_fail=0,
            dmesg_txt="[    1.000000] Booting Linux\n[  100.000000] PM: suspend exit\n",
            ws_entries=[("ws_rtc", 60, 4), ("ws_wlan", 15, 2)],
            irq_entries=[("101", [26, 2], "rtc0"), ("202", [30, 0], "cldma1q2")],
        )

        # Scenario 1: Full 8h unplugged deep-sleep PASS_8H_DEEP_SLEEP
        r1, d1 = run_three_phase(poison, base / "s1_sys", base / "s1_out", base_pre, base_post)
        assert r1.returncode == 0, f"S1 expected 0:\n{r1.stdout}\n{r1.stderr}"
        assert d1["verdict"] == "PASS_8H_DEEP_SLEEP"
        assert d1["window_mode"] == "FULL_8H"
        assert d1["acceptance_scope"] == "OFFLINE_OR_LOCAL_SCRIPT_ONLY_NOT_LIVE_ACCEPTED"
        assert all(d1["gates"].values()), d1["gates"]
        assert d1["power"]["delta_pct"] == 4
        assert abs(d1["power"]["pct_per_hour"] - 0.5) < 0.001
        assert d1["window"]["deep_sleep_s"] == 28380
        assert d1["rtc0"]["wakeup_nodes"] == 3
        assert d1["rtc0"]["pmic_rtc_wakeup_enabled"] == 1
        assert d1["wave_h4_b9"]["state"] == 2 and d1["wave_h4_b9"]["icmp_guard"] == 1
        assert d1["wave_h4_b9"]["kmod_sla_loaded"] == 1
        assert d1["wave_h4_b9"]["kmod_minet_loaded"] == 1
        assert d1["wave_h4_b9"]["kmod_miicmpfilter_loaded"] == 1
        assert d1["kernel_health"]["warn_alloc"] == 0 and d1["kernel_health"]["taint_w_post"] == 0
        results.append("S1_PASS_8H_DEEP_SLEEP=OK")

        # Scenario 1b: Short preflight passes honestly as PASS_SHORT_PREFLIGHT (never FULL_8H)
        pre_short = dict(base_pre, epoch=1700000000, mono_sec=1000, uptime="1000.00", cap=90, charge_counter=5490000)
        post_short = dict(base_post, epoch=1700001800, mono_sec=1090, uptime="2800.00", cap=90, charge_counter=5485000, ss_succ=15)
        r1b, d1b = run_three_phase(
            poison, base / "s1b_sys", base / "s1b_out", pre_short, post_short,
            eval_args=["--min-duration-s", "1800"],
        )
        assert r1b.returncode == 0 and d1b["verdict"] == "PASS_SHORT_PREFLIGHT"
        assert d1b["window_mode"] == "SHORT_PREFLIGHT"
        results.append("S1B_SHORT_PREFLIGHT_HONEST_LABEL=OK")

        # Scenario 1c: Armed valid power_off_alarm + pre-existing old warn_alloc not double-counted
        pre_s1c = dict(base_pre, dmesg_txt="[    0.500000] old warn_alloc: pre-boot\n[    1.000000] Booting Linux\n")
        post_s1c = dict(
            base_post,
            poa_txt="armed=1\ntarget_epoch=1700050000\nwake_epoch=1700049940\nboot_lead=60\nupdated_rtc=1700028800\n",
            dmesg_txt="[    0.500000] old warn_alloc: pre-boot\n[    1.000000] Booting Linux\n[  100.000000] PM: suspend exit\n",
        )
        r1c, d1c = run_three_phase(poison, base / "s1c_sys", base / "s1c_out", pre_s1c, post_s1c)
        assert r1c.returncode == 0 and d1c["verdict"] == "PASS_8H_DEEP_SLEEP"
        assert d1c["rtc0"]["poa_armed"] == 1 and d1c["rtc0"]["poa_valid"] is True
        assert d1c["kernel_health"]["warn_alloc"] == 0
        results.append("S1C_POA_ARMED_AND_DMESG_DELTA=OK")

        # Scenario 1d (R1 P0-1): Real Wave P1 format (pmic_rtc_wakeup_enabled=enabled, NO spmi_pmic_rtc wakeup sysfs)
        p1_real_status = (
            "rtc0_wakeup_nodes=2\n"
            "rtc0_hctosys=1\n"
            "rtc0_wakealarm_present=1\n"
            "extra_keepalive_daemon=0\n"
            "pmic_rtc_wakeup_enabled=enabled\n"
        )
        r1d, d1d = run_three_phase(
            poison, base / "s1d_sys", base / "s1d_out",
            dict(base_pre, rtc_pmic=None, rtc_status_txt=p1_real_status),
            dict(base_post, rtc_pmic=None, rtc_status_txt=p1_real_status),
        )
        assert r1d.returncode == 0 and d1d["verdict"] == "PASS_8H_DEEP_SLEEP", d1d["fail_reasons"]
        assert d1d["rtc0"]["pmic_rtc_wakeup_enabled"] == -1
        assert d1d["rtc0"]["dw_rtc_wakeup_enabled"] == 1
        assert d1d["rtc0"]["rtc0_cls_wakeup_enabled"] == 1
        results.append("S1D_WAVE_P1_REAL_RTC_FORMAT=OK")

        # Scenario 2: High battery drain (> 0.8%/h) -> FAIL
        post_drain = dict(base_post, cap=82, charge_counter=5002000)  # 10% / 8h = 1.25%/h
        r2, d2 = run_three_phase(poison, base / "s2_sys", base / "s2_out", base_pre, post_drain)
        assert r2.returncode == 1 and d2["verdict"] == "FAIL"
        assert d2["gates"]["power_ok"] is False
        assert any("drain_pct_per_hour_exceeded" in x for x in d2["fail_reasons"]), d2["fail_reasons"]
        results.append("S2_HIGH_DRAIN_FAIL=OK")

        # Scenario 3: Charging / plugged-in disguise (3 subcases: usb=1, wls=1, charge_counter rebound)
        r3a, d3a = run_three_phase(
            poison, base / "s3a_sys", base / "s3a_out",
            base_pre, dict(base_post, usb_online=1),
        )
        assert r3a.returncode == 1 and d3a["gates"]["unplugged_ok"] is False
        assert any("usb_charging_detected" in x for x in d3a["fail_reasons"])

        r3b, d3b = run_three_phase(
            poison, base / "s3b_sys", base / "s3b_out",
            base_pre, dict(base_post, wls_online=1, batt_status="Charging"),
        )
        assert r3b.returncode == 1 and d3b["gates"]["unplugged_ok"] is False
        assert any("wls_charging_detected" in x for x in d3b["fail_reasons"])

        r3c, d3c = run_three_phase(
            poison, base / "s3c_sys", base / "s3c_out",
            base_pre, dict(base_post, cap=92, charge_counter=5620000),
        )
        assert r3c.returncode == 1 and d3c["gates"]["unplugged_ok"] is False
        assert any("charge_counter_increased" in x for x in d3c["fail_reasons"])

        # R1 P0-2: Mid-sleep crash reboot (boot_id changed + uptime/awake rollback MUST NOT fake 100%)
        r3d, d3d = run_three_phase(
            poison, base / "s3d_sys", base / "s3d_out",
            base_pre,
            dict(
                base_post,
                boot_id="99999999-8888-7777-6666-555555555555",
                uptime="45.00",
                mono_sec=45,
            ),
        )
        assert r3d.returncode == 1 and d3d["gates"]["suspend_ok"] is False
        assert d3d["window"]["boot_id_match"] is False
        assert d3d["window"]["residency_pct"] == 0.0
        assert any("boot_id_changed_reboot_detected" in x for x in d3d["fail_reasons"])
        assert any("uptime_rollback_reboot_detected" in x for x in d3d["fail_reasons"])
        assert any("awake_sec_rollback_reboot_detected" in x for x in d3d["fail_reasons"])

        r3e, d3e = run_three_phase(
            poison, base / "s3e_sys", base / "s3e_out",
            dict(base_pre, boot_id=None), base_post,
        )
        assert r3e.returncode == 1 and d3e["window"]["boot_id_match"] is False
        assert any("boot_id_missing" in x for x in d3e["fail_reasons"])

        # R1 P0-3: s2idle & freeze MUST FAIL per AGENTS.md #8 (mem [deep] only)
        r3f, d3f = run_three_phase(
            poison, base / "s3f_sys", base / "s3f_out",
            base_pre, dict(base_post, mem_sleep="[s2idle] deep"),
        )
        assert r3f.returncode == 1 and d3f["gates"]["suspend_ok"] is False
        assert d3f["window"]["sleep_mode"] == "s2idle"
        assert d3f["window"]["deep_sleep_s"] == 28380
        assert any("mem_sleep_s2idle_forbidden_must_be_deep" in x for x in d3f["fail_reasons"])

        r3g, d3g = run_three_phase(
            poison, base / "s3g_sys", base / "s3g_out",
            base_pre, dict(base_post, mem_sleep="[freeze] deep"),
        )
        assert r3g.returncode == 1 and d3g["gates"]["suspend_ok"] is False
        assert any("mem_sleep_freeze_forbidden_must_be_deep" in x for x in d3g["fail_reasons"])
        results.append("S3_CHARGING_REBOOT_S2IDLE_FAIL=OK(7/7)")

        # Scenario 4: warn_alloc / page alloc failure / [W] Taint (bit 9 = 512) / kCFI / noise counters
        dmesg_fault = (
            "[    1.000000] Booting Linux\n"
            "[  200.000000] kworker: page allocation failure: order:0\n"
            "[  200.001000] warn_alloc: 1 callbacks suppressed\n"
            "[  201.000000] mitee runtime log overflow lost=128\n"
            "[  202.000000] sc6601a Buck FAULT : 0x10 stat=0x10\n"
            "[  203.000000] DEBUG: benign message not a bug\n"
        )
        r4a, d4a = run_three_phase(
            poison, base / "s4a_sys", base / "s4a_out",
            base_pre, dict(base_post, dmesg_txt=dmesg_fault),
        )
        assert r4a.returncode == 1 and d4a["gates"]["kernel_health_ok"] is False
        assert d4a["kernel_health"]["warn_alloc"] == 1
        assert d4a["kernel_health"]["page_allocation_failure"] == 1
        assert d4a["kernel_health"]["bug"] == 0, "DEBUG: must not false-positive as BUG"
        assert d4a["kernel_health"]["mitee_overflow_delta"] == 1
        assert d4a["kernel_health"]["buck_fault_0x10_delta"] == 1
        assert any("dmesg_mitee_overflow_present" in w for w in d4a["warnings"])
        assert any("dmesg_buck_fault_0x10_present" in w for w in d4a["warnings"])

        # Hard noise threshold flag turns noise into FAIL
        r4n = run_suite(
            poison,
            ["--evaluate", str(base / "s4a_out"), "--max-mitee-overflow", "0", "--max-buck-fault", "0"],
        )
        d4n = json.loads((base / "s4a_out/verdict.json").read_text(encoding="utf-8"))
        assert r4n.returncode == 1
        assert any("dmesg_mitee_overflow_exceeded" in x for x in d4n["fail_reasons"])
        assert any("dmesg_buck_fault_0x10_exceeded" in x for x in d4n["fail_reasons"])

        # [W] taint bit 9 (512 + 4096 = 4608 -> bit 9 = 1)
        r4b, d4b = run_three_phase(
            poison, base / "s4b_sys", base / "s4b_out",
            base_pre, dict(base_post, tainted="4608"),
        )
        assert r4b.returncode == 1 and d4b["gates"]["kernel_health_ok"] is False
        assert d4b["kernel_health"]["taint_w_post"] == 1
        assert any("kernel_taint_warn_bit9_set" in x for x in d4b["fail_reasons"])

        # Non-W taint bit (e.g. 4096 = out-of-tree module O, bit 12) stays PASS on taint check
        r4c, d4c = run_three_phase(
            poison, base / "s4c_sys", base / "s4c_out",
            dict(base_pre, tainted="4096"), dict(base_post, tainted="4096"),
        )
        assert r4c.returncode == 0 and d4c["kernel_health"]["taint_w_post"] == 0

        # dmesg ring-buffer wrap still catches fault in post
        r4d, d4d = run_three_phase(
            poison, base / "s4d_sys", base / "s4d_out",
            dict(base_pre, dmesg_txt="[    1.0] old_anchor_evicted\n"),
            dict(base_post, dmesg_txt="[ 5000.0] CFI failure (target: 0xdead)\n"),
        )
        assert r4d.returncode == 1
        assert d4d["kernel_health"]["dmesg_wrapped"] is True
        assert d4d["kernel_health"]["kcfi"] == 1

        # R1 P0-5: Duplicate anchor appearing AFTER Oops/warn_alloc MUST trigger full scan (never swallow!)
        r4e, d4e = run_three_phase(
            poison, base / "s4e_sys", base / "s4e_out",
            dict(base_pre, dmesg_txt="[    1.0] BOOT\nSYNC_MARKER\n"),
            dict(
                base_post,
                dmesg_txt=(
                    "[    1.0] CHANGED_PREFIX\n"
                    "[  120.0] warn_alloc: order:0 boom\n"
                    "[  121.0] Internal error: Oops - 0: PREEMPT SMP\n"
                    "SYNC_MARKER\n"
                ),
            ),
        )
        assert r4e.returncode == 1
        assert d4e["kernel_health"]["dmesg_wrapped"] is True
        assert d4e["kernel_health"]["warn_alloc"] == 1
        assert d4e["kernel_health"]["oops"] == 1
        results.append("S4_WARN_ALLOC_TAINT_NOISE_WRAP_ANCHOR=OK(5/5)")

        # Scenario 5: VM watermark drift (16 GiB 32768/65536/60/0) -> FAIL
        r5, d5 = run_three_phase(
            poison, base / "s5_sys", base / "s5_out",
            base_pre, dict(base_post, vm_extra="32768", vm_scale="30"),
        )
        assert r5.returncode == 1 and d5["gates"]["vm_watermarks_ok"] is False
        assert any("vm_post_mismatch:vm_extra_free_kbytes=32768!=65536" in x for x in d5["fail_reasons"])
        assert any("vm_post_mismatch:vm_watermark_scale_factor=30!=60" in x for x in d5["fail_reasons"])
        results.append("S5_VM_WATERMARK_DRIFT_FAIL=OK")

        # Scenario 6: B-9 screen-off ICMP guard inactive / module error / missing -> FAIL
        r6a, d6a = run_three_phase(
            poison, base / "s6a_sys", base / "s6a_out",
            base_pre,
            dict(
                base_post,
                b9_txt=(
                    "state=3 screen_on=0 dual_link_req=0 dual_link_active=0 icmp_guard=0 "
                    "game_uids=0 transitions=5 rollbacks=0 err_miicmp=-2 err_minet=0 err_miwill=0 err_sla=0\n"
                ),
            ),
        )
        assert r6a.returncode == 1 and d6a["gates"]["b9_ok"] is False
        assert any("b9_icmp_guard_inactive" in x for x in d6a["fail_reasons"])
        assert any("b9_module_error:err_miicmp=-2" in x for x in d6a["fail_reasons"])

        r6b, d6b = run_three_phase(
            poison, base / "s6b_sys", base / "s6b_out",
            base_pre, dict(base_post, b9_txt=None),
        )
        assert r6b.returncode == 1 and d6b["gates"]["b9_ok"] is False
        assert any("b9_status_missing" in x for x in d6b["fail_reasons"])

        # R1 P1-6: Absent sleep_wake_alerts must NOT fake delta=0; present >0 must FAIL; live_slactl prioritized over static file
        assert d1["wave_h4_b9"]["sleep_wake_alerts_present"] is False
        assert d1["wave_h4_b9"]["sleep_wake_alerts_delta"] == -1
        assert any("b9_sleep_wake_alerts_unavailable" in w for w in d1["warnings"])

        r6c, d6c = run_three_phase(
            poison, base / "s6c_sys", base / "s6c_out",
            dict(
                base_pre,
                b9_txt=(
                    "state=2 screen_on=0 dual_link_req=0 dual_link_active=0 icmp_guard=1 "
                    "game_uids=0 transitions=2 rollbacks=0 err_miicmp=0 err_minet=0 err_miwill=0 err_sla=0 "
                    "sleep_wake_alerts=1\n"
                ),
            ),
            dict(
                base_post,
                b9_txt=(
                    "state=2 screen_on=0 dual_link_req=0 dual_link_active=0 icmp_guard=1 "
                    "game_uids=0 transitions=4 rollbacks=0 err_miicmp=0 err_minet=0 err_miwill=0 err_sla=0 "
                    "sleep_wake_alerts=3\n"
                ),
            ),
        )
        assert r6c.returncode == 1 and d6c["gates"]["b9_ok"] is False
        assert d6c["wave_h4_b9"]["sleep_wake_alerts_present"] is True
        assert d6c["wave_h4_b9"]["sleep_wake_alerts_delta"] == 2
        assert any("b9_sleep_wake_alerts_exceeded:2>0" in x for x in d6c["fail_reasons"])

        sh_src = SCRIPT.read_text(encoding="utf-8")
        cap_b9 = sh_src.split("capture_b9_status()", 1)[1].split("capture_snapshot()", 1)[0]
        assert cap_b9.index("live_slactl") < cap_b9.index('elif read_data_file_safe "${SYSROOT}/data/vendor/dijun/net_sla_status.kv"'), (
            "live_slactl must take precedence over static file when running live"
        )
        results.append("S6_B9_GUARD_MISSING_ALERTS_PRIO=OK(4/4)")

        # Scenario 7: rtc0 wakeup disabled / wake storm / suspend fail -> FAIL
        r7a, d7a = run_three_phase(
            poison, base / "s7a_sys", base / "s7a_out",
            base_pre,
            dict(
                base_post,
                rtc_pmic="disabled",
                ss_succ=10,
                ss_fail=3,
                ss_last_dev="ec106000.i2c",
                dir_suspend_stats=False,
            ),
        )
        assert r7a.returncode == 1
        assert d7a["gates"]["rtc0_ok"] is False and d7a["gates"]["suspend_ok"] is False
        assert any("pmic_rtc_wakeup_disabled" in x for x in d7a["fail_reasons"])
        assert any("suspend_fail_delta_high" in x for x in d7a["fail_reasons"])
        assert d7a["suspend_stats"]["last_failed_dev"] == "ec106000.i2c"

        # RTC wake storm (40 > 32)
        storm_lines = ["[    1.000000] Booting Linux"] + [
            f"[  {100 + i}.000000] spmi_pmic_rtc alarm irq wake #{i}" for i in range(40)
        ]
        r7b, d7b = run_three_phase(
            poison, base / "s7b_sys", base / "s7b_out",
            base_pre, dict(base_post, dmesg_txt="\n".join(storm_lines) + "\n"),
        )
        assert r7b.returncode == 1 and d7b["gates"]["rtc0_ok"] is False
        assert d7b["rtc0"]["rtc_wake_events_delta"] == 40
        assert any("rtc_wake_storm" in x for x in d7b["fail_reasons"])
        # RTC status vs sysfs mismatch (pmic_rtc_wakeup_enabled=disabled)
        r7c, d7c = run_three_phase(
            poison, base / "s7c_sys", base / "s7c_out",
            base_pre,
            dict(
                base_post,
                rtc_status_txt=(
                    "rtc0_wakeup_nodes=3\nrtc0_hctosys=1\n"
                    "rtc0_wakealarm_present=1\nextra_keepalive_daemon=0\n"
                    "pmic_rtc_wakeup_enabled=disabled\n"
                ),
            ),
        )
        assert r7c.returncode == 1 and d7c["gates"]["rtc0_ok"] is False
        assert any("rtc0_status_pmic_wakeup_disabled" in x for x in d7c["fail_reasons"])

        # R1 P0-1: Missing BOTH real rtc0 nodes (dw_apb_rtc & rtc0/device) MUST FAIL even if spmi_pmic_rtc=enabled
        r7d, d7d = run_three_phase(
            poison, base / "s7d_sys", base / "s7d_out",
            dict(base_pre, rtc_dw=None, rtc_cls=None),
            dict(base_post, rtc_dw=None, rtc_cls=None),
        )
        assert r7d.returncode == 1 and d7d["gates"]["rtc0_ok"] is False
        assert any("rtc0_real_wakeup_node_missing_or_disabled" in x for x in d7d["fail_reasons"])

        # R1 P0-1: pmic_rtc_wakeup_enabled=1 remains compatible alongside enabled
        r7e, d7e = run_three_phase(
            poison, base / "s7e_sys", base / "s7e_out",
            base_pre,
            dict(
                base_post,
                rtc_pmic=None,
                rtc_status_txt=(
                    "rtc0_wakeup_nodes=2\nrtc0_hctosys=1\n"
                    "rtc0_wakealarm_present=1\nextra_keepalive_daemon=0\n"
                    "pmic_rtc_wakeup_enabled=1\n"
                ),
            ),
        )
        assert r7e.returncode == 0 and d7e["verdict"] == "PASS_8H_DEEP_SLEEP"

        # R1 P1-7: Real driver prefixes XR_PMICRTC:, rtc-pmic, alarmtimer (excludes XR_PMICRTC probe)
        real_storm = (
            ["[    1.000000] Booting Linux", "[    2.000000] XR_PMICRTC: probe succeeded"]
            + [f"[  {100 + i}.000000] XR_PMICRTC: irq triggered #{i}" for i in range(15)]
            + [f"[  {200 + i}.000000] rtc-pmic wake event #{i}" for i in range(15)]
            + [f"[  {300 + i}.000000] alarmtimer fired #{i}" for i in range(10)]
        )
        r7f, d7f = run_three_phase(
            poison, base / "s7f_sys", base / "s7f_out",
            base_pre, dict(base_post, dmesg_txt="\n".join(real_storm) + "\n"),
        )
        assert r7f.returncode == 1 and d7f["gates"]["rtc0_ok"] is False
        assert d7f["rtc0"]["rtc_wake_events_delta"] == 40, d7f["rtc0"]
        assert any("rtc_wake_storm:40>32" in x for x in d7f["fail_reasons"])
        results.append("S7_RTC0_REAL_CONTRACT_AND_STORM=OK(6/6)")

        # Scenario 8: Shell metacharacter injection & glob canary in untrusted state files
        canary_file = base / "INJECTION_PWNED_CANARY"
        glob_cwd = base / "s8_cwd"
        glob_cwd.mkdir()
        write_text(glob_cwd / "GLOB_CANARY_LEAKED", "nope\n")
        malicious_b9 = (
            f"state=$(touch {canary_file})\n"
            f"screen_on=`touch {canary_file}`\n"
            f"dual_link_active=0;touch {canary_file}\n"
            f"icmp_guard=1\"\\$(touch {canary_file})\n"
            f"err_miicmp=a[$(touch {canary_file})]\n"
            "err_minet=0\nerr_miwill=0\nerr_sla=0\n"
        )
        malicious_rtc = (
            f"rtc0_wakeup_nodes=3\n"
            f"rtc0_hctosys=1\n"
            f"rtc0_wakealarm_present=1\n"
            f"extra_keepalive_daemon=$(touch {canary_file})\n"
        )
        malicious_poa = f"armed=1\ntarget_epoch=1700050000\nwake_epoch=$(touch {canary_file})\n"
        malicious_ws = [(f'ws"\\$(touch {canary_file}) *', 500, 3)]
        malicious_irq = [("99", [100, 50], f'irq"\\$(touch {canary_file}) *')]
        r8, d8 = run_three_phase(
            poison, base / "s8_sys", base / "s8_out",
            dict(base_pre, ws_entries=[("ws", 0, 0)], irq_entries=[("99", [1, 0], "base")]),
            dict(
                base_post,
                b9_txt=malicious_b9,
                rtc_status_txt=malicious_rtc,
                poa_txt=malicious_poa,
                ws_entries=malicious_ws,
                irq_entries=malicious_irq,
                ss_last_dev=f'dev"\\$(touch {canary_file}) *',
            ),
            cwd=glob_cwd,
        )
        assert not canary_file.exists(), "COMMAND INJECTION EXECUTED!"
        assert r8.returncode == 1 and d8["verdict"] == "FAIL"
        raw_json = (base / "s8_out/verdict.json").read_text(encoding="utf-8")
        assert "GLOB_CANARY_LEAKED" not in raw_json, "Glob expansion leaked into verdict.json!"
        assert any("b9_state_invalid" in x for x in d8["fail_reasons"]), d8["fail_reasons"]
        assert any("rtc0_extra_keepalive_daemon_nonzero" in x for x in d8["fail_reasons"]), d8["fail_reasons"]
        assert any("poa_epoch_missing_or_invalid" in x for x in d8["fail_reasons"]), d8["fail_reasons"]
        # Ensure JSON escaped special chars round-tripped validly
        assert d8["suspend_stats"]["last_failed_dev"].startswith('dev"\\$(')
        results.append("S8_METACHAR_ANTI_INJECTION=OK")

        # Scenario 9: Built-in --self-test & CLI traversal rejection
        r_st = run_suite(poison_st, ["--self-test", "--test-dir", str(base / "st_scratch")])
        assert r_st.returncode == 0 and "DEEP_SLEEP_SUITE_SELF_TEST=PASS" in r_st.stdout, r_st.stdout + r_st.stderr
        assert "POISONED_TOOL_CALLED" not in r_st.stderr
        assert run_suite(poison, ["--snapshot-pre", "foo/../bar"]).returncode == 2
        assert run_suite(poison, ["--evaluate", str(base / "s1_out"), "--max-pct-per-hour", "bad"]).returncode == 2
        assert run_suite(poison, ["--evaluate", str(base / "s1_out"), "--max-pct-per-hour", "2000001"]).returncode == 2
        assert run_suite(poison, ["--evaluate", str(base / "s1_out"), "--min-duration-s", "99999999999"]).returncode == 2
        assert run_suite(poison, ["--self-test", "--test-dir", "/tmp" + "/forbidden"]).returncode == 2
        results.append("S9_SELFTEST_AND_CLI_GUARDS=OK")

        # Scenario 10 (R1 P0-4): 32-bit mksh integer boundary & overflow safety
        # 10a: Epoch > 2^31-1 + valid POA wake_epoch=4294967234 (< 4294967295) -> PASS
        r10a, d10a = run_three_phase(
            poison, base / "s10a_sys", base / "s10a_out",
            dict(base_pre, epoch=3000000000),
            dict(
                base_post,
                epoch=3000028800,
                poa_txt="armed=1\ntarget_epoch=4294967294\nwake_epoch=4294967234\nboot_lead=60\n",
            ),
        )
        assert r10a.returncode == 0 and d10a["verdict"] == "PASS_8H_DEEP_SLEEP", d10a["fail_reasons"]
        assert d10a["window"]["wall_delta_s"] == 28800
        assert d10a["rtc0"]["poa_valid"] is True

        # 10b: POA wake_epoch == 4294967295 (wraps to -1 on 32-bit mksh!) -> FAIL bounds
        r10b, d10b = run_three_phase(
            poison, base / "s10b_sys", base / "s10b_out",
            base_pre,
            dict(
                base_post,
                poa_txt="armed=1\ntarget_epoch=4294967355\nwake_epoch=4294967295\nboot_lead=60\n",
            ),
        )
        assert r10b.returncode == 1 and d10b["rtc0"]["poa_valid"] is False
        assert any("poa_epoch_bounds_invalid" in x for x in d10b["fail_reasons"])

        # 10c: cc_delta_uah = 90,000,000 (90M * 36 > 2^31-1!) + wall_dt = 3,000,000 (3M * 1000 > 2^31-1!)
        r10c, d10c = run_three_phase(
            poison, base / "s10c_sys", base / "s10c_out",
            dict(base_pre, epoch=1700000000, charge_counter=95000000, mono_sec=1000),
            dict(base_post, epoch=1700028800, charge_counter=5000000, mono_sec=1420),
        )
        assert r10c.returncode == 0 and d10c["power"]["avg_ma"] == 11250, d10c["power"]

        r10d, d10d = run_three_phase(
            poison, base / "s10d_sys", base / "s10d_out",
            dict(base_pre, epoch=1700000000, mono_sec=1000, uptime="1000.00", cap=92),
            dict(base_post, epoch=1703000000, mono_sec=61000, uptime="3001000.00", cap=88),
        )
        assert r10d.returncode == 0 and abs(d10d["window"]["residency_pct"] - 98.0) < 0.1, d10d["window"]
        results.append("S10_I32_MKSH_OVERFLOW_SAFETY=OK(4/4)")

    print(f"TEST_8H_DEEP_SLEEP_SUITE=PASS checks={len(results)}/{len(results)} " + " ".join(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
