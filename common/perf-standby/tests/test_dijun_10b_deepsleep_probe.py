#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
test_dijun_10b_deepsleep_probe.py -- Poisoned-PATH & Static Toybox POSIX Gate
for bsp/perf-standby/scripts/dijun_10b_deepsleep_probe.sh.
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/dijun_10b_deepsleep_probe.sh"


def write_text(p: Path, txt: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(txt, encoding="utf-8")


def build_poisoned_path(bin_dir: Path) -> str:
    bin_dir.mkdir(parents=True, exist_ok=True)
    allowed = ("sh", "cat", "date", "mkdir", "sleep", "sort", "head")
    for cmd in allowed:
        real = shutil.which(cmd)
        assert real is not None, f"Host missing required POSIX tool {cmd}"
        os.symlink(real, bin_dir / cmd)

    poisoned = ("awk", "gawk", "mawk", "sed", "tr", "grep", "egrep", "fgrep",
                "python", "python3", "perl", "bc", "jq", "bash", "mktemp", "rm")
    for cmd in poisoned:
        p = bin_dir / cmd
        p.write_text(f"#!/bin/sh\necho POISONED_TOOL_CALLED:{cmd} >&2\nexit 99\n", encoding="utf-8")
        p.chmod(0o755)
    return str(bin_dir)


def static_lint() -> None:
    src = SCRIPT.read_text(encoding="utf-8")
    assert src.startswith("#!/bin/sh\n"), "Must start with #!/bin/sh"
    assert "\u00b7" not in src, "Forbidden U+00B7 found in script"

    # Strip comment lines for code checks
    code_lines = [ln for ln in src.splitlines() if not ln.lstrip().startswith("#")]
    code = "\n".join(code_lines)

    for bad, desc in (
        (r"\\\|", "grep \\| regex alternation"),
        (r"<<", "heredoc"),
        (r"\[\[", "bash [[ condition"),
        (r"\blocal\b", "non-POSIX local keyword"),
        (r"\bawk\b", "awk command"),
        (r"\bsed\b", "sed command"),
        (r"\btr\b", "tr command"),
        (r"rm\s+-rf", "recursive-remove"),
    ):
        assert not re.search(bad, code), f"Forbidden construct ({desc}) found in {SCRIPT.name}"

    r = subprocess.run(["/bin/sh", "-n", str(SCRIPT)], capture_output=True, text=True)
    assert r.returncode == 0, f"sh -n failed:\n{r.stderr}"


def seed_mock_sysfs(
    root: Path,
    *,
    epoch: int,
    uptime: str,
    succ: int,
    fail: int,
    last_failed_dev: str,
    cap: int,
    charge_counter: int | None,
    usb_online: int,
    ws_entries: list[tuple[str, int, int]] | None,
    irq_entries: list[tuple[str, list[int], str]],
    dir_suspend_stats: bool = True,
    timer_list_ns: int | None = None,
    cpu0_ticks: list[int] | None = None,
    double_tab_ws: bool = False,
) -> None:
    write_text(root / "proc/dijun_mock_epoch", f"{epoch}\n")
    write_text(root / "proc/uptime", f"{uptime} 0.00\n")
    tl_p = root / "proc/timer_list"
    if timer_list_ns is not None:
        write_text(tl_p, f"Timer List Version: v0.9\nHRTIMER_MAX_CLOCK_BASES: 8\nnow at {timer_list_ns} nsecs\n\ncpu: 0\n")
    elif tl_p.exists():
        tl_p.unlink()
    st_p = root / "proc/stat"
    if cpu0_ticks is not None:
        tstr = " ".join(str(x) for x in cpu0_ticks)
        write_text(st_p, f"cpu  {tstr}\ncpu0 {tstr}\n")
    elif st_p.exists():
        st_p.unlink()
    write_text(root / "sys/power/mem_sleep", "s2idle [deep]\n")
    write_text(root / "sys/class/power_supply/battery/capacity", f"{cap}\n")
    cc_path = root / "sys/class/power_supply/battery/charge_counter"
    if charge_counter is not None:
        write_text(cc_path, f"{charge_counter}\n")
    elif cc_path.exists():
        cc_path.unlink()
    write_text(root / "sys/class/power_supply/battery/voltage_now", "4120000\n")
    write_text(root / "sys/class/power_supply/battery/current_now", "-18000\n")
    write_text(root / "sys/class/power_supply/battery/status", "Discharging\n")
    write_text(root / "sys/class/power_supply/usb/online", f"{usb_online}\n")
    write_text(root / "sys/class/power_supply/wireless/online", "0\n")

    ss_base = root / "sys/power/suspend_stats"
    if ss_base.is_file():
        ss_base.unlink()
    elif ss_base.is_dir():
        shutil.rmtree(ss_base)
    if dir_suspend_stats:
        write_text(ss_base / "success", f"{succ}\n")
        write_text(ss_base / "fail", f"{fail}\n")
        write_text(ss_base / "failed_freeze", "0\n")
        write_text(ss_base / "failed_prepare", "0\n")
        write_text(ss_base / "failed_suspend", f"{fail}\n")
        write_text(ss_base / "failed_suspend_late", "0\n")
        write_text(ss_base / "failed_suspend_noirq", "0\n")
        write_text(ss_base / "last_failed_dev", f"{last_failed_dev}\n")
        write_text(ss_base / "last_failed_errno", "-16\n" if fail else "0\n")
        write_text(ss_base / "last_failed_step", "suspend\n" if fail else "\n")
    else:
        write_text(
            ss_base,
            f"success: {succ}\nfail: {fail}\nfailed_suspend: {fail}\n"
            f"last_failed_dev: {last_failed_dev}\nlast_failed_errno: {-16 if fail else 0}\n",
        )

    ws_p = root / "sys/kernel/debug/wakeup_sources"
    if ws_entries is None:
        if ws_p.exists():
            ws_p.unlink()
    else:
        lines = ["name\t\tactive_count\tevent_count\twakeup_count\texpire_count\tactive_since\ttotal_time\tmax_time\tlast_change\tprevent_suspend_time"]
        for name, tot_ms, wcnt in ws_entries:
            if double_tab_ws:
                lines.append(f"{name:<12s}\t10\t\t10\t\t{wcnt}\t\t0\t\t0\t\t{tot_ms}\t\t50\t\t100\t\t0")
            else:
                lines.append(f"{name}\t10\t10\t{wcnt}\t0\t0\t{tot_ms}\t50\t100\t0")
        write_text(ws_p, "\n".join(lines) + "\n")

    irq_lines = ["           CPU0       CPU1       CPU2       CPU3"]
    for iid, counts, desc in irq_entries:
        cstr = " ".join(f"{c:10d}" for c in counts)
        irq_lines.append(f"{iid:>4s}: {cstr}   GICv3  {desc}")
    write_text(root / "proc/interrupts", "\n".join(irq_lines) + "\n")


def run_probe(poison_path: str, args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = {"PATH": poison_path, "LC_ALL": "C"}
    return subprocess.run(
        ["/bin/sh", str(SCRIPT), *args],
        env=env,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
    )


def main() -> int:
    static_lint()

    with tempfile.TemporaryDirectory(prefix="m10b_probe_ut_") as td:
        base = Path(td)
        poison_path = build_poisoned_path(base / "pbin")

        # Scenario 1: Realistic Linux 6.18 8h Unplugged Deep-Sleep PASS!
        # Review Bug 4 regression: /proc/uptime (CLOCK_BOOTTIME) advances by FULL +28800s INCLUDING suspend,
        # while /proc/timer_list (CLOCK_MONOTONIC) freezes during mem [deep] suspend and advances only +576s!
        s1_root = base / "s1_sys"
        s1_out = base / "s1_out"
        ws0 = [(f"ws_src_{i:02d}", 100 * i, i) for i in range(1, 13)]
        ws1 = [(f"ws_src_{i:02d}", 100 * i + i * 250, i + 2) for i in range(1, 13)]
        irq0 = [("101", [100, 20, 10, 5], "cldma1q2"), ("202", [500, 100, 0, 0], "ec106000.i2c"), ("303", [10, 0, 0, 0], "rtc0")]
        irq1 = [("101", [120, 25, 10, 5], "cldma1q2"), ("202", [1500, 200, 0, 0], "ec106000.i2c"), ("303", [150, 0, 0, 0], "rtc0")]

        seed_mock_sysfs(
            s1_root, epoch=1700000000, uptime="1000.50", succ=10, fail=0, last_failed_dev="",
            cap=92, charge_counter=5060000, usb_online=0, ws_entries=ws0, irq_entries=irq0,
            dir_suspend_stats=True, timer_list_ns=1000_500_000_000,
        )
        r0 = run_probe(poison_path, ["--sysfs-root", str(s1_root), "--out-dir", str(s1_out), "--t0-only"])
        assert r0.returncode == 0 and "DEEPSLEEP_PROBE_T0_CAPTURED" in r0.stdout, r0.stdout + r0.stderr
        assert "POISONED_TOOL_CALLED" not in r0.stderr

        seed_mock_sysfs(
            s1_root, epoch=1700028800, uptime="29800.50", succ=142, fail=0, last_failed_dev="",
            cap=88, charge_counter=4840000, usb_online=0, ws_entries=ws1, irq_entries=irq1,
            dir_suspend_stats=True, timer_list_ns=1576_500_000_000,
        )
        r1 = run_probe(poison_path, ["--sysfs-root", str(s1_root), "--out-dir", str(s1_out / "t1wrap"), "--t0-only"])
        assert r1.returncode == 0
        rcmp = run_probe(
            poison_path,
            ["--compare", str(s1_out / "t0"), str(s1_out / "t1wrap/t0"), "--out-dir", str(s1_out / "rep")],
        )
        assert rcmp.returncode == 0, rcmp.stdout + rcmp.stderr
        assert "POISONED_TOOL_CALLED" not in rcmp.stderr
        assert "wall_delta_sec=28800 awake_delta_sec=576 awake_src=timer_list uptime_delta_sec=28800 deep_sleep_sec=28224 residency_pct=98" in rcmp.stdout, rcmp.stdout
        assert "suspend_success_delta=132 suspend_fail_delta=0" in rcmp.stdout
        assert "drain_pct_per_h=0.5 avg_ma=27" in rcmp.stdout, rcmp.stdout
        assert "ws_delta_ms=3000 wakeups=2 name=ws_src_12" in rcmp.stdout
        assert "irq_delta=1100 rate=0.03/s irq=202 desc=GICv3 ec106000.i2c" in rcmp.stdout, rcmp.stdout
        assert "DEEPSLEEP_PROBE_VERDICT=PASS" in rcmp.stdout
        # Top 10 cap enforced (ws_src_01 and ws_src_02 excluded)
        assert "name=ws_src_01" not in rcmp.stdout and "name=ws_src_02" not in rcmp.stdout

        # Scenario 1b: /proc/stat cpu0 fallback (when /proc/timer_list unreadable) + 6100 mAh fallback!
        # Also test guest/guest_nice (cols 9-10) are NOT double-counted!
        s1b_root = base / "s1b_sys"
        s1b_out = base / "s1b_out"
        seed_mock_sysfs(
            s1b_root, epoch=1700000000, uptime="1000.00", succ=10, fail=0, last_failed_dev="",
            cap=90, charge_counter=None, usb_online=0, ws_entries=ws0, irq_entries=irq0,
            cpu0_ticks=[1000, 0, 500, 98500, 0, 0, 0, 0, 500, 0],  # sum first 8 = 100000 -> 1000s
        )
        assert run_probe(poison_path, ["--sysfs-root", str(s1b_root), "--out-dir", str(s1b_out / "a"), "--t0-only"]).returncode == 0
        seed_mock_sysfs(
            s1b_root, epoch=1700028800, uptime="29800.00", succ=120, fail=0, last_failed_dev="",
            cap=86, charge_counter=None, usb_online=0, ws_entries=ws1, irq_entries=irq1,
            cpu0_ticks=[1200, 0, 600, 155800, 0, 0, 0, 0, 600, 0],  # sum first 8 = 157600 -> 1576s (+576s awake)
        )
        assert run_probe(poison_path, ["--sysfs-root", str(s1b_root), "--out-dir", str(s1b_out / "b"), "--t0-only"]).returncode == 0
        r1b = run_probe(poison_path, ["--compare", str(s1b_out / "a/t0"), str(s1b_out / "b/t0"), "--out-dir", str(s1b_out / "rep")])
        assert r1b.returncode == 0, r1b.stdout + r1b.stderr
        assert "awake_delta_sec=576 awake_src=proc_stat_cpu0 uptime_delta_sec=28800 deep_sleep_sec=28224 residency_pct=98" in r1b.stdout, r1b.stdout
        # 4% drop of 6100 mAh over 8h (28800s) -> 4 * 6100 * 36 / 28800 = 30 mA
        assert "avg_ma=30" in r1b.stdout, r1b.stdout

        # Scenario 2: Blocked suspend (succ_dt=0, flat-file suspend_stats, last_failed_dev reported) -> FAIL
        s2_root = base / "s2_sys"
        s2_out = base / "s2_out"
        seed_mock_sysfs(
            s2_root, epoch=1700000000, uptime="100.00", succ=10, fail=0, last_failed_dev="none",
            cap=80, charge_counter=None, usb_online=0, ws_entries=None, irq_entries=irq0,
            dir_suspend_stats=False,
        )
        assert run_probe(poison_path, ["--sysfs-root", str(s2_root), "--out-dir", str(s2_out / "a"), "--t0-only"]).returncode == 0
        seed_mock_sysfs(
            s2_root, epoch=1700003600, uptime="3700.00", succ=10, fail=5, last_failed_dev="0000:01:00.0",
            cap=77, charge_counter=None, usb_online=0, ws_entries=None, irq_entries=irq1,
            dir_suspend_stats=False,
        )
        assert run_probe(poison_path, ["--sysfs-root", str(s2_root), "--out-dir", str(s2_out / "b"), "--t0-only"]).returncode == 0
        r2 = run_probe(poison_path, ["--compare", str(s2_out / "a/t0"), str(s2_out / "b/t0"), "--out-dir", str(s2_out / "rep")])
        assert r2.returncode == 1, "Expected FAIL exit 1 on succ_dt=0"
        assert "WAKEUP_SOURCES_UNAVAILABLE" in r2.stdout
        assert "last_failed_dev=0000:01:00.0" in r2.stdout
        assert "DEEPSLEEP_PROBE_VERDICT=FAIL" in r2.stdout

        # Scenario 3: High unplugged battery drain (2.5%/h > 1.5%/h) -> FAIL
        s3_root = base / "s3_sys"
        s3_out = base / "s3_out"
        seed_mock_sysfs(
            s3_root, epoch=1700000000, uptime="100.00", succ=10, fail=0, last_failed_dev="none",
            cap=90, charge_counter=None, usb_online=0, ws_entries=ws0, irq_entries=irq0,
            timer_list_ns=100_000_000_000,
        )
        assert run_probe(poison_path, ["--sysfs-root", str(s3_root), "--out-dir", str(s3_out / "a"), "--t0-only"]).returncode == 0
        seed_mock_sysfs(
            s3_root, epoch=1700028800, uptime="28900.00", succ=50, fail=0, last_failed_dev="none",
            cap=70, charge_counter=None, usb_online=0, ws_entries=ws1, irq_entries=irq1,
            timer_list_ns=1200_000_000_000,
        )
        assert run_probe(poison_path, ["--sysfs-root", str(s3_root), "--out-dir", str(s3_out / "b"), "--t0-only"]).returncode == 0
        r3 = run_probe(poison_path, ["--compare", str(s3_out / "a/t0"), str(s3_out / "b/t0"), "--out-dir", str(s3_out / "rep")])
        assert r3.returncode == 1 and "battery_drain_too_high" in r3.stdout, r3.stdout

        # Scenario 4: Single-command --duration-sec 0 + --min-success-delta 0 works end-to-end
        r4 = run_probe(
            poison_path,
            ["--sysfs-root", str(s1_root), "--out-dir", str(base / "s4_out"),
             "--duration-sec", "0", "--min-success-delta", "0"],
        )
        assert r4.returncode == 0 and "DEEPSLEEP_PROBE_VERDICT=PASS" in r4.stdout, r4.stdout + r4.stderr

        # Scenario 5: Review Bug 5 regression — real kernel double-tab wakeup_sources with spaces + '*' glob canary
        # + negative ws_delta clamp + malformed CLI option rejection!
        s5_cwd = base / "s5_glob_cwd"
        s5_cwd.mkdir()
        write_text(s5_cwd / "GLOB_LEAKED_CANARY", "must_never_expand\n")
        s5_root = base / "s5_sys"
        s5_out = base / "s5_out"
        ws5_0 = [("WLAN timeout", 500, 10), ("3-0061", 200, 5), ("reset_ws", 900, 2)]
        ws5_1 = [("WLAN timeout", 1750, 14), ("3-0061", 220, 6), ("reset_ws", 100, 3)]
        irq5_0 = [("10", [100, 0, 0, 0], "*"), ("11", [50, 0, 0, 0], "cldma1q2")]
        irq5_1 = [("10", [250, 0, 0, 0], "*"), ("11", [80, 0, 0, 0], "cldma1q2")]
        seed_mock_sysfs(
            s5_root, epoch=1700000000, uptime="500.00", succ=10, fail=0, last_failed_dev="",
            cap=85, charge_counter=4500000, usb_online=0, ws_entries=ws5_0, irq_entries=irq5_0,
            timer_list_ns=500_000_000_000, double_tab_ws=True,
        )
        assert run_probe(poison_path, ["--sysfs-root", str(s5_root), "--out-dir", str(s5_out / "a"), "--t0-only"], cwd=s5_cwd).returncode == 0
        seed_mock_sysfs(
            s5_root, epoch=1700003600, uptime="4100.00", succ=20, fail=0, last_failed_dev="",
            cap=85, charge_counter=4490000, usb_online=0, ws_entries=ws5_1, irq_entries=irq5_1,
            timer_list_ns=600_000_000_000, double_tab_ws=True,
        )
        assert run_probe(poison_path, ["--sysfs-root", str(s5_root), "--out-dir", str(s5_out / "b"), "--t0-only"], cwd=s5_cwd).returncode == 0
        r5g = run_probe(poison_path, ["--compare", str(s5_out / "a/t0"), str(s5_out / "b/t0"), "--out-dir", str(s5_out / "rep")], cwd=s5_cwd)
        assert r5g.returncode == 0, r5g.stdout + r5g.stderr
        assert "GLOB_LEAKED_CANARY" not in r5g.stdout, f"Shell globbing leaked into output!\n{r5g.stdout}"
        assert "irq_delta=150" in r5g.stdout and "desc=GICv3 *" in r5g.stdout, r5g.stdout
        assert "ws_delta_ms=1250 wakeups=4 name=WLAN timeout" in r5g.stdout, r5g.stdout
        assert "ws_delta_ms=0 wakeups=1 name=reset_ws" in r5g.stdout, r5g.stdout

        # Scenario 6: Path traversal & malformed CLI argument rejection (all must exit 2 cleanly)
        assert run_probe(poison_path, ["--sysfs-root", "/tmp/../etc", "--t0-only"]).returncode == 2
        assert run_probe(poison_path, ["--duration-sec"]).returncode == 2
        assert run_probe(poison_path, ["--duration-sec", "abc"]).returncode == 2
        assert run_probe(poison_path, ["--compare", str(s1_out / "t0")]).returncode == 2
        assert run_probe(poison_path, ["--compare", str(base / "no_such_t0"), str(base / "no_such_t1"), "--out-dir", str(base / "no_rep")]).returncode == 2

    print("TEST_DIJUN_10B_DEEPSLEEP_PROBE=PASS poisoned_path=OK scenarios=7/7")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
