#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for R8-r8 Lane A shell script, init cfg, and SELinux CIL."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

BSP = Path(__file__).resolve().parents[3]
EARLY_SH = BSP / "bsp/perf-standby/scripts/dijun_early_hw_once.sh"
BUILD_00C = BSP / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
POWER_CFG = BSP / "bsp/perf-standby/configs/00c/init.dijun.power_perf.cfg"
CIL_DELTA = BSP / "bsp/perf-standby/selinux/selinux_delta_r8r8_lane_a.cil"

EXPECTED_CPUSETS = {
    "vip": "4-9",
    "top-app": "0-9",
    "graphic-high": "0-9",
    "boost": "2-9",
    "foreground": "0-7",
    "system-background": "0-5",
    "background": "0-3",
    "low-background": "0-1",
    "key-background": "0-7",
    "foreground-app": "0-7",
    "system-default": "0-7",
    "graphic-normal": "0-7",
    "graphic": "0-9",
    "self-render": "0-9",
}

EXPECTED_SOCPERF_IDS = {
    "1000", "1001", "1002", "1003", "1004", "1005", "1101", "1102",
    "1020", "1021", "1022", "1023", "1026", "1027",
}


def wf(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        if not path.is_symlink():
            path.chmod(0o644)
        path.unlink()
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


def json_loads_nodup(text: str):
    def _pairs(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise AssertionError(f"duplicate json key: {k}")
            d[k] = v
        return d
    return json.loads(text, object_pairs_hook=_pairs)


def test_early_hw_once(work: Path) -> None:
    src = EARLY_SH.read_text(encoding="utf-8")
    lines = src.splitlines()
    assert len(lines) <= 115, f"dijun_early_hw_once.sh has {len(lines)} lines (>115)"
    assert "\u00b7" not in src and "\u30fb" not in src
    for bad in ("awk ", "sed ", "tr ", "perl ", "python", "<<EOF", "grep "):
        assert bad not in src, f"forbidden token {bad!r} in dijun_early_hw_once.sh"
    r_syn = subprocess.run(["/bin/sh", "-n", str(EARLY_SH)], capture_output=True, text=True)
    assert r_syn.returncode == 0, r_syn.stderr

    # Spy toybox recording chown/chmod while rejecting poisoned PATH binaries
    tb_log = work / "tb.log"
    spy_tb = work / "spy_toybox.sh"
    wf(
        spy_tb,
        f"#!/bin/sh\necho \"$*\" >> \"{tb_log}\"\n"
        "cmd=\"$1\"; shift\n"
        "case \"$cmd\" in\n"
        "  chown) exit 0 ;;\n"
        "  chmod) exec /bin/chmod \"$@\" ;;\n"
        "  mkdir) exec /bin/mkdir \"$@\" ;;\n"
        "  mv) exec /bin/mv \"$@\" ;;\n"
        "  rm) exec /bin/rm \"$@\" ;;\n"
        "  *) exit 99 ;;\n"
        "esac\n",
        0o755,
    )
    poison = work / "poison_bin"
    for tool in ("chown", "chmod", "mkdir", "mv", "rm"):
        wf(poison / tool, "#!/bin/sh\necho POISON >&2\nexit 88\n", 0o755)
    env = {
        "PATH": f"{poison}:/bin:/usr/bin",
        "DIJUN_TOYBOX_BIN": str(spy_tb),
        "DIJUN_PARAM_BIN": "/nonexistent/param",
    }

    # Case A: normal writable passive trips -> 40000/45000, mode stays enabled, trip2 untouched
    sr = work / "case_ok"
    tz = sr / "sys/class/thermal/thermal_zone25"
    wf(tz / "type", "shell-thermal\n", 0o444)
    wf(tz / "mode", "enabled\n", 0o644)
    wf(tz / "trip_point_0_type", "passive\n", 0o444)
    wf(tz / "trip_point_0_temp", "25000\n", 0o644)
    wf(tz / "trip_point_1_type", "passive\n", 0o444)
    wf(tz / "trip_point_1_temp", "35000\n", 0o644)
    wf(tz / "trip_point_2_type", "critical\n", 0o444)
    wf(tz / "trip_point_2_temp", "110000\n", 0o644)
    for i, ct in enumerate(("cpufreq-cpu0", "cpufreq-cpu2", "cpufreq-cpu4", "cpu-hotplug")):
        cd = sr / f"sys/class/thermal/cooling_device{i}"
        wf(cd / "type", f"{ct}\n", 0o444)
        wf(cd / "cur_state", "2\n", 0o644)

    r = subprocess.run(["/bin/sh", str(EARLY_SH), "--sysroot", str(sr), "--mode", "daily"],
                       env=env, capture_output=True, text=True)
    assert r.returncode == 0 and "POISON" not in r.stderr, (r.returncode, r.stderr)
    assert (tz / "trip_point_0_temp").read_text().strip() == "40000"
    assert (tz / "trip_point_1_temp").read_text().strip() == "45000"
    assert (tz / "mode").read_text().strip() == "enabled"
    assert (tz / "trip_point_2_temp").read_text().strip() == "110000"
    assert stat.S_IMODE((tz / "trip_point_0_temp").stat().st_mode) == 0o664
    assert stat.S_IMODE((tz / "trip_point_1_temp").stat().st_mode) == 0o664
    assert stat.S_IMODE((tz / "mode").stat().st_mode) == 0o664
    assert stat.S_IMODE((tz / "trip_point_2_temp").stat().st_mode) == 0o644
    for i in (0, 1, 2):
        cs = sr / f"sys/class/thermal/cooling_device{i}/cur_state"
        assert cs.read_text().strip() == "0"
        assert stat.S_IMODE(cs.stat().st_mode) == 0o664
    assert (sr / "sys/class/thermal/cooling_device3/cur_state").read_text().strip() == "2"
    logged = tb_log.read_text()
    assert f"chown 0:1000 {tz}/trip_point_0_temp" in logged
    assert f"chown 0:1000 {tz}/mode" in logged
    assert "trip_point_2_temp" not in logged

    # Case B: critical trip_point_0 -> skip without disabling mode
    sr_c = work / "case_crit"
    tz_c = sr_c / "sys/class/thermal/thermal_zone25"
    wf(tz_c / "type", "shell-thermal\n", 0o444)
    wf(tz_c / "mode", "enabled\n", 0o644)
    wf(tz_c / "trip_point_0_type", "critical\n", 0o444)
    wf(tz_c / "trip_point_0_temp", "25000\n", 0o644)
    wf(tz_c / "trip_point_1_type", "passive\n", 0o444)
    wf(tz_c / "trip_point_1_temp", "35000\n", 0o644)
    r = subprocess.run(["/bin/sh", str(EARLY_SH), "--sysroot", str(sr_c), "--mode", "daily"],
                       env=env, capture_output=True, text=True)
    assert r.returncode == 0
    assert (tz_c / "trip_point_0_temp").read_text().strip() == "25000"
    assert (tz_c / "mode").read_text().strip() == "enabled"

    # Case C: symlink trip_point_0_temp -> victim untouched
    sr_s = work / "case_sym"
    tz_s = sr_s / "sys/class/thermal/thermal_zone25"
    victim = sr_s / "victim"
    wf(victim, "25000\n", 0o644)
    wf(tz_s / "type", "shell-thermal\n", 0o444)
    wf(tz_s / "mode", "enabled\n", 0o644)
    wf(tz_s / "trip_point_0_type", "passive\n", 0o444)
    (tz_s / "trip_point_0_temp").symlink_to(victim)
    wf(tz_s / "trip_point_1_type", "passive\n", 0o444)
    wf(tz_s / "trip_point_1_temp", "35000\n", 0o644)
    r = subprocess.run(["/bin/sh", str(EARLY_SH), "--sysroot", str(sr_s), "--mode", "daily"],
                       env=env, capture_output=True, text=True)
    assert r.returncode == 0
    assert victim.read_text().strip() == "25000"

    # Case D: read-only 0444 trips -> mode=disabled (non-root only)
    if os.geteuid() != 0:
        sr_r = work / "case_ro"
        tz_r = sr_r / "sys/class/thermal/thermal_zone25"
        wf(tz_r / "type", "shell-thermal\n", 0o444)
        wf(tz_r / "mode", "enabled\n", 0o644)
        wf(tz_r / "trip_point_0_type", "passive\n", 0o444)
        wf(tz_r / "trip_point_0_temp", "25000\n", 0o444)
        wf(tz_r / "trip_point_1_type", "passive\n", 0o444)
        wf(tz_r / "trip_point_1_temp", "35000\n", 0o444)
        r = subprocess.run(["/bin/sh", str(EARLY_SH), "--sysroot", str(sr_r), "--mode", "daily"],
                           env=env, capture_output=True, text=True)
        assert r.returncode == 0
        assert (tz_r / "mode").read_text().strip() == "disabled"
        assert stat.S_IMODE((tz_r / "trip_point_0_temp").stat().st_mode) == 0o444
        (tz_r / "trip_point_0_temp").chmod(0o644)
        (tz_r / "trip_point_1_temp").chmod(0o644)


def test_power_perf_cfg_and_builder(work: Path, out_dir: Path | None) -> None:
    raw = POWER_CFG.read_text(encoding="utf-8")
    cfg = json_loads_nodup(raw)
    pfs = [j for j in cfg["jobs"] if j.get("name") == "post-fs-data"]
    assert len(pfs) == 1
    cmds = pfs[0]["cmds"]
    assert len(cmds) <= 160, f"post-fs-data has {len(cmds)} cmds (>160)"
    for j in cfg["jobs"]:
        assert len(j.get("cmds", [])) <= 160, f"job {j.get('name')} > 160 cmds"

    root_idx = cmds.index("write /dev/cpuset/cpuset.cpus 0-9")
    assert "write /dev/cpuset/vip/cpuset.mems 0" in cmds
    for grp, mask in EXPECTED_CPUSETS.items():
        c1 = f"write /dev/cpuset/{grp}/cpus {mask}"
        c2 = f"write /dev/cpuset/{grp}/cpuset.cpus {mask}"
        assert c1 in cmds, f"missing {c1}"
        assert c2 in cmds, f"missing {c2}"
        assert cmds.index(c2) > root_idx, f"{c2} must follow root cpuset.cpus 0-9"

    svc_names = {s["name"] for s in cfg.get("services", [])}
    assert "dijun_dp_workstation_daemon" in svc_names

    # Verify every expected cmd literal is present in generator source (read-only; no in-tree side effects)
    bsrc = BUILD_00C.read_text(encoding="utf-8")
    assert '"write /dev/cpuset/cpuset.cpus 0-9"' in bsrc
    assert '"write /dev/cpuset/vip/cpuset.mems 0"' in bsrc
    for grp, mask in EXPECTED_CPUSETS.items():
        assert f'"write /dev/cpuset/{grp}/cpus {mask}"' in bsrc
        assert f'"write /dev/cpuset/{grp}/cpuset.cpus {mask}"' in bsrc

    if out_dir is not None:
        out_cfg_p = out_dir / "init.dijun.power_perf.cfg"
        out_raw = out_cfg_p.read_text(encoding="utf-8")
        out_cfg = json_loads_nodup(out_raw)
        assert "u:r:dijun_oobe_prefs:s0" not in out_raw
        assert "u:r:dijun_oobe_guard:s0" not in out_raw
        opfs = [j for j in out_cfg["jobs"] if j.get("name") == "post-fs-data"][0]["cmds"]
        assert len(opfs) <= 160
        for grp, mask in EXPECTED_CPUSETS.items():
            assert f"write /dev/cpuset/{grp}/cpus {mask}" in opfs
            assert f"write /dev/cpuset/{grp}/cpuset.cpus {mask}" in opfs


def test_cil_delta() -> None:
    src = CIL_DELTA.read_text(encoding="utf-8")
    assert "\u00b7" not in src and "\u30fb" not in src
    rules = [
        ln.strip() for ln in src.splitlines()
        if ln.strip() and not ln.strip().startswith(";")
    ]
    assert rules == [
        "(allow chipset_init_40 sysfs_pg (dir (open read)))",
        "(allow chipset_init_40 sysfs_pg (file (getattr)))",
    ], f"unexpected CIL rules: {rules}"
    for bad in ("dac_override", "relabel", "write", "setattr"):
        for rl in rules:
            assert bad not in rl, f"forbidden perm {bad} in rule {rl}"


def test_socperf_xml(orig: Path, patched: Path) -> None:
    t_orig = ET.parse(orig)
    t_new = ET.parse(patched)
    m_orig = {e.attrib["id"]: dict(e.attrib) for e in t_orig.findall(".//res")}
    m_new = {e.attrib["id"]: dict(e.attrib) for e in t_new.findall(".//res")}
    assert set(m_orig) == set(m_new)
    changed = []
    for rid in sorted(m_orig):
        if m_orig[rid] != m_new[rid]:
            changed.append((rid, m_orig[rid], m_new[rid]))
    assert {c[0] for c in changed} == EXPECTED_SOCPERF_IDS, f"unexpected changed IDs: {[c[0] for c in changed]}"
    for rid, a, b in changed:
        assert a.get("switch") == "1" and b.get("switch") == "0", (rid, a, b)
        a2 = {k: v for k, v in a.items() if k != "switch"}
        b2 = {k: v for k, v in b.items() if k != "switch"}
        assert a2 == b2, (rid, a2, b2)
    # Exact 14-line textual diff
    lo = orig.read_text(encoding="utf-8").splitlines()
    ln = patched.read_text(encoding="utf-8").splitlines()
    assert len(lo) == len(ln)
    diffs = [(i + 1, lo[i], ln[i]) for i in range(len(lo)) if lo[i] != ln[i]]
    assert len(diffs) == 14, len(diffs)
    for _, x, y in diffs:
        assert x.replace('switch="1"', 'switch="0"', 1) == y


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--out-dir", default="")
    ap.add_argument("--orig-socperf", default="")
    args = ap.parse_args()
    work = Path(args.work_dir)
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    out_dir = Path(args.out_dir) if args.out_dir else None

    test_early_hw_once(work)
    test_power_perf_cfg_and_builder(work, out_dir)
    test_cil_delta()
    count = 3
    if out_dir and args.orig_socperf:
        test_socperf_xml(Path(args.orig_socperf), out_dir / "socperf_resource_config.xml")
        count = 4
    print(f"TEST_R8R8_LANE_A_CONFIGS_AND_SH=PASS {count}/{count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
