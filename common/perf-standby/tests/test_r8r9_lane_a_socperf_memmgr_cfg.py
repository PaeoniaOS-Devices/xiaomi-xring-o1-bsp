#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression validator for R8-r9 Lane A SocPerf XML, watchdog cfg,
SELinux CIL delta, staged out/ init/file_contexts, and memmgr XML invariants.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
PERF = BSP_ROOT / "bsp/perf-standby"
SOC_DIR = PERF / "configs/soc_perf"
WD_CFG = PERF / "configs/stop_watchdog_service.cfg"
CIL_DELTA = PERF / "selinux/selinux_delta_r8r9_lane_a.cil"
CIL_00C = PERF / "configs/00c/selinux_delta_00c_services.cil"
INIT_O1_ASIC = PERF / "configs/00c/init.O1_asic.cfg"
POWER_CFG_00C = PERF / "configs/00c/init.dijun.power_perf.cfg"
R1_SHA256SUMS_SHA256 = "325aefb428f9f0a5028f7d93408b5bab37d322680f6166f50c98f88e6de7a072"

FREQ_14_IDS = {
    "1000", "1001", "1002", "1003", "1004", "1005",
    "1101", "1102", "1020", "1021", "1022", "1023",
    "1026", "1027",
}
UCLAMP_11_IDS = {
    "4000", "4001", "4002", "4003", "4004", "4005",
    "4006", "4007", "4009", "4010", "4011",
}
META_LEAF_TAGS = {"duration", "type", "onOff"}


def parse_json_no_dups(text: str, label: str):
    def _pairs(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise AssertionError(f"Duplicate JSON key {k!r} in {label}")
            out[k] = v
        return out
    return json.loads(text, object_pairs_hook=_pairs)


def load_socperf_resources(res_root: ET.Element):
    by_id: dict[str, dict] = {}
    by_name: dict[str, dict] = {}
    errors: list[str] = []
    assert res_root.tag == "Configs", f"Unexpected root tag {res_root.tag}"
    for section in res_root:
        if section.tag == "SceneResource":
            continue
        if section.tag == "Info":
            for ch in section:
                if ch.tag != "inf":
                    errors.append(f"Unexpected item tag <{ch.tag}> in <Info>")
            continue
        is_gov = section.tag == "GovResource"
        if section.tag not in ("Resource", "GovResource"):
            errors.append(f"Unexpected section tag <{section.tag}>")
            continue
        for item in section:
            if item.tag != "res":
                errors.append(f"Unexpected item tag <{item.tag}> in <{section.tag}>")
                continue
            rid = item.attrib.get("id", "").strip()
            rname = item.attrib.get("name", "").strip()
            rsw = item.attrib.get("switch", "").strip()
            rpair = item.attrib.get("pair", "").strip()
            if not rid or not rid.isdigit():
                errors.append(f"Missing/non-numeric res id: {item.attrib}")
                continue
            if not rname:
                errors.append(f"Missing res name for id={rid}")
                continue
            if rsw not in ("0", "1"):
                errors.append(f"Invalid switch={rsw!r} for id={rid} name={rname}")
            if rid in by_id:
                errors.append(f"Duplicate res id={rid}")
            if rname in by_name:
                errors.append(f"Duplicate res name={rname}")
            if is_gov:
                valid = {
                    n.attrib["level"].strip()
                    for n in item.findall("node")
                    if "level" in n.attrib
                }
            else:
                valid = {x.strip() for x in (item.findtext("node") or "").split() if x.strip()}
            rdef = (item.findtext("default") or "").strip()
            paths = [p.text.strip() for p in item.findall("path") if p.text]
            if valid and rdef and rdef not in valid:
                errors.append(f"Default {rdef!r} not in valid set for id={rid} ({rname})")
            info = {
                "id": rid, "name": rname, "switch": rsw, "pair": rpair,
                "is_gov": is_gov, "valid": valid, "default": rdef, "paths": paths,
            }
            by_id[rid] = info
            by_name[rname] = info
    for rid, info in by_id.items():
        if info["pair"] and info["pair"] not in by_id:
            errors.append(f"Broken pair={info['pair']} on id={rid} ({info['name']})")
    return by_id, by_name, errors


def validate_boost_tree(boost_root: ET.Element, by_name: dict[str, dict],
                        strict_all_switch0: bool = True) -> list[str]:
    """Faithful model of libsocperf_server.z.so TraversalActions (0x20c80).
    When strict_all_switch0=True, enforces <node> membership even on switch="1"
    resources so XMLs stay valid regardless of backend selector switch.
    """
    errs: list[str] = []
    for cmd in boost_root.iter("cmd"):
        cid = cmd.attrib.get("id", "?")
        cname = cmd.attrib.get("name", "?")
        for act in cmd:
            if act.tag != "Action":
                errs.append(f"cmd[{cid}] ({cname}) unexpected child <{act.tag}>")
                continue
            for leaf in act:
                if leaf.tag in META_LEAF_TAGS:
                    continue
                val = (leaf.text or "").strip()
                info = by_name.get(leaf.tag)
                if info is None:
                    errs.append(f"cmd[{cid}] ({cname}) unknown resource <{leaf.tag}>={val}")
                    continue
                if info["valid"] and (strict_all_switch0 or info["switch"] == "0"):
                    if val not in info["valid"]:
                        errs.append(
                            f"action[{cid}] ({cname}) res={leaf.tag}({info['id']}) "
                            f"resValue[{val}] is not valid"
                        )
    return errs


def check_socperf(soc_dir: Path, orig_soc_dir: Path | None) -> None:
    res_p = soc_dir / "socperf_resource_config.xml"
    boost_p = soc_dir / "socperf_boost_config.xml"
    ext_p = soc_dir / "socperf_boost_config_ext.xml"
    for p in (res_p, boost_p, ext_p):
        assert p.is_file(), f"Missing {p}"

    res_root = ET.parse(res_p).getroot()
    by_id, by_name, rerrs = load_socperf_resources(res_root)
    assert not rerrs, f"Resource errors: {rerrs[:5]}"
    infs = list(res_root.iter("inf"))
    assert len(infs) <= 1, f"Unexpected multiple <inf> tags: {len(infs)}"
    for inf in infs:
        assert inf.attrib.get("path", "").strip(), "Empty <inf path>"
        assert inf.attrib.get("func", "").strip(), "Empty <inf func>"

    for rid in sorted(FREQ_14_IDS):
        assert rid in by_id, f"Missing freq res {rid}"
        assert by_id[rid]["switch"] == "1", f"Freq res {rid} must have switch='1'"
    for rid in sorted(UCLAMP_11_IDS):
        assert rid in by_id and by_id[rid]["is_gov"], f"Missing uclamp govres {rid}"
        assert by_id[rid]["switch"] == "1", f"uclamp res {rid} must have switch='1'"
    assert by_id["4008"]["name"] == "isolation_min_cpu_big"
    assert by_id["4008"]["paths"] == ["/dev/null", "/dev/null", "/dev/null"]

    boost_root = ET.parse(boost_p).getroot()
    ext_root = ET.parse(ext_p).getroot()
    berrs = validate_boost_tree(boost_root, by_name, strict_all_switch0=True)
    eerrs = validate_boost_tree(ext_root, by_name, strict_all_switch0=True)
    assert not berrs, f"boost_config errors: {berrs[:10]}"
    assert not eerrs, f"boost_config_ext errors: {eerrs[:10]}"

    # Negative mutation 1: inject R8-r8 crashing 1536000000 into ddr_min_freq of cmd 10013
    mut_b = copy.deepcopy(boost_root)
    found_10013 = False
    for cmd in mut_b.iter("cmd"):
        if cmd.attrib.get("id") == "10013":
            el = cmd.find("./Action/ddr_min_freq")
            assert el is not None
            el.text = "1536000000"
            found_10013 = True
    assert found_10013
    merrs1 = validate_boost_tree(mut_b, by_name, strict_all_switch0=True)
    assert len(merrs1) == 1 and "1536000000" in merrs1[0], merrs1

    # Negative mutation 2: inject invalid 1850000 into mid_cpu_min_freq of cmd 10244
    mut_e = copy.deepcopy(ext_root)
    found_10244 = False
    for cmd in mut_e.iter("cmd"):
        if cmd.attrib.get("id") == "10244":
            el = cmd.find("./Action/mid_cpu_min_freq")
            assert el is not None
            el.text = "1850000"
            found_10244 = True
    assert found_10244
    merrs2 = validate_boost_tree(mut_e, by_name, strict_all_switch0=True)
    assert len(merrs2) == 1 and "1850000" in merrs2[0], merrs2

    # Negative mutation 3: inject unknown tag
    mut_u = copy.deepcopy(boost_root)
    first_act = mut_u.find(".//Action")
    assert first_act is not None
    ET.SubElement(first_act, "bogus_res_tag").text = "123"
    assert len(validate_boost_tree(mut_u, by_name, strict_all_switch0=True)) == 1

    # Negative mutation 4: invalid GovResource level
    mut_g = copy.deepcopy(boost_root)
    ta = mut_g.find(".//Action/top-app")
    assert ta is not None
    ta.text = "999"
    assert len(validate_boost_tree(mut_g, by_name, strict_all_switch0=True)) == 1

    # If switch="1" and strict_all_switch0=False, TraversalActions skips node check
    assert validate_boost_tree(mut_b, by_name, strict_all_switch0=False) == []

    if orig_soc_dir is not None:
        assert len(list(res_root.iter("inf"))) == 0, "Unexpected <inf> tag"
        ores = ET.parse(orig_soc_dir / "socperf_resource_config.xml").getroot()
        ob_id, ob_name, orerrs = load_socperf_resources(ores)
        assert not orerrs
        for rid in FREQ_14_IDS:
            assert ob_id[rid]["switch"] == "0", f"Expected R8-r8 freq {rid} switch=0"
        orig_b_err = validate_boost_tree(ET.parse(orig_soc_dir / "socperf_boost_config.xml").getroot(), ob_name, False)
        orig_e_err = validate_boost_tree(ET.parse(orig_soc_dir / "socperf_boost_config_ext.xml").getroot(), ob_name, False)
        assert len(orig_b_err) == 14, f"Expected 14 R8-r8 boost errors, got {len(orig_b_err)}"
        assert len(orig_e_err) == 36, f"Expected 36 R8-r8 ext errors, got {len(orig_e_err)}"
        # Exact diff line counts vs R8-r8
        for fn, exp_pairs in (
            ("socperf_resource_config.xml", 14),
            ("socperf_boost_config.xml", 14),
            ("socperf_boost_config_ext.xml", 36),
        ):
            a = (orig_soc_dir / fn).read_text(encoding="utf-8").splitlines()
            b = (soc_dir / fn).read_text(encoding="utf-8").splitlines()
            assert len(a) == len(b), f"{fn} line count drifted"
            diffs = sum(1 for x, y in zip(a, b) if x != y)
            assert diffs == exp_pairs, f"{fn} changed lines {diffs} != {exp_pairs}"
    print("PASS: SocPerf XML validation & negative mutations (14 flip + 14/36 snap, 0 invalid)")


def check_watchdog_cfg() -> None:
    txt = WD_CFG.read_text(encoding="utf-8")
    assert "\u00b7" not in txt and "\u30fb" not in txt
    data = parse_json_no_dups(txt, str(WD_CFG))
    jobs = data.get("jobs", [])
    assert len(jobs) == 2
    conds = {j["condition"]: j["cmds"] for j in jobs}
    assert conds.get("pre-init && ohos.boot.kernel=hongmeng") == ["stop watchdog_service"]
    assert conds.get("pre-init && ohos.boot.hardware=O1_asic") == ["stop watchdog_service"]
    print("PASS: stop_watchdog_service.cfg valid JSON, both hongmeng & O1_asic jobs present")


def check_cil_delta() -> None:
    txt = CIL_DELTA.read_text(encoding="utf-8")
    assert "\u00b7" not in txt and "\u30fb" not in txt
    active = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.lstrip().startswith(";")]
    assert len(active) == len(set(active)), "Duplicate active CIL statements"
    assert "(allow distributeddata_40 sa_comp_config_center_service_40 (samgr_class (get)))" in active
    assert "(allow distributeddata_40 compatibility_config_center_40 (binder (call)))" in active
    for ln in active:
        for bad in ("unlabeled", "sh_exec", "mlstrustedsubject", "typepermissive", "typealias"):
            assert bad not in ln, f"Forbidden token {bad}: {ln}"
        if "appdat_40" in ln:
            for p in ("write", "create", "unlink", "rename", "setattr", "append", "add_name", "remove_name"):
                assert not re.search(rf"\b{p}\b", ln), f"Forbidden appdat write {p}: {ln}"
        if ln.startswith("(allow dijun_oobe_prefs "):
            assert "normal_hap_40" not in ln and "proc_file_40" not in ln, ln
            assert not re.search(r"\bkill\b", ln), ln
    # Confirm Section 10 verbatim match against selinux_delta_00c_services.cil
    c00 = CIL_00C.read_text(encoding="utf-8").splitlines()
    sec10_start = next(i for i, l in enumerate(c00) if l.strip() == "(type dijun_oobe_prefs)")
    sec10_end = next(i for i, l in enumerate(c00[sec10_start:], sec10_start) if l.startswith(";; 11."))
    sec10_active = [l.strip() for l in c00[sec10_start:sec10_end] if l.strip() and not l.lstrip().startswith(";")]
    assert active[2:] == sec10_active, f"Section 10 mismatch: {len(active)-2} vs {len(sec10_active)}"
    print(f"PASS: selinux_delta_r8r9_lane_a.cil ({len(active)} active stmts, Section 10 verbatim)")


def _check_power_perf_jobs(pp: dict) -> list[str]:
    errs: list[str] = []
    jobs = {}
    for j in pp.get("jobs", []):
        cmds = j.get("cmds", [])
        if len(cmds) == 0:
            errs.append(f"Empty job {j.get('name')}")
        if len(cmds) > 160:
            errs.append(f"Job {j.get('name')} exceeds 160 cmds: {len(cmds)}")
        if j["name"] in jobs:
            errs.append(f"Duplicate job {j['name']}")
        jobs[j["name"]] = cmds
        for c in cmds:
            if "/proc/sys/vm/memctrl" in c and (c.startswith("chown ") or c.startswith("chmod ")):
                errs.append(
                    f"DOA sysctl chown/chmod in job {j['name']!r}: {c!r} "
                    "(proc_sys_setattr returns -EPERM and init/chipset_init lack proc_memmgr dir search)"
                )
            if c == "restorecon /data/vendor/dijun":
                errs.append(
                    f"Forbidden recursive restorecon in job {j['name']!r}: {c!r} "
                    "(vendor:/etc/init/*.cfg runs as chipset_init; delegated to init.O1_asic.cfg)"
                )
    for bad_job in ("post-fs", "param:vendor.dijun.kmod.ready=1"):
        if bad_job in jobs:
            errs.append(f"Unexpected DOA {bad_job} memctrl job in out/init.dijun.power_perf.cfg")
    pfs = jobs.get("post-fs-data", [])
    dijun_3 = [
        "mkdir /data/vendor/dijun 0775 root system",
        "chown root system /data/vendor/dijun",
        "chmod 0775 /data/vendor/dijun",
    ]
    for cmd in dijun_3:
        cnt = pfs.count(cmd)
        if cnt != 1:
            errs.append(f"Expected exactly 1 occurrence of {cmd!r} in post-fs-data, got {cnt}")
    if "start dijun_oobe_prefs_sync" in pfs and all(pfs.count(c) == 1 for c in dijun_3):
        idx_mk, idx_ow, idx_md = (pfs.index(c) for c in dijun_3)
        idx_start = pfs.index("start dijun_oobe_prefs_sync")
        if not (idx_mk < idx_ow < idx_md < idx_start):
            errs.append("post-fs-data /data/vendor/dijun mkdir/chown/chmod must be ordered before start dijun_oobe_prefs_sync")
        if "mkdir /data/unencrypted 0755 root system" in pfs:
            idx_unenc = pfs.index("mkdir /data/unencrypted 0755 root system")
            if idx_md >= idx_unenc:
                errs.append("post-fs-data /data/vendor/dijun 3 cmds must precede /data/unencrypted block (align with configs/00c)")
    for c in jobs.get("boot", []):
        if "/dev/cpuset/foreground-app/" in c:
            errs.append(f"Redundant foreground-app cmd in boot: {c!r}")
    return errs


def _check_init_o1_asic_obj(o1: dict) -> list[str]:
    errs: list[str] = []
    jobs = {j["name"]: j.get("cmds", []) for j in o1.get("jobs", [])}
    pfs = jobs.get("post-fs-data", [])
    if "restorecon /data/vendor/dijun" not in pfs:
        errs.append("init.O1_asic.cfg post-fs-data must contain 'restorecon /data/vendor/dijun' (u:r:init:s0 delegation)")
    return errs


def check_init_o1_asic(o1_path: Path) -> None:
    assert o1_path.is_file(), f"Missing {o1_path}"
    o1 = parse_json_no_dups(o1_path.read_text(encoding="utf-8"), str(o1_path))
    errs = _check_init_o1_asic_obj(o1)
    assert not errs, f"init.O1_asic.cfg errors: {errs}"
    mut_o1 = copy.deepcopy(o1)
    for j in mut_o1["jobs"]:
        if j["name"] == "post-fs-data":
            j["cmds"] = [c for c in j["cmds"] if c != "restorecon /data/vendor/dijun"]
    assert _check_init_o1_asic_obj(mut_o1), "Failed to reject init.O1_asic.cfg missing restorecon /data/vendor/dijun"
    print(f"PASS: init.O1_asic.cfg post-fs-data delegates restorecon /data/vendor/dijun ({o1_path.name})")


def check_out_dir(out_dir: Path, orig_dir: Path | None) -> None:
    pp_p = out_dir / "init.dijun.power_perf.cfg"
    pp_raw = pp_p.read_bytes()
    pp = parse_json_no_dups(pp_raw.decode("utf-8"), str(pp_p))
    jerrs = _check_power_perf_jobs(pp)
    assert not jerrs, f"init.dijun.power_perf.cfg job errors: {jerrs}"
    # Negative in-memory mutations for power_perf jobs
    mut_mc = copy.deepcopy(pp)
    mut_mc["jobs"][0]["cmds"].append("chown memmgr memmgr /proc/sys/vm/memctrl/mem_slice")
    assert _check_power_perf_jobs(mut_mc), "Failed to reject DOA memctrl chown"
    mut_rc = copy.deepcopy(pp)
    next(j for j in mut_rc["jobs"] if j["name"] == "post-fs-data")["cmds"].append("restorecon /data/vendor/dijun")
    assert _check_power_perf_jobs(mut_rc), "Failed to reject recursive restorecon /data/vendor/dijun"
    mut_dup = copy.deepcopy(pp)
    next(j for j in mut_dup["jobs"] if j["name"] == "post-fs-data")["cmds"].append("mkdir /data/vendor/dijun 0775 root system")
    assert _check_power_perf_jobs(mut_dup), "Failed to reject duplicate mkdir /data/vendor/dijun"
    mut_ord = copy.deepcopy(pp)
    mpfs = next(j for j in mut_ord["jobs"] if j["name"] == "post-fs-data")["cmds"]
    d_block = [
        "mkdir /data/vendor/dijun 0775 root system",
        "chown root system /data/vendor/dijun",
        "chmod 0775 /data/vendor/dijun",
    ]
    for c in d_block:
        mpfs.remove(c)
    s_idx = mpfs.index("start dijun_oobe_prefs_sync")
    mpfs[s_idx:s_idx] = d_block
    assert _check_power_perf_jobs(mut_ord), "Failed to reject reversed /data/vendor/dijun vs /data/unencrypted order"
    mut_fg = copy.deepcopy(pp)
    next(j for j in mut_fg["jobs"] if j["name"] == "boot")["cmds"].append(
        "chown system system /dev/cpuset/foreground-app/cgroup.procs"
    )
    assert _check_power_perf_jobs(mut_fg), "Failed to reject redundant foreground-app cmd in boot"
    jobs = {j["name"]: j["cmds"] for j in pp["jobs"]}
    pfs = jobs["post-fs-data"]
    assert len(pfs) == 121, f"Expected post-fs-data 121 cmds, got {len(pfs)}"
    assert "restorecon /data/vendor/dijun" not in pfs
    assert pfs.index("mkdir /data/vendor/dijun 0775 root system") < pfs.index("chown root system /data/vendor/dijun")
    assert pfs.index("chown root system /data/vendor/dijun") < pfs.index("chmod 0775 /data/vendor/dijun")
    assert pfs.index("chmod 0775 /data/vendor/dijun") < pfs.index("mkdir /data/unencrypted 0755 root system")
    assert pfs.index("chmod 0775 /data/vendor/dijun") < pfs.index("start dijun_oobe_prefs_sync")
    boot = jobs["boot"]
    assert len(boot) == 123, f"Expected boot 123 cmds, got {len(boot)}"
    assert "start dijun_oobe_datashare_guard" in boot
    if POWER_CFG_00C.is_file():
        exp_obj = parse_json_no_dups(POWER_CFG_00C.read_text(encoding="utf-8"), str(POWER_CFG_00C))
        for j in exp_obj["jobs"]:
            if j["name"] == "post-fs-data":
                j["cmds"] = [c for c in j["cmds"] if c != "restorecon /data/vendor/dijun"]
            elif j["name"] == "boot" and "start dijun_oobe_datashare_guard" not in j["cmds"]:
                j["cmds"].append("start dijun_oobe_datashare_guard")
        exp_raw = (json.dumps(exp_obj, indent=4, ensure_ascii=False) + "\n").encode("utf-8")
        assert pp_raw == exp_raw, "out/init.dijun.power_perf.cfg drifted from configs/00c expected delta"
    for c in boot:
        if "/dev/cpuset/foreground-app/" in c:
            raise AssertionError(f"Redundant foreground-app cmd in boot: {c!r}")
    assert "start dijun_oobe_datashare_guard" in jobs["param:bootevent.account.ready=true"]
    assert "start dijun_oobe_datashare_guard" in jobs["param:bootevent.boot.completed=true"]

    svcs = {s["name"]: s for s in pp["services"]}
    assert "dijun_dp_workstation_daemon" in svcs
    assert svcs["dijun_oobe_prefs_sync"]["secon"] == "u:r:dijun_oobe_prefs:s0"
    assert svcs["dijun_oobe_prefs_sync"]["caps"] == ["DAC_OVERRIDE", "DAC_READ_SEARCH", "CHOWN"]
    assert svcs["dijun_oobe_datashare_guard"]["secon"] == "u:r:dijun_oobe_guard:s0"
    assert svcs["dijun_oobe_datashare_guard"]["caps"] == ["DAC_OVERRIDE", "DAC_READ_SEARCH", "CHOWN", "KILL"]

    # Out copies match canonical BSP copies byte-for-byte
    for fn in ("socperf_resource_config.xml", "socperf_boost_config.xml", "socperf_boost_config_ext.xml"):
        assert (out_dir / fn).read_bytes() == (SOC_DIR / fn).read_bytes()
    assert (out_dir / "stop_watchdog_service.cfg").read_bytes() == WD_CFG.read_bytes()
    assert not any("nodontaudit" in p.name for p in out_dir.rglob("*")), "nodontaudit leaked into out/"

    if orig_dir is not None:
        a = (orig_dir / "vendor_file_contexts").read_text(encoding="utf-8").splitlines()
        b = (out_dir / "vendor_file_contexts").read_text(encoding="utf-8").splitlines()
        assert len(a) == len(b)
        diff_lines = [(i + 1, x, y) for i, (x, y) in enumerate(zip(a, b)) if x != y]
        assert len(diff_lines) == 2, diff_lines
        assert "dijun_oobe_prefs_sync" in diff_lines[0][2] and "dijun_oobe_prefs_exec" in diff_lines[0][2]
        assert "dijun_oobe_datashare_guard" in diff_lines[1][2] and "dijun_oobe_guard_exec" in diff_lines[1][2]

        # Check memmgr_config.xml still has <memory size="16"> and eswap remains disabled
        mm_root = ET.parse(orig_dir / "sys_prod/memmgr/memmgr_config.xml").getroot()
        sizes = {el.attrib.get("size") for el in mm_root.iter("memory")}
        assert "16" in sizes and "default" in sizes, sizes
        para = (orig_dir / "sys_extra/system/etc/param/dijun_memmgr_zero_eswap.para").read_text(encoding="utf-8")
        assert "persist.sys.memmgr.eswap.enable=false" in para
        assert "persist.sys.memmgr.zram.size_mb=8192" in para
        # Ensure R8-r8 cpuset cmds preserved in post-fs-data
        orig_pp = parse_json_no_dups((orig_dir / "vendor/init/init.dijun.power_perf.cfg").read_text(encoding="utf-8"), "orig_pp")
        orig_pfs = next(j["cmds"] for j in orig_pp["jobs"] if j["name"] == "post-fs-data")
        for c in orig_pfs:
            assert c in pfs, f"Dropped post-fs-data cmd: {c}"
    print("PASS: Staged out/ init.dijun.power_perf.cfg, vendor_file_contexts & memmgr invariants")


def _validate_manifest_obj(mf: dict, raw: str, base_dir: Path | None) -> list[str]:
    errs: list[str] = []
    if "\u00b7" in raw or "\u30fb" in raw:
        errs.append("Forbidden middle dot in integration_manifest.json")
    if "/etc/selinux/targeted/policy/" in raw:
        errs.append("Stale non-existent SELinux path /etc/selinux/targeted/policy/ in manifest")
    if "/etc/soc_perf/socperf_power_config.xml" in raw:
        errs.append("Wrong directory /etc/soc_perf/socperf_power_config.xml in manifest (should be efficiency_manager)")

    expected_targets = {
        "out/vendor_common.cil": ("vendor_b", "/etc/selinux/vendor_common.cil", "0644"),
        "out/policy.31": ("vendor_b", "/etc/selinux/prebuild_sepolicy/policy.31", "0644"),
        "out/developer_policy": ("vendor_b", "/etc/selinux/prebuild_sepolicy/developer_policy", "0644"),
        "out/vendor_file_contexts": ("vendor_b", "/etc/selinux/targeted/contexts/file_contexts", "0644"),
        "out/stop_watchdog_service.cfg": ("system_b", "/system/etc/init/stop_watchdog_service.cfg", "0500"),
    }
    by_deliv = {a["deliverable_path"]: a for a in mf.get("artifacts", [])}
    for dp, (part, tp, mode) in expected_targets.items():
        a = by_deliv.get(dp)
        if a is None:
            errs.append(f"Missing artifact entry {dp}")
            continue
        if (a.get("target_partition"), a.get("target_path_in_partition"), a.get("mode")) != (part, tp, mode):
            errs.append(f"Artifact {dp} target/mode mismatch: {a.get('target_partition')}:{a.get('target_path_in_partition')} mode={a.get('mode')}")

    inv = mf.get("physical_copy_inventory", {}).get("files", {})
    exp_power = {
        ("sys_prod_b", "/etc/efficiency_manager/socperf_power_config.xml", 3912),
        ("system_b", "/system/etc/efficiency_manager/socperf_power_config.xml", 677),
        ("system_b", "/system/variant/phone/base/etc/efficiency_manager/socperf_power_config.xml", 1596),
    }
    got_power = {(x["partition"], x["path"], x["bytes"]) for x in inv.get("socperf_power_config.xml", [])}
    if got_power != exp_power:
        errs.append(f"socperf_power_config.xml inventory mismatch: {got_power} != {exp_power}")

    for fn, exp_path, exp_sz in (
        ("vendor_common.cil", "/etc/selinux/vendor_common.cil", 1259214),
        ("policy.31", "/etc/selinux/prebuild_sepolicy/policy.31", 3397461),
        ("developer_policy", "/etc/selinux/prebuild_sepolicy/developer_policy", 3681688),
    ):
        entries = inv.get(fn)
        if entries != [{"partition": "vendor_b", "path": exp_path, "bytes": exp_sz, "role": "SINGLE_COPY_UPDATED"}]:
            errs.append(f"Missing/mismatched inventory entry for {fn}: {entries}")

    reqs = {r["id"]: r for r in mf.get("integration_requests", [])}
    r3 = reqs.get("REQ-LANEA-003", {})
    if r3.get("target_files") != [
        "vendor_b:/etc/selinux/vendor_common.cil",
        "vendor_b:/etc/selinux/prebuild_sepolicy/policy.31",
        "vendor_b:/etc/selinux/prebuild_sepolicy/developer_policy",
    ]:
        errs.append(f"REQ-LANEA-003 target_files mismatch: {r3.get('target_files')}")
    if "REQ-LANEA-009" not in reqs:
        errs.append("Missing REQ-LANEA-009 (CgroupAdjuster extended sched_policy gap)")
    if mf.get("revision") == "r2":
        if mf.get("previous_r1_sha256sums_sha256") != R1_SHA256SUMS_SHA256:
            errs.append(f"R2 previous_r1_sha256sums_sha256 mismatch: {mf.get('previous_r1_sha256sums_sha256')}")
        if mf.get("closed_findings") != ["P1-1", "P1-2", "P2-2c"]:
            errs.append(f"R2 closed_findings mismatch: {mf.get('closed_findings')}")
        plist = mf.get("patches", [])
        if not isinstance(plist, list) or len(plist) != 2:
            errs.append(f"R2 patches list must contain 2 entries (0001 + 0002), got {len(plist) if isinstance(plist, list) else type(plist)}")
        r1 = reqs.get("REQ-LANEA-001", {})
        r1_blob = json.dumps(r1, ensure_ascii=False)
        for tok in ("1404", "1485", "test_p14_oobe_appdat_selinux.py"):
            if tok not in r1_blob:
                errs.append(f"R2 REQ-LANEA-001 missing {tok!r}")
        if "insert mkdir /data/vendor/dijun 0775 root system, chown root system, chmod 0775, restorecon /data/vendor/dijun" in r1_blob:
            errs.append("R2 REQ-LANEA-001 still contains stale 4-line insert instruction")

    if base_dir is not None:
        for a in mf.get("artifacts", []):
            fp = base_dir / a["deliverable_path"]
            if not fp.is_file() or fp.is_symlink():
                errs.append(f"Missing/symlink deliverable {fp}")
                continue
            data = fp.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            if len(data) != a.get("new_bytes") or sha != a.get("new_sha256"):
                errs.append(f"Hash/size mismatch for {a['deliverable_path']}: {len(data)} {sha}")
        bp = mf.get("bsp_patch", {})
        pf = base_dir / bp.get("patch_file", "")
        if not pf.is_file() or pf.is_symlink():
            errs.append(f"Missing/symlink patch file {pf}")
        else:
            pb = pf.read_bytes()
            psha = hashlib.sha256(pb).hexdigest()
            if len(pb) != bp.get("patch_bytes") or psha != bp.get("patch_sha256"):
                errs.append(f"Patch hash/size mismatch: {len(pb)} {psha}")
        for pe in mf.get("patches", []):
            ef = base_dir / pe.get("patch_file", "")
            if not ef.is_file() or ef.is_symlink():
                errs.append(f"Missing/symlink patches[] entry {ef}")
                continue
            eb = ef.read_bytes()
            esha = hashlib.sha256(eb).hexdigest()
            if len(eb) != pe.get("patch_bytes") or esha != pe.get("patch_sha256"):
                errs.append(f"patches[] hash/size mismatch for {pe.get('patch_file')}: {len(eb)} {esha}")
    return errs


def check_manifest(manifest_path: Path) -> None:
    raw = manifest_path.read_text(encoding="utf-8")
    mf = parse_json_no_dups(raw, str(manifest_path))
    errs = _validate_manifest_obj(mf, raw, manifest_path.parent)
    assert not errs, f"Manifest validation failed: {errs}"
    # Negative in-memory mutations
    bad_raw = raw.replace("/etc/selinux/prebuild_sepolicy/policy.31", "/etc/selinux/targeted/policy/policy.31")
    assert _validate_manifest_obj(json.loads(bad_raw), bad_raw, None), "Failed to reject stale SELinux path"
    bad_wd = raw.replace('"mode": "0500"', '"mode": "0644"')
    assert _validate_manifest_obj(json.loads(bad_wd), bad_wd, None), "Failed to reject wrong stop_watchdog mode"
    bad_pw = raw.replace("/etc/efficiency_manager/socperf_power_config.xml", "/etc/soc_perf/socperf_power_config.xml")
    assert _validate_manifest_obj(json.loads(bad_pw), bad_pw, None), "Failed to reject wrong socperf_power_config dir"
    if mf.get("revision") == "r2":
        bad_r1 = raw.replace(R1_SHA256SUMS_SHA256, "0" * 64)
        assert _validate_manifest_obj(json.loads(bad_r1), bad_r1, None), "Failed to reject tampered previous_r1_sha256sums_sha256"
    print("PASS: integration_manifest.json paths, modes, inventory & artifact SHA-256s (+ negative mutations)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--orig-dir", type=Path, default=None)
    ap.add_argument("--manifest", type=Path, default=None)
    ap.add_argument("--init-o1-cfg", type=Path, default=None)
    args = ap.parse_args()
    orig_soc = (args.orig_dir / "sys_prod/soc_perf") if args.orig_dir else None
    check_socperf(SOC_DIR, orig_soc)
    check_watchdog_cfg()
    check_cil_delta()
    check_init_o1_asic(args.init_o1_cfg if args.init_o1_cfg is not None else INIT_O1_ASIC)
    if args.out_dir is not None:
        check_out_dir(args.out_dir, args.orig_dir)
    if args.manifest is not None:
        check_manifest(args.manifest)
    print("TEST_R8R9_LANE_A_SOCPERF_MEMMGR_CFG=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
