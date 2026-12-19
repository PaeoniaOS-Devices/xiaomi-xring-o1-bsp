#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression & conformance validator for R8-r10 Stage 3A (R10-P1-1):
  - socperf_resource_config.xml (<Info><inf>, 100% switch="1", valid defaults/pairs)
  - socperf_boost_config.xml & socperf_boost_config_ext.xml (0 invalid OPP values)
  - dijun_socperf_forward.c (strict zero sysfs/devfreq/cgroup/proc write audit)
  - selinux_delta_r8r10_socperf_forward.cil (minimal sendto-only rules, zero forbidden tokens)
  - negative mutation checks for XML & CIL validators
"""
from __future__ import annotations

import copy
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
PERF = BSP_ROOT / "bsp/perf-standby"
SOC_DIR = PERF / "configs/soc_perf"
FWD_C = PERF / "src/perf/dijun_socperf_forward.c"
PROTO_H = PERF / "src/perf/dijun_socperf_proto.h"
RX_C = PERF / "src/perf/socperf_hint_rx.c"
CIL_DELTA = PERF / "selinux/selinux_delta_r8r10_socperf_forward.cil"

EXPECTED_PLUGIN_PATH = "/sys_prod/lib64/libdijun_socperf_forward.z.so"
EXPECTED_FUNC = "ReportDataToPerfSo"
EXPECTED_SCENARIO_FUNC = "ReportScenarioToPerfSo"
META_LEAF_TAGS = {"duration", "type", "onOff"}


def validate_socperf_resource_xml(res_root: ET.Element) -> tuple[dict[str, dict], dict[str, dict], list[str]]:
    by_id: dict[str, dict] = {}
    by_name: dict[str, dict] = {}
    errs: list[str] = []
    if res_root.tag != "Configs":
        return by_id, by_name, [f"Unexpected root tag <{res_root.tag}>"]

    infs: list[ET.Element] = []
    scenes: list[ET.Element] = []
    for section in res_root:
        if section.tag == "Info":
            for ch in section:
                if ch.tag != "inf":
                    errs.append(f"Unexpected child <{ch.tag}> inside <Info>")
                else:
                    infs.append(ch)
            continue
        if section.tag == "SceneResource":
            for ch in section:
                if ch.tag != "scene":
                    errs.append(f"Unexpected child <{ch.tag}> inside <SceneResource>")
                else:
                    scenes.append(ch)
                    if ch.attrib.get("switch") != "1":
                        errs.append(f"SceneResource <scene name={ch.attrib.get('name')!r}> must have switch='1'")
            continue
        if section.tag not in ("Resource", "GovResource"):
            errs.append(f"Unexpected top-level tag <{section.tag}>")
            continue
        is_gov = section.tag == "GovResource"
        for item in section:
            if item.tag != "res":
                errs.append(f"Unexpected tag <{item.tag}> in <{section.tag}>")
                continue
            rid = item.attrib.get("id", "").strip()
            rname = item.attrib.get("name", "").strip()
            rsw = item.attrib.get("switch", "").strip()
            rpair = item.attrib.get("pair", "").strip()
            if not rid or not rid.isdigit():
                errs.append(f"Invalid res id={rid!r}")
                continue
            if not rname:
                errs.append(f"Missing res name for id={rid}")
                continue
            if rsw != "1":
                errs.append(f"Res id={rid} ({rname}) has switch={rsw!r}, expected '1' (single-arbiter invariant)")
            if rid in by_id:
                errs.append(f"Duplicate res id={rid}")
            if rname in by_name:
                errs.append(f"Duplicate res name={rname}")
            if is_gov:
                valid = {n.attrib["level"].strip() for n in item.findall("node") if "level" in n.attrib}
            else:
                valid = {x.strip() for x in (item.findtext("node") or "").split() if x.strip()}
            rdef = (item.findtext("default") or "").strip()
            if valid and rdef and rdef not in valid:
                errs.append(f"Default {rdef!r} not in valid OPP set for id={rid} ({rname})")
            info = {"id": rid, "name": rname, "switch": rsw, "pair": rpair, "is_gov": is_gov, "valid": valid}
            by_id[rid] = info
            by_name[rname] = info

    for rid, info in by_id.items():
        if info["pair"] and info["pair"] not in by_id:
            errs.append(f"Broken pair={info['pair']} on id={rid}")

    if len(infs) != 1:
        errs.append(f"Expected exactly 1 <Info><inf> entry, found {len(infs)}")
    else:
        ia = infs[0].attrib
        if ia.get("path") != EXPECTED_PLUGIN_PATH:
            errs.append(f"Wrong <inf path={ia.get('path')!r}>, expected {EXPECTED_PLUGIN_PATH!r}")
        if ia.get("func") != EXPECTED_FUNC:
            errs.append(f"Wrong <inf func={ia.get('func')!r}>, expected {EXPECTED_FUNC!r}")
        if ia.get("scenarioFunc") != EXPECTED_SCENARIO_FUNC:
            errs.append(f"Wrong <inf scenarioFunc={ia.get('scenarioFunc')!r}>, expected {EXPECTED_SCENARIO_FUNC!r}")
    if len(scenes) < 2:
        errs.append(f"Expected >= 2 SceneResource entries, found {len(scenes)}")
    return by_id, by_name, errs


def validate_boost_xml(boost_root: ET.Element, by_name: dict[str, dict]) -> list[str]:
    errs: list[str] = []
    for cmd in boost_root.iter("cmd"):
        cid = cmd.attrib.get("id", "?")
        cname = cmd.attrib.get("name", "?")
        for act in cmd:
            if act.tag != "Action":
                errs.append(f"cmd[{cid}] unexpected <{act.tag}>")
                continue
            for leaf in act:
                if leaf.tag in META_LEAF_TAGS:
                    continue
                val = (leaf.text or "").strip()
                info = by_name.get(leaf.tag)
                if info is None:
                    errs.append(f"cmd[{cid}] ({cname}) unknown resource <{leaf.tag}>")
                    continue
                if info["valid"] and val not in info["valid"]:
                    errs.append(f"cmd[{cid}] ({cname}) res={leaf.tag} invalid value {val!r}")
    return errs


def validate_cil_text(txt: str) -> list[str]:
    errs: list[str] = []
    if "\u00b7" in txt or "\u30fb" in txt:
        errs.append("Forbidden middle-dot character in CIL")
    active = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.lstrip().startswith(";")]
    expected = [
        "(allow resource_schedule_service_40 dijun_xring_perf_daemon (unix_dgram_socket (sendto)))",
        "(allow socperf_service_40 dijun_xring_perf_daemon (unix_dgram_socket (sendto)))",
    ]
    if active != expected:
        errs.append(f"Unexpected CIL active stmts: {active!r} != {expected!r}")
    for ln in active:
        for bad in ("sysfs", "cgroup", "unlabeled", "permissive", "mlstrustedsubject", "write", "setattr"):
            if bad in ln:
                errs.append(f"Forbidden token {bad!r} in CIL: {ln}")
    return errs


def main() -> int:
    # 1. XML contract + negative mutations
    res_xml_txt = (SOC_DIR / "socperf_resource_config.xml").read_text(encoding="utf-8")
    assert "<Info><inf " in res_xml_txt, (
        "<Info><inf ... /></Info> must have zero leading whitespace text node before <inf> "
        "(donor ParseResourceXmlFile 0x1dc28 checks only first xmlChildrenNode)"
    )
    res_root = ET.parse(SOC_DIR / "socperf_resource_config.xml").getroot()
    by_id, by_name, rerrs = validate_socperf_resource_xml(res_root)
    assert not rerrs, f"Resource XML errors: {rerrs}"
    assert len(by_id) == 93, f"Expected 93 resources, got {len(by_id)}"
    assert "1030" in by_id and by_id["1030"]["switch"] == "1"

    for fn in ("socperf_boost_config.xml", "socperf_boost_config_ext.xml"):
        errs = validate_boost_xml(ET.parse(SOC_DIR / fn).getroot(), by_name)
        assert not errs, f"{fn} errors: {errs[:10]}"

    # Negative mutation 1: flip any resource to switch="0" -> must fail
    m1 = copy.deepcopy(res_root)
    m1.find("./Resource/res[@id='1030']").attrib["switch"] = "0"
    assert validate_socperf_resource_xml(m1)[2], "Failed to reject switch='0' regression"

    # Negative mutation 2: drop <Info> -> must fail
    m2 = copy.deepcopy(res_root)
    m2.remove(m2.find("./Info"))
    assert validate_socperf_resource_xml(m2)[2], "Failed to reject missing <Info><inf>"

    # Negative mutation 3: wrong plugin path (/vendor/lib64 blocked by [systemscence] musl ns) -> must fail
    m3 = copy.deepcopy(res_root)
    m3.find("./Info/inf").attrib["path"] = "/vendor/lib64/libdijun_socperf_forward.z.so"
    assert validate_socperf_resource_xml(m3)[2], "Failed to reject non-systemscence plugin path"

    # 2. Plugin zero-hardware-write static audit (strip C comments before call/path scan)
    fwd_src = FWD_C.read_text(encoding="utf-8")
    fwd_code = re.sub(r"/\*.*?\*/", "", fwd_src, flags=re.S)
    fwd_code = re.sub(r"//[^\n]*", "", fwd_code)
    for p in (FWD_C, PROTO_H, RX_C):
        t = p.read_text(encoding="utf-8")
        assert "\u00b7" not in t and "\u30fb" not in t, f"Middle-dot found in {p.name}"
    for forbidden in ("/sys/", "/dev/cpuctl", "/dev/cpuset", "/proc/", "open(", "fopen(", "chmod(", "fchmod(", "abort("):
        assert forbidden not in fwd_code, f"Forbidden hardware/unsafe token {forbidden!r} in {FWD_C.name}"

    rx_src = RX_C.read_text(encoding="utf-8")
    rx_code = re.sub(r"/\*.*?\*/", "", rx_src, flags=re.S)
    rx_code = re.sub(r"//[^\n]*", "", rx_code)
    for forbidden_rx in ("getpwnam(", "getpwnam_r("):
        assert forbidden_rx not in rx_code, (
            f"Forbidden NSS call {forbidden_rx!r} in {RX_C.name} (triggers musl __nscd_query AVC)"
        )

    # 3. CIL minimal rules + negative mutation
    cil_txt = CIL_DELTA.read_text(encoding="utf-8")
    assert not validate_cil_text(cil_txt), validate_cil_text(cil_txt)
    assert validate_cil_text(cil_txt + "\n(allow socperf_service_40 sysfs_devices_system_cpu (file (write)))\n"), \
        "Failed to reject over-privileged CIL mutation"

    print("TEST_R8R10_3A_SOCPERF_FORWARD_CFG=PASS (93 res + 2 scenes switch=1, 1 <Info><inf>, 0 hw writes, 2 CIL stmts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
