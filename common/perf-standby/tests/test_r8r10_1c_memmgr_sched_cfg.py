#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression & negative-mutation validator for R8-r10 Stage 1C (R10-P0-2):
  1. init.O1_asic.cfg: ohos.boot.kernel=linux in pre-init, zero-KMI dijun_memcg mount
     + seed groups in post-fs, XRING O1 10-core opt-background (0-7) & ctask-background
     (0-5) cpuset/cpuctl, <= 160 cmds/job, byte-identical to build_00c generator (R1==R2).
  2. init.dijun.connectivity.cfg: deduplicated stop wifi_manager_service (count == 1),
     wifi_host & wpa_host started in dijun_wmt_init=5 strictly before
     bootevent.dijun.wlan.ready=true, byte-identical to build_00c generator (R1==R2).
  3. selinux_delta_r8r10_1c.cil: minimal genfscon dijun_memcg -> cgroup, zero forbidden
     tokens, zero duplicate statements, zero interpuncts.
  4. Zero frequency-write conflict with dijun_xring_perf_daemon: socperf_resource_config.xml
     keeps all 14 freq + 11 uclamp resources at switch="1" (no-op) when ohos.boot.kernel=linux
     selects socperf_boost_config_ext.xml, and socperf_boost_config_ext.xml stays 0-error.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
PERF = BSP_ROOT / "bsp/perf-standby"
O1_CFG = PERF / "configs/00c/init.O1_asic.cfg"
CONN_CFG = PERF / "configs/00c/init.dijun.connectivity.cfg"
GEN_PY = PERF / "scripts/build_00c_configs_and_overlay.py"
CIL_1C = PERF / "selinux/selinux_delta_r8r10_1c.cil"
SOC_DIR = PERF / "configs/soc_perf"

FREQ_14_IDS = {
    "1000", "1001", "1002", "1003", "1004", "1005",
    "1101", "1102", "1020", "1021", "1022", "1023",
    "1026", "1027",
}
UCLAMP_11_IDS = {
    "4000", "4001", "4002", "4003", "4004", "4005",
    "4006", "4007", "4009", "4010", "4011",
}


def parse_json_strict(raw: str, label: str) -> dict:
    if "\u00b7" in raw or "\u30fb" in raw:
        raise ValueError(f"forbidden interpunct in {label}")

    def _no_dup(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r} in {label}")
            out[k] = v
        return out

    return json.loads(raw, object_pairs_hook=_no_dup)


def validate_o1_asic(doc: dict) -> list[str]:
    errs: list[str] = []
    if "import" in doc:
        errs.append("init.O1_asic.cfg must not contain import key")
    jobs = {j["name"]: j.get("cmds", []) for j in doc.get("jobs", [])}
    for jname, cmds in jobs.items():
        if len(cmds) > 160:
            errs.append(f"job {jname} exceeds 160 cmds: {len(cmds)}")
        for c in cmds:
            if "/proc/sys/vm/memctrl" in c and (c.startswith("chown ") or c.startswith("chmod ")):
                errs.append(f"DOA memctrl chown/chmod in {jname}: {c}")

    pre = jobs.get("pre-init", [])
    if "setparam ohos.boot.kernel linux" not in pre:
        errs.append("pre-init missing 'setparam ohos.boot.kernel linux'")
    if pre.count("setparam ohos.boot.kernel linux") != 1:
        errs.append("duplicate ohos.boot.kernel in pre-init")

    pfs = jobs.get("post-fs", [])
    req_post_fs = [
        "mkdir /dev/memcg 0755 system system",
        "wait /proc/dijun_hmos_net_mem_qos 5",
        "mount dijun_memcg none /dev/memcg nodev noexec nosuid",
        "write /dev/memcg/memory.avail_lru_anon_wmark 2500",
        "mkdir /dev/memcg/perf_critical 0755 system system",
        "write /dev/memcg/perf_critical/memory.name perf_critical",
        "mkdir /dev/memcg/perf_sensitive 0755 system system",
        "mkdir /dev/memcg/stratovirt 0755 system system",
        "mkdir /dev/memcg/Camera 0755 system system",
        "mkdir /dev/memcg/protect_lru_1 0755 system system",
        "mkdir /dev/memcg/protect_lru_2 0755 system system",
        "mkdir /dev/memcg/protect_lru_3 0755 system system",
        "wait /proc/dijun_kstate_nl30 5",
        "write /dev/cpuset/opt-background/cpus 0-7",
        "write /dev/cpuset/opt-background/cpuset.cpus 0-7",
        "write /dev/cpuset/opt-background/mems 0",
        "write /dev/cpuset/opt-background/cpuset.mems 0",
        "chown system system /dev/cpuset/opt-background/cgroup.procs",
        "chmod 0664 /dev/cpuset/opt-background/cgroup.procs",
        "chown system system /dev/cpuctl/opt-background/cgroup.procs",
        "chmod 0664 /dev/cpuctl/opt-background/cgroup.procs",
        "write /dev/cpuset/ctask-background/cpus 0-5",
        "write /dev/cpuset/ctask-background/cpuset.cpus 0-5",
        "write /dev/cpuset/ctask-background/mems 0",
        "write /dev/cpuset/ctask-background/cpuset.mems 0",
        "chown system system /dev/cpuset/ctask-background/cgroup.procs",
        "chmod 0664 /dev/cpuset/ctask-background/cgroup.procs",
        "chown system system /dev/cpuctl/ctask-background/cgroup.procs",
        "chmod 0664 /dev/cpuctl/ctask-background/cgroup.procs",
    ]
    for cmd in req_post_fs:
        if cmd not in pfs:
            errs.append(f"post-fs missing {cmd!r}")
    if ("mkdir /dev/memcg 0755 system system" in pfs and
            "wait /proc/dijun_hmos_net_mem_qos 5" in pfs and
            "mount dijun_memcg none /dev/memcg nodev noexec nosuid" in pfs and
            "mkdir /dev/memcg/perf_critical 0755 system system" in pfs):
        i_mk = pfs.index("mkdir /dev/memcg 0755 system system")
        i_wt = pfs.index("wait /proc/dijun_hmos_net_mem_qos 5")
        i_mt = pfs.index("mount dijun_memcg none /dev/memcg nodev noexec nosuid")
        i_pc = pfs.index("mkdir /dev/memcg/perf_critical 0755 system system")
        if not (i_mk < i_wt < i_mt < i_pc):
            errs.append("post-fs /dev/memcg order must be mkdir -> wait kmod -> mount dijun_memcg -> subdirs")

    pfd = jobs.get("post-fs-data", [])
    if "restorecon /data/vendor/dijun" not in pfd:
        errs.append("post-fs-data missing restorecon /data/vendor/dijun")
    return errs


def validate_connectivity(doc: dict) -> list[str]:
    errs: list[str] = []
    all_cmds = [c for j in doc.get("jobs", []) for c in j.get("cmds", [])]
    stop_cnt = all_cmds.count("stop wifi_manager_service")
    if stop_cnt != 1:
        errs.append(f"expected exactly 1 'stop wifi_manager_service', got {stop_cnt}")

    jobs = {j["name"]: j.get("cmds", []) for j in doc.get("jobs", [])}
    kmod_cmds = jobs.get("param:vendor.dijun.kmod.ready=1", [])
    if "stop wifi_manager_service" in kmod_cmds:
        errs.append("duplicate 'stop wifi_manager_service' still present in kmod.ready=1")

    wmt_cmds = jobs.get("param:startup.service.ctl.dijun_wmt_init=5", [])
    for c in ("start wifi_host", "start wpa_host", "setparam bootevent.dijun.wlan.ready true"):
        if c not in wmt_cmds:
            errs.append(f"dijun_wmt_init=5 missing {c!r}")
    if all(c in wmt_cmds for c in ("start wifi_host", "start wpa_host", "setparam bootevent.dijun.wlan.ready true")):
        idx_rdy = wmt_cmds.index("setparam bootevent.dijun.wlan.ready true")
        if wmt_cmds.index("start wifi_host") >= idx_rdy or wmt_cmds.index("start wpa_host") >= idx_rdy:
            errs.append("wifi_host & wpa_host must start strictly before bootevent.dijun.wlan.ready=true")

    handoff = jobs.get("param:bootevent.dijun.wlan.ready=true && param:bootevent.huksService.ready=true", [])
    if handoff != ["stop wifi_manager_service", "start dijun_wifi_post_start"]:
        errs.append(f"unexpected wlan&&huks handoff cmds: {handoff}")

    post_start = jobs.get("param:startup.service.ctl.dijun_wifi_post_start=5", [])
    if post_start != ["start wifi_manager_service"]:
        errs.append(f"unexpected dijun_wifi_post_start=5 cmds: {post_start}")
    return errs


def render_from_generator(cfg_name: str, tz: str, hash_seed: str) -> bytes:
    code = (
        "import importlib.util, json, sys; "
        "sys.dont_write_bytecode = True; "
        f"spec = importlib.util.spec_from_file_location('b00c', {str(GEN_PY)!r}); "
        "mod = importlib.util.module_from_spec(spec); "
        "spec.loader.exec_module(mod); "
        "cfgs = mod.build_init_configs(); "
        f"sys.stdout.write(json.dumps(cfgs[{cfg_name!r}], indent=4, ensure_ascii=False) + '\\n')"
    )
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/nonexistent"),
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": tz,
        "PYTHONHASHSEED": hash_seed,
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    res = subprocess.run([sys.executable, "-B", "-c", code], env=env, capture_output=True, check=True)
    return res.stdout


class TestStage1CMemmgrSchedCfg(unittest.TestCase):
    def test_01_init_o1_asic_contract_and_negative_mutations(self) -> None:
        raw = O1_CFG.read_text(encoding="utf-8")
        doc = parse_json_strict(raw, str(O1_CFG))
        self.assertEqual(validate_o1_asic(doc), [])

        # Negative mutation 1: drop ohos.boot.kernel=linux
        m1 = copy.deepcopy(doc)
        next(j for j in m1["jobs"] if j["name"] == "pre-init")["cmds"].remove("setparam ohos.boot.kernel linux")
        self.assertTrue(validate_o1_asic(m1))

        # Negative mutation 2: swap mount after subdir creation
        m2 = copy.deepcopy(doc)
        pfs = next(j for j in m2["jobs"] if j["name"] == "post-fs")["cmds"]
        pfs.remove("mount dijun_memcg none /dev/memcg nodev noexec nosuid")
        pfs.append("mount dijun_memcg none /dev/memcg nodev noexec nosuid")
        self.assertTrue(validate_o1_asic(m2))

        # Negative mutation 3: inject DOA sysctl chmod
        m3 = copy.deepcopy(doc)
        next(j for j in m3["jobs"] if j["name"] == "post-fs")["cmds"].append("chmod 0666 /proc/sys/vm/memctrl/mem_slice")
        self.assertTrue(validate_o1_asic(m3))

        # Negative mutation 4: move wait /proc/dijun_hmos_net_mem_qos after mount dijun_memcg
        m4 = copy.deepcopy(doc)
        pfs4 = next(j for j in m4["jobs"] if j["name"] == "post-fs")["cmds"]
        pfs4.remove("wait /proc/dijun_hmos_net_mem_qos 5")
        pfs4.append("wait /proc/dijun_hmos_net_mem_qos 5")
        self.assertTrue(validate_o1_asic(m4))

        # Negative mutation 5: drop wait /proc/dijun_kstate_nl30 5 barrier
        m5 = copy.deepcopy(doc)
        next(j for j in m5["jobs"] if j["name"] == "post-fs")["cmds"].remove("wait /proc/dijun_kstate_nl30 5")
        self.assertTrue(validate_o1_asic(m5))

    def test_02_connectivity_dedup_and_negative_mutations(self) -> None:
        raw = CONN_CFG.read_text(encoding="utf-8")
        doc = parse_json_strict(raw, str(CONN_CFG))
        self.assertEqual(validate_connectivity(doc), [])

        # Negative mutation 1: re-add duplicate stop wifi_manager_service
        m1 = copy.deepcopy(doc)
        next(j for j in m1["jobs"] if j["name"] == "param:vendor.dijun.kmod.ready=1")["cmds"].append(
            "stop wifi_manager_service"
        )
        self.assertTrue(validate_connectivity(m1))

        # Negative mutation 2: start wifi_host after bootevent.dijun.wlan.ready=true
        m2 = copy.deepcopy(doc)
        wmt = next(j for j in m2["jobs"] if j["name"] == "param:startup.service.ctl.dijun_wmt_init=5")["cmds"]
        wmt.remove("start wifi_host")
        wmt.append("start wifi_host")
        self.assertTrue(validate_connectivity(m2))

    def test_03_generator_byte_exact_and_r1_eq_r2(self) -> None:
        for name, path in (("init.O1_asic.cfg", O1_CFG), ("init.dijun.connectivity.cfg", CONN_CFG)):
            r1 = render_from_generator(name, "UTC", "1")
            r2 = render_from_generator(name, "Asia/Shanghai", "77")
            self.assertEqual(hashlib.sha256(r1).hexdigest(), hashlib.sha256(r2).hexdigest(), f"R1!=R2 for {name}")
            self.assertEqual(path.read_bytes(), r1, f"{name} drifted from build_00c generator")

    def test_04_selinux_delta_1c_minimal_and_clean(self) -> None:
        txt = CIL_1C.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", txt)
        self.assertNotIn("\u30fb", txt)
        active = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.lstrip().startswith(";")]
        self.assertEqual(active, ['(genfscon dijun_memcg "/" (u object_r cgroup ((s0) (s0))))'])

    def test_05_socperf_zero_conflict_with_perf_daemon_under_linux_kernel_param(self) -> None:
        res_root = ET.parse(SOC_DIR / "socperf_resource_config.xml").getroot()
        by_id = {}
        for sec in res_root:
            if sec.tag in ("Resource", "GovResource"):
                for item in sec:
                    if item.tag == "res":
                        by_id[item.attrib["id"]] = item.attrib.get("switch")
        for rid in FREQ_14_IDS | UCLAMP_11_IDS:
            self.assertEqual(by_id.get(rid), "1", f"SocPerf res {rid} must stay switch='1' (no perf_daemon conflict)")
        ext_root = ET.parse(SOC_DIR / "socperf_boost_config_ext.xml").getroot()
        self.assertGreater(len(list(ext_root.iter("cmd"))), 0)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestStage1CMemmgrSchedCfg)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    print(f"TEST_R8R10_1C_MEMMGR_SCHED_CFG=PASS tests={result.testsRun}")
