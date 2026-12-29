#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline init DAG, reachability, volatile sentinel, and .130 patcher tests for Atom-7 P1-15.

Validates:
  1. Volatile sentinel /dev/.dijun_wifi_hdi.ready (NEVER persistent /data/...!).
  2. Real graph reachability (BFS) proving:
       svc:wifi_host ->* exec:wifi_manager_service
       svc:wpa_host ->* exec:wifi_manager_service
       probe:wifi_host_os_ipc_workers ->* exec:wifi_manager_service
       param:bootevent.dijun.wifi_hdi.ready=true ->* file:/dev/.dijun_wifi_hdi.ready ->* exec:wifi_manager_service
     and Kahn topological acyclicity across connectivity + init.O1_asic + patched .130 wifi_standard.
  3. Zero PID-1 boot blocking, bounded wait (1..5s per call, total <= 10s), safe timeout degradation.
  4. Negative assertions forbidding:
       - OHOS init built-in 'write /dev/...' (DoWrite lacks O_CREAT -> ENOENT on tmpfs),
       - Duplicate non-phase job names between init.O1_asic.cfg and init.dijun.connectivity.cfg,
       - Unconditional sentinel creation on param:startup.service.ctl.dijun_wifi_post_start=5,
       - Cross-UID /proc/<pid>/maps reads in dijun_wmt_init.c (PTRACE_MODE_READ_FSCREDS EACCES).
  5. init.O1_asic.cfg (u:r:init:s0) runs toybox touch -> chmod 0644 -> start wifi_manager_service
     on param:bootevent.dijun.wifi_hdi.ready=true, backed by 3 minimal paramservice CIL rules.
  6. patch_wifi_standard_cfg.py idempotency (R1 == R2), --check mode, and negative rejections.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from collections import defaultdict, deque
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
CONN_CFG = BSP_ROOT / "bsp/perf-standby/configs/00c/init.dijun.connectivity.cfg"
O1_CFG = BSP_ROOT / "bsp/perf-standby/configs/00c/init.O1_asic.cfg"
WMT_C = BSP_ROOT / "bsp/perf-standby/src/dijun_wmt_init.c"
CIL_00C = BSP_ROOT / "bsp/perf-standby/configs/00c/selinux_delta_00c_services.cil"
CIL_ATOM7 = BSP_ROOT / "bsp/perf-standby/selinux/selinux_delta_atom7_wifi_hdi_param.cil"
WIFI_DIR = BSP_ROOT / "bsp/peripherals/wifi6g-mt6639/configs"
WIFI_STD_DONOR = WIFI_DIR / "wifi_standard.cfg"
PATCHER_PY = BSP_ROOT / "bsp/peripherals/wifi6g-mt6639/scripts/patch_wifi_standard_cfg.py"

VOLATILE_SENTINEL = "/dev/.dijun_wifi_hdi.ready"
PERSISTENT_LEGACY = "/data/vendor/dijun/.wlan_ready"
READY_PARAM = "bootevent.dijun.wifi_hdi.ready"
READY_JOB = f"param:{READY_PARAM}=true"
TOUCH_SENTINEL_CMD = f"syncexec /system/bin/toybox touch {VOLATILE_SENTINEL}"
CHMOD_SENTINEL_CMD = f"chmod 0644 {VOLATILE_SENTINEL}"
WAIT_MAX_SEC = 5
TOTAL_WAIT_CAP_SEC = 10
PHASE_JOBS = {"pre-init", "init", "fs", "post-fs", "late-fs", "post-fs-data", "boot", "early-boot"}


def _load_patcher():
    spec = importlib.util.spec_from_file_location("patch_wifi_std", str(PATCHER_PY))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_clean_json(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    if "\u00b7" in raw or "\u30fb" in raw:
        raise ValueError(f"forbidden interpunct in {path.name}")
    for tok in ("/" + "home/", "/" + "Users/"):
        if tok in raw:
            raise ValueError(f"host path token {tok!r} in {path.name}")

    def _no_dup(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r} in {path.name}")
            out[k] = v
        return out

    return json.loads(raw, object_pairs_hook=_no_dup)


def _split_condition(cond: str) -> list[str]:
    return [tok.strip() for tok in cond.split("&&") if tok.strip()]


def build_wifi_dag(conn_doc: dict, o1_doc: dict, wifi_std_doc: dict) -> tuple[dict[str, set[str]], list[str]]:
    edges: dict[str, set[str]] = defaultdict(set)
    errs: list[str] = []

    def add_edge(u: str, v: str) -> None:
        edges.setdefault(u, set()).add(v)
        edges.setdefault(v, set())

    # Reject duplicate non-phase job names across init.O1_asic.cfg and init.dijun.connectivity.cfg
    # (prevents OHOS ParseInitCfg file-order merge race between sentinel creation and service start).
    conn_non_phase = {j["name"] for j in conn_doc.get("jobs", []) if j.get("name") not in PHASE_JOBS}
    o1_non_phase = {j["name"] for j in o1_doc.get("jobs", []) if j.get("name") not in PHASE_JOBS}
    dup_jobs = sorted(conn_non_phase & o1_non_phase)
    if dup_jobs:
        errs.append(f"duplicate non-phase job names across O1_asic and connectivity (parse-order race): {dup_jobs}")

    for src_name, doc in (("connectivity", conn_doc), ("o1_asic", o1_doc)):
        for job in doc.get("jobs", []):
            jname = job["name"]
            cond = job.get("condition", "")
            cmds = job.get("cmds", [])
            for cmd in cmds:
                parts = cmd.split()
                # P0-1 negative gate: OHOS DoWrite lacks O_CREAT and fails ENOENT on new /dev/ files.
                if len(parts) >= 2 and parts[0] == "write" and parts[1].startswith("/dev/."):
                    errs.append(f"forbidden built-in write creating volatile /dev file in {src_name}:{jname}: {cmd!r}")
                # P0-3 negative gate: unconditional service-exit job must NEVER create the ready sentinel.
                if jname == "param:startup.service.ctl.dijun_wifi_post_start=5" and VOLATILE_SENTINEL in cmd:
                    errs.append(f"forbidden unconditional sentinel emission on post_start=5 in {src_name}: {cmd!r}")
            if jname in PHASE_JOBS:
                for cmd in cmds:
                    if cmd.startswith("wait ") and VOLATILE_SENTINEL in cmd:
                        errs.append(f"PID-1 job {src_name}:{jname} must not wait on {VOLATILE_SENTINEL}")
                continue
            for atom in _split_condition(cond):
                add_edge(f"param:{atom}", f"job:{jname}")
            for cmd in cmds:
                parts = cmd.split()
                if len(parts) >= 2 and parts[0] == "start":
                    add_edge(f"job:{jname}", f"svc:{parts[1]}")
                elif len(parts) >= 2 and parts[0] == "stop":
                    add_edge(f"job:{jname}", f"stop:{parts[1]}")
                elif len(parts) >= 3 and parts[0] == "setparam":
                    add_edge(f"job:{jname}", f"param:{parts[1]}={parts[2]}")
                elif cmd == TOUCH_SENTINEL_CMD:
                    add_edge(f"job:{jname}", f"file:{VOLATILE_SENTINEL}")

    # Verify deterministic ordering inside init.O1_asic.cfg ready job: touch -> chmod -> start.
    o1_ready_jobs = [j for j in o1_doc.get("jobs", []) if j.get("name") == READY_JOB]
    if len(o1_ready_jobs) != 1:
        errs.append(f"init.O1_asic.cfg must contain exactly 1 {READY_JOB!r} job, found {len(o1_ready_jobs)}")
    else:
        rcmds = o1_ready_jobs[0].get("cmds", [])
        if o1_ready_jobs[0].get("condition") != f"{READY_PARAM}=true":
            errs.append(f"unexpected condition on {READY_JOB}: {o1_ready_jobs[0].get('condition')!r}")
        req_order = [TOUCH_SENTINEL_CMD, CHMOD_SENTINEL_CMD, "start wifi_manager_service"]
        for req in req_order:
            if req not in rcmds:
                errs.append(f"{READY_JOB} missing {req!r}")
        if all(req in rcmds for req in req_order):
            idxs = [rcmds.index(req) for req in req_order]
            if idxs != sorted(idxs):
                errs.append(f"{READY_JOB} ordering must be touch -> chmod -> start, got {rcmds}")

    # Real runtime edges of dijun_wmt_init (pre-host) and dijun_wifi_post_start (--wait-wifi-hdi).
    add_edge("svc:dijun_wmt_init", "param:startup.service.ctl.dijun_wmt_init=5")
    add_edge("svc:wifi_host", "probe:wifi_host_os_ipc_workers")
    add_edge("svc:wpa_host", "probe:wpa_host_os_ipc_workers")
    add_edge("probe:wifi_host_os_ipc_workers", "svc:dijun_wifi_post_start")
    add_edge("probe:wpa_host_os_ipc_workers", "svc:dijun_wifi_post_start")
    # dijun_wifi_post_start emits bootevent.dijun.wifi_hdi.ready=true ONLY on !timed_out.
    add_edge("svc:dijun_wifi_post_start", f"param:{READY_PARAM}=true")
    add_edge("svc:dijun_wifi_post_start", "param:startup.service.ctl.dijun_wifi_post_start=5")

    # wifi_standard.cfg child-process gate on volatile sentinel.
    wms_jobs = [j for j in wifi_std_doc.get("jobs", []) if j.get("name") == "services:wifi_manager_service"]
    if len(wms_jobs) != 1:
        errs.append("expected exactly 1 jobs['services:wifi_manager_service']")
    else:
        cmds = wms_jobs[0].get("cmds", [])
        for cmd in cmds:
            if PERSISTENT_LEGACY in cmd:
                errs.append(f"forbidden persistent legacy sentinel in wifi_standard: {cmd}")
        wait_indices = [i for i, c in enumerate(cmds) if c.startswith(f"wait {VOLATILE_SENTINEL} ")]
        if not wait_indices:
            errs.append(f"missing wait {VOLATILE_SENTINEL} in services:wifi_manager_service")
        else:
            total_s = 0
            for idx in wait_indices:
                parts = cmds[idx].split()
                if len(parts) != 3 or not parts[2].isdigit():
                    errs.append(f"malformed wait cmd: {cmds[idx]!r}")
                    continue
                sec = int(parts[2])
                if sec < 1 or sec > WAIT_MAX_SEC:
                    errs.append(f"wait sec {sec} out of range [1, {WAIT_MAX_SEC}]")
                total_s += sec
            if total_s > TOTAL_WAIT_CAP_SEC:
                errs.append(f"total wait {total_s}s exceeds cap {TOTAL_WAIT_CAP_SEC}s")
            if total_s < 8:
                errs.append(f"total wait {total_s}s too short for cold-boot gap")
            add_edge(f"file:{VOLATILE_SENTINEL}", "job:services:wifi_manager_service:wait_gate")
            add_edge("job:services:wifi_manager_service:wait_gate", "exec:wifi_manager_service")

    for j in wifi_std_doc.get("jobs", []):
        if j.get("name") in PHASE_JOBS:
            for cmd in j.get("cmds", []):
                if cmd.startswith("wait ") and VOLATILE_SENTINEL in cmd:
                    errs.append(f"PID-1 job wifi_standard:{j['name']} must not wait on {VOLATILE_SENTINEL}")

    return edges, errs


def has_cycle(edges: dict[str, set[str]]) -> bool:
    nodes = set(edges.keys())
    for outs in edges.values():
        nodes |= outs
    indeg: dict[str, int] = {n: 0 for n in nodes}
    for u, outs in edges.items():
        for v in outs:
            indeg[v] = indeg.get(v, 0) + 1
    q = deque(sorted(n for n, d in indeg.items() if d == 0))
    visited = 0
    while q:
        u = q.popleft()
        visited += 1
        for v in edges.get(u, ()):
            indeg[v] -= 1
            if indeg[v] == 0:
                q.append(v)
    return visited != len(nodes)


def can_reach(edges: dict[str, set[str]], src: str, dst: str) -> bool:
    if src not in edges:
        return False
    seen = {src}
    q = deque([src])
    while q:
        u = q.popleft()
        if u == dst:
            return True
        for v in edges.get(u, ()):
            if v not in seen:
                seen.add(v)
                q.append(v)
    return False


def validate_all(conn_doc: dict, o1_doc: dict, wifi_std_doc: dict) -> list[str]:
    edges, errs = build_wifi_dag(conn_doc, o1_doc, wifi_std_doc)
    if has_cycle(edges):
        errs.append("dependency cycle detected in Wi-Fi init DAG")
    for src in ("svc:wifi_host", "svc:wpa_host", "probe:wifi_host_os_ipc_workers", "probe:wpa_host_os_ipc_workers"):
        if not can_reach(edges, src, "exec:wifi_manager_service"):
            errs.append(f"missing transitive reachability: {src} ->* exec:wifi_manager_service")
    if not VOLATILE_SENTINEL.startswith("/dev/"):
        errs.append("sentinel must live under volatile /dev/")
    if not can_reach(edges, f"param:{READY_PARAM}=true", f"file:{VOLATILE_SENTINEL}"):
        errs.append(f"missing reachability: param:{READY_PARAM}=true ->* file:{VOLATILE_SENTINEL}")
    if not can_reach(edges, "svc:dijun_wifi_post_start", f"file:{VOLATILE_SENTINEL}"):
        errs.append(f"missing reachability: svc:dijun_wifi_post_start ->* file:{VOLATILE_SENTINEL}")
    wmt_job = next(
        (j.get("cmds", []) for j in conn_doc.get("jobs", []) if j.get("name") == "param:startup.service.ctl.dijun_wmt_init=5"),
        [],
    )
    for req in ("start wifi_host", "start wpa_host", "setparam bootevent.dijun.wlan.ready true"):
        if req not in wmt_job:
            errs.append(f"dijun_wmt_init=5 missing {req!r}")
    if all(r in wmt_job for r in ("start wifi_host", "start wpa_host", "setparam bootevent.dijun.wlan.ready true")):
        idx_r = wmt_job.index("setparam bootevent.dijun.wlan.ready true")
        if wmt_job.index("start wifi_host") >= idx_r or wmt_job.index("start wpa_host") >= idx_r:
            errs.append("wifi_host and wpa_host must precede bootevent.dijun.wlan.ready=true")
    stops = [c for j in conn_doc.get("jobs", []) for c in j.get("cmds", []) if c == "stop wifi_manager_service"]
    if len(stops) != 1:
        errs.append(f"expected exactly 1 stop wifi_manager_service, got {len(stops)}")
    return errs


class TestAtom7WifiInitDag(unittest.TestCase):
    def test_01_live_configs_reachability_and_volatile_sentinel(self) -> None:
        patcher = _load_patcher()
        conn = _load_clean_json(CONN_CFG)
        o1 = _load_clean_json(O1_CFG)
        donor = _load_clean_json(WIFI_STD_DONOR)
        patched, meta = patcher.patch_wifi_standard_doc(copy.deepcopy(donor))
        self.assertEqual(meta["sentinel"], VOLATILE_SENTINEL)
        self.assertEqual(meta["total_wait_cap_s"], 10)
        self.assertEqual(validate_all(conn, o1, patched), [])

    def test_02_dijun_wmt_init_zero_ptrace_probe_and_paramservice(self) -> None:
        txt = WMT_C.read_text(encoding="utf-8")
        self.assertIn(VOLATILE_SENTINEL, txt)
        self.assertNotIn(PERSISTENT_LEGACY, txt)
        # P0-2 negative gate: MUST NEVER open /proc/<pid>/maps (triggers CAP_SYS_PTRACE EACCES).
        self.assertNotIn("proc_pid_maps_has_substr", txt)
        self.assertNotIn("/%ld/maps", txt)
        self.assertNotIn("/%s/maps", txt)
        self.assertIn("proc_pid_ipc_workers", txt)
        self.assertIn("OS_IPC_", txt)
        self.assertIn("wlan0_phy_ready", txt)
        self.assertIn("wmt_paramservice_set_uds", txt)
        self.assertIn(READY_PARAM, txt)
        self.assertIn("emit_wifi_hdi_ready", txt)
        self.assertIn("write_ready_sentinel_atomic", txt)
        self.assertIn("rename(tmp_p, rp)", txt)
        self.assertIn("explicit_ready_file && strcmp(ready_file, kDefaultHdiSentinel) != 0", txt)
        # Verify minimal 3-rule CIL parity in both canonical 00c and standalone delta.
        req_rules = (
            "(allow dijun_wlan_init paramservice_socket_40 (sock_file (write)))",
            "(allow dijun_wlan_init init_40 (unix_stream_socket (connectto)))",
            "(allow dijun_wlan_init kernel_40 (unix_stream_socket (connectto)))",
        )
        for cil_p in (CIL_00C, CIL_ATOM7):
            ct = cil_p.read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", ct)
            self.assertNotIn("\u30fb", ct)
            for r in req_rules:
                self.assertIn(r, ct, f"missing {r} in {cil_p.name}")

    def test_03_patcher_idempotency_check_and_negative_cases(self) -> None:
        patcher = _load_patcher()
        donor_raw = WIFI_STD_DONOR.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix="a7_patch_") as td:
            in_p = Path(td) / "wifi_standard.cfg"
            out1 = Path(td) / "out1.cfg"
            out2 = Path(td) / "out2.cfg"
            in_p.write_text(donor_raw, encoding="utf-8")
            self.assertEqual(patcher.main(["--input", str(in_p), "--output", str(out1)]), 0)
            self.assertEqual(patcher.main(["--input", str(out1), "--output", str(out2)]), 0)
            self.assertEqual(hashlib.sha256(out1.read_bytes()).hexdigest(), hashlib.sha256(out2.read_bytes()).hexdigest())
            self.assertEqual(patcher.main(["--input", str(in_p), "--output", str(out1), "--check"]), 0)
            self.assertEqual(patcher.main(["--input", str(in_p), "--check"]), 1)
            with self.assertRaises(ValueError):
                patcher.patch_wifi_standard_doc(json.loads(donor_raw), sentinel=PERSISTENT_LEGACY)
            with self.assertRaises(ValueError):
                patcher.patch_wifi_standard_doc(json.loads(donor_raw), wait_count=3, wait_sec=5)
            with self.assertRaises(ValueError):
                patcher.load_json_strict('{"a": 1, "a": 2}', "dup")
            legacy_doc = json.loads(donor_raw)
            next(j for j in legacy_doc["jobs"] if j["name"] == "services:wifi_manager_service")["cmds"].append(
                f"wait {PERSISTENT_LEGACY} 5"
            )
            upgraded, up_meta = patcher.patch_wifi_standard_doc(legacy_doc)
            self.assertEqual(up_meta["removed_prior_waits"], 1)
            self.assertNotIn(PERSISTENT_LEGACY, json.dumps(upgraded))

    def test_04_negative_dag_mutations_all_caught(self) -> None:
        patcher = _load_patcher()
        conn = _load_clean_json(CONN_CFG)
        o1 = _load_clean_json(O1_CFG)
        patched, _ = patcher.patch_wifi_standard_doc(_load_clean_json(WIFI_STD_DONOR))

        # 1. Cycle injection.
        m_cyc = copy.deepcopy(conn)
        next(j for j in m_cyc["jobs"] if j["name"] == "param:vendor.dijun.kmod.ready=1")["cmds"].append(
            "setparam bootevent.dijun.wlan.ready true"
        )
        m_cyc["jobs"].append({
            "name": "param:bootevent.dijun.wlan.ready=true",
            "condition": "bootevent.dijun.wlan.ready=true",
            "cmds": ["setparam vendor.dijun.kmod.ready 1"],
        })
        self.assertTrue(validate_all(m_cyc, o1, patched))

        # 2. Break init.O1_asic.cfg sentinel emission -> reachability must fail.
        m_o1 = copy.deepcopy(o1)
        m_o1["jobs"] = [j for j in m_o1["jobs"] if j["name"] != READY_JOB]
        errs_o1 = validate_all(conn, m_o1, patched)
        self.assertTrue(any("reachability" in e for e in errs_o1), f"unexpected errs: {errs_o1}")

        # 3. P0-1 regression: built-in 'write /dev/.dijun_wifi_hdi.ready 1' MUST be rejected!
        m_wr = copy.deepcopy(o1)
        rjob = next(j for j in m_wr["jobs"] if j["name"] == READY_JOB)
        rjob["cmds"] = [f"write {VOLATILE_SENTINEL} 1", CHMOD_SENTINEL_CMD, "start wifi_manager_service"]
        errs_wr = validate_all(conn, m_wr, patched)
        self.assertTrue(any("built-in write" in e for e in errs_wr), f"failed to reject built-in write: {errs_wr}")

        # 4. P0-3 regression: duplicate job name 'param:startup.service.ctl.dijun_wifi_post_start=5' MUST be rejected!
        m_dupj = copy.deepcopy(o1)
        m_dupj["jobs"].append({
            "name": "param:startup.service.ctl.dijun_wifi_post_start=5",
            "condition": "startup.service.ctl.dijun_wifi_post_start=5",
            "cmds": [TOUCH_SENTINEL_CMD],
        })
        errs_dupj = validate_all(conn, m_dupj, patched)
        self.assertTrue(any("duplicate non-phase job" in e for e in errs_dupj), f"failed to reject dup job: {errs_dupj}")
        self.assertTrue(any("unconditional sentinel emission" in e for e in errs_dupj), f"failed to reject post_start=5 sentinel: {errs_dupj}")

        # 5. Wrong command ordering inside READY_JOB (start before touch) MUST be rejected!
        m_seq = copy.deepcopy(o1)
        next(j for j in m_seq["jobs"] if j["name"] == READY_JOB)["cmds"] = [
            "start wifi_manager_service", TOUCH_SENTINEL_CMD, CHMOD_SENTINEL_CMD,
        ]
        errs_seq = validate_all(conn, m_seq, patched)
        self.assertTrue(any("ordering" in e for e in errs_seq), f"failed to reject bad order: {errs_seq}")

        # 6. Persistent /data/ sentinel leaked into wifi_standard.cfg.
        m_leg = copy.deepcopy(patched)
        next(j for j in m_leg["jobs"] if j["name"] == "services:wifi_manager_service")["cmds"].append(
            f"wait {PERSISTENT_LEGACY} 5"
        )
        self.assertTrue(validate_all(conn, o1, m_leg))

        # 7. Excessive wait > 10s.
        m_cap = copy.deepcopy(patched)
        next(j for j in m_cap["jobs"] if j["name"] == "services:wifi_manager_service")["cmds"].append(
            f"wait {VOLATILE_SENTINEL} 5"
        )
        self.assertTrue(validate_all(conn, o1, m_cap))

        # 8. PID-1 job wait.
        m_p1 = copy.deepcopy(o1)
        next(j for j in m_p1["jobs"] if j["name"] == "post-fs-data")["cmds"].append(
            f"wait {VOLATILE_SENTINEL} 5"
        )
        self.assertTrue(validate_all(conn, m_p1, patched))

        # 9. wifi_host started after bootevent.dijun.wlan.ready=true.
        m_ord = copy.deepcopy(conn)
        wmt = next(j for j in m_ord["jobs"] if j["name"] == "param:startup.service.ctl.dijun_wmt_init=5")["cmds"]
        wmt.remove("start wifi_host")
        wmt.append("start wifi_host")
        self.assertTrue(validate_all(m_ord, o1, patched))

        # 10. Duplicate stop wifi_manager_service.
        m_dup = copy.deepcopy(conn)
        next(j for j in m_dup["jobs"] if j["name"] == "param:vendor.dijun.kmod.ready=1")["cmds"].append(
            "stop wifi_manager_service"
        )
        self.assertTrue(validate_all(m_dup, o1, patched))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestAtom7WifiInitDag)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    if not res.wasSuccessful():
        raise SystemExit(1)
    print(f"TEST_ATOM7_WIFI_INIT_DAG=PASS tests={res.testsRun}")
