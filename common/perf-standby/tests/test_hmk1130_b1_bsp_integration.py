#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""HMK1130-B1 end-to-end BSP integration & anti-regression test suite.

Covers:
  1. OHOS init TRIGGER_PARAM async FIFO simulation of init.dijun.kmod.cfg xhee2kvm
     non-root on-demand state machine across 8 scenarios (zero boot load/empty run,
     boot.completed barrier, load/unload cycles, rapid flip convergence, reverse order,
     zero infinite loops).
  2. Strict schema & OHOS init bounds (MAX_CMD_CONTENT_LEN=256, MAX_CMD_ARGC=10,
     MAX_JOB_NAME<=128, MAX_SERVICE_NAME<=32, oneshot/disabled/condition/vendor_modprobe/
     SYS_MODULE, byte-exact sync with build_00c_configs_and_overlay.py).
  3. dijun_core.para default-off & dijun_core.para.dac minimal non-root permissions.
  4. ueventd.O1_asic.cfg 6 new HMK1130-B1 nodes (exact mode/uid/gid, /dev/xhee_kvm
     strictly 0660 never 0666, /dev/dubai strictly 0440 read-only), plus zero-regression
     composition with patch_vendor_ueventd_b46.py.
  5. check_hmk1130_b1_selinux_gate.py static positive + negative mutation checks.
  6. verify_kb5_normal_os_module_closure.py CLI tests for both 6.18.67 & 6.18.70 profiles.
  7. Repo hygiene scan across all HMK1130-B1 artifacts (zero U+00B7/U+30FB, zero host-home literals).
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from collections import deque
from pathlib import Path

sys.dont_write_bytecode = True

TEST_DIR = Path(__file__).resolve().parent
PKG_ROOT = TEST_DIR.parent
BSP_ROOT = PKG_ROOT.parents[1]
CFG_DIR = PKG_ROOT / "configs/00c"
SCRIPTS_DIR = PKG_ROOT / "scripts"
SRC_DIR = PKG_ROOT / "src"

INIT_KMOD_CFG = CFG_DIR / "init.dijun.kmod.cfg"
DIJUN_PARA = CFG_DIR / "dijun_core.para"
DIJUN_PARA_DAC = CFG_DIR / "dijun_core.para.dac"
UEVENTD_O1 = CFG_DIR / "ueventd.O1_asic.cfg"
DELTA_CIL = CFG_DIR / "selinux_delta_hmk1130_kmods_xhee2kvm.cil"
FC_FRAG = CFG_DIR / "file_contexts.hmk1130_kmods_xhee2kvm.fragment"
PC_FRAG = CFG_DIR / "parameter_contexts.hmk1130_xhee2kvm.fragment"

BUILD_00C_PY = SCRIPTS_DIR / "build_00c_configs_and_overlay.py"
SELINUX_GATE_PY = SCRIPTS_DIR / "check_hmk1130_b1_selinux_gate.py"
CLOSURE_GATE_PY = SCRIPTS_DIR / "verify_kb5_normal_os_module_closure.py"
PATCH_UEV_B46_PY = BSP_ROOT / "bsp/paeonia-linux/tools/patch_vendor_ueventd_b46.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


BUILD_00C = _load_mod("_hmk1130_build_00c", BUILD_00C_PY)
SELINUX_GATE = _load_mod("_hmk1130_selinux_gate", SELINUX_GATE_PY)
CLOSURE_GATE = _load_mod("_hmk1130_closure_gate", CLOSURE_GATE_PY)
PATCH_UEV_B46 = _load_mod("_hmk1130_patch_uev_b46", PATCH_UEV_B46_PY)


def _scratch_parent() -> Path:
    env_tmp = os.environ.get("TMPDIR")
    if env_tmp and not (env_tmp == "/tmp" or env_tmp.startswith("/tmp/") or env_tmp.startswith("/dev/shm")):
        p = Path(env_tmp)
        p.mkdir(parents=True, exist_ok=True)
        return p
    p = Path.home() / ".cache/paeonia-tmp/hmk1130-b1-build"
    p.mkdir(parents=True, exist_ok=True)
    return p


class OhosInitParamFsmSim:
    """Faithful model of OHOS init TRIGGER_PARAM async FIFO + oneshot service lifecycle.

    Supports:
      - Synchronous start failure (start_fail_once): leaves ctl unchanged (unset on
        cycle 1 or stale 5 on cycle 2) and op_rc untouched ("pending").
      - Ignored start tracking (ignored_starts): records any start issued while svc
        is already running (OHOS init drops duplicate starts on live services).
      - Ultra-fast child race injection (fast_child_op_rc / fast_child_exit): child
        writes op_rc (and optionally exits ctl=5) immediately after ServiceStart()
        sets ctl=2 and enqueues *_started, BEFORE *_started executes in the FIFO.
      - Split emit_op_rc() + reap_service() to test enable flips in the exact window
        between child paramservice write and SIGCHLD ctl=5.
    """

    def __init__(self, cfg: dict, reverse_jobs: bool = False) -> None:
        jobs = list(cfg["jobs"])
        if reverse_jobs:
            jobs.reverse()
        self.param_jobs = [j for j in jobs if "condition" in j]
        self.services = {s["name"]: s for s in cfg["services"]}
        self.params: dict[str, str] = {}
        self.queue: deque[dict] = deque()
        self.running: set[str] = set()
        self.started_log: list[str] = []
        self.ignored_starts: list[str] = []
        self.start_fail_once: set[str] = set()
        self.fast_child_op_rc: dict[str, str] = {}
        self.fast_child_exit: set[str] = set()
        self.steps = 0

    def _cond_matches(self, cond: str, changed_key: str) -> bool:
        clauses = [c.strip() for c in cond.split("&&")]
        mentions_key = False
        for cl in clauses:
            k, v = cl.split("=", 1)
            k = k.strip()
            v = v.strip()
            if k == changed_key:
                mentions_key = True
            if self.params.get(k) != v:
                return False
        return mentions_key

    def set_param(self, key: str, value: str, *, trigger: bool = True) -> None:
        self.params[key] = value
        if not trigger:
            return
        for job in self.param_jobs:
            if self._cond_matches(job["condition"], key):
                self.queue.append(job)

    def drain_queue(self, max_steps: int = 256) -> None:
        while self.queue:
            self.steps += 1
            if self.steps > max_steps:
                raise RuntimeError("Infinite trigger loop detected in init FSM")
            job = self.queue.popleft()
            for cmd in job["cmds"]:
                parts = cmd.split()
                if parts[0] == "start":
                    svc = parts[1]
                    assert svc in self.services
                    self.started_log.append(svc)
                    if svc in self.start_fail_once:
                        self.start_fail_once.remove(svc)
                        # Synchronous start failure: service never starts, ctl untouched
                        continue
                    if svc in self.running:
                        # OHOS init ignores start on an already-running service
                        self.ignored_starts.append(svc)
                        continue
                    self.running.add(svc)
                    # OHOS init ServiceStart() synchronously updates ctl to 2 (SERVICE_STARTED)
                    self.set_param(f"startup.service.ctl.{svc}", "2", trigger=True)
                    if svc in self.fast_child_op_rc:
                        fast_rc = self.fast_child_op_rc.pop(svc)
                        # Ultra-fast child writes op_rc BEFORE *_started runs from FIFO
                        self.set_param("vendor.dijun.xhee2kvm.op_rc", fast_rc, trigger=True)
                        if svc in self.fast_child_exit:
                            self.fast_child_exit.remove(svc)
                            # Ultra-fast child also exits ctl=5 BEFORE *_started runs
                            self.running.remove(svc)
                            self.set_param(f"startup.service.ctl.{svc}", "5", trigger=True)
                elif parts[0] == "setparam":
                    self.set_param(parts[1], parts[2], trigger=True)

    def emit_op_rc(self, svc: str, op_rc: str) -> None:
        assert svc in self.running, f"Service {svc} not running"
        self.set_param("vendor.dijun.xhee2kvm.op_rc", op_rc, trigger=True)
        self.drain_queue()

    def reap_service(self, svc: str) -> None:
        assert svc in self.running, f"Service {svc} not running"
        self.running.remove(svc)
        # Oneshot exit transitions ctl to 5 (STOPPED) regardless of exit code
        self.set_param(f"startup.service.ctl.{svc}", "5", trigger=True)
        self.drain_queue()

    def finish_service(self, svc: str, *, op_rc: str | None = None) -> None:
        assert svc in self.running, f"Service {svc} not running"
        if op_rc is not None:
            # dijun_kmod_loader writes op_rc synchronously via paramservice before exit()
            self.emit_op_rc(svc, op_rc)
        self.reap_service(svc)


class TestHmk1130B1BspIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="hmk1130-b1-int-", dir=str(_scratch_parent()))
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_01_init_xhee2kvm_fsm_positive_and_negative_scenarios(self) -> None:
        cfg = json.loads(INIT_KMOD_CFG.read_text(encoding="utf-8"))

        for reverse_jobs in (False, True):
            kernel_loaded = False

            # Scenario 1: Normal boot -> zero xhee2kvm load AND zero empty unload
            sim = OhosInitParamFsmSim(cfg, reverse_jobs=reverse_jobs)
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0", trigger=False)
            sim.set_param("vendor.dijun.xhee2kvm.state", "unloaded", trigger=False)
            sim.set_param("vendor.dijun.xhee2kvm.op_rc", "idle", trigger=False)
            sim.set_param("bootevent.boot.completed", "true")
            sim.drain_queue()
            self.assertEqual(sim.started_log, ["dijun_kmod_loader_late_otg"])
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            sim.finish_service("dijun_kmod_loader_late_otg")
            self.assertEqual(sim.running, set())

            # Scenario 2: Load success -> load_starting -> ctl=2 -> loading -> (op_rc=ok, ctl=5) -> loaded
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["startup.service.ctl.dijun_xhee2kvm_load"], "2")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "pending")
            self.assertIn("dijun_xhee2kvm_load", sim.running)
            kernel_loaded = True
            sim.finish_service("dijun_xhee2kvm_load", op_rc="ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            self.assertEqual(sim.running, set())
            self.assertTrue(kernel_loaded)

            # Scenario 3: Duplicate enable=1 while loaded -> no re-trigger
            count_before = len(sim.started_log)
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(len(sim.started_log), count_before)

            # Scenario 4: Unload success -> unload_starting -> ctl=2 -> unloading -> (op_rc=ok, ctl=5) -> unloaded
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["startup.service.ctl.dijun_xhee2kvm_unload"], "2")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "pending")
            self.assertIn("dijun_xhee2kvm_unload", sim.running)
            kernel_loaded = False
            sim.finish_service("dijun_xhee2kvm_unload", op_rc="ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            self.assertEqual(sim.running, set())
            self.assertFalse(kernel_loaded)

            # Scenario 5: Second full load->unload cycle (stale ctl=5 must NOT fake loaded/unloaded)
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "pending")
            self.assertIn("dijun_xhee2kvm_load", sim.running)
            kernel_loaded = True
            sim.finish_service("dijun_xhee2kvm_load", op_rc="ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")

            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            kernel_loaded = False
            sim.finish_service("dijun_xhee2kvm_unload", op_rc="ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")

            # Scenario 6: Load failure (op_rc=fail) -> load_failed (NEVER loaded!) + clean retry
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            sim.finish_service("dijun_xhee2kvm_load", op_rc="fail")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "load_failed")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "fail")
            self.assertEqual(sim.running, set())
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            kernel_loaded = True
            sim.finish_service("dijun_xhee2kvm_load", op_rc="ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")

            # Scenario 7: Unload busy (-EWOULDBLOCK/op_rc=busy) -> unload_busy (NEVER unloaded!)
            loads_before = sim.started_log.count("dijun_xhee2kvm_load")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            sim.finish_service("dijun_xhee2kvm_unload", op_rc="busy")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unload_busy")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "busy")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            self.assertEqual(sim.started_log.count("dijun_xhee2kvm_load"), loads_before)
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertIn("dijun_xhee2kvm_unload", sim.running)
            kernel_loaded = False
            sim.finish_service("dijun_xhee2kvm_unload", op_rc="ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")

            # Scenario 8: Unload failure (op_rc=fail) -> unload_failed -> enable=1 -> loaded -> retry OK
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            kernel_loaded = True
            sim.finish_service("dijun_xhee2kvm_load", op_rc="ok")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            sim.finish_service("dijun_xhee2kvm_unload", op_rc="fail")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unload_failed")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            kernel_loaded = False
            sim.finish_service("dijun_xhee2kvm_unload", op_rc="ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")

            # Scenario 9: Cycle-2 synchronous start failure on load (with stale ctl=5!)
            # MUST remain load_starting (NEVER fake loaded!); enable=0 recovers to unloaded
            self.assertEqual(sim.params.get("startup.service.ctl.dijun_xhee2kvm_load"), "5")
            sim.start_fail_once.add("dijun_xhee2kvm_load")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "load_starting")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "pending")
            self.assertNotIn("dijun_xhee2kvm_load", sim.running)
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")

            # Scenario 10: Cycle-2 synchronous start failure on unload (with stale ctl=5!)
            # MUST remain unload_starting (NEVER fake unloaded!); enable=1 recovers to loaded
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            kernel_loaded = True
            sim.finish_service("dijun_xhee2kvm_load", op_rc="ok")
            self.assertEqual(sim.params.get("startup.service.ctl.dijun_xhee2kvm_unload"), "5")
            sim.start_fail_once.add("dijun_xhee2kvm_unload")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unload_starting")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "pending")
            self.assertNotIn("dijun_xhee2kvm_unload", sim.running)
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")

            # Scenario 11: Crash / IPC failure (ctl=2 -> ctl=5 with op_rc=pending) on load & unload
            # 11a: Unload crash with enable=0 -> unload_failed (op_rc=crash) -> enable=1 resets to loaded
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            sim.finish_service("dijun_xhee2kvm_unload", op_rc=None)
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unload_failed")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "crash")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            # 11b: Unload crash when enable ALREADY flipped to 1 mid-flight -> auto-resets to loaded
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            sim.finish_service("dijun_xhee2kvm_unload", op_rc=None)
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            # Transition cleanly to unloaded for load-crash checks
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            kernel_loaded = False
            sim.finish_service("dijun_xhee2kvm_unload", op_rc="ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")
            # 11c: Load crash with enable=1 -> load_failed (op_rc=crash) -> enable=0 resets to unloaded
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            sim.finish_service("dijun_xhee2kvm_load", op_rc=None)
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "load_failed")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "crash")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            # 11d: Load crash when enable ALREADY flipped to 0 mid-flight -> auto-resets to unloaded
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            sim.finish_service("dijun_xhee2kvm_load", op_rc=None)
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")

            # Scenario 12 (R2 P0-1 KILLER A): Flip 1->0 while loading (ctl=2)
            # MUST honestly stay "loading" (NEVER fake "unloaded"!), then auto-trigger unload on load_ok
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            self.assertNotIn("dijun_xhee2kvm_unload", sim.running)
            kernel_loaded = True
            sim.finish_service("dijun_xhee2kvm_load", op_rc="ok")
            # load_ok -> loaded -> immediately fires unload_req -> unloading
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            self.assertIn("dijun_xhee2kvm_unload", sim.running)
            kernel_loaded = False
            sim.finish_service("dijun_xhee2kvm_unload", op_rc="ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            self.assertEqual(sim.running, set())
            self.assertFalse(kernel_loaded)

            # Scenario 13 (R2 P0-1 KILLER B): Flip 0->1 while unloading (ctl=2)
            # MUST honestly stay "unloading" (NEVER fake "loaded"!), then auto-trigger load on unload_ok
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            kernel_loaded = True
            sim.finish_service("dijun_xhee2kvm_load", op_rc="ok")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            self.assertNotIn("dijun_xhee2kvm_load", sim.running)
            kernel_loaded = False
            sim.finish_service("dijun_xhee2kvm_unload", op_rc="ok")
            # unload_ok -> unloaded -> immediately fires load_req -> loading
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            self.assertIn("dijun_xhee2kvm_load", sim.running)
            kernel_loaded = True
            sim.finish_service("dijun_xhee2kvm_load", op_rc="ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            self.assertTrue(kernel_loaded)
            # 13b: Flip 0->1 while unloading when unload returns busy -> auto-resets to loaded with 0 reload
            loads_before = sim.started_log.count("dijun_xhee2kvm_load")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            sim.finish_service("dijun_xhee2kvm_unload", op_rc="busy")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            self.assertEqual(sim.started_log.count("dijun_xhee2kvm_load"), loads_before)

            # Scenario 14 (R2 P0-1 KILLER C): Rapid 1->0->1 during loading, including
            # exact (op_rc=ok .. ctl=5) window -> ZERO stall, ZERO ignored start, 100% kernel sync
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            kernel_loaded = False
            sim.finish_service("dijun_xhee2kvm_unload", op_rc="ok")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            # 14a: Flip 0->1 while op_rc=pending
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            # 14b: Child writes op_rc=ok BEFORE ctl=5; user flips 0->1 inside that exact window!
            kernel_loaded = True
            sim.emit_op_rc("dijun_xhee2kvm_load", "ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "ok")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "ok")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "ok")
            sim.reap_service("dijun_xhee2kvm_load")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            self.assertEqual(sim.running, set())
            self.assertTrue(kernel_loaded)

            # Scenario 15 (R2 P0-1 KILLER D): Symmetric rapid 0->1->0 during unloading,
            # including exact (op_rc=ok .. ctl=5) window -> ZERO stall, ZERO ignored start
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            kernel_loaded = False
            sim.emit_op_rc("dijun_xhee2kvm_unload", "ok")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "ok")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "ok")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "ok")
            sim.reap_service("dijun_xhee2kvm_unload")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            self.assertEqual(sim.running, set())
            self.assertFalse(kernel_loaded)

            # Scenario 16 (R2 P0-1 KILLER E): Ultra-fast child writes op_rc=ok BEFORE
            # load_started / unload_started pops from FIFO (both ctl=5 after AND ctl=5 before!)
            # 16a: Fast load writes op_rc=ok before load_started, ctl=5 after
            sim.fast_child_op_rc["dijun_xhee2kvm_load"] = "ok"
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loading")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "ok")
            sim.reap_service("dijun_xhee2kvm_load")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            # 16b: Fast unload writes op_rc=ok before unload_started, ctl=5 after
            sim.fast_child_op_rc["dijun_xhee2kvm_unload"] = "ok"
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloading")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "ok")
            sim.reap_service("dijun_xhee2kvm_unload")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            # 16c: Super-fast load writes op_rc=ok AND exits ctl=5 BEFORE load_started pops
            sim.fast_child_op_rc["dijun_xhee2kvm_load"] = "ok"
            sim.fast_child_exit.add("dijun_xhee2kvm_load")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "1")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "loaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            self.assertEqual(sim.running, set())
            # 16d: Super-fast unload writes op_rc=ok AND exits ctl=5 BEFORE unload_started pops
            sim.fast_child_op_rc["dijun_xhee2kvm_unload"] = "ok"
            sim.fast_child_exit.add("dijun_xhee2kvm_unload")
            sim.set_param("vendor.dijun.xhee2kvm.enable", "0")
            sim.drain_queue()
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.state"], "unloaded")
            self.assertEqual(sim.params["vendor.dijun.xhee2kvm.op_rc"], "idle")
            self.assertEqual(sim.running, set())

            # Global invariant: zero duplicate start calls ignored across all 16 scenarios!
            self.assertEqual(sim.ignored_starts, [])

        # Scenario 17: Cycle-1 synchronous start failure (ctl never set) + clean recovery
        sim_c1 = OhosInitParamFsmSim(cfg)
        sim_c1.set_param("vendor.dijun.xhee2kvm.enable", "0", trigger=False)
        sim_c1.set_param("vendor.dijun.xhee2kvm.state", "unloaded", trigger=False)
        sim_c1.set_param("vendor.dijun.xhee2kvm.op_rc", "idle", trigger=False)
        sim_c1.set_param("bootevent.boot.completed", "true")
        sim_c1.drain_queue()
        sim_c1.finish_service("dijun_kmod_loader_late_otg")
        sim_c1.start_fail_once.add("dijun_xhee2kvm_load")
        sim_c1.set_param("vendor.dijun.xhee2kvm.enable", "1")
        sim_c1.drain_queue()
        self.assertEqual(sim_c1.params["vendor.dijun.xhee2kvm.state"], "load_starting")
        self.assertEqual(sim_c1.params["vendor.dijun.xhee2kvm.op_rc"], "pending")
        self.assertNotIn("startup.service.ctl.dijun_xhee2kvm_load", sim_c1.params)
        sim_c1.set_param("vendor.dijun.xhee2kvm.enable", "0")
        sim_c1.drain_queue()
        self.assertEqual(sim_c1.params["vendor.dijun.xhee2kvm.state"], "unloaded")
        sim_c1.set_param("vendor.dijun.xhee2kvm.enable", "1")
        sim_c1.drain_queue()
        sim_c1.finish_service("dijun_xhee2kvm_load", op_rc="ok")
        self.assertEqual(sim_c1.params["vendor.dijun.xhee2kvm.state"], "loaded")
        self.assertEqual(sim_c1.ignored_starts, [])

        # Scenario 18: Early enable=1 before boot.completed waits for boot.completed=true
        sim_early = OhosInitParamFsmSim(cfg)
        sim_early.set_param("vendor.dijun.xhee2kvm.state", "unloaded", trigger=False)
        sim_early.set_param("vendor.dijun.xhee2kvm.op_rc", "idle", trigger=False)
        sim_early.set_param("vendor.dijun.xhee2kvm.enable", "1")
        sim_early.drain_queue()
        self.assertEqual(sim_early.started_log, [])
        self.assertEqual(sim_early.params["vendor.dijun.xhee2kvm.state"], "unloaded")
        sim_early.set_param("bootevent.boot.completed", "true")
        sim_early.drain_queue()
        self.assertIn("dijun_xhee2kvm_load", sim_early.started_log)
        self.assertEqual(sim_early.params["vendor.dijun.xhee2kvm.state"], "loading")
        sim_early.finish_service("dijun_xhee2kvm_load", op_rc="ok")
        self.assertEqual(sim_early.params["vendor.dijun.xhee2kvm.state"], "loaded")
        self.assertEqual(sim_early.ignored_starts, [])

    def test_02_init_cfg_schema_limits_and_overlay_sync(self) -> None:
        raw = INIT_KMOD_CFG.read_text(encoding="utf-8")
        cfg = json.loads(raw)

        # Byte-exact sync with build_00c_configs_and_overlay.py (strictly isolated sandbox dir)
        sb_dir = self.tmp / "cfg00c_sandbox"
        sb_dir.mkdir(parents=True, exist_ok=True)
        orig_cfg_dir = BUILD_00C.CFG00C_DIR
        try:
            BUILD_00C.CFG00C_DIR = str(sb_dir)
            built_cfgs = BUILD_00C.build_init_configs()
        finally:
            BUILD_00C.CFG00C_DIR = orig_cfg_dir
        self.assertEqual(len(built_cfgs), 9)
        self.assertEqual(built_cfgs["init.dijun.kmod.cfg"], cfg)
        self.assertEqual(
            (sb_dir / "init.dijun.kmod.cfg").read_bytes(),
            INIT_KMOD_CFG.read_bytes(),
        )

        # Check OHOS init bounds on every job/cmd/service
        for j in cfg["jobs"]:
            self.assertLessEqual(len(j["name"]), 128)
            for cmd in j["cmds"]:
                self.assertLessEqual(len(cmd), 256)
                self.assertLessEqual(len(shlex.split(cmd)), 10)

        # Verify hungtask userlist chown/chmod in kmod ready job
        ready_jobs = [j for j in cfg["jobs"] if j["name"] == "param:startup.service.ctl.dijun_kmod_loader=5"]
        self.assertEqual(len(ready_jobs), 1)
        self.assertIn("chown root system /sys/kernel/hungtask/userlist", ready_jobs[0]["cmds"])
        self.assertIn("chmod 0660 /sys/kernel/hungtask/userlist", ready_jobs[0]["cmds"])

        # Verify exact 16-job xhee2kvm FSM layout (zero legacy *_pending_reset / *_late_ok,
        # and *_started jobs NEVER write op_rc to prevent child write-write races)
        job_map = {j["name"]: j for j in cfg["jobs"]}
        expected_16 = {
            "param:dijun_xhee2kvm_load_req",
            "param:dijun_xhee2kvm_load_started",
            "param:dijun_xhee2kvm_load_start_fail_reset",
            "param:dijun_xhee2kvm_load_ok",
            "param:dijun_xhee2kvm_load_fail",
            "param:dijun_xhee2kvm_load_crash",
            "param:dijun_xhee2kvm_load_fail_reset",
            "param:dijun_xhee2kvm_unload_req",
            "param:dijun_xhee2kvm_unload_started",
            "param:dijun_xhee2kvm_unload_start_fail_reset",
            "param:dijun_xhee2kvm_unload_ok",
            "param:dijun_xhee2kvm_unload_busy",
            "param:dijun_xhee2kvm_unload_fail",
            "param:dijun_xhee2kvm_unload_crash",
            "param:dijun_xhee2kvm_unload_busy_reset",
            "param:dijun_xhee2kvm_unload_fail_reset",
        }
        actual_xhee_jobs = {n for n in job_map if "dijun_xhee2kvm_" in n}
        self.assertEqual(actual_xhee_jobs, expected_16)
        for started_name in ("param:dijun_xhee2kvm_load_started", "param:dijun_xhee2kvm_unload_started"):
            for cmd in job_map[started_name]["cmds"]:
                self.assertNotIn("op_rc", cmd)

        # Verify dijun_kmod_loader.c does not depend on untested getsockopt(SO_ERROR)
        loader_src = (SRC_DIR / "dijun_kmod_loader.c").read_text(encoding="utf-8")
        self.assertNotIn("getsockopt(", loader_src)

        # Verify both xhee2kvm oneshot services
        svcs = {s["name"]: s for s in cfg["services"]}
        for sname, flag in (
            ("dijun_xhee2kvm_load", "--xhee2kvm-load"),
            ("dijun_xhee2kvm_unload", "--xhee2kvm-unload"),
        ):
            self.assertIn(sname, svcs)
            s = svcs[sname]
            self.assertLessEqual(len(sname), 32)
            self.assertEqual(s["path"], ["/system/bin/dijun_kmod_loader", flag])
            self.assertEqual(s["once"], 1)
            self.assertEqual(s["disabled"], 1)
            self.assertEqual(s["start-mode"], "condition")
            self.assertEqual(s["secon"], "u:r:vendor_modprobe:s0")
            self.assertEqual(s["caps"], ["SYS_MODULE"])

    def test_03_para_defaults_and_minimal_nonroot_dac(self) -> None:
        para_lines = [
            ln.strip() for ln in DIJUN_PARA.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        para_map = dict(ln.split("=", 1) for ln in para_lines)
        self.assertEqual(para_map.get("vendor.dijun.xhee2kvm.enable"), "0")
        self.assertEqual(para_map.get("vendor.dijun.xhee2kvm.state"), "unloaded")
        self.assertEqual(para_map.get("vendor.dijun.xhee2kvm.op_rc"), "idle")

        dac_lines = [
            ln.strip() for ln in DIJUN_PARA_DAC.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        dac_map = dict(ln.split("=", 1) for ln in dac_lines)
        self.assertEqual(dac_map.get("vendor.dijun.xhee2kvm.enable"), '"root:shell:0664"')
        self.assertEqual(dac_map.get("vendor.dijun.xhee2kvm.state"), '"root:system:0644"')
        self.assertEqual(dac_map.get("vendor.dijun.xhee2kvm.op_rc"), '"root:system:0644"')

    def test_04_ueventd_6_nodes_and_b46_patch_zero_regression(self) -> None:
        raw = UEVENTD_O1.read_text(encoding="utf-8")
        self.assertNotIn("\t", raw)

        seen: dict[str, tuple[str, str, str]] = {}
        for ln in raw.splitlines():
            s = ln.strip()
            if not s or s.startswith("#") or s.startswith("["):
                continue
            cols = s.split()
            self.assertEqual(len(cols), 4, f"Bad ueventd rule: {ln}")
            dev, mode, uid, gid = cols
            self.assertNotIn(dev, seen, f"Duplicate ueventd rule for {dev}")
            seen[dev] = (mode, uid, gid)

        expected_6 = {
            "/dev/code_decrypt": ("0660", "0", "7666"),
            "/dev/ucollection": ("0666", "1201", "1000"),
            "/dev/dubai": ("0440", "0", "1201"),
            "/dev/dma_reclaim": ("0660", "1111", "1000"),
            "/dev/binder_info": ("0600", "1096", "1096"),
            "/dev/xhee_kvm": ("0660", "0", "1000"),
        }
        for dev, exp in expected_6.items():
            self.assertEqual(seen.get(dev), exp, f"Mismatch for {dev}")

        # Negative security invariants on DAC modes
        self.assertNotEqual(seen["/dev/xhee_kvm"][0], "0666")
        self.assertEqual(int(seen["/dev/xhee_kvm"][0], 8) & 0o007, 0)
        self.assertEqual(int(seen["/dev/dubai"][0], 8) & 0o222, 0)
        self.assertEqual(int(seen["/dev/code_decrypt"][0], 8) & 0o007, 0)
        self.assertEqual(int(seen["/dev/binder_info"][0], 8) & 0o077, 0)

        # Composition check with patch_vendor_ueventd_b46.py (zero regression)
        patched, meta = PATCH_UEV_B46.patch_ueventd_text(raw)
        self.assertTrue(meta["verify"]["ok"], meta["verify"])
        self.assertEqual(meta["removed_count"], 0)
        for dev, (mode, uid, gid) in expected_6.items():
            self.assertIn(f"{dev} {mode} {uid} {gid}\n", patched)
        patched2, meta2 = PATCH_UEV_B46.patch_ueventd_text(patched)
        self.assertEqual(patched, patched2)
        self.assertFalse(meta2["changed"])

    def test_05_selinux_gate_static_positive_and_negative_mutations(self) -> None:
        res = SELINUX_GATE.check_static(DELTA_CIL, FC_FRAG, PC_FRAG)
        self.assertEqual(res["status"], "PASS")

        orig_cil = DELTA_CIL.read_text(encoding="utf-8")
        orig_fc = FC_FRAG.read_text(encoding="utf-8")
        orig_pc = PC_FRAG.read_text(encoding="utf-8")

        bad_mutations = [
            ("dev_kvm_file_reuse", orig_cil + "\n(allow sh_40 dev_kvm_file_40 (chr_file (open)))\n", orig_fc, orig_pc),
            ("vendor_etc_file_relax", orig_cil + "\n(allow sh_40 vendor_etc_file_40 (file (read)))\n", orig_fc, orig_pc),
            ("new_sys_module", orig_cil + "\n(allow sh_40 sh_40 (capability (sys_module)))\n", orig_fc, orig_pc),
            ("dup_stock_type", orig_cil + "\n(type dev_dubai)\n", orig_fc, orig_pc),
            ("dubai_write", orig_cil + "\n(allow hiview_40 dev_dubai (chr_file (write)))\n", orig_fc, orig_pc),
            ("xhee_kvm_open", orig_cil + "\n(allow sh_40 dev_xhee_kvm_file (chr_file (open)))\n", orig_fc, orig_pc),
            ("middle_dot", orig_cil + "\n;; bad \u00b7 dot\n", orig_fc, orig_pc),
            ("bad_fc_label", orig_cil, orig_fc.replace("dev_xhee_kvm_file", "dev_kvm_file"), orig_pc),
            ("bad_pc_label", orig_cil, orig_fc, orig_pc.replace("dijun_xhee2kvm_ctrl_param", "dijun_m4_param")),
        ]
        for tag, cil_txt, fc_txt, pc_txt in bad_mutations:
            c_p = self.tmp / f"{tag}.cil"
            f_p = self.tmp / f"{tag}.fc"
            p_p = self.tmp / f"{tag}.pc"
            c_p.write_text(cil_txt, encoding="utf-8")
            f_p.write_text(fc_txt, encoding="utf-8")
            p_p.write_text(pc_txt, encoding="utf-8")
            with self.assertRaises(AssertionError, msg=f"Mutation {tag} should fail static gate"):
                SELINUX_GATE.check_static(c_p, f_p, p_p)

    def test_06_hygiene_no_middle_dot_no_host_path(self) -> None:
        home_lit = "/" "ho" "me/"
        files_to_scan = [
            SRC_DIR / "dijun_kmod_loader.c",
            INIT_KMOD_CFG,
            DIJUN_PARA,
            DIJUN_PARA_DAC,
            UEVENTD_O1,
            DELTA_CIL,
            FC_FRAG,
            PC_FRAG,
            SELINUX_GATE_PY,
            CLOSURE_GATE_PY,
            PKG_ROOT / "tools/check_kmod_loader_dag.py",
            TEST_DIR / "test_hmk1130_xhee2kvm_loader.c",
            TEST_DIR / "test_hmk1130_b1_bsp_integration.py",
        ]
        for p in files_to_scan:
            txt = p.read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", txt, f"U+00B7 found in {p}")
            self.assertNotIn("\u30fb", txt, f"U+30FB found in {p}")
            self.assertNotIn(home_lit, txt, f"Host home literal found in {p}")

    def test_07_closure_gate_cli_both_profiles(self) -> None:
        # Import synthetic ELF builder from test_kb5_normal_os_module_closure.py
        kb5_test = _load_mod("_hmk1130_kb5_test", TEST_DIR / "test_kb5_normal_os_module_closure.py")
        kb5_case = kb5_test.TestKb5NormalOsModuleClosure()
        kb5_case.setUpClass()

        for profile, expected_live, with_xhee in (
            ("6.18.67", 214, False),
            ("6.18.70", 217, True),
        ):
            pdir = self.tmp / f"prof_{profile}"
            vb_d = pdir / "vboot"
            vd_d = pdir / "vdlkm"
            vn_d = pdir / "vendor"
            vb_d.mkdir(parents=True)
            vd_d.mkdir(parents=True)
            vn_d.mkdir(parents=True)

            if profile == "6.18.67":
                vb, vd, vn = kb5_case._make_clean_fixture()
            else:
                vb, vd, vn = kb5_case._make_clean_61870_fixture(include_xhee2kvm=with_xhee)

            for root_d, kmap in ((vb_d, vb), (vd_d, vd), (vn_d, vn)):
                for rel, blob in kmap.items():
                    dst = root_d / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(blob)

            cmd = [
                sys.executable, "-B", str(CLOSURE_GATE_PY),
                "--vendor-boot", str(vb_d),
                "--vendor-dlkm", str(vd_d),
                "--vendor", str(vn_d),
                "--profile", profile,
            ]
            if with_xhee:
                cmd.extend(["--require-ondemand-xhee2kvm", "--kmod-loader-c", str(SRC_DIR / "dijun_kmod_loader.c")])
            out_json = pdir / "report.json"
            cmd.extend(["--json", str(out_json)])

            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            doc = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(doc["passed"], doc)
            self.assertEqual(doc["counts"]["expected_live_os_modules"], expected_live)

    def test_08_validate_00c_cfg_validator_direct(self) -> None:
        val_mod = _load_mod("_hmk1130_validate_00c", SCRIPTS_DIR / "validate_00c_cfgs_and_sepolicy.py")
        uids = {"root": 0, "system": 1000, "shell": 2000}
        gids = {"root": 0, "system": 1000, "shell": 2000}
        cil_types = {"vendor_modprobe"}
        errs: list[str] = []
        svcs = val_mod.validate_cfg_file(
            str(INIT_KMOD_CFG), uids, gids, cil_types, {}, True, 32, errs
        )
        self.assertEqual(errs, [], f"validate_00c_cfgs_and_sepolicy errors: {errs}")
        self.assertIn("dijun_xhee2kvm_load", svcs)
        self.assertIn("dijun_xhee2kvm_unload", svcs)

    def test_09_build_00c_fragment_single_source_of_truth(self) -> None:
        # 1. Confirm assemble_super_overlay() has ZERO duplicated hardcoded HMK1130 context literals
        b_src = BUILD_00C_PY.read_text(encoding="utf-8")
        m_asm = re.search(r"def assemble_super_overlay\b.*", b_src, flags=re.S)
        assert m_asm is not None
        asm_body = m_asm.group(0)
        self.assertIn("file_contexts.hmk1130_kmods_xhee2kvm.fragment", asm_body)
        self.assertIn("parameter_contexts.hmk1130_xhee2kvm.fragment", asm_body)
        self.assertIn("apply_hmk1130_context_fragments", asm_body)
        self.assertNotIn("u:object_r:dev_xhee_kvm_file:s0", asm_body)
        self.assertNotIn("u:object_r:dijun_xhee2kvm_ctrl_param:s0", asm_body)
        self.assertNotIn("u:object_r:dijun_xhee2kvm_state_param:s0", asm_body)

        # 2. Positive merge from real repo fragments matches check_hmk1130_b1_selinux_gate.py
        base_fc = "/dev/mali0    u:object_r:dev_mali:s0\n"
        base_pc = "vendor.dijun.    u:object_r:persist_param:s0\n"
        m_fc, m_pc = BUILD_00C.apply_hmk1130_context_fragments(
            base_fc, base_pc, str(FC_FRAG), str(PC_FRAG)
        )
        fc_kv = {ln.split()[0]: ln.split()[1] for ln in m_fc.splitlines() if ln.strip()}
        pc_kv = {ln.split()[0]: ln.split()[1] for ln in m_pc.splitlines() if ln.strip()}
        for k, v in SELINUX_GATE.EXPECTED_FC_FRAGMENT.items():
            self.assertEqual(fc_kv.get(k), v)
        for k, v in SELINUX_GATE.EXPECTED_PC_FRAGMENT.items():
            self.assertEqual(pc_kv.get(k), v)

        # 3. Mutated temporary fragment copies propagate verbatim into merged outputs (proves live read)
        tmp_fc = self.tmp / "mut.fc.fragment"
        tmp_pc = self.tmp / "mut.pc.fragment"
        tmp_fc.write_text(
            FC_FRAG.read_text(encoding="utf-8") + "/dev/xhee_probe_mut    u:object_r:dev_xhee_kvm_file:s0\n",
            encoding="utf-8",
        )
        tmp_pc.write_text(
            PC_FRAG.read_text(encoding="utf-8") + "vendor.dijun.xhee2kvm.probe_mut    u:object_r:dijun_xhee2kvm_state_param:s0\n",
            encoding="utf-8",
        )
        mut_fc, mut_pc = BUILD_00C.apply_hmk1130_context_fragments(
            base_fc, base_pc, str(tmp_fc), str(tmp_pc)
        )
        self.assertIn("/dev/xhee_probe_mut", mut_fc)
        self.assertIn("vendor.dijun.xhee2kvm.probe_mut", mut_pc)

        # 4. Idempotent re-merge (identical existing label) succeeds unchanged
        m_fc2, m_pc2 = BUILD_00C.apply_hmk1130_context_fragments(
            m_fc, m_pc, str(FC_FRAG), str(PC_FRAG)
        )
        self.assertEqual(m_fc2, m_fc)
        self.assertEqual(m_pc2, m_pc)

        # 5. Fail-Closed (P2-1) when existing ven_fc / ven_pc defines same key with conflicting label
        conflict_fc = "/dev/xhee_kvm    u:object_r:dev_kvm_file:s0\n"
        with self.assertRaises(ValueError):
            BUILD_00C.apply_hmk1130_context_fragments(
                conflict_fc, base_pc, str(FC_FRAG), str(PC_FRAG)
            )
        conflict_pc = "vendor.dijun.xhee2kvm.enable    u:object_r:dijun_m4_param:s0\n"
        with self.assertRaises(ValueError):
            BUILD_00C.apply_hmk1130_context_fragments(
                base_fc, conflict_pc, str(FC_FRAG), str(PC_FRAG)
            )

        # 6. Fail-Closed when either fragment file is missing or malformed
        with self.assertRaises(AssertionError):
            BUILD_00C.apply_hmk1130_context_fragments(
                base_fc, base_pc, str(self.tmp / "missing.fc"), str(PC_FRAG)
            )
        with self.assertRaises(AssertionError):
            BUILD_00C.apply_hmk1130_context_fragments(
                base_fc, base_pc, str(FC_FRAG), str(self.tmp / "missing.pc")
            )


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestHmk1130B1BspIntegration)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        sys.exit(1)
    print("HMK1130_B1_BSP_INTEGRATION_TEST=PASS")
