#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline validation, negative-mutation, toybox-lint, and mock-sysroot tests for:
  1. NEW-M (dha_service SIGKILL) critical daemon protection config
  2. NEW-H (13s SUSPEND_MSG freeze race) cgroup freezer whitelist & H1/H2 probe script
  3. P1-2 / P2 overlay staging helper in build_00c_configs_and_overlay.py
"""
from __future__ import annotations

import copy
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
DHA_CFG = BSP_ROOT / "bsp/perf-standby/configs/dijun_dha_critical_protect.json"
FRZ_CFG = BSP_ROOT / "bsp/perf-standby/configs/dijun_freezer_whitelist.json"
PROBE_SH = BSP_ROOT / "bsp/perf-standby/scripts/probe_new_h_cgroup_freeze.sh"
BUILD_00C = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"

EXPECTED_16_SERVICES = {
    "com.huawei.hmos.hiviewcare",
    "com.huawei.hmos.clock",
    "com.huawei.hmos.applock",
    "com.huawei.hmos.ailifesvc",
    "com.huawei.hmos.accountcontactsservice",
    "com.huawei.hmos.ecaengine",
    "com.huawei.hmos.spamshield",
    "com.huawei.hmos.meetimeservice",
    "com.huawei.hmos.parentcontrol",
    "com.huawei.hmos.mms",
    "com.huawei.hmos.cellbroadcast",
    "com.huawei.hmos.screenshot",
    "com.huawei.hmos.intelligent",
    "com.huawei.hmos.thememanager",
    "com.huawei.hmos.trustedring",
    "com.huawei.hmos.screenrecorder",
}


def validate_dha_config(doc: dict) -> list[str]:
    errs: list[str] = []
    if doc.get("ram_gb") != 16:
        errs.append("ram_gb must be 16")
    if doc.get("runtime_enforcement_status") != "CONTRACT_POLICY_ONLY_PENDING_RUNTIME_WIRING":
        errs.append("must explicitly declare CONTRACT_POLICY_ONLY_PENDING_RUNTIME_WIRING")
    if doc.get("active_consumers") != []:
        errs.append("must honestly declare active_consumers=[]")
    pol = doc.get("dha_service_policy", {})
    if pol.get("process_name") != "dha_service":
        errs.append("missing dha_service process_name")
    if pol.get("protected_resource_quota_kb", 0) < 32768:
        errs.append("protected_resource_quota_kb must be >= 32768 KB")
    if not (pol.get("lmkd_exempt") and pol.get("memmgr_kill_exempt") and pol.get("freezer_exempt")):
        errs.append("dha_service must be lmkd/memmgr/freezer exempt")
    if pol.get("oom_score_adj", 0) > -500:
        errs.append("dha_service oom_score_adj must be <= -500")
    if pol.get("on_tzdriver_absent_teec_err") != "0xffff5002":
        errs.append("missing 0xffff5002 tzdriver absent classification")
    names = {e["name"] for e in doc.get("critical_daemons_protect", [])}
    for req in ("dha_service", "batterycare_service", "dijun_pd_jeita_guard", "dijun_rekernel_unfreeze"):
        if req not in names:
            errs.append(f"critical_daemons_protect missing {req}")
    return errs


def validate_freezer_whitelist(doc: dict) -> list[str]:
    errs: list[str] = []
    if doc.get("runtime_enforcement_status") != "PROBE_CONSUMED_CONTRACT_PENDING_DAEMON_WIRING":
        errs.append("must explicitly declare PROBE_CONSUMED_CONTRACT_PENDING_DAEMON_WIRING")
    if "/vendor/bin/probe_new_h_cgroup_freeze.sh" not in doc.get("active_consumers", []):
        errs.append("must declare probe_new_h_cgroup_freeze.sh as active consumer")
    ext = set(doc.get("protected_extension_services_b000026_16", []))
    missing = EXPECTED_16_SERVICES - ext
    if missing:
        errs.append(f"missing b000026 16 services: {sorted(missing)}")
    core = set(doc.get("protected_core_daemons", []))
    for req in ("dha_service", "batterycare_service", "foundation", "samgr", "render_service"):
        if req not in core:
            errs.append(f"protected_core_daemons missing {req}")
    crit = doc.get("diagnostic_criteria", {})
    for k in ("H1_STUCK_FROZEN", "H2_THAWED_IPC_RACE", "INCONCLUSIVE"):
        if not crit.get(k):
            errs.append(f"missing diagnostic_criteria.{k}")
    return errs


class TestP2DhaAndNewHGuards(unittest.TestCase):
    def test_01_configs_hygiene_and_negative_mutations(self) -> None:
        for p in (DHA_CFG, FRZ_CFG, PROBE_SH):
            raw = p.read_text(encoding="utf-8")
            self.assertNotIn("\u00b7", raw, f"interpunct in {p}")
            self.assertNotIn("\u30fb", raw, f"interpunct in {p}")
            self.assertNotIn("/" + "home/", raw, f"host path leak in {p}")

        dha = json.loads(DHA_CFG.read_text(encoding="utf-8"))
        frz = json.loads(FRZ_CFG.read_text(encoding="utf-8"))
        self.assertEqual(validate_dha_config(dha), [])
        self.assertEqual(validate_freezer_whitelist(frz), [])

        # Negative mutations
        m_dha = copy.deepcopy(dha)
        m_dha["dha_service_policy"]["protected_resource_quota_kb"] = 9450
        self.assertTrue(validate_dha_config(m_dha))
        m_frz = copy.deepcopy(frz)
        m_frz["protected_extension_services_b000026_16"].remove("com.huawei.hmos.hiviewcare")
        self.assertTrue(validate_freezer_whitelist(m_frz))

    def test_02_probe_posix_toybox_lint(self) -> None:
        subprocess.run(["sh", "-n", str(PROBE_SH)], check=True)
        for idx, line in enumerate(PROBE_SH.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            self.assertIsNone(
                re.search(r"\blocal\b|\[\[|\bawk\b|\bsed\b|\bperl\b|\\\||10#", line),
                f"Forbidden bashism/non-toybox token at {PROBE_SH.name}:{idx}: {line}",
            )

    def test_03_probe_h1_v2_stuck_frozen(self) -> None:
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="p2_newh_h1v2_", dir=str(tmp_base)) as td:
            r = Path(td)
            (r / "proc/4321").mkdir(parents=True)
            (r / "proc/4321/comm").write_text("hiviewcare\n", encoding="utf-8")
            (r / "proc/4321/cmdline").write_bytes(b"com.huawei.hmos.hiviewcare\x00")
            (r / "proc/4321/cgroup").write_text("0::/apps/hiviewcare\n", encoding="utf-8")
            (r / "proc/4321/wchan").write_text("__refrigerator\n", encoding="utf-8")
            (r / "sys/fs/cgroup/unified/apps/hiviewcare").mkdir(parents=True)
            (r / "sys/fs/cgroup/unified/apps/hiviewcare/cgroup.freeze").write_text("1\n", encoding="utf-8")
            (r / "sys/fs/cgroup/unified/apps/hiviewcare/cgroup.events").write_text("populated 1\nfrozen 1\n", encoding="utf-8")
            hilog = r / "hilog.txt"
            hilog.write_text(
                "SUSPEND_MSG LifecycleDetectTimeoutProc status:8-8 try to freeze pid=4321\n",
                encoding="utf-8",
            )
            out = subprocess.check_output(
                ["sh", str(PROBE_SH), "--sysroot", str(r), "--hilog-file", str(hilog), "--whitelist", str(FRZ_CFG)],
                text=True,
            )
            self.assertIn("NEW_H_VERDICT=H1_STUCK_FROZEN", out)
            self.assertIn("whitelisted=1", out)
            self.assertIn("whitelisted_frozen=1", out)

    def test_04_probe_h1_v1_dev_frz_frozen(self) -> None:
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="p2_newh_h1v1_", dir=str(tmp_base)) as td:
            r = Path(td)
            (r / "proc/5555").mkdir(parents=True)
            (r / "proc/5555/comm").write_text("clock\n", encoding="utf-8")
            (r / "proc/5555/cmdline").write_bytes(b"com.huawei.hmos.clock\x00")
            (r / "proc/5555/cgroup").write_text("3:freezer:/Frozen\n", encoding="utf-8")
            (r / "dev/frz/Frozen").mkdir(parents=True)
            (r / "dev/frz/Frozen/freezer.state").write_text("FROZEN\n", encoding="utf-8")
            (r / "dev/frz/Frozen/cgroup.procs").write_text("5555\n", encoding="utf-8")
            out = subprocess.check_output(
                ["sh", str(PROBE_SH), "--sysroot", str(r), "--whitelist", str(FRZ_CFG)],
                text=True,
            )
            self.assertIn("NEW_H_VERDICT=H1_STUCK_FROZEN", out)
            self.assertIn("v1_state=FROZEN", out)
            self.assertIn("whitelisted=1", out)

    def test_05_probe_h2_thawed_ipc_race_ignores_unrelated_frozen(self) -> None:
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="p2_newh_h2_", dir=str(tmp_base)) as td:
            r = Path(td)
            # Target timeout PID 6666 is THAWED
            (r / "proc/6666").mkdir(parents=True)
            (r / "proc/6666/comm").write_text("applock\n", encoding="utf-8")
            (r / "proc/6666/cmdline").write_bytes(b"com.huawei.hmos.applock\x00")
            (r / "proc/6666/cgroup").write_text("3:cpu,freezer:/Thawed\n0::/apps/applock\n", encoding="utf-8")
            (r / "dev/frz/Thawed").mkdir(parents=True)
            (r / "dev/frz/Thawed/freezer.state").write_text("THAWED\n", encoding="utf-8")
            (r / "dev/frz/Thawed/cgroup.procs").write_text("6666\n", encoding="utf-8")
            (r / "sys/fs/cgroup/unified/apps/applock").mkdir(parents=True)
            (r / "sys/fs/cgroup/unified/apps/applock/cgroup.freeze").write_text("0\n", encoding="utf-8")
            (r / "sys/fs/cgroup/unified/apps/applock/cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="utf-8")
            # Unrelated background app PID 9999 IS frozen in /dev/frz/Frozen (MUST NOT cause H1 false positive!)
            (r / "proc/9999").mkdir(parents=True)
            (r / "proc/9999/comm").write_text("bg_unrelated\n", encoding="utf-8")
            (r / "proc/9999/cgroup").write_text("3:cpu,freezer:/Frozen\n", encoding="utf-8")
            (r / "dev/frz/Frozen").mkdir(parents=True)
            (r / "dev/frz/Frozen/freezer.state").write_text("FROZEN\n", encoding="utf-8")
            (r / "dev/frz/Frozen/cgroup.procs").write_text("9999\n", encoding="utf-8")
            hilog = r / "hilog.txt"
            hilog.write_text(
                "AppMS LifecycleDetectTimeoutProc pid:6666 TerminateApplication timeout\n",
                encoding="utf-8",
            )
            out = subprocess.check_output(
                ["sh", str(PROBE_SH), "--sysroot", str(r), "--hilog-file", str(hilog), "--whitelist", str(FRZ_CFG)],
                text=True,
            )
            self.assertIn("NEW_H_VERDICT=H2_THAWED_IPC_RACE", out)
            self.assertIn("state=THAWED", out)
            self.assertIn("unrelated_v1_frozen=1", out)
            self.assertNotIn("pid=9999", out)

    def test_05b_probe_comma_multictrl_and_mixed_pid_delimiters(self) -> None:
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="p2_newh_mc_", dir=str(tmp_base)) as td:
            r = Path(td)
            # PID 7001 via pid: (comma-joined cpu,freezer,memory controller in FROZEN group)
            (r / "proc/7001").mkdir(parents=True)
            (r / "proc/7001/comm").write_text("clock\n", encoding="utf-8")
            (r / "proc/7001/cmdline").write_bytes(b"com.huawei.hmos.clock\x00")
            (r / "proc/7001/cgroup").write_text("4:cpu,freezer,memory:/Frozen\n", encoding="utf-8")
            # PID 7002 via pid= on SAME hilog line (thawed)
            (r / "proc/7002").mkdir(parents=True)
            (r / "proc/7002/comm").write_text("mms\n", encoding="utf-8")
            (r / "proc/7002/cmdline").write_bytes(b"com.huawei.hmos.mms\x00")
            (r / "proc/7002/cgroup").write_text("4:cpu,freezer,memory:/Thawed\n", encoding="utf-8")
            (r / "dev/frz/Frozen").mkdir(parents=True)
            (r / "dev/frz/Frozen/freezer.state").write_text("FROZEN\n", encoding="utf-8")
            (r / "dev/frz/Thawed").mkdir(parents=True)
            (r / "dev/frz/Thawed/freezer.state").write_text("THAWED\n", encoding="utf-8")
            hilog = r / "hilog.txt"
            hilog.write_text(
                "SUSPEND_MSG LifecycleDetectTimeoutProc pid:7001,peer pid=7002 try to freeze\n",
                encoding="utf-8",
            )
            out = subprocess.check_output(
                ["sh", str(PROBE_SH), "--sysroot", str(r), "--hilog-file", str(hilog), "--whitelist", str(FRZ_CFG)],
                text=True,
            )
            self.assertIn("NEW_H_VERDICT=H1_STUCK_FROZEN", out)
            self.assertIn("pid=7001", out)
            self.assertIn("pid=7002", out)
            self.assertIn("checked=2 frozen=1 thawed=1", out)

    def test_06_probe_inconclusive_fail_closed(self) -> None:
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="p2_newh_inc_", dir=str(tmp_base)) as td:
            out = subprocess.check_output(["sh", str(PROBE_SH), "--sysroot", td], text=True)
            self.assertIn("NEW_H_VERDICT=INCONCLUSIVE", out)

    def test_07_build_00c_stages_soh_dha_and_freezer_assets(self) -> None:
        spec = importlib.util.spec_from_file_location("b00c_p2", str(BUILD_00C))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertTrue(hasattr(mod, "stage_p2_soh_and_standby_overlay"))
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="p2_ovl_stage_", dir=str(tmp_base)) as td:
            info = mod.stage_p2_soh_and_standby_overlay(td, str(BSP_ROOT))
            self.assertEqual(info["soh_sections"], 14)
            self.assertTrue((Path(td) / "vendor_b/etc/battery/soh_shared_preferences.json.default").is_file())
            self.assertTrue((Path(td) / "vendor_b/etc/param/dijun_batterycare_cust.para").is_file())
            self.assertTrue((Path(td) / "vendor_b/bin/dijun_repair_soh_prefs.sh").is_file())
            probe_staged = Path(td) / "vendor_b/bin/probe_new_h_cgroup_freeze.sh"
            self.assertTrue(probe_staged.is_file())
            self.assertEqual(probe_staged.stat().st_mode & 0o777, 0o755)
            self.assertTrue((Path(td) / "vendor_b/etc/dijun/dha_critical_protect.json").is_file())
            self.assertTrue((Path(td) / "vendor_b/etc/dijun/freezer_whitelist.json").is_file())


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestP2DhaAndNewHGuards)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    if not res.wasSuccessful():
        raise SystemExit(1)
    print(f"TEST_P2_DHA_AND_NEW_H_GUARDS=PASS tests={res.testsRun}")
