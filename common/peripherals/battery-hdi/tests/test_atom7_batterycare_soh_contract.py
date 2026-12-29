#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline contract & negative-mutation tests for Atom-7 P1-2 batterycare_service SOH fix.

Validates:
  1. soh_shared_preferences.json.default: valid JSON, all 14 BCS sections empty {}, zero fake data.
  2. dijun_batterycare_cust.para: factual CN keys, explicit /vendor/etc/param/ target,
     zero forbidden keys (const.runmode, const.cust.vendor, vendor.hw_mc.bms.hw_power_ctrl),
     and ZERO donor filename collision (batterycare_service.para must NOT exist).
  3. ZERO chipset_init cfg (init.dijun.batterycare_soh.cfg must NOT exist).
  4. init.O1_asic.cfg (u:r:init:s0) byte-identical to build_00c_configs_and_overlay.py,
     seeds persistent el1 + log_soh via explicit 'syncexec /system/bin/toybox cp -n' BEFORE
     bind-mounting onto /log/soh, zero 0777/0666, zero bare copy overwrite, zero restorecon
     after bind mount on /log/soh/shared_preferences.json.
  5. soh_deploy_contract.json matches all paths, modes, owners, labels, and disassembly offsets.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[4]
BATT_CFG_DIR = BSP_ROOT / "bsp/peripherals/battery-hdi/configs"
SEED_JSON = BATT_CFG_DIR / "soh_shared_preferences.json.default"
CUST_PARA = BATT_CFG_DIR / "dijun_batterycare_cust.para"
FORBIDDEN_DONOR_PARA = BATT_CFG_DIR / "batterycare_service.para"
FORBIDDEN_CHIPSET_INIT = BATT_CFG_DIR / "init.dijun.batterycare_soh.cfg"
CONTRACT_JSON = BATT_CFG_DIR / "soh_deploy_contract.json"
O1_CFG = BSP_ROOT / "bsp/perf-standby/configs/00c/init.O1_asic.cfg"
GEN_PY = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"

REQUIRED_SECTIONS = (
    "ASW", "AswReminder", "CFSD", "Custpk", "DataCache", "ISCD", "IcmPolicy",
    "NightChargeAi", "SOH", "TurboCharge", "arbitrator", "persist.sys.offcharge",
    "reporthub", "system",
)
FORBIDDEN_PARA_KEYS = {
    "const.runmode",
    "const.cust.vendor",
    "vendor.hw_mc.bms.hw_power_ctrl",
}


def _check_text_hygiene(raw: str, label: str) -> list[str]:
    errs: list[str] = []
    if "\u00b7" in raw or "\u30fb" in raw:
        errs.append(f"forbidden interpunct in {label}")
    if "/" + "home/" in raw or "/" + "Users/" in raw:
        errs.append(f"host path leak in {label}")
    return errs


def validate_seed_json(raw: str) -> list[str]:
    errs = _check_text_hygiene(raw, "soh_shared_preferences.json.default")
    if len(raw.encode("utf-8")) >= 4096:
        errs.append("seed JSON exceeds 4096 bytes")
    try:
        def _no_dup(pairs: list[tuple[str, object]]) -> dict:
            out: dict = {}
            for k, v in pairs:
                if k in out:
                    raise ValueError(f"duplicate key {k!r}")
                out[k] = v
            return out
        doc = json.loads(raw, object_pairs_hook=_no_dup)
    except Exception as exc:
        return errs + [f"invalid JSON: {exc}"]
    if not isinstance(doc, dict):
        return errs + ["root must be JSON object"]
    for sec in REQUIRED_SECTIONS:
        if sec not in doc:
            errs.append(f"missing section {sec!r}")
        elif doc[sec] != {}:
            errs.append(f"section {sec!r} must be empty dict {{}} (zero fake data)")
    extra = set(doc.keys()) - set(REQUIRED_SECTIONS)
    if extra:
        errs.append(f"unexpected extra sections: {sorted(extra)}")
    return errs


def validate_cust_para(raw: str, filename: str) -> list[str]:
    errs = _check_text_hygiene(raw, filename)
    if filename == "batterycare_service.para":
        errs.append("donor collision: must not be named batterycare_service.para")
    if "/vendor/etc/param/dijun_batterycare_cust.para" not in raw:
        errs.append("missing explicit /vendor/etc/param/dijun_batterycare_cust.para deployment note")
    kv: dict[str, str] = {}
    for ln in raw.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if "=" not in s:
            errs.append(f"malformed line: {s!r}")
            continue
        k, v = s.split("=", 1)
        k, v = k.strip(), v.strip()
        if k in kv:
            errs.append(f"duplicate key {k!r}")
        kv[k] = v
    if kv.get("const.cust.region") != "CN":
        errs.append(f"expected const.cust.region=CN, got {kv.get('const.cust.region')!r}")
    if kv.get("const.cust.country") != "CN":
        errs.append(f"expected const.cust.country=CN, got {kv.get('const.cust.country')!r}")
    bad = set(kv.keys()) & FORBIDDEN_PARA_KEYS
    if bad:
        errs.append(f"forbidden param keys present: {sorted(bad)}")
    return errs


def validate_o1_asic_soh_block(doc: dict) -> list[str]:
    errs: list[str] = []
    if "import" in doc:
        errs.append("init.O1_asic.cfg must not contain import key")
    pfd = next((j.get("cmds", []) for j in doc.get("jobs", []) if j.get("name") == "post-fs-data"), [])
    if not pfd:
        return ["missing post-fs-data job in init.O1_asic.cfg"]

    for cmd in pfd:
        if any(bad in cmd for bad in ("0777", "0666", "chmod 777", "chmod 666")) and ("soh" in cmd or "batterycare" in cmd):
            errs.append(f"forbidden world-writable mode: {cmd}")
        if cmd.startswith("copy ") and "soh_shared_preferences" in cmd:
            errs.append(f"overwrite copy forbidden for SOH state: {cmd}")
        if "cp " in cmd and "soh_shared_preferences" in cmd and "/system/bin/toybox cp -n" not in cmd:
            errs.append(f"must use explicit '/system/bin/toybox cp -n': {cmd}")
        if cmd.startswith("mount ") and "bind" in cmd.split():
            errs.append(f"OHOS init built-in DoMount lacks MS_BIND (returns ENODEV): {cmd}")
        if "mount " in cmd and "/log/soh" in cmd and not cmd.startswith("syncexec /system/bin/toybox mount -o bind "):
            errs.append(f"must use explicit 'syncexec /system/bin/toybox mount -o bind': {cmd}")

    req_seq = [
        "mkdir /data/service/el1/public/batterycare_service 0770 batterycare_service batterycare_service",
        "restorecon /data/service/el1/public/batterycare_service",
        "mkdir /data/service/el1/public/batterycare_service/log_soh 0770 system system",
        "restorecon /data/service/el1/public/batterycare_service/log_soh",
        "syncexec /system/bin/toybox cp -n /vendor/etc/battery/soh_shared_preferences.json.default /data/service/el1/public/batterycare_service/shared_preferences.json",
        "chown batterycare_service system /data/service/el1/public/batterycare_service/shared_preferences.json",
        "chmod 0660 /data/service/el1/public/batterycare_service/shared_preferences.json",
        "restorecon /data/service/el1/public/batterycare_service/shared_preferences.json",
        "syncexec /system/bin/toybox cp -n /vendor/etc/battery/soh_shared_preferences.json.default /data/service/el1/public/batterycare_service/log_soh/shared_preferences.json",
        "chown system system /data/service/el1/public/batterycare_service/log_soh/shared_preferences.json",
        "chmod 0660 /data/service/el1/public/batterycare_service/log_soh/shared_preferences.json",
        "restorecon /data/service/el1/public/batterycare_service/log_soh/shared_preferences.json",
        "mkdir /log/soh 0770 system system",
        "chown system system /log/soh",
        "chmod 0770 /log/soh",
        "restorecon /log/soh",
        "syncexec /system/bin/toybox mount -o bind /data/service/el1/public/batterycare_service/log_soh /log/soh",
    ]
    indices: list[int] = []
    for req in req_seq:
        if req not in pfd:
            errs.append(f"post-fs-data missing {req!r}")
        else:
            indices.append(pfd.index(req))
    if len(indices) == len(req_seq) and indices != sorted(indices):
        errs.append("post-fs-data SOH seed/mount ordering violated (seed+restorecon must precede bind mount)")
    if "restorecon /log/soh/shared_preferences.json" in pfd:
        errs.append("must not run restorecon on /log/soh/shared_preferences.json after bind mount (label mismatch)")
    return errs


def render_o1_from_gen() -> bytes:
    code = (
        "import importlib.util, json, sys; sys.dont_write_bytecode = True; "
        f"spec = importlib.util.spec_from_file_location('b00c', {str(GEN_PY)!r}); "
        "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); "
        "sys.stdout.write(json.dumps(mod.build_init_configs()['init.O1_asic.cfg'], indent=4, ensure_ascii=False) + '\\n')"
    )
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "LANG": "C", "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, "-B", "-c", code], env=env, capture_output=True, check=True).stdout


class TestAtom7BatterycareSohContract(unittest.TestCase):
    def test_01_live_contract_and_anti_collision(self) -> None:
        self.assertFalse(FORBIDDEN_DONOR_PARA.exists(), "batterycare_service.para must not exist")
        self.assertFalse(FORBIDDEN_CHIPSET_INIT.exists(), "chipset_init cfg must not exist")
        self.assertEqual(validate_seed_json(SEED_JSON.read_text(encoding="utf-8")), [])
        self.assertEqual(validate_cust_para(CUST_PARA.read_text(encoding="utf-8"), CUST_PARA.name), [])
        o1_raw = O1_CFG.read_text(encoding="utf-8")
        self.assertEqual(_check_text_hygiene(o1_raw, O1_CFG.name), [])
        self.assertEqual(validate_o1_asic_soh_block(json.loads(o1_raw)), [])
        # Byte-exact parity with build_00c_configs_and_overlay.py.
        self.assertEqual(O1_CFG.read_bytes(), render_o1_from_gen())
        # Verify deployment contract JSON.
        c_raw = CONTRACT_JSON.read_text(encoding="utf-8")
        self.assertEqual(_check_text_hygiene(c_raw, CONTRACT_JSON.name), [])
        contract = json.loads(c_raw)
        self.assertEqual(contract["owner_domain"], "u:r:init:s0")
        self.assertEqual(contract["param_file"]["device_path"], "/vendor/etc/param/dijun_batterycare_cust.para")
        self.assertEqual(contract["param_file"]["donor_conflict_avoided"], "/system/etc/param/batterycare_service.para")
        self.assertTrue(contract["param_file"]["gate_8_7_baseline_sync_required"])
        self.assertEqual(len(contract["runtime_targets"]), 2)
        self.assertEqual(
            contract["runtime_targets"][1]["mount_cmd"],
            "syncexec /system/bin/toybox mount -o bind /data/service/el1/public/batterycare_service/log_soh /log/soh",
        )
        self.assertIn("dijun_init.c", contract["stage1_timing_evidence"]["stage1_source"])
        self.assertIn("execute_no_trans ALLOW", contract["selinux_libsepol_evidence"]["init_toybox_transition"])
        cust_ev = contract["donor_cust_hw_cn_evidence"]
        self.assertFalse(cust_ev["upper_cust_hw_CN_exists"])
        self.assertTrue(cust_ev["lower_cust_hw_cn_exists"])
        self.assertEqual(cust_ev["batterycare_configs_in_cust"], 0)
        self.assertIn("0x710c4", contract["donor_evidence"]["SharedStorageWrapper_GetPath"])
        self.assertIn("0x6fdf4", contract["donor_evidence"]["Context_SaveFile"])

    def test_02_idempotent_cp_n_simulation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="a7_soh_") as td:
            root = Path(td)
            dst_el1 = root / "el1/shared_preferences.json"
            dst_log = root / "el1/log_soh/shared_preferences.json"
            dst_el1.parent.mkdir(parents=True)
            dst_log.parent.mkdir(parents=True)
            for dst in (dst_el1, dst_log):
                subprocess.run(["cp", "-n", str(SEED_JSON), str(dst)], check=True)
                self.assertEqual(dst.read_bytes(), SEED_JSON.read_bytes())
                # Simulate real runtime SOH state persisted across reboot.
                user_state = '{"SOH":{"cycle_count":"42"}}\n'
                dst.write_text(user_state, encoding="utf-8")
                subprocess.run(["cp", "-n", str(SEED_JSON), str(dst)], check=True)
                self.assertEqual(dst.read_text(encoding="utf-8"), user_state)

    def test_03_negative_mutations_all_caught(self) -> None:
        # 1. Non-empty fake data in seed JSON.
        fake_doc = json.loads(SEED_JSON.read_text(encoding="utf-8"))
        fake_doc["SOH"] = {"ui_soh": "100"}
        self.assertTrue(validate_seed_json(json.dumps(fake_doc)))
        # 2. Donor filename collision.
        self.assertTrue(validate_cust_para(CUST_PARA.read_text(encoding="utf-8"), "batterycare_service.para"))
        # 3. Forbidden const.runmode=normal.
        self.assertTrue(validate_cust_para(CUST_PARA.read_text(encoding="utf-8") + "\nconst.runmode=normal\n", CUST_PARA.name))
        # 4. Bare copy overwrite.
        o1_doc = json.loads(O1_CFG.read_text(encoding="utf-8"))
        m1 = copy.deepcopy(o1_doc)
        next(j for j in m1["jobs"] if j["name"] == "post-fs-data")["cmds"].append(
            "copy /vendor/etc/battery/soh_shared_preferences.json.default /data/service/el1/public/batterycare_service/shared_preferences.json"
        )
        self.assertTrue(validate_o1_asic_soh_block(m1))
        # 5. World-writable 0777.
        m2 = copy.deepcopy(o1_doc)
        next(j for j in m2["jobs"] if j["name"] == "post-fs-data")["cmds"].append("chmod 0777 /log/soh")
        self.assertTrue(validate_o1_asic_soh_block(m2))
        # 6. Missing bind mount (volatile /log data loss!).
        m3 = copy.deepcopy(o1_doc)
        pfd3 = next(j for j in m3["jobs"] if j["name"] == "post-fs-data")["cmds"]
        pfd3.remove("syncexec /system/bin/toybox mount -o bind /data/service/el1/public/batterycare_service/log_soh /log/soh")
        self.assertTrue(validate_o1_asic_soh_block(m3))
        # 6b. Built-in OHOS DoMount 'mount none ... bind' MUST be rejected (ENODEV!).
        m3b = copy.deepcopy(o1_doc)
        pfd3b = next(j for j in m3b["jobs"] if j["name"] == "post-fs-data")["cmds"]
        for i, c in enumerate(pfd3b):
            if "toybox mount -o bind" in c:
                pfd3b[i] = "mount none /data/service/el1/public/batterycare_service/log_soh /log/soh bind"
                break
        errs3b = validate_o1_asic_soh_block(m3b)
        self.assertTrue(any("ENODEV" in e for e in errs3b), f"failed to reject built-in mount ... bind: {errs3b}")
        # 6c. Non-toybox mount -o bind MUST be rejected.
        m3c = copy.deepcopy(o1_doc)
        pfd3c = next(j for j in m3c["jobs"] if j["name"] == "post-fs-data")["cmds"]
        for i, c in enumerate(pfd3c):
            if "toybox mount -o bind" in c:
                pfd3c[i] = "syncexec /system/bin/mount -o bind /data/service/el1/public/batterycare_service/log_soh /log/soh"
                break
        self.assertTrue(validate_o1_asic_soh_block(m3c))
        # 7. restorecon after bind mount on /log/soh/shared_preferences.json.
        m4 = copy.deepcopy(o1_doc)
        next(j for j in m4["jobs"] if j["name"] == "post-fs-data")["cmds"].append(
            "restorecon /log/soh/shared_preferences.json"
        )
        self.assertTrue(validate_o1_asic_soh_block(m4))
        # 8. Missing explicit toybox cp -n.
        m5 = copy.deepcopy(o1_doc)
        pfd5 = next(j for j in m5["jobs"] if j["name"] == "post-fs-data")["cmds"]
        for i, c in enumerate(pfd5):
            if "toybox cp -n" in c:
                pfd5[i] = c.replace("/system/bin/toybox cp -n", "/system/bin/cp -n")
                break
        self.assertTrue(validate_o1_asic_soh_block(m5))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestAtom7BatterycareSohContract)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    if not res.wasSuccessful():
        raise SystemExit(1)
    print(f"TEST_ATOM7_BATTERYCARE_SOH_CONTRACT=PASS tests={res.testsRun}")
