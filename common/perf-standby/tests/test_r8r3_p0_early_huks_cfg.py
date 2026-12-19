#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""Host regression tests for R8-r3/R8-r4 early huks_service start (patches 0007 + 0010):
early huks_service start after dijun_data_seed=5 without chipset_init-failing
restorecon on /data/service/el1/public/huks_service{,/maindata,/bakdata}
(already labeled by system_b PID 1 in post-fs-data).

100% pure offline, zero writes to the repository or external directories.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
CFG_PATH = BSP_ROOT / "bsp/perf-standby/configs/00c/init.dijun.sidecar.cfg"
GEN_PATH = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"

SEED5_JOB = "param:startup.service.ctl.dijun_data_seed=5"
SEED5_COND = "startup.service.ctl.dijun_data_seed=5"
FORBIDDEN_HUKS_RESTORECON_PATHS = (
    "/data/service/el1/public/huks_service",
    "/data/service/el1/public/huks_service/maindata",
    "/data/service/el1/public/huks_service/bakdata",
)
EXPECTED_HUKS_TAIL = [
    "start dijun_sidecar_wait",
    "start huks_service",
]
FORBIDDEN_META = ("&&", "||", ";", ">", "<", "$(", "`", "*", "|")
MAX_CMD_CONTENT_LEN = 256


def parse_json_strict(raw_text: str) -> dict:
    if "\u00b7" in raw_text or "\u30fb" in raw_text:
        raise ValueError("forbidden interpunct character found")

    def _no_dup(pairs: list[tuple[str, object]]) -> dict:
        out: dict = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    data = json.loads(raw_text, object_pairs_hook=_no_dup)
    if not isinstance(data, dict):
        raise ValueError("top-level JSON must be an object")
    return data


def validate_early_huks_contract(doc: dict) -> None:
    jobs = doc.get("jobs")
    if not isinstance(jobs, list):
        raise ValueError("jobs must be a list")

    seed5_jobs = [j for j in jobs if isinstance(j, dict) and j.get("name") == SEED5_JOB]
    if len(seed5_jobs) != 1:
        raise ValueError(f"expected exactly 1 {SEED5_JOB} job, got {len(seed5_jobs)}")
    job = seed5_jobs[0]
    if job.get("condition") != SEED5_COND:
        raise ValueError(f"unexpected condition: {job.get('condition')!r}")

    cmds = job.get("cmds")
    if not isinstance(cmds, list) or not all(isinstance(c, str) for c in cmds):
        raise ValueError("seed5 cmds must be a list of strings")

    if "setparam vendor.dijun.kmod.ready 1" not in cmds:
        raise ValueError("missing vendor.dijun.kmod.ready=1 in seed5")
    if "start dijun_sidecar_wait" not in cmds:
        raise ValueError("missing start dijun_sidecar_wait in seed5")
    if "start dijun_sidecar_init" in cmds:
        raise ValueError("duplicate start dijun_sidecar_init in seed5")

    if cmds[-len(EXPECTED_HUKS_TAIL) :] != EXPECTED_HUKS_TAIL:
        raise ValueError(
            f"seed5 tail must equal {EXPECTED_HUKS_TAIL!r}, got {cmds[-len(EXPECTED_HUKS_TAIL):]!r}"
        )

    if cmds.count("start huks_service") != 1:
        raise ValueError("duplicate start huks_service in seed5")

    # Every restorecon across the entire cfg must be single-path, non-recursive, clean,
    # and must never target /data/service/el1/public/huks_service* (chipset_init err 13).
    for j in jobs:
        jcmds = j.get("cmds", [])
        jname = j.get("name", "")
        for c in jcmds:
            for meta in FORBIDDEN_META:
                if meta in c:
                    raise ValueError(f"forbidden shell metachar {meta!r} in {jname}: {c!r}")
            toks = c.strip().split()
            if not toks:
                continue
            if toks[0] == "restorecon":
                if jname == SEED5_JOB:
                    raise ValueError(f"forbidden restorecon in seed5: {c!r}")
                arg_str = c.strip()[len("restorecon") :].lstrip(" ")
                if len(arg_str) >= MAX_CMD_CONTENT_LEN:
                    raise ValueError(f"restorecon arg too long in {jname}: {c!r}")
                if len(toks) != 2:
                    raise ValueError(
                        f"restorecon must be single-path without flags (init DoRestorecon ignores -R): {c!r}"
                    )
                target = toks[1]
                if not target.startswith("/") or target.startswith("-") or "/.." in target or target.endswith("/.."):
                    raise ValueError(f"invalid restorecon target: {target!r}")
                if target in FORBIDDEN_HUKS_RESTORECON_PATHS or target.startswith("/data/service/el1/public/huks_service/"):
                    raise ValueError(f"forbidden chipset_init huks_service restorecon target in {jname}: {target!r}")

    # Whole-file huks_service isolation checks
    all_cmds = [c for j in jobs for c in j.get("cmds", []) if isinstance(c, str)]
    if sum(1 for c in all_cmds if c.strip() == "start huks_service") != 1:
        raise ValueError("expected exactly 1 'start huks_service' across init.dijun.sidecar.cfg")
    if any(c.strip() in ("stop huks_service", "reset huks_service") for c in all_cmds):
        raise ValueError("huks_service must never be stopped or reset in init.dijun.sidecar.cfg")

    fs_jobs = [j for j in jobs if j.get("name") == "fs"]
    if len(fs_jobs) != 1:
        raise ValueError("expected exactly 1 fs job")
    for c in fs_jobs[0].get("cmds", []):
        if "huks_service" in c:
            raise ValueError(f"forbidden huks_service reference in fs stage: {c!r}")

    svcs = doc.get("services", [])
    if any(isinstance(s, dict) and s.get("name") == "huks_service" for s in svcs):
        raise ValueError("huks_service definition must stay in system_b huks_service.cfg")


def render_sidecar_cfg_from_generator(tz: str, hash_seed: str) -> bytes:
    code = (
        "import importlib.util, json, sys; "
        "sys.dont_write_bytecode = True; "
        f"spec = importlib.util.spec_from_file_location('b00c', {str(GEN_PATH)!r}); "
        "mod = importlib.util.module_from_spec(spec); "
        "spec.loader.exec_module(mod); "
        "cfgs = mod.build_init_configs(); "
        "sys.stdout.write(json.dumps(cfgs['init.dijun.sidecar.cfg'], indent=4, ensure_ascii=False) + '\\n')"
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
    res = subprocess.run(
        [sys.executable, "-B", "-c", code],
        env=env,
        capture_output=True,
        check=True,
    )
    return res.stdout


class TestR8R3EarlyHuksCfg(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw_bytes = CFG_PATH.read_bytes()
        cls.raw_text = cls.raw_bytes.decode("utf-8")
        cls.doc = parse_json_strict(cls.raw_text)

    def test_01_live_cfg_json_and_hygiene(self) -> None:
        self.assertTrue(self.raw_text.endswith("\n"), "trailing newline required")
        self.assertNotIn("\r\n", self.raw_text, "LF line endings required")
        self.assertNotIn("\u00b7", self.raw_text)
        self.assertNotIn("\u30fb", self.raw_text)
        validate_early_huks_contract(self.doc)

    def test_02_generator_byte_exact_and_r1_eq_r2(self) -> None:
        r1_utc = render_sidecar_cfg_from_generator("UTC", "1")
        r2_sh = render_sidecar_cfg_from_generator("Asia/Shanghai", "42")
        h_repo = hashlib.sha256(self.raw_bytes).hexdigest()
        h_r1 = hashlib.sha256(r1_utc).hexdigest()
        h_r2 = hashlib.sha256(r2_sh).hexdigest()
        self.assertEqual(h_r1, h_r2, f"R1!=R2 across TZ/hashseed: {h_r1} vs {h_r2}")
        self.assertEqual(
            self.raw_bytes,
            r1_utc,
            f"00c cfg drifted from generator: repo={h_repo} gen={h_r1}",
        )

    def test_03_preserves_r8r2_fs_barriers_and_sidecar_ready(self) -> None:
        jobs = {j["name"]: j["cmds"] for j in self.doc["jobs"]}
        fs_cmds = jobs["fs"]
        self.assertGreaterEqual(fs_cmds.count("wait /dev/.dijun_kmod.ready 5"), 2)
        self.assertGreaterEqual(fs_cmds.count("wait /dev/.dijun_tee.ready 5"), 7)
        self.assertIn("restorecon /data/vendor/dijun", fs_cmds)
        self.assertIn("restorecon /data/local/tmp", fs_cmds)
        self.assertEqual(
            jobs["param:startup.service.ctl.dijun_sidecar_wait=5"],
            ["setparam bootevent.dijun.sidecar.ready true"],
        )

    def test_04_rejects_readded_huks_restorecon(self) -> None:
        for p in FORBIDDEN_HUKS_RESTORECON_PATHS:
            bad = copy.deepcopy(self.doc)
            j = next(x for x in bad["jobs"] if x["name"] == SEED5_JOB)
            j["cmds"].insert(2, f"restorecon {p}")
            with self.assertRaises(ValueError):
                validate_early_huks_contract(bad)

            bad_pfd = copy.deepcopy(self.doc)
            j2 = next(x for x in bad_pfd["jobs"] if x["name"] == "post-fs-data")
            j2["cmds"].append(f"restorecon {p}")
            with self.assertRaises(ValueError):
                validate_early_huks_contract(bad_pfd)

    def test_05_rejects_missing_or_reordered_start_huks(self) -> None:
        bad_miss = copy.deepcopy(self.doc)
        j = next(x for x in bad_miss["jobs"] if x["name"] == SEED5_JOB)
        j["cmds"].remove("start huks_service")
        with self.assertRaises(ValueError):
            validate_early_huks_contract(bad_miss)

        bad_ord = copy.deepcopy(self.doc)
        j2 = next(x for x in bad_ord["jobs"] if x["name"] == SEED5_JOB)
        j2["cmds"].remove("start huks_service")
        j2["cmds"].insert(1, "start huks_service")
        with self.assertRaises(ValueError):
            validate_early_huks_contract(bad_ord)

    def test_06_rejects_unexpected_restorecon_in_seed5(self) -> None:
        bad = copy.deepcopy(self.doc)
        j = next(x for x in bad["jobs"] if x["name"] == SEED5_JOB)
        j["cmds"].insert(2, "restorecon /data/vendor/dijun")
        with self.assertRaises(ValueError):
            validate_early_huks_contract(bad)

    def test_07_rejects_recursive_or_flag_restorecon(self) -> None:
        for flag in ("-R", "-r", "-F"):
            bad = copy.deepcopy(self.doc)
            j = next(x for x in bad["jobs"] if x["name"] == "fs")
            i = j["cmds"].index("restorecon /data/vendor/dijun")
            j["cmds"][i] = f"restorecon {flag} /data/vendor/dijun"
            with self.assertRaises(ValueError):
                validate_early_huks_contract(bad)

    def test_08_rejects_duplicate_start_and_bounce(self) -> None:
        bad_dup = copy.deepcopy(self.doc)
        j = next(x for x in bad_dup["jobs"] if x["name"] == SEED5_JOB)
        j["cmds"].append("start huks_service")
        with self.assertRaises(ValueError):
            validate_early_huks_contract(bad_dup)

        bad_stop = copy.deepcopy(self.doc)
        j2 = next(x for x in bad_stop["jobs"] if x["name"] == "post-fs-data")
        j2["cmds"].append("stop huks_service")
        with self.assertRaises(ValueError):
            validate_early_huks_contract(bad_stop)

    def test_09_rejects_huks_in_fs_and_service_redef(self) -> None:
        bad_fs = copy.deepcopy(self.doc)
        j = next(x for x in bad_fs["jobs"] if x["name"] == "fs")
        j["cmds"].append("restorecon /data/service/el1/public/huks_service")
        with self.assertRaises(ValueError):
            validate_early_huks_contract(bad_fs)

        bad_svc = copy.deepcopy(self.doc)
        bad_svc["services"].append({"name": "huks_service", "path": ["/system/bin/sa_main"]})
        with self.assertRaises(ValueError):
            validate_early_huks_contract(bad_svc)

    def test_10_rejects_dup_json_key_and_interpunct(self) -> None:
        with self.assertRaises(ValueError):
            parse_json_strict('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            parse_json_strict('{"a": "x\u00b7y"}')

    def test_11_sidecar_init_vpu_idle_reap_env(self) -> None:
        svcs = [s for s in self.doc.get("services", []) if isinstance(s, dict) and s.get("name") == "dijun_sidecar_init"]
        self.assertEqual(len(svcs), 1, "expected exactly 1 dijun_sidecar_init service")
        env_list = svcs[0].get("env", [])
        self.assertIsInstance(env_list, list)
        names = [e.get("name") for e in env_list if isinstance(e, dict)]
        self.assertEqual(len(names), len(set(names)), f"duplicate env entries: {names}")
        matches = [e for e in env_list if isinstance(e, dict) and e.get("name") == "DIJUN_VPU_DEC_IDLE_REAP_MS"]
        self.assertEqual(matches, [{"name": "DIJUN_VPU_DEC_IDLE_REAP_MS", "value": "60000"}])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestR8R3EarlyHuksCfg)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    print(f"TEST_R8R3_P0_EARLY_HUKS_CFG=PASS tests={result.testsRun}")
