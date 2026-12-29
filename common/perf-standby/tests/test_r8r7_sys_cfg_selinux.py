#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline regression & contract tests for FIX-R8-R7-SYS-CFG-SELINUX (W8B-3A)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest
from collections import deque
from pathlib import Path

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
CFG00C_DIR = BSP_ROOT / "bsp/perf-standby/configs/00c"
BUILD_00C_PY = BSP_ROOT / "bsp/perf-standby/scripts/build_00c_configs_and_overlay.py"
DELTA_CIL = CFG00C_DIR / "selinux_delta_r8r7_sys_cfg.cil"
VQL_PY = BSP_ROOT / "bsp/hmos-init-cfg/china-quickpay-layer/tools/verify_china_quickpay_layer.py"
VQL_BASELINE = BSP_ROOT / "bsp/hmos-init-cfg/china-quickpay-layer/configs/r4p11_r5_effective_params_baseline.json"
DELIV_DIR = BSP_ROOT.parent.parent / "local-build/fix-r8-r7-sys-cfg-selinux-20261217"


def _load_json_nodup(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    assert "\u00b7" not in raw, f"Forbidden U+00B7 in {path}"
    assert "\u30fb" not in raw, f"Forbidden U+30FB in {path}"

    def _hook(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise AssertionError(f"Duplicate JSON key {k!r} in {path}")
            d[k] = v
        return d

    return json.loads(raw, object_pairs_hook=_hook)


def _import_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _eval_cond(cond: str, params: dict[str, str]) -> bool:
    for clause in cond.split("&&"):
        c = clause.strip()
        if not c or "=" not in c:
            return False
        k, v = c.split("=", 1)
        if params.get(k.strip(), "") != v.strip():
            return False
    return True


def _sim_usb_retrigger(
    usb_cfg: dict,
    initial_params: dict[str, str],
    events_after_post_fs: list[tuple[str, str]],
    reverse_job_order: bool = False,
) -> tuple[dict[str, str], list[str], int]:
    """Model OHOS init TRIGGER_PARAM async FIFO (SendTriggerEvent -> LE_StartAsyncEvent).

    Note: In OHOS init (system_b:/system/bin/init 0x944a4/0x946ac -> 0x8b948),
    setparam writes to parameter memory and posts an asynchronous trigger event
    to the main event loop. Each async callback checks all param triggers whose
    condition mentions the changed key and whose full condition currently holds.
    """
    params = dict(initial_params)
    queue: deque[str] = deque()
    actions: list[str] = []

    jobs = usb_cfg["jobs"]
    post_fs = next(j for j in jobs if j["name"] == "post-fs")
    for cmd in post_fs["cmds"]:
        parts = cmd.split()
        if parts and parts[0] == "setparam" and len(parts) == 3:
            params[parts[1]] = parts[2]
            queue.append(parts[1])

    param_jobs = [
        j for j in jobs
        if "condition" in j and j["name"].startswith("param:") and not j["condition"].startswith("boot ")
    ]
    if reverse_job_order:
        param_jobs = list(reversed(param_jobs))

    def _drain(limit: int = 64) -> int:
        steps = 0
        while queue:
            steps += 1
            if steps > limit:
                raise AssertionError(f"Trigger loop detected (> {limit} steps); actions={actions}")
            changed_key = queue.popleft()
            matched = [
                j for j in param_jobs
                if any(cl.strip().split("=", 1)[0].strip() == changed_key for cl in j["condition"].split("&&"))
                and _eval_cond(j["condition"], params)
            ]
            for j in matched:
                for cmd in j["cmds"]:
                    parts = cmd.split()
                    if parts[0] == "setparam":
                        k, v = parts[1], parts[2]
                        if params.get(k) != v:
                            params[k] = v
                            queue.append(k)
                        actions.append(cmd)
                    else:
                        actions.append(cmd)
        return steps

    total_steps = _drain()
    for k, v in events_after_post_fs:
        if params.get(k) != v:
            params[k] = v
            queue.append(k)
        total_steps += _drain()
    return params, actions, total_steps


class TestR8R7SysCfgSelinux(unittest.TestCase):
    def test_01_init_o1_asic_cfg_layout_and_restorecon_contract(self) -> None:
        doc = _load_json_nodup(CFG00C_DIR / "init.O1_asic.cfg")
        self.assertNotIn("import", doc)
        names = [j["name"] for j in doc["jobs"]]
        self.assertEqual(names, ["pre-init", "init", "fs", "post-fs", "late-fs", "post-fs-data", "param:bootevent.dijun.wifi_hdi.ready=true"])
        pfd = next(j for j in doc["jobs"] if j["name"] == "post-fs-data")["cmds"]
        self.assertIn("write /proc/data-ready 1", pfd)
        ready_idx = pfd.index("write /proc/data-ready 1")

        required_cmds = [
            "mkdir /data/vendor 0771 root root",
            "mkdir /data/vendor/gnss 0770 location_host gps",
            "chown location_host gps /data/vendor/gnss",
            "chmod 0770 /data/vendor/gnss",
            "restorecon /data/vendor/gnss",
            "mkdir /data/dijun-sidecar 0771 root root",
            "mkdir /data/dijun-sidecar/data_vendor 0775 root system",
            "mkdir /data/dijun-sidecar/data_vendor/gnss 02770 location_host gps",
            "chown location_host gps /data/dijun-sidecar/data_vendor/gnss",
            "chmod 02770 /data/dijun-sidecar/data_vendor/gnss",
            "restorecon /data/dijun-sidecar/data_vendor/gnss",
            "mkdir /data/vendor/dijun 0775 root system",
            "chown root system /data/vendor/dijun",
            "chmod 0775 /data/vendor/dijun",
            "restorecon /data/vendor/dijun",
            "mkdir /data/vendor/dijun/mifind 0700 system system",
            "chown system system /data/vendor/dijun/mifind",
            "chmod 0700 /data/vendor/dijun/mifind",
            "restorecon /data/vendor/dijun/mifind",
            "mkdir /data/vendor/face_auth 0700 face_auth_host face_auth_host",
            "chown face_auth_host face_auth_host /data/vendor/face_auth",
            "chmod 0700 /data/vendor/face_auth",
            "mkdir /data/vendor/face_auth/models 0750 face_auth_host face_auth_host",
            "chown face_auth_host face_auth_host /data/vendor/face_auth/models",
            "chmod 0750 /data/vendor/face_auth/models",
            "chown face_auth_host face_auth_host /data/vendor/face_auth/master.key",
            "chown face_auth_host face_auth_host /data/vendor/face_auth/exec_ed25519.key",
            "chown face_auth_host face_auth_host /data/vendor/face_auth/templates.enc",
            "restorecon /data/vendor/face_auth",
            "restorecon /data/vendor/face_auth/models",
            "restorecon /data/vendor/face_auth/master.key",
            "restorecon /data/vendor/face_auth/exec_ed25519.key",
            "restorecon /data/vendor/face_auth/templates.enc",
            "restorecon /dev/unix/socket/dijun_mitee_find.v1",
            "mkdir /data/vendor/display 0770 composer_host graphics",
            "chown composer_host graphics /data/vendor/display",
            "chmod 0770 /data/vendor/display",
            "restorecon /data/vendor/display",
            "syncexec /system/bin/toybox touch /data/vendor/dijun/als_cwb_roi.bin",
            "chown composer_host graphics /data/vendor/dijun/als_cwb_roi.bin",
            "chmod 0644 /data/vendor/dijun/als_cwb_roi.bin",
            "restorecon /data/vendor/dijun/als_cwb_roi.bin",
            "restorecon /data/service/el0/render_service",
            "restorecon /data/local/shader_cache",
            "restorecon /data/app/el1/public/shader_cache",
            "restorecon /data/service/el1/public/shader_cache",
            "syncexec /system/bin/toybox touch /data/vendor/dijun_torch.lock",
            "chown root camera_host /data/vendor/dijun_torch.lock",
            "chmod 0664 /data/vendor/dijun_torch.lock",
            "restorecon /data/vendor/dijun_torch.lock",
        ]
        prev = -1
        for cmd in required_cmds:
            self.assertIn(cmd, pfd, f"Missing required command: {cmd}")
            idx = pfd.index(cmd)
            self.assertLess(idx, ready_idx, f"Command must precede write /proc/data-ready 1: {cmd}")
            self.assertGreater(idx, prev, f"Command out of order: {cmd}")
            prev = idx

        # OHOS .130 restorecon is recursive by default; -r/-R silently no-op, and
        # restorecon /data/vendor would recursively sweep all of /data/vendor.
        for job in doc["jobs"]:
            for cmd in job.get("cmds", []):
                parts = cmd.split()
                if parts and parts[0] == "restorecon":
                    self.assertEqual(len(parts), 2, f"restorecon must take exactly 1 path arg: {cmd}")
                    self.assertFalse(parts[1].startswith("-"), f"Forbidden flag in restorecon: {cmd}")
                    self.assertNotEqual(parts[1], "/data/vendor", "Must not recursively sweep /data/vendor")

        # Never touch location_keys.json content or POSIX mode from init.O1_asic.cfg
        raw = (CFG00C_DIR / "init.O1_asic.cfg").read_text(encoding="utf-8")
        self.assertNotIn("location_keys", raw)

    def test_02_security_fp_and_sidecar_contracts(self) -> None:
        fp = _load_json_nodup(CFG00C_DIR / "init.dijun.security_fp.cfg")
        raw_fp = (CFG00C_DIR / "init.dijun.security_fp.cfg").read_text(encoding="utf-8")
        self.assertNotIn("user_auth_host", raw_fp)
        self.assertNotIn("restorecon", raw_fp, "Avoid chipset_init-domain restorecon in security_fp.cfg")

        trig = next(
            j for j in fp["jobs"]
            if j.get("condition") == "bootevent.dijun.sec_fp.ready=true && bootevent.huksService.ready=true"
        )
        cmds = trig["cmds"]
        self.assertIn("start face_auth_host", cmds)
        self.assertIn("start useriam", cmds)
        self.assertLess(cmds.index("start face_auth_host"), cmds.index("start useriam"))
        self.assertGreater(cmds.index("start face_auth_host"), cmds.index("start fingerprint_auth_host"))

        sc = _load_json_nodup(CFG00C_DIR / "init.dijun.sidecar.cfg")
        sc_fs = next(j for j in sc["jobs"] if j["name"] == "fs")["cmds"]
        self.assertIn("mkdir /data/dijun-sidecar/data_vendor/gnss 02770 location_host gps", sc_fs)
        self.assertIn("mkdir /data/vendor/gnss 0770 location_host gps", sc_fs)
        sc_pfd = next(j for j in sc["jobs"] if j["name"] == "post-fs-data")["cmds"]
        self.assertIn("mkdir /data/vendor/display 0770 composer_host graphics", sc_pfd)
        self.assertIn("chmod 0770 /data/vendor/display", sc_pfd)
        self.assertNotIn("restorecon /data/vendor/display", sc_pfd)

    def test_03_usb_retrigger_state_machine_6_scenarios(self) -> None:
        usb = _load_json_nodup(CFG00C_DIR / "init.O1_asic.usb.cfg")
        raw = (CFG00C_DIR / "init.O1_asic.usb.cfg").read_text(encoding="utf-8")
        for forbidden in ("hdc_keys", "auth_bypass", "auth_result:1", "auth_result:2", "persist.hdc.mode.usb disable"):
            self.assertNotIn(forbidden, raw)

        # Verify all 3 retrigger jobs exist with valid command lengths and b000044 runtime-ready trigger
        self.assertNotIn("auth_result_none", raw)
        post_fs = next(j for j in usb["jobs"] if j["name"] == "post-fs")["cmds"]
        self.assertIn("setparam sys.usb.ffs.ready 0", post_fs)
        self.assertIn("setparam sys.usb.ffs.ready.hdc 0", post_fs)
        self.assertIn("setparam dijun.hdc.retrig 0", post_fs)
        self.assertIn("setparam dijun.hdc.retrig_arm 0", post_fs)
        retrig_job = next(
            j for j in usb["jobs"]
            if "bootevent.boot.completed=true" in j.get("condition", "")
            and "sys.usb.ffs.ready.hdc=0" in j.get("condition", "")
        )
        self.assertLess(
            retrig_job["cmds"].index("setparam sys.usb.config hdc"),
            retrig_job["cmds"].index("reset hdcd"),
        )
        for j in usb["jobs"]:
            self.assertLess(len(j["name"]), 256)
            if "condition" in j:
                self.assertLess(len(j["condition"]), 256)

        for rev in (False, True):
            with self.subTest(reverse_job_order=rev):
                # 1. Already-authorized PC (auth_result_ok) + mode.usb=enable + hdcd not started (ffs.ready.hdc=0)
                #    -> boot.completed -> reset hdcd once and set sys.usb.config=hdc
                base = {"persist.hdc.mode.usb": "enable", "sys.usb.config": "none", "sys.usb.configfs": "1"}
                p, acts, _ = _sim_usb_retrigger(
                    usb, base,
                    [("persist.hdc.daemon.auth_result", "auth_result_ok"), ("bootevent.boot.completed", "true")],
                    reverse_job_order=rev,
                )
                self.assertEqual(acts.count("reset hdcd"), 1)
                self.assertEqual(p["sys.usb.config"], "hdc")
                self.assertEqual(p["dijun.hdc.retrig"], "1")

                # 2. First boot / auth_result_none + ffs.ready.hdc=0 -> reset hdcd once
                p, acts, _ = _sim_usb_retrigger(
                    usb, base,
                    [("persist.hdc.daemon.auth_result", "auth_result_none"), ("bootevent.boot.completed", "true")],
                    reverse_job_order=rev,
                )
                self.assertEqual(acts.count("reset hdcd"), 1)
                self.assertEqual(p["dijun.hdc.retrig"], "1")

                # 3. Already connected (ffs.ready.hdc=1) with auth_result:2 -> NO reset hdcd
                base_conn = {"persist.hdc.mode.usb": "enable", "sys.usb.config": "hdc", "sys.usb.configfs": "1"}
                p, acts, _ = _sim_usb_retrigger(
                    usb, base_conn,
                    [
                        ("sys.usb.ffs.ready.hdc", "1"),
                        ("persist.hdc.daemon.auth_result", "auth_result:2"),
                        ("bootevent.boot.completed", "true"),
                    ],
                    reverse_job_order=rev,
                )
                self.assertEqual(acts.count("reset hdcd"), 0)
                self.assertEqual(p["dijun.hdc.retrig"], "1")

                # 4. Already ready (ffs.ready.hdc=1) with auth_result_cancel -> NO reset hdcd
                p, acts, _ = _sim_usb_retrigger(
                    usb, base_conn,
                    [
                        ("sys.usb.ffs.ready.hdc", "1"),
                        ("persist.hdc.daemon.auth_result", "auth_result_cancel"),
                        ("bootevent.boot.completed", "true"),
                    ],
                    reverse_job_order=rev,
                )
                self.assertEqual(acts.count("reset hdcd"), 0)
                self.assertEqual(p["dijun.hdc.retrig"], "1")

                # 5. USB debugging disabled -> NO reset hdcd even if ffs.ready.hdc=0 and auth_result_ok
                base_off = {"persist.hdc.mode.usb": "disable", "sys.usb.config": "none", "sys.usb.configfs": "1"}
                p, acts, _ = _sim_usb_retrigger(
                    usb, base_off,
                    [("persist.hdc.daemon.auth_result", "auth_result_ok"), ("bootevent.boot.completed", "true")],
                    reverse_job_order=rev,
                )
                self.assertEqual(acts.count("reset hdcd"), 0)
                self.assertEqual(p["dijun.hdc.retrig"], "1")

                # 6. After reset hdcd fires, subsequent ffs.ready.hdc & auth_result flips -> STILL only 1 reset (no loop)
                p, acts, _ = _sim_usb_retrigger(
                    usb, base,
                    [
                        ("persist.hdc.daemon.auth_result", "auth_result_ok"),
                        ("bootevent.boot.completed", "true"),
                        ("sys.usb.ffs.ready.hdc", "1"),
                        ("sys.usb.ffs.ready.hdc", "0"),
                        ("persist.hdc.daemon.auth_result", "auth_result:0"),
                    ],
                    reverse_job_order=rev,
                )
                self.assertEqual(acts.count("reset hdcd"), 1)
                self.assertEqual(p["dijun.hdc.retrig"], "1")

    def test_04_build_00c_sandbox_matches_repo_and_is_deterministic(self) -> None:
        mod = _import_module("_build_00c_r8r7_test", BUILD_00C_PY)
        orig_cfg, orig_prod, orig_out, orig_ovl = mod.CFG00C_DIR, mod.PROD_ROOT, mod.OUT_DIR, mod.OVL_DIR
        nvme_base = BSP_ROOT.parent.parent / ".build_tmp"
        if not nvme_base.is_dir():
            nvme_base = Path.home() / ".cache/paeonia-tmp"
            nvme_base.mkdir(parents=True, exist_ok=True)
        sb = Path(tempfile.mkdtemp(prefix="r8r7_00c_sb_", dir=str(nvme_base)))
        try:
            r1 = sb / "r1"
            r2 = sb / "r2_longer_dir_for_determinism"
            for d in (r1, r2):
                d.mkdir()
                mod.CFG00C_DIR = str(d)
                mod.PROD_ROOT = str(sb / "unused_prod")
                mod.OUT_DIR = str(sb / "unused_out")
                mod.OVL_DIR = str(sb / "unused_ovl")
                mod.build_init_configs()

            r1_files = sorted(p.name for p in r1.iterdir())
            r2_files = sorted(p.name for p in r2.iterdir())
            self.assertEqual(r1_files, r2_files)
            self.assertGreaterEqual(len(r1_files), 9)
            for fn in r1_files:
                b1 = (r1 / fn).read_bytes()
                b2 = (r2 / fn).read_bytes()
                repo_p = CFG00C_DIR / fn
                self.assertTrue(repo_p.is_file(), f"Generated file missing from repo: {fn}")
                br = repo_p.read_bytes()
                self.assertEqual(hashlib.sha256(b1).hexdigest(), hashlib.sha256(b2).hexdigest(), f"R1!=R2 for {fn}")
                self.assertEqual(hashlib.sha256(b1).hexdigest(), hashlib.sha256(br).hexdigest(), f"Repo drift for {fn}")
        finally:
            mod.CFG00C_DIR, mod.PROD_ROOT, mod.OUT_DIR, mod.OVL_DIR = orig_cfg, orig_prod, orig_out, orig_ovl
            shutil.rmtree(sb, ignore_errors=True)

    def test_05_selinux_delta_cil_exact_rules_and_invariants(self) -> None:
        raw = DELTA_CIL.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", raw)
        self.assertNotIn("\u30fb", raw)
        home_prefix = "/" "ho" "me/"
        self.assertNotIn(home_prefix, raw)
        stmts = [ln.split(";", 1)[0].strip() for ln in raw.splitlines() if ln.split(";", 1)[0].strip()]
        expected = [
            "(allow init_40 data_vendor_40 (file (relabelto)))",
            "(allow init_40 dijun_face_auth_data_file (dir (relabelfrom relabelto)))",
            "(allow init_40 dijun_face_auth_data_file (file (relabelfrom relabelto)))",
            "(allow chipset_init_40 dijun_face_auth_data_file (dir (relabelfrom relabelto)))",
            "(allow chipset_init_40 dijun_face_auth_data_file (file (relabelfrom relabelto)))",
            "(allow msdp_sa_40 sys_file_40 (file (getattr open read)))",
        ]
        self.assertEqual(stmts, expected)
        joined = "\n".join(stmts)
        for bad in (
            "chipset_init_40 data_vendor",
            "chipset_init_40 data_file",
            "unlabeled",
            "dijun_ril_bridge",
            "unix_seqpacket_socket",
            "face_auth_host_40",
            "write",
            "ioctl",
            "setattr",
            "permissive",
            "neverallow",
        ):
            self.assertNotIn(bad, joined, f"Forbidden token in delta CIL: {bad}")

    def test_06_req_sys_001_quickaccess_baseline_and_hygiene(self) -> None:
        vql = _import_module("_vql_r8r7_test", VQL_PY)
        self.assertEqual(vql.OPTION_B_CLASS_A_14.get("const.quickaccess.function_type"), "-1")
        self.assertEqual(vql.OPTION_B_CLASS_A_14.get("const.sceneboard.unlock.desktop_foregroundblur_enable"), "false")
        self.assertIn("00_dijun_aon_align_off.para", vql.EXPECTED_SYS_PROD_PARAM_FILES)
        self.assertEqual(len(vql.EXPECTED_SYS_PROD_PARAM_FILES), 9)
        base = json.loads(VQL_BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(base["effective"]["const.quickaccess.function_type"]["value"], "-1")
        self.assertEqual(base["effective"]["const.sceneboard.unlock.desktop_foregroundblur_enable"]["value"], "false")
        self.assertEqual(base["effective"]["const.swing.light_health_ability"]["value"], "")
        self.assertEqual(base["effective"]["const.appsecurityprivacy.applock.swing_enabled"]["value"], "0")
        self.assertEqual(base["effective"]["const.multimedia.silencecall.sensor_swing_enable"]["value"], "false")
        for p in (
            CFG00C_DIR / "init.O1_asic.cfg",
            CFG00C_DIR / "init.O1_asic.usb.cfg",
            CFG00C_DIR / "init.dijun.security_fp.cfg",
            DELTA_CIL,
            VQL_PY,
            VQL_BASELINE,
        ):
            b = p.read_bytes()
            self.assertNotIn(b"\xc2\xb7", b, f"U+00B7 in {p}")
            self.assertNotIn(b"\xe3\x83\xbb", b, f"U+30FB in {p}")

    def test_07_thermd_data_dir_restorecon_and_file_contexts_consistency(self) -> None:
        mkdir_cmd = "mkdir /data/vendor/thermal 0775 system system"
        restore_cmd = "restorecon /data/vendor/thermal"
        sidecar_p = CFG00C_DIR / "init.dijun.sidecar.cfg"
        m4_p = BSP_ROOT / "bsp/perf-standby/configs/init.dijun.m4.cfg"
        fc_p = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/file_contexts"

        # 1. init.dijun.sidecar.cfg post-fs-data must restorecon right after mkdir (exactly once)
        sc = _load_json_nodup(sidecar_p)
        sc_pfd = next(j for j in sc["jobs"] if j["name"] == "post-fs-data")["cmds"]
        self.assertEqual(sc_pfd.count(mkdir_cmd), 1)
        self.assertEqual(sc_pfd.count(restore_cmd), 1)
        self.assertEqual(sc_pfd.index(restore_cmd), sc_pfd.index(mkdir_cmd) + 1)

        # 2. Match legacy init.dijun.m4.cfg post-fs-data job strictly (no cross-job flattening)
        m4 = _load_json_nodup(m4_p)
        m4_pfd = next(j for j in m4["jobs"] if j["name"] == "post-fs-data")["cmds"]
        self.assertEqual(m4_pfd.count(mkdir_cmd), 1)
        self.assertEqual(m4_pfd.count(restore_cmd), 1)
        self.assertEqual(m4_pfd.index(restore_cmd), m4_pfd.index(mkdir_cmd) + 1)

        # 3. build_00c_configs_and_overlay.py source & idempotent generation match repo
        gen_raw = BUILD_00C_PY.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", gen_raw)
        self.assertNotIn("\u30fb", gen_raw)
        mod = _import_module("_build_00c_thermd_test", BUILD_00C_PY)
        orig_cfg, orig_prod, orig_out, orig_ovl = mod.CFG00C_DIR, mod.PROD_ROOT, mod.OUT_DIR, mod.OVL_DIR
        nvme_base = BSP_ROOT.parent.parent / ".build_tmp"
        if not nvme_base.is_dir():
            nvme_base = Path.home() / ".cache/paeonia-tmp"
            nvme_base.mkdir(parents=True, exist_ok=True)
        sb = Path(tempfile.mkdtemp(prefix="thermd_00c_sb_", dir=str(nvme_base)))
        try:
            r1 = sb / "r1"
            r2 = sb / "r2"
            for d in (r1, r2):
                d.mkdir()
                mod.CFG00C_DIR = str(d)
                mod.PROD_ROOT = str(sb / "unused_prod")
                mod.OUT_DIR = str(sb / "unused_out")
                mod.OVL_DIR = str(sb / "unused_ovl")
                mod.build_init_configs()
            b1 = (r1 / "init.dijun.sidecar.cfg").read_bytes()
            b2 = (r2 / "init.dijun.sidecar.cfg").read_bytes()
            br = sidecar_p.read_bytes()
            self.assertEqual(b1, b2, "build_00c init.dijun.sidecar.cfg non-deterministic")
            self.assertEqual(b1, br, "Repo init.dijun.sidecar.cfg drifted from generator")
        finally:
            mod.CFG00C_DIR, mod.PROD_ROOT, mod.OUT_DIR, mod.OVL_DIR = orig_cfg, orig_prod, orig_out, orig_ovl
            shutil.rmtree(sb, ignore_errors=True)

        # 4. file_contexts must map /data/vendor/thermal(/.*)? -> dijun_thermd_data_file
        fc_matches = [
            ln.strip()
            for ln in fc_p.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#") and ln.split()[0] == "/data/vendor/thermal(/.*)?"
        ]
        self.assertEqual(len(fc_matches), 1, f"Expected 1 file_contexts entry, got {fc_matches}")
        self.assertEqual(fc_matches[0].split()[1], "u:object_r:dijun_thermd_data_file:s0")


if __name__ == "__main__":
    unittest.main(verbosity=2)
