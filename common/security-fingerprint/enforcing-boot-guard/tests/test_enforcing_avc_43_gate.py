#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
test_enforcing_avc_43_gate.py -- Full-branch unit & regression test suite for
Wave R3 (P1-12 / NEW-C) Enforcing AVC 7-category gate, HMOS stock noise
whitelist, and 7-neverallow + NEW-C zero-relaxation CIL guard.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parent
GUARD_ROOT = TESTS_DIR.parent
SCRIPTS_DIR = GUARD_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import verify_enforcing_avc_43_gate as gate  # noqa: E402

SAMPLE_BOOT_LINES = [
    # Non-audit prefix parameter_service AVC (R6 boot L9143)
    '[   20.677123] [    T1] avc:  denied  { set } for parameter=persist.vendor.hisecd.firstrun pid=2217 uid=1000 gid=1000 scontext=u:r:hisecd:s0 tcontext=u:object_r:persist_param:s0 tclass=parameter_service permissive=0',
    # Granted line MUST be ignored
    '[   66.008505] [   T95] audit: type=1400 audit(1798186743.400:6600): avc:  granted  { setattr } for  pid=10566 comm="OS_FFRT_2_1" name="rawheap" dev="sdc86" ino=23572 scontext=o:r:normal_hap:s0:x121 tcontext=o:object_r:appdat:s0:x121 tclass=dir',
    # Stock boot noise
    '[   21.000001] [   T95] audit: type=1400 audit(1798186698.000:10): avc:  denied  { read } for  pid=500 comm="toybox" name="usr" scontext=u:r:chipset_init:s0 tcontext=u:object_r:system_usr_file:s0 tclass=lnk_file permissive=0',
    '[   22.000002] [   T95] audit: type=1400 audit(1798186699.000:11): avc:  denied  { read write } for  pid=600 comm="auncher.service" name="xpm" scontext=o:r:normal_hap:s0:x12 tcontext=u:object_r:dev_xpm:s0 tclass=chr_file permissive=0',
    '[   23.000003] [   T95] audit: type=1400 audit(1798186700.000:12): avc:  denied  { search } for  pid=700 comm="SaOndemand" name="etc" scontext=u:r:file_system_service:s0 tcontext=u:object_r:vendor_etc_file:s0 tclass=dir permissive=0',
    # perf_daemon blind /proc scan (CAT2 - fixed in Wave R3)
    '[   83.676031] [   T95] audit: type=1400 audit(1798186761.068:6642): avc:  denied  { search } for  pid=2092 comm="dijun_xring_per" name="1664" dev="proc" ino=4577 scontext=u:r:dijun_xring_perf_daemon:s0 tcontext=u:r:omnisu_root:s0 tclass=dir permissive=0',
]

SAMPLE_POST_ALL_7_CATS = [
    # CAT1 NEW-C write guard
    '[  120.100000] [   T95] audit: type=1400 audit(1798186800.000:101): avc:  denied  { write } for  pid=5000 comm="sh" name="dijun" scontext=u:r:omnisu_root:s0 tcontext=u:object_r:dijun_sidecar_data_file:s0 tclass=dir permissive=0',
    # CAT2 perf_daemon blind scan
    '[  475.736670] [   T95] audit: type=1400 audit(1798187153.128:8355): avc:  denied  { search } for  pid=2092 comm="dijun_xring_per" name="1664" scontext=u:r:dijun_xring_perf_daemon:s0 tcontext=u:r:omnisu_root:s0 tclass=dir permissive=0',
    # CAT3 quickfix_engine
    '[  350.000000] [   T95] audit: type=1400 audit(1798187027.000:201): avc:  denied  { append } for  pid=8000 comm="QuickFixMgrServ" name="quickfix_1.log" scontext=u:r:quickfix_engine:s0 tcontext=u:object_r:tmpfs:s0 tclass=file permissive=0',
    # CAT4 hianalytics
    '[  530.000000] [   T95] audit: type=1400 audit(1798187207.000:202): avc:  denied  { getattr } for  pid=8100 comm="SCHEDULER" path="/data/app/el2/0/database/com.huawei.hms.analyticsservice" scontext=u:r:hianalytics:s0 tcontext=u:object_r:analytics_service_hap_data_file:s0 tclass=dir permissive=0',
    # CAT5 memmgrservice isolation
    '[  496.374000] [   T95] audit: type=1400 audit(1798187173.000:203): avc:  denied  { search } for  pid=8200 comm="OS_FFRT_2_14" name="764" scontext=u:r:memmgrservice:s0 tcontext=u:r:dijun_sidecar_bridge:s0 tclass=dir permissive=0',
    # CAT6 sidecar cam/sm debugfs/tracefs/PSI
    '[  526.730000] [   T95] audit: type=1400 audit(1798187204.000:204): avc:  denied  { search } for  pid=9001 comm="vendor.xring.ca" name="/" scontext=u:r:dijun_sidecar_cam:s0 tcontext=u:object_r:debugfs:s0 tclass=dir permissive=0',
    '[  526.731000] [   T95] audit: type=1400 audit(1798187204.001:205): avc:  denied  { write } for  pid=9001 comm="vendor.xring.ca" name="memory" scontext=u:r:dijun_sidecar_cam:s0 tcontext=u:object_r:proc_file:s0 tclass=file permissive=0',
    '[  526.732000] [   T95] audit: type=1400 audit(1798187204.002:206): avc:  denied  { search } for  pid=9002 comm="servicemanager" name="/" scontext=u:r:dijun_sidecar_sm:s0 tcontext=u:object_r:tracefs:s0 tclass=dir permissive=0',
    # CAT7 hiview + file_system_service
    '[  360.000000] [   T95] audit: type=1400 audit(1798187037.000:207): avc:  denied  { dac_override } for  pid=8300 comm="OS_FFRT_2_0" capability=1 scontext=u:r:hiview:s0 tcontext=u:r:hiview:s0 tclass=capability permissive=0',
    '[  360.001000] [   T95] audit: type=1400 audit(1798187037.001:208): avc:  denied  { search } for  pid=8400 comm="SaOndemand" name="etc" scontext=u:r:file_system_service:s0 tcontext=u:object_r:vendor_etc_file:s0 tclass=dir permissive=0',
]


class TestEnforcingAvc43Gate(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cfg = json.loads(gate.DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))

    def test_parser_handles_nonaudit_hisecd_and_skips_granted(self) -> None:
        parsed = gate.parse_avc_lines(SAMPLE_BOOT_LINES)
        self.assertEqual(parsed["granted_ignored"], 1)
        self.assertEqual(len(parsed["denied"]), 5)
        hisecd = parsed["denied"][0]
        self.assertFalse(hisecd["has_audit_prefix"])
        self.assertEqual(hisecd["sc"], "hisecd")
        self.assertEqual(hisecd["tc"], "persist_param")
        self.assertEqual(hisecd["tclass"], "parameter_service")
        self.assertEqual(hisecd["perm"], "set")
        self.assertEqual(hisecd["parameter"], "persist.vendor.hisecd.firstrun")

    def test_all_7_categories_baseline_vs_strict_mode(self) -> None:
        parsed = gate.parse_avc_lines(SAMPLE_POST_ALL_7_CATS)
        ev_base = gate.evaluate_events(parsed["denied"], self.cfg, "r6_baseline", "post")
        self.assertTrue(ev_base["ok"], ev_base["failures"])
        self.assertEqual(ev_base["unclassified_count"], 0)
        self.assertEqual(len(ev_base["category_counts"]), 7)

        # In strict post-Wave-R3 mode, CAT2 perf_daemon & CAT6 sidecar_cam/sm MUST fail
        ev_strict = gate.evaluate_events(parsed["denied"], self.cfg, "r3_post_fix_strict", "post")
        self.assertFalse(ev_strict["ok"])
        violated_rules = {v["rule_id"] for v in ev_strict["strict_violations"]}
        self.assertIn("CAT2_PERF_SYS_DOMAIN_BLIND_SCAN", violated_rules)
        self.assertIn("CAT6_SIDECAR_DEBUGFS_TRACEFS_PSI", violated_rules)

        # Removing CAT2 + CAT6 makes strict mode PASS cleanly
        post_fixed = [
            ln for ln in SAMPLE_POST_ALL_7_CATS
            if "dijun_xring_perf_daemon" not in ln
            and "dijun_sidecar_cam" not in ln
            and "dijun_sidecar_sm" not in ln
        ]
        ev_fixed = gate.evaluate_events(
            gate.parse_avc_lines(post_fixed)["denied"], self.cfg, "r3_post_fix_strict", "post"
        )
        self.assertTrue(ev_fixed["ok"], ev_fixed["failures"])

    def test_forbidden_perf_kill_and_permissive1_and_unclassified_fail(self) -> None:
        kill_line = [
            '[  100.000000] [   T95] audit: type=1400 audit(1:1): avc:  denied  { kill } for  pid=2092 comm="dijun_xring_per" capability=5 scontext=u:r:dijun_xring_perf_daemon:s0 tcontext=u:r:dijun_xring_perf_daemon:s0 tclass=capability permissive=0'
        ]
        ev_kill = gate.evaluate_events(gate.parse_avc_lines(kill_line)["denied"], self.cfg, "r6_baseline", "post")
        self.assertFalse(ev_kill["ok"])
        self.assertEqual(len(ev_kill["forbidden_hits"]), 1)

        perm1_line = [
            '[  100.000000] [   T95] audit: type=1400 audit(1:2): avc:  denied  { append } for  pid=8000 comm="QuickFixMgrServ" scontext=u:r:quickfix_engine:s0 tcontext=u:object_r:tmpfs:s0 tclass=file permissive=1'
        ]
        ev_p1 = gate.evaluate_events(gate.parse_avc_lines(perm1_line)["denied"], self.cfg, "r6_baseline", "post")
        self.assertFalse(ev_p1["ok"])
        self.assertEqual(ev_p1["permissive_1_count"], 1)

        unknown_line = [
            '[  100.000000] [   T95] audit: type=1400 audit(1:3): avc:  denied  { write } for  pid=999 comm="mystery" scontext=u:r:render_service:s0 tcontext=u:object_r:system_file:s0 tclass=file permissive=0'
        ]
        ev_unk = gate.evaluate_events(gate.parse_avc_lines(unknown_line)["denied"], self.cfg, "r6_baseline", "post")
        self.assertFalse(ev_unk["ok"])
        self.assertEqual(ev_unk["unclassified_count"], 1)

    def test_exact_tuple_whitelist_rejects_widened_perm(self) -> None:
        # hisecd -> persist_param parameter_service {set} is whitelisted, but normal_hap -> persist_param {set} MUST NOT match!
        bad_combo = [
            '[  100.000000] [   T95] avc:  denied  { set } for parameter=persist.evil pid=999 scontext=o:r:normal_hap:s0 tcontext=u:object_r:persist_param:s0 tclass=parameter_service permissive=0'
        ]
        ev = gate.evaluate_events(gate.parse_avc_lines(bad_combo)["denied"], self.cfg, "r6_baseline", "boot")
        self.assertFalse(ev["ok"])
        self.assertEqual(ev["unclassified_count"], 1)

    def test_cat1_and_cat6_cat7_reject_cartesian_sh_write_bypasses(self) -> None:
        # P0-2 adversarial regression: CAT1 MUST NEVER allow sh/omnisu_root writes to critical domains
        bypass_attempts = [
            '[  101.000000] [   T95] audit: type=1400 audit(1:10): avc:  denied  { write } for  pid=5001 comm="sh" scontext=u:r:sh:s0 tcontext=u:r:dijun_sidecar_init:s0 tclass=dir permissive=0',
            '[  101.000001] [   T95] audit: type=1400 audit(1:11): avc:  denied  { write } for  pid=5002 comm="sh" scontext=u:r:sh:s0 tcontext=u:object_r:vendor_bin_file:s0 tclass=file permissive=0',
            '[  101.000002] [   T95] audit: type=1400 audit(1:12): avc:  denied  { write } for  pid=5003 comm="sh" scontext=u:r:sh:s0 tcontext=u:object_r:dijun_npu_device:s0 tclass=chr_file permissive=0',
            '[  101.000003] [   T95] audit: type=1400 audit(1:13): avc:  denied  { write } for  pid=5004 comm="sh" scontext=u:r:sh:s0 tcontext=u:object_r:dijun_sidecar_exec:s0 tclass=file permissive=0',
            '[  101.000004] [   T95] audit: type=1400 audit(1:14): avc:  denied  { write } for  pid=5005 comm="su" scontext=u:r:omnisu_root:s0 tcontext=u:object_r:dijun_npu_device:s0 tclass=chr_file permissive=0',
            '[  101.000005] [   T95] audit: type=1400 audit(1:15): avc:  denied  { write } for  pid=5006 comm="su" scontext=u:r:omnisu_root:s0 tcontext=u:object_r:vendor_bin_file:s0 tclass=file permissive=0',
            '[  101.000006] [   T95] audit: type=1400 audit(1:16): avc:  denied  { write } for  pid=5007 comm="sm" scontext=u:r:dijun_sidecar_sm:s0 tcontext=u:object_r:debugfs:s0 tclass=file permissive=0',
            '[  101.000007] [   T95] audit: type=1400 audit(1:17): avc:  denied  { dac_override } for  pid=5008 comm="hiview" scontext=u:r:hiview:s0 tcontext=u:object_r:tmpfs:s0 tclass=capability permissive=0',
        ]
        for ln in bypass_attempts:
            ev = gate.evaluate_events(gate.parse_avc_lines([ln])["denied"], self.cfg, "r6_baseline", "post")
            self.assertFalse(ev["ok"], f"Cartesian bypass MUST fail: {ln}")
            self.assertEqual(ev["unclassified_count"], 1, f"Expected unclassified for: {ln}")

    def test_cil_guard_catches_all_7_neverallow_newc_and_memmgr_relaxations(self) -> None:
        bad_cils = [
            ("NA1_VENDOR_ETC_SEARCH_LOCKED_DOMAINS", "(allow file_system_service_40 vendor_etc_file_40 (dir (search)))"),
            ("NA2_CAP_DAC_OVERRIDE_AND_READ_SEARCH", "(allow hiview_40 hiview_40 (capability (dac_override)))"),
            ("NA3_HAP_DATA_DIR_ISOLATION", "(allow hianalytics_40 analytics_service_hap_data_file_40 (dir (getattr)))"),
            ("NA4_DATA_ROOT_FILE_BOUNDARY", "(allow compiler_service_40 data_file_40 (dir (search)))"),
            ("NA5_DEV_AT_FILE_IOCTL_BOUNDARY", "(allow analytics_service_hap_40 dev_at_file_40 (chr_file (ioctl)))"),
            ("NA6_SA_HEALTHSPORT_BOUNDARY", "(allow resource_schedule_service_40 sa_healthsport_40 (samgr_class (get)))"),
            ("NA7_NEWC_OMNISU_SH_DIJUN_DATA_WRITE_PROTECT", "(allow omnisu_root_40 dijun_sidecar_data_file (dir (write add_name)))"),
            ("NA7B_NEWC_OMNISU_SH_DIJUN_DATA_FILE_WRITE_PROTECT", "(allow sh_40 dijun_sidecar_data_file (file (write create)))"),
            ("GUARD_MEMMGR_SIDECAR_NO_ALLOW_SEARCH", "(allow memmgrservice_40 dijun_sidecar_bridge (dir (search)))"),
            ("GUARD_MEMMGR_SIDECAR_NO_SIGKILL", "(allow memmgrservice_40 dijun_sidecar_sm (process (sigkill)))"),
            ("GUARD_PERF_DAEMON_NO_CAP_KILL", "(allow dijun_xring_perf_daemon dijun_xring_perf_daemon (capability (kill)))"),
            ("GUARD_PERF_DAEMON_NO_SIGNULL", "(allow dijun_xring_perf_daemon render_service_40 (process (signull)))"),
            ("GUARD_PERF_DAEMON_NO_BLIND_PROC_SEARCH", "(allow dijun_xring_perf_daemon omnisu_root_40 (dir (search)))"),
            ("GUARD_SIDECAR_NO_DEBUGFS_SEARCH", "(allow dijun_sidecar_cam debugfs_40 (dir (search)))"),
            ("GUARD_SIDECAR_SM_NO_TRACEFS_SEARCH", "(allow dijun_sidecar_sm tracefs_40 (dir (search)))"),
            ("GUARD_SIDECAR_CAM_NO_PROC_FILE_WRITE", "(allow dijun_sidecar_cam proc_file_40 (file (write)))"),
        ]
        for expected_id, snippet in bad_cils:
            viols = gate.audit_cil_text(snippet, "injected.cil", self.cfg)
            ids = [v["guard_id"] for v in viols]
            self.assertIn(expected_id, ids, f"Expected {expected_id} to trigger on {snippet}")

        # Commented-out allow and zero-privilege dontaudit MUST NOT trigger false positives
        safe_cil = (
            "; (allow omnisu_root_40 dijun_sidecar_data_file (dir (write)))\n"
            "(dontaudit memmgrservice_40 dijun_sidecar_domain (dir (search)))\n"
        )
        self.assertEqual(gate.audit_cil_text(safe_cil, "safe.cil", self.cfg), [])

    def test_cil_guard_catches_allowx_self_dir_search_tracefs_and_syntax_errors(self) -> None:
        # 1. (allowx ...) adversarial checks (explicit cmd, range, optional wrapper, NEW-C)
        allowx_cases = [
            ("NA5_ALLOWX_DEV_AT_FILE_IOCTL_BOUNDARY", "(allowx analytics_service_hap_40 dev_at_file_40 (ioctl chr_file (0x5413)))"),
            ("NA5_DEV_AT_FILE_IOCTL_BOUNDARY", "(allowx instantshare_hap_40 dev_at_file_40 (ioctl chr_file (range 0x5400 0x54ff)))"),
            ("NA7C_ALLOWX_OMNISU_SH_DIJUN_DATA_PROTECT", "(optional x (allowx omnisu_root_40 dijun_sidecar_data_file (ioctl file (0x5401))))"),
        ]
        for expected_id, snippet in allowx_cases:
            viols = gate.audit_cil_text(snippet, "allowx.cil", self.cfg)
            ids = [v["guard_id"] for v in viols]
            self.assertIn(expected_id, ids, f"Expected {expected_id} on allowx snippet: {snippet}")

        # 2. `self` target resolution adversarial checks
        self_cases = [
            ("NA2_CAP_DAC_OVERRIDE_AND_READ_SEARCH", "(allow hiview_40 self (capability (dac_override)))"),
            ("NA2_CAP_DAC_OVERRIDE_AND_READ_SEARCH", "(allow composer_host_40 self (capability (dac_read_search)))"),
            ("GUARD_PERF_DAEMON_NO_CAP_KILL", "(allow dijun_xring_perf_daemon self (capability (kill)))"),
        ]
        for expected_id, snippet in self_cases:
            viols = gate.audit_cil_text(snippet, "self.cil", self.cfg)
            ids = [v["guard_id"] for v in viols]
            self.assertIn(expected_id, ids, f"Expected {expected_id} on self snippet: {snippet}")

        # 3. `dir:search` blind proc scan (including multi-line and `all` wildcard)
        proc_search_cases = [
            "(allow dijun_xring_perf_daemon\n  omnisu_root_40\n  (dir (getattr search)))",
            "(allow dijun_xring_perf_daemon cameradaemon_40 (dir (all)))",
        ]
        for snippet in proc_search_cases:
            viols = gate.audit_cil_text(snippet, "proc.cil", self.cfg)
            ids = [v["guard_id"] for v in viols]
            self.assertIn("GUARD_PERF_DAEMON_NO_BLIND_PROC_SEARCH", ids)

        # 4. `tracefs` for dijun_sidecar_sm
        tracefs_viols = gate.audit_cil_text(
            "(optional t (allow dijun_sidecar_sm tracefs_40 (dir (open read search))))",
            "tracefs.cil",
            self.cfg,
        )
        self.assertIn("GUARD_SIDECAR_SM_NO_TRACEFS_SEARCH", [v["guard_id"] for v in tracefs_viols])

        # 5. Unbalanced parentheses MUST Fail-Closed
        _, errs = gate.audit_cil_text_with_errors("(allow a b (dir (read))", "broken.cil", self.cfg)
        self.assertGreater(len(errs), 0)

    def test_fail_closed_missing_delta_cils_zero_cils_and_empty_or_missing_logs(self) -> None:
        # 1. Zero CIL files MUST Fail-Closed
        res_zero = gate.audit_cil_files([], self.cfg)
        self.assertFalse(res_zero["ok"])
        self.assertEqual(res_zero["files_scanned"], 0)

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            # 2. Missing sibling omnisu_root.cil when workspace_root lacks src/omnisu MUST Fail-Closed
            bsp_root = GUARD_ROOT.parent.parent.parent
            found_iso, missing_iso = gate.discover_default_cil_files_strict(bsp_root, workspace_root=tdp)
            self.assertIn("src/omnisu/selinux/omnisu_root.cil", missing_iso)
            res_missing = gate.audit_cil_files(found_iso, self.cfg, missing_files=missing_iso)
            self.assertFalse(res_missing["ok"])
            self.assertIn("src/omnisu/selinux/omnisu_root.cil", res_missing["missing_files"])

            # 3. Missing --boot-log / --post-log without --cil-only MUST Fail-Closed
            rc_no_log = gate.main(["--mode", "r3_post_fix_strict"])
            self.assertEqual(rc_no_log, 1)

            # 4. Empty log file, whitespace-only log file, garbage non-dmesg log, and missing file MUST Fail-Closed
            empty_f = tdp / "empty.txt"
            empty_f.write_text("", encoding="utf-8")
            ws_f = tdp / "ws.txt"
            ws_f.write_text("   \n\t\n", encoding="utf-8")
            garbage_f = tdp / "garbage.txt"
            garbage_f.write_text("not a kernel log\n", encoding="utf-8")
            missing_f = tdp / "does_not_exist.txt"

            for bad_log in (empty_f, ws_f, garbage_f, missing_f):
                rc = gate.main(["--mode", "r3_post_fix_strict", "--boot-log", str(bad_log)])
                self.assertEqual(rc, 1, f"Expected Fail-Closed for bad log: {bad_log}")

            # 5. --skip-default-cils with 0 --cil-file MUST Fail-Closed even with valid log
            clean_dmesg = tdp / "clean_dmesg.txt"
            clean_dmesg.write_text("[   12.345678] [    T1] init: clean boot line\n", encoding="utf-8")
            rc_zero_cil = gate.main(
                ["--mode", "r3_post_fix_strict", "--skip-default-cils", "--boot-log", str(clean_dmesg)]
            )
            self.assertEqual(rc_zero_cil, 1)

            # 6. Missing explicit --cil-file MUST Fail-Closed
            rc_miss_cil = gate.main(
                [
                    "--mode",
                    "r3_post_fix_strict",
                    "--cil-only",
                    "--skip-default-cils",
                    "--cil-file",
                    str(tdp / "absent.cil"),
                ]
            )
            self.assertEqual(rc_miss_cil, 1)

            # 7. Valid clean dmesg + real repo CILs MUST PASS strict mode, and --cil-only MUST PASS
            rc_clean_strict = gate.main(["--mode", "r3_post_fix_strict", "--boot-log", str(clean_dmesg)])
            self.assertEqual(rc_clean_strict, 0)
            rc_cil_only = gate.main(["--mode", "r3_post_fix_strict", "--cil-only"])
            self.assertEqual(rc_cil_only, 0)

    def test_repo_cils_include_omnisu_and_pass_zero_relaxation_guard(self) -> None:
        bsp_root = GUARD_ROOT.parent.parent.parent
        cils, missing = gate.discover_default_cil_files_strict(bsp_root)
        self.assertEqual(missing, [], f"Missing DELTA_CILS entries: {missing}")
        self.assertGreaterEqual(len(cils), 50)
        self.assertTrue(any(p.name == "omnisu_root.cil" for p in cils), "omnisu_root.cil MUST be scanned")
        res = gate.audit_cil_files(cils, self.cfg, missing_files=missing)
        self.assertTrue(res["ok"], res)

    def test_cli_end_to_end_synthetic_and_optional_r6_live(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            boot_f = tdp / "boot.txt"
            post_f = tdp / "post.txt"
            out_json = tdp / "report.json"
            boot_f.write_text("\n".join(SAMPLE_BOOT_LINES) + "\n", encoding="utf-8")
            post_f.write_text("\n".join(SAMPLE_POST_ALL_7_CATS) + "\n", encoding="utf-8")
            rc_base = gate.main(
                ["--mode", "r6_baseline", "--boot-log", str(boot_f), "--post-log", str(post_f), "--json-out", str(out_json)]
            )
            self.assertEqual(rc_base, 0)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["logs"]["boot"]["denied_total"], 5)
            self.assertEqual(rep["logs"]["post"]["denied_total"], 10)

            rc_strict = gate.main(
                ["--mode", "r3_post_fix_strict", "--boot-log", str(boot_f), "--post-log", str(post_f)]
            )
            self.assertEqual(rc_strict, 1)

        r6_boot = Path.home() / ".cache/paeonia-tmp/b000044-r6-live/dmesg_r6_boot.txt"
        r6_post = Path.home() / ".cache/paeonia-tmp/b000044-r6-live/post_capture/dmesg_post.txt"
        if r6_boot.is_file() and r6_post.is_file():
            rc_live = gate.main(
                ["--mode", "r6_baseline", "--boot-log", str(r6_boot), "--post-log", str(r6_post)]
            )
            self.assertEqual(rc_live, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
