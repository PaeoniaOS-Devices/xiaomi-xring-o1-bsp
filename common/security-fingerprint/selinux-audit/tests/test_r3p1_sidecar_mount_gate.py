#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Self-contained unit & adversarial tamper tests for verify_r3p1_sidecar_mount_gate.py."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

THIS_DIR = pathlib.Path(__file__).resolve().parent
AUDIT_ROOT = THIS_DIR.parent
SCRIPT_PATH = AUDIT_ROOT / "scripts" / "verify_r3p1_sidecar_mount_gate.py"
CIL_PATH = AUDIT_ROOT / "cil" / "selinux_r3p1_sidecar_mount_delta.cil"

_SPEC = importlib.util.spec_from_file_location("verify_r3p1_sidecar_mount_gate", SCRIPT_PATH)
assert _SPEC and _SPEC.loader
gate = importlib.util.module_from_spec(_SPEC)
sys.modules["verify_r3p1_sidecar_mount_gate"] = gate
_SPEC.loader.exec_module(gate)


def _write_mock_avtab_query(
    tmpdir: pathlib.Path,
    *,
    stats_line: str = "STATS vers=31 mls=1 hu=0 types=7704 perm=0 allow=163553 auditallow=426 auditdeny=1274 xallow=3884 xdontaudit=3 trans=4973",
    override_verdicts: dict[str, str] | None = None,
) -> pathlib.Path:
    """Create a tiny executable mock avtab_query that echoes ALLOW/DENY/TRANS_OK per matrix."""
    allow_keys = {
        f"Q {sc} {tc} {cls} {p}" + (f" {hx}" if hx else "")
        for sc, tc, cls, p, hx, _ in gate.build_required_allow_matrix()
    }
    trans_keys = {
        f"T {sc} {tc} {cls} {nt}"
        for sc, tc, cls, nt, _ in gate.build_required_trans_matrix()
    }
    overrides = override_verdicts or {}
    script = tmpdir / "mock_avtab_query"
    payload = (
        f"#!{sys.executable}\n"
        "import json, sys\n"
        f"STATS = {stats_line!r}\n"
        f"ALLOW_KEYS = set({json.dumps(sorted(allow_keys))})\n"
        f"TRANS_KEYS = set({json.dumps(sorted(trans_keys))})\n"
        f"OVERRIDES = {json.dumps(overrides)}\n"
        "if len(sys.argv) >= 3 and sys.argv[2] == '--stats':\n"
        "    print(STATS)\n"
        "    sys.exit(0)\n"
        "for raw in sys.stdin:\n"
        "    s = raw.strip()\n"
        "    if not s: continue\n"
        "    if s in OVERRIDES:\n"
        "        print(OVERRIDES[s])\n"
        "    elif s.startswith('Q ') and s[2:] in OVERRIDES:\n"
        "        print(OVERRIDES[s[2:]])\n"
        "    elif s in ALLOW_KEYS:\n"
        "        print('ALLOW av=1 has_x=0 xhit=0 da=0 xda=0')\n"
        "    elif s in TRANS_KEYS:\n"
        "        print('TRANS_OK')\n"
        "    elif s.startswith('T '):\n"
        "        print('TRANS_MISS')\n"
        "    else:\n"
        "        print('DENY av=0 has_x=0 xhit=0 da=0 xda=0')\n"
    )
    script.write_text(payload, encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


class TestR3p1SidecarMountGate(unittest.TestCase):
    def test_01_real_cil_passes_static_audit(self) -> None:
        self.assertTrue(CIL_PATH.is_file(), f"missing {CIL_PATH}")
        errs = gate.audit_cil_text(CIL_PATH.read_text(encoding="utf-8"))
        self.assertEqual(errs, [], f"unexpected CIL audit errors: {errs}")

    def test_02_cil_handles_single_semicolon_comments(self) -> None:
        txt = (
            "; single semicolon full-line comment\n"
            "(allow dijun_sidecar_init rootfs_40 (dir (mounton))) ; inline single semicolon\n"
        )
        self.assertEqual(gate.audit_cil_text(txt), [])
        # Single semicolon comment containing forbidden middot/home must still fail raw checks
        self.assertTrue(gate.audit_cil_text(txt + "; bad \u00b7 dot\n"))
        self.assertTrue(gate.audit_cil_text(txt + "; ${HOME}/leak\n"))

    def test_03_cil_rejects_forbidden_tokens_attrs_and_directives(self) -> None:
        base = CIL_PATH.read_text(encoding="utf-8")
        bad_cases = [
            ("neverallow", "(neverallow dijun_sidecar_init tmpfs_40 (dir (write)))"),
            ("dontaudit", "(dontaudit dijun_sidecar_init rootfs_40 (dir (mounton)))"),
            ("permissive", "(typepermissive dijun_sidecar_init)"),
            ("typeattributeset", "(typeattributeset file_attr (dijun_sidecar_socket))"),
            ("broad_sidecar_domain_sc", "(allow dijun_sidecar_domain dijun_sidecar_init (unix_stream_socket (connectto)))"),
            ("broad_sidecar_domain_tc", "(allow dijun_sidecar_init dijun_sidecar_domain (unix_stream_socket (connectto)))"),
            ("broad_w40_attr", "(allow dijun_w40_service_domain vendor_file_40 (file (read)))"),
            ("broad_w41r5_attr", "(allow dijun_w41r5_service_domain vendor_file_40 (file (read)))"),
            ("child_rootfs_mounton", "(allow dijun_sidecar_bridge rootfs_40 (dir (mounton)))"),
            ("dup_40_alias", "(allow dijun_sidecar_init rootfs (dir (mounton)))"),
            ("dup_self_alias", "(allow dijun_sidecar_fp dijun_sidecar_fp (capability (fsetid)))"),
            ("dup_allowx_case", "(allowx dijun_sidecar_audio dijun_sidecar_data_file (ioctl file (0xF501)))"),
            ("allowx_range_wildcard", "(allowx dijun_sidecar_audio dijun_sidecar_data_file (ioctl file (range 0xf500 0xf5ff)))"),
            ("allowx_dev_block", "(allowx dijun_sidecar_init dev_block_file_40 (ioctl blk_file (0x4c00)))"),
            ("bad_typetrans_process", "(typetransition dijun_sidecar_init dijun_sidecar_exec process init_40)"),
            ("dup_typetrans", "(typetransition dijun_sidecar_init dijun_sidecar_tmpfs blk_file dijun_sidecar_loop_dev)"),
            ("init_file_open", "(allow dijun_sidecar_init init_40 (file (open)))"),
            ("init_ptrace", "(allow dijun_sidecar_init init_40 (process (ptrace)))"),
            ("child_init_read", "(allow dijun_sidecar_bridge init_40 (file (read)))"),
            ("dev_dri_file", "(allow dijun_sidecar_init dev_dri_file_40 (chr_file (getattr)))"),
            ("dev_rpmb_file", "(allow dijun_sidecar_init dev_rpmb_file_40 (chr_file (getattr)))"),
            ("unlabeled", "(allow dijun_sidecar_init unlabeled_40 (dir (mounton)))"),
            ("sh_exec", "(allow dijun_sidecar_init sh_exec_40 (file (execute)))"),
            ("data_parameters", "(allow dijun_sidecar_init data_parameters_40 (file (write)))"),
            ("dev_at_file", "(allow dijun_sidecar_init dev_at_file_40 (chr_file (ioctl)))"),
            ("system_file", "(allow dijun_sidecar_init system_file_40 (dir (mounton)))"),
            ("raw_blk_write", "(allow dijun_sidecar_init dev_block_file_40 (blk_file (write)))"),
            ("volfile_blk", "(allow dijun_sidecar_init dev_block_volfile_40 (blk_file (read)))"),
            ("rootfs_write", "(allow dijun_sidecar_init rootfs_40 (dir (write)))"),
            ("vendor_file_write", "(allow dijun_sidecar_cam vendor_file_40 (file (write)))"),
            ("vendor_file_exec", "(allow dijun_sidecar_cam vendor_file_40 (file (execute)))"),
            ("vendor_lib_unlink", "(allow dijun_sidecar_init vendor_lib_file_40 (file (unlink)))"),
            ("userauth_write", "(allow dijun_sidecar_fp dijun_userauth_data_file (file (write)))"),
            ("duplicate", "(allow dijun_sidecar_init rootfs_40 (dir (mounton)))"),
            ("unbalanced", "(allow dijun_sidecar_init rootfs_40 (dir (mounton))"),
            ("middledot", ";; bad \u00b7 comment"),
            ("home_leak", ";; ${HOME}/secret"),
        ]
        for label, snippet in bad_cases:
            with self.subTest(case=label):
                errs = gate.audit_cil_text(base + "\n" + snippet + "\n")
                self.assertTrue(len(errs) > 0, f"tamper case '{label}' was NOT rejected")

    def test_04_cil_rejects_empty_file(self) -> None:
        errs = gate.audit_cil_text("; single semicolon\n;; double semicolon\n\n")
        self.assertTrue(len(errs) > 0)

    def test_05_matrix_disjoint_allow_and_deny(self) -> None:
        allow_keys = {(sc, tc, c, p, hx) for sc, tc, c, p, hx, _ in gate.build_required_allow_matrix()}
        deny_keys = {(sc, tc, c, p, hx) for sc, tc, c, p, hx, _ in gate.build_required_deny_matrix()}
        self.assertEqual(allow_keys & deny_keys, set(), "ALLOW and DENY matrices must be strictly disjoint")
        self.assertEqual(len(gate.NON_SIDECAR_DOMAIN_MEMBERS), 22)
        self.assertGreaterEqual(len(allow_keys), 700)
        self.assertGreaterEqual(len(deny_keys), 350)

    def test_06_mock_policy_all_green(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            pol = p / "policy.31"
            pol.write_bytes(b"stub")
            avq = _write_mock_avtab_query(p)
            res = gate.run_policy_gate(avq, pol, expect_nodontaudit=False)
            self.assertTrue(res["passed"], res)
            self.assertEqual(res["allow_failures"], [])
            self.assertEqual(res["deny_failures"], [])
            self.assertEqual(res["trans_failures"], [])

    def test_07_mock_policy_catches_missing_positive_and_trans(self) -> None:
        critical = [
            "Q dijun_sidecar_init rootfs dir mounton",
            "Q dijun_sidecar_init tmpfs dir mounton",
            "Q dijun_sidecar_init dijun_sidecar_binder_dev filesystem mount",
            "Q dijun_sidecar_init dijun_nvdata_file filesystem relabelfrom",
            "Q init dijun_sidecar_file filesystem relabelfrom",
            "Q dijun_sidecar_init dijun_sidecar_tmpfs chr_file relabelfrom",
            "Q dijun_sidecar_init init file read",
            "Q dijun_sidecar_cam dijun_sidecar_tmpfs chr_file open",
            "Q dijun_sidecar_bridge dijun_sidecar_tmpfs chr_file ioctl",
            "Q dijun_sidecar_cam vendor_lib_file dir open",
            "Q dijun_sidecar_bridge dijun_sidecar_file filesystem getattr",
            "Q dijun_sidecar_fp dijun_sidecar_fp capability fsetid",
            "Q dijun_sidecar_audio dijun_sidecar_data_file file ioctl 0xf501",
            "Q dijun_sidecar_ril dev_pts_file chr_file ioctl 0x5430",
            "Q dijun_sidecar_init dev_block_volfile dir search",
            "Q dijun_sidecar_init dijun_sidecar_init process setcap",
            "Q dijun_sidecar_audio dijun_sidecar_init unix_stream_socket accept",
            "Q dijun_sidecar_init dijun_sidecar_loop_dev blk_file ioctl 0x4c00",
            "Q storage_daemon dijun_sidecar_bridge unix_stream_socket connectto",
        ]
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            pol = p / "policy.31"
            pol.write_bytes(b"stub")
            for key in critical:
                with self.subTest(missing=key):
                    avq = _write_mock_avtab_query(
                        p, override_verdicts={key: "DENY av=0 has_x=0 xhit=0 da=0 xda=0"}
                    )
                    res = gate.run_policy_gate(avq, pol)
                    self.assertFalse(res["passed"])
                    self.assertEqual(len(res["allow_failures"]), 1)

            # Missing blk_file typetransition under dijun_sidecar_tmpfs
            t_key = "T dijun_sidecar_init dijun_sidecar_tmpfs blk_file dijun_sidecar_loop_dev"
            avq_t = _write_mock_avtab_query(p, override_verdicts={t_key: "TRANS_MISS"})
            res_t = gate.run_policy_gate(avq_t, pol)
            self.assertFalse(res_t["passed"])
            self.assertEqual(len(res_t["trans_failures"]), 1)

    def test_08_mock_policy_catches_missing_symbol(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            pol = p / "policy.31"
            pol.write_bytes(b"stub")
            avq = _write_mock_avtab_query(
                p, override_verdicts={"Q dijun_sidecar_init rootfs dir mounton": "MISSING_SYM sd=1 td=0 cd=1"}
            )
            res = gate.run_policy_gate(avq, pol)
            self.assertFalse(res["passed"])
            self.assertEqual(len(res["allow_failures"]), 1)

    def test_09_mock_policy_catches_leaked_redline_and_non_sidecar_bleed(self) -> None:
        redlines = [
            "Q dijun_sidecar_init dev_dri_file chr_file getattr",
            "Q dijun_sidecar_init dev_rpmb_file chr_file open",
            "Q dijun_sidecar_init dev_block_file blk_file write",
            "Q dijun_sidecar_init dev_block_volfile blk_file read",
            "Q dijun_sidecar_init rootfs dir write",
            "Q dijun_sidecar_init unlabeled dir mounton",
            "Q dijun_sidecar_init dev_at_file chr_file ioctl 0x4112",
            "Q dijun_sidecar_fp dijun_userauth_data_file file write",
            "Q dijun_sidecar_tee dijun_sidecar_tmpfs chr_file open",
            "Q dijun_debian_workstation dijun_sidecar_init unix_stream_socket connectto",
            "Q dijun_sidecar_init dijun_anco_container unix_stream_socket connectto",
            "Q dijun_store_helper vendor_file file map",
            "Q dijun_agentd dijun_sidecar_init unix_stream_socket connectto",
            "Q dijun_ota_ctl vendor_file file read",
        ]
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            pol = p / "policy.31"
            pol.write_bytes(b"stub")
            for key in redlines:
                with self.subTest(leaked=key):
                    avq = _write_mock_avtab_query(
                        p, override_verdicts={key: "ALLOW av=1 has_x=0 xhit=0 da=0 xda=0"}
                    )
                    res = gate.run_policy_gate(avq, pol)
                    self.assertFalse(res["passed"])
                    self.assertEqual(len(res["deny_failures"]), 1)

    def test_10_mock_policy_catches_permissive_and_dontaudit_stats(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            pol = p / "policy.31"
            pol.write_bytes(b"stub")
            avq_perm = _write_mock_avtab_query(
                p, stats_line="STATS vers=31 mls=1 hu=0 types=7704 perm=1 allow=1 auditdeny=0 xdontaudit=0"
            )
            self.assertFalse(gate.run_policy_gate(avq_perm, pol)["passed"])
            avq_da = _write_mock_avtab_query(
                p, stats_line="STATS vers=31 mls=1 hu=0 types=7704 perm=0 allow=1 auditdeny=1274 xdontaudit=3"
            )
            self.assertFalse(gate.run_policy_gate(avq_da, pol, expect_nodontaudit=True)["passed"])
            avq_clean_d = _write_mock_avtab_query(
                p, stats_line="STATS vers=31 mls=1 hu=0 types=7704 perm=0 allow=1 auditdeny=0 xdontaudit=0"
            )
            self.assertTrue(gate.run_policy_gate(avq_clean_d, pol, expect_nodontaudit=True)["passed"])

    def test_11_early_serial_gap_detector_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            wrapped = p / "wrapped.jsonl"
            wrapped.write_text(
                json.dumps({"serial": "1796613259.736:792", "comm": "sc_hw_ctl"}) + "\n"
                + json.dumps({"audit_id": "1796613259.740:795", "comm": "init"}) + "\n"
                + "[1, 2, 3]\n"
                + "\x00\x00\x00\n",
                encoding="utf-8",
            )
            w_res = gate.audit_ledger_early_serial_gap(wrapped, max_first_serial=50)
            self.assertTrue(w_res["early_wrap_detected"])
            self.assertFalse(w_res["incomplete_ledger"])
            self.assertEqual(w_res["min_serial"], 792)
            self.assertEqual(w_res["dropped_early_serials_est"], 791)
            self.assertEqual(w_res["first_comm"], "sc_hw_ctl")

            # bool serial must NOT be accepted as int 0/1 to spoof gap-free ledger
            bool_spoof = p / "bool_spoof.jsonl"
            bool_spoof.write_text(
                json.dumps({"serial": True, "comm": "spoof"}) + "\n"
                + json.dumps({"serial": False, "comm": "spoof2"}) + "\n"
                + json.dumps({"serial": "1796648837.912:497", "comm": "dijun_fp_sideca"}) + "\n",
                encoding="utf-8",
            )
            b_res = gate.audit_ledger_early_serial_gap(bool_spoof, max_first_serial=50)
            self.assertTrue(b_res["early_wrap_detected"])
            self.assertEqual(b_res["min_serial"], 497)

            # Empty and zero-serial ledgers must be flagged incomplete and fail --fail-on-ledger-wrap
            empty_l = p / "empty.jsonl"
            empty_l.write_text("", encoding="utf-8")
            e_res = gate.audit_ledger_early_serial_gap(empty_l, max_first_serial=50)
            self.assertTrue(e_res["incomplete_ledger"])
            self.assertFalse(e_res["has_serial_data"])
            self.assertEqual(gate.main(["--check-ledger", str(empty_l), "--fail-on-ledger-wrap"]), 1)

            noser_l = p / "noser.jsonl"
            noser_l.write_text(json.dumps({"serial": True, "comm": "x"}) + "\n", encoding="utf-8")
            self.assertTrue(gate.audit_ledger_early_serial_gap(noser_l)["incomplete_ledger"])
            self.assertEqual(gate.main(["--check-ledger", str(noser_l), "--fail-on-ledger-wrap"]), 1)

            # Duplicate --check-ledger paths must be deduplicated in JSON report
            out_j = p / "dedup.json"
            self.assertEqual(
                gate.main(["--check-ledger", str(wrapped), "--check-ledger", str(wrapped), "--json-out", str(out_j)]),
                0,
            )
            dj = json.loads(out_j.read_text(encoding="utf-8"))
            self.assertEqual(len(dj["ledger_gap_audit"]), 1)

            clean = p / "clean.jsonl"
            clean.write_text(
                json.dumps({"raw": "audit(1796613200.010:3): avc: denied", "comm": "init"}) + "\n",
                encoding="utf-8",
            )
            c_res = gate.audit_ledger_early_serial_gap(clean, max_first_serial=50)
            self.assertFalse(c_res["early_wrap_detected"])
            self.assertFalse(c_res["incomplete_ledger"])
            self.assertEqual(c_res["min_serial"], 3)

            self.assertEqual(gate.main(["--check-ledger", str(wrapped), "--fail-on-ledger-wrap"]), 1)
            self.assertEqual(gate.main(["--check-cil", str(CIL_PATH)]), 0)

    def test_12_live_compiled_policies_if_env_configured(self) -> None:
        pol_dir = os.environ.get("DIJUN_R3P1_POLICY_DIR", "").strip()
        avq_env = os.environ.get("DIJUN_AVTAB_QUERY", "").strip()
        if not pol_dir or not avq_env:
            with self.assertRaises(FileNotFoundError):
                gate.run_policy_gate(pathlib.Path("/nonexistent/avtab_query"), CIL_PATH)
            return
        pdir = pathlib.Path(pol_dir)
        avq = pathlib.Path(avq_env)
        for fn, is_d in (
            ("policy.31", False),
            ("policy.31.mod12.nodontaudit", True),
            ("developer_policy", False),
            ("developer_policy.mod12.nodontaudit", True),
        ):
            with self.subTest(policy=fn):
                res = gate.run_policy_gate(avq, pdir / fn, expect_nodontaudit=is_d)
                self.assertTrue(res["passed"], f"{fn} failed: {json.dumps(res, indent=2)[:1200]}")


if __name__ == "__main__":
    unittest.main()
