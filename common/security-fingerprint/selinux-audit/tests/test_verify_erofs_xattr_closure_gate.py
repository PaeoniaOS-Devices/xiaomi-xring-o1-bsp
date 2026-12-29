#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Synthetic positive/negative unit tests for verify_erofs_xattr_closure_gate.py.

All scratch files are placed inside an NVMe-backed cache directory (never /tmp or /dev/shm).
Covers Gates X1, X2, X3, and X4 plus pure-Python CIL typeattributeset/typealiasactual
expansion, hex/plain TSV loading, exemption validation, and fail-closed error handling.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

TOOL_PATH = Path(__file__).resolve().parent.parent / "tools/verify_erofs_xattr_closure_gate.py"
sys.path.insert(0, str(TOOL_PATH.parent))
import verify_erofs_xattr_closure_gate as gate  # type: ignore  # noqa: E402


def _make_nvme_scratch(label: str) -> Path:
    env_dir = os.environ.get("DIJUN_XATTR_GATE_WORK", "").strip()
    if env_dir:
        base = Path(env_dir) / "ut"
    else:
        base = Path.home() / ".cache/paeonia-tmp/b000046-r2/sidecar-xattr-gate/ut"
    d = base / f"{label}_{os.getpid()}"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True, exist_ok=True)
    return d


def _write_plain_tsv(path: Path, rows: list[tuple[str, str, str, str]]) -> Path:
    lines = ["path\ttype\tmode\tselinux_ctx"]
    for p, ftype, mode, scon in rows:
        lines.append(f"{p}\t{ftype}\t{mode}\t{scon}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _write_hex_tsv(path: Path, rows: list[tuple[str, str, str, str, str]]) -> Path:
    hdr = (
        "path_hex\tnid\ttype\tmode\tuid\tgid\tnlink\tsize\tmtime\tmtime_nsec\trdev\t"
        "datalayout\txattr_count\txattrs\tsha256\tlink_target_hex\thardlink_first_hex"
    )
    lines = [hdr]
    for idx, (p, ftype, mode, scon, ltarget) in enumerate(rows, start=10):
        ph = p.encode("utf-8").hex()
        xa = "-"
        if scon and scon != "-":
            kh = b"security.selinux".hex()
            vh = scon.encode("utf-8").hex()
            xa = f"{kh}={vh}"
        lh = ltarget.encode("utf-8").hex() if ltarget and ltarget != "-" else "-"
        lines.append(f"{ph}\t{idx}\t{ftype}\t{mode}\t0\t0\t1\t128\t0\t0\t0\t2\t1\t{xa}\t-\t{lh}\t-")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


SYNTH_CIL = """
; Synthetic policy with typealiasactual and nested typeattributeset
(type dijun_sidecar_init)
(type dijun_sidecar_sm)
(type dijun_sidecar_tee)
(type dijun_sidecar_bridge)
(type dijun_sidecar_cam)
(type dijun_sidecar_file)
(type dijun_sidecar_exec)
(type dijun_gnss_bridge)
(type dijun_gnss_bridge_exec)
(type vendor_lib_file_40)
(type vendor_bin_file_40)
(typealias vendor_lib_file)
(typealiasactual vendor_lib_file vendor_lib_file_40)
(typealias vendor_bin_file)
(typealiasactual vendor_bin_file vendor_bin_file_40)

(typeattribute sidecar_base_dom)
(typeattribute dijun_sidecar_domain)
(typeattributeset sidecar_base_dom (dijun_sidecar_init dijun_sidecar_sm dijun_sidecar_tee))
(typeattributeset dijun_sidecar_domain (sidecar_base_dom dijun_sidecar_bridge dijun_sidecar_cam))

(typeattribute non_exec_dom)
(typeattributeset non_exec_dom (and dijun_sidecar_domain (not (dijun_sidecar_init))))

(allow dijun_sidecar_domain dijun_sidecar_file (file (open read getattr map execute)))
(allow dijun_sidecar_init dijun_sidecar_file (file (mounton)))
(allow dijun_sidecar_init dijun_sidecar_exec (file (entrypoint)))
(allow dijun_gnss_bridge dijun_gnss_bridge_exec (file (entrypoint)))
(allow non_exec_dom dijun_sidecar_exec (file (getattr)))
"""

SYNTH_FC = """
/vendor/bin/dijun_gnss_bridge u:object_r:dijun_gnss_bridge_exec:s0
/vendor/bin/dijun_vpu_bridge u:object_r:dijun_sidecar_exec:s0
/vendor/etc/sidecar(/.*)? u:object_r:dijun_sidecar_file:s0
/vendor(/.*)? u:object_r:vendor_file:s0
"""

SYNTH_CFG = json.dumps({
    "services": [
        {
            "name": "dijun_gnss_bridge",
            "path": ["/vendor/bin/dijun_gnss_bridge"],
            "secon": "u:r:dijun_gnss_bridge:s0",
        },
        {
            "name": "dijun_helper_sh",
            "path": ["/system/bin/sh", "/vendor/etc/init/helper.sh"],
            "secon": "u:r:chipset_init:s0",
        },
        {
            "name": "paeonia_vpu_helper",
            "path": ["/vendor/bin/dijun_vpu_bridge"],
            "secon": "u:r:dijun_sidecar_init:s0",
        },
    ]
})

BASE_VENDOR_ROWS = [
    ("/bin/dijun_gnss_bridge", "reg", "100755", "u:object_r:dijun_gnss_bridge_exec:s0"),
    ("/bin/dijun_vpu_bridge", "reg", "100755", "u:object_r:dijun_sidecar_exec:s0"),
]

GOOD_VENDOR_ROWS = [
    ("/bin/dijun_gnss_bridge", "reg", "100755", "u:object_r:dijun_gnss_bridge_exec:s0"),
    ("/bin/dijun_vpu_bridge", "reg", "100755", "u:object_r:dijun_sidecar_exec:s0"),
    ("/etc/sidecar/libdijun_sidecar_notrace_shim.so", "reg", "100644", "u:object_r:dijun_sidecar_file:s0"),
    ("/etc/sidecar/libdijun_sidecar_notrace_shim_sys.so", "reg", "100644", "u:object_r:dijun_sidecar_file:s0"),
]

GOOD_SIDECAR_ROWS = [
    ("/system/lib64/libdijun_sidecar_notrace_shim.so", "reg", "100644", "u:object_r:dijun_sidecar_file:s0"),
    ("/vendor/lib64/libdijun_sidecar_notrace_shim.so", "reg", "100644", "u:object_r:dijun_sidecar_file:s0"),
]


class TestVerifyErofsXattrClosureGate(unittest.TestCase):
    def setUp(self) -> None:
        self.work = _make_nvme_scratch(self._testMethodName)
        self.cil = self.work / "policy.cil"
        self.cil.write_text(SYNTH_CIL, encoding="utf-8")
        self.fc = self.work / "file_contexts"
        self.fc.write_text(SYNTH_FC, encoding="utf-8")
        self.cfg_dir = self.work / "init_cfgs"
        self.cfg_dir.mkdir(parents=True, exist_ok=True)
        (self.cfg_dir / "init.dijun.test.cfg").write_text(SYNTH_CFG, encoding="utf-8")
        self.base_vendor = _write_plain_tsv(self.work / "base_vendor.tsv", BASE_VENDOR_ROWS)
        self.base_sidecar = _write_plain_tsv(self.work / "base_sidecar.tsv", GOOD_SIDECAR_ROWS)

    def tearDown(self) -> None:
        shutil.rmtree(self.work, ignore_errors=True)

    def _run_cli(self, extra_args: list[str]) -> tuple[int, dict | None, str, str]:
        jout = self.work / "report.json"
        cmd = [
            sys.executable, "-B", str(TOOL_PATH),
            "--cil", str(self.cil),
            "--engine", "cil",
            "--file-contexts", str(self.fc),
            "--init-cfg-dir", str(self.cfg_dir),
            "--work-dir", str(self.work / "scratch"),
            "--json-out", str(jout),
            *extra_args,
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        rep = json.loads(jout.read_text(encoding="utf-8")) if jout.is_file() else None
        return r.returncode, rep, r.stdout, r.stderr

    def test_positive_all_gates_pass(self) -> None:
        tv = _write_plain_tsv(self.work / "tgt_vendor.tsv", GOOD_VENDOR_ROWS)
        ts = _write_plain_tsv(self.work / "tgt_sidecar.tsv", GOOD_SIDECAR_ROWS)
        rc, rep, out, err = self._run_cli([
            "--baseline", f"vendor_b:{self.base_vendor}",
            "--baseline", f"sidecar_m4_unified:{self.base_sidecar}",
            "--vendor-tsv", str(tv),
            "--sidecar-tsv", str(ts),
        ])
        self.assertEqual(rc, 0, msg=f"stdout={out}\nstderr={err}")
        assert rep is not None
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["violation_count"], 0)
        self.assertEqual(rep["stats"]["x4_vendor_services_checked"], 2)
        self.assertEqual(rep["stats"]["x4_non_vendor_skipped"], 1)

    def test_positive_hex_tsv_and_symlink_resolution(self) -> None:
        tv = _write_hex_tsv(self.work / "tgt_vendor_hex.tsv", [
            ("/bin/dijun_gnss_bridge", "reg", "100755", "u:object_r:dijun_gnss_bridge_exec:s0", "-"),
            ("/bin/dijun_vpu_real", "reg", "100755", "u:object_r:dijun_sidecar_exec:s0", "-"),
            ("/bin/dijun_vpu_bridge", "lnk", "120777", "u:object_r:dijun_sidecar_exec:s0", "dijun_vpu_real"),
            ("/etc/sidecar/libdijun_sidecar_notrace_shim.so", "reg", "100644", "u:object_r:dijun_sidecar_file:s0", "-"),
            ("/etc/sidecar/libdijun_sidecar_notrace_shim_sys.so", "reg", "100644", "u:object_r:dijun_sidecar_file:s0", "-"),
        ])
        ts = _write_hex_tsv(self.work / "tgt_sidecar_hex.tsv", [
            (r[0], r[1], r[2], r[3], "-") for r in GOOD_SIDECAR_ROWS
        ])
        rc, rep, out, err = self._run_cli([
            "--baseline", f"vendor_b:{self.base_vendor}",
            "--vendor-tsv", str(tv),
            "--sidecar-tsv", str(ts),
        ])
        self.assertEqual(rc, 0, msg=f"stdout={out}\nstderr={err}")
        assert rep is not None
        self.assertTrue(rep["passed"])

    def test_negative_x1_exec_label_downgrade(self) -> None:
        bad_rows = [
            ("/bin/dijun_gnss_bridge", "reg", "100755", "u:object_r:vendor_bin_file:s0"),
            ("/bin/dijun_vpu_bridge", "reg", "100755", "u:object_r:dijun_sidecar_exec:s0"),
            ("/etc/sidecar/libdijun_sidecar_notrace_shim.so", "reg", "100644", "u:object_r:dijun_sidecar_file:s0"),
            ("/etc/sidecar/libdijun_sidecar_notrace_shim_sys.so", "reg", "100644", "u:object_r:dijun_sidecar_file:s0"),
        ]
        tv = _write_plain_tsv(self.work / "bad_x1.tsv", bad_rows)
        ts = _write_plain_tsv(self.work / "tgt_sc.tsv", GOOD_SIDECAR_ROWS)
        rc, rep, _, _ = self._run_cli([
            "--baseline", f"vendor_b:{self.base_vendor}",
            "--vendor-tsv", str(tv),
            "--sidecar-tsv", str(ts),
        ])
        self.assertEqual(rc, 1)
        assert rep is not None
        self.assertGreaterEqual(rep["violations_by_gate"]["X1"], 1)
        self.assertEqual(rep["stats"]["x1_exec_downgrades"], 1)
        # Same root defect also triggers X2 mismatch and X4 entrypoint denied
        self.assertGreaterEqual(rep["violations_by_gate"]["X2"], 1)
        self.assertGreaterEqual(rep["violations_by_gate"]["X4"], 1)

    def test_negative_x2_file_contexts_mismatch_on_added_file(self) -> None:
        rows = GOOD_VENDOR_ROWS + [
            ("/etc/sidecar/extra.bin", "reg", "100644", "u:object_r:vendor_file:s0"),
        ]
        tv = _write_plain_tsv(self.work / "bad_x2.tsv", rows)
        ts = _write_plain_tsv(self.work / "tgt_sc.tsv", GOOD_SIDECAR_ROWS)
        rc, rep, _, _ = self._run_cli([
            "--baseline", f"vendor_b:{self.base_vendor}",
            "--vendor-tsv", str(tv),
            "--sidecar-tsv", str(ts),
        ])
        self.assertEqual(rc, 1)
        assert rep is not None
        x2_vs = [v for v in rep["violations"] if v["gate"] == "X2"]
        self.assertEqual(len(x2_vs), 1)
        self.assertEqual(x2_vs[0]["path"], "/vendor/etc/sidecar/extra.bin")

    def test_negative_x3_mislabelled_and_lib64_shim(self) -> None:
        bad_vendor = [
            ("/bin/dijun_gnss_bridge", "reg", "100755", "u:object_r:dijun_gnss_bridge_exec:s0"),
            ("/bin/dijun_vpu_bridge", "reg", "100755", "u:object_r:dijun_sidecar_exec:s0"),
            ("/lib64/libdijun_sidecar_notrace_shim.so", "reg", "100644", "u:object_r:vendor_lib_file:s0"),
            ("/lib64/sidecar/libdijun_sidecar_notrace_shim_sys.so", "reg", "100644", "u:object_r:vendor_lib_file:s0"),
        ]
        bad_sidecar = [
            ("/vendor/lib64/libdijun_sidecar_notrace_shim.so", "reg", "100644", "u:object_r:vendor_lib_file:s0"),
        ]
        tv = _write_plain_tsv(self.work / "bad_x3_v.tsv", bad_vendor)
        ts = _write_plain_tsv(self.work / "bad_x3_s.tsv", bad_sidecar)
        rc, rep, _, _ = self._run_cli([
            "--baseline", f"vendor_b:{self.base_vendor}",
            "--vendor-tsv", str(tv),
            "--sidecar-tsv", str(ts),
        ])
        self.assertEqual(rc, 1)
        assert rep is not None
        codes = {v["code"] for v in rep["violations"] if v["gate"] == "X3"}
        self.assertIn("X3_SHIM_MISSING", codes)
        self.assertIn("X3_SHIM_LABEL_MISMATCH", codes)
        self.assertIn("X3_FORBIDDEN_VENDOR_LIB64_SHIM", codes)
        self.assertIn("X3_LD_PRELOAD_AV_DENIED", codes)
        self.assertIn("X3_BIND_MOUNTON_DENIED", codes)
        forb_paths = {
            v["path"] for v in rep["violations"]
            if v["code"] == "X3_FORBIDDEN_VENDOR_LIB64_SHIM"
        }
        self.assertIn("/lib64/libdijun_sidecar_notrace_shim.so", forb_paths)
        self.assertIn("/lib64/sidecar/libdijun_sidecar_notrace_shim_sys.so", forb_paths)
        sm_av = [
            v for v in rep["violations"]
            if v["code"] == "X3_LD_PRELOAD_AV_DENIED"
            and v.get("domain") == "dijun_sidecar_sm"
            and v.get("target_type") == "vendor_lib_file"
        ]
        self.assertGreaterEqual(len(sm_av), 1)

    def test_negative_x4_missing_bin_and_bad_cfg_json(self) -> None:
        (self.cfg_dir / "init.dijun.bad.cfg").write_text(
            json.dumps({
                "services": [
                    {
                        "name": "dijun_ghost_svc",
                        "path": ["/vendor/bin/does_not_exist"],
                        "secon": "u:r:dijun_gnss_bridge:s0",
                    }
                ]
            }),
            encoding="utf-8",
        )
        (self.cfg_dir / "init.dijun.corrupt.cfg").write_text("{not-json", encoding="utf-8")
        tv = _write_plain_tsv(self.work / "v.tsv", GOOD_VENDOR_ROWS)
        ts = _write_plain_tsv(self.work / "s.tsv", GOOD_SIDECAR_ROWS)
        rc, rep, _, _ = self._run_cli([
            "--baseline", f"vendor_b:{self.base_vendor}",
            "--vendor-tsv", str(tv),
            "--sidecar-tsv", str(ts),
        ])
        self.assertEqual(rc, 1)
        assert rep is not None
        x4_codes = {v["code"] for v in rep["violations"] if v["gate"] == "X4"}
        self.assertIn("X4_BIN_MISSING", x4_codes)
        self.assertIn("X4_CFG_PARSE_ERROR", x4_codes)

    def test_fail_closed_exemption_missing_reason(self) -> None:
        ex_file = self.work / "bad_ex.json"
        ex_file.write_text(json.dumps({"x1": [{"partition": "vendor_b", "path": "/bin/a"}]}), encoding="utf-8")
        tv = _write_plain_tsv(self.work / "v.tsv", GOOD_VENDOR_ROWS)
        ts = _write_plain_tsv(self.work / "s.tsv", GOOD_SIDECAR_ROWS)
        rc, _, _, err = self._run_cli([
            "--vendor-tsv", str(tv),
            "--sidecar-tsv", str(ts),
            "--exemptions", str(ex_file),
        ])
        self.assertEqual(rc, 2)
        self.assertIn("reason", err)

    def test_fail_closed_rejects_tmp_work_dir(self) -> None:
        tv = _write_plain_tsv(self.work / "v.tsv", GOOD_VENDOR_ROWS)
        ts = _write_plain_tsv(self.work / "s.tsv", GOOD_SIDECAR_ROWS)
        r = subprocess.run(
            [
                sys.executable, "-B", str(TOOL_PATH),
                "--cil", str(self.cil),
                "--engine", "cil",
                "--file-contexts", str(self.fc),
                "--init-cfg-dir", str(self.cfg_dir),
                "--work-dir", "/tmp/should_reject",
                "--vendor-tsv", str(tv),
                "--sidecar-tsv", str(ts),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 2)
        self.assertIn("/tmp", r.stderr)

    def test_cil_and_typealias_expansion(self) -> None:
        db = gate.CilPolicyDb([self.cil])
        ex, av = db.query_batch(
            {"dijun_sidecar_cam", "vendor_lib_file", "dijun_sidecar_init"},
            {
                ("dijun_sidecar_cam", "dijun_sidecar_file", "file", "execute"),
                ("dijun_sidecar_sm", "vendor_lib_file", "file", "open"),
                ("dijun_sidecar_init", "dijun_sidecar_exec", "file", "entrypoint"),
                ("dijun_sidecar_sm", "dijun_sidecar_exec", "file", "getattr"),
                ("dijun_sidecar_init", "dijun_sidecar_exec", "file", "getattr"),
            },
        )
        self.assertTrue(ex["dijun_sidecar_cam"])
        self.assertTrue(ex["vendor_lib_file"])
        self.assertTrue(av[("dijun_sidecar_cam", "dijun_sidecar_file", "file", "execute")])
        self.assertFalse(av[("dijun_sidecar_sm", "vendor_lib_file", "file", "open")])
        self.assertTrue(av[("dijun_sidecar_init", "dijun_sidecar_exec", "file", "entrypoint")])
        self.assertTrue(av[("dijun_sidecar_sm", "dijun_sidecar_exec", "file", "getattr")])
        self.assertFalse(av[("dijun_sidecar_init", "dijun_sidecar_exec", "file", "getattr")])

    def test_file_contexts_specificity_beats_trailing_wildcard(self) -> None:
        fc_path = self.work / "unordered_fc"
        fc_path.write_text(
            "/vendor/bin/dijun_gnss_bridge u:object_r:dijun_gnss_bridge_exec:s0\n"
            "/vendor/etc/sidecar(/.*)? u:object_r:dijun_sidecar_file:s0\n"
            "/vendor/bin/dijun_.* u:object_r:dijun_sidecar_exec:s0\n"
            "/vendor(/.*)? -- u:object_r:vendor_file:s0\n",
            encoding="utf-8",
        )
        rules = gate.load_file_contexts(fc_path)
        ctx_bin, pat_bin, gen_bin = gate.lookup_file_context(rules, "/vendor/bin/dijun_gnss_bridge", "reg")
        self.assertEqual(ctx_bin, "u:object_r:dijun_gnss_bridge_exec:s0")
        self.assertEqual(pat_bin, "/vendor/bin/dijun_gnss_bridge")
        self.assertFalse(gen_bin)
        ctx_rx, pat_rx, gen_rx = gate.lookup_file_context(rules, "/vendor/bin/dijun_custom_helper", "reg")
        self.assertEqual(ctx_rx, "u:object_r:dijun_sidecar_exec:s0")
        self.assertEqual(pat_rx, "/vendor/bin/dijun_.*")
        self.assertFalse(gen_rx)
        ctx_sc, _, gen_sc = gate.lookup_file_context(rules, "/vendor/etc/sidecar/foo.so", "reg")
        self.assertEqual(ctx_sc, "u:object_r:dijun_sidecar_file:s0")
        self.assertFalse(gen_sc)
        ctx_fb, _, gen_fb = gate.lookup_file_context(rules, "/vendor/misc/unknown.dat", "reg")
        self.assertEqual(ctx_fb, "u:object_r:vendor_file:s0")
        self.assertTrue(gen_fb)

    def test_negative_x1_generic_baseline_becomes_missing_or_unlabeled(self) -> None:
        base_rows = BASE_VENDOR_ROWS + [
            ("/etc/gen_a.conf", "reg", "100644", "u:object_r:vendor_file:s0"),
            ("/etc/gen_b.conf", "reg", "100644", "u:object_r:vendor_file:s0"),
        ]
        tgt_rows = GOOD_VENDOR_ROWS + [
            ("/etc/gen_a.conf", "reg", "100644", "-"),
            ("/etc/gen_b.conf", "reg", "100644", "u:object_r:unlabeled:s0"),
        ]
        bv = _write_plain_tsv(self.work / "bv_gen.tsv", base_rows)
        tv = _write_plain_tsv(self.work / "tv_gen_bad.tsv", tgt_rows)
        ts = _write_plain_tsv(self.work / "ts_gen_ok.tsv", GOOD_SIDECAR_ROWS)
        rc, rep, _, _ = self._run_cli([
            "--baseline", f"vendor_b:{bv}",
            "--vendor-tsv", str(tv),
            "--sidecar-tsv", str(ts),
        ])
        self.assertEqual(rc, 1)
        assert rep is not None
        x1_bad = {v["path"] for v in rep["violations"] if v["code"] == "X1_MISSING_OR_UNLABELED"}
        x2_bad = {v["path"] for v in rep["violations"] if v["code"] == "X2_MISSING_OR_UNLABELED"}
        self.assertEqual(x1_bad, {"/etc/gen_a.conf", "/etc/gen_b.conf"})
        self.assertEqual(x2_bad, {"/vendor/etc/gen_a.conf", "/vendor/etc/gen_b.conf"})

    def test_negative_x2_added_file_missing_or_unlabeled(self) -> None:
        tgt_rows = GOOD_VENDOR_ROWS + [
            ("/etc/new_missing.conf", "reg", "100644", "-"),
            ("/etc/new_unlabeled.conf", "reg", "100644", "u:object_r:unlabeled:s0"),
        ]
        tv = _write_plain_tsv(self.work / "tv_new_bad.tsv", tgt_rows)
        ts = _write_plain_tsv(self.work / "ts_new_ok.tsv", GOOD_SIDECAR_ROWS)
        rc, rep, _, _ = self._run_cli([
            "--baseline", f"vendor_b:{self.base_vendor}",
            "--vendor-tsv", str(tv),
            "--sidecar-tsv", str(ts),
        ])
        self.assertEqual(rc, 1)
        assert rep is not None
        x2_bad = {v["path"] for v in rep["violations"] if v["code"] == "X2_MISSING_OR_UNLABELED"}
        self.assertEqual(x2_bad, {"/vendor/etc/new_missing.conf", "/vendor/etc/new_unlabeled.conf"})

    def test_negative_x4_empty_cfg_dir_fails_closed(self) -> None:
        empty_dir = self.work / "empty_cfgs"
        empty_dir.mkdir(parents=True, exist_ok=True)
        tv = _write_plain_tsv(self.work / "v_empty_cfg.tsv", GOOD_VENDOR_ROWS)
        ts = _write_plain_tsv(self.work / "s_empty_cfg.tsv", GOOD_SIDECAR_ROWS)
        jout = self.work / "empty_cfg_report.json"
        r = subprocess.run(
            [
                sys.executable, "-B", str(TOOL_PATH),
                "--cil", str(self.cil),
                "--engine", "cil",
                "--file-contexts", str(self.fc),
                "--init-cfg-dir", str(empty_dir),
                "--work-dir", str(self.work / "scratch_empty_cfg"),
                "--json-out", str(jout),
                "--vendor-tsv", str(tv),
                "--sidecar-tsv", str(ts),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 1)
        rep = json.loads(jout.read_text(encoding="utf-8"))
        x4_codes = {v["code"] for v in rep["violations"] if v["gate"] == "X4"}
        self.assertIn("X4_NO_CFGS_FOUND", x4_codes)

    def test_fail_closed_rejects_tmp_json_out(self) -> None:
        tv = _write_plain_tsv(self.work / "v_jout.tsv", GOOD_VENDOR_ROWS)
        ts = _write_plain_tsv(self.work / "s_jout.tsv", GOOD_SIDECAR_ROWS)
        for bad_out in ("/tmp/should_reject_xattr_gate.json", "/dev/shm/should_reject_xattr_gate.json"):
            r = subprocess.run(
                [
                    sys.executable, "-B", str(TOOL_PATH),
                    "--cil", str(self.cil),
                    "--engine", "cil",
                    "--file-contexts", str(self.fc),
                    "--init-cfg-dir", str(self.cfg_dir),
                    "--work-dir", str(self.work / "scratch_jout"),
                    "--json-out", bad_out,
                    "--vendor-tsv", str(tv),
                    "--sidecar-tsv", str(ts),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 2)
            self.assertIn("--json-out", r.stderr)
            self.assertFalse(Path(bad_out).exists())


if __name__ == "__main__":
    unittest.main()
