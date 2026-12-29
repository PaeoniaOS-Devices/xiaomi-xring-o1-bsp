#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline static, math, negative-mutation, and mock-exec tests for b000044 R5
order:0 warn_alloc fix (16 GiB RAM VM watermarks in dijun_kernel_tuner.c and
dijun_opt4_v331_tune_ae.sh).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
TUNER_C = BSP_ROOT / "bsp/perf-standby/kernel-tuner/dijun_kernel_tuner.c"
TUNE_AE = BSP_ROOT / "bsp/perf-standby/scripts/dijun_opt4_v331_tune_ae.sh"

RAM_TOTAL_KB = 16 * 1024 * 1024  # 16 GiB
R5_FAILING_MIN_KB = 22528        # FORENSICS_B000044_R5_LIVE.md:63-66

EXPECTED_VM = {
    "min_free_kbytes": 32768,
    "extra_free_kbytes": 65536,
    "watermark_scale_factor": 60,
    "watermark_boost_factor": 0,
}


def validate_vm_watermarks_16gb(params: dict[str, int]) -> list[str]:
    errs: list[str] = []
    min_kb = params.get("min_free_kbytes", -1)
    extra_kb = params.get("extra_free_kbytes", -1)
    scale = params.get("watermark_scale_factor", -1)
    boost = params.get("watermark_boost_factor", -1)

    if min_kb <= R5_FAILING_MIN_KB:
        errs.append(f"min_free_kbytes={min_kb} must exceed b000044 R5 failing min {R5_FAILING_MIN_KB}")
    if min_kb > 65536:
        errs.append(f"min_free_kbytes={min_kb} over-reserves atomic/emergency RAM (>64 MiB)")
    if extra_kb < 32768 or extra_kb > 131072:
        errs.append(f"extra_free_kbytes={extra_kb} outside 32..128 MiB safe window for 16 GiB")
    if scale < 40 or scale > 100:
        errs.append(f"watermark_scale_factor={scale} outside 40..100 (0.4%..1.0%) safe window")
    if boost != 0:
        errs.append(f"watermark_boost_factor={boost} must stay 0 to prevent anti-fragmentation bursts")

    # Model Linux 6.18 __setup_per_zone_wmarks on 16 GiB (~15.5 GiB managed Normal zone)
    managed_kb = int(RAM_TOTAL_KB * 0.968)
    step_kb = max(min_kb // 4, (managed_kb * scale) // 10000)
    low_kb = min_kb + step_kb + extra_kb
    high_kb = min_kb + 2 * step_kb + extra_kb

    if low_kb < 128 * 1024:
        errs.append(f"computed low watermark {low_kb} kB < 128 MiB (kswapd wakes too late)")
    if high_kb > int(RAM_TOTAL_KB * 0.025):
        errs.append(f"computed high watermark {high_kb} kB exceeds 2.5% of 16 GiB RAM (over-reserve)")
    return errs


def extract_c_vm_targets(src: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for key in EXPECTED_VM:
        m = re.search(
            rf'"/proc/sys/vm/{re.escape(key)}"\s*,\s*"(\d+)"\s*,\s*"(\d+)"\s*,\s*(\d+)',
            src,
        )
        if not m:
            raise AssertionError(f"Missing /proc/sys/vm/{key} in dijun_kernel_tuner.c")
        vals = {int(m.group(1)), int(m.group(2)), int(m.group(3))}
        if len(vals) != 1:
            raise AssertionError(f"Inconsistent tuple for {key}: {m.groups()}")
        out[key] = int(m.group(1))
    return out


def extract_sh_vm_targets(src: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for key in EXPECTED_VM:
        m = re.search(
            rf'ae_write_node\s+"/proc/sys/vm/{re.escape(key)}"\s+"(\d+)"',
            src,
        )
        if not m:
            raise AssertionError(f"Missing ae_write_node /proc/sys/vm/{key} in dijun_opt4_v331_tune_ae.sh")
        out[key] = int(m.group(1))
    return out


class TestP2VmWatermarks16GB(unittest.TestCase):
    def test_01_static_parity_and_math_bounds(self) -> None:
        c_raw = TUNER_C.read_text(encoding="utf-8")
        sh_raw = TUNE_AE.read_text(encoding="utf-8")
        self.assertNotIn("\u00b7", c_raw)
        self.assertNotIn("\u00b7", sh_raw)
        c_vals = extract_c_vm_targets(c_raw)
        sh_vals = extract_sh_vm_targets(sh_raw)
        self.assertEqual(c_vals, EXPECTED_VM)
        self.assertEqual(sh_vals, EXPECTED_VM)
        self.assertEqual(validate_vm_watermarks_16gb(c_vals), [])

    def test_02_negative_mutations_caught(self) -> None:
        bad1 = dict(EXPECTED_VM, min_free_kbytes=22528)
        self.assertTrue(validate_vm_watermarks_16gb(bad1))
        bad2 = dict(EXPECTED_VM, extra_free_kbytes=524288)
        self.assertTrue(validate_vm_watermarks_16gb(bad2))
        bad3 = dict(EXPECTED_VM, watermark_scale_factor=10)
        self.assertTrue(validate_vm_watermarks_16gb(bad3))
        bad4 = dict(EXPECTED_VM, watermark_scale_factor=300)
        self.assertTrue(validate_vm_watermarks_16gb(bad4))
        bad5 = dict(EXPECTED_VM, watermark_boost_factor=15000)
        self.assertTrue(validate_vm_watermarks_16gb(bad5))

    def test_03_tune_ae_selftest_and_mock_exec(self) -> None:
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="p2_vm_wm_", dir=str(tmp_base)) as td:
            res = subprocess.run(
                ["sh", str(TUNE_AE), "--self-test", td],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("OPT4_V331_TUNE_AE_SELFTEST_PASS", res.stdout)
            for k, v in EXPECTED_VM.items():
                got = (Path(td) / "proc/sys/vm" / k).read_text(encoding="utf-8").strip()
                self.assertEqual(got, str(v), f"tune_ae self-test mismatch on {k}")

    def test_04_kernel_tuner_c_host_exec(self) -> None:
        cc = shutil.which("clang") or shutil.which("gcc")
        self.assertIsNotNone(cc, "Need host C compiler for dijun_kernel_tuner test")
        tmp_base = BSP_ROOT.parent.parent / ".build_tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="p2_ktuner_", dir=str(tmp_base)) as td:
            tdir = Path(td)
            harness = tdir / "test_kt_vm.c"
            harness.write_text(
                f'''#define DIJUN_KERNEL_TUNER_TEST 1
#include "{TUNER_C}"
#include <assert.h>
#include <stdio.h>
#include <sys/stat.h>

static void wfile(const char *root, const char *rel, const char *val) {{
    char p[PATH_MAX];
    snprintf(p, sizeof(p), "%s%s", root, rel);
    FILE *f = fopen(p, "w");
    assert(f != NULL);
    fputs(val, f);
    fclose(f);
}}

static void check_i64(const char *root, const char *rel, int64_t exp) {{
    char p[PATH_MAX], b[64];
    int64_t got = -1;
    snprintf(p, sizeof(p), "%s%s", root, rel);
    assert(read_trimmed(p, b, sizeof(b)) == 0);
    assert(parse_any_int64(b, &got));
    assert(got == exp);
}}

int main(int argc, char **argv) {{
    assert(argc == 2);
    const char *r = argv[1];
    wfile(r, "/sys/kernel/mm/lru_gen/enabled", "0\\n");
    wfile(r, "/sys/kernel/mm/lru_gen/min_ttl_ms", "0\\n");
    wfile(r, "/proc/sys/vm/swappiness", "60\\n");
    wfile(r, "/proc/sys/vm/page-cluster", "3\\n");
    wfile(r, "/proc/sys/vm/min_free_kbytes", "22528\\n");
    wfile(r, "/proc/sys/vm/extra_free_kbytes", "0\\n");
    wfile(r, "/proc/sys/vm/watermark_scale_factor", "10\\n");
    wfile(r, "/proc/sys/vm/watermark_boost_factor", "15000\\n");
    wfile(r, "/proc/sys/net/core/default_qdisc", "pfifo_fast\\n");
    wfile(r, "/proc/sys/net/ipv4/tcp_congestion_control", "cubic\\n");
    wfile(r, "/sys/module/sch_cake/initstate", "live\\n");
    tuner_report_t rep;
    int rc = dijun_kernel_tuner_run(r, true, false, DEFAULT_ZRAM_BYTES, NULL, false, &rep);
    assert(rc == 0 && rep.mismatches == 0);
    check_i64(r, "/proc/sys/vm/min_free_kbytes", 32768);
    check_i64(r, "/proc/sys/vm/extra_free_kbytes", 65536);
    check_i64(r, "/proc/sys/vm/watermark_scale_factor", 60);
    check_i64(r, "/proc/sys/vm/watermark_boost_factor", 0);
    rc = dijun_kernel_tuner_run(r, false, false, DEFAULT_ZRAM_BYTES, NULL, false, &rep);
    assert(rc == 0 && rep.mismatches == 0);
    printf("KTUNER_VM_16GB_PASS checked=%d\\n", rep.total_checked);
    return 0;
}}
''',
                encoding="utf-8",
            )
            mock = tdir / "mock"
            for sub in (
                "sys/kernel/mm/lru_gen",
                "proc/sys/vm",
                "proc/sys/net/core",
                "proc/sys/net/ipv4",
                "sys/module/sch_cake",
            ):
                (mock / sub).mkdir(parents=True, exist_ok=True)
            bin_p = tdir / "test_kt_vm"
            subprocess.run(
                [cc, "-O2", "-Wall", "-Wextra", "-Werror", str(harness), "-o", str(bin_p)],
                check=True,
            )
            out = subprocess.check_output([str(bin_p), str(mock)], text=True)
            self.assertIn("KTUNER_VM_16GB_PASS", out)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestP2VmWatermarks16GB)
    res = unittest.TextTestRunner(verbosity=2).run(suite)
    if not res.wasSuccessful():
        raise SystemExit(1)
    print(f"TEST_P2_VM_WATERMARKS_16GB=PASS tests={res.testsRun}")
