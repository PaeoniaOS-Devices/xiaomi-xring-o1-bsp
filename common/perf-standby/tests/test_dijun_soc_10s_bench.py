#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Poisoned-PATH host unit tests for dijun_soc_10s_bench.sh (#10S XRING O1 silicon benchmark)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

BSP_ROOT = Path(__file__).resolve().parents[3]
BENCH_SH = BSP_ROOT / "bsp/perf-standby/scripts/dijun_soc_10s_bench.sh"


def write_f(p: Path, txt: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(txt, encoding="utf-8")


def build_healthy_sysroot(sr: Path) -> None:
    # 1. 4 CPU clusters + cpuidle + /proc/modules
    for pol, cmin, cmax in [(0, 334230, 1795200), (2, 417790, 1891200), (4, 691200, 3398400), (8, 806400, 3897600)]:
        d = sr / f"sys/devices/system/cpu/cpufreq/policy{pol}"
        write_f(d / "cpuinfo_min_freq", f"{cmin}\n")
        write_f(d / "cpuinfo_max_freq", f"{cmax}\n")
        write_f(d / "scaling_min_freq", f"{cmin}\n")
        write_f(d / "scaling_max_freq", f"{cmax}\n")
        write_f(d / "scaling_governor", "xres\n")
    for s in range(3):
        (sr / f"sys/devices/system/cpu/cpu0/cpuidle/state{s}").mkdir(parents=True, exist_ok=True)
    write_f(
        sr / "proc/modules",
        "xr_cpuidle 98720 0 - Live 0x0\n"
        "xring_mpam 74352 0 - Live 0x0\n"
        "xring_amu 28840 0 - Live 0x0\n"
        "dsu_pmu 28904 0 - Live 0x0\n"
        "os_cpu_qi 334944 0 - Live 0x0\n"
        "os_cpu_qs 118280 0 - Live 0x0\n",
    )

    # 2. DDR 9600M + L3 powersave
    write_f(sr / "sys/class/devfreq/ddr_devfreq/governor", "powersave\n")
    write_f(sr / "sys/class/devfreq/ddr_devfreq/available_frequencies", "836000000 2750000000 9600000000\n")
    write_f(sr / "sys/class/devfreq/ddr_devfreq/cur_freq", "2750000000\n")
    write_f(sr / "sys/class/devfreq/ddr_devfreq/max_freq", "9600000000\n")
    write_f(sr / "sys/class/devfreq/l3_devfreq/governor", "powersave\n")
    write_f(sr / "sys/class/devfreq/l3_devfreq/cur_freq", "1200000000\n")

    # 3. GPU Mali-G925 1392MHz + gpu_engine.conf auto_fallback=0 + mali0 + mali_cl.sock
    write_f(sr / "sys/class/devfreq/gpufreq/available_frequencies", "52225000 208900000 1392000000\n")
    write_f(sr / "sys/class/devfreq/gpufreq/max_freq", "1392000000\n")
    write_f(sr / "sys/class/devfreq/gpufreq/cur_freq", "1392000000\n")
    write_f(sr / "vendor/etc/dijun/gpu_engine.conf", "engine=mali\nauto_fallback=0\n")
    write_f(sr / "data/vendor/dijun/gpu_engine.conf", "engine=mali\nauto_fallback=0\n")
    write_f(sr / "dev/mali0", "")
    write_f(sr / "dev/unix/socket/dijun/mali_cl.sock", "")

    # 4. NPU VIP9000 1200MHz + 8 /dev nodes
    for nd in ("hpc-cdev", "hpc-rpmsg", "hpc-heap", "hpc-aon", "hpc-mitee-crypto", "ocm-buf", "npu_freq_qos_min", "npu_freq_qos_max"):
        write_f(sr / f"dev/{nd}", "")
    write_f(sr / "sys/class/devfreq/npu_freq/available_frequencies", "177000000 355000000 538000000 855000000 1200000000\n")
    write_f(sr / "sys/class/devfreq/npu_freq/max_freq", "1200000000\n")

    # 5. UFS 4.1 FBO 2.0 + userdata symlink
    (sr / "dev/block/by-name").mkdir(parents=True, exist_ok=True)
    os.symlink("/dev/block/sdd86", sr / "dev/block/by-name/userdata")
    write_f(sr / "sys/block/sdd/queue/scheduler", "mq-deadline [kyber] none\n")
    write_f(sr / "sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_support", "1\n")
    write_f(sr / "sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_version", "0200\n")
    (sr / "data/local/tmp").mkdir(parents=True, exist_ok=True)

    # 6. 40 thermal_zone* + 34 cooling_device* = 74
    for i in range(40):
        write_f(sr / f"sys/class/thermal/thermal_zone{i}/temp", f"{24000 + i * 250}\n")
    for i in range(34):
        (sr / f"sys/class/thermal/cooling_device{i}").mkdir(parents=True, exist_ok=True)


def make_poison_env(tdp: Path) -> tuple[dict[str, str], Path]:
    poison = tdp / "poison"
    poison.mkdir(exist_ok=True)
    plog = tdp / "poison.log"
    for tool in ("adb", "hdc", "fastboot", "tr", "awk", "sed", "perl", "python3"):
        tp = poison / tool
        tp.write_text(f"#!/bin/sh\necho {tool} >> '{plog}'\nexit 99\n", encoding="utf-8")
        tp.chmod(0o755)
    return {"PATH": f"{poison}:/usr/bin:/bin", "LC_ALL": "C"}, plog


def test_static_hygiene() -> None:
    txt = BENCH_SH.read_text(encoding="utf-8")
    assert "\u00b7" not in txt, "U+00B7 in dijun_soc_10s_bench.sh"
    assert txt.startswith("#!/bin/sh\n")
    subprocess.run(["sh", "-n", str(BENCH_SH)], check=True)
    subprocess.run(["bash", "--posix", "-n", str(BENCH_SH)], check=True)
    code = "\n".join(ln for ln in txt.splitlines() if not ln.lstrip().startswith("#"))
    for pat, lbl in (
        (r"\brm\s+-[a-zA-Z]*rf", "recursive-remove"),
        (r"(?:^|[;&|]\s*)local\s+", "bash local"),
        (r"(?:^|[;&|]\s*)\[\[\s", "bash [["),
        (r"\b(awk|sed|tr|perl)\b", "awk/sed/tr/perl"),
        (r"grep\b[^\n]*\\\|", "grep \\|"),
        (r"<<\s*['\"]?EOF", "<<EOF"),
        (r"\b(adb|hdc|fastboot)\b", "device cli"),
    ):
        assert not re.search(pat, code, re.M), f"Forbidden {lbl} in dijun_soc_10s_bench.sh"


def main() -> int:
    test_static_hygiene()
    with tempfile.TemporaryDirectory(prefix="dijun_10s_bench_ut_") as td:
        tdp = Path(td)
        env, plog = make_poison_env(tdp)

        # 1. Healthy full-silicon PASS (read-only + JSON)
        sr1 = tdp / "healthy"
        build_healthy_sysroot(sr1)
        r1 = subprocess.run(
            ["sh", str(BENCH_SH), "--sysroot", str(sr1), "--read-only", "--json"],
            env=env, capture_output=True, text=True,
        )
        assert r1.returncode == 0, f"Healthy PASS failed: {r1.stdout}\n{r1.stderr}"
        assert "DIJUN_SOC_10S_BENCH_SUMMARY status=PASS fails=0" in r1.stdout
        jline = [ln for ln in r1.stdout.splitlines() if ln.startswith("{")][0]
        jdoc = json.loads(jline)
        assert jdoc["status"] == "PASS" and jdoc["cpu_clusters_ok"] == 4 and jdoc["cpu_xres_ok"] == 4
        assert jdoc["ddr_gov"] == "powersave" and jdoc["l3_gov"] == "powersave"
        assert jdoc["npu_nodes"] == 8 and jdoc["npu_peak"] == 1200000000 and jdoc["thermal_total"] == 74
        assert jdoc["io_probe"] == "skipped_read_only"

        # 2. Healthy with bounded non-destructive sequential + 4K random I/O probe
        r1b = subprocess.run(
            ["sh", str(BENCH_SH), "--sysroot", str(sr1)],
            env=env, capture_output=True, text=True,
        )
        assert r1b.returncode == 0, f"Healthy IO probe failed: {r1b.stdout}\n{r1b.stderr}"
        assert "io=ok_4m_seq_and_4k_rand_rw" in r1b.stdout
        assert "rand_4k_16off_rw=ok" in r1b.stdout
        # Verify probe file was cleaned up
        assert not list((sr1 / "data/local/tmp").glob(".dijun_10s_io_probe.*"))

        # 2b. Real-silicon block-node userdata (NO symlink!) + sda(4M)/sdb(4M)/sdc(1T PARTNAME=userdata)
        #     + malformed thermal temps ("12-34", "-08") + no-trailing-newline gpu_engine.conf + spaces in sysroot
        sr_blk = tdp / "real silicon block"
        build_healthy_sysroot(sr_blk)
        (sr_blk / "dev/block/by-name/userdata").unlink()
        write_f(sr_blk / "dev/block/by-name/userdata", "")  # non-symlink placeholder like live brw node
        for dn, sz in (("sda", "8192"), ("sdb", "8192"), ("sdc", "2065874944")):
            write_f(sr_blk / f"sys/block/{dn}/size", f"{sz}\n")
            write_f(sr_blk / f"sys/block/{dn}/queue/scheduler", "mq-deadline [kyber] none\n")
        write_f(sr_blk / "sys/block/sdc/sdc86/uevent", "MAJOR=259\nMINOR=70\nDEVNAME=sdc86\nPARTNAME=userdata\n")
        write_f(sr_blk / "sys/class/thermal/thermal_zone0/temp", "12-34\n")
        write_f(sr_blk / "sys/class/thermal/thermal_zone1/temp", "-08\n")
        (sr_blk / "vendor/etc/dijun/gpu_engine.conf").write_text("engine=mali\nauto_fallback=0", encoding="utf-8")
        write_f(sr_blk / "sys/devices/system/cpu/cpufreq/policy0/scaling_governor", "schedutil\n")
        r_blk = subprocess.run(
            ["sh", str(BENCH_SH), "--sysroot", str(sr_blk), "--read-only", "--json"],
            env=env, capture_output=True, text=True,
        )
        assert r_blk.returncode == 0, f"Block-node/malformed-temp test failed: {r_blk.stdout}\n{r_blk.stderr}"
        jblk = json.loads([ln for ln in r_blk.stdout.splitlines() if ln.startswith("{")][0])
        assert jblk["ufs_disk"] == "sdc", f"Expected ufs_disk=sdc, got {jblk['ufs_disk']}"
        assert jblk["cpu_xres_ok"] == 3 and "CHECK_WARN domain=cpu_xres_gov" in r_blk.stdout

        # 3. Negative: l3_devfreq=simple_ondemand + NPU throttled 177MHz -> MUST FAIL!
        sr2 = tdp / "bad_l3"
        build_healthy_sysroot(sr2)
        write_f(sr2 / "sys/class/devfreq/l3_devfreq/governor", "simple_ondemand\n")
        write_f(sr2 / "sys/class/devfreq/npu_freq/available_frequencies", "177000000 355000000\n")
        write_f(sr2 / "sys/class/devfreq/npu_freq/max_freq", "177000000\n")
        r2 = subprocess.run(["sh", str(BENCH_SH), "--sysroot", str(sr2), "--read-only"], env=env, capture_output=True, text=True)
        assert r2.returncode != 0 and "CHECK_FAIL domain=l3_devfreq_gov" in r2.stdout
        assert "CHECK_FAIL domain=npu_vip9000_freq" in r2.stdout

        # 4. Negative: ddr_devfreq=simple_ondemand + auto_fallback=1 + DDR throttled 4800MHz -> MUST FAIL!
        sr3 = tdp / "bad_ddr_gpu"
        build_healthy_sysroot(sr3)
        write_f(sr3 / "sys/class/devfreq/ddr_devfreq/governor", "simple_ondemand\n")
        write_f(sr3 / "sys/class/devfreq/ddr_devfreq/available_frequencies", "836000000 4800000000\n")
        write_f(sr3 / "vendor/etc/dijun/gpu_engine.conf", "engine=mali\nauto_fallback=1\n")
        r3 = subprocess.run(["sh", str(BENCH_SH), "--sysroot", str(sr3), "--read-only"], env=env, capture_output=True, text=True)
        assert r3.returncode != 0
        assert "CHECK_FAIL domain=ddr_devfreq_gov" in r3.stdout
        assert "CHECK_FAIL domain=ddr_freq" in r3.stdout
        assert "CHECK_FAIL domain=gpu_zero_panvk" in r3.stdout

        # 5. Negative: FIFO & outside symlink injection -> non-blocking & rejected safely!
        sr4 = tdp / "bad_fifo_sym"
        build_healthy_sysroot(sr4)
        (sr4 / "sys/class/devfreq/l3_devfreq/governor").unlink()
        os.mkfifo(sr4 / "sys/class/devfreq/l3_devfreq/governor")
        outside = tdp / "outside_secret"
        outside.write_text("auto_fallback=0\n", encoding="utf-8")
        (sr4 / "vendor/etc/dijun/gpu_engine.conf").unlink()
        os.symlink(outside, sr4 / "vendor/etc/dijun/gpu_engine.conf")
        (sr4 / "dev/hpc-cdev").unlink()
        r4 = subprocess.run(["sh", str(BENCH_SH), "--sysroot", str(sr4), "--read-only"], env=env, capture_output=True, text=True, timeout=10)
        assert r4.returncode != 0
        assert "CHECK_FAIL domain=npu_vip9000" in r4.stdout

        # 6. Explicit 32-bit signed mksh overflow regression & boundary suite (#114 P0 fix):
        #    Verify NO shell numeric comparison operand ever exceeds INT32_MAX (2147483647) or has
        #    octal leading-zero traps (08/09) under `bash -x`, plus exact 9600000000 / 9599999999 /
        #    2133000000 / 4294967296 / 2TB UFS sector size / --io-probe / unreadable thermal_zone39!
        sr6 = tdp / "mksh32_boundary"
        build_healthy_sysroot(sr6)
        write_f(
            sr6 / "sys/class/devfreq/ddr_devfreq/available_frequencies",
            "836000000 1010065408 2133000000 2147483647 2147483648 4294967296 9599999999 9600000000\n",
        )
        write_f(sr6 / "sys/class/devfreq/ddr_devfreq/max_freq", "9600000000\n")
        write_f(sr6 / "sys/class/thermal/thermal_zone39/temp", "")
        # Also exercise >INT32_MAX UFS block size fallback (e.g. 2TB = 4294967296 sectors)
        (sr6 / "dev/block/by-name/userdata").unlink()
        write_f(sr6 / "sys/block/sda/size", "8192\n")
        write_f(sr6 / "sys/block/sda/queue/scheduler", "mq-deadline [kyber] none\n")
        write_f(sr6 / "sys/block/sdc/size", "4294967296\n")
        write_f(sr6 / "sys/block/sdc/queue/scheduler", "mq-deadline [kyber] none\n")
        write_f(sr6 / "sys/block/sdd/size", "2133000000\n")
        write_f(sr6 / "sys/block/sdd/queue/scheduler", "mq-deadline [kyber] none\n")

        # 6a. Run with --read-only --io-probe --json under normal sh -> must honor --io-probe & zero stderr
        r6_io = subprocess.run(
            ["sh", str(BENCH_SH), "--sysroot", str(sr6), "--read-only", "--io-probe", "--json"],
            env=env, capture_output=True, text=True,
        )
        assert r6_io.returncode == 0, f"mksh32 --io-probe failed: {r6_io.stdout}\n{r6_io.stderr}"
        assert r6_io.stderr == "", f"Unexpected stderr on unreadable thermal_zone39: {r6_io.stderr!r}"
        j6 = json.loads([ln for ln in r6_io.stdout.splitlines() if ln.startswith("{")][0])
        assert j6["ddr_peak"] == 9600000000, f"Expected ddr_peak=9600000000, got {j6['ddr_peak']}"
        assert j6["ufs_disk"] == "sdc", f"Expected 4294967296-sector sdc, got {j6['ufs_disk']}"
        assert j6["io_probe"] == "ok_4m_seq_and_4k_rand_rw"
        assert j6["io_seq_w_ms"] >= 0 and j6["io_seq_r_ms"] >= 0 and j6["io_rand_4k_ms"] >= 0
        assert j6["io_seq_w_mibs"] != "na" and j6["io_seq_r_mibs"] != "na"
        assert j6["io_seq_w_mibs"] != ">4096.0" and j6["io_seq_r_mibs"] != ">4096.0"
        assert j6["thermal_unreadable"] == 1

        # 6b. Run under `bash -x` and audit EVERY single [ A -gt/-ge/-lt/-le/-eq/-ne B ] operand <= 2^31-1!
        r6_tr = subprocess.run(
            ["bash", "-x", str(BENCH_SH), "--sysroot", str(sr6), "--read-only", "--json"],
            env=env, capture_output=True, text=True,
        )
        assert r6_tr.returncode == 0, f"bash -x trace failed: {r6_tr.stdout}\n{r6_tr.stderr}"
        int32_violations = []
        octal_violations = []
        matched_cmps = 0
        cmp_re = re.compile(r"(?:'\['|\[)\s+(-?\d+)\s+-(?:gt|ge|lt|le|eq|ne)\s+(-?\d+)\s+(?:'\]'|\])")
        arith_re = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*=(-?\d+)\s*$")
        for ln in r6_tr.stderr.splitlines():
            for m in cmp_re.finditer(ln):
                matched_cmps += 1
                for tok in (m.group(1), m.group(2)):
                    val = int(tok, 10)
                    if val > 2147483647 or val < -2147483648:
                        int32_violations.append((tok, ln))
                    raw = tok.lstrip("-")
                    if len(raw) > 1 and raw.startswith("0"):
                        octal_violations.append((tok, ln))
            # Also verify no arithmetic-computed shell variable (e.g. _em_ds/_em_ms/_fm_t) overflows INT32
            am = arith_re.search(ln)
            if am and any(k in ln for k in ("_em_", "_fm_", "FAIL_CNT=", "WARN_CNT=", "TZ_", "CD_", "THERM_", "PEAK_TEMP_MC=")):
                tok = am.group(1)
                val = int(tok, 10)
                if val > 2147483647 or val < -2147483648:
                    int32_violations.append((tok, ln))
        assert matched_cmps >= 20, f"Vacuous bash -x trace: only {matched_cmps} integer comparisons matched"
        assert not int32_violations, f"32-bit mksh overflow operand detected: {int32_violations[:5]}"
        assert not octal_violations, f"Octal leading-zero operand detected: {octal_violations[:5]}"

        # 6c. Exact off-by-one boundary: 9599999999 MUST FAIL ddr_freq (while 9600000000 PASSED above)!
        sr6_lo = tdp / "mksh32_9599999999"
        build_healthy_sysroot(sr6_lo)
        write_f(
            sr6_lo / "sys/class/devfreq/ddr_devfreq/available_frequencies",
            "836000000 2133000000 4294967296 9599999999\n",
        )
        write_f(sr6_lo / "sys/class/devfreq/ddr_devfreq/max_freq", "9599999999\n")
        r6_lo = subprocess.run(
            ["sh", str(BENCH_SH), "--sysroot", str(sr6_lo), "--read-only", "--json"],
            env=env, capture_output=True, text=True,
        )
        assert r6_lo.returncode != 0, f"9599999999 must FAIL ddr_freq: {r6_lo.stdout}"
        assert "CHECK_FAIL domain=ddr_freq detail=peak=9599999999" in r6_lo.stdout

        # 6d. Leading-zero / 08 / 09 chunk stress: 00009600000009 vs 00009600000008 -> picks 9600000009
        sr6_oct = tdp / "mksh32_octal_08_09"
        build_healthy_sysroot(sr6_oct)
        write_f(
            sr6_oct / "sys/class/devfreq/ddr_devfreq/available_frequencies",
            "00009600000008 00009600000009 00009600000007\n",
        )
        r6_oct = subprocess.run(
            ["sh", str(BENCH_SH), "--sysroot", str(sr6_oct), "--read-only", "--json"],
            env=env, capture_output=True, text=True,
        )
        assert r6_oct.returncode == 0, f"Octal chunk test failed: {r6_oct.stdout}\n{r6_oct.stderr}"
        j_oct = json.loads([ln for ln in r6_oct.stdout.splitlines() if ln.startswith("{")][0])
        assert j_oct["ddr_peak"] == 9600000009

        assert not plog.exists(), f"Poisoned tool invoked: {plog.read_text()}"

    print("TEST_DIJUN_SOC_10S_BENCH=PASS (poisoned_PATH=0_hits, mksh32_int32_audit=0_violations, healthy+io_probe+9600M_boundary+negatives+fifo_symlink=ALL_PASS)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
