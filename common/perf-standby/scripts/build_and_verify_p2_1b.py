#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
build_and_verify_p2_1b.py -- Full offline independent verification & deterministic
OHOS ARM64 build gate for Wave6 Track 2 P2-1B (fas-rs DVFS + Mali KINSTR_PRFCNT).

Stages:
  L1-a: Kernel UAPI byte-exact cross-check (avalon_r49p1-04eac0, MALI_USE_CSF=1)
        across 3 modes (Normal, ASan+UBSan+LSan, TSan).
  L1-b: P2-1B adversarial & integration suite (test_p2_1b_fas_prfcnt_dvfs.c)
        across 3 modes (Normal, ASan+UBSan+LSan, TSan).
  L1-c: Existing perf & thermal regression suites (zero-regression proof).
  L2:   OHOS aarch64-linux-ohos musl PIE dual-round deterministic build (R1 == R2)
        for dijun_xring_perf_daemon and dijun_mali_prfcnt_probe, plus hard ELF gate:
        BTI=1, PAC_PLT=0, autia1716=0, TPREL=0, TLSDESC=0, HOST_PATHS=0, DT_NEEDED=["libc.so"].
  L3:   Hygiene & zero-conflict audit (0 host paths, 0 middle dots, 0 BOM, 0 b000043 edits).
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HOME = Path.home()
PKG_ROOT = Path(__file__).resolve().parent.parent
BSP_ROOT = PKG_ROOT.parent.parent
PERF_DIR = PKG_ROOT / "src/perf"
THERM_DIR = PKG_ROOT / "src/thermal"
TEST_DIR = PKG_ROOT / "tests"
BSP_INC = BSP_ROOT / "bsp/include"

BUILD_ROOT = Path(
    os.environ.get("P2_1B_BUILD_DIR", str(HOME / ".cache/paeonia-tmp/p2-1b-build"))
).resolve()

CLANG_ROOT = Path(
    os.environ.get("DIJUN_OHOS_CLANG_ROOT", str(Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm")))
)
OHOS_CLANG = CLANG_ROOT / "bin/clang"
OHOS_READELF = CLANG_ROOT / "bin/llvm-readelf"
OHOS_OBJDUMP = CLANG_ROOT / "bin/llvm-objdump"
OHOS_STRIP = CLANG_ROOT / "bin/llvm-strip"
OHOS_CLANG_INC = CLANG_ROOT / "lib/clang/18/include"
OHOS_CLANG_RT = CLANG_ROOT / "lib/clang/18/lib/aarch64-unknown-linux-musl/libclang_rt.builtins.a"

OHOS_SDK_SYSROOT = Path(
    os.environ.get(
        "DIJUN_OHOS_SYSROOT",
        str(HOME / "uniohos-sdk/openharmony/native/sysroot"),
    )
)
OHOS_INC = OHOS_SDK_SYSROOT / "usr/include"
OHOS_LIBC = OHOS_SDK_SYSROOT / "usr/lib/aarch64-linux-ohos/libc.so"

HOST_CC = shutil.which("clang") or "/usr/bin/clang"
SOURCE_DATE_EPOCH = "1735689600"

FORBIDDEN_B000043_FILES = {
    "bsp/perf-standby/configs/thermal_aware_xring_o1.xml",
    "bsp/perf-standby/configs/thermal_hdi_config.xml",
    "bsp/perf-standby/configs/thermal_service_config.xml",
    "bsp/perf-standby/configs/thermal_ssot_deploy_manifest.json",
    "bsp/perf-standby/tests/test_b000043_thermal_ssot_and_shell_frame.py",
}


def find_mali_uapi_include() -> Path:
    candidates = [
        Path(os.environ["DIJUN_MALI_UAPI_INC"]) if os.environ.get("DIJUN_MALI_UAPI_INC") else None,
        BSP_ROOT.parent / "xiaomi-xring-o1-kernel-modules/xring-modules/drivers/gpu/arm/avalon_r49p1-04eac0/midgard/include",
        BSP_ROOT.parents[2] / "dijun/src/xiaomi-xring-o1-kernel-modules/xring-modules/drivers/gpu/arm/avalon_r49p1-04eac0/midgard/include"
        if len(BSP_ROOT.parents) > 2 else None,
        BSP_ROOT.parents[3] / "dijun/src/xiaomi-xring-o1-kernel-modules/xring-modules/drivers/gpu/arm/avalon_r49p1-04eac0/midgard/include"
        if len(BSP_ROOT.parents) > 3 else None,
    ]
    for c in candidates:
        if c and (c / "uapi/gpu/arm/midgard/mali_kbase_hwcnt_reader.h").is_file():
            return c.resolve()
    raise RuntimeError("Cannot locate avalon_r49p1-04eac0/midgard/include UAPI headers")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: list[str], env: dict[str, str] | None = None,
            cwd: Path | None = None, timeout: int = 120) -> str:
    use_env = os.environ.copy() if env is None else env.copy()
    use_env["LC_ALL"] = "C"
    use_env["LANG"] = "C"
    use_env["TZ"] = "UTC"
    use_env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, env=use_env, cwd=cwd, timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n{proc.stdout[-4000:]}"
        )
    return proc.stdout


def run_host_3mode(mali_uapi_inc: Path, host_dir: Path) -> dict:
    modes = [
        ("normal", ["-O2"], {}),
        ("asan_ubsan_lsan", ["-O1", "-g", "-fno-omit-frame-pointer",
                             "-fsanitize=address,undefined,leak",
                             "-fno-sanitize-recover=all"],
         {"ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
          "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"}),
        ("tsan", ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=thread"],
         {"TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1"}),
    ]

    def run_one_mode(item: tuple[str, list[str], dict[str, str]]) -> tuple[str, dict]:
        mode, extra, env_ov = item
        mdir = host_dir / mode
        if mdir.exists():
            shutil.rmtree(mdir)
        mdir.mkdir(parents=True, exist_ok=True)
        run_env = {**os.environ, **env_ov}

        # 1. Kernel UAPI byte-exact cross-check
        uapi_bin = mdir / "test_p2_1b_kinstr_uapi_crosscheck"
        run_cmd([
            HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-DMALI_USE_CSF=1",
            "-I", str(mali_uapi_inc),
            "-I", str(PERF_DIR),
            *extra,
            str(TEST_DIR / "test_p2_1b_kinstr_uapi_crosscheck.c"),
            "-o", str(uapi_bin),
        ], env=run_env)
        uapi_out = run_cmd([str(uapi_bin)], env=run_env).strip()
        assert "PASS: test_p2_1b_kinstr_uapi_crosscheck" in uapi_out, uapi_out

        # 2. P2-1B FAS + KINSTR_PRFCNT + perf_daemon integration + TSan stress
        fas_bin = mdir / "test_p2_1b_fas_prfcnt_dvfs"
        fas_work = mdir / "work"
        fas_work.mkdir(parents=True, exist_ok=True)
        run_cmd([
            HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-pthread",
            "-I", str(BSP_INC),
            "-I", str(PERF_DIR),
            *extra,
            str(TEST_DIR / "test_p2_1b_fas_prfcnt_dvfs.c"),
            "-ldl", "-o", str(fas_bin),
        ], env=run_env)
        fas_out = run_cmd([str(fas_bin), str(fas_work)], env=run_env).strip()
        assert "SUMMARY_P2_1B_FAS_PRFCNT_DVFS" in fas_out and "fail=0" in fas_out and "fd_delta=0" in fas_out, fas_out

        return mode, {"uapi_crosscheck": uapi_out, "fas_prfcnt_dvfs": fas_out}

    results: dict[str, dict] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(3, os.cpu_count() or 3)) as ex:
        for mode, res in ex.map(run_one_mode, modes):
            results[mode] = res
    return results


def run_existing_regressions(reg_dir: Path) -> dict:
    if reg_dir.exists():
        shutil.rmtree(reg_dir)
    reg_dir.mkdir(parents=True, exist_ok=True)

    asan_flags = ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined"]
    asan_env = {
        **os.environ,
        "TMPDIR": str(reg_dir / "tmp"),
        "DIJUN_TEST_TMPDIR": str(reg_dir / "tmp"),
        "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
    }
    (reg_dir / "tmp").mkdir(parents=True, exist_ok=True)

    def run_b000041() -> tuple[str, str]:
        b = reg_dir / "test_b000041_t3"
        run_cmd([
            HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Wno-unused-function", "-pthread",
            "-I", str(BSP_INC), "-I", str(PERF_DIR), *asan_flags,
            str(TEST_DIR / "test_b000041_t3_perf_thermal_gpu.c"),
            "-ldl", "-o", str(b),
        ], env=asan_env)
        out = run_cmd([str(b)], env=asan_env).strip()
        assert "fail=0" in out, out
        return "test_b000041_t3_perf_thermal_gpu", out

    def run_w46() -> tuple[str, str]:
        b = reg_dir / "test_perf_daemon_w46"
        run_cmd([
            HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Wno-unused-function", "-pthread",
            "-I", str(BSP_INC), "-I", str(PERF_DIR), *asan_flags,
            str(TEST_DIR / "test_perf_daemon_w46.c"),
            "-ldl", "-o", str(b),
        ], env=asan_env)
        out = run_cmd([str(b)], env=asan_env).strip()
        assert "PASS: test_perf_daemon_w46" in out, out
        return "test_perf_daemon_w46", out

    def run_socperf() -> tuple[str, str]:
        b = reg_dir / "test_r8r10_3a_socperf_forward"
        run_cmd([
            HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Wno-unused-function", "-pthread",
            "-I", str(BSP_INC), "-I", str(PERF_DIR), *asan_flags,
            str(TEST_DIR / "test_r8r10_3a_socperf_forward.c"),
            "-ldl", "-o", str(b),
        ], env=asan_env)
        out = run_cmd([str(b)], env=asan_env).strip()
        assert "fail=0" in out and "fd_delta=0" in out, out
        return "test_r8r10_3a_socperf_forward", out.splitlines()[-1]

    def run_r8r8_thermal() -> tuple[str, str]:
        b = reg_dir / "test_r8r8_lane_a_perf_thermal"
        w = reg_dir / "w_r8r8"
        w.mkdir(parents=True, exist_ok=True)
        run_cmd([
            HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
            "-I", str(THERM_DIR), *asan_flags,
            str(THERM_DIR / "dijun_thermd_core.c"),
            str(TEST_DIR / "test_r8r8_lane_a_perf_thermal.c"),
            "-o", str(b),
        ], env=asan_env)
        out = run_cmd([str(b), str(w)], env=asan_env).strip()
        assert "PASS" in out, out
        return "test_r8r8_lane_a_perf_thermal", out.splitlines()[-1] if out else "PASS"

    def run_w47_thermal() -> tuple[str, str]:
        thermd_bin = reg_dir / "dijun_xring_thermd_host"
        w = reg_dir / "w_w47"
        w.mkdir(parents=True, exist_ok=True)
        run_cmd([
            HOST_CC, "-std=c11", "-O2", "-Wall", "-Wextra", "-pthread",
            "-I", str(THERM_DIR),
            str(THERM_DIR / "dijun_thermd_core.c"),
            str(THERM_DIR / "dijun_xring_thermd_main.c"),
            "-o", str(thermd_bin),
        ])
        b = reg_dir / "test_w47_xring_thermal_gov"
        run_cmd([
            HOST_CC, "-std=c11", "-Wall", "-Wextra", "-pthread",
            "-I", str(THERM_DIR), *asan_flags,
            str(THERM_DIR / "dijun_thermd_core.c"),
            str(TEST_DIR / "test_w47_xring_thermal_gov.c"),
            "-o", str(b),
        ], env=asan_env)
        out = run_cmd([str(b), str(w), str(thermd_bin)], env=asan_env).strip()
        assert "fail=0" in out and "PASS" in out, out
        return "test_w47_xring_thermal_gov", out.splitlines()[-1]

    def run_p0c_oscillation() -> tuple[str, str]:
        thermd_bin = reg_dir / "dijun_xring_thermd_p0c"
        run_cmd([
            HOST_CC, "-std=c11", "-O2", "-Wall", "-Wextra", "-pthread",
            "-I", str(THERM_DIR),
            str(THERM_DIR / "dijun_thermd_core.c"),
            str(THERM_DIR / "dijun_xring_thermd_main.c"),
            "-o", str(thermd_bin),
        ])
        b = reg_dir / "test_p0c_thermd_oscillation_and_eacces"
        run_cmd([
            HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Wno-unused-function", "-pthread",
            "-I", str(BSP_INC), "-I", str(PERF_DIR), "-I", str(THERM_DIR), *asan_flags,
            str(THERM_DIR / "dijun_thermd_core.c"),
            str(TEST_DIR / "test_p0c_thermd_oscillation_and_eacces.c"),
            "-ldl", "-lm", "-o", str(b),
        ], env=asan_env)
        out = run_cmd([str(b), str(thermd_bin)], env=asan_env).strip()
        assert "fail=0" in out and "fd_delta=0" in out, out
        return "test_p0c_thermd_oscillation_and_eacces", out.splitlines()[-1]

    tasks = [run_b000041, run_w46, run_socperf, run_r8r8_thermal, run_w47_thermal, run_p0c_oscillation]
    results: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(tasks), os.cpu_count() or 4)) as ex:
        futs = [ex.submit(fn) for fn in tasks]
        for fut in concurrent.futures.as_completed(futs):
            k, v = fut.result()
            results[k] = v
    return results


def build_ohos_round(round_dir: Path) -> dict[str, Path]:
    if round_dir.exists():
        shutil.rmtree(round_dir)
    obj_dir = round_dir / "obj"
    obj_dir.mkdir(parents=True, exist_ok=True)

    det_env = {
        **os.environ,
        "SOURCE_DATE_EPOCH": SOURCE_DATE_EPOCH,
        "ZERO_AR_DATE": "1",
        "LC_ALL": "C",
        "TZ": "UTC",
        "TMPDIR": str(round_dir),
    }

    prefix_maps = [
        f"-ffile-prefix-map={BSP_ROOT}=.",
        f"-ffile-prefix-map={round_dir}=.",
        f"-ffile-prefix-map={HOME}=.",
    ]

    ohos_cflags = [
        "--target=aarch64-linux-ohos",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fno-ident",
        "-ffunction-sections",
        "-fdata-sections",
        "-fstack-protector-strong",
        "-mbranch-protection=standard",
        "-fPIE",
        "-D__OHOS__",
        "-D_GNU_SOURCE",
        "-DNDEBUG",
        "-DDIJUN_SOCPERF_HINT_RX_SEPARATE_TU=1",
        "-DDIJUN_P2_1B_FAS_SEPARATE_TU=1",
        "-nostdinc",
        "-isystem", str(OHOS_CLANG_INC),
        "-isystem", str(OHOS_INC),
        "-isystem", str(OHOS_INC / "aarch64-linux-ohos"),
        "-I", str(BSP_INC),
        "-I", str(PERF_DIR),
        *prefix_maps,
    ]

    link_base = [
        str(OHOS_CLANG),
        "--target=aarch64-linux-ohos",
        "-fuse-ld=lld",
        "-pie",
        "-nostdlib",
        "-Wl,-dynamic-linker,/lib/ld-musl-aarch64.so.1",
        "-Wl,--build-id=none",
        "-Wl,--gc-sections",
        "-Wl,-z,defs,-z,noexecstack,-z,relro,-z,now,-z,force-bti",
    ]

    compile_jobs = [
        ("ohos_crt_start.o", BSP_ROOT / "bsp/common/ohos_crt_start.c", ["-DDIJUN_OHOS_CRT_TRAP_WFI=1"]),
        ("socperf_hint_rx.o", PERF_DIR / "socperf_hint_rx.c", []),
        ("dijun_mali_prfcnt.o", PERF_DIR / "dijun_mali_prfcnt.c", []),
        ("dijun_fas_dvfs.o", PERF_DIR / "dijun_fas_dvfs.c", []),
        ("dijun_xring_perf_daemon.o", PERF_DIR / "dijun_xring_perf_daemon.c", ["-Wno-unused-function"]),
        ("dijun_mali_prfcnt_probe.o", PERF_DIR / "dijun_mali_prfcnt.c", ["-DDIJUN_MALI_PRFCNT_PROBE_MAIN=1"]),
    ]

    def compile_one(job: tuple[str, Path, list[str]]) -> tuple[str, Path]:
        oname, src, extra = job
        out_o = obj_dir / oname
        run_cmd([str(OHOS_CLANG), *ohos_cflags, *extra, "-c", str(src), "-o", str(out_o)], env=det_env)
        return oname, out_o

    objs: dict[str, Path] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(compile_jobs), os.cpu_count() or 4)) as ex:
        for oname, opath in ex.map(compile_one, compile_jobs):
            objs[oname] = opath

    daemon_out = round_dir / "dijun_xring_perf_daemon"
    run_cmd([
        *link_base,
        str(objs["ohos_crt_start.o"]),
        str(objs["socperf_hint_rx.o"]),
        str(objs["dijun_mali_prfcnt.o"]),
        str(objs["dijun_fas_dvfs.o"]),
        str(objs["dijun_xring_perf_daemon.o"]),
        str(OHOS_LIBC),
        str(OHOS_CLANG_RT),
        "-o", str(daemon_out),
    ], env=det_env)
    run_cmd([str(OHOS_STRIP), "--strip-unneeded", str(daemon_out)], env=det_env)

    probe_out = round_dir / "dijun_mali_prfcnt_probe"
    run_cmd([
        *link_base,
        str(objs["ohos_crt_start.o"]),
        str(objs["dijun_mali_prfcnt_probe.o"]),
        str(OHOS_LIBC),
        str(OHOS_CLANG_RT),
        "-o", str(probe_out),
    ], env=det_env)
    run_cmd([str(OHOS_STRIP), "--strip-unneeded", str(probe_out)], env=det_env)

    return {
        "dijun_xring_perf_daemon": daemon_out,
        "dijun_mali_prfcnt_probe": probe_out,
    }


def audit_ohos_elf(name: str, bin_r1: Path, bin_r2: Path) -> dict:
    h1 = sha256_file(bin_r1)
    h2 = sha256_file(bin_r2)
    assert h1 == h2, f"{name}: R1 ({h1}) != R2 ({h2})"

    dyn_notes = run_cmd([str(OHOS_READELF), "-d", "-n", "-W", str(bin_r2)])
    relocs = run_cmd([str(OHOS_READELF), "-r", "-W", str(bin_r2)])
    disasm = run_cmd([str(OHOS_OBJDUMP), "-d", str(bin_r2)])

    bti = 1 if re.search(r"aarch64 feature:.*BTI", dyn_notes, re.I) else 0
    pac_plt = 1 if "PAC_PLT" in dyn_notes else 0
    autia1716 = len(re.findall(r"\bauti[ab]1716\b", disasm))
    tprel = len(re.findall(r"R_AARCH64_TLS_TPREL|R_AARCH64_TPREL", relocs))
    tlsdesc = len(re.findall(r"R_AARCH64_TLSDESC", relocs))
    needed = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", dyn_notes)

    home_prefix_b = b"/" + b"home" + b"/"
    raw = bin_r2.read_bytes()
    host_hits = raw.count(str(HOME).encode("utf-8")) + raw.count(home_prefix_b)

    assert bti == 1, f"{name}: BTI != 1"
    assert pac_plt == 0, f"{name}: PAC_PLT != 0"
    assert autia1716 == 0, f"{name}: autia1716={autia1716}"
    assert tprel == 0 and tlsdesc == 0, f"{name}: TLS relocs tprel={tprel} tlsdesc={tlsdesc}"
    assert host_hits == 0, f"{name}: host path leaks={host_hits}"
    assert needed == ["libc.so"], f"{name}: unexpected DT_NEEDED={needed}"

    return {
        "bytes": bin_r2.stat().st_size,
        "sha256_r1": h1,
        "sha256_r2": h2,
        "r1_eq_r2": True,
        "bti": bti,
        "pac_plt": pac_plt,
        "autia1716": autia1716,
        "tprel": tprel,
        "tlsdesc": tlsdesc,
        "host_paths": host_hits,
        "dt_needed": needed,
    }


def run_hygiene_and_scope_audit() -> dict:
    p2_1b_files = [
        PERF_DIR / "dijun_mali_prfcnt_uapi.h",
        PERF_DIR / "dijun_mali_prfcnt.h",
        PERF_DIR / "dijun_mali_prfcnt.c",
        PERF_DIR / "dijun_fas_dvfs.h",
        PERF_DIR / "dijun_fas_dvfs.c",
        PERF_DIR / "dijun_xring_perf_daemon.c",
        TEST_DIR / "test_p2_1b_kinstr_uapi_crosscheck.c",
        TEST_DIR / "test_p2_1b_fas_prfcnt_dvfs.c",
        PKG_ROOT / "scripts/build_and_verify_p2_1b.py",
    ]
    home_str = str(HOME)
    home_prefix = "/" + "home" + "/"
    host_hits = 0
    dot_hits = 0
    bom_hits = 0
    for f in p2_1b_files:
        raw = f.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            bom_hits += 1
        txt = raw.decode("utf-8")
        if home_str in txt or home_prefix in txt:
            host_hits += 1
        if "\u00b7" in txt or "\u30fb" in txt:
            dot_hits += 1

    git_changed = run_cmd(["git", "status", "--porcelain"], cwd=BSP_ROOT).splitlines()
    touched = set()
    for line in git_changed:
        if len(line) > 3:
            touched.add(line[3:].strip())
    b000043_touched = sorted(touched & FORBIDDEN_B000043_FILES)

    assert host_hits == 0, f"host path hits={host_hits}"
    assert dot_hits == 0, f"middle dot hits={dot_hits}"
    assert bom_hits == 0, f"UTF-8 BOM hits={bom_hits}"
    assert not b000043_touched, f"forbidden b000043 files touched: {b000043_touched}"

    return {
        "files_checked": len(p2_1b_files),
        "host_paths": host_hits,
        "middle_dots": dot_hits,
        "utf8_bom": bom_hits,
        "b000043_touched": b000043_touched,
    }


def main() -> int:
    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    mali_uapi_inc = find_mali_uapi_include()

    l1_3mode = run_host_3mode(mali_uapi_inc, BUILD_ROOT / "host_3mode")
    l1_reg = run_existing_regressions(BUILD_ROOT / "regressions")

    r1_bins = build_ohos_round(BUILD_ROOT / "ohos_r1")
    r2_bins = build_ohos_round(BUILD_ROOT / "ohos_r2")
    l2_elf = {
        name: audit_ohos_elf(name, r1_bins[name], r2_bins[name])
        for name in ("dijun_xring_perf_daemon", "dijun_mali_prfcnt_probe")
    }

    l3_hygiene = run_hygiene_and_scope_audit()

    summary = {
        "l1_3mode": l1_3mode,
        "l1_regressions": l1_reg,
        "l2_ohos_arm64": l2_elf,
        "l3_hygiene": l3_hygiene,
    }
    out_json = BUILD_ROOT / "p2_1b_verify_summary.json"
    out_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("P2_1B_ALL_GATES=PASS")
    for m, res in l1_3mode.items():
        print(f"  [L1-{m}] {res['fas_prfcnt_dvfs']}")
    print(f"  [L1-regressions] passed={len(l1_reg)}/{len(l1_reg)}")
    for name, info in l2_elf.items():
        print(
            f"  [L2-{name}] bytes={info['bytes']} sha256={info['sha256_r2'][:16]} "
            f"R1==R2={info['r1_eq_r2']} BTI={info['bti']} PAC_PLT={info['pac_plt']} "
            f"autia1716={info['autia1716']} TLS={info['tprel']}+{info['tlsdesc']} "
            f"HOST_PATHS={info['host_paths']} NEEDED={info['dt_needed']}"
        )
    print(f"  [L3-hygiene] {l3_hygiene}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
