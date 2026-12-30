#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
CAM-S1 (R10-P1-6) 3-Mode Host Sanitizer Test Runner & Deterministic R1 == R2
ARM64 Cross-Builder (`dijun_cam_provider_ctl` OHOS Donor musl PIE +
`dijun_sidecar_init` static ARM64 Bionic ELF).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

HOME = Path.home().resolve()
MAIN_WS = Path(
    os.environ.get("DIJUN_MAIN_WS")
    or os.environ.get("UNIOHOS_WORKSPACE_ROOT")
    or str(HOME / "uniohos-workspace")
)
HBASE = MAIN_WS / "local-build"

LLVM_ROOT = Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm")
LLVM_BIN = LLVM_ROOT / "bin"
LLVM_CLANG = LLVM_BIN / "clang"
LLVM_STRIP = LLVM_BIN / "llvm-strip"
LLVM_READELF = LLVM_BIN / "llvm-readelf"
LLVM_NM = LLVM_BIN / "llvm-nm"
CLANG_INC = str(LLVM_ROOT / "lib/clang/18/include")
MUSL_INCLUDE = (Path(os.environ.get("PAEONIA_SYSROOT", "").strip() or "/opt/ohos-sysroot") / "aarch64-linux-musl/include")
DONOR_SYSROOT = HBASE / "vblank-source-closure/local-byof-sysroot"
RUNTIME_LIBC = DONOR_SYSROOT / "libc.so"

NDK_BIN = (Path(os.environ.get("ANDROID_NDK_HOME", "").strip() or "/opt/android-ndk") / "toolchains/llvm/prebuilt/linux-x86_64/bin")
NDK_CLANG35 = NDK_BIN / "aarch64-linux-android35-clang"
NDK_CLANG37 = NDK_BIN / "aarch64-linux-android37-clang"
NDK_STRIP = NDK_BIN / "llvm-strip"
NDK_READELF = NDK_BIN / "llvm-readelf"


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def safe_clean_dir(target: Path) -> None:
    if not target.exists():
        return
    for root, dirs, files in os.walk(target, topdown=False, followlinks=False):
        rp = Path(root)
        for fn in files:
            p = rp / fn
            p.unlink()
        for dn in dirs:
            dp = rp / dn
            if dp.is_symlink():
                dp.unlink()
            else:
                dp.rmdir()
    target.rmdir()


def run_cmd(
    cmd: list[str],
    env: dict[str, str] | None = None,
    log_path: Path | None = None,
    transcript: list[str] | None = None,
    header_cmd: list[str] | None = None,
) -> str:
    rendered = " ".join(shlex.quote(c) for c in cmd)
    r = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if transcript is not None:
        transcript.append(f"$ {rendered}")
        if r.stdout:
            transcript.append(r.stdout.rstrip("\n"))
        transcript.append(f"[exit={r.returncode}]")
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        parts: list[str] = []
        if header_cmd is not None:
            parts.append("$ " + " ".join(shlex.quote(c) for c in header_cmd))
        parts.append(f"$ {rendered}")
        if r.stdout:
            parts.append(r.stdout.rstrip("\n"))
        parts.append(f"[exit={r.returncode}]")
        log_path.write_text("\n".join(parts) + "\n", encoding="utf-8")
    if r.returncode != 0:
        raise RuntimeError(f"Command failed rc={r.returncode}: {rendered}\n{r.stdout[-2500:]}")
    return r.stdout


def run_host_3mode_suites(bsp_root: Path, work_dir: Path, log_dir: Path) -> dict:
    modes = [
        ("normal", ["-O2", "-g"], [], {}),
        (
            "asan_ubsan_lsan",
            ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            ["-fsanitize=address,undefined"],
            {"ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1", "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"},
        ),
        (
            "tsan",
            ["-O1", "-g", "-fsanitize=thread", "-fno-omit-frame-pointer"],
            ["-fsanitize=thread"],
            {"TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1"},
        ),
    ]

    cam_src = bsp_root / "bsp/camera-daemon/src"
    cam_tests = bsp_root / "bsp/camera-daemon/tests"
    sc_dir = bsp_root / "bsp/sidecar-init"

    summary: dict = {
        "cam_s1_provider_ctrl": {},
        "cam_s1_sidecar_hook": {},
        "b000028_t2_sidecar_pipe_and_vndsm": {},
        "wave_r3_sidecar_notrace_shim": {},
        "wave_r3_sidecar_notrace_wiring": {},
        "sidecar_regression": {},
    }
    transcript: list[str] = []

    # 1. CAM-S1 Provider Ctrl 3-mode
    for mname, cflags, ldflags, menv in modes:
        mdir = work_dir / f"host_cam_ctrl_{mname}"
        safe_clean_dir(mdir)
        mdir.mkdir(parents=True)
        tbin = mdir / "test_cam_s1_provider_ctrl"
        cc_cmd = [
            "/usr/bin/clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
            *cflags,
            f"-I{cam_src}",
            str(cam_src / "cam_provider_sidecar_ctrl.c"),
            str(cam_tests / "test_r8_r10_cam_s1_provider_ctrl.c"),
            *ldflags, "-lpthread", "-o", str(tbin),
        ]
        transcript.append(f"=== cam_s1_provider_ctrl ({mname}) ===")
        run_cmd(cc_cmd, transcript=transcript)
        run_scratch = work_dir / f"rt_c_{mname[:3]}"
        safe_clean_dir(run_scratch)
        run_scratch.mkdir(parents=True)
        env = dict(os.environ, TMPDIR=str(run_scratch), **menv)
        out = run_cmd(
            [str(tbin), str(run_scratch), str(bsp_root)],
            env=env,
            log_path=log_dir / f"host_cam_s1_provider_ctrl_{mname}.log",
            transcript=transcript,
            header_cmd=cc_cmd,
        )
        summary["cam_s1_provider_ctrl"][mname] = out.strip().splitlines()[-1]
        print(f"[PASS] cam_s1_provider_ctrl ({mname}): {summary['cam_s1_provider_ctrl'][mname]}")

    # 2. Sidecar-init CAM-S1 Hook 3-mode
    for mname, cflags, ldflags, menv in modes:
        mdir = work_dir / f"host_sc_hook_{mname}"
        safe_clean_dir(mdir)
        mdir.mkdir(parents=True)
        tbin = mdir / "test_cam_provider_sidecar_hook"
        cc_cmd = [
            "/usr/bin/clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-pthread", "-DDIJUN_SIDECAR_INIT_HOST_TEST=1", "-DDIJUN_CAM_PROV_HOOK_TEST=1",
            *cflags,
            f"-I{sc_dir / 'include'}", f"-I{sc_dir}", f"-I{cam_src}",
            str(sc_dir / "dijun_sidecar_init.c"),
            str(sc_dir / "dijun_prop_area.c"),
            str(sc_dir / "dijun_sidecar_mounts.c"),
            str(cam_src / "cam_provider_sidecar_ctrl.c"),
            str(sc_dir / "tests/test_r8_r10_cam_provider_sidecar_hook.c"),
            *ldflags, "-lpthread", "-o", str(tbin),
        ]
        transcript.append(f"=== cam_s1_sidecar_hook ({mname}) ===")
        run_cmd(cc_cmd, transcript=transcript)
        run_scratch = work_dir / f"rt_h_{mname[:3]}"
        safe_clean_dir(run_scratch)
        run_scratch.mkdir(parents=True)
        env = dict(os.environ, TMPDIR=str(run_scratch), **menv)
        out = run_cmd(
            [str(tbin), str(run_scratch), str(bsp_root)],
            env=env,
            log_path=log_dir / f"host_cam_s1_sidecar_hook_{mname}.log",
            transcript=transcript,
            header_cmd=cc_cmd,
        )
        summary["cam_s1_sidecar_hook"][mname] = out.strip().splitlines()[-1]
        print(f"[PASS] cam_s1_sidecar_hook ({mname}): {summary['cam_s1_sidecar_hook'][mname]}")

    # 2b. b000028-T2 Sidecar Pipe Forwarding, Rate Limit & Clean ld.config 3-mode
    for mname, cflags, ldflags, menv in modes:
        mdir = work_dir / f"host_sc_pipe_{mname}"
        safe_clean_dir(mdir)
        mdir.mkdir(parents=True)
        tbin = mdir / "test_b000028_t2_sidecar_pipe_and_vndsm"
        cc_cmd = [
            "/usr/bin/clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-pthread", "-DDIJUN_SIDECAR_INIT_HOST_TEST=1", "-DDIJUN_CAM_PROV_HOOK_TEST=1",
            *cflags,
            f"-I{sc_dir / 'include'}", f"-I{sc_dir}", f"-I{cam_src}",
            str(sc_dir / "dijun_sidecar_init.c"),
            str(sc_dir / "dijun_prop_area.c"),
            str(sc_dir / "dijun_sidecar_mounts.c"),
            str(cam_src / "cam_provider_sidecar_ctrl.c"),
            str(cam_tests / "test_b000028_t2_sidecar_pipe_and_vndsm.c"),
            *ldflags, "-lpthread", "-o", str(tbin),
        ]
        transcript.append(f"=== b000028_t2_sidecar_pipe_and_vndsm ({mname}) ===")
        run_cmd(cc_cmd, transcript=transcript)
        run_scratch = work_dir / f"rt_p_{mname[:3]}"
        safe_clean_dir(run_scratch)
        run_scratch.mkdir(parents=True)
        env = dict(os.environ, TMPDIR=str(run_scratch), **menv)
        out = run_cmd(
            [str(tbin), str(run_scratch)],
            env=env,
            log_path=log_dir / f"host_b000028_t2_sidecar_pipe_{mname}.log",
            transcript=transcript,
            header_cmd=cc_cmd,
        )
        summary["b000028_t2_sidecar_pipe_and_vndsm"][mname] = out.strip().splitlines()[-1]
        print(f"[PASS] b000028_t2_sidecar_pipe_and_vndsm ({mname}): {summary['b000028_t2_sidecar_pipe_and_vndsm'][mname]}")

    # 2c. Wave R3 Sidecar notrace shim + sidecar_init pivot_root/namespace wiring 3-mode
    for mname, cflags, ldflags, menv in modes:
        mdir = work_dir / f"host_r3_notrace_{mname}"
        safe_clean_dir(mdir)
        mdir.mkdir(parents=True)
        tbin = mdir / "test_wave_r3_sidecar_notrace_shim"
        cc_cmd = [
            "/usr/bin/clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-rdynamic",
            *cflags,
            f"-I{cam_src}",
            str(cam_src / "cam_provider_sidecar_ctrl.c"),
            str(cam_src / "dijun_sidecar_notrace_shim.c"),
            str(cam_tests / "test_wave_r3_sidecar_notrace_shim.c"),
            *ldflags, "-lpthread", "-ldl", "-o", str(tbin),
        ]
        transcript.append(f"=== wave_r3_sidecar_notrace_shim ({mname}) ===")
        run_cmd(cc_cmd, transcript=transcript)
        run_scratch = work_dir / f"rt_nt_{mname[:3]}"
        safe_clean_dir(run_scratch)
        run_scratch.mkdir(parents=True)
        env = dict(os.environ, DIJUN_TEST_TMPDIR=str(run_scratch), **menv)
        out = run_cmd([str(tbin)], env=env, log_path=log_dir / f"host_wave_r3_notrace_{mname}.log",
                      transcript=transcript, header_cmd=cc_cmd)
        summary["wave_r3_sidecar_notrace_shim"][mname] = out.strip().splitlines()[-1]
        print(f"[PASS] wave_r3_sidecar_notrace_shim ({mname}): {summary['wave_r3_sidecar_notrace_shim'][mname]}")

        wbin = mdir / "test_wave_r3_sidecar_notrace_wiring"
        w_cmd = [
            "/usr/bin/clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-pthread", "-DDIJUN_SIDECAR_INIT_HOST_TEST=1",
            *cflags,
            f"-I{sc_dir / 'include'}", f"-I{sc_dir}",
            str(sc_dir / "dijun_sidecar_init.c"),
            str(sc_dir / "dijun_prop_area.c"),
            str(sc_dir / "dijun_sidecar_mounts.c"),
            str(sc_dir / "tests/test_wave_r3_sidecar_notrace_wiring.c"),
            *ldflags, "-lpthread", "-o", str(wbin),
        ]
        transcript.append(f"=== wave_r3_sidecar_notrace_wiring ({mname}) ===")
        run_cmd(w_cmd, transcript=transcript)
        w_scratch = work_dir / f"rt_nw_{mname[:3]}"
        safe_clean_dir(w_scratch)
        w_scratch.mkdir(parents=True)
        w_env = dict(os.environ, DIJUN_TEST_TMPDIR=str(w_scratch), **menv)
        w_out = run_cmd([str(wbin)], env=w_env, log_path=log_dir / f"host_wave_r3_wiring_{mname}.log",
                        transcript=transcript, header_cmd=w_cmd)
        summary["wave_r3_sidecar_notrace_wiring"][mname] = w_out.strip().splitlines()[-1]
        print(f"[PASS] wave_r3_sidecar_notrace_wiring ({mname}): {summary['wave_r3_sidecar_notrace_wiring'][mname]}")

    # 3. Existing sidecar-init regression (verify zero breakage without linking cam_provider_sidecar_ctrl.c)
    reg_tests = [
        ("test_r8r8_lane_f_misa_spawn", "test_r8r8_lane_f_misa_spawn.c", True),
        ("test_r5_day0_sidecar_fastpath", "test_r5_day0_sidecar_fastpath.c", False),
        ("test_r4p10_s2_sidecar_p1_and_runtime", "test_r4p10_s2_sidecar_p1_and_runtime.c", True),
        ("test_sensor_bridge_supervisor", "test_sensor_bridge_supervisor.c", False),
    ]
    for rname, rfile, pass_bsp in reg_tests:
        mdir = work_dir / f"host_reg_{rname}"
        safe_clean_dir(mdir)
        mdir.mkdir(parents=True)
        tbin = mdir / rname
        cc_cmd = [
            "/usr/bin/clang", "-std=c11", "-O1", "-g", "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Wno-unused-function",
            "-pthread", "-DDIJUN_SIDECAR_INIT_HOST_TEST=1",
            f"-I{sc_dir / 'include'}", f"-I{sc_dir}",
            str(sc_dir / "dijun_sidecar_init.c"),
            str(sc_dir / "dijun_prop_area.c"),
            str(sc_dir / "dijun_sidecar_mounts.c"),
            str(sc_dir / "tests" / rfile),
            "-fsanitize=address,undefined", "-lpthread", "-o", str(tbin),
        ]
        transcript.append(f"=== sidecar_regression ({rname}, asan_ubsan_lsan) ===")
        run_cmd(cc_cmd, transcript=transcript)
        run_scratch = work_dir / f"rt_r_{rname[:8]}"
        safe_clean_dir(run_scratch)
        run_scratch.mkdir(parents=True)
        env = dict(os.environ, TMPDIR=str(run_scratch),
                   DIJUN_TEST_TMPDIR=str(run_scratch),
                   ASAN_OPTIONS="detect_leaks=1:halt_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        cmd = [str(tbin), str(run_scratch), str(bsp_root)] if pass_bsp else [str(tbin)]
        out = run_cmd(
            cmd,
            env=env,
            log_path=log_dir / f"host_reg_{rname}_asan.log",
            transcript=transcript,
            header_cmd=cc_cmd,
        )
        summary["sidecar_regression"][rname] = out.strip().splitlines()[-1]
        print(f"[PASS] sidecar regression ASan ({rname}): {summary['sidecar_regression'][rname]}")

    (log_dir / "host_3mode_compile_and_run_transcript.log").write_text(
        "\n".join(transcript) + "\n", encoding="utf-8"
    )
    return summary


def audit_donor_musl_symbols(bin_path: Path, runtime_libc: Path) -> dict:
    usyms = subprocess.check_output([str(LLVM_NM), "-D", "-u", str(bin_path)], text=True)
    dsyms = subprocess.check_output([str(LLVM_NM), "-D", "--defined-only", str(runtime_libc)], text=True)
    undef = sorted({ln.strip().split()[-1].split("@")[0] for ln in usyms.splitlines() if ln.strip()})
    provided = {ln.strip().split()[-1].split("@")[0] for ln in dsyms.splitlines() if len(ln.strip().split()) >= 3}
    missing = sorted(s for s in undef if s not in provided)
    return {"undef_count": len(undef), "missing_in_donor_musl": missing}


def run_cmd_logged(cmd: list[str], env: dict[str, str] | None, transcript: list[str]) -> str:
    rendered = " ".join(shlex.quote(c) for c in cmd)
    r = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    transcript.append(f"$ {rendered}")
    if r.stdout:
        transcript.append(r.stdout.rstrip("\n"))
    transcript.append(f"[exit={r.returncode}]")
    if r.returncode != 0:
        raise RuntimeError(f"Command failed rc={r.returncode}: {rendered}\n{r.stdout[-2500:]}")
    return r.stdout


def build_cam_provider_ctl_arm64(bsp_root: Path, work_dir: Path, out_dir: Path, log_dir: Path) -> dict:
    """Cross-compile `dijun_cam_provider_ctl` as OHOS Donor musl ARM64 PIE (BTI+PAC, R1==R2)."""
    cam_src = bsp_root / "bsp/camera-daemon/src"
    crt_src = bsp_root / "bsp/camera-daemon/src/cam/src/ohos_crt_start.c"
    build_root = work_dir / "arm64_cam_provider_ctl"
    hashes: dict[str, str] = {}
    bins: dict[str, Path] = {}
    transcript: list[str] = []

    for rname, tz in (("r1_short", "UTC"), ("r2_long_different_tz_dir", "Etc/GMT-8")):
        transcript.append(f"=== PASS {rname} (TZ={tz}) ===")
        rdir = build_root / rname
        safe_clean_dir(rdir)
        rdir.mkdir(parents=True)
        env = dict(os.environ, LC_ALL="C", LANG="C", TZ=tz, SOURCE_DATE_EPOCH="1765929600", ZERO_AR_DATE="1")
        pmaps = [
            f"-ffile-prefix-map={bsp_root}=/dijun_src",
            f"-ffile-prefix-map={rdir}=/dijun_obj",
            f"-ffile-prefix-map={HOME}=/dijun_ext",
        ]
        cflags = [
            "--target=aarch64-linux-ohos", "-mbranch-protection=pac-ret+b-key+bti",
            "-std=c11", "-O2", "-fPIE", "-fPIC", "-fno-emulated-tls", "-fno-builtin-bcmp",
            "-ffunction-sections", "-fdata-sections", "-fno-ident", "-g0", "-DNDEBUG",
            "-Wall", "-Wextra", "-Werror",
            "-nostdinc", "-isystem", str(MUSL_INCLUDE), "-isystem", CLANG_INC,
            f"-I{cam_src}", *pmaps,
        ]
        objs = []
        for src_p, oname in (
            (crt_src, "ohos_crt_start.o"),
            (cam_src / "cam_provider_sidecar_ctrl.c", "cam_provider_sidecar_ctrl.o"),
            (cam_src / "dijun_cam_provider_ctl_main.c", "dijun_cam_provider_ctl_main.o"),
        ):
            o = rdir / oname
            run_cmd_logged([str(LLVM_CLANG), *cflags, "-c", str(src_p), "-o", str(o)], env=env, transcript=transcript)
            objs.append(str(o))

        raw_bin = rdir / "dijun_cam_provider_ctl.raw"
        out_bin = rdir / "dijun_cam_provider_ctl"
        run_cmd_logged([
            str(LLVM_CLANG), "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-pie", "-nostdlib",
            "-Wl,--dynamic-linker=/system/lib/ld-musl-aarch64.so.1",
            "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti,-z,max-page-size=4096",
            "-Wl,--gc-sections", "-Wl,--build-id=none",
            *objs, str(RUNTIME_LIBC), "-o", str(raw_bin),
        ], env=env, transcript=transcript)
        run_cmd_logged([str(LLVM_STRIP), "--strip-all", "-R", ".comment", str(raw_bin), "-o", str(out_bin)], env=env, transcript=transcript)
        out_bin.chmod(0o755)
        hashes[rname] = sha256_bytes(out_bin.read_bytes())
        bins[rname] = out_bin

    assert hashes["r1_short"] == hashes["r2_long_different_tz_dir"], f"cam_provider_ctl R1!=R2: {hashes}"
    final_b = out_dir / "dijun_cam_provider_ctl"
    final_b.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(bins["r1_short"], final_b)

    raw = final_b.read_bytes()
    dyn = subprocess.check_output([str(LLVM_READELF), "-d", str(final_b)], text=True)
    notes = subprocess.check_output([str(LLVM_READELF), "-n", str(final_b)], text=True)
    phdr = subprocess.check_output([str(LLVM_READELF), "-l", "-W", str(final_b)], text=True)
    sec = subprocess.check_output([str(LLVM_READELF), "-S", str(final_b)], text=True)
    nm_def = subprocess.check_output([str(LLVM_NM), "-D", "--defined-only", str(final_b)], text=True)
    (log_dir / "llvm_nm_D_dijun_cam_provider_ctl.log").write_text(nm_def, encoding="utf-8")
    defined_syms = [ln.strip().split()[-1] for ln in nm_def.splitlines() if len(ln.strip().split()) >= 3]
    test_exports = [s for s in defined_syms if re.search(r"(_test|Test|mock_|MOCK_)", s)]
    assert not test_exports, f"FORBIDDEN *_test* exports in dijun_cam_provider_ctl: {test_exports}"
    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    musl_audit = audit_donor_musl_symbols(final_b, RUNTIME_LIBC)

    bti = "BTI" in notes
    pac = "PAC" in notes
    rwx = "RWE" in phdr
    pac_plt = "AARCH64_PAC_PLT" in dyn
    home_leak = raw.count(str(HOME).encode())
    assert needed == ["libc.so"], f"Unexpected DT_NEEDED: {needed}"
    assert not musl_audit["missing_in_donor_musl"], f"Missing Donor musl syms: {musl_audit['missing_in_donor_musl']}"
    assert bti and pac and not rwx and not pac_plt and home_leak == 0 and ".comment" not in sec
    for tok in (b"os4_hal_bridge", b"legacy_rci", b"legacy_os4_bridge_keep", b"hald8_color_lut_pipeline"):
        assert tok not in raw, f"FORBIDDEN legacy marker {tok!r} in dijun_cam_provider_ctl"

    transcript.append("=== AUDIT dijun_cam_provider_ctl ===")
    transcript.append(f"R1_SHA256={hashes['r1_short']}")
    transcript.append(f"R2_SHA256={hashes['r2_long_different_tz_dir']}")
    transcript.append(f"R1_EQ_R2=True SIZE={len(raw)} BTI=1 PAC=1 RWX=0 HOME_LEAK=0 TEST_EXPORTS=0 DT_NEEDED={needed}")
    (log_dir / "arm64_compile_dijun_cam_provider_ctl.log").write_text("\n".join(transcript) + "\n", encoding="utf-8")

    info = {
        "name": "dijun_cam_provider_ctl",
        "target_abi": "aarch64-linux-ohos (Donor musl PIE)",
        "r1_sha256": hashes["r1_short"],
        "r2_sha256": hashes["r2_long_different_tz_dir"],
        "r1_eq_r2": True,
        "size_bytes": len(raw),
        "dt_needed": needed,
        "donor_musl_undef_count": musl_audit["undef_count"],
        "donor_musl_missing_count": 0,
        "bti": True,
        "pac": True,
        "pac_plt": 0,
        "rwx": 0,
        "home_leak": 0,
    }
    (log_dir / "arm64_dijun_cam_provider_ctl.log").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    print(f"[PASS] ARM64 dijun_cam_provider_ctl R1==R2 sha256={info['r1_sha256'][:16]}... size={len(raw)} BTI=1 PAC=1 musl_missing=0")
    return info


def build_sidecar_init_arm64(bsp_root: Path, work_dir: Path, out_dir: Path, log_dir: Path) -> dict:
    """Cross-compile `dijun_sidecar_init` with CAM-S1 hook (static ARM64 Bionic ELF, BTI+PAC, R1==R2)."""
    sc_dir = bsp_root / "bsp/sidecar-init"
    cam_src = bsp_root / "bsp/camera-daemon/src"
    build_root = work_dir / "arm64_sidecar_init"
    hashes: dict[str, str] = {}
    bins: dict[str, Path] = {}
    transcript: list[str] = []

    srcs = [
        (sc_dir / "dijun_sidecar_init.c", "dijun_sidecar_init.o"),
        (sc_dir / "dijun_prop_area.c", "dijun_prop_area.o"),
        (sc_dir / "dijun_sidecar_mounts.c", "dijun_sidecar_mounts.o"),
        (cam_src / "cam_provider_sidecar_ctrl.c", "cam_provider_sidecar_ctrl.o"),
    ]
    for rname, tz in (("r1_short", "UTC"), ("r2_long_different_tz_dir", "Etc/GMT-8")):
        transcript.append(f"=== PASS {rname} (TZ={tz}) ===")
        rdir = build_root / rname
        safe_clean_dir(rdir)
        rdir.mkdir(parents=True)
        env = dict(os.environ, LC_ALL="C", LANG="C", TZ=tz, SOURCE_DATE_EPOCH="1765929600", ZERO_AR_DATE="1")
        pmaps = [
            f"-ffile-prefix-map={bsp_root}=/dijun_src",
            f"-ffile-prefix-map={rdir}=/dijun_obj",
            f"-ffile-prefix-map={HOME}=/dijun_ext",
        ]
        cflags = [
            "-std=c11", "-O2", "-DNDEBUG", "-fno-ident", "-g0",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-mbranch-protection=bti+pac-ret+b-key", "-fno-emulated-tls",
            "-ffunction-sections", "-fdata-sections",
            f"-I{sc_dir / 'include'}", f"-I{sc_dir}", f"-I{cam_src}", *pmaps,
        ]
        objs = []
        for sp, oname in srcs:
            o = rdir / oname
            run_cmd_logged([str(NDK_CLANG37), *cflags, "-c", str(sp), "-o", str(o)], env=env, transcript=transcript)
            objs.append(str(o))

        out_bin = rdir / "dijun_sidecar_init"
        run_cmd_logged([
            str(NDK_CLANG37), "-static", "-mbranch-protection=bti+pac-ret+b-key",
            "-Wl,--gc-sections",
            "-Wl,-z,relro,-z,now,-z,noexecstack,-z,force-bti,-z,max-page-size=16384",
            "-Wl,--build-id=none", *objs, "-o", str(out_bin),
        ], env=env, transcript=transcript)
        run_cmd_logged([str(NDK_STRIP), "--strip-all", str(out_bin)], env=env, transcript=transcript)
        out_bin.chmod(0o755)
        hashes[rname] = sha256_bytes(out_bin.read_bytes())
        bins[rname] = out_bin

    assert hashes["r1_short"] == hashes["r2_long_different_tz_dir"], f"sidecar_init R1!=R2: {hashes}"
    final_b = out_dir / "dijun_sidecar_init"
    final_b.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(bins["r1_short"], final_b)

    raw = final_b.read_bytes()
    notes = subprocess.check_output([str(NDK_READELF), "-n", str(final_b)], text=True)
    phdr = subprocess.check_output([str(NDK_READELF), "-l", "-W", str(final_b)], text=True)
    nm_r = subprocess.run([str(LLVM_NM), "-D", "--defined-only", str(final_b)], capture_output=True, text=True, check=False)
    nm_txt = (nm_r.stdout or "") + (nm_r.stderr or "")
    (log_dir / "llvm_nm_D_dijun_sidecar_init.log").write_text(
        nm_txt if nm_txt.strip() else "(static stripped ELF: 0 dynamic symbols)\n", encoding="utf-8"
    )
    bti = "BTI" in notes
    pac = "PAC" in notes
    rwx = "RWE" in phdr
    home_leak = raw.count(str(HOME).encode())
    assert bti and pac and not rwx and home_leak == 0
    assert b"/odm/lib64/camera/plugins/common" in raw and b"/odm/lib64/camera/zsl" in raw
    assert b"/dev/cam_binderfs" in raw and b"cam_provider.v1" in raw

    transcript.append("=== AUDIT dijun_sidecar_init ===")
    transcript.append(f"R1_SHA256={hashes['r1_short']}")
    transcript.append(f"R2_SHA256={hashes['r2_long_different_tz_dir']}")
    transcript.append(f"R1_EQ_R2=True SIZE={len(raw)} BTI=1 PAC=1 RWX=0 HOME_LEAK=0 TEST_EXPORTS=0 (static stripped ELF)")
    (log_dir / "arm64_compile_dijun_sidecar_init.log").write_text("\n".join(transcript) + "\n", encoding="utf-8")

    info = {
        "name": "dijun_sidecar_init",
        "target_abi": "aarch64-linux-android37 (static ELF)",
        "r1_sha256": hashes["r1_short"],
        "r2_sha256": hashes["r2_long_different_tz_dir"],
        "r1_eq_r2": True,
        "size_bytes": len(raw),
        "bti": True,
        "pac": True,
        "rwx": 0,
        "home_leak": 0,
        "mivi_ld_paths_embedded": True,
        "cam_binderfs_embedded": True,
    }
    (log_dir / "arm64_dijun_sidecar_init.log").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    print(f"[PASS] ARM64 dijun_sidecar_init R1==R2 sha256={info['r1_sha256'][:16]}... size={len(raw)} BTI=1 PAC=1 HOME_LEAK=0")
    return info


def build_notrace_shim_arm64(bsp_root: Path, work_dir: Path, out_dir: Path, log_dir: Path) -> dict:
    """Cross-compile Bionic ARM64 API 35 (vendor) & API 37 (system) libdijun_sidecar_notrace_shim.so (R1==R2)."""
    cam_src = bsp_root / "bsp/camera-daemon/src"
    src_c = cam_src / "dijun_sidecar_notrace_shim.c"
    build_root = work_dir / "arm64_notrace_shim"
    variants = (
        ("vendor_api35", NDK_CLANG35, "libdijun_sidecar_notrace_shim.so"),
        ("system_api37", NDK_CLANG37, "libdijun_sidecar_notrace_shim_sys.so"),
    )
    results: dict = {}
    for vtag, cc_bin, out_name in variants:
        hashes: dict[str, str] = {}
        bins: dict[str, Path] = {}
        for rname, tz in (("r1_short", "UTC"), ("r2_long_different_tz_dir", "Etc/GMT-8")):
            rdir = build_root / vtag / rname
            safe_clean_dir(rdir)
            rdir.mkdir(parents=True)
            env = dict(os.environ, LC_ALL="C", LANG="C", TZ=tz, SOURCE_DATE_EPOCH="1765929600", ZERO_AR_DATE="1")
            out_so = rdir / out_name
            run_cmd([
                str(cc_bin), "-std=c11", "-O2", "-DNDEBUG", "-fno-ident", "-g0", "-fPIC", "-shared",
                "-mbranch-protection=bti+pac-ret+b-key", "-fno-emulated-tls",
                "-Wall", "-Wextra", "-Werror", "-D_GNU_SOURCE",
                f"-ffile-prefix-map={bsp_root}=/dijun_src",
                f"-ffile-prefix-map={rdir}=/dijun_obj",
                f"-ffile-prefix-map={HOME}=/dijun_ext",
                f"-I{cam_src}", str(src_c), "-ldl",
                "-Wl,--soname,libdijun_sidecar_notrace_shim.so",
                "-Wl,--as-needed",
                "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti,-z,max-page-size=4096",
                "-Wl,--build-id=none", "-o", str(out_so),
            ], env=env)
            run_cmd([str(NDK_STRIP), "--strip-unneeded", str(out_so)], env=env)
            out_so.chmod(0o644)
            hashes[rname] = sha256_bytes(out_so.read_bytes())
            bins[rname] = out_so
        assert hashes["r1_short"] == hashes["r2_long_different_tz_dir"], f"{out_name} R1!=R2: {hashes}"
        final_so = out_dir / out_name
        final_so.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(bins["r1_short"], final_so)
        raw = final_so.read_bytes()
        dyn = subprocess.check_output([str(NDK_READELF), "-dW", str(final_so)], text=True)
        dynsym = subprocess.check_output([str(NDK_READELF), "--dyn-syms", "-W", str(final_so)], text=True)
        notes = subprocess.check_output([str(NDK_READELF), "-n", str(final_so)], text=True)
        phdr = subprocess.check_output([str(NDK_READELF), "-lW", str(final_so)], text=True)
        needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
        assert set(needed) <= {"libc.so", "libdl.so"}, f"Unexpected DT_NEEDED for {out_name}: {needed}"
        assert "[libdijun_sidecar_notrace_shim.so]" in dyn and "(SONAME)" in dyn
        assert "BTI" in notes and "PAC" in notes and "RWE" not in phdr and "TEXTREL" not in dyn
        assert raw.count(str(HOME).encode()) == 0
        for req_sym in (
            "__open_2", "__openat_2", "open", "open64", "openat", "openat64",
            "fopen", "access", "faccessat", "stat", "lstat", "fstatat",
            "dijun_notrace_should_suppress_path", "dijun_notrace_should_suppress_at",
        ):
            assert req_sym in dynsym, f"Missing symbol {req_sym} in {out_name}"
        (log_dir / f"arm64_readelf_{out_name}.log").write_text(
            f"=== {out_name} ({vtag}) ===\n{dyn}\n{notes}\n{dynsym}\n", encoding="utf-8"
        )
        results[vtag] = {
            "name": out_name,
            "r1_sha256": hashes["r1_short"],
            "r2_sha256": hashes["r2_long_different_tz_dir"],
            "r1_eq_r2": True,
            "size_bytes": len(raw),
            "dt_needed": needed,
            "bti": True,
            "pac": True,
            "rwx": 0,
            "textrel": 0,
            "home_leak": 0,
        }
        print(f"[PASS] ARM64 {out_name} ({vtag}) R1==R2 sha256={hashes['r1_short'][:16]}... size={len(raw)} DT_NEEDED={needed}")
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="CAM-S1 3-mode host tests + deterministic ARM64 build gate")
    ap.add_argument("--bsp-root", type=Path, default=Path(__file__).resolve().parents[3])
    ap.add_argument("--work-dir", type=Path, default=HOME / ".cache/paeonia-tmp/r8_r10_cam_s1/build_gate")
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--log-dir", type=Path, required=True)
    args = ap.parse_args()

    args.bsp_root = args.bsp_root.resolve()
    args.work_dir.mkdir(parents=True, exist_ok=True)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    args.log_dir.mkdir(parents=True, exist_ok=True)

    res = {
        "host_3mode": run_host_3mode_suites(args.bsp_root, args.work_dir, args.log_dir),
        "arm64_cam_provider_ctl": build_cam_provider_ctl_arm64(args.bsp_root, args.work_dir, args.out_dir, args.log_dir),
        "arm64_sidecar_init": build_sidecar_init_arm64(args.bsp_root, args.work_dir, args.out_dir, args.log_dir),
        "arm64_notrace_shim": build_notrace_shim_arm64(args.bsp_root, args.work_dir, args.out_dir, args.log_dir),
    }
    (args.log_dir / "cam_s1_build_and_3mode_summary.json").write_text(
        json.dumps(res, indent=2) + "\n", encoding="utf-8"
    )
    print("CAM_S1_BUILD_AND_3MODE_GATE=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
