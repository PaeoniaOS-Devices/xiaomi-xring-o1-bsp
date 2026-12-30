#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
CAM-S1/S2 (b000027 Track-2) 3-Mode Host Sanitizer Gate + Deterministic R1 == R2
ARM64 Cross-Builder (`dijun_camera_daemon`, `xring_cam_host` with
`Os4AidlHalBackend` + `CamBackendRouter`, and `xring_cam_arbiter_stub`),
persisting verbatim per-binary cross-compile logs (`arm64_compile_<bin>.log`)
and `llvm-nm -D` symbol audits.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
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
MAIN_WS = Path(os.environ.get("DIJUN_MAIN_WS", str(HOME / "uniohos-workspace")))
HBASE = MAIN_WS / "local-build"

OHOS_ROOT = Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm")
OHOS_CC = OHOS_ROOT / "bin/clang"
OHOS_CXX = OHOS_ROOT / "bin/clang++"
OHOS_NM = OHOS_ROOT / "bin/llvm-nm"
OHOS_READELF = OHOS_ROOT / "bin/llvm-readelf"
OHOS_STRIP = OHOS_ROOT / "bin/llvm-strip"
OHOS_CLANG_INC = OHOS_ROOT / "lib/clang/18/include"
OHOS_CXX_INC = OHOS_ROOT / "include/c++/v1"
OHOS_BUILTINS = OHOS_ROOT / "lib/clang/18/lib/linux/aarch64-unknown-linux-musl/lib/linux/libclang_rt.builtins-aarch64.a"
MUSL_INC = (Path(os.environ.get("PAEONIA_SYSROOT", "").strip() or "/opt/ohos-sysroot") / "aarch64-linux-musl/include")
UPSTREAM_CPP_CONFIG = (Path(os.environ.get("PAEONIA_OHOS_DEPS", "").strip() or "/opt/ohos-deps") / "ohos-headers/compat/platform/platform_cpp_config.h")

CAM_SYSROOT = HBASE / "phase2-ril-codec-camera-20261118/local-byof/system/sysroot"
CAM_VND = HBASE / "phase2-ril-codec-camera-20261118/local-byof/system/vendor/lib64"
UA_FALLBACK_INC = HBASE / "w43-p0-fp-security-20261126/src/ua_include"
HDF_HDI_INC = next(
    (p for p in (
        (Path(os.environ.get("PAEONIA_OHOS_DEPS", "").strip() or "/opt/ohos-deps") / "ohos-foundation/drivers_hdf_core/interfaces/inner_api/hdi"),
        UA_FALLBACK_INC,
    ) if (p / "hdi_base.h").is_file()
), UA_FALLBACK_INC)
HDF_UTILS_INC = next(
    (p for p in (
        (Path(os.environ.get("PAEONIA_OHOS_DEPS", "").strip() or "/opt/ohos-deps") / "ohos-foundation/drivers_hdf_core/interfaces/inner_api/utils"),
        UA_FALLBACK_INC,
    ) if (p / "hdf_base.h").is_file()
), UA_FALLBACK_INC)
OH_IPC_INC = next(
    (p for p in (
        (Path(os.environ.get("PAEONIA_OHOS_DEPS", "").strip() or "/opt/ohos-deps") / "ohos-ipc/ipc/interfaces/innerkits/ipc_core/include"),
        UA_FALLBACK_INC,
    ) if (p / "iremote_broker.h").is_file()
), UA_FALLBACK_INC)
CAM_LIBSURFACE = next(
    (p for p in (
        HBASE / "w38-cam-flash-ae-20261124/cam_ae_ref/work/ref115/libsurface.z.so",
        HBASE / "cam-profile-ref/cam_ref/work/ref115/libsurface.z.so",
        HBASE / "gpu-bridge-followup/scratch/m90-bins/libsurface.z.so",
    ) if p.is_file()
), CAM_SYSROOT / "libsurface.z.so")
DONOR_MUSL_130 = HOME / ".cache/paeonia-tmp/r8_r10_3b_mitee_find/r8r9_extracted/ld-musl-aarch64.so.1"
V17_INTERPOSE_SYM = "_ZN4OHOS3HDI6Camera4V1_714CameraHostStub15OnRemoteRequestEjRNS_13MessageParcelES5_RNS_13MessageOptionE"

NDK_BIN = (Path(os.environ.get("ANDROID_NDK_HOME", "").strip() or "/opt/android-ndk") / "toolchains/llvm/prebuilt/linux-x86_64/bin")
BIONIC_CXX = NDK_BIN / "aarch64-linux-android35-clang++"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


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


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, log_path: Path | None = None) -> str:
    r = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(r.stdout, encoding="utf-8")
    if r.returncode != 0:
        raise RuntimeError(f"Command failed rc={r.returncode}: {' '.join(cmd)}\n{r.stdout[-3000:]}")
    return r.stdout


def run_cmd_logged(cmd: list[str], env: dict[str, str] | None, transcript: list[str]) -> str:
    rendered = " ".join(shlex.quote(c) for c in cmd)
    r = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    transcript.append(f"$ {rendered}")
    if r.stdout:
        transcript.append(r.stdout.rstrip("\n"))
    transcript.append(f"[exit={r.returncode}]")
    if r.returncode != 0:
        raise RuntimeError(f"Command failed rc={r.returncode}: {rendered}\n{r.stdout[-3000:]}")
    return r.stdout


def audit_test_exports_and_hardening(bin_path: Path, kind: str, log_dir: Path,
                                     required_exports: set[str] | None = None,
                                     check_donor_musl: bool = False) -> dict:
    raw = bin_path.read_bytes()
    dyn = subprocess.check_output([str(OHOS_READELF), "-d", str(bin_path)], text=True)
    notes = subprocess.check_output([str(OHOS_READELF), "-n", str(bin_path)], text=True)
    phdr = subprocess.check_output([str(OHOS_READELF), "-l", "-W", str(bin_path)], text=True)
    nm_def = subprocess.check_output([str(OHOS_NM), "-D", "--defined-only", str(bin_path)], text=True)
    (log_dir / f"llvm_nm_D_{bin_path.name}.log").write_text(nm_def, encoding="utf-8")

    defined_syms = [ln.strip().split()[-1] for ln in nm_def.splitlines() if len(ln.strip().split()) >= 3]
    test_exports = [s for s in defined_syms if re.search(r"(_test|Test|mock_|MOCK_)", s)]
    assert not test_exports, f"FORBIDDEN *_test* exports in {bin_path.name}: {test_exports[:10]}"

    if required_exports:
        for req in required_exports:
            assert req in defined_syms, f"Missing required export {req} in {bin_path.name}"

    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    bti = "BTI" in notes
    pac = "PAC" in notes
    rwx = "RWE" in phdr
    home_leak = raw.count(str(HOME).encode())
    assert bti and pac and not rwx and home_leak == 0, (
        f"Hardening failed on {bin_path.name}: bti={bti} pac={pac} rwx={rwx} home_leak={home_leak}"
    )

    # Wave C4 (Decision 3B): Mechanical zero legacy RCI bridge & zero CPU LUT pipeline scan
    # across both dynamic symbol table and raw stripped ELF binary bytes.
    forbidden_legacy_tokens = (
        b"os4_hal_bridge",
        b"Os4HalBridge",
        b"legacy_rci",
        b"LEGACY_RCI",
        b"legacy_os4_bridge_keep",
        b"hald8_color_lut_pipeline",
        b"DijunHald8ColorLutPipeline",
        b"librcam_rci_provider_wrapper",
    )
    legacy_hits = [tok.decode("ascii") for tok in forbidden_legacy_tokens if tok in raw or tok.decode("ascii") in nm_def]
    assert not legacy_hits, f"FORBIDDEN legacy bridge/CPU-LUT markers in {bin_path.name}: {legacy_hits}"

    missing_musl: list[str] = []
    if check_donor_musl and DONOR_MUSL_130.is_file():
        usyms = subprocess.check_output([str(OHOS_NM), "-D", "-u", str(bin_path)], text=True)
        dsyms = subprocess.check_output([str(OHOS_NM), "-D", "--defined-only", str(DONOR_MUSL_130)], text=True)
        undef = sorted({ln.strip().split()[-1].split("@")[0] for ln in usyms.splitlines() if ln.strip()})
        provided = {ln.strip().split()[-1].split("@")[0] for ln in dsyms.splitlines() if len(ln.strip().split()) >= 3}
        missing_musl = sorted(s for s in undef if s not in provided)
        assert not missing_musl, f"Missing Donor musl symbols in {bin_path.name}: {missing_musl}"

    return {
        "name": bin_path.name,
        "kind": kind,
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "dt_needed": needed,
        "defined_dyn_sym_count": len(defined_syms),
        "test_export_count": 0,
        "donor_musl_missing_count": len(missing_musl),
        "bti": bti,
        "pac": pac,
        "rwx": 0,
        "home_leak": 0,
        "legacy_bridge_refs": 0,
        "readelf_notes": notes.strip(),
        "readelf_dynamic": dyn.strip(),
    }


def run_host_3mode_cam_s2(bsp_root: Path, work_dir: Path, log_dir: Path) -> dict:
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

    cam_root = bsp_root / "bsp/camera-daemon"
    src_cam = cam_root / "src/cam/src"
    inc_cam = cam_root / "src/cam/include"
    src_ctrl = cam_root / "src"
    tests_dir = cam_root / "tests"

    results: dict = {
        "cam_s1_s2_aidl_backend": {},
        "b000028_t2_camera_torch_deadlock": {},
        "cam_wave_c1_full_engine": {},
        "cam_wave_c4_legacy_purge_and_reap": {},
        "b000026_t5_camera_fps_torch_ipc_exif": {},
        "fix_r8_r7_cam_color_video_thumb": {},
        "b000046_r3_cam_4fixes": {},
    }
    transcript: list[str] = []
    for mname, cflags, ldflags, menv in modes:
        mdir = work_dir / f"host_s2_{mname}"
        safe_clean_dir(mdir)
        mdir.mkdir(parents=True)

        c_obj = mdir / "cam_provider_sidecar_ctrl.o"
        c_cmd = [
            "/usr/bin/clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread",
            *cflags, f"-I{src_ctrl}",
            "-c", str(src_ctrl / "cam_provider_sidecar_ctrl.c"), "-o", str(c_obj),
        ]
        transcript.append(f"=== cam_s1_s2_aidl_backend ({mname}) ===")
        run_cmd_logged(c_cmd, None, transcript)

        cxx_srcs = [
            src_cam / "os4_aidl_hal_backend.cpp",
            src_cam / "cam_backend_router.cpp",
            src_cam / "cam_server_core.cpp",
            src_cam / "cam_hal_utils.cpp",
            src_cam / "cam_client_session.cpp",
            src_cam / "ohos_metadata_codec.cpp",
            src_cam / "jpeg_encoder.cpp",
            src_cam / "cam_hfr_slmt_pipeline.cpp",
            src_cam / "cam_ultraraw_dps.cpp",
            tests_dir / "test_b000027_t2_cam_s1_s2_aidl_backend.cpp",
        ]
        objs = [str(c_obj)]
        def compile_one(sp: Path) -> tuple[str, str]:
            o = mdir / f"{sp.name}.o"
            cmd = [
                "/usr/bin/clang++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-pthread",
                "-DDIJUN_HOST_UNITTEST=1", "-D_GNU_SOURCE",
                *cflags, f"-I{inc_cam}", f"-I{src_cam}", f"-I{src_ctrl}",
                "-c", str(sp), "-o", str(o),
            ]
            run_cmd(cmd)
            return str(o), " ".join(shlex.quote(c) for c in cmd)

        with ThreadPoolExecutor(max_workers=9) as ex:
            for obj_p, rendered_cc in ex.map(compile_one, cxx_srcs):
                objs.append(obj_p)
                transcript.append(f"$ {rendered_cc}\n[exit=0]")

        tbin = mdir / "test_b000027_t2_cam_s1_s2"
        link_cmd = ["/usr/bin/clang++", "-pthread", *objs, *ldflags, "-ldl", "-lm", "-o", str(tbin)]
        run_cmd_logged(link_cmd, None, transcript)

        rscratch = work_dir / f"rt_s2_{mname[:3]}"
        safe_clean_dir(rscratch)
        rscratch.mkdir(parents=True)
        env = dict(os.environ, TMPDIR=str(rscratch), **menv)
        run_args = [str(tbin), str(rscratch), str(bsp_root)]
        out = run_cmd_logged(run_args, env, transcript)
        (log_dir / f"host_b000027_t2_cam_s1_s2_{mname}.log").write_text(
            "$ " + " ".join(shlex.quote(c) for c in c_cmd) + "\n"
            + "$ " + " ".join(shlex.quote(c) for c in link_cmd) + "\n"
            + "$ " + " ".join(shlex.quote(c) for c in run_args) + "\n"
            + out + "[exit=0]\n",
            encoding="utf-8",
        )
        last = out.strip().splitlines()[-1]
        assert "fail=0 fd_delta=0" in last, f"Unexpected test summary ({mname}): {last}"
        results["cam_s1_s2_aidl_backend"][mname] = last
        print(f"[PASS] cam_s1_s2_aidl_backend ({mname}): {last}")

        # b000028-T2: Targeted Torch S1!=S2 deadlock + client crash regression (Normal / ASan / TSan)
        d_mdir = work_dir / f"host_s2_deadlock_{mname}"
        safe_clean_dir(d_mdir)
        d_mdir.mkdir(parents=True)
        d_srcs = [
            src_cam / "cam_server_core.cpp",
            src_cam / "cam_hal_utils.cpp",
            src_cam / "cam_client_session.cpp",
            src_cam / "dijun_buffer_producer_ipc.cpp",
            src_cam / "ohos_metadata_codec.cpp",
            src_cam / "jpeg_encoder.cpp",
            src_cam / "cam_ext_ctrl_uds.cpp",
            src_cam / "cam_hfr_slmt_pipeline.cpp",
            src_cam / "cam_ultraraw_dps.cpp",
            tests_dir / "test_b000028_t2_camera_torch_deadlock.cpp",
        ]
        transcript.append(f"=== b000028_t2_camera_torch_deadlock ({mname}) ===")
        def compile_dl(sp: Path) -> tuple[str, str]:
            o = d_mdir / f"{sp.name}.o"
            cmd = [
                "/usr/bin/clang++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-pthread",
                "-DDIJUN_HOST_UNITTEST=1", "-D_GNU_SOURCE",
                *cflags, f"-I{inc_cam}", f"-I{src_cam}",
                "-c", str(sp), "-o", str(o),
            ]
            run_cmd(cmd)
            return str(o), " ".join(shlex.quote(c) for c in cmd)

        d_objs: list[str] = []
        d_first_cc = ""
        with ThreadPoolExecutor(max_workers=8) as ex:
            for obj_p, rendered_cc in ex.map(compile_dl, d_srcs):
                if not d_first_cc:
                    d_first_cc = rendered_cc
                d_objs.append(obj_p)
                transcript.append(f"$ {rendered_cc}\n[exit=0]")
        dbin = d_mdir / "test_b000028_t2_camera_torch_deadlock"
        dlink_cmd = ["/usr/bin/clang++", "-pthread", *d_objs, *ldflags, "-ldl", "-lm", "-o", str(dbin)]
        run_cmd_logged(dlink_cmd, None, transcript)
        dscratch = work_dir / f"rt_dl_{mname[:3]}"
        safe_clean_dir(dscratch)
        dscratch.mkdir(parents=True)
        denv = dict(os.environ, TMPDIR=str(dscratch), **menv)
        drun_args = [str(dbin), str(dscratch)]
        dout = run_cmd_logged(drun_args, denv, transcript)
        (log_dir / f"host_b000028_t2_camera_torch_deadlock_{mname}.log").write_text(
            "$ " + d_first_cc + "\n"
            + "$ " + " ".join(shlex.quote(c) for c in dlink_cmd) + "\n"
            + "$ " + " ".join(shlex.quote(c) for c in drun_args) + "\n"
            + dout + "[exit=0]\n",
            encoding="utf-8",
        )
        dlast = dout.strip().splitlines()[-1]
        assert "fail=0 fd_delta=0" in dlast, f"Unexpected deadlock test summary ({mname}): {dlast}"
        results["b000028_t2_camera_torch_deadlock"][mname] = dlast
        print(f"[PASS] b000028_t2_camera_torch_deadlock ({mname}): {dlast}")

        # Wave C1: Full-engine 4-pillar regression suite (Normal / ASan+UBSan+LSan / TSan)
        wc1_test = tests_dir / "test_cam_wave_c1_full_engine.cpp"
        if wc1_test.is_file():
            w_mdir = work_dir / f"host_s2_wave_c1_{mname}"
            safe_clean_dir(w_mdir)
            w_mdir.mkdir(parents=True)
            w_srcs = [
                src_cam / "os4_aidl_hal_backend.cpp",
                src_cam / "cam_backend_router.cpp",
                src_cam / "cam_server_core.cpp",
                src_cam / "cam_hal_utils.cpp",
                src_cam / "cam_client_session.cpp",
                src_cam / "dijun_buffer_producer_ipc.cpp",
                src_cam / "ohos_metadata_codec.cpp",
                src_cam / "jpeg_encoder.cpp",
                src_cam / "hald8_color_session_arbiter.cpp",
                src_cam / "cam_ext_ctrl_uds.cpp",
                src_cam / "cam_hfr_slmt_pipeline.cpp",
                src_cam / "cam_ultraraw_dps.cpp",
                wc1_test,
            ]
            transcript.append(f"=== cam_wave_c1_full_engine ({mname}) ===")
            def compile_wc1(sp: Path) -> tuple[str, str]:
                o = w_mdir / f"{sp.name}.o"
                cmd = [
                    "/usr/bin/clang++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-pthread",
                    "-DDIJUN_HOST_UNITTEST=1", "-D_GNU_SOURCE",
                    *cflags, f"-I{inc_cam}", f"-I{src_cam}", f"-I{src_ctrl}",
                    "-c", str(sp), "-o", str(o),
                ]
                run_cmd(cmd)
                return str(o), " ".join(shlex.quote(c) for c in cmd)

            w_objs: list[str] = [str(c_obj)]
            w_first_cc = ""
            with ThreadPoolExecutor(max_workers=13) as ex:
                for obj_p, rendered_cc in ex.map(compile_wc1, w_srcs):
                    if not w_first_cc:
                        w_first_cc = rendered_cc
                    w_objs.append(obj_p)
                    transcript.append(f"$ {rendered_cc}\n[exit=0]")
            wbin = w_mdir / "test_cam_wave_c1_full_engine"
            wlink_cmd = ["/usr/bin/clang++", "-pthread", *w_objs, *ldflags, "-ldl", "-lm", "-o", str(wbin)]
            run_cmd_logged(wlink_cmd, None, transcript)
            wscratch = work_dir / f"rt_wc1_{mname[:3]}"
            safe_clean_dir(wscratch)
            wscratch.mkdir(parents=True)
            wenv = dict(os.environ, TMPDIR=str(wscratch), **menv)
            wrun_args = [str(wbin), str(wscratch), str(bsp_root)]
            wout = run_cmd_logged(wrun_args, wenv, transcript)
            (log_dir / f"host_cam_wave_c1_full_engine_{mname}.log").write_text(
                "$ " + w_first_cc + "\n"
                + "$ " + " ".join(shlex.quote(c) for c in wlink_cmd) + "\n"
                + "$ " + " ".join(shlex.quote(c) for c in wrun_args) + "\n"
                + wout + "[exit=0]\n",
                encoding="utf-8",
            )
            wlast = wout.strip().splitlines()[-1]
            assert "fail=0 fd_delta=0" in wlast, f"Unexpected Wave C1 test summary ({mname}): {wlast}"
            results["cam_wave_c1_full_engine"][mname] = wlast
            print(f"[PASS] cam_wave_c1_full_engine ({mname}): {wlast}")

        # Wave C4: Legacy bridge purge + zero CPU fake algos + 0-process idle reclaim + xr_tuning gate
        wc4_test = tests_dir / "test_cam_wave_c4_legacy_purge_and_reap.cpp"
        if wc4_test.is_file():
            c4_mdir = work_dir / f"host_s2_wave_c4_{mname}"
            safe_clean_dir(c4_mdir)
            c4_mdir.mkdir(parents=True)
            c4_srcs = [
                src_cam / "os4_aidl_hal_backend.cpp",
                src_cam / "cam_backend_router.cpp",
                src_cam / "cam_server_core.cpp",
                src_cam / "cam_hal_utils.cpp",
                src_cam / "cam_client_session.cpp",
                src_cam / "dijun_buffer_producer_ipc.cpp",
                src_cam / "ohos_metadata_codec.cpp",
                src_cam / "jpeg_encoder.cpp",
                src_cam / "hald8_color_session_arbiter.cpp",
                src_cam / "cam_ext_ctrl_uds.cpp",
                src_cam / "cam_hfr_slmt_pipeline.cpp",
                src_cam / "cam_ultraraw_dps.cpp",
                wc4_test,
            ]
            transcript.append(f"=== cam_wave_c4_legacy_purge_and_reap ({mname}) ===")
            def compile_wc4(sp: Path) -> tuple[str, str]:
                o = c4_mdir / f"{sp.name}.o"
                cmd = [
                    "/usr/bin/clang++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-pthread",
                    "-DDIJUN_HOST_UNITTEST=1", "-D_GNU_SOURCE",
                    *cflags, f"-I{inc_cam}", f"-I{src_cam}", f"-I{src_ctrl}",
                    "-c", str(sp), "-o", str(o),
                ]
                run_cmd(cmd)
                return str(o), " ".join(shlex.quote(c) for c in cmd)

            c4_objs: list[str] = [str(c_obj)]
            c4_first_cc = ""
            with ThreadPoolExecutor(max_workers=13) as ex:
                for obj_p, rendered_cc in ex.map(compile_wc4, c4_srcs):
                    if not c4_first_cc:
                        c4_first_cc = rendered_cc
                    c4_objs.append(obj_p)
                    transcript.append(f"$ {rendered_cc}\n[exit=0]")
            c4bin = c4_mdir / "test_cam_wave_c4_legacy_purge_and_reap"
            c4link_cmd = ["/usr/bin/clang++", "-pthread", *c4_objs, *ldflags, "-ldl", "-lm", "-o", str(c4bin)]
            run_cmd_logged(c4link_cmd, None, transcript)
            c4scratch = work_dir / f"rt_wc4_{mname[:3]}"
            safe_clean_dir(c4scratch)
            c4scratch.mkdir(parents=True)
            c4env = dict(os.environ, TMPDIR=str(c4scratch), **menv)
            c4run_args = [str(c4bin), str(c4scratch), str(bsp_root)]
            c4out = run_cmd_logged(c4run_args, c4env, transcript)
            (log_dir / f"host_cam_wave_c4_legacy_purge_and_reap_{mname}.log").write_text(
                "$ " + c4_first_cc + "\n"
                + "$ " + " ".join(shlex.quote(c) for c in c4link_cmd) + "\n"
                + "$ " + " ".join(shlex.quote(c) for c in c4run_args) + "\n"
                + c4out + "[exit=0]\n",
                encoding="utf-8",
            )
            c4last = c4out.strip().splitlines()[-1]
            assert "fail=0 fd_delta=0" in c4last, f"Unexpected Wave C4 test summary ({mname}): {c4last}"
            results["cam_wave_c4_legacy_purge_and_reap"][mname] = c4last
            print(f"[PASS] cam_wave_c4_legacy_purge_and_reap ({mname}): {c4last}")

            # Wave C4 R1 P1-4: Restored non-legacy active core suites reusing c4 shared objects
            shared_objs = c4_objs[:-1]
            for rkey, rfile, rtok in [
                (
                    "b000026_t5_camera_fps_torch_ipc_exif",
                    tests_dir / "test_b000026_t5_camera_fps_torch_ipc_exif.cpp",
                    "B000026_T5_CAMERA_ALL_PASS",
                ),
                (
                    "fix_r8_r7_cam_color_video_thumb",
                    tests_dir / "test_fix_r8_r7_cam_color_video_thumb_20261217.cpp",
                    "FIX_R8_R7_CAM_COLOR_VIDEO_THUMB_ALL_PASS",
                ),
                (
                    "b000046_r3_cam_4fixes",
                    tests_dir / "test_b000046_r3_cam_4fixes.cpp",
                    "fail=0 fd_delta=0",
                ),
            ]:
                if not rfile.is_file():
                    continue
                transcript.append(f"=== {rkey} ({mname}) ===")
                robj, rcc = compile_wc4(rfile)
                transcript.append(f"$ {rcc}\n[exit=0]")
                rbin = c4_mdir / rfile.stem
                rlink_cmd = ["/usr/bin/clang++", "-pthread", *shared_objs, robj, *ldflags, "-ldl", "-lm", "-o", str(rbin)]
                run_cmd_logged(rlink_cmd, None, transcript)
                rscratch = work_dir / f"rt_{rkey[:10]}_{mname[:3]}"
                safe_clean_dir(rscratch)
                rscratch.mkdir(parents=True)
                renv = dict(os.environ, TMPDIR=str(rscratch), **menv)
                rrun_args = [str(rbin), str(rscratch)]
                rout = run_cmd_logged(rrun_args, renv, transcript)
                (log_dir / f"host_{rkey}_{mname}.log").write_text(
                    "$ " + rcc + "\n"
                    + "$ " + " ".join(shlex.quote(c) for c in rlink_cmd) + "\n"
                    + "$ " + " ".join(shlex.quote(c) for c in rrun_args) + "\n"
                    + rout + "[exit=0]\n",
                    encoding="utf-8",
                )
                rlast = rout.strip().splitlines()[-1]
                assert rtok in rlast, f"Unexpected {rkey} summary ({mname}): {rlast}"
                results[rkey][mname] = rlast
                print(f"[PASS] {rkey} ({mname}): {rlast}")

    (log_dir / "host_s2_3mode_compile_and_run_transcript.log").write_text(
        "\n".join(transcript) + "\n", encoding="utf-8"
    )
    return results


def build_arm64_cam_stack_r1_r2(bsp_root: Path, work_dir: Path, out_dir: Path, log_dir: Path) -> dict:
    cam_root = bsp_root / "bsp/camera-daemon"
    src_cam = cam_root / "src/cam/src"
    inc_cam = cam_root / "src/cam/include"
    build_root = work_dir / "arm64_cam_stack"

    built: dict[str, dict[str, Path]] = {}
    compile_logs: dict[str, list[str]] = {
        "dijun_camera_daemon": [],
        "xring_cam_arbiter_stub": [],
        "xring_cam_host": [],
    }

    for tag, tz in (("R1", "UTC"), ("R2_long_different_tz_dir", "Etc/GMT-8")):
        rdir = build_root / tag
        safe_clean_dir(rdir)
        obj = rdir / "obj"
        od = rdir / "out"
        obj.mkdir(parents=True)
        od.mkdir(parents=True)
        env = dict(os.environ, LC_ALL="C", LANG="C", TZ=tz, SOURCE_DATE_EPOCH="1765929600", ZERO_AR_DATE="1")

        def cam_ohos_flags(is_cxx: bool) -> list[str]:
            fl = [
                "--target=aarch64-linux-ohos",
                "-fPIE", "-fPIC", "-O2", "-fno-ident", "-g0",
                "-mbranch-protection=pac-ret+b-key+bti",
                "-Wall", "-Wextra", "-Werror", "-Wno-gnu-anonymous-struct",
                "-DNDEBUG", "-D__OHOS__=1", "-D_GNU_SOURCE",
                "-nostdinc", "-ffunction-sections", "-fdata-sections",
                f"-ffile-prefix-map={bsp_root}=/dijun_src",
                f"-ffile-prefix-map={rdir}=/dijun_obj",
                f"-ffile-prefix-map={HOME}=/dijun_ext",
                f"-I{inc_cam / 'compat'}", f"-I{inc_cam}",
                f"-I{HDF_HDI_INC}", f"-I{HDF_UTILS_INC}", f"-I{OH_IPC_INC}",
                f"-I{src_cam}",
            ]
            if is_cxx:
                fl += [
                    "-fno-rtti", "-fno-exceptions",
                    "-D_LIBCPP_HAS_MUSL_LIBC=1",
                    "-D_LIBCPP_PSTL_CPU_BACKEND_SERIAL=1",
                    "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE",
                    "-D_LIBCPP_AVAILABILITY_HAS_NO_VERBOSE_ABORT=1",
                    "-include", str(inc_cam / "compat/no_abort_libcpp.h"),
                    "-include", str(UPSTREAM_CPP_CONFIG),
                    "-include", str(inc_cam / "compat/ohos_musl_fdsan.h"),
                    "-std=c++17", "-nostdinc++", f"-isystem{OHOS_CXX_INC}",
                ]
            fl += [f"-isystem{OHOS_CLANG_INC}", f"-isystem{MUSL_INC}"]
            return fl

        crt_o = obj / "ohos_crt_start.o"
        tagged_jobs: list[tuple[str, list[str]]] = [
            ("dijun_camera_daemon", [str(OHOS_CC), "-std=c11", *cam_ohos_flags(False), "-c", str(src_cam / "ohos_crt_start.c"), "-o", str(crt_o)])
        ]

        cam_srcs = (
            "dijun_camera_daemon.cpp",
            "dijun_buffer_producer_ipc.cpp",
            "cam_client_session.cpp",
            "ohos_metadata_codec.cpp",
            "jpeg_encoder.cpp",
            "cam_ext_ctrl_uds.cpp",
            "cam_hfr_slmt_pipeline.cpp",
        )
        cam_objs = [obj / f"{s}.ohos.o" for s in cam_srcs]
        for s, o in zip(cam_srcs, cam_objs):
            tagged_jobs.append(("dijun_camera_daemon", [str(OHOS_CXX), *cam_ohos_flags(True), "-c", str(src_cam / s), "-o", str(o)]))

        arb_srcs = ("xring_cam_arbiter_stub.cpp", "cam_server_core.cpp", "cam_hal_utils.cpp", "jpeg_encoder.cpp", "cam_ultraraw_dps.cpp")
        arb_objs = [obj / f"{s}.arb.ohos.o" for s in arb_srcs]
        for s, o in zip(arb_srcs, arb_objs):
            tagged_jobs.append(("xring_cam_arbiter_stub", [str(OHOS_CXX), *cam_ohos_flags(True), "-nostdlib++", "-c", str(src_cam / s), "-o", str(o)]))

        host_flags = [
            "-std=c++17", "-O2", "-fno-ident", "-g0", "-fPIE",
            "-mbranch-protection=standard",
            "-Wall", "-Wextra", "-Werror",
            "-nostdlib++", "-fno-exceptions", "-fno-rtti",
            "-DNDEBUG", "-D_GNU_SOURCE",
            f"-ffile-prefix-map={bsp_root}=/dijun_src",
            f"-ffile-prefix-map={rdir}=/dijun_obj",
            f"-ffile-prefix-map={HOME}=/dijun_ext",
            f"-I{inc_cam}", f"-I{src_cam}",
        ]
        host_srcs = (
            "xring_cam_host.cpp",
            "cam_backend_router.cpp",
            "os4_aidl_hal_backend.cpp",
            "cam_server_core.cpp",
            "cam_hal_utils.cpp",
            "jpeg_encoder.cpp",
            "cam_hfr_slmt_pipeline.cpp",
            "cam_ultraraw_dps.cpp",
        )
        host_objs = [obj / f"{s}.bionic.o" for s in host_srcs]
        for s, o in zip(host_srcs, host_objs):
            tagged_jobs.append(("xring_cam_host", [str(BIONIC_CXX), *host_flags, "-c", str(src_cam / s), "-o", str(o)]))

        def exec_compile(item: tuple[str, list[str]]) -> tuple[str, list[str]]:
            bname, cmd = item
            lines: list[str] = []
            run_cmd_logged(cmd, env=env, transcript=lines)
            return bname, lines

        for k in compile_logs:
            compile_logs[k].append(f"=== PASS {tag} (TZ={tz}) ===")

        with ThreadPoolExecutor(max_workers=16) as ex:
            for bname, lines in ex.map(exec_compile, tagged_jobs):
                compile_logs[bname].extend(lines)

        cam_stubs = [str(CAM_VND / f"libcamera_stub_1.{i}.z.so") for i in range(9)]
        cam_deps = [
            str(CAM_SYSROOT / "libhdi.z.so"), str(CAM_SYSROOT / "libhdf_ipc_adapter.z.so"),
            str(CAM_SYSROOT / "libhdf_utils.z.so"), str(CAM_SYSROOT / "libipc_single.z.so"),
            str(CAM_SYSROOT / "libutils.z.so"), str(CAM_SYSROOT / "libhilog.so"),
            str(CAM_SYSROOT / "libc++.so"), str(CAM_SYSROOT / "libc.so"), str(OHOS_BUILTINS),
        ]
        out_daemon = od / "dijun_camera_daemon"
        run_cmd_logged([
            str(OHOS_CXX), "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-pie",
            "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
            "-Wl,--allow-shlib-undefined",
            "-Wl,-z,max-page-size=4096",
            "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack",
            "-Wl,--build-id=none", "-Wl,--gc-sections",
            f"-Wl,--export-dynamic-symbol={V17_INTERPOSE_SYM}",
            str(crt_o), *[str(o) for o in cam_objs],
            "-Wl,--no-as-needed", *cam_stubs, str(CAM_LIBSURFACE),
            "-Wl,--as-needed", *cam_deps,
            "-o", str(out_daemon),
        ], env=env, transcript=compile_logs["dijun_camera_daemon"])
        run_cmd_logged([str(OHOS_STRIP), "--strip-unneeded", str(out_daemon)], env=env, transcript=compile_logs["dijun_camera_daemon"])
        out_daemon.chmod(0o755)

        out_arb = od / "xring_cam_arbiter_stub"
        run_cmd_logged([
            str(OHOS_CXX), "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-pie",
            "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
            "-Wl,--as-needed",
            "-Wl,-z,max-page-size=4096",
            "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack",
            "-Wl,--build-id=none", "-Wl,--gc-sections",
            str(crt_o), *[str(o) for o in arb_objs], str(CAM_SYSROOT / "libc.so"), str(OHOS_BUILTINS),
            "-o", str(out_arb),
        ], env=env, transcript=compile_logs["xring_cam_arbiter_stub"])
        run_cmd_logged([str(OHOS_STRIP), "--strip-unneeded", str(out_arb)], env=env, transcript=compile_logs["xring_cam_arbiter_stub"])
        out_arb.chmod(0o755)

        out_host = od / "xring_cam_host"
        run_cmd_logged([
            str(BIONIC_CXX), "-pie", "-nostdlib++",
            "-Wl,--dynamic-linker=/system/bin/linker64",
            "-Wl,--as-needed",
            "-Wl,-z,max-page-size=4096",
            "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack",
            "-Wl,--build-id=none",
            *[str(o) for o in host_objs], "-ldl",
            "-o", str(out_host),
        ], env=env, transcript=compile_logs["xring_cam_host"])
        run_cmd_logged([str(OHOS_STRIP), "--strip-unneeded", str(out_host)], env=env, transcript=compile_logs["xring_cam_host"])
        out_host.chmod(0o755)

        built[tag] = {
            "dijun_camera_daemon": out_daemon,
            "xring_cam_arbiter_stub": out_arb,
            "xring_cam_host": out_host,
        }

    out_dir.mkdir(parents=True, exist_ok=True)
    summary: dict = {}
    for fn, kind, req_exp, chk_musl in (
        ("dijun_camera_daemon", "ohos_musl_pie", {V17_INTERPOSE_SYM}, False),
        ("xring_cam_arbiter_stub", "ohos_musl_pie", None, True),
        ("xring_cam_host", "bionic_pie", None, False),
    ):
        h1 = sha256_file(built["R1"][fn])
        h2 = sha256_file(built["R2_long_different_tz_dir"][fn])
        assert h1 == h2, f"R1!=R2 for {fn}: {h1} vs {h2}"
        dst = out_dir / fn
        shutil.copy2(built["R1"][fn], dst)
        aud = audit_test_exports_and_hardening(dst, kind, log_dir, req_exp, chk_musl)
        if fn == "xring_cam_host":
            assert set(aud["dt_needed"]).issubset({"libc.so", "libdl.so", "libm.so"}), f"host DT_NEEDED: {aud['dt_needed']}"
        if fn == "xring_cam_arbiter_stub":
            assert aud["dt_needed"] == ["libc.so"], f"arbiter DT_NEEDED: {aud['dt_needed']}"
        compile_logs[fn].append(f"=== AUDIT {fn} ===")
        compile_logs[fn].append(f"R1_SHA256={h1}")
        compile_logs[fn].append(f"R2_SHA256={h2}")
        compile_logs[fn].append(f"R1_EQ_R2=True SIZE={aud['size_bytes']} BTI={aud['bti']} PAC={aud['pac']} RWX=0 HOME_LEAK=0 TEST_EXPORTS=0 LEGACY_BRIDGE_REFS=0")
        compile_logs[fn].append(f"DT_NEEDED={aud['dt_needed']}")
        (log_dir / f"arm64_compile_{fn}.log").write_text("\n".join(compile_logs[fn]) + "\n", encoding="utf-8")

        aud_clean = {k: v for k, v in aud.items() if k not in ("readelf_notes", "readelf_dynamic")}
        aud_clean["r1_sha256"] = h1
        aud_clean["r2_sha256"] = h2
        aud_clean["r1_eq_r2"] = True
        summary[fn] = aud_clean
        print(f"[PASS] ARM64 {fn} R1==R2 sha256={h1[:16]}... size={aud['size_bytes']} BTI=1 PAC=1 test_exports=0 legacy_refs=0")

    return summary


def main() -> int:
    ap = argparse.ArgumentParser(description="CAM-S1/S2 3-mode host tests + deterministic ARM64 build gate")
    ap.add_argument("--bsp-root", type=Path, default=Path(__file__).resolve().parents[3])
    ap.add_argument("--work-dir", type=Path, default=HOME / ".cache/paeonia-tmp/b000027_t2_cam_s2")
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--log-dir", type=Path, required=True)
    args = ap.parse_args()

    args.bsp_root = args.bsp_root.resolve()
    args.work_dir.mkdir(parents=True, exist_ok=True)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    args.log_dir.mkdir(parents=True, exist_ok=True)

    res = {
        "host_3mode": run_host_3mode_cam_s2(args.bsp_root, args.work_dir, args.log_dir),
        "arm64_builds": build_arm64_cam_stack_r1_r2(args.bsp_root, args.work_dir, args.out_dir, args.log_dir),
    }
    (args.log_dir / "cam_s2_build_and_3mode_summary.json").write_text(
        json.dumps(res, indent=2) + "\n", encoding="utf-8"
    )
    print("CAM_S2_BUILD_AND_3MODE_GATE=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
