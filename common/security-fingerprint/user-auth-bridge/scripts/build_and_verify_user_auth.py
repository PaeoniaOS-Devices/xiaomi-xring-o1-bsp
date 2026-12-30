#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Deterministic ARM64 OHOS musl build (Clean R1 == Clean R2), ELF/ABI/4K __cfi_check
gates, and 3-mode host sanitizer verification (Normal / ASan+UBSan+LSan / TSan) across
both UserAuth & Fingerprint security test suites for dijun UserAuth HDI 4.1
(libuser_auth_interface_service_4.1.z.so).

Strictly offline pure offline: zero adb/hdc/fastboot/serial calls, zero recursive-remove,
zero /tmp or /dev/shm usage for build artifacts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
UA_ROOT = SCRIPT_DIR.parent
SEC_ROOT = UA_ROOT.parent
FP_SRC = SEC_ROOT / "fingerprint-vdi"
MFP_SRC = SEC_ROOT / "mfp-ctl"
TESTS_DIR = SEC_ROOT / "tests"
REPO_ROOT = UA_ROOT.parents[4]  # ${HOME}/dijun
HOME = Path.home()

HMOS_BASE = REPO_ROOT / "local-build"
OUT_BASE = HMOS_BASE / "mod03-vpu-r3p3-build-20261203/user_auth"
BUILD_TMP = REPO_ROOT / ".build_tmp/ua_r3p3"

W43_ROOT = HMOS_BASE / "w43-p0-fp-security-20261126"
W43_VDI_INC = W43_ROOT / "src/hmos_vdi/include"
W43_UA_INC = W43_ROOT / "src/ua_include"
VDI_SYSROOT = HMOS_BASE / "phase2-mitee-huks-biometrics-20261118/work/donor115/sysroot"
BASELINE_SO = HMOS_BASE / "w49g-t5-fp-selinux-20261130/out/libuser_auth_interface_service_4.1.z.so"
HDF_HDI_INC = (Path(os.environ.get("PAEONIA_OHOS_DEPS", "").strip() or "/opt/ohos-deps") / "ohos-foundation/drivers_hdf_core/interfaces/inner_api/hdi")
HDF_UTILS_INC = (Path(os.environ.get("PAEONIA_OHOS_DEPS", "").strip() or "/opt/ohos-deps") / "ohos-foundation/drivers_hdf_core/interfaces/inner_api/utils")

LLVM_ROOT = Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm")
LLVM_BIN = LLVM_ROOT / "bin"
OHOS_CXX = LLVM_BIN / "clang++"
LLVM_STRIP = LLVM_BIN / "llvm-strip"
READELF = LLVM_BIN / "llvm-readelf"
OBJDUMP = LLVM_BIN / "llvm-objdump"
NM = LLVM_BIN / "llvm-nm"
CXX_INC = LLVM_ROOT / "include/c++/v1"
MUSL_INC = (Path(os.environ.get("PAEONIA_SYSROOT", "").strip() or "/opt/ohos-sysroot") / "aarch64-linux-musl/include")

BUILTINS_AARCH64 = LLVM_ROOT / "lib/clang/18/lib/linux/libclang_rt.builtins-aarch64.a"
if not BUILTINS_AARCH64.is_file():
    BUILTINS_AARCH64 = LLVM_ROOT / "lib/clang/18/lib/linux/aarch64-unknown-linux-musl/lib/linux/libclang_rt.builtins-aarch64.a"
if not BUILTINS_AARCH64.is_file():
    BUILTINS_AARCH64 = LLVM_ROOT / "lib/clang/18/lib/aarch64-unknown-linux-musl/libclang_rt.builtins.a"

HOST_CC = Path(shutil.which("clang") or "/usr/bin/clang")
HOST_CXX = Path(shutil.which("clang++") or "/usr/bin/clang++")

EXPECTED_DT_NEEDED = {"libutils.z.so", "libc++.so", "libc.so"}
FORBIDDEN_SYMS = {
    "abort", "assert", "__assert", "__assert_fail", "__assert_rtn",
    "exit", "_exit", "_Exit", "quick_exit",
    "_ZSt9terminatev", "__cxa_call_unexpected",
    "_ZNSt3__h22__libcpp_verbose_abortEPKcz",
    "_ZNSt6__ndk122__libcpp_verbose_abortEPKcz",
    "fchmod", "fchmodat", "__emutls_get_address",
}


def det_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.update({
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
        "SOURCE_DATE_EPOCH": "1735689600",
        "ZERO_AR_DATE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    if extra:
        env.update(extra)
    return env


def safe_clean_dir(path: Path) -> None:
    if not path.exists():
        return
    for root, dirs, files in os.walk(path, topdown=False, followlinks=False):
        rpath = Path(root)
        for fn in files:
            p = rpath / fn
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
            os.unlink(p)
        for dn in dirs:
            dp = rpath / dn
            if dp.is_symlink():
                os.unlink(dp)
            else:
                try:
                    os.chmod(dp, 0o700)
                except OSError:
                    pass
                os.rmdir(dp)
    os.rmdir(path)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_checked(argv: list[str | Path], env: dict[str, str] | None = None, cwd: Path | None = None) -> str:
    cmd = [str(a) for a in argv]
    p = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env or det_env(),
    )
    if p.returncode != 0:
        raise RuntimeError(f"Command failed (rc={p.returncode}): {' '.join(cmd)}\n{p.stdout}")
    return p.stdout


def parse_elf_exports_and_undefs(elf_path: Path) -> tuple[set[str], set[str], list[dict]]:
    out = run_checked([READELF, "-Ws", "--dyn-syms", elf_path])
    exports_all = set()
    exports_base = set()
    undefs = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 8 or not parts[0].endswith(":"):
            continue
        sym_type, bind, ndx, raw_name = parts[3], parts[4], parts[6], parts[7]
        base_name = raw_name.split("@")[0]
        if ndx == "UND":
            if base_name:
                undefs.append({"name": base_name, "raw": raw_name, "bind": bind, "type": sym_type})
        else:
            if bind in ("GLOBAL", "WEAK") and base_name:
                exports_all.add(base_name)
                exports_all.add(raw_name)
                exports_base.add(base_name)
    return exports_all, exports_base, undefs


def compile_ohos_so(round_dir: Path) -> Path:
    obj_dir = round_dir / "obj"
    tmp_dir = round_dir / "tmp"
    out_dir = round_dir / "out"
    for d in (obj_dir, tmp_dir, out_dir):
        d.mkdir(parents=True, exist_ok=True)
    env = det_env({"TMPDIR": str(tmp_dir)})
    res_inc = run_checked([OHOS_CXX, "-print-resource-dir"], env=env).strip() + "/include"

    pmap = [
        f"-ffile-prefix-map={REPO_ROOT}=/ua_repo",
        f"-ffile-prefix-map={W43_ROOT}=/ua_w43",
        f"-ffile-prefix-map={round_dir}=/ua_build",
        f"-ffile-prefix-map={HOME}=/ua_ext",
    ]
    ohos_vdi_cxx = [
        "--target=aarch64-linux-ohos", "-std=c++17", "-O2",
        "-Wall", "-Wextra", "-Werror", "-Wno-#warnings",
        "-fno-ident", "-g0", "-fPIC", "-fno-rtti", "-fno-exceptions",
        "-ffunction-sections", "-fdata-sections", "-fstack-protector-strong",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D__OHOS__", "-D_GNU_SOURCE", "-DNDEBUG",
        "-D_LIBCPP_HAS_MUSL_LIBC", "-D_LIBCPP_PROVIDES_DEFAULT_RUNE_TABLE",
        "-D_LIBCPP_PSTL_CPU_BACKEND_SERIAL", "-D_LIBCPP_HAS_NO_STD_MODULES",
        "-D_LIBCPP_HAS_NO_LIBRARY_ALIGNED_ALLOCATION",
        *pmap,
        "-nostdinc", "-nostdinc++",
        "-isystem", str(CXX_INC), "-isystem", str(MUSL_INC), "-isystem", res_inc,
        f"-I{HDF_HDI_INC}", f"-I{HDF_UTILS_INC}",
        f"-I{W43_UA_INC}", f"-I{W43_VDI_INC}",
        "-include", str(W43_UA_INC / "platform_cpp_config.h"),
        "-include", str(W43_VDI_INC / "no_abort_libcpp.h"),
        "-include", str(W43_VDI_INC / "ohos_musl_fdsan.h"),
    ]

    ua_obj = obj_dir / "user_auth.o"
    out_so = out_dir / "libuser_auth_interface_service_4.1.z.so"
    run_checked([
        OHOS_CXX, *ohos_vdi_cxx,
        "-c", UA_ROOT / "user_auth_interface_service_4_1.cpp",
        "-o", ua_obj,
    ], env=env)
    run_checked([
        OHOS_CXX, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-shared",
        "-Wl,-soname,libuser_auth_interface_service_4.1.z.so",
        "-Wl,-z,max-page-size=4096,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--gc-sections", "-Wl,--build-id=none",
        f"-Wl,--version-script={UA_ROOT / 'user_auth_interface_service_4_1.map'}",
        ua_obj,
        VDI_SYSROOT / "libutils.z.so", VDI_SYSROOT / "libc++.so", VDI_SYSROOT / "libc.so",
        BUILTINS_AARCH64, "-o", out_so,
    ], env=env)
    run_checked([LLVM_STRIP, "--strip-unneeded", out_so], env=env)
    os.chmod(out_so, 0o644)
    return out_so


def run_host_test_mode(work_dir: Path, mode: str, opt_flag: str, san_flags: list[str], extra_env: dict[str, str]) -> dict:
    bdir = work_dir / f"host_{mode}"
    tdir = bdir / "tmp"
    sdir = BUILD_TMP / mode[0]
    bdir.mkdir(parents=True, exist_ok=True)
    tdir.mkdir(parents=True, exist_ok=True)
    sdir.mkdir(parents=True, exist_ok=True)
    env = det_env({"TMPDIR": str(tdir), "DIJUN_TEST_TMPDIR": str(sdir), **extra_env})

    c_flags = ["-std=c11", opt_flag, "-g", "-D_GNU_SOURCE", *san_flags]
    cxx_flags = [
        "-std=c++17", opt_flag, "-g", "-fno-rtti", "-pthread",
        "-D_GNU_SOURCE", "-DDIJUN_HOST_TEST_BUILD=1",
        "-Wall", "-Wextra", "-Wno-#warnings", "-Wno-unused-parameter",
        *san_flags,
    ]
    inc_flags = [
        f"-I{UA_ROOT}", f"-I{FP_SRC}", f"-I{MFP_SRC}",
        f"-I{W43_UA_INC}", f"-I{W43_VDI_INC}",
        f"-I{HDF_HDI_INC}", f"-I{HDF_UTILS_INC}",
    ]

    ref_o = bdir / "refbase.o"
    sock_o = bdir / "fp_sock.o"
    crypto_o = bdir / "fp_crypto.o"
    gx_o = bdir / "goodix_hal.o"
    br_o = bdir / "fp_bridge.o"
    fpvdi_o = bdir / "fp_vdi.o"
    fod_lib_o = bdir / "fod_lib.o"
    mfp_lib_o = bdir / "mfp_lib.o"
    fod_bin = bdir / "dijun_fod_touch_bridge_host"
    s_cancel = bdir / "test_w49f_t5_fp_cancel_suite"
    s_sec = bdir / "test_postw48_fp_security_suite"

    run_checked([HOST_CXX, *cxx_flags, f"-I{W43_VDI_INC}", "-c", W43_ROOT / "tests/refbase_host_shim.cpp", "-o", ref_o], env=env)
    run_checked([HOST_CC, *c_flags, f"-I{FP_SRC}", "-c", FP_SRC / "dijun_fp_sock_client.c", "-o", sock_o], env=env)
    run_checked([HOST_CC, *c_flags, f"-I{FP_SRC}", "-c", FP_SRC / "dijun_fp_crypto.c", "-o", crypto_o], env=env)
    run_checked([HOST_CC, *c_flags, "-DDIJUN_HOST_TEST_BUILD=1", f"-I{FP_SRC}", "-c", FP_SRC / "goodix_us_hal_client.c", "-o", gx_o], env=env)
    run_checked([HOST_CC, *c_flags, "-DDIJUN_HOST_TEST_BUILD=1", f"-I{FP_SRC}", "-c", FP_SRC / "dijun_fp_sidecar_bridge.c", "-o", br_o], env=env)
    run_checked([HOST_CXX, *cxx_flags, *inc_flags, "-c", FP_SRC / "fingerprint_auth_vdi_2_0.cpp", "-o", fpvdi_o], env=env)
    run_checked([HOST_CC, *c_flags, f"-I{FP_SRC}", FP_SRC / "dijun_fp_sock_client.c", FP_SRC / "dijun_fod_touch_bridge.c", "-lpthread", "-o", fod_bin], env=env)
    run_checked([HOST_CC, *c_flags, "-DDIJUN_FOD_BRIDGE_HOST_LIB=1", "-Wno-unused-function", f"-I{FP_SRC}", "-c", FP_SRC / "dijun_fod_touch_bridge.c", "-o", fod_lib_o], env=env)
    run_checked([HOST_CC, *c_flags, "-DDIJUN_FP_MFP_CTL_LIB_ONLY=1", f"-I{MFP_SRC}", "-c", MFP_SRC / "dijun_fp_mfp_ctl.c", "-o", mfp_lib_o], env=env)

    # Suite 1: test_w49f_t5_fp_cancel_suite (CancelEnrollment + new CancelAuthentication no-decrement / Fail-Closed)
    run_checked([
        HOST_CXX, *cxx_flags, *inc_flags,
        TESTS_DIR / "test_w49f_t5_fp_cancel_suite.cpp",
        fpvdi_o, ref_o, sock_o, crypto_o, gx_o, br_o,
        "-lpthread", "-ldl", "-o", s_cancel,
    ], env=env)
    out_cancel = run_checked([s_cancel, fod_bin], env=env).strip()
    assert "W49F_T5_FP_CANCEL_SUITE_PASS fd_delta=0" in out_cancel, out_cancel

    # Suite 2: test_postw48_fp_security_suite (5 adversarial Fail-Closed gates + genuine 5-fail lockout)
    run_checked([
        HOST_CXX, *cxx_flags, *inc_flags,
        TESTS_DIR / "test_postw48_fp_security_suite.cpp",
        ref_o, sock_o, crypto_o, gx_o, br_o, fod_lib_o, mfp_lib_o,
        "-lpthread", "-ldl", "-o", s_sec,
    ], env=env)
    out_sec = run_checked([s_sec], env=env).strip()
    assert "POSTW48_FP_SECURITY_SUITE_ALL_PASS false_accepts=0 fd_delta=0" in out_sec, out_sec

    return {
        "mode": mode,
        "fp_cancel_suite": out_cancel,
        "postw48_fp_security_suite": out_sec,
    }


def main() -> int:
    global OUT_BASE
    ap = argparse.ArgumentParser(description="Build & gate dijun UserAuth HDI 4.1")
    ap.add_argument("--out-dir", type=Path, default=OUT_BASE, help="Output directory for .z.so and reports")
    args = ap.parse_args()
    OUT_BASE = args.out_dir.resolve()
    OUT_BASE.mkdir(parents=True, exist_ok=True)
    log_dir = OUT_BASE / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    safe_clean_dir(BUILD_TMP)
    BUILD_TMP.mkdir(parents=True, exist_ok=True)

    try:
        # 1. Source hygiene audit
        for p in [
            UA_ROOT / "user_auth_interface_service_4_1.cpp",
            TESTS_DIR / "test_w49f_t5_fp_cancel_suite.cpp",
        ]:
            assert "\u00b7".encode("utf-8") not in p.read_bytes(), f"Forbidden U+00B7 in {p}"

        # 2. 3-mode host sanitizer suites (2 suites x 3 modes = 6/6)
        host_modes = [
            ("normal", "-O2", [], {}),
            (
                "asan_ubsan_lsan",
                "-O1",
                ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
                {
                    "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1:abort_on_error=1",
                    "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
                },
            ),
            (
                "tsan",
                "-O1",
                ["-fsanitize=thread", "-fno-omit-frame-pointer"],
                {"TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1"},
            ),
        ]
        host_results = {}
        for mname, opt_flag, sflags, senv in host_modes:
            res = run_host_test_mode(BUILD_TMP / "host_tests", mname, opt_flag, sflags, senv)
            host_results[mname] = res
            (log_dir / f"host_test_{mname}.log").write_text(
                f"=== test_w49f_t5_fp_cancel_suite ===\n{res['fp_cancel_suite']}\n\n"
                f"=== test_postw48_fp_security_suite ===\n{res['postw48_fp_security_suite']}\n",
                encoding="utf-8",
            )

        # 3. Clean R1 == Clean R2 ARM64 cross-compile
        so_r1 = compile_ohos_so(BUILD_TMP / "clean_r1")
        so_r2 = compile_ohos_so(BUILD_TMP / "clean_r2")
        sha_r1 = sha256_file(so_r1)
        sha_r2 = sha256_file(so_r2)
        assert sha_r1 == sha_r2, f"Non-deterministic ARM64 build: R1={sha_r1} != R2={sha_r2}"

        target_so = OUT_BASE / "libuser_auth_interface_service_4.1.z.so"
        shutil.copy2(so_r2, target_so)
        os.chmod(target_so, 0o644)
        raw_bin = target_so.read_bytes()
        assert b"/home/" not in raw_bin, "Host /home/ path leak in binary"

        # 4. ELF / ABI / CFI / symbol parity gates
        hdr = run_checked([READELF, "-h", target_so])
        dyn = run_checked([READELF, "-d", target_so])
        phdrs = run_checked([READELF, "-lW", target_so])
        notes = run_checked([READELF, "-n", target_so])
        dis = run_checked([OBJDUMP, "-d", target_so])
        nm_def = run_checked([NM, "-D", "--defined-only", target_so])

        assert "AArch64" in hdr
        sonames = re.findall(r"Library soname:\s*\[([^\]]+)\]", dyn)
        assert sonames == ["libuser_auth_interface_service_4.1.z.so"], sonames
        needed = set(re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn))
        assert needed == EXPECTED_DT_NEEDED, f"Unexpected DT_NEEDED: {needed}"
        assert "TEXTREL" not in dyn
        assert "GNU_RELRO" in phdrs and ("BIND_NOW" in dyn or "NOW" in dyn)
        assert not re.search(r"LOAD\s+.*\sRWE\s", phdrs)
        assert "AARCH64_PAC_PLT" not in dyn
        assert "BTI" in notes and "PAC" in notes
        assert not re.search(r"\bautia1716\b|\bhint\s+#0xc\b", dis)
        assert "__emutls" not in dis

        defined_syms: dict[str, int] = {}
        for ln in nm_def.splitlines():
            parts = ln.strip().split()
            if len(parts) >= 3:
                defined_syms[parts[2].split("@")[0]] = int(parts[0], 16)

        assert "__cfi_check" in defined_syms
        assert defined_syms["__cfi_check"] % 4096 == 0, f"__cfi_check not 4K aligned: 0x{defined_syms['__cfi_check']:x}"
        assert "UserAuthInterfaceImplGetInstance" in defined_syms
        assert "UserAuthInterfaceImplRelease" in defined_syms

        donor_pool = set()
        for p in sorted(VDI_SYSROOT.iterdir()):
            if ".so" in p.name:
                ex_all, _, _ = parse_elf_exports_and_undefs(p)
                donor_pool.update(ex_all)
        _, built_exports_base, built_undefs = parse_elf_exports_and_undefs(target_so)
        unresolved = [
            u["raw"] for u in built_undefs
            if u["bind"] != "WEAK" and u["name"] not in donor_pool and u["raw"] not in donor_pool
        ]
        assert not unresolved, f"Unresolved strong donor symbols: {unresolved}"
        forbidden_undefs = [u["name"] for u in built_undefs if u["name"] in FORBIDDEN_SYMS]
        assert not forbidden_undefs, f"Forbidden undefined symbols: {forbidden_undefs}"

        baseline_parity = None
        if BASELINE_SO.exists():
            _, base_exports_base, _ = parse_elf_exports_and_undefs(BASELINE_SO)
            extra = sorted(built_exports_base - base_exports_base)
            missing = sorted(base_exports_base - built_exports_base)
            assert not extra and not missing, f"Export drift vs baseline! extra={extra} missing={missing}"
            baseline_parity = {
                "baseline_path": str(BASELINE_SO.relative_to(REPO_ROOT)),
                "export_count": len(built_exports_base),
                "exact_match": True,
                "extra": extra,
                "missing": missing,
            }

        sums_path = OUT_BASE / "SHA256SUMS"
        sums_path.write_text(f"{sha_r2}  libuser_auth_interface_service_4.1.z.so\n", encoding="utf-8")
        sha_check = run_checked(["sha256sum", "-c", "SHA256SUMS"], cwd=OUT_BASE).strip()

        metrics = {
            "task": "MOD03-R3P3-USERAUTH-CANCEL-FIX",
            "mode": "offline",
            "artifact": "libuser_auth_interface_service_4.1.z.so",
            "output_path": str(target_so),
            "size_bytes": len(raw_bin),
            "r1_sha256": sha_r1,
            "r2_sha256": sha_r2,
            "r1_eq_r2": sha_r1 == sha_r2,
            "sha256sum_check": sha_check,
            "dt_needed": sorted(needed),
            "cfi_check_addr": f"0x{defined_syms['__cfi_check']:x}",
            "cfi_4k_aligned": True,
            "exported_symbols": sorted(built_exports_base),
            "baseline_export_parity": baseline_parity,
            "textrel": 0,
            "rwx": 0,
            "full_relro": True,
            "bti_pac": True,
            "bti_insns": len(re.findall(r"\bbti\b|\bhint\s+#0x2", dis)),
            "pac_insns": len(re.findall(r"\bpacibsp\b|\bpaciasp\b|\bautibsp\b|\bautiasp\b", dis)),
            "pac_plt": 0,
            "autia1716": 0,
            "donor_unresolved": 0,
            "home_path_leak": 0,
            "host_tests_3mode": host_results,
            "gate_pass": True,
        }
        (log_dir / "verify_metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(metrics, indent=2))
    finally:
        safe_clean_dir(BUILD_TMP)

    return 0


if __name__ == "__main__":
    sys.exit(main())
