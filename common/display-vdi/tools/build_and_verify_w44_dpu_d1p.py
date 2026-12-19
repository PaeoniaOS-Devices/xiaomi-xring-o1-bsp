#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
build_and_verify_w44_dpu_d1p.py — 100% Pure Offline (offline) Deterministic 2-Round
(R1 == R2) ARM64 OHOS Cross-Builder, ELF/Disassembly/Contract Gate, and Host
Normal + ASan+UBSan+LSan + TSan Test Runner for W44 DPU Solution D1+.

Strictly read-only outside w44-dpu-d1p-impl-20261127. Zero device commands.
Invoke with: PYTHONDONTWRITEBYTECODE=1 python3 -B tools/build_and_verify_w44_dpu_d1p.py
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

def _find_uniohos_ws_root(start: Path) -> Path:
    env_ws = os.environ.get("UNIOHOS_WORKSPACE")
    if env_ws:
        return Path(env_ws).resolve()
    for p in (start, *start.parents):
        if (p / "AGENTS.md").is_file() and (p / "outputs").is_dir():
            return p
    return start.parents[1].parent


HOME_DIR = Path.home()
PKG_ROOT = Path(__file__).resolve().parent.parent
UNIOHOS_WS = _find_uniohos_ws_root(PKG_ROOT)
HBASE = UNIOHOS_WS / "local-build"
SRC_ROOT = PKG_ROOT / "src"
COMP_SRC = SRC_ROOT / "composer_vdi"
BUF_SRC = SRC_ROOT / "buffer_vdi"
TEST_DIR = PKG_ROOT / "tests"
OUT_DIR = PKG_ROOT / "out"
LOG_DIR = PKG_ROOT / "logs"

LLVM_BIN = HOME_DIR / "paeonia-toolchains/llvm/bin"
LLVM_CLANG = LLVM_BIN / "clang"
LLVM_CLANGXX = LLVM_BIN / "clang++"
LLVM_READELF = LLVM_BIN / "llvm-readelf"
LLVM_NM = LLVM_BIN / "llvm-nm"
LLVM_OBJDUMP = LLVM_BIN / "llvm-objdump"
CLANG_INC = str(HOME_DIR / "paeonia-toolchains/llvm/lib/clang/18/include")
CXX_INC = str(HOME_DIR / "paeonia-toolchains/llvm/include/c++/v1")

MUSL_INCLUDE = HOME_DIR / "uniohos-sysroot/aarch64-linux-musl/include"
UPSTREAM_CPP_CONFIG = HOME_DIR / "uniohos-deps/ohos-headers/compat/platform/platform_cpp_config.h"
UPSTREAM_DISP_INC = HOME_DIR / "uniohos-deps/ohos-headers/compat/display/include"
DONOR_BUF_INC = HOME_DIR / "uniohos-deps/ohos-hdf-headers/display/buffer/vdi_base/include"
DONOR_BUF_HDI_INC = HOME_DIR / "uniohos-deps/ohos-hdf-headers/display/buffer/hdi_service/include"
DONOR_SYSROOT = HBASE / "vblank-source-closure/local-byof-sysroot"
RUNTIME_CXX = DONOR_SYSROOT / "libc++.so"
RUNTIME_LIBC = DONOR_SYSROOT / "libc.so"
DONOR_LIB64 = HOME_DIR / "local-byof/sysroot/lib64"
COMPOSER_UPSTREAM_TOOLS = HBASE / "display-vdi-ref/composer_vdi/tools"
COMPOSER_LOADER = DONOR_SYSROOT / "libdisplay_composer_service_1.5.z.so"

D1P_BUILD_TAG = "w49h-bootanim-splash-wake-20261130"

FORBIDDEN_NEEDED = {
    "liblog.so", "libcutils.so", "libc.so.6", "libdl.so.2", "libpthread.so.0",
    "libm.so.6", "libstdc++.so.6", "libexpat.so.1", "libdrm.so.2", "libz.so.1",
    "libchinadrm_opk_hw.z.so", "libteec_vendor.so", "libhisysevent.z.so",
}
FORBIDDEN_SYMS = {
    "fchmod", "fchmodat", "fchmodat2", "chmod", "chown", "fchown", "fchownat", "lchown",
    "abort", "__assert_fail", "exit", "_exit", "_Exit",
    "__emutls_get_address", "__emutls_register_common",
}
DONOR_DIRS = [
    DONOR_SYSROOT,
    DONOR_LIB64,
    DONOR_LIB64 / "chipset-sdk-sp",
    DONOR_LIB64 / "chipset-pub-sdk",
    DONOR_LIB64 / "chipset-sdk",
    DONOR_LIB64 / "platformsdk",
    DONOR_LIB64 / "ndk",
]
_DONOR_SYM_CACHE: dict[str, set[str]] = {}


def safe_clean_dir(target: Path) -> None:
    if not target.exists():
        return
    for p in sorted(target.rglob("*"), reverse=True):
        if p.is_symlink() or p.is_file():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    target.rmdir()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def det_env(tmp_dir: Path) -> dict[str, str]:
    tmp_dir.mkdir(parents=True, exist_ok=True)
    e = dict(os.environ)
    e["LC_ALL"] = "C"
    e["LANG"] = "C"
    e["TZ"] = "UTC"
    e["TMPDIR"] = str(tmp_dir)
    e["ZERO_AR_DATE"] = "1"
    e["SOURCE_DATE_EPOCH"] = "1764201600"
    e["PYTHONDONTWRITEBYTECODE"] = "1"
    e.pop("PYTHONHOME", None)
    e.pop("PYTHONPATH", None)
    return e


def donor_exported_syms(lib_name: str) -> set[str]:
    if lib_name in _DONOR_SYM_CACHE:
        return _DONOR_SYM_CACHE[lib_name]
    for d in DONOR_DIRS:
        p = d / lib_name
        if p.is_file():
            out = subprocess.check_output([str(LLVM_NM), "-D", "--defined-only", str(p)], text=True)
            syms = {
                ln.strip().split()[-1].split("@@")[0].split("@")[0]
                for ln in out.splitlines()
                if len(ln.strip().split()) >= 3
            }
            _DONOR_SYM_CACHE[lib_name] = syms
            return syms
    raise FileNotFoundError(f"Donor library not found: {lib_name}")


def lexical_scan_dir(src_dir: Path, label: str) -> None:
    forbidden_re = re.compile(
        r"\b(abort|assert|exit|_exit|_Exit|std::terminate|fchmod|fchmodat|chmod|chown|fchown)\b"
    )
    for sf in sorted(src_dir.rglob("*")):
        if sf.is_file() and sf.suffix in (".c", ".cpp", ".h") and "target-include" not in sf.parts:
            for idx, ln in enumerate(sf.read_text(encoding="utf-8").splitlines(), 1):
                s = ln.lstrip()
                if s.startswith("*") or s.startswith("//") or s.startswith("/*"):
                    continue
                code_only = re.sub(r'"(?:\\.|[^"\\])*"', '""', ln)
                code_only = re.sub(r"//.*$", "", code_only)
                m = forbidden_re.search(code_only)
                assert not m, f"{label} lexical violation {sf.name}:{idx}: {m.group(1)}"


def audit_ohos_elf(
    path: Path,
    objs: list[Path],
    expected_soname: str,
    expected_export_count: int,
    required_exports: list[str],
) -> dict:
    for obj in objs:
        onote = subprocess.check_output([str(LLVM_READELF), "-n", str(obj)], text=True)
        assert "BTI" in onote and "PAC" in onote, f"{expected_soname}: missing BTI+PAC note in {obj.name}:\n{onote}"
        oun = subprocess.check_output([str(LLVM_NM), "-u", str(obj)], text=True)
        obj_undef = {ln.strip().split()[-1] for ln in oun.splitlines() if ln.strip()}
        bad_obj = sorted(obj_undef & FORBIDDEN_SYMS)
        assert not bad_obj, f"{expected_soname}: forbidden symbol in {obj.name}: {bad_obj}"

    dyn = subprocess.check_output([str(LLVM_READELF), "-d", str(path)], text=True)
    ph = subprocess.check_output([str(LLVM_READELF), "-l", str(path)], text=True)
    notes = subprocess.check_output([str(LLVM_READELF), "-n", str(path)], text=True)
    usyms = subprocess.check_output([str(LLVM_NM), "-D", "-u", str(path)], text=True)
    dsyms = subprocess.check_output([str(LLVM_NM), "-D", "--defined-only", str(path)], text=True)
    asyms = subprocess.check_output([str(LLVM_NM), "-D", str(path)], text=True)
    dis = subprocess.check_output([str(LLVM_OBJDUMP), "-d", str(path)], text=True)

    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    soname_m = re.search(r"Library soname:\s*\[([^\]]+)\]", dyn)
    soname = soname_m.group(1) if soname_m else None
    assert soname == expected_soname, f"soname={soname} != {expected_soname}"
    assert needed == ["libc++.so", "libc.so"], f"DT_NEEDED={needed}"
    assert not (set(needed) & FORBIDDEN_NEEDED), f"forbidden DT_NEEDED={needed}"
    assert "RPATH" not in dyn and "RUNPATH" not in dyn, f"unexpected RPATH/RUNPATH in {expected_soname}"
    assert "TEXTREL" not in dyn, f"unexpected TEXTREL in {expected_soname}"

    undef = {ln.strip().split()[-1].split("@")[0] for ln in usyms.splitlines() if ln.strip()}
    exports = {ln.strip().split()[-1].split("@")[0] for ln in dsyms.splitlines() if len(ln.strip().split()) >= 3}
    donor_pool: set[str] = set()
    for lib in needed:
        donor_pool |= donor_exported_syms(lib)
    unresolved = sorted(s for s in undef if s not in donor_pool and not s.startswith("__cxa_"))
    assert not unresolved, f"{expected_soname}: unresolved UND syms against .115 donor: {unresolved}"
    forb = sorted((undef | exports) & FORBIDDEN_SYMS)
    assert not forb, f"{expected_soname}: forbidden syms: {forb}"
    emutls = [ln.strip() for ln in asyms.splitlines() if "emutls" in ln.lower()]
    assert not emutls, f"{expected_soname}: emutls leak: {emutls}"
    glibc_or_ndk = [s for s in undef if "GLIBC" in s or "_ZNSt3__1" in s or s.startswith("__android")]
    assert not glibc_or_ndk, f"{expected_soname}: ABI leak: {glibc_or_ndk}"

    missing_req = [s for s in required_exports if s not in exports]
    assert not missing_req, f"{expected_soname}: missing required exports: {missing_req}"
    assert len(exports) == expected_export_count, (
        f"{expected_soname}: export count={len(exports)} != {expected_export_count}"
    )

    autia1716 = len(re.findall(r"\bauti[ab]1716\b", dis))
    pac = len(re.findall(r"\bpac[ia]bsp\b|\bpaciasp\b|\bhint\s+#2[57]\b", dis))
    bti = len(re.findall(r"\bbti\b|\bhint\s+#3[2468]\b", dis))
    bti_note = "BTI" in notes
    pac_note = "PAC" in notes
    pac_plt = ("AARCH64_PAC_PLT" in dyn) or ("0x0000000070000003" in dyn)
    relro = "GNU_RELRO" in ph
    bind_now = ("BIND_NOW" in dyn) or ("NOW" in dyn)
    nx = bool(re.search(r"GNU_STACK.*\bRW\b", ph)) and ("RWE" not in ph)
    loads = [int(ln.split()[-1], 0) for ln in ph.splitlines() if ln.strip().startswith("LOAD")]
    raw = path.read_bytes()

    assert not pac_plt and autia1716 == 0, f"PAC_PLT={pac_plt} autia1716={autia1716}"
    assert pac > 0 and bti > 0 and bti_note and pac_note
    assert relro and bind_now and nx and loads and all(a >= 4096 for a in loads)

    return {
        "name": path.name,
        "soname": soname,
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "dt_needed": needed,
        "export_count": len(exports),
        "und_count": len(undef),
        "donor_unresolved": 0,
        "pac_insns": pac,
        "bti_insns": bti,
        "bti_note": bti_note,
        "pac_note": pac_note,
        "relro": relro,
        "bind_now": bind_now,
        "nx_stack": nx,
        "pac_plt": 0,
        "autia1716": 0,
        "fchmod": 0,
        "chmod": 0,
        "abort": 0,
        "assert_fail": 0,
        "exit": 0,
        "emutls": 0,
        "pass": True,
    }


def compute_src_id(target_dir: Path) -> str:
    h_all = hashlib.sha256()
    for p in sorted(target_dir.rglob("*")):
        if p.is_file() and p.suffix in (".c", ".h", ".cpp", ".map"):
            h_all.update(f"{sha256_file(p)}  {p.relative_to(target_dir).as_posix()}\n".encode("utf-8"))
    return h_all.hexdigest()[:12]


def build_composer_round(work_root: Path, rname: str, src_id: str) -> tuple[Path, list[Path]]:
    rdir = work_root / f"comp_{rname}"
    objs_dir, out_dir, tmp_dir = rdir / "objs", rdir / "out", rdir / "tmp"
    for d in (objs_dir, out_dir, tmp_dir):
        d.mkdir(parents=True, exist_ok=True)
    env = det_env(tmp_dir)

    lexical_scan_dir(COMP_SRC, "composer_vdi")

    prefix_flags = [
        f"-ffile-prefix-map={rdir}=/w44_d1p_build",
        f"-ffile-prefix-map={PKG_ROOT}=/w44_d1p_src",
        "-fno-ident",
        "-g0",
    ]
    build_defs = [
        f'-DDIJUN_VDI_BUILD_TAG="{D1P_BUILD_TAG}"',
        f'-DDIJUN_VDI_BUILD_SRC="{src_id}"',
        "-DNDEBUG",
    ]
    cflags = [
        "--target=aarch64-linux-ohos", "-mbranch-protection=pac-ret+b-key+bti", "-std=c11", "-O2", "-fPIC",
        "-fno-emulated-tls", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-D_LIBCPP_HAS_MUSL_LIBC=1", "-nostdinc",
        "-isystem", str(MUSL_INCLUDE), "-isystem", CLANG_INC, "-I", str(COMP_SRC),
    ] + build_defs + prefix_flags
    cxxflags = [
        "--target=aarch64-linux-ohos", "-mbranch-protection=pac-ret+b-key+bti", "-std=c++17", "-O2", "-fPIC",
        "-fno-emulated-tls", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-D_LIBCPP_HAS_MUSL_LIBC=1", "-D_LIBCPP_PSTL_CPU_BACKEND_SERIAL=1", "-nostdinc", "-nostdinc++",
        "-isystem", CXX_INC, "-isystem", CLANG_INC, "-isystem", str(MUSL_INCLUDE),
        "-isystem", str(COMP_SRC / "target-include"), "-isystem", str(UPSTREAM_DISP_INC / "vdi-only"),
        "-isystem", str(UPSTREAM_DISP_INC), "-isystem", str(DONOR_BUF_INC), "-I", str(COMP_SRC),
        "-include", str(UPSTREAM_CPP_CONFIG),
    ] + build_defs + prefix_flags

    o_drm = objs_dir / "dijun_drm.o"
    o_aod = objs_dir / "dijun_aod_renderer.o"
    o_sys = objs_dir / "dijun_sys.o"
    o_ent = objs_dir / "dijun_vdi_entry.o"
    compile_cmds = [
        [str(LLVM_CLANG), *cflags, "-c", str(COMP_SRC / "dijun_drm.c"), "-o", str(o_drm)],
        [str(LLVM_CLANG), *cflags, "-c", str(COMP_SRC / "dijun_aod_renderer.c"), "-o", str(o_aod)],
        [str(LLVM_CLANG), *cflags, "-c", str(COMP_SRC / "dijun_sys.c"), "-o", str(o_sys)],
        [str(LLVM_CLANGXX), *cxxflags, "-c", str(COMP_SRC / "dijun_vdi_entry.cpp"), "-o", str(o_ent)],
    ]
    with ThreadPoolExecutor(max_workers=min(len(compile_cmds), os.cpu_count() or 4)) as ex:
        for fut in [ex.submit(subprocess.run, cmd, env=env, check=True) for cmd in compile_cmds]:
            fut.result()

    out_so = out_dir / "libdisplay_composer_vdi_impl.z.so"
    subprocess.run([
        str(LLVM_CLANGXX), "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-shared", "-nostdlib",
        "-Wl,-soname,libdisplay_composer_vdi_impl.z.so",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,-z,max-page-size=4096", "-Wl,--build-id=none",
        f"-Wl,--version-script={COMP_SRC / 'exports.map'}",
        str(o_drm), str(o_aod), str(o_sys), str(o_ent), str(RUNTIME_CXX), str(RUNTIME_LIBC), "-o", str(out_so),
    ], env=env, check=True)
    out_so.chmod(0o644)
    return out_so, [o_drm, o_aod, o_sys, o_ent]


def build_buffer_round(work_root: Path, rname: str, src_id: str) -> tuple[Path, list[Path]]:
    rdir = work_root / f"buf_{rname}"
    objs_dir, out_dir, tmp_dir = rdir / "objs", rdir / "out", rdir / "tmp"
    for d in (objs_dir, out_dir, tmp_dir):
        d.mkdir(parents=True, exist_ok=True)
    env = det_env(tmp_dir)

    lexical_scan_dir(BUF_SRC, "buffer_vdi")

    out_obj = objs_dir / "dijun_buffer_vdi.o"
    out_so = out_dir / "libdisplay_buffer_vdi_impl.z.so"
    cxxflags = [
        "--target=aarch64-linux-ohos", "-mbranch-protection=pac-ret+b-key+bti", "-std=c++17", "-O2", "-fPIC",
        "-fno-emulated-tls", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        "-D_LIBCPP_HAS_MUSL_LIBC=1", "-D_LIBCPP_PSTL_CPU_BACKEND_SERIAL=1", "-DNDEBUG",
        f'-DDIJUN_BUF_VDI_BUILD_TAG="{D1P_BUILD_TAG}-{src_id}"',
        "-include", str(UPSTREAM_CPP_CONFIG),
        "-nostdinc", "-nostdinc++",
        "-isystem", CXX_INC, "-isystem", CLANG_INC, "-isystem", str(MUSL_INCLUDE),
        "-isystem", str(DONOR_BUF_INC), "-isystem", str(DONOR_BUF_HDI_INC),
        "-isystem", str(UPSTREAM_DISP_INC / "display/buffer"), "-isystem", str(UPSTREAM_DISP_INC),
        "-I", str(BUF_SRC),
        f"-ffile-prefix-map={rdir}=/w44_d1p_buf_build",
        f"-ffile-prefix-map={PKG_ROOT}=/w44_d1p_src",
        "-fno-ident", "-g0",
    ]
    subprocess.run([str(LLVM_CLANGXX), *cxxflags, "-c", str(BUF_SRC / "dijun_buffer_vdi.cpp"), "-o", str(out_obj)], env=env, check=True)
    subprocess.run([
        str(LLVM_CLANGXX), "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-shared", "-nostdlib",
        "-Wl,-soname,libdisplay_buffer_vdi_impl.z.so",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,-z,max-page-size=4096", "-Wl,--build-id=sha1",
        f"-Wl,--version-script={BUF_SRC / 'exports.dijun.buffer.map'}",
        str(out_obj), str(RUNTIME_CXX), str(RUNTIME_LIBC), "-o", str(out_so),
    ], env=env, check=True)
    out_so.chmod(0o644)
    return out_so, [out_obj]


def run_composer_host_suite(work_root: Path, mode: str, san_flags: list[str], tests: list[str]) -> dict[str, str]:
    hdir = work_root / f"host_comp_{mode}"
    hdir.mkdir(parents=True, exist_ok=True)
    cxx_host = "/usr/bin/clang++"
    c_host = "/usr/bin/clang"
    host_defs = [f'-DDIJUN_VDI_BUILD_TAG="{D1P_BUILD_TAG}"', '-DDIJUN_VDI_BUILD_SRC="hosttest"']
    cflags = [
        "-std=c11", "-O1", "-g", "-fPIC", "-pthread", "-DDIJUN_HOST_TEST=1",
        "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        *host_defs, *san_flags, "-I", str(COMP_SRC), "-I", str(TEST_DIR),
    ]
    cxxflags = [
        "-std=c++17", "-O1", "-g", "-fPIC", "-pthread", "-DDIJUN_HOST_TEST=1",
        "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-cpp",
        *host_defs, *san_flags,
        "-isystem", str(COMP_SRC / "target-include"),
        "-isystem", str(UPSTREAM_DISP_INC / "vdi-only"),
        "-isystem", str(UPSTREAM_DISP_INC),
        "-isystem", str(DONOR_BUF_INC),
        "-I", str(COMP_SRC), "-I", str(TEST_DIR),
    ]
    o_drm, o_aod, o_mock, o_ent = hdir / "drm.o", hdir / "aod.o", hdir / "mock.o", hdir / "ent.o"
    base_cmds = [
        [c_host, *cflags, "-c", str(COMP_SRC / "dijun_drm.c"), "-o", str(o_drm)],
        [c_host, *cflags, "-c", str(COMP_SRC / "dijun_aod_renderer.c"), "-o", str(o_aod)],
        [c_host, *cflags, "-c", str(TEST_DIR / "mock_drm.c"), "-o", str(o_mock)],
        [cxx_host, *cxxflags, "-c", str(COMP_SRC / "dijun_vdi_entry.cpp"), "-o", str(o_ent)],
    ]
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 8) as ex:
        for fut in [ex.submit(subprocess.run, cmd, check=True) for cmd in base_cmds]:
            fut.result()

    results: dict[str, str] = {}
    env = os.environ.copy()
    if "address" in " ".join(san_flags):
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
    if "thread" in " ".join(san_flags):
        env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

    def _build_and_run_comp(tname: str) -> tuple[str, str]:
        tobj = hdir / f"{tname}.o"
        tbin = hdir / tname
        subprocess.run([cxx_host, *cxxflags, "-c", str(TEST_DIR / tname), "-o", str(tobj)], check=True)
        subprocess.run([
            cxx_host, *san_flags, str(o_drm), str(o_aod), str(o_mock), str(o_ent), str(tobj),
            "-lpthread", "-ldl", "-o", str(tbin),
        ], check=True)
        p = subprocess.run([str(tbin)], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (LOG_DIR / f"{mode}_{tname}.log").write_text(p.stdout, encoding="utf-8")
        if p.returncode != 0:
            raise RuntimeError(f"{mode} {tname} failed ({p.returncode}):\n{p.stdout[-2500:]}")
        return tname, "PASS"

    with ThreadPoolExecutor(max_workers=min(len(tests), os.cpu_count() or 8)) as ex:
        for tname, st in ex.map(_build_and_run_comp, tests):
            results[tname] = st
    return results


def run_buffer_host_suite(work_root: Path, mode: str, san_flags: list[str], tests: list[str]) -> dict[str, str]:
    hdir = work_root / f"host_buf_{mode}"
    hdir.mkdir(parents=True, exist_ok=True)
    cxx_host = "/usr/bin/clang++"
    c_host = "/usr/bin/clang"
    cflags = [
        "-std=c11", "-O1", "-g", "-fPIC", "-pthread", "-DDIJUN_HOST_TEST=1",
        "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        f'-DDIJUN_VDI_BUILD_TAG="{D1P_BUILD_TAG}"', '-DDIJUN_VDI_BUILD_SRC="hosttest"',
        *san_flags, "-I", str(COMP_SRC), "-I", str(TEST_DIR),
    ]
    cxxflags = [
        "-std=c++17", "-O1", "-g", "-fPIC", "-pthread", "-DDIJUN_HOST_TEST=1",
        "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-#warnings",
        f'-DDIJUN_BUF_VDI_BUILD_TAG="{D1P_BUILD_TAG}-host"',
        f'-DDIJUN_BUF_LOG_PRIMARY="{hdir / "buf-primary.log"}"',
        f'-DDIJUN_BUF_LOG_FALLBACK="{hdir / "buf-fallback.log"}"',
        *san_flags,
        "-isystem", str(DONOR_BUF_INC),
        "-isystem", str(DONOR_BUF_HDI_INC),
        "-isystem", str(UPSTREAM_DISP_INC / "display/buffer"),
        "-isystem", str(UPSTREAM_DISP_INC),
        "-I", str(BUF_SRC), "-I", str(COMP_SRC), "-I", str(TEST_DIR),
    ]
    buf_wraps = [
        "-Wl,--wrap=open", "-Wl,--wrap=ioctl", "-Wl,--wrap=close",
        "-Wl,--wrap=stat", "-Wl,--wrap=getxattr",
    ]
    o_buf = hdir / "buf_vdi.o"
    o_drm = hdir / "drm_for_buf.o"
    o_aod = hdir / "aod_for_buf.o"
    o_mock = hdir / "mock_for_buf.o"
    subprocess.run([cxx_host, *cxxflags, "-c", str(BUF_SRC / "dijun_buffer_vdi.cpp"), "-o", str(o_buf)], check=True)
    subprocess.run([c_host, *cflags, "-c", str(COMP_SRC / "dijun_drm.c"), "-o", str(o_drm)], check=True)
    subprocess.run([c_host, *cflags, "-c", str(COMP_SRC / "dijun_aod_renderer.c"), "-o", str(o_aod)], check=True)
    subprocess.run([c_host, *cflags, "-c", str(TEST_DIR / "mock_drm.c"), "-o", str(o_mock)], check=True)

    results: dict[str, str] = {}
    env = os.environ.copy()
    if "address" in " ".join(san_flags):
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=0"
        env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
    if "thread" in " ".join(san_flags):
        env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

    for tname in tests:
        tobj = hdir / f"{tname}.o"
        tbin = hdir / tname
        subprocess.run([cxx_host, *cxxflags, "-c", str(TEST_DIR / tname), "-o", str(tobj)], check=True)
        subprocess.run([
            cxx_host, *san_flags, str(o_buf), str(o_drm), str(o_aod), str(o_mock), str(tobj),
            *buf_wraps, "-lpthread", "-ldl", "-o", str(tbin),
        ], check=True)
        p = subprocess.run([str(tbin)], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (LOG_DIR / f"{mode}_{tname}.log").write_text(p.stdout, encoding="utf-8")
        if p.returncode != 0:
            raise RuntimeError(f"{mode} {tname} failed ({p.returncode}):\n{p.stdout[-2500:]}")
        results[tname] = "PASS"
    return results


def main() -> int:
    global OUT_DIR, LOG_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", choices=["build", "all"], default="all")
    ap.add_argument("--out-dir", type=Path, default=None)
    ap.add_argument("--log-dir", type=Path, default=None)
    args = ap.parse_args()

    if args.out_dir is not None:
        OUT_DIR = args.out_dir.resolve()
    if args.log_dir is not None:
        LOG_DIR = args.log_dir.resolve()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="dijun_w48_dpu_"))
    try:
        comp_src_id = compute_src_id(COMP_SRC)
        buf_src_id = compute_src_id(BUF_SRC)

        with ThreadPoolExecutor(max_workers=4) as ex:
            fc1 = ex.submit(build_composer_round, work, "r1", comp_src_id)
            fc2 = ex.submit(build_composer_round, work, "r2", comp_src_id)
            fb1 = ex.submit(build_buffer_round, work, "r1", buf_src_id)
            fb2 = ex.submit(build_buffer_round, work, "r2", buf_src_id)
            c_r1, c_objs1 = fc1.result()
            c_r2, _ = fc2.result()
            b_r1, b_objs1 = fb1.result()
            b_r2, _ = fb2.result()
        cs1, cs2 = sha256_file(c_r1), sha256_file(c_r2)
        assert cs1 == cs2, f"composer_vdi R1 != R2: {cs1} != {cs2}"
        out_comp = OUT_DIR / "libdisplay_composer_vdi_impl.z.so"
        shutil.copy2(c_r1, out_comp)
        out_comp.chmod(0o644)

        bs1, bs2 = sha256_file(b_r1), sha256_file(b_r2)
        assert bs1 == bs2, f"buffer_vdi R1 != R2: {bs1} != {bs2}"
        out_buf = OUT_DIR / "libdisplay_buffer_vdi_impl.z.so"
        shutil.copy2(b_r1, out_buf)
        out_buf.chmod(0o644)

        env = det_env(work / "gate")
        ve = subprocess.run([
            "python3", "-B", str(COMPOSER_UPSTREAM_TOOLS / "verify_exports.py"),
            "--dso", str(out_comp),
            "--required", str(COMPOSER_UPSTREAM_TOOLS / "required_symbols.txt"),
            "--allowed", str(COMPOSER_UPSTREAM_TOOLS / "w38_allowed_symbols.txt"),
            "--runtime", str(RUNTIME_CXX), "--runtime", str(RUNTIME_LIBC),
        ], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=True)
        (LOG_DIR / "composer_verify_exports.log").write_text(ve.stdout, encoding="utf-8")

        vc = subprocess.run([
            "python3", "-B", str(COMPOSER_UPSTREAM_TOOLS / "check_vdi_contract.py"),
            "--loader", str(COMPOSER_LOADER), "--candidate", str(out_comp),
        ], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=True)
        (LOG_DIR / "composer_vdi_contract.log").write_text(vc.stdout, encoding="utf-8")

        comp_elf = audit_ohos_elf(
            out_comp, c_objs1, "libdisplay_composer_vdi_impl.z.so", 59,
            ["RegHotPlugCallback", "PrepareDisplayLayers", "Commit", "SetHdrMetaData",
             "CreateVirtualDisplay", "DestroyVirtualDisplay", "SetVirtualDisplayBuffer",
             "RegRefreshCallback", "RegHwcEventCallback",
             "RegSeamlessChangeCallback", "RegDisplayVBlankIdleCallback"],
        )
        buf_elf = audit_ohos_elf(
            out_buf, b_objs1, "libdisplay_buffer_vdi_impl.z.so", 14,
            [
                "CreateDisplayBufferVdi",
                "DestroyDisplayBufferVdi",
                "_ZN7gralloc20GrallocAttrBufferMgr15AllocAttrBufferERNS_10PrivHandleE",
                "_ZN7gralloc20GrallocAttrBufferMgr14FreeAttrBufferERNS_10PrivHandleE",
                "_ZN7gralloc20GrallocAttrBufferMgr11SetMetadataERNS_10PrivHandleEjRKNSt3__h6vectorIhNS3_9allocatorIhEEEE",
                "_ZN7gralloc20GrallocAttrBufferMgr11GetMetadataERNS_10PrivHandleEjRNSt3__h6vectorIhNS3_9allocatorIhEEEE",
                "_ZN7gralloc20GrallocAttrBufferMgr16ListMetadataKeysERNS_10PrivHandleERNSt3__h6vectorIjNS3_9allocatorIjEEEE",
                "_ZN7gralloc20GrallocAttrBufferMgr16EraseMetadataKeyERNS_10PrivHandleEj",
                "_ZN7gralloc21GrallocCompressionMgrC1Ev",
                "_ZN7gralloc21GrallocCompressionMgrD1Ev",
                "_ZN7gralloc21GrallocCompressionMgr21DetermineCompressTypeERKNS_11GrAllocInfoE",
                "_ZN7gralloc17GrallocMemInfoMgrC1Ev",
                "_ZN7gralloc17GrallocMemInfoMgrD1Ev",
                "_ZN7gralloc17GrallocMemInfoMgr10GetMemInfoERKNS_11GrAllocInfoERNS_7MemInfoE",
            ],
        )

        report: dict = {
            "build_tag": D1P_BUILD_TAG,
            "composer_src_id": comp_src_id,
            "buffer_src_id": buf_src_id,
            "r1_eq_r2": {
                "libdisplay_composer_vdi_impl.z.so": True,
                "libdisplay_buffer_vdi_impl.z.so": True,
            },
            "elf_gates": {
                "libdisplay_composer_vdi_impl.z.so": comp_elf,
                "libdisplay_buffer_vdi_impl.z.so": buf_elf,
            },
        }

        if args.phase == "all":
            comp_tests = [
                "test_dp_vblank_uaf.cpp",
                "test_composer_vdi_w43_aod.cpp",
                "test_composer_vdi_d1p.cpp",
                "test_postw48_dpu_rch_ltpo_hdr.cpp",
                "test_w49b_t1_aod_ltpo_comp.cpp",
                "test_w49d_t2_disp_ltpo_aod.cpp",
                "test_w49d_r7b_bootanim_bl_and_log.cpp",
                "test_w49f_t2_ltpo_7tier_aod_rpu.cpp",
                "test_w49g_t2_aod_ltpo_callbacks.cpp",
                "test_w49h_boot_splash90_handoff.cpp",
                "test_mod03_r3p3_dmta_crop_slice.cpp",
            ]
            buf_tests = [
                "test_buffer_vdi_d1p.cpp",
                "test_w49b_t1_buffer_dmta.cpp",
                "test_w49f_t2_buffer_vpu_afbc.cpp",
                "test_gralloc_priv_compat.cpp",
            ]
            report["host_tests"] = {
                "composer_normal": run_composer_host_suite(work, "normal", [], comp_tests),
                "composer_asan_ubsan_lsan": run_composer_host_suite(
                    work, "asan_ubsan_lsan", ["-fsanitize=address,undefined,leak"], comp_tests
                ),
                "composer_tsan": run_composer_host_suite(
                    work, "tsan", ["-fsanitize=thread"], comp_tests
                ),
                "buffer_normal": run_buffer_host_suite(work, "normal", [], buf_tests),
                "buffer_asan_ubsan_lsan": run_buffer_host_suite(
                    work, "asan_ubsan_lsan", ["-fsanitize=address,undefined,leak"], buf_tests
                ),
                "buffer_tsan": run_buffer_host_suite(
                    work, "tsan", ["-fsanitize=thread"], buf_tests
                ),
            }

        report["gate_pass"] = True
        (LOG_DIR / "d1p_build_and_gate_report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    finally:
        safe_clean_dir(work)


if __name__ == "__main__":
    raise SystemExit(main())
