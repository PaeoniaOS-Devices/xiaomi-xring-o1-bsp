#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""b000029 Track 4 Item 1: Deterministic ARM64 R1==R2 builder & ELF gate for
libdijun_torch_bridge.so (pure OHOS musl DT_NEEDED=[libc.so], __cfi_check, BTI+PAC)
and dijun-torch-ctl (pure static musl, BTI+PAC), with min=6 mA, max=250 mA/ch.

Strictly offline; writes all scratch files inside NVMe --work-dir (never /tmp or /dev/shm).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

SCRIPT_DIR = Path(__file__).resolve().parent
TORCH_DIR = SCRIPT_DIR.parent
BSP_ROOT = TORCH_DIR.parents[2]
HOME = Path.home().resolve()

LLVM_ROOT = HOME / "paeonia-toolchains/llvm"
LLVM_BIN = LLVM_ROOT / "bin"
OHOS_CXX = LLVM_BIN / "clang++"
LLVM_STRIP = LLVM_BIN / "llvm-strip"
LLVM_READELF = LLVM_BIN / "llvm-readelf"
LLVM_OBJDUMP = LLVM_BIN / "llvm-objdump"
LLVM_NM = LLVM_BIN / "llvm-nm"

OHOS_CXX_INC = LLVM_ROOT / "include/c++/v1"
OHOS_RES_INC = LLVM_ROOT / "lib/clang/18/include"
MUSL_INC = HOME / "uniohos-sysroot/aarch64-linux-musl/include"
MUSL_LIB = HOME / "uniohos-sysroot/aarch64-linux-musl/lib"
BUILTINS = LLVM_ROOT / "lib/clang/18/lib/linux/aarch64-unknown-linux-musl/lib/linux/libclang_rt.builtins-aarch64.a"
DONOR_LIB = HOME / "uniohos-workspace/local-build/vblank-source-closure/local-byof-sysroot"

FORBIDDEN_UNDEF_SYMS = {
    "abort", "assert", "__assert", "__assert_fail", "__assert_rtn",
    "exit", "_exit", "_Exit", "quick_exit", "_ZSt9terminatev",
    "fchmod", "fchmodat",
    "__cxa_call_unexpected", "__cxa_guard_acquire", "__cxa_guard_release",
    "_ZNSt3__h22__libcpp_verbose_abortEPKcz",
    "_ZNSt6__ndk122__libcpp_verbose_abortEPKcz",
}


def sha256_file(path: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    sz = 0
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(1 << 20), b""):
            h.update(chunk)
            sz += len(chunk)
    return sz, h.hexdigest()


def run_cmd(cmd: list[str], *, env: dict[str, str], check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=180)
    if check and proc.returncode != 0:
        raise RuntimeError(f"CMD failed rc={proc.returncode}: {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
    return proc


def check_obj(obj: Path, env: dict[str, str]) -> None:
    out = run_cmd([str(LLVM_NM), "-u", str(obj)], env=env).stdout
    for ln in out.splitlines():
        toks = ln.split()
        if not toks:
            continue
        sym = toks[-1].split("@")[0]
        if sym in FORBIDDEN_UNDEF_SYMS:
            raise RuntimeError(f"Forbidden undefined symbol {sym} in {obj.name}")
        if sym.startswith("__emutls"):
            raise RuntimeError(f"Forbidden __emutls symbol {sym} in {obj.name}")
    notes = run_cmd([str(LLVM_READELF), "-n", str(obj)], env=env).stdout
    if "PAC" not in notes or "BTI" not in notes:
        raise RuntimeError(f"Missing PAC/BTI GNU property note in {obj.name}:\n{notes}")


def build_pair(out_dir: Path, tz: str) -> dict[str, tuple[int, str]]:
    out_dir.mkdir(parents=True, exist_ok=True)
    obj_dir = out_dir / "obj"
    obj_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env.update({
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": tz,
        "SOURCE_DATE_EPOCH": "1766275200",
        "TMPDIR": str(out_dir),
    })

    common_cxx = [
        str(OHOS_CXX),
        "--target=aarch64-linux-ohos",
        "-std=c++17",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-mbranch-protection=bti+pac-ret+b-key",
        "-fno-rtti",
        "-fno-exceptions",
        "-nostdlib++",
        "-fno-common",
        "-fdata-sections",
        "-ffunction-sections",
        "-fno-ident",
        "-g0",
        "-DNDEBUG",
        "-D_GNU_SOURCE",
        f"-ffile-prefix-map={BSP_ROOT}=/dijun-bsp",
        f"-fdebug-prefix-map={BSP_ROOT}=/dijun-bsp",
        f"-ffile-prefix-map={HOME}=/dijun-ext",
        "-nostdinc++",
        "-nostdinc",
        "-isystem", str(OHOS_CXX_INC),
        "-isystem", str(OHOS_RES_INC),
        "-isystem", str(MUSL_INC),
        f"-I{TORCH_DIR / 'include'}",
        f"-I{TORCH_DIR / 'src'}",
    ]

    so_path = out_dir / "libdijun_torch_bridge.so"
    ctl_path = out_dir / "dijun-torch-ctl"

    # 1. Pure OHOS musl shared library libdijun_torch_bridge.so (DT_NEEDED=[libc.so], __cfi_check)
    o_lib = obj_dir / "libdijun_torch_bridge.o"
    run_cmd([*common_cxx, "-fPIC", "-c", str(TORCH_DIR / "src/libdijun_torch_bridge.cpp"), "-o", str(o_lib)], env=env)
    check_obj(o_lib, env)
    run_cmd([
        str(OHOS_CXX),
        "--target=aarch64-linux-ohos",
        "-fuse-ld=lld",
        "-shared",
        "-nostdlib",
        "-Wl,-soname,libdijun_torch_bridge.so",
        "-Wl,--gc-sections",
        "-Wl,--build-id=none",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti,-z,max-page-size=4096",
        f"-Wl,--version-script={TORCH_DIR / 'exports.torch_bridge.map'}",
        str(o_lib),
        str(DONOR_LIB / "libc.so"),
        str(BUILTINS),
        "-o", str(so_path),
    ], env=env)
    run_cmd([str(LLVM_STRIP), "--strip-unneeded", str(so_path)], env=env)
    so_path.chmod(0o644)

    # 2. Pure static musl CLI dijun-torch-ctl
    o_ctl = obj_dir / "dijun-torch-ctl.o"
    run_cmd([*common_cxx, "-c", str(TORCH_DIR / "src/dijun-torch-ctl.cpp"), "-o", str(o_ctl)], env=env)
    check_obj(o_ctl, env)
    run_cmd([
        str(OHOS_CXX),
        "--target=aarch64-linux-ohos",
        "-fuse-ld=lld",
        "-static",
        "-nostdlib",
        "-Wl,--gc-sections",
        "-Wl,--build-id=none",
        "-Wl,-z,relro,-z,now,-z,noexecstack,-z,max-page-size=4096",
        str(MUSL_LIB / "crt1.o"),
        str(MUSL_LIB / "crti.o"),
        str(o_ctl),
        str(MUSL_LIB / "libc.a"),
        str(BUILTINS),
        str(MUSL_LIB / "crtn.o"),
        "-o", str(ctl_path),
    ], env=env)
    run_cmd([str(LLVM_STRIP), "--strip-unneeded", str(ctl_path)], env=env)
    ctl_path.chmod(0o755)

    return {
        "libdijun_torch_bridge.so": sha256_file(so_path),
        "dijun-torch-ctl": sha256_file(ctl_path),
    }


def audit_elf(path: Path, is_so: bool) -> dict[str, object]:
    env = os.environ.copy()
    env["LC_ALL"] = "C"

    hdr = run_cmd([str(LLVM_READELF), "-h", "-l", "-d", "-n", str(path)], env=env).stdout
    dis = run_cmd([str(LLVM_OBJDUMP), "-d", str(path)], env=env).stdout
    raw = path.read_bytes()

    if "AArch64" not in hdr:
        raise RuntimeError(f"Not AArch64: {path}")
    if "PAC_PLT" in hdr:
        raise RuntimeError(f"Forbidden DT_AARCH64_PAC_PLT in {path.name}")
    if "autia1716" in dis or "autib1716" in dis:
        raise RuntimeError(f"Forbidden PAC_PLT auth insn in {path.name}")
    if " RWE " in hdr:
        raise RuntimeError(f"Forbidden RWX segment in {path.name}")
    if "TEXTREL" in hdr:
        raise RuntimeError(f"Forbidden TEXTREL in {path.name}")
    if str(HOME).encode() in raw:
        raise RuntimeError(f"Host HOME path leaked in {path.name}")
    if b"/dev/shm" in raw or b"/tmp/" in raw:
        raise RuntimeError(f"Forbidden /dev/shm or /tmp path in {path.name}")

    has_bti = ("BTI" in hdr) or ("bti" in dis)
    has_pac = ("PAC" in hdr) or ("paciasp" in dis) or ("pacibsp" in dis)
    if not (has_bti and has_pac):
        raise RuntimeError(f"Missing BTI/PAC in {path.name}: bti={has_bti} pac={has_pac}")

    if not is_so:
        if "(NEEDED)" in hdr:
            raise RuntimeError(f"Static binary unexpectedly has NEEDED: {path.name}")
        return {
            "static": True,
            "needed": [],
            "bti": has_bti,
            "pac": has_pac,
            "pac_plt": 0,
            "autia1716": 0,
            "bin_home": 0,
        }

    if "GNU_RELRO" not in hdr or "BIND_NOW" not in hdr:
        raise RuntimeError(f"Missing RELRO/BIND_NOW in {path.name}")
    if "BTI" not in hdr or "PAC" not in hdr:
        raise RuntimeError(f"Missing GNU property BTI/PAC note in {path.name}")

    needed = [
        ln.split("[", 1)[1].split("]", 1)[0]
        for ln in hdr.splitlines()
        if "(NEEDED)" in ln and "[" in ln
    ]
    if needed != ["libc.so"]:
        raise RuntimeError(f"Unexpected DT_NEEDED for {path.name}: {needed} != ['libc.so']")

    dynsyms = run_cmd([str(LLVM_READELF), "--dyn-syms", str(path)], env=env).stdout
    undef: list[str] = []
    defined: list[str] = []
    cfi_addr: int | None = None
    for ln in dynsyms.splitlines():
        cols = ln.split()
        if len(cols) >= 8 and cols[0].endswith(":"):
            sym = cols[7].split("@")[0]
            if cols[6] == "UND":
                if sym:
                    undef.append(sym)
            else:
                defined.append(sym)
                if sym == "__cfi_check":
                    cfi_addr = int(cols[1], 16)

    bad_undef = [s for s in undef if s in FORBIDDEN_UNDEF_SYMS]
    emutls = [s for s in undef if s.startswith("__emutls")]
    test_leaks = [s for s in defined if "_test" in s or "Test" in s or "mock_" in s]
    if bad_undef or emutls or test_leaks:
        raise RuntimeError(
            f"Symbol gate failed for {path.name}: bad_undef={bad_undef} emutls={emutls} test_leaks={test_leaks}"
        )
    if cfi_addr is None or (cfi_addr % 4096) != 0:
        raise RuntimeError(f"Bad __cfi_check alignment in {path.name}: {cfi_addr}")

    req_exports = [
        "dijun_torch_init",
        "dijun_torch_shutdown",
        "dijun_torch_set",
        "dijun_torch_set_dual",
        "dijun_torch_set_level",
        "dijun_torch_set_camera_busy",
        "dijun_torch_set_watchdog_ms",
        "dijun_torch_set_callback",
        "dijun_torch_get_status",
        "dijun_torch_build_tag",
    ]
    for req in req_exports:
        if req not in defined:
            raise RuntimeError(f"Missing required export {req} in {path.name}")
    if b"b000029-t4-torch6-250" not in raw:
        raise RuntimeError("Missing b000029-t4-torch6-250 build tag in libdijun_torch_bridge.so")

    return {
        "needed": needed,
        "relro": True,
        "bind_now": True,
        "bti_note": True,
        "pac_note": True,
        "cfi_addr": f"0x{cfi_addr:x}",
        "pac_plt": 0,
        "autia1716": 0,
        "emutls": 0,
        "forbidden_undef": 0,
        "test_exports": 0,
        "bin_home": 0,
        "exports": req_exports,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & verify ARM64 torch bridge binaries (R1==R2).")
    ap.add_argument("--work-dir", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--report-json", type=Path, required=True)
    args = ap.parse_args()

    wdir = args.work_dir.resolve()
    r1_dir = wdir / "r1"
    r2_dir = wdir / "r2_unequal_path_len_dir"

    r1 = build_pair(r1_dir, "UTC")
    r2 = build_pair(r2_dir, "Asia/Shanghai")
    if r1 != r2:
        raise RuntimeError(f"R1 != R2 mismatch: r1={r1} r2={r2}")

    audits = {
        "libdijun_torch_bridge.so": audit_elf(r1_dir / "libdijun_torch_bridge.so", is_so=True),
        "dijun-torch-ctl": audit_elf(r1_dir / "dijun-torch-ctl", is_so=False),
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    for name in ("libdijun_torch_bridge.so", "dijun-torch-ctl"):
        shutil.copy2(r1_dir / name, args.out_dir / name)

    rep = {
        "status": "PASS",
        "r1_eq_r2": True,
        "artifacts": {
            k: {"bytes": v[0], "sha256": v[1], "elf_gate": audits[k]}
            for k, v in r1.items()
        },
    }
    args.report_json.parent.mkdir(parents=True, exist_ok=True)
    args.report_json.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"[TORCH_BRIDGE ARM64 PASS] R1==R2=True "
        f"so={r1['libdijun_torch_bridge.so'][0]}B/{r1['libdijun_torch_bridge.so'][1][:16]} "
        f"ctl={r1['dijun-torch-ctl'][0]}B/{r1['dijun-torch-ctl'][1][:16]}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
