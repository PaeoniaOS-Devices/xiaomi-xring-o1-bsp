#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build, three-mode test (Normal / ASan+UBSan+LSan / 5x TSan), cross-compile
aarch64-linux-ohos Clean R1 == R2, and audit symbol/ELF closure for the #10C
dcm_service Fail-Closed Passthrough HDI stub.
"""
from __future__ import annotations

import argparse
import ctypes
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

SONAME = "libdevice_certificate_manager_interfaces_service_1.2.z.so"
TARGET_VENDOR_PATH = f"/lib64/passthrough/{SONAME}"
EXPECTED_EXPORTS = {
    "DeviceCertificateManagerInterfacesImplGetInstance",
    "DeviceCertificateManagerInterfacesImplRelease",
    "__cfi_check",
}
ALLOWED_LINKER_SYMS = {"_init", "_fini", "__bss_start", "_edata", "_end"}
FORBIDDEN_OBJ_SYMS = {
    "fchmod", "fchmodat", "chmod",
    "abort", "__assert_fail", "__assert_rtn",
    "__emutls_get_address",
    "socket", "connect", "dlopen",
}
FORBIDDEN_STRINGS = (
    b"libteec",
    b"teecd",
    b"tc_ns_client",
    b"TEEC_InitializeContext",
    b"TEEC_OpenSession",
    b"TEEC_InvokeCommand",
    b"/" + b"home/",
    b"/" + b"Users/",
)
BIND_NOW_LINE_RE = re.compile(r"\((?:BIND_NOW|FLAGS|FLAGS_1)\)")
BIND_NOW_WORD_RE = re.compile(r"\b(?:BIND_NOW|NOW)\b")
MIDDLE_DOT = "\u00b7"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def det_env(tmp_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    tmp_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["TZ"] = "UTC"
    env["TMPDIR"] = str(tmp_dir)
    env["ZERO_AR_DATE"] = "1"
    env["SOURCE_DATE_EPOCH"] = "1764806400"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def run_cmd(cmd: list[str | Path], *, env: dict[str, str] | None = None,
            cwd: Path | None = None, allow_rc: tuple[int, ...] = (0,)) -> str:
    argv = [str(c) for c in cmd]
    proc = subprocess.run(
        argv, env=env, cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if proc.returncode not in allow_rc:
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(argv)}\n{proc.stdout}")
    return proc.stdout


def resolve_ws_root(start: Path) -> Path:
    for anc in (start, *start.parents):
        if (anc / "AGENTS.md").is_file() and (anc / "tools/erofs-utils-1.9.4/dump.erofs").exists():
            return anc
    raise FileNotFoundError(f"Cannot locate dijun workspace root above {start}")


def resolve_ohos_toolchain() -> dict[str, Path | list[str]]:
    home = Path.home()
    llvm_root = Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm")
    sysroot = home / "uniohos-sdk/openharmony/native/sysroot"
    inc_flags = [
        f"-isystem{sysroot / 'usr/include/aarch64-linux-ohos'}",
        f"-isystem{sysroot / 'usr/include'}",
    ]
    libc_so = sysroot / "usr/lib/aarch64-linux-ohos/libc.so"
    builtins = llvm_root / "lib/clang/18/lib/aarch64-unknown-linux-musl/libclang_rt.builtins.a"
    if not builtins.is_file():
        builtins = llvm_root / "lib/clang/18/lib/linux/libclang_rt.builtins-aarch64.a"
    clang_inc = next((llvm_root / "lib/clang").glob("*/include"))
    return {
        "llvm_bin": llvm_root / "bin",
        "clang": llvm_root / "bin/clang",
        "strip": llvm_root / "bin/llvm-strip",
        "clang_inc": clang_inc,
        "musl_inc_flags": inc_flags,
        "libc_so": libc_so,
        "builtins": builtins,
    }


def extract_defined_dynsyms(elf_path: Path, readelf: Path) -> set[str]:
    out = run_cmd([readelf, "--dyn-syms", elf_path], allow_rc=(0, 1))
    syms: set[str] = set()
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[6] != "UND" and parts[4] in {"GLOBAL", "WEAK"}:
            syms.add(parts[7].split("@")[0])
    return syms


def run_host_three_mode_tests(stub_dir: Path, td: Path, tsan_runs: int) -> dict:
    inc = stub_dir / "include"
    src = stub_dir / "src/dijun_dcm_hdi_stub.c"
    unit = stub_dir / "tests/test_dcm_hdi_stub_unit.c"
    ver_map = stub_dir / "src/libdevice_certificate_manager_interfaces_service_1.2.map"

    modes = [
        (
            "normal_fortify3",
            ["-std=c11", "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
             "-DDCM_STUB_ENABLE_TEST_HOOKS", "-Wall", "-Wextra", "-Werror", "-pthread"],
            {},
        ),
        (
            "asan_ubsan_lsan",
            ["-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
             "-fsanitize=address,undefined", "-DDCM_STUB_ENABLE_TEST_HOOKS",
             "-Wall", "-Wextra", "-Werror", "-pthread"],
            {
                "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
                "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
            },
        ),
        (
            "tsan",
            ["-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
             "-fsanitize=thread", "-DDCM_STUB_ENABLE_TEST_HOOKS",
             "-Wall", "-Wextra", "-Werror", "-pthread"],
            {"TSAN_OPTIONS": "halt_on_error=1"},
        ),
    ]

    results: dict[str, dict] = {}
    for mname, flags, extra_env in modes:
        mdir = td / f"host_{mname}"
        mdir.mkdir(parents=True, exist_ok=True)
        out_bin = mdir / f"test_dcm_stub_{mname}"
        env = det_env(mdir / "tmp", extra_env)
        run_cmd(["/usr/bin/clang", *flags, f"-I{inc}", src, unit, "-o", out_bin], env=env)
        runs = tsan_runs if mname == "tsan" else 1
        last_line = ""
        for _ in range(runs):
            out = run_cmd([out_bin], env=env).strip()
            if "DCM_STUB_UNIT_PASS" not in out or "fd_delta=0" not in out:
                raise RuntimeError(f"Host test mode {mname} failed:\n{out}")
            last_line = out
        results[mname] = {"passed": True, "runs": runs, "summary": last_line}

    # Host shared library dlopen smoke check + real dlsym(RTLD_DEFAULT, "HiLogPrint") C harness
    dl_dir = td / "host_dlopen"
    dl_dir.mkdir(parents=True, exist_ok=True)
    host_so = dl_dir / SONAME
    run_cmd([
        "/usr/bin/clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fPIC", "-fvisibility=hidden", "-shared",
        f"-Wl,-soname,{SONAME}", f"-Wl,--version-script={ver_map}",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack",
        f"-I{inc}", src, "-o", host_so,
    ], env=det_env(dl_dir / "tmp"))

    lib = ctypes.CDLL(str(host_so))
    get_fn = lib.DeviceCertificateManagerInterfacesImplGetInstance
    get_fn.restype = ctypes.c_void_p
    rel_fn = lib.DeviceCertificateManagerInterfacesImplRelease
    rel_fn.argtypes = [ctypes.c_void_p]
    inst_ptr = get_fn()
    assert inst_ptr, "Host dlopen ImplGetInstance returned NULL"
    # Call GetVersionV1_1 (+0x58) and GetVersionV1_2 (+0x78) via raw function pointers
    GetVerT = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32))
    for off in (0x58, 0x78):
        fn_addr = ctypes.c_uint64.from_address(inst_ptr + off).value
        maj, min_v = ctypes.c_uint32(0), ctypes.c_uint32(0)
        rc = GetVerT(fn_addr)(inst_ptr, ctypes.byref(maj), ctypes.byref(min_v))
        assert rc == 0 and maj.value == 1 and min_v.value == 2, f"GetVersion @+0x{off:x}: rc={rc} v={maj.value}.{min_v.value}"
    # Call GetCertState (+0x30) -> -4 and zeroed outLen
    GetStateT = ctypes.CFUNCTYPE(ctypes.c_int32, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32))
    st_addr = ctypes.c_uint64.from_address(inst_ptr + 0x30).value
    buf = (ctypes.c_uint8 * 16)()
    blen = ctypes.c_uint32(16)
    rc_st = GetStateT(st_addr)(inst_ptr, buf, ctypes.byref(blen))
    assert rc_st == -4 and blen.value == 0, f"GetCertState failed: rc={rc_st} len={blen.value}"
    rel_fn(inst_ptr)

    # Real C dlopen harness exporting HiLogPrint (verifies production dlsym(RTLD_DEFAULT, "HiLogPrint") + varargs + 60s rate limit)
    harness_c = dl_dir / "test_hilog_dlsym_harness.c"
    harness_c.write_text(
        r'''#define _GNU_SOURCE
#include "dijun_dcm_hdi_stub.h"
#include <dlfcn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_hilog_calls = 0;
static int g_last_type = -1;
static int g_last_level = -1;
static unsigned int g_last_domain = 0u;
static char g_last_tag[64];
static char g_last_msg[256];

__attribute__((visibility("default")))
int HiLogPrint(int type, int level, unsigned int domain, const char *tag, const char *fmt, ...)
{
    va_list ap;
    const char *op;
    unsigned long long tot;
    unsigned long long sup;
    g_hilog_calls++;
    g_last_type = type;
    g_last_level = level;
    g_last_domain = domain;
    snprintf(g_last_tag, sizeof(g_last_tag), "%s", tag ? tag : "");
    va_start(ap, fmt);
    op = va_arg(ap, const char *);
    tot = va_arg(ap, unsigned long long);
    sup = va_arg(ap, unsigned long long);
    va_end(ap);
    snprintf(g_last_msg, sizeof(g_last_msg), "fmt=%s|op=%s|tot=%llu|sup=%llu",
             fmt ? fmt : "", op ? op : "", tot, sup);
    return 0;
}

int main(int argc, char **argv)
{
    void *h;
    struct IDeviceCertificateManagerInterfaces *(*get_fn)(void);
    void (*rel_fn)(struct IDeviceCertificateManagerInterfaces *);
    struct IDeviceCertificateManagerInterfaces *inst;
    uint8_t inb[16] = {1};
    uint8_t outb[32] = {0};
    char errb[64] = {0};
    uint32_t outl = 32u, errl = sizeof(errb), maj = 0u, min = 0u;
    if (argc < 2) return 2;
    h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 3; }
    *(void **)&get_fn = dlsym(h, "DeviceCertificateManagerInterfacesImplGetInstance");
    *(void **)&rel_fn = dlsym(h, "DeviceCertificateManagerInterfacesImplRelease");
    if (!get_fn || !rel_fn) return 4;
    inst = get_fn();
    if (!inst) return 5;
    if (inst->GetVersionV1_1(inst, &maj, &min) != 0 || maj != 1u || min != 2u) return 6;
    if (inst->GetVersionV1_2(inst, &maj, &min) != 0 || maj != 1u || min != 2u) return 7;
    if (inst->AttestIds(inst, inb, outb, &outl) != DCM_HDI_ERR_NOT_SUPPORTED || outl != 0u) return 8;
    for (int i = 0; i < 50; i++) {
        outl = 32u;
        if (inst->GetCertState(inst, outb, &outl) != DCM_HDI_ERR_NOT_SUPPORTED || outl != 0u) return 9;
    }
    if (inst->RenewCert(inst, 1u, inb, 16u) != DCM_HDI_ERR_NOT_SUPPORTED) return 10;
    if (inst->GetHdfErrMsg(inst, errb, &errl) != 0 || errl != 25u || strcmp(errb, "dijun_dcm: ta not support") != 0) return 11;
    if (g_hilog_calls != 1) { fprintf(stderr, "expected 1 hilog call, got %d\n", g_hilog_calls); return 12; }
    if (g_last_type != 3 || g_last_level != 4 || g_last_domain != 0xD002F19u) return 13;
    if (strcmp(g_last_tag, "DijunDcmHdi") != 0) return 14;
    if (!strstr(g_last_msg, "op=AttestIds|tot=1|sup=0") || !strstr(g_last_msg, "ret=-4")) {
        fprintf(stderr, "unexpected msg: %s\n", g_last_msg);
        return 15;
    }
    rel_fn(inst);
    if (dlclose(h) != 0) return 16;
    printf("HILOG_DLSYM_PASS calls=%d tag=%s\n", g_hilog_calls, g_last_tag);
    return 0;
}
''',
        encoding="utf-8",
    )
    harness_bin = dl_dir / "test_hilog_dlsym_harness"
    run_cmd([
        "/usr/bin/clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-Wl,--export-dynamic", f"-I{inc}", harness_c, "-ldl", "-o", harness_bin,
    ], env=det_env(dl_dir / "tmp"))
    hout = run_cmd([harness_bin, host_so], env=det_env(dl_dir / "tmp")).strip()
    assert "HILOG_DLSYM_PASS calls=1 tag=DijunDcmHdi" in hout, hout
    results["host_dlopen_smoke"] = {
        "passed": True,
        "v1_1_and_v1_2_version": "1.2",
        "fail_closed_rc": -4,
        "hilog_dlsym_rtld_default": hout,
    }
    return results


def build_ohos_round(stub_dir: Path, rd: Path, tc: dict[str, Path | list[str]]) -> tuple[Path, Path]:
    clang: Path = tc["clang"]  # type: ignore[assignment]
    strip: Path = tc["strip"]  # type: ignore[assignment]
    clang_inc: Path = tc["clang_inc"]  # type: ignore[assignment]
    musl_inc_flags: list[str] = tc["musl_inc_flags"]  # type: ignore[assignment]
    libc_so: Path = tc["libc_so"]  # type: ignore[assignment]
    builtins: Path = tc["builtins"]  # type: ignore[assignment]

    inc = stub_dir / "include"
    src = stub_dir / "src/dijun_dcm_hdi_stub.c"
    ver_map = stub_dir / "src/libdevice_certificate_manager_interfaces_service_1.2.map"
    rd.mkdir(parents=True, exist_ok=True)
    env = det_env(rd / "tmp")
    obj = rd / "dijun_dcm_hdi_stub.o"
    so = rd / SONAME

    run_cmd([
        clang, "--target=aarch64-linux-ohos",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-macro-redefined",
        "-fPIC", "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D__OHOS__=1", "-D_GNU_SOURCE", "-DNDEBUG",
        "-nostdinc", f"-isystem{clang_inc}", *musl_inc_flags, f"-I{inc}",
        f"-ffile-prefix-map={rd}=/dcm_bld",
        f"-ffile-prefix-map={stub_dir}=/dcm_src",
        f"-ffile-prefix-map={Path.home()}=/dcm_ext",
        "-fno-ident", "-g0",
        "-c", src, "-o", obj,
    ], env=env)

    sym_order = rd / "symbol_order.txt"
    sym_order.write_text("__cfi_check\n", encoding="utf-8")

    run_cmd([
        clang, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-shared",
        f"-Wl,-soname,{SONAME}",
        f"-Wl,--version-script={ver_map}",
        f"-Wl,--symbol-ordering-file={sym_order}",
        "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        obj, libc_so, builtins, "-o", so,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", so], env=env)
    so.chmod(0o644)
    return so, obj


def audit_ohos_and_waveb_closure(
    so_path: Path, obj_path: Path, ws_root: Path, tc: dict[str, Path | list[str]], td: Path
) -> dict:
    llvm_bin: Path = tc["llvm_bin"]  # type: ignore[assignment]
    readelf = llvm_bin / "llvm-readelf"
    objdump = llvm_bin / "llvm-objdump"
    nm = llvm_bin / "llvm-nm"
    dump_erofs = ws_root / "tools/erofs-utils-1.9.4/dump.erofs"
    sys_img = ws_root / "local-build/wave-b-build-20261206/images/system_b.img"
    ven_img = ws_root / "local-build/wave-b-build-20261206/images/vendor_b.img"

    hdr = run_cmd([readelf, "-h", so_path])
    phdr = run_cmd([readelf, "-Wl", so_path])
    dyn = run_cmd([readelf, "-Wd", so_path])
    notes = run_cmd([readelf, "-n", so_path], allow_rc=(0, 1))
    syms = run_cmd([readelf, "--dyn-syms", so_path])
    nm_def = run_cmd([nm, "-D", "--defined-only", so_path])
    nm_obj = run_cmd([nm, "-a", obj_path])
    dis = run_cmd([objdump, "-d", so_path])
    raw = so_path.read_bytes()

    assert "AArch64" in hdr and "DYN (Shared object file)" in hdr
    assert "TEXTREL" not in dyn
    assert not [ln for ln in phdr.splitlines() if re.search(r"\bR?WE\b", ln)]
    assert "GNU_RELRO" in phdr
    assert any(BIND_NOW_LINE_RE.search(ln) and BIND_NOW_WORD_RE.search(ln) for ln in dyn.splitlines())
    assert "NT_GNU_BUILD_ID" not in notes
    for bad_b in FORBIDDEN_STRINGS:
        assert bad_b not in raw, f"Forbidden byte sequence leaked: {bad_b!r}"

    # Object-level audit
    for ln in nm_obj.splitlines():
        parts = ln.split()
        if len(parts) >= 2 and parts[0] == "U":
            base = parts[1].split("@")[0]
            assert base not in FORBIDDEN_OBJ_SYMS and "__emutls" not in base, f"Forbidden obj undef: {base}"
        elif "__emutls" in ln and " U " not in ln:
            raise AssertionError(f"Forbidden defined emutls in obj: {ln}")

    # Exported symbol exact match + __cfi_check 4096B page alignment
    exported: dict[str, int] = {}
    undef_syms: list[str] = []
    for ln in syms.splitlines():
        parts = ln.split()
        if len(parts) < 8:
            continue
        sname = parts[7].split("@")[0]
        if parts[6] == "UND":
            undef_syms.append(sname)
            assert sname not in FORBIDDEN_OBJ_SYMS and "__emutls" not in sname, f"Forbidden ELF undef: {sname}"
        elif parts[4] in {"GLOBAL", "WEAK"} and sname not in ALLOWED_LINKER_SYMS:
            exported[sname] = int(parts[1], 16)

    assert set(exported.keys()) == EXPECTED_EXPORTS, f"Expected exports {sorted(EXPECTED_EXPORTS)}, got {sorted(exported.keys())}"
    cfi_addr = exported["__cfi_check"]
    assert cfi_addr % 4096 == 0, f"__cfi_check not 4096B aligned: 0x{cfi_addr:x}"

    # Verify __cfi_check begins with `bti jc; ret` (required because Wave B ld-musl
    # __cfi_slowpath@0xb1ef4 and __cfi_slowpath_diag@0xb2024 jump via `br x3`, which
    # raises BTI SIGILL on `bti c`) and sits strictly BEFORE every indirect target!
    cfi_block = re.search(
        r"^[0-9a-f]+\s+<__cfi_check>:\n\s+[0-9a-f]+:\s+([0-9a-f]+)\s+bti\s+jc\n\s+[0-9a-f]+:\s+([0-9a-f]+)\s+ret\b",
        dis,
        re.M,
    )
    assert cfi_block is not None, f"__cfi_check must begin with 'bti jc; ret' for ld-musl br x3!\n{dis[:800]}"

    # Extract all .text function entries (bti c / pacibsp) & end of executable PT_LOAD
    text_entries = sorted({
        int(m.group(1), 16)
        for m in re.finditer(r"^\s*([0-9a-f]+):\s+(?:d503245f\s+bti\s+c|d503237f\s+pacibsp)\b", dis, re.M)
    })
    assert len(text_entries) >= 16, f"Expected >=16 function entries in .text, got {len(text_entries)}"
    assert all(addr > cfi_addr for addr in text_entries), (
        f"Every indirect call target must lie strictly AFTER __cfi_check (0x{cfi_addr:x}), "
        f"got min=0x{min(text_entries):x}"
    )

    # Exact Wave B R3 ld-musl-aarch64.so.1 add_dso_to_cfi_shadow (0xb2028) + __cfi_slowpath (0xb1df8..0xb1ef4)
    # mathematical verification across ALL 64 possible 4 KiB ASLR mmap base alignments!
    max_vaddr_end = 0
    for ln in phdr.splitlines():
        m_load = re.match(r"\s*LOAD\s+0x[0-9a-f]+\s+0x([0-9a-f]+)\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+0x([0-9a-f]+)", ln)
        if m_load:
            va = int(m_load.group(1), 16)
            msz = int(m_load.group(2), 16)
            max_vaddr_end = max(max_vaddr_end, (va + msz + 0xfff) & ~0xfff)
    assert max_vaddr_end > cfi_addr
    for k in range(64):
        base = 0x7000000000 + k * 0x1000
        cfi_abs = base + cfi_addr
        end_abs = base + max_vaddr_end
        start_addr = max(base, cfi_abs)
        b_start = start_addr & ~0x3ffff
        b_end = ((end_abs - 1) & ~0x3ffff) + 0x40000
        shadow: dict[int, int] = {}
        w9 = (((b_start - cfi_abs) + 0x40000) >> 12) + 2
        cur = b_start
        while cur < b_end:
            shadow[cur >> 18] = 1 if (w9 >> 16) else (w9 & 0xffff)
            w9 += 0x40
            cur += 0x40000
        for foff in text_entries:
            tgt = base + foff
            sv = shadow.get(tgt >> 18, 0)
            assert sv != 0, f"CFI shadow SV_INVALID at base=0x{base:x} fn=0x{foff:x}"
            if sv != 1:
                next_256k = (tgt + 0x40000) & ~0x3ffff
                resolved = next_256k - ((sv - 2) << 12)
                assert resolved == cfi_abs, (
                    f"CFI shadow target mismatch at base=0x{base:x} fn=0x{foff:x}: "
                    f"0x{resolved:x} != 0x{cfi_abs:x}"
                )

    # Also cross-verify with llvm-nm -D --defined-only
    nm_exported = {ln.split()[2].split("@")[0] for ln in nm_def.splitlines() if len(ln.split()) >= 3} - ALLOWED_LINKER_SYMS
    assert nm_exported == EXPECTED_EXPORTS, f"llvm-nm defined mismatch: {sorted(nm_exported)}"

    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    soname_m = re.search(r"Library soname:\s*\[([^\]]+)\]", dyn)
    soname = soname_m.group(1) if soname_m else "none"
    assert needed == ["libc.so"], f"Expected DT_NEEDED=['libc.so'], got {needed}"
    assert soname == SONAME, f"Expected DT_SONAME='{SONAME}', got '{soname}'"

    bti_insns = len(re.findall(r"\bbti\b", dis))
    pac_insns = len(re.findall(r"\b(paciasp|autiasp|pacibsp|autibsp|paciaz|autiaz)\b", dis))
    bti_note = bool(re.search(r"\bBTI\b", notes))
    pac_note = bool(re.search(r"\bPAC\b", notes))
    assert bti_note and pac_note and bti_insns > 0 and pac_insns > 0
    assert "AARCH64_PAC_PLT" not in dyn and not re.search(r"\bautia1716\b", dis)

    # SDK libc.so + real Wave B R3 device ld-musl-aarch64.so.1 symbol closure
    sdk_syms = extract_defined_dynsyms(tc["libc_so"], readelf)  # type: ignore[arg-type]
    assert not (set(undef_syms) - sdk_syms), f"Missing from SDK libc.so: {sorted(set(undef_syms) - sdk_syms)}"

    dev_musl = td / "waveb_ld_musl.so"
    dev_musl.write_bytes(subprocess.check_output([str(dump_erofs), "--cat", "--path=/system/lib/ld-musl-aarch64.so.1", str(sys_img)]))
    dev_syms = extract_defined_dynsyms(dev_musl, readelf)
    assert not (set(undef_syms) - dev_syms), f"Missing from Wave B R3 ld-musl-aarch64.so.1: {sorted(set(undef_syms) - dev_syms)}"

    # Cross-check against Wave B R3 dcm_service + proxy_1.1/1.2 + stock HDI + libhdi_base
    dcm_svc = td / "libdevice_cert_mgr_service.z.so"
    dcm_p11 = td / "libdevice_certificate_manager_proxy_1.1.z.so"
    dcm_p12 = td / "libdevice_certificate_manager_proxy_1.2.z.so"
    stock_hdi = td / "stock_hdi_1.2.z.so"
    dcm_svc.write_bytes(subprocess.check_output([str(dump_erofs), "--cat", "--path=/system/lib64/libdevice_cert_mgr_service.z.so", str(sys_img)]))
    dcm_p11.write_bytes(subprocess.check_output([str(dump_erofs), "--cat", "--path=/system/lib64/libdevice_certificate_manager_proxy_1.1.z.so", str(sys_img)]))
    dcm_p12.write_bytes(subprocess.check_output([str(dump_erofs), "--cat", "--path=/system/lib64/libdevice_certificate_manager_proxy_1.2.z.so", str(sys_img)]))
    stock_hdi.write_bytes(subprocess.check_output([str(dump_erofs), "--cat", f"--path={TARGET_VENDOR_PATH}", str(ven_img)]))

    svc_undef = {
        ln.split()[1].split("@")[0]
        for ln in run_cmd([nm, "-D", "--undefined-only", dcm_svc]).splitlines()
        if len(ln.split()) >= 2
    }
    p11_def = extract_defined_dynsyms(dcm_p11, readelf)
    p12_def = extract_defined_dynsyms(dcm_p12, readelf)
    stock_def = extract_defined_dynsyms(stock_hdi, readelf)

    # Every DCM HDI symbol imported by dcm_service is resolved by proxy_1.1
    svc_dcm_hdi_undef = sorted(s for s in svc_undef if "DeviceCertificateManager" in s)
    assert svc_dcm_hdi_undef == ["IDeviceCertificateManagerInterfacesGet", "IDeviceCertificateManagerInterfacesRelease"]
    assert set(svc_dcm_hdi_undef).issubset(p11_def) and set(svc_dcm_hdi_undef).issubset(p12_def)
    # Zero direct libdevice_certificate_manager_interfaces_service_1.2.z.so internal helper refs in dcm_service
    internal_stock_syms = stock_def - EXPECTED_EXPORTS - ALLOWED_LINKER_SYMS
    svc_direct_internal = sorted(svc_undef & internal_stock_syms)
    assert svc_direct_internal == [], f"Unexpected direct internal refs in dcm_service: {svc_direct_internal}"
    # All 3 runtime-resolved symbols (LoadHdiImpl / UnloadHdiImpl / CFI) match stock 100%
    assert EXPECTED_EXPORTS.issubset(stock_def)

    return {
        "soname": soname,
        "target_vendor_path": TARGET_VENDOR_PATH,
        "bytes": len(raw),
        "stock_bytes": stock_hdi.stat().st_size,
        "stock_sha256": sha256_file(stock_hdi),
        "sha256": sha256_file(so_path),
        "dt_needed": needed,
        "exported_syms": sorted(exported.keys()),
        "undef_syms": sorted(undef_syms),
        "cfi_check_addr": f"0x{cfi_addr:x}",
        "cfi_check_4k_aligned": True,
        "cfi_check_bti_jc_ret": True,
        "cfi_check_precedes_all_targets": True,
        "cfi_shadow_aslr_64_of_64_ok": True,
        "bti_note": bti_note,
        "pac_note": pac_note,
        "bti_insns": bti_insns,
        "pac_insns": pac_insns,
        "full_relro": True,
        "bind_now": True,
        "textrel": 0,
        "rwx": 0,
        "fchmod": 0,
        "chmod": 0,
        "defined_emutls": 0,
        "undef_emutls": 0,
        "obj_abort": 0,
        "elf_abort": 0,
        "sdk_libc_missing_syms": 0,
        "device_libc_missing_syms": 0,
        "device_ld_musl_total_syms": len(dev_syms),
        "dcm_service_hdi_undef_syms": svc_dcm_hdi_undef,
        "dcm_service_proxy_closure_ok": True,
        "dcm_service_direct_internal_refs": 0,
        "hdi_loader_required_exports_closed": True,
        "zero_teec_refs": True,
        "home_path_leak": 0,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & verify #10C dcm_service Fail-Closed HDI stub.")
    ap.add_argument("--out-root", required=True)
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--tsan-runs", type=int, default=5)
    args = ap.parse_args()

    out_root = Path(args.out_root).resolve()
    stub_dir = out_root / "dcm-hdi-stub"
    work_dir = Path(args.work_dir).resolve()
    for p in (out_root, work_dir):
        ps = str(p)
        if ps == "/tmp" or ps.startswith("/tmp/") or ps == "/dev/shm" or ps.startswith("/dev/shm/"):
            raise SystemExit("Refusing RAM-backed /tmp or /dev/shm; use NVMe paths.")

    # Source hygiene check (SPDX, zero U+00B7, zero chmod/fchmod)
    for fp in sorted(stub_dir.rglob("*")):
        if fp.is_file() and fp.suffix in {".c", ".h", ".py", ".map"}:
            txt = fp.read_text(encoding="utf-8")
            assert MIDDLE_DOT not in txt, f"Forbidden U+00B7 in {fp}"
            if fp.suffix in {".c", ".h", ".py"}:
                assert "SPDX-License-Identifier: Apache-2.0" in "\n".join(txt.splitlines()[:4]), f"Missing SPDX in {fp}"

    ws_root = resolve_ws_root(Path(__file__).resolve())
    tc = resolve_ohos_toolchain()
    work_dir.mkdir(parents=True, exist_ok=True)
    td = Path(tempfile.mkdtemp(prefix="dcm_stub_", dir=str(work_dir)))
    try:
        host_res = run_host_three_mode_tests(stub_dir, td, args.tsan_runs)
        so1, obj1 = build_ohos_round(stub_dir, td / "r1", tc)
        so2, _ = build_ohos_round(stub_dir, td / "r2", tc)
        h1, h2 = sha256_file(so1), sha256_file(so2)
        if h1 != h2:
            raise AssertionError(f"Clean R1 != R2 mismatch: {h1} vs {h2}")

        art_dir = out_root / "artifacts/ohos-aarch64"
        art_dir.mkdir(parents=True, exist_ok=True)
        dst_so = art_dir / SONAME
        shutil.copy2(so2, dst_so)
        dst_so.chmod(0o644)

        elf_audit = audit_ohos_and_waveb_closure(dst_so, obj1, ws_root, tc, td)
        elf_audit["r1_sha256"] = h1
        elf_audit["r2_sha256"] = h2
        elf_audit["r1_eq_r2"] = True

        report = {
            "passed": True,
            "station": "#10C-dcm-fail-closed-hdi",
            "license": "Apache-2.0",
            "host_tests": host_res,
            "ohos_elf_audit": elf_audit,
        }
        (out_root / "dcm-hdi-stub/build-verify-report.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    finally:
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())
