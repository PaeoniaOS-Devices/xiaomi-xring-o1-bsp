#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline ELF, TEXTREL=0, PAC+BTI, __cfi_check 4096B alignment, emutls=0 & DT_NEEDED gate."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_LLVM_READELF = Path("${HOME}/paeonia-toolchains/llvm/bin/llvm-readelf")

BANNED_DYN_SYMS = {
    "abort",
    "assert",
    "__assert",
    "__assert_fail",
    "__assert_rtn",
    "__assert2",
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
    "_ZSt9terminatev",
    "__cxa_call_unexpected",
    "__cxa_throw",
}

SPECS = {
    "libbt_vendor.z.so": {
        "kind": "ohos_musl_dso",
        "elf_type": "DYN",
        "interp": None,
        "soname": "libbt_vendor.z.so",
        "needed": {"libc.so"},
        "exact_exports": {"BLUETOOTH_VENDOR_LIB_INTERFACE", "__cfi_check"},
        "cfi_align_4096": True,
        "require_pac_bti": True,
        "check_banned_imports": True,
        "required_strings": [
            "mod06-wsb-bt-vendor-20261205",
            "/dev/unix/socket/dijun.bt.h4",
        ],
    },
    "dijun_bt_bridge": {
        "kind": "static_bionic_exec",
        "elf_type": "EXEC",
        "interp": None,
        "soname": None,
        "needed": set(),
        "exact_exports": set(),
        "cfi_align_4096": False,
        "require_pac_bti": True,
        "check_banned_imports": False,
        "required_strings": [
            "mod06-wsb-bt-bridge-20261205",
            "vsc-intercept",
            "vsc-watchdog",
            "vsc-late-drop",
            "daemon_neg_cache",
            "fc72-voice-cfg",
            "--vsc-timeout-ms",
            "--open-retry-ms",
            "--inject-fc72",
            "--fc72-mode",
            "--wait-dev",
        ],
    },
}


def run(cmd: list[str]) -> str:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed rc={proc.returncode}: {' '.join(cmd)}\n{proc.stdout}")
    return proc.stdout


def parse_dyn_syms(readelf: str, path: Path) -> tuple[set[str], set[str], dict[str, tuple[int, int, str]]]:
    out = run([readelf, "-sW", "--dyn-syms", str(path)])
    exports: set[str] = set()
    imports: set[str] = set()
    sym_info: dict[str, tuple[int, int, str]] = {}
    in_dynsym = False
    for ln in out.splitlines():
        if ln.startswith("Symbol table '"):
            in_dynsym = "'.dynsym'" in ln
            continue
        if not in_dynsym:
            continue
        ps = ln.split()
        if len(ps) < 8 or not ps[0].endswith(":") or not ps[0][:-1].isdigit():
            continue
        val = int(ps[1], 16)
        sz = int(ps[2], 0)
        bind = ps[4]
        ndx = ps[6]
        raw_name = ps[7]
        base = raw_name.split("@")[0]
        if not base:
            continue
        if ndx == "UND":
            imports.add(base)
        elif bind in ("GLOBAL", "WEAK"):
            exports.add(base)
            sym_info[base] = (val, sz, raw_name)
    return exports, imports, sym_info


def audit_target(readelf: str, gnu_readelf: str | None, path: Path, spec: dict) -> dict:
    name = path.name
    if not path.is_file():
        raise AssertionError(f"Missing target binary: {path}")

    raw = path.read_bytes()
    out = run([readelf, "-h", "-l", "-d", "-n", "-W", str(path)])

    if "ELF64" not in out or "AArch64" not in out:
        raise AssertionError(f"{name}: not ELF64 AArch64")

    if not re.search(rf"Type:\s+{spec['elf_type']}\b", out):
        raise AssertionError(f"{name}: expected ELF type {spec['elf_type']}")

    # TEXTREL == 0 check (neither DT_TEXTREL nor DF_TEXTREL)
    has_textrel = bool(re.search(r"\bTEXTREL\b", out))
    if has_textrel:
        raise AssertionError(f"{name}: TEXTREL detected!")

    stack_m = re.search(r"GNU_STACK\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+([RWE]+)", out)
    if not stack_m or "E" in stack_m.group(1):
        raise AssertionError(f"{name}: missing or executable GNU_STACK")

    if "GNU_RELRO" not in out:
        raise AssertionError(f"{name}: missing GNU_RELRO")

    bind_now = ("BIND_NOW" in out) or (" NOW" in out)
    if (spec["interp"] is not None or spec["soname"] is not None) and not bind_now:
        raise AssertionError(f"{name}: missing BIND_NOW")

    interp_m = re.search(r"Requesting program interpreter:\s+([^\]]+)\]", out)
    interp = interp_m.group(1).strip() if interp_m else None
    if interp != spec["interp"]:
        raise AssertionError(f"{name}: expected interp {spec['interp']}, got {interp}")

    soname_m = re.search(r"Library soname:\s+\[([^\]]+)\]", out)
    soname = soname_m.group(1).strip() if soname_m else None
    if soname != spec["soname"]:
        raise AssertionError(f"{name}: expected soname {spec['soname']}, got {soname}")

    needed = set(re.findall(r"Shared library:\s+\[([^\]]+)\]", out))
    if needed != spec["needed"]:
        raise AssertionError(f"{name}: expected DT_NEEDED {sorted(spec['needed'])}, got {sorted(needed)}")

    has_bti = bool(re.search(r"aarch64 feature:.*BTI", out, re.I))
    has_pac = bool(re.search(r"aarch64 feature:.*PAC", out, re.I))
    if spec["require_pac_bti"] and not (has_bti and has_pac):
        raise AssertionError(f"{name}: missing AArch64 PAC+BTI property (bti={has_bti}, pac={has_pac})")

    sym_out = run([readelf, "-sW", str(path)])
    emutls_cnt = sum(1 for ln in sym_out.splitlines() if "emutls" in ln.lower())
    if emutls_cnt != 0:
        raise AssertionError(f"{name}: emutls_cnt={emutls_cnt} != 0")

    exports, imports, sym_info = parse_dyn_syms(readelf, path)
    if exports != spec["exact_exports"]:
        raise AssertionError(
            f"{name}: export mismatch expected={sorted(spec['exact_exports'])} got={sorted(exports)}"
        )

    # Confirm unversioned symbol names (no accidental @@VERSION tag)
    versioned = [info[2] for info in sym_info.values() if "@" in info[2]]
    if versioned:
        raise AssertionError(f"{name}: unexpected versioned export names: {versioned}")

    cfi_addr = None
    cfi_gnu_verified = None
    if spec["cfi_align_4096"]:
        cfi_addr = sym_info["__cfi_check"][0]
        if cfi_addr <= 0 or (cfi_addr % 4096) != 0:
            raise AssertionError(f"{name}: __cfi_check not 4096B aligned (0x{cfi_addr:x})")
        if gnu_readelf:
            gnu_out = run([gnu_readelf, "-sW", str(path)])
            m = re.search(r"\b([0-9a-fA-F]+)\s+\d+\s+FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+__cfi_check\b", gnu_out)
            if not m or int(m.group(1), 16) != cfi_addr or (int(m.group(1), 16) % 4096) != 0:
                raise AssertionError(f"{name}: GNU readelf -sW __cfi_check mismatch")
            cfi_gnu_verified = True

    iface_size = None
    if name == "libbt_vendor.z.so":
        iface_size = sym_info["BLUETOOTH_VENDOR_LIB_INTERFACE"][1]
        if iface_size != 32:
            raise AssertionError(f"{name}: BLUETOOTH_VENDOR_LIB_INTERFACE size={iface_size} != 32")

    if spec["check_banned_imports"]:
        bad = imports & BANNED_DYN_SYMS
        if bad:
            raise AssertionError(f"{name}: banned dynamic imports: {sorted(bad)}")

    for s in spec["required_strings"]:
        if s.encode("ascii") not in raw:
            raise AssertionError(f"{name}: missing required string: {s!r}")

    return {
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "kind": spec["kind"],
        "elf_type": spec["elf_type"],
        "interp": interp,
        "soname": soname,
        "needed": sorted(needed),
        "exports": sorted(exports),
        "imports_count": len(imports),
        "textrel": 0,
        "relro": True,
        "bind_now": bind_now,
        "nx_stack": True,
        "pac": has_pac,
        "bti": has_bti,
        "emutls_count": emutls_cnt,
        "cfi_check_addr": f"0x{cfi_addr:x}" if cfi_addr is not None else None,
        "cfi_check_page_aligned": (cfi_addr % 4096 == 0) if cfi_addr is not None else None,
        "cfi_check_gnu_readelf_verified": cfi_gnu_verified,
        "vendor_iface_size": iface_size,
        "status": "PASS",
    }


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <out_dir>", file=sys.stderr)
        return 2
    readelf = str(DEFAULT_LLVM_READELF) if DEFAULT_LLVM_READELF.is_file() else (shutil.which("llvm-readelf") or "readelf")
    gnu_readelf = shutil.which("readelf")
    out_dir = Path(sys.argv[1])
    report = {
        "out_dir": str(out_dir),
        "readelf": readelf,
        "gnu_readelf": gnu_readelf,
        "baseline_inslot": {
            "dijun_bt_bridge_sha256": "7b2b11ef8c29f5e16aba40aa43b930f04cfedf1a728a7b448202b96bb71d3085",
            "dijun_bt_bridge_size": 261712,
            "libbt_vendor_sha256": "26f8da2b27b2750bd345cf925df29abc65565e379c69cc0fa2d20e3781af5a7a",
            "libbt_vendor_size": 10632,
        },
        "targets": {},
        "emutls_total_hits": 0,
        "textrel_total_hits": 0,
        "status": "PASS",
    }
    for name, spec in SPECS.items():
        res = audit_target(readelf, gnu_readelf, out_dir / name, spec)
        report["targets"][name] = res
        report["emutls_total_hits"] += res["emutls_count"]
        report["textrel_total_hits"] += res["textrel"]
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
