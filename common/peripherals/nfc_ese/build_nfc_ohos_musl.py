#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deterministic R1 == R2 OHOS AArch64 musl PIE builder & 8-item hard ELF gate for dijun_nfc_bridge.

Layer-1 native musl build target:
  - Compiler hardening: -mbranch-protection=bti+pac-ret+b-key -fno-builtin-bcmp -fstack-protector-strong
  - 8 ELF & boundary gates:
      1) DT_NEEDED == ['libc.so']
      2) .note.gnu.property contains BTI and PAC
      3) Disassembly has zero autia1716 instructions
      4) miss_donor == 0 against real donor ld-musl-aarch64.so.1 dynamic exports
      5) TEXTREL == 0 (neither DT_TEXTREL nor DF_TEXTREL)
      6) RWX == 0 (zero writable+executable PT_LOAD segments)
      7) HOME / host path leakage == 0 in final stripped ELF bytes
      8) Forbidden symbols/relocs (dlopen/dlsym/libbinder_ndk/AIBinder_/TPREL/TLSDESC/PAC_PLT) == 0
         + HCE/eSE source boundary (dijun_nfc_bridge.c zero dlopen/binder; dijun_ese_bridge.c isolated)
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

NFC_DIR = Path(__file__).resolve().parent
BSP_ROOT = NFC_DIR.parents[2]
COMMON_CRT = BSP_ROOT / "bsp/common/ohos_crt_start.c"
HOME = Path.home()
OHOS_CLANG = Path(os.environ.get("DIJUN_OHOS_CLANG", str((Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm") / "bin/clang"))))
OHOS_READELF = OHOS_CLANG.parent / "llvm-readelf"
OHOS_OBJDUMP = OHOS_CLANG.parent / "llvm-objdump"
OHOS_STRIP = OHOS_CLANG.parent / "llvm-strip"
OHOS_SYSROOT = Path(os.environ.get(
    "OHOS_SYSROOT",
    str(HOME / "uniohos-sdk/openharmony/native/sysroot"),
))
OUT_DIR = Path(os.environ.get("DIJUN_NFC_OUT_DIR", str(HOME / ".cache/paeonia-tmp/g1-nfc-uwb-musl")))


def find_donor_musl() -> Path:
    env_p = os.environ.get("OHOS_DONOR_MUSL")
    cands = []
    if env_p:
        cands.append(Path(env_p))
    cands.extend([
        HOME / ".cache/paeonia-tmp/b000042-step2/selinux_gate/base/ld-musl-aarch64.so.1",
        BSP_ROOT.parents[1] / "local-build/phase2-ril-codec-camera-20261118/local-byof/system/sysroot/ld-musl-aarch64.so.1",
        HOME / "uniohos-workspace/local-build/phase2-ril-codec-camera-20261118/local-byof/system/sysroot/ld-musl-aarch64.so.1",
    ])
    for c in cands:
        if c.is_file():
            return c
    raise FileNotFoundError("Cannot locate donor ld-musl-aarch64.so.1 for miss_donor check")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def parse_dynsyms(elf_path: Path) -> tuple[set[str], set[str]]:
    out = subprocess.check_output([str(OHOS_READELF), "--dyn-syms", "-W", str(elf_path)], text=True)
    exports: set[str] = set()
    undefs: set[str] = set()
    for line in out.splitlines():
        m = re.match(r"\s*\d+:\s+[0-9a-fA-F]+\s+\d+\s+(\S+)\s+(\S+)\s+\S+\s+(\S+)\s+(\S+)", line)
        if not m:
            continue
        _stype, bind, ndx, name = m.groups()
        sym = name.split("@", 1)[0]
        if not sym:
            continue
        if ndx == "UND":
            if bind != "WEAK":
                undefs.add(sym)
        elif bind in ("GLOBAL", "WEAK"):
            exports.add(sym)
    return exports, undefs


def build_once(out_bin: Path, work_dir: Path) -> None:
    env = dict(os.environ)
    env.update({
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
        "SOURCE_DATE_EPOCH": "1764201600",
        "PYTHONDONTWRITEBYTECODE": "1",
    })
    cmd = [
        str(OHOS_CLANG),
        "--target=aarch64-linux-ohos",
        "-D__OHOS__=1",
        "-D_GNU_SOURCE",
        "-std=c11",
        "-O2",
        "-fno-builtin-bcmp",
        "-fstack-protector-strong",
        "-Wall",
        "-Wextra",
        "-Wno-unused-function",
        "-fno-ident",
        "-g0",
        "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables",
        "-ffunction-sections",
        "-fdata-sections",
        "-fPIE",
        "-fno-emulated-tls",
        "-mbranch-protection=bti+pac-ret+b-key",
        "-nostdlib",
        f"--sysroot={OHOS_SYSROOT}",
        "-isystem", str(OHOS_SYSROOT / "usr/include"),
        f"-ffile-prefix-map={BSP_ROOT}=/workspace",
        f"-ffile-prefix-map={work_dir}=/build",
        f"-ffile-prefix-map={HOME}=/home_anon",
        f"-I{NFC_DIR}",
        f"-I{NFC_DIR / 'include'}",
        "-fuse-ld=lld",
        "-Wl,-pie",
        "-Wl,-e,_start",
        "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,--gc-sections",
        "-Wl,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        str(COMMON_CRT),
        str(NFC_DIR / "dijun_nfc_bridge.c"),
        str(NFC_DIR / "nfc_hce_engine.c"),
        f"-L{OHOS_SYSROOT / 'usr/lib/aarch64-linux-ohos'}",
        "-lc",
        "-o", str(out_bin),
    ]
    subprocess.run(cmd, check=True, env=env)
    # Verify _start symbol + bti c BEFORE stripping removes .symtab
    pre_syms = subprocess.check_output([str(OHOS_READELF), "-sW", str(out_bin)], text=True)
    m_start = re.search(r"([0-9a-fA-F]+)\s+\d+\s+FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+_start\b", pre_syms)
    if not m_start:
        raise RuntimeError("FAIL[G2]: missing global _start entry symbol before strip")
    pre_hdr = subprocess.check_output([str(OHOS_READELF), "-h", str(out_bin)], text=True)
    m_entry = re.search(r"Entry point address:\s+0x([0-9a-fA-F]+)", pre_hdr)
    if not m_entry or int(m_entry.group(1), 16) != int(m_start.group(1), 16):
        raise RuntimeError(f"FAIL[G2]: e_entry mismatch vs _start ({m_entry}, {m_start})")
    start_disasm = subprocess.check_output(
        [str(OHOS_OBJDUMP), "-d", "--disassemble-symbols=_start", str(out_bin)],
        text=True,
    )
    if "bti\tc" not in start_disasm and "hint\t#0x22" not in start_disasm:
        raise RuntimeError(f"FAIL[G2]: _start missing bti c landing pad:\n{start_disasm}")
    subprocess.run([str(OHOS_STRIP), "--strip-unneeded", str(out_bin)], check=True, env=env)
    post_hdr = subprocess.check_output([str(OHOS_READELF), "-h", str(out_bin)], text=True)
    m_post = re.search(r"Entry point address:\s+0x([0-9a-fA-F]+)", post_hdr)
    if not m_post or int(m_post.group(1), 16) != int(m_start.group(1), 16):
        raise RuntimeError("FAIL[G2]: stripped e_entry drifted from pre-strip _start")


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    tmp_base = HOME / ".cache/paeonia-tmp"
    tmp_base.mkdir(parents=True, exist_ok=True)
    donor_musl = find_donor_musl()

    with tempfile.TemporaryDirectory(prefix="nfc_musl_r1_", dir=str(tmp_base)) as d1, \
         tempfile.TemporaryDirectory(prefix="nfc_musl_r2_extended_path_", dir=str(tmp_base)) as d2:
        b1 = Path(d1) / "dijun_nfc_bridge"
        b2 = Path(d2) / "dijun_nfc_bridge"
        build_once(b1, Path(d1))
        build_once(b2, Path(d2))
        s1 = sha256_file(b1)
        s2 = sha256_file(b2)
        if s1 != s2:
            print(f"FAIL: R1 != R2 ({s1} != {s2})", file=sys.stderr)
            return 1

        # Gate 1: DT_NEEDED == ['libc.so']
        dyn = subprocess.check_output([str(OHOS_READELF), "-d", str(b1)], text=True)
        needed = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", dyn)
        if needed != ["libc.so"]:
            print(f"FAIL[G1]: unexpected DT_NEEDED={needed}", file=sys.stderr)
            return 1

        # Gate 2: BTI + PAC property note + stripped e_entry non-zero (pre-strip _start verified in build_once)
        notes = subprocess.check_output([str(OHOS_READELF), "-n", str(b1)], text=True)
        if "BTI" not in notes or "PAC" not in notes:
            print(f"FAIL[G2]: missing BTI/PAC property note:\n{notes}", file=sys.stderr)
            return 1
        syms = subprocess.check_output([str(OHOS_READELF), "-sW", str(b1)], text=True)
        hdr = subprocess.check_output([str(OHOS_READELF), "-h", str(b1)], text=True)
        m_e = re.search(r"Entry point address:\s+0x([0-9a-fA-F]+)", hdr)
        if not m_e or int(m_e.group(1), 16) == 0:
            print("FAIL[G2]: stripped ELF e_entry is zero", file=sys.stderr)
            return 1
        entry_hex = "0x" + m_e.group(1)

        # Gate 3: autia1716 == 0
        disasm = subprocess.check_output([str(OHOS_OBJDUMP), "-d", str(b1)], text=True)
        autia_cnt = len(re.findall(r"\bautia1716\b", disasm))
        if autia_cnt != 0:
            print(f"FAIL[G3]: forbidden autia1716 count={autia_cnt}", file=sys.stderr)
            return 1

        # Gate 4: miss_donor == 0 against real donor ld-musl-aarch64.so.1
        donor_exports, _ = parse_dynsyms(donor_musl)
        _, bin_undefs = parse_dynsyms(b1)
        miss_donor = sorted(bin_undefs - donor_exports)
        if miss_donor:
            print(f"FAIL[G4]: miss_donor={miss_donor}", file=sys.stderr)
            return 1

        # Gate 5: TEXTREL == 0
        textrel_hit = ("TEXTREL" in dyn)
        if textrel_hit:
            print("FAIL[G5]: TEXTREL detected in dynamic section", file=sys.stderr)
            return 1

        # Gate 6: RWX == 0
        phdrs = subprocess.check_output([str(OHOS_READELF), "-lW", str(b1)], text=True)
        rwx_hits = []
        for line in phdrs.splitlines():
            if line.strip().startswith("LOAD"):
                if "RWE" in line or "WX" in line or re.search(r"\sW\s*E\s", line):
                    rwx_hits.append(line.strip())
        if rwx_hits:
            print(f"FAIL[G6]: RWX PT_LOAD detected: {rwx_hits}", file=sys.stderr)
            return 1

        # Gate 7: HOME / host path leakage == 0
        blob = b1.read_bytes()
        leaks = []
        for marker in (str(HOME).encode(), b"/home/", b"/Users/"):
            if marker in blob:
                leaks.append(marker.decode("utf-8", "replace"))
        if leaks:
            print(f"FAIL[G7]: host path leak in ELF: {leaks}", file=sys.stderr)
            return 1

        # Gate 8: Forbidden symbols/relocs == 0 + HCE/eSE source boundary
        relocs = subprocess.check_output([str(OHOS_READELF), "-r", str(b1)], text=True)
        for bad_sym in ("dlopen", "dlsym", "libbinder_ndk", "AIBinder_"):
            if bad_sym in syms:
                print(f"FAIL[G8]: forbidden symbol {bad_sym}", file=sys.stderr)
                return 1
        for bad_rel in ("TPREL", "TLSDESC", "PAC_PLT"):
            if bad_rel in relocs:
                print(f"FAIL[G8]: forbidden relocation {bad_rel}", file=sys.stderr)
                return 1
        nfc_code = strip_c_comments((NFC_DIR / "dijun_nfc_bridge.c").read_text(encoding="utf-8"))
        ese_code = strip_c_comments((NFC_DIR / "dijun_ese_bridge.c").read_text(encoding="utf-8"))
        hce_code = strip_c_comments((NFC_DIR / "nfc_hce_engine.c").read_text(encoding="utf-8"))
        for tok in ("dlopen(", "dlsym(", "libbinder_ndk", "AIBinder_"):
            if tok in nfc_code or tok in hce_code:
                print(f"FAIL[G8]: boundary violation {tok} in NFC/HCE source", file=sys.stderr)
                return 1
        if "libbinder_ndk.so" not in ese_code or "dlopen(" not in ese_code:
            print("FAIL[G8]: dijun_ese_bridge.c no longer matches Sidecar isolation contract", file=sys.stderr)
            return 1

        final_bin = OUT_DIR / "dijun_nfc_bridge_ohos_musl"
        final_bin.write_bytes(blob)
        final_bin.chmod(0o755)
        print(
            f"NFC_OHOS_MUSL_8GATE=PASS size={final_bin.stat().st_size} sha256={s1} "
            f"entry={entry_hex} r1_eq_r2=1 dt_needed={needed} bti_pac=1 start_sym=1 autia1716=0 "
            f"undef_syms={len(bin_undefs)} miss_donor=0 textrel=0 rwx=0 home_leak=0 "
            f"hce_ese_boundary=1"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
