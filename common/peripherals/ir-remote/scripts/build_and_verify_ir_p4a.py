#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""build_and_verify_ir_p4a.py -- Wave P4-A A-6 verification gate:
  1. Hygiene + 2A pruning anti-regression static assertions
  2. Host C11 3-mode build & unit tests (Normal / ASan+UBSan+LSan / TSan) + strace EBADF=0
  3. OHOS AArch64 dual-length-path deterministic cross-build (R1 == R2 SHA-256)
     for libconsumerir.so, libconsumerir_driver.z.so, dijun-ir-tx,
     libdijun_ir_remote.so, and dijun_ir_remote_cli
  4. Strict ELF security/symbol/DT_NEEDED/HOST_PATHS gates
  5. Strict secilc35 -v -O Retail & Developer baseline gate (+0/+0 neverallow)
"""
from __future__ import annotations

import argparse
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
MOD_DIR = Path(__file__).resolve().parent.parent
PERIPH_DIR = MOD_DIR.parent
IR_DUAL_DIR = PERIPH_DIR / "consumerir-dual"
OFFLINE_OCR_DIR = PERIPH_DIR / "offline-ocr"
BSP_ROOT = MOD_DIR.parents[2]
WS_ROOT = BSP_ROOT.parents[1]
MAIN_WS_ROOT = (
    WS_ROOT
    if (WS_ROOT / "outputs").is_dir() and (WS_ROOT / "local-build").is_dir()
    else (WS_ROOT.parent.parent / "dijun")
)

BUILD_ROOT = Path(
    os.environ.get("DIJUN_IR_P4A_BUILD_DIR", str(HOME / ".cache/paeonia-tmp/wavep4a-a6-ir"))
).resolve()
OHOS_SYSROOT = Path(
    os.environ.get(
        "OHOS_SYSROOT",
        str(HOME / "uniohos-sdk/openharmony/native/sysroot"),
    )
)
OHOS_LLD = Path(os.environ.get("OHOS_LLD", "/usr/lib/llvm22/bin/ld.lld"))
DONOR_MUSL = Path(
    os.environ.get(
        "OHOS_DONOR_MUSL",
        str(HOME / ".cache/paeonia-tmp/r8_r10_3b_mitee_find/r8r9_extracted/ld-musl-aarch64.so.1"),
    )
)
SECILC35 = Path(
    os.environ.get(
        "OHOS_SECILC35",
        str(HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"),
    )
)
POLICIES_DIR_130 = Path(
    os.environ.get(
        "OHOS_POLICIES_DIR",
        str(
            MAIN_WS_ROOT
            / "local-build/donor130-s3-r3p5p2-fastdev-opt-a-20261209/policies"
        ),
    )
)

CLANG = shutil.which("clang") or "/usr/bin/clang"
LLVM_STRIP = shutil.which("llvm-strip") or "/usr/bin/llvm-strip"
READELF = shutil.which("readelf") or "/usr/bin/readelf"
OBJDUMP = shutil.which("llvm-objdump") or "/usr/bin/llvm-objdump"
STRACE = shutil.which("strace")

PRUNED_2A_TOKENS = (
    "MIUIVirtualSim",
    "VsimCore",
    "vsimd_mitee",
    "com.xiaomi.macro",
)
FORBIDDEN_UNDEFS = {
    "abort", "assert", "__assert_fail", "system", "popen",
    "chmod", "fchmod", "fchmodat", "strcpy", "strcat", "bcmp",
    "__emutls_get_address",
}
HOST_HOME_BYTES = str(HOME).encode("utf-8")


def det_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["TZ"] = "UTC"
    env["SOURCE_DATE_EPOCH"] = "1735689600"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None,
            timeout: int = 120, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=env or det_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"cmd failed rc={proc.returncode}: {' '.join(str(c) for c in cmd)}\n"
            f"STDOUT:\n{proc.stdout[-3000:]}\nSTDERR:\n{proc.stderr[-3000:]}"
        )
    return proc


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_export_map(map_path: Path) -> set[str]:
    txt = map_path.read_text(encoding="utf-8")
    m = re.search(r"global:\s*(.*?)\blocal:", txt, flags=re.S)
    assert m is not None, f"failed to parse {map_path}"
    return {tok.strip().rstrip(";") for tok in m.group(1).split(";") if tok.strip()}


def parse_dynsyms(elf_path: Path, want_und: bool) -> set[str]:
    out = run_cmd([READELF, "-Ws", "--dyn-syms", str(elf_path)]).stdout
    syms: set[str] = set()
    in_dyn = False
    for line in out.splitlines():
        if line.startswith("Symbol table '"):
            in_dyn = "'.dynsym'" in line
            continue
        if not in_dyn:
            continue
        clean = re.sub(r"\[[^\]]+\]", "", line)
        parts = clean.split()
        if len(parts) < 8 or not parts[0].endswith(":") or not parts[0][:-1].isdigit():
            continue
        if (parts[6] == "UND") == want_und:
            name = parts[7].split("@")[0]
            if name:
                syms.add(name)
    return syms


def check_hygiene_and_pruning() -> dict:
    # 1. Zero middle dots, zero hardcoded host paths in source/config, zero closed binaries
    closed_exts = {".so", ".apk", ".db", ".sqlite", ".jar", ".bin", ".ko"}
    checked_dirs = [IR_DUAL_DIR, MOD_DIR]
    if OFFLINE_OCR_DIR.is_dir():
        checked_dirs.append(OFFLINE_OCR_DIR)

    files_checked = 0
    pruned_hits: list[str] = []
    dot_hits: list[str] = []
    host_hits: list[str] = []
    bin_hits: list[str] = []
    bad_home_needles = (str(HOME), "/" + "ho" + "me" + "/", "/" + "Us" + "ers" + "/")

    for root in checked_dirs:
        for p in sorted(root.rglob("*")):
            if not p.is_file() or "__pycache__" in p.parts:
                continue
            files_checked += 1
            if p.suffix.lower() in closed_exts:
                bin_hits.append(str(p.relative_to(PERIPH_DIR)))
                continue
            txt = p.read_text(encoding="utf-8")
            if "\u00b7" in txt or "\u30fb" in txt:
                dot_hits.append(str(p.relative_to(PERIPH_DIR)))
            is_script = p.parent.name == "scripts"
            is_doc = p.suffix.lower() == ".md"
            for nd in bad_home_needles:
                if nd and nd in txt:
                    host_hits.append(f"{p.relative_to(PERIPH_DIR)}:{nd}")
            # Assert ZERO references to pruned 2A components in runtime code & configs
            if not is_doc and not is_script and p.parent.name != "tests":
                for tok in PRUNED_2A_TOKENS:
                    if tok in txt:
                        pruned_hits.append(f"{p.relative_to(PERIPH_DIR)}:{tok}")

    assert not bin_hits, f"closed binaries in repo: {bin_hits}"
    assert not dot_hits, f"forbidden middle dots: {dot_hits}"
    assert not host_hits, f"hardcoded host paths: {host_hits}"
    assert not pruned_hits, f"pruned 2A component leaked into runtime/configs: {pruned_hits}"

    manifest = json.loads((MOD_DIR / "configs/xmremote_seeded_manifest.json").read_text(encoding="utf-8"))
    assert manifest["distribution_tier"] == "SEEDED"
    assert manifest["assets_bundled_in_repo"] is False
    assert manifest["closed_source_excluded_from_public"] is True
    assert manifest["xmremote_private_asset"]["apk_present_in_repo"] is False
    assert manifest["xmremote_private_asset"]["db_present_in_repo"] is False
    return {
        "files_checked": files_checked,
        "closed_binaries": 0,
        "middle_dots": 0,
        "host_path_src_hits": 0,
        "pruned_2a_runtime_refs": 0,
        "pruned_tokens_checked": list(PRUNED_2A_TOKENS),
    }


def run_host_3mode(host_dir: Path) -> dict:
    modes = [
        ("normal", ["-O2", "-g"], {}),
        (
            "asan_ubsan_lsan",
            [
                "-O1", "-g", "-fno-omit-frame-pointer",
                "-fsanitize=address,undefined,leak",
                "-fno-sanitize-recover=all",
            ],
            {
                "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
                "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
            },
        ),
        (
            "tsan",
            ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=thread"],
            {"TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1"},
        ),
    ]

    srcs = [
        IR_DUAL_DIR / "dijun_ir_core.c",
        IR_DUAL_DIR / "dijun_ir_v1_proto.c",
        MOD_DIR / "src/dijun_ir_remote_codec.c",
        MOD_DIR / "src/dijun_ir_remote_store.c",
        MOD_DIR / "tests/test_ir_p4a_dual_remote.c",
    ]

    def run_one(item: tuple[str, list[str], dict[str, str]]) -> tuple[str, dict]:
        mode, extra, env_ov = item
        mdir = host_dir / mode
        if mdir.exists():
            shutil.rmtree(mdir)
        mdir.mkdir(parents=True, exist_ok=True)
        wdir = mdir / "work"
        wdir.mkdir(parents=True, exist_ok=True)
        env = det_env(env_ov)
        cflags = [
            CLANG, "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-D_GNU_SOURCE", "-fno-builtin-bcmp", "-pthread",
            f"-I{IR_DUAL_DIR}", f"-I{MOD_DIR / 'include'}",
            *extra,
        ]
        tbin = mdir / "test_ir_p4a_dual_remote"
        run_cmd([*cflags, "-DDIJUN_HOST_TEST", *[str(s) for s in srcs], "-o", str(tbin)], env=env)
        p = run_cmd([str(tbin), str(wdir)], env=env)
        line = p.stdout.strip().splitlines()[-1]
        assert "SUMMARY_IR_P4A" in line and "fail=0" in line and "fd_delta=0" in line, p.stdout + p.stderr
        info: dict = {"unit": line}

        if mode == "normal":
            assert STRACE is not None, "strace required"
            st_log = mdir / "strace_close.log"
            wdir_st = mdir / "work_st"
            wdir_st.mkdir(parents=True, exist_ok=True)
            ps = run_cmd([STRACE, "-f", "-e", "trace=close", "-o", str(st_log), str(tbin), str(wdir_st)], env=env)
            assert "fail=0" in ps.stdout and "fd_delta=0" in ps.stdout
            ebadf = len(re.findall(r"close\(.*\)\s*=\s*-1\s+EBADF", st_log.read_text(encoding="utf-8")))
            assert ebadf == 0, f"EBADF count={ebadf}"
            info["strace_ebadf"] = ebadf

            # Build & smoke host CLIs
            tx_cli = mdir / "dijun-ir-tx"
            rm_cli = mdir / "dijun_ir_remote_cli"
            run_cmd([
                *cflags,
                str(IR_DUAL_DIR / "dijun_ir_core.c"),
                str(IR_DUAL_DIR / "dijun_ir_v1_proto.c"),
                str(IR_DUAL_DIR / "dijun_ir_tx_cli.c"),
                "-o", str(tx_cli),
            ], env=env)
            run_cmd([
                *cflags,
                str(IR_DUAL_DIR / "dijun_ir_core.c"),
                str(IR_DUAL_DIR / "dijun_ir_v1_proto.c"),
                str(MOD_DIR / "src/dijun_ir_remote_codec.c"),
                str(MOD_DIR / "src/dijun_ir_remote_store.c"),
                str(MOD_DIR / "src/dijun_ir_remote_cli.c"),
                "-o", str(rm_cli),
            ], env=env)
            s1 = run_cmd([str(tx_cli), "--self-test"], env=env).stdout.strip()
            s2 = run_cmd([str(rm_cli), "--self-test"], env=env).stdout.strip()
            assert "IR_SELFTEST_PASS" in s1, s1
            assert "\"ok\":true" in s2, s2
            info["tx_cli_selftest"] = s1
            info["remote_cli_selftest"] = s2

            # Production-mode (without DIJUN_HOST_TEST) check: regular file & symlink MUST fail closed!
            prod_chk_c = mdir / "prod_ir_guard_check.c"
            prod_chk_bin = mdir / "prod_ir_guard_check"
            prod_chk_c.write_text(
                '#include "dijun_ir_core.h"\n'
                '#include <errno.h>\n'
                '#include <fcntl.h>\n'
                '#include <stdio.h>\n'
                '#include <stdlib.h>\n'
                '#include <unistd.h>\n'
                'int main(int argc, char **argv) {\n'
                '  if (argc < 2) return 2;\n'
                '  char reg[256], sym[256], lk[256];\n'
                '  snprintf(reg, sizeof(reg), "%s/reg_dev", argv[1]);\n'
                '  snprintf(sym, sizeof(sym), "%s/sym_dev", argv[1]);\n'
                '  snprintf(lk, sizeof(lk), "%s/prod.lock", argv[1]);\n'
                '  int fd = open(reg, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);\n'
                '  if (fd < 0) return 3;\n'
                '  (void)write(fd, "KEEP", 4); close(fd);\n'
                '  if (symlink(reg, sym) != 0) return 4;\n'
                '  setenv("DIJUN_IR_LOCK_PATH", lk, 1);\n'
                '  int32_t pat[4] = {9000, 4500, 560, 560};\n'
                '  setenv("DIJUN_IR_SPI_DEV", reg, 1);\n'
                '  int r1 = dijun_ir_transmit_ex(38000, pat, 4, DIJUN_IR_CHAN_CLI, NULL, NULL);\n'
                '  setenv("DIJUN_IR_SPI_DEV", sym, 1);\n'
                '  int r2 = dijun_ir_transmit_ex(38000, pat, 4, DIJUN_IR_CHAN_CLI, NULL, NULL);\n'
                '  char buf[8] = {0};\n'
                '  fd = open(reg, O_RDONLY | O_CLOEXEC);\n'
                '  ssize_t nr = read(fd, buf, 4); close(fd);\n'
                '  int ok = (r1 == -ENOTTY && r2 == -ELOOP && nr == 4 && buf[0] == \'K\');\n'
                '  printf("PROD_GUARD ok=%d r1=%d r2=%d\\n", ok, r1, r2);\n'
                '  return ok ? 0 : 1;\n'
                '}\n',
                encoding="utf-8",
            )
            run_cmd([
                *cflags,
                str(IR_DUAL_DIR / "dijun_ir_core.c"),
                str(prod_chk_c),
                "-o", str(prod_chk_bin),
            ], env=env)
            pw = mdir / "work_prod"
            pw.mkdir(parents=True, exist_ok=True)
            info["prod_guard"] = run_cmd([str(prod_chk_bin), str(pw)], env=env).stdout.strip()
            assert "PROD_GUARD ok=1" in info["prod_guard"], info["prod_guard"]
        return mode, info

    out: dict[str, dict] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        for mode, info in ex.map(run_one, modes):
            out[mode] = info
    return out


def build_ohos_round(bdir: Path) -> dict[str, Path]:
    if bdir.exists():
        shutil.rmtree(bdir)
    (bdir / "dual").mkdir(parents=True)
    (bdir / "remote/include").mkdir(parents=True)
    (bdir / "remote/src").mkdir(parents=True)
    (bdir / "out").mkdir(parents=True)

    for p in IR_DUAL_DIR.iterdir():
        if p.is_file() and p.suffix in {".c", ".h", ".map"}:
            shutil.copy2(p, bdir / "dual" / p.name)
    shutil.copy2(MOD_DIR / "include/dijun_ir_remote.h", bdir / "remote/include/dijun_ir_remote.h")
    for p in (MOD_DIR / "src").iterdir():
        if p.is_file() and p.suffix in {".c", ".map"}:
            shutil.copy2(p, bdir / "remote/src" / p.name)

    common = [
        CLANG, "--target=aarch64-linux-ohos", "-D__OHOS__",
        "-std=c11", "-O2", "-fno-builtin-bcmp", "-fno-emulated-tls",
        "-fstack-protector-strong", "-mbranch-protection=bti+pac-ret+b-key",
        "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-Wall", "-Wextra", "-Werror",
        f"-ffile-prefix-map={bdir}=/src",
        f"--sysroot={OHOS_SYSROOT}", "-isystem", str(OHOS_SYSROOT / "usr/include"),
        "-Idual", "-Iremote/include",
        "-nostdlib", f"--ld-path={OHOS_LLD}",
        "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack",
        "-Wl,-z,force-bti", "-Wl,--build-id=none", "-Wl,--gc-sections",
    ]
    libdir = str(OHOS_SYSROOT / "usr/lib/aarch64-linux-ohos")
    env = det_env({"TMPDIR": str(bdir)})

    outs: dict[str, Path] = {}
    # 1. libconsumerir.so
    so1 = bdir / "out/libconsumerir.so"
    run_cmd([
        *common, "-fPIC", "-shared",
        "-Wl,-soname,libconsumerir.so",
        "-Wl,--version-script=dual/exports.consumerir.map",
        "-Wl,--no-undefined",
        "dual/dijun_ir_core.c", "dual/dijun_ir_v1_proto.c", "dual/dijun_consumerir_spi.c",
        f"-L{libdir}", "-lc", "-o", str(so1),
    ], cwd=bdir, env=env)
    run_cmd([LLVM_STRIP, "--strip-unneeded", str(so1)], env=env)
    outs["libconsumerir.so"] = so1

    # 2. libconsumerir_driver.z.so
    so2 = bdir / "out/libconsumerir_driver.z.so"
    run_cmd([
        *common, "-fPIC", "-shared",
        "-Wl,-soname,libconsumerir_driver.z.so",
        "-Wl,--version-script=dual/exports.consumerir_driver.map",
        "-Wl,--no-undefined",
        "dual/dijun_ir_core.c", "dual/dijun_ir_v1_proto.c", "dual/dijun_consumerir_driver.c",
        f"-L{libdir}", "-lc", "-o", str(so2),
    ], cwd=bdir, env=env)
    run_cmd([LLVM_STRIP, "--strip-unneeded", str(so2)], env=env)
    outs["libconsumerir_driver.z.so"] = so2

    # 3. dijun-ir-tx
    b1 = bdir / "out/dijun-ir-tx"
    run_cmd([
        *common, "-fPIE", "-Wl,-pie",
        "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "dual/ohos_crt_start.c", "dual/dijun_ir_core.c",
        "dual/dijun_ir_v1_proto.c", "dual/dijun_ir_tx_cli.c",
        f"-L{libdir}", "-lc", "-o", str(b1),
    ], cwd=bdir, env=env)
    run_cmd([LLVM_STRIP, "--strip-unneeded", str(b1)], env=env)
    outs["dijun-ir-tx"] = b1

    # 4. libdijun_ir_remote.so
    so3 = bdir / "out/libdijun_ir_remote.so"
    run_cmd([
        *common, "-fPIC", "-shared",
        "-Wl,-soname,libdijun_ir_remote.so",
        "-Wl,--version-script=remote/src/libdijun_ir_remote.map",
        "-Wl,--no-undefined",
        "dual/dijun_ir_core.c", "dual/dijun_ir_v1_proto.c",
        "remote/src/dijun_ir_remote_codec.c", "remote/src/dijun_ir_remote_store.c",
        f"-L{libdir}", "-lc", "-o", str(so3),
    ], cwd=bdir, env=env)
    run_cmd([LLVM_STRIP, "--strip-unneeded", str(so3)], env=env)
    outs["libdijun_ir_remote.so"] = so3

    # 5. dijun_ir_remote_cli
    b2 = bdir / "out/dijun_ir_remote_cli"
    run_cmd([
        *common, "-fPIE", "-Wl,-pie",
        "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,-rpath,$ORIGIN/../lib64",
        "remote/src/ohos_crt_start.c", "remote/src/dijun_ir_remote_cli.c",
        "-Lout", "-ldijun_ir_remote",
        f"-L{libdir}", "-lc", "-o", str(b2),
    ], cwd=bdir, env=env)
    run_cmd([LLVM_STRIP, "--strip-unneeded", str(b2)], env=env)
    outs["dijun_ir_remote_cli"] = b2
    return outs


def audit_ohos_artifacts(r1: dict[str, Path], r2: dict[str, Path]) -> dict:
    sdk_def = parse_dynsyms(OHOS_SYSROOT / "usr/lib/aarch64-linux-ohos/libc.so", False)
    donor_ok = DONOR_MUSL.is_file()
    donor_def = parse_dynsyms(DONOR_MUSL, False) if donor_ok else set()
    remote_def = parse_dynsyms(r1["libdijun_ir_remote.so"], False)

    expected_needed_map = {
        "libconsumerir.so": ["libc.so"],
        "libconsumerir_driver.z.so": ["libc.so"],
        "dijun-ir-tx": ["libc.so"],
        "libdijun_ir_remote.so": ["libc.so"],
        "dijun_ir_remote_cli": ["libdijun_ir_remote.so", "libc.so"],
    }
    expected_export_map = {
        "libconsumerir.so": parse_export_map(IR_DUAL_DIR / "exports.consumerir.map"),
        "libconsumerir_driver.z.so": parse_export_map(IR_DUAL_DIR / "exports.consumerir_driver.map"),
        "libdijun_ir_remote.so": parse_export_map(MOD_DIR / "src/libdijun_ir_remote.map"),
    }

    report: dict[str, dict] = {}
    for name in expected_needed_map:
        p1, p2 = r1[name], r2[name]
        h1, h2 = sha256_file(p1), sha256_file(p2)
        assert h1 == h2, f"R1!=R2 for {name}: {h1} != {h2}"

        und = parse_dynsyms(p1, True)
        extra_def = remote_def if name == "dijun_ir_remote_cli" else set()
        miss_sdk = sorted(und - sdk_def - extra_def)
        miss_donor = sorted(und - donor_def - extra_def) if donor_ok else []
        forb = sorted(und & FORBIDDEN_UNDEFS)

        dyn = run_cmd([READELF, "-d", str(p1)]).stdout
        ph = run_cmd([READELF, "-lW", str(p1)]).stdout
        notes = run_cmd([READELF, "-n", str(p1)]).stdout
        relocs = run_cmd([READELF, "-rW", str(p1)]).stdout
        hdr = run_cmd([READELF, "-h", str(p1)]).stdout
        secs = run_cmd([READELF, "-SW", str(p1)]).stdout
        plt = run_cmd([OBJDUMP, "-d", "-j", ".plt", str(p1)]).stdout if ".plt" in secs else ""
        needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dyn)
        raw = p1.read_bytes()
        host_paths = raw.count(HOST_HOME_BYTES) + raw.count(b"/" + b"ho" + b"me" + b"/") + raw.count(b"/" + b"Us" + b"ers" + b"/")

        exp_ok = True
        if name in expected_export_map:
            exp_ok = (parse_dynsyms(p1, False) == expected_export_map[name])

        tprel = len(re.findall(r"TPREL", relocs))
        tlsdesc = len(re.findall(r"TLSDESC", relocs))
        autia = len(re.findall(r"\bauti[ab]1716\b", plt))
        pac_plt = ("AARCH64_PAC_PLT" in dyn or "0x0000000070000003" in dyn)

        checks = {
            "aarch64": "AArch64" in hdr,
            "r1_eq_r2": h1 == h2,
            "needed_exact": needed == expected_needed_map[name],
            "miss_sdk_0": len(miss_sdk) == 0,
            "miss_donor_0": (not donor_ok) or len(miss_donor) == 0,
            "forbidden_0": len(forb) == 0,
            "textrel_0": "TEXTREL" not in dyn,
            "bind_now": "BIND_NOW" in dyn,
            "relro": "GNU_RELRO" in ph,
            "rwe_0": not any("RWE" in ln for ln in ph.splitlines()),
            "bti": "BTI" in notes,
            "pac": "PAC" in notes,
            "pac_plt_0": not pac_plt,
            "autia1716_0": autia == 0,
            "tprel_0": tprel == 0,
            "tlsdesc_0": tlsdesc == 0,
            "host_paths_0": host_paths == 0,
            "exports_exact": exp_ok,
        }
        assert all(checks.values()), f"ELF gate fail {name}: {checks} miss_sdk={miss_sdk} miss_donor={miss_donor} forb={forb}"
        report[name] = {
            "bytes": len(raw),
            "sha256_r1": h1,
            "sha256_r2": h2,
            "dt_needed": needed,
            "donor_checked": donor_ok,
            "checks": checks,
        }
    return report


def check_selinux_cil(work_dir: Path) -> dict:
    cil_path = IR_DUAL_DIR / "vendor_postw48_ir_haptics.cil"
    active = [
        ln.strip() for ln in cil_path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith(";")
    ]
    for ln in active:
        assert not ln.startswith("(type "), f"new domain/type forbidden: {ln}"
        assert not ln.startswith("(typepermissive "), f"permissive forbidden: {ln}"

    if not SECILC35.is_file():
        raise RuntimeError(f"secilc35 missing (fail-hard): {SECILC35}")
    if not POLICIES_DIR_130.is_dir():
        raise RuntimeError(f".130 SELinux policies dir missing (fail-hard): {POLICIES_DIR_130}")

    retail_base = [
        POLICIES_DIR_130 / "system_common.cil",
        POLICIES_DIR_130 / "system.cil",
        POLICIES_DIR_130 / "public_common.cil",
        POLICIES_DIR_130 / "public.cil",
        POLICIES_DIR_130 / "compatible_40.cil",
        POLICIES_DIR_130 / "vendor_common.cil",
        POLICIES_DIR_130 / "vendor.cil",
    ]
    dev_base = [
        POLICIES_DIR_130 / "system_common.cil",
        POLICIES_DIR_130 / "system_developer.cil",
        POLICIES_DIR_130 / "public_common.cil",
        POLICIES_DIR_130 / "public_developer.cil",
        POLICIES_DIR_130 / "compatible_dev_40.cil",
        POLICIES_DIR_130 / "vendor_common.cil",
        POLICIES_DIR_130 / "vendor_developer.cil",
    ]
    missing_cils = [str(c) for c in (retail_base + dev_base) if not c.is_file()]
    if missing_cils:
        raise RuntimeError(f"Missing .130 SELinux baseline CIL files (fail-hard): {missing_cils}")

    work_dir.mkdir(parents=True, exist_ok=True)

    def run_na(cils: list[Path], out_p: Path) -> tuple[int, int]:
        r = run_cmd(
            [str(SECILC35), "-m", "-M", "true", "-G", "-c", "31", "-v", "-O",
             "-f", "/dev/null", "-o", str(out_p), *[str(c) for c in cils]],
            check=False,
        )
        na = len(re.findall(r"neverallow check failed", r.stderr))
        xna = len(re.findall(r"neverallowxperm check failed", r.stderr))
        return na, xna

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        f_r0 = ex.submit(run_na, retail_base, work_dir / "r0.pol")
        f_r1 = ex.submit(run_na, retail_base + [cil_path], work_dir / "r1.pol")
        f_d0 = ex.submit(run_na, dev_base, work_dir / "d0.pol")
        f_d1 = ex.submit(run_na, dev_base + [cil_path], work_dir / "d1.pol")
        r0 = f_r0.result()
        r1 = f_r1.result()
        d0 = f_d0.result()
        d1 = f_d1.result()

    assert r1[0] - r0[0] == 0 and r1[1] - r0[1] == 0, f"Retail neverallow delta: {r0} -> {r1}"
    assert d1[0] - d0[0] == 0 and d1[1] - d0[1] == 0, f"Dev neverallow delta: {d0} -> {d1}"
    return {
        "status": "PASS",
        "new_domains": 0,
        "rules": len(active),
        "retail_na": f"{r0[0]}/{r0[1]}->{r1[0]}/{r1[1]}",
        "dev_na": f"{d0[0]}/{d0[1]}->{d1[0]}/{d1[1]}",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary-out", type=Path, default=None)
    ap.add_argument("--clean", action="store_true")
    args = ap.parse_args()

    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    hygiene = check_hygiene_and_pruning()
    host = run_host_3mode(BUILD_ROOT / "host")

    r1_dir = BUILD_ROOT / "ohos_r1"
    r2_dir = BUILD_ROOT / "ohos_r2_extended_deterministic_path_verification_ir_p4a"
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        f1 = ex.submit(build_ohos_round, r1_dir)
        f2 = ex.submit(build_ohos_round, r2_dir)
        r1_outs = f1.result()
        r2_outs = f2.result()
    ohos = audit_ohos_artifacts(r1_outs, r2_outs)
    selinux = check_selinux_cil(BUILD_ROOT / "cil_gate")

    summary = {
        "gate_pass": True,
        "hygiene_and_pruning": hygiene,
        "host_3mode": host,
        "ohos_arm64": ohos,
        "selinux_cil": selinux,
    }
    if args.summary_out is not None:
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        args.summary_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print("WAVE_P4A_A6_IR_ALL_GATES=PASS")
    if args.clean and BUILD_ROOT.exists():
        shutil.rmtree(BUILD_ROOT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
