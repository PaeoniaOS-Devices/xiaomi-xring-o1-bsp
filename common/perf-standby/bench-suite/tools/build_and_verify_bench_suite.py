#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""
Master Pure-Offline Builder, Determinism (R1 == R2), ELF Security Gate,
3-Mode Sanitizer Test Runner, POSIX/Toybox/Poisoned-PATH Shell Gate,
and Open-BSP Patch Hygiene Verifier for pw48-bench-bughunt-suite.

Offline-only: 100% offline, zero device interaction.
Zero hardcoded user home paths (passes check_open_source_hygiene.py).
"""
from __future__ import annotations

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

SCRIPT_DIR = Path(__file__).resolve().parent
DELIV = SCRIPT_DIR.parent
HOME = Path.home()


def configured_path(name: str, default: Path) -> Path:
    value = os.environ.get(name)
    if value is None:
        return default
    if not value.strip():
        raise SystemExit(f"{name} must not be empty")
    try:
        return Path(value).expanduser().resolve()
    except (OSError, RuntimeError):
        raise SystemExit(f"Cannot resolve {name}") from None


def find_repo_root(start: Path) -> Path:
    """Use the physical suite layout, independent of cwd and checkout name."""
    if "UNIOHOS_WORKSPACE" in os.environ:
        root = configured_path("UNIOHOS_WORKSPACE", start)
        if not root.is_dir() or root == root.parent:
            raise SystemExit("UNIOHOS_WORKSPACE must name an existing workspace directory")
        return root

    suite = start.resolve()
    if len(suite.parents) > 3 and suite.parts[-3:] == ("common", "perf-standby", "bench-suite"):
        return suite.parents[2]
    if (len(suite.parents) > 4 and suite.parts[-4] == "src"
            and suite.parts[-2:] == ("bsp", "bench-suite")):
        return suite.parents[3]
    # A standalone suite needs no enclosing workspace with an explicit libc.
    if "DIJUN_HMOS_LIBC" in os.environ:
        configured_path("DIJUN_HMOS_LIBC", suite)
        return suite
    raise SystemExit("Unknown bench-suite layout: set UNIOHOS_WORKSPACE or DIJUN_HMOS_LIBC")


REPO = find_repo_root(DELIV)

LLVM_ROOT = configured_path("PAEONIA_LLVM_ROOT", Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm"))
LLVM_BIN = LLVM_ROOT / "bin"
OHOS_CC = LLVM_BIN / "clang"
READELF = Path(shutil.which("readelf") or str(LLVM_BIN / "llvm-readelf"))
OBJDUMP = LLVM_BIN / "llvm-objdump"
NM = LLVM_BIN / "llvm-nm"
LLVM_STRIP = LLVM_BIN / "llvm-strip"
CLANG18_INC = LLVM_ROOT / "lib/clang/18/include"
OHOS_BUILTINS = LLVM_ROOT / "lib/clang/18/lib/linux/aarch64-unknown-linux-musl/lib/linux/libclang_rt.builtins-aarch64.a"
if not OHOS_BUILTINS.exists():
    OHOS_BUILTINS = LLVM_ROOT / "lib/clang/18/lib/aarch64-unknown-linux-musl/libclang_rt.builtins.a"

MUSL_INC = configured_path(
    "UNIOHOS_MUSL_INC",
    (Path(os.environ.get("PAEONIA_SYSROOT", "").strip() or "/opt/ohos-sysroot") / "aarch64-linux-musl/include"),
)
HMOS_LIBC = configured_path(
    "DIJUN_HMOS_LIBC",
    REPO / "local-build/phase3-m6-modem-20261119/local-byof/system/sysroot/libc.so",
)
HOST_CC = shutil.which("clang") or "/usr/bin/clang"

C_CORE_SRCS = [
    "dijun_bench_common.c",
    "dijun_bench_cpu.c",
    "dijun_bench_sched.c",
    "dijun_bench_mm.c",
    "dijun_bench_storage.c",
    "dijun_bench_gfx.c",
    "dijun_bench_selftest.c",
]
C_MAIN_SRC = "dijun_full_verify_and_bench.c"

FORBIDDEN_OHOS_SYMS = {
    "abort", "__assert_fail", "__assert_rtn", "fchmod",
    "__emutls_get_address", "__emutls_v",
}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def clean_env() -> dict[str, str]:
    e = dict(os.environ)
    e["LC_ALL"] = "C"
    e["LANG"] = "C"
    e["TZ"] = "UTC"
    e["SOURCE_DATE_EPOCH"] = "1764288000"
    e["PYTHONDONTWRITEBYTECODE"] = "1"
    return e


def run_cmd(cmd: list[str | Path], env: dict[str, str] | None = None,
            cwd: Path | None = None, check: bool = True) -> subprocess.CompletedProcess:
    argv = [str(x) for x in cmd]
    proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                          env=env or clean_env(), cwd=str(cwd) if cwd else None)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"CMD FAILED rc={proc.returncode}: {' '.join(argv)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def build_file_prefix_maps(work_root: Path, *, include_repo: bool = True) -> list[str]:
    """Keep one mapping per resolved prefix, giving the suite priority when standalone."""
    prefixes: dict[Path, str] = {HOME.resolve(): "./home"}
    if include_repo:
        prefixes[REPO.resolve()] = "./repo"
    prefixes[work_root.resolve()] = "./w"
    prefixes[DELIV.resolve()] = "."
    return [
        f"-ffile-prefix-map={path}={prefixes[path]}"
        for path in sorted(prefixes, key=lambda p: len(p.parts), reverse=True)
    ]


def build_arm64_round(round_out: Path, obj_dir: Path, work_root: Path) -> Path:
    round_out.mkdir(parents=True, exist_ok=True)
    obj_dir.mkdir(parents=True, exist_ok=True)
    env = clean_env()
    src_dir = DELIV / "src"
    pmaps = build_file_prefix_maps(work_root, include_repo=True)
    c_flags = [
        OHOS_CC, "--target=aarch64-linux-ohos",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-macro-redefined", "-fno-ident",
        "-g0", "-ffunction-sections", "-fdata-sections",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D__OHOS__=1", "-D_GNU_SOURCE", "-DNDEBUG",
        "-nostdinc", f"-isystem{CLANG18_INC}", f"-isystem{MUSL_INC}",
        f"-I{src_dir}", "-fPIE", *pmaps,
    ]
    objs: list[Path] = []
    common_crt = DELIV.parent / "common/ohos_crt_start.c"
    crt_obj = obj_dir / "ohos_crt_start.o"
    run_cmd([*c_flags, "-c", common_crt, "-o", crt_obj], env=env)
    objs.append(crt_obj)
    for fn in (*C_CORE_SRCS, C_MAIN_SRC):
        o = obj_dir / f"{Path(fn).stem}.o"
        run_cmd([*c_flags, "-c", src_dir / fn, "-o", o], env=env)
        objs.append(o)

    out_bin = round_out / "dijun_full_verify_and_bench"
    run_cmd([
        OHOS_CC, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-pie",
        "-Wl,-e,_start",
        "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,--gc-sections",
        "-Wl,-z,max-page-size=4096",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        *objs, HMOS_LIBC, OHOS_BUILTINS, "-o", out_bin,
    ], env=env)
    run_cmd([LLVM_STRIP, "--strip-unneeded", out_bin], env=env)
    out_bin.chmod(0o755)
    return out_bin


def build_host_round(round_out: Path, work_root: Path) -> Path:
    round_out.mkdir(parents=True, exist_ok=True)
    src_dir = DELIV / "src"
    out_bin = round_out / "dijun_full_verify_and_bench_host"
    pmaps = build_file_prefix_maps(work_root, include_repo=False)
    run_cmd([
        HOST_CC, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-g0", "-fno-ident",
        *pmaps,
        "-fPIE", "-pie", "-pthread",
        "-Wl,-z,relro,-z,now,-z,noexecstack,--build-id=none",
        *[src_dir / s for s in (*C_CORE_SRCS, C_MAIN_SRC)],
        "-o", out_bin,
    ])
    out_bin.chmod(0o755)
    return out_bin


def verify_arm64_elf_gates(bin_path: Path, log_dir: Path) -> dict:
    env = clean_env()
    re_gnu = run_cmd([READELF, "-h", "-l", "-d", "-n", bin_path], env=env).stdout
    (log_dir / "elf_gate_readelf.txt").write_text(re_gnu, encoding="utf-8")

    nm_out = run_cmd([NM, "-u", bin_path], env=env).stdout
    (log_dir / "elf_gate_nm_undef.txt").write_text(nm_out, encoding="utf-8")

    dis_out = run_cmd([OBJDUMP, "-d", bin_path], env=env).stdout
    autia_hits = len(re.findall(r"\bautia1716\b", dis_out))

    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", re_gnu)
    interp = re.findall(r"Requesting program interpreter:\s*([^\]]+)\]", re_gnu)
    has_rwx = any(("LOAD" in ln and "RWE" in ln) for ln in re_gnu.splitlines())
    has_textrel = ("TEXTREL" in re_gnu)
    has_pac_plt = ("AARCH64_PAC_PLT" in re_gnu)

    undef_syms = set()
    for ln in nm_out.splitlines():
        parts = ln.strip().split()
        if parts:
            undef_syms.add(parts[-1].split("@")[0])
    bad_syms = sorted(undef_syms & FORBIDDEN_OHOS_SYMS)

    # Ensure zero workspace home path strings embedded inside binary
    raw = bin_path.read_bytes()
    has_home_str = str(HOME).encode("utf-8") in raw

    checks = {
        "machine_aarch64": "AArch64" in re_gnu,
        "type_pie": ("DYN" in re_gnu),
        "interp_ohos_musl": interp == ["/lib/ld-musl-aarch64.so.1"],
        "bti_and_pac": ("BTI" in re_gnu and "PAC" in re_gnu),
        "full_relro": ("GNU_RELRO" in re_gnu and "BIND_NOW" in re_gnu),
        "textrel_zero": not has_textrel,
        "rwx_zero": not has_rwx,
        "dt_needed_only_libc": needed == ["libc.so"],
        "pac_plt_zero": not has_pac_plt,
        "autia1716_zero": autia_hits == 0,
        "forbidden_syms_zero": len(bad_syms) == 0,
        "no_home_path_embedded": not has_home_str,
    }
    report = {
        "binary": str(bin_path.name),
        "bytes": bin_path.stat().st_size,
        "sha256": sha256_file(bin_path),
        "dt_needed": needed,
        "interpreter": interp,
        "autia1716_count": autia_hits,
        "bad_undef_syms": bad_syms,
        "checks": checks,
        "pass": all(checks.values()),
    }
    (log_dir / "elf_gate_summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if not report["pass"]:
        raise AssertionError(f"ELF gate FAILED: {json.dumps(report, indent=2)}")
    return report


def run_host_selftest_and_3mode_tests(host_bin: Path, log_dir: Path) -> dict:
    # 1. Run host binary --self-test in both human and --json modes
    st_human = run_cmd([host_bin, "--self-test"])
    assert "DIJUN_FULL_VERIFY_AND_BENCH_SELFTEST=PASS" in st_human.stdout, st_human.stdout
    (log_dir / "host_selftest_human.log").write_text(st_human.stdout, encoding="utf-8")

    st_json = run_cmd([host_bin, "--self-test", "--json"])
    parsed = json.loads(st_json.stdout)
    assert parsed["overall_pass"] is True, parsed
    assert parsed["cpu_cache"]["ran"] is True
    assert parsed["sched_vip"]["ran"] is True
    assert parsed["mm_zram"]["ran"] is True
    assert parsed["storage_io"]["ran"] is True
    assert parsed["gfx_media"]["ran"] is True
    (log_dir / "host_selftest_json.json").write_text(st_json.stdout, encoding="utf-8")

    # 2. 3-mode host unit tests: Normal / ASan+UBSan+LSan / TSan
    src_dir = DELIV / "src"
    test_c = DELIV / "tests/test_bench_suite.c"
    modes = [
        ("normal", ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread"]),
        ("asan_ubsan_lsan", ["-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                             "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-pthread"]),
        ("tsan", ["-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                  "-fsanitize=thread", "-fno-omit-frame-pointer", "-pthread"]),
    ]
    results = {}
    with tempfile.TemporaryDirectory(prefix="dijun-bench-ut-") as tmp:
        td = Path(tmp)
        for mname, flags in modes:
            exe = td / f"test_{mname}"
            run_cmd([HOST_CC, *flags, *[src_dir / s for s in C_CORE_SRCS], test_c, "-o", exe])
            env = clean_env()
            if mname == "asan_ubsan_lsan":
                env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
                env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            elif mname == "tsan":
                env["TSAN_OPTIONS"] = "halt_on_error=1"
            res = run_cmd([exe], env=env)
            assert "fail=0 fd_delta=0 race=0" in res.stdout, res.stdout
            (log_dir / f"unit_test_{mname}.log").write_text(res.stdout + res.stderr, encoding="utf-8")
            results[mname] = res.stdout.strip().splitlines()[-1]
    return results


def audit_shell_script(log_dir: Path) -> list[str]:
    sc = DELIV / "scripts/run_dijun_12topics_bughunt.sh"
    text = sc.read_text(encoding="utf-8")
    audit_lines: list[str] = []

    run_cmd(["/bin/sh", "-n", sc])
    run_cmd(["bash", "--posix", "-n", sc])
    audit_lines.append("SYNTAX_CHECK PASS (/bin/sh -n + bash --posix -n)")

    # Strip comments before checking forbidden active commands
    code_lines = []
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("#"):
            continue
        code_lines.append(ln)
    code_only = "\n".join(code_lines)

    forbidden = [
        (r"\bawk\b", "Toybox/POSIX redline forbids awk"),
        (r"\btr\b", "Toybox/POSIX redline forbids tr"),
        (r"\bsed\b", "Toybox/POSIX redline forbids sed / sed -i"),
        (r"grep\s+[^|\n]*\\\|", "Toybox grep forbids \\| alternation"),
        (r"\[\[\s", "POSIX /bin/sh forbids [["),
        (r"\blocal\s+", "Strict POSIX /bin/sh forbids local"),
        (r"\brm\s+-rf\b", "Workspace redline forbids recursive-remove"),
        (r"\b(adb|fastboot|hdc)\b", "Offline verification policy forbids adb/fastboot/hdc"),
        (r"/dev/ttyACM", "Offline verification policy forbids /dev/ttyACM"),
        (r"(?<![A-Za-z0-9_])hidumper(?![A-Za-z0-9_])", "ACM redline forbids invoking hidumper"),
        (r"\u00b7", "Zero middle-dot character"),
    ]
    for rx, msg in forbidden:
        if re.search(rx, code_only):
            raise AssertionError(f"Shell gate failed on {sc.name}: {msg}")
    audit_lines.append("TOYBOX_AND_POSIX_STATIC_SCAN PASS (0 awk/tr/sed/grep-alt/hidumper/rm-rf)")

    with tempfile.TemporaryDirectory(prefix="dijun-bughunt-sh-") as tmp:
        td = Path(tmp)
        # Poisoned PATH test with failing stubs
        pbin = td / "poison_bin"
        pbin.mkdir()
        for bad in ("awk", "tr", "sed", "hidumper", "dmesg", "hilog", "getenforce",
                    "setenforce", "bm", "aa", "mount", "insmod", "reboot", "adb", "hdc", "fastboot"):
            st = pbin / bad
            st.write_text("#!/bin/sh\necho POISONED_TOOL_INVOKED:$0 >&2\nexit 99\n", encoding="utf-8")
            st.chmod(0o755)
        penv = clean_env()
        penv["PATH"] = f"{pbin}:/usr/bin:/bin"
        penv["DRY_RUN"] = "1"
        penv["FORCE_DRY_RUN"] = "1"

        r_full = run_cmd(["/bin/sh", sc, "--full", "--dry-run"], env=penv)
        assert "DRY_RUN_PIPELINE" in r_full.stdout and "BRI=0 ACTUAL=0 AOD=OFF" in r_full.stdout, r_full.stdout
        audit_lines.append("POISONED_PATH_FULL_DRYRUN PASS")

        r_chaos = run_cmd(["/bin/sh", sc, "--chaos-round", "3", "--dry-run"], env=penv)
        assert "round=3" in r_chaos.stdout and "BRI=0 ACTUAL=0 AOD=OFF" in r_chaos.stdout, r_chaos.stdout
        audit_lines.append("POISONED_PATH_CHAOS_DRYRUN PASS")

        # Synthetic full 12-topic + negative AVC/cppcrash + OLED guard self-test under poisoned PATH
        st_env = clean_env()
        st_env["PATH"] = f"{pbin}:/usr/bin:/bin"
        st_env.pop("DRY_RUN", None)
        st_env.pop("FORCE_DRY_RUN", None)
        r_st = run_cmd(["/bin/sh", sc, "--self-test", str(td / "mock_root")], env=st_env)
        assert "RUN_DIJUN_12TOPICS_BUGHUNT_SELFTEST_PASS" in r_st.stdout, r_st.stdout
        audit_lines.append(f"POISONED_PATH_SELFTEST PASS -> {r_st.stdout.strip().splitlines()[-1]}")

    (log_dir / "shell_gate_audit.log").write_text("\n".join(audit_lines) + "\n", encoding="utf-8")
    return audit_lines


def verify_delivery_hygiene(log_dir: Path) -> None:
    bad_pii = []
    bad_pyc = []
    pii_patterns = [
        re.compile(re.escape(str(HOME))),
        re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ]
    for dp, dn, fn in os.walk(DELIV):
        for f in fn:
            p = Path(dp) / f
            rel = str(p.relative_to(DELIV))
            if f.endswith(".pyc") or "__pycache__" in rel:
                bad_pyc.append(rel)
                continue
            if rel.startswith("out/"):
                continue
            raw = p.read_bytes()
            if b"\x00" in raw:
                continue
            txt = raw.decode("utf-8", errors="replace")
            for pat in pii_patterns:
                if pat.search(txt):
                    bad_pii.append((rel, pat.pattern))
    summary = {
        "bad_pyc": bad_pyc,
        "bad_pii": bad_pii,
        "pass": (len(bad_pyc) == 0 and len(bad_pii) == 0),
    }
    (log_dir / "hygiene_gate.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if not summary["pass"]:
        raise AssertionError(f"Delivery hygiene FAILED: {summary}")


def check_inputs() -> None:
    sources = (*C_CORE_SRCS, C_MAIN_SRC, "dijun_bench_common.h")
    required = [f"src/{name}" for name in sources]
    required.append("../common/ohos_crt_start.c")
    required.extend(("tests/test_bench_suite.c", "scripts/run_dijun_12topics_bughunt.sh"))
    for rel in required:
        if not (DELIV / rel).is_file():
            raise SystemExit(f"Missing bench-suite input: {rel}")
    if not HMOS_LIBC.is_file():
        raise SystemExit("Missing target libc.so: set DIJUN_HMOS_LIBC or check UNIOHOS_WORKSPACE")
    if not (MUSL_INC / "stdlib.h").is_file():
        raise SystemExit("Missing musl headers: check UNIOHOS_MUSL_INC")
    if not (CLANG18_INC / "stddef.h").is_file() or not OHOS_BUILTINS.is_file():
        raise SystemExit("Missing clang headers or target builtins: check UNIOHOS_LLVM_ROOT")
    for tool in (OHOS_CC, LLVM_STRIP, READELF, NM, OBJDUMP, Path(HOST_CC)):
        if not tool.is_file() or not os.access(tool, os.X_OK):
            raise SystemExit(f"Missing executable: {tool.name} (check UNIOHOS_LLVM_ROOT and PATH)")


def main() -> int:
    check_inputs()
    out_dir = DELIV / "out"
    host_dir = out_dir / "host-tools"
    log_dir = DELIV / "logs"
    out_dir.mkdir(parents=True, exist_ok=True)
    host_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    det_lines: list[str] = []
    with tempfile.TemporaryDirectory(prefix="dijun-bench-det-") as tmp:
        td = Path(tmp)

        # 1. Double-round deterministic AArch64 OHOS musl build (R1 == R2)
        a_r1 = build_arm64_round(td / "arm_r1", td / "obj_r1", td)
        a_r2 = build_arm64_round(td / "arm_r2", td / "obj_r2", td)
        sha_r1, sha_r2 = sha256_file(a_r1), sha256_file(a_r2)
        assert sha_r1 == sha_r2, f"AArch64 R1 != R2: {sha_r1} != {sha_r2}"
        dst_arm = out_dir / "dijun_full_verify_and_bench"
        shutil.copy2(a_r1, dst_arm)
        dst_arm.chmod(0o755)
        det_lines.append(
            f"out/dijun_full_verify_and_bench R1==R2 PASS sha256={sha_r1} bytes={dst_arm.stat().st_size}"
        )

        # 2. Double-round deterministic Host build (R1 == R2)
        h_r1 = build_host_round(td / "host_r1", td)
        h_r2 = build_host_round(td / "host_r2", td)
        hsha_r1, hsha_r2 = sha256_file(h_r1), sha256_file(h_r2)
        assert hsha_r1 == hsha_r2, f"Host R1 != R2: {hsha_r1} != {hsha_r2}"
        dst_host = host_dir / "dijun_full_verify_and_bench_host"
        shutil.copy2(h_r1, dst_host)
        dst_host.chmod(0o755)
        det_lines.append(
            f"out/host-tools/dijun_full_verify_and_bench_host R1==R2 PASS sha256={hsha_r1} bytes={dst_host.stat().st_size}"
        )

    (log_dir / "determinism_r1_vs_r2.txt").write_text("\n".join(det_lines) + "\n", encoding="utf-8")

    elf_rep = verify_arm64_elf_gates(dst_arm, log_dir)
    ut_rep = run_host_selftest_and_3mode_tests(dst_host, log_dir)
    sh_rep = audit_shell_script(log_dir)
    verify_delivery_hygiene(log_dir)

    print("BUILD_AND_VERIFY_BENCH_SUITE_ALL_PASS")
    print(f"ARM64_SHA256={elf_rep['sha256']} BYTES={elf_rep['bytes']} NEEDED={elf_rep['dt_needed']}")
    for k, v in ut_rep.items():
        print(f"UNIT_{k.upper()}={v}")
    for ln in sh_rep:
        print(f"SHELL={ln}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
