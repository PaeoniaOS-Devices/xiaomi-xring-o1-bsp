#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
build_vpu_ondevice_test.py - Deterministic 2-Round (R1 == R2) ARM64 OHOS Musl
Cross-Compiler, ELF Contract Gate, Host 3-Mode Sanitizer Test Runner
(Normal / ASan+UBSan+LSan / TSan), and Hygiene Auditor for MOD03-VPU-ONDEVICE-BENCH-SUITE.

Invoke with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B \
    src/paeoniaos-bsp/bsp/vpu-bridge/src/tests/build_vpu_ondevice_test.py
"""

import argparse
import concurrent.futures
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

HOME = Path.home()
TESTS_DIR = Path(__file__).resolve().parent
SRC_DIR = TESTS_DIR.parent
PKG_ROOT = SRC_DIR.parent

BASE = PKG_ROOT.parents[2]
for anc in PKG_ROOT.parents:
    if (anc / "local-build").is_dir():
        BASE = anc
        break

HBASE = BASE / "local-build"
OUT_ROOT = HBASE / "mod03-vpu-r3p7-bench-20261204"
BIN_DIR = OUT_ROOT / "bin"
LOG_DIR = OUT_ROOT / "logs"
STREAMS_DIR = HBASE / "mod03-vpu-bench-20261202/streams"
RP_STREAMS_DIR = HBASE / "mod03-vpu-r3p7-bench-20261204/streams"
BUILD_TMP_ROOT = BASE / ".build_tmp"

OHOS_CLANG_ROOT = Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm")
OHOS_CC = OHOS_CLANG_ROOT / "bin/clang"
READELF = OHOS_CLANG_ROOT / "bin/llvm-readelf"
OBJDUMP = OHOS_CLANG_ROOT / "bin/llvm-objdump"
OHOS_CLANG_INC = OHOS_CLANG_ROOT / "lib/clang/18/include"
OHOS_BUILTINS = OHOS_CLANG_ROOT / "lib/clang/18/lib/linux/aarch64-unknown-linux-musl/lib/linux/libclang_rt.builtins-aarch64.a"

MUSL_INC = (Path(os.environ.get("PAEONIA_SYSROOT", "").strip() or "/opt/ohos-sysroot") / "aarch64-linux-musl/include")
HMOS_MUSL_SO = HBASE / "phase2-ril-codec-camera-20261118/local-byof/system/sysroot/ld-musl-aarch64.so.1"

HOST_CC = "clang"

DET_ENV = {
    **os.environ,
    "LC_ALL": "C",
    "LANG": "C",
    "TZ": "UTC",
    "SOURCE_DATE_EPOCH": "1764662400",
    "PYTHONDONTWRITEBYTECODE": "1",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def clean_dir_tree(d: Path) -> None:
    if not d.exists():
        return
    for p in sorted(d.rglob("*"), reverse=True):
        if p.is_symlink() or p.is_file():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    d.rmdir()


def sanitize_log_text(s: str) -> str:
    return s.replace(str(BASE), "$WORKSPACE").replace(str(HOME), "$HOME")


def run_cmd(cmd: list[str], log_lines: list[str], env: dict[str, str] | None = None,
            record_stdout: bool = True) -> str:
    log_lines.append(sanitize_log_text("$ " + " ".join(cmd)))
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, env=env or DET_ENV)
    if p.stdout and (record_stdout or p.returncode != 0):
        log_lines.append(sanitize_log_text(p.stdout.rstrip("\n")))
    if p.returncode != 0:
        print("\n".join(log_lines[-80:]), file=sys.stderr)
        raise RuntimeError(f"Command failed ({p.returncode}): {sanitize_log_text(' '.join(cmd))}")
    return p.stdout


def extract_musl_exports(log_lines: list[str]) -> set[str]:
    out = run_cmd([str(READELF), "--dyn-syms", "-W", str(HMOS_MUSL_SO)], log_lines, record_stdout=False)
    exports: set[str] = set()
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[6] != "UND" and parts[4] in ("GLOBAL", "WEAK"):
            exports.add(parts[7].split("@")[0])
    return exports


def audit_tu_clean(obj: Path, label: str, allow_exit: bool, log_lines: list[str]) -> None:
    syms = run_cmd([str(READELF), "-s", "-W", str(obj)], log_lines, record_stdout=False)
    bad_und = {"abort", "__assert_fail", "__assert2", "fchmod", "fchmodat", "chmod", "fchown", "chown"}
    if not allow_exit:
        bad_und |= {"exit", "_Exit"}
    for ln in syms.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[6] == "UND":
            sym = parts[7].split("@")[0]
            if sym in bad_und:
                raise AssertionError(f"Forbidden UND symbol '{sym}' in {label}")
    assert "__emutls" not in syms, f"Forbidden __emutls in {label}"
    dis = run_cmd([str(OBJDUMP), "-d", str(obj)], log_lines, record_stdout=False)
    assert not re.search(r"\bauti[ab]1716\b", dis), f"Forbidden autia1716/autib1716 in {label}"


def build_arm64_round(round_tag: str, log_lines: list[str]) -> tuple[Path, Path]:
    BUILD_TMP_ROOT.mkdir(parents=True, exist_ok=True)
    tdir = Path(tempfile.mkdtemp(prefix=f"mod03_vpu_bench_{round_tag}_", dir=str(BUILD_TMP_ROOT)))
    obj_dir = tdir / "obj"
    out_dir = tdir / "out"
    obj_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    prefix_flags = [
        f"-ffile-prefix-map={tdir}=/mod03_vpu_bench_build",
        f"-ffile-prefix-map={PKG_ROOT}=/mod03_vpu_bench_src",
        "-fno-ident",
        "-g0",
    ]
    ohos_cflags = [
        "--target=aarch64-linux-ohos",
        "-D__OHOS__=1",
        "-mbranch-protection=pac-ret+b-key+bti",
        "-nostdinc",
        "-isystem", str(MUSL_INC),
        "-isystem", str(OHOS_CLANG_INC),
        "-I", str(TESTS_DIR),
        "-I", str(SRC_DIR / "codec_vdi"),
        "-I", str(SRC_DIR / "vpu_hw_core"),
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fno-emulated-tls", "-fPIE", "-ffunction-sections", "-fdata-sections",
    ] + prefix_flags

    srcs = [
        (PKG_ROOT.parent / "common/ohos_crt_start.c", obj_dir / "ohos_crt_start.o", True),
        (TESTS_DIR / "dijun_vpu_ondevice_bench_utils.c", obj_dir / "dijun_vpu_ondevice_bench_utils.o", False),
        (TESTS_DIR / "dijun_vpu_realplayer_core.c", obj_dir / "dijun_vpu_realplayer_core.o", False),
        (TESTS_DIR / "dijun_vpu_realplayer_test.c", obj_dir / "dijun_vpu_realplayer_test.o", False),
        (TESTS_DIR / "dijun_vpu_realplayer_seek.c", obj_dir / "dijun_vpu_realplayer_seek.o", False),
        (TESTS_DIR / "dijun_vpu_realplayer_stride.c", obj_dir / "dijun_vpu_realplayer_stride.o", False),
        (TESTS_DIR / "dijun_vpu_realplayer_gles_avp.c", obj_dir / "dijun_vpu_realplayer_gles_avp.o", False),
        (TESTS_DIR / "dijun_vpu_ondevice_test.c", obj_dir / "dijun_vpu_ondevice_test.o", False),
    ]
    objs: list[Path] = [obj for _, obj, _ in srcs]
    def _compile_one(item: tuple[Path, Path, bool]) -> list[str]:
        src, obj, allow_ex = item
        local_logs: list[str] = []
        run_cmd([str(OHOS_CC)] + ohos_cflags + ["-c", str(src), "-o", str(obj)], local_logs)
        audit_tu_clean(obj, src.name, allow_exit=allow_ex, log_lines=local_logs)
        return local_logs

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(srcs), os.cpu_count() or 8)) as ex:
        for local_logs in ex.map(_compile_one, srcs):
            log_lines.extend(local_logs)

    out_bin = out_dir / "dijun_vpu_ondevice_test"
    run_cmd(
        [
            str(OHOS_CC),
            "--target=aarch64-linux-ohos",
            "-fuse-ld=lld",
            "-nostdlib",
            "-pie",
            "-Wl,-e,_start",
            "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
            "-Wl,-z,relro",
            "-Wl,-z,now",
            "-Wl,-z,noexecstack",
            "-Wl,-z,force-bti",
            "-Wl,--gc-sections",
            "-Wl,--build-id=none",
        ] + [str(o) for o in objs] + [str(HMOS_MUSL_SO), str(OHOS_BUILTINS), "-o", str(out_bin)],
        log_lines,
    )
    return tdir, out_bin


def audit_arm64_elf(bin_path: Path, musl_exports: set[str], log_lines: list[str]) -> dict:
    info_txt = run_cmd([str(READELF), "-h", "-l", "-d", "-n", "--dyn-syms", "-W", str(bin_path)],
                       log_lines, record_stdout=False)
    dis = run_cmd([str(OBJDUMP), "-d", str(bin_path)], log_lines, record_stdout=False)

    m_interp = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", info_txt)
    interp = m_interp.group(1).strip() if m_interp else ""
    assert interp == "/lib/ld-musl-aarch64.so.1", f"Bad PT_INTERP: {interp}"

    needed = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", info_txt)
    assert needed == ["libc.so"], f"Unexpected DT_NEEDED: {needed}"

    assert "TEXTREL" not in info_txt, "Forbidden TEXTREL in PIE binary"
    assert "AARCH64_PAC_PLT" not in info_txt, "Forbidden AARCH64_PAC_PLT"
    assert "GNU_RELRO" in info_txt, "Missing GNU_RELRO"
    assert "BIND_NOW" in info_txt, "Missing BIND_NOW"
    assert not re.search(r"LOAD\s+.*\bRWE\b", info_txt), "Forbidden RWX LOAD segment"
    assert "BTI" in info_txt and "PAC" in info_txt, "Missing BTI/PAC .note.gnu.property"

    # Verify every UND dynamic symbol resolves inside device ld-musl-aarch64.so.1
    dyn_out = run_cmd([str(READELF), "--dyn-syms", "-W", str(bin_path)], log_lines, record_stdout=False)
    und_syms: list[str] = []
    missing_syms: list[str] = []
    forbidden = {"abort", "__assert_fail", "__assert2", "fchmod", "chmod", "__emutls_get_address"}
    for ln in dyn_out.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[6] == "UND":
            sym = parts[7].split("@")[0]
            if sym in forbidden:
                raise AssertionError(f"Forbidden dynamic UND symbol: {sym}")
            und_syms.append(sym)
            if sym not in musl_exports:
                missing_syms.append(sym)
    assert not missing_syms, f"Unresolved UND symbols against HMOS musl: {missing_syms}"

    bti_n = len(re.findall(r"\bbti\b", dis))
    pac_n = len(re.findall(r"\bpac(?:iasp|ibsp|ia|ib)\b", dis))
    autia1716_n = len(re.findall(r"\bauti[ab]1716\b", dis))
    assert bti_n > 0 and pac_n > 0 and autia1716_n == 0, f"BTI={bti_n} PAC={pac_n} autia1716={autia1716_n}"

    all_syms_out = run_cmd([str(READELF), "-s", "-W", str(bin_path)], log_lines, record_stdout=False)
    fchmod_refs = len(re.findall(r"\b(?:fchmod|fchmodat)\b", all_syms_out))
    chmod_refs = len(re.findall(r"\bchmod\b", all_syms_out))
    abort_refs = len(re.findall(r"\babort\b", all_syms_out))
    emutls_refs = len(re.findall(r"__emutls", all_syms_out))
    assert fchmod_refs == 0, f"Forbidden fchmod symbol refs in final ELF: {fchmod_refs}"
    assert chmod_refs == 0, f"Forbidden chmod symbol refs in final ELF: {chmod_refs}"
    assert abort_refs == 0, f"Forbidden abort symbol refs in final ELF: {abort_refs}"
    assert emutls_refs == 0, f"Forbidden __emutls symbol refs in final ELF: {emutls_refs}"

    rel_path = str(bin_path.relative_to(BASE)) if bin_path.is_relative_to(BASE) else str(bin_path.name)
    return {
        "path": rel_path,
        "size_bytes": bin_path.stat().st_size,
        "sha256": sha256_file(bin_path),
        "pt_interp": interp,
        "dt_needed": needed,
        "und_symbol_count": len(und_syms),
        "missing_musl_symbols": missing_syms,
        "bti_count": bti_n,
        "pac_count": pac_n,
        "autia1716_count": autia1716_n,
        "textrel": 0,
        "fchmod": fchmod_refs,
        "chmod": chmod_refs,
        "abort": abort_refs,
        "emutls": emutls_refs,
        "pac_plt": 0,
        "rwx_load": 0,
        "gnu_relro": True,
        "bind_now": True,
    }


def run_host_3mode_tests(log_lines: list[str]) -> dict:
    BUILD_TMP_ROOT.mkdir(parents=True, exist_ok=True)
    tdir = Path(tempfile.mkdtemp(prefix="mod03_vpu_bench_host3m_", dir=str(BUILD_TMP_ROOT)))
    modes = [
        ("normal", ["-O2"]),
        ("asan_ubsan_lsan", ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
        ("tsan", ["-O1", "-g", "-fsanitize=thread", "-fno-omit-frame-pointer"]),
    ]
    results: dict[str, dict] = {}
    try:
        base_flags = [
            "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-I", str(TESTS_DIR),
            "-I", str(SRC_DIR / "codec_vdi"),
            "-I", str(SRC_DIR / "vpu_hw_core"),
            str(TESTS_DIR / "dijun_vpu_ondevice_bench_utils.c"),
            str(TESTS_DIR / "dijun_vpu_realplayer_core.c"),
            str(TESTS_DIR / "test_dijun_vpu_ondevice_bench_host.c"),
        ]
        for mode_name, extra in modes:
            out_bin = tdir / f"test_bench_host_{mode_name}"
            json_path = tdir / f"report_{mode_name}.json"
            run_cmd([HOST_CC] + extra + base_flags + ["-lpthread", "-lm", "-ldl", "-o", str(out_bin)],
                    log_lines)
            env = dict(DET_ENV)
            if mode_name == "asan_ubsan_lsan":
                env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
                env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            elif mode_name == "tsan":
                env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            stdout = run_cmd([str(out_bin), str(STREAMS_DIR), str(json_path), str(RP_STREAMS_DIR)], log_lines, env=env)
            m = re.search(r"HOST_VPU_BENCH_UNIT_TEST:\s+passed=(\d+)\s+failed=(\d+)\s+fd_delta=(-?\d+)", stdout)
            assert m, f"Missing summary line in {mode_name}"
            passed, failed, fd_delta = int(m.group(1)), int(m.group(2)), int(m.group(3))
            assert failed == 0 and fd_delta == 0 and passed > 0, (
                f"{mode_name} failed: passed={passed} failed={failed} fd_delta={fd_delta}"
            )
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            assert parsed["overall_pass"] is True
            assert parsed["summary"]["lb_fd_delta"] == 0
            assert parsed["concurrent"]["fd_delta"] == 0
            assert parsed["cases"][0]["hdr_vivid_audit"]["cuva_sei"] is True
            assert parsed["cases"][1]["mode"] == "buffer_sw_northbound"
            assert parsed["cases"][1]["cap_is_hardware"] == 0
            assert parsed["cases"][1]["upstream_boundary"] == (
                "libhcodec_3proto_ceiling(avc/hevc/vvc); hw_verified_in_layer_a"
            )
            assert parsed["cases"][1]["passed"] is True
            assert len(parsed["cases"]) == 3
            afbc_case = parsed["cases"][2]
            assert afbc_case["case_id"] == "afbc_dec_4k60_hevc_p010_surf"
            assert afbc_case["mode"] == "afbc_hw_surf"
            assert afbc_case["async_err_count"] == 0
            assert afbc_case["passed"] is True
            afbc_meta = afbc_case["afbc_hw_surf"]
            assert afbc_meta["expected_frames"] == 60
            assert afbc_meta["bh_captured"] is True
            assert afbc_meta["frames_acquired"] == 60
            assert afbc_meta["afbc_frames"] == 60
            assert afbc_meta["format"] == 35
            assert (afbc_meta["usage"] & ((1 << 0) | (1 << 1) | (1 << 16) | (1 << 17))) == 0
            assert afbc_meta["size"] == 25415680
            assert afbc_meta["modifier"] == "0x0800000000000021"
            assert afbc_meta["has_cpu_access"] is False
            assert afbc_meta["is_afbc"] is True
            results[mode_name] = {
                "passed": passed,
                "failed": failed,
                "fd_delta": fd_delta,
                "json_valid": True,
            }

        # Also compile and smoke-test dijun_vpu_ondevice_test --help on host x86_64
        host_cli = tdir / "dijun_vpu_ondevice_test_host"
        run_cmd(
            [
                HOST_CC, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-I", str(TESTS_DIR),
                "-I", str(SRC_DIR / "codec_vdi"),
                "-I", str(SRC_DIR / "vpu_hw_core"),
                str(TESTS_DIR / "dijun_vpu_ondevice_bench_utils.c"),
                str(TESTS_DIR / "dijun_vpu_realplayer_core.c"),
                str(TESTS_DIR / "dijun_vpu_realplayer_test.c"),
                str(TESTS_DIR / "dijun_vpu_realplayer_seek.c"),
                str(TESTS_DIR / "dijun_vpu_realplayer_stride.c"),
                str(TESTS_DIR / "dijun_vpu_realplayer_gles_avp.c"),
                str(TESTS_DIR / "dijun_vpu_ondevice_test.c"),
                "-lpthread", "-lm", "-ldl", "-o", str(host_cli),
            ],
            log_lines,
        )
        help_out = run_cmd([str(host_cli), "--help"], log_lines)
        assert "--layer-a" in help_out and "--layer-b" in help_out and "--concurrent" in help_out
        assert "--afbc-hw-surf" in help_out and "--real-player" in help_out and "--json" in help_out
        assert "LD_LIBRARY_PATH=" in help_out
        # Smoke-test --afbc-hw-surf + --strict-hw + --streams-dir + --json CLI parsing on host
        # (OHOS libs are absent on x86_64 host, so exit code is 1 while JSON is cleanly emitted)
        afbc_cli_json = tdir / "afbc_cli_smoke.json"
        afbc_p = subprocess.run(
            [
                str(host_cli),
                "--afbc-hw-surf",
                "--strict-hw",
                "--streams-dir", str(STREAMS_DIR),
                "--json", str(afbc_cli_json),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=DET_ENV,
        )
        assert "Unknown option" not in afbc_p.stdout, f"CLI rejected --afbc-hw-surf/--json: {afbc_p.stdout}"
        afbc_parsed = json.loads(afbc_cli_json.read_text(encoding="utf-8"))
        assert afbc_parsed["afbc_hw_surf_mode"] is True
        assert afbc_parsed["strict_hw"] is True
        # Smoke-test --real-player + --streams-dir + --json CLI parsing on host
        rp_cli_json = tdir / "rp_cli_smoke.json"
        rp_p = subprocess.run(
            [
                str(host_cli),
                "--real-player",
                "--streams-dir", str(RP_STREAMS_DIR),
                "--json", str(rp_cli_json),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=DET_ENV,
        )
        assert "Unknown option" not in rp_p.stdout, f"CLI rejected --real-player: {rp_p.stdout}"
        rp_parsed = json.loads(rp_cli_json.read_text(encoding="utf-8"))
        assert rp_parsed["real_player_mode"] is True
        assert len(rp_parsed["cases"]) == 10, f"Expected 10 real-player cases, got {len(rp_parsed['cases'])}"
        rp_ids = [c["case_id"] for c in rp_parsed["cases"]]
        assert "rp6_seek_flush_h264_annexb_held_surf" in rp_ids
        assert "rp7_seek_flush_hevc_10bit_hvcc_and_8bit_536" in rp_ids
        assert "rp8_non128_stride_mali_oes" in rp_ids
        assert "rp9_ultrawide_lolm_3360x1440_1680x720" in rp_ids
        results["host_cli_help_smoke"] = {
            "passed": True,
            "afbc_cli_json_smoke": True,
            "real_player_cli_json_smoke": True,
            "real_player_case_count": len(rp_parsed["cases"]),
        }
    finally:
        clean_dir_tree(tdir)
    return results


def rel_no_host_path(target: Path, anchor: Path) -> str:
    if target.is_relative_to(anchor):
        return str(target.relative_to(anchor))
    rel = os.path.relpath(str(target), str(anchor))
    host_prefixes = ("/" + "home/", "/" + "Users/")
    if any(rel.startswith(hp) for hp in host_prefixes):
        return target.name
    return rel


def audit_hygiene() -> dict:
    owned_files = [
        TESTS_DIR / "dijun_vpu_ondevice_bench_utils.h",
        TESTS_DIR / "dijun_vpu_ondevice_bench_utils.c",
        TESTS_DIR / "dijun_vpu_ohos_abi.h",
        TESTS_DIR / "dijun_vpu_realplayer_test.h",
        TESTS_DIR / "dijun_vpu_realplayer_internal.h",
        TESTS_DIR / "dijun_vpu_realplayer_core.c",
        TESTS_DIR / "dijun_vpu_realplayer_test.c",
        TESTS_DIR / "dijun_vpu_realplayer_seek.c",
        TESTS_DIR / "dijun_vpu_realplayer_stride.c",
        TESTS_DIR / "dijun_vpu_realplayer_rp8_streams.h",
        TESTS_DIR / "dijun_vpu_realplayer_gles_avp.c",
        TESTS_DIR / "dijun_vpu_ondevice_test.c",
        TESTS_DIR / "test_dijun_vpu_ondevice_bench_host.c",
        TESTS_DIR / "test_new_p_ultrawide_vpu_omx.c",
        TESTS_DIR / "generate_vpu_bench_streams.py",
        TESTS_DIR / "generate_vpu_realplayer_streams.py",
        TESTS_DIR / "build_vpu_ondevice_test.py",
        SRC_DIR / "vpu_hw_core" / "dijun_vpu_hw_dec.c",
        SRC_DIR / "vpu_hw_core" / "dijun_vpu_codec_sw.h",
        SRC_DIR / "codec_vdi" / "libomx_core_vpu.c",
    ]
    host_markers = ("/" + "home/", "/" + "Users/")
    bad_middot = []
    bad_rmrf = []
    bad_host_paths = []
    for p in owned_files:
        txt = p.read_text(encoding="utf-8")
        if "\u00b7" in txt or "\u30fb" in txt:
            bad_middot.append(str(p.name))
        if ("rm " + "-rf") in txt:
            bad_rmrf.append(str(p.name))
        if any(m in txt for m in host_markers):
            bad_host_paths.append(str(p.name))
    pyc_files = [str(p) for p in TESTS_DIR.rglob("*.pyc")] + [str(p) for p in OUT_ROOT.rglob("*.pyc")]
    assert not bad_middot, f"Forbidden middot U+00B7/U+30FB in: {bad_middot}"
    assert not bad_rmrf, f"Forbidden destructive recursive delete in: {bad_rmrf}"
    assert not bad_host_paths, f"Forbidden host path leak in: {bad_host_paths}"
    assert not pyc_files, f"Forbidden .pyc files: {pyc_files}"
    return {
        "checked_files": len(owned_files),
        "u00b7_violations": 0,
        "rm_rf_violations": 0,
        "host_path_violations": 0,
        "pyc_count": 0,
    }


def main() -> int:
    global OUT_ROOT, BIN_DIR, LOG_DIR, STREAMS_DIR, RP_STREAMS_DIR
    ap = argparse.ArgumentParser(description="Build and verify MOD03 VPU on-device benchmark suite")
    ap.add_argument("--out-root", default=str(OUT_ROOT), help="Output directory for bin/, logs/, SHA256SUMS")
    ap.add_argument("--streams-dir", default=str(STREAMS_DIR), help="Directory containing 11 legacy bench streams")
    ap.add_argument("--rp-streams-dir", default=str(RP_STREAMS_DIR), help="Directory containing --real-player streams")
    ap.add_argument("--task-id", default="MOD03-R3P7-REALPLAYER-STRIDE-BENCH-BUILD", help="Task ID recorded in gate_summary.json / VERIFY-REPORT.json")
    args = ap.parse_args()
    OUT_ROOT = Path(args.out_root).resolve()
    BIN_DIR = OUT_ROOT / "bin"
    LOG_DIR = OUT_ROOT / "logs"
    STREAMS_DIR = Path(args.streams_dir).resolve()
    RP_STREAMS_DIR = Path(args.rp_streams_dir).resolve()

    BIN_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    host_logs: list[str] = []
    build_logs: list[str] = []

    print("[1/4] Running Host 3-Mode Sanitizer Unit Tests (Normal / ASan+UBSan+LSan / TSan)...")
    host_res = run_host_3mode_tests(host_logs)
    (LOG_DIR / "host_3mode_tests.log").write_text("\n".join(host_logs) + "\n", encoding="utf-8")
    for k, v in host_res.items():
        print(f"  - {k}: {v}")

    print("[2/4] Building ARM64 OHOS Musl PIE binary (2-round R1 == R2 reproducibility gate)...")
    musl_exports = extract_musl_exports(build_logs)
    t1, b1 = build_arm64_round("r1", build_logs)
    t2, b2 = build_arm64_round("r2", build_logs)
    try:
        h1 = sha256_file(b1)
        h2 = sha256_file(b2)
        assert h1 == h2, f"Reproducibility mismatch: R1={h1} != R2={h2}"
        final_bin = BIN_DIR / "dijun_vpu_ondevice_test"
        root_bin = OUT_ROOT / "dijun_vpu_ondevice_test"
        shutil.copy2(b1, final_bin)
        shutil.copy2(b1, root_bin)
        os.chmod(final_bin, 0o755)
        os.chmod(root_bin, 0o755)
    finally:
        clean_dir_tree(t1)
        clean_dir_tree(t2)

    print(f"  - R1 == R2 PASS: sha256={h1}")

    print("[3/4] Running ARM64 ELF Contract Gate (PT_INTERP / DT_NEEDED / BTI+PAC / TEXTREL / Musl UND)...")
    elf_res = audit_arm64_elf(final_bin, musl_exports, build_logs)
    hygiene_res = audit_hygiene()
    (LOG_DIR / "build_and_elf_gates.log").write_text("\n".join(build_logs) + "\n", encoding="utf-8")
    print(f"  - ELF gate PASS: size={elf_res['size_bytes']} B, DT_NEEDED={elf_res['dt_needed']}, "
          f"BTI={elf_res['bti_count']}, PAC={elf_res['pac_count']}, UND={elf_res['und_symbol_count']} (0 missing)")

    print("[4/4] Writing SHA256SUMS and gate_summary.json...")
    sum_entries: list[tuple[str, str]] = []
    sum_entries.append((sha256_file(root_bin), "dijun_vpu_ondevice_test"))
    sum_entries.append((sha256_file(final_bin), "bin/dijun_vpu_ondevice_test"))
    for sdir in (STREAMS_DIR, RP_STREAMS_DIR):
        if sdir.parent == OUT_ROOT and sdir.is_dir():
            seen = {rel for _, rel in sum_entries}
            for p in sorted(sdir.iterdir()):
                rel = f"{sdir.name}/{p.name}"
                if p.is_file() and rel not in seen:
                    sum_entries.append((sha256_file(p), rel))
                    seen.add(rel)
    sums_path = OUT_ROOT / "SHA256SUMS"
    sums_path.write_text(
        "".join(f"{h}  {rel}\n" for h, rel in sum_entries), encoding="utf-8"
    )
    sha_chk = subprocess.run(["sha256sum", "-c", str(sums_path)], cwd=str(OUT_ROOT),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    assert sha_chk.returncode == 0, f"sha256sum -c failed: {sha_chk.stdout}"

    summary = {
        "task_id": args.task_id,
        "reproducible_r1_eq_r2": True,
        "r1_sha256": h1,
        "r2_sha256": h2,
        "reused_streams_dir": rel_no_host_path(STREAMS_DIR, BASE),
        "elf_gate": elf_res,
        "host_3mode_tests": host_res,
        "hygiene": hygiene_res,
        "sha256sums_entries": len(sum_entries),
        "sha256sums_verified": True,
    }
    report_json = json.dumps(summary, indent=2, ensure_ascii=False) + "\n"
    for m in ("/" + "home/", "/" + "Users/"):
        assert m not in report_json, f"Forbidden host path leak in VERIFY-REPORT.json: {m}"
    (LOG_DIR / "gate_summary.json").write_text(report_json, encoding="utf-8")
    (OUT_ROOT / "VERIFY-REPORT.json").write_text(report_json, encoding="utf-8")
    print(f"[DONE] All {args.task_id} gates PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
