#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""build_and_verify_offline_ocr.py -- Wave P4-A B-13 Plan 1 full verification gate:
  1. Hygiene, zero-cloud, zero closed binaries, zero hardcoded host paths, 2A pruning,
     manifest/para/cfg/CIL syntax, sh -n and hotbind_b13_ocr_live.sh --self-test
  2. Host 3-mode build & tests (Normal / ASan+UBSan+LSan / TSan) + strace EBADF=0:
     - Original test_offline_ocr (plus optional real libmiocr.so probe)
     - New test_b13_plan1_e2e (real bridge -> worker -> libocr_api_mock.so E2E,
       ocr_aio parser positive/negative + optional explicit --ocr-aio-file,
       SIGKILL reaping, Fail-Closed -1004/-1005/-1007/-1008/-1009, TSan concurrency)
  3. OHOS AArch64 dual-length-path deterministic cross-build (R1 == R2):
     - libdijun_offline_ocr.so, dijun_offline_ocr, libdijun_miocr_capi_bridge.so
  4. Android NDK AArch64 Bionic dual-length-path deterministic cross-build (R1 == R2):
     - dijun_ocr_bionic_worker + ARM64 libocr_api_mock.so natural mangling parity gate
     - Optional symbol closure against OS4 libc++_shared.so
  5. Optional strict secilc35 -v -O (no -N) Retail+Dev +0/+0 neverallow verification
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

HOME = Path.home()
MOD_DIR = Path(__file__).resolve().parent.parent
BSP_ROOT = MOD_DIR.parents[2]
WS_ROOT = BSP_ROOT.parents[1]
MAIN_WS_ROOT = (
    WS_ROOT
    if (WS_ROOT / "outputs/closed-source-inventory-20261208").is_dir()
    else (WS_ROOT.parent.parent / "dijun")
)
BUILD_ROOT = Path(
    os.environ.get("DIJUN_OFFLINE_OCR_BUILD_DIR", str(HOME / ".cache/paeonia-tmp/wavep4a-b13-ocr"))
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
DEFAULT_REAL_MIOCR = Path(
    os.environ.get(
        "DIJUN_REAL_MIOCR_SO",
        str(
            MAIN_WS_ROOT
            / "outputs/closed-source-inventory-20261208/userspace-closed-source/"
            "08-os4-supplement-other-hw-userspace/odm/lib64/libmiocr.so"
        ),
    )
)
DEFAULT_OS4_LIBCPP = Path(
    os.environ.get(
        "DIJUN_OS4_LIBCPP_SO",
        str(
            MAIN_WS_ROOT
            / "outputs/closed-source-inventory-20261208/userspace-closed-source/"
            "03-r3-active-camera-assets/vendor/lib64/libc++_shared.so"
        ),
    )
)
DEFAULT_SECILC = Path(
    os.environ.get(
        "DIJUN_SECILC35",
        str(HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"),
    )
)
DEFAULT_AVTAB = Path(
    os.environ.get(
        "DIJUN_AVTAB_QUERY",
        str(
            MAIN_WS_ROOT
            / "local-build/fix-r3-selinux-day0-enforcing-nosuid-avc-20261207/out/avtab_query"
        ),
    )
)


def detect_active_cil_base(explicit: Path | None = None) -> Path:
    cands: list[Path] = []
    if explicit is not None:
        cands.append(explicit)
    if os.environ.get("DIJUN_CIL_BASE"):
        cands.append(Path(os.environ["DIJUN_CIL_BASE"]))
    cands.extend([
        HOME / ".cache/paeonia-tmp/b000045-seal/selinux/work/post_b45",
        HOME / ".cache/paeonia-tmp/b000045-seal/selinux/work/base_r6",
        HOME / ".cache/paeonia-tmp/b000044-r6-seal/selinux/work/post_r6",
    ])
    for c in cands:
        if c.is_dir() and (c / "vendor_common.cil").is_file():
            return c.resolve()
    return cands[0]

CLANG = shutil.which("clang") or "/usr/bin/clang"
CLANGXX = shutil.which("clang++") or "/usr/bin/clang++"
LLVM_STRIP = shutil.which("llvm-strip") or "/usr/bin/llvm-strip"
READELF = shutil.which("readelf") or "/usr/bin/readelf"
OBJDUMP = shutil.which("llvm-objdump") or "/usr/bin/llvm-objdump"
STRACE = shutil.which("strace")

PRUNED_2A_TOKENS = ("MIUIVirtualSim", "VsimCore", "vsimd_mitee", "com.xiaomi.macro")
CLOUD_FORBIDDEN = ("AF_INET", "AF_INET6", "getaddrinfo", "http://", "https://", "curl_")
FORBIDDEN_UNDEFS = {
    "abort", "assert", "__assert_fail", "system", "popen",
    "chmod", "fchmod", "fchmodat", "strcpy", "strcat", "bcmp",
    "__emutls_get_address", "getaddrinfo",
}
EXPECTED_MIOCR_SYMS = {
    "_Z17MiOCREngineCreateRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEES7_",
    "_Z18MiOCREngineDestroyPv",
    "_Z15MiOCRLineDetectPvPhiiiRNSt6__ndk16vectorI11OCRLocationNS1_9allocatorIS3_EEEE",
    "_Z14MiOCRRecognizePvPhiiiRKNSt6__ndk16vectorI11OCRLocationNS1_9allocatorIS3_EEEER12ResultStructb",
}
ALLOWED_BIONIC_NEEDED = {"libdl.so", "libc++_shared.so", "libm.so", "libc.so"}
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
            timeout: int = 180) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=env or det_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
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


def detect_ndk_bin(explicit: Path | None) -> Path:
    cands: list[Path] = []
    if explicit is not None:
        cands.append(explicit)
    for env_k in ("DIJUN_NDK_BIN",):
        v = os.environ.get(env_k)
        if v:
            cands.append(Path(v))
    for env_k in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT", "NDK_HOME"):
        v = os.environ.get(env_k)
        if v:
            cands.append(Path(v) / "toolchains/llvm/prebuilt/linux-x86_64/bin")
    for base in (Path(os.environ.get("ANDROID_SDK_ROOT", "").strip() or "/opt/android-sdk"), Path("/opt")):
        if base.is_dir():
            for d in sorted(base.glob("android-ndk*"), reverse=True):
                cands.append(d / "toolchains/llvm/prebuilt/linux-x86_64/bin")
    for c in cands:
        if (c / "aarch64-linux-android29-clang++").is_file():
            return c.resolve()
    raise RuntimeError("Android NDK r25+ aarch64-linux-android29-clang++ not found; set ANDROID_NDK_HOME")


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


def check_hygiene_and_configs() -> dict:
    closed_exts = {".so", ".apk", ".db", ".sqlite", ".jar", ".bin", ".ko", ".nb"}
    bad_home = (str(HOME), "/" + "ho" + "me" + "/", "/" + "Us" + "ers" + "/")
    forbidden_launcher = ("run-in-" + "sidecar", "sc_hw_" + "ctl", "BRIDGE_MODE_" + "LAUNCHER")
    files_checked = 0
    for p in sorted(MOD_DIR.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        files_checked += 1
        assert p.suffix.lower() not in closed_exts, f"closed binary found: {p}"
        assert p.name != "ocr_aio", f"closed ocr_aio model found in repo: {p}"
        txt = p.read_text(encoding="utf-8")
        assert "\u00b7" not in txt and "\u30fb" not in txt, f"middle dot in {p}"
        is_script = p.parent.name == "scripts"
        is_doc = p.suffix.lower() == ".md"
        for bh in bad_home:
            assert not bh or bh not in txt, f"hardcoded host path in {p}"
        if p.name != Path(__file__).name:
            for fl in forbidden_launcher:
                assert fl not in txt, f"removed launcher token {fl} found in {p}"
        if not is_doc and not is_script and p.parent.name != "tests":
            for tok in PRUNED_2A_TOKENS:
                assert tok not in txt, f"pruned token {tok} leaked in {p}"
        if p.parent.name in ("src", "include", "sidecar"):
            code = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
            code = re.sub(r"//[^\n]*", "", code)
            for cf in CLOUD_FORBIDDEN:
                assert cf not in code, f"cloud token {cf} in {p}"

    cfg = json.loads((MOD_DIR / "configs/init.dijun.offline_ocr.cfg").read_text(encoding="utf-8"))
    assert cfg.get("services") == [], f"expected zero dangling init services, got {cfg.get('services')}"
    man = json.loads((MOD_DIR / "configs/offline_ocr_seeded_manifest.json").read_text(encoding="utf-8"))
    assert man["distribution_tier"] == "SEEDED" and man["zero_cloud"] is True
    assert man["zero_resident_daemon"] is True and man["assets_bundled_in_repo"] is False
    assert man["zero_jni_plan1"] is True
    assert man["plan1_zero_jni_contract"]["seeded_incremental_bytes"] == 3872141
    para = (MOD_DIR / "configs/offline_ocr.para").read_text(encoding="utf-8")
    assert "LOAD_PARAM_ONLY_ADD" in para and "persist.dijun.offline_ocr.enabled=false" in para

    # Validate hotbind POSIX script syntax, zero tr/awk/overlay in runtime body, zero _40 chcon, & clean-PATH self-test
    hotbind = MOD_DIR / "scripts/hotbind_b13_ocr_live.sh"
    hb_txt = hotbind.read_text(encoding="utf-8")
    hb_runtime = hb_txt.split("run_self_test()", 1)[0]
    hb_code = "\n".join(
        ln for ln in hb_runtime.splitlines() if not ln.lstrip().startswith("#")
    )
    assert not re.search(r"(?:^|[|;&\s`$(])awk(?:\s|$)", hb_code, flags=re.M), "hotbind must not call awk"
    assert not re.search(r"(?:^|[|;&\s`$(])tr(?:\s+-|\s+['\"])", hb_code, flags=re.M), "hotbind must not call tr"
    assert not re.search(r"chcon\s+\S+_40:", hb_code), "hotbind chcon must not use _40 suffix"
    assert "overlay" not in hb_code, "hotbind must NEVER mount overlayfs on host /vendor/bin"
    run_cmd(["sh", "-n", str(hotbind)])
    st = run_cmd(["sh", str(hotbind), "--self-test"]).stdout
    assert (
        "B13_OCR_HOTBIND_SELF_TEST=PASS" in st
        and "clean_path_no_tr_no_awk=true" in st
        and "sidecar_nsenter=true" in st
    ), st

    # Validate minimal CIL pure allow syntax (exact 5 rules, 0 new domains, 0 neverallow, 0 sh_40)
    cil = MOD_DIR / "configs/offline_ocr_selinux_delta.cil"
    cil_lines = [
        ln.strip() for ln in cil.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.lstrip().startswith(";")
    ]
    allow_re = re.compile(
        r"^\(allow\s+[A-Za-z0-9_]+\s+[A-Za-z0-9_]+\s+\([A-Za-z0-9_]+\s+\([A-Za-z0-9_ ]+\)\)\)$"
    )
    assert len(cil_lines) == 5 and all(allow_re.match(ln) for ln in cil_lines), cil_lines
    assert all("base_typeattr_" not in ln and "sh_40" not in ln for ln in cil_lines), cil_lines

    return {
        "files_checked": files_checked,
        "closed_binaries": 0,
        "zero_cloud": True,
        "pruned_2a_refs": 0,
        "hotbind_sh_n": True,
        "hotbind_self_test": "PASS",
        "cil_rule_count": len(cil_lines),
    }


def run_host_3mode(host_dir: Path, ocr_aio_file: Path | None) -> dict:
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
    lib_srcs = [
        MOD_DIR / "src/dijun_ocr_sha256.c",
        MOD_DIR / "src/dijun_ocr_image.c",
        MOD_DIR / "src/dijun_ocr_engine.c",
    ]
    aio_srcs = [
        MOD_DIR / "src/dijun_ocr_sha256.c",
        MOD_DIR / "src/dijun_ocr_image.c",
        MOD_DIR / "src/dijun_ocr_aio.c",
    ]
    real_miocr_arg = str(DEFAULT_REAL_MIOCR) if DEFAULT_REAL_MIOCR.is_file() else ""
    real_aio_arg = str(ocr_aio_file) if (ocr_aio_file is not None and ocr_aio_file.is_file()) else ""

    def run_one(item: tuple[str, list[str], dict[str, str]]) -> tuple[str, dict]:
        mode, extra, env_ov = item
        mdir = host_dir / mode
        if mdir.exists():
            shutil.rmtree(mdir)
        mdir.mkdir(parents=True, exist_ok=True)
        wdir_orig = mdir / "work_orig"
        wdir_e2e = mdir / "work_e2e"
        wdir_orig.mkdir(parents=True, exist_ok=True)
        wdir_e2e.mkdir(parents=True, exist_ok=True)
        env = det_env(env_ov)
        cflags = [
            CLANG, "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-D_GNU_SOURCE", "-fno-builtin-bcmp", "-pthread",
            f"-I{MOD_DIR / 'include'}",
            *extra,
        ]
        cxxflags = [
            CLANGXX, "-std=c++17", "-Wall", "-Wextra", "-Werror",
            "-D_GNU_SOURCE", "-fno-builtin-bcmp", "-fno-exceptions", "-fno-rtti", "-pthread",
            f"-I{MOD_DIR / 'include'}", f"-I{MOD_DIR / 'sidecar'}",
            *extra,
        ]

        mock_so = mdir / "libdijun_mock_miocr.so"
        nosym_so = mdir / "libdijun_nosym.so"
        nosym_c = mdir / "nosym.c"
        nosym_c.write_text("int unrelated_sym(void) { return 42; }\n", encoding="utf-8")
        run_cmd([*cflags, "-fPIC", "-shared", str(MOD_DIR / "tests/mock_miocr_plugin.c"), "-o", str(mock_so)], env=env)
        run_cmd([*cflags, "-fPIC", "-shared", str(nosym_c), "-o", str(nosym_so)], env=env)

        # Build Plan 1 components: OHOS-compatible bridge .so, C++ worker, C++ mock libocr_api.so
        bridge_so = mdir / "libdijun_miocr_capi_bridge.so"
        run_cmd([
            *cflags, "-fPIC", "-shared",
            *[str(s) for s in aio_srcs],
            str(MOD_DIR / "src/dijun_miocr_capi_bridge.c"),
            "-o", str(bridge_so),
        ], env=env)

        aio_objs = []
        for s in aio_srcs:
            obj = mdir / f"{s.stem}.o"
            run_cmd([*cflags, "-fPIC", "-c", str(s), "-o", str(obj)], env=env)
            aio_objs.append(str(obj))

        mock_api_so = mdir / "libocr_api_mock.so"
        run_cmd([
            *cxxflags, "-fPIC", "-shared",
            str(MOD_DIR / "sidecar/libocr_api_mock.cpp"),
            *aio_objs,
            "-o", str(mock_api_so),
        ], env=env)
        mock_api_syms = parse_dynsyms(mock_api_so, False)
        assert EXPECTED_MIOCR_SYMS.issubset(mock_api_syms), (
            f"host libocr_api_mock.so missing mangled symbols: {EXPECTED_MIOCR_SYMS - mock_api_syms}"
        )

        worker_bin = mdir / "dijun_ocr_bionic_worker"
        run_cmd([
            *cxxflags,
            str(MOD_DIR / "sidecar/dijun_ocr_bionic_worker.cpp"),
            *aio_objs,
            "-ldl", "-lm", "-o", str(worker_bin),
        ], env=env)
        ws_out = run_cmd([str(worker_bin), "--self-test"], env=env).stdout.strip()
        assert "\"ok\":true" in ws_out and "\"ndk1_sso_ok\":true" in ws_out, ws_out

        # 1) Original B-13 unit suite
        tbin = mdir / "test_offline_ocr"
        run_cmd([
            *cflags, "-DDIJUN_HOST_TEST", *[str(s) for s in lib_srcs],
            str(MOD_DIR / "tests/test_offline_ocr.c"),
            "-ldl", "-o", str(tbin),
        ], env=env)
        cmd = [str(tbin), str(wdir_orig), str(mock_so), str(nosym_so)]
        if real_miocr_arg:
            cmd.append(real_miocr_arg)
        p = run_cmd(cmd, env=env)
        line_orig = p.stdout.strip().splitlines()[-1]
        assert "SUMMARY_OFFLINE_OCR" in line_orig and "fail=0" in line_orig and "fd_delta=0" in line_orig, p.stdout + p.stderr

        # 2) New Plan 1 full E2E suite
        tbin_p1 = mdir / "test_b13_plan1_e2e"
        run_cmd([
            *cflags, "-DDIJUN_HOST_TEST", *[str(s) for s in lib_srcs],
            str(MOD_DIR / "src/dijun_ocr_aio.c"),
            str(MOD_DIR / "tests/test_b13_plan1_e2e.c"),
            "-ldl", "-o", str(tbin_p1),
        ], env=env)
        cmd_p1 = [str(tbin_p1), str(wdir_e2e), str(bridge_so), str(worker_bin), str(mock_api_so), str(nosym_so)]
        if real_aio_arg:
            cmd_p1.append(real_aio_arg)
        p1 = run_cmd(cmd_p1, env=env)
        line_p1 = p1.stdout.strip().splitlines()[-1]
        assert "SUMMARY_B13_PLAN1_E2E" in line_p1 and "fail=0" in line_p1 and "fd_delta=0" in line_p1, p1.stdout + p1.stderr

        # 3) Real dijun_sidecar_init Layer-4 ocr.v1 epoll activation + 2-cycle reconnect suite
        sc_dir = BSP_ROOT / "bsp/sidecar-init"
        tbin_sc = mdir / "test_sidecar_ocr_activation"
        sc_cflags = [f for f in cflags if f != "-D_GNU_SOURCE"]
        run_cmd([
            *sc_cflags, "-Wno-unused-function", "-DDIJUN_SIDECAR_INIT_HOST_TEST=1",
            f"-I{sc_dir / 'include'}", f"-I{sc_dir}",
            str(sc_dir / "dijun_sidecar_init.c"),
            str(sc_dir / "dijun_prop_area.c"),
            str(sc_dir / "dijun_sidecar_mounts.c"),
            str(MOD_DIR / "tests/test_sidecar_ocr_activation.c"),
            "-lpthread", "-o", str(tbin_sc),
        ], env=env)
        with tempfile.TemporaryDirectory(prefix="b13_sc_") as sc_tmp:
            p_sc = run_cmd([str(tbin_sc), sc_tmp, str(worker_bin), str(mock_api_so), str(BSP_ROOT)], env=env)
        line_sc = p_sc.stdout.strip().splitlines()[-1]
        assert (
            "SUMMARY_SIDECAR_OCR_ACTIVATION" in line_sc
            and "fail=0" in line_sc
            and "spawns=2" in line_sc
            and "fd_delta=0" in line_sc
        ), p_sc.stdout + p_sc.stderr

        info: dict = {
            "unit_orig": line_orig,
            "unit_plan1_e2e": line_p1,
            "unit_sidecar_ocr_activation": line_sc,
            "worker_selftest": ws_out,
            "real_libmiocr_probed": bool(real_miocr_arg),
            "real_ocr_aio_verified": bool(real_aio_arg),
        }

        if mode == "normal":
            assert STRACE is not None, "strace required"
            st_log = mdir / "strace_close.log"
            wdir_st = mdir / "work_st"
            wdir_st.mkdir(parents=True, exist_ok=True)
            st_cmd = [
                STRACE, "-f", "-e", "trace=close", "-o", str(st_log),
                str(tbin_p1), str(wdir_st), str(bridge_so), str(worker_bin), str(mock_api_so), str(nosym_so),
            ]
            if real_aio_arg:
                st_cmd.append(real_aio_arg)
            ps = run_cmd(st_cmd, env=env)
            assert "fail=0" in ps.stdout and "fd_delta=0" in ps.stdout
            ebadf = len(re.findall(r"close\(.*\)\s*=\s*-1\s+EBADF", st_log.read_text(encoding="utf-8")))
            assert ebadf == 0, f"Plan 1 strace EBADF count={ebadf}"
            info["strace_ebadf"] = ebadf

            cli = mdir / "dijun_offline_ocr"
            run_cmd([
                *cflags, *[str(s) for s in lib_srcs],
                str(MOD_DIR / "src/dijun_offline_ocr_main.c"),
                "-ldl", "-o", str(cli),
            ], env=env)
            s_out = run_cmd([str(cli), "--self-test"], env=env).stdout.strip()
            assert "\"ok\":true" in s_out and "\"MISSING_LIB\"" in s_out, s_out
            info["cli_selftest"] = s_out

            # CLI end-to-end recognition through real Plan 1 bridge + worker + libocr_api_mock.so
            cli_env = det_env({
                "DIJUN_OCR_WORKER_MODE": "direct",
                "DIJUN_OCR_WORKER_BIN": str(worker_bin),
                "DIJUN_OCR_API_LIB": str(mock_api_so),
                "DIJUN_OCR_AIO_MODEL": str(wdir_e2e / "models/ocr_aio"),
            })
            cli_e2e = run_cmd([
                str(cli), "--input", str(wdir_e2e / "sample.ppm"),
                "--lib", str(bridge_so),
                "--model-dir", str(wdir_e2e / "models"),
                "--cache-dir", str(wdir_e2e / "cache"),
            ], env=cli_env).stdout.strip()
            assert "\"ok\":true" in cli_e2e and "miocr_bionic_plan1" in cli_e2e, cli_e2e
            info["cli_plan1_e2e"] = cli_e2e

            if real_aio_arg:
                pr_aio = run_cmd([
                    str(worker_bin), "--probe-only", "--probe-create",
                    "--lib", str(mock_api_so),
                    "--model", real_aio_arg,
                    "--cache-dir", str(wdir_e2e / "cache"),
                ], env=env).stdout.strip()
                assert "\"ok\":true" in pr_aio and "45bd9fd06a6d6d9d9096efa0482e48891cf08a2e40428e22bb3ea65855c20d70" in pr_aio, pr_aio
                info["worker_probe_real_aio"] = pr_aio
        return mode, info

    out: dict[str, dict] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        for mode, info in ex.map(run_one, modes):
            out[mode] = info
    return out


def build_ohos_round(bdir: Path) -> dict[str, Path]:
    if bdir.exists():
        shutil.rmtree(bdir)
    (bdir / "include").mkdir(parents=True)
    (bdir / "src").mkdir(parents=True)
    (bdir / "out").mkdir(parents=True)
    for p in (MOD_DIR / "include").iterdir():
        if p.is_file() and p.suffix == ".h":
            shutil.copy2(p, bdir / "include" / p.name)
    for p in (MOD_DIR / "src").iterdir():
        if p.is_file() and p.suffix in {".c", ".map"}:
            shutil.copy2(p, bdir / "src" / p.name)

    common = [
        CLANG, "--target=aarch64-linux-ohos", "-D__OHOS__",
        "-std=c11", "-O2", "-fno-builtin-bcmp", "-fno-emulated-tls",
        "-fstack-protector-strong", "-mbranch-protection=bti+pac-ret+b-key",
        "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-Wall", "-Wextra", "-Werror",
        f"-ffile-prefix-map={bdir}=/src",
        f"--sysroot={OHOS_SYSROOT}", "-isystem", str(OHOS_SYSROOT / "usr/include"),
        "-Iinclude",
        "-nostdlib", f"--ld-path={OHOS_LLD}",
        "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack",
        "-Wl,-z,force-bti", "-Wl,--build-id=none", "-Wl,--gc-sections",
    ]
    libdir = str(OHOS_SYSROOT / "usr/lib/aarch64-linux-ohos")
    env = det_env({"TMPDIR": str(bdir)})

    so_out = bdir / "out/libdijun_offline_ocr.so"
    run_cmd([
        *common, "-fPIC", "-shared",
        "-Wl,-soname,libdijun_offline_ocr.so",
        "-Wl,--version-script=src/libdijun_offline_ocr.map",
        "-Wl,--no-undefined",
        "src/dijun_ocr_sha256.c", "src/dijun_ocr_image.c", "src/dijun_ocr_engine.c",
        f"-L{libdir}", "-lc", "-o", str(so_out),
    ], cwd=bdir, env=env)
    run_cmd([LLVM_STRIP, "--strip-unneeded", str(so_out)], env=env)

    bridge_out = bdir / "out/libdijun_miocr_capi_bridge.so"
    run_cmd([
        *common, "-fPIC", "-shared", "-fvisibility=hidden",
        "-Wl,-soname,libdijun_miocr_capi_bridge.so",
        "-Wl,--version-script=src/libdijun_miocr_capi_bridge.map",
        "-Wl,--no-undefined",
        "src/dijun_ocr_sha256.c", "src/dijun_ocr_image.c",
        "src/dijun_ocr_aio.c", "src/dijun_miocr_capi_bridge.c",
        f"-L{libdir}", "-lc", "-o", str(bridge_out),
    ], cwd=bdir, env=env)
    run_cmd([LLVM_STRIP, "--strip-unneeded", str(bridge_out)], env=env)

    cli_out = bdir / "out/dijun_offline_ocr"
    run_cmd([
        *common, "-fPIE", "-Wl,-pie",
        "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,-rpath,$ORIGIN/../lib64",
        "src/ohos_crt_start.c", "src/dijun_offline_ocr_main.c",
        "-Lout", "-ldijun_offline_ocr",
        f"-L{libdir}", "-lc", "-o", str(cli_out),
    ], cwd=bdir, env=env)
    run_cmd([LLVM_STRIP, "--strip-unneeded", str(cli_out)], env=env)
    return {
        "libdijun_offline_ocr.so": so_out,
        "libdijun_miocr_capi_bridge.so": bridge_out,
        "dijun_offline_ocr": cli_out,
    }


def audit_ohos(r1: dict[str, Path], r2: dict[str, Path]) -> dict:
    sdk_def = parse_dynsyms(OHOS_SYSROOT / "usr/lib/aarch64-linux-ohos/libc.so", False)
    donor_ok = DONOR_MUSL.is_file()
    donor_def = parse_dynsyms(DONOR_MUSL, False) if donor_ok else set()
    so_def = parse_dynsyms(r1["libdijun_offline_ocr.so"], False)

    specs = (
        ("libdijun_offline_ocr.so", ["libc.so"], parse_export_map(MOD_DIR / "src/libdijun_offline_ocr.map")),
        ("libdijun_miocr_capi_bridge.so", ["libc.so"], parse_export_map(MOD_DIR / "src/libdijun_miocr_capi_bridge.map")),
        ("dijun_offline_ocr", ["libdijun_offline_ocr.so", "libc.so"], None),
    )

    out: dict[str, dict] = {}
    for name, exp_needed, exp_syms in specs:
        p1, p2 = r1[name], r2[name]
        h1, h2 = sha256_file(p1), sha256_file(p2)
        assert h1 == h2, f"R1!=R2 for {name}: {h1} != {h2}"
        und = parse_dynsyms(p1, True)
        extra_def = so_def if name == "dijun_offline_ocr" else set()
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
        host_paths = (
            raw.count(HOST_HOME_BYTES)
            + raw.count(b"/" + b"ho" + b"me" + b"/")
            + raw.count(b"/" + b"Us" + b"ers" + b"/")
        )
        exp_ok = (parse_dynsyms(p1, False) == exp_syms) if exp_syms is not None else True
        pac_plt = ("AARCH64_PAC_PLT" in dyn or "0x0000000070000003" in dyn)

        checks = {
            "aarch64": "AArch64" in hdr,
            "r1_eq_r2": h1 == h2,
            "needed_exact": needed == exp_needed,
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
            "autia1716_0": len(re.findall(r"\bauti[ab]1716\b", plt)) == 0,
            "tprel_0": len(re.findall(r"TPREL", relocs)) == 0,
            "tlsdesc_0": len(re.findall(r"TLSDESC", relocs)) == 0,
            "host_paths_0": host_paths == 0,
            "exports_exact": exp_ok,
        }
        assert all(checks.values()), f"OHOS ELF gate fail {name}: {checks} miss_sdk={miss_sdk} miss_donor={miss_donor} forb={forb}"
        out[name] = {
            "bytes": len(raw),
            "sha256_r1": h1,
            "sha256_r2": h2,
            "dt_needed": needed,
            "donor_checked": donor_ok,
            "checks": checks,
        }
    return out


def build_bionic_round(bdir: Path, ndk_bin: Path) -> dict[str, Path]:
    if bdir.exists():
        shutil.rmtree(bdir)
    (bdir / "include").mkdir(parents=True)
    (bdir / "src").mkdir(parents=True)
    (bdir / "sidecar").mkdir(parents=True)
    (bdir / "out").mkdir(parents=True)
    for p in (MOD_DIR / "include").iterdir():
        if p.is_file() and p.suffix == ".h":
            shutil.copy2(p, bdir / "include" / p.name)
    for fn in ("dijun_ocr_sha256.c", "dijun_ocr_image.c", "dijun_ocr_aio.c"):
        shutil.copy2(MOD_DIR / "src" / fn, bdir / "src" / fn)
    for p in (MOD_DIR / "sidecar").iterdir():
        if p.is_file():
            shutil.copy2(p, bdir / "sidecar" / p.name)

    ndk_cc = str(ndk_bin / "aarch64-linux-android29-clang")
    ndk_cxx = str(ndk_bin / "aarch64-linux-android29-clang++")
    ndk_strip = str(ndk_bin / "llvm-strip") if (ndk_bin / "llvm-strip").is_file() else LLVM_STRIP
    env = det_env({"TMPDIR": str(bdir)})

    c_common = [
        "-O2", "-DNDEBUG", "-fno-ident", "-g0",
        "-fno-builtin-bcmp", "-fno-emulated-tls",
        "-fstack-protector-strong", "-mbranch-protection=standard",
        "-ffunction-sections", "-fdata-sections",
        "-Wall", "-Wextra", "-Werror",
        f"-ffile-prefix-map={bdir}=/src",
        "-Iinclude", "-Isidecar",
    ]
    objs: list[str] = []
    for fn in ("dijun_ocr_sha256.c", "dijun_ocr_image.c", "dijun_ocr_aio.c"):
        obj = f"out/{Path(fn).stem}.o"
        run_cmd([ndk_cc, "-std=c11", "-fPIC", *c_common, "-c", f"src/{fn}", "-o", obj], cwd=bdir, env=env)
        objs.append(obj)

    worker_out = bdir / "out/dijun_ocr_bionic_worker"
    run_cmd([
        ndk_cxx, "-std=c++17", "-fPIE", "-pie",
        "-fno-exceptions", "-fno-rtti", *c_common,
        "sidecar/dijun_ocr_bionic_worker.cpp", *objs,
        "-Wl,-z,max-page-size=4096",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--gc-sections", "-Wl,--build-id=none",
        "-Wl,--dynamic-linker=/system/bin/linker64",
        "-ldl", "-lm", "-lc++_shared",
        "-o", str(worker_out),
    ], cwd=bdir, env=env)
    run_cmd([ndk_strip, "--strip-all", str(worker_out)], env=env)

    # Also compile ARM64 Bionic mock libocr_api.so to prove natural C++ mangling matches real libocr_api.so
    mock_out = bdir / "out/libocr_api_mock_arm64.so"
    run_cmd([
        ndk_cxx, "-std=c++17", "-fPIC", "-shared",
        "-fno-exceptions", "-fno-rtti", *c_common,
        "sidecar/libocr_api_mock.cpp", *objs,
        "-Wl,-soname,libocr_api.so",
        "-Wl,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--gc-sections", "-Wl,--build-id=none",
        "-lc++_shared",
        "-o", str(mock_out),
    ], cwd=bdir, env=env)
    run_cmd([ndk_strip, "--strip-unneeded", str(mock_out)], env=env)

    return {
        "dijun_ocr_bionic_worker": worker_out,
        "libocr_api_mock_arm64.so": mock_out,
    }


def audit_bionic(r1: dict[str, Path], r2: dict[str, Path], os4_libcpp: Path | None) -> dict:
    w1, w2 = r1["dijun_ocr_bionic_worker"], r2["dijun_ocr_bionic_worker"]
    h1, h2 = sha256_file(w1), sha256_file(w2)
    assert h1 == h2, f"Bionic worker R1!=R2: {h1} != {h2}"

    dyn = run_cmd([READELF, "-d", str(w1)]).stdout
    ph = run_cmd([READELF, "-lW", str(w1)]).stdout
    notes = run_cmd([READELF, "-n", str(w1)]).stdout
    hdr = run_cmd([READELF, "-h", str(w1)]).stdout
    needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dyn)
    und = parse_dynsyms(w1, True)
    forb = sorted(und & FORBIDDEN_UNDEFS)
    cpp_und = {s for s in und if s.startswith("_Z")}

    os4_cpp_checked = False
    os4_cpp_missing: list[str] = []
    if os4_libcpp is not None and os4_libcpp.is_file():
        os4_cpp_checked = True
        os4_def = parse_dynsyms(os4_libcpp, False)
        os4_cpp_missing = sorted(cpp_und - os4_def)

    raw = w1.read_bytes()
    host_paths = (
        raw.count(HOST_HOME_BYTES)
        + raw.count(b"/" + b"ho" + b"me" + b"/")
        + raw.count(b"/" + b"Us" + b"ers" + b"/")
    )

    # Verify ARM64 mock libocr_api.so natural C++ mangling matches exact 4 real libocr_api.so symbols
    m1, m2 = r1["libocr_api_mock_arm64.so"], r2["libocr_api_mock_arm64.so"]
    mh1, mh2 = sha256_file(m1), sha256_file(m2)
    assert mh1 == mh2, f"Bionic mock R1!=R2: {mh1} != {mh2}"
    arm64_mock_syms = parse_dynsyms(m1, False)
    mangling_exact = EXPECTED_MIOCR_SYMS.issubset(arm64_mock_syms)
    pac_plt = ("AARCH64_PAC_PLT" in dyn or "0x0000000070000003" in dyn)

    checks = {
        "aarch64": "AArch64" in hdr,
        "r1_eq_r2": h1 == h2,
        "interp_bionic_linker64": "/system/bin/linker64" in ph,
        "needed_standard_bionic_only": set(needed).issubset(ALLOWED_BIONIC_NEEDED) and "libc.so" in needed and "libdl.so" in needed,
        "forbidden_0": len(forb) == 0,
        "os4_libcpp_closure_ok": len(os4_cpp_missing) == 0,
        "textrel_0": "TEXTREL" not in dyn,
        "bind_now": "BIND_NOW" in dyn,
        "relro": "GNU_RELRO" in ph,
        "rwe_0": not any("RWE" in ln for ln in ph.splitlines()),
        "bti": "BTI" in notes,
        "pac": "PAC" in notes,
        "pac_plt_0": not pac_plt,
        "host_paths_0": host_paths == 0,
        "arm64_natural_mangling_exact_4_syms": mangling_exact,
    }
    assert all(checks.values()), (
        f"Bionic ELF gate fail: {checks} needed={needed} forb={forb} "
        f"os4_cpp_missing={os4_cpp_missing} missing_syms={EXPECTED_MIOCR_SYMS - arm64_mock_syms}"
    )
    return {
        "dijun_ocr_bionic_worker": {
            "bytes": len(raw),
            "sha256_r1": h1,
            "sha256_r2": h2,
            "dt_needed": needed,
            "und_symbols_count": len(und),
            "cpp_und_count": len(cpp_und),
            "cpp_und_symbols": sorted(cpp_und),
            "os4_libcpp_checked": os4_cpp_checked,
            "os4_libcpp_missing": os4_cpp_missing,
            "checks": checks,
        },
        "arm64_mock_mangling_parity": {
            "sha256_r1": mh1,
            "sha256_r2": mh2,
            "matched_symbols": sorted(EXPECTED_MIOCR_SYMS),
        },
    }


def verify_selinux_cil(secilc: Path, cil_base: Path, avtab: Path | None) -> dict:
    cil_path = MOD_DIR / "configs/offline_ocr_selinux_delta.cil"
    if not secilc.is_file() or not cil_base.is_dir():
        return {"ran": False, "reason": "secilc35 or active b000045/b000044 cil_base unavailable"}

    def extract_sig(stderr: str) -> tuple[int, int, int, int, str]:
        hdrs: list[str] = []
        allow_hits = 0
        allowx_hits = 0
        for ln in stderr.splitlines():
            s = ln.strip()
            if s.startswith("neverallow check failed") or s.startswith("neverallowx check failed"):
                hdrs.append(s)
            elif s.startswith("allow at "):
                allow_hits += 1
            elif s.startswith("allowx at "):
                allowx_hits += 1
        na = sum(1 for h in hdrs if h.startswith("neverallow check failed"))
        nx = sum(1 for h in hdrs if h.startswith("neverallowx check failed"))
        return na, nx, allow_hits, allowx_hits, hashlib.sha256("\n".join(hdrs).encode("utf-8")).hexdigest()

    def verify_v31(pol: Path) -> bool:
        if not pol.is_file() or pol.stat().st_size < 100000:
            return False
        raw = pol.read_bytes()
        magic, slen = struct.unpack_from("<II", raw, 0)
        sig = raw[8:8 + slen].decode("ascii", errors="replace")
        ver = struct.unpack_from("<I", raw, 8 + slen)[0]
        return magic == 0xF97CFF8C and sig == "SE Linux" and ver == 31

    pos_tuples = [
        ("dijun_sidecar_bridge", "vendor_etc_file", "dir", "search", "-"),
        ("dijun_sidecar_bridge", "vendor_etc_file", "dir", "read", "-"),
        ("dijun_sidecar_bridge", "vendor_etc_file", "file", "open", "-"),
        ("dijun_sidecar_bridge", "vendor_etc_file", "file", "read", "-"),
        ("dijun_sidecar_bridge", "vendor_etc_file", "file", "map", "-"),
        ("dijun_sidecar_bridge", "vendor_bin_file", "file", "entrypoint", "-"),
        ("dijun_sidecar_bridge", "dijun_npu_device", "chr_file", "ioctl", "-"),
        ("dijun_sidecar_bridge", "dijun_sidecar_socket", "sock_file", "create", "-"),
        ("dijun_sidecar_bridge", "dijun_sidecar_init", "fd", "use", "-"),
        ("dijun_sidecar_bridge", "dijun_sidecar_init", "unix_stream_socket", "accept", "-"),
        ("dijun_sidecar_bridge", "tmpfs", "file", "map", "-"),
        ("dijun_sidecar_bridge", "camera_host", "fd", "use", "-"),
        ("camera_host", "dijun_sidecar_bridge", "fd", "use", "-"),
        ("dijun_sidecar_bridge", "camera_service", "fd", "use", "-"),
        ("dijun_sidecar_bridge", "cameradaemon", "fd", "use", "-"),
        ("dijun_sidecar_bridge", "image_process_host", "fd", "use", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_bridge", "process", "transition", "-"),
        ("dijun_sidecar_init", "dijun_sidecar_socket", "sock_file", "create", "-"),
        ("camera_service", "dijun_sidecar_init", "unix_stream_socket", "connectto", "-"),
        ("cameradaemon", "dijun_sidecar_init", "unix_stream_socket", "connectto", "-"),
        ("camera_host", "dijun_sidecar_init", "unix_stream_socket", "connectto", "-"),
        ("image_process_host", "dijun_sidecar_init", "unix_stream_socket", "connectto", "-"),
    ]
    neg_tuples = [
        ("dijun_sidecar_bridge", "vendor_etc_file", "file", "write", "-"),
        ("dijun_sidecar_bridge", "vendor_etc_file", "dir", "write", "-"),
        ("debug_hap", "dijun_sidecar_init", "unix_stream_socket", "connectto", "-"),
        ("normal_hap", "dijun_sidecar_bridge", "unix_stream_socket", "connectto", "-"),
        ("debug_hap", "dijun_sidecar_bridge", "unix_stream_socket", "connectto", "-"),
        ("normal_hap", "dijun_sidecar_socket", "sock_file", "unlink", "-"),
        ("sh", "vendor_lib_file", "file", "write", "-"),
    ]

    delta_txt = cil_path.read_text(encoding="utf-8")
    res: dict = {
        "ran": True,
        "cil_base_name": f"{cil_base.parent.name}/{cil_base.name}",
        "cil_base_vendor_common_sha256": sha256_file(cil_base / "vendor_common.cil"),
        "variants": {},
    }
    with tempfile.TemporaryDirectory(prefix="b13_cil_", dir=str(BUILD_ROOT)) as tstr:
        td = Path(tstr)
        vc_p = td / "vendor_common.cil"
        vc_p.write_text((cil_base / "vendor_common.cil").read_text(encoding="utf-8") + "\n" + delta_txt + "\n", encoding="utf-8")
        retail_files = ["system.cil", "system_common.cil", "compat_40.cil",
                        "public.cil", "public_common.cil", "vendor.cil", "vendor_common.cil"]
        dev_files = ["system_common.cil", "system_developer.cil", "compat_dev_40.cil",
                     "public.cil", "public_common.cil", "public_developer.cil",
                     "vendor.cil", "vendor_developer.cil", "vendor_common.cil"]
        variants = [
            ("retail", retail_files, False),
            ("dev", dev_files, False),
            ("retail_nodontaudit", retail_files, True),
            ("dev_nodontaudit", dev_files, True),
        ]

        def run_one_cil(tag: str, files: list[str], with_n: bool, no_da: bool) -> tuple[str, int, int, int, int, str, int, bool, Path]:
            pol = td / f"{tag}.31"
            cmd = [str(secilc), "-m", "-M", "true", "-G", "-O", "-c", "31", "-U", "deny", "-v"]
            if no_da:
                cmd.append("-D")
            if with_n:
                cmd.append("-N")
            cmd += ["-f", "/dev/null", "-o", str(pol), *files]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            for fatal in ("Failed to parse", "Failed to resolve", "Invalid statement", "Unknown symbol"):
                if fatal in (p.stdout + "\n" + p.stderr):
                    raise RuntimeError(f"secilc35 fatal on {tag}: {p.stderr[-1000:]}")
            na, nx, ah, ax, h = extract_sig(p.stderr)
            return tag, na, nx, ah, ax, h, p.returncode, verify_v31(pol), pol

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = {}
            for vname, flist, no_da in variants:
                pre_f = [str(cil_base / f) for f in flist]
                post_f = [str(vc_p) if f == "vendor_common.cil" else str(cil_base / f) for f in flist]
                futs[f"{vname}_pre"] = ex.submit(run_one_cil, f"{vname}_pre", pre_f, False, no_da)
                futs[f"{vname}_post"] = ex.submit(run_one_cil, f"{vname}_post", post_f, False, no_da)
                futs[f"{vname}_bin"] = ex.submit(run_one_cil, f"{vname}_bin", post_f, True, no_da)

            for vname, _, _ in variants:
                _, pre_na, pre_nx, pre_ah, pre_ax, pre_h, _, _, _ = futs[f"{vname}_pre"].result()
                _, post_na, post_nx, post_ah, post_ax, post_h, _, _, _ = futs[f"{vname}_post"].result()
                _, _, _, _, _, _, brc, v31, pol_p = futs[f"{vname}_bin"].result()
                dna, dnx, dah, dax = post_na - pre_na, post_nx - pre_nx, post_ah - pre_ah, post_ax - pre_ax
                ok = (dna == 0 and dnx == 0 and dah == 0 and dax == 0 and pre_h == post_h and brc == 0 and v31)
                assert ok, (
                    f"SELinux regression on {vname}: d_na={dna} d_nx={dnx} d_ah={dah} d_ax={dax} "
                    f"hash_eq={pre_h == post_h} bin_rc={brc} v31={v31}"
                )
                av_info: dict = {"checked": False}
                if avtab is not None and avtab.is_file():
                    q_pos = "\n".join(f"Q {s} {t} {c} {p} {x}" for s, t, c, p, x in pos_tuples) + "\n"
                    r_pos = run_cmd([str(avtab), str(pol_p)], env=det_env()) if False else subprocess.run(
                        [str(avtab), str(pol_p)], input=q_pos, text=True, capture_output=True, timeout=60, check=True
                    )
                    pos_lines = [ln.strip() for ln in r_pos.stdout.splitlines() if ln.strip()]
                    assert len(pos_lines) == len(pos_tuples) and all(ln.split()[0] == "ALLOW" for ln in pos_lines), (
                        f"AVTAB POS failed on {vname}: {pos_lines}"
                    )
                    q_neg = "\n".join(f"Q {s} {t} {c} {p} {x}" for s, t, c, p, x in neg_tuples) + "\n"
                    r_neg = subprocess.run(
                        [str(avtab), str(pol_p)], input=q_neg, text=True, capture_output=True, timeout=60, check=True
                    )
                    neg_lines = [ln.strip() for ln in r_neg.stdout.splitlines() if ln.strip()]
                    assert len(neg_lines) == len(neg_tuples) and all(ln.split()[0] in ("DENY", "XDENY") for ln in neg_lines), (
                        f"AVTAB NEG breached on {vname}: {neg_lines}"
                    )
                    av_info = {
                        "checked": True,
                        "pos_allow": f"{len(pos_lines)}/{len(pos_tuples)}",
                        "neg_deny": f"{len(neg_lines)}/{len(neg_tuples)}",
                    }
                res["variants"][vname] = {
                    "pre_na_nx_ah_ax": f"{pre_na}/{pre_nx}/{pre_ah}/{pre_ax}",
                    "post_na_nx_ah_ax": f"{post_na}/{post_nx}/{post_ah}/{post_ax}",
                    "delta": f"+{dna}/+{dnx}/+{dah}/+{dax}",
                    "neverallow_hash_unchanged": True,
                    "policy_v31_ok": v31,
                    "avtab": av_info,
                }
    return res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary-out", type=Path, default=None)
    ap.add_argument("--ndk-bin", type=Path, default=None)
    ap.add_argument("--ocr-aio-file", type=Path, default=None,
                    help="Optional explicit path to real ocr_aio for read-only container validation")
    ap.add_argument("--os4-libcpp", type=Path, default=DEFAULT_OS4_LIBCPP)
    ap.add_argument("--cil-base", type=Path, default=None,
                    help="Active .130 SELinux CIL base directory (auto-detects b000045 post_b45)")
    ap.add_argument("--verify-selinux", action="store_true",
                    help="Run 4-variant strict secilc35 -v -O (no -N) + v31 + avtab_query gate")
    ap.add_argument("--clean", action="store_true")
    args = ap.parse_args()

    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    ocr_aio_file = args.ocr_aio_file
    if ocr_aio_file is None and os.environ.get("DIJUN_OCR_AIO_FILE"):
        ocr_aio_file = Path(os.environ["DIJUN_OCR_AIO_FILE"])

    ndk_bin = detect_ndk_bin(args.ndk_bin)
    cil_base = detect_active_cil_base(args.cil_base)
    hygiene = check_hygiene_and_configs()
    host = run_host_3mode(BUILD_ROOT / "host", ocr_aio_file)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        f_ohos1 = ex.submit(build_ohos_round, BUILD_ROOT / "ohos_r1")
        f_ohos2 = ex.submit(build_ohos_round, BUILD_ROOT / "ohos_r2_extended_deterministic_path_ocr_p4a")
        f_bio1 = ex.submit(build_bionic_round, BUILD_ROOT / "bionic_r1", ndk_bin)
        f_bio2 = ex.submit(build_bionic_round, BUILD_ROOT / "bionic_r2_extended_deterministic_path_b13_plan1", ndk_bin)
        ohos_r1 = f_ohos1.result()
        ohos_r2 = f_ohos2.result()
        bio_r1 = f_bio1.result()
        bio_r2 = f_bio2.result()

    ohos = audit_ohos(ohos_r1, ohos_r2)
    bionic = audit_bionic(bio_r1, bio_r2, args.os4_libcpp)
    selinux = (
        verify_selinux_cil(DEFAULT_SECILC, cil_base, DEFAULT_AVTAB)
        if args.verify_selinux
        else {"ran": False, "note": "syntax checked; pass --verify-selinux for full 4-variant b000045 secilc35 -v -O"}
    )

    summary = {
        "gate_pass": True,
        "delivery_status": "PATCHED_OFFLINE",
        "hygiene": hygiene,
        "host_3mode": host,
        "ohos_arm64": ohos,
        "bionic_arm64": bionic,
        "selinux": selinux,
    }
    if args.summary_out is not None:
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        args.summary_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    print("WAVE_P4A_B13_PLAN1_OFFLINE_OCR_ALL_GATES=PASS")
    if args.clean and BUILD_ROOT.exists():
        shutil.rmtree(BUILD_ROOT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
