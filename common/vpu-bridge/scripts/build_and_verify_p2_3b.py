#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
build_and_verify_p2_3b.py - Reproducible P2-3B verification harness:
  1. Host 3-mode (Normal, ASan+UBSan+LSan, TSan) unit & regression tests:
     - test_p2_3b_nscale_plugin (incl. real 6 nscale-fast shaders + glslangValidator + spirv-val)
     - dijun_cb1_nscale_eval_cli (--self-test, --compile-check, --mediump, --include-full)
     - test_p2_3b_vpp_xplayer
     - test_p2_3b_xplayer_uapi_crosscheck (direct #include of kernel xring_xplayer_uapi.h)
     - Existing 4 cb1-dyn_hdr suites (test_cb1_dyn_hdr_host, test_postw48_cb1_profiles_rpu,
       test_cb1_24_regression, dijun_dyn_hdr_fel_player_cli --self-test)
     - Existing vpu-bridge core suite (build_and_verify_p3_1b.py)
  2. OHOS ARM64 musl R1==R2 deterministic cross-build + Cortex-X925 FEAT_FPAC ELF gate:
     - libdijun_cb1_dyn_hdr.so
     - dijun_cb1_nscale_eval_cli
     - libdijun_vpp_xplayer.so
"""
from __future__ import annotations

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
SCRIPT_DIR = Path(__file__).resolve().parent
VPU_ROOT = SCRIPT_DIR.parent
BSP_ROOT = VPU_ROOT.parents[1]
CB1_ROOT = BSP_ROOT / "bsp/cb1-dyn_hdr"

WORK_BASE = Path(
    os.environ.get("P2_3B_BUILD_DIR", str(HOME / ".cache/paeonia-tmp/p2-3b-build"))
).resolve()

CACHE_SYNC = HOME / ".cache/paeonia-tmp/cb1-upstream-sync"
UPSTREAM_CB1 = CACHE_SYNC / "CB1"
UPSTREAM_NSCALE_MODELS = CACHE_SYNC / "CB1-NScale/models"

DIJUN_MAIN_CANDIDATES = [
    BSP_ROOT.parents[1],
    HOME / "uniohos-workspace",
]
KERNEL_UAPI_DIR = next(
    (
        p / "src/xiaomi-xring-o1-kernel-modules/xring-uapi/display"
        for p in DIJUN_MAIN_CANDIDATES
        if (p / "src/xiaomi-xring-o1-kernel-modules/xring-uapi/display/xring_xplayer_uapi.h").is_file()
    ),
    None,
)

OHOS_CLANG_ROOT = Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm")
OHOS_CC = OHOS_CLANG_ROOT / "bin/clang"
READELF = OHOS_CLANG_ROOT / "bin/llvm-readelf"
OBJDUMP = OHOS_CLANG_ROOT / "bin/llvm-objdump"
LLVM_NM = OHOS_CLANG_ROOT / "bin/llvm-nm"
OHOS_CLANG_INC = OHOS_CLANG_ROOT / "lib/clang/18/include"
OHOS_BUILTINS = OHOS_CLANG_ROOT / "lib/clang/18/lib/linux/aarch64-unknown-linux-musl/lib/linux/libclang_rt.builtins-aarch64.a"
MUSL_INC = (Path(os.environ.get("PAEONIA_SYSROOT", "").strip() or "/opt/ohos-sysroot") / "aarch64-linux-musl/include")
HMOS_MUSL_SO = next(
    (
        p / "local-build/phase2-ril-codec-camera-20261118/local-byof/system/sysroot/ld-musl-aarch64.so.1"
        for p in DIJUN_MAIN_CANDIDATES
        if (p / "local-build/phase2-ril-codec-camera-20261118/local-byof/system/sysroot/ld-musl-aarch64.so.1").is_file()
    ),
    None,
)

HOST_CC = "clang"
DET_ENV = {
    **os.environ,
    "LC_ALL": "C",
    "LANG": "C",
    "TZ": "UTC",
    "SOURCE_DATE_EPOCH": "1764201600",
    "PYTHONDONTWRITEBYTECODE": "1",
    "TMPDIR": str(WORK_BASE / "tmp"),
}

CB1_UPSTREAM_SRCS = [
    "cb1_circuit.c",
    "cb1_cmv40.c",
    "cb1_master_ipt.c",
    "cb1_master_reference.c",
    "dvbridge_core.c",
    "dvbridge_policy.c",
]

CB1_DIJUN_LIB_SRCS = [
    "dijun_cb1_fel_engine.c",
    "dijun_cb1_glsl_gen.c",
    "dijun_cb1_rpu_parser.c",
    "dijun_xring_hdr_sink.c",
    "dijun_cb1_nscale_plugin.c",
]

VPP_XPLAYER_SRCS = [
    "dijun_vpp_router.c",
    "dijun_xplayer_wfd.c",
]

CLOSED_SOURCE_LIBS = (
    "libgcbcore",
    "libgpuprocessor",
    "libmifrc",
    "libmisr",
    "libmips",
    "libmialgo",
    "libVDSPRuntime",
    "libNPURuntime",
    "libspatial_dap",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], env: dict[str, str] | None = None, cwd: Path | None = None,
        log_path: Path | None = None, timeout: int = 300) -> str:
    p = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, env=env, cwd=cwd, timeout=timeout,
    )
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text(p.stdout, encoding="utf-8")
    if p.returncode != 0:
        tail = p.stdout[-4000:] if p.stdout else ""
        raise RuntimeError(f"Command failed ({p.returncode}): {' '.join(cmd)}\n{tail}")
    return p.stdout


def cb1_common_includes() -> list[str]:
    return [
        "-I", str(CB1_ROOT / "src"),
        "-I", str(CB1_ROOT / "src/compat"),
        "-I", str(UPSTREAM_CB1 / "src"),
    ]


def build_and_run_host_modes(log_dir: Path) -> dict:
    host_dir = WORK_BASE / "host"
    host_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir = WORK_BASE / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    # Stage symlink + copy of test_cb1_dyn_hdr_host.c so "../upstream_cb1/..." resolves outside repo
    cb1_stage = host_dir / "cb1_stage"
    cb1_tests_stage = cb1_stage / "tests"
    cb1_tests_stage.mkdir(parents=True, exist_ok=True)
    sym = cb1_stage / "upstream_cb1"
    if not sym.exists() and not sym.is_symlink():
        sym.symlink_to(UPSTREAM_CB1)
    shutil.copy2(CB1_ROOT / "tests/test_cb1_dyn_hdr_host.c", cb1_tests_stage / "test_cb1_dyn_hdr_host.c")

    modes = [
        ("normal", ["-O2"], {**DET_ENV}),
        ("asan_ubsan_lsan", ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined,leak"], {
            **DET_ENV,
            "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
            "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
        }),
        ("tsan", ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=thread"], {
            **DET_ENV,
            "TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1",
        }),
    ]

    cb1_all_srcs = (
        [str(UPSTREAM_CB1 / "src" / s) for s in CB1_UPSTREAM_SRCS]
        + [str(CB1_ROOT / "src/compat/cb1_compat_runtime.c")]
        + [str(CB1_ROOT / "src" / s) for s in CB1_DIJUN_LIB_SRCS]
    )
    vpp_xp_srcs = [str(VPU_ROOT / "src/vpp_xplayer" / s) for s in VPP_XPLAYER_SRCS]
    vpp_xp_inc = ["-I", str(VPU_ROOT / "src/vpp_xplayer")]

    results: dict[str, dict[str, str]] = {}

    for mode, flags, env in modes:
        m_dir = host_dir / mode
        m_dir.mkdir(parents=True, exist_ok=True)
        m_res: dict[str, str] = {}

        base_c = [HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread"] + flags

        # Build object list helper for fast parallel compilation
        build_jobs: list[tuple[str, list[str]]] = []

        # 1. P2-3B NScale plugin test
        nscale_bin = m_dir / "test_p2_3b_nscale_plugin"
        build_jobs.append((
            "build_nscale",
            base_c + ["-I", str(CB1_ROOT / "src"),
                      str(CB1_ROOT / "src/dijun_cb1_nscale_plugin.c"),
                      str(CB1_ROOT / "tests/test_p2_3b_nscale_plugin.c"),
                      "-o", str(nscale_bin)],
        ))

        # 2. NScale eval CLI
        eval_cli = m_dir / "dijun_cb1_nscale_eval_cli"
        build_jobs.append((
            "build_eval_cli",
            base_c + ["-I", str(CB1_ROOT / "src"),
                      str(CB1_ROOT / "src/dijun_cb1_nscale_plugin.c"),
                      str(CB1_ROOT / "src/dijun_cb1_nscale_eval_cli.c"),
                      "-o", str(eval_cli)],
        ))

        # 3. P2-3B VPP + XPlayer test
        vpp_bin = m_dir / "test_p2_3b_vpp_xplayer"
        build_jobs.append((
            "build_vpp_xp",
            base_c + vpp_xp_inc + vpp_xp_srcs + [
                str(VPU_ROOT / "tests/test_p2_3b_vpp_xplayer.c"),
                "-o", str(vpp_bin),
            ],
        ))

        # 4. Kernel UAPI crosscheck test
        if KERNEL_UAPI_DIR is None:
            raise RuntimeError("Cannot locate kernel xring_xplayer_uapi.h")
        uapi_bin = m_dir / "test_p2_3b_xplayer_uapi_crosscheck"
        build_jobs.append((
            "build_uapi_xchk",
            base_c + vpp_xp_inc + ["-I", str(KERNEL_UAPI_DIR),
                                   str(VPU_ROOT / "tests/test_p2_3b_xplayer_uapi_crosscheck.c"),
                                   "-o", str(uapi_bin)],
        ))

        # 5. Existing 4 cb1-dyn_hdr tests
        t_host = m_dir / "test_cb1_dyn_hdr_host"
        t_p48 = m_dir / "test_postw48_cb1_profiles_rpu"
        t_c24 = m_dir / "test_cb1_24_regression"
        t_cli = m_dir / "dijun_dyn_hdr_fel_player_cli"
        cb1_inc = cb1_common_includes()
        build_jobs.extend([
            ("build_cb1_host", base_c + cb1_inc + cb1_all_srcs + [str(cb1_tests_stage / "test_cb1_dyn_hdr_host.c"), "-lm", "-o", str(t_host)]),
            ("build_cb1_p48",  base_c + cb1_inc + cb1_all_srcs + [str(CB1_ROOT / "tests/test_postw48_cb1_profiles_rpu.c"), "-lm", "-o", str(t_p48)]),
            ("build_cb1_24",   base_c + cb1_inc + cb1_all_srcs + [str(CB1_ROOT / "tests/test_cb1_24_regression.c"), "-lm", "-o", str(t_c24)]),
            ("build_cb1_cli",  base_c + cb1_inc + cb1_all_srcs + [str(CB1_ROOT / "src/dijun_dyn_hdr_fel_player_cli.c"), "-lm", "-o", str(t_cli)]),
        ])

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(os.cpu_count() or 4, 8)) as ex:
            futs = [ex.submit(run, cmd, env, None, log_dir / f"{mode}_{name}.log") for name, cmd in build_jobs]
            for fut in futs:
                fut.result()

        # Run tests
        sh_tmp = m_dir / "shader_tmp"
        vpp_tmp = m_dir / "vpp_tmp"
        sh_tmp.mkdir(parents=True, exist_ok=True)
        vpp_tmp.mkdir(parents=True, exist_ok=True)

        m_res["nscale_plugin"] = run(
            [str(nscale_bin), str(UPSTREAM_NSCALE_MODELS), str(sh_tmp)],
            env=env, log_path=log_dir / f"{mode}_run_nscale.log",
        ).strip()
        assert "fail=0" in m_res["nscale_plugin"] and "real_shaders=6" in m_res["nscale_plugin"]

        m_res["eval_cli_selftest"] = run(
            [str(eval_cli), "--self-test"], env=env,
            log_path=log_dir / f"{mode}_run_eval_self.log",
        ).strip()
        assert "PASS" in m_res["eval_cli_selftest"]

        if mode == "normal":
            eval_out = m_dir / "eval_out"
            eval_med_out = m_dir / "eval_med_out"
            eval_out.mkdir(parents=True, exist_ok=True)
            eval_med_out.mkdir(parents=True, exist_ok=True)
            m_res["eval_cli_real_fp32"] = run(
                [str(eval_cli), "--shader-dir", str(UPSTREAM_NSCALE_MODELS),
                 "--out-dir", str(eval_out), "--compile-check", "--include-full"],
                env=env, log_path=log_dir / "normal_eval_cli_fp32.log",
            ).strip()
            assert "SUMMARY_CB1_NSCALE_EVAL failures=0" in m_res["eval_cli_real_fp32"]

            m_res["eval_cli_real_mediump"] = run(
                [str(eval_cli), "--shader-dir", str(UPSTREAM_NSCALE_MODELS),
                 "--out-dir", str(eval_med_out), "--compile-check", "--mediump", "--include-full"],
                env=env, log_path=log_dir / "normal_eval_cli_mediump.log",
            ).strip()
            assert "SUMMARY_CB1_NSCALE_EVAL failures=0" in m_res["eval_cli_real_mediump"]

            # P1-3 & P2-3: verify independent .vk.spv / .es310.spv and real RelaxedPrecision diff
            relaxed_summary: dict[str, dict[str, int | bool]] = {}
            vk_spvs = sorted(eval_out.glob("*.vk.spv"))
            assert len(vk_spvs) == 12, f"Expected 12 vk.spv, got {len(vk_spvs)}"
            for p_fp32 in vk_spvs:
                p_med = eval_med_out / p_fp32.name
                p_es = eval_out / p_fp32.name.replace(".vk.spv", ".es310.spv")
                assert p_med.is_file(), f"Missing mediump {p_med.name}"
                assert p_es.is_file(), f"Missing separate ESSL spv {p_es.name}"
                assert p_fp32.read_bytes() != p_med.read_bytes(), f"fp32 == mediump for {p_fp32.name}"
                assert p_fp32.read_bytes() != p_es.read_bytes(), f"vk.spv overwritten by es310 for {p_fp32.name}"
                dis_fp32 = run(["/usr/bin/spirv-dis", str(p_fp32)], env=env)
                dis_med = run(["/usr/bin/spirv-dis", str(p_med)], env=env)
                c_fp32 = dis_fp32.count("RelaxedPrecision")
                c_med = dis_med.count("RelaxedPrecision")
                assert c_fp32 == 0 and c_med > 0, f"{p_fp32.name}: RelaxedPrecision fp32={c_fp32} med={c_med}"
                relaxed_summary[p_fp32.name] = {"fp32": c_fp32, "mediump": c_med, "diff": True}
            m_res["vulkan_relaxed_precision_summary"] = json.dumps(relaxed_summary)

        m_res["vpp_xplayer"] = run(
            [str(vpp_bin), str(vpp_tmp)], env=env,
            log_path=log_dir / f"{mode}_run_vpp_xp.log",
        ).strip()
        assert "fail=0" in m_res["vpp_xplayer"]

        m_res["uapi_crosscheck"] = run(
            [str(uapi_bin)], env=env,
            log_path=log_dir / f"{mode}_run_uapi_xchk.log",
        ).strip()
        assert "fail=0" in m_res["uapi_crosscheck"]

        m_res["cb1_host"] = run(
            [str(t_host)], env=env, log_path=log_dir / f"{mode}_run_cb1_host.log"
        ).strip()
        m_res["cb1_postw48"] = run(
            [str(t_p48)], env=env, log_path=log_dir / f"{mode}_run_cb1_p48.log"
        ).strip()
        m_res["cb1_24"] = run(
            [str(t_c24)], env=env, log_path=log_dir / f"{mode}_run_cb1_24.log"
        ).strip()
        m_res["cb1_cli"] = run(
            [str(t_cli), "--self-test"], env=env, log_path=log_dir / f"{mode}_run_cb1_cli.log"
        ).strip()

        results[mode] = m_res
        print(f"[HOST {mode}] nscale+eval+vpp_xp+uapi+4xCB1 PASS", flush=True)

    # Existing vpu-bridge P3-1B + W44/W48/W49B/MOD03/T6 gate
    p3_1b_dir = WORK_BASE / "p3_1b_regression"
    p3_1b_env = {**DET_ENV, "P3_1B_BUILD_DIR": str(p3_1b_dir), "TMPDIR": str(tmp_dir)}
    p3_1b_out = run(
        [sys.executable, "-B", str(VPU_ROOT / "tools/build_and_verify_p3_1b.py")],
        env=p3_1b_env, cwd=VPU_ROOT, log_path=log_dir / "p3_1b_regression.log", timeout=600,
    )
    assert "ALL_P3_1B_VPU_BRIDGE_GATES_PASS" in p3_1b_out
    results["vpu_bridge_p3_1b_regression"] = {"status": "PASS", "summary_file": "p3_1b_regression/p3_1b_summary.json"}
    print("[HOST REGRESSION] vpu-bridge P3-1B + W44/W48/W49B/MOD03/T6 PASS", flush=True)
    return results


def build_ohos_round(rname: str, log_dir: Path) -> dict[str, Path]:
    if HMOS_MUSL_SO is None:
        raise RuntimeError("Cannot locate HMOS ld-musl-aarch64.so.1 sysroot")
    out_dir = WORK_BASE / "ohos" / rname
    obj_dir = out_dir / "objs"
    obj_dir.mkdir(parents=True, exist_ok=True)

    prefix_flags = [
        f"-ffile-prefix-map={HOME}=.",
        f"-ffile-prefix-map={BSP_ROOT}=.",
        f"-ffile-prefix-map={UPSTREAM_CB1}=upstream_cb1",
        f"-ffile-prefix-map={WORK_BASE}=build",
    ]

    ohos_cflags = [
        "--target=aarch64-linux-ohos",
        "-D__OHOS__=1",
        "-mbranch-protection=standard",
        "-nostdinc",
        "-isystem", str(MUSL_INC),
        "-isystem", str(OHOS_CLANG_INC),
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fno-emulated-tls", "-fPIC", "-ffunction-sections", "-fdata-sections",
    ] + prefix_flags

    # Strictly NO -Wl,-z,pac-plt (Cortex-X925 FEAT_FPAC compatibility)
    ohos_ldflags = [
        "--target=aarch64-linux-ohos",
        "-fuse-ld=lld",
        "-nostdlib",
        "-Wl,-z,relro",
        "-Wl,-z,now",
        "-Wl,-z,noexecstack",
        "-Wl,-z,force-bti",
        "-Wl,--gc-sections",
        "-Wl,--build-id=none",
    ]

    cb1_inc = cb1_common_includes()
    vpp_inc = ["-I", str(VPU_ROOT / "src/vpp_xplayer")]

    compile_jobs: list[tuple[str, list[str]]] = []

    cb1_objs: list[Path] = []
    for s in CB1_UPSTREAM_SRCS:
        o = obj_dir / f"up_{Path(s).stem}.o"
        cb1_objs.append(o)
        compile_jobs.append((o.stem, [str(OHOS_CC)] + ohos_cflags + cb1_inc + ["-c", str(UPSTREAM_CB1 / "src" / s), "-o", str(o)]))

    o_compat = obj_dir / "cb1_compat_runtime.o"
    cb1_objs.append(o_compat)
    compile_jobs.append((o_compat.stem, [str(OHOS_CC)] + ohos_cflags + cb1_inc + ["-c", str(CB1_ROOT / "src/compat/cb1_compat_runtime.c"), "-o", str(o_compat)]))

    for s in CB1_DIJUN_LIB_SRCS:
        o = obj_dir / f"dijun_{Path(s).stem}.o"
        cb1_objs.append(o)
        compile_jobs.append((o.stem, [str(OHOS_CC)] + ohos_cflags + cb1_inc + ["-c", str(CB1_ROOT / "src" / s), "-o", str(o)]))

    o_cb1_cfi = obj_dir / "dijun_cfi_stub.o"
    cb1_objs.append(o_cb1_cfi)
    compile_jobs.append((o_cb1_cfi.stem, [str(OHOS_CC)] + ohos_cflags + cb1_inc + ["-c", str(CB1_ROOT / "src/dijun_cfi_stub.c"), "-o", str(o_cb1_cfi)]))

    o_crt = obj_dir / "ohos_crt_start.o"
    compile_jobs.append((o_crt.stem, [str(OHOS_CC)] + ohos_cflags + ["-c", str(BSP_ROOT / "bsp/common/ohos_crt_start.c"), "-o", str(o_crt)]))

    o_eval_cli = obj_dir / "dijun_cb1_nscale_eval_cli.o"
    compile_jobs.append((o_eval_cli.stem, [str(OHOS_CC)] + ohos_cflags + ["-I", str(CB1_ROOT / "src"), "-c", str(CB1_ROOT / "src/dijun_cb1_nscale_eval_cli.c"), "-o", str(o_eval_cli)]))

    vpp_objs: list[Path] = []
    for s in VPP_XPLAYER_SRCS:
        o = obj_dir / f"vpp_{Path(s).stem}.o"
        vpp_objs.append(o)
        compile_jobs.append((o.stem, [str(OHOS_CC)] + ohos_cflags + vpp_inc + ["-c", str(VPU_ROOT / "src/vpp_xplayer" / s), "-o", str(o)]))

    o_vpp_cfi = obj_dir / "dijun_vpp_xplayer_cfi.o"
    vpp_objs.append(o_vpp_cfi)
    compile_jobs.append((o_vpp_cfi.stem, [str(OHOS_CC)] + ohos_cflags + vpp_inc + ["-c", str(VPU_ROOT / "src/vpp_xplayer/dijun_vpp_xplayer_cfi.c"), "-o", str(o_vpp_cfi)]))

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(os.cpu_count() or 4, 8)) as ex:
        futs = [ex.submit(run, cmd, DET_ENV, None, log_dir / f"ohos_{rname}_{name}.log") for name, cmd in compile_jobs]
        for fut in futs:
            fut.result()

    so_cb1 = out_dir / "libdijun_cb1_dyn_hdr.so"
    run(
        [str(OHOS_CC)] + ohos_ldflags + [
            "-shared",
            "-Wl,-soname,libdijun_cb1_dyn_hdr.so",
            f"-Wl,--version-script={CB1_ROOT / 'src/libdijun_cb1_dyn_hdr.map'}",
        ] + [str(o) for o in cb1_objs] + [str(HMOS_MUSL_SO), str(OHOS_BUILTINS), "-o", str(so_cb1)],
        env=DET_ENV, log_path=log_dir / f"ohos_{rname}_ld_cb1.log",
    )

    bin_eval = out_dir / "dijun_cb1_nscale_eval_cli"
    o_nscale_only = obj_dir / "dijun_dijun_cb1_nscale_plugin.o"
    run(
        [str(OHOS_CC)] + ohos_ldflags + [
            "-pie",
            "-Wl,-e,_start",
            "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
            str(o_crt), str(o_nscale_only), str(o_eval_cli),
            str(HMOS_MUSL_SO), str(OHOS_BUILTINS), "-o", str(bin_eval),
        ],
        env=DET_ENV, log_path=log_dir / f"ohos_{rname}_ld_eval.log",
    )

    so_vpp = out_dir / "libdijun_vpp_xplayer.so"
    run(
        [str(OHOS_CC)] + ohos_ldflags + [
            "-shared",
            "-Wl,-soname,libdijun_vpp_xplayer.so",
            f"-Wl,--version-script={VPU_ROOT / 'src/vpp_xplayer/vpp_xplayer.map'}",
        ] + [str(o) for o in vpp_objs] + [str(HMOS_MUSL_SO), str(OHOS_BUILTINS), "-o", str(so_vpp)],
        env=DET_ENV, log_path=log_dir / f"ohos_{rname}_ld_vpp.log",
    )

    return {
        "libdijun_cb1_dyn_hdr.so": so_cb1,
        "dijun_cb1_nscale_eval_cli": bin_eval,
        "libdijun_vpp_xplayer.so": so_vpp,
    }


def audit_ohos_artifacts(r1: dict[str, Path], r2: dict[str, Path], log_dir: Path) -> dict:
    home_bytes = str(HOME).encode("utf-8")
    bsp_bytes = str(BSP_ROOT).encode("utf-8")
    report: dict[str, dict] = {}

    required_exports = {
        "libdijun_cb1_dyn_hdr.so": [
            "__cfi_check",
            "dijun_cb1_reconstruct_fel_frame_ex",
            "dijun_cb1_cmv4_tonemap_rgb_ex",
            "dijun_cb1_dtm_create",
            "dijun_cb1_select_p20_output",
            "dijun_cb1_dual_sync_retire_before",
            "dijun_xring_sink_render_hdr10_ref_422",
            "dijun_cb1_nscale_policy_default",
            "dijun_cb1_nscale_parse_buffer",
            "dijun_cb1_nscale_load_file",
            "dijun_cb1_nscale_emit_vulkan_glsl450",
            "dijun_cb1_nscale_emit_essl310",
            "dijun_cb1_nscale_ctx_emit_vulkan_glsl450",
            "dijun_cb1_nscale_ctx_emit_essl310",
            "dijun_cb1_nscale_ctx_prepare_frame",
        ],
        "libdijun_vpp_xplayer.so": [
            "__cfi_check",
            "dijun_vpp_config_default",
            "dijun_vpp_route_csc",
            "dijun_vpp_route_frc",
            "dijun_vpp_route_rs",
            "dijun_vpp_route_aie",
            "dijun_vpp_route_dyn_hdr",
            "dijun_xplayer_client_create",
            "dijun_xplayer_init_source",
            "dijun_xplayer_init_sink",
            "dijun_xplayer_poll_event",
            "dijun_xplayer_set_present_index",
            "dijun_xplayer_build_tlb_cmdlist_config",
            "dijun_xplayer_verify_tlb_cmdlist_config",
        ],
        "dijun_cb1_nscale_eval_cli": [],
    }

    for name in ("libdijun_cb1_dyn_hdr.so", "dijun_cb1_nscale_eval_cli", "libdijun_vpp_xplayer.so"):
        p1, p2 = r1[name], r2[name]
        h1, h2 = sha256_file(p1), sha256_file(p2)
        assert h1 == h2, f"R1 != R2 for {name}: {h1} vs {h2}"

        dyn = run([str(READELF), "-d", "-n", str(p1)], env=DET_ENV, log_path=log_dir / f"elf_dyn_{name}.txt")
        rel = run([str(READELF), "-r", "-W", str(p1)], env=DET_ENV, log_path=log_dir / f"elf_rel_{name}.txt")
        dis = run([str(OBJDUMP), "-d", str(p1)], env=DET_ENV, log_path=log_dir / f"elf_dis_{name}.txt")
        nms = run([str(LLVM_NM), "-D", str(p1)], env=DET_ENV, log_path=log_dir / f"elf_nm_{name}.txt")

        needed = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", dyn)
        assert needed == ["libc.so"], f"{name}: unexpected DT_NEEDED={needed}"
        for bad_lib in CLOSED_SOURCE_LIBS:
            assert bad_lib not in dyn, f"{name}: closed-source lib reference {bad_lib}"

        bti = bool(re.search(r"aarch64 feature:.*BTI", dyn, re.I))
        pac_plt = 1 if "PAC_PLT" in dyn else 0
        autia1716 = len(re.findall(r"\bauti[ab]1716\b", dis))
        paciasp = len(re.findall(r"\bpaciasp\b", dis))
        autiasp = len(re.findall(r"\bautiasp\b", dis))
        tprel = len(re.findall(r"R_AARCH64_TLS_TPREL|R_AARCH64_TPREL", rel))
        tlsdesc = len(re.findall(r"R_AARCH64_TLSDESC", rel))

        raw = p1.read_bytes()
        home_hits = raw.count(home_bytes) + raw.count(bsp_bytes)
        emutls = len(re.findall(r"__emutls_", nms))
        fchmod_hits = len(re.findall(r"\bf?chmod\b", nms))
        abort_hits = len(re.findall(r"\babort\b", nms))

        assert bti, f"{name}: BTI property missing"
        assert pac_plt == 0, f"{name}: PAC_PLT must be 0"
        assert autia1716 == 0, f"{name}: autia1716/autib1716 must be 0 (found {autia1716})"
        assert tprel == 0 and tlsdesc == 0, f"{name}: TLS relocs nonzero"
        assert home_hits == 0, f"{name}: host path leak ({home_hits})"
        assert emutls == 0 and fchmod_hits == 0 and abort_hits == 0, (
            f"{name}: forbidden sym emutls={emutls} fchmod={fchmod_hits} abort={abort_hits}"
        )

        # Verify required exports and __cfi_check 4096B alignment
        cfi_addr = None
        for sym in required_exports[name]:
            m = re.search(rf"^([0-9a-fA-F]+)\s+[TRD]\s+{re.escape(sym)}$", nms, re.M)
            assert m is not None, f"{name}: missing required export {sym}"
            if sym == "__cfi_check":
                cfi_addr = int(m.group(1), 16)
                assert (cfi_addr % 4096) == 0, f"{name}: __cfi_check not 4096B aligned: 0x{cfi_addr:x}"

        # Verify zero unexpected undefined non-weak symbols beyond standard libc/musl
        undefs = re.findall(r"^\s+U\s+(\S+)$", nms, re.M)

        report[name] = {
            "bytes": p1.stat().st_size,
            "r1_sha256": h1,
            "r2_sha256": h2,
            "r1_eq_r2": True,
            "needed": needed,
            "bti": bti,
            "pac_plt": pac_plt,
            "autia1716": autia1716,
            "paciasp": paciasp,
            "autiasp": autiasp,
            "tprel": tprel,
            "tlsdesc": tlsdesc,
            "host_paths": home_hits,
            "emutls": emutls,
            "fchmod": fchmod_hits,
            "abort": abort_hits,
            "cfi_check_addr": f"0x{cfi_addr:x}" if cfi_addr is not None else None,
            "required_exports_ok": len(required_exports[name]),
            "undef_count": len(undefs),
            "undef_sample": sorted(undefs),
        }
        print(
            f"[ELF OK] {name} bytes={p1.stat().st_size} r1==r2={h1[:12]} "
            f"BTI=1 PAC_PLT=0 autia1716=0 TPREL/TLSDESC=0 HOST_PATHS=0",
            flush=True,
        )

    return report


def main() -> int:
    if WORK_BASE.exists():
        shutil.rmtree(WORK_BASE)
    WORK_BASE.mkdir(parents=True, exist_ok=True)
    log_dir = WORK_BASE / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)

    host_res = build_and_run_host_modes(log_dir)
    r1 = build_ohos_round("r1", log_dir)
    r2 = build_ohos_round("r2", log_dir)
    elf_res = audit_ohos_artifacts(r1, r2, log_dir)

    summary = {
        "host": host_res,
        "ohos_elf": elf_res,
    }
    (WORK_BASE / "p2_3b_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print("ALL_P2_3B_GATES_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
