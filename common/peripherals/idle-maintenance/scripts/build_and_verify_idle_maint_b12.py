#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
build_and_verify_idle_maint_b12.py -- Wave H4 B-12 offline verification suite:
  1. Host C11 3-mode build & tests (Normal / ASan+UBSan+LSan / TSan)
  2. Live daemon+ctl smoke + strace zero-EBADF & zero-unverified-write audit
  3. OHOS AArch64 dual-round deterministic build (R1 == R2) for:
     - libdijun_idle_maint.so
     - dijun_idle_maintd
     - dijun_idle_maintctl
  4. Strict ELF security/symbol/DT_NEEDED/host-path/forbidden-API gates
  5. Config (.cfg / .para / .json) & repo hygiene + write-scope gates
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True

HOME = Path.home()
PKG_ROOT = Path(__file__).resolve().parent.parent
BSP_ROOT = PKG_ROOT.parents[2]
INC_DIR = PKG_ROOT / "include"
SRC_DIR = PKG_ROOT / "src"
CFG_DIR = PKG_ROOT / "configs"
TEST_DIR = PKG_ROOT / "tests"

BUILD_ROOT = Path(
    os.environ.get("IDLE_MAINT_BUILD_DIR", str(HOME / ".cache/paeonia-tmp/waveh4-b12-idle-maint"))
).resolve()

CLANG_ROOT = Path(
    os.environ.get("DIJUN_OHOS_CLANG_ROOT", str(Path(os.environ.get("PAEONIA_LLVM_ROOT", "").strip() or "/opt/ohos-llvm")))
)
OHOS_CLANG = CLANG_ROOT / "bin/clang"
OHOS_READELF = CLANG_ROOT / "bin/llvm-readelf"
OHOS_OBJDUMP = CLANG_ROOT / "bin/llvm-objdump"
OHOS_NM = CLANG_ROOT / "bin/llvm-nm"
OHOS_STRIP = CLANG_ROOT / "bin/llvm-strip"
OHOS_CLANG_INC = CLANG_ROOT / "lib/clang/18/include"
OHOS_CLANG_RT = CLANG_ROOT / "lib/clang/18/lib/aarch64-unknown-linux-musl/libclang_rt.builtins.a"

OHOS_SDK_SYSROOT = Path(
    os.environ.get(
        "DIJUN_OHOS_SYSROOT",
        str(HOME / "uniohos-sdk/openharmony/native/sysroot"),
    )
)
OHOS_INC = OHOS_SDK_SYSROOT / "usr/include"
OHOS_LIBC = OHOS_SDK_SYSROOT / "usr/lib/aarch64-linux-ohos/libc.so"

HOST_CC = shutil.which("clang") or "/usr/bin/clang"
STRACE = shutil.which("strace")
SOURCE_DATE_EPOCH = "1735689600"

LIB_SRCS = [
    SRC_DIR / "idle_maint_util.c",
    SRC_DIR / "idle_maint_config.c",
    SRC_DIR / "idle_maint_telemetry.c",
    SRC_DIR / "idle_maint_adapters.c",
    SRC_DIR / "idle_maint_fsm.c",
    SRC_DIR / "idle_maint_uds.c",
]

EXPECTED_EXPORTS = sorted([
    "dijun_im_abi_version",
    "dijun_im_state_name",
    "dijun_im_config_defaults",
    "dijun_im_config_validate",
    "dijun_im_config_load_file",
    "dijun_im_config_parse_buf",
    "dijun_im_sample_telemetry",
    "dijun_im_adapter_run_fbo",
    "dijun_im_adapter_rollback_fbo",
    "dijun_im_adapter_run_cld",
    "dijun_im_adapter_rollback_cld",
    "dijun_im_adapter_run_antiaging",
    "dijun_im_adapter_run_prefetch",
    "dijun_im_create",
    "dijun_im_destroy",
    "dijun_im_eval_gates",
    "dijun_im_step",
    "dijun_im_request_cancel",
    "dijun_im_request_trigger",
    "dijun_im_reset_cooldown",
    "dijun_im_set_min_screen_off_sec",
    "dijun_im_get_status",
    "dijun_im_get_stage_stats",
    "dijun_im_uds_server_open",
    "dijun_im_uds_server_close",
    "dijun_im_uds_server_fd",
    "dijun_im_uds_server_stop_fd",
    "dijun_im_uds_server_stop",
    "dijun_im_uds_server_serve_one",
    "dijun_im_uds_client_request",
])

FORBIDDEN_UNDEF_SYMS = {
    "abort", "assert", "__assert_fail", "system", "popen",
    "chmod", "fchmod", "fchmodat", "strcpy", "strcat", "bcmp",
}

FORBIDDEN_WRITE_LITERALS = [
    b"scaling_max_freq", b"scaling_min_freq", b"scaling_governor",
    b"gpufreq/max_freq", b"ddr_devfreq/max_freq", b"ichg_limit",
    b"iin_limit", b"charge_enable", b"wired_chg_curr", b"wired_ctrl_limit",
    b"wireless_ctrl_limit", b"smart_chg", b"input_suspend",
]


def det_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["TZ"] = "UTC"
    env["SOURCE_DATE_EPOCH"] = SOURCE_DATE_EPOCH
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def safe_rmtree(target: Path) -> None:
    if target.exists():
        shutil.rmtree(target)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: list[str], env: dict[str, str] | None = None,
            cwd: Path | None = None, timeout: int = 120) -> str:
    proc = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, env=env or det_env(), cwd=cwd, timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n{proc.stdout[-4000:]}"
        )
    return proc.stdout


def write_mock_sysroot(sr: Path) -> None:
    for rel, txt in {
        "sys/class/power_supply/battery/capacity": "88\n",
        "sys/class/power_supply/battery/temp": "300\n",
        "sys/class/power_supply/battery/present": "1\n",
        "sys/class/power_supply/battery/cycle_count": "120\n",
        "sys/class/power_supply/battery/charge_full": "5900000\n",
        "sys/class/power_supply/battery/charge_full_design": "6100000\n",
        "sys/class/power_supply/usb/online": "1\n",
        "sys/class/drm/card0-DSI-1/enabled": "disabled\n",
        "sys/class/backlight/panel0-backlight/actual_brightness": "0\n",
        "sys/class/thermal/thermal_zone0/type": "quiet_therm\n",
        "sys/class/thermal/thermal_zone0/temp": "32000\n",
        "sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_support": "1\n",
        "sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_version": "0200\n",
        "sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_prog_state": "0\n",
        "sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_exe_threshold": "0\n",
        "sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_operation_control": "0\n",
        "sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_get_lr_frag_level": "0x0000 0x01\n",
        "data/vendor/dijun/charge_policy.state": "typec_lpd_active=0\ntypec_antiburn_active=0\n",
        "data/vendor/dijun/perf_daemon.status": "foreground_active=0\n",
        "proc/loadavg": "0.25 0.20 0.15 1/100 123\n",
    }.items():
        fp = sr / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(txt, encoding="utf-8")


def run_host_3mode(host_dir: Path) -> dict:
    modes = [
        ("normal", ["-O2"], {}),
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

    def run_one(item: tuple[str, list[str], dict[str, str]]) -> tuple[str, dict]:
        mode, extra, env_ov = item
        mdir = host_dir / mode
        safe_rmtree(mdir)
        mdir.mkdir(parents=True, exist_ok=True)
        work = mdir / "work"
        work.mkdir(parents=True, exist_ok=True)
        env = det_env(env_ov)

        cflags = [
            HOST_CC, "-std=c11", "-Wall", "-Wextra", "-Werror",
            "-D_GNU_SOURCE", "-fno-builtin-bcmp", "-pthread",
            "-I", str(INC_DIR), "-I", str(SRC_DIR),
            *extra,
        ]
        test_bin = mdir / "test_idle_maint_unit"
        run_cmd([*cflags, *[str(s) for s in LIB_SRCS], str(TEST_DIR / "test_idle_maint_unit.c"),
                 "-o", str(test_bin)], env=env)
        out = run_cmd([str(test_bin), str(work)], env=env).strip()
        assert "SUMMARY_IDLE_MAINT" in out and "fail=0" in out and "fd_delta=0" in out, out
        res = {"unit": out.splitlines()[-1]}

        if mode == "normal":
            assert STRACE is not None, "strace required for EBADF audit"
            strace_log = mdir / "unit_strace.log"
            st_out = run_cmd(
                [STRACE, "-f", "-e", "trace=close", "-o", str(strace_log), str(test_bin), str(mdir / "work_st")],
                env=env,
            )
            assert "fail=0" in st_out and "fd_delta=0" in st_out, st_out
            st_txt = strace_log.read_text(encoding="utf-8", errors="replace")
            ebadf_hits = len(re.findall(r"close\(.*\)\s*=\s*-1\s+EBADF", st_txt))
            assert ebadf_hits == 0, f"unit strace EBADF hits={ebadf_hits}"
            res["unit_strace_ebadf"] = ebadf_hits

            daemon_bin = mdir / "dijun_idle_maintd"
            ctl_bin = mdir / "dijun_idle_maintctl"
            run_cmd([*cflags, *[str(s) for s in LIB_SRCS], str(SRC_DIR / "dijun_idle_maintd_main.c"),
                     "-o", str(daemon_bin)], env=env)
            run_cmd([*cflags, *[str(s) for s in LIB_SRCS], str(SRC_DIR / "dijun_idle_maintctl_main.c"),
                     "-o", str(ctl_bin)], env=env)

            # Verify default idle_maint.para passes daemon --check-config
            chk = run_cmd([str(daemon_bin), "--config", str(CFG_DIR / "idle_maint.para"), "--check-config"],
                          env=env).strip()
            assert "config OK" in chk, chk

            # CLI overlong rejection
            p_ov = subprocess.run([str(daemon_bin), "--socket", "/" + "a" * 200, "--check-config"],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
            assert p_ov.returncode == 2, f"expected rc=2, got {p_ov.returncode}"

            # Live daemon --once & live UDS daemon + strace EBADF audit
            sr = mdir / "mock_sr"
            write_mock_sysroot(sr)
            cfg_file = mdir / "smoke.para"
            sock_file = mdir / "im.sock"
            cfg_file.write_text(
                f"sysroot={sr}\n"
                f"socket_path={sock_file}\n"
                f"state_path={sr}/data/vendor/dijun/idle_maintd.state\n"
                f"min_screen_off_sec=1\n"
                f"poll_interval_ms=50\n"
                f"privileged_uid={os.getuid()}\n",
                encoding="utf-8",
            )
            once_out = run_cmd([str(daemon_bin), "--config", str(cfg_file), "--once"], env=env).strip()
            assert "state=ARMED" in once_out and "gates=0x1f" in once_out, once_out

            d_trace = mdir / "daemon_strace.log"
            proc = subprocess.Popen(
                [STRACE, "-f", "-e", "trace=close", "-o", str(d_trace),
                 str(daemon_bin), "--config", str(cfg_file)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
            )
            try:
                for _ in range(100):
                    if sock_file.exists():
                        break
                    time.sleep(0.02)
                assert sock_file.exists(), "daemon socket did not appear"
                time.sleep(1.25)  # allow min_screen_off_sec=1 to execute cycle with -ENOTSUP nodes
                c_trace = mdir / "ctl_strace.log"
                st_resp = run_cmd(
                    [STRACE, "-f", "-e", "trace=close", "-o", str(c_trace),
                     str(ctl_bin), "--socket", str(sock_file), "status"], env=env
                ).strip()
                c_txt = c_trace.read_text(encoding="utf-8", errors="replace")
                c_ebadf = len(re.findall(r"close\(.*\)\s*=\s*-1\s+EBADF", c_txt))
                assert c_ebadf == 0, f"ctl strace EBADF hits={c_ebadf}"
                res["ctl_strace_ebadf"] = c_ebadf
                assert "OK state=COOLDOWN" in st_resp and "fbo_rc=0" in st_resp and "cld_rc=-2" in st_resp, st_resp
                assert "aa_rc=0" in st_resp and "soh=96" in st_resp and "done=1" in st_resp, st_resp
                fbo_ctrl_val = (
                    sr / "sys/devices/platform/soc/e1a40000.dwc_ufs/ufsfbo/fbo_operation_control"
                ).read_text(encoding="utf-8").strip()
                assert fbo_ctrl_val == "1", f"expected fbo_operation_control==1, got {fbo_ctrl_val!r}"
                ver_resp = run_cmd([str(ctl_bin), "--socket", str(sock_file), "version"], env=env).strip()
                assert "OK ABI=1" in ver_resp, ver_resp
                # Raw socket abrupt close check
                raw_s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                raw_s.connect(str(sock_file))
                raw_s.close()

                # P0-1 regression: 5 concurrent Slowloris partial clients must NOT starve ctl ping
                # and SIGTERM must exit in <200 ms with strace EBADF=0
                slow_socks = []
                for _ in range(5):
                    ss = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    ss.connect(str(sock_file))
                    ss.sendall(b"PI")
                    slow_socks.append(ss)
                t_ping0 = time.monotonic()
                ping_resp = run_cmd([str(ctl_bin), "--socket", str(sock_file), "ping"], env=env).strip()
                ping_ms = (time.monotonic() - t_ping0) * 1000.0
                assert ping_resp == "OK PONG" and ping_ms < 200.0, f"starved ping={ping_resp} ms={ping_ms:.1f}"
                t_sig0 = time.monotonic()
                # Signal the actual traced dijun_idle_maintd child via /proc/<strace_pid>/task/*/children
                child_pids = []
                for ch_f in (Path(f"/proc/{proc.pid}/task")).glob("*/children"):
                    try:
                        child_pids.extend(int(x) for x in ch_f.read_text().split())
                    except (OSError, ValueError):
                        pass
                if child_pids:
                    import signal as _sig
                    os.kill(child_pids[0], _sig.SIGTERM)
                else:
                    proc.terminate()
                proc.wait(timeout=2.0)
                sigterm_ms = (time.monotonic() - t_sig0) * 1000.0
                for ss in slow_socks:
                    ss.close()
                assert proc.returncode == 0 and sigterm_ms < 200.0, f"slowloris rc={proc.returncode} ms={sigterm_ms:.1f}"
                res["slowloris_ping_ms"] = round(ping_ms, 2)
                res["slowloris_sigterm_ms"] = round(sigterm_ms, 2)

                # P1-1 regression: DRM "connected" with backlight=2048 must NOT pass as screen off
                bad_sr = mdir / "bad_drm_sr"
                write_mock_sysroot(bad_sr)
                (bad_sr / "sys/class/drm/card0-DSI-1/enabled").write_text("connected\n", encoding="utf-8")
                (bad_sr / "sys/class/backlight/panel0-backlight/actual_brightness").write_text("2048\n", encoding="utf-8")
                bad_cfg = mdir / "bad_drm.para"
                bad_cfg.write_text(
                    f"sysroot={bad_sr}\nsocket_path={mdir}/bd.sock\n"
                    f"state_path={bad_sr}/data/vendor/dijun/idle_maintd.state\n",
                    encoding="utf-8",
                )
                bad_once = run_cmd([str(daemon_bin), "--config", str(bad_cfg), "--once"], env=env).strip()
                assert "state=IDLE" in bad_once and "gates=0x1e" in bad_once, bad_once
                res["drm_corrupt_once"] = bad_once
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2)

            d_txt = d_trace.read_text(encoding="utf-8", errors="replace")
            d_ebadf = len(re.findall(r"close\(.*\)\s*=\s*-1\s+EBADF", d_txt))
            assert d_ebadf == 0, f"daemon strace EBADF hits={d_ebadf}"
            res["daemon_smoke"] = f"{chk} | {once_out} | {st_resp}"
            res["daemon_strace_ebadf"] = d_ebadf

        return mode, res

    out: dict[str, dict] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(3, os.cpu_count() or 3)) as ex:
        for mode, r in ex.map(run_one, modes):
            out[mode] = r
    return out


def build_ohos_round(round_dir: Path) -> dict[str, Path]:
    safe_rmtree(round_dir)
    obj_dir = round_dir / "obj"
    obj_dir.mkdir(parents=True, exist_ok=True)
    env = det_env({"ZERO_AR_DATE": "1", "TMPDIR": str(round_dir)})

    prefix_maps = [
        f"-ffile-prefix-map={BSP_ROOT}=.",
        f"-ffile-prefix-map={round_dir}=.",
        f"-ffile-prefix-map={HOME}=.",
    ]
    common_cflags = [
        "--target=aarch64-linux-ohos",
        "-std=c11",
        "-O2",
        "-g0",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fno-ident",
        "-fno-emulated-tls",
        "-fno-builtin-bcmp",
        "-ffunction-sections",
        "-fdata-sections",
        "-fstack-protector-strong",
        "-fvisibility=hidden",
        "-mbranch-protection=standard",
        "-D__OHOS__",
        "-D_GNU_SOURCE",
        "-DNDEBUG",
        "-nostdinc",
        "-isystem", str(OHOS_CLANG_INC),
        "-isystem", str(OHOS_INC),
        "-isystem", str(OHOS_INC / "aarch64-linux-ohos"),
        "-I", str(INC_DIR),
        "-I", str(SRC_DIR),
        *prefix_maps,
    ]

    jobs = []
    for s in LIB_SRCS:
        jobs.append((s.stem + ".pic.o", s, ["-fPIC"]))
    jobs.append(("ohos_crt_start.pie.o", BSP_ROOT / "bsp/common/ohos_crt_start.c", ["-fPIE", "-DDIJUN_OHOS_CRT_PASS_LDSO_FINI=1", "-DDIJUN_OHOS_CRT_TRAP_WFI=1"]))
    jobs.append(("dijun_idle_maintd_main.pie.o", SRC_DIR / "dijun_idle_maintd_main.c", ["-fPIE"]))
    jobs.append(("dijun_idle_maintctl_main.pie.o", SRC_DIR / "dijun_idle_maintctl_main.c", ["-fPIE"]))

    objs: dict[str, Path] = {}

    def compile_one(job: tuple[str, Path, list[str]]) -> tuple[str, Path]:
        oname, src, extra = job
        dst = obj_dir / oname
        run_cmd([str(OHOS_CLANG), *common_cflags, *extra, "-c", str(src), "-o", str(dst)], env=env)
        return oname, dst

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(jobs), os.cpu_count() or 4)) as ex:
        for oname, opath in ex.map(compile_one, jobs):
            objs[oname] = opath

    so_link = [
        str(OHOS_CLANG), "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-shared", "-nostdlib",
        "-Wl,--build-id=none", "-Wl,--gc-sections",
        "-Wl,-z,defs,-z,noexecstack,-z,relro,-z,now,-z,force-bti",
        "-Wl,-z,max-page-size=4096",
    ]
    pie_link = [
        str(OHOS_CLANG), "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-pie", "-nostdlib",
        "-Wl,-dynamic-linker,/lib/ld-musl-aarch64.so.1",
        "-Wl,--build-id=none", "-Wl,--gc-sections",
        "-Wl,-z,defs,-z,noexecstack,-z,relro,-z,now,-z,force-bti",
        "-Wl,-z,max-page-size=4096",
    ]

    lib_out = round_dir / "libdijun_idle_maint.so"
    run_cmd([
        *so_link,
        "-Wl,-soname,libdijun_idle_maint.so",
        f"-Wl,--version-script={SRC_DIR / 'libdijun_idle_maint.map'}",
        *[str(objs[s.stem + ".pic.o"]) for s in LIB_SRCS],
        str(OHOS_LIBC), str(OHOS_CLANG_RT),
        "-o", str(lib_out),
    ], env=env)
    run_cmd([str(OHOS_STRIP), "--strip-unneeded", "--remove-section=.comment", str(lib_out)], env=env)

    daemon_out = round_dir / "dijun_idle_maintd"
    run_cmd([
        *pie_link,
        str(objs["ohos_crt_start.pie.o"]),
        str(objs["dijun_idle_maintd_main.pie.o"]),
        str(lib_out), str(OHOS_LIBC), str(OHOS_CLANG_RT),
        "-o", str(daemon_out),
    ], env=env)
    run_cmd([str(OHOS_STRIP), "--strip-unneeded", "--remove-section=.comment", str(daemon_out)], env=env)

    ctl_out = round_dir / "dijun_idle_maintctl"
    run_cmd([
        *pie_link,
        str(objs["ohos_crt_start.pie.o"]),
        str(objs["dijun_idle_maintctl_main.pie.o"]),
        str(lib_out), str(OHOS_LIBC), str(OHOS_CLANG_RT),
        "-o", str(ctl_out),
    ], env=env)
    run_cmd([str(OHOS_STRIP), "--strip-unneeded", "--remove-section=.comment", str(ctl_out)], env=env)

    return {
        "libdijun_idle_maint.so": lib_out,
        "dijun_idle_maintd": daemon_out,
        "dijun_idle_maintctl": ctl_out,
    }


def audit_ohos_elf(name: str, bin_r1: Path, bin_r2: Path,
                   expected_needed: list[str], expected_soname: str | None,
                   expected_exports: list[str] | None) -> dict:
    h1 = sha256_file(bin_r1)
    h2 = sha256_file(bin_r2)
    assert h1 == h2, f"{name}: R1 ({h1}) != R2 ({h2})"

    dyn_notes = run_cmd([str(OHOS_READELF), "-d", "-n", "-l", "-W", str(bin_r2)])
    relocs = run_cmd([str(OHOS_READELF), "-r", "-W", str(bin_r2)])
    disasm = run_cmd([str(OHOS_OBJDUMP), "-d", str(bin_r2)])
    dsyms_def = run_cmd([str(OHOS_NM), "-D", "--defined-only", str(bin_r2)])
    dsyms_und = run_cmd([str(OHOS_NM), "-D", "--undefined-only", str(bin_r2)])

    bti = 1 if re.search(r"aarch64 feature:.*BTI", dyn_notes, re.I) else 0
    pac_plt = 1 if ("PAC_PLT" in dyn_notes or "0x0000000070000003" in dyn_notes) else 0
    autia1716 = len(re.findall(r"\bauti[ab]1716\b", disasm))
    tprel = len(re.findall(r"R_AARCH64_TLS_TPREL|R_AARCH64_TPREL", relocs))
    tlsdesc = len(re.findall(r"R_AARCH64_TLSDESC", relocs))
    needed = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", dyn_notes)
    soname_m = re.search(r"\(SONAME\)\s+Library soname:\s+\[([^\]]+)\]", dyn_notes)
    soname = soname_m.group(1) if soname_m else None
    relro = 1 if "GNU_RELRO" in dyn_notes else 0
    bind_now = 1 if ("BIND_NOW" in dyn_notes or "NOW" in dyn_notes) else 0
    nx_stack = 1 if (re.search(r"GNU_STACK.*\bRW\b", dyn_notes) and "RWE" not in dyn_notes) else 0
    textrel = 1 if "TEXTREL" in dyn_notes else 0
    rpath = 1 if ("RPATH" in dyn_notes or "RUNPATH" in dyn_notes) else 0

    exports = sorted([
        ln.strip().split()[-1].split("@@")[0].split("@")[0]
        for ln in dsyms_def.splitlines()
        if len(ln.strip().split()) >= 3
    ])
    undefs = {
        ln.strip().split()[-1].split("@")[0]
        for ln in dsyms_und.splitlines()
        if len(ln.strip().split()) >= 2
    }
    bad_undefs = sorted(undefs & FORBIDDEN_UNDEF_SYMS)

    raw = bin_r2.read_bytes()
    host_hits = raw.count(str(HOME).encode("utf-8")) + raw.count(b"/home/")
    bad_writes = [lit.decode() for lit in FORBIDDEN_WRITE_LITERALS if lit in raw]

    assert bti == 1, f"{name}: BTI != 1"
    assert pac_plt == 0, f"{name}: PAC_PLT != 0"
    assert autia1716 == 0, f"{name}: autia1716={autia1716}"
    assert tprel == 0 and tlsdesc == 0, f"{name}: TLS relocs tprel={tprel} tlsdesc={tlsdesc}"
    assert host_hits == 0, f"{name}: HOST_PATHS={host_hits}"
    assert not bad_undefs, f"{name}: forbidden undef syms={bad_undefs}"
    assert not bad_writes, f"{name}: forbidden perf/thermal/charger literals={bad_writes}"
    assert relro == 1 and bind_now == 1 and nx_stack == 1, f"{name}: hardening fail"
    assert textrel == 0 and rpath == 0, f"{name}: textrel={textrel} rpath={rpath}"
    assert needed == expected_needed, f"{name}: DT_NEEDED={needed} != {expected_needed}"
    if expected_soname is not None:
        assert soname == expected_soname, f"{name}: SONAME={soname} != {expected_soname}"
    if expected_exports is not None:
        assert exports == expected_exports, f"{name}: exports mismatch got={exports}"

    return {
        "bytes": bin_r2.stat().st_size,
        "sha256_r1": h1,
        "sha256_r2": h2,
        "r1_eq_r2": True,
        "bti": bti,
        "pac_plt": pac_plt,
        "autia1716": autia1716,
        "tprel": tprel,
        "tlsdesc": tlsdesc,
        "host_paths": host_hits,
        "relro": relro,
        "bind_now": bind_now,
        "nx_stack": nx_stack,
        "dt_needed": needed,
        "soname": soname,
        "export_count": len(exports),
    }


def audit_configs_and_hygiene(allow_p3_re_scope: bool = False) -> dict:
    # Validate JSON configs
    cfg_data = json.loads((CFG_DIR / "init.dijun.idle_maint.cfg").read_text(encoding="utf-8"))
    assert "services" in cfg_data and "jobs" in cfg_data
    assert any(s.get("name") == "dijun_idle_maintd" and s.get("disabled") == 1 for s in cfg_data["services"])

    pol_data = json.loads((CFG_DIR / "idle_maint_policy.json").read_text(encoding="utf-8"))
    assert pol_data["nodes"]["ufs_fbo_trigger"]["verified_from_device"] is True
    assert pol_data["nodes"]["ufs_fbo_trigger"]["path"].endswith("/ufsfbo/fbo_operation_control")
    assert pol_data["nodes"]["ufs_cld_trigger"]["verified_from_device"] is True
    assert pol_data["nodes"]["ufs_cld_trigger"]["path"].endswith("/ufscld/cld_trigger")
    for k in ("ufs_fbo_frag_metric", "ufs_fbo_life_metric", "battery_antiaging_trigger"):
        assert pol_data["nodes"][k]["verified_from_device"] is False, f"{k} must stay Fail-Closed"

    para_lines = [
        ln.strip() for ln in (CFG_DIR / "idle_maint.para").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    seen_keys: set[str] = set()
    for ln in para_lines:
        assert "=" in ln and "\r" not in ln
        k, v = ln.split("=", 1)
        assert k not in seen_keys, f"dup para key {k}"
        seen_keys.add(k)
        if k == "dijun.idle_maintd.antiaging_verified":
            assert v == "0", f"{k} must stay 0 (xm_power SSOT)"
        elif k in ("dijun.idle_maintd.fbo_verified", "dijun.idle_maintd.cld_verified"):
            assert v == "1", f"{k} must be 1 for verified XRING O1 / OS4 nodes"

    home_str = str(HOME)
    files_checked = 0
    for p in sorted(PKG_ROOT.rglob("*")):
        if not p.is_file():
            continue
        files_checked += 1
        raw = p.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"BOM in {p}"
        txt = raw.decode("utf-8")
        assert "\u00b7" not in txt and "\u30fb" not in txt, f"middle dot in {p}"
        if p.name != "build_and_verify_idle_maint_b12.py":
            assert home_str not in txt and "/home/" not in txt, f"host path in {p}"

    git_lines = run_cmd(["git", "status", "--porcelain"], cwd=BSP_ROOT).splitlines()
    allowed_prefixes = ("bsp/peripherals/idle-maintenance/",)
    if allow_p3_re_scope:
        allowed_prefixes = (
            "bsp/peripherals/idle-maintenance/",
            "bsp/perf-standby/src/perf/dijun_fas_dvfs.",
            "bsp/perf-standby/tests/test_p2_1b_fas_prfcnt_dvfs.c",
            "bsp/security-codesign/enforcing-boot-guard/",
        )
    out_of_scope = []
    for ln in git_lines:
        if len(ln) > 3:
            rel = ln[3:].strip().strip('"')
            if not rel.startswith(allowed_prefixes):
                out_of_scope.append(rel)
    assert not out_of_scope, f"out_of_scope={out_of_scope}"

    return {
        "files_checked": files_checked,
        "para_keys": len(seen_keys),
        "host_paths": 0,
        "middle_dots": 0,
        "utf8_bom": 0,
        "out_of_scope_changes": out_of_scope,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--clean", action="store_true")
    ap.add_argument("--summary-out", type=Path, default=None)
    ap.add_argument("--allow-p3-re-scope", action="store_true")
    args = ap.parse_args()

    assert OHOS_CLANG.is_file(), f"Missing OHOS clang: {OHOS_CLANG}"
    assert OHOS_LIBC.is_file(), f"Missing OHOS libc: {OHOS_LIBC}"

    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    l1 = run_host_3mode(BUILD_ROOT / "host_3mode")

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        f1 = ex.submit(build_ohos_round, BUILD_ROOT / "ohos_r1")
        f2 = ex.submit(build_ohos_round, BUILD_ROOT / "ohos_r2")
        r1 = f1.result()
        r2 = f2.result()

    l2 = {
        "libdijun_idle_maint.so": audit_ohos_elf(
            "libdijun_idle_maint.so", r1["libdijun_idle_maint.so"], r2["libdijun_idle_maint.so"],
            ["libc.so"], "libdijun_idle_maint.so", EXPECTED_EXPORTS,
        ),
        "dijun_idle_maintd": audit_ohos_elf(
            "dijun_idle_maintd", r1["dijun_idle_maintd"], r2["dijun_idle_maintd"],
            ["libdijun_idle_maint.so", "libc.so"], None, None,
        ),
        "dijun_idle_maintctl": audit_ohos_elf(
            "dijun_idle_maintctl", r1["dijun_idle_maintctl"], r2["dijun_idle_maintctl"],
            ["libdijun_idle_maint.so", "libc.so"], None, None,
        ),
    }

    l3 = audit_configs_and_hygiene(allow_p3_re_scope=args.allow_p3_re_scope)
    summary = {"gate_pass": True, "l1_host_3mode": l1, "l2_ohos_arm64": l2, "l3_hygiene": l3}

    if args.summary_out is not None:
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        args.summary_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("WAVEH4_B12_IDLE_MAINT_ALL_GATES=PASS")
    for mode, info in l1.items():
        print(f"  [L1-{mode}] {info}")
    for name, info in l2.items():
        print(
            f"  [L2-{name}] bytes={info['bytes']} sha256={info['sha256_r2'][:16]} "
            f"R1==R2={info['r1_eq_r2']} BTI={info['bti']} PAC_PLT={info['pac_plt']} "
            f"autia1716={info['autia1716']} TPREL={info['tprel']} TLSDESC={info['tlsdesc']} "
            f"HOST_PATHS={info['host_paths']} NEEDED={info['dt_needed']} exports={info['export_count']}"
        )
    print(f"  [L3-hygiene] {l3}")

    if args.clean:
        safe_rmtree(BUILD_ROOT)

    return 0


if __name__ == "__main__":
    sys.exit(main())
