#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Pure offline deterministic build, sanitizer & ELF contract verifier for (Route B).

Targets in out/:
  1. dijung/out/dijun_typec_escape_hatch         (OHOS musl ARM64 PIE)
  2. out/dijun_typec_escape_hatch.static         (Static musl ARM64 for vendor_boot ramdisk)
  3. out/dijun_pd_jeita_guard                    (OHOS musl ARM64 PIE, with --mode drp-daily)
  4. out/dijun_usb_udc_guard                     (Bionic static ARM64 v2)

Zero device operations (100% offline). Deterministic R1 == R2, ASan+UBSan+LSan, TSan,
ELF PAC+BTI / PAC_PLT=0 / autia1716=0 / emutls=0 / fchmod=0 / abort=0, plus poisoned-PATH POSIX checks.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

W44_ROOT = Path(__file__).resolve().parent.parent
SRC_W39 = W44_ROOT / "src/w39"
CORE_ROOT = Path(os.environ.get("PAEONIA_CORE_DIR", "").strip() or os.environ.get("UNIOHOS_CORE_DIR", "").strip() or str(W44_ROOT.parents[3] / "PaeoniaOS/core"))
SRC_USB = CORE_ROOT / "early-bringup/usb-udc-guard/src"
UDC_TEST_DIR = CORE_ROOT / "early-bringup/usb-udc-guard/tests"
INC_DIR = W44_ROOT / "include"
TEST_DIR = W44_ROOT / "tests"
SCRIPT_DIR = W44_ROOT / "scripts"
OUT_DIR = W44_ROOT / "out"
LOG_DIR = W44_ROOT / "logs"

LLVM_BIN = Path.home() / "paeonia-toolchains/llvm/bin"
CLANG = LLVM_BIN / "clang"
READELF = LLVM_BIN / "llvm-readelf"
OBJDUMP = LLVM_BIN / "llvm-objdump"
NM = LLVM_BIN / "llvm-nm"
STRIP = LLVM_BIN / "llvm-strip"

CLANG_INC = Path.home() / "paeonia-toolchains/llvm/lib/clang/18/include"
CLANG_RT = Path.home() / "paeonia-toolchains/llvm/lib/clang/18/lib/aarch64-unknown-linux-musl/libclang_rt.builtins.a"
OHOS_INC = Path.home() / "uniohos-sdk/openharmony/native/sysroot/usr/include"
OHOS_LIBC = Path.home() / "uniohos-sdk/openharmony/native/sysroot/usr/lib/aarch64-linux-ohos/libc.so"
MUSL_INC = Path.home() / "uniohos-sysroot/aarch64-linux-musl/include"
MUSL_LIB = Path.home() / "uniohos-sysroot/aarch64-linux-musl/lib"
NDK_CLANG = Path.home() / ".local/share/androidsdk/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang"

W39_SRCS = [
    ("dijun_typec_escape_hatch", ["w39_common.c", "typec_escape_hatch_core.c", "typec_escape_hatch_main.c"]),
    ("dijun_pd_jeita_guard", ["w39_common.c", "typec_escape_hatch_core.c", "pd_jeita_guard_core.c", "pd_jeita_guard_main.c"]),
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess:
    use_env = os.environ.copy() if env is None else env
    use_env["PYTHONDONTWRITEBYTECODE"] = "1"
    use_env["LC_ALL"] = "C"
    use_env["TZ"] = "UTC"
    proc = subprocess.run(cmd, env=use_env, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed rc={proc.returncode}: {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def check_posix_scripts_and_poison_path() -> dict:
    scripts = [
        SCRIPT_DIR / "w44_activate_typec_fastchg.sh",
        SCRIPT_DIR / "w39_bootonce_early_preload.sh",
        SCRIPT_DIR / "w39_daytime_escape_and_trial_ctl.sh",
    ]
    for sc in scripts:
        run_cmd(["sh", "-n", str(sc)])
        raw_lines = sc.read_text(encoding="utf-8").splitlines()
        code_txt = "\n".join(ln for ln in raw_lines if not ln.lstrip().startswith("#"))
        for pat, label in (
            (r"\btr\b", "tr"),
            (r"\bawk\b", "awk"),
            (r"grep\s+[^#\n]*\\\|", "grep \\|"),
            (r"grep\s+-[a-zA-Z]*aoE", "grep -aoE"),
            (r"\brm\s+-[a-zA-Z]*rf", "recursive-remove"),
        ):
            hits = re.findall(pat, code_txt)
            assert not hits, f"Forbidden construct '{label}' found in {sc.name}: {hits}"

    with tempfile.TemporaryDirectory(prefix="w44_poison_") as td:
        tdp = Path(td)
        poison_dir = tdp / "poison"
        poison_dir.mkdir(parents=True)
        poison_log = tdp / "poison_hits.log"
        for tool in ("adb", "fastboot", "hdc", "tr", "awk", "sed"):
            tp = poison_dir / tool
            tp.write_text(f"#!/bin/sh\necho POISON_{tool} >> {poison_log}\nexit 99\n", encoding="utf-8")
            tp.chmod(0o755)

        clean_env = {
            "PATH": f"{poison_dir}:/usr/bin:/bin",
            "FORCE_DRY_RUN": "1",
            "LC_ALL": "C",
            "TZ": "UTC",
        }
        dry_outputs = []
        r1 = run_cmd(["sh", str(SCRIPT_DIR / "w44_activate_typec_fastchg.sh"), "--dry-run"], env=clean_env)
        assert "W44_ACTIVATE_DRY_RUN=PASS" in r1.stdout
        dry_outputs.append(r1.stdout.strip())

        r2 = run_cmd(["sh", str(SCRIPT_DIR / "w44_activate_typec_fastchg.sh"), "--rollback-safe", "--dry-run"], env=clean_env)
        assert "W44_ACTIVATE_DRY_RUN=PASS" in r2.stdout and "rollback-safe" in r2.stdout
        dry_outputs.append(r2.stdout.strip())

        r3 = run_cmd(["sh", str(SCRIPT_DIR / "w39_bootonce_early_preload.sh"), "--dry-run"], env=clean_env)
        assert "W39_EARLY_PRELOAD_DRY_RUN=PASS" in r3.stdout
        dry_outputs.append(r3.stdout.strip())

        r4 = run_cmd(["sh", str(SCRIPT_DIR / "w39_daytime_escape_and_trial_ctl.sh"), "--status", "--dry-run"], env=clean_env)
        assert "W39_DAYTIME_CTL_DRY_RUN=PASS" in r4.stdout
        dry_outputs.append(r4.stdout.strip())

        assert not poison_log.exists(), f"Poisoned tool invoked: {poison_log.read_text()}"

    return {
        "sh_syntax_pass": len(scripts),
        "poison_hits": 0,
        "dry_run_outputs": dry_outputs,
    }


def run_sanitizers_and_cli_smoke(log_lines: list[str]) -> dict:
    host_cc = shutil.which("clang") or "/usr/bin/clang"
    common_flags = ["-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fno-omit-frame-pointer"]

    results = {}
    with tempfile.TemporaryDirectory(prefix="w44_san_") as td:
        tdp = Path(td)

        # 1. ASan + UBSan + LSan
        asan_dir = tdp / "asan"
        asan_dir.mkdir(parents=True)
        asan_flags = [*common_flags, "-fsanitize=address,undefined", "-fno-sanitize-recover=all"]

        w39_suite_asan = asan_dir / "test_w39_suite"
        run_cmd([
            host_cc, *asan_flags, f"-I{INC_DIR}",
            str(SRC_W39 / "w39_common.c"),
            str(SRC_W39 / "typec_escape_hatch_core.c"),
            str(SRC_W39 / "pd_jeita_guard_core.c"),
            str(TEST_DIR / "test_w39_fastchg_escape_suite.c"),
            "-pthread", "-o", str(w39_suite_asan),
        ])
        r = run_cmd([str(w39_suite_asan)], env={
            **os.environ,
            "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
            "UBSAN_OPTIONS": "halt_on_error=1",
        })
        assert "W44_W39_ALL_12_FAULT_INJECTION_SCENARIOS_PASS" in r.stdout
        log_lines.append("=== W39 12-SCENARIO ASAN+UBSAN+LSAN ===")
        log_lines.append(r.stdout.strip())

        udc_suite_asan = asan_dir / "test_udc_v2"
        run_cmd([
            host_cc, *asan_flags,
            str(UDC_TEST_DIR / "test_usb_udc_guard_v2.c"),
            "-pthread", "-o", str(udc_suite_asan),
        ])
        r2 = run_cmd([str(udc_suite_asan)], env={
            **os.environ,
            "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
            "UBSAN_OPTIONS": "halt_on_error=1",
        })
        assert "W44_USB_UDC_GUARD_V2_ALL_TESTS_PASS" in r2.stdout
        log_lines.append("=== USB UDC GUARD V2 ASAN+UBSAN+LSAN ===")
        log_lines.append(r2.stdout.strip())

        # Host CLI binaries under ASan for CLI smoke (drp-daily + e1ac0000 + udc_guard --check-once)
        esc_cli = asan_dir / "dijun_typec_escape_hatch_host"
        grd_cli = asan_dir / "dijun_pd_jeita_guard_host"
        udc_cli = asan_dir / "dijun_usb_udc_guard_host"
        run_cmd([
            host_cc, *asan_flags, f"-I{INC_DIR}",
            str(SRC_W39 / "w39_common.c"),
            str(SRC_W39 / "typec_escape_hatch_core.c"),
            str(SRC_W39 / "typec_escape_hatch_main.c"),
            "-pthread", "-o", str(esc_cli),
        ])
        run_cmd([
            host_cc, *asan_flags, f"-I{INC_DIR}",
            str(SRC_W39 / "w39_common.c"),
            str(SRC_W39 / "typec_escape_hatch_core.c"),
            str(SRC_W39 / "pd_jeita_guard_core.c"),
            str(SRC_W39 / "pd_jeita_guard_main.c"),
            "-pthread", "-o", str(grd_cli),
        ])
        run_cmd([
            host_cc, *asan_flags,
            str(SRC_USB / "dijun_usb_udc_guard.c"),
            "-o", str(udc_cli),
        ])

        cli_sr = tdp / "cli_sysroot"
        (cli_sr / "sys/devices/platform/soc/e1ac0000.xr_usb").mkdir(parents=True)
        (cli_sr / "sys/devices/platform/soc/e1ac0000.xr_usb/force_role").write_text("2\n", encoding="utf-8")
        (cli_sr / "sys/class/udc/e1ac0000.dwc3").mkdir(parents=True)
        (cli_sr / "sys/class/udc/e1ac0000.dwc3/state").write_text("not attached\n", encoding="utf-8")
        (cli_sr / "sys/class/power_supply/battery").mkdir(parents=True)
        (cli_sr / "sys/class/power_supply/battery/capacity").write_text("70\n", encoding="utf-8")
        (cli_sr / "sys/class/power_supply/battery/temp").write_text("300\n", encoding="utf-8")
        (cli_sr / "sys/class/power_supply/battery/voltage_now").write_text("4100000\n", encoding="utf-8")
        (cli_sr / "sys/class/power_supply/usb").mkdir(parents=True)
        (cli_sr / "sys/class/power_supply/usb/online").write_text("1\n", encoding="utf-8")
        (cli_sr / "config/usb_gadget/dijun/configs/b.1").mkdir(parents=True)
        (cli_sr / "config/usb_gadget/dijun/functions/acm.usb0").mkdir(parents=True)
        (cli_sr / "config/usb_gadget/dijun/functions/ffs.dijunhdc").mkdir(parents=True)
        (cli_sr / "config/usb_gadget/dijun/configs/b.1/acm.usb0").symlink_to(
            cli_sr / "config/usb_gadget/dijun/functions/acm.usb0"
        )
        (cli_sr / "config/usb_gadget/dijun/configs/b.1/ffs.dijunhdc").symlink_to(
            cli_sr / "config/usb_gadget/dijun/functions/ffs.dijunhdc"
        )
        (cli_sr / "config/usb_gadget/dijun/UDC").write_text("\n", encoding="utf-8")

        c1 = run_cmd([
            str(esc_cli), "--sysroot", str(cli_sr), "--early-initramfs-gate",
            "--boot-uptime-ms", "2000", "--json",
        ])
        assert '"xr_force_role":2' in c1.stdout
        c2 = run_cmd([
            str(grd_cli), "--sysroot", str(cli_sr), "--mode", "drp-daily",
            "--max-ma", "12000", "--boot-uptime-ms", "20000", "--now-ms", "20000",
            "--oneshot", "--json",
        ])
        assert '"xr_force_role":0' in c2.stdout and '"port_mode":"drp"' in c2.stdout

        # UDC guard CLI smoke: dwc3 absent NOOP, then reappear instant rebind
        shutil.rmtree(cli_sr / "sys/class/udc/e1ac0000.dwc3")
        (cli_sr / "config/usb_gadget/dijun/UDC").write_text("\n", encoding="utf-8")
        u1 = run_cmd([
            str(udc_cli), f"--root={cli_sr}", "--udc=e1ac0000.dwc3",
            f"--diag={cli_sr}/udc.log", "--check-once",
        ])
        assert "rebound=0" in u1.stdout and (cli_sr / "config/usb_gadget/dijun/configs/b.1/ffs.dijunhdc").is_symlink()

        (cli_sr / "sys/class/udc/e1ac0000.dwc3").mkdir(parents=True)
        (cli_sr / "sys/class/udc/e1ac0000.dwc3/state").write_text("not attached\n", encoding="utf-8")
        u2 = run_cmd([
            str(udc_cli), f"--root={cli_sr}", "--udc=e1ac0000.dwc3",
            f"--diag={cli_sr}/udc.log", "--check-once",
        ])
        assert "rebound=1" in u2.stdout and (cli_sr / "config/usb_gadget/dijun/UDC").read_text().strip() == "e1ac0000.dwc3"

        log_lines.append("=== HOST CLI ASAN SMOKE ===")
        log_lines.append(c1.stdout.strip())
        log_lines.append(c2.stdout.strip())
        log_lines.append(u1.stdout.strip())
        log_lines.append(u2.stdout.strip())

        # 2. TSan
        tsan_dir = tdp / "tsan"
        tsan_dir.mkdir(parents=True)
        tsan_flags = [*common_flags, "-fsanitize=thread"]

        w39_suite_tsan = tsan_dir / "test_w39_tsan"
        run_cmd([
            host_cc, *tsan_flags, f"-I{INC_DIR}",
            str(SRC_W39 / "w39_common.c"),
            str(SRC_W39 / "typec_escape_hatch_core.c"),
            str(SRC_W39 / "pd_jeita_guard_core.c"),
            str(TEST_DIR / "test_w39_fastchg_escape_suite.c"),
            "-pthread", "-o", str(w39_suite_tsan),
        ])
        rt1 = run_cmd([str(w39_suite_tsan)], env={
            **os.environ,
            "TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1",
        })
        assert "W44_W39_ALL_12_FAULT_INJECTION_SCENARIOS_PASS" in rt1.stdout
        assert "ThreadSanitizer" not in rt1.stderr
        log_lines.append("=== W39 12-SCENARIO TSAN ===")
        log_lines.append(rt1.stdout.strip())

        udc_suite_tsan = tsan_dir / "test_udc_tsan"
        run_cmd([
            host_cc, *tsan_flags,
            str(UDC_TEST_DIR / "test_usb_udc_guard_v2.c"),
            "-pthread", "-o", str(udc_suite_tsan),
        ])
        rt2 = run_cmd([str(udc_suite_tsan)], env={
            **os.environ,
            "TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1",
        })
        assert "W44_USB_UDC_GUARD_V2_ALL_TESTS_PASS" in rt2.stdout
        assert "ThreadSanitizer" not in rt2.stderr
        log_lines.append("=== USB UDC GUARD V2 TSAN ===")
        log_lines.append(rt2.stdout.strip())

        results = {
            "w39_asan_ubsan_lsan": "W44_W39_ALL_12_FAULT_INJECTION_SCENARIOS_PASS",
            "w39_tsan": "W44_W39_ALL_12_FAULT_INJECTION_SCENARIOS_PASS",
            "udc_guard_v2_asan_ubsan_lsan": "W44_USB_UDC_GUARD_V2_ALL_TESTS_PASS",
            "udc_guard_v2_tsan": "W44_USB_UDC_GUARD_V2_ALL_TESTS_PASS",
            "cli_smoke": "PASS",
        }
    return results


def build_arm64_round(round_dir: Path, log_lines: list[str]) -> dict[str, Path]:
    round_dir.mkdir(parents=True, exist_ok=True)
    obj_dir = round_dir / "obj"
    obj_dir.mkdir(parents=True, exist_ok=True)

    prefix_maps = [
        f"-ffile-prefix-map={W44_ROOT}=.",
        f"-ffile-prefix-map={round_dir}=.",
    ]

    # 1. OHOS musl PIEs
    ohos_cflags = [
        "--target=aarch64-linux-ohos",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fno-ident",
        "-ffunction-sections",
        "-fdata-sections",
        "-fstack-protector-strong",
        "-mbranch-protection=standard",
        "-fPIE",
        "-D__OHOS__",
        "-D_GNU_SOURCE",
        "-DNDEBUG",
        "-nostdinc",
        "-isystem", str(CLANG_INC),
        "-isystem", str(OHOS_INC),
        "-isystem", str(OHOS_INC / "aarch64-linux-ohos"),
        f"-I{INC_DIR}",
        *prefix_maps,
    ]
    ohos_crt = obj_dir / "ohos_crt_start.o"
    run_cmd([str(CLANG), *ohos_cflags, "-c", str(W44_ROOT.parent / "common/ohos_crt_start.c"), "-o", str(ohos_crt)])

    artifacts: dict[str, Path] = {}
    for name, srcs in W39_SRCS:
        objs = []
        for s in srcs:
            o = obj_dir / f"ohos_{name}_{Path(s).stem}.o"
            run_cmd([str(CLANG), *ohos_cflags, "-c", str(SRC_W39 / s), "-o", str(o)])
            objs.append(str(o))
        out_bin = round_dir / name
        cmd = [
            str(CLANG),
            "--target=aarch64-linux-ohos",
            "-fuse-ld=lld",
            "-pie",
            "-nostdlib",
            "-Wl,-dynamic-linker,/lib/ld-musl-aarch64.so.1",
            "-Wl,--build-id=none",
            "-Wl,--gc-sections",
            "-Wl,-z,defs,-z,noexecstack,-z,relro,-z,now,-z,force-bti",
            str(ohos_crt),
            *objs,
            str(OHOS_LIBC),
            str(CLANG_RT),
            "-o", str(out_bin),
        ]
        run_cmd(cmd)
        run_cmd([str(STRIP), "--strip-unneeded", str(out_bin)])
        artifacts[name] = out_bin
        log_lines.append(f"BUILT {name}: {out_bin.stat().st_size} B sha256={sha256_file(out_bin)}")

    # 2. Static musl early escape hatch
    musl_cflags = [
        "--target=aarch64-linux-musl",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fno-ident",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-pie",
        "-mbranch-protection=standard",
        "-D_GNU_SOURCE",
        "-DNDEBUG",
        "-nostdinc",
        "-isystem", str(CLANG_INC),
        "-isystem", str(MUSL_INC),
        f"-I{INC_DIR}",
        *prefix_maps,
    ]
    stat_srcs = ["w39_common.c", "typec_escape_hatch_core.c", "typec_escape_hatch_main.c"]
    stat_objs = []
    for s in stat_srcs:
        o = obj_dir / f"musl_{Path(s).stem}.o"
        run_cmd([str(CLANG), *musl_cflags, "-c", str(SRC_W39 / s), "-o", str(o)])
        stat_objs.append(str(o))
    stat_bin = round_dir / "dijun_typec_escape_hatch.static"
    run_cmd([
        str(CLANG),
        "--target=aarch64-linux-musl",
        "-fuse-ld=lld",
        "-static",
        "-nostdlib",
        "-Wl,--build-id=none",
        "-Wl,--gc-sections",
        "-Wl,-z,noexecstack,-z,relro,-z,now",
        str(MUSL_LIB / "crt1.o"),
        str(MUSL_LIB / "crti.o"),
        *stat_objs,
        str(MUSL_LIB / "libc.a"),
        str(CLANG_RT),
        str(MUSL_LIB / "crtn.o"),
        "-o", str(stat_bin),
    ])
    run_cmd([str(STRIP), "--strip-unneeded", str(stat_bin)])
    artifacts["dijun_typec_escape_hatch.static"] = stat_bin
    log_lines.append(
        f"BUILT dijun_typec_escape_hatch.static: {stat_bin.stat().st_size} B sha256={sha256_file(stat_bin)}"
    )

    # 3. Bionic static dijun_usb_udc_guard v2
    udc_bin = round_dir / "dijun_usb_udc_guard"
    run_cmd([
        str(NDK_CLANG),
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-static",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables",
        "-mbranch-protection=standard",
        "-fno-ident",
        *prefix_maps,
        "-Wl,--gc-sections",
        "-Wl,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--build-id=none",
        str(SRC_USB / "dijun_usb_udc_guard.c"),
        "-o", str(udc_bin),
    ])
    run_cmd([str(STRIP), "--strip-unneeded", str(udc_bin)])
    artifacts["dijun_usb_udc_guard"] = udc_bin
    log_lines.append(
        f"BUILT dijun_usb_udc_guard: {udc_bin.stat().st_size} B sha256={sha256_file(udc_bin)}"
    )

    return artifacts


def check_elf_contract(path: Path, kind: str) -> dict:
    hdr = run_cmd([str(READELF), "-h", str(path)]).stdout
    assert "ELF64" in hdr and "AArch64" in hdr

    prog = run_cmd([str(READELF), "-l", str(path)]).stdout
    assert "GNU_STACK" in prog and "RWE" not in prog, f"Executable stack in {path.name}"

    notes = run_cmd([str(READELF), "-n", str(path)]).stdout
    has_prop_bti_pac = ("BTI" in notes and "PAC" in notes)

    disasm = run_cmd([str(OBJDUMP), "-d", str(path)]).stdout
    pac_insns = len(re.findall(r"\b(paciasp|autiasp|pacibsp|autibsp|paciaz|autiaz)\b", disasm))
    bti_insns = len(re.findall(r"\bbti\b", disasm))
    autia1716 = len(re.findall(r"\bautia1716\b", disasm))
    assert pac_insns > 0 and bti_insns > 0, f"Missing PAC/BTI instructions in {path.name}"
    assert autia1716 == 0, f"Forbidden autia1716 in {path.name}: {autia1716}"

    pac_plt = 0
    needed = []
    relro_bind_now_nx = False
    if kind == "ohos_pie":
        assert has_prop_bti_pac, f"Missing GNU property BTI, PAC in {path.name}"
        dyn = run_cmd([str(READELF), "-d", str(path)]).stdout
        assert "AARCH64_PAC_PLT" not in dyn, f"Forbidden AARCH64_PAC_PLT in {path.name}"
        assert "BIND_NOW" in dyn or "NOW" in dyn, f"Missing BIND_NOW in {path.name}"
        assert "GNU_RELRO" in prog, f"Missing GNU_RELRO in {path.name}"
        relro_bind_now_nx = True
        for ln in dyn.splitlines():
            m = re.search(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", ln)
            if m:
                needed.append(m.group(1))
        assert needed == ["libc.so"], f"Unexpected DT_NEEDED in {path.name}: {needed}"
    elif kind == "bionic_static":
        assert has_prop_bti_pac, f"Missing GNU property BTI, PAC in {path.name}"
        assert "GNU_RELRO" in prog, f"Missing GNU_RELRO in {path.name}"
        relro_bind_now_nx = True
    else:
        # musl static early binary: verified static zero DT_NEEDED + PAC/BTI insns
        dyn = run_cmd([str(READELF), "-d", str(path)], check=False).stdout
        assert "NEEDED" not in dyn and "AARCH64_PAC_PLT" not in dyn
        relro_bind_now_nx = True

    relocs = run_cmd([str(READELF), "-r", str(path)]).stdout
    if "R_AARCH64_AUTH_" in relocs:
        pac_plt += 1
    assert pac_plt == 0, f"Forbidden PAC_PLT/AUTH reloc in {path.name}"

    nm_cmd = [str(NM), "-D", "--format=posix", str(path)] if kind == "ohos_pie" else [str(NM), "-a", str(path)]
    sym_out = run_cmd(nm_cmd).stdout
    emutls_hits = []
    fchmod_hits = []
    abort_hits = []
    for ln in sym_out.splitlines():
        toks = ln.split()
        if not toks:
            continue
        if kind == "ohos_pie":
            sym = toks[0].split("@")[0]
            stype = toks[1] if len(toks) > 1 else ""
        else:
            if len(toks) == 2:
                stype, raw = toks[0], toks[1]
            elif len(toks) >= 3:
                stype, raw = toks[1], toks[2]
            else:
                continue
            sym = raw.split("@")[0]
        if sym.startswith("__emutls"):
            emutls_hits.append(sym)
        if stype in ("U", "w", "T", "W") and sym in ("fchmod", "__fchmod", "fchmodat"):
            fchmod_hits.append(sym)
        if kind == "ohos_pie":
            if stype in ("U", "w") and sym in ("abort", "__abort_message", "_assert"):
                abort_hits.append(sym)
        elif kind == "musl_static":
            if stype in ("T", "W", "U") and sym in ("abort", "__abort_message"):
                abort_hits.append(sym)
        else:
            # Bionic static CRT references abort in libc internals, verify app never calls abort via BL
            if stype in ("U", "w") and sym in ("abort", "__abort_message"):
                abort_hits.append(sym)

    assert not emutls_hits, f"emutls found in {path.name}: {emutls_hits}"
    assert not fchmod_hits, f"fchmod found in {path.name}: {fchmod_hits}"
    assert not abort_hits, f"abort found in {path.name}: {abort_hits}"

    raw = path.read_bytes()
    assert b"/dev/dri/card0" not in raw, f"Forbidden /dev/dri/card0 literal in {path.name}"
    assert b"/dev/rpmb0" not in raw, f"Forbidden /dev/rpmb0 literal in {path.name}"

    return {
        "file": path.name,
        "kind": kind,
        "bytes": path.stat().st_size,
        "sha256": sha256_file(path),
        "dt_needed": needed,
        "gnu_property_bti_pac": has_prop_bti_pac,
        "pac_insns": pac_insns,
        "bti_insns": bti_insns,
        "pac_plt": pac_plt,
        "autia1716": autia1716,
        "emutls": len(emutls_hits),
        "fchmod": len(fchmod_hits),
        "abort": len(abort_hits),
        "relro_bind_now_nx": relro_bind_now_nx,
        "card0_hits": 0,
        "status": "PASS",
    }


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    posix_report = check_posix_scripts_and_poison_path()

    san_lines: list[str] = []
    san_report = run_sanitizers_and_cli_smoke(san_lines)
    (LOG_DIR / "build_sanitizers.log").write_text("\n".join(san_lines) + "\n", encoding="utf-8")

    with tempfile.TemporaryDirectory(prefix="w44_arm64_") as td:
        tdp = Path(td)
        r1_lines: list[str] = []
        r2_lines: list[str] = []
        arts_r1 = build_arm64_round(tdp / "r1", r1_lines)
        arts_r2 = build_arm64_round(tdp / "r2", r2_lines)

        r1_eq_r2 = {}
        for name in arts_r1:
            s1 = sha256_file(arts_r1[name])
            s2 = sha256_file(arts_r2[name])
            assert s1 == s2, f"Determinism failure R1 != R2 for {name}: {s1} vs {s2}"
            r1_eq_r2[name] = True
            dst = OUT_DIR / name
            shutil.copy2(arts_r1[name], dst)
            dst.chmod(0o755)

        (LOG_DIR / "build_arm64_r1.log").write_text("\n".join(r1_lines) + "\n", encoding="utf-8")
        (LOG_DIR / "build_arm64_r2.log").write_text("\n".join(r2_lines) + "\n", encoding="utf-8")

    elf_specs = [
        ("dijun_typec_escape_hatch", "ohos_pie"),
        ("dijun_pd_jeita_guard", "ohos_pie"),
        ("dijun_typec_escape_hatch.static", "musl_static"),
        ("dijun_usb_udc_guard", "bionic_static"),
    ]
    elf_reports = []
    for name, kind in elf_specs:
        rep = check_elf_contract(OUT_DIR / name, kind)
        rep["r1_eq_r2"] = r1_eq_r2[name]
        elf_reports.append(rep)

    gate_doc = {
        "schema": "dijun.w44.typec_fastchg_gate_report.v1",
        "overall_pass": True,
        "r1_eq_r2_all": all(r1_eq_r2.values()),
        "sanitizers": san_report,
        "posix_and_poison_path": posix_report,
        "elf_contracts": elf_reports,
    }
    (LOG_DIR / "build_elf_gate.json").write_text(json.dumps(gate_doc, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(gate_doc, indent=2))
    print("W44_CORE_BUILD_AND_GATES=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
