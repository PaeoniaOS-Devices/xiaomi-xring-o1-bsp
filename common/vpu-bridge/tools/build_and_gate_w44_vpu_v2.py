#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
build_and_gate_w44_vpu_v2.py - Master 2-Round (R1 == R2) Deterministic ARM64 Builder,
Decoupled Hardware Core Zero-Socket Auditor, ELF Contract Gate, Poisoned-PATH POSIX
Script Gate, Host ASan+UBSan+LSan & TSan Verification Runner, and Hygiene Auditor.

Task: W44-VPU-V2-HOTFIX-R7 (offline build)
Invoke with: PYTHONDONTWRITEBYTECODE=1 python3 -B tools/build_and_gate_w44_vpu_v2.py
"""

import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True

HOME = Path.home()
PKG_ROOT = Path(__file__).resolve().parent.parent
_env_ws = os.environ.get("PAEONIA_WORKSPACE", "").strip() or os.environ.get("UNIOHOS_WORKSPACE", "").strip()
if _env_ws:
    BASE = Path(_env_ws).resolve()
else:
    BASE = PKG_ROOT.parents[2]
    for anc in PKG_ROOT.parents:
        if (anc / "local-build").is_dir():
            BASE = anc
            break
HBASE = BASE / "local-build"
W33_SC = HBASE / "phase5-wave3.3-20261120/components/sidecar_ril"
U6_DIR = HBASE / "phase2-bionic-sidecar-audio-20261118"
UNIOHOS_COMPAT_AUDIO_INC = HOME / "uniohos-deps/ohos-headers/compat/audio/include"

SRC_DIR = PKG_ROOT / "src"
OUT_ROOT = Path(os.environ["DIJUN_VPU_OUT_ROOT"]).resolve() if os.environ.get("DIJUN_VPU_OUT_ROOT") else PKG_ROOT
OUT_DIR = OUT_ROOT / "out"
LOG_DIR = OUT_ROOT / "logs"

# Toolchains
NDK_BIN = HOME / ".local/share/androidsdk/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
BIONIC_CC = NDK_BIN / "aarch64-linux-android35-clang"

OHOS_CLANG_ROOT = HOME / "paeonia-toolchains/llvm"
OHOS_CC = OHOS_CLANG_ROOT / "bin/clang"
READELF = OHOS_CLANG_ROOT / "bin/llvm-readelf"
OBJDUMP = OHOS_CLANG_ROOT / "bin/llvm-objdump"
LLVM_AR = OHOS_CLANG_ROOT / "bin/llvm-ar"
LLVM_NM = OHOS_CLANG_ROOT / "bin/llvm-nm"
LLVM_STRIP = OHOS_CLANG_ROOT / "bin/llvm-strip"
OHOS_CLANG_INC = OHOS_CLANG_ROOT / "lib/clang/18/include"
OHOS_BUILTINS = OHOS_CLANG_ROOT / "lib/clang/18/lib/linux/aarch64-unknown-linux-musl/lib/linux/libclang_rt.builtins-aarch64.a"

MUSL_INC = HOME / "uniohos-sysroot/aarch64-linux-musl/include"
HMOS_MUSL_SO = HBASE / "phase2-ril-codec-camera-20261118/local-byof/system/sysroot/ld-musl-aarch64.so.1"

HOST_CC = "clang"

DET_ENV = {
    **os.environ,
    "LC_ALL": "C",
    "LANG": "C",
    "TZ": "UTC",
    "SOURCE_DATE_EPOCH": "1764201600",
    "PYTHONDONTWRITEBYTECODE": "1",
}

HW_CORE_SRCS = [
    "dijun_vpu_hw_probe.c",
    "dijun_vpu_hw_mem.c",
    "dijun_vpu_hw_rpu.c",
    "dijun_vpu_hw_enc.c",
    "dijun_vpu_hw_dec.c",
]

OSS_BRIDGE_C = SRC_DIR / "vpu_oss_bridge/dijun_vpu_oss_bridge.c"


def resolve_xring_vpu_inc() -> Path | None:
    env_inc = os.environ.get("DIJUN_XRING_VPU_INC")
    if env_inc:
        p = Path(env_inc).resolve()
        if (p / "xring_vpu_enc_session.h").is_file():
            return p
    cands = [
        BASE / "src/xiaomi-xring-o1-user-drivers/vpu-stateless/include",
        PKG_ROOT.parents[4] / "dijun/src/xiaomi-xring-o1-user-drivers/vpu-stateless/include"
        if len(PKG_ROOT.parents) > 4 else Path("/nonexistent"),
        PKG_ROOT.parents[5] / "dijun/src/xiaomi-xring-o1-user-drivers/vpu-stateless/include"
        if len(PKG_ROOT.parents) > 5 else Path("/nonexistent"),
    ]
    for p in cands:
        if (p / "xring_vpu_enc_session.h").is_file():
            return p.resolve()
    return None


XRING_VPU_INC = resolve_xring_vpu_inc()
OSS_HDR_FLAGS = (
    [
        "-DDIJUN_VPU_WITH_XRING_HEADERS=1",
        "-I", str(XRING_VPU_INC),
        f"-ffile-prefix-map={XRING_VPU_INC}=/xring_vpu_inc",
    ]
    if XRING_VPU_INC else []
)

REQUIRED_OMX_EXPORTS = {
    "OMX_Init",
    "OMX_Deinit",
    "OMX_ComponentNameEnum",
    "OMX_GetHandle",
    "OMX_FreeHandle",
    "OMX_GetComponentsOfRole",
    "OMX_GetRolesOfComponent",
    "OMX_SetupTunnel",
    "OMX_GetContentPipe",
    "dijun_vpu_omx_pop_rpu",
    "__cfi_check",
}

REQUIRED_VDI_EXPORTS = REQUIRED_OMX_EXPORTS | {
    "GetCodecJpegHwi",
    "dijun_vpu_set_socket_override",
    "dijun_vpu_set_mode_file_override",
    "dijun_vpu_hw_decode_enabled",
    "dijun_vpu_hw_encode_enabled",
    "dijun_vpu_client_connect",
    "dijun_vpu_client_close",
    "dijun_vpu_client_probe",
    "dijun_vpu_client_alloc_dmabuf",
    "dijun_vpu_client_create_session",
    "dijun_vpu_client_process_frame",
    "dijun_vpu_client_flush_session",
    "dijun_vpu_client_drain_eos",
    "dijun_vpu_client_destroy_session",
    "dijun_vpu_probe_host",
    "dijun_vpu_client_query_caps",
    "dijun_vpu_client_create_session_v2",
    "dijun_vpu_client_reg_out_buf",
    "dijun_vpu_client_return_out_buf",
    "dijun_vpu_client_unreg_out_pool",
    "dijun_vpu_client_process_frame_v2",
    "dijun_vpu_client_drain_eos_v2",
    "dijun_vpu_unpack_p010_msb_to_u16",
    "dijun_vpu_vdi_get_engine_status",
    "dijun_vpu_vdi_still_jpeg_decode",
    "dijun_vpu_vdi_still_jpeg_encode",
    "dijun_vpu_vdi_still_heif_decode",
    "dijun_vpu_vdi_still_heif_encode",
    "dijun_vpu_vdi_still_free",
}

FORBIDDEN_IPC_SYMS = {
    "socket", "socketpair", "sendmsg", "recvmsg", "sendto", "recvfrom",
    "connect", "bind", "listen", "accept", "accept4", "getsockopt", "setsockopt",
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
        if p.is_symlink() or p.is_file() or p.is_socket():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    d.rmdir()


def sanitize_log_text(s: str) -> str:
    return s.replace(str(BASE), "$WORKSPACE").replace(str(HOME), "$HOME")


def run_cmd(cmd: list[str], log_lines: list[str], env: dict[str, str] | None = None, record_stdout: bool = True) -> str:
    log_lines.append(sanitize_log_text("$ " + " ".join(cmd)))
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env or DET_ENV)
    if p.stdout and (record_stdout or p.returncode != 0):
        log_lines.append(sanitize_log_text(p.stdout.rstrip("\n")))
    if p.returncode != 0:
        print("\n".join(log_lines[-80:]), file=sys.stderr)
        raise RuntimeError(f"Command failed ({p.returncode}): {sanitize_log_text(' '.join(cmd))}")
    return p.stdout


def audit_tu_clean(
    obj: Path, label: str, allow_exit: bool, check_zero_socket: bool,
    log_lines: list[str], allow_chmod: bool = False
) -> None:
    syms = run_cmd([str(READELF), "-s", "-W", str(obj)], log_lines, record_stdout=False)
    bad_und = {"abort", "__assert_fail", "__assert2"}
    if not allow_chmod:
        bad_und |= {"fchmod", "fchmodat", "chmod", "fchown", "chown"}
    if not allow_exit:
        bad_und |= {"exit", "_Exit"}
    if check_zero_socket:
        bad_und |= FORBIDDEN_IPC_SYMS

    for ln in syms.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[6] == "UND":
            sym = parts[7].split("@")[0]
            if sym in bad_und:
                raise AssertionError(f"Forbidden UND symbol '{sym}' in {label}")
    assert "__emutls" not in syms, f"Forbidden emutls in {label}"
    dis = run_cmd([str(OBJDUMP), "-d", str(obj)], log_lines, record_stdout=False)
    assert not re.search(r"\bauti[ab]1716\b", dis), f"Forbidden autia1716 in {label}"


def build_round(round_tag: str, log_lines: list[str]) -> tuple[Path, dict[str, Path]]:
    tdir = Path(tempfile.mkdtemp(prefix=f"w44_vpu_v2_{round_tag}_"))
    obj_dir = tdir / "obj"
    out_dir = tdir / "out"
    obj_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    prefix_flags = [
        f"-ffile-prefix-map={tdir}=/w44_vpu_v2_build",
        f"-ffile-prefix-map={PKG_ROOT}=/w44_vpu_v2_src",
        "-fno-ident",
        "-g0",
    ]

    # 1. Layer A: Bionic ARM64 `libdijun_vpu_hw_core.a` (ZERO socket/IPC symbols!)
    hw_core_cflags = [
        "-mbranch-protection=standard",
        "-I", str(SRC_DIR / "vpu_hw_core"),
        "-I", str(SRC_DIR / "vpu_oss_bridge"),
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fno-emulated-tls", "-fPIC", "-ffunction-sections", "-fdata-sections",
    ] + OSS_HDR_FLAGS + prefix_flags

    hw_objs: list[Path] = []
    for fn in HW_CORE_SRCS:
        src = SRC_DIR / "vpu_hw_core" / fn
        obj = obj_dir / f"{fn}.o"
        run_cmd([str(BIONIC_CC)] + hw_core_cflags + ["-c", str(src), "-o", str(obj)], log_lines)
        audit_tu_clean(obj, f"vpu_hw_core/{fn}", allow_exit=False, check_zero_socket=True, log_lines=log_lines)
        hw_objs.append(obj)

    o_oss_bionic = obj_dir / "dijun_vpu_oss_bridge_bionic.o"
    run_cmd([str(BIONIC_CC)] + hw_core_cflags + ["-c", str(OSS_BRIDGE_C), "-o", str(o_oss_bionic)], log_lines)
    audit_tu_clean(o_oss_bionic, "vpu_oss_bridge/dijun_vpu_oss_bridge.c", allow_exit=False, check_zero_socket=True, log_lines=log_lines)
    hw_objs.append(o_oss_bionic)

    ar_hw_core = out_dir / "libdijun_vpu_hw_core.a"
    run_cmd([str(LLVM_AR), "rcsD", str(ar_hw_core)] + [str(o) for o in hw_objs], log_lines)

    # 2. Layer B: Sidecar Bionic ARM64 PIE `dijun_vpu_bridge`
    o_ipc = obj_dir / "dijun_vpu_ipc_server.o"
    bin_br = out_dir / "dijun_vpu_bridge"
    run_cmd(
        [
            str(BIONIC_CC),
            "-mbranch-protection=standard",
            "-I", str(SRC_DIR / "vpu_hw_core"),
            "-I", str(SRC_DIR / "vpu_ipc"),
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fno-emulated-tls", "-fPIE", "-ffunction-sections", "-fdata-sections",
        ] + prefix_flags + ["-c", str(SRC_DIR / "vpu_ipc/dijun_vpu_ipc_server.c"), "-o", str(o_ipc)],
        log_lines,
    )
    audit_tu_clean(o_ipc, "vpu_ipc/dijun_vpu_ipc_server.c", allow_exit=False, check_zero_socket=False, log_lines=log_lines)

    run_cmd(
        [
            str(BIONIC_CC),
            "-pie",
            "-mbranch-protection=standard",
            "-Wl,-z,force-bti",
            "-Wl,-z,relro",
            "-Wl,-z,now",
            "-Wl,-z,noexecstack",
            "-Wl,--gc-sections",
            "-Wl,--build-id=none",
            str(o_ipc), str(ar_hw_core), "-ldl", "-o", str(bin_br),
        ],
        log_lines,
    )

    # 3. Layer C: OHOS Musl ARM64 `libOMX_Core.z.so`, `libdijun_vpu_codec_vdi.z.so`, `vpu_codec_probe`
    ohos_vpu_cflags = [
        "--target=aarch64-linux-ohos",
        "-D__OHOS__=1",
        "-mbranch-protection=pac-ret+b-key+bti",
        "-nostdinc",
        "-isystem", str(MUSL_INC),
        "-isystem", str(OHOS_CLANG_INC),
        "-I", str(SRC_DIR / "vpu_hw_core"),
        "-I", str(SRC_DIR / "vpu_ipc"),
        "-I", str(SRC_DIR / "codec_vdi"),
        "-I", str(SRC_DIR / "vpu_oss_bridge"),
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fno-emulated-tls", "-fPIC", "-ffunction-sections", "-fdata-sections",
    ] + OSS_HDR_FLAGS + prefix_flags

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

    vdi_c = SRC_DIR / "codec_vdi/dijun_vpu_codec_vdi.c"
    omx_c = SRC_DIR / "codec_vdi/libomx_core_vpu.c"
    prb_c = SRC_DIR / "codec_vdi/vpu_codec_probe.c"
    crt_c = PKG_ROOT.parent / "common/ohos_crt_start.c"

    o_vdi = obj_dir / "dijun_vpu_codec_vdi.o"
    o_omx = obj_dir / "libomx_core_vpu.o"
    o_prb = obj_dir / "vpu_codec_probe.o"
    o_crt = obj_dir / "ohos_crt_start.o"
    o_oss = obj_dir / "dijun_vpu_oss_bridge_ohos.o"

    for s, o, allow_ex in [
        (vdi_c, o_vdi, False),
        (omx_c, o_omx, False),
        (prb_c, o_prb, False),
        (crt_c, o_crt, True),
        (OSS_BRIDGE_C, o_oss, False),
    ]:
        run_cmd([str(OHOS_CC)] + ohos_vpu_cflags + ["-c", str(s), "-o", str(o)], log_lines)
        audit_tu_clean(o, f"codec_vdi/{s.name}", allow_exit=allow_ex, check_zero_socket=False, log_lines=log_lines)

    so_vdi = out_dir / "libdijun_vpu_codec_vdi.z.so"
    run_cmd(
        [str(OHOS_CC)] + ohos_ldflags + [
            "-shared",
            "-Wl,-soname,libdijun_vpu_codec_vdi.z.so",
            f"-Wl,--version-script={SRC_DIR / 'codec_vdi/vpu_codec_vdi.map'}",
            str(o_vdi), str(o_omx), str(o_oss), str(HMOS_MUSL_SO), str(OHOS_BUILTINS),
            "-o", str(so_vdi),
        ],
        log_lines,
    )

    so_omx = out_dir / "libOMX_Core.z.so"
    run_cmd(
        [str(OHOS_CC)] + ohos_ldflags + [
            "-shared",
            "-Wl,-soname,libOMX_Core.z.so",
            f"-Wl,--version-script={SRC_DIR / 'codec_vdi/omx_core.map'}",
            str(o_vdi), str(o_omx), str(o_oss), str(HMOS_MUSL_SO), str(OHOS_BUILTINS),
            "-o", str(so_omx),
        ],
        log_lines,
    )

    bin_prb = out_dir / "vpu_codec_probe"
    run_cmd(
        [str(OHOS_CC)] + ohos_ldflags + [
            "-pie",
            "-Wl,-e,_start",
            "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
            str(o_crt), str(o_vdi), str(o_prb), str(o_oss), str(HMOS_MUSL_SO), str(OHOS_BUILTINS),
            "-o", str(bin_prb),
        ],
        log_lines,
    )

    # 4. Sidecar Static ARM64 Supervisor `dijun_sidecar_init` (single source of truth: bsp/sidecar-init)
    sc_src = Path(os.environ.get("PAEONIA_CORE_DIR", "").strip() or os.environ.get("UNIOHOS_CORE_DIR", "").strip() or str(PKG_ROOT.parents[3] / "PaeoniaOS/core")) / "sidecar-runtime"
    cam_src = PKG_ROOT.parent / "camera-daemon/src"
    bin_sc = out_dir / "dijun_sidecar_init"
    sc_objs: list[Path] = []
    sc_units = [
        (sc_src / "dijun_sidecar_init.c", "sidecar_init/dijun_sidecar_init.c"),
        (sc_src / "dijun_sidecar_mounts.c", "sidecar_init/dijun_sidecar_mounts.c"),
        (sc_src / "dijun_prop_area.c", "sidecar_init/dijun_prop_area.c"),
        (cam_src / "cam_provider_sidecar_ctrl.c", "camera-daemon/src/cam_provider_sidecar_ctrl.c"),
    ]
    for src_path, label in sc_units:
        obj = obj_dir / f"{src_path.name}.o"
        run_cmd(
            [
                str(BIONIC_CC), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-mbranch-protection=standard", "-fno-emulated-tls",
                f"-I{sc_src / 'include'}", f"-I{sc_src}", f"-I{cam_src}",
            ] + prefix_flags + ["-c", str(src_path), "-o", str(obj)],
            log_lines,
        )
        audit_tu_clean(
            obj, label, allow_exit=False,
            check_zero_socket=False, log_lines=log_lines, allow_chmod=True,
        )
        sc_objs.append(obj)

    run_cmd(
        [
            str(BIONIC_CC), "-static",
            "-mbranch-protection=standard",
            "-Wl,-z,relro,-z,now,-z,noexecstack",
            "-Wl,--build-id=sha1",
        ] + [str(o) for o in sc_objs] + ["-o", str(bin_sc)],
        log_lines,
    )
    run_cmd([str(LLVM_STRIP), "--strip-unneeded", str(bin_sc)], log_lines)

    return tdir, {
        "libdijun_vpu_hw_core.a": ar_hw_core,
        "dijun_vpu_bridge": bin_br,
        "libOMX_Core.z.so": so_omx,
        "libdijun_vpu_codec_vdi.z.so": so_vdi,
        "vpu_codec_probe": bin_prb,
        "dijun_sidecar_init": bin_sc,
    }


def audit_hw_core_archive(path: Path, log_lines: list[str]) -> dict:
    nm_out = run_cmd([str(LLVM_NM), "-A", str(path)], log_lines, record_stdout=False)
    dis = run_cmd([str(OBJDUMP), "-d", str(path)], log_lines, record_stdout=False)
    raw = path.read_bytes()

    assert b"/dev/dri" not in raw, "libdijun_vpu_hw_core.a: forbidden /dev/dri reference!"
    assert "__emutls" not in nm_out, "libdijun_vpu_hw_core.a: forbidden __emutls!"
    assert not re.search(r"\bauti[ab]1716\b", dis), "libdijun_vpu_hw_core.a: forbidden autia1716!"

    for ln in nm_out.splitlines():
        parts = ln.split()
        if len(parts) >= 2:
            sym = parts[-1].split("@")[0]
            if sym in FORBIDDEN_IPC_SYMS:
                raise AssertionError(f"libdijun_vpu_hw_core.a: forbidden IPC/socket symbol '{sym}'!")
            if sym in ("abort", "__assert_fail", "__assert2", "exit", "_Exit", "fchmod", "chmod"):
                raise AssertionError(f"libdijun_vpu_hw_core.a: forbidden symbol '{sym}'!")

    bti_n = len(re.findall(r"\bbti\b", dis))
    pac_n = len(re.findall(r"\bpac(?:iasp|ibsp|ia|ib)\b", dis))
    assert bti_n > 0 and pac_n > 0
    av1_154_n = len(re.findall(r"\bstr\s+w\d+,\s*\[x\d+,\s*#0x154\]", dis))
    assert av1_154_n > 0, "libdijun_vpu_hw_core.a: missing W44-R7 AV1 frame_len store str w*, [x*, #0x154]!"

    info = {
        "name": "libdijun_vpu_hw_core.a",
        "size": path.stat().st_size,
        "sha256": sha256_file(path),
        "bti_count": bti_n,
        "pac_count": pac_n,
        "av1_0x154_stores": av1_154_n,
        "socket_ipc_symbols": 0,
        "dri_refs": 0,
        "abort_assert_exit": 0,
        "fchmod_chmod": 0,
        "emutls": 0,
    }
    log_lines.append(f"HW_CORE_ARCHIVE_GATE_PASS {json.dumps(info, sort_keys=True)}")
    return info


def audit_target_elf(name: str, path: Path, log_lines: list[str]) -> dict:
    if name.endswith(".a"):
        return audit_hw_core_archive(path, log_lines)

    out = run_cmd([str(READELF), "-h", "-l", "-d", "-n", "--dyn-syms", "-Ws", str(path)], log_lines, record_stdout=False)
    dis = run_cmd([str(OBJDUMP), "-d", str(path)], log_lines, record_stdout=False)
    raw_bytes = path.read_bytes()

    is_static = (name == "dijun_sidecar_init")
    is_bionic = (name == "dijun_vpu_bridge")

    assert "AArch64" in out, f"{name}: not AArch64"
    assert "PAC_PLT" not in out, f"{name}: forbidden AARCH64_PAC_PLT!"
    assert "TEXTREL" not in out, f"{name}: forbidden DT_TEXTREL/DF_TEXTREL!"
    if not is_static:
        assert not re.search(r"\bauti[ab]1716\b", dis), f"{name}: forbidden autia1716/autib1716!"
        assert b"/dev/dri" not in raw_bytes, f"{name}: forbidden /dev/dri reference!"
    if is_bionic:
        assert re.search(r"NT_ANDROID_TYPE_IDENT\s+description data:\s*23 00 00 00\b", out), (
            f"{name}: missing Android API 35 (0x23) NT_ANDROID_TYPE_IDENT note!"
        )
    assert "GNU_RELRO" in out, f"{name}: missing GNU_RELRO"
    rwx_segs = 0
    for ln in out.splitlines():
        if "GNU_STACK" in ln and "RWE" in ln:
            raise AssertionError(f"{name}: executable stack")
        if re.search(r"^\s*LOAD\b.*\bRWE\b", ln):
            rwx_segs += 1
    assert rwx_segs == 0, f"{name}: forbidden RWX LOAD segment ({rwx_segs})!"
    assert "__emutls" not in out, f"{name}: forbidden emutls"

    needed: list[str] = []
    cfi_addr = None
    if not is_static:
        assert re.search(r"aarch64 feature:.*BTI.*PAC|aarch64 feature:.*PAC.*BTI", out, re.I), f"{name}: missing PAC+BTI"
        assert "BIND_NOW" in out, f"{name}: missing BIND_NOW"
        assert not re.search(r"\b(fchmod|fchmodat|chmod|fchown|chown)\b", out), f"{name}: forbidden chmod/fchmod"
        dyn_part = out.split("Symbol table '.symtab'")[0]
        assert not re.search(r"\b(abort|__assert_fail|__assert2)\b", dyn_part), f"{name}: forbidden abort/assert"
        if name in ("libOMX_Core.z.so", "libdijun_vpu_codec_vdi.z.so", "dijun_vpu_bridge"):
            assert not re.search(r"\sUND\s+exit\b", dyn_part), f"{name}: forbidden UND exit"
        needed = sorted(set(re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", out)))
        allowed = {"libc.so", "libdl.so"} if is_bionic else {"libc.so"}
        assert needed and set(needed).issubset(allowed), f"{name}: impure DT_NEEDED={needed}"

        exported_syms = set(
            re.findall(r"[0-9a-fA-F]{16}\s+\d+\s+(?:FUNC|OBJECT)\s+GLOBAL\s+DEFAULT\s+\d+\s+([A-Za-z0-9_]+)\b", dyn_part)
        )
        if name in ("libOMX_Core.z.so", "libdijun_vpu_codec_vdi.z.so"):
            m = re.search(r"([0-9a-fA-F]{16})\s+\d+\s+FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+__cfi_check\b", dyn_part)
            assert m and (int(m.group(1), 16) & 0xFFF) == 0, f"{name}: missing 4K-aligned __cfi_check"
            cfi_addr = hex(int(m.group(1), 16))
            req = REQUIRED_OMX_EXPORTS if name == "libOMX_Core.z.so" else REQUIRED_VDI_EXPORTS
            missing = sorted(req - exported_syms)
            assert not missing, f"{name}: missing required exports: {missing}"

    bti_n = len(re.findall(r"\bbti\b", dis))
    pac_n = len(re.findall(r"\bpac(?:iasp|ibsp|ia|ib)\b", dis))
    assert bti_n > 0 and pac_n > 0, f"{name}: missing BTI/PAC instructions"
    av1_154_n = 0
    if is_bionic:
        av1_154_n = len(re.findall(r"\bstr\s+w\d+,\s*\[x\d+,\s*#0x154\]", dis))
        assert av1_154_n > 0, f"{name}: missing W44-R7 AV1 frame_len store str w*, [x*, #0x154]!"

    build_tags = []
    for tag in (
        b"dijun-omx-core-w44-v2-20261127",
        b"dijun-omx-core-w44-v2-r7-20261127",
        b"dijun-omx-core-w48-p2-20261128",
        b"dijun-vpu-vdi-w44-v2-20261127",
        b"dijun-vpu-probe-w44-v2-20261127",
        b"dijun-vpu-probe-w44-v2-r7-20261127",
        b"dijun-vpu-probe-w48-p2-20261128",
        b"dijun-vpu-bridge-w44-v2-20261127",
        b"dijun-vpu-bridge-w44-v2-r7-20261127",
        b"dijun-vpu-bridge-w48-p2-20261128",
        b"dijun-sidecar-init-20261126-wave4.3",
    ):
        if tag in raw_bytes:
            build_tags.append(tag.decode("ascii"))
    assert build_tags, f"{name}: missing W48/W44/W43 build tag!"
    if is_bionic:
        assert "dijun-vpu-bridge-w44-v2-r7-20261127" in build_tags, f"{name}: missing R7 build tag!"
        assert "dijun-vpu-bridge-w48-p2-20261128" in build_tags, f"{name}: missing W48-P2 build tag!"
    if name in ("libOMX_Core.z.so", "libdijun_vpu_codec_vdi.z.so"):
        assert "dijun-omx-core-w44-v2-r7-20261127" in build_tags, f"{name}: missing OMX R7 build tag!"
        assert "dijun-omx-core-w48-p2-20261128" in build_tags, f"{name}: missing OMX W48-P2 build tag!"
    if name == "vpu_codec_probe":
        assert "dijun-vpu-probe-w44-v2-r7-20261127" in build_tags, f"{name}: missing probe R7 build tag!"
        assert "dijun-vpu-probe-w48-p2-20261128" in build_tags, f"{name}: missing probe W48-P2 build tag!"

    info = {
        "name": name,
        "size": path.stat().st_size,
        "sha256": sha256_file(path),
        "bti_count": bti_n,
        "pac_count": pac_n,
        "av1_0x154_stores": av1_154_n if is_bionic else None,
        "pac_plt": 0,
        "textrel": 0,
        "rwx_load": rwx_segs,
        "android_api_level": 35 if is_bionic else None,
        "autia1716": 0 if not is_static else "0_in_user_TUs",
        "emutls": 0,
        "fchmod": 0 if not is_static else "n/a_static_sidecar_init",
        "abort": 0,
        "dri_refs": 0 if not is_static else "bpf_redline_guard_only",
        "dt_needed": needed,
        "cfi_check": cfi_addr,
        "build_tags": build_tags,
    }
    log_lines.append(f"ELF_GATE_PASS {json.dumps(info, sort_keys=True)}")
    return info


def run_probe_against_mock_server(
    srv_bin: str, prb_bin: str, omx_so: str, modes: list[str],
    log_lines: list[str], env: dict[str, str], tag: str
) -> None:
    td = Path(tempfile.mkdtemp(prefix="s_"))
    sock_path = str(td / "v.s")
    ready_file = td / "r"
    proc = subprocess.Popen(
        [srv_bin, "--serve-only", sock_path, str(ready_file)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env,
    )
    try:
        for _ in range(100):
            if ready_file.exists():
                break
            if proc.poll() is not None:
                out, _ = proc.communicate()
                raise RuntimeError(f"Mock server exited early ({proc.returncode}): {out}")
            time.sleep(0.05)
        assert ready_file.exists(), "Mock server did not signal READY"

        for m in modes:
            out = run_cmd(
                [prb_bin, f"--mode={m}", f"--socket={sock_path}", f"--omx-so={omx_so}"],
                log_lines, env=env,
            )
            if m != "probe":
                assert "PASS" in out, f"[{tag}] vpu_codec_probe --mode={m} missing PASS:\n{out}"
            else:
                assert "hw_vdec=1" in out and "zc=1" in out and "dpb=34" in out, \
                    f"[{tag}] probe missing hw_vdec=1 zc=1 dpb=34: {out}"
    finally:
        proc.send_signal(signal.SIGTERM)
        srv_out, _ = proc.communicate(timeout=15)
        if srv_out:
            log_lines.append(f"[{tag} mock_server] {srv_out.strip()}")
        clean_dir_tree(td)
    if proc.returncode != 0:
        raise RuntimeError(f"[{tag}] Mock server failed invariant check rc={proc.returncode}")


def run_host_sanitizers(asan_log: list[str], tsan_log: list[str]) -> None:
    tdir = Path(tempfile.mkdtemp(prefix="w44_vpu_v2_host_san_"))
    try:
        hw_c_files = [str(SRC_DIR / "vpu_hw_core" / fn) for fn in HW_CORE_SRCS] + [str(OSS_BRIDGE_C)]
        ipc_c = str(SRC_DIR / "vpu_ipc/dijun_vpu_ipc_server.c")
        vdi_c = str(SRC_DIR / "codec_vdi/dijun_vpu_codec_vdi.c")
        omx_c = str(SRC_DIR / "codec_vdi/libomx_core_vpu.c")
        prb_c = str(SRC_DIR / "codec_vdi/vpu_codec_probe.c")
        suite_c = str(PKG_ROOT / "tests/test_w44_vpu_v2_suite.c")
        vc8000e_c = str(PKG_ROOT / "tests/test_postw48_vc8000e_4scenarios.c")
        w49b_c = str(PKG_ROOT / "tests/test_w49b_t2_vpu_hdr_suite.c")
        mod03_c = str(PKG_ROOT / "tests/test_mod03_vpu_contract.c")
        t6_c = str(PKG_ROOT / "tests/test_b000041_t6_vpu_bili_reschg_and_avc.c")
        wd_test_c = str(PKG_ROOT / "tests/test_w44_sidecar_vpu_watchdog.c")
        sc_src = Path(os.environ.get("PAEONIA_CORE_DIR", "").strip() or os.environ.get("UNIOHOS_CORE_DIR", "").strip() or str(PKG_ROOT.parents[3] / "PaeoniaOS/core")) / "sidecar-runtime"

        vpu_inc = [
            "-I", str(SRC_DIR / "vpu_hw_core"),
            "-I", str(SRC_DIR / "vpu_ipc"),
            "-I", str(SRC_DIR / "codec_vdi"),
            "-I", str(SRC_DIR / "vpu_oss_bridge"),
            "-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-pthread",
        ] + OSS_HDR_FLAGS

        # ---- 0. Normal (-O2 unsanitized) Host Suite + Probe + Watchdog ----
        norm_inc = [
            "-I", str(SRC_DIR / "vpu_hw_core"),
            "-I", str(SRC_DIR / "vpu_ipc"),
            "-I", str(SRC_DIR / "codec_vdi"),
            "-I", str(SRC_DIR / "vpu_oss_bridge"),
            "-std=c11", "-O2",
            "-Wall", "-Wextra", "-Werror", "-pthread",
        ] + OSS_HDR_FLAGS
        norm_so = str(tdir / "libOMX_Core_norm.so")
        norm_suite = str(tdir / "test_w44_vpu_v2_suite_norm")
        norm_vc8000e = str(tdir / "test_postw48_vc8000e_4scenarios_norm")
        norm_w49b = str(tdir / "test_w49b_t2_vpu_hdr_suite_norm")
        norm_mod03 = str(tdir / "test_mod03_vpu_contract_norm")
        norm_t6 = str(tdir / "test_b000041_t6_vpu_bili_reschg_and_avc_norm")
        norm_prb = str(tdir / "vpu_codec_probe_norm")
        norm_wd = str(tdir / "test_w44_sidecar_vpu_watchdog_norm")
        host_br = str(tdir / "dijun_vpu_bridge_host")

        run_cmd([HOST_CC] + norm_inc + ["-fPIC", "-shared", vdi_c, omx_c, str(OSS_BRIDGE_C), "-ldl", "-o", norm_so], asan_log)
        run_cmd([HOST_CC] + norm_inc + hw_c_files + [vdi_c, suite_c, "-ldl", "-lm", "-o", norm_suite], asan_log)
        run_cmd([HOST_CC] + norm_inc + ["-Wno-unused-function"] + hw_c_files + [vdi_c, vc8000e_c, "-ldl", "-lm", "-o", norm_vc8000e], asan_log)
        run_cmd([HOST_CC] + norm_inc + ["-Wno-unused-function"] + hw_c_files + [vdi_c, w49b_c, "-ldl", "-lm", "-o", norm_w49b], asan_log)
        run_cmd([HOST_CC] + norm_inc + ["-Wno-unused-function"] + hw_c_files + [vdi_c, mod03_c, "-ldl", "-lm", "-o", norm_mod03], asan_log)
        run_cmd([HOST_CC] + norm_inc + ["-Wno-unused-function"] + hw_c_files + [vdi_c, t6_c, "-ldl", "-lm", "-o", norm_t6], asan_log)
        run_cmd([HOST_CC] + norm_inc + [vdi_c, prb_c, str(OSS_BRIDGE_C), "-ldl", "-lm", "-o", norm_prb], asan_log)
        run_cmd([HOST_CC] + vpu_inc + hw_c_files + [ipc_c, "-ldl", "-o", host_br], asan_log)
        run_cmd(
            [
                HOST_CC, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                f"-I{sc_src / 'include'}",
                wd_test_c, str(sc_src / "dijun_sidecar_mounts.c"),
                "-o", norm_wd,
            ],
            asan_log,
        )
        run_cmd([norm_suite, norm_so], asan_log, env=DET_ENV)
        run_cmd([norm_vc8000e, norm_so], asan_log, env=DET_ENV)
        run_cmd([norm_w49b, norm_so], asan_log, env=DET_ENV)
        run_cmd([norm_mod03, norm_so], asan_log, env=DET_ENV)
        run_cmd([norm_t6, norm_so], asan_log, env=DET_ENV)
        run_probe_against_mock_server(
            norm_suite, norm_prb, norm_so,
            ["probe", "disconnected_fallback", "surface_alloc_preset", "zerocopy_dec", "venc_4k60", "av1_dec", "dec_8k", "cb1_rpu", "all"],
            asan_log, DET_ENV, "normal",
        )
        run_cmd([norm_wd, str(sc_src / "dijun_sidecar_init.c"), host_br], asan_log, env=DET_ENV)

        # ---- 1. ASan + UBSan + LSan ----
        env_a = {
            **DET_ENV,
            "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
            "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
        }

        asan_so = str(tdir / "libOMX_Core_asan.so")
        asan_suite = str(tdir / "test_w44_vpu_v2_suite_asan")
        asan_vc8000e = str(tdir / "test_postw48_vc8000e_4scenarios_asan")
        asan_w49b = str(tdir / "test_w49b_t2_vpu_hdr_suite_asan")
        asan_mod03 = str(tdir / "test_mod03_vpu_contract_asan")
        asan_t6 = str(tdir / "test_b000041_t6_vpu_bili_reschg_and_avc_asan")
        asan_prb = str(tdir / "vpu_codec_probe_asan")

        run_cmd([HOST_CC] + vpu_inc + ["-fPIC", "-shared", "-fsanitize=address,undefined", vdi_c, omx_c, str(OSS_BRIDGE_C), "-ldl", "-o", asan_so], asan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-fsanitize=address,undefined,leak"] + hw_c_files + [vdi_c, suite_c, "-ldl", "-lm", "-o", asan_suite], asan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-Wno-unused-function", "-fsanitize=address,undefined,leak"] + hw_c_files + [vdi_c, vc8000e_c, "-ldl", "-lm", "-o", asan_vc8000e], asan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-Wno-unused-function", "-fsanitize=address,undefined,leak"] + hw_c_files + [vdi_c, w49b_c, "-ldl", "-lm", "-o", asan_w49b], asan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-Wno-unused-function", "-fsanitize=address,undefined,leak"] + hw_c_files + [vdi_c, mod03_c, "-ldl", "-lm", "-o", asan_mod03], asan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-Wno-unused-function", "-fsanitize=address,undefined,leak"] + hw_c_files + [vdi_c, t6_c, "-ldl", "-lm", "-o", asan_t6], asan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-fsanitize=address,undefined,leak", vdi_c, prb_c, str(OSS_BRIDGE_C), "-ldl", "-lm", "-o", asan_prb], asan_log)

        # 1a. Full W44 VPU V2 + Post-W48 VC8000E 4-Scenario + W49B-T2 HDR + MOD03 ASan+UBSan+LSan suites
        run_cmd([asan_suite, asan_so], asan_log, env=env_a)
        run_cmd([asan_vc8000e, asan_so], asan_log, env=env_a)
        run_cmd([asan_w49b, asan_so], asan_log, env=env_a)
        run_cmd([asan_mod03, asan_so], asan_log, env=env_a)
        run_cmd([asan_t6, asan_so], asan_log, env=env_a)

        # 1b. Offline probe checks (disconnected_fallback 7/7 PASS; av1_dec offline MUST FAIL with 0x80001000; invalid_mode rc=2)
        out_disc = run_cmd([asan_prb, "--mode=disconnected_fallback", f"--omx-so={asan_so}"], asan_log, env=env_a)
        assert "PASS 7/7" in out_disc, f"disconnected_fallback failed: {out_disc}"

        p_fail = subprocess.run(
            [asan_prb, "--mode=av1_dec", "--socket=/tmp/w44_no_such_bridge.v1", f"--omx-so={asan_so}"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env_a,
        )
        asan_log.append(f"offline_av1_dec_must_fail rc={p_fail.returncode}: {p_fail.stdout.strip()}")
        assert p_fail.returncode != 0 and "0x80001000" in p_fail.stdout

        p_neg = subprocess.run(
            [asan_prb, "--mode=invalid_mode", f"--omx-so={asan_so}"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env_a,
        )
        assert p_neg.returncode == 2

        # 1c. Online probe checks (all W43 + V2 modes!) against live Mock Silicon server under ASan
        run_probe_against_mock_server(
            asan_suite, asan_prb, asan_so,
            [
                "probe", "disconnected_fallback", "surface_alloc_preset",
                "zerocopy_dec", "venc_4k60", "av1_dec", "dec_8k", "cb1_rpu", "all",
            ],
            asan_log, env_a, "asan",
        )

        # 1d. Watchdog live SIGSEGV recovery + Sidecar regressions
        t_wd = str(tdir / "test_w44_sidecar_vpu_watchdog_asan")
        run_cmd(
            [
                HOST_CC, "-std=c11", "-O1", "-g",
                "-fsanitize=address,undefined,leak", "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror",
                f"-I{sc_src / 'include'}",
                wd_test_c, str(sc_src / "dijun_sidecar_mounts.c"),
                "-o", t_wd,
            ],
            asan_log,
        )
        run_cmd([t_wd, str(sc_src / "dijun_sidecar_init.c"), host_br], asan_log, env=env_a)

        if (W33_SC / "tests/test_wave3_2_suite.c").exists() and (U6_DIR / "audio/out/libaudio_primary_impl_vendor.host.so").exists():
            t_w33 = str(tdir / "test_wave3_3_suite_asan")
            run_cmd(
                [
                    HOST_CC, "-std=c11", "-O1", "-g",
                    "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                    "-Wall", "-Wextra", "-Werror",
                    f"-I{sc_src / 'include'}",
                    f"-I{U6_DIR / 'audio/src/include'}",
                    f"-I{UNIOHOS_COMPAT_AUDIO_INC}",
                    str(W33_SC / "tests/test_wave3_2_suite.c"),
                    str(sc_src / "dijun_prop_area.c"),
                    str(sc_src / "dijun_sidecar_mounts.c"),
                    str(sc_src / "dijun_sidecar_bridge.c"),
                    str(PKG_ROOT.parent / "audio-bt-dac/sidecar-audio-bridge/xr_audio_backend.c"),
                    "-lpthread", "-ldl", "-lm", "-o", t_w33,
                ],
                asan_log,
            )
            run_cmd(
                [t_w33, str(U6_DIR / "audio/out/libaudio_primary_impl_vendor.host.so"), str(sc_src / "dijun_sidecar_init.c")],
                asan_log, env=env_a,
            )

        # ---- 2. TSan (5-Lock Partial Order & 4 VDEC + 2 VENC 520-Frame Stress) ----
        env_t = {
            **DET_ENV,
            "TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1",
        }
        tsan_so = str(tdir / "libOMX_Core_tsan.so")
        tsan_suite = str(tdir / "test_w44_vpu_v2_suite_tsan")
        tsan_vc8000e = str(tdir / "test_postw48_vc8000e_4scenarios_tsan")
        tsan_w49b = str(tdir / "test_w49b_t2_vpu_hdr_suite_tsan")
        tsan_mod03 = str(tdir / "test_mod03_vpu_contract_tsan")
        tsan_t6 = str(tdir / "test_b000041_t6_vpu_bili_reschg_and_avc_tsan")
        tsan_prb = str(tdir / "vpu_codec_probe_tsan")

        run_cmd([HOST_CC] + vpu_inc + ["-fPIC", "-shared", "-fsanitize=thread", vdi_c, omx_c, str(OSS_BRIDGE_C), "-ldl", "-o", tsan_so], tsan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-fPIE", "-pie", "-fsanitize=thread"] + hw_c_files + [vdi_c, suite_c, "-ldl", "-lm", "-o", tsan_suite], tsan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-Wno-unused-function", "-fPIE", "-pie", "-fsanitize=thread"] + hw_c_files + [vdi_c, vc8000e_c, "-ldl", "-lm", "-o", tsan_vc8000e], tsan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-Wno-unused-function", "-fPIE", "-pie", "-fsanitize=thread"] + hw_c_files + [vdi_c, w49b_c, "-ldl", "-lm", "-o", tsan_w49b], tsan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-Wno-unused-function", "-fPIE", "-pie", "-fsanitize=thread"] + hw_c_files + [vdi_c, mod03_c, "-ldl", "-lm", "-o", tsan_mod03], tsan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-Wno-unused-function", "-fPIE", "-pie", "-fsanitize=thread"] + hw_c_files + [vdi_c, t6_c, "-ldl", "-lm", "-o", tsan_t6], tsan_log)
        run_cmd([HOST_CC] + vpu_inc + ["-fPIE", "-pie", "-fsanitize=thread", vdi_c, prb_c, str(OSS_BRIDGE_C), "-ldl", "-lm", "-o", tsan_prb], tsan_log)

        run_cmd([tsan_suite, tsan_so], tsan_log, env=env_t)
        run_cmd([tsan_vc8000e, tsan_so], tsan_log, env=env_t)
        run_cmd([tsan_w49b, tsan_so], tsan_log, env=env_t)
        run_cmd([tsan_mod03, tsan_so], tsan_log, env=env_t)
        run_cmd([tsan_t6, tsan_so], tsan_log, env=env_t)
        run_probe_against_mock_server(
            tsan_suite, tsan_prb, tsan_so,
            ["probe", "disconnected_fallback", "zerocopy_dec", "venc_4k60", "av1_dec", "cb1_rpu"],
            tsan_log, env_t, "tsan",
        )
    finally:
        clean_dir_tree(tdir)


def audit_scripts(log_lines: list[str]) -> None:
    forbidden_res = [
        (r"(^|[^A-Za-z0-9_])tr\s", "toybox-forbidden tr"),
        (r"(^|[^A-Za-z0-9_])awk\s", "toybox-forbidden awk"),
        (r"sed\s+-i", "toybox-forbidden sed -i"),
        (r"grep\b[^\n]*\\\|", "toybox-forbidden grep \\|"),
        (r"rm\s+-rf", "forbidden recursive-remove"),
    ]

    # Create a poisoned PATH directory where adb/hdc/fastboot/tr/awk immediately exit 99
    poison_dir = Path(tempfile.mkdtemp(prefix="w44_poison_path_"))
    try:
        for bad_bin in ("adb", "hdc", "fastboot", "tr", "awk"):
            bp = poison_dir / bad_bin
            bp.write_text("#!/bin/sh\necho POISONED_CMD_CALLED >&2\nexit 99\n", encoding="utf-8")
            bp.chmod(0o755)
        for sys_bin in ("sh", "echo", "cat", "grep", "sleep", "rm", "cp", "chmod"):
            real = shutil.which(sys_bin)
            if real:
                (poison_dir / sys_bin).symlink_to(real)

        dry_env = {
            **DET_ENV,
            "PATH": str(poison_dir),
            "FORCE_DRY_RUN": "1",
        }

        for rel, sub_args in [
            ("tools/hotbind_verify_w44_vpu_v2.sh", [["--dry-run"], ["--rollback"], ["--help"]]),
            ("tools/dijun_vpu_watchdog.sh", [["--once", "--dry-run"], ["--daemon", "--dry-run"], ["--help"]]),
        ]:
            sp = PKG_ROOT / rel
            sp.chmod(0o755)
            txt = sp.read_text(encoding="utf-8")
            code_only = "\n".join(ln for ln in txt.splitlines() if not ln.lstrip().startswith("#"))
            for pat, desc in forbidden_res:
                assert not re.search(pat, code_only), f"{rel}: contains {desc}"
            run_cmd(["sh", "-n", str(sp)], log_lines)
            for args in sub_args:
                out = run_cmd([str(poison_dir / "sh"), str(sp)] + args, log_lines, env=dry_env)
                if "--help" not in args:
                    assert "DRY_RUN" in out and "BRI=0" in out, f"{rel} {args}: missing DRY_RUN or BRI=0 guard"
            log_lines.append(f"SCRIPT_GATE_PASS {rel} sha256={sha256_file(sp)}")
    finally:
        clean_dir_tree(poison_dir)


def audit_codec_para(path: Path, log_lines: list[str]) -> None:
    txt = path.read_text(encoding="utf-8")
    assert "persist.multimedia.image.hardwaredecode.enabled=false" in txt
    assert "persist.multimedia.image.heifhardwaredecode.enabled=false" in txt
    assert "persist.multimedia.codec.hwdecode.enabled=true" in txt
    log_lines.append(f"CODEC_PARA_GATE_PASS sha256={sha256_file(path)}")


def audit_hygiene() -> dict:
    pyc = middot = pii = keys = rm_rf = 0
    dev_sn = bytes.fromhex("3032383541433230").decode() + "01A00540"
    pii_re = re.compile(rf"({dev_sn}|\b1[3-9]\d{{9}}\b)")
    key_re = re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY")
    rm_rf_token = "rm" + " -rf"
    text_exts = {".c", ".h", ".cpp", ".py", ".sh", ".md", ".json", ".para", ".map", ".txt"}

    for p in sorted(PKG_ROOT.rglob("*")):
        if not p.is_file():
            continue
        if p.suffix == ".pyc" or "__pycache__" in p.parts:
            pyc += 1
            continue
        if p.suffix in text_exts or p.name in ("SHA256SUMS",):
            try:
                txt = p.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if "\u00b7" in txt:
                middot += 1
            if pii_re.search(txt):
                pii += 1
            if key_re.search(txt):
                keys += 1
            if p.suffix == ".sh":
                code_lines = [ln for ln in txt.splitlines() if not ln.lstrip().startswith("#")]
                if any(rm_rf_token in ln for ln in code_lines):
                    rm_rf += 1
    return {"pyc": pyc, "middot": middot, "pii": pii, "keys": keys, "rm_rf": rm_rf}


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    build_log: list[str] = ["=== W48-P2 VPU HEVC Deterministic R1==R2 Build, ELF & Poisoned-PATH Script Gates ==="]
    asan_log: list[str] = ["=== W48-P2 VPU HEVC Host ASan+UBSan+LSan Suite ==="]
    tsan_log: list[str] = ["=== W48-P2 VPU HEVC Host TSan Suite ==="]

    t1 = t2 = None
    elf_reports: dict[str, dict] = {}
    try:
        t1, a1 = build_round("r1", build_log)
        t2, a2 = build_round("r2", build_log)

        exec_bins = {"vpu_codec_probe", "dijun_vpu_bridge", "dijun_sidecar_init"}
        for k in sorted(a1.keys()):
            h1, h2 = sha256_file(a1[k]), sha256_file(a2[k])
            if h1 != h2:
                raise AssertionError(f"R1!=R2 determinism failure on {k}: {h1} != {h2}")
            dst = OUT_DIR / k
            shutil.copyfile(a1[k], dst)
            dst.chmod(0o755 if k in exec_bins else 0o644)
            build_log.append(f"R1_EQ_R2_PASS {k} sha256={h1}")
            elf_reports[k] = audit_target_elf(k, dst, build_log)

        dst_para = OUT_DIR / "codec.para"
        shutil.copyfile(PKG_ROOT / "configs/codec.para", dst_para)
        dst_para.chmod(0o644)
        audit_codec_para(dst_para, build_log)

        audit_scripts(build_log)
        hcb_tool = PKG_ROOT / "tools/patch_hdf_default_hcb.py"
        if hcb_tool.is_file():
            out_hcb = run_cmd([sys.executable, "-B", str(hcb_tool), "--self-test"], build_log, env=DET_ENV)
            assert "HCB_PATCHER_SYNTHETIC_SELF_TEST=PASS" in out_hcb, f"HCB self-test failed: {out_hcb}"
        run_host_sanitizers(asan_log, tsan_log)

        hyg = audit_hygiene()
        build_log.append(f"HYGIENE_AUDIT {json.dumps(hyg, sort_keys=True)}")
        assert hyg == {"pyc": 0, "middot": 0, "pii": 0, "keys": 0, "rm_rf": 0}, f"Hygiene failure: {hyg}"

        (LOG_DIR / "build_and_elf_gates.log").write_text("\n".join(build_log) + "\n", encoding="utf-8")
        (LOG_DIR / "host_asan_ubsan.log").write_text("\n".join(asan_log) + "\n", encoding="utf-8")
        (LOG_DIR / "host_tsan.log").write_text("\n".join(tsan_log) + "\n", encoding="utf-8")
        (LOG_DIR / "elf_gate_summary.json").write_text(
            json.dumps({
                "task_id": "W48-P2-VPU-HEVC",
                "elfs": elf_reports,
                "codec_para_sha256": sha256_file(dst_para),
                "hygiene": hyg,
            }, indent=2) + "\n",
            encoding="utf-8",
        )

        print("ALL_W48_P2_VPU_HEVC_BUILD_ELF_SCRIPT_AND_SANITIZER_GATES_PASS")
        return 0
    finally:
        if t1:
            clean_dir_tree(t1)
        if t2:
            clean_dir_tree(t2)


if __name__ == "__main__":
    sys.exit(main())
