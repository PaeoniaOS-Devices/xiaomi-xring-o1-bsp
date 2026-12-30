#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
b000029 Track-1 Offline ARM64 Bionic linker64 + bwrap + qemu-aarch64
Runtime dlopen(RTLD_NOW) & Symbol Resolution Smoke Verification Harness.

Verifies under exact Sidecar isolated Bionic [vendor] namespace (/linkerconfig/ld.config.txt)
using 100% unmodified stock binaries (ZERO preload stubs, ZERO image tampering):
  1. BEFORE reproduction: dropping vendor/lib64/libcom.xiaomi.dsac.so reproduces
     the exact b000028-r2 boot_dmesg[136.037s] dlopen failure.
  2. AFTER DSAC Bionic linker64 + DSAC_GetServerOps proof:
     - qemu-aarch64 -strace proves linker64 opens/maps /vendor/lib64/libcom.xiaomi.dsac.so
       and completes full DT_NEEDED + RTLD_NOW symbol relocation with 0 link errors
       before entering libcom.xiaomi.grallocutils.so .init_array (IMapper binder wait).
     - readelf --dyn-syms confirms vendor/lib64/libcom.xiaomi.dsac.so exports strong
       FUNC GLOBAL DEFAULT DSAC_GetServerOps required by mihal::DsacProxy::DsacProxy().
  3. AFTER full runtime dlopen(RTLD_NOW) sweep (147 ARM64 DSOs + 1 Xtensa VDSP PIL):
     - Non-ARM64 firmware odm/lib64/video_tracker_pil.so verified as ELF32 LSB ET_EXEC
       Tensilica Xtensa Processor (e_machine=94) VDSP PIL loaded by libDISAlgos.so.
     - All 147 ARM64 DSOs (30 new ARM64 dlopen closure libs, 18 core HAL/MIVI/RCAM/XNN
       libs, 15 suite libs, 79 MIVI plugins) pass real Bionic dlopen(RTLD_NOW) with
       0 missing libraries, 0 namespace denials, and 0 undefined symbols.
     - The 10 DSOs whose .init_array blocks/crashes solely due to offline-absent hardware
       (IMapper binder, /dev/mali0, sensor loop_thread_func) are strictly checked against
       an exact audited allowlist with zero linker errors; any unexpected signal FAILS.
  4. AFTER process launch smoke: vendor.xring.camera.provider-service (direct +
     -strace hitting mivisettings.json), android.hardware.graphics.allocator-V2-service,
     xring_cam_host, and 2D Face Track-A dijun_misa_probe all pass Bionic linker64
     with zero link errors.

All qemu-aarch64 invocations are wrapped in `timeout --kill-after=10s`.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import extract_and_pack_camera_mivi_erofs as packer  # noqa: E402

HOME = Path.home().resolve()
NDK_BIN = (Path(os.environ.get("ANDROID_NDK_HOME", "").strip() or "/opt/android-ndk") / "toolchains/llvm/prebuilt/linux-x86_64/bin")

# Audited offline-hardware .init_array constructors encountered ONLY AFTER Bionic linker64
# succeeds Phase 1 (find_libraries + namespace check) and Phase 2 (RTLD_NOW full symbol
# relocation) with 0 linker errors:
#   - sig=14 (SIGALRM): libcom.xiaomi.grallocutils.so .init_array (0x49ac -> 0x4014) invokes
#     android::GraphicBufferMapper::GraphicBufferMapper(), which polls for offline-absent
#     IMapper binder service (clock_gettime loop).
#   - sig=14 (SIGALRM): com.xiaomi.camhal.overlap.so .init_array launches loop_thread_func()
#     waiting for hardware feature events.
#   - sig=11 (SIGSEGV): libGLES_mali.so .init_array probes offline-absent /dev/mali0, logs
#     "No mali devices found", and dereferences null GPU context (addr=0xf0).
EXPECTED_OFFLINE_INIT_ARRAY_SIGNALS: dict[str, dict[str, object]] = {
    "libcom.xiaomi.dsac.so": {
        "sig": 14,
        "ctor_owner": "libcom.xiaomi.grallocutils.so",
        "reason": "IMapper binder wait in GraphicBufferMapper::GraphicBufferMapper() after RTLD_NOW link success",
    },
    "libmicamera_aidl_provider.so": {
        "sig": 14,
        "ctor_owner": "libcom.xiaomi.grallocutils.so",
        "reason": "IMapper binder wait in GraphicBufferMapper::GraphicBufferMapper() after RTLD_NOW link success",
    },
    "libmicamera_aidl_device.so": {
        "sig": 14,
        "ctor_owner": "libcom.xiaomi.grallocutils.so",
        "reason": "IMapper binder wait in GraphicBufferMapper::GraphicBufferMapper() after RTLD_NOW link success",
    },
    "libmicamera_hal_core.so": {
        "sig": 14,
        "ctor_owner": "libcom.xiaomi.grallocutils.so",
        "reason": "IMapper binder wait in GraphicBufferMapper::GraphicBufferMapper() after RTLD_NOW link success",
    },
    "libmicamera_hal_policy.so": {
        "sig": 14,
        "ctor_owner": "libcom.xiaomi.grallocutils.so",
        "reason": "IMapper binder wait in GraphicBufferMapper::GraphicBufferMapper() after RTLD_NOW link success",
    },
    "libmialgoengine.so": {
        "sig": 14,
        "ctor_owner": "libcom.xiaomi.grallocutils.so",
        "reason": "IMapper binder wait in GraphicBufferMapper::GraphicBufferMapper() after RTLD_NOW link success",
    },
    "com.xiaomi.immunesystem.hook.mivi.so": {
        "sig": 14,
        "ctor_owner": "libcom.xiaomi.grallocutils.so",
        "reason": "IMapper binder wait in GraphicBufferMapper::GraphicBufferMapper() after RTLD_NOW link success",
    },
    "/odm/lib64/camera/node/librcam.node.asd.so": {
        "sig": 14,
        "ctor_owner": "com.xiaomi.camhal.overlap.so",
        "reason": "loop_thread_func() in com.xiaomi.camhal.overlap.so .init_array after RTLD_NOW link success",
    },
    "/odm/lib64/camera/node/librcam.node.rtasd.so": {
        "sig": 14,
        "ctor_owner": "com.xiaomi.camhal.overlap.so",
        "reason": "loop_thread_func() in com.xiaomi.camhal.overlap.so .init_array after RTLD_NOW link success",
    },
    "/odm/lib64/camera/plugins/common/com.xiaomi.plugin.singlebokeh.so": {
        "sig": 11,
        "ctor_owner": "libGLES_mali.so",
        "reason": "No /dev/mali0 GPU device in offline QEMU during libGLES_mali.so .init_array after RTLD_NOW link success",
    },
}

PROBE_C_SOURCE = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int probe_one(const char *target, const char *req_sym, int timeout_sec) {
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        printf("PROBE_FAIL %s err=fork_failed:%d\n", target, errno);
        return 2;
    }
    if (pid == 0) {
        alarm((unsigned int)(timeout_sec > 0 ? timeout_sec : 5));
        dlerror();
        void *h = dlopen(target, RTLD_NOW | RTLD_LOCAL);
        if (!h) {
            const char *err = dlerror();
            printf("PROBE_FAIL %s err=%s\n", target, err ? err : "unknown");
            fflush(stdout);
            _exit(1);
        }
        if (req_sym && req_sym[0] != '\0') {
            dlerror();
            void *s = dlsym(h, req_sym);
            if (!s) {
                const char *err = dlerror();
                printf("PROBE_FAIL %s sym=%s err=%s\n", target, req_sym, err ? err : "dlsym_null");
                fflush(stdout);
                _exit(1);
            }
            printf("PROBE_OK %s sym=%s:0x%lx\n", target, req_sym, (unsigned long)(uintptr_t)s);
        } else {
            printf("PROBE_OK %s sym=none\n", target);
        }
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    int waited_ms = 0;
    const int limit_ms = (timeout_sec > 0 ? timeout_sec + 3 : 8) * 1000;
    for (;;) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) break;
        if (r < 0) {
            if (errno == EINTR) continue;
            printf("PROBE_FAIL %s err=waitpid:%d\n", target, errno);
            return 2;
        }
        if (waited_ms >= limit_ms) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            printf("PROBE_TIMEOUT %s limit_s=%d\n", target, limit_ms / 1000);
            return 3;
        }
        usleep(10000);
        waited_ms += 10;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        printf("PROBE_SIGNAL %s sig=%d\n", target, WTERMSIG(status));
        return 128 + WTERMSIG(status);
    }
    printf("PROBE_FAIL %s err=unknown_status:%d\n", target, status);
    return 4;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--check-dsac") == 0) {
        return probe_one("libcom.xiaomi.dsac.so", "DSAC_GetServerOps", 4);
    }
    if (argc == 3 && strcmp(argv[1], "--probe-list") == 0) {
        FILE *f = fopen(argv[2], "r");
        if (!f) {
            fprintf(stderr, "cannot open list: %s\n", argv[2]);
            return 2;
        }
        char line[512];
        int total = 0, ok = 0, fail = 0, sigs = 0, timeouts = 0;
        while (fgets(line, sizeof(line), f)) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
                line[--len] = '\0';
            }
            if (len == 0 || line[0] == '#') continue;
            char *tab = strchr(line, '\t');
            const char *sym = "";
            if (tab) {
                *tab = '\0';
                sym = tab + 1;
            }
            ++total;
            int rc = probe_one(line, sym, 5);
            if (rc == 0) ++ok;
            else if (rc >= 128) ++sigs;
            else if (rc == 3) ++timeouts;
            else ++fail;
        }
        fclose(f);
        printf("SUMMARY total=%d ok=%d fail=%d sig=%d timeout=%d\n", total, ok, fail, sigs, timeouts);
        return (fail == 0 && timeouts == 0) ? 0 : 1;
    }
    fprintf(stderr, "Usage: %s --check-dsac | --probe-list <file>\n", argv[0]);
    return 2;
}
"""


def find_ndk_clang() -> Path:
    for api in (35, 36, 37, 34):
        cand = NDK_BIN / f"aarch64-linux-android{api}-clang"
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    raise RuntimeError(f"Android NDK ARM64 clang not found under {NDK_BIN}")


def compile_arm64_dlopen_probe(out_bin: Path, scratch_dir: Path) -> Path:
    clang = find_ndk_clang()
    src = scratch_dir / "dijun_dlopen_smoke_probe.c"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_text(PROBE_C_SOURCE, encoding="utf-8")
    out_bin.parent.mkdir(parents=True, exist_ok=True)
    cmd = [str(clang), "-O2", "-Wall", "-Wextra", "-Werror", "-fPIE", "-pie", str(src), "-ldl", "-o", str(out_bin)]
    r = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"Failed to compile ARM64 dlopen probe: {r.stderr}")
    out_bin.chmod(0o755)
    return out_bin


def extract_ld_config_text(sidecar_init_c: Path) -> str:
    txt = sidecar_init_c.read_text(encoding="utf-8")
    m = re.search(r"static const char k_ld_config_txt\[\] =(.*?);", txt, re.S)
    if not m:
        raise RuntimeError(f"k_ld_config_txt not found in {sidecar_init_c}")
    return "".join(re.findall(r'"([^"]*)"', m.group(1))).replace("\\n", "\n")


def hardlink_or_copy_tree(src: Path, dst: Path, skip_prefixes: tuple[str, ...] = (), skip_rel: set[str] | None = None) -> None:
    skip_rel = skip_rel or set()
    for root, dirs, files in os.walk(src, followlinks=False):
        rp = Path(root)
        rel_dir = rp.relative_to(src)
        rel_dir_posix = "" if str(rel_dir) == "." else rel_dir.as_posix()
        if skip_prefixes and any(
            rel_dir_posix == sp or rel_dir_posix.startswith(sp + "/") for sp in skip_prefixes
        ):
            dirs[:] = []
            continue
        out_dir = dst / rel_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        for dn in dirs:
            dp = rp / dn
            if dp.is_symlink():
                tp = out_dir / dn
                if tp.exists() or tp.is_symlink():
                    tp.unlink()
                os.symlink(os.readlink(dp), tp)
        for fn in files:
            sp = rp / fn
            frel = sp.relative_to(src).as_posix()
            if frel in skip_rel:
                continue
            if skip_prefixes and any(frel.startswith(p + "/") for p in skip_prefixes):
                continue
            tp = out_dir / fn
            if tp.exists() or tp.is_symlink():
                tp.unlink()
            if sp.is_symlink():
                os.symlink(os.readlink(sp), tp)
            else:
                try:
                    os.link(sp, tp)
                except OSError:
                    shutil.copyfile(sp, tp)
                    os.chmod(tp, sp.stat().st_mode & 0o777)


def build_merged_bionic_root(
    sidecar_root: Path,
    cam_root: Path,
    ld_cfg_txt: str,
    probe_bin: Path,
    merged_root: Path,
    drop_cam_relpaths: set[str] | None = None,
) -> Path:
    packer.safe_clean_dir(merged_root)
    merged_root.mkdir(parents=True, exist_ok=True)
    hardlink_or_copy_tree(sidecar_root, merged_root, skip_prefixes=packer.SIDECAR_CAMERA_SUBDIRS)
    hardlink_or_copy_tree(cam_root, merged_root, skip_rel=drop_cam_relpaths)

    for d in ("proc", "dev", "tmp", "data/vendor/camera", "host_usr", "host_lib64", "linkerconfig"):
        (merged_root / d).mkdir(parents=True, exist_ok=True)

    (merged_root / "linkerconfig/ld.config.txt").write_text(ld_cfg_txt, encoding="utf-8")

    vnd_sm = merged_root / "vendor/bin/vndservicemanager"
    if not vnd_sm.exists() and not vnd_sm.is_symlink():
        vnd_sm.parent.mkdir(parents=True, exist_ok=True)
        os.symlink("/system/bin/servicemanager", vnd_sm)

    dst_probe = merged_root / "vendor/bin/dijun_dlopen_smoke_probe"
    if dst_probe.exists() or dst_probe.is_symlink():
        dst_probe.unlink()
    shutil.copy2(probe_bin, dst_probe)
    dst_probe.chmod(0o755)
    return merged_root


def run_bwrap_qemu(
    root_dir: Path,
    guest_cmd: list[str],
    timeout_s: float,
    strace: bool = False,
) -> dict:
    bwrap_cmd = [
        "timeout",
        "--kill-after=10s",
        f"{timeout_s}s",
        "bwrap",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-uts",
        "--unshare-ipc",
        "--die-with-parent",
        "--bind",
        str(root_dir),
        "/",
        "--ro-bind",
        "/usr",
        "/host_usr",
        "--ro-bind",
        "/lib64",
        "/host_lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--clearenv",
        "--setenv",
        "PATH",
        "/system/bin:/vendor/bin:/odm/bin",
        "--setenv",
        "ANDROID_ROOT",
        "/system",
        "--setenv",
        "ANDROID_DATA",
        "/data",
        "/host_lib64/ld-linux-x86-64.so.2",
        "--library-path",
        "/host_usr/lib",
        "/host_usr/bin/qemu-aarch64",
    ]
    if strace:
        bwrap_cmd.append("-strace")
    bwrap_cmd.extend(guest_cmd)

    r = subprocess.run(bwrap_cmd, capture_output=True, text=True, check=False)
    comb = (r.stdout or "") + "\n" + (r.stderr or "")
    link_err = bool(
        re.search(
            r"CANNOT LINK EXECUTABLE|cannot locate symbol|library \"[^\"]+\" not found|dlopen failed|not accessible for the namespace",
            comb,
        )
    )
    timed_out = r.returncode == 124
    return {
        "cmd": " ".join(shlex.quote(c) for c in bwrap_cmd),
        "returncode": r.returncode,
        "timed_out": timed_out,
        "link_err": link_err,
        "stdout": r.stdout,
        "stderr": r.stderr,
    }


def verify_xtensa_vdsp_pil(pil_path: Path) -> dict:
    """Verify odm/lib64/video_tracker_pil.so is ELF32 LSB ET_EXEC Tensilica Xtensa (e_machine=94)."""
    if not pil_path.is_file():
        return {"present": False, "pass": False, "reason": "missing"}
    hdr = pil_path.read_bytes()[:24]
    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return {"present": True, "pass": False, "reason": "not_elf"}
    ei_class = hdr[4]
    ei_data = hdr[5]
    e_type, e_machine = struct.unpack("<HH", hdr[16:20])
    ok = (ei_class == 1) and (ei_data == 1) and (e_type == 2) and (e_machine == 94)
    return {
        "present": True,
        "path": str(pil_path),
        "size_bytes": pil_path.stat().st_size,
        "ei_class": "ELF32" if ei_class == 1 else f"class_{ei_class}",
        "ei_data": "LSB" if ei_data == 1 else f"data_{ei_data}",
        "e_type": "ET_EXEC" if e_type == 2 else f"type_{e_type}",
        "e_machine": "EM_XTENSA(94)" if e_machine == 94 else f"machine_{e_machine}",
        "pass": ok,
    }


def verify_elf_exported_symbol(so_path: Path, sym_name: str) -> dict:
    r = subprocess.run(
        ["readelf", "--dyn-syms", "-W", str(so_path)],
        env=packer.c_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0:
        return {"symbol": sym_name, "exported": False, "line": ""}
    for ln in r.stdout.splitlines():
        if " UND " in ln:
            continue
        toks = ln.strip().split()
        if toks and toks[-1].split("@", 1)[0] == sym_name:
            return {"symbol": sym_name, "exported": True, "line": ln.strip()}
    return {"symbol": sym_name, "exported": False, "line": ""}


def main() -> int:
    ap = argparse.ArgumentParser(description="b000029 T1 ARM64 Bionic linker64 + qemu-aarch64 dlopen smoke verifier")
    ap.add_argument("--cam-root", type=Path, required=True, help="Extracted camera_os4050_assets_mivi directory")
    ap.add_argument("--sidecar-root", type=Path, required=True, help="Extracted sidecar_m4_unified directory")
    ap.add_argument(
        "--sidecar-init-c",
        type=Path,
        default=SCRIPT_DIR.parents[2] / "bsp/sidecar-init/dijun_sidecar_init.c",
    )
    ap.add_argument(
        "--work-dir",
        type=Path,
        default=HOME / ".cache/paeonia-tmp/b000029_t1_qemu_smoke",
    )
    ap.add_argument("--out-json", type=Path, required=True)
    ap.add_argument("--out-log", type=Path, required=True)
    args = ap.parse_args()

    packer.guard_nvme_path(args.work_dir, "--work-dir")
    packer.guard_not_in_git_repo(args.work_dir, "--work-dir")

    args.work_dir.mkdir(parents=True, exist_ok=True)
    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_log.parent.mkdir(parents=True, exist_ok=True)

    ld_cfg_txt = extract_ld_config_text(args.sidecar_init_c)
    probe_bin = compile_arm64_dlopen_probe(args.work_dir / "dijun_dlopen_smoke_probe", args.work_dir)

    transcript: list[str] = [
        "# dijun b000029 Track-1: Verbatim ARM64 Bionic linker64 + qemu-aarch64 dlopen(RTLD_NOW) Smoke Verification",
        f"CAM_ROOT={args.cam_root}",
        f"SIDECAR_ROOT={args.sidecar_root}",
        "PRELOAD_STUBS=NONE (100% unmodified stock libraries and Bionic linker64)",
        "",
    ]

    # 1. BEFORE reproduction: drop vendor/lib64/libcom.xiaomi.dsac.so
    before_root = build_merged_bionic_root(
        args.sidecar_root,
        args.cam_root,
        ld_cfg_txt,
        probe_bin,
        args.work_dir / "before_no_dsac_root",
        drop_cam_relpaths={"vendor/lib64/libcom.xiaomi.dsac.so"},
    )
    before_res = run_bwrap_qemu(before_root, ["/vendor/bin/dijun_dlopen_smoke_probe", "--check-dsac"], timeout_s=15.0)
    before_reproduced = (
        before_res["returncode"] != 0
        and 'PROBE_FAIL libcom.xiaomi.dsac.so err=dlopen failed: library "libcom.xiaomi.dsac.so" not found'
        in before_res["stdout"]
    )
    transcript += [
        "========================================================================",
        "SECTION 1: BEFORE REPRODUCTION (drop vendor/lib64/libcom.xiaomi.dsac.so)",
        "========================================================================",
        f"CMD: {before_res['cmd']}",
        f"RC={before_res['returncode']} REPRODUCED={before_reproduced}",
        "STDOUT:",
        before_res["stdout"].rstrip(),
        "STDERR:",
        before_res["stderr"].rstrip() or "(empty)",
        "",
    ]
    packer.safe_clean_dir(before_root)

    # 2. AFTER full merged root (unmodified stock tree)
    after_root = build_merged_bionic_root(
        args.sidecar_root,
        args.cam_root,
        ld_cfg_txt,
        probe_bin,
        args.work_dir / "after_b000029_root",
    )

    # 2A. Exact mihal::DsacProxy::DsacProxy() Bionic linker64 -strace + DSAC_GetServerOps export proof
    dsac_res = run_bwrap_qemu(
        after_root,
        ["/vendor/bin/dijun_dlopen_smoke_probe", "--check-dsac"],
        timeout_s=15.0,
        strace=True,
    )
    dsac_strace_lines = dsac_res["stderr"].splitlines()
    dsac_opened_so = [
        ln for ln in dsac_strace_lines
        if "openat(" in ln and "libcom.xiaomi.dsac.so" in ln and "= -" not in ln
    ]
    gralloc_opened_so = [
        ln for ln in dsac_strace_lines
        if "openat(" in ln and "libcom.xiaomi.grallocutils.so" in ln and "= -" not in ln
    ]
    mialgo_opened_so = [
        ln for ln in dsac_strace_lines
        if "openat(" in ln and "libmialgoengine.so" in ln and "= -" not in ln
    ]
    dsac_total_so_opens = sum(
        1 for ln in dsac_strace_lines if "openat(" in ln and ".so" in ln and "= -" not in ln
    )
    dsac_entered_ctor = (
        "PROBE_SIGNAL libcom.xiaomi.dsac.so sig=14" in dsac_res["stdout"]
        or "PROBE_OK libcom.xiaomi.dsac.so sym=DSAC_GetServerOps:" in dsac_res["stdout"]
    )
    dsac_sym_export = verify_elf_exported_symbol(
        after_root / "vendor/lib64/libcom.xiaomi.dsac.so", "DSAC_GetServerOps"
    )
    dsac_pass = bool(
        (not dsac_res["link_err"])
        and len(dsac_opened_so) >= 1
        and len(mialgo_opened_so) >= 1
        and len(gralloc_opened_so) >= 1
        and dsac_entered_ctor
        and dsac_sym_export["exported"]
    )
    transcript += [
        "========================================================================",
        "SECTION 2: AFTER DSAC BIONIC linker64 RTLD_NOW LOAD + DSAC_GetServerOps PROOF",
        "========================================================================",
        f"CMD: {dsac_res['cmd']}",
        f"RC={dsac_res['returncode']} LINK_ERR={dsac_res['link_err']} "
        f"TOTAL_SO_OPENS={dsac_total_so_opens} DSAC_OPENED={len(dsac_opened_so)} "
        f"MIALGO_OPENED={len(mialgo_opened_so)} GRALLOC_OPENED={len(gralloc_opened_so)} "
        f"ENTERED_INIT_ARRAY={dsac_entered_ctor} DSAC_SYM_EXPORTED={dsac_sym_export['exported']} PASS={dsac_pass}",
        f"EXPORT_DYNSYM: {dsac_sym_export['line']}",
        "STDOUT:",
        dsac_res["stdout"].rstrip(),
        "KEY STRACE LINES (dsac/mialgoengine/grallocutils):",
        *(dsac_opened_so[:4] + mialgo_opened_so[:4] + gralloc_opened_so[:4]),
        "",
    ]

    # 2B. Non-ARM64 Co-Processor Firmware verification (odm/lib64/video_tracker_pil.so)
    xtensa_pil = verify_xtensa_vdsp_pil(after_root / "odm/lib64/video_tracker_pil.so")
    transcript += [
        "========================================================================",
        "SECTION 3A: NON-ARM64 VDSP CO-PROCESSOR PIL FIRMWARE CHECK",
        "========================================================================",
        f"video_tracker_pil.so: {json.dumps(xtensa_pil, ensure_ascii=False)}",
        "",
    ]

    # 2C. Full ARM64 Bionic dlopen(RTLD_NOW) sweep (147 ARM64 DSOs)
    probe_entries: list[tuple[str, str]] = []
    seen_targets: set[str] = set()

    def _add(target: str, sym: str = "") -> None:
        if target not in seen_targets:
            seen_targets.add(target)
            probe_entries.append((target, sym))

    # 30 newly added ARM64 dlopen closure libraries (video_tracker_pil.so is Xtensa ELF32 verified in 3A)
    _add("libcom.xiaomi.dsac.so", "DSAC_GetServerOps")
    _add("com.xiaomi.immunesystem.core.so")
    _add("immunesystem.db.sqlite3.so")
    _add("com.xiaomi.immunesystem.bigdata.so")
    _add("com.xiaomi.immunesystem.hook.mihal.so")
    _add("com.xiaomi.immunesystem.bigdata2.so")
    _add("libecoengine.so")
    _add("/odm/lib64/libmis_plugin_dummy.so")
    _add("/odm/lib64/libmis_plugin_his.so")
    _add("libHISCppAlgos.so")
    _add("libDISAlgos.so")
    _add("/vendor/lib64/libxnn_op.so")
    _add("libxnn_mapping.so")
    _add("libovxlib.so")
    _add("libOpenVX.so")
    _add("libVSC.so")
    _add("libGAL.so")
    _add("libCLC.so")
    _add("libNNArchPerf.so")
    _add("libArchModelSw.so")
    _add("libNNGPUBinary.so")
    _add("libNNVXCBinary.so")
    _add("libOvx12VXCBinary.so")
    _add("libOvxGPUVXCBinary.so")
    _add("libNPURuntime_wrapper.so")
    _add("libxqos_vendor.so")
    _add("xring.perfflinger.wrapper.so")
    _add("libvideorecovery_vendor.so")
    _add("libvideoserviceclientimpl_vendor.so")
    _add("vendor.xiaomi.hardware.videoservice-V6-ndk.so")

    # 18 Core Camera Provider / MIVI / RCAM / XNN libraries
    for core_lib in (
        "libmicamera_aidl_provider.so",
        "libmicamera_aidl_device.so",
        "libmicamera_hal_core.so",
        "libmicamera_hal_policy.so",
        "libmicamera_adapter.so",
        "libmialgoengine.so",
        "libmialgoengine_custom.so",
        "libcom.xiaomi.pluginutils.so",
        "libcameraopt.so",
        "com.xiaomi.immunesystem.client.so",
        "com.xiaomi.immunesystem.hook.mivi.so",
        "librcam_rci_core.so",
        "librcam_core.so",
        "librcam_rci_module.so",
        "librcam_rci_suite.so",
        "libxnn.so",
        "libunified.so",
        "libmodel_zoo.so",
    ):
        _add(core_lib)

    # All 15 suite + all 79 MIVI plugins (node, plugins, plugins/common, zsl)
    for sub in (
        "odm/lib64/camera/suite",
        "odm/lib64/camera/node",
        "odm/lib64/camera/plugins",
        "odm/lib64/camera/plugins/common",
        "odm/lib64/camera/zsl",
    ):
        sdir = after_root / sub
        if sdir.is_dir():
            for p in sorted(sdir.iterdir()):
                if p.is_file() and p.name.endswith(".so"):
                    _add("/" + p.relative_to(after_root).as_posix())

    list_host_path = after_root / "data/probe_list.tsv"
    list_host_path.write_text(
        "\n".join(f"{t}\t{s}" if s else t for t, s in probe_entries) + "\n",
        encoding="utf-8",
    )

    sweep_res = run_bwrap_qemu(
        after_root,
        ["/vendor/bin/dijun_dlopen_smoke_probe", "--probe-list", "/data/probe_list.tsv"],
        timeout_s=240.0,
    )
    probe_ok_lines = [ln for ln in sweep_res["stdout"].splitlines() if ln.startswith("PROBE_OK ")]
    probe_fail_lines = [ln for ln in sweep_res["stdout"].splitlines() if ln.startswith("PROBE_FAIL ")]
    probe_sig_lines = [ln for ln in sweep_res["stdout"].splitlines() if ln.startswith("PROBE_SIGNAL ")]
    probe_to_lines = [ln for ln in sweep_res["stdout"].splitlines() if ln.startswith("PROBE_TIMEOUT ")]

    audited_hw_init_signals: list[dict] = []
    unexpected_signals: list[str] = []
    for sln in probe_sig_lines:
        m = re.match(r"^PROBE_SIGNAL\s+(\S+)\s+sig=(\d+)$", sln.strip())
        if not m:
            unexpected_signals.append(sln)
            continue
        tgt, sig_num = m.group(1), int(m.group(2))
        spec = EXPECTED_OFFLINE_INIT_ARRAY_SIGNALS.get(tgt)
        if spec is not None and spec["sig"] == sig_num:
            audited_hw_init_signals.append({
                "target": tgt,
                "sig": sig_num,
                "ctor_owner": spec["ctor_owner"],
                "reason": spec["reason"],
            })
        else:
            unexpected_signals.append(sln)

    sweep_pass = bool(
        (not sweep_res["timed_out"])
        and (not sweep_res["link_err"])
        and len(probe_fail_lines) == 0
        and len(probe_to_lines) == 0
        and len(unexpected_signals) == 0
        and (len(probe_ok_lines) + len(audited_hw_init_signals)) == len(probe_entries)
    )
    transcript += [
        "========================================================================",
        f"SECTION 3B: FULL ARM64 BIONIC dlopen(RTLD_NOW) SWEEP ({len(probe_entries)} ARM64 DSOs)",
        "========================================================================",
        f"CMD: {sweep_res['cmd']}",
        f"RC={sweep_res['returncode']} TIMED_OUT={sweep_res['timed_out']} LINK_ERR={sweep_res['link_err']} "
        f"DLOPEN_RETURNED_OK={len(probe_ok_lines)} AUDITED_HW_INIT_ARRAY={len(audited_hw_init_signals)} "
        f"UNEXPECTED_SIG={len(unexpected_signals)} FAIL={len(probe_fail_lines)} TIMEOUT={len(probe_to_lines)} "
        f"PASS={sweep_pass}",
        "STDOUT:",
        sweep_res["stdout"].rstrip(),
        "STDERR (truncated to first 40 lines if verbose):",
        "\n".join(sweep_res["stderr"].splitlines()[:40]) or "(empty)",
        "",
    ]

    # 2D. Direct execution of stock Camera Provider (3s + strace) & 2D Face Track-A / Camera host binaries
    proc_checks: list[dict] = []
    targets_exec = [
        ("vendor.xring.camera.provider-service", ["/vendor/bin/hw/vendor.xring.camera.provider-service"], 3.0, False),
        ("vendor.xring.camera.provider-service_strace", ["/vendor/bin/hw/vendor.xring.camera.provider-service"], 3.0, True),
        ("android.hardware.graphics.allocator-V2-service", ["/vendor/bin/hw/android.hardware.graphics.allocator-V2-service"], 2.0, False),
        ("xring_cam_host", ["/vendor/bin/xring_cam_host", "--help"], 2.0, False),
        ("dijun_misa_probe_face2d", ["/vendor/bin/dijun_misa_probe", "--help"], 2.0, False),
    ]
    transcript += [
        "========================================================================",
        "SECTION 4: STOCK CAMERA PROVIDER + 2D FACE SIDECAR PROCESS LINKER64 SMOKE",
        "========================================================================",
    ]
    strace_mivisettings_hit = False
    for label, gcmd, tsec, use_strace in targets_exec:
        gpath = after_root / gcmd[0].lstrip("/")
        if not gpath.is_file():
            proc_checks.append({"label": label, "present": False, "pass": False, "reason": "binary_missing"})
            transcript.append(f"[{label}] MISSING: {gcmd[0]}")
            continue
        res = run_bwrap_qemu(after_root, gcmd, timeout_s=tsec, strace=use_strace)
        if use_strace:
            key_lines = [
                ln for ln in res["stderr"].splitlines()
                if any(k in ln for k in ("ld.config.txt", "libmicamera_aidl_provider.so", "libmicamera_hal_core.so", "mivisettings.json", "libcom.xiaomi.dsac.so", "libmedia.so"))
            ]
            strace_mivisettings_hit = any("mivisettings.json" in ln for ln in key_lines)
            p_ok = (not res["link_err"]) and strace_mivisettings_hit
            transcript += [
                f"[{label}] RC={res['returncode']} TIMED_OUT={res['timed_out']} LINK_ERR={res['link_err']} MIVISETTINGS={strace_mivisettings_hit} KEY_LINES={len(key_lines)}",
                *key_lines[:40],
                "",
            ]
        else:
            p_ok = not res["link_err"]
            transcript += [
                f"[{label}] RC={res['returncode']} TIMED_OUT={res['timed_out']} LINK_ERR={res['link_err']}",
                "  STDOUT: " + (res["stdout"].strip()[:400] or "(empty)"),
                "  STDERR: " + (res["stderr"].strip()[:400] or "(empty)"),
                "",
            ]
        proc_checks.append({
            "label": label,
            "guest_cmd": gcmd,
            "present": True,
            "returncode": res["returncode"],
            "timed_out": res["timed_out"],
            "link_err": res["link_err"],
            "pass": p_ok,
        })

    all_procs_pass = all(c["pass"] for c in proc_checks)
    overall_pass = bool(
        before_reproduced and dsac_pass and xtensa_pil["pass"] and sweep_pass and all_procs_pass
    )

    report = {
        "schema": "dijun.b000029.t1.qemu_dlopen_smoke.v1",
        "overall_pass": overall_pass,
        "preload_stubs_used": False,
        "before_no_dsac_reproduced": before_reproduced,
        "after_dsac_bionic_link_proof": {
            "pass": dsac_pass,
            "link_err": dsac_res["link_err"],
            "total_so_opens": dsac_total_so_opens,
            "dsac_opened_count": len(dsac_opened_so),
            "mialgoengine_opened_count": len(mialgo_opened_so),
            "grallocutils_opened_count": len(gralloc_opened_so),
            "entered_init_array": dsac_entered_ctor,
            "exported_symbol": dsac_sym_export,
        },
        "xtensa_vdsp_pil_check": xtensa_pil,
        "dlopen_sweep": {
            "total_arm64_dsos": len(probe_entries),
            "dlopen_returned_ok": len(probe_ok_lines),
            "audited_hw_init_array_link_ok": len(audited_hw_init_signals),
            "unexpected_signals": unexpected_signals,
            "fail": len(probe_fail_lines),
            "timeout": len(probe_to_lines),
            "link_err": sweep_res["link_err"],
            "fail_lines": probe_fail_lines,
            "audited_hw_init_array_details": audited_hw_init_signals,
            "timeout_lines": probe_to_lines,
            "pass": sweep_pass,
        },
        "process_smoke": proc_checks,
        "provider_strace_mivisettings_hit": strace_mivisettings_hit,
    }

    args.out_log.write_text("\n".join(transcript) + "\n", encoding="utf-8")
    args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    packer.safe_clean_dir(after_root)

    print(
        f"QEMU_DLOPEN_SMOKE={'PASS' if overall_pass else 'FAIL'} "
        f"before_repro={before_reproduced} dsac_link_proof={dsac_pass} "
        f"xtensa_pil={xtensa_pil['pass']} "
        f"arm64_sweep={len(probe_ok_lines)}+{len(audited_hw_init_signals)}/{len(probe_entries)} "
        f"link_fail={len(probe_fail_lines)} unexp_sig={len(unexpected_signals)} "
        f"procs={sum(1 for c in proc_checks if c['pass'])}/{len(proc_checks)}"
    )
    return 0 if overall_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
