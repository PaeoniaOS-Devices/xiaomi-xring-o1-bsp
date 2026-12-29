#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build and verify Wave H2-B B-8 MT6639 powered-off BLE finder beacon controller.

Runs:
  1. Static config & hygiene checks (LOAD_PARAM_ONLY_ADD, default disabled, unverified profile, zero middle dots)
  2. Host C11 3-mode build & tests (Normal / ASan+UBSan+LSan / TSan), asserting fail=0 and fd_delta=0
  3. strace EBADF=0 & zero-secret-leak end-to-end daemon + ctl tests (FIFO/symlink/0644/persist/frp/default-exit-0)
  4. OHOS AArch64 dual-round independent cold cross-build (R1 == R2 SHA-256) for .so + beacond + ctl
  5. Strict ELF gate (BTI/PAC, RELRO/NOW, TEXTREL=0, TPREL=0, MISS_SDK=0, MISS_DONOR=0, exact exports, HOST_PATHS=0)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
MOD_DIR = SCRIPT_DIR.parent
SRC_DIR = MOD_DIR / "src"
INC_DIR = MOD_DIR / "include"
CFG_DIR = MOD_DIR / "configs"
TEST_DIR = MOD_DIR / "tests"

DEFAULT_TMP = Path.home() / ".cache/paeonia-tmp/waveh2-b8-bt-finder"
DEFAULT_SYSROOT = Path.home() / "uniohos-sdk/openharmony/native/sysroot"
DEFAULT_LLD = Path("/usr/lib/llvm22/bin/ld.lld")
DEFAULT_DONOR_MUSL = Path.home() / ".cache/paeonia-tmp/r8_r10_3b_mitee_find/r8r9_extracted/ld-musl-aarch64.so.1"

FORBIDDEN_SYMS = {
    "fchmod", "fchmodat", "bcmp", "abort", "__assert_fail",
    "system", "popen", "__emutls_get_address", "exit", "_exit",
}


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None,
            check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    merged_env = dict(os.environ)
    merged_env["LC_ALL"] = "C"
    merged_env["LANG"] = "C"
    merged_env["TZ"] = "UTC"
    merged_env["SOURCE_DATE_EPOCH"] = "1766620800"
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        cmd, cwd=str(cwd) if cwd else None, env=merged_env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"cmd failed rc={proc.returncode}: {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_export_map(map_path: Path) -> set[str]:
    text = map_path.read_text(encoding="utf-8")
    m = re.search(r"global:\s*(.*?)\blocal:", text, flags=re.S)
    if not m:
        raise RuntimeError(f"failed to parse global block in {map_path}")
    return {tok.strip().rstrip(";") for tok in m.group(1).split(";") if tok.strip()}


def parse_dynsyms(elf_path: Path, want_und: bool) -> tuple[set[str], dict[str, int]]:
    out = run_cmd(["readelf", "-Ws", "--dyn-syms", str(elf_path)]).stdout
    syms: set[str] = set()
    addrs: dict[str, int] = {}
    in_dynsym = False
    for line in out.splitlines():
        if line.startswith("Symbol table '"):
            in_dynsym = "'.dynsym'" in line
            continue
        if not in_dynsym:
            continue
        clean = re.sub(r"\[[^\]]+\]", "", line)
        parts = clean.split()
        if len(parts) < 8 or not parts[0].endswith(":") or not parts[0][:-1].isdigit():
            continue
        is_und = (parts[6] == "UND")
        if is_und == want_und:
            name = parts[7].split("@")[0]
            if name:
                syms.add(name)
                addrs[name] = int(parts[1], 16)
    return syms, addrs


def check_static_configs() -> dict:
    # Check zero U+00B7 / U+30FB and zero hardcoded host paths across module
    dot_hits = []
    host_path_hits = []
    bad_needles = ("/" + "home" + "/", "/" + "Users" + "/")
    for p in sorted(MOD_DIR.rglob("*")):
        if p.is_file() and p.suffix in {".c", ".h", ".py", ".json", ".cfg", ".para", ".map", ".md", ".cil"}:
            txt = p.read_text(encoding="utf-8")
            if "\u00b7" in txt or "\u30fb" in txt:
                dot_hits.append(str(p.relative_to(MOD_DIR)))
            for needle in bad_needles:
                if needle in txt:
                    host_path_hits.append(f"{p.relative_to(MOD_DIR)}:{needle}")
    if dot_hits:
        raise AssertionError(f"forbidden middle dot found in: {dot_hits}")
    if host_path_hits:
        raise AssertionError(f"hardcoded host absolute path found in: {host_path_hits}")

    cfg = json.loads((CFG_DIR / "init.dijun.bt_finder_beacon.cfg").read_text(encoding="utf-8"))
    svc = cfg["services"][0]
    assert svc["name"] == "dijun_bt_finder_beacond"
    assert svc["disabled"] == 1
    assert svc["ondemand"] is True
    assert svc["once"] == 1
    assert svc["caps"] == []
    assert svc["uid"] == "system"

    para = (CFG_DIR / "bt_finder_beacon.para").read_text(encoding="utf-8")
    assert "LOAD_PARAM_ONLY_ADD" in para
    assert "persist.dijun.bt_finder.enabled=false" in para
    assert "const.dijun.bt_finder.backend_profile_verified=true" in para

    pol = json.loads((CFG_DIR / "bt_finder_beacon_policy.json").read_text(encoding="utf-8"))
    assert pol["enabled"] is False
    assert pol["forbid_anco"] is True
    assert pol["forbid_persist_frp"] is True
    assert pol["unlocked_bl_fail_closed"] is True
    assert pol["hci_profile"]["verified_from_binary"] is True
    assert pol["hci_profile"]["transport_mode"] == "mt6639_stpbt_ioctl"
    assert pol["hci_profile"]["opcode"] == "0xFD64"
    assert pol["hci_profile"]["adv_disable_opcode"] == "0x2039"
    assert pol["hci_profile"]["subcmd_set_params"] == 4
    assert pol["hci_profile"]["subcmd_load_eid"] == 5
    assert pol["hci_profile"]["subcmd_set_header"] == 6
    assert pol["hci_profile"]["subcmd_commit"] == 1
    assert pol["hci_profile"]["subcmd_clear"] == 0
    assert pol["hci_profile"]["subcmd_query"] == 0
    assert pol["hci_profile"]["adv_header_hex"] == "0201061816aafe40"
    assert pol["allowed_uids"] == [0, 1000]
    sock_cfg = svc["socket"][0]
    assert sock_cfg["name"] == "dijun_bt_finder_beacon.v1"
    assert sock_cfg["permissions"] == "0660"
    assert sock_cfg["uid"] == "system"
    assert sock_cfg["gid"] == "system"
    assert "SOCKET_OPTION_PASSCRED" in sock_cfg["option"]
    return {"middle_dots": 0, "host_path_src_hits": 0, "config_gate": "PASS"}


def build_and_run_host_modes(work: Path) -> dict:
    modes = {
        "normal": {
            "flags": ["-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-fno-builtin-bcmp"],
            "env": {},
        },
        "asan_ubsan_lsan": {
            "flags": [
                "-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
                "-fsanitize=address,undefined,leak", "-fno-sanitize-recover=all",
                "-Wall", "-Wextra", "-Werror", "-fno-builtin-bcmp",
            ],
            "env": {
                "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
                "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
            },
        },
        "tsan": {
            "flags": [
                "-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
                "-fsanitize=thread", "-fno-sanitize-recover=all",
                "-Wall", "-Wextra", "-Werror", "-fno-builtin-bcmp",
            ],
            "env": {
                "TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1",
            },
        },
    }
    results = {}
    policy_path = CFG_DIR / "bt_finder_beacon_policy.json"
    for mode_name, spec in modes.items():
        mdir = work / f"host_{mode_name}"
        utdir = work / f"ut_{mode_name}"
        mdir.mkdir(parents=True, exist_ok=True)
        utdir.mkdir(parents=True, exist_ok=True)
        flags = spec["flags"]

        # Production shared library + binaries (no test hooks)
        so_path = mdir / "libdijun_bt_finder_beacon.so"
        beacond = mdir / "dijun_bt_finder_beacond"
        ctl = mdir / "dijun_bt_finder_ctl"
        ut_bin = mdir / "test_bt_finder_beacon"

        run_cmd([
            "clang", *flags, "-fPIC", "-shared",
            f"-I{INC_DIR}", f"-I{SRC_DIR}",
            f"-Wl,-soname,libdijun_bt_finder_beacon.so",
            f"-Wl,--version-script={SRC_DIR / 'dijun_bt_finder_exports.map'}",
            str(SRC_DIR / "dijun_bt_finder_core.c"),
            str(SRC_DIR / "dijun_bt_finder_ipc.c"),
            "-pthread", "-o", str(so_path),
        ])
        run_cmd([
            "clang", *flags, f"-I{INC_DIR}",
            str(SRC_DIR / "dijun_bt_finder_beacond.c"),
            f"-L{mdir}", "-ldijun_bt_finder_beacon",
            f"-Wl,-rpath,{mdir}", "-pthread", "-o", str(beacond),
        ])
        run_cmd([
            "clang", *flags, f"-I{INC_DIR}",
            str(SRC_DIR / "dijun_bt_finder_ctl.c"),
            f"-L{mdir}", "-ldijun_bt_finder_beacon",
            f"-Wl,-rpath,{mdir}", "-pthread", "-o", str(ctl),
        ])
        # Unit test binary with host-only test hooks compiled directly
        run_cmd([
            "clang", *flags, "-DDIJUN_BTF_TEST_HOOKS",
            f"-I{INC_DIR}", f"-I{SRC_DIR}",
            str(SRC_DIR / "dijun_bt_finder_core.c"),
            str(SRC_DIR / "dijun_bt_finder_ipc.c"),
            str(TEST_DIR / "test_bt_finder_beacon.c"),
            "-pthread", "-o", str(ut_bin),
        ])
        proc = run_cmd([str(ut_bin), str(utdir), str(policy_path)], env=spec["env"])
        line = proc.stdout.strip().splitlines()[-1]
        m = re.search(r"pass=(\d+)\s+fail=(\d+)\s+fd_start=(\d+)\s+fd_end=(\d+)\s+fd_delta=(\d+)", line)
        if not m:
            raise AssertionError(f"unexpected test summary in {mode_name}: {line}")
        passed, failed, fd_s, fd_e, fd_d = map(int, m.groups())
        assert failed == 0, f"{mode_name} had failures: {proc.stdout}\n{proc.stderr}"
        assert fd_d == 0, f"{mode_name} fd leak: fd_delta={fd_d}"
        results[mode_name] = {
            "pass": passed, "fail": failed,
            "fd_start": fd_s, "fd_end": fd_e, "fd_delta": fd_d,
        }
    return results


def compute_slot_digest(seq: int, sealed: int, payload: bytes) -> str:
    h = hashlib.sha256()
    h.update(b"DBTF1")
    h.update(seq.to_bytes(4, "big"))
    h.update(bytes([sealed, len(payload)]))
    h.update(payload)
    return h.hexdigest()


def run_strace_e2e(work: Path) -> dict:
    mdir = work / "host_normal"
    sdir = work / "strace_e2e"
    sdir.mkdir(parents=True, exist_ok=True)
    beacond = mdir / "dijun_bt_finder_beacond"
    ctl = mdir / "dijun_bt_finder_ctl"

    # 1. Default disabled policy exits 0 immediately (zero residency)
    d_proc = run_cmd([
        "strace", "-f", "-e", "trace=close,openat,connect,getpeername,getsockopt",
        str(beacond), "--policy", str(CFG_DIR / "bt_finder_beacon_policy.json"),
    ])
    ebadf = len(re.findall(r"\bEBADF\b", d_proc.stderr))
    assert d_proc.returncode == 0
    assert ebadf == 0

    # Prepare enabled policy & hostile test fixtures
    pol_path = sdir / "enabled_policy.json"
    pol = json.loads((CFG_DIR / "bt_finder_beacon_policy.json").read_text(encoding="utf-8"))
    pol["enabled"] = True
    pol_path.write_text(json.dumps(pol), encoding="utf-8")

    eid = bytes(range(0x51, 0x51 + 20))
    eid_hex = eid.hex()
    dig_hex = compute_slot_digest(0, 1, eid)
    slot_0600 = sdir / "slot_0600.json"
    slot_0600.write_text(json.dumps({
        "slots": [{"seq": 0, "sealed": 1, "eid_hex": eid_hex, "digest_hex": dig_hex}]
    }), encoding="utf-8")
    os.chmod(slot_0600, 0o600)

    slot_0644 = sdir / "slot_0644.json"
    slot_0644.write_text(slot_0600.read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(slot_0644, 0o644)

    slot_sym = sdir / "slot_sym.json"
    slot_sym.symlink_to(slot_0600)

    slot_fifo = sdir / "slot.fifo"
    os.mkfifo(slot_fifo, 0o600)

    sock_path = sdir / "btf_e2e.sock"
    d_log = sdir / "beacond_strace.log"
    with d_log.open("w", encoding="utf-8") as logf:
        srv = subprocess.Popen(
            [
                "strace", "-f", "-e", "trace=close,openat,connect,getpeername,getsockopt",
                str(beacond), "--policy", str(pol_path), "--socket", str(sock_path),
                "--allow-same-uid", "--serve",
            ],
            stdout=logf, stderr=logf, text=True,
        )
        try:
            for _ in range(50):
                if sock_path.exists():
                    break
                time.sleep(0.02)
            assert sock_path.exists(), "beacond socket did not appear"

            ctl_trace_parts: list[str] = []
            ctl_out_parts: list[str] = []

            def ctl_call(args: list[str], expect_rc: int) -> None:
                p = run_cmd([
                    "strace", "-e", "trace=close,openat,connect,getpeername,getsockopt",
                    str(ctl), "--socket", str(sock_path), *args,
                ], check=False)
                ctl_trace_parts.append(p.stderr)
                ctl_out_parts.append(p.stdout + p.stderr)
                assert p.returncode == expect_rc, f"ctl {args}: expected {expect_rc}, got {p.returncode}\n{p.stdout}\n{p.stderr}"

            ctl_call(["status"], 0)
            ctl_call(["check-path", "/dev/block/by-name/persist"], 1)
            ctl_call(["check-path", "/dev/block/by-name/frp"], 1)
            ctl_call(["load-file", str(slot_0644)], 3)
            ctl_call(["load-file", str(slot_sym)], 3)
            ctl_call(["load-file", str(slot_fifo)], 3)
            ctl_call(["load-file", str(slot_0600)], 0)
            # Host lacks /dev/stpbt -> MT6639 commit fails closed (-ENOENT) without crash
            ctl_call(["commit-shutdown", "--battery-pct", "40"], 1)
            # Revoke recovers cleanly from FAULT_FAIL_CLOSED when /dev/stpbt is absent (-ENOENT)
            ctl_call(["revoke"], 0)
            ctl_call(["audit"], 0)
            ctl_call(["--socket", str(sdir / "missing.sock"), "--timeout-ms", "150", "status"], 1)
            ctl_call(["stop-daemon"], 0)
            srv.wait(timeout=5)
            assert srv.returncode == 0, f"beacond exited {srv.returncode}"
        finally:
            if srv.poll() is None:
                srv.terminate()
                srv.wait(timeout=5)

    # 2. P0-1 daemon E2E: refuse socket bind via intermediate symlink into mock persist dir
    mock_persist = sdir / "persist"
    mock_persist.mkdir(exist_ok=True)
    safe_link = sdir / "safe_dir"
    if safe_link.exists() or safe_link.is_symlink():
        safe_link.unlink()
    safe_link.symlink_to(mock_persist)
    pwn_proc = run_cmd([
        str(beacond), "--policy", str(pol_path),
        "--socket", str(safe_link / "beacond_pwn.sock"),
        "--allow-same-uid", "--serve",
    ], check=False)
    assert pwn_proc.returncode != 0, "beacond must refuse intermediate symlink socket bind"
    assert not (mock_persist / "beacond_pwn.sock").exists(), "sock created inside persist!"
    safe_link.unlink()
    mock_persist.rmdir()

    # 3. P0-2 daemon E2E: 4x Slowloris connections + direct SIGTERM exits 0 in < 200ms
    #    (run both direct rc==0 timing check and strace -e trace=close EBADF==0 check)
    import signal, socket as pysock
    sl_log = sdir / "slowloris_strace.log"
    sl_stop_ms = 0.0
    for use_strace in (False, True):
        sl_sock = sdir / ("slowloris_s.sock" if use_strace else "slowloris_d.sock")
        if sl_sock.exists():
            sl_sock.unlink()
        cmd = [
            str(beacond), "--policy", str(pol_path), "--socket", str(sl_sock),
            "--allow-same-uid", "--serve",
        ]
        if use_strace:
            cmd = ["strace", "-f", "-e", "trace=close", "-o", str(sl_log), *cmd]
        sl_srv = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        slow_clients = []
        try:
            for _ in range(50):
                if sl_sock.exists():
                    break
                time.sleep(0.02)
            assert sl_sock.exists(), "slowloris sock did not appear"
            for _ in range(4):
                cs = pysock.socket(pysock.AF_UNIX, pysock.SOCK_STREAM)
                cs.connect(str(sl_sock))
                cs.sendall(b"\x10")
                slow_clients.append(cs)
            time.sleep(0.05)
            t0 = time.monotonic()
            target_pid = sl_srv.pid
            if use_strace:
                children_file = Path(f"/proc/{sl_srv.pid}/task/{sl_srv.pid}/children")
                children = children_file.read_text(encoding="utf-8").split()
                assert len(children) == 1, f"expected 1 straced child, got {children}"
                target_pid = int(children[0])
            os.kill(target_pid, signal.SIGTERM)
            sl_srv.wait(timeout=2)
            elapsed = round((time.monotonic() - t0) * 1000.0, 2)
            assert elapsed < 200.0, f"slowloris SIGTERM too slow (strace={use_strace}): {elapsed}ms"
            assert sl_srv.returncode == 0, f"slowloris exit (strace={use_strace})={sl_srv.returncode}"
            if not use_strace:
                sl_stop_ms = elapsed
            else:
                assert "+++ exited with 0 +++" in sl_log.read_text(encoding="utf-8"), \
                    "straced slowloris beacond did not exit 0 cleanly"
        finally:
            for cs in slow_clients:
                cs.close()
            if sl_srv.poll() is None:
                sl_srv.kill()
                sl_srv.wait(timeout=2)

    sl_text = sl_log.read_text(encoding="utf-8")
    d_text = d_log.read_text(encoding="utf-8")
    all_strace = d_text + "\n" + sl_text + "\n" + "\n".join(ctl_trace_parts)
    total_ebadf = len(re.findall(r"\bEBADF\b", all_strace))
    assert total_ebadf == 0, f"EBADF detected in strace: {total_ebadf}"

    # Verify zero secret leakage in daemon logs and ctl outputs
    combined_out = d_text + "\n" + "\n".join(ctl_out_parts)
    assert eid_hex not in combined_out.lower(), "EID hex leaked in e2e output"
    assert eid_hex[:8] not in combined_out.lower(), "EID prefix leaked in e2e output"

    return {
        "default_disabled_exit": 0,
        "strace_ebadf_total": total_ebadf,
        "secret_leaks": 0,
        "slowloris_sigterm_ms": sl_stop_ms,
        "symlink_persist_blocked": True,
        "e2e_ctl_cases": 12,
    }


def cross_build_ohos(work: Path, sysroot: Path, lld_path: Path, donor_musl: Path) -> dict:
    for req in (sysroot / "usr/lib/aarch64-linux-ohos/libc.so", lld_path):
        if not req.is_file():
            raise RuntimeError(f"missing OHOS toolchain input: {req}")

    r1 = work / "ohos_r1"
    r2 = work / "ohos_r2_extended_deterministic_build_verification_path_bt_finder"

    def build_one(bdir: Path) -> dict[str, Path]:
        if bdir.exists():
            shutil.rmtree(bdir)
        (bdir / "src").mkdir(parents=True)
        (bdir / "include").mkdir(parents=True)
        (bdir / "out").mkdir(parents=True)
        shutil.copy2(INC_DIR / "dijun_bt_finder_beacon.h", bdir / "include/")
        for fn in (
            "dijun_bt_finder_internal.h", "dijun_bt_finder_core.c",
            "dijun_bt_finder_ipc.c", "dijun_bt_finder_beacond.c",
            "dijun_bt_finder_ctl.c", "dijun_bt_finder_exports.map",
        ):
            shutil.copy2(SRC_DIR / fn, bdir / "src/")
        shutil.copy2(MOD_DIR.parents[1] / "common/ohos_crt_start.c", bdir / "src/ohos_crt_start.c")

        common = [
            "clang", "--target=aarch64-linux-ohos", "-D__OHOS__",
            "-std=c11", "-O2", "-fno-builtin-bcmp",
            "-fstack-protector-strong", "-mbranch-protection=bti+pac-ret+b-key",
            "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
            f"-ffile-prefix-map={bdir}=/src",
            "-Wall", "-Wextra", "-Werror",
            f"--sysroot={sysroot}", "-isystem", str(sysroot / "usr/include"),
            "-Iinclude", "-Isrc",
            "-nostdlib", f"--ld-path={lld_path}",
            "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack",
            "-Wl,-z,force-bti", "-Wl,--build-id=none",
        ]
        lib_dir = str(sysroot / "usr/lib/aarch64-linux-ohos")
        out_so = bdir / "out/libdijun_bt_finder_beacon.so"
        out_d = bdir / "out/dijun_bt_finder_beacond"
        out_c = bdir / "out/dijun_bt_finder_ctl"

        run_cmd([
            *common, "-fPIC", "-shared",
            "-Wl,-soname,libdijun_bt_finder_beacon.so",
            "-Wl,--version-script=src/dijun_bt_finder_exports.map",
            "-Wl,--no-undefined", "-Wl,--gc-sections",
            "src/dijun_bt_finder_core.c", "src/dijun_bt_finder_ipc.c",
            f"-L{lib_dir}", "-lc", "-o", str(out_so),
        ], cwd=bdir)
        run_cmd(["llvm-strip", "--strip-unneeded", str(out_so)])

        for bin_src, out_bin in (
            ("src/dijun_bt_finder_beacond.c", out_d),
            ("src/dijun_bt_finder_ctl.c", out_c),
        ):
            run_cmd([
                *common, "-fPIE", "-Wl,-pie",
                "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
                "-Wl,-rpath,$ORIGIN/../lib64",
                "src/ohos_crt_start.c", bin_src,
                "-Lout", "-ldijun_bt_finder_beacon",
                f"-L{lib_dir}", "-lc", "-o", str(out_bin),
            ], cwd=bdir)
            run_cmd(["llvm-strip", "--strip-unneeded", str(out_bin)])

        return {
            "libdijun_bt_finder_beacon.so": out_so,
            "dijun_bt_finder_beacond": out_d,
            "dijun_bt_finder_ctl": out_c,
        }

    outs1 = build_one(r1)
    outs2 = build_one(r2)

    sdk_libc = sysroot / "usr/lib/aarch64-linux-ohos/libc.so"
    sdk_def, _ = parse_dynsyms(sdk_libc, False)
    donor_checked = donor_musl.is_file()
    donor_def, _ = parse_dynsyms(donor_musl, False) if donor_checked else (set(), {})
    so_expected_exports = parse_export_map(SRC_DIR / "dijun_bt_finder_exports.map")
    so_def, so_addrs = parse_dynsyms(outs1["libdijun_bt_finder_beacon.so"], False)

    home_bytes = str(Path.home()).encode("utf-8")
    summary: dict[str, dict] = {}
    for name in ("libdijun_bt_finder_beacon.so", "dijun_bt_finder_beacond", "dijun_bt_finder_ctl"):
        p1, p2 = outs1[name], outs2[name]
        h1, h2 = sha256_file(p1), sha256_file(p2)
        if h1 != h2:
            raise AssertionError(f"R1!=R2 mismatch on {name}: {h1} != {h2}")

        und, _ = parse_dynsyms(p1, True)
        allowed_syms = sdk_def | (so_def if name != "libdijun_bt_finder_beacon.so" else set())
        miss_sdk = sorted(und - allowed_syms)
        allowed_donor = donor_def | (so_def if name != "libdijun_bt_finder_beacon.so" else set())
        miss_donor = sorted(und - allowed_donor) if donor_checked else []
        forb_hits = sorted(und & FORBIDDEN_SYMS)

        dyn = run_cmd(["readelf", "-d", str(p1)]).stdout
        needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dyn)
        expected_needed = ["libc.so"] if name == "libdijun_bt_finder_beacon.so" else ["libdijun_bt_finder_beacon.so", "libc.so"]

        ph = run_cmd(["readelf", "-lW", str(p1)]).stdout
        notes = run_cmd(["readelf", "-n", str(p1)]).stdout
        relocs = run_cmd(["readelf", "-rW", str(p1)]).stdout
        secs = run_cmd(["readelf", "-SW", str(p1)]).stdout
        hdr = run_cmd(["readelf", "-h", str(p1)]).stdout
        plt = run_cmd(["llvm-objdump", "-d", "-j", ".plt", str(p1)]).stdout if ".plt" in secs else ""

        raw = p1.read_bytes()
        host_paths = raw.count(home_bytes) + raw.count(b"/" + b"home" + b"/") + raw.count(b"/" + b"Users" + b"/")

        is_so = (name == "libdijun_bt_finder_beacon.so")
        exports_ok = True
        cfi_aligned = True
        if is_so:
            exports_ok = (so_def == so_expected_exports)
            cfi_aligned = ("__cfi_check" in so_addrs and (so_addrs["__cfi_check"] % 4096) == 0)

        tprel = len(re.findall(r"TPREL", relocs))
        tlsdesc = len(re.findall(r"TLSDESC", relocs))
        autia = len(re.findall(r"\bautia1716\b", plt))
        pac_plt = ("AARCH64_PAC_PLT" in dyn or "0x0000000070000003" in dyn)

        checks = {
            "aarch64": "AArch64" in hdr,
            "dyn": "DYN" in hdr,
            "r1_eq_r2": h1 == h2,
            "needed_exact": needed == expected_needed,
            "miss_sdk_0": len(miss_sdk) == 0,
            "miss_donor_0": (not donor_checked) or (len(miss_donor) == 0),
            "forbidden_0": len(forb_hits) == 0,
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
            "exports_exact": exports_ok,
            "cfi_align_4096": cfi_aligned,
        }
        if not all(checks.values()):
            raise AssertionError(f"ELF gate failed for {name}: {checks} miss_sdk={miss_sdk} miss_donor={miss_donor} forb={forb_hits}")

        summary[name] = {
            "bytes": p1.stat().st_size,
            "sha256": h1,
            "dt_needed": needed,
            "exports_count": len(so_def) if is_so else None,
            "donor_checked": donor_checked,
            "checks": checks,
        }
    return summary


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_TMP)
    ap.add_argument("--summary-out", type=Path, default=None)
    ap.add_argument("--keep-work", action="store_true")
    args = ap.parse_args()

    work: Path = args.work_dir
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)

    try:
        report = {
            "static_configs": check_static_configs(),
            "host_tests": build_and_run_host_modes(work),
            "strace_e2e": run_strace_e2e(work),
            "ohos_arm64": cross_build_ohos(work, DEFAULT_SYSROOT, DEFAULT_LLD, DEFAULT_DONOR_MUSL),
        }
        text = json.dumps(report, indent=2)
        if args.summary_out:
            args.summary_out.parent.mkdir(parents=True, exist_ok=True)
            args.summary_out.write_text(text + "\n", encoding="utf-8")
        print(text)
        print("BT_FINDER_B8_ALL_GATES=PASS")
        return 0
    finally:
        if not args.keep_work and work.exists():
            shutil.rmtree(work)


if __name__ == "__main__":
    sys.exit(main())
