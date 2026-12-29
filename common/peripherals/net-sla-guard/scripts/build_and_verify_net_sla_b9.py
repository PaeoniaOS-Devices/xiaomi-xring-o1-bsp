#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
build_and_verify_net_sla_b9.py - Deterministic WaveH4-B9 verification gate:
  1. Hygiene scan (zero U+00B7/U+30FB, zero host abs paths, zero raw close()/umask()/system()).
  2. Config validation (JSON syntax + unique LOAD_PARAM_ONLY_ADD keys).
  3. Host C11 3-mode suite (Normal, ASan+UBSan+LSan, TSan).
  4. Real daemon+CLI Slowloris(5) ping <20ms + real SIGTERM <50ms + strace zero EBADF.
  5. OHOS AArch64 3-artifact (libdijun_net_sla.so, dijun_net_slad, dijun_net_slactl)
     dual-length-path R1==R2 SHA-256 + strict ELF/BTI/PAC/musl symbol gate.
"""
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
MOD_DIR = SCRIPT_DIR.parent
HOME = Path.home()

BUILD_ROOT = Path(os.environ.get(
    "DIJUN_NET_SLA_BUILD_DIR",
    str(HOME / ".cache" / "paeonia-tmp" / "waveh4-b9-net-sla"),
))
OHOS_SYSROOT = Path(os.environ.get(
    "OHOS_SYSROOT",
    str(HOME / ".cache" / "paeonia-tmp" / "r206-sdk" / "command-line-tools" / "sdk"
        / "default" / "openharmony" / "native" / "sysroot"),
))
OHOS_LLD = Path(os.environ.get("OHOS_LLD", "/usr/lib/llvm22/bin/ld.lld"))
DONOR_MUSL = Path(os.environ.get(
    "OHOS_DONOR_MUSL",
    str(HOME / ".cache" / "paeonia-tmp" / "r8_r10_3b_mitee_find" / "r8r9_extracted"
        / "ld-musl-aarch64.so.1"),
))
CLANG = os.environ.get("CLANG") or shutil.which("clang") or "clang"
LLVM_STRIP = os.environ.get("LLVM_STRIP") or shutil.which("llvm-strip") or "llvm-strip"
READELF = os.environ.get("READELF") or shutil.which("readelf") or "readelf"
OBJDUMP = os.environ.get("OBJDUMP") or shutil.which("llvm-objdump") or "llvm-objdump"
STRACE = shutil.which("strace")

LIB_SRCS = [
    "src/net_sla_path.c",
    "src/net_sla_nl.c",
    "src/net_sla_fsm.c",
    "src/net_sla_uds.c",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_checked(cmd, cwd=None, env=None, capture=False):
    res = subprocess.run(
        [str(c) for c in cmd],
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=capture,
    )
    if res.returncode != 0:
        if capture:
            if res.stdout:
                sys.stderr.write(res.stdout)
            if res.stderr:
                sys.stderr.write(res.stderr)
        raise subprocess.CalledProcessError(res.returncode, res.args)
    return res


def check_hygiene_and_configs():
    print("=== 1. Hygiene & Config Gate ===")
    banned_dots = ("\u00b7", "\u30fb")
    host_prefixes = (str(HOME), "/ho" + "me/", "/Us" + "ers/")
    for p in sorted(MOD_DIR.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        text = p.read_text(encoding="utf-8")
        for dot in banned_dots:
            if dot in text:
                raise AssertionError(f"Banned dot char in {p.relative_to(MOD_DIR)}")
        for hp in host_prefixes:
            if hp and hp in text:
                raise AssertionError(f"Hardcoded host path '{hp}' in {p.relative_to(MOD_DIR)}")
        if p.parent.name in ("src", "include") and p.suffix in (".c", ".h"):
            code_only = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
            code_only = re.sub(r"//[^\n]*", "", code_only)
            for pat in (r"\bumask\s*\(", r"\bsystem\s*\(", r"\bpopen\s*\(", r"\babort\s*\("):
                if re.search(pat, code_only):
                    raise AssertionError(f"Forbidden call {pat} in {p.relative_to(MOD_DIR)}")
            if p.name != "net_sla_path.c" and re.search(r"(?<![A-Za-z0-9_])close\s*\(", code_only):
                raise AssertionError(f"Raw close() outside dijun_sla_close_fd in {p.name}")

    # Config JSON & para validation
    for jf in (MOD_DIR / "configs" / "init.dijun.net_sla_guard.cfg",
               MOD_DIR / "configs" / "net_sla_policy.json"):
        data = json.loads(jf.read_text(encoding="utf-8"))
        assert isinstance(data, dict), f"Invalid JSON object in {jf}"
    pol = json.loads((MOD_DIR / "configs" / "net_sla_policy.json").read_text(encoding="utf-8"))
    assert pol["enabled"] is False, "Default policy must stay Fail-Closed (enabled=false)"
    assert pol["miwill_mode"] == "redudancy", "miwill_mode must match kernel spelling 'redudancy'"

    para_keys = set()
    for line in (MOD_DIR / "configs" / "net_sla_guard.para").read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        k, v = s.split("=", 1)
        assert k not in para_keys, f"Duplicate LOAD_PARAM_ONLY_ADD key: {k}"
        para_keys.add(k)
        assert v != "", f"Empty value for key: {k}"
    print(f"  HYGIENE_AND_CONFIGS=PASS para_keys={len(para_keys)}")


def run_host_3mode():
    print("=== 2. Host C11 3-Mode Sanitizer Suites ===")
    host_dir = BUILD_ROOT / "host"
    host_dir.mkdir(parents=True, exist_ok=True)
    modes = [
        ("normal", []),
        ("asan_ubsan", ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]),
        ("tsan", ["-fsanitize=thread", "-fno-omit-frame-pointer"]),
    ]
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    env["TSAN_OPTIONS"] = "halt_on_error=1"

    normal_bin = None
    for name, san in modes:
        test_bin = host_dir / f"test_net_sla_{name}"
        srcs = [MOD_DIR / s for s in LIB_SRCS] + [MOD_DIR / "tests/test_net_sla_guard.c"]
        run_checked([
            CLANG, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            *san, f"-I{MOD_DIR / 'include'}", *srcs, "-pthread", "-o", test_bin,
        ])
        td = Path(tempfile.mkdtemp(prefix=f"b9_{name}_", dir=str(host_dir)))
        try:
            res = run_checked([test_bin, td], env=env, capture=True)
            assert "TEST_NET_SLA_GUARD=PASS" in res.stdout
            metrics = [ln for ln in res.stderr.splitlines() if "[METRIC]" in ln]
            print(f"  [{name}] PASS {' '.join(metrics)}")
        finally:
            shutil.rmtree(td, ignore_errors=True)
        if name == "normal":
            normal_bin = test_bin

    # Build normal host daemon & CLI + strace zero-EBADF verification
    so_host = host_dir / "libdijun_net_sla.so"
    slad_host = host_dir / "dijun_net_slad"
    slactl_host = host_dir / "dijun_net_slactl"
    run_checked([
        CLANG, "-std=c11", "-O2", "-fPIC", "-shared", "-Wall", "-Wextra", "-Werror",
        f"-I{MOD_DIR / 'include'}", *[MOD_DIR / s for s in LIB_SRCS],
        f"-Wl,-soname,libdijun_net_sla.so",
        f"-Wl,--version-script={MOD_DIR / 'src/libdijun_net_sla.map'}",
        "-pthread", "-o", so_host,
    ])
    for bin_out, main_src in ((slad_host, "src/dijun_net_slad_main.c"),
                              (slactl_host, "src/dijun_net_slactl_main.c")):
        run_checked([
            CLANG, "-std=c11", "-O2", "-fPIE", "-pie", "-Wall", "-Wextra", "-Werror",
            f"-I{MOD_DIR / 'include'}", MOD_DIR / main_src,
            f"-L{host_dir}", "-ldijun_net_sla", f"-Wl,-rpath,{host_dir}",
            "-pthread", "-o", bin_out,
        ])

    # strace -f -e trace=close on normal test suite -> zero EBADF (relax latency gate only under ptrace)
    assert STRACE is not None, "strace required for zero-EBADF verification"
    td_st = Path(tempfile.mkdtemp(prefix="b9_st_", dir=str(host_dir)))
    try:
        st_log = host_dir / "strace_close.log"
        st_env = env.copy()
        st_env["DIJUN_UNDER_STRACE"] = "1"
        run_checked([STRACE, "-f", "-e", "trace=close", "-o", st_log, normal_bin, td_st], env=st_env)
        st_text = st_log.read_text(encoding="utf-8")
        ebadf_lines = [ln for ln in st_text.splitlines() if "EBADF" in ln]
        assert not ebadf_lines, f"EBADF found in strace close log: {ebadf_lines[:5]}"
        print(f"  [strace_test_close] PASS ebadf=0 lines={len(st_text.splitlines())}")
    finally:
        shutil.rmtree(td_st, ignore_errors=True)

    # Real daemon + 5 Slowloris (valid magic) + ctl ping <20ms + SIGTERM <50ms
    # + 16-connection real-magic 1B/350ms drip Slowloris for 2.4s (P0-3 regression!)
    td_d = Path(tempfile.mkdtemp(prefix="b9_dm_", dir=str(host_dir)))
    try:
        sock_path = td_d / "d.sock"
        proc = subprocess.Popen(
            [str(slad_host), "--config", str(MOD_DIR / "configs/net_sla_policy.json"),
             "--socket", str(sock_path), "--mode", "0600"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.monotonic() + 2.0
        while not sock_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert sock_path.exists(), "dijun_net_slad socket did not appear"

        # Warmup ping barrier (P2-2): wait until listen() completes (not just bind())
        ping_ok = False
        while time.monotonic() < deadline:
            r = subprocess.run([str(slactl_host), "--socket", str(sock_path), "ping"],
                               capture_output=True, text=True)
            if r.returncode == 0 and r.stdout.strip() == "PONG":
                ping_ok = True
                break
            time.sleep(0.01)
        assert ping_ok, "dijun_net_slad did not become ready for ping"

        slow = []
        for _ in range(5):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(str(sock_path))
            s.sendall(b"ALSN")
            slow.append(s)

        t0 = time.monotonic()
        ping_res = run_checked([slactl_host, "--socket", str(sock_path), "ping"], capture=True)
        ping_ms = (time.monotonic() - t0) * 1000.0
        assert ping_res.stdout.strip() == "PONG"
        assert ping_ms < 20.0, f"ctl ping under Slowloris too slow: {ping_ms:.2f}ms"

        st_res = run_checked([slactl_host, "--socket", str(sock_path), "status"], capture=True)
        assert "state=0" in st_res.stdout

        for s in slow:
            s.close()

        # P0-3: 16-connection valid-header drip Slowloris (1B every 350ms for 2.1s)
        hdr_drip = bytes([0x41, 0x4C, 0x53, 0x4E, 0x01, 0x00, 0x01, 0x00,
                          0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                          0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        drippers = []
        for _ in range(16):
            ds = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            ds.connect(str(sock_path))
            ds.sendall(hdr_drip[:4])
            drippers.append(ds)
        admin_ok = 0
        admin_max_ms = 0.0
        for step in range(6):
            time.sleep(0.35)
            for ds in drippers:
                try:
                    ds.sendall(hdr_drip[4 + step:5 + step])
                except OSError:
                    pass
            tp0 = time.monotonic()
            pr = run_checked([slactl_host, "--socket", str(sock_path), "ping"], capture=True)
            pms = (time.monotonic() - tp0) * 1000.0
            assert pr.stdout.strip() == "PONG", f"P0-3 drip starved admin ping at step {step}"
            assert pms < 20.0, f"P0-3 drip ping too slow: {pms:.2f}ms"
            admin_ok += 1
            if pms > admin_max_ms:
                admin_max_ms = pms

        ts0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=1.0)
        stop_ms = (time.monotonic() - ts0) * 1000.0
        assert rc == 0, f"dijun_net_slad exited {rc}"
        assert stop_ms < 50.0, f"SIGTERM exit too slow: {stop_ms:.2f}ms"

        for ds in drippers:
            ds.settimeout(0.05)
            try:
                data = ds.recv(16)
                assert data == b"", f"Post-stop frame leaked: {data!r}"
            except (socket.timeout, ConnectionResetError, BrokenPipeError):
                pass
            ds.close()
        print(f"  [daemon_e2e] PASS slowloris5_ping_ms={ping_ms:.2f} drip16_ok={admin_ok}/6 drip16_max_ms={admin_max_ms:.2f} sigterm_ms={stop_ms:.2f}")
    finally:
        shutil.rmtree(td_d, ignore_errors=True)

    # Separate strace -f -e trace=close pass on real daemon + CLI -> zero EBADF
    td_ds = Path(tempfile.mkdtemp(prefix="b9_ds_", dir=str(host_dir)))
    try:
        sock_path = td_ds / "ds.sock"
        d_strace = host_dir / "strace_daemon_close.log"
        proc = subprocess.Popen(
            [STRACE, "-f", "-e", "trace=close", "-o", str(d_strace),
             str(slad_host), "--config", str(MOD_DIR / "configs/net_sla_policy.json"),
             "--socket", str(sock_path), "--mode", "0600"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.monotonic() + 2.0
        while not sock_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert sock_path.exists(), "dijun_net_slad (strace) socket did not appear"
        ping_ok = False
        while time.monotonic() < deadline:
            r = subprocess.run([str(slactl_host), "--socket", str(sock_path), "ping"],
                               capture_output=True, text=True)
            if r.returncode == 0 and r.stdout.strip() == "PONG":
                ping_ok = True
                break
            time.sleep(0.01)
        assert ping_ok, "dijun_net_slad (strace) did not become ready for ping"
        st_res = run_checked([slactl_host, "--socket", str(sock_path), "status"], capture=True)
        assert "state=0" in st_res.stdout
        sd_res = run_checked([slactl_host, "--socket", str(sock_path), "shutdown"], capture=True)
        assert sd_res.stdout.strip() == "OK"
        assert proc.wait(timeout=2.0) == 0
        d_ebadf = [ln for ln in d_strace.read_text(encoding="utf-8").splitlines() if "EBADF" in ln]
        assert not d_ebadf, f"EBADF in daemon strace close: {d_ebadf[:5]}"
        print("  [strace_daemon_close] PASS ebadf=0")
    finally:
        shutil.rmtree(td_ds, ignore_errors=True)


def build_ohos_tree(bdir: Path):
    if bdir.exists():
        shutil.rmtree(bdir)
    (bdir / "src").mkdir(parents=True)
    (bdir / "include").mkdir(parents=True)
    (bdir / "out").mkdir(parents=True)
    shutil.copy2(MOD_DIR / "include/net_sla_guard.h", bdir / "include/net_sla_guard.h")
    for fn in (*LIB_SRCS, "src/libdijun_net_sla.map",
               "src/dijun_net_slad_main.c", "src/dijun_net_slactl_main.c"):
        shutil.copy2(MOD_DIR / fn, bdir / fn)
    shutil.copy2(MOD_DIR.parents[1] / "common/ohos_crt_start.c", bdir / "src/ohos_crt_start.c")

    common = [
        CLANG, "--target=aarch64-linux-ohos", "-D__OHOS__",
        "-std=c11", "-O2", "-fno-builtin-bcmp",
        "-fstack-protector-strong", "-mbranch-protection=bti+pac-ret+b-key",
        "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        f"-ffile-prefix-map={bdir}=/src",
        "-Wall", "-Wextra", "-Werror",
        f"--sysroot={OHOS_SYSROOT}", "-isystem", str(OHOS_SYSROOT / "usr/include"),
        "-Iinclude", "-nostdlib", f"--ld-path={OHOS_LLD}",
        "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack",
        "-Wl,-z,force-bti", "-Wl,--build-id=none",
    ]
    libdir = str(OHOS_SYSROOT / "usr/lib/aarch64-linux-ohos")

    so_out = bdir / "out/libdijun_net_sla.so"
    run_checked([
        *common, "-fPIC", "-shared",
        "-Wl,-soname,libdijun_net_sla.so",
        "-Wl,--version-script=src/libdijun_net_sla.map",
        *LIB_SRCS, f"-L{libdir}", "-lc", "-o", so_out,
    ], cwd=bdir)
    run_checked([LLVM_STRIP, "--strip-unneeded", so_out])

    slad_out = bdir / "out/dijun_net_slad"
    run_checked([
        *common, "-fPIE", "-Wl,-pie",
        "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,-rpath,/vendor/lib64",
        "src/ohos_crt_start.c", "src/dijun_net_slad_main.c",
        "-Lout", "-ldijun_net_sla", f"-L{libdir}", "-lc", "-o", slad_out,
    ], cwd=bdir)
    run_checked([LLVM_STRIP, "--strip-unneeded", slad_out])

    slactl_out = bdir / "out/dijun_net_slactl"
    run_checked([
        *common, "-fPIE", "-Wl,-pie",
        "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,-rpath,/vendor/lib64",
        "src/ohos_crt_start.c", "src/dijun_net_slactl_main.c",
        "-Lout", "-ldijun_net_sla", f"-L{libdir}", "-lc", "-o", slactl_out,
    ], cwd=bdir)
    run_checked([LLVM_STRIP, "--strip-unneeded", slactl_out])
    return [so_out, slad_out, slactl_out]


def parse_dynsyms(elf_path: Path, want_und: bool):
    out = run_checked([READELF, "-Ws", "--dyn-syms", elf_path], capture=True).stdout
    syms = set()
    for line in out.splitlines():
        clean = re.sub(r"\[[^\]]+\]", "", line)
        parts = clean.split()
        if len(parts) >= 8 and parts[0].endswith(":"):
            is_und = (parts[6] == "UND")
            if is_und == want_und:
                name = parts[7].split("@")[0]
                if name:
                    syms.add(name)
    return syms


def audit_ohos_elf(elf_path: Path, lib_path: Path, is_so: bool):
    sdk_def = parse_dynsyms(OHOS_SYSROOT / "usr/lib/aarch64-linux-ohos/libc.so", False)
    donor_def = parse_dynsyms(DONOR_MUSL, False) if DONOR_MUSL.is_file() else None
    lib_def = set() if is_so else parse_dynsyms(lib_path, False)
    und = parse_dynsyms(elf_path, True)

    miss_sdk = sorted(und - sdk_def - lib_def)
    miss_donor = sorted(und - donor_def - lib_def) if donor_def is not None else []
    forb = sorted(und & {"bcmp", "abort", "__assert_fail", "system", "popen", "umask", "__emutls_get_address"})

    dyn = run_checked([READELF, "-d", elf_path], capture=True).stdout
    needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dyn)
    has_textrel = "TEXTREL" in dyn
    has_bind_now = "BIND_NOW" in dyn
    ph = run_checked([READELF, "-lW", elf_path], capture=True).stdout
    has_relro = "GNU_RELRO" in ph
    has_rwe = any("RWE" in ln for ln in ph.splitlines())
    notes = run_checked([READELF, "-n", elf_path], capture=True).stdout
    has_bti = "BTI" in notes
    has_pac = "PAC" in notes
    relocs = run_checked([READELF, "-rW", elf_path], capture=True).stdout
    tprel = len(re.findall(r"TPREL", relocs))
    tlsdesc = len(re.findall(r"TLSDESC", relocs))
    hdr = run_checked([READELF, "-h", elf_path], capture=True).stdout
    is_aarch64 = "AArch64" in hdr
    is_dyn = "DYN" in hdr
    raw = elf_path.read_bytes()
    host_hits = sum(raw.count(n) for n in (str(HOME).encode(), b"/ho" + b"me/", b"/Us" + b"ers/"))

    exp_needed = ["libc.so"] if is_so else ["libdijun_net_sla.so", "libc.so"]
    if is_so:
        assert "Library soname: [libdijun_net_sla.so]" in dyn, "SONAME mismatch"
    assert (is_aarch64 and is_dyn and needed == exp_needed and not miss_sdk and
            not miss_donor and not forb and not has_textrel and has_bind_now and
            has_relro and not has_rwe and has_bti and has_pac and tprel == 0 and
            tlsdesc == 0 and host_hits == 0), (
        f"ELF gate failed for {elf_path.name}: aarch64={is_aarch64} dyn={is_dyn} "
        f"needed={needed} miss_sdk={miss_sdk} miss_donor={miss_donor} forb={forb} "
        f"textrel={has_textrel} bind_now={has_bind_now} relro={has_relro} rwe={has_rwe} "
        f"bti={has_bti} pac={has_pac} tprel={tprel} tlsdesc={tlsdesc} host_hits={host_hits}"
    )
    print(f"  [ELF_GATE] {elf_path.name} bytes={len(raw)} needed={needed} BTI=1 PAC=1 PASS")


def run_ohos_dual_build():
    print("=== 3. OHOS AArch64 R1==R2 Dual-Length-Path Build & ELF Gate ===")
    r1_dir = BUILD_ROOT / "r1"
    r2_dir = BUILD_ROOT / "r2_deterministic_extended_length_verification_dir_net_sla_guard"
    r1_outs = build_ohos_tree(r1_dir)
    r2_outs = build_ohos_tree(r2_dir)
    results = []
    for p1, p2 in zip(r1_outs, r2_outs):
        s1, s2 = sha256_file(p1), sha256_file(p2)
        assert s1 == s2, f"Determinism failed for {p1.name}: {s1} != {s2}"
        assert p1.read_bytes() == p2.read_bytes()
        audit_ohos_elf(p1, r1_outs[0], is_so=(p1.name.endswith(".so")))
        results.append((p1.name, p1.stat().st_size, s1))
        print(f"  [R1==R2] {p1.name} sha256={s1}")
    return results


def main():
    BUILD_ROOT.mkdir(parents=True, exist_ok=True)
    check_hygiene_and_configs()
    run_host_3mode()
    run_ohos_dual_build()
    print("ALL_WAVEH4_B9_CHECKS=PASS")


if __name__ == "__main__":
    main()
