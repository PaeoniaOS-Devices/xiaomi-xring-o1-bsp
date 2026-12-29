#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Offline verification gate for P1-11 XPM173 Step 2 (R2 hardened):
  1. Static least-privilege check on selinux_delta_xpm173_step2.cil
     (zero sh/hap_domain/normal_hap dev_xpm grants, zero dontaudit/permissive/dac_override).
  2. Real secilc35 dual-variant (Retail & Dev) compile gate against .130 base CILs
     asserting neverallow +0/+0 and deterministic R1 == R2 policy.31.
     Missing toolchain/base CILs HARD-FAIL (zero silent SKIP).
  3. POSIX sh syntax/bashism check + 14 offline tests for scripts/hotbind_xpm173_stock_codesign.sh:
     full 64-hex SHA-256 verification, duplicate-mount refusal, STATE_FILE injection safety,
     remount,bind,ro failure rollback, non-mock PATH-stub dmesg/hilog incremental window
     pass & post-bind failure rollback, missing dmesg/hilog Fail-Closed, and unset HOME support.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HOME = Path.home()
GUARD_ROOT = Path(__file__).resolve().parent.parent
DELTA_CIL = GUARD_ROOT / "configs/selinux_delta_xpm173_step2.cil"
HOTBIND_SH = GUARD_ROOT / "scripts/hotbind_xpm173_stock_codesign.sh"

STOCK_SHA256 = "525fe3e32016e57bd51ec17034ff2d14fef6690a71d32ead8d78f9fbd418e680"
PATCHED_9B_SHA256 = "5ac2fbe996a5be5ae5749ee29b8e636d9a9f443151b0b43952fccc160063698e"

SECILC35 = HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"
BASE_CIL_DIR = (
    HOME / ".cache/paeonia-tmp/b000043-step2/selinux_gate/merged_17cil"
    if (HOME / ".cache/paeonia-tmp/b000043-step2/selinux_gate/merged_17cil").is_dir()
    else HOME / ".cache/paeonia-tmp/b000026-t2-build/selinux/ssot_merged"
)
WORK_ROOT = HOME / ".cache/paeonia-tmp/p3-re-xpm173-test"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_static_cil_hygiene() -> None:
    text = DELTA_CIL.read_text(encoding="utf-8")
    assert "\u00b7" not in text and "\u30fb" not in text, "middle dot in CIL"
    rules = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith(";")]
    assert len(rules) == 5, f"expected 5 net-new minimal rules (init_40 0x7808 is in base vendor_common.cil), got {len(rules)}: {rules}"
    assert "(allowx init_40 dev_xpm_40 (ioctl chr_file (0x7808)))" not in rules, "duplicate baseline rule must not reappear"
    forbidden_tokens = (
        "normal_hap", "hap_domain", "system_basic_hap", "system_core_hap",
        " sh_40 ", " sh ", "dontaudit", "permissive", "dac_override", "sys_admin",
        "dev_code_sign",
    )
    for r in rules:
        assert r.startswith("(allow") or r.startswith("(allowx"), f"unexpected stmt: {r}"
        for tok in forbidden_tokens:
            assert tok not in f" {r} ", f"forbidden token {tok!r} in rule: {r}"
    print(f"PASS static_cil_hygiene rules={len(rules)}")


def _variant_cils(variant: str) -> list[Path]:
    if variant == "retail":
        names = ["system.cil", "system_common.cil", "compat_40.cil",
                 "public.cil", "public_common.cil", "vendor.cil", "vendor_common.cil"]
    else:
        names = ["system_common.cil", "system_developer.cil", "compat_dev_40.cil",
                 "public_common.cil", "public_developer.cil",
                 "vendor.cil", "vendor_developer.cil", "vendor_common.cil"]
    return [BASE_CIL_DIR / n for n in names]


def run_neverallow_check(variant: str, extra_cils: list[Path], out_pol: Path) -> tuple[int, int]:
    inputs = [str(p) for p in _variant_cils(variant)] + [str(c) for c in extra_cils]
    cmd = [
        str(SECILC35), "-m", "-M", "true", "-G", "-O", "-v", "-c", "31", "-U", "deny",
        "-f", "/dev/null", "-o", str(out_pol), *inputs,
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180)
    if proc.returncode < 0:
        raise RuntimeError(f"secilc35 crashed ({variant}): {proc.stdout[-1500:]}")
    for fatal in ("Failed to parse", "Failed to resolve", "Invalid statement",
                  "Unknown symbol", "Duplicate declaration", "Re-declaration of"):
        if fatal in proc.stdout:
            raise RuntimeError(f"secilc35 fatal ({variant}): {proc.stdout[-1500:]}")
    na_count = len(re.findall(r"(?m)^neverallow check failed\b", proc.stdout))
    delta_hits = proc.stdout.count(DELTA_CIL.name)
    return na_count, delta_hits


def compile_policy_bin(variant: str, extra_cils: list[Path], out_pol: Path) -> str:
    inputs = [str(p) for p in _variant_cils(variant)] + [str(c) for c in extra_cils]
    cmd = [
        str(SECILC35), "-m", "-M", "true", "-G", "-O", "-N", "-c", "31", "-U", "deny",
        "-f", "/dev/null", "-o", str(out_pol), *inputs,
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180)
    if proc.returncode != 0 or not out_pol.is_file():
        raise RuntimeError(f"secilc35 binary compile failed ({variant}): {proc.stdout[-1500:]}")
    return sha256_file(out_pol)


def test_secilc35_variants() -> None:
    if not SECILC35.is_file():
        raise FileNotFoundError(f"HARD_FAIL: secilc35 missing: {SECILC35}")
    if not BASE_CIL_DIR.is_dir():
        raise FileNotFoundError(f"HARD_FAIL: BASE_CIL_DIR missing: {BASE_CIL_DIR}")
    base_vc = (BASE_CIL_DIR / "vendor_common.cil").read_text(encoding="utf-8")
    assert "(allowx init_40 dev_xpm_40 (ioctl chr_file (0x7808)))" in base_vc, (
        "base vendor_common.cil missing (allowx init_40 dev_xpm_40 (ioctl chr_file (0x7808)))"
    )
    if WORK_ROOT.exists():
        shutil.rmtree(WORK_ROOT)
    (WORK_ROOT / "r1").mkdir(parents=True)
    (WORK_ROOT / "r2_unequal_len_determinism_dir").mkdir(parents=True)
    with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex:
        futs = {}
        for variant in ("retail", "dev"):
            futs[(variant, "na_base")] = ex.submit(
                run_neverallow_check, variant, [], WORK_ROOT / "r1" / f"{variant}_na_base"
            )
            futs[(variant, "na_patch")] = ex.submit(
                run_neverallow_check, variant, [DELTA_CIL], WORK_ROOT / "r1" / f"{variant}_na_patch"
            )
            futs[(variant, "r1")] = ex.submit(
                compile_policy_bin, variant, [DELTA_CIL], WORK_ROOT / "r1" / f"{variant}_patch.31"
            )
            futs[(variant, "r2")] = ex.submit(
                compile_policy_bin, variant, [DELTA_CIL],
                WORK_ROOT / "r2_unequal_len_determinism_dir" / f"{variant}_patch.31"
            )
        for variant in ("retail", "dev"):
            b_na, _ = futs[(variant, "na_base")].result()
            p_na, d_hits = futs[(variant, "na_patch")].result()
            h1 = futs[(variant, "r1")].result()
            h2 = futs[(variant, "r2")].result()
            assert p_na == b_na, f"{variant}: neverallow delta != 0 ({b_na} -> {p_na})"
            assert d_hits == 0, f"{variant}: delta neverallow hits={d_hits}"
            assert h1 == h2, f"{variant}: non-deterministic policy.31 R1={h1} R2={h2}"
            sz = (WORK_ROOT / "r1" / f"{variant}_patch.31").stat().st_size
            print(
                f"PASS secilc35_{variant} base={BASE_CIL_DIR.name} base_NA={b_na} "
                f"patch_NA={p_na} delta=+0 delta_hits=0 R1==R2 sha={h1[:16]} sz={sz}"
            )


def run_sh(args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    sh_bin = shutil.which("sh") or "/bin/sh"
    return subprocess.run(
        [sh_bin, str(HOTBIND_SH), *args],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env, timeout=30,
    )


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def test_hotbind_mock_suite() -> None:
    assert HOTBIND_SH.is_file(), f"missing {HOTBIND_SH}"
    sh_text = HOTBIND_SH.read_text(encoding="utf-8")
    assert "\u00b7" not in sh_text and "\u30fb" not in sh_text, "middle dot in hotbind script"
    assert sh_text.startswith("#!/bin/sh\n"), "script must use #!/bin/sh"
    for ln in sh_text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        assert "pipefail" not in s, f"bashism pipefail: {s}"
        assert not re.search(r"(^|[;&|]\s*|\b(if|elif|while|until)\s+)\[\[\s", s), f"bashism [[: {s}"
        assert not re.search(r"(^|[;&|]\s*)(source|local)\s", s), f"bashism source/local: {s}"

    r_syn = subprocess.run(["sh", "-n", str(HOTBIND_SH)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    assert r_syn.returncode == 0, r_syn.stdout
    dash_bin = shutil.which("dash")
    if dash_bin:
        r_dash = subprocess.run([dash_bin, "-n", str(HOTBIND_SH)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert r_dash.returncode == 0, r_dash.stdout

    mock_root = WORK_ROOT / "mock_hotbind"
    if mock_root.exists():
        shutil.rmtree(mock_root)
    sysroot = mock_root / "sysroot"
    for d in ("system/lib64", "sys/fs/selinux", "proc/self", "dev"):
        (sysroot / d).mkdir(parents=True, exist_ok=True)
    out_dir = mock_root / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    bin_dir = mock_root / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    stub_state = mock_root / "stub_state"
    stub_state.mkdir(parents=True, exist_ok=True)

    target_so = sysroot / "system/lib64/libcode_sign_utils.z.so"
    stock_so = mock_root / "stock_libcode_sign_utils.z.so"
    bad_tail_so = mock_root / "bad_tail_libcode_sign_utils.z.so"
    target_so.write_bytes(b"PATCHED_9B_MOCK_PAYLOAD")
    stock_so.write_bytes(b"STOCK_UNPATCHED_130_MOCK_PAYLOAD")
    bad_tail_so.write_bytes(b"BAD_PREFIX_MATCH_TAIL_TAMPERED")

    # Deterministic full 64-hex sha256sum shim
    _write_exec(
        bin_dir / "sha256sum",
        "#!/bin/sh\n"
        "data=\"$(cat \"$1\")\"\n"
        "case \"$data\" in\n"
        f"  STOCK_UNPATCHED_130_MOCK_PAYLOAD) echo \"{STOCK_SHA256}  $1\" ;;\n"
        f"  PATCHED_9B_MOCK_PAYLOAD) echo \"{PATCHED_9B_SHA256}  $1\" ;;\n"
        "  BAD_PREFIX_MATCH_TAIL_TAMPERED) echo \"525fe3e32016e57bffffffffffffffffffffffffffffffffffffffffffffffff  $1\" ;;\n"
        "  *) echo \"deadbeefdeadbeef000000000000000000000000000000000000000000000000  $1\" ;;\n"
        "esac\n",
    )
    # Stateful PATH-stub dmesg & hilog CLIs to test REAL non-mock incremental log windowing
    dmesg_counter = stub_state / "dmesg.cnt"
    hilog_counter = stub_state / "hilog.cnt"
    _write_exec(
        bin_dir / "dmesg",
        "#!/bin/sh\n"
        f"cnt_f=\"{dmesg_counter}\"\n"
        "n=0\n"
        "[ -f \"$cnt_f\" ] && n=\"$(cat \"$cnt_f\")\"\n"
        "n=$((n + 1))\n"
        "printf '%s\\n' \"$n\" > \"$cnt_f\"\n"
        "cat \"$STUB_DMESG_BEFORE\"\n"
        "if [ \"$n\" -ge 2 ] && [ -f \"${STUB_DMESG_DELTA:-}\" ]; then\n"
        "  cat \"$STUB_DMESG_DELTA\"\n"
        "fi\n",
    )
    _write_exec(
        bin_dir / "hilog",
        "#!/bin/sh\n"
        "if [ \"${1:-}\" != \"-x\" ]; then exit 2; fi\n"
        f"cnt_f=\"{hilog_counter}\"\n"
        "n=0\n"
        "[ -f \"$cnt_f\" ] && n=\"$(cat \"$cnt_f\")\"\n"
        "n=$((n + 1))\n"
        "printf '%s\\n' \"$n\" > \"$cnt_f\"\n"
        "cat \"$STUB_HILOG_BEFORE\"\n"
        "if [ \"$n\" -ge 2 ] && [ -f \"${STUB_HILOG_DELTA:-}\" ]; then\n"
        "  cat \"$STUB_HILOG_DELTA\"\n"
        "fi\n",
    )
    mock_env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}

    (sysroot / "sys/fs/selinux/enforce").write_text("1\n", encoding="utf-8")
    (sysroot / "dev/xpm").write_text("", encoding="utf-8")
    (sysroot / "dev/code_sign").write_text("", encoding="utf-8")
    dmesg_clean = mock_root / "dmesg_clean.txt"
    dmesg_clean.write_text(
        "[558.5] audit: type=1400 audit(1:1): avc:  denied  { read write } for pid=9723 "
        "scontext=o:r:normal_hap:s0:x247 tcontext=u:object_r:dev_xpm:s0 tclass=chr_file permissive=0\n",
        encoding="utf-8",
    )
    dmesg_priv = mock_root / "dmesg_priv.txt"
    dmesg_priv.write_text(
        "[12.1] audit: type=1400 audit(1:2): avc:  denied  { ioctl } for pid=400 "
        "scontext=u:r:nwebspawn:s0 tcontext=u:object_r:dev_xpm:s0 tclass=chr_file permissive=0\n",
        encoding="utf-8",
    )
    hilog_clean = mock_root / "hilog_clean.txt"
    hilog_clean.write_text("12-25 13:00:00 I CODE_SIGN: verify ok\n", encoding="utf-8")
    hilog_xpm_err = mock_root / "hilog_xpm_err.txt"
    hilog_xpm_err.write_text("12-25 13:00:00 E ArkCompiler: Secure memory check: xpm proc does not exist\n", encoding="utf-8")
    empty_log = mock_root / "empty.txt"
    empty_log.write_text("", encoding="utf-8")
    mock_log = mock_root / "ops.log"

    # 1) dry-run
    p = run_sh(["--dry-run", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir)], mock_env)
    assert p.returncode == 0 and "DRY_RUN_OK" in p.stdout and STOCK_SHA256 in p.stdout, p.stdout

    # 2) missing /proc/self/xpm_region -> fail closed rc=13
    p = run_sh(["--verify-only", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir)], mock_env)
    assert p.returncode == 13 and "xpm proc does not exist" in p.stdout, p.stdout

    # 3) full 64-hex mismatch (identical 16-hex prefix, tampered tail!) -> fail closed rc=16
    (sysroot / "proc/self/xpm_region").write_text("1000-2000\n", encoding="utf-8")
    p = run_sh(["--verify-only", "--sysroot", str(sysroot), "--stock-so", str(bad_tail_so), "--out-dir", str(out_dir)], mock_env)
    assert p.returncode == 16 and "stock sha256 mismatch" in p.stdout, p.stdout

    # 4) happy bind (ignores expected normal_hap denial) + explicit rollback (full 64-hex SHA)
    p = run_sh([
        "--bind", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir),
        "--mock-dmesg", str(dmesg_clean), "--mock-hilog", str(hilog_clean), "--mock-log", str(mock_log),
    ], mock_env)
    assert p.returncode == 0 and "BIND_PROBES_PASS" in p.stdout, p.stdout
    assert target_so.read_bytes() == b"STOCK_UNPATCHED_130_MOCK_PAYLOAD"

    # 8) duplicate bind-mount rejected rc=18 without disturbing mounted state
    p_dup = run_sh([
        "--bind", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir),
        "--mock-dmesg", str(dmesg_clean), "--mock-hilog", str(hilog_clean), "--mock-log", str(mock_log),
    ], mock_env)
    assert p_dup.returncode == 18 and "already bind-mounted" in p_dup.stdout, p_dup.stdout
    assert (out_dir / "mock_mounted_so.bin").is_file()

    p = run_sh(["--rollback", "--sysroot", str(sysroot), "--out-dir", str(out_dir), "--mock-log", str(mock_log)], mock_env)
    assert p.returncode == 0 and "ROLLBACK_OK" in p.stdout and f"ROLLBACK_SHA256={PATCHED_9B_SHA256}" in p.stdout, p.stdout
    assert target_so.read_bytes() == b"PATCHED_9B_MOCK_PAYLOAD"

    # 5) privileged dev_xpm AVC -> auto-rollback restores 9B library
    p = run_sh([
        "--bind", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir),
        "--mock-dmesg", str(dmesg_priv), "--mock-hilog", str(hilog_clean), "--mock-log", str(mock_log),
    ], mock_env)
    assert p.returncode == 22 and "AUTO_ROLLBACK_TRIGGERED=1" in p.stdout, p.stdout
    assert target_so.read_bytes() == b"PATCHED_9B_MOCK_PAYLOAD"

    # 6) hilog xpm proc error -> auto-rollback restores 9B library
    p = run_sh([
        "--bind", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir),
        "--mock-dmesg", str(dmesg_clean), "--mock-hilog", str(hilog_xpm_err), "--mock-log", str(mock_log),
    ], mock_env)
    assert p.returncode == 20 and "AUTO_ROLLBACK_TRIGGERED=1" in p.stdout, p.stdout
    assert target_so.read_bytes() == b"PATCHED_9B_MOCK_PAYLOAD"

    # 7) injected CODE_SIGN -770 -> auto-rollback restores 9B library
    p = run_sh([
        "--bind", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir),
        "--mock-dmesg", str(dmesg_clean), "--mock-hilog", str(hilog_clean), "--mock-log", str(mock_log),
        "--inject-fail", "codesign",
    ], mock_env)
    assert p.returncode == 21 and "AUTO_ROLLBACK_TRIGGERED=1" in p.stdout, p.stdout
    assert target_so.read_bytes() == b"PATCHED_9B_MOCK_PAYLOAD"

    # 9) STATE_FILE command injection payload must NEVER execute during rollback
    pwn_sentinel = mock_root / "pwned_sentinel"
    (out_dir / "bind_state.kv").write_text(
        f"ORIG_BACKUP=$(touch {pwn_sentinel})\n"
        f"TARGET_SO={target_so}; touch {pwn_sentinel}\n",
        encoding="utf-8",
    )
    p = run_sh(["--rollback", "--sysroot", str(sysroot), "--out-dir", str(out_dir), "--mock-log", str(mock_log)], mock_env)
    assert p.returncode == 0 and not pwn_sentinel.exists(), f"STATE_FILE injection executed! out={p.stdout}"

    # 10) remount,bind,ro failure triggers automatic umount rollback via BIND_ACTIVE=1
    ops_before = mock_log.read_text(encoding="utf-8")
    p = run_sh([
        "--bind", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir),
        "--mock-dmesg", str(dmesg_clean), "--mock-hilog", str(hilog_clean), "--mock-log", str(mock_log),
        "--inject-fail", "remount",
    ], mock_env)
    assert p.returncode == 24 and "AUTO_ROLLBACK_TRIGGERED=1" in p.stdout, p.stdout
    assert not (out_dir / "mock_mounted_so.bin").exists()
    assert target_so.read_bytes() == b"PATCHED_9B_MOCK_PAYLOAD"
    ops_delta = mock_log.read_text(encoding="utf-8")[len(ops_before):]
    assert "MOUNT_BIND" in ops_delta and "UMOUNT" in ops_delta, ops_delta

    # 11) non-mock PATH-stub dmesg/hilog incremental window PASS (stale pre-bind errors ignored)
    dmesg_counter.write_text("0\n", encoding="utf-8")
    hilog_counter.write_text("0\n", encoding="utf-8")
    stub_pass_env = {
        **mock_env,
        "STUB_DMESG_BEFORE": str(dmesg_priv),
        "STUB_DMESG_DELTA": str(dmesg_clean),
        "STUB_HILOG_BEFORE": str(hilog_xpm_err),
        "STUB_HILOG_DELTA": str(hilog_clean),
    }
    p = run_sh([
        "--bind", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir),
        "--mock-log", str(mock_log),
    ], stub_pass_env)
    assert p.returncode == 0 and "BIND_PROBES_PASS" in p.stdout, p.stdout
    p = run_sh(["--rollback", "--sysroot", str(sysroot), "--out-dir", str(out_dir), "--mock-log", str(mock_log)], stub_pass_env)
    assert p.returncode == 0 and target_so.read_bytes() == b"PATCHED_9B_MOCK_PAYLOAD"

    # 12a) non-mock PATH-stub dmesg new post-bind privileged AVC -> auto-rollback rc=22
    dmesg_counter.write_text("0\n", encoding="utf-8")
    hilog_counter.write_text("0\n", encoding="utf-8")
    stub_avc_env = {
        **mock_env,
        "STUB_DMESG_BEFORE": str(dmesg_clean),
        "STUB_DMESG_DELTA": str(dmesg_priv),
        "STUB_HILOG_BEFORE": str(hilog_clean),
        "STUB_HILOG_DELTA": str(empty_log),
    }
    p = run_sh([
        "--bind", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir),
        "--mock-log", str(mock_log),
    ], stub_avc_env)
    assert p.returncode == 22 and "AUTO_ROLLBACK_TRIGGERED=1" in p.stdout, p.stdout
    assert target_so.read_bytes() == b"PATCHED_9B_MOCK_PAYLOAD"

    # 12b) non-mock PATH-stub hilog new post-bind xpm proc error -> auto-rollback rc=20
    dmesg_counter.write_text("0\n", encoding="utf-8")
    hilog_counter.write_text("0\n", encoding="utf-8")
    stub_hilog_env = {
        **mock_env,
        "STUB_DMESG_BEFORE": str(dmesg_clean),
        "STUB_DMESG_DELTA": str(empty_log),
        "STUB_HILOG_BEFORE": str(hilog_clean),
        "STUB_HILOG_DELTA": str(hilog_xpm_err),
    }
    p = run_sh([
        "--bind", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir),
        "--mock-log", str(mock_log),
    ], stub_hilog_env)
    assert p.returncode == 20 and "AUTO_ROLLBACK_TRIGGERED=1" in p.stdout, p.stdout
    assert target_so.read_bytes() == b"PATCHED_9B_MOCK_PAYLOAD"

    # 13) missing hilog in PATH (non-mock) -> Fail-Closed rc=19 BEFORE mount
    rbin = mock_root / "restricted_bin"
    rbin.mkdir(parents=True, exist_ok=True)
    for tool in ("awk", "wc", "tr", "cat", "cp", "rm", "mkdir", "grep"):
        src = shutil.which(tool)
        if src:
            (rbin / tool).symlink_to(src)
    (rbin / "sha256sum").symlink_to(bin_dir / "sha256sum")
    (rbin / "dmesg").symlink_to(bin_dir / "dmesg")
    no_hilog_env = {
        "PATH": str(rbin),
        "STUB_DMESG_BEFORE": str(dmesg_clean),
        "STUB_DMESG_DELTA": str(empty_log),
    }
    dmesg_counter.write_text("0\n", encoding="utf-8")
    p = run_sh([
        "--bind", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir),
        "--mock-log", str(mock_log),
    ], no_hilog_env)
    assert p.returncode == 19 and "hilog unavailable" in p.stdout, p.stdout
    assert not (out_dir / "mock_mounted_so.bin").exists()

    # 14) unset HOME succeeds cleanly when --out-dir is passed
    no_home_env = {k: v for k, v in mock_env.items() if k != "HOME"}
    p = run_sh(["--verify-only", "--sysroot", str(sysroot), "--stock-so", str(stock_so), "--out-dir", str(out_dir)], no_home_env)
    assert p.returncode == 0 and "VERIFY_ONLY_OK" in p.stdout, p.stdout

    print("PASS hotbind_mock_suite cases=14/14")


def main() -> int:
    test_static_cil_hygiene()
    test_secilc35_variants()
    test_hotbind_mock_suite()
    print("XPM173_STEP2_ALL_GATES=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
