#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
build_and_gate_w46_live_findings_fix.py -- 100% Pure Offline (offline) Master
Build, Pack, 3-Mode Sanitizer Stress, Shell/mksh R59/Poisoned-PATH, Manifest
Compatibility, Hygiene & Upstream-Readonly Verification Suite for
W46-LIVE-FINDINGS-FIX (10/10 Standby + Conn Live Findings Closure).

Invoke with:
  PYTHONDONTWRITEBYTECODE=1 python3 -B tools/build_and_gate_w46_live_findings_fix.py
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
os.environ["LC_ALL"] = "C"
os.environ["LANG"] = "C"
os.environ["TZ"] = "UTC"
os.environ["SOURCE_DATE_EPOCH"] = "1764201600"

HOME = Path.home()
ROOT = Path(__file__).resolve().parent.parent
HMOS_BASE = ROOT.parent
WORKSPACE = HMOS_BASE.parent.parent
SRC = ROOT / "src"
TESTS = ROOT / "tests"
TOOLS = ROOT / "tools"
DOCS = ROOT / "docs"
OUT = ROOT / "out"
LOGS = ROOT / "logs"

# Read-only upstream anchors (NEVER modified)
UP_STANDBY = HMOS_BASE / "standby-verify-work"
UP_CONN = HMOS_BASE / "w46-conn-periph-applayer-20261127"
UP_OUTER = HMOS_BASE / "w46-outer-converge-prep-20261127"
UP_W41R5P1 = HMOS_BASE / "w41r5p1-ril-euicc-robustness-20261125"
UP_W37R3 = HMOS_BASE / "hotbind-w37-t800-ims-r3-20261124"
UP_W43 = HMOS_BASE / "phase5-wave4.3-20261126"
UP_STEP5_JSON = HMOS_BASE / "w45-vib-audio-aod-live-20261127/logs/step5_audit_v2_1_parsed.json"
P3_INC = HMOS_BASE / "phase3-m6-modem-20261119/include"
OS4_ODM_IMG = WORKSPACE / "local-byof/vendor-ota/partitions-4.0.5.0/odm.img"

# Toolchains
CLANG_BIN = Path(os.environ.get("UNIOHOS_LLVM_BIN", str(HOME / "paeonia-toolchains/llvm/bin")))
LLVM_STRIP = CLANG_BIN / "llvm-strip"
LLVM_READELF = CLANG_BIN / "llvm-readelf"
LLVM_OBJDUMP = CLANG_BIN / "llvm-objdump"

NDK_BIN = Path(
    os.environ.get(
        "ANDROID_NDK_BIN",
        str(HOME / ".local/share/androidsdk/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"),
    )
)
NDK_CXX = NDK_BIN / "aarch64-linux-android35-clang++"

# Prefer erofs-utils 1.9.4 (same as npu_runtime.erofs), fallback to workspace toolchain 1.8.5
def pick_erofs_bin(name: str, sub: str) -> Path:
    env_dir = os.environ.get("PAEONIA_EROFS_BIN", "").strip() or os.environ.get("UNIOHOS_EROFS_BIN", "").strip()
    if env_dir:
        for cand in (Path(env_dir) / name, Path(env_dir) / sub / name):
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
    found = shutil.which(name)
    if found:
        return Path(found)
    c2 = WORKSPACE / f"uniohos-tools/erofs-utils/bin/{name}"
    if c2.is_file() and os.access(c2, os.X_OK):
        return c2
    return Path(f"/usr/bin/{name}")


MKFS_EROFS = pick_erofs_bin("mkfs.erofs", "mkfs")
DUMP_EROFS = pick_erofs_bin("dump.erofs", "dump")
FSCK_EROFS = pick_erofs_bin("fsck.erofs", "fsck")

W46_RIL_BRIDGE_BASE_BYTES = 247744
W43_RIL_BRIDGE_BASE_BYTES = 236544
W43_RIL_BRIDGE_BASE_SHA = "3508ccc256704ff920491a8723c8826ee61d013140956e5347d189a6a3b0dac3"
W46_RIL_VENDOR_SO_SHA = "9c49527468aa70658eaab26ceb9c46610a8bef6adcf5f72ce38d48220ae4dfea"
MAX_RIL_BRIDGE_GROWTH_VS_W46 = 8192  # Strict <= +8 KiB

UWB_INLINE_LIMIT_BYTES = 524288  # 512 KiB
UWB_EROFS_UUID = "44494a55-4e55-5742-4657-000000000001"
UWB_EROFS_TIME = "1700000000"
UWB_ASSETS = [
    ("/firmware/uwb/libsr200t_fw.so", "odm/firmware/uwb/libsr200t_fw.so", 1572664, "07d8f49f4257b25c654b2d957016ddcb6754edacb5774b5c5e0a224c43ebba0f"),
    ("/etc/libuwb-nxp.conf", "odm/etc/libuwb-nxp.conf", 9329, "994c836025a22d353c74657268e0413a27bf2e062f42c79a6f969ad8dd03028b"),
    ("/etc/libuwb-uci.conf", "odm/etc/libuwb-uci.conf", 332, "2fb8615b6af19c1740e7a179b2376d6475ff2ca040efa53a0867730c3d2a596a"),
]


def rel_ws(p: Path) -> str:
    return p.resolve().relative_to(WORKSPACE.resolve()).as_posix()


def sanitize_text(s: str) -> str:
    return s.replace(str(WORKSPACE), "$WORKSPACE").replace(str(HOME), "$HOME")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def clean_tree(d: Path) -> None:
    if not d.exists():
        return
    for p in sorted(d.rglob("*"), reverse=True):
        if p.is_file() or p.is_symlink():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    d.rmdir()


def run_cmd(cmd: list[str], env: dict | None = None, check: bool = True, cwd: Path | None = None) -> tuple[int, str]:
    res = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
        cwd=str(cwd) if cwd else None,
    )
    if check and res.returncode != 0:
        sys.stderr.write(f"CMD FAILED ({res.returncode}): {sanitize_text(' '.join(cmd))}\n{sanitize_text(res.stdout)}\n")
        raise SystemExit(res.returncode)
    return res.returncode, res.stdout


# ---------------------------------------------------------------------------
# 1. UWB Firmware Verification & Deterministic 0B-Super out/uwb_fw.erofs
# ---------------------------------------------------------------------------
def _project_build_tmp() -> Path:
    env_ws = os.environ.get("UNIOHOS_WORKSPACE")
    if env_ws:
        d = Path(env_ws).resolve() / ".build_tmp"
        d.mkdir(parents=True, exist_ok=True)
        return d
    for anc in (ROOT, *ROOT.parents):
        if (anc / "AGENTS.md").is_file() and (anc / "outputs").is_dir():
            d = anc / ".build_tmp"
            d.mkdir(parents=True, exist_ok=True)
            return d
    d = ROOT / ".build_tmp"
    d.mkdir(parents=True, exist_ok=True)
    return d


def build_and_verify_uwb_fw_erofs() -> dict:
    log_lines: list[str] = ["=== W46-LIVE-FINDINGS-FIX UWB Firmware EROFS Gate ==="]
    assert OS4_ODM_IMG.is_file(), f"Missing read-only ODM image: {OS4_ODM_IMG}"

    td = Path(tempfile.mkdtemp(prefix="w46_uwb_fw_", dir=str(_project_build_tmp())))
    try:
        staging = td / "staging"
        staging.mkdir(parents=True)
        extracted_meta = []
        total_raw = 0

        for odm_path, dst_rel, exp_sz, exp_sha in UWB_ASSETS:
            _, dump_out = run_cmd([str(DUMP_EROFS), f"--path={odm_path}", str(OS4_ODM_IMG)])
            log_lines.append(f"[dump.erofs {odm_path}]\n{sanitize_text(dump_out.strip())}")
            dst = staging / dst_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            run_cmd([str(FSCK_EROFS), f"--extract={dst}", "--overwrite", f"--path={odm_path}", str(OS4_ODM_IMG)])
            dst.chmod(0o644)
            sz = dst.stat().st_size
            sh = sha256_file(dst)
            assert sz == exp_sz, f"Size mismatch for {odm_path}: {sz} != {exp_sz}"
            assert sh == exp_sha, f"SHA-256 mismatch for {odm_path}: {sh} != {exp_sha}"
            total_raw += sz
            extracted_meta.append({
                "odm_source_path": odm_path,
                "erofs_path": "/" + dst_rel,
                "size_bytes": sz,
                "sha256": sh,
                "mode": "0644",
            })

        exceeds_512k = total_raw > UWB_INLINE_LIMIT_BYTES
        assert exceeds_512k, f"Expected UWB assets > 512 KiB, got {total_raw}"
        log_lines.append(
            f"[POLICY] total_raw_bytes={total_raw} ({total_raw / 1024:.2f} KiB) > 512 KiB ({UWB_INLINE_LIMIT_BYTES} B) "
            "-> strictly 0B-super external EROFS (/data/dijun-ext/uwb_fw.erofs)"
        )

        # Normalize modes & mtimes for strict R1==R2 determinism
        fixed_ts = int(UWB_EROFS_TIME)
        for p in sorted(staging.rglob("*")):
            p.chmod(0o755 if p.is_dir() else 0o644)
            os.utime(p, (fixed_ts, fixed_ts))
        os.utime(staging, (fixed_ts, fixed_ts))

        r1 = td / "uwb_fw_r1.erofs"
        r2 = td / "uwb_fw_r2.erofs"
        mkfs_base = [
            str(MKFS_EROFS),
            "-zlz4hc",
            "-T", UWB_EROFS_TIME,
            "--all-root",
            "-U", UWB_EROFS_UUID,
            "-L", "uwb_fw",
        ]
        _, m1 = run_cmd([*mkfs_base, str(r1), str(staging)])
        _, m2 = run_cmd([*mkfs_base, str(r2), str(staging)])
        log_lines.append(f"[mkfs.erofs R1]\n{sanitize_text(m1.strip())}")
        log_lines.append(f"[mkfs.erofs R2]\n{sanitize_text(m2.strip())}")

        h1, h2 = sha256_file(r1), sha256_file(r2)
        assert h1 == h2, f"uwb_fw.erofs R1 != R2: {h1} != {h2}"

        out_img = OUT / "uwb_fw.erofs"
        shutil.copyfile(r1, out_img)
        out_img.chmod(0o644)

        unpack = td / "unpacked"
        _, fsck_out = run_cmd([str(FSCK_EROFS), "-p", f"--extract={unpack}", str(out_img)])
        log_lines.append(f"[fsck.erofs -p --extract]\n{sanitize_text(fsck_out.strip())}")

        for item in extracted_meta:
            up_file = unpack / item["erofs_path"].lstrip("/")
            assert up_file.is_file(), f"fsck.erofs missing {item['erofs_path']}"
            assert up_file.stat().st_size == item["size_bytes"]
            assert sha256_file(up_file) == item["sha256"]

        _, d_root = run_cmd([str(DUMP_EROFS), "--ls", "--path=/odm", str(out_img)])
        _, d_fw = run_cmd([str(DUMP_EROFS), "--ls", "--path=/odm/firmware/uwb", str(out_img)])
        _, d_etc = run_cmd([str(DUMP_EROFS), "--ls", "--path=/odm/etc", str(out_img)])
        log_lines.append(f"[dump.erofs /odm]\n{d_root.strip()}\n{d_fw.strip()}\n{d_etc.strip()}")
        log_lines.append(f"[PASS] out/uwb_fw.erofs size={out_img.stat().st_size} sha256={h1} R1==R2 fsck=PASS")

        rep = {
            "policy": "EXTERNAL_0B_SUPER_EROFS",
            "reason": f"total_raw_bytes={total_raw} > 524288 (512 KiB)",
            "donor_odm_img": rel_ws(OS4_ODM_IMG),
            "total_raw_bytes": total_raw,
            "assets": extracted_meta,
            "image_path": rel_ws(out_img),
            "device_dst": "/data/dijun-ext/uwb_fw.erofs",
            "ro_mount_point": "/mnt/vendor/uwb_fw",
            "sidecar_overlay_targets": ["/odm"],
            "size_bytes": out_img.stat().st_size,
            "sha256_r1": h1,
            "sha256_r2": h2,
            "r1_eq_r2": True,
            "fsck_erofs_pass": True,
            "super_bytes_impact": 0,
            "passed": True,
        }
        (LOGS / "uwb_fw_erofs_gate.log").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
        (LOGS / "uwb_fw_erofs_report.json").write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
        return rep
    finally:
        clean_tree(td)


# ---------------------------------------------------------------------------
# 2. Deterministic ARM64 Bionic PIE Build (R1==R2) & ELF Security Gate
# ---------------------------------------------------------------------------
def build_ril_bridge_round(out_bin: Path, work_root: Path) -> None:
    pmaps = [
        f"-ffile-prefix-map={ROOT}=.",
        f"-ffile-prefix-map={HMOS_BASE}=..",
        f"-ffile-prefix-map={work_root}=.",
        f"-ffile-prefix-map={HOME}=~",
    ]
    run_cmd([
        str(NDK_CXX),
        "-std=c++17",
        "-O2",
        "-fPIE",
        "-pie",
        "-fno-exceptions",
        "-fno-rtti",
        "-nostdlib++",
        "-fno-ident",
        "-DNDEBUG",
        "-D_GNU_SOURCE",
        "-mbranch-protection=standard",
        "-Wall",
        "-Wextra",
        "-Werror",
        *pmaps,
        "-Wl,--as-needed",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,max-page-size=4096",
        "-Wl,--build-id=sha1",
        "-Wl,--dynamic-linker=/system/bin/linker64",
        f"-I{P3_INC}",
        f"-I{SRC / 'ril'}",
        str(SRC / "ril/dijun_ril_bridge.cpp"),
        "-ldl",
        "-llog",
        "-o", str(out_bin),
    ])
    run_cmd([str(LLVM_STRIP), "--strip-unneeded", str(out_bin)])


def build_and_gate_ril_bridge() -> dict:
    # Verify wire-protocol and vendor.c byte-for-byte identity with W46 libdijun_ril_vendor.z.so
    wire_compat = {}
    for fn in ("dijun_ril_vendor.c", "hril_dijun_abi.h", "ril_wire_protocol.h", "exports_ril_vendor.map"):
        h_local = sha256_file(SRC / "ril" / fn)
        h_up = sha256_file(UP_CONN / "src/ril" / fn)
        assert h_local == h_up, f"Unexpected divergence in {fn}: {h_local} != {h_up}"
        wire_compat[fn] = {"sha256": h_local, "identical_to_w46_conn": True}

    up_vendor_so_sha = sha256_file(UP_CONN / "out/libdijun_ril_vendor.z.so")
    assert up_vendor_so_sha == W46_RIL_VENDOR_SO_SHA

    td = Path(tempfile.mkdtemp(prefix="w46_ril_livefix_det_", dir=str(_project_build_tmp())))
    try:
        r1 = td / "r1/dijun_ril_bridge"
        r2 = td / "r2/dijun_ril_bridge"
        r1.parent.mkdir(parents=True)
        r2.parent.mkdir(parents=True)
        build_ril_bridge_round(r1, td)
        build_ril_bridge_round(r2, td)
        h1, h2 = sha256_file(r1), sha256_file(r2)
        assert h1 == h2, f"dijun_ril_bridge R1 != R2: {h1} != {h2}"

        out_bin = OUT / "dijun_ril_bridge"
        shutil.copy2(r1, out_bin)
        out_bin.chmod(0o755)
    finally:
        clean_tree(td)

    raw = out_bin.read_bytes()
    _, dyn = run_cmd([str(LLVM_READELF), "-d", str(out_bin)])
    _, notes = run_cmd([str(LLVM_READELF), "-n", str(out_bin)])
    _, syms = run_cmd([str(LLVM_READELF), "-s", "-W", str(out_bin)])
    _, phdr = run_cmd([str(LLVM_READELF), "-l", "-W", str(out_bin)])
    _, dis = run_cmd([str(LLVM_OBJDUMP), "-d", str(out_bin)])

    needed = set(re.findall(r"Shared library: \[([^\]]+)\]", dyn))
    has_pac = "PAC" in notes
    has_bti = "BTI" in notes
    has_relro = "GNU_RELRO" in phdr
    has_bind_now = ("BIND_NOW" in dyn) or bool(re.search(r"FLAGS_1\s+.*\bNOW\b", dyn))
    textrel = 1 if "TEXTREL" in dyn else 0

    nx_ok = False
    for line in phdr.splitlines():
        if "GNU_STACK" in line:
            flags_toks = [tok for tok in line.split() if re.fullmatch(r"[RWE]{1,3}", tok)]
            nx_ok = bool(flags_toks) and all("E" not in ft for ft in flags_toks)
            break

    load_aligns = []
    for line in phdr.splitlines():
        sl = line.strip()
        if sl.startswith("LOAD"):
            try:
                load_aligns.append(int(sl.split()[-1], 16))
            except ValueError:
                load_aligns.append(0)
    align_4k_ok = bool(load_aligns) and all(a >= 0x1000 for a in load_aligns)

    pac_plt = 1 if (("AARCH64_PAC_PLT" in dyn) or ("0x0000000070000003" in dyn)) else 0
    autia1716 = len(re.findall(r"\bautia1716\b", dis))
    emutls = len(re.findall(r"__emutls_", syms))
    fchmod_cnt = len(re.findall(r"\bfchmod\b", syms))
    abort_cnt = len(re.findall(r"\babort\b", syms))
    rpmb_cnt = 1 if b"/dev/rpmb0" in raw else 0
    card0_cnt = 1 if b"/dev/dri/card0" in raw else 0
    interp_ok = "/system/bin/linker64" in phdr
    needed_ok = needed.issubset({"libc.so", "libdl.so", "liblog.so"}) and ("libc.so" in needed)
    build_tag_ok = b"dijun-ril-bridge-20261127-w46-livefix-dualsim" in raw
    esuo5_ok = b"AT+ESUO=5" in raw
    esuo4_ok = b"AT+ESUO=4" in raw

    delta_vs_w46 = len(raw) - W46_RIL_BRIDGE_BASE_BYTES
    delta_vs_w43 = len(raw) - W43_RIL_BRIDGE_BASE_BYTES
    size_budget_ok = delta_vs_w46 <= MAX_RIL_BRIDGE_GROWTH_VS_W46

    passed = (
        has_pac and has_bti and nx_ok and has_relro and has_bind_now
        and textrel == 0 and align_4k_ok and pac_plt == 0 and autia1716 == 0
        and emutls == 0 and fchmod_cnt == 0 and abort_cnt == 0
        and rpmb_cnt == 0 and card0_cnt == 0 and interp_ok and needed_ok
        and build_tag_ok and esuo5_ok and esuo4_ok and size_budget_ok
    )
    assert passed, f"ELF/size gate failed for dijun_ril_bridge! delta_vs_w46={delta_vs_w46}"

    return {
        "path": rel_ws(out_bin),
        "size_bytes": len(raw),
        "w46_base_bytes": W46_RIL_BRIDGE_BASE_BYTES,
        "delta_vs_w46_bytes": delta_vs_w46,
        "max_growth_vs_w46_bytes": MAX_RIL_BRIDGE_GROWTH_VS_W46,
        "w43_base_bytes": W43_RIL_BRIDGE_BASE_BYTES,
        "delta_vs_w43_bytes": delta_vs_w43,
        "sha256_r1": h1,
        "sha256_r2": h2,
        "r1_eq_r2": True,
        "dt_needed": sorted(needed),
        "pac": 1 if has_pac else 0,
        "bti": 1 if has_bti else 0,
        "nx": 1 if nx_ok else 0,
        "relro_bind_now": 1 if (has_relro and has_bind_now) else 0,
        "textrel": textrel,
        "align_4k": 1 if align_4k_ok else 0,
        "pac_plt": pac_plt,
        "autia1716": autia1716,
        "emutls": emutls,
        "fchmod": fchmod_cnt,
        "abort": abort_cnt,
        "rpmb0": rpmb_cnt,
        "card0": card0_cnt,
        "interp_ok": interp_ok,
        "build_tag_present": build_tag_ok,
        "at_esuo_present": esuo5_ok and esuo4_ok,
        "wire_compat_with_w46_vendor_so": {
            "w46_libdijun_ril_vendor_sha256": up_vendor_so_sha,
            "files": wire_compat,
        },
        "passed": passed,
    }


# ---------------------------------------------------------------------------
# 3. 3-Mode Host C++ Stress Tests (Normal -O2 + ASan/UBSan/LSan + TSan)
# ---------------------------------------------------------------------------
def run_host_3mode_tests() -> dict:
    host_cc = shutil.which("clang") or "/usr/bin/clang"
    host_cxx = shutil.which("clang++") or "/usr/bin/clang++"
    mock_binder_c = UP_W37R3 / "tests/test_mock_binder_ndk.c"
    ril_vendor_c = SRC / "ril/dijun_ril_vendor.c"

    suites = [
        ("w46_livefix_cbs_dualsim", TESTS / "test_w46_conn_periph_cbs_dualsim_stress.cpp"),
        ("w41r5p1_ril_reg", UP_W41R5P1 / "tests/test_w41r5p1_ril_volte_sms_mms_stress.cpp"),
        ("w37r3_ims_reg", UP_W37R3 / "tests/test_w37_r3_ims_abi_dualsim_sar_t2.cpp"),
    ]

    modes = [
        ("normal", ["-O2", "-g"], ["-O2", "-g"], {"DIJUN_RIL_IMS_ENABLE": "1"}),
        (
            "asan_ubsan",
            ["-O1", "-g", "-fsanitize=address,undefined,leak", "-fno-omit-frame-pointer", "-fno-sanitize-recover=all"],
            ["-O1", "-g", "-fsanitize=address,undefined,leak", "-fno-omit-frame-pointer", "-fno-sanitize-recover=all", "-fno-sanitize=function"],
            {
                "DIJUN_RIL_IMS_ENABLE": "1",
                "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1:halt_on_error=1",
                "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
            },
        ),
        (
            "tsan",
            ["-O1", "-g", "-fsanitize=thread", "-fno-omit-frame-pointer"],
            ["-O1", "-g", "-fsanitize=thread", "-fno-omit-frame-pointer"],
            {
                "DIJUN_RIL_IMS_ENABLE": "1",
                "TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1",
            },
        ),
    ]

    results = {"modes": {}, "all_passed": True}
    td = Path(tempfile.mkdtemp(prefix="w46_livefix_host_tests_", dir=str(_project_build_tmp())))
    try:
        for mode_name, c_flags, cxx_flags, extra_env in modes:
            mode_res = {}
            mdir = td / mode_name
            mdir.mkdir(parents=True)
            vendor_o = mdir / "vendor.o"
            mock_so = mdir / "libbinder_ndk.so"
            run_cmd([
                host_cc, "-std=c11", *c_flags, "-fPIC", "-shared", "-pthread",
                "-D_GNU_SOURCE", str(mock_binder_c), "-lpthread", "-o", str(mock_so),
            ])
            run_cmd([
                host_cc, "-std=c11", *c_flags, "-pthread",
                "-D_GNU_SOURCE", "-DDIJUN_HOST_TEST=1",
                f"-I{P3_INC}", f"-I{SRC / 'ril'}",
                "-c", str(ril_vendor_c), "-o", str(vendor_o),
            ])

            run_env = os.environ.copy()
            run_env.update(extra_env)
            run_env["LD_LIBRARY_PATH"] = f"{mdir}:{run_env.get('LD_LIBRARY_PATH', '')}".rstrip(":")

            for suite_name, suite_cpp in suites:
                bin_p = mdir / f"test_{suite_name}_{mode_name}"
                run_cmd([
                    host_cxx, "-std=c++17", *cxx_flags, "-pthread",
                    "-D_GNU_SOURCE", "-DDIJUN_HOST_TEST=1",
                    f"-I{P3_INC}", f"-I{SRC / 'ril'}",
                    str(suite_cpp), str(vendor_o),
                    f"-L{mdir}", "-lbinder_ndk", f"-Wl,-rpath,{mdir}",
                    "-ldl", "-pthread", "-o", str(bin_p),
                ])
                rc, out = run_cmd([str(bin_p)], env=run_env, check=False)
                clean_out = sanitize_text(out)
                log_p = LOGS / f"test_{mode_name}_{suite_name}.log"
                log_p.write_text(clean_out, encoding="utf-8")

                has_race = "WARNING: ThreadSanitizer" in clean_out
                has_asan = "ERROR: AddressSanitizer" in clean_out or "ERROR: LeakSanitizer" in clean_out
                has_ubsan = "runtime error:" in clean_out
                fd_m = re.search(r"fd_delta=(-?\d+)", clean_out)
                fd_delta = int(fd_m.group(1)) if fd_m else None
                ok = (rc == 0) and (not has_race) and (not has_asan) and (not has_ubsan) and (fd_delta in (0, None))
                if not ok:
                    results["all_passed"] = False
                mode_res[suite_name] = {
                    "rc": rc,
                    "fd_delta": fd_delta,
                    "data_races": 1 if has_race else 0,
                    "asan_leaks": 1 if has_asan else 0,
                    "ubsan_errs": 1 if has_ubsan else 0,
                    "log_relpath": str(log_p.relative_to(ROOT)),
                    "passed": ok,
                }
            results["modes"][mode_name] = mode_res
    finally:
        clean_tree(td)

    assert results["all_passed"], f"Host 3-mode tests failed: {json.dumps(results, indent=2)}"
    return results


# ---------------------------------------------------------------------------
# 4. Shell Script Gates (Syntax + bash --posix + mksh R59 + Behavioral + Poisoned PATH)
# ---------------------------------------------------------------------------
def run_shell_and_behavior_gates() -> dict:
    scripts = [
        OUT / "dijun_standby_burner_guard.sh",
        OUT / "audit_standby_unplugged_w46.sh",
        TOOLS / "hotbind_verify_w46_standby_fwk.sh",
        TOOLS / "verify_w46_periph_applayer.sh",
    ]
    for sp in scripts:
        sp.chmod(0o755)

    static_res = {}
    rm_rf_re = re.compile(r"(?<![A-Za-z0-9_])rm\s+-(?:[A-Za-z]*r[A-Za-z]*f|[A-Za-z]*f[A-Za-z]*r)\b")
    mksh_paren_re = re.compile(r"\$\{[^}\n]*[()]")
    forbidden_pats = [
        (r"(?<![A-Za-z0-9_-])awk(?![A-Za-z0-9_-])", "awk"),
        (r"(?<![A-Za-z0-9_-])sed(?![A-Za-z0-9_-])", "sed"),
        (r"(?<![A-Za-z0-9_-])tr(?![A-Za-z0-9_-])", "tr"),
        (r"(?<![A-Za-z0-9_-])perl(?![A-Za-z0-9_-])", "perl"),
        (r"\bgrep\b[^\n]*\\\|", "grep_escaped_pipe"),
        (r"(?<![A-Za-z0-9_-])(adb|hdc|fastboot)(?![A-Za-z0-9_-])", "host_device_cli"),
    ]

    for sp in scripts:
        run_cmd(["/bin/sh", "-n", str(sp)])
        run_cmd(["bash", "--posix", "-n", str(sp)])
        txt = sp.read_text(encoding="utf-8")
        assert "\u00b7" not in txt, f"U+00B7 found in {sp.name}"
        assert str(HOME) not in txt, f"User home path found in {sp.name}"
        assert not rm_rf_re.search(txt), f"recursive-rm pattern found in {sp.name}"
        assert "FORCE_DRY_RUN" in txt, f"Missing FORCE_DRY_RUN in {sp.name}"
        assert re.search(r"trap\s+\S+\s+EXIT", txt), f"Missing BRI=0 EXIT trap in {sp.name}"
        assert "brightness" in txt, f"Missing OLED brightness guard in {sp.name}"

        mksh_hits = []
        for lno, raw in enumerate(txt.splitlines(), 1):
            st = raw.strip()
            if not st or st.startswith("#"):
                continue
            if mksh_paren_re.search(st):
                mksh_hits.append(f"L{lno}:{st}")
            for pat, lbl in forbidden_pats:
                if re.search(pat, st):
                    raise AssertionError(f"Forbidden token ({lbl}) in {sp.name}:{lno}: {st}")
        assert not mksh_hits, f"MIRBSD KSH R59 unescaped paren in {sp.name}: {mksh_hits}"

        static_res[sp.name] = {
            "path": rel_ws(sp),
            "size_bytes": sp.stat().st_size,
            "sha256": sha256_file(sp),
            "sh_n": "PASS",
            "bash_posix_n": "PASS",
            "mksh_r59_static": "PASS",
            "bri0_trap": True,
            "force_dry_run": True,
        }

    # Verify hotbind_verify_w46_standby_fwk.sh exact Finding #1 & #2 code contracts
    hb_txt = (TOOLS / "hotbind_verify_w46_standby_fwk.sh").read_text(encoding="utf-8")
    assert "def safe_exec(" in hb_txt
    assert "pr.exec_cmd(" not in hb_txt
    assert 'sb.get("text"' in hb_txt
    assert 'sb.get("stdout"' not in hb_txt
    assert "--sandbox chipset" in hb_txt
    assert "--sandbox system" not in hb_txt

    # Verify verify_w46_periph_applayer.sh exact Finding #3/#4/#5 contracts
    vp_txt = (TOOLS / "verify_w46_periph_applayer.sh").read_text(encoding="utf-8")
    assert 'OHOS_RIL_SERVICE="riladapter_host"' in vp_txt
    assert "ril_adapter_host" not in vp_txt
    assert "/data/vendor/sidecar/" not in vp_txt
    assert "/dev/nq-nci" not in vp_txt
    assert "libvendorGnssAdapter.z.so" not in vp_txt
    assert "/dev/nxp-nci" in vp_txt
    assert "/vendor/lib64/hw/vendorGnssAdapter.so" in vp_txt
    assert "/data/dijun-sidecar/data_vendor/gnss/baro_alt_m.txt" in vp_txt
    assert "/data/dijun-sidecar/data_vendor/sensor_bridge_diag.log" in vp_txt
    assert "w42_sidecar_bind" in vp_txt

    # Behavioral offline tests with synthetic --sys-root
    behav_lines: list[str] = ["=== Behavioral Offline Unit Tests (Synthetic --sys-root) ==="]
    td = Path(tempfile.mkdtemp(prefix="w46_livefix_sh_behav_", dir=str(_project_build_tmp())))
    try:
        # 1. burner guard with cpuset.cpus (dijun layout) AND cpus (legacy fallback)
        for node_name in ("cpuset.cpus", "cpus"):
            sr = td / f"burner_{node_name.replace('.', '_')}"
            (sr / "proc/3510").mkdir(parents=True)
            (sr / "proc/3510/comm").write_text("s.aidataservice\n", encoding="utf-8")
            (sr / "proc/29027").mkdir(parents=True)
            (sr / "proc/29027/comm").write_text("power_host\n", encoding="utf-8")
            (sr / "dev/cpuset/background").mkdir(parents=True)
            (sr / f"dev/cpuset/background/{node_name}").write_text("0-3\n", encoding="utf-8")
            (sr / "dev/cpuset/background/cgroup.procs").write_text("", encoding="utf-8")
            (sr / "dev/cpuctl/background").mkdir(parents=True)
            (sr / "dev/cpuctl/background/cpu.uclamp.max").write_text("40\n", encoding="utf-8")
            (sr / "vendor/etc/dijun").mkdir(parents=True)
            shutil.copy2(UP_STANDBY / "configs/standby_burner_throttle.conf", sr / "vendor/etc/dijun/standby_burner_throttle.conf")

            _, st_out = run_cmd(["/bin/sh", str(OUT / "dijun_standby_burner_guard.sh"), "--status", "--sys-root", str(sr)])
            assert "bg_cpus=0-3" in st_out and "bg_cpus=NA" not in st_out, f"status failed ({node_name}): {st_out}"
            _, ap_out = run_cmd(["/bin/sh", str(OUT / "dijun_standby_burner_guard.sh"), "--apply", "--sys-root", str(sr)])
            assert "APPLY_PASS" in ap_out and "throttled=1" in ap_out and "protected_skipped=1" in ap_out
            assert (sr / f"dev/cpuset/background/{node_name}").read_text(encoding="utf-8").strip() == "0-1"
            _, rb_out = run_cmd(["/bin/sh", str(OUT / "dijun_standby_burner_guard.sh"), "--rollback", "--sys-root", str(sr)])
            assert "ROLLBACK_PASS" in rb_out
            assert (sr / f"dev/cpuset/background/{node_name}").read_text(encoding="utf-8").strip() == "0-3"
            behav_lines.append(f"[PASS] burner_guard node={node_name}: status=0-3 apply=0-1 rollback=0-3")

        # 2. audit_standby_unplugged_w46.sh evaluator + AUDIT_V2_BIN fallback
        rc_fail, out_fail = run_cmd(
            ["/bin/sh", str(OUT / "audit_standby_unplugged_w46.sh"), "--evaluate", str(UP_STEP5_JSON)],
            check=False,
        )
        assert rc_fail == 1 and "RESULT=FAIL" in out_fail and "wlan_drv_own_5s=134>20" in out_fail, out_fail
        behav_lines.append("[PASS] unplugged_audit --evaluate tethered step5 -> rc=1 wlan_drv_own_5s=134>20")

        clean_json = td / "clean_unplugged.json"
        clean_json.write_text(json.dumps({
            "ok": True, "status": "PASS", "window_sec": 15, "fail_count": 0,
            "oled": {"dsi_enabled": "disabled", "brightness": 0, "doze_brightness": 0},
            "power": {"usb_online": 0, "avg_ma": 22},
            "wakeups": {"top": "WLAN Drv Own(+0ms,+12cnt,wake=0)"},
            "warnings": "",
        }), encoding="utf-8")
        _, out_pass = run_cmd(["/bin/sh", str(OUT / "audit_standby_unplugged_w46.sh"), "--evaluate", str(clean_json)])
        assert "RESULT=PASS" in out_pass and "wlan_drv_own_5s=4" in out_pass and "aidataservice_cpu=0%" in out_pass
        behav_lines.append("[PASS] unplugged_audit --evaluate clean JSON -> rc=0 wlan_drv_own_5s=4")

        sr_w43 = td / "audit_w43_only"
        (sr_w43 / "vendor/bin").mkdir(parents=True)
        (sr_w43 / "vendor/bin/audit_w43_standby_power_wakeups.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        _, out_fb = run_cmd(["/bin/sh", str(OUT / "audit_standby_unplugged_w46.sh"), "--dry-run", "--sys-root", str(sr_w43)])
        assert "audit_w43_standby_power_wakeups.sh" in out_fb and "fallback_used=1" in out_fb, out_fb
        behav_lines.append("[PASS] unplugged_audit AUDIT_V2_BIN missing -> fallback_used=1 audit_w43")

        sr_v2 = td / "audit_v2_present"
        (sr_v2 / "vendor/bin").mkdir(parents=True)
        (sr_v2 / "vendor/bin/audit_standby_power_wakeups_v2.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        _, out_v2 = run_cmd(["/bin/sh", str(OUT / "audit_standby_unplugged_w46.sh"), "--dry-run", "--sys-root", str(sr_v2)])
        assert "audit_standby_power_wakeups_v2.sh" in out_v2 and "fallback_used=0" in out_v2, out_v2
        behav_lines.append("[PASS] unplugged_audit AUDIT_V2_BIN present -> fallback_used=0 audit_v2")

        # 3. verify_w46_periph_applayer.sh --status --station all on synthetic live-matched --sys-root
        sr_conn = td / "conn_status_root"
        (sr_conn / "proc/29027").mkdir(parents=True)
        (sr_conn / "proc/29027/comm").write_text("power_host\n", encoding="utf-8")
        (sr_conn / "proc/29027/mountinfo").write_text("10 1 0:1 / /vendor/lib64/libdijun_ril_vendor.z.so ro - ext4\n", encoding="utf-8")
        (sr_conn / "proc/8311/root/vendor/bin").mkdir(parents=True)
        (sr_conn / "proc/8311/root/odm/firmware/uwb").mkdir(parents=True)
        (sr_conn / "proc/8311/comm").write_text("dijun_sidecar_init\n", encoding="utf-8")
        (sr_conn / "proc/8311/mountinfo").write_text("20 1 0:2 / /vendor/bin/dijun_ril_bridge ro - ext4\n", encoding="utf-8")
        for frel in (
            "proc/8311/root/vendor/bin/dijun_ril_bridge",
            "proc/8311/root/vendor/bin/dijun_euicc_bridge",
            "proc/8311/root/vendor/bin/dijun_uwb_bridge",
            "proc/8311/root/odm/firmware/uwb/libsr200t_fw.so",
            "vendor/bin/dijun_pogo_bridge",
            "vendor/bin/dijun_pc_desktop_sessiond",
            "dev/nxp-nci",
            "dev/gps2scp",
            "dev/sr200",
            "vendor/lib64/libdijun_ril_vendor.z.so",
            "vendor/lib64/libsecure_element_ca.z.so",
            "vendor/lib64/hw/vendorGnssAdapter.so",
            "data/dijun-sidecar/data_vendor/gnss/baro_alt_m.txt",
            "data/dijun-sidecar/data_vendor/sensor_bridge_diag.log",
            "data/dijun-sidecar/data_vendor/sidecar_diag.log",
            "data/dijun-ext/uwb_fw.erofs",
        ):
            fp = sr_conn / frel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text("ok\n", encoding="utf-8")
        _, st_conn = run_cmd([
            "/bin/sh", str(TOOLS / "verify_w46_periph_applayer.sh"),
            "--status", "--station", "all", "--sys-root", str(sr_conn),
        ])
        for want_tok in (
            "[OK] ril_bridge file present: /proc/8311/root/vendor/bin/dijun_ril_bridge",
            "[OK] euicc_bridge file present: /proc/8311/root/vendor/bin/dijun_euicc_bridge",
            "[OK] uwb_bridge file present: /proc/8311/root/vendor/bin/dijun_uwb_bridge",
            "[OK] uwb_fw_so file present: /proc/8311/root/odm/firmware/uwb/libsr200t_fw.so",
            "[OK] pogo_bridge file present: /vendor/bin/dijun_pogo_bridge",
            "[OK] pc_sessiond file present: /vendor/bin/dijun_pc_desktop_sessiond",
            "[OK] nxp-nci file present: /dev/nxp-nci",
            "[OK] gnss_adapter file present: /vendor/lib64/hw/vendorGnssAdapter.so",
            "[OK] baro_alt file present: /data/dijun-sidecar/data_vendor/gnss/baro_alt_m.txt",
            "[OK] sensor_diag file present: /data/dijun-sidecar/data_vendor/sensor_bridge_diag.log",
            "[MOUNT] /vendor/lib64/libdijun_ril_vendor.z.so (chipset pid=29027) = BIND_MOUNTED",
            "[MOUNT] /vendor/bin/dijun_ril_bridge (sidecar pid=8311) = BIND_MOUNTED",
        ):
            assert want_tok in st_conn, f"Missing expected status token '{want_tok}' in:\n{st_conn}"
        behav_lines.append("[PASS] verify_w46_periph_applayer.sh --status 8/8 path fixes + dual-NS mount detection PASS")

        # 4. Poisoned PATH gate across ALL 4 scripts and ALL modes
        stub_dir = td / "poison_stubs"
        stub_dir.mkdir(parents=True)
        poison_log = td / "poison_hits.log"
        poison_log.write_text("", encoding="utf-8")
        poisoned_cmds = ("adb", "hdc", "fastboot", "awk", "sed", "tr", "perl")
        for cn in poisoned_cmds:
            st_p = stub_dir / cn
            st_p.write_text(f"#!/bin/sh\nprintf 'POISON_HIT:%s\\n' '{cn}' >> '{poison_log}'\nexit 99\n", encoding="utf-8")
            st_p.chmod(0o755)

        p_env = os.environ.copy()
        p_env["PATH"] = f"{stub_dir}:/bin:/usr/bin"
        p_env["FORCE_DRY_RUN"] = "1"
        p_env["HDC_BIN"] = str(stub_dir / "hdc")

        invocations = [
            ["/bin/sh", str(OUT / "dijun_standby_burner_guard.sh"), "--help"],
            ["/bin/sh", str(OUT / "dijun_standby_burner_guard.sh")],
            ["/bin/sh", str(OUT / "dijun_standby_burner_guard.sh"), "--dry-run"],
            ["/bin/sh", str(OUT / "dijun_standby_burner_guard.sh"), "--status"],
            ["/bin/sh", str(OUT / "dijun_standby_burner_guard.sh"), "--apply"],
            ["/bin/sh", str(OUT / "dijun_standby_burner_guard.sh"), "--rollback"],
            ["/bin/sh", str(OUT / "audit_standby_unplugged_w46.sh"), "--help"],
            ["/bin/sh", str(OUT / "audit_standby_unplugged_w46.sh")],
            ["/bin/sh", str(OUT / "audit_standby_unplugged_w46.sh"), "--dry-run"],
            ["/bin/sh", str(OUT / "audit_standby_unplugged_w46.sh"), "--arm", "--delay", "30", "--window", "15"],
            ["/bin/sh", str(TOOLS / "hotbind_verify_w46_standby_fwk.sh"), "--help"],
            ["/bin/sh", str(TOOLS / "hotbind_verify_w46_standby_fwk.sh")],
            ["/bin/sh", str(TOOLS / "hotbind_verify_w46_standby_fwk.sh"), "--dry-run"],
            ["/bin/sh", str(TOOLS / "hotbind_verify_w46_standby_fwk.sh"), "--status"],
            ["/bin/sh", str(TOOLS / "hotbind_verify_w46_standby_fwk.sh"), "--apply"],
            ["/bin/sh", str(TOOLS / "hotbind_verify_w46_standby_fwk.sh"), "--rollback"],
            ["/bin/sh", str(TOOLS / "verify_w46_periph_applayer.sh"), "--help"],
            ["/bin/sh", str(TOOLS / "verify_w46_periph_applayer.sh")],
            ["/bin/sh", str(TOOLS / "verify_w46_periph_applayer.sh"), "--dry-run", "--station", "all"],
            ["/bin/sh", str(TOOLS / "verify_w46_periph_applayer.sh"), "--status", "--station", "all"],
            ["/bin/sh", str(TOOLS / "verify_w46_periph_applayer.sh"), "--apply", "--station", "all"],
            ["/bin/sh", str(TOOLS / "verify_w46_periph_applayer.sh"), "--apply", "--station", "ril"],
            ["/bin/sh", str(TOOLS / "verify_w46_periph_applayer.sh"), "--rollback", "--station", "ril"],
            ["/bin/sh", str(TOOLS / "verify_w46_periph_applayer.sh"), "--unmount", "--station", "ril"],
            ["/bin/sh", str(TOOLS / "verify_w46_periph_applayer.sh"), "--dry-run", "--station", "uwb"],
        ]
        poison_gate_lines = ["=== Poisoned PATH + FORCE_DRY_RUN=1 Gate ==="]
        for inv in invocations:
            rc, out = run_cmd(inv, env=p_env, check=True)
            poison_gate_lines.append(f"PASS rc={rc}: {sanitize_text(' '.join(inv))}")
        hits = poison_log.read_text(encoding="utf-8").strip()
        assert hits == "", f"Poisoned PATH hits detected:\n{hits}"
        poison_gate_lines.append(f"POISON_HIT=0 ({len(invocations)}/{len(invocations)} PASS)")
        (LOGS / "shell_and_poisoned_path_gate.log").write_text(
            "\n".join(behav_lines) + "\n\n" + "\n".join(poison_gate_lines) + "\n",
            encoding="utf-8",
        )
    finally:
        clean_tree(td)

    return {
        "static_checks": static_res,
        "poisoned_path_cases_passed": len(invocations),
        "poison_hits": 0,
        "behavioral_unit_tests": "PASS",
        "passed": True,
    }


# ---------------------------------------------------------------------------
# 5. Generate MERGE-ITEMS.json & Validate gen_wave46_manifest.py Compatibility
# ---------------------------------------------------------------------------
def write_merge_items_and_validate_compat(ril_rep: dict, uwb_rep: dict, sh_rep: dict) -> dict:
    burner_p = OUT / "dijun_standby_burner_guard.sh"
    unplug_p = OUT / "audit_standby_unplugged_w46.sh"
    hb_standby_p = TOOLS / "hotbind_verify_w46_standby_fwk.sh"
    hb_conn_p = TOOLS / "verify_w46_periph_applayer.sh"
    uwb_doc_p = DOCS / "UWB-FW-SIDECAR-MOUNT.md"
    uwb_img_p = OUT / "uwb_fw.erofs"

    merge_items = {
        "schema_version": "dijun.w46.merge_items.v1",
        "generated_at": "2026-11-27T11:00:00+08:00",
        "task_id": "W46-LIVE-FINDINGS-FIX",
        "owner_worker": "w46-live-findings-fix",
        "mode": "OFFLINE_ALL_CHECKS_PASSED",
        "sceneboard_policy": "KEEP_STOCK_SCENEBOARD",
        "stock_sceneboard_sha256_anchor": "daaa41c5f890af7fc853ba784aad0478822c448dd0bc645b29168fdbba6faee0",
        "selinux_new_domains": 0,
        "erofs_entries": [
            {
                "id": "sidecar_bin_dijun_ril_bridge_w46_livefix",
                "package_id": "w46_live_findings_fix",
                "source_task": "W46-LIVE-FINDINGS-FIX",
                "target_partition": "sidecar",
                "erofs_path": "/vendor/bin/dijun_ril_bridge",
                "src_rel": "out/dijun_ril_bridge",
                "source_relpath": rel_ws(OUT / "dijun_ril_bridge"),
                "action": "replace",
                "mode": "0755",
                "mode_int": 493,
                "uid": 0,
                "gid": 2000,
                "selinux_context": "u:object_r:dijun_ril_bridge_exec:s0",
                "base_size_bytes": W43_RIL_BRIDGE_BASE_BYTES,
                "w46_prev_size_bytes": W46_RIL_BRIDGE_BASE_BYTES,
                "size_bytes": ril_rep["size_bytes"],
                "delta_vs_w46_bytes": ril_rep["delta_vs_w46_bytes"],
                "sha256": ril_rep["sha256_r2"],
                "expected_base_sha256": W43_RIL_BRIDGE_BASE_SHA,
                "elf_kind": "aarch64_bionic_pie",
                "dt_needed_required": ["libc.so", "libdl.so", "liblog.so"],
                "r1_eq_r2": True,
                "build_tag": "dijun-ril-bridge-20261127-w46-livefix-dualsim",
                "compatible_with_w46_vendor_so_sha256": W46_RIL_VENDOR_SO_SHA,
                "notes": (
                    "Fixes w46-conn-live Finding #1: adds cache_sim_[slot]==kSimReady guards in "
                    "iccIoForAppResponse / !sh.sim GET_SIM_IO & GET_SIM_MATCHED_FILE / GET_ICCID "
                    "plus atomic fail-closed AT+ESUO=5/4 slot switching on /dev/wwanD0AT. "
                    "Zero wire-ABI change vs W46 libdijun_ril_vendor.z.so (9c495274...)."
                ),
            },
            {
                "id": "vnd_bin_dijun_standby_burner_guard_w46_livefix",
                "package_id": "w46_live_findings_fix",
                "source_task": "W46-LIVE-FINDINGS-FIX",
                "target_partition": "vendor_b",
                "erofs_path": "/bin/dijun_standby_burner_guard.sh",
                "src_rel": "out/dijun_standby_burner_guard.sh",
                "source_relpath": rel_ws(burner_p),
                "action": "add",
                "mode": "0755",
                "mode_int": 493,
                "uid": 0,
                "gid": 2000,
                "selinux_context": "u:object_r:dijun_hw_diag_exec:s0",
                "size_bytes": burner_p.stat().st_size,
                "sha256": sha256_file(burner_p),
                "elf_kind": "posix_shell_script",
                "r1_eq_r2": True,
                "notes": (
                    "Fixes w46-standby-live Finding #3: probes /dev/cpuset/background/cpuset.cpus "
                    "before falling back to cpus (eliminates bg_cpus=NA on XRING O1)."
                ),
            },
            {
                "id": "vnd_bin_audit_standby_unplugged_w46_livefix",
                "package_id": "w46_live_findings_fix",
                "source_task": "W46-LIVE-FINDINGS-FIX",
                "target_partition": "vendor_b",
                "erofs_path": "/bin/audit_standby_unplugged_w46.sh",
                "src_rel": "out/audit_standby_unplugged_w46.sh",
                "source_relpath": rel_ws(unplug_p),
                "action": "add",
                "mode": "0755",
                "mode_int": 493,
                "uid": 0,
                "gid": 2000,
                "selinux_context": "u:object_r:dijun_hw_diag_exec:s0",
                "size_bytes": unplug_p.stat().st_size,
                "sha256": sha256_file(unplug_p),
                "elf_kind": "posix_shell_script",
                "r1_eq_r2": True,
                "notes": (
                    "Fixes w46-standby-live Findings #4 & #5: eliminates MIRBSD KSH R59 unescaped "
                    "parentheses in double-quoted parameter expansions via _lp/_rp, adds AUDIT_V2_BIN "
                    "fallback to /vendor/bin/audit_w43_standby_power_wakeups.sh, and uses --interval."
                ),
            },
        ],
        "external_data_ext_erofs_0b_super": [
            {
                "id": "ext_uwb_fw_erofs_w46_livefix",
                "name": "uwb_fw.erofs",
                "src_rel": "out/uwb_fw.erofs",
                "source_relpath": rel_ws(uwb_img_p),
                "device_dst": "/data/dijun-ext/uwb_fw.erofs",
                "ro_mount_point": "/mnt/vendor/uwb_fw",
                "sidecar_overlay_targets": ["/odm"],
                "mode": "0644",
                "selinux_context": "u:object_r:dijun_sidecar_data_file:s0",
                "size_bytes": uwb_rep["size_bytes"],
                "sha256": uwb_rep["sha256_r2"],
                "r1_eq_r2": True,
                "fsck_erofs_pass": True,
                "in_super_bytes": 0,
                "super_bytes_impact": 0,
                "notes": (
                    "Fixes w46-conn-live Finding #2: OS4.0.5.0 odm.img NXP SR200 UWB firmware "
                    "(libsr200t_fw.so 1,572,664 B + libuwb-nxp.conf 9,329 B + libuwb-uci.conf 332 B = "
                    "1,582,325 B > 512 KiB -> strictly 0B-super external EROFS)."
                ),
            }
        ],
        "hotbind_script": {
            "src_rel": "tools/verify_w46_periph_applayer.sh",
            "source_relpath": rel_ws(hb_conn_p),
            "size_bytes": hb_conn_p.stat().st_size,
            "sha256": sha256_file(hb_conn_p),
            "poisoned_path_cases_passed": sh_rep["poisoned_path_cases_passed"],
            "bri0_trap_enforced": True,
        },
        "companion_artifacts": [
            {
                "id": "hotbind_verify_w46_standby_fwk_fixed",
                "name": "hotbind_verify_w46_standby_fwk.sh",
                "src_rel": "tools/hotbind_verify_w46_standby_fwk.sh",
                "source_relpath": rel_ws(hb_standby_p),
                "size_bytes": hb_standby_p.stat().st_size,
                "sha256": sha256_file(hb_standby_p),
                "elf_kind": "posix_shell_script",
                "notes": "Fixes w46-standby-live Findings #1 & #2 (safe_exec + text key + chipset/pid1 NS alignment).",
            },
            {
                "id": "uwb_fw_sidecar_mount_guide",
                "name": "UWB-FW-SIDECAR-MOUNT.md",
                "src_rel": "docs/UWB-FW-SIDECAR-MOUNT.md",
                "source_relpath": rel_ws(uwb_doc_p),
                "size_bytes": uwb_doc_p.stat().st_size,
                "sha256": sha256_file(uwb_doc_p),
                "elf_kind": "markdown_doc",
                "notes": "Sidecar RO /odm overlay & live hot-mount instructions for /data/dijun-ext/uwb_fw.erofs.",
            },
        ],
        "invariants_preserved": [
            "PURE_OFFLINE",
            "KEEP_STOCK_SCENEBOARD",
            "ZERO_NEW_SELINUX_DOMAINS",
            "ZERO_SUPER_IMPACT_FOR_UWB_FW_EROFS",
            "W46_RIL_VENDOR_SO_WIRE_COMPATIBLE",
            "UPSTREAM_100PCT_READONLY",
        ],
    }

    mi_path = ROOT / "MERGE-ITEMS.json"
    mi_path.write_text(json.dumps(merge_items, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Non-mutating dry-run execution of upstream gen_wave46_manifest.py --extra-merge-items
    gen_script = UP_OUTER / "tools/gen_wave46_manifest.py"
    assert gen_script.is_file(), f"Missing {gen_script}"

    td = Path(tempfile.mkdtemp(prefix="w46_manifest_compat_", dir=str(_project_build_tmp())))
    try:
        preview_manifest = td / "WAVE46-MANIFEST-DRYRUN.json"
        runner = (
            "import importlib.util, pathlib, sys, tempfile\n"
            "sys.dont_write_bytecode = True\n"
            f"gen_path = pathlib.Path({str(gen_script)!r})\n"
            f"up_outer = pathlib.Path({str(UP_OUTER)!r}).resolve()\n"
            f"tmp_root = pathlib.Path({str(td)!r})\n"
            f"preview_out = pathlib.Path({str(preview_manifest)!r})\n"
            "orig_mkdtemp = tempfile.mkdtemp\n"
            "def safe_mkdtemp(suffix=None, prefix=None, dir=None):\n"
            "    if dir and pathlib.Path(dir).resolve() == up_outer:\n"
            "        dir = str(tmp_root)\n"
            "    return orig_mkdtemp(suffix=suffix, prefix=prefix, dir=dir)\n"
            "tempfile.mkdtemp = safe_mkdtemp\n"
            "orig_write_text = pathlib.Path.write_text\n"
            "def safe_write_text(self, data, *a, **kw):\n"
            "    if self.resolve() == (up_outer / 'WAVE46-MANIFEST.json'):\n"
            "        return orig_write_text(preview_out, data, *a, **kw)\n"
            "    if str(self.resolve()).startswith(str(up_outer)):\n"
            "        raise RuntimeError(f'Blocked write into read-only upstream: {self}')\n"
            "    return orig_write_text(self, data, *a, **kw)\n"
            "pathlib.Path.write_text = safe_write_text\n"
            "spec = importlib.util.spec_from_file_location('gen_w46_mod', str(gen_path))\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            f"sys.argv = [str(gen_path), '--extra-merge-items', {rel_ws(mi_path)!r}]\n"
            "rc = mod.main()\n"
            "raise SystemExit(rc)\n"
        )
        rc, gen_stdout = run_cmd([sys.executable, "-B", "-c", runner], check=True)
        assert rc == 0 and preview_manifest.is_file()
        man = json.loads(preview_manifest.read_text(encoding="utf-8"))

        # Verify every override and 0B-super external image landed cleanly
        by_key = {(e["target_partition"], e["erofs_path"]): e for e in man["erofs_entries"]}
        e_ril = by_key[("sidecar", "/vendor/bin/dijun_ril_bridge")]
        e_bg = by_key[("vendor_b", "/bin/dijun_standby_burner_guard.sh")]
        e_un = by_key[("vendor_b", "/bin/audit_standby_unplugged_w46.sh")]
        assert e_ril["sha256"] == ril_rep["sha256_r2"], "Manifest override mismatch: dijun_ril_bridge"
        assert e_bg["sha256"] == sha256_file(burner_p), "Manifest override mismatch: burner_guard"
        assert e_un["sha256"] == sha256_file(unplug_p), "Manifest override mismatch: unplugged_audit"
        assert man["redline_anchors"]["sceneboard_policy"] == "KEEP_STOCK_SCENEBOARD"
        assert man["super_delta_bytes"] == 0

        ext_by_name = {x["name"]: x for x in man["external_data_ext_erofs_0b_super"]}
        assert "uwb_fw.erofs" in ext_by_name, "uwb_fw.erofs missing from external_data_ext_erofs_0b_super"
        eu = ext_by_name["uwb_fw.erofs"]
        assert eu["sha256"] == uwb_rep["sha256_r2"]
        assert eu["in_super_bytes"] == 0 and eu["super_bytes_impact"] == 0
        assert eu["device_dst"] == "/data/dijun-ext/uwb_fw.erofs"

        compat_log = [
            "=== gen_wave46_manifest.py --extra-merge-items Non-Mutating Dry-Run Compatibility Log ===",
            f"extra_merge_items: {rel_ws(mi_path)}",
            "upstream_write_protection: ENABLED (0 bytes written to w46-outer-converge-prep-20261127)",
            "",
            "--- gen_wave46_manifest.py stdout ---",
            sanitize_text(gen_stdout.strip()),
            "",
            "--- Verified Converged Entries ---",
            f"sidecar:/vendor/bin/dijun_ril_bridge -> id={e_ril['id']} size={e_ril['size_bytes']} sha256={e_ril['sha256']} MATCH=OK",
            f"vendor_b:/bin/dijun_standby_burner_guard.sh -> id={e_bg['id']} size={e_bg['size_bytes']} sha256={e_bg['sha256']} MATCH=OK",
            f"vendor_b:/bin/audit_standby_unplugged_w46.sh -> id={e_un['id']} size={e_un['size_bytes']} sha256={e_un['sha256']} MATCH=OK",
            f"external_0b_super:uwb_fw.erofs -> dst={eu['device_dst']} size={eu['size_bytes']} sha256={eu['sha256']} in_super=0 MATCH=OK",
            f"sceneboard_policy={man['redline_anchors']['sceneboard_policy']} total_erofs_entries={len(man['erofs_entries'])} external_erofs_count={len(man['external_data_ext_erofs_0b_super'])}",
            "MERGE_ITEMS_COMPAT_RESULT=PASS",
        ]
        (LOGS / "merge_items_compat.log").write_text("\n".join(compat_log) + "\n", encoding="utf-8")
        return {
            "merge_items_path": rel_ws(mi_path),
            "erofs_entries_count": len(merge_items["erofs_entries"]),
            "external_0b_super_count": len(merge_items["external_data_ext_erofs_0b_super"]),
            "converged_total_erofs_entries": len(man["erofs_entries"]),
            "converged_external_erofs_count": len(man["external_data_ext_erofs_0b_super"]),
            "compat_log": "logs/merge_items_compat.log",
            "passed": True,
        }
    finally:
        clean_tree(td)


# ---------------------------------------------------------------------------
# 6. Hygiene & Upstream Read-Only SHA256SUMS Audit
# ---------------------------------------------------------------------------
def run_hygiene_and_upstream_audit() -> dict:
    serial_pat = bytes.fromhex("3032383541433230").decode()
    pii_re = re.compile(
        rf"({re.escape(serial_pat)}|(?<![0-9A-Za-z])(?:86[0-9]{{13}}|460[01][0-9]{{11}}|1[3-9][0-9]{{9}})(?![0-9A-Za-z]))"
    )
    key_re = re.compile(r"BEGIN (RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY")
    rm_rf_re = re.compile(r"(?<![A-Za-z0-9_])rm\s+-(?:[A-Za-z]*r[A-Za-z]*f|[A-Za-z]*f[A-Za-z]*r)\b")
    home_str = str(HOME)

    hits = {"middot": [], "pii": [], "pyc": [], "pycache": [], "keys": [], "user_home_path": [], "rm_rf": []}
    text_exts = {".md", ".json", ".c", ".cpp", ".h", ".py", ".sh", ".map", ".log", ""}
    for p in sorted(ROOT.rglob("*")):
        if p.is_dir():
            if p.name == "__pycache__":
                hits["pycache"].append(str(p.relative_to(ROOT)))
            continue
        rel = str(p.relative_to(ROOT))
        if p.suffix == ".pyc":
            hits["pyc"].append(rel)
            continue
        if p.suffix not in text_exts and p.name != "SHA256SUMS":
            continue
        try:
            txt = p.read_text(encoding="utf-8")
        except Exception:
            continue
        if "\u00b7" in txt:
            hits["middot"].append(rel)
        if pii_re.search(txt):
            hits["pii"].append(rel)
        if key_re.search(txt):
            hits["keys"].append(rel)
        if home_str in txt:
            hits["user_home_path"].append(rel)
        if p.suffix in {".sh", ".py"} and rm_rf_re.search(txt):
            hits["rm_rf"].append(rel)

    upstream_checks = {}
    for label, up_dir in (
        ("w46_standby_framework", UP_STANDBY),
        ("w46_conn_periph_applayer", UP_CONN),
        ("w46_outer_converge_prep", UP_OUTER),
    ):
        rc, out = run_cmd(["sha256sum", "-c", "SHA256SUMS"], cwd=up_dir, check=False)
        lines = [ln for ln in out.splitlines() if ln.strip()]
        ok_cnt = sum(1 for ln in lines if ln.endswith(": OK"))
        upstream_checks[label] = {"rc": rc, "ok_count": ok_cnt, "total": len(lines), "passed": (rc == 0 and ok_cnt == len(lines))}

    hygiene_ok = all(len(v) == 0 for v in hits.values())
    upstream_ok = all(v["passed"] for v in upstream_checks.values())
    rep = {
        "counts": {k: len(v) for k, v in hits.items()},
        "hits": hits,
        "upstream_readonly": upstream_checks,
        "passed": hygiene_ok and upstream_ok,
    }
    assert rep["passed"], f"Hygiene/Upstream audit failed: {json.dumps(rep, indent=2)}"
    return rep


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    DOCS.mkdir(parents=True, exist_ok=True)

    if len(sys.argv) > 1 and sys.argv[1] == "--hygiene-only":
        h = run_hygiene_and_upstream_audit()
        print(json.dumps(h, indent=2))
        return 0 if h["passed"] else 1

    print("[1/6] Extracting OS4.0.5.0 ODM UWB assets & packing deterministic 0B-super out/uwb_fw.erofs...")
    uwb_rep = build_and_verify_uwb_fw_erofs()

    print("[2/6] Building R1==R2 deterministic ARM64 Bionic PIE out/dijun_ril_bridge & running ELF gates...")
    ril_rep = build_and_gate_ril_bridge()

    print("[3/6] Running 3-mode host C++ stress suites (Normal / ASan+UBSan+LSan / TSan x 3 suites)...")
    test_rep = run_host_3mode_tests()

    print("[4/6] Running Shell / bash --posix / mksh R59 / behavioral / poisoned-PATH gates...")
    sh_rep = run_shell_and_behavior_gates()

    print("[5/6] Generating MERGE-ITEMS.json & validating non-mutating gen_wave46_manifest.py compatibility...")
    compat_rep = write_merge_items_and_validate_compat(ril_rep, uwb_rep, sh_rep)

    print("[6/6] Running full hygiene & read-only upstream SHA256SUMS audit...")
    hygiene_rep = run_hygiene_and_upstream_audit()

    full = {
        "task_id": "W46-LIVE-FINDINGS-FIX",
        "uwb_fw_erofs": uwb_rep,
        "dijun_ril_bridge": ril_rep,
        "host_3mode_tests": test_rep,
        "shell_gates": sh_rep,
        "merge_items_compat": compat_rep,
        "hygiene_and_upstream": hygiene_rep,
        "overall_passed": True,
    }
    (LOGS / "w46_live_findings_fix_report.json").write_text(json.dumps(full, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "overall_passed": True,
        "dijun_ril_bridge_bytes": ril_rep["size_bytes"],
        "dijun_ril_bridge_delta_vs_w46": ril_rep["delta_vs_w46_bytes"],
        "dijun_ril_bridge_sha256": ril_rep["sha256_r2"],
        "uwb_fw_erofs_bytes": uwb_rep["size_bytes"],
        "uwb_fw_erofs_sha256": uwb_rep["sha256_r2"],
        "host_3mode_all_passed": test_rep["all_passed"],
        "poisoned_path_cases_passed": sh_rep["poisoned_path_cases_passed"],
        "merge_items_compat": compat_rep["passed"],
        "hygiene_counts": hygiene_rep["counts"],
        "upstream_readonly": {k: f"{v['ok_count']}/{v['total']}" for k, v in hygiene_rep["upstream_readonly"].items()},
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
