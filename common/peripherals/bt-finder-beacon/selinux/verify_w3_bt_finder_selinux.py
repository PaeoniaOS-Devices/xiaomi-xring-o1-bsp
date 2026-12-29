#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Wave W3 B-8 SELinux 3-Flavor Strict Verifier for dijun_bt_finder_beacond.

Validates selinux_delta_w3_bt_finder_beacon.cil (v4) atop R8-r9 baseline CILs:
  1. Hygiene gate: zero forbidden middots, zero redline tokens (persist/frp/rpmb/
     block/dac_override/sys_admin/sys_ptrace/setenforce/sh_exec/fifo_file/tcp_socket/
     udp_socket/dev_tee_file/data_vendor/normal_hap/system_basic_hap/system_core_hap/unlabeled).
  2. Strict NO-N secilc35 across retail (policy.31), dev_clean, dev_strict:
     delta_na == 0, delta_nx == 0, delta_verbose_allow_hits == 0, headers_eq == True.
  3. Deterministic R1 (TZ=UTC) == R2 (TZ=Etc/GMT-8, unequal dir) compilation.
  4. avtab_query proof across all 3 flavors: 13/13 positive ALLOW, 21/21 negative DENY.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

HOME = Path.home().resolve()
SELF_DIR = Path(__file__).resolve().parent

RETAIL_CILS = [
    "system.cil",
    "system_common.cil",
    "compat_40.cil",
    "public.cil",
    "public_common.cil",
    "vendor.cil",
    "vendor_common.cil",
]

DEV_CILS_CLEAN = [
    "system_common.cil",
    "system_developer.cil",
    "compat_dev_40.cil",
    "public.cil",
    "public_common.cil",
    "public_developer.cil",
    "vendor.cil",
    "vendor_common.cil",
    "vendor_developer.cil",
]

DEV_CILS_STRICT = [
    "system_developer.cil",
    "system_common.cil",
    "compat_dev_40.cil",
    "public.cil",
    "public_developer.cil",
    "public_common.cil",
    "vendor.cil",
    "vendor_developer.cil",
    "vendor_common.cil",
]

REDLINE_CODE_TOKENS = (
    "fifo_file",
    "tcp_socket",
    "udp_socket",
    "dev_tee_file",
    "dev_rpmb_file",
    "dev_block_file",
    "data_vendor",
    "dac_override",
    "dac_read_search",
    "sys_admin",
    "sys_ptrace",
    "setenforce",
    "sh_exec",
    "normal_hap",
    "system_basic_hap",
    "system_core_hap",
    "persist_file",
    "persist_block_device",
    "frp_block_device",
    "unlabeled",
)

POS_ALLOW_PROBES = [
    ("init", "dijun_bt_finder_beacon", "process", "transition", "-"),
    ("init", "dijun_bt_finder_beacon_exec", "file", "execute", "-"),
    ("dijun_bt_finder_beacon", "dijun_bt_finder_beacon_exec", "file", "entrypoint", "-"),
    ("dijun_bt_finder_beacon", "init", "unix_stream_socket", "accept", "-"),
    ("dijun_bt_finder_beacon", "dijun_bt_finder_beacon", "unix_stream_socket", "create", "-"),
    ("dijun_ctrl_agent", "dijun_bt_finder_sock", "sock_file", "write", "-"),
    ("dijun_ctrl_agent", "dijun_bt_finder_sock", "sock_file", "getattr", "-"),
    ("dijun_ctrl_agent", "dijun_bt_finder_beacon", "unix_stream_socket", "connectto", "-"),
    ("dijun_bt_finder_beacon", "dev_mt6639_stpbt", "chr_file", "open", "-"),
    ("dijun_bt_finder_beacon", "dev_mt6639_stpbt", "chr_file", "read", "-"),
    ("dijun_bt_finder_beacon", "dev_mt6639_stpbt", "chr_file", "write", "-"),
    ("dijun_bt_finder_beacon", "dev_mt6639_stpbt", "chr_file", "ioctl", "-"),
    ("dijun_bt_finder_beacon", "vendor_etc_file", "file", "read", "-"),
    # P0-3 dynamic linker (PT_INTERP=/lib/ld-musl-aarch64.so.1) loader rules matching dijun_oobe_prefs
    ("dijun_bt_finder_beacon", "lib_file", "lnk_file", "getattr", "-"),
    ("dijun_bt_finder_beacon", "lib_file", "lnk_file", "read", "-"),
    ("dijun_bt_finder_beacon", "system_lib_file", "lnk_file", "read", "-"),
    ("dijun_bt_finder_beacon", "etc_file", "lnk_file", "getattr", "-"),
    ("dijun_bt_finder_beacon", "etc_file", "lnk_file", "read", "-"),
    ("dijun_bt_finder_beacon", "system_etc_file", "dir", "getattr", "-"),
    ("dijun_bt_finder_beacon", "system_etc_file", "dir", "search", "-"),
    ("dijun_bt_finder_beacon", "system_etc_musl_file", "file", "getattr", "-"),
    ("dijun_bt_finder_beacon", "system_etc_musl_file", "file", "map", "-"),
    ("dijun_bt_finder_beacon", "system_etc_musl_file", "file", "open", "-"),
    ("dijun_bt_finder_beacon", "system_etc_musl_file", "file", "read", "-"),
]

NEG_DENY_PROBES = [
    ("normal_hap", "dijun_bt_finder_sock", "sock_file", "write", "-"),
    ("normal_hap", "dijun_bt_finder_beacon", "unix_stream_socket", "connectto", "-"),
    ("system_basic_hap", "dijun_bt_finder_sock", "sock_file", "write", "-"),
    ("system_basic_hap", "dijun_bt_finder_beacon", "unix_stream_socket", "connectto", "-"),
    ("system_core_hap", "dijun_bt_finder_sock", "sock_file", "write", "-"),
    ("system_core_hap", "dijun_bt_finder_beacon", "unix_stream_socket", "connectto", "-"),
    ("dijun_bt_finder_beacon", "dev_tee_file", "chr_file", "open", "-"),
    ("dijun_bt_finder_beacon", "dev_rpmb_file", "chr_file", "open", "-"),
    ("dijun_bt_finder_beacon", "dev_block_file", "blk_file", "open", "-"),
    ("dijun_bt_finder_beacon", "data_vendor", "dir", "search", "-"),
    ("dijun_bt_finder_beacon", "data_vendor", "file", "read", "-"),
    ("dijun_bt_finder_beacon", "data_vendor", "file", "write", "-"),
    ("dijun_bt_finder_beacon", "dijun_bt_finder_beacon", "tcp_socket", "create", "-"),
    ("dijun_bt_finder_beacon", "dijun_bt_finder_beacon", "udp_socket", "create", "-"),
    ("dijun_bt_finder_beacon", "dijun_bt_finder_beacon", "fifo_file", "ioctl", "-"),
    ("dijun_bt_finder_beacon", "dijun_bt_finder_beacon", "fifo_file", "read", "-"),
    ("dijun_bt_finder_beacon", "dijun_bt_finder_beacon", "capability", "dac_override", "-"),
    ("dijun_bt_finder_beacon", "dijun_bt_finder_beacon", "capability", "sys_admin", "-"),
    ("dijun_bt_finder_beacon", "dijun_bt_finder_beacon", "capability", "sys_ptrace", "-"),
    ("dijun_bt_finder_beacon", "kernel", "security", "setenforce", "-"),
    ("dijun_bt_finder_beacon", "sh_exec", "file", "execute", "-"),
]


def sha256_file(p: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    sz = 0
    with p.open("rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""):
            h.update(ch)
            sz += len(ch)
    return sz, h.hexdigest()


def check_hygiene(cil_path: Path, fc_path: Path) -> tuple[int, str]:
    text = cil_path.read_text(encoding="utf-8")
    fc_text = fc_path.read_text(encoding="utf-8")
    assert "\u00b7" not in text and "\u30fb" not in text, "Forbidden middot in CIL"
    assert "\u00b7" not in fc_text and "\u30fb" not in fc_text, "Forbidden middot in file_contexts"
    for ln in text.splitlines():
        code = ln.split(";", 1)[0].strip()
        if not code:
            continue
        for bad in REDLINE_CODE_TOKENS:
            assert bad not in code, f"Redline token {bad!r} found in CIL code line: {code}"
        assert "(typeattributeset domain " not in code, "Daemon must stay isolated non-domain"
    assert "/vendor/bin/dijun_bt_finder_beacond" in fc_text
    assert "u:object_r:dijun_bt_finder_beacon_exec:s0" in fc_text
    assert r"/dev/unix/socket/dijun_bt_finder_beacon\.v1" in fc_text
    assert "u:object_r:dijun_bt_finder_sock:s0" in fc_text
    return sha256_file(cil_path)


def run_secilc(
    secilc: Path,
    cils: list[Path],
    out_pol: Path,
    *,
    disable_neverallow: bool,
    verbose: bool,
    env: dict[str, str],
) -> tuple[int, str]:
    cmd = [
        str(secilc), "-m", "-M", "true", "-G", "-O", "-c", "31",
        "-U", "deny", "-f", "/dev/null", "-o", str(out_pol),
    ]
    if disable_neverallow:
        cmd.append("-N")
    if verbose:
        cmd.append("-v")
    cmd.extend(str(p) for p in cils)
    p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    return p.returncode, p.stdout


def parse_strict_no_n(out: str) -> dict[str, Any]:
    na = len(re.findall(r"neverallow check failed at ", out))
    nx = len(re.findall(r"neverallowxperm check failed at ", out))
    hits = len(re.findall(r"^\s*<root>\s+allow at ", out, re.M))
    hdrs = [ln.strip() for ln in out.splitlines() if "check failed at " in ln]
    norm = [re.sub(r"at\s+\S+/([^/\s:]+:\d+)", r"at \1", h) for h in hdrs]
    hsha = hashlib.sha256("\n".join(norm).encode("utf-8")).hexdigest()
    return {"na": na, "nx": nx, "hits": hits, "hdr_sha256": hsha}


def avtab_query_batch(aq: Path, pol: Path, queries: list[tuple[str, str, str, str, str]], env: dict[str, str]) -> list[str]:
    stdin = "\n".join(f"Q {s} {t} {c} {p} {m}" for s, t, c, p, m in queries) + "\n"
    r = subprocess.run([str(aq), str(pol)], input=stdin, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
    lines = r.stdout.splitlines()
    assert len(lines) == len(queries), f"avtab_query mismatch: {len(lines)} != {len(queries)}"
    return lines


def main() -> int:
    default_cil = SELF_DIR / "selinux_delta_w3_bt_finder_beacon.cil"
    default_fc = SELF_DIR / "file_contexts_w3_bt_finder_beacon"
    default_base = HOME / ".cache/paeonia-tmp/r8_r10_3b_mitee_find/r8r9_extracted"
    default_work = HOME / ".cache/paeonia-tmp/wavew3-b8-selinux-verify"
    default_secilc = HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"
    default_aq = HOME / "uniohos-workspace/local-build/fix-r3-selinux-day0-enforcing-nosuid-avc-20261207/out/avtab_query"

    ap = argparse.ArgumentParser()
    ap.add_argument("--delta-cil", type=Path, default=default_cil)
    ap.add_argument("--file-contexts", type=Path, default=default_fc)
    ap.add_argument("--r8r9-dir", type=Path, default=default_base)
    ap.add_argument("--work-dir", type=Path, default=default_work)
    ap.add_argument("--secilc", type=Path, default=default_secilc)
    ap.add_argument("--avtab-query", type=Path, default=default_aq)
    ap.add_argument("--out-json", type=Path, default=None)
    args = ap.parse_args()

    t0 = time.monotonic()
    delta_cil = args.delta_cil.resolve()
    fc_path = args.file_contexts.resolve()
    base_dir = args.r8r9_dir.resolve()
    work_dir = args.work_dir.resolve()
    secilc = args.secilc.resolve()
    aq = args.avtab_query.resolve()

    cil_sz, cil_sha = check_hygiene(delta_cil, fc_path)
    print(f"[HYGIENE PASS] bytes={cil_sz} sha256={cil_sha}")

    if work_dir.exists():
        shutil.rmtree(work_dir)
    pre_dir = work_dir / "pre"
    post_dir = work_dir / "post"
    r1_dir = work_dir / "r1"
    r2_dir = work_dir / "r2_unequal_length_determinism_dir_wavew3_b8_selinux"
    strict_dir = work_dir / "strict"
    for d in (pre_dir, post_dir, r1_dir, r2_dir, strict_dir):
        d.mkdir(parents=True, exist_ok=True)

    all_cils = set(RETAIL_CILS) | set(DEV_CILS_CLEAN) | set(DEV_CILS_STRICT)
    for fn in all_cils:
        assert (base_dir / fn).is_file(), f"Missing baseline CIL: {base_dir / fn}"
        shutil.copy2(base_dir / fn, pre_dir / fn)
        shutil.copy2(base_dir / fn, post_dir / fn)

    delta_txt = delta_cil.read_text(encoding="utf-8")
    vc_post = post_dir / "vendor_common.cil"
    vc_post.write_text(vc_post.read_text(encoding="utf-8").rstrip("\n") + "\n\n" + delta_txt + "\n", encoding="utf-8")

    env_r1 = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "LANG": "C", "TZ": "UTC", "TMPDIR": str(work_dir)}
    env_r2 = dict(env_r1, TZ="Etc/GMT-8")

    flavors = [
        ("retail", RETAIL_CILS),
        ("dev_clean", DEV_CILS_CLEAN),
        ("dev_strict", DEV_CILS_STRICT),
    ]

    with ThreadPoolExecutor(max_workers=6) as ex:
        det_futs = {}
        strict_futs = {}
        for flv, flist in flavors:
            p_pre = [pre_dir / n for n in flist]
            p_post = [post_dir / n for n in flist]
            det_futs[(flv, "r1")] = ex.submit(run_secilc, secilc, p_post, r1_dir / f"{flv}.pol", disable_neverallow=True, verbose=False, env=env_r1)
            det_futs[(flv, "r2")] = ex.submit(run_secilc, secilc, p_post, r2_dir / f"{flv}.pol", disable_neverallow=True, verbose=False, env=env_r2)
            strict_futs[(flv, "pre")] = ex.submit(run_secilc, secilc, p_pre, strict_dir / f"{flv}_pre.pol", disable_neverallow=False, verbose=True, env=env_r1)
            strict_futs[(flv, "post")] = ex.submit(run_secilc, secilc, p_post, strict_dir / f"{flv}_post.pol", disable_neverallow=False, verbose=True, env=env_r1)

        summary_flavors: dict[str, Any] = {}
        for flv, _ in flavors:
            rc1, o1 = det_futs[(flv, "r1")].result()
            rc2, o2 = det_futs[(flv, "r2")].result()
            assert rc1 == 0, f"{flv} r1 failed rc={rc1}: {o1[:800]}"
            assert rc2 == 0, f"{flv} r2 failed rc={rc2}: {o2[:800]}"
            sz1, h1 = sha256_file(r1_dir / f"{flv}.pol")
            _, h2 = sha256_file(r2_dir / f"{flv}.pol")
            assert h1 == h2, f"{flv} R1 != R2: {h1} != {h2}"

            _, so_pre = strict_futs[(flv, "pre")].result()
            _, so_post = strict_futs[(flv, "post")].result()
            rp = parse_strict_no_n(so_pre)
            rq = parse_strict_no_n(so_post)
            d_na = rq["na"] - rp["na"]
            d_nx = rq["nx"] - rp["nx"]
            d_hits = rq["hits"] - rp["hits"]
            hdr_eq = (rq["hdr_sha256"] == rp["hdr_sha256"])
            assert d_na == 0 and d_nx == 0 and d_hits == 0 and hdr_eq, (flv, rp, rq)

            pol_p = r1_dir / f"{flv}.pol"
            pos_r = avtab_query_batch(aq, pol_p, POS_ALLOW_PROBES, env_r1)
            neg_r = avtab_query_batch(aq, pol_p, NEG_DENY_PROBES, env_r1)
            bad_pos = [(q, r) for q, r in zip(POS_ALLOW_PROBES, pos_r) if not r.startswith("ALLOW ")]
            bad_neg = [(q, r) for q, r in zip(NEG_DENY_PROBES, neg_r) if not r.startswith("DENY ")]
            assert not bad_pos, f"{flv} POS ALLOW failed: {bad_pos}"
            assert not bad_neg, f"{flv} NEG DENY failed: {bad_neg}"

            print(
                f"[{flv}] bytes={sz1} sha={h1[:16]} r1==r2=True "
                f"base=({rp['na']},{rp['nx']},{rp['hits']}) post=({rq['na']},{rq['nx']},{rq['hits']}) "
                f"delta=({d_na},{d_nx},{d_hits}) hdr_eq={hdr_eq} "
                f"hdr_sha={rq['hdr_sha256'][:16]} pos={len(POS_ALLOW_PROBES)}/{len(POS_ALLOW_PROBES)} "
                f"neg={len(NEG_DENY_PROBES)}/{len(NEG_DENY_PROBES)}"
            )
            summary_flavors[flv] = {
                "bytes": sz1,
                "sha256": h1,
                "r1_eq_r2": True,
                "pre_no_n": rp,
                "post_no_n": rq,
                "delta_na": d_na,
                "delta_nx": d_nx,
                "delta_hits": d_hits,
                "hdr_eq": hdr_eq,
                "pos_allow": f"{len(POS_ALLOW_PROBES)}/{len(POS_ALLOW_PROBES)}",
                "neg_deny": f"{len(NEG_DENY_PROBES)}/{len(NEG_DENY_PROBES)}",
            }

    report = {
        "schema": "dijun.w3_b8_selinux_verify.v1",
        "status": "PASS",
        "elapsed_s": round(time.monotonic() - t0, 2),
        "delta_cil_bytes": cil_sz,
        "delta_cil_sha256": cil_sha,
        "flavors": summary_flavors,
    }
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"W3_BT_FINDER_SELINUX_ALL_3_FLAVORS=PASS elapsed={report['elapsed_s']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
