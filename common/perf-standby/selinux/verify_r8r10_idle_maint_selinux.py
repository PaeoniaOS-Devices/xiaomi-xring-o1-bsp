#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline strict NO-N secilc35 + libsepol AV gate for selinux_delta_r8r10_idle_maint.cil (NEW-I).

Verifies:
  - Zero forbidden middle dots or host absolute paths in the delta CIL.
  - Exact kernel_40 unix_stream_socket connectto rule present without over-broad grants.
  - Strict Retail & Developer neverallow parity (+0/+0, identical headers_sha256).
  - Binary policy AV transition: dijun_xring_perf_daemon kernel unix_stream_socket connectto
    flips DENY -> ALLOW while over-privileged queries (process:ptrace, file:write) stay DENY.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True

RETAIL_BASE = [
    "system.cil",
    "system_common.cil",
    "compat_40.cil",
    "public.cil",
    "public_common.cil",
    "vendor.cil",
    "vendor_common.cil",
]
DEV_BASE = [
    "system_common.cil",
    "system_developer.cil",
    "compat_dev_40.cil",
    "public.cil",
    "public_common.cil",
    "public_developer.cil",
    "vendor.cil",
    "vendor_developer.cil",
    "vendor_common.cil",
]

INSPECTOR_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/symtab.h>

static int av_allowed(policydb_t *db, const char *sc, const char *tc,
                      const char *cls, const char *perm) {
    type_datum_t *sd = hashtab_search(db->p_types.table, (hashtab_key_t)sc);
    type_datum_t *td = hashtab_search(db->p_types.table, (hashtab_key_t)tc);
    class_datum_t *cd = hashtab_search(db->p_classes.table, (hashtab_key_t)cls);
    if (!sd || !td || !cd) return -1;
    perm_datum_t *pd = hashtab_search(cd->permissions.table, (hashtab_key_t)perm);
    if (!pd && cd->comdatum) {
        pd = hashtab_search(cd->comdatum->permissions.table, (hashtab_key_t)perm);
    }
    if (!pd) return -1;
    uint32_t bit = 1u << (pd->s.value - 1);
    ebitmap_t *s_attrs = &db->type_attr_map[sd->s.value - 1];
    ebitmap_t *t_attrs = &db->type_attr_map[td->s.value - 1];
    ebitmap_node_t *sn, *tn;
    unsigned int si, ti;
    avtab_key_t k;
    memset(&k, 0, sizeof(k));
    k.target_class = cd->s.value;
    k.specified = AVTAB_ALLOWED;
    ebitmap_for_each_positive_bit(s_attrs, sn, si) {
        ebitmap_for_each_positive_bit(t_attrs, tn, ti) {
            k.source_type = si + 1;
            k.target_type = ti + 1;
            avtab_datum_t *ad = avtab_search(&db->te_avtab, &k);
            if (ad && (ad->data & bit)) return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) return 3;
    policydb_t db;
    if (policydb_init(&db) < 0) { fclose(fp); return 4; }
    policy_file_t pf;
    policy_file_init(&pf);
    pf.type = PF_USE_STDIO;
    pf.fp = fp;
    if (policydb_read(&db, &pf, 0) != 0) { fclose(fp); return 5; }
    fclose(fp);

    static const char *const kQueries[][4] = {
        {"dijun_xring_perf_daemon", "kernel", "unix_stream_socket", "connectto"},
        {"dijun_xring_perf_daemon", "init", "unix_stream_socket", "connectto"},
        {"dijun_xring_perf_daemon", "paramservice_socket", "sock_file", "write"},
        {"dijun_xring_perf_daemon", "kernel", "process", "ptrace"},
        {"dijun_xring_perf_daemon", "kernel", "file", "write"},
        {NULL, NULL, NULL, NULL}
    };
    for (int i = 0; kQueries[i][0]; ++i) {
        int r = av_allowed(&db, kQueries[i][0], kQueries[i][1], kQueries[i][2], kQueries[i][3]);
        const char *tag = (r == 1) ? "ALLOW" : ((r == 0) ? "DENY" : "ERR");
        printf("AV %s %s %s %s %s\n",
               kQueries[i][0], kQueries[i][1], kQueries[i][2], kQueries[i][3], tag);
    }
    policydb_destroy(&db);
    return 0;
}
"""


def parse_neverallow(output: str) -> dict:
    hdrs: list[str] = []
    for ln in output.splitlines():
        s = ln.strip()
        if "neverallow check failed" in s or "neverallowx check failed" in s:
            m = re.match(r"^(neverallowx? check failed at ).*/([^/]+:\d+)(.*)$", s)
            hdrs.append((m.group(1) + m.group(2) + m.group(3)) if m else s)
    return {
        "na": sum(1 for h in hdrs if h.startswith("neverallow check failed")),
        "nx": sum(1 for h in hdrs if h.startswith("neverallowx check failed")),
        "headers_sha256": hashlib.sha256("\n".join(hdrs).encode("utf-8")).hexdigest(),
    }


def run_strict_no_n(secilc: Path, cils: list[Path], out_bin: Path, log_path: Path) -> dict:
    cmd = [
        str(secilc), "-m", "-M", "true", "-G", "-O", "-v", "-c", "31", "-U", "deny",
        "-f", "/dev/null", "-o", str(out_bin), *[str(c) for c in cils],
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    comb = r.stdout + "\n" + r.stderr
    log_path.write_text(comb, encoding="utf-8")
    for fatal in (
        "Failed to parse",
        "Failed to resolve",
        "Invalid statement",
        "Unknown symbol",
        "Duplicate declaration",
    ):
        if fatal in comb:
            raise RuntimeError(f"secilc35 fatal ({fatal}): {comb[-600:]}")
    parsed = parse_neverallow(comb)
    if r.returncode != 0 and parsed["na"] == 0 and parsed["nx"] == 0:
        raise RuntimeError(f"secilc35 failed rc={r.returncode}: {comb[-600:]}")
    return parsed


def compile_bin(secilc: Path, cils: list[Path], out_bin: Path) -> str:
    cmd = [
        str(secilc), "-m", "-M", "true", "-G", "-O", "-N", "-c", "31", "-U", "deny",
        "-f", "/dev/null", "-o", str(out_bin), *[str(c) for c in cils],
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if r.returncode != 0 or not out_bin.is_file():
        raise RuntimeError(f"secilc35 binary compile failed rc={r.returncode}: {r.stderr[-600:]}")
    return hashlib.sha256(out_bin.read_bytes()).hexdigest()


def build_inspector(libsepol_dir: Path, work_dir: Path) -> Path:
    src = work_dir / "idle_maint_av_inspect.c"
    exe = work_dir / "idle_maint_av_inspect"
    src.write_text(INSPECTOR_C.lstrip("\n"), encoding="utf-8")
    cmd = [
        "cc", "-O2", "-Wall", "-Wextra", "-Werror",
        f"-I{libsepol_dir / 'include'}",
        str(src),
        str(libsepol_dir / "src/libsepol.a"),
        "-o", str(exe),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"inspector build failed: {r.stderr}")
    return exe


def query_av(exe: Path, policy_bin: Path) -> dict[str, str]:
    r = subprocess.run([str(exe), str(policy_bin)], capture_output=True, text=True, timeout=30, check=True)
    res: dict[str, str] = {}
    for ln in r.stdout.splitlines():
        parts = ln.strip().split()
        if len(parts) == 6 and parts[0] == "AV":
            res[" ".join(parts[1:5])] = parts[5]
    return res


def check_delta_text(delta_path: Path) -> list[str]:
    raw = delta_path.read_text(encoding="utf-8")
    if "\u00b7" in raw or "\u30fb" in raw:
        raise RuntimeError("Forbidden middle dot in delta CIL")
    if re.search(r"/(?:home|Users)/[A-Za-z0-9_.-]+/", raw):
        raise RuntimeError("Forbidden host path in delta CIL")
    rules = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith(";")]
    need_rule = "(allow dijun_xring_perf_daemon kernel_40 (unix_stream_socket (connectto)))"
    if need_rule not in rules:
        raise RuntimeError(f"Missing required NEW-I rule: {need_rule}")
    if rules.count(need_rule) != 1:
        raise RuntimeError(f"Duplicate NEW-I rule: {need_rule}")
    return rules


def main() -> int:
    import os
    ap = argparse.ArgumentParser(description="Verify NEW-I idle_maint SELinux CIL delta")
    ap.add_argument("--merged-dir", type=Path,
                    default=Path(os.environ["DIJUN_SELINUX_MERGED_DIR"]) if os.environ.get("DIJUN_SELINUX_MERGED_DIR") else None,
                    help="Merged CIL directory (or env DIJUN_SELINUX_MERGED_DIR)")
    ap.add_argument("--secilc", type=Path,
                    default=Path(os.environ["DIJUN_SECILC_BIN"]) if os.environ.get("DIJUN_SECILC_BIN") else None,
                    help="Path to secilc35 binary (or env DIJUN_SECILC_BIN)")
    ap.add_argument("--libsepol-dir", type=Path,
                    default=Path(os.environ["DIJUN_LIBSEPOL_DIR"]) if os.environ.get("DIJUN_LIBSEPOL_DIR") else None,
                    help="Path to libsepol build directory (or env DIJUN_LIBSEPOL_DIR)")
    ap.add_argument("--delta", type=Path,
                    default=Path(__file__).resolve().parent / "selinux_delta_r8r10_idle_maint.cil")
    ap.add_argument("--work-dir", type=Path,
                    default=Path(os.environ["DIJUN_SELINUX_WORK_DIR"]) if os.environ.get("DIJUN_SELINUX_WORK_DIR") else None,
                    help="Scratch work directory on NVMe (or env DIJUN_SELINUX_WORK_DIR)")
    args = ap.parse_args()

    missing = [
        flag for flag, val in (
            ("--merged-dir / DIJUN_SELINUX_MERGED_DIR", args.merged_dir),
            ("--secilc / DIJUN_SECILC_BIN", args.secilc),
            ("--libsepol-dir / DIJUN_LIBSEPOL_DIR", args.libsepol_dir),
            ("--work-dir / DIJUN_SELINUX_WORK_DIR", args.work_dir),
        ) if val is None
    ]
    if missing:
        ap.error("Missing required SELinux tool path(s): " + ", ".join(missing))

    work = args.work_dir.resolve()
    logs = work / "logs"
    logs.mkdir(parents=True, exist_ok=True)

    rules = check_delta_text(args.delta)
    inspector = build_inspector(args.libsepol_dir, work)

    # Strip the old idle_maint lines from merged vendor_common.cil only if present, to build clean pre baseline
    old_vc = (args.merged_dir / "vendor_common.cil").read_text(encoding="utf-8")
    new_i_rule = "(allow dijun_xring_perf_daemon kernel_40 (unix_stream_socket (connectto)))"
    pre_vc_lines = [ln for ln in old_vc.splitlines() if ln.strip() != new_i_rule]
    pre_vc_path = work / "vendor_common.pre.cil"
    pre_vc_path.write_text("\n".join(pre_vc_lines) + "\n", encoding="utf-8")

    # Also build a post vendor_common.cil with all rules from delta applied idempotently (avoid Duplicate declaration)
    existing_set = {ln.strip() for ln in pre_vc_lines if ln.strip() and not ln.strip().startswith(";")}
    extra_rules = [r for r in rules if r not in existing_set]
    delta_min = work / "delta_minimal_new_i.cil"
    delta_min.write_text("\n".join(extra_rules) + "\n", encoding="utf-8")

    pre_retail = [pre_vc_path if f == "vendor_common.cil" else (args.merged_dir / f) for f in RETAIL_BASE]
    pre_dev = [pre_vc_path if f == "vendor_common.cil" else (args.merged_dir / f) for f in DEV_BASE]
    post_retail = [*pre_retail, delta_min]
    post_dev = [*pre_dev, delta_min]

    with ThreadPoolExecutor(max_workers=4) as ex:
        f_pre_r = ex.submit(run_strict_no_n, args.secilc, pre_retail, work / "na_pre_r", logs / "na_pre_retail.log")
        f_post_r = ex.submit(run_strict_no_n, args.secilc, post_retail, work / "na_post_r", logs / "na_post_retail.log")
        f_pre_d = ex.submit(run_strict_no_n, args.secilc, pre_dev, work / "na_pre_d", logs / "na_pre_dev.log")
        f_post_d = ex.submit(run_strict_no_n, args.secilc, post_dev, work / "na_post_d", logs / "na_post_dev.log")
        na_pre_r, na_post_r = f_pre_r.result(), f_post_r.result()
        na_pre_d, na_post_d = f_pre_d.result(), f_post_d.result()

    for label, pre, post in (("Retail", na_pre_r, na_post_r), ("Developer", na_pre_d, na_post_d)):
        if pre != post:
            raise RuntimeError(f"{label} neverallow drift: pre={pre} post={post}")

    with ThreadPoolExecutor(max_workers=4) as ex:
        fp_r = ex.submit(compile_bin, args.secilc, pre_retail, work / "policy.31.pre")
        fd_r = ex.submit(compile_bin, args.secilc, post_retail, work / "policy.31.post")
        fp_d = ex.submit(compile_bin, args.secilc, pre_dev, work / "developer_policy.pre")
        fd_d = ex.submit(compile_bin, args.secilc, post_dev, work / "developer_policy.post")
        shas = {
            "retail_pre": fp_r.result(),
            "retail_post": fd_r.result(),
            "dev_pre": fp_d.result(),
            "dev_post": fd_d.result(),
        }

    k_target = "dijun_xring_perf_daemon kernel unix_stream_socket connectto"
    k_init = "dijun_xring_perf_daemon init unix_stream_socket connectto"
    k_sock = "dijun_xring_perf_daemon paramservice_socket sock_file write"
    k_neg = [
        "dijun_xring_perf_daemon kernel process ptrace",
        "dijun_xring_perf_daemon kernel file write",
    ]
    av_summary = {}
    for label, pre_p, post_p in (
        ("Retail", work / "policy.31.pre", work / "policy.31.post"),
        ("Developer", work / "developer_policy.pre", work / "developer_policy.post"),
    ):
        av_pre = query_av(inspector, pre_p)
        av_post = query_av(inspector, post_p)
        assert av_pre[k_target] == "DENY", f"{label} pre target={av_pre[k_target]}"
        assert av_post[k_target] == "ALLOW", f"{label} post target={av_post[k_target]}"
        assert av_post[k_init] == "ALLOW", f"{label} post init={av_post[k_init]}"
        assert av_post[k_sock] == "ALLOW", f"{label} post sock={av_post[k_sock]}"
        for kn in k_neg:
            assert av_post[kn] == "DENY", f"{label} overpriv {kn}={av_post[kn]}"
        av_summary[label] = {"pre": av_pre, "post": av_post}

    report = {
        "delta_sha256": hashlib.sha256(args.delta.read_bytes()).hexdigest(),
        "extra_rules_applied": extra_rules,
        "neverallow": {
            "retail_pre": na_pre_r,
            "retail_post": na_post_r,
            "dev_pre": na_pre_d,
            "dev_post": na_post_d,
        },
        "policy_sha256": shas,
        "av": av_summary,
    }
    (work / "idle_maint_new_i_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        f"[PASS] SELinux NEW-I Gate: "
        f"Retail NA={na_post_r['na']}/{na_post_r['nx']} (+0/+0, sha={na_post_r['headers_sha256'][:12]}) "
        f"Dev NA={na_post_d['na']}/{na_post_d['nx']} (+0/+0, sha={na_post_d['headers_sha256'][:12]}) "
        f"AV(perf_daemon->kernel connectto)=DENY->ALLOW extra_rules={len(extra_rules)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
