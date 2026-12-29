#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline strict NO-N secilc35 + libsepol AV/xperm gate for selinux_delta_r8r10_newc_min.cil.

Verifies:
  - Zero forbidden middle dots, zero host absolute paths, zero banned tokens/rules,
    and zero duplicate rules in the delta CIL.
  - Strict Retail, Clean Developer (no public.cil collision), and Legacy Developer
    (matching joint_cil_manifest.json) neverallow/neverallowx parity (NO -N, +0/+0,
    identical normalized headers_sha256, zero Duplicate declaration).
  - Binary policy AV & extended-perm (ioctlcmd) transitions via libsepol
    (unconditional te_avtab only; runtime-asserts te_cond_avtab.nel == 0):
      * All 6 included allow rule lines (8 AV queries) flip DENY -> ALLOW on Retail & Developer policies.
      * All 8 perf_daemon dontaudit rules remain DENY in AVTAB_ALLOWED and
        transition AUDIT -> DONTAUDIT in AVTAB_AUDITDENY.
      * Positive xperm self-test (analytics_service_hap dev_at_file ioctl 0x4101)
        stays ALLOW -> ALLOW alongside negative ioctl 0x5413 (DENY -> DENY).
      * Forbidden negative queries and the 4 dropped vendor_etc_file:dir search
        rules stay strictly DENY.
      * Scope-boundary queries remain strictly equal to explicit expected values.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

RETAIL_BASE_GROUPS = [
    ("system.cil",),
    ("system_common.cil",),
    ("compat_40.cil", "compatible_40.cil"),
    ("public.cil",),
    ("public_common.cil",),
    ("vendor.cil",),
    ("vendor_common.cil",),
]

DEV_LEGACY_BASE_GROUPS = [
    ("system_common.cil",),
    ("system_developer.cil",),
    ("compat_dev_40.cil", "compatible_dev_40.cil"),
    ("public.cil",),
    ("public_common.cil",),
    ("public_developer.cil",),
    ("vendor.cil",),
    ("vendor_developer.cil",),
    ("vendor_common.cil",),
]

DEV_CLEAN_BASE_GROUPS = [
    ("system_common.cil",),
    ("system_developer.cil",),
    ("compat_dev_40.cil", "compatible_dev_40.cil"),
    ("public_common.cil",),
    ("public_developer.cil",),
    ("vendor.cil",),
    ("vendor_developer.cil",),
    ("vendor_common.cil",),
]

ALLOW_QUERIES = [
    ("compiler_service", "sysfs_devices_system_cpu", "dir", "read", "-"),
    ("init", "game_accelerate_schedule", "file", "write", "-"),
    ("resource_schedule_service", "data_mining_service", "binder", "call", "-"),
    ("file_system_service", "sceneboard_hap_data_file", "dir", "search", "-"),
    ("file_system_service", "system_basic_hap_data_file", "dir", "search", "-"),
    ("init", "dijun_thermd_data_file", "dir", "getattr", "-"),
    ("init", "dijun_thermd_data_file", "dir", "relabelfrom", "-"),
    ("init", "dijun_thermd_data_file", "dir", "relabelto", "-"),
]

DONTAUDIT_QUERIES = [
    ("dijun_xring_perf_daemon", "samgr", "dir", "search", "-"),
    ("dijun_xring_perf_daemon", "param_watcher", "dir", "search", "-"),
    ("dijun_xring_perf_daemon", "hiview", "dir", "search", "-"),
    ("dijun_xring_perf_daemon", "hdf_devmgr", "dir", "search", "-"),
    ("dijun_xring_perf_daemon", "appspawn", "dir", "search", "-"),
    ("dijun_xring_perf_daemon", "bms_host", "dir", "search", "-"),
    ("dijun_xring_perf_daemon", "accessibility", "dir", "search", "-"),
    ("dijun_xring_perf_daemon", "hdcd", "dir", "search", "-"),
]

POS_ALLOW_XPERM_QUERIES = [
    ("analytics_service_hap", "dev_at_file", "chr_file", "ioctl", "0x4101"),
]

NEG_DENY_QUERIES = [
    ("composer_host", "composer_host", "capability", "dac_override", "-"),
    ("composer_host", "composer_host", "capability", "dac_read_search", "-"),
    ("dijun_oled_guard", "dijun_oled_guard", "capability", "dac_read_search", "-"),
    ("analytics_service_hap", "dev_at_file", "chr_file", "ioctl", "0x5413"),
    ("hianalytics", "analytics_service_hap_data_file", "dir", "getattr", "-"),
    ("hianalytics", "system_basic_hap_data_file", "file", "setattr", "-"),
    ("file_monitor_service", "quickpay_hap_data_file", "dir", "getattr", "-"),
    ("compiler_service", "data_file", "dir", "search", "-"),
    ("game_accelerate_schedule", "data_file", "dir", "search", "-"),
    ("resource_schedule_service", "sa_healthsport", "samgr_class", "get", "-"),
]

DROPPED_NA_QUERIES = [
    ("security_privacy_server", "vendor_etc_file", "dir", "search", "-"),
    ("game_accelerate_schedule", "vendor_etc_file", "dir", "search", "-"),
    ("file_monitor_service", "vendor_etc_file", "dir", "search", "-"),
    ("hiview_upload", "vendor_etc_file", "dir", "search", "-"),
]

INVARIANT_NO_WIDEN_SPECS = [
    (("compiler_service", "sysfs_devices_system_cpu", "dir", "write", "-"), "DENY"),
    (("init", "game_accelerate_schedule", "file", "relabelfrom", "-"), "DENY"),
    (("resource_schedule_service", "data_mining_service", "binder", "transfer", "-"), "DENY"),
    (("file_system_service", "sceneboard_hap_data_file", "file", "write", "-"), "DENY"),
    (("file_system_service", "system_basic_hap_data_file", "file", "write", "-"), "DENY"),
    (("init", "dijun_thermd_data_file", "dir", "setattr", "-"), "DENY"),
    (("init", "dijun_thermd_data_file", "dir", "write", "-"), "DENY"),
    (("init", "dijun_thermd_data_file", "dir", "create", "-"), "DENY"),
    (("init", "dijun_thermd_data_file", "file", "write", "-"), "DENY"),
    (("init", "dijun_thermd_data_file", "file", "execute", "-"), "DENY"),
    (("init", "dijun_thermd_data_file", "file", "relabelto", "-"), "DENY"),
    (("chipset_init", "dijun_thermd_data_file", "dir", "relabelto", "-"), "DENY"),
    (("init", "data_file", "dir", "relabelfrom", "-"), "ALLOW"),
    (("init", "data_vendor", "dir", "relabelfrom", "-"), "ALLOW"),
]
INVARIANT_NO_WIDEN_QUERIES = [q for q, _ in INVARIANT_NO_WIDEN_SPECS]

ALLOWED_LEGACY_COLLISION_HEADERS = frozenset({
    "neverallow check failed at public.cil:9",
    "neverallow check failed at public_developer.cil:9",
})

EXPECTED_ALLOW_RULES = [
    "(allow compiler_service_40 sysfs_devices_system_cpu_40 (dir (read)))",
    "(allow init_40 game_accelerate_schedule_40 (file (write)))",
    "(allow resource_schedule_service_40 data_mining_service (binder (call)))",
    "(allow file_system_service_40 sceneboard_hap_data_file_40 (dir (search)))",
    "(allow file_system_service_40 system_basic_hap_data_file_40 (dir (search)))",
    "(allow init_40 dijun_thermd_data_file (dir (getattr relabelfrom relabelto)))",
]

EXPECTED_DONTAUDIT_RULES = [
    "(dontaudit dijun_xring_perf_daemon samgr_40 (dir (search)))",
    "(dontaudit dijun_xring_perf_daemon param_watcher_40 (dir (search)))",
    "(dontaudit dijun_xring_perf_daemon hiview_40 (dir (search)))",
    "(dontaudit dijun_xring_perf_daemon hdf_devmgr_40 (dir (search)))",
    "(dontaudit dijun_xring_perf_daemon appspawn_40 (dir (search)))",
    "(dontaudit dijun_xring_perf_daemon bms_host_40 (dir (search)))",
    "(dontaudit dijun_xring_perf_daemon accessibility_40 (dir (search)))",
    "(dontaudit dijun_xring_perf_daemon hdcd_40 (dir (search)))",
]

BANNED_TOKEN_PATTERNS = [
    r"\bcomposer_host(?:_40)?\b",
    r"\bdijun_oled_guard(?:_40)?\b",
    r"\bcapability\b",
    r"\bdac_override\b",
    r"\bdac_read_search\b",
    r"\banalytics_service_hap(?:_40)?\b",
    r"\bdev_at_file(?:_40)?\b",
    r"\bhianalytics(?:_40)?\b",
    r"\banalytics_service_hap_data_file(?:_40)?\b",
    r"\bquickpay_hap_data_file(?:_40)?\b",
    r"\bsa_healthsport(?:_40)?\b",
    r"\bdata_file(?:_40)?\b",
    r"\bsetattr\b",
    r"\bvendor_etc_file(?:_40)?\b",
    r"\bvendor_etc_file_violator_dir_search\b",
    r"\bsecurity_privacy_server(?:_40)?\b",
    r"\bhiview_upload(?:_40)?\b",
]

INSPECTOR_C = r"""
/* Unconditional policy table inspector: evaluates db->te_avtab only.
 * Policies with conditional rules (db->te_cond_avtab.nel != 0) are rejected.
 */
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/symtab.h>

static int lookup_ctx(policydb_t *db, const char *sc, const char *tc,
                      const char *cls, const char *perm,
                      type_datum_t **sd_out, type_datum_t **td_out,
                      class_datum_t **cd_out, uint32_t *bit_out) {
    if (!db->type_attr_map) return -1;
    type_datum_t *sd = hashtab_search(db->p_types.table, (hashtab_key_t)sc);
    type_datum_t *td = hashtab_search(db->p_types.table, (hashtab_key_t)tc);
    class_datum_t *cd = hashtab_search(db->p_classes.table, (hashtab_key_t)cls);
    if (!sd || !td || !cd) return -1;
    if (sd->flavor == TYPE_ATTRIB || td->flavor == TYPE_ATTRIB) return -1;
    if (sd->s.value < 1 || sd->s.value > db->p_types.nprim) return -1;
    if (td->s.value < 1 || td->s.value > db->p_types.nprim) return -1;
    if (cd->s.value < 1 || cd->s.value > db->p_classes.nprim) return -1;
    perm_datum_t *pd = hashtab_search(cd->permissions.table, (hashtab_key_t)perm);
    if (!pd && cd->comdatum) {
        pd = hashtab_search(cd->comdatum->permissions.table, (hashtab_key_t)perm);
    }
    if (!pd || pd->s.value < 1 || pd->s.value > 32) return -1;
    *sd_out = sd;
    *td_out = td;
    *cd_out = cd;
    *bit_out = 1u << (pd->s.value - 1);
    return 0;
}

static int av_allowed(policydb_t *db, const char *sc, const char *tc,
                      const char *cls, const char *perm) {
    type_datum_t *sd, *td;
    class_datum_t *cd;
    uint32_t bit;
    if (lookup_ctx(db, sc, tc, cls, perm, &sd, &td, &cd, &bit) != 0) return -1;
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

static int av_auditdeny(policydb_t *db, const char *sc, const char *tc,
                        const char *cls, const char *perm) {
    type_datum_t *sd, *td;
    class_datum_t *cd;
    uint32_t bit;
    if (lookup_ctx(db, sc, tc, cls, perm, &sd, &td, &cd, &bit) != 0) return -1;
    ebitmap_t *s_attrs = &db->type_attr_map[sd->s.value - 1];
    ebitmap_t *t_attrs = &db->type_attr_map[td->s.value - 1];
    ebitmap_node_t *sn, *tn;
    unsigned int si, ti;
    avtab_key_t k;
    memset(&k, 0, sizeof(k));
    k.target_class = cd->s.value;
    k.specified = AVTAB_AUDITDENY;
    ebitmap_for_each_positive_bit(s_attrs, sn, si) {
        ebitmap_for_each_positive_bit(t_attrs, tn, ti) {
            k.source_type = si + 1;
            k.target_type = ti + 1;
            avtab_datum_t *ad = avtab_search(&db->te_avtab, &k);
            if (ad && ((ad->data & bit) == 0)) return 0; /* dontaudit active */
        }
    }
    return 1; /* audit active */
}

static int av_ioctl_xperm(policydb_t *db, const char *sc, const char *tc,
                          const char *cls, unsigned int cmd) {
    type_datum_t *sd, *td;
    class_datum_t *cd;
    uint32_t bit;
    if (lookup_ctx(db, sc, tc, cls, "ioctl", &sd, &td, &cd, &bit) != 0) return -1;
    int base_allow = av_allowed(db, sc, tc, cls, "ioctl");
    if (base_allow <= 0) return base_allow;

    ebitmap_t *s_attrs = &db->type_attr_map[sd->s.value - 1];
    ebitmap_t *t_attrs = &db->type_attr_map[td->s.value - 1];
    ebitmap_node_t *sn, *tn;
    unsigned int si, ti;
    int has_xperm = 0;
    int matched = 0;
    unsigned int drv = (cmd >> 8) & 0xffu;
    unsigned int fn = cmd & 0xffu;
    avtab_key_t k;
    memset(&k, 0, sizeof(k));
    k.target_class = cd->s.value;
    k.specified = AVTAB_XPERMS_ALLOWED;
    ebitmap_for_each_positive_bit(s_attrs, sn, si) {
        ebitmap_for_each_positive_bit(t_attrs, tn, ti) {
            k.source_type = si + 1;
            k.target_type = ti + 1;
            avtab_ptr_t cur = avtab_search_node(&db->te_avtab, &k);
            while (cur) {
                avtab_extended_perms_t *xp = cur->datum.xperms;
                if (xp && (xp->specified == AVTAB_XPERMS_IOCTLFUNCTION ||
                           xp->specified == AVTAB_XPERMS_IOCTLDRIVER)) {
                    has_xperm = 1;
                    if (xp->specified == AVTAB_XPERMS_IOCTLFUNCTION &&
                        xp->driver == drv && xperm_test(fn, xp->perms)) {
                        matched = 1;
                    } else if (xp->specified == AVTAB_XPERMS_IOCTLDRIVER &&
                               xperm_test(drv, xp->perms)) {
                        matched = 1;
                    }
                }
                cur = avtab_search_node_next(cur, AVTAB_XPERMS_ALLOWED);
            }
        }
    }
    if (!has_xperm) return 1;
    return matched ? 1 : 0;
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
    if (db.te_cond_avtab.nel != 0) {
        fprintf(stderr, "unsupported conditional avtab entries: %u\n", db.te_cond_avtab.nel);
        policydb_destroy(&db);
        return 8;
    }

    char line[512];
    while (fgets(line, sizeof(line), stdin)) {
        const char *p = line;
        while (*p && isspace((unsigned char)*p)) ++p;
        if (*p == '\0') continue;
        char sc[128], tc[128], cls[64], perm[64], xcmd[32], extra[8];
        if (sscanf(line, "%127s %127s %63s %63s %31s %7s", sc, tc, cls, perm, xcmd, extra) != 5) {
            fprintf(stderr, "malformed query line: %s", line);
            policydb_destroy(&db);
            return 7;
        }
        int ra = av_allowed(&db, sc, tc, cls, perm);
        int rd = av_auditdeny(&db, sc, tc, cls, perm);
        const char *ta = (ra == 1) ? "ALLOW" : ((ra == 0) ? "DENY" : "ERR");
        const char *td = (rd == 1) ? "AUDIT" : ((rd == 0) ? "DONTAUDIT" : "ERR");
        const char *te = ta;
        if (strcmp(xcmd, "-") != 0) {
            if (strcmp(perm, "ioctl") != 0 || xcmd[0] == '-' || xcmd[0] == '+') {
                fprintf(stderr, "invalid ioctlcmd token '%s' for perm '%s'\n", xcmd, perm);
                policydb_destroy(&db);
                return 6;
            }
            errno = 0;
            char *endptr = NULL;
            unsigned long val = strtoul(xcmd, &endptr, 0);
            if (errno != 0 || endptr == xcmd || *endptr != '\0' || val > 0xfffful) {
                fprintf(stderr, "invalid ioctlcmd value '%s'\n", xcmd);
                policydb_destroy(&db);
                return 6;
            }
            int rx = av_ioctl_xperm(&db, sc, tc, cls, (unsigned int)val);
            te = (rx == 1) ? "ALLOW" : ((rx == 0) ? "DENY" : "ERR");
        }
        printf("AV %s %s %s %s %s %s %s %s\n", sc, tc, cls, perm, xcmd, ta, td, te);
    }
    if (ferror(stdin)) {
        fprintf(stderr, "stdin read error\n");
        policydb_destroy(&db);
        return 9;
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
        "headers": hdrs,
    }


def extract_delta_hits(output: str, delta_name: str) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []
    cur_hdr = "UNKNOWN"
    for ln in output.splitlines():
        s = ln.strip()
        if s.startswith("neverallow check failed") or s.startswith("neverallowx check failed"):
            m = re.match(r"^(neverallowx? check failed at ).*/([^/]+:\d+)(.*)$", s)
            cur_hdr = (m.group(1) + m.group(2) + m.group(3)) if m else s
        elif delta_name in s:
            m_ln = re.search(rf"{re.escape(delta_name)}:(\d+)", s)
            hits.append({"header": cur_hdr, "line": m_ln.group(1) if m_ln else "?"})
    return hits


def auto_detect_secilc() -> Path | None:
    hit = shutil.which("secilc35")
    if hit:
        return Path(hit)
    cache_root = Path.home() / ".cache" / "paeonia-tmp"
    if cache_root.is_dir():
        cands = sorted(cache_root.glob("secilc-work.*/up/secilc-build/secilc35"))
        if cands:
            return cands[-1]
    return None


def auto_detect_libsepol_dir() -> Path | None:
    cache_root = Path.home() / ".cache" / "paeonia-tmp"
    if cache_root.is_dir():
        cands = sorted(
            p for p in cache_root.glob("secilc-work.*/up/libsepol-*")
            if (p / "src" / "libsepol.a").is_file()
            and (p / "include" / "sepol" / "policydb" / "policydb.h").is_file()
        )
        if cands:
            return cands[-1]
    return None


def resolve_base_files(merged_dir: Path, groups: list[tuple[str, ...]],
                       vendor_common_override: Path | None) -> list[Path]:
    out: list[Path] = []
    for grp in groups:
        if grp == ("vendor_common.cil",) and vendor_common_override is not None:
            if not vendor_common_override.is_file():
                raise FileNotFoundError(f"vendor_common override not found: {vendor_common_override}")
            out.append(vendor_common_override)
            continue
        chosen = None
        for name in grp:
            cand = merged_dir / name
            if cand.is_file():
                chosen = cand
                break
        if chosen is None:
            raise FileNotFoundError(f"Missing required CIL in {merged_dir}: one of {grp}")
        out.append(chosen)
    return out


def is_valid_merged_dir(d: Path) -> bool:
    if not d.is_dir():
        return False
    for groups in (RETAIL_BASE_GROUPS, DEV_LEGACY_BASE_GROUPS):
        for grp in groups:
            if not any((d / name).is_file() for name in grp):
                return False
    return True


def auto_detect_merged_dir() -> Path | None:
    cache_root = Path.home() / ".cache" / "paeonia-tmp"
    preferred = [
        cache_root / "r8_r10_3b_mitee_find" / "r8r9_extracted",
        cache_root / "r8_r10_1c_memmgr" / "selinux_r8r9_cils",
    ]
    for p in preferred:
        if is_valid_merged_dir(p):
            return p
    if cache_root.is_dir():
        for p in sorted(cache_root.glob("p14_r2_suite.*/r4p10_r5_selinux")):
            if is_valid_merged_dir(p):
                return p
    return None


def auto_detect_vendor_common_override() -> Path | None:
    cache_root = Path.home() / ".cache" / "paeonia-tmp"
    if not cache_root.is_dir():
        return None
    cands = sorted(
        p for p in cache_root.glob("b*-pack/selinux/vendor_common.cil")
        if p.is_file()
    )
    if cands:
        def sort_key(path: Path) -> tuple[int, str]:
            m = re.match(r"^b(\d+)-pack$", path.parent.parent.name)
            return (int(m.group(1)) if m else -1, str(path))
        return max(cands, key=sort_key)
    return None


def run_strict_no_n(secilc: Path, cils: list[Path], out_bin: Path,
                    log_path: Path, delta_name: str) -> dict:
    cmd = [
        str(secilc), "-m", "-M", "true", "-G", "-O", "-v", "-c", "31", "-U", "deny",
        "-f", "/dev/null", "-o", str(out_bin), *[str(c) for c in cils],
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    comb = r.stdout + ("\n" if r.stdout and not r.stdout.endswith("\n") else "") + r.stderr
    log_path.write_text(comb, encoding="utf-8")
    if r.returncode < 0:
        raise RuntimeError(f"secilc35 terminated by signal {-r.returncode}: {comb[-800:]}")
    for fatal in (
        "Failed to parse",
        "Failed to resolve",
        "Invalid statement",
        "Unknown symbol",
        "Duplicate declaration",
    ):
        if fatal in comb:
            raise RuntimeError(f"secilc35 fatal ({fatal}): {comb[-800:]}")
    parsed = parse_neverallow(comb)
    if r.returncode != 0 and parsed["na"] == 0 and parsed["nx"] == 0:
        raise RuntimeError(f"secilc35 failed rc={r.returncode}: {comb[-800:]}")
    parsed["returncode"] = r.returncode
    parsed["delta_hits"] = extract_delta_hits(comb, delta_name)
    return parsed


def compile_bin(secilc: Path, cils: list[Path], out_bin: Path) -> str:
    cmd = [
        str(secilc), "-m", "-M", "true", "-G", "-O", "-N", "-c", "31", "-U", "deny",
        "-f", "/dev/null", "-o", str(out_bin), *[str(c) for c in cils],
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if r.returncode != 0 or not out_bin.is_file():
        raise RuntimeError(f"secilc35 binary compile failed rc={r.returncode}: {r.stderr[-800:]}")
    return hashlib.sha256(out_bin.read_bytes()).hexdigest()


def build_inspector(libsepol_dir: Path, work_dir: Path) -> Path:
    src = work_dir / "newc_min_av_inspect.c"
    exe = work_dir / "newc_min_av_inspect"
    src.write_text(INSPECTOR_C.lstrip("\n"), encoding="utf-8")
    cmd = [
        "cc", "-O2", "-Wall", "-Wextra", "-Werror",
        f"-I{libsepol_dir / 'include'}",
        str(src),
        str(libsepol_dir / "src" / "libsepol.a"),
        "-o", str(exe),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"inspector build failed: {r.stderr}")
    return exe


def query_av(exe: Path, policy_bin: Path,
             queries: list[tuple[str, str, str, str, str]]) -> dict[str, dict[str, str]]:
    expected_keys = [" ".join(q) for q in queries]
    if len(expected_keys) != len(set(expected_keys)):
        raise RuntimeError("Duplicate query in query_av input list")
    payload = "\n".join(expected_keys) + "\n"
    r = subprocess.run(
        [str(exe), str(policy_bin)],
        input=payload,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    res: dict[str, dict[str, str]] = {}
    for raw_ln in r.stdout.splitlines():
        ln = raw_ln.strip()
        if not ln:
            raise RuntimeError("Unexpected blank line in inspector stdout")
        parts = ln.split()
        if len(parts) != 9 or parts[0] != "AV":
            raise RuntimeError(f"Malformed inspector output line: {raw_ln!r}")
        key = " ".join(parts[1:6])
        if key in res:
            raise RuntimeError(f"Duplicate inspector result for query '{key}'")
        allow_v, audit_v, eff_v = parts[6], parts[7], parts[8]
        if allow_v not in ("ALLOW", "DENY") or eff_v not in ("ALLOW", "DENY"):
            raise RuntimeError(f"Invalid/ERR AV result for '{key}': allow={allow_v} eff={eff_v}")
        if audit_v not in ("AUDIT", "DONTAUDIT"):
            raise RuntimeError(f"Invalid/ERR audit result for '{key}': audit={audit_v}")
        res[key] = {"allow": allow_v, "audit": audit_v, "effective": eff_v}
    if set(res.keys()) != set(expected_keys) or len(res) != len(expected_keys):
        missing = sorted(set(expected_keys) - set(res.keys()))
        extra = sorted(set(res.keys()) - set(expected_keys))
        raise RuntimeError(
            f"Inspector result count mismatch: got={len(res)} expected={len(expected_keys)} "
            f"missing={missing} extra={extra}"
        )
    return res


def check_delta_text(delta_path: Path, pre_vendor_common: Path) -> tuple[list[str], list[str]]:
    raw = delta_path.read_text(encoding="utf-8")
    if "\u00b7" in raw or "\u30fb" in raw:
        raise RuntimeError("Forbidden middle dot in delta CIL")
    if re.search(r"/(?:home|Users)/[A-Za-z0-9_.-]+/", raw):
        raise RuntimeError("Forbidden host absolute path in delta CIL")

    rules = [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith(";")]
    seen: set[str] = set()
    for r in rules:
        if r in seen:
            raise RuntimeError(f"Duplicate rule in delta CIL: {r}")
        seen.add(r)
        for pat in BANNED_TOKEN_PATTERNS:
            if re.search(pat, r):
                raise RuntimeError(f"Banned token ({pat}) in delta CIL rule: {r}")

    allow_rules = [r for r in rules if r.startswith("(allow ")]
    dontaudit_rules = [r for r in rules if r.startswith("(dontaudit ")]
    other_rules = [r for r in rules if not (r.startswith("(allow ") or r.startswith("(dontaudit "))]
    if other_rules:
        raise RuntimeError(f"Unexpected CIL statement(s) in delta: {other_rules}")
    if set(allow_rules) != set(EXPECTED_ALLOW_RULES):
        extra = sorted(set(allow_rules) - set(EXPECTED_ALLOW_RULES))
        missing = sorted(set(EXPECTED_ALLOW_RULES) - set(allow_rules))
        raise RuntimeError(f"Allow rule set mismatch: extra={extra} missing={missing}")
    if set(dontaudit_rules) != set(EXPECTED_DONTAUDIT_RULES):
        extra = sorted(set(dontaudit_rules) - set(EXPECTED_DONTAUDIT_RULES))
        missing = sorted(set(EXPECTED_DONTAUDIT_RULES) - set(dontaudit_rules))
        raise RuntimeError(f"Dontaudit rule set mismatch: extra={extra} missing={missing}")

    pre_lines = {
        ln.strip()
        for ln in pre_vendor_common.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith(";")
    }
    dups_in_pre = [r for r in rules if r in pre_lines]
    if dups_in_pre:
        raise RuntimeError(f"Duplicate rule(s) already in pre vendor_common.cil: {dups_in_pre}")
    return allow_rules, dontaudit_rules


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify Atom-NEWC-MIN-CIL SELinux delta")
    ap.add_argument(
        "--merged-dir",
        type=Path,
        default=Path(os.environ["DIJUN_SELINUX_MERGED_DIR"]) if os.environ.get("DIJUN_SELINUX_MERGED_DIR") else None,
        help="Base CIL directory (or env DIJUN_SELINUX_MERGED_DIR; auto-detected if omitted)",
    )
    ap.add_argument(
        "--vendor-common",
        type=Path,
        default=Path(os.environ["DIJUN_SELINUX_VENDOR_COMMON"]) if os.environ.get("DIJUN_SELINUX_VENDOR_COMMON") else None,
        help="Optional vendor_common.cil override (auto-detected latest b*-pack when --merged-dir is omitted)",
    )
    ap.add_argument(
        "--secilc",
        type=Path,
        default=Path(os.environ["DIJUN_SECILC_BIN"]) if os.environ.get("DIJUN_SECILC_BIN") else None,
        help="Path to secilc35 binary (or env DIJUN_SECILC_BIN; auto-detected if omitted)",
    )
    ap.add_argument(
        "--libsepol-dir",
        type=Path,
        default=Path(os.environ["DIJUN_LIBSEPOL_DIR"]) if os.environ.get("DIJUN_LIBSEPOL_DIR") else None,
        help="Path to libsepol build directory (or env DIJUN_LIBSEPOL_DIR; auto-detected if omitted)",
    )
    ap.add_argument(
        "--delta",
        type=Path,
        default=Path(__file__).resolve().parent / "selinux_delta_r8r10_newc_min.cil",
        help="Path to selinux_delta_r8r10_newc_min.cil",
    )
    ap.add_argument(
        "--work-dir",
        type=Path,
        default=Path(os.environ["DIJUN_SELINUX_WORK_DIR"]) if os.environ.get("DIJUN_SELINUX_WORK_DIR") else None,
        help="Scratch work directory on NVMe (or env DIJUN_SELINUX_WORK_DIR; auto mkdtemp under ~/.cache/paeonia-tmp)",
    )
    args = ap.parse_args()

    secilc = args.secilc or auto_detect_secilc()
    libsepol_dir = args.libsepol_dir or auto_detect_libsepol_dir()
    if args.merged_dir is not None:
        merged_dir = args.merged_dir
        vc_override = args.vendor_common
    else:
        merged_dir = auto_detect_merged_dir()
        vc_override = args.vendor_common if args.vendor_common is not None else auto_detect_vendor_common_override()

    missing = [
        flag for flag, val in (
            ("--merged-dir / DIJUN_SELINUX_MERGED_DIR", merged_dir),
            ("--secilc / DIJUN_SECILC_BIN", secilc),
            ("--libsepol-dir / DIJUN_LIBSEPOL_DIR", libsepol_dir),
        ) if val is None
    ]
    if missing:
        ap.error("Unable to locate required SELinux tool path(s): " + ", ".join(missing))

    assert secilc is not None and libsepol_dir is not None and merged_dir is not None
    if args.work_dir is not None:
        work = args.work_dir.resolve()
        work.mkdir(parents=True, exist_ok=True)
    else:
        cache_root = Path.home() / ".cache" / "paeonia-tmp"
        cache_root.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="newc_min_selinux_", dir=str(cache_root)))
    logs = work / "logs"
    logs.mkdir(parents=True, exist_ok=True)

    delta_path = args.delta.resolve()
    delta_name = delta_path.name
    pre_retail = resolve_base_files(merged_dir, RETAIL_BASE_GROUPS, vc_override)
    pre_dev_legacy = resolve_base_files(merged_dir, DEV_LEGACY_BASE_GROUPS, vc_override)
    pre_dev_clean = resolve_base_files(merged_dir, DEV_CLEAN_BASE_GROUPS, vc_override)
    pre_vc_path = vc_override if vc_override is not None else (merged_dir / "vendor_common.cil")
    post_retail = [*pre_retail, delta_path]
    post_dev_legacy = [*pre_dev_legacy, delta_path]
    post_dev_clean = [*pre_dev_clean, delta_path]

    allow_rules, dontaudit_rules = check_delta_text(delta_path, pre_vc_path)
    inspector = build_inspector(libsepol_dir, work)

    init_rule_line = None
    for idx, ln in enumerate(delta_path.read_text(encoding="utf-8").splitlines(), 1):
        if ln.strip() == "(allow init_40 game_accelerate_schedule_40 (file (write)))":
            init_rule_line = str(idx)
            break

    with ThreadPoolExecutor(max_workers=4) as ex:
        f_pre_r = ex.submit(run_strict_no_n, secilc, pre_retail, work / "na_pre_r", logs / "na_pre_retail.log", delta_name)
        f_post_r = ex.submit(run_strict_no_n, secilc, post_retail, work / "na_post_r", logs / "na_post_retail.log", delta_name)
        f_pre_dl = ex.submit(run_strict_no_n, secilc, pre_dev_legacy, work / "na_pre_dl", logs / "na_pre_dev_legacy.log", delta_name)
        f_post_dl = ex.submit(run_strict_no_n, secilc, post_dev_legacy, work / "na_post_dl", logs / "na_post_dev_legacy.log", delta_name)
        f_pre_dc = ex.submit(run_strict_no_n, secilc, pre_dev_clean, work / "na_pre_dc", logs / "na_pre_dev_clean.log", delta_name)
        f_post_dc = ex.submit(run_strict_no_n, secilc, post_dev_clean, work / "na_post_dc", logs / "na_post_dev_clean.log", delta_name)
        na_pre_r, na_post_r = f_pre_r.result(), f_post_r.result()
        na_pre_dl, na_post_dl = f_pre_dl.result(), f_post_dl.result()
        na_pre_dc, na_post_dc = f_pre_dc.result(), f_post_dc.result()

    print("=== STRICT NO-N secilc35 SUMMARY ===")
    for label, pre, post in (
        ("Retail", na_pre_r, na_post_r),
        ("Developer(legacy)", na_pre_dl, na_post_dl),
        ("Developer(clean)", na_pre_dc, na_post_dc),
    ):
        dna = post["na"] - pre["na"]
        dnx = post["nx"] - pre["nx"]
        print(
            f"  {label:18s}: pre={pre['na']}/{pre['nx']} (sha={pre['headers_sha256'][:12]}) "
            f"post={post['na']}/{post['nx']} (sha={post['headers_sha256'][:12]}) "
            f"delta={dna:+d}/{dnx:+d} delta_hits={len(post['delta_hits'])}"
        )
        if (
            dna != 0
            or dnx != 0
            or pre["headers_sha256"] != post["headers_sha256"]
        ):
            added = sorted(set(post["headers"]) - set(pre["headers"]))
            removed = sorted(set(pre["headers"]) - set(post["headers"]))
            raise RuntimeError(
                f"{label} neverallow drift: delta={dna:+d}/{dnx:+d} "
                f"added={added} removed={removed}"
            )
        if label in ("Retail", "Developer(clean)") and post["delta_hits"]:
            raise RuntimeError(f"{label} unexpected delta neverallow hit(s): {post['delta_hits']}")
        if label == "Developer(legacy)" and post["delta_hits"]:
            if init_rule_line is None:
                raise RuntimeError("Missing init_40 game_accelerate_schedule_40 line number in delta")
            if len(post["delta_hits"]) > 2:
                raise RuntimeError(
                    f"{label} exceeded max allowed collision hits (2): {post['delta_hits']}"
                )
            seen_hdrs: set[str] = set()
            for h in post["delta_hits"]:
                print(f"    [LEGACY-COLLISION-NOTE] {delta_name}:{h['line']} under {h['header']}")
                if (
                    h["line"] != init_rule_line
                    or h["header"] not in ALLOWED_LEGACY_COLLISION_HEADERS
                    or h["header"] in seen_hdrs
                ):
                    raise RuntimeError(f"{label} unexpected delta hit: {h}")
                seen_hdrs.add(h["header"])

    with ThreadPoolExecutor(max_workers=4) as ex:
        fp_r = ex.submit(compile_bin, secilc, pre_retail, work / "policy.31.pre")
        fd_r = ex.submit(compile_bin, secilc, post_retail, work / "policy.31.post")
        fp_d = ex.submit(compile_bin, secilc, pre_dev_legacy, work / "developer_policy.pre")
        fd_d = ex.submit(compile_bin, secilc, post_dev_legacy, work / "developer_policy.post")
        shas = {
            "retail_pre": fp_r.result(),
            "retail_post": fd_r.result(),
            "dev_pre": fp_d.result(),
            "dev_post": fd_d.result(),
        }

    all_queries = [
        *ALLOW_QUERIES,
        *DONTAUDIT_QUERIES,
        *POS_ALLOW_XPERM_QUERIES,
        *NEG_DENY_QUERIES,
        *DROPPED_NA_QUERIES,
        *INVARIANT_NO_WIDEN_QUERIES,
    ]
    av_summary: dict[str, dict] = {}
    failures: list[str] = []

    for label, pre_p, post_p in (
        ("Retail", work / "policy.31.pre", work / "policy.31.post"),
        ("Developer", work / "developer_policy.pre", work / "developer_policy.post"),
    ):
        av_pre = query_av(inspector, pre_p, all_queries)
        av_post = query_av(inspector, post_p, all_queries)
        print(f"=== AV QUERY {label} ===")
        for q in ALLOW_QUERIES:
            k = " ".join(q)
            pa, qa = av_pre[k]["allow"], av_post[k]["allow"]
            print(f"  [ALLOW]     {k}: {pa} -> {qa}")
            if pa != "DENY" or qa != "ALLOW":
                failures.append(f"{label} ALLOW expected DENY->ALLOW for '{k}', got {pa}->{qa}")
        for q in DONTAUDIT_QUERIES:
            k = " ".join(q)
            pa, qa = av_pre[k]["allow"], av_post[k]["allow"]
            pd, qd = av_pre[k]["audit"], av_post[k]["audit"]
            print(f"  [DONTAUDIT] {k}: allow {pa} -> {qa}, audit {pd} -> {qd}")
            if pa != "DENY" or qa != "DENY" or pd != "AUDIT" or qd != "DONTAUDIT":
                failures.append(
                    f"{label} DONTAUDIT expected allow DENY->DENY and audit AUDIT->DONTAUDIT "
                    f"for '{k}', got allow {pa}->{qa}, audit {pd}->{qd}"
                )
        for q in POS_ALLOW_XPERM_QUERIES:
            k = " ".join(q)
            pe, qe = av_pre[k]["effective"], av_post[k]["effective"]
            pa, qa = av_pre[k]["allow"], av_post[k]["allow"]
            print(f"  [POS_XPERM] {k}: {pe} -> {qe} (raw_allow={pa}->{qa})")
            if pa != "ALLOW" or qa != "ALLOW" or pe != "ALLOW" or qe != "ALLOW":
                failures.append(
                    f"{label} POS_XPERM expected ALLOW->ALLOW for '{k}', "
                    f"got eff={pe}->{qe} raw_allow={pa}->{qa}"
                )
        for q in NEG_DENY_QUERIES:
            k = " ".join(q)
            pe, qe = av_pre[k]["effective"], av_post[k]["effective"]
            pa, qa = av_pre[k]["allow"], av_post[k]["allow"]
            extra = f" (raw_allow={pa}->{qa})" if q[4] != "-" else ""
            print(f"  [NEG_DENY]  {k}: {pe} -> {qe}{extra}")
            if pe != "DENY" or qe != "DENY":
                failures.append(f"{label} NEG_DENY expected DENY->DENY for '{k}', got {pe}->{qe}")
        for q in DROPPED_NA_QUERIES:
            k = " ".join(q)
            pe, qe = av_pre[k]["effective"], av_post[k]["effective"]
            print(f"  [DROP_NA]   {k}: {pe} -> {qe}")
            if pe != "DENY" or qe != "DENY":
                failures.append(f"{label} DROP_NA expected DENY->DENY for '{k}', got {pe}->{qe}")
        for q, expected_val in INVARIANT_NO_WIDEN_SPECS:
            k = " ".join(q)
            pa, qa = av_pre[k]["allow"], av_post[k]["allow"]
            print(f"  [NO_WIDEN]  {k}: {pa} -> {qa} (expect {expected_val})")
            if pa not in ("ALLOW", "DENY") or qa not in ("ALLOW", "DENY") or pa != expected_val or qa != expected_val:
                failures.append(
                    f"{label} NO_WIDEN expected {expected_val}->{expected_val} for '{k}', got {pa}->{qa}"
                )
        av_summary[label] = {"pre": av_pre, "post": av_post}

    report = {
        "delta_path": str(delta_path),
        "delta_sha256": hashlib.sha256(delta_path.read_bytes()).hexdigest(),
        "allow_rules_count": len(allow_rules),
        "dontaudit_rules_count": len(dontaudit_rules),
        "dropped_neverallow_rules": [" ".join(q[:4]) for q in DROPPED_NA_QUERIES],
        "merged_dir": str(merged_dir),
        "vendor_common_path": str(pre_vc_path),
        "vendor_common_sha256": hashlib.sha256(pre_vc_path.read_bytes()).hexdigest(),
        "secilc_path": str(secilc),
        "libsepol_dir": str(libsepol_dir),
        "work_dir": str(work),
        "neverallow": {
            "retail_pre": {k: v for k, v in na_pre_r.items() if k != "headers"},
            "retail_post": {k: v for k, v in na_post_r.items() if k != "headers"},
            "dev_legacy_pre": {k: v for k, v in na_pre_dl.items() if k != "headers"},
            "dev_legacy_post": {k: v for k, v in na_post_dl.items() if k != "headers"},
            "dev_clean_pre": {k: v for k, v in na_pre_dc.items() if k != "headers"},
            "dev_clean_post": {k: v for k, v in na_post_dc.items() if k != "headers"},
        },
        "policy_sha256": shas,
        "av": av_summary,
        "failures": failures,
    }
    report_path = work / "newc_min_selinux_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if failures:
        print("[FAIL] " + "; ".join(failures), file=sys.stderr)
        print(f"Report written to: {report_path}", file=sys.stderr)
        return 1

    print(
        f"[PASS] SELinux Atom-NEWC-MIN-CIL Gate: "
        f"Retail NA={na_post_r['na']}/{na_post_r['nx']} (+0/+0, hits=0, sha={na_post_r['headers_sha256'][:12]}) "
        f"DevLegacy NA={na_post_dl['na']}/{na_post_dl['nx']} (+0/+0, sha={na_post_dl['headers_sha256'][:12]}) "
        f"DevClean NA={na_post_dc['na']}/{na_post_dc['nx']} (+0/+0, hits=0, sha={na_post_dc['headers_sha256'][:12]}) "
        f"allow_av={len(ALLOW_QUERIES)}/{len(ALLOW_QUERIES)}(DENY->ALLOW,rules={len(allow_rules)}) "
        f"dontaudit={len(dontaudit_rules)}/{len(dontaudit_rules)}(DENY,AUDIT->DONTAUDIT) "
        f"pos_xperm={len(POS_ALLOW_XPERM_QUERIES)}/{len(POS_ALLOW_XPERM_QUERIES)}(ALLOW) "
        f"neg_deny={len(NEG_DENY_QUERIES)}/{len(NEG_DENY_QUERIES)}(DENY) "
        f"drop_na={len(DROPPED_NA_QUERIES)}/{len(DROPPED_NA_QUERIES)}(DENY) "
        f"no_widen={len(INVARIANT_NO_WIDEN_QUERIES)}/{len(INVARIANT_NO_WIDEN_QUERIES)} "
        f"report={report_path}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
