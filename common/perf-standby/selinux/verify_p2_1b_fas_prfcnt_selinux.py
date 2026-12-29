#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Offline strict NO-N secilc35 + libsepol AV/xperm gate for selinux_delta_p2_1b_fas_prfcnt.cil.

Verifies:
  - Text hygiene (0 host absolute paths, 0 U+00B7/U+30FB middle dots, 0 UTF-8 BOM),
    minimal exact rule set (1 allow + 1 allowx on dev_mali_40), zero duplicate rules
    (self and vs baseline vendor_common.cil), zero banned privilege tokens, and
    Fail-Closed default-OFF fas_dvfs.conf.default check mirroring dijun_fas_dvfs.c.
  - Strict Retail, Clean Developer (no public.cil collision), and Legacy Developer
    NO-N secilc35 parity (+0/+0 neverallow/neverallowx drift, identical normalized
    headers_sha256, 0 Duplicate declaration, 0 delta neverallow hits across all 3).
  - Real libsepol binary policy AV + extended-perm (ioctlcmd) verification across ALL 3
    compiled policy variants (Retail policy.31, Developer Clean, and Developer Legacy;
    asserts te_cond_avtab.nel == 0).
  - Direct secilc35 NO-N & libsepol mutation self-test bypassing text whitelists to prove
    both compiler neverallow enforcement and binary AV/xperm enforcement catch real widening.
  - Optional deterministic emission (--emit-staged-selinux-dir) of merged vendor_common.cil
    and precompiled prebuild_sepolicy/{policy.31,developer_policy}, verifying byte-exact
    equivalence between merged-single-file compile and split-delta compile.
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

EXPECTED_ALLOW_RULES = [
    "(allow dijun_xring_perf_daemon dev_mali_40 (chr_file (getattr ioctl open read write)))",
]

EXPECTED_ALLOWX_RULES = [
    "(allowx dijun_xring_perf_daemon dev_mali_40 (ioctl chr_file (0x8001 0x8034 0x8038 0x8039)))",
]

BANNED_TOKEN_PATTERNS = [
    r"\bcapability\b",
    r"\bdac_override\b",
    r"\bdac_read_search\b",
    r"\bsys_admin\b",
    r"\bsys_rawio\b",
    r"\bsys_ptrace\b",
    r"\bsys_module\b",
    r"\bvendor_etc_file(?:_40)?\b",
    r"\bvendor_etc_file_violator_dir_search\b",
    r"\bgpu_device(?:_40)?\b",
    r"\bdev_at_file(?:_40)?\b",
    r"\banon_inode\b",
    r"\bdata_file(?:_40)?\b",
    r"\bcomposer_host(?:_40)?\b",
    r"\bdijun_oled_guard(?:_40)?\b",
    r"\brange\b",
    r"\b0x8000\b",
    r"\b0x8003\b",
    r"\b0x803f\b",
    r"\b0x5412\b",
]

# Positive transitions required from DENY -> ALLOW
POS_FLIP_QUERIES = [
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "getattr", "-"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "open", "-"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "read", "-"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "write", "-"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "-"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x8001"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x8034"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x8038"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x8039"),
]

# Already covered in baseline vendor_common.cil (ALLOW -> ALLOW, zero redundant rules)
BASELINE_ALLOW_QUERIES = [
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "dir", "getattr", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "dir", "search", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "dir", "open", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "dir", "read", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "dir", "write", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "dir", "add_name", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "dir", "remove_name", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "file", "getattr", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "file", "open", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "file", "read", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "file", "write", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "file", "create", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "file", "rename", "-"),
    ("dijun_xring_perf_daemon", "dijun_sidecar_data_file", "file", "unlink", "-"),
    ("dijun_xring_perf_daemon", "dijun_xring_perf_daemon", "fd", "use", "-"),
    ("analytics_service_hap", "dev_at_file", "chr_file", "ioctl", "0x4101"),
]

# Negative xperm boundaries on dev_mali: raw ioctl flips DENY->ALLOW, effective xperm stays DENY->DENY
NEG_MALI_XPERM_QUERIES = [
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x8000"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x8003"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x8005"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x8016"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x802a"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x8030"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x8035"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x803f"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "ioctl", "0x5412"),
]

# Strict DENY -> DENY boundaries (zero widening on dev_mali, capabilities, unrelated devices/paths)
NEG_DENY_QUERIES = [
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "map", "-"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "execute", "-"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "append", "-"),
    ("dijun_xring_perf_daemon", "dev_mali", "chr_file", "setattr", "-"),
    ("dijun_xring_perf_daemon", "dijun_xring_perf_daemon", "capability", "sys_admin", "-"),
    ("dijun_xring_perf_daemon", "dijun_xring_perf_daemon", "capability", "dac_read_search", "-"),
    ("dijun_xring_perf_daemon", "dijun_xring_perf_daemon", "capability", "sys_rawio", "-"),
    ("dijun_xring_perf_daemon", "dijun_xring_perf_daemon", "capability", "sys_ptrace", "-"),
    ("dijun_xring_perf_daemon", "dijun_xring_perf_daemon", "capability", "sys_module", "-"),
    ("composer_host", "composer_host", "capability", "dac_override", "-"),
    ("composer_host", "composer_host", "capability", "dac_read_search", "-"),
    ("composer_host", "composer_host", "capability", "sys_admin", "-"),
    ("dijun_xring_thermd", "dijun_xring_thermd", "capability", "dac_override", "-"),
    ("dijun_oled_guard", "dijun_oled_guard", "capability", "dac_read_search", "-"),
    ("dijun_xring_perf_daemon", "dev_at_file", "chr_file", "open", "-"),
    ("dijun_xring_perf_daemon", "dev_at_file", "chr_file", "ioctl", "0x4101"),
    ("dijun_xring_perf_daemon", "dev_at_file", "chr_file", "ioctl", "0x5413"),
    ("dijun_xring_perf_daemon", "gpu_device", "chr_file", "open", "-"),
    ("dijun_xring_perf_daemon", "gpu_device", "chr_file", "ioctl", "-"),
    ("dijun_xring_perf_daemon", "vendor_etc_file", "dir", "search", "-"),
    ("dijun_xring_perf_daemon", "vendor_etc_file", "file", "open", "-"),
    ("dijun_xring_perf_daemon", "vendor_etc_file", "file", "read", "-"),
    ("dijun_xring_perf_daemon", "vendor_etc_file", "file", "write", "-"),
    ("dijun_xring_perf_daemon", "vendor_bin_file", "file", "write", "-"),
    ("dijun_xring_perf_daemon", "system_file", "file", "write", "-"),
    ("analytics_service_hap", "dev_at_file", "chr_file", "ioctl", "0x5413"),
]

# Pre-existing baseline capability recorded transparently as unchanged (delta grants 0 capabilities)
BASELINE_UNCHANGED_SPECS = [
    (("dijun_xring_perf_daemon", "dijun_xring_perf_daemon", "capability", "dac_override", "-"), "ALLOW"),
    (("dijun_xring_perf_daemon", "dijun_xring_perf_daemon", "capability", "sys_nice", "-"), "ALLOW"),
]
BASELINE_UNCHANGED_QUERIES = [q for q, _ in BASELINE_UNCHANGED_SPECS]

FAS_ENABLE_TRUE_TOKENS = frozenset({"1", "true", "on", "fas_dvfs", "fas"})
FAS_ENABLE_FALSE_TOKENS = frozenset({"0", "false", "off", "stock"})
FAS_ALLOWED_KEYS = frozenset({"mode", "enable", "enabled", "prfcnt_enable", "prfcnt", "target_fps"})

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
            if (ad && ((ad->data & bit) == 0)) return 0;
        }
    }
    return 1;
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
        cache_root / "b000043-step2" / "selinux_gate" / "merged_17cil",
        cache_root / "b000042-step2" / "selinux_gate" / "merged_17cil",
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
    src = work_dir / "p2_1b_av_inspect.c"
    exe = work_dir / "p2_1b_av_inspect"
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


def check_text_hygiene(path: Path) -> None:
    raw_bytes = path.read_bytes()
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise RuntimeError(f"Forbidden UTF-8 BOM in {path.name}")
    text = raw_bytes.decode("utf-8")
    if "\u00b7" in text or "\u30fb" in text:
        raise RuntimeError(f"Forbidden middle dot in {path.name}")
    host_pat = r"/" + r"(?:home|Users)/[A-Za-z0-9_.-]+/"
    if re.search(host_pat, text):
        raise RuntimeError(f"Forbidden host absolute path in {path.name}")


def check_delta_text(delta_path: Path, pre_vendor_common: Path) -> tuple[list[str], list[str]]:
    check_text_hygiene(delta_path)
    raw = delta_path.read_text(encoding="utf-8")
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
    allowx_rules = [r for r in rules if r.startswith("(allowx ")]
    other_rules = [r for r in rules if not (r.startswith("(allow ") or r.startswith("(allowx "))]
    if other_rules:
        raise RuntimeError(f"Unexpected CIL statement(s) in delta: {other_rules}")
    if set(allow_rules) != set(EXPECTED_ALLOW_RULES):
        extra = sorted(set(allow_rules) - set(EXPECTED_ALLOW_RULES))
        missing = sorted(set(EXPECTED_ALLOW_RULES) - set(allow_rules))
        raise RuntimeError(f"Allow rule set mismatch: extra={extra} missing={missing}")
    if set(allowx_rules) != set(EXPECTED_ALLOWX_RULES):
        extra = sorted(set(allowx_rules) - set(EXPECTED_ALLOWX_RULES))
        missing = sorted(set(EXPECTED_ALLOWX_RULES) - set(allowx_rules))
        raise RuntimeError(f"Allowx rule set mismatch: extra={extra} missing={missing}")

    pre_lines = {
        ln.strip()
        for ln in pre_vendor_common.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith(";")
    }
    dups_in_pre = [r for r in rules if r in pre_lines]
    if dups_in_pre:
        raise RuntimeError(f"Duplicate rule(s) already in pre vendor_common.cil: {dups_in_pre}")
    return allow_rules, allowx_rules


def parse_fas_bool(val: str) -> bool | None:
    low = val.strip().lower()
    if low in FAS_ENABLE_TRUE_TOKENS:
        return True
    if low in FAS_ENABLE_FALSE_TOKENS:
        return False
    return None


def check_default_conf(conf_path: Path) -> dict[str, object]:
    """Fail-Closed verifier mirroring dijun_fas_dvfs.c:276-350 parsing semantics."""
    if not conf_path.is_file():
        raise FileNotFoundError(f"Required default fas_dvfs config not found: {conf_path.name}")
    check_text_hygiene(conf_path)
    text = conf_path.read_text(encoding="utf-8")

    want_enabled = False
    want_prfcnt = True
    want_fps = 0
    saw_mode = False
    saw_enabled = False
    seen_kv: dict[str, str] = {}

    for lineno, raw_ln in enumerate(text.splitlines(), 1):
        line = raw_ln.replace("\r", "")
        if "#" in line:
            line = line.split("#", 1)[0]
        line = line.strip()
        if not line:
            continue
        if "=" not in line:
            # Mirror dijun_fas_dvfs.c:302-312 single-token branch and strictly reject ALL bare lines
            parsed_bare = parse_fas_bool(line)
            raise RuntimeError(
                f"{conf_path.name}:{lineno}: forbidden bare token line {line!r} "
                f"(C parser evaluates enabled={parsed_bare})"
            )
        k_raw, v_raw = line.split("=", 1)
        k = k_raw.strip()
        v = v_raw.strip()
        if k not in FAS_ALLOWED_KEYS:
            raise RuntimeError(f"{conf_path.name}:{lineno}: unrecognized key {k!r}")
        seen_kv[k] = v
        if k in ("mode", "enable", "enabled"):
            parsed = parse_fas_bool(v)
            if parsed is None:
                raise RuntimeError(f"{conf_path.name}:{lineno}: invalid boolean/mode value {v!r} for {k!r}")
            want_enabled = parsed
            if parsed:
                raise RuntimeError(
                    f"{conf_path.name}:{lineno}: activating directive {k}={v} forbidden in default-OFF template"
                )
            if k == "mode":
                saw_mode = True
            if k == "enabled":
                saw_enabled = True
        elif k in ("prfcnt_enable", "prfcnt"):
            parsed = parse_fas_bool(v)
            if parsed is None:
                raise RuntimeError(f"{conf_path.name}:{lineno}: invalid prfcnt value {v!r}")
            want_prfcnt = parsed
        elif k == "target_fps":
            if not re.fullmatch(r"\d+", v):
                raise RuntimeError(f"{conf_path.name}:{lineno}: non-integer target_fps {v!r}")
            fv = int(v)
            if fv != 0 and not (24 <= fv <= 144):
                raise RuntimeError(f"{conf_path.name}:{lineno}: out-of-range target_fps {fv}")
            want_fps = fv

    if not saw_mode or seen_kv.get("mode") != "stock" or not saw_enabled or seen_kv.get("enabled") != "0":
        raise RuntimeError(
            f"{conf_path.name} must explicitly declare mode=stock and enabled=0, got {seen_kv}"
        )
    if want_enabled:
        raise RuntimeError(f"{conf_path.name} effective C-parser state enabled=True (must be False)")

    return {
        "kv": seen_kv,
        "effective_enabled": want_enabled,
        "effective_prfcnt_enabled": want_enabled and want_prfcnt,
        "effective_target_fps": want_fps,
    }


def evaluate_av_matrix(
    label: str,
    av_pre: dict[str, dict[str, str]],
    av_post: dict[str, dict[str, str]],
    verbose: bool = True,
) -> list[str]:
    failures: list[str] = []
    if verbose:
        print(f"=== AV/XPERM QUERY {label} ===")
    for q in POS_FLIP_QUERIES:
        k = " ".join(q)
        pe, qe = av_pre[k]["effective"], av_post[k]["effective"]
        pa, qa = av_pre[k]["allow"], av_post[k]["allow"]
        if verbose:
            print(f"  [POS_FLIP]  {k}: {pe} -> {qe} (raw={pa}->{qa})")
        if pe != "DENY" or qe != "ALLOW" or pa != "DENY" or qa != "ALLOW":
            failures.append(f"{label} POS_FLIP expected DENY->ALLOW for '{k}', got eff={pe}->{qe} raw={pa}->{qa}")
    for q in BASELINE_ALLOW_QUERIES:
        k = " ".join(q)
        pe, qe = av_pre[k]["effective"], av_post[k]["effective"]
        if verbose:
            print(f"  [BASE_OK]   {k}: {pe} -> {qe}")
        if pe != "ALLOW" or qe != "ALLOW":
            failures.append(f"{label} BASE_OK expected ALLOW->ALLOW for '{k}', got {pe}->{qe}")
    for q in NEG_MALI_XPERM_QUERIES:
        k = " ".join(q)
        pe, qe = av_pre[k]["effective"], av_post[k]["effective"]
        pa, qa = av_pre[k]["allow"], av_post[k]["allow"]
        if verbose:
            print(f"  [NEG_XPERM] {k}: eff={pe} -> {qe} (raw_ioctl={pa}->{qa})")
        if pe != "DENY" or qe != "DENY" or qa != "ALLOW":
            failures.append(
                f"{label} NEG_XPERM expected eff DENY->DENY (raw_ioctl->ALLOW) for '{k}', "
                f"got eff={pe}->{qe} raw={pa}->{qa}"
            )
    for q in NEG_DENY_QUERIES:
        k = " ".join(q)
        pe, qe = av_pre[k]["effective"], av_post[k]["effective"]
        if verbose:
            print(f"  [NEG_DENY]  {k}: {pe} -> {qe}")
        if pe != "DENY" or qe != "DENY":
            failures.append(f"{label} NEG_DENY expected DENY->DENY for '{k}', got {pe}->{qe}")
    for q, exp_v in BASELINE_UNCHANGED_SPECS:
        k = " ".join(q)
        pe, qe = av_pre[k]["effective"], av_post[k]["effective"]
        if verbose:
            print(f"  [UNCHANGED] {k}: {pe} -> {qe} (expect {exp_v})")
        if pe != exp_v or qe != exp_v:
            failures.append(f"{label} UNCHANGED expected {exp_v}->{exp_v} for '{k}', got {pe}->{qe}")
    return failures


def run_engine_negative_selftest(
    secilc: Path,
    inspector: Path,
    pre_retail: list[Path],
    na_pre_r: dict,
    av_pre_r: dict[str, dict[str, str]],
    all_queries: list[tuple[str, str, str, str, str]],
    work: Path,
    logs: Path,
) -> dict:
    """Bypass text whitelist and prove secilc35 NO-N + libsepol both catch real over-privileged mutations."""
    # 1. Direct secilc35 NO-N neverallow enforcement probe (system.cil:12 appspawn_socket violation)
    mut_na = work / "selftest_na_violation.cil"
    mut_na.write_text(
        "(allow normal_hap_40 appspawn_socket_40 (sock_file (write)))\n",
        encoding="utf-8",
    )
    # 2. Direct libsepol AV/xperm widening probe (dev_mali:map + unauthorized ioctl 0x8000)
    mut_widen = work / "selftest_av_widen.cil"
    mut_widen.write_text(
        "(allow dijun_xring_perf_daemon dev_mali_40 (chr_file (getattr ioctl map open read write)))\n"
        "(allowx dijun_xring_perf_daemon dev_mali_40 (ioctl chr_file (0x8000 0x8001 0x8034 0x8038 0x8039)))\n",
        encoding="utf-8",
    )

    with ThreadPoolExecutor(max_workers=2) as ex:
        f_na = ex.submit(
            run_strict_no_n, secilc, [*pre_retail, mut_na],
            work / "selftest_na_bin", logs / "selftest_na.log", mut_na.name,
        )
        f_bin = ex.submit(compile_bin, secilc, [*pre_retail, mut_widen], work / "selftest_widen.policy")
        res_na = f_na.result()
        f_bin.result()

    dna = res_na["na"] - na_pre_r["na"]
    if dna <= 0 or not res_na["delta_hits"]:
        raise RuntimeError(
            f"Negative selftest FAIL: secilc35 NO-N did not catch neverallow mutation (delta_na={dna}, hits={res_na['delta_hits']})"
        )

    av_mut = query_av(inspector, work / "selftest_widen.policy", all_queries)
    mut_failures = evaluate_av_matrix("Retail(selftest-widen)", av_pre_r, av_mut, verbose=False)
    map_flipped = av_mut["dijun_xring_perf_daemon dev_mali chr_file map -"]["effective"] == "ALLOW"
    x8000_flipped = av_mut["dijun_xring_perf_daemon dev_mali chr_file ioctl 0x8000"]["effective"] == "ALLOW"
    if not (map_flipped and x8000_flipped and len(mut_failures) >= 2):
        raise RuntimeError(
            f"Negative selftest FAIL: libsepol did not catch widening mutation "
            f"(map_flipped={map_flipped}, x8000_flipped={x8000_flipped}, failures={len(mut_failures)})"
        )

    return {
        "secilc35_no_n_caught": True,
        "secilc35_delta_na": dna,
        "secilc35_delta_hits": len(res_na["delta_hits"]),
        "libsepol_widen_caught": True,
        "libsepol_caught_failures": len(mut_failures),
    }


def merge_vendor_common_deterministic(pre_vc_path: Path, delta_path: Path, out_vc_path: Path) -> str:
    base_txt = pre_vc_path.read_text(encoding="utf-8")
    if base_txt and not base_txt.endswith("\n"):
        base_txt += "\n"
    delta_txt = delta_path.read_text(encoding="utf-8")
    if delta_txt and not delta_txt.endswith("\n"):
        delta_txt += "\n"
    merged_txt = (
        base_txt
        + "\n;; === BEGIN MERGED P2-1B MALI KINSTR_PRFCNT DELTA ===\n"
        + delta_txt
        + ";; === END MERGED P2-1B MALI KINSTR_PRFCNT DELTA ===\n"
    )
    out_vc_path.parent.mkdir(parents=True, exist_ok=True)
    out_vc_path.write_text(merged_txt, encoding="utf-8")
    os.chmod(out_vc_path, 0o644)
    return hashlib.sha256(out_vc_path.read_bytes()).hexdigest()


def sanitize_path_label(p: Path) -> str:
    home = Path.home().resolve()
    try:
        rel = p.resolve().relative_to(home / ".cache" / "paeonia-tmp")
        return f"$CACHE/{rel.as_posix()}"
    except ValueError:
        pass
    bsp_root = Path(__file__).resolve().parents[3]
    try:
        rel = p.resolve().relative_to(bsp_root)
        return rel.as_posix()
    except ValueError:
        return p.name


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify P2-1B Mali KINSTR_PRFCNT minimal SELinux delta")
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
        help="Optional vendor_common.cil override",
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
        default=Path(__file__).resolve().parent / "selinux_delta_p2_1b_fas_prfcnt.cil",
        help="Path to selinux_delta_p2_1b_fas_prfcnt.cil",
    )
    ap.add_argument(
        "--default-conf",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "configs" / "fas_dvfs.conf.default",
        help="Path to fas_dvfs.conf.default (mandatory Fail-Closed)",
    )
    ap.add_argument(
        "--work-dir",
        type=Path,
        default=Path(os.environ["DIJUN_SELINUX_WORK_DIR"]) if os.environ.get("DIJUN_SELINUX_WORK_DIR") else None,
        help="Scratch work directory on NVMe (auto mkdtemp under $CACHE if omitted)",
    )
    ap.add_argument(
        "--emit-staged-selinux-dir",
        type=Path,
        default=None,
        help="Optional directory to emit merged vendor_common.cil and prebuild_sepolicy/{policy.31,developer_policy}",
    )
    ap.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional output path for sanitized verification JSON report",
    )
    ap.add_argument(
        "--keep-work-dir",
        action="store_true",
        help="Keep auto-created scratch directory instead of cleaning up on exit",
    )
    ap.add_argument(
        "--skip-negative-selftest",
        action="store_true",
        help="Skip direct secilc35/libsepol negative mutation selftest (not recommended for release)",
    )
    args = ap.parse_args()

    secilc = args.secilc or auto_detect_secilc()
    libsepol_dir = args.libsepol_dir or auto_detect_libsepol_dir()
    merged_dir = args.merged_dir or auto_detect_merged_dir()
    vc_override = args.vendor_common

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

    auto_work = False
    if args.work_dir is not None:
        work = args.work_dir.resolve()
        work.mkdir(parents=True, exist_ok=True)
    else:
        cache_root = Path.home() / ".cache" / "paeonia-tmp"
        cache_root.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="p2_1b_selinux_", dir=str(cache_root)))
        auto_work = True

    try:
        logs = work / "logs"
        logs.mkdir(parents=True, exist_ok=True)

        delta_path = args.delta.resolve()
        delta_name = delta_path.name
        script_path = Path(__file__).resolve()
        check_text_hygiene(script_path)

        # Fail-Closed check on fas_dvfs.conf.default (missing file MUST raise)
        conf_audit = check_default_conf(args.default_conf.resolve())

        pre_retail = resolve_base_files(merged_dir, RETAIL_BASE_GROUPS, vc_override)
        pre_dev_legacy = resolve_base_files(merged_dir, DEV_LEGACY_BASE_GROUPS, vc_override)
        pre_dev_clean = resolve_base_files(merged_dir, DEV_CLEAN_BASE_GROUPS, vc_override)
        pre_vc_path = vc_override if vc_override is not None else (merged_dir / "vendor_common.cil")
        post_retail = [*pre_retail, delta_path]
        post_dev_legacy = [*pre_dev_legacy, delta_path]
        post_dev_clean = [*pre_dev_clean, delta_path]

        allow_rules, allowx_rules = check_delta_text(delta_path, pre_vc_path)
        inspector = build_inspector(libsepol_dir, work)

        with ThreadPoolExecutor(max_workers=6) as ex:
            f_pre_r = ex.submit(run_strict_no_n, secilc, pre_retail, work / "na_pre_r", logs / "na_pre_retail.log", delta_name)
            f_post_r = ex.submit(run_strict_no_n, secilc, post_retail, work / "na_post_r", logs / "na_post_retail.log", delta_name)
            f_pre_dl = ex.submit(run_strict_no_n, secilc, pre_dev_legacy, work / "na_pre_dl", logs / "na_pre_dev_legacy.log", delta_name)
            f_post_dl = ex.submit(run_strict_no_n, secilc, post_dev_legacy, work / "na_post_dl", logs / "na_post_dev_legacy.log", delta_name)
            f_pre_dc = ex.submit(run_strict_no_n, secilc, pre_dev_clean, work / "na_pre_dc", logs / "na_pre_dev_clean.log", delta_name)
            f_post_dc = ex.submit(run_strict_no_n, secilc, post_dev_clean, work / "na_post_dc", logs / "na_post_dev_clean.log", delta_name)
            na_pre_r, na_post_r = f_pre_r.result(), f_post_r.result()
            na_pre_dl, na_post_dl = f_pre_dl.result(), f_post_dl.result()
            na_pre_dc, na_post_dc = f_pre_dc.result(), f_post_dc.result()

        print("=== STRICT NO-N secilc35 SUMMARY (P2-1B) ===")
        for label, pre, post in (
            ("Retail", na_pre_r, na_post_r),
            ("Developer(clean)", na_pre_dc, na_post_dc),
            ("Developer(legacy)", na_pre_dl, na_post_dl),
        ):
            dna = post["na"] - pre["na"]
            dnx = post["nx"] - pre["nx"]
            print(
                f"  {label:18s}: pre={pre['na']}/{pre['nx']} (sha={pre['headers_sha256'][:12]}) "
                f"post={post['na']}/{post['nx']} (sha={post['headers_sha256'][:12]}) "
                f"delta={dna:+d}/{dnx:+d} delta_hits={len(post['delta_hits'])}"
            )
            if dna != 0 or dnx != 0 or pre["headers_sha256"] != post["headers_sha256"]:
                added = sorted(set(post["headers"]) - set(pre["headers"]))
                removed = sorted(set(pre["headers"]) - set(post["headers"]))
                raise RuntimeError(
                    f"{label} neverallow drift: delta={dna:+d}/{dnx:+d} added={added} removed={removed}"
                )
            if post["delta_hits"]:
                raise RuntimeError(f"{label} unexpected delta neverallow hit(s): {post['delta_hits']}")

        # Compile ALL 3 binary policy variants (Retail, Developer Clean, Developer Legacy)
        with ThreadPoolExecutor(max_workers=6) as ex:
            fp_r = ex.submit(compile_bin, secilc, pre_retail, work / "policy.31.pre")
            fd_r = ex.submit(compile_bin, secilc, post_retail, work / "policy.31.post")
            fp_dc = ex.submit(compile_bin, secilc, pre_dev_clean, work / "developer_clean_policy.pre")
            fd_dc = ex.submit(compile_bin, secilc, post_dev_clean, work / "developer_clean_policy.post")
            fp_dl = ex.submit(compile_bin, secilc, pre_dev_legacy, work / "developer_policy.pre")
            fd_dl = ex.submit(compile_bin, secilc, post_dev_legacy, work / "developer_policy.post")
            shas = {
                "retail_pre": fp_r.result(),
                "retail_post": fd_r.result(),
                "dev_clean_pre": fp_dc.result(),
                "dev_clean_post": fd_dc.result(),
                "dev_legacy_pre": fp_dl.result(),
                "dev_legacy_post": fd_dl.result(),
            }

        all_queries = [
            *POS_FLIP_QUERIES,
            *BASELINE_ALLOW_QUERIES,
            *NEG_MALI_XPERM_QUERIES,
            *NEG_DENY_QUERIES,
            *BASELINE_UNCHANGED_QUERIES,
        ]
        av_summary: dict[str, dict] = {}
        failures: list[str] = []

        for label, pre_p, post_p in (
            ("Retail", work / "policy.31.pre", work / "policy.31.post"),
            ("Developer(clean)", work / "developer_clean_policy.pre", work / "developer_clean_policy.post"),
            ("Developer(legacy)", work / "developer_policy.pre", work / "developer_policy.post"),
        ):
            av_pre = query_av(inspector, pre_p, all_queries)
            av_post = query_av(inspector, post_p, all_queries)
            failures.extend(evaluate_av_matrix(label, av_pre, av_post, verbose=True))
            av_summary[label] = {"pre": av_pre, "post": av_post}

        # Direct secilc35 NO-N & libsepol mutation self-test (proves compiler & binary AV catch widening)
        neg_selftest: dict = {"executed": False}
        if not args.skip_negative_selftest:
            neg_selftest = run_engine_negative_selftest(
                secilc, inspector, pre_retail, na_pre_r, av_summary["Retail"]["pre"], all_queries, work, logs
            )
            neg_selftest["executed"] = True
            print(
                f"=== ENGINE NEGATIVE SELFTEST === "
                f"secilc35_no_n_caught={neg_selftest['secilc35_no_n_caught']} "
                f"(delta_na=+{neg_selftest['secilc35_delta_na']}, hits={neg_selftest['secilc35_delta_hits']}) "
                f"libsepol_widen_caught={neg_selftest['libsepol_widen_caught']} "
                f"(caught_failures={neg_selftest['libsepol_caught_failures']})"
            )

        # Optional deterministic emission of merged vendor_common.cil + precompiled policies
        emitted: dict = {}
        if args.emit_staged_selinux_dir is not None:
            emit_root = args.emit_staged_selinux_dir.resolve()
            emit_vc = emit_root / "vendor_common.cil"
            emit_prebuild = emit_root / "prebuild_sepolicy"
            emit_prebuild.mkdir(parents=True, exist_ok=True)
            emit_pol_r = emit_prebuild / "policy.31"
            emit_pol_d = emit_prebuild / "developer_policy"

            merged_vc_sha = merge_vendor_common_deterministic(pre_vc_path, delta_path, emit_vc)
            merged_retail_cils = resolve_base_files(merged_dir, RETAIL_BASE_GROUPS, emit_vc)
            merged_dev_legacy_cils = resolve_base_files(merged_dir, DEV_LEGACY_BASE_GROUPS, emit_vc)
            with ThreadPoolExecutor(max_workers=2) as ex:
                fm_r = ex.submit(compile_bin, secilc, merged_retail_cils, emit_pol_r)
                fm_d = ex.submit(compile_bin, secilc, merged_dev_legacy_cils, emit_pol_d)
                merged_r_sha = fm_r.result()
                merged_d_sha = fm_d.result()
            os.chmod(emit_pol_r, 0o644)
            os.chmod(emit_pol_d, 0o644)

            if merged_r_sha != shas["retail_post"]:
                raise RuntimeError(
                    f"Merged vendor_common.cil policy.31 SHA mismatch: merged={merged_r_sha} split={shas['retail_post']}"
                )
            if merged_d_sha != shas["dev_legacy_post"]:
                raise RuntimeError(
                    f"Merged vendor_common.cil developer_policy SHA mismatch: merged={merged_d_sha} split={shas['dev_legacy_post']}"
                )
            emitted = {
                "vendor_common.cil": {
                    "install_path": "/vendor/etc/selinux/vendor_common.cil",
                    "size_bytes": emit_vc.stat().st_size,
                    "sha256": merged_vc_sha,
                },
                "policy.31": {
                    "install_path": "/vendor/etc/selinux/prebuild_sepolicy/policy.31",
                    "size_bytes": emit_pol_r.stat().st_size,
                    "sha256": merged_r_sha,
                    "matches_split_compile": True,
                },
                "developer_policy": {
                    "install_path": "/vendor/etc/selinux/prebuild_sepolicy/developer_policy",
                    "size_bytes": emit_pol_d.stat().st_size,
                    "sha256": merged_d_sha,
                    "matches_split_compile": True,
                },
            }

        report = {
            "schema": "dijun-p2-1b-selinux-gate/v2",
            "delta_label": sanitize_path_label(delta_path),
            "delta_sha256": hashlib.sha256(delta_path.read_bytes()).hexdigest(),
            "allow_rules": allow_rules,
            "allowx_rules": allowx_rules,
            "default_conf_audit": conf_audit,
            "merged_dir_label": sanitize_path_label(merged_dir),
            "vendor_common_sha256": hashlib.sha256(pre_vc_path.read_bytes()).hexdigest(),
            "neverallow": {
                "retail_pre": {k: v for k, v in na_pre_r.items() if k != "headers"},
                "retail_post": {k: v for k, v in na_post_r.items() if k != "headers"},
                "dev_clean_pre": {k: v for k, v in na_pre_dc.items() if k != "headers"},
                "dev_clean_post": {k: v for k, v in na_post_dc.items() if k != "headers"},
                "dev_legacy_pre": {k: v for k, v in na_pre_dl.items() if k != "headers"},
                "dev_legacy_post": {k: v for k, v in na_post_dl.items() if k != "headers"},
            },
            "policy_sha256": shas,
            "counts": {
                "pos_flip": len(POS_FLIP_QUERIES),
                "baseline_allow": len(BASELINE_ALLOW_QUERIES),
                "neg_mali_xperm": len(NEG_MALI_XPERM_QUERIES),
                "neg_deny": len(NEG_DENY_QUERIES),
                "baseline_unchanged": len(BASELINE_UNCHANGED_SPECS),
                "variants_libsepol_verified": 3,
            },
            "negative_selftest": neg_selftest,
            "emitted_selinux_artifacts": emitted,
            "av": av_summary,
            "failures": failures,
        }

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

        if failures:
            print("[FAIL] " + "; ".join(failures), file=sys.stderr)
            return 1

        print(
            f"[PASS] SELinux P2-1B Mali KINSTR_PRFCNT Gate: "
            f"Retail NA={na_post_r['na']}/{na_post_r['nx']}(+0/+0,hits=0,sha={na_post_r['headers_sha256'][:12]}) "
            f"DevClean NA={na_post_dc['na']}/{na_post_dc['nx']}(+0/+0,hits=0,sha={na_post_dc['headers_sha256'][:12]}) "
            f"DevLegacy NA={na_post_dl['na']}/{na_post_dl['nx']}(+0/+0,hits=0,sha={na_post_dl['headers_sha256'][:12]}) "
            f"libsepol_variants=3/3 pos_flip={len(POS_FLIP_QUERIES)}/{len(POS_FLIP_QUERIES)} "
            f"base_ok={len(BASELINE_ALLOW_QUERIES)}/{len(BASELINE_ALLOW_QUERIES)} "
            f"neg_xperm={len(NEG_MALI_XPERM_QUERIES)}/{len(NEG_MALI_XPERM_QUERIES)} "
            f"neg_deny={len(NEG_DENY_QUERIES)}/{len(NEG_DENY_QUERIES)} "
            f"engine_selftest={neg_selftest.get('secilc35_no_n_caught', False) and neg_selftest.get('libsepol_widen_caught', False)}"
        )
        return 0
    finally:
        if auto_work and not args.keep_work_dir and work.exists():
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
