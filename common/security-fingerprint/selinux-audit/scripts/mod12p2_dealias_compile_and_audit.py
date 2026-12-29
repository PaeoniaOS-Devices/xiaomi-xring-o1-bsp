#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""#12.2 Full 6-Pair typealiasactual De-aliasing, Dual-Option 4-Policy secilc35 Compiler & libsepol-3.10 Audit Gate.

Self-contained offline offline compiler and kernel-accurate SELinux verifier:
  1. Extracts R3 11 CILs + 2 .sha256 files directly from Wave B R3 EROFS images
     (system_b.img / vendor_b.img) via tools/erofs-utils-1.9.4/fsck.erofs.
  2. Strips retired dijun_selinux_probe / dijun_selinux_probe_exec (0 residual),
     all 6 dijun (typealias)/(typealiasactual) pairs, AND cross-polluted host-domain
     allow rules previously injected to support aliasing.
  3. Layers source-audited cil/selinux_mod12_dealias.cil + cil/selinux_mod12_r3_avc_delta.cil
     + cil/selinux_mod12_optionA_addon.cil (Option A) or optionB_addon.cil (Option B).
  4. Compiles ALL 4 policies per option (8 total, 16 dual-pass R1 == R2 builds):
       - policy.31.mod12                 (retail production, stock dontaudit)
       - policy.31.mod12.nodontaudit     (retail -D zero-blindspot, auditdeny==0 & xdontaudit==0)
       - developer_policy.mod12          (developer production, stock dontaudit)
       - developer_policy.mod12.nodontaudit (developer -D zero-blindspot, auditdeny==0 & xdontaudit==0)
  5. Verifies strict neverallow parity (Normal NA == 379 +0, Dev NA == 653 +0) plus
     3 negative controls (unlabeled, sh_exec, dac_override) that MUST trip neverallow.
  6. Runs kernel-accurate libsepol-3.10 checks across all 8 policies:
       - Positive ALLOW + AVTAB_TRANSITION checks for every de-aliased domain
       - Bidirectional cross-domain isolation DENY checks proving host & split domains
         cannot escalate into each other's privileges
       - TYPE_ABSENT for retired dijun_selinux_probe[_exec] (and vendor_modprobe in Option B).
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True

def _resolve_workspace(start: Path) -> Path:
    for anc in (start, *start.parents):
        if (anc / "AGENTS.md").is_file() and (anc / "src/xiaomi-dijun-bsp").is_dir():
            return anc
    return start.parents[2]


SCRIPT_DIR = Path(__file__).resolve().parent
OUT_ROOT = SCRIPT_DIR.parent
WORKSPACE = _resolve_workspace(SCRIPT_DIR)
BSP_ROOT = WORKSPACE / "src/xiaomi-dijun-bsp"
HOME = Path.home()

DEFAULT_R3_IMAGES = WORKSPACE / "local-build/wave-b-build-20261206/images"
DEFAULT_WORK = WORKSPACE / ".build_tmp/mainline-final-bsp-merge/cil_dealias_work"
DEFAULT_FSCK_EROFS = WORKSPACE / "tools/erofs-utils-1.9.4/fsck.erofs"
CANONICAL_R3_AVC_CIL = BSP_ROOT / "bsp/perf-standby/configs/00c/selinux_delta_mod12_r3_avc.cil"
CANONICAL_MOD11_W123_CIL = BSP_ROOT / "bsp/peripherals/uwb/configs/mod11_w123_selinux_delta.cil"
CANONICAL_MOD11_W6_CIL = BSP_ROOT / "bsp/security-codesign/enforcing-boot-guard/configs/selinux_delta_mod11_w6.cil"
SECILC35 = HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"
SEPOL_INC = HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/libsepol-3.10/include"
LIBSEPOL_A = HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/libsepol-3.10/src/libsepol.a"

RETIRED_ALIASES = (
    "vendor_modprobe",
    "dijun_wlan_init",
    "dijun_fod_bridge",
    "dijun_anco_mounter",
    "dijun_init_sh",
    "dijun_oobe_seeder",
)

SPLIT_4_DOMAINS = (
    "dijun_wlan_init",
    "dijun_fod_bridge",
    "dijun_init_sh",
    "dijun_oobe_seeder",
)

# Cross-polluted host-domain rules injected into vendor_common.cil by legacy
# selinux_delta_00c_services.cil & selinux_delta_mod08_bio_fscrypt.cil solely to
# carry the 6 aliased services; stripped on de-aliasing for real isolation.
CROSS_POLLUTED_HOST_RULES = {
    # 1) modem_driver_40 rules injected for aliased vendor_modprobe
    "(allow modem_driver_40 sys_file_40 (dir (getattr open read search)))",
    "(allow modem_driver_40 sys_file_40 (file (getattr open read write)))",
    "(allow modem_driver_40 proc_file_40 (file (getattr open read)))",
    # 2) dijun_bt_bridge rules injected for aliased dijun_wlan_init (dijun_wmt_init)
    "(allow dijun_bt_bridge vendor_bin_file_40 (file (entrypoint execute execute_no_trans getattr map open read)))",
    "(allow dijun_bt_bridge dijun_nvdata_file (dir (getattr open read search)))",
    "(allow dijun_bt_bridge dijun_nvdata_file (file (getattr open read)))",
    "(allow dijun_bt_bridge data_service_file_40 (dir (getattr search)))",
    "(allow dijun_bt_bridge data_service_el1_file_40 (dir (add_name create getattr open read remove_name search setattr write)))",
    "(allow dijun_bt_bridge data_service_el1_file_40 (file (append create getattr open read rename setattr unlink write)))",
    # 3) dijun_oled_guard rules injected for aliased dijun_fod_bridge (dijun_fod_touch_bridge)
    "(allow dijun_oled_guard vendor_bin_file_40 (file (entrypoint execute getattr map open read)))",
    "(allow dijun_oled_guard dev_unix_socket_40 (dir (getattr search)))",
    "(allow dijun_oled_guard dijun_sidecar_socket (dir (add_name create getattr open read remove_name search write)))",
    "(allow dijun_oled_guard dijun_sidecar_socket (sock_file (create getattr open read setattr unlink write)))",
    "(allow dijun_oled_guard dijun_sidecar_init (unix_stream_socket (connectto getattr read write)))",
    "(allow dijun_oled_guard dijun_sidecar_bridge (unix_stream_socket (connectto getattr read write)))",
    "(allow dijun_oled_guard dijun_sidecar_fp (unix_stream_socket (connectto getattr read write)))",
    "(allow dijun_oled_guard dev_uhid_file_40 (chr_file (getattr ioctl open read write)))",
    "(allow dijun_oled_guard self (capability (dac_override dac_read_search)))",
    "(allow dijun_oled_guard dev_file_40 (chr_file (getattr ioctl open read write)))",
    "(allow dijun_oled_guard dev_uinput_40 (chr_file (getattr ioctl open read write)))",
    "(allow dijun_oled_guard dev_unix_file_40 (dir (search)))",
    "(allow dijun_oled_guard dev_unix_file_40 (sock_file (getattr write)))",
    "(allow dijun_oled_guard dijun_sidecar_socket (dir (search)))",
    "(allow dijun_oled_guard dijun_sidecar_socket (sock_file (getattr write)))",
    # 4) dijun_sidecar_init temporary OOBE rules now exclusively owned by dijun_oobe_seeder
    "(allow dijun_sidecar_init data_hmos4_file (dir (add_name create getattr open read relabelfrom relabelto remove_name search setattr write)))",
    "(allow dijun_sidecar_init file_data_update_migrate (dir (add_name create getattr open read relabelfrom relabelto remove_name search setattr write)))",
    "(allow dijun_sidecar_init file_data_update_migrate (file (append create getattr ioctl lock open read relabelfrom relabelto rename setattr unlink write)))",
    # 5) Legacy dijun_* unlabeled_40 rules rendered obsolete once all 6 nested EROFS images carry full xattrs
    "(allow dijun_sidecar_domain unlabeled_40 (dir (search open read getattr)))",
    "(allow dijun_sidecar_domain unlabeled_40 (file (open read getattr map execute)))",
    "(allow dijun_sidecar_domain unlabeled_40 (lnk_file (read getattr)))",
    "(allow dijun_sidecar_init unlabeled_40 (dir (mounton)))",
    "(allow dijun_anco_container unlabeled_40 (dir (getattr mounton open read search)))",
    "(allow dijun_anco_container unlabeled_40 (file (getattr map open read)))",
}

LIBSEPOL_VERIFIER_C = r"""
/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/symtab.h>

static int check_av(policydb_t *db, const char *sc, const char *tc,
                    const char *cls, const char *perm, const char *expect) {
    type_datum_t *sd = hashtab_search(db->p_types.table, (hashtab_key_t)sc);
    type_datum_t *td = hashtab_search(db->p_types.table, (hashtab_key_t)tc);
    class_datum_t *cd = hashtab_search(db->p_classes.table, (hashtab_key_t)cls);
    if (!sd || !td || !cd) {
        fprintf(stderr, "FAIL[MISSING_SYM] %s -> %s : %s {%s} (sd=%p td=%p cd=%p)\n",
                sc, tc, cls, perm, (void *)sd, (void *)td, (void *)cd);
        return 1;
    }
    perm_datum_t *pd = hashtab_search(cd->permissions.table, (hashtab_key_t)perm);
    if (!pd && cd->comdatum) {
        pd = hashtab_search(cd->comdatum->permissions.table, (hashtab_key_t)perm);
    }
    if (!pd) {
        fprintf(stderr, "FAIL[MISSING_PERM] %s -> %s : %s {%s}\n", sc, tc, cls, perm);
        return 1;
    }
    uint32_t bit = 1u << (pd->s.value - 1);
    ebitmap_t *s_attrs = &db->type_attr_map[sd->s.value - 1];
    ebitmap_t *t_attrs = &db->type_attr_map[td->s.value - 1];
    ebitmap_node_t *sn, *tn;
    unsigned int si, ti;
    uint32_t allowed_mask = 0;

    avtab_key_t k;
    memset(&k, 0, sizeof(k));
    k.target_class = cd->s.value;
    k.specified = AVTAB_ALLOWED;

    ebitmap_for_each_positive_bit(s_attrs, sn, si) {
        ebitmap_for_each_positive_bit(t_attrs, tn, ti) {
            k.source_type = si + 1;
            k.target_type = ti + 1;
            avtab_datum_t *ad = avtab_search(&db->te_avtab, &k);
            if (ad) allowed_mask |= ad->data;
        }
    }

    int allowed = (allowed_mask & bit) ? 1 : 0;
    if (strcmp(expect, "ALLOW") == 0) {
        if (!allowed) {
            fprintf(stderr, "FAIL[EXPECT_ALLOW] %s -> %s : %s {%s}\n", sc, tc, cls, perm);
            return 1;
        }
        return 0;
    }
    if (strcmp(expect, "DENY") == 0) {
        if (allowed) {
            fprintf(stderr, "FAIL[EXPECT_DENY] %s -> %s : %s {%s} IS ALLOWED!\n", sc, tc, cls, perm);
            return 1;
        }
        return 0;
    }
    fprintf(stderr, "FAIL[BAD_EXPECT] %s\n", expect);
    return 1;
}

static int check_trans(policydb_t *db, const char *sc, const char *tc,
                       const char *cls, const char *expect_new) {
    type_datum_t *sd = hashtab_search(db->p_types.table, (hashtab_key_t)sc);
    type_datum_t *td = hashtab_search(db->p_types.table, (hashtab_key_t)tc);
    type_datum_t *nd = hashtab_search(db->p_types.table, (hashtab_key_t)expect_new);
    class_datum_t *cd = hashtab_search(db->p_classes.table, (hashtab_key_t)cls);
    if (!sd || !td || !nd || !cd) {
        fprintf(stderr, "FAIL[TRANS_SYM] %s + %s : %s -> %s\n", sc, tc, cls, expect_new);
        return 1;
    }
    avtab_key_t k;
    memset(&k, 0, sizeof(k));
    k.source_type = sd->s.value;
    k.target_type = td->s.value;
    k.target_class = cd->s.value;
    k.specified = AVTAB_TRANSITION;
    avtab_datum_t *ad = avtab_search(&db->te_avtab, &k);
    if (!ad || ad->data != nd->s.value) {
        fprintf(stderr, "FAIL[TRANS_MISMATCH] %s + %s : %s expected=%s(%u) got=%u\n",
                sc, tc, cls, expect_new, nd->s.value, ad ? ad->data : 0u);
        return 1;
    }
    return 0;
}

static int check_ctx_strict(policydb_t *db, const char *ctx) {
    char buf[256];
    strncpy(buf, ctx, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *u = strtok(buf, ":");
    char *r = strtok(NULL, ":");
    char *t = strtok(NULL, ":");
    char *lvl = strtok(NULL, ":");
    if (!u || !r || !t || !lvl) {
        fprintf(stderr, "FAIL[CTX_SYNTAX] %s\n", ctx);
        return 1;
    }
    user_datum_t *ud = hashtab_search(db->p_users.table, (hashtab_key_t)u);
    role_datum_t *rd = hashtab_search(db->p_roles.table, (hashtab_key_t)r);
    type_datum_t *td = hashtab_search(db->p_types.table, (hashtab_key_t)t);
    if (!ud || !rd || !td) {
        fprintf(stderr, "FAIL[CTX_UNKNOWN_SYM] %s (u=%p r=%p t=%p)\n",
                ctx, (void *)ud, (void *)rd, (void *)td);
        return 1;
    }
    if (td->flavor != TYPE_TYPE) {
        fprintf(stderr, "FAIL[CTX_NOT_TYPE] %s flavor=%u\n", ctx, td->flavor);
        return 1;
    }
    if (strcmp(r, "object_r") != 0) {
        if (!ebitmap_get_bit(&ud->roles.roles, rd->s.value - 1)) {
            fprintf(stderr, "FAIL[CTX_USER_ROLE] %s\n", ctx);
            return 1;
        }
        if (!ebitmap_get_bit(&rd->types.types, td->s.value - 1)) {
            fprintf(stderr, "FAIL[CTX_ROLE_TYPE] %s\n", ctx);
            return 1;
        }
    }
    return 0;
}

static int check_type_absent(policydb_t *db, const char *t) {
    if (hashtab_search(db->p_types.table, (hashtab_key_t)t) != NULL) {
        fprintf(stderr, "FAIL[TYPE_STILL_PRESENT] %s\n", t);
        return 1;
    }
    return 0;
}

static int check_distinct_types(policydb_t *db, const char *t1, const char *t2) {
    type_datum_t *d1 = hashtab_search(db->p_types.table, (hashtab_key_t)t1);
    type_datum_t *d2 = hashtab_search(db->p_types.table, (hashtab_key_t)t2);
    if (!d1 || !d2) {
        fprintf(stderr, "FAIL[DISTINCT_SYM] %s vs %s\n", t1, t2);
        return 1;
    }
    if (d1->s.value == d2->s.value) {
        fprintf(stderr, "FAIL[ALIASED_SAME_ID] %s(%u) == %s(%u)!\n", t1, d1->s.value, t2, d2->s.value);
        return 1;
    }
    return 0;
}

static int check_attr_member(policydb_t *db, const char *t, const char *attr) {
    type_datum_t *td = hashtab_search(db->p_types.table, (hashtab_key_t)t);
    type_datum_t *ad = hashtab_search(db->p_types.table, (hashtab_key_t)attr);
    if (!td || !ad) {
        fprintf(stderr, "FAIL[ATTR_SYM] %s in %s\n", t, attr);
        return 1;
    }
    if (!ebitmap_get_bit(&db->type_attr_map[td->s.value - 1], ad->s.value - 1)) {
        fprintf(stderr, "FAIL[NOT_IN_ATTR] type %s missing attribute %s\n", t, attr);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <policy.31> < assertions.txt\n", argv[0]);
        return 2;
    }
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) { perror("fopen"); return 3; }
    policydb_t db;
    if (policydb_init(&db) < 0) { fclose(fp); return 4; }
    policy_file_t pf;
    policy_file_init(&pf);
    pf.type = PF_USE_STDIO;
    pf.fp = fp;
    if (policydb_read(&db, &pf, 0) != 0) {
        fprintf(stderr, "FAIL[POLICY_READ]\n");
        fclose(fp);
        return 5;
    }
    fclose(fp);

    unsigned long allow_cnt = 0, auditallow_cnt = 0, auditdeny_cnt = 0;
    unsigned long xallow_cnt = 0, xdontaudit_cnt = 0, trans_cnt = 0;
    for (unsigned int i = 0; i < db.te_avtab.nslot; ++i) {
        for (avtab_ptr_t cur = db.te_avtab.htable[i]; cur; cur = cur->next) {
            if (cur->key.specified & AVTAB_ALLOWED) allow_cnt++;
            if (cur->key.specified & AVTAB_AUDITALLOW) auditallow_cnt++;
            if (cur->key.specified & AVTAB_AUDITDENY) auditdeny_cnt++;
            if (cur->key.specified & AVTAB_XPERMS_ALLOWED) xallow_cnt++;
            if (cur->key.specified & AVTAB_XPERMS_DONTAUDIT) xdontaudit_cnt++;
            if (cur->key.specified & AVTAB_TRANSITION) trans_cnt++;
        }
    }
    unsigned long perm_cnt = 0;
    ebitmap_node_t *pn;
    unsigned int pi;
    ebitmap_for_each_positive_bit(&db.permissive_map, pn, pi) { perm_cnt++; }

    int fails = 0, total = 0;
    if (db.policyvers != 31) { fprintf(stderr, "FAIL[VERS] %u\n", db.policyvers); fails++; }
    if (db.handle_unknown != DENY_UNKNOWN) { fprintf(stderr, "FAIL[HANDLE_UNKNOWN] %u\n", db.handle_unknown); fails++; }
    if (!db.mls) { fprintf(stderr, "FAIL[MLS] 0\n"); fails++; }
    if (perm_cnt != 0) { fprintf(stderr, "FAIL[PERMISSIVE] %lu\n", perm_cnt); fails++; }

    char line[512];
    while (fgets(line, sizeof(line), stdin)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0' || *p == '\n' || *p == '#') continue;
        char cmd[32], a[128], b[128], c[128], d[128], e[128];
        int n = sscanf(p, "%31s %127s %127s %127s %127s %127s", cmd, a, b, c, d, e);
        if (strcmp(cmd, "AV") == 0 && n == 6) {
            total++; fails += check_av(&db, a, b, c, d, e);
        } else if (strcmp(cmd, "TRANS_CHECK") == 0 && n == 5) {
            total++; fails += check_trans(&db, a, b, c, d);
        } else if (strcmp(cmd, "CTX_STRICT") == 0 && n == 2) {
            total++; fails += check_ctx_strict(&db, a);
        } else if (strcmp(cmd, "TYPE_ABSENT") == 0 && n == 2) {
            total++; fails += check_type_absent(&db, a);
        } else if (strcmp(cmd, "DISTINCT_TYPES") == 0 && n == 3) {
            total++; fails += check_distinct_types(&db, a, b);
        } else if (strcmp(cmd, "ATTR_MEMBER") == 0 && n == 3) {
            total++; fails += check_attr_member(&db, a, b);
        } else if (strcmp(cmd, "EXPECT_AUDITDENY_ZERO") == 0) {
            total++;
            if (auditdeny_cnt != 0 || xdontaudit_cnt != 0) {
                fprintf(stderr, "FAIL[AUDITDENY_NONZERO] auditdeny=%lu xdontaudit=%lu\n",
                        auditdeny_cnt, xdontaudit_cnt);
                fails++;
            }
        } else if (strcmp(cmd, "EXPECT_AUDITDENY_NONZERO") == 0) {
            total++;
            if (auditdeny_cnt == 0) {
                fprintf(stderr, "FAIL[AUDITDENY_ZERO]\n");
                fails++;
            }
        } else {
            fprintf(stderr, "FAIL[SYNTAX] %s", p);
            fails++;
        }
    }
    printf("LIBSEPOL_MOD12P2 vers=%u mls=%d hu=%u types=%u perm=%lu allow=%lu auditallow=%lu auditdeny=%lu xallow=%lu xdontaudit=%lu trans=%lu checks=%d passed=%d TOTAL_FAILS=%d\n",
           db.policyvers, db.mls, db.handle_unknown, db.p_types.nprim, perm_cnt,
           allow_cnt, auditallow_cnt, auditdeny_cnt, xallow_cnt, xdontaudit_cnt, trans_cnt,
           total, total - fails, fails);
    policydb_destroy(&db);
    return fails == 0 ? 0 : 1;
}
"""


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_concat(files: list[Path]) -> str:
    h = hashlib.sha256()
    for p in files:
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    return h.hexdigest()


def extract_r3_sepol(images_dir: Path, fsck_erofs: Path, work: Path) -> Path:
    sb_img = images_dir / "system_b.img"
    vb_img = images_dir / "vendor_b.img"
    if not sb_img.is_file() or not vb_img.is_file():
        raise FileNotFoundError(f"Missing system_b.img / vendor_b.img in {images_dir}")
    ext_dir = work / "r3_sepol_extracted"
    sb_out = ext_dir / "sb"
    vb_out = ext_dir / "vb"
    flat = ext_dir / "flat"
    flat.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(fsck_erofs), f"--extract={sb_out}", "--path=/system/etc/selinux", "--overwrite", str(sb_img)],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        [str(fsck_erofs), f"--extract={vb_out}", "--path=/etc/selinux", "--overwrite", str(vb_img)],
        check=True, capture_output=True, text=True,
    )
    mapping = [
        (sb_out / "system.cil", "system.cil"),
        (sb_out / "system_common.cil", "system_common.cil"),
        (sb_out / "system_developer.cil", "system_developer.cil"),
        (sb_out / "system.cil.sha256", "system.cil.sha256"),
        (sb_out / "system_developer.cil.sha256", "system_developer.cil.sha256"),
        (sb_out / "compatible/40.cil", "compatible_40.cil"),
        (sb_out / "compatible_developer/40.cil", "compatible_dev_40.cil"),
        (vb_out / "public.cil", "public.cil"),
        (vb_out / "public_common.cil", "public_common.cil"),
        (vb_out / "public_developer.cil", "public_developer.cil"),
        (vb_out / "vendor.cil", "vendor.cil"),
        (vb_out / "vendor_common.cil", "vendor_common.cil"),
        (vb_out / "vendor_developer.cil", "vendor_developer.cil"),
    ]
    for src, dstn in mapping:
        assert src.is_file(), f"Missing extracted SELinux file: {src}"
        shutil.copy2(src, flat / dstn)
    return flat


def sanitize_vendor_common_strict(raw_text: str) -> tuple[str, dict]:
    """Strip retired dijun_selinux_probe, all 6 typealias pairs, AND cross-polluted host rules."""
    out_lines: list[str] = []
    probe_deleted = 0
    probe_rewritten = 0
    alias_deleted = 0
    host_polluted_deleted = 0

    for line in raw_text.splitlines():
        st = line.strip()
        if not st or st.startswith(";"):
            out_lines.append(line)
            continue

        # 1) Remove all 6 retired (typealias X) / (typealiasactual X Y) lines
        alias_hit = False
        for al in RETIRED_ALIASES:
            if st == f"(typealias {al})" or st.startswith(f"(typealiasactual {al} "):
                alias_hit = True
                alias_deleted += 1
                if "dijun_selinux_probe" in st:
                    probe_deleted += 1
                break
        if alias_hit:
            continue

        # 2) Cleanly retire dijun_selinux_probe / dijun_selinux_probe_exec
        if "dijun_selinux_probe" in st:
            if st == "(typeattributeset dijun_selinux_toggle_exempt (dijun_selinux_probe kernel_40))":
                out_lines.append("(typeattributeset dijun_selinux_toggle_exempt (kernel_40))")
                probe_rewritten += 1
                continue
            if st == "(typeattributeset mlstrustedsubject (dijun_bt_bridge dijun_selinux_probe))":
                out_lines.append("(typeattributeset mlstrustedsubject (dijun_bt_bridge))")
                probe_rewritten += 1
                continue
            probe_deleted += 1
            continue

        # 3) Strip legacy cross-polluted host-domain rules that belonged to the aliased domains
        if st in CROSS_POLLUTED_HOST_RULES:
            host_polluted_deleted += 1
            continue

        out_lines.append(line)

    cleaned = "\n".join(out_lines) + "\n"
    residual_probe = [
        ln for ln in out_lines
        if ln.strip() and not ln.strip().startswith(";") and "dijun_selinux_probe" in ln
    ]
    residual_alias = [
        ln for ln in out_lines
        if ln.strip() and not ln.strip().startswith(";") and "(typealias" in ln
    ]
    assert not residual_probe, f"Residual dijun_selinux_probe lines: {residual_probe[:5]}"
    assert not residual_alias, f"Residual typealias lines: {residual_alias[:5]}"
    stats = {
        "probe_noncomment_removed": probe_deleted,
        "probe_noncomment_rewritten": probe_rewritten,
        "probe_noncomment_total_touched": probe_deleted + probe_rewritten,
        "typealias_lines_removed": alias_deleted,
        "cross_polluted_host_rules_removed": host_polluted_deleted,
    }
    return cleaned, stats


def patch_system_cil_option_a(sys_txt: str, sys_dev_txt: str) -> tuple[str, str, str]:
    old_sys_mod = "(typeattributeset base_typeattr_438 (and (cap_violator_sysmodule ) (not (init modem_driver ))))"
    new_sys_mod = "(typeattributeset base_typeattr_438 (and (cap_violator_sysmodule ) (not (init modem_driver vendor_modprobe ))))"
    old_sys_wake = "(typeattributeset base_typeattr_435 (and (cap_violator_wakealarm ) (not (bluetooth_service nearlink_service ))))"
    new_sys_wake = "(typeattributeset base_typeattr_435 (and (cap_violator_wakealarm ) (not (bluetooth_service nearlink_service samgr ))))"

    old_dev_mod = "(typeattributeset base_typeattr_441 (and (cap_violator_sysmodule ) (not (init modem_driver ))))"
    new_dev_mod = "(typeattributeset base_typeattr_441 (and (cap_violator_sysmodule ) (not (init modem_driver vendor_modprobe ))))"
    old_dev_wake = "(typeattributeset base_typeattr_438 (and (cap_violator_wakealarm ) (not (bluetooth_service nearlink_service ))))"
    new_dev_wake = "(typeattributeset base_typeattr_438 (and (cap_violator_wakealarm ) (not (bluetooth_service nearlink_service samgr ))))"

    assert sys_txt.count(old_sys_mod) == 1
    assert sys_txt.count(old_sys_wake) == 1
    assert sys_dev_txt.count(old_dev_mod) == 1
    assert sys_dev_txt.count(old_dev_wake) == 1

    new_sys = sys_txt.replace(old_sys_mod, new_sys_mod, 1).replace(old_sys_wake, new_sys_wake, 1)
    new_dev = sys_dev_txt.replace(old_dev_mod, new_dev_mod, 1).replace(old_dev_wake, new_dev_wake, 1)

    diff1 = "".join(difflib.unified_diff(
        sys_txt.splitlines(True), new_sys.splitlines(True),
        fromfile="a/system/etc/selinux/system.cil",
        tofile="b/system/etc/selinux/system.cil",
    ))
    diff2 = "".join(difflib.unified_diff(
        sys_dev_txt.splitlines(True), new_dev.splitlines(True),
        fromfile="a/system/etc/selinux/system_developer.cil",
        tofile="b/system/etc/selinux/system_developer.cil",
    ))
    return new_sys, new_dev, diff1 + diff2


def secilc_build(secilc: Path, cils: list[Path], out_p: Path, *, disable_dontaudit: bool) -> tuple[int, str]:
    cmd = [
        str(secilc), "-m", "-M", "true", "-G", "-N", "-O", "-c", "31", "-U", "deny",
        *(["-D"] if disable_dontaudit else []),
        "-f", "/dev/null", "-o", str(out_p), *[str(c) for c in cils],
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"secilc35 build failed rc={r.returncode}:\n{r.stderr}")
    return out_p.stat().st_size, sha256_file(out_p)


def secilc_strict_na(secilc: Path, cils: list[Path], out_p: Path, *, disable_dontaudit: bool = False) -> int:
    cmd = [
        str(secilc), "-m", "-M", "true", "-G", "-O", "-c", "31", "-U", "deny",
        *(["-D"] if disable_dontaudit else []),
        "-f", "/dev/null", "-o", str(out_p), *[str(c) for c in cils],
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    combined = r.stdout + "\n" + r.stderr
    cnt = combined.count("neverallow check failed")
    if cnt == 0 and r.returncode != 0:
        raise RuntimeError(f"secilc35 NA check error rc={r.returncode}:\n{r.stderr}")
    return cnt


def build_assertions(option: str, expect_nodontaudit: bool) -> list[str]:
    asserts = [
        "EXPECT_AUDITDENY_ZERO" if expect_nodontaudit else "EXPECT_AUDITDENY_NONZERO",
        # 1) Retired backdoor domain & redundant obsolete alias completely absent
        "TYPE_ABSENT dijun_selinux_probe",
        "TYPE_ABSENT dijun_selinux_probe_exec",
        "TYPE_ABSENT dijun_anco_mounter",
        "TYPE_ABSENT dijun_anco_mounter_exec",
        # 2) All 4 split domains: valid u:r:X:s0 + domain + native_chipset_domain + distinct from former hosts!
        *[f"CTX_STRICT u:r:{d}:s0" for d in SPLIT_4_DOMAINS],
        *[f"CTX_STRICT u:object_r:{d}_exec:s0" for d in SPLIT_4_DOMAINS],
        *[f"ATTR_MEMBER {d} domain" for d in SPLIT_4_DOMAINS],
        *[f"ATTR_MEMBER {d} native_chipset_domain" for d in SPLIT_4_DOMAINS],
        "CTX_STRICT u:r:dijun_vfs_share_mounter:s0",
        "CTX_STRICT u:object_r:dijun_vfs_mounter_exec:s0",
        "DISTINCT_TYPES dijun_wlan_init dijun_bt_bridge",
        "DISTINCT_TYPES dijun_fod_bridge dijun_oled_guard",
        "DISTINCT_TYPES dijun_init_sh chipset_init",
        "DISTINCT_TYPES dijun_oobe_seeder dijun_sidecar_init",
        # 3) Explicit AVTAB_TRANSITION verification for all 4 split domains + dedicated vfs_share_mounter
        *[f"TRANS_CHECK init {d}_exec process {d}" for d in SPLIT_4_DOMAINS],
        "TRANS_CHECK init dijun_vfs_mounter_exec process dijun_vfs_share_mounter",
        # 4) Runtime shared library & hilog readiness across all 4 split domains
        *[f"AV {d} system_lib_file file execute ALLOW" for d in SPLIT_4_DOMAINS],
        *[f"AV {d} vendor_lib_file file execute ALLOW" for d in SPLIT_4_DOMAINS],
        *[f"AV {d} {d} unix_dgram_socket create ALLOW" for d in SPLIT_4_DOMAINS],
        *[f"AV {d} dev_parameters_file file map ALLOW" for d in SPLIT_4_DOMAINS],
        # 5) Positive source-audited ALLOW checks per split domain
        # 5a) dijun_wlan_init (dijun_wmt_init + dijun_mt6639_ctl + dijun_wifi_post_start)
        "AV init dijun_wlan_init process transition ALLOW",
        "AV dijun_wlan_init dijun_wlan_init_exec file entrypoint ALLOW",
        "AV dijun_wlan_init vendor_bin_file file entrypoint DENY",
        "AV dijun_wlan_init vendor_bin_file file execute_no_trans ALLOW",
        "AV dijun_wlan_init dijun_hw_diag_exec file execute_no_trans ALLOW",
        "AV dijun_wlan_init data_file dir search ALLOW",
        "AV dijun_wlan_init data_vendor dir search ALLOW",
        "AV dijun_wlan_init dijun_nvdata_file file read ALLOW",
        "AV dijun_wlan_init dev_mt6639_wmt chr_file ioctl ALLOW",
        "AV dijun_wlan_init dev_mt6639_stpbt chr_file getattr ALLOW",
        "AV dijun_wlan_init dijun_bt_socket sock_file getattr ALLOW",
        "AV dijun_wlan_init data_service_el1_file file write ALLOW",
        "AV dijun_wlan_init sysfs_net dir search ALLOW",
        "AV dijun_wlan_init system_file dir search ALLOW",
        "AV dijun_wlan_init system_etc_file dir search ALLOW",
        "AV dijun_wlan_init system_etc_file file read ALLOW",
        "AV dijun_wlan_init wifi_host dir search ALLOW",
        "AV dijun_wlan_init wifi_host file read ALLOW",
        "AV dijun_wlan_init wifi_manager_service dir search ALLOW",
        "AV dijun_wlan_init wifi_manager_service file read ALLOW",
        "AV dijun_wlan_init dijun_wlan_init netlink_generic_socket bind ALLOW",
        "AV dijun_wlan_init dijun_wlan_init netlink_route_socket nlmsg_write ALLOW",
        "AV dijun_wlan_init rootfs dir search ALLOW",
        # 5b) dijun_fod_bridge (dijun_fod_touch_bridge)
        "AV init dijun_fod_bridge process transition ALLOW",
        "AV dijun_fod_bridge dijun_fod_bridge_exec file entrypoint ALLOW",
        "AV dijun_fod_bridge dijun_oled_guard_exec file entrypoint DENY",
        "AV dijun_fod_bridge data_file dir search ALLOW",
        "AV dijun_fod_bridge data_vendor file append ALLOW",
        "AV dijun_fod_bridge dev_thp chr_file ioctl ALLOW",
        "AV dijun_fod_bridge dev_file chr_file open DENY",
        "AV dijun_fod_bridge dev_input_file chr_file write ALLOW",
        "AV dijun_fod_bridge dev_uhid_file chr_file ioctl ALLOW",
        "AV dijun_fod_bridge dev_uinput chr_file ioctl ALLOW",
        "AV dijun_fod_bridge dev_unix_file sock_file write ALLOW",
        "AV dijun_fod_bridge dijun_sidecar_fp unix_stream_socket connectto ALLOW",
        "AV dijun_fod_bridge dijun_fod_bridge unix_stream_socket create ALLOW",
        "AV dijun_fod_bridge sysfs_backlight file read ALLOW",
        "AV dijun_fod_bridge sysfs_power file read ALLOW",
        # 5c) Dedicated dijun_vfs_share_mounter (replaces retired alias dijun_anco_mounter)
        "AV init dijun_vfs_share_mounter process transition ALLOW",
        "AV dijun_vfs_share_mounter dijun_vfs_mounter_exec file entrypoint ALLOW",
        "AV dijun_vfs_share_mounter dijun_vfs_share_mounter capability sys_admin ALLOW",
        "AV dijun_vfs_share_mounter dev_loop_control_file chr_file ioctl ALLOW",
        "AV dijun_vfs_share_mounter dev_block_file blk_file ioctl ALLOW",
        "AV dijun_vfs_share_mounter dijun_sidecar_data_file file read ALLOW",
        "AV dijun_vfs_share_mounter dijun_anco_rootfs_file dir mounton ALLOW",
        "AV dijun_vfs_share_mounter dijun_debian_ws_file dir mounton ALLOW",
        "AV dijun_vfs_share_mounter labeledfs filesystem mount ALLOW",
        "AV dijun_vfs_share_mounter labeledfs filesystem unmount ALLOW",
        "AV dijun_vfs_share_mounter unlabeled file read DENY",
        # 5d) dijun_init_sh (3 native C11 services)
        "AV init dijun_init_sh process transition ALLOW",
        "AV dijun_init_sh dijun_init_sh_exec file entrypoint ALLOW",
        "AV dijun_init_sh vendor_bin_file file entrypoint DENY",
        "AV dijun_init_sh data_app_el1_database_file file write ALLOW",
        "AV dijun_init_sh data_app_el1_database_file file map ALLOW",
        "AV dijun_init_sh data_app_el2_database_file file write ALLOW",
        "AV dijun_init_sh data_service_el1_file file write ALLOW",
        "AV dijun_init_sh data_service_el2_file file write ALLOW",
        "AV dijun_init_sh dijun_sidecar_data_file dir rmdir ALLOW",
        "AV dijun_init_sh normal_hap process signal ALLOW",
        # 5e) dijun_oobe_seeder (dijun_oobe_seed)
        "AV init dijun_oobe_seeder process transition ALLOW",
        "AV dijun_oobe_seeder dijun_oobe_seeder_exec file entrypoint ALLOW",
        "AV dijun_oobe_seeder dijun_sidecar_exec file entrypoint DENY",
        "AV dijun_oobe_seeder data_file dir search ALLOW",
        "AV dijun_oobe_seeder data_hmos4_file dir write ALLOW",
        "AV dijun_oobe_seeder file_data_update_migrate file create ALLOW",
        "AV dijun_oobe_seeder file_data_update_migrate file relabelto ALLOW",
        "AV dijun_oobe_seeder system_file dir search ALLOW",
        "AV dijun_oobe_seeder system_file file read DENY",
        "AV dijun_oobe_seeder system_etc_file file read ALLOW",
        # 5f) init_40 minimal 6-dir non-recursive relabel
        "AV init unlabeled dir getattr ALLOW",
        "AV init unlabeled dir relabelfrom ALLOW",
        "AV init data_app_el1_file dir relabelto ALLOW",
        "AV init data_app_el1_database_file dir relabelto ALLOW",
        "AV init app_el1_bundle_public dir relabelto ALLOW",
        "AV init data_app_el2_file dir relabelto ALLOW",
        "AV init data_app_el2_database_file dir relabelto ALLOW",
        # 6) BIDIRECTIONAL CROSS-DOMAIN ISOLATION DENY CHECKS (proving real de-aliasing!)
        # 6a) dijun_bt_bridge <-> dijun_wlan_init
        "AV dijun_bt_bridge dijun_nvdata_file file read DENY",
        "AV dijun_bt_bridge data_service_el1_file file write DENY",
        "AV dijun_bt_bridge dev_mt6639_stpbt chr_file write ALLOW",
        "AV dijun_wlan_init dev_mt6639_stpbt chr_file write DENY",
        "AV dijun_wlan_init dijun_bt_bridge unix_stream_socket connectto DENY",
        # 6b) dijun_oled_guard <-> dijun_fod_bridge
        "AV dijun_oled_guard dijun_sidecar_fp unix_stream_socket connectto DENY",
        "AV dijun_oled_guard dev_uhid_file chr_file ioctl DENY",
        "AV dijun_oled_guard dev_uinput chr_file ioctl DENY",
        "AV dijun_oled_guard composer_host unix_dgram_socket sendto ALLOW",
        "AV dijun_fod_bridge composer_host unix_dgram_socket sendto DENY",
        "AV dijun_oled_guard sysfs_backlight file write ALLOW",
        "AV dijun_fod_bridge sysfs_backlight file write DENY",
        # 6c) chipset_init <-> dijun_init_sh
        "AV chipset_init sh_exec file execute ALLOW",
        "AV chipset_init dijun_init_sh_exec file read DENY",
        "AV chipset_init data_app_el1_database_file file write DENY",
        "AV dijun_init_sh sh_exec file execute DENY",
        "AV dijun_init_sh sh_exec file execute_no_trans DENY",
        "AV dijun_init_sh sqlite3_exec file execute DENY",
        "AV dijun_init_sh unlabeled dir getattr DENY",
        "AV dijun_init_sh unlabeled dir relabelfrom DENY",
        "AV dijun_init_sh data_app_el1_file file write DENY",
        "AV dijun_init_sh sceneboard_hap_data_file file write DENY",
        # 6d) dijun_sidecar_init <-> dijun_oobe_seeder & zero dijun_* unlabeled grants
        "AV dijun_sidecar_init file_data_update_migrate file write DENY",
        "AV dijun_sidecar_init data_hmos4_file dir write DENY",
        "AV dijun_sidecar_init unlabeled dir mounton DENY",
        "AV dijun_sidecar_bridge unlabeled file read DENY",
        "AV dijun_anco_container unlabeled file read DENY",
        "AV dijun_oobe_seeder dijun_sidecar_data_file file write DENY",
        "AV dijun_oobe_seeder unlabeled dir relabelfrom DENY",
        # 6e) modem_driver <-> vendor_modprobe
        "AV modem_driver sys_file file write DENY",
        # 7) Universal privilege-escalation DENY checks across all 4 split domains
        *[f"AV {d} kernel security setenforce DENY" for d in SPLIT_4_DOMAINS],
        *[f"AV {d} security security setenforce DENY" for d in SPLIT_4_DOMAINS],
        *[f"AV {d} selinuxfs file write DENY" for d in SPLIT_4_DOMAINS],
        *[f"AV {d} {d} capability sys_module DENY" for d in SPLIT_4_DOMAINS],
        *[f"AV {d} {d} capability sys_admin DENY" for d in SPLIT_4_DOMAINS],
        *[f"AV {d} {d} capability dac_override DENY" for d in SPLIT_4_DOMAINS],
        *[f"AV {d} {d} capability dac_read_search DENY" for d in SPLIT_4_DOMAINS],
        *[f"AV {d} {d} capability2 wake_alarm DENY" for d in SPLIT_4_DOMAINS],
        # 8) #133 Wave D R4 & Native C11 dijun_init_sh + restorecon dpu_overlay.conf + eUICC cross-domain parity
        "AV init data_vendor file relabelfrom ALLOW",
        "AV init dijun_sidecar_data_file file relabelto ALLOW",
        "AV dijun_init_sh dijun_sidecar_data_file file ioctl ALLOW",
        "AV dijun_init_sh dijun_sidecar_data_file file map ALLOW",
        "AV dijun_init_sh data_app_el1_file file read ALLOW",
        "AV dijun_init_sh normal_hap file read ALLOW",
        "AV telephony_sa dijun_sidecar_ril unix_stream_socket connectto ALLOW",
        "AV riladapter_host dijun_sidecar_ril unix_stream_socket connectto ALLOW",
        "AV se_service dijun_sidecar_socket dir search ALLOW",
        "AV se_service dijun_sidecar_socket sock_file write ALLOW",
        "AV se_service dijun_sidecar_ril unix_stream_socket connectto ALLOW",
        "AV secure_element_host dijun_sidecar_ril unix_stream_socket connectto ALLOW",
        "AV system_basic_hap dijun_sidecar_socket sock_file write ALLOW",
        "AV system_basic_hap dijun_sidecar_ril unix_stream_socket connectto ALLOW",
        "AV dijun_sidecar_ril system_basic_hap dir search ALLOW",
        "AV dijun_sidecar_ril system_basic_hap dir open ALLOW",
        "AV dijun_sidecar_ril system_basic_hap file open ALLOW",
        "AV dijun_sidecar_ril system_basic_hap file read ALLOW",
        "AV dijun_sidecar_ril normal_hap file read DENY",
        "AV dijun_sidecar_init dijun_euicc_exec file execute ALLOW",
        "AV dijun_sidecar_ril dijun_euicc_exec file entrypoint ALLOW",
        # 9) #138 MOD11-W3 UWB (uwb_host_40 <-> dijun_sidecar_bridge) & ClearKey/WisePlay (wiseplay_host)
        "CTX_STRICT u:r:uwb_host:s0",
        "CTX_STRICT u:r:wiseplay_host:s0",
        "AV uwb_host dijun_sidecar_socket dir search ALLOW",
        "AV uwb_host dijun_sidecar_socket sock_file write ALLOW",
        "AV uwb_host dijun_sidecar_bridge unix_stream_socket connectto ALLOW",
        "AV dijun_sidecar_bridge uwb_host unix_stream_socket read ALLOW",
        # 10) #136 MOD11-W6 (70 assertions: dijun_ctrl_agent + dijun_pkg_direct + dijun_rekernel_unfreeze)
        "CTX_STRICT u:r:dijun_ctrl_agent:s0",
        "CTX_STRICT u:object_r:dijun_ctrl_agent_exec:s0",
        "CTX_STRICT u:object_r:dijun_ctrl_socket:s0",
        "CTX_STRICT u:r:dijun_pkg_direct:s0",
        "CTX_STRICT u:object_r:dijun_pkg_direct_exec:s0",
        "CTX_STRICT u:r:dijun_rekernel_unfreeze:s0",
        "CTX_STRICT u:object_r:dijun_rekernel_unfreeze_exec:s0",
        "CTX_STRICT u:object_r:dijun_rekernel_device:s0",
        "ATTR_MEMBER dijun_ctrl_agent domain",
        "ATTR_MEMBER dijun_ctrl_agent native_chipset_domain",
        "ATTR_MEMBER dijun_pkg_direct domain",
        "ATTR_MEMBER dijun_pkg_direct native_chipset_domain",
        "ATTR_MEMBER dijun_rekernel_unfreeze domain",
        "ATTR_MEMBER dijun_rekernel_unfreeze native_chipset_domain",
        "TRANS_CHECK init dijun_ctrl_agent_exec process dijun_ctrl_agent",
        "TRANS_CHECK dijun_ctrl_agent dijun_pkg_direct_exec process dijun_pkg_direct",
        "TRANS_CHECK init dijun_pkg_direct_exec process dijun_pkg_direct",
        "TRANS_CHECK sh dijun_pkg_direct_exec process dijun_pkg_direct",
        "TRANS_CHECK dijun_pkg_direct bm_exec process bm",
        "TRANS_CHECK dijun_pkg_direct dijun_anco_ctl_exec process dijun_anco_container",
        "TRANS_CHECK init dijun_rekernel_unfreeze_exec process dijun_rekernel_unfreeze",
        "AV system_basic_hap dijun_ctrl_socket sock_file write ALLOW",
        "AV system_basic_hap dijun_ctrl_agent unix_stream_socket connectto ALLOW",
        "AV system_basic_hap init unix_stream_socket connectto ALLOW",
        "AV dijun_ctrl_agent dijun_sidecar_data_file file write ALLOW",
        "AV dijun_ctrl_agent system_basic_hap file read ALLOW",
        "AV dijun_ctrl_agent system_lib_file file execute ALLOW",
        "AV dijun_pkg_direct bm_exec file execute ALLOW",
        "AV dijun_pkg_direct bm process transition ALLOW",
        "AV bm dijun_pkg_direct process sigchld ALLOW",
        "AV bm data_service_el1_file file read ALLOW",
        "AV dijun_pkg_direct dijun_anco_ctl_exec file execute ALLOW",
        "AV dijun_pkg_direct dijun_anco_container process transition ALLOW",
        "AV dijun_anco_container dijun_pkg_direct process sigchld ALLOW",
        "AV dijun_pkg_direct dijun_hap_installd_data_file file read ALLOW",
        "AV dijun_pkg_direct data_vendor file lock ALLOW",
        "AV dijun_pkg_direct ohsw_file file write ALLOW",
        "AV dijun_pkg_direct bms_db_file file write ALLOW",
        "AV dijun_rekernel_unfreeze dijun_rekernel_device chr_file open ALLOW",
        "AV dijun_rekernel_unfreeze dijun_rekernel_device chr_file read ALLOW",
        "AV dijun_rekernel_unfreeze dijun_rekernel_device chr_file ioctl ALLOW",
        "AV dijun_rekernel_unfreeze cgroup file write ALLOW",
        "AV dijun_rekernel_unfreeze cgroup2 file write ALLOW",
        "AV dijun_rekernel_unfreeze ohsw_file file write ALLOW",
        "AV normal_hap dijun_ctrl_socket sock_file write DENY",
        "AV normal_hap dijun_ctrl_agent unix_stream_socket connectto DENY",
        "AV debug_hap dijun_ctrl_socket sock_file write DENY",
        "AV debug_hap dijun_ctrl_agent unix_stream_socket connectto DENY",
        "AV sh dijun_ctrl_socket sock_file write DENY",
        "AV sh dijun_ctrl_agent unix_stream_socket connectto DENY",
        "AV dijun_anco_container dijun_ctrl_socket sock_file write DENY",
        "AV dijun_anco_container dijun_ctrl_agent unix_stream_socket connectto DENY",
        "AV dijun_ctrl_agent dijun_ctrl_agent capability dac_override DENY",
        "AV dijun_ctrl_agent dijun_ctrl_agent capability dac_read_search DENY",
        "AV dijun_ctrl_agent dijun_ctrl_agent tcp_socket create DENY",
        "AV dijun_ctrl_agent dijun_ctrl_agent udp_socket create DENY",
        "AV dijun_pkg_direct dijun_pkg_direct capability dac_override DENY",
        "AV dijun_pkg_direct dijun_pkg_direct capability dac_read_search DENY",
        "AV dijun_pkg_direct sqlite3_exec file execute DENY",
        "AV dijun_rekernel_unfreeze dijun_rekernel_unfreeze capability dac_override DENY",
        "AV dijun_rekernel_unfreeze dijun_rekernel_unfreeze tcp_socket create DENY",
        "AV dijun_anco_container dijun_rekernel_device chr_file open DENY",
        "AV dijun_anco_container dijun_rekernel_device chr_file read DENY",
        "AV dijun_sidecar_init dijun_rekernel_device chr_file open DENY",
        "AV dijun_ctrl_agent dijun_rekernel_device chr_file open DENY",
        "AV dijun_pkg_direct dijun_rekernel_device chr_file open DENY",
        "AV normal_hap dijun_rekernel_device chr_file open DENY",
        "AV system_basic_hap dijun_rekernel_device chr_file open DENY",
        "AV dijun_rekernel_unfreeze dijun_rekernel_device chr_file write DENY",
        "AV dijun_ctrl_agent updater_block_file blk_file write DENY",
        # 11) b000026 Track-1 Display/AOD minimal read-only rules + write/exec DENY guards
        "AV composer_host sys_prod_file dir search ALLOW",
        "AV composer_host sys_prod_file dir open ALLOW",
        "AV composer_host sys_prod_file dir read ALLOW",
        "AV composer_host sys_prod_file file open ALLOW",
        "AV composer_host sys_prod_file file read ALLOW",
        "AV composer_host sys_prod_file file map ALLOW",
        "AV composer_host sys_prod_file lnk_file read ALLOW",
        "AV composer_host sys_prod_file file write DENY",
        "AV composer_host sys_prod_file file execute DENY",
        "AV aod_service dijun_sidecar_data_file dir search ALLOW",
        "AV aod_service dijun_sidecar_data_file file getattr ALLOW",
        "AV aod_service dijun_sidecar_data_file file open ALLOW",
        "AV aod_service dijun_sidecar_data_file file read ALLOW",
        "AV aod_service dijun_sidecar_data_file dir open DENY",
        "AV aod_service dijun_sidecar_data_file file write DENY",
        "AV aod_service dijun_sidecar_data_file file create DENY",
        "AV aod_service dijun_sidecar_data_file file unlink DENY",
        "AV aod_service dijun_sidecar_data_file file execute DENY",
    ]
    if option == "option_a":
        asserts.extend([
            "CTX_STRICT u:r:vendor_modprobe:s0",
            "CTX_STRICT u:object_r:vendor_modprobe_exec:s0",
            "DISTINCT_TYPES vendor_modprobe modem_driver",
            "ATTR_MEMBER vendor_modprobe domain",
            "ATTR_MEMBER vendor_modprobe native_chipset_domain",
            "TRANS_CHECK init vendor_modprobe_exec process vendor_modprobe",
            "AV init toybox_exec file execute ALLOW",
            "AV init vendor_modprobe process transition ALLOW",
            "AV vendor_modprobe toybox_exec file entrypoint ALLOW",
            "AV vendor_modprobe vendor_modprobe capability sys_module ALLOW",
            "AV vendor_modprobe vendor_file system module_load ALLOW",
            "AV vendor_modprobe vendor_lib_file system module_load ALLOW",
            "AV vendor_modprobe vendor_etc_file file read ALLOW",
            "AV vendor_modprobe sys_file file write ALLOW",
            "AV vendor_modprobe dev_file dir add_name ALLOW",
            "AV vendor_modprobe dev_file file create DENY",
            "AV vendor_modprobe dijun_sidecar_data_file file create ALLOW",
            "AV vendor_modprobe data_file dir search ALLOW",
            "AV vendor_modprobe data_vendor dir search ALLOW",
            "AV init vendor_file system module_load DENY",
            "AV vendor_modprobe kernel security setenforce DENY",
            "AV vendor_modprobe selinuxfs file write DENY",
            "AV samgr samgr capability2 wake_alarm ALLOW",
        ])
    else:
        asserts.extend([
            "TYPE_ABSENT vendor_modprobe",
            "TYPE_ABSENT vendor_modprobe_exec",
            "AV init toybox_exec file execute_no_trans ALLOW",
            "AV init init capability sys_module ALLOW",
            "AV init init system module_load ALLOW",
            "AV init vendor_file system module_load ALLOW",
            "AV init vendor_lib_file system module_load ALLOW",
            "AV samgr samgr capability2 wake_alarm DENY",
        ])
    return asserts


def parse_verifier_line(line: str) -> dict:
    res: dict[str, object] = {"raw": line}
    for tok in line.split()[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            res[k] = int(v) if v.isdigit() else v
    return res


def run_compile_and_audit(
    images_dir: Path = DEFAULT_R3_IMAGES,
    work: Path = DEFAULT_WORK,
    out_dir: Path = OUT_ROOT / "out",
    cil_dir: Path = OUT_ROOT / "cil",
    patches_dir: Path = OUT_ROOT / "patches",
    workers: int = 12,
    keep_work: bool = False,
) -> dict:
    t0 = time.time()
    work.mkdir(parents=True, exist_ok=True)
    (out_dir / "option_a").mkdir(parents=True, exist_ok=True)
    (out_dir / "option_b").mkdir(parents=True, exist_ok=True)
    patches_dir.mkdir(parents=True, exist_ok=True)

    try:
        r3 = extract_r3_sepol(images_dir, DEFAULT_FSCK_EROFS, work)

        # Compile enhanced libsepol-3.10 verifier
        ver_c = work / "mod12p2_libsepol_verify.c"
        ver_bin = work / "mod12p2_libsepol_verify"
        ver_c.write_text(LIBSEPOL_VERIFIER_C, encoding="utf-8")
        subprocess.run(
            ["gcc", "-O2", "-Wall", "-Wextra", f"-I{SEPOL_INC}", str(ver_c), str(LIBSEPOL_A), "-o", str(ver_bin)],
            check=True,
        )

        vc_raw = (r3 / "vendor_common.cil").read_text(encoding="utf-8")
        vc_clean, clean_stats = sanitize_vendor_common_strict(vc_raw)

        dealias_cil = (cil_dir / "selinux_mod12_dealias.cil").read_text(encoding="utf-8")
        r3_delta_path = CANONICAL_R3_AVC_CIL if CANONICAL_R3_AVC_CIL.is_file() else (cil_dir / "selinux_mod12_r3_avc_delta.cil")
        r3_delta_cil = r3_delta_path.read_text(encoding="utf-8")
        w123_delta_cil = CANONICAL_MOD11_W123_CIL.read_text(encoding="utf-8") if CANONICAL_MOD11_W123_CIL.is_file() else ""
        w6_delta_cil = CANONICAL_MOD11_W6_CIL.read_text(encoding="utf-8") if CANONICAL_MOD11_W6_CIL.is_file() else ""
        opt_a_addon = (cil_dir / "selinux_mod12_optionA_addon.cil").read_text(encoding="utf-8")
        opt_b_addon = (cil_dir / "selinux_mod12_optionB_addon.cil").read_text(encoding="utf-8")

        common_stack = "\n".join(
            part for part in (vc_clean, dealias_cil, r3_delta_cil, w123_delta_cil, w6_delta_cil) if part
        )
        vc_opt_a = work / "vendor_common.option_a.cil"
        vc_opt_b = work / "vendor_common.option_b.cil"
        vc_opt_a.write_text(common_stack + "\n" + opt_a_addon, encoding="utf-8")
        vc_opt_b.write_text(common_stack + "\n" + opt_b_addon, encoding="utf-8")
        (out_dir / "option_a" / "vendor_common.cil").write_text(vc_opt_a.read_text(encoding="utf-8"), encoding="utf-8")
        (out_dir / "option_b" / "vendor_common.cil").write_text(vc_opt_b.read_text(encoding="utf-8"), encoding="utf-8")

        # Option A patched system.cil / system_developer.cil + .sha256
        sys_orig = (r3 / "system.cil").read_text(encoding="utf-8")
        sys_dev_orig = (r3 / "system_developer.cil").read_text(encoding="utf-8")
        sys_opt_a_txt, sys_dev_opt_a_txt, opt_a_patch = patch_system_cil_option_a(sys_orig, sys_dev_orig)
        sys_opt_a = work / "system.option_a.cil"
        sys_dev_opt_a = work / "system_developer.option_a.cil"
        sys_opt_a.write_text(sys_opt_a_txt, encoding="utf-8")
        sys_dev_opt_a.write_text(sys_dev_opt_a_txt, encoding="utf-8")
        (out_dir / "option_a" / "system.cil").write_text(sys_opt_a_txt, encoding="utf-8")
        (out_dir / "option_a" / "system_developer.cil").write_text(sys_dev_opt_a_txt, encoding="utf-8")
        (patches_dir / "optionA-system-cil-modprobe-samgr.patch").write_text(opt_a_patch, encoding="utf-8")

        assert sha256_concat([r3 / "system.cil", r3 / "system_common.cil", r3 / "compatible_40.cil"]) == (
            r3 / "system.cil.sha256"
        ).read_text(encoding="utf-8").strip()
        assert sha256_concat([r3 / "system_developer.cil", r3 / "system_common.cil", r3 / "compatible_dev_40.cil"]) == (
            r3 / "system_developer.cil.sha256"
        ).read_text(encoding="utf-8").strip()
        sys_opt_a_sha = sha256_concat([sys_opt_a, r3 / "system_common.cil", r3 / "compatible_40.cil"])
        sys_dev_opt_a_sha = sha256_concat([sys_dev_opt_a, r3 / "system_common.cil", r3 / "compatible_dev_40.cil"])
        for fn, hv in (
            ("system.cil.sha256", sys_opt_a_sha),
            ("prebuild_sepolicy.system.cil.sha256", sys_opt_a_sha),
            ("system_developer.cil.sha256", sys_dev_opt_a_sha),
            ("prebuild_sepolicy.system_developer.cil.sha256", sys_dev_opt_a_sha),
        ):
            (out_dir / "option_a" / fn).write_text(hv + "\n", encoding="utf-8")

        # 3 Negative-control CILs
        vc_neg_unlabeled = work / "vendor_common.neg_unlabeled.cil"
        vc_neg_unlabeled.write_text(
            vc_opt_b.read_text(encoding="utf-8") + "\n(allow dijun_init_sh unlabeled_40 (dir (getattr relabelfrom)))\n",
            encoding="utf-8",
        )
        vc_neg_shexec = work / "vendor_common.neg_shexec.cil"
        vc_neg_shexec.write_text(
            vc_opt_b.read_text(encoding="utf-8") + "\n(allow dijun_init_sh sh_exec_40 (file (execute execute_no_trans open read)))\n",
            encoding="utf-8",
        )
        vc_neg_dac = work / "vendor_common.neg_dac.cil"
        vc_neg_dac.write_text(
            vc_opt_b.read_text(encoding="utf-8") + "\n(allow dijun_fod_bridge self (capability (dac_override)))\n",
            encoding="utf-8",
        )

        cils_map = {
            "baseline": {
                "norm": [
                    r3 / "system.cil", r3 / "system_common.cil", r3 / "compatible_40.cil",
                    r3 / "public.cil", r3 / "public_common.cil", r3 / "vendor.cil", r3 / "vendor_common.cil",
                ],
                "dev": [
                    r3 / "system_common.cil", r3 / "system_developer.cil", r3 / "compatible_dev_40.cil",
                    r3 / "public.cil", r3 / "public_common.cil", r3 / "public_developer.cil",
                    r3 / "vendor.cil", r3 / "vendor_common.cil", r3 / "vendor_developer.cil",
                ],
            },
            "option_a": {
                "norm": [
                    sys_opt_a, r3 / "system_common.cil", r3 / "compatible_40.cil",
                    r3 / "public.cil", r3 / "public_common.cil", r3 / "vendor.cil", vc_opt_a,
                ],
                "dev": [
                    r3 / "system_common.cil", sys_dev_opt_a, r3 / "compatible_dev_40.cil",
                    r3 / "public.cil", r3 / "public_common.cil", r3 / "public_developer.cil",
                    r3 / "vendor.cil", vc_opt_a, r3 / "vendor_developer.cil",
                ],
            },
            "option_b": {
                "norm": [
                    r3 / "system.cil", r3 / "system_common.cil", r3 / "compatible_40.cil",
                    r3 / "public.cil", r3 / "public_common.cil", r3 / "vendor.cil", vc_opt_b,
                ],
                "dev": [
                    r3 / "system_common.cil", r3 / "system_developer.cil", r3 / "compatible_dev_40.cil",
                    r3 / "public.cil", r3 / "public_common.cil", r3 / "public_developer.cil",
                    r3 / "vendor.cil", vc_opt_b, r3 / "vendor_developer.cil",
                ],
            },
            "neg_unlabeled": [
                r3 / "system.cil", r3 / "system_common.cil", r3 / "compatible_40.cil",
                r3 / "public.cil", r3 / "public_common.cil", r3 / "vendor.cil", vc_neg_unlabeled,
            ],
            "neg_shexec": [
                r3 / "system.cil", r3 / "system_common.cil", r3 / "compatible_40.cil",
                r3 / "public.cil", r3 / "public_common.cil", r3 / "vendor.cil", vc_neg_shexec,
            ],
            "neg_dac": [
                r3 / "system.cil", r3 / "system_common.cil", r3 / "compatible_40.cil",
                r3 / "public.cil", r3 / "public_common.cil", r3 / "vendor.cil", vc_neg_dac,
            ],
        }

        # Build ALL 4 policies per option (8 total, 16 dual-pass R1 == R2 builds)
        policy_specs = (
            ("policy.31.mod12", "norm", False),
            ("policy.31.mod12.nodontaudit", "norm", True),
            ("developer_policy.mod12", "dev", False),
            ("developer_policy.mod12.nodontaudit", "dev", True),
        )
        print("[1/4] Dual-pass deterministic secilc35 builds (Option A & B x 4 policies = 16 builds) ...", flush=True)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            bfuts = {}
            for opt in ("option_a", "option_b"):
                od = out_dir / opt
                for fn, kind, no_da in policy_specs:
                    cils = cils_map[opt][kind]
                    bfuts[(opt, fn, "r1")] = ex.submit(secilc_build, SECILC35, cils, work / f"{opt}.{fn}.r1", disable_dontaudit=no_da)
                    bfuts[(opt, fn, "r2")] = ex.submit(secilc_build, SECILC35, cils, od / fn, disable_dontaudit=no_da)
            bres = {k: f.result() for k, f in bfuts.items()}

        det_summary: dict[str, dict] = {"option_a": {}, "option_b": {}}
        for opt in ("option_a", "option_b"):
            for fn, _, no_da in policy_specs:
                sz1, h1 = bres[(opt, fn, "r1")]
                sz2, h2 = bres[(opt, fn, "r2")]
                assert sz1 == sz2 and h1 == h2, f"R1 != R2 for {opt}/{fn}: {h1} vs {h2}"
                det_summary[opt][fn] = {
                    "size_bytes": sz2,
                    "sha256": h2,
                    "disable_dontaudit": no_da,
                    "r1_eq_r2": True,
                }
        print(f"      16/16 builds complete (R1 == R2 100%) in {time.time() - t0:.2f}s", flush=True)

        # Strict neverallow checks (baseline + Option A/B norm/dev + 3 negative controls)
        print("[2/4] Parallel strict secilc35 neverallow checks (9 jobs) ...", flush=True)
        with ThreadPoolExecutor(max_workers=min(workers, 9)) as ex:
            na_futs = {
                "baseline_norm": ex.submit(secilc_strict_na, SECILC35, cils_map["baseline"]["norm"], work / "na_b_n.pol", disable_dontaudit=False),
                "baseline_dev": ex.submit(secilc_strict_na, SECILC35, cils_map["baseline"]["dev"], work / "na_b_d.pol", disable_dontaudit=False),
                "option_a_norm": ex.submit(secilc_strict_na, SECILC35, cils_map["option_a"]["norm"], work / "na_a_n.pol", disable_dontaudit=False),
                "option_a_dev": ex.submit(secilc_strict_na, SECILC35, cils_map["option_a"]["dev"], work / "na_a_d.pol", disable_dontaudit=False),
                "option_b_norm": ex.submit(secilc_strict_na, SECILC35, cils_map["option_b"]["norm"], work / "na_o_n.pol", disable_dontaudit=False),
                "option_b_dev": ex.submit(secilc_strict_na, SECILC35, cils_map["option_b"]["dev"], work / "na_o_d.pol", disable_dontaudit=False),
                "neg_ctrl_unlabeled": ex.submit(secilc_strict_na, SECILC35, cils_map["neg_unlabeled"], work / "na_neg_u.pol", disable_dontaudit=False),
                "neg_ctrl_shexec": ex.submit(secilc_strict_na, SECILC35, cils_map["neg_shexec"], work / "na_neg_s.pol", disable_dontaudit=False),
                "neg_ctrl_dac_override": ex.submit(secilc_strict_na, SECILC35, cils_map["neg_dac"], work / "na_neg_d.pol", disable_dontaudit=False),
            }
            na_res = {k: f.result() for k, f in na_futs.items()}
        print(f"      Strict NA results ({time.time() - t0:.2f}s): {na_res}", flush=True)

        assert na_res["baseline_norm"] == 379 and na_res["baseline_dev"] == 653, f"Baseline NA drift: {na_res}"
        assert na_res["option_a_norm"] == 379 and na_res["option_a_dev"] == 653, f"Option A NA drift: {na_res}"
        assert na_res["option_b_norm"] == 379 and na_res["option_b_dev"] == 653, f"Option B NA drift: {na_res}"
        assert na_res["neg_ctrl_unlabeled"] > 379, f"Neg-ctrl unlabeled missed: {na_res}"
        assert na_res["neg_ctrl_shexec"] > 379, f"Neg-ctrl sh_exec missed: {na_res}"
        assert na_res["neg_ctrl_dac_override"] > 379, f"Neg-ctrl dac_override missed: {na_res}"

        # Kernel-accurate libsepol-3.10 verification across ALL 8 compiled policies
        print("[3/4] Kernel-accurate libsepol-3.10 verification across ALL 8 policies ...", flush=True)
        libsepol_res: dict[str, dict] = {"option_a": {}, "option_b": {}}
        for opt in ("option_a", "option_b"):
            for fn, _, no_da in policy_specs:
                pol_p = out_dir / opt / fn
                asserts = build_assertions(opt, expect_nodontaudit=no_da)
                r = subprocess.run([str(ver_bin), str(pol_p)], input="\n".join(asserts) + "\n", capture_output=True, text=True)
                if r.returncode != 0:
                    raise RuntimeError(f"libsepol FAILED on {opt}/{fn}:\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
                parsed = parse_verifier_line(r.stdout.strip().splitlines()[-1])
                assert parsed["TOTAL_FAILS"] == 0
                if no_da:
                    assert parsed["auditdeny"] == 0 and parsed["xdontaudit"] == 0
                else:
                    assert parsed["auditdeny"] > 0
                libsepol_res[opt][fn] = parsed
                print(f"      [PASS] {opt}/{fn}: {r.stdout.strip()}", flush=True)

        summary = {
            "schema_version": "mod12p2-dealias-4policy-audit-v1",
            "elapsed_sec": round(time.time() - t0, 2),
            "source_images_dir": str(images_dir.relative_to(WORKSPACE)),
            "vendor_common_sanitize": clean_stats,
            "strict_neverallow": {
                **na_res,
                "option_a_norm_delta": na_res["option_a_norm"] - na_res["baseline_norm"],
                "option_a_dev_delta": na_res["option_a_dev"] - na_res["baseline_dev"],
                "option_b_norm_delta": na_res["option_b_norm"] - na_res["baseline_norm"],
                "option_b_dev_delta": na_res["option_b_dev"] - na_res["baseline_dev"],
            },
            "option_a_sha256": {
                "system_cil_3file_concat": sys_opt_a_sha,
                "system_developer_cil_3file_concat": sys_dev_opt_a_sha,
            },
            "deterministic_builds": det_summary,
            "libsepol_verification": libsepol_res,
        }
        sum_p = out_dir.resolve() / "mod12p2_dealias_audit_summary.json"
        sum_p.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        rel_sum = sum_p.relative_to(WORKSPACE) if sum_p.is_relative_to(WORKSPACE) else sum_p
        print(f"[4/4] Wrote {rel_sum}", flush=True)
        print("MOD12P2_DEALIAS_4POLICY_ALL_PASS=1", flush=True)
        return summary
    finally:
        if not keep_work and work.exists():
            allowed = (WORKSPACE / ".build_tmp").resolve()
            rp = work.resolve()
            if rp.is_relative_to(allowed):
                shutil.rmtree(rp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="#12.2 6-pair typealiasactual de-aliasing & 4-policy secilc35/libsepol gate")
    ap.add_argument("--images-dir", type=Path, default=DEFAULT_R3_IMAGES)
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK)
    ap.add_argument("--out-dir", type=Path, default=OUT_ROOT / "out")
    ap.add_argument("--workers", type=int, default=min(12, os.cpu_count() or 8))
    ap.add_argument("--keep-work", action="store_true")
    args = ap.parse_args()
    run_compile_and_audit(
        images_dir=args.images_dir,
        work=args.work_dir,
        out_dir=args.out_dir,
        workers=args.workers,
        keep_work=args.keep_work,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
