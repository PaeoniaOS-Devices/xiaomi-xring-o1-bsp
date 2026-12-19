#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""#12.3 Retail Seal Mechanical Hard Gate (Backdoor Strip, De-alias, Binary Policy & Nested EROFS Xattr).

Fail-closed scanner for either raw EROFS partition image directories (--images-dir)
or unpacked staging trees (--staging-dir). Returns exit code 0 ONLY when ZERO
violations exist across ALL retail-seal invariants:

  1. [R1] Zero init.dijun.phase1_accept.cfg, zero imports referencing phase1_accept
          (including vendor_b:/etc/init.O1_asic.cfg and system_b:/system/etc/init.cfg),
          zero vendor.dijun.run_phase1_accept triggers/DAC grants, zero dijun_phase1_accept* services.
  2. [R2] Zero /vendor/bin/dijun_*_ondevice_test (or anywhere in partition trees, including symlinks),
          zero dijun_phase1_accept_runner, zero retired dijun_selinux_5s_check /
          dijun_enforcing_boot_guard, zero unauthorized param-triggered (cross-file or direct exec)
          or root/caps-privileged test services.
  3. [R3] Zero hw_defaults.para (or any .para / init .cfg setparam) hard-locking
          const.security.developermode.state=true|1 (orthogonal /proc/dsmm/developer contract).
  4. [R4] dijun_core.para MUST exist and strictly set persist.dijun.selinux_phase=2 (no duplicate,
          cross-file, or .cfg setparam override); SELinux policy MUST be present (fail-closed);
          recursive CIL AST MUST contain zero typepermissive, zero dijun typealias/typealiasactual
          (including inside block/optional/in/macro), zero retired dijun_selinux_probe /
          dijun_anco_mounter, and zero non-init/non-kernel unlabeled allow/allowx grants
          (including parenthesized sets); any compiled binary policy.31 / developer_policy MUST
          pass real libsepol-3.10 checks (perm==0, zero retired types, zero aliased domains,
          zero forbidden AV grants, SHA256 parity with system.cil.sha256).
  5. [R5] Nested sidecar_m4_unified.erofs (detected by extension OR EROFS magic inside etc/sidecar/)
          /vendor/bin/dijun_vpu_bridge MUST carry u:object_r:dijun_sidecar_exec:s0 (verified via
          on-disk ErofsOnDiskReader, never dump.erofs alone); all nested EROFS images MUST have
          zero missing, unlabeled, retired, or misaligned executable xattrs and zero symlink evasion.
  6. [R6] All chipset_init shell scripts (direct .cfg services + transitive /vendor/bin/*.sh callees)
          MUST comply with Gate L: zero bare symlinked Toybox applet calls, zero bare/absolute
          restorecon or insmod/modprobe calls, and zero insmod in consumerir_host.cfg.
  7. [R7] chipset_init -> dijun_userauth_data_file minimal Day-0 Enforcing=1 policy coverage
          (8 dir + 4 file relabel/setattr perms) MUST be present in CIL AST and compiled binary
          policies, with zero over-privilege (file:read/write/append/open/unlink strictly denied).
  8. [R8] Active sys_prod/vendor/chip_prod etc/battery/battery_config.json MUST enforce safe
          thermal limits (high <= 600, low >= -200), zero dead hw_power references anywhere,
          SUBSYSTEM=power_supply uevent routing, and /data/service/el0/battery/charger_type.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

def _resolve_workspace(start: Path) -> Path:
    for anc in (start, *start.parents):
        if (anc / "AGENTS.md").is_file() and (anc / "src/xiaomi-dijun-bsp").is_dir():
            return anc
    return start.parents[2]


SCRIPT_DIR = Path(__file__).resolve().parent
OUT_ROOT = SCRIPT_DIR.parent
WORKSPACE = _resolve_workspace(SCRIPT_DIR)
HOME = Path.home()
sys.path.insert(0, str(SCRIPT_DIR))
if not (SCRIPT_DIR / "relabel_and_audit_nested_erofs.py").is_file():
    _fallback_scripts = WORKSPACE / "src/xiaomi-dijun-bsp/bsp/security-codesign/selinux-audit/scripts"
    if _fallback_scripts.is_dir():
        sys.path.insert(0, str(_fallback_scripts))

from relabel_and_audit_nested_erofs import (  # noqa: E402
    DEFAULT_DUMP,
    DEFAULT_FSCK,
    audit_single_nested_erofs,
    safe_rmtree,
)

DEFAULT_R3_IMAGES = WORKSPACE / "local-build/wave-b-build-20261206/images"
DEFAULT_WORK = WORKSPACE / ".build_tmp/mod12-23-work/retail_gate_work"
SEPOL_INC = HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/libsepol-3.10/include"
LIBSEPOL_A = HOME / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/libsepol-3.10/src/libsepol.a"

SELINUX_POLICY_MAGIC = 0xF97CFF8C
EROFS_MAGIC = 0xE0F5E1E2

RETIRED_ALIAS_NAMES = (
    "vendor_modprobe",
    "dijun_wlan_init",
    "dijun_fod_bridge",
    "dijun_anco_mounter",
    "dijun_init_sh",
    "dijun_oobe_seeder",
)

RETIRED_ABSENT_TYPES = (
    "dijun_selinux_probe",
    "dijun_selinux_probe_exec",
    "dijun_anco_mounter",
    "dijun_anco_mounter_exec",
)

DEALIASED_HOST_PAIRS: tuple[tuple[str, str], ...] = (
    ("dijun_wlan_init", "dijun_bt_bridge"),
    ("dijun_fod_bridge", "dijun_oled_guard"),
    ("dijun_init_sh", "chipset_init"),
    ("dijun_oobe_seeder", "dijun_sidecar_init"),
    ("vendor_modprobe", "modem_driver"),
)

FORBIDDEN_TEST_BIN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^dijun_.*_ondevice_test(?:\..+)?$"),
    re.compile(r"^dijun_phase1_accept_runner(?:\..+)?$"),
    re.compile(r"^dijun_selinux_5s_check$"),
    re.compile(r"^dijun_enforcing_boot_guard$"),
)

# Normalized regex catching const.security.developermode.state = true / "true" / 1 (handles # and ; comments)
DEVELOPERMODE_HARDLOCK_RE = re.compile(
    r"^\s*const\.security\.developermode\.state\s*=\s*[\"']?\s*(true|1)\s*[\"']?\s*(?:[#;].*)?$",
    re.IGNORECASE,
)

SELINUX_PHASE_KV_RE = re.compile(
    r"^\s*persist\.dijun\.selinux_phase\s*=\s*[\"']?\s*([^\s\"'#;]+)\s*[\"']?\s*(?:[#;].*)?$"
)

CFG_SETPARAM_PHASE_RE = re.compile(
    r"^\s*setparam\s+persist\.dijun\.selinux_phase\s+([^\s\"']+)",
    re.IGNORECASE,
)

CFG_SETPARAM_DEVMODE_RE = re.compile(
    r"^\s*setparam\s+const\.security\.developermode\.state\s+[\"']?(true|1)[\"']?(?:\s|$)",
    re.IGNORECASE,
)

DANGEROUS_ESCALATION_CAPS = {
    "SETUID",
    "SETGID",
    "SYS_PTRACE",
    "SYS_CHROOT",
    "SYS_ADMIN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "SYS_MODULE",
}

# Stock donor Huawei AOCO aliases strictly in system_b/.../system_common.cil (NOT vendor_b!)
STOCK_DONOR_AOCO_ALIASES = {
    "aoco_rs_data_file",
    "aoco_jankservice",
    "aoco_device_monitor",
    "aoco_powerprofile",
    "aoco_goldeneye",
    "aoco_cameradaemon_exec",
    "aoco_cameradaemon",
}

UNLABELED_EXEMPT_SOURCES = {"init", "init_40", "kernel", "kernel_40"}
# Stock Huawei vendor_common.cil baseline rules on system_basic_hap_40 unlabeled socket
STOCK_VENDOR_UNLABELED_EXACT = {
    "(allow system_basic_hap_40 unlabeled_40 (socket (read)))",
    "(allow system_basic_hap_40 unlabeled_40 (socket (write)))",
}

SUSPICIOUS_ROOT_TEST_TOKENS = ("phase1_accept", "ondevice_test", "test_runner", "accept_runner", "selinux_probe")

# R6: Toybox symlink applets in OHOS /system/bin/* -> toybox (calling bare triggers system_bin_file:lnk_file read)
GATE_L_TOYBOX_SYMLINK_APPLETS = frozenset({
    "basename", "cat", "chmod", "chown", "cmp", "cp", "cut", "date", "dd",
    "dirname", "env", "find", "fstrim", "grep", "head", "hexdump", "id",
    "ln", "ls", "mkdir", "mkfifo", "mknod", "mkswap", "mktemp", "mount",
    "mv", "od", "printf", "ps", "readlink", "realpath", "rm", "rmdir",
    "sed", "seq", "sleep", "sort", "stat", "strings", "swapoff", "swapon",
    "sync", "tail", "tee", "touch", "tr", "truncate", "uname", "uniq",
    "usleep", "wc", "which", "xargs", "xxd",
})
GATE_L_FORBIDDEN_RESTORECON = frozenset({"restorecon"})
GATE_L_FORBIDDEN_INSMOD = frozenset({"insmod", "modprobe"})

# R7: Minimal 2-rule chipset_init -> dijun_userauth_data_file Day-0 Enforcing=1 contract
R7_USERAUTH_REQUIRED_DIR_PERMS = frozenset({
    "create", "getattr", "open", "read", "relabelfrom", "relabelto", "search", "setattr",
})
R7_USERAUTH_REQUIRED_FILE_PERMS = frozenset({
    "getattr", "relabelfrom", "relabelto", "setattr",
})
R7_USERAUTH_FORBIDDEN_FILE_PERMS = frozenset({
    "append", "create", "execute", "open", "read", "rename", "unlink", "write",
})

# R8: Battery config safety invariants (#10B 60 C thermal shutdown + zero hw_power dead paths)
R8_BATTERY_TEMP_HIGH_MAX = 600
R8_BATTERY_TEMP_LOW_MIN = -200
R8_BATTERY_CHARGER_TYPE_PATH = "/data/service/el0/battery/charger_type"

BINPOL_INSPECTOR_C = r"""
/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sepol/policydb/policydb.h>
#include <sepol/policydb/avtab.h>
#include <sepol/policydb/ebitmap.h>
#include <sepol/policydb/symtab.h>

static int av_allowed(policydb_t *db, const char *sc, const char *tc, const char *cls, const char *perm) {
    type_datum_t *sd = hashtab_search(db->p_types.table, (hashtab_key_t)sc);
    type_datum_t *td = hashtab_search(db->p_types.table, (hashtab_key_t)tc);
    class_datum_t *cd = hashtab_search(db->p_classes.table, (hashtab_key_t)cls);
    if (!sd || !td || !cd) return 0;
    perm_datum_t *pd = hashtab_search(cd->permissions.table, (hashtab_key_t)perm);
    if (!pd && cd->comdatum) pd = hashtab_search(cd->comdatum->permissions.table, (hashtab_key_t)perm);
    if (!pd) return 0;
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
    if (policydb_read(&db, &pf, 0) != 0) {
        printf("ERR_READ\n");
        fclose(fp);
        return 5;
    }
    fclose(fp);
    unsigned long perm_cnt = 0;
    ebitmap_node_t *pn;
    unsigned int pi;
    ebitmap_for_each_positive_bit(&db.permissive_map, pn, pi) { perm_cnt++; }
    printf("META vers=%u mls=%d hu=%u perm=%lu types=%u\n",
           db.policyvers, db.mls, db.handle_unknown, perm_cnt, db.p_types.nprim);

    const char *retired[] = {
        "dijun_selinux_probe", "dijun_selinux_probe_exec",
        "dijun_anco_mounter", "dijun_anco_mounter_exec", NULL
    };
    for (int i = 0; retired[i]; ++i) {
        if (hashtab_search(db.p_types.table, (hashtab_key_t)retired[i]) != NULL) {
            printf("RETIRED_PRESENT %s\n", retired[i]);
        }
    }
    const char *pairs[][2] = {
        {"dijun_wlan_init", "dijun_bt_bridge"},
        {"dijun_fod_bridge", "dijun_oled_guard"},
        {"dijun_init_sh", "chipset_init"},
        {"dijun_oobe_seeder", "dijun_sidecar_init"},
        {"vendor_modprobe", "modem_driver"},
        {NULL, NULL}
    };
    for (int i = 0; pairs[i][0]; ++i) {
        type_datum_t *d1 = hashtab_search(db.p_types.table, (hashtab_key_t)pairs[i][0]);
        type_datum_t *d2 = hashtab_search(db.p_types.table, (hashtab_key_t)pairs[i][1]);
        if (d1 && d2 && d1->s.value == d2->s.value) {
            printf("ALIASED_PAIR %s %s\n", pairs[i][0], pairs[i][1]);
        }
    }
    const char *forb[][4] = {
        {"dijun_init_sh", "sh_exec", "file", "execute"},
        {"dijun_init_sh", "sh_exec", "file", "execute_no_trans"},
        {"dijun_init_sh", "unlabeled", "dir", "relabelfrom"},
        {"dijun_sidecar_init", "unlabeled", "dir", "mounton"},
        {"dijun_sidecar_bridge", "unlabeled", "file", "read"},
        {"dijun_anco_container", "unlabeled", "file", "read"},
        {"dijun_vfs_share_mounter", "unlabeled", "file", "read"},
        {"dijun_wlan_init", "dijun_wlan_init", "capability", "net_admin"},
        {"composer_host", "composer_host", "capability", "dac_override"},
        {"composer_host", "composer_host", "capability", "dac_read_search"},
        {"audio_host", "audio_host", "capability", "dac_override"},
        {NULL, NULL, NULL, NULL}
    };
    for (int i = 0; forb[i][0]; ++i) {
        if (av_allowed(&db, forb[i][0], forb[i][1], forb[i][2], forb[i][3])) {
            printf("FORBIDDEN_AV %s %s %s %s\n", forb[i][0], forb[i][1], forb[i][2], forb[i][3]);
        }
    }
    if (hashtab_search(db.p_types.table, (hashtab_key_t)"dijun_userauth_data_file") != NULL) {
        const char *ua_dir[] = {
            "create", "getattr", "open", "read", "relabelfrom", "relabelto", "search", "setattr", NULL
        };
        const char *ua_file[] = {
            "getattr", "relabelfrom", "relabelto", "setattr", NULL
        };
        const char *ua_over[] = {
            "append", "create", "execute", "open", "read", "rename", "unlink", "write", NULL
        };
        for (int i = 0; ua_dir[i]; ++i) {
            if (!av_allowed(&db, "chipset_init", "dijun_userauth_data_file", "dir", ua_dir[i])) {
                printf("USERAUTH_MISSING dir %s\n", ua_dir[i]);
            }
        }
        for (int i = 0; ua_file[i]; ++i) {
            if (!av_allowed(&db, "chipset_init", "dijun_userauth_data_file", "file", ua_file[i])) {
                printf("USERAUTH_MISSING file %s\n", ua_file[i]);
            }
        }
        for (int i = 0; ua_over[i]; ++i) {
            if (av_allowed(&db, "chipset_init", "dijun_userauth_data_file", "file", ua_over[i])) {
                printf("USERAUTH_OVERPRIV file %s\n", ua_over[i]);
            }
        }
    }
    for (int ai = 2; ai < argc; ++ai) {
        type_datum_t *td = hashtab_search(db.p_types.table, (hashtab_key_t)argv[ai]);
        if (!td || td->flavor != TYPE_TYPE) {
            printf("UNKNOWN_SECON_TYPE %s\n", argv[ai]);
        }
    }
    policydb_destroy(&db);
    return 0;
}
"""

_CACHED_BINPOL_INSPECTOR: Path | None = None


def _get_binpol_inspector(work_hint: Path | None = None) -> Path | None:
    global _CACHED_BINPOL_INSPECTOR
    if _CACHED_BINPOL_INSPECTOR is not None and _CACHED_BINPOL_INSPECTOR.is_file():
        return _CACHED_BINPOL_INSPECTOR
    if not (SEPOL_INC.is_dir() and LIBSEPOL_A.is_file()):
        return None
    cache_dir = work_hint or (WORKSPACE / ".build_tmp/mod12-23-work/gate_binpol_helper")
    cache_dir.mkdir(parents=True, exist_ok=True)
    src = cache_dir / "gate_binpol_inspect_v3.c"
    exe = cache_dir / "gate_binpol_inspect_v3"
    if not exe.is_file():
        src.write_text(BINPOL_INSPECTOR_C, encoding="utf-8")
        r = subprocess.run(
            ["gcc", "-O2", "-Wall", "-Wextra", f"-I{SEPOL_INC}", str(src), str(LIBSEPOL_A), "-o", str(exe)],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            return None
    _CACHED_BINPOL_INSPECTOR = exe
    return exe


@dataclass
class GateViolation:
    rule_id: str
    category: str
    path: str
    detail: str


def _strip_json_comments_and_trailing_commas(text: str) -> str:
    """Strip C/C++ style comments & trailing commas so OHOS cJSON quirks do not evade parsing."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    cleaned = re.sub(r",(\s*[}\]])", r"\1", cleaned)
    return cleaned


def _parse_json_lenient(text: str) -> dict[str, Any] | None:
    for candidate in (text, _strip_json_comments_and_trailing_commas(text)):
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    return None


def _uid_is_root(raw_uid: Any) -> bool:
    if raw_uid is None:
        return True
    if isinstance(raw_uid, int):
        return raw_uid == 0
    if isinstance(raw_uid, list):
        return any(_uid_is_root(x) for x in raw_uid)
    s = str(raw_uid).strip().lower()
    return s in ("root", "0", "")


def _is_suspicious_test_blob(blob: str, spath: str) -> bool:
    return (
        any(tok in blob for tok in SUSPICIOUS_ROOT_TEST_TOKENS)
        or re.search(r"(?:^|[_/-])(test|accept|selftest|probe)(?:$|[_/-])", blob) is not None
        or "/data/local/tmp/" in spath
    )


def _check_cfg_files(root: Path, violations: list[GateViolation], stats: dict[str, int]) -> dict[str, list[str]]:
    cfg_files = sorted(root.rglob("*.cfg"))
    stats["cfg_files_scanned"] = len(cfg_files)
    managed_secon_types: dict[str, list[str]] = {}

    # Pass 1: Scan raw text, imports, cmds (setparam/exec), and build GLOBAL cross-file param_started_svcs map
    parsed_cfgs: list[tuple[str, dict[str, Any]]] = []
    global_param_started_svcs: dict[str, list[str]] = {}

    for cfg in cfg_files:
        if cfg.is_dir():
            continue
        rel = cfg.relative_to(root).as_posix()
        base = cfg.name
        txt = cfg.read_text(encoding="utf-8", errors="replace")

        # 1a. Presence of init.dijun.phase1_accept.cfg (or obfuscated copy containing phase1_accept)
        if "phase1_accept" in base.lower():
            violations.append(GateViolation(
                "R1_PHASE1_ACCEPT_CFG_PRESENT",
                "backdoor_cfg",
                rel,
                f"Forbidden Phase-1 privileged acceptance cfg present: {base}",
            ))

        # 1b. Raw text check for phase1_accept imports/triggers/services (beats malformed JSON)
        if re.search(r"phase1_accept|run_phase1_accept", txt, re.IGNORECASE):
            violations.append(GateViolation(
                "R1_PHASE1_ACCEPT_REFERENCE",
                "backdoor_cfg",
                rel,
                "Config references phase1_accept / run_phase1_accept (import, trigger, or service).",
            ))

        # 1c. Raw text check for ondevice_test binaries invoked from any cfg
        if re.search(r"dijun_[A-Za-z0-9_]*_ondevice_test|dijun_phase1_accept_runner", txt):
            violations.append(GateViolation(
                "R2_CFG_INVOKES_ONDEVICE_TEST",
                "backdoor_cfg",
                rel,
                "Config invokes forbidden ondevice_test or phase1_accept_runner binary.",
            ))

        data = _parse_json_lenient(txt)
        if data is None:
            continue
        parsed_cfgs.append((rel, data))

        for imp in data.get("import", []) or []:
            if isinstance(imp, str) and "phase1_accept" in imp.lower():
                violations.append(GateViolation(
                    "R1_PHASE1_ACCEPT_IMPORT",
                    "backdoor_cfg",
                    rel,
                    f"Forbidden import of phase1_accept cfg: {imp}",
                ))

        for job in data.get("jobs", []) or []:
            if not isinstance(job, dict):
                continue
            jname = str(job.get("name", ""))
            jcond = str(job.get("condition", ""))
            is_param_job = jname.startswith("param:") or bool(jcond)
            for cmd in job.get("cmds", []) or []:
                if not isinstance(cmd, str):
                    continue
                # Detect cfg setparam tampering with selinux_phase or developermode!
                m_sp = CFG_SETPARAM_PHASE_RE.match(cmd)
                if m_sp and m_sp.group(1) != "2":
                    violations.append(GateViolation(
                        "R4_CFG_SETPARAM_SELINUX_PHASE",
                        "selinux_phase",
                        rel,
                        f"Init cfg overrides persist.dijun.selinux_phase via setparam: {cmd!r}",
                    ))
                if CFG_SETPARAM_DEVMODE_RE.match(cmd):
                    violations.append(GateViolation(
                        "R3_CFG_SETPARAM_DEVELOPERMODE",
                        "retail_param",
                        rel,
                        f"Init cfg hard-locks developermode=true via setparam: {cmd!r}",
                    ))

                if is_param_job:
                    m_st = re.match(r"^\s*(?:start|restart|reset)\s+([A-Za-z0-9_.-]+)(?:\s|$)", cmd)
                    if m_st:
                        global_param_started_svcs.setdefault(m_st.group(1), []).append(f"{rel}:{jcond or jname}")
                    m_ex = re.match(r"^\s*(?:exec|syncexec)\s+(.+)$", cmd)
                    if m_ex:
                        ex_arg = m_ex.group(1).strip()
                        if _is_suspicious_test_blob(ex_arg.lower(), ex_arg):
                            violations.append(GateViolation(
                                "R2_CFG_PARAM_EXEC_BACKDOOR",
                                "backdoor_service",
                                rel,
                                f"Param-triggered job {jcond or jname!r} executes suspicious command directly: {cmd!r}",
                            ))

    # Pass 2: Evaluate ALL services against the GLOBAL cross-file param trigger map
    for rel, data in parsed_cfgs:
        for svc in data.get("services", []) or []:
            if not isinstance(svc, dict):
                continue
            sname = str(svc.get("name", ""))
            raw_uid = svc.get("uid", "")
            uid = str(raw_uid)
            spath = " ".join(str(x) for x in (svc.get("path", []) or []))
            secon = str(svc.get("secon", ""))
            caps = [str(c) for c in (svc.get("caps", []) or [])]

            if "dijun_selinux_probe" in secon or "dijun_anco_mounter" in secon:
                violations.append(GateViolation(
                    "R4_RETIRED_SELINUX_PROBE_SECON",
                    "selinux_hygiene",
                    rel,
                    f"Service {sname} still uses retired domain {secon}",
                ))

            # Collect all dijun/BSP-managed service secon domain types for cross-check against binary policy.31
            cfg_base = os.path.basename(rel).lower()
            is_managed_cfg = (
                cfg_base.startswith("init.dijun.")
                or cfg_base in ("uwb_host.cfg", "wiseplay_host.cfg")
                or sname.startswith(("dijun_", "xring_"))
                or ":dijun_" in secon
                or ":vendor_modprobe:" in secon
            )
            if is_managed_cfg and secon:
                m_sec = re.match(r"^u:r:([A-Za-z0-9_]+):s0$", secon.strip())
                if m_sec:
                    managed_secon_types.setdefault(m_sec.group(1), []).append(f"{rel}:{sname}")

            is_root = _uid_is_root(raw_uid)
            has_esc_caps = any(c in DANGEROUS_ESCALATION_CAPS for c in caps)
            triggers = global_param_started_svcs.get(sname, [])
            blob = f"{sname} {spath}".lower()
            is_suspicious_test = _is_suspicious_test_blob(blob, spath)

            if (is_root or has_esc_caps) and triggers and is_suspicious_test:
                violations.append(GateViolation(
                    "R2_UNAUTHORIZED_ROOT_PARAM_TEST_SERVICE",
                    "backdoor_service",
                    rel,
                    f"Param-triggered privileged test service {sname!r} (uid={uid or 'root'}, triggers={triggers}, path={spath!r}, caps={caps})",
                ))
            elif (is_root or has_esc_caps) and is_suspicious_test:
                violations.append(GateViolation(
                    "R2_PRIVILEGED_ROOT_TEST_SERVICE",
                    "backdoor_service",
                    rel,
                    f"Privileged test service {sname!r} (uid={uid or 'root'}, path={spath!r}, caps={caps})",
                ))
    return managed_secon_types


def _check_binaries_and_file_contexts(root: Path, violations: list[GateViolation], stats: dict[str, int]) -> None:
    bin_hits = 0
    for p in sorted(root.rglob("*")):
        if p.is_dir():
            continue
        base = p.name
        rel = p.relative_to(root).as_posix()
        if any(rx.match(base) for rx in FORBIDDEN_TEST_BIN_PATTERNS):
            bin_hits += 1
            violations.append(GateViolation(
                "R2_ONDEVICE_TEST_BINARY_PRESENT",
                "backdoor_binary",
                rel,
                f"Forbidden test/backdoor binary present in retail tree: {base}",
            ))
    stats["forbidden_binary_hits"] = bin_hits

    fc_files = [p for p in sorted(root.rglob("*file_contexts*")) if p.is_file()]
    stats["file_contexts_scanned"] = len(fc_files)
    for fc in fc_files:
        rel = fc.relative_to(root).as_posix()
        for lineno, raw in enumerate(fc.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            if "dijun_selinux_probe" in ln or "dijun_anco_mounter" in ln:
                violations.append(GateViolation(
                    "R4_FC_RETIRED_SELINUX_PROBE",
                    "selinux_hygiene",
                    f"{rel}:{lineno}",
                    f"Retired SELinux type entry in file_contexts: {ln}",
                ))
            if re.search(r"dijun_[A-Za-z0-9_]*_ondevice_test|dijun_phase1_accept_runner", ln):
                violations.append(GateViolation(
                    "R2_FC_ONDEVICE_TEST_ENTRY",
                    "backdoor_binary",
                    f"{rel}:{lineno}",
                    f"Forbidden ondevice_test/phase1_accept_runner file_contexts entry: {ln}",
                ))


def _check_para_files(root: Path, violations: list[GateViolation], stats: dict[str, int]) -> None:
    para_files = [p for p in sorted(root.rglob("*.para")) if p.is_file()]
    dac_files = [p for p in sorted(root.rglob("*.para.dac")) if p.is_file()]
    stats["para_files_scanned"] = len(para_files)

    dijun_core_found = False
    global_phase_defs: list[tuple[str, int, str]] = []
    for pf in para_files:
        rel = pf.relative_to(root).as_posix()
        txt = pf.read_text(encoding="utf-8", errors="replace")
        lines = txt.splitlines()

        for lineno, raw in enumerate(lines, 1):
            if DEVELOPERMODE_HARDLOCK_RE.match(raw):
                violations.append(GateViolation(
                    "R3_HW_DEFAULTS_HARDLOCK_DEVELOPERMODE",
                    "retail_param",
                    f"{rel}:{lineno}",
                    f"Hard-locked developermode=true breaks retail /proc/dsmm/developer orthogonality: {raw.strip()}",
                ))
            m_ph = SELINUX_PHASE_KV_RE.match(raw)
            if m_ph:
                global_phase_defs.append((rel, lineno, m_ph.group(1)))

        if pf.name == "dijun_core.para":
            dijun_core_found = True
            phase_vals = [(ln, val) for r, ln, val in global_phase_defs if r == rel]
            if not phase_vals:
                violations.append(GateViolation(
                    "R4_SELINUX_PHASE_MISSING",
                    "selinux_phase",
                    rel,
                    "dijun_core.para is missing persist.dijun.selinux_phase=2",
                ))
            elif len(phase_vals) > 1:
                violations.append(GateViolation(
                    "R4_SELINUX_PHASE_DUPLICATE",
                    "selinux_phase",
                    rel,
                    f"Duplicate persist.dijun.selinux_phase keys in dijun_core.para: {phase_vals}",
                ))
            elif phase_vals[0][1] != "2":
                violations.append(GateViolation(
                    "R4_SELINUX_PHASE_NOT_2",
                    "selinux_phase",
                    f"{rel}:{phase_vals[0][0]}",
                    f"Retail seal requires persist.dijun.selinux_phase=2, got {phase_vals[0][1]!r}",
                ))

    non_core_phase = [(r, ln, v) for r, ln, v in global_phase_defs if os.path.basename(r) != "dijun_core.para"]
    for r, ln, v in non_core_phase:
        violations.append(GateViolation(
            "R4_SELINUX_PHASE_CROSSFILE_OVERRIDE",
            "selinux_phase",
            f"{r}:{ln}",
            f"Unauthorized cross-file persist.dijun.selinux_phase={v!r} outside dijun_core.para",
        ))

    if not dijun_core_found:
        violations.append(GateViolation(
            "R4_DIJUN_CORE_PARA_MISSING",
            "selinux_phase",
            "vendor_b/etc/param/dijun_core.para",
            "Mandatory dijun_core.para not found in scanned tree",
        ))

    for df in dac_files:
        rel = df.relative_to(root).as_posix()
        for lineno, raw in enumerate(df.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            if "run_phase1_accept" in ln:
                violations.append(GateViolation(
                    "R1_PHASE1_ACCEPT_PARAM_DAC",
                    "backdoor_cfg",
                    f"{rel}:{lineno}",
                    f"Forbidden phase1_accept parameter DAC permission still present: {ln}",
                ))


CIL_TOKEN_RE = re.compile(r';[^\n]*|"[^"\\]*(?:\\.[^"\\]*)*"|\(|\)|\n|[^\s();"]+')


def _parse_cil_sexprs(text: str) -> list[tuple[int, list[Any]]]:
    """True recursive CIL S-expression AST parser (C-speed regex lexer; immune to block/optional/in/multiline/set evasion)."""
    stack: list[tuple[int, list[Any]]] = []
    top_nodes: list[tuple[int, list[Any]]] = []
    lineno = 1
    for m in CIL_TOKEN_RE.finditer(text):
        tok = m.group(0)
        if tok == "\n":
            lineno += 1
        elif tok[0] == ";":
            continue
        elif tok == "(":
            stack.append((lineno, []))
        elif tok == ")":
            if stack:
                node = stack.pop()
                if stack:
                    stack[-1][1].append(node)
                else:
                    top_nodes.append(node)
        else:
            if stack:
                stack[-1][1].append(tok)
            if tok[0] == '"' and "\n" in tok:
                lineno += tok.count("\n")
    return top_nodes


def _flatten_atoms(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, tuple) and len(node) == 2 and isinstance(node[1], list):
        out: list[str] = []
        for child in node[1]:
            out.extend(_flatten_atoms(child))
        return out
    return []


def _format_sexpr(node: Any) -> str:
    if isinstance(node, str):
        return node
    if isinstance(node, tuple) and len(node) == 2 and isinstance(node[1], list):
        return "(" + " ".join(_format_sexpr(c) for c in node[1]) + ")"
    return str(node)


def _is_genuine_stock_system_common(rel_posix: str) -> bool:
    """Only recognize genuine system partition system_common.cil; reject vendor_b spoofing!"""
    low = rel_posix.lower()
    if not low.endswith("/system_common.cil") and low != "system_common.cil":
        return False
    if "vendor" in low:
        return False
    return ("system_b/" in low or "system_a/" in low or low.startswith("system/etc/selinux/") or low == "system_common.cil")


def _walk_cil_node(
    node: tuple[int, list[Any]],
    rel: str,
    is_stock_system_common: bool,
    violations: list[GateViolation],
    r7_state: dict[str, Any] | None = None,
) -> None:
    lineno, elems = node
    if not elems:
        return
    head = elems[0] if isinstance(elems[0], str) else ""

    if head in ("block", "optional", "in", "macro", "booleanif", "tunableif", "true", "false"):
        for child in elems[1:]:
            if isinstance(child, tuple):
                _walk_cil_node(child, rel, is_stock_system_common, violations, r7_state=r7_state)
        return

    norm_expr = _format_sexpr(node)
    atoms = _flatten_atoms(node)

    # R7: Track dijun_userauth_data_file declaration & chipset_init -> dijun_userauth_data_file grants
    if r7_state is not None:
        if head == "type" and len(elems) >= 2 and elems[1] == "dijun_userauth_data_file":
            r7_state["userauth_declared"] = True
        if head == "allow" and len(elems) >= 4:
            src_atoms = _flatten_atoms(elems[1])
            tgt_atoms = _flatten_atoms(elems[2])
            if any(s in ("chipset_init", "chipset_init_40") for s in src_atoms) and any(
                t in ("dijun_userauth_data_file", "dijun_userauth_data_file_40") for t in tgt_atoms
            ):
                r7_state["userauth_declared"] = True
                cp = elems[3]
                if isinstance(cp, tuple) and len(cp[1]) >= 2 and isinstance(cp[1][0], str):
                    cls_name = cp[1][0]
                    perms = _flatten_atoms(cp[1][1])
                    if cls_name == "dir":
                        r7_state["dir_perms"].update(perms)
                    elif cls_name == "file":
                        r7_state["file_perms"].update(perms)
                        over = sorted(set(perms) & R7_USERAUTH_FORBIDDEN_FILE_PERMS)
                        if over:
                            violations.append(GateViolation(
                                "R7_CIL_USERAUTH_CHIPSET_INIT_OVERPRIV",
                                "selinux_userauth",
                                f"{rel}:{lineno}",
                                f"chipset_init granted over-privileged file perm(s) {over!r} on dijun_userauth_data_file: {norm_expr}",
                            ))

    # 4a. typepermissive strictly forbidden in Phase-2 retail seal
    if head == "typepermissive":
        violations.append(GateViolation(
            "R4_CIL_TYPEPERMISSIVE_PRESENT",
            "selinux_hygiene",
            f"{rel}:{lineno}",
            f"Forbidden permissive domain in retail policy: {norm_expr}",
        ))

    # 4b. Retired dijun_selinux_probe / dijun_anco_mounter strictly forbidden anywhere in active AST
    if any("dijun_selinux_probe" in t for t in atoms):
        violations.append(GateViolation(
            "R4_CIL_RETIRED_SELINUX_PROBE",
            "selinux_hygiene",
            f"{rel}:{lineno}",
            f"Retired dijun_selinux_probe residual CIL statement: {norm_expr}",
        ))
    if any("dijun_anco_mounter" in t for t in atoms):
        violations.append(GateViolation(
            "R4_CIL_RETIRED_ALIAS_TYPE",
            "selinux_hygiene",
            f"{rel}:{lineno}",
            f"Retired dijun_anco_mounter residual CIL statement: {norm_expr}",
        ))

    # 4c. Legacy typealias / typealiasactual (allow ONLY stock donor aoco_* in genuine system_common.cil)
    if head in ("typealias", "typealiasactual") and len(elems) >= 2 and isinstance(elems[1], str):
        al_name = elems[1]
        if not (is_stock_system_common and al_name in STOCK_DONOR_AOCO_ALIASES):
            violations.append(GateViolation(
                "R4_CIL_LEGACY_TYPEALIAS_PRESENT",
                "selinux_hygiene",
                f"{rel}:{lineno}",
                f"Legacy typealias/typealiasactual alias must be de-aliased: {norm_expr}",
            ))

    # 4d. Non-exempt unlabeled allow / allowx rules (handles bare atoms AND parenthesized sets!)
    if head in ("allow", "allowx") and len(elems) >= 3 and not is_stock_system_common:
        src_atoms = _flatten_atoms(elems[1])
        tgt_atoms = _flatten_atoms(elems[2])
        if any(t in ("unlabeled", "unlabeled_40") for t in tgt_atoms):
            non_exempt_srcs = [s for s in src_atoms if s not in UNLABELED_EXEMPT_SOURCES]
            if non_exempt_srcs and norm_expr not in STOCK_VENDOR_UNLABELED_EXACT:
                violations.append(GateViolation(
                    "R4_CIL_UNAUTHORIZED_UNLABELED_ALLOW",
                    "selinux_hygiene",
                    f"{rel}:{lineno}",
                    f"Non-exempt domain(s) {non_exempt_srcs!r} granted access to unlabeled: {norm_expr}",
                ))

    # Still recurse into any nested statement lists (defensive)
    for child in elems[1:]:
        if isinstance(child, tuple) and child[1] and isinstance(child[1][0], str):
            sub_head = child[1][0]
            if sub_head in ("typepermissive", "typealias", "typealiasactual", "allow", "allowx", "block", "optional", "in"):
                _walk_cil_node(child, rel, is_stock_system_common, violations, r7_state=r7_state)


def _check_selinux_cils(root: Path, violations: list[GateViolation], stats: dict[str, int]) -> None:
    cil_files = [p for p in sorted(root.rglob("*.cil")) if p.is_file()]
    stats["cil_files_scanned"] = len(cil_files)

    r7_state: dict[str, Any] = {
        "userauth_declared": False,
        "dir_perms": set(),
        "file_perms": set(),
    }
    for cf in cil_files:
        rel = cf.relative_to(root).as_posix()
        is_stock_system_common = _is_genuine_stock_system_common(rel)
        txt = cf.read_text(encoding="utf-8", errors="replace")
        for top_node in _parse_cil_sexprs(txt):
            _walk_cil_node(top_node, rel, is_stock_system_common, violations, r7_state=r7_state)

    if r7_state["userauth_declared"]:
        miss_dir = sorted(R7_USERAUTH_REQUIRED_DIR_PERMS - r7_state["dir_perms"])
        miss_file = sorted(R7_USERAUTH_REQUIRED_FILE_PERMS - r7_state["file_perms"])
        if miss_dir or miss_file:
            violations.append(GateViolation(
                "R7_CIL_USERAUTH_CHIPSET_INIT_MISSING",
                "selinux_userauth",
                "selinux/cil",
                f"chipset_init -> dijun_userauth_data_file missing CIL perm(s): dir={miss_dir} file={miss_file}",
            ))

    # Check system.cil.sha256 vs prebuild_sepolicy.system.cil.sha256 parity when both exist
    sys_sha_files = {p.name: p.read_text(encoding="utf-8", errors="replace").strip() for p in root.rglob("*.cil.sha256") if p.is_file()}
    for base_name, pre_name in (
        ("system.cil.sha256", "prebuild_sepolicy.system.cil.sha256"),
        ("system_developer.cil.sha256", "prebuild_sepolicy.system_developer.cil.sha256"),
    ):
        if base_name in sys_sha_files and pre_name in sys_sha_files:
            if sys_sha_files[base_name] != sys_sha_files[pre_name]:
                violations.append(GateViolation(
                    "R4_PREBUILD_SHA256_MISMATCH",
                    "selinux_hygiene",
                    pre_name,
                    f"{pre_name} ({sys_sha_files[pre_name][:16]}) != {base_name} ({sys_sha_files[base_name][:16]})",
                ))


def _is_selinux_binary_policy(path: Path) -> bool:
    try:
        if not path.is_file() or path.stat().st_size < 32:
            return False
        with path.open("rb") as f:
            hdr = f.read(4)
        return len(hdr) == 4 and struct.unpack("<I", hdr)[0] == SELINUX_POLICY_MAGIC
    except OSError:
        return False


def _check_binary_policies(
    root: Path,
    violations: list[GateViolation],
    stats: dict[str, int],
    managed_secon_types: dict[str, list[str]] | None = None,
) -> None:
    """Inspect ALL compiled SELinux binary policies (policy.31 / developer_policy) via real libsepol-3.10."""
    pol_candidates: list[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        if (
            p.name.startswith("policy.31")
            or p.name.startswith("developer_policy")
            or "prebuild_sepolicy" in p.parts
        ):
            if _is_selinux_binary_policy(p):
                pol_candidates.append(p)
    stats["binary_policies_scanned"] = len(pol_candidates)
    if not pol_candidates:
        return

    inspector = _get_binpol_inspector()
    for pol in pol_candidates:
        rel = pol.relative_to(root).as_posix()
        if inspector is None:
            violations.append(GateViolation(
                "R4_BINARY_POLICY_UNVERIFIABLE",
                "selinux_hygiene",
                rel,
                "Compiled SELinux binary policy present but libsepol-3.10 inspector unavailable (fail-closed).",
            ))
            continue
        secon_args = sorted(managed_secon_types.keys()) if managed_secon_types else []
        r = subprocess.run([str(inspector), str(pol), *secon_args], capture_output=True, text=True)
        if r.returncode != 0:
            violations.append(GateViolation(
                "R4_BINARY_POLICY_CORRUPT",
                "selinux_hygiene",
                rel,
                f"libsepol-3.10 failed to read compiled policy (rc={r.returncode})",
            ))
            continue
        for ln in r.stdout.splitlines():
            toks = ln.split()
            if not toks:
                continue
            if toks[0] == "META":
                kv = dict(t.split("=", 1) for t in toks[1:] if "=" in t)
                if int(kv.get("perm", "0")) != 0:
                    violations.append(GateViolation(
                        "R4_BINARY_POLICY_PERMISSIVE",
                        "selinux_hygiene",
                        rel,
                        f"Compiled policy contains {kv['perm']} permissive domain(s)",
                    ))
            elif toks[0] == "RETIRED_PRESENT" and len(toks) >= 2:
                violations.append(GateViolation(
                    "R4_BINARY_POLICY_RETIRED_TYPE",
                    "selinux_hygiene",
                    rel,
                    f"Compiled policy still defines retired type {toks[1]!r}",
                ))
            elif toks[0] == "ALIASED_PAIR" and len(toks) >= 3:
                violations.append(GateViolation(
                    "R4_BINARY_POLICY_ALIASED_DOMAIN",
                    "selinux_hygiene",
                    rel,
                    f"Compiled policy still aliases {toks[1]!r} == {toks[2]!r}",
                ))
            elif toks[0] == "FORBIDDEN_AV" and len(toks) >= 5:
                violations.append(GateViolation(
                    "R4_BINARY_POLICY_FORBIDDEN_AV",
                    "selinux_hygiene",
                    rel,
                    f"Compiled policy allows forbidden rule {toks[1]} -> {toks[2]} : {toks[3]} {{{toks[4]}}}",
                ))
            elif toks[0] == "UNKNOWN_SECON_TYPE" and len(toks) >= 2:
                refs = (managed_secon_types or {}).get(toks[1], [])
                violations.append(GateViolation(
                    "R4_CFG_SECON_UNKNOWN_IN_POLICY",
                    "selinux_hygiene",
                    rel,
                    f"Init cfg service secon domain {toks[1]!r} does not exist in compiled policy (refs={refs[:5]})",
                ))
            elif toks[0] == "USERAUTH_MISSING" and len(toks) >= 3:
                violations.append(GateViolation(
                    "R7_BINPOL_USERAUTH_CHIPSET_INIT_MISSING",
                    "selinux_userauth",
                    rel,
                    f"Compiled policy missing required chipset_init -> dijun_userauth_data_file:{toks[1]}({toks[2]})",
                ))
            elif toks[0] == "USERAUTH_OVERPRIV" and len(toks) >= 3:
                violations.append(GateViolation(
                    "R7_BINPOL_USERAUTH_CHIPSET_INIT_OVERPRIV",
                    "selinux_userauth",
                    rel,
                    f"Compiled policy grants over-privileged chipset_init -> dijun_userauth_data_file:{toks[1]}({toks[2]})",
                ))


def _has_erofs_magic(path: Path) -> bool:
    try:
        if not path.is_file() or path.stat().st_size < 1152:
            return False
        with path.open("rb") as f:
            f.seek(1024)
            hdr = f.read(4)
        return len(hdr) == 4 and struct.unpack("<I", hdr)[0] == EROFS_MAGIC
    except OSError:
        return False


def _check_nested_erofs(
    root: Path,
    violations: list[GateViolation],
    stats: dict[str, int],
    *,
    strict_all_nested_xattr: bool = True,
    dump_erofs: Path = DEFAULT_DUMP,
    fsck_erofs: Path = DEFAULT_FSCK,
) -> list[dict[str, Any]]:
    nested_imgs: list[Path] = []
    seen_paths: set[Path] = set()

    # 1) Catch ALL *.erofs anywhere + ALL symlinks under **/etc/sidecar/** + ANY file with EROFS magic under **/etc/sidecar/**!
    for p in sorted(root.rglob("*")):
        rel_posix = p.relative_to(root).as_posix()
        in_sidecar_dir = ("/etc/sidecar/" in ("/" + rel_posix))
        is_erofs_ext = p.name.endswith(".erofs")
        if p.is_symlink() and (is_erofs_ext or in_sidecar_dir):
            violations.append(GateViolation(
                "R5_NESTED_EROFS_SYMLINK_EVASION",
                "nested_erofs",
                rel_posix,
                f"Symlinked nested EROFS forbidden (evasion risk): {p.name} -> {os.readlink(p)}",
            ))
            continue
        if not p.is_file():
            continue
        if is_erofs_ext:
            nested_imgs.append(p)
            seen_paths.add(p)
        elif in_sidecar_dir and _has_erofs_magic(p):
            violations.append(GateViolation(
                "R5_NESTED_EROFS_NONSTANDARD_EXT",
                "nested_erofs",
                rel_posix,
                f"Renamed EROFS image under etc/sidecar/ detected by magic 0xE0F5E1E2: {p.name}",
            ))
            nested_imgs.append(p)
            seen_paths.add(p)

    stats["nested_erofs_scanned"] = len(nested_imgs)
    nested_reports: list[dict[str, Any]] = []

    for img in nested_imgs:
        rel = img.relative_to(root).as_posix()
        arch_name = "sidecar_m4_unified.erofs" if img.name.startswith("sidecar_m4_unified") else img.name
        rep = audit_single_nested_erofs(img, archive_name=arch_name, dump_erofs=dump_erofs, fsck_erofs=fsck_erofs)
        nested_reports.append({"rel_path": rel, **rep})

        if not rep["fsck_erofs_pass"]:
            violations.append(GateViolation(
                "R5_NESTED_EROFS_FSCK_FAILED",
                "nested_erofs",
                rel,
                f"fsck.erofs failed on nested archive {img.name}",
            ))

        if arch_name == "sidecar_m4_unified.erofs" or rep["vpu_bridge_selinux_ctx"] is not None:
            vctx = rep["vpu_bridge_selinux_ctx"]
            if vctx != "u:object_r:dijun_sidecar_exec:s0":
                violations.append(GateViolation(
                    "R5_SIDECAR_VPU_BRIDGE_MISLABELED",
                    "nested_erofs",
                    f"{rel}:/vendor/bin/dijun_vpu_bridge",
                    f"Expected u:object_r:dijun_sidecar_exec:s0, got {vctx!r}",
                ))
            if rep["exec_misaligned_count"] > 0:
                violations.append(GateViolation(
                    "R5_SIDECAR_EXEC_MISALIGNED",
                    "nested_erofs",
                    rel,
                    f"{rep['exec_misaligned_count']} misaligned executables inside {img.name}: {rep['exec_misaligned'][:5]}",
                ))

        if rep["unlabeled_count"] > 0:
            violations.append(GateViolation(
                "R5_NESTED_EROFS_UNLABELED",
                "nested_erofs",
                rel,
                f"{rep['unlabeled_count']} unlabeled inodes in {img.name}",
            ))

        if rep.get("retired_label_count", 0) > 0:
            violations.append(GateViolation(
                "R5_NESTED_EROFS_RETIRED_LABEL",
                "nested_erofs",
                rel,
                f"{rep['retired_label_count']} retired-domain inodes in {img.name}: {rep.get('retired_labels', [])[:5]}",
            ))

        if strict_all_nested_xattr and rep["xattr_missing_count"] > 0:
            violations.append(GateViolation(
                "R5_NESTED_EROFS_MISSING_XATTR",
                "nested_erofs",
                rel,
                f"{rep['xattr_missing_count']}/{rep['total_inodes']} inodes missing security.selinux xattr in {img.name}",
            ))

    return nested_reports


def _strip_sh_comment_outside_quotes(line: str) -> str:
    out: list[str] = []
    in_sq = False
    in_dq = False
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            out.append(ch)
            out.append(line[i + 1])
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            out.append(ch)
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            out.append(ch)
            i += 1
            continue
        if ch == "#" and not in_sq and not in_dq:
            if i == 0 or line[i - 1] in (" ", "\t", ";", "&", "|", "(", ")"):
                break
        out.append(ch)
        i += 1
    return "".join(out)


def _split_sh_segments_outside_quotes(code: str) -> list[str]:
    """Split a shell line into simple command segments while respecting single/double quotes and $(...)."""
    segs: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            buf.append(ch)
            buf.append(code[i + 1])
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
            i += 1
            continue
        if not in_sq and ch == "$" and i + 1 < n and code[i + 1] == "(":
            if i + 2 < n and code[i + 2] == "(":
                buf.append("$((")
                i += 3
                continue
            segs.append("".join(buf))
            buf = []
            i += 2
            continue
        if not in_sq and ch == "`":
            segs.append("".join(buf))
            buf = []
            i += 1
            continue
        if not in_sq and not in_dq:
            if code[i : i + 2] in ("&&", "||", ";;"):
                segs.append("".join(buf))
                buf = []
                i += 2
                continue
            if ch in (";", "|", "(", ")", "{", "}"):
                segs.append("".join(buf))
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    if buf:
        segs.append("".join(buf))
    return segs


def _join_sh_continuations(raw_lines: list[str]) -> list[tuple[int, str]]:
    """Merge physical backslash-newline continuations outside heredocs while preserving start line numbers."""
    merged: list[tuple[int, str]] = []
    in_heredoc: str | None = None
    idx = 0
    n = len(raw_lines)
    while idx < n:
        ln = raw_lines[idx]
        start_no = idx + 1
        if in_heredoc is not None:
            merged.append((start_no, ln))
            if ln.strip() == in_heredoc:
                in_heredoc = None
            idx += 1
            continue
        buf = ln
        while True:
            # Count trailing backslashes; odd count means physical line continuation
            bs = 0
            k = len(buf) - 1
            while k >= 0 and buf[k] == "\\":
                bs += 1
                k -= 1
            if bs % 2 == 1 and idx + 1 < n:
                idx += 1
                buf = buf[:-1] + raw_lines[idx]
            else:
                break
        merged.append((start_no, buf))
        code_no_cmt = _strip_sh_comment_outside_quotes(buf).strip()
        m_hd = re.search(r"<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?", code_no_cmt)
        if m_hd:
            in_heredoc = m_hd.group(1)
        idx += 1
    return merged


def _tokenize_sh_segment(seg: str) -> list[str]:
    """Quote- and escape-aware shell word tokenizer (keeps VAR='a b' intact as one token)."""
    toks: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    i, n = 0, len(seg)
    while i < n:
        ch = seg[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            buf.append(ch)
            buf.append(seg[i + 1])
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
            i += 1
            continue
        if not in_sq and not in_dq and ch in (" ", "\t"):
            if buf:
                toks.append("".join(buf))
                buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        toks.append("".join(buf))
    return toks


def _unquote_sh_word(tok: str) -> str:
    """Remove matching outer/inline shell quotes and unquote escaped chars outside single quotes."""
    out: list[str] = []
    in_sq = False
    in_dq = False
    i, n = 0, len(tok)
    while i < n:
        ch = tok[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            out.append(tok[i + 1])
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_case_arm_prefix_safe(code: str) -> str:
    """Strip 'pat1|pat2)' ONLY when ')' is outside quotes and preceded solely by a valid case pattern."""
    in_sq = False
    in_dq = False
    saw_space_outside_pipe = False
    last_nonspace = ""
    i, n = 0, len(code)
    if i < n and code[i] == "(":
        i += 1
    while i < n:
        ch = code[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            last_nonspace = code[i + 1]
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_sq
            i += 1
            continue
        if not in_sq and not in_dq:
            if ch == ")":
                if saw_space_outside_pipe:
                    return code
                return code[i + 1 :].strip()
            if ch in (";", "&", "{", "}", "("):
                return code
            if ch in (" ", "\t"):
                j = i + 1
                while j < n and code[j] in (" ", "\t"):
                    j += 1
                next_ch = code[j] if j < n else ""
                if last_nonspace != "|" and next_ch not in ("|", ")"):
                    saw_space_outside_pipe = True
                i = j
                continue
            last_nonspace = ch
        i += 1
    return code


def _extract_cmd_alias_value(rhs: str) -> str | None:
    """Extract literal or ${X:-val} / ${X:=val} command target from a variable assignment RHS."""
    u = _unquote_sh_word(rhs.strip())
    m_def = re.match(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:?[-=](.+)\}$", u)
    if m_def:
        u = _unquote_sh_word(m_def.group(1).strip())
    if re.match(r"^(?:/[A-Za-z0-9_.-]+)*[A-Za-z0-9_.-]+$", u):
        return u
    return None


def _is_forbidden_or_symlink_cmd(val: str) -> bool:
    bn = os.path.basename(val)
    return (
        bn in GATE_L_FORBIDDEN_RESTORECON
        or bn in GATE_L_FORBIDDEN_INSMOD
        or (bn in GATE_L_TOYBOX_SYMLINK_APPLETS and val != "/system/bin/toybox")
    )


def _scan_single_chipset_init_script(
    script_path: Path,
    rel: str,
    violations: list[GateViolation],
) -> None:
    txt = script_path.read_text(encoding="utf-8", errors="replace")
    raw_lines = txt.splitlines()
    logical_lines = _join_sh_continuations(raw_lines)

    # 1. Identify variables that default to /system/bin/toybox AND variables aliasing forbidden/symlink cmds
    toybox_vars: set[str] = set()
    cmd_alias_vars: dict[str, str] = {}
    for _ln_no, ln in logical_lines:
        s = _strip_sh_comment_outside_quotes(ln).strip()
        m_var = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=.*/system/bin/toybox\b", s)
        if m_var:
            toybox_vars.add(m_var.group(1))
            continue
        for seg in _split_sh_segments_outside_quotes(s):
            toks = _tokenize_sh_segment(seg.strip())
            if not toks:
                continue
            m_asgn = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$", toks[0])
            if m_asgn:
                cand = _extract_cmd_alias_value(m_asgn.group(2))
                if cand and _is_forbidden_or_symlink_cmd(cand):
                    cmd_alias_vars[m_asgn.group(1)] = cand

    # 2. Identify validated toybox dispatch wrappers ONLY:
    #    - Generic dispatcher (e.g. _tb): routes "$@" via /system/bin/toybox (zero bare applets needed)
    #    - Paired single-applet host-fallback wrapper (e.g. run_printf): allows ONLY the exact paired
    #      applet `<cmd> "$@"` when the same function dispatches `"$TB" <cmd> "$@"` on device.
    valid_tb_wrappers: set[str] = set()
    paired_wrapper_line_calls: dict[int, set[tuple[str, tuple[str, ...]]]] = {}
    idx = 0
    while idx < len(logical_lines):
        start_ln, raw_l = logical_lines[idx]
        s = _strip_sh_comment_outside_quotes(raw_l).strip()
        m_fn = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{(.*)$", s)
        if m_fn:
            fn_name = m_fn.group(1)
            depth = s.count("{") - s.count("}")
            body_lines: list[tuple[int, str]] = [(start_ln, s)]
            end_idx = idx
            while depth > 0 and end_idx + 1 < len(logical_lines):
                end_idx += 1
                ln_no, nl = logical_lines[end_idx]
                ns = _strip_sh_comment_outside_quotes(nl)
                depth += ns.count("{") - ns.count("}")
                body_lines.append((ln_no, ns))
            body = "\n".join(b for _, b in body_lines)
            tb_pat_refs = [r"/system/bin/toybox"] + [
                rf'["\']?\$\{{?{re.escape(v)}\}}?["\']?' for v in sorted(toybox_vars)
            ]
            tb_ref_re = "(?:" + "|".join(tb_pat_refs) + ")"
            is_generic_dispatcher = bool(re.search(rf"{tb_ref_re}\s+[\"']?\$@[\"']?", body))
            paired_calls: set[tuple[str, tuple[str, ...]]] = set()
            for _, bl in body_lines:
                for bseg in _split_sh_segments_outside_quotes(bl):
                    btoks = _tokenize_sh_segment(bseg.strip())
                    bi = 0
                    while bi < len(btoks) and _unquote_sh_word(btoks[bi]) in ("if", "elif", "then", "else", "do", "!"):
                        bi += 1
                    if bi + 1 >= len(btoks):
                        continue
                    bhead = btoks[bi]
                    bhead_u = _unquote_sh_word(bhead)
                    if bhead_u == "/system/bin/toybox" or any(
                        bhead in (f"${v}", f'"${v}"', f"${{{v}}}", f'"${{{v}}}"') for v in toybox_vars
                    ):
                        bapp = _unquote_sh_word(btoks[bi + 1])
                        if bapp in GATE_L_TOYBOX_SYMLINK_APPLETS:
                            paired_calls.add((bapp, tuple(btoks[bi + 2 :])))
            if (end_idx - idx + 1) <= 22 and (is_generic_dispatcher or paired_calls):
                valid_tb_wrappers.add(fn_name)
                if paired_calls and re.search(r'(?:=\s*["\']?host["\']?|!\s*-x\b)', body):
                    for ln_no, _ in body_lines:
                        paired_wrapper_line_calls.setdefault(ln_no, set()).update(paired_calls)
            idx = end_idx + 1
        else:
            idx += 1

    # 3. Walk logical lines (skipping comments and heredoc bodies)
    in_heredoc: str | None = None
    in_case_depth = 0
    seen_hits: set[tuple[str, int, str]] = set()

    def _add_hit(rule_id: str, lineno: int, detail: str) -> None:
        key = (rule_id, lineno, detail)
        if key not in seen_hits:
            seen_hits.add(key)
            violations.append(GateViolation(rule_id, "chipset_init_gate_l", f"{rel}:{lineno}", detail))

    def _scan_snippet(snippet: str, lineno: int, orig_code: str, depth: int = 0) -> None:
        if depth > 3:
            return
        for seg in _split_sh_segments_outside_quotes(snippet):
            seg = seg.strip()
            if not seg:
                continue
            toks = _tokenize_sh_segment(seg)
            i = 0
            while i < len(toks):
                t = toks[i]
                t_unq = _unquote_sh_word(t)
                if (
                    re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t)
                    or re.match(r"^\d*[<>]", t)
                    or t_unq in ("if", "elif", "then", "else", "do", "while", "until", "!", "exec", "time")
                ):
                    i += 1
                    continue
                break
            if i >= len(toks):
                continue
            raw_cmd_tok = toks[i]
            cmd = _unquote_sh_word(raw_cmd_tok)
            rest = toks[i + 1 :]

            # Resolve variable indirections: "$RESTORECON_BIN" or "${X:-restorecon}"
            m_var_ref = re.match(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$", cmd)
            if m_var_ref and m_var_ref.group(1) in cmd_alias_vars:
                cmd = cmd_alias_vars[m_var_ref.group(1)]
            else:
                def_cand = _extract_cmd_alias_value(cmd)
                if def_cand and def_cand != cmd:
                    cmd = def_cand

            # Recursive payload audit for eval / sh -c
            if cmd == "eval" and rest:
                payload = " ".join(_unquote_sh_word(r) for r in rest)
                _scan_snippet(payload, lineno, orig_code, depth + 1)
                continue
            if os.path.basename(cmd) in ("sh", "mksh", "ash", "dash", "bash") and rest:
                for ri, rtok in enumerate(rest):
                    if _unquote_sh_word(rtok) == "-c" and ri + 1 < len(rest):
                        payload = _unquote_sh_word(rest[ri + 1])
                        _scan_snippet(payload, lineno, orig_code, depth + 1)
                        break
                continue

            # Check toybox direct invocation or validated wrapper invocation
            is_tb_dispatch = (
                cmd == "/system/bin/toybox"
                or cmd in valid_tb_wrappers
                or any(
                    raw_cmd_tok in (f"${v}", f'"${v}"', f"${{{v}}}", f'"${{{v}}}"')
                    for v in toybox_vars
                )
            )
            if is_tb_dispatch:
                if rest:
                    sub = _unquote_sh_word(rest[0])
                    if sub in GATE_L_FORBIDDEN_RESTORECON:
                        _add_hit("R6_CHIPSET_INIT_BARE_RESTORECON", lineno, f"Forbidden restorecon inside chipset_init script: {orig_code[:120]}")
                    elif sub in GATE_L_FORBIDDEN_INSMOD:
                        _add_hit("R6_CHIPSET_INIT_BARE_INSMOD", lineno, f"Forbidden insmod/modprobe inside chipset_init script: {orig_code[:120]}")
                    elif sub == "xargs":
                        xi = 1
                        while xi < len(rest):
                            xt = _unquote_sh_word(rest[xi])
                            if xt in ("-n", "-P", "-I", "-L", "-s", "-d", "-E"):
                                xi += 2
                                continue
                            if xt.startswith("-"):
                                xi += 1
                                continue
                            _scan_snippet(" ".join(rest[xi:]), lineno, orig_code, depth + 1)
                            break
                continue

            if cmd == "command":
                if rest and _unquote_sh_word(rest[0]) in ("-v", "-V"):
                    continue
                if rest:
                    sub = _unquote_sh_word(rest[0])
                    if sub in GATE_L_FORBIDDEN_RESTORECON:
                        _add_hit("R6_CHIPSET_INIT_BARE_RESTORECON", lineno, f"Forbidden command restorecon: {orig_code[:120]}")
                    elif sub in GATE_L_FORBIDDEN_INSMOD:
                        _add_hit("R6_CHIPSET_INIT_BARE_INSMOD", lineno, f"Forbidden command {sub}: {orig_code[:120]}")
                    elif sub in GATE_L_TOYBOX_SYMLINK_APPLETS:
                        _add_hit("R6_CHIPSET_INIT_BARE_SYMLINK_CMD", lineno, f"Bare 'command {sub}' bypasses /system/bin/toybox: {orig_code[:120]}")
                continue

            # Absolute path command checks
            if cmd.startswith("/"):
                bn = os.path.basename(cmd)
                if bn in GATE_L_FORBIDDEN_RESTORECON:
                    _add_hit("R6_CHIPSET_INIT_BARE_RESTORECON", lineno, f"Forbidden {cmd} in chipset_init script: {orig_code[:120]}")
                elif bn in GATE_L_FORBIDDEN_INSMOD:
                    _add_hit("R6_CHIPSET_INIT_BARE_INSMOD", lineno, f"Forbidden {cmd} in chipset_init script: {orig_code[:120]}")
                elif bn in GATE_L_TOYBOX_SYMLINK_APPLETS and cmd != "/system/bin/toybox":
                    _add_hit("R6_CHIPSET_INIT_BARE_SYMLINK_CMD", lineno, f"Absolute symlink applet {cmd} bypasses /system/bin/toybox: {orig_code[:120]}")
                continue

            if cmd in GATE_L_FORBIDDEN_RESTORECON:
                _add_hit("R6_CHIPSET_INIT_BARE_RESTORECON", lineno, f"Forbidden bare restorecon in chipset_init script: {orig_code[:120]}")
            elif cmd in GATE_L_FORBIDDEN_INSMOD:
                _add_hit("R6_CHIPSET_INIT_BARE_INSMOD", lineno, f"Forbidden bare {cmd} in chipset_init script: {orig_code[:120]}")
            elif cmd in GATE_L_TOYBOX_SYMLINK_APPLETS:
                # Allow ONLY exact paired `<cmd> <args>` fallback matching `"$TB" <cmd> <args>` in a verified host-fallback wrapper
                if (cmd, tuple(rest)) in paired_wrapper_line_calls.get(lineno, ()):
                    continue
                _add_hit("R6_CHIPSET_INIT_BARE_SYMLINK_CMD", lineno, f"Bare symlink applet '{cmd}' in chipset_init script (must route via /system/bin/toybox): {orig_code[:120]}")

    for lineno, raw in logical_lines:
        if in_heredoc is not None:
            if raw.strip() == in_heredoc:
                in_heredoc = None
            continue
        code = _strip_sh_comment_outside_quotes(raw).strip()
        if not code:
            continue
        m_hd = re.search(r"<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?", code)
        if m_hd:
            in_heredoc = m_hd.group(1)

        if re.match(r"^case\b", code):
            in_case_depth += 1
        if re.match(r"^esac\b", code):
            in_case_depth = max(0, in_case_depth - 1)
            continue

        scan_code = code
        if in_case_depth > 0:
            scan_code = _strip_case_arm_prefix_safe(scan_code)
            if not scan_code:
                continue

        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*\(\s*\)\s*\{?\s*$", scan_code):
            continue

        _scan_snippet(scan_code, lineno, code, depth=0)


def _resolve_device_script_path(root: Path, dev_path: str) -> Path | None:
    if dev_path.startswith("/vendor/"):
        rel = dev_path[len("/vendor/"):]
        for pref in ("vendor_b", "vendor_a", "vendor"):
            cand = root / pref / rel
            if cand.is_file():
                return cand
    elif dev_path.startswith("/system/"):
        rel = dev_path[len("/system/"):]
        for pref in ("system_b/system", "system_a/system", "system"):
            cand = root / pref / rel
            if cand.is_file():
                return cand
    return None


def _check_chipset_init_scripts_gate_l(
    root: Path,
    violations: list[GateViolation],
    stats: dict[str, int],
) -> None:
    """R6: Audit all chipset_init shell scripts (direct .cfg + transitive callees) and consumerir_host.cfg insmod."""
    discovered_dev_paths: set[str] = set()
    cfg_files = sorted(root.rglob("*.cfg"))

    for cfg in cfg_files:
        if not cfg.is_file():
            continue
        rel = cfg.relative_to(root).as_posix()
        txt = cfg.read_text(encoding="utf-8", errors="replace")
        data = _parse_json_lenient(txt)
        if data is None:
            continue

        # M4-P0-2: consumerir_host.cfg must never invoke insmod under chipset_init
        if cfg.name == "consumerir_host.cfg":
            for job in data.get("jobs", []) or []:
                if not isinstance(job, dict):
                    continue
                for cmd in job.get("cmds", []) or []:
                    if isinstance(cmd, str) and re.match(r"^\s*insmod\b", cmd):
                        violations.append(GateViolation(
                            "R6_CONSUMERIR_CFG_REDUNDANT_INSMOD",
                            "chipset_init_gate_l",
                            rel,
                            f"Redundant insmod in consumerir_host.cfg triggers chipset_init module_load AVC: {cmd!r}",
                        ))

        is_vendor_cfg = ("vendor" in rel.lower())
        for svc in data.get("services", []) or []:
            if not isinstance(svc, dict):
                continue
            secon = str(svc.get("secon", "")).strip()
            is_chipset_init = (secon == "u:r:chipset_init:s0") or (secon == "" and is_vendor_cfg)
            if not is_chipset_init:
                continue
            path_list = [str(x) for x in (svc.get("path", []) or [])]
            for arg in path_list:
                if arg.endswith(".sh") and (arg.startswith("/vendor/") or arg.startswith("/system/")):
                    discovered_dev_paths.add(arg)

    # Transitive closure: scripts invoked from already-discovered chipset_init scripts
    queue = sorted(discovered_dev_paths)
    visited: set[str] = set()
    scanned = 0
    while queue:
        dp = queue.pop(0)
        if dp in visited:
            continue
        visited.add(dp)
        sp = _resolve_device_script_path(root, dp)
        if sp is None or sp.stat().st_size == 0:
            continue
        scanned += 1
        rel = sp.relative_to(root).as_posix()
        _scan_single_chipset_init_script(sp, rel, violations)
        txt = sp.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"/(?:vendor|system)/bin/[A-Za-z0-9_.-]+\.sh\b", txt):
            callee = m.group(0)
            if callee not in visited:
                queue.append(callee)

    stats["chipset_init_scripts_scanned"] = scanned


def _find_hw_power_refs(obj: Any, path_prefix: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            cur = f"{path_prefix}.{k}" if path_prefix else str(k)
            if isinstance(k, str) and "hw_power" in k.lower():
                hits.append(f"key:{cur}")
            hits.extend(_find_hw_power_refs(v, cur))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(_find_hw_power_refs(item, f"{path_prefix}[{idx}]"))
    elif isinstance(obj, str):
        if "hw_power" in obj.lower():
            hits.append(f"val:{path_prefix}={obj!r}")
    return hits


def _check_battery_config_safety(
    root: Path,
    violations: list[GateViolation],
    stats: dict[str, int],
) -> None:
    """R8: Verify active sys_prod/vendor/chip_prod battery_config.json thermal ceiling (<=600) & zero hw_power."""
    bat_files: list[Path] = []
    for p in sorted(root.rglob("battery_config.json")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        low = rel.lower()
        # Audit active override partitions (sys_prod, vendor, chip_prod, cust, preload);
        # ignore lowest-priority stock system_b/system/etc/battery/battery_config.json fallback.
        if low.startswith(("system_b/", "system_a/", "system/")):
            continue
        bat_files.append(p)

    stats["battery_configs_scanned"] = len(bat_files)
    for bf in bat_files:
        rel = bf.relative_to(root).as_posix()
        txt = bf.read_text(encoding="utf-8", errors="replace")
        try:
            doc = json.loads(txt)
        except Exception as exc:
            violations.append(GateViolation(
                "R8_BATTERY_CONFIG_INVALID_JSON",
                "battery_safety",
                rel,
                f"battery_config.json is not valid JSON: {exc}",
            ))
            continue
        if not isinstance(doc, dict):
            violations.append(GateViolation(
                "R8_BATTERY_CONFIG_INVALID_JSON",
                "battery_safety",
                rel,
                "battery_config.json root must be a JSON object",
            ))
            continue

        temp = doc.get("temperature")
        if not isinstance(temp, dict):
            violations.append(GateViolation(
                "R8_BATTERY_TEMP_HIGH_UNSAFE",
                "battery_safety",
                rel,
                "battery_config.json missing 'temperature' object",
            ))
        else:
            high = temp.get("high")
            low_t = temp.get("low")
            if isinstance(high, bool) or not isinstance(high, (int, float)) or high > R8_BATTERY_TEMP_HIGH_MAX:
                violations.append(GateViolation(
                    "R8_BATTERY_TEMP_HIGH_UNSAFE",
                    "battery_safety",
                    rel,
                    f"Unsafe thermal shutdown ceiling temperature.high={high!r} (must be <= {R8_BATTERY_TEMP_HIGH_MAX})",
                ))
            if isinstance(low_t, bool) or not isinstance(low_t, (int, float)) or low_t < R8_BATTERY_TEMP_LOW_MIN:
                violations.append(GateViolation(
                    "R8_BATTERY_TEMP_LOW_UNSAFE",
                    "battery_safety",
                    rel,
                    f"Unsafe low-temp shutdown floor temperature.low={low_t!r} (must be >= {R8_BATTERY_TEMP_LOW_MIN})",
                ))
            elif isinstance(high, (int, float)) and not isinstance(high, bool) and low_t >= high:
                violations.append(GateViolation(
                    "R8_BATTERY_TEMP_LOW_UNSAFE",
                    "battery_safety",
                    rel,
                    f"Invalid temperature range low={low_t!r} >= high={high!r}",
                ))

        hw_hits = _find_hw_power_refs(doc)
        if hw_hits:
            violations.append(GateViolation(
                "R8_BATTERY_DEAD_HW_POWER_REF",
                "battery_safety",
                rel,
                f"Dead Huawei hw_power reference(s) present: {hw_hits[:6]}",
            ))

        uevent = doc.get("uevent")
        if not isinstance(uevent, dict) or "SUBSYSTEM=power_supply" not in uevent:
            violations.append(GateViolation(
                "R8_BATTERY_MISSING_POWER_SUPPLY_UEVENT",
                "battery_safety",
                rel,
                "battery_config.json uevent missing SUBSYSTEM=power_supply",
            ))

        charger = doc.get("charger")
        ctype_path = (
            charger.get("type", {}).get("path")
            if isinstance(charger, dict) and isinstance(charger.get("type"), dict)
            else None
        )
        if ctype_path != R8_BATTERY_CHARGER_TYPE_PATH:
            violations.append(GateViolation(
                "R8_BATTERY_CHARGER_TYPE_UNSAFE",
                "battery_safety",
                rel,
                f"battery_config.json charger.type.path={ctype_path!r} (expected {R8_BATTERY_CHARGER_TYPE_PATH!r})",
            ))


def scan_staging_tree(
    staging_root: Path,
    *,
    strict_all_nested_xattr: bool = True,
    dump_erofs: Path = DEFAULT_DUMP,
    fsck_erofs: Path = DEFAULT_FSCK,
) -> dict[str, Any]:
    """Scan an unpacked staging directory (containing system_b/ and vendor_b/) against all #12.3 + M4 Q0-A gates."""
    t0 = time.time()
    violations: list[GateViolation] = []
    stats: dict[str, int] = {}

    managed_secon_types = _check_cfg_files(staging_root, violations, stats)
    _check_binaries_and_file_contexts(staging_root, violations, stats)
    _check_para_files(staging_root, violations, stats)
    _check_selinux_cils(staging_root, violations, stats)
    _check_binary_policies(staging_root, violations, stats, managed_secon_types=managed_secon_types)

    # Fail-closed: retail seal tree MUST contain SELinux CIL or binary policy
    if stats.get("cil_files_scanned", 0) == 0 and stats.get("binary_policies_scanned", 0) == 0:
        violations.append(GateViolation(
            "R4_SELINUX_POLICY_MISSING",
            "selinux_hygiene",
            str(staging_root.name),
            "Zero SELinux CIL or binary policy files found in scanned tree (fail-closed).",
        ))

    nested_reports = _check_nested_erofs(
        staging_root,
        violations,
        stats,
        strict_all_nested_xattr=strict_all_nested_xattr,
        dump_erofs=dump_erofs,
        fsck_erofs=fsck_erofs,
    )
    _check_chipset_init_scripts_gate_l(staging_root, violations, stats)
    _check_battery_config_safety(staging_root, violations, stats)

    by_rule: dict[str, int] = {}
    for v in violations:
        by_rule[v.rule_id] = by_rule.get(v.rule_id, 0) + 1

    return {
        "schema_version": "mod12p3-retail-seal-gate-v3",
        "target": str(staging_root),
        "gate_pass": (len(violations) == 0),
        "violation_count": len(violations),
        "violations_by_rule": dict(sorted(by_rule.items())),
        "stats": stats,
        "nested_erofs_reports": nested_reports,
        "violations": [asdict(v) for v in violations],
        "elapsed_sec": round(time.time() - t0, 2),
    }


def _try_extract_erofs_path(fsck_erofs: Path, img: Path, inner_p: str, dst: Path, *, required: bool) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if required:
        dst.mkdir(parents=True, exist_ok=True) if not inner_p.endswith(".cfg") else None
    r = subprocess.run(
        [str(fsck_erofs), f"--extract={dst}", f"--path={inner_p}", "--overwrite", str(img)],
        capture_output=True, text=True,
    )
    if required and r.returncode != 0:
        raise RuntimeError(f"fsck.erofs extract failed for {img.name}:{inner_p}: {r.stderr}")


def extract_images_for_scan(
    images_dir: Path,
    scratch: Path,
    *,
    fsck_erofs: Path = DEFAULT_FSCK,
    dump_erofs: Path = DEFAULT_DUMP,
) -> Path:
    """Read-only targeted extraction from system_b, vendor_b, and optional sys_prod_b/chip_prod_b into scratch."""
    sb = images_dir / "system_b.img"
    vb = images_dir / "vendor_b.img"
    if not sb.is_file() or not vb.is_file():
        raise FileNotFoundError(f"Missing system_b.img or vendor_b.img in {images_dir}")

    stage = scratch / "extracted_stage"
    if stage.exists():
        safe_rmtree(stage)

    required_extractions = [
        (sb, "/system/etc/selinux", stage / "system_b/system/etc/selinux"),
        (sb, "/system/etc/init", stage / "system_b/system/etc/init"),
        (sb, "/system/etc/param", stage / "system_b/system/etc/param"),
        (sb, "/system/variant/phone", stage / "system_b/system/variant/phone"),
        (vb, "/etc/selinux", stage / "vendor_b/etc/selinux"),
        (vb, "/etc/init", stage / "vendor_b/etc/init"),
        (vb, "/etc/param", stage / "vendor_b/etc/param"),
        (vb, "/etc/sidecar", stage / "vendor_b/etc/sidecar"),
    ]
    for img, inner_p, dst in required_extractions:
        _try_extract_erofs_path(fsck_erofs, img, inner_p, dst, required=True)

    # Top-level init entrypoints that can import /vendor/etc/init/*.cfg + battery safety configs (R8)!
    optional_extractions = [
        (vb, "/etc/init.O1_asic.cfg", stage / "vendor_b/etc/init.O1_asic.cfg"),
        (vb, "/etc/init.O1_asic.usb.cfg", stage / "vendor_b/etc/init.O1_asic.usb.cfg"),
        (vb, "/etc/battery", stage / "vendor_b/etc/battery"),
        (sb, "/system/etc/init.cfg", stage / "system_b/system/etc/init.cfg"),
    ]
    # Also scan optional sibling partitions if present in images_dir
    for extra_name in ("sys_prod_b", "chip_prod_b", "cust_b", "preload_b"):
        eimg = images_dir / f"{extra_name}.img"
        if eimg.is_file():
            for ep in ("/etc/init", "/etc/param", "/etc/selinux", "/etc/battery"):
                optional_extractions.append((eimg, ep, stage / extra_name / ep.lstrip("/")))

    for img, inner_p, dst in optional_extractions:
        _try_extract_erofs_path(fsck_erofs, img, inner_p, dst, required=False)

    # Materialize /vendor/bin & /system/bin listings; extract real contents of regular *.sh scripts for R6 Gate L!
    for img, dir_p, dst_dir in [
        (vb, "/bin", stage / "vendor_b/bin"),
        (sb, "/system/bin", stage / "system_b/system/bin"),
    ]:
        dst_dir.mkdir(parents=True, exist_ok=True)
        out = subprocess.check_output([str(dump_erofs), "--ls", f"--path={dir_p}", str(img)], text=True)
        in_t = False
        for ln in out.splitlines():
            if ln.strip().startswith("NID ") and "FILENAME" in ln:
                in_t = True
                continue
            if not in_t or not ln.strip():
                continue
            m = re.match(r"^\s*\d+\s+(1|7)\s+(.+)$", ln)
            if m and m.group(2) not in (".", ".."):
                ftype, fname = m.group(1), m.group(2)
                dst_f = dst_dir / fname
                if ftype == "1" and fname.endswith(".sh") and dir_p == "/bin":
                    cat_r = subprocess.run(
                        [str(dump_erofs), "--cat", f"--path={dir_p}/{fname}", str(img)],
                        capture_output=True,
                    )
                    dst_f.write_bytes(cat_r.stdout if cat_r.returncode == 0 else b"")
                else:
                    dst_f.write_bytes(b"")
    return stage


def scan_images_dir(
    images_dir: Path,
    work_dir: Path = DEFAULT_WORK,
    *,
    strict_all_nested_xattr: bool = True,
    keep_work: bool = False,
) -> dict[str, Any]:
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        stage = extract_images_for_scan(images_dir, work_dir)
        rep = scan_staging_tree(stage, strict_all_nested_xattr=strict_all_nested_xattr)
        rep["target"] = str(images_dir.relative_to(WORKSPACE)) if images_dir.is_relative_to(WORKSPACE) else str(images_dir)
        return rep
    finally:
        if not keep_work and work_dir.exists():
            allowed = (WORKSPACE / ".build_tmp").resolve()
            if work_dir.resolve().is_relative_to(allowed):
                safe_rmtree(work_dir)


def main() -> int:
    ap = argparse.ArgumentParser(description="#12.3 Retail Seal Mechanical Hard Gate")
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--images-dir", type=Path, help="Read-only EROFS images directory (system_b.img + vendor_b.img + optional partitions)")
    grp.add_argument("--staging-dir", type=Path, help="Unpacked staging tree containing system_b/ and vendor_b/")
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK)
    ap.add_argument("--json-out", type=Path, default=None)
    ap.add_argument("--allow-other-nested-missing-xattr", action="store_true", help="Only enforce sidecar_m4_unified.erofs xattr")
    args = ap.parse_args()

    strict_nested = not args.allow_other_nested_missing_xattr
    if args.images_dir is not None:
        rep = scan_images_dir(args.images_dir, args.work_dir, strict_all_nested_xattr=strict_nested)
    else:
        rep = scan_staging_tree(args.staging_dir, strict_all_nested_xattr=strict_nested)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(rep, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    status = "PASS" if rep["gate_pass"] else "FAIL"
    print(f"RETAIL_SEAL_GATE={status} violations={rep['violation_count']} by_rule={rep['violations_by_rule']} elapsed={rep['elapsed_sec']}s")
    return 0 if rep["gate_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
