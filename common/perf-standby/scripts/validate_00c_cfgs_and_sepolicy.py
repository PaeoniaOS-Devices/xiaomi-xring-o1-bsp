#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Gate 1 & Gate 2 Offline Validator for #00-C startup_init .cfg, ueventd & SELinux."""

import json
import os
import re
import sys
from collections import Counter

from pathlib import Path

_SCRIPT_REPO_ROOT = str(Path(__file__).resolve().parents[3])
WT_ROOT = os.environ.get("DIJUN_00C_REPO_ROOT", _SCRIPT_REPO_ROOT)
PROD_ROOT = "${PAEONIA_WORKSPACE:-${UNIOHOS_WORKSPACE:-.}}/local-build/w49h-00c-clean-boot-cfg-20261130"
BT_DIR = os.path.join(PROD_ROOT, ".build_tmp")
OUT_DIR = os.path.join(PROD_ROOT, "out")
OVL_DIR = os.path.join(OUT_DIR, "super_overlay")
CFG00C_DIR = os.path.join(WT_ROOT, "bsp/perf-standby/configs/00c")
R10_DIR = os.path.join(BT_DIR, "r10_extract")

# Exact verified factory UFS GPT partition names on dijun (gpt.img LUN0..LUN3):
# note sdd has protect_f and protect_s (NEVER MediaTek protect1/protect2!).
DIJUN_VERIFIED_GPT_BYNAME = {
    "persist", "nvdata", "nvcfg", "protect_f", "protect_s", "proinfo",
    "misc", "userdata", "metadata", "super", "frp", "boot_a", "boot_b",
    "init_boot_a", "init_boot_b", "vendor_boot_a", "vendor_boot_b",
    "recovery_a", "recovery_b", "vbmeta_a", "vbmeta_b",
}

# Exact constants from OpenHarmony startup_init:
#   services/init/include/init_cmds.h: MAX_CMD_NAME_LEN=32, MAX_CMD_CONTENT_LEN=256, MAX_CMD_CNT_IN_ONE_JOB=200
#   services/init/standard/init_cmdexecutor.c: MAX_CMD_ARGC=10
MAX_CMD_CONTENT_LEN = 256
MAX_CMD_CNT_IN_ONE_JOB = 200
MAX_CMD_ARGC = 10

VALID_TOP_KEYS = {"import", "jobs", "services", "parallel"}
VALID_JOB_KEYS = {"name", "condition", "cmds"}
VALID_SERVICE_KEYS = {
    "name",
    "path",
    "uid",
    "gid",
    "caps",
    "once",
    "importance",
    "critical",
    "disabled",
    "console",
    "notify-state",
    "module-update",
    "writepid",
    "d-caps",
    "permission",
    "permission_acls",
    "kernel_permission",
    "apl",
    "cpucore",
    "env",
    "period",
    "sandbox",
    "ondemand",
    "setuid",
    "start-mode",
    "end-mode",
    "jobs",
    "cgroup",
    "secon",
    "socket",
    "file",
    "bootevents",
    "subservices",
    "ioprio",
    "oom_score_adj",
    "saspawn",
}

# Exact capability names from startup_init/services/init/init_capability.c
VALID_CAP_NAMES = {
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "KILL",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "LINUX_IMMUTABLE",
    "NET_BIND_SERVICE",
    "NET_BROADCAST",
    "NET_ADMIN",
    "NET_RAW",
    "IPC_LOCK",
    "IPC_OWNER",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_CHROOT",
    "SYS_PTRACE",
    "SYS_PACCT",
    "SYS_ADMIN",
    "SYS_BOOT",
    "SYS_NICE",
    "SYS_RESOURCE",
    "SYS_TIME",
    "SYS_TTY_CONFIG",
    "MKNOD",
    "LEASE",
    "AUDIT_WRITE",
    "AUDIT_CONTROL",
    "SETFCAP",
    "MAC_OVERRIDE",
    "MAC_ADMIN",
    "SYSLOG",
    "WAKE_ALARM",
    "BLOCK_SUSPEND",
    "AUDIT_READ",
    "PERFMON",
}

# Exact command prefixes from init_common_cmds.c & standard/init_cmds.c (+ OHOS standard plugins)
VALID_CMD_VERBS = {
    "start",
    "stop",
    "reset",
    "termservice",
    "mkdir",
    "chmod",
    "chown",
    "mount",
    "umount",
    "mount_fstab",
    "umount_fstab",
    "mount_one_fstab",
    "remove_dm_device",
    "export",
    "rm",
    "rmdir",
    "write",
    "copy",
    "symlink",
    "trigger",
    "insmod",
    "setparam",
    "load_persist_params",
    "load_private_persist_params",
    "load_param",
    "load_access_token_id",
    "ifup",
    "restorecon",
    "stopAllServices",
    "sync",
    "timer_start",
    "timer_stop",
    "init_global_key",
    "init_main_user",
    "mkswap",
    "swapon",
    "mksandbox",
    "stop_feed_highdog",
    "syncexec",
    "exec",
    "mknode",
    "makedev",
    "reboot",
    "setrlimit",
    "sleep",
    "wait",
    "hostname",
    "domainname",
    "bootchart",
    "domain_verify",
    "ohsetprop",
}


def load_json_strict(path: str):
    raw = open(path, "r", encoding="utf-8").read()
    assert "\u00b7" not in raw, f"Forbidden U+00B7 in {path}"

    def no_dup_pairs(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key '{k}' in {path}")
            obj[k] = v
        return obj

    return json.loads(raw, object_pairs_hook=no_dup_pairs)


def load_ug_maps():
    uids = {"root": 0}
    gids = {"root": 0}
    for rel_p, target in [
        ("system_b/system/etc/passwd", uids),
        ("vendor_b/etc/passwd", uids),
        ("system_b/system/etc/group", gids),
        ("vendor_b/etc/group", gids),
    ]:
        p = os.path.join(R10_DIR, rel_p)
        if not os.path.exists(p):
            continue
        for line in open(p, "r", encoding="utf-8", errors="ignore"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) >= 3 and parts[2].isdigit():
                target[parts[0]] = int(parts[2])
    return uids, gids


def valid_ug(val, table: dict) -> bool:
    if isinstance(val, int) and not isinstance(val, bool):
        return val >= 0
    if isinstance(val, str):
        if val.isdigit():
            return True
        return val in table
    return False


def collect_cil_types_and_aliases():
    types = set()
    aliases = {}
    cil_paths = [
        os.path.join(R10_DIR, "system_b/system/etc/selinux/system.cil"),
        os.path.join(R10_DIR, "system_b/system/etc/selinux/system_common.cil"),
        os.path.join(R10_DIR, "vendor_b/etc/selinux/public.cil"),
        os.path.join(R10_DIR, "vendor_b/etc/selinux/public_common.cil"),
        os.path.join(R10_DIR, "vendor_b/etc/selinux/vendor.cil"),
        os.path.join(OVL_DIR, "vendor_b/etc/selinux/vendor_common.cil"),
    ]
    re_type = re.compile(r"\(\s*type\s+([A-Za-z0-9_.-]+)\s*\)")
    re_alias = re.compile(r"\(\s*typealiasactual\s+([A-Za-z0-9_.-]+)\s+([A-Za-z0-9_.-]+)\s*\)")
    for cp in cil_paths:
        txt = open(cp, "r", encoding="utf-8", errors="ignore").read()
        for m in re_type.finditer(txt):
            types.add(m.group(1))
        for m in re_alias.finditer(txt):
            aliases[m.group(1)] = m.group(2)
    return types, aliases


def load_merged_file_contexts():
    fc_rules = []
    for fc_path in [
        os.path.join(OVL_DIR, "system_b/system/etc/selinux/targeted/contexts/file_contexts"),
        os.path.join(OVL_DIR, "vendor_b/etc/selinux/targeted/contexts/file_contexts"),
    ]:
        for raw in open(fc_path, "r", encoding="utf-8"):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            cols = line.split()
            if len(cols) == 2:
                pat, ctx = cols[0], cols[1]
                ftype = None
            elif len(cols) >= 3 and cols[1].startswith("-"):
                pat, ftype, ctx = cols[0], cols[1], cols[2]
            else:
                continue
            try:
                rx = re.compile("^" + pat + "$")
            except re.error as exc:
                raise RuntimeError(f"Invalid regex in {fc_path}: {pat}: {exc}") from exc
            fc_rules.append((pat, ftype, ctx, rx))
    return fc_rules


def match_file_context(dev_path: str, is_dir: bool, fc_rules):
    matched = None
    for _pat, ftype, ctx, rx in fc_rules:
        if ftype == "-d" and not is_dir:
            continue
        if ftype in ("-f", "--") and is_dir:
            continue
        if rx.match(dev_path):
            matched = ctx
    return matched


def validate_cfg_file(path: str, uids: dict, gids: dict, cil_types: set, cil_aliases: dict, strict_00c: bool, max_job_cmds: int, errors: list):
    try:
        data = load_json_strict(path)
    except Exception as exc:
        errors.append(f"{path}: JSON parse error: {exc}")
        return []

    if not isinstance(data, dict):
        errors.append(f"{path}: root is not JSON object")
        return []

    for k in data:
        if k not in VALID_TOP_KEYS:
            errors.append(f"{path}: unknown top-level key '{k}'")

    if "import" in data:
        if not isinstance(data["import"], list) or not all(isinstance(x, str) and x.startswith("/") for x in data["import"]):
            errors.append(f"{path}: invalid 'import' list")

    started_svcs = set()
    stopped_svcs = set()
    for j_idx, job in enumerate(data.get("jobs", [])):
        if not isinstance(job, dict):
            errors.append(f"{path}: job[{j_idx}] not object")
            continue
        for k in job:
            if k not in VALID_JOB_KEYS:
                errors.append(f"{path}: job[{j_idx}] unknown key '{k}'")
        jname = job.get("name")
        if not isinstance(jname, str) or not jname:
            errors.append(f"{path}: job[{j_idx}] missing string 'name'")
        cmds = job.get("cmds", [])
        if not isinstance(cmds, list):
            errors.append(f"{path}: job '{jname}' cmds not list")
            continue
        if len(cmds) > max_job_cmds:
            errors.append(f"{path}: job '{jname}' cmds count {len(cmds)} > {max_job_cmds}")

        for raw_cmd in cmds:
            if not isinstance(raw_cmd, str):
                errors.append(f"{path}: job '{jname}' non-string cmd")
                continue
            s = raw_cmd.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split(" ")
            verb = parts[0]
            if strict_00c:
                if verb not in VALID_CMD_VERBS:
                    errors.append(f"{path}: job '{jname}' unsupported verb '{verb}' in '{raw_cmd}'")
                arg_str = s[len(verb):].lstrip(" ")
                if len(arg_str) >= MAX_CMD_CONTENT_LEN:
                    errors.append(f"{path}: job '{jname}' cmd arg len {len(arg_str)} >= {MAX_CMD_CONTENT_LEN}: {raw_cmd}")
                # GetCmdArg splits non-empty tokens separated by space up to MAX_CMD_ARGC
                arg_tokens = [t for t in arg_str.split(" ") if t != ""]
                if len(arg_tokens) > MAX_CMD_ARGC:
                    errors.append(f"{path}: job '{jname}' argc {len(arg_tokens)} > {MAX_CMD_ARGC}: {raw_cmd}")
                for bad_tok in ("&&", "||", ";", ">", "<", "$(", "`", "*"):
                    if bad_tok in s:
                        errors.append(f"{path}: job '{jname}' shell metachar '{bad_tok}' in cmd: {raw_cmd}")
                if "|" in s and verb != "timer_start":
                    errors.append(f"{path}: job '{jname}' pipe '|' in cmd: {raw_cmd}")
                if "UDC none" in s:
                    errors.append(f"{path}: job '{jname}' forbidden Linux 6.18 'UDC none': {raw_cmd}")
                if verb == "start" and arg_tokens:
                    started_svcs.add(arg_tokens[0])
                if verb == "stop" and arg_tokens:
                    stopped_svcs.add(arg_tokens[0])
                if verb == "chown" and len(arg_tokens) == 3:
                    if not valid_ug(arg_tokens[0], uids):
                        errors.append(f"{path}: job '{jname}' unknown chown uid '{arg_tokens[0]}'")
                    if not valid_ug(arg_tokens[1], gids):
                        errors.append(f"{path}: job '{jname}' unknown chown gid '{arg_tokens[1]}'")
                if verb == "mkdir" and len(arg_tokens) >= 4:
                    mode_s = arg_tokens[1]
                    if mode_s in ("0777", "0666") and arg_tokens[0].startswith("/data"):
                        errors.append(f"{path}: job '{jname}' forbidden world-writable {mode_s} on {arg_tokens[0]}")
                    if not valid_ug(arg_tokens[2], uids):
                        errors.append(f"{path}: job '{jname}' unknown mkdir uid '{arg_tokens[2]}'")
                    if not valid_ug(arg_tokens[3], gids):
                        errors.append(f"{path}: job '{jname}' unknown mkdir gid '{arg_tokens[3]}'")
                if verb == "chmod" and len(arg_tokens) == 2:
                    if arg_tokens[0] in ("0777", "0666") and arg_tokens[1].startswith("/data"):
                        errors.append(f"{path}: job '{jname}' forbidden chmod {arg_tokens[0]} on {arg_tokens[1]}")

    if strict_00c:
        bounced = (started_svcs & stopped_svcs) - {"hdcd"}
        if bounced:
            errors.append(f"{path}: service stop/start bounce detected: {sorted(bounced)}")

    svc_names = []
    for s_idx, svc in enumerate(data.get("services", [])):
        if not isinstance(svc, dict):
            errors.append(f"{path}: service[{s_idx}] not object")
            continue
        sname = svc.get("name")
        if not isinstance(sname, str) or not sname:
            errors.append(f"{path}: service[{s_idx}] invalid 'name'")
            continue
        svc_names.append(sname)

        if strict_00c:
            for k in svc:
                if k not in VALID_SERVICE_KEYS:
                    errors.append(f"{path}: service '{sname}' unknown key '{k}'")

        spaths = svc.get("path")
        if not isinstance(spaths, list) or not spaths or not all(isinstance(x, str) for x in spaths):
            errors.append(f"{path}: service '{sname}' invalid 'path'")
        elif not spaths[0].startswith("/"):
            errors.append(f"{path}: service '{sname}' binary path not absolute: {spaths[0]}")

        for bool_k in ("ondemand", "setuid", "cgroup"):
            if bool_k in svc and not isinstance(svc[bool_k], bool):
                errors.append(f"{path}: service '{sname}' '{bool_k}' must be bool, got {type(svc[bool_k]).__name__}")

        for int_k in ("once", "disabled", "sandbox", "importance", "console"):
            if int_k in svc and (not isinstance(svc[int_k], int) or isinstance(svc[int_k], bool)):
                errors.append(f"{path}: service '{sname}' '{int_k}' must be int, got {type(svc[int_k]).__name__}")

        if "start-mode" in svc and svc["start-mode"] not in ("condition", "boot", "normal"):
            errors.append(f"{path}: service '{sname}' invalid start-mode '{svc['start-mode']}'")
        if "end-mode" in svc and svc["end-mode"] not in ("pre-fork", "after-fork", "after-exec", "ready"):
            errors.append(f"{path}: service '{sname}' invalid end-mode '{svc['end-mode']}'")

        if "uid" in svc and strict_00c and not valid_ug(svc["uid"], uids):
            errors.append(f"{path}: service '{sname}' unknown uid '{svc['uid']}'")

        if "gid" in svc and strict_00c:
            gval = svc["gid"]
            glist = gval if isinstance(gval, list) else [gval]
            for g in glist:
                if not valid_ug(g, gids):
                    errors.append(f"{path}: service '{sname}' unknown gid '{g}'")

        if "caps" in svc and strict_00c:
            if not isinstance(svc["caps"], list):
                errors.append(f"{path}: service '{sname}' caps must be list")
            else:
                for cap in svc["caps"]:
                    if isinstance(cap, int) and not isinstance(cap, bool):
                        if not (0 <= cap <= 40):
                            errors.append(f"{path}: service '{sname}' cap int {cap} out of range 0..40")
                    elif isinstance(cap, str):
                        cname = cap[4:] if cap.startswith("CAP_") else cap
                        if cname not in VALID_CAP_NAMES:
                            errors.append(f"{path}: service '{sname}' unsupported cap string '{cap}'")
                    else:
                        errors.append(f"{path}: service '{sname}' invalid cap entry {cap!r}")

        secon = svc.get("secon", "")
        if "dijun_selinux_probe" in secon:
            errors.append(f"{path}: service '{sname}' uses retired domain {secon}")
        if strict_00c:
            if not secon:
                errors.append(f"{path}: service '{sname}' missing secon")
            else:
                sc_parts = secon.split(":")
                if len(sc_parts) < 4 or sc_parts[0] != "u" or sc_parts[1] != "r":
                    errors.append(f"{path}: service '{sname}' malformed secon '{secon}'")
                else:
                    dom = sc_parts[2]
                    resolved = cil_aliases.get(dom, dom)
                    if resolved not in cil_types:
                        errors.append(f"{path}: service '{sname}' secon domain '{dom}' (-> '{resolved}') missing from policy!")

        if "/compat/" in json.dumps(svc):
            errors.append(f"{path}: service '{sname}' references abolished /compat/ path!")

    return svc_names


def validate_ueventd(path: str, uids: dict, gids: dict, fc_rules: list, check_dev_fc: bool, errors: list) -> int:
    section = None
    rule_cnt = 0
    for lineno, raw in enumerate(open(path, "r", encoding="utf-8"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            if section not in ("device", "sysfs", "firmware"):
                errors.append(f"{path}:{lineno}: unknown ueventd section [{section}]")
            continue
        if section == "device":
            cols = line.split()
            if len(cols) < 4:
                errors.append(f"{path}:{lineno}: device rule needs >=4 columns: {line}")
                continue
            dev_node, mode_s, u_s, g_s = cols[0], cols[1], cols[2], cols[3]
            if not (dev_node.startswith("/dev/") or dev_node.startswith("/sys/")):
                errors.append(f"{path}:{lineno}: ueventd node must start with /dev/ or /sys/: {dev_node}")
            if not re.match(r"^0[0-7]{3,4}$", mode_s) or mode_s == "0777":
                errors.append(f"{path}:{lineno}: invalid or 0777 mode {mode_s} for {dev_node}")
            if not valid_ug(u_s, uids):
                errors.append(f"{path}:{lineno}: unknown uid {u_s} for {dev_node}")
            if not valid_ug(g_s, gids):
                errors.append(f"{path}:{lineno}: unknown gid {g_s} for {dev_node}")
            if check_dev_fc and dev_node.startswith("/dev/"):
                probe = dev_node.replace("*", "0")
                ctx = match_file_context(probe, False, fc_rules)
                if not ctx:
                    errors.append(f"{path}:{lineno}: {dev_node} unmatched in file_contexts (unlabeled)")
            rule_cnt += 1
    return rule_cnt


def is_startup_init_cfg(rel: str, fn: str) -> bool:
    if not fn.endswith(".cfg") or "ueventd" in fn:
        return False
    norm = "/" + rel.replace("\\", "/")
    return "/etc/init/" in norm or ("/etc/init." in norm and norm.endswith(".cfg"))


def validate_plan_and_gpt_contracts(errors: list) -> None:
    # 1) Dual fstab (#08.4): fstab.O1_asic (/data f2fs fscrypt=1) + fstab.O1_asic.cal (5 stock ext4 ro,noload)
    fstab_p = os.path.join(CFG00C_DIR, "fstab.O1_asic")
    fstab_cal_p = os.path.join(CFG00C_DIR, "fstab.O1_asic.cal")
    for fp, kind in ((fstab_p, "data"), (fstab_cal_p, "cal")):
        if not os.path.isfile(fp):
            errors.append(f"Missing {fp}")
            continue
        entries = []
        for lineno, raw in enumerate(open(fp, "r", encoding="utf-8"), 1):
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            cols = ln.split()
            if len(cols) < 5:
                errors.append(f"{fp}:{lineno}: fstab entry needs >=5 columns: {ln}")
                continue
            src, mnt, fstype, mflags, fs_mgr = cols[0], cols[1], cols[2], cols[3], cols[4]
            if src.startswith("/dev/block/by-name/"):
                part = src.split("/dev/block/by-name/", 1)[1]
                if part not in DIJUN_VERIFIED_GPT_BYNAME:
                    errors.append(f"{fp}:{lineno}: non-existent dijun GPT partition '{part}' in {src}")
            entries.append((lineno, src, mnt, fstype, mflags, fs_mgr))
        if kind == "data":
            if len(entries) != 1 or entries[0][2] != "/data" or entries[0][3] != "f2fs":
                errors.append(f"{fp}: #08.4 fstab.O1_asic must contain ONLY /data f2fs entry")
            else:
                _, _, _, _, mflags, fs_mgr = entries[0]
                opts = mflags.split(",")
                if opts[0] != "fscrypt=1:aes-256-cts:aes-256-xts":
                    errors.append(f"{fp}: option #1 must be fscrypt=1:aes-256-cts:aes-256-xts, got {opts[0]!r}")
                if "fscrypt=2" in mflags:
                    errors.append(f"{fp}: forbidden fscrypt=2 in {mflags}")
                if len(opts) > 14:
                    errors.append(f"{fp}: mount option count {len(opts)} > 14 (startup_init maxCount=15 cap)")
                if "discard_unit=segment" not in opts:
                    errors.append(f"{fp}: missing discard_unit=segment")
                if "noload" in opts:
                    errors.append(f"{fp}: invalid ext4 option noload on f2fs /data")
                if fs_mgr != "wait":
                    errors.append(f"{fp}: col5 must be 'wait', got {fs_mgr!r}")
        else:
            if len(entries) != 5:
                errors.append(f"{fp}: expected 5 stock calibration ext4 entries, got {len(entries)}")
            for lineno, _src, _mnt, fstype, mflags, fs_mgr in entries:
                if fstype != "ext4" or "noload" not in mflags.split(",") or "noload" in fs_mgr.split(","):
                    errors.append(f"{fp}:{lineno}: cal ext4 entry must have noload in col4 and not col5")

    # 2) Stage-1 cmdline default_boot_device=soc/e1a40000.dwc_ufs contract for OHOS ueventd by-name symlinks
    init_c = os.path.join(WT_ROOT, "bsp/typec-charging/src/vb/vb_src/dijun_init.c")
    if os.path.isfile(init_c):
        itxt = open(init_c, "r", encoding="utf-8").read()
        if itxt.count("default_boot_device=soc/e1a40000.dwc_ufs") < 2:
            errors.append(f"{init_c}: both k_fake_cmdline and k_fake_cmdline_phase1 must set default_boot_device=soc/e1a40000.dwc_ufs")

    # 3) Early USB rescue serial isolation (ACML_GADGET_NAME=="dijun" + late xring-xhci-hcd.ko)
    acm_c = os.path.join(WT_ROOT, "bsp/typec-charging/src/vb/vb_src/src/acm_early.c")
    if os.path.isfile(acm_c):
        atxt = open(acm_c, "r", encoding="utf-8").read()
        if '#define ACML_GADGET_NAME     "g1"' in atxt:
            errors.append(f"{acm_c}: ACML_GADGET_NAME must remain 'dijun', never 'g1' (collides with Stage-2 init.usb.configfs.cfg)")

    kmod_c = os.path.join(WT_ROOT, "bsp/perf-standby/src/dijun_kmod_loader.c")
    if os.path.isfile(kmod_c):
        ktxt = open(kmod_c, "r", encoding="utf-8").read()
        s2_part = ktxt.split("k_stage2_mods[]", 1)[1].split("};", 1)[0] if "k_stage2_mods[]" in ktxt else ""
        late_part = ktxt.split("k_late_otg_mods[]", 1)[1].split("};", 1)[0] if "k_late_otg_mods[]" in ktxt else ""
        if '"xring-xhci-hcd.ko"' in s2_part:
            errors.append(f"{kmod_c}: xring-xhci-hcd.ko is forbidden in early-fs k_stage2_mods[] (must be --late-otg)")
        if '"xhee2kvm"' in s2_part or '"xhee2kvm.ko"' in s2_part:
            errors.append(f"{kmod_c}: xhee2kvm is forbidden in k_stage2_mods[] (AUTOLOAD=0 on-demand only)")
        if '"xhee2kvm"' in late_part or '"xhee2kvm.ko"' in late_part:
            errors.append(f"{kmod_c}: xhee2kvm is forbidden in k_late_otg_mods[] (AUTOLOAD=0 on-demand only)")
        # Verify strict DAG wave ordering (zero intra-wave or inverted modules.dep / softdep edges)
        vdlkm_dir = os.path.join(R10_DIR, "vendor_dlkm_b/lib/modules")
        dep_f = os.path.join(vdlkm_dir, "modules.dep")
        sdep_f = os.path.join(vdlkm_dir, "modules.softdep")
        if os.path.isfile(dep_f) and os.path.isfile(sdep_f):
            def _nmod(x: str) -> str:
                b = os.path.basename(x)
                return (b[:-3] if b.endswith(".ko") else b).replace("-", "_")
            wmap = {}
            rows_k = []
            for m in re.finditer(r'\{\s*(\d+)\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"', s2_part):
                wv, mn, kf = int(m.group(1)), _nmod(m.group(2)), _nmod(m.group(3))
                wmap[mn] = wv
                wmap[kf] = wv
                rows_k.append((wv, mn, kf))
            for ln in open(dep_f, "r", encoding="utf-8", errors="ignore"):
                if ":" not in ln:
                    continue
                lhs, rhs = ln.split(":", 1)
                cu = _nmod(lhs.strip())
                if cu not in wmap:
                    continue
                for tok in rhs.split():
                    cv = _nmod(tok)
                    if cv in wmap and cv != cu and wmap[cv] >= wmap[cu]:
                        errors.append(f"{kmod_c}: DAG hard-dep race/inversion {cu}(w={wmap[cu]}) depends on {cv}(w={wmap[cv]})")

    # 4) #01.3 & #01.4 Phase-1 lossless SELinux audit base presence
    for req_rel in (
        "bsp/security-codesign/selinux-audit/tools/gen_super_inode_map.py",
        "bsp/security-codesign/selinux-audit/src/dijun_selinux_auditd.c",
        "bsp/perf-standby/configs/00c/init.dijun.selinux_audit.cfg",
    ):
        if not os.path.isfile(os.path.join(WT_ROOT, req_rel)):
            errors.append(f"Missing #01 deliverable in repo HEAD: {req_rel}")


def main():
    errors = []
    validate_plan_and_gpt_contracts(errors)
    uids, gids = load_ug_maps()
    cil_types, cil_aliases = collect_cil_types_and_aliases()
    fc_rules = load_merged_file_contexts()

    # 1. Validate all 9 #00-C source configs + all .cfg files in out/super_overlay/
    checked_cfgs = 0
    ovl_svc_counter = Counter()
    for fn in sorted(os.listdir(CFG00C_DIR)):
        if fn.endswith(".cfg") and "ueventd" not in fn:
            validate_cfg_file(os.path.join(CFG00C_DIR, fn), uids, gids, cil_types, cil_aliases, True, MAX_CMD_CNT_IN_ONE_JOB, errors)
            checked_cfgs += 1

    for root, _dirs, files in os.walk(OVL_DIR):
        for fn in sorted(files):
            if fn.endswith(".cfg") and "ueventd" not in fn:
                fp = os.path.join(root, fn)
                max_cmds = 500 if fn == "resource_schedule_service.cfg" else MAX_CMD_CNT_IN_ONE_JOB
                svcs = validate_cfg_file(fp, uids, gids, cil_types, cil_aliases, True, max_cmds, errors)
                for s in svcs:
                    ovl_svc_counter[s] += 1
                checked_cfgs += 1

    dup_ovl = {k: v for k, v in ovl_svc_counter.items() if v > 1}
    if dup_ovl:
        errors.append(f"Duplicate service names in out/super_overlay/: {dup_ovl}")

    # 2. Validate merged full-partition view (R10 overlaid by out/super_overlay/)
    merged_cfgs = {}
    for part in ("system_b", "vendor_b", "sys_prod_b", "chip_prod_b"):
        for base_root in (os.path.join(R10_DIR, part), os.path.join(OVL_DIR, part)):
            if not os.path.exists(base_root):
                continue
            for root, _dirs, files in os.walk(base_root):
                for fn in files:
                    rel = os.path.relpath(os.path.join(root, fn), base_root)
                    if is_startup_init_cfg(rel, fn):
                        merged_cfgs[(part, rel)] = os.path.join(root, fn)

    merged_svc_locs = {}
    probe_hits = []
    for (part, rel), fp in sorted(merged_cfgs.items()):
        txt = open(fp, "r", encoding="utf-8", errors="ignore").read()
        if "dijun_selinux_probe" in txt:
            probe_hits.append(f"{part}/{rel}")
        try:
            d = json.loads(txt)
        except Exception as exc:
            errors.append(f"Merged {part}/{rel} invalid JSON: {exc}")
            continue
        for s in d.get("services", []):
            sn = s.get("name")
            if sn:
                merged_svc_locs.setdefault(sn, []).append(f"{part}/{rel}")

    if probe_hits:
        errors.append(f"Lingering dijun_selinux_probe in merged .cfg files: {probe_hits}")

    must_be_unique_prefixes = ("dijun_",)
    must_be_unique_exact = {
        "pin_auth_host",
        "fingerprint_auth_host",
        "user_auth_host",
        "huks_service",
        "useriam",
        "camera_service",
        "storage_daemon",
        "accountmgr",
        "render_service",
        "hdcd",
    }
    for sn, locs in sorted(merged_svc_locs.items()):
        if len(locs) > 1 and (sn.startswith(must_be_unique_prefixes) or sn in must_be_unique_exact):
            errors.append(f"Duplicate critical/dijun service '{sn}' across merged image: {locs}")

    # 3. Validate ueventd.O1_asic.cfg & merged ueventd.config (incl. /dev/dec 0666 0 1000 lock)
    uev_o1_path = os.path.join(OVL_DIR, "vendor_b/etc/ueventd.O1_asic.cfg")
    uev_cfg_path = os.path.join(OVL_DIR, "vendor_b/etc/ueventd.config")
    uev_o1_cnt = validate_ueventd(uev_o1_path, uids, gids, fc_rules, True, errors)
    validate_ueventd(uev_cfg_path, uids, gids, fc_rules, False, errors)
    for up in (uev_o1_path, uev_cfg_path):
        if os.path.isfile(up):
            utxt = open(up, "r", encoding="utf-8").read()
            dec_all = re.findall(r"(?m)^\s*/dev/dec\b[^\n]*$", utxt)
            dec_ok = re.findall(r"(?m)^/dev/dec\s+0666\s+0\s+1000\s*$", utxt)
            if len(dec_ok) != 1 or len(dec_all) != 1:
                errors.append(
                    f"{up}: /dev/dec must appear once as '0666 0 1000', got ok={dec_ok!r} all={dec_all!r}"
                )

    # 4. Gate 2: Verify 100% file_contexts coverage (unlabeled == 0) across out/super_overlay/
    prefix_map = {
        "system_b": "",
        "vendor_b": "/vendor",
        "sys_prod_b": "/sys_prod",
        "chip_prod_b": "/chip_prod",
    }
    ovl_paths_checked = 0
    unlabeled = []
    bad_fc_types = []
    for part, mnt_prefix in prefix_map.items():
        pdir = os.path.join(OVL_DIR, part)
        if not os.path.exists(pdir):
            continue
        for root, dirs, files in os.walk(pdir):
            for entry, is_dir in [(d, True) for d in dirs] + [(f, False) for f in files]:
                full = os.path.join(root, entry)
                rel = os.path.relpath(full, pdir)
                dev_path = (mnt_prefix + "/" + rel).replace("//", "/")
                ctx = match_file_context(dev_path, is_dir, fc_rules)
                ovl_paths_checked += 1
                if not ctx or "unlabeled" in ctx:
                    unlabeled.append(dev_path)
                else:
                    tname = ctx.split(":")[2]
                    t_res = cil_aliases.get(tname, tname)
                    if t_res not in cil_types:
                        bad_fc_types.append(f"{dev_path} -> {ctx}")

    if unlabeled:
        errors.append(f"Unlabeled paths in out/super_overlay/: {unlabeled}")
    if bad_fc_types:
        errors.append(f"Undefined SELinux types in out/super_overlay/ file_contexts: {bad_fc_types}")

    report = {
        "gate1_cfg_ast_semantic_pass": len(errors) == 0,
        "checked_00c_and_overlay_cfgs": checked_cfgs,
        "merged_partition_cfgs_scanned": len(merged_cfgs),
        "merged_total_services": len(merged_svc_locs),
        "ueventd_o1_device_rules": uev_o1_cnt,
        "dijun_selinux_probe_references": len(probe_hits),
        "super_overlay_paths_checked": ovl_paths_checked,
        "super_overlay_unlabeled_count": len(unlabeled),
        "errors": errors,
    }
    out_json = os.path.join(PROD_ROOT, "CFG-AND-SEPOLICY-VALIDATION.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
        f.write("\n")

    if errors:
        for e in errors:
            print("VALIDATION_ERROR:", e, file=sys.stderr)
        sys.exit(1)

    print(
        f"VALIDATE_00C_CFGS_AND_SEPOLICY=PASS cfgs={checked_cfgs} merged_cfgs={len(merged_cfgs)} "
        f"ueventd_rules={uev_o1_cnt} overlay_paths={ovl_paths_checked} unlabeled=0 probe_refs=0"
    )


if __name__ == "__main__":
    main()
