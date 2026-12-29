#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail-Closed secilc35 3-stack + avtab_query gate for HMK1130-B1 (kmods + xhee2kvm).

Validates:
  1. Static redlines on selinux_delta_hmk1130_kmods_xhee2kvm.cil,
     file_contexts.hmk1130_kmods_xhee2kvm.fragment, and
     parameter_contexts.hmk1130_xhee2kvm.fragment:
     - Zero vendor_etc_file relaxation, zero dev_kvm_file reuse/reference,
       zero new sys_module / module_load domains, zero unlabeled/permissive/neverallow,
       zero normal_hap / untrusted_app / anco / paeonia_linux access,
       zero write permission on dev_dubai, zero duplicate redeclarations of stock types,
       zero U+00B7 / U+30FB middle-dots, zero host home paths.
  2. Real secilc35 -v -O -U deny across ALL 3 production stacks (Retail, Developer, Devclean)
     comparing (base + paeonia_linux_container + paeonia_linux_x86_jit) vs
     (... + selinux_delta_hmk1130_kmods_xhee2kvm.cil):
     - Exact +0/+0 neverallow & neverallowxperm regression
     - Identical headers_sha256
     - Zero delta hits referencing selinux_delta_hmk1130_kmods_xhee2kvm.cil
  3. Merged file_contexts coverage for all 6 HMK1130-B1 device nodes and 4 /vendor_dlkm .ko files.
  4. Real avtab_query semantic assertions (MUST_ALLOW & MUST_DENY) on Retail compiled policy.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

SCRIPT_DIR = Path(__file__).resolve().parent
BSP_ROOT = SCRIPT_DIR.parents[2]
CFG00C_DIR = BSP_ROOT / "bsp/perf-standby/configs/00c"

DELTA_CIL_PATH = CFG00C_DIR / "selinux_delta_hmk1130_kmods_xhee2kvm.cil"
FC_FRAG_PATH = CFG00C_DIR / "file_contexts.hmk1130_kmods_xhee2kvm.fragment"
PC_FRAG_PATH = CFG00C_DIR / "parameter_contexts.hmk1130_xhee2kvm.fragment"

WAVE_L2_CIL_PATH = BSP_ROOT / "bsp/paeonia-linux/selinux/paeonia_linux_container.cil"
WAVE_L3_CIL_PATH = BSP_ROOT / "bsp/paeonia-linux/x86-overlay/selinux/paeonia_linux_x86_jit.cil"

DEFAULT_SECILC35 = Path.home() / ".cache/paeonia-tmp/secilc-work.4NhnJY/up/secilc-build/secilc35"
DEFAULT_BASE_DIR = Path.home() / ".cache/paeonia-tmp/b000028_t2_selinux_18cil_r2/base"
DEFAULT_VENDOR_COMMON_CIL = Path.home() / ".cache/paeonia-tmp/b000044-r5/stage_audit/_selinux_emit/vendor_common.cil"

AVTAB_REL_SUFFIX = (
    "local-build/"
    "fix-r3-selinux-day0-enforcing-nosuid-avc-20261207/out/avtab_query"
)


def find_default_avtab_query() -> Path:
    env_val = os.environ.get("OHOS_AVTAB_QUERY")
    if env_val:
        return Path(env_val)
    for anc in SCRIPT_DIR.parents:
        cand = anc / AVTAB_REL_SUFFIX
        if cand.is_file():
            return cand
        sib = anc / "dijun" / AVTAB_REL_SUFFIX
        if sib.is_file():
            return sib
    return Path.home() / "uniohos-workspace" / AVTAB_REL_SUFFIX


FORBIDDEN_CIL_TOKENS = (
    "vendor_etc_file",
    "dev_kvm_file",
    "dev_kvm",
    "normal_hap",
    "untrusted_app",
    "anco",
    "paeonia_linux",
    "sys_module",
    "module_load",
    "unlabeled",
    "permissive",
    "neverallow",
    "dac_override",
    "sys_admin",
    "dijun_m4_param",
    "persist_param",
)

STOCK_EXISTING_TYPES = (
    "dev_code_decrypt_file",
    "dev_ucollection",
    "dev_dubai",
    "dma_reclaim_device",
    "hm_binder_info",
    "sysfs_hungtask_userlist",
)

EXPECTED_FC_FRAGMENT = {
    "/dev/xhee_kvm": "u:object_r:dev_xhee_kvm_file:s0",
    r"/vendor_dlkm/lib/modules/xhee2kvm\.ko": "u:object_r:vendor_lib_file:s0",
    r"/vendor_dlkm/lib/modules/dijun_hmos_code_decrypt\.ko": "u:object_r:vendor_lib_file:s0",
    r"/vendor_dlkm/lib/modules/dijun_hmos_ucollection\.ko": "u:object_r:vendor_lib_file:s0",
    r"/vendor_dlkm/lib/modules/dijun_hmos_dubai\.ko": "u:object_r:vendor_lib_file:s0",
}

EXPECTED_PC_FRAGMENT = {
    "vendor.dijun.xhee2kvm.enable": "u:object_r:dijun_xhee2kvm_ctrl_param:s0",
    "vendor.dijun.xhee2kvm.state": "u:object_r:dijun_xhee2kvm_state_param:s0",
    "vendor.dijun.xhee2kvm.op_rc": "u:object_r:dijun_xhee2kvm_state_param:s0",
}

EXPECTED_MERGED_FC_NODES = {
    "/dev/code_decrypt": "u:object_r:dev_code_decrypt_file:s0",
    "/dev/ucollection": "u:object_r:dev_ucollection:s0",
    "/dev/dubai": "u:object_r:dev_dubai:s0",
    "/dev/dma_reclaim": "u:object_r:dma_reclaim_device:s0",
    "/dev/binder_info": "u:object_r:hm_binder_info:s0",
    "/dev/xhee_kvm": "u:object_r:dev_xhee_kvm_file:s0",
    "/vendor_dlkm/lib/modules/xhee2kvm.ko": "u:object_r:vendor_lib_file:s0",
    "/vendor_dlkm/lib/modules/dijun_hmos_code_decrypt.ko": "u:object_r:vendor_lib_file:s0",
    "/vendor_dlkm/lib/modules/dijun_hmos_ucollection.ko": "u:object_r:vendor_lib_file:s0",
    "/vendor_dlkm/lib/modules/dijun_hmos_dubai.ko": "u:object_r:vendor_lib_file:s0",
}

MUST_ALLOW_QUERIES = [
    # 1. ueventd full chr_file lifecycle on all 6 target device types
    "Q ueventd dev_xhee_kvm_file chr_file create",
    "Q ueventd dev_xhee_kvm_file chr_file getattr",
    "Q ueventd dev_xhee_kvm_file chr_file setattr",
    "Q ueventd dev_xhee_kvm_file chr_file relabelfrom",
    "Q ueventd dev_xhee_kvm_file chr_file relabelto",
    "Q ueventd dev_xhee_kvm_file chr_file unlink",
    "Q ueventd dev_code_decrypt_file chr_file create",
    "Q ueventd dev_code_decrypt_file chr_file getattr",
    "Q ueventd dev_code_decrypt_file chr_file setattr",
    "Q ueventd dev_code_decrypt_file chr_file relabelfrom",
    "Q ueventd dev_code_decrypt_file chr_file relabelto",
    "Q ueventd dev_code_decrypt_file chr_file unlink",
    "Q ueventd dev_ucollection chr_file create",
    "Q ueventd dev_ucollection chr_file getattr",
    "Q ueventd dev_ucollection chr_file setattr",
    "Q ueventd dev_ucollection chr_file relabelfrom",
    "Q ueventd dev_ucollection chr_file relabelto",
    "Q ueventd dev_ucollection chr_file unlink",
    "Q ueventd dev_dubai chr_file create",
    "Q ueventd dev_dubai chr_file getattr",
    "Q ueventd dev_dubai chr_file setattr",
    "Q ueventd dev_dubai chr_file relabelfrom",
    "Q ueventd dev_dubai chr_file relabelto",
    "Q ueventd dev_dubai chr_file unlink",
    "Q ueventd dma_reclaim_device chr_file create",
    "Q ueventd dma_reclaim_device chr_file getattr",
    "Q ueventd dma_reclaim_device chr_file setattr",
    "Q ueventd dma_reclaim_device chr_file relabelfrom",
    "Q ueventd dma_reclaim_device chr_file relabelto",
    "Q ueventd dma_reclaim_device chr_file unlink",
    "Q ueventd hm_binder_info chr_file create",
    "Q ueventd hm_binder_info chr_file getattr",
    "Q ueventd hm_binder_info chr_file setattr",
    "Q ueventd hm_binder_info chr_file relabelfrom",
    "Q ueventd hm_binder_info chr_file relabelto",
    "Q ueventd hm_binder_info chr_file unlink",
    "Q dev_xhee_kvm_file tmpfs filesystem associate",
    # 2. init setattr on device nodes & hungtask sysfs
    "Q init dev_xhee_kvm_file chr_file setattr",
    "Q init dev_code_decrypt_file chr_file setattr",
    "Q init dev_ucollection chr_file setattr",
    "Q init dev_dubai chr_file setattr",
    "Q init dma_reclaim_device chr_file setattr",
    "Q init hm_binder_info chr_file setattr",
    "Q init sysfs_hungtask_userlist file setattr",
    "Q init sysfs_hungtask_userlist file write",
    # 3. vendor_modprobe on-demand load/unload capability & module_load (existing domain only)
    "Q vendor_modprobe vendor_modprobe capability sys_module",
    "Q vendor_modprobe vendor_modprobe system module_load",
    "Q vendor_modprobe vendor_file system module_load",
    "Q vendor_modprobe vendor_lib_file dir search",
    "Q vendor_modprobe vendor_lib_file file open",
    "Q vendor_modprobe vendor_lib_file file read",
    "Q vendor_modprobe vendor_lib_file system module_load",
    # 4. Stock least-privilege consumers on reused types (including ioctl xperm)
    "Q code_protect dev_code_decrypt_file chr_file open",
    "Q code_protect dev_code_decrypt_file chr_file read",
    "Q code_protect dev_code_decrypt_file chr_file ioctl 0x6301",
    "Q code_protect dev_code_decrypt_file chr_file ioctl 0x6302",
    "Q code_protect dev_code_decrypt_file chr_file ioctl 0x6308",
    "Q installs dev_code_decrypt_file chr_file open",
    "Q installs dev_code_decrypt_file chr_file read",
    "Q installs dev_code_decrypt_file chr_file ioctl 0x6301",
    "Q installs dev_code_decrypt_file chr_file ioctl 0x6303",
    "Q installs dev_code_decrypt_file chr_file ioctl 0x6308",
    "Q hiview dev_dubai chr_file open",
    "Q hiview dev_dubai chr_file read",
    "Q hiview dev_dubai chr_file ioctl 0x0103",
    "Q hiview dev_dubai chr_file ioctl 0x0107",
    "Q hiview dev_dubai chr_file ioctl 0x0401",
    "Q hiview dev_dubai chr_file ioctl 0x0601",
    "Q hiview dev_dubai chr_file ioctl 0x0a01",
    "Q hiview dev_dubai chr_file ioctl 0x0b02",
    "Q hiview dev_ucollection chr_file open",
    "Q hiview dev_ucollection chr_file read",
    "Q hiview dev_ucollection chr_file ioctl",
    "Q resource_schedule_service dev_ucollection chr_file open",
    "Q resource_schedule_service dev_ucollection chr_file ioctl 0x0001",
    "Q resource_schedule_service dev_ucollection chr_file ioctl 0x0004",
    "Q normal_hap dev_ucollection chr_file ioctl 0x0006",
    "Q normal_hap dev_ucollection chr_file ioctl 0x0008",
    "Q resource_schedule_service hm_binder_info chr_file open",
    "Q resource_schedule_service hm_binder_info chr_file read",
    "Q resource_schedule_service hm_binder_info chr_file write",
    "Q resource_schedule_service hm_binder_info chr_file ioctl 0x4a00",
    "Q resource_schedule_service hm_binder_info chr_file ioctl 0x4a01",
    "Q memmgrservice hm_binder_info chr_file open",
    "Q memmgrservice hm_binder_info chr_file ioctl 0x4a02",
    "Q memmgrservice dma_reclaim_device chr_file open",
    "Q memmgrservice dma_reclaim_device chr_file ioctl 0x6401",
    "Q render_service dma_reclaim_device chr_file open",
    "Q render_service dma_reclaim_device chr_file ioctl 0x6401",
    "Q av_codec_service dma_reclaim_device chr_file ioctl 0x6407",
    "Q powermgr sysfs_hungtask_userlist file open",
    "Q powermgr sysfs_hungtask_userlist file write",
    "Q foundation sysfs_hungtask_userlist file open",
    "Q foundation sysfs_hungtask_userlist file write",
    "Q appspawn sysfs_hungtask_userlist file write",
    "Q nwebspawn sysfs_hungtask_userlist file write",
    # 5. Non-root authorized controller set + read-only state feedback
    "Q sh dijun_xhee2kvm_ctrl_param parameter_service set",
    "Q hdcd dijun_xhee2kvm_ctrl_param parameter_service set",
    "Q dijun_ctrl_agent dijun_xhee2kvm_ctrl_param parameter_service set",
    "Q init dijun_xhee2kvm_ctrl_param parameter_service set",
    "Q chipset_init dijun_xhee2kvm_ctrl_param parameter_service set",
    "Q sh dijun_xhee2kvm_ctrl_param file read",
    "Q hdcd dijun_xhee2kvm_ctrl_param file read",
    "Q init dijun_xhee2kvm_state_param parameter_service set",
    "Q chipset_init dijun_xhee2kvm_state_param parameter_service set",
    "Q vendor_modprobe dijun_xhee2kvm_state_param parameter_service set",
    "Q vendor_modprobe paramservice_socket sock_file write",
    "Q vendor_modprobe kernel unix_stream_socket connectto",
    "Q vendor_modprobe dev_unix_socket dir search",
    "Q vendor_modprobe vendor_modprobe unix_stream_socket create",
    "Q vendor_modprobe vendor_modprobe unix_stream_socket connect",
    "Q vendor_modprobe vendor_modprobe unix_stream_socket write",
    "Q vendor_modprobe vendor_modprobe unix_stream_socket read",
    "Q sh dijun_xhee2kvm_state_param file read",
    "Q hdcd dijun_xhee2kvm_state_param file read",
    "Q dijun_ctrl_agent dijun_xhee2kvm_state_param file read",
]

MUST_DENY_QUERIES = [
    # 1. Strict isolation of /dev/xhee_kvm (zero app / container / anco / shell access)
    "Q normal_hap dev_xhee_kvm_file chr_file open",
    "Q normal_hap dev_xhee_kvm_file chr_file ioctl",
    "Q aoco_untrusted_app dev_xhee_kvm_file chr_file open",
    "Q aoco_untrusted_app dev_xhee_kvm_file chr_file ioctl",
    "Q paeonia_linux_container dev_xhee_kvm_file chr_file open",
    "Q paeonia_linux_container dev_xhee_kvm_file chr_file ioctl",
    "Q paeonia_linux_x86_jit dev_xhee_kvm_file chr_file open",
    "Q paeonia_linux_x86_jit dev_xhee_kvm_file chr_file ioctl",
    "Q dijun_anco_container dev_xhee_kvm_file chr_file open",
    "Q dijun_anco_container dev_xhee_kvm_file chr_file ioctl",
    "Q system_basic_hap dev_xhee_kvm_file chr_file open",
    "Q sh dev_xhee_kvm_file chr_file open",
    # 2. Strict isolation of /dev/code_decrypt (only code_protect + installs; zero write)
    "Q normal_hap dev_code_decrypt_file chr_file open",
    "Q aoco_untrusted_app dev_code_decrypt_file chr_file open",
    "Q paeonia_linux_container dev_code_decrypt_file chr_file open",
    "Q paeonia_linux_x86_jit dev_code_decrypt_file chr_file open",
    "Q dijun_anco_container dev_code_decrypt_file chr_file open",
    "Q system_basic_hap dev_code_decrypt_file chr_file open",
    "Q sh dev_code_decrypt_file chr_file open",
    "Q code_protect dev_code_decrypt_file chr_file write",
    "Q installs dev_code_decrypt_file chr_file write",
    # 3. Strict read-only & isolation of /dev/dubai (ZERO write for anyone, ZERO app/container open)
    "Q hiview dev_dubai chr_file write",
    "Q init dev_dubai chr_file write",
    "Q sh dev_dubai chr_file write",
    "Q sh dev_dubai chr_file open",
    "Q normal_hap dev_dubai chr_file open",
    "Q normal_hap dev_dubai chr_file write",
    "Q aoco_untrusted_app dev_dubai chr_file open",
    "Q paeonia_linux_container dev_dubai chr_file open",
    "Q paeonia_linux_x86_jit dev_dubai chr_file open",
    "Q dijun_anco_container dev_dubai chr_file open",
    # 4. Strict isolation of /dev/binder_info, /dev/dma_reclaim, /sys/kernel/hungtask/userlist
    "Q normal_hap hm_binder_info chr_file open",
    "Q aoco_untrusted_app hm_binder_info chr_file open",
    "Q paeonia_linux_container hm_binder_info chr_file open",
    "Q paeonia_linux_x86_jit hm_binder_info chr_file open",
    "Q dijun_anco_container hm_binder_info chr_file open",
    "Q sh hm_binder_info chr_file open",
    "Q normal_hap dma_reclaim_device chr_file open",
    "Q aoco_untrusted_app dma_reclaim_device chr_file open",
    "Q paeonia_linux_container dma_reclaim_device chr_file open",
    "Q paeonia_linux_x86_jit dma_reclaim_device chr_file open",
    "Q dijun_anco_container dma_reclaim_device chr_file open",
    "Q normal_hap sysfs_hungtask_userlist file write",
    "Q aoco_untrusted_app sysfs_hungtask_userlist file write",
    "Q paeonia_linux_container sysfs_hungtask_userlist file write",
    "Q paeonia_linux_x86_jit sysfs_hungtask_userlist file write",
    "Q dijun_anco_container sysfs_hungtask_userlist file write",
    # 5. Zero new CAP_SYS_MODULE domains
    "Q sh sh capability sys_module",
    "Q hdcd hdcd capability sys_module",
    "Q dijun_ctrl_agent dijun_ctrl_agent capability sys_module",
    "Q normal_hap normal_hap capability sys_module",
    "Q aoco_untrusted_app aoco_untrusted_app capability sys_module",
    "Q dijun_anco_container dijun_anco_container capability sys_module",
    "Q paeonia_linux_container paeonia_linux_container capability sys_module",
    "Q paeonia_linux_x86_jit paeonia_linux_x86_jit capability sys_module",
    "Q system_basic_hap system_basic_hap capability sys_module",
    # 6. Control parameter isolation (zero normal_hap / untrusted_app / anco / containers)
    "Q normal_hap dijun_xhee2kvm_ctrl_param parameter_service set",
    "Q aoco_untrusted_app dijun_xhee2kvm_ctrl_param parameter_service set",
    "Q dijun_anco_container dijun_xhee2kvm_ctrl_param parameter_service set",
    "Q paeonia_linux_container dijun_xhee2kvm_ctrl_param parameter_service set",
    "Q paeonia_linux_x86_jit dijun_xhee2kvm_ctrl_param parameter_service set",
    "Q system_basic_hap dijun_xhee2kvm_ctrl_param parameter_service set",
    "Q vendor_modprobe dijun_xhee2kvm_ctrl_param parameter_service set",
    # 7. State/op_rc feedback parameters strictly init/vendor_modprobe-only writable
    "Q sh dijun_xhee2kvm_state_param parameter_service set",
    "Q hdcd dijun_xhee2kvm_state_param parameter_service set",
    "Q dijun_ctrl_agent dijun_xhee2kvm_state_param parameter_service set",
    "Q normal_hap dijun_xhee2kvm_state_param parameter_service set",
    "Q aoco_untrusted_app dijun_xhee2kvm_state_param parameter_service set",
    "Q dijun_anco_container dijun_xhee2kvm_state_param parameter_service set",
    "Q paeonia_linux_container dijun_xhee2kvm_state_param parameter_service set",
    "Q paeonia_linux_x86_jit dijun_xhee2kvm_state_param parameter_service set",
    "Q system_basic_hap dijun_xhee2kvm_state_param parameter_service set",
    # 8. dev_kvm_file untouched
    "Q sh dev_kvm_file chr_file open",
    "Q dijun_ctrl_agent dev_kvm_file chr_file open",
    "Q normal_hap dev_kvm_file chr_file open",
    "Q aoco_untrusted_app dev_kvm_file chr_file open",
    "Q dijun_anco_container dev_kvm_file chr_file open",
    "Q paeonia_linux_container dev_kvm_file chr_file open",
    "Q paeonia_linux_x86_jit dev_kvm_file chr_file open",
]


def check_static(delta_cil: Path, fc_frag: Path, pc_frag: Path) -> dict:
    raw_cil = delta_cil.read_text(encoding="utf-8")
    raw_fc = fc_frag.read_text(encoding="utf-8")
    raw_pc = pc_frag.read_text(encoding="utf-8")
    errors: list[str] = []
    home_prefix = "/" "ho" "me/"

    for label, txt in ((delta_cil.name, raw_cil), (fc_frag.name, raw_fc), (pc_frag.name, raw_pc)):
        if "\u00b7" in txt or "\u30fb" in txt:
            errors.append(f"Forbidden middle-dot found in {label}")
        if home_prefix in txt:
            errors.append(f"Forbidden host path prefix found in {label}")

    active: list[str] = []
    for raw_ln in raw_cil.splitlines():
        code = raw_ln.split(";", 1)[0].strip()
        if code:
            active.append(code)

    for ln in active:
        if ln.count("(") != ln.count(")"):
            errors.append(f"Unbalanced parens in CIL: {ln}")
        for tok in FORBIDDEN_CIL_TOKENS:
            if tok in ln:
                errors.append(f"Forbidden token {tok!r} in CIL rule: {ln}")
        for stock_t in STOCK_EXISTING_TYPES:
            if re.search(rf"\(\s*type\s+{re.escape(stock_t)}\s*\)", ln):
                errors.append(f"Duplicate redeclaration of stock type {stock_t}: {ln}")
        if "dev_dubai" in ln and "write" in ln:
            errors.append(f"Forbidden write permission on read-only dev_dubai: {ln}")
        if "dev_xhee_kvm_file" in ln and any(p in ln for p in ("open", "read", "write", "ioctl")):
            errors.append(f"Unexpected data/ioctl access granted on isolated dev_xhee_kvm_file: {ln}")
        if "dev_code_decrypt_file" in ln and any(p in ln for p in ("open", "read", "write", "ioctl")):
            errors.append(f"Unexpected access granted on stock-restricted dev_code_decrypt_file: {ln}")

    required_stmts = {
        "(type dev_xhee_kvm_file)",
        "(roletype object_r dev_xhee_kvm_file)",
        "(typeattributeset dev_attr (dev_xhee_kvm_file))",
        "(allow dev_xhee_kvm_file tmpfs_40 (filesystem (associate)))",
        "(allow ueventd_40 dev_xhee_kvm_file (chr_file (create getattr setattr relabelfrom relabelto unlink)))",
        "(type dijun_xhee2kvm_ctrl_param)",
        "(allow sh_40 dijun_xhee2kvm_ctrl_param (file (getattr map open read)))",
        "(type dijun_xhee2kvm_state_param)",
        "(allow vendor_modprobe dijun_xhee2kvm_state_param (parameter_service (set)))",
        "(allow vendor_modprobe paramservice_socket_40 (sock_file (write)))",
        "(allow vendor_modprobe kernel_40 (unix_stream_socket (connectto)))",
        "(allow sh_40 dijun_xhee2kvm_state_param (file (getattr map open read)))",
        "(allow ueventd_40 dev_code_decrypt_file (chr_file (create getattr setattr relabelfrom unlink)))",
        "(allow ueventd_40 dev_ucollection_40 (chr_file (create getattr setattr relabelfrom unlink)))",
        "(allow ueventd_40 dev_dubai (chr_file (create getattr setattr relabelfrom unlink)))",
        "(allow ueventd_40 dma_reclaim_device_40 (chr_file (create getattr setattr relabelfrom unlink)))",
        "(allow ueventd_40 hm_binder_info (chr_file (create getattr setattr relabelfrom unlink)))",
    }
    missing_stmts = sorted(required_stmts - set(active))
    if missing_stmts:
        errors.append(f"Missing required CIL statements: {missing_stmts}")

    def _parse_kv_frag(txt: str, label: str) -> dict[str, str]:
        out: dict[str, str] = {}
        for ln in txt.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            cols = s.split()
            if len(cols) != 2:
                errors.append(f"Malformed entry in {label}: {ln}")
                continue
            if cols[0] in out:
                errors.append(f"Duplicate key in {label}: {cols[0]}")
            out[cols[0]] = cols[1]
        return out

    fc_map = _parse_kv_frag(raw_fc, fc_frag.name)
    if fc_map != EXPECTED_FC_FRAGMENT:
        errors.append(f"file_contexts fragment mismatch: got {fc_map}, expected {EXPECTED_FC_FRAGMENT}")

    pc_map = _parse_kv_frag(raw_pc, pc_frag.name)
    if pc_map != EXPECTED_PC_FRAGMENT:
        errors.append(f"parameter_contexts fragment mismatch: got {pc_map}, expected {EXPECTED_PC_FRAGMENT}")

    if errors:
        raise AssertionError("Static HMK1130-B1 SELinux gate failed:\n  " + "\n  ".join(errors))
    return {
        "active_cil_rules": len(active),
        "file_contexts_entries": len(fc_map),
        "parameter_contexts_entries": len(pc_map),
        "status": "PASS",
    }


def check_merged_file_contexts(base_dir: Path, fc_frag: Path) -> dict:
    rules: list[tuple[str, str, re.Pattern[str]]] = []
    for p in (base_dir / "system_file_contexts", base_dir / "vendor_file_contexts", fc_frag):
        if not p.is_file():
            raise FileNotFoundError(f"Missing file_contexts source: {p}")
        for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            cols = s.split()
            if len(cols) >= 2:
                pat, ctx = cols[0], cols[-1]
                rules.append((pat, ctx, re.compile("^" + pat + "$")))
    resolved: dict[str, str] = {}
    errors: list[str] = []
    for dev_path, exp_ctx in EXPECTED_MERGED_FC_NODES.items():
        matched = None
        for _pat, ctx, rx in rules:
            if rx.match(dev_path):
                matched = ctx
        resolved[dev_path] = matched or "<UNLABELED>"
        if matched != exp_ctx:
            errors.append(f"{dev_path}: expected {exp_ctx}, got {matched}")
    if errors:
        raise AssertionError("Merged file_contexts check failed:\n  " + "\n  ".join(errors))
    return {"checked": len(EXPECTED_MERGED_FC_NODES), "resolved": resolved, "status": "PASS"}


def parse_secilc_neverallows(stderr: str, delta_name: str) -> dict:
    hdrs: list[str] = []
    delta_hits: list[dict[str, str]] = []
    cur_hdr = "UNKNOWN"
    for raw_ln in stderr.splitlines():
        s = raw_ln.strip()
        if s.startswith("neverallow check failed") or s.startswith("neverallowx"):
            m = re.match(r"^(neverallow(?:x|xperm)? check failed at ).*/([^/]+:\d+)(.*)$", s)
            cur_hdr = (m.group(1) + m.group(2) + m.group(3)) if m else s
            hdrs.append(cur_hdr)
        elif delta_name in s:
            m_ln = re.search(rf"{re.escape(delta_name)}:(\d+)", s)
            if m_ln:
                delta_hits.append({"header": cur_hdr, "line": m_ln.group(1), "text": s})
    return {
        "na": sum(1 for h in hdrs if h.startswith("neverallow check failed")),
        "xna": sum(1 for h in hdrs if h.startswith("neverallowx")),
        "headers_sha256": hashlib.sha256("\n".join(hdrs).encode("utf-8")).hexdigest(),
        "delta_hits": delta_hits,
    }


def run_secilc_and_avtab(
    delta_cil: Path,
    secilc: Path,
    base_dir: Path,
    vendor_common_cil: Path,
    avq: Path,
    extra_base_cils: list[Path],
    verbose_raw: bool = False,
) -> dict:
    for p, desc in (
        (secilc, "secilc35"),
        (base_dir, "SELinux base dir"),
        (vendor_common_cil, "active vendor_common.cil"),
        (avq, "avtab_query"),
    ) + tuple((c, f"extra base cil {c.name}") for c in extra_base_cils):
        if not p.exists():
            raise FileNotFoundError(f"Fail-Closed: missing {desc} at {p}")

    variants: dict[str, list[Path]] = {
        "retail": [
            base_dir / "system_common.cil",
            base_dir / "system.cil",
            base_dir / "compat_40.cil",
            base_dir / "public.cil",
            base_dir / "public_common.cil",
            base_dir / "vendor.cil",
            vendor_common_cil,
            *extra_base_cils,
        ],
        "developer": [
            base_dir / "system_common.cil",
            base_dir / "system_developer.cil",
            base_dir / "compat_dev_40.cil",
            base_dir / "public.cil",
            base_dir / "public_common.cil",
            base_dir / "public_developer.cil",
            base_dir / "vendor.cil",
            base_dir / "vendor_developer.cil",
            vendor_common_cil,
            *extra_base_cils,
        ],
        "devclean": [
            base_dir / "system_common.cil",
            base_dir / "system_developer.cil",
            base_dir / "compat_dev_40.cil",
            base_dir / "public_common.cil",
            base_dir / "public_developer.cil",
            base_dir / "vendor.cil",
            base_dir / "vendor_developer.cil",
            vendor_common_cil,
            *extra_base_cils,
        ],
    }

    tmp_root = Path.home() / ".cache/paeonia-tmp/hmk1130-b1-build"
    tmp_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="hmk1130-b1-cil-", dir=str(tmp_root)) as td:
        wdir = Path(td)

        def run_na(cils: list[Path], out_p: Path) -> tuple[dict, str]:
            proc = subprocess.run(
                [
                    str(secilc), "-m", "-M", "true", "-G", "-c", "31", "-v", "-O", "-U", "deny",
                    "-f", "/dev/null", "-o", str(out_p),
                ] + [str(c) for c in cils],
                text=True, capture_output=True, timeout=480,
            )
            for fatal in ("Failed to parse", "Failed to resolve", "Invalid statement", "Unknown symbol"):
                if fatal in proc.stderr:
                    raise RuntimeError(f"secilc35 fatal ({fatal}):\n{proc.stderr[-2000:]}")
            parsed = parse_secilc_neverallows(proc.stderr, delta_cil.name)
            if proc.returncode != 0 and parsed["na"] == 0 and parsed["xna"] == 0:
                raise RuntimeError(f"secilc35 failed (rc={proc.returncode}):\n{proc.stderr[-2000:]}")
            return parsed, proc.stderr

        results_by_var: dict[str, dict] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            futs = {}
            for vname, vbase in variants.items():
                futs[(vname, "pre")] = ex.submit(run_na, vbase, wdir / f"{vname}_pre.pol")
                futs[(vname, "post")] = ex.submit(run_na, vbase + [delta_cil], wdir / f"{vname}_post.pol")
            for vname in variants:
                pre, _ = futs[(vname, "pre")].result()
                post, post_err = futs[(vname, "post")].result()
                dna = post["na"] - pre["na"]
                dxna = post["xna"] - pre["xna"]
                if dna != 0 or dxna != 0 or pre["headers_sha256"] != post["headers_sha256"]:
                    raise AssertionError(
                        f"{vname} neverallow regression: {pre['na']}/{pre['xna']} -> "
                        f"{post['na']}/{post['xna']}\n{post_err[-2000:]}"
                    )
                if post["delta_hits"]:
                    raise AssertionError(f"{vname} delta hits in {delta_cil.name}: {post['delta_hits']}")
                results_by_var[vname] = {
                    "na": f"{pre['na']}/{pre['xna']}->{post['na']}/{post['xna']} (+{dna}/+{dxna})",
                    "headers_sha256_match": True,
                    "delta_hits": 0,
                }

        pol_retail = wdir / "merged_retail.pol"
        subprocess.run(
            [
                str(secilc), "-m", "-M", "true", "-G", "-c", "31", "-N", "-U", "deny",
                "-f", "/dev/null", "-o", str(pol_retail),
            ] + [str(c) for c in (variants["retail"] + [delta_cil])],
            check=True, capture_output=True, text=True, timeout=480,
        )

        def run_q(label: str, qs: list[str], prefix: str) -> list[str]:
            out = subprocess.run(
                [str(avq), str(pol_retail)],
                input="\n".join(qs) + "\n",
                text=True, capture_output=True, check=True,
            ).stdout.strip().splitlines()
            if len(out) != len(qs):
                raise AssertionError(f"{label} line count mismatch: {len(out)} != {len(qs)}")
            bad: list[str] = []
            for q, o in zip(qs, out):
                if not o.startswith(prefix):
                    bad.append(f"{q} -> {o}")
            if bad:
                raise AssertionError(f"{label} failed ({len(bad)}):\n  " + "\n  ".join(bad))
            return out

        out_a = run_q("MUST_ALLOW", MUST_ALLOW_QUERIES, "ALLOW ")
        out_d = run_q("MUST_DENY", MUST_DENY_QUERIES, "DENY ")

        if verbose_raw:
            for lbl, qs, outs in (
                ("MUST_ALLOW", MUST_ALLOW_QUERIES, out_a),
                ("MUST_DENY", MUST_DENY_QUERIES, out_d),
            ):
                print(f"=== RAW AVTAB_QUERY {lbl} ===", flush=True)
                for q, o in zip(qs, outs):
                    print(f"  {q} => {o}", flush=True)

        return {
            "vendor_common_source": vendor_common_cil.name,
            "variants": results_by_var,
            "avtab": {
                "checked": True,
                "must_allow": f"{len(MUST_ALLOW_QUERIES)}/{len(MUST_ALLOW_QUERIES)}",
                "must_deny": f"{len(MUST_DENY_QUERIES)}/{len(MUST_DENY_QUERIES)}",
            },
            "status": "PASS",
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="HMK1130-B1 Fail-Closed SELinux 3-stack + avtab_query gate")
    ap.add_argument("--secilc35", type=Path, default=Path(os.environ.get("OHOS_SECILC35", str(DEFAULT_SECILC35))))
    ap.add_argument("--base-dir", type=Path, default=Path(os.environ.get("PAEONIA_SELINUX_BASE_DIR", str(DEFAULT_BASE_DIR))))
    ap.add_argument(
        "--vendor-common", type=Path,
        default=Path(os.environ.get("PAEONIA_SELINUX_VENDOR_COMMON", str(DEFAULT_VENDOR_COMMON_CIL))),
    )
    ap.add_argument("--avtab-query", type=Path, default=find_default_avtab_query())
    ap.add_argument("--static-only", action="store_true")
    ap.add_argument("--verbose-raw", action="store_true")
    args = ap.parse_args(argv)

    res: dict = {"static": check_static(DELTA_CIL_PATH, FC_FRAG_PATH, PC_FRAG_PATH)}
    if args.static_only:
        res["secilc35"] = {"status": "SKIPPED_EXPLICIT_STATIC_ONLY"}
    else:
        res["merged_file_contexts"] = check_merged_file_contexts(args.base_dir, FC_FRAG_PATH)
        res["secilc35"] = run_secilc_and_avtab(
            DELTA_CIL_PATH,
            args.secilc35,
            args.base_dir,
            args.vendor_common,
            args.avtab_query,
            [WAVE_L2_CIL_PATH, WAVE_L3_CIL_PATH],
            verbose_raw=args.verbose_raw,
        )

    print(json.dumps(res, indent=2))
    print("HMK1130_B1_SELINUX_GATE=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
