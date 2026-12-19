#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Static anti-regression SELinux gate for dijun_sidecar_init Day-0 Enforcing=1.

Verifies three orthogonal contracts so early fs-stage denials (which can be
dropped before post-fs-data dijun_selinux_auditd begins reading /dev/kmsg) can
never silently regress into a compiled binary policy:

  1. CIL static safety audit (--check-cil):
     - Single-semicolon (;) CIL comment stripping, balanced S-expressions,
       strict directive allowlist (allow, allowx, typetransition only; NO
       typeattributeset / neverallow / dontaudit / permissive).
     - Strict ban on broad attributes (dijun_sidecar_domain expands to 34
       domains including 22 non-Sidecar host/W40/W41r5/P3-container domains).
     - Strict ban on forbidden security tokens and overly broad rules
       (rootfs:dir mounton restricted strictly to dijun_sidecar_init;
       init:file strictly read-only for /proc/1/ns PTRACE_MODE_READ_FSCREDS;
       vendor_file and dijun_userauth_data_file strictly read-only;
       allowx restricted to explicit 4-hex ioctl literals; typetransition
       restricted to dijun_sidecar_init blk_file -> dijun_sidecar_loop_dev).
     - _40-normalized duplicate tuple detection (including self -> sc).
     - Zero U+00B7 middle-dot characters or /home/<user> path leaks.
  2. Binary policy avtab_query matrix (--policy + --avtab-query):
     - Positive ALLOW matrix covering dijun_sidecar_init Step 1..Step 8,
       sc_hw_ctl RPMB relabel chain, /proc/1/ns init:file read, init context=
       mounts, dijun_sidecar_wait, dijun_data_seed, all 11 Sidecar child
       domains, real-silicon R3 Phase-1 closures, and host IPC callers
       (huks_service, storage_daemon, pin_auth_host, fingerprint_auth_host).
     - Type-transition matrix (domain transitions + tmpfs/dijun_sidecar_tmpfs
       blk_file -> dijun_sidecar_loop_dev).
     - Negative DENY redlines covering hardware/raw UFS isolation, mount/chroot
       escape boundaries, AND zero cross-domain permission leakage to all 22
       non-Sidecar domains in dijun_sidecar_domain.
     - Policy stats MUST report vers=31 and perm=0 (plus auditdeny=0 and
       xdontaudit=0 when --nodontaudit is set).
  3. Optional AVC ledger early-serial gap detector (--check-ledger):
     - Flags JSONL ledgers whose minimum audit serial exceeds a threshold
       (e.g., R2 boot_1 serial 792, R2 boot_2 serial 816, R3 Phase-1 boot_1
       serial 497) as well as empty or zero-serial incomplete ledgers.
     - Rejects JSON booleans masquerading as integers (bool is subclass of int).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

QueryItem = Tuple[str, str, str, str, Optional[str], str]
TransItem = Tuple[str, str, str, str, str]

SIDECAR_CHILD_DOMAINS: Tuple[str, ...] = (
    "dijun_sidecar_sm",
    "dijun_sidecar_bridge",
    "dijun_sidecar_tee",
    "dijun_sidecar_bsec",
    "dijun_sidecar_audio",
    "dijun_sidecar_ril",
    "dijun_ril_bridge",
    "dijun_sidecar_fp",
    "dijun_sidecar_cam",
    "dijun_sidecar_thermal",
    "dijun_sidecar_nfc",
)

# 22 non-Sidecar domains historically grouped under vendor_common.cil's
# dijun_sidecar_domain attribute (dijun_xring_thermd, dijun_hap_installd,
# dijun_w40_service_domain [12], dijun_w41r5_service_domain [8]).
NON_SIDECAR_DOMAIN_MEMBERS: Tuple[str, ...] = (
    "dijun_agentd",
    "dijun_als_backtap_daemon",
    "dijun_anco_container",
    "dijun_anco_freezer_daemon",
    "dijun_binfmt_register",
    "dijun_debian_workstation",
    "dijun_dp_workstation_daemon",
    "dijun_euicc_bridge",
    "dijun_hap_installd",
    "dijun_kernel_tuner",
    "dijun_oled_guard",
    "dijun_ota_ctl",
    "dijun_perks_daemon",
    "dijun_pogo_bridge",
    "dijun_ring0_audio_arbiter",
    "dijun_smart_chg_daemon",
    "dijun_sovereign_daemon",
    "dijun_store_helper",
    "dijun_typec_audio_router",
    "dijun_vfs_share_mounter",
    "dijun_xring_perf_daemon",
    "dijun_xring_thermd",
)

# Pre-existing #305 R3 baseline exceptions among the 22 non-Sidecar domains.
_BASELINE_NON_SIDECAR_CONN_TO_INIT = frozenset({"dijun_anco_container"})
_BASELINE_NON_SIDECAR_VENDOR_DIR_SEARCH = frozenset({
    "dijun_oled_guard",
    "dijun_typec_audio_router",
    "dijun_xring_perf_daemon",
    "dijun_xring_thermd",
})


def _norm_type(tok: str) -> str:
    """Normalize versioned type aliases by stripping trailing _40."""
    return tok[:-3] if tok.endswith("_40") else tok


def _expand(
    sc: str, tc: str, cls: str, perms: str, reason: str
) -> List[QueryItem]:
    return [(sc, tc, cls, p, None, reason) for p in perms.split()]


def build_required_allow_matrix() -> List[QueryItem]:
    """Return every boot-critical positive tuple for Sidecar Day-0 Enforcing=1."""
    items: List[QueryItem] = []

    # Step 1: MS_REC|MS_SLAVE on "/" (post-switch_root system_b root inode = rootfs)
    items += _expand("dijun_sidecar_init", "rootfs", "dir", "getattr search mounton", "step1:MS_REC|MS_SLAVE:/")
    items += _expand("dijun_sidecar_init", "cgroup", "dir", "create open read write getattr search add_name remove_name rmdir mounton", "step1:host_cg1")
    items += _expand("dijun_sidecar_init", "cgroup", "file", "open read write getattr", "step1:host_cg1_procs")
    items += _expand("dijun_sidecar_init", "cgroup", "filesystem", "getattr", "step1:sc_hw_ctl_statfs_cg1")
    items += _expand("dijun_sidecar_init", "device", "filesystem", "getattr", "step1:sc_hw_ctl_statfs_devtmpfs")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_init", "capability", "chown dac_override dac_read_search fowner fsetid mknod net_admin setgid setpcap setuid sys_admin sys_chroot sys_nice sys_resource", "step1..8:caps")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_init", "capability2", "bpf perfmon block_suspend", "step2:bpf_devcg")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_init", "bpf", "map_create map_read map_write prog_load prog_run", "step2:bpf_devcg")

    # Step 2..6: tmpfs, cgroup2, proc, devpts, binderfs, labeledfs, overlay
    items += _expand("dijun_sidecar_init", "tmpfs", "filesystem", "getattr mount remount unmount", "step3..4:tmpfs_sb")
    items += _expand("dijun_sidecar_init", "tmpfs", "dir", "getattr open read search write add_name remove_name create rmdir setattr mounton", "step2..4:tmpfs_roots")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_tmpfs", "dir", "getattr open read search write add_name remove_name create rmdir setattr mounton", "step3..6:private_tmpfs_dir")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_tmpfs", "file", "getattr open read write create unlink setattr mounton", "step3..4:private_tmpfs_file")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_tmpfs", "lnk_file", "getattr read create unlink setattr", "step3..4:private_tmpfs_lnk")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_tmpfs", "chr_file", "getattr open read write create unlink setattr relabelfrom", "step4:private_dev_mknod_rpmb_relabel")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_tmpfs", "sock_file", "getattr open read write create unlink setattr", "step7:private_dev_socket")
    items += _expand("dijun_sidecar_tmpfs", "tmpfs", "filesystem", "associate", "step3:tmpfs_assoc")
    items += _expand("dijun_sidecar_loop_dev", "tmpfs", "filesystem", "associate", "step3:loop_mknod_assoc")
    items += _expand("dijun_sidecar_init", "labeledfs", "filesystem", "getattr mount remount unmount relabelfrom", "step3:erofs_overlay_ufs")
    items += _expand("dijun_sidecar_init", "cgroup2", "filesystem", "getattr mount unmount", "step2:cgroup2")
    items += _expand("dijun_sidecar_init", "cgroup2", "dir", "create open read write getattr search add_name remove_name rmdir mounton", "step2:cgroup2_dir")
    items += _expand("dijun_sidecar_init", "proc_file", "filesystem", "getattr mount unmount", "step3:proc")
    items += _expand("dijun_sidecar_init", "devpts", "filesystem", "getattr mount unmount", "step4:devpts")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_binder_dev", "filesystem", "getattr mount unmount", "step5:binderfs")
    items += _expand("dijun_sidecar_binder_dev", "dijun_sidecar_binder_dev", "filesystem", "associate", "step5:binderfs_assoc")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "getattr open read write setattr ioctl", "step5:binder_nodes")

    # sc_hw_ctl.c:600-611 first-boot /dev/rpmb0 -> dev_file relabel & tee-supplicant MiTEE RPMB chain
    items += _expand("dijun_sidecar_init", "dev_file", "chr_file", "getattr setattr relabelfrom relabelto", "hwctl:rpmb_relabelto")
    items += _expand("dev_file", "tmpfs", "filesystem", "associate", "hwctl:dev_file_tmpfs_assoc")
    items += _expand("dijun_sidecar_tee", "dev_file", "chr_file", "getattr open read write ioctl", "tee:rpmb_sfs_access")

    # Step 3: context= mounts (hooks.c:826-854 requires BOTH relabelto AND relabelfrom)
    for ftype in ("dijun_sidecar_file", "dijun_modem_fw_file", "dijun_nvdata_file"):
        items += _expand("dijun_sidecar_init", ftype, "filesystem", "getattr mount relabelfrom relabelto unmount", f"step3:context={ftype}")
        items += _expand("init", ftype, "filesystem", "getattr mount relabelfrom relabelto unmount", f"fstab:context={ftype}")
        items += _expand(ftype, ftype, "filesystem", "associate", f"step3:context_self_assoc={ftype}")

    # Step 3..4: single-file/dir MS_BIND, IPC socket, camera captures, nvdata copy, loop relabel, /dev/block lookup
    items += _expand("dijun_sidecar_init", "dijun_nvdata_file", "dir", "getattr open read search", "step3:nvdata_ro_dir")
    items += _expand("dijun_sidecar_init", "dijun_nvdata_file", "file", "getattr open read", "step3:nvdata_ro_file")
    items += _expand("dijun_sidecar_init", "dijun_nvdata_file", "lnk_file", "getattr read", "step3:nvdata_ro_lnk")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_socket", "dir", "getattr open read search write add_name remove_name create setattr mounton relabelto", "step4:ipc_sock_dir")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_file", "file", "getattr open read map execute mounton", "step3:bind_sidecar_file")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_exec", "file", "getattr open read map execute execute_no_trans entrypoint mounton", "step3:bind_sidecar_exec")
    items += _expand("dijun_sidecar_init", "dijun_cam_still_file", "dir", "add_name create getattr open read search setattr write", "step3:cam_captures")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_data_file", "dir", "getattr open read search write add_name remove_name create rmdir setattr mounton", "step3:data_vendor")
    items += _expand("dijun_sidecar_init", "data_chipset_file", "dir", "getattr search", "step3:day0_chipset_stage")
    items += _expand("dijun_sidecar_init", "data_chipset_el1_file", "dir", "getattr search", "step3:userauth_el1")
    items += _expand("dijun_sidecar_init", "dijun_userauth_data_file", "dir", "getattr search", "step3:userauth_ro")
    items += _expand("dijun_sidecar_init", "dev_unix_file", "dir", "getattr search write add_name create", "step4:dev_unix")
    items += _expand("dijun_sidecar_init", "dev_unix_socket", "dir", "getattr open read search write add_name create remove_name setattr", "step4:dev_unix_socket")
    items += _expand("dijun_sidecar_init", "dijun_sidecar_loop_dev", "blk_file", "create open read write getattr setattr ioctl unlink relabelfrom relabelto", "step3..4:private_loop")
    items += _expand("dijun_sidecar_init", "dev_block_file", "dir", "getattr open read search", "step3:dev_block_dir")
    items += _expand("dijun_sidecar_init", "dev_block_file", "lnk_file", "getattr read", "step3:dev_block_lnk")
    items += _expand("dijun_sidecar_init", "dev_block_file", "blk_file", "getattr open read", "step3:dev_block_ro")
    items += _expand("dijun_sidecar_init", "dev_block_volfile", "dir", "getattr search", "step3:dev_block_root_volfile")
    items += _expand("dijun_sidecar_init", "dev_block_volfile", "lnk_file", "getattr read", "step3:dev_block_lnk_volfile")

    # Step 4: whitelisted host /dev/* & /vendor/* RO probes
    for ddir in ("dev_snd_file", "dev_dma_heap_file", "dev_graphics_file", "dev_bsg"):
        items += _expand("dijun_sidecar_init", ddir, "dir", "getattr open read search", f"step4:host_dir:{ddir}")
    items += _expand("dijun_sidecar_init", "dev_input_file", "dir", "search", "step4:host_dir:dev_input_file")
    for dchr in (
        "dev_null_file", "dev_zero_file", "dev_full", "dev_random_file", "dev_hwrng",
        "dev_ptmx", "tty_device", "dev_kmsg_file", "dev_ashmem_file",
        "dev_binder_file", "dev_hwbinder_file", "dev_vndbinder_file", "dev_input_file",
        "dev_snd_file", "dev_dma_heap_file", "dev_graphics_file", "dev_mali",
        "dev_dijun_vpu", "dev_dijun_nfc", "dev_uhid_file", "dev_uinput",
        "dev_v_file", "dev_video_file", "dev_media_file", "dev_tee_file",
        "dev_thp", "dev_xr_dmabuf", "dev_xring_dtof", "dev_xring_xvp",
        "dev_xrisp_mgr", "dev_ois", "dev_bsg",
        "dijun_npu_device", "dijun_wwan_dev", "dijun_xiaomi_fp_dev",
    ):
        items += _expand("dijun_sidecar_init", dchr, "chr_file", "getattr", f"step4:host_chr:{dchr}")
    items += _expand("dijun_sidecar_init", "vendor_lib_file", "dir", "getattr open read search", "step3:mali_hybris_dir")
    items += _expand("dijun_sidecar_init", "vendor_bin_file", "dir", "getattr search", "step3:host_bin_dir")
    items += _expand("dijun_sidecar_init", "vendor_etc_file", "dir", "getattr search", "step3:host_etc_dir")
    items += _expand("dijun_sidecar_init", "vendor_file", "dir", "getattr open read search", "step3:nested_erofs_init_dir")
    items += _expand("dijun_sidecar_init", "vendor_file", "file", "getattr open read", "step3:nested_erofs_init_file")
    items += _expand("dijun_sidecar_init", "vendor_file", "lnk_file", "getattr read", "step3:nested_erofs_init_lnk")
    items += _expand("dijun_sidecar_init", "dijun_hw_diag_exec", "file", "getattr open read map execute execute_no_trans", "wait:fp_mfp_ctl")
    items += _expand("dijun_sidecar_init", "dijun_nsfs_file", "file", "getattr open read", "hwctl:setns_nsfs")

    # Step 0 / Step 8 / dijun_sidecar_wait / dijun_data_seed
    items += _expand("dijun_sidecar_init", "dijun_sidecar_init", "process", "fork sigchld sigkill sigstop signull signal setsched setrlimit setexec setcurrent getcap setcap", "step8:proc_self")
    items += _expand("dijun_sidecar_init", "init", "dir", "getattr search", "step1:proc_1_ns")
    items += _expand("dijun_sidecar_init", "init", "file", "read", "step1:proc_1_ns_ptrace_read")
    items += _expand("dijun_sidecar_init", "init", "lnk_file", "getattr read", "step1:proc_1_ns_lnk")
    items += _expand("dijun_sidecar_init", "dev_file", "file", "getattr open read write create unlink rename", "wait:ready_flag")
    items += _expand("dijun_sidecar_init", "dijun_hap_installd_data_file", "dir", "create getattr search write add_name", "seed:catalog_dir")

    # Step 8: all 11 Sidecar child domains
    for dom in SIDECAR_CHILD_DOMAINS:
        items += _expand("dijun_sidecar_init", dom, "process", "transition siginh rlimitinh noatsecure signal sigkill sigstop signull", f"step8:spawn:{dom}")
        items += _expand(dom, "dijun_sidecar_init", "fd", "use", f"step8:fd_use:{dom}")
        items += _expand(dom, "dijun_sidecar_init", "process", "sigchld", f"step8:sigchld:{dom}")
        items += _expand(dom, "dijun_sidecar_init", "unix_stream_socket", "connectto", f"step7:prop_svc:{dom}")
        items += _expand("dijun_sidecar_init", dom, "unix_stream_socket", "connectto", f"wait:sock_probe:{dom}")
        items += _expand(dom, "vendor_file", "dir", "getattr open read search", f"nested_erofs:ro_dir:{dom}")
        items += _expand(dom, "vendor_file", "file", "getattr map open read", f"nested_erofs:ro_file:{dom}")
        items += _expand(dom, "vendor_file", "lnk_file", "getattr read", f"nested_erofs:ro_lnk:{dom}")
        items += _expand(dom, "tmpfs", "dir", "getattr search", f"pivot_root:tmpfs_root:{dom}")
        items += _expand(dom, "dijun_sidecar_file", "filesystem", "getattr", f"step8:statfs_sidecar_fs:{dom}")

    for dom in ("dijun_sidecar_ril", "dijun_ril_bridge"):
        items += _expand(dom, "dijun_nvdata_file", "filesystem", "getattr", f"step8:statfs_nvdata:{dom}")
        items += _expand(dom, "dijun_modem_fw_file", "filesystem", "getattr", f"step8:statfs_modem_fw:{dom}")

    # Dynamic hot-synced /dev/* mknod char nodes
    for dom in ("dijun_sidecar_bridge", "dijun_sidecar_cam", "dijun_sidecar_audio", "dijun_sidecar_ril", "dijun_ril_bridge", "dijun_sidecar_fp"):
        items += _expand(dom, "dijun_sidecar_tmpfs", "chr_file", "getattr ioctl map open read write", f"step8:dynamic_dev_chr:{dom}")

    items += _expand("dijun_sidecar_audio", "dijun_sidecar_init", "unix_stream_socket", "accept getattr getopt listen read setopt shutdown write", "step8:vib_seqpacket")
    items += _expand("dijun_sidecar_bridge", "vendor_lib_file", "lnk_file", "getattr read", "step3:mali_hybris_lnk")
    items += _expand("dijun_sidecar_cam", "vendor_lib_file", "dir", "getattr open read search", "step3:cam_vendor_lib_dir")
    items += _expand("dijun_sidecar_cam", "vendor_lib_file", "lnk_file", "getattr read", "step3:mali_hybris_lnk_cam")
    items += _expand("dijun_sidecar_bridge", "dijun_sidecar_socket", "file", "setattr", "step8:bridge_pid_chmod")
    items += _expand("dijun_sidecar_fp", "dijun_sec_state_file", "dir", "setattr", "step8:fp_sec_dir")
    items += _expand("dijun_sidecar_fp", "dijun_userauth_data_file", "dir", "getattr search", "step8:fp_userauth_ro_dir")
    items += _expand("dijun_sidecar_fp", "dijun_userauth_data_file", "file", "getattr open read", "step8:fp_userauth_ro_file")
    items += _expand("dijun_sidecar_fp", "dijun_sidecar_fp", "capability", "fsetid", "r3p1:fp_bridge_fsetid")
    items += _expand("dijun_sidecar_ril", "tmpfs", "dir", "add_name create remove_name rmdir setattr write", "step8:ril_nvdata_tmpfs_root")

    # Host caller -> Sidecar IPC chains (HUKS, fscrypt storage_daemon, Gatekeeper, Fingerprint)
    items += _expand("huks_service", "dev_unix_file", "dir", "search", "huks:dev_unix")
    items += _expand("huks_service", "dev_unix_socket", "dir", "search", "huks:dev_unix_socket")
    items += _expand("huks_service", "dijun_sidecar_socket", "dir", "getattr search", "huks:sock_dir")
    items += _expand("huks_service", "dijun_sidecar_socket", "sock_file", "getattr open write", "huks:km_sock")
    items += _expand("huks_service", "dijun_sidecar_bridge", "unix_stream_socket", "connectto", "huks:connect_bridge")
    items += _expand("storage_daemon", "dijun_sidecar_socket", "dir", "search", "fscrypt:sock_dir")
    items += _expand("storage_daemon", "dijun_sidecar_socket", "sock_file", "write", "fscrypt:km_sock")
    items += _expand("storage_daemon", "dijun_sidecar_bridge", "unix_stream_socket", "connectto", "fscrypt:connect_bridge")
    items += _expand("pin_auth_host", "dijun_sidecar_socket", "sock_file", "write", "pin_auth:gk_sock")
    items += _expand("pin_auth_host", "dijun_sidecar_bridge", "unix_stream_socket", "connectto", "pin_auth:connect_bridge")
    items += _expand("fingerprint_auth_host", "dijun_sidecar_socket", "sock_file", "write", "fp_auth:fp_sock")
    items += _expand("fingerprint_auth_host", "dijun_sidecar_fp", "unix_stream_socket", "connectto", "fp_auth:connect_fp")
    items += _expand("fingerprint_auth_host", "dijun_sidecar_bridge", "unix_stream_socket", "connectto", "fp_auth:connect_bridge")

    # Required ioctl xperms (mount + real-silicon R3 Phase-1 closures)
    items.append(("dijun_sidecar_init", "dijun_sidecar_binder_dev", "chr_file", "ioctl", "0x6201", "step5:BINDER_CTL_ADD"))
    items.append(("dijun_sidecar_init", "dev_loop_control_file", "chr_file", "ioctl", "0x4c82", "step3:LOOP_CTL_GET_FREE"))
    for code in range(0x4C00, 0x4C0B):
        items.append(("dijun_sidecar_init", "dijun_sidecar_loop_dev", "blk_file", "ioctl", f"0x{code:04x}", "step3:private_loop_ioctl"))
    for code in ("0xf501", "0xf502", "0xf50c"):
        items.append(("dijun_sidecar_audio", "dijun_sidecar_data_file", "file", "ioctl", code, "r3p1:audio_db_f2fs_ioctl"))
    for code in ("0x5430", "0x5431"):
        items.append(("dijun_sidecar_ril", "dev_pts_file", "chr_file", "ioctl", code, "r3p1:ril_ptmx_ioctl"))

    return items


def build_required_trans_matrix() -> List[TransItem]:
    """Return required type_transition assertions checked via avtab_query T."""
    return [
        ("init", "dijun_sidecar_exec", "process", "dijun_sidecar_init", "step0:init_to_sidecar"),
        ("chipset_init", "dijun_sidecar_exec", "process", "dijun_sidecar_init", "step0:chipset_init_to_sidecar"),
        ("dijun_sidecar_init", "tmpfs", "blk_file", "dijun_sidecar_loop_dev", "step3:tmpfs_loop_mknod"),
        ("dijun_sidecar_init", "dijun_sidecar_tmpfs", "blk_file", "dijun_sidecar_loop_dev", "step3:private_tmpfs_loop_mknod"),
    ]


def build_required_deny_matrix() -> List[QueryItem]:
    """Return security redlines and cross-domain isolation bounds that MUST remain DENIED."""
    items: List[QueryItem] = []
    items += _expand("dijun_sidecar_init", "dev_dri_file", "dir", "search open read write", "redline:no_dri_dir")
    items += _expand("dijun_sidecar_init", "dev_dri_file", "chr_file", "getattr open read write ioctl", "redline:no_dri_chr")
    items += _expand("dijun_sidecar_init", "dev_rpmb_file", "chr_file", "getattr open read write ioctl", "redline:no_rpmb")
    items += _expand("dijun_sidecar_init", "dev_block_file", "blk_file", "write append", "redline:no_raw_ufs_write")
    items.append(("dijun_sidecar_init", "dev_block_file", "blk_file", "ioctl", "0x4c00", "redline:no_raw_block_loop_ioctl"))
    items += _expand("dijun_sidecar_init", "dev_block_volfile", "blk_file", "open read write ioctl", "redline:no_volfile_blk")
    items += _expand("dijun_sidecar_init", "unlabeled", "dir", "mounton search write", "redline:no_unlabeled_dir")
    items += _expand("dijun_sidecar_init", "unlabeled", "file", "open read write", "redline:no_unlabeled_file")
    items += _expand("dijun_sidecar_init", "system_file", "dir", "mounton write add_name create", "redline:no_system_file_mounton")
    items += _expand("dijun_sidecar_init", "rootfs", "dir", "write add_name create unlink rmdir", "redline:no_rootfs_write")
    items += _expand("dijun_sidecar_init", "rootfs", "filesystem", "mount remount unmount", "redline:no_rootfs_fs_mount")
    items += _expand("dijun_sidecar_init", "init", "file", "open write append", "redline:init_proc_no_open_write")
    items += _expand("dijun_sidecar_init", "vendor_lib_file", "file", "write unlink", "redline:no_vendor_lib_mutate")
    items += _expand("dijun_sidecar_init", "data_parameters", "file", "write create setattr unlink rename", "redline:no_data_params_write")
    items.append(("dijun_sidecar_init", "dev_at_file", "chr_file", "ioctl", "0x4112", "redline:no_dev_at_4112"))
    items += _expand("dijun_sidecar_fp", "dijun_userauth_data_file", "file", "write create unlink setattr append", "redline:userauth_strictly_ro")
    # tee-supplicant must ONLY access /dev/rpmb0 after explicit relabel to dev_file
    items += _expand("dijun_sidecar_tee", "dijun_sidecar_tmpfs", "chr_file", "open read write", "redline:tee_no_unrelabeled_tmpfs_chr")

    baseline_vendor_exec = {"dijun_sidecar_tee", "dijun_sidecar_ril", "dijun_ril_bridge"}
    for dom in SIDECAR_CHILD_DOMAINS:
        perms = "write append create unlink"
        if dom not in baseline_vendor_exec:
            perms += " execute"
        items += _expand(dom, "vendor_file", "file", perms, f"redline:vendor_file_ro:{dom}")
        items += _expand(dom, "rootfs", "dir", "mounton", f"redline:child_no_rootfs_mounton:{dom}")

    # Zero leakage to the 22 non-Sidecar members of dijun_sidecar_domain
    for dom in NON_SIDECAR_DOMAIN_MEMBERS:
        if dom not in _BASELINE_NON_SIDECAR_CONN_TO_INIT:
            items += _expand(dom, "dijun_sidecar_init", "unix_stream_socket", "connectto", f"redline:no_non_sidecar_to_init:{dom}")
        items += _expand("dijun_sidecar_init", dom, "unix_stream_socket", "connectto", f"redline:no_init_to_non_sidecar:{dom}")
        dir_perms = "getattr open read" + ("" if dom in _BASELINE_NON_SIDECAR_VENDOR_DIR_SEARCH else " search")
        items += _expand(dom, "vendor_file", "dir", dir_perms, f"redline:no_non_sidecar_vendor_dir:{dom}")
        items += _expand(dom, "vendor_file", "file", "getattr map open read", f"redline:no_non_sidecar_vendor_file:{dom}")
        items += _expand(dom, "vendor_file", "lnk_file", "getattr read", f"redline:no_non_sidecar_vendor_lnk:{dom}")
    return items


def audit_cil_text(text: str) -> List[str]:
    """Static safety and hygiene check on selinux_r3p1_sidecar_mount_delta.cil."""
    errors: List[str] = []
    if "\u00b7" in text:
        errors.append("CIL contains forbidden U+00B7 middle-dot character")
    if re.search(r"/home/[a-zA-Z0-9_.-]+", text):
        errors.append("CIL contains host /home/<user> path leak")

    depth = 0
    seen_tuples = set()
    seen_xtuples = set()
    seen_trans = set()
    forbidden_heads = {
        "neverallow", "neverallowx", "dontaudit", "dontauditx",
        "permissive", "typepermissive", "typeattributeset",
    }
    forbidden_tokens = {
        # High-risk targets
        "unlabeled", "unlabeled_40", "dev_dri_file", "dev_dri_file_40",
        "dev_rpmb_file", "dev_rpmb_file_40", "sh_exec", "sh_exec_40",
        "data_parameters", "data_parameters_40", "dev_at_file", "dev_at_file_40",
        "system_file", "system_file_40",
        # Broad attributes banned to prevent multi-domain permission leakage
        "dijun_sidecar_domain", "dijun_w40_service_domain", "dijun_w41r5_service_domain",
        "domain", "domain_40", "native_chipset_domain", "native_system_domain",
        "hap_domain", "file_attr", "dev_attr",
    }

    allow_rx = re.compile(
        r"^\(allow\s+(\S+)\s+(\S+)\s+\((\S+)\s+\(([^()]+)\)\)\)$"
    )
    allowx_rx = re.compile(
        r"^\(allowx\s+(\S+)\s+(\S+)\s+\(ioctl\s+(\S+)\s+\(([^()]+)\)\)\)$"
    )
    trans_rx = re.compile(
        r"^\(typetransition\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\)$"
    )
    hex_rx = re.compile(r"^0x[0-9a-fA-F]{4}$")

    stmt_count = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        # Per CIL specification, a single semicolon starts a line comment.
        code = raw.split(";", 1)[0].strip()
        if not code:
            continue
        stmt_count += 1
        for ch in code:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth < 0:
                    errors.append(f"line {lineno}: unbalanced closing parenthesis")
                    return errors
        tokens = re.findall(r"[a-zA-Z0-9_]+", code)
        if not tokens:
            continue
        head = tokens[0]
        if head in forbidden_heads:
            errors.append(f"line {lineno}: forbidden directive '{head}'")
        elif head not in {"allow", "allowx", "typetransition"}:
            errors.append(f"line {lineno}: unexpected top-level directive '{head}'")
        for tok in tokens:
            if tok in forbidden_tokens:
                errors.append(f"line {lineno}: forbidden security/attribute token '{tok}'")

        if head == "allow":
            m = allow_rx.match(code)
            if not m:
                errors.append(f"line {lineno}: malformed single-line allow rule: {code}")
                continue
            sc, tc, cls, perms_s = m.groups()
            sc_n = _norm_type(sc)
            tc_n = sc_n if tc == "self" else _norm_type(tc)
            perms = perms_s.split()
            if tc_n == "dev_block_file" and cls == "blk_file":
                if any(p in ("write", "append", "ioctl") for p in perms):
                    errors.append(f"line {lineno}: forbidden raw block write/ioctl on {tc}")
            if tc_n == "dev_block_volfile" and cls == "blk_file":
                errors.append(f"line {lineno}: forbidden blk_file grant on {tc}")
            if tc_n == "rootfs":
                if sc_n != "dijun_sidecar_init":
                    errors.append(f"line {lineno}: rootfs rule restricted strictly to dijun_sidecar_init, got '{sc}'")
                if cls != "dir" or set(perms) != {"mounton"}:
                    errors.append(f"line {lineno}: rootfs rule must be strictly (dir (mounton)), got ({cls} ({perms_s}))")
            if tc_n == "init":
                if sc_n != "dijun_sidecar_init":
                    errors.append(f"line {lineno}: init target rule restricted to dijun_sidecar_init, got '{sc}'")
                bad_init_perms = {
                    "write", "append", "create", "unlink", "open", "setattr",
                    "ptrace", "transition", "dyntransition", "sigkill", "signal",
                    "setexec", "setcurrent",
                }
                if cls not in ("dir", "file", "lnk_file") or any(p in bad_init_perms for p in perms):
                    errors.append(f"line {lineno}: init target rule must be strictly read-only /proc/1/ns probe")
            if tc_n == "vendor_file" and any(
                p in ("write", "append", "create", "unlink", "setattr", "rename", "execute", "execute_no_trans", "entrypoint", "mounton")
                for p in perms
            ):
                errors.append(f"line {lineno}: vendor_file grant must be strictly read-only")
            if tc_n in ("vendor_lib_file", "vendor_bin_file", "vendor_etc_file") and any(
                p in ("write", "append", "create", "unlink", "setattr", "rename", "mounton")
                for p in perms
            ):
                errors.append(f"line {lineno}: {tc} grant must be strictly read-only")
            if tc_n == "dijun_userauth_data_file" and any(
                p in ("write", "append", "create", "unlink", "setattr", "rename")
                for p in perms
            ):
                errors.append(f"line {lineno}: dijun_userauth_data_file grant must be strictly read-only")
            for p in perms:
                key = (sc_n, tc_n, cls, p)
                if key in seen_tuples:
                    errors.append(f"line {lineno}: duplicate normalized allow tuple {key}")
                seen_tuples.add(key)

        elif head == "allowx":
            mx = allowx_rx.match(code)
            if not mx:
                errors.append(f"line {lineno}: malformed single-line allowx rule: {code}")
                continue
            sc, tc, cls, cmds_s = mx.groups()
            sc_n = _norm_type(sc)
            tc_n = sc_n if tc == "self" else _norm_type(tc)
            if tc_n in ("dev_block_file", "dev_block_volfile", "dev_at_file", "dev_dri_file", "dev_rpmb_file"):
                errors.append(f"line {lineno}: forbidden allowx target '{tc}'")
            for cmd in cmds_s.split():
                if not hex_rx.match(cmd):
                    errors.append(f"line {lineno}: allowx command must be explicit 4-hex literal, got '{cmd}'")
                    continue
                xkey = (sc_n, tc_n, cls, cmd.lower())
                if xkey in seen_xtuples:
                    errors.append(f"line {lineno}: duplicate normalized allowx tuple {xkey}")
                seen_xtuples.add(xkey)

        elif head == "typetransition":
            mt = trans_rx.match(code)
            if not mt:
                errors.append(f"line {lineno}: malformed single-line typetransition rule: {code}")
                continue
            sc, tc, cls, nt = mt.groups()
            sc_n, tc_n, nt_n = _norm_type(sc), _norm_type(tc), _norm_type(nt)
            if sc_n != "dijun_sidecar_init" or cls != "blk_file" or nt_n != "dijun_sidecar_loop_dev":
                errors.append(
                    f"line {lineno}: typetransition restricted to dijun_sidecar_init blk_file -> dijun_sidecar_loop_dev"
                )
            tkey = (sc_n, tc_n, cls)
            if tkey in seen_trans:
                errors.append(f"line {lineno}: duplicate normalized typetransition key {tkey}")
            seen_trans.add(tkey)

    if depth != 0:
        errors.append(f"unbalanced parentheses at EOF (depth={depth})")
    if stmt_count == 0:
        errors.append("CIL file contains zero active statements")
    return errors


def parse_stats_line(stats_out: str) -> Dict[str, int]:
    """Parse `STATS vers=31 mls=1 ...` from `avtab_query <pol> --stats`."""
    res: Dict[str, int] = {}
    for tok in stats_out.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            try:
                res[k] = int(v)
            except ValueError:
                pass
    return res


def run_policy_gate(
    avtab_query: pathlib.Path,
    policy: pathlib.Path,
    expect_nodontaudit: bool = False,
    allow_matrix: Optional[Sequence[QueryItem]] = None,
    deny_matrix: Optional[Sequence[QueryItem]] = None,
    trans_matrix: Optional[Sequence[TransItem]] = None,
) -> Dict[str, object]:
    """Run avtab_query stats + full positive/negative/transition matrix against one policy."""
    if not avtab_query.is_file():
        raise FileNotFoundError(f"avtab_query not found: {avtab_query}")
    if not policy.is_file():
        raise FileNotFoundError(f"policy not found: {policy}")

    allow_items = list(allow_matrix if allow_matrix is not None else build_required_allow_matrix())
    deny_items = list(deny_matrix if deny_matrix is not None else build_required_deny_matrix())
    trans_items = list(trans_matrix if trans_matrix is not None else build_required_trans_matrix())

    st_cp = subprocess.run(
        [str(avtab_query), str(policy), "--stats"],
        text=True,
        capture_output=True,
        check=True,
    )
    stats = parse_stats_line(st_cp.stdout)
    stat_errors: List[str] = []
    if stats.get("vers") != 31:
        stat_errors.append(f"expected policy vers=31, got {stats.get('vers')}")
    if stats.get("perm") != 0:
        stat_errors.append(f"expected perm=0 (zero permissive domains), got {stats.get('perm')}")
    if expect_nodontaudit:
        if stats.get("auditdeny") != 0:
            stat_errors.append(f"expected auditdeny=0 on -D policy, got {stats.get('auditdeny')}")
        if stats.get("xdontaudit") != 0:
            stat_errors.append(f"expected xdontaudit=0 on -D policy, got {stats.get('xdontaudit')}")

    q_lines = [
        f"Q {sc} {tc} {cls} {p}" + (f" {hx}" if hx else "")
        for sc, tc, cls, p, hx, _ in (allow_items + deny_items)
    ] + [
        f"T {sc} {tc} {cls} {nt}"
        for sc, tc, cls, nt, _ in trans_items
    ]
    q_cp = subprocess.run(
        [str(avtab_query), str(policy)],
        input="\n".join(q_lines) + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    outs = q_cp.stdout.splitlines()
    if len(outs) != len(q_lines):
        raise RuntimeError(
            f"avtab_query output count mismatch: got {len(outs)}, expected {len(q_lines)}"
        )

    n_allow = len(allow_items)
    n_deny = len(deny_items)

    allow_failures: List[Dict[str, str]] = []
    for (sc, tc, cls, p, hx, reason), out in zip(allow_items, outs[:n_allow]):
        verdict = out.split()[0] if out.strip() else "EMPTY"
        if verdict != "ALLOW":
            allow_failures.append(
                {
                    "sc": sc, "tc": tc, "tclass": cls, "perm": p,
                    "ioctl": hx or "", "reason": reason, "output": out,
                }
            )

    deny_failures: List[Dict[str, str]] = []
    for (sc, tc, cls, p, hx, reason), out in zip(deny_items, outs[n_allow : n_allow + n_deny]):
        verdict = out.split()[0] if out.strip() else "EMPTY"
        if verdict not in ("DENY", "XDENY"):
            deny_failures.append(
                {
                    "sc": sc, "tc": tc, "tclass": cls, "perm": p,
                    "ioctl": hx or "", "reason": reason, "output": out,
                }
            )

    trans_failures: List[Dict[str, str]] = []
    for (sc, tc, cls, nt, reason), out in zip(trans_items, outs[n_allow + n_deny :]):
        verdict = out.split()[0] if out.strip() else "EMPTY"
        if verdict != "TRANS_OK":
            trans_failures.append(
                {
                    "sc": sc, "tc": tc, "tclass": cls, "new_type": nt,
                    "reason": reason, "output": out,
                }
            )

    passed = (not stat_errors) and (not allow_failures) and (not deny_failures) and (not trans_failures)
    return {
        "policy": policy.name,
        "expect_nodontaudit": expect_nodontaudit,
        "stats_raw": st_cp.stdout.strip(),
        "stats": stats,
        "stat_errors": stat_errors,
        "allow_checked": n_allow,
        "allow_passed": n_allow - len(allow_failures),
        "allow_failures": allow_failures,
        "deny_checked": n_deny,
        "deny_passed": n_deny - len(deny_failures),
        "deny_failures": deny_failures,
        "trans_checked": len(trans_items),
        "trans_passed": len(trans_items) - len(trans_failures),
        "trans_failures": trans_failures,
        "passed": passed,
    }


def _safe_ledger_label(ledger_path: pathlib.Path) -> str:
    """Build an unambiguous ledger label without leaking /home/<user> prefixes."""
    parts = ledger_path.parts
    if "outputs" in parts:
        idx = parts.index("outputs")
        return "/".join(parts[idx:])
    tail = parts[-2:] if len(parts) >= 2 else parts
    joined = "/".join(tail)
    if re.search(r"(^|/)home/", joined):
        return ledger_path.name
    return joined


def audit_ledger_early_serial_gap(
    ledger_path: pathlib.Path, max_first_serial: int = 50
) -> Dict[str, object]:
    """Detect early-boot audit serial loss or incomplete Phase-1 JSONL ledgers.

    When auditd starts after fs stage (post-fs-data), early serials 1..N are
    dropped before capture (R2 boot_1=792, R2 boot_2=816, R3 Phase-1 boot_1=497).
    Empty ledgers or ledgers with zero parseable serials are flagged via
    incomplete_ledger=True so they cannot silently pass as gap-free.
    """
    serial_rx = re.compile(r"audit\(\d+\.\d+:(\d+)\)")
    min_serial: Optional[int] = None
    first_comm: Optional[str] = None
    rows = 0
    for line in ledger_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip("\x00 \t\r\n")
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        rows += 1
        ser_val: Optional[int] = None
        raw_ser = obj.get("serial")
        # Explicitly exclude bool (bool is a subclass of int in Python).
        if isinstance(raw_ser, int) and not isinstance(raw_ser, bool) and raw_ser >= 0:
            ser_val = raw_ser
        elif isinstance(raw_ser, str):
            tail = raw_ser.rsplit(":", 1)[-1] if ":" in raw_ser else raw_ser
            if tail.isdigit():
                ser_val = int(tail)
        if ser_val is None:
            raw_field = str(obj.get("audit_id") or obj.get("raw") or obj.get("msg") or "")
            m = serial_rx.search(raw_field)
            if m:
                ser_val = int(m.group(1))
            elif isinstance(obj.get("audit_id"), str) and ":" in obj["audit_id"]:
                tail = obj["audit_id"].rsplit(":", 1)[-1]
                if tail.isdigit():
                    ser_val = int(tail)
        if ser_val is not None and (min_serial is None or ser_val < min_serial):
            min_serial = ser_val
            first_comm = str(obj.get("comm") or "")
    has_serial = min_serial is not None
    incomplete = (rows == 0) or (not has_serial)
    wrapped = has_serial and (min_serial > max_first_serial)
    return {
        "ledger": ledger_path.name,
        "ledger_label": _safe_ledger_label(ledger_path),
        "valid_rows": rows,
        "has_serial_data": has_serial,
        "incomplete_ledger": incomplete,
        "min_serial": min_serial,
        "dropped_early_serials_est": (min_serial - 1) if (min_serial is not None and min_serial > 1) else 0,
        "first_comm": first_comm,
        "max_first_serial": max_first_serial,
        "early_wrap_detected": wrapped,
    }


def main(argv: Optional[Iterable[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="R3.1 dijun_sidecar_init SELinux anti-regression gate")
    ap.add_argument("--check-cil", type=pathlib.Path, help="Path to CIL delta file to audit statically")
    ap.add_argument("--policy", type=pathlib.Path, help="Compiled binary SELinux policy.31 to query")
    ap.add_argument("--avtab-query", type=pathlib.Path, help="Path to avtab_query binary")
    ap.add_argument("--nodontaudit", action="store_true", help="Assert auditdeny=0 and xdontaudit=0")
    ap.add_argument("--check-ledger", type=pathlib.Path, action="append", default=[], help="JSONL AVC ledger to inspect for early serial gap")
    ap.add_argument("--max-first-serial", type=int, default=50, help="Serial threshold above which early-boot gap is flagged")
    ap.add_argument("--fail-on-ledger-wrap", action="store_true", help="Return non-zero if early-boot gap or incomplete ledger is detected")
    ap.add_argument("--json-out", type=pathlib.Path, help="Optional path to write structured JSON report")
    args = ap.parse_args(list(argv) if argv is not None else None)

    if not args.check_cil and not args.policy and not args.check_ledger:
        ap.error("Specify at least one of --check-cil, --policy, or --check-ledger")

    report: Dict[str, object] = {"overall_passed": True}
    ok = True

    if args.check_cil:
        cil_errs = audit_cil_text(args.check_cil.read_text(encoding="utf-8"))
        report["cil_audit"] = {
            "file": args.check_cil.name,
            "error_count": len(cil_errs),
            "errors": cil_errs,
            "passed": len(cil_errs) == 0,
        }
        if cil_errs:
            ok = False

    if args.policy:
        if not args.avtab_query:
            ap.error("--policy requires --avtab-query")
        pol_res = run_policy_gate(args.avtab_query, args.policy, expect_nodontaudit=args.nodontaudit)
        report["policy_gate"] = pol_res
        if not pol_res["passed"]:
            ok = False

    if args.check_ledger:
        seen_paths = set()
        unique_paths: List[pathlib.Path] = []
        for p in args.check_ledger:
            rp = p.resolve()
            if rp not in seen_paths:
                seen_paths.add(rp)
                unique_paths.append(p)
        ledgers = [audit_ledger_early_serial_gap(p, args.max_first_serial) for p in unique_paths]
        report["ledger_gap_audit"] = ledgers
        if args.fail_on_ledger_wrap and any(x["early_wrap_detected"] or x["incomplete_ledger"] for x in ledgers):
            ok = False

    report["overall_passed"] = ok
    rendered = json.dumps(report, indent=2, sort_keys=False)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
