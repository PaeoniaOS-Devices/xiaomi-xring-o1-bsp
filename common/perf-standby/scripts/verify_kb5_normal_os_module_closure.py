#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mechanical Normal-OS 3-Image Module Closure & Anti-Shadowing Gate for KB-5 (6.18.67-4k LTS).

Verifies the complete normal-OS module closure across:
  1) vendor_boot (VNDRBOOT v4 -> LZ4 legacy -> newc CPIO)
  2) vendor_dlkm (EROFS image or unpacked directory)
  3) vendor      (EROFS image or 13-ko overlay directory)

Enforces all four KB-5 blockers/hygiene rules (Fail-Closed):
  - KB5-P0-BLK1: peri-dvfs.ko present in BOTH vendor_boot and vendor_dlkm; perf-actuator.ko present.
  - KB5-P0-BLK2: xring-xhci-hcd.ko present in BOTH vendor (/lib/modules/xring-xhci-hcd.ko) and vendor_dlkm.
  - KB5-P0-BLK3: All 13 vendor replacement .ko present with target vermagic, 0 legacy 6.18.32/6.18.21 .ko
                 remnants across all 3 partitions, and 0 cross-partition SHA-256 drift.
  - KB5-P1-HYG4: Retired dijun_pps_smartfv_unlock.ko and forbidden kmod_protect.ko absent from all 3.
  - 213/213 active normal-OS baseline coverage (0 gaps) + peri_dvfs -> expected 214 live modules.
  - Optional full cryptographic CMS verify (--cert), ABI gate (--abi-gate + --symvers),
    KCFI gate (--kcfi-gate + --kcfi-typeids), and non-stub gate (--non-stub-gate).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

EXPECTED_VERMAGIC_DEFAULT = "6.18.67-4k SMP preempt mod_unload modversions aarch64"
EXPECTED_VERMAGIC_61870 = "6.18.70-4k SMP preempt mod_unload modversions aarch64"
MODULE_SIG_MARKER = b"~Module signature appended~\n"
LZ4_LEGACY_MAGIC = b"\x02\x21\x4c\x18"
LEGACY_KVER_MARKERS = (b"6.18.32-4k", b"6.18.21-")
LEGACY_KVER_MARKERS_61870 = (b"6.18.67-4k", b"6.18.32-4k", b"6.18.21-")

HMOS_61870_ADDED_3_MODULES = (
    "dijun_hmos_code_decrypt",
    "dijun_hmos_dubai",
    "dijun_hmos_ucollection",
)

OPTIONAL_ONDEMAND_XHEE2KVM_RELPATH = "lib/modules/xhee2kvm.ko"
OPTIONAL_ONDEMAND_MODULES = frozenset({"xhee2kvm"})
DEFAULT_KMOD_LOADER_C = Path(__file__).resolve().parents[1] / "src/dijun_kmod_loader.c"
SUPPORTED_PROFILES = ("6.18.67", "6.18.70")
_UNSET = object()

VENDOR_13_KO_RELPATHS = (
    "lib/modules/dijun/dijun_hmos_exagear.ko",
    "lib/modules/dijun/dijun_hmos_net_mem_qos.ko",
    "lib/modules/dijun/dijun_hmos_sec_dlp.ko",
    "lib/modules/dijun/dijun_hmos_syscompat.ko",
    "lib/modules/dijun/dijun_hmos_vip_bridge.ko",
    "lib/modules/dijun/dijun_hmos_xpm_codesign.ko",
    "lib/modules/dijun/dijun_wdt_pm_guard.ko",
    "lib/modules/dijun/epfs.ko",
    "lib/modules/dijun/hmdfs.ko",
    "lib/modules/dijun/sharefs.ko",
    "lib/modules/dijun/wlan_drv_gen4m_eap_6639.ko",
    "lib/modules/rust_binder.ko",
    "lib/modules/xring-xhci-hcd.ko",
)

FORBIDDEN_MODULES = frozenset({
    "dijun_pps_smartfv_unlock",
    "kmod_protect",
})

ACTIVE_213_BASELINE = (
    "atf_shmem", "bluetooth", "bq27z561", "btmtk_uart_unify", "cameralog",
    "cfg80211", "charger_partition", "connfem", "conninfra", "cpufreq_xres",
    "dijun_hmos_exagear", "dijun_hmos_ipc", "dijun_hmos_net_mem_qos",
    "dijun_hmos_sec_dlp", "dijun_hmos_syscompat", "dijun_hmos_vip_bridge",
    "dijun_hmos_xpm_codesign", "dijun_rekernel_hmos", "dijun_wdt_pm_guard",
    "dmd", "drm_display_helper", "dse", "dsu_pmu", "dvfs_gov", "dw_apb_rtc",
    "dw_wdt", "dwc_pcie_pmu", "dynamic_readahead", "epfs", "ex_pd_protocol",
    "external_tcpc", "fbe", "flowctrl", "flowctrl_vote", "fsa4480_i2c",
    "gic_routing", "gnss", "gpio_sap_ctrl", "gps_scp", "gpu_hotplug_cdev",
    "gpufreq_cdev", "hidp", "hl7603", "hmdfs", "hpc_cdev", "hpc_mbox",
    "hpc_mem", "hpc_mitee_crypto", "hpc_rpmsg", "hpc_xrp_hw_boot",
    "hpc_xrp_task", "hwid", "ir_spi", "l3_devfreq", "l3_lp_ctrl",
    "mali_kbase", "mca_basic_wireless", "mca_bmd", "mca_buckchg_jeita",
    "mca_business_battery_comp", "mca_business_charger_comp",
    "mca_charge_interface", "mca_charge_mievent", "mca_charger_thermal",
    "mca_common", "mca_connector_antiburn", "mca_event", "mca_hwid",
    "mca_log", "mca_lpd_detect", "mca_parse_dts", "mca_path_control",
    "mca_pd_auth", "mca_platform_bc12_class", "mca_platform_buckchg_class",
    "mca_platform_cp_class", "mca_platform_fg_ic_ops",
    "mca_platform_loadsw_class", "mca_platform_subpmic_cid_class",
    "mca_platform_wireless_class", "mca_protocol_class",
    "mca_protocol_pd_class", "mca_protocol_qc_class", "mca_quick_wireless",
    "mca_smart_charge", "mca_strategy_buckchg", "mca_strategy_class",
    "mca_strategy_fg_class", "mca_strategy_fg_comp", "mca_strategy_quickchg",
    "mca_subpmic_sysfs", "mca_sysfs", "mca_vbat_ovp_monitor",
    "mca_wireless_revchg", "mca_workqueue", "mca_xring_panel",
    "mca_xring_usb", "media_dvfs", "mi_fp", "miev", "mitee",
    "mitee_dynamic_secmem", "mtk_pcie_wwan", "nanosic_platform", "nfc_ese",
    "nfc_i2c", "npu_freq_drv", "npu_freq_qos", "nuvolta_1652",
    "os_cpu_plat_common", "os_cpu_qi", "os_cpu_qs", "os_cpu_vip_sched",
    "pcie_xring", "perf_actuator", "pinctrl_xr", "protocol_pd_manager",
    "ps5169", "redriver", "rfcomm", "rfkill", "rpmsg_ns", "sc8581",
    "sched_penalty", "sched_walt", "securelib", "sharefs", "shub_app_router",
    "shub_boot", "shub_boot_prepare", "shub_conn_ipc_if", "shub_dfx",
    "shub_direct_channel", "shub_ipc_drv", "shub_sensor", "subpmic_sc6601a",
    "subpmic_sc6601a_cid", "subpmic_sc6601a_driver", "synaptics_tcm2",
    "tango32", "tcpc_sc660x", "timesync_eap", "touch_boost", "tui",
    "uwb_sr200", "vi5301", "virtio_rpmsg_bus", "wlan_drv_gen4m_eap_6639",
    "wlan_page_pool", "wmt_chrdev_wifi_connac3", "wwan_gpio_pwrctl",
    "xiaomi_touch_dijun", "xm_battmngr_init", "xm_charger", "xm_power",
    "xm_utils", "xr_bootup_stage1", "xr_clk", "xr_cpufreq", "xr_cpuidle",
    "xr_ddr", "xr_dfx", "xr_doze", "xr_dynamic_governor", "xr_ffa_module",
    "xr_firq", "xr_gpufreq", "xr_hwspinlock", "xr_ip_reset", "xr_ipc",
    "xr_isp", "xr_mem_s1", "xr_nv", "xr_pm_comm", "xr_pmic", "xr_pmic_spmi",
    "xr_regulator", "xr_rpmb", "xr_spi_mmio", "xr_spmi_controller",
    "xr_timestamp", "xr_uart", "xr_ufs", "xr_vote_mng", "xring_ade",
    "xring_amu", "xring_audio_asoc", "xring_audio_hw_soc",
    "xring_audio_hw_third", "xring_avs", "xring_axi_dmac", "xring_drm",
    "xring_dwc3", "xring_hpc", "xring_i2c", "xring_mpam", "xring_noc",
    "xring_ocm", "xring_smmu", "xring_sys_pm", "xring_thermal", "xring_usb",
    "xring_usb_adsp_stub", "xring_usb_phy", "xring_usb_repeater",
    "xring_usb_reset", "xring_vdec", "xring_venc", "xring_vpu_memmap",
    "xring_xhci_hcd", "xrisp_wl28661d", "xrisp_wl28681c", "xrsp_driver",
)

ACTIVE_216_BASELINE_61870 = tuple(sorted(set(ACTIVE_213_BASELINE) | set(HMOS_61870_ADDED_3_MODULES)))


def _strip_c_comments_simple(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def check_kmod_loader_no_autoload_xhee2kvm(kmod_c: Path) -> list[str]:
    """Fail-Closed check that xhee2kvm never enters k_stage2_mods[] or k_late_otg_mods[]."""
    if not kmod_c.is_file():
        return [f"Missing kmod loader source: {kmod_c}"]
    code = _strip_c_comments_simple(kmod_c.read_text(encoding="utf-8"))
    errs: list[str] = []
    for arr_name in ("k_stage2_mods", "k_late_otg_mods"):
        m = re.search(rf"\b{arr_name}\s*\[\s*\]\s*=\s*\{{(.*?)\}}\s*;", code, flags=re.S)
        if not m:
            errs.append(f"Could not locate {arr_name}[] in {kmod_c}")
            continue
        blk = m.group(1)
        for em in re.finditer(r'\{\s*\d+[uU]?\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"', blk):
            mn = norm_mod(em.group(1))
            kf = norm_mod(em.group(2))
            if mn in OPTIONAL_ONDEMAND_MODULES or kf in OPTIONAL_ONDEMAND_MODULES:
                errs.append(f"{arr_name}[] contains forbidden on-demand module {em.group(1)!r}/{em.group(2)!r}")
    return errs


def profile_defaults(profile: str) -> dict[str, Any]:
    if profile == "6.18.67":
        return {
            "active_baseline": ACTIVE_213_BASELINE,
            "expected_vermagic": EXPECTED_VERMAGIC_DEFAULT,
            "expected_vdlkm_count": 247,
            "legacy_kver_markers": LEGACY_KVER_MARKERS,
        }
    if profile == "6.18.70":
        return {
            "active_baseline": ACTIVE_216_BASELINE_61870,
            "expected_vermagic": EXPECTED_VERMAGIC_61870,
            "expected_vdlkm_count": None,
            "legacy_kver_markers": LEGACY_KVER_MARKERS_61870,
        }
    raise ValueError(f"Unsupported profile {profile!r}; expected one of {SUPPORTED_PROFILES}")


def _default_scratch_parent() -> str | None:
    env_tmp = os.environ.get("TMPDIR")
    if env_tmp and not (env_tmp == "/tmp" or env_tmp.startswith("/tmp/") or env_tmp.startswith("/dev/shm")):
        Path(env_tmp).mkdir(parents=True, exist_ok=True)
        return env_tmp
    nvme_dir = Path.home() / ".cache/paeonia-tmp"
    if nvme_dir.is_dir():
        return str(nvme_dir)
    return None


def norm_mod(name: str) -> str:
    base = Path(name).name
    if base.endswith(".ko"):
        base = base[:-3]
    return base.replace("-", "_")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def parse_modinfo_fields(ko_bytes: bytes) -> dict[str, list[str]]:
    """Extract .modinfo section key=value pairs from an ELF64 little-endian .ko."""
    fields: dict[str, list[str]] = {}
    if len(ko_bytes) < 64 or ko_bytes[:4] != b"\x7fELF" or ko_bytes[4] != 2 or ko_bytes[5] != 1:
        return fields
    e_shoff = struct.unpack_from("<Q", ko_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", ko_bytes, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return fields
    if e_shoff + e_shnum * e_shentsize > len(ko_bytes):
        return fields
    shdrs = [
        struct.unpack_from("<IIQQQQIIQQ", ko_bytes, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off, shstr_sz = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
    shstr = ko_bytes[shstr_off : shstr_off + shstr_sz]
    for sh in shdrs:
        end = shstr.find(b"\x00", sh[0])
        if end < 0:
            continue
        sname = shstr[sh[0] : end].decode("utf-8", errors="replace")
        if sname == ".modinfo":
            sec = ko_bytes[sh[4] : sh[4] + sh[5]]
            for item in sec.split(b"\x00"):
                if b"=" in item:
                    k, v = item.split(b"=", 1)
                    ks = k.decode("utf-8", errors="replace")
                    vs = v.decode("utf-8", errors="replace")
                    fields.setdefault(ks, []).append(vs)
            break
    return fields


def strip_pkcs7_sig(ko_bytes: bytes) -> tuple[bytes, bytes | None]:
    if not ko_bytes.endswith(MODULE_SIG_MARKER):
        return ko_bytes, None
    hdr_off = len(ko_bytes) - len(MODULE_SIG_MARKER) - 12
    if hdr_off < 0:
        return ko_bytes, None
    _algo, _hash, id_type, _slen, _klen, _r1, _r2, _r3, sig_len = struct.unpack_from(
        ">BBBBBBBBI", ko_bytes, hdr_off
    )
    if id_type != 2 or sig_len == 0 or sig_len > hdr_off:
        return ko_bytes, None
    sig_start = hdr_off - sig_len
    return ko_bytes[:sig_start], ko_bytes[sig_start:hdr_off]


def verify_cms_single(ko_bytes: bytes, cert_der: Path, scratch_dir: Path, idx: int) -> tuple[bool, str]:
    payload, sig = strip_pkcs7_sig(ko_bytes)
    if sig is None:
        return False, "missing-pkcs7-marker"
    p_pay = scratch_dir / f"cms_{idx}.pay"
    p_sig = scratch_dir / f"cms_{idx}.sig"
    try:
        p_pay.write_bytes(payload)
        p_sig.write_bytes(sig)
        r = subprocess.run(
            [
                "openssl", "cms", "-verify",
                "-binary",
                "-inform", "DER",
                "-in", str(p_sig),
                "-content", str(p_pay),
                "-certfile", str(cert_der),
                "-nointern",
                "-noverify",
                "-out", os.devnull,
            ],
            capture_output=True,
            text=True,
        )
        if r.returncode == 0:
            return True, "ok"
        return False, (r.stderr.strip() or f"rc={r.returncode}")[:180]
    finally:
        if p_pay.exists():
            p_pay.unlink()
        if p_sig.exists():
            p_sig.unlink()


def extract_kos_from_vendor_boot(vboot_path: Path) -> dict[str, bytes]:
    raw = vboot_path.read_bytes()
    if len(raw) < 4096 or raw[:8] != b"VNDRBOOT":
        raise ValueError(f"Not a VNDRBOOT image: {vboot_path}")
    ver, page_size, _ka, _ra, vram_sz = struct.unpack_from("<5I", raw, 8)
    hdr_sz = struct.unpack_from("<I", raw, 2096)[0]
    if ver != 4 or page_size != 4096 or hdr_sz != 2128:
        raise ValueError(f"Unsupported vendor_boot v{ver} page={page_size} hdr={hdr_sz}")
    vram_off = align_up(hdr_sz, page_size)
    vram = raw[vram_off : vram_off + vram_sz]
    if vram[:4] != LZ4_LEGACY_MAGIC:
        raise ValueError("vendor_boot ramdisk is not legacy LZ4")
    cpio = subprocess.run(["lz4", "-dc"], input=vram, check=True, capture_output=True).stdout
    off = 0
    kos: dict[str, bytes] = {}
    n = len(cpio)
    while off + 110 <= n:
        hdr = cpio[off : off + 110]
        if hdr[:6] != b"070701":
            raise ValueError(f"Bad CPIO magic at {off}")
        fsz = int(hdr[54:62], 16)
        nsz = int(hdr[94:102], 16)
        name = cpio[off + 110 : off + 110 + nsz - 1].decode("utf-8", errors="surrogateescape")
        data_off = align_up(off + 110 + nsz, 4)
        data = cpio[data_off : data_off + fsz]
        off = align_up(data_off + fsz, 4)
        if name == "TRAILER!!!":
            break
        if name.endswith(".ko"):
            kos[name.lstrip("/")] = data
    return kos


def extract_kos_from_dir(root_dir: Path) -> dict[str, bytes]:
    kos: dict[str, bytes] = {}
    for p in sorted(root_dir.rglob("*.ko")):
        if p.is_file():
            rel = p.relative_to(root_dir).as_posix()
            kos[rel] = p.read_bytes()
    return kos


def extract_kos_from_erofs(erofs_img: Path, erofs_export_bin: Path, scratch_dir: Path) -> dict[str, bytes]:
    tar_p = scratch_dir / f"{erofs_img.stem}.tar"
    tsv_p = scratch_dir / f"{erofs_img.stem}.tsv"
    subprocess.run(
        [str(erofs_export_bin), str(erofs_img), "--manifest", str(tsv_p), "--tar", str(tar_p)],
        check=True,
        capture_output=True,
    )
    kos: dict[str, bytes] = {}
    with tarfile.open(tar_p, "r", encoding="utf-8", errors="surrogateescape") as tf:
        for m in tf:
            if m.isreg() and m.name.endswith(".ko"):
                rel = m.name.lstrip("./").lstrip("/")
                f = tf.extractfile(m)
                assert f is not None
                kos[rel] = f.read()
    tar_p.unlink()
    tsv_p.unlink()
    return kos


def inspect_closure(
    *,
    vboot_kos: dict[str, bytes],
    vdlkm_kos: dict[str, bytes],
    vendor_kos: dict[str, bytes],
    profile: str = "6.18.67",
    active_baseline: tuple[str, ...] | None = None,
    expected_vermagic: str | None = None,
    expected_vdlkm_count: Any = _UNSET,
    legacy_kver_markers: tuple[bytes, ...] | None = None,
    require_ondemand_xhee2kvm: bool = False,
    kmod_loader_c: Path | None = None,
    require_signed_marker: bool = True,
    cert_der: Path | None = None,
    abi_gate_py: Path | None = None,
    symvers_path: Path | None = None,
    kcfi_gate_py: Path | None = None,
    kcfi_typeids_path: Path | None = None,
    non_stub_gate_py: Path | None = None,
    clang_bin_dir: Path | None = None,
    scratch_root: Path | None = None,
) -> dict[str, Any]:
    pdef = profile_defaults(profile)
    eff_baseline: tuple[str, ...] = pdef["active_baseline"] if active_baseline is None else active_baseline
    eff_vermagic: str = pdef["expected_vermagic"] if expected_vermagic is None else expected_vermagic
    eff_vdlkm_count: int | None = pdef["expected_vdlkm_count"] if expected_vdlkm_count is _UNSET else expected_vdlkm_count
    eff_legacy_markers: tuple[bytes, ...] = pdef["legacy_kver_markers"] if legacy_kver_markers is None else legacy_kver_markers

    violations: list[dict[str, Any]] = []
    parts = {
        "vendor_boot": vboot_kos,
        "vendor_dlkm": vdlkm_kos,
        "vendor": vendor_kos,
    }

    # 1. Per-partition inventory, vermagic, legacy markers, forbidden modules, signature marker
    by_norm_partitions: dict[str, dict[str, tuple[str, str]]] = {}
    vermagic_bad: list[dict[str, Any]] = []
    legacy_hits: list[dict[str, Any]] = []
    forbidden_hits: list[dict[str, Any]] = []
    unsigned_hits: list[dict[str, Any]] = []
    cross_part_drift: list[dict[str, Any]] = []
    perf_actuator_depends: list[str] = []

    all_instances: list[tuple[str, str, bytes]] = []
    for pname, kmap in parts.items():
        for rel, data in sorted(kmap.items()):
            all_instances.append((pname, rel, data))
            nm = norm_mod(rel)
            h = sha256_bytes(data)
            prev = by_norm_partitions.setdefault(nm, {})
            if pname in prev and prev[pname][1] != h:
                cross_part_drift.append({
                    "module": nm, "partition": pname, "path_a": prev[pname][0], "path_b": rel,
                })
            prev[pname] = (rel, h)

            if nm in FORBIDDEN_MODULES:
                forbidden_hits.append({"partition": pname, "path": rel, "module": nm})

            mi = parse_modinfo_fields(data)
            vm_list = mi.get("vermagic", [])
            vm = vm_list[0] if vm_list else ""
            if eff_vermagic and vm != eff_vermagic:
                vermagic_bad.append({"partition": pname, "path": rel, "vermagic": vm, "expected": eff_vermagic})

            for leg in eff_legacy_markers:
                if leg in vm.encode("utf-8", errors="ignore") or leg.decode("ascii") in rel:
                    legacy_hits.append({"partition": pname, "path": rel, "marker": leg.decode("ascii")})

            if nm == "perf_actuator":
                for dep_s in mi.get("depends", []):
                    for d in dep_s.split(","):
                        ds = d.strip()
                        if ds:
                            perf_actuator_depends.append(norm_mod(ds))

            if require_signed_marker:
                _, sig = strip_pkcs7_sig(data)
                if sig is None:
                    unsigned_hits.append({"partition": pname, "path": rel})

    # Cross-partition hash identity check
    for nm, pmap in sorted(by_norm_partitions.items()):
        hashes = {h for (_rel, h) in pmap.values()}
        if len(hashes) > 1:
            cross_part_drift.append({
                "module": nm,
                "partitions": {k: {"path": v[0], "sha256": v[1][:16]} for k, v in sorted(pmap.items())},
            })

    # 2. KB5-P0-BLK1: peri-dvfs in BOTH vendor_boot and vendor_dlkm, perf_actuator present
    peri_in_vb = "peri_dvfs" in {norm_mod(k) for k in vboot_kos}
    peri_in_vd = "peri_dvfs" in {norm_mod(k) for k in vdlkm_kos}
    perf_present = "perf_actuator" in by_norm_partitions
    if not (peri_in_vb and peri_in_vd and perf_present):
        violations.append({
            "rule": "KB5-P0-BLK1",
            "detail": f"peri_in_vboot={peri_in_vb} peri_in_vdlkm={peri_in_vd} perf_actuator_present={perf_present}",
        })

    # 3. KB5-P0-BLK2: xring-xhci-hcd.ko in BOTH vendor and vendor_dlkm
    xhci_in_vendor = "lib/modules/xring-xhci-hcd.ko" in vendor_kos
    xhci_in_vd = "xring_xhci_hcd" in {norm_mod(k) for k in vdlkm_kos}
    if not (xhci_in_vendor and xhci_in_vd):
        violations.append({
            "rule": "KB5-P0-BLK2",
            "detail": f"xhci_in_vendor={xhci_in_vendor} xhci_in_vdlkm={xhci_in_vd}",
        })

    # 4. KB5-P0-BLK3: all 13 vendor replacement .ko present + 0 legacy vermagic/path + 0 drift
    missing_vendor_13 = [p for p in VENDOR_13_KO_RELPATHS if p not in vendor_kos]
    if missing_vendor_13:
        violations.append({"rule": "KB5-P0-BLK3", "missing_vendor_13": missing_vendor_13})
    if legacy_hits:
        violations.append({"rule": "KB5-P0-BLK3_LEGACY", "hits": legacy_hits})
    if vermagic_bad:
        violations.append({"rule": "VERMAGIC_MISMATCH", "hits": vermagic_bad})
    if cross_part_drift:
        violations.append({"rule": "CROSS_PARTITION_DRIFT", "hits": cross_part_drift})

    # 5. KB5-P1-HYG4: forbidden / retired modules
    if forbidden_hits:
        violations.append({"rule": "KB5-P1-HYG4_FORBIDDEN", "hits": forbidden_hits})
    if unsigned_hits:
        violations.append({"rule": "UNSIGNED_KO", "hits": unsigned_hits})

    # 6. vendor_dlkm count check
    if eff_vdlkm_count is not None and len(vdlkm_kos) != eff_vdlkm_count:
        violations.append({
            "rule": "VDLKM_COUNT_MISMATCH",
            "expected": eff_vdlkm_count,
            "actual": len(vdlkm_kos),
        })

    # 7. Active baseline coverage (213 for 6.18.67, 216 for 6.18.70)
    union_mods = set(by_norm_partitions.keys())
    if OPTIONAL_ONDEMAND_MODULES & {norm_mod(m) for m in eff_baseline}:
        violations.append({
            "rule": "HMK1130_XHEE2KVM_IN_ACTIVE_BASELINE",
            "detail": "On-demand module xhee2kvm must never be included in boot-active baseline",
        })
    missing_baseline = sorted(m for m in eff_baseline if m not in union_mods)
    if missing_baseline:
        violations.append({
            "rule": "ACTIVE_213_GAP",
            "missing_count": len(missing_baseline),
            "missing": missing_baseline,
        })

    # 7b. HMK1130 on-demand xhee2kvm placement & zero-autoload topology guard
    xhee_locs = [
        (pname, rel)
        for pname, kmap in parts.items()
        for rel in sorted(kmap.keys())
        if norm_mod(rel) == "xhee2kvm"
    ]
    xhee_in_vdlkm_exact = OPTIONAL_ONDEMAND_XHEE2KVM_RELPATH in vdlkm_kos
    xhee_wrong_locs = [
        {"partition": pname, "path": rel}
        for pname, rel in xhee_locs
        if not (pname == "vendor_dlkm" and rel == OPTIONAL_ONDEMAND_XHEE2KVM_RELPATH)
    ]
    if xhee_wrong_locs:
        violations.append({
            "rule": "HMK1130_XHEE2KVM_WRONG_PARTITION",
            "detail": f"xhee2kvm.ko allowed ONLY at vendor_dlkm:{OPTIONAL_ONDEMAND_XHEE2KVM_RELPATH}",
            "hits": xhee_wrong_locs,
        })
    if require_ondemand_xhee2kvm and not xhee_in_vdlkm_exact:
        violations.append({
            "rule": "HMK1130_XHEE2KVM_MISSING",
            "expected": f"vendor_dlkm:{OPTIONAL_ONDEMAND_XHEE2KVM_RELPATH}",
        })
    autoload_errs: list[str] = []
    check_loader_path = kmod_loader_c
    if check_loader_path is None and (require_ondemand_xhee2kvm or bool(xhee_locs)):
        check_loader_path = DEFAULT_KMOD_LOADER_C
    if check_loader_path is not None:
        autoload_errs = check_kmod_loader_no_autoload_xhee2kvm(check_loader_path)
        if autoload_errs:
            violations.append({
                "rule": "HMK1130_XHEE2KVM_AUTOLOAD_VIOLATION",
                "errors": autoload_errs,
            })

    # 8. Optional external gates (CMS, ABI, KCFI, non-stub)
    ext_gates: dict[str, Any] = {}
    own_tmp = scratch_root is None
    work_dir = Path(tempfile.mkdtemp(prefix="kb5_closure_", dir=_default_scratch_parent())) if own_tmp else scratch_root
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        # Materialize unique .ko union for ABI/KCFI/non-stub
        union_dir = work_dir / "union_kos"
        if union_dir.exists():
            shutil.rmtree(union_dir)
        union_dir.mkdir(parents=True)
        unique_blobs: dict[str, bytes] = {}
        for _pname, rel, data in all_instances:
            bn = Path(rel).name
            if bn not in unique_blobs:
                unique_blobs[bn] = data
                (union_dir / bn).write_bytes(data)

        if cert_der is not None:
            cms_dir = work_dir / "cms"
            cms_dir.mkdir(parents=True, exist_ok=True)
            cms_fail: list[dict[str, Any]] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, os.cpu_count() or 4)) as ex:
                futs = {
                    ex.submit(verify_cms_single, data, cert_der, cms_dir, i): (pname, rel)
                    for i, (pname, rel, data) in enumerate(all_instances)
                }
                for fut, (pname, rel) in futs.items():
                    ok, msg = fut.result()
                    if not ok:
                        cms_fail.append({"partition": pname, "path": rel, "error": msg})
            ext_gates["cms_verify"] = {
                "checked": len(all_instances),
                "passed": len(all_instances) - len(cms_fail),
                "failed": len(cms_fail),
                "failures": cms_fail[:20],
            }
            if cms_fail:
                violations.append({"rule": "CMS_VERIFY_FAIL", "failed": len(cms_fail), "sample": cms_fail[:5]})

        if abi_gate_py is not None and symvers_path is not None:
            abi_json = work_dir / "abi_union.json"
            r_abi = subprocess.run(
                [
                    sys.executable, str(abi_gate_py),
                    "--our-symvers", str(symvers_path),
                    "--modules", str(union_dir),
                    "--expect-vermagic", eff_vermagic,
                    "--json", str(abi_json),
                ],
                capture_output=True,
                text=True,
            )
            abi_doc = json.loads(abi_json.read_text(encoding="utf-8")) if abi_json.is_file() else {}
            ext_gates["abi_gate_union"] = {
                "returncode": r_abi.returncode,
                "passed": r_abi.returncode == 0 and bool(abi_doc.get("passed", False)),
                "modules": abi_doc.get("modules"),
                "version_entries": abi_doc.get("version_entries"),
                "unresolved_count": len(abi_doc.get("unresolved", {})),
                "vermagic_mismatch_count": len(abi_doc.get("vermagic_mismatch", [])),
            }
            if not ext_gates["abi_gate_union"]["passed"]:
                violations.append({"rule": "ABI_GATE_FAIL", "detail": ext_gates["abi_gate_union"]})

        if kcfi_gate_py is not None:
            kcfi_json = work_dir / "kcfi_union.json"
            r_kcfi = subprocess.run(
                [sys.executable, str(kcfi_gate_py), "--dir", str(union_dir), "--json", str(kcfi_json)],
                capture_output=True,
                text=True,
            )
            kcfi_doc = json.loads(kcfi_json.read_text(encoding="utf-8")) if kcfi_json.is_file() else {}
            vmlinux_typeids: dict[str, str] = {}
            typeid_mismatches: list[dict[str, Any]] = []
            shared_checked = 0
            kcfi_mods = kcfi_doc.get("modules", kcfi_doc.get("results", []))
            if kcfi_typeids_path is not None and kcfi_typeids_path.is_file():
                for ln in kcfi_typeids_path.read_text(encoding="utf-8").splitlines():
                    cols = ln.split()
                    if len(cols) >= 3 and cols[2].startswith("__kcfi_typeid_"):
                        vmlinux_typeids[cols[2]] = f"0x{int(cols[0], 16) & 0xFFFFFFFF:08x}"
                    elif len(cols) == 2 and cols[0].startswith("__kcfi_typeid_"):
                        vmlinux_typeids[cols[0]] = f"0x{int(cols[1], 16) & 0xFFFFFFFF:08x}"
                for mod_res in kcfi_mods:
                    for sym, val in mod_res.get("kcfi_typeids", {}).items():
                        if sym in vmlinux_typeids:
                            shared_checked += 1
                            if vmlinux_typeids[sym] != val:
                                typeid_mismatches.append({
                                    "ko": mod_res.get("module") or Path(mod_res.get("path", "")).name,
                                    "symbol": sym,
                                    "ko_val": val,
                                    "vmlinux_val": vmlinux_typeids[sym],
                                })
            kcfi_ok = (
                r_kcfi.returncode == 0
                and len(kcfi_mods) == len(by_norm_partitions)
                and int(kcfi_doc.get("failed", -1)) == 0
                and len(typeid_mismatches) == 0
                and (kcfi_typeids_path is None or shared_checked > 0)
            )
            ext_gates["kcfi_gate_union"] = {
                "returncode": r_kcfi.returncode,
                "passed": kcfi_ok,
                "modules_checked": len(kcfi_mods),
                "failed": kcfi_doc.get("failed", -1),
                "vmlinux_typeids_loaded": len(vmlinux_typeids),
                "shared_typeids_verified": shared_checked,
                "typeid_mismatches": typeid_mismatches[:20],
            }
            if not ext_gates["kcfi_gate_union"]["passed"]:
                violations.append({"rule": "KCFI_GATE_FAIL", "detail": ext_gates["kcfi_gate_union"]})

        if non_stub_gate_py is not None:
            ns_json = work_dir / "non_stub_union.json"
            ns_cmd = [sys.executable, str(non_stub_gate_py), "--ko-dir", str(union_dir), "--allow-partial", "--json", str(ns_json)]
            if clang_bin_dir is not None:
                ns_cmd.extend(["--clang-bin", str(clang_bin_dir)])
            r_ns = subprocess.run(
                ns_cmd,
                capture_output=True,
                text=True,
            )
            ns_doc = json.loads(ns_json.read_text(encoding="utf-8")) if ns_json.is_file() else {}
            ext_gates["non_stub_gate_union"] = {
                "returncode": r_ns.returncode,
                "passed": r_ns.returncode == 0 and bool(ns_doc.get("passed", False)),
                "scanned_ko_count": ns_doc.get("scanned_ko_count", 0),
                "stub_marker_hits_count": ns_doc.get("stub_marker_hits_count", -1),
                "dep_checks": len(ns_doc.get("dep_checks", [])),
                "xrsp_caller_checks": len(ns_doc.get("xrsp_caller_checks", [])),
                "errors": ns_doc.get("errors", []),
            }
            if not ext_gates["non_stub_gate_union"]["passed"]:
                violations.append({"rule": "NON_STUB_GATE_FAIL", "detail": ext_gates["non_stub_gate_union"]})
    finally:
        if own_tmp and work_dir.exists():
            shutil.rmtree(work_dir)

    return {
        "schema_version": "dijun.kb5.normal_os_module_closure.v1",
        "profile": profile,
        "expected_vermagic": eff_vermagic,
        "passed": len(violations) == 0,
        "counts": {
            "vendor_boot_kos": len(vboot_kos),
            "vendor_dlkm_kos": len(vdlkm_kos),
            "vendor_kos": len(vendor_kos),
            "total_instances": len(all_instances),
            "unique_modules": len(by_norm_partitions),
            "active_baseline_total": len(eff_baseline),
            "active_baseline_covered": len(eff_baseline) - len(missing_baseline),
            "active_baseline_gaps": len(missing_baseline),
            "expected_live_os_modules": len(eff_baseline) + (1 if (peri_in_vb and peri_in_vd) else 0),
        },
        "blocker_checks": {
            "KB5_P0_BLK1_peri_dvfs_in_vendor_boot": peri_in_vb,
            "KB5_P0_BLK1_peri_dvfs_in_vendor_dlkm": peri_in_vd,
            "KB5_P0_BLK1_perf_actuator_present": perf_present,
            "KB5_P0_BLK1_perf_actuator_depends": sorted(set(perf_actuator_depends)),
            "KB5_P0_BLK2_xhci_in_vendor": xhci_in_vendor,
            "KB5_P0_BLK2_xhci_in_vendor_dlkm": xhci_in_vd,
            "KB5_P0_BLK3_vendor_13_present": len(VENDOR_13_KO_RELPATHS) - len(missing_vendor_13),
            "KB5_P0_BLK3_legacy_remnants": len(legacy_hits),
            "KB5_P0_BLK3_cross_partition_drift": len(cross_part_drift),
            "KB5_P1_HYG4_forbidden_modules": len(forbidden_hits),
            "unsigned_kos": len(unsigned_hits),
            "vermagic_mismatches": len(vermagic_bad),
            "HMK1130_hmos_3ko_covered": sum(1 for m in HMOS_61870_ADDED_3_MODULES if m in union_mods),
            "HMK1130_xhee2kvm_in_vdlkm_exact": xhee_in_vdlkm_exact,
            "HMK1130_xhee2kvm_wrong_partition_hits": len(xhee_wrong_locs),
            "HMK1130_xhee2kvm_autoload_violations": len(autoload_errs),
        },
        "external_gates": ext_gates,
        "violations": violations,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="KB-5 / HMK1130 Normal-OS 3-Image Module Closure Gate")
    ap.add_argument("--vendor-boot", required=True, help="Path to vendor_boot*.img or unpacked dir")
    ap.add_argument("--vendor-dlkm", required=True, help="Path to vendor_dlkm*.img or unpacked dir")
    ap.add_argument("--vendor", required=True, help="Path to vendor*.img or 13-ko overlay dir")
    ap.add_argument("--profile", choices=SUPPORTED_PROFILES, default="6.18.67",
                    help="Target kernel baseline profile (default: 6.18.67 for full backward compatibility)")
    ap.add_argument("--require-ondemand-xhee2kvm", action="store_true",
                    help="Require /vendor_dlkm/lib/modules/xhee2kvm.ko present and absent from autoload topology")
    ap.add_argument("--kmod-loader-c", default="",
                    help="Optional path to dijun_kmod_loader.c for zero-autoload verification of xhee2kvm")
    ap.add_argument("--erofs-export", default="", help="Path to erofs-export binary (needed for .img EROFS)")
    ap.add_argument("--audit-baseline", default="", help="Optional kb5_module_closure_audit_213_vs_275.json")
    ap.add_argument("--expect-vermagic", default="")
    ap.add_argument("--expect-vdlkm-count", type=int, default=None)
    ap.add_argument("--allow-unsigned", action="store_true")
    ap.add_argument("--cert", default="", help="Optional DER signing cert for full CMS verify")
    ap.add_argument("--abi-gate", default="", help="Optional path to abi-gate.py")
    ap.add_argument("--symvers", default="", help="Optional path to vmlinux Module.symvers")
    ap.add_argument("--kcfi-gate", default="", help="Optional path to kcfi-ko-gate.py")
    ap.add_argument("--kcfi-typeids", default="", help="Optional path to vmlinux_pass2_kcfi_typeids.txt")
    ap.add_argument("--non-stub-gate", default="", help="Optional path to check_non_stub_61867.py")
    ap.add_argument("--clang-bin", default="", help="Optional clang bin dir (for llvm-objdump/llvm-nm)")
    ap.add_argument("--scratch-dir", default="", help="Optional NVMe scratch directory")
    ap.add_argument("--json", default="", help="Optional JSON report output path")
    args = ap.parse_args(argv)

    scratch = (
        Path(args.scratch_dir)
        if args.scratch_dir
        else Path(tempfile.mkdtemp(prefix="kb5_modgate_", dir=_default_scratch_parent()))
    )
    own_scratch = not bool(args.scratch_dir)
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        vb_p = Path(args.vendor_boot)
        vd_p = Path(args.vendor_dlkm)
        vn_p = Path(args.vendor)
        erofs_bin = Path(args.erofs_export) if args.erofs_export else None

        vboot_kos = extract_kos_from_dir(vb_p) if vb_p.is_dir() else extract_kos_from_vendor_boot(vb_p)
        if vd_p.is_dir():
            vdlkm_kos = extract_kos_from_dir(vd_p)
        else:
            assert erofs_bin and erofs_bin.is_file(), "--erofs-export is required for EROFS vendor_dlkm image"
            vdlkm_kos = extract_kos_from_erofs(vd_p, erofs_bin, scratch)
        if vn_p.is_dir():
            vendor_kos = extract_kos_from_dir(vn_p)
        else:
            assert erofs_bin and erofs_bin.is_file(), "--erofs-export is required for EROFS vendor image"
            vendor_kos = extract_kos_from_erofs(vn_p, erofs_bin, scratch)

        baseline = None
        if args.audit_baseline:
            doc = json.loads(Path(args.audit_baseline).read_text(encoding="utf-8"))
            baseline = tuple(doc["active_213_full_list"])

        exp_vdlkm: Any = _UNSET
        if args.expect_vdlkm_count is not None:
            exp_vdlkm = None if args.expect_vdlkm_count < 0 else args.expect_vdlkm_count

        report = inspect_closure(
            vboot_kos=vboot_kos,
            vdlkm_kos=vdlkm_kos,
            vendor_kos=vendor_kos,
            profile=args.profile,
            active_baseline=baseline,
            expected_vermagic=args.expect_vermagic or None,
            expected_vdlkm_count=exp_vdlkm,
            require_ondemand_xhee2kvm=args.require_ondemand_xhee2kvm,
            kmod_loader_c=Path(args.kmod_loader_c) if args.kmod_loader_c else None,
            require_signed_marker=not args.allow_unsigned,
            cert_der=Path(args.cert) if args.cert else None,
            abi_gate_py=Path(args.abi_gate) if args.abi_gate else None,
            symvers_path=Path(args.symvers) if args.symvers else None,
            kcfi_gate_py=Path(args.kcfi_gate) if args.kcfi_gate else None,
            kcfi_typeids_path=Path(args.kcfi_typeids) if args.kcfi_typeids else None,
            non_stub_gate_py=Path(args.non_stub_gate) if args.non_stub_gate else None,
            clang_bin_dir=Path(args.clang_bin) if args.clang_bin else None,
            scratch_root=scratch / "ext",
        )
        out_txt = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if args.json:
            Path(args.json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json).write_text(out_txt, encoding="utf-8")
        print(out_txt, end="")
        return 0 if report["passed"] else 1
    finally:
        if own_scratch and scratch.exists():
            shutil.rmtree(scratch)


if __name__ == "__main__":
    raise SystemExit(main())
