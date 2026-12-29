/* SPDX-License-Identifier: Apache-2.0
 * dijun_kmod_loader.c - #00-C2 Deterministic Stage-2 Topological Kernel Module Loader
 * Target: /vendor/bin/dijun_kmod_loader (u:r:vendor_modprobe:s0, caps: ["SYS_MODULE"])
 *
 * Replaces shell-based insmod loops in dijun_m4_coldboot.sh, load_m4_all_safe.sh,
 * w44_activate_typec_fastchg.sh, and dijun_zram_kmod_guard.sh:
 *   1) Hard 4-module Type-C PD blacklist (tcpc_sc660x, ex_pd_protocol,
 *      protocol_pd_manager, mca_xring_usb) -> refuses load & exits 99 on direct request.
 *   2) Sanitizes /sys/module/firmware_class/parameters/path -> /vendor/firmware.
 *   3) Full topological Stage-2 .ko table with exact module parameters and wave barriers
 *      supporting intra-wave parallel finit_module (--jobs N).
 *   4) Writes readiness marker (/dev/.dijun_kmod.ready, 0644) on completion.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef __NR_finit_module
#if defined(__aarch64__)
#define __NR_finit_module 273
#elif defined(__x86_64__)
#define __NR_finit_module 313
#endif
#endif

#ifndef __NR_delete_module
#if defined(__aarch64__)
#define __NR_delete_module 106
#elif defined(__x86_64__)
#define __NR_delete_module 176
#endif
#endif

#define DIJUN_XHEE2KVM_MOD_NAME      "xhee2kvm"
#define DIJUN_XHEE2KVM_KO_FILE       "xhee2kvm.ko"
#define DIJUN_XHEE2KVM_DEFAULT_DIR   "/vendor_dlkm/lib/modules"
#define DIJUN_XHEE2KVM_PARAMS        "devname=xhee_kvm max_vcpus=1"
#define DIJUN_XHEE2KVM_OP_RC_PARAM   "vendor.dijun.xhee2kvm.op_rc"
#define DIJUN_PARAMSERVICE_SOCK      "/dev/unix/socket/paramservice"
#define DIJUN_PARAM_IPC_TIMEOUT_MS   200U
#define DIJUN_PARAM_MSG_SET_PARAM    0U
#define DIJUN_PARAM_CONTENT_VALUE    1U
#define DIJUN_PARAM_NAME_MAX         96U
#define DIJUN_PARAM_MSG_BASE         112U
#define DIJUN_PARAM_CONTENT_HDR      4U
#define DIJUN_PARAM_RESP_MIN         116U

struct kmod_spec {
    unsigned wave;
    const char *mod_name;
    const char *ko_file;
    const char *params;
    unsigned flags;
};

#define KMOD_F_NONE          0u
#define KMOD_F_SKIP_IF_ZRAM0 (1u << 0)
#define KMOD_F_NEED_DRM      (1u << 1)
#define KMOD_F_NONFATAL      (1u << 2)
#define KMOD_F_L3_POWERSAVE  (1u << 3)
#define DIJUN_MOD10S_FIRST_WAVE 13u

static const char *const k_blacklist[] = {
    "tcpc_sc660x",
    "ex_pd_protocol",
    "protocol_pd_manager",
    "mca_xring_usb",
};

/* Complete Stage-2 topological module closure (100% parity with rpmsg + load_m4_all_safe
 * + dijun_m4_coldboot ensure_kmod_safe + cpufreq_xres + zram guard + w44 fastchg + v2.1 opt4). */
static const struct kmod_spec k_stage2_mods[] = {
    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
    { 0, "rpmsg_ns", "rpmsg_ns.ko", "", KMOD_F_NONE },
    { 0, "dijun_hmos_syscompat", "dijun_hmos_syscompat.ko", "", KMOD_F_NONE },
    { 0, "dijun_wdt_pm_guard", "dijun_wdt_pm_guard.ko", "", KMOD_F_NONE },
    { 0, "sharefs", "sharefs.ko", "", KMOD_F_NONE },
    { 0, "epfs", "epfs.ko", "", KMOD_F_NONE },
    { 0, "hmdfs", "hmdfs.ko", "", KMOD_F_NONE },
    { 0, "dse", "dse.ko", "", KMOD_F_NONE },
    { 0, "flowctrl", "flowctrl.ko", "", KMOD_F_NONE },
    { 0, "hwid", "hwid.ko", "hwid_value=0x90000 project=0x1 hwversion=1.9.0 project_name=dijun", KMOD_F_NONE },
    { 0, "miev", "miev.ko", "", KMOD_F_NONE },
    { 0, "os_cpu_plat_common", "os_cpu_plat_common.ko", "", KMOD_F_NONE },
    { 0, "perf_actuator", "perf-actuator.ko", "", KMOD_F_NONE },
    { 0, "redriver", "redriver.ko", "", KMOD_F_NONE },
    { 0, "securelib", "securelib.ko", "", KMOD_F_NONE },
    { 0, "shub_boot_prepare", "shub_boot_prepare.ko", "", KMOD_F_NONE },
    { 0, "xr_ffa_module", "xr_ffa-module.ko", "", KMOD_F_NONE },
    { 0, "xr_hwspinlock", "xr_hwspinlock.ko", "", KMOD_F_NONE },
    { 0, "xr_rpmb", "xr_rpmb.ko", "", KMOD_F_NONE },
    { 0, "xr_spi_mmio", "xr_spi_mmio.ko", "", KMOD_F_NONE },
    { 0, "xr_spmi_controller", "xr-spmi-controller.ko", "", KMOD_F_NONE },
    { 0, "dijun_hmos_xpm_codesign", "dijun_hmos_xpm_codesign.ko", "", KMOD_F_NONE },
    { 0, "dijun_hmos_sec_dlp", "dijun_hmos_sec_dlp.ko", "ced_scan_ms=0", KMOD_F_NONE },
    { 0, "dijun_hmos_exagear", "dijun_hmos_exagear.ko", "", KMOD_F_NONE },
    { 0, "dijun_hmos_code_decrypt", "dijun_hmos_code_decrypt.ko", "", KMOD_F_NONE },
    { 0, "dijun_hmos_ucollection", "dijun_hmos_ucollection.ko", "", KMOD_F_NONE },
    { 0, "dijun_hmos_dubai", "dijun_hmos_dubai.ko", "", KMOD_F_NONE },
    { 0, "xring_smmu", "xring_smmu.ko", "", KMOD_F_NONE },
    { 0, "xring_usb_reset", "xring_usb_reset.ko", "", KMOD_F_NONE },
    { 0, "dijun_hmos_net_mem_qos", "dijun_hmos_net_mem_qos.ko", "", KMOD_F_NONE },
    { 0, "atf_shmem", "atf_shmem.ko", "", KMOD_F_NONE },
    { 0, "cameralog", "cameralog.ko", "", KMOD_F_NONE },
    { 0, "connfem", "connfem.ko", "", KMOD_F_NONE },
    { 0, "drm_display_helper", "drm_display_helper.ko", "", KMOD_F_NONE },
    { 0, "dwc_pcie_pmu", "dwc_pcie_pmu.ko", "", KMOD_F_NONE },
    { 0, "gnss", "gnss.ko", "", KMOD_F_NONE },
    { 0, "gpio_sap_ctrl", "gpio_sap_ctrl.ko", "", KMOD_F_NONE },
    { 0, "hpc_mbox", "hpc_mbox.ko", "", KMOD_F_NONE },
    { 0, "spidev", "spidev.ko", "", KMOD_F_NONE },
    { 0, "ir_spi", "ir_spi.ko", "", KMOD_F_NONE },
    { 0, "pwm_ir_tx", "pwm-ir-tx.ko", "", KMOD_F_NONE },
    { 0, "mca_platform_buckchg_class", "mca_platform_buckchg_class.ko", "", KMOD_F_NONE },
    { 0, "mca_platform_fg_ic_ops", "mca_platform_fg_ic_ops.ko", "", KMOD_F_NONE },
    { 0, "mca_platform_subpmic_cid_class", "mca_platform_subpmic_cid_class.ko", "", KMOD_F_NONE },
    { 0, "mca_protocol_class", "mca_protocol_class.ko", "", KMOD_F_NONE },
    { 0, "mca_strategy_class", "mca_strategy_class.ko", "", KMOD_F_NONE },
    { 0, "mca_strategy_fg_class", "mca_strategy_fg_class.ko", "", KMOD_F_NONE },
    { 0, "mca_sysfs", "mca_sysfs.ko", "", KMOD_F_NONE },
    { 0, "nfc_ese", "nfc_ese.ko", "", KMOD_F_NONE },
    { 0, "nfc_i2c", "nfc_i2c.ko", "", KMOD_F_NONE },
    { 0, "uwb_sr200", "uwb-sr200.ko", "", KMOD_F_NONE },
    { 0, "npu_freq_qos", "npu_freq_qos.ko", "", KMOD_F_NONE },
    { 0, "pcie_xring", "pcie_xring.ko", "", KMOD_F_NONE },
    { 0, "rfkill", "rfkill.ko", "default_state=1", KMOD_F_NONE },
    { 0, "sched_penalty", "sched-penalty.ko", "", KMOD_F_NONE },
    { 0, "shub_direct_channel", "shub_direct_channel.ko", "", KMOD_F_NONE },
    { 0, "wlan_page_pool", "wlan_page_pool.ko", "", KMOD_F_NONE },
    { 0, "wmt_chrdev_wifi_connac3", "wmt_chrdev_wifi_connac3.ko", "", KMOD_F_NONE },
    { 0, "xm_power", "xm_power.ko", "", KMOD_F_NONE },
    { 0, "xm_utils", "xm_utils.ko", "", KMOD_F_NONE },
    { 0, "xring_ocm", "xring-ocm.ko", "", KMOD_F_NONE },
    { 0, "xring_vpu_memmap", "xring_vpu_memmap.ko", "", KMOD_F_NONE },
    { 0, "xrisp_wl28661d", "xrisp_wl28661d.ko", "", KMOD_F_NONE },
    { 0, "xrisp_wl28681c", "xrisp_wl28681c.ko", "", KMOD_F_NONE },
    { 0, "xring_ois", "xring_ois.ko", "", KMOD_F_NONE },
    { 0, "cam_ois", "cam_ois.ko", "", KMOD_F_NONE },
    { 0, "zsmalloc", "zsmalloc.ko", "", KMOD_F_SKIP_IF_ZRAM0 },
    { 0, "dijun_rekernel_hmos", "dijun_rekernel_hmos.ko", "", KMOD_F_NONE },
    { 0, "omnisu", "omnisu.ko", "", KMOD_F_NONE },

    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
    { 1, "bluetooth", "bluetooth.ko", "", KMOD_F_NONE },
    { 1, "virtio_rpmsg_bus", "virtio_rpmsg_bus.ko", "", KMOD_F_NONE },
    { 1, "os_cpu_vip_sched", "os_cpu_vip_sched.ko", "", KMOD_F_NONE },
    { 1, "xr_ipc", "xr_ipc.ko", "", KMOD_F_NONE },
    { 1, "xr_timestamp", "xr_timestamp.ko", "", KMOD_F_NONE },
    { 1, "xr_vote_mng", "xr_vote_mng.ko", "", KMOD_F_NONE },
    { 1, "xrsp_driver", "xrsp_driver.ko", "", KMOD_F_NONE },
    { 1, "mca_protocol_qc_class", "mca_protocol_qc_class.ko", "", KMOD_F_NONE },
    { 1, "mca_event", "mca_event.ko", "", KMOD_F_NONE },
    { 1, "cfg80211", "cfg80211.ko", "ieee80211_regdom=CN", KMOD_F_NONE },
    { 1, "xr_firq", "xr_firq.ko", "", KMOD_F_NONE },
    { 1, "hpc_mem", "hpc_mem.ko", "", KMOD_F_NONE },
    { 1, "zram", "zram.ko", "", KMOD_F_SKIP_IF_ZRAM0 },

    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
    { 2, "hidp", "hidp.ko", "", KMOD_F_NONE },
    { 2, "rfcomm", "rfcomm.ko", "", KMOD_F_NONE },
    { 2, "xr_cpufreq", "xr_cpufreq.ko", "", KMOD_F_NONE },
    { 2, "xr_pm_comm", "xr_pm_comm.ko", "", KMOD_F_NONE },
    { 2, "pinctrl_xr", "pinctrl-xr.ko", "", KMOD_F_NONE },
    { 2, "xr_ip_reset", "xr_ip_reset.ko", "", KMOD_F_NONE },
    { 2, "xr_pmic_spmi", "xr-pmic-spmi.ko", "", KMOD_F_NONE },
    { 2, "mca_log", "mca_log.ko", "", KMOD_F_NONE },
    { 2, "npu_freq_drv", "npu_freq_drv.ko", "", KMOD_F_NONE },
    { 2, "xring_audio_hw_soc", "xring_audio_hw_soc.ko", "", KMOD_F_NONE },
    { 2, "hpc_rpmsg", "hpc_rpmsg.ko", "", KMOD_F_NONE },
    { 2, "xr_zram", "xr_zram.ko", "", KMOD_F_SKIP_IF_ZRAM0 },
    /* vi5301 OSS builds (#297 all45_v3 / #317 all96_v1) depend on W1 xr_timestamp (and W0 securelib) */
    { 2, "vi5301", "vi5301.ko", "", KMOD_F_NONE },

    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
    { 3, "xr_doze", "xr_doze.ko", "", KMOD_F_NONE },
    { 3, "xr_dfx", "xr_dfx.ko", "", KMOD_F_NONE },
    { 3, "xring_axi_dmac", "xring_axi_dmac.ko", "", KMOD_F_NONE },
    { 3, "external_tcpc", "external_tcpc.ko", "", KMOD_F_NONE },
    { 3, "mca_charge_interface", "mca_charge_interface.ko", "", KMOD_F_NONE },
    { 3, "mca_charge_mievent", "mca_charge_mievent.ko", "", KMOD_F_NONE },
    { 3, "mca_common", "mca_common.ko", "", KMOD_F_NONE },
    { 3, "mca_hwid", "mca_hwid.ko", "", KMOD_F_NONE },
    { 3, "mca_lpd_detect", "mca_lpd_detect.ko", "", KMOD_F_NONE },
    { 3, "mca_parse_dts", "mca_parse_dts.ko", "", KMOD_F_NONE },
    { 3, "mca_workqueue", "mca_workqueue.ko", "", KMOD_F_NONE },
    { 3, "subpmic_sc6601a", "subpmic_sc6601a.ko", "", KMOD_F_NONE },

    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
    { 4, "xr_uart", "xr_uart.ko", "", KMOD_F_NONE },
    { 4, "xring_usb", "xring_usb.ko", "", KMOD_F_NONE },
    { 4, "xr_clk", "xr-clk.ko", "", KMOD_F_NONE },
    { 4, "dmd", "dmd.ko", "", KMOD_F_NONE },
    { 4, "mitee", "mitee.ko", "", KMOD_F_NONE },
    { 4, "shub_ipc_drv", "shub_ipc_drv.ko", "", KMOD_F_NONE },
    { 4, "xring_i2c", "xring_i2c.ko", "", KMOD_F_NONE },
    { 4, "bq27z561", "bq27z561.ko", "", KMOD_F_NONE },
    { 4, "charger_partition", "charger_partition.ko", "", KMOD_F_NONE },
    { 4, "mca_business_battery_comp", "mca_business_battery_comp.ko", "", KMOD_F_NONE },
    { 4, "mca_platform_cp_class", "mca_platform_cp_class.ko", "", KMOD_F_NONE },
    { 4, "mca_platform_loadsw_class", "mca_platform_loadsw_class.ko", "", KMOD_F_NONE },
    { 4, "mca_platform_wireless_class", "mca_platform_wireless_class.ko", "", KMOD_F_NONE },
    { 4, "mca_protocol_pd_class", "mca_protocol_pd_class.ko", "", KMOD_F_NONE },
    { 4, "mca_smart_charge", "mca_smart_charge.ko", "", KMOD_F_NONE },
    { 4, "subpmic_sc6601a_cid", "subpmic_sc6601a_cid.ko", "", KMOD_F_NONE },
    { 4, "hl7603", "hl7603.ko", "", KMOD_F_NONE },

    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
    { 5, "sched_walt", "sched-walt.ko", "", KMOD_F_NONE },
    { 5, "xr_ddr", "xr_ddr.ko", "", KMOD_F_NONE },
    { 5, "fbe", "fbe.ko", "", KMOD_F_NONE },
    { 5, "xr_mem_s1", "xr_mem_s1.ko", "", KMOD_F_NONE },
    { 5, "xr_pmic", "xr_pmic.ko", "", KMOD_F_NONE },
    { 5, "xring_noc", "xring-noc.ko", "", KMOD_F_NONE },
    { 5, "xring_usb_repeater", "xring_usb_repeater.ko", "", KMOD_F_NONE },
    { 5, "mca_platform_bc12_class", "mca_platform_bc12_class.ko", "", KMOD_F_NONE },
    { 5, "mca_buckchg_jeita", "mca_buckchg_jeita.ko", "", KMOD_F_NONE },
    { 5, "mca_charger_thermal", "mca_charger_thermal.ko", "", KMOD_F_NONE },
    { 5, "mca_subpmic_sysfs", "mca_subpmic_sysfs.ko", "", KMOD_F_NONE },
    { 5, "mca_vbat_ovp_monitor", "mca_vbat_ovp_monitor.ko", "", KMOD_F_NONE },
    { 5, "mca_wireless_revchg", "mca_wireless_revchg.ko", "", KMOD_F_NONE },
    { 5, "fsa4480_i2c", "fsa4480-i2c.ko", "", KMOD_F_NONE },
    { 5, "mca_strategy_fg_comp", "mca_strategy_fg_comp.ko", "", KMOD_F_NONE },
    { 5, "shub_conn_ipc_if", "shub_conn_ipc_if.ko", "", KMOD_F_NONE },
    { 5, "shub_sensor", "shub_sensor.ko", "", KMOD_F_NONE },
    /* DO NOT REMOVE: xm_charger.ko imports 4 Nanosic_ADSP_* symbols (90W wired / 50W wireless dep). */
    { 5, "nanosic_platform", "nanosic_platform.ko", "", KMOD_F_NONE },
    { 5, "mca_pd_auth", "mca_pd_auth.ko", "", KMOD_F_NONE },
    { 5, "sc8581", "sc8581.ko", "", KMOD_F_NONE },
    { 5, "nuvolta_1652", "nuvolta_1652.ko", "", KMOD_F_NONE },

    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
    { 6, "dijun_hmos_vip_bridge", "dijun_hmos_vip_bridge.ko", "", KMOD_F_NONE },
    { 6, "cpufreq_xres", "cpufreq_xres.ko", "", KMOD_F_NONE },
    { 6, "media_dvfs", "media-dvfs.ko", "", KMOD_F_NONE },
    { 6, "dw_apb_rtc", "dw_apb_rtc.ko", "", KMOD_F_NONE },
    { 6, "xr_regulator", "xr_regulator.ko", "", KMOD_F_NONE },
    { 6, "xring_thermal", "xring_thermal.ko", "", KMOD_F_NONE },
    { 6, "xring_usb_phy", "xring_usb_phy.ko", "", KMOD_F_NONE },
    { 6, "hpc_mitee_crypto", "hpc_mitee_crypto.ko", "", KMOD_F_NONE },
    { 6, "hpc_xrp_task", "hpc_xrp_task.ko", "", KMOD_F_NONE },
    { 6, "mca_connector_antiburn", "mca_connector_antiburn.ko", "", KMOD_F_NONE },
    { 6, "mitee_dynamic_secmem", "mitee_dynamic_secmem.ko", "", KMOD_F_NONE },
    { 6, "shub_dfx", "shub_dfx.ko", "", KMOD_F_NONE },
    { 6, "conninfra", "conninfra.ko", "", KMOD_F_NONE },
    { 6, "gps_scp", "gps_scp.ko", "", KMOD_F_NONE },
    { 6, "wwan_gpio_pwrctl", "wwan_gpio_pwrctl.ko", "", KMOD_F_NONE },
    { 6, "xm_charger", "xm_charger.ko", "", KMOD_F_NONE },
    { 6, "mca_path_control", "mca_path_control.ko", "", KMOD_F_NONE },
    { 6, "mca_basic_wireless", "mca_basic_wireless.ko", "", KMOD_F_NONE },

    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
    { 7, "hpc_xrp_hw_boot", "hpc_xrp_hw_boot.ko", "", KMOD_F_NONE },
    { 7, "xring_drm", "xring-drm.ko", "", KMOD_F_NONE },
    { 7, "mca_business_charger_comp", "mca_business_charger_comp.ko", "", KMOD_F_NONE },
    { 7, "btmtk_uart_unify", "btmtk_uart_unify.ko", "", KMOD_F_NONE },
    { 7, "subpmic_sc6601a_driver", "subpmic_sc6601a_driver.ko", "", KMOD_F_NONE },
    { 7, "mtk_pcie_wwan", "mtk_pcie_wwan.ko", "brom_dl_flag=1 flashless_hs_flow=1 mtk_memlog_resize=4", KMOD_F_NONE },
    { 7, "mca_strategy_buckchg", "mca_strategy_buckchg.ko", "", KMOD_F_NONE },
    { 7, "xm_battmngr_init", "xm_battmngr_init.ko", "", KMOD_F_NONE },
    { 7, "xring_audio_hw_third", "xring_audio_hw_third.ko", "", KMOD_F_NONE },
    { 7, "mca_strategy_quickchg", "mca_strategy_quickchg.ko", "", KMOD_F_NONE },
    { 7, "mca_quick_wireless", "mca_quick_wireless.ko", "", KMOD_F_NONE },

    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
    { 8, "tui", "tui.ko", "", KMOD_F_NONE },
    { 8, "mi_fp", "mi_fp.ko", "", KMOD_F_NONE },
    { 8, "shub_boot", "shub_boot.ko", "", KMOD_F_NONE },
    { 8, "mca_bmd", "mca_bmd.ko", "", KMOD_F_NONE },
    { 8, "wlan_drv_gen4m_eap_6639", "wlan_drv_gen4m_eap_6639.ko", "cn_6ghz_ext=1 cn_fw_domain_us=0", KMOD_F_NONE },
    { 8, "mca_xring_panel", "mca_xring_panel.ko", "", KMOD_F_NEED_DRM },
    /* R4P10-r2 P0-03: dijun_pps_smartfv_unlock.ko permanently retired (zero-load default) */
    /* #356 P0-F T800/GNSS hardware time sync module: strictly AFTER mtk_pcie_wwan.ko */
    { 8, "timesync_eap", "timesync_eap.ko", "", KMOD_F_NONE },

    /* Topological DAG shub_app_router strictly AFTER shub_boot (SHM 0x4547802c==1) */
    { 9, "xring_hpc", "xring-hpc.ko", "", KMOD_F_NONE },
    { 9, "shub_app_router", "shub_app_router.ko", "", KMOD_F_NONE },

    /* Topological DAG xr_isp strictly AFTER shub_app_router */
    { 10, "hpc_cdev", "hpc_cdev.ko", "", KMOD_F_NONE },
    { 10, "xr_isp", "xr_isp.ko", "", KMOD_F_NONE },

    /* Topological DAG xring_ade & xring_audio_asoc strictly AFTER xr_isp */
    { 11, "xring_ade", "xring-ade.ko", "", KMOD_F_NONE },
    { 11, "xring_audio_asoc", "xring_audio_asoc.ko", "", KMOD_F_NONE },

    /* Topological DAG xring_vdec & xring_venc strictly AFTER xring_ade */
    { 12, "xring_vdec", "xring_vdec.ko", "", KMOD_F_NONE },
    { 12, "xring_venc", "xring_venc.ko", "", KMOD_F_NONE },

    /* #10S Post-Stage2 Isolated Non-Fatal Safety Waves (baseline..15; --late-otg xring_xhci_hcd
     * lives in dedicated k_late_otg_mods[] loaded only after bootevent.boot.completed=true).
     * All 16 OS4.0.5.0 performance/power/telemetry .ko verified against modules.dep + modules.softdep + mod10s_ko_topology.json. */
    /* 6 zero-internal-dep leaf modules */
    { 13, "xring_amu", "xring_amu.ko", "", KMOD_F_NONFATAL },
    { 13, "dsu_pmu", "dsu_pmu.ko", "", KMOD_F_NONFATAL },
    { 13, "xr_nv", "xr_nv.ko", "", KMOD_F_NONFATAL },
    { 13, "gic_routing", "gic_routing.ko", "", KMOD_F_NONFATAL },
    { 13, "flowctrl_vote", "flowctrl_vote.ko", "", KMOD_F_NONFATAL },
    { 13, "tango32", "tango32.ko", "", KMOD_F_NONFATAL },

    /* 4 modules depending strictly on W0..W5 prerequisites */
    { 14, "os_cpu_qi", "os_cpu_qi.ko", "", KMOD_F_NONFATAL },
    { 14, "l3_devfreq", "l3_devfreq.ko", "", KMOD_F_NONFATAL | KMOD_F_L3_POWERSAVE },
    { 14, "xring_sys_pm", "xring_sys_pm.ko", "", KMOD_F_NONFATAL },
    { 14, "xr_cpuidle", "xr_cpuidle.ko", "", KMOD_F_NONFATAL },

    /* 6 second-order modules depending strictly on W13/W14 (zero intra-wave races) */
    { 15, "os_cpu_qs", "os_cpu_qs.ko", "", KMOD_F_NONFATAL },
    { 15, "xring_mpam", "xring_mpam.ko", "", KMOD_F_NONFATAL },
    { 15, "l3_lp_ctrl", "l3_lp_ctrl.ko", "", KMOD_F_NONFATAL },
    { 15, "xring_avs", "xring_avs.ko", "", KMOD_F_NONFATAL },
    { 15, "touch_boost", "touch_boost.ko", "", KMOD_F_NONFATAL },
    /* OSS dynamic_readahead (#317 all96_v1 / #232 K-G5) imports get_qos_lvl from W14 os_cpu_qi (+ softdep pre: xr-qi) */
    { 15, "dynamic_readahead", "dynamic_readahead.ko", "", KMOD_F_NONFATAL },
};

/* Delayed OTG host controller loaded only after bootevent.boot.completed=true (--late-otg) */
static const struct kmod_spec k_late_otg_mods[] = {
    { 11, "xring_xhci_hcd", "xring-xhci-hcd.ko", "", KMOD_F_NONE },
};

static void norm_mod_ident(const char *raw, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!raw) return;
    const char *base = strrchr(raw, '/');
    const char *s = base ? (base + 1) : raw;
    size_t n = strlen(s);
    if (n >= 3 && strcmp(s + n - 3, ".ko") == 0) {
        n -= 3;
    }
    if (n >= cap) n = cap - 1;
    for (size_t i = 0; i < n; i++) {
        out[i] = (s[i] == '-') ? '_' : s[i];
    }
    out[n] = '\0';
}

static bool kmod_is_blacklisted(const char *name_or_file)
{
    char norm[128];
    norm_mod_ident(name_or_file, norm, sizeof(norm));
    if (!norm[0]) return false;
    for (size_t i = 0; i < sizeof(k_blacklist) / sizeof(k_blacklist[0]); i++) {
        if (strcmp(norm, k_blacklist[i]) == 0) return true;
    }
    return false;
}

static bool kmod_join_sysroot_checked(char *dst, size_t cap, const char *sysroot, const char *rel)
{
    if (!dst || cap == 0 || !rel) return false;
    dst[0] = '\0';
    int n;
    if (!sysroot || !sysroot[0] || strcmp(sysroot, "/") == 0) {
        n = snprintf(dst, cap, "%s", rel);
    } else {
        size_t rlen = strlen(sysroot);
        while (rlen > 0 && sysroot[rlen - 1] == '/') rlen--;
        if (rlen > (size_t)INT_MAX) return false;
        n = snprintf(dst, cap, "%.*s%s", (int)rlen, sysroot, rel);
    }
    if (n < 0 || (size_t)n >= cap) {
        dst[0] = '\0';
        return false;
    }
    return true;
}

#ifdef DIJUN_KMOD_LOADER_UNIT_TEST
__attribute__((unused))
static void join_sysroot(char *dst, size_t cap, const char *sysroot, const char *rel)
{
    (void)kmod_join_sysroot_checked(dst, cap, sysroot, rel);
}
#endif

/* Bounded fgetc() line reader safe against overlong lines, embedded NUL, and EINTR.
 * Returns true if a line (possibly empty) was read; false at clean EOF or read error. */
static bool kmod_read_line_bounded(FILE *fp, char *buf, size_t cap,
                                   size_t *out_len, bool *out_saw_nul, bool *out_truncated)
{
    if (!fp || !buf || cap == 0u) return false;
    size_t pos = 0u;
    bool saw_nul = false;
    bool truncated = false;
    unsigned eintr_cnt = 0u;
    int ch = EOF;
    for (;;) {
        errno = 0;
        ch = fgetc(fp);
        if (ch == EOF) {
            if (ferror(fp) && errno == EINTR && eintr_cnt < 16u) {
                eintr_cnt++;
                clearerr(fp);
                continue;
            }
            break;
        }
        if (ch == '\n') break;
        if (ch == '\0') saw_nul = true;
        if (pos + 1u < cap) {
            buf[pos++] = (char)ch;
        } else {
            truncated = true;
        }
    }
    if (pos == 0u && !saw_nul && !truncated && ch == EOF) {
        buf[0] = '\0';
        return false;
    }
    buf[pos] = '\0';
    if (out_len) *out_len = pos;
    if (out_saw_nul) *out_saw_nul = saw_nul;
    if (out_truncated) *out_truncated = truncated;
    return true;
}

static bool kmod_proc_line_is_unloading(const char *line)
{
    const char *p = line;
    for (unsigned col = 0u; col < 5u; col++) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') return false;
        const char *start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r') p++;
        if (col == 4u) {
            return ((size_t)(p - start) == 9u && memcmp(start, "Unloading", 9u) == 0);
        }
    }
    return false;
}

static int kmod_write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0u;
    unsigned eintr_cnt = 0u;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR && eintr_cnt < 16u) {
                eintr_cnt++;
                continue;
            }
            return -errno;
        }
        if (w == 0) return -EIO;
        off += (size_t)w;
    }
    return 0;
}

static bool kmod_is_live(const char *sysroot, const char *mod_name)
{
    char norm[128], rel[192], path[512];
    norm_mod_ident(mod_name, norm, sizeof(norm));
    if (!norm[0]) return false;
    int rn = snprintf(rel, sizeof(rel), "/sys/module/%s", norm);
    if (rn > 0 && (size_t)rn < sizeof(rel) &&
        kmod_join_sysroot_checked(path, sizeof(path), sysroot, rel)) {
        struct stat st;
        if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) return true;
    }

    if (!kmod_join_sysroot_checked(path, sizeof(path), sysroot, "/proc/modules")) {
        return false;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat mst;
    if (fstat(fd, &mst) != 0 || !S_ISREG(mst.st_mode)) {
        close(fd);
        return false;
    }
    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return false;
    }
    char line[256];
    size_t mlen = strlen(norm);
    bool found = false;
    size_t pos = 0u;
    bool saw_nul = false;
    bool truncated = false;
    while (kmod_read_line_bounded(fp, line, sizeof(line), &pos, &saw_nul, &truncated)) {
        if (!saw_nul && pos > mlen && memcmp(line, norm, mlen) == 0 &&
            (line[mlen] == ' ' || line[mlen] == '\t')) {
            if (!truncated && kmod_proc_line_is_unloading(line)) {
                continue;
            }
            found = true;
            break;
        }
    }
    fclose(fp);
    return found;
}

static bool zram0_present(const char *sysroot)
{
    char p1[512], p2[512];
    struct stat st;
    if (kmod_join_sysroot_checked(p1, sizeof(p1), sysroot, "/sys/block/zram0") &&
        stat(p1, &st) == 0) {
        return true;
    }
    return kmod_join_sysroot_checked(p2, sizeof(p2), sysroot, "/dev/block/zram0") &&
           stat(p2, &st) == 0;
}

static bool find_ko_path(const char *sysroot, const char *mod_dir, const char *ko_file,
                         char *out_path, size_t cap)
{
    if (!ko_file || !ko_file[0] || !out_path || cap == 0 ||
        strchr(ko_file, '/') != NULL || strcmp(ko_file, ".") == 0 || strcmp(ko_file, "..") == 0) {
        return false;
    }
    static const char *const k_rel_dirs[] = {
        "/vendor/lib/modules/dijun",
        "/vendor_dlkm/lib/modules",
        "/vendor/lib/modules",
        "/lib/modules/6.18.32-4k/extra",
        "/lib/modules/6.18.21-android17-5-maybe-dirty-4k/extra",
    };
    char dirs[6][384];
    int nd = 0;
    if (mod_dir && mod_dir[0]) {
        int mn = snprintf(dirs[nd], sizeof(dirs[0]), "%s", mod_dir);
        if (mn > 0 && (size_t)mn < sizeof(dirs[0])) nd++;
    }
    for (size_t k = 0; k < sizeof(k_rel_dirs) / sizeof(k_rel_dirs[0]); k++) {
        if (kmod_join_sysroot_checked(dirs[nd], sizeof(dirs[0]), sysroot, k_rel_dirs[k])) {
            nd++;
        }
    }

    for (int i = 0; i < nd; i++) {
        char cand[512];
        int cn = snprintf(cand, sizeof(cand), "%s/%s", dirs[i], ko_file);
        if (cn <= 0 || (size_t)cn >= sizeof(cand)) continue;
        int fd = open(cand, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd >= 0) {
            struct stat st;
            size_t got = 0u;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
                unsigned char hdr[4] = {0};
                unsigned eintr_cnt = 0u;
                while (got < sizeof(hdr)) {
                    ssize_t r = read(fd, hdr + got, sizeof(hdr) - got);
                    if (r < 0) {
                        if (errno == EINTR && eintr_cnt < 8u) {
                            eintr_cnt++;
                            continue;
                        }
                        break;
                    }
                    if (r == 0) break;
                    got += (size_t)r;
                }
            }
            close(fd);
            if (got == 4u) {
                int on = snprintf(out_path, cap, "%s", cand);
                if (on > 0 && (size_t)on < cap) return true;
                out_path[0] = '\0';
            }
        }
    }
    return false;
}

__attribute__((unused))
static void sanitize_firmware_path(const char *sysroot, bool dry_run)
{
    if (dry_run) return;
    char fw_param[512];
    if (!kmod_join_sysroot_checked(fw_param, sizeof(fw_param), sysroot,
                                   "/sys/module/firmware_class/parameters/path")) {
        return;
    }
    int fd = open(fw_param, O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
            static const char kFwDir[] = "/vendor/firmware\n";
            (void)kmod_write_all(fd, kFwDir, sizeof(kFwDir) - 1u);
        }
        close(fd);
    }
}

struct loader_ctx {
    const char *sysroot;
    const char *mod_dir;
    bool dry_run;
    const struct kmod_spec *table;
    pthread_mutex_t mu;
    size_t next_idx;
    size_t wave_end;
    unsigned loaded;
    unsigned already;
    unsigned absent;
    unsigned skipped_cond;
    unsigned blocked;
    unsigned failed;
    unsigned nonfatal_failed;
    unsigned l3_gov_applied;
};

#ifdef DIJUN_KMOD_LOADER_UNIT_TEST
typedef long (*kmod_finit_hook_fn)(int fd, const char *ko_path, const char *mod_name,
                                   const char *params, void *ud);
static kmod_finit_hook_fn g_kmod_test_finit_hook = NULL;
static void *g_kmod_test_finit_ud = NULL;

__attribute__((unused))
static void kmod_set_test_finit_hook(kmod_finit_hook_fn fn, void *ud)
{
    g_kmod_test_finit_hook = fn;
    g_kmod_test_finit_ud = ud;
}

typedef long (*kmod_delete_hook_fn)(const char *mod_name, unsigned int flags, void *ud);
static kmod_delete_hook_fn g_kmod_test_delete_hook = NULL;
static void *g_kmod_test_delete_ud = NULL;

__attribute__((unused))
static void kmod_set_test_delete_hook(kmod_delete_hook_fn fn, void *ud)
{
    g_kmod_test_delete_hook = fn;
    g_kmod_test_delete_ud = ud;
}

typedef int (*kmod_param_set_hook_fn)(const char *sockpath, const char *key,
                                      const char *val, void *ud);
static kmod_param_set_hook_fn g_kmod_test_param_set_hook = NULL;
static void *g_kmod_test_param_set_ud = NULL;

__attribute__((unused))
static void kmod_set_test_param_set_hook(kmod_param_set_hook_fn fn, void *ud)
{
    g_kmod_test_param_set_hook = fn;
    g_kmod_test_param_set_ud = ud;
}
#endif

static bool kmod_str_has_ws_token(const char *haystack, const char *tok)
{
    if (!haystack || !tok || !tok[0]) return false;
    size_t tlen = strlen(tok);
    const char *p = haystack;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) p++;
        if ((size_t)(p - start) == tlen && memcmp(start, tok, tlen) == 0) {
            return true;
        }
    }
    return false;
}

static int kmod_read_small_reg_file(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap < 2u) return -1;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    size_t total = 0u;
    unsigned eintr_cnt = 0u;
    while (total + 1u < cap) {
        ssize_t r = read(fd, buf + total, (cap - 1u) - total);
        if (r < 0) {
            if (errno == EINTR && eintr_cnt < 16u) {
                eintr_cnt++;
                continue;
            }
            close(fd);
            buf[0] = '\0';
            return -1;
        }
        if (r == 0) break;
        total += (size_t)r;
    }
    close(fd);
    buf[total] = '\0';
    total = strnlen(buf, total);
    while (total > 0u && isspace((unsigned char)buf[total - 1u])) {
        buf[--total] = '\0';
    }
    size_t lead = 0u;
    while (lead < total && isspace((unsigned char)buf[lead])) {
        lead++;
    }
    if (lead > 0u) {
        memmove(buf, buf + lead, (total - lead) + 1u);
        total -= lead;
    }
    return (int)total;
}

static bool kmod_write_l3_governor_powersave(const char *gov_path)
{
    static const char kGovVal[] = "powersave\n";
    int fd = open(gov_path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    /* Truncate regular mock files cleanly; kernfs ignores or returns EINVAL */
    if (ftruncate(fd, 0) != 0) {
        /* expected on real sysfs kernfs attributes */
    }
    if (kmod_write_all(fd, kGovVal, sizeof(kGovVal) - 1u) != 0) {
        close(fd);
        return false;
    }
    if (close(fd) != 0) return false;

    char verify_buf[64];
    if (kmod_read_small_reg_file(gov_path, verify_buf, sizeof(verify_buf)) <= 0) {
        return false;
    }
    return strcmp(verify_buf, "powersave") == 0;
}

/* Switch every matching devfreq node whose name contains "l3_devfreq" to "powersave".
 * Root cause (#10S errata): l3_devfreq_get_dev_status is a 3-insn zero stub, so
 * performance/simple_ondemand pins L3 at max freq. Never fails module load if absent. */
static unsigned kmod_apply_l3_devfreq_powersave(const char *sysroot, bool dry_run)
{
    if (dry_run) return 0u;

    char devfreq_dir[512];
    if (!kmod_join_sysroot_checked(devfreq_dir, sizeof(devfreq_dir), sysroot, "/sys/class/devfreq")) {
        return 0u;
    }
    DIR *dir = opendir(devfreq_dir);
    if (!dir) return 0u;

    unsigned applied = 0u;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        const char *name = de->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        if (strchr(name, '/') != NULL) continue;
        if (strstr(name, "l3_devfreq") == NULL) continue;

        char avail_path[768];
        char gov_path[768];
        int na = snprintf(avail_path, sizeof(avail_path), "%s/%s/available_governors", devfreq_dir, name);
        int ng = snprintf(gov_path, sizeof(gov_path), "%s/%s/governor", devfreq_dir, name);
        if (na <= 0 || (size_t)na >= sizeof(avail_path) || ng <= 0 || (size_t)ng >= sizeof(gov_path)) {
            continue;
        }

        char avail_buf[1024];
        int alen = kmod_read_small_reg_file(avail_path, avail_buf, sizeof(avail_buf));
        if (alen > 0 && !kmod_str_has_ws_token(avail_buf, "powersave")) {
            continue;
        }

        char cur_buf[64];
        int clen = kmod_read_small_reg_file(gov_path, cur_buf, sizeof(cur_buf));
        if (clen < 0) {
            continue;
        }
        if (strcmp(cur_buf, "powersave") == 0) {
            applied++;
            continue;
        }
        if (kmod_write_l3_governor_powersave(gov_path)) {
            applied++;
        }
    }
    closedir(dir);
    return applied;
}

static unsigned kmod_apply_l3_devfreq_powersave_bounded(const char *sysroot,
                                                        bool dry_run,
                                                        bool allow_retry)
{
    if (dry_run) return 0u;
    unsigned applied = kmod_apply_l3_devfreq_powersave(sysroot, false);
    if (applied > 0u || !allow_retry) {
        return applied;
    }
    /* Bounded retry (5 x 10 ms = 50 ms max) only when a freshly loaded module's
     * devfreq attribute has not appeared synchronously yet; 0 ms cost otherwise. */
    for (unsigned attempt = 0u; attempt < 5u; attempt++) {
        struct timespec ts = { 0, 10L * 1000L * 1000L };
        (void)nanosleep(&ts, NULL);
        applied = kmod_apply_l3_devfreq_powersave(sysroot, false);
        if (applied > 0u) {
            break;
        }
    }
    return applied;
}

static void apply_wlan_param_file(const char *cfg_path,
                                  unsigned *cn_6ghz_ext,
                                  unsigned *cn_fw_domain_us)
{
    int cfd = open(cfg_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (cfd < 0) return;
    struct stat st;
    if (fstat(cfd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(cfd);
        return;
    }
    FILE *fp = fdopen(cfd, "r");
    if (!fp) {
        close(cfd);
        return;
    }
    char line[128];
    size_t llen = 0u;
    bool saw_nul = false;
    bool truncated = false;
    while (kmod_read_line_bounded(fp, line, sizeof(line), &llen, &saw_nul, &truncated)) {
        if (saw_nul || truncated) {
            /* Reject lines with embedded NUL or exceeding buffer without swallowing the next line */
            continue;
        }
        unsigned cand_ext = *cn_6ghz_ext;
        unsigned cand_us = *cn_fw_domain_us;
        bool valid_line = true;
        bool any_tok = false;
        char *p = line;
        for (;;) {
            while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
            if (*p == '\0' || *p == '#') break;
            char *tok = p;
            while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
            char saved = *p;
            *p = '\0';
            if (strcmp(tok, "cn_6ghz_ext=0") == 0) {
                cand_ext = 0u;
                any_tok = true;
            } else if (strcmp(tok, "cn_6ghz_ext=1") == 0) {
                cand_ext = 1u;
                any_tok = true;
            } else if (strcmp(tok, "cn_fw_domain_us=0") == 0) {
                cand_us = 0u;
                any_tok = true;
            } else if (strcmp(tok, "cn_fw_domain_us=1") == 0) {
                cand_us = 1u;
                any_tok = true;
            } else {
                valid_line = false;
                break;
            }
            if (saved == '\0') break;
            p++;
        }
        /* Commit atomically only if every non-comment token on the line is whitelisted */
        if (valid_line && any_tok) {
            *cn_6ghz_ext = cand_ext;
            *cn_fw_domain_us = cand_us;
        }
    }
    fclose(fp);
}

static bool kmod_is_hwid_param_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
}

static void kmod_parse_bootconfig_hwid_line(const char *line,
                                            char *hwid_val, size_t hwid_cap,
                                            char *hw_proj, size_t proj_cap,
                                            char *hw_ver, size_t ver_cap,
                                            char *hw_prod, size_t prod_cap)
{
    struct {
        const char *key;
        size_t key_len;
        char *dst;
        size_t cap;
    } fields[] = {
        { "androidboot.hwid_value",    sizeof("androidboot.hwid_value") - 1u,    hwid_val, hwid_cap },
        { "androidboot.hwproject",     sizeof("androidboot.hwproject") - 1u,     hw_proj,  proj_cap },
        { "androidboot.hwversion",     sizeof("androidboot.hwversion") - 1u,     hw_ver,   ver_cap  },
        { "androidboot.hwproductname", sizeof("androidboot.hwproductname") - 1u, hw_prod,  prod_cap },
    };
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '\0' || *p == '#' || *p == ';' || *p == '\r' || *p == '\n') return;

    const char *key_end = p;
    while (*key_end != '\0' && *key_end != ' ' && *key_end != '\t' &&
           *key_end != '=' && *key_end != '\r' && *key_end != '\n') {
        key_end++;
    }
    size_t key_len = (size_t)(key_end - p);
    char *dst = NULL;
    size_t dst_cap = 0u;
    for (size_t i = 0u; i < sizeof(fields) / sizeof(fields[0]); i++) {
        if (key_len == fields[i].key_len && memcmp(p, fields[i].key, key_len) == 0) {
            dst = fields[i].dst;
            dst_cap = fields[i].cap;
            break;
        }
    }
    if (!dst || dst_cap == 0u) return;

    p = key_end;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '=') return;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '\0') return;

    char tmp[32];
    size_t out_n = 0u;
    if (*p == '"' || *p == '\'') {
        char q = *p++;
        while (*p != '\0' && *p != q && *p != '\r' && *p != '\n') {
            unsigned char c = (unsigned char)*p++;
            if (!kmod_is_hwid_param_char(c) || out_n + 1u >= sizeof(tmp)) {
                return; /* Fail-Closed on illegal characters or overlong value */
            }
            tmp[out_n++] = (char)c;
        }
        if (*p != q) return; /* Unterminated quote */
        p++;
    } else {
        while (*p != '\0' && *p != ' ' && *p != '\t' &&
               *p != '#' && *p != ';' && *p != '\r' && *p != '\n') {
            unsigned char c = (unsigned char)*p++;
            if (!kmod_is_hwid_param_char(c) || out_n + 1u >= sizeof(tmp)) {
                return; /* Fail-Closed on illegal characters or overlong value */
            }
            tmp[out_n++] = (char)c;
        }
    }
    while (*p == ' ' || *p == '\t' || *p == '\r') p++;
    if (*p == ';') {
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
    }
    if (*p != '\0' && *p != '#') {
        return; /* Reject trailing garbage tokens on the same assignment */
    }
    if (out_n == 0u || out_n + 1u > dst_cap) return;
    memcpy(dst, tmp, out_n);
    dst[out_n] = '\0';
}

static const char *kmod_resolve_hwid_params(const char *sysroot, const char *def,
                                            char *out_buf, size_t cap)
{
    char hwid_val[32] = "0x90000";
    char hw_proj[32]  = "0x1";
    char hw_ver[32]   = "1.9.0";
    char hw_prod[32]  = "dijun";

    char bc_path[512];
    if (kmod_join_sysroot_checked(bc_path, sizeof(bc_path), sysroot, "/proc/bootconfig")) {
        int bfd = open(bc_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (bfd >= 0) {
            struct stat bst;
            if (fstat(bfd, &bst) == 0 && S_ISREG(bst.st_mode)) {
                FILE *fp = fdopen(bfd, "r");
                if (fp) {
                    char line[1024];
                    size_t llen = 0u;
                    bool saw_nul = false;
                    bool truncated = false;
                    while (kmod_read_line_bounded(fp, line, sizeof(line), &llen, &saw_nul, &truncated)) {
                        if (saw_nul || truncated) continue;
                        kmod_parse_bootconfig_hwid_line(line,
                                                        hwid_val, sizeof(hwid_val),
                                                        hw_proj, sizeof(hw_proj),
                                                        hw_ver, sizeof(hw_ver),
                                                        hw_prod, sizeof(hw_prod));
                    }
                    fclose(fp);
                } else {
                    close(bfd);
                }
            } else {
                close(bfd);
            }
        }
    }

    int n = snprintf(out_buf, cap, "hwid_value=%s project=%s hwversion=%s project_name=%s",
                     hwid_val, hw_proj, hw_ver, hw_prod);
    if (n <= 0 || (size_t)n >= cap) {
        return def;
    }
    return out_buf;
}

/* Resolve effective module parameters with strict whitelisted override support:
 *   - hwid: parses <sysroot>/proc/bootconfig for androidboot.{hwid_value,hwproject,
 *     hwversion,hwproductname} into strict 4-param string (never injects hwc/hwlevel).
 *   - wlan_drv_gen4m_eap_6639: cn_6ghz_ext=0|1, cn_fw_domain_us=0|1 from early-fs & /data. */
static const char *kmod_resolve_params(const char *sysroot, const struct kmod_spec *sp,
                                       char *out_buf, size_t cap)
{
    const char *def = (sp && sp->params) ? sp->params : "";
    if (!sp || !out_buf || cap == 0) {
        return def;
    }
    if (strcmp(sp->mod_name, "hwid") == 0) {
        return kmod_resolve_hwid_params(sysroot, def, out_buf, cap);
    }
    if (strcmp(sp->mod_name, "wlan_drv_gen4m_eap_6639") != 0) {
        return def;
    }
    unsigned cn_6ghz_ext = 1u;
    unsigned cn_fw_domain_us = 0u;
    char cfg_path[512];
    if (kmod_join_sysroot_checked(cfg_path, sizeof(cfg_path), sysroot,
                                  "/vendor/etc/wifi/wlan_kmod_params.conf")) {
        apply_wlan_param_file(cfg_path, &cn_6ghz_ext, &cn_fw_domain_us);
    }
    if (kmod_join_sysroot_checked(cfg_path, sizeof(cfg_path), sysroot,
                                  "/data/vendor/dijun/wlan_kmod_params.conf")) {
        apply_wlan_param_file(cfg_path, &cn_6ghz_ext, &cn_fw_domain_us);
    }
    int n = snprintf(out_buf, cap, "cn_6ghz_ext=%u cn_fw_domain_us=%u",
                     cn_6ghz_ext, cn_fw_domain_us);
    if (n <= 0 || (size_t)n >= cap) {
        return def;
    }
    return out_buf;
}

/* Fallback guard: stock OS4 wlan_drv_gen4m_eap_6639.ko lacks K-6.5a cn_6ghz_ext /
 * cn_fw_domain_us params, causing Linux parse_args() to reject finit_module with -ENOENT.
 * If finit_module fails with ENOENT and non-empty params, retrying with "" lets rollback
 * to stock .ko succeed while real unresolved-symbol ENOENT still fails identically. */
static bool kmod_should_retry_empty_params(const struct kmod_spec *sp,
                                           const char *eff_params,
                                           int err)
{
    return sp != NULL &&
           strcmp(sp->mod_name, "wlan_drv_gen4m_eap_6639") == 0 &&
           eff_params != NULL && eff_params[0] != '\0' &&
           err == ENOENT;
}

static void load_one_spec(struct loader_ctx *ctx, const struct kmod_spec *sp)
{
    if (kmod_is_blacklisted(sp->mod_name) || kmod_is_blacklisted(sp->ko_file)) {
        pthread_mutex_lock(&ctx->mu);
        ctx->blocked++;
        pthread_mutex_unlock(&ctx->mu);
        return;
    }
    if ((sp->flags & KMOD_F_SKIP_IF_ZRAM0) != 0 && zram0_present(ctx->sysroot)) {
        pthread_mutex_lock(&ctx->mu);
        ctx->skipped_cond++;
        pthread_mutex_unlock(&ctx->mu);
        return;
    }
    if ((sp->flags & KMOD_F_NEED_DRM) != 0 && !kmod_is_live(ctx->sysroot, "xring_drm")) {
        pthread_mutex_lock(&ctx->mu);
        ctx->skipped_cond++;
        pthread_mutex_unlock(&ctx->mu);
        return;
    }
    if (kmod_is_live(ctx->sysroot, sp->mod_name)) {
        unsigned l3_ok = 0u;
        if ((sp->flags & KMOD_F_L3_POWERSAVE) != 0) {
            l3_ok = kmod_apply_l3_devfreq_powersave_bounded(ctx->sysroot, ctx->dry_run, false);
        }
        pthread_mutex_lock(&ctx->mu);
        ctx->already++;
        ctx->l3_gov_applied += l3_ok;
        pthread_mutex_unlock(&ctx->mu);
        return;
    }
    char ko_path[512];
    if (!find_ko_path(ctx->sysroot, ctx->mod_dir, sp->ko_file, ko_path, sizeof(ko_path))) {
        pthread_mutex_lock(&ctx->mu);
        ctx->absent++;
        pthread_mutex_unlock(&ctx->mu);
        return;
    }
    if (ctx->dry_run) {
        pthread_mutex_lock(&ctx->mu);
        ctx->loaded++;
        pthread_mutex_unlock(&ctx->mu);
        return;
    }
    int fd = open(ko_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    struct stat kst;
    if (fd >= 0 && (fstat(fd, &kst) != 0 || !S_ISREG(kst.st_mode))) {
        close(fd);
        fd = -1;
    }
    if (fd < 0) {
        pthread_mutex_lock(&ctx->mu);
        if ((sp->flags & KMOD_F_NONFATAL) != 0) {
            ctx->nonfatal_failed++;
        } else {
            ctx->failed++;
        }
        pthread_mutex_unlock(&ctx->mu);
        return;
    }
    char param_buf[256];
    const char *eff_params = kmod_resolve_params(ctx->sysroot, sp, param_buf, sizeof(param_buf));
    errno = 0;
    long rc;
#ifdef DIJUN_KMOD_LOADER_UNIT_TEST
    if (g_kmod_test_finit_hook != NULL) {
        rc = g_kmod_test_finit_hook(fd, ko_path, sp->mod_name, eff_params, g_kmod_test_finit_ud);
    } else {
        rc = syscall((long)__NR_finit_module, (long)fd, eff_params, 0L);
    }
#else
    rc = syscall((long)__NR_finit_module, (long)fd, eff_params, 0L);
#endif
    int err = (rc < 0) ? errno : 0;
    if (rc < 0 && kmod_should_retry_empty_params(sp, eff_params, err)) {
        errno = 0;
#ifdef DIJUN_KMOD_LOADER_UNIT_TEST
        if (g_kmod_test_finit_hook != NULL) {
            rc = g_kmod_test_finit_hook(fd, ko_path, sp->mod_name, "", g_kmod_test_finit_ud);
        } else {
            rc = syscall((long)__NR_finit_module, (long)fd, "", 0L);
        }
#else
        rc = syscall((long)__NR_finit_module, (long)fd, "", 0L);
#endif
        err = (rc < 0) ? errno : 0;
    }
    close(fd);

    bool now_live = (rc == 0) || (err == EEXIST) || kmod_is_live(ctx->sysroot, sp->mod_name);
    unsigned l3_ok = 0u;
    if (now_live && (sp->flags & KMOD_F_L3_POWERSAVE) != 0) {
        l3_ok = kmod_apply_l3_devfreq_powersave_bounded(ctx->sysroot, ctx->dry_run, rc == 0);
    }

    pthread_mutex_lock(&ctx->mu);
    if (rc == 0) {
        ctx->loaded++;
    } else if (err == EEXIST || now_live) {
        ctx->already++;
    } else if ((sp->flags & KMOD_F_NONFATAL) != 0) {
        ctx->nonfatal_failed++;
    } else {
        ctx->failed++;
    }
    ctx->l3_gov_applied += l3_ok;
    pthread_mutex_unlock(&ctx->mu);
}

__attribute__((unused))
static void *wave_worker(void *arg)
{
    struct loader_ctx *ctx = (struct loader_ctx *)arg;
    for (;;) {
        pthread_mutex_lock(&ctx->mu);
        size_t idx = ctx->next_idx;
        if (idx >= ctx->wave_end) {
            pthread_mutex_unlock(&ctx->mu);
            break;
        }
        ctx->next_idx = idx + 1;
        pthread_mutex_unlock(&ctx->mu);
        const struct kmod_spec *tbl = ctx->table ? ctx->table : k_stage2_mods;
        load_one_spec(ctx, &tbl[idx]);
    }
    return NULL;
}

__attribute__((unused))
static int write_ready_marker(const char *path, const struct loader_ctx *ctx)
{
    if (!path || !path[0]) return 0;
    mode_t old_mask = umask(0022);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644);
    umask(old_mask);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    char buf[256];
    int n = snprintf(buf, sizeof(buf),
                     "loaded=%u already=%u absent=%u skipped=%u blocked=%u failed=%u nonfatal_failed=%u l3_gov_applied=%u\n",
                     ctx->loaded, ctx->already, ctx->absent,
                     ctx->skipped_cond, ctx->blocked, ctx->failed,
                     ctx->nonfatal_failed, ctx->l3_gov_applied);
    int wrc = 0;
    if (n > 0) {
        size_t wn = ((size_t)n < sizeof(buf)) ? (size_t)n : (sizeof(buf) - 1u);
        wrc = kmod_write_all(fd, buf, wn);
    }
    if (close(fd) != 0 && wrc == 0) {
        wrc = -errno;
    }
    return wrc;
}

static int kmod_find_stage2_wave(const char *mod_name)
{
    char want[128];
    norm_mod_ident(mod_name, want, sizeof(want));
    for (size_t i = 0; i < sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]); i++) {
        char cur[128];
        norm_mod_ident(k_stage2_mods[i].mod_name, cur, sizeof(cur));
        if (strcmp(cur, want) == 0) {
            return (int)k_stage2_mods[i].wave;
        }
    }
    return -1;
}

static bool kmod_ko_filename_valid(const char *kf)
{
    if (!kf) return false;
    size_t len = strlen(kf);
    if (len <= 3u || strcmp(kf + len - 3u, ".ko") != 0) return false;
    if (strchr(kf, '/') != NULL) return false;
    if (strcmp(kf, ".") == 0 || strcmp(kf, "..") == 0) return false;
    return true;
}

static void kmod_put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8u) & 0xffu);
}

static void kmod_put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8u) & 0xffu);
    p[2] = (uint8_t)((v >> 16u) & 0xffu);
    p[3] = (uint8_t)((v >> 24u) & 0xffu);
}

static uint32_t kmod_get32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) |
           ((uint32_t)p[3] << 24u);
}

static uint64_t kmod_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int kmod_poll_fd_deadline(int fd, short events, uint64_t deadline_ms)
{
    for (;;) {
        uint64_t now = kmod_monotonic_ms();
        int rem = (now < deadline_ms) ? (int)(deadline_ms - now) : 0;
        if (rem <= 0) return -ETIMEDOUT;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, rem);
        if (rc > 0) return 0;
        if (rc == 0) return -ETIMEDOUT;
        if (errno != EINTR) return -errno;
    }
}

/* Pure-C11 OHOS paramservice SET_PARAM client (matching dijun_wmt_init.c wire protocol:
 * 112B ParamMessage base + 4B ParamMsgContent hdr + 4B-aligned NUL value -> 116B resp). */
__attribute__((unused))
static int kmod_paramservice_set_uds_id(const char *sockpath,
                                        const char *key,
                                        const char *val,
                                        uint32_t msg_id)
{
    if (!sockpath || sockpath[0] != '/' || !key || !val) return -EINVAL;
    if (msg_id == 0u) msg_id = 1u;
    size_t klen = strlen(key);
    size_t vlen = strlen(val);
    if (klen == 0u || klen >= DIJUN_PARAM_NAME_MAX || vlen >= 96u) return -EINVAL;

    size_t need = DIJUN_PARAM_MSG_BASE + DIJUN_PARAM_CONTENT_HDR + ((vlen + 1u + 3u) & ~3u);
    uint8_t msg[256];
    uint8_t rsp[256];
    if (need > sizeof(msg)) return -ENAMETOOLONG;
    memset(msg, 0, need);
    memset(rsp, 0, sizeof(rsp));

    kmod_put32(msg + 0u, DIJUN_PARAM_MSG_SET_PARAM);
    kmod_put32(msg + 4u, (uint32_t)need);
    kmod_put32(msg + 8u, msg_id);
    memcpy(msg + 12u, key, klen);
    msg[DIJUN_PARAM_MSG_BASE] = (uint8_t)DIJUN_PARAM_CONTENT_VALUE;
    msg[DIJUN_PARAM_MSG_BASE + 1u] = 0u;
    kmod_put16(msg + DIJUN_PARAM_MSG_BASE + 2u, (uint16_t)(vlen + 1u));
    memcpy(msg + DIJUN_PARAM_MSG_BASE + DIJUN_PARAM_CONTENT_HDR, val, vlen);

    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    size_t slen = strlen(sockpath);
    if (slen >= sizeof(sa.sun_path)) return -ENAMETOOLONG;
    memcpy(sa.sun_path, sockpath, slen + 1u);

    uint64_t deadline_ms = kmod_monotonic_ms() + (uint64_t)DIJUN_PARAM_IPC_TIMEOUT_MS;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;

    socklen_t salen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + slen + 1u);
    for (;;) {
        if (connect(fd, (const struct sockaddr *)&sa, salen) == 0) break;
        int err = errno;
        if (err == EINTR) {
            if (kmod_monotonic_ms() >= deadline_ms) {
                close(fd);
                return -ETIMEDOUT;
            }
            continue;
        }
        if (err == EAGAIN || err == EWOULDBLOCK) {
            /* Linux AF_UNIX SOCK_NONBLOCK connect() returns EAGAIN when peer
             * listen backlog is full and leaves the socket unconnected; retry
             * connect() with bounded backoff until deadline (never poll+break
             * or getsockopt). */
            uint64_t now = kmod_monotonic_ms();
            if (now >= deadline_ms) {
                close(fd);
                return -ETIMEDOUT;
            }
            uint64_t rem = deadline_ms - now;
            uint64_t wait_ms = (rem < 2ULL) ? rem : 2ULL;
            struct timespec ts;
            ts.tv_sec = (time_t)(wait_ms / 1000ULL);
            ts.tv_nsec = (long)((wait_ms % 1000ULL) * 1000000ULL);
            (void)nanosleep(&ts, NULL);
            continue;
        }
        close(fd);
        return -err;
    }

    size_t sent = 0u;
    while (sent < need) {
        int pr = kmod_poll_fd_deadline(fd, POLLOUT, deadline_ms);
        if (pr != 0) {
            close(fd);
            return pr;
        }
        ssize_t w = send(fd, msg + sent, need - sent, MSG_NOSIGNAL);
        if (w > 0) {
            sent += (size_t)w;
        } else if (w < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        } else {
            int e = (w < 0) ? -errno : -EIO;
            close(fd);
            return e;
        }
    }

    size_t got = 0u;
    while (got < DIJUN_PARAM_RESP_MIN) {
        int pr = kmod_poll_fd_deadline(fd, POLLIN, deadline_ms);
        if (pr != 0) {
            close(fd);
            return pr;
        }
        ssize_t z = recv(fd, rsp + got, sizeof(rsp) - got, 0);
        if (z > 0) {
            got += (size_t)z;
        } else if (z == 0) {
            break;
        } else if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
            continue;
        } else {
            int e = -errno;
            close(fd);
            return e;
        }
    }
    close(fd);
    if (got < DIJUN_PARAM_RESP_MIN) return -EPROTO;
    uint32_t rsp_type = kmod_get32(rsp + 0u);
    uint32_t rsp_id = kmod_get32(rsp + 8u);
    if (rsp_type != DIJUN_PARAM_MSG_SET_PARAM || rsp_id != msg_id) return -EPROTO;
    uint32_t ret = kmod_get32(rsp + DIJUN_PARAM_MSG_BASE);
    return (ret == 0u) ? 0 : -EIO;
}

__attribute__((unused))
static int kmod_paramservice_set_uds(const char *sockpath, const char *key, const char *val)
{
    static uint32_t s_msg_id = 0u;
    uint32_t id = __atomic_add_fetch(&s_msg_id, 1u, __ATOMIC_RELAXED);
    if (id == 0u) id = __atomic_add_fetch(&s_msg_id, 1u, __ATOMIC_RELAXED);
    return kmod_paramservice_set_uds_id(sockpath, key, val, id);
}

static bool kmod_path_is_safe_dir(const char *p, bool allow_empty)
{
    if (!p || !p[0]) return allow_empty;
    if (p[0] != '/') return false;
    const char *s = p;
    while (*s != '\0') {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20u || c == 0x7fu) return false;
        if (*s == '/') {
            s++;
            continue;
        }
        const char *seg = s;
        while (*s != '\0' && *s != '/') {
            c = (unsigned char)*s;
            if (c < 0x20u || c == 0x7fu) return false;
            s++;
        }
        size_t slen = (size_t)(s - seg);
        if (slen == 2u && seg[0] == '.' && seg[1] == '.') {
            return false;
        }
    }
    return true;
}

static int kmod_report_xhee2kvm_op_rc(const char *sysroot, bool dry_run, const char *op_rc)
{
    if (dry_run || !op_rc || !op_rc[0]) return 0;
    char sock_path[512];
    if (!kmod_join_sysroot_checked(sock_path, sizeof(sock_path), sysroot, DIJUN_PARAMSERVICE_SOCK)) {
        return -ENAMETOOLONG;
    }
#ifdef DIJUN_KMOD_LOADER_UNIT_TEST
    if (g_kmod_test_param_set_hook != NULL) {
        return g_kmod_test_param_set_hook(sock_path, DIJUN_XHEE2KVM_OP_RC_PARAM,
                                          op_rc, g_kmod_test_param_set_ud);
    }
#endif
    return kmod_paramservice_set_uds(sock_path, DIJUN_XHEE2KVM_OP_RC_PARAM, op_rc);
}

static bool kmod_build_xhee2kvm_path(const char *sysroot, const char *mod_dir,
                                     char *out_path, size_t cap)
{
    if (!out_path || cap == 0u) return false;
    out_path[0] = '\0';
    if (!kmod_path_is_safe_dir(sysroot, true)) return false;

    if (mod_dir && mod_dir[0]) {
        if (!kmod_path_is_safe_dir(mod_dir, false)) return false;
        size_t mlen = strlen(mod_dir);
        while (mlen > 1u && mod_dir[mlen - 1u] == '/') mlen--;
        if (mlen > (size_t)INT_MAX) return false;
        int n = (mlen == 1u && mod_dir[0] == '/')
            ? snprintf(out_path, cap, "/%s", DIJUN_XHEE2KVM_KO_FILE)
            : snprintf(out_path, cap, "%.*s/%s", (int)mlen, mod_dir, DIJUN_XHEE2KVM_KO_FILE);
        if (n <= 0 || (size_t)n >= cap) {
            out_path[0] = '\0';
            return false;
        }
        return true;
    }

    return kmod_join_sysroot_checked(
        out_path, cap, sysroot, DIJUN_XHEE2KVM_DEFAULT_DIR "/" DIJUN_XHEE2KVM_KO_FILE);
}

__attribute__((unused))
static int kmod_xhee2kvm_load(const char *sysroot, const char *mod_dir, bool dry_run)
{
    char ko_path[512];
    if (!kmod_build_xhee2kvm_path(sysroot, mod_dir, ko_path, sizeof(ko_path))) {
        if (kmod_path_is_safe_dir(sysroot, true)) {
            (void)kmod_report_xhee2kvm_op_rc(sysroot, dry_run, "fail");
        }
        fprintf(stderr, "DIJUN_XHEE2KVM_LOAD=FAIL_BAD_PATH\n");
        return 2;
    }

    if (kmod_is_live(sysroot, DIJUN_XHEE2KVM_MOD_NAME)) {
        if (dry_run) {
            printf("DIJUN_XHEE2KVM_LOAD=ALREADY_LOADED mod=%s op_rc_ipc=dry_run\n",
                   DIJUN_XHEE2KVM_MOD_NAME);
            return 0;
        }
        int prc = kmod_report_xhee2kvm_op_rc(sysroot, false, "ok");
        printf("DIJUN_XHEE2KVM_LOAD=ALREADY_LOADED mod=%s op_rc_ipc=%d\n",
               DIJUN_XHEE2KVM_MOD_NAME, prc);
        return 0;
    }

    int fd = open(ko_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        int oerr = errno;
        int prc = kmod_report_xhee2kvm_op_rc(sysroot, dry_run, "fail");
        fprintf(stderr, "DIJUN_XHEE2KVM_LOAD=FAIL_OPEN path=%s errno=%d op_rc_ipc=%d\n",
                ko_path, oerr, prc);
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 4) {
        close(fd);
        int prc = kmod_report_xhee2kvm_op_rc(sysroot, dry_run, "fail");
        fprintf(stderr, "DIJUN_XHEE2KVM_LOAD=FAIL_NOT_REG path=%s op_rc_ipc=%d\n",
                ko_path, prc);
        return 1;
    }

    unsigned char hdr[4] = {0};
    size_t got = 0u;
    unsigned eintr_cnt = 0u;
    while (got < sizeof(hdr)) {
        ssize_t r = pread(fd, hdr + got, sizeof(hdr) - got, (off_t)got);
        if (r < 0) {
            if (errno == EINTR && eintr_cnt < 8u) {
                eintr_cnt++;
                continue;
            }
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    if (got != sizeof(hdr) ||
        hdr[0] != 0x7fu || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
        close(fd);
        int prc = kmod_report_xhee2kvm_op_rc(sysroot, dry_run, "fail");
        fprintf(stderr, "DIJUN_XHEE2KVM_LOAD=FAIL_BAD_ELF path=%s op_rc_ipc=%d\n",
                ko_path, prc);
        return 1;
    }

    if (dry_run) {
        close(fd);
        printf("DIJUN_XHEE2KVM_LOAD=DRY_RUN path=%s params=\"%s\"\n",
               ko_path, DIJUN_XHEE2KVM_PARAMS);
        return 0;
    }

    errno = 0;
    long rc;
#ifdef DIJUN_KMOD_LOADER_UNIT_TEST
    if (g_kmod_test_finit_hook != NULL) {
        rc = g_kmod_test_finit_hook(fd, ko_path, DIJUN_XHEE2KVM_MOD_NAME,
                                    DIJUN_XHEE2KVM_PARAMS, g_kmod_test_finit_ud);
    } else {
        rc = syscall((long)__NR_finit_module, (long)fd, DIJUN_XHEE2KVM_PARAMS, 0L);
    }
#else
    rc = syscall((long)__NR_finit_module, (long)fd, DIJUN_XHEE2KVM_PARAMS, 0L);
#endif
    int err = (rc < 0) ? errno : 0;
    close(fd);

    if (rc == 0) {
        int prc = kmod_report_xhee2kvm_op_rc(sysroot, false, "ok");
        printf("DIJUN_XHEE2KVM_LOAD=OK path=%s params=\"%s\" op_rc_ipc=%d\n",
               ko_path, DIJUN_XHEE2KVM_PARAMS, prc);
        return 0;
    }
    if (err == EEXIST || kmod_is_live(sysroot, DIJUN_XHEE2KVM_MOD_NAME)) {
        int prc = kmod_report_xhee2kvm_op_rc(sysroot, false, "ok");
        printf("DIJUN_XHEE2KVM_LOAD=ALREADY_LOADED path=%s op_rc_ipc=%d\n", ko_path, prc);
        return 0;
    }
    int prc = kmod_report_xhee2kvm_op_rc(sysroot, false, "fail");
    fprintf(stderr, "DIJUN_XHEE2KVM_LOAD=FAIL path=%s errno=%d op_rc_ipc=%d\n",
            ko_path, err, prc);
    return 1;
}

__attribute__((unused))
static int kmod_xhee2kvm_unload(const char *sysroot, bool dry_run)
{
    if (!kmod_path_is_safe_dir(sysroot, true)) {
        fprintf(stderr, "DIJUN_XHEE2KVM_UNLOAD=FAIL_BAD_PATH\n");
        return 2;
    }

    if (dry_run) {
        if (!kmod_is_live(sysroot, DIJUN_XHEE2KVM_MOD_NAME)) {
            printf("DIJUN_XHEE2KVM_UNLOAD=DRY_RUN_ALREADY_UNLOADED mod=%s\n",
                   DIJUN_XHEE2KVM_MOD_NAME);
        } else {
            printf("DIJUN_XHEE2KVM_UNLOAD=DRY_RUN mod=%s flags=O_NONBLOCK\n",
                   DIJUN_XHEE2KVM_MOD_NAME);
        }
        return 0;
    }

    errno = 0;
    long rc;
#ifdef DIJUN_KMOD_LOADER_UNIT_TEST
    if (g_kmod_test_delete_hook != NULL) {
        rc = g_kmod_test_delete_hook(DIJUN_XHEE2KVM_MOD_NAME, (unsigned int)O_NONBLOCK,
                                     g_kmod_test_delete_ud);
    } else {
        rc = syscall((long)__NR_delete_module, DIJUN_XHEE2KVM_MOD_NAME, (long)O_NONBLOCK);
    }
#else
    rc = syscall((long)__NR_delete_module, DIJUN_XHEE2KVM_MOD_NAME, (long)O_NONBLOCK);
#endif
    int err = (rc < 0) ? errno : 0;

    if (rc == 0) {
        int prc = kmod_report_xhee2kvm_op_rc(sysroot, false, "ok");
        printf("DIJUN_XHEE2KVM_UNLOAD=OK mod=%s op_rc_ipc=%d\n",
               DIJUN_XHEE2KVM_MOD_NAME, prc);
        return 0;
    }
    if (err == ENOENT) {
        int prc = kmod_report_xhee2kvm_op_rc(sysroot, false, "ok");
        printf("DIJUN_XHEE2KVM_UNLOAD=ALREADY_UNLOADED mod=%s op_rc_ipc=%d\n",
               DIJUN_XHEE2KVM_MOD_NAME, prc);
        return 0;
    }
    if (err == EBUSY || err == EAGAIN || err == EWOULDBLOCK) {
        int prc = kmod_report_xhee2kvm_op_rc(sysroot, false, "busy");
        fprintf(stderr, "DIJUN_XHEE2KVM_UNLOAD=BUSY mod=%s errno=%d op_rc_ipc=%d\n",
                DIJUN_XHEE2KVM_MOD_NAME, err, prc);
        return 1;
    }
    int prc = kmod_report_xhee2kvm_op_rc(sysroot, false, "fail");
    fprintf(stderr, "DIJUN_XHEE2KVM_UNLOAD=FAIL mod=%s errno=%d op_rc_ipc=%d\n",
            DIJUN_XHEE2KVM_MOD_NAME, err, prc);
    return 1;
}

static int run_blacklist_selftest(void)
{
    const char *bad[] = {
        "tcpc_sc660x", "tcpc_sc660x.ko", "/vendor_dlkm/lib/modules/tcpc_sc660x.ko",
        "ex_pd_protocol", "ex_pd_protocol.ko",
        "protocol_pd_manager", "protocol_pd_manager.ko",
        "mca_xring_usb", "mca_xring_usb.ko"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        if (!kmod_is_blacklisted(bad[i])) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: missed %s\n", bad[i]);
            return 1;
        }
    }
    const size_t nmods = sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]);
    for (size_t i = 0; i < nmods; i++) {
        if (kmod_is_blacklisted(k_stage2_mods[i].mod_name) ||
            kmod_is_blacklisted(k_stage2_mods[i].ko_file)) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: stage2 table contains %s\n",
                    k_stage2_mods[i].mod_name);
            return 2;
        }
        char ni[128], nkf[128];
        norm_mod_ident(k_stage2_mods[i].mod_name, ni, sizeof(ni));
        norm_mod_ident(k_stage2_mods[i].ko_file, nkf, sizeof(nkf));
        if (!kmod_ko_filename_valid(k_stage2_mods[i].ko_file) || !ni[0] || strcmp(ni, nkf) != 0) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: mod_name/ko_file invalid %s vs %s\n",
                    k_stage2_mods[i].mod_name, k_stage2_mods[i].ko_file);
            return 8;
        }
        if (strcmp(ni, "xring_xhci_hcd") == 0 || strcmp(nkf, "xring_xhci_hcd") == 0) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: xring_xhci_hcd forbidden in stage2 table\n");
            return 3;
        }
        if (strcmp(ni, DIJUN_XHEE2KVM_MOD_NAME) == 0 || strcmp(nkf, DIJUN_XHEE2KVM_MOD_NAME) == 0) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: xhee2kvm forbidden in stage2 table (AUTOLOAD=0)\n");
            return 15;
        }
        if (i > 0 && k_stage2_mods[i].wave < k_stage2_mods[i - 1].wave) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: non-monotonic wave at %s\n",
                    k_stage2_mods[i].mod_name);
            return 4;
        }
        for (size_t j = i + 1; j < nmods; j++) {
            char nj[128], nkj[128];
            norm_mod_ident(k_stage2_mods[j].mod_name, nj, sizeof(nj));
            norm_mod_ident(k_stage2_mods[j].ko_file, nkj, sizeof(nkj));
            if (strcmp(ni, nj) == 0 || strcmp(nkf, nkj) == 0) {
                fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: duplicate module %s\n", ni);
                return 5;
            }
        }
    }
    const size_t nlate = sizeof(k_late_otg_mods) / sizeof(k_late_otg_mods[0]);
    bool saw_late_xhci = false;
    for (size_t i = 0; i < nlate; i++) {
        if (kmod_is_blacklisted(k_late_otg_mods[i].mod_name) ||
            kmod_is_blacklisted(k_late_otg_mods[i].ko_file)) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: late_otg table contains %s\n",
                    k_late_otg_mods[i].mod_name);
            return 9;
        }
        char lni[128], lnkf[128];
        norm_mod_ident(k_late_otg_mods[i].mod_name, lni, sizeof(lni));
        norm_mod_ident(k_late_otg_mods[i].ko_file, lnkf, sizeof(lnkf));
        if (!kmod_ko_filename_valid(k_late_otg_mods[i].ko_file) || !lni[0] || strcmp(lni, lnkf) != 0) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: late_otg mod_name/ko_file invalid %s vs %s\n",
                    k_late_otg_mods[i].mod_name, k_late_otg_mods[i].ko_file);
            return 10;
        }
        if (i > 0 && k_late_otg_mods[i].wave < k_late_otg_mods[i - 1].wave) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: late_otg non-monotonic wave at %s\n",
                    k_late_otg_mods[i].mod_name);
            return 11;
        }
        for (size_t j = i + 1; j < nlate; j++) {
            char lnj[128], lnkj[128];
            norm_mod_ident(k_late_otg_mods[j].mod_name, lnj, sizeof(lnj));
            norm_mod_ident(k_late_otg_mods[j].ko_file, lnkj, sizeof(lnkj));
            if (strcmp(lni, lnj) == 0 || strcmp(lnkf, lnkj) == 0) {
                fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: late_otg duplicate module %s\n", lni);
                return 12;
            }
        }
        if (strcmp(lni, DIJUN_XHEE2KVM_MOD_NAME) == 0 || strcmp(lnkf, DIJUN_XHEE2KVM_MOD_NAME) == 0) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: xhee2kvm forbidden in late_otg table (AUTOLOAD=0)\n");
            return 16;
        }
        if (strcmp(lni, "xring_xhci_hcd") == 0) saw_late_xhci = true;
    }
    if (!saw_late_xhci) {
        fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: xring_xhci_hcd missing from late_otg table\n");
        return 13;
    }
    static const char *const k_usb_shared[] = {
        "xring_usb_reset", "xring_usb_repeater", "xring_usb_phy",
        "xring_dwc3", "xring_usb", "xring_usb_adsp_stub"
    };
    const size_t nusb = sizeof(k_usb_shared) / sizeof(k_usb_shared[0]);
    for (size_t i = 0; i < nusb; i++) {
        int wi = kmod_find_stage2_wave(k_usb_shared[i]);
        if (wi < 0) continue;
        for (size_t j = i + 1; j < nusb; j++) {
            int wj = kmod_find_stage2_wave(k_usb_shared[j]);
            if (wj >= 0 && wi == wj) {
                fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: USB shared same-wave %s == %s (w=%d)\n",
                        k_usb_shared[i], k_usb_shared[j], wi);
                return 14;
            }
        }
    }
    static const char *const k_mod10s_req[16] = {
        "xring_amu", "dsu_pmu", "xr_nv", "gic_routing",
        "dynamic_readahead", "flowctrl_vote", "tango32",
        "os_cpu_qi", "l3_devfreq", "xring_sys_pm", "xr_cpuidle",
        "os_cpu_qs", "xring_mpam", "l3_lp_ctrl", "xring_avs", "touch_boost"
    };
    for (size_t i = 0; i < 16u; i++) {
        int w = kmod_find_stage2_wave(k_mod10s_req[i]);
        if (w < (int)DIJUN_MOD10S_FIRST_WAVE) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: mod10s %s missing or wave=%d < %u\n",
                    k_mod10s_req[i], w, DIJUN_MOD10S_FIRST_WAVE);
            return 6;
        }
    }
    static const char *const k_stage2_dag_edges[][2] = {
        /* SensorHub SHM + ISP/ADE/Audio/VPU strict DAG closure (fixes Stage-2 shub_app_router inversion) */
        { "shub_sensor", "shub_boot" },
        { "shub_dfx", "shub_boot" },
        { "xring_drm", "shub_boot" },
        { "shub_boot", "shub_app_router" },
        { "shub_app_router", "xr_isp" },
        { "xr_isp", "xring_ade" },
        { "xr_isp", "xring_audio_asoc" },
        { "xring_ade", "xring_vdec" },
        { "xring_ade", "xring_venc" },
        /* OSS all45_v3 / all96_v1 strict DAG edges (fixes vi5301 W0->W1 & dynamic_readahead W13->W14) */
        { "securelib", "xr_timestamp" },
        { "xr_timestamp", "vi5301" },
        { "os_cpu_qi", "dynamic_readahead" },
        /* #10S strict DAG edges */
        { "perf_actuator", "os_cpu_qi" },
        { "os_cpu_vip_sched", "os_cpu_qi" },
        { "xr_vote_mng", "l3_devfreq" },
        { "atf_shmem", "l3_devfreq" },
        { "xr_timestamp", "xring_sys_pm" },
        { "xr_pm_comm", "xring_sys_pm" },
        { "xr_doze", "xring_sys_pm" },
        { "sched_walt", "xr_cpuidle" },
        { "sched_walt", "dijun_hmos_vip_bridge" },
        { "os_cpu_qi", "os_cpu_qs" },
        { "os_cpu_vip_sched", "os_cpu_qs" },
        { "os_cpu_plat_common", "os_cpu_qs" },
        { "securelib", "xring_mpam" },
        { "os_cpu_qi", "xring_mpam" },
        { "l3_devfreq", "l3_lp_ctrl" },
        { "dmd", "xring_avs" },
        { "xr_nv", "xring_avs" },
        { "xr_cpuidle", "touch_boost" },
        { "sched_walt", "touch_boost" },
    };
    for (size_t i = 0; i < sizeof(k_stage2_dag_edges) / sizeof(k_stage2_dag_edges[0]); i++) {
        int wd = kmod_find_stage2_wave(k_stage2_dag_edges[i][0]);
        int wc = kmod_find_stage2_wave(k_stage2_dag_edges[i][1]);
        if (wd < 0 || wc < 0 || wd >= wc) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: DAG edge %s(w=%d) -> %s(w=%d)\n",
                    k_stage2_dag_edges[i][0], wd, k_stage2_dag_edges[i][1], wc);
            return 7;
        }
    }
    printf("KMOD_BLACKLIST_SELFTEST=PASS count=%zu blacklisted=4 mod10s=16\n", nmods);
    return 0;
}

__attribute__((unused))
static bool kmod_parse_jobs_arg(const char *s, unsigned *out_jobs)
{
    if (!s || !s[0] || !isdigit((unsigned char)s[0])) return false;
    errno = 0;
    char *endp = NULL;
    unsigned long v = strtoul(s, &endp, 10);
    if (errno != 0 || !endp || endp == s || *endp != '\0' || v < 1ul || v > 8ul) {
        return false;
    }
    *out_jobs = (unsigned)v;
    return true;
}

#ifndef DIJUN_KMOD_LOADER_UNIT_TEST
int main(int argc, char **argv)
{
    const char *sysroot = "/";
    const char *mod_dir = "";
    const char *ready_file = "";
    const char *check_mod_arg = NULL;
    bool mod_dir_seen = false;
    bool dry_run = false;
    bool list_only = false;
    bool late_otg = false;
    bool xhee2kvm_load = false;
    bool xhee2kvm_unload = false;
    bool test_blacklist = false;
    unsigned jobs = 4;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            sysroot = argv[++i];
        } else if (strncmp(argv[i], "--sysroot=", 10) == 0) {
            sysroot = argv[i] + 10;
        } else if (strcmp(argv[i], "--mod-dir") == 0 && i + 1 < argc) {
            mod_dir = argv[++i];
            mod_dir_seen = true;
        } else if (strncmp(argv[i], "--mod-dir=", 10) == 0) {
            mod_dir = argv[i] + 10;
            mod_dir_seen = true;
        } else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            ready_file = argv[++i];
        } else if (strncmp(argv[i], "--ready-file=", 13) == 0) {
            ready_file = argv[i] + 13;
        } else if (strcmp(argv[i], "--jobs") == 0 && i + 1 < argc) {
            unsigned v = jobs;
            if (kmod_parse_jobs_arg(argv[++i], &v)) jobs = v;
        } else if (strncmp(argv[i], "--jobs=", 7) == 0) {
            unsigned v = jobs;
            if (kmod_parse_jobs_arg(argv[i] + 7, &v)) jobs = v;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = true;
        } else if (strcmp(argv[i], "--list") == 0) {
            list_only = true;
        } else if (strcmp(argv[i], "--late-otg") == 0) {
            late_otg = true;
        } else if (strcmp(argv[i], "--xhee2kvm-load") == 0) {
            xhee2kvm_load = true;
        } else if (strcmp(argv[i], "--xhee2kvm-unload") == 0) {
            xhee2kvm_unload = true;
        } else if (strcmp(argv[i], "--test-blacklist") == 0) {
            test_blacklist = true;
        } else if ((strcmp(argv[i], "--check-mod") == 0 || strcmp(argv[i], "--force-load") == 0) &&
                   i + 1 < argc) {
            check_mod_arg = argv[++i];
        } else {
            fprintf(stderr, "dijun_kmod_loader: unknown arg: %s\n", argv[i]);
            return 2;
        }
    }

    if (xhee2kvm_load && xhee2kvm_unload) {
        fprintf(stderr, "dijun_kmod_loader: --xhee2kvm-load and --xhee2kvm-unload are mutually exclusive\n");
        return 2;
    }
    if ((xhee2kvm_load || xhee2kvm_unload) &&
        (late_otg || list_only || test_blacklist || check_mod_arg != NULL)) {
        fprintf(stderr, "dijun_kmod_loader: --xhee2kvm-{load,unload} cannot be combined with other mode flags\n");
        return 2;
    }
    if (xhee2kvm_unload && mod_dir_seen) {
        fprintf(stderr, "dijun_kmod_loader: --mod-dir is not allowed with --xhee2kvm-unload\n");
        return 2;
    }
    if (test_blacklist) {
        return run_blacklist_selftest();
    }
    if (check_mod_arg != NULL) {
        if (kmod_is_blacklisted(check_mod_arg)) {
            fprintf(stderr, "KMOD_BLACKLIST_BLOCKED=%s\n", check_mod_arg);
            return 99;
        }
        printf("KMOD_ALLOWED=%s\n", check_mod_arg);
        return 0;
    }
    if (xhee2kvm_load) {
        return kmod_xhee2kvm_load(sysroot, mod_dir, dry_run);
    }
    if (xhee2kvm_unload) {
        return kmod_xhee2kvm_unload(sysroot, dry_run);
    }

    const struct kmod_spec *table = late_otg ? k_late_otg_mods : k_stage2_mods;
    const size_t total = late_otg
        ? (sizeof(k_late_otg_mods) / sizeof(k_late_otg_mods[0]))
        : (sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]));
    if (list_only) {
        for (size_t i = 0; i < total; i++) {
            char pbuf[256];
            const char *ep = kmod_resolve_params(sysroot, &table[i], pbuf, sizeof(pbuf));
            printf("%u\t%s\t%s\t%s\n", table[i].wave,
                   table[i].mod_name, table[i].ko_file,
                   ep);
        }
        return 0;
    }

    sanitize_firmware_path(sysroot, dry_run);

    struct loader_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sysroot = sysroot;
    ctx.mod_dir = mod_dir;
    ctx.dry_run = dry_run;
    ctx.table = table;
    pthread_mutex_init(&ctx.mu, NULL);

    size_t pos = 0;
    while (pos < total) {
        unsigned cur_wave = table[pos].wave;
        size_t end = pos + 1;
        while (end < total && table[end].wave == cur_wave) {
            end++;
        }
        ctx.next_idx = pos;
        ctx.wave_end = end;
        size_t wave_len = end - pos;
        unsigned nthreads = (jobs > 1 && wave_len > 1) ? jobs : 1;
        if (nthreads > wave_len) nthreads = (unsigned)wave_len;

        if (nthreads <= 1) {
            for (size_t k = pos; k < end; k++) {
                load_one_spec(&ctx, &table[k]);
            }
        } else {
            pthread_t th[8];
            bool started[8] = { false };
            for (unsigned t = 0; t < nthreads; t++) {
                if (pthread_create(&th[t], NULL, wave_worker, &ctx) == 0) {
                    started[t] = true;
                } else {
                    /* Fallback inline drains remaining wave items; stop spawning extra threads */
                    wave_worker(&ctx);
                    break;
                }
            }
            for (unsigned t = 0; t < nthreads; t++) {
                if (started[t]) (void)pthread_join(th[t], NULL);
            }
        }
        pos = end;
    }

    char ready_abs[512];
    if (ready_file && ready_file[0]) {
        bool ready_ok;
        if (sysroot && sysroot[0] && strcmp(sysroot, "/") != 0 && ready_file[0] == '/') {
            ready_ok = kmod_join_sysroot_checked(ready_abs, sizeof(ready_abs), sysroot, ready_file);
        } else {
            int rn = snprintf(ready_abs, sizeof(ready_abs), "%s", ready_file);
            ready_ok = (rn > 0 && (size_t)rn < sizeof(ready_abs));
        }
        if (ready_ok) {
            int wrc = write_ready_marker(ready_abs, &ctx);
            if (wrc < 0) {
                fprintf(stderr, "dijun_kmod_loader: ready-file write failed (%s): err=%d\n",
                        ready_abs, -wrc);
            }
        } else {
            fprintf(stderr, "dijun_kmod_loader: ready-file path truncated: %s\n", ready_file);
        }
    }

    printf("DIJUN_KMOD_LOADER_DONE total=%zu loaded=%u already=%u absent=%u skipped=%u blocked=%u failed=%u nonfatal_failed=%u l3_gov_applied=%u\n",
           total, ctx.loaded, ctx.already, ctx.absent, ctx.skipped_cond, ctx.blocked, ctx.failed,
           ctx.nonfatal_failed, ctx.l3_gov_applied);
    pthread_mutex_destroy(&ctx.mu);
    return 0;
}
#endif
