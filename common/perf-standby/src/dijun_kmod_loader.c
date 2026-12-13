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
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef __NR_finit_module
#if defined(__aarch64__)
#define __NR_finit_module 273
#elif defined(__x86_64__)
#define __NR_finit_module 313
#endif
#endif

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
    { 0, "hwid", "hwid.ko", "hwid_value=0x90000 project=0x1", KMOD_F_NONE },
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
    { 0, "vi5301", "vi5301.ko", "", KMOD_F_NONE },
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
    { 2, "dijun_hmos_vip_bridge", "dijun_hmos_vip_bridge.ko", "", KMOD_F_NONE },
    { 2, "mca_log", "mca_log.ko", "", KMOD_F_NONE },
    { 2, "npu_freq_drv", "npu_freq_drv.ko", "", KMOD_F_NONE },
    { 2, "xring_audio_hw_soc", "xring_audio_hw_soc.ko", "", KMOD_F_NONE },
    { 2, "hpc_rpmsg", "hpc_rpmsg.ko", "", KMOD_F_NONE },
    { 2, "xr_zram", "xr_zram.ko", "", KMOD_F_SKIP_IF_ZRAM0 },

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
    { 5, "shub_app_router", "shub_app_router.ko", "", KMOD_F_NONE },
    { 5, "shub_conn_ipc_if", "shub_conn_ipc_if.ko", "", KMOD_F_NONE },
    { 5, "shub_sensor", "shub_sensor.ko", "", KMOD_F_NONE },
    /* DO NOT REMOVE: xm_charger.ko imports 4 Nanosic_ADSP_* symbols (90W wired / 50W wireless dep). */
    { 5, "nanosic_platform", "nanosic_platform.ko", "", KMOD_F_NONE },
    { 5, "mca_pd_auth", "mca_pd_auth.ko", "", KMOD_F_NONE },
    { 5, "sc8581", "sc8581.ko", "", KMOD_F_NONE },
    { 5, "nuvolta_1652", "nuvolta_1652.ko", "", KMOD_F_NONE },

    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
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
    { 6, "xr_isp", "xr_isp.ko", "", KMOD_F_NONE },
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
    { 8, "xring_ade", "xring-ade.ko", "", KMOD_F_NONE },
    { 8, "xring_audio_asoc", "xring_audio_asoc.ko", "", KMOD_F_NONE },
    { 8, "mca_xring_panel", "mca_xring_panel.ko", "", KMOD_F_NEED_DRM },
    { 8, "dijun_pps_smartfv_unlock", "dijun_pps_smartfv_unlock.ko", "", KMOD_F_NONE },

    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
    { 9, "xring_hpc", "xring-hpc.ko", "", KMOD_F_NONE },
    { 9, "xring_vdec", "xring_vdec.ko", "", KMOD_F_NONE },
    { 9, "xring_venc", "xring_venc.ko", "", KMOD_F_NONE },

    /* Topological DAG (strict .modinfo + modules.dep verified: 0 intra-wave edges) */
    { 10, "hpc_cdev", "hpc_cdev.ko", "", KMOD_F_NONE },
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
    if (n > 3 && strcmp(s + n - 3, ".ko") == 0) {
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

static void join_sysroot(char *dst, size_t cap, const char *sysroot, const char *rel)
{
    if (!sysroot || !sysroot[0] || strcmp(sysroot, "/") == 0) {
        snprintf(dst, cap, "%s", rel);
    } else {
        size_t rlen = strlen(sysroot);
        while (rlen > 0 && sysroot[rlen - 1] == '/') rlen--;
        snprintf(dst, cap, "%.*s%s", (int)rlen, sysroot, rel);
    }
}

static bool kmod_is_live(const char *sysroot, const char *mod_name)
{
    char norm[128], rel[192], path[512];
    norm_mod_ident(mod_name, norm, sizeof(norm));
    snprintf(rel, sizeof(rel), "/sys/module/%s", norm);
    join_sysroot(path, sizeof(path), sysroot, rel);
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) return true;

    join_sysroot(path, sizeof(path), sysroot, "/proc/modules");
    FILE *fp = fopen(path, "re");
    if (!fp) return false;
    char line[256];
    size_t mlen = strlen(norm);
    bool found = false;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, norm, mlen) == 0 && (line[mlen] == ' ' || line[mlen] == '\t')) {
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
    join_sysroot(p1, sizeof(p1), sysroot, "/sys/block/zram0");
    if (stat(p1, &st) == 0) return true;
    join_sysroot(p2, sizeof(p2), sysroot, "/dev/block/zram0");
    return (stat(p2, &st) == 0);
}

static bool find_ko_path(const char *sysroot, const char *mod_dir, const char *ko_file,
                         char *out_path, size_t cap)
{
    char dirs[6][384];
    int nd = 0;
    if (mod_dir && mod_dir[0]) {
        snprintf(dirs[nd++], sizeof(dirs[0]), "%s", mod_dir);
    }
    join_sysroot(dirs[nd++], sizeof(dirs[0]), sysroot, "/vendor/lib/modules/dijun");
    join_sysroot(dirs[nd++], sizeof(dirs[0]), sysroot, "/vendor_dlkm/lib/modules");
    join_sysroot(dirs[nd++], sizeof(dirs[0]), sysroot, "/vendor/lib/modules");
    join_sysroot(dirs[nd++], sizeof(dirs[0]), sysroot, "/lib/modules/6.18.32-4k/extra");
    join_sysroot(dirs[nd++], sizeof(dirs[0]), sysroot,
                 "/lib/modules/6.18.21-android17-5-maybe-dirty-4k/extra");

    for (int i = 0; i < nd; i++) {
        char cand[512];
        snprintf(cand, sizeof(cand), "%s/%s", dirs[i], ko_file);
        int fd = open(cand, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            unsigned char hdr[4] = {0};
            ssize_t r = read(fd, hdr, sizeof(hdr));
            close(fd);
            if (r == 4) {
                snprintf(out_path, cap, "%s", cand);
                return true;
            }
        }
    }
    return false;
}

static void sanitize_firmware_path(const char *sysroot, bool dry_run)
{
    char fw_param[512];
    join_sysroot(fw_param, sizeof(fw_param), sysroot,
                 "/sys/module/firmware_class/parameters/path");
    if (dry_run) return;
    int fd = open(fw_param, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd >= 0) {
        static const char kFwDir[] = "/vendor/firmware\n";
        (void)!write(fd, kFwDir, sizeof(kFwDir) - 1);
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
};

static void apply_wlan_param_file(const char *cfg_path,
                                  unsigned *cn_6ghz_ext,
                                  unsigned *cn_fw_domain_us)
{
    int cfd = open(cfg_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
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
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strchr(line, '\n') == NULL && !feof(fp)) {
            /* Discard overlong line remainder to prevent split-line token injection */
            int ch;
            while ((ch = fgetc(fp)) != '\n' && ch != EOF) {
            }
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

/* Resolve effective module parameters with strict whitelisted override support
 * for wlan_drv_gen4m_eap_6639 (cn_6ghz_ext=0|1, cn_fw_domain_us=0|1).
 * Reads <sysroot>/vendor/etc/wifi/wlan_kmod_params.conf first (available during early-fs
 * before /data is mounted), then overlays <sysroot>/data/vendor/dijun/wlan_kmod_params.conf.
 * Accepts both one-per-line and whitespace-separated modprobe syntax on regular non-symlink files. */
static const char *kmod_resolve_params(const char *sysroot, const struct kmod_spec *sp,
                                       char *out_buf, size_t cap)
{
    const char *def = (sp && sp->params) ? sp->params : "";
    if (!sp || !out_buf || cap == 0 ||
        strcmp(sp->mod_name, "wlan_drv_gen4m_eap_6639") != 0) {
        return def;
    }
    unsigned cn_6ghz_ext = 1u;
    unsigned cn_fw_domain_us = 0u;
    char cfg_path[512];
    join_sysroot(cfg_path, sizeof(cfg_path), sysroot, "/vendor/etc/wifi/wlan_kmod_params.conf");
    apply_wlan_param_file(cfg_path, &cn_6ghz_ext, &cn_fw_domain_us);
    join_sysroot(cfg_path, sizeof(cfg_path), sysroot, "/data/vendor/dijun/wlan_kmod_params.conf");
    apply_wlan_param_file(cfg_path, &cn_6ghz_ext, &cn_fw_domain_us);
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
        pthread_mutex_lock(&ctx->mu);
        ctx->already++;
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
    int fd = open(ko_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        pthread_mutex_lock(&ctx->mu);
        ctx->failed++;
        pthread_mutex_unlock(&ctx->mu);
        return;
    }
    char param_buf[128];
    const char *eff_params = kmod_resolve_params(ctx->sysroot, sp, param_buf, sizeof(param_buf));
    errno = 0;
    long rc = syscall((long)__NR_finit_module, (long)fd, eff_params, 0L);
    int err = (rc < 0) ? errno : 0;
    if (rc < 0 && kmod_should_retry_empty_params(sp, eff_params, err)) {
        errno = 0;
        rc = syscall((long)__NR_finit_module, (long)fd, "", 0L);
        err = (rc < 0) ? errno : 0;
    }
    close(fd);

    pthread_mutex_lock(&ctx->mu);
    if (rc == 0) {
        ctx->loaded++;
    } else if (err == EEXIST || kmod_is_live(ctx->sysroot, sp->mod_name)) {
        ctx->already++;
    } else {
        ctx->failed++;
    }
    pthread_mutex_unlock(&ctx->mu);
}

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

static int write_ready_marker(const char *path, const struct loader_ctx *ctx)
{
    if (!path || !path[0]) return 0;
    mode_t old_mask = umask(0022);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    umask(old_mask);
    if (fd < 0) return -errno;
    char buf[256];
    int n = snprintf(buf, sizeof(buf),
                     "loaded=%u already=%u absent=%u skipped=%u blocked=%u failed=%u\n",
                     ctx->loaded, ctx->already, ctx->absent,
                     ctx->skipped_cond, ctx->blocked, ctx->failed);
    if (n > 0) (void)!write(fd, buf, (size_t)n);
    close(fd);
    return 0;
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
    for (size_t i = 0; i < sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]); i++) {
        if (kmod_is_blacklisted(k_stage2_mods[i].mod_name) ||
            kmod_is_blacklisted(k_stage2_mods[i].ko_file)) {
            fprintf(stderr, "BLACKLIST_SELFTEST_FAIL: stage2 table contains %s\n",
                    k_stage2_mods[i].mod_name);
            return 2;
        }
    }
    printf("KMOD_BLACKLIST_SELFTEST=PASS count=%zu blacklisted=4\n",
           sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]));
    return 0;
}

#ifndef DIJUN_KMOD_LOADER_UNIT_TEST
int main(int argc, char **argv)
{
    const char *sysroot = "/";
    const char *mod_dir = "";
    const char *ready_file = "";
    bool dry_run = false;
    bool list_only = false;
    bool late_otg = false;
    unsigned jobs = 4;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            sysroot = argv[++i];
        } else if (strncmp(argv[i], "--sysroot=", 10) == 0) {
            sysroot = argv[i] + 10;
        } else if (strcmp(argv[i], "--mod-dir") == 0 && i + 1 < argc) {
            mod_dir = argv[++i];
        } else if (strncmp(argv[i], "--mod-dir=", 10) == 0) {
            mod_dir = argv[i] + 10;
        } else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            ready_file = argv[++i];
        } else if (strncmp(argv[i], "--ready-file=", 13) == 0) {
            ready_file = argv[i] + 13;
        } else if (strcmp(argv[i], "--jobs") == 0 && i + 1 < argc) {
            unsigned v = (unsigned)strtoul(argv[++i], NULL, 10);
            if (v >= 1 && v <= 8) jobs = v;
        } else if (strncmp(argv[i], "--jobs=", 7) == 0) {
            unsigned v = (unsigned)strtoul(argv[i] + 7, NULL, 10);
            if (v >= 1 && v <= 8) jobs = v;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = true;
        } else if (strcmp(argv[i], "--list") == 0) {
            list_only = true;
        } else if (strcmp(argv[i], "--late-otg") == 0) {
            late_otg = true;
        } else if (strcmp(argv[i], "--test-blacklist") == 0) {
            return run_blacklist_selftest();
        } else if ((strcmp(argv[i], "--check-mod") == 0 || strcmp(argv[i], "--force-load") == 0) &&
                   i + 1 < argc) {
            const char *m = argv[++i];
            if (kmod_is_blacklisted(m)) {
                fprintf(stderr, "KMOD_BLACKLIST_BLOCKED=%s\n", m);
                return 99;
            }
            printf("KMOD_ALLOWED=%s\n", m);
            return 0;
        } else {
            fprintf(stderr, "dijun_kmod_loader: unknown arg: %s\n", argv[i]);
            return 2;
        }
    }

    const struct kmod_spec *table = late_otg ? k_late_otg_mods : k_stage2_mods;
    const size_t total = late_otg
        ? (sizeof(k_late_otg_mods) / sizeof(k_late_otg_mods[0]))
        : (sizeof(k_stage2_mods) / sizeof(k_stage2_mods[0]));
    if (list_only) {
        for (size_t i = 0; i < total; i++) {
            char pbuf[128];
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
            for (unsigned t = 0; t < nthreads; t++) {
                if (pthread_create(&th[t], NULL, wave_worker, &ctx) != 0) {
                    /* Fallback inline if thread spawn fails */
                    wave_worker(&ctx);
                    th[t] = 0;
                }
            }
            for (unsigned t = 0; t < nthreads; t++) {
                if (th[t] != 0) (void)pthread_join(th[t], NULL);
            }
        }
        pos = end;
    }

    char ready_abs[512];
    if (ready_file && ready_file[0]) {
        if (sysroot && sysroot[0] && strcmp(sysroot, "/") != 0 && ready_file[0] == '/') {
            join_sysroot(ready_abs, sizeof(ready_abs), sysroot, ready_file);
        } else {
            snprintf(ready_abs, sizeof(ready_abs), "%s", ready_file);
        }
        (void)write_ready_marker(ready_abs, &ctx);
    }

    printf("DIJUN_KMOD_LOADER_DONE total=%zu loaded=%u already=%u absent=%u skipped=%u blocked=%u failed=%u\n",
           total, ctx.loaded, ctx.already, ctx.absent, ctx.skipped_cond, ctx.blocked, ctx.failed);
    pthread_mutex_destroy(&ctx.mu);
    return 0;
}
#endif
