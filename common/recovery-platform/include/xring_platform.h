/* SPDX-License-Identifier: Apache-2.0
 * xring_platform.h - Xiaomi 15S Pro (`dijun` / XRING O1) Platform Adaptation Layer:
 *   1. `/sys/class/block/<dev>/uevent` `PARTNAME` Block Linker & Non-devtmpfs `/dev` Populator
 *   2. Bounded-Timeout Topological Kernel Module Loader & On-Demand OTG Mount
 *   3. Read-Only Slot (`_b`/`_a`) + `/sys/class/xm_power` & `thermal_zone6` Telemetry
 *   4. Watchdog Petter & Safe Reboot / Bootloader / True Power-Off Primitives
 *
 * Hardware Safety Iron Law:
 *   ZERO physical GPT sector writes (`sda..sdg` LBA 0..33 or backup GPT) anywhere!
 */
#ifndef XRING_O1_PLATFORM_H
#define XRING_O1_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    int battery_valid;
    int battery_pct;         /* 0..100 (valid ONLY when battery_valid == 1) */
    int voltage_valid;
    int voltage_mv;          /* mV (valid ONLY when voltage_valid == 1) */
    int current_valid;
    int current_ma;          /* mA (valid ONLY when current_valid == 1) */
    int power_valid;
    int power_mw;            /* mW (valid ONLY when power_valid == 1) */
    int batt_temp_valid;
    int batt_temp_deci_c;    /* 0.1 deg C (valid ONLY when batt_temp_valid == 1) */
    int soc_temp_valid;
    int soc_temp_deci_c;     /* 0.1 deg C from thermal_zone (valid ONLY when soc_temp_valid == 1) */
    int slot_state;          /* stage1_slot_t: UNKNOWN=0, A=1, B=2, CONFLICT=3 */
    char active_slot[12];    /* "A", "B", "UNKNOWN", or "CONFLICT" (pure read-only) */
    int bootlu_sel;          /* optional read-only UFS boot LUN (-1 if absent) */
} xring_telemetry_raw_t;

/* Enable stub file creation when running unprivileged host unit tests (mknod EPERM) */
void xring_set_unprivileged_test_mode(int enable);

/* Traverse `/sys/class/block/<dev>/uevent`, create `/dev/<DEVNAME>` block nodes and
 * `/dev/block/by-name/<PARTNAME> -> /dev/<DEVNAME>` symlinks. Returns count >= 0. */
int rec_populate_block_by_name(const char *sys_class_block,
                               const char *dev_dir,
                               const char *by_name_dir);

/* Populate `/dev` tmpfs on kernels with `# CONFIG_DEVTMPFS is not set`:
 * core char nodes + `/dev/dri/cardN` (226:minor) + `/dev/input/eventN` (13:minor) +
 * `/dev/watchdog*` + `/dev/mapper/control` + `/dev/fuse` + `/dev/ttyGS0`. */
int xring_populate_sysfs_dev_nodes(const char *sys_root, const char *dev_dir);

/* Parse `/proc/bootconfig` text into exact `hwid.ko` parameters:
 * `hwid_value=0x... project=0x... hwversion=... project_name=...` */
int xring_parse_hwid_bootconfig(const char *bootconfig_text,
                                char *out_params, size_t out_cap);

/* Format lightweight non-blocking `/dev/kmsg` progress sentinel `<6>[p1 idx/total] mod.ko\n` */
int xring_kmod_format_kmsg_progress(const char *phase_tag, uint32_t idx,
                                    uint32_t total, const char *ko_base,
                                    char *out_buf, size_t out_cap);

/* Return the exact Stage-1 topological module closure (20 modules incl. xr-clk) */
const char *const *xring_get_stage1_closure(size_t *out_count);

/* Resolve isolated `/rec_modules` root (or read-only `/lib/modules` fallback when absent) */
int xring_resolve_recovery_mod_root(const char *root_prefix,
                                    char *out_dir, size_t out_cap);

/* Resolve isolated `/rec_modules/deferred/xring-xhci-hcd.ko` (lstat S_ISREG, read-only fallback) */
int xring_resolve_deferred_xhci_path(const char *root_prefix,
                                     char *out_path, size_t out_cap);

/* Load 20-module UFS + Clock (xr-clk) + Watchdog PM Guard closure for `stage1-init` */
int xring_load_stage1_ufs_wdt_modules(const char *mod_root,
                                      const char *bootconfig_path,
                                      uint32_t *out_loaded);

/* Load a named topological module order file (e.g. modules.order.recovery.phase1 or phase2)
 * while petting hardware WDT as soon as dw_wdt loads and periodically across the loop. */
int xring_load_recovery_module_list(const char *mod_root,
                                    const char *order_filename,
                                    const char *bootconfig_path,
                                    int *io_wdt_fd,
                                    uint32_t *out_loaded);

/* Load full self-contained PaeoniaOS Recovery closure (UFS, WDT, DRM, 240Hz Touch,
 * CS40L26A Haptics, DWC3 USB, Safe Charging/Gauge; NEVER loads kmod_protect or xhci!) */
int xring_load_recovery_early_modules(const char *mod_root,
                                      const char *bootconfig_path,
                                      uint32_t *out_loaded);

/* On-demand Type-C OTG USB flash drive loader & exFAT/vFAT mounter */
int xring_otg_enable_and_mount(const char *deferred_xhci_ko,
                               const char *sys_class_block,
                               const char *dev_dir,
                               const char *otg_mnt_dir,
                               char *out_mounted_dev, size_t dev_cap);

int xring_otg_unmount_and_restore_peripheral(const char *otg_mnt_dir);

/* Read-only battery, wattage, thermal_zone6, and `_a`/`_b` slot status */
int xring_poll_telemetry_readonly(const char *sys_root,
                                  const char *cmdline_path,
                                  const char *bootconfig_path,
                                  xring_telemetry_raw_t *out);

/* Live power gate for flash/wipe/slot-commit operations:
 * Returns 0 if battery telemetry is valid and >= 15%, -1 if unknown, -2 if < 15%. */
int xring_check_write_power_safe_raw(const char *sys_root,
                                     const char *cmdline_path,
                                     const char *bootconfig_path,
                                     xring_telemetry_raw_t *out_raw);

/* Power-gated hardware slot commit: re-samples live battery and blocks on unknown/<15%
 * before touching misc or hardware slot nodes. */
int xring_guarded_slot_switch_hw(const char *sys_root,
                                 const char *cmdline_path,
                                 const char *bootconfig_path,
                                 const char *misc_path,
                                 const char *slot_bootable_dev,
                                 const char *target_slot_suffix,
                                 uint32_t nonce,
                                 xring_telemetry_raw_t *out_raw,
                                 char *err_buf, size_t err_cap);

typedef int (*xring_auto_wipe_fn_t)(void *wipe_ctx);

/* Power-gated automatic userdata wipe wrapper: re-samples live battery and refuses wipe
 * when unknown or < 15% before executing wipe_cb. */
int xring_guarded_auto_wipe_exec(const char *sys_root,
                                 const char *cmdline_path,
                                 const char *bootconfig_path,
                                 xring_auto_wipe_fn_t wipe_cb,
                                 void *wipe_ctx,
                                 xring_telemetry_raw_t *out_raw);

/* Pet `/dev/watchdog0` / `/dev/watchdog` so hardware WDT never resets idle UI */
void xring_pet_watchdog(int *io_wdt_fd, const char *dev_dir);

/* Safe system power transitions (caller sets BRI=0 before calling) */
void xring_reboot_system(void);
void xring_reboot_bootloader(void);
void xring_reboot_recovery(void);
void xring_power_off(void);

typedef enum {
    XRING_PWR_CMD_NONE              = 0,
    XRING_PWR_CMD_REBOOT_SYSTEM     = 1,
    XRING_PWR_CMD_REBOOT_BOOTLOADER = 2,
    XRING_PWR_CMD_REBOOT_RECOVERY   = 3,
    XRING_PWR_CMD_REBOOT_FASTBOOTD  = 4,
    XRING_PWR_CMD_POWEROFF          = 5
} xring_pwr_cmd_t;

/* Parse multi-call `/bin/reboot`, `/bin/poweroff`, or `--reboot*` / `--poweroff` CLI args */
int xring_parse_multicall_power_args(int argc, char **argv,
                                     xring_pwr_cmd_t *out_cmd,
                                     const char **out_dry_run_root);

/* Ignore terminal/session/job-control signals (SIGHUP, SIGINT, SIGQUIT, SIGPIPE,
 * SIGTERM, SIGTSTP, SIGTTIN, SIGTTOU) via POSIX sigaction() once committed to an
 * irreversible reboot/poweroff transition, BEFORE Wi-Fi teardown and UDC unbind. */
int xring_ignore_power_transition_signals(void);

typedef struct {
    const char *root_prefix;       /* NULL or "" for live root; non-empty non-root dir for isolated dry-run */
    const char *misc_path_override;/* Optional explicit misc path (used in live fault-injection regressions) */
    int dry_run;                   /* 1 = skip live umount/wifi-kill/__NR_reboot and write dry_run_power.state */
    int ignore_signals;            /* Live (!dry_run) ALWAYS ignores signals; set 1 to exercise shielding in dry_run */
    void (*before_wifi_teardown_cb)(const char *root_prefix, void *user_ctx);
    void (*after_udc_unbind_cb)(const char *udc_path, int udc_rc, void *user_ctx);
    void (*before_kcall_cb)(xring_pwr_cmd_t cmd, const char *kcall_name, void *user_ctx);
    void *user_ctx;
} xring_multicall_power_opts_t;

/* Prepare & readback-verify misc BCB/DJBC state BEFORE any destructive reboot/poweroff step.
 * Returns 0 on verified commit/clear, <0 on any open/write/fsync/readback/slot-resolve error. */
int xring_prepare_reboot_misc(xring_pwr_cmd_t cmd,
                              const char *misc_path,
                              const char *slot_suffix_override,
                              const char *cmdline_path,
                              const char *bootconfig_path,
                              uint32_t nonce,
                              char *err_buf, size_t err_cap);

typedef struct {
    const char *misc_path;        /* Default "/dev/block/by-name/misc" */
    const char *slot_suffix;      /* Optional "_a"/"_b" override for DJBC */
    const char *cmdline_path;     /* Default "/proc/cmdline" */
    const char *bootconfig_path;  /* Default "/proc/bootconfig" */
    uint32_t nonce;
    void (*teardown_wifi_cb)(void *ctx);
    void (*unmount_all_cb)(void *ctx);
    void (*shutdown_usb_cb)(void *ctx);
    void (*force_bri0_cb)(void *ctx);
    void (*kcall_reboot_cb)(xring_pwr_cmd_t cmd, void *ctx); /* NULL = real xring_reboot_*()/xring_power_off() */
    void *user_ctx;
} xring_recovery_power_ops_t;

/* Unified fail-closed Recovery UI / Fastbootd / Slot-Switch reboot executor:
 * verifies misc BCB/DJBC BEFORE running Wi-Fi/unmount/USB/BRI=0/reboot callbacks. */
int xring_execute_recovery_power_transition(xring_pwr_cmd_t cmd,
                                            const xring_recovery_power_ops_t *ops,
                                            char *err_buf, size_t err_cap);

/* Execute safe unmount + sync + BCB update (preserving 0x0800 BCAB) + BRI=0 + UDC unbind + reboot */
int xring_execute_multicall_power_ex(xring_pwr_cmd_t cmd,
                                     const xring_multicall_power_opts_t *opts);
int xring_execute_multicall_power(xring_pwr_cmd_t cmd,
                                  const char *dry_run_root);

typedef int (*xring_mount_fn_t)(const char *src, const char *target,
                                const char *fstype, unsigned long flags,
                                const void *data, void *user_ctx);
typedef int (*xring_umount2_fn_t)(const char *target, int flags, void *user_ctx);

/* Transient MS_RDONLY probe of `/data/vendor/dijun` configs followed by immediate umount2(0) */
int xring_probe_userdata_configs_ro(const char *userdata_blk,
                                    const char *data_mnt_dir,
                                    const char *cache_dir,
                                    xring_mount_fn_t mount_hook,
                                    xring_umount2_fn_t umount_hook,
                                    void *hook_ctx,
                                    int *out_probed_ok);

#endif
