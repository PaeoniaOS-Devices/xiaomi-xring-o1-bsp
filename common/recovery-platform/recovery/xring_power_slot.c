/* SPDX-License-Identifier: Apache-2.0
 * xring_power_slot.c - Read-Only Slot (`_b`/`_a`), Battery/Wattage/Thermal
 * Sysfs Telemetry, Watchdog Petter & Safe Power-Off / Reboot Primitives.
 *
 * Iron Law Compliance:
 *   100% Read-Only slot inspection from `/proc/cmdline`, `/proc/bootconfig`,
 *   and UFS `bootlu_sel` sysfs. ZERO physical GPT sector opens or writes!
 */
#define _GNU_SOURCE
#include "xring_platform.h"
#include "xring_stage1_router.h"
#include "rec_boot_ctrl.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int read_int64_sysfs(const char *path, long long *out_val) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[64] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) return -1;
    const char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p == '\0') return -1;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(p, &end, 10);
    if (errno != 0 || end == p) return -1;
    while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') end++;
    if (*end != '\0') return -1;
    *out_val = v;
    return 0;
}

int xring_poll_telemetry_readonly(const char *sys_root,
                                  const char *cmdline_path,
                                  const char *bootconfig_path,
                                  xring_telemetry_raw_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    out->slot_state = (int)STAGE1_SLOT_UNKNOWN;
    snprintf(out->active_slot, sizeof(out->active_slot), "UNKNOWN");
    out->bootlu_sel = -1;

    const char *sroot = (sys_root && sys_root[0]) ? sys_root : "/sys";
    const char *cmdp  = (cmdline_path && cmdline_path[0]) ? cmdline_path : "/proc/cmdline";
    const char *bcp   = (bootconfig_path && bootconfig_path[0]) ? bootconfig_path : "/proc/bootconfig";

    /* 1. Unified Stage-1 36864B cmdline + bootconfig slot parser (zero 4KiB truncation,
     *    zero hardcoded slot B fallback; exposes UNKNOWN and CONFLICT fail-closed states). */
    char slot_sfx[4] = {0};
    int trunc_warn = 0;
    stage1_slot_t s1_slot = stage1_resolve_slot_from_files(cmdp, bcp, slot_sfx, &trunc_warn);
    (void)trunc_warn;
    out->slot_state = (int)s1_slot;
    if (s1_slot == STAGE1_SLOT_A) {
        snprintf(out->active_slot, sizeof(out->active_slot), "A");
    } else if (s1_slot == STAGE1_SLOT_B) {
        snprintf(out->active_slot, sizeof(out->active_slot), "B");
    } else if (s1_slot == STAGE1_SLOT_CONFLICT) {
        snprintf(out->active_slot, sizeof(out->active_slot), "CONFLICT");
    } else {
        snprintf(out->active_slot, sizeof(out->active_slot), "UNKNOWN");
    }

    char bootlu_p[512];
    long long v = 0;
    static const char *const kBootluRels[4] = {
        "devices/platform/soc/e1a40000.dwc_ufs/xring-ufs/bootlu_sel",
        "devices/platform/soc/e1a40000.dwc_ufs/bootlu_sel",
        "devices/platform/soc/e0200000.ufshci/xring-ufs/bootlu_sel",
        "devices/platform/soc/e0200000.ufshci/bootlu_sel"
    };
    for (int bi = 0; bi < 4; ++bi) {
        snprintf(bootlu_p, sizeof(bootlu_p), "%s/%s", sroot, kBootluRels[bi]);
        if (read_int64_sysfs(bootlu_p, &v) == 0) {
            out->bootlu_sel = (int)v;
            break;
        }
    }

    /* 2. Battery capacity, voltage, current, and temperature (NEVER fabricate fallback numbers!) */
    char p[512];
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/capacity", sroot);
    if (read_int64_sysfs(p, &v) == 0 && v >= 0 && v <= 100) {
        out->battery_valid = 1;
        out->battery_pct = (int)v;
    }

    snprintf(p, sizeof(p), "%s/class/power_supply/battery/voltage_now", sroot);
    if (read_int64_sysfs(p, &v) == 0 && v > 0) {
        /* Kernel reports uV (>= 100000) or mV */
        out->voltage_valid = 1;
        out->voltage_mv = (v > 100000LL) ? (int)(v / 1000LL) : (int)v;
    }

    snprintf(p, sizeof(p), "%s/class/power_supply/battery/current_now", sroot);
    if (read_int64_sysfs(p, &v) == 0) {
        long long abs_v = v >= 0 ? v : -v;
        out->current_valid = 1;
        out->current_ma = (abs_v > 50000LL) ? (int)(v / 1000LL) : (int)v;
    } else {
        snprintf(p, sizeof(p), "%s/class/xm_power/charger/charge_interface/iin_limit", sroot);
        if (read_int64_sysfs(p, &v) == 0) {
            out->current_valid = 1;
            out->current_ma = (v > 50000LL) ? (int)(v / 1000LL) : (int)v;
        }
    }

    if (out->voltage_valid && out->current_valid) {
        long long mw = ((long long)out->voltage_mv * (long long)out->current_ma) / 1000LL;
        out->power_valid = 1;
        out->power_mw = (int)mw;
    }

    /* Strict raw battery temperature in 0.1 deg C within physical range [-200, 800] (-20C..80C).
     * Never divide out-of-range sentinel readings like 9999 by 100 into a fake valid temperature! */
    snprintf(p, sizeof(p), "%s/class/power_supply/battery/temp", sroot);
    if (read_int64_sysfs(p, &v) == 0 && v >= -200LL && v <= 800LL) {
        out->batt_temp_valid = 1;
        out->batt_temp_deci_c = (int)v;
    }

    /* 3. XRing O1 SoC temperature: dynamically locate `soc-thermal`, fallback `cpu_therm`/`thermal_zone6` */
    int found_soc_temp = 0;
    char th_dir[384];
    snprintf(th_dir, sizeof(th_dir), "%s/class/thermal", sroot);
    DIR *td = opendir(th_dir);
    if (td) {
        struct dirent *de;
        long long fallback_v = 0;
        int has_fallback = 0;
        while ((de = readdir(td)) != NULL) {
            if (strncmp(de->d_name, "thermal_zone", 12) != 0) continue;
            char tp[512], tbuf[64] = {0};
            snprintf(tp, sizeof(tp), "%s/%s/type", th_dir, de->d_name);
            int tfd = open(tp, O_RDONLY | O_CLOEXEC);
            if (tfd < 0) continue;
            ssize_t tr = read(tfd, tbuf, sizeof(tbuf) - 1U);
            close(tfd);
            if (tr <= 0) continue;
            tbuf[tr] = '\0';
            char *nl = strpbrk(tbuf, "\r\n");
            if (nl) *nl = '\0';
            if (strcmp(tbuf, "soc-thermal") == 0) {
                snprintf(p, sizeof(p), "%s/%s/temp", th_dir, de->d_name);
                if (read_int64_sysfs(p, &v) == 0) {
                    out->soc_temp_deci_c = (v > 1000LL) ? (int)(v / 100LL) : (int)(v * 10LL);
                    out->soc_temp_valid = 1;
                    found_soc_temp = 1;
                    break;
                }
            } else if (!has_fallback && (strcmp(tbuf, "cpu_therm") == 0 || strcmp(tbuf, "cpu-top") == 0)) {
                snprintf(p, sizeof(p), "%s/%s/temp", th_dir, de->d_name);
                if (read_int64_sysfs(p, &fallback_v) == 0) {
                    has_fallback = 1;
                }
            }
        }
        closedir(td);
        if (!found_soc_temp && has_fallback) {
            out->soc_temp_deci_c = (fallback_v > 1000LL) ? (int)(fallback_v / 100LL) : (int)(fallback_v * 10LL);
            out->soc_temp_valid = 1;
            found_soc_temp = 1;
        }
    }
    if (!found_soc_temp) {
        snprintf(p, sizeof(p), "%s/class/thermal/thermal_zone6/temp", sroot);
        if (read_int64_sysfs(p, &v) == 0) {
            out->soc_temp_deci_c = (v > 1000LL) ? (int)(v / 100LL) : (int)(v * 10LL);
            out->soc_temp_valid = 1;
        }
    }

    return 0;
}

int xring_check_write_power_safe_raw(const char *sys_root,
                                     const char *cmdline_path,
                                     const char *bootconfig_path,
                                     xring_telemetry_raw_t *out_raw) {
    xring_telemetry_raw_t raw;
    if (xring_poll_telemetry_readonly(sys_root, cmdline_path, bootconfig_path, &raw) != 0) {
        if (out_raw) memset(out_raw, 0, sizeof(*out_raw));
        return -1;
    }
    if (out_raw) *out_raw = raw;
    if (!raw.battery_valid) return -1;
    if (raw.battery_pct < 15) return -2;
    return 0;
}

int xring_guarded_slot_switch_hw(const char *sys_root,
                                 const char *cmdline_path,
                                 const char *bootconfig_path,
                                 const char *misc_path,
                                 const char *slot_bootable_dev,
                                 const char *target_slot_suffix,
                                 uint32_t nonce,
                                 xring_telemetry_raw_t *out_raw,
                                 char *err_buf, size_t err_cap) {
    xring_telemetry_raw_t raw;
    int prc = xring_check_write_power_safe_raw(sys_root, cmdline_path, bootconfig_path, &raw);
    if (out_raw) *out_raw = raw;
    if (prc != 0) {
        if (err_buf && err_cap > 0U) {
            if (prc == -2) {
                snprintf(err_buf, err_cap, "blocked: battery %d%% below 15%% minimum for slot commit",
                         raw.battery_pct);
            } else {
                snprintf(err_buf, err_cap, "blocked: battery telemetry unknown for slot commit");
            }
        }
        return (prc == -2) ? -21 : -20;
    }
    return rec_boot_ctrl_switch_slot_hw(misc_path, slot_bootable_dev, sys_root,
                                        target_slot_suffix, nonce, err_buf, err_cap);
}

int xring_guarded_auto_wipe_exec(const char *sys_root,
                                 const char *cmdline_path,
                                 const char *bootconfig_path,
                                 xring_auto_wipe_fn_t wipe_cb,
                                 void *wipe_ctx,
                                 xring_telemetry_raw_t *out_raw) {
    if (!wipe_cb) return -1;
    xring_telemetry_raw_t raw;
    int prc = xring_check_write_power_safe_raw(sys_root, cmdline_path, bootconfig_path, &raw);
    if (out_raw) *out_raw = raw;
    if (prc != 0) {
        return (prc == -2) ? -21 : -20;
    }
    return wipe_cb(wipe_ctx);
}

static void pwr_set_err(char *buf, size_t cap, const char *msg) {
    if (!buf || cap == 0U) return;
    snprintf(buf, cap, "%s", msg ? msg : "");
}

int xring_prepare_reboot_misc(xring_pwr_cmd_t cmd,
                              const char *misc_path,
                              const char *slot_suffix_override,
                              const char *cmdline_path,
                              const char *bootconfig_path,
                              uint32_t nonce,
                              char *err_buf, size_t err_cap) {
    if (cmd <= XRING_PWR_CMD_NONE || cmd > XRING_PWR_CMD_POWEROFF) {
        pwr_set_err(err_buf, err_cap, "invalid power command");
        return -1;
    }
    const char *mpath = (misc_path && misc_path[0]) ? misc_path : REC_MISC_DEFAULT_PATH;

    if (cmd == XRING_PWR_CMD_REBOOT_SYSTEM ||
        cmd == XRING_PWR_CMD_REBOOT_BOOTLOADER ||
        cmd == XRING_PWR_CMD_POWEROFF) {
        if (rec_bcb_clear(mpath) != 0) {
            pwr_set_err(err_buf, err_cap, "failed clearing BCB in misc");
            return -2;
        }
        djbc_block_t tmp_dj;
        if (djbc_consume_oneshot(mpath, &tmp_dj) < 0) {
            pwr_set_err(err_buf, err_cap, "failed clearing DJBC in misc");
            return -3;
        }
        rec_bcb_msg_t ver_bcb;
        rec_bcb_parsed_t ver_parsed;
        memset(&ver_parsed, 0, sizeof(ver_parsed));
        if (rec_bcb_read(mpath, &ver_bcb) != 0 ||
            rec_bcb_parse(&ver_bcb, &ver_parsed) != 0 ||
            ver_parsed.action != REC_BCB_ACTION_NONE ||
            djbc_peek_oneshot(mpath, &tmp_dj) != 0) {
            pwr_set_err(err_buf, err_cap, "misc BCB/DJBC clear readback verification failed");
            return -4;
        }
        pwr_set_err(err_buf, err_cap, "");
        return 0;
    }

    uint32_t dj_mode = (cmd == XRING_PWR_CMD_REBOOT_RECOVERY)
                           ? (uint32_t)DJBC_MODE_RECOVERY
                           : (uint32_t)DJBC_MODE_FASTBOOTD;
    char slot_buf[4] = {0};
    const char *eff_slot = NULL;
    if (slot_suffix_override && slot_suffix_override[0]) {
        if (strcmp(slot_suffix_override, "_a") != 0 && strcmp(slot_suffix_override, "_b") != 0) {
            pwr_set_err(err_buf, err_cap, "invalid slot suffix override for DJBC");
            return -5;
        }
        eff_slot = slot_suffix_override;
    } else if (rec_bcab_read_active_slot(mpath, slot_buf) == 0 &&
               (strcmp(slot_buf, "_a") == 0 || strcmp(slot_buf, "_b") == 0)) {
        eff_slot = slot_buf;
    } else {
        const char *cmdp = (cmdline_path && cmdline_path[0]) ? cmdline_path : "/proc/cmdline";
        const char *bcp  = (bootconfig_path && bootconfig_path[0]) ? bootconfig_path : "/proc/bootconfig";
        stage1_slot_t s1 = stage1_resolve_slot_from_files(cmdp, bcp, slot_buf, NULL);
        if (s1 == STAGE1_SLOT_A || s1 == STAGE1_SLOT_B) {
            eff_slot = slot_buf;
        } else {
            pwr_set_err(err_buf, err_cap, "unable to resolve active slot for DJBC arming");
            return -5;
        }
    }

    if (rec_bcb_clear(mpath) != 0) {
        pwr_set_err(err_buf, err_cap, "failed clearing BCB before arming DJBC");
        return -2;
    }
    if (djbc_write_oneshot_slot(mpath, eff_slot, dj_mode, NULL, nonce, err_buf, err_cap) != 0) {
        if (err_buf && err_cap > 0U && err_buf[0] == '\0') {
            pwr_set_err(err_buf, err_cap, "failed arming DJBC in misc");
        }
        return -6;
    }
    rec_bcb_msg_t ver_bcb;
    rec_bcb_parsed_t ver_parsed;
    djbc_block_t ver_dj;
    memset(&ver_parsed, 0, sizeof(ver_parsed));
    memset(&ver_dj, 0, sizeof(ver_dj));
    if (rec_bcb_read(mpath, &ver_bcb) != 0 ||
        rec_bcb_parse(&ver_bcb, &ver_parsed) != 0 ||
        ver_parsed.action != REC_BCB_ACTION_NONE ||
        djbc_peek_oneshot(mpath, &ver_dj) != 1 ||
        ver_dj.target_mode != dj_mode) {
        pwr_set_err(err_buf, err_cap, "misc BCB/DJBC arm readback verification failed");
        return -7;
    }
    pwr_set_err(err_buf, err_cap, "");
    return 0;
}

int xring_execute_recovery_power_transition(xring_pwr_cmd_t cmd,
                                            const xring_recovery_power_ops_t *ops,
                                            char *err_buf, size_t err_cap) {
    if (cmd <= XRING_PWR_CMD_NONE || cmd > XRING_PWR_CMD_POWEROFF || !ops) {
        pwr_set_err(err_buf, err_cap, "invalid recovery power transition args");
        return -1;
    }
    /* Strictly verify misc BCB/DJBC FIRST before tearing down Wi-Fi, mounts, USB, or display! */
    int mrc = xring_prepare_reboot_misc(cmd, ops->misc_path, ops->slot_suffix,
                                        ops->cmdline_path, ops->bootconfig_path,
                                        ops->nonce, err_buf, err_cap);
    if (mrc != 0) {
        return mrc;
    }
    if (ops->teardown_wifi_cb) ops->teardown_wifi_cb(ops->user_ctx);
    if (ops->unmount_all_cb)   ops->unmount_all_cb(ops->user_ctx);
    if (ops->shutdown_usb_cb)  ops->shutdown_usb_cb(ops->user_ctx);
    if (ops->force_bri0_cb)    ops->force_bri0_cb(ops->user_ctx);
    if (ops->kcall_reboot_cb) {
        ops->kcall_reboot_cb(cmd, ops->user_ctx);
        return 0;
    }
    switch (cmd) {
        case XRING_PWR_CMD_REBOOT_SYSTEM:     xring_reboot_system();     break;
        case XRING_PWR_CMD_REBOOT_BOOTLOADER: xring_reboot_bootloader(); break;
        case XRING_PWR_CMD_REBOOT_RECOVERY:   xring_reboot_system();     break;
        case XRING_PWR_CMD_REBOOT_FASTBOOTD:  xring_reboot_system();     break;
        case XRING_PWR_CMD_POWEROFF:          xring_power_off();         break;
        default: break;
    }
    return 0;
}

void xring_pet_watchdog(int *io_wdt_fd, const char *dev_dir) {
    if (!io_wdt_fd) return;
    if (*io_wdt_fd < 0) {
        const char *ddir = (dev_dir && dev_dir[0]) ? dev_dir : "/dev";
        char p0[256], p1[256];
        snprintf(p0, sizeof(p0), "%s/watchdog0", ddir);
        snprintf(p1, sizeof(p1), "%s/watchdog", ddir);
        *io_wdt_fd = open(p0, O_WRONLY | O_CLOEXEC);
        if (*io_wdt_fd < 0) {
            *io_wdt_fd = open(p1, O_WRONLY | O_CLOEXEC);
        }
    }
    if (*io_wdt_fd >= 0) {
        static const char kKeepAlive = '1';
        ssize_t wr = write(*io_wdt_fd, &kKeepAlive, 1);
        (void)wr;
    }
}

void xring_reboot_system(void) {
    sync();
    (void)syscall(__NR_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                  LINUX_REBOOT_CMD_RESTART, NULL);
}

void xring_reboot_bootloader(void) {
    sync();
    (void)syscall(__NR_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                  LINUX_REBOOT_CMD_RESTART2, "bootloader");
    (void)syscall(__NR_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                  LINUX_REBOOT_CMD_RESTART, NULL);
}

void xring_reboot_recovery(void) {
    sync();
    (void)syscall(__NR_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                  LINUX_REBOOT_CMD_RESTART2, "recovery");
    (void)syscall(__NR_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                  LINUX_REBOOT_CMD_RESTART, NULL);
}

void xring_power_off(void) {
    sync();
    (void)syscall(__NR_reboot, LINUX_REBOOT_MAGIC1, LINUX_REBOOT_MAGIC2,
                  LINUX_REBOOT_CMD_POWER_OFF, NULL);
}

static int write_str_file_trunc(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t len = strlen(val);
    ssize_t wr = write(fd, val, len);
    close(fd);
    return (wr == (ssize_t)len) ? 0 : -1;
}

static int copy_small_cfg_file(const char *src, const char *dst, mode_t mode) {
    int sfd = open(src, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) return -1;
    char buf[2048];
    ssize_t r = read(sfd, buf, sizeof(buf));
    close(sfd);
    if (r < 0) return -2;

    int dfd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (dfd < 0) return -3;
    (void)chmod(dst, mode);
    ssize_t w = (r > 0) ? write(dfd, buf, (size_t)r) : 0;
    close(dfd);
    return (w == r) ? 0 : -4;
}

int xring_parse_multicall_power_args(int argc, char **argv,
                                     xring_pwr_cmd_t *out_cmd,
                                     const char **out_dry_run_root) {
    if (!out_cmd || argc < 1 || !argv || !argv[0]) return -1;
    *out_cmd = XRING_PWR_CMD_NONE;
    if (out_dry_run_root) *out_dry_run_root = NULL;

    const char *slash = strrchr(argv[0], '/');
    const char *prog = slash ? (slash + 1) : argv[0];

    if (strcmp(prog, "reboot") == 0) {
        xring_pwr_cmd_t cmd = XRING_PWR_CMD_REBOOT_SYSTEM;
        int seen_target = 0;
        for (int i = 1; i < argc; ++i) {
            if (strcmp(argv[i], "--dry-run-root") == 0) {
                if (i + 1 >= argc || !argv[i + 1][0]) return -2;
                if (out_dry_run_root) *out_dry_run_root = argv[++i];
                else ++i;
            } else if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--force") == 0) {
                continue;
            } else if (!seen_target && strcmp(argv[i], "system") == 0) {
                cmd = XRING_PWR_CMD_REBOOT_SYSTEM;
                seen_target = 1;
            } else if (!seen_target && strcmp(argv[i], "bootloader") == 0) {
                cmd = XRING_PWR_CMD_REBOOT_BOOTLOADER;
                seen_target = 1;
            } else if (!seen_target && strcmp(argv[i], "recovery") == 0) {
                cmd = XRING_PWR_CMD_REBOOT_RECOVERY;
                seen_target = 1;
            } else if (!seen_target && (strcmp(argv[i], "fastboot") == 0 ||
                                        strcmp(argv[i], "fastbootd") == 0)) {
                cmd = XRING_PWR_CMD_REBOOT_FASTBOOTD;
                seen_target = 1;
            } else {
                return -2;
            }
        }
        *out_cmd = cmd;
        return 0;
    }

    if (strcmp(prog, "poweroff") == 0) {
        for (int i = 1; i < argc; ++i) {
            if (strcmp(argv[i], "--dry-run-root") == 0) {
                if (i + 1 >= argc || !argv[i + 1][0]) return -2;
                if (out_dry_run_root) *out_dry_run_root = argv[++i];
                else ++i;
            } else if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--force") == 0) {
                continue;
            } else {
                return -2;
            }
        }
        *out_cmd = XRING_PWR_CMD_POWEROFF;
        return 0;
    }

    xring_pwr_cmd_t matched = XRING_PWR_CMD_NONE;
    const char *dry_root = NULL;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--dry-run-root") == 0 && i + 1 < argc) {
            dry_root = argv[++i];
        } else if (strcmp(argv[i], "--reboot") == 0) {
            matched = XRING_PWR_CMD_REBOOT_SYSTEM;
        } else if (strcmp(argv[i], "--reboot-bootloader") == 0) {
            matched = XRING_PWR_CMD_REBOOT_BOOTLOADER;
        } else if (strcmp(argv[i], "--reboot-recovery") == 0) {
            matched = XRING_PWR_CMD_REBOOT_RECOVERY;
        } else if (strcmp(argv[i], "--reboot-fastbootd") == 0 ||
                   strcmp(argv[i], "--reboot-fastboot") == 0) {
            matched = XRING_PWR_CMD_REBOOT_FASTBOOTD;
        } else if (strcmp(argv[i], "--poweroff") == 0) {
            matched = XRING_PWR_CMD_POWEROFF;
        }
    }
    if (matched != XRING_PWR_CMD_NONE) {
        *out_cmd = matched;
        if (out_dry_run_root) *out_dry_run_root = dry_root;
    }
    return 0;
}

static int is_wifi_helper_cmdline(const char *buf, size_t n) {
    if (!buf || n == 0U) return 0;
    const char *a0 = buf;
    if (strstr(a0, "wpa_supplicant") != NULL ||
        strstr(a0, "dijun_uart_launcher") != NULL) {
        return 1;
    }
    if (strstr(a0, "hdcd") != NULL) {
        size_t pos = strlen(a0) + 1U;
        while (pos < n) {
            const char *arg = buf + pos;
            if (strcmp(arg, "-t") == 0) return 1;
            pos += strlen(arg) + 1U;
        }
    }
    return 0;
}

static void kill_wifi_helpers_live(void) {
    pid_t self = getpid();
    DIR *d = opendir("/proc");
    if (!d) return;

    pid_t targets[32];
    size_t tcnt = 0U;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && tcnt < 32U) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char *endp = NULL;
        long v = strtol(de->d_name, &endp, 10);
        if (!endp || *endp != '\0' || v <= 1L || (pid_t)v == self) continue;

        char cp[64];
        snprintf(cp, sizeof(cp), "/proc/%ld/cmdline", v);
        int fd = open(cp, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        char buf[256];
        ssize_t n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        if (is_wifi_helper_cmdline(buf, (size_t)n)) {
            targets[tcnt++] = (pid_t)v;
        }
    }
    closedir(d);

    if (tcnt == 0U) return;
    for (size_t i = 0; i < tcnt; ++i) {
        (void)kill(targets[i], SIGTERM);
    }
    struct timespec ts = { 0, 150 * 1000 * 1000L };
    (void)nanosleep(&ts, NULL);
    for (size_t i = 0; i < tcnt; ++i) {
        if (kill(targets[i], 0) == 0) {
            (void)kill(targets[i], SIGKILL);
        }
    }
}

static void bring_wlan0_down_live(void) {
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", "wlan0");
    if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & IFF_UP)) {
        ifr.ifr_flags = (short)(ifr.ifr_flags & ~IFF_UP);
        (void)ioctl(s, SIOCSIFFLAGS, &ifr);
    }
    close(s);
}

static int teardown_wifi_for_power_cmd(const char *pfx, int is_dry) {
    char wmt_p[512];
    snprintf(wmt_p, sizeof(wmt_p), "%s/dev/wmtWifi", pfx);
    if (is_dry) {
        if (access(wmt_p, W_OK) == 0) {
            return write_str_file_trunc(wmt_p, "0") == 0 ? 1 : 0;
        }
        return 0;
    }

    int had_wifi = (access("/sys/class/net/wlan0", F_OK) == 0 ||
                    access(wmt_p, F_OK) == 0) ? 1 : 0;
    if (!had_wifi) return 0;

    kill_wifi_helpers_live();
    bring_wlan0_down_live();
    int wfd = open(wmt_p, O_WRONLY | O_CLOEXEC);
    if (wfd >= 0) {
        ssize_t wr = write(wfd, "0", 1);
        (void)wr;
        close(wfd);
        /* Give MT6639 conninfra/PCIe a clean shutdown window before kernel_restart(). */
        struct timespec ts = { 0, 250 * 1000 * 1000L };
        (void)nanosleep(&ts, NULL);
    }
    return 1;
}

static int is_live_root_prefix(const char *p) {
    if (!p || p[0] != '/') return 0;
    const char *s = p;
    while (*s) {
        while (*s == '/') ++s;
        if (!*s) return 1;
        if (s[0] == '.' && (s[1] == '\0' || s[1] == '/')) {
            ++s;
            continue;
        }
        if (s[0] == '.' && s[1] == '.' && (s[2] == '\0' || s[2] == '/')) {
            s += 2;
            continue;
        }
        return 0;
    }
    return 1;
}

int xring_ignore_power_transition_signals(void) {
    static const int kPowerSigs[] = {
        SIGHUP, SIGINT, SIGQUIT, SIGPIPE,
        SIGTERM, SIGTSTP, SIGTTIN, SIGTTOU
    };
    int rc = 0;
    for (size_t i = 0U; i < sizeof(kPowerSigs) / sizeof(kPowerSigs[0]); ++i) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_IGN;
        sigemptyset(&sa.sa_mask);
        if (sigaction(kPowerSigs[i], &sa, NULL) != 0) {
            rc = -1;
        }
    }
    return rc;
}

int xring_execute_multicall_power_ex(xring_pwr_cmd_t cmd,
                                     const xring_multicall_power_opts_t *opts) {
    if (cmd <= XRING_PWR_CMD_NONE || cmd > XRING_PWR_CMD_POWEROFF || !opts) return -1;

    const int is_dry = opts->dry_run ? 1 : 0;
    const char *pfx = (opts->root_prefix && opts->root_prefix[0]) ? opts->root_prefix : "";
    if (is_dry ? (!pfx[0] || is_live_root_prefix(pfx)) : (pfx[0] != '\0')) return -1;

    char misc_p[512], bri_p[512], udc_p[512], state_p[512];
    int n_misc = (opts->misc_path_override && opts->misc_path_override[0])
                     ? snprintf(misc_p, sizeof(misc_p), "%s", opts->misc_path_override)
                     : snprintf(misc_p, sizeof(misc_p), "%s/dev/block/by-name/misc", pfx);
    int n_bri  = snprintf(bri_p,  sizeof(bri_p),  "%s/sys/class/backlight/panel0-backlight/brightness", pfx);
    int n_udc  = snprintf(udc_p,  sizeof(udc_p),  "%s/config/usb_gadget/g1/UDC", pfx);
    int n_st   = snprintf(state_p, sizeof(state_p), "%s/dry_run_power.state", pfx);
    if (n_misc < 0 || (size_t)n_misc >= sizeof(misc_p) ||
        n_bri  < 0 || (size_t)n_bri  >= sizeof(bri_p)  ||
        n_udc  < 0 || (size_t)n_udc  >= sizeof(udc_p)  ||
        n_st   < 0 || (size_t)n_st   >= sizeof(state_p)) {
        return -1;
    }

    const char *mode_name = "system";
    const char *kcall_name = "xring_reboot_system";
    switch (cmd) {
        case XRING_PWR_CMD_REBOOT_SYSTEM:
            mode_name = "system";
            kcall_name = "xring_reboot_system";
            break;
        case XRING_PWR_CMD_REBOOT_BOOTLOADER:
            mode_name = "bootloader";
            kcall_name = "xring_reboot_bootloader";
            break;
        case XRING_PWR_CMD_REBOOT_RECOVERY:
            mode_name = "recovery";
            kcall_name = "xring_reboot_system";
            break;
        case XRING_PWR_CMD_REBOOT_FASTBOOTD:
            mode_name = "fastbootd";
            kcall_name = "xring_reboot_system";
            break;
        case XRING_PWR_CMD_POWEROFF:
            mode_name = "poweroff";
            kcall_name = "xring_power_off";
            break;
        default:
            return -1;
    }

    const int shield_sigs = (!is_dry || opts->ignore_signals) ? 1 : 0;

    /* Unified dry-run & live gate: prepare & verify misc BCB/DJBC BEFORE shielding signals,
     * detaching session, killing Wi-Fi, unmounting /data, or dropping backlight/UDC! */
    int bcb_rc = xring_prepare_reboot_misc(cmd, misc_p, NULL, NULL, NULL, 0U, NULL, 0U);
    if (bcb_rc != 0) {
        if (is_dry) {
            int sfd = open(state_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (sfd >= 0) {
                char line[256];
                int n = snprintf(line, sizeof(line),
                                 "target=%s\nkernel_call=%s\nbcb_rc=%d\nbri_rc=-1\nudc_rc=-1\nwifi_teardown=0\nunmount_data=0\nsig_shield=0\naborted=1\n",
                                 mode_name, kcall_name, bcb_rc);
                if (n > 0) {
                    size_t wn = ((size_t)n < sizeof(line)) ? (size_t)n : (sizeof(line) - 1U);
                    ssize_t wr = write(sfd, line, wn);
                    (void)wr;
                }
                close(sfd);
            }
        }
        return -3;
    }

    static const char *const kMountPoints[] = {
        "/data", "/mnt/otg", "/mnt/persist", "/metadata",
        "/mnt/sys_prod", "/mnt/vendor", "/mnt/system"
    };

    if (shield_sigs) {
        /* Ignore SIGHUP/SIGINT/SIGQUIT/SIGPIPE/SIGTERM/SIGTSTP/SIGTTIN/SIGTTOU
         * BEFORE wireless hdcd -t teardown or UDC unbind so `hdc shell '/bin/reboot'`
         * session teardown or TTY hangup NEVER kills or stops this process before
         * `__NR_reboot` reaches the kernel! */
        (void)xring_ignore_power_transition_signals();
    }
    if (!is_dry) {
        /* Detach from caller's session/process group when not already a group leader
         * so parent shell/PTY teardown cannot disrupt the final kernel reboot. */
        (void)setsid();
    }

    if (opts->before_wifi_teardown_cb) {
        opts->before_wifi_teardown_cb(pfx, opts->user_ctx);
    }

    int wifi_td = teardown_wifi_for_power_cmd(pfx, is_dry);

    if (!is_dry) {
        sync();
        for (size_t i = 0; i < sizeof(kMountPoints) / sizeof(kMountPoints[0]); ++i) {
            if (umount2(kMountPoints[i], 0) != 0) {
                (void)umount2(kMountPoints[i], MNT_DETACH);
            }
        }
        sync();
    }

    int bri_rc = write_str_file_trunc(bri_p, "0\n");
    int udc_rc = write_str_file_trunc(udc_p, "\n");
    if (opts->after_udc_unbind_cb) {
        opts->after_udc_unbind_cb(udc_p, udc_rc, opts->user_ctx);
    }

    if (is_dry) {
        int sfd = open(state_p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (sfd >= 0) {
            char line[256];
            int n = snprintf(line, sizeof(line),
                             "target=%s\nkernel_call=%s\nbcb_rc=%d\nbri_rc=%d\nudc_rc=%d\nwifi_teardown=%d\nunmount_data=1\nsig_shield=%d\naborted=0\n",
                             mode_name, kcall_name, bcb_rc, bri_rc, udc_rc, wifi_td, shield_sigs);
            if (n > 0) {
                size_t wn = ((size_t)n < sizeof(line)) ? (size_t)n : (sizeof(line) - 1U);
                ssize_t wr = write(sfd, line, wn);
                (void)wr;
            }
            close(sfd);
        }
        if (opts->before_kcall_cb) {
            opts->before_kcall_cb(cmd, kcall_name, opts->user_ctx);
        }
        return (bcb_rc == 0 && bri_rc == 0 && udc_rc == 0) ? 0 : -3;
    }

    /* No duplicate post-UDC sync(): misc BCB/DJBC was already synced and verified before
     * UDC unbind, and xring_reboot_*()/xring_power_off() invoke final sync() before __NR_reboot. */
    if (opts->before_kcall_cb) {
        opts->before_kcall_cb(cmd, kcall_name, opts->user_ctx);
    }
    switch (cmd) {
        case XRING_PWR_CMD_REBOOT_SYSTEM:     xring_reboot_system();     break;
        case XRING_PWR_CMD_REBOOT_BOOTLOADER: xring_reboot_bootloader(); break;
        case XRING_PWR_CMD_REBOOT_RECOVERY:   xring_reboot_system();     break;
        case XRING_PWR_CMD_REBOOT_FASTBOOTD:  xring_reboot_system();     break;
        case XRING_PWR_CMD_POWEROFF:          xring_power_off();       break;
        default: break;
    }
    return 0;
}

int xring_execute_multicall_power(xring_pwr_cmd_t cmd,
                                  const char *dry_run_root) {
    const int is_dry = (dry_run_root && dry_run_root[0]) ? 1 : 0;
    xring_multicall_power_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.root_prefix = is_dry ? dry_run_root : "";
    opts.dry_run = is_dry;
    opts.ignore_signals = is_dry ? 0 : 1;
    return xring_execute_multicall_power_ex(cmd, &opts);
}

int xring_probe_userdata_configs_ro(const char *userdata_blk,
                                    const char *data_mnt_dir,
                                    const char *cache_dir,
                                    xring_mount_fn_t mount_hook,
                                    xring_umount2_fn_t umount_hook,
                                    void *hook_ctx,
                                    int *out_probed_ok) {
    if (out_probed_ok) *out_probed_ok = 0;
    if (!userdata_blk || !data_mnt_dir || !cache_dir) return -1;

    (void)mkdir(cache_dir, 0755);
    (void)chmod(cache_dir, 0755);

    static const struct {
        const char *name;
        mode_t mode;
    } kCfgFiles[] = {
        { "recovery_pin.hash",     0600U },
        { "sensor_als_prox.state", 0644U },
        { "selinux_phase.conf",    0644U },
        { "disable_enforcing",     0644U }
    };

    for (size_t i = 0; i < sizeof(kCfgFiles) / sizeof(kCfgFiles[0]); ++i) {
        char cp[512];
        snprintf(cp, sizeof(cp), "%s/%s", cache_dir, kCfgFiles[i].name);
        (void)unlink(cp);
    }

    if (access(userdata_blk, R_OK) != 0) {
        return -2;
    }
    (void)mkdir(data_mnt_dir, 0755);

    const unsigned long ro_flags = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOATIME;
    int mrc = -1;
    if (mount_hook) {
        mrc = mount_hook(userdata_blk, data_mnt_dir, "f2fs", ro_flags, "norecovery", hook_ctx);
        if (mrc != 0) {
            mrc = mount_hook(userdata_blk, data_mnt_dir, "f2fs", ro_flags, "", hook_ctx);
        }
    } else {
        mrc = mount(userdata_blk, data_mnt_dir, "f2fs", ro_flags, "norecovery");
        if (mrc != 0) {
            mrc = mount(userdata_blk, data_mnt_dir, "f2fs", ro_flags, "");
        }
    }
    if (mrc != 0) {
        return -3;
    }

    for (size_t i = 0; i < sizeof(kCfgFiles) / sizeof(kCfgFiles[0]); ++i) {
        char src[512], dst[512];
        snprintf(src, sizeof(src), "%s/vendor/dijun/%s", data_mnt_dir, kCfgFiles[i].name);
        snprintf(dst, sizeof(dst), "%s/%s", cache_dir, kCfgFiles[i].name);
        (void)copy_small_cfg_file(src, dst, kCfgFiles[i].mode);
    }

    int urc = 0;
    if (umount_hook) {
        urc = umount_hook(data_mnt_dir, 0, hook_ctx);
        if (urc != 0) {
            (void)umount_hook(data_mnt_dir, MNT_DETACH, hook_ctx);
        }
    } else {
        urc = umount2(data_mnt_dir, 0);
        if (urc != 0) {
            (void)umount2(data_mnt_dir, MNT_DETACH);
        }
    }

    if (out_probed_ok) *out_probed_ok = 1;
    return 0;
}
