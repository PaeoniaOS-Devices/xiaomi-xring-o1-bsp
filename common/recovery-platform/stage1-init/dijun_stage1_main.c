/* SPDX-License-Identifier: Apache-2.0
 * dijun_stage1_main.c - Dual-slot (_a/_b) Entrypoint for `init_boot` `/init`
 *
 * Architectural Guarantee:
 *   1. Uses isolated `/stage1_dev` tmpfs (`0755`) so rootfs `/dev` & `/dev/kmsg`
 *      remain 100% clean for `hmos-probe` and stock `/system/bin/init`.
 *   2. Synthesizes `/stage1_dev/input/event*` & loads 20-module UFS + Clock (xr-clk) +
 *      `dijun_wdt_pm_guard` closure, then calls `rec_populate_block_by_name("/sys/class/block", "/stage1_dev",
 *      "/stage1_dev/block/by-name")` BEFORE reading `misc` & `recovery_<slot>`!
 */
#define _GNU_SOURCE
#include "xring_platform.h"
#include "xring_stage1_router.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define STAGE1_PRIV_DEV  "/stage1_dev"

static void kmsg_log(const char *dev_dir, const char *msg) {
    char kp[128];
    snprintf(kp, sizeof(kp), "%s/kmsg", (dev_dir && dev_dir[0]) ? dev_dir : "/dev");
    int fd = open(kp, O_WRONLY | O_CLOEXEC);
    if (fd < 0) fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    char line[256];
    int n = snprintf(line, sizeof(line), "<6>dijun-stage1-init: %s\n", msg);
    if (n > 0 && (size_t)n < sizeof(line)) {
        ssize_t wr = write(fd, line, (size_t)n);
        (void)wr;
    }
    close(fd);
}

static int poll_volumeup_500ms(const char *input_dir) {
    for (int tick = 0; tick < 25; ++tick) {
        DIR *d = opendir(input_dir);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strncmp(de->d_name, "event", 5) != 0) continue;
                char p[256];
                snprintf(p, sizeof(p), "%s/%s", input_dir, de->d_name);
                int fd = open(p, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
                if (fd < 0) continue;
                unsigned char keystate[KEY_MAX / 8 + 1];
                memset(keystate, 0, sizeof(keystate));
                if (ioctl(fd, EVIOCGKEY(sizeof(keystate)), keystate) >= 0) {
                    unsigned int byte_idx = KEY_VOLUMEUP / 8U;
                    unsigned int bit_idx  = KEY_VOLUMEUP % 8U;
                    if ((keystate[byte_idx] >> bit_idx) & 1U) {
                        close(fd);
                        closedir(d);
                        return 1;
                    }
                }
                close(fd);
            }
            closedir(d);
        }
        struct timespec ts = { 0, 20 * 1000 * 1000L }; /* 25 * 20ms = 500ms */
        nanosleep(&ts, NULL);
    }
    return 0;
}

static int wait_for_ufs_by_name(const char *dev_dir, const char *by_name_dir, int *io_wdt_fd) {
    char misc_p[256];
    snprintf(misc_p, sizeof(misc_p), "%s/misc", by_name_dir);
    for (int attempt = 0; attempt < 50; ++attempt) {
        xring_pet_watchdog(io_wdt_fd, dev_dir);
        int cnt = rec_populate_block_by_name("/sys/class/block", dev_dir, by_name_dir);
        if (cnt > 0 && access(misc_p, R_OK) == 0) {
            return cnt;
        }
        struct timespec ts = { 0, 50 * 1000 * 1000L }; /* up to 2.5s */
        nanosleep(&ts, NULL);
    }
    return 0;
}

static void hold_watchdog_forever(const char *dev_dir, const char *reason) {
    kmsg_log(dev_dir, reason);
    int wfd = -1;
    for (;;) {
        xring_pet_watchdog(&wfd, dev_dir);
        sleep(2);
    }
}

int main(int argc, char **argv, char **envp) {
    if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
        printf("dijun-stage1-init 1.0.0-uniohos (UFS by-name linker + BCB/DJBC 4-way router)\n");
        return 0;
    }
    if (getpid() != 1) {
        printf("dijun-stage1-init: non-PID1 invocation, exiting cleanly.\n");
        return 0;
    }

    umask(0022);
    (void)mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
    (void)mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);

    /* Full Linux XBC_DATA_MAX (32 KiB) + bootloader comment tail in .bss (zero stack pressure) */
    static char cmdline[STAGE1_CMDLINE_BUF_CAP];
    static char bootconfig[STAGE1_BOOTCONFIG_BUF_CAP];
    int cl_truncated = 0;
    int bc_truncated = 0;
    (void)stage1_read_proc_text("/proc/cmdline", cmdline, sizeof(cmdline), NULL, &cl_truncated);
    (void)stage1_read_proc_text("/proc/bootconfig", bootconfig, sizeof(bootconfig), NULL, &bc_truncated);
    if (bc_truncated) {
        /* Trim partial trailing line so slot parsing never inspects a half-cut token */
        stage1_trim_truncated_bootconfig(bootconfig);
    }
    const char *route_cmdline = cl_truncated ? "" : cmdline;

    char slot_suffix[4] = "_b";
    int slot_fallback_warn = 0;
    stage1_slot_t slot = stage1_resolve_slot_suffix(route_cmdline, bootconfig,
                                                    slot_suffix, &slot_fallback_warn);

    /* Bug-Hunt & /lib/modules cnt==1 contract:
     * When vendor_boot `/dijun-compat-v1/hmos-probe` is present on EITHER Slot A or Slot B,
     * hand off immediately with ZERO preloaded .ko modules (including on
     * `fastboot reboot recovery` / `bootmode=recovery` / `force_normal_boot=0`)!
     * `hmos-probe` carries the full 147-module UFS+clock+reset+regulator closure,
     * resolves `<part><slot_suffix>` dynamically, and pivots straight into
     * `UniOHOS Recovery` without poisoning `g_acml_loaded == 23`. */
    int has_hmos_probe = (access("/dijun-compat-v1/hmos-probe", X_OK) == 0);
    if ((slot == STAGE1_SLOT_A || slot == STAGE1_SLOT_B) && has_hmos_probe) {
        if (slot_fallback_warn) {
            if (access("/dev/kmsg", W_OK) == 0) {
                kmsg_log("/dev", "WARN: missing/invalid androidboot.slot_suffix, safe fallback to _b");
            } else {
                (void)mkdir(STAGE1_PRIV_DEV, 0755);
                if (mount("tmpfs", STAGE1_PRIV_DEV, "tmpfs", MS_NOSUID, "size=4M,mode=0755") == 0) {
                    (void)xring_populate_sysfs_dev_nodes("/sys", STAGE1_PRIV_DEV);
                    kmsg_log(STAGE1_PRIV_DEV, "WARN: missing/invalid androidboot.slot_suffix, safe fallback to _b");
                    (void)umount2(STAGE1_PRIV_DEV, MNT_DETACH);
                }
            }
        }
        (void)umount2("/sys", MNT_DETACH);
        (void)umount2("/proc", MNT_DETACH);
        char *hargv[] = { "/dijun-compat-v1/hmos-probe", NULL };
        execve("/dijun-compat-v1/hmos-probe", hargv, envp);
    }

    /* Mount private /stage1_dev tmpfs (root /dev stays untouched for hmos-probe!) */
    (void)mkdir(STAGE1_PRIV_DEV, 0755);
    (void)chmod(STAGE1_PRIV_DEV, 0755);
    (void)mount("tmpfs", STAGE1_PRIV_DEV, "tmpfs", MS_NOSUID, "size=16M,mode=0755");
    (void)xring_populate_sysfs_dev_nodes("/sys", STAGE1_PRIV_DEV);

    if (slot == STAGE1_SLOT_UNKNOWN) {
        hold_watchdog_forever(STAGE1_PRIV_DEV, "FAIL_CLOSED: conflicting cmdline/bootconfig slot_suffix");
    }
    if (slot_fallback_warn) {
        kmsg_log(STAGE1_PRIV_DEV, "WARN: missing/invalid androidboot.slot_suffix, safe fallback to _b");
    }

    /* Load 20-module UFS + Clock (xr-clk) + Watchdog PM Guard closure from isolated /stage1_modules */
    uint32_t kmods_loaded = 0;
    (void)xring_load_stage1_ufs_wdt_modules("/stage1_modules", "/proc/bootconfig", &kmods_loaded);
    (void)xring_populate_sysfs_dev_nodes("/sys", STAGE1_PRIV_DEV);

    int wdt_fd = -1;
    xring_pet_watchdog(&wdt_fd, STAGE1_PRIV_DEV);

    /* Populate `/stage1_dev/block/by-name/{misc,recovery_<slot>,...}` from `/sys/class/block` */
    (void)wait_for_ufs_by_name(STAGE1_PRIV_DEV, STAGE1_PRIV_DEV "/block/by-name", &wdt_fd);

    int volup = poll_volumeup_500ms(STAGE1_PRIV_DEV "/input");
    xring_pet_watchdog(&wdt_fd, STAGE1_PRIV_DEV);

    int has_rec_bin = (access("/sbin/dijun-recovery", X_OK) == 0) ? 1 : 0;
    if (cl_truncated) {
        kmsg_log(STAGE1_PRIV_DEV, "WARN: /proc/cmdline truncated, ignoring cmdline routing flags");
    }
    if (bc_truncated) {
        /* Fail-closed: never infer missing force_normal_boot="1" or trust pre-cut
         * bootconfig charger/recovery flags when trailing overrides may be truncated. */
        kmsg_log(STAGE1_PRIV_DEV, "WARN: /proc/bootconfig truncated, disabling bootconfig routing and implicit recovery");
    }
    stage1_route_plan_t plan;
    int route_rc = stage1_decide_route_full(STAGE1_PRIV_DEV "/block/by-name/misc",
                                            volup, route_cmdline, bootconfig,
                                            has_rec_bin, bc_truncated, &plan);
    kmsg_log(STAGE1_PRIV_DEV, plan.reason);
    if (route_rc != 0 || plan.route == STAGE1_ROUTE_FAIL_CLOSED_HOLD) {
        hold_watchdog_forever(STAGE1_PRIV_DEV,
                              plan.reason[0] ? plan.reason : "FAIL_CLOSED: stage1 route decision hold");
    }

    if (plan.route == STAGE1_ROUTE_RECOVERY_UI ||
        plan.route == STAGE1_ROUTE_RECOVERY_AUTO_OTA ||
        plan.route == STAGE1_ROUTE_FASTBOOTD ||
        plan.route == STAGE1_ROUTE_RECOVERY_WIPE_DATA ||
        plan.route == STAGE1_ROUTE_CHARGER_UI) {
        (void)mkdir("/newroot_rec", 0755);
        (void)chmod("/newroot_rec", 0755);
        (void)mount("tmpfs", "/newroot_rec", "tmpfs", 0, "size=256M,mode=0755");

        char rec_part[32] = "recovery_b";
        char rec_dev[160];
        if (stage1_format_slot_partition("recovery", plan.slot_suffix,
                                         rec_part, sizeof(rec_part)) != 0) {
            snprintf(rec_part, sizeof(rec_part), "recovery_b");
        }
        snprintf(rec_dev, sizeof(rec_dev), STAGE1_PRIV_DEV "/block/by-name/%s", rec_part);

        char err[128] = "";
        (void)stage1_prepare_recovery_or_fallback(
            rec_dev,
            "/newroot_rec", &plan, err, sizeof(err));

        if (plan.route != STAGE1_ROUTE_HMOS_MAIN) {
            if (wdt_fd >= 0) { close(wdt_fd); wdt_fd = -1; }
            (void)umount2(STAGE1_PRIV_DEV, MNT_DETACH);
            (void)mkdir("/newroot_rec/proc", 0755);
            (void)mkdir("/newroot_rec/sys", 0755);
            (void)mount("/proc", "/newroot_rec/proc", NULL, MS_MOVE, NULL);
            (void)mount("/sys",  "/newroot_rec/sys",  NULL, MS_MOVE, NULL);
            if (chdir("/newroot_rec") == 0 &&
                mount("/newroot_rec", "/", NULL, MS_MOVE, NULL) == 0 &&
                chroot(".") == 0 && chdir("/") == 0) {
                if (plan.route == STAGE1_ROUTE_CHARGER_UI) {
                    char *chg_argv[] = { "/sbin/dijun-recovery", "--mode=charger", NULL };
                    execve("/sbin/dijun-recovery", chg_argv, envp);
                    char *alt_chg[] = { "/init", "--mode=charger", NULL };
                    execve("/init", alt_chg, envp);
                } else {
                    char *rec_argv[] = { "/init", NULL };
                    execve("/init", rec_argv, envp);
                }
            }
            kmsg_log("/dev", "recovery execve failed, falling back to HarmonyOS main");
        } else {
            (void)umount2("/newroot_rec", MNT_DETACH);
        }
    }

    /* Clean handoff to HarmonyOS NEXT 7.0 Stage-2 (`hmos-probe`) */
    if (wdt_fd >= 0) { close(wdt_fd); wdt_fd = -1; }
    (void)umount2(STAGE1_PRIV_DEV, MNT_DETACH);
    (void)umount2("/sys", MNT_DETACH);
    (void)umount2("/proc", MNT_DETACH);

    static const char *const kHmosEntries[] = {
        "/dijun-compat-v1/hmos-probe",
        "/init.hmos.stage2",
        "/bin/init"
    };
    for (size_t i = 0; i < sizeof(kHmosEntries) / sizeof(kHmosEntries[0]); ++i) {
        if (access(kHmosEntries[i], X_OK) == 0) {
            char *hargv[] = { (char *)kHmosEntries[i], NULL };
            execve(kHmosEntries[i], hargv, envp);
        }
    }
    if (slot == STAGE1_SLOT_A) {
        /* Optional fallback when running on stock Android _a without hmos-probe */
        char *stock_argv[] = { "/system/bin/init", "first_stage", NULL };
        execve("/system/bin/init", stock_argv, envp);
        char *stock_alt[] = { "/init.stock", NULL };
        execve("/init.stock", stock_alt, envp);
    }

    hold_watchdog_forever("/dev", "FATAL: no stage2 entry found, holding watchdog");
    return 0;
}
