/* SPDX-License-Identifier: Apache-2.0
 * xring_kmod_loader.c - Bounded-Timeout Topological Kernel Module Loader &
 * On-Demand Type-C OTG Flash Drive Mounter for Xiaomi 15S Pro (`dijun`).
 *
 * Critical Hardware Contracts Enforced:
 *   1. `hwid.ko` receives numeric `project=0x...` from `/proc/bootconfig`
 *      (`androidboot.hwproject`), NEVER string `project=O1_dijun`.
 *   2. Skips modules already present in `/sys/module/<norm>`, and NEVER aborts
 *      remaining closure if an earlier module returns `EEXIST`!
 *   3. `kmod_protect.ko` and USB-dropping PD re-enumeration `.ko`s are strictly
 *      blocked; `xring-xhci-hcd.ko` is deferred until the user explicitly enters OTG!
 */
#define _GNU_SOURCE
#include "xring_platform.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void extract_bc_key(const char *text, const char *key,
                           char *out, size_t cap, const char *fallback) {
    snprintf(out, cap, "%s", fallback);
    if (!text || !key) return;
    size_t klen = strlen(key);
    const char *p = text;
    while ((p = strstr(p, key)) != NULL) {
        if (p > text && (isalnum((unsigned char)p[-1]) || p[-1] == '_' || p[-1] == '.')) {
            p += klen;
            continue;
        }
        const char *q = p + klen;
        while (*q == ' ' || *q == '\t') q++;
        if (*q != '=') {
            p += klen;
            continue;
        }
        q++;
        while (*q == ' ' || *q == '\t') q++;
        char quote = 0;
        if (*q == '"' || *q == '\'') quote = *q++;
        size_t i = 0;
        while (*q && i + 1U < cap) {
            if (quote) {
                if (*q == quote) break;
            } else {
                if (*q == '\n' || *q == '\r' || *q == ';' || *q == ' ' || *q == '\t') break;
            }
            out[i++] = *q++;
        }
        if (i > 0) {
            out[i] = '\0';
            return;
        }
        break;
    }
}

static int is_uint_token(const char *s) {
    if (!s || !s[0]) return 0;
    const char *p = s;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
        if (!*p) return 0;
        while (*p) {
            if (!isxdigit((unsigned char)*p)) return 0;
            p++;
        }
        return 1;
    }
    while (*p) {
        if (!isdigit((unsigned char)*p)) return 0;
        p++;
    }
    return 1;
}

int xring_parse_hwid_bootconfig(const char *bootconfig_text,
                                char *out_params, size_t out_cap) {
    if (!out_params || out_cap < 64U) return -1;
    char hwid_val[32], proj[32], hwver[32], prod[32];
    extract_bc_key(bootconfig_text, "androidboot.hwid_value", hwid_val, sizeof(hwid_val), "0x90000");
    extract_bc_key(bootconfig_text, "androidboot.hwproject", proj, sizeof(proj), "0x1");
    extract_bc_key(bootconfig_text, "androidboot.hwversion", hwver, sizeof(hwver), "1.9.0");
    extract_bc_key(bootconfig_text, "androidboot.hwproductname", prod, sizeof(prod), "dijun");

    if (!is_uint_token(hwid_val)) snprintf(hwid_val, sizeof(hwid_val), "0x90000");
    if (!is_uint_token(proj))     snprintf(proj, sizeof(proj), "0x1");

    int n = snprintf(out_params, out_cap,
                     "hwid_value=%s project=%s hwversion=%s project_name=%s",
                     hwid_val, proj, hwver, prod);
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

static void read_bootconfig_file(const char *path, char *buf, size_t cap) {
    if (!buf || cap == 0) return;
    buf[0] = '\0';
    const char *p = (path && path[0]) ? path : "/proc/bootconfig";
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    ssize_t r = read(fd, buf, cap - 1U);
    close(fd);
    if (r > 0) buf[r] = '\0';
}

static void configure_firmware_search_path(void) {
    int fd = open("/sys/module/firmware_class/parameters/path", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        static const char kFw[] = "/lib/firmware";
        ssize_t wr = write(fd, kFw, sizeof(kFw) - 1U);
        (void)wr;
        close(fd);
    }
}

static int is_module_forbidden_at_boot(const char *ko_base) {
    static const char *const kBlocked[] = {
        "kmod_protect.ko",
        "xring-xhci-hcd.ko"
    };
    for (size_t i = 0; i < sizeof(kBlocked) / sizeof(kBlocked[0]); ++i) {
        if (strcmp(ko_base, kBlocked[i]) == 0) return 1;
    }
    return 0;
}

static int is_module_already_loaded(const char *ko_base) {
    char mod_name[128];
    snprintf(mod_name, sizeof(mod_name), "%s", ko_base);
    char *dot = strstr(mod_name, ".ko");
    if (dot) *dot = '\0';
    for (char *p = mod_name; *p; ++p) {
        if (*p == '-') *p = '_';
    }
    char sys_p[256];
    snprintf(sys_p, sizeof(sys_p), "/sys/module/%s", mod_name);
    struct stat st;
    return (stat(sys_p, &st) == 0 && S_ISDIR(st.st_mode)) ? 1 : 0;
}

static void kmod_diag_log(const char *ko_base, int rc, int err) {
    char msg[256];
    int n = snprintf(msg, sizeof(msg), "[kmod] fail %s rc=%d errno=%d\n", ko_base, rc, err);
    if (n <= 0) return;
    int lfd = open("/tmp/recovery.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (lfd >= 0) {
        ssize_t wr = write(lfd, msg, (size_t)n);
        (void)wr;
        close(lfd);
    }
    int kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (kfd >= 0) {
        char kl[300];
        int kn = snprintf(kl, sizeof(kl), "<4>paeoniaos-recovery: %s", msg);
        if (kn > 0) {
            ssize_t wr = write(kfd, kl, (size_t)kn);
            (void)wr;
        }
        close(kfd);
    }
}

int xring_kmod_format_kmsg_progress(const char *phase_tag, uint32_t idx,
                                    uint32_t total, const char *ko_base,
                                    char *out_buf, size_t out_cap) {
    if (!phase_tag || !phase_tag[0] || total == 0U || idx == 0U ||
        !ko_base || !ko_base[0] || !out_buf || out_cap < 16U) {
        return -1;
    }
    int n = snprintf(out_buf, out_cap, "<6>[%s %u/%u] %s\n",
                     phase_tag, idx, total, ko_base);
    if (n <= 0 || (size_t)n >= out_cap) return -1;
    return n;
}

static void kmod_kmsg_progress(int kmsg_fd, const char *phase_tag,
                               uint32_t idx, uint32_t total, const char *ko_base) {
    if (kmsg_fd < 0) return;
    char kline[192];
    int kn = xring_kmod_format_kmsg_progress(phase_tag, idx, total, ko_base,
                                             kline, sizeof(kline));
    if (kn > 0) {
        ssize_t wr = write(kmsg_fd, kline, (size_t)kn);
        (void)wr;
    }
}

static int load_ko_bounded_kmsg(const char *ko_path, const char *params, uint32_t timeout_ms,
                                int kmsg_fd, const char *phase_tag,
                                uint32_t ord_idx, uint32_t ord_total) {
    struct stat st;
    if (!ko_path || lstat(ko_path, &st) != 0 || !S_ISREG(st.st_mode)) return -ENOENT;

    const char *slash = strrchr(ko_path, '/');
    const char *base = slash ? (slash + 1) : ko_path;
    if (is_module_already_loaded(base)) {
        return 0;
    }

    kmod_kmsg_progress(kmsg_fd, phase_tag, ord_idx, ord_total, base);

    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        int fd = open(ko_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) _exit(126);
#ifdef __NR_finit_module
        long rc = syscall(__NR_finit_module, fd, params ? params : "", 0);
        int err = errno;
        close(fd);
        if (rc == 0 || err == EEXIST) _exit(0);
        _exit((err > 0 && err < 125) ? err : 1);
#else
        (void)params;
        close(fd);
        _exit(0);
#endif
    }

    uint32_t waited_ms = 0;
    while (waited_ms < timeout_ms) {
        int wstatus = 0;
        pid_t w = waitpid(pid, &wstatus, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(wstatus)) {
                int code = WEXITSTATUS(wstatus);
                return (code == 0) ? 0 : -code;
            }
            return -EIO;
        }
        struct timespec ts = { 0, 5 * 1000 * 1000L }; /* 5 ms poll */
        nanosleep(&ts, NULL);
        waited_ms += 5U;
    }

    (void)kill(pid, SIGKILL);
    /* NEVER call blocking waitpid(pid, NULL, 0) here: a module stuck in uninterruptible
     * kernel D-state ignores SIGKILL, which would freeze PID 1 until hardware WDT resets! */
    for (int r = 0; r < 4; ++r) {
        if (waitpid(pid, NULL, WNOHANG) == pid) break;
        struct timespec ts = { 0, 5 * 1000 * 1000L };
        nanosleep(&ts, NULL);
    }
    return -ETIMEDOUT;
}

static int load_ko_bounded(const char *ko_path, const char *params, uint32_t timeout_ms) {
    return load_ko_bounded_kmsg(ko_path, params, timeout_ms, -1, NULL, 0U, 0U);
}

static int resolve_and_load_ko_kmsg(const char *mod_root, const char *ko_base,
                                    const char *hwid_params, int kmsg_fd,
                                    const char *phase_tag, uint32_t ord_idx, uint32_t ord_total) {
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", mod_root, ko_base);
    const char *params = (strcmp(ko_base, "hwid.ko") == 0) ? hwid_params : "";
    return load_ko_bounded_kmsg(p, params, 2500U, kmsg_fd, phase_tag, ord_idx, ord_total);
}

static int resolve_and_load_ko(const char *mod_root, const char *ko_base, const char *hwid_params) {
    return resolve_and_load_ko_kmsg(mod_root, ko_base, hwid_params, -1, NULL, 0U, 0U);
}

/* Exact 20-module UFS + Clock (xr-clk) + Watchdog PM Guard topological closure.
 * Hard & softdep verified against XRING O1 OS4.0.5.0 / Wave B vendor_boot modules.dep:
 *   securelib.ko -> xr_timestamp.ko -> xr_vote_mng.ko -> xr_pm_comm.ko ->
 *   xr_doze.ko -> xr-clk.ko (satisfies e1a40000.dwc_ufs fw_devlink.strict=1) ->
 *   fbe.ko -> xr_ufs.ko. */
static const char *const kStage1Closure[] = {
    "xr_ffa-module.ko",
    "xrsp_driver.ko",
    "xr-spmi-controller.ko",
    "xr-pmic-spmi.ko",
    "xr_bootup_stage1.ko",
    "xr_dfx.ko",
    "dw_wdt.ko",
    "dijun_wdt_pm_guard.ko",
    "hwid.ko",
    "xr_rpmb.ko",
    "miev.ko",
    "mitee.ko",
    "securelib.ko",
    "xr_timestamp.ko",
    "xr_vote_mng.ko",
    "xr_pm_comm.ko",
    "xr_doze.ko",
    "xr-clk.ko",
    "fbe.ko",
    "xr_ufs.ko"
};

const char *const *xring_get_stage1_closure(size_t *out_count) {
    if (out_count) *out_count = sizeof(kStage1Closure) / sizeof(kStage1Closure[0]);
    return kStage1Closure;
}

int xring_load_stage1_ufs_wdt_modules(const char *mod_root,
                                      const char *bootconfig_path,
                                      uint32_t *out_loaded) {
    const char *root = (mod_root && mod_root[0]) ? mod_root : "/stage1_modules";
    if (!mod_root || !mod_root[0]) {
        struct stat st_s1;
        if (stat(root, &st_s1) != 0 || !S_ISDIR(st_s1.st_mode)) {
            root = "/rec_modules";
        }
    }
    char bc_buf[8192];
    char hwid_params[256];
    read_bootconfig_file(bootconfig_path, bc_buf, sizeof(bc_buf));
    (void)xring_parse_hwid_bootconfig(bc_buf, hwid_params, sizeof(hwid_params));

    uint32_t loaded = 0;
    for (size_t i = 0; i < sizeof(kStage1Closure) / sizeof(kStage1Closure[0]); ++i) {
        if (resolve_and_load_ko(root, kStage1Closure[i], hwid_params) == 0) {
            loaded++;
        }
    }
    if (out_loaded) *out_loaded = loaded;
    return 0;
}

static size_t norm_root_prefix(const char *root_prefix, const char **out_pfx) {
    if (!root_prefix || !root_prefix[0] || strcmp(root_prefix, "/") == 0) {
        *out_pfx = "";
        return 0U;
    }
    size_t len = strlen(root_prefix);
    while (len > 0U && root_prefix[len - 1U] == '/') {
        len--;
    }
    *out_pfx = root_prefix;
    return len;
}

int xring_resolve_recovery_mod_root(const char *root_prefix,
                                    char *out_dir, size_t out_cap) {
    if (out_dir && out_cap > 0U) out_dir[0] = '\0';
    if (!out_dir || out_cap < 16U) return -1;
    const char *pfx = "";
    size_t pfx_len = norm_root_prefix(root_prefix, &pfx);

    char cand[384];
    int n = snprintf(cand, sizeof(cand), "%.*s/rec_modules", (int)pfx_len, pfx);
    if (n <= 0 || (size_t)n >= sizeof(cand) || (size_t)n >= out_cap) return -1;
    struct stat st;
    if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode)) {
        memcpy(out_dir, cand, (size_t)n + 1U);
        return 0;
    }

    n = snprintf(cand, sizeof(cand), "%.*s/lib/modules", (int)pfx_len, pfx);
    if (n <= 0 || (size_t)n >= sizeof(cand) || (size_t)n >= out_cap) return -1;
    if (stat(cand, &st) == 0 && S_ISDIR(st.st_mode)) {
        memcpy(out_dir, cand, (size_t)n + 1U);
        return 0;
    }
    return -1;
}

int xring_resolve_deferred_xhci_path(const char *root_prefix,
                                     char *out_path, size_t out_cap) {
    if (out_path && out_cap > 0U) out_path[0] = '\0';
    if (!out_path || out_cap < 32U) return -1;
    const char *pfx = "";
    size_t pfx_len = norm_root_prefix(root_prefix, &pfx);

    char rec_dir[384];
    int dn = snprintf(rec_dir, sizeof(rec_dir), "%.*s/rec_modules", (int)pfx_len, pfx);
    if (dn <= 0 || (size_t)dn >= sizeof(rec_dir)) return -1;

    char cand[448];
    struct stat st_dir, st_file;
    if (stat(rec_dir, &st_dir) == 0 && S_ISDIR(st_dir.st_mode)) {
        int fn = snprintf(cand, sizeof(cand), "%s/deferred/xring-xhci-hcd.ko", rec_dir);
        if (fn <= 0 || (size_t)fn >= sizeof(cand) || (size_t)fn >= out_cap) return -1;
        if (lstat(cand, &st_file) == 0 && S_ISREG(st_file.st_mode)) {
            memcpy(out_path, cand, (size_t)fn + 1U);
            return 0;
        }
        return -1;
    }

    int fn = snprintf(cand, sizeof(cand), "%.*s/lib/modules/deferred/xring-xhci-hcd.ko",
                      (int)pfx_len, pfx);
    if (fn <= 0 || (size_t)fn >= sizeof(cand) || (size_t)fn >= out_cap) return -1;
    if (lstat(cand, &st_file) == 0 && S_ISREG(st_file.st_mode)) {
        memcpy(out_path, cand, (size_t)fn + 1U);
        return 0;
    }
    return -1;
}

int xring_load_recovery_module_list(const char *mod_root,
                                    const char *order_filename,
                                    const char *bootconfig_path,
                                    int *io_wdt_fd,
                                    uint32_t *out_loaded) {
    char resolved_root[384];
    const char *root = (mod_root && mod_root[0]) ? mod_root : "/rec_modules";
    if (strcmp(root, "/rec_modules") == 0) {
        if (xring_resolve_recovery_mod_root(NULL, resolved_root, sizeof(resolved_root)) == 0) {
            root = resolved_root;
        }
    }
    const char *olist = (order_filename && order_filename[0])
                            ? order_filename
                            : "modules.order.recovery";
    configure_firmware_search_path();

    char bc_buf[8192];
    char hwid_params[256];
    read_bootconfig_file(bootconfig_path, bc_buf, sizeof(bc_buf));
    (void)xring_parse_hwid_bootconfig(bc_buf, hwid_params, sizeof(hwid_params));

    uint32_t loaded = 0;
    uint32_t step = 0;
    int local_wdt = -1;
    int *wdt_ptr = io_wdt_fd ? io_wdt_fd : &local_wdt;

    char order_path[512];
    snprintf(order_path, sizeof(order_path), "%s/%s", root, olist);
    FILE *fp = fopen(order_path, "r");
    if (fp) {
        uint32_t total_entries = 0;
        char line[256];
        while (fgets(line, sizeof(line), fp) != NULL) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' || line[len - 1] == ' ')) {
                line[--len] = '\0';
            }
            if (len == 0 || line[0] == '#') continue;
            if (is_module_forbidden_at_boot(line)) continue;
            total_entries++;
        }
        rewind(fp);

        const char *phase_tag = (strstr(olist, "phase2") != NULL) ? "p2" : "p1";
        int kmsg_fd = open("/dev/kmsg", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
        uint32_t ord_idx = 0;

        while (fgets(line, sizeof(line), fp) != NULL) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' || line[len - 1] == ' ')) {
                line[--len] = '\0';
            }
            if (len == 0 || line[0] == '#') continue;
            if (is_module_forbidden_at_boot(line)) continue;
            ord_idx++;
            int rc = resolve_and_load_ko_kmsg(root, line, hwid_params,
                                              kmsg_fd, phase_tag, ord_idx, total_entries);
            if (rc == 0) {
                loaded++;
                if (strcmp(line, "dw_wdt.ko") == 0 || strcmp(line, "dijun_wdt_pm_guard.ko") == 0) {
                    (void)xring_populate_sysfs_dev_nodes("/sys", "/dev");
                    xring_pet_watchdog(wdt_ptr, "/dev");
                }
            } else {
                kmod_diag_log(line, rc, -rc);
            }
            step++;
            while (waitpid(-1, NULL, WNOHANG) > 0) {}
            if ((step % 3U) == 0U && *wdt_ptr >= 0) {
                xring_pet_watchdog(wdt_ptr, "/dev");
            }
        }
        if (kmsg_fd >= 0) close(kmsg_fd);
        fclose(fp);
    }

    if (!io_wdt_fd && local_wdt >= 0) {
        close(local_wdt);
    }
    if (out_loaded) *out_loaded = loaded;
    return 0;
}

int xring_load_recovery_early_modules(const char *mod_root,
                                      const char *bootconfig_path,
                                      uint32_t *out_loaded) {
    uint32_t loaded = 0;
    (void)xring_load_recovery_module_list(mod_root, "modules.order.recovery",
                                          bootconfig_path, NULL, &loaded);
    if (out_loaded) *out_loaded = loaded;
    return 0;
}

static int write_sysfs_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t wr = write(fd, val, strlen(val));
    close(fd);
    return (wr > 0) ? 0 : -1;
}

static int is_usb_external_block(const char *sys_class_block, const char *dev_name) {
    /* Only match `sd[a-z][0-9]*` or `usb*` that is either removable==1 or backed by USB/xHCI */
    if (strncmp(dev_name, "sd", 2) != 0) return 0;

    char link_p[512], real_p[512];
    snprintf(link_p, sizeof(link_p), "%s/%s", sys_class_block, dev_name);
    ssize_t rl = readlink(link_p, real_p, sizeof(real_p) - 1U);
    if (rl > 0) {
        real_p[rl] = '\0';
        if (strstr(real_p, "xhci") != NULL || strstr(real_p, "usb") != NULL) {
            return 1;
        }
        /* Never mistake internal UFS (`ufshci` / `xr_ufs`) for external OTG! */
        if (strstr(real_p, "ufs") != NULL) {
            return 0;
        }
    }

    /* Check `removable` on parent disk (`sdX1` -> `sdX`) */
    char disk[16] = {0};
    size_t i = 0;
    while (dev_name[i] && !isdigit((unsigned char)dev_name[i]) && i + 1U < sizeof(disk)) {
        disk[i] = dev_name[i];
        i++;
    }
    char rem_p[512];
    snprintf(rem_p, sizeof(rem_p), "%s/%s/removable", sys_class_block, disk[0] ? disk : dev_name);
    int fd = open(rem_p, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char ch = '0';
        ssize_t r = read(fd, &ch, 1);
        close(fd);
        if (r == 1 && ch == '1') return 1;
    }
    return 0;
}

static int try_mount_otg_dev(const char *blk_node, const char *otg_mnt_dir) {
    (void)mkdir(otg_mnt_dir, 0755);
    (void)chmod(otg_mnt_dir, 0755);

    if (mount(blk_node, otg_mnt_dir, "exfat", MS_NOATIME, "") == 0) return 0;
    if (mount(blk_node, otg_mnt_dir, "vfat",  MS_NOATIME, "utf8") == 0) return 0;
    if (mount(blk_node, otg_mnt_dir, "vfat",  MS_NOATIME, "") == 0) return 0;

    /* Userspace `/bin/mount.exfat` fallback from donor .115 closure */
    if (access("/bin/mount.exfat", X_OK) == 0) {
        pid_t pid = fork();
        if (pid == 0) {
            char *argv[] = { "/bin/mount.exfat", (char *)blk_node, (char *)otg_mnt_dir, NULL };
            execv("/bin/mount.exfat", argv);
            _exit(127);
        } else if (pid > 0) {
            int st = 0;
            (void)waitpid(pid, &st, 0);
            if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return 0;
        }
    }
    return -1;
}

int xring_otg_enable_and_mount(const char *deferred_xhci_ko,
                               const char *sys_class_block,
                               const char *dev_dir,
                               const char *otg_mnt_dir,
                               char *out_mounted_dev, size_t dev_cap) {
    char resolved_xhci[448];
    const char *xhci = (deferred_xhci_ko && deferred_xhci_ko[0])
                           ? deferred_xhci_ko
                           : "/rec_modules/deferred/xring-xhci-hcd.ko";
    if (!deferred_xhci_ko || !deferred_xhci_ko[0] ||
        strcmp(deferred_xhci_ko, "/rec_modules/deferred/xring-xhci-hcd.ko") == 0) {
        if (xring_resolve_deferred_xhci_path(NULL, resolved_xhci, sizeof(resolved_xhci)) == 0) {
            xhci = resolved_xhci;
        }
    }
    const char *sblk = (sys_class_block && sys_class_block[0]) ? sys_class_block : "/sys/class/block";
    const char *ddir = (dev_dir && dev_dir[0]) ? dev_dir : "/dev";
    const char *mdir = (otg_mnt_dir && otg_mnt_dir[0]) ? otg_mnt_dir : "/mnt/otg";
    if (out_mounted_dev && dev_cap > 0) out_mounted_dev[0] = '\0';

    /* Load xring-xhci-hcd.ko ONLY on explicit OTG user action */
    (void)load_ko_bounded(xhci, "", 3000U);
    (void)write_sysfs_str("/sys/devices/platform/soc/e1ac0000.xr_usb/force_role", "1\n");

    char by_name[512];
    snprintf(by_name, sizeof(by_name), "%s/block/by-name", ddir);

    for (int attempt = 0; attempt < 8; ++attempt) {
        (void)rec_populate_block_by_name(sblk, ddir, by_name);
        DIR *d = opendir(sblk);
        if (d) {
            struct dirent *de;
            char candidate_whole[128] = {0};
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] == '.') continue;
                if (!is_usb_external_block(sblk, de->d_name)) continue;

                size_t nl = strlen(de->d_name);
                char blk_p[512];
                snprintf(blk_p, sizeof(blk_p), "%s/%s", ddir, de->d_name);
                if (isdigit((unsigned char)de->d_name[nl - 1U])) {
                    if (try_mount_otg_dev(blk_p, mdir) == 0) {
                        if (out_mounted_dev && dev_cap > 0) {
                            snprintf(out_mounted_dev, dev_cap, "%s", blk_p);
                        }
                        closedir(d);
                        return 0;
                    }
                } else if (!candidate_whole[0]) {
                    snprintf(candidate_whole, sizeof(candidate_whole), "%s", blk_p);
                }
            }
            closedir(d);

            if (candidate_whole[0] && try_mount_otg_dev(candidate_whole, mdir) == 0) {
                if (out_mounted_dev && dev_cap > 0) {
                    snprintf(out_mounted_dev, dev_cap, "%s", candidate_whole);
                }
                return 0;
            }
        }
        struct timespec ts = { 0, 150 * 1000 * 1000L }; /* 150 ms */
        nanosleep(&ts, NULL);
    }

    /* Restore USB peripheral role if no OTG drive was plugged in */
    (void)write_sysfs_str("/sys/devices/platform/soc/e1ac0000.xr_usb/force_role", "2\n");
    return -ENOENT;
}

int xring_otg_unmount_and_restore_peripheral(const char *otg_mnt_dir) {
    const char *mdir = (otg_mnt_dir && otg_mnt_dir[0]) ? otg_mnt_dir : "/mnt/otg";
    sync();
    (void)umount2(mdir, MNT_DETACH);
    (void)write_sysfs_str("/sys/devices/platform/soc/e1ac0000.xr_usb/force_role", "2\n");
    return 0;
}
