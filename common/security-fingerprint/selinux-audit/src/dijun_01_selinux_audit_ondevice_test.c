/* SPDX-License-Identifier: Apache-2.0
 * dijun_01_selinux_audit_ondevice_test.c
 *
 * Dedicated ARM64 static on-device verifier for Module #01 (Phase-1 Lossless Full-Path
 * SELinux Audit Base) & Core Runtime Convergence (#01.1 .. #01.5).
 * Strictly zero abort() / assert() / fchmod() / __emutls symbols.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

struct chk_ctx {
    unsigned total;
    unsigned passed;
    unsigned failed;
};

static void rec(struct chk_ctx *c, bool ok, const char *name, const char *detail)
{
    c->total++;
    if (ok) {
        c->passed++;
        printf("[PASS] %s (%s)\n", name, detail ? detail : "ok");
    } else {
        c->failed++;
        printf("[FAIL] %s (%s)\n", name, detail ? detail : "fail");
    }
}

static ssize_t read_file_buf(const char *path, char *buf, size_t cap)
{
    if (!path || !buf || cap < 2) return -EINVAL;
    buf[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -errno;
    buf[n] = '\0';
    return n;
}

static bool get_param_val(const char *key, char *out, size_t cap)
{
    if (!key || !out || cap < 2) return false;
    out[0] = '\0';
    int pfd[2];
    if (pipe(pfd) != 0) return false;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return false;
    }
    if (pid == 0) {
        close(pfd[0]);
        (void)dup2(pfd[1], STDOUT_FILENO);
        int dn = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (dn >= 0) {
            (void)dup2(dn, STDERR_FILENO);
            if (dn > 2) close(dn);
        }
        close(pfd[1]);
        char *const av[] = { (char *)"/system/bin/param", (char *)"get", (char *)key, NULL };
        execv(av[0], av);
        _exit(127);
    }
    close(pfd[1]);
    size_t got = 0;
    while (got + 1 < cap) {
        ssize_t r = read(pfd[0], out + got, cap - 1 - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(pfd[0]);
    int st = 0;
    (void)waitpid(pid, &st, 0);
    out[got] = '\0';
    while (got > 0 && (out[got - 1] == '\n' || out[got - 1] == '\r' || out[got - 1] == ' ')) {
        out[--got] = '\0';
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return false;
    if (strstr(out, "fail!") != NULL) return false;
    return got > 0;
}

static bool proc_cmdline_contains(const char *needle)
{
    DIR *d = opendir("/proc");
    if (!d) return false;
    bool found = false;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char path[256], buf[512];
        snprintf(path, sizeof(path), "/proc/%s/cmdline", de->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\0') buf[i] = ' ';
        }
        buf[n] = '\0';
        if (strstr(buf, needle) != NULL) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

int main(void)
{
    struct chk_ctx c = { 0, 0, 0 };
    char buf[4096], detail[256];
    struct stat st;

    /* #01.1: Phase-1 Permissive=0 + dual prebuild policies present */
    bool enf_ok = (read_file_buf("/sys/fs/selinux/enforce", buf, sizeof(buf)) > 0 && buf[0] == '0');
    snprintf(detail, sizeof(detail), "enforce=%s", buf[0] ? buf : "unreadable");
    for (char *p = detail; *p; p++) if (*p == '\n' || *p == '\r') *p = '\0';
    rec(&c, enf_ok, "01.1_selinux_phase1_permissive_zero", detail);

    bool p31_ok = (stat("/vendor/etc/selinux/prebuild_sepolicy/policy.31", &st) == 0 && st.st_size > 2000000);
    bool pdev_ok = (stat("/vendor/etc/selinux/prebuild_sepolicy/developer_policy", &st) == 0 && st.st_size > 2000000);
    snprintf(detail, sizeof(detail), "policy.31=%d developer_policy=%d", p31_ok ? 1 : 0, pdev_ok ? 1 : 0);
    rec(&c, p31_ok && pdev_ok, "01.1_dual_prebuild_policies_present", detail);

    bool phase_ok = (get_param_val("persist.dijun.selinux_phase", buf, sizeof(buf)) && strcmp(buf, "1") == 0);
    snprintf(detail, sizeof(detail), "persist.dijun.selinux_phase=%s", buf[0] ? buf : "unset");
    rec(&c, phase_ok, "01.1_persist_selinux_phase_1", detail);

    /* #01.2: Kernel cmdline audit=1 / enforcing=0 / zero-ratelimit */
    ssize_t cn = read_file_buf("/proc/cmdline", buf, sizeof(buf));
    bool cmd_ok = (cn > 0 &&
                   strstr(buf, "enforcing=0") != NULL &&
                   strstr(buf, "audit=1") != NULL &&
                   strstr(buf, "audit_backlog_limit=16384") != NULL &&
                   strstr(buf, "log_buf_len=16M") != NULL &&
                   strstr(buf, "printk.devkmsg=on") != NULL);
    snprintf(detail, sizeof(detail), "enforcing0=%d audit1=%d backlog16384=%d log16M=%d devkmsg=%d",
             (cn > 0 && strstr(buf, "enforcing=0")) ? 1 : 0,
             (cn > 0 && strstr(buf, "audit=1")) ? 1 : 0,
             (cn > 0 && strstr(buf, "audit_backlog_limit=16384")) ? 1 : 0,
             (cn > 0 && strstr(buf, "log_buf_len=16M")) ? 1 : 0,
             (cn > 0 && strstr(buf, "printk.devkmsg=on")) ? 1 : 0);
    rec(&c, cmd_ok, "01.2_kernel_cmdline_lossless_audit", detail);

    /* #01.3: Static inode map + auditd daemon alive */
    bool imap_ok = (stat("/vendor/etc/dijun/super_inode_map.tsv", &st) == 0 && st.st_size > 100000);
    snprintf(detail, sizeof(detail), "bytes=%lld", imap_ok ? (long long)st.st_size : 0LL);
    rec(&c, imap_ok, "01.3_super_inode_map_present", detail);

    bool auditd_ok = proc_cmdline_contains("dijun_selinux_auditd");
    rec(&c, auditd_ok, "01.3_dijun_selinux_auditd_running", auditd_ok ? "alive" : "missing");

    /* #01.4: Persistent dual-source audit ledger readable & populated */
    const char *adir = "/data/vendor/dijun/selinux_audit";
    DIR *ad = opendir(adir);
    unsigned ledger_files = 0;
    unsigned long long ledger_bytes = 0;
    unsigned long long kernel_avc = 0;
    unsigned long long userspace_avc = 0;
    unsigned long long path_enriched = 0;
    if (ad) {
        struct dirent *de;
        while ((de = readdir(ad)) != NULL) {
            if (de->d_name[0] == '.') continue;
            if (strcmp(de->d_name, "latest.jsonl") == 0) continue;
            char fp[512];
            snprintf(fp, sizeof(fp), "%s/%s", adir, de->d_name);
            if (lstat(fp, &st) == 0 && S_ISREG(st.st_mode)) {
                ledger_files++;
                ledger_bytes += (unsigned long long)st.st_size;
                if (strstr(de->d_name, ".jsonl") == NULL) continue;
                FILE *f = fopen(fp, "re");
                if (f) {
                    char ln[2048];
                    while (fgets(ln, sizeof(ln), f) != NULL) {
                        if (strstr(ln, "\"src\":\"kernel_avc\"") != NULL) {
                            kernel_avc++;
                            const char *rp = strstr(ln, "\"resolved_path\":\"");
                            bool has_rp = (rp != NULL && rp[17] != '"' && rp[17] != '\0');
                            bool has_sys = (strstr(ln, "\"syscall\":") != NULL &&
                                            strstr(ln, "\"syscall\":-1") == NULL);
                            if (has_rp || has_sys) {
                                path_enriched++;
                            }
                        } else if (strstr(ln, "\"src\":\"userspace_hilog\"") != NULL) {
                            userspace_avc++;
                            if (strstr(ln, "\"enforcement_point\":\"") != NULL) {
                                path_enriched++;
                            }
                        }
                    }
                    fclose(f);
                }
            }
        }
        closedir(ad);
    }
    snprintf(detail, sizeof(detail), "files=%u bytes=%llu kernel_avc=%llu userspace=%llu enriched=%llu",
             ledger_files, ledger_bytes, kernel_avc, userspace_avc, path_enriched);
    rec(&c, ledger_files > 0 && ledger_bytes > 0 && (kernel_avc + userspace_avc) > 0,
        "01.4_audit_ledger_populated", detail);

    /* #01.5 & End-to-End Bootchain Convergence */
    bool kmod_ok = (read_file_buf("/dev/.dijun_kmod.ready", buf, sizeof(buf)) > 0 &&
                    strstr(buf, "failed=0") != NULL && strstr(buf, "blocked=0") != NULL);
    for (char *p = buf; *p; p++) if (*p == '\n' || *p == '\r') *p = ' ';
    rec(&c, kmod_ok, "01.5_kmod_loader_zero_failures", buf[0] ? buf : "missing");

    bool sc_ok = (read_file_buf("/dev/.dijun_sidecar.ready", buf, sizeof(buf)) > 0 &&
                  strstr(buf, "cam_live=1") != NULL && strstr(buf, "waited_ms=15000") == NULL);
    for (char *p = buf; *p; p++) if (*p == '\n' || *p == '\r') *p = ' ';
    rec(&c, sc_ok, "01.5_sidecar_wait_fast_barrier", buf[0] ? buf : "missing");

    bool huks_ok = (get_param_val("bootevent.huksService.ready", buf, sizeof(buf)) && strcmp(buf, "true") == 0);
    rec(&c, huks_ok, "01.5_bootevent_huks_ready", buf[0] ? buf : "unset");

    bool bc_ok = (get_param_val("bootevent.boot.completed", buf, sizeof(buf)) && strcmp(buf, "true") == 0);
    rec(&c, bc_ok, "01.5_bootevent_boot_completed", buf[0] ? buf : "unset");

    bool wlan_ev = (get_param_val("bootevent.dijun.wlan.ready", buf, sizeof(buf)) && strcmp(buf, "true") == 0);
    bool wlan_if = (stat("/sys/class/net/wlan0", &st) == 0);
    bool wh_ok = proc_cmdline_contains("wifi_host");
    bool wp_ok = proc_cmdline_contains("wpa_host");
    bool wm_ok = proc_cmdline_contains("wifi_manager_service");
    snprintf(detail, sizeof(detail), "ev=%d wlan0=%d wifi_host=%d wpa_host=%d wifi_mgr=%d",
             wlan_ev ? 1 : 0, wlan_if ? 1 : 0, wh_ok ? 1 : 0, wp_ok ? 1 : 0, wm_ok ? 1 : 0);
    rec(&c, wlan_ev && wlan_if && wh_ok && wp_ok && wm_ok, "01.5_wifi_full_stack_alive", detail);

    bool km_ok = proc_cmdline_contains("keymint@3.0-service.mitee");
    bool gk_ok = proc_cmdline_contains("gatekeeper-service.mitee");
    bool mfp_ok = proc_cmdline_contains("mfp-daemon");
    bool bsec_ok = proc_cmdline_contains("batterysecret");
    snprintf(detail, sizeof(detail), "keymint=%d gatekeeper=%d mfp=%d batterysecret=%d",
             km_ok ? 1 : 0, gk_ok ? 1 : 0, mfp_ok ? 1 : 0, bsec_ok ? 1 : 0);
    rec(&c, km_ok && gk_ok && mfp_ok && bsec_ok, "01.5_sidecar_tee_fp_batterysecret_alive", detail);

    bool hdcd_ok = proc_cmdline_contains("hdcd");
    bool hdc_usb = get_param_val("persist.hdc.mode.usb", buf, sizeof(buf));
    snprintf(detail, sizeof(detail), "hdcd=%d persist.hdc.mode.usb=%s", hdcd_ok ? 1 : 0, hdc_usb ? buf : "unset");
    rec(&c, hdcd_ok && hdc_usb, "01.5_hdc_daemon_and_usb_mode", detail);

    bool cam_read = (read_file_buf("/dev/unix/socket/dijun/cam.host.status", buf, sizeof(buf)) > 0);
    for (char *p = buf; *p; p++) if (*p == '\n' || *p == '\r') *p = ' ';
    bool cam_hw = (cam_read && strstr(buf, "OS4_HW") != NULL);
    rec(&c, cam_hw, "01.5_camera_host_os4_hw_ready", cam_read ? buf : "missing");

    printf("DIJUN_01_SELINUX_AUDIT_SUMMARY total=%u passed=%u failed=%u status=%s\n",
           c.total, c.passed, c.failed, (c.failed == 0) ? "PASS" : "FAIL");
    return (c.failed == 0) ? 0 : 1;
}
