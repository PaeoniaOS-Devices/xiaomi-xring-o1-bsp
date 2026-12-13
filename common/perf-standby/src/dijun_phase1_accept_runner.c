/* SPDX-License-Identifier: Apache-2.0
 * dijun_phase1_accept_runner.c
 *
 * Opt-in declarative uid=0 Phase-1 (#00 + #01 + OOBE + GPU) On-Device Acceptance Runner.
 * Triggered ONLY manually via `param set vendor.dijun.run_phase1_accept 1` (or `2` with s2idle).
 * Writes world-readable 0644 reports to /data/local/tmp/dijun_phase1_acceptance_report.txt
 * and /data/local/tmp/dijun_phase1_diag_bundle.txt.
 * Strictly zero abort() / assert() / fchmod() / __emutls symbols.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define REPORT_PATH "/data/local/tmp/dijun_phase1_acceptance_report.txt"
#define DIAG_PATH   "/data/local/tmp/dijun_phase1_diag_bundle.txt"
#define AUDIT_EXPORT_PATH "/data/local/tmp/dijun_selinux_audit_latest.jsonl"
#define S2IDLE_REPORT_PATH "/data/local/tmp/dijun_s2idle_freeze_report.txt"

struct test_item {
    const char *id;
    const char *label;
    const char *argv[8];
    unsigned timeout_sec;
};

static const struct test_item k_tests[] = {
    { "A1", "00.A1 Kernel Foundation (15 SELinux classes + encaps)",
      { "/vendor/bin/dijun_a1_foundation_ondevice_test", "--selftest", NULL }, 30 },
    { "A2", "00.A2 HMOS Syscompat (dsmm + encaps + container)",
      { "/vendor/bin/dijun_syscompat_ondevice_test", NULL }, 30 },
    { "A3", "00.A3 XPM + JITFORT + CodeSign (root)",
      { "/vendor/bin/dijun_xpm_codesign_ondevice_test", "--selftest", NULL }, 30 },
    { "A4", "00.A4 QoS/RTG + NetAware + ProtectLRU/MemCtrl (root)",
      { "/vendor/bin/dijun_qos_net_mem_ondevice_test", "--selftest", NULL }, 30 },
    { "A5", "00.A5 HMOS Filesystems sharefs/epfs/hmdfs (root)",
      { "/vendor/bin/dijun_hmos_fs_ondevice_test", "--selftest", NULL }, 45 },
    { "A6", "00.A6 SecDLP + ExaGear (root)",
      { "/vendor/bin/dijun_secdlp_exagear_ondevice_test", "--selftest", NULL }, 30 },
    { "B1", "00-B Storage/EROFS/F2FS/ZRAM/Tuner",
      { "/vendor/bin/dijun_00b_storage_tuner_ondevice_test", NULL }, 20 },
    { "C1", "00-C Clean RO Root & Declarative Bootchain (root)",
      { "/vendor/bin/dijun_00c_bootchain_ondevice_test", NULL }, 20 },
    { "D1", "01 Phase-1 SELinux Audit & Runtime Convergence (root)",
      { "/vendor/bin/dijun_01_selinux_audit_ondevice_test", NULL }, 30 },
    { "E1", "OOBE 27/37 + Kirin BCB Shield (root)",
      { "/vendor/bin/dijun_oobe_ondevice_test", NULL }, 20 },
    { "G1", "GPU Mali-G925 Dual-Engine Probe",
      { "/vendor/bin/dijun_mali_dual_probe", NULL }, 30 },
};

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(unsigned ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    (void)nanosleep(&ts, NULL);
}

static int run_one_test(FILE *rep, const struct test_item *t, uint64_t *elapsed_ms)
{
    uint64_t t0 = mono_ms();
    fprintf(rep, "\n============================================================\n");
    fprintf(rep, "[%s] %s\n", t->id, t->label);
    fprintf(rep, "CMD: %s %s\n", t->argv[0], t->argv[1] ? t->argv[1] : "");
    fflush(rep);

    struct stat st;
    if (stat(t->argv[0], &st) != 0) {
        fprintf(rep, "ERROR: binary missing: %s (errno=%d)\n", t->argv[0], errno);
        if (elapsed_ms) *elapsed_ms = mono_ms() - t0;
        return 127;
    }

    int pfd[2];
    if (pipe(pfd) != 0) {
        fprintf(rep, "ERROR: pipe() failed errno=%d\n", errno);
        if (elapsed_ms) *elapsed_ms = mono_ms() - t0;
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        fprintf(rep, "ERROR: fork() failed errno=%d\n", errno);
        if (elapsed_ms) *elapsed_ms = mono_ms() - t0;
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        close(pfd[1]);
        execv(t->argv[0], (char *const *)t->argv);
        _exit(127);
    }
    close(pfd[1]);
    (void)fcntl(pfd[0], F_SETFL, O_NONBLOCK);

    int status = 0;
    bool exited = false;
    bool timed_out = false;
    uint64_t deadline = t0 + (uint64_t)t->timeout_sec * 1000ULL;
    char buf[4096];

    while (true) {
        for (;;) {
            ssize_t r = read(pfd[0], buf, sizeof(buf));
            if (r > 0) {
                (void)fwrite(buf, 1, (size_t)r, rep);
            } else {
                break;
            }
        }
        pid_t wr = waitpid(pid, &status, WNOHANG);
        if (wr == pid) {
            exited = true;
            break;
        }
        if (mono_ms() >= deadline) {
            timed_out = true;
            (void)kill(pid, SIGKILL);
            (void)waitpid(pid, &status, 0);
            break;
        }
        sleep_ms(50);
    }
    for (;;) {
        ssize_t r = read(pfd[0], buf, sizeof(buf));
        if (r > 0) (void)fwrite(buf, 1, (size_t)r, rep);
        else break;
    }
    close(pfd[0]);

    uint64_t dt = mono_ms() - t0;
    if (elapsed_ms) *elapsed_ms = dt;
    int rc = timed_out ? 124 : (exited && WIFEXITED(status) ? WEXITSTATUS(status) : 128);
    fprintf(rep, "RESULT [%s]: rc=%d elapsed_ms=%llu %s\n",
            t->id, rc, (unsigned long long)dt,
            (rc == 0) ? "PASS" : (timed_out ? "TIMEOUT" : "FAIL"));
    fflush(rep);
    return rc;
}

static void dump_tail(FILE *out, const char *path, size_t max_bytes)
{
    fprintf(out, "\n--- FILE: %s ---\n", path);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(out, "(unreadable errno=%d)\n", errno);
        return;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && (size_t)st.st_size > max_bytes) {
        (void)lseek(fd, (off_t)((size_t)st.st_size - max_bytes), SEEK_SET);
        fprintf(out, "(...tail %zu of %lld bytes...)\n", max_bytes, (long long)st.st_size);
    }
    char buf[4096];
    ssize_t r;
    while ((r = read(fd, buf, sizeof(buf))) > 0) {
        (void)fwrite(buf, 1, (size_t)r, out);
    }
    close(fd);
    fputc('\n', out);
}

static void dump_dir(FILE *out, const char *dir_path)
{
    fprintf(out, "\n--- DIR: %s ---\n", dir_path);
    DIR *d = opendir(dir_path);
    if (!d) {
        fprintf(out, "(opendir failed errno=%d)\n", errno);
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char fp[512];
        struct stat st;
        snprintf(fp, sizeof(fp), "%s/%s", dir_path, de->d_name);
        if (lstat(fp, &st) == 0) {
            fprintf(out, "  mode=%04o uid=%u gid=%u size=%lld name=%s\n",
                    (unsigned)(st.st_mode & 07777), (unsigned)st.st_uid, (unsigned)st.st_gid,
                    (long long)st.st_size, de->d_name);
        }
    }
    closedir(d);
}

static void set_param_done(const char *val)
{
    pid_t pid = fork();
    if (pid == 0) {
        char *const av[] = {
            (char *)"/system/bin/param", (char *)"set",
            (char *)"vendor.dijun.run_phase1_accept", (char *)val, NULL
        };
        execv(av[0], av);
        _exit(127);
    }
    if (pid > 0) {
        int st = 0;
        (void)waitpid(pid, &st, 0);
    }
}

static void copy_file_0644(const char *src, const char *dst)
{
    int in_fd = open(src, O_RDONLY | O_CLOEXEC);
    if (in_fd < 0) return;
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out_fd < 0) {
        close(in_fd);
        return;
    }
    char buf[8192];
    ssize_t r;
    while ((r = read(in_fd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < r) {
            ssize_t w = write(out_fd, buf + off, (size_t)(r - off));
            if (w <= 0) break;
            off += w;
        }
    }
    close(out_fd);
    close(in_fd);
    (void)chmod(dst, 0644);
}

static void dump_stat_path(FILE *out, const char *path)
{
    struct stat st;
    if (lstat(path, &st) == 0) {
        fprintf(out, "  STAT %s: mode=%06o uid=%u gid=%u size=%lld\n",
                path, (unsigned)st.st_mode, (unsigned)st.st_uid, (unsigned)st.st_gid,
                (long long)st.st_size);
    } else {
        fprintf(out, "  STAT %s: failed errno=%d\n", path, errno);
    }
}

static bool read_small_str(const char *path, char *out, size_t cap)
{
    if (!out || cap < 2) return false;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0) return false;
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ')) {
        out[--n] = '\0';
    }
    return true;
}

static bool write_small_str(const char *path, const char *val)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t len = strlen(val);
    ssize_t w = write(fd, val, len);
    int saved_err = errno;
    close(fd);
    errno = saved_err;
    return w == (ssize_t)len;
}

static int run_simple_cmd(const char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    int st = 0;
    (void)waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}

static int run_s2idle_freeze_probe(bool wait_unplug)
{
    FILE *fp = fopen(S2IDLE_REPORT_PATH, "we");
    if (!fp) return 2;
    (void)chmod(S2IDLE_REPORT_PATH, 0644);

    fprintf(fp, "DIJUN A7 LIVE S2IDLE FREEZE + DW_WDT_PM_GUARD WAKEUP REPORT (wait_unplug=%d)\n",
            wait_unplug ? 1 : 0);
    if (wait_unplug) {
        char udc_st[64] = "";
        unsigned disc_ms = 0, waited_ms = 0;
        while (waited_ms < 30000u) {
            udc_st[0] = '\0';
            bool ok = read_small_str("/sys/class/udc/e1ac0000.dwc3/state", udc_st, sizeof(udc_st));
            if (!ok || strcmp(udc_st, "configured") != 0) {
                disc_ms += 250u;
                if (disc_ms >= 2000u) break;
            } else {
                disc_ms = 0;
            }
            sleep_ms(250u);
            waited_ms += 250u;
        }
        fprintf(fp, "unplug_wait: waited_ms=%u udc_state='%s'\n", waited_ms, udc_st);
        fflush(fp);
    }
    const char *setup_av[] = { "/bin/sh", "/vendor/bin/dijun_rtc0_alarm_s2idle_setup.sh", NULL };
    int setup_rc = run_simple_cmd(setup_av);
    fprintf(fp, "rtc0_setup_rc=%d\n", setup_rc);

    char b_pause[32] = "?", b_resume[32] = "?", b_cur[32] = "?", b_succ[32] = "?", b_fail[32] = "?";
    char a_pause[32] = "?", a_resume[32] = "?", a_cur[32] = "?", a_succ[32] = "?", a_fail[32] = "?";
    char last_dev[128] = "", last_err[64] = "", last_step[64] = "", epoch_s[32] = "";

    (void)read_small_str("/sys/module/dijun_wdt_pm_guard/parameters/pause_count", b_pause, sizeof(b_pause));
    (void)read_small_str("/sys/module/dijun_wdt_pm_guard/parameters/resume_count", b_resume, sizeof(b_resume));
    (void)read_small_str("/sys/module/dijun_wdt_pm_guard/parameters/currently_paused", b_cur, sizeof(b_cur));
    (void)read_small_str("/sys/power/suspend_stats/success", b_succ, sizeof(b_succ));
    (void)read_small_str("/sys/power/suspend_stats/fail", b_fail, sizeof(b_fail));
    fprintf(fp, "BEFORE: pause=%s resume=%s currently_paused=%s suspend_success=%s suspend_fail=%s\n",
            b_pause, b_resume, b_cur, b_succ, b_fail);
    fflush(fp);

    /* Clean OLED off via power-shell before freeze, double sync /data */
    const char *ps_av[] = { "/bin/power-shell", "suspend", NULL };
    int ps_rc = run_simple_cmd(ps_av);
    fprintf(fp, "power_shell_suspend_rc=%d\n", ps_rc);
    sleep_ms(1200);
    sync();
    sync();

    if (!read_small_str("/sys/class/rtc/rtc0/since_epoch", epoch_s, sizeof(epoch_s))) {
        fprintf(fp, "ERROR: cannot read rtc0/since_epoch\n");
        fclose(fp);
        set_param_done("s2idle_fail");
        return 1;
    }
    unsigned long long now_ep = strtoull(epoch_s, NULL, 10);
    unsigned long long wake_ep = now_ep + 6ULL;
    char wake_s[32];
    snprintf(wake_s, sizeof(wake_s), "%llu\n", wake_ep);
    (void)write_small_str("/sys/class/rtc/rtc0/wakealarm", "0\n");
    bool alarm_ok = write_small_str("/sys/class/rtc/rtc0/wakealarm", wake_s);
    fprintf(fp, "rtc0_now=%llu rtc0_wakealarm=%llu set_ok=%d\n", now_ep, wake_ep, alarm_ok ? 1 : 0);
    fflush(fp);

    uint64_t t0 = mono_ms();
    bool frz_ok = write_small_str("/sys/power/state", "freeze\n");
    int frz_err = frz_ok ? 0 : errno;
    uint64_t dt = mono_ms() - t0;
    (void)write_small_str("/sys/class/rtc/rtc0/wakealarm", "0\n");

    (void)read_small_str("/sys/module/dijun_wdt_pm_guard/parameters/pause_count", a_pause, sizeof(a_pause));
    (void)read_small_str("/sys/module/dijun_wdt_pm_guard/parameters/resume_count", a_resume, sizeof(a_resume));
    (void)read_small_str("/sys/module/dijun_wdt_pm_guard/parameters/currently_paused", a_cur, sizeof(a_cur));
    (void)read_small_str("/sys/power/suspend_stats/success", a_succ, sizeof(a_succ));
    (void)read_small_str("/sys/power/suspend_stats/fail", a_fail, sizeof(a_fail));
    (void)read_small_str("/sys/power/suspend_stats/last_failed_dev", last_dev, sizeof(last_dev));
    (void)read_small_str("/sys/power/suspend_stats/last_failed_errno", last_err, sizeof(last_err));
    (void)read_small_str("/sys/power/suspend_stats/last_failed_step", last_step, sizeof(last_step));

    unsigned long bp = strtoul(b_pause, NULL, 10), ap = strtoul(a_pause, NULL, 10);
    unsigned long br = strtoul(b_resume, NULL, 10), ar = strtoul(a_resume, NULL, 10);
    bool pass = (setup_rc == 0 && alarm_ok && frz_ok && ap > bp && ar > br && strcmp(a_cur, "0") == 0);

    fprintf(fp, "FREEZE: ok=%d errno=%d elapsed_ms=%llu\n", frz_ok ? 1 : 0, frz_err, (unsigned long long)dt);
    fprintf(fp, "AFTER: pause=%s resume=%s currently_paused=%s suspend_success=%s suspend_fail=%s\n",
            a_pause, a_resume, a_cur, a_succ, a_fail);
    fprintf(fp, "LAST_FAILED: dev='%s' errno='%s' step='%s'\n", last_dev, last_err, last_step);
    fprintf(fp, "A7_S2IDLE_RESULT=%s\n", pass ? "PASS" : "FAIL");
    fclose(fp);
    (void)chmod(S2IDLE_REPORT_PATH, 0644);
    set_param_done(pass ? "s2idle_pass" : "s2idle_fail");
    return pass ? 0 : 1;
}

int main(int argc, char **argv)
{
    umask(0022);
    bool with_s2idle = false;
    bool s2idle_freeze_only = false;
    bool s2idle_unplugged = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--with-s2idle") == 0) with_s2idle = true;
        else if (strcmp(argv[i], "--s2idle-freeze") == 0) s2idle_freeze_only = true;
        else if (strcmp(argv[i], "--s2idle-unplugged") == 0) s2idle_unplugged = true;
    }
    if (s2idle_freeze_only || s2idle_unplugged) {
        return run_s2idle_freeze_probe(s2idle_unplugged);
    }

    FILE *rep = fopen(REPORT_PATH, "we");
    if (!rep) return 2;
    (void)chmod(REPORT_PATH, 0644);

    fprintf(rep, "DIJUN PHASE-1 ON-DEVICE ACCEPTANCE REPORT (uid=%u euid=%u)\n",
            (unsigned)getuid(), (unsigned)geteuid());
    fflush(rep);

    const size_t n_base = sizeof(k_tests) / sizeof(k_tests[0]);
    int rcs[16];
    uint64_t dts[16];
    unsigned passed = 0, failed = 0;

    for (size_t i = 0; i < n_base; i++) {
        rcs[i] = run_one_test(rep, &k_tests[i], &dts[i]);
        if (rcs[i] == 0) passed++;
        else failed++;
    }

    int s2_rc = -1;
    uint64_t s2_dt = 0;
    if (with_s2idle) {
        static const struct test_item s2_item = {
            "A7", "00.A1 dw_wdt s2idle Deep Sleep RTC Wakeup (root)",
            { "/bin/sh", "/vendor/bin/dijun_rtc0_alarm_s2idle_setup.sh", NULL }, 60
        };
        s2_rc = run_one_test(rep, &s2_item, &s2_dt);
        if (s2_rc == 0) passed++;
        else failed++;
    }

    fprintf(rep, "\n==================== SCORECARD ====================\n");
    for (size_t i = 0; i < n_base; i++) {
        fprintf(rep, "  [%s] %-54s rc=%d (%llums) %s\n",
                k_tests[i].id, k_tests[i].label, rcs[i], (unsigned long long)dts[i],
                (rcs[i] == 0) ? "PASS" : "FAIL");
    }
    if (with_s2idle) {
        fprintf(rep, "  [A7] %-54s rc=%d (%llums) %s\n",
                "00.A1 dw_wdt s2idle Deep Sleep RTC Wakeup (root)",
                s2_rc, (unsigned long long)s2_dt, (s2_rc == 0) ? "PASS" : "FAIL");
    }
    fprintf(rep, "PHASE1_ACCEPT_SUMMARY total=%u passed=%u failed=%u status=%s\n",
            passed + failed, passed, failed, (failed == 0) ? "ALL_PASS" : "HAS_FAILS");
    fclose(rep);
    (void)chmod(REPORT_PATH, 0644);

    FILE *diag = fopen(DIAG_PATH, "we");
    if (diag) {
        (void)chmod(DIAG_PATH, 0644);
        dump_tail(diag, "/dev/.dijun_kmod.ready", 2048);
        dump_tail(diag, "/dev/.dijun_sidecar.ready", 2048);
        dump_tail(diag, "/proc/dijun_hmos_vip_bridge", 4096);
        dump_tail(diag, "/data/vendor/dijun/.wlan_ready", 2048);
        dump_tail(diag, "/dev/unix/socket/dijun/cam.host.status", 2048);
        dump_tail(diag, "/data/vendor/dijun/sidecar_diag.log", 8192);
        dump_tail(diag, "/data/vendor/xring_cam_host.log", 8192);
        dump_tail(diag, "/data/vendor/sensor_bridge_diag.log", 8192);
        dump_tail(diag, "/data/vendor/sensor_calib_runner.log", 4096);
        dump_tail(diag, "/data/vendor/audio_vdi_diag.log", 4096);
        dump_stat_path(diag, "/dev/workingset");
        dump_stat_path(diag, "/dev/dijun_workingset");
        dump_dir(diag, "/dev/workingset");
        dump_dir(diag, "/data/vendor/dijun/selinux_audit");
        dump_tail(diag, "/data/vendor/dijun/selinux_audit/latest.jsonl", 16384);
        copy_file_0644("/data/vendor/dijun/selinux_audit/latest.jsonl", AUDIT_EXPORT_PATH);
        fclose(diag);
        (void)chmod(DIAG_PATH, 0644);
    }

    set_param_done(failed == 0 ? "pass" : "done");
    return (failed == 0) ? 0 : 1;
}
