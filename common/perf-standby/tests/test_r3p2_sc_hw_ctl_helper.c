/* SPDX-License-Identifier: Apache-2.0
 * test_r3p2_sc_hw_ctl_helper.c - Dedicated translation unit testing sc_hw_ctl.c internals
 * (cgroup-only PID discovery with /proc chmod 0111, zero cross-domain /proc reads,
 * zombie rejection, non-CAP_KILL liveness check, and premature child exit -> -2 / rc=9).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_HOST_TEST_BUILD 1
#define DIJUN_SC_HW_CTL_UNIT_TEST 1

#include "../../security-codesign/huks-mitee/probe/sc_hw_ctl.c"

#include <assert.h>

static void sc_mkdir_p(const char *path)
{
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void sc_write_file(const char *path, const void *data, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(fd >= 0);
    assert(write(fd, data, len) == (ssize_t)len);
    close(fd);
    (void)chmod(path, mode);
}

static void sc_plant_proc(const char *root, int pid, char state, const char *cmdline)
{
    char d[256], sp[300], cp[300], stbuf[128];
    snprintf(d, sizeof(d), "%s/proc/%d", root, pid);
    sc_mkdir_p(d);
    snprintf(sp, sizeof(sp), "%s/stat", d);
    int sn = snprintf(stbuf, sizeof(stbuf), "%d (proc_%d) %c 1 1 1 0 -1 0\n", pid, pid, state);
    sc_write_file(sp, stbuf, (size_t)sn, 0644);
    snprintf(cp, sizeof(cp), "%s/cmdline", d);
    sc_write_file(cp, cmdline, strlen(cmdline) + 1u, 0644);
}

int test_sc_hw_ctl_suite(const char *td)
{
    (void)cmd_start_hals;
    (void)cmd_stop_hals;
    (void)cmd_status;
    (void)cmd_run_in_sidecar;
    int fails = 0;
    char root[192], cg1[256], cg2[256], procdir[256], secret_dir[256];
    snprintf(root, sizeof(root), "%s/t5_sc", td);
    snprintf(cg1, sizeof(cg1), "%s/sys/fs/cgroup/dijun_sidecar", root);
    snprintf(cg2, sizeof(cg2), "%s/sys/fs/cgroup/dijun_sidecar_tee", root);
    snprintf(procdir, sizeof(procdir), "%s/proc", root);
    snprintf(secret_dir, sizeof(secret_dir), "%s/proc/9999", root);
    sc_mkdir_p(cg1);
    sc_mkdir_p(cg2);
    sc_mkdir_p(secret_dir);

    /* Plant valid Sidecar PIDs in cgroups */
    sc_plant_proc(root, 1001, 'S', "/vendor/bin/dijun_sidecar_init");
    sc_plant_proc(root, 1002, 'S', "/vendor/bin/tee-supplicant");
    sc_plant_proc(root, 1003, 'S', "/vendor/bin/dijun_sec_fp_bridge");
    sc_plant_proc(root, 1004, 'S', KM_HAL_BIN);
    sc_plant_proc(root, 1005, 'S', GK_HAL_BIN);
    /* Zombie HAL in cgroup MUST be rejected */
    sc_plant_proc(root, 1006, 'Z', KM_HAL_BIN);
    /* Unrelated non-Sidecar PID in /proc NOT listed in cgroup MUST be ignored */
    sc_plant_proc(root, 8888, 'S', GK_HAL_BIN);

    char cg1_f[300], cg2_f[300];
    snprintf(cg1_f, sizeof(cg1_f), "%s/cgroup.procs", cg1);
    snprintf(cg2_f, sizeof(cg2_f), "%s/cgroup.procs", cg2);
    const char *p1 = "1001\n1003\n1004\n1005\n1006\n";
    const char *p2 = "1002\n";
    sc_write_file(cg1_f, p1, strlen(p1), 0644);
    sc_write_file(cg2_f, p2, strlen(p2), 0644);

    /* Lock down /proc to 0111 (opendir -> EACCES) & /proc/9999 to 0000 */
    (void)chmod(secret_dir, 0000);
    (void)chmod(procdir, 0111);

    setenv("DIJUN_SC_HW_CTL_SYSROOT", root, 1);

    struct sidecar_pids sp;
    scan_sidecar_pids(&sp);
    if (sp.scp_pid != 1001 || sp.tee_supplicant_pid != 1002 ||
        sp.bridge_pid != 1003 || sp.keymint_pid != 1004 || sp.gatekeeper_pid != 1005) {
        fprintf(stderr, "[FAIL] T5 scan_sidecar_pids mismatch: scp=%d ts=%d br=%d km=%d gk=%d\n",
                (int)sp.scp_pid, (int)sp.tee_supplicant_pid, (int)sp.bridge_pid,
                (int)sp.keymint_pid, (int)sp.gatekeeper_pid);
        fails++;
    }

    /* Verify non-CAP_KILL liveness helper: live HAL -> 1, zombie -> -1, unlisted -> verified separately */
    int st = 0;
    if (check_hal_liveness(1004, false, KM_HAL_BIN, KM_HAL_BASE, &st) != 1) {
        fprintf(stderr, "[FAIL] T5 live KM HAL should return 1\n");
        fails++;
    }
    if (check_hal_liveness(1005, false, GK_HAL_BIN, GK_HAL_BASE, &st) != 1) {
        fprintf(stderr, "[FAIL] T5 live GK HAL should return 1\n");
        fails++;
    }
    if (check_hal_liveness(1006, false, KM_HAL_BIN, KM_HAL_BASE, &st) != -1) {
        fprintf(stderr, "[FAIL] T5 zombie KM HAL must return -1\n");
        fails++;
    }

    /* Verify premature child exit detection (-2 -> cmd_start_hals returns 9) */
    pid_t dead_child = fork();
    if (dead_child == 0) {
        _exit(42);
    }
    assert(dead_child > 0);
    sleep_ms_eintr(30u);
    int exit_st = 0;
    int lrc = check_hal_liveness(dead_child, true, KM_HAL_BIN, KM_HAL_BASE, &exit_st);
    if (lrc != -2 || !WIFEXITED(exit_st) || WEXITSTATUS(exit_st) != 42) {
        fprintf(stderr, "[FAIL] T5 premature child exit not caught: lrc=%d st=0x%x\n", lrc, exit_st);
        fails++;
    }

    /* Verify /proc/8888 was NEVER picked up even if 1005 is removed from cgroup */
    const char *p1_nogk = "1001\n1003\n1004\n";
    sc_write_file(cg1_f, p1_nogk, strlen(p1_nogk), 0644);
    scan_sidecar_pids(&sp);
    if (sp.gatekeeper_pid != 0) {
        fprintf(stderr, "[FAIL] T5 unlisted /proc/8888 leaked into scan_sidecar_pids: gk=%d\n",
                (int)sp.gatekeeper_pid);
        fails++;
    }

    /* T5b: Verify sysfs-only rpmb0 major:minor resolution (zero host /dev/rpmb0 touch) */
    {
        char rroot[160], dpath[240], spath[320], udir1[240], udir2[240], up1[320], up2[320];
        snprintf(rroot, sizeof(rroot), "%s/t5b_rpmb", td);
        snprintf(dpath, sizeof(dpath), "%s/dev", rroot);
        sc_mkdir_p(dpath);
        /* Plant a decoy host /dev/rpmb0 regular file that MUST NEVER be consulted */
        snprintf(spath, sizeof(spath), "%s/dev/rpmb0", rroot);
        sc_write_file(spath, "decoy", 5u, 0000);

        setenv("DIJUN_SC_HW_CTL_SYSROOT", rroot, 1);
        dev_t rd = 0;
        if (resolve_rpmb0_dev_t(&rd)) {
            fprintf(stderr, "[FAIL] T5b missing sysfs must return false\n");
            fails++;
        }

        /* Fallback /sys/dev/char/<maj>:<min>/uevent with prefix trap rpmb00 */
        snprintf(udir1, sizeof(udir1), "%s/sys/dev/char/502:0", rroot);
        snprintf(udir2, sizeof(udir2), "%s/sys/dev/char/501:0", rroot);
        sc_mkdir_p(udir1);
        sc_mkdir_p(udir2);
        snprintf(up1, sizeof(up1), "%s/uevent", udir1);
        snprintf(up2, sizeof(up2), "%s/uevent", udir2);
        const char *u_trap = "MAJOR=502\nMINOR=0\nDEVNAME=rpmb00\n";
        const char *u_good = "MAJOR=501\nMINOR=0\nDEVNAME=rpmb0\n";
        sc_write_file(up1, u_trap, strlen(u_trap), 0644);
        sc_write_file(up2, u_good, strlen(u_good), 0644);
        rd = 0;
        if (!resolve_rpmb0_dev_t(&rd) || major(rd) != 501u || minor(rd) != 0u) {
            fprintf(stderr, "[FAIL] T5b /sys/dev/char uevent fallback failed: %u:%u\n",
                    (unsigned)major(rd), (unsigned)minor(rd));
            fails++;
        }

        /* Malformed direct /sys/class/rpmb/rpmb0/dev must fall through safely to /sys/dev/char */
        snprintf(dpath, sizeof(dpath), "%s/sys/class/rpmb/rpmb0", rroot);
        sc_mkdir_p(dpath);
        snprintf(spath, sizeof(spath), "%s/dev", dpath);
        sc_write_file(spath, "0:0\n", 4u, 0644);
        rd = 0;
        if (!resolve_rpmb0_dev_t(&rd) || major(rd) != 501u || minor(rd) != 0u) {
            fprintf(stderr, "[FAIL] T5b malformed 0:0 dev did not fall back safely\n");
            fails++;
        }

        /* Valid direct /sys/class/rpmb/rpmb0/dev wins in O(1) */
        sc_write_file(spath, "503:1\n", 6u, 0644);
        rd = 0;
        if (!resolve_rpmb0_dev_t(&rd) || major(rd) != 503u || minor(rd) != 1u) {
            fprintf(stderr, "[FAIL] T5b direct /sys/class/rpmb/rpmb0/dev failed: %u:%u\n",
                    (unsigned)major(rd), (unsigned)minor(rd));
            fails++;
        }
        snprintf(spath, sizeof(spath), "%s/dev/rpmb0", rroot);
        (void)chmod(spath, 0644);
    }

    /* T5c (R3.3): Deterministic pidfile fallback (zero cgroup, /proc chmod 0111),
     * adversarial rejections (zombie / wrong cmdline / symlink / garbage / unlisted /proc/8888),
     * atomic HAL pidfile publish/unlink, and zero-O_CREAT/zero-O_TRUNC write_text_file(). */
    {
        char proot[160], pproc[224], rt_dir[256], sock_dir[256], dv_dir[256], sc_dv_dir[256];
        char pfile[320], ro_dir[256], ro_file[320], sym_p[320], noent_p[320];
        snprintf(proot, sizeof(proot), "%s/t5c_pidf", td);
        snprintf(pproc, sizeof(pproc), "%s/proc", proot);
        snprintf(rt_dir, sizeof(rt_dir), "%s/dev/dijun_sidecar_runtime", proot);
        snprintf(sock_dir, sizeof(sock_dir), "%s/dev/unix/socket/dijun", proot);
        snprintf(dv_dir, sizeof(dv_dir), "%s/data/vendor/dijun", proot);
        snprintf(sc_dv_dir, sizeof(sc_dv_dir), "%s/data/dijun-sidecar/data_vendor/dijun", proot);
        sc_mkdir_p(rt_dir);
        sc_mkdir_p(sock_dir);
        sc_mkdir_p(dv_dir);
        sc_mkdir_p(sc_dv_dir);

        sc_plant_proc(proot, 2001, 'S', "/vendor/bin/dijun_sidecar_init");
        sc_plant_proc(proot, 2002, 'S', "/vendor/bin/tee-supplicant");
        sc_plant_proc(proot, 2003, 'S', "/vendor/bin/dijun_sec_fp_bridge");
        sc_plant_proc(proot, 2004, 'S', KM_HAL_BIN);
        sc_plant_proc(proot, 2005, 'S', GK_HAL_BIN);
        sc_plant_proc(proot, 2006, 'Z', KM_HAL_BIN);
        sc_plant_proc(proot, 2007, 'S', "/system/bin/unrelated_decoy");
        sc_plant_proc(proot, 8888, 'S', GK_HAL_BIN);

        /* Zero cgroup files exist under proot; place pidfiles across controlled dirs */
        snprintf(pfile, sizeof(pfile), "%s/sidecar_init.pid", rt_dir);
        sc_write_file(pfile, "2001\n", 5u, 0644);
        snprintf(pfile, sizeof(pfile), "%s/tee_supplicant.pid", rt_dir);
        sc_write_file(pfile, "2002\n", 5u, 0644);
        snprintf(pfile, sizeof(pfile), "%s/sec_fp_bridge.pid", sock_dir);
        sc_write_file(pfile, "2003\n", 5u, 0644);
        snprintf(pfile, sizeof(pfile), "%s/keymint.pid", sock_dir);
        sc_write_file(pfile, "2004\n", 5u, 0644);
        snprintf(pfile, sizeof(pfile), "%s/gatekeeper.pid", sc_dv_dir);
        sc_write_file(pfile, "2005\n", 5u, 0644);

        (void)chmod(pproc, 0111);
        setenv("DIJUN_SC_HW_CTL_SYSROOT", proot, 1);

        struct sidecar_pids spc;
        scan_sidecar_pids(&spc);
        if (spc.scp_pid != 2001 || spc.tee_supplicant_pid != 2002 ||
            spc.bridge_pid != 2003 || spc.keymint_pid != 2004 || spc.gatekeeper_pid != 2005) {
            fprintf(stderr, "[FAIL] T5c pidfile fallback mismatch: scp=%d ts=%d br=%d km=%d gk=%d\n",
                    (int)spc.scp_pid, (int)spc.tee_supplicant_pid, (int)spc.bridge_pid,
                    (int)spc.keymint_pid, (int)spc.gatekeeper_pid);
            fails++;
        }

        /* Adversarial: zombie in keymint.pid, wrong cmdline in gatekeeper.pid, symlink in tee_supplicant.pid */
        snprintf(pfile, sizeof(pfile), "%s/keymint.pid", sock_dir);
        sc_write_file(pfile, "2006\n", 5u, 0644);
        snprintf(pfile, sizeof(pfile), "%s/gatekeeper.pid", sc_dv_dir);
        sc_write_file(pfile, "2007\n", 5u, 0644);
        snprintf(pfile, sizeof(pfile), "%s/tee_supplicant.pid", rt_dir);
        (void)unlink(pfile);
        snprintf(sym_p, sizeof(sym_p), "%s/real_ts.pid", dv_dir);
        sc_write_file(sym_p, "2002\n", 5u, 0644);
        assert(symlink(sym_p, pfile) == 0);
        snprintf(pfile, sizeof(pfile), "%s/sec_fp_bridge.pid", sock_dir);
        sc_write_file(pfile, "garbage\n", 8u, 0644);

        scan_sidecar_pids(&spc);
        if (spc.scp_pid != 2001 || spc.tee_supplicant_pid != 0 ||
            spc.bridge_pid != 0 || spc.keymint_pid != 0 || spc.gatekeeper_pid != 0) {
            fprintf(stderr, "[FAIL] T5c adversarial rejection failed: scp=%d ts=%d br=%d km=%d gk=%d\n",
                    (int)spc.scp_pid, (int)spc.tee_supplicant_pid, (int)spc.bridge_pid,
                    (int)spc.keymint_pid, (int)spc.gatekeeper_pid);
            fails++;
        }

        /* Atomic publish_hal_pidfile & unlink_hal_pidfile + symlink rejection */
        if (write_hal_pidfile_atomic_0644("/dev/unix/socket/dijun", "keymint.pid", 1) != -EINVAL) {
            fprintf(stderr, "[FAIL] T5c pid<=1 must be rejected\n");
            fails++;
        }
        publish_hal_pidfile("keymint.pid", 2004);
        publish_hal_pidfile("gatekeeper.pid", 2005);
        struct stat stp;
        snprintf(pfile, sizeof(pfile), "%s/keymint.pid", sock_dir);
        if (lstat(pfile, &stp) != 0 || !S_ISREG(stp.st_mode) || (stp.st_mode & 0777) != 0644) {
            fprintf(stderr, "[FAIL] T5c published keymint.pid mode/stat invalid\n");
            fails++;
        }
        scan_sidecar_pids(&spc);
        if (spc.keymint_pid != 2004 || spc.gatekeeper_pid != 2005) {
            fprintf(stderr, "[FAIL] T5c re-scan after publish_hal_pidfile failed: km=%d gk=%d\n",
                    (int)spc.keymint_pid, (int)spc.gatekeeper_pid);
            fails++;
        }
        unlink_hal_pidfile("keymint.pid");
        unlink_hal_pidfile("gatekeeper.pid");
        scan_sidecar_pids(&spc);
        if (spc.keymint_pid != 0 || spc.gatekeeper_pid != 0) {
            fprintf(stderr, "[FAIL] T5c unlink_hal_pidfile did not clear or /proc/8888 leaked: km=%d gk=%d\n",
                    (int)spc.keymint_pid, (int)spc.gatekeeper_pid);
            fails++;
        }

        /* Verify sc_hw_ctl write_text_file() uses ZERO O_CREAT and ZERO O_TRUNC */
        snprintf(ro_dir, sizeof(ro_dir), "%s/ro_cg", proot);
        sc_mkdir_p(ro_dir);
        snprintf(ro_file, sizeof(ro_file), "%s/cgroup.procs", ro_dir);
        sc_write_file(ro_file, "99999999\n", 9u, 0644);
        snprintf(noent_p, sizeof(noent_p), "%s/never_create_me", dv_dir);
        if (write_text_file(noent_p, "1234\n") != -ENOENT || lstat(noent_p, &stp) == 0) {
            fprintf(stderr, "[FAIL] T5c write_text_file must NOT create non-existent file\n");
            fails++;
        }
        (void)chmod(ro_dir, 0555);
        if (write_text_file(ro_file, "123\n") != 0) {
            fprintf(stderr, "[FAIL] T5c write_text_file failed on existing file in 0555 dir\n");
            fails++;
        }
        char rbuf[32];
        ssize_t rn = read_small_file(ro_file, rbuf, sizeof(rbuf));
        if (rn != 9 || strcmp(rbuf, "123\n9999\n") != 0) {
            fprintf(stderr, "[FAIL] T5c write_text_file truncated existing bytes: rn=%zd buf='%s'\n",
                    rn, rbuf);
            fails++;
        }
        (void)chmod(ro_dir, 0755);
        (void)chmod(pproc, 0755);
    }

    unsetenv("DIJUN_SC_HW_CTL_SYSROOT");
    (void)chmod(procdir, 0755);
    (void)chmod(secret_dir, 0755);
    return fails;
}
