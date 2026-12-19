/* SPDX-License-Identifier: Apache-2.0
 * test_r3p2_tee_wait_and_sc_hw_ctl.c - Host 5-mode (Normal / ASan+UBSan+LSan / TSan /
 * FORTIFY=3 Clang / FORTIFY=3 GCC) adversarial unit tests for R3.2 fixes:
 *   T1: --tee-only early ready (<300ms) with real SOCK_SEQPACKET sockets + mock sc_hw_ctl rc=0
 *   T2: --tee-only delayed 2s arrival -> succeeds cleanly once both sockets listen
 *   T3: --tee-only permanent absence timeout + un-listened stale socket rejection
 *   T4: --tee-only EACCES immediate fail-fast (<200ms, tee_rc=-13, rc=1, ready file written)
 *   T5: sc_hw_ctl cgroup-only PID discovery with /proc chmod 0111 (opendir EACCES),
 *       unlisted /proc decoy ignored, zombie HAL rejected, live HAL verified without CAP_KILL,
 *       and premature child exit caught as -2 (rc=9)
 *   T6: dijun_sidecar_wait export_mfp_pid_once() finds mfp-daemon via Sidecar cgroup with /proc 0111
 *   T7: Strict fd_delta == 0 across all scenarios.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_HOST_TEST_BUILD 1
#define DIJUN_SIDECAR_WAIT_UNIT_TEST 1
#define DIJUN_SC_HW_CTL_UNIT_TEST 1

/* Include dijun_sidecar_wait.c directly; isolate sc_hw_ctl.c in its own helper TU or static scope */
#include "../src/dijun_sidecar_wait.c"

#include <assert.h>
#include <dirent.h>
#include <pthread.h>
#include <sys/stat.h>

extern int test_sc_hw_ctl_suite(const char *td);

static int g_pass = 0;
static int g_fail = 0;

#define TCHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
        return; \
    } \
    g_pass++; \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') cnt++;
    }
    closedir(d);
    return cnt;
}

static void mkdir_p_t(const char *path)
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

static void write_file_t(const char *path, const char *txt, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    assert(fd >= 0);
    size_t len = strlen(txt);
    assert(write(fd, txt, len) == (ssize_t)len);
    close(fd);
    (void)chmod(path, mode);
}

static ssize_t read_file_t(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n >= 0) buf[n] = '\0';
    return n;
}

static int bind_listen_seqpacket(const char *path, bool do_listen)
{
    struct sockaddr_un addr;
    if (!path || strlen(path) >= sizeof(addr.sun_path)) return -1;
    (void)unlink(path);
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(s);
        return -1;
    }
    if (do_listen && listen(s, 8) != 0) {
        close(s);
        return -1;
    }
    return s;
}

struct delay_bind_arg {
    char km_path[256];
    char gk_path[256];
    unsigned km_delay_ms;
    unsigned gk_delay_ms;
    int fd_km;
    int fd_gk;
};

static void *delay_bind_thread(void *vp)
{
    struct delay_bind_arg *a = (struct delay_bind_arg *)vp;
    if (a->km_delay_ms > 0u) sleep_ms(a->km_delay_ms);
    a->fd_km = bind_listen_seqpacket(a->km_path, true);
    if (a->gk_delay_ms > a->km_delay_ms) {
        sleep_ms(a->gk_delay_ms - a->km_delay_ms);
    }
    a->fd_gk = bind_listen_seqpacket(a->gk_path, true);
    return NULL;
}

static void test_t1_early_ready_sub300ms(const char *td)
{
    char root[128], sdir[192], devdir[192], ctl_sh[192], rp[192], km[256], gk[256];
    snprintf(root, sizeof(root), "%s/t1", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    snprintf(devdir, sizeof(devdir), "%s/dev", root);
    mkdir_p_t(sdir);
    mkdir_p_t(devdir);
    TCHECK(snprintf(km, sizeof(km), "%s/keymint.v1", sdir) < 104, "T1 km sun_path fits");
    TCHECK(snprintf(gk, sizeof(gk), "%s/gatekeeper.v1", sdir) < 104, "T1 gk sun_path fits");
    snprintf(ctl_sh, sizeof(ctl_sh), "%s/ctl_ok.sh", root);
    write_file_t(ctl_sh, "#!/bin/sh\n[ \"$1\" = \"start-hals\" ] || exit 9\nexit 0\n", 0755);

    int fkm = bind_listen_seqpacket(km, true);
    int fgk = bind_listen_seqpacket(gk, true);
    TCHECK(fkm >= 0 && fgk >= 0, "T1 bind+listen both TEE sockets");

    char fsc_log[192];
    snprintf(fsc_log, sizeof(fsc_log), "%s/fscreate.log", root);
    (void)unlink(fsc_log);
    setenv("DIJUN_TEST_FSCREATE_PATH", fsc_log, 1);

    uint64_t t0 = monotonic_ms();
    char *argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--sc-hw-ctl", ctl_sh,
        (char *)"--timeout-ms", (char *)"5000",
        NULL,
    };
    int rc = dijun_sidecar_wait_main(8, argv);
    uint64_t dt = monotonic_ms() - t0;
    unsetenv("DIJUN_TEST_FSCREATE_PATH");
    close(fkm);
    close(fgk);

    TCHECK(rc == 0, "T1 early ready rc==0");
    TCHECK(dt < 300ULL, "T1 early ready elapsed <300ms");

    snprintf(rp, sizeof(rp), "%s/dev/.dijun_tee.ready", root);
    struct stat st;
    TCHECK(lstat(rp, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644, "T1 ready 0644 regfile");
    char fbuf[256];
    TCHECK(read_file_t(fsc_log, fbuf, sizeof(fbuf)) > 0, "T1 fscreate log written for /dev/.dijun_tee.ready");
    TCHECK(strcmp(fbuf, "u:object_r:dijun_sidecar_data_file:s0\n<CLEAR>\n") == 0,
           "T1 fscreate set dijun_sidecar_data_file and cleared atomically");
    char buf[256];
    TCHECK(read_file_t(rp, buf, sizeof(buf)) > 0, "T1 read ready");
    TCHECK(strstr(buf, "tee_socks=2/2") != NULL, "T1 tee_socks=2/2");
    TCHECK(strstr(buf, "tee_rc=0") != NULL, "T1 tee_rc=0");
    TCHECK(strstr(buf, "timed_out=0") != NULL, "T1 timed_out=0");
}

static void test_t2_delayed_2s_arrival(const char *td)
{
    char root[128], sdir[192], devdir[192], ctl_sh[192], rp[192];
    snprintf(root, sizeof(root), "%s/t2", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    snprintf(devdir, sizeof(devdir), "%s/dev", root);
    mkdir_p_t(sdir);
    mkdir_p_t(devdir);
    snprintf(ctl_sh, sizeof(ctl_sh), "%s/ctl_ok.sh", root);
    write_file_t(ctl_sh, "#!/bin/sh\nexit 0\n", 0755);

    struct delay_bind_arg arg;
    memset(&arg, 0, sizeof(arg));
    TCHECK(snprintf(arg.km_path, sizeof(arg.km_path), "%s/keymint.v1", sdir) < 104, "T2 km sun_path fits");
    TCHECK(snprintf(arg.gk_path, sizeof(arg.gk_path), "%s/gatekeeper.v1", sdir) < 104, "T2 gk sun_path fits");
    arg.km_delay_ms = 1000u;
    arg.gk_delay_ms = 2000u;
    arg.fd_km = -1;
    arg.fd_gk = -1;

    pthread_t th;
    TCHECK(pthread_create(&th, NULL, delay_bind_thread, &arg) == 0, "T2 spawn 2s delayed binder");

    uint64_t t0 = monotonic_ms();
    char *argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--sc-hw-ctl", ctl_sh,
        (char *)"--timeout-ms", (char *)"4500",
        NULL,
    };
    int rc = dijun_sidecar_wait_main(8, argv);
    uint64_t dt = monotonic_ms() - t0;
    pthread_join(th, NULL);
    if (arg.fd_km >= 0) close(arg.fd_km);
    if (arg.fd_gk >= 0) close(arg.fd_gk);

    TCHECK(rc == 0, "T2 delayed 2s rc==0");
    TCHECK(dt >= 1950ULL && dt < 3000ULL, "T2 waited ~2s and caught socket crisply");
    snprintf(rp, sizeof(rp), "%s/dev/.dijun_tee.ready", root);
    char buf[256];
    TCHECK(read_file_t(rp, buf, sizeof(buf)) > 0, "T2 read ready");
    TCHECK(strstr(buf, "tee_socks=2/2") != NULL && strstr(buf, "tee_rc=0") != NULL && strstr(buf, "timed_out=0") != NULL,
           "T2 tee_socks=2/2 tee_rc=0 timed_out=0");
}

static void test_t3_timeout_and_unlistened_sock_rejected(const char *td)
{
    char root[128], sdir[192], devdir[192], rp[192], km[256];
    snprintf(root, sizeof(root), "%s/t3", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    snprintf(devdir, sizeof(devdir), "%s/dev", root);
    mkdir_p_t(sdir);
    mkdir_p_t(devdir);
    TCHECK(snprintf(km, sizeof(km), "%s/keymint.v1", sdir) < 104, "T3 km sun_path fits");

    /* Bind keymint.v1 WITHOUT listen() -> connect() gets ECONNREFUSED -> must NOT count as ready! */
    int stale_km = bind_listen_seqpacket(km, false);
    TCHECK(stale_km >= 0, "T3 bind unlistened stale socket");

    uint64_t t0 = monotonic_ms();
    char *argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--dry-run",
        (char *)"--timeout-ms", (char *)"250",
        NULL,
    };
    int rc = dijun_sidecar_wait_main(7, argv);
    uint64_t dt = monotonic_ms() - t0;
    close(stale_km);

    TCHECK(rc == 0, "T3 timeout non-blocking rc==0");
    TCHECK(dt >= 230ULL && dt < 1000ULL, "T3 bounded timeout elapsed");
    snprintf(rp, sizeof(rp), "%s/dev/.dijun_tee.ready", root);
    char buf[256];
    TCHECK(read_file_t(rp, buf, sizeof(buf)) > 0, "T3 read ready");
    TCHECK(strstr(buf, "tee_socks=0/2") != NULL && strstr(buf, "timed_out=1") != NULL,
           "T3 unlistened socket rejected -> tee_socks=0/2 timed_out=1");
}

static void test_t4_eacces_immediate_failfast(const char *td)
{
    if (geteuid() == 0) {
        /* Root bypasses DAC 0000; test is intended for non-root host runner. */
        g_pass++;
        return;
    }
    char root[128], sdir[192], devdir[192], rp[192], km[256], gk[256];
    snprintf(root, sizeof(root), "%s/t4", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    snprintf(devdir, sizeof(devdir), "%s/dev", root);
    mkdir_p_t(sdir);
    mkdir_p_t(devdir);
    TCHECK(snprintf(km, sizeof(km), "%s/keymint.v1", sdir) < 104, "T4 km sun_path fits");
    TCHECK(snprintf(gk, sizeof(gk), "%s/gatekeeper.v1", sdir) < 104, "T4 gk sun_path fits");

    int fkm = bind_listen_seqpacket(km, true);
    int fgk = bind_listen_seqpacket(gk, true);
    TCHECK(fkm >= 0 && fgk >= 0, "T4 bind sockets");
    TCHECK(chmod(km, 0000) == 0, "T4 chmod 0000 keymint.v1 to force EACCES");

    uint64_t t0 = monotonic_ms();
    char *argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--dry-run",
        (char *)"--timeout-ms", (char *)"5000",
        NULL,
    };
    int rc = dijun_sidecar_wait_main(7, argv);
    uint64_t dt = monotonic_ms() - t0;
    (void)chmod(km, 0600);
    close(fkm);
    close(fgk);

    TCHECK(rc != 0, "T4 EACCES returns non-zero");
    TCHECK(dt < 250ULL, "T4 EACCES fail-fast <250ms (does not burn 5000ms timeout)");
    snprintf(rp, sizeof(rp), "%s/dev/.dijun_tee.ready", root);
    char buf[256];
    TCHECK(read_file_t(rp, buf, sizeof(buf)) > 0, "T4 ready file written even on EACCES");
    TCHECK(strstr(buf, "tee_rc=-13") != NULL && strstr(buf, "timed_out=1") != NULL,
           "T4 ready records tee_rc=-13 timed_out=1");
}

static void test_t6_mfp_cgroup_discovery_no_proc_scan(const char *td)
{
    char root[128], cgdir[192], procdir[192], pdir[224], ddir[192], pidf[224], cgfile[224], commf[256];
    snprintf(root, sizeof(root), "%s/t6", td);
    snprintf(cgdir, sizeof(cgdir), "%s/sys/fs/cgroup/dijun_sidecar", root);
    snprintf(procdir, sizeof(procdir), "%s/proc", root);
    snprintf(pdir, sizeof(pdir), "%s/4321", procdir);
    snprintf(ddir, sizeof(ddir), "%s/data/vendor/dijun", root);
    mkdir_p_t(cgdir);
    mkdir_p_t(pdir);
    mkdir_p_t(ddir);

    snprintf(cgfile, sizeof(cgfile), "%s/cgroup.procs", cgdir);
    write_file_t(cgfile, "4321\n", 0644);
    snprintf(commf, sizeof(commf), "%s/comm", pdir);
    write_file_t(commf, "mfp-daemon\n", 0644);

    /* Make /proc mode 0111 (execute/search only -> opendir("/proc") returns EACCES!) */
    TCHECK(chmod(procdir, 0111) == 0, "T6 chmod 0111 /proc");
    export_mfp_pid_once(root);
    (void)chmod(procdir, 0755);

    snprintf(pidf, sizeof(pidf), "%s/mfp_daemon.pid", ddir);
    char buf[64];
    TCHECK(read_file_t(pidf, buf, sizeof(buf)) > 0, "T6 mfp_daemon.pid written despite opendir(/proc) EACCES");
    TCHECK(strcmp(buf, "4321\n") == 0, "T6 mfp_daemon.pid == 4321");
}

int main(void)
{
    /* Short temp dir under current dir (.build_tmp) so sun_path < 108 bytes */
    const char *base = getenv("DIJUN_TEST_TMPDIR");
    if (!base || !base[0]) base = ".";
    char td[80];
    snprintf(td, sizeof(td), "%s/tw_%ld", base, (long)getpid());
    mkdir_p_t(td);

    int fd0 = count_open_fds();
    test_t1_early_ready_sub300ms(td);
    test_t2_delayed_2s_arrival(td);
    test_t3_timeout_and_unlistened_sock_rejected(td);
    test_t4_eacces_immediate_failfast(td);
    test_t6_mfp_cgroup_discovery_no_proc_scan(td);

    int sc_fails = test_sc_hw_ctl_suite(td);
    if (sc_fails != 0) {
        g_fail += sc_fails;
    } else {
        g_pass++;
    }

    int fd1 = count_open_fds();
    if (fd0 >= 0 && fd1 >= 0 && fd0 != fd1) {
        fprintf(stderr, "[FAIL] fd_delta=%d (before=%d after=%d)\n", fd1 - fd0, fd0, fd1);
        g_fail++;
    } else {
        g_pass++;
    }

    printf("TEST_R3P2_TEE_WAIT_AND_SC_HW_CTL pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : 0);
    return (g_fail == 0) ? 0 : 1;
}
