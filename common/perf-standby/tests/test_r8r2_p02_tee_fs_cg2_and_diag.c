/* SPDX-License-Identifier: Apache-2.0
 * test_r8r2_p02_tee_fs_cg2_and_diag.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * regression tests for R8-r2 P0-2:
 *   - dijun_sidecar_wait run_cmd_sync_capture() stderr/stdout capture & sanitization
 *   - /dev/.dijun_tee.ready + best-effort /data/vendor/dijun/tee_wait_diag.log (0644, O_NOFOLLOW)
 *   - Transient retry-then-success clears stale failure diag
 *   - Symlink attack on tee_wait_diag.log refused without blocking boot
 *   - Large (>16 KiB) noisy child output drained cleanly without deadlock or fd leak
 *   - sc_hw_ctl primary /data/vendor/dijun/.cg2_hwctl + fallback + stat-first mkdir_p
 *   - init.dijun.sidecar.cfg chained 5s waits (7x5s=35s tee, 2x5s=10s kmod) + restorecon
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_HOST_TEST_BUILD 1
#define DIJUN_SIDECAR_WAIT_UNIT_TEST 1

#include "../src/dijun_sidecar_wait.c"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

extern int test_r8r2_p02_sc_hw_ctl_suite(const char *td);

static int g_pass = 0;
static int g_fail = 0;

#define DCHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); \
    } \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d);
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static void mkdir_p_d(const char *path)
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

static void write_file_d(const char *path, const char *txt, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    DCHECK(fd >= 0, "open helper script");
    if (fd >= 0) {
        size_t len = strlen(txt);
        DCHECK(write(fd, txt, len) == (ssize_t)len, "write helper script");
        close(fd);
        (void)chmod(path, mode);
    }
}

static ssize_t read_file_d(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n >= 0) buf[n] = '\0';
    return n;
}

static int bind_listen_seq_d(const char *path)
{
    struct sockaddr_un addr;
    if (!path || strlen(path) >= sizeof(addr.sun_path)) return -1;
    (void)unlink(path);
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, 8) != 0) {
        close(s);
        return -1;
    }
    return s;
}

static void test_t1_capture_failure_diag_and_log(const char *td)
{
    char root[96], sdir[144], devd[128], vdij[160], ctl[160], km[104], gk[104], rp[160], dp[200];
    snprintf(root, sizeof(root), "%s/t1", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    snprintf(devd, sizeof(devd), "%s/dev", root);
    snprintf(vdij, sizeof(vdij), "%s/data/vendor/dijun", root);
    mkdir_p_d(sdir);
    mkdir_p_d(devd);
    mkdir_p_d(vdij);
    DCHECK(snprintf(km, sizeof(km), "%s/keymint.v1", sdir) < (int)sizeof(km), "T1 km fits");
    DCHECK(snprintf(gk, sizeof(gk), "%s/gatekeeper.v1", sdir) < (int)sizeof(gk), "T1 gk fits");
    int fkm = bind_listen_seq_d(km);
    int fgk = bind_listen_seq_d(gk);
    DCHECK(fkm >= 0 && fgk >= 0, "T1 bind km+gk");

    snprintf(ctl, sizeof(ctl), "%s/ctl_fail3.sh", root);
    write_file_d(ctl, "#!/bin/sh\necho 'find_or_mount_cg2 failed primary=/data/vendor/dijun/.cg2_hwctl rc=-13' >&2\nexit 3\n", 0755);

    mode_t old_um = umask(0);
    char *argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--sc-hw-ctl", ctl,
        (char *)"--timeout-ms", (char *)"120",
        NULL
    };
    int rc = dijun_sidecar_wait_main(8, argv);
    (void)umask(old_um);
    close(fkm);
    close(fgk);

    DCHECK(rc == 0, "T1 non-blocking rc==0 on transient sc_hw_ctl rc=3");
    snprintf(rp, sizeof(rp), "%s/dev/.dijun_tee.ready", root);
    snprintf(dp, sizeof(dp), "%s/data/vendor/dijun/tee_wait_diag.log", root);
    char rbuf[512] = {0}, dbuf[512] = {0};
    DCHECK(read_file_d(rp, rbuf, sizeof(rbuf)) > 0, "T1 read ready");
    DCHECK(strstr(rbuf, "tee_socks=2/2") != NULL &&
           strstr(rbuf, "tee_rc=3") != NULL &&
           strstr(rbuf, "timed_out=1") != NULL &&
           strstr(rbuf, "diag=find_or_mount_cg2 failed primary=/data/vendor/dijun/.cg2_hwctl rc=-13") != NULL,
           "T1 ready records tee_rc=3 and exact sanitized diag");

    struct stat dst;
    DCHECK(lstat(dp, &dst) == 0 && S_ISREG(dst.st_mode) && (dst.st_mode & 0777) == 0644,
           "T1 tee_wait_diag.log strictly 0644 regular file under umask(0)");
    DCHECK(read_file_d(dp, dbuf, sizeof(dbuf)) > 0 && strcmp(rbuf, dbuf) == 0,
           "T1 tee_wait_diag.log matches ready diagnostic content");
}

static void test_t2_retry_then_success_clears_diag(const char *td)
{
    char root[96], sdir[144], devd[128], vdij[160], ctl[160], flag[160], km[104], gk[104], rp[160], dp[200];
    snprintf(root, sizeof(root), "%s/t2", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    snprintf(devd, sizeof(devd), "%s/dev", root);
    snprintf(vdij, sizeof(vdij), "%s/data/vendor/dijun", root);
    mkdir_p_d(sdir);
    mkdir_p_d(devd);
    mkdir_p_d(vdij);
    snprintf(km, sizeof(km), "%s/keymint.v1", sdir);
    snprintf(gk, sizeof(gk), "%s/gatekeeper.v1", sdir);
    int fkm = bind_listen_seq_d(km);
    int fgk = bind_listen_seq_d(gk);
    DCHECK(fkm >= 0 && fgk >= 0, "T2 bind km+gk");

    snprintf(flag, sizeof(flag), "%s/once.flag", root);
    snprintf(ctl, sizeof(ctl), "%s/ctl_retry_ok.sh", root);
    char script[512];
    snprintf(script, sizeof(script),
             "#!/bin/sh\nif [ ! -f '%s' ]; then : > '%s'; echo 'transient pid wait' >&2; exit 2; fi\nexit 0\n",
             flag, flag);
    write_file_d(ctl, script, 0755);

    char *argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--sc-hw-ctl", ctl,
        (char *)"--timeout-ms", (char *)"2000",
        NULL
    };
    int rc = dijun_sidecar_wait_main(8, argv);
    close(fkm);
    close(fgk);

    DCHECK(rc == 0, "T2 retry-then-success rc==0");
    snprintf(rp, sizeof(rp), "%s/dev/.dijun_tee.ready", root);
    snprintf(dp, sizeof(dp), "%s/data/vendor/dijun/tee_wait_diag.log", root);
    char rbuf[512] = {0}, dbuf[512] = {0};
    DCHECK(read_file_d(rp, rbuf, sizeof(rbuf)) > 0, "T2 read ready");
    DCHECK(strstr(rbuf, "tee_rc=0") != NULL &&
           strstr(rbuf, "timed_out=0") != NULL &&
           strstr(rbuf, "diag=") == NULL,
           "T2 success clears stale transient diag");
    DCHECK(read_file_d(dp, dbuf, sizeof(dbuf)) > 0 && strcmp(rbuf, dbuf) == 0,
           "T2 diag log reflects clean success");
}

static void test_t3_symlink_diag_log_refused_safely(const char *td)
{
    char root[96], sdir[144], devd[128], vdij[160], ctl[160], decoy[180], dp[200], km[104], gk[104], rp[160];
    snprintf(root, sizeof(root), "%s/t3", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    snprintf(devd, sizeof(devd), "%s/dev", root);
    snprintf(vdij, sizeof(vdij), "%s/data/vendor/dijun", root);
    mkdir_p_d(sdir);
    mkdir_p_d(devd);
    mkdir_p_d(vdij);
    snprintf(km, sizeof(km), "%s/keymint.v1", sdir);
    snprintf(gk, sizeof(gk), "%s/gatekeeper.v1", sdir);
    int fkm = bind_listen_seq_d(km);
    int fgk = bind_listen_seq_d(gk);
    DCHECK(fkm >= 0 && fgk >= 0, "T3 bind km+gk");

    snprintf(decoy, sizeof(decoy), "%s/decoy.txt", root);
    write_file_d(decoy, "DO_NOT_OVERWRITE\n", 0600);
    snprintf(dp, sizeof(dp), "%s/data/vendor/dijun/tee_wait_diag.log", root);
    DCHECK(symlink(decoy, dp) == 0, "T3 plant symlink at tee_wait_diag.log");

    snprintf(ctl, sizeof(ctl), "%s/ctl_ok.sh", root);
    write_file_d(ctl, "#!/bin/sh\nexit 0\n", 0755);

    char *argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--sc-hw-ctl", ctl,
        (char *)"--timeout-ms", (char *)"1000",
        NULL
    };
    int rc = dijun_sidecar_wait_main(8, argv);
    close(fkm);
    close(fgk);

    DCHECK(rc == 0, "T3 symlink on best-effort diag log does not fail ready barrier");
    char dtxt[64] = {0}, rbuf[256] = {0};
    DCHECK(read_file_d(decoy, dtxt, sizeof(dtxt)) > 0 && strcmp(dtxt, "DO_NOT_OVERWRITE\n") == 0,
           "T3 decoy symlink target 100% untouched");
    snprintf(rp, sizeof(rp), "%s/dev/.dijun_tee.ready", root);
    DCHECK(read_file_d(rp, rbuf, sizeof(rbuf)) > 0 && strstr(rbuf, "tee_rc=0") != NULL,
           "T3 ready file still written cleanly");
}

static void test_t4_large_noisy_output_drain_no_deadlock(const char *td)
{
    char ctl[160];
    snprintf(ctl, sizeof(ctl), "%s/noisy.sh", td);
    write_file_d(ctl,
                 "#!/bin/sh\n"
                 "printf '  FIRST_ERR_LINE\\twith\\ttabs  \\n' >&2\n"
                 "i=0; while [ $i -lt 400 ]; do printf 'XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\\n'; i=$((i+1)); done\n"
                 "exit 7\n",
                 0755);
    char diag[128] = {0};
    char *argv[] = { ctl, NULL };
    int rc = run_cmd_sync_capture(argv, diag, sizeof(diag));
    DCHECK(rc == 7, "T4 noisy child exit code 7 preserved without pipe deadlock");
    DCHECK(strcmp(diag, "FIRST_ERR_LINE with tabs") == 0,
           "T4 first diagnostic line cleanly sanitized and bounded");
}

static void test_t6_cfg_chained_5s_waits_and_restorecon(const char *bsp_root)
{
    if (!bsp_root || !bsp_root[0]) return;
    char cfg_p[512];
    snprintf(cfg_p, sizeof(cfg_p), "%s/bsp/perf-standby/configs/00c/init.dijun.sidecar.cfg", bsp_root);
    FILE *fp = fopen(cfg_p, "rb");
    DCHECK(fp != NULL, "T6 open init.dijun.sidecar.cfg");
    if (!fp) return;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    char *buf = (char *)calloc(1u, (size_t)sz + 1u);
    DCHECK(buf != NULL && fread(buf, 1u, (size_t)sz, fp) == (size_t)sz, "T6 read cfg");
    fclose(fp);
    if (!buf) return;

    unsigned kw5 = 0u, tw5 = 0u;
    const char *p = buf;
    while ((p = strstr(p, "\"wait /dev/.dijun_kmod.ready 5\"")) != NULL) { kw5++; p += 31; }
    p = buf;
    while ((p = strstr(p, "\"wait /dev/.dijun_tee.ready 5\"")) != NULL) { tw5++; p += 30; }
    DCHECK(kw5 >= 2u, "T6 >=2x5s kmod waits (10s true budget)");
    DCHECK(tw5 >= 7u, "T6 >=7x5s tee waits (35s true budget)");
    DCHECK(strstr(buf, "\"wait /dev/.dijun_kmod.ready 8\"") == NULL, "T6 clamped 8s kmod wait removed");
    DCHECK(strstr(buf, "\"wait /dev/.dijun_tee.ready 35\"") == NULL, "T6 clamped 35s tee wait removed");
    DCHECK(strstr(buf, "\"restorecon /data/vendor/dijun\"") != NULL, "T6 restorecon /data/vendor/dijun present");
    DCHECK(strstr(buf, "\"restorecon /data/local/tmp\"") != NULL, "T6 restorecon /data/local/tmp present");
    free(buf);
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    const char *bsp_root = (argc > 2 && argv[2][0]) ? argv[2] : "";
    char td[80];
    snprintf(td, sizeof(td), "%s/p02_%ld", base, (long)getpid());
    mkdir_p_d(td);

    int fd0 = count_open_fds();
    test_t1_capture_failure_diag_and_log(td);
    test_t2_retry_then_success_clears_diag(td);
    test_t3_symlink_diag_log_refused_safely(td);
    test_t4_large_noisy_output_drain_no_deadlock(td);
    int sc_fails = test_r8r2_p02_sc_hw_ctl_suite(td);
    DCHECK(sc_fails == 0, "T5 sc_hw_ctl primary/fallback cg2 & stat-first mkdir_p suite");
    test_t6_cfg_chained_5s_waits_and_restorecon(bsp_root);
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    DCHECK(fd_delta == 0, "T7 strict fd_delta == 0");

    printf("TEST_R8R2_P02_TEE_FS_CG2_AND_DIAG pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
