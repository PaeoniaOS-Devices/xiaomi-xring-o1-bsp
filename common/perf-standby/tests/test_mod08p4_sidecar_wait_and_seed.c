/* SPDX-License-Identifier: Apache-2.0
 * test_mod08p4_sidecar_wait_and_seed.c - 3-mode (O2 / ASan+UBSan+LSan / TSan)
 * unit tests for #08.4 dijun_sidecar_wait (--tee-only, --wait-rild, normal,
 * O_EXCL|O_NOFOLLOW, zero fchmod, FIFO/symlink defense, timeout non-blocking)
 * and dijun_data_seed --pre-el1 (strict zero writes under /data/{app,service,chipset}/el*).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_SIDECAR_WAIT_UNIT_TEST 1
#include "../src/dijun_sidecar_wait.c"

#include <assert.h>
#include <pthread.h>
#include <sys/types.h>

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
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n >= 0) buf[n] = '\0';
    return n;
}

static int bind_unix_sock(const char *path)
{
    struct sockaddr_un addr;
    if (!path || strlen(path) >= sizeof(addr.sun_path)) return -1;
    (void)unlink(path);
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, 4) != 0) {
        close(s);
        return -1;
    }
    return s;
}

struct delayed_sock_arg {
    char sdir[256];
    int fd_km;
    int fd_gk;
};

static void *delayed_sock_thread(void *vp)
{
    struct delayed_sock_arg *a = (struct delayed_sock_arg *)vp;
    sleep_ms(60);
    char p1[320], p2[320];
    snprintf(p1, sizeof(p1), "%s/keymint.v1", a->sdir);
    snprintf(p2, sizeof(p2), "%s/gatekeeper.v1", a->sdir);
    a->fd_km = bind_unix_sock(p1);
    sleep_ms(40);
    a->fd_gk = bind_unix_sock(p2);
    return NULL;
}

static void test_t1_tee_only_happy_retry_0644(const char *td)
{
    char root[256], sdir[320], devdir[320], ctl_sh[320], ctr_f[320], ready_p[320], sc_ready_p[320];
    snprintf(root, sizeof(root), "%s/t1", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    snprintf(devdir, sizeof(devdir), "%s/dev", root);
    mkdir_p_t(sdir);
    mkdir_p_t(devdir);
    /* Ensure idempotency when re-run in an existing workdir */
    {
        char cln[360];
        snprintf(cln, sizeof(cln), "%s/keymint.v1", sdir); (void)unlink(cln);
        snprintf(cln, sizeof(cln), "%s/gatekeeper.v1", sdir); (void)unlink(cln);
        snprintf(cln, sizeof(cln), "%s/dev/.dijun_tee.ready", root); (void)unlink(cln);
        snprintf(cln, sizeof(cln), "%s/dev/.dijun_sidecar.ready", root); (void)unlink(cln);
        snprintf(cln, sizeof(cln), "%s/ctl_calls.txt", root); (void)unlink(cln);
    }

    /* Mock sc_hw_ctl: fails on first call (simulating tee-supplicant warming up), succeeds on second */
    snprintf(ctr_f, sizeof(ctr_f), "%s/ctl_calls.txt", root);
    snprintf(ctl_sh, sizeof(ctl_sh), "%s/mock_sc_hw_ctl.sh", root);
    char script[1024];
    snprintf(script, sizeof(script),
             "#!/bin/sh\n"
             "if [ \"$1\" != \"start-hals\" ]; then exit 9; fi\n"
             "if [ -f '%s' ]; then\n"
             "  echo ok >> '%s'\n"
             "  exit 0\n"
             "fi\n"
             "echo first > '%s'\n"
             "exit 1\n",
             ctr_f, ctr_f, ctr_f);
    write_file_t(ctl_sh, script, 0755);

    struct delayed_sock_arg arg;
    memset(&arg, 0, sizeof(arg));
    snprintf(arg.sdir, sizeof(arg.sdir), "%s", sdir);
    arg.fd_km = -1;
    arg.fd_gk = -1;

    pthread_t th;
    TCHECK(pthread_create(&th, NULL, delayed_sock_thread, &arg) == 0, "spawn delayed sock thread");

    char *argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--sc-hw-ctl", ctl_sh,
        (char *)"--timeout-ms", (char *)"2000",
        NULL,
    };
    int rc = dijun_sidecar_wait_main(8, argv);
    pthread_join(th, NULL);
    if (arg.fd_km >= 0) close(arg.fd_km);
    if (arg.fd_gk >= 0) close(arg.fd_gk);

    TCHECK(rc == 0, "T1 --tee-only rc == 0");

    snprintf(ready_p, sizeof(ready_p), "%s/dev/.dijun_tee.ready", root);
    struct stat st;
    TCHECK(lstat(ready_p, &st) == 0 && S_ISREG(st.st_mode), "T1 .dijun_tee.ready regular file exists");
    TCHECK((st.st_mode & 0777) == 0644, "T1 .dijun_tee.ready mode strictly 0644 (zero fchmod)");

    char rbuf[256];
    TCHECK(read_file_t(ready_p, rbuf, sizeof(rbuf)) > 0, "T1 read .dijun_tee.ready");
    TCHECK(strstr(rbuf, "tee_socks=2/2") != NULL, "T1 tee_socks=2/2");
    TCHECK(strstr(rbuf, "tee_rc=0") != NULL, "T1 retry sc_hw_ctl succeeded tee_rc=0");
    TCHECK(strstr(rbuf, "timed_out=0") != NULL, "T1 timed_out=0");

    /* Verify normal sidecar ready file was NEVER touched */
    snprintf(sc_ready_p, sizeof(sc_ready_p), "%s/dev/.dijun_sidecar.ready", root);
    TCHECK(lstat(sc_ready_p, &st) != 0, "T1 .dijun_sidecar.ready must NOT be created by --tee-only");
}

static void test_t2_tee_only_rejects_fake_sock_and_nonblock_timeout(const char *td)
{
    char root[256], sdir[320], fake_km[360], fake_gk[360], decoy[320], ready_p[320];
    snprintf(root, sizeof(root), "%s/t2", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    mkdir_p_t(sdir);

    /* Plant regular file as keymint.v1 and symlink to real socket as gatekeeper.v1 -> BOTH must be rejected! */
    snprintf(fake_km, sizeof(fake_km), "%s/keymint.v1", sdir);
    write_file_t(fake_km, "fake", 0644);
    snprintf(decoy, sizeof(decoy), "%s/real_decoy.sock", root);
    int ds = bind_unix_sock(decoy);
    TCHECK(ds >= 0, "T2 bind decoy sock");
    snprintf(fake_gk, sizeof(fake_gk), "%s/gatekeeper.v1", sdir);
    (void)unlink(fake_gk);
    TCHECK(symlink(decoy, fake_gk) == 0, "T2 plant symlink gatekeeper.v1");

    char *argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--dry-run",
        (char *)"--timeout-ms", (char *)"120",
        NULL,
    };
    int rc = dijun_sidecar_wait_main(7, argv);
    close(ds);
    TCHECK(rc == 0, "T2 timeout returns 0 (non-blocking for init wait)");

    snprintf(ready_p, sizeof(ready_p), "%s/dev/.dijun_tee.ready", root);
    char rbuf[256];
    TCHECK(read_file_t(ready_p, rbuf, sizeof(rbuf)) > 0, "T2 read timeout ready file");
    TCHECK(strstr(rbuf, "tee_socks=0/2") != NULL, "T2 fake regular file & symlink rejected -> 0/2");
    TCHECK(strstr(rbuf, "timed_out=1") != NULL, "T2 timed_out=1 recorded");
}

static void test_t3_tee_only_refuses_symlink_and_fifo_ready_target(const char *td)
{
    char root[256], sdir[320], outside[320], ready_p[320], fifo_p[320];
    snprintf(root, sizeof(root), "%s/t3", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    mkdir_p_t(sdir);

    snprintf(outside, sizeof(outside), "%s/outside_untouched.txt", td);
    write_file_t(outside, "UNCHANGED_SECRET\n", 0644);

    /* Symlink attack at /dev/.dijun_tee.ready */
    snprintf(ready_p, sizeof(ready_p), "%s/dev/.dijun_tee.ready", root);
    (void)unlink(ready_p);
    TCHECK(symlink(outside, ready_p) == 0, "T3 plant symlink at ready file");

    char *argv1[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--dry-run",
        (char *)"--timeout-ms", (char *)"50",
        NULL,
    };
    int rc1 = dijun_sidecar_wait_main(7, argv1);
    TCHECK(rc1 != 0, "T3 symlink ready target rejected with non-zero rc");
    char obuf[64];
    TCHECK(read_file_t(outside, obuf, sizeof(obuf)) > 0 && strcmp(obuf, "UNCHANGED_SECRET\n") == 0,
           "T3 outside symlink target 100% untouched");

    /* FIFO attack at custom --ready-file (must NOT block!) */
    snprintf(fifo_p, sizeof(fifo_p), "%s/dev/.fifo_ready", root);
    (void)unlink(fifo_p);
    TCHECK(mkfifo(fifo_p, 0644) == 0, "T3 plant FIFO ready target");
    char *argv2[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--tee-only",
        (char *)"--dry-run",
        (char *)"--ready-file", (char *)"/dev/.fifo_ready",
        (char *)"--timeout-ms", (char *)"50",
        NULL,
    };
    int rc2 = dijun_sidecar_wait_main(9, argv2);
    TCHECK(rc2 != 0, "T3 FIFO ready target rejected non-blockingly");
}

static void test_t4_mutex_and_wait_rild_regression(const char *td)
{
    /* Mutual exclusion: --tee-only + --wait-rild -> exit 2 */
    char *bad_argv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--tee-only",
        (char *)"--wait-rild",
        NULL,
    };
    TCHECK(dijun_sidecar_wait_main(3, bad_argv) == 2, "T4 mutually exclusive flags return 2");

    /* --wait-rild regression: reads primary and mirrors atomically to /dev/.dijun_rild.ready (0644) */
    char root[256], sdir[320], prim[360], mirr[360];
    snprintf(root, sizeof(root), "%s/t4", td);
    snprintf(sdir, sizeof(sdir), "%s/dev/unix/socket/dijun", root);
    mkdir_p_t(sdir);
    snprintf(prim, sizeof(prim), "%s/.dijun_rild.ready", sdir);
    write_file_t(prim, "rild_pid=4242\n", 0644);

    char *rargv[] = {
        (char *)"dijun_sidecar_wait",
        (char *)"--sysroot", root,
        (char *)"--wait-rild",
        (char *)"--timeout-ms", (char *)"500",
        NULL,
    };
    TCHECK(dijun_sidecar_wait_main(6, rargv) == 0, "T4 --wait-rild rc == 0");

    snprintf(mirr, sizeof(mirr), "%s/dev/.dijun_rild.ready", root);
    struct stat st;
    TCHECK(lstat(mirr, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644,
           "T4 mirrored .dijun_rild.ready mode 0644");
    char mbuf[64];
    TCHECK(read_file_t(mirr, mbuf, sizeof(mbuf)) > 0 && strcmp(mbuf, "rild_pid=4242\n") == 0,
           "T4 mirrored content exact");
}

static void test_t5_data_seed_pre_el1_zero_elx(const char *td, const char *seed_bin)
{
    if (!seed_bin || !seed_bin[0]) return;

    char root[256], vdir[320], gdir[320], fbdir[360], fbfile[400];
    snprintf(root, sizeof(root), "%s/t5_seed", td);
    snprintf(vdir, sizeof(vdir), "%s/vendor/etc/dijun", root);
    snprintf(gdir, sizeof(gdir), "%s/vendor/etc/wifi", root);
    snprintf(fbdir, sizeof(fbdir), "%s/data/vendor/dijun/mali_hybris/fallback", root);
    mkdir_p_t(vdir);
    mkdir_p_t(gdir);
    mkdir_p_t(fbdir);

    char p[400];
    snprintf(p, sizeof(p), "%s/gpu_engine.conf", vdir);
    write_file_t(p, "engine=mali\nauto_fallback=0\n", 0644);
    snprintf(p, sizeof(p), "%s/nlp_config.json", vdir);
    write_file_t(p, "{\"allow_container_assist\": false, \"url\": \"https://supl.bd-caict.com\"}\n", 0644);
    snprintf(p, sizeof(p), "%s/dual_store_catalog.json", vdir);
    write_file_t(p, "{\"v\":1}\n", 0644);
    snprintf(p, sizeof(p), "%s/hotspot_config.conf.default", gdir);
    write_file_t(p, "ssid=dijun\n", 0644);
    snprintf(fbfile, sizeof(fbfile), "%s/libGLES_zero.so", fbdir);
    write_file_t(fbfile, "", 0644);
    /* Ensure idempotency when re-run against the same workdir */
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/.seed_pre_el1_ready", root);
    (void)unlink(p);
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/charging_policy.conf", root);
    (void)unlink(p);

    char *sargv[] = {
        (char *)seed_bin,
        (char *)"--sysroot", root,
        (char *)"--pre-el1",
        NULL,
    };
    int rc = run_cmd_sync(sargv);
    TCHECK(rc == 0, "T5 dijun_data_seed --pre-el1 exited 0");

    /* Verify non-ELx seeds & ready marker written, 0-byte fallback purged */
    struct stat st;
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/.seed_pre_el1_ready", root);
    TCHECK(lstat(p, &st) == 0 && S_ISREG(st.st_mode), "T5 .seed_pre_el1_ready exists");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/gpu_engine.conf", root);
    TCHECK(lstat(p, &st) == 0 && st.st_size > 0, "T5 /data/vendor/dijun/gpu_engine.conf seeded");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun_store/dual_store_catalog_v2.1.json", root);
    TCHECK(lstat(p, &st) == 0 && st.st_size > 0, "T5 /data/vendor/dijun_store catalog seeded");
    TCHECK(lstat(fbfile, &st) != 0, "T5 0-byte mali fallback purged");

    /* CRITICAL #08.4 INVARIANT: /data/{app,service,chipset} must NOT even exist after --pre-el1,
     * and charging_policy.conf must be deferred until post-fs-data (after EL1 unlock)! */
    const char *forbidden_elx[3] = { "/data/app", "/data/service", "/data/chipset" };
    for (int i = 0; i < 3; i++) {
        snprintf(p, sizeof(p), "%s%s", root, forbidden_elx[i]);
        TCHECK(lstat(p, &st) != 0, "T5 --pre-el1 created ZERO entries under /data/{app,service,chipset}");
    }
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/charging_policy.conf", root);
    TCHECK(lstat(p, &st) != 0, "T5 --pre-el1 deferred charging_policy.conf to post-fs-data");

    /* T5b: FIFO planted at --ready-file must be rejected non-blockingly with non-zero rc */
    char fifo_rp[400];
    snprintf(fifo_rp, sizeof(fifo_rp), "%s/data/vendor/dijun/.fifo_seed_ready", root);
    (void)unlink(fifo_rp);
    TCHECK(mkfifo(fifo_rp, 0644) == 0, "T5b plant FIFO seed ready target");
    char *sargv_fifo[] = {
        (char *)seed_bin,
        (char *)"--sysroot", root,
        (char *)"--pre-el1",
        (char *)"--ready-file", (char *)"/data/vendor/dijun/.fifo_seed_ready",
        NULL,
    };
    TCHECK(run_cmd_sync(sargv_fifo) != 0, "T5b --pre-el1 rejects FIFO ready target non-blockingly");

    /* T5c: Full post-fs-data pass in isolated sysroot reads EL1 persist.dijun.unattended_mode=1 */
    char root_c[256], el1_dir[400], el1_pf[440], cdir[360];
    snprintf(root_c, sizeof(root_c), "%s/t5c_seed", td);
    snprintf(el1_dir, sizeof(el1_dir), "%s/data/service/el1/startup/parameters", root_c);
    snprintf(cdir, sizeof(cdir), "%s/data/vendor/dijun", root_c);
    mkdir_p_t(el1_dir);
    mkdir_p_t(cdir);
    snprintf(p, sizeof(p), "%s/charging_policy.conf", cdir);
    (void)unlink(p);
    snprintf(el1_pf, sizeof(el1_pf), "%s/public_persist_parameters", el1_dir);
    write_file_t(el1_pf, "persist.dijun.unattended_mode=1\n", 0644);
    char *sargv_full[] = {
        (char *)seed_bin,
        (char *)"--sysroot", root_c,
        NULL,
    };
    TCHECK(run_cmd_sync(sargv_full) == 0, "T5c full post-fs-data seed exited 0");
    snprintf(p, sizeof(p), "%s/data/vendor/dijun/charging_policy.conf", root_c);
    char cbuf[512];
    TCHECK(read_file_t(p, cbuf, sizeof(cbuf)) > 0 && strstr(cbuf, "charge_limit_pct=80") != NULL,
           "T5c full pass respected EL1 unattended_mode=1 -> charge_limit_pct=80");
}

int main(int argc, char **argv)
{
    if (argc < 2 || !argv[1][0]) {
        fprintf(stderr, "Usage: %s <workdir> [dijun_data_seed_host_bin]\n", argv[0]);
        return 2;
    }
    const char *td_in = argv[1];
    char seed_abs[PATH_MAX];
    seed_abs[0] = '\0';
    if (argc >= 3 && argv[2][0]) {
        if (realpath(argv[2], seed_abs) == NULL) {
            snprintf(seed_abs, sizeof(seed_abs), "%s", argv[2]);
        }
    }
    mkdir_p_t(td_in);
    /* chdir once before spawning threads so UNIX socket paths stay << 108B UNIX_PATH_MAX */
    if (chdir(td_in) != 0) {
        fprintf(stderr, "chdir(%s) failed: %s\n", td_in, strerror(errno));
        return 2;
    }
    const char *td = ".";
    const char *seed_bin = seed_abs[0] ? seed_abs : NULL;

    test_t1_tee_only_happy_retry_0644(td);
    test_t2_tee_only_rejects_fake_sock_and_nonblock_timeout(td);
    test_t3_tee_only_refuses_symlink_and_fifo_ready_target(td);
    test_t4_mutex_and_wait_rild_regression(td);
    test_t5_data_seed_pre_el1_zero_elx(td, seed_bin);

    printf("TEST_MOD08P4_SIDECAR_WAIT_AND_SEED: passed=%d failed=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
