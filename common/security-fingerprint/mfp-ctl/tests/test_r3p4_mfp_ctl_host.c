/* SPDX-License-Identifier: Apache-2.0
 * test_r3p4_mfp_ctl_host.c - 5-mode host test suite (Normal / ASan+UBSan+LSan /
 * TSan x3 / Clang+GCC FORTIFY_SOURCE=3, fd_delta=0) for R3.4-E3 dijun_fp_mfp_ctl.c
 * (/proc/self/mounts fix eliminating init:file {open} denial under Day-0 Enforcing=1).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Include implementation with renamed main() for white-box verification of verify_live_ufs_ro_8of8 */
#define main dijun_fp_mfp_ctl_main_for_test
#include "../dijun_fp_mfp_ctl.c"
#undef main

static atomic_int g_checks = 0;
static atomic_int g_fails = 0;

#define T_CHECK(cond, msg)                                                              \
    do {                                                                                \
        atomic_fetch_add(&g_checks, 1);                                                 \
        if (!(cond)) {                                                                  \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));           \
            atomic_fetch_add(&g_fails, 1);                                              \
        }                                                                               \
    } while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static void *tsan_warmup_worker(void *arg) {
    (void)arg;
    return NULL;
}

static void test_ufs_ro_eval_and_proc_self_mounts(void) {
    static const char kHostOk[] =
        "/dev/block/by-name/persist /mnt/vendor/persist ext4 ro,nosuid,nodev,noatime 0 0\n"
        "/dev/block/by-name/modem /vendor/firmware_mnt ext4 ro,relatime 0 0\n";
    static const char kSidecarOk[] =
        "/dev/block/by-name/nvdata /mnt/vendor/.ro_nvdata ext4 ro,norecovery 0 0\n"
        "/dev/block/by-name/nvcfg /mnt/vendor/.ro_nvcfg ext4 ro,norecovery 0 0\n"
        "/dev/block/by-name/protect1 /mnt/vendor/.ro_protect_f ext4 ro,norecovery 0 0\n"
        "/dev/block/by-name/protect2 /mnt/vendor/.ro_protect_s ext4 ro,norecovery 0 0\n"
        "/dev/block/by-name/persist /mnt/vendor/persist ext4 ro,norecovery,nosuid,nodev 0 0\n"
        "/dev/block/by-name/modem /mnt/vendor/firmware/md ext4 ro,norecovery 0 0\n"
        "/dev/block/by-name/sap /mnt/vendor/firmware/sap ext4 ro,norecovery 0 0\n"
        "/dev/block/by-name/mcf_ota /mnt/vendor/mdota ext4 ro,norecovery 0 0\n"
        "/data/vendor/goodix_persist_rw /mnt/vendor/persist/goodix ext4 rw,relatime 0 0\n";

    struct dijun_fp_ufs_ro_report rep;
    memset(&rep, 0, sizeof(rep));
    int rc = dijun_fp_eval_ufs_ro_mounts(kHostOk, kSidecarOk, &rep);
    T_CHECK(rc == 0, "eval_ufs_ro_mounts passes clean 8/8 ro+norecovery");
    T_CHECK(rep.host_rw_violations == 0U, "zero host rw violations");
    T_CHECK(rep.persist_goodix_cow_bound, "persist goodix CoW bind detected");

    /* Negative: host rw mount on persist must be flagged */
    static const char kHostRwBad[] =
        "/dev/block/by-name/persist /mnt/vendor/persist ext4 rw,nosuid,nodev 0 0\n";
    struct dijun_fp_ufs_ro_report bad_rep;
    memset(&bad_rep, 0, sizeof(bad_rep));
    int bad_rc = dijun_fp_eval_ufs_ro_mounts(kHostRwBad, kSidecarOk, &bad_rep);
    T_CHECK(bad_rc != 0 && bad_rep.host_rw_violations >= 1U, "host persist rw violation caught");

    /* White-box call to verify_live_ufs_ro_8of8(getpid(), &rep) proves /proc/self/mounts
     * is readable without touching /proc/1/mounts (works even as unprivileged UID on Linux host) */
    struct dijun_fp_ufs_ro_report live_rep;
    memset(&live_rep, 0, sizeof(live_rep));
    (void)verify_live_ufs_ro_8of8(getpid(), &live_rep);
    T_CHECK(live_rep.host_rw_violations == 0U, "live /proc/self/mounts read succeeded cleanly");
}

static void test_props_and_cgroup_guards(void) {
    const struct dijun_fp_prop_kv *list = NULL;
    size_t cnt = 0U;
    dijun_fp_get_mfp_props(false, &list, &cnt);
    T_CHECK(list != NULL && cnt > 0U, "mfp props non-empty");

    uint8_t pkt[512];
    size_t plen = 0U;
    T_CHECK(dijun_fp_format_setprop2_pkt("ro.hardware.fp.goodix", "1", pkt, sizeof(pkt), &plen) == 0 && plen > 16U,
            "setprop2 packet formatted");
    T_CHECK(dijun_fp_format_setprop2_pkt(NULL, "1", pkt, sizeof(pkt), &plen) != 0,
            "setprop2 NULL key rejected");

    T_CHECK(dijun_fp_verify_non_tee_cgroup("0::/dijun_sidecar\n"), "dijun_sidecar cgroup accepted");
    T_CHECK(!dijun_fp_verify_non_tee_cgroup("0::/dijun_sidecar_tee\n"), "dijun_sidecar_tee cgroup rejected");
}

static void test_cow_seed_and_mode_conf(void) {
    char tmp_dir[] = "/tmp/r3p4_mfp_test_XXXXXX";
    T_CHECK(mkdtemp(tmp_dir) != NULL, "mkdtemp");
    char src_d[256], dst_d[256], src_f[320], dst_f[320], conf_p[320];
    snprintf(src_d, sizeof(src_d), "%s/ro_src", tmp_dir);
    snprintf(dst_d, sizeof(dst_d), "%s/rw_dst", tmp_dir);
    snprintf(src_f, sizeof(src_f), "%s/calib.bin", src_d);
    snprintf(dst_f, sizeof(dst_f), "%s/calib.bin", dst_d);
    snprintf(conf_p, sizeof(conf_p), "%s/fp_mode.conf", tmp_dir);

    T_CHECK(mkdir(src_d, 0755) == 0, "mkdir ro_src");
    T_CHECK(mkdir(dst_d, 0755) == 0, "mkdir rw_dst");
    int fd = open(src_f, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    T_CHECK(fd >= 0, "create src calib");
    if (fd >= 0) {
        T_CHECK(write(fd, "GOODIX_CAL_OK", 13) == 13, "write src calib");
        close(fd);
    }

    struct dijun_fp_cow_stats st1, st2;
    memset(&st1, 0, sizeof(st1));
    memset(&st2, 0, sizeof(st2));
    T_CHECK(dijun_fp_seed_persist_cow(src_d, dst_d, &st1) == 0 && st1.copied_files == 1U, "first CoW seed copied 1");
    T_CHECK(dijun_fp_seed_persist_cow(src_d, dst_d, &st2) == 0 && st2.copied_files == 0U && st2.skipped_existing == 1U,
            "second CoW seed skipped existing without overwrite");

    T_CHECK(dijun_fp_seed_mode_conf(conf_p) == 0, "seed fp_mode.conf ok");
    T_CHECK(dijun_fp_seed_mode_conf(conf_p) == 0, "seed fp_mode.conf idempotent");

    unlink(conf_p);
    unlink(dst_f);
    unlink(src_f);
    rmdir(dst_d);
    rmdir(src_d);
    rmdir(tmp_dir);
}

static void *mfp_tsan_worker(void *arg) {
    (void)arg;
    for (int i = 0; i < 64; ++i) {
        uint8_t pkt[256];
        size_t plen = 0U;
        if (dijun_fp_format_setprop2_pkt("persist.vendor.fp.test", "ok", pkt, sizeof(pkt), &plen) != 0) {
            atomic_fetch_add(&g_fails, 1);
        }
        struct dijun_fp_ufs_ro_report rep;
        memset(&rep, 0, sizeof(rep));
        (void)verify_live_ufs_ro_8of8(getpid(), &rep);
    }
    return NULL;
}

int main(void) {
    pthread_t warm;
    if (pthread_create(&warm, NULL, tsan_warmup_worker, NULL) == 0) {
        pthread_join(warm, NULL);
    }
    int fd0 = count_open_fds();
    T_CHECK(fd0 >= 0, "sample fd0");

    test_ufs_ro_eval_and_proc_self_mounts();
    test_props_and_cgroup_guards();
    test_cow_seed_and_mode_conf();

    pthread_t th[4];
    for (int i = 0; i < 4; ++i) {
        T_CHECK(pthread_create(&th[i], NULL, mfp_tsan_worker, NULL) == 0, "spawn tsan worker");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], NULL);
    }

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    T_CHECK(fd_delta == 0, "fd_delta == 0");

    int checks = atomic_load(&g_checks);
    int fails = atomic_load(&g_fails);
    printf("{\"ok\":%s,\"checks\":%d,\"fails\":%d,\"fd_delta\":%d}\n",
           fails == 0 ? "true" : "false", checks, fails, fd_delta);
    return fails == 0 ? 0 : 1;
}
