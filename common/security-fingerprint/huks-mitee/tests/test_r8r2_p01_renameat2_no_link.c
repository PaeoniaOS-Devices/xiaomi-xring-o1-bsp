/* SPDX-License-Identifier: Apache-2.0
 * test_r8r2_p01_renameat2_no_link.c - Host 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * regression tests for R8-r2 P0-1:
 *   - crypto_dyn.c write_file_create_new_atomic_0600() using renameat2(RENAME_NOREPLACE)
 *   - dijun_fp_mfp_ctl.c cow_seed_one_file() using renameat2(RENAME_NOREPLACE)
 *   - Strict 0600 mode, exact payload, parent dir fsync, EEXIST non-clobber, zero leftover .tmp,
 *     concurrent race safety under TSan, zero fd leaks (fd_delta == 0), zero active link()/linkat().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "crypto_dyn.h"
#include "dijun_fp_mfp_ctl.h"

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

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define PCHECK(cond, msg) do { \
    if (cond) { \
        atomic_fetch_add(&g_pass, 1); \
    } else { \
        atomic_fetch_add(&g_fail, 1); \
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

static int count_tmp_leftovers(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strstr(de->d_name, ".tmp") != NULL || strncmp(de->d_name, ".cow_seed_", 10) == 0) {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static ssize_t read_all_file(const char *path, uint8_t *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < cap) {
        ssize_t n = read(fd, buf + off, cap - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    return (ssize_t)off;
}

static atomic_int g_fsync_dir_calls = 0;
static atomic_int g_fsync_dir_inject_eio = 0;

static int test_fsync_dir_hook(const char *path, int real_rc, int real_errno)
{
    (void)path;
    atomic_fetch_add(&g_fsync_dir_calls, 1);
    if (atomic_load(&g_fsync_dir_inject_eio) != 0) {
        errno = EIO;
        return -1;
    }
    if (real_rc != 0) {
        errno = real_errno ? real_errno : EIO;
        return -1;
    }
    return 0;
}

static void test_t1_to_t4_crypto_create_new_atomic(const char *td)
{
    char d1[256], p1[320], p3[320], badp[320];
    snprintf(d1, sizeof(d1), "%s/c1", td);
    mkdir_p_t(d1);
    snprintf(p1, sizeof(p1), "%s/hw_wrap.km3blob", d1);
    snprintf(p3, sizeof(p3), "%s/hw_wrap_eio.km3blob", d1);
    snprintf(badp, sizeof(badp), "%s/no_such_dir/hw_wrap.km3blob", d1);

    uint8_t blob[202];
    for (size_t i = 0; i < sizeof(blob); ++i) {
        blob[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);
    }

    atomic_store(&g_fsync_dir_calls, 0);
    atomic_store(&g_fsync_dir_inject_eio, 0);
    dijun_crypto_test_set_fsync_dir_hook(test_fsync_dir_hook);

    /* T1: Fresh create under umask(0) -> exact 0600, 202B content, dir fsync invoked, 0 leftover tmp */
    mode_t old_um = umask(0);
    int rc = dijun_crypto_test_write_create_new_atomic_0600(p1, blob, sizeof(blob));
    (void)umask(old_um);
    PCHECK(rc == 0, "T1 fresh renameat2(RENAME_NOREPLACE) create succeeds");
    PCHECK(atomic_load(&g_fsync_dir_calls) == 1, "T1 parent dir fsync invoked once");
    PCHECK(count_tmp_leftovers(d1) == 0, "T1 zero leftover .tmp files");

    struct stat st1;
    PCHECK(lstat(p1, &st1) == 0 && S_ISREG(st1.st_mode), "T1 target is regular file");
    PCHECK((st1.st_mode & 0777) == 0600, "T1 target mode strictly 0600 under umask(0)");
    PCHECK((size_t)st1.st_size == sizeof(blob), "T1 target size == 202 bytes");
    uint8_t rbuf[256];
    ssize_t rn = read_all_file(p1, rbuf, sizeof(rbuf));
    PCHECK(rn == (ssize_t)sizeof(blob) && memcmp(rbuf, blob, sizeof(blob)) == 0,
           "T1 target content byte-exact");

    /* T2: Existing target -> strict EEXIST, original content & inode untouched, 0 leftover tmp */
    uint8_t alt[202];
    memset(alt, 0xA5, sizeof(alt));
    errno = 0;
    int rc2 = dijun_crypto_test_write_create_new_atomic_0600(p1, alt, sizeof(alt));
    int err2 = errno;
    PCHECK(rc2 == -1 && err2 == EEXIST, "T2 existing target returns -1 with EEXIST");
    PCHECK(count_tmp_leftovers(d1) == 0, "T2 zero leftover .tmp after EEXIST");
    struct stat st2;
    PCHECK(lstat(p1, &st2) == 0 && st2.st_ino == st1.st_ino, "T2 original inode preserved");
    rn = read_all_file(p1, rbuf, sizeof(rbuf));
    PCHECK(rn == (ssize_t)sizeof(blob) && memcmp(rbuf, blob, sizeof(blob)) == 0,
           "T2 original 202B blob 100% uncorrupted");

    /* T3: Post-renameat2 dir fsync EIO -> returns -1/EIO while file exists for recovery barrier */
    atomic_store(&g_fsync_dir_inject_eio, 1);
    errno = 0;
    int rc3 = dijun_crypto_test_write_create_new_atomic_0600(p3, blob, sizeof(blob));
    int err3 = errno;
    atomic_store(&g_fsync_dir_inject_eio, 0);
    PCHECK(rc3 == -1 && err3 == EIO, "T3 dir fsync EIO propagated");
    struct stat st3;
    PCHECK(lstat(p3, &st3) == 0 && S_ISREG(st3.st_mode), "T3 target published before dir fsync failure");
    PCHECK(count_tmp_leftovers(d1) == 0, "T3 zero leftover .tmp after dir fsync failure");

    /* T4: Invalid / missing-parent error paths -> fail cleanly, zero leftovers */
    PCHECK(dijun_crypto_test_write_create_new_atomic_0600(NULL, blob, sizeof(blob)) == -1,
           "T4 NULL path rejected");
    PCHECK(dijun_crypto_test_write_create_new_atomic_0600("", blob, sizeof(blob)) == -1,
           "T4 empty path rejected");
    errno = 0;
    PCHECK(dijun_crypto_test_write_create_new_atomic_0600(badp, blob, sizeof(blob)) == -1 && errno == ENOENT,
           "T4 missing parent returns ENOENT");

    dijun_crypto_test_set_fsync_dir_hook(NULL);
}

struct race_crypto_arg {
    const char *path;
    uint8_t marker;
    atomic_int *wins;
    atomic_int *eexists;
    atomic_int *other_errs;
};

static void *race_crypto_worker(void *vp)
{
    struct race_crypto_arg *a = (struct race_crypto_arg *)vp;
    uint8_t data[202];
    memset(data, a->marker, sizeof(data));
    errno = 0;
    int rc = dijun_crypto_test_write_create_new_atomic_0600(a->path, data, sizeof(data));
    if (rc == 0) {
        atomic_fetch_add(a->wins, 1);
    } else if (errno == EEXIST) {
        atomic_fetch_add(a->eexists, 1);
    } else {
        atomic_fetch_add(a->other_errs, 1);
    }
    return NULL;
}

static void test_t5_concurrent_crypto_create_race(const char *td)
{
    char d[256], p[320];
    snprintf(d, sizeof(d), "%s/c_race", td);
    mkdir_p_t(d);
    snprintf(p, sizeof(p), "%s/hw_wrap.km3blob", d);

    atomic_int wins = 0, eexists = 0, other_errs = 0;
    pthread_t th[4];
    struct race_crypto_arg args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].path = p;
        args[i].marker = (uint8_t)(0x41 + i);
        args[i].wins = &wins;
        args[i].eexists = &eexists;
        args[i].other_errs = &other_errs;
        PCHECK(pthread_create(&th[i], NULL, race_crypto_worker, &args[i]) == 0, "T5 spawn race thread");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], NULL);
    }
    PCHECK(atomic_load(&wins) == 1, "T5 strictly 1 winner across 4 racing threads");
    PCHECK(atomic_load(&eexists) == 3, "T5 strictly 3 EEXIST losers");
    PCHECK(atomic_load(&other_errs) == 0, "T5 zero unexpected errors");
    PCHECK(count_tmp_leftovers(d) == 0, "T5 zero leftover .tmp after concurrent race");

    uint8_t rbuf[256];
    ssize_t rn = read_all_file(p, rbuf, sizeof(rbuf));
    PCHECK(rn == 202, "T5 winning file length == 202");
    bool uniform = (rn == 202 && rbuf[0] >= 0x41 && rbuf[0] <= 0x44);
    for (ssize_t i = 1; uniform && i < rn; ++i) {
        if (rbuf[i] != rbuf[0]) uniform = false;
    }
    PCHECK(uniform, "T5 winning file content atomically consistent (no torn bytes)");
}

struct race_cow_arg {
    const char *src;
    const char *dst;
    atomic_int *copied;
    atomic_int *skipped;
    atomic_int *errs;
};

static void *race_cow_worker(void *vp)
{
    struct race_cow_arg *a = (struct race_cow_arg *)vp;
    struct dijun_fp_cow_stats st;
    memset(&st, 0, sizeof(st));
    int rc = dijun_fp_seed_persist_cow(a->src, a->dst, &st);
    if (rc != 0) {
        atomic_fetch_add(a->errs, 1);
    } else {
        atomic_fetch_add(a->copied, (int)st.copied_files);
        atomic_fetch_add(a->skipped, (int)st.skipped_existing);
    }
    return NULL;
}

static void test_t6_to_t8_mfp_cow_seed(const char *td)
{
    char src[256], dst[256], sf[320], df[320];
    snprintf(src, sizeof(src), "%s/cow_src", td);
    snprintf(dst, sizeof(dst), "%s/cow_dst", td);
    mkdir_p_t(src);
    mkdir_p_t(dst);
    snprintf(sf, sizeof(sf), "%s/calib.bin", src);
    snprintf(df, sizeof(df), "%s/calib.bin", dst);

    const char *k_src_txt = "GOODIX_FACTORY_CALIB_V2";
    int fd = open(sf, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    PCHECK(fd >= 0 && write(fd, k_src_txt, strlen(k_src_txt)) == (ssize_t)strlen(k_src_txt),
           "T6 write factory calib source");
    if (fd >= 0) close(fd);

    /* T6: First CoW seed copies file cleanly with zero leftover .cow_seed_* */
    struct dijun_fp_cow_stats st1;
    memset(&st1, 0, sizeof(st1));
    PCHECK(dijun_fp_seed_persist_cow(src, dst, &st1) == 0 && st1.copied_files == 1u && st1.skipped_existing == 0u,
           "T6 fresh CoW seed copied 1 file via renameat2(RENAME_NOREPLACE)");
    PCHECK(count_tmp_leftovers(dst) == 0, "T6 zero leftover .cow_seed_* tmp");
    uint8_t rbuf[128];
    ssize_t rn = read_all_file(df, rbuf, sizeof(rbuf) - 1u);
    PCHECK(rn == (ssize_t)strlen(k_src_txt) && memcmp(rbuf, k_src_txt, (size_t)rn) == 0,
           "T6 copied content matches source");

    /* T7: Modify destination and re-seed -> existing file MUST remain 100% preserved */
    const char *k_user_txt = "USER_ENROLLED_TEMPLATE_KEEP_99";
    fd = open(df, O_WRONLY | O_TRUNC | O_CLOEXEC);
    PCHECK(fd >= 0 && write(fd, k_user_txt, strlen(k_user_txt)) == (ssize_t)strlen(k_user_txt),
           "T7 write user template to dst");
    if (fd >= 0) close(fd);

    struct dijun_fp_cow_stats st2;
    memset(&st2, 0, sizeof(st2));
    PCHECK(dijun_fp_seed_persist_cow(src, dst, &st2) == 0 && st2.copied_files == 0u && st2.skipped_existing == 1u,
           "T7 second CoW seed skips existing file");
    PCHECK(count_tmp_leftovers(dst) == 0, "T7 zero leftover .cow_seed_* tmp after skip");
    rn = read_all_file(df, rbuf, sizeof(rbuf) - 1u);
    PCHECK(rn == (ssize_t)strlen(k_user_txt) && memcmp(rbuf, k_user_txt, (size_t)rn) == 0,
           "T7 user template preserved untouched");

    /* T8: Concurrent multi-threaded CoW race on fresh destination */
    char dst_r[256], df_r[320];
    snprintf(dst_r, sizeof(dst_r), "%s/cow_race_dst", td);
    mkdir_p_t(dst_r);
    snprintf(df_r, sizeof(df_r), "%s/calib.bin", dst_r);

    atomic_int copied = 0, skipped = 0, errs = 0;
    pthread_t th[4];
    struct race_cow_arg a = { .src = src, .dst = dst_r, .copied = &copied, .skipped = &skipped, .errs = &errs };
    for (int i = 0; i < 4; ++i) {
        PCHECK(pthread_create(&th[i], NULL, race_cow_worker, &a) == 0, "T8 spawn cow race thread");
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], NULL);
    }
    PCHECK(atomic_load(&errs) == 0, "T8 zero errors across 4 concurrent CoW seed threads");
    PCHECK(atomic_load(&copied) == 1 && atomic_load(&skipped) == 3,
           "T8 strictly 1 copied + 3 skipped in concurrent CoW race");
    PCHECK(count_tmp_leftovers(dst_r) == 0, "T8 zero leftover .cow_seed_* after concurrent race");
    rn = read_all_file(df_r, rbuf, sizeof(rbuf) - 1u);
    PCHECK(rn == (ssize_t)strlen(k_src_txt) && memcmp(rbuf, k_src_txt, (size_t)rn) == 0,
           "T8 concurrent CoW destination content intact");
}

static bool file_has_active_link_call(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return true;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0) { fclose(fp); return true; }
    char *buf = (char *)calloc(1u, (size_t)sz + 1u);
    if (!buf) { fclose(fp); return true; }
    if (fread(buf, 1u, (size_t)sz, fp) != (size_t)sz) { free(buf); fclose(fp); return true; }
    fclose(fp);

    bool in_blk = false;
    bool in_line = false;
    bool found = false;
    for (long i = 0; i < sz; ++i) {
        if (in_blk) {
            if (buf[i] == '*' && i + 1 < sz && buf[i + 1] == '/') { in_blk = false; i++; }
            continue;
        }
        if (in_line) {
            if (buf[i] == '\n') in_line = false;
            continue;
        }
        if (buf[i] == '/' && i + 1 < sz && buf[i + 1] == '*') { in_blk = true; i++; continue; }
        if (buf[i] == '/' && i + 1 < sz && buf[i + 1] == '/') { in_line = true; i++; continue; }
        if ((i == 0 || !( (buf[i - 1] >= 'a' && buf[i - 1] <= 'z') ||
                          (buf[i - 1] >= 'A' && buf[i - 1] <= 'Z') ||
                          (buf[i - 1] >= '0' && buf[i - 1] <= '9') ||
                          buf[i - 1] == '_' || buf[i - 1] == '.' || buf[i - 1] == '>'))) {
            if (strncmp(buf + i, "link(", 5) == 0 || strncmp(buf + i, "linkat(", 7) == 0) {
                found = true;
                break;
            }
        }
    }
    free(buf);
    return found;
}

static void test_t9_static_zero_link_audit(const char *bsp_root)
{
    if (!bsp_root || !bsp_root[0]) return;
    char p1[512], p2[512];
    snprintf(p1, sizeof(p1), "%s/bsp/security-codesign/huks-mitee/sec_bridge/crypto_dyn.c", bsp_root);
    snprintf(p2, sizeof(p2), "%s/bsp/security-codesign/mfp-ctl/dijun_fp_mfp_ctl.c", bsp_root);
    PCHECK(!file_has_active_link_call(p1), "T9 crypto_dyn.c has zero active link()/linkat() calls");
    PCHECK(!file_has_active_link_call(p2), "T9 dijun_fp_mfp_ctl.c has zero active link()/linkat() calls");
}

int main(int argc, char **argv)
{
    const char *base = (argc > 1 && argv[1][0]) ? argv[1] : ".";
    const char *bsp_root = (argc > 2 && argv[2][0]) ? argv[2] : "";
    char td[128];
    snprintf(td, sizeof(td), "%s/r8r2_p01_%ld", base, (long)getpid());
    mkdir_p_t(td);

    int fd0 = count_open_fds();
    test_t1_to_t4_crypto_create_new_atomic(td);
    test_t5_concurrent_crypto_create_race(td);
    test_t6_to_t8_mfp_cow_seed(td);
    test_t9_static_zero_link_audit(bsp_root);
    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -1;
    PCHECK(fd_delta == 0, "T10 strict fd_delta == 0");

    int pass = atomic_load(&g_pass);
    int fail = atomic_load(&g_fail);
    printf("TEST_R8R2_P01_RENAMEAT2_NO_LINK pass=%d fail=%d fd_delta=%d\n", pass, fail, fd_delta);
    return (fail == 0) ? 0 : 1;
}
