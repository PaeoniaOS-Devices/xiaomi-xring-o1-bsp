/* SPDX-License-Identifier: MIT
 * test_zero_rec_auto_mkfs_f2fs.c - Comprehensive 3-mode (Normal / ASan+UBSan+LSan / TSan)
 * host unit & real f2fs-tools 1.17.0 integration test suite for Plan 2+:
 * Zero-Recovery Stage-1 automatic UFS-geometry mkfs.f2fs clean-install sentinel.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define DIJUN_LINE 480
#define DIJUN_NEWROOT "/mnt/hmos/usr"
#define DIJUN_USERDATA_STANDALONE_TEST 1

static int g_offline = 0;
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned g_stage_count = 0;
static unsigned g_sentinel_ok_logs = 0;
static unsigned g_sentinel_fail_logs = 0;
static unsigned g_sentinel_reject_logs = 0;
static char g_last_stage[DIJUN_LINE];

static void stage(const char *name, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void stage(const char *name, const char *fmt, ...)
{
    char buf[DIJUN_LINE];
    int n = snprintf(buf, sizeof(buf), "stage %s ", name ? name : "-");
    if (n < 0) n = 0;
    if ((size_t)n < sizeof(buf) && fmt != NULL) {
        va_list ap;
        va_start(ap, fmt);
        int m = vsnprintf(buf + n, sizeof(buf) - (size_t)n, fmt, ap);
        va_end(ap);
        if (m > 0) n += m;
    }
    if ((size_t)n >= sizeof(buf)) buf[sizeof(buf) - 1] = '\0';

    pthread_mutex_lock(&g_log_mu);
    g_stage_count++;
    snprintf(g_last_stage, sizeof(g_last_stage), "%s", buf);
    if (strstr(buf, "userdata-sentinel ") != NULL) {
        if (strstr(buf, "result=ok ") != NULL) g_sentinel_ok_logs++;
        if (strstr(buf, "result=fail ") != NULL) g_sentinel_fail_logs++;
        if (strstr(buf, "result=reject ") != NULL) g_sentinel_reject_logs++;
    }
    pthread_mutex_unlock(&g_log_mu);
}

static int g_inject_waitpid_err = 0;
static int g_inject_readdir_err = 0;

static pid_t test_waitpid_hook(pid_t pid, int *wstatus, int options)
{
    int inj = __atomic_load_n(&g_inject_waitpid_err, __ATOMIC_ACQUIRE);
    if (inj != 0) {
        int real_st = 0;
        while (waitpid(pid, &real_st, 0) < 0 && errno == EINTR) { }
        errno = inj;
        return -1;
    }
    return waitpid(pid, wstatus, options);
}

static struct dirent *test_readdir_hook(DIR *dir)
{
    int inj = __atomic_load_n(&g_inject_readdir_err, __ATOMIC_ACQUIRE);
    if (inj != 0) {
        errno = inj;
        return NULL;
    }
    return readdir(dir);
}

#define DIJUN_USERDATA_WAITPID(p, st, opt) test_waitpid_hook((p), (st), (opt))
#define DIJUN_USERDATA_READDIR(d) test_readdir_hook((d))
#include "userdata.inc"

static int g_passed = 0;
static int g_failed = 0;

#define TCHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s (errno=%d)\n", __FILE__, __LINE__, (msg), errno); \
        g_failed++; \
        return; \
    } \
    g_passed++; \
} while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        if (atoi(de->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static int write_exact(const char *path, const void *buf, size_t len, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int create_sparse_with_head(const char *path, uint64_t total_size,
                                   const uint8_t *head, size_t head_len)
{
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (ftruncate(fd, (off_t)total_size) != 0) {
        close(fd);
        return -1;
    }
    if (head && head_len > 0U) {
        size_t off = 0;
        while (off < head_len) {
            ssize_t w = pwrite(fd, head + off, head_len - off, (off_t)off);
            if (w < 0) {
                if (errno == EINTR) continue;
                close(fd);
                return -1;
            }
            off += (size_t)w;
        }
    }
    close(fd);
    return 0;
}

static int run_cmd_rc(const char *bin, char *const argv[])
{
    pid_t pid = fork();
    int st = 0;
    if (pid < 0) return -1;
    if (pid == 0) {
        int nfd = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (nfd >= 0) {
            (void)dup2(nfd, STDIN_FILENO);
            (void)dup2(nfd, STDOUT_FILENO);
            (void)dup2(nfd, STDERR_FILENO);
            if (nfd > STDERR_FILENO) close(nfd);
        }
        char *const envp[] = { (char *)"LC_ALL=C", NULL };
        execve(bin, argv, envp);
        _exit(127);
    }
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) { }
    return (WIFEXITED(st)) ? WEXITSTATUS(st) : -1;
}

/* Suite 1: Strict 4 KiB sentinel validation and exhaustive single-bit tamper rejection */
static void test_suite_sentinel_format(void)
{
    uint8_t buf[DIJUN_CLEAN_F2FS_SENTINEL_SIZE];
    dijun_clean_f2fs_sentinel_info_t info;

    TCHECK(dijun_clean_f2fs_sentinel_build(buf, DIJUN_F2FS_SENTINEL_FLAGS_DEFAULT) == 0,
           "build default 0x7 sentinel");
    TCHECK(dijun_clean_f2fs_sentinel_validate(buf, sizeof(buf), &info) == DIJUN_SENTINEL_MATCH,
           "validate default 0x7 sentinel");
    TCHECK(info.version == 1U && info.header_size == 64U && info.flags == 0x7U &&
           strcmp(info.profile_tag, "dijun-o1-f2fs17") == 0,
           "parsed sentinel metadata matches spec");
    TCHECK(dijun_ud_le32(buf + 0x400U) == 0U && dijun_ud_le16(buf + 0x438U) == 0U,
           "sentinel 0x400 and 0x438 strictly zero");

    /* Valid subsets retaining BIT(1) F2FS_INLINECRYPT_ANDROID */
    {
        uint8_t b2[4096];
        TCHECK(dijun_clean_f2fs_sentinel_build(b2, DIJUN_F2FS_SENTINEL_FLAG_F2FS_INLINECRYPT_ANDROID) == 0,
               "build flags=0x2");
        TCHECK(dijun_clean_f2fs_sentinel_validate(b2, sizeof(b2), &info) == DIJUN_SENTINEL_MATCH &&
               info.flags == 0x2U, "validate flags=0x2");
        TCHECK(dijun_clean_f2fs_sentinel_build(b2, 0U) == -1, "reject build flags=0");
        TCHECK(dijun_clean_f2fs_sentinel_build(b2, 0x8U) == -1, "reject build undefined flag bit");
        TCHECK(dijun_clean_f2fs_sentinel_build(b2, 0x1U) == -1, "reject build missing BIT(1)");
    }

    /* Every single byte flip in 0x00..0x3F (64 B header) MUST be rejected */
    for (size_t i = 0; i < 64U; ++i) {
        buf[i] ^= 0x01U;
        if (dijun_clean_f2fs_sentinel_validate(buf, sizeof(buf), NULL) == DIJUN_SENTINEL_MATCH) {
            fprintf(stderr, "[FAIL] header byte %zu flip accepted!\n", i);
            g_failed++;
            return;
        }
        buf[i] ^= 0x01U;
    }
    g_passed++;

    /* Representative & boundary tail flips in 0x40..0xFFF MUST be rejected */
    const size_t tail_offs[] = { 0x40U, 0x41U, 0x3FFU, 0x400U, 0x403U, 0x438U, 0x439U, 0x800U, 0xFFEU, 0xFFFU };
    for (size_t k = 0; k < sizeof(tail_offs) / sizeof(tail_offs[0]); ++k) {
        buf[tail_offs[k]] ^= 0x80U;
        TCHECK(dijun_clean_f2fs_sentinel_validate(buf, sizeof(buf), NULL) == DIJUN_SENTINEL_ERR_TAIL_NONZERO,
               "tail non-zero byte rejected");
        buf[tail_offs[k]] ^= 0x80U;
    }

    /* Forged valid-CRC bad fields MUST all be rejected */
    {
        uint8_t bad[4096];

        /* Bad version=2 with recomputed CRC */
        memcpy(bad, buf, sizeof(bad));
        dijun_sentinel_put_le32(bad + 0x10U, 2U);
        dijun_sentinel_put_le32(bad + 0x3CU, dijun_sentinel_crc32(bad, 60U));
        TCHECK(dijun_clean_f2fs_sentinel_validate(bad, sizeof(bad), NULL) == DIJUN_SENTINEL_ERR_VERSION,
               "bad version with valid CRC rejected");

        /* Bad header_size=128 with recomputed CRC */
        memcpy(bad, buf, sizeof(bad));
        dijun_sentinel_put_le32(bad + 0x14U, 128U);
        dijun_sentinel_put_le32(bad + 0x3CU, dijun_sentinel_crc32(bad, 60U));
        TCHECK(dijun_clean_f2fs_sentinel_validate(bad, sizeof(bad), NULL) == DIJUN_SENTINEL_ERR_HDR_SIZE,
               "bad header_size with valid CRC rejected");

        /* Undefined flag bit 0x8 with recomputed CRC */
        memcpy(bad, buf, sizeof(bad));
        dijun_sentinel_put_le32(bad + 0x18U, 0xFU);
        dijun_sentinel_put_le32(bad + 0x3CU, dijun_sentinel_crc32(bad, 60U));
        TCHECK(dijun_clean_f2fs_sentinel_validate(bad, sizeof(bad), NULL) == DIJUN_SENTINEL_ERR_FLAGS,
               "undefined flag bits with valid CRC rejected");

        /* Missing BIT(1) with recomputed CRC */
        memcpy(bad, buf, sizeof(bad));
        dijun_sentinel_put_le32(bad + 0x18U, 0x5U);
        dijun_sentinel_put_le32(bad + 0x3CU, dijun_sentinel_crc32(bad, 60U));
        TCHECK(dijun_clean_f2fs_sentinel_validate(bad, sizeof(bad), NULL) == DIJUN_SENTINEL_ERR_FLAGS,
               "missing BIT(1) with valid CRC rejected");

        /* Wrong profile_tag with recomputed CRC */
        memcpy(bad, buf, sizeof(bad));
        bad[0x1CU] = 'X';
        dijun_sentinel_put_le32(bad + 0x3CU, dijun_sentinel_crc32(bad, 60U));
        TCHECK(dijun_clean_f2fs_sentinel_validate(bad, sizeof(bad), NULL) == DIJUN_SENTINEL_ERR_PROFILE,
               "wrong profile_tag with valid CRC rejected");

        /* Non-zero reserved byte with recomputed CRC */
        memcpy(bad, buf, sizeof(bad));
        bad[0x30U] = 0x01U;
        dijun_sentinel_put_le32(bad + 0x3CU, dijun_sentinel_crc32(bad, 60U));
        TCHECK(dijun_clean_f2fs_sentinel_validate(bad, sizeof(bad), NULL) == DIJUN_SENTINEL_ERR_RESERVED,
               "non-zero reserved byte with valid CRC rejected");

        /* Wrong lengths, NULL, all-zero, F2FS, EXT4 */
        TCHECK(dijun_clean_f2fs_sentinel_validate(NULL, 4096U, NULL) == DIJUN_SENTINEL_ERR_LEN, "NULL rejected");
        TCHECK(dijun_clean_f2fs_sentinel_validate(buf, 4095U, NULL) == DIJUN_SENTINEL_ERR_LEN, "4095B rejected");
        TCHECK(dijun_clean_f2fs_sentinel_validate(buf, 2048U, NULL) == DIJUN_SENTINEL_ERR_LEN, "2048B rejected");

        memset(bad, 0, sizeof(bad));
        TCHECK(dijun_clean_f2fs_sentinel_validate(bad, sizeof(bad), NULL) == DIJUN_SENTINEL_ERR_MAGIC,
               "all-zero 4K block rejected");
        bad[0x400] = 0x10U; bad[0x401] = 0x20U; bad[0x402] = 0xF5U; bad[0x403] = 0xF2U;
        TCHECK(dijun_clean_f2fs_sentinel_validate(bad, sizeof(bad), NULL) == DIJUN_SENTINEL_ERR_MAGIC,
               "F2FS 4K block rejected");
        memset(bad, 0, sizeof(bad));
        bad[0x438] = 0x53U; bad[0x439] = 0xEFU;
        TCHECK(dijun_clean_f2fs_sentinel_validate(bad, sizeof(bad), NULL) == DIJUN_SENTINEL_ERR_MAGIC,
               "EXT4 4K block rejected");
    }
}

/* Suite 2: UFS sysfs geometry derivation (strict rec_storage_box.c parity + hardening) */
static void test_suite_ufs_sysfs_geom(const char *wd)
{
    const uint64_t m2 = 2ULL << 20;
    const uint64_t g512 = 512ULL << 30;

    /* Pure math */
    TCHECK(userdata_compute_f2fs_segs_per_sec(4096, 0, 2 * m2, g512) == 2U, "4MiB discard -> -s 2");
    TCHECK(userdata_compute_f2fs_segs_per_sec(4096, 0, 4 * m2, g512) == 4U, "8MiB discard -> -s 4");
    TCHECK(userdata_compute_f2fs_segs_per_sec(4096, 0, 16 * m2, g512) == 16U, "32MiB discard -> -s 16");
    TCHECK(userdata_compute_f2fs_segs_per_sec(4096, 0, 64 * m2, g512) == 16U, "128MiB discard capped at -s 16");
    TCHECK(userdata_compute_f2fs_segs_per_sec(4096, 4 * m2, 0, g512) == 4U, "opt_io fallback -> -s 4");
    TCHECK(userdata_compute_f2fs_segs_per_sec(4096, 0, 3 * m2, g512) == 1U, "non-pow2 6MiB -> -s 1");

    /* 32-section reserve clamp on small volumes */
    TCHECK(userdata_compute_f2fs_segs_per_sec(4096, 0, 16 * m2, 64ULL << 20) == 1U, "64MiB clamps to -s 1");
    TCHECK(userdata_compute_f2fs_segs_per_sec(4096, 0, 16 * m2, 128ULL << 20) == 2U, "128MiB clamps to -s 2");
    TCHECK(userdata_compute_f2fs_segs_per_sec(4096, 0, 16 * m2, 256ULL << 20) == 4U, "256MiB clamps to -s 4");
    TCHECK(userdata_compute_f2fs_segs_per_sec(4096, 0, 16 * m2, 512ULL << 20) == 8U, "512MiB clamps to -s 8");
    TCHECK(userdata_compute_f2fs_segs_per_sec(4096, 0, 16 * m2, 1024ULL << 20) == 16U, "1024MiB allows -s 16");

    /* Fake sysfs tree with parent partition queue, symlink/FIFO/malformed/escape rejection */
    char sysroot[512], p[640], p2[640];
    snprintf(sysroot, sizeof(sysroot), "%s/fake_sys", wd);
    (void)mkdir(sysroot, 0755);
    snprintf(p, sizeof(p), "%s/dev", sysroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/dev/block", sysroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices", sysroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/sda", sysroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/sda/queue", sysroot); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/devices/sda/sda88", sysroot); (void)mkdir(p, 0755);

    snprintf(p, sizeof(p), "%s/devices/sda/queue/physical_block_size", sysroot);
    TCHECK(write_exact(p, "4096\n", 5U, 0644) == 0, "write pbs");
    snprintf(p, sizeof(p), "%s/devices/sda/queue/optimal_io_size", sysroot);
    TCHECK(write_exact(p, "16777216\n", 9U, 0644) == 0, "write opt_io 16MiB");
    snprintf(p, sizeof(p), "%s/devices/sda/queue/discard_granularity", sysroot);
    TCHECK(write_exact(p, "8388608\n", 8U, 0644) == 0, "write disc_gran 8MiB");

    snprintf(p, sizeof(p), "%s/dev/block/8:88", sysroot);
    (void)unlink(p);
    TCHECK(symlink("../../devices/sda/sda88", p) == 0, "symlink partition 8:88 -> sda/sda88");

    TCHECK(userdata_probe_f2fs_segs_per_sec_dev(sysroot, 8U, 88U, g512) == 4U,
           "partition 8:88 ascends to parent queue discard_granularity 8MiB -> -s 4");

    /* Malformed discard_granularity MUST fail safe to -s 1 (NOT silently fall back to opt_io 16MiB) */
    snprintf(p, sizeof(p), "%s/devices/sda/queue/discard_granularity", sysroot);
    TCHECK(write_exact(p, "8388608bad\n", 11U, 0644) == 0, "write malformed disc_gran");
    TCHECK(userdata_probe_f2fs_segs_per_sec_dev(sysroot, 8U, 88U, g512) == 1U,
           "malformed disc_gran fails safe to -s 1");

    /* Symlink discard_granularity -> fail safe -s 1 */
    (void)unlink(p);
    snprintf(p2, sizeof(p2), "%s/devices/sda/queue/optimal_io_size", sysroot);
    TCHECK(symlink(p2, p) == 0, "symlink disc_gran");
    TCHECK(userdata_probe_f2fs_segs_per_sec_dev(sysroot, 8U, 88U, g512) == 1U,
           "symlink disc_gran fails safe to -s 1");

    /* FIFO discard_granularity -> non-blocking fail safe -s 1 */
    (void)unlink(p);
    TCHECK(mkfifo(p, 0600) == 0, "fifo disc_gran");
    TCHECK(userdata_probe_f2fs_segs_per_sec_dev(sysroot, 8U, 88U, g512) == 1U,
           "FIFO disc_gran fails safe to -s 1 without blocking");

    /* Restore valid 8 MiB discard_granularity for later E2E tests */
    (void)unlink(p);
    TCHECK(write_exact(p, "8388608\n", 8U, 0644) == 0, "restore disc_gran 8MiB");

    /* Escape symlink outside sys_root -> rejected (-s 1) */
    snprintf(p, sizeof(p), "%s/outside_dev", wd); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/outside_dev/queue", wd); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/outside_dev/queue/discard_granularity", wd);
    TCHECK(write_exact(p, "16777216\n", 9U, 0644) == 0, "write outside disc_gran");
    snprintf(p, sizeof(p), "%s/dev/block/8:99", sysroot);
    snprintf(p2, sizeof(p2), "%s/outside_dev", wd);
    (void)unlink(p);
    TCHECK(symlink(p2, p) == 0, "symlink escape 8:99");
    TCHECK(userdata_probe_f2fs_segs_per_sec_dev(sysroot, 8U, 99U, g512) == 1U,
           "sysfs escape symlink rejected (-s 1)");
}

/* Suite 3: Strict target allowlist anti-hijack */
static void test_suite_target_allowlist(const char *wd)
{
    char res[PATH_MAX];
    char good_f[512], sym_f[512], bad_f[512];

    snprintf(good_f, sizeof(good_f), "%s/test_userdata_allow.img", wd);
    snprintf(sym_f, sizeof(sym_f), "%s/test_userdata_sym.img", wd);
    TCHECK(write_exact(good_f, "x", 1U, 0600) == 0, "create test_userdata_allow.img");
    (void)unlink(sym_f);
    TCHECK(symlink(good_f, sym_f) == 0, "create symlink test_userdata_sym.img");

    /* Live mode rejects regular files and all non-userdata paths */
    TCHECK(userdata_sentinel_target_allowed(good_f, 0, res, sizeof(res)) == 0,
           "live mode rejects test regular file");
    TCHECK(userdata_sentinel_target_allowed("/dev/block/by-name/persist", 0, res, sizeof(res)) == 0,
           "live mode rejects persist");
    TCHECK(userdata_sentinel_target_allowed("/dev/block/by-name/metadata", 0, res, sizeof(res)) == 0,
           "live mode rejects metadata");
    TCHECK(userdata_sentinel_target_allowed("/dev/block/by-name/super", 0, res, sizeof(res)) == 0,
           "live mode rejects super");
    TCHECK(userdata_sentinel_target_allowed("/dev/block/by-name/nvdata", 0, res, sizeof(res)) == 0,
           "live mode rejects nvdata");
    TCHECK(userdata_sentinel_target_allowed("/dev/block/by-name/nvcfg", 0, res, sizeof(res)) == 0,
           "live mode rejects nvcfg");
    TCHECK(userdata_sentinel_target_allowed("/dev/block/by-name/misc", 0, res, sizeof(res)) == 0,
           "live mode rejects misc");
    TCHECK(userdata_sentinel_target_allowed("/dev/block/sda1", 0, res, sizeof(res)) == 0,
           "live mode rejects raw sda1");

    /* Test mode accepts regular userdata file, rejects symlinks and forbidden basenames */
    TCHECK(userdata_sentinel_target_allowed(good_f, 1, res, sizeof(res)) == 1,
           "test mode accepts regular userdata file");
    TCHECK(userdata_sentinel_target_allowed(sym_f, 1, res, sizeof(res)) == 0,
           "test mode rejects symlink to userdata");

    static const char *const k_bad_names[] = {
        "persist.img", "nvdata.img", "nvcfg.img", "super.img",
        "metadata.img", "misc.img", "boot_a.img", "userdata_persist.img",
        "userdata_metadata.img", "userdata_super.img", "random.img"
    };
    for (size_t i = 0; i < sizeof(k_bad_names) / sizeof(k_bad_names[0]); ++i) {
        snprintf(bad_f, sizeof(bad_f), "%s/%s", wd, k_bad_names[i]);
        TCHECK(write_exact(bad_f, "x", 1U, 0600) == 0, "create bad target");
        TCHECK(userdata_sentinel_target_allowed(bad_f, 1, res, sizeof(res)) == 0,
               "test mode rejects forbidden partition name");
    }
    TCHECK(userdata_sentinel_target_allowed("/tmp/../tmp/userdata.img", 1, res, sizeof(res)) == 0,
           "rejects .. traversal");
    TCHECK(userdata_sentinel_target_allowed("relative_userdata.img", 1, res, sizeof(res)) == 0,
           "rejects relative path");

    /* P1-2: sysfs uevent PARTNAME=userdata verification (rejects sda1/dm-0/persist/symlink/FIFO/escape) */
    {
        char sysroot[512], p[640], p2[640];
        const char *u88 = "MAJOR=8\nMINOR=88\nDEVNAME=sda88\nDEVTYPE=partition\nPARTN=88\nPARTNAME=userdata\n";
        const char *u89 = "MAJOR=8\nMINOR=89\nDEVNAME=sda89\nPARTNAME=persist\n";
        const char *u90 = "MAJOR=8\nMINOR=90\nPARTNAME=userdata_bak\n";
        const char *u91 = "MAJOR=253\nMINOR=0\nDEVNAME=dm-0\nDEVTYPE=disk\n";
        const char *u99 = "MAJOR=8\nMINOR=99\nPARTNAME=userdata\n";
        snprintf(sysroot, sizeof(sysroot), "%s/fake_sys", wd);

        /* 8:88 -> valid PARTNAME=userdata */
        snprintf(p, sizeof(p), "%s/devices/sda/sda88/uevent", sysroot);
        TCHECK(write_exact(p, u88, strlen(u88), 0644) == 0,
               "write 8:88 PARTNAME=userdata uevent");
        TCHECK(userdata_sysfs_dev_is_userdata_part(sysroot, 8U, 88U) == 1,
               "sysfs uevent PARTNAME=userdata accepted");

        /* 8:89 -> PARTNAME=persist rejected */
        snprintf(p, sizeof(p), "%s/devices/sda/sda89", sysroot); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/devices/sda/sda89/uevent", sysroot);
        TCHECK(write_exact(p, u89, strlen(u89), 0644) == 0,
               "write 8:89 PARTNAME=persist");
        snprintf(p, sizeof(p), "%s/dev/block/8:89", sysroot); (void)unlink(p);
        TCHECK(symlink("../../devices/sda/sda89", p) == 0, "symlink 8:89");
        TCHECK(userdata_sysfs_dev_is_userdata_part(sysroot, 8U, 89U) == 0,
               "sysfs uevent PARTNAME=persist rejected");

        /* 8:90 -> PARTNAME=userdata_bak (prefix spoof) rejected */
        snprintf(p, sizeof(p), "%s/devices/sda/sda90", sysroot); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/devices/sda/sda90/uevent", sysroot);
        TCHECK(write_exact(p, u90, strlen(u90), 0644) == 0,
               "write 8:90 PARTNAME=userdata_bak");
        snprintf(p, sizeof(p), "%s/dev/block/8:90", sysroot); (void)unlink(p);
        TCHECK(symlink("../../devices/sda/sda90", p) == 0, "symlink 8:90");
        TCHECK(userdata_sysfs_dev_is_userdata_part(sysroot, 8U, 90U) == 0,
               "sysfs uevent PARTNAME=userdata_bak rejected");

        /* 8:91 -> whole disk / dm-0 without PARTNAME rejected */
        snprintf(p, sizeof(p), "%s/devices/sda/dm0", sysroot); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/devices/sda/dm0/uevent", sysroot);
        TCHECK(write_exact(p, u91, strlen(u91), 0644) == 0,
               "write dm0 uevent without PARTNAME");
        snprintf(p, sizeof(p), "%s/dev/block/8:91", sysroot); (void)unlink(p);
        TCHECK(symlink("../../devices/sda/dm0", p) == 0, "symlink 8:91");
        TCHECK(userdata_sysfs_dev_is_userdata_part(sysroot, 8U, 91U) == 0,
               "sysfs uevent without PARTNAME (dm-0/sda) rejected");

        /* 8:92 -> symlinked uevent rejected via O_NOFOLLOW */
        snprintf(p, sizeof(p), "%s/devices/sda/sda92", sysroot); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/devices/sda/sda92/uevent", sysroot); (void)unlink(p);
        snprintf(p2, sizeof(p2), "%s/devices/sda/sda88/uevent", sysroot);
        TCHECK(symlink(p2, p) == 0, "symlink 8:92 uevent");
        snprintf(p, sizeof(p), "%s/dev/block/8:92", sysroot); (void)unlink(p);
        TCHECK(symlink("../../devices/sda/sda92", p) == 0, "symlink 8:92");
        TCHECK(userdata_sysfs_dev_is_userdata_part(sysroot, 8U, 92U) == 0,
               "symlinked sysfs uevent rejected");

        /* 8:93 -> FIFO uevent rejected non-blocking */
        snprintf(p, sizeof(p), "%s/devices/sda/sda93", sysroot); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/devices/sda/sda93/uevent", sysroot); (void)unlink(p);
        TCHECK(mkfifo(p, 0600) == 0, "fifo 8:93 uevent");
        snprintf(p, sizeof(p), "%s/dev/block/8:93", sysroot); (void)unlink(p);
        TCHECK(symlink("../../devices/sda/sda93", p) == 0, "symlink 8:93");
        TCHECK(userdata_sysfs_dev_is_userdata_part(sysroot, 8U, 93U) == 0,
               "FIFO sysfs uevent rejected without blocking");

        /* 8:99 -> outside_dev escape with forged PARTNAME=userdata rejected */
        snprintf(p, sizeof(p), "%s/outside_dev/uevent", wd);
        TCHECK(write_exact(p, u99, strlen(u99), 0644) == 0,
               "write outside forged PARTNAME=userdata");
        TCHECK(userdata_sysfs_dev_is_userdata_part(sysroot, 8U, 99U) == 0,
               "sysfs escape symlink with PARTNAME=userdata rejected");
    }
}

/* Suite 4: Safe /metadata recursive cleanup (preserves lost+found, never follows symlinks) */
static void test_suite_metadata_safe_clean(const char *wd)
{
    char mnt[512], out_dir[512], out_file[512], out_inner[512], p[640], lf_keep[640], sym_mnt[512];
    unsigned removed = 0;
    int kept_lf = 0;

    snprintf(mnt, sizeof(mnt), "%s/metadata", wd);
    snprintf(out_dir, sizeof(out_dir), "%s/outside_victim_dir", wd);
    snprintf(out_inner, sizeof(out_inner), "%s/precious_inside.txt", out_dir);
    snprintf(out_file, sizeof(out_file), "%s/outside_victim_file.txt", wd);
    snprintf(sym_mnt, sizeof(sym_mnt), "%s/metadata_symlink", wd);

    (void)mkdir(mnt, 0755);
    (void)mkdir(out_dir, 0755);
    TCHECK(write_exact(out_inner, "KEEP_OUTSIDE_DIR", 16U, 0644) == 0, "create outside dir canary");
    TCHECK(write_exact(out_file, "KEEP_OUTSIDE_FILE", 17U, 0644) == 0, "create outside file canary");

    /* Populate /metadata with lost+found, nested encryption dirs, files, and hostile symlinks */
    snprintf(p, sizeof(p), "%s/lost+found", mnt); (void)mkdir(p, 0700);
    snprintf(lf_keep, sizeof(lf_keep), "%s/lost+found/preserve_me", mnt);
    TCHECK(write_exact(lf_keep, "LF_OK", 5U, 0600) == 0, "create lost+found canary");

    snprintf(p, sizeof(p), "%s/vold", mnt); (void)mkdir(p, 0700);
    snprintf(p, sizeof(p), "%s/vold/metadata_encryption", mnt); (void)mkdir(p, 0700);
    snprintf(p, sizeof(p), "%s/vold/metadata_encryption/key", mnt); (void)mkdir(p, 0700);
    snprintf(p, sizeof(p), "%s/vold/metadata_encryption/key/encrypted_key", mnt);
    TCHECK(write_exact(p, "OLD_KEY_BYTES", 13U, 0600) == 0, "create old metadata key");

    snprintf(p, sizeof(p), "%s/huks_old.blob", mnt);
    TCHECK(write_exact(p, "OLD_HUKS", 8U, 0600) == 0, "create old huks blob");

    snprintf(p, sizeof(p), "%s/evil_dir_link", mnt);
    (void)unlink(p);
    TCHECK(symlink(out_dir, p) == 0, "create hostile dir symlink inside metadata");
    snprintf(p, sizeof(p), "%s/evil_file_link", mnt);
    (void)unlink(p);
    TCHECK(symlink(out_file, p) == 0, "create hostile file symlink inside metadata");

    /* require_mountpoint=1 MUST fail closed (EXDEV) on non-mountpoint temp directory */
    errno = 0;
    TCHECK(userdata_clean_metadata_dir_safe(mnt, 1, &removed, &kept_lf) == -1 && errno == EXDEV,
           "require_mountpoint=1 rejects unmounted temp dir with EXDEV");

    /* Symlink mountpoint MUST fail closed (ELOOP or ENOTDIR on O_DIRECTORY|O_NOFOLLOW) */
    (void)unlink(sym_mnt);
    TCHECK(symlink(mnt, sym_mnt) == 0, "symlink metadata_symlink");
    errno = 0;
    TCHECK(userdata_clean_metadata_dir_safe(sym_mnt, 0, &removed, &kept_lf) == -1 &&
           (errno == ELOOP || errno == ENOTDIR),
           "symlink metadata root rejected with ELOOP/ENOTDIR");
    TCHECK(userdata_clean_metadata_dir_safe("/", 0, &removed, &kept_lf) == -1 && errno == EINVAL,
           "root '/' rejected");
    TCHECK(userdata_clean_metadata_dir_safe(out_dir, 0, &removed, &kept_lf) == -1 && errno == EINVAL,
           "non-metadata dir rejected");

    /* P1-1: trailing slash MUST be rejected with EINVAL (prevents O_NOFOLLOW symlink deref) */
    {
        char mnt_slash[640], sym_slash[640];
        snprintf(mnt_slash, sizeof(mnt_slash), "%s/", mnt);
        snprintf(sym_slash, sizeof(sym_slash), "%s/", sym_mnt);
        errno = 0;
        TCHECK(userdata_clean_metadata_dir_safe(mnt_slash, 0, &removed, &kept_lf) == -1 && errno == EINVAL,
               "trailing slash on metadata path rejected with EINVAL");
        errno = 0;
        TCHECK(userdata_clean_metadata_dir_safe(sym_slash, 0, &removed, &kept_lf) == -1 && errno == EINVAL,
               "trailing slash on symlinked metadata path rejected with EINVAL");
    }

    /* Real clean (require_mountpoint=0 in host test) */
    TCHECK(userdata_clean_metadata_dir_safe(mnt, 0, &removed, &kept_lf) == 0,
           "clean metadata dir succeeds");
    TCHECK(kept_lf == 1 && removed >= 7U, "preserved lost+found and removed nested entries + symlinks");
    TCHECK(access(lf_keep, F_OK) == 0, "lost+found/preserve_me still exists");
    TCHECK(access(out_inner, F_OK) == 0, "outside_victim_dir/precious_inside.txt untouched");
    TCHECK(access(out_file, F_OK) == 0, "outside_victim_file.txt untouched");

    /* Verify only lost+found remains in mnt */
    {
        DIR *d = opendir(mnt);
        struct dirent *de;
        int extra = 0;
        TCHECK(d != NULL, "opendir cleaned metadata");
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
                strcmp(de->d_name, "lost+found") == 0) {
                continue;
            }
            extra++;
        }
        closedir(d);
        TCHECK(extra == 0, "zero residual entries left outside lost+found");
    }
}

/* Mock mount/statfs for chaining into KB-5 userdata_probe_and_mount_ops() after sentinel format */
static int g_e2e_mount_calls = 0;
static char g_e2e_last_opts[256];
static int e2e_mock_mount(const char *src, const char *dst, const char *fstype,
                          unsigned long flags, const char *data)
{
    (void)src; (void)dst; (void)flags;
    g_e2e_mount_calls++;
    if (strcmp(fstype, "f2fs") != 0 || !data || !userdata_f2fs_opts_has_token(data, "inlinecrypt")) {
        errno = EINVAL;
        return -1;
    }
    snprintf(g_e2e_last_opts, sizeof(g_e2e_last_opts), "%s", data);
    return 0;
}

static int e2e_mock_statfs(const char *mnt, unsigned long *out_ftype,
                           unsigned long *out_blocks, unsigned long *out_bsize)
{
    (void)mnt;
    if (out_ftype) *out_ftype = DIJUN_F2FS_SUPER_MAGIC;
    if (out_blocks) *out_blocks = 16384UL;
    if (out_bsize) *out_bsize = 4096UL;
    return 0;
}

/* Suite 5: Real E2E formatting with compiled host f2fs-tools 1.17.0 (64 MiB & 256 MiB) */
static void test_suite_real_mkfs_e2e(const char *wd, const char *mkfs_bin, const char *fsck_bin)
{
    uint8_t sentinel[DIJUN_CLEAN_F2FS_SENTINEL_SIZE];
    char img64[512], img256[512], sysroot[512], meta_mnt[512], p[640], outside_c[512];
    dijun_ud_sentinel_cfg_t cfg;
    dijun_ud_sentinel_result_t sres;
    uint8_t after[4096];

    TCHECK(dijun_clean_f2fs_sentinel_build(sentinel, DIJUN_F2FS_SENTINEL_FLAGS_DEFAULT) == 0,
           "build E2E 4K sentinel");
    snprintf(sysroot, sizeof(sysroot), "%s/fake_sys", wd);
    snprintf(meta_mnt, sizeof(meta_mnt), "%s/metadata", wd);
    snprintf(outside_c, sizeof(outside_c), "%s/outside_victim_file.txt", wd);

    /* Repopulate /metadata with old encryption key + hostile symlink */
    snprintf(p, sizeof(p), "%s/vold", meta_mnt); (void)mkdir(p, 0700);
    snprintf(p, sizeof(p), "%s/vold/old_key.bin", meta_mnt);
    TCHECK(write_exact(p, "STALE_61832_KEY", 15U, 0600) == 0, "seed stale /metadata key");
    snprintf(p, sizeof(p), "%s/bad_sym", meta_mnt);
    (void)unlink(p);
    TCHECK(symlink(outside_c, p) == 0, "seed hostile symlink in /metadata");

    /* 5A) 64 MiB image with sysfs 8 MiB discard -> clamped to -s 1 -> real mkfs.f2fs 1.17.0 */
    snprintf(img64, sizeof(img64), "%s/e2e_userdata_64m.img", wd);
    TCHECK(create_sparse_with_head(img64, 64ULL << 20, sentinel, sizeof(sentinel)) == 0,
           "create 64 MiB userdata with 4 KiB sentinel");

    memset(&cfg, 0, sizeof(cfg));
    cfg.mkfs_bin = mkfs_bin;
    cfg.sys_root = sysroot;
    cfg.metadata_mnt = meta_mnt;
    cfg.require_metadata_mountpoint = 0;
    cfg.allow_regular_file = 1;
    cfg.has_override_dev = 1;
    cfg.override_maj = 8U;
    cfg.override_min = 88U;
    cfg.timeout_ms = 60000ULL;

    TCHECK(userdata_sentinel_consume_and_format(img64, &cfg, &sres) == 1,
           "64 MiB sentinel triggers real mkfs.f2fs and succeeds");
    TCHECK(sres.triggered == 1 && sres.formatted_ok == 1 && sres.segs_per_sec == 1U &&
           sres.post_f2fs_magic == DIJUN_F2FS_SUPER_MAGIC && sres.metadata_cleaned == 1U &&
           sres.metadata_kept_lost_found == 1,
           "64 MiB result metadata accurate (segs=1, metadata cleaned, lost+found kept)");
    TCHECK(access(outside_c, F_OK) == 0, "outside symlink target still untouched after E2E clean");

    /* Inspect real on-disk F2FS superblock */
    TCHECK(userdata_pread_exact_4k(img64, 1, after) == 0, "re-read formatted 64 MiB head");
    TCHECK(memcmp(after, DIJUN_CLEAN_F2FS_SENTINEL_MAGIC, 16U) != 0, "sentinel magic overwritten");
    TCHECK(dijun_ud_le32(after + 0x400U) == DIJUN_F2FS_SUPER_MAGIC, "F2FS magic 0xF2F52010 at 0x400");
    TCHECK(dijun_ud_le32(after + 0x418U) == 1U, "on-disk sb->segs_per_sec == 1");
    {
        /* struct f2fs_super_block.feature is at offset 2180 (0x884) inside superblock -> 0x400 + 0x884 = 0xC84.
         * F2FS feature bits: ENCRYPT(0x1)|EXTRA_ATTR(0x8)|PRJQUOTA(0x10)|INODE_CHKSUM(0x20)|
         * VERITY(0x400)|SB_CHKSUM(0x800)|CASEFOLD(0x1000) == 0x1C39 */
        uint32_t feat = dijun_ud_le32(after + 0x400U + 2180U);
        const uint32_t want = 0x0001U | 0x0008U | 0x0010U | 0x0020U | 0x0400U | 0x0800U | 0x1000U;
        TCHECK((feat & want) == want, "on-disk F2FS superblock has encrypt/casefold/verity/extra_attr/chksum/prjquota");
        /* RFC 4122 v4 non-zero UUID at 0x400 + 108 */
        const uint8_t *uu = after + 0x400U + 108U;
        TCHECK(((uu[6] >> 4) == 4U) && ((uu[8] >> 6) == 2U), "on-disk sb->uuid is RFC 4122 v4");
    }

    /* Real fsck.f2fs -a and -f -y on freshly formatted 64 MiB F2FS */
    {
        char *const av_a[] = { (char *)"fsck.f2fs", (char *)"-a", img64, NULL };
        char *const av_fy[] = { (char *)"fsck.f2fs", (char *)"-f", (char *)"-y", img64, NULL };
        TCHECK(run_cmd_rc(fsck_bin, av_a) == 0, "real fsck.f2fs -a passes on 64 MiB formatted F2FS");
        TCHECK(run_cmd_rc(fsck_bin, av_fy) == 0, "real fsck.f2fs -f -y passes on 64 MiB formatted F2FS");
    }

    /* Second boot idempotence: MUST NOT reformat! */
    {
        uint8_t uuid_before[16];
        uint8_t after2[4096];
        memcpy(uuid_before, after + 0x400U + 108U, 16U);
        dijun_ud_sentinel_result_t sres2;
        TCHECK(userdata_sentinel_consume_and_format(img64, &cfg, &sres2) == 0,
               "second boot returns 0 (no sentinel)");
        TCHECK(sres2.triggered == 0 && sres2.formatted_ok == 0 && sres2.mkfs.invoked == 0,
               "second boot never invokes mkfs.f2fs");
        TCHECK(userdata_pread_exact_4k(img64, 1, after2) == 0 &&
               memcmp(after2 + 0x400U + 108U, uuid_before, 16U) == 0,
               "second boot preserves exact F2FS UUID untouched");
    }

    /* Chain directly into KB-5 userdata_probe_and_mount_ops() -> F2FS inlinecrypt mount */
    {
        const dijun_ud_ops_t ud_ops = {
            userdata_real_pread_sb,
            NULL,
            e2e_mock_mount,
            e2e_mock_statfs,
            NULL,
        };
        dijun_ud_mount_result_t mres;
        g_e2e_mount_calls = 0;
        TCHECK(userdata_probe_and_mount_ops(img64, "/mnt/hmos/usr/data", &ud_ops, &mres) == 0,
               "seamless handoff to KB-5 userdata_probe_and_mount_ops succeeds");
        TCHECK(mres.detected == DIJUN_UD_FS_F2FS && g_e2e_mount_calls == 1 &&
               userdata_f2fs_opts_has_token(g_e2e_last_opts, "inlinecrypt"),
               "mounted freshly formatted /data with inlinecrypt");
    }

    /* 5B) 256 MiB image with sysfs 8 MiB discard -> -s 4 -> real mkfs.f2fs 1.17.0 */
    snprintf(img256, sizeof(img256), "%s/e2e_userdata_256m.img", wd);
    TCHECK(create_sparse_with_head(img256, 256ULL << 20, sentinel, sizeof(sentinel)) == 0,
           "create 256 MiB userdata with 4 KiB sentinel");
    TCHECK(userdata_sentinel_consume_and_format(img256, &cfg, &sres) == 1,
           "256 MiB sentinel triggers real mkfs.f2fs with -s 4");
    TCHECK(sres.segs_per_sec == 4U && sres.formatted_ok == 1, "256 MiB derived segs_per_sec == 4");
    TCHECK(userdata_pread_exact_4k(img256, 1, after) == 0 &&
           dijun_ud_le32(after + 0x400U) == DIJUN_F2FS_SUPER_MAGIC &&
           dijun_ud_le32(after + 0x418U) == 4U,
           "256 MiB on-disk sb->segs_per_sec == 4");
    {
        char *const av_a[] = { (char *)"fsck.f2fs", (char *)"-a", img256, NULL };
        TCHECK(run_cmd_rc(fsck_bin, av_a) == 0, "real fsck.f2fs -a passes on 256 MiB -s 4 F2FS");
    }

    (void)unlink(img64);
    (void)unlink(img256);
}

/* Suite 6: Full negative / adversarial Fail-Closed matrix */
static void test_suite_adversarial_fail_closed(const char *wd, const char *mkfs_bin)
{
    uint8_t sentinel[4096], buf[4096];
    char img[512], persist_img[512], meta_mnt[512], sentinel_canary[640];
    char sc_fail[512], sc_sig[512], sc_hang[512], sc_noop[512], sc_zero_uuid[512];
    dijun_ud_sentinel_cfg_t cfg;
    dijun_ud_sentinel_result_t sres;

    TCHECK(dijun_clean_f2fs_sentinel_build(sentinel, DIJUN_F2FS_SENTINEL_FLAGS_DEFAULT) == 0, "build sentinel");
    snprintf(img, sizeof(img), "%s/neg_userdata.img", wd);
    snprintf(persist_img, sizeof(persist_img), "%s/persist.img", wd);
    snprintf(meta_mnt, sizeof(meta_mnt), "%s/metadata", wd);
    snprintf(sentinel_canary, sizeof(sentinel_canary), "%s/canary_untouched.dat", meta_mnt);

    snprintf(sc_fail, sizeof(sc_fail), "%s/mkfs_fail.sh", wd);
    snprintf(sc_sig, sizeof(sc_sig), "%s/mkfs_sig.sh", wd);
    snprintf(sc_hang, sizeof(sc_hang), "%s/mkfs_hang.sh", wd);
    snprintf(sc_noop, sizeof(sc_noop), "%s/mkfs_noop.sh", wd);
    snprintf(sc_zero_uuid, sizeof(sc_zero_uuid), "%s/mkfs_zero_uuid.sh", wd);

    {
        const char *b_fail = "#!/bin/sh\necho 'Error: io fail'\nexit 1\n";
        const char *b_sig  = "#!/bin/sh\nkill -KILL $$\n";
        const char *b_hang = "#!/bin/sh\nsleep 10\n";
        const char *b_noop = "#!/bin/sh\nexit 0\n";
        TCHECK(write_exact(sc_fail, b_fail, strlen(b_fail), 0700) == 0, "write sc_fail");
        TCHECK(write_exact(sc_sig, b_sig, strlen(b_sig), 0700) == 0, "write sc_sig");
        TCHECK(write_exact(sc_hang, b_hang, strlen(b_hang), 0700) == 0, "write sc_hang");
        TCHECK(write_exact(sc_noop, b_noop, strlen(b_noop), 0700) == 0, "write sc_noop");
    }
    {
        const char *body =
            "#!/bin/sh\n"
            "for a in \"$@\"; do dev=\"$a\"; done\n"
            "python3 -c \"import sys; p=sys.argv[1]; f=open(p,'r+b'); "
            "b=bytearray(4096); b[0x400:0x404]=b'\\x10\\x20\\xf5\\xf2'; f.seek(0); f.write(b); f.close()\" \"$dev\"\n"
            "exit 0\n";
        TCHECK(write_exact(sc_zero_uuid, body, strlen(body), 0700) == 0, "write sc_zero_uuid");
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.mkfs_bin = mkfs_bin;
    cfg.metadata_mnt = meta_mnt;
    cfg.require_metadata_mountpoint = 0;
    cfg.allow_regular_file = 1;
    cfg.timeout_ms = 5000ULL;

    /* 6.1 All-zero 4K block -> NOT sentinel, zero format, KB-5 Fail-Closed */
    memset(buf, 0, sizeof(buf));
    TCHECK(create_sparse_with_head(img, 65536ULL, buf, sizeof(buf)) == 0, "write all-zero img");
    TCHECK(write_exact(sentinel_canary, "KEEP", 4U, 0600) == 0, "seed metadata canary");
    TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == 0 && sres.triggered == 0,
           "all-zero block ignored by sentinel");
    TCHECK(access(sentinel_canary, F_OK) == 0, "all-zero leaves metadata canary untouched");

    /* 6.2 Existing EXT4 -> NOT sentinel, KB-5 Fail-Closed (ENOTSUP) */
    memset(buf, 0, sizeof(buf));
    buf[0x438] = 0x53U; buf[0x439] = 0xEFU;
    TCHECK(create_sparse_with_head(img, 65536ULL, buf, sizeof(buf)) == 0, "write EXT4 img");
    TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == 0 && sres.triggered == 0,
           "EXT4 ignored by sentinel");
    {
        const dijun_ud_ops_t ud_ops = {
            userdata_real_pread_sb, NULL, e2e_mock_mount, e2e_mock_statfs, NULL
        };
        dijun_ud_mount_result_t mres;
        errno = 0;
        TCHECK(userdata_probe_and_mount_ops(img, "/mnt/data", &ud_ops, &mres) == -1 && errno == ENOTSUP,
               "EXT4 still Fails-Closed with ENOTSUP in KB-5");
    }

    /* 6.3 1-bit flipped sentinel -> rejected, falls through to KB-5 Fail-Closed (EINVAL) */
    memcpy(buf, sentinel, sizeof(buf));
    buf[0x3FU] ^= 0x01U;
    TCHECK(create_sparse_with_head(img, 65536ULL, buf, sizeof(buf)) == 0, "write bad-CRC sentinel");
    {
        unsigned rej_before = g_sentinel_reject_logs;
        TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == 0 && sres.triggered == 0 &&
               sres.sentinel_status == DIJUN_SENTINEL_ERR_CRC,
               "1-bit flipped sentinel rejected without formatting");
        TCHECK(g_sentinel_reject_logs > rej_before, "logged sentinel reject diagnostic");
        TCHECK(access(sentinel_canary, F_OK) == 0, "bad sentinel leaves metadata untouched");
    }

    /* 6.4 Valid sentinel on forbidden target (persist.img) -> EPERM Fail-Closed, metadata untouched */
    TCHECK(create_sparse_with_head(persist_img, 65536ULL, sentinel, sizeof(sentinel)) == 0,
           "write sentinel onto persist.img");
    errno = 0;
    TCHECK(userdata_sentinel_consume_and_format(persist_img, &cfg, &sres) == -1 && errno == EPERM &&
           strcmp(sres.fail_reason, "sentinel-target-rejected") == 0,
           "forbidden persist.img rejected Fail-Closed with EPERM");
    TCHECK(access(sentinel_canary, F_OK) == 0, "forbidden target leaves metadata untouched");

    /* 6.5 Missing mkfs.f2fs binary -> Fail-Closed BEFORE touching /metadata */
    TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "write valid sentinel");
    cfg.mkfs_bin = "/nonexistent_mkfs_f2fs_stage1_bin";
    TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == -1 &&
           strcmp(sres.fail_reason, "sentinel-mkfs-fail") == 0,
           "missing mkfs.f2fs fails closed");
    TCHECK(access(sentinel_canary, F_OK) == 0, "missing mkfs.f2fs leaves metadata untouched");

    /* 6.6 Non-zero exit mkfs.f2fs -> Fail-Closed */
    TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "rewrite valid sentinel");
    cfg.mkfs_bin = sc_fail;
    TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == -1 &&
           sres.mkfs.reaped_ok == 1 && sres.mkfs.exit_code == 1 &&
           strcmp(sres.fail_reason, "sentinel-mkfs-fail") == 0,
           "non-zero mkfs.f2fs exit fails closed");

    /* 6.7 Signal-killed mkfs.f2fs -> Fail-Closed */
    TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "rewrite valid sentinel");
    cfg.mkfs_bin = sc_sig;
    TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == -1 &&
           sres.mkfs.term_sig == SIGKILL && strcmp(sres.mkfs.status, "signal-killed") == 0,
           "signal-killed mkfs.f2fs fails closed");

    /* 6.8 Timeout-killed mkfs.f2fs -> killed & reaped Fail-Closed */
    TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "rewrite valid sentinel");
    cfg.mkfs_bin = sc_hang;
    cfg.timeout_ms = 120ULL;
    TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == -1 &&
           sres.mkfs.timed_out == 1 && strcmp(sres.mkfs.status, "timeout-killed") == 0,
           "hanging mkfs.f2fs killed and fails closed");
    cfg.timeout_ms = 5000ULL;

    /* 6.9 waitpid ECHILD fault injection -> Fail-Closed */
    TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "rewrite valid sentinel");
    cfg.mkfs_bin = sc_noop;
    __atomic_store_n(&g_inject_waitpid_err, ECHILD, __ATOMIC_RELEASE);
    int wrc = userdata_sentinel_consume_and_format(img, &cfg, &sres);
    __atomic_store_n(&g_inject_waitpid_err, 0, __ATOMIC_RELEASE);
    TCHECK(wrc == -1 && sres.mkfs.reaped_ok == 0 && sres.mkfs.wait_errno == ECHILD &&
           strcmp(sres.mkfs.status, "waitpid-fail") == 0,
           "waitpid ECHILD fails closed");

    /* 6.10 Lying mkfs.f2fs (exit 0 without destroying sentinel) -> caught by post-verify! */
    TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "rewrite valid sentinel");
    cfg.mkfs_bin = sc_noop;
    TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == -1 &&
           sres.mkfs.exit_code == 0 && strcmp(sres.fail_reason, "sentinel-mkfs-fail") == 0,
           "lying exit-0 mkfs leaving sentinel intact fails post-verify");

    /* 6.11 Lying mkfs.f2fs (writes F2FS magic but leaves zero UUID) -> caught by post-verify! */
    TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "rewrite valid sentinel");
    cfg.mkfs_bin = sc_zero_uuid;
    TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == -1 &&
           sres.mkfs.exit_code == 0 && strcmp(sres.fail_reason, "sentinel-mkfs-fail") == 0,
           "zero-UUID F2FS superblock fails post-verify");

    /* 6.12 P1-3: Child closes stdout/stderr early (POLLHUP) before exit -> no busy-spin, clean reap */
    {
        char sc_hup[512];
        const char *b_hup = "#!/bin/sh\nexec >/dev/null 2>&1\nsleep 0.08\nexit 1\n";
        snprintf(sc_hup, sizeof(sc_hup), "%s/mkfs_hup.sh", wd);
        TCHECK(write_exact(sc_hup, b_hup, strlen(b_hup), 0700) == 0, "write sc_hup");
        TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "rewrite sentinel for hup");
        cfg.mkfs_bin = sc_hup;
        TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == -1 &&
               sres.mkfs.reaped_ok == 1 && sres.mkfs.exit_code == 1 &&
               strcmp(sres.fail_reason, "sentinel-mkfs-fail") == 0,
               "early POLLHUP child reaped cleanly without fd leak");
    }

    /* 6.13 P1-4 + P0-1: Four E2E /metadata cleanup failure regressions!
     * Every case MUST assert:
     *   - userdata_sentinel_consume_and_format() == -1
     *   - sres.fail_reason == "sentinel-metadata-clean-fail"
     *   - sres.mkfs.invoked == 0
     *   - 4 KiB sentinel on userdata remains byte-for-byte intact! */
    {
        uint8_t check_head[4096];
        char p[640];
        cfg.mkfs_bin = mkfs_bin;

        /* 6.13a) require_metadata_mountpoint=1 on non-mountpoint dir -> EXDEV */
        TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "seed sentinel 6.13a");
        cfg.require_metadata_mountpoint = 1;
        errno = 0;
        TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == -1 && errno == EXDEV &&
               strcmp(sres.fail_reason, "sentinel-metadata-clean-fail") == 0 && sres.mkfs.invoked == 0,
               "6.13a require_metadata_mountpoint=1 non-mountpoint fails closed without invoking mkfs");
        TCHECK(userdata_pread_exact_4k(img, 1, check_head) == 0 &&
               memcmp(check_head, sentinel, sizeof(sentinel)) == 0,
               "6.13a 4 KiB sentinel preserved byte-for-byte");
        cfg.require_metadata_mountpoint = 0;

        /* 6.13b) 0500 read-only subdirectory inside /metadata -> EACCES */
        if (geteuid() != 0) {
            char ro_dir[640], ro_file[704];
            snprintf(ro_dir, sizeof(ro_dir), "%s/ro_sub_eacces", meta_mnt);
            snprintf(ro_file, sizeof(ro_file), "%s/locked.bin", ro_dir);
            (void)mkdir(ro_dir, 0700);
            TCHECK(write_exact(ro_file, "LOCKED", 6U, 0600) == 0, "create locked file in ro_sub");
            TCHECK(chmod(ro_dir, 0500) == 0, "chmod 0500 ro_sub");
            TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "seed sentinel 6.13b");
            errno = 0;
            int rc_ro = userdata_sentinel_consume_and_format(img, &cfg, &sres);
            int err_ro = errno;
            (void)chmod(ro_dir, 0700);
            (void)unlink(ro_file);
            (void)rmdir(ro_dir);
            TCHECK(rc_ro == -1 && err_ro == EACCES &&
                   strcmp(sres.fail_reason, "sentinel-metadata-clean-fail") == 0 && sres.mkfs.invoked == 0,
                   "6.13b 0500 read-only subdir fails closed with EACCES without invoking mkfs");
            TCHECK(userdata_pread_exact_4k(img, 1, check_head) == 0 &&
                   memcmp(check_head, sentinel, sizeof(sentinel)) == 0,
                   "6.13b 4 KiB sentinel preserved byte-for-byte");
        }

        /* 6.13c) Nesting depth > 32 inside /metadata -> ELOOP */
        {
            char deep_paths[36][1024];
            char cur[1024];
            char leaf_p[1056];
            int depth_cnt = 35;
            snprintf(cur, sizeof(cur), "%s", meta_mnt);
            for (int d = 0; d < depth_cnt; ++d) {
                int n = snprintf(deep_paths[d], sizeof(deep_paths[d]), "%s/d%02d", cur, d);
                TCHECK(n > 0 && (size_t)n < sizeof(deep_paths[d]), "format deep path");
                TCHECK(mkdir(deep_paths[d], 0700) == 0, "mkdir deep level");
                snprintf(cur, sizeof(cur), "%s", deep_paths[d]);
            }
            {
                int ln = snprintf(leaf_p, sizeof(leaf_p), "%s/leaf.dat", cur);
                TCHECK(ln > 0 && (size_t)ln < sizeof(leaf_p), "format leaf path");
            }
            TCHECK(write_exact(leaf_p, "DEEP", 4U, 0600) == 0, "create deep leaf");
            TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "seed sentinel 6.13c");
            errno = 0;
            int rc_deep = userdata_sentinel_consume_and_format(img, &cfg, &sres);
            int err_deep = errno;
            (void)unlink(leaf_p);
            for (int d = depth_cnt - 1; d >= 0; --d) {
                (void)rmdir(deep_paths[d]);
            }
            TCHECK(rc_deep == -1 && err_deep == ELOOP &&
                   strcmp(sres.fail_reason, "sentinel-metadata-clean-fail") == 0 && sres.mkfs.invoked == 0,
                   "6.13c depth > 32 fails closed with ELOOP without invoking mkfs");
            TCHECK(userdata_pread_exact_4k(img, 1, check_head) == 0 &&
                   memcmp(check_head, sentinel, sizeof(sentinel)) == 0,
                   "6.13c 4 KiB sentinel preserved byte-for-byte");
        }

        /* 6.13d) P0-1: Injected readdir() NULL + errno=EIO MUST NOT silently succeed */
        {
            snprintf(p, sizeof(p), "%s/still_here.key", meta_mnt);
            TCHECK(write_exact(p, "OLD_KEY", 7U, 0600) == 0, "seed metadata entry for 6.13d");
            TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "seed sentinel 6.13d");
            __atomic_store_n(&g_inject_readdir_err, EIO, __ATOMIC_RELEASE);
            errno = 0;
            int rc_rd = userdata_sentinel_consume_and_format(img, &cfg, &sres);
            int err_rd = errno;
            __atomic_store_n(&g_inject_readdir_err, 0, __ATOMIC_RELEASE);
            TCHECK(rc_rd == -1 && err_rd == EIO &&
                   strcmp(sres.fail_reason, "sentinel-metadata-clean-fail") == 0 && sres.mkfs.invoked == 0,
                   "6.13d readdir NULL+EIO fails closed without invoking mkfs");
            TCHECK(access(p, F_OK) == 0, "6.13d metadata entry untouched on readdir EIO");
            TCHECK(userdata_pread_exact_4k(img, 1, check_head) == 0 &&
                   memcmp(check_head, sentinel, sizeof(sentinel)) == 0,
                   "6.13d 4 KiB sentinel preserved byte-for-byte");
            (void)unlink(p);
        }

        /* 6.13e) P1-1 E2E: Trailing slash on metadata_mnt rejected before invoking mkfs */
        {
            char mnt_slash[640];
            snprintf(mnt_slash, sizeof(mnt_slash), "%s/", meta_mnt);
            TCHECK(create_sparse_with_head(img, 65536ULL, sentinel, sizeof(sentinel)) == 0, "seed sentinel 6.13e");
            cfg.metadata_mnt = mnt_slash;
            errno = 0;
            TCHECK(userdata_sentinel_consume_and_format(img, &cfg, &sres) == -1 && errno == EINVAL &&
                   strcmp(sres.fail_reason, "sentinel-metadata-clean-fail") == 0 && sres.mkfs.invoked == 0,
                   "6.13e trailing slash metadata_mnt fails closed without invoking mkfs");
            TCHECK(userdata_pread_exact_4k(img, 1, check_head) == 0 &&
                   memcmp(check_head, sentinel, sizeof(sentinel)) == 0,
                   "6.13e 4 KiB sentinel preserved byte-for-byte");
            cfg.metadata_mnt = meta_mnt;
        }
    }

    (void)unlink(img);
    (void)unlink(persist_img);
}

/* Suite 7: Pure POSIX zero-/proc userdata_realpath_no_proc() comprehensive unit suite */
static void test_suite_realpath_no_proc(const char *wd)
{
    char rp_root[512];
    char rp_canon[PATH_MAX];
    char out[PATH_MAX];
    char p[768], p2[768], exp[PATH_MAX];

    snprintf(rp_root, sizeof(rp_root), "%s/rp_test", wd);
    (void)mkdir(rp_root, 0755);
    TCHECK(userdata_realpath_no_proc(rp_root, rp_canon) == 0 && rp_canon[0] == '/',
           "canonicalize rp_test root");

    /* 7.1 Root, consecutive slashes, '.', '..', trailing slash, and in-place aliasing */
    TCHECK(userdata_realpath_no_proc("/", out) == 0 && strcmp(out, "/") == 0, "realpath / -> /");
    TCHECK(userdata_realpath_no_proc("///", out) == 0 && strcmp(out, "/") == 0, "realpath /// -> /");
    TCHECK(userdata_realpath_no_proc("/./..///.", out) == 0 && strcmp(out, "/") == 0, "realpath /./..///. -> /");

    snprintf(p, sizeof(p), "%s/dirA", rp_canon); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/dirA/dirB", rp_canon); (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/dirA/dirB/reg.txt", rp_canon);
    TCHECK(write_exact(p, "HELLO", 5U, 0644) == 0, "create reg.txt");

    snprintf(p, sizeof(p), "%s///dirA/./dirB/../dirB//reg.txt", rp_canon);
    snprintf(exp, sizeof(exp), "%s/dirA/dirB/reg.txt", rp_canon);
    TCHECK(userdata_realpath_no_proc(p, out) == 0 && strcmp(out, exp) == 0,
           "collapse slashes and ./.. components to reg.txt");

    snprintf(p, sizeof(p), "%s/dirA/dirB///", rp_canon);
    snprintf(exp, sizeof(exp), "%s/dirA/dirB", rp_canon);
    TCHECK(userdata_realpath_no_proc(p, out) == 0 && strcmp(out, exp) == 0,
           "strip trailing slashes on directory");

    /* In-place out == path aliasing */
    snprintf(out, sizeof(out), "%s///dirA/./dirB/..", rp_canon);
    snprintf(exp, sizeof(exp), "%s/dirA", rp_canon);
    TCHECK(userdata_realpath_no_proc(out, out) == 0 && strcmp(out, exp) == 0,
           "in-place out == path aliasing works safely");

    /* 7.2 Real Linux XRING O1 sysfs relative symlink -> uevent PARTNAME=userdata & parent sde/queue */
    {
        char sys_real[512];
        const char *subdirs[] = {
            "dev",
            "dev/block",
            "devices",
            "devices/platform",
            "devices/platform/e1a40000.dwc_ufs",
            "devices/platform/e1a40000.dwc_ufs/host0",
            "devices/platform/e1a40000.dwc_ufs/host0/target0:0:0",
            "devices/platform/e1a40000.dwc_ufs/host0/target0:0:0/0:0:0:0",
            "devices/platform/e1a40000.dwc_ufs/host0/target0:0:0/0:0:0:0/block",
            "devices/platform/e1a40000.dwc_ufs/host0/target0:0:0/0:0:0:0/block/sde",
            "devices/platform/e1a40000.dwc_ufs/host0/target0:0:0/0:0:0:0/block/sde/queue",
            "devices/platform/e1a40000.dwc_ufs/host0/target0:0:0/0:0:0:0/block/sde/sde18",
        };
        const char *uev_sde18 =
            "MAJOR=8\nMINOR=64\nDEVNAME=sde18\nDEVTYPE=partition\nPARTN=18\nPARTNAME=userdata\n";

        snprintf(sys_real, sizeof(sys_real), "%s/xring_sys", rp_canon);
        (void)mkdir(sys_real, 0755);
        for (size_t i = 0; i < sizeof(subdirs) / sizeof(subdirs[0]); ++i) {
            snprintf(p, sizeof(p), "%s/%s", sys_real, subdirs[i]);
            (void)mkdir(p, 0755);
        }
        snprintf(p, sizeof(p),
                 "%s/devices/platform/e1a40000.dwc_ufs/host0/target0:0:0/0:0:0:0/block/sde/sde18/uevent",
                 sys_real);
        TCHECK(write_exact(p, uev_sde18, strlen(uev_sde18), 0644) == 0, "write sde18 uevent");
        snprintf(p, sizeof(p),
                 "%s/devices/platform/e1a40000.dwc_ufs/host0/target0:0:0/0:0:0:0/block/sde/queue/physical_block_size",
                 sys_real);
        TCHECK(write_exact(p, "4096\n", 5U, 0644) == 0, "write sde pbs");
        snprintf(p, sizeof(p),
                 "%s/devices/platform/e1a40000.dwc_ufs/host0/target0:0:0/0:0:0:0/block/sde/queue/discard_granularity",
                 sys_real);
        TCHECK(write_exact(p, "16777216\n", 9U, 0644) == 0, "write sde discard_granularity 16MiB");

        snprintf(p, sizeof(p), "%s/dev/block/8:64", sys_real);
        (void)unlink(p);
        TCHECK(symlink("../../devices/platform/e1a40000.dwc_ufs/host0/target0:0:0/0:0:0:0/block/sde/sde18", p) == 0,
               "create real XRING O1 sysfs relative symlink 8:64 -> ../../devices/.../sde18");

        snprintf(exp, sizeof(exp),
                 "%s/devices/platform/e1a40000.dwc_ufs/host0/target0:0:0/0:0:0:0/block/sde/sde18",
                 sys_real);
        TCHECK(userdata_realpath_no_proc(p, out) == 0 && strcmp(out, exp) == 0,
               "userdata_realpath_no_proc resolves XRING O1 sysfs relative symlink exactly");
        TCHECK(userdata_sysfs_dev_is_userdata_part(sys_real, 8U, 64U) == 1,
               "8:64 sysfs relative symlink hits uevent PARTNAME=userdata");
        TCHECK(userdata_probe_f2fs_segs_per_sec_dev(sys_real, 8U, 64U, 512ULL << 30) == 8U,
               "8:64 sysfs relative symlink ascends to sde/queue 16MiB -> -s 8");

        /* Cross-root relative escape symlink: ../../../../outside_escape MUST be blocked */
        snprintf(p, sizeof(p), "%s/outside_escape", rp_canon); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/outside_escape/queue", rp_canon); (void)mkdir(p, 0755);
        snprintf(p, sizeof(p), "%s/outside_escape/queue/discard_granularity", rp_canon);
        TCHECK(write_exact(p, "16777216\n", 9U, 0644) == 0, "write outside_escape disc_gran");
        snprintf(p, sizeof(p), "%s/outside_escape/uevent", rp_canon);
        TCHECK(write_exact(p, uev_sde18, strlen(uev_sde18), 0644) == 0, "write outside_escape uevent");
        snprintf(p, sizeof(p), "%s/dev/block/8:65", sys_real);
        (void)unlink(p);
        TCHECK(symlink("../../../outside_escape", p) == 0, "create relative escape symlink 8:65");
        snprintf(exp, sizeof(exp), "%s/outside_escape", rp_canon);
        TCHECK(userdata_realpath_no_proc(p, out) == 0 && strcmp(out, exp) == 0,
               "relative escape symlink resolves to true outside canonical path");
        TCHECK(!userdata_path_is_within_root(out, sys_real), "escape path detected outside sys_root");
        TCHECK(userdata_sysfs_dev_is_userdata_part(sys_real, 8U, 65U) == 0,
               "cross-root relative escape blocked in PARTNAME verification");
        TCHECK(userdata_probe_f2fs_segs_per_sec_dev(sys_real, 8U, 65U, 512ULL << 30) == 1U,
               "cross-root relative escape blocked in queue probe");
    }

    /* 7.3 Multi-hop symlinks (absolute + relative + 40-hop limit pass + 41-hop ELOOP) */
    {
        char hop_dir[640];
        snprintf(hop_dir, sizeof(hop_dir), "%s/hops", rp_canon);
        (void)mkdir(hop_dir, 0755);
        snprintf(p, sizeof(p), "%s/target.dat", hop_dir);
        TCHECK(write_exact(p, "OK", 2U, 0644) == 0, "create hop target.dat");

        /* Absolute symlink -> relative symlink -> target */
        snprintf(p, sizeof(p), "%s/rel_hop", hop_dir); (void)unlink(p);
        TCHECK(symlink("./target.dat", p) == 0, "create rel_hop -> ./target.dat");
        snprintf(p2, sizeof(p2), "%s/abs_hop", hop_dir); (void)unlink(p2);
        TCHECK(symlink(p, p2) == 0, "create abs_hop -> rel_hop");
        snprintf(exp, sizeof(exp), "%s/target.dat", hop_dir);
        TCHECK(userdata_realpath_no_proc(p2, out) == 0 && strcmp(out, exp) == 0,
               "absolute -> relative multi-hop symlink resolves to target.dat");

        /* Symlink to root '/' */
        snprintf(p, sizeof(p), "%s/to_root", hop_dir); (void)unlink(p);
        TCHECK(symlink("/", p) == 0, "create to_root -> /");
        TCHECK(userdata_realpath_no_proc(p, out) == 0 && strcmp(out, "/") == 0,
               "symlink to '/' resolves to '/'");

        /* Exact 40-hop chain succeeds; 41-hop chain fails with ELOOP */
        snprintf(p, sizeof(p), "%s/h00", hop_dir); (void)unlink(p);
        TCHECK(symlink("target.dat", p) == 0, "create h00 -> target.dat");
        for (int k = 1; k <= 40; ++k) {
            char prev_name[16];
            snprintf(prev_name, sizeof(prev_name), "h%02d", k - 1);
            snprintf(p, sizeof(p), "%s/h%02d", hop_dir, k);
            (void)unlink(p);
            TCHECK(symlink(prev_name, p) == 0, "create hop chain link");
        }
        /* h39 -> h38 -> ... -> h00 -> target.dat is 40 symlinks */
        snprintf(p, sizeof(p), "%s/h39", hop_dir);
        TCHECK(userdata_realpath_no_proc(p, out) == 0 && strcmp(out, exp) == 0,
               "40-hop symlink chain succeeds at boundary");
        /* h40 -> h39 -> ... -> h00 -> target.dat is 41 symlinks -> ELOOP */
        snprintf(p, sizeof(p), "%s/h40", hop_dir);
        errno = 0;
        TCHECK(userdata_realpath_no_proc(p, out) == -1 && errno == ELOOP && out[0] == '\0',
               "41-hop symlink chain fails with ELOOP");

        /* Mutual deadlock loop A <-> B and self-loop -> ELOOP */
        snprintf(p, sizeof(p), "%s/loop_a", hop_dir); (void)unlink(p);
        snprintf(p2, sizeof(p2), "%s/loop_b", hop_dir); (void)unlink(p2);
        TCHECK(symlink("loop_b", p) == 0 && symlink("loop_a", p2) == 0, "create mutual loop A <-> B");
        errno = 0;
        TCHECK(userdata_realpath_no_proc(p, out) == -1 && errno == ELOOP && out[0] == '\0',
               "mutual symlink loop returns ELOOP");

        snprintf(p, sizeof(p), "%s/loop_self", hop_dir); (void)unlink(p);
        TCHECK(symlink("loop_self", p) == 0, "create self-loop");
        errno = 0;
        TCHECK(userdata_realpath_no_proc(p, out) == -1 && errno == ELOOP && out[0] == '\0',
               "self-referencing symlink returns ELOOP");
    }

    /* 7.4 Error semantics: ENOENT, ENOTDIR, ENAMETOOLONG, EINVAL */
    {
        char over_path[PATH_MAX + 32];

        errno = 0;
        TCHECK(userdata_realpath_no_proc(NULL, out) == -1 && errno == EINVAL, "NULL path -> EINVAL");
        errno = 0;
        TCHECK(userdata_realpath_no_proc("/", NULL) == -1 && errno == EINVAL, "NULL out -> EINVAL");
        errno = 0;
        TCHECK(userdata_realpath_no_proc("", out) == -1 && errno == ENOENT, "empty path -> ENOENT");

        snprintf(p, sizeof(p), "%s/does_not_exist", rp_canon);
        errno = 0;
        TCHECK(userdata_realpath_no_proc(p, out) == -1 && errno == ENOENT, "missing leaf -> ENOENT");

        snprintf(p, sizeof(p), "%s/does_not_exist/..", rp_canon);
        errno = 0;
        TCHECK(userdata_realpath_no_proc(p, out) == -1 && errno == ENOENT,
               "missing parent before .. -> ENOENT");

        snprintf(p, sizeof(p), "%s/dangling_sym", rp_canon); (void)unlink(p);
        TCHECK(symlink("no_such_target", p) == 0, "create dangling symlink");
        errno = 0;
        TCHECK(userdata_realpath_no_proc(p, out) == -1 && errno == ENOENT, "dangling symlink -> ENOENT");

        /* Non-directory followed by slash -> ENOTDIR */
        snprintf(p, sizeof(p), "%s/dirA/dirB/reg.txt/", rp_canon);
        errno = 0;
        TCHECK(userdata_realpath_no_proc(p, out) == -1 && errno == ENOTDIR,
               "regular file with trailing slash -> ENOTDIR");

        snprintf(p, sizeof(p), "%s/dirA/dirB/reg.txt/child", rp_canon);
        errno = 0;
        TCHECK(userdata_realpath_no_proc(p, out) == -1 && errno == ENOTDIR,
               "regular file with child component -> ENOTDIR");

        snprintf(p, sizeof(p), "%s/dirA/dirB/reg.txt/..", rp_canon);
        errno = 0;
        TCHECK(userdata_realpath_no_proc(p, out) == -1 && errno == ENOTDIR,
               "regular file followed by /.. -> ENOTDIR");

        snprintf(p, sizeof(p), "%s/sym_to_reg", rp_canon); (void)unlink(p);
        TCHECK(symlink("dirA/dirB/reg.txt", p) == 0, "create sym_to_reg");
        snprintf(p2, sizeof(p2), "%s/sym_to_reg/", rp_canon);
        errno = 0;
        TCHECK(userdata_realpath_no_proc(p2, out) == -1 && errno == ENOTDIR,
               "symlink to regular file with trailing slash -> ENOTDIR");

        /* Over-PATH_MAX input -> ENAMETOOLONG */
        over_path[0] = '/';
        memset(over_path + 1, 'a', PATH_MAX + 10);
        over_path[PATH_MAX + 11] = '\0';
        errno = 0;
        TCHECK(userdata_realpath_no_proc(over_path, out) == -1 && errno == ENAMETOOLONG,
               "path >= PATH_MAX -> ENAMETOOLONG");
    }

    /* 7.5 Relative path resolution via getcwd() (save/restore cwd cleanly) */
    {
        char saved_cwd[PATH_MAX];
        TCHECK(getcwd(saved_cwd, sizeof(saved_cwd)) != NULL, "save cwd");
        TCHECK(chdir(rp_canon) == 0, "chdir to rp_test root");
        snprintf(exp, sizeof(exp), "%s/dirA/dirB/reg.txt", rp_canon);
        int rc_rel = userdata_realpath_no_proc("./dirA/dirB/../dirB/reg.txt", out);
        int rc_back = chdir(saved_cwd);
        TCHECK(rc_back == 0, "restore cwd");
        TCHECK(rc_rel == 0 && strcmp(out, exp) == 0,
               "relative path resolves cleanly without /proc");
    }
}

/* Suite 8: 8-thread TSan concurrency stress */
static const char *g_tsan_sysroot = NULL;
static const char *g_tsan_xring_sysroot = NULL;

static void *tsan_worker(void *arg)
{
    int tid = *(int *)arg;
    uint8_t buf[4096];
    char rbuf[PATH_MAX];
    dijun_clean_f2fs_sentinel_info_t info;

    for (int i = 0; i < 128; ++i) {
        if (dijun_clean_f2fs_sentinel_build(buf, DIJUN_F2FS_SENTINEL_FLAGS_DEFAULT) != 0)
            return (void *)1;
        if (dijun_clean_f2fs_sentinel_validate(buf, sizeof(buf), &info) != DIJUN_SENTINEL_MATCH)
            return (void *)2;
        buf[(size_t)(i + tid) % 4096U] ^= 0x01U;
        if (dijun_clean_f2fs_sentinel_validate(buf, sizeof(buf), NULL) == DIJUN_SENTINEL_MATCH)
            return (void *)3;
        if (userdata_compute_f2fs_segs_per_sec(4096, 0, 8ULL << 20, 512ULL << 30) != 4U)
            return (void *)4;
        if (g_tsan_sysroot &&
            userdata_probe_f2fs_segs_per_sec_dev(g_tsan_sysroot, 8U, 88U, 512ULL << 30) != 4U)
            return (void *)5;
        if (g_tsan_xring_sysroot) {
            if (userdata_realpath_no_proc(g_tsan_xring_sysroot, rbuf) != 0)
                return (void *)6;
            if (userdata_sysfs_dev_is_userdata_part(g_tsan_xring_sysroot, 8U, 64U) != 1)
                return (void *)7;
            if (userdata_probe_f2fs_segs_per_sec_dev(g_tsan_xring_sysroot, 8U, 64U, 512ULL << 30) != 8U)
                return (void *)8;
        }
    }
    return NULL;
}

static void test_suite_tsan(const char *wd)
{
    char sysroot[512];
    char xring_sys[640];
    pthread_t th[8];
    int ids[8];

    snprintf(sysroot, sizeof(sysroot), "%s/fake_sys", wd);
    snprintf(xring_sys, sizeof(xring_sys), "%s/rp_test/xring_sys", wd);
    g_tsan_sysroot = sysroot;
    g_tsan_xring_sysroot = xring_sys;
    for (int i = 0; i < 8; ++i) {
        ids[i] = i;
        TCHECK(pthread_create(&th[i], NULL, tsan_worker, &ids[i]) == 0, "spawn TSan worker");
    }
    for (int i = 0; i < 8; ++i) {
        void *rv = NULL;
        TCHECK(pthread_join(th[i], &rv) == 0 && rv == NULL, "TSan worker clean");
    }
}

static void test_suite_python_c_parity(const char *py_sentinel_path)
{
    uint8_t py_buf[DIJUN_CLEAN_F2FS_SENTINEL_SIZE];
    uint8_t c_buf[DIJUN_CLEAN_F2FS_SENTINEL_SIZE];
    dijun_clean_f2fs_sentinel_info_t info;

    TCHECK(dijun_clean_f2fs_sentinel_build(c_buf, DIJUN_F2FS_SENTINEL_FLAGS_DEFAULT) == 0,
           "build C sentinel for parity");
    TCHECK(userdata_pread_exact_4k(py_sentinel_path, 1, py_buf) == 0,
           "read Python-generated 4 KiB sentinel");
    TCHECK(memcmp(py_buf, c_buf, sizeof(c_buf)) == 0,
           "Python gen_clean_f2fs_sentinel.py output is byte-identical to C builder");
    TCHECK(dijun_clean_f2fs_sentinel_validate(py_buf, sizeof(py_buf), &info) == DIJUN_SENTINEL_MATCH,
           "C validator accepts Python-generated 4 KiB sentinel");
}

int main(int argc, char **argv)
{
    if (argc < 4 || !argv[1][0] || !argv[2][0] || !argv[3][0]) {
        fprintf(stderr, "Usage: %s <workdir> <host_mkfs_f2fs> <host_fsck_f2fs> [py_sentinel_img]\n", argv[0]);
        return 2;
    }
    const char *wd = argv[1];
    const char *mkfs_bin = argv[2];
    const char *fsck_bin = argv[3];
    const char *py_sentinel = (argc >= 5 && argv[4][0]) ? argv[4] : NULL;
    (void)mkdir(wd, 0755);

    int fd_before = count_open_fds();
    test_suite_sentinel_format();
    if (py_sentinel) {
        test_suite_python_c_parity(py_sentinel);
    }
    test_suite_ufs_sysfs_geom(wd);
    test_suite_target_allowlist(wd);
    test_suite_metadata_safe_clean(wd);
    test_suite_real_mkfs_e2e(wd, mkfs_bin, fsck_bin);
    test_suite_adversarial_fail_closed(wd, mkfs_bin);
    test_suite_realpath_no_proc(wd);
    test_suite_tsan(wd);
    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -99;
    if (fd_delta != 0) {
        fprintf(stderr, "[FAIL] fd leak: before=%d after=%d delta=%d\n", fd_before, fd_after, fd_delta);
        g_failed++;
    }

    printf("TEST_ZERO_REC_AUTO_MKFS_F2FS: passed=%d failed=%d fd_delta=%d stages=%u ok_logs=%u fail_logs=%u reject_logs=%u\n",
           g_passed, g_failed, fd_delta, g_stage_count,
           g_sentinel_ok_logs, g_sentinel_fail_logs, g_sentinel_reject_logs);
    return g_failed == 0 ? 0 : 1;
}
