/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_dijun_fstrim.c - Host adversarial unit test suite for dijun_fstrim
 *
 * Build with linker wrappers:
 *   -Wl,--wrap=open -Wl,--wrap=openat -Wl,--wrap=fstat -Wl,--wrap=fstatfs
 *   -Wl,--wrap=ioctl -Wl,--wrap=close -Wl,--wrap=read
 *   (and optional -DWRAP_FORTIFY_OPEN2 with -Wl,--wrap=__open_2 -Wl,--wrap=__openat_2)
 *
 * Verified across 5 host modes:
 *   1. normal (clang -O2 -Wall -Wextra -Werror)
 *   2. asan+ubsan+lsan
 *   3. tsan (with 8-thread concurrent stress)
 *   4. fortify3 clang (-O2 -D_FORTIFY_SOURCE=3)
 *   5. fortify3 gcc   (-O2 -D_FORTIFY_SOURCE=3)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../src/fstrim/dijun_fstrim.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>

/* Real glibc functions exposed by ld --wrap */
int __real_open(const char *path, int flags, ...);
int __real_openat(int dirfd, const char *path, int flags, ...);
int __real_fstat(int fd, struct stat *st);
int __real_fstatfs(int fd, struct statfs *sfs);
int __real_ioctl(int fd, unsigned long req, ...);
int __real_close(int fd);
ssize_t __real_read(int fd, void *buf, size_t count);
#ifdef WRAP_FORTIFY_OPEN2
int __real___open_2(const char *path, int flags);
int __real___openat_2(int dirfd, const char *path, int flags);
ssize_t __real___read_chk(int fd, void *buf, size_t nbytes, size_t buflen);
#endif

/* Virtual FD ranges well above real process FDs (never collide with stdio/tmpfiles). */
enum {
    MOCK_FD_BASE = 200000,
    MOCK_FD_MAX_SLOTS = 16
};

struct mock_fd_slot {
    bool in_use;
    bool is_mountinfo;
    int step;
    size_t read_off;
    int eintr_left;
    bool eintr_toggle;
};

struct mock_state {
    bool enabled;
    bool passthrough_mountinfo;

    /* Root open / openat expectations and faults */
    int open_root_errno;
    int fail_openat_step;       /* 1-based; 0 = never fail */
    int fail_openat_errno;
    int open_calls;
    int openat_calls;
    int close_calls;
    int bad_open_flags_seen;
    int last_root_flags;
    int last_openat_flags;
    int opath_open_count;
    int rdonly_dir_open_count;

    /* Target fstat / fstatfs responses */
    int fstat_errno;
    mode_t target_mode;
    unsigned int target_major;
    unsigned int target_minor;

    int fstatfs_errno;
    uint64_t target_magic;
    uint64_t target_f_flags;

    /* Synthetic /proc/self/mountinfo responses */
    int mi_open_errno;
    int mi_fstat_errno;
    mode_t mi_mode;
    int mi_fstatfs_errno;
    uint64_t mi_magic;
    const char *mi_data;
    size_t mi_len;
    size_t mi_repeat_count;     /* >0 to synthesize huge files without huge buffer */
    int mi_read_eintr_count;
    int mi_read_eintr_per_read; /* inject 1 EINTR before each read chunk */
    int mi_read_errno;
    size_t mi_chunk_cap;        /* 0 = full buf */

    /* ioctl responses & captured request */
    int ioctl_calls;
    int ioctl_errno;
    unsigned long last_ioctl_req;
    struct fstrim_range last_range;
    uint64_t return_trimmed;

    int next_step;
    struct mock_fd_slot slots[MOCK_FD_MAX_SLOTS];
};

static _Thread_local struct mock_state g_mock;
static _Atomic int g_total_checks = 0;
static _Atomic int g_total_fails = 0;
static _Atomic int g_active_mock_fds = 0;

static void check_impl(bool cond, const char *expr, int line)
{
    atomic_fetch_add_explicit(&g_total_checks, 1, memory_order_relaxed);
    if (!cond) {
        atomic_fetch_add_explicit(&g_total_fails, 1, memory_order_relaxed);
        fprintf(stderr, "ASSERT_FAIL line=%d expr=(%s)\n", line, expr);
    }
}

#define CHECK(cond) check_impl((cond), #cond, __LINE__)

static void mock_reset(void)
{
    int i;
    for (i = 0; i < MOCK_FD_MAX_SLOTS; ++i) {
        if (g_mock.slots[i].in_use) {
            atomic_fetch_sub_explicit(&g_active_mock_fds, 1, memory_order_relaxed);
        }
    }
    memset(&g_mock, 0, sizeof(g_mock));
    g_mock.target_mode = S_IFDIR | 0755;
    g_mock.target_major = 8;
    g_mock.target_minor = 86;
    g_mock.target_magic = DIJUN_F2FS_SUPER_MAGIC;
    g_mock.target_f_flags = 0;
    g_mock.mi_mode = S_IFREG | 0444;
    g_mock.mi_magic = DIJUN_PROC_SUPER_MAGIC;
}

static int mock_alloc_fd(bool is_mountinfo, int step)
{
    int i;
    for (i = 0; i < MOCK_FD_MAX_SLOTS; ++i) {
        if (!g_mock.slots[i].in_use) {
            g_mock.slots[i].in_use = true;
            g_mock.slots[i].is_mountinfo = is_mountinfo;
            g_mock.slots[i].step = step;
            g_mock.slots[i].read_off = 0;
            g_mock.slots[i].eintr_left = g_mock.mi_read_eintr_count;
            atomic_fetch_add_explicit(&g_active_mock_fds, 1, memory_order_relaxed);
            return MOCK_FD_BASE + i;
        }
    }
    errno = EMFILE;
    return -1;
}

static struct mock_fd_slot *mock_lookup_fd(int fd)
{
    int idx;
    if (!g_mock.enabled || fd < MOCK_FD_BASE || fd >= MOCK_FD_BASE + MOCK_FD_MAX_SLOTS) {
        return NULL;
    }
    idx = fd - MOCK_FD_BASE;
    if (!g_mock.slots[idx].in_use) {
        return NULL;
    }
    return &g_mock.slots[idx];
}

static int mock_count_open_slots(void)
{
    int i;
    int c = 0;
    for (i = 0; i < MOCK_FD_MAX_SLOTS; ++i) {
        if (g_mock.slots[i].in_use) {
            ++c;
        }
    }
    return c;
}

static void verify_dir_open_flags(int flags)
{
    int req = O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int acc = flags & O_ACCMODE;
    if (acc != O_RDONLY || (flags & req) != req || (flags & (O_CREAT | O_TRUNC | O_APPEND)) != 0) {
        g_mock.bad_open_flags_seen++;
    }
#ifdef O_PATH
    if ((flags & O_PATH) != 0) {
        g_mock.opath_open_count++;
    } else {
        g_mock.rdonly_dir_open_count++;
    }
#else
    g_mock.rdonly_dir_open_count++;
#endif
}

static void verify_mi_open_flags(int flags)
{
    int req = O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    int acc = flags & O_ACCMODE;
    if (acc != O_RDONLY || (flags & req) != req || (flags & (O_CREAT | O_TRUNC | O_APPEND)) != 0) {
        g_mock.bad_open_flags_seen++;
    }
}

static int handle_wrap_open(const char *path, int flags, bool has_mode, mode_t mode)
{
    if (g_mock.enabled && path != NULL) {
        if (strcmp(path, "/") == 0) {
            g_mock.open_calls++;
            g_mock.last_root_flags = flags;
            verify_dir_open_flags(flags);
            if (g_mock.open_root_errno != 0) {
                errno = g_mock.open_root_errno;
                return -1;
            }
            g_mock.next_step = 0;
            return mock_alloc_fd(false, 0);
        }
        if (!g_mock.passthrough_mountinfo && strcmp(path, "/proc/self/mountinfo") == 0) {
            g_mock.open_calls++;
            verify_mi_open_flags(flags);
            if (g_mock.mi_open_errno != 0) {
                errno = g_mock.mi_open_errno;
                return -1;
            }
            return mock_alloc_fd(true, 0);
        }
    }
    if (has_mode) {
        return __real_open(path, flags, mode);
    }
    return __real_open(path, flags);
}

int __wrap_open(const char *path, int flags, ...)
{
    mode_t mode = 0;
    bool has_mode = false;
    if ((flags & O_CREAT) != 0
#ifdef O_TMPFILE
        || (flags & O_TMPFILE) == O_TMPFILE
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
        has_mode = true;
    }
    return handle_wrap_open(path, flags, has_mode, mode);
}

static int handle_wrap_openat(int dirfd, const char *path, int flags, bool has_mode, mode_t mode)
{
    struct mock_fd_slot *slot = mock_lookup_fd(dirfd);
    if (slot != NULL) {
        int step;
        g_mock.openat_calls++;
        g_mock.last_openat_flags = flags;
        verify_dir_open_flags(flags);
        step = ++g_mock.next_step;
        if (g_mock.fail_openat_step > 0 && step == g_mock.fail_openat_step) {
            errno = g_mock.fail_openat_errno;
            return -1;
        }
        return mock_alloc_fd(false, step);
    }
    if (has_mode) {
        return __real_openat(dirfd, path, flags, mode);
    }
    return __real_openat(dirfd, path, flags);
}

int __wrap_openat(int dirfd, const char *path, int flags, ...)
{
    mode_t mode = 0;
    bool has_mode = false;
    if ((flags & O_CREAT) != 0
#ifdef O_TMPFILE
        || (flags & O_TMPFILE) == O_TMPFILE
#endif
    ) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, unsigned int);
        va_end(ap);
        has_mode = true;
    }
    return handle_wrap_openat(dirfd, path, flags, has_mode, mode);
}

#ifdef WRAP_FORTIFY_OPEN2
int __wrap___open_2(const char *path, int flags)
{
    return handle_wrap_open(path, flags, false, 0);
}

int __wrap___openat_2(int dirfd, const char *path, int flags)
{
    return handle_wrap_openat(dirfd, path, flags, false, 0);
}

ssize_t __wrap_read(int fd, void *buf, size_t count);

ssize_t __wrap___read_chk(int fd, void *buf, size_t nbytes, size_t buflen)
{
    CHECK(nbytes <= buflen);
    if (mock_lookup_fd(fd) != NULL) {
        return __wrap_read(fd, buf, nbytes);
    }
    return __real___read_chk(fd, buf, nbytes, buflen);
}
#endif

int __wrap_fstat(int fd, struct stat *st)
{
    struct mock_fd_slot *slot = mock_lookup_fd(fd);
    if (slot != NULL) {
        memset(st, 0, sizeof(*st));
        if (slot->is_mountinfo) {
            if (g_mock.mi_fstat_errno != 0) {
                errno = g_mock.mi_fstat_errno;
                return -1;
            }
            st->st_mode = g_mock.mi_mode;
            return 0;
        }
        if (g_mock.fstat_errno != 0) {
            errno = g_mock.fstat_errno;
            return -1;
        }
        st->st_mode = g_mock.target_mode;
        st->st_dev = makedev(g_mock.target_major, g_mock.target_minor);
        return 0;
    }
    return __real_fstat(fd, st);
}

int __wrap_fstatfs(int fd, struct statfs *sfs)
{
    struct mock_fd_slot *slot = mock_lookup_fd(fd);
    if (slot != NULL) {
        memset(sfs, 0, sizeof(*sfs));
        if (slot->is_mountinfo) {
            if (g_mock.mi_fstatfs_errno != 0) {
                errno = g_mock.mi_fstatfs_errno;
                return -1;
            }
            sfs->f_type = (__typeof__(sfs->f_type))g_mock.mi_magic;
            return 0;
        }
        if (g_mock.fstatfs_errno != 0) {
            errno = g_mock.fstatfs_errno;
            return -1;
        }
        sfs->f_type = (__typeof__(sfs->f_type))g_mock.target_magic;
        sfs->f_flags = (__typeof__(sfs->f_flags))g_mock.target_f_flags;
        sfs->f_bsize = 4096;
        sfs->f_blocks = 1024 * 1024;
        return 0;
    }
    return __real_fstatfs(fd, sfs);
}

ssize_t __wrap_read(int fd, void *buf, size_t count)
{
    struct mock_fd_slot *slot = mock_lookup_fd(fd);
    if (slot != NULL && slot->is_mountinfo) {
        size_t total;
        size_t rem;
        size_t to_copy;
        size_t copied = 0;

        if (slot->eintr_left > 0) {
            slot->eintr_left--;
            errno = EINTR;
            return -1;
        }
        if (g_mock.mi_read_eintr_per_read > 0) {
            slot->eintr_toggle = !slot->eintr_toggle;
            if (slot->eintr_toggle) {
                errno = EINTR;
                return -1;
            }
        }
        if (g_mock.mi_read_errno != 0) {
            errno = g_mock.mi_read_errno;
            return -1;
        }
        if (g_mock.mi_data == NULL || g_mock.mi_len == 0U) {
            return 0;
        }
        total = (g_mock.mi_repeat_count > 0U)
                    ? (g_mock.mi_len * g_mock.mi_repeat_count)
                    : g_mock.mi_len;
        if (slot->read_off >= total) {
            return 0;
        }
        rem = total - slot->read_off;
        to_copy = (count < rem) ? count : rem;
        if (g_mock.mi_chunk_cap > 0U && to_copy > g_mock.mi_chunk_cap) {
            to_copy = g_mock.mi_chunk_cap;
        }
        while (copied < to_copy) {
            size_t pos_in_unit = (slot->read_off + copied) % g_mock.mi_len;
            size_t piece = g_mock.mi_len - pos_in_unit;
            if (piece > to_copy - copied) {
                piece = to_copy - copied;
            }
            memcpy((char *)buf + copied, g_mock.mi_data + pos_in_unit, piece);
            copied += piece;
        }
        slot->read_off += copied;
        return (ssize_t)copied;
    }
    return __real_read(fd, buf, count);
}

int __wrap_ioctl(int fd, unsigned long req, ...)
{
    va_list ap;
    void *arg = NULL;
    struct mock_fd_slot *slot = mock_lookup_fd(fd);

    va_start(ap, req);
    arg = va_arg(ap, void *);
    va_end(ap);

    if (slot != NULL && !slot->is_mountinfo) {
        g_mock.ioctl_calls++;
        g_mock.last_ioctl_req = req;
        if (arg != NULL && req == (unsigned long)FITRIM) {
            struct fstrim_range *r = (struct fstrim_range *)arg;
            g_mock.last_range = *r;
            if (g_mock.ioctl_errno != 0) {
                errno = g_mock.ioctl_errno;
                return -1;
            }
            r->len = g_mock.return_trimmed;
            return 0;
        }
        errno = ENOTTY;
        return -1;
    }
    return __real_ioctl(fd, req, arg);
}

int __wrap_close(int fd)
{
    struct mock_fd_slot *slot = mock_lookup_fd(fd);
    if (slot != NULL) {
        slot->in_use = false;
        g_mock.close_calls++;
        atomic_fetch_sub_explicit(&g_active_mock_fds, 1, memory_order_relaxed);
        return 0;
    }
    return __real_close(fd);
}

static int count_real_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    struct dirent *ent;
    int cnt = 0;
    if (d == NULL) {
        return -1;
    }
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] != '.') {
            cnt++;
        }
    }
    closedir(d);
    return cnt;
}

static int run_cli_capture(int argc, char *const argv[],
                           const struct dijun_fstrim_config *cfg,
                           char *out_buf, size_t out_cap,
                           char *err_buf, size_t err_cap)
{
    FILE *ofp;
    FILE *efp;
    int rc;

    out_buf[0] = '\0';
    err_buf[0] = '\0';
    ofp = fmemopen(out_buf, out_cap, "w");
    efp = fmemopen(err_buf, err_cap, "w");
    CHECK(ofp != NULL && efp != NULL);
    if (ofp == NULL || efp == NULL) {
        if (ofp != NULL) {
            fclose(ofp);
        }
        if (efp != NULL) {
            fclose(efp);
        }
        return -1;
    }
    rc = dijun_fstrim_main_run(argc, argv, cfg, ofp, efp);
    fflush(ofp);
    fflush(efp);
    fclose(ofp);
    fclose(efp);
    return rc;
}

static size_t count_newlines(const char *s)
{
    size_t n = 0;
    while (*s != '\0') {
        if (*s == '\n') {
            n++;
        }
        s++;
    }
    return n;
}

static const char k_valid_mi[] =
    "22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:2 - proc proc rw\n"
    "31 1 8:86 / /data rw,nosuid,nodev,noatime shared:10 master:1 - f2fs /dev/block/sdc86 rw,discard,discard_unit=segment\n"
    "32 1 8:70 / /metadata rw,nosuid,nodev,noatime - f2fs /dev/block/sdc70 rw,discard\n";

static void test_t1_parse_size(void)
{
    uint64_t v = 0;
    CHECK(dijun_fstrim_parse_size("0", &v) == 0 && v == 0ULL);
    CHECK(dijun_fstrim_parse_size("0K", &v) == 0 && v == 0ULL);
    CHECK(dijun_fstrim_parse_size("0M", &v) == 0 && v == 0ULL);
    CHECK(dijun_fstrim_parse_size("0G", &v) == 0 && v == 0ULL);
    CHECK(dijun_fstrim_parse_size("0T", &v) == 0 && v == 0ULL);
    CHECK(dijun_fstrim_parse_size("008", &v) == 0 && v == 8ULL);
    CHECK(dijun_fstrim_parse_size("4096", &v) == 0 && v == 4096ULL);
    CHECK(dijun_fstrim_parse_size("1K", &v) == 0 && v == 1024ULL);
    CHECK(dijun_fstrim_parse_size("1k", &v) == 0 && v == 1024ULL);
    CHECK(dijun_fstrim_parse_size("1KiB", &v) == 0 && v == 1024ULL);
    CHECK(dijun_fstrim_parse_size("2M", &v) == 0 && v == 2ULL * 1024ULL * 1024ULL);
    CHECK(dijun_fstrim_parse_size("2m", &v) == 0 && v == 2ULL * 1024ULL * 1024ULL);
    CHECK(dijun_fstrim_parse_size("2MiB", &v) == 0 && v == 2ULL * 1024ULL * 1024ULL);
    CHECK(dijun_fstrim_parse_size("3G", &v) == 0 && v == 3ULL * 1024ULL * 1024ULL * 1024ULL);
    CHECK(dijun_fstrim_parse_size("3g", &v) == 0 && v == 3ULL * 1024ULL * 1024ULL * 1024ULL);
    CHECK(dijun_fstrim_parse_size("3GiB", &v) == 0 && v == 3ULL * 1024ULL * 1024ULL * 1024ULL);
    CHECK(dijun_fstrim_parse_size("1T", &v) == 0 && v == 1099511627776ULL);
    CHECK(dijun_fstrim_parse_size("1t", &v) == 0 && v == 1099511627776ULL);
    CHECK(dijun_fstrim_parse_size("1TiB", &v) == 0 && v == 1099511627776ULL);
    CHECK(dijun_fstrim_parse_size("18446744073709551615", &v) == 0 && v == UINT64_MAX);
    CHECK(dijun_fstrim_parse_size("18014398509481983K", &v) == 0 &&
          v == (UINT64_MAX / 1024ULL) * 1024ULL);
    CHECK(dijun_fstrim_parse_size("16777215T", &v) == 0 &&
          v == (UINT64_MAX / 1099511627776ULL) * 1099511627776ULL);

    /* Invalid syntax */
    const char *bad_einval[] = {
        "", " ", " 1", "1 ", "\t4K", "4K\n", "-1", "-0", "+1", "+0",
        "0x10", "0X10", "10B", "10b", "10KB", "10MB", "10GB", "10Mx",
        "10Ki", "10KIB", "10kib", "1.5M", "1,024", "abc", "K", "MiB", "1 2",
        "18446744073709551616garbage", "99999999999999999999999999foo"
    };
    size_t i;
    CHECK(dijun_fstrim_parse_size(NULL, &v) == -EINVAL);
    CHECK(dijun_fstrim_parse_size("1", NULL) == -EINVAL);
    for (i = 0; i < sizeof(bad_einval) / sizeof(bad_einval[0]); ++i) {
        CHECK(dijun_fstrim_parse_size(bad_einval[i], &v) == -EINVAL);
    }

    /* Overflow */
    const char *bad_erange[] = {
        "18446744073709551616",
        "18446744073709551616K",
        "99999999999999999999999999",
        "18014398509481984K",
        "17592186044416M",
        "17179869184G",
        "16777216T"
    };
    for (i = 0; i < sizeof(bad_erange) / sizeof(bad_erange[0]); ++i) {
        CHECK(dijun_fstrim_parse_size(bad_erange[i], &v) == -ERANGE);
    }
}

static void test_t2_canonicalize_path(void)
{
    char buf[DIJUN_FSTRIM_PATH_MAX];
    char seg_ok[260];
    char seg_bad[260];
    char path_long[DIJUN_FSTRIM_PATH_MAX + 8];
    char deep_ok[256];
    char deep_bad[256];
    int i;

    CHECK(dijun_fstrim_canonicalize_path("/data", buf, sizeof(buf)) == 0 && strcmp(buf, "/data") == 0);
    CHECK(dijun_fstrim_canonicalize_path("/data/", buf, sizeof(buf)) == 0 && strcmp(buf, "/data") == 0);
    CHECK(dijun_fstrim_canonicalize_path("/metadata/", buf, sizeof(buf)) == 0 && strcmp(buf, "/metadata") == 0);
    CHECK(dijun_fstrim_canonicalize_path("/", buf, sizeof(buf)) == 0 && strcmp(buf, "/") == 0);
    CHECK(dijun_fstrim_canonicalize_path("/a/b/c", buf, sizeof(buf)) == 0 && strcmp(buf, "/a/b/c") == 0);

    seg_ok[0] = '/';
    memset(seg_ok + 1, 'a', 255);
    seg_ok[256] = '\0';
    CHECK(dijun_fstrim_canonicalize_path(seg_ok, buf, sizeof(buf)) == 0);

    seg_bad[0] = '/';
    memset(seg_bad + 1, 'a', 256);
    seg_bad[257] = '\0';
    CHECK(dijun_fstrim_canonicalize_path(seg_bad, buf, sizeof(buf)) == -ENAMETOOLONG);

    path_long[0] = '/';
    memset(path_long + 1, 'x', DIJUN_FSTRIM_PATH_MAX);
    path_long[DIJUN_FSTRIM_PATH_MAX + 1] = '\0';
    CHECK(dijun_fstrim_canonicalize_path(path_long, buf, sizeof(buf)) == -ENAMETOOLONG);

    deep_ok[0] = '\0';
    for (i = 0; i < 32; ++i) {
        strcat(deep_ok, "/a");
    }
    CHECK(dijun_fstrim_canonicalize_path(deep_ok, buf, sizeof(buf)) == 0);

    deep_bad[0] = '\0';
    for (i = 0; i < 33; ++i) {
        strcat(deep_bad, "/a");
    }
    CHECK(dijun_fstrim_canonicalize_path(deep_bad, buf, sizeof(buf)) == -EINVAL);

    const char *bad_paths[] = {
        "", "data", "./data", "../data", "//data", "/data//", "/a//b",
        "/.", "/..", "/data/.", "/data/..", "/data/../system", "/./data",
        "/data\n", "/data\r", "/data\t", "/data\x01", "/data\x7f"
    };
    CHECK(dijun_fstrim_canonicalize_path(NULL, buf, sizeof(buf)) == -EINVAL);
    CHECK(dijun_fstrim_canonicalize_path("/data", NULL, sizeof(buf)) == -EINVAL);
    CHECK(dijun_fstrim_canonicalize_path("/data", buf, 1) == -EINVAL);
    CHECK(dijun_fstrim_canonicalize_path("/data", buf, 5) == -ENAMETOOLONG);
    CHECK(dijun_fstrim_canonicalize_path("/data/", buf, 6) == 0 && strcmp(buf, "/data") == 0);
    CHECK(dijun_fstrim_canonicalize_path("/data/", buf, 5) == -ENAMETOOLONG);
    for (i = 0; i < (int)(sizeof(bad_paths) / sizeof(bad_paths[0])); ++i) {
        CHECK(dijun_fstrim_canonicalize_path(bad_paths[i], buf, sizeof(buf)) == -EINVAL);
    }
}

static void test_t3_argv_and_range(void)
{
    struct dijun_fstrim_opts opts;
    const char *reason = NULL;
    uint64_t s = 0, l = 0, m = 0;

    char *a1[] = { "dijun_fstrim", "/data" };
    CHECK(dijun_fstrim_parse_argv(2, a1, &opts, &reason) == 0);
    CHECK(!opts.verbose && strcmp(opts.raw_path, "/data") == 0);
    CHECK(dijun_fstrim_compute_range(&opts, &s, &l, &m, &reason) == 0);
    CHECK(s == 0ULL && l == UINT64_MAX && m == 0ULL);

    char *a2[] = { "dijun_fstrim", "-vo4K", "-l64M", "-m2M", "/metadata" };
    CHECK(dijun_fstrim_parse_argv(5, a2, &opts, &reason) == 0);
    CHECK(opts.verbose && strcmp(opts.raw_path, "/metadata") == 0);
    CHECK(dijun_fstrim_compute_range(&opts, &s, &l, &m, &reason) == 0);
    CHECK(s == 4096ULL && l == 64ULL * 1024ULL * 1024ULL && m == 2ULL * 1024ULL * 1024ULL);

    char *a3[] = { "dijun_fstrim", "--offset=1M", "--length", "2G", "--minimum=4K", "--verbose", "--", "/data" };
    CHECK(dijun_fstrim_parse_argv(8, a3, &opts, &reason) == 0);
    CHECK(opts.verbose && opts.offset == 1048576ULL &&
          opts.length == 2147483648ULL && opts.minlen == 4096ULL);

    /* Implicit len clamped to UINT64_MAX - offset (no u64 wrap). */
    char *a4[] = { "dijun_fstrim", "-o", "4096", "/data" };
    CHECK(dijun_fstrim_parse_argv(4, a4, &opts, &reason) == 0);
    CHECK(dijun_fstrim_compute_range(&opts, &s, &l, &m, &reason) == 0);
    CHECK(s == 4096ULL && l == UINT64_MAX - 4096ULL);

    /* Implicit len with offset == UINT64_MAX rejected. */
    char *a5[] = { "dijun_fstrim", "-o", "18446744073709551615", "/data" };
    CHECK(dijun_fstrim_parse_argv(4, a5, &opts, &reason) == 0);
    CHECK(dijun_fstrim_compute_range(&opts, &s, &l, &m, &reason) == -ERANGE);

    /* Explicit len wrap-around boundary. */
    char *a6[] = { "dijun_fstrim", "-o", "18446744073709551610", "-l", "5", "/data" };
    CHECK(dijun_fstrim_parse_argv(6, a6, &opts, &reason) == 0);
    CHECK(dijun_fstrim_compute_range(&opts, &s, &l, &m, &reason) == 0 && l == 5ULL);

    char *a7[] = { "dijun_fstrim", "-o", "18446744073709551610", "-l", "6", "/data" };
    CHECK(dijun_fstrim_parse_argv(6, a7, &opts, &reason) == 0);
    CHECK(dijun_fstrim_compute_range(&opts, &s, &l, &m, &reason) == -ERANGE);

    char *a8[] = { "dijun_fstrim", "-o", "1", "-l", "18446744073709551615", "/data" };
    CHECK(dijun_fstrim_parse_argv(6, a8, &opts, &reason) == 0);
    CHECK(dijun_fstrim_compute_range(&opts, &s, &l, &m, &reason) == -ERANGE);

    /* Zero explicit length rejected. */
    char *a9[] = { "dijun_fstrim", "-l", "0M", "/data" };
    CHECK(dijun_fstrim_parse_argv(4, a9, &opts, &reason) == 0);
    CHECK(dijun_fstrim_compute_range(&opts, &s, &l, &m, &reason) == -EINVAL);

    /* Help and version */
    char *ah[] = { "dijun_fstrim", "-h" };
    CHECK(dijun_fstrim_parse_argv(2, ah, &opts, &reason) == 0 && opts.show_help);
    char *av[] = { "dijun_fstrim", "--version" };
    CHECK(dijun_fstrim_parse_argv(2, av, &opts, &reason) == 0 && opts.show_version);

    /* Error cases */
    char *e1[] = { "dijun_fstrim" };
    CHECK(dijun_fstrim_parse_argv(1, e1, &opts, &reason) == -EINVAL);
    char *e2[] = { "dijun_fstrim", "/data", "/metadata" };
    CHECK(dijun_fstrim_parse_argv(3, e2, &opts, &reason) == -EINVAL);
    char *e3[] = { "dijun_fstrim", "-x", "/data" };
    CHECK(dijun_fstrim_parse_argv(3, e3, &opts, &reason) == -EINVAL);
    char *e4[] = { "dijun_fstrim", "--bogus", "/data" };
    CHECK(dijun_fstrim_parse_argv(3, e4, &opts, &reason) == -EINVAL);
    char *e5[] = { "dijun_fstrim", "-o" };
    CHECK(dijun_fstrim_parse_argv(2, e5, &opts, &reason) == -EINVAL);
    char *e6[] = { "dijun_fstrim", "--offset=", "/data" };
    CHECK(dijun_fstrim_parse_argv(3, e6, &opts, &reason) == -EINVAL);
    char *e7[] = { "dijun_fstrim", "--length" };
    CHECK(dijun_fstrim_parse_argv(2, e7, &opts, &reason) == -EINVAL);
    char *e8[] = { "dijun_fstrim", "--minimum" };
    CHECK(dijun_fstrim_parse_argv(2, e8, &opts, &reason) == -EINVAL);
    char *e9[] = { "dijun_fstrim", "-o", "-4K", "/data" };
    CHECK(dijun_fstrim_parse_argv(4, e9, &opts, &reason) == -EINVAL);
    char *e10[] = { "dijun_fstrim", NULL };
    CHECK(dijun_fstrim_parse_argv(2, e10, &opts, &reason) == -EINVAL);
    CHECK(dijun_fstrim_parse_argv(0, e1, &opts, &reason) == -EINVAL);
    CHECK(dijun_fstrim_parse_argv(1, NULL, &opts, &reason) == -EINVAL);
}

static void test_t4_allowlist_and_open_errors(void)
{
    char out[512], err[512];
    const char *disallowed[] = {
        "/", "/system", "/vendor", "/persist", "/mnt/vendor/nvdata",
        "/data_evil", "/data/local/tmp", "/proc", "/sys", "/dev", "/tmp"
    };
    size_t i;

    for (i = 0; i < sizeof(disallowed) / sizeof(disallowed[0]); ++i) {
        char *argv[] = { "dijun_fstrim", (char *)disallowed[i] };
        mock_reset();
        g_mock.enabled = true;
        g_mock.mi_data = k_valid_mi;
        g_mock.mi_len = strlen(k_valid_mi);
        int rc = run_cli_capture(2, argv, NULL, out, sizeof(out), err, sizeof(err));
        CHECK(rc == DIJUN_FSTRIM_ERR_UNSAFE);
        CHECK(out[0] == '\0');
        CHECK(strstr(err, "reason=path_not_allowlisted") != NULL);
        CHECK(strstr(err, "trimmed=0") != NULL);
        CHECK(g_mock.open_calls == 0 && g_mock.openat_calls == 0 && g_mock.ioctl_calls == 0);
        CHECK(mock_count_open_slots() == 0);
    }

    /* Multi-segment intermediate symlink rejection (ELOOP at step 2 of 3) */
    const char *custom_allow[] = { "/mnt/sub/target" };
    struct dijun_fstrim_config cfg = {
        .mountinfo_path = NULL,
        .allowed_paths = custom_allow,
        .allowed_count = 1
    };
    char *am[] = { "dijun_fstrim", "/mnt/sub/target" };
    mock_reset();
    g_mock.enabled = true;
    g_mock.fail_openat_step = 2;
    g_mock.fail_openat_errno = ELOOP;
    CHECK(run_cli_capture(2, am, &cfg, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "reason=symlink_rejected") != NULL);
    CHECK(strstr(err, "errno=ELOOP") != NULL);
    CHECK(g_mock.open_calls == 1 && g_mock.openat_calls == 2 && g_mock.ioctl_calls == 0);
    CHECK(g_mock.bad_open_flags_seen == 0);
#ifdef O_PATH
    /* Root "/" and intermediate segments ("mnt", "sub") must use O_PATH, never O_RDONLY. */
    CHECK(g_mock.opath_open_count == 3 && g_mock.rdonly_dir_open_count == 0);
#endif
    CHECK(mock_count_open_slots() == 0);

    /* Root "/" as final target (custom allowlist) opens with O_RDONLY (not O_PATH). */
    const char *root_allow[] = { "/" };
    struct dijun_fstrim_config root_cfg = {
        .mountinfo_path = NULL,
        .allowed_paths = root_allow,
        .allowed_count = 1
    };
    static const char mi_root[] = "1 1 8:86 / / rw,noatime - f2fs /dev/sdc86 rw\n";
    char *aroot[] = { "dijun_fstrim", "/" };
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = mi_root;
    g_mock.mi_len = strlen(mi_root);
    g_mock.return_trimmed = 4096ULL;
    CHECK(run_cli_capture(2, aroot, &root_cfg, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_OK);
    CHECK(g_mock.open_calls == 2 && g_mock.openat_calls == 0 && g_mock.ioctl_calls == 1);
#ifdef O_PATH
    CHECK((g_mock.last_root_flags & O_PATH) == 0);
    CHECK(g_mock.opath_open_count == 0 && g_mock.rdonly_dir_open_count == 1);
#endif
    CHECK(mock_count_open_slots() == 0);

    /* Multi-segment success verifies O_PATH on ancestors and O_RDONLY on leaf only. */
    static const char mi_sub[] = "51 1 8:86 / /mnt/sub/target rw - f2fs /dev/sdc86 rw\n";
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = mi_sub;
    g_mock.mi_len = strlen(mi_sub);
    g_mock.return_trimmed = 4096ULL;
    CHECK(run_cli_capture(2, am, &cfg, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_OK);
#ifdef O_PATH
    CHECK((g_mock.last_root_flags & O_PATH) != 0);
    CHECK((g_mock.last_openat_flags & O_PATH) == 0);
    CHECK(g_mock.opath_open_count == 3 && g_mock.rdonly_dir_open_count == 1);
#endif
    CHECK(mock_count_open_slots() == 0);

    /* Leaf openat errors */
    struct { int eno; int want_rc; const char *want_reason; } cases[] = {
        { ELOOP,   DIJUN_FSTRIM_ERR_UNSAFE, "symlink_rejected" },
        { ENOTDIR, DIJUN_FSTRIM_ERR_UNSAFE, "not_directory" },
        { ENOENT,  DIJUN_FSTRIM_ERR_NOENT,  "not_found" },
        { EACCES,  DIJUN_FSTRIM_ERR_PERM,   "permission_denied" },
        { EPERM,   DIJUN_FSTRIM_ERR_PERM,   "permission_denied" },
        { EINTR,   DIJUN_FSTRIM_ERR_INTR,   "interrupted" },
        { EROFS,   DIJUN_FSTRIM_ERR_ROFS,   "readonly_fs" },
        { EBUSY,   DIJUN_FSTRIM_ERR_BUSY,   "device_busy" },
        { EIO,     DIJUN_FSTRIM_ERR_IO,     "open_failed" },
    };
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        char *ad[] = { "dijun_fstrim", "/data" };
        mock_reset();
        g_mock.enabled = true;
        g_mock.fail_openat_step = 1;
        g_mock.fail_openat_errno = cases[i].eno;
        int rc = run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err));
        CHECK(rc == cases[i].want_rc);
        CHECK(strstr(err, cases[i].want_reason) != NULL);
        CHECK(g_mock.ioctl_calls == 0 && g_mock.bad_open_flags_seen == 0);
        CHECK(mock_count_open_slots() == 0);
    }

    /* Root "/" open failure */
    char *ad[] = { "dijun_fstrim", "/data" };
    mock_reset();
    g_mock.enabled = true;
    g_mock.open_root_errno = EACCES;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_PERM);
    CHECK(g_mock.bad_open_flags_seen == 0 && mock_count_open_slots() == 0);

    mock_reset();
}

static void test_t5_fstatfs_magic_and_rdonly(void)
{
    char out[512], err[512];
    char *ad[] = { "dijun_fstrim", "/data" };
    char *ad_slash[] = { "dijun_fstrim", "/data/" };
    size_t i;

    /* Valid F2FS / EXT4 / HMFS */
    struct { uint64_t magic; const char *fs; uint64_t trimmed; } ok_fs[] = {
        { DIJUN_F2FS_SUPER_MAGIC, "f2fs", 104857600ULL },
        { DIJUN_EXT4_SUPER_MAGIC, "ext4", 0ULL },
        { DIJUN_HMFS_SUPER_MAGIC, "hmfs", UINT64_MAX },
    };
    for (i = 0; i < sizeof(ok_fs) / sizeof(ok_fs[0]); ++i) {
        char mi[256];
        snprintf(mi, sizeof(mi),
                 "31 1 8:86 / /data rw,noatime - %s /dev/block/sdc86 rw\n",
                 ok_fs[i].fs);
        mock_reset();
        g_mock.enabled = true;
        g_mock.target_magic = ok_fs[i].magic;
        g_mock.mi_data = mi;
        g_mock.mi_len = strlen(mi);
        g_mock.return_trimmed = ok_fs[i].trimmed;
        int rc = run_cli_capture(2, (i == 0) ? ad_slash : ad, NULL,
                                 out, sizeof(out), err, sizeof(err));
        CHECK(rc == DIJUN_FSTRIM_OK);
        CHECK(err[0] == '\0');
        CHECK(count_newlines(out) == 1U);
        char want[128];
        snprintf(want, sizeof(want),
                 "dijun_fstrim: status=ok path=/data fs=%s trimmed=%llu\n",
                 ok_fs[i].fs, (unsigned long long)ok_fs[i].trimmed);
        CHECK(strcmp(out, want) == 0);
        CHECK(g_mock.ioctl_calls == 1 && g_mock.last_ioctl_req == (unsigned long)FITRIM);
        CHECK(g_mock.last_range.start == 0ULL && g_mock.last_range.len == UINT64_MAX &&
              g_mock.last_range.minlen == 0ULL);
        CHECK(g_mock.bad_open_flags_seen == 0 && mock_count_open_slots() == 0);
    }

    /* Reject pseudo / read-only / non-allowlisted filesystems and forged upper 32 bits */
    uint64_t bad_magics[] = {
        0x01021994ULL, /* tmpfs */
        0x00009FA0ULL, /* proc */
        0x62656572ULL, /* sysfs */
        0xE0F5E1E2ULL, /* erofs */
        0x73717368ULL, /* squashfs */
        0x858458F6ULL, /* ramfs */
        0x794C7630ULL, /* overlayfs */
        0x65735546ULL, /* fuse */
        0xF97CFF8CULL, /* selinuxfs */
        0x62656570ULL, /* configfs */
        0x63677270ULL, /* cgroup2 */
        0x00001CD1ULL, /* devpts */
        0x9123683EULL, /* btrfs */
        0x00000000ULL,
        0x00000001F2F52010ULL, /* forged upper bits */
        0xFFFFFFFFFEF52024ULL  /* sign-extended 64-bit value */
    };
    for (i = 0; i < sizeof(bad_magics) / sizeof(bad_magics[0]); ++i) {
        mock_reset();
        g_mock.enabled = true;
        g_mock.target_magic = bad_magics[i];
        g_mock.mi_data = k_valid_mi;
        g_mock.mi_len = strlen(k_valid_mi);
        int rc = run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err));
        CHECK(rc == DIJUN_FSTRIM_ERR_UNSAFE);
        CHECK(strstr(err, "reason=unsupported_fs") != NULL);
        CHECK(g_mock.ioctl_calls == 0 && mock_count_open_slots() == 0);
    }

    /* ST_RDONLY flag on fstatfs */
    mock_reset();
    g_mock.enabled = true;
    g_mock.target_f_flags = DIJUN_ST_RDONLY_FLAG;
    g_mock.mi_data = k_valid_mi;
    g_mock.mi_len = strlen(k_valid_mi);
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_ROFS);
    CHECK(strstr(err, "reason=readonly_fs") != NULL && g_mock.ioctl_calls == 0);
    CHECK(mock_count_open_slots() == 0);

    /* Non-directory mode returned by fstat */
    mode_t bad_modes[] = { S_IFREG | 0644, S_IFLNK | 0777, S_IFIFO | 0600, S_IFCHR | 0600 };
    for (i = 0; i < sizeof(bad_modes) / sizeof(bad_modes[0]); ++i) {
        mock_reset();
        g_mock.enabled = true;
        g_mock.target_mode = bad_modes[i];
        CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
        CHECK(strstr(err, "reason=not_directory") != NULL && g_mock.ioctl_calls == 0);
        CHECK(mock_count_open_slots() == 0);
    }

    /* Reject UNNAMED_MAJOR (0:X) anonymous / pseudo / FUSE device */
    static const char mi_anon[] = "31 1 0:42 / /data rw - f2fs fuse rw\n";
    mock_reset();
    g_mock.enabled = true;
    g_mock.target_major = 0;
    g_mock.target_minor = 42;
    g_mock.mi_data = mi_anon;
    g_mock.mi_len = strlen(mi_anon);
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "reason=anon_device_rejected") != NULL && g_mock.ioctl_calls == 0);
    CHECK(mock_count_open_slots() == 0);

    mock_reset();
}

static void test_t6_mountinfo_adversarial(void)
{
    char out[512], err[512];
    char *ad[] = { "dijun_fstrim", "/data" };
    struct {
        const char *mi;
        int want_rc;
        const char *want_reason;
    } cases[] = {
        /* Stacked overmount ro overrides earlier rw */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw\n"
            "41 31 8:86 / /data ro,noatime - f2fs /dev/sdc86 ro\n",
            DIJUN_FSTRIM_ERR_ROFS, "readonly_mount"
        },
        /* Stacked overmount tmpfs overrides earlier f2fs */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw\n"
            "41 31 8:86 / /data rw,noatime - tmpfs tmpfs rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "fstype_mismatch"
        },
        /* Stacked overmount rw f2fs overrides earlier ro tmpfs -> OK */
        {
            "31 1 0:99 / /data ro,noatime - tmpfs tmpfs ro\n"
            "41 31 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw\n",
            DIJUN_FSTRIM_OK, NULL
        },
        /* No trailing newline -> OK */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw",
            DIJUN_FSTRIM_OK, NULL
        },
        /* Superblock remounted ro while VFS mount still reports rw */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 ro,errors=remount-ro\n",
            DIJUN_FSTRIM_ERR_ROFS, "readonly_mount"
        },
        /* Contradictory rw,ro in VFS opts */
        {
            "31 1 8:86 / /data rw,ro,noatime - f2fs /dev/sdc86 rw\n",
            DIJUN_FSTRIM_ERR_ROFS, "readonly_mount"
        },
        /* Substring 'myrw' spoofing 'rw' */
        {
            "31 1 8:86 / /data myrw,noatime - f2fs /dev/sdc86 rw\n",
            DIJUN_FSTRIM_ERR_ROFS, "readonly_mount"
        },
        /* Missing rw token */
        {
            "31 1 8:86 / /data noatime - f2fs /dev/sdc86 rw\n",
            DIJUN_FSTRIM_ERR_ROFS, "readonly_mount"
        },
        /* fstype mismatch vs fstatfs (f2fs vs ext4) */
        {
            "31 1 8:86 / /data rw,noatime - ext4 /dev/sdc86 rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "fstype_mismatch"
        },
        /* st_dev major:minor mismatch */
        {
            "31 1 8:87 / /data rw,noatime - f2fs /dev/sdc87 rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "dev_mismatch"
        },
        /* Bind mount of subdirectory (root != "/") */
        {
            "31 1 8:86 /subdir /data rw,noatime - f2fs /dev/sdc86 rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "bind_subroot_rejected"
        },
        /* Not present in mountinfo */
        {
            "32 1 8:70 / /metadata rw,noatime - f2fs /dev/sdc70 rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "not_mountpoint"
        },
        /* Missing '-' separator */
        {
            "31 1 8:86 / /data rw,noatime f2fs /dev/sdc86 rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Extra trailing field */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw extra\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Trailing space */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw \n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Malformed mountpoint octal escape fails closed as mountinfo_malformed */
        {
            "31 1 8:86 / /data\\999 rw,noatime - f2fs /dev/sdc86 rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Malformed mountpoint octal escape AFTER valid /data MUST NOT bypass */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw\n"
            "41 31 8:86 / /data\\999 ro,noatime - f2fs /dev/sdc86 ro\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Truncated octal escape in mountpoint after valid /data */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw\n"
            "41 31 8:86 / /other\\12 ro,noatime - f2fs /dev/sdc86 ro\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Out-of-range octal escape (\777 > 255) in mountpoint after valid /data */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw\n"
            "41 31 8:86 / /other\\777 ro,noatime - f2fs /dev/sdc86 ro\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Double space before mountpoint AFTER valid /data MUST fail closed */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw\n"
            "41  31 8:86 / /data ro,noatime - f2fs /dev/sdc86 ro\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Corrupt short line AFTER valid /data MUST fail closed */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw\n"
            "bad_short_line\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Malformed source device octal escape */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc\\999 rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Empty comma-separated mount option tokens rejected */
        {
            "31 1 8:86 / /data rw,,noatime - f2fs /dev/sdc86 rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        {
            "31 1 8:86 / /data ,rw - f2fs /dev/sdc86 rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        {
            "31 1 8:86 / /data rw - f2fs /dev/sdc86 rw,\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Malformed root octal escape (NUL \000) */
        {
            "31 1 8:86 /\\000 /data rw,noatime - f2fs /dev/sdc86 rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Double space separator */
        {
            "31 1 8:86 / /data  rw - f2fs /dev/sdc86 rw\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Stacked overmount ro using octal-escaped mountpoint /\144ata -> /data */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw\n"
            "41 31 8:86 / /\\144ata ro,noatime - f2fs /dev/sdc86 ro\n",
            DIJUN_FSTRIM_ERR_ROFS, "readonly_mount"
        },
        /* Valid rw mount with errors=remount-ro option must NOT false-positive as ro */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw,errors=remount-ro\n",
            DIJUN_FSTRIM_OK, NULL
        },
        /* Trailing CR on sb_opts (both on rw and on trailing option) rejected as malformed */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw\r\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw,discard\r\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Stacked malformed line after valid line MUST reject */
        {
            "31 1 8:86 / /data rw,noatime - f2fs /dev/sdc86 rw\n"
            "41 31 8:86 / /data rw_truncated\n",
            DIJUN_FSTRIM_ERR_UNSAFE, "mountinfo_malformed"
        },
        /* Real dijun HarmonyOS stacked tmpfs -> f2fs mountinfo shape -> OK */
        {
            "42 26 0:28 / /data rw,nosuid,nodev,relatime - tmpfs /mnt/hmos/usr/data rw,seclabel,size=262144k,mode=771\n"
            "43 26 0:29 / /metadata rw,nosuid,nodev,relatime - tmpfs /mnt/hmos/usr/metadata rw,seclabel,size=16384k,mode=755\n"
            "47 42 8:86 / /data rw,nosuid,nodev,noatime - f2fs /mnt/hmos/usr/dev/block/by-name/userdata rw,seclabel,discard,discard_unit=segment\n"
            "443 47 8:86 /app/el1/bundle/public/pkg /data/storage/el1/bundle/pkg rw,nosuid,nodev,noatime - f2fs /mnt/hmos/usr/dev/block/by-name/userdata rw,seclabel\n",
            DIJUN_FSTRIM_OK, NULL
        },
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        mock_reset();
        g_mock.enabled = true;
        g_mock.mi_data = cases[i].mi;
        g_mock.mi_len = strlen(cases[i].mi);
        g_mock.mi_chunk_cap = (i % 2U == 0U) ? 13U : 0U; /* Stress partial reads */
        g_mock.return_trimmed = 4096ULL;
        int rc = run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err));
        CHECK(rc == cases[i].want_rc);
        if (cases[i].want_reason != NULL) {
            CHECK(strstr(err, cases[i].want_reason) != NULL);
            CHECK(g_mock.ioctl_calls == 0);
        } else {
            CHECK(g_mock.ioctl_calls == 1);
        }
        CHECK(mock_count_open_slots() == 0);
    }

    /* Embedded NUL byte AFTER valid /data line -> malformed */
    static const char mi_nul[] = "31 1 8:86 / /data rw - f2fs /dev/sdc86 rw\n\0bad\n";
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = mi_nul;
    g_mock.mi_len = sizeof(mi_nul) - 1U;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "mountinfo_malformed") != NULL && g_mock.ioctl_calls == 0 && mock_count_open_slots() == 0);

    /* Embedded NUL byte BEFORE valid /data line -> sticky malformed (must NOT be wiped) */
    static const char mi_nul_before[] = "\0bad\n31 1 8:86 / /data rw - f2fs /dev/sdc86 rw\n";
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = mi_nul_before;
    g_mock.mi_len = sizeof(mi_nul_before) - 1U;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "mountinfo_malformed") != NULL && g_mock.ioctl_calls == 0 && mock_count_open_slots() == 0);

    /* Long validly-escaped unrelated mountpoint (>1024 B) skipped; bad escape past 1024 B rejected */
    char long_buf[6400];
    int pfx = snprintf(long_buf, sizeof(long_buf),
                       "31 1 8:86 / /data rw - f2fs /dev/sdc86 rw\n"
                       "99 1 0:9 / /");
    memset(long_buf + pfx, 'z', 1400);
    snprintf(long_buf + pfx + 1400, sizeof(long_buf) - (size_t)(pfx + 1400),
             " rw - tmpfs tmpfs rw\n");
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = long_buf;
    g_mock.mi_len = strlen(long_buf);
    g_mock.return_trimmed = 4096ULL;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_OK);
    CHECK(g_mock.ioctl_calls == 1 && mock_count_open_slots() == 0);

    snprintf(long_buf + pfx + 1400, sizeof(long_buf) - (size_t)(pfx + 1400),
             "\\999 rw - tmpfs tmpfs rw\n");
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = long_buf;
    g_mock.mi_len = strlen(long_buf);
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "mountinfo_malformed") != NULL && g_mock.ioctl_calls == 0);

    /* Unrelated overlong line (>4096 B) whose field-5 trailing space lands at EXACT index 4095 -> OK */
    pfx = snprintf(long_buf, sizeof(long_buf), "31 1 8:86 / /data rw - f2fs /dev/sdc86 rw\n");
    int lstart = pfx;
    pfx += snprintf(long_buf + pfx, sizeof(long_buf) - (size_t)pfx, "99 1 0:9 / /");
    while (pfx - lstart < DIJUN_FSTRIM_LINE_MAX - 1) {
        long_buf[pfx++] = 'x';
    }
    long_buf[pfx++] = ' '; /* index 4095: cleanly terminates field 5 inside line_buf */
    snprintf(long_buf + pfx, sizeof(long_buf) - (size_t)pfx, "rw - tmpfs tmpfs rw\n");
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = long_buf;
    g_mock.mi_len = strlen(long_buf);
    g_mock.return_trimmed = 4096ULL;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_OK);
    CHECK(g_mock.ioctl_calls == 1 && mock_count_open_slots() == 0);

    /* Overlong line where field 5 has NO space inside 4096 B (space at index 4096) -> fail-closed */
    long_buf[lstart + DIJUN_FSTRIM_LINE_MAX - 1] = 'x';
    snprintf(long_buf + lstart + DIJUN_FSTRIM_LINE_MAX,
             sizeof(long_buf) - (size_t)(lstart + DIJUN_FSTRIM_LINE_MAX),
             " rw - tmpfs tmpfs rw\n");
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = long_buf;
    g_mock.mi_len = strlen(long_buf);
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "mountinfo_malformed") != NULL && g_mock.ioctl_calls == 0);

    /* Overlong UNRELATED line (6000 B) -> safely skipped, /data still OK */
    pfx = snprintf(long_buf, sizeof(long_buf), "10 1 0:5 / /unrelated rw");
    memset(long_buf + pfx, 'a', 5500);
    snprintf(long_buf + pfx + 5500, sizeof(long_buf) - (size_t)(pfx + 5500),
             " - tmpfs tmpfs rw\n31 1 8:86 / /data rw - f2fs /dev/sdc86 rw\n");
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = long_buf;
    g_mock.mi_len = strlen(long_buf);
    g_mock.return_trimmed = 8192ULL;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_OK);
    CHECK(g_mock.ioctl_calls == 1 && mock_count_open_slots() == 0);

    /* Overlong TARGET /data line (6000 B) -> fail-closed malformed */
    pfx = snprintf(long_buf, sizeof(long_buf),
                   "31 1 8:86 / /data rw - f2fs /dev/sdc86 rw\n"
                   "41 31 8:86 / /data rw,");
    memset(long_buf + pfx, 'b', 5500);
    snprintf(long_buf + pfx + 5500, sizeof(long_buf) - (size_t)(pfx + 5500),
             " - f2fs /dev/sdc86 rw\n");
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = long_buf;
    g_mock.mi_len = strlen(long_buf);
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "mountinfo_malformed") != NULL && g_mock.ioctl_calls == 0);

    /* Overlong line truncated before mountpoint finishes -> fail-closed */
    pfx = snprintf(long_buf, sizeof(long_buf),
                   "31 1 8:86 / /data rw - f2fs /dev/sdc86 rw\n"
                   "41 31 8:86 / /");
    memset(long_buf + pfx, 'c', 5500);
    long_buf[pfx + 5500] = '\n';
    long_buf[pfx + 5501] = '\0';
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = long_buf;
    g_mock.mi_len = strlen(long_buf);
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "mountinfo_malformed") != NULL && g_mock.ioctl_calls == 0);

    /* Non-procfs /proc/self/mountinfo spoofing */
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_magic = 0x01021994ULL; /* tmpfs */
    g_mock.mi_data = k_valid_mi;
    g_mock.mi_len = strlen(k_valid_mi);
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "mountinfo_not_procfs") != NULL && g_mock.ioctl_calls == 0);

    /* Non-regular mountinfo (FIFO mode) */
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_mode = S_IFIFO | 0600;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "mountinfo_not_regular") != NULL && g_mock.ioctl_calls == 0);

    /* Symlink mountinfo (ELOOP) */
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_open_errno = ELOOP;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "mountinfo_symlink_rejected") != NULL && g_mock.ioctl_calls == 0);

    /* Oversized mountinfo (> 2 MiB) */
    static const char unit_line[] = "99 1 0:9 / /other rw - tmpfs tmpfs rw\n";
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = unit_line;
    g_mock.mi_len = strlen(unit_line);
    g_mock.mi_repeat_count = (DIJUN_FSTRIM_MOUNTINFO_MAX_BYTES / strlen(unit_line)) + 16U;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(strstr(err, "mountinfo_too_large") != NULL && g_mock.ioctl_calls == 0);

    /* mountinfo read EINTR: 3 retries succeed, 4th fails with ERR_INTR */
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = k_valid_mi;
    g_mock.mi_len = strlen(k_valid_mi);
    g_mock.mi_read_eintr_count = 3;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_OK);
    CHECK(mock_count_open_slots() == 0);

    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = k_valid_mi;
    g_mock.mi_len = strlen(k_valid_mi);
    g_mock.mi_read_eintr_count = 4;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_INTR);
    CHECK(g_mock.ioctl_calls == 0 && mock_count_open_slots() == 0);

    /* Non-consecutive EINTR total budget (> DIJUN_FSTRIM_MAX_EINTR_TOTAL) fails with ERR_INTR */
    mock_reset();
    g_mock.enabled = true;
    g_mock.mi_data = k_valid_mi;
    g_mock.mi_len = strlen(k_valid_mi);
    g_mock.mi_chunk_cap = 4U;
    g_mock.mi_read_eintr_per_read = 1;
    CHECK(run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_INTR);
    CHECK(g_mock.ioctl_calls == 0 && mock_count_open_slots() == 0);

    mock_reset();
}

static void test_t7_ioctl_errors_and_minlen_and_real_fs(void)
{
    char out[512], err[512];
    size_t i;

    /* F2FS & HMFS 32-bit minlen truncation guard (fs/f2fs/file.c:2648) */
    char *am4g[] = { "dijun_fstrim", "-m", "4G", "/data" };
    mock_reset();
    g_mock.enabled = true;
    g_mock.target_magic = DIJUN_F2FS_SUPER_MAGIC;
    g_mock.mi_data = k_valid_mi;
    g_mock.mi_len = strlen(k_valid_mi);
    CHECK(run_cli_capture(4, am4g, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_USAGE);
    CHECK(strstr(err, "minlen_exceeds_u32") != NULL && g_mock.ioctl_calls == 0);

    static const char mi_hmfs[] = "31 1 8:86 / /data rw - hmfs /dev/sdc86 rw\n";
    mock_reset();
    g_mock.enabled = true;
    g_mock.target_magic = DIJUN_HMFS_SUPER_MAGIC;
    g_mock.mi_data = mi_hmfs;
    g_mock.mi_len = strlen(mi_hmfs);
    CHECK(run_cli_capture(4, am4g, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_USAGE);
    CHECK(strstr(err, "minlen_exceeds_u32") != NULL && g_mock.ioctl_calls == 0);

    /* F2FS at exact UINT32_MAX allowed */
    char *amu32[] = { "dijun_fstrim", "-m", "4294967295", "-v", "/data" };
    mock_reset();
    g_mock.enabled = true;
    g_mock.target_magic = DIJUN_F2FS_SUPER_MAGIC;
    g_mock.mi_data = k_valid_mi;
    g_mock.mi_len = strlen(k_valid_mi);
    g_mock.return_trimmed = 123456ULL;
    CHECK(run_cli_capture(5, amu32, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_OK);
    CHECK(g_mock.last_range.minlen == 4294967295ULL);
    CHECK(strstr(out, "start=0 req_len=18446744073709551615 minlen=4294967295 trimmed=123456") != NULL);

    /* EXT4 allows 64-bit minlen (4G) */
    static const char mi_ext4[] = "31 1 8:86 / /data rw - ext4 /dev/sdc86 rw\n";
    mock_reset();
    g_mock.enabled = true;
    g_mock.target_magic = DIJUN_EXT4_SUPER_MAGIC;
    g_mock.mi_data = mi_ext4;
    g_mock.mi_len = strlen(mi_ext4);
    g_mock.return_trimmed = 65536ULL;
    CHECK(run_cli_capture(4, am4g, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_OK);
    CHECK(g_mock.last_range.minlen == 4294967296ULL);

    /* Explicit ioctl errno mapping */
    struct { int eno; int want_rc; const char *eno_name; const char *reason; } icases[] = {
        { EOPNOTSUPP, DIJUN_FSTRIM_ERR_NOTSUP, "EOPNOTSUPP", "not_supported" },
        { ENOTTY,     DIJUN_FSTRIM_ERR_NOTSUP, "ENOTTY",     "not_supported" },
        { EROFS,      DIJUN_FSTRIM_ERR_ROFS,   "EROFS",      "readonly_fs" },
        { EBUSY,      DIJUN_FSTRIM_ERR_BUSY,   "EBUSY",      "device_busy" },
        { EPERM,      DIJUN_FSTRIM_ERR_PERM,   "EPERM",      "permission_denied" },
        { EACCES,     DIJUN_FSTRIM_ERR_PERM,   "EACCES",     "permission_denied" },
        { EINTR,      DIJUN_FSTRIM_ERR_INTR,   "EINTR",      "interrupted" },
        { EINVAL,     DIJUN_FSTRIM_ERR_IO,     "EINVAL",     "invalid_kernel_range" },
#ifdef EUCLEAN
        { EUCLEAN,    DIJUN_FSTRIM_ERR_IO,     "EUCLEAN",    "fs_corrupted" },
#endif
        { EIO,        DIJUN_FSTRIM_ERR_IO,     "EIO",        "ioctl_failed" },
    };
    char *ad[] = { "dijun_fstrim", "/data" };
    for (i = 0; i < sizeof(icases) / sizeof(icases[0]); ++i) {
        mock_reset();
        g_mock.enabled = true;
        g_mock.mi_data = k_valid_mi;
        g_mock.mi_len = strlen(k_valid_mi);
        g_mock.ioctl_errno = icases[i].eno;
        int rc = run_cli_capture(2, ad, NULL, out, sizeof(out), err, sizeof(err));
        CHECK(rc == icases[i].want_rc);
        CHECK(out[0] == '\0');
        CHECK(count_newlines(err) == 1U);
        CHECK(strstr(err, icases[i].eno_name) != NULL);
        CHECK(strstr(err, icases[i].reason) != NULL);
        CHECK(strstr(err, "trimmed=0") != NULL);
        CHECK(g_mock.ioctl_calls == 1); /* Must NOT retry EINTR forever */
        CHECK(mock_count_open_slots() == 0);
    }

    /* Log injection resistance on invalid path (newline & space key=value spoofing) */
    char *ainj[] = { "dijun_fstrim", "/data\nFAKE status=ok trimmed=999" };
    mock_reset();
    CHECK(run_cli_capture(2, ainj, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_USAGE);
    CHECK(count_newlines(err) == 1U);
    CHECK(strstr(err, "FAKE") == NULL);
    CHECK(strstr(err, "path=<invalid>") != NULL);

    char *ainj_sp[] = { "dijun_fstrim", "/data evil trimmed=999" };
    CHECK(run_cli_capture(2, ainj_sp, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
    CHECK(count_newlines(err) == 1U);
    CHECK(strstr(err, " trimmed=999") == NULL);
    CHECK(strstr(err, "path=/data\\x20evil\\x20trimmed\\x3d999 trimmed=0") != NULL);

    /* Real filesystem FIFO & symlink (leaf + intermediate) & regular file tests */
    char tmpdir[] = ".build_tmp_fstrim_ut_XXXXXX";
    char cwd[512];
    if (getcwd(cwd, sizeof(cwd)) != NULL && mkdtemp(tmpdir) != NULL) {
        char abs_base[768];
        char real_dir[832];
        char real_sub[864];
        char link_dir[832];
        char link_sub[864];
        char fifo_mi[832];
        char link_mi[832];
        char reg_file[832];
        char fifo_leaf[832];
        char dang_link[832];
        char search_only[832];
        char search_leaf[864];
        snprintf(abs_base, sizeof(abs_base), "%s/%s", cwd, tmpdir);
        snprintf(real_dir, sizeof(real_dir), "%s/real", abs_base);
        snprintf(real_sub, sizeof(real_sub), "%s/real/sub", abs_base);
        snprintf(link_dir, sizeof(link_dir), "%s/link", abs_base);
        snprintf(link_sub, sizeof(link_sub), "%s/link/sub", abs_base);
        snprintf(fifo_mi, sizeof(fifo_mi), "%s/mi.fifo", abs_base);
        snprintf(link_mi, sizeof(link_mi), "%s/mi.link", abs_base);
        snprintf(reg_file, sizeof(reg_file), "%s/reg", abs_base);
        snprintf(fifo_leaf, sizeof(fifo_leaf), "%s/leaf.fifo", abs_base);
        snprintf(dang_link, sizeof(dang_link), "%s/dang.link", abs_base);
        snprintf(search_only, sizeof(search_only), "%s/xonly", abs_base);
        snprintf(search_leaf, sizeof(search_leaf), "%s/xonly/leaf", abs_base);

        CHECK(mkdir(real_dir, 0755) == 0);
        CHECK(mkdir(real_sub, 0755) == 0);
        CHECK(mkdir(search_only, 0755) == 0);
        CHECK(mkdir(search_leaf, 0755) == 0);
        CHECK(chmod(search_only, 0111) == 0);
        CHECK(symlink(real_dir, link_dir) == 0);
        CHECK(symlink("/nonexistent_dijun_target", dang_link) == 0);
        CHECK(mkfifo(fifo_mi, 0600) == 0);
        CHECK(mkfifo(fifo_leaf, 0600) == 0);
        CHECK(symlink("/proc/self/mountinfo", link_mi) == 0);
        int rfd = __real_open(reg_file, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
        CHECK(rfd >= 0);
        if (rfd >= 0) {
            __real_close(rfd);
        }

        const char *allow_real[] = { link_dir, link_sub, reg_file, fifo_leaf, dang_link, search_leaf };
        struct dijun_fstrim_config rcfg = {
            .mountinfo_path = "/proc/self/mountinfo",
            .allowed_paths = allow_real,
            .allowed_count = 6
        };
        /*
         * POSIX allows ELOOP or ENOTDIR when O_DIRECTORY|O_NOFOLLOW hits a symlink;
         * Linux 6.x returns ENOTDIR (verified on host). Both map to ERR_UNSAFE (3).
         */
        char *al[] = { "dijun_fstrim", link_dir };
        CHECK(run_cli_capture(2, al, &rcfg, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
        CHECK(strstr(err, "symlink_rejected") != NULL || strstr(err, "not_directory") != NULL);

        char *als[] = { "dijun_fstrim", link_sub };
        CHECK(run_cli_capture(2, als, &rcfg, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
        CHECK(strstr(err, "symlink_rejected") != NULL || strstr(err, "not_directory") != NULL);

        char *ar[] = { "dijun_fstrim", reg_file };
        CHECK(run_cli_capture(2, ar, &rcfg, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
        CHECK(strstr(err, "not_directory") != NULL);

        /* Real leaf FIFO must fail immediately with ENOTDIR (never block). */
        char *afl[] = { "dijun_fstrim", fifo_leaf };
        CHECK(run_cli_capture(2, afl, &rcfg, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
        CHECK(strstr(err, "not_directory") != NULL);

        /* Real dangling symlink rejected as UNSAFE (not followed). */
        char *adg[] = { "dijun_fstrim", dang_link };
        CHECK(run_cli_capture(2, adg, &rcfg, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
        CHECK(strstr(err, "symlink_rejected") != NULL || strstr(err, "not_directory") != NULL);

        /* Search-only (0111) intermediate parent traversed via O_PATH without EACCES. */
        char *aso[] = { "dijun_fstrim", search_leaf };
        int rc_so = run_cli_capture(2, aso, &rcfg, out, sizeof(out), err, sizeof(err));
        CHECK(rc_so == DIJUN_FSTRIM_ERR_UNSAFE);
        CHECK(strstr(err, "permission_denied") == NULL);
        CHECK(strstr(err, "anon_device_rejected") != NULL ||
              strstr(err, "unsupported_fs") != NULL ||
              strstr(err, "not_mountpoint") != NULL);

        /* Real FIFO & symlink mountinfo with mocked /data dir */
        struct dijun_fstrim_config fcfg = { .mountinfo_path = fifo_mi };
        mock_reset();
        g_mock.enabled = true;
        g_mock.passthrough_mountinfo = true;
        CHECK(run_cli_capture(2, ad, &fcfg, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
        CHECK(strstr(err, "mountinfo_not_regular") != NULL && mock_count_open_slots() == 0);

        struct dijun_fstrim_config lcfg = { .mountinfo_path = link_mi };
        mock_reset();
        g_mock.enabled = true;
        g_mock.passthrough_mountinfo = true;
        CHECK(run_cli_capture(2, ad, &lcfg, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
        CHECK(strstr(err, "mountinfo_symlink_rejected") != NULL && mock_count_open_slots() == 0);
        mock_reset();

        chmod(search_only, 0755);
        rmdir(search_leaf);
        rmdir(search_only);
        unlink(dang_link);
        unlink(fifo_leaf);
        unlink(reg_file);
        unlink(link_mi);
        unlink(fifo_mi);
        unlink(link_dir);
        rmdir(real_sub);
        rmdir(real_dir);
        rmdir(tmpdir);
    } else {
        CHECK(false);
    }
}

static void *tsan_worker(void *arg)
{
    int tid = *(int *)arg;
    char out[512], err[512];
    int iter;

    for (iter = 0; iter < 200; ++iter) {
        int mode = (tid + iter) % 5;
        mock_reset();
        g_mock.enabled = true;
        g_mock.mi_data = k_valid_mi;
        g_mock.mi_len = strlen(k_valid_mi);

        if (mode == 0) {
            char *av[] = { "dijun_fstrim", "-o", "4K", "-l", "16M", "-m", "4K", "-v", "/data" };
            g_mock.return_trimmed = (uint64_t)(tid * 1000 + iter) * 4096ULL;
            int rc = run_cli_capture(9, av, NULL, out, sizeof(out), err, sizeof(err));
            CHECK(rc == DIJUN_FSTRIM_OK);
            CHECK(strstr(out, "status=ok") != NULL);
        } else if (mode == 1) {
            char *av[] = { "dijun_fstrim", "/metadata" };
            g_mock.target_minor = 70;
            g_mock.return_trimmed = 4096ULL;
            int rc = run_cli_capture(2, av, NULL, out, sizeof(out), err, sizeof(err));
            CHECK(rc == DIJUN_FSTRIM_OK);
        } else if (mode == 2) {
            char *av[] = { "dijun_fstrim", "/data" };
            g_mock.ioctl_errno = EOPNOTSUPP;
            int rc = run_cli_capture(2, av, NULL, out, sizeof(out), err, sizeof(err));
            CHECK(rc == DIJUN_FSTRIM_ERR_NOTSUP);
        } else if (mode == 3) {
            char *av[] = { "dijun_fstrim", "/system" };
            int rc = run_cli_capture(2, av, NULL, out, sizeof(out), err, sizeof(err));
            CHECK(rc == DIJUN_FSTRIM_ERR_UNSAFE);
        } else {
            char *av[] = { "dijun_fstrim", "-o", "18446744073709551615", "-l", "1", "/data" };
            int rc = run_cli_capture(6, av, NULL, out, sizeof(out), err, sizeof(err));
            CHECK(rc == DIJUN_FSTRIM_ERR_USAGE);
        }
        CHECK(mock_count_open_slots() == 0);
    }
    mock_reset();
    return NULL;
}

static void test_t8_tsan_concurrent(void)
{
    pthread_t th[8];
    int tids[8];
    int i;

    for (i = 0; i < 8; ++i) {
        tids[i] = i;
        CHECK(pthread_create(&th[i], NULL, tsan_worker, &tids[i]) == 0);
    }
    for (i = 0; i < 8; ++i) {
        CHECK(pthread_join(th[i], NULL) == 0);
    }
}

static void test_t9_cli_help_version_readonly(void)
{
    char out[512], err[512];
    char *ah[] = { "dijun_fstrim", "--help" };
    char *av[] = { "dijun_fstrim", "-V" };
    char *ap[] = { "dijun_fstrim", "/proc" };

    mock_reset();
    CHECK(run_cli_capture(2, ah, NULL, out, sizeof(out), err, sizeof(err)) == 0);
    CHECK(strstr(out, "Usage: dijun_fstrim") != NULL && err[0] == '\0');
    CHECK(run_cli_capture(2, av, NULL, out, sizeof(out), err, sizeof(err)) == 0);
    CHECK(strstr(out, DIJUN_FSTRIM_VERSION) != NULL && err[0] == '\0');
    CHECK(run_cli_capture(2, ap, NULL, out, sizeof(out), err, sizeof(err)) == DIJUN_FSTRIM_ERR_UNSAFE);
}

int main(void)
{
    int fd_before = count_real_fds();
    int fd_after;
    int fd_delta;
    int checks;
    int fails;
    int active_mock;

    test_t1_parse_size();
    test_t2_canonicalize_path();
    test_t3_argv_and_range();
    test_t4_allowlist_and_open_errors();
    test_t5_fstatfs_magic_and_rdonly();
    test_t6_mountinfo_adversarial();
    test_t7_ioctl_errors_and_minlen_and_real_fs();
    test_t8_tsan_concurrent();
    test_t9_cli_help_version_readonly();

    fd_after = count_real_fds();
    fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : -999;
    active_mock = atomic_load_explicit(&g_active_mock_fds, memory_order_relaxed);
    CHECK(fd_delta == 0);
    CHECK(active_mock == 0);

    checks = atomic_load_explicit(&g_total_checks, memory_order_relaxed);
    fails = atomic_load_explicit(&g_total_fails, memory_order_relaxed);

    printf("TEST_DIJUN_FSTRIM %s checks=%d fails=%d fd_before=%d fd_after=%d fd_delta=%d active_mock_fds=%d\n",
           (fails == 0) ? "PASS" : "FAIL",
           checks, fails, fd_before, fd_after, fd_delta, active_mock);
    return (fails == 0) ? 0 : 1;
}
