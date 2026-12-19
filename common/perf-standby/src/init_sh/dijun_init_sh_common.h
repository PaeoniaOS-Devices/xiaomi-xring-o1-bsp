/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_init_sh_common.h - Shared zero-shell, zero-subprocess, symlink-safe C11
 * helpers and OHOS libsqlite.z.so / host libsqlite3.so dynamic loader for
 * #12.3 u:r:dijun_init_sh:s0 native binaries.
 *
 * Security & OHOS PIE invariants:
 *   - ZERO system(), popen(), execve(), /system/bin/sh, /system/bin/sqlite3, /system/bin/cp
 *   - ZERO chmod(), fchmod(), fchmodat(), lsetxattr(), setxattr(), syscall(), abort(), bcmp()
 *   - All path traversal below root uses step-by-step openat(..., O_NOFOLLOW | O_CLOEXEC)
 *   - All file writes use O_CREAT | O_EXCL | O_NOFOLLOW + atomic renameat()
 *   - SQLite opens use fchdir(pinned_dir_fd) + child-local relative VFS (dijun_cwd_rel)
 *     serialized under a mutex so host multi-threaded TSan tests are race-free
 */
#ifndef DIJUN_INIT_SH_COMMON_H
#define DIJUN_INIT_SH_COMMON_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

enum {
    DIJ_SH_PATH_CAP        = 1024,
    DIJ_SH_NAME_CAP        = 256,
    DIJ_SH_MAX_PATH_SEGS   = 64,
    DIJ_SH_MAX_SNAP_BYTES  = 256 * 1024 * 1024,
    DIJ_SH_BUSY_TIMEOUT_MS = 3000,
    DIJ_SH_MAX_BUSY_RETRY  = 3,
};

typedef struct sqlite3 dij_sqlite3;
typedef struct sqlite3_stmt dij_sqlite3_stmt;
typedef struct dij_sqlite3_vfs dij_sqlite3_vfs;

/* ABI-exact SQLite3 sqlite3_vfs (verified 168 B, iVersion=3 in OHOS 7.0 libsqlite.z.so). */
struct dij_sqlite3_vfs {
    int iVersion;
    int szOsFile;
    int mxPathname;
    dij_sqlite3_vfs *pNext;
    const char *zName;
    void *pAppData;
    int (*xOpen)(dij_sqlite3_vfs *, const char *, void *, int, int *);
    int (*xDelete)(dij_sqlite3_vfs *, const char *, int);
    int (*xAccess)(dij_sqlite3_vfs *, const char *, int, int *);
    int (*xFullPathname)(dij_sqlite3_vfs *, const char *, int, char *);
    void *(*xDlOpen)(dij_sqlite3_vfs *, const char *);
    void (*xDlError)(dij_sqlite3_vfs *, int, char *);
    void (*(*xDlSym)(dij_sqlite3_vfs *, void *, const char *))(void);
    void (*xDlClose)(dij_sqlite3_vfs *, void *);
    int (*xRandomness)(dij_sqlite3_vfs *, int, char *);
    int (*xSleep)(dij_sqlite3_vfs *, int);
    int (*xCurrentTime)(dij_sqlite3_vfs *, double *);
    int (*xGetLastError)(dij_sqlite3_vfs *, int, char *);
    int (*xCurrentTimeInt64)(dij_sqlite3_vfs *, long long *);
    int (*xSetSystemCall)(dij_sqlite3_vfs *, const char *, void (*)(void));
    void (*(*xGetSystemCall)(dij_sqlite3_vfs *, const char *))(void);
    const char *(*xNextSystemCall)(dij_sqlite3_vfs *, const char *);
};

#if !defined(__cplusplus) && defined(__LP64__)
_Static_assert(sizeof(struct dij_sqlite3_vfs) == 168U,
               "sqlite3_vfs size must match OHOS libsqlite.z.so (168 B)");
_Static_assert(offsetof(struct dij_sqlite3_vfs, pNext) == 16U,
               "sqlite3_vfs.pNext offset must be 16");
#endif

typedef int (*dij_fn_busy_timeout)(dij_sqlite3 *, int);
typedef int (*dij_fn_close)(dij_sqlite3 *);
typedef const unsigned char *(*dij_fn_column_text)(dij_sqlite3_stmt *, int);
typedef int (*dij_fn_exec)(dij_sqlite3 *, const char *,
                           int (*)(void *, int, char **, char **), void *, char **);
typedef int (*dij_fn_finalize)(dij_sqlite3_stmt *);
typedef void (*dij_fn_free)(void *);
typedef int (*dij_fn_step)(dij_sqlite3_stmt *);
typedef int (*dij_fn_prepare_v2)(dij_sqlite3 *, const char *, int,
                                 dij_sqlite3_stmt **, const char **);
typedef int (*dij_fn_open_v2)(const char *, dij_sqlite3 **, int, const char *);
typedef dij_sqlite3_vfs *(*dij_fn_vfs_find)(const char *);
typedef int (*dij_fn_vfs_register)(dij_sqlite3_vfs *, int);
typedef int (*dij_fn_vfs_unregister)(dij_sqlite3_vfs *);

/* Verified byte offsets in OpenHarmony 7.0 libsqlite.z.so sqlite3_export_symbols */
enum {
    DIJ_SQL_OFF_BUSY_TIMEOUT   = 0x070,
    DIJ_SQL_OFF_CLOSE          = 0x080,
    DIJ_SQL_OFF_COLUMN_TEXT    = 0x120,
    DIJ_SQL_OFF_EXEC           = 0x1b8,
    DIJ_SQL_OFF_FINALIZE       = 0x1c8,
    DIJ_SQL_OFF_FREE           = 0x1d0,
    DIJ_SQL_OFF_STEP           = 0x2f0,
    DIJ_SQL_OFF_PREPARE_V2     = 0x3a0,
    DIJ_SQL_OFF_OPEN_V2        = 0x438,
    DIJ_SQL_OFF_VFS_FIND       = 0x468,
    DIJ_SQL_OFF_VFS_REGISTER   = 0x470,
    DIJ_SQL_OFF_VFS_UNREGISTER = 0x478,
};

enum {
    DIJ_SQLITE_OK          = 0,
    DIJ_SQLITE_BUSY        = 5,
    DIJ_SQLITE_LOCKED      = 6,
    DIJ_SQLITE_CANTOPEN    = 14,
    DIJ_SQLITE_ROW         = 100,
    DIJ_SQLITE_DONE        = 101,
    DIJ_SQLITE_OPEN_RO     = 0x00000001,
    DIJ_SQLITE_OPEN_RW     = 0x00000002,
    DIJ_SQLITE_OPEN_URI    = 0x00000040,
    DIJ_SQLITE_OPEN_NOMTX  = 0x00008000,
};

struct dij_sql_vtable {
    void *dl_handle;
    dij_fn_busy_timeout busy_timeout;
    dij_fn_close close_db;
    dij_fn_column_text column_text;
    dij_fn_exec exec_sql;
    dij_fn_finalize finalize;
    dij_fn_free free_mem;
    dij_fn_step step;
    dij_fn_prepare_v2 prepare_v2;
    dij_fn_open_v2 open_v2;
    dij_fn_vfs_find vfs_find;
    dij_fn_vfs_register vfs_register;
    dij_fn_vfs_unregister vfs_unregister;
};

static pthread_mutex_t g_dij_cwd_sql_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_dij_tmp_seq = 0ULL;

static inline uint64_t dij_next_tmp_seq(void)
{
    pthread_mutex_lock(&g_dij_cwd_sql_mu);
    uint64_t v = ++g_dij_tmp_seq;
    pthread_mutex_unlock(&g_dij_cwd_sql_mu);
    return v;
}

static inline uint64_t dij_monotonic_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    if (ts.tv_sec < 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static inline void dij_sleep_ms(int ms, volatile sig_atomic_t *stop_flag)
{
    if (ms <= 0) {
        return;
    }
    struct timespec req;
    req.tv_sec = ms / 1000;
    req.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&req, &req) != 0) {
        if (errno != EINTR) {
            break;
        }
        if (stop_flag != NULL && *stop_flag) {
            break;
        }
    }
}

static inline int dij_path_has_dotdot(const char *p)
{
    if (p == NULL) {
        return 0;
    }
    const char *s = p;
    while (*s != '\0') {
        while (*s == '/') {
            ++s;
        }
        if (*s == '\0') {
            break;
        }
        const char *start = s;
        while (*s != '\0' && *s != '/') {
            unsigned char c = (unsigned char)*s;
            if (c < 0x20U || c == 0x7FU) {
                return 1;
            }
            ++s;
        }
        size_t len = (size_t)(s - start);
        if (len == 2U && start[0] == '.' && start[1] == '.') {
            return 1;
        }
    }
    return 0;
}

static inline int dij_is_restricted_init_sh_domain(const char *data_root)
{
    const char *ctx_path = "/proc/self/attr/current";
    if (data_root != NULL && strcmp(data_root, "/data") != 0) {
        const char *ov = getenv("DIJUN_TEST_SELINUX_CTX_FILE");
        if (ov != NULL && ov[0] != '\0' && !dij_path_has_dotdot(ov)) {
            ctx_path = ov;
        }
    }
    int fd = open(ctx_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    char buf[128];
    ssize_t n;
    do {
        n = read(fd, buf, sizeof(buf) - 1U);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) {
        return 0;
    }
    buf[n] = '\0';
    static const char k_dom[] = "u:r:dijun_init_sh:";
    return (strncmp(buf, k_dom, sizeof(k_dom) - 1U) == 0) ? 1 : 0;
}

static inline int dij_is_safe_name(const char *name)
{
    if (name == NULL || name[0] == '\0' || name[0] == '.') {
        return 0;
    }
    size_t len = 0U;
    for (const char *p = name; *p != '\0'; ++p) {
        unsigned char c = (unsigned char)*p;
        int ok = (c >= 'a' && c <= 'z') ||
                 (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') ||
                 c == '.' || c == '_' || c == '-';
        if (!ok) {
            return 0;
        }
        if (c == '.' && p[1] == '.') {
            return 0;
        }
        ++len;
        if (len >= DIJ_SH_NAME_CAP) {
            return 0;
        }
    }
    return 1;
}

static inline int dij_validate_ident(const char *s)
{
    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    size_t n = 0U;
    for (const char *p = s; *p != '\0'; ++p) {
        unsigned char c = (unsigned char)*p;
        int ok = (c >= 'a' && c <= 'z') ||
                 (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') ||
                 c == '_';
        if (!ok) {
            return 0;
        }
        if (++n >= 128U) {
            return 0;
        }
    }
    return 1;
}

static inline int dij_parse_uint_range(const char *s, long min_v, long max_v, long *out)
{
    if (s == NULL || s[0] == '\0' || out == NULL) {
        return -EINVAL;
    }
    if (s[0] == '0' && s[1] != '\0') {
        return -EINVAL;
    }
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return -EINVAL;
        }
    }
    errno = 0;
    char *endp = NULL;
    long v = strtol(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0' || v < min_v || v > max_v) {
        return -ERANGE;
    }
    *out = v;
    return 0;
}

static inline int dij_copy_cli_path(char *dst, size_t cap, const char *src)
{
    if (dst == NULL || cap == 0U || src == NULL) {
        return -EINVAL;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        return -ENAMETOOLONG;
    }
    memcpy(dst, src, n + 1U);
    return 0;
}

static inline int dij_normalize_dir_path(const char *in, char *out, size_t cap)
{
    if (in == NULL || in[0] == '\0' || out == NULL || cap < 2U) {
        return -EINVAL;
    }
    if (dij_path_has_dotdot(in)) {
        return -EINVAL;
    }
    size_t n = strlen(in);
    if (n >= cap) {
        return -ENAMETOOLONG;
    }
    memcpy(out, in, n + 1U);
    while (n > 1U && out[n - 1U] == '/') {
        out[--n] = '\0';
    }
    return 0;
}

static inline int dij_sql_escape_quotes(const char *in, char *out, size_t cap)
{
    if (in == NULL || out == NULL || cap == 0U) {
        return -EINVAL;
    }
    size_t j = 0U;
    for (size_t i = 0U; in[i] != '\0'; ++i) {
        if (in[i] == '\'') {
            if (j + 2U >= cap) {
                return -EOVERFLOW;
            }
            out[j++] = '\'';
            out[j++] = '\'';
        } else {
            if (j + 1U >= cap) {
                return -EOVERFLOW;
            }
            out[j++] = in[i];
        }
    }
    out[j] = '\0';
    return 0;
}

static inline int dij_is_busy_rc(int rc)
{
    int base = rc & 0xFF;
    return (base == DIJ_SQLITE_BUSY || base == DIJ_SQLITE_LOCKED) ? 1 : 0;
}

static inline int dij_open_root_dir_checked(const char *root_dir, int flags, int *out_sym_hit)
{
    if (out_sym_hit != NULL) {
        *out_sym_hit = 0;
    }
    if (root_dir == NULL || root_dir[0] == '\0' || dij_path_has_dotdot(root_dir)) {
        return -EINVAL;
    }
    struct stat lst;
    if (lstat(root_dir, &lst) != 0) {
        return -errno;
    }
    if (S_ISLNK(lst.st_mode)) {
        if (out_sym_hit != NULL) {
            *out_sym_hit = 1;
        }
        return -ELOOP;
    }
    if (!S_ISDIR(lst.st_mode)) {
        return -ENOTDIR;
    }
    int fd = open(root_dir, flags | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        if (err == ELOOP && out_sym_hit != NULL) {
            *out_sym_hit = 1;
        }
        return -err;
    }
    return fd;
}

/* Step-by-step O_NOFOLLOW traversal strictly below root_dir. */
static inline int dij_open_rel_dir_nofollow(const char *root_dir, const char *rel_dir,
                                     int leaf_flags, int *out_sym_hit)
{
    if (out_sym_hit != NULL) {
        *out_sym_hit = 0;
    }
    if (rel_dir == NULL || dij_path_has_dotdot(rel_dir)) {
        return -EINVAL;
    }
    const char *p = rel_dir;
    while (*p == '/') {
        ++p;
    }
    int base_flags = (*p == '\0') ? leaf_flags : O_PATH;
    int cur = dij_open_root_dir_checked(root_dir, base_flags, out_sym_hit);
    if (cur < 0) {
        return cur;
    }
    int segs = 0;
    while (*p != '\0') {
        if (++segs > DIJ_SH_MAX_PATH_SEGS) {
            close(cur);
            return -ELOOP;
        }
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            ++p;
        }
        size_t clen = (size_t)(p - start);
        if (clen == 0U || clen >= DIJ_SH_NAME_CAP) {
            close(cur);
            return -EINVAL;
        }
        char comp[DIJ_SH_NAME_CAP];
        memcpy(comp, start, clen);
        comp[clen] = '\0';
        if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0) {
            close(cur);
            return -EINVAL;
        }
        while (*p == '/') {
            ++p;
        }
        int step_flags = (*p == '\0') ? leaf_flags : O_PATH;
        int next = openat(cur, comp, step_flags | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            int err = errno;
            if (out_sym_hit != NULL) {
                if (err == ELOOP) {
                    *out_sym_hit = 1;
                } else if (err == ENOTDIR) {
                    struct stat lst;
                    if (fstatat(cur, comp, &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                        S_ISLNK(lst.st_mode)) {
                        *out_sym_hit = 1;
                    }
                }
            }
            close(cur);
            return -err;
        }
        close(cur);
        cur = next;
    }
    return cur;
}

static inline int dij_mkdir_p_rel_nofollow(const char *root_dir, const char *rel_dir,
                                    mode_t mode, int leaf_flags, int *out_sym_hit)
{
    if (out_sym_hit != NULL) {
        *out_sym_hit = 0;
    }
    if (rel_dir == NULL || dij_path_has_dotdot(rel_dir)) {
        return -EINVAL;
    }
    const char *p = rel_dir;
    while (*p == '/') {
        ++p;
    }
    int base_flags = (*p == '\0') ? leaf_flags : O_PATH;
    int cur = dij_open_root_dir_checked(root_dir, base_flags, out_sym_hit);
    if (cur < 0) {
        return cur;
    }
    int segs = 0;
    while (*p != '\0') {
        if (++segs > DIJ_SH_MAX_PATH_SEGS) {
            close(cur);
            return -ELOOP;
        }
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            ++p;
        }
        size_t clen = (size_t)(p - start);
        if (clen == 0U || clen >= DIJ_SH_NAME_CAP) {
            close(cur);
            return -EINVAL;
        }
        char comp[DIJ_SH_NAME_CAP];
        memcpy(comp, start, clen);
        comp[clen] = '\0';
        if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0) {
            close(cur);
            return -EINVAL;
        }
        while (*p == '/') {
            ++p;
        }
        int step_flags = (*p == '\0') ? leaf_flags : O_PATH;
        int next = openat(cur, comp, step_flags | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0 && errno == ENOENT) {
            if (mkdirat(cur, comp, mode) != 0 && errno != EEXIST) {
                int merr = errno;
                close(cur);
                return -merr;
            }
            next = openat(cur, comp, step_flags | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (next < 0) {
            int err = errno;
            if (out_sym_hit != NULL) {
                if (err == ELOOP) {
                    *out_sym_hit = 1;
                } else if (err == ENOTDIR) {
                    struct stat lst;
                    if (fstatat(cur, comp, &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                        S_ISLNK(lst.st_mode)) {
                        *out_sym_hit = 1;
                    }
                }
            }
            close(cur);
            return -err;
        }
        close(cur);
        cur = next;
    }
    return cur;
}

/* Split an explicit absolute/relative path into (dir_fd, basename) rejecting symlinks on
 * target and below root_dir (when path starts with root_dir + '/'). */
static inline int dij_open_parent_of_path(const char *root_dir, const char *full_path,
                                   int create_dirs, mode_t dir_mode,
                                   char *out_base, size_t base_cap, int *out_sym_hit)
{
    if (out_sym_hit != NULL) {
        *out_sym_hit = 0;
    }
    if (full_path == NULL || full_path[0] == '\0' || dij_path_has_dotdot(full_path) ||
        out_base == NULL || base_cap < 2U) {
        return -EINVAL;
    }
    const char *slash = strrchr(full_path, '/');
    if (slash == NULL) {
        size_t blen = strlen(full_path);
        if (blen == 0U || blen >= base_cap) {
            return -EINVAL;
        }
        memcpy(out_base, full_path, blen + 1U);
        int fd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
        return (fd >= 0) ? fd : -errno;
    }
    const char *base = slash + 1;
    size_t blen = strlen(base);
    if (blen == 0U || blen >= base_cap || strcmp(base, ".") == 0 || strcmp(base, "..") == 0) {
        return -EINVAL;
    }
    memcpy(out_base, base, blen + 1U);

    size_t dlen = (size_t)(slash - full_path);
    char dir_path[DIJ_SH_PATH_CAP];
    if (dlen == 0U) {
        dir_path[0] = '/';
        dir_path[1] = '\0';
    } else {
        if (dlen >= sizeof(dir_path)) {
            return -ENAMETOOLONG;
        }
        memcpy(dir_path, full_path, dlen);
        dir_path[dlen] = '\0';
    }

    if (root_dir != NULL && root_dir[0] != '\0') {
        size_t rlen = strlen(root_dir);
        if (strcmp(dir_path, root_dir) == 0) {
            return dij_open_root_dir_checked(root_dir, O_PATH, out_sym_hit);
        }
        if (strncmp(dir_path, root_dir, rlen) == 0 && dir_path[rlen] == '/') {
            const char *rel = dir_path + rlen;
            if (create_dirs) {
                return dij_mkdir_p_rel_nofollow(root_dir, rel, dir_mode, O_PATH, out_sym_hit);
            }
            return dij_open_rel_dir_nofollow(root_dir, rel, O_PATH, out_sym_hit);
        }
    }

    if (dir_path[0] == '/') {
        if (create_dirs) {
            return dij_mkdir_p_rel_nofollow("/", dir_path, dir_mode, O_PATH, out_sym_hit);
        }
        return dij_open_rel_dir_nofollow("/", dir_path, O_PATH, out_sym_hit);
    }
    if (create_dirs) {
        return dij_mkdir_p_rel_nofollow(".", dir_path, dir_mode, O_PATH, out_sym_hit);
    }
    return dij_open_rel_dir_nofollow(".", dir_path, O_PATH, out_sym_hit);
}

static inline int dij_write_all_fd(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) {
            continue;
        }
        return (w < 0) ? -errno : -EIO;
    }
    return 0;
}

#ifdef DIJ_TEST_HOOKS
typedef int (*dij_test_copy_hook_fn)(int src_dfd, const char *src_name,
                                     int dst_dfd, const char *dst_name,
                                     mode_t dst_mode, int *out_sym_hit,
                                     int *out_rc);

static inline dij_test_copy_hook_fn *dij_test_copy_hook_slot(void)
{
    static dij_test_copy_hook_fn s_hook = NULL;
    return &s_hook;
}

static inline void dij_test_set_copy_hook(dij_test_copy_hook_fn fn)
{
    *dij_test_copy_hook_slot() = fn;
}
#endif

static inline int dij_copy_reg_nofollow(int src_dfd, const char *src_name,
                                 int dst_dfd, const char *dst_name,
                                 mode_t dst_mode, int *out_sym_hit)
{
    if (out_sym_hit != NULL) {
        *out_sym_hit = 0;
    }
#ifdef DIJ_TEST_HOOKS
    {
        dij_test_copy_hook_fn hook = *dij_test_copy_hook_slot();
        if (hook != NULL) {
            int hook_rc = 0;
            if (hook(src_dfd, src_name, dst_dfd, dst_name, dst_mode, out_sym_hit, &hook_rc)) {
                return hook_rc;
            }
        }
    }
#endif
    int sfd = openat(src_dfd, src_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (sfd < 0) {
        int err = errno;
        if (err == ELOOP && out_sym_hit != NULL) {
            *out_sym_hit = 1;
        }
        return -err;
    }
    struct stat st;
    if (fstat(sfd, &st) != 0) {
        int err = errno;
        close(sfd);
        return -err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(sfd);
        return -EINVAL;
    }
    if (st.st_nlink != 1) {
        close(sfd);
        return -EMLINK;
    }
    if (st.st_size < 0 || st.st_size > (off_t)DIJ_SH_MAX_SNAP_BYTES) {
        close(sfd);
        return -EFBIG;
    }

    int dfd = openat(dst_dfd, dst_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, dst_mode);
    if (dfd < 0) {
        int err = errno;
        close(sfd);
        if (err == ELOOP && out_sym_hit != NULL) {
            *out_sym_hit = 1;
        }
        return -err;
    }

    uint8_t buf[32768];
    size_t total = 0U;
    int rc = 0;
    for (;;) {
        ssize_t r = read(sfd, buf, sizeof(buf));
        if (r == 0) {
            break;
        }
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = -errno;
            break;
        }
        total += (size_t)r;
        if (total > (size_t)DIJ_SH_MAX_SNAP_BYTES) {
            rc = -EFBIG;
            break;
        }
        rc = dij_write_all_fd(dfd, buf, (size_t)r);
        if (rc != 0) {
            break;
        }
    }
    close(sfd);
    if (rc == 0 && total < (size_t)st.st_size) {
        /* Source shrank mid-copy (e.g. concurrent WAL truncate/checkpoint or short read). */
        rc = -EAGAIN;
    }
    if (close(dfd) != 0 && rc == 0) {
        rc = -errno;
    }
    if (rc != 0) {
        (void)unlinkat(dst_dfd, dst_name, 0);
    }
    return rc;
}

static inline int dij_atomic_write_file_at(int dir_fd, const char *filename,
                                    const void *data, size_t len,
                                    mode_t mode, uid_t uid, gid_t gid, int do_chown,
                                    int *out_sym_hit)
{
    if (out_sym_hit != NULL) {
        *out_sym_hit = 0;
    }
    if (dir_fd < 0 || filename == NULL || filename[0] == '\0') {
        return -EINVAL;
    }
    struct stat st;
    if (fstatat(dir_fd, filename, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(st.st_mode)) {
            if (out_sym_hit != NULL) {
                *out_sym_hit = 1;
            }
            return -ELOOP;
        }
        if (!S_ISREG(st.st_mode)) {
            return -EINVAL;
        }
    }

    char tmp[128];
    int tfd = -1;
    for (int attempt = 0; attempt < 16; ++attempt) {
        uint64_t seq = dij_next_tmp_seq();
        snprintf(tmp, sizeof(tmp), ".dijun_tmp_%ld_%llu",
                 (long)getpid(), (unsigned long long)seq);
        tfd = openat(dir_fd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
        if (tfd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            int err = errno;
            if (err == ELOOP && out_sym_hit != NULL) {
                *out_sym_hit = 1;
            }
            return -err;
        }
    }
    if (tfd < 0) {
        return -EEXIST;
    }

    int rc = dij_write_all_fd(tfd, data, len);
    if (rc == 0 && do_chown && geteuid() == 0U &&
        uid != 0U && gid != 0U && uid != (uid_t)-1 && gid != (gid_t)-1) {
        if (fchown(tfd, uid, gid) != 0) {
            /* best effort */
        }
    }
    if (close(tfd) != 0 && rc == 0) {
        rc = -errno;
    }
    if (rc != 0) {
        (void)unlinkat(dir_fd, tmp, 0);
        return rc;
    }

    struct stat st2;
    if (fstatat(dir_fd, filename, &st2, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st2.st_mode)) {
        (void)unlinkat(dir_fd, tmp, 0);
        if (out_sym_hit != NULL) {
            *out_sym_hit = 1;
        }
        return -ELOOP;
    }
    if (renameat(dir_fd, tmp, dir_fd, filename) != 0) {
        int err = errno;
        (void)unlinkat(dir_fd, tmp, 0);
        return -err;
    }
    return 0;
}

static inline void dij_resolve_nonroot_owner_at(int dir_fd, const char *name,
                                         uid_t *out_uid, gid_t *out_gid)
{
    *out_uid = 0U;
    *out_gid = 0U;
    struct stat st;
    if (name != NULL && fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
        !S_ISLNK(st.st_mode) && st.st_uid != 0U && st.st_gid != 0U) {
        *out_uid = st.st_uid;
        *out_gid = st.st_gid;
        return;
    }
    struct stat dst;
    if (fstat(dir_fd, &dst) == 0 && dst.st_uid != 0U && dst.st_gid != 0U) {
        *out_uid = dst.st_uid;
        *out_gid = dst.st_gid;
    }
}

static inline void dij_repair_sidecars_at(int dir_fd, const char *db_name,
                                   uid_t orig_uid, gid_t orig_gid,
                                   int dry_run,
                                   int *repaired_cnt, int *sym_cnt)
{
    if (geteuid() != 0U || orig_uid == 0U || orig_gid == 0U ||
        orig_uid == (uid_t)-1 || orig_gid == (gid_t)-1) {
        return;
    }
    static const char *const k_sfx[] = { "-wal", "-shm", "-journal" };
    for (size_t i = 0U; i < sizeof(k_sfx) / sizeof(k_sfx[0]); ++i) {
        char sname[DIJ_SH_NAME_CAP + 16];
        int nn = snprintf(sname, sizeof(sname), "%s%s", db_name, k_sfx[i]);
        if (nn <= 0 || (size_t)nn >= sizeof(sname)) {
            continue;
        }
        struct stat sst;
        if (fstatat(dir_fd, sname, &sst, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (S_ISLNK(sst.st_mode)) {
            if (sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            continue;
        }
        if (!S_ISREG(sst.st_mode) || sst.st_nlink != 1) {
            continue;
        }
        if (sst.st_uid == orig_uid && sst.st_gid == orig_gid) {
            continue;
        }
        if (!dry_run) {
            int sfd = openat(dir_fd, sname, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (sfd >= 0) {
                struct stat fst;
                if (fstat(sfd, &fst) == 0 && S_ISREG(fst.st_mode) &&
                    fst.st_nlink == 1 && fst.st_dev == sst.st_dev && fst.st_ino == sst.st_ino) {
                    if (fchown(sfd, orig_uid, orig_gid) != 0) {
                        /* best effort */
                    }
                }
                close(sfd);
            } else if (errno == ELOOP) {
                if (sym_cnt != NULL) {
                    (*sym_cnt)++;
                }
                continue;
            }
        }
        if (repaired_cnt != NULL) {
            (*repaired_cnt)++;
        }
    }
}

static inline void *dij_load_slot_fn(const uint8_t *base, size_t off)
{
    void *fn = NULL;
    memcpy(&fn, base + off, sizeof(void *));
    return fn;
}

static inline int dij_sql_vtable_open(struct dij_sql_vtable *vt)
{
    memset(vt, 0, sizeof(*vt));
    const char *env_path = getenv("DIJUN_SQLITE_LIB_PATH");
    if (env_path != NULL && env_path[0] != '\0' && dij_path_has_dotdot(env_path)) {
        return -EINVAL;
    }

    void *dl = NULL;
    if (env_path != NULL && env_path[0] != '\0') {
        dl = dlopen(env_path, RTLD_LAZY | RTLD_LOCAL);
    } else {
#if defined(__OHOS__)
        dl = dlopen("/system/lib64/platformsdk/libsqlite.z.so", RTLD_LAZY | RTLD_LOCAL);
#else
        static const char *const k_host_libs[] = {
            "/system/lib64/platformsdk/libsqlite.z.so",
            "/usr/lib/libsqlite3.so",
            "libsqlite3.so.0",
            "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0",
        };
        for (size_t i = 0U; i < sizeof(k_host_libs) / sizeof(k_host_libs[0]); ++i) {
            dl = dlopen(k_host_libs[i], RTLD_LAZY | RTLD_LOCAL);
            if (dl != NULL) {
                break;
            }
        }
#endif
    }
    if (dl == NULL) {
        return -ENOENT;
    }

    const uint8_t *const *sym_ptr =
        (const uint8_t *const *)dlsym(dl, "sqlite3_export_symbols");
    if (sym_ptr != NULL && *sym_ptr != NULL) {
        const uint8_t *api = *sym_ptr;
        vt->dl_handle      = dl;
        vt->busy_timeout   = (dij_fn_busy_timeout)dij_load_slot_fn(api, DIJ_SQL_OFF_BUSY_TIMEOUT);
        vt->close_db       = (dij_fn_close)dij_load_slot_fn(api, DIJ_SQL_OFF_CLOSE);
        vt->column_text    = (dij_fn_column_text)dij_load_slot_fn(api, DIJ_SQL_OFF_COLUMN_TEXT);
        vt->exec_sql       = (dij_fn_exec)dij_load_slot_fn(api, DIJ_SQL_OFF_EXEC);
        vt->finalize       = (dij_fn_finalize)dij_load_slot_fn(api, DIJ_SQL_OFF_FINALIZE);
        vt->free_mem       = (dij_fn_free)dij_load_slot_fn(api, DIJ_SQL_OFF_FREE);
        vt->step           = (dij_fn_step)dij_load_slot_fn(api, DIJ_SQL_OFF_STEP);
        vt->prepare_v2     = (dij_fn_prepare_v2)dij_load_slot_fn(api, DIJ_SQL_OFF_PREPARE_V2);
        vt->open_v2        = (dij_fn_open_v2)dij_load_slot_fn(api, DIJ_SQL_OFF_OPEN_V2);
        vt->vfs_find       = (dij_fn_vfs_find)dij_load_slot_fn(api, DIJ_SQL_OFF_VFS_FIND);
        vt->vfs_register   = (dij_fn_vfs_register)dij_load_slot_fn(api, DIJ_SQL_OFF_VFS_REGISTER);
        vt->vfs_unregister = (dij_fn_vfs_unregister)dij_load_slot_fn(api, DIJ_SQL_OFF_VFS_UNREGISTER);
    } else {
#ifndef __OHOS__
        vt->dl_handle      = dl;
        vt->busy_timeout   = (dij_fn_busy_timeout)dlsym(dl, "sqlite3_busy_timeout");
        vt->close_db       = (dij_fn_close)dlsym(dl, "sqlite3_close");
        vt->column_text    = (dij_fn_column_text)dlsym(dl, "sqlite3_column_text");
        vt->exec_sql       = (dij_fn_exec)dlsym(dl, "sqlite3_exec");
        vt->finalize       = (dij_fn_finalize)dlsym(dl, "sqlite3_finalize");
        vt->free_mem       = (dij_fn_free)dlsym(dl, "sqlite3_free");
        vt->step           = (dij_fn_step)dlsym(dl, "sqlite3_step");
        vt->prepare_v2     = (dij_fn_prepare_v2)dlsym(dl, "sqlite3_prepare_v2");
        vt->open_v2        = (dij_fn_open_v2)dlsym(dl, "sqlite3_open_v2");
        vt->vfs_find       = (dij_fn_vfs_find)dlsym(dl, "sqlite3_vfs_find");
        vt->vfs_register   = (dij_fn_vfs_register)dlsym(dl, "sqlite3_vfs_register");
        vt->vfs_unregister = (dij_fn_vfs_unregister)dlsym(dl, "sqlite3_vfs_unregister");
#else
        dlclose(dl);
        return -ENOSYS;
#endif
    }

    if (vt->busy_timeout == NULL || vt->close_db == NULL || vt->column_text == NULL ||
        vt->exec_sql == NULL || vt->finalize == NULL || vt->step == NULL ||
        vt->prepare_v2 == NULL || vt->open_v2 == NULL) {
        dlclose(dl);
        memset(vt, 0, sizeof(*vt));
        return -ENOSYS;
    }
    return 0;
}

static inline void dij_sql_vtable_close(struct dij_sql_vtable *vt)
{
    if (vt != NULL && vt->dl_handle != NULL) {
        dlclose(vt->dl_handle);
        memset(vt, 0, sizeof(*vt));
    }
}

static inline int dij_rel_vfs_fullpathname(dij_sqlite3_vfs *vfs, const char *zName,
                                    int nOut, char *zOut)
{
    (void)vfs;
    if (zName == NULL || zOut == NULL || nOut < 4) {
        return DIJ_SQLITE_CANTOPEN;
    }
    const char *base = zName;
    if (base[0] == '.' && base[1] == '/') {
        base += 2;
    }
    if (!dij_is_safe_name(base)) {
        return DIJ_SQLITE_CANTOPEN;
    }
    int n = snprintf(zOut, (size_t)nOut, "./%s", base);
    if (n <= 0 || n >= nOut) {
        return DIJ_SQLITE_CANTOPEN;
    }
    return DIJ_SQLITE_OK;
}

static inline int dij_register_rel_vfs(const struct dij_sql_vtable *vt,
                                dij_sqlite3_vfs *out_vfs,
                                const char *vfs_name)
{
    if (vt == NULL || out_vfs == NULL || vfs_name == NULL ||
        vt->vfs_find == NULL || vt->vfs_register == NULL || vt->vfs_unregister == NULL) {
        return 0;
    }
    dij_sqlite3_vfs *base = vt->vfs_find(NULL);
    if (base == NULL) {
        base = vt->vfs_find("unix");
    }
    if (base == NULL || base->iVersion < 1 || base->szOsFile <= 0 || base->xOpen == NULL) {
        return 0;
    }
    memset(out_vfs, 0, sizeof(*out_vfs));
    out_vfs->iVersion      = (base->iVersion > 3) ? 3 : base->iVersion;
    out_vfs->szOsFile      = base->szOsFile;
    out_vfs->mxPathname    = (base->mxPathname >= 64) ? base->mxPathname : 256;
    out_vfs->pNext         = NULL;
    out_vfs->zName         = vfs_name;
    out_vfs->pAppData      = base->pAppData;
    out_vfs->xOpen         = base->xOpen;
    out_vfs->xDelete       = base->xDelete;
    out_vfs->xAccess       = base->xAccess;
    out_vfs->xFullPathname = dij_rel_vfs_fullpathname;
    out_vfs->xDlOpen       = base->xDlOpen;
    out_vfs->xDlError      = base->xDlError;
    out_vfs->xDlSym        = base->xDlSym;
    out_vfs->xDlClose      = base->xDlClose;
    out_vfs->xRandomness   = base->xRandomness;
    out_vfs->xSleep        = base->xSleep;
    out_vfs->xCurrentTime  = base->xCurrentTime;
    out_vfs->xGetLastError = base->xGetLastError;
    if (base->iVersion >= 2) {
        out_vfs->xCurrentTimeInt64 = base->xCurrentTimeInt64;
    }
    if (base->iVersion >= 3) {
        out_vfs->xSetSystemCall  = base->xSetSystemCall;
        out_vfs->xGetSystemCall  = base->xGetSystemCall;
        out_vfs->xNextSystemCall = base->xNextSystemCall;
    }
    return (vt->vfs_register(out_vfs, 0) == DIJ_SQLITE_OK) ? 1 : 0;
}

typedef int (*dij_sql_db_cb)(const struct dij_sql_vtable *vt, dij_sqlite3 *db, void *ctx);

static inline int dij_sql_query_scalar_text(const struct dij_sql_vtable *vt, dij_sqlite3 *db,
                                     const char *sql, char *out, size_t cap, int *out_has_row)
{
    if (out != NULL && cap > 0U) {
        out[0] = '\0';
    }
    if (out_has_row != NULL) {
        *out_has_row = 0;
    }
    dij_sqlite3_stmt *stmt = NULL;
    int rc = DIJ_SQLITE_OK;
    for (int attempt = 0; attempt <= DIJ_SH_MAX_BUSY_RETRY; ++attempt) {
        stmt = NULL;
        rc = vt->prepare_v2(db, sql, -1, &stmt, NULL);
        if (!dij_is_busy_rc(rc)) {
            break;
        }
        if (stmt != NULL) {
            (void)vt->finalize(stmt);
            stmt = NULL;
        }
        dij_sleep_ms(50 << attempt, NULL);
    }
    if (rc != DIJ_SQLITE_OK || stmt == NULL) {
        if (stmt != NULL) {
            (void)vt->finalize(stmt);
        }
        return -EIO;
    }
    int src = DIJ_SQLITE_DONE;
    for (int attempt = 0; attempt <= DIJ_SH_MAX_BUSY_RETRY; ++attempt) {
        src = vt->step(stmt);
        if (!dij_is_busy_rc(src)) {
            break;
        }
        dij_sleep_ms(50 << attempt, NULL);
    }
    if (src == DIJ_SQLITE_ROW) {
        if (out_has_row != NULL) {
            *out_has_row = 1;
        }
        const unsigned char *txt = vt->column_text(stmt, 0);
        if (txt != NULL && out != NULL && cap > 0U) {
            snprintf(out, cap, "%s", (const char *)txt);
        }
        (void)vt->finalize(stmt);
        return 0;
    }
    (void)vt->finalize(stmt);
    if (src == DIJ_SQLITE_DONE) {
        return 0;
    }
    return -EIO;
}

static inline int dij_sql_exec_retry(const struct dij_sql_vtable *vt, dij_sqlite3 *db, const char *sql)
{
    for (int attempt = 0; attempt <= DIJ_SH_MAX_BUSY_RETRY; ++attempt) {
        char *errmsg = NULL;
        int rc = vt->exec_sql(db, sql, NULL, NULL, &errmsg);
        if (errmsg != NULL && vt->free_mem != NULL) {
            vt->free_mem(errmsg);
        }
        if (rc == DIJ_SQLITE_OK) {
            return 0;
        }
        char *rberr = NULL;
        (void)vt->exec_sql(db, "ROLLBACK;", NULL, NULL, &rberr);
        if (rberr != NULL && vt->free_mem != NULL) {
            vt->free_mem(rberr);
        }
        if (!dij_is_busy_rc(rc) || attempt == DIJ_SH_MAX_BUSY_RETRY) {
            return dij_is_busy_rc(rc) ? -EBUSY : -EIO;
        }
        dij_sleep_ms(100 << attempt, NULL);
    }
    return -EBUSY;
}

static inline int dij_sql_run_pinned_at(const struct dij_sql_vtable *vt,
                                 int dir_fd, const char *db_name,
                                 int open_flags, int use_uri_immutable,
                                 dij_sql_db_cb cb, void *ctx)
{
    if (vt == NULL || dir_fd < 0 || !dij_is_safe_name(db_name) || cb == NULL) {
        return -EINVAL;
    }
    pthread_mutex_lock(&g_dij_cwd_sql_mu);
    /* Use O_PATH so saving cwd works even when launched by PID 1 init with cwd="/"
     * where rootfs dir:open/read is denied under Enforcing=1 (fchdir accepts O_PATH). */
    int saved_cwd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (saved_cwd < 0) {
        saved_cwd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    if (saved_cwd < 0) {
        int err = errno;
        pthread_mutex_unlock(&g_dij_cwd_sql_mu);
        return -err;
    }
    if (fchdir(dir_fd) != 0) {
        int err = errno;
        close(saved_cwd);
        pthread_mutex_unlock(&g_dij_cwd_sql_mu);
        return -err;
    }

    dij_sqlite3_vfs rel_vfs;
    int vfs_reg = 0;
    const char *vfs_name = NULL;
    char open_arg[DIJ_SH_NAME_CAP + 48];
    int flags = open_flags | DIJ_SQLITE_OPEN_NOMTX;
    if (use_uri_immutable) {
        snprintf(open_arg, sizeof(open_arg), "file:./%s?mode=ro&immutable=1", db_name);
        flags = DIJ_SQLITE_OPEN_RO | DIJ_SQLITE_OPEN_URI | DIJ_SQLITE_OPEN_NOMTX;
    } else {
        snprintf(open_arg, sizeof(open_arg), "./%s", db_name);
        vfs_reg = dij_register_rel_vfs(vt, &rel_vfs, "dijun_cwd_rel");
        if (vfs_reg) {
            vfs_name = "dijun_cwd_rel";
        }
    }

    dij_sqlite3 *db = NULL;
    int rc = vt->open_v2(open_arg, &db, flags, vfs_name);
    if ((rc != DIJ_SQLITE_OK || db == NULL) && vfs_name != NULL && !dij_is_busy_rc(rc)) {
        if (db != NULL) {
            (void)vt->close_db(db);
            db = NULL;
        }
        rc = vt->open_v2(open_arg, &db, flags, NULL);
    }

    int cb_rc = -EIO;
    if (rc == DIJ_SQLITE_OK && db != NULL) {
        (void)vt->busy_timeout(db, DIJ_SH_BUSY_TIMEOUT_MS);
        cb_rc = cb(vt, db, ctx);
        (void)vt->close_db(db);
    } else {
        if (db != NULL) {
            (void)vt->close_db(db);
        }
        cb_rc = dij_is_busy_rc(rc) ? -EBUSY : -EIO;
    }

    if (vfs_reg) {
        (void)vt->vfs_unregister(&rel_vfs);
    }
    if (fchdir(saved_cwd) != 0) {
        /* best effort restoring saved cwd */
    }
    close(saved_cwd);
    pthread_mutex_unlock(&g_dij_cwd_sql_mu);
    return cb_rc;
}

/* Zero-side-effect RO SQLite callback runner:
 * Copies .db (+ optional .db-wal) into a private 0700 temp directory under
 * <data_root>/vendor/dijun (production) or external TMPDIR (explicit dry_run),
 * so running daemons experience zero lock contention and zero root-owned
 * sidecars are ever created in live directories.
 * Fail-closed invariants:
 *   - Production (!dry_run): ANY snapshot directory creation/open/check failure
 *     (EACCES/EPERM/ELOOP/ENOTDIR/ENOSPC/EROFS/EIO/etc.) returns a negative
 *     errno immediately and NEVER falls through to the dry-run fallback path.
 *   - WAL integrity & strict transient retry whitelist: ONLY ENOENT on <db>-wal
 *     is treated as optional WAL absence; ONLY two explicit transient cases may
 *     retry once after 50 ms: (1) live SQLite checkpoint removed -wal between
 *     fstatat and openat (wrc == -ENOENT mapped to -EAGAIN), or (2)
 *     dij_sql_run_pinned_at() returned -EBUSY or -EAGAIN. Any other error in
 *     fstatat, file checks, snap.db/-wal copy (including -EIO and short-read/
 *     truncation), or query cleans up the temp snapshot and returns immediately
 *     without retrying or overwriting the first error.
 *   - Explicit dry-run fallback (dry_run != 0 without usable external TMPDIR):
 *     strictly probes main .db, -wal, and -shm and refuses immutable=1 when a
 *     non-empty -wal is present. */
static inline int dij_sql_ro_snap_at(const struct dij_sql_vtable *vt,
                              const char *data_root, int dry_run,
                              int db_dir_fd, const char *db_name,
                              const char *snap_prefix,
                              dij_sql_db_cb cb, void *ctx, int *sym_cnt)
{
    if (vt == NULL || db_dir_fd < 0 || !dij_is_safe_name(db_name) || cb == NULL) {
        return -EINVAL;
    }
    struct stat st;
    if (fstatat(db_dir_fd, db_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return -errno;
    }
    if (S_ISLNK(st.st_mode)) {
        if (sym_cnt != NULL) {
            (*sym_cnt)++;
        }
        return -ELOOP;
    }
    if (!S_ISREG(st.st_mode)) {
        return -EINVAL;
    }
    if (st.st_nlink != 1) {
        return -EMLINK;
    }

    int snap_parent_fd = -1;
    int sym_hit = 0;
    if (!dry_run) {
        if (data_root == NULL || data_root[0] == '\0') {
            return -EINVAL;
        }
        snap_parent_fd = dij_mkdir_p_rel_nofollow(data_root, "/vendor/dijun", 0755, O_PATH, &sym_hit);
        if (sym_hit && sym_cnt != NULL) {
            (*sym_cnt)++;
        }
        if (snap_parent_fd < 0) {
            return sym_hit ? -ELOOP : snap_parent_fd;
        }
    } else {
        const char *tmpd = getenv("TMPDIR");
        if (tmpd != NULL && tmpd[0] != '\0' && !dij_path_has_dotdot(tmpd)) {
            int under_data = 0;
            if (data_root != NULL && data_root[0] != '\0') {
                size_t dlen = strlen(data_root);
                if (strcmp(tmpd, data_root) == 0 ||
                    (strncmp(tmpd, data_root, dlen) == 0 && tmpd[dlen] == '/')) {
                    under_data = 1;
                }
            }
            if (!under_data) {
                snap_parent_fd = dij_open_root_dir_checked(tmpd, O_PATH, NULL);
            }
        }
    }

    if (snap_parent_fd >= 0) {
        int last_rc = -EIO;
        for (int snap_try = 0; snap_try < 2; ++snap_try) {
            char sname[128];
            int sfd = -1;
            int sfd_err = 0;
            for (int attempt = 0; attempt < 8; ++attempt) {
                uint64_t seq = dij_next_tmp_seq();
                snprintf(sname, sizeof(sname), ".%s_%ld_%llu",
                         snap_prefix ? snap_prefix : "dijun_snap",
                         (long)getpid(), (unsigned long long)seq);
                if (mkdirat(snap_parent_fd, sname, 0700) == 0) {
                    sfd = openat(snap_parent_fd, sname, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                    if (sfd < 0) {
                        sfd_err = errno;
                        if (sfd_err == ELOOP && sym_cnt != NULL) {
                            (*sym_cnt)++;
                        }
                        (void)unlinkat(snap_parent_fd, sname, AT_REMOVEDIR);
                    }
                    break;
                }
                sfd_err = errno;
                if (sfd_err != EEXIST) {
                    break;
                }
            }
            if (sfd < 0) {
                last_rc = (sfd_err != 0) ? -sfd_err : -EIO;
                break;
            }
            int csym = 0;
            int crc = dij_copy_reg_nofollow(db_dir_fd, db_name, sfd, "snap.db", 0600, &csym);
            if (csym && sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            int rc = crc;
            int retryable = 0;
            if (rc == 0) {
                char wal_name[DIJ_SH_NAME_CAP + 8];
                snprintf(wal_name, sizeof(wal_name), "%s-wal", db_name);
                struct stat wst;
                if (fstatat(db_dir_fd, wal_name, &wst, AT_SYMLINK_NOFOLLOW) != 0) {
                    int werr = errno;
                    if (werr != ENOENT) {
                        rc = -werr;
                    }
                } else if (S_ISLNK(wst.st_mode)) {
                    if (sym_cnt != NULL) {
                        (*sym_cnt)++;
                    }
                    rc = -ELOOP;
                } else if (!S_ISREG(wst.st_mode)) {
                    rc = -EINVAL;
                } else if (wst.st_nlink != 1) {
                    rc = -EMLINK;
                } else {
                    int wsym = 0;
                    int wrc = dij_copy_reg_nofollow(db_dir_fd, wal_name, sfd, "snap.db-wal", 0600, &wsym);
                    if (wsym && sym_cnt != NULL) {
                        (*sym_cnt)++;
                    }
                    if (wrc != 0) {
                        if (wrc == -ENOENT) {
                            /* Live SQLite checkpoint removed -wal between fstatat and
                             * openat; snap.db may predate the checkpoint: allow one
                             * transient retry. */
                            rc = -EAGAIN;
                            retryable = 1;
                        } else {
                            /* All other copy errors (EIO/EACCES/EPERM/ELOOP/ENOSPC/
                             * EFBIG/short-read/truncation/etc.) fail closed immediately
                             * without retrying or overwriting the first error. */
                            rc = wrc;
                        }
                    }
                }
            }
            if (rc == 0) {
                char jrn_name[DIJ_SH_NAME_CAP + 12];
                snprintf(jrn_name, sizeof(jrn_name), "%s-journal", db_name);
                struct stat jst;
                if (fstatat(db_dir_fd, jrn_name, &jst, AT_SYMLINK_NOFOLLOW) != 0) {
                    int jerr = errno;
                    if (jerr != ENOENT) {
                        rc = -jerr;
                    }
                } else if (S_ISLNK(jst.st_mode)) {
                    if (sym_cnt != NULL) {
                        (*sym_cnt)++;
                    }
                    rc = -ELOOP;
                } else if (!S_ISREG(jst.st_mode)) {
                    rc = -EINVAL;
                } else if (jst.st_nlink != 1) {
                    rc = -EMLINK;
                } else {
                    int jsym = 0;
                    int jrc = dij_copy_reg_nofollow(db_dir_fd, jrn_name, sfd, "snap.db-journal", 0600, &jsym);
                    if (jsym && sym_cnt != NULL) {
                        (*sym_cnt)++;
                    }
                    if (jrc != 0) {
                        if (jrc == -ENOENT) {
                            /* Live SQLite commit removed -journal between fstatat and
                             * openat; allow one transient retry. */
                            rc = -EAGAIN;
                            retryable = 1;
                        } else {
                            rc = jrc;
                        }
                    }
                }
            }
            if (rc == 0) {
                /* Open private temp snapshot RW so SQLite replays snap.db-wal cleanly
                 * without touching live directory sidecars or contending on locks. */
                rc = dij_sql_run_pinned_at(vt, sfd, "snap.db", DIJ_SQLITE_OPEN_RW, 0, cb, ctx);
                if (rc == -EBUSY || rc == -EAGAIN) {
                    retryable = 1;
                }
            }
            (void)unlinkat(sfd, "snap.db", 0);
            (void)unlinkat(sfd, "snap.db-wal", 0);
            (void)unlinkat(sfd, "snap.db-shm", 0);
            (void)unlinkat(sfd, "snap.db-journal", 0);
            close(sfd);
            (void)unlinkat(snap_parent_fd, sname, AT_REMOVEDIR);
            last_rc = rc;
            if (rc == 0 || !retryable) {
                close(snap_parent_fd);
                return rc;
            }
            if (snap_try == 0) {
                dij_sleep_ms(50, NULL);
            }
        }
        close(snap_parent_fd);
        return last_rc;
    }

    /* Explicit dry-run-only fallback when no external TMPDIR snapshot dir is available.
     * Production (!dry_run) MUST never enter this path. */
    if (!dry_run) {
        return -EIO;
    }
    {
        int probe_fd = openat(db_dir_fd, db_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (probe_fd < 0) {
            int err = errno;
            if (err == ELOOP && sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            return -err;
        }
        close(probe_fd);
    }
    char wal_name[DIJ_SH_NAME_CAP + 8];
    char shm_name[DIJ_SH_NAME_CAP + 8];
    snprintf(wal_name, sizeof(wal_name), "%s-wal", db_name);
    snprintf(shm_name, sizeof(shm_name), "%s-shm", db_name);

    int has_nonempty_wal = 0;
    struct stat wst;
    if (fstatat(db_dir_fd, wal_name, &wst, AT_SYMLINK_NOFOLLOW) != 0) {
        int werr = errno;
        if (werr != ENOENT) {
            return -werr;
        }
    } else if (S_ISLNK(wst.st_mode)) {
        if (sym_cnt != NULL) {
            (*sym_cnt)++;
        }
        return -ELOOP;
    } else if (!S_ISREG(wst.st_mode)) {
        return -EINVAL;
    } else if (wst.st_nlink != 1) {
        return -EMLINK;
    } else {
        int wfd = openat(db_dir_fd, wal_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (wfd < 0) {
            int werr = errno;
            if (werr == ELOOP && sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            if (werr != ENOENT) {
                return -werr;
            }
        } else {
            struct stat wfst;
            if (fstat(wfd, &wfst) != 0) {
                int werr = errno;
                close(wfd);
                return -werr;
            }
            close(wfd);
            if (!S_ISREG(wfst.st_mode)) {
                return -EINVAL;
            }
            if (wfst.st_nlink != 1) {
                return -EMLINK;
            }
            if (wfst.st_size > 0) {
                has_nonempty_wal = 1;
            }
        }
    }

    int has_shm = 0;
    struct stat shmst;
    if (fstatat(db_dir_fd, shm_name, &shmst, AT_SYMLINK_NOFOLLOW) != 0) {
        int serr = errno;
        if (serr != ENOENT) {
            return -serr;
        }
    } else if (S_ISLNK(shmst.st_mode)) {
        if (sym_cnt != NULL) {
            (*sym_cnt)++;
        }
        return -ELOOP;
    } else if (!S_ISREG(shmst.st_mode)) {
        return -EINVAL;
    } else if (shmst.st_nlink != 1) {
        return -EMLINK;
    } else {
        int shfd = openat(db_dir_fd, shm_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (shfd < 0) {
            int serr = errno;
            if (serr == ELOOP && sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            if (serr != ENOENT) {
                return -serr;
            }
        } else {
            struct stat shfst;
            if (fstat(shfd, &shfst) != 0) {
                int serr = errno;
                close(shfd);
                return -serr;
            }
            close(shfd);
            if (!S_ISREG(shfst.st_mode)) {
                return -EINVAL;
            }
            if (shfst.st_nlink != 1) {
                return -EMLINK;
            }
            has_shm = 1;
        }
    }

    int has_nonempty_jrn = 0;
    {
        char jrn_name[DIJ_SH_NAME_CAP + 12];
        snprintf(jrn_name, sizeof(jrn_name), "%s-journal", db_name);
        struct stat jst;
        if (fstatat(db_dir_fd, jrn_name, &jst, AT_SYMLINK_NOFOLLOW) != 0) {
            int jerr = errno;
            if (jerr != ENOENT) {
                return -jerr;
            }
        } else if (S_ISLNK(jst.st_mode)) {
            if (sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            return -ELOOP;
        } else if (!S_ISREG(jst.st_mode)) {
            return -EINVAL;
        } else if (jst.st_nlink != 1) {
            return -EMLINK;
        } else {
            int jfd = openat(db_dir_fd, jrn_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (jfd < 0) {
                int jerr = errno;
                if (jerr == ELOOP && sym_cnt != NULL) {
                    (*sym_cnt)++;
                }
                if (jerr != ENOENT) {
                    return -jerr;
                }
            } else {
                struct stat jfst;
                if (fstat(jfd, &jfst) != 0) {
                    int jerr = errno;
                    close(jfd);
                    return -jerr;
                }
                close(jfd);
                if (!S_ISREG(jfst.st_mode)) {
                    return -EINVAL;
                }
                if (jfst.st_nlink != 1) {
                    return -EMLINK;
                }
                if (jfst.st_size > 0) {
                    has_nonempty_jrn = 1;
                }
            }
        }
    }
    if (has_nonempty_jrn) {
        /* Non-empty rollback -journal in dry-run without external TMPDIR:
         * never fall back to immutable=1 (which skips hot-journal rollback). */
        return -EIO;
    }

    if (!has_nonempty_wal) {
        int rc = dij_sql_run_pinned_at(vt, db_dir_fd, db_name, DIJ_SQLITE_OPEN_RO, 1, cb, ctx);
        if (rc == 0 || !has_shm) {
            return rc;
        }
        return dij_sql_run_pinned_at(vt, db_dir_fd, db_name, DIJ_SQLITE_OPEN_RO, 0, cb, ctx);
    }
    if (has_shm) {
        return dij_sql_run_pinned_at(vt, db_dir_fd, db_name, DIJ_SQLITE_OPEN_RO, 0, cb, ctx);
    }
    /* Non-empty -wal without -shm in dry-run without external TMPDIR:
     * never fall back to immutable=1 (which ignores -wal and reads stale data). */
    return -EIO;
}

#endif /* DIJUN_INIT_SH_COMMON_H */
