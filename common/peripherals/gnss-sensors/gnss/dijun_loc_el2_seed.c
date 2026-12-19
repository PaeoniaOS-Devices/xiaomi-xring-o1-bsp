/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_loc_el2_seed.c -- Zero-pollution, privilege-dropped, idempotent
 * SettingsData RDB seeder for HarmonyOS NEXT 7.0 (MOD07-W1 / 07.1).
 *
 * Key invariants:
 *   1. Strictly walks ONLY 8 exact settingsdata / com.ohos.settingsdata roots
 *      (depth <= 3), opening every relative directory component with O_NOFOLLOW.
 *      Never scans or opens any unrelated App/SA .db file.
 *   2. Self-heals pre-existing root-owned (or mismatched) -wal / -shm / -journal
 *      sidecars after lstat + O_NOFOLLOW regular-file (nlink == 1) verification,
 *      restoring the .db owner's uid:gid via fchown/lchown (never lsetxattr).
 *   3. Forks a short-lived child per candidate .db and drops privileges BEFORE
 *      any SQLite open (setgroups(0, NULL) -> setresgid -> setresuid -> verify),
 *      failing closed if target uid == 0 or gid == 0 or any drop call fails.
 *      This eliminates root:root .db-wal / .db-shm creation even on RO WAL open.
 *   4. Performs SQLITE_OPEN_READONLY precheck first; if all present target tables
 *      already satisfy whitelist + location_switch_enable existence, performs
 *      ZERO RW open and leaves .db mtime unchanged (preserves user switch='0').
 *   5. Uses busy_timeout(3000) + bounded retry backoff (100/200/400 ms) on
 *      SQLITE_BUSY/LOCKED and PRAGMA wal_checkpoint(TRUNCATE).
 *   6. Atomically updates bt_wifi_white_list.conf ONLY when exact content differs,
 *      using openat(O_CREAT|O_EXCL|O_NOFOLLOW, 0640) + fchown(1021, 1021) + renameat.
 *   7. Uses dynamic symbol table from /system/lib64/platformsdk/libsqlite.z.so
 *      (zero /system/bin/sqlite3 execution -> complies with system.cil:462).
 *
 * ZERO chmod(), ZERO fchmod(), ZERO fchmodat(), ZERO lsetxattr(),
 * ZERO abort(), ZERO assert(), ZERO emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_loc_el2_seed.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_LOC_SEED_BUILD_ID "mod07-closure-loc-el2-seed-20261206"

enum {
    DIJ_MAX_WALK_DEPTH       = 3,
    DIJ_MAX_CANDIDATES       = 64,
    DIJ_DEFAULT_BUSY_MS      = 3000,
    DIJ_DEFAULT_RETRY_MS     = 100,
    DIJ_DEFAULT_CHILD_MS     = 15000,
    DIJ_MAX_BUSY_RETRIES     = 3,
    DIJ_PATH_CAP             = 640,
    DIJ_NAME_CAP             = 129,
    DIJ_TARGET_TABLE_COUNT   = 5,
};

typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef struct dij_sqlite3_vfs dij_sqlite3_vfs;

/* ABI-exact SQLite3 sqlite3_vfs (verified stride 0xA8=168B, iVersion=3 in OHOS libsqlite.z.so). */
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
    /* iVersion >= 2 */
    int (*xCurrentTimeInt64)(dij_sqlite3_vfs *, long long *);
    /* iVersion >= 3 */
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

typedef int (*fn_sqlite3_busy_timeout)(sqlite3 *, int);
typedef int (*fn_sqlite3_close)(sqlite3 *);
typedef const unsigned char *(*fn_sqlite3_column_text)(sqlite3_stmt *, int);
typedef int (*fn_sqlite3_exec)(sqlite3 *, const char *,
                               int (*)(void *, int, char **, char **), void *, char **);
typedef int (*fn_sqlite3_finalize)(sqlite3_stmt *);
typedef void (*fn_sqlite3_free)(void *);
typedef int (*fn_sqlite3_step)(sqlite3_stmt *);
typedef int (*fn_sqlite3_prepare_v2)(sqlite3 *, const char *, int,
                                     sqlite3_stmt **, const char **);
typedef int (*fn_sqlite3_open_v2)(const char *, sqlite3 **, int, const char *);
typedef dij_sqlite3_vfs *(*fn_sqlite3_vfs_find)(const char *);
typedef int (*fn_sqlite3_vfs_register)(dij_sqlite3_vfs *, int);
typedef int (*fn_sqlite3_vfs_unregister)(dij_sqlite3_vfs *);

/* Verified byte offsets in OpenHarmony 7.0 libsqlite.z.so sqlite3_api_routines */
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
    DIJ_SQLITE_OK         = 0,
    DIJ_SQLITE_PERM       = 3,
    DIJ_SQLITE_BUSY       = 5,
    DIJ_SQLITE_LOCKED     = 6,
    DIJ_SQLITE_READONLY   = 8,
    DIJ_SQLITE_IOERR      = 10,
    DIJ_SQLITE_CORRUPT    = 11,
    DIJ_SQLITE_CANTOPEN   = 14,
    DIJ_SQLITE_AUTH       = 23,
    DIJ_SQLITE_NOTADB     = 26,
    DIJ_SQLITE_ROW        = 100,
    DIJ_SQLITE_DONE       = 101,
    DIJ_SQLITE_OPEN_RO    = 0x00000001,
    DIJ_SQLITE_OPEN_RW    = 0x00000002,
    DIJ_SQLITE_OPEN_NOMTX = 0x00008000,
};

/* Exact 9 whitelisted root directories (aligned with dijun_loc_el2_seed_idempotent.sh:635-643
 * and HarmonyOS NEXT 7.0 live shared /data/app/el2/0/database/com.ohos.settingsdata layout). */
static const char *const k_el1_rel_dirs[] = {
    "/data/service/el1/public/database/settingsdata",
    "/data/service/el1/public/database/com.ohos.settingsdata",
    "/data/app/el1/0/database/com.ohos.settingsdata",
    "/data/app/el1/public/database/com.ohos.settingsdata",
    "/data/app/el1/100/database/com.ohos.settingsdata",
};

static const char *const k_el2_rel_dirs[] = {
    "/data/service/el2/100/database/settingsdata",
    "/data/service/el2/100/database/com.ohos.settingsdata",
    "/data/app/el2/0/database/com.ohos.settingsdata",
    "/data/app/el2/100/database/com.ohos.settingsdata",
};

#if !defined(__cplusplus)
_Static_assert(
    (sizeof(k_el1_rel_dirs) / sizeof(k_el1_rel_dirs[0])) +
        (sizeof(k_el2_rel_dirs) / sizeof(k_el2_rel_dirs[0])) ==
        DIJUN_LOC_SEED_WHITELIST_DIR_COUNT,
    "Exact 9 directory whitelist count mismatch");
#endif

static const char *const k_target_tables[DIJ_TARGET_TABLE_COUNT] = {
    "SETTINGSDATA",
    "USER_SETTINGSDATA_100",
    "USER_SETTINGSDATA_SECURE_100",
    "USER_SETTINGSDATA",
    "USER_SETTINGSDATA_SECURE",
};

static pthread_mutex_t g_seed_lock = PTHREAD_MUTEX_INITIALIZER;
static DijunLocSeedOps g_ops;
static int g_has_custom_ops = 0;

#ifndef DIJUN_LOC_EL2_SEED_NO_MAIN
static volatile sig_atomic_t g_stop_watch = 0;

static void on_watch_signal(int sig)
{
    (void)sig;
    g_stop_watch = 1;
}
#endif

struct dij_sql_vtable {
    void *dl_handle;
    fn_sqlite3_busy_timeout busy_timeout;
    fn_sqlite3_close close_db;
    fn_sqlite3_column_text column_text;
    fn_sqlite3_exec exec_sql;
    fn_sqlite3_finalize finalize;
    fn_sqlite3_free free_mem;
    fn_sqlite3_step step;
    fn_sqlite3_prepare_v2 prepare_v2;
    fn_sqlite3_open_v2 open_v2;
    fn_sqlite3_vfs_find vfs_find;
    fn_sqlite3_vfs_register vfs_register;
    fn_sqlite3_vfs_unregister vfs_unregister;
};

struct dij_db_candidate {
    int is_el2;
    char rel_dir[DIJ_PATH_CAP];
    char db_name[DIJ_NAME_CAP];
    char full_path[DIJ_PATH_CAP];
    struct stat db_st;
};

struct dij_child_result {
    int status_rc;
    int sqlite_load_failed;
    int seeded;
    int ro_opened;
    int rw_opened;
    int ro_already_ready;
    int tables_found;
    int tables_written;
    int checkpoint_ok;
    int checkpoint_busy;
    int busy_retries;
    int symlink_rejected;
    int hardlink_rejected;
    int drop_priv_ok;
    int drop_priv_failed;
    int postdrop_open_failed;
    int ro_failed;
    int any_busy;
    int last_errno;
    int drop_steps;
    char drop_order[96];
};

static void record_el2_errno(DijunLocSeedStats *stats, int err)
{
    if (stats == NULL || err <= 0) {
        return;
    }
    /* Preserve concrete errors (EACCES/EPERM/ELOOP/EBUSY/EIO) over benign ENOENT
     * from absent sibling whitelisted EL2 directories. */
    if (err == ENOENT && stats->el2_last_errno != 0 && stats->el2_last_errno != ENOENT) {
        return;
    }
    stats->el2_last_errno = err;
}

static uint64_t seed_monotonic_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t seed_monotonic_ns(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void sleep_ms_intr(int ms)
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
#ifndef DIJUN_LOC_EL2_SEED_NO_MAIN
        if (g_stop_watch) {
            break;
        }
#endif
    }
}

static void snapshot_ops_locked(DijunLocSeedOps *out)
{
    if (g_has_custom_ops) {
        *out = g_ops;
    } else {
        memset(out, 0, sizeof(*out));
    }
}

void dijun_loc_seed_set_ops(const DijunLocSeedOps *ops)
{
    pthread_mutex_lock(&g_seed_lock);
    if (ops != NULL) {
        g_ops = *ops;
        g_has_custom_ops = 1;
    } else {
        memset(&g_ops, 0, sizeof(g_ops));
        g_has_custom_ops = 0;
    }
    pthread_mutex_unlock(&g_seed_lock);
}

static int path_has_dotdot_component(const char *p)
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
            if ((unsigned char)*s < 0x20U || (unsigned char)*s == 0x7FU) {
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

static int normalize_sysroot(const char *sysroot, char *out, size_t cap)
{
    if (out == NULL || cap < 2U) {
        return -EINVAL;
    }
    if (sysroot == NULL || sysroot[0] == '\0') {
        out[0] = '\0';
        return 0;
    }
    if (path_has_dotdot_component(sysroot)) {
        return -EINVAL;
    }
    size_t n = strlen(sysroot);
    if (n >= cap || n >= 256U) {
        return -ENAMETOOLONG;
    }
    memcpy(out, sysroot, n + 1U);
    while (n > 0U && out[n - 1U] == '/') {
        out[--n] = '\0';
    }
    return 0;
}

static int is_safe_entry_name(const char *name)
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
        if (len >= DIJ_NAME_CAP) {
            return 0;
        }
    }
    return 1;
}

static int has_suffix(const char *str, size_t len, const char *sfx)
{
    size_t slen = strlen(sfx);
    if (len < slen) {
        return 0;
    }
    return (memcmp(str + len - slen, sfx, slen) == 0) ? 1 : 0;
}

static int has_prefix(const char *str, const char *pfx)
{
    size_t plen = strlen(pfx);
    return (strncmp(str, pfx, plen) == 0) ? 1 : 0;
}

int dijun_loc_seed_is_whitelisted_dir(const char *rel_path)
{
    if (rel_path == NULL || rel_path[0] != '/') {
        return 0;
    }
    for (size_t i = 0; i < sizeof(k_el1_rel_dirs) / sizeof(k_el1_rel_dirs[0]); ++i) {
        if (strcmp(rel_path, k_el1_rel_dirs[i]) == 0) {
            return 1;
        }
    }
    for (size_t i = 0; i < sizeof(k_el2_rel_dirs) / sizeof(k_el2_rel_dirs[0]); ++i) {
        if (strcmp(rel_path, k_el2_rel_dirs[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int dijun_loc_seed_is_whitelisted_db_name(const char *filename)
{
    if (!is_safe_entry_name(filename)) {
        return 0;
    }
    size_t len = strlen(filename);
    if (len <= 3U || !has_suffix(filename, len, ".db")) {
        return 0;
    }
    /* Accept settingsdata*.db and global_settings*.db (OHOS com.ohos.settingsdata
     * global RDB + test_w49g_t1 L952 backward compatibility). */
    if (!has_prefix(filename, "settingsdata") &&
        !has_prefix(filename, "global_settings")) {
        return 0;
    }
    static const char *const k_reject_suffixes[] = {
        "_bak.db", ".bak.db", "-bak.db",
        "_backup.db", ".backup.db", "-backup.db",
        "_tmp.db", ".tmp.db", "-tmp.db",
        "_temp.db", ".temp.db", "-temp.db",
        "_old.db", ".old.db", "-old.db",
        "_corrupt.db", ".corrupt.db",
    };
    for (size_t i = 0; i < sizeof(k_reject_suffixes) / sizeof(k_reject_suffixes[0]); ++i) {
        if (has_suffix(filename, len, k_reject_suffixes[i])) {
            return 0;
        }
    }
    return 1;
}

/* Opens sysroot + rel_dir stepping one component at a time with O_NOFOLLOW.
 * Intermediate components ALWAYS use O_PATH (requires only +x search, matching
 * HarmonyOS 0711 /data/{service,app}/el{1,2}/.../database directories after
 * dropping root privileges). Only the final component uses leaf_open_flags
 * (O_RDONLY when fdopendir() is needed, or O_PATH for openat/fstatat).
 * Returns fd >= 0 on success, or -errno (e.g. -ELOOP on symlink, -ENOENT). */
static int open_rel_dir_nofollow(const char *norm_sysroot, const char *rel_dir,
                                 int leaf_open_flags, int *out_symlink_hit)
{
    if (out_symlink_hit != NULL) {
        *out_symlink_hit = 0;
    }
    if (rel_dir == NULL || rel_dir[0] != '/' || path_has_dotdot_component(rel_dir)) {
        return -EINVAL;
    }
    const char *base = (norm_sysroot != NULL && norm_sysroot[0] != '\0') ? norm_sysroot : "/";
    const char *p = rel_dir;
    while (*p == '/') {
        ++p;
    }
    int base_flags = (*p == '\0') ? leaf_open_flags : O_PATH;
    int cur = open(base, base_flags | O_DIRECTORY | O_CLOEXEC);
    if (cur < 0) {
        return -errno;
    }
    while (*p != '\0') {
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            ++p;
        }
        size_t clen = (size_t)(p - start);
        if (clen == 0U || clen >= DIJ_NAME_CAP) {
            close(cur);
            return -EINVAL;
        }
        char comp[DIJ_NAME_CAP];
        memcpy(comp, start, clen);
        comp[clen] = '\0';
        if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0) {
            close(cur);
            return -EINVAL;
        }
        while (*p == '/') {
            ++p;
        }
        int step_flags = (*p == '\0') ? leaf_open_flags : O_PATH;
        int next = openat(cur, comp, step_flags | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            int err = errno;
            if (out_symlink_hit != NULL) {
                if (err == ELOOP) {
                    *out_symlink_hit = 1;
                } else if (err == ENOTDIR) {
                    struct stat lst;
                    if (fstatat(cur, comp, &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                        S_ISLNK(lst.st_mode)) {
                        *out_symlink_hit = 1;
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

static int dirfd_has_candidate_db(int dir_fd, int depth)
{
    if (dir_fd < 0 || depth > DIJ_MAX_WALK_DEPTH) {
        if (dir_fd >= 0) {
            close(dir_fd);
        }
        return 0;
    }
    DIR *dp = fdopendir(dir_fd);
    if (dp == NULL) {
        close(dir_fd);
        return 0;
    }
    int found = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL) {
        if (!is_safe_entry_name(de->d_name)) {
            continue;
        }
        struct stat st;
        if (fstatat(dirfd(dp), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            continue;
        }
        if (S_ISREG(st.st_mode) && st.st_nlink == 1 &&
            dijun_loc_seed_is_whitelisted_db_name(de->d_name)) {
            found = 1;
            break;
        }
        if (S_ISDIR(st.st_mode) && depth < DIJ_MAX_WALK_DEPTH) {
            int sub = openat(dirfd(dp), de->d_name,
                             O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub >= 0 && dirfd_has_candidate_db(sub, depth + 1)) {
                found = 1;
                break;
            }
        }
    }
    closedir(dp);
    return found;
}

static int roots_have_candidate_db(const char *sysroot,
                                   const char *const *roots, size_t nroots)
{
    char norm[260];
    if (normalize_sysroot(sysroot, norm, sizeof(norm)) != 0) {
        return 0;
    }
    for (size_t i = 0; i < nroots; ++i) {
        int dfd = open_rel_dir_nofollow(norm, roots[i], O_RDONLY, NULL);
        if (dfd >= 0 && dirfd_has_candidate_db(dfd, 0)) {
            return 1;
        }
    }
    return 0;
}

int dijun_loc_el1_has_candidate_db(const char *sysroot)
{
    return roots_have_candidate_db(sysroot, k_el1_rel_dirs,
                                   sizeof(k_el1_rel_dirs) / sizeof(k_el1_rel_dirs[0]));
}

int dijun_loc_el2_has_candidate_db(const char *sysroot)
{
    return roots_have_candidate_db(sysroot, k_el2_rel_dirs,
                                   sizeof(k_el2_rel_dirs) / sizeof(k_el2_rel_dirs[0]));
}

static void collect_candidates_dirfd(const DijunLocSeedOps *ops,
                                     const char *norm_sysroot,
                                     const char *rel_dir,
                                     int dir_fd,
                                     int is_el2,
                                     int depth,
                                     struct dij_db_candidate *list,
                                     int *count,
                                     DijunLocSeedStats *stats)
{
    if (dir_fd < 0 || depth > DIJ_MAX_WALK_DEPTH) {
        if (dir_fd >= 0) {
            close(dir_fd);
        }
        return;
    }
    DIR *dp = fdopendir(dir_fd);
    if (dp == NULL) {
        close(dir_fd);
        return;
    }
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL) {
        if (*count >= DIJ_MAX_CANDIDATES) {
            break;
        }
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        if (!is_safe_entry_name(de->d_name)) {
            if (is_el2 && has_suffix(de->d_name, strlen(de->d_name), ".db")) {
                stats->el2_name_skipped++;
            }
            continue;
        }
        char full[DIJ_PATH_CAP];
        int fn = snprintf(full, sizeof(full), "%s%s/%s", norm_sysroot, rel_dir, de->d_name);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) {
            continue;
        }
        struct stat st;
        int src = (ops->lstat_fn != NULL)
                      ? ops->lstat_fn(full, &st)
                      : fstatat(dirfd(dp), de->d_name, &st, AT_SYMLINK_NOFOLLOW);
        if (src != 0) {
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            stats->symlinks_rejected++;
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            if (depth >= DIJ_MAX_WALK_DEPTH) {
                continue;
            }
            char sub_rel[DIJ_PATH_CAP];
            int sn = snprintf(sub_rel, sizeof(sub_rel), "%s/%s", rel_dir, de->d_name);
            if (sn <= 0 || (size_t)sn >= sizeof(sub_rel)) {
                continue;
            }
            int sub_fd = openat(dirfd(dp), de->d_name,
                                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub_fd < 0) {
                int serr = errno;
                if (serr == ELOOP) {
                    stats->symlinks_rejected++;
                    if (is_el2) {
                        record_el2_errno(stats, ELOOP);
                    }
                } else if (serr == ENOTDIR) {
                    struct stat lst;
                    if (fstatat(dirfd(dp), de->d_name, &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                        S_ISLNK(lst.st_mode)) {
                        stats->symlinks_rejected++;
                        if (is_el2) {
                            record_el2_errno(stats, ELOOP);
                        }
                    } else if (is_el2) {
                        record_el2_errno(stats, serr);
                    }
                } else if (is_el2) {
                    record_el2_errno(stats, serr);
                }
                continue;
            }
            collect_candidates_dirfd(ops, norm_sysroot, sub_rel, sub_fd,
                                     is_el2, depth + 1, list, count, stats);
        } else if (S_ISREG(st.st_mode) &&
                   dijun_loc_seed_is_whitelisted_db_name(de->d_name)) {
            if (st.st_nlink != 1) {
                stats->hardlinks_rejected++;
                if (is_el2) {
                    record_el2_errno(stats, EMLINK);
                }
                continue;
            }
            /* Double-check kernel O_NOFOLLOW against symlink race. */
            int probe_fd = openat(dirfd(dp), de->d_name,
                                  O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (probe_fd < 0) {
                int perr = errno;
                if (perr == ELOOP) {
                    stats->symlinks_rejected++;
                }
                if (is_el2) {
                    record_el2_errno(stats, perr);
                }
                continue;
            } else {
                struct stat fst;
                int f_ok = (fstat(probe_fd, &fst) == 0);
                close(probe_fd);
                if (!f_ok || !S_ISREG(fst.st_mode) ||
                    fst.st_dev != st.st_dev || fst.st_ino != st.st_ino) {
                    stats->symlinks_rejected++;
                    if (is_el2) {
                        record_el2_errno(stats, ELOOP);
                    }
                    continue;
                }
                if (fst.st_nlink != 1) {
                    stats->hardlinks_rejected++;
                    if (is_el2) {
                        record_el2_errno(stats, EMLINK);
                    }
                    continue;
                }
            }
            struct dij_db_candidate *c = &list[*count];
            memset(c, 0, sizeof(*c));
            c->is_el2 = is_el2;
            snprintf(c->rel_dir, sizeof(c->rel_dir), "%s", rel_dir);
            snprintf(c->db_name, sizeof(c->db_name), "%s", de->d_name);
            snprintf(c->full_path, sizeof(c->full_path), "%s", full);
            c->db_st = st;
            (*count)++;
            stats->candidates_seen++;
            if (is_el2) {
                stats->el2_cands++;
            }
        } else if (is_el2 && S_ISREG(st.st_mode) &&
                   has_suffix(de->d_name, strlen(de->d_name), ".db")) {
            stats->el2_name_skipped++;
        }
    }
    closedir(dp);
}

static void repair_db_sidecars(const DijunLocSeedOps *ops,
                               const char *norm_sysroot,
                               const struct dij_db_candidate *cand,
                               DijunLocSeedStats *stats)
{
    uid_t db_uid = cand->db_st.st_uid;
    gid_t db_gid = cand->db_st.st_gid;
    /* Never chown any sidecar file to root uid==0 or gid==0 (or POSIX no-op -1). */
    if (db_uid == 0U || db_gid == 0U ||
        db_uid == (uid_t)-1 || db_gid == (gid_t)-1) {
        return;
    }

    int sym_hit = 0;
    int dir_fd = open_rel_dir_nofollow(norm_sysroot, cand->rel_dir, O_PATH, &sym_hit);
    if (dir_fd < 0) {
        if (sym_hit) {
            stats->symlinks_rejected++;
        }
        return;
    }

    static const char *const k_suffixes[] = { "-wal", "-shm", "-journal" };
    for (size_t i = 0; i < sizeof(k_suffixes) / sizeof(k_suffixes[0]); ++i) {
        char sname[DIJ_NAME_CAP + 16];
        char sfull[DIJ_PATH_CAP + 16];
        int nn = snprintf(sname, sizeof(sname), "%s%s", cand->db_name, k_suffixes[i]);
        int fn = snprintf(sfull, sizeof(sfull), "%s%s", cand->full_path, k_suffixes[i]);
        if (nn <= 0 || (size_t)nn >= sizeof(sname) ||
            fn <= 0 || (size_t)fn >= sizeof(sfull)) {
            continue;
        }
        struct stat sst;
        int lrc = (ops->lstat_fn != NULL)
                      ? ops->lstat_fn(sfull, &sst)
                      : fstatat(dir_fd, sname, &sst, AT_SYMLINK_NOFOLLOW);
        if (lrc != 0) {
            continue;
        }
        if (S_ISLNK(sst.st_mode)) {
            stats->symlinks_rejected++;
            continue;
        }
        if (!S_ISREG(sst.st_mode)) {
            continue;
        }
        if (sst.st_nlink != 1) {
            stats->hardlinks_rejected++;
            continue;
        }
        if (sst.st_uid == db_uid && sst.st_gid == db_gid) {
            continue;
        }

        /* Enforce kernel O_NOFOLLOW before ownership repair. */
        int sfd = openat(dir_fd, sname, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (sfd < 0) {
            int serr = errno;
            if (serr == ELOOP) {
                stats->symlinks_rejected++;
                continue;
            }
            if (serr == ENOENT) {
                continue;
            }
        }
        if (sfd >= 0) {
            struct stat fst;
            if (fstat(sfd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
                fst.st_dev != sst.st_dev || fst.st_ino != sst.st_ino) {
                close(sfd);
                stats->symlinks_rejected++;
                continue;
            }
            if (fst.st_nlink != 1) {
                close(sfd);
                stats->hardlinks_rejected++;
                continue;
            }
        }

        int crc = -1;
        if (ops->lchown_fn != NULL) {
            if (sfd >= 0) {
                close(sfd);
            }
            crc = ops->lchown_fn(sfull, db_uid, db_gid);
        } else if (sfd >= 0) {
            crc = (ops->fchown_fn != NULL)
                      ? ops->fchown_fn(sfd, db_uid, db_gid)
                      : fchown(sfd, db_uid, db_gid);
            close(sfd);
        } else {
            struct stat sst2;
            if (fstatat(dir_fd, sname, &sst2, AT_SYMLINK_NOFOLLOW) != 0) {
                if (errno != ENOENT) {
                    stats->sidecar_repair_failed++;
                }
                continue;
            }
            if (S_ISLNK(sst2.st_mode) || !S_ISREG(sst2.st_mode) ||
                sst2.st_dev != sst.st_dev || sst2.st_ino != sst.st_ino) {
                stats->symlinks_rejected++;
                continue;
            }
            if (sst2.st_nlink != 1) {
                stats->hardlinks_rejected++;
                continue;
            }
            crc = fchownat(dir_fd, sname, db_uid, db_gid, AT_SYMLINK_NOFOLLOW);
        }
        if (crc == 0) {
            stats->sidecar_repaired++;
        } else {
            stats->sidecar_repair_failed++;
        }
    }
    close(dir_fd);
}

static void *load_slot_fn(const uint8_t *base, size_t byte_off)
{
    void *fn = NULL;
    memcpy(&fn, base + byte_off, sizeof(void *));
    return fn;
}

static int init_sql_vtable(struct dij_sql_vtable *vt)
{
    const char *lib_path = getenv("DIJUN_SQLITE_LIB_PATH");
    if (lib_path == NULL || lib_path[0] == '\0') {
        lib_path = "/system/lib64/platformsdk/libsqlite.z.so";
    } else if (path_has_dotdot_component(lib_path)) {
        return -EINVAL;
    }
    memset(vt, 0, sizeof(*vt));
    void *dl = dlopen(lib_path, RTLD_LAZY | RTLD_LOCAL);
    if (dl == NULL) {
        return -ENOENT;
    }
    const uint8_t *const *sym_ptr =
        (const uint8_t *const *)dlsym(dl, "sqlite3_export_symbols");
    if (sym_ptr == NULL || *sym_ptr == NULL) {
        dlclose(dl);
        return -ENOSYS;
    }
    const uint8_t *api = *sym_ptr;
    vt->dl_handle    = dl;
    vt->busy_timeout = (fn_sqlite3_busy_timeout)load_slot_fn(api, DIJ_SQL_OFF_BUSY_TIMEOUT);
    vt->close_db     = (fn_sqlite3_close)load_slot_fn(api, DIJ_SQL_OFF_CLOSE);
    vt->column_text  = (fn_sqlite3_column_text)load_slot_fn(api, DIJ_SQL_OFF_COLUMN_TEXT);
    vt->exec_sql     = (fn_sqlite3_exec)load_slot_fn(api, DIJ_SQL_OFF_EXEC);
    vt->finalize     = (fn_sqlite3_finalize)load_slot_fn(api, DIJ_SQL_OFF_FINALIZE);
    vt->free_mem     = (fn_sqlite3_free)load_slot_fn(api, DIJ_SQL_OFF_FREE);
    vt->step         = (fn_sqlite3_step)load_slot_fn(api, DIJ_SQL_OFF_STEP);
    vt->prepare_v2     = (fn_sqlite3_prepare_v2)load_slot_fn(api, DIJ_SQL_OFF_PREPARE_V2);
    vt->open_v2        = (fn_sqlite3_open_v2)load_slot_fn(api, DIJ_SQL_OFF_OPEN_V2);
    vt->vfs_find       = (fn_sqlite3_vfs_find)load_slot_fn(api, DIJ_SQL_OFF_VFS_FIND);
    vt->vfs_register   = (fn_sqlite3_vfs_register)load_slot_fn(api, DIJ_SQL_OFF_VFS_REGISTER);
    vt->vfs_unregister = (fn_sqlite3_vfs_unregister)load_slot_fn(api, DIJ_SQL_OFF_VFS_UNREGISTER);
#ifndef __OHOS__
    /* Host mock_sqlite_export.c only populates the core 9 slots while loading
     * system libsqlite3.so with RTLD_GLOBAL; resolve optional VFS slots for
     * cwd-relative opening behind 0700/0000 locked ancestor directories. */
    if (vt->vfs_find == NULL || vt->vfs_register == NULL || vt->vfs_unregister == NULL) {
        fn_sqlite3_vfs_find vf = (fn_sqlite3_vfs_find)dlsym(dl, "sqlite3_vfs_find");
        fn_sqlite3_vfs_register vr = (fn_sqlite3_vfs_register)dlsym(dl, "sqlite3_vfs_register");
        fn_sqlite3_vfs_unregister vu = (fn_sqlite3_vfs_unregister)dlsym(dl, "sqlite3_vfs_unregister");
        if (vf == NULL) vf = (fn_sqlite3_vfs_find)dlsym(RTLD_DEFAULT, "sqlite3_vfs_find");
        if (vr == NULL) vr = (fn_sqlite3_vfs_register)dlsym(RTLD_DEFAULT, "sqlite3_vfs_register");
        if (vu == NULL) vu = (fn_sqlite3_vfs_unregister)dlsym(RTLD_DEFAULT, "sqlite3_vfs_unregister");
        if (vf != NULL && vr != NULL && vu != NULL) {
            vt->vfs_find = vf;
            vt->vfs_register = vr;
            vt->vfs_unregister = vu;
        }
    }
#endif

    if (vt->busy_timeout == NULL || vt->close_db == NULL || vt->column_text == NULL ||
        vt->exec_sql == NULL || vt->finalize == NULL || vt->step == NULL ||
        vt->prepare_v2 == NULL || vt->open_v2 == NULL) {
        dlclose(dl);
        memset(vt, 0, sizeof(*vt));
        return -EINVAL;
    }
    return 0;
}

/* Child-local sqlite3_vfs.xFullPathname keeping all SQLite opens strictly relative
 * to the fchdir(rdb_fd)-pinned leaf directory ("./<safe_name>") so SQLite's default
 * unixFullPathname() never re-traverses 0700 ancestor directories after privilege drop. */
static int dij_rel_vfs_fullpathname(dij_sqlite3_vfs *vfs, const char *zName,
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
    if (!is_safe_entry_name(base)) {
        return DIJ_SQLITE_CANTOPEN;
    }
    int n = snprintf(zOut, (size_t)nOut, "./%s", base);
    if (n <= 0 || n >= nOut) {
        return DIJ_SQLITE_CANTOPEN;
    }
    return DIJ_SQLITE_OK;
}

static int register_child_rel_vfs(const struct dij_sql_vtable *vt,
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

static void close_sql_vtable(struct dij_sql_vtable *vt)
{
    if (vt != NULL && vt->dl_handle != NULL) {
        dlclose(vt->dl_handle);
        memset(vt, 0, sizeof(*vt));
    }
}

static int is_valid_static_table(const char *tbl_name)
{
    for (int i = 0; i < DIJ_TARGET_TABLE_COUNT; ++i) {
        if (strcmp(tbl_name, k_target_tables[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int is_valid_static_kcol(const char *kcol)
{
    return (strcmp(kcol, "KEYWORD") == 0 || strcmp(kcol, "KEY") == 0) ? 1 : 0;
}

static int is_sql_literal_safe(const char *s)
{
    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p == '\'' || *p == ';' || (unsigned char)*p < 0x20U) {
            return 0;
        }
    }
    return 1;
}

static int is_busy_rc(int rc)
{
    int base = rc & 0xFF;
    return (base == DIJ_SQLITE_BUSY || base == DIJ_SQLITE_LOCKED) ? 1 : 0;
}

static int sqlite_err_to_neg_errno(int rc, int saved_errno)
{
    int base = rc & 0xFF;
    if (base == DIJ_SQLITE_BUSY || base == DIJ_SQLITE_LOCKED) {
        return -EBUSY;
    }
    if (base == DIJ_SQLITE_NOTADB || base == DIJ_SQLITE_CORRUPT) {
        return -EIO;
    }
    if (base == DIJ_SQLITE_PERM || base == DIJ_SQLITE_READONLY ||
        base == DIJ_SQLITE_AUTH) {
        if (saved_errno == EPERM || saved_errno == EROFS || saved_errno == EACCES) {
            return -saved_errno;
        }
        return -EACCES;
    }
    if (base == DIJ_SQLITE_CANTOPEN) {
        /* Ignore stale ENOENT left by SQLite probing optional -journal/-wal/-shm sidecars. */
        if (saved_errno > 0 && saved_errno != ENOENT) {
            return -saved_errno;
        }
        return -EACCES;
    }
    if (saved_errno > 0 && saved_errno != ENOENT) {
        return -saved_errno;
    }
    return -EIO;
}

static int whitelist_value_is_ready(const char *val)
{
    if (val == NULL) {
        return 0;
    }
    return (strstr(val, "\"startScan\"") != NULL &&
            strstr(val, "\"com.huawei.hmsapp.compass\"") != NULL &&
            strstr(val, "\"com.huawei.hmsapp.totemweather\"") != NULL &&
            strstr(val, "\"com.huawei.hmos.maps.app\"") != NULL)
               ? 1
               : 0;
}

static int prepare_with_retry(const struct dij_sql_vtable *vt, sqlite3 *db,
                              const char *sql, sqlite3_stmt **out_stmt,
                              int retry_base_ms, int *busy_retries)
{
    int rc = DIJ_SQLITE_OK;
    for (int attempt = 0; attempt <= DIJ_MAX_BUSY_RETRIES; ++attempt) {
        *out_stmt = NULL;
        rc = vt->prepare_v2(db, sql, -1, out_stmt, NULL);
        if (!is_busy_rc(rc)) {
            return rc;
        }
        if (*out_stmt != NULL) {
            (void)vt->finalize(*out_stmt);
            *out_stmt = NULL;
        }
        if (attempt < DIJ_MAX_BUSY_RETRIES) {
            (*busy_retries)++;
            sleep_ms_intr(retry_base_ms << attempt);
        }
    }
    return rc;
}

static int step_with_retry(const struct dij_sql_vtable *vt, sqlite3_stmt *stmt,
                           int retry_base_ms, int *busy_retries)
{
    int rc = DIJ_SQLITE_DONE;
    for (int attempt = 0; attempt <= DIJ_MAX_BUSY_RETRIES; ++attempt) {
        rc = vt->step(stmt);
        if (!is_busy_rc(rc)) {
            return rc;
        }
        if (attempt < DIJ_MAX_BUSY_RETRIES) {
            (*busy_retries)++;
            sleep_ms_intr(retry_base_ms << attempt);
        }
    }
    return rc;
}

/* Returns: 0 = table absent, 1 = table ready (no RW needed), 2 = table needs RW write,
 *         -EBUSY = transient busy/locked, -EINVAL = bad schema. */
static int precheck_table_ro(const struct dij_sql_vtable *vt, sqlite3 *db,
                             const char *tbl_name, const char **out_kcol,
                             int retry_base_ms, int *busy_retries)
{
    if (!is_valid_static_table(tbl_name)) {
        return -EINVAL;
    }
    char chk_sql[192];
    int cn = snprintf(chk_sql, sizeof(chk_sql),
                      "SELECT name FROM sqlite_master WHERE type='table' AND name='%s';",
                      tbl_name);
    if (cn <= 0 || (size_t)cn >= sizeof(chk_sql)) {
        return -EINVAL;
    }

    sqlite3_stmt *stmt = NULL;
    errno = 0;
    int rc = prepare_with_retry(vt, db, chk_sql, &stmt, retry_base_ms, busy_retries);
    int perr = errno;
    if (is_busy_rc(rc)) {
        return -EBUSY;
    }
    if (rc != DIJ_SQLITE_OK || stmt == NULL) {
        if (stmt != NULL) {
            (void)vt->finalize(stmt);
        }
        return sqlite_err_to_neg_errno(rc, perr);
    }
    errno = 0;
    int s_rc = step_with_retry(vt, stmt, retry_base_ms, busy_retries);
    int serr = errno;
    (void)vt->finalize(stmt);
    if (is_busy_rc(s_rc)) {
        return -EBUSY;
    }
    if (s_rc == DIJ_SQLITE_DONE) {
        return 0;
    }
    if (s_rc != DIJ_SQLITE_ROW) {
        return sqlite_err_to_neg_errno(s_rc, serr);
    }

    char pragma_sql[128];
    int pn = snprintf(pragma_sql, sizeof(pragma_sql), "PRAGMA table_info(%s);", tbl_name);
    if (pn <= 0 || (size_t)pn >= sizeof(pragma_sql)) {
        return -EINVAL;
    }
    const char *kcol = NULL;
    int has_val_col = 0;
    stmt = NULL;
    errno = 0;
    rc = prepare_with_retry(vt, db, pragma_sql, &stmt, retry_base_ms, busy_retries);
    perr = errno;
    if (is_busy_rc(rc)) {
        return -EBUSY;
    }
    if (rc != DIJ_SQLITE_OK || stmt == NULL) {
        if (stmt != NULL) {
            (void)vt->finalize(stmt);
        }
        return sqlite_err_to_neg_errno(rc, perr);
    }
    serr = 0;
    for (;;) {
        errno = 0;
        s_rc = step_with_retry(vt, stmt, retry_base_ms, busy_retries);
        serr = errno;
        if (s_rc == DIJ_SQLITE_ROW) {
            const unsigned char *cname = vt->column_text(stmt, 1);
            if (cname != NULL) {
                if (strcmp((const char *)cname, "KEYWORD") == 0) {
                    kcol = "KEYWORD";
                } else if (strcmp((const char *)cname, "KEY") == 0 && kcol == NULL) {
                    kcol = "KEY";
                } else if (strcmp((const char *)cname, "VALUE") == 0) {
                    has_val_col = 1;
                }
            }
            continue;
        }
        break;
    }
    (void)vt->finalize(stmt);
    if (is_busy_rc(s_rc)) {
        return -EBUSY;
    }
    if (s_rc != DIJ_SQLITE_DONE) {
        return sqlite_err_to_neg_errno(s_rc, serr);
    }
    if (kcol == NULL || !has_val_col || !is_valid_static_kcol(kcol)) {
        return 0;
    }
    *out_kcol = kcol;

    /* 1) Check whitelist key value */
    char q_wl[256];
    int wn = snprintf(q_wl, sizeof(q_wl),
                      "SELECT VALUE FROM %s WHERE %s='location_kit_api_control_white_list' LIMIT 1;",
                      tbl_name, kcol);
    if (wn <= 0 || (size_t)wn >= sizeof(q_wl)) {
        return -EINVAL;
    }
    int wl_ready = 0;
    stmt = NULL;
    rc = prepare_with_retry(vt, db, q_wl, &stmt, retry_base_ms, busy_retries);
    if (is_busy_rc(rc)) {
        return -EBUSY;
    }
    if (rc != DIJ_SQLITE_OK || stmt == NULL) {
        return 2;
    }
    s_rc = step_with_retry(vt, stmt, retry_base_ms, busy_retries);
    if (s_rc == DIJ_SQLITE_ROW) {
        const unsigned char *val = vt->column_text(stmt, 0);
        wl_ready = whitelist_value_is_ready((const char *)val);
    }
    (void)vt->finalize(stmt);
    if (is_busy_rc(s_rc)) {
        return -EBUSY;
    }
    if (!wl_ready) {
        return 2;
    }

    /* 2) Check location_switch_enable row existence (preserve user '0' or '1') */
    char q_sw[256];
    int swn = snprintf(q_sw, sizeof(q_sw),
                       "SELECT 1 FROM %s WHERE %s='location_switch_enable' LIMIT 1;",
                       tbl_name, kcol);
    if (swn <= 0 || (size_t)swn >= sizeof(q_sw)) {
        return -EINVAL;
    }
    int sw_exists = 0;
    stmt = NULL;
    rc = prepare_with_retry(vt, db, q_sw, &stmt, retry_base_ms, busy_retries);
    if (is_busy_rc(rc)) {
        return -EBUSY;
    }
    if (rc != DIJ_SQLITE_OK || stmt == NULL) {
        return 2;
    }
    s_rc = step_with_retry(vt, stmt, retry_base_ms, busy_retries);
    if (s_rc == DIJ_SQLITE_ROW) {
        sw_exists = 1;
    }
    (void)vt->finalize(stmt);
    if (is_busy_rc(s_rc)) {
        return -EBUSY;
    }
    if (!sw_exists) {
        return 2;
    }

    /* 3) Check location_working_state row existence (preserve live '0'/'1'/'2') */
    char q_ws[256];
    int wsn = snprintf(q_ws, sizeof(q_ws),
                       "SELECT 1 FROM %s WHERE %s='location_working_state' LIMIT 1;",
                       tbl_name, kcol);
    if (wsn <= 0 || (size_t)wsn >= sizeof(q_ws)) {
        return -EINVAL;
    }
    int ws_exists = 0;
    stmt = NULL;
    rc = prepare_with_retry(vt, db, q_ws, &stmt, retry_base_ms, busy_retries);
    if (is_busy_rc(rc)) {
        return -EBUSY;
    }
    if (rc != DIJ_SQLITE_OK || stmt == NULL) {
        return 2;
    }
    s_rc = step_with_retry(vt, stmt, retry_base_ms, busy_retries);
    if (s_rc == DIJ_SQLITE_ROW) {
        ws_exists = 1;
    }
    (void)vt->finalize(stmt);
    if (is_busy_rc(s_rc)) {
        return -EBUSY;
    }
    return ws_exists ? 1 : 2;
}

static int write_table_rw(const struct dij_sql_vtable *vt, sqlite3 *db,
                          const char *tbl_name, const char *kcol,
                          int retry_base_ms, int *busy_retries)
{
    if (!is_valid_static_table(tbl_name) || !is_valid_static_kcol(kcol) ||
        !is_sql_literal_safe(DIJUN_LOC_WHITELIST_JSON)) {
        return -EINVAL;
    }
    char sql_buf[3072];
    int sn = snprintf(
        sql_buf, sizeof(sql_buf),
        "BEGIN IMMEDIATE;"
        "UPDATE %s SET VALUE='%s' "
        "WHERE %s='location_kit_api_control_white_list' "
        "AND (VALUE IS NULL OR instr(VALUE, '\"startScan\"') = 0 "
        "OR instr(VALUE, '\"com.huawei.hmsapp.compass\"') = 0 "
        "OR instr(VALUE, '\"com.huawei.hmsapp.totemweather\"') = 0 "
        "OR instr(VALUE, '\"com.huawei.hmos.maps.app\"') = 0);"
        "INSERT INTO %s (%s, VALUE) "
        "SELECT 'location_kit_api_control_white_list', '%s' "
        "WHERE NOT EXISTS ("
        "SELECT 1 FROM %s WHERE %s='location_kit_api_control_white_list');"
        "INSERT INTO %s (%s, VALUE) "
        "SELECT 'location_switch_enable', '1' "
        "WHERE NOT EXISTS ("
        "SELECT 1 FROM %s WHERE %s='location_switch_enable');"
        "INSERT INTO %s (%s, VALUE) "
        "SELECT 'location_working_state', '0' "
        "WHERE NOT EXISTS ("
        "SELECT 1 FROM %s WHERE %s='location_working_state');"
        "COMMIT;",
        tbl_name, DIJUN_LOC_WHITELIST_JSON, kcol,
        tbl_name, kcol, DIJUN_LOC_WHITELIST_JSON, tbl_name, kcol,
        tbl_name, kcol, tbl_name, kcol,
        tbl_name, kcol, tbl_name, kcol);
    if (sn <= 0 || (size_t)sn >= sizeof(sql_buf)) {
        return -EOVERFLOW;
    }

    for (int attempt = 0; attempt <= DIJ_MAX_BUSY_RETRIES; ++attempt) {
        char *errmsg = NULL;
        int rc = vt->exec_sql(db, sql_buf, NULL, NULL, &errmsg);
        if (errmsg != NULL && vt->free_mem != NULL) {
            vt->free_mem(errmsg);
            errmsg = NULL;
        }
        if (rc == DIJ_SQLITE_OK) {
            return 0;
        }
        char *rb_err = NULL;
        (void)vt->exec_sql(db, "ROLLBACK;", NULL, NULL, &rb_err);
        if (rb_err != NULL && vt->free_mem != NULL) {
            vt->free_mem(rb_err);
        }
        if (is_busy_rc(rc) && attempt < DIJ_MAX_BUSY_RETRIES) {
            (*busy_retries)++;
            sleep_ms_intr(retry_base_ms << attempt);
            continue;
        }
        return is_busy_rc(rc) ? -EBUSY : -EIO;
    }
    return -EBUSY;
}

static int checkpoint_wal_truncate(const struct dij_sql_vtable *vt, sqlite3 *db,
                                   int retry_base_ms, int *busy_retries)
{
    for (int attempt = 0; attempt <= DIJ_MAX_BUSY_RETRIES; ++attempt) {
        sqlite3_stmt *stmt = NULL;
        int rc = vt->prepare_v2(db, "PRAGMA wal_checkpoint(TRUNCATE);", -1, &stmt, NULL);
        int busy_flag = 0;
        if (rc == DIJ_SQLITE_OK && stmt != NULL) {
            int s_rc = vt->step(stmt);
            if (s_rc == DIJ_SQLITE_ROW) {
                const unsigned char *col0 = vt->column_text(stmt, 0);
                if (col0 != NULL && strcmp((const char *)col0, "0") != 0) {
                    busy_flag = 1;
                }
            } else if (is_busy_rc(s_rc)) {
                busy_flag = 1;
            }
            (void)vt->finalize(stmt);
        } else {
            if (stmt != NULL) {
                (void)vt->finalize(stmt);
            }
            if (is_busy_rc(rc)) {
                busy_flag = 1;
            } else {
                return -EIO;
            }
        }
        if (!busy_flag) {
            return 0;
        }
        if (attempt < DIJ_MAX_BUSY_RETRIES) {
            (*busy_retries)++;
            sleep_ms_intr(retry_base_ms << attempt);
        }
    }
    return -EBUSY;
}

static int drop_privileges_in_child(const DijunLocSeedOps *ops,
                                    uid_t target_uid, gid_t target_gid,
                                    struct dij_child_result *res)
{
    if (target_uid == (uid_t)-1 || target_gid == (gid_t)-1) {
        res->drop_priv_failed = 1;
        res->status_rc = -EINVAL;
        snprintf(res->drop_order, sizeof(res->drop_order), "reject(invalid_id)");
        return -EINVAL;
    }

    uid_t cur_euid = (ops->geteuid_fn != NULL) ? ops->geteuid_fn() : geteuid();
    gid_t cur_egid = (ops->getegid_fn != NULL) ? ops->getegid_fn() : getegid();
    int any_root_id = (cur_euid == 0U || cur_egid == 0U) ? 1 : 0;
    if (ops->geteuid_fn == NULL) {
        uid_t r_u = (uid_t)-1, e_u = (uid_t)-1, s_u = (uid_t)-1;
        if (getresuid(&r_u, &e_u, &s_u) == 0 && (r_u == 0U || e_u == 0U || s_u == 0U)) {
            any_root_id = 1;
        }
    }
    if (ops->getegid_fn == NULL) {
        gid_t r_g = (gid_t)-1, e_g = (gid_t)-1, s_g = (gid_t)-1;
        if (getresgid(&r_g, &e_g, &s_g) == 0 && (r_g == 0U || e_g == 0U || s_g == 0U)) {
            any_root_id = 1;
        }
    }
    int has_priv_hooks = (ops->setgroups_fn != NULL ||
                          ops->setresgid_fn != NULL ||
                          ops->setresuid_fn != NULL)
                             ? 1
                             : 0;

    if (any_root_id || has_priv_hooks) {
        /* Fail-closed: never retain uid==0 or gid==0 while opening SQLite! */
        if (target_uid == 0U || target_gid == 0U) {
            res->drop_priv_failed = 1;
            res->status_rc = -EPERM;
            snprintf(res->drop_order, sizeof(res->drop_order),
                     "reject(root_target=%u:%u)",
                     (unsigned)target_uid, (unsigned)target_gid);
            return -EPERM;
        }

        size_t off = 0U;
        int n = 0;

        /* Step 1: clear supplementary groups BEFORE dropping euid/egid */
        int grc = (ops->setgroups_fn != NULL)
                      ? ops->setgroups_fn(0U, NULL)
                      : setgroups(0U, NULL);
        res->drop_steps++;
        n = snprintf(res->drop_order + off, sizeof(res->drop_order) - off, "setgroups(0)");
        if (n > 0 && (size_t)n < sizeof(res->drop_order) - off) {
            off += (size_t)n;
        }
        if (grc != 0) {
            res->drop_priv_failed = 1;
            res->status_rc = -EPERM;
            return -EPERM;
        }

        /* Step 2: drop real/effective/saved GID BEFORE UID */
        int gid_rc = (ops->setresgid_fn != NULL)
                         ? ops->setresgid_fn(target_gid, target_gid, target_gid)
                         : setresgid(target_gid, target_gid, target_gid);
        res->drop_steps++;
        n = snprintf(res->drop_order + off, sizeof(res->drop_order) - off,
                     "->setresgid(%u)", (unsigned)target_gid);
        if (n > 0 && (size_t)n < sizeof(res->drop_order) - off) {
            off += (size_t)n;
        }
        if (gid_rc != 0) {
            res->drop_priv_failed = 1;
            res->status_rc = -EPERM;
            return -EPERM;
        }

        /* Step 3: drop real/effective/saved UID */
        int uid_rc = (ops->setresuid_fn != NULL)
                         ? ops->setresuid_fn(target_uid, target_uid, target_uid)
                         : setresuid(target_uid, target_uid, target_uid);
        res->drop_steps++;
        n = snprintf(res->drop_order + off, sizeof(res->drop_order) - off,
                     "->setresuid(%u)", (unsigned)target_uid);
        if (n > 0 && (size_t)n < sizeof(res->drop_order) - off) {
            off += (size_t)n;
        }
        if (uid_rc != 0) {
            res->drop_priv_failed = 1;
            res->status_rc = -EPERM;
            return -EPERM;
        }

        /* Step 4: verify real kernel credential transition per non-hooked syscall
         * (including saved uid/gid so partial mock injection cannot bypass checks). */
        if (ops->setresgid_fn == NULL) {
            gid_t r_g = (gid_t)-1, e_g = (gid_t)-1, s_g = (gid_t)-1;
            if (getresgid(&r_g, &e_g, &s_g) != 0 ||
                r_g != target_gid || e_g != target_gid || s_g != target_gid ||
                r_g == 0U || e_g == 0U || s_g == 0U) {
                res->drop_priv_failed = 1;
                res->status_rc = -EPERM;
                return -EPERM;
            }
        }
        if (ops->setresuid_fn == NULL) {
            uid_t r_u = (uid_t)-1, e_u = (uid_t)-1, s_u = (uid_t)-1;
            if (getresuid(&r_u, &e_u, &s_u) != 0 ||
                r_u != target_uid || e_u != target_uid || s_u != target_uid ||
                r_u == 0U || e_u == 0U || s_u == 0U) {
                res->drop_priv_failed = 1;
                res->status_rc = -EPERM;
                return -EPERM;
            }
        }
        res->drop_priv_ok = 1;
        return 0;
    }

    /* Unprivileged host caller (no custom hooks): only allow matching non-root uid:gid. */
    if (target_uid == 0U || target_gid == 0U ||
        target_uid != cur_euid || target_gid != cur_egid) {
        res->drop_priv_failed = 1;
        res->status_rc = -EPERM;
        snprintf(res->drop_order, sizeof(res->drop_order),
                 "reject(unpriv_mismatch=%u:%u)",
                 (unsigned)target_uid, (unsigned)target_gid);
        return -EPERM;
    }
    snprintf(res->drop_order, sizeof(res->drop_order),
             "unpriv-match(%u:%u)", (unsigned)target_uid, (unsigned)target_gid);
    res->drop_priv_ok = 1;
    return 0;
}

static void close_extra_fds_except(int keep_fd)
{
    int pfd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (pfd >= 0) {
        DIR *dp = fdopendir(pfd);
        if (dp != NULL) {
            int dfd = dirfd(dp);
            int to_close[64];
            for (;;) {
                int n = 0;
                rewinddir(dp);
                struct dirent *de = NULL;
                while ((de = readdir(dp)) != NULL) {
                    if (de->d_name[0] < '0' || de->d_name[0] > '9') {
                        continue;
                    }
                    char *endp = NULL;
                    long v = strtol(de->d_name, &endp, 10);
                    if (endp == de->d_name || *endp != '\0' || v < 3L || v > INT_MAX) {
                        continue;
                    }
                    int fd = (int)v;
                    if (fd == keep_fd || fd == dfd) {
                        continue;
                    }
                    to_close[n++] = fd;
                    if (n == (int)(sizeof(to_close) / sizeof(to_close[0]))) {
                        break;
                    }
                }
                if (n == 0) {
                    break;
                }
                int closed_any = 0;
                for (int i = 0; i < n; ++i) {
                    if (close(to_close[i]) == 0) {
                        closed_any = 1;
                    }
                }
                if (!closed_any) {
                    break;
                }
            }
            closedir(dp);
            return;
        }
        close(pfd);
    }
    for (int fd = 3; fd < 1024; ++fd) {
        if (fd != keep_fd) {
            (void)close(fd);
        }
    }
}

static void reset_child_signals(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = SIG_IGN;
    (void)sigaction(SIGPIPE, &sa, NULL);
    sa.sa_handler = SIG_DFL;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGCHLD, &sa, NULL);
}

static void write_all_pipe(int fd, const void *buf, size_t len)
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
        break;
    }
}

static int read_exact_pipe_timeout(int fd, void *buf, size_t len, int timeout_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0U;
    uint64_t deadline = seed_monotonic_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : DIJ_DEFAULT_CHILD_MS);
    while (off < len) {
        uint64_t now = seed_monotonic_ms();
        if (now >= deadline) {
            return -ETIMEDOUT;
        }
        uint64_t rem = deadline - now;
        int wait_ms = (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, wait_ms);
        if (prc < 0) {
            if (errno == EINTR) {
#ifndef DIJUN_LOC_EL2_SEED_NO_MAIN
                if (g_stop_watch) {
                    return -EINTR;
                }
#endif
                continue;
            }
            return -errno;
        }
        if (prc == 0) {
            return -ETIMEDOUT;
        }
        ssize_t r = read(fd, p + off, len - off);
        if (r == 0) {
            return -EPIPE;
        }
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return -errno;
        }
        off += (size_t)r;
    }
    return 0;
}

static void child_seed_single_db(const DijunLocSeedOps *ops,
                                 const char *norm_sysroot,
                                 const struct dij_db_candidate *cand,
                                 struct dij_child_result *res)
{
    memset(res, 0, sizeof(*res));
    if (!is_safe_entry_name(cand->db_name) ||
        !dijun_loc_seed_is_whitelisted_db_name(cand->db_name)) {
        res->postdrop_open_failed = 1;
        res->status_rc = -EINVAL;
        res->last_errno = EINVAL;
        return;
    }

    /* Pin leaf rdb/ directory BEFORE privilege drop via step-by-step O_PATH|O_NOFOLLOW
     * so unsearchable 0700 ancestor directories never cause post-drop -EACCES, while
     * still enforcing zero-symlink containment without relaxing /data/app/el2 permissions. */
    int sym_hit = 0;
    int rdb_fd = open_rel_dir_nofollow(norm_sysroot, cand->rel_dir, O_PATH, &sym_hit);
    if (rdb_fd < 0) {
        if (sym_hit) {
            res->symlink_rejected = 1;
            res->status_rc = -ELOOP;
            res->last_errno = ELOOP;
        } else {
            res->status_rc = rdb_fd;
            res->last_errno = (rdb_fd < 0) ? -rdb_fd : EIO;
        }
        return;
    }
    struct stat pre_dir_st;
    if (fstat(rdb_fd, &pre_dir_st) != 0 || !S_ISDIR(pre_dir_st.st_mode)) {
        int serr = errno;
        close(rdb_fd);
        res->status_rc = -(serr > 0 ? serr : ENOTDIR);
        res->last_errno = (serr > 0 ? serr : ENOTDIR);
        return;
    }

    if (drop_privileges_in_child(ops, cand->db_st.st_uid, cand->db_st.st_gid, res) != 0) {
        close(rdb_fd);
        res->last_errno = (res->status_rc < 0) ? -res->status_rc : EPERM;
        return;
    }

    /* Post-drop verification strictly against pinned rdb_fd (checks leaf DAC as dropped
     * db_uid:db_gid and enforces kernel O_NOFOLLOW + dev/ino + st_nlink==1). */
    int vfd = openat(rdb_fd, cand->db_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (vfd < 0) {
        int oerr = errno;
        close(rdb_fd);
        res->postdrop_open_failed = 1;
        if (oerr == ELOOP) {
            res->symlink_rejected = 1;
            res->status_rc = -ELOOP;
            res->last_errno = ELOOP;
        } else {
            res->status_rc = -(oerr > 0 ? oerr : EACCES);
            res->last_errno = (oerr > 0 ? oerr : EACCES);
        }
        return;
    }
    struct stat vst;
    int v_stat_ok = (fstat(vfd, &vst) == 0);
    close(vfd);
    if (!v_stat_ok || !S_ISREG(vst.st_mode) ||
        vst.st_dev != cand->db_st.st_dev ||
        vst.st_ino != cand->db_st.st_ino) {
        close(rdb_fd);
        res->postdrop_open_failed = 1;
        res->symlink_rejected = 1;
        res->status_rc = -ELOOP;
        res->last_errno = ELOOP;
        return;
    }
    if (vst.st_nlink != 1) {
        close(rdb_fd);
        res->postdrop_open_failed = 1;
        res->hardlink_rejected = 1;
        res->status_rc = -EMLINK;
        res->last_errno = EMLINK;
        return;
    }

    /* Load SQLite vtable AFTER privilege drop and BEFORE fchdir(rdb_fd) so any relative
     * DIJUN_SQLITE_LIB_PATH in host tests still resolves while ctors never run as root. */
    struct dij_sql_vtable vt;
    int vrc = init_sql_vtable(&vt);
    if (vrc != 0) {
        close(rdb_fd);
        res->sqlite_load_failed = 1;
        res->status_rc = vrc;
        res->last_errno = (vrc < 0) ? -vrc : ENOENT;
        return;
    }

    /* Lock child cwd to pinned rdb_fd (Linux fchdir on O_PATH checks MAY_EXEC only on
     * leaf rdb/, bypassing 0700 ancestor dirs), verify inode identity, then close rdb_fd. */
    struct stat post_dir_st;
    if (fstat(rdb_fd, &post_dir_st) != 0 || !S_ISDIR(post_dir_st.st_mode) ||
        post_dir_st.st_dev != pre_dir_st.st_dev ||
        post_dir_st.st_ino != pre_dir_st.st_ino) {
        close(rdb_fd);
        close_sql_vtable(&vt);
        res->postdrop_open_failed = 1;
        res->symlink_rejected = 1;
        res->status_rc = -ELOOP;
        res->last_errno = ELOOP;
        return;
    }
    if (fchdir(rdb_fd) != 0) {
        int cerr = errno;
        close(rdb_fd);
        close_sql_vtable(&vt);
        res->postdrop_open_failed = 1;
        res->status_rc = -(cerr > 0 ? cerr : EACCES);
        res->last_errno = (cerr > 0 ? cerr : EACCES);
        return;
    }
    close(rdb_fd);
    rdb_fd = -1;

    struct stat dot_st;
    if (fstatat(AT_FDCWD, ".", &dot_st, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISDIR(dot_st.st_mode) ||
        dot_st.st_dev != pre_dir_st.st_dev ||
        dot_st.st_ino != pre_dir_st.st_ino) {
        close_sql_vtable(&vt);
        res->postdrop_open_failed = 1;
        res->symlink_rejected = 1;
        res->status_rc = -ELOOP;
        res->last_errno = ELOOP;
        return;
    }

    static const char k_rel_vfs_name[] = "dijun_cwd_rel";
    dij_sqlite3_vfs rel_vfs;
    int rel_vfs_reg = register_child_rel_vfs(&vt, &rel_vfs, k_rel_vfs_name);
    const char *active_vfs = rel_vfs_reg ? k_rel_vfs_name : NULL;

    int busy_ms = (ops->busy_timeout_ms > 0) ? ops->busy_timeout_ms : DIJ_DEFAULT_BUSY_MS;
    int retry_ms = (ops->retry_base_ms > 0) ? ops->retry_base_ms : DIJ_DEFAULT_RETRY_MS;

    /* Phase 1: READONLY precheck (as dropped db_uid:db_gid, relative filename inside cwd=rdb/). */
    sqlite3 *db = NULL;
    errno = 0;
    int rc = vt.open_v2(cand->db_name, &db,
                        DIJ_SQLITE_OPEN_RO | DIJ_SQLITE_OPEN_NOMTX, active_vfs);
    int saved_err = errno;
    if (active_vfs != NULL && (rc != DIJ_SQLITE_OK || db == NULL) && !is_busy_rc(rc)) {
        if (db != NULL) {
            (void)vt.close_db(db);
            db = NULL;
        }
        errno = 0;
        int fb_rc = vt.open_v2(cand->db_name, &db,
                               DIJ_SQLITE_OPEN_RO | DIJ_SQLITE_OPEN_NOMTX, NULL);
        int fb_err = errno;
        if (fb_rc == DIJ_SQLITE_OK && db != NULL) {
            rc = fb_rc;
            saved_err = 0;
            active_vfs = NULL;
        } else if (saved_err == 0 && fb_err > 0) {
            saved_err = fb_err;
        }
    }
    if (rc != DIJ_SQLITE_OK || db == NULL) {
        if (db != NULL) {
            (void)vt.close_db(db);
        }
        if (rel_vfs_reg) {
            (void)vt.vfs_unregister(&rel_vfs);
        }
        close_sql_vtable(&vt);
        res->ro_failed = 1;
        res->last_errno = is_busy_rc(rc) ? EBUSY : (saved_err > 0 ? saved_err : EIO);
        res->status_rc = is_busy_rc(rc) ? -EBUSY : 0;
        return;
    }
    res->ro_opened = 1;
    (void)vt.busy_timeout(db, busy_ms);

    int tbl_state[DIJ_TARGET_TABLE_COUNT];
    const char *tbl_kcol[DIJ_TARGET_TABLE_COUNT];
    int tables_found = 0;
    int tables_ready = 0;
    int any_need_rw = 0;
    int any_busy = 0;
    int first_ro_err = 0;

    for (int vfs_try = 0; vfs_try < 2; ++vfs_try) {
        tables_found = 0;
        tables_ready = 0;
        any_need_rw = 0;
        any_busy = 0;
        int pass_ro_err = 0;
        for (int i = 0; i < DIJ_TARGET_TABLE_COUNT; ++i) {
            tbl_state[i] = 0;
            tbl_kcol[i] = NULL;
            int st = precheck_table_ro(&vt, db, k_target_tables[i], &tbl_kcol[i],
                                       retry_ms, &res->busy_retries);
            if (st == -EBUSY) {
                any_busy = 1;
            } else if (st < 0) {
                if (pass_ro_err == 0) {
                    pass_ro_err = -st;
                }
            } else if (st == 1) {
                tbl_state[i] = 1;
                tables_found++;
                tables_ready++;
            } else if (st == 2) {
                tbl_state[i] = 2;
                tables_found++;
                any_need_rw = 1;
            }
        }
        (void)vt.close_db(db);
        db = NULL;

        if (vfs_try == 0) {
            first_ro_err = pass_ro_err;
        }
        /* SQLite open_v2() is lazy: if the first query fails under dijun_cwd_rel,
         * try default VFS read-only once before declaring ro_failed. */
        if (vfs_try == 0 && active_vfs != NULL &&
            tables_found == 0 && !any_busy && pass_ro_err != 0) {
            errno = 0;
            int fb_rc = vt.open_v2(cand->db_name, &db,
                                   DIJ_SQLITE_OPEN_RO | DIJ_SQLITE_OPEN_NOMTX, NULL);
            if (fb_rc == DIJ_SQLITE_OK && db != NULL) {
                (void)vt.busy_timeout(db, busy_ms);
                continue;
            }
            if (db != NULL) {
                (void)vt.close_db(db);
                db = NULL;
            }
        } else if (vfs_try == 1 && (tables_found > 0 || pass_ro_err == 0)) {
            active_vfs = NULL;
            first_ro_err = 0;
        }
        break;
    }

    res->tables_found = tables_found;
    res->any_busy = any_busy;
    if (any_busy && !any_need_rw) {
        if (rel_vfs_reg) {
            (void)vt.vfs_unregister(&rel_vfs);
        }
        close_sql_vtable(&vt);
        res->status_rc = -EBUSY;
        res->last_errno = EBUSY;
        return;
    }
    if (tables_found == 0 && first_ro_err != 0) {
        if (rel_vfs_reg) {
            (void)vt.vfs_unregister(&rel_vfs);
        }
        close_sql_vtable(&vt);
        res->ro_failed = 1;
        res->last_errno = first_ro_err;
        res->status_rc = 0;
        return;
    }
    if (tables_found == 0) {
        if (rel_vfs_reg) {
            (void)vt.vfs_unregister(&rel_vfs);
        }
        close_sql_vtable(&vt);
        res->status_rc = 0;
        return;
    }
    if (!any_need_rw) {
        /* All present target tables are already ready -> ZERO RW open, mtime untouched! */
        res->ro_already_ready = 1;
        res->seeded = 1;
        if (rel_vfs_reg) {
            (void)vt.vfs_unregister(&rel_vfs);
        }
        close_sql_vtable(&vt);
        res->status_rc = 0;
        return;
    }

    /* Phase 2: Re-verify leaf identity right before READWRITE open to narrow TOCTOU. */
    int vfd2 = openat(AT_FDCWD, cand->db_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (vfd2 < 0) {
        int oerr = errno;
        if (rel_vfs_reg) {
            (void)vt.vfs_unregister(&rel_vfs);
        }
        close_sql_vtable(&vt);
        res->postdrop_open_failed = 1;
        if (oerr == ELOOP) {
            res->symlink_rejected = 1;
            res->status_rc = -ELOOP;
            res->last_errno = ELOOP;
        } else {
            res->status_rc = -(oerr > 0 ? oerr : EACCES);
            res->last_errno = (oerr > 0 ? oerr : EACCES);
        }
        return;
    }
    struct stat vst2;
    int v2_ok = (fstat(vfd2, &vst2) == 0);
    close(vfd2);
    if (!v2_ok || !S_ISREG(vst2.st_mode) ||
        vst2.st_dev != cand->db_st.st_dev || vst2.st_ino != cand->db_st.st_ino) {
        if (rel_vfs_reg) {
            (void)vt.vfs_unregister(&rel_vfs);
        }
        close_sql_vtable(&vt);
        res->postdrop_open_failed = 1;
        res->symlink_rejected = 1;
        res->status_rc = -ELOOP;
        res->last_errno = ELOOP;
        return;
    }
    if (vst2.st_nlink != 1) {
        if (rel_vfs_reg) {
            (void)vt.vfs_unregister(&rel_vfs);
        }
        close_sql_vtable(&vt);
        res->postdrop_open_failed = 1;
        res->hardlink_rejected = 1;
        res->status_rc = -EMLINK;
        res->last_errno = EMLINK;
        return;
    }

    /* Phase 2: READWRITE open + transaction seed + WAL TRUNCATE checkpoint. */
    errno = 0;
    rc = vt.open_v2(cand->db_name, &db,
                    DIJ_SQLITE_OPEN_RW | DIJ_SQLITE_OPEN_NOMTX, active_vfs);
    saved_err = errno;
    if (rc != DIJ_SQLITE_OK || db == NULL) {
        if (db != NULL) {
            (void)vt.close_db(db);
        }
        if (rel_vfs_reg) {
            (void)vt.vfs_unregister(&rel_vfs);
        }
        close_sql_vtable(&vt);
        res->status_rc = is_busy_rc(rc) ? -EBUSY : -EIO;
        res->last_errno = is_busy_rc(rc) ? EBUSY : (saved_err > 0 ? saved_err : EIO);
        return;
    }
    res->rw_opened = 1;
    (void)vt.busy_timeout(db, busy_ms);

    int write_failures = 0;
    for (int i = 0; i < DIJ_TARGET_TABLE_COUNT; ++i) {
        if (tbl_state[i] == 2 && tbl_kcol[i] != NULL) {
            int wrc = write_table_rw(&vt, db, k_target_tables[i], tbl_kcol[i],
                                     retry_ms, &res->busy_retries);
            if (wrc == 0) {
                res->tables_written++;
            } else {
                write_failures++;
                if (wrc < 0) {
                    res->last_errno = -wrc;
                }
            }
        }
    }

    if (res->tables_written > 0) {
        int ck = checkpoint_wal_truncate(&vt, db, retry_ms, &res->busy_retries);
        if (ck == 0) {
            res->checkpoint_ok = 1;
        } else {
            res->checkpoint_busy = 1;
        }
    }

    (void)vt.close_db(db);
    if (rel_vfs_reg) {
        (void)vt.vfs_unregister(&rel_vfs);
    }
    close_sql_vtable(&vt);

    if (write_failures == 0 && !any_busy &&
        (tables_ready + res->tables_written) == tables_found) {
        res->seeded = 1;
    } else if (any_busy && res->last_errno == 0) {
        res->last_errno = EBUSY;
    }
    res->status_rc = 0;
}

static int seed_candidate_via_fork(const DijunLocSeedOps *ops,
                                   const char *norm_sysroot,
                                   const struct dij_db_candidate *cand,
                                   DijunLocSeedStats *stats,
                                   int *out_fatal_rc)
{
    /* Pre-repair any historical root:root sidecars so dropped child can open cleanly. */
    repair_db_sidecars(ops, norm_sysroot, cand, stats);

    int pfd[2] = { -1, -1 };
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        return 0;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return 0;
    }
    if (pid == 0) {
        reset_child_signals();
        close(pfd[0]);
        close_extra_fds_except(pfd[1]);
        struct dij_child_result cres;
        child_seed_single_db(ops, norm_sysroot, cand, &cres);
        write_all_pipe(pfd[1], &cres, sizeof(cres));
        close(pfd[1]);
        _exit(0);
    }

    close(pfd[1]);
    struct dij_child_result cres;
    memset(&cres, 0, sizeof(cres));
    int timeout_ms = (ops->child_timeout_ms > 0) ? ops->child_timeout_ms : DIJ_DEFAULT_CHILD_MS;
    int rrc = read_exact_pipe_timeout(pfd[0], &cres, sizeof(cres), timeout_ms);
    close(pfd[0]);
    if (rrc == -ETIMEDOUT || rrc == -EINTR) {
        (void)kill(pid, SIGKILL);
    }

    int wstatus = 0;
    while (waitpid(pid, &wstatus, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        wstatus = -1;
        break;
    }

    /* Post-child consistency audit of -wal / -shm / -journal ownership. */
    repair_db_sidecars(ops, norm_sysroot, cand, stats);

    if (rrc != 0 || wstatus < 0 || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        if (cand->is_el2) {
            record_el2_errno(stats, (rrc < 0) ? -rrc : ECHILD);
        }
        return 0;
    }

    stats->ro_opens += cres.ro_opened;
    stats->rw_opens += cres.rw_opened;
    stats->ro_already_ready += cres.ro_already_ready;
    stats->tables_written += cres.tables_written;
    stats->checkpoint_ok += cres.checkpoint_ok;
    stats->checkpoint_busy += cres.checkpoint_busy;
    stats->busy_retries += cres.busy_retries;
    stats->symlinks_rejected += cres.symlink_rejected;
    stats->hardlinks_rejected += cres.hardlink_rejected;
    stats->drop_priv_ok += cres.drop_priv_ok;
    stats->drop_priv_failed += cres.drop_priv_failed;
    if (cand->is_el2) {
        stats->el2_drop_fail += cres.drop_priv_failed;
        stats->el2_postdrop_open_fail += cres.postdrop_open_failed;
        stats->el2_ro_fail += cres.ro_failed;
        if (cres.ro_opened && !cres.ro_failed && cres.tables_found == 0 && !cres.any_busy) {
            stats->el2_tbl0++;
        }
        if (cres.last_errno > 0) {
            record_el2_errno(stats, cres.last_errno);
        }
    }
    if (cres.drop_order[0] != '\0') {
        stats->last_drop_steps = cres.drop_steps;
        snprintf(stats->last_drop_order, sizeof(stats->last_drop_order), "%s", cres.drop_order);
    }

    if (cres.sqlite_load_failed) {
        if (out_fatal_rc != NULL && *out_fatal_rc == 0) {
            *out_fatal_rc = (cres.status_rc != 0) ? cres.status_rc : -ENOENT;
        }
        return 0;
    }
    return cres.seeded ? 1 : 0;
}

static int write_all_fd(int fd, const char *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) {
            continue;
        }
        return -1;
    }
    return 0;
}

static int file_content_equals(int dir_fd, const char *name,
                               const char *expected, size_t expected_len,
                               const struct stat *st,
                               const DijunLocSeedOps *ops,
                               uid_t cur_euid,
                               int *out_symlink_hit,
                               int *out_chown_failed)
{
    *out_symlink_hit = 0;
    *out_chown_failed = 0;
    if (st->st_size < 0 || (uint64_t)st->st_size != (uint64_t)expected_len) {
        return 0;
    }
    int fd = openat(dir_fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP) {
            *out_symlink_hit = 1;
        }
        return 0;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
        fst.st_dev != st->st_dev || fst.st_ino != st->st_ino ||
        fst.st_size < 0 || (uint64_t)fst.st_size != (uint64_t)expected_len) {
        close(fd);
        return 0;
    }
    char *buf = (char *)malloc(expected_len + 1U);
    if (buf == NULL) {
        close(fd);
        return 0;
    }
    size_t off = 0U;
    while (off < expected_len + 1U) {
        ssize_t r = read(fd, buf + off, (expected_len + 1U) - off);
        if (r > 0) {
            off += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    int eq = (off == expected_len && memcmp(buf, expected, expected_len) == 0) ? 1 : 0;
    free(buf);
    uid_t eff_uid = (ops->lstat_fn != NULL) ? st->st_uid : fst.st_uid;
    gid_t eff_gid = (ops->lstat_fn != NULL) ? st->st_gid : fst.st_gid;
    if (eq && fst.st_nlink == 1 && (cur_euid == 0U || ops->fchown_fn != NULL) &&
        (eff_uid != (uid_t)DIJUN_LOC_SEED_GPS_UID ||
         eff_gid != (gid_t)DIJUN_LOC_SEED_GPS_GID)) {
        int crc = (ops->fchown_fn != NULL)
                      ? ops->fchown_fn(fd, (uid_t)DIJUN_LOC_SEED_GPS_UID,
                                       (gid_t)DIJUN_LOC_SEED_GPS_GID)
                      : fchown(fd, (uid_t)DIJUN_LOC_SEED_GPS_UID,
                               (gid_t)DIJUN_LOC_SEED_GPS_GID);
        if (crc != 0) {
            *out_chown_failed = 1;
        }
    }
    close(fd);
    return eq;
}

static void maybe_seed_bt_wifi_conf_file(const DijunLocSeedOps *ops,
                                         const char *norm_sysroot,
                                         DijunLocSeedStats *stats)
{
    int sym_hit = 0;
    int pub_fd = open_rel_dir_nofollow(norm_sysroot, "/data/service/el2/public", O_PATH, &sym_hit);
    if (pub_fd < 0) {
        if (sym_hit) {
            stats->symlinks_rejected++;
        }
        return;
    }

    int created_dir = 0;
    if (mkdirat(pub_fd, "location", 0755) == 0) {
        created_dir = 1;
    } else if (errno != EEXIST) {
        close(pub_fd);
        return;
    }

    int loc_is_opath = 0;
    int loc_fd = openat(pub_fd, "location", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (loc_fd < 0 && errno == EACCES) {
        loc_fd = openat(pub_fd, "location", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        loc_is_opath = 1;
    }
    if (loc_fd < 0) {
        int lerr = errno;
        if (lerr == ELOOP) {
            stats->symlinks_rejected++;
        } else if (lerr == ENOTDIR) {
            struct stat lst;
            if (fstatat(pub_fd, "location", &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(lst.st_mode)) {
                stats->symlinks_rejected++;
            }
        }
        close(pub_fd);
        stats->conf_failed++;
        return;
    }

    uid_t cur_euid = (ops->geteuid_fn != NULL) ? ops->geteuid_fn() : geteuid();
    if (created_dir && (cur_euid == 0U || ops->fchown_fn != NULL)) {
        int drc = 0;
        if (ops->fchown_fn != NULL) {
            drc = ops->fchown_fn(loc_fd, (uid_t)DIJUN_LOC_SEED_GPS_UID,
                                 (gid_t)DIJUN_LOC_SEED_GPS_GID);
        } else if (!loc_is_opath) {
            drc = fchown(loc_fd, (uid_t)DIJUN_LOC_SEED_GPS_UID,
                         (gid_t)DIJUN_LOC_SEED_GPS_GID);
        } else {
            drc = fchownat(pub_fd, "location", (uid_t)DIJUN_LOC_SEED_GPS_UID,
                           (gid_t)DIJUN_LOC_SEED_GPS_GID, AT_SYMLINK_NOFOLLOW);
        }
        (void)drc;
    }
    close(pub_fd);

    static const char k_conf_name[] = "bt_wifi_white_list.conf";
    const char *payload = DIJUN_LOC_WHITELIST_JSON;
    const size_t len = sizeof(DIJUN_LOC_WHITELIST_JSON) - 1U;

    char full_conf[DIJ_PATH_CAP];
    int fn = snprintf(full_conf, sizeof(full_conf),
                      "%s/data/service/el2/public/location/%s",
                      norm_sysroot, k_conf_name);
    struct stat fst;
    int has_existing = 0;
    if (fn > 0 && (size_t)fn < sizeof(full_conf)) {
        has_existing = ((ops->lstat_fn != NULL)
                            ? ops->lstat_fn(full_conf, &fst)
                            : fstatat(loc_fd, k_conf_name, &fst, AT_SYMLINK_NOFOLLOW)) == 0;
    }
    if (has_existing) {
        if (S_ISLNK(fst.st_mode)) {
            stats->symlinks_rejected++;
            stats->conf_failed++;
            close(loc_fd);
            return;
        }
        if (!S_ISREG(fst.st_mode)) {
            stats->conf_failed++;
            close(loc_fd);
            return;
        }
        int content_sym = 0;
        int chown_fail = 0;
        if (file_content_equals(loc_fd, k_conf_name, payload, len, &fst,
                                ops, cur_euid, &content_sym, &chown_fail)) {
            if (chown_fail) {
                stats->conf_failed++;
            } else {
                stats->conf_skipped++;
            }
            close(loc_fd);
            return;
        }
        if (content_sym) {
            stats->symlinks_rejected++;
            stats->conf_failed++;
            close(loc_fd);
            return;
        }
    }

    char tmp_name[128];
    int fd = -1;
    uint64_t nonce = seed_monotonic_ns();
    for (unsigned seq = 0U; seq < 16U; ++seq) {
        int tn = snprintf(tmp_name, sizeof(tmp_name),
                          ".bt_wifi_wl.tmp.%d.%llu.%u",
                          (int)getpid(), (unsigned long long)(nonce & 0xFFFFFFFFULL), seq);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
            break;
        }
        fd = openat(loc_fd, tmp_name,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            break;
        }
    }
    if (fd < 0) {
        stats->conf_failed++;
        close(loc_fd);
        return;
    }

    int ok = (write_all_fd(fd, payload, len) == 0);
    if (ok && (cur_euid == 0U || ops->fchown_fn != NULL)) {
        int crc = (ops->fchown_fn != NULL)
                      ? ops->fchown_fn(fd, (uid_t)DIJUN_LOC_SEED_GPS_UID,
                                       (gid_t)DIJUN_LOC_SEED_GPS_GID)
                      : fchown(fd, (uid_t)DIJUN_LOC_SEED_GPS_UID,
                               (gid_t)DIJUN_LOC_SEED_GPS_GID);
        if (crc != 0) {
            ok = 0;
        }
    }
    if (ok) {
        (void)fsync(fd);
    }
    if (close(fd) != 0) {
        ok = 0;
    }

    if (ok && renameat(loc_fd, tmp_name, loc_fd, k_conf_name) == 0) {
        stats->conf_written++;
    } else {
        (void)unlinkat(loc_fd, tmp_name, 0);
        stats->conf_failed++;
    }
    close(loc_fd);
}

int dijun_loc_seed_scan_stats(const char *sysroot, int scan_el1, int scan_el2,
                              DijunLocSeedStats *out_stats)
{
    DijunLocSeedStats local_stats;
    memset(&local_stats, 0, sizeof(local_stats));

    char norm[260];
    int nrc = normalize_sysroot(sysroot, norm, sizeof(norm));
    if (nrc != 0) {
        if (out_stats != NULL) {
            *out_stats = local_stats;
        }
        return nrc;
    }

    pthread_mutex_lock(&g_seed_lock);
    DijunLocSeedOps ops;
    snapshot_ops_locked(&ops);

    maybe_seed_bt_wifi_conf_file(&ops, norm, &local_stats);

    struct dij_db_candidate *cands =
        (struct dij_db_candidate *)calloc(DIJ_MAX_CANDIDATES, sizeof(*cands));
    if (cands == NULL) {
        pthread_mutex_unlock(&g_seed_lock);
        if (out_stats != NULL) {
            *out_stats = local_stats;
        }
        return -ENOMEM;
    }
    int cand_cnt = 0;

    if (scan_el1) {
        for (size_t i = 0; i < sizeof(k_el1_rel_dirs) / sizeof(k_el1_rel_dirs[0]); ++i) {
            int sym_hit = 0;
            int dfd = open_rel_dir_nofollow(norm, k_el1_rel_dirs[i], O_RDONLY, &sym_hit);
            if (dfd >= 0) {
                collect_candidates_dirfd(&ops, norm, k_el1_rel_dirs[i], dfd,
                                         0, 0, cands, &cand_cnt, &local_stats);
            } else if (sym_hit) {
                local_stats.symlinks_rejected++;
            }
        }
    }
    if (scan_el2) {
        for (size_t i = 0; i < sizeof(k_el2_rel_dirs) / sizeof(k_el2_rel_dirs[0]); ++i) {
            int sym_hit = 0;
            int dfd = open_rel_dir_nofollow(norm, k_el2_rel_dirs[i], O_RDONLY, &sym_hit);
            if (dfd >= 0) {
                local_stats.el2_dirs_open++;
                collect_candidates_dirfd(&ops, norm, k_el2_rel_dirs[i], dfd,
                                         1, 0, cands, &cand_cnt, &local_stats);
            } else if (sym_hit) {
                local_stats.symlinks_rejected++;
                record_el2_errno(&local_stats, ELOOP);
            } else {
                record_el2_errno(&local_stats, -dfd);
            }
        }
        if (local_stats.el2_dirs_open > 0 && local_stats.el2_last_errno == ENOENT) {
            local_stats.el2_last_errno = 0;
        }
    }

    int fatal_rc = 0;
    for (int i = 0; i < cand_cnt; ++i) {
        int s = seed_candidate_via_fork(&ops, norm, &cands[i], &local_stats, &fatal_rc);
        if (s > 0) {
            if (cands[i].is_el2) {
                local_stats.el2_seeded++;
            } else {
                local_stats.el1_seeded++;
            }
        }
        if (fatal_rc != 0) {
            break;
        }
    }

    free(cands);
    pthread_mutex_unlock(&g_seed_lock);

    if (out_stats != NULL) {
        *out_stats = local_stats;
    }
    return fatal_rc;
}

int dijun_loc_seed_scan_ex(const char *sysroot, int scan_el1, int scan_el2,
                           int *out_el1_seeded, int *out_el2_seeded)
{
    DijunLocSeedStats st;
    int rc = dijun_loc_seed_scan_stats(sysroot, scan_el1, scan_el2, &st);
    if (out_el1_seeded != NULL) {
        *out_el1_seeded = st.el1_seeded;
    }
    if (out_el2_seeded != NULL) {
        *out_el2_seeded = st.el2_seeded;
    }
    return rc;
}

int dijun_loc_seed_scan_once(const char *sysroot, int *out_el1_seeded, int *out_el2_seeded)
{
    return dijun_loc_seed_scan_ex(sysroot, 1, 1, out_el1_seeded, out_el2_seeded);
}

static void write_single_seed_status_atomic(const char *status_file, int el1_cnt, int el2_cnt,
                                            int ticks, const DijunLocSeedStats *diag)
{
    if (status_file == NULL || status_file[0] == '\0' ||
        path_has_dotdot_component(status_file)) {
        return;
    }
    const char *slash = strrchr(status_file, '/');
    char dir_path[DIJ_PATH_CAP];
    const char *base_name = status_file;
    if (slash != NULL) {
        size_t dlen = (size_t)(slash - status_file);
        if (dlen == 0U) {
            snprintf(dir_path, sizeof(dir_path), "/");
        } else if (dlen < sizeof(dir_path)) {
            memcpy(dir_path, status_file, dlen);
            dir_path[dlen] = '\0';
        } else {
            return;
        }
        base_name = slash + 1;
    } else {
        snprintf(dir_path, sizeof(dir_path), ".");
    }
    if (!is_safe_entry_name(base_name)) {
        return;
    }

    int dfd = open(dir_path, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        return;
    }
    struct stat est;
    if (fstatat(dfd, base_name, &est, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(est.st_mode)) {
        close(dfd);
        return;
    }

    char tmp_name[192];
    int fd = -1;
    uint64_t nonce = seed_monotonic_ns();
    for (unsigned seq = 0U; seq < 16U; ++seq) {
        int tn = snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%d.%llu.%u",
                          base_name, (int)getpid(),
                          (unsigned long long)(nonce & 0xFFFFFFFFULL), seq);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
            break;
        }
        fd = openat(dfd, tmp_name,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd >= 0 || errno != EEXIST) {
            break;
        }
    }
    if (fd < 0) {
        close(dfd);
        return;
    }

    const char *st_word = (el2_cnt > 0) ? "DONE" : ((el1_cnt > 0) ? "EL1_READY" : "PENDING");
    DijunLocSeedStats zero_diag;
    const DijunLocSeedStats *d = diag;
    if (d == NULL) {
        memset(&zero_diag, 0, sizeof(zero_diag));
        d = &zero_diag;
    }
    char buf[512];
    int n = snprintf(buf, sizeof(buf),
                     "el1_seeded=%d el2_seeded=%d ticks=%d status=%s build=%s "
                     "el2_dirs_open=%d el2_cands=%d el2_name_skipped=%d el2_drop_fail=%d "
                     "el2_postdrop_open_fail=%d el2_ro_fail=%d el2_tbl0=%d el2_last_errno=%d\n",
                     el1_cnt, el2_cnt, ticks, st_word, DIJUN_LOC_SEED_BUILD_ID,
                     d->el2_dirs_open, d->el2_cands, d->el2_name_skipped, d->el2_drop_fail,
                     d->el2_postdrop_open_fail, d->el2_ro_fail, d->el2_tbl0, d->el2_last_errno);
    int ok = (n > 0 && (size_t)n < sizeof(buf) && write_all_fd(fd, buf, (size_t)n) == 0);
    if (close(fd) != 0) {
        ok = 0;
    }
    if (!ok || renameat(dfd, tmp_name, dfd, base_name) != 0) {
        (void)unlinkat(dfd, tmp_name, 0);
    }
    close(dfd);
}

void dijun_loc_write_seed_status_ex(const char *status_file, int el1_cnt, int el2_cnt,
                                    int ticks, const DijunLocSeedStats *diag)
{
    write_single_seed_status_atomic(status_file, el1_cnt, el2_cnt, ticks, diag);

    /* R2 Track 3: Mirror default /data/vendor/gnss/el2_rdb_seed.status to
     * /data/vendor/dijun/el2_rdb_seed.status when the target dir exists and is not a symlink. */
    static const char kGnssSuffix[] = "/vendor/gnss/el2_rdb_seed.status";
    const size_t suf_len = sizeof(kGnssSuffix) - 1U;
    if (status_file != NULL && !path_has_dotdot_component(status_file)) {
        size_t slen = strlen(status_file);
        if (slen >= suf_len && strcmp(status_file + slen - suf_len, kGnssSuffix) == 0) {
            size_t plen = slen - suf_len;
            char mirror_path[DIJ_PATH_CAP];
            int mn = snprintf(mirror_path, sizeof(mirror_path),
                              "%.*s/vendor/dijun/el2_rdb_seed.status",
                              (int)plen, status_file);
            if (mn > 0 && (size_t)mn < sizeof(mirror_path)) {
                write_single_seed_status_atomic(mirror_path, el1_cnt, el2_cnt, ticks, diag);
            }
        }
    }
}

void dijun_loc_write_seed_status(const char *status_file, int el1_cnt, int el2_cnt, int ticks)
{
    dijun_loc_write_seed_status_ex(status_file, el1_cnt, el2_cnt, ticks, NULL);
}

static int seed_el2_diag_equal(const DijunLocSeedStats *a, const DijunLocSeedStats *b)
{
    return (a->el2_dirs_open == b->el2_dirs_open &&
            a->el2_cands == b->el2_cands &&
            a->el2_name_skipped == b->el2_name_skipped &&
            a->el2_drop_fail == b->el2_drop_fail &&
            a->el2_postdrop_open_fail == b->el2_postdrop_open_fail &&
            a->el2_ro_fail == b->el2_ro_fail &&
            a->el2_tbl0 == b->el2_tbl0 &&
            a->el2_last_errno == b->el2_last_errno)
               ? 1
               : 0;
}

int dijun_loc_seed_watch_loop(const char *sysroot, int max_wait_sec, int poll_ms,
                              const char *status_file)
{
    if (poll_ms < 20) {
        poll_ms = 20;
    }
    if (poll_ms > 60000) {
        poll_ms = 60000;
    }
    if (max_wait_sec < 0) {
        max_wait_sec = 0;
    }
    if (max_wait_sec > 3600) {
        max_wait_sec = 3600;
    }

    DijunLocSeedOps watch_ops;
    pthread_mutex_lock(&g_seed_lock);
    snapshot_ops_locked(&watch_ops);
    pthread_mutex_unlock(&g_seed_lock);

    const uint64_t start_ms = seed_monotonic_ms();
    uint64_t deadline_ms = start_ms + (uint64_t)max_wait_sec * 1000ULL;
    int grace_extended = 0;
    int total_el1 = 0;
    int total_el2 = 0;
    int last_written_el1 = -1;
    int has_written_diag = 0;
    int ticks = 0;
    DijunLocSeedStats last_diag;
    DijunLocSeedStats last_written_diag;
    memset(&last_diag, 0, sizeof(last_diag));
    memset(&last_written_diag, 0, sizeof(last_written_diag));

    for (;;) {
        int do_el1 = (ticks == 0) ||
                     (total_el1 == 0 && dijun_loc_el1_has_candidate_db(sysroot));
        int do_el2 = (ticks == 0) || dijun_loc_el2_has_candidate_db(sysroot);

        if (do_el1 || do_el2) {
            DijunLocSeedStats cur_st;
            int rc = dijun_loc_seed_scan_stats(sysroot, do_el1, do_el2, &cur_st);
            if (do_el2) {
                last_diag = cur_st;
            }
            if (rc != 0) {
                dijun_loc_write_seed_status_ex(status_file, total_el1, total_el2, ticks, &last_diag);
                return rc;
            }
            if (cur_st.el1_seeded > total_el1) {
                total_el1 = cur_st.el1_seeded;
            }
            if (cur_st.el2_seeded > total_el2) {
                total_el2 = cur_st.el2_seeded;
            }
        }
        ++ticks;

        if (total_el2 > 0) {
            /* Final check if el1 appeared concurrently on the same tick. */
            if (total_el1 == 0 && !do_el1 && dijun_loc_el1_has_candidate_db(sysroot)) {
                int ec1 = 0, ec2 = 0;
                if (dijun_loc_seed_scan_ex(sysroot, 1, 0, &ec1, &ec2) == 0 && ec1 > total_el1) {
                    total_el1 = ec1;
                }
            }
            dijun_loc_write_seed_status_ex(status_file, total_el1, total_el2, ticks, &last_diag);
            return 0;
        }

        /* Write status immediately after tick 1, when el1_seeded increases, or whenever
         * EL2 diagnostic counters change during the watch window (avoiding stale tick=1 snapshots). */
        if (ticks == 1 || total_el1 != last_written_el1 ||
            !has_written_diag || !seed_el2_diag_equal(&last_diag, &last_written_diag)) {
            dijun_loc_write_seed_status_ex(status_file, total_el1, total_el2, ticks, &last_diag);
            last_written_el1 = total_el1;
            last_written_diag = last_diag;
            has_written_diag = 1;
        }

#ifndef DIJUN_LOC_EL2_SEED_NO_MAIN
        if (g_stop_watch) {
            dijun_loc_write_seed_status_ex(status_file, total_el1, total_el2, ticks, &last_diag);
            return 0;
        }
#endif
        uint64_t now_ms = seed_monotonic_ms();
        if (now_ms >= deadline_ms) {
            /* Final lightweight EL2 check (covers delayed /data/service/el2/public conf and
             * updates el2_dirs_open / el2_name_skipped with zero DB opens if no candidate matches). */
            if (!do_el2) {
                DijunLocSeedStats end_st;
                if (dijun_loc_seed_scan_stats(sysroot, 0, 1, &end_st) == 0) {
                    last_diag = end_st;
                    if (end_st.el2_seeded > total_el2) {
                        total_el2 = end_st.el2_seeded;
                    }
                }
            }
            if (total_el2 == 0 && !grace_extended && last_diag.el2_dirs_open > 0) {
                uint64_t grace_ms = 0ULL;
                if (watch_ops.watch_grace_ms > 0) {
                    grace_ms = (uint64_t)watch_ops.watch_grace_ms;
                } else if (max_wait_sec >= 10) {
                    grace_ms = 30000ULL;
                }
                if (grace_ms > 0ULL) {
                    /* One bounded grace extension when EL2 dir unlocked near deadline
                     * and settingsdata.db is still being materialized by data_share. */
                    grace_extended = 1;
                    deadline_ms = now_ms + grace_ms;
                    dijun_loc_write_seed_status_ex(status_file, total_el1, total_el2, ticks, &last_diag);
                    last_written_diag = last_diag;
                    has_written_diag = 1;
                    uint64_t grem = deadline_ms - now_ms;
                    int gnap = (grem < (uint64_t)poll_ms) ? (int)grem : poll_ms;
                    sleep_ms_intr(gnap);
                    continue;
                }
            }
            dijun_loc_write_seed_status_ex(status_file, total_el1, total_el2, ticks, &last_diag);
            return 0;
        }
        uint64_t rem = deadline_ms - now_ms;
        int nap = (rem < (uint64_t)poll_ms) ? (int)rem : poll_ms;
        sleep_ms_intr(nap);
    }
}

#ifndef DIJUN_LOC_EL2_SEED_NO_MAIN
static int parse_bounded_int(const char *s, int min_v, int max_v, int *out)
{
    if (s == NULL || s[0] == '\0' || out == NULL) {
        return -1;
    }
    errno = 0;
    char *endp = NULL;
    long v = strtol(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0' || v < (long)min_v || v > (long)max_v) {
        return -1;
    }
    *out = (int)v;
    return 0;
}

int main(int argc, char **argv, char **envp)
{
    (void)envp;
    const char *sysroot = getenv("DIJUN_T5_SYSROOT");
    const char *status_file = "/data/vendor/gnss/el2_rdb_seed.status";
    int watch_sec = 0;
    int poll_ms = 2000;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_loc_el2_seed %s\n", DIJUN_LOC_SEED_BUILD_ID);
            return 0;
        } else if (strcmp(argv[i], "--seed-once") == 0) {
            watch_sec = 0;
        } else if (strcmp(argv[i], "--watch-sec") == 0 && i + 1 < argc) {
            if (parse_bounded_int(argv[++i], 0, 3600, &watch_sec) != 0) {
                return 2;
            }
        } else if (strcmp(argv[i], "--poll-ms") == 0 && i + 1 < argc) {
            if (parse_bounded_int(argv[++i], 20, 60000, &poll_ms) != 0) {
                return 2;
            }
        } else if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
            sysroot = argv[++i];
        } else if (strcmp(argv[i], "--status-file") == 0 && i + 1 < argc) {
            status_file = argv[++i];
        } else {
            return 2;
        }
    }

    /* Normalize umask (zero chmod/fchmod!) so mkdirat(0755) and openat(0640)
     * preserve gps(1021) group read even when launched under strict umask 0077. */
    (void)umask(0022);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = SIG_IGN;
    (void)sigaction(SIGPIPE, &sa, NULL);
    sa.sa_handler = SIG_DFL;
    (void)sigaction(SIGCHLD, &sa, NULL);
    sa.sa_handler = on_watch_signal;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    if (sysroot != NULL && sysroot[0] != '\0' &&
        strcmp(status_file, "/data/vendor/gnss/el2_rdb_seed.status") == 0) {
        static char custom_status[DIJ_PATH_CAP];
        int n = snprintf(custom_status, sizeof(custom_status),
                         "%s/data/vendor/gnss/el2_rdb_seed.status", sysroot);
        if (n <= 0 || (size_t)n >= sizeof(custom_status)) {
            return 2;
        }
        status_file = custom_status;
    }

    int rc = dijun_loc_seed_watch_loop(sysroot, watch_sec, poll_ms, status_file);
    return (rc == 0) ? 0 : 1;
}
#endif
