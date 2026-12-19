/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_r3_onemirror_and_data_seed.c - R3 Fix L host verification suite.
 * Covers:
 *   - T1: init.dijun.connectivity.cfg trigger & watch-sec=180 contract
 *   - T2: dijun_onemirror_aod_seed immediate seeding, 'true'->'0', idempotency,
 *         sentinel protection, dry-run, corrupt sentinel self-heal, restore, status & kmsg
 *   - T3: dijun_onemirror_aod_seed delayed async DB creation, SECURE_0 -> SECURE_100
 *         same-DB table evolution, timeout_no_db (no fake sentinel), timeout_user100_pending,
 *         symlink rejection, stop_flag, poll_ms=0 guard
 *   - T4: dijun_data_seed strict line-by-line KV parser (zero raw strstr comment/prefix bugs),
 *         UTF-8 BOM, spaces around '=', unattended_mode comment/boundary, JSON nlp_config
 *   - T5: dijun_data_seed idempotent /data/service/el1/public/themes seeder (absent sys_prod,
 *         clean seed + 02770 sgid share, a/b flag idempotency, power-cut resume, mode non-widening,
 *         future sys_prod symlink deferral, symlink attack rejection, optional real Icon_00 replay)
 *   - T6: 4-thread concurrent TSan stress test (data_seed parsers + theme seed + dij_aod_run)
 *   - T7: Strict fd_delta == 0 invariant across all tests
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_ONEMIRROR_AOD_NO_MAIN 1
#include "../src/init_sh/dijun_onemirror_aod_seed.c"

struct t8_fchown_entry {
    dev_t dev;
    ino_t ino;
    uid_t uid;
    gid_t gid;
};

static bool g_t8_fchown_capture = false;
static struct t8_fchown_entry g_t8_fchown_log[32];
static size_t g_t8_fchown_count = 0u;

static int t8_hook_fchown(int fd, uid_t owner, gid_t group)
{
    if (!g_t8_fchown_capture) {
        return fchown(fd, owner, group);
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && g_t8_fchown_count < (sizeof(g_t8_fchown_log) / sizeof(g_t8_fchown_log[0]))) {
        g_t8_fchown_log[g_t8_fchown_count].dev = st.st_dev;
        g_t8_fchown_log[g_t8_fchown_count].ino = st.st_ino;
        g_t8_fchown_log[g_t8_fchown_count].uid = owner;
        g_t8_fchown_log[g_t8_fchown_count].gid = group;
        g_t8_fchown_count++;
    }
    return 0;
}

#define fchown(fd, u, g) t8_hook_fchown((fd), (u), (g))
#define DIJUN_DATA_SEED_UNIT_TEST 1
#include "../src/dijun_data_seed.c"
#undef fchown

static int g_pass = 0;
static int g_fail = 0;

#define CHK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } else { \
        g_pass++; \
    } \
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

static void rm_tree(const char *path)
{
    DIR *d = opendir(path);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[2048];
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_tree(child);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
}

static int write_text_file(const char *path, const char *txt)
{
    ensure_parent(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -errno;
    size_t len = strlen(txt);
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, txt + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -errno;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int count_lines(const char *s)
{
    int cnt = 0;
    for (const char *p = s; p && *p; p++) {
        if (*p == '\n') cnt++;
    }
    return cnt;
}

static int sql_exec_path(struct dij_sql_vtable *vt, const char *db_path, const char *sql)
{
    ensure_parent(db_path);
    dij_sqlite3 *db = NULL;
    int flags = DIJ_SQLITE_OPEN_RW | 0x00000004; /* SQLITE_OPEN_CREATE */
    if (vt->open_v2(db_path, &db, flags, NULL) != DIJ_SQLITE_OK || !db) {
        if (db) vt->close_db(db);
        return -1;
    }
    vt->busy_timeout(db, 3000);
    char *errmsg = NULL;
    int rc = vt->exec_sql(db, sql, NULL, NULL, &errmsg);
    if (errmsg) vt->free_mem(errmsg);
    vt->close_db(db);
    return (rc == DIJ_SQLITE_OK) ? 0 : -1;
}

static int sql_query_str(struct dij_sql_vtable *vt, const char *db_path, const char *sql,
                         char *out, size_t cap)
{
    out[0] = '\0';
    dij_sqlite3 *db = NULL;
    if (vt->open_v2(db_path, &db, DIJ_SQLITE_OPEN_RO, NULL) != DIJ_SQLITE_OK || !db) {
        if (db) vt->close_db(db);
        return -1;
    }
    dij_sqlite3_stmt *stmt = NULL;
    int rc = vt->prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != DIJ_SQLITE_OK || !stmt) {
        vt->close_db(db);
        return -1;
    }
    int found = 0;
    if (vt->step(stmt) == DIJ_SQLITE_ROW) {
        const unsigned char *txt = vt->column_text(stmt, 0);
        if (txt) {
            snprintf(out, cap, "%s", (const char *)txt);
            found = 1;
        }
    }
    vt->finalize(stmt);
    vt->close_db(db);
    return found ? 0 : -1;
}

static int (*g_r3_real_prepare_v2)(dij_sqlite3 *, const char *, int,
                                   dij_sqlite3_stmt **, const char **) = NULL;

static int r3_fail_count_prepare_v2(dij_sqlite3 *db, const char *sql, int nbyte,
                                    dij_sqlite3_stmt **stmt, const char **tail)
{
    if (sql != NULL && strstr(sql, "SELECT COUNT(*)") != NULL) {
        if (stmt != NULL) *stmt = NULL;
        return 1; /* SQLITE_ERROR */
    }
    return g_r3_real_prepare_v2(db, sql, nbyte, stmt, tail);
}

static int file_exists(const char *path)
{
    struct stat st;
    return (lstat(path, &st) == 0) ? 1 : 0;
}

static void sleep_ms_simple(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

static int copy_dir_recursive_host(const char *src, const char *dst)
{
    if (mkdir_p_safe(dst, 0755) != 0) return -1;
    DIR *d = opendir(src);
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sp[2048], dp[2048];
        if (snprintf(sp, sizeof(sp), "%s/%s", src, de->d_name) >= (int)sizeof(sp) ||
            snprintf(dp, sizeof(dp), "%s/%s", dst, de->d_name) >= (int)sizeof(dp)) {
            closedir(d);
            return -1;
        }
        struct stat st;
        if (lstat(sp, &st) != 0) {
            closedir(d);
            return -1;
        }
        if (S_ISDIR(st.st_mode)) {
            if (copy_dir_recursive_host(sp, dp) != 0) {
                closedir(d);
                return -1;
            }
        } else if (S_ISREG(st.st_mode)) {
            if (copy_file_preserve_inode(sp, dp, 0644) != 0) {
                closedir(d);
                return -1;
            }
        }
    }
    closedir(d);
    return 0;
}

static void count_files_and_bytes(const char *dir, unsigned *files, size_t *bytes)
{
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char p[2048];
        if (snprintf(p, sizeof(p), "%s/%s", dir, de->d_name) >= (int)sizeof(p)) continue;
        struct stat st;
        if (lstat(p, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            count_files_and_bytes(p, files, bytes);
        } else if (S_ISREG(st.st_mode)) {
            (*files)++;
            *bytes += (size_t)st.st_size;
        }
    }
    closedir(d);
}

/* ---------- T1: init.dijun.connectivity.cfg ---------- */
static void test_t1_connectivity_cfg(const char *cfg_path)
{
    char buf[32768];
    ssize_t n = slurp_bounded(cfg_path, buf, sizeof(buf));
    CHK(n > 1000, "T1 read init.dijun.connectivity.cfg");
    if (n <= 0) return;

    const char *events[] = {
        "\"name\": \"param:bootevent.account.ready=true\"",
        "\"name\": \"param:bootevent.boot.completed=true\"",
        "\"name\": \"param:bootevent.user.unlocked=true\"",
        "\"name\": \"param:persist.dijun.unattended_mode=1\"",
        "\"name\": \"param:bootevent.boot.completed=true && param:persist.dijun.unattended_mode=1\"",
    };
    for (size_t i = 0; i < 5; i++) {
        const char *pos = strstr(buf, events[i]);
        CHK(pos != NULL, "T1 job event exists");
        if (!pos) continue;
        const char *end = strchr(pos, '}');
        CHK(end != NULL, "T1 job block closed");
        if (!end) continue;
        size_t blen = (size_t)(end - pos);
        char block[1024];
        if (blen >= sizeof(block)) blen = sizeof(block) - 1;
        memcpy(block, pos, blen);
        block[blen] = '\0';
        CHK(strstr(block, "\"start dijun_onemirror_aod_seed\"") != NULL,
            "T1 job triggers start dijun_onemirror_aod_seed");
        if (i < 3) {
            CHK(strstr(block, "\"start dijun_loc_el2_seed\"") != NULL,
                "T1 boot job retains start dijun_loc_el2_seed");
        }
    }

    const char *svc = strstr(buf, "\"name\": \"dijun_onemirror_aod_seed\"");
    CHK(svc != NULL, "T1 dijun_onemirror_aod_seed service present");
    if (svc) {
        CHK(strstr(svc, "\"--watch-sec\"") != NULL && strstr(svc, "\"180\"") != NULL,
            "T1 watch-sec upgraded to 180");
        CHK(strstr(svc, "\"secon\": \"u:r:dijun_gnss_bridge:s0\"") != NULL,
            "T1 secon aligned to u:r:dijun_gnss_bridge:s0 for .130 appdat access");
        CHK(strstr(svc, "\"SETUID\"") != NULL && strstr(svc, "\"SETGID\"") != NULL &&
            strstr(svc, "\"DAC_OVERRIDE\"") != NULL && strstr(svc, "\"DAC_READ_SEARCH\"") != NULL,
            "T1 dijun_onemirror_aod_seed carries privilege-drop caps");
        CHK(strstr(svc, "\"once\": 1") != NULL && strstr(svc, "\"disabled\": 1") != NULL,
            "T1 once=1 disabled=1 preserved");
    }
    CHK(strstr(buf, "start nfc_service") == NULL, "T1 zero start nfc_service regression");
    CHK(strstr(buf, "bm install") == NULL, "T1 zero redundant bm install -s");
}

/* ---------- T2: immediate seeding, idempotency, dry-run, heal, restore ---------- */
static void test_t2_onemirror_immediate(const char *wd, struct dij_sql_vtable *vt)
{
    char dr[512], db1[640], db2[640], stp[640], kmp[640], sen[640];
    char val[512], sbuf[2048], kbuf[2048];
    snprintf(dr, sizeof(dr), "%s/t2/data", wd);
    snprintf(db1, sizeof(db1), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr);
    snprintf(db2, sizeof(db2), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata_slave.db", dr);
    snprintf(stp, sizeof(stp), "%s/vendor/dijun/onemirror_aod_seed.status", dr);
    snprintf(kmp, sizeof(kmp), "%s/vendor/dijun/test_kmsg.log", dr);
    snprintf(sen, sizeof(sen), "%s/vendor/dijun/.onemirror_aod_seeded_v1", dr);

    CHK(sql_exec_path(vt, db1,
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES "
        "('aod_switch', 'true'),"
        "('settings.sceneboard.aod_state', '{\"displayMode\":0,\"switch\":1,\"startHour\":7,\"startMinute\":0,\"endHour\":23,\"endMinute\":0,\"displayScreen\":0,\"aodOperate\":0}');") == 0,
        "T2 create settingsdata.db (fresh stock Kirin default)");
    CHK(sql_exec_path(vt, db2,
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES "
        "('aod_switch', 'TRUE'),"
        "('settings.sceneboard.aod_state', '{\"switch\":true,\"aodOperate\":0}');") == 0,
        "T2 create settingsdata_slave.db (fresh stock Kirin default)");

    /* 1. dry-run must not write status, sentinel, or mutate DB */
    struct dij_aod_opts opts;
    struct dij_aod_stats st;
    memset(&opts, 0, sizeof(opts));
    memset(&st, 0, sizeof(st));
    opts.dry_run = 1;
    opts.poll_ms = 100;
    snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
    CHK(dij_aod_run(&opts, &st, NULL) == 0, "T2 dry-run rc=0");
    CHK(!file_exists(sen) && !file_exists(stp), "T2 dry-run writes neither sentinel nor status");
    CHK(st.status_written == 0 && st.kmsg_lines == 0, "T2 dry-run skips status and default kmsg");
    CHK(sql_query_str(vt, db1, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                      val, sizeof(val)) == 0 && strcmp(val, "true") == 0,
        "T2 dry-run leaves aod_switch='true'");

    /* 2. real apply with --status-file and --kmsg-path */
    memset(&st, 0, sizeof(st));
    opts.dry_run = 0;
    opts.watch_sec = 2;
    snprintf(opts.kmsg_path, sizeof(opts.kmsg_path), "%s", kmp);
    CHK(dij_aod_run(&opts, &st, NULL) == 0, "T2 apply rc=0");
    CHK(st.ticks == 1 && st.dbs_seen == 2 && st.tables_seeded == 2 && st.rows_updated == 4,
        "T2 apply fast-exit on tick 1 across 2 DBs");
    CHK(st.non_zero_secure_seen == 1 && st.status_written == 1 && st.kmsg_lines == 2,
        "T2 apply stats nz=1 status_written=1 kmsg=2");
    CHK(sql_query_str(vt, db1, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                      val, sizeof(val)) == 0 && strcmp(val, "0") == 0,
        "T2 db1 aod_switch 'true' -> '0'");
    CHK(sql_query_str(vt, db1, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='settings.sceneboard.aod_state';",
                      val, sizeof(val)) == 0 &&
        strstr(val, "\"switch\":0") != NULL &&
        strstr(val, "\"displayMode\":0") != NULL &&
        strstr(val, "\"startHour\":7") != NULL,
        "T2 db1 JSON switch=0 preserves sibling fields");
    {
        /* Verify dij_aod_rewrite_state_switch_zero directly preserves custom sibling fields & whitespace */
        char rw_out[256];
        dij_aod_rewrite_state_switch_zero("{\"displayMode\":2,\"switch\" : 1,\"startHour\":8}", rw_out, sizeof(rw_out));
        CHK(strstr(rw_out, "\"switch\":0") != NULL &&
            strstr(rw_out, "\"displayMode\":2") != NULL &&
            strstr(rw_out, "\"startHour\":8") != NULL,
            "T2 dij_aod_rewrite_state_switch_zero preserves custom displayMode=2 & startHour=8");
    }
    CHK(sql_query_str(vt, db2, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                      val, sizeof(val)) == 0 && strcmp(val, "0") == 0,
        "T2 db2 aod_switch '1' -> '0'");
    CHK(file_exists(sen), "T2 sentinel created");
    CHK(slurp_bounded(stp, sbuf, sizeof(sbuf)) > 0 &&
        strstr(sbuf, "status=seeded\n") != NULL &&
        strstr(sbuf, "rc=0\n") != NULL &&
        strstr(sbuf, "dbs_seen=2\n") != NULL &&
        strstr(sbuf, "non_zero_secure_seen=1\n") != NULL &&
        strstr(sbuf, "hw_1hz_gram_aod_intact=1\n") != NULL,
        "T2 status file records seeded fields");
    struct stat st_mode;
    CHK(lstat(stp, &st_mode) == 0 && (st_mode.st_mode & 0777) == 0644,
        "T2 status file mode 0644");
    CHK(slurp_bounded(kmp, kbuf, sizeof(kbuf)) > 0 &&
        count_lines(kbuf) == 2 &&
        strstr(kbuf, "event=start") != NULL &&
        strstr(kbuf, "event=done status=seeded") != NULL,
        "T2 kmsg emitted 2 bounded lines");

    /* 3. Simulate user later re-enabling aod_switch='1' -> sentinel MUST protect user override */
    CHK(sql_exec_path(vt, db1,
        "UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='1' WHERE KEYWORD='aod_switch';") == 0,
        "T2 simulate user re-enable");
    (void)unlink(kmp);
    memset(&st, 0, sizeof(st));
    CHK(dij_aod_run(&opts, &st, NULL) == 0, "T2 second apply rc=0");
    CHK(st.tables_skipped_sentinel == 2 && st.rows_updated == 0 && st.tables_seeded == 0,
        "T2 second apply skipped both tables via sentinel");
    CHK(slurp_bounded(stp, sbuf, sizeof(sbuf)) > 0 &&
        strstr(sbuf, "status=already_seeded\n") != NULL,
        "T2 second apply status=already_seeded");
    CHK(sql_query_str(vt, db1, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                      val, sizeof(val)) == 0 && strcmp(val, "1") == 0,
        "T2 user re-enabled aod_switch preserved");

    /* 4. Corrupt sentinel self-heal (R4P10-r2 P1-06: MUST preserve user re-enabled db1 aod_switch='1'!) */
    CHK(write_text_file(sen, "GARBAGE_NO_HEADER\n../../bad\n") == 0, "T2 corrupt sentinel");
    memset(&st, 0, sizeof(st));
    opts.watch_sec = 0;
    CHK(dij_aod_run(&opts, &st, NULL) == 0, "T2 heal corrupt sentinel rc=0");
    CHK(st.sentinel_healed >= 1 && st.tables_preserved_user_on == 1 && st.tables_seeded == 1 && st.rows_updated == 0,
        "T2 sentinel healed, preserved user-enabled db1 and re-seeded db2");
    CHK(sql_query_str(vt, db1, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                      val, sizeof(val)) == 0 && strcmp(val, "1") == 0,
        "T2 corrupt sentinel heal did not clobber user re-enabled aod_switch='1'");

    /* 5. Restore roundtrip */
    memset(&st, 0, sizeof(st));
    opts.restore_mode = 1;
    CHK(dij_aod_run(&opts, &st, NULL) == 0 && st.restored_rows == 4, "T2 restore 4 rows");
    CHK(slurp_bounded(stp, sbuf, sizeof(sbuf)) > 0 &&
        strstr(sbuf, "status=restore_ok\n") != NULL,
        "T2 restore status=restore_ok");
    CHK(sql_query_str(vt, db1, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                      val, sizeof(val)) == 0 && strcmp(val, "true") == 0,
        "T2 db1 restored to 'true'");
}

/* ---------- T3: delayed async DB creation & SECURE_0 -> SECURE_100 evolution ---------- */
struct delayed_sql_arg {
    struct dij_sql_vtable *vt;
    char db_path[640];
    const char *sql;
    int delay_ms;
    int rc;
};

static void *delayed_sql_thread(void *arg)
{
    struct delayed_sql_arg *a = (struct delayed_sql_arg *)arg;
    sleep_ms_simple(a->delay_ms);
    a->rc = sql_exec_path(a->vt, a->db_path, a->sql);
    return NULL;
}

struct wal_hold_arg {
    struct dij_sql_vtable *vt;
    char db_path[640];
    int hold_ms;
    int locked;
    int rc;
    pthread_mutex_t mu;
    pthread_cond_t cv;
};

static void *wal_hold_thread(void *arg)
{
    struct wal_hold_arg *a = (struct wal_hold_arg *)arg;
    dij_sqlite3 *db = NULL;
    if (a->vt->open_v2(a->db_path, &db, DIJ_SQLITE_OPEN_RW, NULL) == DIJ_SQLITE_OK && db) {
        char *em = NULL;
        if (a->vt->exec_sql(db, "BEGIN IMMEDIATE; INSERT INTO WAL_LOCK_TEST VALUES ('wal_other','1');",
                            NULL, NULL, &em) == DIJ_SQLITE_OK) {
            pthread_mutex_lock(&a->mu);
            a->locked = 1;
            pthread_cond_signal(&a->cv);
            pthread_mutex_unlock(&a->mu);
            sleep_ms_simple(a->hold_ms);
            a->rc = (a->vt->exec_sql(db, "COMMIT;", NULL, NULL, &em) == DIJ_SQLITE_OK) ? 0 : -1;
        }
        if (em) a->vt->free_mem(em);
        a->vt->close_db(db);
    }
    pthread_mutex_lock(&a->mu);
    if (!a->locked) {
        a->locked = -1;
        pthread_cond_signal(&a->cv);
    }
    pthread_mutex_unlock(&a->mu);
    return NULL;
}

static void test_t3_onemirror_delayed_and_edges(const char *wd, struct dij_sql_vtable *vt)
{
    char val[256], sbuf[2048], kbuf[2048];

    /* 3a: Delayed DB creation during OOBE */
    {
        char dr[512], db[640], stp[640], kmp[640], sen[640];
        snprintf(dr, sizeof(dr), "%s/t3a/data", wd);
        snprintf(db, sizeof(db), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr);
        snprintf(stp, sizeof(stp), "%s/vendor/dijun/onemirror_aod_seed.status", dr);
        snprintf(kmp, sizeof(kmp), "%s/vendor/dijun/kmsg.log", dr);
        snprintf(sen, sizeof(sen), "%s/vendor/dijun/.onemirror_aod_seeded_v1", dr);
        mkdir_p_safe(dr, 0755);

        struct delayed_sql_arg da;
        memset(&da, 0, sizeof(da));
        da.vt = vt;
        snprintf(da.db_path, sizeof(da.db_path), "%s", db);
        da.sql = "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
                 "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('aod_switch', 'true');";
        da.delay_ms = 220;
        da.rc = -1;
        pthread_t th;
        CHK(pthread_create(&th, NULL, delayed_sql_thread, &da) == 0, "T3a spawn delayed creator");

        struct dij_aod_opts opts;
        struct dij_aod_stats st;
        memset(&opts, 0, sizeof(opts));
        memset(&st, 0, sizeof(st));
        opts.watch_sec = 4;
        opts.poll_ms = 100;
        snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
        snprintf(opts.kmsg_path, sizeof(opts.kmsg_path), "%s", kmp);
        int rc = dij_aod_run(&opts, &st, NULL);
        pthread_join(th, NULL);

        CHK(da.rc == 0 && rc == 0, "T3a delayed DB creation & seed ok");
        CHK(st.ticks >= 2 && st.tables_seeded == 1 && st.rows_updated == 2,
            "T3a waited across >=2 ticks and seeded 2 rows");
        CHK(file_exists(sen), "T3a sentinel written once DB ready");
        CHK(sql_query_str(vt, db, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                          val, sizeof(val)) == 0 && strcmp(val, "0") == 0,
            "T3a delayed DB aod_switch='0'");
        CHK(slurp_bounded(stp, sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "status=seeded\n") != NULL,
            "T3a final status=seeded");
        CHK(slurp_bounded(kmp, kbuf, sizeof(kbuf)) > 0 &&
            count_lines(kbuf) == 3 &&
            strstr(kbuf, "event=waiting status=waiting_db") != NULL &&
            strstr(kbuf, "event=done status=seeded") != NULL,
            "T3a kmsg capped at 3 lines (start/waiting_db/done)");
    }

    /* 3b: Same-DB table evolution USER_SETTINGSDATA_SECURE_0 -> USER_SETTINGSDATA_SECURE_100 */
    {
        char dr[512], db[640], stp[640], kmp[640];
        snprintf(dr, sizeof(dr), "%s/t3b/data", wd);
        snprintf(db, sizeof(db), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr);
        snprintf(stp, sizeof(stp), "%s/vendor/dijun/onemirror_aod_seed.status", dr);
        snprintf(kmp, sizeof(kmp), "%s/vendor/dijun/kmsg.log", dr);
        CHK(sql_exec_path(vt, db,
            "CREATE TABLE USER_SETTINGSDATA_SECURE_0 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "INSERT INTO USER_SETTINGSDATA_SECURE_0 VALUES ('aod_switch', 'true');") == 0,
            "T3b create initial SECURE_0 only DB");

        struct delayed_sql_arg da;
        memset(&da, 0, sizeof(da));
        da.vt = vt;
        snprintf(da.db_path, sizeof(da.db_path), "%s", db);
        da.sql = "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
                 "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('aod_switch', 'true');";
        da.delay_ms = 240;
        da.rc = -1;
        pthread_t th;
        CHK(pthread_create(&th, NULL, delayed_sql_thread, &da) == 0, "T3b spawn SECURE_100 creator");

        struct dij_aod_opts opts;
        struct dij_aod_stats st;
        memset(&opts, 0, sizeof(opts));
        memset(&st, 0, sizeof(st));
        opts.watch_sec = 4;
        opts.poll_ms = 100;
        snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
        snprintf(opts.kmsg_path, sizeof(opts.kmsg_path), "%s", kmp);
        int rc = dij_aod_run(&opts, &st, NULL);
        pthread_join(th, NULL);

        CHK(da.rc == 0 && rc == 0, "T3b SECURE_0->SECURE_100 evolution rc=0");
        CHK(st.ticks >= 2 && st.tables_seeded == 2 && st.tables_skipped_sentinel == 0 &&
            st.non_zero_secure_seen == 1,
            "T3b waited for SECURE_100 in same DB without premature done_dbs caching or skip inflation");
        CHK(sql_query_str(vt, db, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_0 WHERE KEYWORD='aod_switch';",
                          val, sizeof(val)) == 0 && strcmp(val, "0") == 0,
            "T3b SECURE_0 seeded to 0");
        CHK(sql_query_str(vt, db, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                          val, sizeof(val)) == 0 && strcmp(val, "0") == 0,
            "T3b SECURE_100 seeded to 0");
        CHK(slurp_bounded(kmp, kbuf, sizeof(kbuf)) > 0 &&
            count_lines(kbuf) == 3 &&
            strstr(kbuf, "event=waiting status=waiting_user100_table") != NULL &&
            strstr(kbuf, "event=done status=seeded") != NULL,
            "T3b kmsg logged waiting_user100_table then seeded (3 lines)");
    }

    /* 3c: Timeout with no DB -> must NOT write fake sentinel, kmsg strictly capped at 3 */
    {
        char dr[512], stp[640], kmp[640], sen[640];
        snprintf(dr, sizeof(dr), "%s/t3c/data", wd);
        snprintf(stp, sizeof(stp), "%s/vendor/dijun/onemirror_aod_seed.status", dr);
        snprintf(kmp, sizeof(kmp), "%s/vendor/dijun/kmsg.log", dr);
        snprintf(sen, sizeof(sen), "%s/vendor/dijun/.onemirror_aod_seeded_v1", dr);
        mkdir_p_safe(dr, 0755);

        struct dij_aod_opts opts;
        struct dij_aod_stats st;
        memset(&opts, 0, sizeof(opts));
        memset(&st, 0, sizeof(st));
        opts.watch_sec = 1;
        opts.poll_ms = 100;
        snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
        snprintf(opts.kmsg_path, sizeof(opts.kmsg_path), "%s", kmp);
        CHK(dij_aod_run(&opts, &st, NULL) == 0, "T3c timeout_no_db returns 0");
        CHK(!file_exists(sen), "T3c no fake empty sentinel on timeout");
        CHK(st.ticks >= 5 && st.kmsg_lines == 3, "T3c polled >=5 ticks yet kmsg strictly 3 lines");
        CHK(slurp_bounded(stp, sbuf, sizeof(sbuf)) > 0 &&
            strstr(sbuf, "status=timeout_no_db\n") != NULL,
            "T3c status=timeout_no_db");
    }

    /* 3d: SECURE_0 only timeout -> timeout_user100_pending */
    {
        char dr[512], db[640], stp[640];
        snprintf(dr, sizeof(dr), "%s/t3d/data", wd);
        snprintf(db, sizeof(db), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr);
        snprintf(stp, sizeof(stp), "%s/vendor/dijun/onemirror_aod_seed.status", dr);
        CHK(sql_exec_path(vt, db,
            "CREATE TABLE USER_SETTINGSDATA_SECURE_0 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "INSERT INTO USER_SETTINGSDATA_SECURE_0 VALUES ('aod_switch', 'true');") == 0,
            "T3d create SECURE_0 only DB");
        struct dij_aod_opts opts;
        struct dij_aod_stats st;
        memset(&opts, 0, sizeof(opts));
        memset(&st, 0, sizeof(st));
        opts.watch_sec = 1;
        opts.poll_ms = 200;
        snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
        CHK(dij_aod_run(&opts, &st, NULL) == 0, "T3d rc=0");
        CHK(st.tables_seeded == 1 && st.non_zero_secure_seen == 0,
            "T3d seeded SECURE_0 and kept non_zero_secure_seen=0");
        CHK(slurp_bounded(stp, sbuf, sizeof(sbuf)) > 0 &&
            strstr(sbuf, "status=timeout_user100_pending\n") != NULL,
            "T3d status=timeout_user100_pending");
    }

    /* 3e: Symlink data_root, symlink status_file, stop_flag, poll_ms=0 guard */
    {
        char real_dr[512], link_dr[512], victim[640], sym_st[640];
        snprintf(real_dr, sizeof(real_dr), "%s/t3e_real", wd);
        snprintf(link_dr, sizeof(link_dr), "%s/t3e_link", wd);
        mkdir_p_safe(real_dr, 0755);
        CHK(symlink(real_dr, link_dr) == 0, "T3e create symlink data_root");
        struct dij_aod_opts opts;
        struct dij_aod_stats st;
        memset(&opts, 0, sizeof(opts));
        memset(&st, 0, sizeof(st));
        snprintf(opts.data_root, sizeof(opts.data_root), "%s", link_dr);
        CHK(dij_aod_run(&opts, &st, NULL) == -ELOOP && st.symlinks_rejected >= 1,
            "T3e symlink data_root returns -ELOOP");

        snprintf(victim, sizeof(victim), "%s/victim.txt", wd);
        snprintf(sym_st, sizeof(sym_st), "%s/vendor/dijun/onemirror_aod_seed.status", real_dr);
        write_text_file(victim, "UNTOUCHED\n");
        ensure_parent(sym_st);
        CHK(symlink(victim, sym_st) == 0, "T3e create symlink status_file");
        memset(&opts, 0, sizeof(opts));
        memset(&st, 0, sizeof(st));
        snprintf(opts.data_root, sizeof(opts.data_root), "%s", real_dr);
        opts.watch_sec = 0;
        opts.poll_ms = 0; /* exercises div-by-zero guard */
        CHK(dij_aod_run(&opts, &st, NULL) == 0 && st.status_written == 0 && st.symlinks_rejected >= 1,
            "T3e symlink status_file safely skipped and counted");
        CHK(slurp_bounded(victim, val, sizeof(val)) > 0 && strcmp(val, "UNTOUCHED\n") == 0,
            "T3e symlink target untouched");

        /* Symlink kmsg_path must also be rejected and counted */
        char sym_km[640];
        snprintf(sym_km, sizeof(sym_km), "%s/vendor/dijun/sym_kmsg.log", real_dr);
        CHK(symlink(victim, sym_km) == 0, "T3e create symlink kmsg_path");
        memset(&st, 0, sizeof(st));
        snprintf(opts.kmsg_path, sizeof(opts.kmsg_path), "%s", sym_km);
        CHK(dij_aod_run(&opts, &st, NULL) == 0 && st.kmsg_lines == 0 && st.symlinks_rejected >= 2,
            "T3e symlink kmsg_path rejected and counted without touching target");
        CHK(slurp_bounded(victim, val, sizeof(val)) > 0 && strcmp(val, "UNTOUCHED\n") == 0,
            "T3e symlink kmsg target untouched");
        (void)unlink(sym_km);
        opts.kmsg_path[0] = '\0';

        /* dry-run with explicit kmsg_path must NOT create or append to kmsg file */
        char dry_km[640];
        snprintf(dry_km, sizeof(dry_km), "%s/vendor/dijun/dry_only_kmsg.log", real_dr);
        memset(&st, 0, sizeof(st));
        opts.dry_run = 1;
        snprintf(opts.kmsg_path, sizeof(opts.kmsg_path), "%s", dry_km);
        CHK(dij_aod_run(&opts, &st, NULL) == 0 && st.kmsg_lines == 0 && !file_exists(dry_km),
            "T3e dry-run skips explicit kmsg_path creation");
        opts.dry_run = 0;
        opts.kmsg_path[0] = '\0';

        /* Negative watch_sec C API guard */
        memset(&st, 0, sizeof(st));
        opts.watch_sec = -5;
        opts.poll_ms = 100;
        CHK(dij_aod_run(&opts, &st, NULL) == 0 && st.ticks == 1,
            "T3e negative watch_sec clamped to single tick");

        (void)unlink(sym_st);
        volatile sig_atomic_t stop = 1;
        memset(&st, 0, sizeof(st));
        opts.watch_sec = 10;
        opts.poll_ms = 0;
        CHK(dij_aod_run(&opts, &st, &stop) == 0 && st.ticks == 0,
            "T3e pre-set stop_flag exits immediately with poll_ms=0 guard");
        CHK(slurp_bounded(sym_st, sbuf, sizeof(sbuf)) > 0 &&
            strstr(sbuf, "status=stopped\n") != NULL,
            "T3e stop_flag writes status=stopped");
    }

    /* 3f: Non-zero user table helper strictness */
    {
        CHK(!aod_table_is_non_zero_secure(NULL), "T3f NULL -> 0");
        CHK(!aod_table_is_non_zero_secure("USER_SETTINGSDATA_SECURE"), "T3f unsuffixed -> 0");
        CHK(!aod_table_is_non_zero_secure("USER_SETTINGSDATA_SECURE_0"), "T3f _0 -> 0");
        CHK(!aod_table_is_non_zero_secure("USER_SETTINGSDATA_SECURE_00"), "T3f _00 -> 0");
        CHK(!aod_table_is_non_zero_secure("USER_SETTINGSDATA_SECURE_TEMP"), "T3f _TEMP -> 0");
        CHK(aod_table_is_non_zero_secure("USER_SETTINGSDATA_SECURE_100"), "T3f _100 -> 1");
        CHK(aod_table_is_non_zero_secure("USER_SETTINGSDATA_SECURE_10"), "T3f _10 -> 1");
        CHK(aod_table_is_user0_secure("USER_SETTINGSDATA_SECURE_0"), "T3f user0 _0 -> 1");
        CHK(aod_table_is_user0_secure("USER_SETTINGSDATA_SECURE_00"), "T3f user0 _00 -> 1");
        CHK(!aod_table_is_user0_secure("USER_SETTINGSDATA_SECURE"), "T3f user0 unsuffixed -> 0");
        CHK(!aod_table_is_user0_secure("USER_SETTINGSDATA_SECURE_100"), "T3f user0 _100 -> 0");
    }

    /* 3g: Multi-DB sibling evolution (db1 has SECURE_100, db2 starts SECURE_0 -> adds SECURE_100) */
    {
        char dr[512], db1[640], db2[640], stp[640];
        snprintf(dr, sizeof(dr), "%s/t3g/data", wd);
        snprintf(db1, sizeof(db1), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr);
        snprintf(db2, sizeof(db2), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata_slave.db", dr);
        snprintf(stp, sizeof(stp), "%s/vendor/dijun/onemirror_aod_seed.status", dr);
        CHK(sql_exec_path(vt, db1,
            "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('aod_switch', 'true');") == 0,
            "T3g create primary DB with SECURE_100");
        CHK(sql_exec_path(vt, db2,
            "CREATE TABLE USER_SETTINGSDATA_SECURE_0 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "INSERT INTO USER_SETTINGSDATA_SECURE_0 VALUES ('aod_switch', 'true');") == 0,
            "T3g create slave DB with SECURE_0 only");

        struct delayed_sql_arg da;
        memset(&da, 0, sizeof(da));
        da.vt = vt;
        snprintf(da.db_path, sizeof(da.db_path), "%s", db2);
        da.sql = "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
                 "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('aod_switch', 'true');";
        da.delay_ms = 240;
        da.rc = -1;
        pthread_t th;
        CHK(pthread_create(&th, NULL, delayed_sql_thread, &da) == 0, "T3g spawn slave SECURE_100 creator");

        struct dij_aod_opts opts;
        struct dij_aod_stats st;
        memset(&opts, 0, sizeof(opts));
        memset(&st, 0, sizeof(st));
        opts.watch_sec = 4;
        opts.poll_ms = 100;
        snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
        int rc = dij_aod_run(&opts, &st, NULL);
        pthread_join(th, NULL);

        CHK(da.rc == 0 && rc == 0, "T3g multi-DB evolution rc=0");
        CHK(st.ticks >= 2 && st.tables_seeded == 3 && st.tables_skipped_sentinel == 0,
            "T3g waited for slave DB SECURE_100 without exiting on tick 1");
        CHK(sql_query_str(vt, db2, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                          val, sizeof(val)) == 0 && strcmp(val, "0") == 0,
            "T3g slave DB SECURE_100 seeded to 0");
        CHK(slurp_bounded(stp, sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "status=seeded\n") != NULL,
            "T3g final status=seeded");
    }

    /* 3h: Multi-DB timeout when slave DB remains SECURE_0 only */
    {
        char dr[512], db1[640], db2[640], stp[640];
        snprintf(dr, sizeof(dr), "%s/t3h/data", wd);
        snprintf(db1, sizeof(db1), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr);
        snprintf(db2, sizeof(db2), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata_slave.db", dr);
        snprintf(stp, sizeof(stp), "%s/vendor/dijun/onemirror_aod_seed.status", dr);
        CHK(sql_exec_path(vt, db1,
            "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('aod_switch', 'true');") == 0,
            "T3h create primary DB");
        CHK(sql_exec_path(vt, db2,
            "CREATE TABLE USER_SETTINGSDATA_SECURE_0 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "INSERT INTO USER_SETTINGSDATA_SECURE_0 VALUES ('aod_switch', 'true');") == 0,
            "T3h create slave DB SECURE_0 only");
        struct dij_aod_opts opts;
        struct dij_aod_stats st;
        memset(&opts, 0, sizeof(opts));
        memset(&st, 0, sizeof(st));
        opts.watch_sec = 1;
        opts.poll_ms = 200;
        snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
        CHK(dij_aod_run(&opts, &st, NULL) == 0 && st.ticks >= 2,
            "T3h waited across >=2 ticks for slave SECURE_100");
        CHK(slurp_bounded(stp, sbuf, sizeof(sbuf)) > 0 &&
            strstr(sbuf, "status=timeout_user100_pending\n") != NULL,
            "T3h status=timeout_user100_pending when slave lacks SECURE_100");
    }

    /* 3i: Real SQLite WAL write lock contention recovery (SQLITE_BUSY -> retry -> seeded) */
    {
        char dr[512], db[640], stp[640];
        snprintf(dr, sizeof(dr), "%s/t3i/data", wd);
        snprintf(db, sizeof(db), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr);
        snprintf(stp, sizeof(stp), "%s/vendor/dijun/onemirror_aod_seed.status", dr);
        CHK(sql_exec_path(vt, db,
            "PRAGMA journal_mode=WAL;"
            "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "CREATE TABLE WAL_LOCK_TEST (KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('aod_switch', 'true');") == 0,
            "T3i create WAL DB");

        struct wal_hold_arg wa;
        memset(&wa, 0, sizeof(wa));
        wa.vt = vt;
        snprintf(wa.db_path, sizeof(wa.db_path), "%s", db);
        wa.hold_ms = 260;
        wa.rc = -1;
        pthread_mutex_init(&wa.mu, NULL);
        pthread_cond_init(&wa.cv, NULL);
        pthread_t th;
        CHK(pthread_create(&th, NULL, wal_hold_thread, &wa) == 0, "T3i spawn WAL locker");
        pthread_mutex_lock(&wa.mu);
        while (wa.locked == 0) {
            pthread_cond_wait(&wa.cv, &wa.mu);
        }
        int got_lock = wa.locked;
        pthread_mutex_unlock(&wa.mu);
        CHK(got_lock == 1, "T3i WAL writer acquired BEGIN IMMEDIATE lock");

        struct dij_aod_opts opts;
        struct dij_aod_stats st;
        memset(&opts, 0, sizeof(opts));
        memset(&st, 0, sizeof(st));
        opts.watch_sec = 4;
        opts.poll_ms = 100;
        snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
        int rc = dij_aod_run(&opts, &st, NULL);
        pthread_join(th, NULL);
        pthread_cond_destroy(&wa.cv);
        pthread_mutex_destroy(&wa.mu);

        CHK(wa.rc == 0 && rc == 0 && st.tables_seeded == 1 && st.rows_updated == 2,
            "T3i recovered from concurrent WAL write lock and seeded DB");
        CHK(sql_query_str(vt, db, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                          val, sizeof(val)) == 0 && strcmp(val, "0") == 0,
            "T3i aod_switch updated to '0'");
        CHK(sql_query_str(vt, db, "SELECT VALUE FROM WAL_LOCK_TEST WHERE KEYWORD='wal_other';",
                          val, sizeof(val)) == 0 && strcmp(val, "1") == 0,
            "T3i concurrent WAL writer row preserved");
        CHK(slurp_bounded(stp, sbuf, sizeof(sbuf)) > 0 && strstr(sbuf, "status=seeded\n") != NULL,
            "T3i final status=seeded");
    }

    /* 3j (R4P10-r5 Codex R4 Signoff): Real SQLite SELECT COUNT(*) query failure MUST preserve
     * enabled, disabled ("false" + custom switch:0 state), AND switchless custom-schedule rows
     * with preserve == 1, rows_updated == 0, zero inserted keys, and byte-exact preservation. */
    {
        struct dij_aod_state *fake_s = (struct dij_aod_state *)calloc(1U, sizeof(*fake_s));
        CHK(fake_s != NULL, "T3j alloc fake dij_aod_state");
        if (fake_s != NULL) {
            /* Direct unit checks on preserve order before enabled-value early return */
            CHK(aod_should_preserve_existing_user_on(fake_s, 0, -1, 1, "true", 0, NULL) == 1 &&
                aod_should_preserve_existing_user_on(fake_s, 0, -1, 1, "false", 1,
                    "{\"switch\":0,\"startHour\":9}") == 1 &&
                aod_should_preserve_existing_user_on(fake_s, 0, 0, 1, "false", 1,
                    "{\"switch\":0,\"startHour\":9}") == 1 &&
                aod_should_preserve_existing_user_on(fake_s, 1, -1, 1, "false", 1,
                    "{\"switch\":0,\"startHour\":9}") == 1 &&
                aod_should_preserve_existing_user_on(fake_s, 0, -1, 0, NULL, 1,
                    "{\"startHour\":9,\"endHour\":22}") == 1 &&
                aod_should_preserve_existing_user_on(fake_s, 1, -1, 0, NULL, 1,
                    "{\"startHour\":9,\"endHour\":22}") == 1 &&
                aod_should_preserve_existing_user_on(fake_s, 0, -1, 1, "false", 0, NULL) == 1 &&
                aod_should_preserve_existing_user_on(fake_s, 1, 0, 1, "false", 1,
                    "{\"switch\":0,\"startHour\":9}") == 1 &&
                aod_should_preserve_existing_user_on(fake_s, 1, 0, 0, NULL, 1,
                    "{\"startHour\":9,\"endHour\":22}") == 1 &&
                aod_should_preserve_existing_user_on(fake_s, 1, 0, 1, "true", 1,
                    "{\"switch\":1,\"displayMode\":0,\"startHour\":7,\"startMinute\":0,"
                    "\"endHour\":23,\"endMinute\":0,\"displayScreen\":0,\"aodOperate\":0}") == 0,
                "T3j preserve order covers query-fail + off/switchless custom state while allowing fresh Kirin default");
            free(fake_s);
        }

        /* Counterexample A: COUNT(*) fail + aod_switch='false' + aod_state={"switch":0,"startHour":9} */
        {
            char dr[512], db[640], db_dir[640], qcnt[32];
            snprintf(dr, sizeof(dr), "%s/t3j_ce_a/data", wd);
            snprintf(db_dir, sizeof(db_dir), "%s/app/el1/0/database/com.ohos.settingsdata/rdb", dr);
            snprintf(db, sizeof(db), "%s/settingsdata.db", db_dir);
            CHK(sql_exec_path(vt, db,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES "
                "('aod_switch', 'false'),"
                "('settings.sceneboard.aod_state', '{\"switch\":0,\"startHour\":9}');") == 0,
                "T3j-CE-A create DB (aod_switch=false, aod_state={switch:0,startHour:9})");

            struct dij_aod_state *st_a = (struct dij_aod_state *)calloc(1U, sizeof(*st_a));
            CHK(st_a != NULL, "T3j-CE-A alloc dij_aod_state");
            int dfd = open(db_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            CHK(dfd >= 0, "T3j-CE-A open rdb dir");
            if (st_a != NULL && dfd >= 0) {
                snprintf(st_a->opts.data_root, sizeof(st_a->opts.data_root), "%s", dr);
                st_a->bak_dir_fd = -1;
                st_a->vt = *vt;
                g_r3_real_prepare_v2 = vt->prepare_v2;
                st_a->vt.prepare_v2 = r3_fail_count_prepare_v2;

                struct aod_ro_inspect insp;
                aod_ro_inspect_reset(&insp);
                CHK(dij_sql_ro_snap_at(&st_a->vt, dr, 1, dfd, "settingsdata.db", "t3j_ce_a_chk",
                                       aod_ro_inspect_cb, &insp, &st_a->st.symlinks_rejected) == 0 &&
                    insp.table_cnt == 1 &&
                    insp.other_query_ok[0] == 0 &&
                    insp.other_row_cnt[0] == -1 &&
                    aod_should_preserve_existing_user_on(st_a, insp.other_query_ok[0], insp.other_row_cnt[0],
                                                         insp.sw_existed[0], insp.sw_val[0],
                                                         insp.st_existed[0], insp.st_val[0]) == 1,
                    "T3j-CE-A RO inspect fails COUNT(*) and returns preserve==1");

                CHK(aod_process_one_db(st_a, dfd, "settingsdata.db", db,
                                       "/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db",
                                       0, 0) == 0 &&
                    st_a->st.tables_preserved_user_on == 1 &&
                    st_a->st.rows_updated == 0 &&
                    st_a->sentinel_cnt == 0,
                    "T3j-CE-A aod_process_one_db preserves with rows_updated==0 and no sentinel");

                g_r3_real_prepare_v2 = NULL;

                CHK(sql_query_str(vt, db,
                        "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                        val, sizeof(val)) == 0 && strcmp(val, "false") == 0,
                    "T3j-CE-A aod_switch stays byte-exact 'false'");
                CHK(sql_query_str(vt, db,
                        "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='settings.sceneboard.aod_state';",
                        val, sizeof(val)) == 0 && strcmp(val, "{\"switch\":0,\"startHour\":9}") == 0,
                    "T3j-CE-A aod_state stays byte-exact '{\"switch\":0,\"startHour\":9}'");
                CHK(sql_query_str(vt, db,
                        "SELECT COUNT(*) FROM USER_SETTINGSDATA_SECURE_100;",
                        qcnt, sizeof(qcnt)) == 0 && strcmp(qcnt, "2") == 0,
                    "T3j-CE-A row count stays exact 2");
            }
            if (dfd >= 0) close(dfd);
            free(st_a);
        }

        /* Counterexample B: COUNT(*) fail + NO aod_switch + ONLY aod_state={"startHour":9,"endHour":22} */
        {
            char dr[512], db[640], db_dir[640], qcnt[32];
            snprintf(dr, sizeof(dr), "%s/t3j_ce_b/data", wd);
            snprintf(db_dir, sizeof(db_dir), "%s/app/el1/0/database/com.ohos.settingsdata/rdb", dr);
            snprintf(db, sizeof(db), "%s/settingsdata.db", db_dir);
            CHK(sql_exec_path(vt, db,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES "
                "('settings.sceneboard.aod_state', '{\"startHour\":9,\"endHour\":22}');") == 0,
                "T3j-CE-B create DB (no aod_switch, only aod_state={startHour:9,endHour:22})");

            struct dij_aod_state *st_b = (struct dij_aod_state *)calloc(1U, sizeof(*st_b));
            CHK(st_b != NULL, "T3j-CE-B alloc dij_aod_state");
            int dfd = open(db_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            CHK(dfd >= 0, "T3j-CE-B open rdb dir");
            if (st_b != NULL && dfd >= 0) {
                snprintf(st_b->opts.data_root, sizeof(st_b->opts.data_root), "%s", dr);
                st_b->bak_dir_fd = -1;
                st_b->vt = *vt;
                g_r3_real_prepare_v2 = vt->prepare_v2;
                st_b->vt.prepare_v2 = r3_fail_count_prepare_v2;

                struct aod_ro_inspect insp;
                aod_ro_inspect_reset(&insp);
                CHK(dij_sql_ro_snap_at(&st_b->vt, dr, 1, dfd, "settingsdata.db", "t3j_ce_b_chk",
                                       aod_ro_inspect_cb, &insp, &st_b->st.symlinks_rejected) == 0 &&
                    insp.table_cnt == 1 &&
                    insp.other_query_ok[0] == 0 &&
                    insp.other_row_cnt[0] == -1 &&
                    insp.sw_existed[0] == 0 &&
                    aod_should_preserve_existing_user_on(st_b, insp.other_query_ok[0], insp.other_row_cnt[0],
                                                         insp.sw_existed[0], insp.sw_val[0],
                                                         insp.st_existed[0], insp.st_val[0]) == 1,
                    "T3j-CE-B RO inspect fails COUNT(*) and returns preserve==1");

                CHK(aod_process_one_db(st_b, dfd, "settingsdata.db", db,
                                       "/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db",
                                       0, 0) == 0 &&
                    st_b->st.tables_preserved_user_on == 1 &&
                    st_b->st.rows_updated == 0 &&
                    st_b->sentinel_cnt == 0,
                    "T3j-CE-B aod_process_one_db preserves with rows_updated==0 and no sentinel");

                g_r3_real_prepare_v2 = NULL;

                CHK(sql_query_str(vt, db,
                        "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                        val, sizeof(val)) != 0,
                    "T3j-CE-B aod_switch key was NOT inserted");
                CHK(sql_query_str(vt, db,
                        "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='settings.sceneboard.aod_state';",
                        val, sizeof(val)) == 0 && strcmp(val, "{\"startHour\":9,\"endHour\":22}") == 0,
                    "T3j-CE-B aod_state stays byte-exact '{\"startHour\":9,\"endHour\":22}' (not 7..23)");
                CHK(sql_query_str(vt, db,
                        "SELECT COUNT(*) FROM USER_SETTINGSDATA_SECURE_100;",
                        qcnt, sizeof(qcnt)) == 0 && strcmp(qcnt, "1") == 0,
                    "T3j-CE-B row count stays exact 1");
            }
            if (dfd >= 0) close(dfd);
            free(st_b);
        }

        /* Matrix completeness check: COUNT(*) fail + enabled aod_switch='true' */
        {
            char dr[512], db[640], db_dir[640], qcnt[32];
            snprintf(dr, sizeof(dr), "%s/t3j_ce_on/data", wd);
            snprintf(db_dir, sizeof(db_dir), "%s/app/el1/0/database/com.ohos.settingsdata/rdb", dr);
            snprintf(db, sizeof(db), "%s/settingsdata.db", db_dir);
            CHK(sql_exec_path(vt, db,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('aod_switch', 'true');") == 0,
                "T3j-CE-ON create DB (aod_switch=true)");

            struct dij_aod_state *st_on = (struct dij_aod_state *)calloc(1U, sizeof(*st_on));
            CHK(st_on != NULL, "T3j-CE-ON alloc dij_aod_state");
            int dfd = open(db_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            CHK(dfd >= 0, "T3j-CE-ON open rdb dir");
            if (st_on != NULL && dfd >= 0) {
                snprintf(st_on->opts.data_root, sizeof(st_on->opts.data_root), "%s", dr);
                st_on->bak_dir_fd = -1;
                st_on->vt = *vt;
                g_r3_real_prepare_v2 = vt->prepare_v2;
                st_on->vt.prepare_v2 = r3_fail_count_prepare_v2;

                CHK(aod_process_one_db(st_on, dfd, "settingsdata.db", db,
                                       "/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db",
                                       0, 0) == 0 &&
                    st_on->st.tables_preserved_user_on == 1 &&
                    st_on->st.rows_updated == 0 &&
                    st_on->sentinel_cnt == 0,
                    "T3j-CE-ON COUNT(*) failure preserves enabled aod_switch='true' with rows_updated==0");

                g_r3_real_prepare_v2 = NULL;

                CHK(sql_query_str(vt, db,
                        "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                        val, sizeof(val)) == 0 && strcmp(val, "true") == 0,
                    "T3j-CE-ON aod_switch stays byte-exact 'true'");
                CHK(sql_query_str(vt, db,
                        "SELECT COUNT(*) FROM USER_SETTINGSDATA_SECURE_100;",
                        qcnt, sizeof(qcnt)) == 0 && strcmp(qcnt, "1") == 0,
                    "T3j-CE-ON row count stays exact 1");
            }
            if (dfd >= 0) close(dfd);
            free(st_on);
        }

        /* Pure COUNT(*) fail isolation without custom aod_state: aod_switch='false' alone */
        {
            char dr[512], db[640], db_dir[640], qcnt[32];
            snprintf(dr, sizeof(dr), "%s/t3j_ce_off_plain/data", wd);
            snprintf(db_dir, sizeof(db_dir), "%s/app/el1/0/database/com.ohos.settingsdata/rdb", dr);
            snprintf(db, sizeof(db), "%s/settingsdata.db", db_dir);
            CHK(sql_exec_path(vt, db,
                "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
                "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('aod_switch', 'false');") == 0,
                "T3j-CE-OFF-PLAIN create DB (aod_switch=false only)");

            struct dij_aod_state *st_off = (struct dij_aod_state *)calloc(1U, sizeof(*st_off));
            CHK(st_off != NULL, "T3j-CE-OFF-PLAIN alloc dij_aod_state");
            int dfd = open(db_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            CHK(dfd >= 0, "T3j-CE-OFF-PLAIN open rdb dir");
            if (st_off != NULL && dfd >= 0) {
                snprintf(st_off->opts.data_root, sizeof(st_off->opts.data_root), "%s", dr);
                st_off->bak_dir_fd = -1;
                st_off->vt = *vt;
                g_r3_real_prepare_v2 = vt->prepare_v2;
                st_off->vt.prepare_v2 = r3_fail_count_prepare_v2;

                CHK(aod_process_one_db(st_off, dfd, "settingsdata.db", db,
                                       "/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db",
                                       0, 0) == 0 &&
                    st_off->st.tables_preserved_user_on == 1 &&
                    st_off->st.rows_updated == 0 &&
                    st_off->sentinel_cnt == 0,
                    "T3j-CE-OFF-PLAIN COUNT(*) failure preserves plain aod_switch='false' with rows_updated==0");

                g_r3_real_prepare_v2 = NULL;

                CHK(sql_query_str(vt, db,
                        "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                        val, sizeof(val)) == 0 && strcmp(val, "false") == 0,
                    "T3j-CE-OFF-PLAIN aod_switch stays byte-exact 'false'");
                CHK(sql_query_str(vt, db,
                        "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='settings.sceneboard.aod_state';",
                        val, sizeof(val)) != 0,
                    "T3j-CE-OFF-PLAIN aod_state key was NOT inserted");
                CHK(sql_query_str(vt, db,
                        "SELECT COUNT(*) FROM USER_SETTINGSDATA_SECURE_100;",
                        qcnt, sizeof(qcnt)) == 0 && strcmp(qcnt, "1") == 0,
                    "T3j-CE-OFF-PLAIN row count stays exact 1");
            }
            if (dfd >= 0) close(dfd);
            free(st_off);
        }
    }
}

/* ---------- T4: dijun_data_seed strict KV & JSON parsers ---------- */
static void test_t4_data_seed_strict_parsers(const char *wd)
{
    /* aod_conf_has_active_force_off */
    CHK(!aod_conf_has_active_force_off(NULL), "T4 NULL -> false");
    CHK(!aod_conf_has_active_force_off(""), "T4 empty -> false");
    CHK(!aod_conf_has_active_force_off("# force_off=1\n   # force_aod_off=1\n; enable=0\n; AOD=OFF\n"),
        "T4 commented '#' and ';' lines -> false");
    CHK(!aod_conf_has_active_force_off("my_force_off=1\nforce_off=10\nforce_off=0\nforce_off=1a\nenable=01\nAOD=OFFLINE\n"),
        "T4 prefix/suffix/wrong values -> false");
    CHK(!aod_conf_has_active_force_off("force_off=\"1\" junk\n"),
        "T4 trailing junk after quoted value -> false");
    CHK(aod_conf_has_active_force_off("force_off=1\n"), "T4 exact force_off=1 -> true");
    CHK(aod_conf_has_active_force_off("  force_off = 1 # user lock\n"), "T4 spaced force_off = 1 -> true");
    CHK(aod_conf_has_active_force_off("\xEF\xBB\xBF" "force_off = \"1\"\r\n"), "T4 BOM + quoted force_off -> true");
    CHK(aod_conf_has_active_force_off("force_aod_off = 1\n"), "T4 spaced force_aod_off = 1 -> true");
    CHK(aod_conf_has_active_force_off("enable = 0 ; off\n"), "T4 spaced enable = 0 -> true");
    CHK(aod_conf_has_active_force_off("AOD = OFF\n"), "T4 spaced AOD = OFF -> true");

    /* conf_has_active_spec (req_substr / stale_substr) */
    CHK(!conf_has_active_spec("# min_vrr_hz=1\nmin_vrr_hz=10\n", "min_vrr_hz=1"),
        "T4 min_vrr_hz=1 rejects comment and min_vrr_hz=10");
    CHK(!conf_has_active_spec("min_vrr_hz=120\nold_min_vrr_hz=1\n", "min_vrr_hz=1"),
        "T4 min_vrr_hz=1 rejects 120 and prefixed key");
    CHK(conf_has_active_spec("# header\n  min_vrr_hz = 1 # ltpo\n", "min_vrr_hz=1"),
        "T4 min_vrr_hz=1 matches spaced active line");
    CHK(conf_has_active_spec("\xEF\xBB\xBF" "min_vrr_hz=\"1\"\n", "min_vrr_hz=1"),
        "T4 min_vrr_hz=1 matches BOM quoted line");

    CHK(!conf_has_active_spec("# vbst_ceiling_pct=90\nold_vbst_ceiling_pct=90\n", "vbst_ceiling_pct="),
        "T4 vbst_ceiling_pct= rejects comment and prefixed key");
    CHK(conf_has_active_spec("vbst_ceiling_pct = 90\n", "vbst_ceiling_pct="),
        "T4 vbst_ceiling_pct= matches spaced active key");
    CHK(!conf_has_active_spec("# sensor_center_x_px=720\n", "sensor_center_x_px="),
        "T4 sensor_center_x_px= rejects comment");
    CHK(conf_has_active_spec("sensor_center_x_px=720\n", "sensor_center_x_px="),
        "T4 sensor_center_x_px= matches active key");

    CHK(!conf_has_active_spec("# migrated from wave43_aod_default_off\n; wave43_aod_default_off=1\nwave43_aod_default_off_v2=1\n",
                              "wave43_aod_default_off"),
        "T4 wave43_aod_default_off rejects comments and longer key");
    CHK(conf_has_active_spec("wave43_aod_default_off=1\n", "wave43_aod_default_off"),
        "T4 wave43_aod_default_off matches legacy key");
    CHK(conf_has_active_spec("version = wave43_aod_default_off\n", "wave43_aod_default_off"),
        "T4 wave43_aod_default_off matches legacy value");
    CHK(conf_has_active_spec("  wave43_aod_default_off  # legacy\n", "wave43_aod_default_off"),
        "T4 wave43_aod_default_off matches standalone active token");
    CHK(!conf_has_active_spec("# mode_down_debounce_ms=1200\nmode_down_debounce_ms=12000\n",
                              "mode_down_debounce_ms=1200"),
        "T4 mode_down_debounce_ms=1200 rejects comment and 12000");
    CHK(conf_has_active_spec("mode_down_debounce_ms = 1200\n", "mode_down_debounce_ms=1200"),
        "T4 mode_down_debounce_ms=1200 matches active line");

    /* unattended_mode comment & boundary tests */
    char r[512], pp[640], uf[640];
    snprintf(r, sizeof(r), "%s/t4_unatt", wd);
    snprintf(pp, sizeof(pp), "%s/data/service/el1/startup/parameters/public_persist_parameters", r);
    snprintf(uf, sizeof(uf), "%s/data/vendor/dijun/unattended_mode", r);

    write_text_file(pp, "# persist.dijun.unattended_mode=1\npersist.dijun.unattended_mode=10\npersist.dijun.unattended_mode=trueish\n");
    CHK(!detect_unattended_mode_ex(r, -1, false), "T4 persist comment and =10/=trueish -> false");

    write_text_file(pp, "\xEF\xBB\xBF" "persist.dijun.unattended_mode = \"1\" # ci\n");
    CHK(detect_unattended_mode_ex(r, -1, false), "T4 BOM quoted persist = 1 -> true");
    CHK(!detect_unattended_mode_ex(r, -1, true), "T4 skip_el1 ignores persist file");

    /* Adversarial: overlong (>1023 B) comment and unrelated KV lines must NOT split into active keys */
    {
        char long_buf[1200];
        long_buf[0] = '#';
        memset(long_buf + 1, 'a', 1022);
        snprintf(long_buf + 1023, sizeof(long_buf) - 1023, "persist.dijun.unattended_mode=1\n");
        write_text_file(pp, long_buf);
        CHK(!detect_unattended_mode_ex(r, -1, false), "T4 overlong >1023B comment tail ignored");

        memcpy(long_buf, "other.key=", 10);
        memset(long_buf + 10, 'x', 1013);
        snprintf(long_buf + 1023, sizeof(long_buf) - 1023, "persist.dijun.unattended_mode=1\n");
        write_text_file(pp, long_buf);
        CHK(!detect_unattended_mode_ex(r, -1, false), "T4 overlong >1023B unrelated KV tail ignored");

        /* Exact 1023-byte valid active line must still parse */
        const char *pfx = "persist.dijun.unattended_mode=1 #";
        size_t plen = strlen(pfx);
        memcpy(long_buf, pfx, plen);
        memset(long_buf + plen, 'z', 1023 - plen);
        long_buf[1023] = '\n';
        long_buf[1024] = '\0';
        write_text_file(pp, long_buf);
        CHK(detect_unattended_mode_ex(r, -1, false), "T4 exact 1023B active line accepted");

        /* Quoted value containing '#' / ';' or nested quotes must NOT be double-stripped */
        write_text_file(pp, "persist.dijun.unattended_mode=\"1 # not a comment\"\n");
        CHK(!detect_unattended_mode_ex(r, -1, false), "T4 quoted '# ...' rejected (no double strip)");
        write_text_file(pp, "persist.dijun.unattended_mode=\"1;disabled\"\n");
        CHK(!detect_unattended_mode_ex(r, -1, false), "T4 quoted ';...' rejected (no double strip)");
        write_text_file(pp, "persist.dijun.unattended_mode=\"'1'\"\n");
        CHK(!detect_unattended_mode_ex(r, -1, false), "T4 nested quotes \"'1'\" rejected");
    }

    (void)unlink(pp);
    write_text_file(uf, "# default comment\n\n  1 # test\n");
    CHK(detect_unattended_mode_ex(r, -1, false), "T4 unattended_mode skips leading comment/blank -> true");
    write_text_file(uf, "# 1\n0\n");
    CHK(!detect_unattended_mode_ex(r, -1, false), "T4 unattended_mode '# 1' then '0' -> false");
    write_text_file(uf, "10\n");
    CHK(!detect_unattended_mode_ex(r, -1, false), "T4 unattended_mode '10' -> false");
    write_text_file(uf, "# only comment\n");
    CHK(!detect_unattended_mode_ex(r, -1, false), "T4 unattended_mode comment-only -> false");
    {
        /* Truncated active line '10' cut between '1' and '0' at byte 511 must fail closed */
        char tbuf[520];
        tbuf[0] = '#';
        memset(tbuf + 1, 'c', 508);
        tbuf[509] = '\n';
        tbuf[510] = '1';
        tbuf[511] = '0';
        tbuf[512] = '\n';
        tbuf[513] = '\0';
        write_text_file(uf, tbuf);
        CHK(!detect_unattended_mode_ex(r, -1, false), "T4 truncated unattended_mode '1|0' fails closed");
    }

    /* nlp_json_is_valid_zero_container */
    CHK(nlp_json_is_valid_zero_container("{\"allow_container_assist\":false,\"url\":\"https://a:443\"}"),
        "T4 compact JSON valid");
    CHK(nlp_json_is_valid_zero_container("{\n  \"allow_container_assist\" : false ,\n  \"urls\": [\"https://a/v1\"]\n}"),
        "T4 spaced multiline JSON valid");
    CHK(!nlp_json_is_valid_zero_container("{\"note\":\"\\\"allow_container_assist\\\": false\",\"allow_container_assist\":true,\"url\":\"https://a\"}"),
        "T4 spoofed string literal rejected");
    CHK(!nlp_json_is_valid_zero_container("{\"allow_container_assist\":falsehood,\"url\":\"https://a\"}"),
        "T4 boolean prefix falsehood rejected");
    CHK(!nlp_json_is_valid_zero_container("{\"https://keyonly\":1,\"allow_container_assist\":false}"),
        "T4 https:// only in JSON key rejected");
    CHK(!nlp_json_is_valid_zero_container("{\"allow_container_assist\":false,\"url\":\"http://plain\"}"),
        "T4 plain http rejected");
    CHK(!nlp_json_is_valid_zero_container("{\"allow_container_assist\":false,\"url\":\"https://unterminated"),
        "T4 unterminated JSON string rejected");
    CHK(!nlp_json_is_valid_zero_container("{\"allow_container_assist\":false,\"allow_container_assist\":true,\"url\":\"https://a\"}"),
        "T4 duplicate key overridden to true rejected (last key wins)");
    CHK(!nlp_json_is_valid_zero_container("{\"allow_container_assist\":true,\"nested\":{\"allow_container_assist\":false},\"url\":\"https://a:443\"}"),
        "T4 nested sub-object cannot override top-level allow_container_assist:true");
    CHK(!nlp_json_is_valid_zero_container("\"allow_container_assist\":false \"https://x\""),
        "T4 bare non-object JSON tokens rejected");
    CHK(!nlp_json_is_valid_zero_container("{\"allow_container_assist\":false,\"url\":\"https://a\"} trailing"),
        "T4 trailing tokens after closing root brace rejected");
    CHK(!nlp_json_is_valid_zero_container("{\"allow_container_assist\":false,\"url\":\"https://a\""),
        "T4 unclosed root object rejected");
    CHK(!nlp_json_is_valid_zero_container("{\"allow_container_assist\":false,\"urls\":[\"https://a\"}}"),
        "T4 mismatched bracket/brace rejected");
    {
        /* Exact heap-allocated short inputs (zero slack bytes) catch memcmp over-read under ASan */
        const char *shorts[] = {
            "{\"allow_container_assist\":f",
            "{\"allow_container_assist\":fals",
            "\"allow_container_assist\":f",
            "{\"allow_container_assist\":\"\\",
        };
        for (size_t i = 0; i < sizeof(shorts) / sizeof(shorts[0]); i++) {
            size_t ln = strlen(shorts[i]) + 1;
            char *hb = (char *)malloc(ln);
            CHK(hb != NULL, "T4 malloc exact short JSON");
            if (hb) {
                memcpy(hb, shorts[i], ln);
                CHK(!nlp_json_is_valid_zero_container(hb), "T4 short exact heap JSON rejected safely");
                free(hb);
            }
        }
    }
    /* Basic smoke on remaining static helpers included from dijun_data_seed.c */
    {
        char mr[512], zso[640], nso[640];
        snprintf(mr, sizeof(mr), "%s/t4_helpers", wd);
        snprintf(zso, sizeof(zso), "%s/data/vendor/dijun/mali_hybris/fallback/empty.so", mr);
        snprintf(nso, sizeof(nso), "%s/data/vendor/dijun/mali_hybris/fallback/keep.so", mr);
        write_text_file(zso, "");
        write_text_file(nso, "ELF");
        CHK(purge_zero_byte_mali_fallbacks(mr) == 1u, "T4 purge 0-byte mali fallback .so");
        CHK(!file_exists(zso) && file_exists(nso), "T4 kept non-empty .so");
        CHK(prune_stale_huks_keys_once(mr) == 0u, "T4 prune_stale_huks_keys_once no-op without seed");
        seed_hotspot_conf_if_needed(mr, false);
        char hsp[640];
        snprintf(hsp, sizeof(hsp), "%s/data/service/el1/public/wifi/hotspot_config.conf", mr);
        CHK(file_exists(hsp), "T4 hotspot_config.conf seeded");
    }
}

/* ---------- T5: theme idempotent seeder ---------- */
static void make_theme_fixture(const char *root)
{
    char p[768];
    snprintf(p, sizeof(p), "%s/sys_prod/variant/region_comm/china/resource/themes/icon/Icon_00/manifest.json", root);
    write_text_file(p, "{\"id\":\"33300003\",\"name\":\"Icon_00\"}\n");
    snprintf(p, sizeof(p), "%s/sys_prod/variant/region_comm/china/resource/themes/icon/Icon_00/icons/icon_mask.svg", root);
    write_text_file(p, "<svg>mask</svg>\n");
    snprintf(p, sizeof(p), "%s/sys_prod/variant/region_comm/china/resource/themes/icon/Icon_00/icons/com.huawei.hmos.photos/icon.png", root);
    write_text_file(p, "PNGDATA_PHOTOS_FULL_1234567890");
    snprintf(p, sizeof(p), "%s/sys_prod/variant/region_comm/china/resource/themes/theme/default/description.json", root);
    write_text_file(p, "{\"title\":\"default\"}\n");
    snprintf(p, sizeof(p), "%s/sys_prod/variant/region_comm/china/resource/themes/font/font_01/manifest.json", root);
    write_text_file(p, "{\"id\":\"font_01\"}\n");
}

static void test_t5_theme_seeder(const char *wd)
{
    char buf[512];

    /* 5a: absent sys_prod -> no-op */
    {
        char r[512], tp[640];
        snprintf(r, sizeof(r), "%s/t5a_nosysprod", wd);
        mkdir_p_safe(r, 0755);
        CHK(seed_default_themes_if_needed(r, false) == 0u, "T5a absent sys_prod returns 0");
        snprintf(tp, sizeof(tp), "%s/data/service/el1/public/themes", r);
        CHK(!file_exists(tp), "T5a does not create /data/service/el1/public/themes");
    }

    /* 5b + 5c + 5d: clean seed, 02770 sgid share, idempotency, b/app/flag, power-cut resume */
    {
        char r[512], p[768];
        snprintf(r, sizeof(r), "%s/t5b_clean", wd);
        make_theme_fixture(r);

        CHK(seed_default_themes_if_needed(r, false) == 2u, "T5b clean seed returns 2 (users 100 and 0)");

        struct stat st;
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/100/share", r);
        CHK(lstat(p, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 02770,
            "T5b 100/share created with mode 02770 (sgid)");
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/100/a/app/flag", r);
        CHK(lstat(p, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 0 && (st.st_mode & 0777) == 0664,
            "T5b 100/a/app/flag is 0-byte 0664");
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/0/a/app/flag", r);
        CHK(lstat(p, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 0 && (st.st_mode & 0777) == 0664,
            "T5b 0/a/app/flag is 0-byte 0664");
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/100/a/app/icons/com.huawei.hmos.photos/icon.png", r);
        CHK(slurp_bounded(p, buf, sizeof(buf)) > 0 && strcmp(buf, "PNGDATA_PHOTOS_FULL_1234567890") == 0,
            "T5b 100 icon copied intact");
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/100/a/app/icons/manifest.json", r);
        CHK(slurp_bounded(p, buf, sizeof(buf)) > 0 && strstr(buf, "33300003") != NULL,
            "T5b 100 manifest.json copied");
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/100/a/app/description.json", r);
        CHK(file_exists(p), "T5b 100 description.json copied");
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/100/a/app/fonts/manifest.json", r);
        CHK(file_exists(p), "T5b 100 fonts/manifest.json copied");
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/100/a/app/skin", r);
        CHK(lstat(p, &st) == 0 && S_ISDIR(st.st_mode), "T5b 100/a/app/skin dir exists");
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/0/a/app/icons/manifest.json", r);
        CHK(file_exists(p), "T5b 0 manifest.json copied");
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/0/a/app/icons/com.huawei.hmos.photos/icon.png", r);
        CHK(!file_exists(p), "T5b user 0 does NOT duplicate icon tree");
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/container/fonts", r);
        CHK(lstat(p, &st) == 0 && S_ISDIR(st.st_mode), "T5b container/fonts exists");

        /* 5c: Idempotency on a/app/flag and b/app/flag */
        snprintf(p, sizeof(p), "%s/data/service/el1/public/themes/100/a/app/icons/com.huawei.hmos.photos/icon.png", r);
        write_text_file(p, "USER_CUSTOM_ICON");
        CHK(seed_default_themes_if_needed(r, false) == 0u, "T5c re-run with a/app/flag returns 0");
        CHK(slurp_bounded(p, buf, sizeof(buf)) > 0 && strcmp(buf, "USER_CUSTOM_ICON") == 0,
            "T5c user custom icon preserved by a/app/flag");

        char fa[768], fb[768];
        snprintf(fa, sizeof(fa), "%s/data/service/el1/public/themes/100/a/app/flag", r);
        snprintf(fb, sizeof(fb), "%s/data/service/el1/public/themes/100/b/app/flag", r);
        (void)unlink(fa);
        write_text_file(fb, "");
        CHK(seed_default_themes_if_needed(r, false) == 0u, "T5c b/app/flag also skips user 100");
        CHK(!file_exists(fa), "T5c b/app/flag does not re-create a/app/flag");

        /* 5d: Power-cut resume (neither flag exists, truncated file in place) */
        (void)unlink(fb);
        write_text_file(p, "TRUNC");
        CHK(seed_default_themes_if_needed(r, false) == 1u, "T5d resume seeds only user 100");
        CHK(slurp_bounded(p, buf, sizeof(buf)) > 0 && strcmp(buf, "PNGDATA_PHOTOS_FULL_1234567890") == 0,
            "T5d truncated icon atomically replaced");
        CHK(file_exists(fa), "T5d 100/a/app/flag created after full copy");
    }

    /* 5e: Existing tighter 100/share mode 0700 never widened */
    {
        char r[512], sp[768];
        snprintf(r, sizeof(r), "%s/t5e_mode", wd);
        make_theme_fixture(r);
        snprintf(sp, sizeof(sp), "%s/data/service/el1/public/themes/100/share", r);
        mkdir_p_safe(sp, 0700);
        (void)chmod(sp, 0700);
        CHK(seed_default_themes_if_needed(r, false) == 2u, "T5e seed ok");
        struct stat st;
        CHK(lstat(sp, &st) == 0 && (st.st_mode & 07777) == 0700,
            "T5e existing 100/share 0700 not widened");
    }

    /* 5f: Future read-only sys_prod symlink deferral */
    {
        char r[512], rp[700], lp[768], fa[768], sk[700];
        snprintf(r, sizeof(r), "%s/t5f_defer", wd);
        make_theme_fixture(r);
        snprintf(rp, sizeof(rp), "%s/sys_prod/resource", r);
        mkdir_p_safe(rp, 0755);
        snprintf(lp, sizeof(lp), "%s/themes", rp);
        CHK(symlink("../variant/region_comm/china/resource/themes", lp) == 0,
            "T5f create relative sys_prod/resource/themes symlink");
        CHK(seed_default_themes_if_needed(r, false) == 0u,
            "T5f defers to native theme_manager_service (returns 0)");
        snprintf(sk, sizeof(sk), "%s/data/service/el1/public/themes/100/a/app", r);
        snprintf(fa, sizeof(fa), "%s/flag", sk);
        CHK(file_exists(sk) && !file_exists(fa),
            "T5f ensures skeleton dirs without writing a/app/flag");
    }

    /* 5g: Symlink attack rejection (dst icons, src icon, dst flag) */
    {
        char r[512], victim_dir[640], dst_icons[768], fa[768];
        snprintf(r, sizeof(r), "%s/t5g_dst_sym", wd);
        snprintf(victim_dir, sizeof(victim_dir), "%s/t5g_victim", wd);
        make_theme_fixture(r);
        mkdir_p_safe(victim_dir, 0755);
        snprintf(dst_icons, sizeof(dst_icons), "%s/data/service/el1/public/themes/100/a/app/icons", r);
        ensure_parent(dst_icons);
        CHK(symlink(victim_dir, dst_icons) == 0, "T5g create dst icons symlink");
        /* user 0 still succeeds (1), user 100 rejected */
        CHK(seed_default_themes_if_needed(r, false) == 1u, "T5g rejects user 100 dst symlink");
        snprintf(fa, sizeof(fa), "%s/data/service/el1/public/themes/100/a/app/flag", r);
        CHK(!file_exists(fa), "T5g no flag written when dst icons is symlink");
        unsigned vf = 0; size_t vb = 0;
        count_files_and_bytes(victim_dir, &vf, &vb);
        CHK(vf == 0u, "T5g symlink target dir stayed empty");

        /* src symlink inside Icon_00/icons */
        char r2[512], slnk[768], fa2[768];
        snprintf(r2, sizeof(r2), "%s/t5g_src_sym", wd);
        make_theme_fixture(r2);
        snprintf(slnk, sizeof(slnk), "%s/sys_prod/variant/region_comm/china/resource/themes/icon/Icon_00/icons/evil.png", r2);
        CHK(symlink("/etc/passwd", slnk) == 0, "T5g create src symlink");
        CHK(seed_default_themes_if_needed(r2, false) == 1u, "T5g rejects user 100 src symlink");
        snprintf(fa2, sizeof(fa2), "%s/data/service/el1/public/themes/100/a/app/flag", r2);
        CHK(!file_exists(fa2), "T5g no flag written when src contains symlink");

        /* Empty icons/ dir must NOT write 100/a/app/flag (user 0 manifest still seeds) */
        char r3[512], p3[768];
        snprintf(r3, sizeof(r3), "%s/t5g_empty_icons", wd);
        snprintf(p3, sizeof(p3), "%s/sys_prod/variant/region_comm/china/resource/themes/icon/Icon_00/icons", r3);
        mkdir_p_safe(p3, 0755);
        snprintf(p3, sizeof(p3), "%s/sys_prod/variant/region_comm/china/resource/themes/icon/Icon_00/manifest.json", r3);
        write_text_file(p3, "{\"id\":\"33300003\"}\n");
        CHK(seed_default_themes_if_needed(r3, false) == 1u, "T5g empty icons/ skips user 100 flag");
        snprintf(p3, sizeof(p3), "%s/data/service/el1/public/themes/100/a/app/flag", r3);
        CHK(!file_exists(p3), "T5g empty icons/ leaves no premature 100/a/app/flag");

        /* Missing icons/ dir (ENOENT) must NOT write 100/a/app/flag */
        char r4[512], p4[768];
        snprintf(r4, sizeof(r4), "%s/t5g_missing_icons", wd);
        snprintf(p4, sizeof(p4), "%s/sys_prod/variant/region_comm/china/resource/themes/icon/Icon_00/manifest.json", r4);
        write_text_file(p4, "{\"id\":\"33300003\"}\n");
        CHK(seed_default_themes_if_needed(r4, false) == 1u, "T5g missing icons/ skips user 100 flag");
        snprintf(p4, sizeof(p4), "%s/data/service/el1/public/themes/100/a/app/flag", r4);
        CHK(!file_exists(p4), "T5g missing icons/ leaves no premature 100/a/app/flag");

        /* Oversized (>32 MiB sparse) icon file triggers -EFBIG without writing flag */
        char r5[512], p5[768];
        snprintf(r5, sizeof(r5), "%s/t5g_oversize", wd);
        make_theme_fixture(r5);
        snprintf(p5, sizeof(p5), "%s/sys_prod/variant/region_comm/china/resource/themes/icon/Icon_00/icons/huge.bin", r5);
        int hfd = open(p5, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        CHK(hfd >= 0 && ftruncate(hfd, (off_t)(DIJ_THEME_MAX_BYTES + 4096)) == 0,
            "T5g create >32MiB sparse file");
        if (hfd >= 0) close(hfd);
        CHK(seed_default_themes_if_needed(r5, false) == 1u, "T5g >32MiB icon rejected by budget");
        snprintf(p5, sizeof(p5), "%s/data/service/el1/public/themes/100/a/app/flag", r5);
        CHK(!file_exists(p5), "T5g >32MiB leaves no 100/a/app/flag");

        /* FIFO special file inside Icon_00/icons rejected without writing flag */
        char r6[512], p6[768];
        snprintf(r6, sizeof(r6), "%s/t5g_fifo", wd);
        make_theme_fixture(r6);
        snprintf(p6, sizeof(p6), "%s/sys_prod/variant/region_comm/china/resource/themes/icon/Icon_00/icons/bad.fifo", r6);
        CHK(mkfifo(p6, 0644) == 0, "T5g create FIFO decoy");
        CHK(seed_default_themes_if_needed(r6, false) == 1u, "T5g FIFO rejected");
        snprintf(p6, sizeof(p6), "%s/data/service/el1/public/themes/100/a/app/flag", r6);
        CHK(!file_exists(p6), "T5g FIFO leaves no 100/a/app/flag");
    }

    /* 5h: Optional real donor Icon_00 replay */
    const char *real_icon00 = getenv("TEST_REAL_ICON00_DIR");
    if (real_icon00 && real_icon00[0]) {
        char r[512], dst_src[768], dst_out[768], src_icons[768];
        snprintf(r, sizeof(r), "%s/t5h_real_icon00", wd);
        snprintf(dst_src, sizeof(dst_src), "%s/sys_prod/variant/region_comm/china/resource/themes/icon/Icon_00", r);
        CHK(copy_dir_recursive_host(real_icon00, dst_src) == 0, "T5h stage real Icon_00");
        CHK(seed_default_themes_if_needed(r, false) == 2u, "T5h real Icon_00 seed returns 2");
        unsigned sf = 0, df = 0;
        size_t sb = 0, db = 0;
        snprintf(src_icons, sizeof(src_icons), "%s/icons", real_icon00);
        snprintf(dst_out, sizeof(dst_out), "%s/data/service/el1/public/themes/100/a/app/icons", r);
        count_files_and_bytes(src_icons, &sf, &sb);
        count_files_and_bytes(dst_out, &df, &db);
        /* dst_out includes all files in icons/ PLUS manifest.json */
        struct stat mst;
        char mp[768];
        snprintf(mp, sizeof(mp), "%s/manifest.json", real_icon00);
        size_t msz = (stat(mp, &mst) == 0) ? (size_t)mst.st_size : 0;
        CHK(sf > 50u && df == sf + 1u && db == sb + msz,
            "T5h real Icon_00 exact file count and total byte match");
        CHK(seed_default_themes_if_needed(r, false) == 0u,
            "T5h real Icon_00 second pass is idempotent (0)");
    }
}

/* ---------- T6: 4-thread concurrent TSan stress ---------- */
struct tsan_worker_arg {
    int id;
    char root_own[512];
    char root_shared[512];
    struct dij_sql_vtable *vt;
    int ok;
};

static void *tsan_worker(void *arg)
{
    struct tsan_worker_arg *w = (struct tsan_worker_arg *)arg;
    w->ok = 1;
    make_theme_fixture(w->root_own);

    char dr[560], db[680], kmp[680];
    snprintf(dr, sizeof(dr), "%s/aod_data", w->root_own);
    snprintf(db, sizeof(db), "%s/app/el1/0/database/com.ohos.settingsdata/rdb/settingsdata.db", dr);
    snprintf(kmp, sizeof(kmp), "%s/vendor/dijun/kmsg.log", dr);
    if (sql_exec_path(w->vt, db,
            "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('aod_switch', 'true');") != 0) {
        w->ok = 0;
        return NULL;
    }

    for (int i = 0; i < 8; i++) {
        if (aod_conf_has_active_force_off("# force_off=1\nforce_off=10\n")) { w->ok = 0; break; }
        if (!aod_conf_has_active_force_off("force_off = 1\n")) { w->ok = 0; break; }
        if (conf_has_active_spec("# min_vrr_hz=1\nmin_vrr_hz=10\n", "min_vrr_hz=1")) { w->ok = 0; break; }
        if (!conf_has_active_spec("min_vrr_hz = 1\n", "min_vrr_hz=1")) { w->ok = 0; break; }
        if (!nlp_json_is_valid_zero_container("{\"allow_container_assist\":false,\"u\":\"https://x\"}")) { w->ok = 0; break; }

        (void)seed_default_themes_if_needed(w->root_own, false);
        (void)seed_default_themes_if_needed(w->root_shared, false);

        struct dij_aod_opts opts;
        struct dij_aod_stats st;
        memset(&opts, 0, sizeof(opts));
        memset(&st, 0, sizeof(st));
        snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
        snprintf(opts.kmsg_path, sizeof(opts.kmsg_path), "%s", kmp);
        if (dij_aod_run(&opts, &st, NULL) != 0) { w->ok = 0; break; }
    }
    return NULL;
}

static void test_t6_tsan_stress(const char *wd, struct dij_sql_vtable *vt)
{
    char shared[512];
    snprintf(shared, sizeof(shared), "%s/t6_shared", wd);
    make_theme_fixture(shared);

    struct tsan_worker_arg args[4];
    pthread_t th[4];
    for (int i = 0; i < 4; i++) {
        memset(&args[i], 0, sizeof(args[i]));
        args[i].id = i;
        snprintf(args[i].root_own, sizeof(args[i].root_own), "%s/t6_w%d", wd, i);
        snprintf(args[i].root_shared, sizeof(args[i].root_shared), "%s", shared);
        args[i].vt = vt;
        CHK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0, "T6 create worker");
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
        CHK(args[i].ok == 1, "T6 worker completed race-free");
    }
    char fa[640];
    snprintf(fa, sizeof(fa), "%s/data/service/el1/public/themes/100/a/app/flag", shared);
    CHK(file_exists(fa), "T6 shared root 100/a/app/flag present");
}

static bool t8_find_fchown_for_path(const char *path, uid_t *out_uid, gid_t *out_gid)
{
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    for (size_t i = 0u; i < g_t8_fchown_count; i++) {
        if (g_t8_fchown_log[i].dev == st.st_dev && g_t8_fchown_log[i].ino == st.st_ino) {
            if (out_uid) *out_uid = g_t8_fchown_log[i].uid;
            if (out_gid) *out_gid = g_t8_fchown_log[i].gid;
            return true;
        }
    }
    return false;
}

static void test_t8_m4_p0_6_runtime_dac_files(const char *wd)
{
    char r[448], p_ltpo[576], p_roi[576], p_ft[576], p_aud[576], p_dpu[576], p_modes[576], buf[128];
    snprintf(r, sizeof(r), "%s/m4_p0_6_dac", wd);
    mkdir_p_safe(r, 0755);
    snprintf(p_dpu, sizeof(p_dpu), "%s/data/vendor/dijun/dpu_overlay.conf", r);
    snprintf(p_modes, sizeof(p_modes), "%s/data/vendor/dijun/ltpo_modes.conf", r);
    snprintf(p_ltpo, sizeof(p_ltpo), "%s/data/vendor/dijun/ltpo_phaseb.state", r);
    snprintf(p_roi, sizeof(p_roi), "%s/data/vendor/dijun/als_cwb_roi.bin", r);
    snprintf(p_ft, sizeof(p_ft), "%s/data/vendor/dijun/frame_telemetry.mmap", r);
    snprintf(p_aud, sizeof(p_aud), "%s/data/vendor/audio_vdi_diag.log", r);
    CHK(write_text_file(p_dpu, "overlay=1\n") == 0, "T8 seed dpu_overlay.conf");
    CHK(write_text_file(p_modes, "min_vrr_hz=1\n") == 0, "T8 seed ltpo_modes.conf");

    ensure_m4_p0_6_runtime_dac_files(r, false);
    struct stat st;
    CHK(lstat(p_ltpo, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644,
        "T8 ltpo_phaseb.state pre-created 0644");
    CHK(lstat(p_roi, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644,
        "T8 als_cwb_roi.bin pre-created 0644");
    CHK(lstat(p_ft, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0640,
        "T8 frame_telemetry.mmap pre-created 0640");
    CHK(lstat(p_aud, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0640,
        "T8 audio_vdi_diag.log pre-created 0640");
    CHK(lstat(p_dpu, &st) == 0 && (st.st_mode & 0777) == 0644, "T8 dpu_overlay.conf mode 0644");
    CHK(lstat(p_modes, &st) == 0 && (st.st_mode & 0777) == 0644, "T8 ltpo_modes.conf mode 0644");

    /* Verify exact live_root fchown UID:GID assignments (composer_host=3036, graphics=1003, system=1000) */
    g_t8_fchown_count = 0u;
    g_t8_fchown_capture = true;
    ensure_m4_p0_6_runtime_dac_files(r, true);
    g_t8_fchown_capture = false;
    uid_t u = (uid_t)-1;
    gid_t g = (gid_t)-1;
    CHK(t8_find_fchown_for_path(p_roi, &u, &g) && u == 3036u && g == 1003u,
        "T8 als_cwb_roi.bin fchown composer_host(3036):graphics(1003)");
    CHK(t8_find_fchown_for_path(p_ft, &u, &g) && u == 3036u && g == 1000u,
        "T8 frame_telemetry.mmap fchown composer_host(3036):system(1000)");
    CHK(t8_find_fchown_for_path(p_ltpo, &u, &g) && u == 3036u && g == 3036u,
        "T8 ltpo_phaseb.state fchown composer_host(3036):composer_host(3036)");
    CHK(t8_find_fchown_for_path(p_aud, &u, &g) && u == 3127u && g == 3127u,
        "T8 audio_vdi_diag.log fchown audio_host(3127):audio_host(3127)");

    /* Verify non-truncating idempotency */
    CHK(write_text_file(p_ltpo, "state=120hz\n") == 0, "T8 write existing ltpo state");
    CHK(write_text_file(p_roi, "CWB1_SENTINEL_PAYLOAD_64B\n") == 0, "T8 write existing als_cwb_roi payload");
    CHK(write_text_file(p_ft, "DJFT_SENTINEL_PAYLOAD\n") == 0, "T8 write existing frame_telemetry payload");
    CHK(write_text_file(p_aud, "audio_vdi_boot=1\n") == 0, "T8 write existing audio diag");
    ensure_m4_p0_6_runtime_dac_files(r, false);
    CHK(slurp_bounded(p_ltpo, buf, sizeof(buf)) > 0 && strcmp(buf, "state=120hz\n") == 0,
        "T8 ltpo_phaseb.state preserved without truncation");
    CHK(slurp_bounded(p_roi, buf, sizeof(buf)) > 0 && strcmp(buf, "CWB1_SENTINEL_PAYLOAD_64B\n") == 0,
        "T8 als_cwb_roi.bin preserved without truncation");
    CHK(slurp_bounded(p_ft, buf, sizeof(buf)) > 0 && strcmp(buf, "DJFT_SENTINEL_PAYLOAD\n") == 0,
        "T8 frame_telemetry.mmap preserved without truncation");
    CHK(slurp_bounded(p_aud, buf, sizeof(buf)) > 0 && strcmp(buf, "audio_vdi_boot=1\n") == 0,
        "T8 audio_vdi_diag.log preserved without truncation");

    /* Verify symlink refusal (must neither follow nor fchown symlink target) */
    (void)unlink(p_aud);
    CHK(symlink("/etc/passwd", p_aud) == 0, "T8 plant symlink on audio_vdi_diag.log");
    (void)unlink(p_roi);
    CHK(symlink("/etc/passwd", p_roi) == 0, "T8 plant symlink on als_cwb_roi.bin");
    (void)unlink(p_ft);
    CHK(symlink("/etc/passwd", p_ft) == 0, "T8 plant symlink on frame_telemetry.mmap");
    g_t8_fchown_count = 0u;
    g_t8_fchown_capture = true;
    ensure_m4_p0_6_runtime_dac_files(r, true);
    g_t8_fchown_capture = false;
    CHK(lstat(p_aud, &st) == 0 && S_ISLNK(st.st_mode), "T8 symlink on audio_vdi_diag.log refused");
    CHK(lstat(p_roi, &st) == 0 && S_ISLNK(st.st_mode), "T8 symlink on als_cwb_roi.bin refused");
    CHK(lstat(p_ft, &st) == 0 && S_ISLNK(st.st_mode), "T8 symlink on frame_telemetry.mmap refused");
    CHK(g_t8_fchown_count == 3u, "T8 fchown skipped all 3 planted symlinks (only dpu/ltpo_modes/ltpo_phaseb)");
}

int main(int argc, char **argv)
{
    const char *base = (argc >= 2 && argv[1][0]) ? argv[1] : getenv("TEST_SCRATCH_DIR");
    if (!base || !base[0]) {
        fprintf(stderr, "Usage: %s <scratch_dir> [connectivity_cfg_path]\n", argv[0]);
        return 2;
    }
    const char *cfg_path = (argc >= 3 && argv[2][0]) ? argv[2]
        : "bsp/perf-standby/configs/00c/init.dijun.connectivity.cfg";

    mkdir_p_safe(base, 0755);
    char abs_base[PATH_MAX];
    if (!realpath(base, abs_base)) {
        fprintf(stderr, "ERR: cannot resolve scratch dir: %s\n", base);
        return 2;
    }
    char wd[384];
    int wn = snprintf(wd, sizeof(wd), "%s/run_%ld", abs_base, (long)getpid());
    if (wn <= 0 || (size_t)wn >= sizeof(wd)) {
        fprintf(stderr, "ERR: scratch path too long\n");
        return 2;
    }
    mkdir_p_safe(wd, 0755);

    int fd_before = count_open_fds();

    struct dij_sql_vtable vt;
    memset(&vt, 0, sizeof(vt));
    if (dij_sql_vtable_open(&vt) != 0) {
        fprintf(stderr, "[FAIL] cannot load host libsqlite3.so\n");
        return 1;
    }

    test_t1_connectivity_cfg(cfg_path);
    test_t2_onemirror_immediate(wd, &vt);
    test_t3_onemirror_delayed_and_edges(wd, &vt);
    test_t4_data_seed_strict_parsers(wd);
    test_t5_theme_seeder(wd);
    test_t6_tsan_stress(wd, &vt);
    test_t8_m4_p0_6_runtime_dac_files(wd);

    /* P0-01 4-group cross-matrix for privacy_state.conf seeding, migration, and dual-file mirror:
     *   M1: Real legacy 298B 0x3F vendor template (seed, migrate, mirror fallback, partial risky/malformed)
     *   M2: New safe 0x07 vendor template (seed & migrate adopt vendor template verbatim)
     *   M3: Missing vendor template (seed & migrate fall back to embedded canonical 0x07)
     *   M4: User-saved configs (UI all-ON, spoofed comment substring, custom mask) preserved byte-exact */
    {
        const char *real_w48_0x3f =
            "# Default-All-ON Privacy & Zero-Ad Purification State\n"
            "# Target path: /data/vendor/dijun/privacy_state.conf (seeded from /vendor/etc/dijun/privacy_state.conf.default)\n"
            "hiview_telemetry=1\n"
            "oaid_zero_lock=1\n"
            "security_guard_cloud=1\n"
            "install_cloud_scan=1\n"
            "browser_url_check=1\n"
            "ad_bidding_sink=1\n";
        const char *new_vendor_0x07 =
            "# SPDX-License-Identifier: Apache-2.0\n"
            "# Vendor-shipped Safe 0x07 Privacy State Template (R4P10-r6+)\n"
            "hiview_telemetry=1\n"
            "oaid_zero_lock=1\n"
            "security_guard_cloud=1\n"
            "install_cloud_scan=0\n"
            "browser_url_check=0\n"
            "ad_bidding_sink=0\n";

        char proot[420], pvdir[460], pddir[460], pmdir[460];
        char pf_vdef[500], pf_cur[500], pf_mir[500], pf_bak[500];
        char rb_cur[1024], rb_mir[1024], rb_bak[1024];
        uint32_t m_cur = 0U, m_mir = 0U;
        unsigned ps = 0U, pu = 0U;

        /* --- Matrix 1: Real legacy 298B 0x3F vendor template --- */
        snprintf(proot, sizeof(proot), "%s/priv_m1_legacy_vendor", wd);
        snprintf(pvdir, sizeof(pvdir), "%s/vendor/etc/dijun", proot);
        snprintf(pddir, sizeof(pddir), "%s/data/vendor/dijun", proot);
        snprintf(pmdir, sizeof(pmdir), "%s/data/vendor/dijun_privacy", proot);
        snprintf(pf_vdef, sizeof(pf_vdef), "%s/privacy_state.conf.default", pvdir);
        snprintf(pf_cur, sizeof(pf_cur), "%s/privacy_state.conf", pddir);
        snprintf(pf_mir, sizeof(pf_mir), "%s/privacy_state.conf", pmdir);
        snprintf(pf_bak, sizeof(pf_bak), "%s/privacy_state.conf.pre_mig.bak", pddir);
        (void)mkdir_p_safe(pvdir, 0755);
        (void)mkdir_p_safe(pddir, 0755);
        (void)mkdir_p_safe(pmdir, 0755);
        CHK(write_small_file(pf_vdef, real_w48_0x3f, 0644) == 0, "M1 plant real 298B legacy 0x3F vendor template");

        /* M1a: Fresh seed with legacy 0x3F vendor template MUST reject 0x3F and fall back to embedded 0x07 */
        ps = 0U; pu = 0U;
        CHK(seed_or_migrate_privacy_state_conf(proot, &ps, &pu) == 0 && ps == 1U && pu == 0U,
            "M1a fresh seed rejects legacy 0x3F vendor template and writes safe 0x07");
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_cur, rb_cur, sizeof(rb_cur)) > 0 &&
            privacy_state_parse_strict(rb_cur, &m_cur) && m_cur == 0x07U,
            "M1a readback /data/vendor/dijun/privacy_state.conf mask == 0x07");
        CHK(slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 &&
            privacy_state_parse_strict(rb_mir, &m_mir) && m_mir == 0x07U && strcmp(rb_cur, rb_mir) == 0,
            "M1a readback /data/vendor/dijun_privacy/privacy_state.conf mask == 0x07 and matches primary");

        /* M1b: Dirty-upgrade migration when BOTH /data and /vendor hold real 298B 0x3F template */
        CHK(write_small_file(pf_cur, real_w48_0x3f, 0644) == 0, "M1b plant real 298B 0x3F /data file");
        ps = 0U; pu = 0U;
        CHK(seed_or_migrate_privacy_state_conf(proot, &ps, &pu) == 0 && ps == 0U && pu == 1U,
            "M1b dirty-upgrade rejects stale 0x3F vendor template and migrates to 0x07");
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_cur, rb_cur, sizeof(rb_cur)) > 0 &&
            privacy_state_parse_strict(rb_cur, &m_cur) && m_cur == 0x07U,
            "M1b migrated primary privacy_state.conf strictly equals 0x07 (never 0x3F)");
        CHK(slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 &&
            privacy_state_parse_strict(rb_mir, &m_mir) && m_mir == 0x07U && strcmp(rb_cur, rb_mir) == 0,
            "M1b migrated mirror privacy_state.conf strictly equals 0x07 (never 0x3F)");
        CHK(slurp_bounded(pf_bak, rb_bak, sizeof(rb_bak)) > 0 && strcmp(rb_bak, real_w48_0x3f) == 0,
            "M1b .pre_mig.bak preserves original 298B factory file byte-exact");

        /* M1c: Mirror fallback alone when primary missing and vendor holds legacy 0x3F */
        (void)unlink(pf_cur);
        (void)unlink(pf_mir);
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 &&
            privacy_state_parse_strict(rb_mir, &m_mir) && m_mir == 0x07U,
            "M1c sync_privacy_state_mirror fallback rejects legacy 0x3F vendor template");

        /* M1d: Single risky bit or malformed vendor template MUST also be rejected */
        const char *risky_single_bit =
            "hiview_telemetry=1\noaid_zero_lock=1\nsecurity_guard_cloud=1\n"
            "install_cloud_scan=0\nbrowser_url_check=1\nad_bidding_sink=0\n";
        const char *malformed_vendor =
            "hiview_telemetry=2\noaid_zero_lock=1\nsecurity_guard_cloud=1\n"
            "install_cloud_scan=0\nbrowser_url_check=0\nad_bidding_sink=0\n";
        CHK(write_small_file(pf_vdef, risky_single_bit, 0644) == 0, "M1d plant single-risky-bit vendor template");
        (void)unlink(pf_cur);
        ps = 0U; pu = 0U;
        CHK(seed_or_migrate_privacy_state_conf(proot, &ps, &pu) == 0 && ps == 1U, "M1d seed rejects browser_url_check=1");
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_cur, rb_cur, sizeof(rb_cur)) > 0 &&
            privacy_state_parse_strict(rb_cur, &m_cur) && m_cur == 0x07U &&
            slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 &&
            privacy_state_parse_strict(rb_mir, &m_mir) && m_mir == 0x07U,
            "M1d single risky bit vendor template falls back to 0x07 on both files");
        CHK(write_small_file(pf_vdef, malformed_vendor, 0644) == 0, "M1d plant malformed vendor template");
        (void)unlink(pf_cur);
        ps = 0U; pu = 0U;
        CHK(seed_or_migrate_privacy_state_conf(proot, &ps, &pu) == 0 && ps == 1U, "M1d seed rejects malformed vendor template");
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_cur, rb_cur, sizeof(rb_cur)) > 0 &&
            privacy_state_parse_strict(rb_cur, &m_cur) && m_cur == 0x07U &&
            slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 &&
            privacy_state_parse_strict(rb_mir, &m_mir) && m_mir == 0x07U,
            "M1d malformed vendor template falls back to 0x07 on both files");

        /* --- Matrix 2: New safe 0x07 vendor template --- */
        snprintf(proot, sizeof(proot), "%s/priv_m2_new_vendor_0x07", wd);
        snprintf(pvdir, sizeof(pvdir), "%s/vendor/etc/dijun", proot);
        snprintf(pddir, sizeof(pddir), "%s/data/vendor/dijun", proot);
        snprintf(pmdir, sizeof(pmdir), "%s/data/vendor/dijun_privacy", proot);
        snprintf(pf_vdef, sizeof(pf_vdef), "%s/privacy_state.conf.default", pvdir);
        snprintf(pf_cur, sizeof(pf_cur), "%s/privacy_state.conf", pddir);
        snprintf(pf_mir, sizeof(pf_mir), "%s/privacy_state.conf", pmdir);
        snprintf(pf_bak, sizeof(pf_bak), "%s/privacy_state.conf.pre_mig.bak", pddir);
        (void)mkdir_p_safe(pvdir, 0755);
        (void)mkdir_p_safe(pddir, 0755);
        (void)mkdir_p_safe(pmdir, 0755);
        CHK(write_small_file(pf_vdef, new_vendor_0x07, 0644) == 0, "M2 plant new safe 0x07 vendor template");

        /* M2a: Fresh seed adopts validated 0x07 vendor template byte-exact */
        ps = 0U; pu = 0U;
        CHK(seed_or_migrate_privacy_state_conf(proot, &ps, &pu) == 0 && ps == 1U && pu == 0U,
            "M2a fresh seed adopts safe 0x07 vendor template");
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_cur, rb_cur, sizeof(rb_cur)) > 0 && strcmp(rb_cur, new_vendor_0x07) == 0 &&
            privacy_state_parse_strict(rb_cur, &m_cur) && m_cur == 0x07U,
            "M2a primary matches new 0x07 vendor template byte-exact");
        CHK(slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 && strcmp(rb_mir, new_vendor_0x07) == 0 &&
            privacy_state_parse_strict(rb_mir, &m_mir) && m_mir == 0x07U,
            "M2a mirror matches new 0x07 vendor template byte-exact");

        /* M2b: Dirty-upgrade from real 298B 0x3F adopts validated 0x07 vendor template byte-exact */
        CHK(write_small_file(pf_cur, real_w48_0x3f, 0644) == 0, "M2b plant legacy 298B 0x3F /data file");
        ps = 0U; pu = 0U;
        CHK(seed_or_migrate_privacy_state_conf(proot, &ps, &pu) == 0 && ps == 0U && pu == 1U,
            "M2b dirty-upgrade migrates to new 0x07 vendor template");
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_cur, rb_cur, sizeof(rb_cur)) > 0 && strcmp(rb_cur, new_vendor_0x07) == 0 &&
            slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 && strcmp(rb_mir, new_vendor_0x07) == 0,
            "M2b both primary and mirror match new 0x07 vendor template byte-exact");

        /* --- Matrix 3: Missing vendor template --- */
        snprintf(proot, sizeof(proot), "%s/priv_m3_missing_vendor", wd);
        snprintf(pvdir, sizeof(pvdir), "%s/vendor/etc/dijun", proot);
        snprintf(pddir, sizeof(pddir), "%s/data/vendor/dijun", proot);
        snprintf(pmdir, sizeof(pmdir), "%s/data/vendor/dijun_privacy", proot);
        snprintf(pf_cur, sizeof(pf_cur), "%s/privacy_state.conf", pddir);
        snprintf(pf_mir, sizeof(pf_mir), "%s/privacy_state.conf", pmdir);
        (void)mkdir_p_safe(pvdir, 0755);
        (void)mkdir_p_safe(pddir, 0755);
        (void)mkdir_p_safe(pmdir, 0755);

        /* M3a: Fresh seed with missing vendor template falls back to embedded canonical 0x07 */
        ps = 0U; pu = 0U;
        CHK(seed_or_migrate_privacy_state_conf(proot, &ps, &pu) == 0 && ps == 1U && pu == 0U,
            "M3a fresh seed with missing vendor template writes embedded 0x07");
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_cur, rb_cur, sizeof(rb_cur)) > 0 &&
            privacy_state_parse_strict(rb_cur, &m_cur) && m_cur == 0x07U &&
            slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 &&
            privacy_state_parse_strict(rb_mir, &m_mir) && m_mir == 0x07U && strcmp(rb_cur, rb_mir) == 0,
            "M3a both primary and mirror equal embedded 0x07");

        /* M3b: Dirty-upgrade with missing vendor template falls back to embedded canonical 0x07 */
        CHK(write_small_file(pf_cur, real_w48_0x3f, 0644) == 0, "M3b plant legacy 298B 0x3F /data file");
        ps = 0U; pu = 0U;
        CHK(seed_or_migrate_privacy_state_conf(proot, &ps, &pu) == 0 && ps == 0U && pu == 1U,
            "M3b dirty-upgrade with missing vendor template writes embedded 0x07");
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_cur, rb_cur, sizeof(rb_cur)) > 0 &&
            privacy_state_parse_strict(rb_cur, &m_cur) && m_cur == 0x07U &&
            slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 &&
            privacy_state_parse_strict(rb_mir, &m_mir) && m_mir == 0x07U && strcmp(rb_cur, rb_mir) == 0,
            "M3b both primary and mirror migrated to embedded 0x07");

        /* --- Matrix 4: User-saved configs preserved byte-exact across both files --- */
        snprintf(proot, sizeof(proot), "%s/priv_m4_user_configs", wd);
        snprintf(pvdir, sizeof(pvdir), "%s/vendor/etc/dijun", proot);
        snprintf(pddir, sizeof(pddir), "%s/data/vendor/dijun", proot);
        snprintf(pmdir, sizeof(pmdir), "%s/data/vendor/dijun_privacy", proot);
        snprintf(pf_vdef, sizeof(pf_vdef), "%s/privacy_state.conf.default", pvdir);
        snprintf(pf_cur, sizeof(pf_cur), "%s/privacy_state.conf", pddir);
        snprintf(pf_mir, sizeof(pf_mir), "%s/privacy_state.conf", pmdir);
        (void)mkdir_p_safe(pvdir, 0755);
        (void)mkdir_p_safe(pddir, 0755);
        (void)mkdir_p_safe(pmdir, 0755);
        CHK(write_small_file(pf_vdef, new_vendor_0x07, 0644) == 0, "M4 plant new 0x07 vendor template");

        /* M4a: User-saved all-ON (UI format, no legacy factory comments) */
        const char *user_all_on =
            "hiview_telemetry=1\noaid_zero_lock=1\nsecurity_guard_cloud=1\n"
            "install_cloud_scan=1\nbrowser_url_check=1\nad_bidding_sink=1\n";
        CHK(write_small_file(pf_cur, user_all_on, 0644) == 0, "M4a write UI-saved 0x3F");
        ps = 0U; pu = 0U;
        CHK(seed_or_migrate_privacy_state_conf(proot, &ps, &pu) == 0 && ps == 0U && pu == 0U,
            "M4a UI-saved 0x3F NOT overwritten");
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_cur, rb_cur, sizeof(rb_cur)) > 0 && strcmp(rb_cur, user_all_on) == 0 &&
            slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 && strcmp(rb_mir, user_all_on) == 0,
            "M4a UI-saved 0x3F preserved byte-exact in both primary and mirror");

        /* M4b: User file containing '# Default-All-ON' substring + custom comment
         * MUST NOT be falsely matched (proves exact normalized content + SHA-256 hash check!) */
        const char *user_edited_comment =
            "# Default-All-ON Privacy & Zero-Ad Purification State\n"
            "# User manually audited and pinned all 6 ON\n"
            "hiview_telemetry=1\noaid_zero_lock=1\nsecurity_guard_cloud=1\n"
            "install_cloud_scan=1\nbrowser_url_check=1\nad_bidding_sink=1\n";
        CHK(write_small_file(pf_cur, user_edited_comment, 0644) == 0, "M4b write comment-edited 0x3F");
        ps = 0U; pu = 0U;
        CHK(seed_or_migrate_privacy_state_conf(proot, &ps, &pu) == 0 && ps == 0U && pu == 0U,
            "M4b comment-edited 0x3F with legacy header substring NOT overwritten");
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_cur, rb_cur, sizeof(rb_cur)) > 0 && strcmp(rb_cur, user_edited_comment) == 0 &&
            slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 && strcmp(rb_mir, user_edited_comment) == 0,
            "M4b comment-edited user file preserved byte-exact in both primary and mirror");

        /* M4c: User custom partial mask (0x21) */
        const char *user_custom_0x21 =
            "hiview_telemetry=1\noaid_zero_lock=0\nsecurity_guard_cloud=0\n"
            "install_cloud_scan=0\nbrowser_url_check=0\nad_bidding_sink=1\n";
        CHK(write_small_file(pf_cur, user_custom_0x21, 0644) == 0, "M4c write custom 0x21");
        ps = 0U; pu = 0U;
        CHK(seed_or_migrate_privacy_state_conf(proot, &ps, &pu) == 0 && ps == 0U && pu == 0U,
            "M4c user custom 0x21 NOT overwritten");
        sync_privacy_state_mirror(proot);
        CHK(slurp_bounded(pf_cur, rb_cur, sizeof(rb_cur)) > 0 && strcmp(rb_cur, user_custom_0x21) == 0 &&
            slurp_bounded(pf_mir, rb_mir, sizeof(rb_mir)) > 0 && strcmp(rb_mir, user_custom_0x21) == 0,
            "M4c user custom 0x21 preserved byte-exact in both primary and mirror");
    }

    dij_sql_vtable_close(&vt);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHK(fd_delta == 0, "T7 fd_delta == 0");

    rm_tree(wd);
    (void)rmdir(wd);

    printf("TEST_R3_ONEMIRROR_DATA_SEED pass=%d fail=%d fd_before=%d fd_after=%d fd_delta=%d\n",
           g_pass, g_fail, fd_before, fd_after, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
