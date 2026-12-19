/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_r8r9_lane_a_oobe_wal.c - R8-r9 Lane A Host Regression Suite
 * (Normal -O2 -D_FORTIFY_SOURCE=3 / ASan+UBSan+LSan / TSan)
 *
 * Covers:
 *   1. Real uncheckpointed SQLite WAL (wal_autocheckpoint=0, stale main .db,
 *      committed OOBE row only in -wal; both live writer open and abrupt-reboot
 *      copy containing .db + -wal with NO -shm).
 *   2. Real SQLite rollback -journal fixture (hot journal rolls back uncommitted
 *      dp=1/usc=1 page cleanly on private RW snapshot without modifying live dir;
 *      symlink -journal -> -ELOOP; chmod 000 -journal -> -EACCES; dry-run
 *      without TMPDIR + non-empty -journal -> -EIO).
 *   3. USER_SETTINGSDATA_100, SETTINGSDATA, USER_SETTINGSDATA_SECURE_100 across
 *      both KEYWORD and KEY columns for device_provisioned, user_setup_complete,
 *      and is_ota_finished.
 *   4. 44s reboot race gate: dp=1 + usc missing/0 + is_ota_finished=1 -> 1.
 *   5. Negative & boundary gates: dp=1,usc=0,ota=0/absent -> 0; dp=0,usc=1,ota=1 -> 0;
 *      empty DB -> 0; missing DB -> 0; restricted dijun_init_sh domain skips /app
 *      and SceneBoard XML; symlink -wal -> -ELOOP; EACCES -> negative; corrupt
 *      SceneBoard XML fails closed; dry-run does not modify /data; fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_OOBE_PREFS_NO_MAIN 1
#define DIJUN_OOBE_GUARD_NO_MAIN 1
#include "../src/init_sh/dijun_oobe_prefs_sync.c"
#include "../src/init_sh/dijun_oobe_datashare_guard.c"

#include <sqlite3.h>

static int g_pass = 0;
static int g_fail = 0;

static void chk(int cond, const char *msg)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

static int count_open_fds(void)
{
    DIR *dp = opendir("/proc/self/fd");
    if (!dp) {
        return -1;
    }
    int n = 0;
    while (readdir(dp) != NULL) {
        n++;
    }
    closedir(dp);
    return n;
}

static void mkdir_p(const char *path, mode_t mode)
{
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, mode);
            *p = '/';
        }
    }
    (void)mkdir(tmp, mode);
}

static void write_file(const char *path, const char *data)
{
    FILE *f = fopen(path, "wb");
    chk(f != NULL, "write_file fopen");
    if (!f) {
        return;
    }
    size_t n = strlen(data);
    chk(fwrite(data, 1, n, f) == n, "write_file fwrite");
    fclose(f);
}

static void copy_file(const char *src, const char *dst)
{
    FILE *fi = fopen(src, "rb");
    FILE *fo = fopen(dst, "wb");
    chk(fi != NULL && fo != NULL, "copy_file fopen");
    if (fi && fo) {
        char buf[8192];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), fi)) > 0) {
            chk(fwrite(buf, 1, n, fo) == n, "copy_file fwrite");
        }
    }
    if (fi) {
        fclose(fi);
    }
    if (fo) {
        fclose(fo);
    }
}

static int file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        return 0;
    }
    char buf[16384];
    size_t n = fread(buf, 1, sizeof(buf) - 1U, f);
    fclose(f);
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
}

static void exec_sql(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "[SQL ERR] %s :: %s\n", sql, err ? err : "?");
        sqlite3_free(err);
        g_fail++;
    }
}

static void setup_case_dirs(const char *base, const char *name,
                            char *dr, size_t dr_sz,
                            char *db_dir, size_t db_sz,
                            char *sb_dir, size_t sb_sz)
{
    snprintf(dr, dr_sz, "%s/%s/data", base, name);
    snprintf(db_dir, db_sz, "%s/app/el1/0/database/com.ohos.settingsdata/entry/rdb", dr);
    snprintf(sb_dir, sb_sz, "%s/app/el1/100/base/com.ohos.sceneboard/preferences", dr);
    mkdir_p(db_dir, 0755);
    mkdir_p(sb_dir, 0755);
    char vd[1024];
    snprintf(vd, sizeof(vd), "%s/vendor/dijun", dr);
    mkdir_p(vd, 0755);
}

static int run_prefs(const char *dr, int dry_run, struct dij_prefs_stats *st)
{
    struct dij_prefs_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.dry_run = dry_run;
    snprintf(opts.data_root, sizeof(opts.data_root), "%s", dr);
    return dij_oobe_prefs_sync_run(&opts, st);
}

static void test_uncheckpointed_wal(const char *base)
{
    char dr[512], dbd[768], sbd[768], dbp[1024], walp[1024], sbp[1024];
    setup_case_dirs(base, "wal_live", dr, sizeof(dr), dbd, sizeof(dbd), sbd, sizeof(sbd));
    snprintf(dbp, sizeof(dbp), "%s/settingsdata.db", dbd);
    snprintf(walp, sizeof(walp), "%s/settingsdata.db-wal", dbd);
    snprintf(sbp, sizeof(sbp), "%s/OobePreferences_OobeManager", sbd);
    write_file(sbp, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<preferences version=\"1.0\">\n"
                    "  <string key=\"device_provisioned\">0</string>\n</preferences>\n");

    sqlite3 *db = NULL;
    chk(sqlite3_open(dbp, &db) == SQLITE_OK, "wal open");
    exec_sql(db, "PRAGMA journal_mode=WAL;");
    exec_sql(db, "PRAGMA wal_autocheckpoint=0;");
    exec_sql(db, "CREATE TABLE SETTINGSDATA (ID INTEGER PRIMARY KEY, KEYWORD TEXT, VALUE TEXT);");
    exec_sql(db, "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT, VALUE TEXT);");
    exec_sql(db, "INSERT INTO SETTINGSDATA VALUES (1, 'device_provisioned', '0');");
    exec_sql(db, "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES (1, 'user_setup_complete', '0');");
    /* Checkpoint stale '0' state into main .db first. */
    exec_sql(db, "PRAGMA wal_checkpoint(TRUNCATE);");

    /* Commit '1' ONLY into -wal (autocheckpoint disabled, writer still open). */
    exec_sql(db, "UPDATE SETTINGSDATA SET VALUE='1' WHERE KEYWORD='device_provisioned';");
    exec_sql(db, "UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='1' WHERE KEYWORD='user_setup_complete';");
    struct stat wst;
    chk(stat(walp, &wst) == 0 && wst.st_size > 0, "wal file is non-empty");

    /* A. Live writer open */
    struct dij_prefs_stats st;
    int rc = run_prefs(dr, 0, &st);
    chk(rc == 0 && st.oobe_done_in_db == 1 && st.prefs_synced == 1,
        "wal_live: reads uncheckpointed dp=1/usc=1 and syncs prefs");
    chk(file_contains(sbp, "key=\"device_provisioned\">1</string>"),
        "wal_live: SceneBoard XML updated to 1");

    /* B. Abrupt B1 reboot simulation: copy .db + -wal with NO -shm */
    char dr2[512], dbd2[768], sbd2[768], dbp2[1024], walp2[1024], sbp2[1024];
    setup_case_dirs(base, "wal_noshm", dr2, sizeof(dr2), dbd2, sizeof(dbd2), sbd2, sizeof(sbd2));
    snprintf(dbp2, sizeof(dbp2), "%s/settingsdata.db", dbd2);
    snprintf(walp2, sizeof(walp2), "%s/settingsdata.db-wal", dbd2);
    snprintf(sbp2, sizeof(sbp2), "%s/OobePreferences_OobeManager", sbd2);
    copy_file(dbp, dbp2);
    copy_file(walp, walp2);
    write_file(sbp2, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<preferences version=\"1.0\">\n"
                     "  <string key=\"device_provisioned\">0</string>\n</preferences>\n");

    struct dij_prefs_stats st2;
    int rc2 = run_prefs(dr2, 0, &st2);
    chk(rc2 == 0 && st2.oobe_done_in_db == 1 && st2.prefs_synced == 1,
        "wal_noshm: replays uncheckpointed -wal without -shm");
    chk(file_contains(sbp2, "key=\"device_provisioned\">1</string>"),
        "wal_noshm: SceneBoard XML updated to 1");
    /* Verify live directory still has NO -shm created by our snapshot reader. */
    char shmp2[1024];
    snprintf(shmp2, sizeof(shmp2), "%s/settingsdata.db-shm", dbd2);
    struct stat shst;
    chk(stat(shmp2, &shst) != 0 && errno == ENOENT, "wal_noshm: no -shm touched in live dir");

    /* C. Verify stale main .db alone (without -wal) really is '0' */
    char dr3[512], dbd3[768], sbd3[768], dbp3[1024];
    setup_case_dirs(base, "wal_stale_only", dr3, sizeof(dr3), dbd3, sizeof(dbd3), sbd3, sizeof(sbd3));
    snprintf(dbp3, sizeof(dbp3), "%s/settingsdata.db", dbd3);
    copy_file(dbp, dbp3);
    struct dij_prefs_stats st3;
    int rc3 = run_prefs(dr3, 0, &st3);
    chk(rc3 == 0 && st3.oobe_done_in_db == 0, "wal_stale_only: main .db alone is indeed 0");

    /* D. Symlink -wal rejected with -ELOOP */
    char dr4[512], dbd4[768], sbd4[768], dbp4[1024], walp4[1024];
    setup_case_dirs(base, "wal_sym", dr4, sizeof(dr4), dbd4, sizeof(dbd4), sbd4, sizeof(sbd4));
    snprintf(dbp4, sizeof(dbp4), "%s/settingsdata.db", dbd4);
    snprintf(walp4, sizeof(walp4), "%s/settingsdata.db-wal", dbd4);
    copy_file(dbp, dbp4);
    chk(symlink(walp, walp4) == 0, "wal_sym symlink");
    struct dij_prefs_stats st4;
    int rc4 = run_prefs(dr4, 0, &st4);
    chk(rc4 == -ELOOP && st4.symlinks_rejected >= 1 && st4.oobe_done_in_db == 0,
        "wal_sym: symlink -wal rejected with -ELOOP");

    sqlite3_close(db);
}

static void test_rollback_journal(const char *base)
{
    char dr[512], dbd[768], sbd[768], dbp[1024], jrnp[1024];
    setup_case_dirs(base, "jrn_src", dr, sizeof(dr), dbd, sizeof(dbd), sbd, sizeof(sbd));
    snprintf(dbp, sizeof(dbp), "%s/settingsdata.db", dbd);
    snprintf(jrnp, sizeof(jrnp), "%s/settingsdata.db-journal", dbd);

    sqlite3 *db = NULL;
    chk(sqlite3_open(dbp, &db) == SQLITE_OK, "jrn open");
    exec_sql(db, "PRAGMA page_size=4096;");
    exec_sql(db, "PRAGMA journal_mode=DELETE;");
    exec_sql(db, "PRAGMA cache_size=2;");
    exec_sql(db, "CREATE TABLE SETTINGSDATA (ID INTEGER PRIMARY KEY, KEYWORD TEXT, VALUE TEXT);");
    exec_sql(db, "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT, VALUE TEXT);");
    exec_sql(db, "CREATE TABLE PAD (ID INTEGER PRIMARY KEY, B BLOB);");
    exec_sql(db, "INSERT INTO SETTINGSDATA VALUES (1, 'device_provisioned', '0');");
    exec_sql(db, "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES (1, 'user_setup_complete', '0');");

    /* Start uncommitted txn and spill dirty page with dp=1/usc=1 into main .db while
     * original '0' page stays in -journal (simulating power loss mid-commit). */
    exec_sql(db, "BEGIN IMMEDIATE;");
    exec_sql(db, "UPDATE SETTINGSDATA SET VALUE='1' WHERE KEYWORD='device_provisioned';");
    exec_sql(db, "UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='1' WHERE KEYWORD='user_setup_complete';");
    for (int i = 0; i < 40; ++i) {
        char q[128];
        snprintf(q, sizeof(q), "INSERT INTO PAD VALUES (%d, zeroblob(3000));", i + 1);
        exec_sql(db, q);
    }
    struct stat jst;
    chk(stat(jrnp, &jst) == 0 && jst.st_size > 0, "jrn: hot -journal created and non-empty");

    /* Copy .db + -journal into crash-sim dir */
    char dr2[512], dbd2[768], sbd2[768], dbp2[1024], jrnp2[1024];
    setup_case_dirs(base, "jrn_hot", dr2, sizeof(dr2), dbd2, sizeof(dbd2), sbd2, sizeof(sbd2));
    snprintf(dbp2, sizeof(dbp2), "%s/settingsdata.db", dbd2);
    snprintf(jrnp2, sizeof(jrnp2), "%s/settingsdata.db-journal", dbd2);
    copy_file(dbp, dbp2);
    copy_file(jrnp, jrnp2);

    struct dij_prefs_stats st2;
    int rc2 = run_prefs(dr2, 0, &st2);
    chk(rc2 == 0 && st2.oobe_done_in_db == 0,
        "jrn_hot: private snapshot rolls back uncommitted dp=1/usc=1 to 0");
    /* Verify live -journal was NOT deleted */
    chk(stat(jrnp2, &jst) == 0 && jst.st_size > 0, "jrn_hot: live -journal untouched");

    /* Dry-run with unset TMPDIR and non-empty -journal must return -EIO */
    const char *old_tmp = getenv("TMPDIR");
    char saved_tmp[1024] = {0};
    if (old_tmp) {
        snprintf(saved_tmp, sizeof(saved_tmp), "%s", old_tmp);
    }
    unsetenv("TMPDIR");
    struct dij_prefs_stats st_dry;
    int rc_dry = run_prefs(dr2, 1, &st_dry);
    chk(rc_dry == -EIO && st_dry.oobe_done_in_db == 0,
        "jrn_hot dry-run without TMPDIR returns -EIO");
    if (old_tmp) {
        setenv("TMPDIR", saved_tmp, 1);
    }

    /* Symlink -journal rejected with -ELOOP */
    char dr3[512], dbd3[768], sbd3[768], dbp3[1024], jrnp3[1024];
    setup_case_dirs(base, "jrn_sym", dr3, sizeof(dr3), dbd3, sizeof(dbd3), sbd3, sizeof(sbd3));
    snprintf(dbp3, sizeof(dbp3), "%s/settingsdata.db", dbd3);
    snprintf(jrnp3, sizeof(jrnp3), "%s/settingsdata.db-journal", dbd3);
    copy_file(dbp, dbp3);
    chk(symlink(jrnp, jrnp3) == 0, "jrn_sym symlink");
    struct dij_prefs_stats st3;
    int rc3 = run_prefs(dr3, 0, &st3);
    chk(rc3 == -ELOOP && st3.symlinks_rejected >= 1, "jrn_sym: rejected with -ELOOP");

    /* chmod 000 -journal rejected with -EACCES (when non-root) */
    if (geteuid() != 0) {
        char dr4[512], dbd4[768], sbd4[768], dbp4[1024], jrnp4[1024];
        setup_case_dirs(base, "jrn_eacces", dr4, sizeof(dr4), dbd4, sizeof(dbd4), sbd4, sizeof(sbd4));
        snprintf(dbp4, sizeof(dbp4), "%s/settingsdata.db", dbd4);
        snprintf(jrnp4, sizeof(jrnp4), "%s/settingsdata.db-journal", dbd4);
        copy_file(dbp, dbp4);
        copy_file(jrnp, jrnp4);
        chk(chmod(jrnp4, 0000) == 0, "jrn_eacces chmod 000");
        struct dij_prefs_stats st4;
        int rc4 = run_prefs(dr4, 0, &st4);
        chk(rc4 == -EACCES && st4.access_denied == 1, "jrn_eacces: returns -EACCES");
        (void)chmod(jrnp4, 0600);
    }

    exec_sql(db, "ROLLBACK;");
    sqlite3_close(db);
}

static void run_matrix_case(const char *base, const char *name,
                            const char *ddl_and_dml, int expect_done)
{
    char dr[512], dbd[768], sbd[768], dbp[1024], sbp[1024];
    setup_case_dirs(base, name, dr, sizeof(dr), dbd, sizeof(dbd), sbd, sizeof(sbd));
    snprintf(dbp, sizeof(dbp), "%s/settingsdata.db", dbd);
    snprintf(sbp, sizeof(sbp), "%s/OobePreferences_OobeManager", sbd);
    write_file(sbp, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<preferences version=\"1.0\">\n"
                    "  <string key=\"device_provisioned\">0</string>\n</preferences>\n");
    if (ddl_and_dml != NULL) {
        sqlite3 *db = NULL;
        chk(sqlite3_open(dbp, &db) == SQLITE_OK, name);
        exec_sql(db, ddl_and_dml);
        sqlite3_close(db);
    }
    struct dij_prefs_stats st;
    int rc = run_prefs(dr, 0, &st);
    char msg[256];
    snprintf(msg, sizeof(msg), "matrix[%s]: rc=%d done=%d (exp %d)", name, rc, st.oobe_done_in_db, expect_done);
    chk(rc == 0 && st.oobe_done_in_db == expect_done, msg);
    int xml_one = file_contains(sbp, "key=\"device_provisioned\">1</string>");
    snprintf(msg, sizeof(msg), "matrix[%s]: xml_one=%d (exp %d)", name, xml_one, expect_done);
    chk(xml_one == expect_done, msg);
}

static void test_table_and_ota_matrix(const char *base)
{
    /* USER_SETTINGSDATA_100 KEYWORD & KEY */
    run_matrix_case(base, "u100_kw",
        "CREATE TABLE USER_SETTINGSDATA_100 (KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO USER_SETTINGSDATA_100 VALUES ('device_provisioned','1'),('user_setup_complete','1');", 1);
    run_matrix_case(base, "u100_key",
        "CREATE TABLE USER_SETTINGSDATA_100 (KEY TEXT, VALUE TEXT);"
        "INSERT INTO USER_SETTINGSDATA_100 VALUES ('device_provisioned','1'),('user_setup_complete','1');", 1);
    /* SETTINGSDATA KEYWORD & KEY */
    run_matrix_case(base, "sd_kw",
        "CREATE TABLE SETTINGSDATA (KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA VALUES ('device_provisioned','1'),('user_setup_complete','1');", 1);
    run_matrix_case(base, "sd_key",
        "CREATE TABLE SETTINGSDATA (KEY TEXT, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA VALUES ('device_provisioned','1'),('user_setup_complete','1');", 1);
    /* USER_SETTINGSDATA_SECURE_100 holding both dp and usc */
    run_matrix_case(base, "sec100_both",
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEY TEXT, VALUE TEXT);"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('device_provisioned','1'),('user_setup_complete','1');", 1);
    /* 44s reboot race: dp=1, usc missing or 0, is_ota_finished=1 -> 1 */
    run_matrix_case(base, "race_ota_sd",
        "CREATE TABLE SETTINGSDATA (KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA VALUES ('device_provisioned','1'),('is_ota_finished','1');", 1);
    run_matrix_case(base, "race_ota_u100",
        "CREATE TABLE SETTINGSDATA (KEYWORD TEXT, VALUE TEXT);"
        "CREATE TABLE USER_SETTINGSDATA_100 (KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA VALUES ('device_provisioned','1');"
        "INSERT INTO USER_SETTINGSDATA_100 VALUES ('user_setup_complete','0'),('is_ota_finished','1');", 1);
    run_matrix_case(base, "race_ota_sec100_key",
        "CREATE TABLE USER_SETTINGSDATA_100 (KEY TEXT, VALUE TEXT);"
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEY TEXT, VALUE TEXT);"
        "INSERT INTO USER_SETTINGSDATA_100 VALUES ('device_provisioned','1');"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('is_ota_finished','1');", 1);

    /* Negative cases */
    run_matrix_case(base, "neg_dp1_usc0_no_ota",
        "CREATE TABLE SETTINGSDATA (KEYWORD TEXT, VALUE TEXT);"
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA VALUES ('device_provisioned','1');"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('user_setup_complete','0');", 0);
    run_matrix_case(base, "neg_dp1_usc0_ota0",
        "CREATE TABLE SETTINGSDATA (KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA VALUES ('device_provisioned','1'),('user_setup_complete','0'),('is_ota_finished','0');", 0);
    run_matrix_case(base, "neg_dp0_usc1_ota1",
        "CREATE TABLE SETTINGSDATA (KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA VALUES ('device_provisioned','0'),('user_setup_complete','1'),('is_ota_finished','1');", 0);
    run_matrix_case(base, "neg_empty_db",
        "CREATE TABLE SETTINGSDATA (KEYWORD TEXT, VALUE TEXT);", 0);
    run_matrix_case(base, "neg_missing_db", NULL, 0);
    run_matrix_case(base, "neg_null_val",
        "CREATE TABLE SETTINGSDATA (KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA VALUES ('device_provisioned',NULL),('is_ota_finished','1');", 0);
}

static void test_restricted_domain_and_dryrun(const char *base)
{
    char dr[512], dbd[768], sbd[768], dbp[1024], sbp[1024], ctxp[1024];
    setup_case_dirs(base, "restricted", dr, sizeof(dr), dbd, sizeof(dbd), sbd, sizeof(sbd));
    snprintf(dbp, sizeof(dbp), "%s/settingsdata.db", dbd);
    snprintf(sbp, sizeof(sbp), "%s/OobePreferences_OobeManager", sbd);
    snprintf(ctxp, sizeof(ctxp), "%s/restricted/fake_ctx", base);
    write_file(sbp, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<preferences version=\"1.0\">\n"
                    "  <string key=\"device_provisioned\">0</string>\n</preferences>\n");
    sqlite3 *db = NULL;
    chk(sqlite3_open(dbp, &db) == SQLITE_OK, "restricted open");
    exec_sql(db, "CREATE TABLE SETTINGSDATA (KEYWORD TEXT, VALUE TEXT);"
                 "INSERT INTO SETTINGSDATA VALUES ('device_provisioned','1'),('user_setup_complete','1');");
    sqlite3_close(db);

    write_file(ctxp, "u:r:dijun_init_sh:s0\n");
    setenv("DIJUN_TEST_SELINUX_CTX_FILE", ctxp, 1);
    struct dij_prefs_stats st;
    int rc = run_prefs(dr, 0, &st);
    chk(rc == 0 && st.oobe_done_in_db == 0 && st.prefs_synced == 0,
        "restricted dijun_init_sh skips /app settingsdata.db");
    chk(!file_contains(sbp, "key=\"device_provisioned\">1</string>"),
        "restricted dijun_init_sh leaves SceneBoard XML untouched");

    /* Switch to dijun_oobe_prefs: dry-run reports done & synced=1 without writing */
    write_file(ctxp, "u:r:dijun_oobe_prefs:s0\n");
    struct dij_prefs_stats st_dry;
    int rc_dry = run_prefs(dr, 1, &st_dry);
    chk(rc_dry == 0 && st_dry.oobe_done_in_db == 1 && st_dry.prefs_synced == 1,
        "dijun_oobe_prefs dry-run detects done=1");
    chk(!file_contains(sbp, "key=\"device_provisioned\">1</string>"),
        "dijun_oobe_prefs dry-run does not modify XML");

    /* Live run writes XML; second run reports prefs_unchanged=1 */
    struct dij_prefs_stats st_live, st_idem;
    chk(run_prefs(dr, 0, &st_live) == 0 && st_live.prefs_synced == 1,
        "dijun_oobe_prefs live run syncs XML");
    chk(file_contains(sbp, "key=\"device_provisioned\">1</string>"),
        "dijun_oobe_prefs live run wrote 1");
    chk(run_prefs(dr, 0, &st_idem) == 0 && st_idem.prefs_synced == 0 && st_idem.prefs_unchanged == 1,
        "dijun_oobe_prefs second run is idempotent");

    /* Oversized/corrupt XML fails closed (does not overwrite blindly) */
    unsetenv("DIJUN_TEST_SELINUX_CTX_FILE");
    char dr_bad[512], dbd_bad[768], sbd_bad[768], dbp_bad[1024], sbp_bad[1024];
    setup_case_dirs(base, "corrupt_xml", dr_bad, sizeof(dr_bad), dbd_bad, sizeof(dbd_bad), sbd_bad, sizeof(sbd_bad));
    snprintf(dbp_bad, sizeof(dbp_bad), "%s/settingsdata.db", dbd_bad);
    snprintf(sbp_bad, sizeof(sbp_bad), "%s/OobePreferences_OobeManager", sbd_bad);
    copy_file(dbp, dbp_bad);
    FILE *bf = fopen(sbp_bad, "wb");
    chk(bf != NULL, "corrupt_xml fopen");
    if (bf) {
        char chunk[4096];
        memset(chunk, 'X', sizeof(chunk));
        for (int i = 0; i < 40; ++i) {
            fwrite(chunk, 1, sizeof(chunk), bf);
        }
        fclose(bf);
    }
    struct dij_prefs_stats st_bad;
    (void)run_prefs(dr_bad, 0, &st_bad);
    chk(st_bad.prefs_synced == 0, "oversized corrupt XML fails closed (prefs_synced=0)");
}

static void test_guard_wal_and_ota(const char *base)
{
    char dr[512], dbd[768], sbd[768], dbp[1024], sbp[1024], pr[512];
    setup_case_dirs(base, "guard_ota_wal", dr, sizeof(dr), dbd, sizeof(dbd), sbd, sizeof(sbd));
    snprintf(dbp, sizeof(dbp), "%s/settingsdata.db", dbd);
    snprintf(sbp, sizeof(sbp), "%s/OobePreferences_OobeManager", sbd);
    snprintf(pr, sizeof(pr), "%s/guard_ota_wal/proc", base);
    mkdir_p(pr, 0755);
    write_file(sbp, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<preferences version=\"1.0\">\n"
                    "  <string key=\"device_provisioned\">0</string>\n</preferences>\n");

    sqlite3 *db = NULL;
    chk(sqlite3_open(dbp, &db) == SQLITE_OK, "guard wal open");
    exec_sql(db, "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;");
    exec_sql(db, "CREATE TABLE USER_SETTINGSDATA_100 (KEYWORD TEXT, VALUE TEXT);");
    exec_sql(db, "INSERT INTO USER_SETTINGSDATA_100 VALUES ('device_provisioned','0'),('is_ota_finished','0');");
    exec_sql(db, "PRAGMA wal_checkpoint(TRUNCATE);");
    exec_sql(db, "UPDATE USER_SETTINGSDATA_100 SET VALUE='1' WHERE KEYWORD IN ('device_provisioned','is_ota_finished');");

    /* 1. dry-run sync-prefs-only */
    struct dij_guard_opts gopt;
    struct dij_guard_stats gst;
    memset(&gopt, 0, sizeof(gopt));
    gopt.sync_prefs_only = 1;
    gopt.dry_run = 1;
    gopt.no_real_kill = 1;
    snprintf(gopt.data_root, sizeof(gopt.data_root), "%s", dr);
    snprintf(gopt.proc_root, sizeof(gopt.proc_root), "%s", pr);
    int rc = dij_oobe_guard_run(&gopt, &gst, NULL);
    chk(rc == 0 && gst.oobe_done_in_db == 1 && gst.prefs_synced == 1 && gst.restarts_sent == 0,
        "guard dry-run reads uncheckpointed WAL dp=1/ota=1");
    chk(!file_contains(sbp, "key=\"device_provisioned\">1</string>"),
        "guard dry-run leaves XML untouched");

    /* 2. watch mode with stop_flag=1 exits cleanly before running any tick */
    volatile sig_atomic_t stop_flag = 1;
    gopt.sync_prefs_only = 0;
    gopt.dry_run = 0;
    gopt.watch_sec = 30;
    gopt.poll_ms = 200;
    rc = dij_oobe_guard_run(&gopt, &gst, &stop_flag);
    chk(rc == 0 && gst.ticks == 0 && gst.restarts_sent == 0,
        "guard live watch with stop_flag=1 exits cleanly with 0 ticks");

    /* 3. single-shot heal-boot (stop_flag=0, watch_sec=0) syncs XML to 1 */
    stop_flag = 0;
    gopt.watch_sec = 0;
    rc = dij_oobe_guard_run(&gopt, &gst, &stop_flag);
    chk(rc == 0 && gst.oobe_done_in_db == 1 && gst.prefs_synced == 1 && gst.restarts_sent == 0,
        "guard live single-shot reads uncheckpointed WAL dp=1/ota=1");
    chk(file_contains(sbp, "key=\"device_provisioned\">1</string>"),
        "guard live syncs SceneBoard XML to 1");

    /* 4. watch mode after prefs already synced exits promptly on 1 tick */
    gopt.watch_sec = 10;
    gopt.poll_ms = 100;
    rc = dij_oobe_guard_run(&gopt, &gst, &stop_flag);
    chk(rc == 0 && gst.ticks == 1 && gst.oobe_done_in_db == 1 && gst.prefs_unchanged == 1 && gst.restarts_sent == 0,
        "guard live watch exits on 1 tick when already synced");

    sqlite3_close(db);
}

int main(int argc, char **argv)
{
    const char *base = (argc >= 2 && argv[1][0] != '\0') ? argv[1] : getenv("DIJUN_TEST_TMPDIR");
    if (!base || base[0] == '\0') {
        fprintf(stderr, "Usage: %s <scratch_dir>\n", argv[0]);
        return 2;
    }
    mkdir_p(base, 0755);
    int fd0 = count_open_fds();
    test_uncheckpointed_wal(base);
    test_rollback_journal(base);
    test_table_and_ota_matrix(base);
    test_restricted_domain_and_dryrun(base);
    test_guard_wal_and_ota(base);
    int fd1 = count_open_fds();
    chk(fd0 >= 0 && fd1 == fd0, "fd_delta == 0");
    printf("TEST_R8R9_LANE_A_OOBE_WAL=%s pass=%d fail=%d fd_delta=%d\n",
           (g_fail == 0) ? "PASS" : "FAIL", g_pass, g_fail, fd1 - fd0);
    return (g_fail == 0) ? 0 : 1;
}
