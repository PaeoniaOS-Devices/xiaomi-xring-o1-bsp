/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_mod12p3_init_sh_native_c.c - 3-Mode Host C Unit Test Suite
 * (Normal -O2 -D_FORTIFY_SOURCE=3 / ASan+UBSan+LSan / TSan, fd_delta == 0)
 *
 * Tests all 3 #12.3 native C11 dijun_init_sh binaries against real host
 * libsqlite3.so AND OHOS 12-slot sqlite3_export_symbols ABI:
 *   1. dijun_onemirror_aod_seed
 *   2. dijun_oobe_prefs_sync
 *   3. dijun_oobe_datashare_guard
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#define DIJUN_ONEMIRROR_AOD_NO_MAIN 1
#define DIJUN_OOBE_PREFS_NO_MAIN    1
#define DIJUN_OOBE_GUARD_NO_MAIN    1

#include "../src/init_sh/dijun_onemirror_aod_seed.c"
#include "../src/init_sh/dijun_oobe_prefs_sync.c"
#include "../src/init_sh/dijun_oobe_datashare_guard.c"

#include <sys/wait.h>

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
    if (!dp) return -1;
    int n = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
            n++;
        }
    }
    closedir(dp);
    return n;
}

static int mkdir_p_test(const char *dir)
{
    char buf[DIJ_SH_PATH_CAP];
    int n = snprintf(buf, sizeof(buf), "%s", dir);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return -1;
    for (char *p = buf + 1; *p != '\0'; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(buf, 0755);
            *p = '/';
        }
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

static int write_text_file(const char *path, const char *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    int rc = dij_write_all_fd(fd, data, len);
    close(fd);
    return rc;
}

static char *read_text_file(const char *path, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1U);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t off = 0U;
    while (off < sz) {
        ssize_t r = read(fd, buf + off, sz - off);
        if (r <= 0) break;
        off += (size_t)r;
    }
    close(fd);
    buf[off] = '\0';
    if (out_len) *out_len = off;
    return buf;
}

static int host_sql_exec(const struct dij_sql_vtable *vt, const char *db_path, const char *sql)
{
    dij_sqlite3 *db = NULL;
    if (vt->open_v2(db_path, &db, DIJ_SQLITE_OPEN_RW | 0x00000004 /* CREATE */, NULL) != 0 || !db) {
        if (db) (void)vt->close_db(db);
        return -1;
    }
    char *err = NULL;
    int rc = vt->exec_sql(db, sql, NULL, NULL, &err);
    if (err && vt->free_mem) vt->free_mem(err);
    (void)vt->close_db(db);
    return (rc == 0) ? 0 : -1;
}

static int host_sql_query(const struct dij_sql_vtable *vt, const char *db_path,
                          const char *sql, char *out, size_t cap, int *has_row)
{
    dij_sqlite3 *db = NULL;
    if (vt->open_v2(db_path, &db, DIJ_SQLITE_OPEN_RO, NULL) != 0 || !db) {
        if (db) (void)vt->close_db(db);
        return -1;
    }
    int rc = dij_sql_query_scalar_text(vt, db, sql, out, cap, has_row);
    (void)vt->close_db(db);
    return rc;
}

static void test_json_and_xml_rewriters(void)
{
    char out[DIJ_AOD_MAX_JSON_LEN + 64];

    /* Normal JSON with sibling fields */
    dij_aod_rewrite_state_switch_zero(
        "{\"switch\":1,\"displayMode\":2,\"startHour\":8,\"nested\":{\"switch\":1}}",
        out, sizeof(out));
    chk(strcmp(out, "{\"switch\":0,\"displayMode\":2,\"startHour\":8,\"nested\":{\"switch\":1}}") == 0,
        "JSON rewrite preserves sibling fields and nested switch");

    /* Escaped quotes and braces inside string values */
    dij_aod_rewrite_state_switch_zero(
        "{\"note\":\"a\\\"b}c{\\\\\",\"switch\" : \"1\", \"tail\":42}",
        out, sizeof(out));
    chk(strcmp(out, "{\"note\":\"a\\\"b}c{\\\\\",\"switch\":0, \"tail\":42}") == 0,
        "JSON rewrite handles escaped quotes/backslashes/braces and string switch value");

    /* Malformed / unclosed / missing switch -> fail closed to DEFAULT_AOD_STATE_OFF */
    dij_aod_rewrite_state_switch_zero("{not valid", out, sizeof(out));
    chk(strcmp(out, DIJ_AOD_DEFAULT_STATE_OFF) == 0, "JSON malformed fails closed");
    dij_aod_rewrite_state_switch_zero("{\"displayMode\":1}", out, sizeof(out));
    chk(strcmp(out, DIJ_AOD_DEFAULT_STATE_OFF) == 0, "JSON missing switch fails closed");
    dij_aod_rewrite_state_switch_zero("", out, sizeof(out));
    chk(strcmp(out, DIJ_AOD_DEFAULT_STATE_OFF) == 0, "JSON empty fails closed");

    /* Oversized (>4096 B) -> fail closed */
    char big[5000];
    memset(big, 'a', sizeof(big));
    memcpy(big, "{\"switch\":1,\"x\":\"", 17);
    memcpy(big + sizeof(big) - 3, "\"}", 3);
    dij_aod_rewrite_state_switch_zero(big, out, sizeof(out));
    chk(strcmp(out, DIJ_AOD_DEFAULT_STATE_OFF) == 0, "JSON oversized (>4096) fails closed");

    /* Concatenated invalid JSON {"switch":1}{"extra":1} -> fail closed */
    dij_aod_rewrite_state_switch_zero("{\"switch\":1}{\"extra\":1}", out, sizeof(out));
    chk(strcmp(out, DIJ_AOD_DEFAULT_STATE_OFF) == 0, "JSON concatenated trailing object fails closed");

    /* XML rewriter: multiline, minified, self-closing, missing key, absent/empty */
    size_t xlen = 0U;
    char *x1 = dij_oobe_rewrite_prefs_xml(
        "<?xml version=\"1.0\"?>\n<preferences version=\"1.0\">\n"
        "  <string key=\"other\">keep</string>\n"
        "  <string key=\"device_provisioned\">0</string>\n"
        "</preferences>\n", 147U, &xlen);
    chk(x1 != NULL && strstr(x1, "<string key=\"device_provisioned\">1</string>") != NULL &&
        strstr(x1, "<string key=\"other\">keep</string>") != NULL,
        "XML multiline rewrite preserves sibling key");
    free(x1);

    const char *mini = "<preferences version=\"1.0\"><string key=\"k\">v</string><string key=\"device_provisioned\"/></preferences>";
    char *x2 = dij_oobe_rewrite_prefs_xml(mini, strlen(mini), &xlen);
    chk(x2 != NULL && strstr(x2, "<string key=\"device_provisioned\">1</string>") != NULL &&
        strstr(x2, "<string key=\"k\">v</string>") != NULL,
        "XML minified self-closing rewrite");
    free(x2);

    const char *nokey = "<preferences version=\"1.0\">\n  <int key=\"foo\">7</int>\n</preferences>\n";
    char *x3 = dij_oobe_rewrite_prefs_xml(nokey, strlen(nokey), &xlen);
    chk(x3 != NULL && strstr(x3, "<string key=\"device_provisioned\">1</string>") != NULL &&
        strstr(x3, "<int key=\"foo\">7</int>") != NULL,
        "XML missing key insertion before </preferences>");
    free(x3);

    char *x4 = dij_oobe_rewrite_prefs_xml(NULL, 0U, &xlen);
    chk(x4 != NULL && strstr(x4, "<string key=\"device_provisioned\">1</string>") != NULL,
        "XML absent file default synthesis");
    free(x4);

    /* Whitespace-only / missing <preferences> fails closed to full valid XML */
    char *x5 = dij_oobe_rewrite_prefs_xml("   \n\t ", 6U, &xlen);
    chk(x5 != NULL && strstr(x5, "<preferences version=\"1.0\">") != NULL &&
        strstr(x5, "<string key=\"device_provisioned\">1</string>") != NULL,
        "XML whitespace-only synthesizes valid <preferences> header");
    free(x5);

    /* Multi-whitespace <string  key="device_provisioned">0</string> replaced in-place (zero dup) */
    const char *xms = "<preferences version=\"1.0\"><string  key=\"device_provisioned\">0</string></preferences>";
    char *x6 = dij_oobe_rewrite_prefs_xml(xms, strlen(xms), &xlen);
    const char *first_dp = x6 ? strstr(x6, "device_provisioned") : NULL;
    chk(x6 != NULL && first_dp != NULL && strstr(first_dp + 1, "device_provisioned") == NULL &&
        strstr(x6, "<string key=\"device_provisioned\">1</string>") != NULL,
        "XML multi-space tag replaced in place without duplication");
    free(x6);

    /* Unclosed <string key="device_provisioned">0</preferences> fails closed cleanly */
    const char *xbad = "<preferences version=\"1.0\"><string key=\"device_provisioned\">0</preferences>";
    char *x7 = dij_oobe_rewrite_prefs_xml(xbad, strlen(xbad), &xlen);
    chk(x7 != NULL && strstr(x7, "<string key=\"device_provisioned\">1</string>") != NULL &&
        strstr(x7, ">0") == NULL,
        "XML unclosed device_provisioned tag fails closed");
    free(x7);

    /* Strictly bounded non-NUL-terminated heap slice (ASan catches any strstr over-read!) */
    const char *slice_src = "<preferences version=\"1.0\"><string key=\"device_provisioned\">0</string></preferences>";
    size_t slen = strlen(slice_src);
    char *non_nul = (char *)malloc(slen);
    chk(non_nul != NULL, "Allocate exact non-NUL XML slice");
    if (non_nul != NULL) {
        memcpy(non_nul, slice_src, slen);
        char *x8 = dij_oobe_rewrite_prefs_xml(non_nul, slen, &xlen);
        chk(x8 != NULL && strstr(x8, "<string key=\"device_provisioned\">1</string>") != NULL,
            "XML rewriter handles exact non-NUL-terminated buffer without OOB read");
        free(x8);
        free(non_nul);
    }
}

static void test_aod_seed_suite(const char *wd, const struct dij_sql_vtable *vt)
{
    char root[DIJ_SH_PATH_CAP], d1[DIJ_SH_PATH_CAP], d2[DIJ_SH_PATH_CAP];
    char db1[DIJ_SH_PATH_CAP], db2[DIJ_SH_PATH_CAP], corrupt[DIJ_SH_PATH_CAP];
    snprintf(root, sizeof(root), "%s/aod_root", wd);
    snprintf(d1, sizeof(d1), "%s/data/app/el1/0/database/com.ohos.settingsdata/entry/rdb", root);
    snprintf(d2, sizeof(d2), "%s/data/app/el2/100/database/com.ohos.settingsdata/rdb", root);
    chk(mkdir_p_test(d1) == 0 && mkdir_p_test(d2) == 0, "AOD mkdir test dirs");

    snprintf(db1, sizeof(db1), "%s/settingsdata.db", d1);
    snprintf(db2, sizeof(db2), "%s/global_settings_user.db", d2);
    snprintf(corrupt, sizeof(corrupt), "%s/settingsdata_bad.db", d1);

    chk(host_sql_exec(vt, db1,
        "PRAGMA journal_mode=WAL;"
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES "
        "('aod_switch', '1'),"
        "('settings.sceneboard.aod_state', '{\"switch\":1,\"displayMode\":3,\"aodOperate\":1}');") == 0,
        "AOD create EL1 DB");

    /* EL2 DB using KEY column and missing aod_switch row */
    chk(host_sql_exec(vt, db2,
        "CREATE TABLE USER_SETTINGSDATA_SECURE (ID INTEGER PRIMARY KEY, KEY TEXT UNIQUE, VALUE TEXT);"
        "INSERT INTO USER_SETTINGSDATA_SECURE (KEY, VALUE) VALUES "
        "('settings.sceneboard.aod_state', '{\"switch\":1,\"startHour\":9}');") == 0,
        "AOD create EL2 DB");

    /* Malformed/corrupt DB must fail safely without aborting valid DBs */
    chk(write_text_file(corrupt, "NOT_A_SQLITE_FILE_CORRUPT_HEADER_12345", 38U) == 0,
        "AOD create corrupt DB");

    /* Symlink decoy DB inside rdb/ must be rejected */
    char outside[DIJ_SH_PATH_CAP], symdb[DIJ_SH_PATH_CAP];
    snprintf(outside, sizeof(outside), "%s/outside_db.db", wd);
    chk(host_sql_exec(vt, outside,
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT UNIQUE, VALUE TEXT);"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 VALUES ('aod_switch', '1');") == 0,
        "AOD create outside DB");
    snprintf(symdb, sizeof(symdb), "%s/settingsdata_sym.db", d1);
    chk(symlink(outside, symdb) == 0, "AOD create symlink DB");

    /* 1. Dry-run must NOT mutate DB or create sentinel */
    struct dij_aod_opts opts;
    struct dij_aod_stats st;
    memset(&opts, 0, sizeof(opts));
    opts.dry_run = 1;
    opts.poll_ms = 200;
    snprintf(opts.root_pfx, sizeof(opts.root_pfx), "%s", root);
    chk(dij_aod_run(&opts, &st, NULL) == 0, "AOD dry-run returns 0");
    chk(st.tables_matched == 2 && st.rows_updated == 4 && st.symlinks_rejected >= 1,
        "AOD dry-run detects 2 tables, 4 updates, >=1 symlink");
    char qv[512]; int hr = 0;
    chk(host_sql_query(vt, db1, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       qv, sizeof(qv), &hr) == 0 && strcmp(qv, "1") == 0,
        "AOD dry-run left live DB unmodified");

    /* 2. Real apply */
    opts.dry_run = 0;
    chk(dij_aod_run(&opts, &st, NULL) == 0, "AOD apply returns 0");
    chk(st.tables_seeded == 2 && st.rows_updated == 4 && st.symlinks_rejected >= 1,
        "AOD apply seeded 2 tables, updated 4 rows, rejected symlink");
    chk(host_sql_query(vt, db1, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       qv, sizeof(qv), &hr) == 0 && strcmp(qv, "0") == 0,
        "AOD EL1 aod_switch == 0");
    chk(host_sql_query(vt, db1, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='settings.sceneboard.aod_state';",
                       qv, sizeof(qv), &hr) == 0 &&
        strcmp(qv, "{\"switch\":0,\"displayMode\":3,\"aodOperate\":1}") == 0,
        "AOD EL1 aod_state preserved displayMode=3 & aodOperate=1");
    chk(host_sql_query(vt, db2, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE WHERE KEY='aod_switch';",
                       qv, sizeof(qv), &hr) == 0 && strcmp(qv, "0") == 0,
        "AOD EL2 inserted aod_switch=0");
    chk(host_sql_query(vt, outside, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       qv, sizeof(qv), &hr) == 0 && strcmp(qv, "1") == 0,
        "AOD symlink escape target outside DB untouched");

    /* 3. Idempotent second run skips via sentinel */
    chk(dij_aod_run(&opts, &st, NULL) == 0, "AOD second run returns 0");
    chk(st.tables_skipped_sentinel == 2 && st.rows_updated == 0 && st.tables_seeded == 0,
        "AOD second run idempotent skip via sentinel");

    /* 4. Corrupt sentinel heals cleanly */
    char sfile[DIJ_SH_PATH_CAP];
    snprintf(sfile, sizeof(sfile), "%s/data/vendor/dijun/.onemirror_aod_seeded_v1", root);
    chk(write_text_file(sfile, "GARBAGE_SENTINEL\n../escape::BAD\n", 32U) == 0, "Corrupt sentinel");
    chk(dij_aod_run(&opts, &st, NULL) == 0, "AOD run heals corrupt sentinel");
    chk(st.sentinel_healed == 1 && st.rows_unchanged == 4 && st.rows_updated == 0,
        "AOD healed sentinel & confirmed 4 unchanged rows");

    /* 5. Restore round-trip */
    opts.restore_mode = 1;
    chk(dij_aod_run(&opts, &st, NULL) == 0 && st.restored_rows == 4, "AOD restore 4 rows");
    chk(host_sql_query(vt, db1, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       qv, sizeof(qv), &hr) == 0 && strcmp(qv, "1") == 0,
        "AOD restore brought back aod_switch=1");
    chk(host_sql_query(vt, db2, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE WHERE KEY='aod_switch';",
                       qv, sizeof(qv), &hr) == 0 && hr == 0,
        "AOD restore deleted newly-inserted EL2 aod_switch row");

    /* 6. Explicit --db single-DB mode + symlink DATA_ROOT refusal */
    memset(&opts, 0, sizeof(opts));
    opts.poll_ms = 200;
    snprintf(opts.root_pfx, sizeof(opts.root_pfx), "%s", root);
    snprintf(opts.explicit_db, sizeof(opts.explicit_db), "%s", db1);
    opts.force = 1;
    chk(dij_aod_run(&opts, &st, NULL) == 0 && st.rows_updated == 2,
        "AOD --db explicit single-DB mode updated 2 rows");

    char sym_root[DIJ_SH_PATH_CAP];
    snprintf(sym_root, sizeof(sym_root), "%s/sym_data_root", wd);
    chk(symlink(root, sym_root) == 0, "Create symlink data_root");
    memset(&opts, 0, sizeof(opts));
    opts.poll_ms = 200;
    snprintf(opts.data_root, sizeof(opts.data_root), "%s", sym_root);
    chk(dij_aod_run(&opts, &st, NULL) == -ELOOP && st.symlinks_rejected >= 1,
        "AOD rejects symlink data_root with -ELOOP");

    /* 7. Missing directories -> clean 0 */
    memset(&opts, 0, sizeof(opts));
    opts.poll_ms = 200;
    snprintf(opts.data_root, sizeof(opts.data_root), "%s/nonexistent_empty_data", wd);
    chk(mkdir_p_test(opts.data_root) == 0, "Create empty data_root");
    chk(dij_aod_run(&opts, &st, NULL) == 0 && st.tables_matched == 0 && st.rows_updated == 0,
        "AOD missing subdirs cleanly PASS with 0 matched");

    /* 8. Table missing VALUE column must fail query safely (0 seeded, 0 updated in dry-run & apply) */
    char bad_root[DIJ_SH_PATH_CAP], bad_dir[DIJ_SH_PATH_CAP], bad_db[DIJ_SH_PATH_CAP];
    snprintf(bad_root, sizeof(bad_root), "%s/aod_missing_valcol", wd);
    snprintf(bad_dir, sizeof(bad_dir), "%s/data/app/el1/0/database/com.ohos.settingsdata/entry/rdb", bad_root);
    chk(mkdir_p_test(bad_dir) == 0, "Create missing-VALUE-col test dir");
    snprintf(bad_db, sizeof(bad_db), "%s/settingsdata.db", bad_dir);
    chk(host_sql_exec(vt, bad_db,
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (KEYWORD TEXT UNIQUE);") == 0,
        "Create table without VALUE column");
    memset(&opts, 0, sizeof(opts));
    opts.dry_run = 1;
    opts.poll_ms = 200;
    snprintf(opts.root_pfx, sizeof(opts.root_pfx), "%s", bad_root);
    chk(dij_aod_run(&opts, &st, NULL) == 0 && st.tables_seeded == 0 && st.rows_updated == 0,
        "AOD dry-run refuses table missing VALUE column (0 seeded, 0 updated)");
    opts.dry_run = 0;
    chk(dij_aod_run(&opts, &st, NULL) == 0 && st.tables_seeded == 0 && st.rows_updated == 0,
        "AOD apply refuses table missing VALUE column (0 seeded, 0 updated)");
}

static void test_oobe_prefs_and_guard_suite(const char *wd, const struct dij_sql_vtable *vt)
{
    char root[DIJ_SH_PATH_CAP], dr[DIJ_SH_PATH_CAP];
    char sdb_dir[DIJ_SH_PATH_CAP], sdb_p[DIJ_SH_PATH_CAP];
    char pref1_dir[DIJ_SH_PATH_CAP], pref2_dir[DIJ_SH_PATH_CAP];
    char pref1[DIJ_SH_PATH_CAP], pref2[DIJ_SH_PATH_CAP], pref1_bak[DIJ_SH_PATH_CAP];
    char mdb_dir[DIJ_SH_PATH_CAP], mdb_p[DIJ_SH_PATH_CAP];
    char proc_dir[DIJ_SH_PATH_CAP], p1[DIJ_SH_PATH_CAP], p2[DIJ_SH_PATH_CAP];

    snprintf(root, sizeof(root), "%s/oobe_root", wd);
    snprintf(dr, sizeof(dr), "%s/data", root);
    snprintf(sdb_dir, sizeof(sdb_dir), "%s/app/el1/0/database/com.ohos.settingsdata/entry/rdb", dr);
    snprintf(pref1_dir, sizeof(pref1_dir), "%s/app/el1/0/base/com.ohos.sceneboard/haps/phone_sceneboard/preferences", dr);
    snprintf(pref2_dir, sizeof(pref2_dir), "%s/app/el1/0/base/com.ohos.sceneboard/preferences", dr);
    snprintf(mdb_dir, sizeof(mdb_dir), "%s/service/el1/public/database/distributeddata/meta/aa/single_ver/main", dr);
    snprintf(proc_dir, sizeof(proc_dir), "%s/mock_proc", wd);
    snprintf(p1, sizeof(p1), "%s/5150", proc_dir);
    snprintf(p2, sizeof(p2), "%s/5151", proc_dir);

    chk(mkdir_p_test(sdb_dir) == 0 && mkdir_p_test(pref1_dir) == 0 &&
        mkdir_p_test(pref2_dir) == 0 && mkdir_p_test(mdb_dir) == 0 &&
        mkdir_p_test(p1) == 0 && mkdir_p_test(p2) == 0,
        "OOBE mkdir test tree");

    snprintf(sdb_p, sizeof(sdb_p), "%s/settingsdata.db", sdb_dir);
    snprintf(pref1, sizeof(pref1), "%s/OobePreferences_OobeManager", pref1_dir);
    snprintf(pref1_bak, sizeof(pref1_bak), "%s/OobePreferences_OobeManager.bak", pref1_dir);
    snprintf(pref2, sizeof(pref2), "%s/OobePreferences_OobeManager", pref2_dir);
    snprintf(mdb_p, sizeof(mdb_p), "%s/gen_natural_store.db", mdb_dir);

    /* Create settingsdata.db with OOBE incomplete first (dp=1, usc=0) */
    chk(host_sql_exec(vt, sdb_p,
        "PRAGMA journal_mode=WAL;"
        "CREATE TABLE SETTINGSDATA (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA (KEYWORD, VALUE) VALUES ('device_provisioned', '1');"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('user_setup_complete', '0');") == 0,
        "OOBE create incomplete settingsdata.db");

    const char *xml0 =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<preferences version=\"1.0\">\n"
        "    <string key=\"sibling\">ok</string>\n"
        "    <string key=\"device_provisioned\">0</string>\n"
        "</preferences>\n";
    chk(write_text_file(pref1, xml0, strlen(xml0)) == 0, "Write pref1=0");
    chk(write_text_file(pref1_bak, xml0, strlen(xml0)) == 0, "Write stale pref1.bak");

    /* 1. Prefs sync must NOT touch XML when OOBE incomplete */
    struct dij_prefs_opts popts;
    struct dij_prefs_stats pst;
    memset(&popts, 0, sizeof(popts));
    snprintf(popts.root_pfx, sizeof(popts.root_pfx), "%s", root);
    chk(dij_oobe_prefs_sync_run(&popts, &pst) == 0 &&
        pst.oobe_done_in_db == 0 && pst.prefs_synced == 0,
        "Prefs sync skips when user_setup_complete=0");

    /* 2. Complete OOBE in settingsdata.db -> prefs sync updates both XMLs + removes stale .bak */
    chk(host_sql_exec(vt, sdb_p,
        "UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='1' WHERE KEYWORD='user_setup_complete';") == 0,
        "OOBE mark user_setup_complete=1");
    chk(dij_oobe_prefs_sync_run(&popts, &pst) == 0 &&
        pst.oobe_done_in_db == 1 && pst.prefs_synced == 2,
        "Prefs sync updated both SceneBoard XMLs");
    char *t1 = read_text_file(pref1, NULL);
    char *t2 = read_text_file(pref2, NULL);
    chk(t1 != NULL && strstr(t1, "<string key=\"device_provisioned\">1</string>") != NULL &&
        strstr(t1, "<string key=\"sibling\">ok</string>") != NULL,
        "Pref1 updated to 1 preserving sibling key");
    chk(t2 != NULL && strstr(t2, "<string key=\"device_provisioned\">1</string>") != NULL,
        "Pref2 created with device_provisioned=1");
    free(t1);
    free(t2);
    struct stat bst;
    chk(lstat(pref1_bak, &bst) != 0 && errno == ENOENT, "Stale .bak removed");

    /* 3. Idempotent second run */
    chk(dij_oobe_prefs_sync_run(&popts, &pst) == 0 &&
        pst.oobe_done_in_db == 1 && pst.prefs_synced == 0 && pst.prefs_unchanged == 2,
        "Prefs sync second run idempotent (synced=0 unchanged=2)");

    /* 4. Symlink escape in haps/ rejected cleanly */
    char sym_hap[DIJ_SH_PATH_CAP];
    snprintf(sym_hap, sizeof(sym_hap), "%s/app/el1/0/base/com.ohos.sceneboard/haps/evil_sym", dr);
    chk(symlink("/tmp", sym_hap) == 0, "Create evil symlink in haps/");
    chk(dij_oobe_prefs_sync_run(&popts, &pst) == 0 && pst.symlinks_rejected >= 1,
        "Prefs sync rejected symlink under haps/");

    /* 5. Guard with broken distributeddata meta -> matches exact PID 5150 (not decoy 5151!) */
    chk(host_sql_exec(vt, mdb_p,
        "CREATE TABLE sync_data (key BLOB PRIMARY KEY, value BLOB, flag INTEGER);"
        "CREATE TABLE local_data (key BLOB PRIMARY KEY, value BLOB, timestamp INTEGER, hash_key BLOB);"
        "INSERT INTO sync_data VALUES (CAST('KvStoreMetaData###d0###0###default###com.ohos.other###other' AS BLOB), X'7B7D', 0);"
        "INSERT INTO local_data VALUES (CAST('KvStoreMetaData###d0###0###default###com.ohos.other###other###/p' AS BLOB), X'7B7D', 0, X'00');") == 0,
        "Guard create broken meta DB");

    /* Put decoy at 5150? No: decoy at 5151, real at 5150 (and verify decoy alone is NOT matched) */
    char fpath[DIJ_SH_PATH_CAP];
    snprintf(fpath, sizeof(fpath), "%s/comm", p2);
    chk(write_text_file(fpath, "os.settingsdata\n", 16U) == 0, "Write decoy comm");
    snprintf(fpath, sizeof(fpath), "%s/cmdline", p2);
    chk(write_text_file(fpath, "com.ohos.settingsdata.decoy\0", 28U) == 0, "Write decoy cmdline");

    struct dij_guard_opts gopts;
    struct dij_guard_stats gst;
    memset(&gopts, 0, sizeof(gopts));
    gopts.poll_ms = 100;
    gopts.max_restarts = 2;
    gopts.cooldown_sec = 0;
    gopts.no_sdb_heal_sec = 0;
    gopts.no_real_kill = 1;
    snprintf(gopts.root_pfx, sizeof(gopts.root_pfx), "%s", root);
    snprintf(gopts.proc_root, sizeof(gopts.proc_root), "%s", proc_dir);

    chk(dij_oobe_guard_run(&gopts, &gst, NULL) == 0 &&
        strcmp(gst.meta_state, "missing_settingsdata_meta") == 0 && gst.restarts_sent == 0,
        "Guard rejected decoy com.ohos.settingsdata.decoy");

    /* Now add exact match PID 5150 */
    snprintf(fpath, sizeof(fpath), "%s/comm", p1);
    chk(write_text_file(fpath, "os.settingsdata\n", 16U) == 0, "Write exact comm");
    snprintf(fpath, sizeof(fpath), "%s/cmdline", p1);
    chk(write_text_file(fpath, "com.ohos.settingsdata\0--worker\0", 31U) == 0, "Write exact cmdline");

    chk(dij_oobe_guard_run(&gopts, &gst, NULL) == 0 &&
        strcmp(gst.meta_state, "restarted_settingsdata") == 0 &&
        gst.restarts_sent == 1 && gst.last_killed_pid == 5150,
        "Guard matched exact PID 5150 and recorded restart");

    /* 6. Real kill(SIGTERM) on a harmless forked sleeping child in mock /proc */
    pid_t child = fork();
    if (child == 0) {
        for (;;) {
            pause();
        }
        _exit(0);
    }
    chk(child > 1, "Forked target child for real SIGTERM test");
    if (child > 1) {
        char proc_real[DIJ_SH_PATH_CAP], cpdir[DIJ_SH_PATH_CAP];
        snprintf(proc_real, sizeof(proc_real), "%s/mock_proc_real", wd);
        snprintf(cpdir, sizeof(cpdir), "%s/%ld", proc_real, (long)child);
        chk(mkdir_p_test(cpdir) == 0, "Create child mock proc dir");
        snprintf(fpath, sizeof(fpath), "%s/cmdline", cpdir);
        chk(write_text_file(fpath, "com.ohos.settingsdata\0", 22U) == 0, "Write child cmdline");

        struct dij_guard_opts g2 = gopts;
        g2.no_real_kill = 0;
        snprintf(g2.proc_root, sizeof(g2.proc_root), "%s", proc_real);
        chk(dij_oobe_guard_run(&g2, &gst, NULL) == 0 &&
            gst.restarts_sent == 1 && gst.last_killed_pid == (int)child,
            "Guard issued real kill(SIGTERM) to target child");
        int wst = 0;
        pid_t wp = waitpid(child, &wst, 0);
        chk(wp == child && WIFSIGNALED(wst) && WTERMSIG(wst) == SIGTERM,
            "Target child terminated cleanly by SIGTERM");
    }

    /* 7. Healthy meta DB -> meta=healthy, restarts=0 */
    chk(host_sql_exec(vt, mdb_p,
        "INSERT INTO sync_data VALUES (CAST('KvStoreMetaData###d0###0###default###com.ohos.settingsdata###settingsdata' AS BLOB), X'7B7D', 0);"
        "INSERT INTO local_data VALUES (CAST('KvStoreMetaData###d0###0###default###com.ohos.settingsdata###settingsdata###/p' AS BLOB), X'7B7D', 0, X'01');") == 0,
        "Guard populate healthy settingsdata meta");
    chk(dij_oobe_guard_run(&gopts, &gst, NULL) == 0 &&
        strcmp(gst.meta_state, "healthy") == 0 && gst.restarts_sent == 0,
        "Guard detects healthy meta DB with 0 restarts");

    /* 8. Corrupt meta DB -> fails safely without crash (waiting_meta_schema) */
    char corrupt_mdb[DIJ_SH_PATH_CAP];
    snprintf(corrupt_mdb, sizeof(corrupt_mdb), "%s/corrupt_meta.db", wd);
    chk(write_text_file(corrupt_mdb, "CORRUPT_META_DB_PAYLOAD", 23U) == 0, "Write corrupt meta DB");
    struct dij_guard_opts gcor = gopts;
    snprintf(gcor.explicit_meta_db, sizeof(gcor.explicit_meta_db), "%s", corrupt_mdb);
    chk(dij_oobe_guard_run(&gcor, &gst, NULL) == 0 &&
        strcmp(gst.meta_state, "waiting_meta_schema") == 0 && gst.restarts_sent == 0,
        "Guard handles corrupt meta DB fail-closed");

    /* 9. Oversized (>128 KiB) existing OobePreferences_OobeManager must NOT be clobbered! */
    char ov_dir[DIJ_SH_PATH_CAP], ov_pf[DIJ_SH_PATH_CAP];
    snprintf(ov_dir, sizeof(ov_dir), "%s/oobe_oversized_pref", wd);
    chk(mkdir_p_test(ov_dir) == 0, "Create oversized prefs test dir");
    snprintf(ov_pf, sizeof(ov_pf), "%s/OobePreferences_OobeManager", ov_dir);
    int ovfd = open(ov_pf, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    chk(ovfd >= 0, "Open oversized prefs file");
    if (ovfd >= 0) {
        const char *oh = "<?xml version=\"1.0\"?><preferences version=\"1.0\"><string key=\"precious\">KEEP</string>";
        (void)dij_write_all_fd(ovfd, oh, strlen(oh));
        char pad[1024];
        memset(pad, ' ', sizeof(pad));
        for (int k = 0; k < 140; ++k) {
            (void)dij_write_all_fd(ovfd, pad, sizeof(pad));
        }
        const char *of = "<string key=\"device_provisioned\">1</string></preferences>\n";
        (void)dij_write_all_fd(ovfd, of, strlen(of));
        close(ovfd);
    }
    struct stat ov_st_before, ov_st_after;
    chk(lstat(ov_pf, &ov_st_before) == 0 && ov_st_before.st_size > (off_t)DIJ_OOBE_MAX_XML_BYTES,
        "Oversized prefs file created (>128 KiB)");
    int ov_dfd = open(ov_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int ov_sync = 0, ov_unch = 0, ov_sym = 0;
    int ov_rc = (ov_dfd >= 0) ? dij_oobe_sync_one_prefs_at(ov_dfd, 0, &ov_sync, &ov_unch, &ov_sym) : -1;
    if (ov_dfd >= 0) close(ov_dfd);
    chk(ov_rc == -EIO && ov_sync == 0 && lstat(ov_pf, &ov_st_after) == 0 &&
        ov_st_after.st_size == ov_st_before.st_size,
        "Oversized existing OobePreferences fails closed without clobbering");

    /* 10. O_PATH saved_cwd works cleanly when process cwd is "/" (PID 1 init condition) */
    int orig_cwd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    chk(orig_cwd >= 0, "Open current dir with O_PATH");
    if (orig_cwd >= 0) {
        chk(chdir("/") == 0, "chdir to / simulating PID 1 init");
        struct dij_prefs_stats pst_rootcwd;
        chk(dij_oobe_prefs_sync_run(&popts, &pst_rootcwd) == 0 && pst_rootcwd.oobe_done_in_db == 1 &&
            pst_rootcwd.access_denied == 0,
            "SQLite RO snapshot succeeds when cwd == / (O_PATH saved_cwd)");
        chk(fchdir(orig_cwd) == 0, "Restore cwd via fchdir(O_PATH)");
        close(orig_cwd);
    }

    /* 11. True ENOENT (clean empty /data) returns 0 with access_denied==0 (distinct from EACCES) */
    char empty_root[DIJ_SH_PATH_CAP], empty_dr[DIJ_SH_PATH_CAP];
    snprintf(empty_root, sizeof(empty_root), "%s/oobe_empty_root", wd);
    snprintf(empty_dr, sizeof(empty_dr), "%s/data", empty_root);
    chk(mkdir_p_test(empty_dr) == 0, "Create clean empty /data for ENOENT test");
    struct dij_prefs_opts popts_empty;
    struct dij_prefs_stats pst_empty;
    memset(&popts_empty, 0, sizeof(popts_empty));
    snprintf(popts_empty.root_pfx, sizeof(popts_empty.root_pfx), "%s", empty_root);
    chk(dij_oobe_prefs_sync_run(&popts_empty, &pst_empty) == 0 &&
        pst_empty.oobe_done_in_db == 0 && pst_empty.prefs_synced == 0 &&
        pst_empty.access_denied == 0,
        "Prefs sync clean ENOENT returns 0 with access_denied=0");

    struct dij_guard_opts gopts_empty = gopts;
    struct dij_guard_stats gst_empty;
    snprintf(gopts_empty.root_pfx, sizeof(gopts_empty.root_pfx), "%s", empty_root);
    gopts_empty.explicit_db[0] = '\0';
    gopts_empty.explicit_meta_db[0] = '\0';
    chk(dij_oobe_guard_run(&gopts_empty, &gst_empty, NULL) == 0 &&
        strcmp(gst_empty.meta_state, "waiting_settingsdata_db") == 0 &&
        gst_empty.restarts_sent == 0 && gst_empty.access_denied == 0,
        "Guard clean ENOENT returns waiting_settingsdata_db with access_denied=0");

    /* 12-16. Explicit EACCES negative matrix (non-root host process enforces DAC 000/0555) */
    if (geteuid() != 0U) {
        char eacc_root[DIJ_SH_PATH_CAP], eacc_dr[DIJ_SH_PATH_CAP];
        char eacc_sd_pkg[DIJ_SH_PATH_CAP], eacc_sdb_dir[DIJ_SH_PATH_CAP], eacc_sdb[DIJ_SH_PATH_CAP];
        char eacc_sb_pref_dir[DIJ_SH_PATH_CAP], eacc_sb_pref[DIJ_SH_PATH_CAP];
        char eacc_mdb_root[DIJ_SH_PATH_CAP], eacc_mdb_dir[DIJ_SH_PATH_CAP], eacc_mdb[DIJ_SH_PATH_CAP];
        char eacc_status[DIJ_SH_PATH_CAP];

        snprintf(eacc_root, sizeof(eacc_root), "%s/oobe_eacces_root", wd);
        snprintf(eacc_dr, sizeof(eacc_dr), "%s/data", eacc_root);
        snprintf(eacc_sd_pkg, sizeof(eacc_sd_pkg), "%s/app/el1/0/database/com.ohos.settingsdata", eacc_dr);
        snprintf(eacc_sdb_dir, sizeof(eacc_sdb_dir), "%s/entry/rdb", eacc_sd_pkg);
        snprintf(eacc_sdb, sizeof(eacc_sdb), "%s/settingsdata.db", eacc_sdb_dir);
        snprintf(eacc_sb_pref_dir, sizeof(eacc_sb_pref_dir),
                 "%s/app/el1/0/base/com.ohos.sceneboard/preferences", eacc_dr);
        snprintf(eacc_sb_pref, sizeof(eacc_sb_pref), "%s/OobePreferences_OobeManager", eacc_sb_pref_dir);
        snprintf(eacc_mdb_root, sizeof(eacc_mdb_root),
                 "%s/service/el1/public/database/distributeddata/meta", eacc_dr);
        snprintf(eacc_mdb_dir, sizeof(eacc_mdb_dir), "%s/aa/single_ver/main", eacc_mdb_root);
        snprintf(eacc_mdb, sizeof(eacc_mdb), "%s/gen_natural_store.db", eacc_mdb_dir);
        snprintf(eacc_status, sizeof(eacc_status), "%s/vendor/dijun/oobe_eacces.status", eacc_dr);

        chk(mkdir_p_test(eacc_sdb_dir) == 0 && mkdir_p_test(eacc_sb_pref_dir) == 0 &&
            mkdir_p_test(eacc_mdb_dir) == 0,
            "EACCES mkdir test tree");
        chk(host_sql_exec(vt, eacc_sdb,
            "CREATE TABLE SETTINGSDATA (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
            "INSERT INTO SETTINGSDATA (KEYWORD, VALUE) VALUES ('device_provisioned', '1');"
            "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('user_setup_complete', '1');") == 0,
            "EACCES create OOBE-done settingsdata.db");
        chk(write_text_file(eacc_sb_pref, xml0, strlen(xml0)) == 0, "EACCES create SceneBoard pref=0");
        /* Plant BROKEN distributeddata meta DB (missing settingsdata entry) so any EACCES->ENOENT
         * misclassification would falsely fire guard_try_bounded_restart against PID 5150! */
        chk(host_sql_exec(vt, eacc_mdb,
            "CREATE TABLE sync_data (key BLOB PRIMARY KEY, value BLOB, flag INTEGER);"
            "CREATE TABLE local_data (key BLOB PRIMARY KEY, value BLOB, timestamp INTEGER, hash_key BLOB);"
            "INSERT INTO sync_data VALUES (CAST('KvStoreMetaData###d0###0###default###com.ohos.other###other' AS BLOB), X'7B7D', 0);") == 0,
            "EACCES create broken distributeddata meta DB");

        struct dij_prefs_opts epopts;
        struct dij_prefs_stats epst;
        memset(&epopts, 0, sizeof(epopts));
        snprintf(epopts.root_pfx, sizeof(epopts.root_pfx), "%s", eacc_root);
        snprintf(epopts.status_file, sizeof(epopts.status_file), "%s", eacc_status);

        struct dij_guard_opts egopts = gopts;
        struct dij_guard_stats egst;
        snprintf(egopts.root_pfx, sizeof(egopts.root_pfx), "%s", eacc_root);
        egopts.explicit_db[0] = '\0';
        egopts.explicit_meta_db[0] = '\0';

        /* 12. settingsdata package dir chmod 000 (simulates appdat:dir:search DENY) */
        chk(chmod(eacc_sd_pkg, 0000) == 0, "chmod 000 settingsdata dir");
        chk(dij_oobe_prefs_sync_run(&epopts, &epst) == -EACCES &&
            epst.access_denied == 1 && epst.oobe_done_in_db == 0 && epst.prefs_synced == 0,
            "Prefs sync returns -EACCES (not 0/ENOENT) when settingsdata dir is 000");
        char *st_txt = read_text_file(eacc_status, NULL);
        chk(st_txt != NULL && strstr(st_txt, "meta_state=access_denied\n") != NULL &&
            strstr(st_txt, "access_denied=1\n") != NULL,
            "Prefs sync status file records meta_state=access_denied & access_denied=1");
        free(st_txt);
        epopts.dry_run = 1;
        chk(dij_oobe_prefs_sync_run(&epopts, &epst) == -EACCES && epst.access_denied == 1,
            "Prefs sync --dry-run also returns -EACCES on settingsdata dir 000");
        epopts.dry_run = 0;

        chk(dij_oobe_guard_run(&egopts, &egst, NULL) == -EACCES &&
            strcmp(egst.meta_state, "access_denied_settingsdata") == 0 &&
            egst.access_denied == 1 && egst.restarts_sent == 0,
            "Guard returns -EACCES with restarts_sent==0 (never misclassifies EACCES as !has_sdb)");
        egopts.sync_prefs_only = 1;
        chk(dij_oobe_guard_run(&egopts, &egst, NULL) == -EACCES &&
            strcmp(egst.meta_state, "access_denied_settingsdata") == 0 &&
            egst.access_denied == 1,
            "Guard --sync-prefs-only returns -EACCES on settingsdata dir 000");
        egopts.sync_prefs_only = 0;
        chk(chmod(eacc_sd_pkg, 0755) == 0, "Restore settingsdata dir 0755");

        /* 13. settingsdata.db file chmod 000 (simulates appdat:file:open DENY) */
        chk(chmod(eacc_sdb, 0000) == 0, "chmod 000 settingsdata.db");
        chk(dij_oobe_prefs_sync_run(&epopts, &epst) == -EACCES &&
            epst.access_denied == 1 && epst.oobe_done_in_db == 0,
            "Prefs sync returns -EACCES when settingsdata.db file is 000");
        epopts.dry_run = 1;
        chk(dij_oobe_prefs_sync_run(&epopts, &epst) == -EACCES && epst.access_denied == 1,
            "Prefs sync --dry-run returns -EACCES when settingsdata.db file is 000");
        epopts.dry_run = 0;
        chk(dij_oobe_guard_run(&egopts, &egst, NULL) == -EACCES &&
            strcmp(egst.meta_state, "access_denied_settingsdata") == 0 &&
            egst.access_denied == 1 && egst.restarts_sent == 0,
            "Guard returns -EACCES with restarts_sent==0 when settingsdata.db file is 000");
        chk(chmod(eacc_sdb, 0644) == 0, "Restore settingsdata.db 0644");

        /* 14a. Existing SceneBoard OobePreferences_OobeManager chmod 000 (read denied, never clobbered) */
        chk(chmod(eacc_sb_pref, 0000) == 0, "chmod 000 SceneBoard pref file");
        chk(dij_oobe_prefs_sync_run(&epopts, &epst) == -EACCES &&
            epst.oobe_done_in_db == 1 && epst.prefs_synced == 0 && epst.access_denied == 1,
            "Prefs sync returns -EACCES on unreadable SceneBoard pref file without clobbering");
        chk(dij_oobe_guard_run(&egopts, &egst, NULL) == -EACCES &&
            strcmp(egst.meta_state, "access_denied_prefs") == 0 &&
            egst.access_denied == 1 && egst.restarts_sent == 0,
            "Guard returns -EACCES (access_denied_prefs) on unreadable SceneBoard pref file");
        chk(chmod(eacc_sb_pref, 0644) == 0, "Restore SceneBoard pref file 0644");
        char *orig_chk = read_text_file(eacc_sb_pref, NULL);
        chk(orig_chk != NULL && strstr(orig_chk, ">0</string>") != NULL,
            "Unreadable SceneBoard pref file remained untouched after fail-closed EACCES");
        free(orig_chk);

        /* 14b. SceneBoard preferences/ dir chmod 0555 (write denied) */
        chk(chmod(eacc_sb_pref_dir, 0555) == 0, "chmod 0555 SceneBoard preferences dir");
        chk(dij_oobe_prefs_sync_run(&epopts, &epst) == -EACCES &&
            epst.oobe_done_in_db == 1 && epst.prefs_synced == 0 && epst.access_denied == 1,
            "Prefs sync returns -EACCES on read-only SceneBoard preferences dir");
        chk(dij_oobe_guard_run(&egopts, &egst, NULL) == -EACCES &&
            strcmp(egst.meta_state, "access_denied_prefs") == 0 &&
            egst.access_denied == 1 && egst.restarts_sent == 0,
            "Guard returns -EACCES (access_denied_prefs) on read-only SceneBoard preferences dir");
        chk(chmod(eacc_sb_pref_dir, 0755) == 0, "Restore SceneBoard preferences dir 0755");

        /* 15. distributeddata meta dir chmod 000 & gen_natural_store.db chmod 000 */
        chk(chmod(eacc_mdb_root, 0000) == 0, "chmod 000 distributeddata/meta dir");
        chk(dij_oobe_guard_run(&egopts, &egst, NULL) == -EACCES &&
            strcmp(egst.meta_state, "access_denied_meta") == 0 &&
            egst.access_denied == 1 && egst.restarts_sent == 0,
            "Guard returns -EACCES (access_denied_meta) with restarts_sent==0 when meta dir is 000");
        chk(chmod(eacc_mdb_root, 0755) == 0, "Restore distributeddata/meta dir 0755");

        chk(chmod(eacc_mdb, 0000) == 0, "chmod 000 gen_natural_store.db");
        chk(dij_oobe_guard_run(&egopts, &egst, NULL) == -EACCES &&
            strcmp(egst.meta_state, "access_denied_meta") == 0 &&
            egst.access_denied == 1 && egst.restarts_sent == 0,
            "Guard returns -EACCES (access_denied_meta) with restarts_sent==0 when meta DB is 000");
        chk(chmod(eacc_mdb, 0644) == 0, "Restore gen_natural_store.db 0644");

        /* 16. Unreadable proc_root chmod 000 when meta is broken -> access_denied_proc */
        char eacc_proc[DIJ_SH_PATH_CAP];
        snprintf(eacc_proc, sizeof(eacc_proc), "%s/eacc_proc", wd);
        chk(mkdir_p_test(eacc_proc) == 0 && chmod(eacc_proc, 0000) == 0, "chmod 000 mock proc dir");
        struct dij_guard_opts egproc = egopts;
        snprintf(egproc.proc_root, sizeof(egproc.proc_root), "%s", eacc_proc);
        chk(dij_oobe_guard_run(&egproc, &egst, NULL) == -EACCES &&
            strcmp(egst.meta_state, "access_denied_proc") == 0 &&
            egst.access_denied == 1 && egst.restarts_sent == 0,
            "Guard returns -EACCES (access_denied_proc) when proc_root is unreadable");
        chk(chmod(eacc_proc, 0755) == 0, "Restore mock proc dir 0755");

        /* Positive verification after restoring permissions: reset pref=0, then prefs sync & guard both succeed cleanly */
        chk(write_text_file(eacc_sb_pref, xml0, strlen(xml0)) == 0, "Reset SceneBoard pref=0 after EACCES matrix");
        chk(dij_oobe_prefs_sync_run(&epopts, &epst) == 0 &&
            epst.oobe_done_in_db == 1 && epst.prefs_synced == 1 && epst.access_denied == 0,
            "Prefs sync succeeds cleanly once EACCES is cleared");
        chk(dij_oobe_guard_run(&egopts, &egst, NULL) == 0 &&
            strcmp(egst.meta_state, "restarted_settingsdata") == 0 &&
            egst.restarts_sent == 1 && egst.access_denied == 0,
            "Guard heals broken meta cleanly once EACCES is cleared");
    }
}

static int count_dir_entries_with_prefix(const char *dir_path, const char *prefix)
{
    DIR *dp = opendir(dir_path);
    if (dp == NULL) {
        return -1;
    }
    size_t plen = strlen(prefix);
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL) {
        if (strncmp(de->d_name, prefix, plen) == 0) {
            cnt++;
        }
    }
    closedir(dp);
    return cnt;
}

struct counting_meta_cb_ctx {
    struct guard_meta_eval ev;
    int calls;
    int inject_first_rc;
};

static int counting_meta_eval_cb(const struct dij_sql_vtable *vt, dij_sqlite3 *db, void *arg)
{
    struct counting_meta_cb_ctx *c = (struct counting_meta_cb_ctx *)arg;
    c->calls++;
    if (c->calls == 1 && c->inject_first_rc != 0) {
        return c->inject_first_rc;
    }
    return guard_meta_eval_cb(vt, db, &c->ev);
}

#ifdef DIJ_TEST_HOOKS
struct wal_copy_hook_state {
    const char *match_src;
    const char *match_dst;
    int fail_times;
    int inject_rc;
    int matched_calls;
};

static struct wal_copy_hook_state g_wal_hook_st;

static int test_copy_inject_hook(int src_dfd, const char *src_name,
                                 int dst_dfd, const char *dst_name,
                                 mode_t dst_mode, int *out_sym_hit,
                                 int *out_rc)
{
    (void)src_dfd;
    (void)dst_dfd;
    (void)dst_mode;
    (void)out_sym_hit;
    if (g_wal_hook_st.match_src != NULL &&
        (src_name == NULL || strcmp(src_name, g_wal_hook_st.match_src) != 0)) {
        return 0;
    }
    if (g_wal_hook_st.match_dst != NULL &&
        (dst_name == NULL || strcmp(dst_name, g_wal_hook_st.match_dst) != 0)) {
        return 0;
    }
    g_wal_hook_st.matched_calls++;
    if (g_wal_hook_st.matched_calls <= g_wal_hook_st.fail_times) {
        *out_rc = g_wal_hook_st.inject_rc;
        return 1;
    }
    return 0;
}
#endif

static void test_snap_dir_and_wal_failclosed_suite(const char *wd, const struct dij_sql_vtable *vt)
{
    char root[DIJ_SH_PATH_CAP], dr[DIJ_SH_PATH_CAP];
    char sdb_dir[DIJ_SH_PATH_CAP], sdb_p[DIJ_SH_PATH_CAP], sdb_wal[DIJ_SH_PATH_CAP];
    char pref_dir[DIJ_SH_PATH_CAP], pref_p[DIJ_SH_PATH_CAP];
    char mdb_dir[DIJ_SH_PATH_CAP], mdb_p[DIJ_SH_PATH_CAP], mdb_wal[DIJ_SH_PATH_CAP];
    char proc_dir[DIJ_SH_PATH_CAP], p_target[DIJ_SH_PATH_CAP], fpath[DIJ_SH_PATH_CAP];
    char snap_dir[DIJ_SH_PATH_CAP], snap_outside[DIJ_SH_PATH_CAP], snap_status[DIJ_SH_PATH_CAP];

    snprintf(root, sizeof(root), "%s/snap_wal_fc_root", wd);
    snprintf(dr, sizeof(dr), "%s/data", root);
    snprintf(sdb_dir, sizeof(sdb_dir), "%s/app/el1/0/database/com.ohos.settingsdata/entry/rdb", dr);
    snprintf(sdb_p, sizeof(sdb_p), "%s/settingsdata.db", sdb_dir);
    snprintf(sdb_wal, sizeof(sdb_wal), "%s/settingsdata.db-wal", sdb_dir);
    snprintf(pref_dir, sizeof(pref_dir), "%s/app/el1/0/base/com.ohos.sceneboard/preferences", dr);
    snprintf(pref_p, sizeof(pref_p), "%s/OobePreferences_OobeManager", pref_dir);
    snprintf(mdb_dir, sizeof(mdb_dir), "%s/service/el1/public/database/distributeddata/meta/aa/single_ver/main", dr);
    snprintf(mdb_p, sizeof(mdb_p), "%s/gen_natural_store.db", mdb_dir);
    snprintf(mdb_wal, sizeof(mdb_wal), "%s/gen_natural_store.db-wal", mdb_dir);
    snprintf(proc_dir, sizeof(proc_dir), "%s/snap_wal_mock_proc", wd);
    snprintf(p_target, sizeof(p_target), "%s/5250", proc_dir);
    snprintf(snap_dir, sizeof(snap_dir), "%s/vendor/dijun", dr);
    snprintf(snap_outside, sizeof(snap_outside), "%s/outside_snap_target", wd);
    snprintf(snap_status, sizeof(snap_status), "%s/oobe_datashare_guard.status", snap_dir);

    chk(mkdir_p_test(sdb_dir) == 0 && mkdir_p_test(pref_dir) == 0 &&
        mkdir_p_test(mdb_dir) == 0 && mkdir_p_test(p_target) == 0 &&
        mkdir_p_test(snap_outside) == 0,
        "Snap/WAL fail-closed mkdir test tree");

    const char *xml0 =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<preferences version=\"1.0\">\n"
        "    <string key=\"device_provisioned\">0</string>\n"
        "</preferences>\n";
    chk(write_text_file(pref_p, xml0, strlen(xml0)) == 0, "Snap/WAL write pref=0");

    snprintf(fpath, sizeof(fpath), "%s/comm", p_target);
    chk(write_text_file(fpath, "os.settingsdata\n", 16U) == 0, "Snap/WAL write mock proc comm");
    snprintf(fpath, sizeof(fpath), "%s/cmdline", p_target);
    chk(write_text_file(fpath, "com.ohos.settingsdata\0", 22U) == 0, "Snap/WAL write mock proc cmdline");

    /* Seed stale main .db files checkpointed cleanly:
     *   - settingsdata.db main file: user_setup_complete='0' (incomplete)
     *   - gen_natural_store.db main file: ONLY 'other' entry (stale/broken -> would trigger restart if WAL ignored!) */
    chk(host_sql_exec(vt, sdb_p,
        "PRAGMA journal_mode=WAL;"
        "CREATE TABLE SETTINGSDATA (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT UNIQUE, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA (KEYWORD, VALUE) VALUES ('device_provisioned', '1');"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('user_setup_complete', '0');"
        "PRAGMA wal_checkpoint(TRUNCATE);") == 0,
        "Snap/WAL seed stale main settingsdata.db");
    chk(host_sql_exec(vt, mdb_p,
        "PRAGMA journal_mode=WAL;"
        "CREATE TABLE sync_data (key BLOB PRIMARY KEY, value BLOB, flag INTEGER);"
        "CREATE TABLE local_data (key BLOB PRIMARY KEY, value BLOB, timestamp INTEGER, hash_key BLOB);"
        "INSERT INTO sync_data VALUES (CAST('KvStoreMetaData###d0###0###default###com.ohos.other###other' AS BLOB), X'7B7D', 0);"
        "INSERT INTO local_data VALUES (CAST('KvStoreMetaData###d0###0###default###com.ohos.other###other###/p' AS BLOB), X'7B7D', 0, X'00');"
        "PRAGMA wal_checkpoint(TRUNCATE);") == 0,
        "Snap/WAL seed stale main gen_natural_store.db");

    /* Hold open WAL connections with autocheckpoint disabled so the healthy state
     * lives exclusively in -wal while main .db remains stale/broken on disk. */
    dij_sqlite3 *hold_sdb = NULL;
    dij_sqlite3 *hold_mdb = NULL;
    chk(vt->open_v2(sdb_p, &hold_sdb, DIJ_SQLITE_OPEN_RW, NULL) == DIJ_SQLITE_OK && hold_sdb != NULL,
        "Snap/WAL open live writer handle for settingsdata.db");
    chk(vt->open_v2(mdb_p, &hold_mdb, DIJ_SQLITE_OPEN_RW, NULL) == DIJ_SQLITE_OK && hold_mdb != NULL,
        "Snap/WAL open live writer handle for gen_natural_store.db");
    if (hold_sdb != NULL) {
        char *err = NULL;
        int rc = vt->exec_sql(hold_sdb,
            "PRAGMA wal_autocheckpoint=0;"
            "UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='1' WHERE KEYWORD='user_setup_complete';",
            NULL, NULL, &err);
        if (err && vt->free_mem) vt->free_mem(err);
        chk(rc == DIJ_SQLITE_OK, "Snap/WAL commit user_setup_complete=1 into settingsdata.db-wal");
    }
    if (hold_mdb != NULL) {
        char *err = NULL;
        int rc = vt->exec_sql(hold_mdb,
            "PRAGMA wal_autocheckpoint=0;"
            "INSERT INTO sync_data VALUES (CAST('KvStoreMetaData###d0###0###default###com.ohos.settingsdata###settingsdata' AS BLOB), X'7B7D', 0);"
            "INSERT INTO local_data VALUES (CAST('KvStoreMetaData###d0###0###default###com.ohos.settingsdata###settingsdata###/p' AS BLOB), X'7B7D', 0, X'01');",
            NULL, NULL, &err);
        if (err && vt->free_mem) vt->free_mem(err);
        chk(rc == DIJ_SQLITE_OK, "Snap/WAL commit healthy settingsdata meta into gen_natural_store.db-wal");
    }

    struct stat wst_s, wst_m;
    chk(lstat(sdb_wal, &wst_s) == 0 && S_ISREG(wst_s.st_mode) && wst_s.st_size > 0,
        "Snap/WAL settingsdata.db-wal exists and is non-empty");
    chk(lstat(mdb_wal, &wst_m) == 0 && S_ISREG(wst_m.st_mode) && wst_m.st_size > 0,
        "Snap/WAL gen_natural_store.db-wal exists and is non-empty");

    struct dij_prefs_opts popts;
    struct dij_prefs_stats pst;
    memset(&popts, 0, sizeof(popts));
    snprintf(popts.root_pfx, sizeof(popts.root_pfx), "%s", root);

    struct dij_guard_opts gopts;
    struct dij_guard_stats gst;
    memset(&gopts, 0, sizeof(gopts));
    gopts.poll_ms = 100;
    gopts.max_restarts = 2;
    gopts.cooldown_sec = 0;
    gopts.no_sdb_heal_sec = 0;
    gopts.no_real_kill = 1;
    snprintf(gopts.root_pfx, sizeof(gopts.root_pfx), "%s", root);
    snprintf(gopts.proc_root, sizeof(gopts.proc_root), "%s", proc_dir);

    /* Positive WAL replay sanity check */
    chk(dij_oobe_guard_run(&gopts, &gst, NULL) == 0 &&
        strcmp(gst.meta_state, "healthy") == 0 &&
        gst.oobe_done_in_db == 1 && gst.restarts_sent == 0 && gst.access_denied == 0,
        "Snap/WAL positive replay reads healthy WAL state with restarts_sent==0");
    chk(write_text_file(pref_p, xml0, strlen(xml0)) == 0, "Snap/WAL reset pref=0");

    int mdb_dfd = open(mdb_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    chk(mdb_dfd >= 0, "Snap/WAL open mdb_dir fd");

    /* 17. Snapshot directory /data/vendor/dijun is a symlink (ELOOP) -> strict Fail-Closed, restarts_sent==0 */
    (void)unlink(snap_status);
    chk(rmdir(snap_dir) == 0 && symlink(snap_outside, snap_dir) == 0,
        "Replace /data/vendor/dijun with symlink");
    if (mdb_dfd >= 0) {
        struct guard_meta_eval ev;
        memset(&ev, 0, sizeof(ev));
        int sym_cnt = 0;
        int src = dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                                     "ut_sym_snap", guard_meta_eval_cb, &ev, &sym_cnt);
        chk(src == -ELOOP && sym_cnt >= 1 && ev.has_schema == 0,
            "dij_sql_ro_snap_at(dry_run=0) returns -ELOOP on symlink snapshot dir (never falls back to dry-run)");

        int empty_rc = dij_sql_ro_snap_at(vt, "", 0, mdb_dfd, "gen_natural_store.db",
                                          "ut_empty_dr", guard_meta_eval_cb, &ev, &sym_cnt);
        chk(empty_rc == -EINVAL,
            "dij_sql_ro_snap_at(dry_run=0, empty data_root) returns -EINVAL fail-closed");
    }
    chk(dij_oobe_prefs_sync_run(&popts, &pst) == -ELOOP &&
        pst.snap_error == 1 && pst.symlinks_rejected >= 1 && pst.prefs_synced == 0,
        "Prefs sync returns -ELOOP fail-closed on symlink snapshot dir");
    chk(dij_oobe_guard_run(&gopts, &gst, NULL) == -ELOOP &&
        strcmp(gst.meta_state, "snap_error_settingsdata") == 0 &&
        gst.symlinks_rejected >= 1 && gst.restarts_sent == 0,
        "Guard returns -ELOOP with restarts_sent==0 on symlink snapshot dir (has_sdb=1)");

    /* Also verify Branch A (!has_sdb && has_mdb with no_sdb_heal_sec=0) stays restarts_sent==0 */
    struct dij_guard_opts g_nosdb = gopts;
    snprintf(g_nosdb.explicit_db, sizeof(g_nosdb.explicit_db), "%s/nonexistent_sdb.db", dr);
    chk(dij_oobe_guard_run(&g_nosdb, &gst, NULL) == -ELOOP &&
        strcmp(gst.meta_state, "snap_error_meta") == 0 &&
        gst.symlinks_rejected >= 1 && gst.restarts_sent == 0,
        "Guard returns -ELOOP with restarts_sent==0 on symlink snapshot dir (!has_sdb branch)");

    /* Non-symlink ENOTDIR on /data/vendor/dijun (regular file) -> production fails closed with -ENOTDIR */
    chk(unlink(snap_dir) == 0 && write_text_file(snap_dir, "not_a_dir", 9U) == 0,
        "Replace /data/vendor/dijun with regular file");
    if (mdb_dfd >= 0) {
        struct guard_meta_eval ev;
        memset(&ev, 0, sizeof(ev));
        int sym_cnt = 0;
        int nrc = dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                                     "ut_notdir_snap", guard_meta_eval_cb, &ev, &sym_cnt);
        chk(nrc == -ENOTDIR && ev.has_schema == 0,
            "dij_sql_ro_snap_at(dry_run=0) returns -ENOTDIR on non-dir snapshot path");
    }
    chk(dij_oobe_guard_run(&gopts, &gst, NULL) == -ENOTDIR &&
        strcmp(gst.meta_state, "snap_error_settingsdata") == 0 &&
        gst.restarts_sent == 0,
        "Guard returns -ENOTDIR with restarts_sent==0 on non-dir snapshot path");
    chk(unlink(snap_dir) == 0 && mkdir(snap_dir, 0755) == 0,
        "Restore /data/vendor/dijun directory");

    /* 18a. Symlink -wal on stale broken meta DB -> -ELOOP fail-closed & restarts_sent==0 */
    char wsym_dir[DIJ_SH_PATH_CAP], wsym_db[DIJ_SH_PATH_CAP], wsym_wal[DIJ_SH_PATH_CAP];
    snprintf(wsym_dir, sizeof(wsym_dir), "%s/wal_sym_case", wd);
    snprintf(wsym_db, sizeof(wsym_db), "%s/gen_natural_store.db", wsym_dir);
    snprintf(wsym_wal, sizeof(wsym_wal), "%s/gen_natural_store.db-wal", wsym_dir);
    chk(mkdir_p_test(wsym_dir) == 0 &&
        host_sql_exec(vt, wsym_db,
            "CREATE TABLE sync_data (key BLOB PRIMARY KEY, value BLOB, flag INTEGER);"
            "INSERT INTO sync_data VALUES (CAST('KvStoreMetaData###d0###0###default###com.ohos.other###other' AS BLOB), X'7B7D', 0);") == 0 &&
        symlink("/dev/null", wsym_wal) == 0,
        "Create stale meta DB with symlink -wal");
    int wsym_dfd = open(wsym_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (wsym_dfd >= 0) {
        struct guard_meta_eval ev;
        memset(&ev, 0, sizeof(ev));
        int sym_cnt = 0;
        chk(dij_sql_ro_snap_at(vt, dr, 0, wsym_dfd, "gen_natural_store.db",
                               "ut_wsym_prod", guard_meta_eval_cb, &ev, &sym_cnt) == -ELOOP &&
            sym_cnt >= 1 && ev.has_schema == 0,
            "dij_sql_ro_snap_at(dry_run=0) returns -ELOOP on symlink -wal");
        sym_cnt = 0;
        chk(dij_sql_ro_snap_at(vt, dr, 1, wsym_dfd, "gen_natural_store.db",
                               "ut_wsym_dry", guard_meta_eval_cb, &ev, &sym_cnt) == -ELOOP &&
            sym_cnt >= 1 && ev.has_schema == 0,
            "dij_sql_ro_snap_at(dry_run=1) returns -ELOOP on symlink -wal");
        close(wsym_dfd);
    }
    struct dij_guard_opts g_wsym = gopts;
    snprintf(g_wsym.explicit_meta_db, sizeof(g_wsym.explicit_meta_db), "%s", wsym_db);
    chk(dij_oobe_guard_run(&g_wsym, &gst, NULL) == -ELOOP &&
        strcmp(gst.meta_state, "snap_error_meta") == 0 &&
        gst.symlinks_rejected >= 1 && gst.restarts_sent == 0,
        "Guard returns -ELOOP with restarts_sent==0 when meta -wal is a symlink");

    /* 18b. Main .db readable (0644, stale broken rows) but -wal is chmod 000 (EACCES):
     * must propagate -EACCES fail-closed and NEVER read stale main .db or restart SettingsData */
    if (geteuid() != 0U) {
        const char *saved_tmp_ptr = getenv("TMPDIR");
        char saved_tmp[DIJ_SH_PATH_CAP];
        int had_tmp = 0;
        if (saved_tmp_ptr != NULL && strlen(saved_tmp_ptr) < sizeof(saved_tmp)) {
            snprintf(saved_tmp, sizeof(saved_tmp), "%s", saved_tmp_ptr);
            had_tmp = 1;
        }
        unsetenv("TMPDIR");

        chk(chmod(mdb_wal, 0000) == 0, "chmod 000 gen_natural_store.db-wal");
        if (mdb_dfd >= 0) {
            struct guard_meta_eval ev;
            memset(&ev, 0, sizeof(ev));
            int sym_cnt = 0;
            chk(dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                                   "ut_wal_eacc_prod", guard_meta_eval_cb, &ev, &sym_cnt) == -EACCES &&
                ev.has_schema == 0,
                "dij_sql_ro_snap_at(dry_run=0) propagates -EACCES when -wal is chmod 000");
            chk(dij_sql_ro_snap_at(vt, dr, 1, mdb_dfd, "gen_natural_store.db",
                                   "ut_wal_eacc_dry", guard_meta_eval_cb, &ev, &sym_cnt) == -EACCES &&
                ev.has_schema == 0,
                "dij_sql_ro_snap_at(dry_run=1, no TMPDIR) propagates -EACCES when -wal is chmod 000");
        }
        chk(dij_oobe_guard_run(&gopts, &gst, NULL) == -EACCES &&
            strcmp(gst.meta_state, "access_denied_meta") == 0 &&
            gst.access_denied == 1 && gst.restarts_sent == 0,
            "Guard propagates -EACCES with restarts_sent==0 when meta -wal is chmod 000 (no stale DB restart)");
        gopts.dry_run = 1;
        chk(dij_oobe_guard_run(&gopts, &gst, NULL) == -EACCES &&
            strcmp(gst.meta_state, "access_denied_meta") == 0 &&
            gst.access_denied == 1 && gst.restarts_sent == 0,
            "Guard --dry-run propagates -EACCES with restarts_sent==0 when meta -wal is chmod 000");
        gopts.dry_run = 0;
        chk(chmod(mdb_wal, 0644) == 0, "Restore gen_natural_store.db-wal 0644");

        /* Also verify readable settingsdata.db + chmod 000 settingsdata.db-wal */
        chk(write_text_file(pref_p, xml0, strlen(xml0)) == 0, "Reset pref=0 before sdb-wal chmod 000");
        chk(chmod(sdb_wal, 0000) == 0, "chmod 000 settingsdata.db-wal");
        chk(dij_oobe_prefs_sync_run(&popts, &pst) == -EACCES &&
            pst.access_denied == 1 && pst.oobe_done_in_db == 0 && pst.prefs_synced == 0,
            "Prefs sync propagates -EACCES when settingsdata.db-wal is chmod 000");
        popts.dry_run = 1;
        chk(dij_oobe_prefs_sync_run(&popts, &pst) == -EACCES && pst.access_denied == 1,
            "Prefs sync --dry-run propagates -EACCES when settingsdata.db-wal is chmod 000");
        popts.dry_run = 0;
        chk(dij_oobe_guard_run(&gopts, &gst, NULL) == -EACCES &&
            strcmp(gst.meta_state, "access_denied_settingsdata") == 0 &&
            gst.access_denied == 1 && gst.restarts_sent == 0,
            "Guard propagates -EACCES with restarts_sent==0 when settingsdata.db-wal is chmod 000");
        chk(chmod(sdb_wal, 0644) == 0, "Restore settingsdata.db-wal 0644");

        /* Read-only snapshot parent dir (chmod 0555) propagates -EACCES (never masked as -EIO) */
        chk(chmod(snap_dir, 0555) == 0, "chmod 0555 /data/vendor/dijun");
        if (mdb_dfd >= 0) {
            struct guard_meta_eval ev;
            memset(&ev, 0, sizeof(ev));
            int sym_cnt = 0;
            chk(dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                                   "ut_ro_snapdir", guard_meta_eval_cb, &ev, &sym_cnt) == -EACCES &&
                ev.has_schema == 0,
                "dij_sql_ro_snap_at(dry_run=0) propagates -EACCES on chmod 0555 snapshot dir");
        }
        chk(dij_oobe_guard_run(&gopts, &gst, NULL) == -EACCES &&
            strcmp(gst.meta_state, "access_denied_settingsdata") == 0 &&
            gst.access_denied == 1 && gst.restarts_sent == 0,
            "Guard propagates -EACCES with restarts_sent==0 on chmod 0555 snapshot dir");
        chk(chmod(snap_dir, 0755) == 0, "Restore /data/vendor/dijun 0755");

        if (had_tmp) {
            setenv("TMPDIR", saved_tmp, 1);
        }

        /* Clean recovery once permissions are restored */
        chk(dij_oobe_guard_run(&gopts, &gst, NULL) == 0 &&
            strcmp(gst.meta_state, "healthy") == 0 &&
            gst.oobe_done_in_db == 1 && gst.restarts_sent == 0 && gst.access_denied == 0 &&
            gst.snap_error == 0,
            "Guard recovers cleanly to healthy after restoring WAL & snapshot dir permissions");
    }

    /* 19. Strict transient retry whitelist for dij_sql_run_pinned_at() return codes
     * (runs in both production build without DIJ_TEST_HOOKS and hooked test build). */
    if (mdb_dfd >= 0) {
        struct counting_meta_cb_ctx cctx;
        int sym_cnt = 0;

        memset(&cctx, 0, sizeof(cctx));
        cctx.inject_first_rc = -EBUSY;
        chk(dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                               "ut_cb_ebusy", counting_meta_eval_cb, &cctx, &sym_cnt) == 0 &&
            cctx.calls == 2 && cctx.ev.meta_ok == 1 &&
            count_dir_entries_with_prefix(snap_dir, ".ut_cb_ebusy_") == 0,
            "dij_sql_ro_snap_at retries once on -EBUSY from dij_sql_run_pinned_at and cleans snap dir");

        memset(&cctx, 0, sizeof(cctx));
        cctx.inject_first_rc = -EAGAIN;
        chk(dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                               "ut_cb_eagain", counting_meta_eval_cb, &cctx, &sym_cnt) == 0 &&
            cctx.calls == 2 && cctx.ev.meta_ok == 1 &&
            count_dir_entries_with_prefix(snap_dir, ".ut_cb_eagain_") == 0,
            "dij_sql_ro_snap_at retries once on -EAGAIN from dij_sql_run_pinned_at and cleans snap dir");

        memset(&cctx, 0, sizeof(cctx));
        cctx.inject_first_rc = -EIO;
        chk(dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                               "ut_cb_eio", counting_meta_eval_cb, &cctx, &sym_cnt) == -EIO &&
            cctx.calls == 1 && cctx.ev.has_schema == 0 &&
            count_dir_entries_with_prefix(snap_dir, ".ut_cb_eio_") == 0,
            "dij_sql_ro_snap_at fails immediately without retry on -EIO from dij_sql_run_pinned_at");
    }

#ifdef DIJ_TEST_HOOKS
    /* 20. Scenario A: first -wal copy returns -EIO (second copy would succeed) ->
     * strict whitelist MUST NOT retry or mask the first -EIO, cleans snapshot dir,
     * keeps restarts_sent==0 and increments snap_error; subsequent independent call recovers. */
    dij_test_set_copy_hook(test_copy_inject_hook);
    if (mdb_dfd >= 0) {
        struct counting_meta_cb_ctx cctx;
        int sym_cnt = 0;

        /* 20a. Direct dij_sql_ro_snap_at(dry_run=0): -wal first -EIO, second succeeds */
        memset(&g_wal_hook_st, 0, sizeof(g_wal_hook_st));
        g_wal_hook_st.match_src = "gen_natural_store.db-wal";
        g_wal_hook_st.match_dst = "snap.db-wal";
        g_wal_hook_st.fail_times = 1;
        g_wal_hook_st.inject_rc = -EIO;
        memset(&cctx, 0, sizeof(cctx));
        chk(dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                               "ut_wal_eio", counting_meta_eval_cb, &cctx, &sym_cnt) == -EIO &&
            cctx.calls == 0 && g_wal_hook_st.matched_calls == 1 &&
            count_dir_entries_with_prefix(snap_dir, ".ut_wal_eio_") == 0,
            "dij_sql_ro_snap_at(dry_run=0) returns -EIO immediately on first -wal -EIO (1 attempt, 0 cb, clean snap dir)");

        /* Subsequent independent call succeeds cleanly on attempt 2 */
        memset(&cctx, 0, sizeof(cctx));
        chk(dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                               "ut_wal_eio", counting_meta_eval_cb, &cctx, &sym_cnt) == 0 &&
            cctx.calls == 1 && cctx.ev.meta_ok == 1 && g_wal_hook_st.matched_calls == 2 &&
            count_dir_entries_with_prefix(snap_dir, ".ut_wal_eio_") == 0,
            "dij_sql_ro_snap_at(dry_run=0) recovers cleanly on subsequent independent call");

        /* 20b. Non-whitelisted copy errors (-EAGAIN short-read/truncation on -wal, -EIO on snap.db)
         * also fail immediately with 1 attempt and zero retry. */
        memset(&g_wal_hook_st, 0, sizeof(g_wal_hook_st));
        g_wal_hook_st.match_src = "gen_natural_store.db-wal";
        g_wal_hook_st.match_dst = "snap.db-wal";
        g_wal_hook_st.fail_times = 1;
        g_wal_hook_st.inject_rc = -EAGAIN;
        memset(&cctx, 0, sizeof(cctx));
        chk(dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                               "ut_wal_trunc", counting_meta_eval_cb, &cctx, &sym_cnt) == -EAGAIN &&
            cctx.calls == 0 && g_wal_hook_st.matched_calls == 1 &&
            count_dir_entries_with_prefix(snap_dir, ".ut_wal_trunc_") == 0,
            "dij_sql_ro_snap_at(dry_run=0) does NOT retry -EAGAIN copy truncation on -wal");

        memset(&g_wal_hook_st, 0, sizeof(g_wal_hook_st));
        g_wal_hook_st.match_src = "gen_natural_store.db";
        g_wal_hook_st.match_dst = "snap.db";
        g_wal_hook_st.fail_times = 1;
        g_wal_hook_st.inject_rc = -EIO;
        memset(&cctx, 0, sizeof(cctx));
        chk(dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                               "ut_db_eio", counting_meta_eval_cb, &cctx, &sym_cnt) == -EIO &&
            cctx.calls == 0 && g_wal_hook_st.matched_calls == 1 &&
            count_dir_entries_with_prefix(snap_dir, ".ut_db_eio_") == 0,
            "dij_sql_ro_snap_at(dry_run=0) does NOT retry -EIO on snap.db copy");
    }

    /* 20c. dij_oobe_guard_run against live target PID 5250: first meta -wal -EIO fails closed
     * in 1 attempt with restarts_sent==0 & snap_error==1; next independent call recovers healthy. */
    memset(&g_wal_hook_st, 0, sizeof(g_wal_hook_st));
    g_wal_hook_st.match_src = "gen_natural_store.db-wal";
    g_wal_hook_st.match_dst = "snap.db-wal";
    g_wal_hook_st.fail_times = 1;
    g_wal_hook_st.inject_rc = -EIO;
    chk(dij_oobe_guard_run(&gopts, &gst, NULL) == -EIO &&
        g_wal_hook_st.matched_calls == 1 &&
        strcmp(gst.meta_state, "snap_error_meta") == 0 &&
        gst.snap_error == 1 && gst.restarts_sent == 0 && gst.access_denied == 0 &&
        count_dir_entries_with_prefix(snap_dir, ".oobe_meta_snap_") == 0,
        "Guard fails closed in 1 attempt on first meta -wal -EIO (restarts_sent==0, snap_error==1)");
    chk(dij_oobe_guard_run(&gopts, &gst, NULL) == 0 &&
        g_wal_hook_st.matched_calls == 2 &&
        strcmp(gst.meta_state, "healthy") == 0 &&
        gst.snap_error == 0 && gst.restarts_sent == 0 && gst.oobe_done_in_db == 1,
        "Guard recovers cleanly to healthy on second independent call after meta -wal -EIO");

    /* 20d. settingsdata.db-wal first -EIO on prefs_sync and guard -> 1 attempt, snap_error==1, restarts_sent==0 */
    chk(write_text_file(pref_p, xml0, strlen(xml0)) == 0, "Reset pref=0 before sdb-wal -EIO hook test");
    memset(&g_wal_hook_st, 0, sizeof(g_wal_hook_st));
    g_wal_hook_st.match_src = "settingsdata.db-wal";
    g_wal_hook_st.match_dst = "snap.db-wal";
    g_wal_hook_st.fail_times = 1;
    g_wal_hook_st.inject_rc = -EIO;
    chk(dij_oobe_prefs_sync_run(&popts, &pst) == -EIO &&
        g_wal_hook_st.matched_calls == 1 &&
        pst.snap_error == 1 && pst.oobe_done_in_db == 0 && pst.prefs_synced == 0 &&
        count_dir_entries_with_prefix(snap_dir, ".oobe_sdb_snap_") == 0,
        "Prefs sync fails closed in 1 attempt on first settingsdata.db-wal -EIO (snap_error==1)");
    chk(dij_oobe_prefs_sync_run(&popts, &pst) == 0 &&
        g_wal_hook_st.matched_calls == 2 &&
        pst.snap_error == 0 && pst.oobe_done_in_db == 1 && pst.prefs_synced == 1,
        "Prefs sync recovers cleanly on second independent call after settingsdata.db-wal -EIO");

    memset(&g_wal_hook_st, 0, sizeof(g_wal_hook_st));
    g_wal_hook_st.match_src = "settingsdata.db-wal";
    g_wal_hook_st.match_dst = "snap.db-wal";
    g_wal_hook_st.fail_times = 1;
    g_wal_hook_st.inject_rc = -EIO;
    chk(dij_oobe_guard_run(&gopts, &gst, NULL) == -EIO &&
        g_wal_hook_st.matched_calls == 1 &&
        strcmp(gst.meta_state, "snap_error_settingsdata") == 0 &&
        gst.snap_error == 1 && gst.restarts_sent == 0 &&
        count_dir_entries_with_prefix(snap_dir, ".oobe_sdb_snap_") == 0,
        "Guard fails closed in 1 attempt on first settingsdata.db-wal -EIO (restarts_sent==0, snap_error==1)");
    chk(dij_oobe_guard_run(&gopts, &gst, NULL) == 0 &&
        g_wal_hook_st.matched_calls == 2 &&
        strcmp(gst.meta_state, "healthy") == 0 &&
        gst.snap_error == 0 && gst.restarts_sent == 0,
        "Guard recovers cleanly to healthy on second independent call after settingsdata.db-wal -EIO");

    /* 21. Scenario B (positive control): wrc == -ENOENT (live SQLite checkpoint removed -wal
     * between fstatat and openat, mapped to -EAGAIN) STILL retries once per whitelist and succeeds. */
    if (mdb_dfd >= 0) {
        struct counting_meta_cb_ctx cctx;
        int sym_cnt = 0;

        memset(&g_wal_hook_st, 0, sizeof(g_wal_hook_st));
        g_wal_hook_st.match_src = "gen_natural_store.db-wal";
        g_wal_hook_st.match_dst = "snap.db-wal";
        g_wal_hook_st.fail_times = 1;
        g_wal_hook_st.inject_rc = -ENOENT;
        memset(&cctx, 0, sizeof(cctx));
        chk(dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                               "ut_wal_enoent_ok", counting_meta_eval_cb, &cctx, &sym_cnt) == 0 &&
            g_wal_hook_st.matched_calls == 2 && cctx.calls == 1 && cctx.ev.meta_ok == 1 &&
            count_dir_entries_with_prefix(snap_dir, ".ut_wal_enoent_ok_") == 0,
            "Positive control: wrc==-ENOENT checkpoint race retries once and reads healthy WAL snapshot");

        /* Bounded retry cap: persistent -ENOENT across both attempts returns -EAGAIN after 2 tries */
        memset(&g_wal_hook_st, 0, sizeof(g_wal_hook_st));
        g_wal_hook_st.match_src = "gen_natural_store.db-wal";
        g_wal_hook_st.match_dst = "snap.db-wal";
        g_wal_hook_st.fail_times = 2;
        g_wal_hook_st.inject_rc = -ENOENT;
        memset(&cctx, 0, sizeof(cctx));
        chk(dij_sql_ro_snap_at(vt, dr, 0, mdb_dfd, "gen_natural_store.db",
                               "ut_wal_enoent_cap", counting_meta_eval_cb, &cctx, &sym_cnt) == -EAGAIN &&
            g_wal_hook_st.matched_calls == 2 && cctx.calls == 0 &&
            count_dir_entries_with_prefix(snap_dir, ".ut_wal_enoent_cap_") == 0,
            "Positive control: persistent wrc==-ENOENT stops after 2 attempts and returns -EAGAIN");
    }

    memset(&g_wal_hook_st, 0, sizeof(g_wal_hook_st));
    g_wal_hook_st.match_src = "gen_natural_store.db-wal";
    g_wal_hook_st.match_dst = "snap.db-wal";
    g_wal_hook_st.fail_times = 1;
    g_wal_hook_st.inject_rc = -ENOENT;
    chk(dij_oobe_guard_run(&gopts, &gst, NULL) == 0 &&
        g_wal_hook_st.matched_calls == 2 &&
        strcmp(gst.meta_state, "healthy") == 0 &&
        gst.snap_error == 0 && gst.restarts_sent == 0,
        "Positive control: Guard recovers within single call on transient meta -wal -ENOENT");

    dij_test_set_copy_hook(NULL);
#endif

    if (mdb_dfd >= 0) {
        close(mdb_dfd);
    }
    if (hold_mdb != NULL) {
        (void)vt->close_db(hold_mdb);
    }
    if (hold_sdb != NULL) {
        (void)vt->close_db(hold_sdb);
    }
}

struct tsan_arg {
    const char *wd;
    int tid;
};

static void *tsan_worker(void *p)
{
    struct tsan_arg *a = (struct tsan_arg *)p;
    for (int i = 0; i < 8; ++i) {
        char jout[DIJ_AOD_MAX_JSON_LEN + 64];
        dij_aod_rewrite_state_switch_zero(
            "{\"switch\":1,\"displayMode\":2,\"aodOperate\":1}", jout, sizeof(jout));
        if (strcmp(jout, "{\"switch\":0,\"displayMode\":2,\"aodOperate\":1}") != 0) {
            __sync_fetch_and_add(&g_fail, 1);
        }

        size_t xl = 0U;
        const char *x = "<preferences><string key=\"device_provisioned\">0</string></preferences>";
        char *xr = dij_oobe_rewrite_prefs_xml(x, strlen(x), &xl);
        if (!xr || strstr(xr, "device_provisioned\">1</string>") == NULL) {
            __sync_fetch_and_add(&g_fail, 1);
        }
        free(xr);

        struct dij_prefs_opts popts;
        struct dij_prefs_stats pst;
        memset(&popts, 0, sizeof(popts));
        popts.dry_run = 1;
        snprintf(popts.root_pfx, sizeof(popts.root_pfx), "%s/oobe_root", a->wd);
        if (dij_oobe_prefs_sync_run(&popts, &pst) != 0 || pst.oobe_done_in_db != 1) {
            __sync_fetch_and_add(&g_fail, 1);
        }

        struct dij_aod_opts aopts;
        struct dij_aod_stats ast;
        memset(&aopts, 0, sizeof(aopts));
        aopts.dry_run = 1;
        aopts.poll_ms = 200;
        snprintf(aopts.root_pfx, sizeof(aopts.root_pfx), "%s/aod_root", a->wd);
        if (dij_aod_run(&aopts, &ast, NULL) != 0) {
            __sync_fetch_and_add(&g_fail, 1);
        }
    }
    return NULL;
}

static void test_m4_p0_7_restricted_init_sh_domain(const char *wd, struct dij_sql_vtable *vt)
{
    char ctx_p[640], root[512], dr[576];
    char app_db_dir[704], app_db[768], svc_db_dir[704], svc_db[768], sb_pref_dir[704], sb_xml[768];
    snprintf(ctx_p, sizeof(ctx_p), "%s/m4_p0_7_selinux_ctx", wd);
    snprintf(root, sizeof(root), "%s/m4_p0_7_root", wd);
    snprintf(dr, sizeof(dr), "%s/data", root);
    snprintf(app_db_dir, sizeof(app_db_dir), "%s/app/el1/0/database/com.ohos.settingsdata/entry/rdb", dr);
    snprintf(app_db, sizeof(app_db), "%s/settingsdata.db", app_db_dir);
    snprintf(svc_db_dir, sizeof(svc_db_dir), "%s/service/el1/public/database/settingsdata/rdb", dr);
    snprintf(svc_db, sizeof(svc_db), "%s/settingsdata.db", svc_db_dir);
    snprintf(sb_pref_dir, sizeof(sb_pref_dir), "%s/app/el1/0/base/com.ohos.sceneboard/preferences", dr);
    snprintf(sb_xml, sizeof(sb_xml), "%s/OobePreferences_OobeManager", sb_pref_dir);

    static const char k_ctx[] = "u:r:dijun_init_sh:s0";
    static const char k_xml[] =
        "<?xml version=\"1.0\"?><preferences><string key=\"device_provisioned\">0</string></preferences>\n";
    chk(mkdir_p_test(app_db_dir) == 0 && mkdir_p_test(svc_db_dir) == 0 && mkdir_p_test(sb_pref_dir) == 0,
        "M4-P0-7 mkdir mock dirs");
    chk(write_text_file(ctx_p, k_ctx, sizeof(k_ctx) - 1U) == 0, "M4-P0-7 write mock selinux ctx");
    chk(write_text_file(sb_xml, k_xml, sizeof(k_xml) - 1U) == 0, "M4-P0-7 seed sceneboard xml");

    /* Populate /app DB with OOBE=1 + aod_switch=1 (MUST BE SKIPPED under u:r:dijun_init_sh:s0) */
    chk(host_sql_exec(vt, app_db,
        "CREATE TABLE SETTINGSDATA (ID INTEGER PRIMARY KEY, KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA (KEYWORD, VALUE) VALUES ('device_provisioned', '1');"
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('user_setup_complete', '1');"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('aod_switch', '1');") == 0,
        "M4-P0-7 create appdat mock DB");

    /* Populate /service DB with aod_switch=1 (LEGAL under u:r:dijun_init_sh:s0) */
    chk(host_sql_exec(vt, svc_db,
        "CREATE TABLE SETTINGSDATA (ID INTEGER PRIMARY KEY, KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO SETTINGSDATA (KEYWORD, VALUE) VALUES ('device_provisioned', '1');"
        "CREATE TABLE USER_SETTINGSDATA_SECURE_100 (ID INTEGER PRIMARY KEY, KEYWORD TEXT, VALUE TEXT);"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('user_setup_complete', '1');"
        "INSERT INTO USER_SETTINGSDATA_SECURE_100 (KEYWORD, VALUE) VALUES ('aod_switch', '1');") == 0,
        "M4-P0-7 create service mock DB");

    setenv("DIJUN_TEST_SELINUX_CTX_FILE", ctx_p, 1);

    /* 1. dij_oobe_prefs_sync_run finds service DB (oobe_done=1) and skips sceneboard_hap_data_file (prefs_synced=0) */
    struct dij_prefs_opts popts;
    struct dij_prefs_stats pst;
    memset(&popts, 0, sizeof(popts));
    snprintf(popts.root_pfx, sizeof(popts.root_pfx), "%s", root);
    chk(dij_oobe_prefs_sync_run(&popts, &pst) == 0 && pst.oobe_done_in_db == 1 && pst.prefs_synced == 0,
        "M4-P0-7 oobe_prefs_sync skips sceneboard_hap_data_file under dijun_init_sh");

    /* 2. dij_aod_run seeds legal /service DB (aod_switch->0) while leaving /app DB untouched (aod_switch==1) */
    struct dij_aod_opts aopts;
    struct dij_aod_stats ast;
    memset(&aopts, 0, sizeof(aopts));
    aopts.poll_ms = 50;
    snprintf(aopts.root_pfx, sizeof(aopts.root_pfx), "%s", root);
    chk(dij_aod_run(&aopts, &ast, NULL) == 0 && ast.tables_seeded == 1,
        "M4-P0-7 onemirror_aod_seed seeds only legal service DB under dijun_init_sh");

    char qbuf[64] = {0};
    int has_row = 0;
    chk(host_sql_query(vt, svc_db, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       qbuf, sizeof(qbuf), &has_row) == 0 && has_row == 1 && strcmp(qbuf, "0") == 0,
        "M4-P0-7 service DB aod_switch updated to 0");
    memset(qbuf, 0, sizeof(qbuf));
    has_row = 0;
    chk(host_sql_query(vt, app_db, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       qbuf, sizeof(qbuf), &has_row) == 0 && has_row == 1 && strcmp(qbuf, "1") == 0,
        "M4-P0-7 appdat DB untouched under dijun_init_sh");

    /* 3. Under .130 u:r:dijun_gnss_bridge:s0, appdat /app/el1/0/.../entry/rdb/settingsdata.db IS seeded once
     *    and subsequent user explicit ON ('1') is preserved idempotently by sentinel! */
    static const char k_gnss_ctx[] = "u:r:dijun_gnss_bridge:s0";
    chk(write_text_file(ctx_p, k_gnss_ctx, sizeof(k_gnss_ctx) - 1U) == 0, "R4P9-P2 write gnss_bridge selinux ctx");
    memset(&aopts, 0, sizeof(aopts));
    memset(&ast, 0, sizeof(ast));
    aopts.poll_ms = 50;
    snprintf(aopts.root_pfx, sizeof(aopts.root_pfx), "%s", root);
    chk(dij_aod_run(&aopts, &ast, NULL) == 0 && ast.domain_restricted == 0 && ast.tables_seeded == 1,
        "R4P9-P2 onemirror_aod_seed seeds .130 appdat DB under dijun_gnss_bridge");
    memset(qbuf, 0, sizeof(qbuf));
    has_row = 0;
    chk(host_sql_query(vt, app_db, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       qbuf, sizeof(qbuf), &has_row) == 0 && has_row == 1 && strcmp(qbuf, "0") == 0,
        "R4P9-P2 appdat DB aod_switch zeroed under dijun_gnss_bridge");

    /* User explicitly re-enables aod_switch='1' -> second run must NOT overwrite */
    chk(host_sql_exec(vt, app_db,
        "UPDATE USER_SETTINGSDATA_SECURE_100 SET VALUE='1' WHERE KEYWORD='aod_switch';") == 0,
        "R4P9-P2 simulate user opt-in aod_switch=1");
    memset(&ast, 0, sizeof(ast));
    chk(dij_aod_run(&aopts, &ast, NULL) == 0 && ast.tables_seeded == 0 && ast.tables_skipped_sentinel >= 2,
        "R4P9-P2 sentinel skips appdat+service tables on second run");
    memset(qbuf, 0, sizeof(qbuf));
    has_row = 0;
    chk(host_sql_query(vt, app_db, "SELECT VALUE FROM USER_SETTINGSDATA_SECURE_100 WHERE KEYWORD='aod_switch';",
                       qbuf, sizeof(qbuf), &has_row) == 0 && has_row == 1 && strcmp(qbuf, "1") == 0,
        "R4P9-P2 user opt-in aod_switch='1' preserved idempotently");

    unsetenv("DIJUN_TEST_SELINUX_CTX_FILE");
}

int main(int argc, char **argv)
{
    (void)umask(0002);
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <scratch_dir>\n", argv[0]);
        return 2;
    }
    const char *wd = argv[1];
    int fd_init = count_open_fds();

    struct dij_sql_vtable vt;
    chk(dij_sql_vtable_open(&vt) == 0, "Host SQLite vtable loaded");
    if (g_fail > 0) {
        return 1;
    }

    test_json_and_xml_rewriters();
    test_aod_seed_suite(wd, &vt);
    test_oobe_prefs_and_guard_suite(wd, &vt);
    test_snap_dir_and_wal_failclosed_suite(wd, &vt);
    test_m4_p0_7_restricted_init_sh_domain(wd, &vt);

    /* Concurrent TSan stress across 4 threads */
    pthread_t th[4];
    struct tsan_arg args[4];
    for (int t = 0; t < 4; ++t) {
        args[t].wd = wd;
        args[t].tid = t;
        chk(pthread_create(&th[t], NULL, tsan_worker, &args[t]) == 0, "TSan worker spawn");
    }
    for (int t = 0; t < 4; ++t) {
        pthread_join(th[t], NULL);
    }

    dij_sql_vtable_close(&vt);

    int fd_end = count_open_fds();
    int fd_delta = fd_end - fd_init;
    chk(fd_delta == 0, "Strict fd_delta == 0");

    printf("MOD12P3_INIT_SH_NATIVE_C_SUITE pass=%d fail=%d fd_init=%d fd_end=%d fd_delta=%d\n",
           g_pass, g_fail, fd_init, fd_end, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
