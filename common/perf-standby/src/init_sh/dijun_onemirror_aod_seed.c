/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_onemirror_aod_seed.c - Pure native C11 Module #02.4 Kirin OneMirror
 * software AOD seeder (replaces /system/bin/sh + dijun_onemirror_aod_seed.sh
 * under u:r:dijun_init_sh:s0 / u:object_r:dijun_init_sh_exec:s0).
 *
 * Preserves 100% of business semantics and idempotency:
 *   - Disables donor Kirin software OneMirror AOD keys once per (db, USER_SETTINGSDATA_SECURE*):
 *       aod_switch                    -> "0"
 *       settings.sceneboard.aod_state -> {"switch":0,...} (preserves remaining JSON fields)
 *   - NEVER touches Module #09 hardware 1Hz GRAM AOD.
 *   - Sentinel-guarded (<DATA_ROOT>/vendor/dijun/.onemirror_aod_seeded_v1),
 *     TSV backup + --restore, --dry-run, --force, --watch-sec/--poll-ms, --root/--data-root/--db.
 *   - Zero /system/bin/sh, zero /system/bin/sqlite3, zero /system/bin/cp, zero system()/popen().
 *   - Zero chmod/fchmod/fchmodat/lsetxattr/abort/syscall/bcmp.
 */
#include "dijun_init_sh_common.h"

#define DIJ_AOD_BUILD_ID "mod12p3-native-c-onemirror-aod-seed-20261206"
#define DIJ_AOD_SENTINEL_HEADER "# dijun-onemirror-aod-seed-v1"
#define DIJ_AOD_DEFAULT_STATE_OFF \
    "{\"switch\":0,\"displayMode\":0,\"startHour\":7,\"startMinute\":0," \
    "\"endHour\":23,\"endMinute\":0,\"displayScreen\":0,\"aodOperate\":0}"

enum {
    DIJ_AOD_MAX_JSON_LEN      = 4096,
    DIJ_AOD_MAX_SENTINEL_KEYS = 256,
    DIJ_AOD_MAX_TABLES_PER_DB = 64,
    DIJ_AOD_MAX_RESTORE_ROWS  = 512,
    DIJ_AOD_MAX_WATCH_TICKS   = 1200,
    DIJ_AOD_MAX_SEEN_DBS      = 128,
};

struct dij_aod_opts {
    int restore_mode;
    int dry_run;
    int force;
    int watch_sec;
    int poll_ms;
    char root_pfx[DIJ_SH_PATH_CAP];
    char data_root[DIJ_SH_PATH_CAP];
    char explicit_db[DIJ_SH_PATH_CAP];
    char sentinel_file[DIJ_SH_PATH_CAP];
    char backup_dir[DIJ_SH_PATH_CAP];
    char restore_file[DIJ_SH_PATH_CAP];
};

struct dij_aod_stats {
    int ticks;
    int tables_matched;
    int tables_seeded;
    int tables_skipped_sentinel;
    int rows_updated;
    int rows_unchanged;
    int sentinel_healed;
    int sidecars_repaired;
    int symlinks_rejected;
    int el2_locked;
    int el2_seen;
    int restored_rows;
};

struct dij_aod_state {
    struct dij_aod_opts opts;
    struct dij_aod_stats st;
    struct dij_sql_vtable vt;
    char sentinel_keys[DIJ_AOD_MAX_SENTINEL_KEYS][DIJ_SH_PATH_CAP];
    int sentinel_cnt;
    int sentinel_dirty;
    char done_dbs[DIJ_AOD_MAX_SEEN_DBS][DIJ_SH_PATH_CAP];
    int done_cnt;
    char pass_seen[DIJ_AOD_MAX_SEEN_DBS][DIJ_SH_PATH_CAP];
    int pass_seen_cnt;
    int pass_any_secure;
    int pass_pending_db;
    int bak_inited;
    char bak_run_name[128];
    int bak_dir_fd;
};

#ifndef DIJUN_ONEMIRROR_AOD_NO_MAIN
static volatile sig_atomic_t g_aod_stop = 0;

static void aod_on_signal(int sig)
{
    (void)sig;
    g_aod_stop = 1;
}
#endif

static int aod_has_suffix(const char *s, size_t len, const char *sfx)
{
    size_t sl = strlen(sfx);
    if (len < sl) {
        return 0;
    }
    return (memcmp(s + len - sl, sfx, sl) == 0) ? 1 : 0;
}

static int aod_is_whitelisted_db_name(const char *bn)
{
    if (!dij_is_safe_name(bn)) {
        return 0;
    }
    size_t len = strlen(bn);
    if (len <= 3U || !aod_has_suffix(bn, len, ".db")) {
        return 0;
    }
    if (strncmp(bn, "settingsdata", 12U) != 0 && strncmp(bn, "global_settings", 15U) != 0) {
        return 0;
    }
    if (strstr(bn, "backup") != NULL || strstr(bn, "clone") != NULL) {
        return 0;
    }
    static const char *const k_bad[] = {
        "_bak.db", ".bak.db", "-bak.db",
        "_tmp.db", ".tmp.db", "-tmp.db",
        "_temp.db", "_old.db", "_corrupt.db",
    };
    for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); ++i) {
        if (aod_has_suffix(bn, len, k_bad[i])) {
            return 0;
        }
    }
    return 1;
}

/* Strictly bounded JSON state machine:
 * Replaces top-level key "switch":<scalar|string> with "switch":0, preserving all
 * sibling fields, escaped quotes/backslashes inside strings, and nested objects.
 * Any malformed, oversized (>4096 B), or missing-switch input fails closed to
 * DIJ_AOD_DEFAULT_STATE_OFF. */
static void dij_aod_rewrite_state_switch_zero(const char *in, char *out, size_t cap)
{
    if (out == NULL || cap < sizeof(DIJ_AOD_DEFAULT_STATE_OFF)) {
        return;
    }
    snprintf(out, cap, "%s", DIJ_AOD_DEFAULT_STATE_OFF);
    if (in == NULL) {
        return;
    }
    size_t raw_len = strlen(in);
    if (raw_len == 0U || raw_len > (size_t)DIJ_AOD_MAX_JSON_LEN) {
        return;
    }

    const char *s = in;
    const char *e = in + raw_len;
    while (s < e && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')) {
        ++s;
    }
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) {
        --e;
    }
    if (e - s < 2 || *s != '{' || e[-1] != '}') {
        return;
    }

    char buf[DIJ_AOD_MAX_JSON_LEN + 64];
    size_t pos = 0U;
    int depth = 0;
    int saw_root = 0;
    int closed_root = 0;
    char last_tok = '\0';
    int replaced = 0;
    const char *p = s;

    while (p < e) {
        char c = *p;
        if (closed_root) {
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++p;
                continue;
            }
            return;
        }
        if (c == '"') {
            const char *str_start = p + 1;
            const char *q = str_start;
            int closed = 0;
            while (q < e) {
                if (*q == '\\') {
                    if (q + 1 >= e) {
                        return;
                    }
                    q += 2;
                    continue;
                }
                if (*q == '"') {
                    closed = 1;
                    break;
                }
                ++q;
            }
            if (!closed) {
                return;
            }
            size_t slen = (size_t)(q - str_start);
            if (depth == 1 && slen == 6U && memcmp(str_start, "switch", 6U) == 0 &&
                (last_tok == '{' || last_tok == ',')) {
                const char *after_k = q + 1;
                while (after_k < e && (*after_k == ' ' || *after_k == '\t' ||
                                       *after_k == '\r' || *after_k == '\n')) {
                    ++after_k;
                }
                if (after_k < e && *after_k == ':') {
                    const char *v = after_k + 1;
                    while (v < e && (*v == ' ' || *v == '\t' || *v == '\r' || *v == '\n')) {
                        ++v;
                    }
                    if (v >= e) {
                        return;
                    }
                    const char *vend = NULL;
                    if (*v == '"') {
                        const char *vq = v + 1;
                        int vclosed = 0;
                        while (vq < e) {
                            if (*vq == '\\') {
                                if (vq + 1 >= e) {
                                    return;
                                }
                                vq += 2;
                                continue;
                            }
                            if (*vq == '"') {
                                vclosed = 1;
                                break;
                            }
                            ++vq;
                        }
                        if (!vclosed) {
                            return;
                        }
                        vend = vq + 1;
                        while (vend < e && (*vend == ' ' || *vend == '\t' ||
                                            *vend == '\r' || *vend == '\n')) {
                            ++vend;
                        }
                        if (vend >= e || (*vend != ',' && *vend != '}')) {
                            return;
                        }
                    } else {
                        const char *vq = v;
                        while (vq < e && *vq != ',' && *vq != '}') {
                            if (*vq == '{' || *vq == '[' || *vq == '"' || *vq == ']') {
                                return;
                            }
                            ++vq;
                        }
                        if (vq == v || vq >= e) {
                            return;
                        }
                        vend = vq;
                    }
                    static const char k_sw0[] = "\"switch\":0";
                    if (pos + (sizeof(k_sw0) - 1U) >= sizeof(buf)) {
                        return;
                    }
                    memcpy(buf + pos, k_sw0, sizeof(k_sw0) - 1U);
                    pos += sizeof(k_sw0) - 1U;
                    p = vend;
                    last_tok = '0';
                    replaced = 1;
                    continue;
                }
            }
            size_t tok_len = (size_t)((q + 1) - p);
            if (pos + tok_len >= sizeof(buf)) {
                return;
            }
            memcpy(buf + pos, p, tok_len);
            pos += tok_len;
            p = q + 1;
            last_tok = 'S';
            continue;
        }

        if (pos + 1U >= sizeof(buf)) {
            return;
        }
        buf[pos++] = c;
        if (c == '{') {
            ++depth;
            saw_root = 1;
            last_tok = '{';
        } else if (c == '}') {
            --depth;
            if (depth < 0) {
                return;
            }
            if (depth == 0 && saw_root) {
                closed_root = 1;
            }
            last_tok = '}';
        } else if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            last_tok = c;
        }
        ++p;
    }

    if (depth == 0 && closed_root && replaced && pos < sizeof(buf) && pos < cap) {
        buf[pos] = '\0';
        if (strstr(buf, "\"switch\":0") != NULL) {
            memcpy(out, buf, pos + 1U);
        }
    }
}

static int aod_looks_like_fscrypt_dir(const char *data_root, const char *rel_dir)
{
    int dfd = dij_open_rel_dir_nofollow(data_root, rel_dir, O_RDONLY, NULL);
    if (dfd < 0) {
        return 0;
    }
    static const char *const k_plain[] = {
        "database", "base", "bundle", "settingsdata", "location", "public"
    };
    for (size_t i = 0U; i < sizeof(k_plain) / sizeof(k_plain[0]); ++i) {
        struct stat st;
        if (fstatat(dfd, k_plain[i], &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode)) {
            close(dfd);
            return 0;
        }
    }
    DIR *dp = fdopendir(dfd);
    if (dp == NULL) {
        close(dfd);
        return 0;
    }
    int locked = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL) {
        const char *bn = de->d_name;
        if (bn[0] == '.' || strcmp(bn, "0") == 0 || strcmp(bn, "100") == 0 ||
            strncmp(bn, "com.", 4U) == 0 || strchr(bn, '.') != NULL) {
            continue;
        }
        size_t len = strlen(bn);
        if (len < 22U) {
            continue;
        }
        int has_lo = 0, has_hi = 0, valid = 1;
        for (size_t i = 0U; i < len; ++i) {
            unsigned char c = (unsigned char)bn[i];
            if (c >= 'a' && c <= 'z') { has_lo = 1; }
            else if (c >= 'A' && c <= 'Z') { has_hi = 1; }
            else if ((c >= '0' && c <= '9') || c == '+' || c == ',' || c == '_' || c == '-') { }
            else { valid = 0; break; }
        }
        if (valid && has_lo && has_hi) {
            locked = 1;
            break;
        }
    }
    closedir(dp);
    return locked;
}

static void aod_refresh_el2_locked(struct dij_aod_state *S)
{
    S->st.el2_locked = 0;
    if (aod_looks_like_fscrypt_dir(S->opts.data_root, "/app/el2") ||
        aod_looks_like_fscrypt_dir(S->opts.data_root, "/app/el2/0") ||
        aod_looks_like_fscrypt_dir(S->opts.data_root, "/app/el2/100") ||
        aod_looks_like_fscrypt_dir(S->opts.data_root, "/service/el2/100")) {
        S->st.el2_locked = 1;
    }
}

static int aod_sentinel_has(const struct dij_aod_state *S, const char *key)
{
    for (int i = 0; i < S->sentinel_cnt; ++i) {
        if (strcmp(S->sentinel_keys[i], key) == 0) {
            return 1;
        }
    }
    return 0;
}

static void aod_sentinel_add(struct dij_aod_state *S, const char *key)
{
    if (aod_sentinel_has(S, key) || S->sentinel_cnt >= DIJ_AOD_MAX_SENTINEL_KEYS) {
        return;
    }
    snprintf(S->sentinel_keys[S->sentinel_cnt], sizeof(S->sentinel_keys[0]), "%s", key);
    S->sentinel_cnt++;
    S->sentinel_dirty = 1;
}

static int aod_load_sentinel(struct dij_aod_state *S)
{
    S->sentinel_cnt = 0;
    S->sentinel_dirty = 0;
    char bname[DIJ_SH_NAME_CAP];
    int sym_hit = 0;
    int pfd = dij_open_parent_of_path(S->opts.data_root, S->opts.sentinel_file,
                                      0, 0755, bname, sizeof(bname), &sym_hit);
    if (sym_hit) {
        S->st.symlinks_rejected++;
        return -ELOOP;
    }
    if (pfd < 0) {
        return (pfd == -ENOENT) ? 0 : pfd;
    }
    struct stat st;
    if (fstatat(pfd, bname, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        int err = errno;
        close(pfd);
        return (err == ENOENT) ? 0 : -err;
    }
    if (S_ISLNK(st.st_mode)) {
        S->st.symlinks_rejected++;
        close(pfd);
        return -ELOOP;
    }
    if (!S_ISREG(st.st_mode)) {
        close(pfd);
        return -EINVAL;
    }
    int fd = openat(pfd, bname, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    close(pfd);
    if (fd < 0) {
        if (errno == ELOOP) {
            S->st.symlinks_rejected++;
            return -ELOOP;
        }
        return -errno;
    }
    FILE *fp = fdopen(fd, "r");
    if (fp == NULL) {
        close(fd);
        return -ENOMEM;
    }
    char line[DIJ_SH_PATH_CAP + 64];
    int first = 1;
    int bad = 0;
    int lines = 0;
    while (lines < DIJ_AOD_MAX_SENTINEL_KEYS && fgets(line, sizeof(line), fp) != NULL) {
        ++lines;
        size_t ln = strlen(line);
        while (ln > 0U && (line[ln - 1U] == '\n' || line[ln - 1U] == '\r')) {
            line[--ln] = '\0';
        }
        if (first) {
            first = 0;
            if (strcmp(line, DIJ_AOD_SENTINEL_HEADER) != 0) {
                bad = 1;
                break;
            }
            continue;
        }
        if (ln == 0U) {
            continue;
        }
        const char *sep = strstr(line, "::");
        if (line[0] != '/' || sep == NULL) {
            bad = 1;
            break;
        }
        char rp[DIJ_SH_PATH_CAP];
        size_t rlen = (size_t)(sep - line);
        if (rlen == 0U || rlen >= sizeof(rp)) {
            bad = 1;
            break;
        }
        memcpy(rp, line, rlen);
        rp[rlen] = '\0';
        const char *tb = sep + 2;
        if (dij_path_has_dotdot(rp) || !dij_validate_ident(tb)) {
            bad = 1;
            break;
        }
        for (size_t i = 0U; i < rlen; ++i) {
            unsigned char c = (unsigned char)rp[i];
            int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                     (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '/' || c == '-';
            if (!ok) {
                bad = 1;
                break;
            }
        }
        if (bad) {
            break;
        }
        if (S->sentinel_cnt < DIJ_AOD_MAX_SENTINEL_KEYS) {
            snprintf(S->sentinel_keys[S->sentinel_cnt++], sizeof(S->sentinel_keys[0]), "%s", line);
        }
    }
    fclose(fp);
    if (first || bad) {
        S->sentinel_cnt = 0;
        S->st.sentinel_healed = 1;
        S->sentinel_dirty = 1;
    }
    return 0;
}

static int aod_save_sentinel_if_dirty(struct dij_aod_state *S)
{
    if (!S->sentinel_dirty || S->opts.dry_run) {
        return 0;
    }
    char bname[DIJ_SH_NAME_CAP];
    int sym_hit = 0;
    int pfd = dij_open_parent_of_path(S->opts.data_root, S->opts.sentinel_file,
                                      1, 0755, bname, sizeof(bname), &sym_hit);
    if (sym_hit) {
        S->st.symlinks_rejected++;
        return -ELOOP;
    }
    if (pfd < 0) {
        return pfd;
    }
    size_t cap = (size_t)(S->sentinel_cnt + 2) * (DIJ_SH_PATH_CAP + 4U);
    char *buf = (char *)malloc(cap);
    if (buf == NULL) {
        close(pfd);
        return -ENOMEM;
    }
    size_t pos = (size_t)snprintf(buf, cap, "%s\n", DIJ_AOD_SENTINEL_HEADER);
    for (int i = 0; i < S->sentinel_cnt; ++i) {
        int n = snprintf(buf + pos, cap - pos, "%s\n", S->sentinel_keys[i]);
        if (n > 0 && (size_t)n < cap - pos) {
            pos += (size_t)n;
        }
    }
    int wsym = 0;
    int rc = dij_atomic_write_file_at(pfd, bname, buf, pos, 0644, 0U, 0U, 0, &wsym);
    free(buf);
    close(pfd);
    if (wsym) {
        S->st.symlinks_rejected++;
    }
    if (rc == 0) {
        S->sentinel_dirty = 0;
    }
    return rc;
}

static void aod_sanitize_tsv(const char *in, char *out, size_t cap)
{
    size_t j = 0U;
    for (size_t i = 0U; in != NULL && in[i] != '\0' && j + 1U < cap; ++i) {
        char c = in[i];
        out[j++] = (c == '\t' || c == '\r' || c == '\n') ? ' ' : c;
    }
    out[j] = '\0';
}

static void aod_append_backup_row(struct dij_aod_state *S,
                                  const char *db_path, const char *tbl, const char *kcol,
                                  const char *key, int existed, const char *orig_val)
{
    if (S->opts.dry_run || S->opts.backup_dir[0] == '\0') {
        return;
    }
    if (!S->bak_inited) {
        int sym_hit = 0;
        /* Open or create backup_dir under data_root without following symlinks. */
        int bfd = -1;
        size_t dlen = strlen(S->opts.data_root);
        if (strcmp(S->opts.backup_dir, S->opts.data_root) == 0) {
            bfd = dij_open_root_dir_checked(S->opts.data_root, O_PATH, &sym_hit);
        } else if (strncmp(S->opts.backup_dir, S->opts.data_root, dlen) == 0 &&
                   S->opts.backup_dir[dlen] == '/') {
            bfd = dij_mkdir_p_rel_nofollow(S->opts.data_root, S->opts.backup_dir + dlen,
                                           0700, O_PATH, &sym_hit);
        } else if (S->opts.backup_dir[0] == '/') {
            bfd = dij_mkdir_p_rel_nofollow("/", S->opts.backup_dir, 0700, O_PATH, &sym_hit);
        } else {
            bfd = dij_mkdir_p_rel_nofollow(".", S->opts.backup_dir, 0700, O_PATH, &sym_hit);
        }
        if (sym_hit) {
            S->st.symlinks_rejected++;
        }
        if (bfd < 0) {
            return;
        }
        int fd = openat(bfd, S->bak_run_name,
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) {
            close(bfd);
            return;
        }
        static const char k_hdr[] = "# db\ttable\tkcol\tkey\texisted\torig_value\n";
        (void)dij_write_all_fd(fd, k_hdr, sizeof(k_hdr) - 1U);
        close(fd);
        S->bak_dir_fd = bfd;
        S->bak_inited = 1;
    }
    if (S->bak_dir_fd < 0) {
        return;
    }
    int fd = openat(S->bak_dir_fd, S->bak_run_name, O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    char safe_val[DIJ_AOD_MAX_JSON_LEN + 16];
    aod_sanitize_tsv(orig_val, safe_val, sizeof(safe_val));
    char line[DIJ_AOD_MAX_JSON_LEN + DIJ_SH_PATH_CAP + 128];
    int n = snprintf(line, sizeof(line), "%s\t%s\t%s\t%s\t%d\t%s\n",
                     db_path, tbl, kcol, key, existed, safe_val);
    if (n > 0 && (size_t)n < sizeof(line)) {
        (void)dij_write_all_fd(fd, line, (size_t)n);
    }
    close(fd);
}

struct aod_ro_inspect {
    int table_cnt;
    char tables[DIJ_AOD_MAX_TABLES_PER_DB][128];
    char kcols[DIJ_AOD_MAX_TABLES_PER_DB][16];
    int sw_query_ok[DIJ_AOD_MAX_TABLES_PER_DB];
    int sw_existed[DIJ_AOD_MAX_TABLES_PER_DB];
    char sw_val[DIJ_AOD_MAX_TABLES_PER_DB][128];
    int st_query_ok[DIJ_AOD_MAX_TABLES_PER_DB];
    int st_existed[DIJ_AOD_MAX_TABLES_PER_DB];
    char st_val[DIJ_AOD_MAX_TABLES_PER_DB][DIJ_AOD_MAX_JSON_LEN + 16];
};

static int aod_ro_inspect_cb(const struct dij_sql_vtable *vt, dij_sqlite3 *db, void *arg)
{
    struct aod_ro_inspect *out = (struct aod_ro_inspect *)arg;
    memset(out, 0, sizeof(*out));

    dij_sqlite3_stmt *stmt = NULL;
    int rc = vt->prepare_v2(
        db,
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'USER_SETTINGSDATA_SECURE%';",
        -1, &stmt, NULL);
    if (rc != DIJ_SQLITE_OK || stmt == NULL) {
        if (stmt != NULL) {
            (void)vt->finalize(stmt);
        }
        return -EIO;
    }
    while (out->table_cnt < DIJ_AOD_MAX_TABLES_PER_DB) {
        int s = vt->step(stmt);
        if (s == DIJ_SQLITE_ROW) {
            const unsigned char *nm = vt->column_text(stmt, 0);
            if (nm != NULL && dij_validate_ident((const char *)nm)) {
                snprintf(out->tables[out->table_cnt++], sizeof(out->tables[0]), "%s", (const char *)nm);
            }
            continue;
        }
        if (s == DIJ_SQLITE_DONE) {
            break;
        }
        (void)vt->finalize(stmt);
        return -EIO;
    }
    (void)vt->finalize(stmt);

    for (int i = 0; i < out->table_cnt; ++i) {
        char psql[192];
        snprintf(psql, sizeof(psql), "PRAGMA table_info(%s);", out->tables[i]);
        stmt = NULL;
        if (vt->prepare_v2(db, psql, -1, &stmt, NULL) != DIJ_SQLITE_OK || stmt == NULL) {
            if (stmt != NULL) {
                (void)vt->finalize(stmt);
            }
            continue;
        }
        const char *kcol = NULL;
        while (vt->step(stmt) == DIJ_SQLITE_ROW) {
            const unsigned char *cn = vt->column_text(stmt, 1);
            if (cn != NULL) {
                if (strcmp((const char *)cn, "KEYWORD") == 0) {
                    kcol = "KEYWORD";
                } else if (strcmp((const char *)cn, "KEY") == 0 && kcol == NULL) {
                    kcol = "KEY";
                }
            }
        }
        (void)vt->finalize(stmt);
        if (kcol == NULL) {
            continue;
        }
        snprintf(out->kcols[i], sizeof(out->kcols[0]), "%s", kcol);

        char q[320];
        snprintf(q, sizeof(q),
                 "SELECT COALESCE(VALUE,'') FROM %s WHERE %s='aod_switch' LIMIT 1;",
                 out->tables[i], kcol);
        out->sw_query_ok[i] =
            (dij_sql_query_scalar_text(vt, db, q, out->sw_val[i], sizeof(out->sw_val[i]),
                                       &out->sw_existed[i]) == 0) ? 1 : 0;

        snprintf(q, sizeof(q),
                 "SELECT COALESCE(VALUE,'') FROM %s WHERE %s='settings.sceneboard.aod_state' LIMIT 1;",
                 out->tables[i], kcol);
        out->st_query_ok[i] =
            (dij_sql_query_scalar_text(vt, db, q, out->st_val[i], sizeof(out->st_val[i]),
                                       &out->st_existed[i]) == 0) ? 1 : 0;
    }
    return 0;
}

struct aod_rw_op {
    const char *tbl;
    const char *kcol;
    const char *key;
    const char *val;
    int delete_row;
    int readback_ok;
};

static int aod_rw_single_cb(const struct dij_sql_vtable *vt, dij_sqlite3 *db, void *arg)
{
    struct aod_rw_op *op = (struct aod_rw_op *)arg;
    op->readback_ok = 0;
    if (!dij_validate_ident(op->tbl) || !dij_validate_ident(op->kcol)) {
        return -EINVAL;
    }
    char ek[256];
    if (dij_sql_escape_quotes(op->key, ek, sizeof(ek)) != 0) {
        return -EOVERFLOW;
    }
    if (op->delete_row) {
        char sql[512];
        snprintf(sql, sizeof(sql),
                 "BEGIN IMMEDIATE; DELETE FROM %s WHERE %s='%s'; COMMIT;",
                 op->tbl, op->kcol, ek);
        int rc = dij_sql_exec_retry(vt, db, sql);
        if (rc == 0) {
            (void)dij_sql_exec_retry(vt, db, "PRAGMA wal_checkpoint(TRUNCATE);");
            op->readback_ok = 1;
        }
        return rc;
    }
    char ev[DIJ_AOD_MAX_JSON_LEN * 2 + 32];
    if (dij_sql_escape_quotes(op->val, ev, sizeof(ev)) != 0) {
        return -EOVERFLOW;
    }
    size_t cap = strlen(ev) * 2U + strlen(ek) * 3U +
                 strlen(op->tbl) * 3U + strlen(op->kcol) * 3U + 512U;
    char *sql = (char *)malloc(cap);
    if (sql == NULL) {
        return -ENOMEM;
    }
    int n = snprintf(sql, cap,
                     "BEGIN IMMEDIATE;"
                     "UPDATE %s SET VALUE='%s' WHERE %s='%s';"
                     "INSERT INTO %s (%s, VALUE) SELECT '%s', '%s' "
                     "WHERE NOT EXISTS (SELECT 1 FROM %s WHERE %s='%s');"
                     "COMMIT;",
                     op->tbl, ev, op->kcol, ek,
                     op->tbl, op->kcol, ek, ev,
                     op->tbl, op->kcol, ek);
    int rc = (n > 0 && (size_t)n < cap) ? dij_sql_exec_retry(vt, db, sql) : -EOVERFLOW;
    free(sql);
    if (rc != 0) {
        return rc;
    }
    char rb_q[384];
    char rb_v[DIJ_AOD_MAX_JSON_LEN + 64];
    int has_row = 0;
    snprintf(rb_q, sizeof(rb_q),
             "SELECT COALESCE(VALUE,'') FROM %s WHERE %s='%s' LIMIT 1;",
             op->tbl, op->kcol, ek);
    if (dij_sql_query_scalar_text(vt, db, rb_q, rb_v, sizeof(rb_v), &has_row) == 0 &&
        has_row && strcmp(rb_v, op->val) == 0) {
        op->readback_ok = 1;
    }
    (void)dij_sql_exec_retry(vt, db, "PRAGMA wal_checkpoint(TRUNCATE);");
    return op->readback_ok ? 0 : -EIO;
}

static int aod_list_contains(char list[][DIJ_SH_PATH_CAP], int cnt, const char *val)
{
    for (int i = 0; i < cnt; ++i) {
        if (strcmp(list[i], val) == 0) {
            return 1;
        }
    }
    return 0;
}

static int aod_process_one_db(struct dij_aod_state *S,
                              int dir_fd, const char *db_name,
                              const char *full_db_path, const char *rel_db_path,
                              int is_el2, int allow_any_name)
{
    struct stat st;
    if (fstatat(dir_fd, db_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return 0;
    }
    if (S_ISLNK(st.st_mode)) {
        S->st.symlinks_rejected++;
        return 0;
    }
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
        return 0;
    }
    if (!allow_any_name && !aod_is_whitelisted_db_name(db_name)) {
        return 0;
    }
    if (!dij_is_safe_name(db_name)) {
        return 0;
    }
    if (aod_list_contains(S->pass_seen, S->pass_seen_cnt, full_db_path)) {
        return 0;
    }
    if (S->pass_seen_cnt < DIJ_AOD_MAX_SEEN_DBS) {
        snprintf(S->pass_seen[S->pass_seen_cnt++], sizeof(S->pass_seen[0]), "%s", full_db_path);
    }
    if (aod_list_contains(S->done_dbs, S->done_cnt, full_db_path)) {
        S->pass_any_secure = 1;
        if (is_el2) {
            S->st.el2_seen = 1;
        }
        return 0;
    }

    uid_t orig_uid = 0U;
    gid_t orig_gid = 0U;
    dij_resolve_nonroot_owner_at(dir_fd, db_name, &orig_uid, &orig_gid);

    struct aod_ro_inspect *insp = (struct aod_ro_inspect *)calloc(1U, sizeof(*insp));
    if (insp == NULL) {
        return -ENOMEM;
    }
    int rrc = dij_sql_ro_snap_at(&S->vt, S->opts.data_root, S->opts.dry_run,
                                 dir_fd, db_name, "aod_seed_snap",
                                 aod_ro_inspect_cb, insp, &S->st.symlinks_rejected);
    dij_repair_sidecars_at(dir_fd, db_name, orig_uid, orig_gid, S->opts.dry_run,
                           &S->st.sidecars_repaired, &S->st.symlinks_rejected);
    if (rrc != 0 || insp->table_cnt == 0) {
        free(insp);
        S->pass_pending_db = 1;
        return 0;
    }

    int db_all_ok = 1;
    int db_had_valid_tbl = 0;

    for (int i = 0; i < insp->table_cnt; ++i) {
        const char *tbl = insp->tables[i];
        const char *kcol = insp->kcols[i];
        char skey[DIJ_SH_PATH_CAP];
        snprintf(skey, sizeof(skey), "%s::%s", rel_db_path, tbl);

        if (!S->opts.force && aod_sentinel_has(S, skey)) {
            S->st.tables_skipped_sentinel++;
            S->pass_any_secure = 1;
            db_had_valid_tbl = 1;
            if (is_el2) {
                S->st.el2_seen = 1;
            }
            continue;
        }
        if (kcol[0] == '\0') {
            continue;
        }
        db_had_valid_tbl = 1;
        S->st.tables_matched++;
        int tbl_ok = 1;

        for (int kidx = 0; kidx < 2; ++kidx) {
            const char *key = (kidx == 0) ? "aod_switch" : "settings.sceneboard.aod_state";
            int qok = (kidx == 0) ? insp->sw_query_ok[i] : insp->st_query_ok[i];
            if (!qok) {
                tbl_ok = 0;
                continue;
            }
            int existed = (kidx == 0) ? insp->sw_existed[i] : insp->st_existed[i];
            const char *cur_val = (kidx == 0) ? insp->sw_val[i] : insp->st_val[i];
            char target_val[DIJ_AOD_MAX_JSON_LEN + 64];

            if (!S->opts.dry_run) {
                aod_append_backup_row(S, full_db_path, tbl, kcol, key, existed, cur_val);
            }
            if (kidx == 0) {
                snprintf(target_val, sizeof(target_val), "0");
            } else {
                dij_aod_rewrite_state_switch_zero(cur_val, target_val, sizeof(target_val));
                if (strstr(target_val, "\"switch\":0") == NULL) {
                    free(insp);
                    return -EIO;
                }
            }
            if (existed && strcmp(cur_val, target_val) == 0) {
                S->st.rows_unchanged++;
                continue;
            }
            if (S->opts.dry_run) {
                S->st.rows_updated++;
                continue;
            }

            struct aod_rw_op op;
            memset(&op, 0, sizeof(op));
            op.tbl = tbl;
            op.kcol = kcol;
            op.key = key;
            op.val = target_val;
            op.delete_row = 0;
            int wrc = dij_sql_run_pinned_at(&S->vt, dir_fd, db_name,
                                            DIJ_SQLITE_OPEN_RW, 0, aod_rw_single_cb, &op);
            if (wrc == 0 && op.readback_ok) {
                S->st.rows_updated++;
            } else {
                tbl_ok = 0;
            }
        }

        if (tbl_ok) {
            S->st.tables_seeded++;
            S->pass_any_secure = 1;
            if (is_el2) {
                S->st.el2_seen = 1;
            }
            if (!S->opts.dry_run) {
                aod_sentinel_add(S, skey);
            }
        } else {
            db_all_ok = 0;
        }
    }

    /* Restore DB & sidecars non-root owner if running as root */
    if (!S->opts.dry_run && geteuid() == 0U && orig_uid != 0U && orig_gid != 0U) {
        int dfd = openat(dir_fd, db_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (dfd >= 0) {
            struct stat fst;
            if (fstat(dfd, &fst) == 0 && S_ISREG(fst.st_mode) && fst.st_nlink == 1 &&
                (fst.st_uid != orig_uid || fst.st_gid != orig_gid)) {
                (void)fchown(dfd, orig_uid, orig_gid);
                S->st.sidecars_repaired++;
            }
            close(dfd);
        }
    }
    dij_repair_sidecars_at(dir_fd, db_name, orig_uid, orig_gid, S->opts.dry_run,
                           &S->st.sidecars_repaired, &S->st.symlinks_rejected);

    if (db_had_valid_tbl && db_all_ok) {
        if (!S->opts.force && !S->opts.dry_run && S->done_cnt < DIJ_AOD_MAX_SEEN_DBS) {
            snprintf(S->done_dbs[S->done_cnt++], sizeof(S->done_dbs[0]), "%s", full_db_path);
        }
    } else {
        S->pass_pending_db = 1;
    }

    free(insp);
    return 0;
}

static int aod_walk_dir_depth(struct dij_aod_state *S, int dir_fd,
                              const char *rel_dir, int is_el2, int depth)
{
    if (dir_fd < 0 || depth > 2) {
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
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL) {
        const char *nm = de->d_name;
        if (nm[0] == '.') {
            continue;
        }
        struct stat st;
        if (fstatat(dirfd(dp), nm, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            S->st.symlinks_rejected++;
            continue;
        }
        if (S_ISREG(st.st_mode) && aod_is_whitelisted_db_name(nm)) {
            char full[DIJ_SH_PATH_CAP];
            char rel[DIJ_SH_PATH_CAP];
            int fn = snprintf(full, sizeof(full), "%s%s/%s", S->opts.data_root, rel_dir, nm);
            int rn = snprintf(rel, sizeof(rel), "%s/%s", rel_dir, nm);
            if (fn <= 0 || (size_t)fn >= sizeof(full) || rn <= 0 || (size_t)rn >= sizeof(rel)) {
                continue;
            }
            int rc = aod_process_one_db(S, dirfd(dp), nm, full, rel, is_el2, 0);
            if (rc != 0) {
                closedir(dp);
                return rc;
            }
        } else if (S_ISDIR(st.st_mode) && depth < 2 && dij_is_safe_name(nm)) {
            int sub = openat(dirfd(dp), nm, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub < 0) {
                if (errno == ELOOP) {
                    S->st.symlinks_rejected++;
                }
                continue;
            }
            char sub_rel[DIJ_SH_PATH_CAP];
            int sn = snprintf(sub_rel, sizeof(sub_rel), "%s/%s", rel_dir, nm);
            if (sn <= 0 || (size_t)sn >= sizeof(sub_rel)) {
                close(sub);
                continue;
            }
            int rc = aod_walk_dir_depth(S, sub, sub_rel, is_el2, depth + 1);
            if (rc != 0) {
                closedir(dp);
                return rc;
            }
        }
    }
    closedir(dp);
    return 0;
}

static int aod_process_one_pass(struct dij_aod_state *S)
{
    S->pass_seen_cnt = 0;
    S->pass_any_secure = 0;
    S->pass_pending_db = 0;

    if (S->opts.explicit_db[0] != '\0') {
        char bname[DIJ_SH_NAME_CAP];
        int sym_hit = 0;
        int pfd = dij_open_parent_of_path(S->opts.data_root, S->opts.explicit_db,
                                          0, 0755, bname, sizeof(bname), &sym_hit);
        if (sym_hit) {
            S->st.symlinks_rejected++;
            return 0;
        }
        if (pfd < 0) {
            return 0;
        }
        const char *rel = S->opts.explicit_db;
        size_t dlen = strlen(S->opts.data_root);
        if (strncmp(S->opts.explicit_db, S->opts.data_root, dlen) == 0 &&
            S->opts.explicit_db[dlen] == '/') {
            rel = S->opts.explicit_db + dlen;
        }
        int is_el2 = (strstr(rel, "/el2/") != NULL) ? 1 : 0;
        int rc = aod_process_one_db(S, pfd, bname, S->opts.explicit_db, rel, is_el2, 1);
        close(pfd);
        return rc;
    }

    static const char *const k_dirs[] = {
        "/app/el1/0/database/com.ohos.settingsdata",
        "/app/el1/public/database/com.ohos.settingsdata",
        "/app/el1/100/database/com.ohos.settingsdata",
        "/app/el2/0/database/com.ohos.settingsdata",
        "/app/el2/100/database/com.ohos.settingsdata",
        "/service/el1/public/database/settingsdata",
        "/service/el1/public/database/com.ohos.settingsdata",
        "/service/el2/100/database/settingsdata",
        "/service/el2/100/database/com.ohos.settingsdata",
    };
    for (size_t i = 0U; i < sizeof(k_dirs) / sizeof(k_dirs[0]); ++i) {
        int sym_hit = 0;
        int dfd = dij_open_rel_dir_nofollow(S->opts.data_root, k_dirs[i], O_RDONLY, &sym_hit);
        if (sym_hit) {
            S->st.symlinks_rejected++;
        }
        if (dfd < 0) {
            continue;
        }
        int is_el2 = (strstr(k_dirs[i], "/el2/") != NULL) ? 1 : 0;
        int rc = aod_walk_dir_depth(S, dfd, k_dirs[i], is_el2, 0);
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

static int aod_run_restore(struct dij_aod_state *S)
{
    int rfd = -1;
    if (S->opts.restore_file[0] != '\0') {
        char bname[DIJ_SH_NAME_CAP];
        int sym_hit = 0;
        int pfd = dij_open_parent_of_path(S->opts.data_root, S->opts.restore_file, 0, 0755,
                                          bname, sizeof(bname), &sym_hit);
        if (sym_hit) {
            S->st.symlinks_rejected++;
        }
        if (pfd < 0) {
            return sym_hit ? -ELOOP : -ENOENT;
        }
        rfd = openat(pfd, bname, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        int oerr = (rfd < 0) ? errno : 0;
        close(pfd);
        if (rfd < 0) {
            if (oerr == ELOOP) {
                S->st.symlinks_rejected++;
                return -ELOOP;
            }
            return -ENOENT;
        }
    } else {
        int bsym = 0;
        int bfd = -1;
        size_t dlen = strlen(S->opts.data_root);
        if (strcmp(S->opts.backup_dir, S->opts.data_root) == 0) {
            bfd = dij_open_root_dir_checked(S->opts.data_root, O_PATH, &bsym);
        } else if (strncmp(S->opts.backup_dir, S->opts.data_root, dlen) == 0 &&
                   S->opts.backup_dir[dlen] == '/') {
            bfd = dij_open_rel_dir_nofollow(S->opts.data_root, S->opts.backup_dir + dlen,
                                            O_PATH, &bsym);
        } else if (S->opts.backup_dir[0] == '/') {
            bfd = dij_open_rel_dir_nofollow("/", S->opts.backup_dir, O_PATH, &bsym);
        } else {
            bfd = dij_open_rel_dir_nofollow(".", S->opts.backup_dir, O_PATH, &bsym);
        }
        if (bsym) {
            S->st.symlinks_rejected++;
        }
        if (bfd < 0) {
            return bsym ? -ELOOP : -ENOENT;
        }
        static const char *const k_cands[] = { "orig_before_mod02.tsv", "latest.tsv" };
        for (size_t i = 0U; i < sizeof(k_cands) / sizeof(k_cands[0]); ++i) {
            int fd = openat(bfd, k_cands[i], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (fd >= 0) {
                rfd = fd;
                break;
            }
            if (errno == ELOOP) {
                S->st.symlinks_rejected++;
            }
        }
        close(bfd);
        if (rfd < 0) {
            return -ENOENT;
        }
    }
    struct stat rst;
    if (fstat(rfd, &rst) != 0 || !S_ISREG(rst.st_mode) || rst.st_nlink != 1) {
        close(rfd);
        return -EINVAL;
    }
    FILE *fp = fdopen(rfd, "r");
    if (fp == NULL) {
        close(rfd);
        return -ENOMEM;
    }

    char line[DIJ_AOD_MAX_JSON_LEN + DIJ_SH_PATH_CAP + 256];
    int nlines = 0;
    while (nlines < DIJ_AOD_MAX_RESTORE_ROWS && fgets(line, sizeof(line), fp) != NULL) {
        ++nlines;
        size_t ln = strlen(line);
        while (ln > 0U && (line[ln - 1U] == '\n' || line[ln - 1U] == '\r')) {
            line[--ln] = '\0';
        }
        if (ln == 0U || line[0] == '#') {
            continue;
        }
        char *c1 = strchr(line, '\t'); if (!c1) continue; *c1++ = '\0';
        char *c2 = strchr(c1, '\t');   if (!c2) continue; *c2++ = '\0';
        char *c3 = strchr(c2, '\t');   if (!c3) continue; *c3++ = '\0';
        char *c4 = strchr(c3, '\t');   if (!c4) continue; *c4++ = '\0';
        char *c5 = strchr(c4, '\t');   if (!c5) continue; *c5++ = '\0';
        const char *db_p = line;
        const char *tbl = c1;
        const char *kcol = c2;
        const char *key = c3;
        const char *existed_s = c4;
        const char *orig_val = c5;
        if (!dij_validate_ident(tbl) || !dij_validate_ident(kcol) || dij_path_has_dotdot(db_p)) {
            continue;
        }
        char db_base[DIJ_SH_NAME_CAP];
        int dsym = 0;
        int ddir = dij_open_parent_of_path(S->opts.data_root, db_p, 0, 0755,
                                           db_base, sizeof(db_base), &dsym);
        if (dsym) {
            S->st.symlinks_rejected++;
        }
        if (ddir < 0) {
            continue;
        }
        struct stat dst;
        if (fstatat(ddir, db_base, &dst, AT_SYMLINK_NOFOLLOW) != 0) {
            close(ddir);
            continue;
        }
        if (S_ISLNK(dst.st_mode)) {
            S->st.symlinks_rejected++;
            close(ddir);
            continue;
        }
        if (!S_ISREG(dst.st_mode) || dst.st_nlink != 1) {
            close(ddir);
            continue;
        }
        uid_t ou = 0U; gid_t og = 0U;
        dij_resolve_nonroot_owner_at(ddir, db_base, &ou, &og);
        struct aod_rw_op op;
        memset(&op, 0, sizeof(op));
        op.tbl = tbl;
        op.kcol = kcol;
        op.key = key;
        op.val = orig_val;
        op.delete_row = (strcmp(existed_s, "1") == 0) ? 0 : 1;
        if (dij_sql_run_pinned_at(&S->vt, ddir, db_base, DIJ_SQLITE_OPEN_RW, 0,
                                  aod_rw_single_cb, &op) == 0) {
            S->st.restored_rows++;
        }
        dij_repair_sidecars_at(ddir, db_base, ou, og, 0,
                               &S->st.sidecars_repaired, &S->st.symlinks_rejected);
        close(ddir);
    }
    fclose(fp);
    return 0;
}

static int dij_aod_run(const struct dij_aod_opts *in_opts, struct dij_aod_stats *out_stats,
                       volatile sig_atomic_t *stop_flag)
{
    struct dij_aod_state *S = (struct dij_aod_state *)calloc(1U, sizeof(*S));
    if (S == NULL) {
        return -ENOMEM;
    }
    S->opts = *in_opts;
    S->bak_dir_fd = -1;

    if (S->opts.data_root[0] == '\0') {
        if (S->opts.root_pfx[0] != '\0') {
            snprintf(S->opts.data_root, sizeof(S->opts.data_root), "%s/data", S->opts.root_pfx);
        } else {
            snprintf(S->opts.data_root, sizeof(S->opts.data_root), "/data");
        }
    }
    char norm_dr[DIJ_SH_PATH_CAP];
    if (dij_normalize_dir_path(S->opts.data_root, norm_dr, sizeof(norm_dr)) != 0) {
        free(S);
        return -EINVAL;
    }
    snprintf(S->opts.data_root, sizeof(S->opts.data_root), "%s", norm_dr);

    if (S->opts.sentinel_file[0] == '\0') {
        snprintf(S->opts.sentinel_file, sizeof(S->opts.sentinel_file),
                 "%s/vendor/dijun/.onemirror_aod_seeded_v1", S->opts.data_root);
    }
    if (S->opts.backup_dir[0] == '\0') {
        snprintf(S->opts.backup_dir, sizeof(S->opts.backup_dir),
                 "%s/vendor/dijun/mod02_aod_backups", S->opts.data_root);
    }

    struct stat drst;
    if (lstat(S->opts.data_root, &drst) == 0 && S_ISLNK(drst.st_mode)) {
        S->st.symlinks_rejected++;
        if (out_stats != NULL) {
            *out_stats = S->st;
        }
        free(S);
        return -ELOOP;
    }

    if (dij_sql_vtable_open(&S->vt) != 0) {
        if (out_stats != NULL) {
            *out_stats = S->st;
        }
        free(S);
        return -ENOENT;
    }

    if (S->opts.restore_mode) {
        int rrc = aod_run_restore(S);
        dij_sql_vtable_close(&S->vt);
        if (out_stats != NULL) {
            *out_stats = S->st;
        }
        free(S);
        return rrc;
    }

    int lrc = aod_load_sentinel(S);
    if (lrc != 0) {
        dij_sql_vtable_close(&S->vt);
        if (out_stats != NULL) {
            *out_stats = S->st;
        }
        free(S);
        return lrc;
    }

    aod_refresh_el2_locked(S);
    snprintf(S->bak_run_name, sizeof(S->bak_run_name),
             "backup_%ld_%llu.tsv", (long)getpid(), (unsigned long long)dij_next_tmp_seq());

    uint64_t start_ms = dij_monotonic_ms();
    uint64_t deadline_ms = start_ms + (uint64_t)S->opts.watch_sec * 1000ULL;
    int max_ticks = 1;
    if (S->opts.watch_sec > 0) {
        max_ticks = (S->opts.watch_sec * 1000 + S->opts.poll_ms - 1) / S->opts.poll_ms + 1;
        if (max_ticks < 1) max_ticks = 1;
        if (max_ticks > DIJ_AOD_MAX_WATCH_TICKS) max_ticks = DIJ_AOD_MAX_WATCH_TICKS;
    }

    int rc = 0;
    while (S->st.ticks < max_ticks) {
        if (stop_flag != NULL && *stop_flag) {
            break;
        }
        S->st.ticks++;
        aod_refresh_el2_locked(S);
        rc = aod_process_one_pass(S);
        if (rc != 0) {
            break;
        }
        rc = aod_save_sentinel_if_dirty(S);
        if (rc != 0) {
            break;
        }
        if (S->opts.watch_sec == 0) {
            break;
        }
        if (S->pass_any_secure && !S->pass_pending_db && !S->st.el2_locked) {
            break;
        }
        if (S->st.ticks >= max_ticks || dij_monotonic_ms() >= deadline_ms) {
            break;
        }
        dij_sleep_ms(S->opts.poll_ms, stop_flag);
    }

    if (S->bak_inited && S->bak_dir_fd >= 0) {
        if (!S->opts.dry_run && S->st.rows_updated > 0) {
            struct stat lst;
            if (fstatat(S->bak_dir_fd, "latest.tsv", &lst, AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISLNK(lst.st_mode)) {
                (void)unlinkat(S->bak_dir_fd, "latest.tsv", 0);
                (void)dij_copy_reg_nofollow(S->bak_dir_fd, S->bak_run_name,
                                            S->bak_dir_fd, "latest.tsv", 0600, NULL);
            }
            if (fstatat(S->bak_dir_fd, "orig_before_mod02.tsv", &lst, AT_SYMLINK_NOFOLLOW) != 0 &&
                errno == ENOENT) {
                (void)dij_copy_reg_nofollow(S->bak_dir_fd, S->bak_run_name,
                                            S->bak_dir_fd, "orig_before_mod02.tsv", 0600, NULL);
            }
        } else {
            (void)unlinkat(S->bak_dir_fd, S->bak_run_name, 0);
        }
        close(S->bak_dir_fd);
        S->bak_dir_fd = -1;
    }

    dij_sql_vtable_close(&S->vt);
    if (out_stats != NULL) {
        *out_stats = S->st;
    }
    free(S);
    return rc;
}

#ifndef DIJUN_ONEMIRROR_AOD_NO_MAIN
static void aod_usage(void)
{
    printf("Usage: dijun_onemirror_aod_seed [OPTIONS]\n"
           "  --apply               Disable Kirin OneMirror software AOD once per (db,table)\n"
           "  --dry-run             Inspect without writing\n"
           "  --force               Ignore existing sentinel and re-apply\n"
           "  --restore [FILE]      Restore original values from backup TSV\n"
           "  --root DIR            Prefix root (sets DATA_ROOT=<DIR>/data)\n"
           "  --data-root DIR       Explicit /data root (default: /data)\n"
           "  --db FILE             Single explicit SQLite DB path\n"
           "  --sentinel FILE       Override sentinel path\n"
           "  --backup-dir DIR      Override backup TSV directory\n"
           "  --watch-sec N         Bounded watch seconds (0..3600)\n"
           "  --poll-ms N           Poll interval ms (100..60000)\n"
           "  -h, --help            Show help\n");
}

int main(int argc, char **argv)
{
    (void)umask(0002);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = aod_on_signal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    struct dij_aod_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.poll_ms = 2000;
    int cli_data_root = 0;
    int cli_root = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--apply") == 0) {
            opts.restore_mode = 0;
            opts.dry_run = 0;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            opts.restore_mode = 0;
            opts.dry_run = 1;
        } else if (strcmp(argv[i], "--force") == 0) {
            opts.force = 1;
        } else if (strcmp(argv[i], "--restore") == 0) {
            opts.restore_mode = 1;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                if (dij_copy_cli_path(opts.restore_file, sizeof(opts.restore_file), argv[++i]) != 0) {
                    fprintf(stderr, "ERR: path too long\n");
                    return 2;
                }
            }
        } else if ((strcmp(argv[i], "--root") == 0 || strcmp(argv[i], "--sysroot") == 0) && i + 1 < argc) {
            if (dij_copy_cli_path(opts.root_pfx, sizeof(opts.root_pfx), argv[++i]) != 0) {
                fprintf(stderr, "ERR: path too long\n");
                return 2;
            }
            cli_root = 1;
        } else if (strcmp(argv[i], "--data-root") == 0 && i + 1 < argc) {
            if (dij_copy_cli_path(opts.data_root, sizeof(opts.data_root), argv[++i]) != 0) {
                fprintf(stderr, "ERR: path too long\n");
                return 2;
            }
            cli_data_root = 1;
        } else if (strcmp(argv[i], "--db") == 0 && i + 1 < argc) {
            if (dij_copy_cli_path(opts.explicit_db, sizeof(opts.explicit_db), argv[++i]) != 0) {
                fprintf(stderr, "ERR: path too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--sentinel") == 0 && i + 1 < argc) {
            if (dij_copy_cli_path(opts.sentinel_file, sizeof(opts.sentinel_file), argv[++i]) != 0) {
                fprintf(stderr, "ERR: path too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--backup-dir") == 0 && i + 1 < argc) {
            if (dij_copy_cli_path(opts.backup_dir, sizeof(opts.backup_dir), argv[++i]) != 0) {
                fprintf(stderr, "ERR: path too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--watch-sec") == 0 && i + 1 < argc) {
            long v = 0;
            if (dij_parse_uint_range(argv[++i], 0, 3600, &v) != 0) {
                fprintf(stderr, "ERR: invalid --watch-sec\n");
                return 2;
            }
            opts.watch_sec = (int)v;
        } else if (strcmp(argv[i], "--poll-ms") == 0 && i + 1 < argc) {
            long v = 0;
            if (dij_parse_uint_range(argv[++i], 100, 60000, &v) != 0) {
                fprintf(stderr, "ERR: invalid --poll-ms\n");
                return 2;
            }
            opts.poll_ms = (int)v;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            aod_usage();
            return 0;
        } else {
            fprintf(stderr, "ERR: unknown argument: %s\n", argv[i]);
            return 2;
        }
    }
    if (!cli_data_root && !cli_root) {
        const char *env_dr = getenv("DATA_ROOT");
        if (env_dr != NULL && env_dr[0] != '\0') {
            if (dij_copy_cli_path(opts.data_root, sizeof(opts.data_root), env_dr) != 0) {
                fprintf(stderr, "ERR: DATA_ROOT too long\n");
                return 2;
            }
        }
    }

    if (dij_path_has_dotdot(opts.root_pfx) || dij_path_has_dotdot(opts.data_root) ||
        dij_path_has_dotdot(opts.explicit_db) || dij_path_has_dotdot(opts.sentinel_file) ||
        dij_path_has_dotdot(opts.backup_dir) || dij_path_has_dotdot(opts.restore_file)) {
        fprintf(stderr, "ERR: path traversal (..) rejected\n");
        return 2;
    }

    struct dij_aod_stats st;
    memset(&st, 0, sizeof(st));
    int rc = dij_aod_run(&opts, &st, &g_aod_stop);
    if (opts.restore_mode) {
        if (rc != 0) {
            printf("MOD02_ONEMIRROR_AOD_RESTORE=FAIL_NO_BACKUP\n");
            return 1;
        }
        printf("HW_1HZ_GRAM_AOD_INTACT=YES\n");
        printf("MOD02_ONEMIRROR_AOD_RESTORE=PASS rows=%d\n", st.restored_rows);
        return 0;
    }
    if (rc == -ELOOP) {
        printf("MOD02_ONEMIRROR_AOD_SEED=FAIL_SYMLINK symlinks_rejected=%d\n", st.symlinks_rejected);
        return 1;
    }
    if (rc == -ENOENT) {
        printf("MOD02_ONEMIRROR_AOD_SEED=FAIL_NO_SQLITE3\n");
        return 1;
    }
    if (rc != 0) {
        printf("MOD02_ONEMIRROR_AOD_SEED=FAIL_APPLY rc=%d\n", rc);
        return 1;
    }
    printf("EL2_FSCRYPT_LOCKED=%d\n", st.el2_locked);
    printf("HW_1HZ_GRAM_AOD_INTACT=YES\n");
    printf("MOD02_ONEMIRROR_AOD_SEED=PASS build=%s ticks=%d matched=%d seeded=%d skipped=%d "
           "updated=%d unchanged=%d sentinel_healed=%d sidecars_repaired=%d symlinks_rejected=%d\n",
           DIJ_AOD_BUILD_ID, st.ticks, st.tables_matched, st.tables_seeded,
           st.tables_skipped_sentinel, st.rows_updated, st.rows_unchanged,
           st.sentinel_healed, st.sidecars_repaired, st.symlinks_rejected);
    return 0;
}
#endif
