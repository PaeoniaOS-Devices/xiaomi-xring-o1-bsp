/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_onemirror_aod_seed.c - Pure native C11 Module #02.4 Kirin OneMirror
 * software AOD seeder (runs under u:r:dijun_gnss_bridge:s0 /
 * u:object_r:dijun_gnss_bridge_exec:s0 on .130 SP10 for appdat SettingsData RDB
 * access with privilege-dropped per-DB SQLite worker, retaining legacy
 * u:r:dijun_init_sh:s0 fallback guard).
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

#include <grp.h>
#include <poll.h>
#include <sys/wait.h>

#define DIJ_AOD_BUILD_ID "fix-r4p10-s2-onemirror-aod-seed-20261214"
#define DIJ_AOD_SENTINEL_HEADER "# dijun-onemirror-aod-seed-v1"
#define DIJ_AOD_DEFAULT_STATE_OFF \
    "{\"switch\":0,\"displayMode\":0,\"startHour\":7,\"startMinute\":0," \
    "\"endHour\":23,\"endMinute\":0,\"displayScreen\":0,\"aodOperate\":0}"

enum {
    DIJ_AOD_MAX_JSON_LEN        = 4096,
    DIJ_AOD_MAX_SENTINEL_KEYS   = 256,
    DIJ_AOD_MAX_TABLES_PER_DB   = 64,
    DIJ_AOD_MAX_RESTORE_ROWS    = 512,
    DIJ_AOD_MAX_WATCH_TICKS     = 1200,
    DIJ_AOD_MAX_SEEN_DBS        = 128,
    DIJ_AOD_MAX_KMSG_LINES      = 3,
    DIJ_AOD_PRIV_TIMEOUT_DEF_MS = 5000,
    DIJ_AOD_PRIV_TIMEOUT_MIN_MS = 50,
    DIJ_AOD_PRIV_TIMEOUT_MAX_MS = 30000,
};

struct dij_aod_opts {
    int restore_mode;
    int dry_run;
    int force;
    int watch_sec;
    int poll_ms;
    int priv_step_timeout_ms;
    int force_priv_drop_fork;
#ifdef DIJUN_INIT_SH_UNIT_TEST
    int test_priv_sleep_ms;
    uid_t test_priv_uid;
    gid_t test_priv_gid;
#endif
    char root_pfx[DIJ_SH_PATH_CAP];
    char data_root[DIJ_SH_PATH_CAP];
    char explicit_db[DIJ_SH_PATH_CAP];
    char sentinel_file[DIJ_SH_PATH_CAP];
    char backup_dir[DIJ_SH_PATH_CAP];
    char restore_file[DIJ_SH_PATH_CAP];
    char status_file[DIJ_SH_PATH_CAP];
    char kmsg_path[DIJ_SH_PATH_CAP];
};

struct dij_aod_stats {
    int ticks;
    int tables_matched;
    int tables_seeded;
    int tables_skipped_sentinel;
    int tables_preserved_user_on;
    int rows_updated;
    int rows_unchanged;
    int sentinel_healed;
    int sidecars_repaired;
    int symlinks_rejected;
    int el2_locked;
    int el2_seen;
    int restored_rows;
    int dbs_seen;
    int pending_dbs;
    int non_zero_secure_seen;
    int domain_restricted;
    int priv_drop_runs;
    int priv_drop_timeouts;
    int wal_readback_ok;
    int wal_readback_fail;
    int kmsg_lines;
    int status_written;
    uint64_t elapsed_ms;
    int last_rc;
};

struct dij_aod_state {
    struct dij_aod_opts opts;
    struct dij_aod_stats st;
    struct dij_sql_vtable vt;
    char sentinel_keys[DIJ_AOD_MAX_SENTINEL_KEYS][DIJ_SH_PATH_CAP];
    uint8_t sentinel_skip_counted[DIJ_AOD_MAX_SENTINEL_KEYS];
    int sentinel_cnt;
    int sentinel_dirty;
    int prior_status_existed;
    int prior_sentinel_existed;
    int prior_backup_existed;
    char done_dbs[DIJ_AOD_MAX_SEEN_DBS][DIJ_SH_PATH_CAP];
    uint8_t done_has_non_zero[DIJ_AOD_MAX_SEEN_DBS];
    int done_cnt;
    char pass_seen[DIJ_AOD_MAX_SEEN_DBS][DIJ_SH_PATH_CAP];
    int pass_seen_cnt;
    int pass_any_secure;
    int pass_non_zero_secure;
    int pass_user0_only_db;
    int pass_pending_db;
    int pass_pending_cnt;
    int waiting_logged;
    int kmsg_budget_used;
    char last_status_tag[64];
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
    if (dij_is_restricted_init_sh_domain(S->opts.data_root)) {
        if (aod_looks_like_fscrypt_dir(S->opts.data_root, "/service/el2/100")) {
            S->st.el2_locked = 1;
        }
        return;
    }
    if (aod_looks_like_fscrypt_dir(S->opts.data_root, "/app/el2") ||
        aod_looks_like_fscrypt_dir(S->opts.data_root, "/app/el2/0") ||
        aod_looks_like_fscrypt_dir(S->opts.data_root, "/app/el2/100") ||
        aod_looks_like_fscrypt_dir(S->opts.data_root, "/service/el2/100")) {
        S->st.el2_locked = 1;
    }
}

/* Matches USER_SETTINGSDATA_SECURE_<digits> where <digits> is strictly non-zero (e.g. _100). */
static int aod_table_is_non_zero_secure(const char *tbl)
{
    static const char k_pfx[] = "USER_SETTINGSDATA_SECURE_";
    const size_t plen = sizeof(k_pfx) - 1U;
    if (tbl == NULL || strncmp(tbl, k_pfx, plen) != 0) {
        return 0;
    }
    const char *p = tbl + plen;
    if (*p == '\0') {
        return 0;
    }
    int has_nonzero = 0;
    for (; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return 0;
        }
        if (*p != '0') {
            has_nonzero = 1;
        }
    }
    return has_nonzero;
}

/* Matches USER_SETTINGSDATA_SECURE_0 (or all-zero numeric suffix like _00). */
static int aod_table_is_user0_secure(const char *tbl)
{
    static const char k_pfx[] = "USER_SETTINGSDATA_SECURE_";
    const size_t plen = sizeof(k_pfx) - 1U;
    if (tbl == NULL || strncmp(tbl, k_pfx, plen) != 0) {
        return 0;
    }
    const char *p = tbl + plen;
    if (*p == '\0') {
        return 0;
    }
    for (; *p != '\0'; ++p) {
        if (*p != '0') {
            return 0;
        }
    }
    return 1;
}

static int aod_list_index(char list[][DIJ_SH_PATH_CAP], int cnt, const char *val)
{
    for (int i = 0; i < cnt; ++i) {
        if (strcmp(list[i], val) == 0) {
            return i;
        }
    }
    return -1;
}

/* Rate-limited low-frequency kmsg emitter (at most DIJ_AOD_MAX_KMSG_LINES per run).
 * Uses O_NOFOLLOW|O_NONBLOCK; never creates /dev/kmsg; silently ignores EACCES/ENOENT. */
static void aod_emit_kmsg(struct dij_aod_state *S, const char *event, const char *status, int rc)
{
    if (S == NULL || S->opts.dry_run || S->opts.kmsg_path[0] == '\0' ||
        S->kmsg_budget_used >= DIJ_AOD_MAX_KMSG_LINES) {
        return;
    }
    S->kmsg_budget_used++;

    char line[480];
    int n = snprintf(line, sizeof(line),
                     "<6>dijun_onemirror_aod_seed: event=%.24s status=%.40s rc=%d build=%.48s "
                     "ticks=%d dbs=%d pending=%d nz=%d matched=%d seeded=%d skipped=%d "
                     "updated=%d unchanged=%d el2_locked=%d watch_sec=%d elapsed_ms=%llu\n",
                     event ? event : "info",
                     status ? status : "unknown",
                     rc, DIJ_AOD_BUILD_ID,
                     S->st.ticks, S->st.dbs_seen, S->st.pending_dbs,
                     S->st.non_zero_secure_seen,
                     S->st.tables_matched, S->st.tables_seeded,
                     S->st.tables_skipped_sentinel,
                     S->st.rows_updated, S->st.rows_unchanged,
                     S->st.el2_locked, S->opts.watch_sec,
                     (unsigned long long)S->st.elapsed_ms);
    if (n <= 0) {
        return;
    }
    size_t wlen = ((size_t)n >= sizeof(line)) ? (sizeof(line) - 1U) : (size_t)n;
    line[wlen - 1U] = '\n';

    int kfd = -1;
    if (strcmp(S->opts.kmsg_path, "/dev/kmsg") == 0) {
        kfd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (kfd < 0 && errno == ELOOP) {
            S->st.symlinks_rejected++;
        }
    } else {
        char kbase[DIJ_SH_NAME_CAP];
        int ksym = 0;
        int pfd = dij_open_parent_of_path(S->opts.data_root, S->opts.kmsg_path,
                                          1, 0755, kbase, sizeof(kbase), &ksym);
        if (ksym) {
            S->st.symlinks_rejected++;
        }
        if (pfd >= 0 && !ksym) {
            kfd = openat(pfd, kbase,
                         O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                         0644);
            if (kfd < 0 && errno == ELOOP) {
                S->st.symlinks_rejected++;
            } else if (kfd >= 0) {
                struct stat kst;
                if (fstat(kfd, &kst) != 0 || (!S_ISREG(kst.st_mode) && !S_ISCHR(kst.st_mode))) {
                    close(kfd);
                    kfd = -1;
                }
            }
        }
        if (pfd >= 0) {
            close(pfd);
        }
    }
    if (kfd < 0) {
        return;
    }
    ssize_t wn = write(kfd, line, wlen);
    if (wn == (ssize_t)wlen) {
        S->st.kmsg_lines++;
    }
    close(kfd);
}

/* Atomically persist diagnostic state to <data_root>/vendor/dijun/onemirror_aod_seed.status.
 * Skipped on --dry-run and never follows symlinks; errors never mask primary seed rc. */
static void aod_write_status(struct dij_aod_state *S, const char *status, int rc)
{
    if (S == NULL || status == NULL) {
        return;
    }
    snprintf(S->last_status_tag, sizeof(S->last_status_tag), "%.63s", status);
    S->st.last_rc = rc;
    if (S->opts.dry_run || S->opts.status_file[0] == '\0') {
        return;
    }
    char sbase[DIJ_SH_NAME_CAP];
    int psym = 0;
    int pfd = dij_open_parent_of_path(S->opts.data_root, S->opts.status_file,
                                      1, 0755, sbase, sizeof(sbase), &psym);
    if (psym) {
        S->st.symlinks_rejected++;
    }
    if (pfd < 0 || psym) {
        if (pfd >= 0) {
            close(pfd);
        }
        return;
    }
    char buf[1024];
    int n = snprintf(buf, sizeof(buf),
                     "build=%s\n"
                     "status=%s\n"
                     "rc=%d\n"
                     "mode=%s\n"
                     "force=%d\n"
                     "watch_sec=%d\n"
                     "poll_ms=%d\n"
                     "ticks=%d\n"
                     "elapsed_ms=%llu\n"
                     "dbs_seen=%d\n"
                     "pending_dbs=%d\n"
                     "non_zero_secure_seen=%d\n"
                     "tables_matched=%d\n"
                     "tables_seeded=%d\n"
                     "tables_skipped_sentinel=%d\n"
                     "tables_preserved_user_on=%d\n"
                     "rows_updated=%d\n"
                     "rows_unchanged=%d\n"
                     "sentinel_entries=%d\n"
                     "sentinel_healed=%d\n"
                     "sidecars_repaired=%d\n"
                     "symlinks_rejected=%d\n"
                     "el2_locked=%d\n"
                     "el2_seen=%d\n"
                     "restored_rows=%d\n"
                     "domain_restricted=%d\n"
                     "priv_drop_runs=%d\n"
                     "priv_drop_timeouts=%d\n"
                     "wal_readback_ok=%d\n"
                     "wal_readback_fail=%d\n"
                     "hw_1hz_gram_aod_intact=1\n",
                     DIJ_AOD_BUILD_ID,
                     status,
                     rc,
                     S->opts.restore_mode ? "restore" : "apply",
                     S->opts.force ? 1 : 0,
                     S->opts.watch_sec,
                     S->opts.poll_ms,
                     S->st.ticks,
                     (unsigned long long)S->st.elapsed_ms,
                     S->st.dbs_seen,
                     S->st.pending_dbs,
                     S->st.non_zero_secure_seen,
                     S->st.tables_matched,
                     S->st.tables_seeded,
                     S->st.tables_skipped_sentinel,
                     S->st.tables_preserved_user_on,
                     S->st.rows_updated,
                     S->st.rows_unchanged,
                     S->sentinel_cnt,
                     S->st.sentinel_healed,
                     S->st.sidecars_repaired,
                     S->st.symlinks_rejected,
                     S->st.el2_locked,
                     S->st.el2_seen,
                     S->st.restored_rows,
                     S->st.domain_restricted,
                     S->st.priv_drop_runs,
                     S->st.priv_drop_timeouts,
                     S->st.wal_readback_ok,
                     S->st.wal_readback_fail);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        int wsym = 0;
        if (dij_atomic_write_file_at(pfd, sbase, buf, (size_t)n,
                                     0644, 0U, 0U, 0, &wsym) == 0) {
            S->st.status_written = 1;
        }
        if (wsym) {
            S->st.symlinks_rejected++;
        }
    }
    close(pfd);
}

static const char *aod_waiting_reason(const struct dij_aod_state *S)
{
    if (S->st.el2_locked) {
        return "waiting_el2_unlock";
    }
    if (S->pass_pending_db) {
        return "waiting_pending_db";
    }
    if (!S->pass_any_secure) {
        return "waiting_db";
    }
    if (S->opts.explicit_db[0] == '\0' &&
        (!S->pass_non_zero_secure || S->pass_user0_only_db)) {
        return "waiting_user100_table";
    }
    return "waiting_db";
}

static const char *aod_final_status_tag(const struct dij_aod_state *S, int rc, int stopped)
{
    if (rc == -ELOOP) {
        return "symlink_rejected";
    }
    if (rc == -ENOENT) {
        return "no_sqlite3";
    }
    if (rc != 0) {
        return "fail_apply";
    }
    if (stopped) {
        return "stopped";
    }
    int watching = (S->opts.watch_sec > 0);
    if (!S->pass_any_secure) {
        if (S->st.el2_locked) {
            return watching ? "timeout_el2_locked" : "waiting_el2_unlock";
        }
        if (S->pass_pending_db) {
            return watching ? "timeout_pending_db" : "waiting_pending_db";
        }
        return watching ? "timeout_no_db" : "no_db";
    }
    if (S->st.el2_locked) {
        return watching ? "timeout_el2_locked" : "waiting_el2_unlock";
    }
    if (S->pass_pending_db) {
        return watching ? "timeout_pending_db" : "waiting_pending_db";
    }
    if (S->opts.explicit_db[0] == '\0' &&
        (!S->pass_non_zero_secure || S->pass_user0_only_db)) {
        return watching ? "timeout_user100_pending" : "seeded_user0_only";
    }
    if (S->st.rows_updated > 0) {
        return "seeded";
    }
    if (S->st.tables_preserved_user_on > 0) {
        return "preserved_user_on";
    }
    if (S->st.tables_seeded > 0) {
        return "unchanged";
    }
    if (S->st.tables_skipped_sentinel > 0) {
        return "already_seeded";
    }
    return "unchanged";
}

static int aod_sentinel_index(const struct dij_aod_state *S, const char *key)
{
    for (int i = 0; i < S->sentinel_cnt; ++i) {
        if (strcmp(S->sentinel_keys[i], key) == 0) {
            return i;
        }
    }
    return -1;
}

static int aod_sentinel_has(const struct dij_aod_state *S, const char *key)
{
    return (aod_sentinel_index(S, key) >= 0) ? 1 : 0;
}

static void aod_sentinel_add(struct dij_aod_state *S, const char *key)
{
    if (aod_sentinel_has(S, key) || S->sentinel_cnt >= DIJ_AOD_MAX_SENTINEL_KEYS) {
        return;
    }
    snprintf(S->sentinel_keys[S->sentinel_cnt], sizeof(S->sentinel_keys[0]), "%s", key);
    /* Tables seeded in this invocation must not also be counted as skipped on later poll ticks. */
    S->sentinel_skip_counted[S->sentinel_cnt] = 1U;
    S->sentinel_cnt++;
    S->sentinel_dirty = 1;
}

static int aod_load_sentinel(struct dij_aod_state *S)
{
    S->sentinel_cnt = 0;
    S->sentinel_dirty = 0;
    memset(S->sentinel_skip_counted, 0, sizeof(S->sentinel_skip_counted));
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
    S->prior_sentinel_existed = 1;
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
    int other_query_ok[DIJ_AOD_MAX_TABLES_PER_DB];
    int other_row_cnt[DIJ_AOD_MAX_TABLES_PER_DB];
    int sw_query_ok[DIJ_AOD_MAX_TABLES_PER_DB];
    int sw_existed[DIJ_AOD_MAX_TABLES_PER_DB];
    char sw_val[DIJ_AOD_MAX_TABLES_PER_DB][128];
    int st_query_ok[DIJ_AOD_MAX_TABLES_PER_DB];
    int st_existed[DIJ_AOD_MAX_TABLES_PER_DB];
    char st_val[DIJ_AOD_MAX_TABLES_PER_DB][DIJ_AOD_MAX_JSON_LEN + 16];
};

static void aod_ro_inspect_reset(struct aod_ro_inspect *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < DIJ_AOD_MAX_TABLES_PER_DB; ++i) {
        out->other_query_ok[i] = 0;
        out->other_row_cnt[i] = -1;
    }
}

static int aod_ro_inspect_cb(const struct dij_sql_vtable *vt, dij_sqlite3 *db, void *arg)
{
    struct aod_ro_inspect *out = (struct aod_ro_inspect *)arg;
    aod_ro_inspect_reset(out);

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

        out->other_row_cnt[i] = -1;
        out->other_query_ok[i] = 0;
        char cnt_buf[32];
        int cnt_has = 0;
        snprintf(q, sizeof(q),
                 "SELECT COUNT(*) FROM %s WHERE %s NOT IN "
                 "('aod_switch','settings.sceneboard.aod_state','user_setup_complete');",
                 out->tables[i], kcol);
        if (dij_sql_query_scalar_text(vt, db, q, cnt_buf, sizeof(cnt_buf), &cnt_has) == 0 &&
            cnt_has) {
            long cval = 0;
            if (dij_parse_uint_range(cnt_buf, 0L, 1000000L, &cval) == 0) {
                out->other_row_cnt[i] = (int)cval;
                out->other_query_ok[i] = 1;
            }
        }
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

static int aod_effective_priv_timeout_ms(const struct dij_aod_opts *opts)
{
    if (opts == NULL || opts->priv_step_timeout_ms <= 0) {
        return DIJ_AOD_PRIV_TIMEOUT_DEF_MS;
    }
    if (opts->priv_step_timeout_ms < DIJ_AOD_PRIV_TIMEOUT_MIN_MS) {
        return DIJ_AOD_PRIV_TIMEOUT_MIN_MS;
    }
    if (opts->priv_step_timeout_ms > DIJ_AOD_PRIV_TIMEOUT_MAX_MS) {
        return DIJ_AOD_PRIV_TIMEOUT_MAX_MS;
    }
    return opts->priv_step_timeout_ms;
}

/* Bounded pipe read with strict monotonic deadline (prevents indefinite parent hang). */
static int aod_read_exact_fd_timeout(int fd, void *buf, size_t len, uint64_t deadline_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        uint64_t now = dij_monotonic_ms();
        if (now >= deadline_ms) {
            return -ETIMEDOUT;
        }
        uint64_t rem = deadline_ms - now;
        int wait_ms = (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1U, wait_ms);
        if (pr == 0) {
            return -ETIMEDOUT;
        }
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        ssize_t r = read(fd, p + off, len - off);
        if (r == 0) {
            return -EIO;
        }
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        off += (size_t)r;
    }
    return 0;
}

/* Bounded child wait with deterministic SIGKILL + synchronous reap on timeout. */
static int aod_reap_child_bounded(pid_t pid, int *out_wstatus, uint64_t deadline_ms, int *out_timed_out)
{
    if (out_wstatus != NULL) {
        *out_wstatus = 0;
    }
    if (out_timed_out != NULL) {
        *out_timed_out = 0;
    }
    int wst = 0;
    for (;;) {
        pid_t r = waitpid(pid, &wst, WNOHANG);
        if (r == pid) {
            if (out_wstatus != NULL) {
                *out_wstatus = wst;
            }
            return 0;
        }
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        uint64_t now = dij_monotonic_ms();
        if (now >= deadline_ms) {
            if (out_timed_out != NULL) {
                *out_timed_out = 1;
            }
            (void)kill(pid, SIGKILL);
            while (waitpid(pid, &wst, 0) < 0) {
                if (errno != EINTR) {
                    break;
                }
            }
            if (out_wstatus != NULL) {
                *out_wstatus = wst;
            }
            return -ETIMEDOUT;
        }
        dij_sleep_ms(10, NULL);
    }
}

/* Drop privileges inside short-lived child to match DB owner (orig_uid:orig_gid).
 * Mirrors dijun_loc_el2_seed.c: eliminates root:root WAL/SHM creation and avoids
 * dijun_sidecar_data_file rmdir / ioctl 0xf546 and appdat setattr under
 * u:r:dijun_gnss_bridge:s0 Day-0 Enforcing=1. */
static int aod_child_drop_privs(uid_t target_uid, gid_t target_gid)
{
    if (target_uid == 0U || target_gid == 0U ||
        target_uid == (uid_t)-1 || target_gid == (gid_t)-1) {
        return -EPERM;
    }
    if (geteuid() != 0U) {
        uid_t ru = (uid_t)-1, eu = (uid_t)-1, su = (uid_t)-1;
        gid_t rg = (gid_t)-1, eg = (gid_t)-1, sg = (gid_t)-1;
        if (getresuid(&ru, &eu, &su) != 0 || getresgid(&rg, &eg, &sg) != 0) {
            return -EPERM;
        }
        if (ru == target_uid && eu == target_uid && su == target_uid &&
            rg == target_gid && eg == target_gid && sg == target_gid) {
            return 0;
        }
        return -EPERM;
    }
    if (setgroups(0U, NULL) != 0) {
        return -EPERM;
    }
    if (setresgid(target_gid, target_gid, target_gid) != 0) {
        return -EPERM;
    }
    if (setresuid(target_uid, target_uid, target_uid) != 0) {
        return -EPERM;
    }
    gid_t rg = (gid_t)-1, eg = (gid_t)-1, sg = (gid_t)-1;
    uid_t ru = (uid_t)-1, eu = (uid_t)-1, su = (uid_t)-1;
    if (getresgid(&rg, &eg, &sg) != 0 ||
        rg != target_gid || eg != target_gid || sg != target_gid ||
        rg == 0U || eg == 0U || sg == 0U) {
        return -EPERM;
    }
    if (getresuid(&ru, &eu, &su) != 0 ||
        ru != target_uid || eu != target_uid || su != target_uid ||
        ru == 0U || eu == 0U || su == 0U) {
        return -EPERM;
    }
    return 0;
}

struct aod_priv_ro_hdr {
    int rc;
    int table_cnt;
};

struct aod_priv_ro_entry {
    char table[128];
    char kcol[16];
    int other_query_ok;
    int other_row_cnt;
    int sw_query_ok;
    int sw_existed;
    char sw_val[128];
    int st_query_ok;
    int st_existed;
    char st_val[DIJ_AOD_MAX_JSON_LEN + 16];
};

static int aod_ro_inspect_priv_drop(const struct dij_aod_state *S,
                                    int dir_fd, const char *db_name,
                                    uid_t orig_uid, gid_t orig_gid,
                                    struct aod_ro_inspect *out,
                                    int *out_timed_out)
{
    if (out_timed_out != NULL) {
        *out_timed_out = 0;
    }
    int timeout_ms = aod_effective_priv_timeout_ms(&S->opts);
    int pfd[2] = { -1, -1 };
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        return -errno;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int err = errno;
        close(pfd[0]);
        close(pfd[1]);
        return -err;
    }
    if (pid == 0) {
        close(pfd[0]);
#ifdef DIJUN_INIT_SH_UNIT_TEST
        if (S->opts.test_priv_sleep_ms > 0) {
            dij_sleep_ms(S->opts.test_priv_sleep_ms, NULL);
        }
#endif
        struct aod_priv_ro_hdr hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.rc = aod_child_drop_privs(orig_uid, orig_gid);
        if (hdr.rc == 0) {
            aod_ro_inspect_reset(out);
            /* Open in-place RO first so active WAL transactions are visible without
             * copying to /data/vendor/dijun; fall back to immutable RO if no -shm exists. */
            hdr.rc = dij_sql_run_pinned_at(&S->vt, dir_fd, db_name,
                                           DIJ_SQLITE_OPEN_RO, 0, aod_ro_inspect_cb, out);
            if (hdr.rc != 0) {
                aod_ro_inspect_reset(out);
                hdr.rc = dij_sql_run_pinned_at(&S->vt, dir_fd, db_name,
                                               DIJ_SQLITE_OPEN_RO, 1, aod_ro_inspect_cb, out);
            }
            if (hdr.rc == 0 && out->table_cnt >= 0 && out->table_cnt <= DIJ_AOD_MAX_TABLES_PER_DB) {
                hdr.table_cnt = out->table_cnt;
            } else {
                hdr.table_cnt = 0;
            }
        }
        if (dij_write_all_fd(pfd[1], &hdr, sizeof(hdr)) == 0 && hdr.rc == 0) {
            for (int i = 0; i < hdr.table_cnt; ++i) {
                struct aod_priv_ro_entry ent;
                memset(&ent, 0, sizeof(ent));
                memcpy(ent.table, out->tables[i], sizeof(ent.table));
                memcpy(ent.kcol, out->kcols[i], sizeof(ent.kcol));
                ent.other_query_ok = out->other_query_ok[i];
                ent.other_row_cnt = out->other_row_cnt[i];
                ent.sw_query_ok = out->sw_query_ok[i];
                ent.sw_existed = out->sw_existed[i];
                memcpy(ent.sw_val, out->sw_val[i], sizeof(ent.sw_val));
                ent.st_query_ok = out->st_query_ok[i];
                ent.st_existed = out->st_existed[i];
                memcpy(ent.st_val, out->st_val[i], sizeof(ent.st_val));
                if (dij_write_all_fd(pfd[1], &ent, sizeof(ent)) != 0) {
                    close(pfd[1]);
                    _exit(1);
                }
            }
        }
        close(pfd[1]);
        _exit(0);
    }

    close(pfd[1]);
    aod_ro_inspect_reset(out);
    uint64_t deadline_ms = dij_monotonic_ms() + (uint64_t)timeout_ms;
    struct aod_priv_ro_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    int rrc = aod_read_exact_fd_timeout(pfd[0], &hdr, sizeof(hdr), deadline_ms);
    if (rrc == 0 && hdr.rc == 0) {
        if (hdr.table_cnt < 0 || hdr.table_cnt > DIJ_AOD_MAX_TABLES_PER_DB) {
            rrc = -EIO;
        } else {
            out->table_cnt = hdr.table_cnt;
            for (int i = 0; i < hdr.table_cnt; ++i) {
                struct aod_priv_ro_entry ent;
                int erc = aod_read_exact_fd_timeout(pfd[0], &ent, sizeof(ent), deadline_ms);
                if (erc != 0) {
                    rrc = erc;
                    break;
                }
                memcpy(out->tables[i], ent.table, sizeof(out->tables[i]));
                out->tables[i][sizeof(out->tables[i]) - 1U] = '\0';
                memcpy(out->kcols[i], ent.kcol, sizeof(out->kcols[i]));
                out->kcols[i][sizeof(out->kcols[i]) - 1U] = '\0';
                out->other_query_ok[i] = ent.other_query_ok;
                out->other_row_cnt[i] = ent.other_row_cnt;
                out->sw_query_ok[i] = ent.sw_query_ok;
                out->sw_existed[i] = ent.sw_existed;
                memcpy(out->sw_val[i], ent.sw_val, sizeof(out->sw_val[i]));
                out->sw_val[i][sizeof(out->sw_val[i]) - 1U] = '\0';
                out->st_query_ok[i] = ent.st_query_ok;
                out->st_existed[i] = ent.st_existed;
                memcpy(out->st_val[i], ent.st_val, sizeof(out->st_val[i]));
                out->st_val[i][sizeof(out->st_val[i]) - 1U] = '\0';
            }
        }
    }
    close(pfd[0]);

    int wstatus = 0;
    int wait_to = 0;
    if (rrc == -ETIMEDOUT) {
        if (out_timed_out != NULL) {
            *out_timed_out = 1;
        }
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &wstatus, 0) < 0) {
            if (errno != EINTR) {
                break;
            }
        }
        aod_ro_inspect_reset(out);
        return -ETIMEDOUT;
    }
    int wrc = aod_reap_child_bounded(pid, &wstatus, deadline_ms + 250ULL, &wait_to);
    if (wait_to && out_timed_out != NULL) {
        *out_timed_out = 1;
    }
    if (rrc != 0) {
        aod_ro_inspect_reset(out);
        return rrc;
    }
    if (wrc != 0) {
        aod_ro_inspect_reset(out);
        return wrc;
    }
    if (!WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        aod_ro_inspect_reset(out);
        return -EIO;
    }
    return hdr.rc;
}

struct aod_priv_rw_res {
    int rc;
    int readback_ok;
};

static int aod_rw_single_priv_drop(const struct dij_aod_state *S,
                                   int dir_fd, const char *db_name,
                                   uid_t orig_uid, gid_t orig_gid,
                                   struct aod_rw_op *op,
                                   int *out_timed_out)
{
    if (out_timed_out != NULL) {
        *out_timed_out = 0;
    }
    int timeout_ms = aod_effective_priv_timeout_ms(&S->opts);
    int pfd[2] = { -1, -1 };
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        return -errno;
    }
    pid_t pid = fork();
    if (pid < 0) {
        int err = errno;
        close(pfd[0]);
        close(pfd[1]);
        return -err;
    }
    if (pid == 0) {
        close(pfd[0]);
#ifdef DIJUN_INIT_SH_UNIT_TEST
        if (S->opts.test_priv_sleep_ms > 0) {
            dij_sleep_ms(S->opts.test_priv_sleep_ms, NULL);
        }
#endif
        struct aod_priv_rw_res res;
        memset(&res, 0, sizeof(res));
        res.rc = aod_child_drop_privs(orig_uid, orig_gid);
        if (res.rc == 0) {
            res.rc = dij_sql_run_pinned_at(&S->vt, dir_fd, db_name,
                                           DIJ_SQLITE_OPEN_RW, 0, aod_rw_single_cb, op);
            res.readback_ok = op->readback_ok;
        }
        (void)dij_write_all_fd(pfd[1], &res, sizeof(res));
        close(pfd[1]);
        _exit(0);
    }

    close(pfd[1]);
    uint64_t deadline_ms = dij_monotonic_ms() + (uint64_t)timeout_ms;
    struct aod_priv_rw_res res;
    memset(&res, 0, sizeof(res));
    int rrc = aod_read_exact_fd_timeout(pfd[0], &res, sizeof(res), deadline_ms);
    close(pfd[0]);

    int wstatus = 0;
    int wait_to = 0;
    if (rrc == -ETIMEDOUT) {
        if (out_timed_out != NULL) {
            *out_timed_out = 1;
        }
        (void)kill(pid, SIGKILL);
        while (waitpid(pid, &wstatus, 0) < 0) {
            if (errno != EINTR) {
                break;
            }
        }
        op->readback_ok = 0;
        return -ETIMEDOUT;
    }
    int wrc = aod_reap_child_bounded(pid, &wstatus, deadline_ms + 250ULL, &wait_to);
    if (wait_to && out_timed_out != NULL) {
        *out_timed_out = 1;
    }
    if (rrc != 0 || wrc != 0 || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        op->readback_ok = 0;
        if (rrc != 0) return rrc;
        if (wrc != 0) return wrc;
        return -EIO;
    }
    op->readback_ok = res.readback_ok;
    return res.rc;
}

/* R4P10-r4 P1-3: Unified whitespace-tolerant top-level JSON parser aligned with
 * dij_aod_rewrite_state_switch_zero(). Extracts top-level "switch" polarity across
 * arbitrary JSON whitespace (e.g. {"switch" : 1,"startHour":9}) and detects any
 * non-factory schedule/time/mode/custom field or duplicate/malformed member. */
struct dij_aod_state_json_info {
    int valid;
    int has_switch;
    int switch_on;
    int switch_off;
    int switch_any_on;
    int switch_unknown;
    int has_custom_field;
};

static int aod_is_json_ws(char c)
{
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n') ? 1 : 0;
}

static int aod_json_scan_string(const char *p, const char *e,
                                const char **out_inner, size_t *out_len,
                                int *out_has_escape, const char **out_next)
{
    if (p >= e || *p != '"') {
        return 0;
    }
    const char *inner = p + 1;
    const char *q = inner;
    int has_esc = 0;
    while (q < e) {
        if (*q == '\\') {
            has_esc = 1;
            if (q + 1 >= e) {
                return 0;
            }
            q += 2;
            continue;
        }
        if (*q == '"') {
            if (out_inner != NULL) *out_inner = inner;
            if (out_len != NULL) *out_len = (size_t)(q - inner);
            if (out_has_escape != NULL) *out_has_escape = has_esc;
            if (out_next != NULL) *out_next = q + 1;
            return 1;
        }
        ++q;
    }
    return 0;
}

static int aod_json_skip_nested(const char *p, const char *e, const char **out_next)
{
    char stack[32];
    size_t sp = 0U;
    if (p >= e || (*p != '{' && *p != '[')) {
        return 0;
    }
    while (p < e) {
        char c = *p;
        if (c == '"') {
            const char *nx = NULL;
            if (!aod_json_scan_string(p, e, NULL, NULL, NULL, &nx)) {
                return 0;
            }
            p = nx;
            continue;
        }
        if (c == '{' || c == '[') {
            if (sp >= sizeof(stack)) {
                return 0;
            }
            stack[sp++] = c;
            ++p;
            continue;
        }
        if (c == '}' || c == ']') {
            if (sp == 0U) {
                return 0;
            }
            char open_c = stack[--sp];
            if ((c == '}' && open_c != '{') || (c == ']' && open_c != '[')) {
                return 0;
            }
            ++p;
            if (sp == 0U) {
                if (out_next != NULL) *out_next = p;
                return 1;
            }
            continue;
        }
        ++p;
    }
    return 0;
}

static void dij_aod_parse_state_json(const char *in, struct dij_aod_state_json_info *info)
{
    if (info == NULL) {
        return;
    }
    memset(info, 0, sizeof(*info));
    if (in == NULL) {
        return;
    }
    size_t raw_len = strlen(in);
    if (raw_len == 0U || raw_len > (size_t)DIJ_AOD_MAX_JSON_LEN) {
        return;
    }
    const char *p = in;
    const char *e = in + raw_len;
    while (p < e && aod_is_json_ws(*p)) ++p;
    while (e > p && aod_is_json_ws(e[-1])) --e;
    if (e - p < 2 || *p != '{' || e[-1] != '}') {
        return;
    }
    ++p; /* consume '{' */
    while (p < e && aod_is_json_ws(*p)) ++p;
    if (p == e - 1 && *p == '}') {
        info->valid = 1;
        return;
    }

    static const struct {
        const char *key;
        size_t klen;
        const char *def_val;
        size_t vlen;
    } k_factory_fields[] = {
        { "displayMode",   11U, "0",  1U },
        { "startHour",      9U, "7",  1U },
        { "startMinute",   11U, "0",  1U },
        { "endHour",        7U, "23", 2U },
        { "endMinute",      9U, "0",  1U },
        { "displayScreen", 13U, "0",  1U },
        { "aodOperate",    10U, "0",  1U },
    };
    unsigned seen_factory_mask = 0U;

    for (;;) {
        const char *ks = NULL;
        size_t klen = 0U;
        int kesc = 0;
        const char *after_k = NULL;
        if (!aod_json_scan_string(p, e, &ks, &klen, &kesc, &after_k)) {
            memset(info, 0, sizeof(*info));
            return;
        }
        p = after_k;
        while (p < e && aod_is_json_ws(*p)) ++p;
        if (p >= e || *p != ':') {
            memset(info, 0, sizeof(*info));
            return;
        }
        ++p; /* consume ':' */
        while (p < e && aod_is_json_ws(*p)) ++p;
        if (p >= e) {
            memset(info, 0, sizeof(*info));
            return;
        }

        const char *vs = NULL;
        size_t vlen = 0U;
        int v_is_str = 0;
        int v_is_nested = 0;
        int v_has_esc = 0;
        if (*p == '"') {
            const char *after_v = NULL;
            if (!aod_json_scan_string(p, e, &vs, &vlen, &v_has_esc, &after_v)) {
                memset(info, 0, sizeof(*info));
                return;
            }
            v_is_str = 1;
            p = after_v;
        } else if (*p == '{' || *p == '[') {
            const char *after_v = NULL;
            if (!aod_json_skip_nested(p, e, &after_v)) {
                memset(info, 0, sizeof(*info));
                return;
            }
            v_is_nested = 1;
            p = after_v;
        } else {
            vs = p;
            while (p < e && !aod_is_json_ws(*p) && *p != ',' && *p != '}') {
                if (*p == '{' || *p == '[' || *p == ']' || *p == '"' || *p == ':') {
                    memset(info, 0, sizeof(*info));
                    return;
                }
                ++p;
            }
            vlen = (size_t)(p - vs);
            if (vlen == 0U) {
                memset(info, 0, sizeof(*info));
                return;
            }
        }

        if (!kesc && klen == 6U && memcmp(ks, "switch", 6U) == 0) {
            if (info->has_switch) {
                info->has_custom_field = 1;
            }
            info->has_switch = 1;
            if (v_is_nested || v_has_esc) {
                info->has_custom_field = 1;
                info->switch_unknown = 1;
            } else if ((vlen == 1U && vs[0] == '1') ||
                       (vlen == 4U && (memcmp(vs, "true", 4U) == 0 || memcmp(vs, "TRUE", 4U) == 0))) {
                info->switch_on = 1;
                info->switch_off = 0;
                info->switch_any_on = 1;
            } else if ((vlen == 1U && vs[0] == '0') ||
                       (vlen == 5U && (memcmp(vs, "false", 5U) == 0 || memcmp(vs, "FALSE", 5U) == 0))) {
                info->switch_on = 0;
                info->switch_off = 1;
            } else {
                info->has_custom_field = 1;
                info->switch_unknown = 1;
            }
        } else if (kesc || v_is_nested || v_is_str) {
            info->has_custom_field = 1;
        } else {
            int matched_factory = 0;
            for (size_t fi = 0U; fi < sizeof(k_factory_fields) / sizeof(k_factory_fields[0]); ++fi) {
                if (klen == k_factory_fields[fi].klen &&
                    memcmp(ks, k_factory_fields[fi].key, klen) == 0) {
                    matched_factory = 1;
                    unsigned bit = 1U << fi;
                    if ((seen_factory_mask & bit) != 0U ||
                        vlen != k_factory_fields[fi].vlen ||
                        memcmp(vs, k_factory_fields[fi].def_val, vlen) != 0) {
                        info->has_custom_field = 1;
                    }
                    seen_factory_mask |= bit;
                    break;
                }
            }
            if (!matched_factory) {
                info->has_custom_field = 1;
            }
        }

        while (p < e && aod_is_json_ws(*p)) ++p;
        if (p == e - 1 && *p == '}') {
            info->valid = 1;
            return;
        }
        if (p < e && *p == ',') {
            ++p;
            while (p < e && aod_is_json_ws(*p)) ++p;
            if (p >= e || *p == '}') {
                memset(info, 0, sizeof(*info));
                return;
            }
            continue;
        }
        memset(info, 0, sizeof(*info));
        return;
    }
}

/* R4P9 P1-06 / R4P10-r4 P1-3: Distinguish freshly initialized DB vs /data-preserving upgrade
 * where user already opted into AOD (or provenance cannot be confirmed as untouched fresh factory). */
static int aod_row_is_enabled_value(int sw_existed, const char *sw_val,
                                    int st_existed, const char *st_val)
{
    if (sw_existed && sw_val != NULL) {
        const char *p = sw_val;
        const char *e = sw_val + strlen(sw_val);
        while (p < e && aod_is_json_ws(*p)) ++p;
        while (e > p && aod_is_json_ws(e[-1])) --e;
        size_t n = (size_t)(e - p);
        if ((n == 1U && p[0] == '1') ||
            (n == 4U && (memcmp(p, "true", 4U) == 0 || memcmp(p, "TRUE", 4U) == 0))) {
            return 1;
        }
    }
    if (st_existed && st_val != NULL && st_val[0] != '\0') {
        struct dij_aod_state_json_info jinfo;
        dij_aod_parse_state_json(st_val, &jinfo);
        if (jinfo.valid && jinfo.has_switch &&
            (jinfo.switch_on || jinfo.switch_any_on || jinfo.switch_unknown)) {
            return 1;
        }
    }
    return 0;
}

/* R4P10-r3 P1-3: Strict Fail-Safe Preserve helper for /data/vendor/dijun/aod.conf.
 * Returns 0 ONLY when aod.conf is absent (ENOENT) OR positively matches an exact untouched
 * factory template (r4p9_hw_aod_ondemand_v2, w49d_hw_aod_v1, or wave43_aod_default_off).
 * Returns 1 (preserve existing user AOD) on any custom key/value, unreadable/symlink/non-reg,
 * or unknown-origin aod.conf! */
static int aod_conf_is_exact_known_factory(const char *buf)
{
    if (buf == NULL || buf[0] == '\0') {
        return 0;
    }
    const char *p = buf;
    if ((unsigned char)p[0] == 0xEFU && (unsigned char)p[1] == 0xBBU && (unsigned char)p[2] == 0xBFU) {
        p += 3;
    }
    int is_v2 = 0, is_v1 = 0, is_w43 = 0;
    int saw_enable = 0, enable_val = -1;
    int saw_force_off = 0, saw_max_hw_bl = 0, saw_max_dwell_ms = 0, saw_doze_mode = 0;
    int active_lines = 0;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t') p++;
        const char *eol = p;
        while (*eol != '\0' && *eol != '\n' && *eol != '\r') eol++;
        if (*p != '\0' && *p != '#' && *p != ';') {
            const char *end = p;
            while (end < eol && *end != '#' && *end != ';') end++;
            while (end > p && (end[-1] == ' ' || end[-1] == '\t')) end--;
            if (end > p) {
                active_lines++;
                const char *eq = (const char *)memchr(p, '=', (size_t)(end - p));
                if (eq == NULL) {
                    size_t tok_len = (size_t)(end - p);
                    if (tok_len == 22U && memcmp(p, "wave43_aod_default_off", 22U) == 0 && !is_w43) {
                        is_w43 = 1;
                    } else {
                        return 0;
                    }
                } else {
                    const char *ke = eq;
                    while (ke > p && (ke[-1] == ' ' || ke[-1] == '\t')) ke--;
                    const char *v = eq + 1;
                    while (v < end && (*v == ' ' || *v == '\t')) v++;
                    size_t kl = (size_t)(ke - p);
                    size_t vl = (size_t)(end - v);
                    if (kl == 7U && memcmp(p, "version", 7U) == 0) {
                        if (vl == 23U && memcmp(v, "r4p9_hw_aod_ondemand_v2", 23U) == 0 && !is_v2) {
                            is_v2 = 1;
                        } else if (vl == 14U && memcmp(v, "w49d_hw_aod_v1", 14U) == 0 && !is_v1) {
                            is_v1 = 1;
                        } else {
                            return 0;
                        }
                    } else if (kl == 22U && memcmp(p, "wave43_aod_default_off", 22U) == 0) {
                        if (vl == 1U && v[0] == '1' && !is_w43) {
                            is_w43 = 1;
                        } else {
                            return 0;
                        }
                    } else if (kl == 6U && memcmp(p, "enable", 6U) == 0) {
                        if (saw_enable || vl != 1U || (v[0] != '0' && v[0] != '1')) return 0;
                        saw_enable = 1;
                        enable_val = (v[0] == '1') ? 1 : 0;
                    } else if (kl == 9U && memcmp(p, "force_off", 9U) == 0) {
                        if (saw_force_off || vl != 1U || v[0] != '0') return 0;
                        saw_force_off = 1;
                    } else if (kl == 9U && memcmp(p, "max_hw_bl", 9U) == 0) {
                        if (saw_max_hw_bl || vl != 3U || memcmp(v, "327", 3U) != 0) return 0;
                        saw_max_hw_bl = 1;
                    } else if (kl == 12U && memcmp(p, "max_dwell_ms", 12U) == 0) {
                        if (saw_max_dwell_ms || vl != 6U || memcmp(v, "180000", 6U) != 0) return 0;
                        saw_max_dwell_ms = 1;
                    } else if (kl == 9U && memcmp(p, "doze_mode", 9U) == 0) {
                        if (saw_doze_mode || vl != 3U || memcmp(v, "lbm", 3U) != 0) return 0;
                        saw_doze_mode = 1;
                    } else {
                        return 0;
                    }
                }
            }
        }
        p = eol;
        while (*p == '\n' || *p == '\r') p++;
    }
    if (active_lines == 0 || (is_v2 + is_v1 + is_w43) != 1) {
        return 0;
    }
    if (is_w43) {
        return (!saw_max_hw_bl && !saw_max_dwell_ms && !saw_doze_mode &&
                (!saw_enable || enable_val == 0)) ? 1 : 0;
    }
    if (is_v1) {
        return (saw_enable && enable_val == 1 && saw_force_off &&
                saw_max_hw_bl && saw_max_dwell_ms && saw_doze_mode) ? 1 : 0;
    }
    /* is_v2: complete r4p9_hw_aod_ondemand_v2 factory template MUST carry all 4 required
     * hardware keys (force_off=0, max_hw_bl=327, max_dwell_ms=180000, doze_mode=lbm) and
     * either omit enable or set enable=0 (partial single-line version=v2 is NEVER factory). */
    return (saw_force_off && saw_max_hw_bl && saw_max_dwell_ms && saw_doze_mode &&
            (!saw_enable || enable_val == 0)) ? 1 : 0;
}

static int aod_conf_shows_user_opt_in(const struct dij_aod_state *S)
{
    if (S == NULL || S->opts.data_root[0] == '\0') {
        return 0;
    }
    int sym_hit = 0;
    int vfd = dij_open_rel_dir_nofollow(S->opts.data_root, "/vendor/dijun", O_PATH, &sym_hit);
    if (sym_hit) {
        return 1;
    }
    if (vfd < 0) {
        return (vfd == -ENOENT) ? 0 : 1;
    }
    int fd = openat(vfd, "aod.conf", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int open_err = errno;
    close(vfd);
    if (fd < 0) {
        return (open_err == ENOENT) ? 0 : 1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 1;
    }
    char buf[4096];
    size_t total = 0U;
    int truncated = 0;
    while (total < sizeof(buf) - 1U) {
        ssize_t n = read(fd, buf + total, (sizeof(buf) - 1U) - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return 1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    if (total == sizeof(buf) - 1U) {
        char extra = 0;
        for (;;) {
            ssize_t en = read(fd, &extra, 1U);
            if (en < 0) {
                if (errno == EINTR) continue;
                close(fd);
                return 1;
            }
            if (en > 0) truncated = 1;
            break;
        }
    }
    if (!truncated && st.st_size > 0 && (size_t)st.st_size > total) {
        truncated = 1;
    }
    close(fd);
    if (total == 0U || truncated || memchr(buf, '\0', total) != NULL) {
        return 1;
    }
    buf[total] = '\0';
    return aod_conf_is_exact_known_factory(buf) ? 0 : 1;
}

static int aod_should_preserve_existing_user_on(const struct dij_aod_state *S,
                                                int other_query_ok,
                                                int other_row_cnt,
                                                int sw_existed, const char *sw_val,
                                                int st_existed, const char *st_val)
{
    if (S == NULL || S->opts.force) {
        return 0;
    }
    /* R4P10-r5 P1-3 strict Fail-Safe Preserve:
     * Evaluate COUNT(*) query failure, unrelated user rows, and custom/malformed aod_state
     * JSON BEFORE checking enabled polarity so off-state ("false"/"0") and switchless custom
     * schedule rows (e.g. {"startHour":9,"endHour":22}) are never rewritten or augmented when
     * provenance is unknown or custom. */
    if (!other_query_ok || other_row_cnt != 0) {
        return 1;
    }
    if (st_existed && st_val != NULL && st_val[0] != '\0') {
        struct dij_aod_state_json_info jinfo;
        dij_aod_parse_state_json(st_val, &jinfo);
        if (!jinfo.valid || jinfo.has_custom_field) {
            return 1;
        }
    }
    if (!aod_row_is_enabled_value(sw_existed, sw_val, st_existed, st_val)) {
        return 0;
    }
    /* R4P10-r4/r5 P1-3 strict Fail-Safe Preserve: ONLY zero an enabled AOD table when it is
     * 100% positively confirmed as an untouched fresh-wipe stock Kirin OneMirror default:
     *   - other_row_cnt SQLite COUNT(*) query succeeded AND returned exact 0, AND
     *   - settings.sceneboard.aod_state is absent/empty OR valid stock-default JSON, AND
     *   - no prior status, no prior sentinel (valid or healed), and no prior backup TSV, AND
     *   - aod.conf is either absent or an exact complete untouched factory template, AND
     *   - aod_switch carries exact stock Kirin boolean literal "true" / "TRUE".
     * Any other table (query failure, missing sentinel on upgraded /data, any unrelated row,
     * custom/partial aod.conf, whitespace-variant switch:1, custom schedule, or unknown origin)
     * is strictly PRESERVED untouched! */
    if (S->prior_status_existed ||
        S->prior_sentinel_existed ||
        S->prior_backup_existed ||
        S->st.sentinel_healed != 0) {
        return 1;
    }
    if (aod_conf_shows_user_opt_in(S)) {
        return 1;
    }
    if (!sw_existed || sw_val == NULL ||
        (strcmp(sw_val, "true") != 0 && strcmp(sw_val, "TRUE") != 0)) {
        return 1;
    }
    return 0;
}

/* Independent WAL consistency readback check: opens a fresh RO view after RW commit/checkpoint
 * and verifies that both seeded keys match their exact written values across WAL boundaries. */
static int aod_verify_wal_readback_table(struct dij_aod_state *S,
                                         int dir_fd, const char *db_name,
                                         int use_priv_drop, uid_t orig_uid, gid_t orig_gid,
                                         const char *tbl,
                                         const char *expect_sw, const char *expect_st)
{
    struct aod_ro_inspect *chk = (struct aod_ro_inspect *)calloc(1U, sizeof(*chk));
    if (chk == NULL) {
        return 0;
    }
    aod_ro_inspect_reset(chk);
    int rrc = -EIO;
    int to = 0;
    if (use_priv_drop) {
        rrc = aod_ro_inspect_priv_drop(S, dir_fd, db_name, orig_uid, orig_gid, chk, &to);
        if (to) {
            S->st.priv_drop_timeouts++;
        }
    } else {
        rrc = dij_sql_ro_snap_at(&S->vt, S->opts.data_root, S->opts.dry_run,
                                 dir_fd, db_name, "aod_wal_chk",
                                 aod_ro_inspect_cb, chk, &S->st.symlinks_rejected);
    }
    int matched = 0;
    if (rrc == 0) {
        for (int i = 0; i < chk->table_cnt; ++i) {
            if (strcmp(chk->tables[i], tbl) != 0) {
                continue;
            }
            if (chk->sw_query_ok[i] && chk->sw_existed[i] &&
                strcmp(chk->sw_val[i], expect_sw) == 0 &&
                chk->st_query_ok[i] && chk->st_existed[i] &&
                strcmp(chk->st_val[i], expect_st) == 0) {
                matched = 1;
            }
            break;
        }
    }
    free(chk);
    return matched;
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
    int done_idx = aod_list_index(S->done_dbs, S->done_cnt, full_db_path);
    if (done_idx >= 0) {
        S->pass_any_secure = 1;
        if (S->done_has_non_zero[done_idx]) {
            S->pass_non_zero_secure = 1;
        }
        if (is_el2) {
            S->st.el2_seen = 1;
        }
        return 0;
    }

    uid_t orig_uid = 0U;
    gid_t orig_gid = 0U;
    dij_resolve_nonroot_owner_at(dir_fd, db_name, &orig_uid, &orig_gid);
    int use_priv_drop = (geteuid() == 0U && orig_uid != 0U && orig_gid != 0U) ? 1 : 0;
    if (S->opts.force_priv_drop_fork) {
        use_priv_drop = 1;
#ifdef DIJUN_INIT_SH_UNIT_TEST
        if (S->opts.test_priv_uid != 0U) {
            orig_uid = S->opts.test_priv_uid;
        }
        if (S->opts.test_priv_gid != 0U) {
            orig_gid = S->opts.test_priv_gid;
        }
#endif
        if (orig_uid == 0U) {
            orig_uid = geteuid();
        }
        if (orig_gid == 0U) {
            orig_gid = getegid();
        }
    }

    struct aod_ro_inspect *insp = (struct aod_ro_inspect *)calloc(1U, sizeof(*insp));
    if (insp == NULL) {
        return -ENOMEM;
    }
    aod_ro_inspect_reset(insp);
    int rrc = -EIO;
    if (use_priv_drop) {
        int ro_to = 0;
        rrc = aod_ro_inspect_priv_drop(S, dir_fd, db_name, orig_uid, orig_gid, insp, &ro_to);
        S->st.priv_drop_runs++;
        if (ro_to) {
            S->st.priv_drop_timeouts++;
        }
    } else {
        rrc = dij_sql_ro_snap_at(&S->vt, S->opts.data_root, S->opts.dry_run,
                                 dir_fd, db_name, "aod_seed_snap",
                                 aod_ro_inspect_cb, insp, &S->st.symlinks_rejected);
    }
    dij_repair_sidecars_at(dir_fd, db_name, orig_uid, orig_gid, S->opts.dry_run,
                           &S->st.sidecars_repaired, &S->st.symlinks_rejected);
    if (rrc != 0 || insp->table_cnt == 0) {
        free(insp);
        S->pass_pending_db = 1;
        S->pass_pending_cnt++;
        return 0;
    }

    int db_all_ok = 1;
    int db_had_valid_tbl = 0;
    int db_had_non_zero_secure = 0;
    int db_had_user0_secure = 0;

    for (int i = 0; i < insp->table_cnt; ++i) {
        const char *tbl = insp->tables[i];
        const char *kcol = insp->kcols[i];
        int is_non_zero_tbl = aod_table_is_non_zero_secure(tbl);
        int is_user0_tbl = aod_table_is_user0_secure(tbl);
        char skey[DIJ_SH_PATH_CAP];
        int skn = snprintf(skey, sizeof(skey), "%s::%s", rel_db_path, tbl);
        if (skn <= 0 || (size_t)skn >= sizeof(skey)) {
            db_all_ok = 0;
            continue;
        }

        int sidx = aod_sentinel_index(S, skey);
        if (!S->opts.force && sidx >= 0) {
            if (!S->sentinel_skip_counted[sidx]) {
                S->st.tables_skipped_sentinel++;
                S->sentinel_skip_counted[sidx] = 1U;
            }
            S->pass_any_secure = 1;
            if (is_non_zero_tbl) {
                db_had_non_zero_secure = 1;
                S->pass_non_zero_secure = 1;
            } else if (is_user0_tbl) {
                db_had_user0_secure = 1;
            }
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

        /* R4P10-r4 P1-3: Fail-Closed when either switch or state RO query failed (avoid half-table
         * mutation without full provenance check). */
        if (!insp->sw_query_ok[i] || !insp->st_query_ok[i]) {
            db_all_ok = 0;
            continue;
        }

        /* R4P9 P1-06 / R4P10-r4 P1-3: Preserve existing user-enabled AOD on /data-preserving
         * upgrades, custom schedules, failed other_row_cnt queries, or unknown provenance. */
        if (aod_should_preserve_existing_user_on(S, insp->other_query_ok[i], insp->other_row_cnt[i],
                                                 insp->sw_existed[i], insp->sw_val[i],
                                                 insp->st_existed[i], insp->st_val[i])) {
            S->st.tables_preserved_user_on++;
            S->pass_any_secure = 1;
            if (is_non_zero_tbl) {
                db_had_non_zero_secure = 1;
                S->pass_non_zero_secure = 1;
            } else if (is_user0_tbl) {
                db_had_user0_secure = 1;
            }
            if (is_el2) {
                S->st.el2_seen = 1;
            }
            if (!S->opts.dry_run && insp->other_query_ok[i]) {
                aod_sentinel_add(S, skey);
            }
            continue;
        }

        int tbl_ok = 1;
        int tbl_wrote_any = 0;
        char expect_sw[16] = "0";
        char expect_st[DIJ_AOD_MAX_JSON_LEN + 64];
        snprintf(expect_st, sizeof(expect_st), "%s", DIJ_AOD_DEFAULT_STATE_OFF);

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
                snprintf(expect_sw, sizeof(expect_sw), "0");
            } else {
                dij_aod_rewrite_state_switch_zero(cur_val, target_val, sizeof(target_val));
                if (strstr(target_val, "\"switch\":0") == NULL) {
                    free(insp);
                    return -EIO;
                }
                snprintf(expect_st, sizeof(expect_st), "%s", target_val);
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
            int rw_to = 0;
            int wrc = use_priv_drop
                          ? aod_rw_single_priv_drop(S, dir_fd, db_name, orig_uid, orig_gid, &op, &rw_to)
                          : dij_sql_run_pinned_at(&S->vt, dir_fd, db_name,
                                                  DIJ_SQLITE_OPEN_RW, 0, aod_rw_single_cb, &op);
            if (use_priv_drop) {
                S->st.priv_drop_runs++;
                if (rw_to) {
                    S->st.priv_drop_timeouts++;
                }
            }
            if (wrc == 0 && op.readback_ok) {
                S->st.rows_updated++;
                tbl_wrote_any = 1;
            } else {
                tbl_ok = 0;
            }
        }

        /* R4P9 P2-04: Independent WAL consistency readback on a fresh RO connection/snapshot */
        if (tbl_ok && tbl_wrote_any && !S->opts.dry_run) {
            if (aod_verify_wal_readback_table(S, dir_fd, db_name, use_priv_drop,
                                              orig_uid, orig_gid, tbl,
                                              expect_sw, expect_st)) {
                S->st.wal_readback_ok++;
            } else {
                S->st.wal_readback_fail++;
                tbl_ok = 0;
            }
        }

        if (tbl_ok) {
            S->st.tables_seeded++;
            S->pass_any_secure = 1;
            if (is_non_zero_tbl) {
                db_had_non_zero_secure = 1;
                S->pass_non_zero_secure = 1;
            } else if (is_user0_tbl) {
                db_had_user0_secure = 1;
            }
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
                if (fchown(dfd, orig_uid, orig_gid) == 0) {
                    S->st.sidecars_repaired++;
                }
            }
            close(dfd);
        }
    }
    dij_repair_sidecars_at(dir_fd, db_name, orig_uid, orig_gid, S->opts.dry_run,
                           &S->st.sidecars_repaired, &S->st.symlinks_rejected);

    if (db_had_valid_tbl && db_all_ok) {
        /* Only cache DB in done_dbs once a non-zero user table (e.g. _100) is observed
         * or an explicit single DB was passed, so clean-wipe creation of
         * USER_SETTINGSDATA_SECURE_100 in the same DB (or a sibling slave DB) during
         * watch polling is never missed. */
        if (db_had_user0_secure && !db_had_non_zero_secure && S->opts.explicit_db[0] == '\0') {
            S->pass_user0_only_db = 1;
        }
        if (!S->opts.force && !S->opts.dry_run &&
            (db_had_non_zero_secure || S->opts.explicit_db[0] != '\0') &&
            S->done_cnt < DIJ_AOD_MAX_SEEN_DBS) {
            S->done_has_non_zero[S->done_cnt] = db_had_non_zero_secure ? 1U : 0U;
            snprintf(S->done_dbs[S->done_cnt++], sizeof(S->done_dbs[0]), "%s", full_db_path);
        }
    } else {
        S->pass_pending_db = 1;
        S->pass_pending_cnt++;
    }

    free(insp);
    return 0;
}

static int aod_walk_dir_depth(struct dij_aod_state *S, int dir_fd,
                              const char *rel_dir, int is_el2, int depth)
{
    if (dir_fd < 0 || depth > 3) {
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
        } else if (S_ISDIR(st.st_mode) && depth < 3 && dij_is_safe_name(nm)) {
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
    S->pass_non_zero_secure = 0;
    S->pass_user0_only_db = 0;
    S->pass_pending_db = 0;
    S->pass_pending_cnt = 0;

    if (S->opts.explicit_db[0] != '\0') {
        char bname[DIJ_SH_NAME_CAP];
        int sym_hit = 0;
        int pfd = dij_open_parent_of_path(S->opts.data_root, S->opts.explicit_db,
                                          0, 0755, bname, sizeof(bname), &sym_hit);
        if (sym_hit) {
            S->st.symlinks_rejected++;
            S->st.dbs_seen = S->pass_seen_cnt;
            S->st.pending_dbs = S->pass_pending_cnt;
            S->st.non_zero_secure_seen = S->pass_non_zero_secure;
            return 0;
        }
        if (pfd < 0) {
            S->st.dbs_seen = S->pass_seen_cnt;
            S->st.pending_dbs = S->pass_pending_cnt;
            S->st.non_zero_secure_seen = S->pass_non_zero_secure;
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
        S->st.dbs_seen = S->pass_seen_cnt;
        S->st.pending_dbs = S->pass_pending_cnt;
        S->st.non_zero_secure_seen = S->pass_non_zero_secure;
        return rc;
    }

    const int restricted_init_sh = dij_is_restricted_init_sh_domain(S->opts.data_root);
    S->st.domain_restricted = restricted_init_sh;
    static const char *const k_dirs[] = {
        "/app/el1/0/database/com.ohos.settingsdata",
        "/app/el1/public/database/com.ohos.settingsdata",
        "/app/el1/100/database/com.ohos.settingsdata",
        "/app/el2/0/database/com.ohos.settingsdata",
        "/app/el2/public/database/com.ohos.settingsdata",
        "/app/el2/100/database/com.ohos.settingsdata",
        "/service/el1/public/database/settingsdata",
        "/service/el1/public/database/com.ohos.settingsdata",
        "/service/el1/0/database/settingsdata",
        "/service/el2/100/database/settingsdata",
        "/service/el2/100/database/com.ohos.settingsdata",
    };
    for (size_t i = 0U; i < sizeof(k_dirs) / sizeof(k_dirs[0]); ++i) {
        if (restricted_init_sh && strncmp(k_dirs[i], "/app/", 5U) == 0) {
            /* M4-P0-7: Skip appdat-labeled /app/el{1,2} paths under live dijun_init_sh domain. */
            continue;
        }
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
            S->st.dbs_seen = S->pass_seen_cnt;
            S->st.pending_dbs = S->pass_pending_cnt;
            S->st.non_zero_secure_seen = S->pass_non_zero_secure;
            return rc;
        }
    }
    S->st.dbs_seen = S->pass_seen_cnt;
    S->st.pending_dbs = S->pass_pending_cnt;
    S->st.non_zero_secure_seen = S->pass_non_zero_secure;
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
        const int use_priv_drop = (geteuid() == 0U && ou != 0U && og != 0U) ? 1 : 0;
        struct aod_rw_op op;
        memset(&op, 0, sizeof(op));
        op.tbl = tbl;
        op.kcol = kcol;
        op.key = key;
        op.val = orig_val;
        op.delete_row = (strcmp(existed_s, "1") == 0) ? 0 : 1;
        int rw_to = 0;
        int wrc = use_priv_drop
                      ? aod_rw_single_priv_drop(S, ddir, db_base, ou, og, &op, &rw_to)
                      : dij_sql_run_pinned_at(&S->vt, ddir, db_base, DIJ_SQLITE_OPEN_RW, 0,
                                              aod_rw_single_cb, &op);
        if (use_priv_drop) {
            S->st.priv_drop_runs++;
            if (rw_to) {
                S->st.priv_drop_timeouts++;
            }
        }
        if (wrc == 0) {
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
            int dn = snprintf(S->opts.data_root, sizeof(S->opts.data_root),
                              "%s/data", S->opts.root_pfx);
            if (dn <= 0 || (size_t)dn >= sizeof(S->opts.data_root)) {
                free(S);
                return -ENAMETOOLONG;
            }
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
        int sn = snprintf(S->opts.sentinel_file, sizeof(S->opts.sentinel_file),
                          "%s/vendor/dijun/.onemirror_aod_seeded_v1", S->opts.data_root);
        if (sn <= 0 || (size_t)sn >= sizeof(S->opts.sentinel_file)) {
            free(S);
            return -ENAMETOOLONG;
        }
    }
    if (S->opts.backup_dir[0] == '\0') {
        int bn = snprintf(S->opts.backup_dir, sizeof(S->opts.backup_dir),
                          "%s/vendor/dijun/mod02_aod_backups", S->opts.data_root);
        if (bn <= 0 || (size_t)bn >= sizeof(S->opts.backup_dir)) {
            free(S);
            return -ENAMETOOLONG;
        }
    }
    if (S->opts.status_file[0] == '\0') {
        int stn = snprintf(S->opts.status_file, sizeof(S->opts.status_file),
                           "%s/vendor/dijun/onemirror_aod_seed.status", S->opts.data_root);
        if (stn <= 0 || (size_t)stn >= sizeof(S->opts.status_file)) {
            free(S);
            return -ENAMETOOLONG;
        }
    }
    if (S->opts.kmsg_path[0] == '\0' && strcmp(S->opts.data_root, "/data") == 0 &&
        !S->opts.dry_run) {
        snprintf(S->opts.kmsg_path, sizeof(S->opts.kmsg_path), "/dev/kmsg");
    }
    if (S->opts.poll_ms <= 0) {
        S->opts.poll_ms = 2000;
    }
    if (S->opts.watch_sec < 0) {
        S->opts.watch_sec = 0;
    }

    uint64_t run_start_ms = dij_monotonic_ms();

    struct stat drst;
    if (lstat(S->opts.data_root, &drst) == 0 && S_ISLNK(drst.st_mode)) {
        S->st.symlinks_rejected++;
        S->st.elapsed_ms = dij_monotonic_ms() - run_start_ms;
        S->st.last_rc = -ELOOP;
        aod_emit_kmsg(S, "fail", "symlink_rejected", -ELOOP);
        if (out_stats != NULL) {
            *out_stats = S->st;
        }
        free(S);
        return -ELOOP;
    }

    if (S->opts.status_file[0] != '\0') {
        struct stat pst;
        if (lstat(S->opts.status_file, &pst) == 0 && S_ISREG(pst.st_mode) && pst.st_size > 0) {
            S->prior_status_existed = 1;
        }
    }
    if (S->opts.backup_dir[0] != '\0') {
        int bfd = open(S->opts.backup_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (bfd >= 0) {
            DIR *bd = fdopendir(bfd);
            if (bd != NULL) {
                struct dirent *de = NULL;
                while ((de = readdir(bd)) != NULL) {
                    if (de->d_name[0] == '.') continue;
                    S->prior_backup_existed = 1;
                    break;
                }
                closedir(bd);
            } else {
                close(bfd);
            }
        }
    }

    aod_emit_kmsg(S, "start", S->opts.restore_mode ? "restore_start" : "running", 0);

    if (dij_sql_vtable_open(&S->vt) != 0) {
        S->st.elapsed_ms = dij_monotonic_ms() - run_start_ms;
        aod_write_status(S, "no_sqlite3", -ENOENT);
        aod_emit_kmsg(S, "fail", "no_sqlite3", -ENOENT);
        if (out_stats != NULL) {
            *out_stats = S->st;
        }
        free(S);
        return -ENOENT;
    }

    if (S->opts.restore_mode) {
        int rrc = aod_run_restore(S);
        dij_sql_vtable_close(&S->vt);
        S->st.elapsed_ms = dij_monotonic_ms() - run_start_ms;
        const char *rtag = (rrc == 0) ? "restore_ok" : "restore_fail";
        aod_write_status(S, rtag, rrc);
        aod_emit_kmsg(S, (rrc == 0) ? "done" : "fail", rtag, rrc);
        if (out_stats != NULL) {
            *out_stats = S->st;
        }
        free(S);
        return rrc;
    }

    int lrc = aod_load_sentinel(S);
    if (lrc != 0) {
        dij_sql_vtable_close(&S->vt);
        S->st.elapsed_ms = dij_monotonic_ms() - run_start_ms;
        const char *ltag = (lrc == -ELOOP) ? "symlink_rejected" : "sentinel_error";
        aod_write_status(S, ltag, lrc);
        aod_emit_kmsg(S, "fail", ltag, lrc);
        if (out_stats != NULL) {
            *out_stats = S->st;
        }
        free(S);
        return lrc;
    }

    aod_refresh_el2_locked(S);
    snprintf(S->bak_run_name, sizeof(S->bak_run_name),
             "backup_%ld_%llu.tsv", (long)getpid(), (unsigned long long)dij_next_tmp_seq());

    uint64_t start_ms = run_start_ms;
    uint64_t deadline_ms = start_ms + (uint64_t)S->opts.watch_sec * 1000ULL;
    int max_ticks = 1;
    if (S->opts.watch_sec > 0) {
        uint64_t total_ms = (uint64_t)S->opts.watch_sec * 1000ULL;
        uint64_t pms = (uint64_t)S->opts.poll_ms;
        uint64_t mt = (total_ms / pms) + ((total_ms % pms) != 0ULL ? 1ULL : 0ULL) + 1ULL;
        if (mt < 1ULL) mt = 1ULL;
        if (mt > (uint64_t)DIJ_AOD_MAX_WATCH_TICKS) mt = (uint64_t)DIJ_AOD_MAX_WATCH_TICKS;
        max_ticks = (int)mt;
    }

    int rc = 0;
    int stopped = 0;
    int need_non_zero = (S->opts.explicit_db[0] == '\0');
    while (S->st.ticks < max_ticks) {
        if (stop_flag != NULL && *stop_flag) {
            stopped = 1;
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
        if (S->pass_any_secure && !S->pass_pending_db && !S->st.el2_locked &&
            (!need_non_zero || (S->pass_non_zero_secure && !S->pass_user0_only_db))) {
            break;
        }
        uint64_t now_ms = dij_monotonic_ms();
        S->st.elapsed_ms = (now_ms >= start_ms) ? (now_ms - start_ms) : 0ULL;
        if (S->st.ticks >= max_ticks || now_ms >= deadline_ms) {
            break;
        }
        if (!S->waiting_logged) {
            const char *wtag = aod_waiting_reason(S);
            S->waiting_logged = 1;
            aod_write_status(S, wtag, 0);
            aod_emit_kmsg(S, "waiting", wtag, 0);
        }
        dij_sleep_ms(S->opts.poll_ms, stop_flag);
    }
    if (stop_flag != NULL && *stop_flag) {
        stopped = 1;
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

    uint64_t end_ms = dij_monotonic_ms();
    S->st.elapsed_ms = (end_ms >= start_ms) ? (end_ms - start_ms) : 0ULL;
    const char *ftag = aod_final_status_tag(S, rc, stopped);
    aod_write_status(S, ftag, rc);
    aod_emit_kmsg(S, (rc == 0) ? "done" : "fail", ftag, rc);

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
           "  --status-file FILE    Override atomic status file path\n"
           "  --kmsg-path FILE      Override low-frequency kmsg output path\n"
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
        } else if (strcmp(argv[i], "--status-file") == 0 && i + 1 < argc) {
            if (dij_copy_cli_path(opts.status_file, sizeof(opts.status_file), argv[++i]) != 0) {
                fprintf(stderr, "ERR: path too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--kmsg-path") == 0 && i + 1 < argc) {
            if (dij_copy_cli_path(opts.kmsg_path, sizeof(opts.kmsg_path), argv[++i]) != 0) {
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
        dij_path_has_dotdot(opts.backup_dir) || dij_path_has_dotdot(opts.restore_file) ||
        dij_path_has_dotdot(opts.status_file) || dij_path_has_dotdot(opts.kmsg_path)) {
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
           "updated=%d unchanged=%d sentinel_healed=%d sidecars_repaired=%d symlinks_rejected=%d "
           "dbs_seen=%d pending_dbs=%d nz_secure=%d status_written=%d kmsg_lines=%d\n",
           DIJ_AOD_BUILD_ID, st.ticks, st.tables_matched, st.tables_seeded,
           st.tables_skipped_sentinel, st.rows_updated, st.rows_unchanged,
           st.sentinel_healed, st.sidecars_repaired, st.symlinks_rejected,
           st.dbs_seen, st.pending_dbs, st.non_zero_secure_seen,
           st.status_written, st.kmsg_lines);
    return 0;
}
#endif
