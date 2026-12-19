/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_oobe_datashare_guard.c - Pure native C11 OOBE + SettingsData
 * distributeddata KvStoreMetaData self-heal guard (runs under least-privilege
 * u:r:dijun_oobe_guard:s0 with RO appdat, RW sceneboard_hap_data_file, and
 * normal_hap SIGTERM).
 *
 * Note on 6-dir non-recursive relabel:
 *   Per #12.1/#12.2 (selinux_mod12_enforcing.cil), unlabeled_40 relabel is
 *   strictly restricted to init_40 (never granted to dijun_oobe_guard) and is
 *   eliminated on clean #08.4/#12.4 /data. This binary therefore performs
 *   ZERO chcon/ls/restorecon/lsetxattr calls.
 *
 * Zero /system/bin/sh, zero /system/bin/sqlite3, zero /system/bin/cp,
 * zero /system/bin/toybox, zero chmod/fchmod/lsetxattr/abort/syscall/bcmp.
 */
#include "dijun_oobe_common.h"

#define DIJ_GUARD_BUILD_ID "r8r9-lane-a-native-c-oobe-datashare-guard-20261218"

enum {
    DIJ_GUARD_MAX_PROC_SCAN        = 4096,
    DIJ_GUARD_MAX_WATCH_TICKS      = 600,
    DIJ_GUARD_MIN_TICKS_EMPTY_META = 5,
    DIJ_GUARD_MAX_POLL_BACKOFF_MS  = 10000,
    DIJ_GUARD_PROC_MISS_BACKOFF_MS = 10000,
};

struct dij_guard_opts {
    int sync_prefs_only;
    int dry_run;
    int no_real_kill;
    int watch_sec;
    int poll_ms;
    int max_restarts;
    int cooldown_sec;
    int no_sdb_heal_sec;
    char root_pfx[DIJ_SH_PATH_CAP];
    char data_root[DIJ_SH_PATH_CAP];
    char proc_root[DIJ_SH_PATH_CAP];
    char explicit_db[DIJ_SH_PATH_CAP];
    char explicit_meta_db[DIJ_SH_PATH_CAP];
    char status_file[DIJ_SH_PATH_CAP];
};

struct dij_guard_stats {
    char meta_state[48];
    int oobe_done_in_db;
    int prefs_synced;
    int prefs_unchanged;
    int restarts_sent;
    int last_killed_pid;
    int ticks;
    int proc_scans;
    int symlinks_rejected;
    int access_denied;
    int snap_error;
};

#ifndef DIJUN_OOBE_GUARD_NO_MAIN
static volatile sig_atomic_t g_guard_stop = 0;

static void guard_on_signal(int sig)
{
    (void)sig;
    g_guard_stop = 1;
}
#endif

static int guard_try_meta_rel(const char *data_root, const char *rel_dir,
                              struct dij_oobe_sdb_loc *out, int *sym_cnt)
{
    return dij_oobe_try_sdb_rel(data_root, rel_dir, "gen_natural_store.db", out, sym_cnt);
}

static int guard_find_meta_depth(const char *data_root, int dir_fd, const char *rel_dir,
                                 int depth, struct dij_oobe_sdb_loc *out, int *sym_cnt)
{
    if (dir_fd < 0 || depth > 3) {
        if (dir_fd >= 0) {
            close(dir_fd);
        }
        return 0;
    }
    int first_perm_err = 0;
    char cand_rel[DIJ_SH_PATH_CAP];
    int cn = snprintf(cand_rel, sizeof(cand_rel), "%s/single_ver/main", rel_dir);
    if (cn > 0 && (size_t)cn < sizeof(cand_rel)) {
        int trc = guard_try_meta_rel(data_root, cand_rel, out, sym_cnt);
        if (trc > 0) {
            close(dir_fd);
            return 1;
        }
        if (dij_is_perm_err(trc) && first_perm_err == 0) {
            first_perm_err = trc;
        }
    }
    if (depth >= 3) {
        close(dir_fd);
        return first_perm_err;
    }
    DIR *dp = fdopendir(dir_fd);
    if (dp == NULL) {
        int err = errno;
        close(dir_fd);
        if ((err == EACCES || err == EPERM) && first_perm_err == 0) {
            first_perm_err = -err;
        }
        return first_perm_err;
    }
    int iter = 0;
    int found = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL && iter < DIJ_OOBE_MAX_SUBDIRS) {
        ++iter;
        const char *nm = de->d_name;
        if (nm[0] == '.' || strcmp(nm, "backup") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dirfd(dp), nm, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if ((errno == EACCES || errno == EPERM) && first_perm_err == 0) {
                first_perm_err = -errno;
            }
            continue;
        }
        if (S_ISLNK(st.st_mode)) {
            if (sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            continue;
        }
        if (!S_ISDIR(st.st_mode) || !dij_is_safe_name(nm)) {
            continue;
        }
        int sub = openat(dirfd(dp), nm, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (sub < 0) {
            if ((errno == EACCES || errno == EPERM) && first_perm_err == 0) {
                first_perm_err = -errno;
            } else if (errno == ELOOP && sym_cnt != NULL) {
                (*sym_cnt)++;
            }
            continue;
        }
        char sub_rel[DIJ_SH_PATH_CAP];
        int sn = snprintf(sub_rel, sizeof(sub_rel), "%s/%s", rel_dir, nm);
        if (sn <= 0 || (size_t)sn >= sizeof(sub_rel)) {
            close(sub);
            continue;
        }
        int rrc = guard_find_meta_depth(data_root, sub, sub_rel, depth + 1, out, sym_cnt);
        if (rrc > 0) {
            found = 1;
            break;
        }
        if (dij_is_perm_err(rrc) && first_perm_err == 0) {
            first_perm_err = rrc;
        }
    }
    closedir(dp);
    return found ? 1 : first_perm_err;
}

static int guard_find_distributeddata_meta_db(const char *data_root, const char *explicit_meta,
                                              struct dij_oobe_sdb_loc *out, int *sym_cnt)
{
    memset(out, 0, sizeof(*out));
    out->dir_fd = -1;
    if (explicit_meta != NULL && explicit_meta[0] != '\0') {
        return dij_oobe_find_settingsdata_db(data_root, explicit_meta, out, sym_cnt);
    }
    static const char k_meta_root[] = "/service/el1/public/database/distributeddata/meta";
    int sym_hit = 0;
    int mfd = dij_open_rel_dir_nofollow(data_root, k_meta_root, O_RDONLY, &sym_hit);
    if (sym_hit && sym_cnt != NULL) {
        (*sym_cnt)++;
    }
    if (mfd < 0) {
        return dij_is_perm_err(mfd) ? mfd : 0;
    }
    return guard_find_meta_depth(data_root, mfd, k_meta_root, 0, out, sym_cnt);
}

struct guard_meta_eval {
    int has_schema;
    int meta_ok;
    int meta_any;
};

static long guard_query_count(const struct dij_sql_vtable *vt, dij_sqlite3 *db, const char *sql)
{
    char buf[64];
    int has_row = 0;
    if (dij_sql_query_scalar_text(vt, db, sql, buf, sizeof(buf), &has_row) != 0 || !has_row) {
        return 0L;
    }
    long v = 0L;
    if (dij_parse_uint_range(buf, 0, 1000000000L, &v) != 0) {
        return 0L;
    }
    return v;
}

static int guard_meta_eval_cb(const struct dij_sql_vtable *vt, dij_sqlite3 *db, void *arg)
{
    struct guard_meta_eval *ev = (struct guard_meta_eval *)arg;
    memset(ev, 0, sizeof(*ev));

    long has_sync = guard_query_count(
        vt, db, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='sync_data';");
    long has_local = guard_query_count(
        vt, db, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='local_data';");
    if (has_sync == 0L && has_local == 0L) {
        return 0;
    }
    ev->has_schema = 1;

    long sd_sync = 0L, any_sync = 0L, sd_local = 0L, any_local = 0L;
    if (has_sync >= 1L) {
        sd_sync = guard_query_count(
            vt, db,
            "SELECT COUNT(*) FROM sync_data WHERE (flag & 1) = 0 "
            "AND CAST(key AS TEXT) LIKE 'KvStoreMetaData###%com.ohos.settingsdata%settingsdata%';");
        any_sync = guard_query_count(
            vt, db,
            "SELECT COUNT(*) FROM sync_data WHERE (flag & 1) = 0 "
            "AND CAST(key AS TEXT) LIKE 'KvStoreMetaData###%';");
    }
    if (has_local >= 1L) {
        sd_local = guard_query_count(
            vt, db,
            "SELECT COUNT(*) FROM local_data "
            "WHERE CAST(key AS TEXT) LIKE 'KvStoreMetaData###%com.ohos.settingsdata%settingsdata%';");
        any_local = guard_query_count(
            vt, db,
            "SELECT COUNT(*) FROM local_data WHERE CAST(key AS TEXT) LIKE 'KvStoreMetaData###%';");
    }
    ev->meta_any = (int)((any_sync + any_local > 1000000L) ? 1000000L : (any_sync + any_local));

    if (has_sync >= 1L && has_local >= 1L) {
        if (sd_sync >= 1L && (sd_local >= 1L || any_local == 0L)) {
            ev->meta_ok = 1;
        }
    } else if (has_sync >= 1L) {
        if (sd_sync >= 1L) {
            ev->meta_ok = 1;
        }
    } else if (has_local >= 1L) {
        if (sd_local >= 1L) {
            ev->meta_ok = 1;
        }
    }
    return 0;
}

static pid_t guard_find_pid_by_exact_argv0(const char *proc_root, const char *want, int *out_err)
{
    if (out_err != NULL) {
        *out_err = 0;
    }
    if (proc_root == NULL || want == NULL || want[0] == '\0') {
        return -1;
    }
    int pfd = dij_open_root_dir_checked(proc_root, O_RDONLY, NULL);
    if (pfd < 0) {
        if (out_err != NULL) {
            *out_err = -pfd;
        }
        return -1;
    }
    DIR *dp = fdopendir(pfd);
    if (dp == NULL) {
        close(pfd);
        return -1;
    }
    size_t want_len = strlen(want);
    pid_t self_pid = getpid();
    pid_t found = -1;
    int scanned = 0;
    struct dirent *de = NULL;
    while ((de = readdir(dp)) != NULL && scanned < DIJ_GUARD_MAX_PROC_SCAN) {
        ++scanned;
        long pid_l = 0L;
        if (dij_parse_uint_range(de->d_name, 2L, 4194304L, &pid_l) != 0) {
            continue;
        }
        pid_t pid = (pid_t)pid_l;
        if (pid == self_pid) {
            continue;
        }
        int entry_fd = openat(dirfd(dp), de->d_name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (entry_fd < 0) {
            continue;
        }
        /* Fast comm prefilter if comm exists */
        int comm_fd = openat(entry_fd, "comm", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (comm_fd >= 0) {
            char cbuf[64];
            ssize_t cr = -1;
            do {
                cr = read(comm_fd, cbuf, sizeof(cbuf) - 1U);
            } while (cr < 0 && errno == EINTR);
            close(comm_fd);
            if (cr > 0) {
                cbuf[cr] = '\0';
                while (cr > 0 && (cbuf[cr - 1] == '\n' || cbuf[cr - 1] == '\r')) {
                    cbuf[--cr] = '\0';
                }
                if (cbuf[0] != '\0' &&
                    strstr(cbuf, "settingsda") == NULL &&
                    strstr(cbuf, "com.ohos.settin") == NULL) {
                    close(entry_fd);
                    continue;
                }
            }
        }
        int cmd_fd = openat(entry_fd, "cmdline", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        close(entry_fd);
        if (cmd_fd < 0) {
            continue;
        }
        char cmdbuf[256];
        ssize_t n = -1;
        do {
            n = read(cmd_fd, cmdbuf, sizeof(cmdbuf) - 1U);
        } while (n < 0 && errno == EINTR);
        close(cmd_fd);
        if (n >= (ssize_t)want_len && memcmp(cmdbuf, want, want_len) == 0) {
            if ((size_t)n == want_len || cmdbuf[want_len] == '\0' || cmdbuf[want_len] == '\n') {
                found = pid;
                break;
            }
        }
    }
    closedir(dp);
    return found;
}

static int guard_verify_pid_argv0(const char *proc_root, pid_t pid, const char *want)
{
    if (proc_root == NULL || pid <= 1 || want == NULL || want[0] == '\0') {
        return 0;
    }
    /* Verify directly via openat(/proc/<pid>/cmdline, O_NOFOLLOW) without kill(pid, 0)
     * to avoid emitting unauthorized cross-domain SELinux process { signull } AVCs. */
    int pfd = dij_open_root_dir_checked(proc_root, O_RDONLY, NULL);
    if (pfd < 0) {
        return 0;
    }
    char pid_str[32];
    int pn = snprintf(pid_str, sizeof(pid_str), "%ld", (long)pid);
    if (pn <= 0 || (size_t)pn >= sizeof(pid_str)) {
        close(pfd);
        return 0;
    }
    int entry_fd = openat(pfd, pid_str, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(pfd);
    if (entry_fd < 0) {
        return 0;
    }
    int cmd_fd = openat(entry_fd, "cmdline", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    close(entry_fd);
    if (cmd_fd < 0) {
        return 0;
    }
    char cmdbuf[256];
    ssize_t n = -1;
    do {
        n = read(cmd_fd, cmdbuf, sizeof(cmdbuf) - 1U);
    } while (n < 0 && errno == EINTR);
    close(cmd_fd);
    size_t want_len = strlen(want);
    if (n <= 0 || want_len >= sizeof(cmdbuf)) {
        return 0;
    }
    if ((size_t)n >= want_len && memcmp(cmdbuf, want, want_len) == 0) {
        if ((size_t)n == want_len || cmdbuf[want_len] == '\0' || cmdbuf[want_len] == '\n') {
            return 1;
        }
    }
    return 0;
}

static int guard_try_bounded_restart(const struct dij_guard_opts *opts,
                                     struct dij_guard_stats *st,
                                     int64_t *last_restart_ms,
                                     pid_t *cached_pid,
                                     int64_t *last_proc_miss_ms)
{
    snprintf(st->meta_state, sizeof(st->meta_state), "missing_settingsdata_meta");
    if (st->restarts_sent >= opts->max_restarts) {
        return 0;
    }
    int64_t now_ms = (int64_t)dij_monotonic_ms();
    int64_t cooldown_ms = (int64_t)opts->cooldown_sec * 1000LL;
    if (*last_restart_ms >= 0 && now_ms >= *last_restart_ms &&
        (now_ms - *last_restart_ms) < cooldown_ms) {
        return 0;
    }
    pid_t pid = -1;
    if (cached_pid != NULL && *cached_pid > 1 &&
        guard_verify_pid_argv0(opts->proc_root, *cached_pid, "com.ohos.settingsdata")) {
        pid = *cached_pid;
    } else {
        if (cached_pid != NULL) {
            *cached_pid = -1;
        }
        int64_t miss_backoff_ms = (cooldown_ms > (int64_t)DIJ_GUARD_PROC_MISS_BACKOFF_MS)
                                      ? cooldown_ms
                                      : (int64_t)DIJ_GUARD_PROC_MISS_BACKOFF_MS;
        if (opts->watch_sec > 0 && last_proc_miss_ms != NULL && *last_proc_miss_ms >= 0 &&
            now_ms >= *last_proc_miss_ms && (now_ms - *last_proc_miss_ms) < miss_backoff_ms) {
            return 0;
        }
        st->proc_scans++;
        int perr = 0;
        pid = guard_find_pid_by_exact_argv0(opts->proc_root, "com.ohos.settingsdata", &perr);
        if (pid > 1) {
            if (cached_pid != NULL) *cached_pid = pid;
            if (last_proc_miss_ms != NULL) *last_proc_miss_ms = -1;
        } else {
            if (last_proc_miss_ms != NULL) *last_proc_miss_ms = now_ms;
            if (perr == EACCES || perr == EPERM) {
                st->access_denied++;
                snprintf(st->meta_state, sizeof(st->meta_state), "access_denied_proc");
                return -perr;
            }
            return 0;
        }
    }
    if (opts->dry_run || opts->no_real_kill) {
        st->restarts_sent++;
        st->last_killed_pid = (int)pid;
        *last_restart_ms = now_ms;
        if (cached_pid != NULL) *cached_pid = -1;
        snprintf(st->meta_state, sizeof(st->meta_state), "restarted_settingsdata");
        return 0;
    }
    if (kill(pid, SIGTERM) == 0) {
        st->restarts_sent++;
        st->last_killed_pid = (int)pid;
        *last_restart_ms = now_ms;
        if (cached_pid != NULL) *cached_pid = -1;
        snprintf(st->meta_state, sizeof(st->meta_state), "restarted_settingsdata");
        return 0;
    } else if (errno == ESRCH && cached_pid != NULL) {
        *cached_pid = -1;
    }
    int kerr = errno;
    if (kerr == EPERM || kerr == EACCES) {
        st->access_denied++;
        snprintf(st->meta_state, sizeof(st->meta_state), "access_denied_kill");
        return -kerr;
    }
    return 0;
}

static void guard_write_status(const struct dij_guard_opts *opts,
                               struct dij_guard_stats *st)
{
    if (opts->dry_run || opts->status_file[0] == '\0') {
        return;
    }
    char bname[DIJ_SH_NAME_CAP];
    int sym_hit = 0;
    int pfd = dij_open_parent_of_path(opts->data_root, opts->status_file,
                                      1, 0755, bname, sizeof(bname), &sym_hit);
    if (sym_hit) {
        st->symlinks_rejected++;
    }
    if (pfd < 0) {
        return;
    }
    char buf[512];
    int n = snprintf(buf, sizeof(buf),
                     "mode=%s\n"
                     "meta_state=%s\n"
                     "oobe_done_in_db=%d\n"
                     "prefs_synced=%d\n"
                     "prefs_unchanged=%d\n"
                     "restarts_sent=%d\n"
                     "access_denied=%d\n"
                     "symlinks_rejected=%d\n"
                     "sidecars_repaired=0\n"
                     "dirs_relabeled=0\n",
                     opts->sync_prefs_only ? "sync-prefs-only" : "heal-boot",
                     st->meta_state, st->oobe_done_in_db, st->prefs_synced,
                     st->prefs_unchanged, st->restarts_sent, st->access_denied,
                     st->symlinks_rejected);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        int wsym = 0;
        (void)dij_atomic_write_file_at(pfd, bname, buf, (size_t)n, 0644, 0U, 0U, 0, &wsym);
        if (wsym) {
            st->symlinks_rejected++;
        }
    }
    close(pfd);
}

static int dij_oobe_guard_run(const struct dij_guard_opts *in_opts,
                              struct dij_guard_stats *out_st,
                              volatile sig_atomic_t *stop_flag)
{
    struct dij_guard_opts opts = *in_opts;
    struct dij_guard_stats st;
    memset(&st, 0, sizeof(st));
    snprintf(st.meta_state, sizeof(st.meta_state), "unknown");

    if (opts.data_root[0] == '\0') {
        if (opts.root_pfx[0] != '\0') {
            snprintf(opts.data_root, sizeof(opts.data_root), "%s/data", opts.root_pfx);
        } else {
            snprintf(opts.data_root, sizeof(opts.data_root), "/data");
        }
    }
    if (opts.proc_root[0] == '\0') {
        snprintf(opts.proc_root, sizeof(opts.proc_root), "/proc");
    }
    char norm_dr[DIJ_SH_PATH_CAP], norm_pr[DIJ_SH_PATH_CAP];
    if (dij_normalize_dir_path(opts.data_root, norm_dr, sizeof(norm_dr)) != 0 ||
        dij_normalize_dir_path(opts.proc_root, norm_pr, sizeof(norm_pr)) != 0) {
        return -EINVAL;
    }
    snprintf(opts.data_root, sizeof(opts.data_root), "%s", norm_dr);
    snprintf(opts.proc_root, sizeof(opts.proc_root), "%s", norm_pr);
    if (opts.status_file[0] == '\0') {
        snprintf(opts.status_file, sizeof(opts.status_file),
                 "%s/vendor/dijun/oobe_datashare_guard.status", opts.data_root);
    }

    struct stat drst;
    if (lstat(opts.data_root, &drst) == 0 && S_ISLNK(drst.st_mode)) {
        st.symlinks_rejected++;
        if (out_st != NULL) {
            *out_st = st;
        }
        return -ELOOP;
    }

    struct dij_sql_vtable vt;
    if (dij_sql_vtable_open(&vt) != 0) {
        if (out_st != NULL) {
            *out_st = st;
        }
        return -ENOENT;
    }

    if (opts.sync_prefs_only) {
        int err_rc = 0;
        st.ticks = 1;
        snprintf(st.meta_state, sizeof(st.meta_state), "skipped_sync_only");
        struct dij_oobe_sdb_loc sdb;
        int sdb_rc = dij_oobe_find_settingsdata_db(opts.data_root, opts.explicit_db,
                                                   &sdb, &st.symlinks_rejected);
        if (dij_is_perm_err(sdb_rc)) {
            st.access_denied++;
            err_rc = sdb_rc;
            snprintf(st.meta_state, sizeof(st.meta_state), "access_denied_settingsdata");
        } else if (sdb_rc > 0) {
            int done_rc = dij_oobe_check_done_in_sdb(&vt, opts.data_root, opts.dry_run,
                                                     &sdb, &st.symlinks_rejected);
            if (dij_is_perm_err(done_rc)) {
                st.access_denied++;
                err_rc = done_rc;
                snprintf(st.meta_state, sizeof(st.meta_state), "access_denied_settingsdata");
            } else if (done_rc < 0) {
                st.snap_error++;
                err_rc = done_rc;
                snprintf(st.meta_state, sizeof(st.meta_state), "snap_error_settingsdata");
            } else if (done_rc > 0) {
                st.oobe_done_in_db = 1;
                int prc = dij_oobe_sync_all_sceneboard_prefs(opts.data_root, opts.dry_run,
                                                             &st.prefs_synced, &st.prefs_unchanged,
                                                             &st.symlinks_rejected);
                if (dij_is_perm_err(prc)) {
                    st.access_denied++;
                    err_rc = prc;
                    snprintf(st.meta_state, sizeof(st.meta_state), "access_denied_prefs");
                }
            }
            close(sdb.dir_fd);
        }
        dij_sql_vtable_close(&vt);
        guard_write_status(&opts, &st);
        if (out_st != NULL) {
            *out_st = st;
        }
        return err_rc;
    }

    uint64_t start_ms = dij_monotonic_ms();
    uint64_t deadline_ms = start_ms + (uint64_t)opts.watch_sec * 1000ULL;
    int64_t no_sdb_heal_ms = (int64_t)opts.no_sdb_heal_sec * 1000LL;
    int64_t last_restart_ms = -1;
    int64_t last_proc_miss_ms = -1;
    int64_t mdb_no_sdb_since_ms = -1;
    int err_rc = 0;
    pid_t cached_sd_pid = -1;
    int synced_any_boot = 0;
    int cur_poll_ms = (opts.poll_ms >= 100) ? opts.poll_ms : 2000;
    int max_poll_ms = (cur_poll_ms > DIJ_GUARD_MAX_POLL_BACKOFF_MS)
                          ? cur_poll_ms
                          : DIJ_GUARD_MAX_POLL_BACKOFF_MS;

    int max_ticks = 1;
    if (opts.watch_sec > 0) {
        max_ticks = (opts.watch_sec * 1000 + opts.poll_ms - 1) / opts.poll_ms + 1;
        if (max_ticks < 1) max_ticks = 1;
        if (max_ticks > DIJ_GUARD_MAX_WATCH_TICKS) max_ticks = DIJ_GUARD_MAX_WATCH_TICKS;
    }

    while (st.ticks < max_ticks) {
        if (stop_flag != NULL && *stop_flag) {
            break;
        }
        st.ticks++;

        struct dij_oobe_sdb_loc sdb;
        int sdb_rc = dij_oobe_find_settingsdata_db(opts.data_root, opts.explicit_db,
                                                   &sdb, &st.symlinks_rejected);
        if (dij_is_perm_err(sdb_rc)) {
            st.access_denied++;
            err_rc = sdb_rc;
            snprintf(st.meta_state, sizeof(st.meta_state), "access_denied_settingsdata");
            break;
        }
        int has_sdb = (sdb_rc > 0) ? 1 : 0;
        int tick_prefs_synced = 0;
        if (has_sdb) {
            int done_rc = dij_oobe_check_done_in_sdb(&vt, opts.data_root, opts.dry_run,
                                                     &sdb, &st.symlinks_rejected);
            close(sdb.dir_fd);
            if (dij_is_perm_err(done_rc)) {
                st.access_denied++;
                err_rc = done_rc;
                snprintf(st.meta_state, sizeof(st.meta_state), "access_denied_settingsdata");
                break;
            }
            if (done_rc < 0) {
                st.snap_error++;
                err_rc = done_rc;
                snprintf(st.meta_state, sizeof(st.meta_state), "snap_error_settingsdata");
                break;
            }
            if (done_rc > 0) {
                st.oobe_done_in_db = 1;
                int before_synced = st.prefs_synced;
                int prc = dij_oobe_sync_all_sceneboard_prefs(opts.data_root, opts.dry_run,
                                                             &st.prefs_synced, &st.prefs_unchanged,
                                                             &st.symlinks_rejected);
                tick_prefs_synced = st.prefs_synced - before_synced;
                if (tick_prefs_synced > 0) {
                    synced_any_boot = 1;
                }
                if (dij_is_perm_err(prc)) {
                    st.access_denied++;
                    err_rc = prc;
                    snprintf(st.meta_state, sizeof(st.meta_state), "access_denied_prefs");
                    break;
                }
            }
        }

        struct dij_oobe_sdb_loc mdb;
        int mdb_rc = guard_find_distributeddata_meta_db(opts.data_root, opts.explicit_meta_db,
                                                        &mdb, &st.symlinks_rejected);
        if (dij_is_perm_err(mdb_rc)) {
            st.access_denied++;
            err_rc = mdb_rc;
            snprintf(st.meta_state, sizeof(st.meta_state), "access_denied_meta");
            break;
        }
        int has_mdb = (mdb_rc > 0) ? 1 : 0;
        int done = 0;
        if (!has_sdb) {
            if (!has_mdb) {
                mdb_no_sdb_since_ms = -1;
                snprintf(st.meta_state, sizeof(st.meta_state), "waiting_settingsdata_db");
            } else {
                struct guard_meta_eval ev;
                memset(&ev, 0, sizeof(ev));
                int msrc = dij_sql_ro_snap_at(&vt, opts.data_root, opts.dry_run,
                                              mdb.dir_fd, mdb.db_name, "oobe_meta_snap",
                                              guard_meta_eval_cb, &ev, &st.symlinks_rejected);
                if (dij_is_perm_err(msrc)) {
                    st.access_denied++;
                    err_rc = msrc;
                    snprintf(st.meta_state, sizeof(st.meta_state), "access_denied_meta");
                    done = 1;
                } else if (msrc < 0) {
                    st.snap_error++;
                    err_rc = msrc;
                    snprintf(st.meta_state, sizeof(st.meta_state), "snap_error_meta");
                    done = 1;
                } else if (ev.meta_ok) {
                    snprintf(st.meta_state, sizeof(st.meta_state), "%s",
                             (st.restarts_sent > 0) ? "healed" : "healthy");
                    done = 1;
                } else {
                    int64_t now_ms = (int64_t)dij_monotonic_ms();
                    if (mdb_no_sdb_since_ms < 0 || now_ms < mdb_no_sdb_since_ms) {
                        mdb_no_sdb_since_ms = now_ms;
                    }
                    if ((now_ms - mdb_no_sdb_since_ms) >= no_sdb_heal_ms) {
                        int krc = guard_try_bounded_restart(&opts, &st, &last_restart_ms,
                                                            &cached_sd_pid, &last_proc_miss_ms);
                        if (dij_is_perm_err(krc)) {
                            err_rc = krc;
                            done = 1;
                        }
                    } else {
                        snprintf(st.meta_state, sizeof(st.meta_state), "waiting_settingsdata_db");
                    }
                }
            }
        } else if (!has_mdb) {
            mdb_no_sdb_since_ms = -1;
            snprintf(st.meta_state, sizeof(st.meta_state), "waiting_distributeddata_meta");
        } else {
            mdb_no_sdb_since_ms = -1;
            struct guard_meta_eval ev;
            memset(&ev, 0, sizeof(ev));
            int msrc = dij_sql_ro_snap_at(&vt, opts.data_root, opts.dry_run,
                                          mdb.dir_fd, mdb.db_name, "oobe_meta_snap",
                                          guard_meta_eval_cb, &ev, &st.symlinks_rejected);
            if (dij_is_perm_err(msrc)) {
                st.access_denied++;
                err_rc = msrc;
                snprintf(st.meta_state, sizeof(st.meta_state), "access_denied_meta");
                done = 1;
            } else if (msrc < 0) {
                st.snap_error++;
                err_rc = msrc;
                snprintf(st.meta_state, sizeof(st.meta_state), "snap_error_meta");
                done = 1;
            } else if (!ev.has_schema) {
                snprintf(st.meta_state, sizeof(st.meta_state), "waiting_meta_schema");
            } else if (ev.meta_ok) {
                snprintf(st.meta_state, sizeof(st.meta_state), "%s",
                         (st.restarts_sent > 0) ? "healed" : "healthy");
                done = 1;
            } else if (opts.watch_sec > 0 && st.oobe_done_in_db == 1 && !synced_any_boot) {
                /* OOBE already provisioned and SceneBoard prefs already synced on a prior boot:
                 * record state without launching a 90s /proc scan or killing settingsdata. */
                snprintf(st.meta_state, sizeof(st.meta_state), "missing_settingsdata_meta");
                done = 1;
            } else if (ev.meta_any >= 1 || st.ticks >= DIJ_GUARD_MIN_TICKS_EMPTY_META ||
                       opts.watch_sec == 0) {
                int krc = guard_try_bounded_restart(&opts, &st, &last_restart_ms,
                                                    &cached_sd_pid, &last_proc_miss_ms);
                if (dij_is_perm_err(krc)) {
                    err_rc = krc;
                    done = 1;
                }
            } else {
                snprintf(st.meta_state, sizeof(st.meta_state), "waiting_meta_warmup");
            }
        }
        if (has_mdb) {
            close(mdb.dir_fd);
        }

        /* Once OOBE is already complete (device_provisioned=1):
         *  - if prefs were already synced on a prior boot (!synced_any_boot), exit immediately
         *    (1 tick, 0 /proc scans) instead of spinning for 90s;
         *  - if prefs were JUST synced on this boot (synced_any_boot), allow bounded warmup
         *    ticks when meta DB is still empty/initializing, then exit as soon as healthy/healed
         *    or 1 bounded settingsdata restart has been issued. */
        if (opts.watch_sec > 0 && st.oobe_done_in_db == 1 &&
            (!synced_any_boot || st.restarts_sent >= 1 || opts.max_restarts <= 0)) {
            done = 1;
        }
        /* Also exit once restart budget is exhausted and one post-cooldown recheck elapsed */
        if (!done && opts.watch_sec > 0 && opts.max_restarts > 0 &&
            st.restarts_sent >= opts.max_restarts && last_restart_ms >= 0) {
            int64_t now_chk = (int64_t)dij_monotonic_ms();
            int64_t cd_ms = (int64_t)opts.cooldown_sec * 1000LL;
            if (now_chk >= last_restart_ms && (now_chk - last_restart_ms) >= cd_ms) {
                done = 1;
            }
        }

        if (done || opts.watch_sec == 0 || st.ticks >= max_ticks) {
            break;
        }
        uint64_t now_loop = dij_monotonic_ms();
        if (now_loop >= deadline_ms) {
            break;
        }
        uint64_t rem_ms = deadline_ms - now_loop;
        int slp = (rem_ms < (uint64_t)cur_poll_ms) ? (int)rem_ms : cur_poll_ms;
        if (slp > 0) {
            dij_sleep_ms(slp, stop_flag);
        }
        if (cur_poll_ms < max_poll_ms) {
            int doubled = (cur_poll_ms <= max_poll_ms / 2) ? (cur_poll_ms * 2) : max_poll_ms;
            cur_poll_ms = doubled;
        }
    }

    dij_sql_vtable_close(&vt);
    guard_write_status(&opts, &st);
    if (out_st != NULL) {
        *out_st = st;
    }
    return err_rc;
}

#ifndef DIJUN_OOBE_GUARD_NO_MAIN
static void guard_usage(void)
{
    printf("Usage: dijun_oobe_datashare_guard [OPTIONS]\n"
           "  --heal-boot           Verify/heal distributeddata KvStoreMetaData + sync prefs (default)\n"
           "  --sync-prefs-only     Sync SceneBoard OobePreferences only\n"
           "  --dry-run             Inspect without writing or signaling\n"
           "  --root DIR            Prefix root (sets DATA_ROOT=<DIR>/data)\n"
           "  --data-root DIR       Override /data root (default: /data)\n"
           "  --proc-root DIR       Override /proc root for isolated tests (default: /proc)\n"
           "  --db FILE             Explicit settingsdata.db path\n"
           "  --meta-db FILE        Explicit distributeddata gen_natural_store.db path\n"
           "  --status-file FILE    Override status output path\n"
           "  --watch-sec N         Bounded watch window in seconds (0..300)\n"
           "  --poll-ms N           Poll interval ms (100..30000, default: 2000)\n"
           "  --max-restarts N      Max com.ohos.settingsdata restarts (0..5, default: 2)\n"
           "  --cooldown-sec N      Minimum seconds between restarts (0..60, default: 6)\n"
           "  --no-sdb-heal-sec N   Wait seconds before heal without settingsdata.db (0..300, default: 15)\n"
           "  --no-real-kill        Record restart target PID without issuing kill(SIGTERM)\n"
           "  -h, --help            Show help\n");
}

int main(int argc, char **argv)
{
    (void)umask(0002);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = guard_on_signal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    struct dij_guard_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.poll_ms = 2000;
    opts.max_restarts = 2;
    opts.cooldown_sec = 6;
    opts.no_sdb_heal_sec = 15;
    snprintf(opts.proc_root, sizeof(opts.proc_root), "/proc");
    int cli_data_root = 0;
    int cli_root = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--heal-boot") == 0) {
            opts.sync_prefs_only = 0;
        } else if (strcmp(argv[i], "--sync-prefs-only") == 0) {
            opts.sync_prefs_only = 1;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            opts.dry_run = 1;
        } else if (strcmp(argv[i], "--no-real-kill") == 0) {
            opts.no_real_kill = 1;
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
        } else if (strcmp(argv[i], "--proc-root") == 0 && i + 1 < argc) {
            if (dij_copy_cli_path(opts.proc_root, sizeof(opts.proc_root), argv[++i]) != 0) {
                fprintf(stderr, "ERR: path too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--db") == 0 && i + 1 < argc) {
            if (dij_copy_cli_path(opts.explicit_db, sizeof(opts.explicit_db), argv[++i]) != 0) {
                fprintf(stderr, "ERR: path too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--meta-db") == 0 && i + 1 < argc) {
            if (dij_copy_cli_path(opts.explicit_meta_db, sizeof(opts.explicit_meta_db), argv[++i]) != 0) {
                fprintf(stderr, "ERR: path too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--status-file") == 0 && i + 1 < argc) {
            if (dij_copy_cli_path(opts.status_file, sizeof(opts.status_file), argv[++i]) != 0) {
                fprintf(stderr, "ERR: path too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--watch-sec") == 0 && i + 1 < argc) {
            long v = 0;
            if (dij_parse_uint_range(argv[++i], 0, 300, &v) != 0) {
                fprintf(stderr, "ERR: invalid --watch-sec\n");
                return 2;
            }
            opts.watch_sec = (int)v;
        } else if (strcmp(argv[i], "--poll-ms") == 0 && i + 1 < argc) {
            long v = 0;
            if (dij_parse_uint_range(argv[++i], 100, 30000, &v) != 0) {
                fprintf(stderr, "ERR: invalid --poll-ms\n");
                return 2;
            }
            opts.poll_ms = (int)v;
        } else if (strcmp(argv[i], "--max-restarts") == 0 && i + 1 < argc) {
            long v = 0;
            if (dij_parse_uint_range(argv[++i], 0, 5, &v) != 0) {
                fprintf(stderr, "ERR: invalid --max-restarts\n");
                return 2;
            }
            opts.max_restarts = (int)v;
        } else if (strcmp(argv[i], "--cooldown-sec") == 0 && i + 1 < argc) {
            long v = 0;
            if (dij_parse_uint_range(argv[++i], 0, 60, &v) != 0) {
                fprintf(stderr, "ERR: invalid --cooldown-sec\n");
                return 2;
            }
            opts.cooldown_sec = (int)v;
        } else if (strcmp(argv[i], "--no-sdb-heal-sec") == 0 && i + 1 < argc) {
            long v = 0;
            if (dij_parse_uint_range(argv[++i], 0, 300, &v) != 0) {
                fprintf(stderr, "ERR: invalid --no-sdb-heal-sec\n");
                return 2;
            }
            opts.no_sdb_heal_sec = (int)v;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            guard_usage();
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
        dij_path_has_dotdot(opts.proc_root) || dij_path_has_dotdot(opts.explicit_db) ||
        dij_path_has_dotdot(opts.explicit_meta_db) || dij_path_has_dotdot(opts.status_file)) {
        fprintf(stderr, "ERR: path traversal (..) rejected\n");
        return 2;
    }

    struct dij_guard_stats st;
    memset(&st, 0, sizeof(st));
    int rc = dij_oobe_guard_run(&opts, &st, &g_guard_stop);
    if (rc == -ELOOP && strcmp(st.meta_state, "unknown") == 0) {
        printf("DIJUN_OOBE_GUARD=FAIL_SYMLINK_DATA_ROOT\n");
        return 1;
    }
    if (rc == -ENOENT && st.ticks == 0) {
        printf("DIJUN_OOBE_GUARD=FAIL_NO_SQLITE3\n");
        return 1;
    }
    if (rc == -EACCES || rc == -EPERM) {
        printf("DIJUN_OOBE_GUARD=FAIL_EACCES build=%s mode=%s meta=%s rc=%d oobe_done=%d "
               "prefs_synced=%d prefs_unchanged=%d restarts=%d access_denied=%d ticks=%d "
               "symlinks_rejected=%d\n",
               DIJ_GUARD_BUILD_ID, opts.sync_prefs_only ? "sync-prefs-only" : "heal-boot",
               st.meta_state, rc, st.oobe_done_in_db, st.prefs_synced, st.prefs_unchanged,
               st.restarts_sent, st.access_denied, st.ticks, st.symlinks_rejected);
        return 1;
    }
    if (rc != 0) {
        printf("DIJUN_OOBE_GUARD=FAIL build=%s mode=%s meta=%s rc=%d oobe_done=%d "
               "prefs_synced=%d prefs_unchanged=%d restarts=%d access_denied=%d ticks=%d "
               "symlinks_rejected=%d\n",
               DIJ_GUARD_BUILD_ID, opts.sync_prefs_only ? "sync-prefs-only" : "heal-boot",
               st.meta_state, rc, st.oobe_done_in_db, st.prefs_synced, st.prefs_unchanged,
               st.restarts_sent, st.access_denied, st.ticks, st.symlinks_rejected);
        return 1;
    }
    printf("DIJUN_OOBE_GUARD=PASS build=%s mode=%s meta=%s oobe_done=%d prefs_synced=%d "
           "prefs_unchanged=%d restarts=%d access_denied=%d ticks=%d symlinks_rejected=%d "
           "sidecars_repaired=0 dirs_relabeled=0\n",
           DIJ_GUARD_BUILD_ID, opts.sync_prefs_only ? "sync-prefs-only" : "heal-boot",
           st.meta_state, st.oobe_done_in_db, st.prefs_synced, st.prefs_unchanged,
           st.restarts_sent, st.access_denied, st.ticks, st.symlinks_rejected);
    return 0;
}
#endif
