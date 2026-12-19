/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_oobe_prefs_sync.c - Pure native C11 post-fs-data SceneBoard
 * OobePreferences_OobeManager atomic synchronizer (runs under least-privilege
 * u:r:dijun_oobe_prefs:s0 with RO appdat and RW sceneboard_hap_data_file).
 *
 * Zero /system/bin/sh, zero /system/bin/sqlite3, zero /system/bin/cp,
 * zero chmod/fchmod/lsetxattr/abort/syscall/bcmp.
 */
#include "dijun_oobe_common.h"

#define DIJ_PREFS_BUILD_ID "r8r9-lane-a-native-c-oobe-prefs-sync-20261218"

struct dij_prefs_opts {
    int dry_run;
    char root_pfx[DIJ_SH_PATH_CAP];
    char data_root[DIJ_SH_PATH_CAP];
    char explicit_db[DIJ_SH_PATH_CAP];
    char status_file[DIJ_SH_PATH_CAP];
};

struct dij_prefs_stats {
    int oobe_done_in_db;
    int prefs_synced;
    int prefs_unchanged;
    int symlinks_rejected;
    int access_denied;
    int snap_error;
};

static void dij_prefs_write_status(const struct dij_prefs_opts *opts,
                                   const struct dij_prefs_stats *st,
                                   int *sym_cnt)
{
    if (opts->dry_run || opts->status_file[0] == '\0') {
        return;
    }
    char bname[DIJ_SH_NAME_CAP];
    int sym_hit = 0;
    int pfd = dij_open_parent_of_path(opts->data_root, opts->status_file,
                                      1, 0755, bname, sizeof(bname), &sym_hit);
    if (sym_hit && sym_cnt != NULL) {
        (*sym_cnt)++;
    }
    if (pfd < 0) {
        return;
    }
    char buf[512];
    int n = snprintf(buf, sizeof(buf),
                     "mode=sync-prefs-only\n"
                     "meta_state=%s\n"
                     "oobe_done_in_db=%d\n"
                     "prefs_synced=%d\n"
                     "prefs_unchanged=%d\n"
                     "restarts_sent=0\n"
                     "access_denied=%d\n"
                     "symlinks_rejected=%d\n"
                     "sidecars_repaired=0\n"
                     "dirs_relabeled=0\n",
                     (st->access_denied > 0) ? "access_denied" :
                     ((st->snap_error > 0) ? "snap_error" : "skipped_sync_only"),
                     st->oobe_done_in_db, st->prefs_synced,
                     st->prefs_unchanged, st->access_denied, st->symlinks_rejected);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        int wsym = 0;
        (void)dij_atomic_write_file_at(pfd, bname, buf, (size_t)n, 0644, 0U, 0U, 0, &wsym);
        if (wsym && sym_cnt != NULL) {
            (*sym_cnt)++;
        }
    }
    close(pfd);
}

static int dij_oobe_prefs_sync_run(const struct dij_prefs_opts *in_opts,
                                   struct dij_prefs_stats *out_st)
{
    struct dij_prefs_opts opts = *in_opts;
    struct dij_prefs_stats st;
    memset(&st, 0, sizeof(st));

    if (opts.data_root[0] == '\0') {
        if (opts.root_pfx[0] != '\0') {
            snprintf(opts.data_root, sizeof(opts.data_root), "%s/data", opts.root_pfx);
        } else {
            snprintf(opts.data_root, sizeof(opts.data_root), "/data");
        }
    }
    char norm_dr[DIJ_SH_PATH_CAP];
    if (dij_normalize_dir_path(opts.data_root, norm_dr, sizeof(norm_dr)) != 0) {
        return -EINVAL;
    }
    snprintf(opts.data_root, sizeof(opts.data_root), "%s", norm_dr);
    if (opts.status_file[0] == '\0') {
        snprintf(opts.status_file, sizeof(opts.status_file),
                 "%s/vendor/dijun/oobe_prefs_sync.status", opts.data_root);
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

    int err_rc = 0;
    struct dij_oobe_sdb_loc sdb;
    int sdb_rc = dij_oobe_find_settingsdata_db(opts.data_root, opts.explicit_db,
                                               &sdb, &st.symlinks_rejected);
    if (dij_is_perm_err(sdb_rc)) {
        st.access_denied++;
        err_rc = sdb_rc;
    } else if (sdb_rc > 0) {
        int done_rc = dij_oobe_check_done_in_sdb(&vt, opts.data_root, opts.dry_run,
                                                 &sdb, &st.symlinks_rejected);
        if (dij_is_perm_err(done_rc)) {
            st.access_denied++;
            err_rc = done_rc;
        } else if (done_rc < 0) {
            st.snap_error++;
            err_rc = done_rc;
        } else if (done_rc > 0) {
            st.oobe_done_in_db = 1;
            int prc = dij_oobe_sync_all_sceneboard_prefs(opts.data_root, opts.dry_run,
                                                         &st.prefs_synced, &st.prefs_unchanged,
                                                         &st.symlinks_rejected);
            if (dij_is_perm_err(prc)) {
                st.access_denied++;
                err_rc = prc;
            }
        }
        close(sdb.dir_fd);
    }

    dij_sql_vtable_close(&vt);
    dij_prefs_write_status(&opts, &st, &st.symlinks_rejected);
    if (out_st != NULL) {
        *out_st = st;
    }
    return err_rc;
}

#ifndef DIJUN_OOBE_PREFS_NO_MAIN
static void prefs_usage(void)
{
    printf("Usage: dijun_oobe_prefs_sync [OPTIONS]\n"
           "  --sync-prefs-only     Sync SceneBoard OobePreferences when settingsdata confirms OOBE done\n"
           "  --dry-run             Inspect without writing\n"
           "  --root DIR            Prefix root (sets DATA_ROOT=<DIR>/data)\n"
           "  --data-root DIR       Override /data root (default: /data)\n"
           "  --db FILE             Explicit settingsdata.db path\n"
           "  --status-file FILE    Override status output path\n"
           "  -h, --help            Show help\n");
}

int main(int argc, char **argv)
{
    (void)umask(0002);
    struct dij_prefs_opts opts;
    memset(&opts, 0, sizeof(opts));
    int cli_data_root = 0;
    int cli_root = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--sync-prefs-only") == 0) {
            /* Default mode */
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            opts.dry_run = 1;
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
        } else if (strcmp(argv[i], "--status-file") == 0 && i + 1 < argc) {
            if (dij_copy_cli_path(opts.status_file, sizeof(opts.status_file), argv[++i]) != 0) {
                fprintf(stderr, "ERR: path too long\n");
                return 2;
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            prefs_usage();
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
        dij_path_has_dotdot(opts.explicit_db) || dij_path_has_dotdot(opts.status_file)) {
        fprintf(stderr, "ERR: path traversal (..) rejected\n");
        return 2;
    }

    struct dij_prefs_stats st;
    memset(&st, 0, sizeof(st));
    int rc = dij_oobe_prefs_sync_run(&opts, &st);
    if (rc == -ELOOP && st.snap_error == 0) {
        printf("DIJUN_OOBE_PREFS_SYNC=FAIL_SYMLINK_DATA_ROOT\n");
        return 1;
    }
    if (rc == -ENOENT && st.snap_error == 0) {
        printf("DIJUN_OOBE_PREFS_SYNC=FAIL_NO_SQLITE3\n");
        return 1;
    }
    if (rc == -EACCES || rc == -EPERM) {
        printf("DIJUN_OOBE_PREFS_SYNC=FAIL_EACCES build=%s mode=sync-prefs-only rc=%d "
               "oobe_done=%d prefs_synced=%d prefs_unchanged=%d access_denied=%d symlinks_rejected=%d\n",
               DIJ_PREFS_BUILD_ID, rc, st.oobe_done_in_db, st.prefs_synced,
               st.prefs_unchanged, st.access_denied, st.symlinks_rejected);
        return 1;
    }
    if (rc != 0) {
        printf("DIJUN_OOBE_PREFS_SYNC=FAIL build=%s mode=sync-prefs-only rc=%d "
               "oobe_done=%d prefs_synced=%d prefs_unchanged=%d access_denied=%d symlinks_rejected=%d\n",
               DIJ_PREFS_BUILD_ID, rc, st.oobe_done_in_db, st.prefs_synced,
               st.prefs_unchanged, st.access_denied, st.symlinks_rejected);
        return 1;
    }
    printf("DIJUN_OOBE_PREFS_SYNC=PASS build=%s mode=sync-prefs-only oobe_done=%d "
           "prefs_synced=%d prefs_unchanged=%d access_denied=%d symlinks_rejected=%d\n",
           DIJ_PREFS_BUILD_ID, st.oobe_done_in_db, st.prefs_synced,
           st.prefs_unchanged, st.access_denied, st.symlinks_rejected);
    return 0;
}
#endif
