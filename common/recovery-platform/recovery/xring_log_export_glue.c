/* SPDX-License-Identifier: Apache-2.0
 * xring_log_export_glue.c - Platform UI & ACM/CLI Glue for
 * Pure-Local Auto-Sanitized Fault Bundle Export on XRING O1 (dijun).
 */
#define _GNU_SOURCE
#include "xring_log_export_glue.h"
#include "rec_i18n.h"
#include "rec_log_export.h"
#include "xring_platform.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define XRING_FAULT_USERDATA_BLK  "/dev/block/by-name/userdata"
#define XRING_FAULT_DATA_MNT      "/data"
#define XRING_FAULT_MIRROR_DIR    "/data/media/0/Download"
#define XRING_FAULT_REC_LOG       "/tmp/recovery.log"

static const char *argv0_basename(const char *p) {
    if (!p) return "";
    const char *sl = strrchr(p, '/');
    return sl ? (sl + 1U) : p;
}

static int is_mountpoint_in_proc_mounts(const char *target) {
    if (!target || !target[0]) return 0;
    FILE *fp = fopen("/proc/mounts", "re");
    if (!fp) return 0;
    char line[1024];
    int found = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *sp1 = strchr(line, ' ');
        if (!sp1) continue;
        char *mnt = sp1 + 1;
        char *sp2 = strchr(mnt, ' ');
        if (!sp2) continue;
        *sp2 = '\0';
        if (strcmp(mnt, target) == 0) {
            found = 1;
            break;
        }
    }
    fclose(fp);
    return found;
}

static int try_mount_data_ro_transient(void) {
    /* Never stack a duplicate mount if /data is already mounted */
    if (is_mountpoint_in_proc_mounts(XRING_FAULT_DATA_MNT)) return 0;
    if (access(XRING_FAULT_USERDATA_BLK, R_OK) != 0) return 0;
    (void)mkdir(XRING_FAULT_DATA_MNT, 0755);
    unsigned long flags = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOATIME;
    if (mount(XRING_FAULT_USERDATA_BLK, XRING_FAULT_DATA_MNT, "f2fs", flags, "noload") == 0 ||
        mount(XRING_FAULT_USERDATA_BLK, XRING_FAULT_DATA_MNT, "f2fs", flags, "") == 0 ||
        mount(XRING_FAULT_USERDATA_BLK, XRING_FAULT_DATA_MNT, "hmfs", flags, "") == 0 ||
        mount(XRING_FAULT_USERDATA_BLK, XRING_FAULT_DATA_MNT, "ext4", flags, "noload") == 0) {
        return 1;
    }
    return 0;
}

static void unmount_data_transient(void) {
    if (umount2(XRING_FAULT_DATA_MNT, 0) != 0) {
        (void)umount2(XRING_FAULT_DATA_MNT, MNT_DETACH);
    }
}

static int parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || !s[0] || !out) return -1;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') return -1;
    *out = (uint64_t)v;
    return 0;
}

static int run_sanitize_stdio_helper(void) {
    size_t cap = 65536U;
    size_t len = 0U;
    char *buf = (char *)malloc(cap);
    if (!buf) return 1;
    for (;;) {
        if (len + 4096U > cap) {
            if (cap >= 32U * 1024U * 1024U) {
                free(buf);
                return 1;
            }
            size_t ncap = cap * 2U;
            char *nb = (char *)realloc(buf, ncap);
            if (!nb) {
                free(buf);
                return 1;
            }
            buf = nb;
            cap = ncap;
        }
        ssize_t r = read(STDIN_FILENO, buf + len, cap - len);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            return 1;
        }
        if (r == 0) break;
        len += (size_t)r;
    }

    rec_sanitize_stats_t st;
    memset(&st, 0, sizeof(st));
    char *out = NULL;
    size_t out_len = 0U;
    int rc = rec_log_sanitize_buffer(buf, len, &out, &out_len, &st);
    free(buf);
    if (rc != 0) return 1;

    size_t off = 0U;
    while (off < out_len) {
        ssize_t w = write(STDOUT_FILENO, out + off, out_len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            free(out);
            return 1;
        }
        off += (size_t)w;
    }
    free(out);

    char sum[1536];
    if (rec_log_format_sanitize_summary(&st, sum, sizeof(sum)) > 0) {
        fprintf(stderr, "%s", sum);
    }
    return 0;
}

int xring_parse_and_run_fault_export_cli(int argc, char **argv, int *out_handled) {
    if (out_handled) *out_handled = 0;
    if (argc < 1 || !argv || !argv[0]) return 0;

    const char *base = argv0_basename(argv[0]);
    int is_applet = (strcmp(base, "export-fault-bundle") == 0);
    int start_idx = 1;

    if (!is_applet) {
        if (argc < 2) return 0;
        if (strcmp(argv[1], "--sanitize-stdio") == 0) {
            if (out_handled) *out_handled = 1;
            return run_sanitize_stdio_helper();
        }
        if (strcmp(argv[1], "--export-fault-bundle") != 0) {
            return 0;
        }
        start_idx = 2;
    }

    if (out_handled) *out_handled = 1;

    rec_log_export_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.data_mounted = -1; /* auto-probe /proc/mounts */
    cfg.mirror_copy_dir = XRING_FAULT_MIRROR_DIR;

    char default_out[256] = {0};
    int want_b64 = 0;
    int try_mnt_ro = 0;

    for (int i = start_idx; i < argc; ++i) {
        const char *a = argv[i];
        if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            printf("Usage: export-fault-bundle [--out <path.tar.gz>] [--mirror-dir <dir> | --no-mirror]\n"
                   "       [--pstore <dir>] [--tmp-dir <dir>] [--recovery-log <path>] [--data-root <dir>]\n"
                   "       [--data-mounted 0|1|auto] [--try-mount-data-ro] [--dmesg-file <path>]\n"
                   "       [--no-live-klog] [--max-file-bytes <n>] [--max-total-bytes <n>]\n"
                   "       [--deterministic] [--base64]\n");
            return 0;
        } else if (strcmp(a, "--out") == 0 && i + 1 < argc) {
            cfg.out_tar_gz_path = argv[++i];
        } else if (strcmp(a, "--mirror-dir") == 0 && i + 1 < argc) {
            cfg.mirror_copy_dir = argv[++i];
        } else if (strcmp(a, "--no-mirror") == 0) {
            cfg.mirror_copy_dir = NULL;
        } else if (strcmp(a, "--pstore") == 0 && i + 1 < argc) {
            cfg.pstore_dir = argv[++i];
        } else if (strcmp(a, "--tmp-dir") == 0 && i + 1 < argc) {
            cfg.tmp_log_dir = argv[++i];
        } else if (strcmp(a, "--recovery-log") == 0 && i + 1 < argc) {
            cfg.recovery_log_path = argv[++i];
        } else if (strcmp(a, "--data-root") == 0 && i + 1 < argc) {
            cfg.data_root = argv[++i];
        } else if (strcmp(a, "--data-mounted") == 0 && i + 1 < argc) {
            const char *v = argv[++i];
            if (strcmp(v, "0") == 0) cfg.data_mounted = 0;
            else if (strcmp(v, "1") == 0) cfg.data_mounted = 1;
            else if (strcmp(v, "auto") == 0) cfg.data_mounted = -1;
            else {
                fprintf(stderr, "invalid --data-mounted value: %s\n", v);
                printf("DIJUN_FAULT_EXPORT_STATUS=ERROR\nDIJUN_FAULT_EXPORT_DONE rc=2\n");
                return 2;
            }
        } else if (strcmp(a, "--try-mount-data-ro") == 0) {
            try_mnt_ro = 1;
        } else if (strcmp(a, "--dmesg-file") == 0 && i + 1 < argc) {
            cfg.dmesg_override_path = argv[++i];
        } else if (strcmp(a, "--no-live-klog") == 0) {
            cfg.disable_live_klog = 1;
        } else if (strcmp(a, "--max-file-bytes") == 0 && i + 1 < argc) {
            if (parse_u64_strict(argv[++i], &cfg.max_file_bytes) != 0) {
                printf("DIJUN_FAULT_EXPORT_STATUS=ERROR\nDIJUN_FAULT_EXPORT_DONE rc=2\n");
                return 2;
            }
        } else if (strcmp(a, "--max-total-bytes") == 0 && i + 1 < argc) {
            if (parse_u64_strict(argv[++i], &cfg.max_total_bytes) != 0) {
                printf("DIJUN_FAULT_EXPORT_STATUS=ERROR\nDIJUN_FAULT_EXPORT_DONE rc=2\n");
                return 2;
            }
        } else if (strcmp(a, "--deterministic") == 0) {
            cfg.deterministic = 1;
            cfg.mtime_epoch = 0U;
        } else if (strcmp(a, "--base64") == 0) {
            want_b64 = 1;
        } else {
            fprintf(stderr, "unknown option: %s\n", a);
            printf("DIJUN_FAULT_EXPORT_STATUS=ERROR\nDIJUN_FAULT_EXPORT_DONE rc=2\n");
            return 2;
        }
    }

    if (!cfg.out_tar_gz_path) {
        char fname[96];
        uint64_t now_s = cfg.deterministic ? 0ULL : (uint64_t)(time(NULL) > 0 ? time(NULL) : 0);
        (void)rec_log_export_make_filename(now_s, fname, sizeof(fname));
        snprintf(default_out, sizeof(default_out), "/tmp/%s", fname);
        cfg.out_tar_gz_path = default_out;
    }

    int did_ro_mnt = 0;
    if (try_mnt_ro && (!cfg.data_root || strcmp(cfg.data_root, XRING_FAULT_DATA_MNT) == 0)) {
        did_ro_mnt = try_mount_data_ro_transient();
        if (did_ro_mnt) {
            cfg.data_mounted = 1;
            cfg.mirror_copy_dir = NULL; /* never mirror into transient RO mount */
        }
    }

    char status_txt[256];
    snprintf(status_txt, sizeof(status_txt),
             "trigger=cli_or_acm\npid=%d\ntransient_ro_mount=%d\n",
             (int)getpid(), did_ro_mnt);
    cfg.status_summary = status_txt;

    rec_log_export_result_t res;
    int rc = rec_log_export_fault_bundle(&cfg, &res);

    if (did_ro_mnt) {
        unmount_data_transient();
    }

    if (rc != 0) {
        printf("DIJUN_FAULT_EXPORT_STATUS=FAIL\n"
               "DIJUN_FAULT_EXPORT_ERRNO=%d\n"
               "DIJUN_FAULT_EXPORT_DONE rc=1\n", -rc);
        fflush(stdout);
        return 1;
    }

    printf("DIJUN_FAULT_EXPORT_STATUS=OK\n"
           "DIJUN_FAULT_EXPORT_PATH=%s\n"
           "DIJUN_FAULT_EXPORT_BYTES=%llu\n"
           "DIJUN_FAULT_EXPORT_SHA256=%s\n"
           "DIJUN_FAULT_EXPORT_FILES=%u\n"
           "DIJUN_FAULT_EXPORT_SKIPPED=%u\n"
           "DIJUN_FAULT_EXPORT_TRUNCATED=%u\n"
           "DIJUN_FAULT_EXPORT_SYMLINKS_BLOCKED=%u\n"
           "DIJUN_FAULT_EXPORT_REDACTED=%llu\n"
           "DIJUN_FAULT_EXPORT_DATA_STATE=%s\n"
           "DIJUN_FAULT_EXPORT_MIRROR=%s\n",
           res.out_path,
           (unsigned long long)res.archive_bytes,
           res.out_sha256_hex,
           res.files_collected,
           res.files_skipped,
           res.files_truncated,
           res.symlinks_blocked,
           (unsigned long long)res.sanitize.total,
           rec_log_data_state_str(res.data_state),
           res.mirror_copied ? res.mirror_path : "NONE");
    fflush(stdout);

    if (want_b64) {
        printf("===DIJUN_FAULT_BUNDLE_B64_BEGIN===\n");
        fflush(stdout);
        int brc = rec_log_export_write_base64_fd(res.out_path, STDOUT_FILENO);
        if (brc != 0) {
            printf("===DIJUN_FAULT_BUNDLE_B64_ERROR rc=%d===\n"
                   "DIJUN_FAULT_EXPORT_DONE rc=1\n", -brc);
            fflush(stdout);
            return 1;
        }
        printf("===DIJUN_FAULT_BUNDLE_B64_END sha256=%s bytes=%llu===\n",
               res.out_sha256_hex, (unsigned long long)res.archive_bytes);
    }

    printf("DIJUN_FAULT_EXPORT_DONE rc=0\n");
    fflush(stdout);
    return 0;
}

typedef struct {
    rec_ui_ctx_t *ui;
    int *wdt_fd;
} ui_exp_prog_ctx_t;

static rec_str_id_t stage_to_str_id(rec_log_export_stage_t st) {
    switch (st) {
        case REC_LOG_STAGE_PSTORE: return REC_STR_FAULT_EXP_CRASH;
        case REC_LOG_STAGE_DMESG:  return REC_STR_FAULT_EXP_KERNEL;
        case REC_LOG_STAGE_RECLOG: return REC_STR_FAULT_EXP_RECLOG;
        case REC_LOG_STAGE_DATA:   return REC_STR_FAULT_EXP_DATA;
        case REC_LOG_STAGE_PACK:   return REC_STR_FAULT_EXP_PACK;
        case REC_LOG_STAGE_MIRROR: return REC_STR_FAULT_EXP_MIRROR;
        case REC_LOG_STAGE_PREP:
        case REC_LOG_STAGE_DONE:
        default:                   return REC_STR_FAULT_EXP_PREP;
    }
}

static void ui_fault_export_progress_cb(uint32_t pct,
                                        rec_log_export_stage_t st,
                                        void *user_ctx) {
    ui_exp_prog_ctx_t *p = (ui_exp_prog_ctx_t *)user_ctx;
    if (!p || !p->ui) return;
    if (p->wdt_fd) {
        xring_pet_watchdog(p->wdt_fd, "/dev");
    }
    if (st == REC_LOG_STAGE_DONE) return;
    const char *msg = rec_tr(p->ui->lang, stage_to_str_id(st));
    rec_ui_update_task_progress(p->ui, 1, 0, pct, msg, msg);
    rec_ui_tick(p->ui, 8U);
}

int xring_ui_run_fault_bundle_export_ex(rec_ui_ctx_t *ui,
                                        int *wdt_fd,
                                        int data_already_mounted,
                                        const char *running_slot,
                                        const char *next_boot_slot,
                                        const char *rec_version,
                                        const char *pstore_dir,
                                        const char *tmp_log_dir,
                                        const char *rec_log_path,
                                        const char *data_root,
                                        const char *out_dir,
                                        const char *mirror_dir,
                                        const char *dmesg_override,
                                        int disable_live_klog,
                                        char *out_log_line,
                                        size_t log_cap) {
    if (!ui) return -1;
    rec_lang_t lang = ui->lang;
    ui->task_log_text[0] = '\0';
    rec_ui_update_task_progress(ui, 1, 0, 2U,
                                rec_tr(lang, REC_STR_FAULT_EXP_PREP),
                                rec_tr(lang, REC_STR_FAULT_EXP_TITLE));
    rec_ui_show_view(ui, REC_VIEW_TASK_PROGRESS);
    rec_ui_tick(ui, 16U);

    const char *eff_data_root = (data_root && data_root[0]) ? data_root : XRING_FAULT_DATA_MNT;
    const char *eff_out_dir   = (out_dir && out_dir[0]) ? out_dir : "/tmp";
    int is_default_data = (strcmp(eff_data_root, XRING_FAULT_DATA_MNT) == 0);

    int did_ro_mnt = 0;
    int eff_data_mounted = data_already_mounted ? 1 : (is_default_data ? -1 : 0);
    if (!data_already_mounted && is_default_data) {
        did_ro_mnt = try_mount_data_ro_transient();
        if (did_ro_mnt) eff_data_mounted = 1;
    }

    char fname[96], out_path[384], summary[384];
    time_t now_t = time(NULL);
    (void)rec_log_export_make_filename(now_t > 0 ? (uint64_t)now_t : 0ULL, fname, sizeof(fname));
    snprintf(out_path, sizeof(out_path), "%s/%s", eff_out_dir, fname);
    snprintf(summary, sizeof(summary),
             "trigger=ui\nrecovery_version=%s\nrunning_slot=%s\nnext_boot_slot=%s\n"
             "data_already_mounted=%d\ntransient_ro_mount=%d\nbattery_pct=%d\n",
             rec_version ? rec_version : "unknown",
             running_slot && running_slot[0] ? running_slot : "?",
             next_boot_slot && next_boot_slot[0] ? next_boot_slot : "?",
             data_already_mounted ? 1 : 0,
             did_ro_mnt,
             ui->telemetry.battery_valid ? ui->telemetry.battery_pct : -1);

    ui_exp_prog_ctx_t pctx = { ui, wdt_fd };
    rec_log_export_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.pstore_dir = (pstore_dir && pstore_dir[0]) ? pstore_dir : "/sys/fs/pstore";
    cfg.tmp_log_dir = (tmp_log_dir && tmp_log_dir[0]) ? tmp_log_dir : "/tmp";
    cfg.recovery_log_path = (rec_log_path && rec_log_path[0]) ? rec_log_path : XRING_FAULT_REC_LOG;
    cfg.data_root = eff_data_root;
    cfg.data_mounted = eff_data_mounted;
    cfg.dmesg_override_path = dmesg_override;
    cfg.disable_live_klog = disable_live_klog;
    cfg.status_summary = summary;
    cfg.out_tar_gz_path = out_path;
    /* Only mirror into Download when already mounted RW & unencrypted */
    cfg.mirror_copy_dir = (!did_ro_mnt && data_already_mounted && mirror_dir && mirror_dir[0] &&
                           access(mirror_dir, W_OK) == 0)
                              ? mirror_dir
                              : NULL;
    cfg.progress_cb = ui_fault_export_progress_cb;
    cfg.progress_ctx = &pctx;

    rec_log_export_result_t res;
    int rc = rec_log_export_fault_bundle(&cfg, &res);

    if (did_ro_mnt) {
        unmount_data_transient();
    }
    if (wdt_fd) {
        xring_pet_watchdog(wdt_fd, "/dev");
    }

    char banner[224] = {0};
    if (rc == 0) {
        rec_str_id_t dsid = (res.data_state == REC_LOG_DATA_READABLE)
                                ? REC_STR_FAULT_DATA_OK
                                : (res.data_state == REC_LOG_DATA_PARTIAL_LOCKED
                                       ? REC_STR_FAULT_DATA_PARTIAL
                                       : REC_STR_FAULT_DATA_LOCKED);
        const char *mir_str = res.mirror_copied
                                  ? res.mirror_path
                                  : rec_tr(lang, REC_STR_FAULT_MIRROR_NONE);
        uint64_t kib = (res.archive_bytes + 1023ULL) / 1024ULL;
        snprintf(banner, sizeof(banner),
                 rec_tr(lang, REC_STR_FAULT_EXP_DONE_FMT),
                 res.files_collected,
                 (unsigned long long)res.sanitize.total);

        char detail[1024];
        snprintf(detail, sizeof(detail),
                 rec_tr(lang, REC_STR_FAULT_EXP_DETAIL_FMT),
                 res.out_path,
                 (unsigned long long)kib,
                 (unsigned long long)res.archive_bytes,
                 res.files_collected,
                 res.files_skipped,
                 res.files_truncated,
                 (unsigned long long)res.sanitize.total,
                 rec_tr(lang, dsid),
                 mir_str);

        char tail_line[256];
        snprintf(tail_line, sizeof(tail_line), "SHA-256: %.24s...", res.out_sha256_hex);
        rec_ui_update_task_progress(ui, 0, 0, 100U, banner, detail);
        rec_ui_update_task_progress(ui, 0, 0, 100U, banner, tail_line);
        rec_ui_set_status(ui, banner);
        if (out_log_line && log_cap > 0U) {
            snprintf(out_log_line, log_cap,
                     "export_fault_bundle ok path=%s bytes=%llu files=%u skipped=%u redacted=%llu data=%s mirror=%s",
                     res.out_path,
                     (unsigned long long)res.archive_bytes,
                     res.files_collected,
                     res.files_skipped,
                     (unsigned long long)res.sanitize.total,
                     rec_log_data_state_str(res.data_state),
                     res.mirror_copied ? res.mirror_path : "NONE");
        }
    } else {
        snprintf(banner, sizeof(banner), "%s", rec_tr(lang, REC_STR_FAULT_EXP_FAIL));
        rec_ui_update_task_progress(ui, 0, 1, ui->task_pct, banner, banner);
        rec_ui_set_status(ui, banner);
        if (out_log_line && log_cap > 0U) {
            snprintf(out_log_line, log_cap, "export_fault_bundle failed path=%s rc=%d", out_path, rc);
        }
    }
    rec_ui_tick(ui, 16U);
    return rc;
}

int xring_ui_run_fault_bundle_export(rec_ui_ctx_t *ui,
                                     int *wdt_fd,
                                     int data_already_mounted,
                                     const char *running_slot,
                                     const char *next_boot_slot,
                                     const char *rec_version,
                                     char *out_log_line,
                                     size_t log_cap) {
    return xring_ui_run_fault_bundle_export_ex(
        ui, wdt_fd, data_already_mounted, running_slot, next_boot_slot, rec_version,
        "/sys/fs/pstore", "/tmp", XRING_FAULT_REC_LOG, XRING_FAULT_DATA_MNT,
        "/tmp", XRING_FAULT_MIRROR_DIR, NULL, 0, out_log_line, log_cap);
}
