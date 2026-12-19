/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DIJUN_LOC_EL2_SEED_H
#define DIJUN_LOC_EL2_SEED_H

#include <stddef.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_LOC_SEED_GPS_UID 1021U
#define DIJUN_LOC_SEED_GPS_GID 1021U
#define DIJUN_LOC_SEED_WHITELIST_DIR_COUNT 9U

#define DIJUN_LOC_WHITELIST_JSON \
    "{\"ble\":[\"com.yongyou.youpuhos\",\"com.ss.feishu\",\"com.dingtalk.hmos\",\"com.tencent.wework.hmos\"]," \
    "\"startScan\":[\"com.huawei.hmos.location\",\"com.ohos.locationdialog\",\"com.ohos.sceneboard\"," \
    "\"com.ohos.settings\",\"com.huawei.hmsapp.totemweather\",\"com.huawei.hmsapp.compass\"," \
    "\"com.huawei.hmos.maps.app\",\"com.huawei.hmos.browser\"]}"

typedef struct {
    int el1_seeded;
    int el2_seeded;
    int candidates_seen;
    int ro_opens;
    int rw_opens;
    int ro_already_ready;
    int tables_written;
    int checkpoint_ok;
    int checkpoint_busy;
    int busy_retries;
    int sidecar_repaired;
    int sidecar_repair_failed;
    int symlinks_rejected;
    int hardlinks_rejected;
    int drop_priv_ok;
    int drop_priv_failed;
    int conf_written;
    int conf_skipped;
    int conf_failed;
    int last_drop_steps;
    char last_drop_order[96];
    /* Read-only sanitized EL2 diagnostic counters (MOD07 closure B2; zero PII/paths). */
    int el2_dirs_open;
    int el2_cands;
    int el2_name_skipped;
    int el2_drop_fail;
    int el2_postdrop_open_fail;
    int el2_ro_fail;
    int el2_tbl0;
    int el2_last_errno;
} DijunLocSeedStats;

/* Optional syscall hooks for deterministic non-root host unit tests.
 * NULL fields fall back to real POSIX syscalls. */
typedef struct {
    uid_t (*geteuid_fn)(void);
    gid_t (*getegid_fn)(void);
    int (*lstat_fn)(const char *path, struct stat *st);
    int (*lchown_fn)(const char *path, uid_t uid, gid_t gid);
    int (*fchown_fn)(int fd, uid_t uid, gid_t gid);
    int (*setgroups_fn)(size_t size, const gid_t *list);
    int (*setresgid_fn)(gid_t rgid, gid_t egid, gid_t sgid);
    int (*setresuid_fn)(uid_t ruid, uid_t euid, uid_t suid);
    int busy_timeout_ms;   /* 0 => default 3000 ms */
    int retry_base_ms;     /* 0 => default 100 ms (100/200/400 ms backoff) */
    int child_timeout_ms;  /* 0 => default 15000 ms */
    int watch_grace_ms;    /* 0 => default 30000 ms bounded grace when max_wait_sec >= 10 */
} DijunLocSeedOps;

/* Install or clear (ops == NULL) syscall hooks for testing. Thread-safe. */
void dijun_loc_seed_set_ops(const DijunLocSeedOps *ops);

/* Returns 1 iff rel_path matches one of the 9 exact whitelisted settingsdata roots. */
int dijun_loc_seed_is_whitelisted_dir(const char *rel_path);

/* Returns 1 iff filename matches the strict settingsdata *.db whitelist (no backups/temps). */
int dijun_loc_seed_is_whitelisted_db_name(const char *filename);

/* Lightweight zero-dlopen probes limited strictly to the 9 whitelisted settingsdata roots. */
int dijun_loc_el1_has_candidate_db(const char *sysroot);
int dijun_loc_el2_has_candidate_db(const char *sysroot);

/* Extended scan reporting detailed RW/RO/repair/privilege-drop counters. */
int dijun_loc_seed_scan_stats(const char *sysroot, int scan_el1, int scan_el2,
                              DijunLocSeedStats *out_stats);

/* Backward-compatible selective scan API (preserves test_w49g_t1 L871-975 contract). */
int dijun_loc_seed_scan_ex(const char *sysroot, int scan_el1, int scan_el2,
                           int *out_el1_seeded, int *out_el2_seeded);

int dijun_loc_seed_scan_once(const char *sysroot, int *out_el1_seeded, int *out_el2_seeded);

void dijun_loc_write_seed_status(const char *status_file, int el1_cnt, int el2_cnt, int ticks);

void dijun_loc_write_seed_status_ex(const char *status_file, int el1_cnt, int el2_cnt,
                                    int ticks, const DijunLocSeedStats *diag);

int dijun_loc_seed_watch_loop(const char *sysroot, int max_wait_sec, int poll_ms,
                              const char *status_file);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_LOC_EL2_SEED_H */
