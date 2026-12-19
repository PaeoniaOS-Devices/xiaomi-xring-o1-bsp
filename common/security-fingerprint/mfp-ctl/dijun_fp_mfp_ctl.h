/* SPDX-License-Identifier: Apache-2.0
 * dijun_fp_mfp_ctl.h - Sidecar OS4 mfp-daemon Launcher & UFS-RO Persist CoW Isolator (W44)
 *
 * Enforces all hard safety & security invariants:
 *   1. 8/8 UFS partitions (including persist) remain 100% read-only (ro,norecovery);
 *      NEVER executes remount rw on host or Sidecar persist partition.
 *   2. Seeds /mnt/vendor/persist/goodix/ -> /data/vendor/goodix_persist_rw without
 *      overwriting any pre-existing template/calibration files (atomic renameat2(RENAME_NOREPLACE) guard),
 *      and bind-mounts ONLY inside Sidecar mount namespace.
 *   3. Enrolls /vendor/bin/hw/mfp-daemon strictly inside /dijun_sidecar cgroup2 (NEVER
 *      /dijun_sidecar_tee), uid=1000, gid=1000, u:r:dijun_sidecar_fp:s0.
 *   4. Injects verified fingerprint properties via Sidecar property_service protocol
 *      (DIJUN_PROP_MSG_SETPROP2 = 0x00020001u) with atomic prop_area fallback.
 *   5. ZERO fchmod(), ZERO abort(), ZERO emutls, ZERO forbidden block/char device access.
 */
#ifndef DIJUN_FP_MFP_CTL_H
#define DIJUN_FP_MFP_CTL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_FP_MFP_CTL_VERSION       "postw48-fp-mfp-ctl-20261128"
#define DIJUN_FP_MODE_CONF_PATH        "/data/vendor/dijun/fp_mode.conf"
#define DIJUN_FP_PROP_MSG_SETPROP2     0x00020001u
#define DIJUN_FP_COW_MAX_TOTAL_BYTES   (32u * 1024u * 1024u)
#define DIJUN_FP_COW_MAX_FILE_BYTES    (16u * 1024u * 1024u)
#define DIJUN_FP_COW_MAX_DEPTH         8

struct dijun_fp_prop_kv {
    const char *name;
    const char *value;
};

struct dijun_fp_cow_stats {
    uint32_t copied_files;
    uint32_t skipped_existing;
    uint32_t created_dirs;
    uint64_t copied_bytes;
};

struct dijun_fp_ufs_ro_report {
    uint32_t host_rw_violations;
    uint32_t sidecar_ro_count;
    uint32_t sidecar_norecovery_count;
    bool     persist_goodix_cow_bound;
};

/* Pure unit-testable functions (host ASan+UBSan+LSan & TSan verified): */
void dijun_fp_get_mfp_props(bool minimal_mode,
                            const struct dijun_fp_prop_kv **out_list,
                            size_t *out_cnt);

int dijun_fp_format_setprop2_pkt(const char *name,
                                 const char *val,
                                 uint8_t *buf,
                                 size_t cap,
                                 size_t *out_len);

int dijun_fp_seed_persist_cow(const char *ro_src_dir,
                              const char *rw_dst_dir,
                              struct dijun_fp_cow_stats *out_stats);

bool dijun_fp_verify_non_tee_cgroup(const char *proc_cgroup_text);

int dijun_fp_eval_ufs_ro_mounts(const char *host_mounts_text,
                                const char *sidecar_mounts_text,
                                struct dijun_fp_ufs_ro_report *out_rep);

int dijun_fp_seed_mode_conf(const char *conf_path);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_FP_MFP_CTL_H */
