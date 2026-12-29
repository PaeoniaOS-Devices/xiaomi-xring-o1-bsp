/* SPDX-License-Identifier: Apache-2.0
 * dijun_bt_finder_internal.h - Internal declarations shared between core.c and ipc.c
 */
#ifndef DIJUN_BT_FINDER_INTERNAL_H
#define DIJUN_BT_FINDER_INTERNAL_H

#include "dijun_bt_finder_beacon.h"

#include <pthread.h>

typedef struct {
    const char *buf;
    size_t      len;
    size_t      pos;
} btf_json_r_t;

struct dijun_btf_ctx {
    pthread_mutex_t             lock;
    dijun_btf_state_t           state;
    dijun_btf_policy_t          policy;
    dijun_btf_slot_t            slots[DIJUN_BTF_MAX_SLOTS];
    uint32_t                    staged_slot_count;
    uint32_t                    committed_slot_count;
    uint64_t                    commit_seq;
    uint64_t                    revoke_seq;
    uint64_t                    hwm_mono_ms;
    uint64_t                    armed_at_mono_ms;
    uint64_t                    expires_at_mono_ms;
    uint8_t                     has_hwm;
    uint8_t                     clock_rollback_detected;
    uint8_t                     persist_frp_blocked_cnt;
    uint8_t                     allow_same_uid;
    uint8_t                     has_extra_allowed_uid;
    uid_t                       extra_allowed_uid;
    int32_t                     last_error;
    dijun_btf_audit_entry_t     audit[DIJUN_BTF_AUDIT_CAP];
    uint32_t                    audit_head;
    uint32_t                    audit_count;
    const dijun_btf_hci_ops_t   *hci_ops;
    const dijun_btf_stpbt_ops_t *stpbt_ops;
    const dijun_btf_clock_ops_t *clock_ops;
    dijun_btf_log_fn             log_fn;
    void                        *log_ctx;
#if defined(DIJUN_BTF_TEST_HOOKS) && !defined(__OHOS__)
    const dijun_btf_peer_auth_ops_t *peer_auth_ops;
#endif
    char                        sock_path[DIJUN_BTF_MAX_PATH_BYTES];
    char                        stpbt_dev_path[DIJUN_BTF_MAX_PATH_BYTES];
    int                         listen_fd;
    int                         stop_pipe[2];
    int                         stop_pipe_wr;
    int                         stop_inflight;
    int                         sock_bound_by_us;
    int                         stop_requested;
    int                         idle_timeout_ms;
};

typedef struct {
    uint8_t  has_enabled;
    uint8_t  enabled;
    uint8_t  has_rot;
    uint32_t rot;
    uint8_t  has_tx;
    int32_t  tx_dbm;
    uint8_t  has_adv;
    uint32_t adv_ms;
    uint8_t  has_max_armed;
    uint32_t max_armed;
} btf_cfg_patch_t;

/* core.c internal helpers */
void btf_j_init(btf_json_r_t *r, const char *buf, size_t len);
void btf_j_skip_ws(btf_json_r_t *r);
int  btf_j_consume(btf_json_r_t *r, char ch);
int  btf_j_read_str(btf_json_r_t *r, char *out, size_t cap, size_t *out_len);
int  btf_j_read_bool(btf_json_r_t *r, uint8_t *out);
int  btf_j_read_u64(btf_json_r_t *r, uint64_t *out);
int  btf_j_read_i32(btf_json_r_t *r, int32_t *out);
int  btf_hex_to_bytes(const char *hex, size_t hex_len, uint8_t *out, size_t out_cap, size_t *out_len);
int  btf_parse_slots_array(btf_json_r_t *r,
                           dijun_btf_slot_t *slots_out,
                           size_t max_slots,
                           size_t *count_out);
int  btf_validate_path_lexical(const char *path);
int  btf_split_parent_base(const char *path,
                           char *parent_out,
                           size_t parent_cap,
                           char *base_out,
                           size_t base_cap);
int  btf_open_dir_nofollow(const char *dir_path, int *dirfd_out);
int  btf_configure_patch(dijun_btf_ctx_t *ctx,
                         const btf_cfg_patch_t *patch,
                         uint32_t caller_uid,
                         uint8_t *enabled_out,
                         uint32_t *rot_out);
void btf_log_locked(dijun_btf_ctx_t *ctx, const char *event, uint32_t uid, int32_t rc);
void btf_wipe_slots_locked(dijun_btf_ctx_t *ctx);
int  btf_sample_clock_locked(dijun_btf_ctx_t *ctx, uint32_t uid, uint64_t *out_ms);
int  btf_is_uid_allowed_locked(const dijun_btf_ctx_t *ctx, uid_t uid);

#endif /* DIJUN_BT_FINDER_INTERNAL_H */
