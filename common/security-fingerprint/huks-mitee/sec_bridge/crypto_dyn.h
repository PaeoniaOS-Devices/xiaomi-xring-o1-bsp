/* SPDX-License-Identifier: Apache-2.0
 * crypto_dyn.h — Hardware-backed KeyMint V3 Crypto Engine for dijun Sidecar
 */
#ifndef DIJUN_CRYPTO_DYN_H
#define DIJUN_CRYPTO_DYN_H

#include "dijun_sec_fp_proto.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int  dijun_crypto_global_init(const char *state_dir, bool require_hw_tee);
void dijun_crypto_global_cleanup(void);

bool dijun_crypto_require_hw_tee(void);
bool dijun_crypto_hw_is_ready(void);
bool dijun_crypto_hw_is_ready_nonblock(void);

uint32_t dijun_km_reap_client_sessions(int client_fd);
uint32_t dijun_km_active_session_count(void);

int dijun_crypto_rand_bytes(uint8_t *out, size_t len);
int dijun_crypto_hmac_sha256(const uint8_t *key, size_t key_len,
                             const uint8_t *msg, size_t msg_len,
                             uint8_t out_mac[32]);

int dijun_crypto_hw_seal_blob(const uint8_t *aad, uint32_t aad_len,
                              const uint8_t *plain, uint32_t plain_len,
                              uint8_t nonce12[12],
                              uint8_t *out_ct, uint32_t out_cap, uint32_t *out_ct_len);
int dijun_crypto_hw_seal_blob_nonblock(const uint8_t *aad, uint32_t aad_len,
                                       const uint8_t *plain, uint32_t plain_len,
                                       uint8_t nonce12[12],
                                       uint8_t *out_ct, uint32_t out_cap, uint32_t *out_ct_len);

int dijun_crypto_hw_unseal_blob(const uint8_t *aad, uint32_t aad_len,
                                const uint8_t nonce12[12],
                                const uint8_t *ct, uint32_t ct_len,
                                uint8_t *out_plain, uint32_t out_cap, uint32_t *out_plain_len);
int dijun_crypto_hw_unseal_blob_nonblock(const uint8_t *aad, uint32_t aad_len,
                                         const uint8_t nonce12[12],
                                         const uint8_t *ct, uint32_t ct_len,
                                         uint8_t *out_plain, uint32_t out_cap, uint32_t *out_plain_len);

/* Read-only legacy HMAC verifier for SA 931 DJBS v1 -> DJBW v2 migration (never creates seed) */
int dijun_crypto_legacy_seal_mac(const uint8_t *msg, size_t msg_len, uint8_t out_mac[32]);
int dijun_crypto_legacy_seal_mac_nonblock(const uint8_t *msg, size_t msg_len, uint8_t out_mac[32]);

/* Read-only UserAuth 140B "DJTK" HMAC-SHA256 key path & deterministic clock hook (for tests) */
void dijun_crypto_set_userauth_hmac_key_path(const char *path);
typedef uint64_t (*dijun_clock_ms_fn)(void);
void dijun_crypto_set_clock_ms_fn(dijun_clock_ms_fn fn);

void dijun_sec_diag_log_event(const char *subsys,
                              const char *op_name,
                              int32_t status,
                              uint32_t arg0,
                              uint32_t arg1,
                              uint32_t arg2,
                              uint32_t arg3,
                              const char *detail);

void dijun_sec_diag_log_event_ex(const char *subsys,
                                 const char *op_name,
                                 int32_t status,
                                 uint32_t arg0,
                                 uint32_t arg1,
                                 uint32_t arg2,
                                 uint32_t arg3,
                                 const char *detail,
                                 bool sync_disk,
                                 bool bypass_err_cap);

enum dijun_km_inflight_stage {
    DIJUN_KM_STAGE_NONE            = 0u,
    DIJUN_KM_STAGE_DISPATCH        = 1u,
    DIJUN_KM_STAGE_HW_WAIT         = 2u,
    DIJUN_KM_STAGE_HW_WRAP_GEN     = 3u,
    DIJUN_KM_STAGE_HW_WRAP_UPG     = 4u,
    DIJUN_KM_STAGE_HW_SEAL_BEGIN   = 5u,
    DIJUN_KM_STAGE_HW_SEAL_AAD     = 6u,
    DIJUN_KM_STAGE_HW_SEAL_FINISH  = 7u,
    DIJUN_KM_STAGE_HW_UNSEAL_BEGIN = 8u,
    DIJUN_KM_STAGE_HW_UNSEAL_AAD   = 9u,
    DIJUN_KM_STAGE_HW_UNSEAL_UPD   = 10u,
    DIJUN_KM_STAGE_HW_UNSEAL_FIN   = 11u,
    DIJUN_KM_STAGE_ASYM_GEN        = 12u,
    DIJUN_KM_STAGE_SIGN_BEGIN      = 13u,
    DIJUN_KM_STAGE_SIGN_UPDATE     = 14u,
    DIJUN_KM_STAGE_SIGN_FINISH     = 15u,
    DIJUN_KM_STAGE_DEC_BEGIN       = 16u,
    DIJUN_KM_STAGE_DEC_FINISH      = 17u,
    DIJUN_KM_STAGE_DELETE_KEY      = 18u,
    DIJUN_KM_STAGE_UPGRADE_KEY     = 19u,
};

struct dijun_km_inflight_snap {
    bool     active;
    uint32_t seq;
    uint32_t uid;
    uint32_t op;
    uint32_t alg;
    uint32_t stage;
    uint64_t start_mono_ms;
};

bool dijun_km_get_inflight_snapshot(struct dijun_km_inflight_snap *out);

int32_t dijun_km_dispatch(int client_fd,
                          uint32_t peer_uid,
                          uint16_t opcode,
                          const uint8_t *req_payload,
                          uint32_t req_len,
                          uint8_t *resp_payload,
                          uint32_t resp_cap,
                          uint32_t *out_resp_len);

#ifdef DIJUN_HOST_TEST_BUILD
typedef int (*dijun_fsync_dir_hook_fn)(const char *path, int real_rc, int real_errno);
typedef int (*dijun_rename_hook_fn)(const char *oldpath, const char *newpath);
typedef void (*dijun_hw_wait_sleep_fn)(unsigned ms);
void dijun_crypto_test_set_fsync_dir_hook(dijun_fsync_dir_hook_fn fn);
void dijun_crypto_test_set_rename_hook(dijun_rename_hook_fn fn);
void dijun_crypto_test_set_hw_wait_hooks(unsigned max_wait_ms, dijun_hw_wait_sleep_fn sleep_fn);
void dijun_crypto_test_reset_hw_wait_hooks(void);
void dijun_crypto_test_set_aes192_ecb_ctr_enabled(bool enable_ecb, bool enable_ctr);
void dijun_crypto_test_set_p224_enabled(bool enable_p224);
int  dijun_crypto_test_write_create_new_atomic_0600(const char *path, const uint8_t *data, size_t len);
#endif

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CRYPTO_DYN_H */
