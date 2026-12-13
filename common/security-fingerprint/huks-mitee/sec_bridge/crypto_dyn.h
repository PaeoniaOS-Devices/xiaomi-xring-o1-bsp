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

int dijun_crypto_hw_unseal_blob(const uint8_t *aad, uint32_t aad_len,
                                const uint8_t nonce12[12],
                                const uint8_t *ct, uint32_t ct_len,
                                uint8_t *out_plain, uint32_t out_cap, uint32_t *out_plain_len);

/* Read-only legacy HMAC verifier for SA 931 DJBS v1 -> DJBW v2 migration (never creates seed) */
int dijun_crypto_legacy_seal_mac(const uint8_t *msg, size_t msg_len, uint8_t out_mac[32]);

void dijun_sec_diag_log_event(const char *subsys,
                              const char *op_name,
                              int32_t status,
                              uint32_t arg0,
                              uint32_t arg1,
                              uint32_t arg2,
                              uint32_t arg3,
                              const char *detail);

int32_t dijun_km_dispatch(int client_fd,
                          uint32_t peer_uid,
                          uint16_t opcode,
                          const uint8_t *req_payload,
                          uint32_t req_len,
                          uint8_t *resp_payload,
                          uint32_t resp_cap,
                          uint32_t *out_resp_len);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_CRYPTO_DYN_H */
