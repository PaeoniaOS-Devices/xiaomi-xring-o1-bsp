/* SPDX-License-Identifier: Apache-2.0
 * hks_unwrap_suite.h - OpenHarmony 7.0 standard ImportWrappedKey (HuksAlgSuite 1..4)
 * unaligned little-endian [u32 len][bytes[len]] TLV parser and unwrap dispatcher.
 */
#ifndef DIJUN_HKS_UNWRAP_SUITE_H
#define DIJUN_HKS_UNWRAP_SUITE_H

#include "dijun_sec_fp_proto.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct hks_unwrap_ops {
    /* Key agreement callback for Suite 1 (X25519) and Suite 2 (ECDH). */
    int (*agree_key)(uint32_t agree_alg,
                     const uint8_t *wrap_priv, uint32_t wrap_priv_len,
                     const uint8_t *peer_pub, uint32_t peer_pub_len,
                     uint8_t *out_shared, uint32_t out_cap, uint32_t *out_len);

    /* AES-GCM decrypt callback with detached tag (12..16 B) and nonce (>= 12 B). */
    int (*aes_gcm_decrypt)(const uint8_t *key, uint32_t key_len,
                           const uint8_t *nonce, uint32_t nonce_len,
                           const uint8_t *aad, uint32_t aad_len,
                           const uint8_t *tag, uint32_t tag_len,
                           const uint8_t *ct, uint32_t ct_len,
                           uint8_t *pt, uint32_t pt_cap, uint32_t *pt_len);
};

/* Execute standard OHOS HuksAlgSuite unwrap (Suites 1, 2, 3, 4).
 * Suites 5, 255, and all unknown suite IDs strictly Fail-Closed with HKS_ERROR_NOT_SUPPORTED (-4).
 * All intermediate key material is wiped with gm_secure_zero on every exit path. */
int hks_unwrap_suite_execute(uint32_t suite,
                             uint32_t wrap_key_alg,
                             const uint8_t *wrap_priv, uint32_t wrap_priv_len,
                             const uint8_t *wrapped_data, uint32_t wrapped_len,
                             const struct hks_unwrap_ops *ops,
                             uint8_t *out_key_mat, uint32_t out_cap, uint32_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_HKS_UNWRAP_SUITE_H */
