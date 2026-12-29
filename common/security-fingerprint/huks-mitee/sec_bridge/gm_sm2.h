/* SPDX-License-Identifier: Apache-2.0
 * gm_sm2.h - Pure C11 zero-dependency SM2 (GB/T 32918.1/.2/.4/.5 & GM/T 0009)
 * 256-bit prime curve sm2p256v1 (OID 1.2.156.10197.1.301): constant-time
 * Montgomery arithmetic, complete projective addition, ZA, Sign/Verify (raw & DER),
 * Encrypt/Decrypt (C1||C3||C2 & ASN.1 DER), and HksKeyMaterial/SPKI/PKCS#8 codecs.
 */
#ifndef DIJUN_GM_SM2_H
#define DIJUN_GM_SM2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GM_SM2_KEY_BYTES         32u
#define GM_SM2_PUB_UNCOMP_BYTES  65u /* 0x04 || X(32) || Y(32) */
#define GM_SM2_PUB_XY_BYTES      64u /* X(32) || Y(32) */
#define GM_SM2_SIG_RAW_BYTES     64u /* r(32) || s(32) */
#define GM_SM2_SIG_DER_MAX_BYTES 72u
#define GM_SM2_SPKI_DER_BYTES    91u
#define GM_SM2_DEFAULT_ID        "1234567812345678"
#define GM_SM2_DEFAULT_ID_LEN    16u

/* CSPRNG callback: must return 0 on success and fill out[0..len). */
typedef int (*gm_rand_fn)(uint8_t *out, size_t len, void *ctx);

/* Point & scalar validation */
bool gm_sm2_priv_is_valid(const uint8_t priv[GM_SM2_KEY_BYTES]);
bool gm_sm2_point_is_on_curve(const uint8_t x[GM_SM2_KEY_BYTES],
                              const uint8_t y[GM_SM2_KEY_BYTES]);

/* Public key derivation P = d * G and keypair generation */
int gm_sm2_pub_from_priv(const uint8_t priv[GM_SM2_KEY_BYTES],
                         uint8_t pub_x[GM_SM2_KEY_BYTES],
                         uint8_t pub_y[GM_SM2_KEY_BYTES]);

int gm_sm2_keygen(gm_rand_fn rand_cb, void *rand_ctx,
                  uint8_t priv[GM_SM2_KEY_BYTES],
                  uint8_t pub_x[GM_SM2_KEY_BYTES],
                  uint8_t pub_y[GM_SM2_KEY_BYTES]);

/* ZA = SM3(ENTLA || ID || a || b || Gx || Gy || Px || Py).
 * Passing id == NULL && id_len == 0 uses GM_SM2_DEFAULT_ID ("1234567812345678"). */
int gm_sm2_compute_za(const uint8_t *id, size_t id_len,
                      const uint8_t pub_x[GM_SM2_KEY_BYTES],
                      const uint8_t pub_y[GM_SM2_KEY_BYTES],
                      uint8_t out_za[32]);

/* e = SM3(ZA || msg) */
int gm_sm2_compute_e(const uint8_t *id, size_t id_len,
                     const uint8_t pub_x[GM_SM2_KEY_BYTES],
                     const uint8_t pub_y[GM_SM2_KEY_BYTES],
                     const uint8_t *msg, size_t msg_len,
                     uint8_t out_e[32]);

/* Signature raw 64B (r || s) <-> ASN.1 DER conversion */
int gm_sm2_sig_raw_to_der(const uint8_t raw64[GM_SM2_SIG_RAW_BYTES],
                          uint8_t *der, size_t der_cap, size_t *der_len);
int gm_sm2_sig_der_to_raw(const uint8_t *der, size_t der_len,
                          uint8_t raw64[GM_SM2_SIG_RAW_BYTES]);

/* Sign / Verify over pre-computed 32B digest e (with fixed k or CSPRNG) */
int gm_sm2_sign_digest_with_k(const uint8_t priv[GM_SM2_KEY_BYTES],
                              const uint8_t k[GM_SM2_KEY_BYTES],
                              const uint8_t digest_e[32],
                              uint8_t sig_raw64[GM_SM2_SIG_RAW_BYTES]);

int gm_sm2_sign_digest_raw(const uint8_t priv[GM_SM2_KEY_BYTES],
                           const uint8_t digest_e[32],
                           gm_rand_fn rand_cb, void *rand_ctx,
                           uint8_t sig_raw64[GM_SM2_SIG_RAW_BYTES]);

int gm_sm2_verify_digest_raw(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                             const uint8_t pub_y[GM_SM2_KEY_BYTES],
                             const uint8_t digest_e[32],
                             const uint8_t sig_raw64[GM_SM2_SIG_RAW_BYTES]);

/* Sign / Verify full message with ZA + SM3 (default ID when id == NULL && id_len == 0) */
int gm_sm2_sign_msg_with_k(const uint8_t priv[GM_SM2_KEY_BYTES],
                           const uint8_t pub_x[GM_SM2_KEY_BYTES],
                           const uint8_t pub_y[GM_SM2_KEY_BYTES],
                           const uint8_t *id, size_t id_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t k[GM_SM2_KEY_BYTES],
                           uint8_t sig_raw64[GM_SM2_SIG_RAW_BYTES]);

int gm_sm2_sign_msg_der(const uint8_t priv[GM_SM2_KEY_BYTES],
                        const uint8_t pub_x[GM_SM2_KEY_BYTES],
                        const uint8_t pub_y[GM_SM2_KEY_BYTES],
                        const uint8_t *id, size_t id_len,
                        const uint8_t *msg, size_t msg_len,
                        gm_rand_fn rand_cb, void *rand_ctx,
                        uint8_t *sig_der, size_t sig_cap, size_t *sig_len);

/* Auto-detects ASN.1 DER or 64B raw signature. Returns 0 if valid, -2 if invalid sig. */
int gm_sm2_verify_msg_auto(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                           const uint8_t pub_y[GM_SM2_KEY_BYTES],
                           const uint8_t *id, size_t id_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *sig, size_t sig_len);

int gm_sm2_verify_digest_auto(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                              const uint8_t pub_y[GM_SM2_KEY_BYTES],
                              const uint8_t digest_e[32],
                              const uint8_t *sig, size_t sig_len);

/* Ciphertext format conversion: raw 04||X(32)||Y(32)||C3(32)||C2(n) <-> ASN.1 DER SM2Ciphertext */
int gm_sm2_ct_c1c3c2_to_der(const uint8_t *raw_ct, size_t raw_len,
                            uint8_t *der, size_t der_cap, size_t *der_len);
int gm_sm2_ct_der_to_c1c3c2(const uint8_t *der, size_t der_len,
                            uint8_t *raw_ct, size_t raw_cap, size_t *raw_len);

/* SM2 Public-key Encryption / Private-key Decryption (GB/T 32918.4, C1||C3||C2) */
int gm_sm2_encrypt_c1c3c2_with_k(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                                 const uint8_t pub_y[GM_SM2_KEY_BYTES],
                                 const uint8_t k[GM_SM2_KEY_BYTES],
                                 const uint8_t *plain, size_t plain_len,
                                 uint8_t *out, size_t out_cap, size_t *out_len);

int gm_sm2_encrypt_c1c3c2(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                          const uint8_t pub_y[GM_SM2_KEY_BYTES],
                          gm_rand_fn rand_cb, void *rand_ctx,
                          const uint8_t *plain, size_t plain_len,
                          uint8_t *out, size_t out_cap, size_t *out_len);

int gm_sm2_decrypt_c1c3c2(const uint8_t priv[GM_SM2_KEY_BYTES],
                          const uint8_t *ct, size_t ct_len,
                          uint8_t *plain, size_t plain_cap, size_t *plain_len);

int gm_sm2_encrypt_der(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                       const uint8_t pub_y[GM_SM2_KEY_BYTES],
                       gm_rand_fn rand_cb, void *rand_ctx,
                       const uint8_t *plain, size_t plain_len,
                       uint8_t *out_der, size_t out_cap, size_t *out_len);

int gm_sm2_decrypt_der(const uint8_t priv[GM_SM2_KEY_BYTES],
                       const uint8_t *der_ct, size_t der_len,
                       uint8_t *plain, size_t plain_cap, size_t *plain_len);

/* Auto-detects ASN.1 DER SM2Ciphertext (0x30 ...) or raw C1||C3||C2 (0x04 ...). */
int gm_sm2_decrypt_auto(const uint8_t priv[GM_SM2_KEY_BYTES],
                        const uint8_t *ct, size_t ct_len,
                        uint8_t *plain, size_t plain_cap, size_t *plain_len);

/* Key Material Codecs: HksKeyMaterialEcc (keyAlg=150), SPKI DER, PKCS#8 / SEC1 DER */
int gm_sm2_encode_spki(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                       const uint8_t pub_y[GM_SM2_KEY_BYTES],
                       uint8_t *out, size_t out_cap, size_t *out_len);
int gm_sm2_decode_spki(const uint8_t *der, size_t der_len,
                       uint8_t pub_x[GM_SM2_KEY_BYTES],
                       uint8_t pub_y[GM_SM2_KEY_BYTES]);

int gm_sm2_encode_pkcs8(const uint8_t priv[GM_SM2_KEY_BYTES],
                        const uint8_t pub_x[GM_SM2_KEY_BYTES],
                        const uint8_t pub_y[GM_SM2_KEY_BYTES],
                        uint8_t *out, size_t out_cap, size_t *out_len);
int gm_sm2_decode_pkcs8(const uint8_t *der, size_t der_len,
                        uint8_t priv[GM_SM2_KEY_BYTES],
                        uint8_t pub_x[GM_SM2_KEY_BYTES],
                        uint8_t pub_y[GM_SM2_KEY_BYTES]);

int gm_sm2_encode_hks_pub(const uint8_t pub_x[GM_SM2_KEY_BYTES],
                          const uint8_t pub_y[GM_SM2_KEY_BYTES],
                          uint8_t *out, size_t out_cap, size_t *out_len);

/* Accepts HksKeyMaterialEcc (alg=150), SPKI DER (91B), 65B 04||X||Y, or 64B X||Y. */
int gm_sm2_decode_pub_any(const uint8_t *buf, size_t len,
                          uint8_t pub_x[GM_SM2_KEY_BYTES],
                          uint8_t pub_y[GM_SM2_KEY_BYTES]);

/* Accepts raw 32B private key, HksKeyMaterialEcc (alg=150, zSize>0), or PKCS#8/SEC1 DER.
 * Always validates curve & consistency and populates both priv and (pub_x, pub_y).
 * If require_pair is true and input is HksKeyMaterialEcc, xSize and ySize must be non-zero. */
int gm_sm2_decode_priv_any(const uint8_t *buf, size_t len, bool require_pair,
                           uint8_t priv[GM_SM2_KEY_BYTES],
                           uint8_t pub_x[GM_SM2_KEY_BYTES],
                           uint8_t pub_y[GM_SM2_KEY_BYTES]);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_GM_SM2_H */
