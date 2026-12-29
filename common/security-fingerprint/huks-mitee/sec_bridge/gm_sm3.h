/* SPDX-License-Identifier: Apache-2.0
 * gm_sm3.h - Pure C11 zero-dependency SM3 (GB/T 32905-2016), HMAC-SM3,
 * HKDF-SM3, PBKDF2-SM3, KDF_SM3 (GB/T 32918.4 / GM/T 0009), and GMKDF.
 */
#ifndef DIJUN_GM_SM3_H
#define DIJUN_GM_SM3_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GM_SM3_DIGEST_SIZE 32u
#define GM_SM3_BLOCK_SIZE  64u

struct gm_sm3_ctx {
    uint32_t state[8];
    uint64_t total_bytes;
    uint8_t  buf[GM_SM3_BLOCK_SIZE];
    size_t   buf_len;
};

void gm_secure_zero(void *ptr, size_t len);
int  gm_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);

void gm_sm3_init(struct gm_sm3_ctx *ctx);
void gm_sm3_update(struct gm_sm3_ctx *ctx, const uint8_t *data, size_t len);
void gm_sm3_final(struct gm_sm3_ctx *ctx, uint8_t out[GM_SM3_DIGEST_SIZE]);
void gm_sm3(const uint8_t *data, size_t len, uint8_t out[GM_SM3_DIGEST_SIZE]);

/* RFC 2104 HMAC-SM3. Returns 0 on success, negative on error. */
int gm_hmac_sm3(const uint8_t *key, size_t key_len,
                const uint8_t *msg, size_t msg_len,
                uint8_t out[GM_SM3_DIGEST_SIZE]);

/* RFC 5869 HKDF-SM3 (1 <= okm_len <= 255 * 32). Returns 0 on success. */
int gm_hkdf_sm3(const uint8_t *ikm, size_t ikm_len,
                const uint8_t *salt, size_t salt_len,
                const uint8_t *info, size_t info_len,
                uint8_t *okm, size_t okm_len);

/* RFC 2898 / 8018 PBKDF2-HMAC-SM3 (iterations >= 1, out_len >= 1). Returns 0 on success. */
int gm_pbkdf2_sm3(const uint8_t *pwd, size_t pwd_len,
                  const uint8_t *salt, size_t salt_len,
                  uint32_t iterations,
                  uint8_t *out, size_t out_len);

/* GB/T 32918.4 / GM/T 0009 KDF_SM3: Ha_i = SM3(z || extra || be32(ct)), ct = 1, 2, ... */
int gm_kdf_sm3(const uint8_t *z, size_t z_len,
               const uint8_t *extra, size_t extra_len,
               uint8_t *out, size_t out_len);

/* OpenHarmony HKS_ALG_GMKDF (53): SM3 counter KDF over (key || info || be32(ct)). */
int gm_gmkdf(const uint8_t *key, size_t key_len,
             const uint8_t *info, size_t info_len,
             uint8_t *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_GM_SM3_H */
