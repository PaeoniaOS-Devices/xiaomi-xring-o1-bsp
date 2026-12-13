/* SPDX-License-Identifier: Apache-2.0
 * euicc_crypto.h - Self-contained FIPS 180-4 SHA-256, GSMA SGP.22 hashCc & RFC 4648 Base64
 * ZERO external crypto linkage, ZERO abort(), ZERO fchmod(), ZERO emutls.
 */
#ifndef DIJUN_EUICC_CRYPTO_H
#define DIJUN_EUICC_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct euicc_sha256_ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buf_len;
};

void euicc_sha256_init(struct euicc_sha256_ctx *ctx);
void euicc_sha256_update(struct euicc_sha256_ctx *ctx, const uint8_t *data, size_t len);
void euicc_sha256_final(struct euicc_sha256_ctx *ctx, uint8_t out[32]);
void euicc_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* GSMA SGP.22 Section 5.7.16 Confirmation Code Double-SHA256:
 *   hashCc = SHA-256(SHA-256(UTF8(confirmationCode)) || transactionIdBytes)
 * If transaction_id_hex is hex string, it is decoded to bytes; otherwise UTF-8 bytes are used.
 */
int euicc_sgp22_hash_cc(const char *confirmation_code, const char *transaction_id_hex, uint8_t out[32]);

/* RFC 4648 Standard Base64 */
int euicc_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len);
int euicc_b64_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_EUICC_CRYPTO_H */
