/* SPDX-License-Identifier: Apache-2.0
 * gm_sm4.h - Pure C11 zero-dependency SM4 (GB/T 32907-2016) block cipher
 * with ECB, CBC (constant-time PKCS#7), CTR, OFB, CFB128, and GCM (RFC 8998),
 * supporting both one-shot and streaming Init/Update/Finish contexts.
 */
#ifndef DIJUN_GM_SM4_H
#define DIJUN_GM_SM4_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GM_SM4_KEY_SIZE   16u
#define GM_SM4_BLOCK_SIZE 16u

enum gm_sm4_mode {
    GM_SM4_MODE_ECB    = 1u,
    GM_SM4_MODE_CBC    = 2u,
    GM_SM4_MODE_CTR    = 3u,
    GM_SM4_MODE_OFB    = 4u,
    GM_SM4_MODE_CFB128 = 5u,
    GM_SM4_MODE_GCM    = 32u,
};

struct gm_sm4_key {
    uint32_t rk[32];
};

struct gm_sm4_stream_ctx {
    struct gm_sm4_key ks;
    uint32_t mode;
    bool     encrypt;
    bool     pkcs7_pad;
    uint32_t tag_len;
    /* Block/stream chaining state */
    uint8_t  iv[16];
    uint8_t  buf[16];
    size_t   buf_len;
    uint8_t  ks_buf[16];
    size_t   ks_off;
    /* GCM state */
    uint8_t  ghash_h[16];
    uint8_t  ghash_state[16];
    uint8_t  ghash_buf[16];
    size_t   ghash_buf_len;
    uint8_t  gcm_j0[16];
    uint8_t  gcm_cb[16];
    uint64_t aad_bytes;
    uint64_t ct_bytes;
    bool     aad_done;
};

void gm_sm4_set_key(struct gm_sm4_key *ks, const uint8_t key[GM_SM4_KEY_SIZE]);
void gm_sm4_clear_key(struct gm_sm4_key *ks);
void gm_sm4_encrypt_block(const struct gm_sm4_key *ks,
                          const uint8_t in[GM_SM4_BLOCK_SIZE],
                          uint8_t out[GM_SM4_BLOCK_SIZE]);
void gm_sm4_decrypt_block(const struct gm_sm4_key *ks,
                          const uint8_t in[GM_SM4_BLOCK_SIZE],
                          uint8_t out[GM_SM4_BLOCK_SIZE]);

/* Streaming API (zero heap allocation inside context). Returns 0 on success.
 * On GCM auth failure, gm_sm4_stream_finish returns -2. */
int gm_sm4_stream_init(struct gm_sm4_stream_ctx *ctx,
                       uint32_t mode,
                       bool encrypt,
                       bool pkcs7_pad,
                       const uint8_t key[GM_SM4_KEY_SIZE],
                       const uint8_t *iv, size_t iv_len,
                       const uint8_t *aad, size_t aad_len,
                       uint32_t tag_len);

size_t gm_sm4_stream_expected_update_out(const struct gm_sm4_stream_ctx *ctx, size_t in_len);

int gm_sm4_stream_update(struct gm_sm4_stream_ctx *ctx,
                         const uint8_t *in, size_t in_len,
                         uint8_t *out, size_t out_cap, size_t *out_len);

/* For GCM encrypt: writes tag_len (12..16) bytes to tag_io.
 * For GCM decrypt: verifies tag_io[0..tag_len) in constant time (returns -2 on mismatch).
 * For non-GCM modes: tag_io may be NULL and tag_len 0. */
int gm_sm4_stream_finish(struct gm_sm4_stream_ctx *ctx,
                         uint8_t *out, size_t out_cap, size_t *out_len,
                         uint8_t *tag_io, uint32_t tag_len);

void gm_sm4_stream_clear(struct gm_sm4_stream_ctx *ctx);

/* One-shot helpers. Return 0 on success, -2 on GCM tag mismatch, -1 on other errors. */
int gm_sm4_ecb_crypt(bool encrypt, const uint8_t key[GM_SM4_KEY_SIZE], bool pkcs7_pad,
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_cap, size_t *out_len);

int gm_sm4_cbc_crypt(bool encrypt, const uint8_t key[GM_SM4_KEY_SIZE],
                     const uint8_t iv[GM_SM4_BLOCK_SIZE], bool pkcs7_pad,
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_cap, size_t *out_len);

int gm_sm4_ctr_crypt(const uint8_t key[GM_SM4_KEY_SIZE],
                     const uint8_t iv[GM_SM4_BLOCK_SIZE],
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_cap, size_t *out_len);

int gm_sm4_ofb_crypt(const uint8_t key[GM_SM4_KEY_SIZE],
                     const uint8_t iv[GM_SM4_BLOCK_SIZE],
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_cap, size_t *out_len);

int gm_sm4_cfb128_crypt(bool encrypt, const uint8_t key[GM_SM4_KEY_SIZE],
                        const uint8_t iv[GM_SM4_BLOCK_SIZE],
                        const uint8_t *in, size_t in_len,
                        uint8_t *out, size_t out_cap, size_t *out_len);

int gm_sm4_gcm_encrypt(const uint8_t key[GM_SM4_KEY_SIZE],
                       const uint8_t *iv, size_t iv_len,
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t pt_len,
                       uint8_t *ct, size_t ct_cap,
                       uint8_t *tag, uint32_t tag_len);

int gm_sm4_gcm_decrypt(const uint8_t key[GM_SM4_KEY_SIZE],
                       const uint8_t *iv, size_t iv_len,
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t ct_len,
                       const uint8_t *tag, uint32_t tag_len,
                       uint8_t *pt, size_t pt_cap);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_GM_SM4_H */
