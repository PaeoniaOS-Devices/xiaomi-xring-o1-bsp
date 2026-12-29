/* SPDX-License-Identifier: Apache-2.0
 * gm_sm4.c - Pure C11 zero-dependency SM4 (GB/T 32907-2016) + ECB/CBC/CTR/OFB/CFB128/GCM.
 * Constant-time PKCS#7 unpadding and cache-timing-free bitwise GF(2^128) GHASH.
 */
#include "gm_sm4.h"
#include "gm_sm3.h"

#include <string.h>

static const uint8_t SM4_SBOX[256] = {
    0xd6u, 0x90u, 0xe9u, 0xfeu, 0xccu, 0xe1u, 0x3du, 0xb7u,
    0x16u, 0xb6u, 0x14u, 0xc2u, 0x28u, 0xfbu, 0x2cu, 0x05u,
    0x2bu, 0x67u, 0x9au, 0x76u, 0x2au, 0xbeu, 0x04u, 0xc3u,
    0xaau, 0x44u, 0x13u, 0x26u, 0x49u, 0x86u, 0x06u, 0x99u,
    0x9cu, 0x42u, 0x50u, 0xf4u, 0x91u, 0xefu, 0x98u, 0x7au,
    0x33u, 0x54u, 0x0bu, 0x43u, 0xedu, 0xcfu, 0xacu, 0x62u,
    0xe4u, 0xb3u, 0x1cu, 0xa9u, 0xc9u, 0x08u, 0xe8u, 0x95u,
    0x80u, 0xdfu, 0x94u, 0xfau, 0x75u, 0x8fu, 0x3fu, 0xa6u,
    0x47u, 0x07u, 0xa7u, 0xfcu, 0xf3u, 0x73u, 0x17u, 0xbau,
    0x83u, 0x59u, 0x3cu, 0x19u, 0xe6u, 0x85u, 0x4fu, 0xa8u,
    0x68u, 0x6bu, 0x81u, 0xb2u, 0x71u, 0x64u, 0xdau, 0x8bu,
    0xf8u, 0xebu, 0x0fu, 0x4bu, 0x70u, 0x56u, 0x9du, 0x35u,
    0x1eu, 0x24u, 0x0eu, 0x5eu, 0x63u, 0x58u, 0xd1u, 0xa2u,
    0x25u, 0x22u, 0x7cu, 0x3bu, 0x01u, 0x21u, 0x78u, 0x87u,
    0xd4u, 0x00u, 0x46u, 0x57u, 0x9fu, 0xd3u, 0x27u, 0x52u,
    0x4cu, 0x36u, 0x02u, 0xe7u, 0xa0u, 0xc4u, 0xc8u, 0x9eu,
    0xeau, 0xbfu, 0x8au, 0xd2u, 0x40u, 0xc7u, 0x38u, 0xb5u,
    0xa3u, 0xf7u, 0xf2u, 0xceu, 0xf9u, 0x61u, 0x15u, 0xa1u,
    0xe0u, 0xaeu, 0x5du, 0xa4u, 0x9bu, 0x34u, 0x1au, 0x55u,
    0xadu, 0x93u, 0x32u, 0x30u, 0xf5u, 0x8cu, 0xb1u, 0xe3u,
    0x1du, 0xf6u, 0xe2u, 0x2eu, 0x82u, 0x66u, 0xcau, 0x60u,
    0xc0u, 0x29u, 0x23u, 0xabu, 0x0du, 0x53u, 0x4eu, 0x6fu,
    0xd5u, 0xdbu, 0x37u, 0x45u, 0xdeu, 0xfdu, 0x8eu, 0x2fu,
    0x03u, 0xffu, 0x6au, 0x72u, 0x6du, 0x6cu, 0x5bu, 0x51u,
    0x8du, 0x1bu, 0xafu, 0x92u, 0xbbu, 0xddu, 0xbcu, 0x7fu,
    0x11u, 0xd9u, 0x5cu, 0x41u, 0x1fu, 0x10u, 0x5au, 0xd8u,
    0x0au, 0xc1u, 0x31u, 0x88u, 0xa5u, 0xcdu, 0x7bu, 0xbdu,
    0x2du, 0x74u, 0xd0u, 0x12u, 0xb8u, 0xe5u, 0xb4u, 0xb0u,
    0x89u, 0x69u, 0x97u, 0x4au, 0x0cu, 0x96u, 0x77u, 0x7eu,
    0x65u, 0xb9u, 0xf1u, 0x09u, 0xc5u, 0x6eu, 0xc6u, 0x84u,
    0x18u, 0xf0u, 0x7du, 0xecu, 0x3au, 0xdcu, 0x4du, 0x20u,
    0x79u, 0xeeu, 0x5fu, 0x3eu, 0xd7u, 0xcbu, 0x39u, 0x48u
};

static const uint32_t SM4_FK[4] = {
    0xa3b1bac6u, 0x56aa3350u, 0x677d9197u, 0xb27022dcu
};

static const uint32_t SM4_CK[32] = {
    0x00070e15u, 0x1c232a31u, 0x383f464du, 0x545b6269u,
    0x70777e85u, 0x8c939aa1u, 0xa8afb6bdu, 0xc4cbd2d9u,
    0xe0e7eef5u, 0xfc030a11u, 0x181f262du, 0x343b4249u,
    0x50575e65u, 0x6c737a81u, 0x888f969du, 0xa4abb2b9u,
    0xc0c7ced5u, 0xdce3eaf1u, 0xf8ff060du, 0x141b2229u,
    0x30373e45u, 0x4c535a61u, 0x686f767du, 0x848b9299u,
    0xa0a7aeb5u, 0xbcc3cad1u, 0xd8dfe6edu, 0xf4fb0209u,
    0x10171e25u, 0x2c333a41u, 0x484f565du, 0x646b7279u
};

static inline uint32_t sm4_rotl32(uint32_t x, uint32_t n)
{
    return (x << n) | (x >> (32u - n));
}

static inline uint32_t sm4_load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void sm4_store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline uint64_t sm4_load_be64(const uint8_t *p)
{
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |
           ((uint64_t)p[7]);
}

static inline void sm4_store_be64(uint8_t *p, uint64_t v)
{
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)(v);
}

static inline uint32_t sm4_tau(uint32_t a)
{
    return ((uint32_t)SM4_SBOX[(a >> 24) & 0xffu] << 24) |
           ((uint32_t)SM4_SBOX[(a >> 16) & 0xffu] << 16) |
           ((uint32_t)SM4_SBOX[(a >> 8)  & 0xffu] << 8)  |
           ((uint32_t)SM4_SBOX[a & 0xffu]);
}

static inline uint32_t sm4_t(uint32_t x)
{
    uint32_t b = sm4_tau(x);
    return b ^ sm4_rotl32(b, 2u) ^ sm4_rotl32(b, 10u) ^ sm4_rotl32(b, 18u) ^ sm4_rotl32(b, 24u);
}

static inline uint32_t sm4_t_prime(uint32_t x)
{
    uint32_t b = sm4_tau(x);
    return b ^ sm4_rotl32(b, 13u) ^ sm4_rotl32(b, 23u);
}

void gm_sm4_set_key(struct gm_sm4_key *ks, const uint8_t key[GM_SM4_KEY_SIZE])
{
    if (!ks || !key) {
        return;
    }
    uint32_t k0 = sm4_load_be32(key + 0u)  ^ SM4_FK[0];
    uint32_t k1 = sm4_load_be32(key + 4u)  ^ SM4_FK[1];
    uint32_t k2 = sm4_load_be32(key + 8u)  ^ SM4_FK[2];
    uint32_t k3 = sm4_load_be32(key + 12u) ^ SM4_FK[3];

    for (uint32_t i = 0u; i < 32u; ++i) {
        uint32_t rk = k0 ^ sm4_t_prime(k1 ^ k2 ^ k3 ^ SM4_CK[i]);
        ks->rk[i] = rk;
        k0 = k1;
        k1 = k2;
        k2 = k3;
        k3 = rk;
    }
    k0 = k1 = k2 = k3 = 0u;
    (void)k0; (void)k1; (void)k2; (void)k3;
}

void gm_sm4_clear_key(struct gm_sm4_key *ks)
{
    if (ks) {
        gm_secure_zero(ks, sizeof(*ks));
    }
}

static void sm4_crypt_block_dir(const struct gm_sm4_key *ks, bool encrypt,
                                const uint8_t in[GM_SM4_BLOCK_SIZE],
                                uint8_t out[GM_SM4_BLOCK_SIZE])
{
    uint32_t x0 = sm4_load_be32(in + 0u);
    uint32_t x1 = sm4_load_be32(in + 4u);
    uint32_t x2 = sm4_load_be32(in + 8u);
    uint32_t x3 = sm4_load_be32(in + 12u);

    for (uint32_t i = 0u; i < 32u; ++i) {
        uint32_t rki = encrypt ? ks->rk[i] : ks->rk[31u - i];
        uint32_t x4 = x0 ^ sm4_t(x1 ^ x2 ^ x3 ^ rki);
        x0 = x1;
        x1 = x2;
        x2 = x3;
        x3 = x4;
    }

    sm4_store_be32(out + 0u,  x3);
    sm4_store_be32(out + 4u,  x2);
    sm4_store_be32(out + 8u,  x1);
    sm4_store_be32(out + 12u, x0);
}

void gm_sm4_encrypt_block(const struct gm_sm4_key *ks,
                          const uint8_t in[GM_SM4_BLOCK_SIZE],
                          uint8_t out[GM_SM4_BLOCK_SIZE])
{
    if (!ks || !in || !out) {
        return;
    }
    sm4_crypt_block_dir(ks, true, in, out);
}

void gm_sm4_decrypt_block(const struct gm_sm4_key *ks,
                          const uint8_t in[GM_SM4_BLOCK_SIZE],
                          uint8_t out[GM_SM4_BLOCK_SIZE])
{
    if (!ks || !in || !out) {
        return;
    }
    sm4_crypt_block_dir(ks, false, in, out);
}

/* Constant-time PKCS#7 unpadding check on a 16-byte final block. */
static int sm4_pkcs7_unpad_ct(const uint8_t block[16], size_t *out_plain_len)
{
    uint32_t pad = (uint32_t)block[15];
    uint32_t lt1 = (pad - 1u) >> 31;    /* 1 if pad == 0 */
    uint32_t gt16 = (16u - pad) >> 31;  /* 1 if pad > 16 */
    uint32_t bad = lt1 | gt16;
    uint32_t start = 16u - (pad & 31u);

    for (uint32_t i = 0u; i < 16u; ++i) {
        uint32_t before = (i - start) >> 31; /* 1 if i < start */
        uint32_t in_pad_mask = (before ^ 1u) * 0xffu;
        bad |= ((uint32_t)block[i] ^ pad) & in_pad_mask;
    }
    if (bad != 0u) {
        return -1;
    }
    *out_plain_len = (size_t)(16u - pad);
    return 0;
}

static void ctr128_inc_be(uint8_t ctr[16])
{
    for (int i = 15; i >= 0; --i) {
        ctr[i] = (uint8_t)(ctr[i] + 1u);
        if (ctr[i] != 0u) {
            break;
        }
    }
}

static void gcm_inc32_be(uint8_t cb[16])
{
    uint32_t v = sm4_load_be32(cb + 12u);
    v += 1u;
    sm4_store_be32(cb + 12u, v);
}

/* Constant-time bitwise GF(2^128) multiplication (NIST SP 800-38D Algorithm 1). */
static void ghash_mul_ct(uint8_t x[16], const uint8_t h[16])
{
    uint64_t vh = sm4_load_be64(h);
    uint64_t vl = sm4_load_be64(h + 8u);
    uint64_t zh = 0ULL;
    uint64_t zl = 0ULL;

    for (uint32_t i = 0u; i < 128u; ++i) {
        uint64_t bit = (uint64_t)((x[i >> 3] >> (7u - (i & 7u))) & 1u);
        uint64_t mask = (uint64_t)0ULL - bit;
        zh ^= vh & mask;
        zl ^= vl & mask;

        uint64_t lsb = vl & 1ULL;
        uint64_t rmask = (uint64_t)0ULL - lsb;
        vl = (vl >> 1) | (vh << 63);
        vh = (vh >> 1) ^ (0xe100000000000000ULL & rmask);
    }

    sm4_store_be64(x, zh);
    sm4_store_be64(x + 8u, zl);
}

static void ghash_block(uint8_t state[16], const uint8_t h[16], const uint8_t blk[16])
{
    for (size_t i = 0u; i < 16u; ++i) {
        state[i] ^= blk[i];
    }
    ghash_mul_ct(state, h);
}

static void ghash_update_stream(struct gm_sm4_stream_ctx *ctx, const uint8_t *data, size_t len)
{
    if (!data || len == 0u) {
        return;
    }
    if (ctx->ghash_buf_len > 0u) {
        size_t take = 16u - ctx->ghash_buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->ghash_buf + ctx->ghash_buf_len, data, take);
        ctx->ghash_buf_len += take;
        data += take;
        len -= take;
        if (ctx->ghash_buf_len == 16u) {
            ghash_block(ctx->ghash_state, ctx->ghash_h, ctx->ghash_buf);
            ctx->ghash_buf_len = 0u;
        }
    }
    while (len >= 16u) {
        ghash_block(ctx->ghash_state, ctx->ghash_h, data);
        data += 16u;
        len -= 16u;
    }
    if (len > 0u) {
        memcpy(ctx->ghash_buf, data, len);
        ctx->ghash_buf_len = len;
    }
}

static void ghash_pad_zero_block(struct gm_sm4_stream_ctx *ctx)
{
    if (ctx->ghash_buf_len > 0u) {
        memset(ctx->ghash_buf + ctx->ghash_buf_len, 0, 16u - ctx->ghash_buf_len);
        ghash_block(ctx->ghash_state, ctx->ghash_h, ctx->ghash_buf);
        ctx->ghash_buf_len = 0u;
    }
}

int gm_sm4_stream_init(struct gm_sm4_stream_ctx *ctx,
                       uint32_t mode,
                       bool encrypt,
                       bool pkcs7_pad,
                       const uint8_t key[GM_SM4_KEY_SIZE],
                       const uint8_t *iv, size_t iv_len,
                       const uint8_t *aad, size_t aad_len,
                       uint32_t tag_len)
{
    if (!ctx || !key) {
        return -1;
    }
    if ((!aad && aad_len > 0u) || (!iv && iv_len > 0u)) {
        return -1;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->mode = mode;
    ctx->encrypt = encrypt;
    ctx->pkcs7_pad = pkcs7_pad;
    gm_sm4_set_key(&ctx->ks, key);

    switch (mode) {
    case GM_SM4_MODE_ECB:
        break;
    case GM_SM4_MODE_CBC:
        if (!iv || iv_len != 16u) {
            gm_sm4_stream_clear(ctx);
            return -1;
        }
        memcpy(ctx->iv, iv, 16u);
        break;
    case GM_SM4_MODE_CTR:
    case GM_SM4_MODE_OFB:
    case GM_SM4_MODE_CFB128:
        if (!iv || iv_len != 16u) {
            gm_sm4_stream_clear(ctx);
            return -1;
        }
        ctx->pkcs7_pad = false;
        memcpy(ctx->iv, iv, 16u);
        ctx->ks_off = 16u; /* trigger initial keystream block generation */
        break;
    case GM_SM4_MODE_GCM: {
        if (!iv || iv_len == 0u) {
            gm_sm4_stream_clear(ctx);
            return -1;
        }
        if (tag_len < 12u || tag_len > 16u) {
            gm_sm4_stream_clear(ctx);
            return -1;
        }
        ctx->pkcs7_pad = false;
        ctx->tag_len = tag_len;
        uint8_t zero16[16];
        memset(zero16, 0, sizeof(zero16));
        gm_sm4_encrypt_block(&ctx->ks, zero16, ctx->ghash_h);

        if (iv_len == 12u) {
            memcpy(ctx->gcm_j0, iv, 12u);
            ctx->gcm_j0[12] = 0u;
            ctx->gcm_j0[13] = 0u;
            ctx->gcm_j0[14] = 0u;
            ctx->gcm_j0[15] = 1u;
        } else {
            uint8_t j0_state[16];
            memset(j0_state, 0, sizeof(j0_state));
            size_t pos = 0u;
            while (pos + 16u <= iv_len) {
                ghash_block(j0_state, ctx->ghash_h, iv + pos);
                pos += 16u;
            }
            if (pos < iv_len) {
                uint8_t tail[16];
                memset(tail, 0, sizeof(tail));
                memcpy(tail, iv + pos, iv_len - pos);
                ghash_block(j0_state, ctx->ghash_h, tail);
            }
            uint8_t len_blk[16];
            memset(len_blk, 0, sizeof(len_blk));
            sm4_store_be64(len_blk + 8u, (uint64_t)iv_len * 8ULL);
            ghash_block(j0_state, ctx->ghash_h, len_blk);
            memcpy(ctx->gcm_j0, j0_state, 16u);
            gm_secure_zero(j0_state, sizeof(j0_state));
        }

        memcpy(ctx->gcm_cb, ctx->gcm_j0, 16u);
        ctx->ks_off = 16u;
        if (aad && aad_len > 0u) {
            ghash_update_stream(ctx, aad, aad_len);
            ctx->aad_bytes = (uint64_t)aad_len;
        }
        ghash_pad_zero_block(ctx);
        ctx->aad_done = true;
        break;
    }
    default:
        gm_sm4_stream_clear(ctx);
        return -1;
    }
    return 0;
}

size_t gm_sm4_stream_expected_update_out(const struct gm_sm4_stream_ctx *ctx, size_t in_len)
{
    if (!ctx) {
        return 0u;
    }
    if (ctx->mode == GM_SM4_MODE_CTR || ctx->mode == GM_SM4_MODE_OFB ||
        ctx->mode == GM_SM4_MODE_CFB128 || ctx->mode == GM_SM4_MODE_GCM) {
        return in_len;
    }
    size_t tot = ctx->buf_len + in_len;
    if (!ctx->encrypt && ctx->pkcs7_pad) {
        return (tot > 16u) ? (((tot - 1u) / 16u) * 16u) : 0u;
    }
    return (tot / 16u) * 16u;
}

static void sm4_ecb_cbc_one_block(struct gm_sm4_stream_ctx *ctx,
                                  const uint8_t in[16],
                                  uint8_t out[16])
{
    if (ctx->mode == GM_SM4_MODE_ECB) {
        if (ctx->encrypt) {
            gm_sm4_encrypt_block(&ctx->ks, in, out);
        } else {
            gm_sm4_decrypt_block(&ctx->ks, in, out);
        }
        return;
    }
    /* CBC */
    if (ctx->encrypt) {
        uint8_t tmp[16];
        for (size_t i = 0u; i < 16u; ++i) {
            tmp[i] = (uint8_t)(in[i] ^ ctx->iv[i]);
        }
        gm_sm4_encrypt_block(&ctx->ks, tmp, out);
        memcpy(ctx->iv, out, 16u);
        gm_secure_zero(tmp, sizeof(tmp));
    } else {
        uint8_t saved_ct[16];
        uint8_t tmp[16];
        memcpy(saved_ct, in, 16u);
        gm_sm4_decrypt_block(&ctx->ks, in, tmp);
        for (size_t i = 0u; i < 16u; ++i) {
            out[i] = (uint8_t)(tmp[i] ^ ctx->iv[i]);
        }
        memcpy(ctx->iv, saved_ct, 16u);
        gm_secure_zero(tmp, sizeof(tmp));
        gm_secure_zero(saved_ct, sizeof(saved_ct));
    }
}

int gm_sm4_stream_update(struct gm_sm4_stream_ctx *ctx,
                         const uint8_t *in, size_t in_len,
                         uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!ctx || !out_len || (!in && in_len > 0u)) {
        return -1;
    }
    *out_len = 0u;
    if (in_len == 0u) {
        return 0;
    }

    size_t need = gm_sm4_stream_expected_update_out(ctx, in_len);
    if (need > out_cap || (need > 0u && !out)) {
        return -1;
    }

    switch (ctx->mode) {
    case GM_SM4_MODE_ECB:
    case GM_SM4_MODE_CBC: {
        size_t written = 0u;
        bool hold_last = (!ctx->encrypt && ctx->pkcs7_pad);
        size_t pos = 0u;
        while (pos < in_len) {
            if (ctx->buf_len == 16u && hold_last) {
                /* Safe to release previously held block because at least 1 new byte follows */
                sm4_ecb_cbc_one_block(ctx, ctx->buf, out + written);
                written += 16u;
                ctx->buf_len = 0u;
            }
            if (ctx->buf_len > 0u) {
                size_t take = 16u - ctx->buf_len;
                if (take > in_len - pos) {
                    take = in_len - pos;
                }
                memcpy(ctx->buf + ctx->buf_len, in + pos, take);
                ctx->buf_len += take;
                pos += take;
                if (ctx->buf_len == 16u && !hold_last) {
                    sm4_ecb_cbc_one_block(ctx, ctx->buf, out + written);
                    written += 16u;
                    ctx->buf_len = 0u;
                }
            } else {
                size_t rem = in_len - pos;
                if (rem > 16u || (rem == 16u && !hold_last)) {
                    sm4_ecb_cbc_one_block(ctx, in + pos, out + written);
                    written += 16u;
                    pos += 16u;
                } else {
                    memcpy(ctx->buf, in + pos, rem);
                    ctx->buf_len = rem;
                    pos += rem;
                }
            }
        }
        *out_len = written;
        return 0;
    }

    case GM_SM4_MODE_CTR: {
        for (size_t i = 0u; i < in_len; ++i) {
            if (ctx->ks_off == 16u) {
                gm_sm4_encrypt_block(&ctx->ks, ctx->iv, ctx->ks_buf);
                ctr128_inc_be(ctx->iv);
                ctx->ks_off = 0u;
            }
            out[i] = (uint8_t)(in[i] ^ ctx->ks_buf[ctx->ks_off++]);
        }
        *out_len = in_len;
        return 0;
    }

    case GM_SM4_MODE_OFB: {
        for (size_t i = 0u; i < in_len; ++i) {
            if (ctx->ks_off == 16u) {
                gm_sm4_encrypt_block(&ctx->ks, ctx->iv, ctx->ks_buf);
                memcpy(ctx->iv, ctx->ks_buf, 16u);
                ctx->ks_off = 0u;
            }
            out[i] = (uint8_t)(in[i] ^ ctx->ks_buf[ctx->ks_off++]);
        }
        *out_len = in_len;
        return 0;
    }

    case GM_SM4_MODE_CFB128: {
        for (size_t i = 0u; i < in_len; ++i) {
            if (ctx->ks_off == 16u) {
                gm_sm4_encrypt_block(&ctx->ks, ctx->iv, ctx->ks_buf);
                ctx->ks_off = 0u;
            }
            uint8_t inb = in[i];
            uint8_t outb = (uint8_t)(inb ^ ctx->ks_buf[ctx->ks_off]);
            ctx->iv[ctx->ks_off] = ctx->encrypt ? outb : inb;
            out[i] = outb;
            ctx->ks_off++;
        }
        *out_len = in_len;
        return 0;
    }

    case GM_SM4_MODE_GCM: {
        if (!ctx->encrypt) {
            ghash_update_stream(ctx, in, in_len);
        }
        for (size_t i = 0u; i < in_len; ++i) {
            if (ctx->ks_off == 16u) {
                gcm_inc32_be(ctx->gcm_cb);
                gm_sm4_encrypt_block(&ctx->ks, ctx->gcm_cb, ctx->ks_buf);
                ctx->ks_off = 0u;
            }
            out[i] = (uint8_t)(in[i] ^ ctx->ks_buf[ctx->ks_off++]);
        }
        if (ctx->encrypt) {
            ghash_update_stream(ctx, out, in_len);
        }
        ctx->ct_bytes += (uint64_t)in_len;
        *out_len = in_len;
        return 0;
    }

    default:
        return -1;
    }
}

int gm_sm4_stream_finish(struct gm_sm4_stream_ctx *ctx,
                         uint8_t *out, size_t out_cap, size_t *out_len,
                         uint8_t *tag_io, uint32_t tag_len)
{
    if (!ctx || !out_len) {
        return -1;
    }
    *out_len = 0u;

    switch (ctx->mode) {
    case GM_SM4_MODE_ECB:
    case GM_SM4_MODE_CBC: {
        if (ctx->encrypt) {
            if (ctx->pkcs7_pad) {
                if (out_cap < 16u || !out) {
                    return -1;
                }
                uint8_t pad = (uint8_t)(16u - ctx->buf_len);
                memset(ctx->buf + ctx->buf_len, pad, pad);
                sm4_ecb_cbc_one_block(ctx, ctx->buf, out);
                ctx->buf_len = 0u;
                *out_len = 16u;
                return 0;
            }
            if (ctx->buf_len != 0u) {
                return -1;
            }
            return 0;
        }
        /* Decrypt */
        if (ctx->pkcs7_pad) {
            if (ctx->buf_len != 16u) {
                return -1;
            }
            uint8_t plain_blk[16];
            sm4_ecb_cbc_one_block(ctx, ctx->buf, plain_blk);
            ctx->buf_len = 0u;
            size_t plen = 0u;
            if (sm4_pkcs7_unpad_ct(plain_blk, &plen) != 0) {
                gm_secure_zero(plain_blk, sizeof(plain_blk));
                return -1;
            }
            if (plen > out_cap || (plen > 0u && !out)) {
                gm_secure_zero(plain_blk, sizeof(plain_blk));
                return -1;
            }
            if (plen > 0u) {
                memcpy(out, plain_blk, plen);
            }
            gm_secure_zero(plain_blk, sizeof(plain_blk));
            *out_len = plen;
            return 0;
        }
        if (ctx->buf_len != 0u) {
            return -1;
        }
        return 0;
    }

    case GM_SM4_MODE_CTR:
    case GM_SM4_MODE_OFB:
    case GM_SM4_MODE_CFB128:
        return 0;

    case GM_SM4_MODE_GCM: {
        if (!tag_io || tag_len != ctx->tag_len || tag_len < 12u || tag_len > 16u) {
            return -1;
        }
        ghash_pad_zero_block(ctx);
        uint8_t len_blk[16];
        sm4_store_be64(len_blk, ctx->aad_bytes * 8ULL);
        sm4_store_be64(len_blk + 8u, ctx->ct_bytes * 8ULL);
        ghash_block(ctx->ghash_state, ctx->ghash_h, len_blk);

        uint8_t ej0[16];
        uint8_t calc_tag[16];
        gm_sm4_encrypt_block(&ctx->ks, ctx->gcm_j0, ej0);
        for (size_t i = 0u; i < 16u; ++i) {
            calc_tag[i] = (uint8_t)(ctx->ghash_state[i] ^ ej0[i]);
        }
        gm_secure_zero(ej0, sizeof(ej0));

        if (ctx->encrypt) {
            memcpy(tag_io, calc_tag, tag_len);
            gm_secure_zero(calc_tag, sizeof(calc_tag));
            return 0;
        }
        int eq = gm_ct_memeq(calc_tag, tag_io, tag_len);
        gm_secure_zero(calc_tag, sizeof(calc_tag));
        return eq ? 0 : -2;
    }

    default:
        return -1;
    }
}

void gm_sm4_stream_clear(struct gm_sm4_stream_ctx *ctx)
{
    if (ctx) {
        gm_secure_zero(ctx, sizeof(*ctx));
    }
}

static int sm4_oneshot_common(uint32_t mode, bool encrypt, bool pkcs7_pad,
                              const uint8_t key[GM_SM4_KEY_SIZE],
                              const uint8_t *iv, size_t iv_len,
                              const uint8_t *in, size_t in_len,
                              uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!out_len) {
        return -1;
    }
    *out_len = 0u;
    struct gm_sm4_stream_ctx ctx;
    if (gm_sm4_stream_init(&ctx, mode, encrypt, pkcs7_pad, key, iv, iv_len, NULL, 0u, 0u) != 0) {
        return -1;
    }
    size_t l1 = 0u, l2 = 0u;
    int rc = gm_sm4_stream_update(&ctx, in, in_len, out, out_cap, &l1);
    if (rc == 0) {
        rc = gm_sm4_stream_finish(&ctx, (out && l1 <= out_cap) ? (out + l1) : NULL,
                                  out_cap - l1, &l2, NULL, 0u);
    }
    gm_sm4_stream_clear(&ctx);
    if (rc != 0) {
        if (out && out_cap > 0u) {
            gm_secure_zero(out, l1);
        }
        return rc;
    }
    *out_len = l1 + l2;
    return 0;
}

int gm_sm4_ecb_crypt(bool encrypt, const uint8_t key[GM_SM4_KEY_SIZE], bool pkcs7_pad,
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_cap, size_t *out_len)
{
    return sm4_oneshot_common(GM_SM4_MODE_ECB, encrypt, pkcs7_pad, key, NULL, 0u,
                              in, in_len, out, out_cap, out_len);
}

int gm_sm4_cbc_crypt(bool encrypt, const uint8_t key[GM_SM4_KEY_SIZE],
                     const uint8_t iv[GM_SM4_BLOCK_SIZE], bool pkcs7_pad,
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_cap, size_t *out_len)
{
    return sm4_oneshot_common(GM_SM4_MODE_CBC, encrypt, pkcs7_pad, key, iv, GM_SM4_BLOCK_SIZE,
                              in, in_len, out, out_cap, out_len);
}

int gm_sm4_ctr_crypt(const uint8_t key[GM_SM4_KEY_SIZE],
                     const uint8_t iv[GM_SM4_BLOCK_SIZE],
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_cap, size_t *out_len)
{
    return sm4_oneshot_common(GM_SM4_MODE_CTR, true, false, key, iv, GM_SM4_BLOCK_SIZE,
                              in, in_len, out, out_cap, out_len);
}

int gm_sm4_ofb_crypt(const uint8_t key[GM_SM4_KEY_SIZE],
                     const uint8_t iv[GM_SM4_BLOCK_SIZE],
                     const uint8_t *in, size_t in_len,
                     uint8_t *out, size_t out_cap, size_t *out_len)
{
    return sm4_oneshot_common(GM_SM4_MODE_OFB, true, false, key, iv, GM_SM4_BLOCK_SIZE,
                              in, in_len, out, out_cap, out_len);
}

int gm_sm4_cfb128_crypt(bool encrypt, const uint8_t key[GM_SM4_KEY_SIZE],
                        const uint8_t iv[GM_SM4_BLOCK_SIZE],
                        const uint8_t *in, size_t in_len,
                        uint8_t *out, size_t out_cap, size_t *out_len)
{
    return sm4_oneshot_common(GM_SM4_MODE_CFB128, encrypt, false, key, iv, GM_SM4_BLOCK_SIZE,
                              in, in_len, out, out_cap, out_len);
}

int gm_sm4_gcm_encrypt(const uint8_t key[GM_SM4_KEY_SIZE],
                       const uint8_t *iv, size_t iv_len,
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *pt, size_t pt_len,
                       uint8_t *ct, size_t ct_cap,
                       uint8_t *tag, uint32_t tag_len)
{
    if (!tag || pt_len > ct_cap || (pt_len > 0u && (!pt || !ct))) {
        return -1;
    }
    struct gm_sm4_stream_ctx ctx;
    if (gm_sm4_stream_init(&ctx, GM_SM4_MODE_GCM, true, false, key,
                           iv, iv_len, aad, aad_len, tag_len) != 0) {
        return -1;
    }
    size_t l1 = 0u, l2 = 0u;
    int rc = gm_sm4_stream_update(&ctx, pt, pt_len, ct, ct_cap, &l1);
    if (rc == 0) {
        rc = gm_sm4_stream_finish(&ctx, NULL, 0u, &l2, tag, tag_len);
    }
    gm_sm4_stream_clear(&ctx);
    if (rc != 0 && ct && pt_len > 0u) {
        gm_secure_zero(ct, pt_len);
    }
    return rc;
}

int gm_sm4_gcm_decrypt(const uint8_t key[GM_SM4_KEY_SIZE],
                       const uint8_t *iv, size_t iv_len,
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct, size_t ct_len,
                       const uint8_t *tag, uint32_t tag_len,
                       uint8_t *pt, size_t pt_cap)
{
    if (!tag || ct_len > pt_cap || (ct_len > 0u && (!ct || !pt))) {
        return -1;
    }
    struct gm_sm4_stream_ctx ctx;
    if (gm_sm4_stream_init(&ctx, GM_SM4_MODE_GCM, false, false, key,
                           iv, iv_len, aad, aad_len, tag_len) != 0) {
        return -1;
    }
    size_t l1 = 0u, l2 = 0u;
    uint8_t tag_copy[16];
    if (tag_len < 12u || tag_len > 16u) {
        gm_sm4_stream_clear(&ctx);
        return -1;
    }
    memcpy(tag_copy, tag, tag_len);
    int rc = gm_sm4_stream_update(&ctx, ct, ct_len, pt, pt_cap, &l1);
    if (rc == 0) {
        rc = gm_sm4_stream_finish(&ctx, NULL, 0u, &l2, tag_copy, tag_len);
    }
    gm_secure_zero(tag_copy, sizeof(tag_copy));
    gm_sm4_stream_clear(&ctx);
    if (rc != 0 && pt && ct_len > 0u) {
        gm_secure_zero(pt, ct_len);
    }
    return rc;
}
