/* SPDX-License-Identifier: Apache-2.0
 * gm_sm3.c - Pure C11 zero-dependency SM3, HMAC-SM3, HKDF-SM3, PBKDF2-SM3,
 * KDF_SM3, and GMKDF. Zero global mutable state, constant-time compare,
 * volatile secure_zero on all sensitive temporaries.
 */
#include "gm_sm3.h"

#include <string.h>

void gm_secure_zero(void *ptr, size_t len)
{
    if (!ptr || len == 0u) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0u) {
        *p++ = 0u;
    }
}

int gm_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len)
{
    if (len == 0u) {
        return 1;
    }
    if (!a || !b) {
        return 0;
    }
    uint8_t diff = 0u;
    for (size_t i = 0u; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (diff == 0u) ? 1 : 0;
}

static inline uint32_t sm3_rotl32(uint32_t x, uint32_t n)
{
    n &= 31u;
    return (n == 0u) ? x : ((x << n) | (x >> (32u - n)));
}

static inline uint32_t sm3_load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline void sm3_store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline void sm3_store_be64(uint8_t *p, uint64_t v)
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

static inline uint32_t sm3_p0(uint32_t x)
{
    return x ^ sm3_rotl32(x, 9u) ^ sm3_rotl32(x, 17u);
}

static inline uint32_t sm3_p1(uint32_t x)
{
    return x ^ sm3_rotl32(x, 15u) ^ sm3_rotl32(x, 23u);
}

static void sm3_compress(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[68];
    uint32_t w1[64];

    for (uint32_t i = 0u; i < 16u; ++i) {
        w[i] = sm3_load_be32(block + (size_t)i * 4u);
    }
    for (uint32_t j = 16u; j < 68u; ++j) {
        uint32_t x = w[j - 16u] ^ w[j - 9u] ^ sm3_rotl32(w[j - 3u], 15u);
        w[j] = sm3_p1(x) ^ sm3_rotl32(w[j - 13u], 7u) ^ w[j - 6u];
    }
    for (uint32_t j = 0u; j < 64u; ++j) {
        w1[j] = w[j] ^ w[j + 4u];
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (uint32_t j = 0u; j < 64u; ++j) {
        uint32_t tj = (j < 16u) ? 0x79cc4519u : 0x7a879d8au;
        uint32_t a12 = sm3_rotl32(a, 12u);
        uint32_t ss1 = sm3_rotl32(a12 + e + sm3_rotl32(tj, j), 7u);
        uint32_t ss2 = ss1 ^ a12;
        uint32_t ff = (j < 16u) ? (a ^ b ^ c) : ((a & b) | (a & c) | (b & c));
        uint32_t gg = (j < 16u) ? (e ^ f ^ g) : ((e & f) | ((~e) & g));
        uint32_t tt1 = ff + d + ss2 + w1[j];
        uint32_t tt2 = gg + h + ss1 + w[j];

        d = c;
        c = sm3_rotl32(b, 9u);
        b = a;
        a = tt1;
        h = g;
        g = sm3_rotl32(f, 19u);
        f = e;
        e = sm3_p0(tt2);
    }

    state[0] ^= a;
    state[1] ^= b;
    state[2] ^= c;
    state[3] ^= d;
    state[4] ^= e;
    state[5] ^= f;
    state[6] ^= g;
    state[7] ^= h;

    gm_secure_zero(w, sizeof(w));
    gm_secure_zero(w1, sizeof(w1));
}

void gm_sm3_init(struct gm_sm3_ctx *ctx)
{
    if (!ctx) {
        return;
    }
    ctx->state[0] = 0x7380166fu;
    ctx->state[1] = 0x4914b2b9u;
    ctx->state[2] = 0x172442d7u;
    ctx->state[3] = 0xda8a0600u;
    ctx->state[4] = 0xa96f30bcu;
    ctx->state[5] = 0x163138aau;
    ctx->state[6] = 0xe38dee4du;
    ctx->state[7] = 0xb0fb0e4eu;
    ctx->total_bytes = 0ULL;
    ctx->buf_len = 0u;
    memset(ctx->buf, 0, sizeof(ctx->buf));
}

void gm_sm3_update(struct gm_sm3_ctx *ctx, const uint8_t *data, size_t len)
{
    if (!ctx || (!data && len > 0u) || len == 0u) {
        return;
    }
    ctx->total_bytes += (uint64_t)len;

    if (ctx->buf_len > 0u) {
        size_t take = GM_SM3_BLOCK_SIZE - ctx->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == GM_SM3_BLOCK_SIZE) {
            sm3_compress(ctx->state, ctx->buf);
            ctx->buf_len = 0u;
        }
    }

    while (len >= GM_SM3_BLOCK_SIZE) {
        sm3_compress(ctx->state, data);
        data += GM_SM3_BLOCK_SIZE;
        len -= GM_SM3_BLOCK_SIZE;
    }

    if (len > 0u) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

void gm_sm3_final(struct gm_sm3_ctx *ctx, uint8_t out[GM_SM3_DIGEST_SIZE])
{
    if (!ctx || !out) {
        return;
    }
    uint64_t bit_len = ctx->total_bytes << 3;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        memset(ctx->buf + ctx->buf_len, 0, GM_SM3_BLOCK_SIZE - ctx->buf_len);
        sm3_compress(ctx->state, ctx->buf);
        ctx->buf_len = 0u;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56u - ctx->buf_len);
    sm3_store_be64(ctx->buf + 56u, bit_len);
    sm3_compress(ctx->state, ctx->buf);

    for (uint32_t i = 0u; i < 8u; ++i) {
        sm3_store_be32(out + (size_t)i * 4u, ctx->state[i]);
    }
    gm_secure_zero(ctx, sizeof(*ctx));
}

void gm_sm3(const uint8_t *data, size_t len, uint8_t out[GM_SM3_DIGEST_SIZE])
{
    struct gm_sm3_ctx ctx;
    gm_sm3_init(&ctx);
    if (data && len > 0u) {
        gm_sm3_update(&ctx, data, len);
    }
    gm_sm3_final(&ctx, out);
}

static void hmac_sm3_init_pads(const uint8_t *key, size_t key_len,
                               uint8_t ipad[GM_SM3_BLOCK_SIZE],
                               uint8_t opad[GM_SM3_BLOCK_SIZE])
{
    uint8_t kblk[GM_SM3_BLOCK_SIZE];
    memset(kblk, 0, sizeof(kblk));
    if (key && key_len > 0u) {
        if (key_len > GM_SM3_BLOCK_SIZE) {
            gm_sm3(key, key_len, kblk);
        } else {
            memcpy(kblk, key, key_len);
        }
    }
    for (size_t i = 0u; i < GM_SM3_BLOCK_SIZE; ++i) {
        ipad[i] = (uint8_t)(kblk[i] ^ 0x36u);
        opad[i] = (uint8_t)(kblk[i] ^ 0x5cu);
    }
    gm_secure_zero(kblk, sizeof(kblk));
}

int gm_hmac_sm3(const uint8_t *key, size_t key_len,
                const uint8_t *msg, size_t msg_len,
                uint8_t out[GM_SM3_DIGEST_SIZE])
{
    if (!out || (!key && key_len > 0u) || (!msg && msg_len > 0u)) {
        return -1;
    }
    uint8_t ipad[GM_SM3_BLOCK_SIZE];
    uint8_t opad[GM_SM3_BLOCK_SIZE];
    uint8_t inner[GM_SM3_DIGEST_SIZE];
    struct gm_sm3_ctx ctx;

    hmac_sm3_init_pads(key, key_len, ipad, opad);

    gm_sm3_init(&ctx);
    gm_sm3_update(&ctx, ipad, sizeof(ipad));
    if (msg && msg_len > 0u) {
        gm_sm3_update(&ctx, msg, msg_len);
    }
    gm_sm3_final(&ctx, inner);

    gm_sm3_init(&ctx);
    gm_sm3_update(&ctx, opad, sizeof(opad));
    gm_sm3_update(&ctx, inner, sizeof(inner));
    gm_sm3_final(&ctx, out);

    gm_secure_zero(ipad, sizeof(ipad));
    gm_secure_zero(opad, sizeof(opad));
    gm_secure_zero(inner, sizeof(inner));
    return 0;
}

int gm_hkdf_sm3(const uint8_t *ikm, size_t ikm_len,
                const uint8_t *salt, size_t salt_len,
                const uint8_t *info, size_t info_len,
                uint8_t *okm, size_t okm_len)
{
    if (!okm || okm_len == 0u || okm_len > 255u * GM_SM3_DIGEST_SIZE) {
        return -1;
    }
    if ((!ikm && ikm_len > 0u) || (!salt && salt_len > 0u) || (!info && info_len > 0u)) {
        return -1;
    }

    uint8_t zero_salt[GM_SM3_DIGEST_SIZE];
    memset(zero_salt, 0, sizeof(zero_salt));
    const uint8_t *eff_salt = (salt && salt_len > 0u) ? salt : zero_salt;
    size_t eff_slen = (salt && salt_len > 0u) ? salt_len : sizeof(zero_salt);

    uint8_t prk[GM_SM3_DIGEST_SIZE];
    if (gm_hmac_sm3(eff_salt, eff_slen, ikm, ikm_len, prk) != 0) {
        gm_secure_zero(prk, sizeof(prk));
        return -1;
    }

    uint8_t ipad[GM_SM3_BLOCK_SIZE];
    uint8_t opad[GM_SM3_BLOCK_SIZE];
    uint8_t t[GM_SM3_DIGEST_SIZE];
    uint8_t inner[GM_SM3_DIGEST_SIZE];
    struct gm_sm3_ctx ctx;
    hmac_sm3_init_pads(prk, sizeof(prk), ipad, opad);

    size_t tlen = 0u;
    size_t pos = 0u;
    uint8_t ctr = 1u;
    while (pos < okm_len) {
        gm_sm3_init(&ctx);
        gm_sm3_update(&ctx, ipad, sizeof(ipad));
        if (tlen > 0u) {
            gm_sm3_update(&ctx, t, tlen);
        }
        if (info && info_len > 0u) {
            gm_sm3_update(&ctx, info, info_len);
        }
        gm_sm3_update(&ctx, &ctr, 1u);
        gm_sm3_final(&ctx, inner);

        gm_sm3_init(&ctx);
        gm_sm3_update(&ctx, opad, sizeof(opad));
        gm_sm3_update(&ctx, inner, sizeof(inner));
        gm_sm3_final(&ctx, t);
        tlen = GM_SM3_DIGEST_SIZE;

        size_t take = okm_len - pos;
        if (take > GM_SM3_DIGEST_SIZE) {
            take = GM_SM3_DIGEST_SIZE;
        }
        memcpy(okm + pos, t, take);
        pos += take;
        ctr++;
    }

    gm_secure_zero(prk, sizeof(prk));
    gm_secure_zero(ipad, sizeof(ipad));
    gm_secure_zero(opad, sizeof(opad));
    gm_secure_zero(t, sizeof(t));
    gm_secure_zero(inner, sizeof(inner));
    return 0;
}

int gm_pbkdf2_sm3(const uint8_t *pwd, size_t pwd_len,
                  const uint8_t *salt, size_t salt_len,
                  uint32_t iterations,
                  uint8_t *out, size_t out_len)
{
    if (!out || out_len == 0u || iterations == 0u) {
        return -1;
    }
    if ((!pwd && pwd_len > 0u) || (!salt && salt_len > 0u)) {
        return -1;
    }

    uint8_t ipad[GM_SM3_BLOCK_SIZE];
    uint8_t opad[GM_SM3_BLOCK_SIZE];
    uint8_t u[GM_SM3_DIGEST_SIZE];
    uint8_t t[GM_SM3_DIGEST_SIZE];
    uint8_t inner[GM_SM3_DIGEST_SIZE];
    uint8_t be_blk[4];
    struct gm_sm3_ctx ctx;

    hmac_sm3_init_pads(pwd, pwd_len, ipad, opad);

    size_t pos = 0u;
    uint32_t blk_idx = 1u;
    while (pos < out_len) {
        sm3_store_be32(be_blk, blk_idx);

        /* U_1 = HMAC-SM3(pwd, salt || INT_32_BE(blk_idx)) */
        gm_sm3_init(&ctx);
        gm_sm3_update(&ctx, ipad, sizeof(ipad));
        if (salt && salt_len > 0u) {
            gm_sm3_update(&ctx, salt, salt_len);
        }
        gm_sm3_update(&ctx, be_blk, sizeof(be_blk));
        gm_sm3_final(&ctx, inner);

        gm_sm3_init(&ctx);
        gm_sm3_update(&ctx, opad, sizeof(opad));
        gm_sm3_update(&ctx, inner, sizeof(inner));
        gm_sm3_final(&ctx, u);
        memcpy(t, u, sizeof(t));

        for (uint32_t it = 1u; it < iterations; ++it) {
            gm_sm3_init(&ctx);
            gm_sm3_update(&ctx, ipad, sizeof(ipad));
            gm_sm3_update(&ctx, u, sizeof(u));
            gm_sm3_final(&ctx, inner);

            gm_sm3_init(&ctx);
            gm_sm3_update(&ctx, opad, sizeof(opad));
            gm_sm3_update(&ctx, inner, sizeof(inner));
            gm_sm3_final(&ctx, u);

            for (size_t j = 0u; j < GM_SM3_DIGEST_SIZE; ++j) {
                t[j] ^= u[j];
            }
        }

        size_t take = out_len - pos;
        if (take > GM_SM3_DIGEST_SIZE) {
            take = GM_SM3_DIGEST_SIZE;
        }
        memcpy(out + pos, t, take);
        pos += take;
        blk_idx++;
    }

    gm_secure_zero(ipad, sizeof(ipad));
    gm_secure_zero(opad, sizeof(opad));
    gm_secure_zero(u, sizeof(u));
    gm_secure_zero(t, sizeof(t));
    gm_secure_zero(inner, sizeof(inner));
    return 0;
}

int gm_kdf_sm3(const uint8_t *z, size_t z_len,
               const uint8_t *extra, size_t extra_len,
               uint8_t *out, size_t out_len)
{
    if (!out || out_len == 0u) {
        return -1;
    }
    if ((!z && z_len > 0u) || (!extra && extra_len > 0u)) {
        return -1;
    }
    if (z_len == 0u && extra_len == 0u) {
        return -1;
    }

    /* Check maximum blocks (uint32_t counter starts at 1) */
    uint64_t blocks = ((uint64_t)out_len + (uint64_t)GM_SM3_DIGEST_SIZE - 1ULL) /
                      (uint64_t)GM_SM3_DIGEST_SIZE;
    if (blocks == 0ULL || blocks > 0xFFFFFFFFULL) {
        return -1;
    }

    uint8_t dgst[GM_SM3_DIGEST_SIZE];
    uint8_t ct_be[4];
    struct gm_sm3_ctx ctx;
    size_t pos = 0u;
    uint32_t ct = 1u;

    while (pos < out_len) {
        sm3_store_be32(ct_be, ct);
        gm_sm3_init(&ctx);
        if (z && z_len > 0u) {
            gm_sm3_update(&ctx, z, z_len);
        }
        if (extra && extra_len > 0u) {
            gm_sm3_update(&ctx, extra, extra_len);
        }
        gm_sm3_update(&ctx, ct_be, sizeof(ct_be));
        gm_sm3_final(&ctx, dgst);

        size_t take = out_len - pos;
        if (take > GM_SM3_DIGEST_SIZE) {
            take = GM_SM3_DIGEST_SIZE;
        }
        memcpy(out + pos, dgst, take);
        pos += take;
        ct++;
    }

    gm_secure_zero(dgst, sizeof(dgst));
    return 0;
}

int gm_gmkdf(const uint8_t *key, size_t key_len,
             const uint8_t *info, size_t info_len,
             uint8_t *out, size_t out_len)
{
    if (!key || key_len == 0u || !out || out_len == 0u) {
        return -1;
    }
    return gm_kdf_sm3(key, key_len, info, info_len, out, out_len);
}
