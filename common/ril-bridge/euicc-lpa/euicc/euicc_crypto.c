/* SPDX-License-Identifier: Apache-2.0
 * euicc_crypto.c - Self-contained FIPS 180-4 SHA-256, SGP.22 hashCc & RFC 4648 Base64
 * ZERO abort(), ZERO fchmod(), ZERO emutls, 100% thread-safe.
 */
#include "euicc_crypto.h"

#include <errno.h>
#include <stdbool.h>
#include <string.h>

static const uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(struct euicc_sha256_ctx *ctx, const uint8_t block[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7u) ^ rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17u) ^ rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void euicc_sha256_init(struct euicc_sha256_ctx *ctx)
{
    if (!ctx) return;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0u;
    ctx->buf_len = 0u;
}

void euicc_sha256_update(struct euicc_sha256_ctx *ctx, const uint8_t *data, size_t len)
{
    if (!ctx || (!data && len > 0u)) return;
    for (size_t i = 0; i < len; ++i) {
        ctx->buf[ctx->buf_len++] = data[i];
        if (ctx->buf_len == 64u) {
            sha256_transform(ctx, ctx->buf);
            ctx->bitlen += 512u;
            ctx->buf_len = 0u;
        }
    }
}

void euicc_sha256_final(struct euicc_sha256_ctx *ctx, uint8_t out[32])
{
    if (!ctx || !out) return;
    uint64_t total_bits = ctx->bitlen + (uint64_t)ctx->buf_len * 8u;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        while (ctx->buf_len < 64u) ctx->buf[ctx->buf_len++] = 0u;
        sha256_transform(ctx, ctx->buf);
        ctx->buf_len = 0u;
    }
    while (ctx->buf_len < 56u) ctx->buf[ctx->buf_len++] = 0u;
    for (int i = 7; i >= 0; --i) {
        ctx->buf[ctx->buf_len++] = (uint8_t)((total_bits >> (i * 8)) & 0xFFu);
    }
    sha256_transform(ctx, ctx->buf);

    for (int i = 0; i < 8; ++i) {
        out[i * 4]     = (uint8_t)((ctx->state[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xFFu);
    }
}

void euicc_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    struct euicc_sha256_ctx ctx;
    euicc_sha256_init(&ctx);
    if (data && len > 0u) {
        euicc_sha256_update(&ctx, data, len);
    }
    euicc_sha256_final(&ctx, out);
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int euicc_sgp22_hash_cc(const char *confirmation_code, const char *transaction_id_hex, uint8_t out[32])
{
    if (!confirmation_code || !transaction_id_hex || !out) return -EINVAL;
    if (confirmation_code[0] == '\0' || transaction_id_hex[0] == '\0') return -EINVAL;

    uint8_t h1[32];
    euicc_sha256((const uint8_t *)confirmation_code, strlen(confirmation_code), h1);

    /* GSMA SGP.22: transactionId is an even-length hex octet string (1..16 bytes) */
    uint8_t tx_bytes[64];
    size_t tx_len = 0u;
    size_t slen = strlen(transaction_id_hex);
    bool valid_hex = ((slen % 2u) == 0u) && (slen / 2u <= sizeof(tx_bytes));
    if (valid_hex) {
        for (size_t i = 0; i < slen / 2u; ++i) {
            int hi = hex_val(transaction_id_hex[i * 2u]);
            int lo = hex_val(transaction_id_hex[i * 2u + 1u]);
            if (hi < 0 || lo < 0) {
                valid_hex = false;
                break;
            }
            tx_bytes[i] = (uint8_t)((hi << 4) | lo);
        }
        if (valid_hex) tx_len = slen / 2u;
    }

    struct euicc_sha256_ctx ctx;
    euicc_sha256_init(&ctx);
    euicc_sha256_update(&ctx, h1, sizeof(h1));
    if (valid_hex) {
        euicc_sha256_update(&ctx, tx_bytes, tx_len);
    } else {
        euicc_sha256_update(&ctx, (const uint8_t *)transaction_id_hex, slen);
    }
    euicc_sha256_final(&ctx, out);
    return 0;
}

/* ================= RFC 4648 Standard Base64 ================= */
static const char kB64Table[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int euicc_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap, size_t *out_len)
{
    if (!out || (!in && in_len > 0u)) return -EINVAL;
    size_t needed = ((in_len + 2u) / 3u) * 4u + 1u;
    if (out_cap < needed) return -ENOSPC;

    size_t pos = 0u;
    for (size_t i = 0; i < in_len; i += 3u) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1u < in_len) v |= ((uint32_t)in[i + 1u]) << 8;
        if (i + 2u < in_len) v |= ((uint32_t)in[i + 2u]);
        out[pos++] = kB64Table[(v >> 18) & 0x3Fu];
        out[pos++] = kB64Table[(v >> 12) & 0x3Fu];
        out[pos++] = (i + 1u < in_len) ? kB64Table[(v >> 6) & 0x3Fu] : '=';
        out[pos++] = (i + 2u < in_len) ? kB64Table[v & 0x3Fu] : '=';
    }
    out[pos] = '\0';
    if (out_len) *out_len = pos;
    return 0;
}

static int b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

int euicc_b64_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!in || !out || !out_len) return -EINVAL;
    size_t pos = 0u;
    uint32_t accum = 0u;
    int bits = 0;
    for (const char *p = in; *p != '\0'; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') break;
        int v = b64_val(c);
        if (v < 0) return -EINVAL;
        accum = (accum << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (pos >= out_cap) return -ENOSPC;
            out[pos++] = (uint8_t)((accum >> bits) & 0xFFu);
        }
    }
    *out_len = pos;
    return 0;
}
