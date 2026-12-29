/* SPDX-License-Identifier: Apache-2.0
 * dijun_ocr_sha256.c - Self-contained FIPS 180-4 SHA-256 for SEEDED library pinning.
 */
#include "dijun_offline_ocr.h"

#include <string.h>

static const uint32_t kOcrSha256K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static uint32_t ocr_ror32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32U - n));
}

static void ocr_sha256_transform(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24U) |
               ((uint32_t)block[i * 4 + 1] << 16U) |
               ((uint32_t)block[i * 4 + 2] << 8U) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ocr_ror32(w[i - 15], 7U) ^ ocr_ror32(w[i - 15], 18U) ^ (w[i - 15] >> 3U);
        uint32_t s1 = ocr_ror32(w[i - 2], 17U) ^ ocr_ror32(w[i - 2], 19U) ^ (w[i - 2] >> 10U);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = ocr_ror32(e, 6U) ^ ocr_ror32(e, 11U) ^ ocr_ror32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kOcrSha256K[i] + w[i];
        uint32_t S0 = ocr_ror32(a, 2U) ^ ocr_ror32(a, 13U) ^ ocr_ror32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void dijun_ocr_sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[32])
{
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    size_t off = 0U;
    while (len - off >= 64U) {
        ocr_sha256_transform(state, data + off);
        off += 64U;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - off;
    if (rem > 0U && data != NULL) {
        memcpy(tail, data + off, rem);
    }
    tail[rem] = 0x80U;
    size_t blk_len = (rem < 56U) ? 64U : 128U;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; ++i) {
        tail[blk_len - 1U - (size_t)i] = (uint8_t)((bit_len >> (i * 8)) & 0xffU);
    }
    ocr_sha256_transform(state, tail);
    if (blk_len == 128U) {
        ocr_sha256_transform(state, tail + 64U);
    }
    for (int i = 0; i < 8; ++i) {
        out_digest[i * 4]     = (uint8_t)((state[i] >> 24U) & 0xffU);
        out_digest[i * 4 + 1] = (uint8_t)((state[i] >> 16U) & 0xffU);
        out_digest[i * 4 + 2] = (uint8_t)((state[i] >> 8U) & 0xffU);
        out_digest[i * 4 + 3] = (uint8_t)(state[i] & 0xffU);
    }
}

void dijun_ocr_sha256_hex(const uint8_t digest[32], char out_hex[65])
{
    static const char kHex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out_hex[i * 2]     = kHex[(digest[i] >> 4U) & 0x0fU];
        out_hex[i * 2 + 1] = kHex[digest[i] & 0x0fU];
    }
    out_hex[64] = '\0';
}
