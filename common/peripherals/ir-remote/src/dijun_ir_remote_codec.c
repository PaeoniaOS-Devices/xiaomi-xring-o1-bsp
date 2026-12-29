/* SPDX-License-Identifier: Apache-2.0
 * dijun_ir_remote_codec.c - Pure C11 standard IR protocol encoders, Pronto Hex
 * decoder, pulse CSV parser, IEEE CRC-32, and FIPS 180-4 SHA-256.
 * (Zero abort/assert/fchmod/chmod/emutls/OpenSSL dependencies.)
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "dijun_ir_remote.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static const char *const kProtoNames[DIJUN_IR_PROTO_COUNT] = {
    "raw_pulse",
    "nec",
    "nec_repeat",
    "sony_sirc12",
    "sony_sirc15",
    "sony_sirc20",
    "rc5",
    "rc6",
    "samsung32",
    "pronto_hex",
};

uint32_t dijun_ir_remote_abi_version(void)
{
    return DIJUN_IR_REMOTE_ABI_VERSION;
}

const char *dijun_ir_protocol_name(enum dijun_ir_protocol proto)
{
    if (proto >= DIJUN_IR_PROTO_COUNT) {
        return "unknown";
    }
    return kProtoNames[proto];
}

static int ascii_strcasecmp(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) {
            return ca - cb;
        }
        ++a;
        ++b;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

int dijun_ir_protocol_parse(const char *name, enum dijun_ir_protocol *out_proto)
{
    if (name == NULL || out_proto == NULL) {
        return -EINVAL;
    }
    for (uint32_t i = 0U; i < (uint32_t)DIJUN_IR_PROTO_COUNT; ++i) {
        if (ascii_strcasecmp(name, kProtoNames[i]) == 0) {
            *out_proto = (enum dijun_ir_protocol)i;
            return 0;
        }
    }
    return -ENOENT;
}

void dijun_ir_waveform_free(struct dijun_ir_waveform *wf)
{
    if (wf == NULL) {
        return;
    }
    free(wf->pulses);
    memset(wf, 0, sizeof(*wf));
}

/* ---- FIPS 180-4 SHA-256 ---- */
static const uint32_t kSha256K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static uint32_t ror32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24U) |
               ((uint32_t)block[i * 4 + 1] << 16U) |
               ((uint32_t)block[i * 4 + 2] << 8U) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ror32(w[i - 15], 7U) ^ ror32(w[i - 15], 18U) ^ (w[i - 15] >> 3U);
        uint32_t s1 = ror32(w[i - 2], 17U) ^ ror32(w[i - 2], 19U) ^ (w[i - 2] >> 10U);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = ror32(e, 6U) ^ ror32(e, 11U) ^ ror32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = ror32(a, 2U) ^ ror32(a, 13U) ^ ror32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void dijun_ir_sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[32])
{
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    size_t off = 0U;
    while (len - off >= 64U) {
        sha256_transform(state, data + off);
        off += 64U;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - off;
    if (rem > 0U && data != NULL) {
        memcpy(tail, data + off, rem);
    }
    tail[rem] = 0x80U;
    size_t total_block_len = (rem < 56U) ? 64U : 128U;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; ++i) {
        tail[total_block_len - 1U - (size_t)i] = (uint8_t)((bit_len >> (i * 8)) & 0xffU);
    }
    sha256_transform(state, tail);
    if (total_block_len == 128U) {
        sha256_transform(state, tail + 64U);
    }
    for (int i = 0; i < 8; ++i) {
        out_digest[i * 4]     = (uint8_t)((state[i] >> 24U) & 0xffU);
        out_digest[i * 4 + 1] = (uint8_t)((state[i] >> 16U) & 0xffU);
        out_digest[i * 4 + 2] = (uint8_t)((state[i] >> 8U) & 0xffU);
        out_digest[i * 4 + 3] = (uint8_t)(state[i] & 0xffU);
    }
}

void dijun_ir_sha256_hex(const uint8_t digest[32], char out_hex[65])
{
    static const char kHex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out_hex[i * 2]     = kHex[(digest[i] >> 4U) & 0x0fU];
        out_hex[i * 2 + 1] = kHex[digest[i] & 0x0fU];
    }
    out_hex[64] = '\0';
}

uint32_t dijun_ir_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xffffffffU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1U) ^ (0xedb88320U & mask);
        }
    }
    return ~crc;
}

/* ---- Pulse builder (merges consecutive same-polarity segments cleanly) ---- */
struct pulse_buf {
    int32_t *data;
    int len;
    int cap;
    int last_is_mark; /* -1 = empty, 1 = mark, 0 = space */
};

static int pb_init(struct pulse_buf *pb, int initial_cap)
{
    memset(pb, 0, sizeof(*pb));
    pb->last_is_mark = -1;
    if (initial_cap <= 0) {
        initial_cap = 32;
    }
    pb->data = (int32_t *)calloc((size_t)initial_cap, sizeof(int32_t));
    if (pb->data == NULL) {
        return -ENOMEM;
    }
    pb->cap = initial_cap;
    return 0;
}

static int pb_push(struct pulse_buf *pb, int is_mark, int32_t us)
{
    if (us <= 0 || us > DIJUN_IR_MAX_PULSE_US) {
        return -EINVAL;
    }
    if (pb->len > 0 && pb->last_is_mark == is_mark) {
        int64_t merged = (int64_t)pb->data[pb->len - 1] + (int64_t)us;
        if (merged > DIJUN_IR_MAX_PULSE_US) {
            return -EMSGSIZE;
        }
        pb->data[pb->len - 1] = (int32_t)merged;
        return 0;
    }
    if (pb->len == 0 && !is_mark) {
        /* ConsumerIR patterns always start with a mark */
        return 0;
    }
    if (pb->len >= DIJUN_IR_MAX_PATTERN_LEN) {
        return -E2BIG;
    }
    if (pb->len >= pb->cap) {
        int new_cap = pb->cap * 2;
        if (new_cap > DIJUN_IR_MAX_PATTERN_LEN) {
            new_cap = DIJUN_IR_MAX_PATTERN_LEN;
        }
        int32_t *np = (int32_t *)realloc(pb->data, (size_t)new_cap * sizeof(int32_t));
        if (np == NULL) {
            return -ENOMEM;
        }
        pb->data = np;
        pb->cap = new_cap;
    }
    pb->data[pb->len++] = us;
    pb->last_is_mark = is_mark;
    return 0;
}

static void pb_free(struct pulse_buf *pb)
{
    free(pb->data);
    pb->data = NULL;
    pb->len = 0;
    pb->cap = 0;
}

static int encode_nec_common(uint32_t frame32, int32_t hdr_mark, int32_t hdr_space,
                             struct pulse_buf *pb)
{
    int rc = pb_push(pb, 1, hdr_mark);
    if (rc == 0) rc = pb_push(pb, 0, hdr_space);
    for (int i = 0; i < 32 && rc == 0; ++i) {
        rc = pb_push(pb, 1, 560);
        if (rc == 0) {
            rc = pb_push(pb, 0, ((frame32 >> i) & 1U) ? 1690 : 560);
        }
    }
    if (rc == 0) rc = pb_push(pb, 1, 560);
    return rc;
}

static uint32_t pack_nec_frame(uint32_t address, uint32_t command)
{
    uint32_t a_lo = address & 0xffU;
    uint32_t a_hi = (address > 0xffU) ? ((address >> 8U) & 0xffU) : ((~a_lo) & 0xffU);
    uint32_t c_lo = command & 0xffU;
    uint32_t c_hi = (~c_lo) & 0xffU;
    return a_lo | (a_hi << 8U) | (c_lo << 16U) | (c_hi << 24U);
}

static int encode_sony_sirc(uint32_t address, uint32_t command, int total_bits,
                            struct pulse_buf *pb)
{
    uint32_t cmd7 = command & 0x7fU;
    uint32_t addr_bits = (uint32_t)(total_bits - 7);
    uint32_t addr_mask = (1U << addr_bits) - 1U;
    uint32_t word = cmd7 | ((address & addr_mask) << 7U);

    int rc = pb_push(pb, 1, 2400);
    if (rc == 0) rc = pb_push(pb, 0, 600);
    for (int i = 0; i < total_bits && rc == 0; ++i) {
        rc = pb_push(pb, 1, ((word >> i) & 1U) ? 1200 : 600);
        if (rc == 0 && i + 1 < total_bits) {
            rc = pb_push(pb, 0, 600);
        }
    }
    return rc;
}

static int encode_rc5(uint32_t address, uint32_t command, struct pulse_buf *pb)
{
    /* 14-bit RC5: S1=1, S2=!(cmd>>6), T=0, 5-bit addr, 6-bit cmd (MSB first) */
    uint32_t s2 = (command & 0x40U) ? 0U : 1U;
    uint32_t bits = (1U << 13U) | (s2 << 12U) | ((address & 0x1fU) << 6U) | (command & 0x3fU);
    int rc = 0;
    for (int i = 13; i >= 0 && rc == 0; --i) {
        uint32_t bit = (bits >> i) & 1U;
        if (bit == 1U) {
            /* RC5 '1': space 889us then mark 889us */
            rc = pb_push(pb, 0, 889);
            if (rc == 0) rc = pb_push(pb, 1, 889);
        } else {
            /* RC5 '0': mark 889us then space 889us */
            rc = pb_push(pb, 1, 889);
            if (rc == 0) rc = pb_push(pb, 0, 889);
        }
    }
    return rc;
}

static int encode_rc6_mode0(uint32_t address, uint32_t command, struct pulse_buf *pb)
{
    /* RC6 Mode 0: leader 2666 mark / 889 space, start=1, mode=000, trailer=0 (double width),
     * 8-bit address + 8-bit command (MSB first, 444us half-bit). */
    int rc = pb_push(pb, 1, 2666);
    if (rc == 0) rc = pb_push(pb, 0, 889);
    /* Header bits: S=1, M2=0, M1=0, M0=0 */
    static const uint8_t kHdr[4] = { 1, 0, 0, 0 };
    for (int i = 0; i < 4 && rc == 0; ++i) {
        rc = pb_push(pb, kHdr[i] ? 1 : 0, 444);
        if (rc == 0) rc = pb_push(pb, kHdr[i] ? 0 : 1, 444);
    }
    /* Trailer bit T=0 (double width 889us) */
    if (rc == 0) rc = pb_push(pb, 0, 889);
    if (rc == 0) rc = pb_push(pb, 1, 889);

    uint32_t payload = ((address & 0xffU) << 8U) | (command & 0xffU);
    for (int i = 15; i >= 0 && rc == 0; --i) {
        uint32_t bit = (payload >> i) & 1U;
        rc = pb_push(pb, bit ? 1 : 0, 444);
        if (rc == 0) rc = pb_push(pb, bit ? 0 : 1, 444);
    }
    return rc;
}

int dijun_ir_encode_protocol(enum dijun_ir_protocol proto,
                             uint32_t address, uint32_t command,
                             struct dijun_ir_waveform *out_wf)
{
    if (out_wf == NULL) {
        return -EINVAL;
    }
    memset(out_wf, 0, sizeof(*out_wf));

    struct pulse_buf pb;
    int rc = pb_init(&pb, 80);
    if (rc != 0) {
        return rc;
    }

    int32_t carrier_hz = 38000;
    switch (proto) {
        case DIJUN_IR_PROTO_NEC:
            carrier_hz = 38000;
            rc = encode_nec_common(pack_nec_frame(address, command), 9000, 4500, &pb);
            break;
        case DIJUN_IR_PROTO_NEC_REPEAT:
            carrier_hz = 38000;
            rc = pb_push(&pb, 1, 9000);
            if (rc == 0) rc = pb_push(&pb, 0, 2250);
            if (rc == 0) rc = pb_push(&pb, 1, 560);
            break;
        case DIJUN_IR_PROTO_SONY_SIRC12:
            carrier_hz = 40000;
            rc = encode_sony_sirc(address, command, 12, &pb);
            break;
        case DIJUN_IR_PROTO_SONY_SIRC15:
            carrier_hz = 40000;
            rc = encode_sony_sirc(address, command, 15, &pb);
            break;
        case DIJUN_IR_PROTO_SONY_SIRC20:
            carrier_hz = 40000;
            rc = encode_sony_sirc(address, command, 20, &pb);
            break;
        case DIJUN_IR_PROTO_RC5:
            carrier_hz = 36000;
            rc = encode_rc5(address, command, &pb);
            break;
        case DIJUN_IR_PROTO_RC6:
            carrier_hz = 36000;
            rc = encode_rc6_mode0(address, command, &pb);
            break;
        case DIJUN_IR_PROTO_SAMSUNG32: {
            carrier_hz = 38000;
            uint32_t a = address & 0xffU;
            uint32_t c = command & 0xffU;
            uint32_t frame = a | (a << 8U) | (c << 16U) | (((~c) & 0xffU) << 24U);
            rc = encode_nec_common(frame, 4500, 4500, &pb);
            break;
        }
        default:
            pb_free(&pb);
            return -EINVAL;
    }

    if (rc != 0) {
        pb_free(&pb);
        return rc;
    }
    rc = dijun_ir_validate_request(carrier_hz, pb.data, pb.len);
    if (rc != 0) {
        pb_free(&pb);
        return rc;
    }

    out_wf->carrier_hz = carrier_hz;
    out_wf->duty_pct = DIJUN_IR_DEFAULT_DUTY_PCT;
    out_wf->emitter = DIJUN_IR_EMITTER_AUTO;
    out_wf->pulses = pb.data;
    out_wf->pulse_count = pb.len;
    return 0;
}

int dijun_ir_decode_pronto_hex(const char *pronto_str, struct dijun_ir_waveform *out_wf)
{
    if (pronto_str == NULL || out_wf == NULL) {
        return -EINVAL;
    }
    memset(out_wf, 0, sizeof(*out_wf));

    uint16_t words[DIJUN_IR_MAX_PATTERN_LEN + 4U];
    size_t nw = 0U;
    const char *p = pronto_str;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        if (nw >= (sizeof(words) / sizeof(words[0]))) {
            return -E2BIG;
        }
        char *endp = NULL;
        errno = 0;
        unsigned long v = strtoul(p, &endp, 16);
        if (errno != 0 || endp == p || v > 0xffffUL) {
            return -EINVAL;
        }
        if (*endp != '\0' && !isspace((unsigned char)*endp)) {
            return -EINVAL;
        }
        words[nw++] = (uint16_t)v;
        p = endp;
    }

    if (nw < 6U) {
        return -EINVAL;
    }
    /* Standard Pronto raw learned code type must be 0x0000 */
    if (words[0] != 0x0000U || words[1] == 0U) {
        return -ENOTSUP;
    }
    uint32_t once_pairs = words[2];
    uint32_t repeat_pairs = words[3];
    uint64_t need_words = 4ULL + ((uint64_t)once_pairs + (uint64_t)repeat_pairs) * 2ULL;
    if ((once_pairs + repeat_pairs) == 0U || need_words != (uint64_t)nw) {
        return -EINVAL;
    }
    uint32_t total_pulses = (once_pairs + repeat_pairs) * 2U;
    if (total_pulses > (uint32_t)DIJUN_IR_MAX_PATTERN_LEN) {
        return -E2BIG;
    }

    /* Pronto carrier frequency: F = 1 / (N * 0.241246e-6) = 4145146 / N Hz */
    uint32_t freq_u = (uint32_t)((4145146ULL + (uint64_t)(words[1] / 2U)) / (uint64_t)words[1]);
    if (freq_u < (uint32_t)DIJUN_IR_MIN_CARRIER_HZ || freq_u > (uint32_t)DIJUN_IR_MAX_CARRIER_HZ) {
        return -EINVAL;
    }

    int32_t *pulses = (int32_t *)calloc(total_pulses, sizeof(int32_t));
    if (pulses == NULL) {
        return -ENOMEM;
    }
    for (uint32_t i = 0U; i < total_pulses; ++i) {
        uint32_t ticks = words[4U + i];
        if (ticks == 0U) {
            free(pulses);
            return -EINVAL;
        }
        uint64_t us = ((uint64_t)ticks * 1000000ULL + (uint64_t)(freq_u / 2U)) / (uint64_t)freq_u;
        if (us < (uint64_t)DIJUN_IR_MIN_PULSE_US || us > (uint64_t)DIJUN_IR_MAX_PULSE_US) {
            free(pulses);
            return -EINVAL;
        }
        pulses[i] = (int32_t)us;
    }

    int vrc = dijun_ir_validate_request((int)freq_u, pulses, (int)total_pulses);
    if (vrc != 0) {
        free(pulses);
        return vrc;
    }
    out_wf->carrier_hz = (int32_t)freq_u;
    out_wf->duty_pct = DIJUN_IR_DEFAULT_DUTY_PCT;
    out_wf->emitter = DIJUN_IR_EMITTER_AUTO;
    out_wf->pulses = pulses;
    out_wf->pulse_count = (int)total_pulses;
    return 0;
}

int dijun_ir_parse_pulse_csv(int32_t carrier_hz, const char *csv,
                             struct dijun_ir_waveform *out_wf)
{
    if (csv == NULL || csv[0] == '\0' || out_wf == NULL) {
        return -EINVAL;
    }
    memset(out_wf, 0, sizeof(*out_wf));
    int32_t *pulses = (int32_t *)calloc(DIJUN_IR_MAX_PATTERN_LEN, sizeof(int32_t));
    if (pulses == NULL) {
        return -ENOMEM;
    }
    int cnt = 0;
    const char *p = csv;
    while (*p != '\0') {
        if (cnt >= DIJUN_IR_MAX_PATTERN_LEN) {
            free(pulses);
            return -E2BIG;
        }
        char *endp = NULL;
        errno = 0;
        long v = strtol(p, &endp, 10);
        if (errno != 0 || endp == p || v < DIJUN_IR_MIN_PULSE_US || v > DIJUN_IR_MAX_PULSE_US) {
            free(pulses);
            return -EINVAL;
        }
        pulses[cnt++] = (int32_t)v;
        if (*endp == ',') {
            p = endp + 1;
            if (*p == '\0') {
                free(pulses);
                return -EINVAL;
            }
        } else if (*endp == '\0') {
            break;
        } else {
            free(pulses);
            return -EINVAL;
        }
    }
    int vrc = dijun_ir_validate_request(carrier_hz, pulses, cnt);
    if (vrc != 0) {
        free(pulses);
        return vrc;
    }
    out_wf->carrier_hz = carrier_hz;
    out_wf->duty_pct = DIJUN_IR_DEFAULT_DUTY_PCT;
    out_wf->emitter = DIJUN_IR_EMITTER_AUTO;
    out_wf->pulses = pulses;
    out_wf->pulse_count = cnt;
    return 0;
}
