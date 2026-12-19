/* SPDX-License-Identifier: Apache-2.0 */
#include "jpeg_encoder.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

/* Exact cos((2*x + 1) * u * pi / 16) LUT to avoid dynamic libm dependency */
constexpr float kDctCos[8][8] = {
    { 1.00000000f,  1.00000000f,  1.00000000f,  1.00000000f,  1.00000000f,  1.00000000f,  1.00000000f,  1.00000000f},
    { 0.98078528f,  0.83146961f,  0.55557023f,  0.19509032f, -0.19509032f, -0.55557023f, -0.83146961f, -0.98078528f},
    { 0.92387953f,  0.38268343f, -0.38268343f, -0.92387953f, -0.92387953f, -0.38268343f,  0.38268343f,  0.92387953f},
    { 0.83146961f, -0.19509032f, -0.98078528f, -0.55557023f,  0.55557023f,  0.98078528f,  0.19509032f, -0.83146961f},
    { 0.70710678f, -0.70710678f, -0.70710678f,  0.70710678f,  0.70710678f, -0.70710678f, -0.70710678f,  0.70710678f},
    { 0.55557023f, -0.98078528f,  0.19509032f,  0.83146961f, -0.83146961f, -0.19509032f,  0.98078528f, -0.55557023f},
    { 0.38268343f, -0.92387953f,  0.92387953f, -0.38268343f, -0.38268343f,  0.92387953f, -0.92387953f,  0.38268343f},
    { 0.19509032f, -0.55557023f,  0.83146961f, -0.98078528f,  0.98078528f, -0.83146961f,  0.55557023f, -0.19509032f},
};

constexpr uint8_t kZigzag[64] = {
    0,  1,  5,  6, 14, 15, 27, 28,
    2,  4,  7, 13, 16, 26, 29, 42,
    3,  8, 12, 17, 25, 30, 41, 43,
    9, 11, 18, 24, 31, 40, 44, 53,
   10, 19, 23, 32, 39, 45, 52, 54,
   20, 22, 33, 38, 46, 51, 55, 60,
   21, 34, 37, 47, 50, 56, 59, 61,
   35, 36, 48, 49, 57, 58, 62, 63,
};

/* Standard ITU-T.81 Annex K luminance & chrominance quantization tables */
constexpr uint8_t kStdLumQuant[64] = {
    16, 11, 10, 16,  24,  40,  51,  61,
    12, 12, 14, 19,  26,  58,  60,  55,
    14, 13, 16, 24,  40,  57,  69,  56,
    14, 17, 22, 29,  51,  87,  80,  62,
    18, 22, 37, 56,  68, 109, 103,  77,
    24, 35, 55, 64,  81, 104, 113,  92,
    49, 64, 78, 87, 103, 121, 120, 101,
    72, 92, 95, 98, 112, 100, 103,  99,
};

constexpr uint8_t kStdChrQuant[64] = {
    17, 18, 24, 47, 99, 99, 99, 99,
    18, 21, 26, 66, 99, 99, 99, 99,
    24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
};

/* Standard ITU-T.81 Annex K Huffman tables */
constexpr uint8_t kDcLumNrcodes[17] = {0, 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0};
constexpr uint8_t kDcLumValues[12]  = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};

constexpr uint8_t kDcChrNrcodes[17] = {0, 0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0};
constexpr uint8_t kDcChrValues[12]  = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};

constexpr uint8_t kAcLumNrcodes[17] = {0, 0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d};
constexpr uint8_t kAcLumValues[162] = {
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
    0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
};

constexpr uint8_t kAcChrNrcodes[17] = {0, 0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77};
constexpr uint8_t kAcChrValues[162] = {
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0,
    0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26,
    0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5,
    0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3,
    0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
};

struct HuffEntry {
    uint16_t code;
    uint8_t  length;
};

struct BitWriter {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
    uint32_t bitbuf;
    int      bitcnt;
    bool     overflow;

    void PutByte(uint8_t b)
    {
        if (pos < cap) {
            buf[pos++] = b;
        } else {
            overflow = true;
        }
    }

    void PutBytes(const uint8_t *p, size_t n)
    {
        for (size_t i = 0; i < n; ++i) {
            PutByte(p[i]);
        }
    }

    void PutU16BE(uint16_t v)
    {
        PutByte(static_cast<uint8_t>((v >> 8) & 0xFFu));
        PutByte(static_cast<uint8_t>(v & 0xFFu));
    }

    void PutBits(uint16_t bits, int nbits)
    {
        bitbuf = (bitbuf << nbits) | static_cast<uint32_t>(bits & ((1u << nbits) - 1u));
        bitcnt += nbits;
        while (bitcnt >= 8) {
            bitcnt -= 8;
            uint8_t byte_out = static_cast<uint8_t>((bitbuf >> bitcnt) & 0xFFu);
            PutByte(byte_out);
            if (byte_out == 0xFFu) {
                PutByte(0x00u);
            }
        }
    }

    void FlushBits()
    {
        if (bitcnt > 0) {
            int pad = 8 - bitcnt;
            PutBits(static_cast<uint16_t>((1u << pad) - 1u), pad);
        }
    }
};

void BuildHuffTable(const uint8_t nrcodes[17], const uint8_t *values, HuffEntry table[256])
{
    memset(table, 0, sizeof(HuffEntry) * 256);
    uint16_t code = 0;
    size_t k = 0;
    for (int bits = 1; bits <= 16; ++bits) {
        for (int j = 0; j < nrcodes[bits]; ++j) {
            uint8_t sym = values[k++];
            table[sym].code = code;
            table[sym].length = static_cast<uint8_t>(bits);
            code++;
        }
        code <<= 1;
    }
}

void BuildScaledQuantTable(const uint8_t base[64], uint32_t quality, uint8_t out_zz[64])
{
    if (quality < 1u) {
        quality = 1u;
    }
    if (quality > 100u) {
        quality = 100u;
    }
    uint32_t scale = (quality < 50u) ? (5000u / quality) : (200u - quality * 2u);
    for (size_t i = 0; i < 64; ++i) {
        uint32_t v = (static_cast<uint32_t>(base[i]) * scale + 50u) / 100u;
        if (v < 1u) {
            v = 1u;
        }
        if (v > 255u) {
            v = 255u;
        }
        out_zz[kZigzag[i]] = static_cast<uint8_t>(v);
    }
}

void ComputeDctQuantize(const float block[64], const uint8_t quant_zz[64], int16_t out_du_zz[64])
{
    /* Exact separable 8x8 DCT using precomputed kDctCos LUT */
    static const float kInvSqrt2 = 0.7071067811865475f;

    float tmp[64];
    for (int y = 0; y < 8; ++y) {
        for (int u = 0; u < 8; ++u) {
            float sum = 0.0f;
            for (int x = 0; x < 8; ++x) {
                sum += block[y * 8 + x] * kDctCos[u][x];
            }
            float cu = (u == 0) ? kInvSqrt2 : 1.0f;
            tmp[y * 8 + u] = 0.5f * cu * sum;
        }
    }

    for (int v = 0; v < 8; ++v) {
        float cv = (v == 0) ? kInvSqrt2 : 1.0f;
        for (int u = 0; u < 8; ++u) {
            float sum = 0.0f;
            for (int y = 0; y < 8; ++y) {
                sum += tmp[y * 8 + u] * kDctCos[v][y];
            }
            float coeff = 0.5f * cv * sum;
            size_t zz = kZigzag[v * 8 + u];
            float q = static_cast<float>(quant_zz[zz]);
            out_du_zz[zz] = static_cast<int16_t>((coeff >= 0.0f) ? (coeff / q + 0.5f) : (coeff / q - 0.5f));
        }
    }
}

int BitLengthOfInt(int v)
{
    int a = (v < 0) ? -v : v;
    int bits = 0;
    while (a > 0) {
        a >>= 1;
        bits++;
    }
    return bits;
}

uint16_t EncodeSignedBits(int v, int nbits)
{
    if (v >= 0) {
        return static_cast<uint16_t>(v);
    }
    return static_cast<uint16_t>((1 << nbits) - 1 + v);
}

void EncodeDataUnit(
    BitWriter &bw,
    const float pixels[64],
    const uint8_t quant_zz[64],
    const HuffEntry dc_tbl[256],
    const HuffEntry ac_tbl[256],
    int16_t &prev_dc)
{
    int16_t du[64];
    ComputeDctQuantize(pixels, quant_zz, du);

    int diff = static_cast<int>(du[0]) - static_cast<int>(prev_dc);
    prev_dc = du[0];
    int dc_bits = BitLengthOfInt(diff);
    bw.PutBits(dc_tbl[dc_bits].code, dc_tbl[dc_bits].length);
    if (dc_bits > 0) {
        bw.PutBits(EncodeSignedBits(diff, dc_bits), dc_bits);
    }

    int last_nz = 63;
    while (last_nz > 0 && du[last_nz] == 0) {
        --last_nz;
    }

    int zero_run = 0;
    for (int i = 1; i <= last_nz; ++i) {
        if (du[i] == 0) {
            zero_run++;
            if (zero_run == 16) {
                bw.PutBits(ac_tbl[0xF0].code, ac_tbl[0xF0].length);
                zero_run = 0;
            }
        } else {
            int ac_bits = BitLengthOfInt(du[i]);
            uint8_t rs = static_cast<uint8_t>((zero_run << 4) | ac_bits);
            bw.PutBits(ac_tbl[rs].code, ac_tbl[rs].length);
            bw.PutBits(EncodeSignedBits(du[i], ac_bits), ac_bits);
            zero_run = 0;
        }
    }
    if (last_nz < 63) {
        bw.PutBits(ac_tbl[0x00].code, ac_tbl[0x00].length); /* EOB */
    }
}

void WriteDhtSegment(
    BitWriter &bw,
    uint8_t tc_th,
    const uint8_t nrcodes[17],
    const uint8_t *values,
    size_t val_len)
{
    bw.PutU16BE(0xFFC4u);
    bw.PutU16BE(static_cast<uint16_t>(2u + 1u + 16u + val_len));
    bw.PutByte(tc_th);
    bw.PutBytes(nrcodes + 1, 16);
    bw.PutBytes(values, val_len);
}

inline void PutU16LE(uint8_t *dst, uint16_t v)
{
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

inline void PutU32LE(uint8_t *dst, uint32_t v)
{
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void FormatExifDateTime(int64_t epoch_sec, char out20[20])
{
    /* Default deterministic timestamp 2026-11-22 12:00:00+08:00 if caller passes 0 */
    int64_t local_sec = (epoch_sec > 1577836800LL) ? (epoch_sec + 28800LL) : (1795320000LL + 28800LL);
    int64_t days = local_sec / 86400LL;
    int64_t rem = local_sec % 86400LL;
    if (rem < 0) {
        rem += 86400LL;
        days -= 1;
    }
    int64_t hh = rem / 3600LL;
    int64_t mm = (rem % 3600LL) / 60LL;
    int64_t ss = rem % 60LL;

    int64_t z = days + 719468LL;
    int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    uint32_t doe = static_cast<uint32_t>(z - era * 146097LL);
    uint32_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t y = static_cast<int64_t>(yoe) + era * 400LL;
    uint32_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    uint32_t mp = (5u * doy + 2u) / 153u;
    uint32_t d = doy - (153u * mp + 2u) / 5u + 1u;
    uint32_t m = mp + (mp < 10u ? 3u : static_cast<uint32_t>(-9));
    y += (m <= 2u) ? 1 : 0;

    auto put2 = [](char *p, int64_t val) {
        p[0] = static_cast<char>('0' + ((val / 10) % 10));
        p[1] = static_cast<char>('0' + (val % 10));
    };
    auto put4 = [](char *p, int64_t val) {
        p[0] = static_cast<char>('0' + ((val / 1000) % 10));
        p[1] = static_cast<char>('0' + ((val / 100) % 10));
        p[2] = static_cast<char>('0' + ((val / 10) % 10));
        p[3] = static_cast<char>('0' + (val % 10));
    };
    put4(out20 + 0, y);
    out20[4] = ':';
    put2(out20 + 5, static_cast<int64_t>(m));
    out20[7] = ':';
    put2(out20 + 8, static_cast<int64_t>(d));
    out20[10] = ' ';
    put2(out20 + 11, hh);
    out20[13] = ':';
    put2(out20 + 14, mm);
    out20[16] = ':';
    put2(out20 + 17, ss);
    out20[19] = '\0';
}

uint16_t OrientationDegToExif(int32_t deg)
{
    int32_t norm = ((deg % 360) + 360) % 360;
    if (norm == 90) return 6u;
    if (norm == 180) return 3u;
    if (norm == 270) return 8u;
    return 1u;
}

struct TiffWriter {
    uint8_t *buf;
    size_t   cap;
    size_t   arena_pos;

    size_t AppendBytes(const void *src, size_t n)
    {
        if (arena_pos + n > cap) {
            return 0u;
        }
        size_t off = arena_pos;
        memcpy(buf + off, src, n);
        arena_pos += n;
        if ((arena_pos & 1u) != 0u && arena_pos < cap) {
            buf[arena_pos++] = 0u;
        }
        return off;
    }

    size_t AppendRational(uint32_t num, uint32_t den)
    {
        uint8_t rat[8];
        PutU32LE(rat + 0, num);
        PutU32LE(rat + 4, den == 0u ? 1u : den);
        return AppendBytes(rat, 8u);
    }

    void WriteEntryInline(size_t entry_off, uint16_t tag, uint16_t type, uint32_t count, uint32_t val_le)
    {
        PutU16LE(buf + entry_off + 0u, tag);
        PutU16LE(buf + entry_off + 2u, type);
        PutU32LE(buf + entry_off + 4u, count);
        PutU32LE(buf + entry_off + 8u, val_le);
    }

    void WriteEntryRaw4(size_t entry_off, uint16_t tag, uint16_t type, uint32_t count, const uint8_t raw[4])
    {
        PutU16LE(buf + entry_off + 0u, tag);
        PutU16LE(buf + entry_off + 2u, type);
        PutU32LE(buf + entry_off + 4u, count);
        memcpy(buf + entry_off + 8u, raw, 4u);
    }
};

void WriteApp1ExifSegment(
    BitWriter &bw,
    uint32_t width,
    uint32_t height,
    const struct dijun_jpeg_exif_info *exif_in)
{
    struct dijun_jpeg_exif_info info{};
    if (exif_in) {
        info = *exif_in;
    }
    if (info.exposure_us == 0u) info.exposure_us = 10000u;
    if (info.iso_speed == 0u) info.iso_speed = 100u;
    if (info.focal_length_x100 == 0u) {
        if (info.sensor_id == 1u) info.focal_length_x100 = 260u;
        else if (info.sensor_id == 2u) info.focal_length_x100 = 200u;
        else if (info.sensor_id == 3u) info.focal_length_x100 = 2200u;
        else info.focal_length_x100 = 670u;
    }
    if (info.focal_35mm == 0u) {
        if (info.sensor_id == 1u) info.focal_35mm = 26u;
        else if (info.sensor_id == 2u) info.focal_35mm = 14u;
        else if (info.sensor_id == 3u) info.focal_35mm = 120u;
        else info.focal_35mm = 24u;
    }
    uint32_t fnum_x100 = 144u; /* OVX9100 f/1.44 */
    if (info.sensor_id == 1u) fnum_x100 = 200u;      /* OV32B f/2.00 */
    else if (info.sensor_id == 2u) fnum_x100 = 220u; /* S5KJN1 f/2.20 */
    else if (info.sensor_id == 3u) fnum_x100 = 250u; /* IMX858 f/2.50 */

    char dt[20];
    FormatExifDateTime(info.timestamp_sec, dt);
    uint16_t subsec_val = static_cast<uint16_t>(info.subsec_ms % 1000u);
    uint8_t subsec_ascii[4] = {
        static_cast<uint8_t>('0' + (subsec_val / 100u) % 10u),
        static_cast<uint8_t>('0' + (subsec_val / 10u) % 10u),
        static_cast<uint8_t>('0' + (subsec_val % 10u)),
        0u,
    };

    uint8_t tiff[768];
    memset(tiff, 0, sizeof(tiff));
    tiff[0] = 'I';
    tiff[1] = 'I';
    PutU16LE(tiff + 2u, 42u);
    PutU32LE(tiff + 4u, 8u);

    constexpr uint16_t kIfd0Cnt = 10u;
    constexpr uint16_t kExifCnt = 16u;
    constexpr size_t kIfd0Off = 8u;
    constexpr size_t kExifOff = kIfd0Off + 2u + kIfd0Cnt * 12u + 4u; /* 134 */
    constexpr size_t kArenaStart = kExifOff + 2u + kExifCnt * 12u + 4u; /* 332 */

    TiffWriter tw{tiff, sizeof(tiff), kArenaStart};
    size_t make_off = tw.AppendBytes("Xiaomi", 7u);
    size_t model_off = tw.AppendBytes("25042PN24C", 11u);
    size_t xres_off = tw.AppendRational(72u, 1u);
    size_t yres_off = tw.AppendRational(72u, 1u);
    size_t sw_off = tw.AppendBytes("dijun-hmos-r7", 14u);
    size_t dt_off = tw.AppendBytes(dt, 20u);
    size_t tz_off = tw.AppendBytes("+08:00", 7u);
    size_t exp_off = tw.AppendRational(info.exposure_us, 1000000u);
    size_t fnum_off = tw.AppendRational(fnum_x100, 100u);
    size_t focal_off = tw.AppendRational(info.focal_length_x100, 100u);

    /* IFD0 */
    PutU16LE(tiff + kIfd0Off, kIfd0Cnt);
    size_t e = kIfd0Off + 2u;
    tw.WriteEntryInline(e, 0x010Fu, 2u, 7u,  static_cast<uint32_t>(make_off));  e += 12u;
    tw.WriteEntryInline(e, 0x0110u, 2u, 11u, static_cast<uint32_t>(model_off)); e += 12u;
    tw.WriteEntryInline(e, 0x0112u, 3u, 1u,  OrientationDegToExif(info.orientation_deg)); e += 12u;
    tw.WriteEntryInline(e, 0x011Au, 5u, 1u,  static_cast<uint32_t>(xres_off));  e += 12u;
    tw.WriteEntryInline(e, 0x011Bu, 5u, 1u,  static_cast<uint32_t>(yres_off));  e += 12u;
    tw.WriteEntryInline(e, 0x0128u, 3u, 1u,  2u);                               e += 12u;
    tw.WriteEntryInline(e, 0x0131u, 2u, 14u, static_cast<uint32_t>(sw_off));    e += 12u;
    tw.WriteEntryInline(e, 0x0132u, 2u, 20u, static_cast<uint32_t>(dt_off));    e += 12u;
    tw.WriteEntryInline(e, 0x0213u, 3u, 1u,  1u);                               e += 12u;
    tw.WriteEntryInline(e, 0x8769u, 4u, 1u,  static_cast<uint32_t>(kExifOff));  e += 12u;
    PutU32LE(tiff + e, 0u);

    /* Exif SubIFD */
    PutU16LE(tiff + kExifOff, kExifCnt);
    e = kExifOff + 2u;
    static const uint8_t kExifVer[4] = {'0', '2', '3', '2'};
    static const uint8_t kCompCfg[4] = {1u, 2u, 3u, 0u};
    uint32_t iso_clamped = (info.iso_speed > 65535u) ? 65535u : info.iso_speed;
    tw.WriteEntryInline(e, 0x829Au, 5u, 1u,  static_cast<uint32_t>(exp_off));   e += 12u;
    tw.WriteEntryInline(e, 0x829Du, 5u, 1u,  static_cast<uint32_t>(fnum_off));  e += 12u;
    tw.WriteEntryInline(e, 0x8822u, 3u, 1u,  2u);                               e += 12u;
    tw.WriteEntryInline(e, 0x8827u, 3u, 1u,  iso_clamped);                      e += 12u;
    tw.WriteEntryRaw4  (e, 0x9000u, 7u, 4u,  kExifVer);                         e += 12u;
    tw.WriteEntryInline(e, 0x9003u, 2u, 20u, static_cast<uint32_t>(dt_off));    e += 12u;
    tw.WriteEntryInline(e, 0x9004u, 2u, 20u, static_cast<uint32_t>(dt_off));    e += 12u;
    tw.WriteEntryInline(e, 0x9010u, 2u, 7u,  static_cast<uint32_t>(tz_off));    e += 12u;
    tw.WriteEntryInline(e, 0x9011u, 2u, 7u,  static_cast<uint32_t>(tz_off));    e += 12u;
    tw.WriteEntryRaw4  (e, 0x9101u, 7u, 4u,  kCompCfg);                         e += 12u;
    tw.WriteEntryInline(e, 0x920Au, 5u, 1u,  static_cast<uint32_t>(focal_off)); e += 12u;
    tw.WriteEntryRaw4  (e, 0x9291u, 2u, 4u,  subsec_ascii);                     e += 12u;
    tw.WriteEntryInline(e, 0xA001u, 3u, 1u,  1u);                               e += 12u;
    tw.WriteEntryInline(e, 0xA002u, 4u, 1u,  width);                            e += 12u;
    tw.WriteEntryInline(e, 0xA003u, 4u, 1u,  height);                           e += 12u;
    tw.WriteEntryInline(e, 0xA405u, 3u, 1u,  info.focal_35mm);                  e += 12u;
    PutU32LE(tiff + e, 0u);

    static const uint8_t kExifSig[6] = {'E', 'x', 'i', 'f', 0u, 0u};
    uint16_t app1_len = static_cast<uint16_t>(2u + sizeof(kExifSig) + tw.arena_pos);
    bw.PutU16BE(0xFFE1u);
    bw.PutU16BE(app1_len);
    bw.PutBytes(kExifSig, sizeof(kExifSig));
    bw.PutBytes(tiff, tw.arena_pos);
}

} // namespace

int dijun_nv12_fill_isp_frame(
    uint8_t *nv12_buf,
    size_t buf_bytes,
    const struct dijun_isp_render_params *params)
{
    if (!nv12_buf || !params || params->width < 2u || params->height < 2u) {
        return -EINVAL;
    }
    uint32_t w = params->width;
    uint32_t h = params->height;
    if (params->want_p010 != 0u) {
        uint32_t stride_b = (params->stride >= w * 2u) ? params->stride : (w * 2u);
        size_t needed_p010 = static_cast<size_t>(stride_b) * static_cast<size_t>(h + h / 2u);
        if (buf_bytes < needed_p010) {
            return -ENOSPC;
        }
        uint32_t sid = (params->sensor_id < 5u) ? params->sensor_id : 0u;
        uint32_t base_luma10 = 144u + (sid * 96u) + ((params->exposure_us / 250u) & 0x7Fu);
        uint8_t *y_plane = nv12_buf;
        uint8_t *uv_plane = nv12_buf + static_cast<size_t>(stride_b) * h;
        static const uint16_t kSensorCb10[5][4] = {
            {512, 384, 640, 448},
            {592, 472, 688, 528},
            {416, 576, 352, 672},
            {464, 608, 560, 368},
            {536, 408, 616, 472},
        };
        static const uint16_t kSensorCr10[5][4] = {
            {512, 656, 440, 568},
            {448, 584, 392, 520},
            {600, 464, 696, 384},
            {672, 432, 536, 624},
            {496, 632, 456, 552},
        };
        uint32_t stripe_w = (w >= 4u) ? (w / 4u) : 1u;
        for (uint32_t row = 0; row < h; ++row) {
            auto *yr = reinterpret_cast<uint16_t *>(y_plane + static_cast<size_t>(row) * stride_b);
            uint32_t bar_shift = ((row + params->frame_number * 4u) >> 5) & 3u;
            for (uint32_t col = 0; col < w; ++col) {
                uint32_t zone = ((col / stripe_w) + bar_shift) & 3u;
                uint32_t luma10 = base_luma10 + zone * 144u + ((col + row + params->frame_number) & 31u);
                if (luma10 < 64u) luma10 = 64u;
                if (luma10 > 940u) luma10 = 940u;
                yr[col] = static_cast<uint16_t>(luma10 << 6);
            }
        }
        for (uint32_t row = 0; row < h / 2u; ++row) {
            auto *uvr = reinterpret_cast<uint16_t *>(uv_plane + static_cast<size_t>(row) * stride_b);
            uint32_t bar_shift = (((row * 2u) + params->frame_number * 4u) >> 5) & 3u;
            for (uint32_t col = 0; col < w / 2u; ++col) {
                uint32_t x2 = col * 2u;
                uint32_t zone = ((x2 / stripe_w) + bar_shift) & 3u;
                uint16_t cb10 = static_cast<uint16_t>(kSensorCb10[sid][zone] + ((col + row) & 3u));
                uint16_t cr10 = static_cast<uint16_t>(kSensorCr10[sid][zone] + ((col ^ row) & 3u));
                uvr[x2 + 0u] = static_cast<uint16_t>(cb10 << 6);
                uvr[x2 + 1u] = static_cast<uint16_t>(cr10 << 6);
            }
        }
        return 0;
    }
    uint32_t stride = (params->stride >= w) ? params->stride : w;
    size_t needed = static_cast<size_t>(stride) * static_cast<size_t>(h + h / 2u);
    if (buf_bytes < needed) {
        return -ENOSPC;
    }

    uint32_t sid = (params->sensor_id < 5u) ? params->sensor_id : 0u;
    uint32_t base_luma = 36u + (sid * 24u) + ((params->exposure_us / 1000u) & 0x1Fu);
    uint8_t *y_plane = nv12_buf;
    uint8_t *uv_plane = nv12_buf + static_cast<size_t>(stride) * h;

    /* Sensor-specific color bar palette (Cb, Cr) so front/rear/UW/tele sensors stay visibly distinct */
    static const uint8_t kSensorCb[5][4] = {
        {128, 96, 160, 112},  /* 0: ovx9100 back main: warm/neutral studio */
        {148, 118, 172, 132}, /* 1: ov32b front: cool portrait tint */
        {104, 144, 88, 168},  /* 2: s5kjn1 ultra-wide */
        {116, 152, 140, 92},  /* 3: imx858 tele */
        {134, 102, 154, 118}, /* 4: ovx9100_wide aux */
    };
    static const uint8_t kSensorCr[5][4] = {
        {128, 164, 110, 142},
        {112, 146, 98, 130},
        {150, 116, 174, 96},
        {168, 108, 134, 156},
        {124, 158, 114, 138},
    };

    uint32_t stripe_w = (w >= 4u) ? (w / 4u) : 1u;
    bool has_crop = (params->crop_w > 0u && params->crop_h > 0u);
    uint32_t cx0 = params->crop_x;
    uint32_t cy0 = params->crop_y;
    uint32_t cx1 = cx0 + params->crop_w;
    uint32_t cy1 = cy0 + params->crop_h;

    for (uint32_t row = 0; row < h; ++row) {
        uint8_t *yr = y_plane + static_cast<size_t>(row) * stride;
        uint32_t bar_shift = ((row + params->frame_number * 4u) >> 5) & 3u;
        for (uint32_t col = 0; col < w; ++col) {
            uint32_t zone = ((col / stripe_w) + bar_shift) & 3u;
            uint32_t luma = (base_luma + zone * 36u + ((col ^ row) & 7u)) & 0xFFu;
            if (luma < 16u) {
                luma = 16u;
            } else if (luma > 235u) {
                luma = 235u;
            }
            /* Stamp crop ROI border in high-contrast white/dark pixels */
            if (has_crop && col >= cx0 && col < cx1 && row >= cy0 && row < cy1) {
                bool border = (col - cx0 < 2u || cx1 - col <= 2u || row - cy0 < 2u || cy1 - row <= 2u);
                if (border) {
                    luma = 235u;
                }
            }
            yr[col] = static_cast<uint8_t>(luma);
        }
        /* Stamp frame number & 3A indicator bar on bottom 4 rows */
        if (row >= h - 4u && w >= 16u) {
            for (uint32_t bit = 0; bit < 16u && bit * 4u + 3u < w; ++bit) {
                uint32_t val = (((params->frame_number >> bit) & 1u) != 0u) ? 235u : 24u;
                for (uint32_t k = 0; k < 4u; ++k) {
                    yr[bit * 4u + k] = static_cast<uint8_t>(val);
                }
            }
        }
    }

    for (uint32_t row = 0; row < h / 2u; ++row) {
        uint8_t *uvr = uv_plane + static_cast<size_t>(row) * stride;
        uint32_t bar_shift = (((row * 2u) + params->frame_number * 4u) >> 5) & 3u;
        for (uint32_t col = 0; col < w / 2u; ++col) {
            uint32_t x2 = col * 2u;
            uint32_t zone = ((x2 / stripe_w) + bar_shift) & 3u;
            uvr[x2 + 0u] = kSensorCb[sid][zone];
            uvr[x2 + 1u] = kSensorCr[sid][zone];
        }
    }
    return 0;
}

int dijun_nv12_encode_jpeg_with_exif(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint32_t quality,
    const struct dijun_jpeg_exif_info *exif,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (!nv12_buf || !out_buf || !out_len || width < 2u || height < 2u || (width & 1u) != 0u || (height & 1u) != 0u) {
        return -EINVAL;
    }
    if (stride < width) {
        stride = width;
    }
    *out_len = 0;

    uint8_t lum_q_zz[64];
    uint8_t chr_q_zz[64];
    BuildScaledQuantTable(kStdLumQuant, quality, lum_q_zz);
    BuildScaledQuantTable(kStdChrQuant, quality, chr_q_zz);

    HuffEntry dc_lum[256], dc_chr[256], ac_lum[256], ac_chr[256];
    BuildHuffTable(kDcLumNrcodes, kDcLumValues, dc_lum);
    BuildHuffTable(kDcChrNrcodes, kDcChrValues, dc_chr);
    BuildHuffTable(kAcLumNrcodes, kAcLumValues, ac_lum);
    BuildHuffTable(kAcChrNrcodes, kAcChrValues, ac_chr);

    BitWriter bw{};
    bw.buf = out_buf;
    bw.cap = out_cap;

    /* SOI + APP0 JFIF + APP1 EXIF */
    bw.PutU16BE(0xFFD8u);
    static const uint8_t kApp0[18] = {
        0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00
    };
    bw.PutBytes(kApp0, sizeof(kApp0));
    WriteApp1ExifSegment(bw, width, height, exif);

    /* DQT 0 (Lum) and DQT 1 (Chr) */
    bw.PutU16BE(0xFFDBu);
    bw.PutU16BE(67u);
    bw.PutByte(0x00u);
    bw.PutBytes(lum_q_zz, 64);

    bw.PutU16BE(0xFFDBu);
    bw.PutU16BE(67u);
    bw.PutByte(0x01u);
    bw.PutBytes(chr_q_zz, 64);

    /* SOF0 Baseline DCT, 3 components (4:2:0 Y=2x2, Cb=1x1, Cr=1x1) */
    bw.PutU16BE(0xFFC0u);
    bw.PutU16BE(17u);
    bw.PutByte(8u);
    bw.PutU16BE(static_cast<uint16_t>(height));
    bw.PutU16BE(static_cast<uint16_t>(width));
    bw.PutByte(3u);
    bw.PutByte(1u); bw.PutByte(0x22u); bw.PutByte(0u);
    bw.PutByte(2u); bw.PutByte(0x11u); bw.PutByte(1u);
    bw.PutByte(3u); bw.PutByte(0x11u); bw.PutByte(1u);

    /* DHT */
    WriteDhtSegment(bw, 0x00u, kDcLumNrcodes, kDcLumValues, sizeof(kDcLumValues));
    WriteDhtSegment(bw, 0x10u, kAcLumNrcodes, kAcLumValues, sizeof(kAcLumValues));
    WriteDhtSegment(bw, 0x01u, kDcChrNrcodes, kDcChrValues, sizeof(kDcChrValues));
    WriteDhtSegment(bw, 0x11u, kAcChrNrcodes, kAcChrValues, sizeof(kAcChrValues));

    /* SOS */
    bw.PutU16BE(0xFFDAu);
    bw.PutU16BE(12u);
    bw.PutByte(3u);
    bw.PutByte(1u); bw.PutByte(0x00u);
    bw.PutByte(2u); bw.PutByte(0x11u);
    bw.PutByte(3u); bw.PutByte(0x11u);
    bw.PutByte(0u); bw.PutByte(63u); bw.PutByte(0u);

    const uint8_t *y_plane = nv12_buf;
    const uint8_t *uv_plane = nv12_buf + static_cast<size_t>(stride) * height;
    uint32_t mcu_cols = (width + 15u) / 16u;
    uint32_t mcu_rows = (height + 15u) / 16u;

    int16_t prev_y = 0, prev_cb = 0, prev_cr = 0;
    float du_y[64], du_cb[64], du_cr[64];

    for (uint32_t my = 0; my < mcu_rows && !bw.overflow; ++my) {
        for (uint32_t mx = 0; mx < mcu_cols && !bw.overflow; ++mx) {
            uint32_t x_base = mx * 16u;
            uint32_t y_base = my * 16u;
            /* 4 luminance 8x8 blocks: (0,0), (8,0), (0,8), (8,8) */
            for (uint32_t sub = 0; sub < 4u; ++sub) {
                uint32_t sx = x_base + ((sub & 1u) * 8u);
                uint32_t sy = y_base + (((sub >> 1) & 1u) * 8u);
                for (uint32_t dy = 0; dy < 8u; ++dy) {
                    uint32_t py = (sy + dy < height) ? (sy + dy) : (height - 1u);
                    const uint8_t *yr = y_plane + static_cast<size_t>(py) * stride;
                    for (uint32_t dx = 0; dx < 8u; ++dx) {
                        uint32_t px = (sx + dx < width) ? (sx + dx) : (width - 1u);
                        du_y[dy * 8u + dx] = static_cast<float>(yr[px]) - 128.0f;
                    }
                }
                EncodeDataUnit(bw, du_y, lum_q_zz, dc_lum, ac_lum, prev_y);
            }

            /* 1 Cb + 1 Cr 8x8 blocks subsampled 2x2 */
            uint32_t uv_h = height / 2u;
            uint32_t uv_w = width / 2u;
            for (uint32_t dy = 0; dy < 8u; ++dy) {
                uint32_t cy = ((y_base / 2u) + dy < uv_h) ? ((y_base / 2u) + dy) : (uv_h - 1u);
                const uint8_t *uvr = uv_plane + static_cast<size_t>(cy) * stride;
                for (uint32_t dx = 0; dx < 8u; ++dx) {
                    uint32_t cx = ((x_base / 2u) + dx < uv_w) ? ((x_base / 2u) + dx) : (uv_w - 1u);
                    du_cb[dy * 8u + dx] = static_cast<float>(uvr[cx * 2u + 0u]) - 128.0f;
                    du_cr[dy * 8u + dx] = static_cast<float>(uvr[cx * 2u + 1u]) - 128.0f;
                }
            }
            EncodeDataUnit(bw, du_cb, chr_q_zz, dc_chr, ac_chr, prev_cb);
            EncodeDataUnit(bw, du_cr, chr_q_zz, dc_chr, ac_chr, prev_cr);
        }
    }

    bw.FlushBits();
    bw.PutU16BE(0xFFD9u); /* EOI */
    if (bw.overflow) {
        return -ENOSPC;
    }
    *out_len = bw.pos;
    return 0;
}

int dijun_nv12_encode_baseline_jpeg(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint32_t quality,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    return dijun_nv12_encode_jpeg_with_exif(
        nv12_buf, width, height, stride, quality, nullptr, out_buf, out_cap, out_len);
}

namespace {

int WriteDngIfd0Header(
    uint32_t width,
    uint32_t height,
    const char *sw_tag,
    const struct dijun_dng_meta_info &meta,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_strip_off,
    size_t *out_strip_bytes)
{
    if (width < 2u || height < 2u || (width & 1u) != 0u || (height & 1u) != 0u ||
        width > 16384u || height > 16384u || !out_buf || !out_strip_off || !out_strip_bytes) {
        return -EINVAL;
    }
    if (meta.white_level == 0u || meta.white_level > 65535u) {
        return -EINVAL;
    }
    for (int i = 0; i < 4; ++i) {
        if (meta.black_level[i] >= meta.white_level) {
            return -EINVAL;
        }
    }
    const uint64_t strip_bytes_u64 =
        static_cast<uint64_t>(width) * static_cast<uint64_t>(height) * 2ULL;
    if (strip_bytes_u64 == 0ULL || strip_bytes_u64 > 0x7FFFFFFFULL) {
        return -EINVAL;
    }
    const size_t strip_bytes = static_cast<size_t>(strip_bytes_u64);
    constexpr uint16_t kIfdCount = 29u;
    constexpr size_t kIfdOff = 8u;
    constexpr size_t kArenaStart = kIfdOff + 2u + static_cast<size_t>(kIfdCount) * 12u + 4u; /* 362 */
    constexpr size_t kHeaderCap = 1024u;
    if (out_cap < kHeaderCap || strip_bytes > out_cap - kHeaderCap) {
        return -ENOSPC;
    }

    memset(out_buf, 0, kHeaderCap);
    /* Little-Endian TIFF/EP DNG header: 'I','I', 0x002A, offset=8 */
    out_buf[0] = 'I';
    out_buf[1] = 'I';
    PutU16LE(out_buf + 2u, 42u);
    PutU32LE(out_buf + 4u, static_cast<uint32_t>(kIfdOff));

    char dt[20];
    FormatExifDateTime(meta.exif.timestamp_sec, dt);

    const char *sw = (sw_tag && sw_tag[0]) ? sw_tag : "dijun-hmos-m05";
    const size_t sw_len = strlen(sw) + 1u;

    TiffWriter tw{out_buf, kHeaderCap, kArenaStart};
    const size_t make_off = tw.AppendBytes("Xiaomi", 7u);
    const size_t model_off = tw.AppendBytes("25042PN24C", 11u);
    const size_t sw_off = tw.AppendBytes(sw, sw_len);
    const size_t dt_off = tw.AppendBytes(dt, 20u);
    const size_t exp_off = tw.AppendRational(meta.exif.exposure_us, 1000000u);
    const size_t unique_model_off = tw.AppendBytes("Xiaomi 15S Pro", 15u);

    /* BlackLevel (4 x LONG) */
    uint8_t bl_raw[16];
    for (int i = 0; i < 4; ++i) {
        PutU32LE(bl_raw + static_cast<size_t>(i) * 4u, meta.black_level[i]);
    }
    const size_t bl_off = tw.AppendBytes(bl_raw, sizeof(bl_raw));

    /* ColorMatrix1 (9 x SRATIONAL, calibrated D65 XYZ -> linear sensor matrix * 10000) */
    static const int32_t kCm1Num[9] = {
        6842, -1935,  -612,
       -4210, 12180,  2285,
        -790,  1640,  6420,
    };
    uint8_t cm1_raw[72];
    for (int i = 0; i < 9; ++i) {
        PutU32LE(cm1_raw + static_cast<size_t>(i) * 8u + 0u, static_cast<uint32_t>(kCm1Num[i]));
        PutU32LE(cm1_raw + static_cast<size_t>(i) * 8u + 4u, 10000u);
    }
    const size_t cm1_off = tw.AppendBytes(cm1_raw, sizeof(cm1_raw));

    /* AsShotNeutral (3 x RATIONAL) */
    uint8_t asn_raw[24];
    for (int i = 0; i < 3; ++i) {
        PutU32LE(asn_raw + static_cast<size_t>(i) * 8u + 0u, meta.as_shot_neutral_num[i]);
        PutU32LE(asn_raw + static_cast<size_t>(i) * 8u + 4u, meta.as_shot_neutral_den[i]);
    }
    const size_t asn_off = tw.AppendBytes(asn_raw, sizeof(asn_raw));

    /* ActiveArea (4 x LONG: top, left, bottom, right) */
    uint8_t aa_raw[16];
    PutU32LE(aa_raw + 0u, 0u);
    PutU32LE(aa_raw + 4u, 0u);
    PutU32LE(aa_raw + 8u, height);
    PutU32LE(aa_raw + 12u, width);
    const size_t aa_off = tw.AppendBytes(aa_raw, sizeof(aa_raw));

    /* Align pixel strip offset to 16 bytes */
    const size_t strip_off = (tw.arena_pos + 15u) & ~static_cast<size_t>(15u);
    if (strip_off > kHeaderCap || strip_off > out_cap || strip_bytes > out_cap - strip_off) {
        return -ENOSPC;
    }

    /* CFA pattern bytes: 0=Red, 1=Green, 2=Blue */
    static const uint8_t kCfaPatterns[4][4] = {
        {2u, 1u, 1u, 0u}, /* 0: BGGR */
        {1u, 2u, 0u, 1u}, /* 1: GBRG */
        {1u, 0u, 2u, 1u}, /* 2: GRBG */
        {0u, 1u, 1u, 2u}, /* 3: RGGB */
    };
    const uint8_t *cfa = kCfaPatterns[(meta.cfa_pattern <= 3u) ? meta.cfa_pattern : 3u];
    const uint8_t cfa_dim[4] = {2u, 0u, 2u, 0u}; /* SHORT[2] = {2, 2} LE */
    const uint8_t dng_ver[4] = {1u, 4u, 0u, 0u};
    const uint8_t dng_bver[4] = {1u, 1u, 0u, 0u};
    const uint32_t iso_clamped = (meta.exif.iso_speed > 65535u) ? 65535u : meta.exif.iso_speed;

    /* IFD0 entries MUST be strictly ascending by tag ID per TIFF 6.0 / DNG 1.4 */
    PutU16LE(out_buf + kIfdOff, kIfdCount);
    size_t e = kIfdOff + 2u;
    tw.WriteEntryInline(e, 0x00FEu, 4u, 1u,  0u);                                          e += 12u; /* NewSubfileType */
    tw.WriteEntryInline(e, 0x0100u, 4u, 1u,  width);                                       e += 12u; /* ImageWidth */
    tw.WriteEntryInline(e, 0x0101u, 4u, 1u,  height);                                      e += 12u; /* ImageLength */
    tw.WriteEntryInline(e, 0x0102u, 3u, 1u,  16u);                                         e += 12u; /* BitsPerSample */
    tw.WriteEntryInline(e, 0x0103u, 3u, 1u,  1u);                                          e += 12u; /* Compression=None */
    tw.WriteEntryInline(e, 0x0106u, 3u, 1u,  32803u);                                      e += 12u; /* Photometric=CFA */
    tw.WriteEntryInline(e, 0x010Fu, 2u, 7u,  static_cast<uint32_t>(make_off));             e += 12u; /* Make */
    tw.WriteEntryInline(e, 0x0110u, 2u, 11u, static_cast<uint32_t>(model_off));            e += 12u; /* Model */
    tw.WriteEntryInline(e, 0x0111u, 4u, 1u,  static_cast<uint32_t>(strip_off));            e += 12u; /* StripOffsets */
    tw.WriteEntryInline(e, 0x0112u, 3u, 1u,  OrientationDegToExif(meta.exif.orientation_deg)); e += 12u; /* Orientation */
    tw.WriteEntryInline(e, 0x0115u, 3u, 1u,  1u);                                          e += 12u; /* SamplesPerPixel */
    tw.WriteEntryInline(e, 0x0116u, 4u, 1u,  height);                                      e += 12u; /* RowsPerStrip */
    tw.WriteEntryInline(e, 0x0117u, 4u, 1u,  static_cast<uint32_t>(strip_bytes));          e += 12u; /* StripByteCounts */
    tw.WriteEntryInline(e, 0x0131u, 2u, static_cast<uint32_t>(sw_len), static_cast<uint32_t>(sw_off)); e += 12u; /* Software */
    tw.WriteEntryInline(e, 0x0132u, 2u, 20u, static_cast<uint32_t>(dt_off));               e += 12u; /* DateTime */
    tw.WriteEntryRaw4  (e, 0x828Du, 3u, 2u,  cfa_dim);                                     e += 12u; /* CFARepeatPatternDim */
    tw.WriteEntryRaw4  (e, 0x828Eu, 1u, 4u,  cfa);                                         e += 12u; /* CFAPattern */
    tw.WriteEntryInline(e, 0x829Au, 5u, 1u,  static_cast<uint32_t>(exp_off));              e += 12u; /* ExposureTime */
    tw.WriteEntryInline(e, 0x8827u, 3u, 1u,  iso_clamped);                                 e += 12u; /* ISOSpeedRatings */
    tw.WriteEntryRaw4  (e, 0xC612u, 1u, 4u,  dng_ver);                                     e += 12u; /* DNGVersion 1.4.0.0 */
    tw.WriteEntryRaw4  (e, 0xC613u, 1u, 4u,  dng_bver);                                    e += 12u; /* DNGBackwardVersion 1.1.0.0 */
    tw.WriteEntryInline(e, 0xC614u, 2u, 15u, static_cast<uint32_t>(unique_model_off));     e += 12u; /* UniqueCameraModel */
    tw.WriteEntryRaw4  (e, 0xC619u, 3u, 2u,  cfa_dim);                                     e += 12u; /* BlackLevelRepeatDim {2,2} */
    tw.WriteEntryInline(e, 0xC61Au, 4u, 4u,  static_cast<uint32_t>(bl_off));               e += 12u; /* BlackLevel */
    tw.WriteEntryInline(e, 0xC61Du, 4u, 1u,  meta.white_level);                            e += 12u; /* WhiteLevel */
    tw.WriteEntryInline(e, 0xC621u, 10u, 9u, static_cast<uint32_t>(cm1_off));              e += 12u; /* ColorMatrix1 */
    tw.WriteEntryInline(e, 0xC628u, 5u, 3u,  static_cast<uint32_t>(asn_off));              e += 12u; /* AsShotNeutral */
    tw.WriteEntryInline(e, 0xC65Au, 3u, 1u,  21u);                                         e += 12u; /* CalibrationIlluminant1=D65 */
    tw.WriteEntryInline(e, 0xC68Du, 4u, 4u,  static_cast<uint32_t>(aa_off));               e += 12u; /* ActiveArea */
    PutU32LE(out_buf + e, 0u);

    *out_strip_off = strip_off;
    *out_strip_bytes = strip_bytes;
    return 0;
}

void NormalizeDngMeta(struct dijun_dng_meta_info &meta, uint32_t def_white_level, uint32_t def_black_level)
{
    if (meta.exif.exposure_us == 0u) meta.exif.exposure_us = 10000u;
    if (meta.exif.iso_speed == 0u) meta.exif.iso_speed = 100u;
    if (meta.cfa_pattern > 3u) meta.cfa_pattern = 3u;
    if (meta.white_level == 0u) meta.white_level = def_white_level;
    bool bl_nonzero = false;
    for (int i = 0; i < 4; ++i) {
        if (meta.black_level[i] != 0u) bl_nonzero = true;
    }
    if (!bl_nonzero) {
        const uint32_t bl = (def_black_level < meta.white_level) ? def_black_level : 0u;
        for (int i = 0; i < 4; ++i) meta.black_level[i] = bl;
    }
    bool neutral_ok = true;
    for (int i = 0; i < 3; ++i) {
        if (meta.as_shot_neutral_num[i] == 0u || meta.as_shot_neutral_den[i] == 0u) {
            neutral_ok = false;
        }
    }
    if (!neutral_ok) {
        meta.as_shot_neutral_num[0] = 540u;  meta.as_shot_neutral_den[0] = 1000u;
        meta.as_shot_neutral_num[1] = 1000u; meta.as_shot_neutral_den[1] = 1000u;
        meta.as_shot_neutral_num[2] = 606u;  meta.as_shot_neutral_den[2] = 1000u;
    }
}

/* Compact 5x7 uppercase bitmap font (7 rows, bits [4..0] left-to-right) for optional Hald8Color frame */
void LookupGlyph5x7(char ch, uint8_t rows[7])
{
    memset(rows, 0, 7u);
    if (ch >= 'a' && ch <= 'z') {
        ch = static_cast<char>(ch - 'a' + 'A');
    }
    struct Glyph { char c; uint8_t r[7]; };
    static const Glyph kFont[] = {
        {'0', {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E}},
        {'1', {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E}},
        {'2', {0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F}},
        {'3', {0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E}},
        {'4', {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02}},
        {'5', {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E}},
        {'6', {0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E}},
        {'7', {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08}},
        {'8', {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E}},
        {'9', {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x1C}},
        {'A', {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11}},
        {'B', {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E}},
        {'C', {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E}},
        {'D', {0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E}},
        {'E', {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F}},
        {'F', {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10}},
        {'G', {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F}},
        {'H', {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11}},
        {'I', {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E}},
        {'J', {0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C}},
        {'K', {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11}},
        {'L', {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F}},
        {'M', {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11}},
        {'N', {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11}},
        {'O', {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E}},
        {'P', {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10}},
        {'Q', {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D}},
        {'R', {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11}},
        {'S', {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E}},
        {'T', {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04}},
        {'U', {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E}},
        {'V', {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04}},
        {'W', {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11}},
        {'X', {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11}},
        {'Y', {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04}},
        {'Z', {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F}},
        {'.', {0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C}},
        {'/', {0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10}},
        {':', {0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00}},
        {'-', {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00}},
        {'|', {0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04}},
        {'+', {0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00}},
        {'_', {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F}},
    };
    for (size_t i = 0u; i < sizeof(kFont) / sizeof(kFont[0]); ++i) {
        if (kFont[i].c == ch) {
            memcpy(rows, kFont[i].r, 7u);
            return;
        }
    }
}

void DrawTextNv12Y(
    uint8_t *y_plane,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    uint32_t start_x,
    uint32_t start_y,
    uint32_t scale,
    uint8_t y_val,
    const char *text)
{
    if (!text || scale == 0u) return;
    uint32_t cx = start_x;
    for (size_t i = 0u; text[i] != '\0'; ++i) {
        if (cx >= width) break;
        uint8_t g[7];
        LookupGlyph5x7(text[i], g);
        for (uint32_t ry = 0u; ry < 7u; ++ry) {
            const uint8_t bits = g[ry];
            if (bits == 0u) continue;
            for (uint32_t sy = 0u; sy < scale; ++sy) {
                const uint32_t py = start_y + ry * scale + sy;
                if (py >= height) break;
                uint8_t *row = y_plane + static_cast<size_t>(py) * stride;
                for (uint32_t rx = 0u; rx < 5u; ++rx) {
                    if ((bits & (0x10u >> rx)) == 0u) continue;
                    for (uint32_t sx = 0u; sx < scale; ++sx) {
                        const uint32_t px = cx + rx * scale + sx;
                        if (px < width) {
                            row[px] = y_val;
                        }
                    }
                }
            }
        }
        cx += 6u * scale;
    }
}

} // namespace

int dijun_raw16_encode_bayer_dng(
    const uint8_t *raw16_bytes,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride_bytes,
    const struct dijun_dng_meta_info *dng_meta,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (out_len) *out_len = 0u;
    if (!raw16_bytes || !out_buf || !out_len || width < 2u || height < 2u ||
        (width & 1u) != 0u || (height & 1u) != 0u || width > 16384u || height > 16384u) {
        return -EINVAL;
    }
    const size_t active_row_bytes = static_cast<size_t>(width) * 2u;
    const size_t src_stride = (row_stride_bytes == 0u) ? active_row_bytes : static_cast<size_t>(row_stride_bytes);
    if (src_stride < active_row_bytes) {
        return -EINVAL;
    }

    struct dijun_dng_meta_info meta{};
    if (dng_meta) {
        meta = *dng_meta;
    } else {
        meta.cfa_pattern = 3u; /* RGGB */
    }
    /* Authentic 14-bit UltraRAW defaults: WhiteLevel = 16383 (0x3FFF), OB BlackLevel = 1024 */
    NormalizeDngMeta(meta, 16383u, 1024u);

    size_t strip_off = 0u;
    size_t strip_bytes = 0u;
    int hrc = WriteDngIfd0Header(width, height, "dijun-hmos-m05", meta, out_buf, out_cap, &strip_off, &strip_bytes);
    if (hrc != 0) {
        return hrc;
    }

    /* Copy exact hardware HAL_PIXEL_FORMAT_RAW16 little-endian Bayer samples row-by-row */
    uint8_t *raw_dst = out_buf + strip_off;
    for (uint32_t y = 0u; y < height; ++y) {
        const uint8_t *sr = raw16_bytes + static_cast<size_t>(y) * src_stride;
        uint8_t *dr = raw_dst + static_cast<size_t>(y) * active_row_bytes;
        memcpy(dr, sr, active_row_bytes);
    }

    *out_len = strip_off + strip_bytes;
    return 0;
}

int dijun_nv12_encode_bayer_dng(
    const uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    const struct dijun_dng_meta_info *dng_meta,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len)
{
    if (out_len) *out_len = 0u;
    if (!nv12_buf || !out_buf || !out_len || width < 2u || height < 2u ||
        (width & 1u) != 0u || (height & 1u) != 0u || width > 16384u || height > 16384u) {
        return -EINVAL;
    }
    if (stride < width) {
        stride = width;
    }

    struct dijun_dng_meta_info meta{};
    if (dng_meta) {
        meta = *dng_meta;
    } else {
        meta.cfa_pattern = 3u; /* RGGB */
    }
    NormalizeDngMeta(meta, 1023u, 64u);

    size_t strip_off = 0u;
    size_t strip_bytes = 0u;
    int hrc = WriteDngIfd0Header(width, height, "dijun-hmos-w46", meta, out_buf, out_cap, &strip_off, &strip_bytes);
    if (hrc != 0) {
        return hrc;
    }

    static const uint8_t kCfaPatterns[4][4] = {
        {2u, 1u, 1u, 0u}, /* 0: BGGR */
        {1u, 2u, 0u, 1u}, /* 1: GBRG */
        {1u, 0u, 2u, 1u}, /* 2: GRBG */
        {0u, 1u, 1u, 2u}, /* 3: RGGB */
    };
    const uint8_t *cfa = kCfaPatterns[meta.cfa_pattern];

    /* Legacy test-only synthetic NV12->Bayer conversion (unreachable from production capture) */
    const uint8_t *y_plane = nv12_buf;
    const uint8_t *uv_plane = nv12_buf + static_cast<size_t>(stride) * height;
    uint8_t *raw_dst = out_buf + strip_off;
    const uint32_t span = (meta.white_level > meta.black_level[0])
                              ? (meta.white_level - meta.black_level[0])
                              : 959u;

    for (uint32_t y = 0u; y < height; ++y) {
        const uint8_t *yr = y_plane + static_cast<size_t>(y) * stride;
        const uint8_t *uvr = uv_plane + static_cast<size_t>(y >> 1) * stride;
        uint8_t *dr = raw_dst + static_cast<size_t>(y) * width * 2u;
        const uint32_t cfa_row = (y & 1u) << 1;
        for (uint32_t x = 0u; x < width; ++x) {
            const int32_t yv = static_cast<int32_t>(yr[x]);
            const uint32_t uvx = x & ~1u;
            const int32_t cb = static_cast<int32_t>(uvr[uvx + 0u]) - 128;
            const int32_t cr = static_cast<int32_t>(uvr[uvx + 1u]) - 128;
            const uint32_t cfa_idx = cfa_row | (x & 1u);
            const uint8_t ch = cfa[cfa_idx]; /* 0=R, 1=G, 2=B */
            int32_t c8 = yv;
            if (ch == 0u) {
                c8 = yv + ((359 * cr) >> 8);
            } else if (ch == 1u) {
                c8 = yv - ((88 * cb + 183 * cr) >> 8);
            } else {
                c8 = yv + ((454 * cb) >> 8);
            }
            if (c8 < 0) c8 = 0;
            if (c8 > 255) c8 = 255;
            const uint32_t bl = meta.black_level[cfa_idx];
            uint32_t raw16 = bl + (static_cast<uint32_t>(c8) * span + 127u) / 255u;
            if (raw16 > meta.white_level) raw16 = meta.white_level;
            PutU16LE(dr + static_cast<size_t>(x) * 2u, static_cast<uint16_t>(raw16));
        }
    }

    *out_len = strip_off + strip_bytes;
    return 0;
}

void dijun_load_hald8_color_watermark_config(struct dijun_watermark_cfg *out_cfg)
{
    if (!out_cfg) return;
    memset(out_cfg, 0, sizeof(*out_cfg));
    static const char kDefLabel[] = "XIAOMI 15S PRO | HALD8_COLOR";
    memcpy(out_cfg->label, kDefLabel, sizeof(kDefLabel));

    const char *path = getenv("DIJUN_HALD8_COLOR_WATERMARK_CONF");
    if (!path || !path[0]) {
        path = "/data/vendor/dijun/hald8_color_watermark.conf";
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 4096) {
        close(fd);
        return;
    }
    const size_t flen = static_cast<size_t>(st.st_size);
    char *buf = static_cast<char *>(malloc(flen + 1u));
    if (!buf) {
        close(fd);
        return;
    }
    size_t rd = 0u;
    while (rd < flen) {
        ssize_t r = read(fd, buf + rd, flen - rd);
        if (r > 0) rd += static_cast<size_t>(r);
        else if (r < 0 && errno == EINTR) continue;
        else break;
    }
    close(fd);
    if (rd == 0u) {
        free(buf);
        return;
    }
    buf[rd] = '\0';

    auto is_delim = [](char c) -> bool {
        return c == '\0' || c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '#';
    };
    bool saw_non_comment = false;
    const char *lp = buf;
    while (*lp != '\0') {
        while (*lp == ' ' || *lp == '\t') ++lp;
        if (*lp == '\0' || *lp == '\n' || *lp == '\r' || *lp == '#') {
            while (*lp != '\0' && *lp != '\n') ++lp;
            if (*lp == '\n') ++lp;
            continue;
        }
        if (strncmp(lp, "enabled=", 8u) == 0) {
            const char *v = lp + 8u;
            while (*v == ' ' || *v == '\t') ++v;
            out_cfg->enabled = (v[0] == '1' && is_delim(v[1])) ? 1u : 0u;
        } else if (strncmp(lp, "enable=", 7u) == 0) {
            const char *v = lp + 7u;
            while (*v == ' ' || *v == '\t') ++v;
            out_cfg->enabled = (v[0] == '1' && is_delim(v[1])) ? 1u : 0u;
        } else if (!saw_non_comment && lp[0] == '1' && is_delim(lp[1])) {
            out_cfg->enabled = 1u;
        } else if (strncmp(lp, "label=", 6u) == 0) {
            const char *vs = lp + 6u;
            size_t out_i = 0u;
            for (size_t i = 0u; vs[i] != '\0' && vs[i] != '\n' && vs[i] != '\r' &&
                 out_i + 1u < sizeof(out_cfg->label); ++i) {
                const unsigned char c = static_cast<unsigned char>(vs[i]);
                if (c >= 0x20u && c <= 0x7Eu) {
                    out_cfg->label[out_i++] = static_cast<char>(c);
                }
            }
            if (out_i > 0u) {
                out_cfg->label[out_i] = '\0';
            }
        }
        saw_non_comment = true;
        while (*lp != '\0' && *lp != '\n') ++lp;
        if (*lp == '\n') ++lp;
    }
    free(buf);
}

int dijun_nv12_apply_hald8_color_watermark(
    uint8_t *nv12_buf,
    size_t buf_bytes,
    uint32_t width,
    uint32_t height,
    uint32_t stride,
    const struct dijun_jpeg_exif_info *exif,
    const struct dijun_watermark_cfg *cfg)
{
    if (!nv12_buf || width < 2u || height < 2u || (width & 1u) != 0u || (height & 1u) != 0u) {
        return -EINVAL;
    }
    if (stride < width) {
        return -EINVAL;
    }
    const uint64_t total_rows = static_cast<uint64_t>(height) + static_cast<uint64_t>(height >> 1u);
    if (static_cast<uint64_t>(stride) > (static_cast<uint64_t>(buf_bytes) / total_rows)) {
        return -EINVAL;
    }
    if (!cfg || cfg->enabled == 0u) {
        return 0;
    }
    if (width < 128u || height < 64u) {
        return 0; /* Too small to render legible bar safely */
    }

    uint32_t bar_h = (height / 14u) & ~1u;
    if (bar_h < 16u) bar_h = 16u;
    const uint32_t max_bar = (height / 4u) & ~1u;
    if (bar_h > max_bar) bar_h = max_bar;
    if (bar_h < 12u) return 0;

    const uint32_t bar_y0 = height - bar_h;
    uint8_t *y_plane = nv12_buf;
    uint8_t *uv_plane = nv12_buf + static_cast<size_t>(stride) * static_cast<size_t>(height);

    /* Fill ivory white bottom frame strictly inside [0, width) (preserve DMA padding) */
    for (uint32_t y = bar_y0; y < height; ++y) {
        uint8_t *yr = y_plane + static_cast<size_t>(y) * stride;
        memset(yr, (y == bar_y0) ? 200u : 246u, width);
    }
    for (uint32_t cy = bar_y0 >> 1u; cy < (height >> 1u); ++cy) {
        uint8_t *uvr = uv_plane + static_cast<size_t>(cy) * stride;
        memset(uvr, 128u, width);
    }

    uint32_t scale = bar_h / 16u;
    if (scale < 1u) scale = 1u;
    if (scale > 12u) scale = 12u;
    const uint32_t text_h = 7u * scale;
    const uint32_t text_y = bar_y0 + ((bar_h > text_h) ? ((bar_h - text_h) >> 1u) : 0u);
    const uint32_t pad_x = ((width / 32u) >= 4u) ? (width / 32u) : 4u;

    /* Small Hald8Color red dot emblem left of the brand label */
    const uint32_t dot_r = (bar_h / 5u >= 2u) ? (bar_h / 5u) : 2u;
    const uint32_t dot_cx = pad_x + dot_r;
    const uint32_t dot_cy = bar_y0 + (bar_h >> 1u);
    for (uint32_t y = (dot_cy > dot_r ? dot_cy - dot_r : bar_y0); y <= dot_cy + dot_r && y < height; ++y) {
        const int64_t dy = static_cast<int64_t>(y) - static_cast<int64_t>(dot_cy);
        uint8_t *yr = y_plane + static_cast<size_t>(y) * stride;
        uint8_t *uvr = uv_plane + static_cast<size_t>(y >> 1u) * stride;
        for (uint32_t x = (dot_cx > dot_r ? dot_cx - dot_r : 0u); x <= dot_cx + dot_r && x < width; ++x) {
            const int64_t dx = static_cast<int64_t>(x) - static_cast<int64_t>(dot_cx);
            if (dx * dx + dy * dy <= static_cast<int64_t>(dot_r) * static_cast<int64_t>(dot_r)) {
                yr[x] = 82u;
                const uint32_t ux = x & ~1u;
                if (ux + 1u < width) {
                    uvr[ux + 0u] = 96u;
                    uvr[ux + 1u] = 236u;
                }
            }
        }
    }

    char safe_label[sizeof(cfg->label)]{};
    const size_t raw_llen = strnlen(cfg->label, sizeof(cfg->label) - 1u);
    if (raw_llen > 0u) {
        memcpy(safe_label, cfg->label, raw_llen);
        safe_label[raw_llen] = '\0';
    }
    const char *label = safe_label[0] ? safe_label : "XIAOMI 15S PRO | HALD8_COLOR";
    const uint32_t label_x = dot_cx + dot_r + pad_x / 2u + 2u;
    DrawTextNv12Y(y_plane, width, height, stride, label_x, text_y, scale, 24u, label);

    if (exif) {
        uint32_t fnum_x100 = 144u;
        uint32_t def_f35 = 24u;
        if (exif->sensor_id == 1u || exif->sensor_id == 5u) {
            fnum_x100 = 200u;
            def_f35 = 26u;
        } else if (exif->sensor_id == 2u) {
            fnum_x100 = 220u;
            def_f35 = 14u;
        } else if (exif->sensor_id == 3u) {
            fnum_x100 = 250u;
            def_f35 = 120u;
        }
        const uint32_t f35 = exif->focal_35mm ? exif->focal_35mm : def_f35;
        const uint32_t iso = exif->iso_speed ? exif->iso_speed : 100u;
        const uint32_t exp_us = exif->exposure_us ? exif->exposure_us : 10000u;
        char opt_buf[64]{};
        if (exp_us < 500000u) {
            const uint32_t denom = (1000000u + exp_us / 2u) / exp_us;
            snprintf(opt_buf, sizeof(opt_buf), "%uMM F/%u.%02u 1/%uS ISO%u",
                     f35, fnum_x100 / 100u, fnum_x100 % 100u, denom ? denom : 1u, iso);
        } else {
            const uint32_t sec10 = (exp_us + 50000u) / 100000u;
            snprintf(opt_buf, sizeof(opt_buf), "%uMM F/%u.%02u %u.%uS ISO%u",
                     f35, fnum_x100 / 100u, fnum_x100 % 100u, sec10 / 10u, sec10 % 10u, iso);
        }
        const size_t olen = strlen(opt_buf);
        const uint32_t opt_w = static_cast<uint32_t>(olen) * 6u * scale;
        const uint32_t label_end_x = label_x + static_cast<uint32_t>(strlen(label)) * 6u * scale + 4u * scale;
        if (opt_w + pad_x < width && (width - pad_x - opt_w) > label_end_x) {
            DrawTextNv12Y(y_plane, width, height, stride, width - pad_x - opt_w, text_y, scale, 48u, opt_buf);
        }
    }
    return 0;
}

int dijun_write_file_exact(const char *path, const uint8_t *data, size_t len)
{
    if (!path || !path[0] || !data || len == 0) {
        return -EINVAL;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = -errno;
            close(fd);
            return err;
        }
        off += static_cast<size_t>(n);
    }
    (void)fsync(fd);
    if (close(fd) != 0) {
        return -errno;
    }
    return 0;
}

extern "C" const char *dijun_cam_build_tag(void)
{
    return "r8r8-cam-20261217";
}
