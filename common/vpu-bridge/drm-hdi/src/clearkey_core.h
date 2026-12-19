/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Independent FIPS-197 AES-128 (ECB / CTR-CENC / CBC-CBCS pattern), RFC 4648 Base64url,
 * ISO BMFF PSSH v0/v1 KID extractor, and W3C EME ClearKey 1.1 JWK session engine.
 *
 * Strictly zero Huawei HiTEE / WisePlay L1 TA, zero OpenSSL external dependency,
 * zero exceptions, zero RTTI, zero abort/assert/exit/fchmod/emutls.
 */
#ifndef DIJUN_CLEARKEY_CORE_H
#define DIJUN_CLEARKEY_CORE_H

#include <dijun_drm_hdi_v1_1.h>

#include <atomic>
#include <cstring>
#include <mutex>
#include <new>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace OHOS {
namespace HDI {
namespace Drm {
namespace ClearKey {

constexpr int32_t DRM_HDF_SUCCESS = 0;
constexpr int32_t DRM_HDF_FAILURE = -1;
constexpr int32_t DRM_HDF_ERR_NOT_SUPPORT = -2;
constexpr int32_t DRM_HDF_ERR_INVALID_PARAM = -3;

inline bool IsClearKeySchemeName(const std::string &name) noexcept
{
    return name == "org.w3.clearkey" ||
           name == "com.clearplay.drm" ||
           name == "org.w3c.clearkey" ||
           name == "e2719d58-a985-b3c9-781a-b030af78d30e" ||
           name == "E2719D58-A985-B3C9-781A-B030AF78D30E";
}

/* ---- Minimal Constant-Table FIPS-197 AES-128 Implementation ---- */

class Aes128Ctx {
public:
    void SetKey(const uint8_t key[16]) noexcept
    {
        static const uint8_t rcon[10] = {
            0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x20u, 0x40u, 0x80u, 0x1Bu, 0x36u
        };
        std::memcpy(rkEnc_, key, 16u);
        for (uint32_t i = 4u; i < 44u; ++i) {
            uint8_t t[4];
            std::memcpy(t, &rkEnc_[(i - 1u) * 4u], 4u);
            if ((i & 3u) == 0u) {
                uint8_t tmp = t[0];
                t[0] = SBox(t[1]) ^ rcon[(i >> 2u) - 1u];
                t[1] = SBox(t[2]);
                t[2] = SBox(t[3]);
                t[3] = SBox(tmp);
            }
            for (uint32_t j = 0u; j < 4u; ++j) {
                rkEnc_[i * 4u + j] = rkEnc_[(i - 4u) * 4u + j] ^ t[j];
            }
        }
    }

    void EncryptBlock(const uint8_t in[16], uint8_t out[16]) const noexcept
    {
        uint8_t s[16];
        for (int i = 0; i < 16; ++i) {
            s[i] = in[i] ^ rkEnc_[i];
        }
        for (int r = 1; r <= 9; ++r) {
            SubShiftRows(s);
            MixColumns(s);
            for (int i = 0; i < 16; ++i) {
                s[i] ^= rkEnc_[r * 16 + i];
            }
        }
        SubShiftRows(s);
        for (int i = 0; i < 16; ++i) {
            out[i] = s[i] ^ rkEnc_[160 + i];
        }
    }

    void DecryptBlock(const uint8_t in[16], uint8_t out[16]) const noexcept
    {
        uint8_t s[16];
        for (int i = 0; i < 16; ++i) {
            s[i] = in[i] ^ rkEnc_[160 + i];
        }
        for (int r = 9; r >= 1; --r) {
            InvShiftSubRows(s);
            for (int i = 0; i < 16; ++i) {
                s[i] ^= rkEnc_[r * 16 + i];
            }
            InvMixColumns(s);
        }
        InvShiftSubRows(s);
        for (int i = 0; i < 16; ++i) {
            out[i] = s[i] ^ rkEnc_[i];
        }
    }

private:
    uint8_t rkEnc_[176]{};

    static uint8_t Xtime(uint8_t x) noexcept
    {
        return static_cast<uint8_t>((x << 1u) ^ (((x >> 7u) & 1u) * 0x1Bu));
    }

    static uint8_t Mul(uint8_t x, uint8_t y) noexcept
    {
        uint8_t r = 0u;
        for (int b = 0; b < 8; ++b) {
            if ((y & 1u) != 0u) {
                r ^= x;
            }
            x = Xtime(x);
            y >>= 1u;
        }
        return r;
    }

    static uint8_t SBox(uint8_t idx) noexcept
    {
        static const uint8_t kSbox[256] = {
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
            0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
            0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
            0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
            0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
            0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
            0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
            0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
            0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
            0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
            0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
            0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
            0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
            0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
            0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
            0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
        };
        return kSbox[idx];
    }

    static uint8_t InvSBox(uint8_t idx) noexcept
    {
        static const uint8_t kInvSbox[256] = {
            0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
            0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
            0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
            0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
            0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
            0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
            0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
            0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
            0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
            0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
            0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
            0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
            0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
            0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
            0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
            0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
        };
        return kInvSbox[idx];
    }

    static void SubShiftRows(uint8_t s[16]) noexcept
    {
        uint8_t t[16];
        for (int i = 0; i < 16; ++i) {
            t[i] = SBox(s[i]);
        }
        s[0]  = t[0];  s[4]  = t[4];  s[8]  = t[8];  s[12] = t[12];
        s[1]  = t[5];  s[5]  = t[9];  s[9]  = t[13]; s[13] = t[1];
        s[2]  = t[10]; s[6]  = t[14]; s[10] = t[2];  s[14] = t[6];
        s[3]  = t[15]; s[7]  = t[3];  s[11] = t[7];  s[15] = t[11];
    }

    static void InvShiftSubRows(uint8_t s[16]) noexcept
    {
        uint8_t t[16];
        t[0]  = s[0];  t[4]  = s[4];  t[8]  = s[8];  t[12] = s[12];
        t[5]  = s[1];  t[9]  = s[5];  t[13] = s[9];  t[1]  = s[13];
        t[10] = s[2];  t[14] = s[6];  t[2]  = s[10]; t[6]  = s[14];
        t[15] = s[3];  t[3]  = s[7];  t[7]  = s[11]; t[11] = s[15];
        for (int i = 0; i < 16; ++i) {
            s[i] = InvSBox(t[i]);
        }
    }

    static void MixColumns(uint8_t s[16]) noexcept
    {
        for (int c = 0; c < 4; ++c) {
            uint8_t *col = &s[c * 4];
            uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
            uint8_t xr = a0 ^ a1 ^ a2 ^ a3;
            col[0] ^= xr ^ Xtime(a0 ^ a1);
            col[1] ^= xr ^ Xtime(a1 ^ a2);
            col[2] ^= xr ^ Xtime(a2 ^ a3);
            col[3] ^= xr ^ Xtime(a3 ^ a0);
        }
    }

    static void InvMixColumns(uint8_t s[16]) noexcept
    {
        for (int c = 0; c < 4; ++c) {
            uint8_t *col = &s[c * 4];
            uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
            col[0] = Mul(a0, 0x0e) ^ Mul(a1, 0x0b) ^ Mul(a2, 0x0d) ^ Mul(a3, 0x09);
            col[1] = Mul(a0, 0x09) ^ Mul(a1, 0x0e) ^ Mul(a2, 0x0b) ^ Mul(a3, 0x0d);
            col[2] = Mul(a0, 0x0d) ^ Mul(a1, 0x09) ^ Mul(a2, 0x0e) ^ Mul(a3, 0x0b);
            col[3] = Mul(a0, 0x0b) ^ Mul(a1, 0x0d) ^ Mul(a2, 0x09) ^ Mul(a3, 0x0e);
        }
    }
};

inline void IncrementBe64Counter(uint8_t ctr[16]) noexcept
{
    for (int i = 15; i >= 8; --i) {
        if (++ctr[i] != 0u) {
            break;
        }
    }
}

/* ---- RFC 4648 Base64url (unpadded) Encode / Decode ---- */

inline std::string Base64UrlEncode(const uint8_t *data, size_t len)
{
    static const char kAlpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((len + 2u) / 3u) * 4u);
    size_t i = 0u;
    while (i + 3u <= len) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16u) |
                     (static_cast<uint32_t>(data[i + 1u]) << 8u) |
                     static_cast<uint32_t>(data[i + 2u]);
        out.push_back(kAlpha[(v >> 18u) & 63u]);
        out.push_back(kAlpha[(v >> 12u) & 63u]);
        out.push_back(kAlpha[(v >> 6u) & 63u]);
        out.push_back(kAlpha[v & 63u]);
        i += 3u;
    }
    size_t rem = len - i;
    if (rem == 1u) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16u;
        out.push_back(kAlpha[(v >> 18u) & 63u]);
        out.push_back(kAlpha[(v >> 12u) & 63u]);
    } else if (rem == 2u) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16u) |
                     (static_cast<uint32_t>(data[i + 1u]) << 8u);
        out.push_back(kAlpha[(v >> 18u) & 63u]);
        out.push_back(kAlpha[(v >> 12u) & 63u]);
        out.push_back(kAlpha[(v >> 6u) & 63u]);
    }
    return out;
}

inline int Base64UrlVal(char c) noexcept
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

inline bool Base64UrlDecode(const char *s, size_t len, std::vector<uint8_t> &out)
{
    out.clear();
    while (len > 0u && s[len - 1u] == '=') {
        --len;
    }
    if (len == 0u || (len % 4u) == 1u) {
        return false;
    }
    out.reserve((len * 3u) / 4u);
    uint32_t buf = 0u;
    unsigned bits = 0u;
    for (size_t i = 0u; i < len; ++i) {
        int v = Base64UrlVal(s[i]);
        if (v < 0) {
            return false;
        }
        buf = (buf << 6u) | static_cast<uint32_t>(v);
        bits += 6u;
        if (bits >= 8u) {
            bits -= 8u;
            out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFFu));
        }
    }
    return true;
}

/* ---- ISO BMFF 'pssh' & 'keyids' InitData Parser ---- */

inline bool ExtractKidsFromInitData(const std::string &mimeType,
    const std::vector<uint8_t> &initData,
    std::vector<std::string> &outB64Kids)
{
    outB64Kids.clear();
    if (initData.empty()) {
        return false;
    }

    /* 1. JSON "keyids" format: {"kids":["...", ...]} */
    if (mimeType == "keyids" || mimeType == "webm" || initData[0] == '{') {
        if (mimeType == "webm" && initData[0] != '{') {
            outB64Kids.push_back(Base64UrlEncode(initData.data(), initData.size()));
            return true;
        }
        std::string txt(reinterpret_cast<const char *>(initData.data()), initData.size());
        size_t pos = txt.find("\"kids\"");
        if (pos == std::string::npos) {
            return false;
        }
        size_t lb = txt.find('[', pos);
        size_t rb = (lb != std::string::npos) ? txt.find(']', lb) : std::string::npos;
        if (lb == std::string::npos || rb == std::string::npos || rb <= lb) {
            return false;
        }
        size_t cur = lb + 1u;
        while (cur < rb) {
            size_t q1 = txt.find('"', cur);
            if (q1 == std::string::npos || q1 >= rb) {
                break;
            }
            size_t q2 = txt.find('"', q1 + 1u);
            if (q2 == std::string::npos || q2 >= rb) {
                return false;
            }
            std::vector<uint8_t> rawKid;
            if (!Base64UrlDecode(txt.data() + q1 + 1u, q2 - q1 - 1u, rawKid) || rawKid.empty()) {
                return false;
            }
            outB64Kids.push_back(Base64UrlEncode(rawKid.data(), rawKid.size()));
            cur = q2 + 1u;
        }
        return !outB64Kids.empty();
    }

    /* 2. ISO BMFF 'pssh' box(es) (W3C CENC ClearKey Common PSSH v1+ or v0 payload) */
    size_t off = 0u;
    bool parsedBox = false;
    while (off + 32u <= initData.size()) {
        uint32_t boxSize = (static_cast<uint32_t>(initData[off]) << 24u) |
                           (static_cast<uint32_t>(initData[off + 1u]) << 16u) |
                           (static_cast<uint32_t>(initData[off + 2u]) << 8u) |
                           static_cast<uint32_t>(initData[off + 3u]);
        if (initData[off + 4u] != 'p' || initData[off + 5u] != 's' ||
            initData[off + 6u] != 's' || initData[off + 7u] != 'h') {
            break;
        }
        if (boxSize < 32u || off + boxSize > initData.size()) {
            return false;
        }
        parsedBox = true;
        uint8_t version = initData[off + 8u];
        size_t p = off + 28u; /* after 4B size + 4B 'pssh' + 4B ver/flags + 16B SystemID */
        if (version >= 1u) {
            if (p + 4u > off + boxSize) {
                return false;
            }
            uint32_t kidCount = (static_cast<uint32_t>(initData[p]) << 24u) |
                                (static_cast<uint32_t>(initData[p + 1u]) << 16u) |
                                (static_cast<uint32_t>(initData[p + 2u]) << 8u) |
                                static_cast<uint32_t>(initData[p + 3u]);
            p += 4u;
            if (kidCount > 256u || p + static_cast<size_t>(kidCount) * 16u + 4u > off + boxSize) {
                return false;
            }
            for (uint32_t k = 0u; k < kidCount; ++k) {
                outB64Kids.push_back(Base64UrlEncode(&initData[p + k * 16u], 16u));
            }
        } else {
            /* PSSH v0: if payload is a multiple of 16 bytes, treat as packed 16-byte KIDs */
            if (p + 4u <= off + boxSize) {
                uint32_t dataLen = (static_cast<uint32_t>(initData[p]) << 24u) |
                                   (static_cast<uint32_t>(initData[p + 1u]) << 16u) |
                                   (static_cast<uint32_t>(initData[p + 2u]) << 8u) |
                                   static_cast<uint32_t>(initData[p + 3u]);
                p += 4u;
                if (dataLen > 0u && (dataLen % 16u) == 0u && p + dataLen <= off + boxSize) {
                    for (uint32_t k = 0u; k < dataLen; k += 16u) {
                        outB64Kids.push_back(Base64UrlEncode(&initData[p + k], 16u));
                    }
                }
            }
        }
        off += boxSize;
    }
    if (parsedBox) {
        return !outB64Kids.empty();
    }

    /* 3. Raw concatenated 16-byte KIDs fallback */
    if ((initData.size() % 16u) == 0u) {
        for (size_t k = 0u; k < initData.size(); k += 16u) {
            outB64Kids.push_back(Base64UrlEncode(&initData[k], 16u));
        }
        return true;
    }
    return false;
}

/* ---- Lightweight W3C ClearKey JWK Set Parser ---- */

struct KeyPair128 {
    uint8_t kid[16];
    uint8_t key[16];
};

inline bool FindJsonStringField(const std::string &obj, const char *fieldName, std::string &outVal)
{
    std::string needle = std::string("\"") + fieldName + "\"";
    size_t pos = 0u;
    while ((pos = obj.find(needle, pos)) != std::string::npos) {
        size_t colon = pos + needle.size();
        while (colon < obj.size() && (obj[colon] == ' ' || obj[colon] == '\t' ||
               obj[colon] == '\r' || obj[colon] == '\n')) {
            ++colon;
        }
        if (colon < obj.size() && obj[colon] == ':') {
            size_t q1 = obj.find('"', colon + 1u);
            if (q1 == std::string::npos) {
                return false;
            }
            size_t q2 = obj.find('"', q1 + 1u);
            if (q2 == std::string::npos) {
                return false;
            }
            outVal.assign(obj, q1 + 1u, q2 - q1 - 1u);
            return true;
        }
        pos += needle.size();
    }
    return false;
}

inline bool ParseClearKeyJwkResponse(const std::vector<uint8_t> &resp,
    std::vector<KeyPair128> &outKeys)
{
    outKeys.clear();
    if (resp.empty()) {
        return false;
    }
    std::string txt(reinterpret_cast<const char *>(resp.data()), resp.size());
    size_t keysPos = txt.find("\"keys\"");
    if (keysPos == std::string::npos) {
        return false;
    }
    size_t lb = txt.find('[', keysPos);
    size_t rb = (lb != std::string::npos) ? txt.find(']', lb) : std::string::npos;
    if (lb == std::string::npos || rb == std::string::npos || rb <= lb) {
        return false;
    }
    size_t cur = lb + 1u;
    while (cur < rb) {
        size_t ob = txt.find('{', cur);
        if (ob == std::string::npos || ob >= rb) {
            break;
        }
        size_t cb = txt.find('}', ob + 1u);
        if (cb == std::string::npos || cb > rb) {
            return false;
        }
        std::string item(txt, ob, cb - ob + 1u);
        std::string kty, kidStr, kStr;
        if (FindJsonStringField(item, "kty", kty) && kty != "oct") {
            return false;
        }
        if (!FindJsonStringField(item, "kid", kidStr) || !FindJsonStringField(item, "k", kStr)) {
            return false;
        }
        std::vector<uint8_t> kidRaw, keyRaw;
        if (!Base64UrlDecode(kidStr.data(), kidStr.size(), kidRaw) || kidRaw.size() != 16u ||
            !Base64UrlDecode(kStr.data(), kStr.size(), keyRaw) || keyRaw.size() != 16u) {
            return false;
        }
        KeyPair128 kp{};
        std::memcpy(kp.kid, kidRaw.data(), 16u);
        std::memcpy(kp.key, keyRaw.data(), 16u);
        outKeys.push_back(kp);
        cur = cb + 1u;
    }
    return !outKeys.empty();
}

/* ---- Shared Offline Key Store (in-memory for ClearKey persistent-license sessions) ---- */

struct OfflineKeyStore {
    std::mutex mu;
    std::map<std::vector<uint8_t>, std::vector<KeyPair128>> records;
    uint32_t nextSeq{1u};
};

inline OfflineKeyStore &GlobalOfflineStore()
{
    static OfflineKeyStore store;
    return store;
}

/*
 * Prev-2 P1-08: Intrusive atomic-refcounted session state shared as a pure DAG by
 * ClearKeySessionImpl and ClearKeyDecryptModuleImpl (zero raw session pointer UAF,
 * zero reference cycle, zero std::shared_ptr/RTTI/exception ABI dependency).
 */
struct ClearKeySessionState {
    std::atomic<uint32_t> refs{1u};
    std::mutex mu;
    bool destroyed{false};
    V1_0::MediaKeyType lastMediaKeyType{V1_0::MEDIA_KEY_TYPE_ONLINE};
    std::vector<KeyPair128> keys;
    std::atomic<uint64_t> decryptedBytes{0};

    void IncRef() noexcept
    {
        refs.fetch_add(1u, std::memory_order_relaxed);
    }

    void DecRef() noexcept
    {
        if (refs.fetch_sub(1u, std::memory_order_acq_rel) == 1u) {
            delete this;
        }
    }

    bool LookupKey(const std::vector<uint8_t> &kid, uint8_t outKey[16])
    {
        std::lock_guard<std::mutex> lock(mu);
        if (destroyed || kid.size() != 16u) {
            return false;
        }
        for (const auto &kp : keys) {
            if (std::memcmp(kp.kid, kid.data(), 16u) == 0) {
                std::memcpy(outKey, kp.key, 16u);
                return true;
            }
        }
        return false;
    }

    void AddDecryptedBytes(uint64_t n) noexcept
    {
        decryptedBytes.fetch_add(n, std::memory_order_relaxed);
    }

    void MarkDestroyedAndWipeKeys()
    {
        std::lock_guard<std::mutex> lock(mu);
        destroyed = true;
        for (auto &kp : keys) {
            std::memset(&kp, 0, sizeof(kp));
        }
        keys.clear();
    }
};

class ClearKeySessionStatePtr {
public:
    ClearKeySessionStatePtr() noexcept = default;
    explicit ClearKeySessionStatePtr(ClearKeySessionState *raw, bool adopt = false) noexcept
        : ptr_(raw)
    {
        if (ptr_ != nullptr && !adopt) {
            ptr_->IncRef();
        }
    }
    ClearKeySessionStatePtr(const ClearKeySessionStatePtr &o) noexcept : ptr_(o.ptr_)
    {
        if (ptr_ != nullptr) {
            ptr_->IncRef();
        }
    }
    ClearKeySessionStatePtr(ClearKeySessionStatePtr &&o) noexcept : ptr_(o.ptr_)
    {
        o.ptr_ = nullptr;
    }
    ~ClearKeySessionStatePtr()
    {
        Reset();
    }
    ClearKeySessionStatePtr &operator=(const ClearKeySessionStatePtr &o) noexcept
    {
        if (this != &o) {
            if (o.ptr_ != nullptr) {
                o.ptr_->IncRef();
            }
            if (ptr_ != nullptr) {
                ptr_->DecRef();
            }
            ptr_ = o.ptr_;
        }
        return *this;
    }
    ClearKeySessionStatePtr &operator=(ClearKeySessionStatePtr &&o) noexcept
    {
        if (this != &o) {
            if (ptr_ != nullptr) {
                ptr_->DecRef();
            }
            ptr_ = o.ptr_;
            o.ptr_ = nullptr;
        }
        return *this;
    }
    void Reset() noexcept
    {
        if (ptr_ != nullptr) {
            ptr_->DecRef();
            ptr_ = nullptr;
        }
    }
    ClearKeySessionState *Get() const noexcept { return ptr_; }
    ClearKeySessionState *operator->() const noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

private:
    ClearKeySessionState *ptr_{nullptr};
};

class ClearKeySessionImpl;

/* ---- IMediaDecryptModule Implementation ---- */

class __attribute__((visibility("default"))) ClearKeyDecryptModuleImpl final
    : public V1_0::IMediaDecryptModule {
public:
    explicit ClearKeyDecryptModuleImpl(ClearKeySessionStatePtr state, bool closeFdsOnReturn = true) noexcept
        : state_(static_cast<ClearKeySessionStatePtr &&>(state)), closeFdsOnReturn_(closeFdsOnReturn)
    {
    }

    ~ClearKeyDecryptModuleImpl() override = default;

    int32_t DecryptMediaData(bool secure, const V1_0::CryptoInfo &cryptoInfo,
        const V1_0::DrmBuffer &srcBuffer, const V1_0::DrmBuffer &destBuffer) override;

    int32_t Release() override
    {
        ClearKeySessionStatePtr dropped;
        {
            std::lock_guard<std::mutex> lock(mu_);
            released_ = true;
            dropped = static_cast<ClearKeySessionStatePtr &&>(state_);
        }
        dropped.Reset();
        return DRM_HDF_SUCCESS;
    }

    void SetCloseFdsOnReturnForTest(bool closeFds) noexcept
    {
        std::lock_guard<std::mutex> lock(mu_);
        closeFdsOnReturn_ = closeFds;
    }

private:
    std::mutex mu_;
    ClearKeySessionStatePtr state_;
    bool released_{false};
    bool closeFdsOnReturn_{true};
};

/* ---- IMediaKeySession Implementation ---- */

class __attribute__((visibility("default"))) ClearKeySessionImpl final
    : public V1_0::IMediaKeySession {
public:
    explicit ClearKeySessionImpl(V1_0::ContentProtectionLevel level, bool closeDecryptFds = true) noexcept
        : state_(new (std::nothrow) ClearKeySessionState(), true),
          level_(level == V1_0::CONTENT_PROTECTION_LEVEL_UNKNOWN ?
                 V1_0::CONTENT_PROTECTION_LEVEL_SW_CRYPTO : level),
          closeDecryptFds_(closeDecryptFds)
    {
    }

    ~ClearKeySessionImpl() override
    {
        Destroy();
    }

    bool LookupKey(const std::vector<uint8_t> &kid, uint8_t outKey[16])
    {
        if (!state_) {
            return false;
        }
        return state_->LookupKey(kid, outKey);
    }

    int32_t GenerateMediaKeyRequest(const V1_0::MediaKeyRequestInfo &info,
        V1_0::MediaKeyRequest &outReq) override
    {
        if (!state_) {
            return DRM_HDF_FAILURE;
        }
        std::lock_guard<std::mutex> lock(state_->mu);
        if (state_->destroyed) {
            return DRM_HDF_FAILURE;
        }
        std::vector<std::string> b64Kids;
        if (!ExtractKidsFromInitData(info.mimeType, info.initData, b64Kids)) {
            return DRM_HDF_ERR_INVALID_PARAM;
        }
        state_->lastMediaKeyType = info.mediaKeyType;
        const char *licType = (info.mediaKeyType == V1_0::MEDIA_KEY_TYPE_OFFLINE)
            ? "persistent-license" : "temporary";
        std::string json = "{\"kids\":[";
        for (size_t i = 0u; i < b64Kids.size(); ++i) {
            if (i > 0u) {
                json.push_back(',');
            }
            json.push_back('"');
            json.append(b64Kids[i]);
            json.push_back('"');
        }
        json.append("],\"type\":\"");
        json.append(licType);
        json.append("\"}");

        outReq.requestType = state_->keys.empty()
            ? V1_0::MEDIA_KEY_REQUEST_TYPE_INITIAL
            : V1_0::MEDIA_KEY_REQUEST_TYPE_RENEWAL;
        outReq.data.assign(reinterpret_cast<const uint8_t *>(json.data()),
            reinterpret_cast<const uint8_t *>(json.data()) + json.size());
        outReq.defaultUrl.clear();
        return DRM_HDF_SUCCESS;
    }

    int32_t ProcessMediaKeyResponse(const std::vector<uint8_t> &response,
        std::vector<uint8_t> &mediaKeyId) override
    {
        if (!state_) {
            return DRM_HDF_FAILURE;
        }
        std::vector<KeyPair128> parsed;
        if (!ParseClearKeyJwkResponse(response, parsed)) {
            return DRM_HDF_ERR_INVALID_PARAM;
        }

        OHOS::sptr<V1_0::IMediaKeySessionCallback> cb;
        std::map<std::vector<uint8_t>, V1_0::MediaKeySessionKeyStatus> statusMap;
        {
            std::lock_guard<std::mutex> lock(state_->mu);
            if (state_->destroyed) {
                return DRM_HDF_FAILURE;
            }
            for (const auto &kp : parsed) {
                bool updated = false;
                for (auto &existing : state_->keys) {
                    if (std::memcmp(existing.kid, kp.kid, 16u) == 0) {
                        std::memcpy(existing.key, kp.key, 16u);
                        updated = true;
                        break;
                    }
                }
                if (!updated) {
                    state_->keys.push_back(kp);
                }
                std::vector<uint8_t> kidVec(kp.kid, kp.kid + 16u);
                statusMap[kidVec] = V1_0::MEDIA_KEY_SESSION_KEY_STATUS_USABLE;
            }

            mediaKeyId.clear();
            if (state_->lastMediaKeyType == V1_0::MEDIA_KEY_TYPE_OFFLINE) {
                auto &store = GlobalOfflineStore();
                std::lock_guard<std::mutex> slk(store.mu);
                std::string idStr = "ck-offline-" + std::to_string(store.nextSeq++);
                mediaKeyId.assign(reinterpret_cast<const uint8_t *>(idStr.data()),
                    reinterpret_cast<const uint8_t *>(idStr.data()) + idStr.size());
                store.records[mediaKeyId] = state_->keys;
            }
            cb = callback_;
        }

        if (cb != nullptr) {
            (void)cb->SendEventKeyChange(statusMap, true);
        }
        return DRM_HDF_SUCCESS;
    }

    int32_t CheckMediaKeyStatus(std::map<std::string, std::string> &mediaKeyStatus) override
    {
        if (!state_) {
            return DRM_HDF_FAILURE;
        }
        std::lock_guard<std::mutex> lock(state_->mu);
        mediaKeyStatus.clear();
        mediaKeyStatus["LicenseType"] =
            (state_->lastMediaKeyType == V1_0::MEDIA_KEY_TYPE_OFFLINE) ? "Offline" : "Online";
        mediaKeyStatus["KeyCount"] = std::to_string(state_->keys.size());
        for (const auto &kp : state_->keys) {
            mediaKeyStatus[Base64UrlEncode(kp.kid, 16u)] = "USABLE";
        }
        return DRM_HDF_SUCCESS;
    }

    int32_t ClearMediaKeys() override
    {
        if (!state_) {
            return DRM_HDF_FAILURE;
        }
        std::lock_guard<std::mutex> lock(state_->mu);
        for (auto &kp : state_->keys) {
            std::memset(&kp, 0, sizeof(kp));
        }
        state_->keys.clear();
        return DRM_HDF_SUCCESS;
    }

    int32_t GetOfflineReleaseRequest(const std::vector<uint8_t> &mediaKeyId,
        std::vector<uint8_t> &releaseRequest) override
    {
        auto &store = GlobalOfflineStore();
        std::lock_guard<std::mutex> slk(store.mu);
        auto it = store.records.find(mediaKeyId);
        if (it == store.records.end()) {
            return DRM_HDF_ERR_INVALID_PARAM;
        }
        std::string json = "{\"kids\":[";
        for (size_t i = 0u; i < it->second.size(); ++i) {
            if (i > 0u) {
                json.push_back(',');
            }
            json.push_back('"');
            json.append(Base64UrlEncode(it->second[i].kid, 16u));
            json.push_back('"');
        }
        json.append("],\"type\":\"persistent-license\"}");
        releaseRequest.assign(reinterpret_cast<const uint8_t *>(json.data()),
            reinterpret_cast<const uint8_t *>(json.data()) + json.size());
        return DRM_HDF_SUCCESS;
    }

    int32_t ProcessOfflineReleaseResponse(const std::vector<uint8_t> &mediaKeyId,
        const std::vector<uint8_t> &response) override
    {
        (void)response;
        auto &store = GlobalOfflineStore();
        std::lock_guard<std::mutex> slk(store.mu);
        store.records.erase(mediaKeyId);
        return DRM_HDF_SUCCESS;
    }

    int32_t RestoreOfflineMediaKeys(const std::vector<uint8_t> &mediaKeyId) override
    {
        if (!state_) {
            return DRM_HDF_FAILURE;
        }
        std::vector<KeyPair128> saved;
        {
            auto &store = GlobalOfflineStore();
            std::lock_guard<std::mutex> slk(store.mu);
            auto it = store.records.find(mediaKeyId);
            if (it == store.records.end()) {
                return DRM_HDF_ERR_INVALID_PARAM;
            }
            saved = it->second;
        }
        std::lock_guard<std::mutex> lock(state_->mu);
        if (state_->destroyed) {
            return DRM_HDF_FAILURE;
        }
        state_->keys = saved;
        state_->lastMediaKeyType = V1_0::MEDIA_KEY_TYPE_OFFLINE;
        return DRM_HDF_SUCCESS;
    }

    int32_t GetContentProtectionLevel(V1_0::ContentProtectionLevel &level) override
    {
        level = level_;
        return DRM_HDF_SUCCESS;
    }

    int32_t RequiresSecureDecoderModule(const std::string &mimeType, bool &required) override
    {
        (void)mimeType;
        required = false; /* ClearKey 1.1 always decrypts into normal shared memory */
        return DRM_HDF_SUCCESS;
    }

    int32_t SetCallback(const OHOS::sptr<V1_0::IMediaKeySessionCallback> &sessionCallback) override
    {
        if (!state_) {
            return DRM_HDF_FAILURE;
        }
        std::lock_guard<std::mutex> lock(state_->mu);
        callback_ = sessionCallback;
        return DRM_HDF_SUCCESS;
    }

    int32_t GetMediaDecryptModule(OHOS::sptr<V1_0::IMediaDecryptModule> &decryptModule) override
    {
        if (!state_) {
            decryptModule = nullptr;
            return DRM_HDF_FAILURE;
        }
        std::lock_guard<std::mutex> lock(state_->mu);
        if (state_->destroyed) {
            decryptModule = nullptr;
            return DRM_HDF_FAILURE;
        }
        if (decryptModule_ == nullptr) {
            decryptModule_ = new (std::nothrow) ClearKeyDecryptModuleImpl(state_, closeDecryptFds_);
            if (decryptModule_ == nullptr) {
                return DRM_HDF_FAILURE;
            }
        }
        decryptModule = decryptModule_;
        return DRM_HDF_SUCCESS;
    }

    int32_t Destroy() override
    {
        if (!state_) {
            return DRM_HDF_SUCCESS;
        }
        OHOS::sptr<ClearKeyDecryptModuleImpl> dec;
        {
            std::lock_guard<std::mutex> lock(state_->mu);
            if (state_->destroyed) {
                return DRM_HDF_SUCCESS;
            }
            state_->destroyed = true;
            for (auto &kp : state_->keys) {
                std::memset(&kp, 0, sizeof(kp));
            }
            state_->keys.clear();
            callback_ = nullptr;
            dec = decryptModule_;
            decryptModule_ = nullptr;
        }
        if (dec != nullptr) {
            (void)dec->Release();
        }
        return DRM_HDF_SUCCESS;
    }

    uint64_t GetDecryptedBytes() const noexcept
    {
        return state_ ? state_->decryptedBytes.load(std::memory_order_relaxed) : 0ULL;
    }

    void AddDecryptedBytes(uint64_t n) noexcept
    {
        if (state_) {
            state_->AddDecryptedBytes(n);
        }
    }

private:
    ClearKeySessionStatePtr state_;
    V1_0::ContentProtectionLevel level_;
    bool closeDecryptFds_{true};
    OHOS::sptr<V1_0::IMediaKeySessionCallback> callback_;
    OHOS::sptr<ClearKeyDecryptModuleImpl> decryptModule_;
};

inline void CloseDrmBufferFdsOnce(const V1_0::DrmBuffer &src, const V1_0::DrmBuffer &dst, bool enable) noexcept
{
    if (!enable) {
        return;
    }
    if (src.fd >= 0) {
        (void)close(src.fd);
    }
    if (dst.fd >= 0 && dst.fd != src.fd) {
        (void)close(dst.fd);
    }
}

inline int32_t ClearKeyDecryptModuleImpl::DecryptMediaData(bool secure,
    const V1_0::CryptoInfo &cryptoInfo,
    const V1_0::DrmBuffer &srcBuffer,
    const V1_0::DrmBuffer &destBuffer)
{
    ClearKeySessionStatePtr sess;
    bool closeFds = true;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (!released_) {
            sess = state_;
        }
        closeFds = closeFdsOnReturn_;
    }

    if (!sess) {
        CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
        return DRM_HDF_FAILURE;
    }
    if (secure) {
        /* ClearKey 1.1 is strictly SW_CRYPTO; never touch secure TEE buffers */
        CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
        return DRM_HDF_ERR_NOT_SUPPORT;
    }
    if (srcBuffer.fd < 0 || destBuffer.fd < 0) {
        CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
        return DRM_HDF_ERR_INVALID_PARAM;
    }

    uint64_t totalBytes = 0u;
    if (cryptoInfo.subSamples.empty()) {
        totalBytes = srcBuffer.filledLen > 0u ? srcBuffer.filledLen : srcBuffer.bufferLen;
    } else {
        for (const auto &ss : cryptoInfo.subSamples) {
            totalBytes += static_cast<uint64_t>(ss.clearHeaderLen) +
                          static_cast<uint64_t>(ss.payLoadLen);
            if (totalBytes > 0x10000000ULL) {
                CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
                return DRM_HDF_ERR_INVALID_PARAM;
            }
        }
    }

    uint64_t srcCap = srcBuffer.allocLen > 0u ? srcBuffer.allocLen : srcBuffer.bufferLen;
    uint64_t dstCap = destBuffer.allocLen > 0u ? destBuffer.allocLen : destBuffer.bufferLen;
    if (static_cast<uint64_t>(srcBuffer.offset) + totalBytes > srcCap ||
        static_cast<uint64_t>(destBuffer.offset) + totalBytes > dstCap) {
        CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
        return DRM_HDF_ERR_INVALID_PARAM;
    }
    if (totalBytes == 0u) {
        CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
        return DRM_HDF_SUCCESS;
    }

    bool hasEncryptedPayload = false;
    if (cryptoInfo.type != V1_0::ALGTYPE_UNENCRYPTED) {
        if (cryptoInfo.subSamples.empty()) {
            hasEncryptedPayload = totalBytes > 0u;
        } else {
            for (const auto &ss : cryptoInfo.subSamples) {
                if (ss.payLoadLen > 0u) {
                    hasEncryptedPayload = true;
                    break;
                }
            }
        }
    }

    Aes128Ctx aes;
    uint8_t iv16[16]{};
    if (hasEncryptedPayload) {
        if (cryptoInfo.type != V1_0::ALGTYPE_AES_CTR &&
            cryptoInfo.type != V1_0::ALGTYPE_AES_WV &&
            cryptoInfo.type != V1_0::ALGTYPE_AES_CBC) {
            CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
            return DRM_HDF_ERR_NOT_SUPPORT;
        }
        uint8_t rawKey[16]{};
        if (!sess->LookupKey(cryptoInfo.keyId, rawKey)) {
            CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
            return DRM_HDF_ERR_INVALID_PARAM;
        }
        aes.SetKey(rawKey);
        std::memset(rawKey, 0, sizeof(rawKey));

        if (cryptoInfo.iv.size() != 8u && cryptoInfo.iv.size() != 16u) {
            CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
            return DRM_HDF_ERR_INVALID_PARAM;
        }
        std::memcpy(iv16, cryptoInfo.iv.data(), cryptoInfo.iv.size());
    }

    size_t srcMapLen = static_cast<size_t>(static_cast<uint64_t>(srcBuffer.offset) + totalBytes);
    size_t dstMapLen = static_cast<size_t>(static_cast<uint64_t>(destBuffer.offset) + totalBytes);
    void *srcMap = nullptr;
    void *dstMap = nullptr;
    const bool sameFd = (srcBuffer.fd == destBuffer.fd);

    if (sameFd) {
        size_t maxLen = srcMapLen > dstMapLen ? srcMapLen : dstMapLen;
        dstMap = mmap(nullptr, maxLen, PROT_READ | PROT_WRITE, MAP_SHARED, destBuffer.fd, 0);
        if (dstMap == MAP_FAILED) {
            CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
            return DRM_HDF_FAILURE;
        }
        srcMap = dstMap;
        srcMapLen = maxLen;
        dstMapLen = maxLen;
    } else {
        srcMap = mmap(nullptr, srcMapLen, PROT_READ, MAP_SHARED, srcBuffer.fd, 0);
        if (srcMap == MAP_FAILED) {
            CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
            return DRM_HDF_FAILURE;
        }
        dstMap = mmap(nullptr, dstMapLen, PROT_READ | PROT_WRITE, MAP_SHARED, destBuffer.fd, 0);
        if (dstMap == MAP_FAILED) {
            (void)munmap(srcMap, srcMapLen);
            CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
            return DRM_HDF_FAILURE;
        }
    }

    const uint8_t *srcPtr = static_cast<const uint8_t *>(srcMap) + srcBuffer.offset;
    uint8_t *dstPtr = static_cast<uint8_t *>(dstMap) + destBuffer.offset;

    V1_0::SubSample fallbackSub{0u, static_cast<uint32_t>(totalBytes)};
    const V1_0::SubSample *subs = cryptoInfo.subSamples.empty()
        ? &fallbackSub : cryptoInfo.subSamples.data();
    const size_t subCount = cryptoInfo.subSamples.empty() ? 1u : cryptoInfo.subSamples.size();

    uint8_t ctr[16];
    std::memcpy(ctr, iv16, 16u);
    uint8_t ks[16]{};
    size_t ksOff = 16u; /* Force first CTR block generation */

    size_t cursor = 0u;
    for (size_t s = 0u; s < subCount; ++s) {
        const uint32_t clrLen = subs[s].clearHeaderLen;
        const uint32_t encLen = subs[s].payLoadLen;
        if (clrLen > 0u) {
            if (srcPtr + cursor != dstPtr + cursor) {
                std::memmove(dstPtr + cursor, srcPtr + cursor, clrLen);
            }
            cursor += clrLen;
        }
        if (encLen == 0u) {
            continue;
        }
        if (!hasEncryptedPayload || cryptoInfo.type == V1_0::ALGTYPE_UNENCRYPTED) {
            if (srcPtr + cursor != dstPtr + cursor) {
                std::memmove(dstPtr + cursor, srcPtr + cursor, encLen);
            }
            cursor += encLen;
            continue;
        }

        if (cryptoInfo.type == V1_0::ALGTYPE_AES_CTR ||
            cryptoInfo.type == V1_0::ALGTYPE_AES_WV) {
            const uint32_t encBlk = cryptoInfo.pattern.encryptBlocks;
            const uint32_t skipBlk = cryptoInfo.pattern.skipBlocks;
            if (encBlk == 0u && skipBlk == 0u) {
                /* Standard ISO/IEC 23001-7 'cenc' continuous CTR stream across subsamples */
                for (uint32_t b = 0u; b < encLen; ++b) {
                    if (ksOff >= 16u) {
                        aes.EncryptBlock(ctr, ks);
                        IncrementBe64Counter(ctr);
                        ksOff = 0u;
                    }
                    dstPtr[cursor + b] = srcPtr[cursor + b] ^ ks[ksOff++];
                }
            } else {
                /* 'cens' pattern CTR mode */
                uint32_t fullBlocks = encLen / 16u;
                uint32_t remBytes = encLen % 16u;
                uint32_t cycle = encBlk + skipBlk;
                for (uint32_t blk = 0u; blk < fullBlocks; ++blk) {
                    size_t off = cursor + static_cast<size_t>(blk) * 16u;
                    if (cycle == 0u || (blk % cycle) < encBlk) {
                        aes.EncryptBlock(ctr, ks);
                        IncrementBe64Counter(ctr);
                        for (size_t k = 0u; k < 16u; ++k) {
                            dstPtr[off + k] = srcPtr[off + k] ^ ks[k];
                        }
                    } else if (srcPtr + off != dstPtr + off) {
                        std::memmove(dstPtr + off, srcPtr + off, 16u);
                    }
                }
                if (remBytes > 0u) {
                    size_t off = cursor + static_cast<size_t>(fullBlocks) * 16u;
                    if (srcPtr + off != dstPtr + off) {
                        std::memmove(dstPtr + off, srcPtr + off, remBytes);
                    }
                }
            }
        } else {
            /* ISO/IEC 23001-7 'cbc1' / 'cbcs' pattern AES-128-CBC (IV resets per subsample in cbcs) */
            const uint32_t encBlk = cryptoInfo.pattern.encryptBlocks;
            const uint32_t skipBlk = cryptoInfo.pattern.skipBlocks;
            const bool isCbcs = (encBlk > 0u || skipBlk > 0u);
            uint8_t chainIv[16];
            if (isCbcs || s == 0u) {
                std::memcpy(chainIv, iv16, 16u);
            }
            uint32_t fullBlocks = encLen / 16u;
            uint32_t remBytes = encLen % 16u;
            uint32_t cycle = encBlk + skipBlk;
            for (uint32_t blk = 0u; blk < fullBlocks; ++blk) {
                size_t off = cursor + static_cast<size_t>(blk) * 16u;
                if (!isCbcs || (cycle > 0u && (blk % cycle) < encBlk)) {
                    uint8_t cipherCopy[16];
                    std::memcpy(cipherCopy, srcPtr + off, 16u);
                    uint8_t plain[16];
                    aes.DecryptBlock(cipherCopy, plain);
                    for (size_t k = 0u; k < 16u; ++k) {
                        dstPtr[off + k] = plain[k] ^ chainIv[k];
                    }
                    std::memcpy(chainIv, cipherCopy, 16u);
                } else if (srcPtr + off != dstPtr + off) {
                    std::memmove(dstPtr + off, srcPtr + off, 16u);
                }
            }
            if (remBytes > 0u) {
                size_t off = cursor + static_cast<size_t>(fullBlocks) * 16u;
                if (srcPtr + off != dstPtr + off) {
                    std::memmove(dstPtr + off, srcPtr + off, remBytes);
                }
            }
        }
        cursor += encLen;
    }

    if (sameFd) {
        (void)munmap(dstMap, dstMapLen);
    } else {
        (void)munmap(dstMap, dstMapLen);
        (void)munmap(srcMap, srcMapLen);
    }
    sess->AddDecryptedBytes(totalBytes);
    CloseDrmBufferFdsOnce(srcBuffer, destBuffer, closeFds);
    return DRM_HDF_SUCCESS;
}

/* ---- IMediaKeySystem Implementation ---- */

class __attribute__((visibility("default"))) ClearKeySystemImpl final
    : public V1_0::IMediaKeySystem {
public:
    explicit ClearKeySystemImpl(const std::string &bundleName, bool closeDecryptFds = true) noexcept
        : closeDecryptFds_(closeDecryptFds)
    {
        configStrings_["vendor"] = "dijun-open-bsp";
        configStrings_["version"] = "1.1.0";
        configStrings_["description"] = "W3C ClearKey 1.1 CDM (OpenHarmony V1_1)";
        configStrings_["algorithms"] = "AES-CBC,AES-CTR";
        if (!bundleName.empty()) {
            configStrings_["bundleName"] = bundleName;
        }
    }

    ~ClearKeySystemImpl() override
    {
        Destroy();
    }

    int32_t GetConfigurationString(const std::string &name, std::string &value) override
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = configStrings_.find(name);
        if (it == configStrings_.end()) {
            return DRM_HDF_ERR_INVALID_PARAM;
        }
        value = it->second;
        return DRM_HDF_SUCCESS;
    }

    int32_t SetConfigurationString(const std::string &name, const std::string &value) override
    {
        if (name.empty()) {
            return DRM_HDF_ERR_INVALID_PARAM;
        }
        std::lock_guard<std::mutex> lock(mu_);
        configStrings_[name] = value;
        return DRM_HDF_SUCCESS;
    }

    int32_t GetConfigurationByteArray(const std::string &name, std::vector<uint8_t> &value) override
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (name == "deviceUniqueId") {
            static const uint8_t kClearKeyDevId[16] = {
                'D','I','J','U','N','-','C','L','E','A','R','K','E','Y','1','1'
            };
            value.assign(kClearKeyDevId, kClearKeyDevId + 16u);
            return DRM_HDF_SUCCESS;
        }
        auto it = configBytes_.find(name);
        if (it == configBytes_.end()) {
            return DRM_HDF_ERR_INVALID_PARAM;
        }
        value = it->second;
        return DRM_HDF_SUCCESS;
    }

    int32_t SetConfigurationByteArray(const std::string &name, const std::vector<uint8_t> &value) override
    {
        if (name.empty()) {
            return DRM_HDF_ERR_INVALID_PARAM;
        }
        std::lock_guard<std::mutex> lock(mu_);
        configBytes_[name] = value;
        return DRM_HDF_SUCCESS;
    }

    int32_t GetStatistics(std::map<std::string, std::string> &statistics) override
    {
        std::lock_guard<std::mutex> lock(mu_);
        uint64_t totalBytes = 0u;
        for (const auto &s : sessions_) {
            if (s != nullptr) {
                totalBytes += s->GetDecryptedBytes();
            }
        }
        statistics.clear();
        statistics["SessionCount"] = std::to_string(sessions_.size());
        statistics["DecryptedBytes"] = std::to_string(totalBytes);
        return DRM_HDF_SUCCESS;
    }

    int32_t GetMaxContentProtectionLevel(V1_0::ContentProtectionLevel &level) override
    {
        level = V1_0::CONTENT_PROTECTION_LEVEL_SW_CRYPTO;
        return DRM_HDF_SUCCESS;
    }

    int32_t GenerateKeySystemRequest(std::string &defaultUrl, std::vector<uint8_t> &request) override
    {
        defaultUrl = "https://www.w3.org/TR/encrypted-media/#clear-key";
        static const char kReq[] = "{\"signedRequest\":\"clearkey-1.1-self-provisioned\"}";
        request.assign(reinterpret_cast<const uint8_t *>(kReq),
            reinterpret_cast<const uint8_t *>(kReq) + sizeof(kReq) - 1u);
        return DRM_HDF_SUCCESS;
    }

    int32_t ProcessKeySystemResponse(const std::vector<uint8_t> &response) override
    {
        (void)response;
        return DRM_HDF_SUCCESS;
    }

    int32_t GetOemCertificateStatus(V1_0::CertificateStatus &status) override
    {
        status = V1_0::CERT_STATUS_PROVISIONED;
        return DRM_HDF_SUCCESS;
    }

    int32_t SetCallback(const OHOS::sptr<V1_0::IMediaKeySystemCallback> &systemCallback) override
    {
        std::lock_guard<std::mutex> lock(mu_);
        callback_ = systemCallback;
        return DRM_HDF_SUCCESS;
    }

    int32_t CreateMediaKeySession(V1_0::ContentProtectionLevel level,
        OHOS::sptr<V1_0::IMediaKeySession> &keySession) override
    {
        if (level > V1_0::CONTENT_PROTECTION_LEVEL_SW_CRYPTO) {
            keySession = nullptr;
            return DRM_HDF_ERR_NOT_SUPPORT;
        }
        std::lock_guard<std::mutex> lock(mu_);
        if (destroyed_) {
            keySession = nullptr;
            return DRM_HDF_FAILURE;
        }
        OHOS::sptr<ClearKeySessionImpl> sess =
            new (std::nothrow) ClearKeySessionImpl(level, closeDecryptFds_);
        if (sess == nullptr) {
            keySession = nullptr;
            return DRM_HDF_FAILURE;
        }
        sessions_.push_back(sess);
        keySession = sess;
        return DRM_HDF_SUCCESS;
    }

    int32_t GetOfflineMediaKeyIds(std::vector<std::vector<uint8_t>> &mediaKeyIds) override
    {
        mediaKeyIds.clear();
        auto &store = GlobalOfflineStore();
        std::lock_guard<std::mutex> slk(store.mu);
        for (const auto &kv : store.records) {
            mediaKeyIds.push_back(kv.first);
        }
        return DRM_HDF_SUCCESS;
    }

    int32_t GetOfflineMediaKeyStatus(const std::vector<uint8_t> &mediaKeyId,
        V1_0::OfflineMediaKeyStatus &mediaKeyStatus) override
    {
        auto &store = GlobalOfflineStore();
        std::lock_guard<std::mutex> slk(store.mu);
        mediaKeyStatus = (store.records.find(mediaKeyId) != store.records.end())
            ? V1_0::OFFLINE_MEDIA_KEY_STATUS_USABLE
            : V1_0::OFFLINE_MEDIA_KEY_STATUS_UNKNOWN;
        return DRM_HDF_SUCCESS;
    }

    int32_t ClearOfflineMediaKeys(const std::vector<uint8_t> &mediaKeyId) override
    {
        auto &store = GlobalOfflineStore();
        std::lock_guard<std::mutex> slk(store.mu);
        if (store.records.erase(mediaKeyId) == 0u) {
            return DRM_HDF_ERR_INVALID_PARAM;
        }
        return DRM_HDF_SUCCESS;
    }

    int32_t GetOemCertificate(OHOS::sptr<V1_0::IOemCertificate> &oemCert) override
    {
        oemCert = nullptr;
        return DRM_HDF_ERR_NOT_SUPPORT;
    }

    int32_t Destroy() override
    {
        std::vector<OHOS::sptr<ClearKeySessionImpl>> local;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (destroyed_) {
                return DRM_HDF_SUCCESS;
            }
            destroyed_ = true;
            local.swap(sessions_);
            callback_ = nullptr;
        }
        for (auto &s : local) {
            if (s != nullptr) {
                (void)s->Destroy();
            }
        }
        return DRM_HDF_SUCCESS;
    }

private:
    std::mutex mu_;
    bool closeDecryptFds_{true};
    bool destroyed_{false};
    std::map<std::string, std::string> configStrings_;
    std::map<std::string, std::vector<uint8_t>> configBytes_;
    std::vector<OHOS::sptr<ClearKeySessionImpl>> sessions_;
    OHOS::sptr<V1_0::IMediaKeySystemCallback> callback_;
};

} // namespace ClearKey
} // namespace Drm
} // namespace HDI
} // namespace OHOS

#endif /* DIJUN_CLEARKEY_CORE_H */
