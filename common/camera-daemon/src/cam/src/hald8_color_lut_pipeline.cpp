/* SPDX-License-Identifier: Apache-2.0 */
#include "hald8_color_lut_pipeline.h"
#include "cam_wire_protocol.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace {

static void copy_cstr_safe(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static inline uint32_t rd_be32(const uint8_t *p)
{
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

static inline void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

static uint32_t compute_adler32(const uint8_t *data, size_t len)
{
    constexpr uint32_t kMod = 65521u;
    uint32_t a = 1u;
    uint32_t b = 0u;
    size_t i = 0u;
    while (i < len) {
        size_t chunk = len - i;
        if (chunk > 5552u) chunk = 5552u;
        for (size_t k = 0u; k < chunk; ++k) {
            a += data[i + k];
            b += a;
        }
        a %= kMod;
        b %= kMod;
        i += chunk;
    }
    return (b << 16) | a;
}

static uint32_t compute_crc32_png(const uint8_t *type4, const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    auto step_byte = [&](uint8_t byte_val) {
        crc ^= static_cast<uint32_t>(byte_val);
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    };
    for (size_t i = 0u; i < 4u; ++i) step_byte(type4[i]);
    for (size_t i = 0u; i < len; ++i) step_byte(data[i]);
    return crc ^ 0xFFFFFFFFu;
}

/* ============================================================================
 * Minimal Self-Contained RFC 1950 / RFC 1951 Zlib + DEFLATE Decompressor
 * (-nostdlib++ safe, strict bounds checking, zero external libz dependency)
 * ============================================================================ */
struct BitReader {
    const uint8_t *src;
    size_t len;
    size_t byte_pos;
    uint32_t bit_buf;
    uint32_t bit_cnt;

    bool EnsureBits(uint32_t n)
    {
        while (bit_cnt < n) {
            if (byte_pos >= len) {
                return false;
            }
            bit_buf |= static_cast<uint32_t>(src[byte_pos++]) << bit_cnt;
            bit_cnt += 8u;
        }
        return true;
    }

    int ReadBits(uint32_t n, uint32_t *out)
    {
        if (n == 0u) {
            *out = 0u;
            return 0;
        }
        if (!EnsureBits(n)) return -EBADMSG;
        *out = bit_buf & ((1u << n) - 1u);
        bit_buf >>= n;
        bit_cnt -= n;
        return 0;
    }

    void AlignToByte()
    {
        const uint32_t drop = bit_cnt & 7u;
        bit_buf >>= drop;
        bit_cnt -= drop;
    }

    int ReadAlignedBytes(uint8_t *dst, size_t n)
    {
        AlignToByte();
        while (bit_cnt >= 8u && n > 0u) {
            *dst++ = static_cast<uint8_t>(bit_buf & 0xFFu);
            bit_buf >>= 8u;
            bit_cnt -= 8u;
            --n;
        }
        if (byte_pos + n > len) return -EBADMSG;
        if (n > 0u) {
            memcpy(dst, src + byte_pos, n);
            byte_pos += n;
        }
        return 0;
    }
};

struct HuffTable {
    static constexpr uint32_t kMaxBits = 15u;
    static constexpr uint32_t kMaxSyms = 288u;
    uint16_t counts[kMaxBits + 1u];
    uint16_t symbols[kMaxSyms];

    int Build(const uint8_t *lengths, uint32_t num_syms)
    {
        if (num_syms > kMaxSyms) return -EINVAL;
        memset(counts, 0, sizeof(counts));
        memset(symbols, 0, sizeof(symbols));

        for (uint32_t i = 0u; i < num_syms; ++i) {
            if (lengths[i] > kMaxBits) return -EBADMSG;
            ++counts[lengths[i]];
        }
        if (counts[0] == num_syms) {
            return 0; /* Empty table */
        }

        /* Check oversubscribed canonical tree */
        int32_t left = 1;
        for (uint32_t bits = 1u; bits <= kMaxBits; ++bits) {
            left <<= 1;
            left -= static_cast<int32_t>(counts[bits]);
            if (left < 0) return -EBADMSG;
        }

        uint16_t offsets[kMaxBits + 1u]{};
        offsets[1] = 0u;
        for (uint32_t bits = 1u; bits < kMaxBits; ++bits) {
            offsets[bits + 1u] = static_cast<uint16_t>(offsets[bits] + counts[bits]);
        }
        for (uint32_t sym = 0u; sym < num_syms; ++sym) {
            const uint8_t l = lengths[sym];
            if (l != 0u) {
                symbols[offsets[l]++] = static_cast<uint16_t>(sym);
            }
        }
        return 0;
    }

    int Decode(BitReader &br, uint32_t *out_sym) const
    {
        int32_t code = 0;
        int32_t first = 0;
        int32_t index = 0;
        for (uint32_t len = 1u; len <= kMaxBits; ++len) {
            uint32_t bit = 0u;
            if (br.ReadBits(1u, &bit) != 0) return -EBADMSG;
            code |= static_cast<int32_t>(bit);
            const int32_t cnt = static_cast<int32_t>(counts[len]);
            if (code - cnt < first) {
                *out_sym = symbols[index + (code - first)];
                return 0;
            }
            index += cnt;
            first += cnt;
            first <<= 1;
            code <<= 1;
        }
        return -EBADMSG;
    }
};

static int zlib_inflate_exact_max(
    const uint8_t *zdata,
    size_t zlen,
    uint8_t *out_buf,
    size_t expected_len)
{
    if (!zdata || zlen < 6u || !out_buf || expected_len == 0u) {
        return -EINVAL;
    }
    /* RFC 1950 2-byte header validation */
    const uint8_t cmf = zdata[0];
    const uint8_t flg = zdata[1];
    if ((cmf & 0x0Fu) != 8u || ((cmf >> 4) > 7u)) return -EBADMSG;
    if ((((static_cast<uint32_t>(cmf) << 8) | flg) % 31u) != 0u) return -EBADMSG;
    if ((flg & 0x20u) != 0u) return -ENOTSUP; /* Preset dictionary unsupported in PNG */

    BitReader br{zdata, zlen - 4u, 2u, 0u, 0u};

    static const uint16_t kLenBase[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const uint8_t kLenExtra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const uint16_t kDistBase[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
        8193, 12289, 16385, 24577
    };
    static const uint8_t kDistExtra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };
    static const uint8_t kCodeOrder[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };

    size_t out_pos = 0u;
    uint32_t bfinal = 0u;
    HuffTable lit_tab{};
    HuffTable dist_tab{};

    do {
        uint32_t btype = 0u;
        if (br.ReadBits(1u, &bfinal) != 0 || br.ReadBits(2u, &btype) != 0) {
            return -EBADMSG;
        }
        if (btype == 0u) {
            uint8_t hdr4[4]{};
            if (br.ReadAlignedBytes(hdr4, 4u) != 0) return -EBADMSG;
            const uint16_t blen = static_cast<uint16_t>(hdr4[0] | (static_cast<uint16_t>(hdr4[1]) << 8));
            const uint16_t nlen = static_cast<uint16_t>(hdr4[2] | (static_cast<uint16_t>(hdr4[3]) << 8));
            if (static_cast<uint16_t>(blen ^ 0xFFFFu) != nlen) return -EBADMSG;
            if (out_pos + blen > expected_len) return -ENOSPC;
            if (br.ReadAlignedBytes(out_buf + out_pos, blen) != 0) return -EBADMSG;
            out_pos += blen;
        } else if (btype == 1u || btype == 2u) {
            if (btype == 1u) {
                uint8_t lit_lens[288];
                uint8_t dist_lens[32];
                for (uint32_t i = 0u; i <= 143u; ++i) lit_lens[i] = 8u;
                for (uint32_t i = 144u; i <= 255u; ++i) lit_lens[i] = 9u;
                for (uint32_t i = 256u; i <= 279u; ++i) lit_lens[i] = 7u;
                for (uint32_t i = 280u; i <= 287u; ++i) lit_lens[i] = 8u;
                for (uint32_t i = 0u; i < 32u; ++i) dist_lens[i] = 5u;
                if (lit_tab.Build(lit_lens, 288u) != 0 || dist_tab.Build(dist_lens, 32u) != 0) {
                    return -EBADMSG;
                }
            } else {
                uint32_t hlit = 0u, hdist = 0u, hclen = 0u;
                if (br.ReadBits(5u, &hlit) != 0 ||
                    br.ReadBits(5u, &hdist) != 0 ||
                    br.ReadBits(4u, &hclen) != 0) {
                    return -EBADMSG;
                }
                hlit += 257u;
                hdist += 1u;
                hclen += 4u;
                if (hlit > 286u || hdist > 30u) return -EBADMSG;

                uint8_t cl_lens[19]{};
                for (uint32_t i = 0u; i < hclen; ++i) {
                    uint32_t v = 0u;
                    if (br.ReadBits(3u, &v) != 0) return -EBADMSG;
                    cl_lens[kCodeOrder[i]] = static_cast<uint8_t>(v);
                }
                HuffTable cl_tab{};
                if (cl_tab.Build(cl_lens, 19u) != 0) return -EBADMSG;

                uint8_t all_lens[320]{};
                const uint32_t total_codes = hlit + hdist;
                uint32_t idx = 0u;
                while (idx < total_codes) {
                    uint32_t sym = 0u;
                    if (cl_tab.Decode(br, &sym) != 0) return -EBADMSG;
                    if (sym < 16u) {
                        all_lens[idx++] = static_cast<uint8_t>(sym);
                    } else {
                        uint32_t rep = 0u;
                        uint8_t val = 0u;
                        if (sym == 16u) {
                            if (idx == 0u) return -EBADMSG;
                            uint32_t ex = 0u;
                            if (br.ReadBits(2u, &ex) != 0) return -EBADMSG;
                            rep = 3u + ex;
                            val = all_lens[idx - 1u];
                        } else if (sym == 17u) {
                            uint32_t ex = 0u;
                            if (br.ReadBits(3u, &ex) != 0) return -EBADMSG;
                            rep = 3u + ex;
                        } else if (sym == 18u) {
                            uint32_t ex = 0u;
                            if (br.ReadBits(7u, &ex) != 0) return -EBADMSG;
                            rep = 11u + ex;
                        } else {
                            return -EBADMSG;
                        }
                        if (idx + rep > total_codes) return -EBADMSG;
                        for (uint32_t r = 0u; r < rep; ++r) {
                            all_lens[idx++] = val;
                        }
                    }
                }
                if (lit_tab.Build(all_lens, hlit) != 0 ||
                    dist_tab.Build(all_lens + hlit, hdist) != 0) {
                    return -EBADMSG;
                }
            }

            while (true) {
                uint32_t sym = 0u;
                if (lit_tab.Decode(br, &sym) != 0) return -EBADMSG;
                if (sym < 256u) {
                    if (out_pos >= expected_len) return -ENOSPC;
                    out_buf[out_pos++] = static_cast<uint8_t>(sym);
                } else if (sym == 256u) {
                    break;
                } else {
                    sym -= 257u;
                    if (sym >= 29u) return -EBADMSG;
                    uint32_t ex_l = 0u;
                    if (br.ReadBits(kLenExtra[sym], &ex_l) != 0) return -EBADMSG;
                    const size_t match_len = static_cast<size_t>(kLenBase[sym]) + ex_l;

                    uint32_t dsym = 0u;
                    if (dist_tab.Decode(br, &dsym) != 0 || dsym >= 30u) return -EBADMSG;
                    uint32_t ex_d = 0u;
                    if (br.ReadBits(kDistExtra[dsym], &ex_d) != 0) return -EBADMSG;
                    const size_t dist = static_cast<size_t>(kDistBase[dsym]) + ex_d;
                    if (dist == 0u || dist > out_pos || out_pos + match_len > expected_len) {
                        return -EBADMSG;
                    }
                    for (size_t k = 0u; k < match_len; ++k) {
                        out_buf[out_pos] = out_buf[out_pos - dist];
                        ++out_pos;
                    }
                }
            }
        } else {
            return -EBADMSG;
        }
    } while (bfinal == 0u);

    if (out_pos != expected_len) {
        return -EBADMSG;
    }
    const uint32_t want_adler = rd_be32(zdata + (zlen - 4u));
    const uint32_t got_adler = compute_adler32(out_buf, expected_len);
    if (want_adler != got_adler) {
        return -EBADMSG;
    }
    return 0;
}

static inline uint8_t paeth_predict(int32_t a, int32_t b, int32_t c)
{
    const int32_t p = a + b - c;
    const int32_t pa = (p >= a) ? (p - a) : (a - p);
    const int32_t pb = (p >= b) ? (p - b) : (b - p);
    const int32_t pc = (p >= c) ? (p - c) : (c - p);
    if (pa <= pb && pa <= pc) return static_cast<uint8_t>(a);
    if (pb <= pc) return static_cast<uint8_t>(b);
    return static_cast<uint8_t>(c);
}

static const char *const kHald8ColorFileNames[4] = {
    "130_Hald8ColorNatural.png",
    "reference_vivid_lut.png",
    "131_MonochromeTrue.png",
    "132_MonochromeHighContrast.png",
};

} // namespace

extern "C" int dijun_png_decode_rgb8(
    const uint8_t *png_bytes,
    size_t png_len,
    uint32_t *out_w,
    uint32_t *out_h,
    uint8_t **out_rgb24)
{
    if (out_w) *out_w = 0u;
    if (out_h) *out_h = 0u;
    if (out_rgb24) *out_rgb24 = nullptr;
    if (!png_bytes || png_len < 33u || !out_w || !out_h || !out_rgb24) {
        return -EINVAL;
    }
    static const uint8_t kPngSig[8] = {0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au};
    if (memcmp(png_bytes, kPngSig, 8u) != 0) {
        return -EBADMSG;
    }

    uint32_t width = 0u;
    uint32_t height = 0u;
    uint8_t bpp = 3u;
    bool got_ihdr = false;
    bool got_iend = false;

    uint8_t *idat_buf = nullptr;
    size_t idat_len = 0u;
    size_t idat_cap = 0u;
    constexpr size_t kMaxIdatBytes = 32u * 1024u * 1024u;

    size_t pos = 8u;
    while (pos + 12u <= png_len) {
        const uint32_t clen = rd_be32(png_bytes + pos);
        const uint8_t *ctype = png_bytes + pos + 4u;
        if (clen > png_len - (pos + 12u)) {
            free(idat_buf);
            return -EBADMSG;
        }
        const uint8_t *cdata = png_bytes + pos + 8u;
        const uint32_t chunk_crc = rd_be32(cdata + clen);
        pos += 12u + clen;

        if (memcmp(ctype, "IHDR", 4u) == 0) {
            if (clen != 13u || got_ihdr || compute_crc32_png(ctype, cdata, clen) != chunk_crc) {
                free(idat_buf);
                return -EBADMSG;
            }
            width = rd_be32(cdata);
            height = rd_be32(cdata + 4u);
            const uint8_t bit_depth = cdata[8];
            const uint8_t color_type = cdata[9];
            const uint8_t comp = cdata[10];
            const uint8_t filt = cdata[11];
            const uint8_t interlace = cdata[12];
            if (width == 0u || height == 0u || width > 4096u || height > 4096u ||
                bit_depth != 8u || (color_type != 2u && color_type != 6u) ||
                comp != 0u || filt != 0u || interlace != 0u) {
                free(idat_buf);
                return -ENOTSUP;
            }
            bpp = (color_type == 6u) ? 4u : 3u;
            got_ihdr = true;
        } else if (memcmp(ctype, "IDAT", 4u) == 0) {
            if (!got_ihdr || compute_crc32_png(ctype, cdata, clen) != chunk_crc) {
                free(idat_buf);
                return -EBADMSG;
            }
            if (clen > 0u) {
                if (clen > kMaxIdatBytes || idat_len > kMaxIdatBytes - clen) {
                    free(idat_buf);
                    return -EFBIG;
                }
                if (idat_len + clen > idat_cap) {
                    size_t new_cap = (idat_cap == 0u) ? (clen + 4096u) : (idat_cap * 2u + clen);
                    if (new_cap > kMaxIdatBytes) {
                        new_cap = kMaxIdatBytes;
                    }
                    if (new_cap < idat_len + clen) {
                        new_cap = idat_len + clen;
                    }
                    uint8_t *nb = static_cast<uint8_t *>(realloc(idat_buf, new_cap));
                    if (!nb) {
                        free(idat_buf);
                        return -ENOMEM;
                    }
                    idat_buf = nb;
                    idat_cap = new_cap;
                }
                memcpy(idat_buf + idat_len, cdata, clen);
                idat_len += clen;
            }
        } else if (memcmp(ctype, "IEND", 4u) == 0) {
            if (clen != 0u || compute_crc32_png(ctype, cdata, clen) != chunk_crc) {
                free(idat_buf);
                return -EBADMSG;
            }
            got_iend = true;
            break;
        }
    }

    if (!got_ihdr || !got_iend || !idat_buf || idat_len < 6u) {
        free(idat_buf);
        return -EBADMSG;
    }

    const size_t src_row_bytes = static_cast<size_t>(width) * static_cast<size_t>(bpp);
    const size_t dst_row_bytes = static_cast<size_t>(width) * 3u;
    const size_t raw_bytes = static_cast<size_t>(height) * (1u + src_row_bytes);
    uint8_t *raw_scan = static_cast<uint8_t *>(malloc(raw_bytes));
    if (!raw_scan) {
        free(idat_buf);
        return -ENOMEM;
    }

    const int zrc = zlib_inflate_exact_max(idat_buf, idat_len, raw_scan, raw_bytes);
    free(idat_buf);
    if (zrc != 0) {
        free(raw_scan);
        return zrc;
    }

    const size_t img_bytes = static_cast<size_t>(height) * dst_row_bytes;
    uint8_t *rgb = static_cast<uint8_t *>(malloc(img_bytes));
    if (!rgb) {
        free(raw_scan);
        return -ENOMEM;
    }

    uint8_t *row_scratch = nullptr;
    if (bpp == 4u) {
        row_scratch = static_cast<uint8_t *>(malloc(src_row_bytes * 2u));
        if (!row_scratch) {
            free(rgb);
            free(raw_scan);
            return -ENOMEM;
        }
    }

    for (uint32_t y = 0u; y < height; ++y) {
        const uint8_t *srow = raw_scan + static_cast<size_t>(y) * (1u + src_row_bytes);
        const uint8_t ft = srow[0];
        const uint8_t *fbytes = srow + 1u;
        uint8_t *drow = (bpp == 3u)
                            ? (rgb + static_cast<size_t>(y) * dst_row_bytes)
                            : (row_scratch + (y & 1u) * src_row_bytes);
        const uint8_t *prow = (y > 0u)
                                  ? ((bpp == 3u)
                                         ? (rgb + static_cast<size_t>(y - 1u) * dst_row_bytes)
                                         : (row_scratch + ((y - 1u) & 1u) * src_row_bytes))
                                  : nullptr;

        if (ft == 0u) {
            memcpy(drow, fbytes, src_row_bytes);
        } else if (ft == 1u) {
            for (size_t i = 0u; i < src_row_bytes; ++i) {
                const uint8_t a = (i >= bpp) ? drow[i - bpp] : 0u;
                drow[i] = static_cast<uint8_t>(fbytes[i] + a);
            }
        } else if (ft == 2u) {
            for (size_t i = 0u; i < src_row_bytes; ++i) {
                const uint8_t b = prow ? prow[i] : 0u;
                drow[i] = static_cast<uint8_t>(fbytes[i] + b);
            }
        } else if (ft == 3u) {
            for (size_t i = 0u; i < src_row_bytes; ++i) {
                const uint32_t a = (i >= bpp) ? drow[i - bpp] : 0u;
                const uint32_t b = prow ? prow[i] : 0u;
                drow[i] = static_cast<uint8_t>(fbytes[i] + ((a + b) >> 1));
            }
        } else if (ft == 4u) {
            for (size_t i = 0u; i < src_row_bytes; ++i) {
                const int32_t a = (i >= bpp) ? drow[i - bpp] : 0;
                const int32_t b = prow ? prow[i] : 0;
                const int32_t c = (prow && i >= bpp) ? prow[i - bpp] : 0;
                drow[i] = static_cast<uint8_t>(fbytes[i] + paeth_predict(a, b, c));
            }
        } else {
            free(row_scratch);
            free(rgb);
            free(raw_scan);
            return -EBADMSG;
        }

        if (bpp == 4u) {
            uint8_t *out_row = rgb + static_cast<size_t>(y) * dst_row_bytes;
            for (uint32_t x = 0u; x < width; ++x) {
                const uint8_t *sp = drow + static_cast<size_t>(x) * 4u;
                uint8_t *dp = out_row + static_cast<size_t>(x) * 3u;
                dp[0] = sp[0];
                dp[1] = sp[1];
                dp[2] = sp[2];
            }
        }
    }

    free(row_scratch);
    free(raw_scan);
    *out_w = width;
    *out_h = height;
    *out_rgb24 = rgb;
    return 0;
}

static int png_encode_uncompressed_common(
    const uint8_t *pixels,
    uint32_t width,
    uint32_t height,
    uint8_t bpp,
    uint8_t color_type,
    uint8_t filter_mode,
    uint8_t *out_png,
    size_t out_cap,
    size_t *out_len)
{
    if (out_len) *out_len = 0u;
    if (!pixels || width == 0u || height == 0u || width > 4096u || height > 4096u ||
        (bpp != 3u && bpp != 4u) || filter_mode > 4u || !out_png || !out_len) {
        return -EINVAL;
    }
    const size_t row_bytes = static_cast<size_t>(width) * static_cast<size_t>(bpp);
    const size_t raw_bytes = static_cast<size_t>(height) * (1u + row_bytes);
    const size_t num_blocks = (raw_bytes + 65534u) / 65535u;
    const size_t z_bytes = 2u + num_blocks * 5u + raw_bytes + 4u;
    const size_t total_png = 8u + (12u + 13u) + (12u + z_bytes) + 12u;
    if (out_cap < total_png) {
        return -ENOSPC;
    }

    uint8_t *raw_scan = static_cast<uint8_t *>(malloc(raw_bytes));
    if (!raw_scan) return -ENOMEM;

    for (uint32_t y = 0u; y < height; ++y) {
        const uint8_t *srow = pixels + static_cast<size_t>(y) * row_bytes;
        const uint8_t *prow = (y > 0u) ? (pixels + static_cast<size_t>(y - 1u) * row_bytes) : nullptr;
        uint8_t *drow = raw_scan + static_cast<size_t>(y) * (1u + row_bytes);
        drow[0] = filter_mode;
        uint8_t *fbytes = drow + 1u;
        for (size_t i = 0u; i < row_bytes; ++i) {
            const int32_t a = (i >= bpp) ? srow[i - bpp] : 0;
            const int32_t b = prow ? prow[i] : 0;
            const int32_t c = (prow && i >= bpp) ? prow[i - bpp] : 0;
            uint8_t pred = 0u;
            if (filter_mode == 1u) pred = static_cast<uint8_t>(a);
            else if (filter_mode == 2u) pred = static_cast<uint8_t>(b);
            else if (filter_mode == 3u) pred = static_cast<uint8_t>((a + b) >> 1);
            else if (filter_mode == 4u) pred = paeth_predict(a, b, c);
            fbytes[i] = static_cast<uint8_t>(srow[i] - pred);
        }
    }

    size_t p = 0u;
    static const uint8_t kSig[8] = {0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au};
    memcpy(out_png + p, kSig, 8u);
    p += 8u;

    auto write_chunk = [&](const char type4[4], const uint8_t *cdata, size_t clen) {
        wr_be32(out_png + p, static_cast<uint32_t>(clen));
        memcpy(out_png + p + 4u, type4, 4u);
        if (clen > 0u) {
            memcpy(out_png + p + 8u, cdata, clen);
        }
        const uint32_t crc = compute_crc32_png(reinterpret_cast<const uint8_t *>(type4), cdata, clen);
        wr_be32(out_png + p + 8u + clen, crc);
        p += 12u + clen;
    };

    uint8_t ihdr[13]{};
    wr_be32(ihdr, width);
    wr_be32(ihdr + 4u, height);
    ihdr[8] = 8u;  /* 8-bit */
    ihdr[9] = color_type;
    write_chunk("IHDR", ihdr, sizeof(ihdr));

    uint8_t *zbuf = static_cast<uint8_t *>(malloc(z_bytes));
    if (!zbuf) {
        free(raw_scan);
        return -ENOMEM;
    }
    zbuf[0] = 0x78u;
    zbuf[1] = 0x01u; /* CMF=0x78, FLG=0x01 (0x7801 % 31 == 0) */
    size_t zp = 2u;
    size_t rem = raw_bytes;
    size_t rpos = 0u;
    while (rem > 0u) {
        const uint16_t blk = (rem > 65535u) ? 65535u : static_cast<uint16_t>(rem);
        const uint16_t nblk = static_cast<uint16_t>(blk ^ 0xFFFFu);
        zbuf[zp + 0u] = (rem <= 65535u) ? 1u : 0u; /* BFINAL=1 on last stored block, BTYPE=00 */
        zbuf[zp + 1u] = static_cast<uint8_t>(blk & 0xFFu);
        zbuf[zp + 2u] = static_cast<uint8_t>((blk >> 8) & 0xFFu);
        zbuf[zp + 3u] = static_cast<uint8_t>(nblk & 0xFFu);
        zbuf[zp + 4u] = static_cast<uint8_t>((nblk >> 8) & 0xFFu);
        memcpy(zbuf + zp + 5u, raw_scan + rpos, blk);
        zp += 5u + blk;
        rpos += blk;
        rem -= blk;
    }
    wr_be32(zbuf + zp, compute_adler32(raw_scan, raw_bytes));
    zp += 4u;
    free(raw_scan);

    write_chunk("IDAT", zbuf, zp);
    free(zbuf);
    write_chunk("IEND", nullptr, 0u);

    *out_len = p;
    return 0;
}

extern "C" int dijun_png_encode_rgb8_uncompressed(
    const uint8_t *rgb24,
    uint32_t width,
    uint32_t height,
    uint8_t filter_mode,
    uint8_t *out_png,
    size_t out_cap,
    size_t *out_len)
{
    return png_encode_uncompressed_common(rgb24, width, height, 3u, 2u, filter_mode, out_png, out_cap, out_len);
}

extern "C" int dijun_png_encode_rgba8_uncompressed(
    const uint8_t *rgba32,
    uint32_t width,
    uint32_t height,
    uint8_t filter_mode,
    uint8_t *out_png,
    size_t out_cap,
    size_t *out_len)
{
    return png_encode_uncompressed_common(rgba32, width, height, 4u, 6u, filter_mode, out_png, out_cap, out_len);
}

extern "C" int dijun_square8x8_512_to_cube64(
    const uint8_t *rgb512,
    uint32_t width,
    uint32_t height,
    uint8_t *out_cube64_rgb)
{
    if (!rgb512 || width != 512u || height != 512u || !out_cube64_rgb) {
        return -EINVAL;
    }
    /* Verified against all 7 OS4 odm.img LUT PNGs (12-permutation MAE + B-slice smoothness):
     * 512x512 row-major 8x8 Square Tile of 64x64:
     *   tile_x = b & 7, tile_y = b >> 3
     *   px = tile_x * 64 + r, py = tile_y * 64 + g */
    for (uint32_t b = 0u; b < 64u; ++b) {
        const uint32_t tile_x = b & 7u;
        const uint32_t tile_y = b >> 3u;
        for (uint32_t g = 0u; g < 64u; ++g) {
            const uint32_t py = tile_y * 64u + g;
            const uint8_t *src_row = rgb512 + (static_cast<size_t>(py) * 512u + tile_x * 64u) * 3u;
            uint8_t *dst_row = out_cube64_rgb + ((static_cast<size_t>(b) * 64u + g) * 64u) * 3u;
            memcpy(dst_row, src_row, 64u * 3u);
        }
    }
    return 0;
}

extern "C" int dijun_square8x8_512_rgba_to_cube64(
    const uint8_t *rgba512,
    uint32_t width,
    uint32_t height,
    uint8_t *out_cube64_rgb)
{
    if (!rgba512 || width != 512u || height != 512u || !out_cube64_rgb) {
        return -EINVAL;
    }
    for (uint32_t b = 0u; b < 64u; ++b) {
        const uint32_t tile_x = b & 7u;
        const uint32_t tile_y = b >> 3u;
        for (uint32_t g = 0u; g < 64u; ++g) {
            const uint32_t py = tile_y * 64u + g;
            const uint8_t *src_row = rgba512 + (static_cast<size_t>(py) * 512u + tile_x * 64u) * 4u;
            uint8_t *dst_row = out_cube64_rgb + ((static_cast<size_t>(b) * 64u + g) * 64u) * 3u;
            for (uint32_t r = 0u; r < 64u; ++r) {
                dst_row[r * 3u + 0u] = src_row[r * 4u + 0u];
                dst_row[r * 3u + 1u] = src_row[r * 4u + 1u];
                dst_row[r * 3u + 2u] = src_row[r * 4u + 2u];
            }
        }
    }
    return 0;
}

extern "C" int dijun_hald8_512_to_cube64(
    const uint8_t *rgb512,
    uint32_t width,
    uint32_t height,
    uint8_t *out_cube64_rgb)
{
    return dijun_square8x8_512_to_cube64(rgb512, width, height, out_cube64_rgb);
}

namespace {

static int64_t lut_monotonic_ms()
{
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec / 1000000L);
}

static bool is_finite_double(double v)
{
    return (v == v) && (v <= 1e300) && (v >= -1e300);
}

/* Locale-independent strict ASCII decimal floating-point parser (zero libm/LC_NUMERIC dep).
 * Rejects NaN, Inf, hex floats, comma decimals, empty tokens, or trailing junk. */
static bool parse_ascii_f64_strict(const char *s, size_t len, double *out_val)
{
    if (!s || len == 0u || !out_val) return false;
    size_t i = 0u;
    bool neg = false;
    if (s[i] == '+' || s[i] == '-') {
        neg = (s[i] == '-');
        ++i;
    }
    if (i >= len) return false;

    double mant = 0.0;
    int frac_exp = 0;
    uint32_t sig_digits = 0u;
    bool saw_digit = false;
    while (i < len && s[i] >= '0' && s[i] <= '9') {
        saw_digit = true;
        const int d = s[i] - '0';
        if (sig_digits < 18u) {
            if (d != 0 || sig_digits > 0u) {
                mant = mant * 10.0 + static_cast<double>(d);
                ++sig_digits;
            }
        } else {
            if (frac_exp < 1000) ++frac_exp;
        }
        ++i;
    }
    if (i < len && s[i] == '.') {
        ++i;
        while (i < len && s[i] >= '0' && s[i] <= '9') {
            saw_digit = true;
            const int d = s[i] - '0';
            if (sig_digits < 18u) {
                if (d != 0 || sig_digits > 0u) {
                    mant = mant * 10.0 + static_cast<double>(d);
                    ++sig_digits;
                }
                --frac_exp;
            }
            ++i;
        }
    }
    if (!saw_digit) return false;

    int exp10 = 0;
    if (i < len && (s[i] == 'e' || s[i] == 'E')) {
        ++i;
        bool exp_neg = false;
        if (i < len && (s[i] == '+' || s[i] == '-')) {
            exp_neg = (s[i] == '-');
            ++i;
        }
        if (i >= len || s[i] < '0' || s[i] > '9') return false;
        int ev = 0;
        while (i < len && s[i] >= '0' && s[i] <= '9') {
            if (ev < 10000) {
                ev = ev * 10 + (s[i] - '0');
            }
            ++i;
        }
        exp10 = exp_neg ? -ev : ev;
    }
    if (i != len) return false;

    if (mant == 0.0) {
        *out_val = 0.0;
        return true;
    }

    const int total_exp = exp10 + frac_exp;
    if (total_exp > 300) return false;
    if (total_exp < -300) {
        *out_val = 0.0;
        return true;
    }

    static const double kPow10Pos[9] = {
        1e1, 1e2, 1e4, 1e8, 1e16, 1e32, 1e64, 1e128, 1e256,
    };
    int ae = (total_exp < 0) ? -total_exp : total_exp;
    double scale = 1.0;
    for (int bit = 0; bit < 9 && ae > 0; ++bit) {
        if (ae & 1) {
            scale *= kPow10Pos[bit];
        }
        ae >>= 1;
    }
    double v = (total_exp < 0) ? (mant / scale) : (mant * scale);
    if (!is_finite_double(v)) return false;
    *out_val = neg ? -v : v;
    return true;
}

static bool parse_u32_strict(const char *s, size_t len, uint32_t *out_val)
{
    if (!s || len == 0u || len > 10u || !out_val) return false;
    uint64_t acc = 0ULL;
    for (size_t i = 0u; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return false;
        acc = acc * 10ULL + static_cast<uint64_t>(s[i] - '0');
        if (acc > 0xFFFFFFFFULL) return false;
    }
    *out_val = static_cast<uint32_t>(acc);
    return true;
}

static size_t split_ws_tokens(const char *line, size_t len, const char *tok_p[4], size_t tok_l[4])
{
    size_t cnt = 0u;
    size_t i = 0u;
    while (i < len) {
        while (i < len && (line[i] == ' ' || line[i] == '\t')) ++i;
        if (i >= len) break;
        const size_t start = i;
        while (i < len && line[i] != ' ' && line[i] != '\t') ++i;
        if (cnt < 4u) {
            tok_p[cnt] = line + start;
            tok_l[cnt] = i - start;
        }
        ++cnt;
        if (cnt > 4u) return cnt;
    }
    return cnt;
}

static uint8_t clamp_unit_to_u8(double v)
{
    if (!(v == v) || v <= 0.0) return 0u;
    if (v >= 1.0) return 255u;
    const int32_t q = static_cast<int32_t>(v * 255.0 + 0.5);
    return static_cast<uint8_t>((q < 0) ? 0 : ((q > 255) ? 255 : q));
}

static bool png_ihdr_is_512x512(const uint8_t *data, size_t len)
{
    if (!data || len < 33u) return false;
    if (rd_be32(data + 8u) != 13u || memcmp(data + 12u, "IHDR", 4u) != 0) return false;
    const uint32_t w = rd_be32(data + 16u);
    const uint32_t h = rd_be32(data + 20u);
    return (w == 512u && h == 512u);
}

static int decode_custom_lut_bytes(const uint8_t *data, size_t len, uint8_t *out_cube64)
{
    if (!data || !out_cube64 || len == 0u || len > (8u * 1024u * 1024u)) {
        return -EINVAL;
    }
    static const uint8_t kPngSig[8] = {0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au};
    if (len >= 8u && memcmp(data, kPngSig, 8u) == 0) {
        /* Reject non-512x512 PNG before inflating to prevent 4096x4096 (~112 MiB) decompression bombs */
        if (!png_ihdr_is_512x512(data, len)) {
            return (len < 33u) ? -EBADMSG : -EINVAL;
        }
        uint32_t pw = 0u, ph = 0u;
        uint8_t *rgb24 = nullptr;
        int drc = dijun_png_decode_rgb8(data, len, &pw, &ph, &rgb24);
        if (drc != 0 || !rgb24) {
            free(rgb24);
            return (drc != 0) ? drc : -EBADMSG;
        }
        int crc = dijun_square8x8_512_to_cube64(rgb24, pw, ph, out_cube64);
        free(rgb24);
        return crc;
    }
    if (dijun_raw_cube_to_cube64(data, len, out_cube64) == 0) {
        return 0;
    }
    return dijun_cube_text_to_cube64(data, len, out_cube64);
}

static bool is_safe_lut_filename(const char *name)
{
    if (!name || !name[0]) return false;
    if (name[0] == '.') return false;
    for (size_t i = 0u; name[i] != '\0'; ++i) {
        const unsigned char c = static_cast<unsigned char>(name[i]);
        if (c == '/' || c == '\\' || c < 0x21u || c > 0x7Eu) return false;
        if (c == '.' && name[i + 1u] == '.') return false;
    }
    return true;
}

static int read_regular_file_bounded(
    const char *path,
    size_t max_bytes,
    uint8_t **out_buf,
    size_t *out_len,
    struct stat *out_st = nullptr)
{
    if (out_buf) *out_buf = nullptr;
    if (out_len) *out_len = 0u;
    if (!path || !path[0] || !out_buf || !out_len || max_bytes == 0u) return -EINVAL;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st{};
    if (fstat(fd, &st) != 0) {
        int e = -errno;
        close(fd);
        return e;
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 || static_cast<uint64_t>(st.st_size) > max_bytes) {
        close(fd);
        return (!S_ISREG(st.st_mode)) ? -EINVAL : -EFBIG;
    }
    const size_t flen = static_cast<size_t>(st.st_size);
    uint8_t *buf = static_cast<uint8_t *>(malloc(flen));
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    size_t rd = 0u;
    while (rd < flen) {
        ssize_t r = read(fd, buf + rd, flen - rd);
        if (r > 0) rd += static_cast<size_t>(r);
        else if (r < 0 && errno == EINTR) continue;
        else break;
    }
    close(fd);
    if (rd != flen) {
        free(buf);
        return -EIO;
    }
    if (out_st) *out_st = st;
    *out_buf = buf;
    *out_len = flen;
    return 0;
}

/* Precomputed exact Q8 index/weight table matching (v * 63u * 256u + 127u) / 255u */
struct Cube64ScaleTable {
    uint32_t r0_off[256];
    uint32_t r1_off[256];
    uint32_t g0_off[256];
    uint32_t g1_off[256];
    uint32_t b0_off[256];
    uint32_t b1_off[256];
    uint16_t w0[256];
    uint16_t w1[256];
};

static Cube64ScaleTable build_cube64_scale_table()
{
    Cube64ScaleTable t{};
    for (uint32_t v = 0u; v < 256u; ++v) {
        const uint32_t f = (v * 63u * 256u + 127u) / 255u;
        uint32_t i0 = f >> 8u;
        if (i0 > 63u) i0 = 63u;
        const uint32_t i1 = (i0 < 63u) ? (i0 + 1u) : 63u;
        const uint32_t fw1 = f & 0xFFu;
        t.r0_off[v] = i0 * 3u;
        t.r1_off[v] = i1 * 3u;
        t.g0_off[v] = i0 * 64u * 3u;
        t.g1_off[v] = i1 * 64u * 3u;
        t.b0_off[v] = i0 * 64u * 64u * 3u;
        t.b1_off[v] = i1 * 64u * 64u * 3u;
        t.w1[v] = static_cast<uint16_t>(fw1);
        t.w0[v] = static_cast<uint16_t>(256u - fw1);
    }
    return t;
}

static pthread_once_t g_scale_tbl_once = PTHREAD_ONCE_INIT;
static Cube64ScaleTable g_scale_tbl;

static void init_scale_tbl_once()
{
    g_scale_tbl = build_cube64_scale_table();
}

static inline const Cube64ScaleTable &get_scale_table()
{
    pthread_once(&g_scale_tbl_once, init_scale_tbl_once);
    return g_scale_tbl;
}

} // namespace

extern "C" int dijun_raw_cube_to_cube64(
    const uint8_t *raw_bytes,
    size_t raw_len,
    uint8_t *out_cube64_rgb)
{
    if (!raw_bytes || !out_cube64_rgb || raw_len == 0u) {
        return -EINVAL;
    }
    static const uint32_t kAllowedDims[4] = {64u, 33u, 32u, 17u};
    uint32_t dim = 0u;
    uint32_t bpp = 0u;
    for (size_t di = 0u; di < 4u && dim == 0u; ++di) {
        const size_t n = static_cast<size_t>(kAllowedDims[di]) *
                         static_cast<size_t>(kAllowedDims[di]) *
                         static_cast<size_t>(kAllowedDims[di]);
        if (raw_len == n * 3u) {
            dim = kAllowedDims[di];
            bpp = 3u;
        } else if (raw_len == n * 4u) {
            dim = kAllowedDims[di];
            bpp = 4u;
        }
    }
    if (dim == 0u) {
        return -EINVAL;
    }
    if (dim == 64u && bpp == 3u) {
        memmove(out_cube64_rgb, raw_bytes, 64u * 64u * 64u * 3u);
        return 0;
    }
    {
        const uintptr_t s_lo = reinterpret_cast<uintptr_t>(raw_bytes);
        const uintptr_t s_hi = s_lo + raw_len;
        const uintptr_t d_lo = reinterpret_cast<uintptr_t>(out_cube64_rgb);
        const uintptr_t d_hi = d_lo + (64u * 64u * 64u * 3u);
        if (s_lo < d_hi && d_lo < s_hi) {
            return -EINVAL;
        }
    }
    if (dim == 64u && bpp == 4u) {
        constexpr size_t kCount = 64u * 64u * 64u;
        for (size_t i = 0u; i < kCount; ++i) {
            out_cube64_rgb[i * 3u + 0u] = raw_bytes[i * 4u + 0u];
            out_cube64_rgb[i * 3u + 1u] = raw_bytes[i * 4u + 1u];
            out_cube64_rgb[i * 3u + 2u] = raw_bytes[i * 4u + 2u];
        }
        return 0;
    }

    const uint32_t max_i = dim - 1u;
    for (uint32_t b = 0u; b < 64u; ++b) {
        const uint32_t bf = (b * max_i * 256u + 31u) / 63u;
        const uint32_t b0 = (bf >> 8u) <= max_i ? (bf >> 8u) : max_i;
        const uint32_t b1 = (b0 < max_i) ? (b0 + 1u) : max_i;
        const uint32_t wb1 = bf & 0xFFu;
        const uint32_t wb0 = 256u - wb1;
        for (uint32_t g = 0u; g < 64u; ++g) {
            const uint32_t gf = (g * max_i * 256u + 31u) / 63u;
            const uint32_t g0 = (gf >> 8u) <= max_i ? (gf >> 8u) : max_i;
            const uint32_t g1 = (g0 < max_i) ? (g0 + 1u) : max_i;
            const uint32_t wg1 = gf & 0xFFu;
            const uint32_t wg0 = 256u - wg1;
            for (uint32_t r = 0u; r < 64u; ++r) {
                const uint32_t rf = (r * max_i * 256u + 31u) / 63u;
                const uint32_t r0 = (rf >> 8u) <= max_i ? (rf >> 8u) : max_i;
                const uint32_t r1 = (r0 < max_i) ? (r0 + 1u) : max_i;
                const uint32_t wr1 = rf & 0xFFu;
                const uint32_t wr0 = 256u - wr1;

                const uint8_t *c000 = raw_bytes + ((static_cast<size_t>(b0) * dim + g0) * dim + r0) * bpp;
                const uint8_t *c100 = raw_bytes + ((static_cast<size_t>(b0) * dim + g0) * dim + r1) * bpp;
                const uint8_t *c010 = raw_bytes + ((static_cast<size_t>(b0) * dim + g1) * dim + r0) * bpp;
                const uint8_t *c110 = raw_bytes + ((static_cast<size_t>(b0) * dim + g1) * dim + r1) * bpp;
                const uint8_t *c001 = raw_bytes + ((static_cast<size_t>(b1) * dim + g0) * dim + r0) * bpp;
                const uint8_t *c101 = raw_bytes + ((static_cast<size_t>(b1) * dim + g0) * dim + r1) * bpp;
                const uint8_t *c011 = raw_bytes + ((static_cast<size_t>(b1) * dim + g1) * dim + r0) * bpp;
                const uint8_t *c111 = raw_bytes + ((static_cast<size_t>(b1) * dim + g1) * dim + r1) * bpp;

                uint8_t *dst = out_cube64_rgb + ((static_cast<size_t>(b) * 64u + g) * 64u + r) * 3u;
                for (int ch = 0; ch < 3; ++ch) {
                    const uint32_t c00 = c000[ch] * wr0 + c100[ch] * wr1;
                    const uint32_t c10 = c010[ch] * wr0 + c110[ch] * wr1;
                    const uint32_t c01 = c001[ch] * wr0 + c101[ch] * wr1;
                    const uint32_t c11 = c011[ch] * wr0 + c111[ch] * wr1;
                    const uint32_t c0 = (c00 * wg0 + c10 * wg1 + 128u) >> 8u;
                    const uint32_t c1 = (c01 * wg0 + c11 * wg1 + 128u) >> 8u;
                    const uint32_t v = (c0 * wb0 + c1 * wb1 + 32768u) >> 16u;
                    dst[ch] = static_cast<uint8_t>((v > 255u) ? 255u : v);
                }
            }
        }
    }
    return 0;
}

extern "C" int dijun_cube_text_to_cube64(
    const uint8_t *cube_bytes,
    size_t cube_len,
    uint8_t *out_cube64_rgb)
{
    if (!cube_bytes || !out_cube64_rgb || cube_len == 0u || cube_len > (8u * 1024u * 1024u)) {
        return -EINVAL;
    }
    if (memchr(cube_bytes, '\0', cube_len) != nullptr) {
        return -EBADMSG;
    }

    uint32_t dim = 0u;
    bool got_size = false;
    bool got_dom_min = false;
    bool got_dom_max = false;
    bool got_input_range = false;
    bool started_data = false;
    double dom_min[3] = {0.0, 0.0, 0.0};
    double dom_max[3] = {1.0, 1.0, 1.0};

    float *entries = nullptr;
    size_t total_entries = 0u;
    size_t count = 0u;

    const char *text = reinterpret_cast<const char *>(cube_bytes);
    size_t pos = 0u;
    while (pos < cube_len) {
        const char *nl = static_cast<const char *>(memchr(text + pos, '\n', cube_len - pos));
        size_t line_end = nl ? static_cast<size_t>(nl - text) : cube_len;
        const size_t next_pos = nl ? (line_end + 1u) : cube_len;

        if (line_end > pos && text[line_end - 1u] == '\r') {
            --line_end;
        }
        const char *line = text + pos;
        size_t llen = line_end - pos;
        pos = next_pos;

        /* Reject bare CR embedded inside a line */
        if (llen > 0u && memchr(line, '\r', llen) != nullptr) {
            free(entries);
            return -EBADMSG;
        }

        while (llen > 0u && (line[0] == ' ' || line[0] == '\t')) {
            ++line;
            --llen;
        }
        while (llen > 0u && (line[llen - 1u] == ' ' || line[llen - 1u] == '\t')) {
            --llen;
        }
        if (llen == 0u || line[0] == '#') {
            continue;
        }

        const unsigned char first = static_cast<unsigned char>(line[0]);
        if ((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z')) {
            if (started_data) {
                free(entries);
                return -EBADMSG;
            }
            size_t kw_len = 0u;
            while (kw_len < llen && line[kw_len] != ' ' && line[kw_len] != '\t') {
                ++kw_len;
            }
            const char *rest = line + kw_len;
            size_t rlen = llen - kw_len;
            while (rlen > 0u && (rest[0] == ' ' || rest[0] == '\t')) {
                ++rest;
                --rlen;
            }
            if (kw_len == 5u && memcmp(line, "TITLE", 5u) == 0) {
                if (rlen == 0u) {
                    free(entries);
                    return -EBADMSG;
                }
                if (rest[0] == '"' && (rlen < 2u || rest[rlen - 1u] != '"')) {
                    free(entries);
                    return -EBADMSG;
                }
                continue;
            }
            if ((kw_len == 11u && memcmp(line, "LUT_1D_SIZE", 11u) == 0) ||
                (kw_len == 18u && memcmp(line, "LUT_1D_INPUT_RANGE", 18u) == 0)) {
                free(entries);
                return -ENOTSUP;
            }
            if (kw_len == 11u && memcmp(line, "LUT_3D_SIZE", 11u) == 0) {
                const char *tp[4]{};
                size_t tl[4]{};
                if (got_size || split_ws_tokens(rest, rlen, tp, tl) != 1u ||
                    !parse_u32_strict(tp[0], tl[0], &dim) || dim < 2u || dim > 65u) {
                    free(entries);
                    return -EBADMSG;
                }
                got_size = true;
                total_entries = static_cast<size_t>(dim) * static_cast<size_t>(dim) * static_cast<size_t>(dim);
                entries = static_cast<float *>(malloc(total_entries * 3u * sizeof(float)));
                if (!entries) {
                    return -ENOMEM;
                }
                continue;
            }
            if (kw_len == 10u && memcmp(line, "DOMAIN_MIN", 10u) == 0) {
                const char *tp[4]{};
                size_t tl[4]{};
                if (got_dom_min || got_input_range || split_ws_tokens(rest, rlen, tp, tl) != 3u ||
                    !parse_ascii_f64_strict(tp[0], tl[0], &dom_min[0]) ||
                    !parse_ascii_f64_strict(tp[1], tl[1], &dom_min[1]) ||
                    !parse_ascii_f64_strict(tp[2], tl[2], &dom_min[2])) {
                    free(entries);
                    return -EBADMSG;
                }
                got_dom_min = true;
                continue;
            }
            if (kw_len == 10u && memcmp(line, "DOMAIN_MAX", 10u) == 0) {
                const char *tp[4]{};
                size_t tl[4]{};
                if (got_dom_max || got_input_range || split_ws_tokens(rest, rlen, tp, tl) != 3u ||
                    !parse_ascii_f64_strict(tp[0], tl[0], &dom_max[0]) ||
                    !parse_ascii_f64_strict(tp[1], tl[1], &dom_max[1]) ||
                    !parse_ascii_f64_strict(tp[2], tl[2], &dom_max[2])) {
                    free(entries);
                    return -EBADMSG;
                }
                got_dom_max = true;
                continue;
            }
            if (kw_len == 18u && memcmp(line, "LUT_3D_INPUT_RANGE", 18u) == 0) {
                const char *tp[4]{};
                size_t tl[4]{};
                double rmin = 0.0, rmax = 1.0;
                if (got_input_range || got_dom_min || got_dom_max ||
                    split_ws_tokens(rest, rlen, tp, tl) != 2u ||
                    !parse_ascii_f64_strict(tp[0], tl[0], &rmin) ||
                    !parse_ascii_f64_strict(tp[1], tl[1], &rmax) ||
                    !(rmax > rmin)) {
                    free(entries);
                    return -EBADMSG;
                }
                dom_min[0] = dom_min[1] = dom_min[2] = rmin;
                dom_max[0] = dom_max[1] = dom_max[2] = rmax;
                got_input_range = true;
                continue;
            }
            /* Reject unknown keyword */
            free(entries);
            return -EBADMSG;
        }

        if (!got_size || !entries) {
            free(entries);
            return -EBADMSG;
        }
        if (!started_data) {
            for (int c = 0; c < 3; ++c) {
                if (!(dom_max[c] > dom_min[c]) || !is_finite_double(dom_max[c] - dom_min[c]) ||
                    (dom_max[c] - dom_min[c]) <= 1e-12) {
                    free(entries);
                    return -EBADMSG;
                }
            }
            started_data = true;
        }
        if (count >= total_entries) {
            free(entries);
            return -EBADMSG;
        }
        const char *tp[4]{};
        size_t tl[4]{};
        if (split_ws_tokens(line, llen, tp, tl) != 3u) {
            free(entries);
            return -EBADMSG;
        }
        double rgb_d[3]{};
        for (int c = 0; c < 3; ++c) {
            if (!parse_ascii_f64_strict(tp[c], tl[c], &rgb_d[c]) ||
                rgb_d[c] < -10.0 || rgb_d[c] > 10.0) {
                free(entries);
                return -EBADMSG;
            }
            if (rgb_d[c] < 0.0) rgb_d[c] = 0.0;
            if (rgb_d[c] > 1.0) rgb_d[c] = 1.0;
            entries[count * 3u + static_cast<size_t>(c)] = static_cast<float>(rgb_d[c]);
        }
        ++count;
    }

    if (!got_size || !entries || count != total_entries) {
        free(entries);
        return -EBADMSG;
    }

    const bool unit_domain =
        (dom_min[0] == 0.0 && dom_min[1] == 0.0 && dom_min[2] == 0.0 &&
         dom_max[0] == 1.0 && dom_max[1] == 1.0 && dom_max[2] == 1.0);
    if (dim == 64u && unit_domain) {
        for (size_t i = 0u; i < total_entries * 3u; ++i) {
            out_cube64_rgb[i] = clamp_unit_to_u8(static_cast<double>(entries[i]));
        }
        free(entries);
        return 0;
    }

    const double max_idx = static_cast<double>(dim - 1u);
    const double inv_span[3] = {
        1.0 / (dom_max[0] - dom_min[0]),
        1.0 / (dom_max[1] - dom_min[1]),
        1.0 / (dom_max[2] - dom_min[2]),
    };
    for (uint32_t b = 0u; b < 64u; ++b) {
        double ub = (static_cast<double>(b) / 63.0 - dom_min[2]) * inv_span[2];
        if (ub < 0.0) ub = 0.0; else if (ub > 1.0) ub = 1.0;
        const double fb = ub * max_idx;
        uint32_t b0 = static_cast<uint32_t>(fb);
        if (b0 >= dim) b0 = dim - 1u;
        const uint32_t b1 = (b0 + 1u < dim) ? (b0 + 1u) : b0;
        const double wb = fb - static_cast<double>(b0);

        for (uint32_t g = 0u; g < 64u; ++g) {
            double ug = (static_cast<double>(g) / 63.0 - dom_min[1]) * inv_span[1];
            if (ug < 0.0) ug = 0.0; else if (ug > 1.0) ug = 1.0;
            const double fg = ug * max_idx;
            uint32_t g0 = static_cast<uint32_t>(fg);
            if (g0 >= dim) g0 = dim - 1u;
            const uint32_t g1 = (g0 + 1u < dim) ? (g0 + 1u) : g0;
            const double wg = fg - static_cast<double>(g0);

            for (uint32_t r = 0u; r < 64u; ++r) {
                double ur = (static_cast<double>(r) / 63.0 - dom_min[0]) * inv_span[0];
                if (ur < 0.0) ur = 0.0; else if (ur > 1.0) ur = 1.0;
                const double fr = ur * max_idx;
                uint32_t r0 = static_cast<uint32_t>(fr);
                if (r0 >= dim) r0 = dim - 1u;
                const uint32_t r1 = (r0 + 1u < dim) ? (r0 + 1u) : r0;
                const double wr = fr - static_cast<double>(r0);

                const float *c000 = entries + ((static_cast<size_t>(b0) * dim + g0) * dim + r0) * 3u;
                const float *c100 = entries + ((static_cast<size_t>(b0) * dim + g0) * dim + r1) * 3u;
                const float *c010 = entries + ((static_cast<size_t>(b0) * dim + g1) * dim + r0) * 3u;
                const float *c110 = entries + ((static_cast<size_t>(b0) * dim + g1) * dim + r1) * 3u;
                const float *c001 = entries + ((static_cast<size_t>(b1) * dim + g0) * dim + r0) * 3u;
                const float *c101 = entries + ((static_cast<size_t>(b1) * dim + g0) * dim + r1) * 3u;
                const float *c011 = entries + ((static_cast<size_t>(b1) * dim + g1) * dim + r0) * 3u;
                const float *c111 = entries + ((static_cast<size_t>(b1) * dim + g1) * dim + r1) * 3u;

                uint8_t *dst = out_cube64_rgb + ((static_cast<size_t>(b) * 64u + g) * 64u + r) * 3u;
                for (int ch = 0; ch < 3; ++ch) {
                    const double c00 = c000[ch] + (c100[ch] - c000[ch]) * wr;
                    const double c10 = c010[ch] + (c110[ch] - c010[ch]) * wr;
                    const double c01 = c001[ch] + (c101[ch] - c001[ch]) * wr;
                    const double c11 = c011[ch] + (c111[ch] - c011[ch]) * wr;
                    const double c0 = c00 + (c10 - c00) * wg;
                    const double c1 = c01 + (c11 - c01) * wg;
                    dst[ch] = clamp_unit_to_u8(c0 + (c1 - c0) * wb);
                }
            }
        }
    }
    free(entries);
    return 0;
}

DijunHald8ColorLutPipeline::DijunHald8ColorLutPipeline()
    : initialized_(false),
      global_enabled_(1u),
      default_style_(DIJUN_HALD8_COLOR_STYLE_NATURAL),
      custom_cube_enabled_(0u),
      last_applied_style_(DIJUN_HALD8_COLOR_STYLE_NATURAL),
      cubes_{nullptr, nullptr, nullptr, nullptr, nullptr},
      slot_source_{0u, 0u, 0u, 0u, 0u},
      png_load_ok_mask_(0u),
      frames_graded_(0u),
      frames_bypassed_(0u),
      last_conf_mtime_sec_(-1),
      last_conf_mtime_nsec_(-1),
      last_conf_hash_(0u),
      has_ipc_override_(0u),
      last_png_retry_ms_(0),
      last_ovl_mtime_sec_(-1),
      last_ovl_mtime_nsec_(-1),
      last_ovl_size_(0ULL)
{
    pthread_mutex_init(&mu_, nullptr);
    memset(custom_lut_dir_, 0, sizeof(custom_lut_dir_));
    memset(loaded_paths_, 0, sizeof(loaded_paths_));
    memset(conf_custom_lut_name_, 0, sizeof(conf_custom_lut_name_));
    memset(loaded_overlay_path_, 0, sizeof(loaded_overlay_path_));
}

DijunHald8ColorLutPipeline::~DijunHald8ColorLutPipeline()
{
    Shutdown();
    pthread_mutex_destroy(&mu_);
}

void DijunHald8ColorLutPipeline::Shutdown()
{
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < 5u; ++i) {
        if (cubes_[i]) {
            free(cubes_[i]);
            cubes_[i] = nullptr;
        }
        slot_source_[i] = DIJUN_HALD8_COLOR_SRC_NONE;
    }
    png_load_ok_mask_ = 0u;
    custom_cube_enabled_ = 0u;
    last_png_retry_ms_ = 0;
    last_ovl_mtime_sec_ = -1;
    last_ovl_mtime_nsec_ = -1;
    last_ovl_size_ = 0ULL;
    conf_custom_lut_name_[0] = '\0';
    loaded_overlay_path_[0] = '\0';
    initialized_ = false;
    pthread_mutex_unlock(&mu_);
}

int DijunHald8ColorLutPipeline::Init(const char *override_lut_dir)
{
    pthread_mutex_lock(&mu_);
    for (size_t i = 0u; i < 4u; ++i) {
        if (cubes_[i]) {
            free(cubes_[i]);
            cubes_[i] = nullptr;
        }
        slot_source_[i] = DIJUN_HALD8_COLOR_SRC_NONE;
        loaded_paths_[i][0] = '\0';
    }
    png_load_ok_mask_ = 0u;

    if (override_lut_dir && override_lut_dir[0]) {
        copy_cstr_safe(custom_lut_dir_, sizeof(custom_lut_dir_), override_lut_dir);
    } else if (const char *env_dir = getenv("DIJUN_HALD8_COLOR_LUT_DIR")) {
        copy_cstr_safe(custom_lut_dir_, sizeof(custom_lut_dir_), env_dir);
    } else {
        custom_lut_dir_[0] = '\0';
    }

    last_conf_mtime_sec_ = -1;
    last_conf_mtime_nsec_ = -1;
    last_conf_hash_ = 0u;
    has_ipc_override_ = 0u;
    last_png_retry_ms_ = lut_monotonic_ms();
    last_ovl_mtime_sec_ = -1;
    last_ovl_mtime_nsec_ = -1;
    last_ovl_size_ = 0ULL;
    conf_custom_lut_name_[0] = '\0';
    loaded_overlay_path_[0] = '\0';
    if (slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] == DIJUN_HALD8_COLOR_SRC_OVERLAY) {
        free(cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]);
        cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = nullptr;
        slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = DIJUN_HALD8_COLOR_SRC_NONE;
        custom_cube_enabled_ = 0u;
    }
    RefreshRuntimeConfigLocked();

    /* Eagerly load all 4 Hald8Color LUT slots (retries automatically if overlayfs mounts late) */
    for (uint8_t s = 0u; s < 4u; ++s) {
        (void)EnsureSlotLoadedLocked(s);
    }
    initialized_ = true;
    pthread_mutex_unlock(&mu_);
    return 0;
}

void DijunHald8ColorLutPipeline::BuildAnalyticalFallbackCubeLocked(uint8_t slot, uint8_t *cube_dst)
{
    for (uint32_t b = 0u; b < 64u; ++b) {
        const int32_t bi = static_cast<int32_t>((b * 255u + 31u) / 63u);
        for (uint32_t g = 0u; g < 64u; ++g) {
            const int32_t gi = static_cast<int32_t>((g * 255u + 31u) / 63u);
            for (uint32_t r = 0u; r < 64u; ++r) {
                const int32_t ri = static_cast<int32_t>((r * 255u + 31u) / 63u);
                int32_t ro = ri, go = gi, bo = bi;
                const int32_t luma = (77 * ri + 150 * gi + 29 * bi + 128) >> 8;

                if (slot == DIJUN_HALD8_COLOR_STYLE_NATURAL) {
                    /* Hald8Color Authentic: subtle S-curve micro-contrast, deep shadows, restrained highlight warmth */
                    const int32_t s_luma = (luma < 128)
                        ? ((luma * luma * 110) / (128 * 128) + (luma * 18) / 128)
                        : (255 - (((255 - luma) * (255 - luma) * 112) / (127 * 127) + ((255 - luma) * 15) / 127));
                    const int32_t delta = s_luma - luma;
                    ro = luma + ((ri - luma) * 238) / 256 + delta + 2;
                    go = luma + ((gi - luma) * 236) / 256 + delta;
                    bo = luma + ((bi - luma) * 230) / 256 + delta - 2;
                } else if (slot == DIJUN_HALD8_COLOR_STYLE_VIVID) {
                    /* Hald8Color Vibrant: punchy saturation (+18%) with crisp contrast */
                    const int32_t c_luma = ((luma - 128) * 282) / 256 + 128;
                    ro = c_luma + ((ri - luma) * 302) / 256;
                    go = c_luma + ((gi - luma) * 296) / 256;
                    bo = c_luma + ((bi - luma) * 298) / 256;
                } else if (slot == DIJUN_HALD8_COLOR_STYLE_MONO_NAT) {
                    /* Hald8Color Monochrome Natural: classic silver-halide panchromatic response */
                    const int32_t mono = (84 * ri + 146 * gi + 26 * bi + 128) >> 8;
                    const int32_t toned = (mono < 128)
                        ? ((mono * mono * 96) / (128 * 128) + (mono * 32) / 128)
                        : (255 - (((255 - mono) * (255 - mono) * 100) / (127 * 127) + ((255 - mono) * 27) / 127));
                    ro = go = bo = toned;
                } else {
                    /* Hald8Color Monochrome High Contrast: dramatic Tri-X red-filter contrast */
                    const int32_t mono = (98 * ri + 138 * gi + 20 * bi + 128) >> 8;
                    int32_t hc = ((mono - 128) * 348) / 256 + 124;
                    ro = go = bo = hc;
                }

                if (ro < 0) ro = 0; else if (ro > 255) ro = 255;
                if (go < 0) go = 0; else if (go > 255) go = 255;
                if (bo < 0) bo = 0; else if (bo > 255) bo = 255;

                uint8_t *px = cube_dst + ((static_cast<size_t>(b) * 64u + g) * 64u + r) * 3u;
                px[0] = static_cast<uint8_t>(ro);
                px[1] = static_cast<uint8_t>(go);
                px[2] = static_cast<uint8_t>(bo);
            }
        }
    }
}

bool DijunHald8ColorLutPipeline::TryLoadSlotPngLocked(uint8_t slot, uint8_t *cube_dst)
{
    if (slot >= 4u || !cube_dst) return false;
    const char *dirs[4] = {
        custom_lut_dir_[0] ? custom_lut_dir_ : nullptr,
        "/vendor/etc/camera",
        "/odm/etc/camera",
        "/data/dijun-sidecar/odm/etc/camera",
    };

    for (size_t d = 0u; d < 4u; ++d) {
        if (!dirs[d]) continue;
        char full_path[256]{};
        int n = snprintf(full_path, sizeof(full_path), "%s/%s", dirs[d], kHald8ColorFileNames[slot]);
        if (n <= 0 || static_cast<size_t>(n) >= sizeof(full_path)) continue;

        uint8_t *fbuf = nullptr;
        size_t flen = 0u;
        if (read_regular_file_bounded(full_path, 4u * 1024u * 1024u, &fbuf, &flen) != 0 || !fbuf) {
            continue;
        }
        bool ok = false;
        if (flen >= 64u && png_ihdr_is_512x512(fbuf, flen)) {
            uint32_t pw = 0u, ph = 0u;
            uint8_t *rgb24 = nullptr;
            if (dijun_png_decode_rgb8(fbuf, flen, &pw, &ph, &rgb24) == 0 && rgb24) {
                if (dijun_square8x8_512_to_cube64(rgb24, pw, ph, cube_dst) == 0) {
                    ok = true;
                    copy_cstr_safe(loaded_paths_[slot], sizeof(loaded_paths_[slot]), full_path);
                }
                free(rgb24);
            }
        }
        free(fbuf);
        if (ok) return true;
    }
    return false;
}

void DijunHald8ColorLutPipeline::MaybeRetryPendingPngLoadsLocked(bool force)
{
    if ((png_load_ok_mask_ & 0x0Fu) == 0x0Fu) {
        return;
    }
    const int64_t now_ms = lut_monotonic_ms();
    if (!force && last_png_retry_ms_ > 0 && now_ms >= last_png_retry_ms_ &&
        (now_ms - last_png_retry_ms_) < 2000LL) {
        return;
    }
    last_png_retry_ms_ = now_ms;

    for (uint8_t s = 0u; s < 4u; ++s) {
        if ((png_load_ok_mask_ & (1u << s)) != 0u) continue;
        uint8_t *tmp = static_cast<uint8_t *>(malloc(kCubeBytes));
        if (!tmp) break;
        if (TryLoadSlotPngLocked(s, tmp)) {
            free(cubes_[s]);
            cubes_[s] = tmp;
            slot_source_[s] = DIJUN_HALD8_COLOR_SRC_DEVICE_PNG;
            png_load_ok_mask_ |= (1u << s);
        } else {
            free(tmp);
        }
    }
}

uint32_t DijunHald8ColorLutPipeline::RetryDevicePngLoads()
{
    pthread_mutex_lock(&mu_);
    MaybeRetryPendingPngLoadsLocked(true);
    const uint32_t mask = png_load_ok_mask_;
    pthread_mutex_unlock(&mu_);
    return mask;
}

int DijunHald8ColorLutPipeline::EnsureSlotLoadedLocked(uint8_t slot)
{
    if (slot >= 4u) return -EINVAL;
    if (cubes_[slot] != nullptr) return 0;

    uint8_t *cube = static_cast<uint8_t *>(malloc(kCubeBytes));
    if (!cube) return -ENOMEM;

    if (TryLoadSlotPngLocked(slot, cube)) {
        slot_source_[slot] = DIJUN_HALD8_COLOR_SRC_DEVICE_PNG;
        png_load_ok_mask_ |= (1u << slot);
    } else {
        BuildAnalyticalFallbackCubeLocked(slot, cube);
        slot_source_[slot] = DIJUN_HALD8_COLOR_SRC_ANALYTICAL;
        copy_cstr_safe(loaded_paths_[slot], sizeof(loaded_paths_[slot]), "<analytical_fallback>");
    }

    cubes_[slot] = cube;
    return 0;
}

bool DijunHald8ColorLutPipeline::ParseConfigText(
    const char *buf,
    uint8_t *out_enabled,
    uint8_t *out_default_style)
{
    if (!buf || !buf[0]) {
        return false;
    }
    uint8_t en = out_enabled ? *out_enabled : 1u;
    uint8_t st = out_default_style ? *out_default_style : static_cast<uint8_t>(DIJUN_HALD8_COLOR_STYLE_NATURAL);

    /* Support both key=value (`enable=0|1`, `default_style=0..3`, `mode=bypass|natural|vivid|mono|monohc`)
     * AND single-token DijunControl state (`0`=bypass, `1`=natural, `2`=vivid, `3`=mono_nat, `4`=mono_hc) */
    const char *p = buf;
    while (*p && isspace(static_cast<unsigned char>(*p))) ++p;
    if (*p >= '0' && *p <= '4' && (p[1] == '\0' || isspace(static_cast<unsigned char>(p[1])))) {
        const uint8_t code = static_cast<uint8_t>(*p - '0');
        if (code == 0u) {
            en = 0u;
        } else {
            en = 1u;
            st = static_cast<uint8_t>(code - 1u);
        }
        if (out_enabled) *out_enabled = en;
        if (out_default_style) *out_default_style = st;
        return true;
    }

    /* Parse strictly line-by-line so # comments and custom_lut=<filename> values
     * containing words like "bypass"/"standard"/"mono"/"vivid" never corrupt global
     * enable or default_style. */
    auto tok_eq = [](const char *s, size_t n, const char *lit) -> bool {
        const size_t ln = strlen(lit);
        return n == ln && memcmp(s, lit, ln) == 0;
    };
    auto apply_mode_token = [&](const char *val, size_t vlen) {
        if (tok_eq(val, vlen, "bypass") || tok_eq(val, vlen, "standard") || tok_eq(val, vlen, "off")) {
            en = 0u;
        } else if (tok_eq(val, vlen, "monohc") || tok_eq(val, vlen, "mono_hc")) {
            en = 1u;
            st = DIJUN_HALD8_COLOR_STYLE_MONO_HC;
        } else if (tok_eq(val, vlen, "mono") || tok_eq(val, vlen, "mono_nat")) {
            en = 1u;
            st = DIJUN_HALD8_COLOR_STYLE_MONO_NAT;
        } else if (tok_eq(val, vlen, "vivid")) {
            en = 1u;
            st = DIJUN_HALD8_COLOR_STYLE_VIVID;
        } else if (tok_eq(val, vlen, "natural")) {
            en = 1u;
            st = DIJUN_HALD8_COLOR_STYLE_NATURAL;
        }
    };

    const char *lp = buf;
    while (*lp != '\0') {
        const char *eol = lp;
        while (*eol != '\0' && *eol != '\n') ++eol;
        const char *ls = lp;
        const char *le = eol;
        lp = (*eol == '\n') ? (eol + 1) : eol;

        while (ls < le && (*ls == ' ' || *ls == '\t')) ++ls;
        while (le > ls && (le[-1] == '\r' || le[-1] == ' ' || le[-1] == '\t')) --le;
        if (ls >= le || *ls == '#') continue;

        /* Strip inline '#' comment separated by whitespace or inside value */
        const char *hash = ls;
        while (hash < le && *hash != '#') ++hash;
        le = hash;
        while (le > ls && (le[-1] == ' ' || le[-1] == '\t')) --le;
        if (ls >= le) continue;

        const size_t llen = static_cast<size_t>(le - ls);
        const char *eq = static_cast<const char *>(memchr(ls, '=', llen));
        if (!eq) {
            apply_mode_token(ls, llen);
            continue;
        }
        const char *ke = eq;
        while (ke > ls && (ke[-1] == ' ' || ke[-1] == '\t')) --ke;
        const char *vs = eq + 1;
        while (vs < le && (*vs == ' ' || *vs == '\t')) ++vs;
        const size_t klen = static_cast<size_t>(ke - ls);
        const size_t vlen = static_cast<size_t>(le - vs);

        if (tok_eq(ls, klen, "custom_lut")) {
            continue; /* Parsed separately as overlay filename; never match mode keywords */
        } else if (tok_eq(ls, klen, "mode")) {
            apply_mode_token(vs, vlen);
        } else if (tok_eq(ls, klen, "enable") || tok_eq(ls, klen, "enabled")) {
            if (tok_eq(vs, vlen, "0") || tok_eq(vs, vlen, "false") || tok_eq(vs, vlen, "off")) {
                en = 0u;
            } else if (tok_eq(vs, vlen, "1") || tok_eq(vs, vlen, "true") || tok_eq(vs, vlen, "on")) {
                en = 1u;
            }
        } else if (tok_eq(ls, klen, "default_style") && vlen > 0u && vlen < 16u) {
            char vbuf[16]{};
            memcpy(vbuf, vs, vlen);
            vbuf[vlen] = '\0';
            char *endp = nullptr;
            errno = 0;
            long v = strtol(vbuf, &endp, 10);
            if (errno == 0 && endp == vbuf + vlen) {
                if (v >= 0L && v <= 3L) {
                    st = static_cast<uint8_t>(v);
                } else if (v == 255L || v < 0L) {
                    en = 0u;
                }
            }
        }
    }
    if (out_enabled) *out_enabled = en;
    if (out_default_style) *out_default_style = st;
    return true;
}

int DijunHald8ColorLutPipeline::SetGlobalRuntimeOverride(
    uint8_t global_enabled,
    uint8_t default_style,
    bool persist_shared)
{
    pthread_mutex_lock(&mu_);
    global_enabled_ = global_enabled ? 1u : 0u;
    if (default_style <= DIJUN_HALD8_COLOR_STYLE_MONO_HC) {
        default_style_ = default_style;
    } else if (default_style == DIJUN_HALD8_COLOR_STYLE_BYPASS) {
        global_enabled_ = 0u;
    }
    has_ipc_override_ = 1u;

    if (persist_shared) {
        const char *sp = getenv("DIJUN_HALD8_COLOR_SHARED_CONF_PATH");
        if (!sp || !sp[0]) {
            sp = DIJUN_HALD8_COLOR_SHARED_CONF_PATH;
        }
        char cbuf[64]{};
        int cn = snprintf(
            cbuf, sizeof(cbuf),
            "enable=%u\ndefault_style=%u\n",
            static_cast<unsigned>(global_enabled_),
            static_cast<unsigned>(default_style_));
        if (cn > 0 && static_cast<size_t>(cn) < sizeof(cbuf)) {
            int sfd = open(sp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
            if (sfd >= 0) {
                (void)write(sfd, cbuf, static_cast<size_t>(cn));
                struct stat sst{};
                if (fstat(sfd, &sst) == 0) {
                    last_conf_mtime_sec_ = sst.st_mtim.tv_sec;
                    last_conf_mtime_nsec_ = sst.st_mtim.tv_nsec;
                }
                close(sfd);
                (void)chmod(sp, 0666);
                uint32_t h = dijun_fnv1a32(reinterpret_cast<const uint8_t *>(cbuf), static_cast<size_t>(cn));
                last_conf_hash_ = (h != 0u) ? h : 1u;
            }
        }
    }
    pthread_mutex_unlock(&mu_);
    return 0;
}

void DijunHald8ColorLutPipeline::RefreshRuntimeConfigLocked()
{
    const char *env_conf = getenv("DIJUN_HALD8_COLOR_CONF_PATH");
    const char *env_shared = getenv("DIJUN_HALD8_COLOR_SHARED_CONF_PATH");
    const char *cands[4] = {nullptr, nullptr, nullptr, nullptr};
    size_t n_cands = 0u;

    if (env_conf && env_conf[0]) {
        cands[n_cands++] = env_conf;
        if (env_shared && env_shared[0]) {
            cands[n_cands++] = env_shared;
        }
    } else {
        cands[n_cands++] = DIJUN_HALD8_COLOR_HOST_CONF_PATH;
        cands[n_cands++] = (env_shared && env_shared[0]) ? env_shared : DIJUN_HALD8_COLOR_SHARED_CONF_PATH;
        cands[n_cands++] = "/data/vendor/dijun/hald8_color_lut_mode.state";
        cands[n_cands++] = "/dev/unix/socket/dijun/hald8_color_lut_mode.state";
    }

    const char *chosen = nullptr;
    struct stat best_st{};
    for (size_t i = 0u; i < n_cands; ++i) {
        struct stat st{};
        if (!cands[i] || stat(cands[i], &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
            continue;
        }
        if (!chosen ||
            st.st_mtim.tv_sec > best_st.st_mtim.tv_sec ||
            (st.st_mtim.tv_sec == best_st.st_mtim.tv_sec &&
             st.st_mtim.tv_nsec >= best_st.st_mtim.tv_nsec)) {
            chosen = cands[i];
            best_st = st;
        }
    }

    if (!chosen) {
        if (!has_ipc_override_) {
            /* Default policy: Authentic Hald8Color Natural (Style 0) ON by default */
            global_enabled_ = 1u;
            default_style_ = DIJUN_HALD8_COLOR_STYLE_NATURAL;
        }
        conf_custom_lut_name_[0] = '\0';
        RefreshCustomOverlayLocked();
        return;
    }

    int fd = open(chosen, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        RefreshCustomOverlayLocked();
        return;
    }
    struct stat ost{};
    if (fstat(fd, &ost) != 0 || !S_ISREG(ost.st_mode)) {
        close(fd);
        RefreshCustomOverlayLocked();
        return;
    }
    char buf[2048]{};
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) {
        RefreshCustomOverlayLocked();
        return;
    }
    buf[n] = '\0';

    uint32_t h = dijun_fnv1a32(reinterpret_cast<const uint8_t *>(buf), static_cast<size_t>(n));
    if (h == 0u) h = 1u;

    if (ost.st_mtim.tv_sec != last_conf_mtime_sec_ ||
        ost.st_mtim.tv_nsec != last_conf_mtime_nsec_ ||
        h != last_conf_hash_) {
        last_conf_mtime_sec_ = ost.st_mtim.tv_sec;
        last_conf_mtime_nsec_ = ost.st_mtim.tv_nsec;
        last_conf_hash_ = h;
        (void)ParseConfigText(buf, &global_enabled_, &default_style_);

        conf_custom_lut_name_[0] = '\0';
        const char *lp = buf;
        while (*lp != '\0') {
            while (*lp == ' ' || *lp == '\t') ++lp;
            if (*lp != '#' && strncmp(lp, "custom_lut=", 11u) == 0) {
                const char *vs = lp + 11u;
                while (*vs == ' ' || *vs == '\t') ++vs;
                size_t vl = 0u;
                while (vs[vl] != '\0' && vs[vl] != '\n' && vs[vl] != '\r' &&
                       vs[vl] != ' ' && vs[vl] != '\t' && vs[vl] != '#') {
                    ++vl;
                }
                if (vl > 0u && vl < sizeof(conf_custom_lut_name_)) {
                    char tmp_name[128]{};
                    memcpy(tmp_name, vs, vl);
                    tmp_name[vl] = '\0';
                    if (is_safe_lut_filename(tmp_name)) {
                        copy_cstr_safe(conf_custom_lut_name_, sizeof(conf_custom_lut_name_), tmp_name);
                    } else {
                        conf_custom_lut_name_[0] = '\0';
                    }
                } else {
                    conf_custom_lut_name_[0] = '\0';
                }
            }
            while (*lp != '\0' && *lp != '\n') ++lp;
            if (*lp == '\n') ++lp;
        }
    }
    RefreshCustomOverlayLocked();
}

void DijunHald8ColorLutPipeline::RefreshCustomOverlayLocked()
{
    /* Active V1_7::SetColorCube(fd) takes precedence over passive directory scan */
    if (custom_cube_enabled_ && slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] == DIJUN_HALD8_COLOR_SRC_CUSTOM_FD) {
        return;
    }

    const char *ovl_dir = getenv("DIJUN_HALD8_COLOR_CUSTOM_LUT_DIR");
    if (!ovl_dir || !ovl_dir[0]) {
        ovl_dir = "/data/vendor/dijun/custom_luts";
    }

    static const char *const kDefaultNames[4] = {
        "active.cube", "active.png", "active.raw", "active.rgba",
    };
    const char *names[5]{};
    size_t n_names = 0u;
    if (conf_custom_lut_name_[0] != '\0') {
        names[n_names++] = conf_custom_lut_name_;
    }
    for (size_t i = 0u; i < 4u; ++i) {
        names[n_names++] = kDefaultNames[i];
    }

    char chosen_path[256]{};
    struct stat chosen_st{};
    bool found = false;
    for (size_t i = 0u; i < n_names; ++i) {
        char cand[256]{};
        int cn = snprintf(cand, sizeof(cand), "%s/%s", ovl_dir, names[i]);
        if (cn <= 0 || static_cast<size_t>(cn) >= sizeof(cand)) continue;
        struct stat st{};
        if (lstat(cand, &st) == 0 && S_ISREG(st.st_mode) &&
            st.st_size > 0 && static_cast<uint64_t>(st.st_size) <= (8ULL * 1024ULL * 1024ULL)) {
            copy_cstr_safe(chosen_path, sizeof(chosen_path), cand);
            chosen_st = st;
            found = true;
            break;
        }
    }

    if (!found) {
        if (slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] == DIJUN_HALD8_COLOR_SRC_OVERLAY) {
            custom_cube_enabled_ = 0u;
            free(cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]);
            cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = nullptr;
            slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = DIJUN_HALD8_COLOR_SRC_NONE;
            loaded_overlay_path_[0] = '\0';
            last_ovl_mtime_sec_ = -1;
            last_ovl_mtime_nsec_ = -1;
            last_ovl_size_ = 0ULL;
        }
        return;
    }

    if (strcmp(chosen_path, loaded_overlay_path_) == 0 &&
        chosen_st.st_mtim.tv_sec == last_ovl_mtime_sec_ &&
        chosen_st.st_mtim.tv_nsec == last_ovl_mtime_nsec_ &&
        static_cast<uint64_t>(chosen_st.st_size) == last_ovl_size_) {
        return;
    }

    last_ovl_mtime_sec_ = chosen_st.st_mtim.tv_sec;
    last_ovl_mtime_nsec_ = chosen_st.st_mtim.tv_nsec;
    last_ovl_size_ = static_cast<uint64_t>(chosen_st.st_size);
    copy_cstr_safe(loaded_overlay_path_, sizeof(loaded_overlay_path_), chosen_path);

    uint8_t *fbuf = nullptr;
    size_t flen = 0u;
    struct stat fst{};
    if (read_regular_file_bounded(chosen_path, 8u * 1024u * 1024u, &fbuf, &flen, &fst) != 0 || !fbuf) {
        if (slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] == DIJUN_HALD8_COLOR_SRC_OVERLAY) {
            custom_cube_enabled_ = 0u;
            free(cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]);
            cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = nullptr;
            slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = DIJUN_HALD8_COLOR_SRC_NONE;
        }
        return;
    }
    last_ovl_mtime_sec_ = fst.st_mtim.tv_sec;
    last_ovl_mtime_nsec_ = fst.st_mtim.tv_nsec;
    last_ovl_size_ = static_cast<uint64_t>(fst.st_size);
    uint8_t *cube = static_cast<uint8_t *>(malloc(kCubeBytes));
    int rc = cube ? decode_custom_lut_bytes(fbuf, flen, cube) : -ENOMEM;
    free(fbuf);
    if (rc == 0) {
        free(cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]);
        cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = cube;
        slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = DIJUN_HALD8_COLOR_SRC_OVERLAY;
        custom_cube_enabled_ = 1u;
    } else {
        free(cube);
        /* Fail closed if active overlay was replaced/switched to a malformed LUT */
        if (slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] == DIJUN_HALD8_COLOR_SRC_OVERLAY) {
            custom_cube_enabled_ = 0u;
            free(cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]);
            cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = nullptr;
            slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = DIJUN_HALD8_COLOR_SRC_NONE;
        }
    }
}

void DijunHald8ColorLutPipeline::RefreshRuntimeConfig()
{
    pthread_mutex_lock(&mu_);
    RefreshRuntimeConfigLocked();
    MaybeRetryPendingPngLoadsLocked(false);
    pthread_mutex_unlock(&mu_);
}

int DijunHald8ColorLutPipeline::LoadCustomLutBytes(const uint8_t *data, size_t len, uint8_t source_tag)
{
    if (!data || len == 0u || len > (8u * 1024u * 1024u)) {
        return -EINVAL;
    }
    uint8_t *cube = static_cast<uint8_t *>(malloc(kCubeBytes));
    if (!cube) {
        return -ENOMEM;
    }
    const int rc = decode_custom_lut_bytes(data, len, cube);
    if (rc != 0) {
        free(cube);
        return rc;
    }
    pthread_mutex_lock(&mu_);
    free(cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]);
    cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = cube;
    slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = source_tag;
    custom_cube_enabled_ = 1u;
    if (source_tag != DIJUN_HALD8_COLOR_SRC_OVERLAY) {
        /* Clear overlay cache so passive custom_luts can resume cleanly once SetColorCube is disabled */
        loaded_overlay_path_[0] = '\0';
        last_ovl_mtime_sec_ = -1;
        last_ovl_mtime_nsec_ = -1;
        last_ovl_size_ = 0ULL;
    }
    pthread_mutex_unlock(&mu_);
    return 0;
}

int DijunHald8ColorLutPipeline::LoadCustomLutFile(const char *path)
{
    uint8_t *fbuf = nullptr;
    size_t flen = 0u;
    struct stat fst{};
    int rrc = read_regular_file_bounded(path, 8u * 1024u * 1024u, &fbuf, &flen, &fst);
    if (rrc != 0 || !fbuf) {
        return (rrc != 0) ? rrc : -EIO;
    }
    uint8_t *cube = static_cast<uint8_t *>(malloc(kCubeBytes));
    if (!cube) {
        free(fbuf);
        return -ENOMEM;
    }
    const int rc = decode_custom_lut_bytes(fbuf, flen, cube);
    free(fbuf);
    if (rc != 0) {
        free(cube);
        return rc;
    }
    pthread_mutex_lock(&mu_);
    free(cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]);
    cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = cube;
    slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = DIJUN_HALD8_COLOR_SRC_OVERLAY;
    custom_cube_enabled_ = 1u;
    copy_cstr_safe(loaded_overlay_path_, sizeof(loaded_overlay_path_), path);
    last_ovl_mtime_sec_ = fst.st_mtim.tv_sec;
    last_ovl_mtime_nsec_ = fst.st_mtim.tv_nsec;
    last_ovl_size_ = static_cast<uint64_t>(fst.st_size);
    pthread_mutex_unlock(&mu_);
    return 0;
}

int DijunHald8ColorLutPipeline::SetCustomColorCube(int fd, uint32_t byte_size, bool enable)
{
    if (!enable) {
        pthread_mutex_lock(&mu_);
        custom_cube_enabled_ = 0u;
        if (slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] == DIJUN_HALD8_COLOR_SRC_CUSTOM_FD) {
            free(cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]);
            cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = nullptr;
            slot_source_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] = DIJUN_HALD8_COLOR_SRC_NONE;
            loaded_overlay_path_[0] = '\0';
            last_ovl_mtime_sec_ = -1;
            last_ovl_mtime_nsec_ = -1;
            last_ovl_size_ = 0ULL;
        }
        pthread_mutex_unlock(&mu_);
        return 0;
    }
    if (fd < 0 || byte_size == 0u || byte_size > (8u * 1024u * 1024u)) {
        return -EINVAL;
    }

    uint8_t *raw = static_cast<uint8_t *>(malloc(byte_size));
    if (!raw) {
        return -ENOMEM;
    }
    size_t rd = 0u;
    (void)lseek(fd, 0, SEEK_SET);
    while (rd < byte_size) {
        ssize_t r = read(fd, raw + rd, byte_size - rd);
        if (r > 0) rd += static_cast<size_t>(r);
        else if (r < 0 && errno == EINTR) continue;
        else break;
    }

    int rc = -EIO;
    if (rd == byte_size) {
        rc = LoadCustomLutBytes(raw, byte_size, DIJUN_HALD8_COLOR_SRC_CUSTOM_FD);
    }
    free(raw);
    return rc;
}

bool DijunHald8ColorLutPipeline::has_custom_cube() const
{
    pthread_mutex_lock(&mu_);
    const bool active = (custom_cube_enabled_ != 0u && cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE] != nullptr);
    pthread_mutex_unlock(&mu_);
    return active;
}

uint8_t DijunHald8ColorLutPipeline::ResolveEffectiveStyleLocked(uint8_t req_style, bool req_style_explicit) const
{
    if (!global_enabled_) {
        return DIJUN_HALD8_COLOR_STYLE_BYPASS;
    }
    /* MOD05 Bug-LUT-1 fix: active V1_7::SetColorCube / custom overlay takes highest
     * priority over default req_style_explicit metadata (e.g. Camera.hap sending
     * hald8_color_style_set=1, style=0) until explicitly disabled via SetColorCube(..., false). */
    if (custom_cube_enabled_ && cubes_[DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE]) {
        return DIJUN_HALD8_COLOR_STYLE_CUSTOM_CUBE;
    }
    if (req_style_explicit) {
        if (req_style == DIJUN_HALD8_COLOR_STYLE_BYPASS) {
            return DIJUN_HALD8_COLOR_STYLE_BYPASS;
        }
        if (req_style <= DIJUN_HALD8_COLOR_STYLE_MONO_HC) {
            return req_style;
        }
    }
    return (default_style_ <= DIJUN_HALD8_COLOR_STYLE_MONO_HC) ? default_style_ : DIJUN_HALD8_COLOR_STYLE_NATURAL;
}

uint8_t DijunHald8ColorLutPipeline::ResolveEffectiveStyle(uint8_t req_style, bool req_style_explicit) const
{
    pthread_mutex_lock(&mu_);
    const uint8_t s = ResolveEffectiveStyleLocked(req_style, req_style_explicit);
    pthread_mutex_unlock(&mu_);
    return s;
}

static inline void eval_trilinear_cube64(
    const uint8_t *cube,
    uint8_t r,
    uint8_t g,
    uint8_t b,
    uint8_t *out_r,
    uint8_t *out_g,
    uint8_t *out_b)
{
    /* Exact 63-interval fixed-point scaling (0 -> 0.0, 255 -> 63.0 in Q8: 255*63 = 16065) */
    const uint32_t rf = (static_cast<uint32_t>(r) * 63u * 256u + 127u) / 255u;
    const uint32_t gf = (static_cast<uint32_t>(g) * 63u * 256u + 127u) / 255u;
    const uint32_t bf = (static_cast<uint32_t>(b) * 63u * 256u + 127u) / 255u;

    uint32_t r0 = rf >> 8u;
    uint32_t g0 = gf >> 8u;
    uint32_t b0 = bf >> 8u;
    if (r0 > 63u) r0 = 63u;
    if (g0 > 63u) g0 = 63u;
    if (b0 > 63u) b0 = 63u;
    const uint32_t r1 = (r0 < 63u) ? (r0 + 1u) : 63u;
    const uint32_t g1 = (g0 < 63u) ? (g0 + 1u) : 63u;
    const uint32_t b1 = (b0 < 63u) ? (b0 + 1u) : 63u;

    const uint32_t wr1 = rf & 0xFFu;
    const uint32_t wg1 = gf & 0xFFu;
    const uint32_t wb1 = bf & 0xFFu;
    const uint32_t wr0 = 256u - wr1;
    const uint32_t wg0 = 256u - wg1;
    const uint32_t wb0 = 256u - wb1;

    const uint8_t *c000 = cube + ((b0 * 64u + g0) * 64u + r0) * 3u;
    const uint8_t *c100 = cube + ((b0 * 64u + g0) * 64u + r1) * 3u;
    const uint8_t *c010 = cube + ((b0 * 64u + g1) * 64u + r0) * 3u;
    const uint8_t *c110 = cube + ((b0 * 64u + g1) * 64u + r1) * 3u;
    const uint8_t *c001 = cube + ((b1 * 64u + g0) * 64u + r0) * 3u;
    const uint8_t *c101 = cube + ((b1 * 64u + g0) * 64u + r1) * 3u;
    const uint8_t *c011 = cube + ((b1 * 64u + g1) * 64u + r0) * 3u;
    const uint8_t *c111 = cube + ((b1 * 64u + g1) * 64u + r1) * 3u;

    uint8_t res[3];
    for (int ch = 0; ch < 3; ++ch) {
        const uint32_t c00 = c000[ch] * wr0 + c100[ch] * wr1;
        const uint32_t c10 = c010[ch] * wr0 + c110[ch] * wr1;
        const uint32_t c01 = c001[ch] * wr0 + c101[ch] * wr1;
        const uint32_t c11 = c011[ch] * wr0 + c111[ch] * wr1;

        const uint32_t c0 = (c00 * wg0 + c10 * wg1 + 128u) >> 8u;
        const uint32_t c1 = (c01 * wg0 + c11 * wg1 + 128u) >> 8u;
        const uint32_t v = (c0 * wb0 + c1 * wb1 + 32768u) >> 16u;
        res[ch] = static_cast<uint8_t>((v > 255u) ? 255u : v);
    }
    *out_r = res[0];
    *out_g = res[1];
    *out_b = res[2];
}

static inline void eval_trilinear_cube64_fast(
    const uint8_t *cube,
    const Cube64ScaleTable &tbl,
    uint8_t r,
    uint8_t g,
    uint8_t b,
    uint8_t *out_r,
    uint8_t *out_g,
    uint8_t *out_b)
{
    const uint32_t r0 = tbl.r0_off[r];
    const uint32_t r1 = tbl.r1_off[r];
    const uint32_t g0 = tbl.g0_off[g];
    const uint32_t g1 = tbl.g1_off[g];
    const uint32_t b0 = tbl.b0_off[b];
    const uint32_t b1 = tbl.b1_off[b];
    const uint16_t wr0 = tbl.w0[r];
    const uint16_t wr1 = tbl.w1[r];
    const uint16_t wg0 = tbl.w0[g];
    const uint16_t wg1 = tbl.w1[g];
    const uint16_t wb0 = tbl.w0[b];
    const uint16_t wb1 = tbl.w1[b];

    const uint8_t *c000 = cube + b0 + g0 + r0;
    const uint8_t *c100 = cube + b0 + g0 + r1;
    const uint8_t *c010 = cube + b0 + g1 + r0;
    const uint8_t *c110 = cube + b0 + g1 + r1;
    const uint8_t *c001 = cube + b1 + g0 + r0;
    const uint8_t *c101 = cube + b1 + g0 + r1;
    const uint8_t *c011 = cube + b1 + g1 + r0;
    const uint8_t *c111 = cube + b1 + g1 + r1;

#if defined(__aarch64__)
    /* Exact 0-LSB ARM64 NEON 3-channel trilinear blend (safe 3-byte loads, zero OOB at (63,63,63)) */
    const uint16x4_t v000 = {c000[0], c000[1], c000[2], 0u};
    const uint16x4_t v100 = {c100[0], c100[1], c100[2], 0u};
    const uint16x4_t v010 = {c010[0], c010[1], c010[2], 0u};
    const uint16x4_t v110 = {c110[0], c110[1], c110[2], 0u};
    const uint16x4_t v001 = {c001[0], c001[1], c001[2], 0u};
    const uint16x4_t v101 = {c101[0], c101[1], c101[2], 0u};
    const uint16x4_t v011 = {c011[0], c011[1], c011[2], 0u};
    const uint16x4_t v111 = {c111[0], c111[1], c111[2], 0u};

    const uint16x4_t c00 = vmla_n_u16(vmul_n_u16(v000, wr0), v100, wr1);
    const uint16x4_t c10 = vmla_n_u16(vmul_n_u16(v010, wr0), v110, wr1);
    const uint16x4_t c01 = vmla_n_u16(vmul_n_u16(v001, wr0), v101, wr1);
    const uint16x4_t c11 = vmla_n_u16(vmul_n_u16(v011, wr0), v111, wr1);

    const uint16x4_t c0 = vrshrn_n_u32(vmlal_n_u16(vmull_n_u16(c00, wg0), c10, wg1), 8);
    const uint16x4_t c1 = vrshrn_n_u32(vmlal_n_u16(vmull_n_u16(c01, wg0), c11, wg1), 8);
    const uint16x4_t vv = vrshrn_n_u32(vmlal_n_u16(vmull_n_u16(c0, wb0), c1, wb1), 16);
    const uint8x8_t vu8 = vqmovn_u16(vcombine_u16(vv, vv));
    *out_r = vget_lane_u8(vu8, 0);
    *out_g = vget_lane_u8(vu8, 1);
    *out_b = vget_lane_u8(vu8, 2);
#else
    const uint32_t c00_r = c000[0] * wr0 + c100[0] * wr1;
    const uint32_t c10_r = c010[0] * wr0 + c110[0] * wr1;
    const uint32_t c01_r = c001[0] * wr0 + c101[0] * wr1;
    const uint32_t c11_r = c011[0] * wr0 + c111[0] * wr1;
    const uint32_t c0_r = (c00_r * wg0 + c10_r * wg1 + 128u) >> 8u;
    const uint32_t c1_r = (c01_r * wg0 + c11_r * wg1 + 128u) >> 8u;
    const uint32_t vr = (c0_r * wb0 + c1_r * wb1 + 32768u) >> 16u;

    const uint32_t c00_g = c000[1] * wr0 + c100[1] * wr1;
    const uint32_t c10_g = c010[1] * wr0 + c110[1] * wr1;
    const uint32_t c01_g = c001[1] * wr0 + c101[1] * wr1;
    const uint32_t c11_g = c011[1] * wr0 + c111[1] * wr1;
    const uint32_t c0_g = (c00_g * wg0 + c10_g * wg1 + 128u) >> 8u;
    const uint32_t c1_g = (c01_g * wg0 + c11_g * wg1 + 128u) >> 8u;
    const uint32_t vg = (c0_g * wb0 + c1_g * wb1 + 32768u) >> 16u;

    const uint32_t c00_b = c000[2] * wr0 + c100[2] * wr1;
    const uint32_t c10_b = c010[2] * wr0 + c110[2] * wr1;
    const uint32_t c01_b = c001[2] * wr0 + c101[2] * wr1;
    const uint32_t c11_b = c011[2] * wr0 + c111[2] * wr1;
    const uint32_t c0_b = (c00_b * wg0 + c10_b * wg1 + 128u) >> 8u;
    const uint32_t c1_b = (c01_b * wg0 + c11_b * wg1 + 128u) >> 8u;
    const uint32_t vb = (c0_b * wb0 + c1_b * wb1 + 32768u) >> 16u;

    *out_r = static_cast<uint8_t>((vr > 255u) ? 255u : vr);
    *out_g = static_cast<uint8_t>((vg > 255u) ? 255u : vg);
    *out_b = static_cast<uint8_t>((vb > 255u) ? 255u : vb);
#endif
}

extern "C" int dijun_hald8_color_apply_nv12_cube64_scalar(
    const uint8_t *cube,
    uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride)
{
    if (!cube || !nv12_buf || width < 2u || height < 2u) {
        return -EINVAL;
    }
    const uint32_t stride = (row_stride >= width) ? row_stride : width;
    const uint32_t even_w = width & ~1u;
    const uint32_t even_h = height & ~1u;
    uint8_t *y_plane = nv12_buf;
    uint8_t *uv_plane = nv12_buf + static_cast<size_t>(stride) * height;

    for (uint32_t y = 0u; y < even_h; y += 2u) {
        uint8_t *yr0 = y_plane + static_cast<size_t>(y) * stride;
        uint8_t *yr1 = y_plane + static_cast<size_t>(y + 1u) * stride;
        uint8_t *uvr = uv_plane + static_cast<size_t>(y >> 1u) * stride;

        for (uint32_t x = 0u; x < even_w; x += 2u) {
            const int32_t cb = static_cast<int32_t>(uvr[x + 0u]) - 128;
            const int32_t cr = static_cast<int32_t>(uvr[x + 1u]) - 128;
            const int32_t dr = (359 * cr + 128) >> 8;
            const int32_t dg = (88 * cb + 183 * cr + 128) >> 8;
            const int32_t db = (454 * cb + 128) >> 8;

            int32_t sum_cb = 0;
            int32_t sum_cr = 0;

            uint8_t *y_ptrs[4] = {&yr0[x], &yr0[x + 1u], &yr1[x], &yr1[x + 1u]};
            for (int k = 0; k < 4; ++k) {
                const int32_t yv = static_cast<int32_t>(*y_ptrs[k]);
                int32_t r = yv + dr;
                int32_t g = yv - dg;
                int32_t b = yv + db;
                if (r < 0) r = 0; else if (r > 255) r = 255;
                if (g < 0) g = 0; else if (g > 255) g = 255;
                if (b < 0) b = 0; else if (b > 255) b = 255;

                uint8_t lr = 0u, lg = 0u, lb = 0u;
                eval_trilinear_cube64(cube, static_cast<uint8_t>(r), static_cast<uint8_t>(g),
                                      static_cast<uint8_t>(b), &lr, &lg, &lb);

                const int32_t ny = (77 * lr + 150 * lg + 29 * lb + 128) >> 8;
                const int32_t ncb = ((-43 * lr - 85 * lg + 128 * lb + 128) >> 8) + 128;
                const int32_t ncr = ((128 * lr - 107 * lg - 21 * lb + 128) >> 8) + 128;

                *y_ptrs[k] = static_cast<uint8_t>((ny < 0) ? 0 : ((ny > 255) ? 255 : ny));
                sum_cb += ncb;
                sum_cr += ncr;
            }

            int32_t avg_cb = (sum_cb + 2) >> 2;
            int32_t avg_cr = (sum_cr + 2) >> 2;
            if (avg_cb < 0) avg_cb = 0; else if (avg_cb > 255) avg_cb = 255;
            if (avg_cr < 0) avg_cr = 0; else if (avg_cr > 255) avg_cr = 255;
            uvr[x + 0u] = static_cast<uint8_t>(avg_cb);
            uvr[x + 1u] = static_cast<uint8_t>(avg_cr);
        }
    }
    return 0;
}

extern "C" int dijun_hald8_color_apply_nv12_cube64_fast(
    const uint8_t *cube,
    uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride)
{
    if (!cube || !nv12_buf || width < 2u || height < 2u) {
        return -EINVAL;
    }
    const Cube64ScaleTable &tbl = get_scale_table();
    const uint32_t stride = (row_stride >= width) ? row_stride : width;
    const uint32_t even_w = width & ~1u;
    const uint32_t even_h = height & ~1u;
    uint8_t *y_plane = nv12_buf;
    uint8_t *uv_plane = nv12_buf + static_cast<size_t>(stride) * height;

    /* Process 2x2 NV12 macro-pixels in-place using BT.601/JFIF full-range YCbCr <-> RGB
     * matching jpeg_encoder.cpp; AArch64 uses NEON 8x2 macro-block batching + 3-channel SIMD. */
    for (uint32_t y = 0u; y < even_h; y += 2u) {
        uint8_t *yr0 = y_plane + static_cast<size_t>(y) * stride;
        uint8_t *yr1 = y_plane + static_cast<size_t>(y + 1u) * stride;
        uint8_t *uvr = uv_plane + static_cast<size_t>(y >> 1u) * stride;
        uint32_t x = 0u;

#if defined(__aarch64__)
        for (; x + 8u <= even_w; x += 8u) {
            /* Load 4 CbCr pairs (8 bytes) for 4 horizontally adjacent 2x2 blocks */
            const uint8x8_t uv8 = vld1_u8(uvr + x);
            const uint8x8x2_t uvp = vuzp_u8(uv8, uv8);
            const int16x4_t cb4 = vsub_s16(vreinterpret_s16_u16(vget_low_u16(vmovl_u8(uvp.val[0]))), vdup_n_s16(128));
            const int16x4_t cr4 = vsub_s16(vreinterpret_s16_u16(vget_low_u16(vmovl_u8(uvp.val[1]))), vdup_n_s16(128));

            const int16x4_t dr4 = vrshrn_n_s32(vmull_n_s16(cr4, 359), 8);
            const int16x4_t dg4 = vrshrn_n_s32(vmlal_n_s16(vmull_n_s16(cb4, 88), cr4, 183), 8);
            const int16x4_t db4 = vrshrn_n_s32(vmull_n_s16(cb4, 454), 8);

            const int16x4x2_t drz = vzip_s16(dr4, dr4);
            const int16x4x2_t dgz = vzip_s16(dg4, dg4);
            const int16x4x2_t dbz = vzip_s16(db4, db4);
            const int16x8_t dr8 = vcombine_s16(drz.val[0], drz.val[1]);
            const int16x8_t dg8 = vcombine_s16(dgz.val[0], dgz.val[1]);
            const int16x8_t db8 = vcombine_s16(dbz.val[0], dbz.val[1]);

            const int16x8_t y0_s16 = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(yr0 + x)));
            const int16x8_t y1_s16 = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(yr1 + x)));

            uint8_t r0_b[8], g0_b[8], b0_b[8];
            uint8_t r1_b[8], g1_b[8], b1_b[8];
            vst1_u8(r0_b, vqmovun_s16(vaddq_s16(y0_s16, dr8)));
            vst1_u8(g0_b, vqmovun_s16(vsubq_s16(y0_s16, dg8)));
            vst1_u8(b0_b, vqmovun_s16(vaddq_s16(y0_s16, db8)));
            vst1_u8(r1_b, vqmovun_s16(vaddq_s16(y1_s16, dr8)));
            vst1_u8(g1_b, vqmovun_s16(vsubq_s16(y1_s16, dg8)));
            vst1_u8(b1_b, vqmovun_s16(vaddq_s16(y1_s16, db8)));

            uint8_t lr0[8], lg0[8], lb0[8];
            uint8_t lr1[8], lg1[8], lb1[8];
            for (int k = 0; k < 8; ++k) {
                eval_trilinear_cube64_fast(cube, tbl, r0_b[k], g0_b[k], b0_b[k], &lr0[k], &lg0[k], &lb0[k]);
                eval_trilinear_cube64_fast(cube, tbl, r1_b[k], g1_b[k], b1_b[k], &lr1[k], &lg1[k], &lb1[k]);
            }

            const int16x8_t vr0 = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(lr0)));
            const int16x8_t vg0 = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(lg0)));
            const int16x8_t vb0 = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(lb0)));
            const int16x8_t vr1 = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(lr1)));
            const int16x8_t vg1 = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(lg1)));
            const int16x8_t vb1 = vreinterpretq_s16_u16(vmovl_u8(vld1_u8(lb1)));

            auto rgb8_to_y = [](int16x8_t vr, int16x8_t vg, int16x8_t vb) -> uint8x8_t {
                int32x4_t lo = vmlal_n_s16(vmlal_n_s16(vmull_n_s16(vget_low_s16(vr), 77),
                                                       vget_low_s16(vg), 150),
                                           vget_low_s16(vb), 29);
                int32x4_t hi = vmlal_n_s16(vmlal_n_s16(vmull_n_s16(vget_high_s16(vr), 77),
                                                       vget_high_s16(vg), 150),
                                           vget_high_s16(vb), 29);
                return vqmovun_s16(vcombine_s16(vrshrn_n_s32(lo, 8), vrshrn_n_s32(hi, 8)));
            };
            auto rgb8_to_cb = [](int16x8_t vr, int16x8_t vg, int16x8_t vb) -> int16x8_t {
                int32x4_t lo = vmlal_n_s16(vmlal_n_s16(vmull_n_s16(vget_low_s16(vr), -43),
                                                       vget_low_s16(vg), -85),
                                           vget_low_s16(vb), 128);
                int32x4_t hi = vmlal_n_s16(vmlal_n_s16(vmull_n_s16(vget_high_s16(vr), -43),
                                                       vget_high_s16(vg), -85),
                                           vget_high_s16(vb), 128);
                return vaddq_s16(vcombine_s16(vrshrn_n_s32(lo, 8), vrshrn_n_s32(hi, 8)), vdupq_n_s16(128));
            };
            auto rgb8_to_cr = [](int16x8_t vr, int16x8_t vg, int16x8_t vb) -> int16x8_t {
                int32x4_t lo = vmlal_n_s16(vmlal_n_s16(vmull_n_s16(vget_low_s16(vr), 128),
                                                       vget_low_s16(vg), -107),
                                           vget_low_s16(vb), -21);
                int32x4_t hi = vmlal_n_s16(vmlal_n_s16(vmull_n_s16(vget_high_s16(vr), 128),
                                                       vget_high_s16(vg), -107),
                                           vget_high_s16(vb), -21);
                return vaddq_s16(vcombine_s16(vrshrn_n_s32(lo, 8), vrshrn_n_s32(hi, 8)), vdupq_n_s16(128));
            };

            vst1_u8(yr0 + x, rgb8_to_y(vr0, vg0, vb0));
            vst1_u8(yr1 + x, rgb8_to_y(vr1, vg1, vb1));

            const int16x8_t cb_sum_v = vaddq_s16(rgb8_to_cb(vr0, vg0, vb0), rgb8_to_cb(vr1, vg1, vb1));
            const int16x8_t cr_sum_v = vaddq_s16(rgb8_to_cr(vr0, vg0, vb0), rgb8_to_cr(vr1, vg1, vb1));
            const int32x4_t cb_sum4 = vpaddlq_s16(cb_sum_v);
            const int32x4_t cr_sum4 = vpaddlq_s16(cr_sum_v);
            const int16x4_t cb_avg = vrshrn_n_s32(cb_sum4, 2);
            const int16x4_t cr_avg = vrshrn_n_s32(cr_sum4, 2);
            const uint8x8_t cbu8 = vqmovun_s16(vcombine_s16(cb_avg, cr_avg));
            const uint8x8x2_t interleaved = vzip_u8(cbu8, vext_u8(cbu8, cbu8, 4));
            vst1_u8(uvr + x, interleaved.val[0]);
        }
#endif

        for (; x < even_w; x += 2u) {
            const int32_t cb = static_cast<int32_t>(uvr[x + 0u]) - 128;
            const int32_t cr = static_cast<int32_t>(uvr[x + 1u]) - 128;
            const int32_t dr = (359 * cr + 128) >> 8;
            const int32_t dg = (88 * cb + 183 * cr + 128) >> 8;
            const int32_t db = (454 * cb + 128) >> 8;

            int32_t sum_cb = 0;
            int32_t sum_cr = 0;

            uint8_t *y_ptrs[4] = {&yr0[x], &yr0[x + 1u], &yr1[x], &yr1[x + 1u]};
            for (int k = 0; k < 4; ++k) {
                const int32_t yv = static_cast<int32_t>(*y_ptrs[k]);
                int32_t r = yv + dr;
                int32_t g = yv - dg;
                int32_t b = yv + db;
                if (r < 0) r = 0; else if (r > 255) r = 255;
                if (g < 0) g = 0; else if (g > 255) g = 255;
                if (b < 0) b = 0; else if (b > 255) b = 255;

                uint8_t lr = 0u, lg = 0u, lb = 0u;
                eval_trilinear_cube64_fast(cube, tbl, static_cast<uint8_t>(r), static_cast<uint8_t>(g),
                                           static_cast<uint8_t>(b), &lr, &lg, &lb);

                const int32_t ny = (77 * lr + 150 * lg + 29 * lb + 128) >> 8;
                const int32_t ncb = ((-43 * lr - 85 * lg + 128 * lb + 128) >> 8) + 128;
                const int32_t ncr = ((128 * lr - 107 * lg - 21 * lb + 128) >> 8) + 128;

                *y_ptrs[k] = static_cast<uint8_t>((ny < 0) ? 0 : ((ny > 255) ? 255 : ny));
                sum_cb += ncb;
                sum_cr += ncr;
            }

            int32_t avg_cb = (sum_cb + 2) >> 2;
            int32_t avg_cr = (sum_cr + 2) >> 2;
            if (avg_cb < 0) avg_cb = 0; else if (avg_cb > 255) avg_cb = 255;
            if (avg_cr < 0) avg_cr = 0; else if (avg_cr > 255) avg_cr = 255;
            uvr[x + 0u] = static_cast<uint8_t>(avg_cb);
            uvr[x + 1u] = static_cast<uint8_t>(avg_cr);
        }
    }
    return 0;
}

namespace {

static inline bool is_finite_f32_lut(float v)
{
    uint32_t bits = 0u;
    memcpy(&bits, &v, 4u);
    return (bits & 0x7F800000u) != 0x7F800000u;
}

static inline float clamp_f32_lut(float v, float lo, float hi)
{
    if (!is_finite_f32_lut(v)) return lo;
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static inline float abs_f32_lut(float v)
{
    return (v < 0.0f) ? -v : v;
}

/* Pure polynomial sin/cos for |x| <= pi/2 (zero libm dependency, -nostdlib++ safe) */
static inline void sincos_small_lut(float rad, float *out_sin, float *out_cos)
{
    const float x2 = rad * rad;
    const float x3 = x2 * rad;
    const float x4 = x2 * x2;
    const float x5 = x4 * rad;
    *out_sin = rad - x3 * (1.0f / 6.0f) + x5 * (1.0f / 120.0f);
    *out_cos = 1.0f - x2 * 0.5f + x4 * (1.0f / 24.0f);
}

static inline uint8_t clamp_u8_lut(int32_t v)
{
    if (v < 0) return 0u;
    if (v > 255) return 255u;
    return static_cast<uint8_t>(v);
}

} // namespace

extern "C" int dijun_nv12_apply_filter_and_color_style(
    uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride,
    uint8_t filter_type,
    uint8_t color_style_active,
    const float color_style_params[7])
{
    if (!nv12_buf || width < 2u || height < 2u) {
        return -EINVAL;
    }
    const uint8_t ftype = (filter_type <= 8u) ? filter_type : 0u;
    float p[7] = {0.0f, 0.5f, 0.5f, 0.5f, 0.0f, 0.0f, 0.0f};
    uint8_t cs_type = 0u;
    bool cs_effect = false;
    if (color_style_active != 0u && color_style_params != nullptr) {
        if (is_finite_f32_lut(color_style_params[0]) &&
            color_style_params[0] >= 0.0f && color_style_params[0] <= 10.5f) {
            cs_type = static_cast<uint8_t>(static_cast<uint32_t>(color_style_params[0] + 0.5f));
            if (cs_type > 10u) cs_type = 0u;
        }
        p[0] = static_cast<float>(cs_type);
        p[1] = is_finite_f32_lut(color_style_params[1]) ? clamp_f32_lut(color_style_params[1], 0.0f, 1.0f) : 0.5f;
        p[2] = is_finite_f32_lut(color_style_params[2]) ? clamp_f32_lut(color_style_params[2], 0.0f, 1.0f) : 0.5f;
        p[3] = is_finite_f32_lut(color_style_params[3]) ? clamp_f32_lut(color_style_params[3], 0.0f, 1.0f) : 0.5f;
        /* HarmonyOS .130 libcamera_framework uses -1.0f as UNSET/DISABLED sentinel for
         * vignette/noise/lambency (active range [0.0f, 1.0f]). Map <= 0.0f to 0.0f (OFF)
         * so .130 default {0, 0.5, 0.5, 0.5, -1, -1, -1} is strictly zero-write identity. */
        p[4] = (is_finite_f32_lut(color_style_params[4]) && color_style_params[4] > 0.0f)
                   ? clamp_f32_lut(color_style_params[4], 0.0f, 1.0f)
                   : 0.0f;
        p[5] = (is_finite_f32_lut(color_style_params[5]) && color_style_params[5] > 0.0f)
                   ? clamp_f32_lut(color_style_params[5], 0.0f, 1.0f)
                   : 0.0f;
        p[6] = (is_finite_f32_lut(color_style_params[6]) && color_style_params[6] > 0.0f)
                   ? clamp_f32_lut(color_style_params[6], 0.0f, 1.0f)
                   : 0.0f;

        /* Verified .130 CaptureSession::SetColorStyleSetting (@ 0x290e4c):
         * type == 0 means ColorStyle is OFF regardless of trailing slider bytes
         * (e.g. all-zero reset {0,0,0,0,...} or -1.0f sentinels). Keep cs_effect
         * false so ftype == 0 stays strictly zero-write identity. */
        if (cs_type != 0u) {
            cs_effect = true;
        }
    }

    if (ftype == 0u && !cs_effect) {
        return 0; /* Strict identity: 0 pixel writes */
    }

    float contrast = 1.0f;
    float y_bias = 0.0f;
    float sat_scale = 1.0f;
    float hue_rad = 0.0f;
    float cb_bias = 0.0f;
    float cr_bias = 0.0f;
    float vignette = 0.0f;
    float noise = 0.0f;
    float lambency = 0.0f;

    /* Base preset for OHOS 0x20000001 FilterType (1..8) */
    switch (ftype) {
    case 1u: contrast *= 1.12f; sat_scale *= 1.20f; cr_bias += 5.0f; cb_bias -= 3.0f; break;
    case 2u: y_bias -= 6.0f; contrast *= 1.08f; sat_scale *= 0.85f; cb_bias -= 6.0f; cr_bias += 4.0f; break;
    case 3u: y_bias += 6.0f; sat_scale *= 1.10f; cb_bias += 5.0f; cr_bias -= 4.0f; break;
    case 4u: y_bias += 12.0f; contrast *= 1.08f; sat_scale *= 1.18f; break;
    case 5u: sat_scale *= 1.08f; cr_bias += 14.0f; cb_bias -= 10.0f; break;
    case 6u: sat_scale *= 1.05f; cb_bias += 14.0f; cr_bias -= 10.0f; break;
    case 7u: contrast *= 1.15f; sat_scale = 0.0f; break;
    case 8u: contrast *= 1.06f; sat_scale *= 0.45f; cb_bias -= 14.0f; cr_bias += 14.0f; vignette += 0.18f; break;
    default: break;
    }

    /* Base preset + 7-float modulation for OHOS 0x50000005 ColorStyleSetting */
    if (cs_effect) {
        switch (cs_type) {
        case 1u: contrast *= 1.10f; sat_scale *= 1.22f; break; /* Vivid */
        case 2u: contrast *= 1.08f; y_bias -= 4.0f; cr_bias += 6.0f; cb_bias -= 5.0f; break; /* Film */
        case 3u: contrast *= 1.18f; sat_scale *= 0.08f; break; /* Monochrome */
        case 4u: y_bias += 8.0f; sat_scale *= 0.92f; lambency += 0.12f; break; /* Luminous */
        case 5u: cr_bias += 10.0f; cb_bias -= 8.0f; sat_scale *= 1.06f; break; /* Warm Sunset */
        case 6u: cb_bias += 10.0f; cr_bias -= 8.0f; contrast *= 1.05f; break; /* Cool Cinema */
        case 7u: contrast *= 1.22f; y_bias -= 6.0f; sat_scale *= 0.78f; vignette += 0.16f; break; /* Dramatic */
        case 8u: y_bias += 6.0f; sat_scale *= 1.14f; cb_bias += 4.0f; break; /* Fresh */
        case 9u: contrast *= 1.12f; sat_scale *= 0.60f; cr_bias += 8.0f; cb_bias -= 8.0f; break; /* Vintage */
        case 10u: contrast *= 1.25f; sat_scale = 0.0f; y_bias -= 4.0f; break; /* High-Contrast Mono */
        default: break;
        }
        hue_rad += (p[1] - 0.5f) * 1.0471975f; /* +-60 deg */
        sat_scale *= (p[2] * 2.0f);            /* 0.0 -> grayscale, 0.5 -> 1.0x, 1.0 -> 2.0x */
        y_bias += (p[3] - 0.5f) * 48.0f;
        contrast *= (1.0f + (p[3] - 0.5f) * 0.30f);
        if (p[4] > 0.01f) vignette += p[4];
        if (p[5] > 0.01f) noise += p[5];
        if (p[6] > 0.01f) lambency += p[6];
    }

    if (vignette > 1.0f) vignette = 1.0f;
    if (vignette < 0.0f) vignette = 0.0f;
    if (noise > 1.0f) noise = 1.0f;
    if (noise < 0.0f) noise = 0.0f;
    if (lambency > 1.0f) lambency = 1.0f;
    if (lambency < 0.0f) lambency = 0.0f;
    if (sat_scale < 0.0f) sat_scale = 0.0f;
    if (sat_scale > 2.5f) sat_scale = 2.5f;

    /* Precompute 256-entry luma LUT (contrast + tone bias + soft lambency lift/micro-contrast) */
    uint8_t y_lut[256];
    for (int32_t i = 0; i < 256; ++i) {
        float fy = (static_cast<float>(i) - 128.0f) * contrast + 128.0f + y_bias;
        if (abs_f32_lut(lambency) > 0.01f) {
            const float norm = clamp_f32_lut(fy, 0.0f, 255.0f) * (1.0f / 255.0f);
            /* Positive lambency: soft-glow midtone lift; negative: gentle clarity deepen */
            const float lift = lambency * 28.0f * (1.0f - norm) * (0.35f + norm);
            fy += lift;
        }
        const int32_t yi = static_cast<int32_t>(fy + ((fy >= 0.0f) ? 0.5f : -0.5f));
        y_lut[i] = clamp_u8_lut(yi);
    }

    /* Precompute Q8 2x2 chroma rotation + saturation matrix */
    float sin_h = 0.0f, cos_h = 1.0f;
    sincos_small_lut(clamp_f32_lut(hue_rad, -1.5f, 1.5f), &sin_h, &cos_h);
    const int32_t c00 = static_cast<int32_t>(sat_scale * cos_h * 256.0f + ((cos_h >= 0.0f) ? 0.5f : -0.5f));
    const int32_t c01 = static_cast<int32_t>(-sat_scale * sin_h * 256.0f + ((-sin_h >= 0.0f) ? 0.5f : -0.5f));
    const int32_t c10 = static_cast<int32_t>(sat_scale * sin_h * 256.0f + ((sin_h >= 0.0f) ? 0.5f : -0.5f));
    const int32_t c11 = static_cast<int32_t>(sat_scale * cos_h * 256.0f + ((cos_h >= 0.0f) ? 0.5f : -0.5f));
    const int32_t cb_off = static_cast<int32_t>(cb_bias + ((cb_bias >= 0.0f) ? 0.5f : -0.5f));
    const int32_t cr_off = static_cast<int32_t>(cr_bias + ((cr_bias >= 0.0f) ? 0.5f : -0.5f));
    const bool do_vignette = (vignette > 0.01f);
    const bool do_noise = (noise > 0.01f);
    const float vig_scaled = vignette * 0.45f * 256.0f;
    const int32_t vig_q8 = static_cast<int32_t>(vig_scaled + 0.5f);
    const int32_t noise_amp = static_cast<int32_t>(noise * 14.0f + 0.5f);

    const uint32_t stride = (row_stride >= width) ? row_stride : width;
    const uint32_t even_w = width & ~1u;
    const uint32_t even_h = height & ~1u;
    uint8_t *y_plane = nv12_buf;
    uint8_t *uv_plane = nv12_buf + static_cast<size_t>(stride) * height;
    const int64_t half_w = static_cast<int64_t>(even_w >> 1u);
    const int64_t half_h = static_cast<int64_t>(even_h >> 1u);
    const int64_t max_r2 = (half_w * half_w + half_h * half_h) > 0LL ? (half_w * half_w + half_h * half_h) : 1LL;

    for (uint32_t y = 0u; y < even_h; y += 2u) {
        uint8_t *yr0 = y_plane + static_cast<size_t>(y) * stride;
        uint8_t *yr1 = y_plane + static_cast<size_t>(y + 1u) * stride;
        uint8_t *uvr = uv_plane + static_cast<size_t>(y >> 1u) * stride;
        const int64_t dy = static_cast<int64_t>(y) - half_h;
        const int64_t dy2 = dy * dy;

        for (uint32_t x = 0u; x < even_w; x += 2u) {
            int32_t y00 = static_cast<int32_t>(y_lut[yr0[x]]);
            int32_t y01 = static_cast<int32_t>(y_lut[yr0[x + 1u]]);
            int32_t y10 = static_cast<int32_t>(y_lut[yr1[x]]);
            int32_t y11 = static_cast<int32_t>(y_lut[yr1[x + 1u]]);

            if (do_vignette) {
                const int64_t dx = static_cast<int64_t>(x) - half_w;
                const int32_t r2_q8 = static_cast<int32_t>(((dx * dx + dy2) * 256LL) / max_r2);
                int32_t gain_q8 = 256 - ((vig_q8 * r2_q8) >> 8);
                if (gain_q8 < 96) gain_q8 = 96;
                if (gain_q8 > 256) gain_q8 = 256;
                y00 = (y00 * gain_q8 + 128) >> 8;
                y01 = (y01 * gain_q8 + 128) >> 8;
                y10 = (y10 * gain_q8 + 128) >> 8;
                y11 = (y11 * gain_q8 + 128) >> 8;
            }
            if (do_noise && noise_amp > 0) {
                const uint32_t h0 = ((x * 73856093u) ^ (y * 19349663u)) * 2654435761u;
                const int32_t n0 = static_cast<int32_t>(h0 % static_cast<uint32_t>(noise_amp * 2 + 1)) - noise_amp;
                const int32_t n1 = static_cast<int32_t>((h0 >> 8u) % static_cast<uint32_t>(noise_amp * 2 + 1)) - noise_amp;
                const int32_t n2 = static_cast<int32_t>((h0 >> 16u) % static_cast<uint32_t>(noise_amp * 2 + 1)) - noise_amp;
                const int32_t n3 = static_cast<int32_t>((h0 >> 24u) % static_cast<uint32_t>(noise_amp * 2 + 1)) - noise_amp;
                y00 += n0;
                y01 += n1;
                y10 += n2;
                y11 += n3;
            }
            yr0[x] = clamp_u8_lut(y00);
            yr0[x + 1u] = clamp_u8_lut(y01);
            yr1[x] = clamp_u8_lut(y10);
            yr1[x + 1u] = clamp_u8_lut(y11);

            const int32_t cb = static_cast<int32_t>(uvr[x]) - 128;
            const int32_t cr = static_cast<int32_t>(uvr[x + 1u]) - 128;
            const int32_t ncb = ((c00 * cb + c01 * cr + 128) >> 8) + 128 + cb_off;
            const int32_t ncr = ((c10 * cb + c11 * cr + 128) >> 8) + 128 + cr_off;
            uvr[x] = clamp_u8_lut(ncb);
            uvr[x + 1u] = clamp_u8_lut(ncr);
        }
    }
    return 1;
}

void DijunHald8ColorLutPipeline::EvaluateRgb8(
    uint8_t style_id,
    uint8_t r,
    uint8_t g,
    uint8_t b,
    uint8_t *out_r,
    uint8_t *out_g,
    uint8_t *out_b)
{
    if (!out_r || !out_g || !out_b) return;
    if (style_id == DIJUN_HALD8_COLOR_STYLE_BYPASS) {
        *out_r = r;
        *out_g = g;
        *out_b = b;
        return;
    }
    pthread_mutex_lock(&mu_);
    if (style_id < 4u && !cubes_[style_id]) {
        (void)EnsureSlotLoadedLocked(style_id);
    }
    const uint8_t *cube = (style_id < 5u) ? cubes_[style_id] : nullptr;
    if (!cube) {
        *out_r = r;
        *out_g = g;
        *out_b = b;
        pthread_mutex_unlock(&mu_);
        return;
    }
    eval_trilinear_cube64_fast(cube, get_scale_table(), r, g, b, out_r, out_g, out_b);
    pthread_mutex_unlock(&mu_);
}

int DijunHald8ColorLutPipeline::ApplyToNv12(
    uint8_t *nv12_buf,
    uint32_t width,
    uint32_t height,
    uint32_t row_stride,
    uint8_t req_style,
    bool req_style_explicit,
    uint8_t *out_applied_style)
{
    if (!nv12_buf || width < 2u || height < 2u) {
        return -EINVAL;
    }
    const uint32_t stride = (row_stride >= width) ? row_stride : width;

    pthread_mutex_lock(&mu_);
    RefreshRuntimeConfigLocked();
    MaybeRetryPendingPngLoadsLocked(false);
    const uint8_t eff_style = ResolveEffectiveStyleLocked(req_style, req_style_explicit);
    last_applied_style_ = eff_style;
    if (out_applied_style) {
        *out_applied_style = eff_style;
    }

    if (eff_style == DIJUN_HALD8_COLOR_STYLE_BYPASS) {
        ++frames_bypassed_;
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    if (eff_style < 4u && !cubes_[eff_style]) {
        (void)EnsureSlotLoadedLocked(eff_style);
    }
    const uint8_t *cube = (eff_style < 5u) ? cubes_[eff_style] : nullptr;
    if (!cube) {
        ++frames_bypassed_;
        pthread_mutex_unlock(&mu_);
        return 0;
    }

    const int rc = dijun_hald8_color_apply_nv12_cube64_fast(cube, nv12_buf, width, height, stride);
    if (rc == 0) {
        ++frames_graded_;
    }
    pthread_mutex_unlock(&mu_);
    return rc;
}

struct dijun_hald8_color_lut_stats DijunHald8ColorLutPipeline::stats() const
{
    struct dijun_hald8_color_lut_stats out{};
    pthread_mutex_lock(&mu_);
    out.global_enabled = global_enabled_;
    out.default_style = default_style_;
    out.last_applied_style = last_applied_style_;
    memcpy(out.slot_source, slot_source_, sizeof(out.slot_source));
    out.frames_graded = frames_graded_;
    out.frames_bypassed = frames_bypassed_;
    out.png_load_ok_mask = png_load_ok_mask_;
    memcpy(out.loaded_paths, loaded_paths_, sizeof(out.loaded_paths));
    pthread_mutex_unlock(&mu_);
    return out;
}
