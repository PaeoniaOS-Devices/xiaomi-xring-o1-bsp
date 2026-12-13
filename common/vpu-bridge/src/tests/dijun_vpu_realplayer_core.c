/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_realplayer_core.c - Pure-C11 Testable Core Helpers for Real-Player
 * VPU Acceptance Suite (--real-player, MOD03-VPU-R3P4-REALPLAYER-SUITE)
 *
 * Implements:
 *   - Per-AU display PTS loader & monotonicity/drift tracker
 *   - ISO/IEC 14496-15 hvcC record validator, Annex-B -> hvcC builder,
 *     length-prefixed AU converter, and .hvcc pack reader
 *   - Deterministic corrupt non-keyframe packet injector
 *   - Rotation- and rate-limit-aware incremental ext_buf_miss log scanner
 *   - YUV NV12/P010 bottom 15% green-band all-zero pixel scanner
 *   - GLES RGBA8888 top/mid/bottom 15% green/black/luma/histogram analyzer
 *
 * Strict C11, zero abort()/assert(), zero fchmod/chmod, no external deps.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_realplayer_test.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- Little / Big Endian Helpers ---- */

static uint16_t rp_rd_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t rp_rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint32_t rp_rd_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int64_t rp_rd_le64s(const uint8_t *p)
{
    uint64_t v = (uint64_t)p[0] |
                 ((uint64_t)p[1] << 8) |
                 ((uint64_t)p[2] << 16) |
                 ((uint64_t)p[3] << 24) |
                 ((uint64_t)p[4] << 32) |
                 ((uint64_t)p[5] << 40) |
                 ((uint64_t)p[6] << 48) |
                 ((uint64_t)p[7] << 56);
    return (int64_t)v;
}

static void rp_wr_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void rp_wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static size_t rp_find_start_code(const uint8_t *buf, size_t len, size_t pos, size_t *out_sc_len)
{
    if (out_sc_len) *out_sc_len = 0u;
    if (!buf || pos + 3u > len) return len;
    for (size_t i = pos; i + 3u <= len; i++) {
        if (buf[i] == 0x00u && buf[i + 1u] == 0x00u) {
            if (buf[i + 2u] == 0x01u) {
                if (out_sc_len) *out_sc_len = 3u;
                return i;
            }
            if (i + 4u <= len && buf[i + 2u] == 0x00u && buf[i + 3u] == 0x01u) {
                if (out_sc_len) *out_sc_len = 4u;
                return i;
            }
        }
    }
    return len;
}

/* ============================================================================
 * 1. Per-AU Display PTS Parser & Monotonicity / Drift Tracker
 * ============================================================================ */

int dijun_rp_parse_pts_text(const char *text, struct dijun_rp_pts_list *out)
{
    if (!text || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));

    size_t cap = 0u;
    const char *p = text;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t l_len = eol ? (size_t)(eol - p) : strlen(p);
        while (l_len > 0u && (p[l_len - 1u] == '\r' || p[l_len - 1u] == ' ' || p[l_len - 1u] == '\t')) {
            l_len--;
        }
        const char *s = p;
        while (l_len > 0u && (*s == ' ' || *s == '\t')) {
            s++;
            l_len--;
        }
        if (l_len > 0u && *s != '#') {
            char line[160];
            size_t cp = (l_len < sizeof(line) - 1u) ? l_len : (sizeof(line) - 1u);
            memcpy(line, s, cp);
            line[cp] = '\0';

            unsigned int au_idx = 0u;
            long long pts_us = 0LL;
            int is_key = 0;
            if (sscanf(line, "%u %lld %d", &au_idx, &pts_us, &is_key) >= 2) {
                if (out->count >= cap) {
                    size_t nc = (cap == 0u) ? 64u : (cap * 2u);
                    struct dijun_rp_pts_entry *ni = (struct dijun_rp_pts_entry *)realloc(
                        out->items, nc * sizeof(*ni));
                    if (!ni) {
                        dijun_rp_free_pts_list(out);
                        return -ENOMEM;
                    }
                    out->items = ni;
                    cap = nc;
                }
                out->items[out->count].au_index = au_idx;
                out->items[out->count].pts_us = (int64_t)pts_us;
                out->items[out->count].is_keyframe = is_key ? 1 : 0;
                out->count++;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return (out->count > 0u) ? 0 : -EINVAL;
}

int dijun_rp_load_pts_file(const char *path, struct dijun_rp_pts_list *out)
{
    if (!path || !out) return -EINVAL;
    uint8_t *buf = NULL;
    size_t len = 0u;
    int rc = dijun_bench_read_entire_file(path, &buf, &len);
    if (rc != 0) return rc;
    char *txt = (char *)malloc(len + 1u);
    if (!txt) {
        free(buf);
        return -ENOMEM;
    }
    if (len > 0u) memcpy(txt, buf, len);
    txt[len] = '\0';
    free(buf);
    int prc = dijun_rp_parse_pts_text(txt, out);
    free(txt);
    return prc;
}

void dijun_rp_free_pts_list(struct dijun_rp_pts_list *list)
{
    if (!list) return;
    free(list->items);
    memset(list, 0, sizeof(*list));
}

void dijun_rp_pts_tracker_init(struct dijun_rp_pts_tracker *tr,
                               const int64_t *expected_pts_us,
                               size_t expected_count)
{
    if (!tr) return;
    memset(tr, 0, sizeof(*tr));
    tr->expected_pts_us = expected_pts_us;
    tr->expected_count = expected_count;
}

void dijun_rp_pts_tracker_record(struct dijun_rp_pts_tracker *tr, int64_t out_pts_us)
{
    if (!tr) return;
    if (tr->has_prev) {
        if (out_pts_us <= tr->prev_pts_us) {
            tr->monotonic_violations++;
        }
    }
    tr->prev_pts_us = out_pts_us;
    tr->has_prev = 1;
    tr->samples++;

    if (tr->expected_pts_us && tr->expected_count > 0u) {
        int64_t best_err = -1;
        for (size_t i = 0u; i < tr->expected_count; i++) {
            int64_t diff = out_pts_us - tr->expected_pts_us[i];
            if (diff < 0) diff = -diff;
            if (best_err < 0 || diff < best_err) {
                best_err = diff;
                if (best_err == 0) break;
            }
        }
        if (best_err > tr->max_abs_err_us) {
            tr->max_abs_err_us = best_err;
        }
    }
}

/* ============================================================================
 * 2. ISO/IEC 14496-15 hvcC Validator, Builder, Length-Prefixed Converter & Pack
 * ============================================================================ */

int dijun_rp_validate_hvcc_record(const uint8_t *buf, size_t len,
                                  struct dijun_rp_hvcc_info *out)
{
    if (!buf || len < 23u || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));

    if (buf[0] != 0x01u) return -EINVAL;
    out->configuration_version = buf[0];
    out->general_profile_idc = (uint8_t)(buf[1] & 0x1Fu);
    out->general_level_idc = buf[12];
    out->chroma_format = (uint8_t)(buf[16] & 0x03u);
    out->bit_depth_luma = (uint8_t)(8u + (buf[17] & 0x07u));
    out->bit_depth_chroma = (uint8_t)(8u + (buf[18] & 0x07u));
    out->length_size_minus_one = (uint8_t)(buf[21] & 0x03u);
    out->num_arrays = buf[22];

    size_t pos = 23u;
    for (uint8_t a = 0u; a < out->num_arrays; a++) {
        if (pos + 3u > len) return -EINVAL;
        uint8_t nut = (uint8_t)(buf[pos] & 0x3Fu);
        uint16_t num_nalus = rp_rd_be16(buf + pos + 1u);
        pos += 3u;
        for (uint16_t j = 0u; j < num_nalus; j++) {
            if (pos + 2u > len) return -EINVAL;
            uint16_t nlen = rp_rd_be16(buf + pos);
            pos += 2u;
            if (nlen == 0u || pos + nlen > len) return -EINVAL;
            if (nut == 32u) out->vps_count++;
            else if (nut == 33u) out->sps_count++;
            else if (nut == 34u) out->pps_count++;
            else if (nut == 39u || nut == 40u) out->sei_count++;
            pos += nlen;
        }
    }
    if (pos != len) return -EINVAL;
    if (out->vps_count == 0u || out->sps_count == 0u || out->pps_count == 0u) {
        return -EINVAL;
    }
    out->valid = 1;
    return 0;
}

struct rp_br {
    const uint8_t *buf;
    size_t bit_len;
    size_t bit_pos;
};

static uint32_t rp_br_bit(struct rp_br *r)
{
    if (r->bit_pos >= r->bit_len) return 0u;
    size_t bi = r->bit_pos >> 3;
    uint32_t sh = 7u - (uint32_t)(r->bit_pos & 7u);
    r->bit_pos++;
    return (uint32_t)((r->buf[bi] >> sh) & 1u);
}

static uint32_t rp_br_bits(struct rp_br *r, uint32_t n)
{
    uint32_t v = 0u;
    for (uint32_t i = 0u; i < n; i++) {
        v = (v << 1) | rp_br_bit(r);
    }
    return v;
}

static uint32_t rp_br_ue(struct rp_br *r)
{
    uint32_t z = 0u;
    while (z < 31u && rp_br_bit(r) == 0u) z++;
    if (z == 0u) return 0u;
    return ((1u << z) - 1u) + rp_br_bits(r, z);
}

static size_t rp_rbsp_unescape(const uint8_t *src, size_t len, uint8_t *dst, size_t cap)
{
    size_t o = 0u;
    for (size_t i = 0u; i < len && o < cap; i++) {
        if (i + 2u < len && src[i] == 0x00u && src[i + 1u] == 0x00u && src[i + 2u] == 0x03u) {
            if (o < cap) dst[o++] = 0x00u;
            if (o < cap) dst[o++] = 0x00u;
            i += 2u;
        } else {
            dst[o++] = src[i];
        }
    }
    return o;
}

int dijun_rp_build_hvcc_from_annexb(const uint8_t *annexb, size_t len,
                                    uint8_t **out_hvcc, size_t *out_len)
{
    if (!annexb || len < 6u || !out_hvcc || !out_len) return -EINVAL;
    *out_hvcc = NULL;
    *out_len = 0u;

    const uint8_t *vps = NULL, *sps = NULL, *pps = NULL;
    size_t vps_len = 0u, sps_len = 0u, pps_len = 0u;

    size_t pos = 0u;
    while (pos < len) {
        size_t sc_len = 0u;
        size_t cur = rp_find_start_code(annexb, len, pos, &sc_len);
        if (cur >= len || sc_len == 0u) break;
        size_t body = cur + sc_len;
        if (body + 2u > len) break;
        size_t next_sc = 0u;
        size_t next = rp_find_start_code(annexb, len, body, &next_sc);
        size_t nlen = next - body;
        while (nlen > 0u && annexb[body + nlen - 1u] == 0x00u) nlen--;
        uint8_t nut = (uint8_t)((annexb[body] >> 1) & 0x3Fu);
        if (nut == 32u && !vps && nlen >= 2u && nlen <= 0xFFFFu) {
            vps = annexb + body;
            vps_len = nlen;
        } else if (nut == 33u && !sps && nlen >= 15u && nlen <= 0xFFFFu) {
            sps = annexb + body;
            sps_len = nlen;
        } else if (nut == 34u && !pps && nlen >= 2u && nlen <= 0xFFFFu) {
            pps = annexb + body;
            pps_len = nlen;
        }
        if (vps && sps && pps) break;
        pos = next;
    }

    if (!vps || !sps || !pps) return -ENOENT;

    /* Extract profile_tier_level(1, maxSubLayersMinus1) + chroma/bitdepth from SPS RBSP */
    uint8_t rbsp[512];
    size_t rlen = rp_rbsp_unescape(sps + 2u, sps_len - 2u, rbsp, sizeof(rbsp));
    if (rlen < 13u) return -EINVAL;

    uint8_t max_sub_layers_m1 = (uint8_t)((rbsp[0] >> 1) & 0x07u);
    uint8_t temporal_id_nested = (uint8_t)(rbsp[0] & 0x01u);
    uint8_t ptl_12[12];
    memcpy(ptl_12, rbsp + 1u, 12u);

    /* Parse remainder of SPS to get chroma_format_idc, bit_depth_luma_minus8, bit_depth_chroma_minus8 */
    uint8_t chroma_fmt = 1u;
    uint8_t bd_luma_m8 = 0u;
    uint8_t bd_chroma_m8 = 0u;
    struct rp_br br;
    br.buf = rbsp;
    br.bit_len = rlen * 8u;
    br.bit_pos = 13u * 8u; /* after byte0 + 12B general PTL */
    if (max_sub_layers_m1 > 0u) {
        uint8_t sub_prof[8], sub_lvl[8];
        memset(sub_prof, 0, sizeof(sub_prof));
        memset(sub_lvl, 0, sizeof(sub_lvl));
        for (uint8_t i = 0u; i < max_sub_layers_m1 && i < 8u; i++) {
            sub_prof[i] = (uint8_t)rp_br_bit(&br);
            sub_lvl[i] = (uint8_t)rp_br_bit(&br);
        }
        for (uint8_t i = max_sub_layers_m1; i < 8u; i++) {
            (void)rp_br_bits(&br, 2u);
        }
        for (uint8_t i = 0u; i < max_sub_layers_m1 && i < 8u; i++) {
            if (sub_prof[i]) br.bit_pos += 88u;
            if (sub_lvl[i]) br.bit_pos += 8u;
        }
    }
    if (br.bit_pos < br.bit_len) {
        (void)rp_br_ue(&br); /* sps_seq_parameter_set_id */
        uint32_t cf = rp_br_ue(&br);
        if (cf <= 3u) chroma_fmt = (uint8_t)cf;
        if (cf == 3u) (void)rp_br_bit(&br); /* separate_colour_plane_flag */
        (void)rp_br_ue(&br); /* pic_width_in_luma_samples */
        (void)rp_br_ue(&br); /* pic_height_in_luma_samples */
        if (rp_br_bit(&br)) { /* conformance_window_flag */
            (void)rp_br_ue(&br);
            (void)rp_br_ue(&br);
            (void)rp_br_ue(&br);
            (void)rp_br_ue(&br);
        }
        uint32_t bl = rp_br_ue(&br);
        uint32_t bc = rp_br_ue(&br);
        if (bl <= 6u) bd_luma_m8 = (uint8_t)bl;
        if (bc <= 6u) bd_chroma_m8 = (uint8_t)bc;
    }

    size_t total = 23u + (3u + 2u + vps_len) + (3u + 2u + sps_len) + (3u + 2u + pps_len);
    uint8_t *dst = (uint8_t *)malloc(total);
    if (!dst) return -ENOMEM;

    dst[0] = 0x01u; /* configurationVersion */
    memcpy(dst + 1u, ptl_12, 12u);
    dst[13] = 0xF0u; /* reserved 1111 + min_spatial_segmentation_idc[11:8] */
    dst[14] = 0x00u; /* min_spatial_segmentation_idc[7:0] */
    dst[15] = 0xFCu; /* reserved 111111 + parallelismType(0) */
    dst[16] = (uint8_t)(0xFCu | (chroma_fmt & 0x03u));
    dst[17] = (uint8_t)(0xF8u | (bd_luma_m8 & 0x07u));
    dst[18] = (uint8_t)(0xF8u | (bd_chroma_m8 & 0x07u));
    dst[19] = 0x00u; /* avgFrameRate hi */
    dst[20] = 0x00u; /* avgFrameRate lo */
    dst[21] = (uint8_t)((((max_sub_layers_m1 + 1u) & 0x07u) << 3) |
                        ((temporal_id_nested & 0x01u) << 2) | 0x03u); /* lengthSizeMinusOne=3 -> 4B */
    dst[22] = 3u; /* numOfArrays: VPS, SPS, PPS */

    size_t off = 23u;
    const uint8_t types[3] = { 32u, 33u, 34u };
    const uint8_t *ptrs[3] = { vps, sps, pps };
    const size_t lens[3]   = { vps_len, sps_len, pps_len };
    for (int i = 0; i < 3; i++) {
        dst[off++] = (uint8_t)(0x80u | types[i]); /* array_completeness=1 */
        rp_wr_be16(dst + off, 1u);
        off += 2u;
        rp_wr_be16(dst + off, (uint16_t)lens[i]);
        off += 2u;
        memcpy(dst + off, ptrs[i], lens[i]);
        off += lens[i];
    }

    *out_hvcc = dst;
    *out_len = off;
    return 0;
}

static int rp_is_param_set_nal(uint8_t b0, int is_hevc)
{
    if (is_hevc) {
        uint8_t nut = (uint8_t)((b0 >> 1) & 0x3Fu);
        return (nut == 32u || nut == 33u || nut == 34u) ? 1 : 0;
    }
    uint8_t nut = (uint8_t)(b0 & 0x1Fu);
    return (nut == 7u || nut == 8u) ? 1 : 0;
}

int dijun_rp_annexb_au_to_length_prefixed(const uint8_t *au, size_t len,
                                          int strip_param_sets,
                                          int is_hevc,
                                          uint8_t **out_buf, size_t *out_len)
{
    if (!au || len < 4u || !out_buf || !out_len) return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    /* Worst case each 3B start code expands to 4B length prefix */
    size_t cap = len + 64u;
    uint8_t *dst = (uint8_t *)malloc(cap);
    if (!dst) return -ENOMEM;
    size_t o = 0u;

    size_t pos = 0u;
    while (pos < len) {
        size_t sc_len = 0u;
        size_t cur = rp_find_start_code(au, len, pos, &sc_len);
        if (cur >= len || sc_len == 0u) break;
        size_t body = cur + sc_len;
        if (body >= len) break;
        size_t next_sc = 0u;
        size_t next = rp_find_start_code(au, len, body, &next_sc);
        size_t nlen = next - body;
        if (nlen > 0u) {
            if (!strip_param_sets || !rp_is_param_set_nal(au[body], is_hevc)) {
                if (o + 4u + nlen > cap) {
                    size_t nc = (cap * 2u) + nlen + 64u;
                    uint8_t *nb = (uint8_t *)realloc(dst, nc);
                    if (!nb) {
                        free(dst);
                        return -ENOMEM;
                    }
                    dst = nb;
                    cap = nc;
                }
                rp_wr_be32(dst + o, (uint32_t)nlen);
                o += 4u;
                memcpy(dst + o, au + body, nlen);
                o += nlen;
            }
        }
        pos = next;
    }

    if (o == 0u) {
        free(dst);
        return -ENOENT;
    }
    *out_buf = dst;
    *out_len = o;
    return 0;
}

int dijun_rp_strip_annexb_param_sets(const uint8_t *au, size_t len,
                                     int is_hevc,
                                     uint8_t **out_buf, size_t *out_len)
{
    if (!au || len < 4u || !out_buf || !out_len) return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    uint8_t *dst = (uint8_t *)malloc(len + 16u);
    if (!dst) return -ENOMEM;
    size_t o = 0u;
    size_t pos = 0u;
    while (pos < len) {
        size_t sc_len = 0u;
        size_t cur = rp_find_start_code(au, len, pos, &sc_len);
        if (cur >= len || sc_len == 0u) break;
        size_t body = cur + sc_len;
        if (body >= len) break;
        size_t next_sc = 0u;
        size_t next = rp_find_start_code(au, len, body, &next_sc);
        if (!rp_is_param_set_nal(au[body], is_hevc)) {
            size_t chunk = next - cur;
            memcpy(dst + o, au + cur, chunk);
            o += chunk;
        }
        pos = next;
    }
    if (o == 0u) {
        free(dst);
        return -ENOENT;
    }
    *out_buf = dst;
    *out_len = o;
    return 0;
}

int dijun_rp_annexb_au_has_param_sets(const uint8_t *au, size_t len, int is_hevc)
{
    if (!au || len < 4u) return 0;
    size_t pos = 0u;
    while (pos < len) {
        size_t sc_len = 0u;
        size_t cur = rp_find_start_code(au, len, pos, &sc_len);
        if (cur >= len || sc_len == 0u) break;
        size_t body = cur + sc_len;
        if (body >= len) break;
        if (rp_is_param_set_nal(au[body], is_hevc)) return 1;
        size_t next_sc = 0u;
        pos = rp_find_start_code(au, len, body, &next_sc);
    }
    return 0;
}

int dijun_rp_hvcc_sample_is_hevc_rasl(const uint8_t *sample, size_t len)
{
    if (!sample || len < 6u) return -EINVAL;
    size_t pos = 0u;
    while (pos + 4u <= len) {
        uint32_t nl = rp_rd_be32(sample + pos);
        pos += 4u;
        if (nl < 2u || pos + (size_t)nl > len) return -EINVAL;
        uint8_t nut = (uint8_t)((sample[pos] >> 1) & 0x3Fu);
        if (nut == 8u || nut == 9u) return 1;
        pos += (size_t)nl;
    }
    if (pos != len) return -EINVAL;
    return 0;
}

int dijun_rp_hvcc_sample_is_hevc_irap(const uint8_t *sample, size_t len)
{
    if (!sample || len < 6u) return -EINVAL;
    size_t pos = 0u;
    while (pos + 4u <= len) {
        uint32_t nl = rp_rd_be32(sample + pos);
        pos += 4u;
        if (nl < 2u || pos + (size_t)nl > len) return -EINVAL;
        uint8_t nut = (uint8_t)((sample[pos] >> 1) & 0x3Fu);
        if (nut >= 16u && nut <= 21u) return 1;
        pos += (size_t)nl;
    }
    if (pos != len) return -EINVAL;
    return 0;
}

int dijun_rp_load_hvcc_pack(const char *path, struct dijun_rp_hvcc_pack *out)
{
    if (!path || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));

    int rc = dijun_bench_read_entire_file(path, &out->raw_file, &out->raw_len);
    if (rc != 0) return rc;
    if (out->raw_len < 16u) {
        dijun_rp_free_hvcc_pack(out);
        return -EINVAL;
    }

    uint32_t magic = rp_rd_le32(out->raw_file + 0u);
    uint32_t ver   = rp_rd_le32(out->raw_file + 4u);
    uint32_t hlen  = rp_rd_le32(out->raw_file + 8u);
    uint32_t scnt  = rp_rd_le32(out->raw_file + 12u);
    if (magic != DIJUN_RP_HVCC_PACK_MAGIC || ver != DIJUN_RP_HVCC_PACK_VERSION ||
        hlen < 23u || scnt == 0u || scnt > 100000u || 16u + (size_t)hlen > out->raw_len) {
        dijun_rp_free_hvcc_pack(out);
        return -EINVAL;
    }

    out->hvcc_record = out->raw_file + 16u;
    out->hvcc_len = hlen;
    if (dijun_rp_validate_hvcc_record(out->hvcc_record, out->hvcc_len, &out->info) != 0) {
        dijun_rp_free_hvcc_pack(out);
        return -EINVAL;
    }

    out->samples = (struct dijun_rp_hvcc_sample *)calloc(scnt, sizeof(*out->samples));
    if (!out->samples) {
        dijun_rp_free_hvcc_pack(out);
        return -ENOMEM;
    }

    size_t pos = 16u + (size_t)hlen;
    for (uint32_t i = 0u; i < scnt; i++) {
        if (pos + 16u > out->raw_len) {
            dijun_rp_free_hvcc_pack(out);
            return -EINVAL;
        }
        int64_t pts_us = rp_rd_le64s(out->raw_file + pos);
        uint32_t flags = rp_rd_le32(out->raw_file + pos + 8u);
        uint32_t slen  = rp_rd_le32(out->raw_file + pos + 12u);
        pos += 16u;
        if (slen < 5u || pos + slen > out->raw_len) {
            dijun_rp_free_hvcc_pack(out);
            return -EINVAL;
        }
        /* Validate 4-byte BE length-prefixed NALU framing inside every sample */
        size_t np = 0u;
        const uint8_t *sp = out->raw_file + pos;
        while (np + 4u <= slen) {
            uint32_t nl = rp_rd_be32(sp + np);
            if (nl == 0u || np + 4u + nl > slen) {
                dijun_rp_free_hvcc_pack(out);
                return -EINVAL;
            }
            np += 4u + nl;
        }
        if (np != slen) {
            dijun_rp_free_hvcc_pack(out);
            return -EINVAL;
        }
        out->samples[i].pts_us = pts_us;
        out->samples[i].flags = flags;
        out->samples[i].offset = pos;
        out->samples[i].length = slen;
        pos += slen;
    }
    out->sample_count = scnt;
    return 0;
}

void dijun_rp_free_hvcc_pack(struct dijun_rp_hvcc_pack *pack)
{
    if (!pack) return;
    free(pack->samples);
    free(pack->raw_file);
    memset(pack, 0, sizeof(*pack));
}

/* ============================================================================
 * 3. Deterministic Corrupt Non-Keyframe Packet Injector
 * ============================================================================ */

int dijun_rp_make_corrupt_packet(const uint8_t *src, size_t src_len,
                                 uint8_t *dst, size_t dst_cap,
                                 size_t *out_len)
{
    if (!src || src_len < 8u || !dst || dst_cap < 8u || !out_len) return -EINVAL;
    /* Keep start code + NAL/slice header intact (~16B), truncate payload to ~38%,
     * and corrupt trailing payload bytes deterministically to simulate mpegts packet loss. */
    size_t trunc_len = (src_len * 38u) / 100u;
    if (trunc_len < 24u) trunc_len = (src_len < 24u) ? src_len : 24u;
    if (trunc_len > dst_cap) trunc_len = dst_cap;
    if (trunc_len > src_len) trunc_len = src_len;

    memcpy(dst, src, trunc_len);
    size_t hdr_keep = 16u;
    if (hdr_keep >= trunc_len) hdr_keep = trunc_len / 2u;
    for (size_t i = hdr_keep; i < trunc_len; i++) {
        dst[i] ^= (uint8_t)(0xA5u ^ ((i * 37u) & 0xFFu));
    }
    *out_len = trunc_len;
    return 0;
}

/* ============================================================================
 * 4. Incremental vpu_bridge_diag.log ext_buf_miss Scanner
 * ============================================================================ */

static int rp_parse_u32_kv(const char *line, const char *key, uint32_t *out)
{
    const char *p = strstr(line, key);
    if (!p) return 0;
    p += strlen(key);
    if (*p < '0' || *p > '9') return 0;
    char *endp = NULL;
    unsigned long v = strtoul(p, &endp, 10);
    if (endp == p) return 0;
    *out = (uint32_t)v;
    return 1;
}

void dijun_rp_parse_ext_buf_miss_text(const char *text,
                                      struct dijun_rp_ext_buf_miss_stats *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!text) return;
    out->readable = 1;

    struct {
        uint32_t sid;
        uint32_t max_cnt;
    } sids[64];
    uint32_t sid_n = 0u;
    uint32_t untagged = 0u;

    const char *p = text;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t l_len = eol ? (size_t)(eol - p) : strlen(p);
        char line[512];
        size_t cp = (l_len < sizeof(line) - 1u) ? l_len : (sizeof(line) - 1u);
        memcpy(line, p, cp);
        line[cp] = '\0';

        if (strstr(line, "ext_buf_miss") != NULL) {
            out->miss_lines++;
            uint32_t sid = 0u, cnt = 0u;
            int has_sid = rp_parse_u32_kv(line, "sid=", &sid);
            int has_cnt = rp_parse_u32_kv(line, "cnt=", &cnt);
            if (has_sid && has_cnt && cnt > 0u) {
                int found = 0;
                for (uint32_t i = 0u; i < sid_n; i++) {
                    if (sids[i].sid == sid) {
                        if (cnt > sids[i].max_cnt) sids[i].max_cnt = cnt;
                        found = 1;
                        break;
                    }
                }
                if (!found && sid_n < 64u) {
                    sids[sid_n].sid = sid;
                    sids[sid_n].max_cnt = cnt;
                    sid_n++;
                }
            } else {
                untagged++;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }

    uint32_t total = untagged;
    for (uint32_t i = 0u; i < sid_n; i++) {
        total += sids[i].max_cnt;
    }
    out->distinct_sids = sid_n;
    out->miss_count = total;
}

static char *rp_read_file_tail(const char *path, uint64_t offset, uint64_t max_bytes)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) {
        close(fd);
        return NULL;
    }
    uint64_t fsz = (uint64_t)st.st_size;
    if (offset >= fsz) {
        close(fd);
        char *empty = (char *)calloc(1u, 1u);
        return empty;
    }
    uint64_t rem = fsz - offset;
    if (max_bytes > 0ULL && rem > max_bytes) rem = max_bytes;
    if (lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        close(fd);
        return NULL;
    }
    char *buf = (char *)malloc((size_t)rem + 1u);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t got = 0u;
    while (got < (size_t)rem) {
        ssize_t n = read(fd, buf + got, (size_t)rem - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    buf[got] = '\0';
    close(fd);
    return buf;
}

void dijun_rp_diag_cursor_begin(const char *preferred_path,
                                const char *fallback_path,
                                struct dijun_rp_diag_cursor *cur)
{
    if (!cur) return;
    memset(cur, 0, sizeof(*cur));

    const char *cands[3] = {
        preferred_path,
        DIJUN_RP_DEFAULT_DIAG_HOST,
        fallback_path
    };
    for (int i = 0; i < 3; i++) {
        if (!cands[i] || !cands[i][0]) continue;
        struct stat st;
        if (stat(cands[i], &st) == 0 && S_ISREG(st.st_mode)) {
            snprintf(cur->path, sizeof(cur->path), "%s", cands[i]);
            cur->start_ino = (uint64_t)st.st_ino;
            cur->start_size = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
            cur->valid = 1;
            return;
        }
    }
    /* Remember preferred path even if file does not exist yet (created mid-session) */
    const char *defp = (preferred_path && preferred_path[0]) ? preferred_path : DIJUN_RP_DEFAULT_DIAG_HOST;
    snprintf(cur->path, sizeof(cur->path), "%s", defp);
    cur->valid = 0;
}

static char *rp_diag_read_incremental(const struct dijun_rp_diag_cursor *cur, int *out_rotated)
{
    if (out_rotated) *out_rotated = 0;
    if (!cur || !cur->path[0]) return NULL;

    struct stat st;
    if (stat(cur->path, &st) != 0 || !S_ISREG(st.st_mode)) return NULL;

    uint64_t cur_ino = (uint64_t)st.st_ino;
    uint64_t cur_sz  = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;

    char *prev_part = NULL;
    char *curr_part = NULL;
    int rotated = 0;

    if (cur->valid && cur_ino == cur->start_ino && cur_sz >= cur->start_size) {
        curr_part = rp_read_file_tail(cur->path, cur->start_size, 4u * 1024u * 1024u);
    } else {
        rotated = cur->valid ? 1 : 0;
        if (cur->valid) {
            char prev_path[280];
            snprintf(prev_path, sizeof(prev_path), "%s.prev", cur->path);
            struct stat pst;
            if (stat(prev_path, &pst) == 0 && (uint64_t)pst.st_ino == cur->start_ino &&
                pst.st_size > (off_t)cur->start_size) {
                prev_part = rp_read_file_tail(prev_path, cur->start_size, 2u * 1024u * 1024u);
            }
        }
        curr_part = rp_read_file_tail(cur->path, 0ULL, 4u * 1024u * 1024u);
    }

    size_t l1 = prev_part ? strlen(prev_part) : 0u;
    size_t l2 = curr_part ? strlen(curr_part) : 0u;
    char *combined = NULL;
    if (prev_part || curr_part) {
        combined = (char *)malloc(l1 + l2 + 2u);
        if (combined) {
            if (l1 > 0u) memcpy(combined, prev_part, l1);
            if (l2 > 0u) memcpy(combined + l1, curr_part, l2);
            combined[l1 + l2] = '\0';
        }
    }
    free(prev_part);
    free(curr_part);
    if (out_rotated) *out_rotated = rotated;
    return combined;
}

void dijun_rp_diag_cursor_finish(const struct dijun_rp_diag_cursor *cur,
                                 double elapsed_sec,
                                 struct dijun_rp_ext_buf_miss_stats *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    int rotated = 0;
    char *combined = rp_diag_read_incremental(cur, &rotated);
    if (!combined) return;
    dijun_rp_parse_ext_buf_miss_text(combined, out);
    out->rotated = rotated;
    if (elapsed_sec > 0.0) {
        out->miss_per_sec = (double)out->miss_count / elapsed_sec;
    }
    free(combined);
}

/* ============================================================================
 * 5. YUV (NV12 / P010) Bottom 15% Green-Band All-Zero Pixel Scanner
 * ============================================================================ */

int dijun_rp_scan_yuv_bottom15(const uint8_t *yuv, size_t yuv_len,
                               uint32_t w, uint32_t h,
                               uint32_t stride_bytes, uint32_t slice_height,
                               enum dijun_bench_pixfmt fmt,
                               struct dijun_rp_bottom15_scan *out)
{
    if (!yuv || !out || w < 2u || h < 4u) return -EINVAL;
    memset(out, 0, sizeof(*out));

    uint32_t bpp = (fmt == DIJUN_BENCH_FMT_P010) ? 2u : 1u;
    if (stride_bytes < w * bpp) stride_bytes = w * bpp;
    if (slice_height < h) slice_height = h;

    uint32_t start_row = (h * 85u) / 100u;
    if (start_row >= h) start_row = h - 1u;

    size_t y_req = (size_t)(h - 1u) * stride_bytes + (size_t)w * bpp;
    size_t uv_off = (size_t)stride_bytes * slice_height;
    size_t uv_req = uv_off + (size_t)((h - 1u) / 2u) * stride_bytes + (size_t)((w + 1u) & ~1u) * bpp;
    if (yuv_len < y_req || yuv_len < uv_req) return -EINVAL;

    uint64_t total_px = 0ULL;
    uint64_t zero_px = 0ULL;
    double sum_y = 0.0;

    if (fmt == DIJUN_BENCH_FMT_NV12) {
        const uint8_t *uv_base = yuv + uv_off;
        for (uint32_t y = start_row; y < h; y++) {
            const uint8_t *y_row = yuv + (size_t)y * stride_bytes;
            const uint8_t *uv_row = uv_base + (size_t)(y / 2u) * stride_bytes;
            for (uint32_t x = 0u; x < w; x++) {
                uint32_t uvx = x & ~1u;
                uint32_t yv = y_row[x];
                uint32_t u  = uv_row[uvx];
                uint32_t v  = uv_row[uvx + 1u];
                sum_y += (double)yv;
                if (yv <= 8u && u <= 8u && v <= 8u) zero_px++;
                total_px++;
            }
        }
    } else {
        uint32_t su16 = stride_bytes / 2u;
        const uint16_t *y16_base = (const uint16_t *)(const void *)yuv;
        const uint16_t *uv16_base = (const uint16_t *)(const void *)(yuv + uv_off);
        for (uint32_t y = start_row; y < h; y++) {
            const uint16_t *y_row = y16_base + (size_t)y * su16;
            const uint16_t *uv_row = uv16_base + (size_t)(y / 2u) * su16;
            for (uint32_t x = 0u; x < w; x++) {
                uint32_t uvx = x & ~1u;
                uint32_t yv = (y_row[x] >> 6) & 0x3FFu;
                uint32_t u  = (uv_row[uvx] >> 6) & 0x3FFu;
                uint32_t v  = (uv_row[uvx + 1u] >> 6) & 0x3FFu;
                sum_y += (double)yv;
                if (yv <= 32u && u <= 32u && v <= 32u) zero_px++;
                total_px++;
            }
        }
    }

    out->start_row = start_row;
    out->end_row_excl = h;
    out->total_pixels = total_px;
    out->zero_pixels = zero_px;
    out->zero_pct = (total_px > 0ULL) ? (100.0 * (double)zero_px / (double)total_px) : 0.0;
    out->mean_y = (total_px > 0ULL) ? (sum_y / (double)total_px) : 0.0;
    out->valid = 1;
    return 0;
}

/* ============================================================================
 * 6. GLES RGBA8888 Top/Mid/Bottom 15% Visual & Histogram Correlation Analyzer
 * ============================================================================ */

int dijun_rp_parse_visual_refs_text(const char *text,
                                    struct dijun_rp_visual_ref *out_arr,
                                    size_t max_items,
                                    size_t *out_count)
{
    if (!text || !out_arr || max_items == 0u || !out_count) return -EINVAL;
    *out_count = 0u;

    const char *p = text;
    while (*p != '\0' && *out_count < max_items) {
        const char *eol = strchr(p, '\n');
        size_t l_len = eol ? (size_t)(eol - p) : strlen(p);
        while (l_len > 0u && (p[l_len - 1u] == '\r' || p[l_len - 1u] == ' ' || p[l_len - 1u] == '\t')) {
            l_len--;
        }
        const char *s = p;
        while (l_len > 0u && (*s == ' ' || *s == '\t')) {
            s++;
            l_len--;
        }
        if (l_len > 0u && *s != '#') {
            char line[1024];
            size_t cp = (l_len < sizeof(line) - 1u) ? l_len : (sizeof(line) - 1u);
            memcpy(line, s, cp);
            line[cp] = '\0';

            struct dijun_rp_visual_ref vr;
            memset(&vr, 0, sizeof(vr));
            char *savep = NULL;
            char *tok = strtok_r(line, " \t", &savep);
            int ok = 1;
            if (!tok) ok = 0;
            if (ok) snprintf(vr.stream_id, sizeof(vr.stream_id), "%s", tok);
            if (ok && (tok = strtok_r(NULL, " \t", &savep)) != NULL) vr.ref_mid_luma_mean = strtod(tok, NULL);
            else ok = 0;
            if (ok && (tok = strtok_r(NULL, " \t", &savep)) != NULL) vr.ref_bot15_green_pct = strtod(tok, NULL);
            else ok = 0;
            if (ok && (tok = strtok_r(NULL, " \t", &savep)) != NULL) vr.ref_bot15_black_pct = strtod(tok, NULL);
            else ok = 0;
            for (uint32_t b = 0u; ok && b < DIJUN_RP_HIST_BINS; b++) {
                tok = strtok_r(NULL, " \t", &savep);
                if (!tok) { ok = 0; break; }
                vr.hist24[b] = strtod(tok, NULL);
            }
            if (ok) {
                out_arr[*out_count] = vr;
                (*out_count)++;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return (*out_count > 0u) ? 0 : -ENOENT;
}

int dijun_rp_load_visual_refs_file(const char *path,
                                   struct dijun_rp_visual_ref *out_arr,
                                   size_t max_items,
                                   size_t *out_count)
{
    if (!path || !out_arr || !out_count) return -EINVAL;
    uint8_t *buf = NULL;
    size_t len = 0u;
    int rc = dijun_bench_read_entire_file(path, &buf, &len);
    if (rc != 0) return rc;
    char *txt = (char *)malloc(len + 1u);
    if (!txt) {
        free(buf);
        return -ENOMEM;
    }
    if (len > 0u) memcpy(txt, buf, len);
    txt[len] = '\0';
    free(buf);
    int prc = dijun_rp_parse_visual_refs_text(txt, out_arr, max_items, out_count);
    free(txt);
    return prc;
}

double dijun_rp_pearson_corr(const double *a, const double *b, size_t n)
{
    if (!a || !b || n < 2u) return 0.0;
    double ma = 0.0, mb = 0.0;
    for (size_t i = 0u; i < n; i++) {
        ma += a[i];
        mb += b[i];
    }
    ma /= (double)n;
    mb /= (double)n;
    double num = 0.0, da2 = 0.0, db2 = 0.0;
    for (size_t i = 0u; i < n; i++) {
        double da = a[i] - ma;
        double db = b[i] - mb;
        num += da * db;
        da2 += da * da;
        db2 += db * db;
    }
    double denom = sqrt(da2 * db2);
    if (denom <= 1e-12) return 0.0;
    double r = num / denom;
    if (r > 1.0) r = 1.0;
    if (r < -1.0) r = -1.0;
    return r;
}

int dijun_rp_analyze_rgba_frame(const uint8_t *rgba,
                                uint32_t w, uint32_t h,
                                uint32_t stride_bytes,
                                int bottom_up,
                                const double *ref_hist24,
                                struct dijun_rp_rgba_metrics *out)
{
    if (!rgba || !out || w < 4u || h < 8u) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (stride_bytes < w * 4u) stride_bytes = w * 4u;

    uint32_t y_top_end = (h * 15u) / 100u;
    if (y_top_end == 0u) y_top_end = 1u;
    uint32_t y_mid_beg = (h * 425u) / 1000u;
    uint32_t y_mid_end = (h * 575u) / 1000u;
    if (y_mid_end <= y_mid_beg) y_mid_end = y_mid_beg + 1u;
    uint32_t y_bot_beg = (h * 85u) / 100u;
    if (y_bot_beg >= h) y_bot_beg = h - 1u;

    uint64_t top_n = 0ULL, top_g = 0ULL, top_blk = 0ULL;
    uint64_t mid_n = 0ULL, mid_g = 0ULL, mid_blk = 0ULL;
    uint64_t bot_n = 0ULL, bot_g = 0ULL, bot_blk = 0ULL;
    double mid_luma_sum = 0.0;
    uint64_t total_px = 0ULL;

    for (uint32_t y_vis = 0u; y_vis < h; y_vis++) {
        uint32_t src_row = bottom_up ? (h - 1u - y_vis) : y_vis;
        const uint8_t *row = rgba + (size_t)src_row * stride_bytes;
        int in_top = (y_vis < y_top_end) ? 1 : 0;
        int in_mid = (y_vis >= y_mid_beg && y_vis < y_mid_end) ? 1 : 0;
        int in_bot = (y_vis >= y_bot_beg) ? 1 : 0;

        for (uint32_t x = 0u; x < w; x++) {
            uint8_t r = row[x * 4u + 0u];
            uint8_t g = row[x * 4u + 1u];
            uint8_t b = row[x * 4u + 2u];
            out->hist24[r >> 5] += 1.0;
            out->hist24[8u + (g >> 5)] += 1.0;
            out->hist24[16u + (b >> 5)] += 1.0;
            total_px++;

            int is_grn = (g > 100u && r < 25u && b < 25u) ? 1 : 0;
            int is_blk = (r < 8u && g < 8u && b < 8u) ? 1 : 0;

            if (in_top) {
                top_n++;
                if (is_grn) top_g++;
                if (is_blk) top_blk++;
            } else if (in_mid) {
                mid_n++;
                if (is_grn) mid_g++;
                if (is_blk) mid_blk++;
                mid_luma_sum += 0.2126 * (double)r + 0.7152 * (double)g + 0.0722 * (double)b;
            } else if (in_bot) {
                bot_n++;
                if (is_grn) bot_g++;
                if (is_blk) bot_blk++;
            }
        }
    }

    if (total_px > 0ULL) {
        for (uint32_t i = 0u; i < DIJUN_RP_HIST_BINS; i++) {
            out->hist24[i] /= (double)total_px;
        }
    }
    out->top15_green_pct = top_n ? (100.0 * (double)top_g / (double)top_n) : 0.0;
    out->mid15_green_pct = mid_n ? (100.0 * (double)mid_g / (double)mid_n) : 0.0;
    out->bot15_green_pct = bot_n ? (100.0 * (double)bot_g / (double)bot_n) : 0.0;
    out->top15_black_pct = top_n ? (100.0 * (double)top_blk / (double)top_n) : 0.0;
    out->mid15_black_pct = mid_n ? (100.0 * (double)mid_blk / (double)mid_n) : 0.0;
    out->bot15_black_pct = bot_n ? (100.0 * (double)bot_blk / (double)bot_n) : 0.0;
    out->mid_luma_mean = mid_n ? (mid_luma_sum / (double)mid_n) : 0.0;
    out->color_corr = ref_hist24 ? dijun_rp_pearson_corr(out->hist24, ref_hist24, DIJUN_RP_HIST_BINS) : 0.0;
    out->valid = 1;
    return 0;
}

/* ============================================================================
 * 7. rp5 --strict-hw VPU Hardware IRQ Gate Evaluators
 * ============================================================================ */

static void rp_core_append_reason(char *buf, size_t cap, const char *msg)
{
    if (!buf || cap == 0u || !msg || !msg[0]) return;
    if (strstr(buf, msg) != NULL) return;
    size_t cur = strlen(buf);
    if (cur > 0u) {
        if (cur + 2u < cap) {
            snprintf(buf + cur, cap - cur, "; %s", msg);
        }
    } else {
        snprintf(buf, cap, "%s", msg);
    }
}

int dijun_rp_eval_strict_hw_vpu_irq(int strict_hw,
                                    uint64_t vpu_irq_delta,
                                    char *fail_reason,
                                    size_t fail_reason_cap)
{
    if (!strict_hw) return 1;
    if (vpu_irq_delta == 0ULL) {
        rp_core_append_reason(fail_reason, fail_reason_cap, "strict_hw_no_vpu_irq");
        return 0;
    }
    return 1;
}

int dijun_rp_eval_rp5_case_strict_hw(int strict_hw,
                                     const uint64_t *sub_irq_deltas,
                                     const int *sub_passed,
                                     uint32_t sub_count,
                                     uint64_t case_vpu_irq_delta,
                                     char *case_fail_reason,
                                     size_t case_fail_reason_cap)
{
    int ok = 1;
    for (uint32_t i = 0u; i < sub_count; i++) {
        if (sub_passed && !sub_passed[i]) {
            ok = 0;
        }
        if (strict_hw && sub_irq_deltas && sub_irq_deltas[i] == 0ULL) {
            rp_core_append_reason(case_fail_reason, case_fail_reason_cap, "strict_hw_no_vpu_irq");
            ok = 0;
        }
    }
    if (!dijun_rp_eval_strict_hw_vpu_irq(strict_hw, case_vpu_irq_delta,
                                         case_fail_reason, case_fail_reason_cap)) {
        ok = 0;
    }
    return ok;
}

/* ============================================================================
 * 8. R3.6 Seek / Flush Diag Scanner, PTS Jump Checker & Gate Evaluators
 * ============================================================================ */

static int64_t rp_abs_i64(int64_t v)
{
    if (v == INT64_MIN) return INT64_MAX;
    return (v < 0) ? -v : v;
}

static int rp_is_ascii_alnum_or_us(char c)
{
    if (c >= '0' && c <= '9') return 1;
    if (c >= 'a' && c <= 'z') return 1;
    if (c >= 'A' && c <= 'Z') return 1;
    return (c == '_') ? 1 : 0;
}

static int rp_is_signed_err_delim_before(char c)
{
    return (c == '=' || c == ' ' || c == '\t' || c == '(' ||
            c == '[' || c == ':' || c == ',' || c == ';') ? 1 : 0;
}

static int rp_line_has_signed_err_token(const char *line, const char *tok)
{
    if (!line || !tok || !tok[0]) return 0;
    size_t tlen = strlen(tok);
    const char *p = line;
    while ((p = strstr(p, tok)) != NULL) {
        int pre_ok = (p == line) ? 1 : rp_is_signed_err_delim_before(p[-1]);
        char nxt = p[tlen];
        int post_ok = (nxt == '\0' || !rp_is_ascii_alnum_or_us(nxt)) ? 1 : 0;
        if (pre_ok && post_ok) return 1;
        p += tlen;
    }
    return 0;
}

static char rp_ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static int rp_line_has_hex_code_ci(const char *line, const char *hex_lower)
{
    if (!line || !hex_lower || !hex_lower[0]) return 0;
    size_t hlen = strlen(hex_lower);
    size_t llen = strlen(line);
    if (llen < hlen) return 0;
    for (size_t i = 0u; i + hlen <= llen; i++) {
        int match = 1;
        for (size_t j = 0u; j < hlen; j++) {
            if (rp_ascii_lower(line[i + j]) != hex_lower[j]) {
                match = 0;
                break;
            }
        }
        if (match) {
            int pre_ok = (i == 0u) ? 1 : !rp_is_ascii_alnum_or_us(line[i - 1u]);
            char nxt = line[i + hlen];
            int post_ok = (nxt == '\0' || !rp_is_ascii_alnum_or_us(nxt)) ? 1 : 0;
            if (pre_ok && post_ok) return 1;
        }
    }
    return 0;
}

void dijun_rp_parse_seek_diag_text(const char *text,
                                   struct dijun_rp_seek_diag_audit *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->hdrs_rdy_avail_last = -1;
    if (!text) return;
    out->readable = 1;

    const char *p = text;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t l_len = eol ? (size_t)(eol - p) : strlen(p);
        char line[512];
        size_t cp = (l_len < sizeof(line) - 1u) ? l_len : (sizeof(line) - 1u);
        memcpy(line, p, cp);
        line[cp] = '\0';

        if (cp > 0u) {
            out->lines_scanned++;
            if (rp_line_has_signed_err_token(line, "-256")) {
                out->err_minus256_cnt++;
            }
            if (rp_line_has_signed_err_token(line, "-27")) {
                out->err_minus27_cnt++;
            }
            if (rp_line_has_hex_code_ci(line, "0x80001000")) {
                out->err_80001000_cnt++;
            }
            if (rp_line_has_hex_code_ci(line, "0x80001009")) {
                out->err_80001009_cnt++;
            }
            if (strstr(line, "vcdec_add_buffer failed") != NULL) {
                out->err_add_buf_fail_cnt++;
            }
            if (strstr(line, "hdrs_rdy") != NULL) {
                uint32_t avail = 0u;
                if (rp_parse_u32_kv(line, "avail=", &avail)) {
                    if (out->hdrs_rdy_count == 0u || avail < out->hdrs_rdy_avail_min) {
                        out->hdrs_rdy_avail_min = avail;
                    }
                    if (out->hdrs_rdy_count < DIJUN_RP_MAX_HDRS_RDY_OBS) {
                        out->hdrs_rdy_avail_obs[out->hdrs_rdy_count] = avail;
                    }
                    out->hdrs_rdy_avail_last = (int32_t)avail;
                    out->hdrs_rdy_count++;
                }
            }
        }
        if (!eol) break;
        p = eol + 1;
    }

    out->fatal_error_total = out->err_minus256_cnt +
                             out->err_minus27_cnt +
                             out->err_80001000_cnt +
                             out->err_80001009_cnt +
                             out->err_add_buf_fail_cnt;
}

void dijun_rp_diag_cursor_finish_seek(const struct dijun_rp_diag_cursor *cur,
                                      struct dijun_rp_seek_diag_audit *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->hdrs_rdy_avail_last = -1;
    int rotated = 0;
    char *combined = rp_diag_read_incremental(cur, &rotated);
    if (!combined) return;
    dijun_rp_parse_seek_diag_text(combined, out);
    out->rotated = rotated;
    free(combined);
}

void dijun_rp_seek_pts_init(struct dijun_rp_seek_pts_check *chk,
                            int64_t expected_first_pts_us,
                            int64_t max_err_tol_us,
                            const int64_t *expected_pts_us,
                            size_t expected_count)
{
    if (!chk) return;
    memset(chk, 0, sizeof(*chk));
    chk->expected_first_pts_us = expected_first_pts_us;
    chk->max_err_tol_us = (max_err_tol_us >= 0) ? max_err_tol_us : 0;
    chk->expected_pts_us = expected_pts_us;
    chk->expected_count = expected_count;
}

void dijun_rp_seek_pts_record(struct dijun_rp_seek_pts_check *chk,
                              int64_t out_pts_us)
{
    if (!chk) return;
    if (!chk->has_first) {
        chk->has_first = 1;
        chk->actual_first_pts_us = out_pts_us;
        chk->first_jump_err_us = rp_abs_i64(out_pts_us - chk->expected_first_pts_us);
        chk->first_jump_ok = (chk->first_jump_err_us <= chk->max_err_tol_us) ? 1 : 0;
    }
    if (chk->has_prev) {
        if (out_pts_us <= chk->prev_pts_us) {
            chk->monotonic_violations++;
        }
    }
    chk->prev_pts_us = out_pts_us;
    chk->has_prev = 1;
    chk->samples++;

    if (chk->expected_pts_us && chk->expected_count > 0u) {
        int64_t best_err = -1;
        for (size_t i = 0u; i < chk->expected_count; i++) {
            int64_t diff = rp_abs_i64(out_pts_us - chk->expected_pts_us[i]);
            if (best_err < 0 || diff < best_err) {
                best_err = diff;
                if (best_err == 0) break;
            }
        }
        if (best_err > chk->max_abs_err_us) {
            chk->max_abs_err_us = best_err;
        }
    }
}

int dijun_rp_seek_pts_passed(const struct dijun_rp_seek_pts_check *chk,
                             uint32_t min_samples)
{
    if (!chk) return 0;
    if (chk->samples < min_samples || !chk->has_first || !chk->first_jump_ok) return 0;
    if (chk->monotonic_violations > 0u) return 0;
    if (chk->max_abs_err_us > chk->max_err_tol_us) return 0;
    return 1;
}

int dijun_rp_eval_seek_round(const struct dijun_rp_seek_round_metrics *m,
                             const struct dijun_rp_seek_gate_cfg *cfg,
                             char *fail_reason,
                             size_t fail_reason_cap)
{
    if (!m || !cfg) return 0;
    int ok = 1;
    char tmp[128];

    if (m->held_fifo_before < cfg->min_held_fifo_before) {
        snprintf(tmp, sizeof(tmp), "held_fifo=%u<%u", m->held_fifo_before, cfg->min_held_fifo_before);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (cfg->require_pinned_surf && (m->pinned_surf_before == 0u || !m->pinned_replaced)) {
        snprintf(tmp, sizeof(tmp), "pinned_surf_bad(pre=%u,repl=%d)", m->pinned_surf_before, m->pinned_replaced);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (m->first_frame_ms <= 0.0 || m->first_frame_ms >= cfg->max_first_frame_ms) {
        snprintf(tmp, sizeof(tmp), "seek_first_frame=%.1fms>=%.1fms",
                 m->first_frame_ms, cfg->max_first_frame_ms);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (m->rendered_frames < cfg->min_rendered_frames || m->acquired_frames < cfg->min_rendered_frames) {
        snprintf(tmp, sizeof(tmp), "seek_frames_low(rend=%u,acq=%u<%u)",
                 m->rendered_frames, m->acquired_frames, cfg->min_rendered_frames);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (rp_abs_i64(m->first_pts_err_us) > cfg->max_pts_err_us) {
        snprintf(tmp, sizeof(tmp), "seek_pts_jump_err=%lldus(exp=%lld,got=%lld)",
                 (long long)m->first_pts_err_us,
                 (long long)m->expected_first_pts_us,
                 (long long)m->actual_first_pts_us);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (m->pts_monotonic_violations > 0u ||
        (m->pts_max_err_ms * 1000.0) > (double)cfg->max_pts_err_us + 0.5) {
        snprintf(tmp, sizeof(tmp), "seek_pts_bad(viol=%u,max_err=%.3fms)",
                 m->pts_monotonic_violations, m->pts_max_err_ms);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (m->psnr_samples < cfg->min_psnr_samples || m->min_psnr_db < cfg->min_psnr_db) {
        snprintf(tmp, sizeof(tmp), "seek_psnr=%.2fdB<%.1fdB(n=%u)",
                 m->min_psnr_db, cfg->min_psnr_db, m->psnr_samples);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (m->bottom15_frames_checked == 0u || m->bottom15_zero_pixels_max > 0ULL ||
        m->max_bottom15_zero_pct > 0.0) {
        snprintf(tmp, sizeof(tmp), "seek_bot15_nonzero(pct=%.4f%%,px=%llu,chk=%u)",
                 m->max_bottom15_zero_pct,
                 (unsigned long long)m->bottom15_zero_pixels_max,
                 m->bottom15_frames_checked);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (m->diag_fatal_errors > 0u) {
        snprintf(tmp, sizeof(tmp), "seek_diag_fatal_errs=%u", m->diag_fatal_errors);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (cfg->require_eos && !m->reached_eos) {
        rp_core_append_reason(fail_reason, fail_reason_cap, "seek_eos_not_reached");
        ok = 0;
    }
    return ok;
}

int dijun_rp_eval_seek_case_gate(int strict_hw,
                                 uint32_t async_err_count,
                                 uint64_t vpu_irq_delta,
                                 int fd_delta,
                                 const struct dijun_rp_seek_diag_audit *diag,
                                 const struct dijun_rp_seek_round_metrics *rounds,
                                 uint32_t round_count,
                                 char *fail_reason,
                                 size_t fail_reason_cap)
{
    int ok = 1;
    char tmp[128];

    if (async_err_count > 0u) {
        snprintf(tmp, sizeof(tmp), "async_err=%u", async_err_count);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (!dijun_rp_eval_strict_hw_vpu_irq(strict_hw, vpu_irq_delta, fail_reason, fail_reason_cap)) {
        ok = 0;
    }
    if (fd_delta != 0) {
        snprintf(tmp, sizeof(tmp), "fd_leak(%d)", fd_delta);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (diag && diag->readable && diag->fatal_error_total > 0u) {
        snprintf(tmp, sizeof(tmp),
                 "diag_fatal_errs=%u(-256:%u,-27:%u,1000:%u,1009:%u,addbuf:%u)",
                 diag->fatal_error_total,
                 diag->err_minus256_cnt, diag->err_minus27_cnt,
                 diag->err_80001000_cnt, diag->err_80001009_cnt,
                 diag->err_add_buf_fail_cnt);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (round_count == 0u || !rounds) {
        rp_core_append_reason(fail_reason, fail_reason_cap, "no_seek_rounds_executed");
        ok = 0;
    } else {
        for (uint32_t i = 0u; i < round_count; i++) {
            if (!rounds[i].passed) {
                snprintf(tmp, sizeof(tmp), "%s_failed",
                         rounds[i].round_id[0] ? rounds[i].round_id : "seek_round");
                rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
                ok = 0;
            }
        }
    }
    return ok;
}

/* ============================================================================
 * 9. R3.7 Non-128 Aligned Stride (1440x810 AiMax + 1080x1920 Portrait)
 *    Deterministic Pattern Generator, Mali-G925 RGBA Shear/Pearson Detector,
 *    CPU NV12 Y+UV Stride Edge Drift Detector & Hard Gate Evaluator
 * ============================================================================ */

static const uint8_t k_rp8_palette[9][3] = {
    { 228u, 224u, 216u }, /* 0: warm white (high Y) */
    {  42u,  66u, 216u }, /* 1: royal blue (low Y) */
    { 232u, 206u,  44u }, /* 2: gold yellow (high Y) */
    { 186u,  40u,  58u }, /* 3: crimson red (low Y) */
    {  56u, 216u, 228u }, /* 4: sky cyan (high Y) */
    { 118u,  44u, 184u }, /* 5: purple indigo (low Y) */
    { 234u, 134u, 176u }, /* 6: coral pink (high Y) */
    {  32u, 118u, 124u }, /* 7: teal slate (low Y) */
    { 236u, 174u,  78u }, /* 8: amber cream (high Y) */
};

static const uint8_t k_rp8_bot_palette[9][3] = {
    { 216u,  52u,  68u }, /* 0: warm crimson */
    {  46u,  86u, 224u }, /* 1: royal blue */
    { 236u, 198u,  52u }, /* 2: gold */
    { 196u,  62u, 196u }, /* 3: magenta */
    {  54u, 172u, 224u }, /* 4: sky blue */
    { 232u, 124u,  48u }, /* 5: warm orange */
    { 232u, 228u, 218u }, /* 6: ivory */
    { 128u,  64u, 204u }, /* 7: violet */
    { 224u,  96u, 148u }, /* 8: rose */
};

void dijun_rp8_eval_pattern_rgb(uint32_t w, uint32_t h, uint32_t frame_idx,
                                uint32_t x, uint32_t y, uint8_t out_rgb[3])
{
    if (!out_rgb) return;
    uint32_t stripe_w = (w >= 1400u) ? 160u : 128u;
    uint32_t max_stripes = (w >= 1400u) ? 9u : 8u;
    uint32_t bot_y0 = (h * 85u) / 100u;
    uint32_t bot_mid = bot_y0 + (h - bot_y0) / 2u;
    uint32_t chk_y0 = (h <= 900u) ? 240u : 672u;
    uint32_t chk_y1 = (h <= 900u) ? 336u : 832u;
    uint32_t tick1_y0 = 32u, tick1_y1 = 64u;
    uint32_t tick2_y0 = (h <= 900u) ? 624u : 1520u;
    uint32_t tick2_y1 = (h <= 900u) ? 656u : 1568u;

    uint32_t si = x / stripe_w;
    if (si >= max_stripes) si = max_stripes - 1u;

    if (y >= bot_y0) {
        uint32_t sub_row = (y < bot_mid) ? 0u : 1u;
        uint32_t bi = (si + sub_row * 3u) % 9u;
        out_rgb[0] = k_rp8_bot_palette[bi][0];
        out_rgb[1] = k_rp8_bot_palette[bi][1];
        out_rgb[2] = k_rp8_bot_palette[bi][2];
        return;
    }

    uint8_t r = k_rp8_palette[si][0];
    uint8_t g = k_rp8_palette[si][1];
    uint8_t b = k_rp8_palette[si][2];
    uint32_t lx = x - si * stripe_w;
    int near_edge = (lx < 20u || (si + 1u < max_stripes && lx >= stripe_w - 20u)) ? 1 : 0;

    if (y >= 8u && y < 24u && x >= 24u && x < 88u) {
        uint32_t bit = (x - 24u) / 16u;
        if (((frame_idx + 1u) >> bit) & 1u) {
            r = 240u; g = 200u; b = 48u;
        } else {
            r = 48u; g = 64u; b = 180u;
        }
    } else if (y >= chk_y0 && y < chk_y1 && !near_edge) {
        uint32_t cell = ((x / 16u) + (y / 16u)) & 1u;
        if (si & 1u) {
            if (cell == 0u) { r = 232u; g = 232u; b = 232u; }
            else            { r =  36u; g =  36u; b =  44u; }
        } else {
            if (cell == 0u) { r = 224u; g =  72u; b = 168u; }
            else            { r =  48u; g = 176u; b = 224u; }
        }
    } else if (((y >= tick1_y0 && y < tick1_y1) || (y >= tick2_y0 && y < tick2_y1)) && !near_edge) {
        if ((x % 32u) < 4u) {
            if (si & 1u) { r = 240u; g = 240u; b = 240u; }
            else         { r =  32u; g =  32u; b =  40u; }
        }
    }

    out_rgb[0] = r;
    out_rgb[1] = g;
    out_rgb[2] = b;
}

void dijun_rp8_get_layout(uint32_t w, uint32_t h,
                          uint32_t *out_stripe_w,
                          uint32_t *out_edge_xs, uint32_t *out_edge_cnt,
                          uint32_t *out_check_rows, uint32_t *out_row_cnt)
{
    uint32_t stripe_w = (w >= 1400u) ? 160u : 128u;
    uint32_t max_stripes = (w >= 1400u) ? 9u : 8u;
    uint32_t bot_y0 = (h * 85u) / 100u;

    if (out_stripe_w) *out_stripe_w = stripe_w;

    uint32_t ecnt = 0u;
    for (uint32_t k = 1u; k < max_stripes && ecnt < DIJUN_RP8_MAX_EDGES; k++) {
        uint32_t ex = k * stripe_w;
        if (ex >= 16u && ex + 16u <= w) {
            if (out_edge_xs) out_edge_xs[ecnt] = ex;
            ecnt++;
        }
    }
    if (out_edge_cnt) *out_edge_cnt = ecnt;

    static const uint32_t k_rows_810[8] = {
        100u, 101u, 102u, 120u, 140u, 200u, 400u, 600u
    };
    static const uint32_t k_rows_1920[10] = {
        100u, 101u, 102u, 120u, 140u, 200u, 400u, 600u, 1000u, 1400u
    };
    const uint32_t *src_rows = (h <= 900u) ? k_rows_810 : k_rows_1920;
    uint32_t src_cnt = (h <= 900u) ? 8u : 10u;

    uint32_t rcnt = 0u;
    for (uint32_t i = 0u; i < src_cnt && rcnt < DIJUN_RP8_MAX_CHECK_ROWS; i++) {
        if (src_rows[i] < bot_y0 && src_rows[i] < h) {
            if (out_check_rows) out_check_rows[rcnt] = src_rows[i];
            rcnt++;
        }
    }
    if (out_row_cnt) *out_row_cnt = rcnt;
}

struct rp8_pearson_acc {
    double   sa;
    double   sb;
    double   sa2;
    double   sb2;
    double   sab;
    uint64_t n;
};

static double rp8_pearson_finish(const struct rp8_pearson_acc *a)
{
    if (!a || a->n < 2ULL) return 0.0;
    double dn = (double)a->n;
    double num = dn * a->sab - a->sa * a->sb;
    double va = dn * a->sa2 - a->sa * a->sa;
    double vb = dn * a->sb2 - a->sb * a->sb;
    if (va <= 1e-12 || vb <= 1e-12) return 0.0;
    double r = num / sqrt(va * vb);
    if (r > 1.0) r = 1.0;
    if (r < -1.0) r = -1.0;
    return r;
}

static void rp8_rgb_to_bt709_uv(const uint8_t rgb[3], double *out_u, double *out_v)
{
    double r = (double)rgb[0];
    double g = (double)rgb[1];
    double b = (double)rgb[2];
    /* Standard BT.709 limited-range chroma components */
    if (out_u) *out_u = 128.0 - 0.100644 * r - 0.338572 * g + 0.439216 * b;
    if (out_v) *out_v = 128.0 + 0.439216 * r - 0.398942 * g - 0.040274 * b;
}

int dijun_rp8_analyze_rgba_stride(const uint8_t *rgba,
                                  uint32_t w, uint32_t h,
                                  uint32_t stride_bytes,
                                  int bottom_up,
                                  uint32_t ref_frame_idx,
                                  struct dijun_rp8_rgba_stride_metrics *out)
{
    if (!rgba || !out || w < 256u || h < 200u) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (stride_bytes < w * 4u) stride_bytes = w * 4u;

    /* Precompute row reference templates (7 unique row patterns across entire frame) */
    uint8_t *tpl_buf = (uint8_t *)malloc((size_t)w * 3u * 7u);
    if (!tpl_buf) return -ENOMEM;

    uint32_t bot_y0 = (h * 85u) / 100u;
    uint32_t bot_mid = bot_y0 + (h - bot_y0) / 2u;
    uint32_t chk_y0 = (h <= 900u) ? 240u : 672u;
    uint32_t chk_y1 = (h <= 900u) ? 336u : 832u;
    uint32_t tick1_y0 = 32u, tick1_y1 = 64u;
    uint32_t tick2_y0 = (h <= 900u) ? 624u : 1520u;
    uint32_t tick2_y1 = (h <= 900u) ? 656u : 1568u;

    uint8_t *tpl_base   = tpl_buf + (size_t)w * 3u * 0u;
    uint8_t *tpl_marker = tpl_buf + (size_t)w * 3u * 1u;
    uint8_t *tpl_tick   = tpl_buf + (size_t)w * 3u * 2u;
    uint8_t *tpl_chk0   = tpl_buf + (size_t)w * 3u * 3u;
    uint8_t *tpl_chk1   = tpl_buf + (size_t)w * 3u * 4u;
    uint8_t *tpl_bot0   = tpl_buf + (size_t)w * 3u * 5u;
    uint8_t *tpl_bot1   = tpl_buf + (size_t)w * 3u * 6u;

    uint32_t chk_even_y = (((chk_y0 / 16u) & 1u) == 0u) ? chk_y0 : (chk_y0 + 16u);
    uint32_t chk_odd_y  = (((chk_y0 / 16u) & 1u) == 0u) ? (chk_y0 + 16u) : chk_y0;
    for (uint32_t x = 0u; x < w; x++) {
        dijun_rp8_eval_pattern_rgb(w, h, ref_frame_idx, x, 100u,       tpl_base   + (size_t)x * 3u);
        dijun_rp8_eval_pattern_rgb(w, h, ref_frame_idx, x, 12u,        tpl_marker + (size_t)x * 3u);
        dijun_rp8_eval_pattern_rgb(w, h, ref_frame_idx, x, 40u,        tpl_tick   + (size_t)x * 3u);
        dijun_rp8_eval_pattern_rgb(w, h, ref_frame_idx, x, chk_even_y, tpl_chk0   + (size_t)x * 3u);
        dijun_rp8_eval_pattern_rgb(w, h, ref_frame_idx, x, chk_odd_y,  tpl_chk1   + (size_t)x * 3u);
        dijun_rp8_eval_pattern_rgb(w, h, ref_frame_idx, x, bot_y0,     tpl_bot0   + (size_t)x * 3u);
        dijun_rp8_eval_pattern_rgb(w, h, ref_frame_idx, x, bot_mid,    tpl_bot1   + (size_t)x * 3u);
    }

    uint32_t y_top_end = (h * 15u) / 100u;
    uint32_t y_mid_beg = (h * 425u) / 1000u;
    uint32_t y_mid_end = (h * 575u) / 1000u;

    struct rp8_pearson_acc acc_full, acc_top, acc_mid, acc_bot;
    memset(&acc_full, 0, sizeof(acc_full));
    memset(&acc_top, 0, sizeof(acc_top));
    memset(&acc_mid, 0, sizeof(acc_mid));
    memset(&acc_bot, 0, sizeof(acc_bot));

    uint64_t bot_total = 0ULL, bot_green = 0ULL, bot_black = 0ULL;

    for (uint32_t y_vis = 0u; y_vis < h; y_vis++) {
        uint32_t src_row = bottom_up ? (h - 1u - y_vis) : y_vis;
        const uint8_t *row = rgba + (size_t)src_row * stride_bytes;
        const uint8_t *ref = tpl_base;
        if (y_vis >= bot_y0) {
            ref = (y_vis < bot_mid) ? tpl_bot0 : tpl_bot1;
        } else if (y_vis >= 8u && y_vis < 24u) {
            ref = tpl_marker;
        } else if (y_vis >= chk_y0 && y_vis < chk_y1) {
            ref = (((y_vis / 16u) & 1u) == 0u) ? tpl_chk0 : tpl_chk1;
        } else if ((y_vis >= tick1_y0 && y_vis < tick1_y1) ||
                   (y_vis >= tick2_y0 && y_vis < tick2_y1)) {
            ref = tpl_tick;
        }

        int in_top = (y_vis < y_top_end) ? 1 : 0;
        int in_mid = (y_vis >= y_mid_beg && y_vis < y_mid_end) ? 1 : 0;
        int in_bot = (y_vis >= bot_y0) ? 1 : 0;

        double rsa = 0.0, rsb = 0.0, rsa2 = 0.0, rsb2 = 0.0, rsab = 0.0;
        for (uint32_t x = 0u; x < w; x++) {
            const uint8_t *px = row + (size_t)x * 4u;
            const uint8_t *rf = ref + (size_t)x * 3u;
            double a0 = (double)px[0], a1 = (double)px[1], a2 = (double)px[2];
            double b0 = (double)rf[0], b1 = (double)rf[1], b2 = (double)rf[2];
            rsa  += a0 + a1 + a2;
            rsb  += b0 + b1 + b2;
            rsa2 += a0 * a0 + a1 * a1 + a2 * a2;
            rsb2 += b0 * b0 + b1 * b1 + b2 * b2;
            rsab += a0 * b0 + a1 * b1 + a2 * b2;

            if (in_bot) {
                bot_total++;
                if (px[1] > 100u && px[0] < 25u && px[2] < 25u) bot_green++;
                if (px[0] < 8u && px[1] < 8u && px[2] < 8u) bot_black++;
            }
        }
        uint64_t rn = (uint64_t)w * 3ULL;
        acc_full.sa += rsa; acc_full.sb += rsb;
        acc_full.sa2 += rsa2; acc_full.sb2 += rsb2;
        acc_full.sab += rsab; acc_full.n += rn;
        if (in_top) {
            acc_top.sa += rsa; acc_top.sb += rsb;
            acc_top.sa2 += rsa2; acc_top.sb2 += rsb2;
            acc_top.sab += rsab; acc_top.n += rn;
        }
        if (in_mid) {
            acc_mid.sa += rsa; acc_mid.sb += rsb;
            acc_mid.sa2 += rsa2; acc_mid.sb2 += rsb2;
            acc_mid.sab += rsab; acc_mid.n += rn;
        }
        if (in_bot) {
            acc_bot.sa += rsa; acc_bot.sb += rsb;
            acc_bot.sa2 += rsa2; acc_bot.sb2 += rsb2;
            acc_bot.sab += rsab; acc_bot.n += rn;
        }
    }
    free(tpl_buf);

    /* Vertical stripe edge zero-shear locator across check rows */
    uint32_t stripe_w = 0u, edge_cnt = 0u, row_cnt = 0u;
    uint32_t edge_xs[DIJUN_RP8_MAX_EDGES];
    uint32_t check_rows[DIJUN_RP8_MAX_CHECK_ROWS];
    dijun_rp8_get_layout(w, h, &stripe_w, edge_xs, &edge_cnt, check_rows, &row_cnt);

    uint32_t half_w = (stripe_w / 2u > 6u) ? (stripe_w / 2u - 6u) : 16u;
    int32_t min_x[DIJUN_RP8_MAX_EDGES];
    int32_t max_x[DIJUN_RP8_MAX_EDGES];
    uint32_t obs_cnt[DIJUN_RP8_MAX_EDGES];
    for (uint32_t k = 0u; k < edge_cnt; k++) {
        min_x[k] = INT32_MAX;
        max_x[k] = INT32_MIN;
        obs_cnt[k] = 0u;
    }

    uint32_t missing = 0u;
    int32_t max_exp_err = 0;

    for (uint32_t ri = 0u; ri < row_cnt; ri++) {
        uint32_t y_vis = check_rows[ri];
        uint32_t src_row = bottom_up ? (h - 1u - y_vis) : y_vis;
        const uint8_t *row = rgba + (size_t)src_row * stride_bytes;

        for (uint32_t k = 0u; k < edge_cnt; k++) {
            uint32_t ex = edge_xs[k];
            uint32_t x0 = (ex > half_w + 3u) ? (ex - half_w) : 3u;
            uint32_t x1 = (ex + half_w + 3u < w) ? (ex + half_w) : (w - 4u);
            double sign = (k & 1u) ? 1.0 : -1.0;

            double best_score = 0.0;
            int32_t best_x = -1;
            for (uint32_t x = x0; x <= x1; x++) {
                double lr = 0.0, lg = 0.0, lb = 0.0;
                double rr = 0.0, rg = 0.0, rb = 0.0;
                for (uint32_t t = 1u; t <= 3u; t++) {
                    const uint8_t *lp = row + (size_t)(x - t) * 4u;
                    const uint8_t *rp = row + (size_t)(x + t - 1u) * 4u;
                    lr += (double)lp[0]; lg += (double)lp[1]; lb += (double)lp[2];
                    rr += (double)rp[0]; rg += (double)rp[1]; rb += (double)rp[2];
                }
                lr /= 3.0; lg /= 3.0; lb /= 3.0;
                rr /= 3.0; rg /= 3.0; rb /= 3.0;
                double ly = 0.2126 * lr + 0.7152 * lg + 0.0722 * lb;
                double ry = 0.2126 * rr + 0.7152 * rg + 0.0722 * rb;
                double signed_dy = (ry - ly) * sign;
                double rgb_step = fabs(rr - lr) + fabs(rg - lg) + fabs(rb - lb);
                if (signed_dy >= 35.0 && rgb_step >= 120.0) {
                    double score = signed_dy + 0.5 * rgb_step;
                    if (score > best_score) {
                        best_score = score;
                        best_x = (int32_t)x;
                    }
                }
            }

            if (best_x < 0) {
                missing++;
            } else {
                if (best_x < min_x[k]) min_x[k] = best_x;
                if (best_x > max_x[k]) max_x[k] = best_x;
                obs_cnt[k]++;
                int32_t err = best_x - (int32_t)ex;
                if (err < 0) err = -err;
                if (err > max_exp_err) max_exp_err = err;
            }
        }
    }

    int32_t max_drift = 0;
    for (uint32_t k = 0u; k < edge_cnt; k++) {
        if (obs_cnt[k] >= 2u) {
            int32_t d = max_x[k] - min_x[k];
            if (d > max_drift) max_drift = d;
        }
    }

    out->width = w;
    out->height = h;
    out->corr_full = rp8_pearson_finish(&acc_full);
    out->corr_top  = rp8_pearson_finish(&acc_top);
    out->corr_mid  = rp8_pearson_finish(&acc_mid);
    out->corr_bot  = rp8_pearson_finish(&acc_bot);
    out->edges_expected = edge_cnt;
    out->rows_checked = row_cnt;
    out->missing_edges = missing;
    out->max_row_drift_px = max_drift;
    out->max_exp_err_px = max_exp_err;
    out->bot15_green_px = bot_green;
    out->bot15_green_pct = bot_total ? (100.0 * (double)bot_green / (double)bot_total) : 0.0;
    out->bot15_black_pct = bot_total ? (100.0 * (double)bot_black / (double)bot_total) : 0.0;
    out->valid = 1;
    return 0;
}

int dijun_rp8_analyze_nv12_cpu_stride(const uint8_t *yuv, size_t yuv_len,
                                      uint32_t w, uint32_t h,
                                      uint32_t stride_bytes, uint32_t slice_height,
                                      struct dijun_rp8_nv12_stride_metrics *out)
{
    if (!yuv || !out || w < 256u || h < 200u) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (stride_bytes < w) stride_bytes = w;
    if (slice_height < h) slice_height = h;

    size_t y_req = (size_t)(h - 1u) * stride_bytes + (size_t)w;
    size_t uv_off = (size_t)stride_bytes * slice_height;
    size_t uv_req = uv_off + (size_t)((h - 1u) / 2u) * stride_bytes + (size_t)((w + 1u) & ~1u);
    if (yuv_len < y_req || yuv_len < uv_req) return -EINVAL;

    uint32_t stripe_w = 0u, edge_cnt = 0u, row_cnt = 0u;
    uint32_t edge_xs[DIJUN_RP8_MAX_EDGES];
    uint32_t check_rows[DIJUN_RP8_MAX_CHECK_ROWS];
    dijun_rp8_get_layout(w, h, &stripe_w, edge_xs, &edge_cnt, check_rows, &row_cnt);

    uint32_t half_w = (stripe_w / 2u > 6u) ? (stripe_w / 2u - 6u) : 16u;

    /* 1. Y-plane vertical edge drift check */
    int32_t y_min[DIJUN_RP8_MAX_EDGES], y_max[DIJUN_RP8_MAX_EDGES];
    uint32_t y_obs[DIJUN_RP8_MAX_EDGES];
    for (uint32_t k = 0u; k < edge_cnt; k++) {
        y_min[k] = INT32_MAX;
        y_max[k] = INT32_MIN;
        y_obs[k] = 0u;
    }
    uint32_t y_missing = 0u;
    int32_t y_max_err = 0;

    for (uint32_t ri = 0u; ri < row_cnt; ri++) {
        const uint8_t *yrow = yuv + (size_t)check_rows[ri] * stride_bytes;
        for (uint32_t k = 0u; k < edge_cnt; k++) {
            uint32_t ex = edge_xs[k];
            uint32_t x0 = (ex > half_w + 3u) ? (ex - half_w) : 3u;
            uint32_t x1 = (ex + half_w + 3u < w) ? (ex + half_w) : (w - 4u);
            double sign = (k & 1u) ? 1.0 : -1.0;

            double best_score = 0.0;
            int32_t best_x = -1;
            for (uint32_t x = x0; x <= x1; x++) {
                double ly = ((double)yrow[x - 3u] + (double)yrow[x - 2u] + (double)yrow[x - 1u]) / 3.0;
                double ry = ((double)yrow[x] + (double)yrow[x + 1u] + (double)yrow[x + 2u]) / 3.0;
                double sdy = (ry - ly) * sign;
                if (sdy >= 35.0 && sdy > best_score) {
                    best_score = sdy;
                    best_x = (int32_t)x;
                }
            }
            if (best_x < 0) {
                y_missing++;
            } else {
                if (best_x < y_min[k]) y_min[k] = best_x;
                if (best_x > y_max[k]) y_max[k] = best_x;
                y_obs[k]++;
                int32_t err = best_x - (int32_t)ex;
                if (err < 0) err = -err;
                if (err > y_max_err) y_max_err = err;
            }
        }
    }
    int32_t y_drift = 0;
    for (uint32_t k = 0u; k < edge_cnt; k++) {
        if (y_obs[k] >= 2u) {
            int32_t d = y_max[k] - y_min[k];
            if (d > y_drift) y_drift = d;
        }
    }

    /* 2. UV-plane vertical edge drift check (deduplicated uv_y = y / 2 rows) */
    uint32_t uv_rows[DIJUN_RP8_MAX_CHECK_ROWS];
    uint32_t uv_rcnt = 0u;
    for (uint32_t ri = 0u; ri < row_cnt; ri++) {
        uint32_t uvy = check_rows[ri] / 2u;
        int dup = 0;
        for (uint32_t j = 0u; j < uv_rcnt; j++) {
            if (uv_rows[j] == uvy) { dup = 1; break; }
        }
        if (!dup && uvy < h / 2u) uv_rows[uv_rcnt++] = uvy;
    }

    double exp_du[DIJUN_RP8_MAX_EDGES], exp_dv[DIJUN_RP8_MAX_EDGES], exp_norm[DIJUN_RP8_MAX_EDGES];
    for (uint32_t k = 0u; k < edge_cnt; k++) {
        double u0 = 0.0, v0 = 0.0, u1 = 0.0, v1 = 0.0;
        rp8_rgb_to_bt709_uv(k_rp8_palette[k], &u0, &v0);
        rp8_rgb_to_bt709_uv(k_rp8_palette[k + 1u], &u1, &v1);
        exp_du[k] = u1 - u0;
        exp_dv[k] = v1 - v0;
        exp_norm[k] = sqrt(exp_du[k] * exp_du[k] + exp_dv[k] * exp_dv[k]);
        if (exp_norm[k] < 1.0) exp_norm[k] = 1.0;
    }

    int32_t uv_min[DIJUN_RP8_MAX_EDGES], uv_max[DIJUN_RP8_MAX_EDGES];
    uint32_t uv_obs[DIJUN_RP8_MAX_EDGES];
    for (uint32_t k = 0u; k < edge_cnt; k++) {
        uv_min[k] = INT32_MAX;
        uv_max[k] = INT32_MIN;
        uv_obs[k] = 0u;
    }
    uint32_t uv_missing = 0u;
    int32_t uv_max_err = 0;
    const uint8_t *uv_base = yuv + uv_off;
    uint32_t uv_w = w / 2u;
    uint32_t uv_half_w = half_w / 2u;

    for (uint32_t ri = 0u; ri < uv_rcnt; ri++) {
        const uint8_t *uvrow = uv_base + (size_t)uv_rows[ri] * stride_bytes;
        for (uint32_t k = 0u; k < edge_cnt; k++) {
            uint32_t uex = edge_xs[k] / 2u;
            uint32_t ux0 = (uex > uv_half_w + 2u) ? (uex - uv_half_w) : 2u;
            uint32_t ux1 = (uex + uv_half_w + 2u < uv_w) ? (uex + uv_half_w) : (uv_w - 3u);

            double best_proj = 0.0;
            int32_t best_x_luma = -1;
            for (uint32_t ux = ux0; ux <= ux1; ux++) {
                double lu = 0.5 * ((double)uvrow[(ux - 2u) * 2u]      + (double)uvrow[(ux - 1u) * 2u]);
                double lv = 0.5 * ((double)uvrow[(ux - 2u) * 2u + 1u] + (double)uvrow[(ux - 1u) * 2u + 1u]);
                double ru = 0.5 * ((double)uvrow[(ux) * 2u]           + (double)uvrow[(ux + 1u) * 2u]);
                double rv = 0.5 * ((double)uvrow[(ux) * 2u + 1u]      + (double)uvrow[(ux + 1u) * 2u + 1u]);
                double du = ru - lu;
                double dv = rv - lv;
                double proj = (du * exp_du[k] + dv * exp_dv[k]) / exp_norm[k];
                if (proj >= 22.0 && proj > best_proj) {
                    best_proj = proj;
                    best_x_luma = (int32_t)(ux * 2u);
                }
            }
            if (best_x_luma < 0) {
                uv_missing++;
            } else {
                if (best_x_luma < uv_min[k]) uv_min[k] = best_x_luma;
                if (best_x_luma > uv_max[k]) uv_max[k] = best_x_luma;
                uv_obs[k]++;
                int32_t err = best_x_luma - (int32_t)edge_xs[k];
                if (err < 0) err = -err;
                if (err > uv_max_err) uv_max_err = err;
            }
        }
    }
    int32_t uv_drift = 0;
    for (uint32_t k = 0u; k < edge_cnt; k++) {
        if (uv_obs[k] >= 2u) {
            int32_t d = uv_max[k] - uv_min[k];
            if (d > uv_drift) uv_drift = d;
        }
    }

    /* 3. MOD04-R4: Horizontal chroma transition vertical-shift detector across bot_y0.
     *    If HW writes UV at align16(h) while CPU maps UV at vis_h (e.g. 816 vs 810,
     *    544 vs 536, 1088 vs 1080), the bot_y0 horizontal chroma edge shifts vertically
     *    by +(coded_h - vis_h) UV rows (= 2*(coded_h - vis_h) luma rows, i.e. 12..16 px)! */
    uint32_t uv_vert_checked = 0u;
    uint32_t uv_vert_missing = 0u;
    int32_t  uv_vert_max_shift = 0;
    {
        uint32_t bot_y0 = (h * 85u) / 100u;
        uint32_t exp_uv_y = bot_y0 / 2u;
        uint32_t uv_h = h / 2u;
        uint32_t max_stripes = (w >= 1400u) ? 9u : 8u;
        if (exp_uv_y >= 6u && exp_uv_y + 6u < uv_h && stripe_w >= 64u) {
            uint32_t search_r = 14u;
            uint32_t y_lo = (exp_uv_y > search_r + 2u) ? (exp_uv_y - search_r) : 2u;
            uint32_t y_hi = (exp_uv_y + search_r + 3u < uv_h) ? (exp_uv_y + search_r) : (uv_h - 3u);
            for (uint32_t si = 0u; si < max_stripes; si++) {
                double u_top = 0.0, v_top = 0.0, u_bot = 0.0, v_bot = 0.0;
                rp8_rgb_to_bt709_uv(k_rp8_palette[si], &u_top, &v_top);
                rp8_rgb_to_bt709_uv(k_rp8_bot_palette[si % 9u], &u_bot, &v_bot);
                double du = u_bot - u_top;
                double dv = v_bot - v_top;
                double dnorm = sqrt(du * du + dv * dv);
                if (dnorm < 35.0) continue;

                uint32_t sx0 = si * stripe_w + 24u;
                uint32_t sx1 = (si + 1u) * stripe_w;
                if (sx1 > w) sx1 = w;
                if (sx1 <= sx0 + 32u) continue;
                sx1 -= 24u;
                uint32_t ux0 = sx0 / 2u;
                uint32_t ux1 = sx1 / 2u;
                if (ux1 <= ux0 + 4u || ux1 > uv_w) continue;

                uv_vert_checked++;
                double best_proj = 0.0;
                int32_t best_uv_y = -1;
                double inv_n = 1.0 / (double)(ux1 - ux0);
                for (uint32_t uvy = y_lo; uvy <= y_hi; uvy++) {
                    const uint8_t *r_m2 = uv_base + (size_t)(uvy - 2u) * stride_bytes;
                    const uint8_t *r_m1 = uv_base + (size_t)(uvy - 1u) * stride_bytes;
                    const uint8_t *r_p0 = uv_base + (size_t)(uvy)      * stride_bytes;
                    const uint8_t *r_p1 = uv_base + (size_t)(uvy + 1u) * stride_bytes;
                    double up_u = 0.0, up_v = 0.0, dn_u = 0.0, dn_v = 0.0;
                    for (uint32_t ux = ux0; ux < ux1; ux++) {
                        up_u += 0.5 * ((double)r_m2[ux * 2u]      + (double)r_m1[ux * 2u]);
                        up_v += 0.5 * ((double)r_m2[ux * 2u + 1u] + (double)r_m1[ux * 2u + 1u]);
                        dn_u += 0.5 * ((double)r_p0[ux * 2u]      + (double)r_p1[ux * 2u]);
                        dn_v += 0.5 * ((double)r_p0[ux * 2u + 1u] + (double)r_p1[ux * 2u + 1u]);
                    }
                    double proj = (((dn_u - up_u) * inv_n) * du + ((dn_v - up_v) * inv_n) * dv) / dnorm;
                    if (proj >= 22.0 && proj > best_proj) {
                        best_proj = proj;
                        best_uv_y = (int32_t)uvy;
                    }
                }
                if (best_uv_y < 0) {
                    uv_vert_missing++;
                } else {
                    int32_t diff_uv = best_uv_y - (int32_t)exp_uv_y;
                    if (diff_uv < 0) diff_uv = -diff_uv;
                    int32_t shift_luma = diff_uv * 2;
                    if (shift_luma > uv_vert_max_shift) uv_vert_max_shift = shift_luma;
                }
            }
        }
    }

    struct dijun_rp_bottom15_scan b15;
    memset(&b15, 0, sizeof(b15));
    (void)dijun_rp_scan_yuv_bottom15(yuv, yuv_len, w, h, stride_bytes, slice_height,
                                     DIJUN_BENCH_FMT_NV12, &b15);

    out->width = w;
    out->height = h;
    out->stride_bytes = stride_bytes;
    out->slice_height = slice_height;
    out->edges_expected = edge_cnt;
    out->y_rows_checked = row_cnt;
    out->uv_rows_checked = uv_rcnt;
    out->y_missing_edges = y_missing;
    out->uv_missing_edges = uv_missing;
    out->y_max_row_drift_px = y_drift;
    out->y_max_exp_err_px = y_max_err;
    out->uv_max_row_drift_px = uv_drift;
    out->uv_max_exp_err_px = uv_max_err;
    out->uv_vert_shift_luma_px = uv_vert_max_shift;
    out->uv_vert_edges_checked = uv_vert_checked;
    out->uv_vert_edges_missing = uv_vert_missing;
    out->bot15_zero_pct = b15.valid ? b15.zero_pct : 100.0;
    out->bot15_zero_px = b15.valid ? b15.zero_pixels : 1ULL;
    out->valid = 1;
    return 0;
}

int dijun_rp8_eval_stride_subcase(const struct dijun_rp8_stride_gate_input *in,
                                  char *fail_reason,
                                  size_t fail_reason_cap)
{
    if (!in) return 0;
    int ok = 1;
    char tmp[160];

    if (in->actual_bh_stride != in->expected_bh_stride ||
        in->actual_bh_stride == in->bad_align64_stride) {
        snprintf(tmp, sizeof(tmp), "bh_stride_mismatch(got=%d,exp=%d,bad64=%d)",
                 in->actual_bh_stride, in->expected_bh_stride, in->bad_align64_stride);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (in->actual_bh_height != (int32_t)in->height) {
        snprintf(tmp, sizeof(tmp), "bh_height_mismatch(got=%d,exp=%u)",
                 in->actual_bh_height, in->height);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (in->actual_bh_format != OH_NB_FMT_YCBCR_420_SP &&
        in->actual_bh_format != OH_NB_FMT_YCRCB_420_SP) {
        snprintf(tmp, sizeof(tmp), "bh_fmt_not_nv12(%d)", in->actual_bh_format);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (in->actual_bh_modifier != 0ULL) {
        snprintf(tmp, sizeof(tmp), "bh_mod_not_linear(0x%llx)",
                 (unsigned long long)in->actual_bh_modifier);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (in->async_err_count > 0u) {
        snprintf(tmp, sizeof(tmp), "async_err=%u", in->async_err_count);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (in->gl_err_count > 0u) {
        snprintf(tmp, sizeof(tmp), "gl_err=%u", in->gl_err_count);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (in->frames_rendered < 8u || in->frames_analyzed < 3u) {
        snprintf(tmp, sizeof(tmp), "frames_low(rend=%u,an=%u)",
                 in->frames_rendered, in->frames_analyzed);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (!dijun_rp_eval_strict_hw_vpu_irq(in->strict_hw, in->vpu_irq_delta,
                                         fail_reason, fail_reason_cap)) {
        ok = 0;
    }
    if (in->diag_fatal_errors > 0u) {
        snprintf(tmp, sizeof(tmp), "diag_fatal_errs=%u", in->diag_fatal_errors);
        rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
        ok = 0;
    }
    if (!in->rgba.valid) {
        rp_core_append_reason(fail_reason, fail_reason_cap, "rgba_analysis_missing");
        ok = 0;
    } else {
        if (in->rgba.corr_full < 0.98 || in->rgba.corr_top < 0.98 ||
            in->rgba.corr_mid < 0.98 || in->rgba.corr_bot < 0.98) {
            snprintf(tmp, sizeof(tmp),
                     "rgba_corr_low(all=%.4f,top=%.4f,mid=%.4f,bot=%.4f<0.9800)",
                     in->rgba.corr_full, in->rgba.corr_top,
                     in->rgba.corr_mid, in->rgba.corr_bot);
            rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
            ok = 0;
        }
        if (in->rgba.missing_edges > 0u ||
            in->rgba.max_row_drift_px > 2 ||
            in->rgba.max_exp_err_px > 2) {
            snprintf(tmp, sizeof(tmp),
                     "rgba_edge_shear(drift=%dpx,err=%dpx,miss=%u)",
                     in->rgba.max_row_drift_px, in->rgba.max_exp_err_px,
                     in->rgba.missing_edges);
            rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
            ok = 0;
        }
        if (in->rgba.bot15_green_px > 0ULL || in->rgba.bot15_green_pct > 0.0) {
            snprintf(tmp, sizeof(tmp), "rgba_bot15_green=%.3f%%(px=%llu)",
                     in->rgba.bot15_green_pct,
                     (unsigned long long)in->rgba.bot15_green_px);
            rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
            ok = 0;
        }
    }
    if (!in->cpu_nv12.valid) {
        rp_core_append_reason(fail_reason, fail_reason_cap, "cpu_nv12_analysis_missing");
        ok = 0;
    } else {
        if (in->cpu_nv12.y_missing_edges > 0u ||
            in->cpu_nv12.y_max_row_drift_px > 2 ||
            in->cpu_nv12.y_max_exp_err_px > 2 ||
            in->cpu_nv12.uv_missing_edges > 0u ||
            in->cpu_nv12.uv_max_row_drift_px > 2 ||
            in->cpu_nv12.uv_max_exp_err_px > 2) {
            snprintf(tmp, sizeof(tmp),
                     "cpu_nv12_shear(y_drift=%d,y_err=%d,y_miss=%u,uv_drift=%d,uv_err=%d,uv_miss=%u)",
                     in->cpu_nv12.y_max_row_drift_px, in->cpu_nv12.y_max_exp_err_px,
                     in->cpu_nv12.y_missing_edges,
                     in->cpu_nv12.uv_max_row_drift_px, in->cpu_nv12.uv_max_exp_err_px,
                     in->cpu_nv12.uv_missing_edges);
            rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
            ok = 0;
        }
        if ((in->width >= 512u && in->height >= 64u && in->cpu_nv12.uv_vert_edges_checked < 4u) ||
            in->cpu_nv12.uv_vert_edges_missing > 0u ||
            in->cpu_nv12.uv_vert_shift_luma_px > 2) {
            snprintf(tmp, sizeof(tmp), "cpu_uv_vert_shift(shift=%dpx,miss=%u,chk=%u)",
                     in->cpu_nv12.uv_vert_shift_luma_px,
                     in->cpu_nv12.uv_vert_edges_missing,
                     in->cpu_nv12.uv_vert_edges_checked);
            rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
            ok = 0;
        }
        if (in->cpu_nv12.bot15_zero_px > 0ULL || in->cpu_nv12.bot15_zero_pct > 0.0) {
            snprintf(tmp, sizeof(tmp), "cpu_bot15_zero=%.3f%%(px=%llu)",
                     in->cpu_nv12.bot15_zero_pct,
                     (unsigned long long)in->cpu_nv12.bot15_zero_px);
            rp_core_append_reason(fail_reason, fail_reason_cap, tmp);
            ok = 0;
        }
    }
    return ok;
}
