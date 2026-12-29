/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_hw_enc.c - XRING O1 VC8000E 4K60 NV12/NV21/P010/UFBC HW Encoder
 *
 * Task: W44-VPU-V2-IMPL (offline build)
 *
 * Eliminates all 7 W43 VENC defects (BUG-VENC-0..6):
 *   - BUG-VENC-1: cfg+0x00 = 0x00 (bBatchMode=0), parallelCoreNum(+0xa0) = 1
 *   - BUG-VENC-2 + R3-Bug #1 (R4): tiles_enabled_flag(+0x120) = 0,
 *                 num_tile_columns/rows(+0x124/+0x128) = 1, non-NULL
 *                 tile_width[1]/tile_height[1] @ +0x130/+0x138 (CTU/MB units),
 *                 and reEncodeCb(XringReEncodeCurrentFrame) @ +0x150 = NULL!
 *   - BUG-VENC-3: codedChromaIdc(+0xf4) = 1 (4:2:0), streamType(+0x04) = 0 (Annex-B),
 *                 client_type lookup = {1, 0, 7, 2}
 *   - BUG-VENC-4: VCEncPreProcessingCfg origWidth @ +0x00, origHeight @ +0x04,
 *                 tileExtra @ +0xf90 preserved NULL!
 *   - BUG-VENC-5: InitGopConfigs(1, NULL, gop_blob, gop_off, 0) populates
 *                 pGopPicCfg(4608B) @ VCEncIn+0x98, pGopPicSpecialCfg(1792B) @ +0xa8,
 *                 intraPicRate @ +0xd4, outBufSize(+0x60) > 10240B
 *   - BUG-VENC-6: Exact 72B dijun_ewl_linear_mem (mem_type @ +0x30, fd @ +0x40)
 * ============================================================================ */

#define _GNU_SOURCE

#include "dijun_vpu_hw_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

static uint32_t vcenc_input_type(uint32_t dij_fmt)
{
    if (dijun_vpu_fmt_is_p010(dij_fmt)) return DIJUN_VCENC_YUV420_MSB_101010;
    if (dij_fmt == DIJUN_VPU_FMT_NV21) return DIJUN_VCENC_YUV420_SEMIPLANAR_VU;
    if (dij_fmt == DIJUN_VPU_FMT_I420) return DIJUN_VCENC_YUV420_PLANAR;
    return DIJUN_VCENC_YUV420_SEMIPLANAR;
}

/* Convert 10-bit P010_VU (YCRCB_P010=36, CrCb 16-bit LE) to P010 (CbCr 16-bit LE)
 * without any 8-bit truncation so VC8000E encodes full 10-bit Main10! */
static void convert_p010_vu_to_p010_uv(const uint8_t *src, uint32_t src_stride_b,
                                       uint32_t src_plane_h,
                                       uint32_t width, uint32_t height,
                                       uint8_t *dst_y, uint8_t *dst_uv, uint32_t dst_stride_b)
{
    uint32_t row_b = width * 2u;
    for (uint32_t y = 0u; y < height; y++) {
        memcpy(dst_y + (size_t)y * dst_stride_b, src + (size_t)y * src_stride_b, row_b);
        if (dst_stride_b > row_b) {
            memset(dst_y + (size_t)y * dst_stride_b + row_b, 0, dst_stride_b - row_b);
        }
    }
    const uint8_t *src_vu = src + (size_t)src_stride_b * (size_t)src_plane_h;
    uint32_t uv_h = height / 2u;
    uint32_t cw = width / 2u;
    for (uint32_t cy = 0u; cy < uv_h; cy++) {
        const uint16_t *sr = (const uint16_t *)(const void *)(src_vu + (size_t)cy * src_stride_b);
        uint16_t *dr = (uint16_t *)(void *)(dst_uv + (size_t)cy * dst_stride_b);
        uint32_t cx = 0u;
#if defined(__aarch64__)
        for (; cx + 8u <= cw; cx += 8u) {
            uint16x8x2_t vu = vld2q_u16(sr + cx * 2u);
            uint16x8x2_t uv;
            uv.val[0] = vu.val[1];
            uv.val[1] = vu.val[0];
            vst2q_u16(dr + cx * 2u, uv);
        }
#endif
        for (; cx < cw; cx++) {
            uint16_t cr = sr[cx * 2u];
            uint16_t cb = sr[cx * 2u + 1u];
            dr[cx * 2u]      = cb;
            dr[cx * 2u + 1u] = cr;
        }
        if (dst_stride_b > row_b) {
            memset(dst_uv + (size_t)cy * dst_stride_b + row_b, 0, dst_stride_b - row_b);
        }
    }
}

/* Build standards-compliant HEVC SPS (NAL 33) or AVC SPS (NAL 7) carrying full VUI
 * (BT.2020/HLG/PQ/BT.709) when upgrading mock stub SPS, OR patch VUI at the tail of
 * a real hardware SPS while preserving 100% of hardware coding tool flags! */
static size_t enc_unescape_rbsp(const uint8_t *src, size_t slen, uint8_t *dst, size_t dcap)
{
    size_t j = 0u;
    uint32_t z = 0u;
    for (size_t i = 0u; i < slen && j < dcap; i++) {
        uint8_t b = src[i];
        if (z >= 2u && b == 0x03u) { z = 0u; continue; }
        dst[j++] = b;
        z = (b == 0u) ? (z + 1u) : 0u;
    }
    return j;
}

static uint32_t enc_rb_bit(const uint8_t *buf, size_t len, size_t *bp, int *ovf)
{
    size_t bi = (*bp) >> 3;
    if (bi >= len) { *ovf = 1; return 0u; }
    uint32_t sh = 7u - (uint32_t)((*bp) & 7u);
    (*bp)++;
    return (uint32_t)((buf[bi] >> sh) & 1u);
}

static uint32_t enc_rb_bits(const uint8_t *buf, size_t len, size_t *bp, uint32_t n, int *ovf)
{
    uint32_t v = 0u;
    for (uint32_t i = 0u; i < n && i < 32u; i++) v = (v << 1) | enc_rb_bit(buf, len, bp, ovf);
    return v;
}

static uint32_t enc_rb_ue(const uint8_t *buf, size_t len, size_t *bp, int *ovf)
{
    uint32_t lz = 0u;
    while (!*ovf && lz < 31u && enc_rb_bit(buf, len, bp, ovf) == 0u) lz++;
    if (*ovf || lz >= 31u) { *ovf = 1; return 0u; }
    return (lz == 0u) ? 0u : (((1u << lz) - 1u) + enc_rb_bits(buf, len, bp, lz, ovf));
}

static int32_t enc_rb_se(const uint8_t *buf, size_t len, size_t *bp, int *ovf)
{
    uint32_t c = enc_rb_ue(buf, len, bp, ovf);
    if (*ovf) return 0;
    return (c & 1u) ? (int32_t)((c + 1u) >> 1) : -(int32_t)(c >> 1);
}

/* ITU-T H.264 Table A-1 & libvpuenc.so::EncGetLevelIdx accepted level_idc selector.
 * Never over-declares 5.2 on 864x1920@60 (uses 4.2) and never under-declares 4K60/8K. */
static uint32_t select_h264_level_idc(uint32_t width, uint32_t height,
                                      uint32_t fps, uint32_t bitrate_bps)
{
    uint32_t w = (width >= 16u) ? width : 320u;
    uint32_t h = (height >= 16u) ? height : 240u;
    uint32_t u_fps = (fps >= 1u && fps <= 240u) ? fps : 30u;
    uint64_t mb_w = ((uint64_t)w + 15ULL) / 16ULL;
    uint64_t mb_h = ((uint64_t)h + 15ULL) / 16ULL;
    uint64_t fs = mb_w * mb_h;
    uint64_t mbps = fs * (uint64_t)u_fps;
    uint64_t max_dim = (mb_w > mb_h) ? mb_w : mb_h;
    uint64_t max_dim_sq = max_dim * max_dim;

    static const struct {
        uint32_t level_idc;
        uint64_t max_fs;
        uint64_t max_mbps;
        uint32_t max_br_main;
    } k_h264_tbl[] = {
        { 30u,   1620ULL,    40500ULL,  10000000u },
        { 31u,   3600ULL,   108000ULL,  14000000u },
        { 32u,   5120ULL,   216000ULL,  20000000u },
        { 41u,   8192ULL,   245760ULL,  50000000u },
        { 42u,   8704ULL,   522240ULL,  50000000u },
        { 50u,  22080ULL,   589824ULL, 135000000u },
        { 51u,  36864ULL,   983040ULL, 240000000u },
        { 52u,  36864ULL,  2073600ULL, 240000000u },
        { 60u, 139264ULL,  4177920ULL, 240000000u },
        { 61u, 139264ULL,  8355840ULL, 480000000u },
        { 62u, 139264ULL, 16711680ULL, 800000000u },
    };
    for (size_t i = 0u; i < sizeof(k_h264_tbl) / sizeof(k_h264_tbl[0]); i++) {
        if (fs <= k_h264_tbl[i].max_fs &&
            mbps <= k_h264_tbl[i].max_mbps &&
            max_dim_sq <= k_h264_tbl[i].max_fs * 8ULL &&
            (bitrate_bps == 0u || bitrate_bps <= k_h264_tbl[i].max_br_main)) {
            return k_h264_tbl[i].level_idc;
        }
    }
    return 62u;
}

/* ITU-T H.265 Table A.8/A.9 Main Tier & libvpuenc.so::EncGetLevelIdx accepted level_idc selector. */
static uint32_t select_hevc_level_idc(uint32_t width, uint32_t height,
                                      uint32_t fps, uint32_t bitrate_bps)
{
    uint32_t w = (width >= 16u) ? width : 320u;
    uint32_t h = (height >= 16u) ? height : 240u;
    uint32_t u_fps = (fps >= 1u && fps <= 240u) ? fps : 30u;
    uint64_t aw = ((uint64_t)w + 7ULL) & ~7ULL;
    uint64_t ah = ((uint64_t)h + 7ULL) & ~7ULL;
    uint64_t luma_ps = aw * ah;
    uint64_t luma_sr = luma_ps * (uint64_t)u_fps;
    uint64_t max_dim = (aw > ah) ? aw : ah;
    uint64_t max_dim_sq = max_dim * max_dim;

    static const struct {
        uint32_t level_idc;
        uint64_t max_luma_ps;
        uint64_t max_luma_sr;
        uint32_t max_br_main;
    } k_hevc_tbl[] = {
        {  93u,   983040ULL,   33177600ULL,  10000000u },
        { 120u,  2228224ULL,   66846720ULL,  12000000u },
        { 123u,  2228224ULL,  133693440ULL,  20000000u },
        { 150u,  8912896ULL,  267386880ULL,  25000000u },
        { 153u,  8912896ULL,  534773760ULL,  40000000u },
        { 156u,  8912896ULL, 1069547520ULL,  60000000u },
        { 180u, 35651584ULL, 1069547520ULL,  60000000u },
        { 183u, 35651584ULL, 2139095040ULL, 120000000u },
        { 186u, 35651584ULL, 4278190080ULL, 240000000u },
    };
    for (size_t i = 0u; i < sizeof(k_hevc_tbl) / sizeof(k_hevc_tbl[0]); i++) {
        if (luma_ps <= k_hevc_tbl[i].max_luma_ps &&
            luma_sr <= k_hevc_tbl[i].max_luma_sr &&
            max_dim_sq <= k_hevc_tbl[i].max_luma_ps * 8ULL &&
            (bitrate_bps == 0u || bitrate_bps <= k_hevc_tbl[i].max_br_main)) {
            return k_hevc_tbl[i].level_idc;
        }
    }
    return 186u;
}

static int find_avc_sps_vui_flag_bit(const uint8_t *rbsp, size_t rlen,
                                     size_t *out_vui_bit, uint32_t *out_max_ref)
{
    size_t bp = 0u;
    int ovf = 0;
    uint32_t profile_idc = enc_rb_bits(rbsp, rlen, &bp, 8u, &ovf);
    (void)enc_rb_bits(rbsp, rlen, &bp, 8u, &ovf); /* constraint_set + reserved */
    (void)enc_rb_bits(rbsp, rlen, &bp, 8u, &ovf); /* level_idc */
    uint32_t sps_id = enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (ovf || sps_id > 31u) return -1;
    if (profile_idc == 100u || profile_idc == 110u || profile_idc == 122u ||
        profile_idc == 244u || profile_idc == 44u  || profile_idc == 83u  ||
        profile_idc == 86u  || profile_idc == 118u || profile_idc == 128u ||
        profile_idc == 138u || profile_idc == 139u || profile_idc == 134u ||
        profile_idc == 135u) {
        uint32_t cidc = enc_rb_ue(rbsp, rlen, &bp, &ovf);
        if (ovf || cidc > 3u) return -1;
        if (cidc == 3u) (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
        uint32_t bdl = enc_rb_ue(rbsp, rlen, &bp, &ovf);
        uint32_t bdc = enc_rb_ue(rbsp, rlen, &bp, &ovf);
        if (ovf || bdl > 6u || bdc > 6u) return -1;
        (void)enc_rb_bit(rbsp, rlen, &bp, &ovf); /* qpprime_y_zero_transform_bypass_flag */
        if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) { /* seq_scaling_matrix_present_flag */
            uint32_t cnt = (cidc != 3u) ? 8u : 12u;
            for (uint32_t i = 0u; i < cnt && !ovf; i++) {
                if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) {
                    uint32_t sz = (i < 6u) ? 16u : 64u;
                    int32_t last_scale = 8, next_scale = 8;
                    for (uint32_t j = 0u; j < sz && !ovf; j++) {
                        if (next_scale != 0) {
                            int32_t delta = enc_rb_se(rbsp, rlen, &bp, &ovf);
                            if (ovf || delta < -128 || delta > 127) return -1;
                            next_scale = (int32_t)(((uint32_t)last_scale + (uint32_t)delta) & 0xFFu);
                        }
                        last_scale = (next_scale == 0) ? last_scale : next_scale;
                    }
                }
            }
        }
    }
    uint32_t log2_fn = enc_rb_ue(rbsp, rlen, &bp, &ovf);
    uint32_t poc_type = enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (ovf || log2_fn > 12u || poc_type > 2u) return -1;
    if (poc_type == 0u) {
        uint32_t log2_poc = enc_rb_ue(rbsp, rlen, &bp, &ovf);
        if (ovf || log2_poc > 12u) return -1;
    } else if (poc_type == 1u) {
        (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
        (void)enc_rb_se(rbsp, rlen, &bp, &ovf);
        (void)enc_rb_se(rbsp, rlen, &bp, &ovf);
        uint32_t nref = enc_rb_ue(rbsp, rlen, &bp, &ovf);
        if (ovf || nref > 255u) return -1;
        for (uint32_t i = 0u; i < nref && !ovf; i++) {
            (void)enc_rb_se(rbsp, rlen, &bp, &ovf);
        }
    }
    uint32_t max_ref = enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (ovf || max_ref > 16u) return -1;
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf); /* gaps_in_frame_num_value_allowed_flag */
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);  /* pic_width_in_mbs_minus1 */
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);  /* pic_height_in_map_units_minus1 */
    uint32_t fmbs = enc_rb_bit(rbsp, rlen, &bp, &ovf);
    if (!fmbs) (void)enc_rb_bit(rbsp, rlen, &bp, &ovf); /* mb_adaptive_frame_field_flag */
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf); /* direct_8x8_inference_flag */
    if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) { /* frame_cropping_flag */
        for (int k = 0; k < 4; k++) (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    }
    if (ovf || bp >= rlen * 8u) return -1;
    *out_vui_bit = bp;
    if (out_max_ref) *out_max_ref = max_ref;
    return 0;
}

static int skip_hevc_scaling_list_data(const uint8_t *rbsp, size_t rlen, size_t *bp, int *ovf)
{
    for (uint32_t sid = 0u; sid < 4u && !*ovf; sid++) {
        uint32_t step = (sid == 3u) ? 3u : 1u;
        uint32_t coef_num = (sid == 0u) ? 16u : 64u;
        for (uint32_t mid = 0u; mid < 6u && !*ovf; mid += step) {
            if (!enc_rb_bit(rbsp, rlen, bp, ovf)) {
                (void)enc_rb_ue(rbsp, rlen, bp, ovf); /* scaling_list_pred_matrix_id_delta */
            } else {
                if (sid > 1u) {
                    int32_t dc = enc_rb_se(rbsp, rlen, bp, ovf);
                    if (*ovf || dc < -7 || dc > 247) return -1;
                }
                for (uint32_t k = 0u; k < coef_num && !*ovf; k++) {
                    int32_t d = enc_rb_se(rbsp, rlen, bp, ovf);
                    if (*ovf || d < -128 || d > 127) return -1;
                }
            }
        }
    }
    return *ovf ? -1 : 0;
}

static int find_hevc_sps_vui_flag_bit(const uint8_t *rbsp, size_t rlen, size_t *out_vui_bit)
{
    size_t bp = 0u;
    int ovf = 0;
    (void)enc_rb_bits(rbsp, rlen, &bp, 4u, &ovf);
    uint32_t max_sub = enc_rb_bits(rbsp, rlen, &bp, 3u, &ovf);
    if (max_sub > 6u) return -1;
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_bits(rbsp, rlen, &bp, 32u, &ovf);
    (void)enc_rb_bits(rbsp, rlen, &bp, 32u, &ovf);
    (void)enc_rb_bits(rbsp, rlen, &bp, 32u, &ovf);
    if (max_sub > 0u) {
        uint32_t sp[8], sl[8];
        memset(sp, 0, sizeof(sp));
        memset(sl, 0, sizeof(sl));
        for (uint32_t i = 0u; i < max_sub; i++) {
            sp[i] = enc_rb_bit(rbsp, rlen, &bp, &ovf);
            sl[i] = enc_rb_bit(rbsp, rlen, &bp, &ovf);
        }
        for (uint32_t i = max_sub; i < 8u; i++) {
            (void)enc_rb_bits(rbsp, rlen, &bp, 2u, &ovf);
        }
        for (uint32_t i = 0u; i < max_sub; i++) {
            if (sp[i]) { (void)enc_rb_bits(rbsp, rlen, &bp, 32u, &ovf); (void)enc_rb_bits(rbsp, rlen, &bp, 32u, &ovf); (void)enc_rb_bits(rbsp, rlen, &bp, 24u, &ovf); }
            if (sl[i]) (void)enc_rb_bits(rbsp, rlen, &bp, 8u, &ovf);
        }
    }
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    uint32_t cidc = enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (cidc > 3u) return -1;
    if (cidc == 3u) (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) {
        for (int k = 0; k < 4; k++) (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    }
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    uint32_t raw_poc = enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (ovf || raw_poc > 12u) return -1;
    uint32_t log2_poc = raw_poc + 4u;
    uint32_t ord = enc_rb_bit(rbsp, rlen, &bp, &ovf);
    for (uint32_t i = ord ? 0u : max_sub; i <= max_sub; i++) {
        (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
        (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
        (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    }
    for (int k = 0; k < 6; k++) (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) {
        if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) {
            if (skip_hevc_scaling_list_data(rbsp, rlen, &bp, &ovf) != 0) return -1;
        }
    }
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) {
        (void)enc_rb_bits(rbsp, rlen, &bp, 8u, &ovf);
        (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
        (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
        (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    }
    uint32_t num_rps = enc_rb_ue(rbsp, rlen, &bp, &ovf);
    if (num_rps > 64u) return -1;
    uint32_t rps_pocs[64];
    memset(rps_pocs, 0, sizeof(rps_pocs));
    for (uint32_t idx = 0u; idx < num_rps && !ovf; idx++) {
        uint32_t ip = (idx != 0u) ? enc_rb_bit(rbsp, rlen, &bp, &ovf) : 0u;
        if (ip) {
            if (idx == num_rps) (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
            (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
            (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
            uint32_t used = 0u;
            for (uint32_t j = 0u; j <= rps_pocs[idx - 1u] && j <= 32u; j++) {
                uint32_t u = enc_rb_bit(rbsp, rlen, &bp, &ovf);
                uint32_t d = (!u) ? enc_rb_bit(rbsp, rlen, &bp, &ovf) : 1u;
                if (u || d) used++;
            }
            if (used > 32u) return -1;
            rps_pocs[idx] = used;
        } else {
            uint32_t neg = enc_rb_ue(rbsp, rlen, &bp, &ovf);
            uint32_t pos = enc_rb_ue(rbsp, rlen, &bp, &ovf);
            if (ovf || neg > 32u || pos > 32u || (neg + pos) > 32u) return -1;
            for (uint32_t j = 0u; j < neg + pos; j++) {
                (void)enc_rb_ue(rbsp, rlen, &bp, &ovf);
                (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
            }
            rps_pocs[idx] = neg + pos;
        }
    }
    if (enc_rb_bit(rbsp, rlen, &bp, &ovf)) {
        uint32_t nlt = enc_rb_ue(rbsp, rlen, &bp, &ovf);
        if (nlt > 32u) return -1;
        for (uint32_t i = 0u; i < nlt; i++) (void)enc_rb_bits(rbsp, rlen, &bp, log2_poc + 1u, &ovf);
    }
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    (void)enc_rb_bit(rbsp, rlen, &bp, &ovf);
    if (ovf || bp >= rlen * 8u) return -1;
    *out_vui_bit = bp;
    return 0;
}

static void write_vui_bits_ex(struct dijun_bw *bw, int is_hevc, int emit_color,
                              uint8_t primaries, uint8_t transfer,
                              uint8_t matrix, uint8_t full_range,
                              uint32_t max_dec_frame_buffering)
{
    bw_put_bit(bw, 1u); /* vui_parameters_present_flag = 1 */
    bw_put_bit(bw, 0u); /* aspect_ratio_info_present_flag */
    bw_put_bit(bw, 0u); /* overscan_info_present_flag */
    if (emit_color) {
        bw_put_bit(bw, 1u); /* video_signal_type_present_flag = 1 */
        bw_put_bits(bw, 5u, 3); /* video_format = 5 (Unspecified) */
        bw_put_bit(bw, full_range ? 1u : 0u);
        bw_put_bit(bw, 1u); /* colour_description_present_flag = 1 */
        bw_put_bits(bw, primaries, 8);
        bw_put_bits(bw, transfer, 8);
        bw_put_bits(bw, matrix, 8);
    } else {
        bw_put_bit(bw, 0u); /* video_signal_type_present_flag = 0 */
    }
    bw_put_bit(bw, 0u); /* chroma_loc_info_present_flag */
    if (is_hevc) {
        bw_put_bit(bw, 0u); /* neutral_chroma_indication_flag */
        bw_put_bit(bw, 0u); /* field_seq_flag */
        bw_put_bit(bw, 0u); /* frame_field_info_present_flag */
        bw_put_bit(bw, 0u); /* default_display_window_flag */
        bw_put_bit(bw, 0u); /* vui_timing_info_present_flag */
        bw_put_bit(bw, 0u); /* bitstream_restriction_flag */
        bw_put_bit(bw, 0u); /* sps_extension_present_flag */
    } else {
        uint32_t dpb_lim = (max_dec_frame_buffering >= 1u && max_dec_frame_buffering <= 16u)
                               ? max_dec_frame_buffering
                               : 1u;
        bw_put_bit(bw, 0u); /* timing_info_present_flag */
        bw_put_bit(bw, 0u); /* nal_hrd_parameters_present_flag */
        bw_put_bit(bw, 0u); /* vcl_hrd_parameters_present_flag */
        bw_put_bit(bw, 0u); /* pic_struct_present_flag */
        /* MOD04-R3B: Always emit H.264 bitstream_restriction_flag=1 so decoders never inflate
         * DPB to MaxDpbFrames=16 (fixes rc=-34 need_bufs=17 expansion on gallery playback). */
        bw_put_bit(bw, 1u); /* bitstream_restriction_flag = 1 */
        bw_put_bit(bw, 1u); /* motion_vectors_over_pic_boundaries_flag = 1 */
        bw_put_ue(bw, 0u);  /* max_bytes_per_pic_denom = 0 */
        bw_put_ue(bw, 0u);  /* max_bits_per_mb_denom = 0 */
        bw_put_ue(bw, 15u); /* log2_max_mv_length_horizontal = 15 (covers 8K) */
        bw_put_ue(bw, 15u); /* log2_max_mv_length_vertical = 15 (covers 8K) */
        bw_put_ue(bw, 0u);  /* max_num_reorder_frames = 0 (IPPP zero-reorder) */
        bw_put_ue(bw, dpb_lim); /* max_dec_frame_buffering (>= max_num_ref_frames) */
    }
    bw_put_rbsp_trailing(bw);
}

static size_t build_full_hevc_sps_nal(uint8_t *nal, size_t cap,
                                      uint32_t width, uint32_t height, uint32_t bit_depth,
                                      uint32_t fps, uint32_t bitrate_bps,
                                      uint8_t primaries, uint8_t transfer,
                                      uint8_t matrix, uint8_t full_range)
{
    if (cap < 64u) return 0u;
    nal[0] = 0x42u; /* NAL_SPS_NUT (33 << 1) */
    nal[1] = 0x01u;
    struct dijun_bw bw;
    bw_init(&bw, nal + 2u, cap - 2u);
    uint32_t prof = (bit_depth == 10u) ? 2u : 1u; /* Main10=2, Main=1 */
    uint32_t aligned_w = (width + 7u) & ~7u;
    uint32_t aligned_h = (height + 7u) & ~7u;
    uint32_t max_dim = (width >= height) ? width : height;
    uint32_t eff_br = dijun_vpu_clamp_bitrate_ex(bitrate_bps, max_dim, fps);
    uint32_t hevc_lvl = select_hevc_level_idc(width, height, fps, eff_br);
    bw_put_bits(&bw, 0u, 4); /* vps_id */
    bw_put_bits(&bw, 0u, 3); /* max_sub_layers_minus1 */
    bw_put_bit(&bw, 1u);     /* temporal_id_nesting_flag */
    bw_put_bits(&bw, 0u, 2); /* profile_space */
    bw_put_bit(&bw, 0u);     /* tier_flag */
    bw_put_bits(&bw, prof, 5);
    bw_put_bits(&bw, (prof == 2u) ? 0x20000000u : 0x40000000u, 32);
    bw_put_bits(&bw, 0xB0000000u, 32);
    bw_put_bits(&bw, 0u, 16);
    bw_put_bits(&bw, hevc_lvl, 8);
    bw_put_ue(&bw, 0u); /* sps_id */
    bw_put_ue(&bw, 1u); /* chroma_format_idc = 4:2:0 */
    bw_put_ue(&bw, aligned_w);
    bw_put_ue(&bw, aligned_h);
    if (aligned_w != width || aligned_h != height) {
        bw_put_bit(&bw, 1u);
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, (aligned_w - width) / 2u);
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, (aligned_h - height) / 2u);
    } else {
        bw_put_bit(&bw, 0u);
    }
    bw_put_ue(&bw, (bit_depth == 10u) ? 2u : 0u);
    bw_put_ue(&bw, (bit_depth == 10u) ? 2u : 0u);
    bw_put_ue(&bw, 4u); /* log2_max_poc_lsb_minus4 */
    bw_put_bit(&bw, 1u);
    bw_put_ue(&bw, 4u);
    bw_put_ue(&bw, 0u);
    bw_put_ue(&bw, 0u);
    bw_put_ue(&bw, 0u); /* log2_min_cb_minus3 */
    bw_put_ue(&bw, 3u); /* log2_diff_max_min_cb */
    bw_put_ue(&bw, 0u); /* log2_min_tb_minus2 */
    bw_put_ue(&bw, 3u); /* log2_diff_max_min_tb */
    bw_put_ue(&bw, 2u);
    bw_put_ue(&bw, 2u);
    bw_put_bit(&bw, 0u); /* scaling_list */
    bw_put_bit(&bw, 1u); /* amp */
    bw_put_bit(&bw, 1u); /* sao */
    bw_put_bit(&bw, 0u); /* pcm */
    bw_put_ue(&bw, 0u);  /* num_short_term_ref_pic_sets */
    bw_put_bit(&bw, 0u); /* long_term_ref_pics */
    bw_put_bit(&bw, 1u); /* sps_temporal_mvp */
    bw_put_bit(&bw, 1u); /* strong_intra_smoothing */
    write_vui_bits_ex(&bw, 1, 1, primaries, transfer, matrix, full_range, 1u);
    return bw.overflow ? 0u : (2u + bw.byte_pos);
}

static size_t build_full_avc_sps_nal(uint8_t *nal, size_t cap,
                                     uint32_t width, uint32_t height, uint32_t bit_depth,
                                     uint32_t fps, uint32_t bitrate_bps, int emit_color,
                                     uint8_t primaries, uint8_t transfer,
                                     uint8_t matrix, uint8_t full_range)
{
    if (cap < 64u) return 0u;
    nal[0] = 0x67u; /* NAL_SPS (idc=3, type=7) */
    struct dijun_bw bw;
    bw_init(&bw, nal + 1u, cap - 1u);
    uint32_t prof = (bit_depth == 10u) ? 110u : 100u; /* High10=110, High=100 */
    uint32_t mb_w = (width + 15u) / 16u;
    uint32_t mb_h = (height + 15u) / 16u;
    uint32_t max_dim = (width >= height) ? width : height;
    uint32_t eff_br = dijun_vpu_clamp_bitrate_ex(bitrate_bps, max_dim, fps);
    uint32_t avc_lvl = select_h264_level_idc(width, height, fps, eff_br);
    bw_put_bits(&bw, prof, 8);
    bw_put_bits(&bw, 0u, 8);
    bw_put_bits(&bw, avc_lvl, 8);
    bw_put_ue(&bw, 0u); /* sps_id */
    bw_put_ue(&bw, 1u); /* chroma_format_idc = 1 (4:2:0) */
    bw_put_ue(&bw, (bit_depth == 10u) ? 2u : 0u);
    bw_put_ue(&bw, (bit_depth == 10u) ? 2u : 0u);
    bw_put_bit(&bw, 0u);
    bw_put_bit(&bw, 0u);
    bw_put_ue(&bw, 0u); /* log2_max_frame_num_minus4 */
    bw_put_ue(&bw, 2u); /* pic_order_cnt_type = 2 */
    bw_put_ue(&bw, 1u); /* max_num_ref_frames */
    bw_put_bit(&bw, 0u);
    bw_put_ue(&bw, mb_w - 1u);
    bw_put_ue(&bw, mb_h - 1u);
    bw_put_bit(&bw, 1u); /* frame_mbs_only_flag */
    bw_put_bit(&bw, 1u); /* direct_8x8_inference_flag */
    if (mb_w * 16u != width || mb_h * 16u != height) {
        bw_put_bit(&bw, 1u);
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, (mb_w * 16u - width) / 2u);
        bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, (mb_h * 16u - height) / 2u);
    } else {
        bw_put_bit(&bw, 0u);
    }
    write_vui_bits_ex(&bw, 0, emit_color, primaries, transfer, matrix, full_range, 1u);
    return bw.overflow ? 0u : (1u + bw.byte_pos);
}

/* Rewrite SPS VUI in Annex-B parameter set header buffer (in-place / bounded).
 * - For H.264: ALWAYS emits bitstream_restriction_flag=1 (max_num_reorder_frames=0,
 *   max_dec_frame_buffering=clamp(max_num_ref_frames,1,16)) to avoid MaxDpbFrames=16
 *   decoder pool expansion; also emits BT.709/HDR colour_description when applicable.
 * - For HEVC: emits colour_description when explicit VUI / HDR / RGB32 BT.709 applies. */
static uint32_t inject_vui_into_stream_hdr(const struct dijun_vpu_hw_session *sess,
                                           int rgb32_bt709_src,
                                           uint8_t *hdr_buf, uint32_t hdr_len, uint32_t max_cap)
{
    if (!sess || !hdr_buf || hdr_len < 6u) return hdr_len;
    int is_hevc = (sess->codec_type == DIJUN_VPU_CODEC_HEVC) ? 1 : 0;
    int emit_color = 1;
    uint8_t vp = sess->hw_vui_primaries;
    uint8_t vt = sess->hw_vui_transfer;
    uint8_t vm = sess->hw_vui_matrix;
    uint8_t vfr = sess->hw_vui_full_range;
    if (!sess->hw_vui_present && sess->hw_hdr_mode == 0u && !sess->hw_hdr_vivid) {
        if (!rgb32_bt709_src && !dijun_vpu_fmt_is_rgb32(sess->color_format)) {
            if (is_hevc) {
                return hdr_len;
            }
            emit_color = 0;
            vp = 2u; vt = 2u; vm = 2u; vfr = 0u;
        } else {
            vp = 1u;  /* BT.709 colour_primaries */
            vt = 1u;  /* BT.709 transfer_characteristics */
            vm = 1u;  /* BT.709 matrix_coeffs */
            vfr = 0u; /* video_full_range_flag = 0 (limited range) */
        }
    } else if (!sess->hw_vui_present) {
        vp = 9u;
        vt = (sess->hw_hdr_mode == 1u) ? 16u : 18u;
        vm = 9u;
        vfr = 0u;
    }

    uint8_t out_buf[1024];
    size_t out_pos = 0u;
    uint32_t bd = (sess->bit_depth == 10u || dijun_vpu_fmt_is_p010(sess->color_format)) ? 10u : 8u;

    size_t i = 0u;
    int modified = 0;
    while (i + 3u < hdr_len) {
        if (!(hdr_buf[i] == 0u && hdr_buf[i + 1u] == 0u &&
              (hdr_buf[i + 2u] == 1u ||
               (i + 4u < hdr_len && hdr_buf[i + 2u] == 0u && hdr_buf[i + 3u] == 1u)))) {
            i++;
            continue;
        }
        size_t sc = (hdr_buf[i + 2u] == 1u) ? 3u : 4u;
        size_t ns = i + sc;
        size_t nend = ns;
        while (nend + 3u < hdr_len) {
            if (hdr_buf[nend] == 0u && hdr_buf[nend + 1u] == 0u &&
                (hdr_buf[nend + 2u] == 1u ||
                 (nend + 4u < hdr_len && hdr_buf[nend + 2u] == 0u && hdr_buf[nend + 3u] == 1u))) {
                break;
            }
            nend++;
        }
        if (nend + 3u >= hdr_len) nend = hdr_len;
        size_t nal_len = nend - ns;
        int is_sps = is_hevc ? (nal_len >= 2u && ((hdr_buf[ns] >> 1) & 0x3Fu) == 33u)
                             : (nal_len >= 1u && (hdr_buf[ns] & 0x1Fu) == 7u);
        if (is_sps) {
            uint8_t new_sps[512];
            size_t new_sps_len = 0u;
            if (is_hevc && nal_len > 8u && nal_len - 2u <= sizeof(new_sps)) {
                uint8_t rbsp[512];
                size_t rlen = enc_unescape_rbsp(hdr_buf + ns + 2u, nal_len - 2u, rbsp, sizeof(rbsp));
                size_t vui_bit = 0u;
                if (find_hevc_sps_vui_flag_bit(rbsp, rlen, &vui_bit) == 0) {
                    new_sps[0] = hdr_buf[ns];
                    new_sps[1] = hdr_buf[ns + 1u];
                    struct dijun_bw bw;
                    bw_init(&bw, new_sps + 2u, sizeof(new_sps) - 2u);
                    for (size_t b = 0u; b < vui_bit; b++) {
                        uint32_t bit = (rbsp[b >> 3] >> (7u - (b & 7u))) & 1u;
                        bw_put_bit(&bw, bit);
                    }
                    write_vui_bits_ex(&bw, 1, emit_color, vp, vt, vm, vfr, 1u);
                    if (!bw.overflow) new_sps_len = 2u + bw.byte_pos;
                }
            } else if (!is_hevc && nal_len > 8u && nal_len - 1u <= sizeof(new_sps)) {
                uint8_t rbsp[512];
                size_t rlen = enc_unescape_rbsp(hdr_buf + ns + 1u, nal_len - 1u, rbsp, sizeof(rbsp));
                size_t vui_bit = 0u;
                uint32_t max_ref = 1u;
                if (find_avc_sps_vui_flag_bit(rbsp, rlen, &vui_bit, &max_ref) == 0) {
                    new_sps[0] = hdr_buf[ns];
                    struct dijun_bw bw;
                    bw_init(&bw, new_sps + 1u, sizeof(new_sps) - 1u);
                    for (size_t b = 0u; b < vui_bit; b++) {
                        uint32_t bit = (rbsp[b >> 3] >> (7u - (b & 7u))) & 1u;
                        bw_put_bit(&bw, bit);
                    }
                    uint32_t dpb_lim = (max_ref >= 1u && max_ref <= 16u) ? max_ref : 1u;
                    write_vui_bits_ex(&bw, 0, emit_color, vp, vt, vm, vfr, dpb_lim);
                    if (!bw.overflow) new_sps_len = 1u + bw.byte_pos;
                }
            } else if (nal_len <= 8u) {
                /* Mock stub SPS -> upgrade to full valid ITU-T SPS + VUI/DPB restriction */
                new_sps_len = is_hevc
                                  ? build_full_hevc_sps_nal(new_sps, sizeof(new_sps),
                                                            sess->width, sess->height, bd,
                                                            sess->fps, sess->bitrate,
                                                            vp, vt, vm, vfr)
                                  : build_full_avc_sps_nal(new_sps, sizeof(new_sps),
                                                           sess->width, sess->height, bd,
                                                           sess->fps, sess->bitrate, emit_color,
                                                           vp, vt, vm, vfr);
            }
            if (new_sps_len > 0u &&
                dijun_emit_annexb_nal_ex(out_buf, sizeof(out_buf), &out_pos,
                                         new_sps, new_sps_len, is_hevc ? 2u : 1u) == 0) {
                modified = 1;
                i = nend;
                continue;
            }
        }
        size_t raw_unit = nend - i;
        if (out_pos + raw_unit > sizeof(out_buf)) return hdr_len;
        memcpy(out_buf + out_pos, hdr_buf + i, raw_unit);
        out_pos += raw_unit;
        i = nend;
    }

    if (modified && out_pos > 4u && out_pos <= max_cap && out_pos <= sizeof(out_buf)) {
        memcpy(hdr_buf, out_buf, out_pos);
        return (uint32_t)out_pos;
    }
    return hdr_len;
}

/* Build Annex-B PREFIX_SEI_NUT (NAL 39 for HEVC, NAL 6 for AVC) carrying CUVA 005
 * ITU-T T.35 HDR Vivid dynamic metadata (country=0x26, provider=0x0004, oriented=0x0005)
 * or HDR10 static MDCV(137)+CLL(144) SEI on IDR frames. */
static size_t build_hdr_prefix_sei_annexb(const struct dijun_vpu_hw_session *sess,
                                          uint32_t fidx, int is_idr,
                                          uint8_t *dst, size_t dst_cap)
{
    if (!sess || !dst || dst_cap < 96u) return 0u;
    int is_hevc = (sess->codec_type == DIJUN_VPU_CODEC_HEVC) ? 1 : 0;
    size_t hdr_b = is_hevc ? 2u : 1u;
    size_t out_pos = 0u;

    if (sess->hw_hdr_vivid) {
        /* CUVA 005 HDR Vivid Registered ITU-T T.35 dynamic metadata payload (20B) */
        static const uint8_t k_cuva_base[20] = {
            0x26u,             /* itu_t_t35_country_code = 0x26 (China) */
            0x00u, 0x04u,      /* terminal_provider_code = 0x0004 (CUVA) */
            0x00u, 0x05u,      /* terminal_provider_oriented_code = 0x0005 (HDR Vivid) */
            0x01u, 0x40u,      /* system_start_code = 0x01, min/max luminance anchor */
            0x07u, 0xD0u,      /* max_display_mastering_luminance = 2000 nits */
            0x03u, 0xE8u,      /* targeted_system_display_maximum_luminance = 1000 nits */
            0x01u, 0x90u,      /* average_maxrgb */
            0x02u, 0x58u,      /* distribution_maxrgb[50%] */
            0x03u, 0x84u,      /* distribution_maxrgb[99%] */
            0x02u, 0x00u,      /* tone_mapping_flag + knee_point */
            0x80u              /* bezier curve anchor */
        };
        uint8_t nal[64];
        size_t npos = 0u;
        if (is_hevc) { nal[npos++] = 0x4Eu; nal[npos++] = 0x01u; } /* NAL 39 PREFIX_SEI_NUT */
        else         { nal[npos++] = 0x06u; }                      /* H.264 SEI */
        nal[npos++] = 0x04u; /* payloadType = 4 (user_data_registered_itu_t_t35) */
        nal[npos++] = (uint8_t)sizeof(k_cuva_base);
        memcpy(nal + npos, k_cuva_base, sizeof(k_cuva_base));
        nal[npos + 11u] = (uint8_t)(0x80u + (fidx & 0x3Fu)); /* per-frame dynamic adaptation */
        npos += sizeof(k_cuva_base);
        nal[npos++] = 0x80u; /* rbsp_trailing_bits */
        (void)dijun_emit_annexb_nal_ex(dst, dst_cap, &out_pos, nal, npos, hdr_b);
    } else if (sess->hw_hdr_mode == 1u && is_idr) {
        /* HDR10 Static MDCV (payloadType=137, 24B) + CLL (payloadType=144, 4B) */
        uint8_t nal[64];
        size_t npos = 0u;
        if (is_hevc) { nal[npos++] = 0x4Eu; nal[npos++] = 0x01u; }
        else         { nal[npos++] = 0x06u; }
        nal[npos++] = 137u;
        nal[npos++] = 24u;
        /* BT.2020 primaries + D65 white point + 1000 nits max / 0.005 nits min */
        static const uint8_t k_mdcv[24] = {
            0x21u, 0x34u, 0x72u, 0xEEu, 0x1Du, 0x4Cu, 0x0Bu, 0xB8u,
            0x86u, 0xC4u, 0x19u, 0x96u, 0x3Du, 0x13u, 0x40u, 0x42u,
            0x00u, 0x98u, 0x96u, 0x80u, 0x00u, 0x00u, 0x00u, 0x32u
        };
        memcpy(nal + npos, k_mdcv, 24u);
        npos += 24u;
        nal[npos++] = 144u;
        nal[npos++] = 4u;
        nal[npos++] = 0x03u; nal[npos++] = 0xE8u; /* MaxCLL = 1000 */
        nal[npos++] = 0x01u; nal[npos++] = 0x90u; /* MaxFALL = 400 */
        nal[npos++] = 0x80u;
        (void)dijun_emit_annexb_nal_ex(dst, dst_cap, &out_pos, nal, npos, hdr_b);
    }
    return out_pos;
}

/* Find byte offset of first VCL slice start code (00 00 00 01 / 00 00 01) inside Annex-B AU */
static size_t find_first_vcl_start_offset(const uint8_t *bs, size_t len, uint32_t codec_type)
{
    size_t i = 0u;
    while (i + 4u < len) {
        size_t sc = 0u;
        if (bs[i] == 0u && bs[i + 1u] == 0u && bs[i + 2u] == 1u) sc = 3u;
        else if (bs[i] == 0u && bs[i + 1u] == 0u && bs[i + 2u] == 0u && bs[i + 3u] == 1u) sc = 4u;
        if (sc > 0u && i + sc < len) {
            uint8_t b0 = bs[i + sc];
            if (codec_type == DIJUN_VPU_CODEC_HEVC) {
                uint8_t nut = (b0 >> 1) & 0x3Fu;
                if (nut <= 31u) return i;
            } else {
                uint8_t nut = b0 & 0x1Fu;
                if (nut >= 1u && nut <= 5u) return i;
            }
            i += sc;
            continue;
        }
        i++;
    }
    return len;
}

/* + Mod04 C6 Screen Recording Fast-Path:
 * Single-pass fused 2-row AArch64 NEON + bit-exact scalar (max_diff == 0) ITU-R BT.709
 * Limited-Range RGBA_8888 / RGBX_8888 / BGRA_8888 / BGRX_8888 -> NV12 (Alpha/X ignored).
 * Cuts RGB source memory read bandwidth in half vs separate Y and UV passes. */
static inline uint8_t bt709_y_u8(uint32_t r, uint32_t g, uint32_t b)
{
    uint32_t yv = ((47u * r + 157u * g + 16u * b + 128u) >> 8) + 16u;
    return (uint8_t)(yv > 235u ? 235u : yv);
}

static inline void bt709_uv_2x2_scalar(const uint8_t *p00, const uint8_t *p01,
                                       const uint8_t *p10, const uint8_t *p11,
                                       uint32_t r_off, uint32_t b_off,
                                       uint8_t *out_u, uint8_t *out_v)
{
    uint32_t r = ((uint32_t)p00[r_off] + p01[r_off] + p10[r_off] + p11[r_off] + 2u) >> 2;
    uint32_t g = ((uint32_t)p00[1] + p01[1] + p10[1] + p11[1] + 2u) >> 2;
    uint32_t b = ((uint32_t)p00[b_off] + p01[b_off] + p10[b_off] + p11[b_off] + 2u) >> 2;
    /* Exact algebraic identity with ((-26*r - 86*g + 112*b + 128) >> 8) + 128 in unsigned 16/32-bit:
     * range [4336, 61456] -> [16, 240] with zero negative shift and zero wraparound. */
    uint32_t u = (32896u + 112u * b - 26u * r - 86u * g) >> 8;
    uint32_t v = (32896u + 112u * r - 102u * g - 10u * b) >> 8;
    if (u < 16u) u = 16u; else if (u > 240u) u = 240u;
    if (v < 16u) v = 16u; else if (v > 240u) v = 240u;
    *out_u = (uint8_t)u;
    *out_v = (uint8_t)v;
}

#if defined(__aarch64__)
static inline void enc_copy_64b_burst(uint8_t *restrict dst, const uint8_t *restrict src)
{
    uint8x16_t v0 = vld1q_u8(src + 0u);
    uint8x16_t v1 = vld1q_u8(src + 16u);
    uint8x16_t v2 = vld1q_u8(src + 32u);
    uint8x16_t v3 = vld1q_u8(src + 48u);
    vst1q_u8(dst + 0u, v0);
    vst1q_u8(dst + 16u, v1);
    vst1q_u8(dst + 32u, v2);
    vst1q_u8(dst + 48u, v3);
}

static inline void enc_copy_256b_burst(uint8_t *restrict dst, const uint8_t *restrict src)
{
    enc_copy_64b_burst(dst + 0u,   src + 0u);
    enc_copy_64b_burst(dst + 64u,  src + 64u);
    enc_copy_64b_burst(dst + 128u, src + 128u);
    enc_copy_64b_burst(dst + 192u, src + 192u);
}

static inline void enc_rgb32_16px_bt709_neon(const uint8_t *restrict s0,
                                             const uint8_t *restrict s1,
                                             int is_bgra,
                                             uint8_t *restrict out_y0,
                                             uint8_t *restrict out_y1,
                                             uint8_t *restrict out_uv,
                                             uint8x8_t w_r8, uint8x8_t w_g8, uint8x8_t w_b8,
                                             uint8x16_t w_r16, uint8x16_t w_g16, uint8x16_t w_b16,
                                             uint8x8_t y_off8, uint16x8_t uv_bias)
{
    uint8x16x4_t top = vld4q_u8(s0);
    uint8x16x4_t bot = vld4q_u8(s1);
    uint8x16_t rt = is_bgra ? top.val[2] : top.val[0];
    uint8x16_t gt = top.val[1];
    uint8x16_t bt = is_bgra ? top.val[0] : top.val[2];
    uint8x16_t rb = is_bgra ? bot.val[2] : bot.val[0];
    uint8x16_t gb = bot.val[1];
    uint8x16_t bb = is_bgra ? bot.val[0] : bot.val[2];

    uint16x8_t y0_lo = vmlal_u8(vmlal_u8(vmull_u8(vget_low_u8(rt), w_r8),
                                         vget_low_u8(gt), w_g8),
                                vget_low_u8(bt), w_b8);
    uint16x8_t y0_hi = vmlal_high_u8(vmlal_high_u8(vmull_high_u8(rt, w_r16),
                                                   gt, w_g16),
                                     bt, w_b16);
    uint8x16_t y0 = vcombine_u8(vadd_u8(vrshrn_n_u16(y0_lo, 8), y_off8),
                                vadd_u8(vrshrn_n_u16(y0_hi, 8), y_off8));
    vst1q_u8(out_y0, y0);

    uint16x8_t y1_lo = vmlal_u8(vmlal_u8(vmull_u8(vget_low_u8(rb), w_r8),
                                         vget_low_u8(gb), w_g8),
                                vget_low_u8(bb), w_b8);
    uint16x8_t y1_hi = vmlal_high_u8(vmlal_high_u8(vmull_high_u8(rb, w_r16),
                                                   gb, w_g16),
                                     bb, w_b16);
    uint8x16_t y1 = vcombine_u8(vadd_u8(vrshrn_n_u16(y1_lo, 8), y_off8),
                                vadd_u8(vrshrn_n_u16(y1_hi, 8), y_off8));
    vst1q_u8(out_y1, y1);

    /* Exact 2x2 rounded box filter: (p00 + p01 + p10 + p11 + 2) >> 2 */
    uint16x8_t r_avg = vrshrq_n_u16(vpadalq_u8(vpaddlq_u8(rt), rb), 2);
    uint16x8_t g_avg = vrshrq_n_u16(vpadalq_u8(vpaddlq_u8(gt), gb), 2);
    uint16x8_t b_avg = vrshrq_n_u16(vpadalq_u8(vpaddlq_u8(bt), bb), 2);

    uint16x8_t u_acc = vmlsq_n_u16(vmlsq_n_u16(vmlaq_n_u16(uv_bias, b_avg, 112u),
                                               r_avg, 26u),
                                   g_avg, 86u);
    uint16x8_t v_acc = vmlsq_n_u16(vmlsq_n_u16(vmlaq_n_u16(uv_bias, r_avg, 112u),
                                               g_avg, 102u),
                                   b_avg, 10u);
    uint8x8x2_t uv_pair;
    uv_pair.val[0] = vshrn_n_u16(u_acc, 8);
    uv_pair.val[1] = vshrn_n_u16(v_acc, 8);
    vst2_u8(out_uv, uv_pair);
}
#endif

static inline void enc_fill_row_pad(uint8_t *restrict dst, uint8_t val, size_t n)
{
    size_t i = 0u;
#if defined(__aarch64__)
    if (n >= 16u) {
        uint8x16_t v = vdupq_n_u8(val);
        for (; i + 64u <= n; i += 64u) {
            vst1q_u8(dst + i + 0u,  v);
            vst1q_u8(dst + i + 16u, v);
            vst1q_u8(dst + i + 32u, v);
            vst1q_u8(dst + i + 48u, v);
            /* Block LLVM LoopIdiomRecognize from folding into bl memset@plt,
             * which would spill/reload all NEON constant vectors every row-pair. */
            __asm__ volatile("" : "+m"(*(uint8_t (*)[64])(dst + i)));
        }
        for (; i + 16u <= n; i += 16u) {
            vst1q_u8(dst + i, v);
            __asm__ volatile("" : "+m"(*(uint8_t (*)[16])(dst + i)));
        }
    }
    size_t rem = n - i;
    if (rem > 0u) {
        uint64_t pat = (uint64_t)val * 0x0101010101010101ULL;
        if (rem & 8u) { memcpy(dst + i, &pat, 8u); i += 8u; }
        if (rem & 4u) { memcpy(dst + i, &pat, 4u); i += 4u; }
        if (rem & 2u) { memcpy(dst + i, &pat, 2u); i += 2u; }
        if (rem & 1u) { dst[i] = val; }
    }
#else
    if (n > 0u) {
        memset(dst, (int)val, n);
    }
    (void)i;
#endif
}

#if defined(__GNUC__) || defined(__clang__)
#define DIJUN_ENC_ALWAYS_INLINE static inline __attribute__((always_inline))
#define DIJUN_ENC_NOINLINE      static __attribute__((noinline))
#else
#define DIJUN_ENC_ALWAYS_INLINE static inline
#define DIJUN_ENC_NOINLINE      static
#endif

DIJUN_ENC_ALWAYS_INLINE void convert_rgb32_to_nv12_bt709_rows_impl(const uint8_t *restrict src_rgb,
                                                         uint32_t src_stride_b,
                                                         int is_bgra,
                                                         uint32_t width,
                                                         uint32_t cy_begin,
                                                         uint32_t cy_end,
                                                         uint8_t *restrict dst_y,
                                                         uint8_t *restrict dst_uv,
                                                         uint32_t dst_stride_b,
                                                         int inline_row_pad)
{
    const uint32_t r_off = is_bgra ? 2u : 0u;
    const uint32_t b_off = is_bgra ? 0u : 2u;
    const uint32_t cw = width / 2u;
    const uint32_t uv_valid_b = cw * 2u;
    const size_t y_pad_b = (inline_row_pad && dst_stride_b > width)
                               ? (size_t)(dst_stride_b - width) : 0u;
    const size_t uv_pad_b = (inline_row_pad && dst_stride_b > uv_valid_b)
                                ? (size_t)(dst_stride_b - uv_valid_b) : 0u;
#if defined(__aarch64__)
    const uint8x8_t  w_r8   = vdup_n_u8(47u);
    const uint8x8_t  w_g8   = vdup_n_u8(157u);
    const uint8x8_t  w_b8   = vdup_n_u8(16u);
    const uint8x16_t w_r16  = vdupq_n_u8(47u);
    const uint8x16_t w_g16  = vdupq_n_u8(157u);
    const uint8x16_t w_b16  = vdupq_n_u8(16u);
    const uint8x8_t  y_off8 = vdup_n_u8(16u);
    const uint16x8_t uv_bias = vdupq_n_u16(32896u);
    /* Stage 256B (4x64B cache lines) per row in L1 so Normal-NC/WC DMA-BUF reads emit
     * contiguous 64B ldp bursts instead of alternating cross-row ld4 transactions, and
     * flush complete 64B WC cache lines for dy0 / dy1 / duv without st2 interleaving. */
    __attribute__((aligned(64))) uint8_t tmp0[256];
    __attribute__((aligned(64))) uint8_t tmp1[256];
    __attribute__((aligned(64))) uint8_t oy0[64];
    __attribute__((aligned(64))) uint8_t oy1[64];
    __attribute__((aligned(64))) uint8_t ouv[64];
#endif

    for (uint32_t cy = cy_begin; cy < cy_end; cy++) {
        const uint8_t *restrict r0 = src_rgb + (size_t)(cy * 2u) * src_stride_b;
        const uint8_t *restrict r1 = r0 + src_stride_b;
        uint8_t *restrict dy0 = dst_y + (size_t)(cy * 2u) * dst_stride_b;
        uint8_t *restrict dy1 = dy0 + dst_stride_b;
        uint8_t *restrict duv = dst_uv + (size_t)cy * dst_stride_b;
        uint32_t x = 0u;
#if defined(__aarch64__)
        for (; x + 64u <= width; x += 64u) {
            enc_copy_256b_burst(tmp0, r0 + (size_t)x * 4u);
            enc_copy_256b_burst(tmp1, r1 + (size_t)x * 4u);
            __asm__ volatile("" : "+m"(tmp0), "+m"(tmp1) : : "memory");
            for (uint32_t k = 0u; k < 64u; k += 16u) {
                enc_rgb32_16px_bt709_neon(tmp0 + k * 4u, tmp1 + k * 4u, is_bgra,
                                          oy0 + k, oy1 + k, ouv + k,
                                          w_r8, w_g8, w_b8, w_r16, w_g16, w_b16,
                                          y_off8, uv_bias);
            }
            __asm__ volatile("" : "+m"(oy0), "+m"(oy1), "+m"(ouv) : : "memory");
            enc_copy_64b_burst(dy0 + x, oy0);
            enc_copy_64b_burst(dy1 + x, oy1);
            enc_copy_64b_burst(duv + x, ouv);
        }
        for (; x + 16u <= width; x += 16u) {
            enc_copy_64b_burst(tmp0, r0 + (size_t)x * 4u);
            enc_copy_64b_burst(tmp1, r1 + (size_t)x * 4u);
            __asm__ volatile("" : "+m"(tmp0), "+m"(tmp1) : : "memory");
            enc_rgb32_16px_bt709_neon(tmp0, tmp1, is_bgra,
                                      oy0, oy1, ouv,
                                      w_r8, w_g8, w_b8, w_r16, w_g16, w_b16,
                                      y_off8, uv_bias);
            __asm__ volatile("" : "+m"(oy0), "+m"(oy1), "+m"(ouv) : : "memory");
            vst1q_u8(dy0 + x, vld1q_u8(oy0));
            vst1q_u8(dy1 + x, vld1q_u8(oy1));
            vst1q_u8(duv + x, vld1q_u8(ouv));
        }
#if defined(__clang__)
#pragma clang loop vectorize(disable) interleave(disable)
#endif
#endif
        for (uint32_t cx = x / 2u; cx < cw; cx++) {
            const uint8_t *p00 = r0 + (size_t)(cx * 2u) * 4u;
            const uint8_t *p01 = p00 + 4u;
            const uint8_t *p10 = r1 + (size_t)(cx * 2u) * 4u;
            const uint8_t *p11 = p10 + 4u;
            dy0[cx * 2u]      = bt709_y_u8(p00[r_off], p00[1], p00[b_off]);
            dy0[cx * 2u + 1u] = bt709_y_u8(p01[r_off], p01[1], p01[b_off]);
            dy1[cx * 2u]      = bt709_y_u8(p10[r_off], p10[1], p10[b_off]);
            dy1[cx * 2u + 1u] = bt709_y_u8(p11[r_off], p11[1], p11[b_off]);
            bt709_uv_2x2_scalar(p00, p01, p10, p11, r_off, b_off,
                                &duv[cx * 2u], &duv[cx * 2u + 1u]);
        }
        if ((width & 1u) != 0u) {
            uint32_t lx = width - 1u;
            const uint8_t *p0 = r0 + (size_t)lx * 4u;
            const uint8_t *p1 = r1 + (size_t)lx * 4u;
            dy0[lx] = bt709_y_u8(p0[r_off], p0[1], p0[b_off]);
            dy1[lx] = bt709_y_u8(p1[r_off], p1[1], p1[b_off]);
        }
        if (y_pad_b > 0u) {
            enc_fill_row_pad(dy0 + width, 0x00u, y_pad_b);
            enc_fill_row_pad(dy1 + width, 0x00u, y_pad_b);
        }
        if (uv_pad_b > 0u) {
            enc_fill_row_pad(duv + uv_valid_b, 0x80u, uv_pad_b);
        }
    }
}

static void convert_rgb32_to_nv12_bt709_odd_last_row(const uint8_t *restrict src_rgb,
                                                     uint32_t src_stride_b,
                                                     int is_bgra,
                                                     uint32_t width, uint32_t height,
                                                     uint8_t *restrict dst_y,
                                                     uint32_t dst_stride_b,
                                                     int inline_row_pad)
{
    if ((height & 1u) == 0u) return;
    const uint32_t r_off = is_bgra ? 2u : 0u;
    const uint32_t b_off = is_bgra ? 0u : 2u;
    uint32_t ly = height - 1u;
    const uint8_t *restrict srow = src_rgb + (size_t)ly * src_stride_b;
    uint8_t *restrict dy = dst_y + (size_t)ly * dst_stride_b;
    uint32_t x = 0u;
#if defined(__aarch64__)
    const uint8x8_t  w_r8   = vdup_n_u8(47u);
    const uint8x8_t  w_g8   = vdup_n_u8(157u);
    const uint8x8_t  w_b8   = vdup_n_u8(16u);
    const uint8x16_t w_r16  = vdupq_n_u8(47u);
    const uint8x16_t w_g16  = vdupq_n_u8(157u);
    const uint8x16_t w_b16  = vdupq_n_u8(16u);
    const uint8x8_t  y_off8 = vdup_n_u8(16u);
    __attribute__((aligned(64))) uint8_t tmp[64];
    for (; x + 16u <= width; x += 16u) {
        enc_copy_64b_burst(tmp, srow + (size_t)x * 4u);
        __asm__ volatile("" : "+m"(tmp) : : "memory");
        uint8x16x4_t px = vld4q_u8(tmp);
        uint8x16_t r = is_bgra ? px.val[2] : px.val[0];
        uint8x16_t g = px.val[1];
        uint8x16_t b = is_bgra ? px.val[0] : px.val[2];
        uint16x8_t y_lo = vmlal_u8(vmlal_u8(vmull_u8(vget_low_u8(r), w_r8),
                                            vget_low_u8(g), w_g8),
                                   vget_low_u8(b), w_b8);
        uint16x8_t y_hi = vmlal_high_u8(vmlal_high_u8(vmull_high_u8(r, w_r16),
                                                      g, w_g16),
                                        b, w_b16);
        vst1q_u8(dy + x, vcombine_u8(vadd_u8(vrshrn_n_u16(y_lo, 8), y_off8),
                                     vadd_u8(vrshrn_n_u16(y_hi, 8), y_off8)));
    }
#if defined(__clang__)
#pragma clang loop vectorize(disable) interleave(disable)
#endif
#endif
    for (; x < width; x++) {
        const uint8_t *p = srow + (size_t)x * 4u;
        dy[x] = bt709_y_u8(p[r_off], p[1], p[b_off]);
    }
    if (inline_row_pad && dst_stride_b > width) {
        enc_fill_row_pad(dy + width, 0x00u, (size_t)(dst_stride_b - width));
    }
}

DIJUN_ENC_NOINLINE void convert_rgb32_to_nv12_bt709_rows_rgba(const uint8_t *src_rgb,
                                                              uint32_t src_stride_b,
                                                              uint32_t width,
                                                              uint32_t cy_begin, uint32_t cy_end,
                                                              uint8_t *dst_y, uint8_t *dst_uv,
                                                              uint32_t dst_stride_b,
                                                              int inline_row_pad)
{
    convert_rgb32_to_nv12_bt709_rows_impl(src_rgb, src_stride_b, 0, width,
                                          cy_begin, cy_end, dst_y, dst_uv,
                                          dst_stride_b, inline_row_pad);
}

DIJUN_ENC_NOINLINE void convert_rgb32_to_nv12_bt709_rows_bgra(const uint8_t *src_rgb,
                                                              uint32_t src_stride_b,
                                                              uint32_t width,
                                                              uint32_t cy_begin, uint32_t cy_end,
                                                              uint8_t *dst_y, uint8_t *dst_uv,
                                                              uint32_t dst_stride_b,
                                                              int inline_row_pad)
{
    convert_rgb32_to_nv12_bt709_rows_impl(src_rgb, src_stride_b, 1, width,
                                          cy_begin, cy_end, dst_y, dst_uv,
                                          dst_stride_b, inline_row_pad);
}

static void convert_rgb32_to_nv12_bt709_rows(const uint8_t *src_rgb, uint32_t src_stride_b,
                                             int is_bgra, uint32_t width,
                                             uint32_t cy_begin, uint32_t cy_end,
                                             uint8_t *dst_y, uint8_t *dst_uv,
                                             uint32_t dst_stride_b, int inline_row_pad)
{
    if (cy_begin >= cy_end || width == 0u) return;
    if (is_bgra) {
        convert_rgb32_to_nv12_bt709_rows_bgra(src_rgb, src_stride_b, width,
                                              cy_begin, cy_end, dst_y, dst_uv,
                                              dst_stride_b, inline_row_pad);
    } else {
        convert_rgb32_to_nv12_bt709_rows_rgba(src_rgb, src_stride_b, width,
                                              cy_begin, cy_end, dst_y, dst_uv,
                                              dst_stride_b, inline_row_pad);
    }
}

static void convert_rgb32_to_nv12_bt709(const uint8_t *src_rgb, uint32_t src_stride_b,
                                        int is_bgra, uint32_t width, uint32_t height,
                                        uint8_t *dst_y, uint8_t *dst_uv, uint32_t dst_stride_b)
{
    convert_rgb32_to_nv12_bt709_rows(src_rgb, src_stride_b, is_bgra, width,
                                     0u, height / 2u, dst_y, dst_uv, dst_stride_b, 0);
    convert_rgb32_to_nv12_bt709_odd_last_row(src_rgb, src_stride_b, is_bgra, width, height,
                                             dst_y, dst_stride_b, 0);
}

#define DIJUN_RGB_CSC_MAX_HELPERS 5u /* 1 caller + up to 5 helpers = 6 threads */

struct dijun_rgb_csc_job {
    const uint8_t *src_rgb;
    uint8_t       *dst_y;
    uint8_t       *dst_uv;
    uint32_t       src_stride_b;
    uint32_t       dst_stride_b;
    uint32_t       width;
    uint32_t       ch;
    uint32_t       chunk;
    int            is_bgra;
    int            inline_row_pad;
};

struct dijun_rgb_csc_pool {
    pthread_mutex_t          mu;
    pthread_cond_t           work_cv;
    pthread_cond_t           done_cv;
    pthread_t                helpers[DIJUN_RGB_CSC_MAX_HELPERS];
    uint32_t                 n_helpers;
    uint64_t                 gen;
    uint32_t                 done_rem;
    int                      stop;
    struct dijun_rgb_csc_job job;
    uint32_t                 next_cy;
};

static inline uint64_t enc_mono_now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void rgb_csc_run_chunks(struct dijun_rgb_csc_pool *pool,
                               const struct dijun_rgb_csc_job *j)
{
    for (;;) {
        uint32_t cy0 = __atomic_fetch_add(&pool->next_cy, j->chunk, __ATOMIC_RELAXED);
        if (cy0 >= j->ch) break;
        uint32_t rem = j->ch - cy0;
        uint32_t cy1 = cy0 + ((rem < j->chunk) ? rem : j->chunk);
        convert_rgb32_to_nv12_bt709_rows(j->src_rgb, j->src_stride_b, j->is_bgra,
                                         j->width, cy0, cy1,
                                         j->dst_y, j->dst_uv, j->dst_stride_b,
                                         j->inline_row_pad);
    }
}

static void *rgb_csc_worker_main(void *arg)
{
    struct dijun_rgb_csc_pool *pool = (struct dijun_rgb_csc_pool *)arg;
    uint64_t seen_gen = 0ULL;
    for (;;) {
        struct dijun_rgb_csc_job local_job;
        pthread_mutex_lock(&pool->mu);
        while (!pool->stop && pool->gen == seen_gen) {
            pthread_cond_wait(&pool->work_cv, &pool->mu);
        }
        if (pool->stop) {
            pthread_mutex_unlock(&pool->mu);
            break;
        }
        seen_gen = pool->gen;
        local_job = pool->job;
        pthread_mutex_unlock(&pool->mu);

        rgb_csc_run_chunks(pool, &local_job);

        pthread_mutex_lock(&pool->mu);
        if (pool->done_rem > 0u) {
            pool->done_rem--;
            if (pool->done_rem == 0u) {
                pthread_cond_signal(&pool->done_cv);
            }
        }
        pthread_mutex_unlock(&pool->mu);
    }
    return NULL;
}

static void rgb_csc_pool_destroy(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->rgb_csc_pool) return;
    struct dijun_rgb_csc_pool *pool = sess->rgb_csc_pool;
    sess->rgb_csc_pool = NULL;
    pthread_mutex_lock(&pool->mu);
    pool->stop = 1;
    pthread_cond_broadcast(&pool->work_cv);
    pthread_mutex_unlock(&pool->mu);
    for (uint32_t i = 0u; i < pool->n_helpers; i++) {
        (void)pthread_join(pool->helpers[i], NULL);
    }
    pthread_cond_destroy(&pool->done_cv);
    pthread_cond_destroy(&pool->work_cv);
    pthread_mutex_destroy(&pool->mu);
    free(pool);
}

static struct dijun_rgb_csc_pool *rgb_csc_pool_ensure(struct dijun_vpu_hw_session *sess,
                                                      uint32_t want_helpers)
{
    if (!sess || want_helpers == 0u) return NULL;
    if (want_helpers > DIJUN_RGB_CSC_MAX_HELPERS) want_helpers = DIJUN_RGB_CSC_MAX_HELPERS;
    if (sess->rgb_csc_pool) return sess->rgb_csc_pool;

    struct dijun_rgb_csc_pool *pool = (struct dijun_rgb_csc_pool *)calloc(1u, sizeof(*pool));
    if (!pool) return NULL;
    if (pthread_mutex_init(&pool->mu, NULL) != 0) {
        free(pool);
        return NULL;
    }
    if (pthread_cond_init(&pool->work_cv, NULL) != 0) {
        pthread_mutex_destroy(&pool->mu);
        free(pool);
        return NULL;
    }
    if (pthread_cond_init(&pool->done_cv, NULL) != 0) {
        pthread_cond_destroy(&pool->work_cv);
        pthread_mutex_destroy(&pool->mu);
        free(pool);
        return NULL;
    }
    for (uint32_t i = 0u; i < want_helpers; i++) {
        if (pthread_create(&pool->helpers[pool->n_helpers], NULL, rgb_csc_worker_main, pool) == 0) {
            pool->n_helpers++;
        } else {
            break;
        }
    }
    if (pool->n_helpers == 0u) {
        pthread_cond_destroy(&pool->done_cv);
        pthread_cond_destroy(&pool->work_cv);
        pthread_mutex_destroy(&pool->mu);
        free(pool);
        return NULL;
    }
    sess->rgb_csc_pool = pool;
    return pool;
}

static uint32_t convert_rgb32_to_nv12_bt709_sess(struct dijun_vpu_hw_session *sess,
                                                 const uint8_t *src_rgb, uint32_t src_stride_b,
                                                 int is_bgra, uint32_t width, uint32_t height,
                                                 uint8_t *dst_y, uint8_t *dst_uv,
                                                 uint32_t dst_stride_b, uint32_t slice_h)
{
    uint32_t clamp_h = (height <= slice_h) ? height : slice_h;
    uint32_t ch = clamp_h / 2u;
    uint64_t px = (uint64_t)width * (uint64_t)clamp_h;
    uint32_t threads_used = 1u;
    struct dijun_rgb_csc_pool *pool = NULL;

    if (sess && px >= 262144ULL && ch >= 32u) {
        long onln = sysconf(_SC_NPROCESSORS_ONLN);
        uint32_t ncpu = (onln > 1L) ? (uint32_t)onln : 1u;
        uint32_t target_tot = (px >= 2000000ULL) ? 6u : 4u;
        if (target_tot > ncpu) target_tot = ncpu;
        if (target_tot > 1u) {
            pool = rgb_csc_pool_ensure(sess, target_tot - 1u);
        }
    }

    if (pool && pool->n_helpers > 0u) {
        threads_used = pool->n_helpers + 1u;
        uint32_t chunk = 32u;
        if (ch < threads_used * 32u) {
            chunk = ch / (threads_used * 2u);
            if (chunk < 8u) chunk = 8u;
        }
        struct dijun_rgb_csc_job j;
        j.src_rgb = src_rgb;
        j.dst_y = dst_y;
        j.dst_uv = dst_uv;
        j.src_stride_b = src_stride_b;
        j.dst_stride_b = dst_stride_b;
        j.width = width;
        j.ch = ch;
        j.chunk = chunk;
        j.is_bgra = is_bgra ? 1 : 0;
        j.inline_row_pad = 1;

        pthread_mutex_lock(&pool->mu);
        pool->job = j;
        __atomic_store_n(&pool->next_cy, 0u, __ATOMIC_RELAXED);
        pool->done_rem = pool->n_helpers;
        pool->gen++;
        pthread_cond_broadcast(&pool->work_cv);
        pthread_mutex_unlock(&pool->mu);

        rgb_csc_run_chunks(pool, &j);
        convert_rgb32_to_nv12_bt709_odd_last_row(src_rgb, src_stride_b, is_bgra,
                                                 width, clamp_h, dst_y, dst_stride_b, 1);
        if (slice_h > clamp_h) {
            memset(dst_y + (size_t)clamp_h * dst_stride_b, 0x00,
                   (size_t)(slice_h - clamp_h) * dst_stride_b);
        }
        uint32_t slice_uv_h = slice_h / 2u;
        if (slice_uv_h > ch) {
            memset(dst_uv + (size_t)ch * dst_stride_b, 0x80,
                   (size_t)(slice_uv_h - ch) * dst_stride_b);
        }

        pthread_mutex_lock(&pool->mu);
        while (pool->done_rem > 0u) {
            pthread_cond_wait(&pool->done_cv, &pool->mu);
        }
        pthread_mutex_unlock(&pool->mu);
        return threads_used;
    }

    convert_rgb32_to_nv12_bt709_rows(src_rgb, src_stride_b, is_bgra, width,
                                     0u, ch, dst_y, dst_uv, dst_stride_b, 1);
    convert_rgb32_to_nv12_bt709_odd_last_row(src_rgb, src_stride_b, is_bgra,
                                             width, clamp_h, dst_y, dst_stride_b, 1);
    if (slice_h > clamp_h) {
        memset(dst_y + (size_t)clamp_h * dst_stride_b, 0x00,
               (size_t)(slice_h - clamp_h) * dst_stride_b);
    }
    uint32_t slice_uv_h = slice_h / 2u;
    if (slice_uv_h > ch) {
        memset(dst_uv + (size_t)ch * dst_stride_b, 0x80,
               (size_t)(slice_uv_h - ch) * dst_stride_b);
    }
    return 1u;
}

/* Pad only trailing alignment columns/rows of linear Y/UV DMA buffer (zero full-frame memset).
 * Y padding = 0x00, 8-bit UV padding = 0x80 (neutral gray, eliminates green border),
 * 10-bit P010 UV padding = 0x8000 (MSB-aligned 512 << 6 neutral chroma). */
static void fill_yuv420sp_padding(uint8_t *dst_y, uint8_t *dst_uv,
                                  uint32_t valid_y_row_b, uint32_t valid_uv_row_b,
                                  uint32_t valid_h, uint32_t dst_stride_b,
                                  uint32_t slice_h, int is_p010)
{
    uint32_t clamp_h = (valid_h <= slice_h) ? valid_h : slice_h;
    if (dst_stride_b > valid_y_row_b) {
        size_t pad_b = (size_t)(dst_stride_b - valid_y_row_b);
        for (uint32_t y = 0u; y < clamp_h; y++) {
            memset(dst_y + (size_t)y * dst_stride_b + valid_y_row_b, 0x00, pad_b);
        }
    }
    if (slice_h > clamp_h) {
        memset(dst_y + (size_t)clamp_h * dst_stride_b, 0x00,
               (size_t)(slice_h - clamp_h) * dst_stride_b);
    }
    uint32_t valid_uv_h = clamp_h / 2u;
    uint32_t slice_uv_h = slice_h / 2u;
    if (!is_p010) {
        if (dst_stride_b > valid_uv_row_b) {
            size_t pad_b = (size_t)(dst_stride_b - valid_uv_row_b);
            for (uint32_t cy = 0u; cy < valid_uv_h; cy++) {
                memset(dst_uv + (size_t)cy * dst_stride_b + valid_uv_row_b, 0x80, pad_b);
            }
        }
        if (slice_uv_h > valid_uv_h) {
            memset(dst_uv + (size_t)valid_uv_h * dst_stride_b, 0x80,
                   (size_t)(slice_uv_h - valid_uv_h) * dst_stride_b);
        }
    } else {
        uint32_t pad_off = (valid_uv_row_b + 1u) & ~1u;
        if (dst_stride_b > pad_off) {
            for (uint32_t cy = 0u; cy < valid_uv_h; cy++) {
                uint8_t *row = dst_uv + (size_t)cy * dst_stride_b;
                for (uint32_t bx = pad_off; bx + 1u < dst_stride_b; bx += 2u) {
                    row[bx] = 0x00u;
                    row[bx + 1u] = 0x80u;
                }
            }
        }
        for (uint32_t cy = valid_uv_h; cy < slice_uv_h; cy++) {
            uint8_t *row = dst_uv + (size_t)cy * dst_stride_b;
            for (uint32_t bx = 0u; bx + 1u < dst_stride_b; bx += 2u) {
                row[bx] = 0x00u;
                row[bx + 1u] = 0x80u;
            }
        }
    }
}

/* Check whether an Annex-B buffer already contains SPS/VPS parameter sets */
static int annexb_has_param_sets(const uint8_t *bs, size_t len, uint32_t codec_type)
{
    if (!bs || len < 5u) return 0;
    for (size_t i = 0u; i + 4u < len; i++) {
        size_t hdr_n = 0u;
        if (bs[i] == 0u && bs[i + 1u] == 0u && bs[i + 2u] == 1u) {
            hdr_n = 3u;
        } else if (i + 5u <= len && bs[i] == 0u && bs[i + 1u] == 0u &&
                   bs[i + 2u] == 0u && bs[i + 3u] == 1u) {
            hdr_n = 4u;
        }
        if (hdr_n == 0u) continue;
        uint8_t b0 = bs[i + hdr_n];
        if (codec_type == DIJUN_VPU_CODEC_HEVC) {
            uint8_t nut = (uint8_t)((b0 >> 1) & 0x3Fu);
            if (nut == 32u || nut == 33u) return 1; /* VPS or SPS */
        } else {
            uint8_t nut = (uint8_t)(b0 & 0x1Fu);
            if (nut == 7u) return 1; /* H.264 SPS */
        }
        i += hdr_n;
    }
    return 0;
}

static void fill_ewl_param_v2(uint8_t ewl_param[48], const struct dijun_vpu_hw_ops *hw,
                              uint32_t vc_codec)
{
    memset(ewl_param, 0, 48u);
    uint32_t ctype = (hw && hw->vcenc_get_client_type)
                         ? hw->vcenc_get_client_type((int)vc_codec)
                         : dijun_vcenc_default_client_type(vc_codec);
    uint32_t slice_idx = 1u;
    memcpy(ewl_param + 0x00u, &ctype, 4u);
    memcpy(ewl_param + 0x28u, &slice_idx, 4u);
}

/* SPEC §2.2.(3) + R4/R5 Exact VCEncConfig builder (verified against OS4
 * libvpuenc.so::VCEncInit @ 0x65284..0x67e4c, SetParameter @ 0x69214..0x6a22c,
 * & libvpusdk.so::vce_init_video @ 0x29418..0x29998 / vce_default_opts_video @ 0x52cd8).
 * Caller MUST keep tile_w[1] and tile_h[1] alive across VCEncInit(). */
static void fill_vcenc_config_v2(uint8_t *cfg, uint32_t vc_codec,
                                 uint32_t width, uint32_t height,
                                 uint32_t fps, uint32_t bitrate_bps, uint32_t color_fmt,
                                 uint32_t tile_w[1], uint32_t tile_h[1])
{
    memset(cfg, 0, DIJUN_VCENC_CFG_ALLOC_BYTES);
    uint8_t  flags_batch_off = 0x00u;              /* BUG-VENC-1: bBatchMode = 0! */
    uint32_t stream_type = DIJUN_VCENC_BYTE_STREAM;/* BUG-VENC-3: 0 = Annex-B! */
    uint32_t bit_depth = dijun_vpu_fmt_is_p010(color_fmt) ? 10u : 8u;
    uint32_t u_fps = (fps >= 1u && fps <= 240u) ? fps : 30u;
    uint32_t max_dim = (width >= height) ? width : height;
    uint32_t clamped_br = dijun_vpu_clamp_bitrate_ex(bitrate_bps, max_dim, u_fps);
    uint32_t profile = (vc_codec == DIJUN_VCENC_CODEC_HEVC)
                           ? ((bit_depth == 10u) ? 2u : 0u)    /* HEVC Main=0, Main10=2 */
                           : ((bit_depth == 10u) ? 12u : 11u); /* H.264 High=11, High10=12 */
    /* MOD04-R3B: ITU-T level_idc auto-selection matching libvpuenc.so::EncGetLevelIdx @ 0x8782c */
    uint32_t level = (vc_codec == DIJUN_VCENC_CODEC_HEVC)
                         ? select_hevc_level_idc(width, height, u_fps, clamped_br)
                         : select_h264_level_idc(width, height, u_fps, clamped_br);
    uint32_t tier = 0u;
    uint32_t u_zero = 0u;
    uint32_t u_one = 1u;
    uint32_t align_exp_64 = 6u;                                /* 2^6 = 64B HW request alignment */
    uint32_t sps_def_88 = DIJUN_VCENC_SPS_DEFAULT_88;          /* R5 P1: 16u (SetParameter @ 0x69d80 sub #4 -> 12) */
    uint32_t sps_def_8c = DIJUN_VCENC_SPS_DEFAULT_8C;          /* R5 P1: 12u (SetParameter @ 0x69d70 sub #4 -> 8) */
    uint32_t cu_info_ver_auto = DIJUN_VCENC_CU_INFO_VER_AUTO;  /* R5 P0 (R4-Bug #1): -1 (AUTO) @ cfg+0xb4 */
    uint32_t chroma_420 = DIJUN_VCENC_CHROMA_IDC_420;          /* BUG-VENC-3: 1 = 4:2:0! */
    uint64_t axi_default_64 = UINT64_MAX;                      /* VCEncInit @ 0x672b4: -1 -> copy HW asic_cfg */
    uint32_t axi_default_32 = UINT32_MAX;                      /* VCEncInit @ 0x673e4: -1 -> copy HW asic_cfg */
    /* R3-Bug #1 FIX (P0): VCEncInit @ 0x66518..0x66530 checks num_tile_columns!=0
     * (ignoring tiles_enabled_flag==0) and unconditionally dereferences tile_width[0]
     * at cfg+0x130! Match libvpusdk.so::vce_init_video @ 0x297fc..0x298c4 CTU/MB grid. */
    uint32_t ctu_shift = (vc_codec == DIJUN_VCENC_CODEC_H264) ? 4u : 6u;
    uint32_t ctu_mask  = (1u << ctu_shift) - 1u;
    uint32_t tw_val = (width + ctu_mask) >> ctu_shift;
    uint32_t th_val = (height + ctu_mask) >> ctu_shift;
    if (tw_val == 0u) tw_val = 1u;
    if (th_val == 0u) th_val = 1u;
    tile_w[0] = tw_val;
    tile_h[0] = th_val;
    uint32_t *tw_ptr = tile_w;
    uint32_t *th_ptr = tile_h;
    /* R4 P0 Secondary Audit: cfg+0x150 is NOT ewl; it is XringReEncodeCurrentFrame
     * callback (libvpusdk.so @ 0x29988..0x29994 -> VCEncInit @ 0x664c8 [inst+0xfaa0]
     * -> blr at VCEncStrmEncodeExt @ 0x820bc & VCEncStrmGetOutput @ 0x86354).
     * Keep NULL (cbz-guarded everywhere); VCEncInit @ 0x65e28 creates ewl internally
     * via EWLInit and stores it at *(void **)vc_inst (0x66024). */
    void *reencode_cb = NULL;

    cfg[0x00u] = flags_batch_off;
    memcpy(cfg + 0x04u, &stream_type, 4u);
    memcpy(cfg + 0x08u, &profile, 4u);
    memcpy(cfg + 0x0cu, &level, 4u);
    memcpy(cfg + 0x10u, &tier, 4u);
    memcpy(cfg + 0x14u, &width, 4u);
    memcpy(cfg + 0x18u, &height, 4u);
    memcpy(cfg + 0x1cu, &u_fps, 4u);
    memcpy(cfg + 0x20u, &u_one, 4u);       /* frameRateDenom = 1 */
    memcpy(cfg + 0x24u, &u_one, 4u);       /* refFrameAmount = 1 */
    memcpy(cfg + 0x28u, &u_one, 4u);       /* strongIntraSmoothing = 1 */
    memcpy(cfg + 0x34u, &bit_depth, 4u);   /* bitDepthLuma */
    memcpy(cfg + 0x38u, &bit_depth, 4u);   /* bitDepthChroma */
    memcpy(cfg + 0x54u, &u_one, 4u);       /* maxTLayers = 1 */
    memcpy(cfg + 0x5cu, &vc_codec, 4u);    /* codecFormat: 0=HEVC, 1=H264 */
    memcpy(cfg + 0x64u, &align_exp_64, 4u);/* exp_of_input_alignment = 6 (64B) */
    memcpy(cfg + 0x68u, &align_exp_64, 4u);/* exp_of_ref_alignment = 6 (64B) */
    memcpy(cfg + 0x6cu, &align_exp_64, 4u);/* exp_of_ref_ch_alignment = 6 (64B) */
    /* R5 P1 FIX: Prevent SetParameter @ 0x69d64..0x69d8c (sub #4) from underflowing
     * 0 -> -4 in SPS on XRING O1 ASIC ID 0x43421500 (stock default_opts +0x4c8/+0x4cc). */
    memcpy(cfg + 0x88u, &sps_def_88, 4u);  /* stock vce_default_opts_video[+0x4c8] = 16u */
    memcpy(cfg + 0x8cu, &sps_def_8c, 4u);  /* stock vce_default_opts_video[+0x4cc] = 12u */
    memcpy(cfg + 0xa0u, &u_one, 4u);       /* parallelCoreNum = 1 */
    /* R5 P0 FIX (R4-Bug #1): SetParameter @ 0x6933c..0x69388 rejects cfg+0xb4 == 0
     * with "CuInfoVersion 0 is not supported" (-3) whenever asic_cfg->cuInfoVersion > 0!
     * Stock libvpusdk.so::vce_init_video @ 0x29750 copies default_opts[+0x4e8] = -1 (AUTO). */
    memcpy(cfg + 0xb4u, &cu_info_ver_auto, 4u); /* cuInfoVersion = 0xffffffffu (-1 AUTO) */
    memcpy(cfg + 0xe0u, &axi_default_64, 8u); /* axiFeConfig = -1 (use HW asic_cfg defaults) */
    memcpy(cfg + 0xe8u, &axi_default_32, 4u); /* axiFeConfig2 = -1 (use HW asic_cfg defaults) */
    memcpy(cfg + 0xf4u, &chroma_420, 4u);  /* codedChromaIdc = 1 (4:2:0) */
    /* R2-Bug #3 FIX (P0): VCEncCheckCfg @ 0x68dac..0x68df0 rejects writeReconToDDR==0
     * with "disable recon write to DDR not supported by HW coding core" (-1)! */
    memcpy(cfg + 0xfcu, &u_one, 4u);       /* writeReconToDDR = 1 */
    memcpy(cfg + 0x120u, &u_zero, 4u);     /* BUG-VENC-2: tiles_enabled_flag = 0! */
    memcpy(cfg + 0x124u, &u_one, 4u);      /* num_tile_columns = 1 */
    memcpy(cfg + 0x128u, &u_one, 4u);      /* num_tile_rows = 1 */
    memcpy(cfg + 0x130u, &tw_ptr, sizeof(void *)); /* tile_width = &tile_w[0] (non-NULL!) */
    memcpy(cfg + 0x138u, &th_ptr, sizeof(void *)); /* tile_height = &tile_h[0] (non-NULL!) */
    memcpy(cfg + 0x150u, &reencode_cb, sizeof(void *)); /* reEncodeCb = NULL (NOT ewl!) */
    /* cfg + 0x188 (vpu_dev) & +0x190 (mem_dev) stay NULL -> EWLInit defaults /dev/xring_venc & /dev/memalloc */
    memcpy(cfg + 0x198u, &u_one, 4u);      /* slice_idx = 1 (vce_init_video @ 0x2992c) */
    memcpy(cfg + 0x19cu, &u_zero, 4u);     /* fixed_freq = 0 (EWLInit @ 0xa9a1c) */
}

static int configure_vcenc_rc_and_preproc_v2(const struct dijun_vpu_hw_ops *hw,
                                             void *vc_inst, uint32_t vc_codec,
                                             uint32_t bitrate_bps,
                                             uint32_t fps, uint32_t width,
                                             uint32_t height,
                                             uint32_t color_fmt,
                                             uint32_t orig_w_px, uint32_t orig_h,
                                             int enable_vbr,
                                             const char **out_fail_step,
                                             int32_t *out_raw_ret)
{
    if (out_fail_step) *out_fail_step = "ok";
    if (out_raw_ret) *out_raw_ret = 0;
    uint8_t *coding_ctrl = (uint8_t *)calloc(1u, DIJUN_VCENC_CODING_ALLOC_BYTES);
    uint8_t *rc_ctrl     = (uint8_t *)calloc(1u, DIJUN_VCENC_RC_ALLOC_BYTES);
    uint8_t *pre_ctrl    = (uint8_t *)calloc(1u, DIJUN_VCENC_PREPROC_ALLOC_BYTES);
    if (!coding_ctrl || !rc_ctrl || !pre_ctrl) {
        free(pre_ctrl);
        free(rc_ctrl);
        free(coding_ctrl);
        if (out_fail_step) *out_fail_step = "rc_alloc";
        if (out_raw_ret) *out_raw_ret = -ENOMEM;
        return -ENOMEM;
    }

    int rc = 0;
    if (hw->vcenc_get_coding && hw->vcenc_set_coding) {
        int32_t gcr = hw->vcenc_get_coding(vc_inst, coding_ctrl);
        if (gcr == 0) {
            (void)hw->vcenc_set_coding(vc_inst, coding_ctrl);
        }
    }
    if (hw->vcenc_get_rc && hw->vcenc_set_rc) {
        int32_t grr = hw->vcenc_get_rc(vc_inst, rc_ctrl);
        if (grr != 0) {
            rc = -EIO;
            if (out_fail_step) *out_fail_step = "vcenc_get_rc";
            if (out_raw_ret) *out_raw_ret = grr;
        } else {
            uint32_t u_fps = (fps >= 1u && fps <= 240u) ? fps : 30u;
            uint32_t max_dim = (width >= height) ? width : height;
            uint32_t clamped_bps = dijun_vpu_clamp_bitrate_ex(bitrate_bps, max_dim, u_fps);
            uint32_t u_one = 1u, u_zero = 0u, qp_min = 10u, qp_max = 51u;
            int32_t  neg_one = -1;
            uint32_t cur_gop_win = 0u, cur_mon_frames = 0u;
            memcpy(&cur_gop_win, rc_ctrl + 0x3cu, 4u);
            memcpy(&cur_mon_frames, rc_ctrl + 0x58u, 4u);
            if (cur_gop_win < 1u || cur_gop_win > 300u) cur_gop_win = u_fps;
            if (cur_mon_frames < 3u || cur_mon_frames > 120u) {
                cur_mon_frames = (u_fps < 3u) ? 3u : ((u_fps > 120u) ? 120u : u_fps);
            }
            /* EncCheckRateCtrlParam @ 0x94894..0x95204 invariants:
             * crf(+0x00) < 0 in 1-pass; bitrateWindow(+0x3c) in [1..300];
             * monitorFrames(+0x58) in [3..120]; frameRateUpdatePicCnt(+0xb0) < 0.
             * R3.1-F6: Align HEVC RC for ALL frame rates (including 720p60 & 8K24) with
             * OS4 libvpuenc.so::VCEncSetRateCtrl normal RC controls:
             *   - smoothPsnrInGOP(+0x60) = 1
             *   - bounded qpMaxI(+0x24) <= 36, qpMaxPB(+0x1c) <= 38 (respecting stricter caller caps)
             *   - moderate bpp-guided initial qpHdr(+0x14) and intraQpDelta(+0x40) = 0 so
             *     f0 never overshoots CBR budget and starves f1..f3. */
            int32_t init_qp_hdr = -1;
            uint32_t qp_max_i = qp_max;
            uint32_t qp_max_pb = qp_max;
            int apply_hevc_rc_tune = (vc_codec == DIJUN_VCENC_CODEC_HEVC &&
                                      width > 0u && height > 0u) ? 1 : 0;
            if (apply_hevc_rc_tune) {
                uint32_t cur_qmax_pb = 0u, cur_qmax_i = 0u;
                memcpy(&cur_qmax_pb, rc_ctrl + 0x1cu, 4u);
                memcpy(&cur_qmax_i, rc_ctrl + 0x24u, 4u);
                qp_max_pb = (cur_qmax_pb >= qp_min && cur_qmax_pb < 38u) ? cur_qmax_pb : 38u;
                qp_max_i  = (cur_qmax_i  >= qp_min && cur_qmax_i  < 36u) ? cur_qmax_i  : 36u;

                uint64_t px_per_sec = (uint64_t)width * (uint64_t)height * (uint64_t)u_fps;
                uint64_t bpp_x1000 = (px_per_sec > 0ULL)
                                         ? ((uint64_t)clamped_bps * 1000ULL / px_per_sec)
                                         : 0ULL;
                if (bpp_x1000 >= 300ULL)      init_qp_hdr = 22;
                else if (bpp_x1000 >= 160ULL) init_qp_hdr = 24;
                else if (bpp_x1000 >= 100ULL) init_qp_hdr = 26;
                else if (bpp_x1000 >= 60ULL)  init_qp_hdr = 27;
                else if (bpp_x1000 >= 30ULL)  init_qp_hdr = 28;
                else                          init_qp_hdr = 30;
            }
            memcpy(rc_ctrl + 0x00u, &neg_one, 4u);       /* crf = -1 (1-pass required) */
            memcpy(rc_ctrl + 0x04u, &u_one, 4u);         /* pictureRc = 1 */
            memcpy(rc_ctrl + 0x10u, &u_zero, 4u);        /* pictureSkip = 0 */
            memcpy(rc_ctrl + 0x14u, &init_qp_hdr, 4u);   /* qpHdr = bpp-tuned or -1 (auto) */
            memcpy(rc_ctrl + 0x18u, &qp_min, 4u);        /* qpMinPB */
            memcpy(rc_ctrl + 0x1cu, &qp_max_pb, 4u);     /* qpMaxPB (HEVC<=38, AVC=51) */
            memcpy(rc_ctrl + 0x20u, &qp_min, 4u);        /* qpMinI */
            memcpy(rc_ctrl + 0x24u, &qp_max_i, 4u);      /* qpMaxI (HEVC<=36, AVC=51) */
            memcpy(rc_ctrl + 0x28u, &clamped_bps, 4u);   /* bitPerSecond <= 240 Mbps */
            memcpy(rc_ctrl + 0x2cu, &clamped_bps, 4u);   /* cpbMaxRate */
            uint32_t vbr_flag = enable_vbr ? 1u : 0u;
            uint32_t rc_mode  = enable_vbr ? 2u : 1u; /* 1=CBR, 2=VBR; keep hrd(+0x34)==0 always! */
            memcpy(rc_ctrl + 0x34u, &u_zero, 4u);        /* hrd = 0 (HRD+VBR forbidden in libvpuenc) */
            memcpy(rc_ctrl + 0x38u, &clamped_bps, 4u);   /* hrdCpbSize */
            memcpy(rc_ctrl + 0x3cu, &cur_gop_win, 4u);   /* bitrateWindow in [1..300] */
            if (apply_hevc_rc_tune) {
                int32_t intra_qp_delta = 0;
                memcpy(rc_ctrl + 0x40u, &intra_qp_delta, 4u); /* intraQpDelta = 0 */
                memcpy(rc_ctrl + 0x60u, &u_one, 4u);          /* smoothPsnrInGOP = 1 */
            }
            memcpy(rc_ctrl + 0x58u, &cur_mon_frames, 4u);/* monitorFrames in [3..120] */
            memcpy(rc_ctrl + 0x7cu, &vbr_flag, 4u);      /* vbr = 0 (CBR) or 1 (VBR) */
            memcpy(rc_ctrl + 0x80u, &rc_mode, 4u);       /* rcMode = 1 (CBR) or 2 (VBR) */
            memcpy(rc_ctrl + 0xa8u, &u_fps, 4u);         /* frameRateNum */
            memcpy(rc_ctrl + 0xacu, &u_one, 4u);         /* frameRateDenom */
            memcpy(rc_ctrl + 0xb0u, &neg_one, 4u);       /* frameRateUpdatePicCnt = -1 */
            int32_t srr = hw->vcenc_set_rc(vc_inst, rc_ctrl);
            if (srr != 0) {
                rc = -EIO;
                if (out_fail_step) *out_fail_step = "vcenc_set_rc";
                if (out_raw_ret) *out_raw_ret = srr;
            }
        }
    }
    if (rc == 0 && hw->vcenc_get_preproc && hw->vcenc_set_preproc) {
        int32_t gpr = hw->vcenc_get_preproc(vc_inst, pre_ctrl);
        if (gpr != 0) {
            rc = -EIO;
            if (out_fail_step) *out_fail_step = "vcenc_get_preproc";
            if (out_raw_ret) *out_raw_ret = gpr;
        } else {
            uint32_t in_type = vcenc_input_type(color_fmt);
            uint32_t u_zero = 0u;
            void    *null_ptr = NULL;
            /* BUG-VENC-4 + R5 full-chain audit FIX:
             * origWidth/origHeight @ +0x00/+0x04 AND +0x10/+0x14 (matching libvpusdk.so::vce_set_prp
             * @ 0x2e6a0..0x2e6b4; VCEncGetPreProcessing leaves +0x10/+0x14 untouched while
             * VCEncSetPreProcessing @ 0x72b24 copies them to preProcess_s+0xa0/+0xa4);
             * keep tileExtra @ +0xf90 NULL! */
            memcpy(pre_ctrl + 0x00u, &orig_w_px, 4u);
            memcpy(pre_ctrl + 0x04u, &orig_h, 4u);
            memcpy(pre_ctrl + 0x08u, &u_zero, 4u);
            memcpy(pre_ctrl + 0x0cu, &u_zero, 4u);
            memcpy(pre_ctrl + 0x10u, &orig_w_px, 4u);
            memcpy(pre_ctrl + 0x14u, &orig_h, 4u);
            memcpy(pre_ctrl + 0x18u, &in_type, 4u);
            memcpy(pre_ctrl + 0x1cu, &u_zero, 4u);
            memcpy(pre_ctrl + 0x20u, &u_zero, 4u);
            memcpy(pre_ctrl + 0xf90u, &null_ptr, sizeof(void *));
            int32_t spr = hw->vcenc_set_preproc(vc_inst, pre_ctrl);
            if (spr != 0) {
                rc = -EIO;
                if (out_fail_step) *out_fail_step = "vcenc_set_preproc";
                if (out_raw_ret) *out_raw_ret = spr;
            }
        }
    }

    free(pre_ctrl);
    free(rc_ctrl);
    free(coding_ctrl);
    return rc;
}

/* BUG-VENC-5 + W44-HOTFIX #1: Build & initialize 136B VCEncGopConfig + gopCfgOffset
 * blob (@ VCEncIn + 0x98 .. +0x11f) with full 0x5c18B OS4 commandLine_s (x1 != NULL). */
static int setup_gop_config_v2(const struct dijun_vpu_hw_ops *hw,
                               uint32_t vc_codec,
                               uint32_t hw_build_id,
                               uint32_t idr_interval,
                               uint8_t **out_pic_cfg,
                               uint8_t **out_special_cfg,
                               uint8_t **out_cfg_off,
                               uint8_t gop_blob[DIJUN_VCENC_GOP_BLOB_BYTES])
{
    uint8_t *pic_cfg  = (uint8_t *)calloc(1u, DIJUN_VCENC_GOP_PIC_CFG_BYTES);
    uint8_t *spec_cfg = (uint8_t *)calloc(1u, DIJUN_VCENC_GOP_SPECIAL_CFG_BYTES);
    uint8_t *cfg_off  = (uint8_t *)calloc(1u, 64u);
    uint8_t *cml      = (uint8_t *)calloc(1u, DIJUN_VCENC_CML_ALLOC_BYTES);
    if (!pic_cfg || !spec_cfg || !cfg_off || !cml) {
        free(cml);
        free(cfg_off);
        free(spec_cfg);
        free(pic_cfg);
        return -ENOMEM;
    }
    memset(gop_blob, 0, DIJUN_VCENC_GOP_BLOB_BYTES);
    uint32_t eff_idr = idr_interval ? idr_interval : 30u;
    uint32_t gdr_zero = 0u;
    memcpy(gop_blob + 0x00u, &pic_cfg, sizeof(void *));  /* VCEncIn + 0x98 = pGopPicCfg */
    memcpy(gop_blob + 0x10u, &spec_cfg, sizeof(void *)); /* VCEncIn + 0xa8 = pGopPicSpecialCfg */
    memcpy(gop_blob + 0x3cu, &eff_idr, 4u);              /* VCEncIn + 0xd4 = intraPicRate */
    memcpy(gop_blob + 0x48u, &gdr_zero, 4u);             /* VCEncIn + 0xe0 = gdrDuration (0) */

    dijun_vcenc_init_cml_v2(cml, vc_codec, hw_build_id);

    if (hw && hw->init_gop_configs) {
        uint8_t *inline_gop_off = gop_blob + DIJUN_VCENC_GOP_CFG_OFFSET_OFF; /* VCEncIn + 0xfc */
        if (hw->init_gop_configs(1, cml, gop_blob, inline_gop_off, 0) != 0) {
            free(cml);
            free(cfg_off);
            free(spec_cfg);
            free(pic_cfg);
            return -EINVAL;
        }
        memcpy(cfg_off, inline_gop_off, DIJUN_VCENC_GOP_BLOB_BYTES - DIJUN_VCENC_GOP_CFG_OFFSET_OFF);
        /* Re-affirm pointers, intraPicRate, & gdrDuration==0 */
        memcpy(gop_blob + 0x00u, &pic_cfg, sizeof(void *));
        memcpy(gop_blob + 0x10u, &spec_cfg, sizeof(void *));
        memcpy(gop_blob + 0x3cu, &eff_idr, 4u);
        memcpy(gop_blob + 0x48u, &gdr_zero, 4u);
    }

    free(cml);
    *out_pic_cfg = pic_cfg;
    *out_special_cfg = spec_cfg;
    *out_cfg_off = cfg_off;
    return 0;
}

static void fill_vcenc_in_v2(uint8_t *enc_in, uint64_t bus_luma, uint64_t bus_chroma_u,
                             uint64_t bus_chroma_v,
                             void *out_va, uint64_t out_iova, uint32_t out_cap,
                             uint32_t coding_type, int32_t poc, uint32_t time_inc,
                             uint32_t pic_cnt, int send_idr_pic,
                             const uint8_t gop_blob[DIJUN_VCENC_GOP_BLOB_BYTES],
                             uint32_t dvfs_codec, uint32_t dvfs_w, uint32_t dvfs_h,
                             uint32_t dvfs_fps, int allow_boost)
{
    memset(enc_in, 0, DIJUN_VCENC_IN_ALLOC_BYTES);
    int32_t  gop_sz = 1, gop_idx = 0, out_fd_none = -1;
    int32_t  neg_one = -1, neg_255 = -255;
    uint64_t neg_255_f64_bits = 0xc06fe00000000000ULL; /* IEEE-754 double -255.0 (vce_start_video @ 0x2ac88) */
    uint32_t gdr_zero = 0u;
    uint32_t b_is_idr = send_idr_pic ? 1u : 0u;
    memcpy(enc_in + 0x00u, &bus_luma, 8u);
    memcpy(enc_in + 0x08u, &bus_chroma_u, 8u);
    memcpy(enc_in + 0x10u, &bus_chroma_v, 8u);
    memcpy(enc_in + 0x30u, &time_inc, 4u);
    memcpy(enc_in + 0x34u, &gdr_zero, 4u);     /* vui_timing_info_enable = 0 (VCEncStrmStart @ 0x77328) */
    memcpy(enc_in + 0x38u, &out_fd_none, 4u);  /* outBufFd = -1 (sync managed explicitly) */
    memcpy(enc_in + 0x40u, &out_va, sizeof(void *));
    memcpy(enc_in + 0x50u, &out_iova, 8u);
    memcpy(enc_in + 0x60u, &out_cap, 4u);
    memcpy(enc_in + 0x78u, &coding_type, 4u);
    memcpy(enc_in + 0x90u, &poc, 4u);
    if (gop_blob) {
        memcpy(enc_in + 0x98u, gop_blob, DIJUN_VCENC_GOP_BLOB_BYTES);
    }
    memcpy(enc_in + 0xe0u, &gdr_zero, 4u); /* gdrDuration == 0 */
    memcpy(enc_in + 0x120u, &gop_sz, 4u);
    memcpy(enc_in + 0x124u, &gop_idx, 4u);
    memcpy(enc_in + 0x194u, &pic_cnt, 4u);  /* picture_cnt (vce_encode_video @ 0x2de28, VCEncStrmEncode @ 0x7d200) */
    /* MOD04-R3B FIX: encIn+0x1d0 is send_idr_pic (bIsIDR / forceIdr) per libvpuenc.so::SinglePassEnqueueJob
     * @ 0x8e60c & SetPictureCfgToJob @ 0x96468 (hardcoding 1 forced 747/747 all-IDR 0 P-frames!). */
    memcpy(enc_in + 0x1d0u, &b_is_idr, 4u); /* send_idr_pic (1 ONLY on IDR / force_idr, 0 on P-frames!) */
    memcpy(enc_in + 0x1d4u, &gdr_zero, 4u); /* send_intra_pic = 0 */
    /* R5 full-chain static audit FIX (libvpusdk.so::vce_start_video @ 0x2ac80..0x2ace0,
     * libvpuenc.so::VCEncStrmEncodeExt @ 0x7e7fc..0x7eb04, handleFrameDiscard @ 0x83944):
     * Initialize gopCurrPicConfig (+0x1e0..+0x23f), unused LTR POC slots (+0x2a0..+0x2bf = -1),
     * and gopConfig override (+0x300 = 0xff) to stock sentinel defaults so VCEncStrmEncodeExt
     * never mistakes zeroed slots for 8 active LTR POC=0 references! */
    memcpy(enc_in + 0x1e0u, &neg_one, 4u);
    memcpy(enc_in + 0x1e4u, &neg_255, 4u);
    memcpy(enc_in + 0x1e8u, &neg_255_f64_bits, 8u);
    memcpy(enc_in + 0x1f0u, &gdr_zero, 4u);
    memcpy(enc_in + 0x1f4u, &neg_255, 4u);
    memcpy(enc_in + 0x1f8u, &neg_255, 4u);
    memcpy(enc_in + 0x1fcu, &neg_255, 4u);
    for (uint32_t i = 0u; i < 8u; i++) {
        memcpy(enc_in + 0x200u + i * 8u, &neg_one, 4u);
        memcpy(enc_in + 0x200u + i * 8u + 4u, &gdr_zero, 4u);
        memcpy(enc_in + 0x2a0u + i * 4u, &neg_one, 4u);
    }
    enc_in[0x300u] = 0xffu;

    /* F5 P0-1: Populate XRING O1 VENC request-level DVFS fields (+0xa98..+0xaa8) */
    uint32_t eff_fps = (dvfs_fps >= 1u && dvfs_fps <= 240u) ? dvfs_fps : 30u;
    uint64_t px_rate = (uint64_t)dvfs_w * (uint64_t)dvfs_h * (uint64_t)eff_fps;
    uint32_t boost = (allow_boost &&
                      (dvfs_w >= 3840u || dvfs_h >= 2160u ||
                       px_rate >= DIJUN_VPU_DVFS_4K60_PIXEL_FLOOR)) ? 1u : 0u;
    memcpy(enc_in + DIJUN_VCENC_IN_OFF_FORMAT, &dvfs_codec, 4u);
    memcpy(enc_in + DIJUN_VCENC_IN_OFF_WIDTH,  &dvfs_w, 4u);
    memcpy(enc_in + DIJUN_VCENC_IN_OFF_HEIGHT, &dvfs_h, 4u);
    memcpy(enc_in + DIJUN_VCENC_IN_OFF_FPS,    &eff_fps, 4u);
    memcpy(enc_in + DIJUN_VCENC_IN_OFF_BOOST,  &boost, 4u);
}

static void enc_smoke_emit(dijun_vpu_log_fn log_fn, const char *step, int32_t ret,
                           const void *vc_inst, const void *ewl, uint32_t hw_id,
                           uint32_t hdr_sz, uint32_t strm_sz)
{
    if (!log_fn || !step) return;
    char line[256];
    snprintf(line, sizeof(line),
             "enc_smoke: step=%s ret=%d vc_inst=%p ewl=%p hw_id=0x%x hdr_sz=%u strm_sz=%u",
             step, (int)ret, vc_inst, ewl, hw_id, hdr_sz, strm_sz);
    log_fn(line);
}

int dijun_vpu_hw_enc_smoke_once_diag(const struct dijun_vpu_hw_ops *hw, dijun_vpu_log_fn log_fn)
{
    if (!hw || !hw->ewl_malloc_linear || !hw->ewl_free_linear ||
        !hw->vcenc_init || !hw->vcenc_release ||
        !hw->vcenc_strm_start || !hw->vcenc_strm_encode || !hw->vcenc_strm_end) {
        enc_smoke_emit(log_fn, "missing_syms", -ENOENT, NULL, NULL, 0u, 0u, 0u);
        return 0;
    }
    int ok = 0;
    uint8_t *vc_cfg  = (uint8_t *)calloc(1u, DIJUN_VCENC_CFG_ALLOC_BYTES);
    uint8_t *enc_in  = (uint8_t *)calloc(1u, DIJUN_VCENC_IN_ALLOC_BYTES);
    uint8_t *enc_out = (uint8_t *)calloc(1u, DIJUN_VCENC_OUT_ALLOC_BYTES);
    uint8_t *gop_pic = NULL, *gop_spec = NULL, *gop_off = NULL;
    uint8_t  gop_blob[DIJUN_VCENC_GOP_BLOB_BYTES];

    if (!vc_cfg || !enc_in || !enc_out) {
        enc_smoke_emit(log_fn, "alloc_structs", -ENOMEM, NULL, NULL, 0u, 0u, 0u);
    } else {
        uint32_t tile_w[1] = { 0u };
        uint32_t tile_h[1] = { 0u };
        fill_vcenc_config_v2(vc_cfg, DIJUN_VCENC_CODEC_H264, 320u, 240u, 30u,
                             4000000u, DIJUN_VPU_FMT_NV12, tile_w, tile_h);
        enc_smoke_emit(log_fn, "vcenc_init_enter", 0, NULL, NULL, 0u, 0u, 0u);
        void *vc_inst = NULL;
        int32_t init_rc = hw->vcenc_init(vc_cfg, &vc_inst, NULL);
        if (init_rc != 0 || vc_inst == NULL) {
            enc_smoke_emit(log_fn, "vcenc_init", init_rc, vc_inst, NULL, 0u, 0u, 0u);
        } else {
            void *ewl = *(void *const *)vc_inst;
            int ewl_owned = 0;
            if (!ewl && hw->ewl_init) {
                uint8_t ewl_param[48];
                fill_ewl_param_v2(ewl_param, hw, DIJUN_VCENC_CODEC_H264);
                ewl = hw->ewl_init(ewl_param);
                if (ewl) ewl_owned = 1;
            }
            uint32_t ctype = hw->vcenc_get_client_type
                                 ? hw->vcenc_get_client_type((int)DIJUN_VCENC_CODEC_H264)
                                 : dijun_vcenc_default_client_type(DIJUN_VCENC_CODEC_H264);
            uint32_t hw_id = (hw->enc_asic_get_hw_id && ewl)
                                 ? hw->enc_asic_get_hw_id(ctype, ewl)
                                 : DIJUN_VCENC_DEFAULT_HW_BUILD_ID;
            enc_smoke_emit(log_fn, "vcenc_init", init_rc, vc_inst, ewl, hw_id, 0u, 0u);

            if (!ewl) {
                enc_smoke_emit(log_fn, "ewl_resolve", -ENODEV, vc_inst, ewl, hw_id, 0u, 0u);
            } else {
                int gop_rc = setup_gop_config_v2(hw, DIJUN_VCENC_CODEC_H264, hw_id, 30u,
                                                 &gop_pic, &gop_spec, &gop_off, gop_blob);
                const char *rcp_step = "rc_preproc";
                int32_t rcp_raw = 0;
                int rcp_rc = (gop_rc == 0)
                                 ? configure_vcenc_rc_and_preproc_v2(
                                       hw, vc_inst, DIJUN_VCENC_CODEC_H264,
                                       4000000u, 30u, 320u, 240u,
                                       DIJUN_VPU_FMT_NV12, 320u, 240u, 0,
                                       &rcp_step, &rcp_raw)
                                 : 0;
                if (gop_rc != 0) {
                    enc_smoke_emit(log_fn, "setup_gop", gop_rc, vc_inst, ewl, hw_id, 0u, 0u);
                } else if (rcp_rc != 0) {
                    enc_smoke_emit(log_fn, rcp_step, rcp_raw, vc_inst, ewl, hw_id, 0u, 0u);
                } else {
                    struct dijun_ewl_linear_mem bs_mem, yuv_mem;
                    memset(&bs_mem, 0, sizeof(bs_mem));
                    memset(&yuv_mem, 0, sizeof(yuv_mem));
                    bs_mem.mem_type = DIJUN_EWL_MEM_TYPE_OUT_STRM;
                    yuv_mem.mem_type = DIJUN_EWL_MEM_TYPE_IN_SURFACE;
                    uint32_t yuv_sz = 320u * 240u * 3u / 2u;
                    int32_t m_bs = hw->ewl_malloc_linear(ewl, 262144u, 4096u, &bs_mem);
                    int32_t m_yuv = (m_bs == 0)
                                        ? hw->ewl_malloc_linear(ewl, yuv_sz, 4096u, &yuv_mem)
                                        : -1;
                    if (m_bs != 0 || bs_mem.virtualAddress == NULL) {
                        enc_smoke_emit(log_fn, "ewl_malloc_bs", m_bs, vc_inst, ewl, hw_id, 0u, 0u);
                    } else if (m_yuv != 0 || yuv_mem.virtualAddress == NULL) {
                        enc_smoke_emit(log_fn, "ewl_malloc_yuv", m_yuv, vc_inst, ewl, hw_id, 0u, 0u);
                    } else {
                        memset(yuv_mem.virtualAddress, 0x80, yuv_sz);
                        fill_vcenc_in_v2(enc_in, yuv_mem.busAddress,
                                         yuv_mem.busAddress + (320u * 240u), 0u,
                                         bs_mem.virtualAddress, bs_mem.busAddress, 262144u,
                                         DIJUN_VCENC_INTRA_FRAME, 0, 0u, 0u, 1, gop_blob,
                                         DIJUN_VCENC_CODEC_H264, 320u, 240u, 30u, 0);
                        int32_t st_rc = hw->vcenc_strm_start(vc_inst, enc_in, enc_out);
                        uint32_t hdr_sz = 0u;
                        if (st_rc == 0) {
                            memcpy(&hdr_sz, enc_out + 0x04u, 4u);
                        }
                        enc_smoke_emit(log_fn, "strm_start", st_rc, vc_inst, ewl, hw_id, hdr_sz, 0u);
                        if (st_rc == 0) {
                            if (hdr_sz < 200000u && (262144u - hdr_sz) >= DIJUN_VCENC_MIN_OUTBUF_BYTES) {
                                fill_vcenc_in_v2(enc_in, yuv_mem.busAddress,
                                                 yuv_mem.busAddress + (320u * 240u), 0u,
                                                 (uint8_t *)bs_mem.virtualAddress + hdr_sz,
                                                 bs_mem.busAddress + hdr_sz,
                                                 262144u - hdr_sz,
                                                 DIJUN_VCENC_INTRA_FRAME, 0, 0u, 0u, 1, gop_blob,
                                                 DIJUN_VCENC_CODEC_H264, 320u, 240u, 30u, 0);
                                int32_t enc_rc = hw->vcenc_strm_encode(vc_inst, enc_in, enc_out, NULL, NULL);
                                uint32_t strm_sz = 0u;
                                if (enc_rc >= 0) {
                                    memcpy(&strm_sz, enc_out + 0x04u, 4u);
                                }
                                enc_smoke_emit(log_fn, "strm_encode", enc_rc, vc_inst, ewl, hw_id, hdr_sz, strm_sz);
                                if (enc_rc >= 0) {
                                    if (hdr_sz + strm_sz > 4u &&
                                        hdr_sz + strm_sz <= DIJUN_VPU_MAX_PKT_BYTES_V2 &&
                                        dijun_vpu_has_annexb_start((const uint8_t *)bs_mem.virtualAddress,
                                                                   hdr_sz + strm_sz)) {
                                        ok = 1;
                                        enc_smoke_emit(log_fn, "ok", 0, vc_inst, ewl, hw_id, hdr_sz, strm_sz);
                                    } else {
                                        enc_smoke_emit(log_fn, "annexb_check", -EPROTO, vc_inst, ewl, hw_id, hdr_sz, strm_sz);
                                    }
                                    if (hdr_sz + strm_sz + 1024u < 262144u) {
                                        fill_vcenc_in_v2(enc_in, yuv_mem.busAddress,
                                                         yuv_mem.busAddress + (320u * 240u), 0u,
                                                         (uint8_t *)bs_mem.virtualAddress + hdr_sz + strm_sz,
                                                         bs_mem.busAddress + hdr_sz + strm_sz,
                                                         262144u - hdr_sz - strm_sz,
                                                         DIJUN_VCENC_PREDICTED_FRAME, 1, 1u, 1u, 0, gop_blob,
                                                         DIJUN_VCENC_CODEC_H264, 320u, 240u, 30u, 0);
                                    }
                                }
                            } else {
                                enc_smoke_emit(log_fn, "hdr_sz_bounds", -ERANGE, vc_inst, ewl, hw_id, hdr_sz, 0u);
                            }
                            (void)hw->vcenc_strm_end(vc_inst, enc_in, enc_out);
                        }
                    }
                    if (yuv_mem.virtualAddress) hw->ewl_free_linear(ewl, &yuv_mem);
                    if (bs_mem.virtualAddress) hw->ewl_free_linear(ewl, &bs_mem);
                }
            }
            (void)hw->vcenc_release(vc_inst);
            if (ewl_owned && ewl && hw->ewl_release) {
                (void)hw->ewl_release(ewl);
            }
        }
    }
    free(gop_off);
    free(gop_spec);
    free(gop_pic);
    free(enc_out);
    free(enc_in);
    free(vc_cfg);
    return ok;
}

int dijun_vpu_hw_enc_smoke_once(const struct dijun_vpu_hw_ops *hw)
{
    return dijun_vpu_hw_enc_smoke_once_diag(hw, NULL);
}

/* ============================================================================
 * Wave C2 (CAM-S4): High-Spec Spec/Budget Guard, dijun_xring_thermd (DTPC-v1)
 * Hard Thermal Protection, and SpatialDap Vision RPU Encoder Injection Helpers.
 *
 * Pure POSIX file I/O (open/fstat/read/close with O_NOFOLLOW) — zero sockets,
 * zero IPC, zero abort/assert/exit/chmod/emutls, zero env-var thermal bypass.
 * ============================================================================ */

static int enc_parse_u64_strict(const char *s, size_t n, uint64_t *out)
{
    if (!s || n == 0u || !out) return -EINVAL;
    uint64_t val = 0u;
    for (size_t i = 0u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') return -EINVAL;
        uint64_t d = (uint64_t)(c - '0');
        if (val > (UINT64_MAX - d) / 10ULL) return -EOVERFLOW;
        val = val * 10ULL + d;
    }
    *out = val;
    return 0;
}

static int enc_parse_i32_strict(const char *s, size_t n, int32_t *out)
{
    if (!s || n == 0u || !out) return -EINVAL;
    size_t i = 0u;
    int neg = 0;
    if (s[0] == '-') {
        neg = 1;
        i = 1u;
    } else if (s[0] == '+') {
        i = 1u;
    }
    if (i >= n) return -EINVAL;
    uint64_t mag = 0u;
    if (enc_parse_u64_strict(s + i, n - i, &mag) != 0) return -EINVAL;
    if (neg) {
        if (mag > 2147483648ULL) return -EOVERFLOW;
        *out = (mag == 2147483648ULL) ? INT32_MIN : -(int32_t)mag;
    } else {
        if (mag > 2147483647ULL) return -EOVERFLOW;
        *out = (int32_t)mag;
    }
    return 0;
}

int dijun_vpu_enc_validate_spec_and_budget(uint32_t width, uint32_t height,
                                           uint32_t fps, uint32_t bitrate_bps,
                                           uint32_t color_fmt, uint32_t stride_bytes,
                                           uint32_t slice_height,
                                           uint64_t *out_frame_bytes)
{
    if (out_frame_bytes) *out_frame_bytes = 0u;
    int is_rgb32 = (int)dijun_vpu_fmt_is_rgb32(color_fmt);
    uint32_t max_dim = (width >= height) ? width : height;
    uint32_t min_dim = (width <= height) ? width : height;
    if (width < 16u || height < 16u ||
        max_dim > DIJUN_VPU_ENC_MAX_WIDTH || min_dim > DIJUN_VPU_ENC_MAX_HEIGHT) {
        return -EINVAL;
    }
    if (!is_rgb32 && ((width & 1u) != 0u || (height & 1u) != 0u)) {
        return -EINVAL;
    }
    if (fps == 0u || fps > DIJUN_VPU_ENC_MAX_FPS) {
        return -EINVAL;
    }
    if (bitrate_bps > DIJUN_VPU_MAX_BITRATE_BPS_V2) {
        return -EINVAL;
    }
    uint64_t mb_w = ((uint64_t)width + 15ULL) / 16ULL;
    uint64_t mb_h = ((uint64_t)height + 15ULL) / 16ULL;
    uint64_t mbpf = mb_w * mb_h;
    uint64_t mbps = mbpf * (uint64_t)fps;
    if (mbpf > (uint64_t)DIJUN_VPU_ENC_MAX_MB_PER_FRAME ||
        mbps > (uint64_t)DIJUN_VPU_ENC_MAX_MB_PER_SEC) {
        return -ERANGE;
    }
    uint64_t bpp = is_rgb32 ? 4ULL : (dijun_vpu_fmt_is_p010(color_fmt) ? 2ULL : 1ULL);
    uint64_t min_row = (uint64_t)width * bpp;
    uint64_t eff_stride = stride_bytes
                              ? (uint64_t)stride_bytes
                              : (uint64_t)dijun_vpu_aligned_stride_bytes(width, color_fmt);
    uint64_t eff_slice = slice_height
                             ? (uint64_t)slice_height
                             : (uint64_t)((height + 15u) & ~15u);
    if (eff_stride < min_row || eff_slice < (uint64_t)height) {
        return -EINVAL;
    }
    if (eff_slice > UINT64_MAX / eff_stride) {
        return -EOVERFLOW;
    }
    uint64_t y_bytes = eff_stride * eff_slice;
    uint64_t frame_bytes = y_bytes;
    if (!is_rgb32) {
        if (y_bytes > UINT64_MAX / 3ULL) {
            return -EOVERFLOW;
        }
        frame_bytes = (y_bytes * 3ULL) / 2ULL;
    }
    if (frame_bytes > (uint64_t)DIJUN_VPU_ENC_MAX_FRAME_BYTES) {
        return -ERANGE;
    }
    if (out_frame_bytes) *out_frame_bytes = frame_bytes;
    return 0;
}

static uint64_t thermal_mono_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int dijun_vpu_hw_thermal_set_path(struct dijun_vpu_hw_ctx *ctx, const char *path)
{
    if (!ctx) return -EINVAL;
    /* Production lock: arbitrary path redirection is restricted to in-process preflight/tests. */
    if (!ctx->in_process_preflight) return -EPERM;
    if (path && path[0] != '\0') {
        if (path[0] != '/' || strlen(path) >= sizeof(ctx->thermal_ceiling_path) ||
            strstr(path, "..") != NULL ||
            strncmp(path, "/dev/", 5u) == 0 ||
            strncmp(path, "/proc/", 6u) == 0) {
            return -EINVAL;
        }
    }
    pthread_mutex_lock(&ctx->thermal_mu);
    if (path && path[0] != '\0') {
        snprintf(ctx->thermal_ceiling_path, sizeof(ctx->thermal_ceiling_path), "%s", path);
    } else {
        snprintf(ctx->thermal_ceiling_path, sizeof(ctx->thermal_ceiling_path), "%s",
                 DIJUN_VPU_THERMAL_CEILING_DEFAULT);
    }
    /* Path switch starts from a clean snapshot (no cross-file L4 bleed in tests). */
    ctx->thermal_has_injected = 0;
    memset(&ctx->thermal_snap, 0, sizeof(ctx->thermal_snap));
    ctx->thermal_last_mtime_sec = 0;
    ctx->thermal_last_mtime_nsec = 0;
    ctx->thermal_last_ino = 0u;
    ctx->thermal_last_size = 0u;
    ctx->thermal_last_check_ns = 0u;
    ctx->thermal_last_enoent = 0;
    pthread_mutex_unlock(&ctx->thermal_mu);
    return 0;
}

int dijun_vpu_hw_thermal_set_snapshot(struct dijun_vpu_hw_ctx *ctx,
                                      const struct dijun_vpu_thermal_snapshot *snap)
{
    if (!ctx || !snap) return -EINVAL;
    /* Production lock: synthetic snapshot injection is restricted to in-process preflight/tests. */
    if (!ctx->in_process_preflight) return -EPERM;
    if (snap->proto_version != 1u || snap->overall_level < 0 || snap->overall_level > 4) {
        return -EINVAL;
    }
    pthread_mutex_lock(&ctx->thermal_mu);
    ctx->thermal_snap = *snap;
    ctx->thermal_snap.valid = 1u;
    ctx->thermal_has_injected = 1;
    pthread_mutex_unlock(&ctx->thermal_mu);
    return 0;
}

void dijun_vpu_hw_thermal_clear_snapshot(struct dijun_vpu_hw_ctx *ctx)
{
    if (!ctx || !ctx->in_process_preflight) return;
    pthread_mutex_lock(&ctx->thermal_mu);
    ctx->thermal_has_injected = 0;
    memset(&ctx->thermal_snap, 0, sizeof(ctx->thermal_snap));
    ctx->thermal_last_mtime_sec = 0;
    ctx->thermal_last_mtime_nsec = 0;
    ctx->thermal_last_ino = 0u;
    ctx->thermal_last_size = 0u;
    ctx->thermal_last_check_ns = 0u;
    ctx->thermal_last_enoent = 0;
    pthread_mutex_unlock(&ctx->thermal_mu);
}

int dijun_vpu_hw_thermal_parse_text(const char *text, size_t len,
                                    struct dijun_vpu_thermal_snapshot *out)
{
    if (!text || len == 0u || len > 8192u || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    int saw_proto = 0;
    int saw_alive = 0;
    int saw_level = 0;
    size_t pos = 0u;

    while (pos < len) {
        size_t eol = pos;
        while (eol < len && text[eol] != '\n') {
            if (text[eol] == '\0') return -EPROTO;
            eol++;
        }
        size_t llen = eol - pos;
        if (llen > 0u && text[pos + llen - 1u] == '\r') llen--;
        if (llen > 0u && llen < 256u) {
            const char *line = text + pos;
            if (line[0] != '#') {
                const char *eq = (const char *)memchr(line, '=', llen);
                if (!eq) return -EPROTO;
                size_t klen = (size_t)(eq - line);
                const char *val = eq + 1;
                size_t vlen = llen - klen - 1u;
                uint64_t uval = 0u;
                int32_t ival = 0;
                if (klen == 13u && memcmp(line, "proto_version", 13u) == 0) {
                    if (enc_parse_u64_strict(val, vlen, &uval) != 0 || uval != 1ULL) {
                        return -EPROTO;
                    }
                    out->proto_version = 1u;
                    saw_proto = 1;
                } else if (klen == 12u && memcmp(line, "thermd_alive", 12u) == 0) {
                    if (enc_parse_u64_strict(val, vlen, &uval) != 0 || uval > 1ULL) {
                        return -EPROTO;
                    }
                    out->thermd_alive = (uint8_t)uval;
                    saw_alive = 1;
                } else if (klen == 13u && memcmp(line, "overall_level", 13u) == 0) {
                    if (enc_parse_i32_strict(val, vlen, &ival) != 0 || ival < 0 || ival > 4) {
                        return -EPROTO;
                    }
                    out->overall_level = (int)ival;
                    saw_level = 1;
                } else if (klen == 11u && memcmp(line, "soc_temp_mc", 11u) == 0) {
                    if (enc_parse_i32_strict(val, vlen, &ival) != 0 ||
                        ival < -50000 || ival > 200000) {
                        return -EPROTO;
                    }
                    out->soc_temp_mc = ival;
                } else if (klen == 12u && memcmp(line, "skin_temp_mc", 12u) == 0) {
                    if (enc_parse_i32_strict(val, vlen, &ival) != 0 ||
                        ival < -50000 || ival > 200000) {
                        return -EPROTO;
                    }
                    out->skin_temp_mc = ival;
                } else if (klen == 12u && memcmp(line, "batt_temp_mc", 12u) == 0) {
                    if (enc_parse_i32_strict(val, vlen, &ival) != 0 ||
                        ival < -50000 || ival > 200000) {
                        return -EPROTO;
                    }
                    out->batt_temp_mc = ival;
                } else if (klen == 3u && memcmp(line, "seq", 3u) == 0) {
                    if (enc_parse_u64_strict(val, vlen, &uval) != 0) return -EPROTO;
                    out->seq = uval;
                } else if (klen == 12u && memcmp(line, "timestamp_ms", 12u) == 0) {
                    if (enc_parse_u64_strict(val, vlen, &uval) != 0) return -EPROTO;
                    out->timestamp_ms = uval;
                }
            }
        }
        pos = (eol < len) ? (eol + 1u) : len;
    }

    if (!saw_proto || !saw_alive || !saw_level) {
        return -EPROTO;
    }
    out->valid = 1u;
    return 0;
}

static void thermal_refresh_from_disk_locked(struct dijun_vpu_hw_ctx *ctx, int force_refresh)
{
    if (!ctx || ctx->thermal_has_injected || ctx->thermal_ceiling_path[0] == '\0') {
        return;
    }
    uint64_t now_ns = thermal_mono_ns();
    if (!force_refresh && ctx->thermal_last_enoent &&
        now_ns >= ctx->thermal_last_check_ns &&
        (now_ns - ctx->thermal_last_check_ns) < 50000000ULL) {
        /* 50ms ENOENT retry throttle avoids per-frame open/stat syscalls when thermd is absent. */
        return;
    }

    const char *use_path = ctx->thermal_ceiling_path;
    struct stat st;
    if (stat(use_path, &st) != 0) {
        if (errno == ENOENT && strcmp(use_path, DIJUN_VPU_THERMAL_CEILING_DEFAULT) == 0) {
            use_path = DIJUN_VPU_THERMAL_CEILING_MIRROR;
            if (stat(use_path, &st) != 0) {
                if (errno == ENOENT) {
                    ctx->thermal_last_enoent = 1;
                    ctx->thermal_last_check_ns = now_ns;
                }
                return;
            }
        } else {
            if (errno == ENOENT) {
                ctx->thermal_last_enoent = 1;
                ctx->thermal_last_check_ns = now_ns;
            }
            return;
        }
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 8192) {
        return;
    }
    if (!force_refresh && ctx->thermal_snap.valid && !ctx->thermal_last_enoent &&
        (uint64_t)st.st_ino == ctx->thermal_last_ino &&
        (int64_t)st.st_mtim.tv_sec == ctx->thermal_last_mtime_sec &&
        (int64_t)st.st_mtim.tv_nsec == ctx->thermal_last_mtime_nsec &&
        (uint64_t)st.st_size == ctx->thermal_last_size) {
        ctx->thermal_last_check_ns = now_ns;
        return;
    }

    int fd = open(use_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT) {
            ctx->thermal_last_enoent = 1;
            ctx->thermal_last_check_ns = now_ns;
        }
        /* Fail-closed: keep prior valid snapshot on transient open error. */
        return;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_size <= 0 || fst.st_size > 8192) {
        close(fd);
        return;
    }
    char buf[8192];
    size_t want = (size_t)fst.st_size;
    size_t got = 0u;
    while (got < want) {
        ssize_t n = read(fd, buf + got, want - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got == 0u) return;

    ctx->thermal_disk_reads++;
    ctx->thermal_last_check_ns = now_ns;
    ctx->thermal_last_enoent = 0;

    struct dijun_vpu_thermal_snapshot parsed;
    if (dijun_vpu_hw_thermal_parse_text(buf, got, &parsed) == 0) {
        ctx->thermal_snap = parsed;
        ctx->thermal_last_ino = (uint64_t)fst.st_ino;
        ctx->thermal_last_mtime_sec = (int64_t)fst.st_mtim.tv_sec;
        ctx->thermal_last_mtime_nsec = (int64_t)fst.st_mtim.tv_nsec;
        ctx->thermal_last_size = (uint64_t)fst.st_size;
    }
    /* Torn/corrupt payload keeps prior valid snapshot intact (fail-closed). */
}

static enum dijun_vpu_thermal_action thermal_eval_locked(
    struct dijun_vpu_hw_ctx *ctx,
    uint32_t width, uint32_t height,
    uint32_t req_fps, uint32_t req_bitrate_bps,
    int force_refresh,
    uint32_t *out_eff_fps, uint32_t *out_eff_bitrate_bps)
{
    uint32_t eff_fps = req_fps ? req_fps : 30u;
    uint32_t eff_br = req_bitrate_bps;
    thermal_refresh_from_disk_locked(ctx, force_refresh);
    const struct dijun_vpu_thermal_snapshot s = ctx->thermal_snap;
    enum dijun_vpu_thermal_action act = DIJUN_VPU_THERM_ACTION_NONE;

    if (s.valid && s.thermd_alive) {
        uint32_t max_dim = (width >= height) ? width : height;
        uint32_t min_dim = (width <= height) ? width : height;
        uint64_t px = (uint64_t)width * (uint64_t)height;
        int is_8k = (max_dim > 4096u || min_dim > 2304u || px > 4096ULL * 2304ULL) ? 1 : 0;
        int is_4k = (!is_8k && (max_dim >= 3840u || min_dim >= 2160u || px >= 3840ULL * 2160ULL)) ? 1 : 0;

        if (s.overall_level >= 4 || s.soc_temp_mc >= 90000 ||
            s.skin_temp_mc >= 48000 || s.batt_temp_mc >= 48000) {
            act = DIJUN_VPU_THERM_ACTION_STOP_RECORDING;
            eff_fps = 0u;
            eff_br = 0u;
            ctx->thermal_stops++;
        } else if (s.overall_level >= 3 || s.soc_temp_mc >= 82000 ||
                   s.skin_temp_mc >= 45000) {
            act = DIJUN_VPU_THERM_ACTION_THROTTLE_FPS;
            uint32_t br_cap = 60000000u;
            uint32_t fps_cap = is_8k ? 24u : (is_4k ? 60u : 120u);
            if (eff_br == 0u || eff_br > br_cap) eff_br = br_cap;
            if (eff_fps > fps_cap) eff_fps = fps_cap;
            ctx->thermal_throttles++;
        } else if (s.overall_level >= 2 || s.soc_temp_mc >= 75000 ||
                   s.skin_temp_mc >= 43000) {
            act = DIJUN_VPU_THERM_ACTION_CLAMP_BITRATE;
            uint32_t br_cap = 120000000u;
            if (eff_br == 0u || eff_br > br_cap) eff_br = br_cap;
            ctx->thermal_clamps++;
        }
    }

    ctx->thermal_last_action = (uint32_t)act;
    ctx->thermal_last_eff_bitrate = eff_br;
    ctx->thermal_last_eff_fps = eff_fps;
    if (out_eff_fps) *out_eff_fps = eff_fps;
    if (out_eff_bitrate_bps) *out_eff_bitrate_bps = eff_br;
    return act;
}

enum dijun_vpu_thermal_action dijun_vpu_hw_thermal_eval(
    struct dijun_vpu_hw_ctx *ctx,
    uint32_t width, uint32_t height,
    uint32_t req_fps, uint32_t req_bitrate_bps,
    uint32_t *out_eff_fps, uint32_t *out_eff_bitrate_bps)
{
    uint32_t eff_fps = req_fps ? req_fps : 30u;
    uint32_t eff_br = req_bitrate_bps;
    if (out_eff_fps) *out_eff_fps = eff_fps;
    if (out_eff_bitrate_bps) *out_eff_bitrate_bps = eff_br;
    if (!ctx) return DIJUN_VPU_THERM_ACTION_NONE;

    pthread_mutex_lock(&ctx->thermal_mu);
    enum dijun_vpu_thermal_action act = thermal_eval_locked(
        ctx, width, height, req_fps, req_bitrate_bps, 0, out_eff_fps, out_eff_bitrate_bps);
    pthread_mutex_unlock(&ctx->thermal_mu);
    return act;
}

int dijun_vpu_hw_thermal_query(struct dijun_vpu_hw_ctx *ctx,
                               struct dijun_vpu_hw_session *sess,
                               struct dijun_vpu_thermal_state_resp *out)
{
    if (!ctx || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    uint32_t q_w = sess ? sess->width : 3840u;
    uint32_t q_h = sess ? sess->height : 2160u;
    uint32_t q_fps = sess ? (sess->target_req_fps ? sess->target_req_fps : (sess->fps ? sess->fps : 30u)) : 60u;
    uint32_t q_br = sess ? (sess->target_req_bitrate ? sess->target_req_bitrate : sess->bitrate) : 120000000u;

    uint32_t eff_fps = q_fps;
    uint32_t eff_br = q_br;
    pthread_mutex_lock(&ctx->thermal_mu);
    enum dijun_vpu_thermal_action act = thermal_eval_locked(
        ctx, q_w, q_h, q_fps, q_br, 1, &eff_fps, &eff_br);
    const struct dijun_vpu_thermal_snapshot s = ctx->thermal_snap;
    pthread_mutex_unlock(&ctx->thermal_mu);

    out->action = (uint32_t)act;
    out->valid = s.valid;
    out->thermd_alive = s.thermd_alive;
    out->overall_level = s.overall_level;
    out->soc_temp_mc = s.soc_temp_mc;
    out->skin_temp_mc = s.skin_temp_mc;
    out->batt_temp_mc = s.batt_temp_mc;
    out->eff_bitrate_bps = eff_br;
    out->eff_fps = eff_fps;
    if (act == DIJUN_VPU_THERM_ACTION_STOP_RECORDING) {
        out->flags = DIJUN_VPU_FLAG_EOS | DIJUN_VPU_FLAG_THERMAL_STOP;
    } else if (act == DIJUN_VPU_THERM_ACTION_CLAMP_BITRATE ||
               act == DIJUN_VPU_THERM_ACTION_THROTTLE_FPS) {
        out->flags = DIJUN_VPU_FLAG_THERMAL_THROTTLED;
    }
    return 0;
}

int dijun_vpu_hw_enc_set_dyn_hdr_rpu(struct dijun_vpu_hw_session *sess,
                                  uint8_t profile,
                                  const uint8_t *rpu_buf, size_t rpu_len,
                                  int verify_crc)
{
    if (!sess || !rpu_buf || rpu_len == 0u) return -EINVAL;
    if (!sess->is_encoder || sess->codec_type != DIJUN_VPU_CODEC_HEVC) {
        return -ENOTSUP;
    }
    pthread_mutex_lock(&sess->op_mu);
    if (sess->hw_dyn_hdr_profile == DIJUN_DYN_HDR_ENC_PROFILE_NONE ||
        sess->hw_dyn_hdr_profile == 0xFFu) {
        pthread_mutex_unlock(&sess->op_mu);
        return -ENOTSUP;
    }
    if (profile != 0u && profile != sess->hw_dyn_hdr_profile) {
        pthread_mutex_unlock(&sess->op_mu);
        return -EPROTO;
    }
    uint8_t tmp[DIJUN_VPU_MAX_RPU_BYTES];
    size_t enc_len = 0u;
    int rc = dijun_vpu_rpu_encapsulate_nal62(rpu_buf, rpu_len, sess->hw_dyn_hdr_profile,
                                             verify_crc, tmp, sizeof(tmp), &enc_len);
    if (rc == 0) {
        memcpy(sess->hw_dyn_hdr_pending_rpu, tmp, enc_len);
        sess->hw_dyn_hdr_pending_rpu_len = (uint32_t)enc_len;
        sess->hw_dyn_hdr_has_pending_rpu = 1u;
    } else {
        /* Never leave stale RPU armed after a failed stage/validation call. */
        sess->hw_dyn_hdr_has_pending_rpu = 0u;
        sess->hw_dyn_hdr_pending_rpu_len = 0u;
    }
    pthread_mutex_unlock(&sess->op_mu);
    return rc;
}

static int try_init_oss_enc_session(struct dijun_vpu_hw_ctx *ctx,
                                    struct dijun_vpu_hw_session *sess,
                                    int *out_attempted)
{
    *out_attempted = 0;
    if (!ctx || !sess || !ctx->oss_ctx) return -ENOSYS;
    struct dijun_vpu_engine_config ecfg;
    if (dijun_vpu_oss_ctx_get_config(ctx->oss_ctx, &ecfg) != 0) return -EINVAL;
    if (dijun_vpu_oss_select_enc_route(&ecfg) != DIJUN_VPU_ROUTE_OSS) return 0;

    *out_attempted = 1;
    enum dijun_vpu_route_decision neg_route = DIJUN_VPU_ROUTE_STOCK;
    char neg_reason[DIJUN_VPU_OSS_REASON_MAX];
    memset(neg_reason, 0, sizeof(neg_reason));
    int neg_rc = dijun_vpu_oss_enc_negotiate_caps(
        &ecfg, sess->codec_type, sess->width, sess->height,
        sess->fps ? sess->fps : 30u, sess->bitrate, sess->hw_dyn_hdr_profile,
        &neg_route, neg_reason, sizeof(neg_reason));
    if (neg_rc < 0) {
        dijun_vpu_oss_ctx_record_reject(ctx->oss_ctx, neg_reason[0] ? neg_reason : "enc_oss_reject");
        dijun_vpu_hw_logf(ctx, "enc_oss_negotiate_reject: %ux%u@%u br=%u dyn_hdr=%u rc=%d reason=%s",
                          sess->width, sess->height, sess->fps, sess->bitrate,
                          (unsigned)sess->hw_dyn_hdr_profile, neg_rc, neg_reason);
        return neg_rc;
    }
    if (neg_route == DIJUN_VPU_ROUTE_FALLBACK_STK) {
        dijun_vpu_oss_ctx_record_fallback(ctx->oss_ctx, neg_reason[0] ? neg_reason : "enc_oss_fallback_stock");
        dijun_vpu_hw_logf(ctx, "enc_oss_fallback_stock: %ux%u@%u br=%u dyn_hdr=%u reason=%s",
                          sess->width, sess->height, sess->fps, sess->bitrate,
                          (unsigned)sess->hw_dyn_hdr_profile, neg_reason);
        return 1;
    }

    struct dijun_vpu_oss_enc_cfg ocfg;
    memset(&ocfg, 0, sizeof(ocfg));
    ocfg.codec_type = sess->codec_type;
    /* Single-owner rule: SW normalizer converts NV21->NV12 & P010_VU->P010 once;
     * OSS encoder always receives canonical NV12 / P010 (prevents double UV swap
     * on HEVC and H.264+NV21 -EINVAL hard-fail). */
    ocfg.pix_fmt = (sess->bit_depth == 10u) ? DIJUN_VPU_OSS_FMT_P010 : DIJUN_VPU_OSS_FMT_NV12;
    uint8_t hmode_stock = (sess->create_flags & DIJUN_VPU_FLAG_HDR_HLG) ? 2u :
                          ((sess->create_flags & DIJUN_VPU_FLAG_HDR_PQ) ? 1u : 0u);
    if (sess->hw_vui_present) {
        if (sess->hw_vui_transfer == 18u) hmode_stock = 2u;
        else if (sess->hw_vui_transfer == 16u) hmode_stock = 1u;
    }
    uint8_t vivid = ((sess->create_flags & DIJUN_VPU_FLAG_HDR_VIVID) || sess->hw_hdr_vivid) ? 1u : 0u;
    if (sess->codec_type == DIJUN_VPU_CODEC_HEVC) {
        if (hmode_stock == 2u) {
            ocfg.hdr_mode = vivid ? DIJUN_VPU_OSS_HDR_VIVID_HLG : DIJUN_VPU_OSS_HDR_HLG;
        } else if (hmode_stock == 1u) {
            ocfg.hdr_mode = vivid ? DIJUN_VPU_OSS_HDR_VIVID_PQ : DIJUN_VPU_OSS_HDR_HDR10_PQ;
        } else {
            ocfg.hdr_mode = DIJUN_VPU_OSS_HDR_SDR_BT709;
            vivid = 0u;
        }
    } else {
        ocfg.hdr_mode = DIJUN_VPU_OSS_HDR_SDR_BT709;
        hmode_stock = 0u;
        vivid = 0u;
    }
    ocfg.width = sess->width;
    ocfg.height = sess->height;
    ocfg.target_bitrate_bps = sess->bitrate;
    ocfg.fps_num = sess->fps ? sess->fps : 30u;
    ocfg.fps_den = 1u;
    ocfg.gop_size = sess->gop ? sess->gop : 30u;
    ocfg.rc_mode = (sess->create_flags & DIJUN_VPU_FLAG_ENC_VBR)
                       ? DIJUN_VPU_OSS_RC_VBR
                       : ecfg.enc_rc_mode;
    ocfg.qp_min = ecfg.enc_qp_min;
    ocfg.qp_max = ecfg.enc_qp_max;
    ocfg.init_qp = 0xFFu;
    ocfg.low_latency = (ocfg.rc_mode == DIJUN_VPU_OSS_RC_LOW_LATENCY);
    ocfg.mock_mode = (ctx->in_process_preflight != 0);
    ocfg.dyn_hdr_profile = sess->hw_dyn_hdr_profile;
    ocfg.require_spatial_dap_rpu = (sess->hw_dyn_hdr_profile != DIJUN_DYN_HDR_ENC_PROFILE_NONE);

    dijun_vpu_oss_enc_session_t *os = NULL;
    int rc = dijun_vpu_oss_enc_open(ctx->oss_ctx, &ocfg, &os);
    if (rc == 0 && os) {
        sess->oss_enc = os;
        sess->enc_engine = DIJUN_ENC_ENGINE_OSS_VCMD;
        sess->hw_vbr_enabled = (ocfg.rc_mode == DIJUN_VPU_OSS_RC_VBR) ? 1 : 0;
        sess->hw_hdr_mode = hmode_stock;
        sess->hw_hdr_vivid = vivid;
        sess->hw_force_next_idr = 0;
        return 0;
    }
    if (ecfg.fallback_stock != 0u && dijun_vpu_oss_is_fallback_eligible(rc)) {
        dijun_vpu_oss_ctx_record_fallback(ctx->oss_ctx, "enc_oss_fallback_stock");
        dijun_vpu_hw_logf(ctx, "enc_oss_fallback_stock: %ux%u@%u rc=%d reason=enc_oss_fallback_stock",
                          sess->width, sess->height, sess->fps, rc);
        return 1; /* Signal clean fallback to stock VC8000E */
    }
    return (rc < 0) ? rc : -EIO;
}

int dijun_vpu_hw_enc_init_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess)
{
    if (!ctx || !sess) return -EINVAL;
    if (sess->codec_type != DIJUN_VPU_CODEC_AVC && sess->codec_type != DIJUN_VPU_CODEC_HEVC) {
        return -EINVAL;
    }
    uint64_t budget_bytes = 0u;
    int spec_rc = dijun_vpu_enc_validate_spec_and_budget(
        sess->width, sess->height, sess->fps ? sess->fps : 30u, sess->bitrate,
        sess->color_format, sess->stride_bytes, sess->slice_height, &budget_bytes);
    if (spec_rc != 0) {
        dijun_vpu_hw_logf(ctx, "enc_spec_reject: %ux%u@%u br=%u fmt=%u rc=%d",
                          sess->width, sess->height, sess->fps, sess->bitrate,
                          sess->color_format, spec_rc);
        return spec_rc;
    }
    if (sess->hw_dyn_hdr_profile != DIJUN_DYN_HDR_ENC_PROFILE_NONE) {
        int dyn_hdr_rc = dijun_vpu_dyn_hdr_validate_enc_cfg(
            sess->codec_type, sess->color_format, sess->bit_depth,
            sess->width, sess->height, sess->hw_dyn_hdr_profile,
            sess->hw_vui_primaries, sess->hw_vui_transfer,
            sess->hw_vui_matrix, sess->hw_vui_full_range);
        if (dyn_hdr_rc != 0) {
            dijun_vpu_hw_logf(ctx, "enc_dyn_hdr_reject: profile=%u codec=%u fmt=%u bd=%u %ux%u vui=%u/%u/%u/%u rc=%d",
                              (unsigned)sess->hw_dyn_hdr_profile, sess->codec_type,
                              sess->color_format, sess->bit_depth, sess->width, sess->height,
                              (unsigned)sess->hw_vui_primaries, (unsigned)sess->hw_vui_transfer,
                              (unsigned)sess->hw_vui_matrix, (unsigned)sess->hw_vui_full_range,
                              dyn_hdr_rc);
            return dyn_hdr_rc;
        }
    }
    uint32_t th_fps = sess->target_req_fps ? sess->target_req_fps : (sess->fps ? sess->fps : 30u);
    uint32_t th_br = sess->target_req_bitrate ? sess->target_req_bitrate : sess->bitrate;
    pthread_mutex_lock(&ctx->thermal_mu);
    enum dijun_vpu_thermal_action th_act = thermal_eval_locked(
        ctx, sess->width, sess->height, th_fps, th_br, 1, &th_fps, &th_br);
    pthread_mutex_unlock(&ctx->thermal_mu);
    if (th_act == DIJUN_VPU_THERM_ACTION_STOP_RECORDING) {
        dijun_vpu_hw_logf(ctx, "enc_thermal_init_stop: %ux%u@%u br=%u",
                          sess->width, sess->height, sess->fps, sess->bitrate);
        return -ESHUTDOWN;
    }
    if (th_act == DIJUN_VPU_THERM_ACTION_CLAMP_BITRATE ||
        th_act == DIJUN_VPU_THERM_ACTION_THROTTLE_FPS) {
        sess->fps = th_fps;
        sess->bitrate = th_br;
        dijun_vpu_hw_logf(ctx, "enc_thermal_init_clamp: act=%u %ux%u eff_fps=%u eff_br=%u",
                          (unsigned)th_act, sess->width, sess->height, th_fps, th_br);
    }
    int oss_attempted = 0;
    int oss_rc = try_init_oss_enc_session(ctx, sess, &oss_attempted);
    if (oss_attempted) {
        if (oss_rc == 0) return 0;
        if (oss_rc < 0) return oss_rc;
    }
    if (!ctx->hw_venc_usable ||
        !ctx->hw_ops.vcenc_init || !ctx->hw_ops.ewl_malloc_linear) {
        return -ENODEV;
    }

    uint32_t vc_codec = (sess->codec_type == DIJUN_VPU_CODEC_HEVC)
                            ? DIJUN_VCENC_CODEC_HEVC
                            : DIJUN_VCENC_CODEC_H264;
    uint8_t *vc_cfg = (uint8_t *)calloc(1u, DIJUN_VCENC_CFG_ALLOC_BYTES);
    if (!vc_cfg) return -ENOMEM;

    uint32_t hw_in_fmt = dijun_vpu_fmt_is_rgb32(sess->color_format)
                             ? DIJUN_VPU_FMT_NV12
                             : ((sess->color_format == DIJUN_VPU_FMT_P010_VU)
                                    ? DIJUN_VPU_FMT_P010
                                    : sess->color_format);
    if (sess->bit_depth == 10u && !dijun_vpu_fmt_is_p010(hw_in_fmt)) {
        hw_in_fmt = DIJUN_VPU_FMT_P010;
    }
    uint32_t hw_stride_b = dijun_vpu_aligned_stride_bytes(sess->width, hw_in_fmt);
    uint32_t hw_stride_px = dijun_vpu_aligned_stride_pixels(sess->width, hw_in_fmt);
    int want_vbr = (sess->create_flags & DIJUN_VPU_FLAG_ENC_VBR) ? 1 : 0;

    uint32_t tile_w[1] = { 0u };
    uint32_t tile_h[1] = { 0u };
    fill_vcenc_config_v2(vc_cfg, vc_codec, sess->width, sess->height, sess->fps,
                         sess->bitrate, hw_in_fmt, tile_w, tile_h);

    /* Level 3b: Hold venc_lifecycle_mu ONLY around VCEncInit */
    void *vc_inst = NULL;
    pthread_mutex_lock(&ctx->venc_lifecycle_mu);
    int32_t iret = ctx->hw_ops.vcenc_init(vc_cfg, &vc_inst, NULL);
    pthread_mutex_unlock(&ctx->venc_lifecycle_mu);
    free(vc_cfg);

    if (iret != 0 || !vc_inst) {
        return -EIO;
    }

    void *ewl = *(void *const *)vc_inst;
    int ewl_owned = 0;
    if (!ewl && ctx->hw_ops.ewl_init) {
        uint8_t ewl_param[48];
        fill_ewl_param_v2(ewl_param, &ctx->hw_ops, vc_codec);
        pthread_mutex_lock(&ctx->venc_lifecycle_mu);
        ewl = ctx->hw_ops.ewl_init(ewl_param);
        pthread_mutex_unlock(&ctx->venc_lifecycle_mu);
        if (ewl) ewl_owned = 1;
    }

    uint32_t ctype = ctx->hw_ops.vcenc_get_client_type
                         ? ctx->hw_ops.vcenc_get_client_type((int)vc_codec)
                         : dijun_vcenc_default_client_type(vc_codec);
    uint32_t hw_id = (ctx->hw_ops.enc_asic_get_hw_id && ewl)
                         ? ctx->hw_ops.enc_asic_get_hw_id(ctype, ewl)
                         : DIJUN_VCENC_DEFAULT_HW_BUILD_ID;

    uint64_t yuv_bytes64 = (uint64_t)hw_stride_b * (uint64_t)sess->slice_height * 3ULL / 2ULL;
    sess->hw_bs_mem.mem_type = DIJUN_EWL_MEM_TYPE_OUT_STRM;
    sess->hw_yuv_mem.mem_type = DIJUN_EWL_MEM_TYPE_IN_SURFACE;
    if (ewl && yuv_bytes64 <= (uint64_t)DIJUN_VPU_ENC_MAX_FRAME_BYTES &&
        setup_gop_config_v2(&ctx->hw_ops, vc_codec, hw_id, sess->gop,
                            &sess->hw_gop_pic_cfg, &sess->hw_gop_special_cfg,
                            &sess->hw_gop_cfg_offset, sess->hw_gop_cfg_blob) == 0 &&
        configure_vcenc_rc_and_preproc_v2(&ctx->hw_ops, vc_inst, vc_codec,
                                          sess->bitrate, sess->fps,
                                          sess->width, sess->height, hw_in_fmt,
                                          hw_stride_px, sess->height, want_vbr,
                                          NULL, NULL) == 0 &&
        ctx->hw_ops.ewl_malloc_linear(ewl, DIJUN_VPU_MAX_PKT_BYTES_V2, 4096u, &sess->hw_bs_mem) == 0 &&
        ctx->hw_ops.ewl_malloc_linear(ewl, (uint32_t)yuv_bytes64, 4096u, &sess->hw_yuv_mem) == 0 &&
        sess->hw_bs_mem.virtualAddress && sess->hw_yuv_mem.virtualAddress) {
        if (!sess->hw_enc_in_buf) {
            sess->hw_enc_in_buf = (uint8_t *)calloc(1u, DIJUN_VCENC_IN_ALLOC_BYTES);
        }
        if (!sess->hw_enc_out_buf) {
            sess->hw_enc_out_buf = (uint8_t *)calloc(1u, DIJUN_VCENC_OUT_ALLOC_BYTES);
        }
        if (sess->hw_enc_in_buf && sess->hw_enc_out_buf) {
            sess->hw_ewl_inst = ewl;
            sess->hw_ewl_owned = ewl_owned;
            sess->hw_vc_inst = vc_inst;
            sess->hw_preproc_fmt = hw_in_fmt;
            sess->hw_preproc_orig_w = hw_stride_px;
            sess->hw_preproc_orig_h = sess->height;
            sess->hw_vbr_enabled = want_vbr;
            sess->hw_hdr_mode = (sess->create_flags & DIJUN_VPU_FLAG_HDR_HLG) ? 2u :
                                ((sess->create_flags & DIJUN_VPU_FLAG_HDR_PQ) ? 1u : 0u);
            if (sess->hw_vui_present) {
                if (sess->hw_vui_transfer == 18u) sess->hw_hdr_mode = 2u;
                else if (sess->hw_vui_transfer == 16u) sess->hw_hdr_mode = 1u;
            }
            sess->hw_stream_hdr_len = 0u;
            sess->hw_pic_cnt = 0u;
            sess->hw_frames_since_idr = 0u;
            sess->hw_force_next_idr = 0;
            sess->enc_engine = DIJUN_ENC_ENGINE_HW_VC8000E;
            return 0;
        }
    }

    free(sess->hw_enc_out_buf); sess->hw_enc_out_buf = NULL;
    free(sess->hw_enc_in_buf);  sess->hw_enc_in_buf = NULL;

    if (ewl && ctx->hw_ops.ewl_free_linear) {
        if (sess->hw_yuv_mem.virtualAddress) ctx->hw_ops.ewl_free_linear(ewl, &sess->hw_yuv_mem);
        if (sess->hw_bs_mem.virtualAddress) ctx->hw_ops.ewl_free_linear(ewl, &sess->hw_bs_mem);
    }
    memset(&sess->hw_yuv_mem, 0, sizeof(sess->hw_yuv_mem));
    memset(&sess->hw_bs_mem, 0, sizeof(sess->hw_bs_mem));

    pthread_mutex_lock(&ctx->venc_lifecycle_mu);
    (void)ctx->hw_ops.vcenc_release(vc_inst);
    if (ewl_owned && ewl && ctx->hw_ops.ewl_release) {
        (void)ctx->hw_ops.ewl_release(ewl);
    }
    pthread_mutex_unlock(&ctx->venc_lifecycle_mu);
    free(sess->hw_gop_cfg_offset); sess->hw_gop_cfg_offset = NULL;
    free(sess->hw_gop_special_cfg); sess->hw_gop_special_cfg = NULL;
    free(sess->hw_gop_pic_cfg); sess->hw_gop_pic_cfg = NULL;
    return -ENOMEM;
}

void dijun_vpu_hw_enc_release_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess)
{
    if (!ctx || !sess) return;
    if (sess->oss_enc) {
        dijun_vpu_oss_enc_close(sess->oss_enc);
        sess->oss_enc = NULL;
        sess->enc_engine = DIJUN_ENC_ENGINE_SW_CAVLC;
        return;
    }
    if (sess->hw_vc_inst && sess->hw_strm_started && ctx->hw_ops.vcenc_strm_end) {
        uint8_t *dummy_in  = sess->hw_enc_in_buf ? sess->hw_enc_in_buf : (uint8_t *)calloc(1u, DIJUN_VCENC_IN_ALLOC_BYTES);
        uint8_t *dummy_out = sess->hw_enc_out_buf ? sess->hw_enc_out_buf : (uint8_t *)calloc(1u, DIJUN_VCENC_OUT_ALLOC_BYTES);
        int free_din = (dummy_in != sess->hw_enc_in_buf) ? 1 : 0;
        int free_dout = (dummy_out != sess->hw_enc_out_buf) ? 1 : 0;
        uint8_t  eos_scratch[256];
        memset(eos_scratch, 0, sizeof(eos_scratch));
        if (dummy_in && dummy_out) {
            memset(dummy_out, 0, DIJUN_VCENC_OUT_ALLOC_BYTES);
            /* VCEncStrmEnd @ 0x87484..0x874d4 passes pOutBuf(+0x40)/busOutBuf(+0x50)/outBufSize(+0x60)
             * into EndOfSequence to emit the trailing EOS NAL; NEVER pass NULL pOutBuf! */
            void    *eos_va  = sess->hw_bs_mem.virtualAddress ? (void *)sess->hw_bs_mem.virtualAddress : (void *)eos_scratch;
            uint64_t eos_ba  = sess->hw_bs_mem.virtualAddress ? sess->hw_bs_mem.busAddress : 0u;
            uint32_t eos_cap = (sess->hw_bs_mem.virtualAddress && sess->hw_bs_mem.size >= 256u)
                                   ? (uint32_t)((sess->hw_bs_mem.size > DIJUN_VPU_MAX_PKT_BYTES_V2)
                                                    ? DIJUN_VPU_MAX_PKT_BYTES_V2
                                                    : sess->hw_bs_mem.size)
                                   : (uint32_t)sizeof(eos_scratch);
            uint32_t vc_codec = (sess->codec_type == DIJUN_VPU_CODEC_HEVC)
                                    ? DIJUN_VCENC_CODEC_HEVC
                                    : DIJUN_VCENC_CODEC_H264;
            fill_vcenc_in_v2(dummy_in, sess->hw_yuv_mem.busAddress, sess->hw_yuv_mem.busAddress, 0u,
                             eos_va, eos_ba, eos_cap, DIJUN_VCENC_PREDICTED_FRAME, 0, 1u,
                             sess->hw_pic_cnt, 0, sess->hw_gop_cfg_blob,
                             vc_codec, sess->width, sess->height, sess->fps, 0);
            (void)ctx->hw_ops.vcenc_strm_end(sess->hw_vc_inst, dummy_in, dummy_out);
        }
        if (free_dout) free(dummy_out);
        if (free_din)  free(dummy_in);
    }
    if (sess->hw_ewl_inst && ctx->hw_ops.ewl_free_linear) {
        if (sess->hw_yuv_mem.virtualAddress) ctx->hw_ops.ewl_free_linear(sess->hw_ewl_inst, &sess->hw_yuv_mem);
        if (sess->hw_bs_mem.virtualAddress) ctx->hw_ops.ewl_free_linear(sess->hw_ewl_inst, &sess->hw_bs_mem);
    }
    if (sess->hw_vc_inst && ctx->hw_ops.vcenc_release) {
        pthread_mutex_lock(&ctx->venc_lifecycle_mu);
        (void)ctx->hw_ops.vcenc_release(sess->hw_vc_inst);
        if (sess->hw_ewl_owned && sess->hw_ewl_inst && ctx->hw_ops.ewl_release) {
            (void)ctx->hw_ops.ewl_release(sess->hw_ewl_inst);
            sess->hw_ewl_inst = NULL;
            sess->hw_ewl_owned = 0;
        }
        pthread_mutex_unlock(&ctx->venc_lifecycle_mu);
    } else if (sess->hw_ewl_owned && sess->hw_ewl_inst && ctx->hw_ops.ewl_release) {
        pthread_mutex_lock(&ctx->venc_lifecycle_mu);
        (void)ctx->hw_ops.ewl_release(sess->hw_ewl_inst);
        pthread_mutex_unlock(&ctx->venc_lifecycle_mu);
    }
    if (sess->rgb_csc_frames > 0u) {
        uint64_t n = (uint64_t)sess->rgb_csc_frames;
        dijun_vpu_hw_logf(ctx,
                          "enc_rgb_csc_stats: sid=%u codec=%u %ux%u frames=%u threads=%u "
                          "sync_avg_us=%llu csc_avg_us=%llu enc_avg_us=%llu",
                          sess->session_id, sess->codec_type, sess->width, sess->height,
                          sess->rgb_csc_frames, sess->rgb_csc_threads_last,
                          (unsigned long long)((sess->rgb_csc_sync_ns / n) / 1000ULL),
                          (unsigned long long)((sess->rgb_csc_conv_ns / n) / 1000ULL),
                          (unsigned long long)((sess->rgb_csc_enc_ns  / n) / 1000ULL));
        sess->rgb_csc_frames = 0u;
        sess->rgb_csc_threads_last = 0u;
        sess->rgb_csc_sync_ns = 0ULL;
        sess->rgb_csc_conv_ns = 0ULL;
        sess->rgb_csc_enc_ns = 0ULL;
    }
    rgb_csc_pool_destroy(sess);
    free(sess->hw_enc_out_buf); sess->hw_enc_out_buf = NULL;
    free(sess->hw_enc_in_buf);  sess->hw_enc_in_buf = NULL;
    free(sess->hw_gop_cfg_offset); sess->hw_gop_cfg_offset = NULL;
    free(sess->hw_gop_special_cfg); sess->hw_gop_special_cfg = NULL;
    free(sess->hw_gop_pic_cfg); sess->hw_gop_pic_cfg = NULL;
    sess->hw_vc_inst = NULL;
    sess->hw_ewl_inst = NULL;
    sess->hw_ewl_owned = 0;
    sess->hw_strm_started = 0;
    sess->hw_pic_cnt = 0u;
    memset(&sess->hw_bs_mem, 0, sizeof(sess->hw_bs_mem));
    memset(&sess->hw_yuv_mem, 0, sizeof(sess->hw_yuv_mem));
}

void dijun_vpu_hw_enc_flush(struct dijun_vpu_hw_session *sess)
{
    if (!sess) return;
    if (sess->oss_enc) {
        (void)dijun_vpu_oss_enc_reset(sess->oss_enc);
        sess->frame_index = 0u;
        sess->hw_force_next_idr = 1;
        return;
    }
    sess->sw_h264.has_ref = 0;
    sess->sw_h264.frame_num = 0u;
    sess->frame_index = 0u;
    sess->hw_frames_since_idr = 0u;
    sess->hw_force_next_idr = 1;
    sess->hw_dyn_hdr_has_pending_rpu = 0u;
    sess->hw_dyn_hdr_pending_rpu_len = 0u;
    dijun_vpu_hw_mem_flush_enc_cache(sess);
}

static int map_fd_local(int fd, size_t min_len, int prot, void **out_ptr, size_t *out_map_len)
{
    if (fd < 0 || !out_ptr || !out_map_len) return -EINVAL;
    struct stat sb;
    if (fstat(fd, &sb) != 0) return -errno;
    size_t sz = (sb.st_size > 0) ? (size_t)sb.st_size : min_len;
    if (sz < min_len || sz == 0u) return -EINVAL;
    void *p = mmap(NULL, sz, prot, MAP_SHARED, fd, 0);
    if (p == MAP_FAILED) return -errno;
    *out_ptr = p;
    *out_map_len = sz;
    return 0;
}

static int map_fd_sess(struct dijun_vpu_hw_session *sess, int fd, size_t min_len, int prot,
                       void **out_ptr, size_t *out_map_len, int *out_owned_map)
{
    if (out_owned_map) *out_owned_map = 0;
    if (sess && dijun_vpu_hw_mem_map_fd_cached(sess, fd, min_len, prot, out_ptr, out_map_len) == 0) {
        return 0;
    }
    int rc = map_fd_local(fd, min_len, prot, out_ptr, out_map_len);
    if (rc == 0 && out_owned_map) *out_owned_map = 1;
    return rc;
}

static inline void unmap_fd_sess(void *ptr, size_t map_len, int owned_map)
{
    if (owned_map && ptr && map_len > 0u) {
        munmap(ptr, map_len);
    }
}

static int encode_frame_vc8000e(struct dijun_vpu_hw_session *sess,
                                int in_fd, int out_fd,
                                const struct dijun_vpu_process_req_v2 *pr,
                                uint32_t width, uint32_t height, uint32_t fmt,
                                uint32_t stride_bytes, uint32_t slice_h,
                                uint32_t fidx, int force_idr,
                                uint8_t *out_map, size_t eff_cap,
                                size_t *out_written, int *out_is_idr, int *out_zc_iova,
                                int *out_rpu_injected)
{
    *out_written = 0u;
    *out_zc_iova = 0;
    if (out_rpu_injected) *out_rpu_injected = 0;
    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    if (!ctx || sess->enc_engine != DIJUN_ENC_ENGINE_HW_VC8000E ||
        !sess->hw_vc_inst || !sess->hw_bs_mem.virtualAddress ||
        width != sess->width || height != sess->height) {
        return -EOPNOTSUPP;
    }

    /* Dynamic bitrate/fps/VBR update if requested */
    int req_vbr = (pr->flags & DIJUN_VPU_FLAG_ENC_VBR) ? 1 : sess->hw_vbr_enabled;
    if ((pr->target_bitrate > 0u || pr->target_fps > 0u || req_vbr != sess->hw_vbr_enabled) &&
        ctx->hw_ops.vcenc_get_rc && ctx->hw_ops.vcenc_set_rc) {
        uint32_t new_fps = (pr->target_fps >= 1u && pr->target_fps <= 240u) ? pr->target_fps : sess->fps;
        uint32_t max_dim = (width >= height) ? width : height;
        uint32_t new_bps = dijun_vpu_clamp_bitrate_ex(
            pr->target_bitrate ? pr->target_bitrate : sess->bitrate, max_dim, new_fps);
        if (new_bps != sess->bitrate || new_fps != sess->fps || req_vbr != sess->hw_vbr_enabled) {
            uint8_t *rc_ctrl = (uint8_t *)calloc(1u, DIJUN_VCENC_RC_ALLOC_BYTES);
            if (rc_ctrl) {
                if (ctx->hw_ops.vcenc_get_rc(sess->hw_vc_inst, rc_ctrl) == 0) {
                    uint32_t u_one = 1u, u_zero = 0u;
                    uint32_t vbr_flag = req_vbr ? 1u : 0u;
                    uint32_t rc_mode  = req_vbr ? 2u : 1u;
                    memcpy(rc_ctrl + 0x28u, &new_bps, 4u);
                    memcpy(rc_ctrl + 0x2cu, &new_bps, 4u);
                    memcpy(rc_ctrl + 0x34u, &u_zero, 4u); /* hrd = 0 */
                    memcpy(rc_ctrl + 0x38u, &new_bps, 4u);
                    memcpy(rc_ctrl + 0x7cu, &vbr_flag, 4u);
                    memcpy(rc_ctrl + 0x80u, &rc_mode, 4u);
                    memcpy(rc_ctrl + 0xa8u, &new_fps, 4u);
                    memcpy(rc_ctrl + 0xacu, &u_one, 4u);
                    if (ctx->hw_ops.vcenc_set_rc(sess->hw_vc_inst, rc_ctrl) == 0) {
                        sess->bitrate = new_bps;
                        sess->fps = new_fps;
                        sess->hw_vbr_enabled = req_vbr;
                    }
                }
                free(rc_ctrl);
            }
        }
    }

    /* Dynamic HDR flags from per-frame BufferHandle DMTA v4 metadata */
    if (pr->flags & DIJUN_VPU_FLAG_HDR_VIVID) sess->hw_hdr_vivid = 1u;
    if (pr->flags & DIJUN_VPU_FLAG_HDR_HLG) {
        sess->hw_hdr_mode = 2u;
        if (!sess->hw_vui_present) {
            sess->hw_vui_present = 1u;
            sess->hw_vui_primaries = 9u;
            sess->hw_vui_transfer = 18u;
            sess->hw_vui_matrix = 9u;
            sess->hw_vui_full_range = 0u;
        }
    } else if (pr->flags & DIJUN_VPU_FLAG_HDR_PQ) {
        sess->hw_hdr_mode = 1u;
        if (!sess->hw_vui_present) {
            sess->hw_vui_present = 1u;
            sess->hw_vui_primaries = 9u;
            sess->hw_vui_transfer = 16u;
            sess->hw_vui_matrix = 9u;
            sess->hw_vui_full_range = 0u;
        }
    }

    int is_rgb32 = (int)dijun_vpu_fmt_is_rgb32(fmt);
    int is_p010_vu = (fmt == DIJUN_VPU_FMT_P010_VU) ? 1 : 0;
    int is_p010 = (int)dijun_vpu_fmt_is_p010(fmt);
    uint32_t hw_fmt = is_rgb32 ? DIJUN_VPU_FMT_NV12 : (is_p010_vu ? DIJUN_VPU_FMT_P010 : fmt);

    /* CAM-HDR-03 FIX: If session was opened at 8-bit NV12 and dynamically receives
     * 10-bit P010/P010_VU (e.g. DYN_HDL recording Surface), rebuild VC8000E as Main10/High10
     * with 2B/sample EWL buffer so neither VCEnc nor hw_yuv_mem ever overflows 24.9 MB! */
    uint32_t want_bd = is_p010 ? 10u : 8u;
    if (want_bd != sess->bit_depth) {
        dijun_vpu_hw_enc_release_session(ctx, sess);
        sess->color_format = hw_fmt;
        sess->bit_depth = want_bd;
        sess->stride_bytes = dijun_vpu_aligned_stride_bytes(width, hw_fmt);
        sess->stride_pixels = dijun_vpu_aligned_stride_pixels(width, hw_fmt);
        if (dijun_vpu_hw_enc_init_session(ctx, sess) != 0 ||
            !sess->hw_vc_inst || !sess->hw_bs_mem.virtualAddress) {
            return -EIO;
        }
        force_idr = 1;
    }

    uint32_t bpp = is_rgb32 ? 4u : (is_p010 ? 2u : 1u);
    uint32_t min_row_b = width * bpp;
    if (stride_bytes < min_row_b) stride_bytes = dijun_vpu_aligned_stride_bytes(width, fmt);
    uint32_t hw_stride_b = (is_rgb32 || is_p010_vu)
                               ? dijun_vpu_aligned_stride_bytes(width, hw_fmt)
                               : stride_bytes;
    uint32_t eff_hw_stride_b = hw_stride_b;

    /* VPU-BUG-06 FIX: BufferHandle / tight DMA-BUF inputs place UV at stride * height (e.g. 1080),
     * NOT stride * 1088! Auto-detect tight plane height from flag or backing byte size so 1080p
     * zero-copy never shifts UV by +8 rows into trailing DMTA v4 metadata! */
    uint32_t zc_plane_h = ((pr->flags & DIJUN_VPU_FLAG_TIGHT_PLANE_H) != 0u) ? height : slice_h;
    if (zc_plane_h > height && in_fd >= 0) {
        struct stat st_in;
        if (fstat(in_fd, &st_in) == 0 && st_in.st_size > 0) {
            size_t raw_avail = (size_t)st_in.st_size;
            if ((raw_avail & 4095u) == 0u && raw_avail >= 8192u &&
                raw_avail < (size_t)pr->in_offset + (size_t)hw_stride_b * (size_t)zc_plane_h +
                            (size_t)hw_stride_b * (size_t)(height / 2u) + 4096u) {
                /* Tight BufferHandle with 4K DMTA footer cannot hold 16-row padded plane_h */
                if (pr->in_bytes_used > 0u &&
                    (size_t)pr->in_bytes_used < (size_t)hw_stride_b * ((size_t)zc_plane_h + (size_t)(height / 2u))) {
                    zc_plane_h = height;
                }
            }
            if (raw_avail < (size_t)pr->in_offset + (size_t)hw_stride_b * ((size_t)zc_plane_h + (size_t)(height / 2u))) {
                zc_plane_h = height;
            }
        }
    }

    size_t y_plane_bytes = (size_t)hw_stride_b * (size_t)zc_plane_h;
    size_t uv_plane_bytes = (size_t)hw_stride_b * (size_t)(height / 2u);
    size_t min_in_bytes = is_rgb32
                              ? ((size_t)pr->in_offset + (size_t)stride_bytes * (size_t)(height - 1u) + (size_t)min_row_b)
                              : ((size_t)pr->in_offset + y_plane_bytes + uv_plane_bytes);

    uint64_t in_iova = 0u, out_iova = 0u;
    uint64_t bus_luma = 0u, bus_chroma_u = 0u, bus_chroma_v = 0u;

    /* Zero-copy path via 16-slot encoder SMMU IOVA cache (eliminates 4K60 TLB map/unmap storm) */
    if (!is_rgb32 && !is_p010_vu && (stride_bytes % 64u) == 0u &&
        dijun_vpu_hw_mem_map_enc_cached(sess, in_fd, DIJUN_VPU_MEMMAP_FLAG_ENC,
                                        min_in_bytes, &in_iova) == 0 &&
        ((in_iova + pr->in_offset) % 64u) == 0u) {
        /* F7 FIX: Flush CPU D-cache to DRAM strictly AFTER MEMMAP_IOVA (once in_fd is attached
         * to venc0 SMMU) using SYNC_END|SYNC_WRITE; pure camera/GPU inputs bypass sync completely. */
        if ((pr->flags & DIJUN_VPU_FLAG_CPU_TOUCHED_IN) != 0u) {
            dijun_vpu_dmabuf_sync_with_ops(&ctx->sys_ops, in_fd,
                                           DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        }
        bus_luma = in_iova + (uint64_t)pr->in_offset;
        bus_chroma_u = bus_luma + (uint64_t)y_plane_bytes;
        if (fmt == DIJUN_VPU_FMT_I420) {
            bus_chroma_v = bus_chroma_u + (uint64_t)(stride_bytes / 2u) * (uint64_t)(zc_plane_h / 2u);
        }
        *out_zc_iova = 1;
    } else {
        uint32_t dst_stride_b = dijun_vpu_aligned_stride_bytes(width, hw_fmt);
        size_t need_yuv_mem = (size_t)dst_stride_b * (size_t)sess->slice_height * 3u / 2u;
        if (need_yuv_mem > (size_t)DIJUN_VPU_ENC_MAX_FRAME_BYTES) {
            return -ERANGE;
        }
        /* CAM-HDR-03 defense-in-depth: Reallocate hw_yuv_mem if undersized before ANY memset! */
        if ((!sess->hw_yuv_mem.virtualAddress || sess->hw_yuv_mem.size < need_yuv_mem) &&
            sess->hw_ewl_inst && ctx->hw_ops.ewl_malloc_linear && ctx->hw_ops.ewl_free_linear) {
            if (sess->hw_yuv_mem.virtualAddress) {
                ctx->hw_ops.ewl_free_linear(sess->hw_ewl_inst, &sess->hw_yuv_mem);
            }
            memset(&sess->hw_yuv_mem, 0, sizeof(sess->hw_yuv_mem));
            sess->hw_yuv_mem.mem_type = DIJUN_EWL_MEM_TYPE_IN_SURFACE;
            (void)ctx->hw_ops.ewl_malloc_linear(sess->hw_ewl_inst, (uint32_t)need_yuv_mem,
                                                4096u, &sess->hw_yuv_mem);
        }
        if (!sess->hw_yuv_mem.virtualAddress || sess->hw_yuv_mem.size < need_yuv_mem) {
            return -ENOMEM;
        }

        void *in_map = NULL;
        size_t in_map_sz = 0u;
        int in_owned_map = 0;
        size_t tight_need = is_rgb32
                                ? ((size_t)min_row_b * (size_t)height)
                                : ((size_t)min_row_b * (size_t)height * 3u / 2u);
        if (map_fd_sess(sess, in_fd, (size_t)pr->in_offset + tight_need, PROT_READ,
                        &in_map, &in_map_sz, &in_owned_map) != 0) {
            return -EINVAL;
        }
        uint64_t t_rgb_0 = is_rgb32 ? enc_mono_now_ns() : 0ULL;
        dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
        uint64_t t_rgb_1 = is_rgb32 ? enc_mono_now_ns() : 0ULL;
        const uint8_t *src = (const uint8_t *)in_map + pr->in_offset;
        size_t avail = in_map_sz - (size_t)pr->in_offset;
        if (dijun_vpu_has_dmta_tail((const uint8_t *)in_map, in_map_sz) && avail >= 4096u) {
            avail -= 4096u;
        }
        uint8_t *dst = (uint8_t *)sess->hw_yuv_mem.virtualAddress;
        uint8_t *dst_uv = dst + (size_t)dst_stride_b * (size_t)sess->slice_height;
        uint32_t rgb_thr = 1u;
        if (is_rgb32) {
            uint32_t eff_rgb_sb = (avail >= (size_t)stride_bytes * (size_t)height)
                                      ? stride_bytes
                                      : min_row_b;
            rgb_thr = convert_rgb32_to_nv12_bt709_sess(sess, src, eff_rgb_sb,
                                                       (fmt == DIJUN_VPU_FMT_BGRA8888) ? 1 : 0,
                                                       width, height, dst, dst_uv,
                                                       dst_stride_b, sess->slice_height);
        } else if (is_p010_vu) {
            uint32_t eff_src_sb = (avail >= (size_t)stride_bytes * (size_t)height * 3u / 2u)
                                      ? stride_bytes
                                      : min_row_b;
            uint32_t src_ph = (zc_plane_h > height &&
                               avail >= (size_t)eff_src_sb * ((size_t)zc_plane_h + (size_t)(height / 2u)))
                                  ? zc_plane_h
                                  : height;
            convert_p010_vu_to_p010_uv(src, eff_src_sb, src_ph, width, height,
                                       dst, dst_uv, dst_stride_b);
            fill_yuv420sp_padding(dst, dst_uv, width * 2u, (width / 2u) * 4u,
                                  height, dst_stride_b, sess->slice_height, 1);
        } else {
            uint32_t eff_src_sb = (avail >= (size_t)stride_bytes * (size_t)height * 3u / 2u)
                                      ? stride_bytes
                                      : min_row_b;
            uint32_t src_ph = (zc_plane_h > height &&
                               avail >= (size_t)eff_src_sb * ((size_t)zc_plane_h + (size_t)(height / 2u)))
                                  ? zc_plane_h
                                  : height;
            for (uint32_t y = 0u; y < height; y++) {
                memcpy(dst + (size_t)y * dst_stride_b, src + (size_t)y * eff_src_sb, min_row_b);
            }
            const uint8_t *src_uv = src + (size_t)eff_src_sb * (size_t)src_ph;
            for (uint32_t y = 0u; y < height / 2u; y++) {
                memcpy(dst_uv + (size_t)y * dst_stride_b, src_uv + (size_t)y * eff_src_sb, min_row_b);
            }
            fill_yuv420sp_padding(dst, dst_uv, min_row_b, min_row_b,
                                  height, dst_stride_b, sess->slice_height, is_p010);
        }
        uint64_t t_rgb_2 = is_rgb32 ? enc_mono_now_ns() : 0ULL;
        dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
        if (is_rgb32) {
            uint64_t t_rgb_3 = enc_mono_now_ns();
            if (t_rgb_1 >= t_rgb_0) sess->rgb_csc_sync_ns += (t_rgb_1 - t_rgb_0);
            if (t_rgb_3 >= t_rgb_2) sess->rgb_csc_sync_ns += (t_rgb_3 - t_rgb_2);
            if (t_rgb_2 >= t_rgb_1) sess->rgb_csc_conv_ns += (t_rgb_2 - t_rgb_1);
            sess->rgb_csc_threads_last = rgb_thr;
            sess->rgb_csc_frames++;
        }
        unmap_fd_sess(in_map, in_map_sz, in_owned_map);
        bus_luma = sess->hw_yuv_mem.busAddress;
        bus_chroma_u = bus_luma + (uint64_t)dst_stride_b * (uint64_t)sess->slice_height;
        eff_hw_stride_b = dst_stride_b;
    }

    /* VPU-BUG-06 + R2-Track5 FIX: Configure VCEncPreProcessingCfg strictly AFTER deciding
     * zero-copy vs copy-fallback so origWidth ALWAYS matches the true DMA buffer pitch
     * (either input stride_bytes on zero-copy or 128B dst_stride_b on copy-fallback),
     * while keeping origHeight = visible `height` (NOT padded `slice_h`). */
    uint32_t eff_stride_px = eff_hw_stride_b / ((hw_fmt == DIJUN_VPU_FMT_P010) ? 2u : 1u);
    if ((hw_fmt != sess->hw_preproc_fmt || eff_stride_px != sess->hw_preproc_orig_w ||
         height != sess->hw_preproc_orig_h) &&
        ctx->hw_ops.vcenc_get_preproc && ctx->hw_ops.vcenc_set_preproc) {
        uint8_t *pre_ctrl = (uint8_t *)calloc(1u, DIJUN_VCENC_PREPROC_ALLOC_BYTES);
        if (pre_ctrl) {
            if (ctx->hw_ops.vcenc_get_preproc(sess->hw_vc_inst, pre_ctrl) == 0) {
                uint32_t in_type = vcenc_input_type(hw_fmt);
                void *null_ptr = NULL;
                memcpy(pre_ctrl + 0x00u, &eff_stride_px, 4u);
                memcpy(pre_ctrl + 0x04u, &height, 4u);
                memcpy(pre_ctrl + 0x10u, &eff_stride_px, 4u);
                memcpy(pre_ctrl + 0x14u, &height, 4u);
                memcpy(pre_ctrl + 0x18u, &in_type, 4u);
                memcpy(pre_ctrl + 0xf90u, &null_ptr, sizeof(void *));
                if (ctx->hw_ops.vcenc_set_preproc(sess->hw_vc_inst, pre_ctrl) == 0) {
                    sess->hw_preproc_fmt = hw_fmt;
                    sess->hw_preproc_orig_w = eff_stride_px;
                    sess->hw_preproc_orig_h = height;
                }
            }
            free(pre_ctrl);
        }
    }

    int zc_out = 0;
    if (out_map && eff_cap >= DIJUN_VCENC_MIN_OUTBUF_BYTES &&
        dijun_vpu_hw_mem_map_enc_cached(sess, out_fd, DIJUN_VPU_MEMMAP_FLAG_ENC, eff_cap, &out_iova) == 0) {
        zc_out = 1;
    }

    uint8_t *enc_in  = sess->hw_enc_in_buf ? sess->hw_enc_in_buf : (uint8_t *)calloc(1u, DIJUN_VCENC_IN_ALLOC_BYTES);
    uint8_t *enc_out = sess->hw_enc_out_buf ? sess->hw_enc_out_buf : (uint8_t *)calloc(1u, DIJUN_VCENC_OUT_ALLOC_BYTES);
    int free_enc_in  = (enc_in != sess->hw_enc_in_buf) ? 1 : 0;
    int free_enc_out = (enc_out != sess->hw_enc_out_buf) ? 1 : 0;
    if (!enc_in || !enc_out) {
        if (free_enc_out) free(enc_out);
        if (free_enc_in)  free(enc_in);
        return -ENOMEM;
    }
    memset(enc_out, 0, DIJUN_VCENC_OUT_ALLOC_BYTES);

    uint8_t *bs_va_base = zc_out ? out_map : (uint8_t *)sess->hw_bs_mem.virtualAddress;
    uint64_t bs_ba_base = zc_out ? out_iova : sess->hw_bs_mem.busAddress;
    uint32_t bs_cap_max = zc_out
                              ? (uint32_t)eff_cap
                              : (uint32_t)DIJUN_VPU_MAX_PKT_BYTES_V2;
    if (bs_cap_max > DIJUN_VPU_MAX_PKT_BYTES_V2) {
        bs_cap_max = DIJUN_VPU_MAX_PKT_BYTES_V2;
    }

    int rc = -EIO;
    uint32_t hdr_off = 0u;
    int is_idr = (fidx == 0u || force_idr || sess->hw_force_next_idr ||
                  (sess->gop > 0u && sess->hw_frames_since_idr >= sess->gop)) ? 1 : 0;
    uint32_t coding_type = is_idr ? DIJUN_VCENC_INTRA_FRAME : DIJUN_VCENC_PREDICTED_FRAME;
    int32_t poc = is_idr ? 0 : (int32_t)sess->hw_frames_since_idr;
    uint32_t dvfs_codec = (sess->codec_type == DIJUN_VPU_CODEC_HEVC)
                              ? DIJUN_VCENC_CODEC_HEVC
                              : DIJUN_VCENC_CODEC_H264;

    if (!sess->hw_strm_started) {
        fill_vcenc_in_v2(enc_in, bus_luma, bus_chroma_u, bus_chroma_v,
                         bs_va_base, bs_ba_base, bs_cap_max,
                         DIJUN_VCENC_INTRA_FRAME, 0, 0u, 0u, 1, sess->hw_gop_cfg_blob,
                         dvfs_codec, width, height, sess->fps, 1);
        if (bs_cap_max >= DIJUN_VCENC_MIN_OUTBUF_BYTES &&
            ctx->hw_ops.vcenc_strm_start(sess->hw_vc_inst, enc_in, enc_out) == 0) {
            if (zc_out) {
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            }
            memcpy(&hdr_off, enc_out + 0x04u, 4u);
            if (hdr_off > 0u && hdr_off < bs_cap_max) {
                uint32_t max_hdr_cap = (bs_cap_max > DIJUN_VCENC_MIN_OUTBUF_BYTES + 256u)
                                           ? (bs_cap_max - DIJUN_VCENC_MIN_OUTBUF_BYTES)
                                           : hdr_off;
                if (max_hdr_cap > (uint32_t)sizeof(sess->hw_stream_hdr)) {
                    max_hdr_cap = (uint32_t)sizeof(sess->hw_stream_hdr);
                }
                if (zc_out) dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                hdr_off = inject_vui_into_stream_hdr(sess, is_rgb32, bs_va_base, hdr_off, max_hdr_cap);
                if (zc_out) dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
            }
            if (hdr_off < bs_cap_max && (bs_cap_max - hdr_off) >= DIJUN_VCENC_MIN_OUTBUF_BYTES &&
                (hdr_off == 0u || dijun_vpu_has_annexb_start(bs_va_base, hdr_off))) {
                sess->hw_strm_started = 1;
                if (hdr_off > 0u && hdr_off <= (uint32_t)sizeof(sess->hw_stream_hdr)) {
                    memcpy(sess->hw_stream_hdr, bs_va_base, hdr_off);
                    sess->hw_stream_hdr_len = hdr_off;
                }
            }
        }
    }

    if (sess->hw_strm_started && hdr_off < bs_cap_max && (bs_cap_max - hdr_off) >= DIJUN_VCENC_MIN_OUTBUF_BYTES) {
        uint32_t hw_pc = sess->hw_pic_cnt;
        memset(enc_out, 0, DIJUN_VCENC_OUT_ALLOC_BYTES);
        fill_vcenc_in_v2(enc_in, bus_luma, bus_chroma_u, bus_chroma_v,
                         bs_va_base + hdr_off, bs_ba_base + hdr_off, bs_cap_max - hdr_off,
                         coding_type, poc, (hw_pc == 0u) ? 0u : 1u, hw_pc, is_idr, sess->hw_gop_cfg_blob,
                         dvfs_codec, width, height, sess->fps, 1);
        uint64_t t_enc_s = is_rgb32 ? enc_mono_now_ns() : 0ULL;
        int32_t enc_call_rc = ctx->hw_ops.vcenc_strm_encode(sess->hw_vc_inst, enc_in, enc_out, NULL, NULL);
        if (is_rgb32) {
            uint64_t t_enc_e = enc_mono_now_ns();
            if (t_enc_e >= t_enc_s) sess->rgb_csc_enc_ns += (t_enc_e - t_enc_s);
        }
        if (enc_call_rc >= 0) {
            if (zc_out) {
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            }
            uint32_t strm_sz = 0u;
            uint32_t out_ct = coding_type;
            memcpy(&out_ct, enc_out + 0x00u, 4u);
            memcpy(&strm_sz, enc_out + 0x04u, 4u);
            size_t total_au = (size_t)hdr_off + (size_t)strm_sz;
            if (strm_sz > 0u && total_au > 4u && total_au <= eff_cap &&
                total_au <= (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2 &&
                dijun_vpu_has_annexb_start(bs_va_base, total_au)) {
                int eff_idr = (out_ct == DIJUN_VCENC_INTRA_FRAME || is_idr) ? 1 : 0;
                if (out_map) {
                    dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                }
                /* Prepend cached VPS/SPS/PPS inline if HW emitted a bare IDR slice */
                if (eff_idr && hdr_off == 0u && sess->hw_stream_hdr_len > 0u &&
                    !annexb_has_param_sets(bs_va_base, total_au, sess->codec_type) &&
                    (size_t)sess->hw_stream_hdr_len + total_au <= eff_cap &&
                    (size_t)sess->hw_stream_hdr_len + total_au <= (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2) {
                    if (out_map) {
                        memmove(out_map + sess->hw_stream_hdr_len, bs_va_base, total_au);
                        memcpy(out_map, sess->hw_stream_hdr, sess->hw_stream_hdr_len);
                    }
                    total_au += (size_t)sess->hw_stream_hdr_len;
                } else if (!zc_out && out_map) {
                    memcpy(out_map, bs_va_base, total_au);
                }

                /* Inject ITU-T T.35 CUVA HDR Vivid / HDR10 PREFIX_SEI_NUT immediately before VCL slice */
                if (out_map && (sess->hw_hdr_vivid || (sess->hw_hdr_mode == 1u && eff_idr))) {
                    uint8_t sei_nal[128];
                    size_t sei_len = build_hdr_prefix_sei_annexb(sess, fidx, eff_idr,
                                                                 sei_nal, sizeof(sei_nal));
                    if (sei_len > 0u &&
                        total_au + sei_len <= eff_cap &&
                        total_au + sei_len <= (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2) {
                        size_t vcl_off = find_first_vcl_start_offset(out_map, total_au, sess->codec_type);
                        if (vcl_off <= total_au) {
                            memmove(out_map + vcl_off + sei_len, out_map + vcl_off, total_au - vcl_off);
                            memcpy(out_map + vcl_off, sei_nal, sei_len);
                            total_au += sei_len;
                        }
                    }
                }
                /* Wave C2: Append SpatialDap Vision Profile 8.4/8.1 NAL_UNSPEC62 RPU as suffix NAL
                 * (preserves VPS/SPS/PPS at offset 0 for OHOS Mpeg4Muxer). Never claim RPU_ATTACHED
                 * unless bytes were actually appended. */
                if (out_map && sess->hw_dyn_hdr_profile != DIJUN_DYN_HDR_ENC_PROFILE_NONE &&
                    sess->hw_dyn_hdr_has_pending_rpu && sess->hw_dyn_hdr_pending_rpu_len > 0u) {
                    size_t new_au_len = total_au;
                    int rpu_rc = dijun_vpu_rpu_inject_into_hevc_au(
                        out_map, total_au, eff_cap,
                        sess->hw_dyn_hdr_pending_rpu, sess->hw_dyn_hdr_pending_rpu_len,
                        &new_au_len);
                    if (rpu_rc != 0) {
                        sess->hw_dyn_hdr_has_pending_rpu = 0u;
                        sess->hw_dyn_hdr_pending_rpu_len = 0u;
                        sess->hw_force_next_idr = 1;
                        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                        if (free_enc_out) free(enc_out);
                        if (free_enc_in)  free(enc_in);
                        return rpu_rc;
                    }
                    total_au = new_au_len;
                    sess->hw_dyn_hdr_has_pending_rpu = 0u;
                    sess->hw_dyn_hdr_pending_rpu_len = 0u;
                    if (out_rpu_injected) *out_rpu_injected = 1;
                }
                if (out_map) {
                    dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                }
                *out_written = total_au;
                *out_is_idr = eff_idr;
                sess->hw_pic_cnt++;
                sess->hw_force_next_idr = 0;
                sess->hw_frames_since_idr = eff_idr ? 1u : (sess->hw_frames_since_idr + 1u);
                rc = 0;
            }
        }
    }

    if (free_enc_out) free(enc_out);
    if (free_enc_in)  free(enc_in);
    return rc;
}

int dijun_vpu_hw_enc_process_frame(struct dijun_vpu_hw_session *sess,
                                   const struct dijun_vpu_process_req_v2 *pr,
                                   int in_fd, int out_fd,
                                   struct dijun_vpu_process_resp_v2 *resp)
{
    memset(resp, 0, sizeof(*resp));
    uint32_t fidx = sess->frame_index;
    uint32_t width = pr->width >= 16u ? pr->width : sess->width;
    uint32_t height = pr->height >= 16u ? pr->height : sess->height;
    int is_eos = (pr->flags & DIJUN_VPU_FLAG_EOS) ? 1 : 0;

    resp->frame_index = fidx;
    resp->timestamp_us = pr->timestamp_us;
    resp->out_width = width;
    resp->out_height = height;
    resp->backend_used = DIJUN_VPU_BACKEND_NONE;

    if (is_eos && pr->in_bytes_used == 0u) {
        resp->out_flags = DIJUN_VPU_FLAG_EOS;
        if (sess->enc_engine == DIJUN_ENC_ENGINE_OSS_VCMD) {
            resp->backend_used = DIJUN_VPU_BACKEND_OSS_VCMD;
        } else if (sess->enc_engine == DIJUN_ENC_ENGINE_HW_VC8000E) {
            resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
        } else {
            resp->backend_used = DIJUN_VPU_BACKEND_VCMD_SW_CODEC;
        }
        return 0;
    }
    if (in_fd < 0 || out_fd < 0) return -EINVAL;

    if (pr->target_fps > DIJUN_VPU_ENC_MAX_FPS ||
        pr->target_bitrate > DIJUN_VPU_MAX_BITRATE_BPS_V2 ||
        (pr->target_bitrate > 0u && pr->target_bitrate < DIJUN_VPU_MIN_BITRATE_BPS)) {
        return -EINVAL;
    }
    if (pr->target_fps >= 1u) sess->target_req_fps = pr->target_fps;
    if (pr->target_bitrate > 0u) sess->target_req_bitrate = pr->target_bitrate;

    struct dijun_vpu_process_req_v2 eff_pr = *pr;
    uint32_t th_req_fps = sess->target_req_fps ? sess->target_req_fps : (sess->fps ? sess->fps : 30u);
    uint32_t th_req_br = sess->target_req_bitrate ? sess->target_req_bitrate : sess->bitrate;
    uint32_t th_eff_fps = th_req_fps;
    uint32_t th_eff_br = th_req_br;
    enum dijun_vpu_thermal_action th_act = dijun_vpu_hw_thermal_eval(
        sess->ctx, width, height, th_req_fps, th_req_br, &th_eff_fps, &th_eff_br);
    if (th_act == DIJUN_VPU_THERM_ACTION_STOP_RECORDING) {
        resp->out_flags |= DIJUN_VPU_FLAG_EOS | DIJUN_VPU_FLAG_THERMAL_STOP;
        resp->backend_used = DIJUN_VPU_BACKEND_NONE;
        dijun_vpu_hw_logf(sess->ctx, "enc_thermal_stop: sid=%u %ux%u@%u",
                          sess->session_id, width, height, th_req_fps);
        return -ESHUTDOWN;
    }
    if (th_act == DIJUN_VPU_THERM_ACTION_CLAMP_BITRATE ||
        th_act == DIJUN_VPU_THERM_ACTION_THROTTLE_FPS) {
        eff_pr.target_bitrate = th_eff_br;
        eff_pr.target_fps = th_eff_fps;
        resp->out_flags |= DIJUN_VPU_FLAG_THERMAL_THROTTLED;
    } else if (sess->bitrate != th_eff_br || sess->fps != th_eff_fps) {
        /* Thermal cooldown: restore effective RC targets back to caller target_req_*. */
        eff_pr.target_bitrate = th_eff_br;
        eff_pr.target_fps = th_eff_fps;
    }
    pr = &eff_pr;

    uint32_t hint_fmt = sess->color_format;
    uint32_t hint_stride_b = sess->stride_bytes;
    if ((pr->reserved & 0x80000000u) != 0u) {
        hint_fmt = (pr->reserved >> 24) & 0x7Fu;
        uint32_t hs = pr->reserved & 0x00FFFFFFu;
        uint32_t min_rb = width * (dijun_vpu_fmt_is_rgb32(hint_fmt) ? 4u
                                   : (dijun_vpu_fmt_is_p010(hint_fmt) ? 2u : 1u));
        if (hs >= min_rb) hint_stride_b = hs;
    }

    void *out_map = NULL;
    size_t out_map_sz = 0u;
    int out_owned_map = 0;
    int rc = map_fd_sess(sess, out_fd, pr->out_capacity ? pr->out_capacity : 1u,
                         PROT_READ | PROT_WRITE, &out_map, &out_map_sz, &out_owned_map);
    if (rc != 0) return rc;

    size_t cap = (pr->out_capacity > 0u && (size_t)pr->out_capacity <= out_map_sz)
                     ? (size_t)pr->out_capacity
                     : out_map_sz;
    size_t eff_cap = (cap < (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2)
                         ? cap
                         : (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2;
    size_t written = 0u;
    int is_idr = 1;
    int zc_iova = 0;
    int rpu_injected = 0;
    int force_idr = (pr->flags & DIJUN_VPU_FLAG_FORCE_IDR) ? 1 : 0;
    uint32_t eff_slice_h = ((pr->flags & DIJUN_VPU_FLAG_TIGHT_PLANE_H) != 0u)
                               ? height
                               : ((sess->width == width && sess->height == height)
                                      ? sess->slice_height
                                      : ((height + 15u) & ~15u));

    if (sess->enc_engine == DIJUN_ENC_ENGINE_OSS_VCMD && sess->oss_enc) {
        if (sess->width > DIJUN_VPU_OSS_ENC_MAX_DIM || sess->height > DIJUN_VPU_OSS_ENC_MAX_DIM) {
            unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            return -ENOTSUP;
        }
        if ((pr->width != 0u && pr->width != sess->width) ||
            (pr->height != 0u && pr->height != sess->height) ||
            sess->width < 16u || sess->height < 16u ||
            (sess->width & 1u) != 0u || (sess->height & 1u) != 0u) {
            unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            return -EINVAL;
        }
        if (hint_fmt == DIJUN_VPU_FMT_I420 || dijun_vpu_fmt_is_rgb32(hint_fmt)) {
            unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            return -ENOTSUP;
        }
        int fmt_is_p010 = (hint_fmt == DIJUN_VPU_FMT_P010 || hint_fmt == DIJUN_VPU_FMT_P010_VU) ? 1 : 0;
        int fmt_is_sp8 = (hint_fmt == DIJUN_VPU_FMT_NV12 || hint_fmt == DIJUN_VPU_FMT_NV21) ? 1 : 0;
        if ((!fmt_is_p010 && !fmt_is_sp8) ||
            (sess->bit_depth == 10u && !fmt_is_p010) ||
            (sess->bit_depth != 10u && !fmt_is_sp8)) {
            unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            return -EINVAL;
        }
        size_t bpp = fmt_is_p010 ? 2u : 1u;
        uint64_t row_b = (uint64_t)width * (uint64_t)bpp;
        if (row_b == 0u || (uint64_t)height > (uint64_t)SIZE_MAX / row_b) {
            unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            return -EINVAL;
        }
        uint64_t y_bytes = row_b * (uint64_t)height;
        uint64_t uv_bytes = y_bytes / 2u;
        if (uv_bytes > (uint64_t)SIZE_MAX - y_bytes) {
            unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            return -EINVAL;
        }
        size_t tight_sz = (size_t)(y_bytes + uv_bytes);
        if ((size_t)pr->in_offset > SIZE_MAX - tight_sz) {
            unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            return -EINVAL;
        }
        size_t need_in = (size_t)pr->in_offset + tight_sz;
        void *in_map = NULL;
        size_t in_map_sz = 0u;
        int in_owned_map = 0;
        rc = map_fd_sess(sess, in_fd, need_in, PROT_READ, &in_map, &in_map_sz, &in_owned_map);
        if (rc != 0) {
            unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            return rc;
        }
        if (in_map_sz < need_in) {
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            return -EINVAL;
        }
        size_t avail = in_map_sz - (size_t)pr->in_offset;
        if (pr->in_bytes_used > 0u && (size_t)pr->in_bytes_used < tight_sz) {
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            return -EINVAL;
        }
        size_t eff_len = (pr->in_bytes_used > 0u && (size_t)pr->in_bytes_used < avail)
                             ? (size_t)pr->in_bytes_used
                             : avail;
        dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
        if (pr->target_bitrate > 0u || pr->target_fps > 0u) {
            struct dijun_vpu_engine_config ecfg;
            if (dijun_vpu_oss_ctx_get_config(sess->ctx->oss_ctx, &ecfg) == 0) {
                struct dijun_vpu_oss_enc_rc_update upd;
                memset(&upd, 0, sizeof(upd));
                upd.rc_mode = (pr->flags & DIJUN_VPU_FLAG_ENC_VBR)
                                  ? DIJUN_VPU_OSS_RC_VBR
                                  : ecfg.enc_rc_mode;
                upd.qp_min = ecfg.enc_qp_min;
                upd.qp_max = ecfg.enc_qp_max;
                upd.init_qp = 0xFFu;
                upd.target_bitrate_bps = pr->target_bitrate ? pr->target_bitrate : sess->bitrate;
                upd.fps_num = pr->target_fps ? pr->target_fps : sess->fps;
                upd.fps_den = 1u;
                if (dijun_vpu_oss_enc_reconfigure_rc(sess->oss_enc, &upd) == 0) {
                    if (pr->target_bitrate > 0u) sess->bitrate = pr->target_bitrate;
                    if (pr->target_fps > 0u) sess->fps = pr->target_fps;
                    sess->hw_vbr_enabled = (upd.rc_mode == DIJUN_VPU_OSS_RC_VBR) ? 1 : 0;
                }
            }
        }
        uint8_t *norm_yuv = (uint8_t *)malloc(tight_sz);
        if (!norm_yuv) {
            rc = -ENOMEM;
        } else {
            const uint8_t *in_ptr = (const uint8_t *)in_map + pr->in_offset;
            if (fmt_is_p010) {
                rc = dijun_vpu_normalize_p010_to_p010(in_ptr, eff_len, width, height,
                                                      hint_stride_b, eff_slice_h,
                                                      (hint_fmt == DIJUN_VPU_FMT_P010_VU) ? 1 : 0,
                                                      norm_yuv, NULL);
            } else {
                rc = dijun_vpu_normalize_yuv420sp(in_ptr, eff_len, width, height,
                                                  hint_stride_b, eff_slice_h,
                                                  (hint_fmt == DIJUN_VPU_FMT_NV21) ? 1 : 0,
                                                  norm_yuv, NULL);
            }
            if (rc == 0) {
                int eff_force_idr = (force_idr || sess->hw_force_next_idr) ? 1 : 0;
                struct dijun_vpu_oss_enc_pkt pkt;
                memset(&pkt, 0, sizeof(pkt));
                rc = dijun_vpu_oss_enc_encode(sess->oss_enc, norm_yuv, tight_sz,
                                              (uint64_t)(pr->timestamp_us >= 0 ? pr->timestamp_us : 0),
                                              eff_force_idr != 0, 0u, &pkt);
                if (rc == 0) {
                    if (pkt.len > eff_cap) {
                        rc = -ENOSPC;
                    } else if (!pkt.skipped && pkt.len > 0u) {
                        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                        memcpy(out_map, pkt.data, pkt.len);
                        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                        written = pkt.len;
                        is_idr = pkt.is_idr ? 1 : 0;
                        if (is_idr) sess->hw_force_next_idr = 0;
                    }
                    dijun_vpu_oss_enc_pkt_free_ctx(sess->ctx->oss_ctx, &pkt);
                }
            }
            free(norm_yuv);
        }
        dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
        unmap_fd_sess(in_map, in_map_sz, in_owned_map);
        unmap_fd_sess(out_map, out_map_sz, out_owned_map);
        if (rc == 0) {
            if (written > 0u) sess->frame_index++;
            resp->backend_used = DIJUN_VPU_BACKEND_OSS_VCMD;
            resp->out_bytes_written = (uint32_t)written;
            resp->out_color_format = hint_fmt;
            resp->out_flags |= (is_idr ? DIJUN_VPU_FLAG_KEYFRAME : 0u) |
                               ((fidx == 0u && written > 0u) ? DIJUN_VPU_FLAG_CODECCFG : 0u) |
                               (sess->hw_hdr_vivid ? DIJUN_VPU_FLAG_HDR_VIVID : 0u) |
                               ((sess->hw_hdr_mode == 2u) ? DIJUN_VPU_FLAG_HDR_HLG : 0u) |
                               ((sess->hw_hdr_mode == 1u) ? DIJUN_VPU_FLAG_HDR_PQ : 0u) |
                               (is_eos ? DIJUN_VPU_FLAG_EOS : 0u);
        }
        return rc;
    }

    /* Runs concurrently across sessions (only sess->op_mu held, ZERO global hw_mu!) */
    int hw_rc = encode_frame_vc8000e(sess, in_fd, out_fd, pr,
                                     width, height, hint_fmt, hint_stride_b, eff_slice_h,
                                     fidx, force_idr, (uint8_t *)out_map, eff_cap,
                                     &written, &is_idr, &zc_iova, &rpu_injected);
    if (hw_rc == 0) {
        resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
        if (zc_iova) {
            resp->out_flags |= DIJUN_VPU_FLAG_ZEROCOPY_IOVA;
            __atomic_fetch_add(&sess->ctx->zerocopy_enc_frames, 1u, __ATOMIC_RELAXED);
        }
        rc = 0;
    } else if (dijun_vpu_strict_hw_enc_enabled()) {
        /* MOD03 Strict HW Encoder Contract: forbid silent SW encoder fallback! */
        resp->backend_used = DIJUN_VPU_BACKEND_NONE;
        rc = (hw_rc < 0) ? hw_rc : -EIO;
    } else {
        /* Explicit opt-in SW fallback (DIJUN_VPU_STRICT_HW_ENC=0 only) */
        resp->backend_used = DIJUN_VPU_BACKEND_VCMD_SW_CODEC;
        __atomic_fetch_add(&sess->ctx->sw_fallback_frames, 1u, __ATOMIC_RELAXED);
        void *in_map = NULL;
        size_t in_map_sz = 0u;
        int in_owned_map = 0;
        size_t bpp = dijun_vpu_fmt_is_p010(hint_fmt) ? 2u : 1u;
        size_t min_in = dijun_vpu_fmt_is_rgb32(hint_fmt)
                            ? ((size_t)pr->in_offset + (size_t)width * 4u * (size_t)height)
                            : ((size_t)pr->in_offset + (size_t)width * bpp * (size_t)height * 3u / 2u);
        rc = map_fd_sess(sess, in_fd, min_in, PROT_READ, &in_map, &in_map_sz, &in_owned_map);
        if (rc == 0) {
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);
            size_t avail = in_map_sz - (size_t)pr->in_offset;
            size_t eff_len = (pr->in_bytes_used > 0u && (size_t)pr->in_bytes_used < avail)
                                 ? (size_t)pr->in_bytes_used
                                 : avail;
            size_t need_nv12 = (size_t)width * (size_t)height * 3u / 2u;
            uint8_t *norm_yuv = (uint8_t *)malloc(need_nv12);
            if (!norm_yuv) {
                rc = -ENOMEM;
            } else {
                const uint8_t *in_ptr = (const uint8_t *)in_map + pr->in_offset;
                if (dijun_vpu_fmt_is_rgb32(hint_fmt)) {
                    size_t tight_rgb = (size_t)width * 4u * (size_t)height;
                    if (eff_len < tight_rgb) {
                        rc = -EINVAL;
                    } else {
                        uint32_t eff_rgb_sb = (eff_len >= (size_t)hint_stride_b * (size_t)height &&
                                               hint_stride_b >= width * 4u)
                                                  ? hint_stride_b
                                                  : (width * 4u);
                        uint8_t *norm_uv = norm_yuv + (size_t)width * (size_t)height;
                        convert_rgb32_to_nv12_bt709(in_ptr, eff_rgb_sb,
                                                    (hint_fmt == DIJUN_VPU_FMT_BGRA8888) ? 1 : 0,
                                                    width, height, norm_yuv, norm_uv, width);
                        fill_yuv420sp_padding(norm_yuv, norm_uv, width, (width / 2u) * 2u,
                                              height, width, height, 0);
                        rc = 0;
                    }
                } else if (dijun_vpu_fmt_is_p010(hint_fmt)) {
                    rc = dijun_vpu_normalize_p010_ex(in_ptr, eff_len, width, height,
                                                     hint_stride_b, eff_slice_h,
                                                     (hint_fmt == DIJUN_VPU_FMT_P010_VU) ? 1 : 0,
                                                     norm_yuv, NULL);
                } else {
                    rc = dijun_vpu_normalize_yuv420sp(in_ptr, eff_len, width, height,
                                                      hint_stride_b, eff_slice_h,
                                                      (hint_fmt == DIJUN_VPU_FMT_NV21) ? 1 : 0,
                                                      norm_yuv, NULL);
                }
                if (rc == 0) {
                    dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                    if (sess->codec_type == DIJUN_VPU_CODEC_AVC) {
                        uint32_t sw_max_dim = (width >= height) ? width : height;
                        rc = dijun_sw_encode_h264_au(
                            &sess->sw_h264, norm_yuv, width, height,
                            sess->fps, dijun_vpu_clamp_bitrate_ex(sess->bitrate, sw_max_dim, sess->fps),
                            fidx, force_idr, (uint8_t *)out_map, eff_cap, &written, &is_idr);
                    } else {
                        rc = dijun_sw_encode_hevc_au(norm_yuv, width, height, fidx,
                                                     (uint8_t *)out_map, eff_cap, &written);
                        is_idr = 1;
                    }
                    dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                }
                free(norm_yuv);
            }
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
        }
    }

    unmap_fd_sess(out_map, out_map_sz, out_owned_map);

    if (rc == 0) {
        if (written > 0u) {
            sess->frame_index++;
        }
        resp->out_bytes_written = (uint32_t)written;
        resp->out_color_format = hint_fmt;
        resp->out_flags |= (is_idr ? DIJUN_VPU_FLAG_KEYFRAME : 0u) |
                           ((fidx == 0u && written > 0u) ? DIJUN_VPU_FLAG_CODECCFG : 0u) |
                           (sess->hw_hdr_vivid ? DIJUN_VPU_FLAG_HDR_VIVID : 0u) |
                           ((sess->hw_hdr_mode == 2u) ? DIJUN_VPU_FLAG_HDR_HLG : 0u) |
                           ((sess->hw_hdr_mode == 1u) ? DIJUN_VPU_FLAG_HDR_PQ : 0u) |
                           (rpu_injected ? (DIJUN_VPU_FLAG_RPU_ATTACHED | DIJUN_VPU_FLAG_BT2020 |
                                            ((sess->hw_dyn_hdr_profile == DIJUN_DYN_HDR_ENC_PROFILE_8_4)
                                                 ? DIJUN_VPU_FLAG_HDR_HLG
                                                 : DIJUN_VPU_FLAG_HDR_PQ))
                                         : 0u) |
                           (is_eos ? DIJUN_VPU_FLAG_EOS : 0u);
    }
    return rc;
}

int dijun_vpu_hw_enc_drain_eos(struct dijun_vpu_hw_session *sess,
                               const struct dijun_vpu_process_req_v2 *req,
                               int out_fd,
                               struct dijun_vpu_process_resp_v2 *resp)
{
    if (!sess || !sess->is_encoder || !resp) return -EINVAL;
    memset(resp, 0, sizeof(*resp));
    resp->frame_index = sess->frame_index;
    resp->timestamp_us = req ? req->timestamp_us : 0;
    resp->out_width = sess->width;
    resp->out_height = sess->height;
    resp->out_color_format = sess->color_format;
    resp->out_flags = DIJUN_VPU_FLAG_EOS;
    if (sess->enc_engine == DIJUN_ENC_ENGINE_OSS_VCMD && sess->oss_enc) {
        resp->backend_used = DIJUN_VPU_BACKEND_OSS_VCMD;
        return 0;
    }
    if (sess->enc_engine != DIJUN_ENC_ENGINE_HW_VC8000E && dijun_vpu_strict_hw_enc_enabled()) {
        resp->backend_used = DIJUN_VPU_BACKEND_NONE;
        return -ENODEV;
    }
    resp->backend_used = (sess->enc_engine == DIJUN_ENC_ENGINE_HW_VC8000E)
                             ? DIJUN_VPU_BACKEND_OS4_HW
                             : DIJUN_VPU_BACKEND_VCMD_SW_CODEC;

    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    if (ctx && sess->hw_vc_inst && sess->hw_strm_started && ctx->hw_ops.vcenc_strm_end) {
        uint8_t *dummy_in  = sess->hw_enc_in_buf ? sess->hw_enc_in_buf : (uint8_t *)calloc(1u, DIJUN_VCENC_IN_ALLOC_BYTES);
        uint8_t *dummy_out = sess->hw_enc_out_buf ? sess->hw_enc_out_buf : (uint8_t *)calloc(1u, DIJUN_VCENC_OUT_ALLOC_BYTES);
        int free_din = (dummy_in != sess->hw_enc_in_buf) ? 1 : 0;
        int free_dout = (dummy_out != sess->hw_enc_out_buf) ? 1 : 0;
        uint8_t  eos_scratch[256];
        memset(eos_scratch, 0, sizeof(eos_scratch));
        if (dummy_in && dummy_out) {
            memset(dummy_out, 0, DIJUN_VCENC_OUT_ALLOC_BYTES);
            void    *eos_va  = sess->hw_bs_mem.virtualAddress ? (void *)sess->hw_bs_mem.virtualAddress : (void *)eos_scratch;
            uint64_t eos_ba  = sess->hw_bs_mem.virtualAddress ? sess->hw_bs_mem.busAddress : 0u;
            uint32_t eos_cap = (sess->hw_bs_mem.virtualAddress && sess->hw_bs_mem.size >= 256u)
                                   ? (uint32_t)((sess->hw_bs_mem.size > DIJUN_VPU_MAX_PKT_BYTES_V2)
                                                    ? DIJUN_VPU_MAX_PKT_BYTES_V2
                                                    : sess->hw_bs_mem.size)
                                   : (uint32_t)sizeof(eos_scratch);
            uint32_t vc_codec = (sess->codec_type == DIJUN_VPU_CODEC_HEVC)
                                    ? DIJUN_VCENC_CODEC_HEVC
                                    : DIJUN_VCENC_CODEC_H264;
            fill_vcenc_in_v2(dummy_in, sess->hw_yuv_mem.busAddress, sess->hw_yuv_mem.busAddress, 0u,
                             eos_va, eos_ba, eos_cap, DIJUN_VCENC_PREDICTED_FRAME, 0, 1u,
                             sess->hw_pic_cnt, 0, sess->hw_gop_cfg_blob,
                             vc_codec, sess->width, sess->height, sess->fps, 0);
            if (ctx->hw_ops.vcenc_strm_end(sess->hw_vc_inst, dummy_in, dummy_out) == 0) {
                sess->hw_strm_started = 0;
                sess->hw_pic_cnt = 0u;
                sess->hw_frames_since_idr = 0u;
                sess->hw_force_next_idr = 1;
                uint32_t eos_sz = 0u;
                memcpy(&eos_sz, dummy_out + 0x04u, 4u);
                if (eos_sz > 0u && eos_sz <= eos_cap && out_fd >= 0) {
                    void *out_map = NULL;
                    size_t out_map_sz = 0u;
                    uint32_t max_cap = (req && req->out_capacity > 0u) ? req->out_capacity : eos_sz;
                    if (eos_sz <= max_cap &&
                        map_fd_local(out_fd, eos_sz, PROT_READ | PROT_WRITE, &out_map, &out_map_sz) == 0) {
                        if (eos_sz <= out_map_sz) {
                            dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
                            memcpy(out_map, eos_va, eos_sz);
                            dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                            resp->out_bytes_written = eos_sz;
                        }
                        munmap(out_map, out_map_sz);
                    }
                }
            }
        }
        if (free_dout) free(dummy_out);
        if (free_din)  free(dummy_in);
    }
    return 0;
}
