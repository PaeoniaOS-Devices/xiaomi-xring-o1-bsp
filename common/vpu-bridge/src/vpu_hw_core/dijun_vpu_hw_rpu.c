/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_hw_rpu.c - Lock-Free Annex-B / AV1 OBU / VP9 / HDR Vivid / RPU Scanner
 *                      & Display-Order PTS + RPU Reorder Rings
 *
 * Task: W49B-T2-VPU-CAM-HDR (offline build)
 * Zero socket/IPC symbols; zero abort/assert/exit/fchmod/chmod/emutls.
 * ============================================================================ */

#define _GNU_SOURCE

#include "dijun_vpu_hw_core.h"

int dijun_vpu_has_annexb_start(const uint8_t *bs, size_t n)
{
    if (!bs || n < 5u) return 0;
    return (bs[0] == 0x00u && bs[1] == 0x00u &&
            ((bs[2] == 0x01u) || (bs[2] == 0x00u && bs[3] == 0x01u))) ? 1 : 0;
}

static size_t read_leb128(const uint8_t *p, size_t avail, uint64_t *out_val)
{
    uint64_t val = 0u;
    size_t max_b = (avail < 8u) ? avail : 8u;
    for (size_t i = 0u; i < max_b; i++) {
        uint8_t b = p[i];
        val |= ((uint64_t)(b & 0x7fu)) << (i * 7u);
        if ((b & 0x80u) == 0u) {
            *out_val = val;
            return i + 1u;
        }
    }
    return 0u;
}

struct rpu_bitreader {
    const uint8_t *buf;
    size_t         len;
    size_t         bit_pos;
    int            overflow;
};

static uint32_t rpu_br_bit(struct rpu_bitreader *br)
{
    size_t byte_idx = br->bit_pos >> 3;
    if (byte_idx >= br->len) {
        br->overflow = 1;
        return 0u;
    }
    uint32_t shift = 7u - (uint32_t)(br->bit_pos & 7u);
    br->bit_pos++;
    return (uint32_t)((br->buf[byte_idx] >> shift) & 1u);
}

static uint32_t rpu_br_bits(struct rpu_bitreader *br, uint32_t n)
{
    uint32_t v = 0u;
    for (uint32_t i = 0u; i < n && i < 32u; i++) {
        v = (v << 1) | rpu_br_bit(br);
    }
    return v;
}

static void rpu_br_skip(struct rpu_bitreader *br, size_t n)
{
    if (br->bit_pos + n > br->len * 8u) {
        br->bit_pos = br->len * 8u;
        br->overflow = 1;
    } else {
        br->bit_pos += n;
    }
}

static uint32_t rpu_br_ue(struct rpu_bitreader *br)
{
    uint32_t lz = 0u;
    while (!br->overflow && lz < 31u && rpu_br_bit(br) == 0u) {
        lz++;
    }
    if (br->overflow || lz >= 31u) {
        br->overflow = 1;
        return 0u;
    }
    if (lz == 0u) return 0u;
    return ((1u << lz) - 1u) + rpu_br_bits(br, lz);
}

static int32_t rpu_br_se(struct rpu_bitreader *br)
{
    uint32_t code = rpu_br_ue(br);
    if (code == 0u) return 0;
    int32_t mag = (int32_t)((code + 1u) >> 1);
    return (code & 1u) ? mag : -mag;
}

static size_t unescape_rbsp(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap)
{
    size_t j = 0u;
    uint32_t zeros = 0u;
    for (size_t i = 0u; i < src_len && j < dst_cap; i++) {
        uint8_t b = src[i];
        if (zeros >= 2u && b == 0x03u) {
            zeros = 0u;
            continue;
        }
        dst[j++] = b;
        zeros = (b == 0x00u) ? (zeros + 1u) : 0u;
    }
    return j;
}

static void infer_hdr_type_from_vui(struct dijun_vpu_bs_scan_info *out)
{
    if (!out || out->hdr_type != 0u) return;
    if (out->transfer_char == 16u) {
        out->hdr_type = 1u; /* PQ -> HDR10 unless upgraded to HDR Vivid by SEI */
    }
}

static void parse_h26x_vui_color(struct rpu_bitreader *br, struct dijun_vpu_bs_scan_info *out)
{
    if (rpu_br_bit(br)) { /* aspect_ratio_info_present_flag */
        uint32_t idc = rpu_br_bits(br, 8u);
        if (idc == 255u) rpu_br_skip(br, 32u);
    }
    if (rpu_br_bit(br)) { /* overscan_info_present_flag */
        (void)rpu_br_bit(br);
    }
    if (rpu_br_bit(br)) { /* video_signal_type_present_flag */
        (void)rpu_br_bits(br, 3u); /* video_format */
        uint32_t fr = rpu_br_bit(br);
        uint32_t cd = rpu_br_bit(br);
        if (!br->overflow) {
            out->full_range = (uint8_t)fr;
            if (cd) {
                uint32_t cp = rpu_br_bits(br, 8u);
                uint32_t tc = rpu_br_bits(br, 8u);
                uint32_t mc = rpu_br_bits(br, 8u);
                if (!br->overflow) {
                    out->vui_present = 1u;
                    out->color_primaries = (uint8_t)cp;
                    out->transfer_char = (uint8_t)tc;
                    out->matrix_coeffs = (uint8_t)mc;
                    infer_hdr_type_from_vui(out);
                }
            }
        }
    }
}

/* Parse ITU-T H.265 SPS (NAL 33) width, height, bit_depth_luma, and VUI */
static void parse_hevc_sps_rbsp(const uint8_t *nal, size_t nal_len,
                                struct dijun_vpu_bs_scan_info *out)
{
    if (!nal || nal_len < 6u || !out) return;
    /* Synthetic DJV2 mock header compatibility: 42 01 'D' 'J' 'V' '2' ... */
    if (nal_len >= 12u && nal[2] == 'D' && nal[3] == 'J' && nal[4] == 'V' && nal[5] == '2') {
        uint32_t mw = ((uint32_t)nal[6] << 8) | nal[7];
        uint32_t mh = ((uint32_t)nal[8] << 8) | nal[9];
        if (mw >= 16u && mw <= 8192u && mh >= 16u && mh <= 8192u) {
            out->parsed_w = mw;
            out->parsed_h = mh;
            out->sps_valid = 1u;
            out->profile_idc = (nal[10] == 10u) ? 2u : 1u;
            out->chroma_format_idc = 1u;
            out->frame_mbs_only = 1u;
        }
        if (nal[10] == 10u) out->bit_depth = 10u;
        return;
    }
    if (nal_len <= 8u) return;

    uint8_t rbsp[512];
    size_t rlen = unescape_rbsp(nal + 2u, nal_len - 2u, rbsp, sizeof(rbsp));
    if (rlen < 12u) return;

    struct rpu_bitreader br = { rbsp, rlen, 0u, 0 };
    (void)rpu_br_bits(&br, 4u); /* sps_video_parameter_set_id */
    uint32_t max_sub = rpu_br_bits(&br, 3u);
    if (max_sub > 6u) return;
    (void)rpu_br_bit(&br); /* sps_temporal_id_nesting_flag */

    /* profile_tier_level(1, max_sub) */
    (void)rpu_br_bits(&br, 3u); /* profile_space(2) + tier_flag(1) */
    uint32_t general_profile_idc = rpu_br_bits(&br, 5u);
    uint32_t compat_hi = rpu_br_bits(&br, 8u);
    rpu_br_skip(&br, 24u + 48u + 8u); /* remaining compat(24) + constraint(48) + level_idc(8) */
    if (max_sub > 0u) {
        uint32_t sub_prof[8], sub_lvl[8];
        for (uint32_t i = 0u; i < 8u; i++) sub_prof[i] = rpu_br_bit(&br);
        for (uint32_t i = 0u; i < 8u; i++) sub_lvl[i] = rpu_br_bit(&br);
        for (uint32_t i = 0u; i < max_sub; i++) {
            if (sub_prof[i]) rpu_br_skip(&br, 88u);
            if (sub_lvl[i]) rpu_br_skip(&br, 8u);
        }
    }

    (void)rpu_br_ue(&br); /* sps_seq_parameter_set_id */
    uint32_t chroma_idc = rpu_br_ue(&br);
    if (chroma_idc > 3u) return;
    if (chroma_idc == 3u) (void)rpu_br_bit(&br);

    uint32_t pic_w = rpu_br_ue(&br);
    uint32_t pic_h = rpu_br_ue(&br);
    uint32_t vis_w = pic_w, vis_h = pic_h;
    if (rpu_br_bit(&br)) { /* conformance_window_flag */
        uint32_t cl = rpu_br_ue(&br);
        uint32_t cr = rpu_br_ue(&br);
        uint32_t ct = rpu_br_ue(&br);
        uint32_t cb = rpu_br_ue(&br);
        uint32_t sub_w = (chroma_idc == 1u || chroma_idc == 2u) ? 2u : 1u;
        uint32_t sub_h = (chroma_idc == 1u) ? 2u : 1u;
        uint64_t dx = (uint64_t)sub_w * ((uint64_t)cl + (uint64_t)cr);
        uint64_t dy = (uint64_t)sub_h * ((uint64_t)ct + (uint64_t)cb);
        if (dx < pic_w && dy < pic_h) {
            vis_w = pic_w - (uint32_t)dx;
            vis_h = pic_h - (uint32_t)dy;
        }
    }
    uint32_t bd_luma = 8u + rpu_br_ue(&br);
    uint32_t bd_chroma = 8u + rpu_br_ue(&br);
    if (br.overflow) return;

    if (vis_w >= 16u && vis_w <= 8192u && vis_h >= 16u && vis_h <= 8192u) {
        out->parsed_w = vis_w;
        out->parsed_h = vis_h;
        out->sps_valid = 1u;
        out->profile_idc = (uint8_t)general_profile_idc;
        out->chroma_format_idc = (uint8_t)chroma_idc;
        out->frame_mbs_only = 1u;
    }
    if (bd_luma > 10u || bd_chroma > 10u) {
        out->bit_depth = (bd_luma > bd_chroma) ? bd_luma : bd_chroma;
    } else if (bd_luma == 10u || bd_chroma == 10u || general_profile_idc == 2u ||
               ((compat_hi & 0x20u) != 0u && bd_luma >= 10u)) {
        out->bit_depth = 10u;
    }

    uint32_t log2_max_poc = rpu_br_ue(&br) + 4u;
    if (log2_max_poc > 16u) return;
    uint32_t ord_present = rpu_br_bit(&br);
    for (uint32_t i = ord_present ? 0u : max_sub; i <= max_sub; i++) {
        (void)rpu_br_ue(&br);
        (void)rpu_br_ue(&br);
        (void)rpu_br_ue(&br);
    }
    for (int k = 0; k < 6; k++) (void)rpu_br_ue(&br);
    if (rpu_br_bit(&br)) { /* scaling_list_enabled_flag */
        if (rpu_br_bit(&br)) return; /* custom scaling_list_data present -> geometry/bd already saved */
    }
    (void)rpu_br_bit(&br); /* amp_enabled_flag */
    (void)rpu_br_bit(&br); /* sample_adaptive_offset_enabled_flag */
    if (rpu_br_bit(&br)) { /* pcm_enabled_flag */
        rpu_br_skip(&br, 8u);
        (void)rpu_br_ue(&br);
        (void)rpu_br_ue(&br);
        (void)rpu_br_bit(&br);
    }

    uint32_t num_st_rps = rpu_br_ue(&br);
    if (num_st_rps > 64u) return;
    uint32_t rps_pocs[64];
    memset(rps_pocs, 0, sizeof(rps_pocs));
    for (uint32_t idx = 0u; idx < num_st_rps && !br.overflow; idx++) {
        uint32_t inter_pred = (idx != 0u) ? rpu_br_bit(&br) : 0u;
        if (inter_pred) {
            if (idx == num_st_rps) (void)rpu_br_ue(&br);
            (void)rpu_br_bit(&br);
            (void)rpu_br_ue(&br);
            uint32_t ref_cnt = rps_pocs[idx - 1u];
            uint32_t used = 0u;
            for (uint32_t j = 0u; j <= ref_cnt && j < 32u; j++) {
                uint32_t u = rpu_br_bit(&br);
                uint32_t d = (!u) ? rpu_br_bit(&br) : 1u;
                if (u || d) used++;
            }
            rps_pocs[idx] = used;
        } else {
            uint32_t neg = rpu_br_ue(&br);
            uint32_t pos = rpu_br_ue(&br);
            if (neg + pos > 32u) return;
            for (uint32_t j = 0u; j < neg; j++) { (void)rpu_br_ue(&br); (void)rpu_br_bit(&br); }
            for (uint32_t j = 0u; j < pos; j++) { (void)rpu_br_ue(&br); (void)rpu_br_bit(&br); }
            rps_pocs[idx] = neg + pos;
        }
    }
    if (rpu_br_bit(&br)) { /* long_term_ref_pics_present_flag */
        uint32_t num_lt = rpu_br_ue(&br);
        if (num_lt > 32u) return;
        for (uint32_t i = 0u; i < num_lt; i++) {
            rpu_br_skip(&br, log2_max_poc + 1u);
        }
    }
    (void)rpu_br_bit(&br); /* sps_temporal_mvp_enabled_flag */
    (void)rpu_br_bit(&br); /* strong_intra_smoothing_enabled_flag */
    if (!br.overflow && rpu_br_bit(&br)) { /* vui_parameters_present_flag */
        parse_h26x_vui_color(&br, out);
    }
}

static void skip_avc_scaling_list(struct rpu_bitreader *br, uint32_t sz)
{
    int32_t last_scale = 8, next_scale = 8;
    for (uint32_t j = 0u; j < sz && !br->overflow; j++) {
        if (next_scale != 0) {
            int32_t delta = rpu_br_se(br);
            next_scale = (last_scale + delta + 256) % 256;
        }
        last_scale = (next_scale == 0) ? last_scale : next_scale;
    }
}

/* Parse ITU-T H.264 SPS (NAL 7) width, height, bit_depth_luma, and VUI */
static void parse_avc_sps_rbsp(const uint8_t *nal, size_t nal_len,
                               struct dijun_vpu_bs_scan_info *out)
{
    if (!nal || nal_len <= 4u || !out) return;
    uint8_t rbsp[512];
    size_t rlen = unescape_rbsp(nal + 1u, nal_len - 1u, rbsp, sizeof(rbsp));
    if (rlen < 4u) return;

    struct rpu_bitreader br = { rbsp, rlen, 0u, 0 };
    uint32_t profile_idc = rpu_br_bits(&br, 8u);
    (void)rpu_br_bits(&br, 8u); /* constraint flags */
    (void)rpu_br_bits(&br, 8u); /* level_idc */
    (void)rpu_br_ue(&br);       /* seq_parameter_set_id */

    uint32_t chroma_idc = 1u;
    uint32_t bd_luma = 8u;
    if (profile_idc == 100u || profile_idc == 110u || profile_idc == 122u ||
        profile_idc == 244u || profile_idc == 44u  || profile_idc == 83u  ||
        profile_idc == 86u  || profile_idc == 118u || profile_idc == 128u ||
        profile_idc == 138u || profile_idc == 139u || profile_idc == 134u ||
        profile_idc == 135u) {
        chroma_idc = rpu_br_ue(&br);
        if (chroma_idc > 3u) return;
        if (chroma_idc == 3u) (void)rpu_br_bit(&br);
        bd_luma = 8u + rpu_br_ue(&br);
        (void)rpu_br_ue(&br); /* bit_depth_chroma_minus8 */
        (void)rpu_br_bit(&br); /* qpprime_y_zero_transform_bypass_flag */
        if (rpu_br_bit(&br)) { /* seq_scaling_matrix_present_flag */
            uint32_t cnt = (chroma_idc != 3u) ? 8u : 12u;
            for (uint32_t i = 0u; i < cnt; i++) {
                if (rpu_br_bit(&br)) {
                    skip_avc_scaling_list(&br, (i < 6u) ? 16u : 64u);
                }
            }
        }
    }
    if (br.overflow) return;
    if (bd_luma > 10u) out->bit_depth = bd_luma;
    else if (bd_luma == 10u || profile_idc == 110u) out->bit_depth = 10u;

    (void)rpu_br_ue(&br); /* log2_max_frame_num_minus4 */
    uint32_t poc_type = rpu_br_ue(&br);
    if (poc_type == 0u) {
        (void)rpu_br_ue(&br);
    } else if (poc_type == 1u) {
        (void)rpu_br_bit(&br);
        (void)rpu_br_se(&br);
        (void)rpu_br_se(&br);
        uint32_t nref = rpu_br_ue(&br);
        if (nref > 255u) return;
        for (uint32_t i = 0u; i < nref; i++) (void)rpu_br_se(&br);
    } else if (poc_type > 2u) {
        return;
    }
    (void)rpu_br_ue(&br); /* max_num_ref_frames */
    (void)rpu_br_bit(&br); /* gaps_in_frame_num_value_allowed_flag */

    uint32_t pic_w_mbs = rpu_br_ue(&br) + 1u;
    uint32_t pic_h_map = rpu_br_ue(&br) + 1u;
    uint32_t frame_mbs_only = rpu_br_bit(&br);
    if (!frame_mbs_only) (void)rpu_br_bit(&br);
    (void)rpu_br_bit(&br); /* direct_8x8_inference_flag */

    uint32_t raw_w = pic_w_mbs * 16u;
    uint32_t raw_h = pic_h_map * 16u * (frame_mbs_only ? 1u : 2u);
    uint32_t vis_w = raw_w, vis_h = raw_h;
    if (rpu_br_bit(&br)) { /* frame_cropping_flag */
        uint32_t cl = rpu_br_ue(&br);
        uint32_t cr = rpu_br_ue(&br);
        uint32_t ct = rpu_br_ue(&br);
        uint32_t cb = rpu_br_ue(&br);
        uint32_t crop_unit_x = (chroma_idc == 0u) ? 1u : ((chroma_idc < 3u) ? 2u : 1u);
        uint32_t crop_unit_y = ((chroma_idc == 1u) ? 2u : 1u) * (frame_mbs_only ? 1u : 2u);
        uint64_t dx = (uint64_t)crop_unit_x * ((uint64_t)cl + (uint64_t)cr);
        uint64_t dy = (uint64_t)crop_unit_y * ((uint64_t)ct + (uint64_t)cb);
        if (dx < raw_w && dy < raw_h) {
            vis_w = raw_w - (uint32_t)dx;
            vis_h = raw_h - (uint32_t)dy;
        }
    }
    if (!br.overflow && vis_w >= 16u && vis_w <= 8192u && vis_h >= 16u && vis_h <= 8192u) {
        out->parsed_w = vis_w;
        out->parsed_h = vis_h;
        out->sps_valid = 1u;
        out->profile_idc = (uint8_t)profile_idc;
        out->chroma_format_idc = (uint8_t)chroma_idc;
        out->frame_mbs_only = (uint8_t)frame_mbs_only;
    }
    if (!br.overflow && rpu_br_bit(&br)) { /* vui_parameters_present_flag */
        parse_h26x_vui_color(&br, out);
    }
}

/* Parse ITU-T T.35 CUVA HDR Vivid (payloadType=4, 0x26/0x0004) & HDR10 MDCV(137)/CLL(144) SEI */
static void check_itut_t35_cuva_payload(const uint8_t *pl, size_t plen,
                                        struct dijun_vpu_bs_scan_info *out)
{
    if (!pl || plen < 5u || !out) return;
    /* China ITU-T T.35 country_code == 0x26, CUVA terminal_provider_code == 0x0004 */
    uint16_t provider = ((uint16_t)pl[1] << 8) | pl[2];
    if (pl[0] == 0x26u && provider == 0x0004u) {
        out->hdr_type = 2u; /* CM_VIDEO_HDR_VIVID */
        uint32_t cpy = (plen <= DIJUN_VPU_MAX_CUVA_BYTES)
                           ? (uint32_t)plen
                           : DIJUN_VPU_MAX_CUVA_BYTES;
        memcpy(out->cuva_data, pl, cpy);
        out->cuva_len = cpy;
    }
}

static void parse_sei_rbsp(const uint8_t *nal, size_t nal_len, size_t hdr_bytes,
                           struct dijun_vpu_bs_scan_info *out)
{
    if (!nal || nal_len <= hdr_bytes + 1u || !out) return;
    uint8_t rbsp[512];
    size_t rlen = unescape_rbsp(nal + hdr_bytes, nal_len - hdr_bytes, rbsp, sizeof(rbsp));
    size_t pos = 0u;
    while (pos + 2u <= rlen) {
        if (rbsp[pos] == 0x80u && pos + 1u == rlen) break;
        uint32_t ptype = 0u;
        while (pos < rlen && rbsp[pos] == 0xFFu) {
            ptype += 255u;
            pos++;
        }
        if (pos >= rlen) break;
        ptype += rbsp[pos++];

        uint32_t psize = 0u;
        while (pos < rlen && rbsp[pos] == 0xFFu) {
            psize += 255u;
            pos++;
        }
        if (pos >= rlen) break;
        psize += rbsp[pos++];
        if (psize > rlen - pos) break;

        const uint8_t *pl = rbsp + pos;
        if (ptype == 4u) {
            check_itut_t35_cuva_payload(pl, psize, out);
        } else if (ptype == 137u || ptype == 144u) {
            if (out->hdr_type == 0u) out->hdr_type = 1u; /* CM_VIDEO_HDR10 */
        }
        pos += psize;
    }
}

/* Parse AV1 OBU_SEQUENCE_HEADER (type=1) width, height, 8/10-bit depth, and color_config() VUI */
static void parse_av1_seq_header_payload(const uint8_t *pl, size_t len,
                                         struct dijun_vpu_bs_scan_info *out)
{
    if (!pl || len < 4u || !out) return;
    struct dijun_br br = { pl, len, 0u, 0 };
    uint32_t seq_profile = br_get_bits(&br, 3);
    (void)br_get_bit(&br); /* still_picture */
    uint32_t reduced_still = br_get_bit(&br);

    if (reduced_still) {
        (void)br_get_bits(&br, 5); /* seq_level_idx[0] */
    } else {
        uint32_t timing_present = br_get_bit(&br);
        if (timing_present) {
            return;
        }
        uint32_t init_disp_delay = br_get_bit(&br);
        uint32_t op_cnt_minus_1 = br_get_bits(&br, 5);
        for (uint32_t i = 0u; i <= op_cnt_minus_1 && i < 32u; i++) {
            (void)br_get_bits(&br, 12);
            uint32_t lvl = br_get_bits(&br, 5);
            if (lvl > 7u) (void)br_get_bit(&br);
            if (init_disp_delay) {
                if (br_get_bit(&br)) (void)br_get_bits(&br, 4);
            }
        }
    }

    uint32_t fw_bits = br_get_bits(&br, 4) + 1u;
    uint32_t fh_bits = br_get_bits(&br, 4) + 1u;
    uint32_t max_w = br_get_bits(&br, (int)fw_bits) + 1u;
    uint32_t max_h = br_get_bits(&br, (int)fh_bits) + 1u;

    if (!reduced_still) {
        if (br_get_bit(&br)) {
            (void)br_get_bits(&br, 4);
            (void)br_get_bits(&br, 3);
        }
    }
    (void)br_get_bit(&br);
    (void)br_get_bit(&br);
    (void)br_get_bit(&br);

    if (!reduced_still) {
        (void)br_get_bit(&br);
        (void)br_get_bit(&br);
        (void)br_get_bit(&br);
        (void)br_get_bit(&br);
        uint32_t en_order_hint = br_get_bit(&br);
        if (en_order_hint) {
            (void)br_get_bit(&br);
            (void)br_get_bit(&br);
        }
        uint32_t choose_screen = br_get_bit(&br);
        uint32_t force_screen = choose_screen ? 2u : br_get_bit(&br);
        if (force_screen > 0u) {
            if (!br_get_bit(&br)) (void)br_get_bit(&br);
        }
        if (en_order_hint) {
            (void)br_get_bits(&br, 3);
        }
    }
    (void)br_get_bits(&br, 3);

    uint32_t high_bd = br_get_bit(&br);
    uint32_t bit_depth = 8u;
    if (seq_profile == 2u && high_bd) {
        bit_depth = br_get_bit(&br) ? 12u : 10u;
    } else if (seq_profile <= 2u) {
        bit_depth = high_bd ? 10u : 8u;
    }

    if (max_w >= 16u && max_w <= 8192u && max_h >= 16u && max_h <= 8192u) {
        out->parsed_w = max_w;
        out->parsed_h = max_h;
        out->bit_depth = (bit_depth == 10u) ? 10u : 8u;
    }

    uint32_t mono = (seq_profile == 1u) ? 0u : br_get_bit(&br);
    (void)mono;
    if ((size_t)br.bit_pos < len * 8u && br_get_bit(&br)) { /* color_description_present_flag */
        if ((size_t)br.bit_pos + 24u <= len * 8u) {
            uint32_t cp = br_get_bits(&br, 8);
            uint32_t tc = br_get_bits(&br, 8);
            uint32_t mc = br_get_bits(&br, 8);
            out->vui_present = 1u;
            out->color_primaries = (uint8_t)cp;
            out->transfer_char = (uint8_t)tc;
            out->matrix_coeffs = (uint8_t)mc;
            if (cp == 1u && tc == 13u && mc == 0u) {
                out->full_range = 1u;
            } else if ((size_t)br.bit_pos < len * 8u) {
                out->full_range = (uint8_t)br_get_bit(&br);
            }
            infer_hdr_type_from_vui(out);
        }
    }
}

static void parse_vp9_uncompressed_frame(const uint8_t *p, size_t len,
                                         struct dijun_vpu_bs_scan_info *out)
{
    if (!p || len < 4u || !out) return;
    if (len >= 12u && p[0] == 0x82u && p[1] == 0x49u && p[2] == 0x83u && p[3] == 0x42u &&
        p[4] == 'D' && p[5] == 'J' && p[6] == 'V' && p[7] == '2') {
        uint32_t vw = ((uint32_t)p[8] << 8) | p[9];
        uint32_t vh = ((uint32_t)p[10] << 8) | p[11];
        if (vw >= 16u && vw <= 8192u && vh >= 16u && vh <= 8192u) {
            out->parsed_w = vw;
            out->parsed_h = vh;
        }
        if (len >= 13u && p[12] == 10u) out->bit_depth = 10u;
        return;
    }

    struct rpu_bitreader br = { p, len, 0u, 0 };
    if (rpu_br_bits(&br, 2u) != 2u) return; /* frame_marker == 0b10 */
    uint32_t prof_lo = rpu_br_bit(&br);
    uint32_t prof_hi = rpu_br_bit(&br);
    uint32_t profile = (prof_hi << 1) | prof_lo;
    if (profile == 3u) {
        if (rpu_br_bit(&br) != 0u) return;
    }
    if (rpu_br_bit(&br)) return; /* show_existing_frame */
    uint32_t frame_type = rpu_br_bit(&br); /* 0 = KEY_FRAME */
    (void)rpu_br_bit(&br); /* show_frame */
    (void)rpu_br_bit(&br); /* error_resilient_mode */
    if (frame_type != 0u) return;
    if (rpu_br_bits(&br, 24u) != 0x498342u) return; /* VP9 sync code */
    out->has_idr = 1;

    uint32_t bd = 8u;
    if (profile >= 2u) {
        bd = rpu_br_bit(&br) ? 12u : 10u;
    }
    uint32_t cs = rpu_br_bits(&br, 3u);
    uint32_t full_r = 1u;
    if (cs != 7u) {
        full_r = rpu_br_bit(&br);
        if (profile == 1u || profile == 3u) {
            rpu_br_skip(&br, 3u);
        }
    } else if (profile == 1u || profile == 3u) {
        (void)rpu_br_bit(&br);
    }
    uint32_t vw = rpu_br_bits(&br, 16u) + 1u;
    uint32_t vh = rpu_br_bits(&br, 16u) + 1u;
    if (br.overflow) return;

    if (bd == 10u) out->bit_depth = 10u;
    if (vw >= 16u && vw <= 8192u && vh >= 16u && vh <= 8192u) {
        out->parsed_w = vw;
        out->parsed_h = vh;
    }
    out->full_range = (uint8_t)full_r;
    if (cs == 5u) { /* CS_BT_2020 */
        out->vui_present = 1u;
        out->color_primaries = 9u;
        out->matrix_coeffs = 9u;
        out->transfer_char = (bd == 10u) ? 16u : 14u;
        infer_hdr_type_from_vui(out);
    } else if (cs == 2u) { /* CS_BT_709 */
        out->vui_present = 1u;
        out->color_primaries = 1u;
        out->transfer_char = 1u;
        out->matrix_coeffs = 1u;
    }
}

/* Fast memchr-accelerated Annex-B start code finder (00 00 01 or 00 00 00 01) */
static size_t find_annexb_start_code(const uint8_t *bs, size_t n, size_t pos, size_t *out_sc_len)
{
    while (pos + 2u < n) {
        const uint8_t *z = (const uint8_t *)memchr(bs + pos, 0x00, n - 2u - pos);
        if (!z) return n;
        size_t p = (size_t)(z - bs);
        if (bs[p + 1u] == 0x00u) {
            if (bs[p + 2u] == 0x01u) {
                if (out_sc_len) *out_sc_len = 3u;
                return p;
            }
            if (p + 3u < n && bs[p + 2u] == 0x00u && bs[p + 3u] == 0x01u) {
                if (out_sc_len) *out_sc_len = 4u;
                return p;
            }
        }
        pos = p + 1u;
    }
    return n;
}

/* Lock-free scanner for H.264, HEVC (SPS VUI, HDR10/HDR Vivid SEI, NAL_UNSPEC62 RPU), VP9, and AV1 */
void dijun_vpu_scan_bitstream_ex(uint32_t codec_type, const uint8_t *bs, size_t n,
                                 uint32_t scan_flags,
                                 struct dijun_vpu_bs_scan_info *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->bit_depth = 8u;
    if (!bs || n < 2u) return;

    if (codec_type == DIJUN_VPU_CODEC_AV1) {
        size_t pos = 0u;
        while (pos < n) {
            uint8_t hdr = bs[pos];
            if ((hdr & 0x80u) != 0u) break;
            uint32_t obu_type = (hdr >> 3) & 0x0fu;
            uint32_t has_ext = (hdr >> 2) & 0x01u;
            uint32_t has_sz = (hdr >> 1) & 0x01u;
            size_t hlen = 1u + (has_ext ? 1u : 0u);
            if (pos + hlen > n) break;

            uint64_t obu_sz = (uint64_t)(n - (pos + hlen));
            if (has_sz) {
                size_t lb = read_leb128(bs + pos + hlen, n - (pos + hlen), &obu_sz);
                if (lb == 0u) break;
                hlen += lb;
            }
            if (obu_sz > (uint64_t)(n - (pos + hlen))) {
                obu_sz = (uint64_t)(n - (pos + hlen));
            }
            const uint8_t *pl = bs + pos + hlen;
            size_t plen = (size_t)obu_sz;
            if (obu_type == 1u) { /* OBU_SEQUENCE_HEADER */
                out->has_param = 1;
                parse_av1_seq_header_payload(pl, plen, out);
            } else if (obu_type == 5u && plen >= 2u) { /* OBU_METADATA */
                uint64_t mtype = 0u;
                size_t mlb = read_leb128(pl, plen, &mtype);
                if (mlb > 0u && mlb < plen) {
                    if (mtype == 4u) { /* METADATA_TYPE_ITUT_T35 */
                        check_itut_t35_cuva_payload(pl + mlb, plen - mlb, out);
                    } else if (mtype == 1u || mtype == 2u) {
                        if (out->hdr_type == 0u) out->hdr_type = 1u;
                    }
                }
            } else if (obu_type == 6u || obu_type == 3u) {
                out->has_vcl = 1;
                out->vcl_count++;
                if (plen >= 1u && (pl[0] & 0x80u) == 0u) {
                    uint32_t ftype = (pl[0] >> 5) & 0x03u;
                    if (ftype == 0u || ftype == 2u) out->has_idr = 1;
                }
            } else if (obu_type == 7u) {
                out->has_vcl = 1;
            }
            pos += hlen + plen;
            if (!has_sz) break;
        }
        return;
    }

    if (codec_type == DIJUN_VPU_CODEC_VP9) {
        out->has_vcl = (n >= 4u) ? 1 : 0;
        out->has_idr = 0; /* BUG-GFX-06: set to 1 in parse_vp9_uncompressed_frame ONLY on frame_type==0 */
        out->vcl_count = out->has_vcl ? 1u : 0u;
        const uint8_t *f_ptr = bs;
        size_t f_len = n;
        if (n >= 44u && bs[0] == 'D' && bs[1] == 'K' && bs[2] == 'I' && bs[3] == 'F') {
            uint32_t vw = (uint32_t)bs[12] | ((uint32_t)bs[13] << 8);
            uint32_t vh = (uint32_t)bs[14] | ((uint32_t)bs[15] << 8);
            if (vw >= 16u && vw <= 8192u && vh >= 16u && vh <= 8192u) {
                out->parsed_w = vw;
                out->parsed_h = vh;
            }
            f_ptr = bs + 44u;
            f_len = n - 44u;
        }
        /* Detect VP9 superframe index at tail of packet */
        if (f_len >= 4u && (f_ptr[f_len - 1u] & 0xE0u) == 0xC0u) {
            uint8_t marker = f_ptr[f_len - 1u];
            uint32_t bytes_per_sz = ((marker >> 3) & 0x03u) + 1u;
            uint32_t frames_in_sf = (marker & 0x07u) + 1u;
            size_t idx_sz = 2u + (size_t)frames_in_sf * (size_t)bytes_per_sz;
            if (idx_sz < f_len && f_ptr[f_len - idx_sz] == marker) {
                out->vcl_count = frames_in_sf;
                uint32_t f0_sz = 0u;
                const uint8_t *sp = f_ptr + (f_len - idx_sz + 1u);
                for (uint32_t b = 0u; b < bytes_per_sz; b++) {
                    f0_sz |= ((uint32_t)sp[b]) << (b * 8u);
                }
                if (f0_sz >= 4u && f0_sz <= f_len - idx_sz) {
                    f_len = f0_sz;
                }
            }
        }
        parse_vp9_uncompressed_frame(f_ptr, f_len, out);
        return;
    }

    if (n < 4u) return;
    int fast_vcl_exit = ((scan_flags & DIJUN_VPU_SCAN_FAST_VCL_EXIT) != 0u) ? 1 : 0;
    size_t i = 0u;
    while (i + 3u < n) {
        size_t sc = 0u;
        i = find_annexb_start_code(bs, n, i, &sc);
        if (i >= n) break;
        size_t ns = i + sc;
        if (ns >= n) break;

        /* R3-4A: For confirmed 8-bit non-SpatialDap-Vision sessions, exit immediately on the
         * first VCL Slice NAL without scanning 500KB+ of compressed 8K CABAC slice payload! */
        if (fast_vcl_exit && out->bit_depth == 8u) {
            if (codec_type == DIJUN_VPU_CODEC_AVC) {
                uint8_t nt = bs[ns] & 0x1fu;
                if (nt >= 1u && nt <= 5u) {
                    out->has_vcl = 1;
                    if (nt == 5u) out->has_idr = 1;
                    out->vcl_count++;
                    break;
                }
            } else if (codec_type == DIJUN_VPU_CODEC_HEVC) {
                uint8_t nt = (bs[ns] >> 1) & 0x3fu;
                if (nt <= 21u) {
                    out->has_vcl = 1;
                    if (nt >= 16u) out->has_idr = 1;
                    out->vcl_count++;
                    break;
                }
            }
        }

        size_t nend = find_annexb_start_code(bs, n, ns, NULL);

        if (ns < nend) {
            size_t nal_len = nend - ns;
            if (codec_type == DIJUN_VPU_CODEC_AVC) {
                uint8_t nt = bs[ns] & 0x1fu;
                if (nt == 7u) {
                    out->has_param = 1;
                    parse_avc_sps_rbsp(bs + ns, nal_len, out);
                } else if (nt == 8u) {
                    out->has_param = 1;
                } else if (nt == 6u) {
                    parse_sei_rbsp(bs + ns, nal_len, 1u, out);
                } else if (nt == 5u) {
                    out->has_vcl = 1;
                    out->has_idr = 1;
                    out->vcl_count++;
                } else if (nt >= 1u && nt <= 4u) {
                    out->has_vcl = 1;
                    out->vcl_count++;
                }
            } else if (codec_type == DIJUN_VPU_CODEC_HEVC) {
                uint8_t nt = (bs[ns] >> 1) & 0x3fu;
                if (nt == 33u) {
                    out->has_param = 1;
                    parse_hevc_sps_rbsp(bs + ns, nal_len, out);
                } else if (nt == 32u || nt == 34u) {
                    out->has_param = 1;
                } else if (nt == 39u || nt == 40u) {
                    parse_sei_rbsp(bs + ns, nal_len, 2u, out);
                } else if (nt >= 16u && nt <= 21u) {
                    out->has_vcl = 1;
                    out->has_idr = 1;
                    out->vcl_count++;
                } else if (nt <= 15u) {
                    out->has_vcl = 1;
                    out->vcl_count++;
                } else if (nt == 62u && out->rpu_len == 0u) {
                    size_t unit_len = nend - i;
                    if (unit_len > DIJUN_VPU_MAX_RPU_BYTES) {
                        unit_len = DIJUN_VPU_MAX_RPU_BYTES;
                    }
                    out->rpu_offset = (uint32_t)i;
                    out->rpu_len = (uint32_t)unit_len;
                }
            }
        }
        i = nend;
    }
}

void dijun_vpu_scan_bitstream(uint32_t codec_type, const uint8_t *bs, size_t n,
                              struct dijun_vpu_bs_scan_info *out)
{
    dijun_vpu_scan_bitstream_ex(codec_type, bs, n, 0u, out);
}

void dijun_vpu_pts_rpu_clear(struct dijun_vpu_hw_session *sess)
{
    if (!sess) return;
    for (uint32_t i = 0u; i < DIJUN_VPU_HW_RING_CAP; i++) {
        sess->pts_ring[i].valid = 0;
        sess->pts_ring[i].seq = 0u;
        sess->rpu_ring[i].valid = 0;
        sess->rpu_ring[i].len = 0u;
    }
    sess->pts_ring_next = 0u;
    sess->pts_ring_seq = 0u;
    sess->has_emitted_pts = 0;
    sess->last_emitted_pts = 0;
    sess->last_pts_delta = 0;
    sess->rpu_ring_next = 0u;
    sess->last_out_rpu_len = 0u;
    sess->last_out_is_dyn_hdr_rpu = 0u;
}

static void record_emitted_pts_locked(struct dijun_vpu_hw_session *sess, int64_t pts)
{
    if (!sess) return;
    if (sess->has_emitted_pts) {
        int64_t delta = pts - sess->last_emitted_pts;
        if (delta > 0 && delta <= 1000000LL) {
            sess->last_pts_delta = delta;
        }
    }
    sess->last_emitted_pts = pts;
    sess->has_emitted_pts = 1;
}

void dijun_vpu_pts_ring_put_ex(struct dijun_vpu_hw_session *sess, uint32_t pic_id, int64_t pts, int is_idr)
{
    if (!sess) return;
    uint32_t idx = sess->pts_ring_next % DIJUN_VPU_HW_RING_CAP;
    sess->pts_ring_next++;
    sess->pts_ring[idx].pic_id = pic_id;
    sess->pts_ring[idx].pts = pts;
    sess->pts_ring[idx].is_idr = is_idr ? 1 : 0;
    sess->pts_ring[idx].seq = ++sess->pts_ring_seq;
    sess->pts_ring[idx].valid = 1;
}

void dijun_vpu_pts_ring_put(struct dijun_vpu_hw_session *sess, uint32_t pic_id, int64_t pts)
{
    dijun_vpu_pts_ring_put_ex(sess, pic_id, pts, 0);
}

int64_t dijun_vpu_pts_ring_take_ex(struct dijun_vpu_hw_session *sess, uint32_t pic_id,
                                   int64_t fallback_pts, int *out_is_idr)
{
    if (out_is_idr) *out_is_idr = 0;
    if (!sess) return fallback_pts;
    for (uint32_t i = 0u; i < DIJUN_VPU_HW_RING_CAP; i++) {
        if (sess->pts_ring[i].valid && sess->pts_ring[i].pic_id == pic_id) {
            int64_t out = sess->pts_ring[i].pts;
            if (out_is_idr) *out_is_idr = sess->pts_ring[i].is_idr;
            sess->pts_ring[i].valid = 0;
            sess->pts_ring[i].is_idr = 0;
            record_emitted_pts_locked(sess, out);
            return out;
        }
    }
    /* R3.3-G2: On pic_id miss, prefer the oldest unconsumed entry in pts_ring
     * (display-order minimum PTS, tie-broken by earliest insertion seq), or extrapolate
     * last_emitted_pts + last_pts_delta. NEVER jump forward to a future AU fallback_pts
     * once PTS history exists (fallback_pts is used only on the very first frame). */
    int best_idx = -1;
    for (uint32_t i = 0u; i < DIJUN_VPU_HW_RING_CAP; i++) {
        if (!sess->pts_ring[i].valid) continue;
        if (best_idx < 0 ||
            sess->pts_ring[i].pts < sess->pts_ring[best_idx].pts ||
            (sess->pts_ring[i].pts == sess->pts_ring[best_idx].pts &&
             sess->pts_ring[i].seq < sess->pts_ring[best_idx].seq)) {
            best_idx = (int)i;
        }
    }
    if (best_idx >= 0) {
        int64_t out = sess->pts_ring[best_idx].pts;
        if (out_is_idr) *out_is_idr = sess->pts_ring[best_idx].is_idr;
        sess->pts_ring[best_idx].valid = 0;
        sess->pts_ring[best_idx].is_idr = 0;
        record_emitted_pts_locked(sess, out);
        return out;
    }
    if (sess->has_emitted_pts) {
        int64_t step = (sess->last_pts_delta > 0)
                           ? sess->last_pts_delta
                           : ((sess->fps > 0u && sess->fps <= 240u)
                                  ? (1000000LL / (int64_t)sess->fps)
                                  : 33333LL);
        int64_t out = sess->last_emitted_pts + step;
        record_emitted_pts_locked(sess, out);
        return out;
    }
    record_emitted_pts_locked(sess, fallback_pts);
    return fallback_pts;
}

int64_t dijun_vpu_pts_ring_take(struct dijun_vpu_hw_session *sess, uint32_t pic_id, int64_t fallback_pts)
{
    return dijun_vpu_pts_ring_take_ex(sess, pic_id, fallback_pts, NULL);
}

void dijun_vpu_rpu_ring_put(struct dijun_vpu_hw_session *sess, uint32_t pic_id, int64_t pts,
                            const uint8_t *rpu, uint32_t rpu_len)
{
    if (!sess || !rpu || rpu_len == 0u) return;
    if (rpu_len > DIJUN_VPU_MAX_RPU_BYTES) rpu_len = DIJUN_VPU_MAX_RPU_BYTES;
    uint32_t idx = sess->rpu_ring_next % DIJUN_VPU_HW_RING_CAP;
    sess->rpu_ring_next++;
    sess->rpu_ring[idx].pic_id = pic_id;
    sess->rpu_ring[idx].pts = pts;
    sess->rpu_ring[idx].len = rpu_len;
    memcpy(sess->rpu_ring[idx].data, rpu, rpu_len);
    sess->rpu_ring[idx].valid = 1;
}

uint32_t dijun_vpu_rpu_ring_take(struct dijun_vpu_hw_session *sess, uint32_t pic_id,
                                 uint8_t *dst, uint32_t cap)
{
    if (!sess) return 0u;
    for (uint32_t i = 0u; i < DIJUN_VPU_HW_RING_CAP; i++) {
        if (sess->rpu_ring[i].valid && sess->rpu_ring[i].pic_id == pic_id) {
            uint32_t n = sess->rpu_ring[i].len;
            if (dst && cap > 0u) {
                uint32_t cpy = (n <= cap) ? n : cap;
                memcpy(dst, sess->rpu_ring[i].data, cpy);
                n = cpy;
            }
            sess->rpu_ring[i].valid = 0;
            sess->rpu_ring[i].len = 0u;
            return n;
        }
    }
    return 0u;
}

uint32_t dijun_vpu_hw_copy_last_rpu(struct dijun_vpu_hw_session *sess,
                                    uint8_t *dst, uint32_t cap)
{
    if (!sess || !dst || cap == 0u) return 0u;
    pthread_mutex_lock(&sess->op_mu);
    uint32_t n = sess->last_out_rpu_len;
    if (n > cap) n = cap;
    if (n > 0u) {
        memcpy(dst, sess->last_out_rpu, n);
    }
    pthread_mutex_unlock(&sess->op_mu);
    return n;
}

/* ============================================================================
 * Wave C2 (CAM-S4): 10-bit SpatialDap Vision RPU Validation, CRC32/MPEG-2 Check,
 * Emulation-Prevention NAL_UNSPEC62 (0x7c 0x01 0x19) Encapsulation & Injection.
 *
 * Byte-verified against OS4.0.5.0:
 *   - vendor/lib64/libspatial_dapottcameracontrol.so @ 0x1ad73a: 00 00 00 01 7c 01 19
 *   - vendor/lib64/libspatial_dapottcameracontrol.so @ 0x1791af / 0x18304f: Profile 8.4 default
 *   - vendor/lib64/libspatial_dapottcameracontrol.so @ 0x174652 / 0x19313b: BT.2020 HLG / ST 2084 PQ
 * ============================================================================ */

static void rpu_bw_put_bit(uint8_t *buf, size_t cap_bits, size_t *bp, uint32_t bit, int *ovf)
{
    if (*bp >= cap_bits) {
        *ovf = 1;
        return;
    }
    size_t byte_idx = (*bp) >> 3;
    uint32_t shift = 7u - (uint32_t)((*bp) & 7u);
    if (bit & 1u) buf[byte_idx] |= (uint8_t)(1u << shift);
    else          buf[byte_idx] &= (uint8_t)~(1u << shift);
    (*bp)++;
}

static void rpu_bw_put_bits(uint8_t *buf, size_t cap_bits, size_t *bp,
                            uint32_t val, uint32_t n, int *ovf)
{
    for (uint32_t i = n; i > 0u; i--) {
        rpu_bw_put_bit(buf, cap_bits, bp, (val >> (i - 1u)) & 1u, ovf);
    }
}

static void rpu_bw_put_ue(uint8_t *buf, size_t cap_bits, size_t *bp,
                          uint32_t val, int *ovf)
{
    uint32_t code = val + 1u;
    uint32_t bits = 0u;
    uint32_t tmp = code;
    while (tmp > 0u) {
        bits++;
        tmp >>= 1;
    }
    if (bits == 0u || bits > 31u) {
        *ovf = 1;
        return;
    }
    for (uint32_t i = 0u; i < bits - 1u; i++) {
        rpu_bw_put_bit(buf, cap_bits, bp, 0u, ovf);
    }
    rpu_bw_put_bits(buf, cap_bits, bp, code, bits, ovf);
}

static void rpu_bw_put_se(uint8_t *buf, size_t cap_bits, size_t *bp,
                          int32_t val, int *ovf)
{
    uint32_t code = (val > 0) ? ((uint32_t)val * 2u - 1u) : ((uint32_t)(-val) * 2u);
    rpu_bw_put_ue(buf, cap_bits, bp, code, ovf);
}

uint32_t dijun_vpu_rpu_crc32_mpeg2(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    if (!data) return crc;
    for (size_t i = 0u; i < len; i++) {
        crc ^= ((uint32_t)data[i]) << 24;
        for (uint32_t b = 0u; b < 8u; b++) {
            if (crc & 0x80000000u) crc = (crc << 1) ^ 0x04C11DB7u;
            else                   crc <<= 1;
        }
    }
    return crc;
}

static int rpu_escape_rbsp_to_ebsp(const uint8_t *src, size_t src_len,
                                   uint8_t *dst, size_t dst_cap,
                                   size_t *out_len)
{
    if (!src || !dst || !out_len) return -EINVAL;
    size_t j = 0u;
    uint32_t zeros = 0u;
    for (size_t i = 0u; i < src_len; i++) {
        uint8_t b = src[i];
        if (zeros >= 2u && b <= 0x03u) {
            if (j >= dst_cap) return -EMSGSIZE;
            dst[j++] = 0x03u;
            zeros = 0u;
        }
        if (j >= dst_cap) return -EMSGSIZE;
        dst[j++] = b;
        zeros = (b == 0x00u) ? (zeros + 1u) : 0u;
    }
    *out_len = j;
    return 0;
}

static int rpu_unescape_ebsp_strict(const uint8_t *src, size_t src_len,
                                    uint8_t *dst, size_t dst_cap,
                                    size_t *out_len)
{
    if (!src || !dst || !out_len) return -EINVAL;
    size_t j = 0u;
    uint32_t zeros = 0u;
    for (size_t i = 0u; i < src_len; i++) {
        uint8_t b = src[i];
        if (zeros >= 2u) {
            if (b == 0x03u) {
                /* Must be followed by {00,01,02,03} or end-of-RBSP per ITU-T H.265 7.4.1 */
                if (i + 1u < src_len && src[i + 1u] > 0x03u) return -EPROTO;
                zeros = 0u;
                continue;
            }
            if (b == 0x00u || b == 0x01u || b == 0x02u) {
                /* ITU-T H.265 7.4.1: 00 00 {00,01,02} forbidden unescaped inside EBSP */
                return -EPROTO;
            }
        }
        if (j >= dst_cap) return -EMSGSIZE;
        dst[j++] = b;
        zeros = (b == 0x00u) ? (zeros + 1u) : 0u;
    }
    *out_len = j;
    return 0;
}

int dijun_vpu_dyn_hdr_validate_enc_cfg(uint32_t codec_type, uint32_t color_fmt,
                                    uint32_t bit_depth, uint32_t width, uint32_t height,
                                    uint8_t dyn_hdr_profile,
                                    uint8_t primaries, uint8_t transfer,
                                    uint8_t matrix, uint8_t full_range)
{
    if (dyn_hdr_profile == DIJUN_DYN_HDR_ENC_PROFILE_NONE) return 0;
    if (dyn_hdr_profile != DIJUN_DYN_HDR_ENC_PROFILE_8_4 &&
        dyn_hdr_profile != DIJUN_DYN_HDR_ENC_PROFILE_8_1) {
        return -ENOTSUP;
    }
    if (codec_type != DIJUN_VPU_CODEC_HEVC) {
        return -ENOTSUP;
    }
    if (!dijun_vpu_fmt_is_p010(color_fmt) && bit_depth != 10u) {
        return -EINVAL;
    }
    if (bit_depth != 10u && bit_depth != 0u) {
        return -EINVAL;
    }
    uint32_t max_dim = (width >= height) ? width : height;
    uint32_t min_dim = (width <= height) ? width : height;
    if (width < 16u || height < 16u ||
        max_dim > DIJUN_VPU_ENC_MAX_WIDTH || min_dim > DIJUN_VPU_ENC_MAX_HEIGHT ||
        (width & 1u) != 0u || (height & 1u) != 0u) {
        return -EINVAL;
    }
    if (primaries != 9u || matrix != 9u || full_range != 0u) {
        return -EINVAL; /* BT.2020 NCL limited range required for OS4 SpatialDap P8.4/P8.1 */
    }
    if (dyn_hdr_profile == DIJUN_DYN_HDR_ENC_PROFILE_8_4 && transfer != 18u) {
        return -EINVAL; /* Profile 8.4 requires ARIB STD-B67 HLG (tc=18) */
    }
    if (dyn_hdr_profile == DIJUN_DYN_HDR_ENC_PROFILE_8_1 && transfer != 16u) {
        return -EINVAL; /* Profile 8.1 requires SMPTE ST 2084 PQ (tc=16) */
    }
    return 0;
}

static int rpu_extract_rbsp_slice(const uint8_t *in_buf, size_t in_len,
                                  const uint8_t **out_ebsp, size_t *out_ebsp_len,
                                  uint8_t *out_has_sc, uint8_t *out_has_nal_hdr)
{
    if (!in_buf || in_len < 5u || in_len > DIJUN_VPU_MAX_RPU_BYTES) return -EINVAL;
    size_t pos = 0u;
    uint8_t has_sc = 0u;
    uint8_t has_hdr = 0u;
    if (in_len >= 4u && in_buf[0] == 0x00u && in_buf[1] == 0x00u &&
        in_buf[2] == 0x00u && in_buf[3] == 0x01u) {
        pos = 4u;
        has_sc = 1u;
    } else if (in_len >= 3u && in_buf[0] == 0x00u && in_buf[1] == 0x00u &&
               in_buf[2] == 0x01u) {
        pos = 3u;
        has_sc = 1u;
    }
    if (pos + 2u > in_len) return -EPROTO;
    if (has_sc || in_buf[pos] != 0x19u) {
        uint8_t forbidden = (uint8_t)((in_buf[pos] >> 7) & 0x01u);
        uint8_t nut = (uint8_t)((in_buf[pos] >> 1) & 0x3Fu);
        uint8_t layer_id = (uint8_t)(((in_buf[pos] & 0x01u) << 5) |
                                     ((in_buf[pos + 1u] >> 3) & 0x1Fu));
        uint8_t tid_plus1 = (uint8_t)(in_buf[pos + 1u] & 0x07u);
        if (forbidden != 0u || nut != 62u || layer_id != 0u || tid_plus1 != 1u) {
            return -EPROTO; /* Must be valid HEVC NAL_UNSPEC62 (0x7c 0x01, forbidden=0) */
        }
        pos += 2u;
        has_hdr = 1u;
    }
    if (pos >= in_len || in_len - pos < 5u) return -EPROTO;
    *out_ebsp = in_buf + pos;
    *out_ebsp_len = in_len - pos;
    if (out_has_sc) *out_has_sc = has_sc;
    if (out_has_nal_hdr) *out_has_nal_hdr = has_hdr;
    return 0;
}

int dijun_vpu_rpu_validate_and_parse(const uint8_t *in_buf, size_t in_len,
                                     int verify_crc,
                                     struct dijun_vpu_dyn_hdr_rpu_info *out_info)
{
    if (!in_buf || !out_info) return -EINVAL;
    memset(out_info, 0, sizeof(*out_info));
    const uint8_t *ebsp = NULL;
    size_t ebsp_len = 0u;
    uint8_t has_sc = 0u, has_hdr = 0u;
    int rc = rpu_extract_rbsp_slice(in_buf, in_len, &ebsp, &ebsp_len, &has_sc, &has_hdr);
    if (rc != 0) return rc;

    uint8_t rbsp[DIJUN_VPU_MAX_RPU_BYTES];
    size_t rlen = 0u;
    if (has_sc == 0u && has_hdr == 0u) {
        /* Raw unescaped 0x19 RBSP payload (no Annex-B start code or NAL header). */
        if (ebsp_len > sizeof(rbsp)) return -EMSGSIZE;
        memcpy(rbsp, ebsp, ebsp_len);
        rlen = ebsp_len;
    } else {
        rc = rpu_unescape_ebsp_strict(ebsp, ebsp_len, rbsp, sizeof(rbsp), &rlen);
        if (rc != 0) return rc;
    }
    if (rlen < 5u || rbsp[0] != 0x19u) return -EPROTO;

    out_info->has_start_code = has_sc;
    out_info->has_nal_hdr = has_hdr;
    out_info->rpu_prefix = rbsp[0];
    out_info->rbsp_len = (uint32_t)rlen;

    if (verify_crc) {
        if (rlen < 10u || rbsp[rlen - 1u] != 0x80u) return -EPROTO;
        size_t crc_off = rlen - 5u;
        uint32_t expected_crc = ((uint32_t)rbsp[crc_off + 0u] << 24) |
                                ((uint32_t)rbsp[crc_off + 1u] << 16) |
                                ((uint32_t)rbsp[crc_off + 2u] << 8)  |
                                ((uint32_t)rbsp[crc_off + 3u]);
        uint32_t actual_crc = dijun_vpu_rpu_crc32_mpeg2(rbsp + 1u, crc_off - 1u);
        out_info->crc_checked = 1u;
        out_info->crc32_expected = expected_crc;
        out_info->crc32_actual = actual_crc;
        out_info->crc_ok = (expected_crc == actual_crc) ? 1u : 0u;
        if (!out_info->crc_ok) return -EBADMSG;
    }

    size_t payload_end = verify_crc ? (rlen - 5u) : rlen;
    if (payload_end <= 4u) return -EPROTO;
    struct rpu_bitreader br = { rbsp + 1u, payload_end - 1u, 0u, 0 };
    uint32_t rpu_type = rpu_br_bits(&br, 6u);
    uint32_t rpu_fmt = rpu_br_bits(&br, 11u);
    uint32_t vdr_prof = rpu_br_bits(&br, 4u);
    (void)rpu_br_bits(&br, 4u); /* vdr_rpu_level */
    uint32_t seq_pres = rpu_br_bit(&br);
    if (br.overflow || rpu_type != 2u || vdr_prof > 2u) return -EPROTO;

    uint8_t ext_map_04 = 0u;
    uint8_t disable_res = (vdr_prof == 1u) ? 0u : 1u;
    uint32_t coef_type = 0u;
    uint32_t coef_log2_denom = 23u;
    uint32_t bl_bit_depth = 10u;
    uint32_t el_bit_depth = 10u;
    if (seq_pres) {
        (void)rpu_br_bit(&br); /* chroma_resampling_explicit_filter_flag */
        coef_type = rpu_br_bits(&br, 2u);
        if (coef_type > 1u) return -EPROTO;
        if (coef_type == 0u) {
            coef_log2_denom = rpu_br_ue(&br);
            if (br.overflow || coef_log2_denom > 32u) return -EPROTO;
        }
        (void)rpu_br_bits(&br, 2u); /* vdr_rpu_normalized_idc */
        (void)rpu_br_bit(&br);      /* BL_video_full_range_flag */
        if ((rpu_fmt & 0x700u) == 0u) {
            uint32_t bl_m8 = rpu_br_ue(&br);
            uint32_t el_raw = rpu_br_ue(&br);
            uint32_t vdr_m8 = rpu_br_ue(&br);
            uint32_t el_m8 = el_raw & 0x0Fu;
            if (br.overflow || bl_m8 > 8u || el_m8 > 8u || vdr_m8 > 8u) return -EPROTO;
            bl_bit_depth = bl_m8 + 8u;
            el_bit_depth = el_m8 + 8u;
            ext_map_04 = (uint8_t)((el_raw >> 4u) & 0x1Fu);
            (void)rpu_br_bit(&br);      /* spatial_resampling_filter_flag */
            (void)rpu_br_bits(&br, 3u); /* reserved_zero_3bits */
            (void)rpu_br_bit(&br);      /* el_spatial_resampling_filter_flag */
            disable_res = (uint8_t)rpu_br_bit(&br);
        }
        if (br.overflow) return -EPROTO;
    }

    uint32_t dm_pres = rpu_br_bit(&br); /* vdr_dm_metadata_present_flag */
    uint32_t use_prev = rpu_br_bit(&br); /* use_prev_vdr_rpu_flag */
    if (br.overflow) return -EPROTO;
    (void)dm_pres;
    if (use_prev) {
        (void)rpu_br_ue(&br); /* prev_vdr_rpu_id */
        if (br.overflow) return -EPROTO;
    } else if (seq_pres) {
        /* ETSI GS CCM 001 / FFmpeg dyn_hdr_rpudec.c rpu_data_mapping() syntax order. */
        uint32_t vdr_rpu_id = rpu_br_ue(&br);
        (void)rpu_br_ue(&br); /* mapping_color_space */
        (void)rpu_br_ue(&br); /* mapping_chroma_format_idc */
        if (br.overflow || vdr_rpu_id > 255u) return -EPROTO;

        /* Pass 1: all 3 components' num_pivots_minus2 & differential pred_pivot_value
         * using dynamic BL_bit_depth from header (never hardcoded 10b). */
        uint32_t np_m2_arr[3] = { 0u, 0u, 0u };
        for (uint32_t c = 0u; c < 3u; c++) {
            uint32_t np_m2 = rpu_br_ue(&br);
            if (br.overflow || np_m2 > 7u) return -EPROTO;
            np_m2_arr[c] = np_m2;
            rpu_br_skip(&br, (size_t)(np_m2 + 2u) * (size_t)bl_bit_depth);
            if (br.overflow) return -EPROTO;
        }

        if ((rpu_fmt & 0x700u) == 0u && !disable_res) {
            uint32_t nlq_idc = rpu_br_bits(&br, 3u);
            uint32_t nlq_np_m2 = rpu_br_bits(&br, 1u);
            if (br.overflow || nlq_idc != 0u || nlq_np_m2 != 0u) return -EPROTO;
        }

        uint32_t num_x_m1 = rpu_br_ue(&br);
        uint32_t num_y_m1 = rpu_br_ue(&br);
        if (br.overflow || num_x_m1 > 15u || num_y_m1 > 15u) return -EPROTO;
        if (num_x_m1 != 0u || num_y_m1 != 0u) return -ENOTSUP;

        /* Pass 2: all 3 components' per-piece mapping_idc (Polynomial or MMR) & coefficients
         * using dynamic coef_data_type / coef_log2_denom (never hardcoded 23b). */
        for (uint32_t c = 0u; c < 3u; c++) {
            for (uint32_t i = 0u; i <= np_m2_arr[c]; i++) {
                uint32_t map_idc = rpu_br_ue(&br);
                if (br.overflow) return -EPROTO;
                if (map_idc == 0u) {
                    uint32_t poly_m1 = rpu_br_ue(&br);
                    if (br.overflow || poly_m1 > 1u) return -EPROTO;
                    if (poly_m1 == 0u) {
                        uint32_t lin_interp = rpu_br_bit(&br);
                        if (br.overflow || lin_interp != 0u) return -EPROTO;
                    }
                    for (uint32_t o = 0u; o <= poly_m1 + 1u; o++) {
                        if (coef_type == 0u) {
                            (void)rpu_br_se(&br);
                            rpu_br_skip(&br, coef_log2_denom);
                        } else {
                            rpu_br_skip(&br, 32u); /* IEEE-754 float per ETSI GS CCM 001 */
                        }
                        if (br.overflow) return -EPROTO;
                    }
                } else if (map_idc == 1u) {
                    /* MMR (Multivariate Multiple Regression) per ETSI GS CCM 001 */
                    uint32_t mmr_ord_m1 = rpu_br_bits(&br, 2u);
                    if (br.overflow || mmr_ord_m1 > 2u) return -EPROTO;
                    if (coef_type == 0u) {
                        (void)rpu_br_se(&br);
                        rpu_br_skip(&br, coef_log2_denom);
                    } else {
                        rpu_br_skip(&br, 32u);
                    }
                    if (br.overflow) return -EPROTO;
                    for (uint32_t o = 0u; o <= mmr_ord_m1; o++) {
                        for (uint32_t t = 0u; t < 7u; t++) {
                            if (coef_type == 0u) {
                                (void)rpu_br_se(&br);
                                rpu_br_skip(&br, coef_log2_denom);
                            } else {
                                rpu_br_skip(&br, 32u);
                            }
                            if (br.overflow) return -EPROTO;
                        }
                    }
                } else {
                    return -EPROTO;
                }
            }
        }

        if ((rpu_fmt & 0x700u) == 0u && !disable_res) {
            /* Skip 3-component NLQ linear deadzone parameters for Profile 7 compatibility */
            for (uint32_t c = 0u; c < 3u; c++) {
                rpu_br_skip(&br, el_bit_depth);
                for (uint32_t k = 0u; k < 3u; k++) {
                    if (coef_type == 0u) {
                        (void)rpu_br_ue(&br);
                        rpu_br_skip(&br, coef_log2_denom);
                    } else {
                        rpu_br_skip(&br, 32u);
                    }
                    if (br.overflow) return -EPROTO;
                }
            }
        }
    }

    out_info->rpu_type = (uint8_t)rpu_type;
    out_info->rpu_format = (uint16_t)rpu_fmt;
    out_info->vdr_rpu_profile = (uint8_t)vdr_prof;
    out_info->ext_mapping_idc_0_4 = ext_map_04;
    out_info->disable_residual_flag = disable_res;
    if (vdr_prof == 0u) {
        out_info->detected_profile = 5u;
    } else if (vdr_prof == 1u) {
        out_info->detected_profile = (disable_res == 0u) ? 71u : 70u;
    } else if (vdr_prof == 2u) {
        out_info->detected_profile = (ext_map_04 == 4u) ? 84u : 81u;
    }
    out_info->valid = 1u;
    return 0;
}

int dijun_vpu_rpu_encapsulate_nal62(const uint8_t *in_buf, size_t in_len,
                                    uint8_t expected_profile, int verify_crc,
                                    uint8_t *out_nal, size_t out_cap,
                                    size_t *out_len)
{
    if (!in_buf || !out_nal || !out_len || out_cap < 12u) return -EINVAL;
    *out_len = 0u;
    struct dijun_vpu_dyn_hdr_rpu_info info;
    int rc = dijun_vpu_rpu_validate_and_parse(in_buf, in_len, verify_crc, &info);
    if (rc != 0) return rc;
    if (expected_profile != 0u && info.detected_profile != expected_profile) {
        return -EPROTO;
    }
    const uint8_t *ebsp = NULL;
    size_t ebsp_len = 0u;
    uint8_t has_sc = 0u, has_hdr = 0u;
    rc = rpu_extract_rbsp_slice(in_buf, in_len, &ebsp, &ebsp_len, &has_sc, &has_hdr);
    if (rc != 0) return rc;
    uint8_t rbsp[DIJUN_VPU_MAX_RPU_BYTES];
    size_t rlen = 0u;
    if (has_sc == 0u && has_hdr == 0u) {
        if (ebsp_len > sizeof(rbsp)) return -EMSGSIZE;
        memcpy(rbsp, ebsp, ebsp_len);
        rlen = ebsp_len;
    } else {
        rc = rpu_unescape_ebsp_strict(ebsp, ebsp_len, rbsp, sizeof(rbsp), &rlen);
        if (rc != 0) return rc;
    }

    size_t eff_cap = (out_cap < DIJUN_VPU_MAX_RPU_BYTES) ? out_cap : DIJUN_VPU_MAX_RPU_BYTES;
    if (eff_cap < 6u + rlen) {
        /* Exact space check after escaping happens below; fast-reject if even unescaped cannot fit */
        return -EMSGSIZE;
    }
    out_nal[0] = 0x00u;
    out_nal[1] = 0x00u;
    out_nal[2] = 0x00u;
    out_nal[3] = 0x01u;
    out_nal[4] = 0x7Cu; /* HEVC NAL_UNSPEC62 (62 << 1) */
    out_nal[5] = 0x01u; /* nuh_layer_id=0, nuh_temporal_id_plus1=1 */
    size_t esc_len = 0u;
    rc = rpu_escape_rbsp_to_ebsp(rbsp, rlen, out_nal + 6u, eff_cap - 6u, &esc_len);
    if (rc != 0) return rc;
    *out_len = 6u + esc_len;
    return 0;
}

/* Structural container-compliant SpatialDap Vision Profile 8.4 (HLG) / 8.1 (PQ) NAL_UNSPEC62
 * framing helper for offline pipeline tests when closed-source libspatial_dapencoderprocessor.so
 * dynamic metadata is absent. Does NOT synthesize proprietary SpatialDap L1/DM tuning curves. */
int dijun_vpu_rpu_build_profile8_passthrough_nal(uint8_t profile,
                                                 uint8_t *out_nal, size_t out_cap,
                                                 size_t *out_len)
{
    if (!out_nal || !out_len || out_cap < 64u) return -EINVAL;
    if (profile != DIJUN_DYN_HDR_ENC_PROFILE_8_4 && profile != DIJUN_DYN_HDR_ENC_PROFILE_8_1) {
        return -ENOTSUP;
    }
    uint8_t rbsp[128];
    memset(rbsp, 0, sizeof(rbsp));
    rbsp[0] = 0x19u; /* SpatialDap Vision RPU prefix byte verified @ libspatial_dapottcameracontrol.so:0x1ad73e */

    size_t bp = 0u;
    size_t cap_bits = (sizeof(rbsp) - 6u) * 8u;
    int ovf = 0;
    uint32_t ext_map_04 = (profile == DIJUN_DYN_HDR_ENC_PROFILE_8_4) ? 4u : 1u;
    uint32_t el_raw = (ext_map_04 << 4) | 2u; /* 10-bit EL minus8=2 + ext_mapping_idc_0_4 */

    rpu_bw_put_bits(rbsp + 1u, cap_bits, &bp, 2u, 6u, &ovf);   /* rpu_type = 2 */
    rpu_bw_put_bits(rbsp + 1u, cap_bits, &bp, 18u, 11u, &ovf); /* rpu_format = 18 (P8) */
    rpu_bw_put_bits(rbsp + 1u, cap_bits, &bp, 2u, 4u, &ovf);   /* vdr_rpu_profile = 2 (Profile 8) */
    rpu_bw_put_bits(rbsp + 1u, cap_bits, &bp, 0u, 4u, &ovf);   /* vdr_rpu_level = 0 */
    rpu_bw_put_bit(rbsp + 1u, cap_bits, &bp, 1u, &ovf);        /* vdr_seq_info_present_flag = 1 */
    rpu_bw_put_bit(rbsp + 1u, cap_bits, &bp, 0u, &ovf);        /* chroma_resampling_explicit_filter_flag */
    rpu_bw_put_bits(rbsp + 1u, cap_bits, &bp, 0u, 2u, &ovf);   /* coef_data_type = 0 (fixed point) */
    rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, 23u, &ovf);        /* coef_log2_denom = 23 */
    rpu_bw_put_bits(rbsp + 1u, cap_bits, &bp, 1u, 2u, &ovf);   /* vdr_rpu_normalized_idc = 1 */
    rpu_bw_put_bit(rbsp + 1u, cap_bits, &bp, 0u, &ovf);        /* BL_video_full_range_flag = 0 */
    rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, 2u, &ovf);         /* BL_bit_depth_minus8 = 2 (10-bit) */
    rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, el_raw, &ovf);     /* EL_bit_depth_minus8 + ext_map_04 */
    rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, 2u, &ovf);         /* vdr_bit_depth_minus8 = 2 (10-bit) */
    rpu_bw_put_bit(rbsp + 1u, cap_bits, &bp, 0u, &ovf);        /* spatial_resampling_filter_flag */
    rpu_bw_put_bits(rbsp + 1u, cap_bits, &bp, 0u, 3u, &ovf);   /* reserved_zero_3bits */
    rpu_bw_put_bit(rbsp + 1u, cap_bits, &bp, 0u, &ovf);        /* el_spatial_resampling_filter_flag */
    rpu_bw_put_bit(rbsp + 1u, cap_bits, &bp, 1u, &ovf);        /* disable_residual_flag = 1 */
    rpu_bw_put_bit(rbsp + 1u, cap_bits, &bp, 0u, &ovf);        /* vdr_dm_metadata_present_flag = 0 */
    rpu_bw_put_bit(rbsp + 1u, cap_bits, &bp, 0u, &ovf);        /* use_prev_vdr_rpu_flag = 0 */
    /* rpu_data_mapping(): ETSI GS CCM 001 3-component identity linear polynomial [0, 1023] */
    rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, 0u, &ovf);         /* vdr_rpu_id = 0 */
    rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, 0u, &ovf);         /* mapping_color_space = 0 (YCbCr) */
    rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, 0u, &ovf);         /* mapping_chroma_format_idc = 0 (4:2:0) */
    /* Pass 1: all 3 components' pivot definitions before partitions */
    for (uint32_t c = 0u; c < 3u; c++) {
        rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, 0u, &ovf);          /* num_pivots_minus2[c] = 0 (2 pivots) */
        rpu_bw_put_bits(rbsp + 1u, cap_bits, &bp, 0u, 10u, &ovf);   /* pred_pivot_value[c][0] = 0 */
        rpu_bw_put_bits(rbsp + 1u, cap_bits, &bp, 1023u, 10u, &ovf);/* pred_pivot_value[c][1] = 1023 */
    }
    rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, 0u, &ovf);         /* num_x_partitions_minus1 = 0 */
    rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, 0u, &ovf);         /* num_y_partitions_minus1 = 0 */
    /* Pass 2: all 3 components' mapping curves (identity polynomial order 1, coef_log2_denom=23) */
    for (uint32_t c = 0u; c < 3u; c++) {
        rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, 0u, &ovf);         /* mapping_idc = 0 (polynomial) */
        rpu_bw_put_ue(rbsp + 1u, cap_bits, &bp, 0u, &ovf);         /* poly_order_minus1 = 0 (order 1) */
        rpu_bw_put_bit(rbsp + 1u, cap_bits, &bp, 0u, &ovf);        /* linear_interp_flag = 0 (only when poly_order_minus1==0) */
        rpu_bw_put_se(rbsp + 1u, cap_bits, &bp, 0, &ovf);          /* c0 int = 0 */
        rpu_bw_put_bits(rbsp + 1u, cap_bits, &bp, 0u, 23u, &ovf);  /* c0 frac = 0 */
        rpu_bw_put_se(rbsp + 1u, cap_bits, &bp, 1, &ovf);          /* c1 int = 1 (identity slope) */
        rpu_bw_put_bits(rbsp + 1u, cap_bits, &bp, 0u, 23u, &ovf);  /* c1 frac = 0 */
    }
    while ((bp & 7u) != 0u) rpu_bw_put_bit(rbsp + 1u, cap_bits, &bp, 0u, &ovf);
    if (ovf) return -EMSGSIZE;

    size_t pay_bytes = bp >> 3;
    uint32_t crc = dijun_vpu_rpu_crc32_mpeg2(rbsp + 1u, pay_bytes);
    size_t crc_off = 1u + pay_bytes;
    rbsp[crc_off + 0u] = (uint8_t)((crc >> 24) & 0xFFu);
    rbsp[crc_off + 1u] = (uint8_t)((crc >> 16) & 0xFFu);
    rbsp[crc_off + 2u] = (uint8_t)((crc >> 8) & 0xFFu);
    rbsp[crc_off + 3u] = (uint8_t)(crc & 0xFFu);
    rbsp[crc_off + 4u] = 0x80u;
    return dijun_vpu_rpu_encapsulate_nal62(rbsp, crc_off + 5u, profile, 1,
                                           out_nal, out_cap, out_len);
}

int dijun_vpu_rpu_inject_into_hevc_au(uint8_t *au_buf, size_t au_len, size_t au_cap,
                                      const uint8_t *rpu_nal62, size_t rpu_len,
                                      size_t *out_new_len)
{
    if (!au_buf || !rpu_nal62 || !out_new_len || au_len < 5u || rpu_len < 11u) {
        return -EINVAL;
    }
    if (!dijun_vpu_has_annexb_start(au_buf, au_len)) return -EPROTO;
    if (rpu_len > DIJUN_VPU_MAX_RPU_BYTES) return -EMSGSIZE;
    if (!(rpu_nal62[0] == 0x00u && rpu_nal62[1] == 0x00u &&
          rpu_nal62[2] == 0x00u && rpu_nal62[3] == 0x01u &&
          rpu_nal62[4] == 0x7Cu && rpu_nal62[5] == 0x01u)) {
        return -EPROTO;
    }
    size_t max_allowed = (au_cap < DIJUN_VPU_MAX_PKT_BYTES_V2) ? au_cap : DIJUN_VPU_MAX_PKT_BYTES_V2;
    if (au_len > max_allowed || rpu_len > max_allowed - au_len) {
        return -ENOSPC;
    }
    /* Append UNSPEC62 as suffix NAL so VPS/SPS/PPS stay at offset 0 for OHOS Mpeg4Muxer */
    memcpy(au_buf + au_len, rpu_nal62, rpu_len);
    *out_new_len = au_len + rpu_len;
    return 0;
}
