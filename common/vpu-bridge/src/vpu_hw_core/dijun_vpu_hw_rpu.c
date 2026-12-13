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
