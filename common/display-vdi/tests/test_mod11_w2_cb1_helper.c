/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_mod11_w2_cb1_helper.c - Isolated C helper for MOD11-W2 CB1 RPU synthesis & routing verification.
 * Kept in a separate C TU so dijun_cb1_dyn_hdr.h and dijun_drm_uapi.h stay header-isolated.
 */
#include "dijun_cb1_dyn_hdr.h"

#include <string.h>

size_t mod11_w2_build_valid_rpu_nal62(int profile_code, uint8_t *out_buf, size_t out_cap)
{
    if (!out_buf || out_cap < 32u) return 0u;
    size_t msz = 0u;
    AVDYN_HDRMetadata *m = av_dyn_hdr_metadata_alloc(&msz);
    if (!m) return 0u;

    AVDYN_HDRRpuDataHeader *h = av_dyn_hdr_get_header(m);
    AVDYN_HDRDataMapping *mp = av_dyn_hdr_get_mapping(m);
    AVDYN_HDRColorMetadata *c = av_dyn_hdr_get_color(m);

    h->rpu_type = 2u;
    h->rpu_format = 18u;
    h->vdr_rpu_level = 0u;
    h->coef_data_type = 0u;
    h->coef_log2_denom = 23u;
    h->vdr_rpu_normalized_idc = 1u;
    h->bl_bit_depth = 10u;
    h->el_bit_depth = 10u;
    h->vdr_bit_depth = 12u;
    h->spatial_resampling_filter_flag = 0u;
    h->el_spatial_resampling_filter_flag = 0u;
    h->disable_residual_flag = 1u;

    if (profile_code == 5) {
        h->vdr_rpu_profile = 0u;
        h->bl_video_full_range_flag = 1u;
        c->signal_color_space = 2u; /* IPT-PQ-C2 */
        c->signal_full_range_flag = 1u;
    } else if (profile_code == 71) {
        h->vdr_rpu_profile = 1u;
        h->el_spatial_resampling_filter_flag = 1u;
        h->disable_residual_flag = 0u;
        mp->nlq_method_idc = AV_DYN_HDR_NLQ_LINEAR_DZ;
        mp->nlq_pivots[0] = 0u;
        mp->nlq_pivots[1] = 1023u;
        for (int ch = 0; ch < 3; ++ch) {
            mp->nlq[ch].nlq_offset = 512u;
            mp->nlq[ch].vdr_in_max = 1048576u;
            mp->nlq[ch].linear_deadzone_slope = 8192u;
            mp->nlq[ch].linear_deadzone_threshold = 2048u;
        }
    } else if (profile_code == 70) {
        h->vdr_rpu_profile = 1u;
        h->disable_residual_flag = 1u;
    } else if (profile_code == 84) {
        h->vdr_rpu_profile = 2u;
        h->ext_mapping_idc_0_4 = 4u;
        h->disable_residual_flag = 1u;
    } else {
        h->vdr_rpu_profile = 2u;
        h->ext_mapping_idc_0_4 = 1u;
        h->disable_residual_flag = 1u;
    }

    mp->num_x_partitions = 1u;
    mp->num_y_partitions = 1u;
    for (int ch = 0; ch < 3; ++ch) {
        mp->curves[ch].num_pivots = 2u;
        mp->curves[ch].pivots[0] = 0u;
        mp->curves[ch].pivots[1] = 1023u;
        mp->curves[ch].mapping_idc[0] = AV_DYN_HDR_MAPPING_POLYNOMIAL;
        mp->curves[ch].poly_order[0] = 1u;
        mp->curves[ch].poly_coef[0][0] = 0;
        mp->curves[ch].poly_coef[0][1] = (INT64_C(1) << 23);
    }
    c->dm_metadata_id = 0u;
    c->scene_refresh_flag = 0u;
    c->signal_eotf = 65535u;
    c->signal_bit_depth = 12u;
    c->signal_chroma_format = 0u;
    c->source_min_pq = 7u;
    c->source_max_pq = 3500u;
    c->source_diagonal = 42u;
    if (profile_code == 5) {
        for (int i = 0; i < 9; ++i) {
            c->ycc_to_rgb_matrix[i] = (AVRational){cb1_ipt_output_ycc[i], 8192};
            c->rgb_to_lms_matrix[i] = (AVRational){cb1_ipt_output_lms[i], 16384};
        }
        c->ycc_to_rgb_offset[0] = (AVRational){0, 1};
        c->ycc_to_rgb_offset[1] = (AVRational){1, 2};
        c->ycc_to_rgb_offset[2] = (AVRational){1, 2};
    } else {
        static const int16_t kYcc[9] = {9574, 0, 13802, 9574, -1540, -5348, 9574, 17610, 0};
        static const uint16_t kLms[9] = {7222, 8771, 390, 2654, 12430, 1300, 0, 422, 15962};
        for (int i = 0; i < 9; ++i) {
            c->ycc_to_rgb_matrix[i] = (AVRational){kYcc[i], 8192};
            c->rgb_to_lms_matrix[i] = (AVRational){kLms[i], 16384};
        }
        c->ycc_to_rgb_offset[0] = (AVRational){1, 16};
        c->ycc_to_rgb_offset[1] = (AVRational){1, 2};
        c->ycc_to_rgb_offset[2] = (AVRational){1, 2};
        c->signal_full_range_flag = 1u;
    }

    size_t n = dijun_cb1_synthesize_rpu_nal62(m, msz, out_buf, out_cap);
    av_free(m);
    return n;
}

int mod11_w2_verify_cb1_routes(const uint8_t *p5, size_t p5_len,
                               const uint8_t *p7f, size_t p7f_len,
                               const uint8_t *p7m, size_t p7m_len,
                               const uint8_t *p81, size_t p81_len,
                               const uint8_t *p84, size_t p84_len)
{
    dijun_dyn_hdr_profile_t prof = DIJUN_DYN_HDR_PROFILE_UNKNOWN;
    if (dijun_cb1_classify_rpu_nal62(p5, p5_len, false, &prof) != DIJUN_DYN_HDR_ROUTE_CB1_GPU_RESHAPE ||
        prof != DIJUN_DYN_HDR_PROFILE_5) return 1;
    if (dijun_cb1_classify_rpu_nal62(p7f, p7f_len, true, &prof) != DIJUN_DYN_HDR_ROUTE_CB1_GPU_RESHAPE ||
        prof != DIJUN_DYN_HDR_PROFILE_7_FEL) return 2;
    if (dijun_cb1_classify_rpu_nal62(p7m, p7m_len, false, &prof) != DIJUN_DYN_HDR_ROUTE_DMTA_DIRECT ||
        prof != DIJUN_DYN_HDR_PROFILE_7_MEL) return 3;
    if (dijun_cb1_classify_rpu_nal62(p81, p81_len, false, &prof) != DIJUN_DYN_HDR_ROUTE_DMTA_DIRECT ||
        prof != DIJUN_DYN_HDR_PROFILE_8_1) return 4;
    if (dijun_cb1_classify_rpu_nal62(p84, p84_len, false, &prof) != DIJUN_DYN_HDR_ROUTE_DMTA_DIRECT ||
        prof != DIJUN_DYN_HDR_PROFILE_8_4) return 5;

    dijun_cb1_pipeline_ctx_t *pipe = dijun_cb1_pipeline_create(3200.0, false);
    if (!pipe) return 6;

    char shader[16384];
    if (dijun_cb1_pipeline_ingest_rpu(pipe, p5, p5_len, false, &prof) != DIJUN_DYN_HDR_ROUTE_CB1_GPU_RESHAPE ||
        prof != DIJUN_DYN_HDR_PROFILE_5) {
        dijun_cb1_pipeline_destroy(pipe);
        return 7;
    }
    size_t slen = dijun_cb1_pipeline_get_shader(pipe, shader, sizeof(shader));
    if (slen < 100u || strstr(shader, "#version 310 es") == NULL) {
        dijun_cb1_pipeline_destroy(pipe);
        return 8;
    }

    if (dijun_cb1_pipeline_ingest_rpu(pipe, p7f, p7f_len, true, &prof) != DIJUN_DYN_HDR_ROUTE_CB1_GPU_RESHAPE ||
        prof != DIJUN_DYN_HDR_PROFILE_7_FEL) {
        dijun_cb1_pipeline_destroy(pipe);
        return 9;
    }
    slen = dijun_cb1_pipeline_get_shader(pipe, shader, sizeof(shader));
    if (slen < 100u || strstr(shader, "#version 310 es") == NULL) {
        dijun_cb1_pipeline_destroy(pipe);
        return 10;
    }

    dijun_cb1_pipeline_destroy(pipe);
    return 0;
}
