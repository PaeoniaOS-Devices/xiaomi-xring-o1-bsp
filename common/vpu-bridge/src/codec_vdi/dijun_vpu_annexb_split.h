/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_annexb_split.h - Bounded Annex-B Parameter-Set / VCL Splitter
 *
 * Separates H.264 (SPS/PPS/SPS_EXT) and H.265 (VPS/SPS/PPS) codec config
 * NALUs from VCL/non-CSD NALUs so OpenMAX IL 1.1.2 encoder ports emit a
 * standalone zero-PTS `OMX_BUFFERFLAG_CODECCONFIG` packet before the pure
 * `OMX_BUFFERFLAG_SYNCFRAME` IDR access unit required by OHOS `.130`
 * `Mpeg4Muxer` / `BoxParser::HvccBoxGenerate`.
 * ============================================================================ */

#ifndef DIJUN_VPU_ANNEXB_SPLIT_H
#define DIJUN_VPU_ANNEXB_SPLIT_H

#include "dijun_vpu_codec_vdi.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifndef DIJUN_VPU_MAX_PKT_BYTES_V2
#define DIJUN_VPU_MAX_PKT_BYTES_V2 2883584u
#endif

#ifndef DIJUN_VPU_MAX_CSD_BYTES
#define DIJUN_VPU_MAX_CSD_BYTES 65536u
#endif

struct dijun_enc_annexb_split_info {
    size_t csd_len;
    size_t vcl_len;
    size_t nal_count;
    int    has_csd;
    int    has_sps;
    int    has_pps;
    int    has_vcl;
    int    has_idr;
};

static inline int dijun_vpu_annexb_match_sc(const uint8_t *p, size_t rem, size_t *sc_len)
{
    if (rem >= 3u && p[0] == 0x00u && p[1] == 0x00u && p[2] == 0x01u) {
        *sc_len = 3u;
        return 1;
    }
    if (rem >= 4u && p[0] == 0x00u && p[1] == 0x00u && p[2] == 0x00u && p[3] == 0x01u) {
        *sc_len = 4u;
        return 1;
    }
    return 0;
}

static inline int dijun_vpu_split_enc_annexb_codeccfg(
    uint32_t codec_type,
    const uint8_t *src, size_t src_len,
    uint8_t *csd_out, size_t csd_cap,
    uint8_t *vcl_out, size_t vcl_cap,
    struct dijun_enc_annexb_split_info *info)
{
    if (!info) return -EINVAL;
    memset(info, 0, sizeof(*info));
    if (!src || src_len == 0u) return -EINVAL;
    if (src_len > (size_t)DIJUN_VPU_MAX_PKT_BYTES_V2) return -EFBIG;

    size_t first_sc = src_len;
    size_t first_sc_len = 0u;
    for (size_t k = 0u; k + 2u < src_len; k++) {
        if (dijun_vpu_annexb_match_sc(src + k, src_len - k, &first_sc_len)) {
            first_sc = k;
            break;
        }
        if (src[k] != 0x00u) return -EINVAL;
    }
    if (first_sc >= src_len || first_sc_len == 0u) return -EINVAL;

    size_t csd_pos = 0u;
    size_t vcl_pos = 0u;
    size_t nal_start = 0u;
    size_t sc_pos = first_sc;
    size_t sc_len = first_sc_len;

    while (sc_pos < src_len) {
        size_t hdr_pos = sc_pos + sc_len;
        if (hdr_pos >= src_len) return -EINVAL;

        size_t next_sc = src_len;
        size_t next_sc_len = 0u;
        for (size_t scan = hdr_pos + 1u; scan + 2u < src_len; scan++) {
            if (dijun_vpu_annexb_match_sc(src + scan, src_len - scan, &next_sc_len)) {
                next_sc = scan;
                break;
            }
        }

        size_t nal_end = next_sc;
        size_t nal_bytes = nal_end - nal_start;
        size_t hdr_rem = nal_end - hdr_pos;
        if ((src[hdr_pos] & 0x80u) != 0u) return -EINVAL;

        int is_csd = 0;
        if (codec_type == DIJUN_VPU_CODEC_HEVC) {
            if (hdr_rem < 2u) return -EINVAL;
            uint8_t nt = (uint8_t)((src[hdr_pos] >> 1) & 0x3fu);
            if (nt == 32u || nt == 33u || nt == 34u) {
                is_csd = 1;
                if (nt == 33u) info->has_sps = 1;
                if (nt == 34u) info->has_pps = 1;
            } else if (nt <= 31u) {
                info->has_vcl = 1;
                if (nt >= 16u && nt <= 21u) info->has_idr = 1;
            }
        } else if (codec_type == DIJUN_VPU_CODEC_AVC) {
            uint8_t nt = (uint8_t)(src[hdr_pos] & 0x1fu);
            if (nt == 7u || nt == 8u || nt == 13u) {
                is_csd = 1;
                if (nt == 7u) info->has_sps = 1;
                if (nt == 8u) info->has_pps = 1;
            } else if (nt >= 1u && nt <= 5u) {
                info->has_vcl = 1;
                if (nt == 5u) info->has_idr = 1;
            }
        }

        if (is_csd) {
            if (nal_bytes > (size_t)DIJUN_VPU_MAX_CSD_BYTES ||
                csd_pos > (size_t)DIJUN_VPU_MAX_CSD_BYTES - nal_bytes) {
                return -EFBIG;
            }
            info->has_csd = 1;
            if (csd_out) {
                if (csd_pos > csd_cap || nal_bytes > csd_cap - csd_pos) return -ENOSPC;
                memcpy(csd_out + csd_pos, src + nal_start, nal_bytes);
            }
            csd_pos += nal_bytes;
        } else {
            if (vcl_out) {
                if (vcl_pos > vcl_cap || nal_bytes > vcl_cap - vcl_pos) return -ENOSPC;
                memcpy(vcl_out + vcl_pos, src + nal_start, nal_bytes);
            }
            vcl_pos += nal_bytes;
        }

        info->nal_count++;
        nal_start = next_sc;
        sc_pos = next_sc;
        sc_len = next_sc_len;
    }

    info->csd_len = csd_pos;
    info->vcl_len = vcl_pos;
    return 0;
}

#endif /* DIJUN_VPU_ANNEXB_SPLIT_H */
