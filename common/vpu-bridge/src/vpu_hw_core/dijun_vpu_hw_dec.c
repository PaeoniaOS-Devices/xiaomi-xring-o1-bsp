/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_hw_dec.c - XRING O1 VC8000D 8K/4K60/P010/AV1/AFBC Hardware Decoder
 *                      with External OH_NativeBuffer DMA-BUF Zero-Copy Pool
 *
 * Task: W44-VPU-V2-IMPL (offline build)
 *
 * Key V2 invariants (SPEC §3, §5, §6):
 *   1. ZERO Sidecar CPU mmap/memcpy when `ext_pool_mode == 1`: external DMA-BUF
 *      IOVA (`MEMMAP_IOVA flag=2`, `virtual_address = NULL`) is registered directly
 *      into VC8000D `InputQueue` (`SwCheckBufferValid @ 0x5ed70`).
 *   2. 4-step `RESOLUTION_CHANGED` drain order:
 *        Step 1: Drain remaining old-gen `PIC_RDY` frames & mark old gen retiring
 *                (ZERO `MEMUNMAP_IOVA` / `close` in Step 1!).
 *        Step 2: Client renders/releases old frames & calls `OP_UNREG_OUT_POOL`.
 *        Step 3: `dijun_vpu_hw_dec_reset_iq_for_reconfig` runs `VCDecSetInfo` +
 *                `VCDecGetBufferInfo` to synchronously reset `InputQueue`.
 *        Step 4: `dijun_vpu_hw_unreg_out_pool` unmaps IOVAs & closes dup'd fds.
 *   3. Dynamic capabilities: H.264(1/6), HEVC(12/5), VP9(11/4), AV1(17/9),
 *      8K (8192x4320) + internal DPB RFC (`+0x18`), 10-bit MSB P010 (`+0xf8`),
 *      PP0 `HW_AFBC` (`+0x1a0`, `TILED16x16`), and lock-free `NAL_UNSPEC62` RPU
 *      display-order reorder via `rpu_ring[64]`.
 *   4. Strict Anti-Gray Contract: ZERO SW decode `memset(128)` fallback on decode!
 * ============================================================================ */

#define _GNU_SOURCE

#include "dijun_vpu_hw_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>

static int map_codec_to_vcdec(uint32_t codec_type, uint32_t *out_client, uint32_t *out_vc_codec)
{
    switch (codec_type) {
    case DIJUN_VPU_CODEC_AVC:
        *out_client = DIJUN_DWL_CLIENT_TYPE_H264_DEC;
        *out_vc_codec = DIJUN_VCDEC_CODEC_H264;
        return 0;
    case DIJUN_VPU_CODEC_HEVC:
        *out_client = DIJUN_DWL_CLIENT_TYPE_HEVC_DEC;
        *out_vc_codec = DIJUN_VCDEC_CODEC_HEVC;
        return 0;
    case DIJUN_VPU_CODEC_VP9:
        *out_client = DIJUN_DWL_CLIENT_TYPE_VP9_DEC;
        *out_vc_codec = DIJUN_VCDEC_CODEC_VP9;
        return 0;
    case DIJUN_VPU_CODEC_AV1:
        *out_client = DIJUN_DWL_CLIENT_TYPE_AV1_DEC;
        *out_vc_codec = DIJUN_VCDEC_CODEC_AV1;
        return 0;
    default:
        return -ENODEV;
    }
}

static void fill_dwl_param_v2(uint8_t dwl_param[32], uint32_t client_type)
{
    static const char k_vdec_dev_name[] = "/dev/xring_vdec";
    const char *dev_ptr = k_vdec_dev_name;
    memset(dwl_param, 0, 32u);
    memcpy(dwl_param + 0x00u, &client_type, 4u);
    memcpy(dwl_param + 0x08u, &dev_ptr, sizeof(dev_ptr));
}

struct dijun_ppu0_crop_cfg {
    int      enabled;
    uint32_t x;
    uint32_t y;
    uint32_t w;
    uint32_t h;
};

/* MOD04-R4: Compute VC9000D PPU0 hardware compact crop for linear H.264/HEVC
 * streams whose coded seq_w/seq_h carry alignment padding (e.g. 1920x1088->1080,
 * 1280x544->536, 1440x816->810, 1920x808->804 P010). Enforces all CheckPpUnitConfig
 * (@ 0x65064..0x66068) constraints: AVC/HEVC only, non-AFBC, non-interlaced, even
 * x/y/w/h (crop_unit<=1 & YUV420 2px), w/h>=48, x+w<=sw, y+h<=sh.
 * VP9/AV1 already pack compact visible height natively and stay untouched! */
static void compute_ppu0_compact_crop(const struct dijun_vpu_hw_session *sess,
                                      int want_afbc,
                                      struct dijun_ppu0_crop_cfg *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!sess || want_afbc || !sess->hw_dec_hdrs_ready || sess->hw_dec_interlaced) {
        return;
    }
    if (sess->codec_type != DIJUN_VPU_CODEC_AVC &&
        sess->codec_type != DIJUN_VPU_CODEC_HEVC) {
        return;
    }
    uint32_t sw = sess->hw_dec_seq_w;
    uint32_t sh = sess->hw_dec_seq_h;
    if (sw < 48u || sh < 48u || sw > 8192u || sh > 8192u) {
        return;
    }

    uint32_t cx = 0u, cy = 0u, cw = 0u, ch = 0u;
    int has_seq_crop = (sess->hw_dec_crop_w >= 48u && sess->hw_dec_crop_h >= 48u &&
                        sess->hw_dec_crop_x < sw && sess->hw_dec_crop_y < sh &&
                        sess->hw_dec_crop_x + sess->hw_dec_crop_w <= sw &&
                        sess->hw_dec_crop_y + sess->hw_dec_crop_h <= sh &&
                        (sess->hw_dec_crop_w < sw || sess->hw_dec_crop_h < sh ||
                         sess->hw_dec_crop_x > 0u || sess->hw_dec_crop_y > 0u)) ? 1 : 0;
    if (has_seq_crop) {
        cx = sess->hw_dec_crop_x;
        cy = sess->hw_dec_crop_y;
        cw = sess->hw_dec_crop_w;
        ch = sess->hw_dec_crop_h;
    } else if (sess->hw_dec_vis_w >= 48u && sess->hw_dec_vis_h >= 48u &&
               sess->hw_dec_vis_w <= sw && sess->hw_dec_vis_h <= sh &&
               (sess->hw_dec_vis_w < sw || sess->hw_dec_vis_h < sh)) {
        cx = 0u;
        cy = 0u;
        cw = sess->hw_dec_vis_w;
        ch = sess->hw_dec_vis_h;
    } else {
        return;
    }

    if (((cx | cy | cw | ch) & 1u) != 0u) {
        return;
    }
    if (cw < 48u || ch < 48u || cx + cw > sw || cy + ch > sh) {
        return;
    }
    out->enabled = 1;
    out->x = cx;
    out->y = cy;
    out->w = cw;
    out->h = ch;
}

static uint32_t expected_dec_out_slice_h(const struct dijun_vpu_hw_session *sess)
{
    if (!sess) return 0u;
    if (sess->hw_dec_res_chg_crop_stale) {
        int next_afbc = (sess->ext_afbc_active &&
                         (sess->hw_dec_seq_w & 7u) == 0u &&
                         (sess->hw_dec_seq_h & 7u) == 0u &&
                         sess->hw_dec_seq_w <= 8192u &&
                         sess->hw_dec_seq_h <= 8192u) ? 1 : 0;
        struct dijun_ppu0_crop_cfg next_crop;
        compute_ppu0_compact_crop(sess, next_afbc, &next_crop);
        if (!next_afbc && next_crop.enabled && next_crop.h >= 16u) {
            return next_crop.h;
        }
        return sess->hw_dec_seq_h;
    }
    if (sess->hw_dec_ppu_crop_active && !sess->ext_afbc_active &&
        sess->hw_dec_ppu_crop_h >= 16u) {
        return sess->hw_dec_ppu_crop_h;
    }
    return sess->hw_dec_seq_h;
}

static uint32_t expected_dec_out_stride_b(const struct dijun_vpu_hw_session *sess,
                                          uint32_t fallback_w, uint32_t out_fmt)
{
    uint32_t eff_w = fallback_w;
    if (sess) {
        uint32_t seq_w = (sess->hw_dec_seq_w >= 16u) ? sess->hw_dec_seq_w : fallback_w;
        if (sess->hw_dec_res_chg_crop_stale) {
            int next_afbc = (sess->ext_afbc_active &&
                             (sess->hw_dec_seq_w & 7u) == 0u &&
                             (sess->hw_dec_seq_h & 7u) == 0u &&
                             sess->hw_dec_seq_w <= 8192u &&
                             sess->hw_dec_seq_h <= 8192u) ? 1 : 0;
            struct dijun_ppu0_crop_cfg next_crop;
            compute_ppu0_compact_crop(sess, next_afbc, &next_crop);
            eff_w = (!next_afbc && next_crop.enabled && next_crop.w >= 16u) ? next_crop.w : seq_w;
        } else if (sess->hw_dec_ppu_crop_active && !sess->ext_afbc_active &&
                   sess->hw_dec_ppu_crop_w >= 16u) {
            eff_w = sess->hw_dec_ppu_crop_w;
        } else {
            eff_w = seq_w;
        }
    }
    if (eff_w < 16u) eff_w = fallback_w;
    return dijun_vpu_aligned_stride_bytes(eff_w, out_fmt);
}

static void record_ppu0_crop_state(struct dijun_vpu_hw_session *sess,
                                   const struct dijun_ppu0_crop_cfg *crop,
                                   int afbc)
{
    if (!sess) return;
    sess->hw_dec_res_chg_crop_stale = 0u;
    if (!afbc && crop && crop->enabled) {
        sess->hw_dec_ppu_crop_active = 1u;
        sess->hw_dec_ppu_crop_x = crop->x;
        sess->hw_dec_ppu_crop_y = crop->y;
        sess->hw_dec_ppu_crop_w = crop->w;
        sess->hw_dec_ppu_crop_h = crop->h;
    } else {
        sess->hw_dec_ppu_crop_active = 0u;
        sess->hw_dec_ppu_crop_x = 0u;
        sess->hw_dec_ppu_crop_y = 0u;
        sess->hw_dec_ppu_crop_w = 0u;
        sess->hw_dec_ppu_crop_h = 0u;
    }
}

static void compute_dec_linear_strides(const struct dijun_vpu_hw_session *sess,
                                       uint32_t cfg_w, uint32_t cfg_fmt,
                                       uint32_t *out_sb, uint32_t *out_csb)
{
    uint32_t even_cfg_w = (cfg_w + 1u) & ~1u;
    uint32_t cfg_min_rb = even_cfg_w * (dijun_vpu_fmt_is_p010(cfg_fmt) ? 2u : 1u);
    uint32_t sb = (sess && sess->ext_pool_mode &&
                   sess->ext_stride_bytes >= cfg_min_rb &&
                   (sess->ext_stride_bytes % 64u) == 0u)
                      ? sess->ext_stride_bytes
                      : ((sess && sess->ext_pool_mode && sess->ext_stride_bytes == 0u)
                             ? dijun_vpu_hw_min_stride_bytes(cfg_w, cfg_fmt)
                             : dijun_vpu_aligned_stride_bytes(cfg_w, cfg_fmt));
    uint32_t csb = (sess && sess->ext_pool_mode &&
                    sess->ext_chroma_stride >= sb &&
                    (sess->ext_chroma_stride % 64u) == 0u)
                       ? sess->ext_chroma_stride
                       : sb;
    if (out_sb) *out_sb = sb;
    if (out_csb) *out_csb = csb;
}

static void apply_ppu0_config_v2(uint8_t *dec_cfg, uint32_t dst_fmt,
                                 uint32_t bit_depth,
                                 uint32_t y_stride_bytes,
                                 uint32_t uv_stride_bytes,
                                 int want_afbc,
                                 const struct dijun_ppu0_crop_cfg *crop)
{
    uint8_t *set_cfg = dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET;
    uint32_t u_zero = 0u;
    uint32_t u_one = 1u;
    uint32_t u_two = 2u;
    uint32_t align_64b = DIJUN_DEC_ALIGN_64B;
    uint32_t tiled_e = want_afbc ? 1u : 0u;
    uint32_t tiled_mode = want_afbc ? DIJUN_PP_TILED_16X16 : DIJUN_PP_TILED_LINEAR;
    uint32_t eff_y_stride = want_afbc ? 0u : y_stride_bytes;
    uint32_t eff_c_stride = want_afbc ? 0u : uv_stride_bytes;
    uint32_t stride_user = (eff_y_stride != 0u || eff_c_stride != 0u) ? 1u : 0u;
    int crop_on = (!want_afbc && crop && crop->enabled && crop->w >= 48u && crop->h >= 48u) ? 1 : 0;
    uint32_t crop_en = crop_on ? 1u : 0u;
    uint32_t crop_user = crop_on ? 1u : 0u;
    uint32_t crop_x = crop_on ? crop->x : 0u;
    uint32_t crop_y = crop_on ? crop->y : 0u;
    uint32_t crop_w = crop_on ? crop->w : 0u;
    uint32_t crop_h = crop_on ? crop->h : 0u;
    uint32_t cr_first = (dst_fmt == DIJUN_VPU_FMT_NV21 || dst_fmt == DIJUN_VPU_FMT_P010_VU) ? 1u : 0u;
    uint32_t out_p010 = dijun_vpu_fmt_is_p010(dst_fmt) ? 1u : 0u;
    uint32_t cut_8bits = (!out_p010 && bit_depth == 10u) ? 1u : 0u;
    uint32_t pp_comp = want_afbc ? 1u : 0u;
    uint8_t  fmt_tag = 0xffu;

    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_EN, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_TILED_E, &tiled_e, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CR1ST, &cr_first, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_PLANAR, &u_zero, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_ALIGN, &align_64b, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, &eff_y_stride, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, &eff_c_stride, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_STRIDE_USER, &stride_user, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CROP_EN, &crop_en, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CROP_USER, &crop_user, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CROP_X, &crop_x, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CROP_Y, &crop_y, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CROP_W, &crop_w, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CROP_H, &crop_h, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_OUT_P010, &out_p010, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CUT_8BITS, &cut_8bits, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_VRANGE, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_FILTER, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_FXPARM, &u_two, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_FYPARM, &u_two, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_TILED_MODE, &tiled_mode, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_COMP, &pp_comp, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_CHROMA, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_PPU0_ALPHA, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_ALIGN, &align_64b, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_EN_FLAG, &u_zero, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_DIS_SLICE, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_FMT_TAG, &fmt_tag, 1u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_CHROMA_FMT, &u_one, 4u);
    memcpy(set_cfg + DIJUN_VCDEC_SET_OFF_SEP_PP, &u_one, 4u);
}

static void fill_vcdec_init_and_pp_cfg(uint8_t *dec_cfg, const struct dijun_vpu_hw_ops *hw,
                                       void *dwl, uint32_t client_type, uint32_t vc_codec,
                                       int enable_rfc_dpb, uint32_t dst_fmt, uint32_t bit_depth,
                                       uint32_t y_stride_b, uint32_t uv_stride_b, int want_afbc)
{
    memset(dec_cfg, 0, DIJUN_VCDEC_CFG_ALLOC_BYTES);
    uint32_t u_zero = 0u;
    uint32_t u_one = 1u;
    uint32_t ec_mode = 3u;
    uint32_t ec_ratio = 10u;
    uint32_t rfc = enable_rfc_dpb ? 1u : 0u;
    uint32_t init_flags = 0x20000u;

    memcpy(dec_cfg + 0x00u, &dwl, sizeof(dwl));
    memcpy(dec_cfg + 0x08u, &vc_codec, 4u);
    memcpy(dec_cfg + 0x0cu, &u_zero, 4u);
    memcpy(dec_cfg + 0x10u, &ec_mode, 4u);
    memcpy(dec_cfg + 0x14u, &ec_ratio, 4u);
    memcpy(dec_cfg + DIJUN_VCDEC_INIT_OFF_COMPRESSOR, &rfc, 4u);
    memcpy(dec_cfg + 0x1cu, &u_zero, 4u);
    memcpy(dec_cfg + 0x24u, &u_zero, 4u);
    memcpy(dec_cfg + 0x28u, &u_zero, 4u);
    memcpy(dec_cfg + 0xbcu, &u_one, 4u);
    memcpy(dec_cfg + 0xc4u, &init_flags, 4u);
    if (hw && hw->dwl_get_hw_features) {
        const void *hw_feat = NULL;
        (void)hw->dwl_get_hw_features(dwl, client_type, &hw_feat);
        memcpy(dec_cfg + 0x1020u, &hw_feat, sizeof(hw_feat));
    }

    apply_ppu0_config_v2(dec_cfg, dst_fmt, bit_depth, y_stride_b, uv_stride_b, want_afbc, NULL);
}

static uint64_t dec_smoke_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void dec_smoke_emit_ex(dijun_vpu_log_fn log_fn, const char *step, int32_t ret,
                              const void *dwl, const void *dec_inst,
                              const char *detail)
{
    if (!log_fn || !step) return;
    char line[300];
    if (detail && detail[0] != '\0') {
        snprintf(line, sizeof(line),
                 "dec_smoke: step=%s ret=%d dwl=%p dec_inst=%p %s",
                 step, (int)ret, dwl, dec_inst, detail);
    } else {
        snprintf(line, sizeof(line),
                 "dec_smoke: step=%s ret=%d dwl=%p dec_inst=%p",
                 step, (int)ret, dwl, dec_inst);
    }
    log_fn(line);
}

static int dec_smoke_probe_cmdbuf(const struct dijun_vpu_hw_ops *hw, void *dwl,
                                  void *dec_inst, dijun_vpu_log_fn log_fn)
{
    if (!hw->dwl_reserve_cmdbuf || !hw->dwl_release_cmdbuf) {
        if (hw->dwl_cmdbuf_required) {
            dec_smoke_emit_ex(log_fn, "missing_cmdbuf_syms", -ENOENT, dwl, dec_inst, NULL);
            return 0;
        }
        return 1;
    }

    /* Matches OS4 libvpudec.so DWLReserveCmdBuf client_info layout (0x57b10..0x57bb4):
     *   +0x00 u32 core_mask_flags (1 = core 0)
     *   +0x04 u32 width, +0x08 u32 height
     *   +0x10 u64 owner
     *   +0x18..+0x2f vdec_clk_info (+0x20 width, +0x24 height, +0x28 fps)
     *   +0x30 u8 priority
     * Reserving two concurrent slots verifies both non-aliased cmdbuf_id return (catches
     * 40B vs 56B exchange_parameter ABI drift where +0x14 stays 0) and clean release of
     * unlinked slots (catches legacy release_cmdbuf core_id=0xFFFF -EINVAL), without
     * submitting an unpopulated cmdbuf to VC8000D hardware. */
    uint8_t cinfo[64];
    memset(cinfo, 0, sizeof(cinfo));
    uint32_t core_mask = 1u;
    uint32_t sm_w = 320u;
    uint32_t sm_h = 240u;
    uint32_t sm_fps = 30u;
    uint64_t owner = (uint64_t)(uintptr_t)dec_inst;
    memcpy(cinfo + 0x00u, &core_mask, 4u);
    memcpy(cinfo + 0x04u, &sm_w, 4u);
    memcpy(cinfo + 0x08u, &sm_h, 4u);
    memcpy(cinfo + 0x10u, &owner, 8u);
    memcpy(cinfo + 0x20u, &sm_w, 4u);
    memcpy(cinfo + 0x24u, &sm_h, 4u);
    memcpy(cinfo + 0x28u, &sm_fps, 4u);

    uint64_t t0 = dec_smoke_mono_ms();
    uint32_t id1 = 0xFFFFFFFFu;
    int32_t r1 = hw->dwl_reserve_cmdbuf(dwl, cinfo, &id1);
    if (r1 != 0 || id1 > 0xFFu) {
        uint64_t dt = dec_smoke_mono_ms();
        char det[96];
        snprintf(det, sizeof(det), "id1=%u elapsed_ms=%llu", id1,
                 (unsigned long long)(dt >= t0 ? (dt - t0) : 0ULL));
        dec_smoke_emit_ex(log_fn, "dwl_reserve_cmdbuf_1", r1 != 0 ? r1 : -EPROTO, dwl, dec_inst, det);
        return 0;
    }

    uint32_t id2 = 0xFFFFFFFFu;
    int32_t r2 = hw->dwl_reserve_cmdbuf(dwl, cinfo, &id2);
    if (r2 != 0 || id2 > 0xFFu || id2 == id1) {
        if (r2 == 0 && id2 <= 0xFFu && id2 != id1) {
            (void)hw->dwl_release_cmdbuf(dwl, id2);
        }
        int32_t rel1 = hw->dwl_release_cmdbuf(dwl, id1);
        uint64_t dt = dec_smoke_mono_ms();
        char det[128];
        snprintf(det, sizeof(det), "id1=%u id2=%u rel1=%d elapsed_ms=%llu",
                 id1, id2, (int)rel1, (unsigned long long)(dt >= t0 ? (dt - t0) : 0ULL));
        const char *st = (r2 == 0 && id2 == id1) ? "dwl_reserve_cmdbuf_abi_dup" : "dwl_reserve_cmdbuf_2";
        dec_smoke_emit_ex(log_fn, st, r2 != 0 ? r2 : -EPROTO, dwl, dec_inst, det);
        return 0;
    }

    int32_t rel2 = hw->dwl_release_cmdbuf(dwl, id2);
    int32_t rel1 = hw->dwl_release_cmdbuf(dwl, id1);
    uint64_t dt = dec_smoke_mono_ms();
    char det[128];
    snprintf(det, sizeof(det), "id1=%u id2=%u rel1=%d rel2=%d elapsed_ms=%llu",
             id1, id2, (int)rel1, (int)rel2, (unsigned long long)(dt >= t0 ? (dt - t0) : 0ULL));
    if (rel1 != 0 || rel2 != 0) {
        dec_smoke_emit_ex(log_fn, "dwl_release_cmdbuf", rel1 != 0 ? rel1 : rel2, dwl, dec_inst, det);
        return 0;
    }
    dec_smoke_emit_ex(log_fn, "dwl_cmdbuf_ok", 0, dwl, dec_inst, det);
    return 1;
}

static void dec_smoke_emit(dijun_vpu_log_fn log_fn, const char *step, int32_t ret,
                           const void *dwl, const void *dec_inst)
{
    dec_smoke_emit_ex(log_fn, step, ret, dwl, dec_inst, NULL);
}

int dijun_vpu_hw_dec_smoke_once_diag(const struct dijun_vpu_hw_ops *hw, dijun_vpu_log_fn log_fn)
{
    if (!hw || !hw->dwl_init || !hw->dwl_release ||
        !hw->vcdec_init || !hw->vcdec_release ||
        !hw->vcdec_decode || !hw->vcdec_next_picture) {
        dec_smoke_emit(log_fn, "missing_syms", -ENOENT, NULL, NULL);
        return 0;
    }
    uint64_t t0 = dec_smoke_mono_ms();
    uint8_t dwl_param[32];
    fill_dwl_param_v2(dwl_param, DIJUN_DWL_CLIENT_TYPE_H264_DEC);
    void *dwl = hw->dwl_init(dwl_param);
    if (!dwl) {
        dec_smoke_emit(log_fn, "dwl_init", -EIO, NULL, NULL);
        return 0;
    }

    int ok = 0;
    uint8_t *dec_cfg = (uint8_t *)calloc(1u, DIJUN_VCDEC_CFG_ALLOC_BYTES);
    if (!dec_cfg) {
        dec_smoke_emit(log_fn, "alloc_cfg", -ENOMEM, dwl, NULL);
    } else {
        fill_vcdec_init_and_pp_cfg(dec_cfg, hw, dwl, DIJUN_DWL_CLIENT_TYPE_H264_DEC,
                                   DIJUN_VCDEC_CODEC_H264, 0, DIJUN_VPU_FMT_NV12,
                                   8u, 320u, 320u, 0);
        void *dec_inst = NULL;
        int32_t iret = hw->vcdec_init(&dec_inst, dec_cfg);
        if (iret == 0 && dec_inst != NULL) {
            if (dec_smoke_probe_cmdbuf(hw, dwl, dec_inst, log_fn)) {
                uint64_t dt = dec_smoke_mono_ms();
                char det[64];
                snprintf(det, sizeof(det), "elapsed_ms=%llu",
                         (unsigned long long)(dt >= t0 ? (dt - t0) : 0ULL));
                ok = 1;
                dec_smoke_emit_ex(log_fn, "ok", iret, dwl, dec_inst, det);
            }
            hw->vcdec_release(dec_inst);
        } else {
            dec_smoke_emit(log_fn, "vcdec_init", iret, dwl, dec_inst);
        }
        free(dec_cfg);
    }
    (void)hw->dwl_release(dwl);
    return ok;
}

int dijun_vpu_hw_dec_smoke_once(const struct dijun_vpu_hw_ops *hw)
{
    return dijun_vpu_hw_dec_smoke_once_diag(hw, NULL);
}

static void free_internal_dpb_pool(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess)
{
    if (!ctx || !sess) return;
    if (sess->hw_dwl_inst && ctx->hw_ops.dwl_free_linear) {
        for (uint32_t i = 0u; i < DIJUN_VPU_HW_MAX_DPB_BUFS; i++) {
            if (sess->hw_dec_dpb[i].virtual_address) {
                ctx->hw_ops.dwl_free_linear(sess->hw_dwl_inst, &sess->hw_dec_dpb[i]);
            }
            memset(&sess->hw_dec_dpb[i], 0, sizeof(sess->hw_dec_dpb[i]));
        }
    }
    sess->hw_dec_dpb_cnt = 0u;
    sess->hw_dec_dpb_buf_sz = 0u;
}

static int try_init_oss_dec_session(struct dijun_vpu_hw_ctx *ctx,
                                    struct dijun_vpu_hw_session *sess,
                                    int *out_attempted)
{
    *out_attempted = 0;
    if (!ctx || !sess || !ctx->oss_ctx) return -ENOSYS;
    struct dijun_vpu_engine_config ecfg;
    if (dijun_vpu_oss_ctx_get_config(ctx->oss_ctx, &ecfg) != 0) return -EINVAL;
    if (dijun_vpu_oss_select_dec_route(&ecfg, sess->codec_type) != DIJUN_VPU_ROUTE_OSS) {
        return 0;
    }

    *out_attempted = 1;
    if (sess->ext_pool_mode != 0) {
        /* External zero-copy output pool handoff is not yet implemented on OSS path.
         * Decide cleanly at init time so fallback_stock=1 transparently uses stock
         * VC8000D instead of failing on the first frame, and fallback_stock=0 fails closed. */
        if (ecfg.fallback_stock != 0u) {
            dijun_vpu_oss_ctx_record_fallback(ctx->oss_ctx, "dec_ext_pool_fallback_stock");
            return 1;
        }
        dijun_vpu_oss_ctx_record_reject(ctx->oss_ctx, "dec_ext_pool_unsupported");
        return -ENOTSUP;
    }

    struct dijun_vpu_oss_dec_cfg ocfg;
    memset(&ocfg, 0, sizeof(ocfg));
    ocfg.codec_type = sess->codec_type;
    ocfg.width = sess->width;
    ocfg.height = sess->height;
    ocfg.out_fmt = (sess->bit_depth == 10u) ? DIJUN_VPU_OSS_FMT_P010 : DIJUN_VPU_OSS_FMT_NV12;
    ocfg.pp0_stride_align = 128u;
    ocfg.enable_drc = true;
    ocfg.mock_mode = (ctx->in_process_preflight != 0);

    dijun_vpu_oss_dec_session_t *os = NULL;
    int rc = dijun_vpu_oss_dec_open(ctx->oss_ctx, &ocfg, &os);
    if (rc == 0 && os) {
        sess->oss_dec = os;
        sess->dec_engine = DIJUN_DEC_ENGINE_OSS_VCMD;
        return 0;
    }
    if (ecfg.fallback_stock != 0u && dijun_vpu_oss_is_fallback_eligible(rc)) {
        dijun_vpu_oss_ctx_record_fallback(ctx->oss_ctx, "dec_oss_fallback_stock");
        return 1; /* Signal clean fallback to stock VC8000D */
    }
    return (rc < 0) ? rc : -EIO;
}

int dijun_vpu_hw_dec_init_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess)
{
    if (!ctx || !sess) return -EINVAL;
    int oss_attempted = 0;
    int oss_rc = try_init_oss_dec_session(ctx, sess, &oss_attempted);
    if (oss_attempted) {
        if (oss_rc == 0) return 0;
        if (oss_rc < 0) return oss_rc;
    }
    if (!ctx->hw_vdec_usable ||
        !ctx->hw_ops.dwl_init || !ctx->hw_ops.vcdec_init) {
        return -ENODEV;
    }

    uint32_t dwl_client = 0u, vc_codec = 0u;
    if (map_codec_to_vcdec(sess->codec_type, &dwl_client, &vc_codec) != 0) {
        return -ENODEV;
    }
    if (sess->codec_type == DIJUN_VPU_CODEC_AV1 &&
        (ctx->cached_caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_AV1) == 0u) {
        return -ENODEV;
    }

    uint8_t *dec_cfg = (uint8_t *)calloc(1u, DIJUN_VCDEC_CFG_ALLOC_BYTES);
    if (!dec_cfg) return -ENOMEM;

    int enable_rfc = ((sess->width >= 3840u || sess->height >= 2160u) &&
                      (ctx->cached_caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_RFC) != 0u) ? 1 : 0;

    uint8_t dwl_param[32];
    fill_dwl_param_v2(dwl_param, dwl_client);

    /* Level 3a: Hold vdec_lifecycle_mu ONLY around DWLInit + HW health gate + VCDecInit */
    pthread_mutex_lock(&ctx->vdec_lifecycle_mu);
    void *dwl = ctx->hw_ops.dwl_init(dwl_param);
    void *dec_inst = NULL;
    int hw_reg_corrupted = 0;
    uint32_t health_bid = 0u, health_feat0 = 0u, health_hmh = 0u, health_h264mw = 0u;
    if (dwl) {
        int bid_ok = 1, feat_ok = 1;
        if (ctx->hw_ops.dwl_read_hw_build_id) {
            health_bid = ctx->hw_ops.dwl_read_hw_build_id(dwl, 0u);
            bid_ok = (((health_bid & 0xffffu) == 0x2020u) || (health_bid == 0x1fdeu)) ? 1 : 0;
        }
        if (ctx->hw_ops.dwl_get_hw_features) {
            const void *feat_ptr = NULL;
            int32_t frc = ctx->hw_ops.dwl_get_hw_features(dwl, dwl_client, &feat_ptr);
            if (frc != 0 || !feat_ptr) {
                feat_ok = 0;
            } else {
                const uint8_t *hf = (const uint8_t *)feat_ptr;
                memcpy(&health_feat0, hf + 0x00u, 4u);
                memcpy(&health_hmh, hf + DIJUN_DEC_FEAT_OFF_HEVC_MAX_H, 4u);
                memcpy(&health_h264mw, hf + DIJUN_DEC_FEAT_OFF_H264_MAX_W, 4u);
                int is_daemon_oob = (health_feat0 == 0x4d454144u ||
                                     (health_feat0 & 0x00ffffffu) == 0x00454144u) ? 1 : 0;
                if (is_daemon_oob || health_hmh < 2160u || health_h264mw < 1920u) {
                    feat_ok = 0;
                }
            }
        }
        if (!bid_ok || !feat_ok) {
            hw_reg_corrupted = 1;
            if (ctx->hw_ops.dwl_release) {
                (void)ctx->hw_ops.dwl_release(dwl);
            }
            dwl = NULL;
        } else {
            uint32_t init_fmt = sess->color_format;
            uint32_t init_sb = sess->stride_bytes;
            uint32_t init_csb = sess->stride_bytes;
            if (sess->ext_pool_mode) {
                if (sess->ext_stride_bytes != 0u || sess->ext_color_format != 0u) {
                    init_fmt = sess->ext_color_format;
                }
                if (sess->ext_stride_bytes != 0u) {
                    init_sb = sess->ext_stride_bytes;
                    init_csb = (sess->ext_chroma_stride != 0u) ? sess->ext_chroma_stride : init_sb;
                }
            }
            uint32_t init_min_sb = (sess->ext_pool_mode && sess->ext_stride_bytes != 0u)
                                       ? dijun_vpu_hw_min_stride_bytes(sess->width, init_fmt)
                                       : dijun_vpu_aligned_stride_bytes(sess->width, init_fmt);
            if (init_sb < init_min_sb || (init_sb % 64u) != 0u) {
                init_sb = dijun_vpu_aligned_stride_bytes(sess->width, init_fmt);
            }
            if (init_csb < init_sb || (init_csb % 64u) != 0u) {
                init_csb = init_sb;
            }
            fill_vcdec_init_and_pp_cfg(dec_cfg, &ctx->hw_ops, dwl, dwl_client, vc_codec,
                                       enable_rfc, init_fmt, sess->bit_depth,
                                       init_sb, init_csb,
                                       sess->ext_afbc_active);
            if (ctx->hw_ops.vcdec_init(&dec_inst, dec_cfg) != 0 || !dec_inst) {
                dec_inst = NULL;
                if (ctx->hw_ops.dwl_release) {
                    (void)ctx->hw_ops.dwl_release(dwl);
                }
                dwl = NULL;
            }
        }
    }
    pthread_mutex_unlock(&ctx->vdec_lifecycle_mu);

    if (hw_reg_corrupted) {
        dijun_vpu_hw_logf(ctx,
                          "KERNEL_VCMD_REG_PAGE_CORRUPTED(bid=0x%x,feat0=0x%x,hmh=%u,h264mw=%u)",
                          health_bid, health_feat0, health_hmh, health_h264mw);
        free(dec_cfg);
        return -ENODEV;
    }

    if (!dwl || !dec_inst) {
        free(dec_cfg);
        return -ENODEV;
    }

    uint32_t bs_alloc = dijun_vpu_dec_in_buf_bytes(sess->width, sess->height);
    if (bs_alloc < DIJUN_VPU_MAX_PKT_BYTES_V2) bs_alloc = DIJUN_VPU_MAX_PKT_BYTES_V2;
    int strm_ok = 1;
    memset(sess->hw_dec_strm_mem, 0, sizeof(sess->hw_dec_strm_mem));
    sess->hw_dec_strm_slot = 0u;
    if (ctx->hw_ops.dwl_malloc_linear) {
        for (uint32_t si = 0u; si < 2u; si++) {
            sess->hw_dec_strm_mem[si].mem_type = DIJUN_DWL_MEM_TYPE_VPU_CPU;
            if (ctx->hw_ops.dwl_malloc_linear(dwl, bs_alloc, &sess->hw_dec_strm_mem[si]) != 0) {
                strm_ok = 0;
                break;
            }
        }
    }

    if (!strm_ok) {
        if (ctx->hw_ops.dwl_free_linear) {
            for (uint32_t si = 0u; si < 2u; si++) {
                if (sess->hw_dec_strm_mem[si].virtual_address) {
                    ctx->hw_ops.dwl_free_linear(dwl, &sess->hw_dec_strm_mem[si]);
                }
            }
        }
        memset(sess->hw_dec_strm_mem, 0, sizeof(sess->hw_dec_strm_mem));
        pthread_mutex_lock(&ctx->vdec_lifecycle_mu);
        ctx->hw_ops.vcdec_release(dec_inst);
        (void)ctx->hw_ops.dwl_release(dwl);
        pthread_mutex_unlock(&ctx->vdec_lifecycle_mu);
        free(dec_cfg);
        return -ENOMEM;
    }

    sess->hw_dwl_inst = dwl;
    sess->hw_dec_inst = dec_inst;
    sess->hw_dec_cfg = dec_cfg;
    if (!sess->hw_dec_in_buf)   sess->hw_dec_in_buf   = (uint8_t *)calloc(1u, 1024u);
    if (!sess->hw_dec_out_buf)  sess->hw_dec_out_buf  = (uint8_t *)calloc(1u, 256u);
    if (!sess->hw_dec_pic_buf)  sess->hw_dec_pic_buf  = (uint8_t *)calloc(1u, 0x3b00u);
    if (!sess->hw_dec_seq_buf)  sess->hw_dec_seq_buf  = (uint8_t *)calloc(1u, 0x500u);
    if (!sess->hw_dec_buf_info) sess->hw_dec_buf_info = (uint8_t *)calloc(1u, DIJUN_VCDEC_BUF_INFO_BYTES);
    if (!sess->hw_dec_in_buf || !sess->hw_dec_out_buf || !sess->hw_dec_pic_buf ||
        !sess->hw_dec_seq_buf || !sess->hw_dec_buf_info) {
        dijun_vpu_hw_dec_release_session(ctx, sess);
        return -ENOMEM;
    }
    sess->hw_dec_client_type = dwl_client;
    sess->hw_dec_vc_codec = vc_codec;
    sess->hw_dec_min_bufs = 8u;
    sess->hw_dec_hdrs_ready = 0;
    sess->dec_engine = DIJUN_DEC_ENGINE_HW_VC8000D;
    return 0;
}

void dijun_vpu_hw_dec_release_session(struct dijun_vpu_hw_ctx *ctx, struct dijun_vpu_hw_session *sess)
{
    if (!ctx || !sess) return;
    if (sess->oss_dec) {
        dijun_vpu_oss_dec_close(sess->oss_dec);
        sess->oss_dec = NULL;
        sess->dec_engine = DIJUN_DEC_ENGINE_NONE;
        return;
    }
    if (sess->hw_dec_inst && ctx->hw_ops.vcdec_abort && ctx->hw_ops.vcdec_abort_after) {
        (void)ctx->hw_ops.vcdec_abort(sess->hw_dec_inst);
        (void)ctx->hw_ops.vcdec_abort_after(sess->hw_dec_inst);
    }
    if (sess->hw_dec_inst && ctx->hw_ops.vcdec_release) {
        pthread_mutex_lock(&ctx->vdec_lifecycle_mu);
        ctx->hw_ops.vcdec_release(sess->hw_dec_inst);
        pthread_mutex_unlock(&ctx->vdec_lifecycle_mu);
    }
    if (sess->hw_dwl_inst && ctx->hw_ops.dwl_free_linear) {
        for (uint32_t si = 0u; si < 2u; si++) {
            if (sess->hw_dec_strm_mem[si].virtual_address) {
                ctx->hw_ops.dwl_free_linear(sess->hw_dwl_inst, &sess->hw_dec_strm_mem[si]);
            }
        }
    }
    free_internal_dpb_pool(ctx, sess);
    if (sess->hw_dwl_inst && ctx->hw_ops.dwl_release) {
        pthread_mutex_lock(&ctx->vdec_lifecycle_mu);
        (void)ctx->hw_ops.dwl_release(sess->hw_dwl_inst);
        pthread_mutex_unlock(&ctx->vdec_lifecycle_mu);
    }
    free(sess->hw_dec_buf_info); sess->hw_dec_buf_info = NULL;
    free(sess->hw_dec_seq_buf);  sess->hw_dec_seq_buf = NULL;
    free(sess->hw_dec_pic_buf);  sess->hw_dec_pic_buf = NULL;
    free(sess->hw_dec_out_buf);  sess->hw_dec_out_buf = NULL;
    free(sess->hw_dec_in_buf);   sess->hw_dec_in_buf = NULL;
    free(sess->hw_dec_cfg);
    sess->hw_dec_cfg = NULL;
    sess->hw_dec_inst = NULL;
    sess->hw_dwl_inst = NULL;
    sess->hw_dec_info_set = 0;
    sess->hw_dec_hdrs_ready = 0;
    sess->hw_dec_eos_sent = 0;
    sess->hw_dec_in_flight = 0u;
    sess->ext_defer_feed = 0u;
    sess->dec_consec_strm_err = 0u;
    sess->hw_dec_crop_x = 0u;
    sess->hw_dec_crop_y = 0u;
    sess->hw_dec_crop_w = 0u;
    sess->hw_dec_crop_h = 0u;
    sess->hw_dec_interlaced = 0u;
    record_ppu0_crop_state(sess, NULL, 0);
    memset(sess->hw_dec_strm_mem, 0, sizeof(sess->hw_dec_strm_mem));
    sess->hw_dec_strm_slot = 0u;
    dijun_vpu_hw_mem_clear_all_hw_queue(sess);
}

/* MOD04-R3: Drain VCDecGetBufferInfo matching OS4 libvpusdk.so::g2dec_dec_decode
 * (@ 0x3f7b0..0x3f804): when release_buffer == 1, each call pops ONE buf_to_free[0]
 * (bus_address @ buf_inf + 0x10 + 0x08 = +0x18) with next_buf_size == 0 and ret != 0.
 * When release_buffer == 0, it returns next_buf_size > 0 immediately WITHOUT resetting
 * the queue. Only slots explicitly returned in buf_to_free[0].bus_address are cleared! */
static uint32_t drain_vcdec_get_buf_info(struct dijun_vpu_hw_session *sess,
                                         uint8_t *buf_inf,
                                         uint64_t *out_next_sz,
                                         uint32_t *out_req_bufs)
{
    if (out_next_sz) *out_next_sz = 0u;
    if (out_req_bufs) *out_req_bufs = 0u;
    if (!sess || !sess->ctx || !sess->hw_dec_inst || !buf_inf ||
        !sess->hw_dec_hdrs_ready || !sess->ctx->hw_ops.vcdec_get_buf_info) {
        return 0u;
    }
    uint32_t popped_cnt = 0u;
    uint64_t last_bsz = 0u;
    uint32_t last_bnum = 0u;
    const uint32_t max_iters = DIJUN_VPU_MAX_EXT_OUT_BUFS + 2u;
    for (uint32_t it = 0u; it < max_iters; it++) {
        memset(buf_inf, 0, DIJUN_VCDEC_BUF_INFO_BYTES);
        int32_t gret = sess->ctx->hw_ops.vcdec_get_buf_info(sess->hw_dec_inst, buf_inf);
        uint64_t bsz = 0u;
        uint32_t bnum = 0u;
        uint64_t free_ba = 0u;
        memcpy(&bsz, buf_inf + 0x00u, 8u);
        memcpy(&bnum, buf_inf + 0x08u, 4u);
        memcpy(&free_ba, buf_inf + 0x18u, 8u); /* buf_to_free[0].bus_address */
        if (bsz > 0u) {
            last_bsz = bsz;
            last_bnum = bnum;
            break;
        }
        if (gret <= 0) {
            if (bnum > 0u) last_bnum = bnum;
            break;
        }
        if (free_ba == 0u) {
            if (bnum > 0u) last_bnum = bnum;
            break;
        }
        if (dijun_vpu_hw_mem_mark_iova_popped(sess, free_ba)) {
            popped_cnt++;
        }
    }
    if (out_next_sz) *out_next_sz = last_bsz;
    if (out_req_bufs) *out_req_bufs = last_bnum;
    if (last_bsz > 0u) {
        sess->hw_dec_min_buf_sz = last_bsz;
    }
    if (last_bnum > 0u && last_bnum <= DIJUN_VPU_MAX_EXT_OUT_BUFS) {
        sess->hw_dec_min_bufs = last_bnum;
    }
    return popped_cnt;
}

/* SPEC §3.3.(2) Step 3b: Synchronously reset VC8000D InputQueue BEFORE Step 4 MEMUNMAP_IOVA */
int dijun_vpu_hw_dec_reset_iq_for_reconfig(struct dijun_vpu_hw_session *sess)
{
    if (!sess || !sess->ctx) return -EINVAL;
    if (!sess->hw_dec_inst || !sess->hw_dec_cfg) return 0;

    uint32_t nw = sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width;
    uint32_t nh = sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height;
    uint32_t fmt = sess->ext_pool_mode ? sess->ext_color_format : sess->color_format;
    int afbc = sess->ext_afbc_active;
    if (afbc && ((nw & 7u) != 0u || (nh & 7u) != 0u || nw > 8192u || nh > 8192u)) {
        dijun_vpu_hw_logf(sess->ctx,
                          "reset_iq AFBC non-8px/limit disable: sid=%u %ux%u",
                          sess->session_id, nw, nh);
        afbc = 0;
        sess->ext_afbc_active = 0;
    }

    struct dijun_ppu0_crop_cfg pp_crop;
    compute_ppu0_compact_crop(sess, afbc, &pp_crop);
    uint32_t eff_w = pp_crop.enabled ? pp_crop.w : nw;
    uint32_t sb = 0u, csb = 0u;
    compute_dec_linear_strides(sess, eff_w, fmt, &sb, &csb);

    if (!sess->hw_dec_hdrs_ready) {
        if (sess->hw_dec_info_set &&
            sess->ctx->hw_ops.vcdec_abort && sess->ctx->hw_ops.vcdec_abort_after) {
            (void)sess->ctx->hw_ops.vcdec_abort(sess->hw_dec_inst);
            (void)sess->ctx->hw_ops.vcdec_abort_after(sess->hw_dec_inst);
            sess->hw_dec_info_set = 0;
        }
        record_ppu0_crop_state(sess, NULL, 0);
        sess->stride_bytes = sb;
        sess->slice_height = (nh + 15u) & ~15u;
        return 0;
    }

    apply_ppu0_config_v2(sess->hw_dec_cfg, fmt, sess->bit_depth, sb, csb, afbc, &pp_crop);

    if (sess->ctx->hw_ops.vcdec_set_info) {
        int32_t sret = sess->ctx->hw_ops.vcdec_set_info(
            sess->hw_dec_inst, sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET);
        if (sret != 0 && afbc) {
            dijun_vpu_hw_logf(sess->ctx,
                              "reset_iq vcdec_set_info afbc->linear retry: sret=%d sid=%u %ux%u",
                              sret, sess->session_id, nw, nh);
            afbc = 0;
            sess->ext_afbc_active = 0;
            compute_ppu0_compact_crop(sess, 0, &pp_crop);
            eff_w = pp_crop.enabled ? pp_crop.w : nw;
            compute_dec_linear_strides(sess, eff_w, fmt, &sb, &csb);
            apply_ppu0_config_v2(sess->hw_dec_cfg, fmt, sess->bit_depth, sb, csb, 0, &pp_crop);
            sret = sess->ctx->hw_ops.vcdec_set_info(
                sess->hw_dec_inst, sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET);
        }
        if (sret != 0 && !afbc && pp_crop.enabled) {
            dijun_vpu_hw_logf(sess->ctx,
                              "reset_iq vcdec_set_info pp_crop->uncropped retry: sret=%d sid=%u seq=%ux%u crop=%u,%u,%ux%u",
                              sret, sess->session_id, nw, nh,
                              pp_crop.x, pp_crop.y, pp_crop.w, pp_crop.h);
            memset(&pp_crop, 0, sizeof(pp_crop));
            compute_dec_linear_strides(sess, nw, fmt, &sb, &csb);
            apply_ppu0_config_v2(sess->hw_dec_cfg, fmt, sess->bit_depth, sb, csb, 0, NULL);
            sret = sess->ctx->hw_ops.vcdec_set_info(
                sess->hw_dec_inst, sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET);
        }
        if (sret != 0) {
            dijun_vpu_hw_logf(sess->ctx,
                              "reset_iq vcdec_set_info failed sret=%d sid=%u %ux%u afbc=%d",
                              sret, sess->session_id, nw, nh, afbc);
            return -EIO;
        }
        sess->hw_dec_info_set = 1;
        record_ppu0_crop_state(sess, &pp_crop, afbc);
    } else {
        record_ppu0_crop_state(sess, &pp_crop, afbc);
    }
    if (sess->ctx->hw_ops.vcdec_get_buf_info) {
        uint8_t *buf_inf = (uint8_t *)calloc(1u, DIJUN_VCDEC_BUF_INFO_BYTES);
        if (!buf_inf) return -ENOMEM;
        /* MOD04-R3: Loop VCDecGetBufferInfo to pop any released buf_to_free entries;
         * does NOT clear in_hw_queue when libvpudec.so release_buffer == 0. */
        (void)drain_vcdec_get_buf_info(sess, buf_inf, NULL, NULL);
        free(buf_inf);
    }
    if (sess->ext_pool_mode && !afbc) {
        /* MOD04-R3: Always defer eager VCDecAddBuffer in reg_out_buf after reset_iq_for_reconfig
         * until maybe_recal_ext_stride_before_decode() aligns PPU0 stride with the new pool! */
        sess->ext_defer_feed = 1u;
    }
    sess->stride_bytes = sb;
    sess->slice_height = (sess->hw_dec_ppu_crop_active && !afbc)
                             ? sess->hw_dec_ppu_crop_h
                             : ((nh + 15u) & ~15u);
    return 0;
}

void dijun_vpu_hw_dec_flush(struct dijun_vpu_hw_session *sess, uint32_t port_mask)
{
    (void)port_mask;
    if (!sess || !sess->ctx) return;
    if (sess->oss_dec) {
        dijun_vpu_oss_dec_reset(sess->oss_dec);
        sess->frame_index = 0u;
        return;
    }
    int had_hw_inst = (sess->hw_dec_inst != NULL) ? 1 : 0;

    /* R3.6: Release old hardware decoder FIRST so all in-flight VCMD/DMA exits 100%
     * BEFORE migrating ext_out_pool ownership or resetting DWL descriptors! */
    if (had_hw_inst) {
        dijun_vpu_hw_dec_release_session(sess->ctx, sess);
    }

    dijun_vpu_sw_dec_ctx_reset(&sess->sw_dec);
    sess->frame_index = 0u;
    sess->hdr_sent_to_hw = 0;
    sess->hw_dec_eos_sent = 0;
    sess->hw_dec_in_flight = 0u;
    sess->hw_dec_strm_slot = 0u;
    sess->dec_seen_dyn_hdr_rpu = 0u;
    sess->has_eos_peek_pic = 0;
    memset(sess->eos_peek_pic, 0, sizeof(sess->eos_peek_pic));
    sess->hw_dec_info_set = 0;
    sess->hw_dec_hdrs_ready = 0;
    sess->hw_dec_vis_w = 0u;
    sess->hw_dec_vis_h = 0u;
    sess->hw_dec_crop_x = 0u;
    sess->hw_dec_crop_y = 0u;
    sess->hw_dec_crop_w = 0u;
    sess->hw_dec_crop_h = 0u;
    sess->hw_dec_interlaced = 0u;
    record_ppu0_crop_state(sess, NULL, 0);
    sess->hw_dec_min_buf_sz = 0u;
    sess->dec_consec_strm_err = 0u;
    sess->hdr_reconfig_attempts = 0u;
    sess->pending_res_reconfig = 0;
    sess->ext_defer_feed = 0u;
    sess->ext_buf_miss_count = 0u;
    sess->ext_iq_reset_done = 0;
    sess->unexpected_dret_logs = 0u;
    sess->last_out_rpu_len = 0u;
    sess->last_out_is_dyn_hdr_rpu = 0u;
    free(sess->res_chg_pkt);
    sess->res_chg_pkt = NULL;
    sess->res_chg_pkt_len = 0u;
    sess->res_chg_pkt_flags = 0u;
    dijun_vpu_pts_rpu_clear(sess);

    int flush_out = (port_mask == 0xFFFFFFFFu || port_mask == 1u) ? 1 : 0;
    int client_bp_sess = ((sess->create_flags & DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE) != 0u ||
                          sess->client_bp_seen != 0u) ? 1 : 0;
    int reclaim_to_client = (flush_out && client_bp_sess) ? 1 : 0;
    uint32_t active_slots = 0u;

    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state == EXT_BUF_FREE) continue;
        memset(sl->saved_dec_pic, 0, sizeof(sl->saved_dec_pic));
        if (!sess->ext_fallback_active && sl->local_fd >= 0 && sl->iova != 0u) {
            memset(&sl->dwl_desc, 0, sizeof(sl->dwl_desc));
            sl->dwl_desc.virtual_address = NULL;
            sl->dwl_desc.bus_address = sl->iova;
            sl->dwl_desc.size = sl->size;
            sl->dwl_desc.logical_size = sl->size;
            sl->dwl_desc.mem_type = DIJUN_DWL_MEM_TYPE_DPB;
            sl->dwl_desc.dma_buf_fd = sl->local_fd;
        }
        if (sl->state == EXT_BUF_RETIRING) {
            sl->consumed_called = 1;
            continue;
        }
        active_slots++;
        if (reclaim_to_client) {
            sl->state = EXT_BUF_OWNED_BY_CLIENT;
            sl->refcnt = 2u;
            sl->consumed_called = 1;
        } else {
            if (sl->state == EXT_BUF_IN_DECODER) {
                sl->state = EXT_BUF_REGISTERED;
                sl->refcnt = 1u;
                sl->consumed_called = 0;
            } else if (sl->state == EXT_BUF_REGISTERED) {
                sl->refcnt = 1u;
                sl->consumed_called = 0;
            } else if (sl->state == EXT_BUF_OWNED_BY_CLIENT) {
                sl->consumed_called = 1;
            }
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
    dijun_vpu_hw_mem_flush_enc_cache(sess);

    int reinit_rc = 0;
    if (had_hw_inst) {
        reinit_rc = dijun_vpu_hw_dec_init_session(sess->ctx, sess);
        if (reinit_rc != 0) {
            dijun_vpu_hw_logf(sess->ctx, "dec_flush reinit failed rc=%d sid=%u codec=%u",
                              reinit_rc, sess->session_id, sess->codec_type);
        }
    }
    dijun_vpu_hw_logf(sess->ctx,
                      "dec_flush: sid=%u codec=%u port_mask=0x%x ext=%d active_slots=%u reinit_rc=%d",
                      sess->session_id, sess->codec_type, port_mask,
                      sess->ext_pool_mode, active_slots, reinit_rc);
}

static int map_fd_local(int fd, size_t min_len, int prot, void **out_ptr, size_t *out_map_len)
{
    if (fd < 0 || !out_ptr || !out_map_len) return -EINVAL;
    struct stat sb;
    if (fstat(fd, &sb) != 0) return -errno;
    size_t sz = (sb.st_size > 0) ? (size_t)sb.st_size : min_len;
    if (sz < min_len || sz == 0u || sz > (128u * 1024u * 1024u)) return -EINVAL;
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
    if (sess && min_len <= (128u * 1024u * 1024u) &&
        dijun_vpu_hw_mem_map_fd_cached(sess, fd, min_len, prot, out_ptr, out_map_len) == 0) {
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

static int has_any_annexb_start_code(const uint8_t *bs, size_t n)
{
    if (!bs || n < 3u) return 0;
    for (size_t i = 0u; i + 2u < n; i++) {
        if (bs[i] == 0x00u && bs[i + 1u] == 0x00u) {
            if (bs[i + 2u] == 0x01u) return 1;
            if (i + 3u < n && bs[i + 2u] == 0x00u && bs[i + 3u] == 0x01u) return 1;
        }
    }
    return 0;
}

/* R3.3-0B: Lossless ISO 14496-15 avcC/hvcC -> Annex-B parameter-set expansion with strict bounds */
static int try_convert_avcc_hvcc_cfg_to_annexb(uint32_t codec_type,
                                               const uint8_t *in, size_t in_len,
                                               uint8_t *out, size_t out_cap,
                                               size_t *out_len, uint8_t *out_nal_len_size)
{
    if (!in || !out || !out_len || in_len < 7u || in[0] != 0x01u) return 0;
    if (codec_type != DIJUN_VPU_CODEC_AVC && codec_type != DIJUN_VPU_CODEC_HEVC) return 0;
    if (has_any_annexb_start_code(in, in_len)) return 0;

    static const uint8_t k_sc4[4] = { 0x00u, 0x00u, 0x00u, 0x01u };
    size_t wn = 0u;
    uint8_t nls = 4u;

    if (codec_type == DIJUN_VPU_CODEC_AVC) {
        nls = (uint8_t)((in[4] & 0x03u) + 1u);
        if (nls != 1u && nls != 2u && nls != 4u) return 0;
        uint32_t num_sps = (uint32_t)(in[5] & 0x1Fu);
        size_t pos = 6u;
        for (uint32_t i = 0u; i < num_sps; i++) {
            if (pos + 2u > in_len) return 0;
            size_t slen = ((size_t)in[pos] << 8) | (size_t)in[pos + 1u];
            pos += 2u;
            if (slen == 0u || slen > in_len - pos) return 0;
            if (wn + 4u + slen > out_cap) return 0;
            memcpy(out + wn, k_sc4, 4u);
            memcpy(out + wn + 4u, in + pos, slen);
            wn += 4u + slen;
            pos += slen;
        }
        if (pos >= in_len) return 0;
        uint32_t num_pps = (uint32_t)in[pos++];
        for (uint32_t i = 0u; i < num_pps; i++) {
            if (pos + 2u > in_len) return 0;
            size_t plen = ((size_t)in[pos] << 8) | (size_t)in[pos + 1u];
            pos += 2u;
            if (plen == 0u || plen > in_len - pos) return 0;
            if (wn + 4u + plen > out_cap) return 0;
            memcpy(out + wn, k_sc4, 4u);
            memcpy(out + wn + 4u, in + pos, plen);
            wn += 4u + plen;
            pos += plen;
        }
    } else {
        if (in_len < 23u) return 0;
        nls = (uint8_t)((in[21] & 0x03u) + 1u);
        if (nls != 1u && nls != 2u && nls != 4u) return 0;
        uint32_t num_arr = (uint32_t)in[22];
        size_t pos = 23u;
        for (uint32_t a = 0u; a < num_arr; a++) {
            if (pos + 3u > in_len) return 0;
            uint32_t num_nalus = ((uint32_t)in[pos + 1u] << 8) | (uint32_t)in[pos + 2u];
            pos += 3u;
            for (uint32_t k = 0u; k < num_nalus; k++) {
                if (pos + 2u > in_len) return 0;
                size_t nlen = ((size_t)in[pos] << 8) | (size_t)in[pos + 1u];
                pos += 2u;
                if (nlen == 0u || nlen > in_len - pos) return 0;
                if (wn + 4u + nlen > out_cap) return 0;
                memcpy(out + wn, k_sc4, 4u);
                memcpy(out + wn + 4u, in + pos, nlen);
                wn += 4u + nlen;
                pos += nlen;
            }
        }
    }

    if (wn == 0u) return 0;
    *out_len = wn;
    if (out_nal_len_size) *out_nal_len_size = nls;
    return 1;
}

/* R3.3-0B: Safe AVCC/HVCC length-prefixed AU -> Annex-B conversion (zero overhead on native Annex-B) */
static int try_convert_avcc_au_to_annexb(uint32_t codec_type,
                                         const uint8_t *in, size_t in_len,
                                         uint8_t sess_nls,
                                         uint8_t **out_buf, size_t *out_len)
{
    if (!in || !out_buf || !out_len) return 0;
    if (codec_type != DIJUN_VPU_CODEC_AVC && codec_type != DIJUN_VPU_CODEC_HEVC) return 0;
    uint8_t nls = (sess_nls == 1u || sess_nls == 2u || sess_nls == 4u) ? sess_nls : 4u;
    if (in_len <= (size_t)nls + 1u || in_len > (16u * 1024u * 1024u)) return 0;

    /* Native 4-byte Annex-B start code: fast zero-overhead reject */
    if (in_len >= 4u && in[0] == 0x00u && in[1] == 0x00u && in[2] == 0x00u && in[3] == 0x01u) {
        return 0;
    }
    /* When no avcC/hvcC length-prefix session was established, reject any Annex-B start code */
    if (sess_nls == 0u && dijun_vpu_has_annexb_start(in, in_len)) {
        return 0;
    }

    /* Pass 1: strictly verify full length-prefix chain & NAL header sanity without OOB reads */
    size_t pos = 0u;
    size_t total_out = 0u;
    uint32_t nal_cnt = 0u;
    while (pos < in_len) {
        if (in_len - pos <= (size_t)nls) {
            if (nal_cnt > 0u && (in_len - pos) <= 4u) {
                int all_zero = 1;
                for (size_t z = pos; z < in_len; z++) {
                    if (in[z] != 0x00u) { all_zero = 0; break; }
                }
                if (all_zero) break;
            }
            return 0;
        }
        size_t nlen = 0u;
        for (uint8_t b = 0u; b < nls; b++) {
            nlen = (nlen << 8) | (size_t)in[pos + b];
        }
        if (nlen == 0u || nlen > in_len - pos - (size_t)nls) return 0;
        const uint8_t *nal = in + pos + nls;
        if (codec_type == DIJUN_VPU_CODEC_AVC) {
            if ((nal[0] & 0x80u) != 0u) return 0;
            uint8_t nt = nal[0] & 0x1Fu;
            if (nt < 1u || nt > 23u) return 0;
        } else {
            if (nlen < 2u || (nal[0] & 0x80u) != 0u || (nal[1] & 0x07u) == 0u) return 0;
        }
        if (total_out + 4u + nlen > (16u * 1024u * 1024u)) return 0;
        total_out += 4u + nlen;
        pos += (size_t)nls + nlen;
        nal_cnt++;
        if (nal_cnt > 256u) return 0;
    }
    if (nal_cnt == 0u || total_out == 0u) return 0;

    uint8_t *buf = (uint8_t *)malloc(total_out);
    if (!buf) return 0;
    static const uint8_t k_sc4[4] = { 0x00u, 0x00u, 0x00u, 0x01u };
    pos = 0u;
    size_t wn = 0u;
    for (uint32_t k = 0u; k < nal_cnt; k++) {
        size_t nlen = 0u;
        for (uint8_t b = 0u; b < nls; b++) {
            nlen = (nlen << 8) | (size_t)in[pos + b];
        }
        pos += nls;
        memcpy(buf + wn, k_sc4, 4u);
        memcpy(buf + wn + 4u, in + pos, nlen);
        wn += 4u + nlen;
        pos += nlen;
    }
    *out_buf = buf;
    *out_len = wn;
    return 1;
}

static void cache_hdr_params(struct dijun_vpu_hw_session *sess, const uint8_t *data, size_t len)
{
    if (!sess || !data || len == 0u) return;
    uint8_t conv_cfg[sizeof(sess->hdr_cache)];
    size_t conv_len = 0u;
    uint8_t conv_nls = 4u;
    if ((sess->codec_type == DIJUN_VPU_CODEC_AVC || sess->codec_type == DIJUN_VPU_CODEC_HEVC) &&
        data[0] == 0x01u &&
        try_convert_avcc_hvcc_cfg_to_annexb(sess->codec_type, data, len,
                                            conv_cfg, sizeof(conv_cfg),
                                            &conv_len, &conv_nls)) {
        sess->nal_len_size = conv_nls;
        data = conv_cfg;
        len = conv_len;
    }
    if (len > sizeof(sess->hdr_cache)) return;
    if (sess->hdr_sent_to_hw || sess->hdr_cache_len + len > sizeof(sess->hdr_cache)) {
        memcpy(sess->hdr_cache, data, len);
        sess->hdr_cache_len = len;
        sess->hdr_sent_to_hw = 0;
        return;
    }
    if (sess->hdr_cache_len == len && memcmp(sess->hdr_cache, data, len) == 0) {
        return;
    }
    memcpy(sess->hdr_cache + sess->hdr_cache_len, data, len);
    sess->hdr_cache_len += len;
}

/* W48-P2: Extract parameter-set NALs / AV1 OBU_SEQUENCE_HEADER from combined
 * param+VCL AUs so runtime fallback on a later VCL-only frame still has hdr_cache. */
static void maybe_cache_param_prefix(struct dijun_vpu_hw_session *sess,
                                     const uint8_t *bs, size_t n)
{
    if (!sess || !bs || n < 4u) return;
    uint8_t tmp[sizeof(sess->hdr_cache)];
    size_t out_n = 0u;

    if (sess->codec_type == DIJUN_VPU_CODEC_AV1) {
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
                uint64_t val = 0u;
                size_t lb = 0u;
                int ok = 0;
                size_t avail = n - (pos + hlen);
                size_t max_b = (avail < 8u) ? avail : 8u;
                for (size_t k = 0u; k < max_b; k++) {
                    uint8_t b = bs[pos + hlen + k];
                    val |= ((uint64_t)(b & 0x7fu)) << (k * 7u);
                    if ((b & 0x80u) == 0u) { lb = k + 1u; ok = 1; break; }
                }
                if (!ok) break;
                obu_sz = val;
                hlen += lb;
            }
            if (obu_sz > (uint64_t)(n - (pos + hlen))) break;
            size_t ulen = hlen + (size_t)obu_sz;
            if (obu_type == 1u && out_n + ulen <= sizeof(tmp)) {
                memcpy(tmp + out_n, bs + pos, ulen);
                out_n += ulen;
            }
            pos += ulen;
            if (!has_sz) break;
        }
    } else if (sess->codec_type == DIJUN_VPU_CODEC_AVC ||
               sess->codec_type == DIJUN_VPU_CODEC_HEVC) {
        size_t i = 0u;
        while (i + 3u < n) {
            const uint8_t *z = (const uint8_t *)memchr(bs + i, 0x00, n - 2u - i);
            if (!z) break;
            size_t p = (size_t)(z - bs);
            size_t sc = 0u;
            if (bs[p + 1u] == 0x00u) {
                if (bs[p + 2u] == 0x01u) sc = 3u;
                else if (p + 3u < n && bs[p + 2u] == 0x00u && bs[p + 3u] == 0x01u) sc = 4u;
            }
            if (sc == 0u) {
                i = p + 1u;
                continue;
            }
            i = p;
            size_t ns = i + sc;
            if (ns >= n) break;
            int is_param = 0;
            int is_vcl = 0;
            if (sess->codec_type == DIJUN_VPU_CODEC_AVC) {
                uint8_t nt = bs[ns] & 0x1fu;
                is_param = (nt == 7u || nt == 8u);
                is_vcl = (nt >= 1u && nt <= 5u);
            } else {
                uint8_t nt = (bs[ns] >> 1) & 0x3fu;
                is_param = (nt == 32u || nt == 33u || nt == 34u);
                is_vcl = (nt <= 21u);
            }
            if (is_vcl) break; /* Parameter sets precede VCL; avoid scanning 500KB+ 8K IDR slice! */
            size_t nend = n;
            size_t scan_p = ns;
            while (scan_p + 2u < n) {
                const uint8_t *nz = (const uint8_t *)memchr(bs + scan_p, 0x00, n - 2u - scan_p);
                if (!nz) break;
                size_t np = (size_t)(nz - bs);
                if (bs[np + 1u] == 0x00u &&
                    (bs[np + 2u] == 0x01u ||
                     (np + 3u < n && bs[np + 2u] == 0x00u && bs[np + 3u] == 0x01u))) {
                    nend = np;
                    break;
                }
                scan_p = np + 1u;
            }
            if (is_param && ns < nend) {
                size_t ulen = nend - i;
                if (out_n + ulen <= sizeof(tmp)) {
                    memcpy(tmp + out_n, bs + i, ulen);
                    out_n += ulen;
                }
            }
            i = nend;
        }
    }

    if (out_n > 0u && out_n <= sizeof(sess->hdr_cache)) {
        memcpy(sess->hdr_cache, tmp, out_n);
        sess->hdr_cache_len = out_n;
    }
}

static int supply_internal_dpb_buffers(struct dijun_vpu_hw_session *sess,
                                       uint8_t *buf_inf, size_t fallback_sz)
{
    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    if (!ctx || !sess->hw_dec_inst || !sess->hw_dwl_inst ||
        !sess->hw_dec_hdrs_ready || !sess->hw_dec_info_set ||
        !ctx->hw_ops.dwl_malloc_linear || !ctx->hw_ops.vcdec_add_buffer) {
        return 0;
    }
    uint64_t next_sz = 0u;
    uint32_t buf_num = 0u;
    uint32_t buf_added = 0u;
    if (ctx->hw_ops.vcdec_get_buf_info && buf_inf) {
        memset(buf_inf, 0, DIJUN_VCDEC_BUF_INFO_BYTES);
        (void)ctx->hw_ops.vcdec_get_buf_info(sess->hw_dec_inst, buf_inf);
        memcpy(&next_sz, buf_inf + 0x00u, 8u);
        memcpy(&buf_num, buf_inf + 0x08u, 4u);
        memcpy(&buf_added, buf_inf + 0x0cu, 4u);
    }
    size_t alloc_sz = (next_sz >= 4096u && next_sz <= (128u * 1024u * 1024u))
                          ? (size_t)next_sz
                          : fallback_sz;
    if (alloc_sz < fallback_sz) alloc_sz = fallback_sz;
    alloc_sz += 65536u;
    if (alloc_sz < (512u * 1024u)) alloc_sz = 512u * 1024u;
    if (alloc_sz > (128u * 1024u * 1024u)) alloc_sz = 128u * 1024u * 1024u;
    alloc_sz = (alloc_sz + 4095u) & ~4095u;

    uint32_t target = (buf_num > 0u) ? buf_num : (sess->hw_dec_dpb_cnt + 1u);
    if (buf_added > 0u && buf_num > 0u && buf_num <= DIJUN_VPU_HW_MAX_DPB_BUFS) {
        if (sess->hw_dec_dpb_cnt >= buf_num) target = sess->hw_dec_dpb_cnt + 1u;
    }
    if (target > DIJUN_VPU_HW_MAX_DPB_BUFS) target = DIJUN_VPU_HW_MAX_DPB_BUFS;

    int added_now = 0;
    while (sess->hw_dec_dpb_cnt < target && sess->hw_dec_dpb_cnt < DIJUN_VPU_HW_MAX_DPB_BUFS) {
        uint32_t idx = sess->hw_dec_dpb_cnt;
        memset(&sess->hw_dec_dpb[idx], 0, sizeof(sess->hw_dec_dpb[idx]));
        sess->hw_dec_dpb[idx].mem_type = DIJUN_DWL_MEM_TYPE_DPB;
        int32_t mret = ctx->hw_ops.dwl_malloc_linear(sess->hw_dwl_inst, (uint32_t)alloc_sz,
                                                     &sess->hw_dec_dpb[idx]);
        if (mret != 0 ||
            !sess->hw_dec_dpb[idx].virtual_address ||
            sess->hw_dec_dpb[idx].bus_address == 0u) {
            memset(&sess->hw_dec_dpb[idx], 0, sizeof(sess->hw_dec_dpb[idx]));
            break;
        }
        sess->hw_dec_dpb[idx].mem_type = DIJUN_DWL_MEM_TYPE_DPB;
        sess->hw_dec_dpb_cnt++;
        sess->hw_dec_dpb_buf_sz = alloc_sz;
        added_now++;

        _Alignas(struct dijun_dwl_linear_mem) uint8_t pp_bufs[DIJUN_VCDEC_PP_BUF_ARRAY_BYTES];
        dijun_fill_pp0_buf_array(pp_bufs, &sess->hw_dec_dpb[idx]);
        int32_t aret = ctx->hw_ops.vcdec_add_buffer(
            sess->hw_dec_inst, (struct dijun_dwl_linear_mem *)(void *)pp_bufs);
        if (aret >= 0) {
            memcpy(&sess->hw_dec_dpb[idx], pp_bufs, DIJUN_VCDEC_PP_BUF_STRIDE_BYTES);
        }
        if (aret == DIJUN_VCDEC_WAITING_FOR_BUFFER && target < DIJUN_VPU_HW_MAX_DPB_BUFS &&
            sess->hw_dec_dpb_cnt >= target) {
            target = sess->hw_dec_dpb_cnt + 1u;
        } else if (aret < 0) {
            break;
        }
    }
    return added_now;
}

static void compute_dec_visible_dims(uint32_t seq_w, uint32_t seq_h,
                                     uint32_t crop_x, uint32_t crop_y,
                                     uint32_t crop_w, uint32_t crop_h,
                                     uint32_t req_w, uint32_t req_h,
                                     uint32_t *out_vis_w, uint32_t *out_vis_h)
{
    uint32_t vis_w = seq_w;
    uint32_t vis_h = seq_h;
    int has_valid_crop = (crop_w >= 16u && crop_h >= 16u &&
                          crop_x < seq_w && crop_y < seq_h &&
                          crop_x + crop_w <= seq_w && crop_y + crop_h <= seq_h) ? 1 : 0;
    int has_exp_crop = (has_valid_crop &&
                        (crop_w < seq_w || crop_h < seq_h || crop_x > 0u || crop_y > 0u)) ? 1 : 0;
    if (has_exp_crop) {
        vis_w = crop_w;
        vis_h = crop_h;
    } else {
        if (has_valid_crop) {
            vis_w = crop_w;
            vis_h = crop_h;
        }
        if (req_w >= 16u && vis_w > req_w && (vis_w - req_w) < 64u &&
            (vis_w == ((req_w + 63u) & ~63u) ||
             vis_w == ((req_w + 15u) & ~15u) ||
             vis_w == ((req_w + 7u) & ~7u))) {
            vis_w = req_w;
        }
        if (req_h >= 16u && vis_h > req_h && (vis_h - req_h) < 64u &&
            (vis_h == ((req_h + 63u) & ~63u) ||
             vis_h == ((req_h + 15u) & ~15u) ||
             vis_h == ((req_h + 7u) & ~7u))) {
            vis_h = req_h;
        }
    }
    if (out_vis_w) *out_vis_w = vis_w;
    if (out_vis_h) *out_vis_h = vis_h;
}

static int pack_hw_pic_to_surface(const uint8_t *luma_src, const uint8_t *chroma_src,
                                  uint32_t pw, uint32_t ph,
                                  uint32_t src_y_sb, uint32_t src_uv_sb,
                                  uint32_t crop_x, uint32_t crop_y,
                                  uint32_t crop_w, uint32_t crop_h,
                                  uint32_t req_w, uint32_t req_h,
                                  uint32_t dst_fmt, uint32_t hint_stride_b,
                                  uint8_t *out_map, size_t out_cap,
                                  uint32_t *out_w, uint32_t *out_h,
                                  uint32_t *out_sb, size_t *out_written)
{
    if (!luma_src || !out_map || pw < 16u || ph < 16u) return -EINVAL;
    uint32_t bpp = dijun_vpu_fmt_is_p010(dst_fmt) ? 2u : 1u;
    uint32_t even_pw = (pw + 1u) & ~1u;
    if (src_y_sb < pw * bpp) src_y_sb = dijun_vpu_aligned_stride_bytes(pw, dst_fmt);
    if (src_uv_sb < even_pw * bpp) src_uv_sb = (src_y_sb >= even_pw * bpp) ? src_y_sb : dijun_vpu_aligned_stride_bytes(pw, dst_fmt);
    if (!chroma_src) chroma_src = luma_src + (size_t)src_y_sb * (size_t)ph;

    uint32_t cx = (crop_x < pw) ? (crop_x & ~1u) : 0u;
    uint32_t cy = (crop_y < ph) ? (crop_y & ~1u) : 0u;
    int has_explicit_crop = (crop_w >= 16u && crop_h >= 16u &&
                             cx + crop_w <= pw && cy + crop_h <= ph &&
                             (crop_w < pw || crop_h < ph || cx > 0u || cy > 0u)) ? 1 : 0;
    uint32_t vis_w = (crop_w >= 16u && cx + crop_w <= pw) ? crop_w : pw;
    uint32_t vis_h = (crop_h >= 16u && cy + crop_h <= ph) ? crop_h : ph;
    /* VPU-BUG-08 FIX: Only trim CTU/MB coded padding (16/64 rows) when the stream did NOT
     * already provide an explicit smaller conformance window, preventing mis-cropping on
     * dynamic resolution transitions or top/left cropped streams. */
    if (!has_explicit_crop) {
        if (req_w >= 16u && vis_w > req_w && (vis_w - req_w) < 64u &&
            (vis_w == ((req_w + 63u) & ~63u) ||
             vis_w == ((req_w + 15u) & ~15u) ||
             vis_w == ((req_w + 7u) & ~7u))) {
            vis_w = req_w;
        }
        if (req_h >= 16u && vis_h > req_h && (vis_h - req_h) < 64u &&
            (vis_h == ((req_h + 63u) & ~63u) ||
             vis_h == ((req_h + 15u) & ~15u) ||
             vis_h == ((req_h + 7u) & ~7u))) {
            vis_h = req_h;
        }
    }

    uint32_t row_b = vis_w * bpp;
    uint32_t uv_row_b = ((vis_w + 1u) & ~1u) * bpp;
    uint32_t uv_h = (vis_h + 1u) / 2u;
    size_t rows_total = (size_t)vis_h + (size_t)uv_h;
    uint32_t aligned_sb = dijun_vpu_aligned_stride_bytes(vis_w, dst_fmt);
    uint32_t dst_sb = (vis_w == req_w && hint_stride_b >= uv_row_b) ? hint_stride_b : aligned_sb;
    if ((size_t)dst_sb * rows_total > out_cap) {
        uint32_t sb64 = (uv_row_b + 63u) & ~63u;
        uint32_t sb16 = (uv_row_b + 15u) & ~15u;
        if (sb64 < dst_sb && (size_t)sb64 * rows_total <= out_cap) {
            dst_sb = sb64;
        } else if (sb16 < dst_sb && (size_t)sb16 * rows_total <= out_cap) {
            dst_sb = sb16;
        }
    }
    size_t y_dst_sz = (size_t)dst_sb * (size_t)vis_h;
    size_t uv_dst_sz = (size_t)dst_sb * (size_t)uv_h;
    size_t total_dst = y_dst_sz + uv_dst_sz;
    if (total_dst > out_cap) return -ENOSPC;

    if (out_map != luma_src) {
        size_t x_byte_off = (size_t)cx * bpp;
        uint32_t eff_uv_b = (uv_row_b <= dst_sb && x_byte_off + (size_t)uv_row_b <= (size_t)src_uv_sb)
                                ? uv_row_b
                                : row_b;
        for (uint32_t y = 0u; y < vis_h; y++) {
            const uint8_t *sy = luma_src + (size_t)(cy + y) * src_y_sb + x_byte_off;
            uint8_t *dy = out_map + (size_t)y * dst_sb;
            memcpy(dy, sy, row_b);
            if (dst_sb > row_b) memset(dy + row_b, 0, dst_sb - row_b);
        }
        uint8_t *dst_uv = out_map + y_dst_sz;
        for (uint32_t y = 0u; y < uv_h; y++) {
            const uint8_t *sr = chroma_src + (size_t)(cy / 2u + y) * src_uv_sb + x_byte_off;
            uint8_t *dr = dst_uv + (size_t)y * dst_sb;
            if (dst_fmt == DIJUN_VPU_FMT_NV21 && bpp == 1u) {
                for (uint32_t x = 0u; x + 1u < eff_uv_b; x += 2u) {
                    dr[x] = sr[x + 1u];
                    dr[x + 1u] = sr[x];
                }
            } else {
                memcpy(dr, sr, eff_uv_b);
            }
            if (dst_sb > eff_uv_b) memset(dr + eff_uv_b, 0, dst_sb - eff_uv_b);
        }
    }
    *out_w = vis_w;
    *out_h = vis_h;
    if (out_sb) *out_sb = dst_sb;
    *out_written = total_dst;
    return 0;
}

static uint32_t map_codec_to_vdec_dvfs_fmt(uint32_t codec_type)
{
    switch (codec_type) {
    case DIJUN_VPU_CODEC_AVC:  return 3u; /* DTS bitrate[3] = 380 */
    case DIJUN_VPU_CODEC_HEVC: return 4u; /* DTS bitrate[4] = 380 */
    case DIJUN_VPU_CODEC_VP9:  return 5u; /* DTS bitrate[5] = 190 */
    case DIJUN_VPU_CODEC_AV1:  return 6u; /* DTS bitrate[6] = 150 */
    default:                   return 3u;
    }
}

static uint64_t fnv1a_hash64(const uint8_t *data, size_t len)
{
    if (!data || len == 0u) return 0ULL;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0u; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void parse_dec_pic_fields(const uint8_t *dec_pic,
                                 const struct dijun_vpu_hw_session *sess,
                                 uint32_t req_w, uint32_t req_h,
                                 const void **out_luma_va, uint64_t *out_luma_ba,
                                 const void **out_chroma_va, uint64_t *out_chroma_ba,
                                 uint32_t *out_pw, uint32_t *out_ph,
                                 uint32_t *out_pstride, uint32_t *out_pstride_ch,
                                 uint32_t *out_cx, uint32_t *out_cy,
                                 uint32_t *out_cw, uint32_t *out_ch,
                                 uint32_t *out_pic_id)
{
    uint32_t seq_w = 0u, seq_h = 0u, pw = 0u, ph = 0u;
    memcpy(&seq_w, dec_pic + DIJUN_VCDEC_PIC_OFF_SEQ_W, 4u);
    memcpy(&seq_h, dec_pic + DIJUN_VCDEC_PIC_OFF_SEQ_H, 4u);
    memcpy(out_cx, dec_pic + DIJUN_VCDEC_PIC_OFF_CROP_X, 4u);
    memcpy(out_cw, dec_pic + DIJUN_VCDEC_PIC_OFF_CROP_W, 4u);
    memcpy(out_cy, dec_pic + DIJUN_VCDEC_PIC_OFF_CROP_Y, 4u);
    memcpy(out_ch, dec_pic + DIJUN_VCDEC_PIC_OFF_CROP_H, 4u);
    memcpy(out_luma_va, dec_pic + DIJUN_VCDEC_PIC_OFF_LUMA_VA, sizeof(void *));
    memcpy(out_luma_ba, dec_pic + DIJUN_VCDEC_PIC_OFF_LUMA_BA, 8u);
    memcpy(out_chroma_va, dec_pic + DIJUN_VCDEC_PIC_OFF_CHROMA_VA, sizeof(void *));
    if (out_chroma_ba) {
        uint64_t cba = 0u;
        memcpy(&cba, dec_pic + DIJUN_VCDEC_PIC_OFF_CHROMA_BA, 8u);
        *out_chroma_ba = cba;
    }
    memcpy(out_pic_id, dec_pic + DIJUN_VCDEC_PIC_OFF_PIC_ID, 4u);
    memcpy(&pw, dec_pic + DIJUN_VCDEC_PIC_OFF_WIDTH, 4u);
    memcpy(&ph, dec_pic + DIJUN_VCDEC_PIC_OFF_HEIGHT, 4u);
    memcpy(out_pstride, dec_pic + DIJUN_VCDEC_PIC_OFF_STRIDE, 4u);
    memcpy(out_pstride_ch, dec_pic + DIJUN_VCDEC_PIC_OFF_STRIDE_CH, 4u);

    if (pw < 16u || pw > 8192u) pw = (seq_w >= 16u && seq_w <= 8192u) ? seq_w : (req_w ? req_w : sess->width);
    if (ph < 16u || ph > 8192u) ph = (seq_h >= 16u && seq_h <= 8192u) ? seq_h : (req_h ? req_h : sess->height);
    *out_pw = pw;
    *out_ph = ph;
}

static uint32_t build_dec_hdr_wire_flags(const struct dijun_vpu_hw_session *sess)
{
    uint32_t flg = 0u;
    if (sess->dec_vui_present) {
        if (sess->dec_vui_primaries == 9u) flg |= DIJUN_VPU_FLAG_BT2020;
        if (sess->dec_vui_transfer == 18u) flg |= DIJUN_VPU_FLAG_HDR_HLG;
        else if (sess->dec_vui_transfer == 16u) flg |= DIJUN_VPU_FLAG_HDR_PQ;
        if (sess->dec_vui_full_range) flg |= DIJUN_VPU_FLAG_FULL_RANGE;
    }
    if (sess->dec_hdr_type == 2u) flg |= DIJUN_VPU_FLAG_HDR_VIVID;
    else if (sess->dec_hdr_type == 1u) flg |= DIJUN_VPU_FLAG_HDR10_STATIC;
    return flg;
}

static void attach_cuva_if_no_rpu(struct dijun_vpu_hw_session *sess,
                                  uint32_t rpu_n,
                                  struct dijun_vpu_process_resp_v2 *resp)
{
    if (rpu_n == 0u && sess->dec_hdr_type == 2u && sess->last_cuva_len > 0u) {
        uint32_t cpy = (sess->last_cuva_len <= sizeof(sess->last_out_rpu))
                           ? sess->last_cuva_len
                           : (uint32_t)sizeof(sess->last_out_rpu);
        memcpy(sess->last_out_rpu, sess->last_cuva_data, cpy);
        sess->last_out_rpu_len = cpy;
        resp->rpu_len = cpy;
    }
}

static void dmta_dec_upsert_entry(uint8_t *pg, uint32_t key, const void *val, uint16_t len)
{
    if (!pg || !val || len == 0u || len > 2048u) return;
    uint32_t cnt = 0u, used = 0u;
    uint32_t res0 = __atomic_load_n((const uint32_t *)(const void *)(pg + 24u), __ATOMIC_ACQUIRE);
    /* Preserve trailing 64B immutable 'DMTM' modifier trailer at page offset 4032 when bit 1 is set */
    const uint32_t arena_cap = ((res0 & (1u << 1)) != 0u) ? 3616u : 3680u;
    if ((uint32_t)len > arena_cap) return;
    memcpy(&cnt, pg + 16u, 4u);
    memcpy(&used, pg + 20u, 4u);
    if (cnt > 32u) {
        cnt = 0u;
        used = 0u;
    }

    struct dmta_ent_raw {
        uint32_t key;
        uint16_t offset;
        uint16_t length;
        uint32_t flags;
    };
    struct dmta_ent_raw *ents = (struct dmta_ent_raw *)(void *)(pg + 32u);
    uint8_t *arena = pg + 32u + 32u * 12u;

    for (uint32_t i = 0u; i < cnt; i++) {
        if (ents[i].key == key && ents[i].flags == 1u &&
            ents[i].length >= len && (uint32_t)ents[i].offset <= arena_cap &&
            (uint32_t)len <= arena_cap - (uint32_t)ents[i].offset) {
            memcpy(arena + ents[i].offset, val, len);
            ents[i].length = len;
            for (uint32_t j = 0u; j < cnt; j++) {
                if (j != i && ents[j].key == key && ents[j].flags != 0u) {
                    ents[j].flags = 0u;
                    ents[j].length = 0u;
                }
            }
            return;
        }
    }

    uint32_t aligned_used = 0u;
    int need_compact = 1;
    if (used <= arena_cap) {
        aligned_used = (used + 3u) & ~3u;
        if (aligned_used <= arena_cap && (uint32_t)len <= arena_cap - aligned_used) {
            need_compact = 0;
        }
    }

    uint8_t scratch[3680];
    struct dmta_ent_raw new_entries[32];
    if (need_compact) {
        memset(scratch, 0, arena_cap);
        uint32_t nused = 0u;
        for (uint32_t i = 0u; i < cnt; i++) {
            new_entries[i] = ents[i];
            if (new_entries[i].key == key) {
                new_entries[i].flags = 0u;
                new_entries[i].length = 0u;
                continue;
            }
            uint32_t eo = (uint32_t)new_entries[i].offset;
            uint32_t el = (uint32_t)new_entries[i].length;
            uint32_t aoff = (nused + 3u) & ~3u;
            if (new_entries[i].flags == 1u && el > 0u &&
                eo <= arena_cap && el <= arena_cap - eo &&
                aoff <= arena_cap && el <= arena_cap - aoff) {
                memcpy(scratch + aoff, arena + eo, el);
                new_entries[i].offset = (uint16_t)aoff;
                nused = aoff + el;
            } else {
                new_entries[i].flags = 0u;
                new_entries[i].length = 0u;
            }
        }
        aligned_used = (nused + 3u) & ~3u;
        if (aligned_used > arena_cap || (uint32_t)len > arena_cap - aligned_used) {
            return;
        }
    } else {
        for (uint32_t i = 0u; i < cnt; i++) {
            new_entries[i] = ents[i];
            if (new_entries[i].key == key) {
                new_entries[i].flags = 0u;
                new_entries[i].length = 0u;
            }
        }
    }

    uint32_t slot = cnt;
    for (uint32_t i = 0u; i < cnt; i++) {
        if (new_entries[i].flags == 0u) {
            slot = i;
            break;
        }
    }
    if (slot >= 32u) return;

    if (need_compact && aligned_used > 0u) {
        memcpy(arena, scratch, aligned_used);
    }
    memcpy(arena + aligned_used, val, len);
    if (cnt > 0u) {
        memcpy(ents, new_entries, (size_t)cnt * sizeof(new_entries[0]));
    }
    ents[slot].key = key;
    ents[slot].offset = (uint16_t)aligned_used;
    ents[slot].length = len;
    ents[slot].flags = 1u;
    if (slot == cnt) cnt++;
    used = aligned_used + len;
    memcpy(pg + 16u, &cnt, 4u);
    memcpy(pg + 20u, &used, 4u);
}

#define DMTA_KEY_DIJUN_SLICE_H 0x444A5348u /* "DJSH": 4B uint32_t output slice_height */
#define DMTA_KEY_DYN_HDR_ROUTE    0x444F5652u /* "DOVR": 8B {u32 profile, u32 route} */

static void dmta_dec_clear_entry(uint8_t *pg, uint32_t key)
{
    uint32_t cnt = 0u;
    memcpy(&cnt, pg + 16u, 4u);
    if (cnt > 32u) cnt = 32u;
    struct dmta_ent_raw {
        uint32_t key;
        uint16_t offset;
        uint16_t length;
        uint32_t flags;
    };
    struct dmta_ent_raw *ents = (struct dmta_ent_raw *)(void *)(pg + 32u);
    for (uint32_t i = 0u; i < cnt; i++) {
        if (ents[i].key == key && ents[i].flags != 0u) {
            ents[i].flags = 0u;
            ents[i].length = 0u;
        }
    }
}

static uint32_t dec_rpu_get_bits(const uint8_t *bits, size_t total_bits, size_t *bp, unsigned n)
{
    if (n == 0u || *bp + n > total_bits) return 0u;
    uint32_t v = 0u;
    for (unsigned i = 0u; i < n; i++) {
        size_t p = (*bp)++;
        v = (v << 1) | ((bits[p >> 3] >> (7u - (p & 7u))) & 1u);
    }
    return v;
}

static uint32_t dec_rpu_get_ue(const uint8_t *bits, size_t total_bits, size_t *bp)
{
    unsigned z = 0u;
    while (*bp < total_bits && dec_rpu_get_bits(bits, total_bits, bp, 1u) == 0u) {
        z++;
        if (z > 24u) return 0u;
    }
    if (z == 0u) return 0u;
    return ((1u << z) - 1u) + dec_rpu_get_bits(bits, total_bits, bp, z);
}

static uint32_t dec_classify_dyn_hdr_rpu_nal62(const uint8_t *buf, size_t len, uint32_t *out_profile)
{
    if (out_profile) *out_profile = 0u;
    if (!buf || len < 7u) return 2u;
    size_t pos = 0u;
    if (len >= 4u && buf[0] == 0u && buf[1] == 0u && buf[2] == 0u && buf[3] == 1u) pos = 4u;
    else if (len >= 3u && buf[0] == 0u && buf[1] == 0u && buf[2] == 1u) pos = 3u;
    if (pos + 2u < len && (((buf[pos] >> 1) & 0x3Fu) == 62u)) pos += 2u;
    uint8_t rbsp[32];
    size_t rn = 0u;
    unsigned zeros = 0u;
    for (size_t i = pos; i < len && rn < sizeof(rbsp); i++) {
        uint8_t b = buf[i];
        if (zeros >= 2u && b == 0x03u) {
            zeros = 0u;
            continue;
        }
        rbsp[rn++] = b;
        zeros = (b == 0u) ? (zeros + 1u) : 0u;
    }
    if (rn < 5u || rbsp[0] != 0x19u) return 2u;
    const uint8_t *bits = rbsp + 1u;
    size_t total_bits = (rn - 1u) * 8u;
    size_t bp = 0u;
    uint32_t rpu_type = dec_rpu_get_bits(bits, total_bits, &bp, 6u);
    uint32_t rpu_fmt = dec_rpu_get_bits(bits, total_bits, &bp, 11u);
    if (rpu_type != 2u) return 2u;
    uint32_t vdr_prof = dec_rpu_get_bits(bits, total_bits, &bp, 4u);
    (void)dec_rpu_get_bits(bits, total_bits, &bp, 4u);
    uint32_t seq_pres = dec_rpu_get_bits(bits, total_bits, &bp, 1u);
    if (vdr_prof == 0u) {
        if (out_profile) *out_profile = 5u;
        return 2u;
    }
    uint32_t ext_map_04 = 0u;
    uint32_t disable_residual = (vdr_prof == 1u) ? 0u : 1u;
    if (seq_pres != 0u) {
        (void)dec_rpu_get_bits(bits, total_bits, &bp, 1u);
        uint32_t coef_type = dec_rpu_get_bits(bits, total_bits, &bp, 2u);
        if (coef_type == 0u) (void)dec_rpu_get_ue(bits, total_bits, &bp);
        (void)dec_rpu_get_bits(bits, total_bits, &bp, 2u);
        (void)dec_rpu_get_bits(bits, total_bits, &bp, 1u);
        if ((rpu_fmt & 0x700u) == 0u) {
            (void)dec_rpu_get_ue(bits, total_bits, &bp);
            uint32_t el_raw = dec_rpu_get_ue(bits, total_bits, &bp);
            (void)dec_rpu_get_ue(bits, total_bits, &bp);
            ext_map_04 = (el_raw >> 4u) & 0x1Fu;
            (void)dec_rpu_get_bits(bits, total_bits, &bp, 1u);
            (void)dec_rpu_get_bits(bits, total_bits, &bp, 3u);
            (void)dec_rpu_get_bits(bits, total_bits, &bp, 1u);
            disable_residual = dec_rpu_get_bits(bits, total_bits, &bp, 1u);
        }
    }
    if (vdr_prof == 1u) {
        if (disable_residual == 0u) {
            if (out_profile) *out_profile = 71u;
            return 2u;
        }
        if (out_profile) *out_profile = 70u;
        return 1u;
    }
    if (vdr_prof == 2u) {
        if (out_profile) *out_profile = (ext_map_04 == 4u) ? 84u : 81u;
        return 1u;
    }
    return 2u;
}

static void write_dec_dmta_v4_page(const struct dijun_vpu_hw_session *sess,
                                   uint32_t out_fmt,
                                   uint8_t *pg,
                                   uint32_t crop_x, uint32_t crop_y,
                                   uint32_t crop_w, uint32_t crop_h,
                                   uint32_t slice_h)
{
    if (!sess || !pg) return;
    int is_p010 = dijun_vpu_fmt_is_p010(out_fmt) ? 1 : 0;
    int need_geom_dmta = ((slice_h > 0u && slice_h != crop_h) || crop_x != 0u || crop_y != 0u) ? 1 : 0;
    uint32_t cur_magic = __atomic_load_n((const uint32_t *)(const void *)(pg + 0u), __ATOMIC_ACQUIRE);
    if (!sess->dec_vui_present && sess->dec_hdr_type == 0u && !is_p010 &&
        !need_geom_dmta && sess->last_out_rpu_len == 0u && cur_magic != 0x444D5441u) {
        return;
    }

    uint32_t cur_ver = __atomic_load_n((const uint32_t *)(const void *)(pg + 4u), __ATOMIC_ACQUIRE);
    uint32_t cur_seq = 0u;
    if (cur_magic != 0x444D5441u || cur_ver != 4u) {
        memset(pg, 0, 4096u);
        uint32_t v4 = 4u, r0 = 1u;
        memcpy(pg + 4u, &v4, 4u);
        memcpy(pg + 24u, &r0, 4u);
    } else {
        cur_seq = __atomic_load_n((const uint32_t *)(const void *)(pg + 12u), __ATOMIC_ACQUIRE);
    }

    uint32_t seq_odd = (cur_seq & ~1u) + 1u;
    uint32_t seq_even = seq_odd + 1u;
    __atomic_store_n((uint32_t *)(void *)(pg + 8u), 1u, __ATOMIC_RELEASE);
    __atomic_store_n((uint32_t *)(void *)(pg + 12u), seq_odd, __ATOMIC_RELEASE);

    uint32_t prim = is_p010 ? 4u : 1u;
    uint32_t trans = is_p010 ? 5u : 1u;
    uint32_t mat = is_p010 ? 4u : 1u;
    uint32_t rng = 2u;
    if (sess->dec_vui_present) {
        if (sess->dec_vui_primaries == 9u) prim = 4u;
        else if (sess->dec_vui_primaries == 1u) prim = 1u;
        else if (sess->dec_vui_primaries == 5u) prim = 2u;
        else if (sess->dec_vui_primaries == 6u || sess->dec_vui_primaries == 7u) prim = 3u;
        else if (sess->dec_vui_primaries == 12u) prim = 6u;

        if (sess->dec_vui_transfer == 18u) trans = 5u;
        else if (sess->dec_vui_transfer == 16u) trans = 4u;
        else if (sess->dec_vui_transfer == 13u) trans = 2u;
        else if (sess->dec_vui_transfer == 1u || sess->dec_vui_transfer == 6u ||
                 sess->dec_vui_transfer == 14u || sess->dec_vui_transfer == 15u) trans = 1u;

        if (sess->dec_vui_matrix == 9u || sess->dec_vui_matrix == 10u) mat = 4u;
        else if (sess->dec_vui_matrix == 1u) mat = 1u;
        else if (sess->dec_vui_matrix == 5u) mat = 2u;
        else if (sess->dec_vui_matrix == 6u || sess->dec_vui_matrix == 7u) mat = 3u;

        rng = sess->dec_vui_full_range ? 1u : 2u;
    }

    uint32_t dprof = 0u;
    uint32_t droute = 0u;
    int has_dyn_hdr_rpu = (sess->last_out_is_dyn_hdr_rpu != 0u) ? 1 : 0;
    if (has_dyn_hdr_rpu) {
        if (sess->last_out_rpu_len > 0u) {
            size_t clen = (sess->last_out_rpu_len <= sizeof(sess->last_out_rpu))
                              ? (size_t)sess->last_out_rpu_len
                              : sizeof(sess->last_out_rpu);
            droute = dec_classify_dyn_hdr_rpu_nal62(sess->last_out_rpu, clen, &dprof);
        } else {
            droute = 2u;
        }
        if (dprof == 5u) {
            /* Profile 5 is IPT-PQ-C2 full-range; never advertise BT.2020 PQ direct HDR10 */
            rng = 1u;
        } else if (dprof == 84u) {
            prim = 4u;
            trans = 5u;
            mat = 4u;
        }
    }

    uint32_t cs_info[4] = { prim, trans, mat, rng };
    uint32_t cs_type = prim | (trans << 8) | (mat << 16) | (rng << 21);
    uint32_t hdr_t = (has_dyn_hdr_rpu && (dprof == 5u || droute == 2u)) ? 0u
                   : (sess->dec_hdr_type == 2u) ? 2u
                   : (sess->dec_hdr_type == 1u) ? 1u
                   : ((is_p010 && (trans == 4u || trans == 5u)) ? 1u : 0u);

    dmta_dec_upsert_entry(pg, 1u, cs_info, (uint16_t)sizeof(cs_info));
    dmta_dec_upsert_entry(pg, 2u, &cs_type, 4u);
    dmta_dec_upsert_entry(pg, 3u, &hdr_t, 4u);
    if (has_dyn_hdr_rpu) {
        uint32_t route_rec[2] = { dprof, droute };
        dmta_dec_upsert_entry(pg, DMTA_KEY_DYN_HDR_ROUTE, route_rec, (uint16_t)sizeof(route_rec));
        if (droute == 1u && sess->last_out_rpu_len > 0u && sess->last_out_rpu_len <= 2048u) {
            dmta_dec_upsert_entry(pg, 6u, sess->last_out_rpu, (uint16_t)sess->last_out_rpu_len);
        } else {
            /* MOD11-W2: Profile 5 (IPT-PQ-C2) & Profile 7 FEL never enter DPU direct scanout */
            dmta_dec_clear_entry(pg, 6u);
        }
    } else if (sess->last_out_rpu_len > 0u && sess->last_out_rpu_len <= 2048u) {
        dmta_dec_clear_entry(pg, DMTA_KEY_DYN_HDR_ROUTE);
        dmta_dec_clear_entry(pg, 6u);
        uint32_t mkey = (hdr_t == 2u) ? 5u : 4u;
        dmta_dec_upsert_entry(pg, mkey, sess->last_out_rpu, (uint16_t)sess->last_out_rpu_len);
    } else if (hdr_t == 2u && sess->last_cuva_len > 0u && sess->last_cuva_len <= 2048u) {
        dmta_dec_clear_entry(pg, DMTA_KEY_DYN_HDR_ROUTE);
        dmta_dec_clear_entry(pg, 6u);
        dmta_dec_upsert_entry(pg, 5u, sess->last_cuva_data, (uint16_t)sess->last_cuva_len);
    } else {
        dmta_dec_clear_entry(pg, DMTA_KEY_DYN_HDR_ROUTE);
        dmta_dec_clear_entry(pg, 6u);
    }
    if (crop_w >= 16u && crop_h >= 16u) {
        int32_t rect[4] = { (int32_t)crop_x, (int32_t)crop_y, (int32_t)crop_w, (int32_t)crop_h };
        dmta_dec_upsert_entry(pg, 7u, rect, (uint16_t)sizeof(rect));
    }
    if (slice_h >= 16u) {
        dmta_dec_upsert_entry(pg, DMTA_KEY_DIJUN_SLICE_H, &slice_h, 4u);
    }

    __atomic_store_n((uint32_t *)(void *)(pg + 0u), 0x444D5441u, __ATOMIC_RELEASE);
    __atomic_store_n((uint32_t *)(void *)(pg + 12u), seq_even, __ATOMIC_RELEASE);
    __atomic_store_n((uint32_t *)(void *)(pg + 8u), 0u, __ATOMIC_RELEASE);
}

static void write_dec_dmta_v4_tail_map(const struct dijun_vpu_hw_session *sess,
                                       uint32_t out_fmt,
                                       uint8_t *map_base, size_t map_sz,
                                       size_t payload_bytes,
                                       uint32_t crop_x, uint32_t crop_y,
                                       uint32_t crop_w, uint32_t crop_h,
                                       uint32_t slice_h)
{
    if (!map_base || map_sz < 8192u || (map_sz & 4095u) != 0u) return;
    size_t aligned_payload = (payload_bytes + 4095u) & ~4095u;
    if (aligned_payload < 4096u) aligned_payload = 4096u;
    if (map_sz < aligned_payload + 4096u) return;
    write_dec_dmta_v4_page(sess, out_fmt, map_base + (map_sz - 4096u),
                           crop_x, crop_y, crop_w, crop_h, slice_h);
}

static void write_dec_dmta_v4_tail_fd(const struct dijun_vpu_hw_session *sess,
                                      uint32_t out_fmt,
                                      int fd, size_t payload_bytes,
                                      uint32_t crop_x, uint32_t crop_y,
                                      uint32_t crop_w, uint32_t crop_h,
                                      uint32_t slice_h)
{
    if (!sess || fd < 0) return;
    int is_p010 = dijun_vpu_fmt_is_p010(out_fmt) ? 1 : 0;
    if (!sess->dec_vui_present && sess->dec_hdr_type == 0u && !is_p010 &&
        sess->last_out_rpu_len == 0u) return;
    struct stat sb;
    if (fstat(fd, &sb) != 0 || sb.st_size < 8192) return;
    size_t tot_sz = (size_t)sb.st_size;
    if ((tot_sz & 4095u) != 0u) return;
    size_t aligned_payload = (payload_bytes + 4095u) & ~4095u;
    if (aligned_payload < 4096u) aligned_payload = 4096u;
    if (tot_sz < aligned_payload + 4096u) return;
    void *mp = mmap(NULL, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED,
                    fd, (off_t)(tot_sz - 4096u));
    if (mp == MAP_FAILED) return;
    dijun_vpu_dmabuf_sync(fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
    write_dec_dmta_v4_page(sess, out_fmt, (uint8_t *)mp, crop_x, crop_y, crop_w, crop_h, slice_h);
    dijun_vpu_dmabuf_sync(fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
    munmap(mp, 4096u);
}

/* BUG-GFX-05: Persistent 4KB DMTA v4 tail mapping per ext_out_pool slot (zero dup/fstat/mmap/munmap/close per frame) */
static void write_dec_dmta_v4_slot_cached(struct dijun_vpu_hw_session *sess,
                                          struct dijun_ext_out_slot *sl,
                                          uint32_t out_fmt,
                                          size_t payload_bytes,
                                          uint32_t crop_x, uint32_t crop_y,
                                          uint32_t crop_w, uint32_t crop_h,
                                          uint32_t slice_h)
{
    if (!sess || !sl) return;
    int is_p010 = dijun_vpu_fmt_is_p010(out_fmt) ? 1 : 0;
    int need_geom_dmta = ((slice_h > 0u && slice_h != crop_h) || crop_x != 0u || crop_y != 0u) ? 1 : 0;
    if (!sess->dec_vui_present && sess->dec_hdr_type == 0u && !is_p010 &&
        !need_geom_dmta && sess->last_out_rpu_len == 0u && sl->dmta_map == NULL) {
        return;
    }

    uint64_t rpu_hash = fnv1a_hash64(sess->last_out_rpu, sess->last_out_rpu_len);

    pthread_mutex_lock(&sess->buf_mu);
    if (sl->state != EXT_BUF_OWNED_BY_CLIENT || sl->local_fd < 0) {
        pthread_mutex_unlock(&sess->buf_mu);
        return;
    }
    /* F5 P0-2: Skip DMTA rewrite & whole-buffer DMA_BUF_IOCTL_SYNC when metadata is unchanged! */
    if (sl->dmta_valid &&
        sl->dmta_out_fmt == out_fmt &&
        sl->dmta_vui_present == sess->dec_vui_present &&
        sl->dmta_vui_primaries == sess->dec_vui_primaries &&
        sl->dmta_vui_transfer == sess->dec_vui_transfer &&
        sl->dmta_vui_matrix == sess->dec_vui_matrix &&
        sl->dmta_vui_full_range == sess->dec_vui_full_range &&
        sl->dmta_hdr_type == sess->dec_hdr_type &&
        sl->dmta_is_dyn_hdr_rpu == sess->last_out_is_dyn_hdr_rpu &&
        sl->dmta_crop_x == crop_x &&
        sl->dmta_crop_y == crop_y &&
        sl->dmta_crop_w == crop_w &&
        sl->dmta_crop_h == crop_h &&
        sl->dmta_slice_h == slice_h &&
        sl->dmta_rpu_len == sess->last_out_rpu_len &&
        sl->dmta_rpu_hash == rpu_hash) {
        pthread_mutex_unlock(&sess->buf_mu);
        return;
    }
    if (!sl->dmta_map) {
        struct stat sb;
        if (fstat(sl->local_fd, &sb) == 0 && sb.st_size >= 8192) {
            size_t tot_sz = (size_t)sb.st_size;
            size_t aligned_payload = (payload_bytes + 4095u) & ~4095u;
            if (aligned_payload < 4096u) aligned_payload = 4096u;
            if ((tot_sz & 4095u) == 0u && tot_sz >= aligned_payload + 4096u) {
                void *mp = mmap(NULL, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED,
                                sl->local_fd, (off_t)(tot_sz - 4096u));
                if (mp != MAP_FAILED) {
                    sl->dmta_map = (uint8_t *)mp;
                }
            }
        }
    }
    if (sl->dmta_map) {
        const struct dijun_vpu_sys_ops *sops = sess->ctx ? &sess->ctx->sys_ops : NULL;
        dijun_vpu_dmabuf_sync_with_ops(sops, sl->local_fd,
                                       DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        write_dec_dmta_v4_page(sess, out_fmt, sl->dmta_map, crop_x, crop_y, crop_w, crop_h, slice_h);
        dijun_vpu_dmabuf_sync_with_ops(sops, sl->local_fd,
                                       DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        sl->dmta_valid = 1u;
        sl->dmta_out_fmt = out_fmt;
        sl->dmta_vui_present = sess->dec_vui_present;
        sl->dmta_vui_primaries = sess->dec_vui_primaries;
        sl->dmta_vui_transfer = sess->dec_vui_transfer;
        sl->dmta_vui_matrix = sess->dec_vui_matrix;
        sl->dmta_vui_full_range = sess->dec_vui_full_range;
        sl->dmta_hdr_type = sess->dec_hdr_type;
        sl->dmta_is_dyn_hdr_rpu = sess->last_out_is_dyn_hdr_rpu;
        sl->dmta_crop_x = crop_x;
        sl->dmta_crop_y = crop_y;
        sl->dmta_crop_w = crop_w;
        sl->dmta_crop_h = crop_h;
        sl->dmta_slice_h = slice_h;
        sl->dmta_rpu_len = sess->last_out_rpu_len;
        sl->dmta_rpu_hash = rpu_hash;
    }
    pthread_mutex_unlock(&sess->buf_mu);
}

static void maybe_peek_next_pic(struct dijun_vpu_hw_session *sess,
                                int is_eos, int multi_subframe,
                                struct dijun_vpu_process_resp_v2 *resp)
{
    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    (void)multi_subframe;
    if (sess->pending_res_reconfig == 1) {
        resp->out_flags |= DIJUN_VPU_FLAG_MORE_OUTPUT;
        return;
    }
    if ((is_eos || sess->hw_dec_in_flight > 0u) &&
        !sess->has_eos_peek_pic && ctx && ctx->hw_ops.vcdec_next_picture) {
        memset(sess->eos_peek_pic, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
        if (ctx->hw_ops.vcdec_next_picture(sess->hw_dec_inst, sess->eos_peek_pic,
                                           is_eos ? 1u : 0u) == DIJUN_VCDEC_PIC_RDY) {
            sess->has_eos_peek_pic = 1;
            resp->out_flags |= DIJUN_VPU_FLAG_MORE_OUTPUT;
            return;
        }
        if (is_eos) {
            sess->hw_dec_in_flight = 0u;
        }
    }
    if (sess->has_eos_peek_pic) {
        resp->out_flags |= DIJUN_VPU_FLAG_MORE_OUTPUT;
    } else if (is_eos) {
        resp->out_flags |= DIJUN_VPU_FLAG_EOS;
    }
}

static void fill_yuv_row_pad(uint8_t *row_end, size_t pad_bytes, int is_p010, int is_chroma)
{
    if (!row_end || pad_bytes == 0u) return;
    if (!is_p010) {
        memset(row_end, is_chroma ? 128 : 16, pad_bytes);
        return;
    }
    uint16_t val = is_chroma ? (uint16_t)(512u << 6) : (uint16_t)(64u << 6);
    size_t n16 = pad_bytes / 2u;
    for (size_t i = 0u; i < n16; i++) {
        memcpy(row_end + i * 2u, &val, sizeof(val));
    }
    if ((pad_bytes & 1u) != 0u) {
        row_end[pad_bytes - 1u] = 0u;
    }
}

/* MOD04-DOUYIN: Defensive bounds-checked in-place row repack when VC9000D PPU0 reports
 * pstride/pstride_ch different from registered BufferHandle slot_sb on a linear semi-planar
 * 420 surface (NV12/NV21/P010/P010_VU). Returns 0 on success with *out_dst_sh & *out_filled
 * populated, or -errno (fail-closed) when unmapped/unsupported/OOB so skewed rows are never
 * silently delivered. */
static int repack_ext_slot_stride_inplace(const struct dijun_vpu_hw_ctx *ctx,
                                          int local_fd, uint32_t slot_size,
                                          uint32_t out_cf,
                                          uint32_t pw, uint32_t ph,
                                          uint32_t vis_h,
                                          uint32_t src_sb, uint32_t src_csb_in,
                                          uint32_t dst_sb,
                                          uint64_t src_uv_off_in,
                                          uint32_t src_sh,
                                          uint32_t *out_dst_sh,
                                          uint32_t *out_filled)
{
    int is_sp_8 = (out_cf == DIJUN_VPU_FMT_NV12 || out_cf == DIJUN_VPU_FMT_NV21) ? 1 : 0;
    int is_sp_10 = dijun_vpu_fmt_is_p010(out_cf) ? 1 : 0;
    if ((!is_sp_8 && !is_sp_10) || local_fd < 0 || slot_size == 0u ||
        pw == 0u || ph == 0u || pw > 16384u || ph > 16384u ||
        src_sb == 0u || dst_sb == 0u || src_sb > 65536u || dst_sb > 65536u ||
        src_csb_in > 65536u || src_sh == 0u || src_sh > 16384u) {
        return -EINVAL;
    }
    /* Support compact VP9/AV1 layouts (e.g. 1440x810 with seq_h=816 where chroma starts at 810). */
    uint32_t eff_copy_h = ph;
    if (src_sh < ph) {
        if (vis_h >= 16u && src_sh >= vis_h && (ph - src_sh) <= 16u && (src_sh & 1u) == 0u) {
            eff_copy_h = src_sh;
        } else {
            return -EINVAL;
        }
    }
    uint64_t bpp = is_sp_10 ? 2ULL : 1ULL;
    uint64_t even_pw = ((uint64_t)pw + 1ULL) & ~1ULL;
    uint64_t row_bytes = even_pw * bpp;
    uint64_t src_csb = (src_csb_in > 0u) ? (uint64_t)src_csb_in : (uint64_t)src_sb;
    if (row_bytes == 0u || (uint64_t)src_sb < row_bytes || src_csb < row_bytes ||
        (uint64_t)dst_sb < row_bytes) {
        return -EINVAL;
    }

    struct stat st;
    if (fstat(local_fd, &st) != 0 || st.st_size <= 0 || (uint64_t)st.st_size < (uint64_t)slot_size) {
        return -EIO;
    }
    size_t map_len = (size_t)slot_size;
    void *raw = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, local_fd, 0);
    if (raw == MAP_FAILED || !raw) {
        return -EIO;
    }
    uint8_t *base = (uint8_t *)raw;
    const struct dijun_vpu_sys_ops *sops = ctx ? &ctx->sys_ops : NULL;
    dijun_vpu_dmabuf_sync_with_ops(sops, local_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_RW);

    uint64_t pixel_cap = (uint64_t)map_len;
    if (pixel_cap >= 4096ULL && dijun_vpu_has_dmta_tail(base, map_len)) {
        pixel_cap -= 4096ULL;
    }
    uint64_t uv_rows = ((uint64_t)eff_copy_h + 1ULL) / 2ULL;
    uint64_t src_y_end = (uint64_t)src_sb * (uint64_t)eff_copy_h;
    uint64_t src_uv_off = (src_uv_off_in >= src_y_end)
                              ? src_uv_off_in
                              : ((uint64_t)src_sb * (uint64_t)src_sh);
    uint64_t src_uv_end = src_uv_off + src_csb * uv_rows;
    if (src_uv_off < src_y_end || src_uv_end < src_uv_off || src_uv_end > pixel_cap) {
        dijun_vpu_dmabuf_sync_with_ops(sops, local_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_RW);
        munmap(raw, map_len);
        return -ENOSPC;
    }

    uint32_t dst_sh = src_sh;
    uint64_t dst_uv_off = (uint64_t)dst_sb * (uint64_t)dst_sh;
    uint64_t dst_filled = dst_uv_off + (uint64_t)dst_sb * (((uint64_t)dst_sh + 1ULL) / 2ULL);
    if (dst_filled < dst_uv_off || dst_filled > pixel_cap) {
        if (eff_copy_h < src_sh) {
            dst_sh = eff_copy_h;
            dst_uv_off = (uint64_t)dst_sb * (uint64_t)dst_sh;
            dst_filled = dst_uv_off + (uint64_t)dst_sb * (((uint64_t)dst_sh + 1ULL) / 2ULL);
        }
    }
    if (dst_filled < dst_uv_off || dst_filled > pixel_cap || dst_filled > (uint64_t)UINT32_MAX ||
        dst_uv_off + (uint64_t)dst_sb * uv_rows > pixel_cap) {
        dijun_vpu_dmabuf_sync_with_ops(sops, local_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_RW);
        munmap(raw, map_len);
        return -ENOSPC;
    }

    size_t pad_bytes = (size_t)((uint64_t)dst_sb - row_bytes);
    int rc = 0;
    if ((uint64_t)dst_sb >= (uint64_t)src_sb && (uint64_t)dst_sb >= src_csb &&
        dst_uv_off >= src_uv_off && dst_uv_off >= src_y_end) {
        /* Pure overlap-free expansion: UV bottom-to-top, then Y bottom-to-top. */
        if (src_csb != (uint64_t)dst_sb || dst_uv_off != src_uv_off) {
            for (uint64_t r = uv_rows; r-- > 0ULL; ) {
                uint8_t *dst_r = base + dst_uv_off + r * (uint64_t)dst_sb;
                const uint8_t *src_r = base + src_uv_off + r * src_csb;
                memmove(dst_r, src_r, (size_t)row_bytes);
                fill_yuv_row_pad(dst_r + row_bytes, pad_bytes, is_sp_10, 1);
            }
        }
        if (src_sb != dst_sb) {
            for (uint64_t r = (uint64_t)eff_copy_h; r-- > 0ULL; ) {
                uint8_t *dst_r = base + r * (uint64_t)dst_sb;
                const uint8_t *src_r = base + r * (uint64_t)src_sb;
                memmove(dst_r, src_r, (size_t)row_bytes);
                fill_yuv_row_pad(dst_r + row_bytes, pad_bytes, is_sp_10, 0);
            }
        }
    } else if ((uint64_t)dst_sb <= (uint64_t)src_sb && (uint64_t)dst_sb <= src_csb &&
               dst_uv_off <= src_uv_off) {
        /* Pure overlap-free compaction: Y top-to-bottom, then UV top-to-bottom. */
        if (src_sb != dst_sb) {
            for (uint64_t r = 0ULL; r < (uint64_t)eff_copy_h; r++) {
                uint8_t *dst_r = base + r * (uint64_t)dst_sb;
                const uint8_t *src_r = base + r * (uint64_t)src_sb;
                memmove(dst_r, src_r, (size_t)row_bytes);
                fill_yuv_row_pad(dst_r + row_bytes, pad_bytes, is_sp_10, 0);
            }
        }
        if (src_csb != (uint64_t)dst_sb || dst_uv_off != src_uv_off) {
            for (uint64_t r = 0ULL; r < uv_rows; r++) {
                uint8_t *dst_r = base + dst_uv_off + r * (uint64_t)dst_sb;
                const uint8_t *src_r = base + src_uv_off + r * src_csb;
                memmove(dst_r, src_r, (size_t)row_bytes);
                fill_yuv_row_pad(dst_r + row_bytes, pad_bytes, is_sp_10, 1);
            }
        }
    } else {
        /* Mixed asymmetric direction (e.g. Y expands while UV shrinks or dst_uv_off crosses). */
        if (src_uv_end > (64ULL * 1024ULL * 1024ULL)) {
            rc = -ENOMEM;
        } else {
            uint8_t *tmp = (uint8_t *)malloc((size_t)src_uv_end);
            if (!tmp) {
                rc = -ENOMEM;
            } else {
                memcpy(tmp, base, (size_t)src_uv_end);
                for (uint64_t r = 0ULL; r < (uint64_t)eff_copy_h; r++) {
                    uint8_t *dst_r = base + r * (uint64_t)dst_sb;
                    memcpy(dst_r, tmp + r * (uint64_t)src_sb, (size_t)row_bytes);
                    fill_yuv_row_pad(dst_r + row_bytes, pad_bytes, is_sp_10, 0);
                }
                for (uint64_t r = 0ULL; r < uv_rows; r++) {
                    uint8_t *dst_r = base + dst_uv_off + r * (uint64_t)dst_sb;
                    memcpy(dst_r, tmp + src_uv_off + r * src_csb, (size_t)row_bytes);
                    fill_yuv_row_pad(dst_r + row_bytes, pad_bytes, is_sp_10, 1);
                }
                free(tmp);
            }
        }
    }

    /* Zero/neutral-fill any inter-plane padding rows between eff_copy_h and dst_sh cleanly. */
    if (rc == 0 && dst_sh > eff_copy_h) {
        size_t y_gap = (size_t)((uint64_t)(dst_sh - eff_copy_h) * (uint64_t)dst_sb);
        fill_yuv_row_pad(base + (uint64_t)eff_copy_h * (uint64_t)dst_sb, y_gap, is_sp_10, 0);
    }
    if (rc == 0) {
        uint64_t dst_uv_rows = ((uint64_t)dst_sh + 1ULL) / 2ULL;
        if (dst_uv_rows > uv_rows) {
            size_t uv_gap = (size_t)((dst_uv_rows - uv_rows) * (uint64_t)dst_sb);
            fill_yuv_row_pad(base + dst_uv_off + uv_rows * (uint64_t)dst_sb, uv_gap, is_sp_10, 1);
        }
        if (out_dst_sh) *out_dst_sh = dst_sh;
        if (out_filled) *out_filled = (uint32_t)dst_filled;
    }
    dijun_vpu_dmabuf_sync_with_ops(sops, local_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_RW);
    munmap(raw, map_len);
    return rc;
}

static void discard_exact_pic_rings(struct dijun_vpu_hw_session *sess, uint32_t pic_id)
{
    if (!sess) return;
    for (uint32_t i = 0u; i < DIJUN_VPU_HW_RING_CAP; i++) {
        if (sess->pts_ring[i].valid && sess->pts_ring[i].pic_id == pic_id) {
            sess->pts_ring[i].valid = 0;
            sess->pts_ring[i].is_idr = 0;
        }
        if (sess->rpu_ring[i].valid && sess->rpu_ring[i].pic_id == pic_id) {
            sess->rpu_ring[i].valid = 0;
            sess->rpu_ring[i].len = 0u;
        }
    }
}

static int emit_decoded_pic_to_resp(struct dijun_vpu_hw_session *sess,
                                    const uint8_t *dec_pic,
                                    uint32_t req_w, uint32_t req_h,
                                    uint32_t dst_fmt, uint32_t hint_stride_b,
                                    uint8_t *out_map, size_t out_cap, size_t out_map_sz,
                                    int64_t fallback_pts, int is_eos,
                                    int multi_subframe,
                                    struct dijun_vpu_process_resp_v2 *resp)
{
    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    const void *luma_va = NULL, *chroma_va = NULL;
    uint64_t luma_ba = 0u, chroma_ba = 0u;
    uint32_t pw = 0u, ph = 0u, pstride = 0u, pstride_ch = 0u;
    uint32_t cx = 0u, cy = 0u, cw = 0u, ch = 0u, pic_id = 0u;

    parse_dec_pic_fields(dec_pic, sess, req_w, req_h,
                         &luma_va, &luma_ba, &chroma_va, &chroma_ba,
                         &pw, &ph, &pstride, &pstride_ch,
                         &cx, &cy, &cw, &ch, &pic_id);
    uint32_t hw_is_idr = 0u;
    memcpy(&hw_is_idr, dec_pic + DIJUN_VCDEC_PIC_OFF_IS_IDR, 4u);

    /* MOD04-R4: When PPU0 hardware crop already cropped the output buffer to
     * [hw_dec_ppu_crop_w x hw_dec_ppu_crop_h], zero sequence-level crop_x/y
     * from dec_pic so neither ext_pool DMTA/Mali nor internal DPB repack double-crops! */
    if (sess->hw_dec_ppu_crop_active && !sess->ext_afbc_active &&
        pw == sess->hw_dec_ppu_crop_w && ph == sess->hw_dec_ppu_crop_h) {
        cx = 0u;
        cy = 0u;
        cw = pw;
        ch = ph;
    }

    uint32_t vis_w = (cw >= 16u && cx + cw <= pw) ? cw : pw;
    uint32_t vis_h = (ch >= 16u && cy + ch <= ph) ? ch : ph;

    if (sess->ext_pool_mode) {
        struct dijun_ext_out_slot *sl = dijun_vpu_hw_mem_claim_decoded_slot(sess, luma_ba);
        if (!sl) {
            dijun_vpu_hw_logf(ctx,
                              "claim_decoded_slot miss: sid=%u codec=%u luma_ba=0x%llx active_gen=%u %ux%u",
                              sess->session_id, sess->codec_type,
                              (unsigned long long)luma_ba, sess->active_pool_gen, pw, ph);
            if (ctx->hw_ops.vcdec_pic_consumed) {
                (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
            }
            return -ENOENT;
        }
        uint32_t eff_cx = (cx < pw) ? (cx & ~1u) : 0u;
        uint32_t eff_cy = (cy < ph) ? (cy & ~1u) : 0u;
        int has_exp_crop = (cw >= 16u && ch >= 16u && eff_cx + cw <= pw && eff_cy + ch <= ph &&
                            (cw < pw || ch < ph || eff_cx > 0u || eff_cy > 0u)) ? 1 : 0;
        if (!has_exp_crop) {
            uint32_t ref_vis_w = (sess->hw_dec_vis_w >= 16u && pw == sess->hw_dec_seq_w &&
                                  sess->hw_dec_vis_w < pw) ? sess->hw_dec_vis_w : req_w;
            uint32_t ref_vis_h = (sess->hw_dec_vis_h >= 16u && ph == sess->hw_dec_seq_h &&
                                  sess->hw_dec_vis_h < ph) ? sess->hw_dec_vis_h : req_h;
            if (ref_vis_w >= 16u && vis_w > ref_vis_w && (vis_w - ref_vis_w) < 64u &&
                (vis_w == ((ref_vis_w + 63u) & ~63u) ||
                 vis_w == ((ref_vis_w + 15u) & ~15u) ||
                 vis_w == ((ref_vis_w + 7u) & ~7u))) {
                vis_w = ref_vis_w;
            }
            if (ref_vis_h >= 16u && vis_h > ref_vis_h && (vis_h - ref_vis_h) < 64u &&
                (vis_h == ((ref_vis_h + 63u) & ~63u) ||
                 vis_h == ((ref_vis_h + 15u) & ~15u) ||
                 vis_h == ((ref_vis_h + 7u) & ~7u))) {
                vis_h = ref_vis_h;
            }
        }
        uint32_t min_sh = vis_h;
        if (sess->hw_dec_vis_h >= 16u && sess->hw_dec_vis_h < min_sh &&
            ph >= sess->hw_dec_vis_h && (ph - sess->hw_dec_vis_h) <= 16u) {
            min_sh = sess->hw_dec_vis_h;
        }
        if (req_h >= 16u && req_h < min_sh &&
            ph >= req_h && (ph - req_h) <= 16u) {
            min_sh = req_h;
        }
        pthread_mutex_lock(&sess->buf_mu);
        memcpy(sl->saved_dec_pic, dec_pic, DIJUN_VCDEC_PIC_PPU_SIZE);
        uint32_t out_gen = sl->pool_gen;
        uint32_t out_bid = sl->buf_id;
        uint32_t out_sz = sl->size;
        uint32_t slot_sb = sl->stride_bytes;
        int slot_local_fd = sl->local_fd;
        uint32_t out_sb = pstride ? pstride : slot_sb;
        uint32_t out_sh = ph;
        uint64_t uv_off_ba = (chroma_ba > luma_ba) ? (chroma_ba - luma_ba) : 0ULL;
        if (!sess->ext_afbc_active && chroma_ba > luma_ba && out_sb > 0u) {
            uint64_t diff = chroma_ba - luma_ba;
            if ((diff % (uint64_t)out_sb) == 0u) {
                uint64_t calc_sh = diff / (uint64_t)out_sb;
                /* MOD04-R3: VP9/AV1 1440x810 report seq_h=816 while PPU0 packs chroma at
                 * visible height 810 (need_sz=1536*810*1.5=1,866,240). Accept exact even
                 * calc_sh down to visible height (within 16 rows of ph) so UV never shifts. */
                uint64_t max_sh = (uint64_t)(sl->slice_height > ph ? sl->slice_height : ph) + 64u;
                if (calc_sh >= (uint64_t)min_sh && calc_sh <= max_sh &&
                    (calc_sh >= (uint64_t)ph || (calc_sh & 1u) == 0u)) {
                    out_sh = (uint32_t)calc_sh;
                }
            }
        }
        uint32_t out_cf = sl->color_format;
        pthread_mutex_unlock(&sess->buf_mu);

        int did_stride_repack = 0;
        uint32_t repacked_bytes = 0u;
        uint32_t eff_src_sb = pstride ? pstride : slot_sb;
        if (!sess->ext_afbc_active && slot_sb > 0u &&
            ((pstride > 0u && pstride != slot_sb) ||
             (pstride_ch > 0u && pstride_ch != slot_sb))) {
            uint32_t new_sh = out_sh;
            int rprc = repack_ext_slot_stride_inplace(
                ctx, slot_local_fd, out_sz, out_cf, pw, ph, min_sh,
                eff_src_sb, pstride_ch, slot_sb, uv_off_ba, out_sh,
                &new_sh, &repacked_bytes);
            if (rprc == 0) {
                if (sess->dec_stride_mismatch_logs < 8u) {
                    sess->dec_stride_mismatch_logs++;
                    dijun_vpu_hw_logf(ctx,
                        "dec_stride_mismatch_repacked: sid=%u gen=%u bid=%u %ux%u ppu_sb=%u ppu_csb=%u -> slot_sb=%u sh=%u->%u filled=%u",
                        sess->session_id, out_gen, out_bid, pw, ph,
                        pstride, pstride_ch, slot_sb, out_sh, new_sh, repacked_bytes);
                }
                out_sb = slot_sb;
                out_sh = new_sh;
                uv_off_ba = (uint64_t)slot_sb * (uint64_t)new_sh;
                did_stride_repack = 1;
            } else {
                if (sess->dec_stride_mismatch_logs < 8u) {
                    sess->dec_stride_mismatch_logs++;
                    dijun_vpu_hw_logf(ctx,
                        "dec_stride_mismatch_fail: sid=%u gen=%u bid=%u %ux%u ppu_sb=%u ppu_csb=%u slot_sb=%u slot_sz=%u rc=%d",
                        sess->session_id, out_gen, out_bid, pw, ph,
                        pstride, pstride_ch, slot_sb, out_sz, rprc);
                }
                if (ctx->hw_ops.vcdec_pic_consumed) {
                    (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
                }
                pthread_mutex_lock(&sess->buf_mu);
                memset(sl->saved_dec_pic, 0, sizeof(sl->saved_dec_pic));
                sl->consumed_called = 1;
                sl->refcnt = 1u;
                if (sl->pool_gen == sess->active_pool_gen) {
                    sl->state = sl->in_hw_queue ? EXT_BUF_IN_DECODER : EXT_BUF_REGISTERED;
                } else {
                    sl->state = EXT_BUF_RETIRING;
                }
                pthread_mutex_unlock(&sess->buf_mu);
                discard_exact_pic_rings(sess, pic_id);
                if (sess->hw_dec_in_flight > 0u) sess->hw_dec_in_flight--;
                return -EIO;
            }
        }

        if (!sess->dec_layout_logged ||
            sess->dec_log_gen != out_gen ||
            sess->dec_log_pw != pw || sess->dec_log_ph != ph ||
            sess->dec_log_ppu_sb != pstride || sess->dec_log_ppu_csb != pstride_ch ||
            sess->dec_log_slot_sb != slot_sb || sess->dec_log_out_sh != out_sh ||
            sess->dec_log_vis_w != vis_w || sess->dec_log_vis_h != vis_h ||
            sess->dec_log_afbc != (uint32_t)(sess->ext_afbc_active ? 1u : 0u)) {
            sess->dec_layout_logged = 1u;
            sess->dec_log_gen = out_gen;
            sess->dec_log_pw = pw;
            sess->dec_log_ph = ph;
            sess->dec_log_ppu_sb = pstride;
            sess->dec_log_ppu_csb = pstride_ch;
            sess->dec_log_slot_sb = slot_sb;
            sess->dec_log_out_sh = out_sh;
            sess->dec_log_vis_w = vis_w;
            sess->dec_log_vis_h = vis_h;
            sess->dec_log_afbc = (uint32_t)(sess->ext_afbc_active ? 1u : 0u);
            dijun_vpu_hw_logf(ctx,
                "dec_layout: sid=%u codec=%u gen=%u %ux%u vis=%ux%u ppu_sb=%u ppu_csb=%u slot_sb=%u cfg_sb=%u out_sh=%u uv_off=%llu pp_crop=%u(%ux%u) afbc=%d repack=%d",
                sess->session_id, sess->codec_type, out_gen, pw, ph, vis_w, vis_h,
                pstride, pstride_ch, slot_sb, sess->stride_bytes, out_sh,
                (unsigned long long)uv_off_ba,
                sess->hw_dec_ppu_crop_active ? 1u : 0u,
                sess->hw_dec_ppu_crop_active ? sess->hw_dec_ppu_crop_w : 0u,
                sess->hw_dec_ppu_crop_active ? sess->hw_dec_ppu_crop_h : 0u,
                sess->ext_afbc_active ? 1 : 0, did_stride_repack);
        }

        if (sess->hw_dec_in_flight > 0u) sess->hw_dec_in_flight--;
        int ring_is_idr = 0;
        resp->timestamp_us = dijun_vpu_pts_ring_take_ex(sess, pic_id, fallback_pts, &ring_is_idr);
        uint32_t kf_flag = (hw_is_idr != 0u || ring_is_idr != 0) ? DIJUN_VPU_FLAG_KEYFRAME : 0u;
        uint32_t rpu_n = dijun_vpu_rpu_ring_take(sess, pic_id, sess->last_out_rpu, sizeof(sess->last_out_rpu));
        sess->last_out_rpu_len = rpu_n;
        sess->last_out_is_dyn_hdr_rpu = (rpu_n > 0u) ? 1u : 0u;
        resp->rpu_len = rpu_n;
        attach_cuva_if_no_rpu(sess, rpu_n, resp);

        {
            uint64_t pay_sh = (uint64_t)(out_sh ? out_sh : ph);
            uint64_t slot_pay64 = did_stride_repack
                                      ? (uint64_t)repacked_bytes
                                      : ((uint64_t)out_sb * pay_sh +
                                         (uint64_t)out_sb * ((pay_sh + 1ULL) / 2ULL));
            if (slot_pay64 > (uint64_t)out_sz) slot_pay64 = (uint64_t)out_sz;
            write_dec_dmta_v4_slot_cached(sess, sl, out_cf, (size_t)slot_pay64,
                                          eff_cx, eff_cy, vis_w, vis_h, out_sh);
        }

        resp->out_pool_gen = out_gen;
        resp->out_buf_id = out_bid;
        resp->out_bytes_written = did_stride_repack ? repacked_bytes : out_sz;
        resp->out_width = vis_w;
        resp->out_height = vis_h;
        resp->out_stride_bytes = out_sb;
        resp->out_slice_height = out_sh;
        resp->crop_x = eff_cx;
        resp->crop_y = eff_cy;
        resp->crop_w = vis_w;
        resp->crop_h = vis_h;
        resp->out_color_format = out_cf;
        resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
        resp->out_flags |= DIJUN_VPU_FLAG_ZEROCOPY_IOVA |
                           DIJUN_VPU_FLAG_EXT_POOL_MODE |
                           (did_stride_repack ? DIJUN_VPU_FLAG_STRIDE_REPACKED : 0u) |
                           kf_flag |
                           build_dec_hdr_wire_flags(sess) |
                           (sess->ext_afbc_active ? DIJUN_VPU_FLAG_AFBC_OUT : 0u) |
                           (rpu_n > 0u ? DIJUN_VPU_FLAG_RPU_ATTACHED : 0u);
        maybe_peek_next_pic(sess, is_eos, multi_subframe, resp);
        __atomic_fetch_add(&sess->dec_pics_emitted, 1ULL, __ATOMIC_RELAXED);
        __atomic_fetch_add(&ctx->zerocopy_dec_frames, 1u, __ATOMIC_RELAXED);
        return 0;
    }

    /* Internal DWL DPB + stride/crop repack mode */
    if (luma_va) {
        uintptr_t lva = (uintptr_t)luma_va;
        for (uint32_t i = 0u; i < sess->hw_dec_dpb_cnt && i < DIJUN_VPU_HW_MAX_DPB_BUFS; i++) {
            uintptr_t base = (uintptr_t)sess->hw_dec_dpb[i].virtual_address;
            size_t bsz = (size_t)(sess->hw_dec_dpb[i].size ? sess->hw_dec_dpb[i].size : sess->hw_dec_dpb_buf_sz);
            if (base != 0u && bsz > 0u && lva >= base && lva < base + bsz) {
                uintptr_t bend = base + bsz;
                uint32_t bpp = (dst_fmt == DIJUN_VPU_FMT_P010) ? 2u : 1u;
                uint32_t sy_sb = (pstride >= pw * bpp) ? pstride : dijun_vpu_aligned_stride_bytes(pw, dst_fmt);
                uint32_t sc_sb = (pstride_ch >= pw * bpp) ? pstride_ch : sy_sb;
                if (lva + (size_t)sy_sb * (size_t)ph > bend) {
                    if (ctx->hw_ops.vcdec_pic_consumed) {
                        (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
                    }
                    return -EFAULT;
                }
                if (chroma_va) {
                    uintptr_t cva = (uintptr_t)chroma_va;
                    if (cva < base || cva + (size_t)sc_sb * (size_t)((ph + 1u) / 2u) > bend) {
                        if (ctx->hw_ops.vcdec_pic_consumed) {
                            (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
                        }
                        return -EFAULT;
                    }
                }
                break;
            }
        }
    }

    uint32_t out_w = vis_w, out_h = vis_h, out_sb = 0u;
    size_t written = 0u;
    uint32_t out_fmt = dst_fmt;
    uint32_t fb_gen = 0u, fb_bid = 0u;
    int used_fallback_slot = 0;
    int fb_dup_fd = -1;
    int prc = -EINVAL;

    if (!out_map && sess->ext_fallback_active) {
        int fb_fd = -1;
        uint32_t fb_sz = 0u, fb_sb = 0u, fb_cf = dst_fmt;
        int arc = dijun_vpu_hw_mem_acquire_fallback_slot(sess, &fb_fd, &fb_gen, &fb_bid,
                                                        &fb_sz, &fb_sb, &fb_cf);
        if (arc != 0 || fb_fd < 0) {
            if (ctx->hw_ops.vcdec_pic_consumed) {
                (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
            }
            return (arc != 0) ? arc : -ENOSPC;
        }
        void *fb_map = NULL;
        size_t fb_map_sz = 0u;
        int mrc = map_fd_local(fb_fd, fb_sz ? fb_sz : 1u, PROT_READ | PROT_WRITE,
                               &fb_map, &fb_map_sz);
        if (mrc != 0 || !fb_map) {
            close(fb_fd);
            dijun_vpu_hw_mem_release_fallback_slot_on_err(sess, fb_gen, fb_bid);
            if (ctx->hw_ops.vcdec_pic_consumed) {
                (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
            }
            return (mrc != 0) ? mrc : -EIO;
        }
        size_t eff_cap = (fb_sz > 0u && (size_t)fb_sz <= fb_map_sz) ? (size_t)fb_sz : fb_map_sz;
        uint32_t eff_fmt = (fb_cf == DIJUN_VPU_FMT_NV12 || fb_cf == DIJUN_VPU_FMT_NV21 ||
                            fb_cf == DIJUN_VPU_FMT_P010) ? fb_cf : dst_fmt;
        uint32_t eff_hsb = (fb_sb >= 16u) ? fb_sb : hint_stride_b;
        dijun_vpu_dmabuf_sync(fb_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        prc = pack_hw_pic_to_surface((const uint8_t *)luma_va, (const uint8_t *)chroma_va,
                                     pw, ph, pstride, pstride_ch,
                                     cx, cy, cw, ch,
                                     req_w, req_h, eff_fmt, eff_hsb,
                                     (uint8_t *)fb_map, eff_cap, &out_w, &out_h, &out_sb, &written);
        dijun_vpu_dmabuf_sync(fb_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        munmap(fb_map, fb_map_sz);
        fb_dup_fd = fb_fd;
        if (ctx->hw_ops.vcdec_pic_consumed) {
            (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
        }
        if (prc != 0) {
            close(fb_dup_fd);
            dijun_vpu_hw_mem_release_fallback_slot_on_err(sess, fb_gen, fb_bid);
            return prc;
        }
        out_fmt = eff_fmt;
        used_fallback_slot = 1;
    } else {
        prc = pack_hw_pic_to_surface((const uint8_t *)luma_va, (const uint8_t *)chroma_va,
                                     pw, ph, pstride, pstride_ch,
                                     cx, cy, cw, ch,
                                     req_w, req_h, dst_fmt, hint_stride_b,
                                     out_map, out_cap, &out_w, &out_h, &out_sb, &written);
        if (ctx->hw_ops.vcdec_pic_consumed) {
            (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, (void *)(uintptr_t)dec_pic);
        }
        if (prc != 0) return prc;
    }

    if (sess->hw_dec_in_flight > 0u) sess->hw_dec_in_flight--;
    int ring_is_idr = 0;
    resp->timestamp_us = dijun_vpu_pts_ring_take_ex(sess, pic_id, fallback_pts, &ring_is_idr);
    uint32_t kf_flag = (hw_is_idr != 0u || ring_is_idr != 0) ? DIJUN_VPU_FLAG_KEYFRAME : 0u;
    uint32_t rpu_n = dijun_vpu_rpu_ring_take(sess, pic_id, sess->last_out_rpu, sizeof(sess->last_out_rpu));
    sess->last_out_rpu_len = rpu_n;
    sess->last_out_is_dyn_hdr_rpu = (rpu_n > 0u) ? 1u : 0u;
    resp->rpu_len = rpu_n;
    attach_cuva_if_no_rpu(sess, rpu_n, resp);

    if (used_fallback_slot) {
        if (fb_dup_fd >= 0) {
            write_dec_dmta_v4_tail_fd(sess, out_fmt, fb_dup_fd, written, 0u, 0u, out_w, out_h, out_h);
            close(fb_dup_fd);
        }
        resp->out_pool_gen = fb_gen;
        resp->out_buf_id = fb_bid;
    } else if (out_map) {
        write_dec_dmta_v4_tail_map(sess, out_fmt, out_map, out_map_sz, written,
                                   0u, 0u, out_w, out_h, out_h);
    }
    resp->out_bytes_written = (uint32_t)written;
    resp->out_width = out_w;
    resp->out_height = out_h;
    resp->out_stride_bytes = out_sb;
    resp->out_slice_height = out_h;
    resp->crop_x = 0u;
    resp->crop_y = 0u;
    resp->crop_w = out_w;
    resp->crop_h = out_h;
    resp->out_color_format = out_fmt;
    resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
    resp->out_flags |= DIJUN_VPU_FLAG_STRIDE_REPACKED |
                       kf_flag |
                       build_dec_hdr_wire_flags(sess) |
                       (rpu_n > 0u ? DIJUN_VPU_FLAG_RPU_ATTACHED : 0u);
    maybe_peek_next_pic(sess, is_eos, multi_subframe, resp);
    __atomic_fetch_add(&sess->dec_pics_emitted, 1ULL, __ATOMIC_RELAXED);
    __atomic_fetch_add(&ctx->repack_dec_frames, 1u, __ATOMIC_RELAXED);
    return 0;
}

static int stash_res_chg_packet(struct dijun_vpu_hw_session *sess,
                                const uint8_t *bs, size_t len, int64_t pts, int is_eos,
                                uint32_t in_flags)
{
    free(sess->res_chg_pkt);
    sess->res_chg_pkt = NULL;
    sess->res_chg_pkt_len = 0u;
    sess->res_chg_pkt_flags = 0u;
    if (!bs || len == 0u) return 0;
    uint8_t *cpy = (uint8_t *)malloc(len);
    if (!cpy) return -ENOMEM;
    memcpy(cpy, bs, len);
    sess->res_chg_pkt = cpy;
    sess->res_chg_pkt_len = len;
    sess->res_chg_pkt_pts = pts;
    sess->res_chg_pkt_eos = is_eos;
    sess->res_chg_pkt_flags = in_flags & DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
    return 0;
}

/* Adaptive external pool consumer headroom:
 *   - Single-session playback (including 4K60 / 8K) and <=1080p streams keep full +8 slots.
 *   - Concurrent (>=2) heavy decoders (4K+ 10-bit P010 or 8K) tighten headroom to +4 slots
 *     to save ~100 MiB/session of CMA/DMA-BUF without starving the decode pipeline. */
static uint32_t dec_ext_pool_headroom_bufs(const struct dijun_vpu_hw_session *sess,
                                           uint32_t w, uint32_t h, uint32_t fmt)
{
    uint32_t active = (sess && sess->ctx)
                          ? __atomic_load_n(&sess->ctx->active_dec_sessions, __ATOMIC_ACQUIRE)
                          : 1u;
    if (active < 2u) return 8u;
    uint64_t px = (uint64_t)w * (uint64_t)h;
    int is_8k = (w > 4096u || h > 4096u || px > 4096ULL * 2304ULL) ? 1 : 0;
    int is_4k = (w >= 3840u || h >= 3840u || px >= 3840ULL * 2160ULL) ? 1 : 0;
    int is_10 = (dijun_vpu_fmt_is_p010(fmt) || (sess && sess->bit_depth == 10u)) ? 1 : 0;
    if (is_8k || (is_4k && is_10)) {
        return 4u;
    }
    return 8u;
}

static uint32_t count_ext_owned_by_client_slots(struct dijun_vpu_hw_session *sess)
{
    if (!sess) return 0u;
    uint32_t cnt = 0u;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        const struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->pool_gen == sess->active_pool_gen &&
            sl->state == EXT_BUF_OWNED_BY_CLIENT) {
            cnt++;
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);
    return cnt;
}

static void trigger_ext_hdr_reconfig(struct dijun_vpu_hw_session *sess,
                                     uint32_t seq_w, uint32_t seq_h,
                                     uint64_t next_buf_sz, uint32_t req_buf_num,
                                     uint32_t suggest_buf_num,
                                     int allow_inherit_stride,
                                     const uint8_t *cur_va, size_t cur_len,
                                     int64_t pts, int is_eos, uint32_t in_flags,
                                     struct dijun_vpu_process_resp_v2 *resp)
{
    uint32_t eff_w = (seq_w >= 16u && seq_w <= 8192u) ? seq_w : sess->width;
    uint32_t eff_h = (seq_h >= 16u && seq_h <= 8192u) ? seq_h : sess->height;
    uint32_t vis_w = (sess->hw_dec_vis_w >= 16u && sess->hw_dec_vis_w <= 8192u)
                         ? sess->hw_dec_vis_w
                         : eff_w;
    uint32_t vis_h = (sess->hw_dec_vis_h >= 16u && sess->hw_dec_vis_h <= 8192u)
                         ? sess->hw_dec_vis_h
                         : eff_h;
    uint32_t eff_req = (req_buf_num > 0u) ? req_buf_num : 1u;
    if (eff_req > DIJUN_VPU_MAX_EXT_OUT_BUFS) eff_req = DIJUN_VPU_MAX_EXT_OUT_BUFS;
    uint32_t eff_sugg = (suggest_buf_num >= eff_req) ? suggest_buf_num : eff_req;
    if (eff_sugg > DIJUN_VPU_MAX_EXT_OUT_BUFS) eff_sugg = DIJUN_VPU_MAX_EXT_OUT_BUFS;

    sess->hdr_reconfig_attempts++;
    uint32_t old_gen = sess->active_pool_gen;
    dijun_vpu_hw_mem_mark_gen_retiring(sess, old_gen);
    sess->retiring_pool_gen = old_gen;
    sess->active_pool_gen = old_gen + 1u;
    sess->ext_iq_reset_done = 0;
    sess->pending_res_reconfig = 2;
    uint32_t prev_ext_sb = sess->ext_stride_bytes;
    uint32_t prev_cfg_sb = sess->stride_bytes;
    sess->hw_dec_info_set = 0;
    sess->ext_stride_bytes = 0u;
    sess->ext_chroma_stride = 0u;
    sess->ext_slice_height = 0u;
    if (eff_w >= 16u && eff_h >= 16u) {
        sess->width = vis_w;
        sess->height = vis_h;
        sess->hw_dec_seq_w = eff_w;
        sess->hw_dec_seq_h = eff_h;
        sess->hw_dec_vis_w = vis_w;
        sess->hw_dec_vis_h = vis_h;
    }
    sess->hw_dec_min_bufs = eff_req;
    (void)stash_res_chg_packet(sess, cur_va, cur_len, pts, is_eos, in_flags);

    uint32_t cfg_fmt = sess->ext_color_format;
    uint32_t eff_stride_w = (sess->hw_dec_ppu_crop_active && !sess->ext_afbc_active &&
                             sess->hw_dec_ppu_crop_w >= 16u)
                                ? sess->hw_dec_ppu_crop_w
                                : eff_w;
    uint32_t base_sb = dijun_vpu_aligned_stride_bytes(eff_stride_w, cfg_fmt);
    /* R2-Track5: Only inherit prev_ext_sb on same-width reconfig (e.g. headroom_expand).
     * Cross-width transitions (e.g. 1280x720->1080x1920 or 720x1280->576x1024) MUST advertise
     * the new width's exact 128B stride and re-scale next_buf_sz if VC9000D computed it using
     * the wider previous pool stride. */
    uint32_t req_sb = (allow_inherit_stride &&
                       prev_ext_sb >= base_sb && (prev_ext_sb % 64u) == 0u &&
                       prev_ext_sb <= base_sb + 128u)
                          ? prev_ext_sb
                          : base_sb;
    uint64_t eff_next_sz = next_buf_sz;
    if (!sess->ext_afbc_active &&
        eff_next_sz > 0u && prev_cfg_sb > 0u && prev_cfg_sb != req_sb && req_sb > 0u) {
        eff_next_sz = (eff_next_sz * (uint64_t)req_sb + (uint64_t)prev_cfg_sb - 1ULL) /
                      (uint64_t)prev_cfg_sb;
    }
    uint32_t sh_align = (sess->codec_type == DIJUN_VPU_CODEC_AVC) ? 16u : 8u;
    uint32_t req_sh = (sess->hw_dec_ppu_crop_active && !sess->ext_afbc_active &&
                       sess->hw_dec_ppu_crop_h >= 16u)
                          ? sess->hw_dec_ppu_crop_h
                          : ((eff_h + (sh_align - 1u)) & ~(sh_align - 1u));
    if (!sess->ext_afbc_active && eff_next_sz > 0u && req_sb > 0u) {
        uint64_t denom = (uint64_t)req_sb * 3ULL;
        uint64_t need_sh = (eff_next_sz * 2ULL + denom - 1ULL) / denom;
        uint64_t step_a = (sess->hw_dec_ppu_crop_active) ? 2ULL : (uint64_t)sh_align;
        uint32_t need_sha = (uint32_t)((need_sh + (step_a - 1ULL)) & ~(step_a - 1ULL));
        if (need_sha > req_sh && need_sha <= 8192u) {
            req_sh = need_sha;
        }
        if (req_sb > prev_cfg_sb) {
            uint64_t min_geo_sz = (uint64_t)req_sb * (uint64_t)req_sh +
                                  (uint64_t)req_sb * (((uint64_t)req_sh + 1ULL) / 2ULL);
            if (eff_next_sz < min_geo_sz) {
                eff_next_sz = min_geo_sz;
            }
        }
    }
    if (eff_next_sz > 0u) {
        sess->hw_dec_min_buf_sz = eff_next_sz;
    }

    resp->out_bytes_written = 0u;
    resp->out_width = vis_w;
    resp->out_height = vis_h;
    resp->out_stride_bytes = req_sb;
    resp->out_slice_height = req_sh;
    resp->out_color_format = cfg_fmt;
    resp->out_pool_gen = sess->active_pool_gen;
    resp->out_buf_id = dijun_vpu_pack_res_chg_min_bufs(eff_sugg);
    resp->crop_x = (sess->hw_dec_ppu_crop_active && !sess->ext_afbc_active) ? 0u : sess->hw_dec_crop_x;
    resp->crop_y = (sess->hw_dec_ppu_crop_active && !sess->ext_afbc_active) ? 0u : sess->hw_dec_crop_y;
    resp->crop_w = vis_w;
    resp->crop_h = vis_h;
    resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
    resp->out_flags = DIJUN_VPU_FLAG_RES_CHANGED | DIJUN_VPU_FLAG_NEED_MORE_INPUT |
                      build_dec_hdr_wire_flags(sess);
}

/* W48-P2: Seamless runtime hot-fallback from ext_pool_mode to internal DWL DPB.
 * Single-shot guard (at most once per session), strictly releases old VC8000D instance
 * BEFORE MEMUNMAP_IOVA (zero premature-unmap / fd leak), and rebuilds a clean HW decoder
 * instance ready to replay hdr_cache + current AU. */
static int fallback_ext_pool_to_internal_dpb(struct dijun_vpu_hw_session *sess,
                                             const uint8_t *out_map,
                                             int32_t reason_code)
{
    if (!sess || !sess->ctx) return -EINVAL;
    if (!sess->ext_pool_mode || sess->ext_fallback_attempted || sess->ext_afbc_active) {
        return -EAGAIN;
    }

    if (!out_map) {
        uint32_t usable_slots = 0u;
        pthread_mutex_lock(&sess->buf_mu);
        for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
            const struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
            if (sl->pool_gen == sess->active_pool_gen &&
                sl->state != EXT_BUF_FREE &&
                sl->state != EXT_BUF_RETIRING &&
                sl->local_fd >= 0) {
                usable_slots++;
            }
        }
        pthread_mutex_unlock(&sess->buf_mu);
        if (usable_slots == 0u) return -EAGAIN;
    }

    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    sess->ext_fallback_attempted = 1;
    sess->ext_fallback_reason = reason_code;

    dijun_vpu_hw_logf(ctx,
                      "w48_ext_pool_fallback: sid=%u codec=%u %ux%u reason=%d min_bufs=%u -> internal_dwl_dpb",
                      sess->session_id, sess->codec_type,
                      sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width,
                      sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height,
                      (int)reason_code, sess->hw_dec_min_bufs);

    /* Step 1: Abort + release old VC8000D instance so VCMD/InputQueue holds ZERO external IOVAs */
    dijun_vpu_hw_dec_release_session(ctx, sess);

    /* Step 2: Unmap all external & cached input IOVAs (retaining active-gen local_fds & live CPU mmaps) */
    dijun_vpu_hw_mem_detach_iova_for_fallback(sess);

    /* Step 3: Switch session to internal DWL DPB mode & rebuild clean VC8000D instance */
    sess->ext_pool_mode = 0;
    sess->ext_fallback_active = 1;
    sess->ext_iq_reset_done = 1;
    sess->pending_res_reconfig = 0;
    sess->ext_defer_feed = 0u;
    free(sess->res_chg_pkt);
    sess->res_chg_pkt = NULL;
    sess->res_chg_pkt_len = 0u;
    sess->res_chg_pkt_pts = 0;
    sess->res_chg_pkt_eos = 0;
    sess->res_chg_pkt_flags = 0u;
    sess->hdr_sent_to_hw = 0;
    sess->hw_dec_eos_sent = 0;
    sess->hw_dec_in_flight = 0u;
    sess->has_eos_peek_pic = 0;
    sess->hw_dec_info_set = 0;
    sess->hw_dec_hdrs_ready = 0;
    sess->dec_consec_strm_err = 0u;
    dijun_vpu_pts_rpu_clear(sess);
    if (sess->ext_color_format == DIJUN_VPU_FMT_NV12 ||
        sess->ext_color_format == DIJUN_VPU_FMT_NV21 ||
        sess->ext_color_format == DIJUN_VPU_FMT_P010) {
        sess->color_format = sess->ext_color_format;
    }
    if (sess->ext_stride_bytes >= 16u) {
        sess->stride_bytes = sess->ext_stride_bytes;
    }

    int init_rc = dijun_vpu_hw_dec_init_session(ctx, sess);
    if (init_rc != 0) {
        dijun_vpu_hw_logf(ctx, "w48_ext_pool_fallback reinit failed rc=%d sid=%u codec=%u",
                          init_rc, sess->session_id, sess->codec_type);
        return init_rc;
    }
    return 0;
}

static void format_hex16(const uint8_t *buf, size_t len, char out[33])
{
    static const char k_hex[] = "0123456789abcdef";
    size_t n = (buf && len > 0u) ? ((len < 16u) ? len : 16u) : 0u;
    for (size_t i = 0u; i < n; i++) {
        out[i * 2u] = k_hex[(buf[i] >> 4) & 0x0fu];
        out[i * 2u + 1u] = k_hex[buf[i] & 0x0fu];
    }
    out[n * 2u] = '\0';
}

static int is_hw_unsupported_sps(uint32_t codec_type, const struct dijun_vpu_bs_scan_info *s)
{
    if (!s || !s->has_param || !s->sps_valid || s->parsed_w == 0u || s->parsed_h == 0u) {
        return 0;
    }
    if (codec_type == DIJUN_VPU_CODEC_AVC) {
        uint8_t p = s->profile_idc;
        int prof_ok = (p == 66u || p == 77u || p == 100u ||
                       p == 110u || p == 118u || p == 128u) ? 1 : 0;
        if (s->frame_mbs_only == 0u || !prof_ok ||
            s->chroma_format_idc == 2u || s->chroma_format_idc == 3u ||
            s->bit_depth > 10u) {
            return 1;
        }
    } else if (codec_type == DIJUN_VPU_CODEC_HEVC) {
        uint8_t p = s->profile_idc;
        int prof_ok = (p >= 1u && p <= 4u) ? 1 : 0;
        if (!prof_ok ||
            s->chroma_format_idc == 2u || s->chroma_format_idc == 3u ||
            s->bit_depth > 10u) {
            return 1;
        }
    }
    return 0;
}

static int vcdec_ret_is_buf_pool_err(int32_t dret)
{
    return (dret == DIJUN_VCDEC_MEMFAIL ||
            dret == DIJUN_VCDEC_EXT_BUFFER_REJECTED ||
            dret == DIJUN_VCDEC_NO_DECODING_BUFFER) ? 1 : 0;
}

static void log_unexpected_dret_diag(struct dijun_vpu_hw_ctx *ctx,
                                     struct dijun_vpu_hw_session *sess,
                                     int32_t dret,
                                     size_t bs_len, uint32_t in_off,
                                     int prepend, uint32_t in_flags,
                                     const struct dijun_vpu_bs_scan_info *scan,
                                     const uint8_t *cur_va, size_t cur_len)
{
    uint32_t iq_avail = sess->ext_pool_mode
                            ? dijun_vpu_hw_mem_count_avail_dec_slots(sess)
                            : sess->hw_dec_dpb_cnt;
    if (sess->unexpected_dret_logs < 2u) {
        sess->unexpected_dret_logs++;
        char hex16[33];
        format_hex16(cur_va, cur_len, hex16);
        dijun_vpu_hw_logf(ctx,
                          "vcdec_decode unexpected dret=%d sid=%u codec=%u %ux%u ext=%d iq_avail=%u "
                          "bs_len=%zu in_off=%u prepend=%d hdr_len=%zu flags=0x%x "
                          "scan(p=%d,v=%d,w=%u,h=%u,bd=%u) hex16=%s",
                          dret, sess->session_id, sess->codec_type,
                          sess->width, sess->height, sess->ext_pool_mode, iq_avail,
                          bs_len, in_off, prepend, sess->hdr_cache_len, in_flags,
                          scan ? scan->has_param : 0, scan ? scan->has_vcl : 0,
                          scan ? scan->parsed_w : 0u, scan ? scan->parsed_h : 0u,
                          scan ? scan->bit_depth : 0u, hex16);
    } else {
        dijun_vpu_hw_logf(ctx,
                          "vcdec_decode unexpected dret=%d sid=%u codec=%u %ux%u ext=%d iq_avail=%u",
                          dret, sess->session_id, sess->codec_type,
                          sess->width, sess->height, sess->ext_pool_mode, iq_avail);
    }
}

/* R3.7 + MOD04-R3: If reset_iq_for_reconfig programmed VCDecSetInfo before new-gen buffers
 * were registered (e.g. headroom_expand / RESOLUTION_CHANGED where ext_stride_bytes was cleared
 * to 0, programming 64B aligned stride like 1472 before Mali 128B stride=1536 buffers arrived),
 * recalibrate PPU0 stride BEFORE post_reconfig pool validation and BEFORE feeding buffers!
 *
 * CRITICAL OS4 libvpudec.so invariant (proven by disassembly):
 *   - VCDecGetBufferInfo does NOT reset InputQueue/Vp9BufferQueue/Av1BufferQueue when
 *     release_buffer == 0.
 *   - Re-calling VCDecAddBuffer with the same bus_address triggers SwReplacePpOutBuf+0x110
 *     (@ 0x5f368: stp x11, x11, [x12], x11=-1), overwriting old FIFO head slot bus_address
 *     with 0xFFFFFFFFFFFFFFFF -> HW_BUS_ERROR dret=-256 (and aret=-9 past 34 slots).
 *   Therefore NEVER blindly flip un-popped EXT_BUF_IN_DECODER slots back to EXT_BUF_REGISTERED!
 * Returns: 0 = unchanged/skipped, 1 = recalibrated cleanly, -ENOSPC = queued slot undersized. */
static int maybe_recal_ext_stride_before_decode(struct dijun_vpu_hw_session *sess,
                                                uint8_t *buf_inf)
{
    if (!sess || !sess->ctx || !buf_inf) return 0;
    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    if (!sess->ext_pool_mode || !sess->hw_dec_info_set || sess->ext_afbc_active ||
        !sess->hw_dec_hdrs_ready || !sess->hw_dec_cfg || !sess->hw_dec_inst ||
        !ctx->hw_ops.vcdec_set_info) {
        return 0;
    }
    uint32_t owned_active = count_ext_owned_by_client_slots(sess);
    if (sess->hw_dec_in_flight > 0u || owned_active > 0u) {
        const uint8_t *sc_chk = sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET;
        uint32_t cur_ys_chk = 0u;
        memcpy(&cur_ys_chk, sc_chk + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
        if (sess->ext_stride_bytes >= 64u && (sess->ext_stride_bytes % 64u) == 0u &&
            cur_ys_chk != sess->ext_stride_bytes && sess->recal_deferred_logs < 8u) {
            sess->recal_deferred_logs++;
            dijun_vpu_hw_logf(ctx,
                "recal_ext_stride_deferred: sid=%u gen=%u cur_ys=%u ext_sb=%u in_flight=%u owned=%u",
                sess->session_id, sess->active_pool_gen, cur_ys_chk,
                sess->ext_stride_bytes, sess->hw_dec_in_flight, owned_active);
        }
        return 0;
    }
    uint32_t cfg_w = sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width;
    uint32_t cfg_h = sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height;
    uint32_t cfg_fmt = sess->ext_color_format;
    struct dijun_ppu0_crop_cfg pp_crop;
    compute_ppu0_compact_crop(sess, 0, &pp_crop);
    uint32_t eff_w = pp_crop.enabled ? pp_crop.w : cfg_w;
    uint32_t even_eff_w = (eff_w + 1u) & ~1u;
    uint32_t cfg_min_rb = even_eff_w * (dijun_vpu_fmt_is_p010(cfg_fmt) ? 2u : 1u);
    if (sess->ext_stride_bytes < cfg_min_rb || (sess->ext_stride_bytes % 64u) != 0u) {
        return 0;
    }

    uint32_t want_sb = 0u, want_csb = 0u;
    compute_dec_linear_strides(sess, eff_w, cfg_fmt, &want_sb, &want_csb);

    const uint8_t *sc = sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET;
    uint32_t cur_ys = 0u, cur_cs = 0u;
    uint32_t cur_cen = 0u, cur_cx = 0u, cur_cy = 0u, cur_cw = 0u, cur_ch = 0u;
    memcpy(&cur_ys, sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
    memcpy(&cur_cs, sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, 4u);
    memcpy(&cur_cen, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_EN, 4u);
    memcpy(&cur_cx, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_X, 4u);
    memcpy(&cur_cy, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_Y, 4u);
    memcpy(&cur_cw, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_W, 4u);
    memcpy(&cur_ch, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_H, 4u);
    int crop_matches = (cur_cen == (uint32_t)(pp_crop.enabled ? 1u : 0u) &&
                        (!pp_crop.enabled ||
                         (cur_cx == pp_crop.x && cur_cy == pp_crop.y &&
                          cur_cw == pp_crop.w && cur_ch == pp_crop.h))) ? 1 : 0;
    if (cur_ys == want_sb && cur_cs == want_csb && crop_matches) {
        return 0;
    }

    struct dijun_ppu0_crop_cfg prev_crop = {
        cur_cen ? 1 : 0, cur_cx, cur_cy, cur_cw, cur_ch
    };
    apply_ppu0_config_v2(sess->hw_dec_cfg, cfg_fmt, sess->bit_depth, want_sb, want_csb, 0, &pp_crop);
    int32_t sret = ctx->hw_ops.vcdec_set_info(
        sess->hw_dec_inst, sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET);
    if (sret != 0 && pp_crop.enabled) {
        dijun_vpu_hw_logf(ctx,
            "recal_ext_stride pp_crop->uncropped retry: sret=%d sid=%u %ux%u sb=%u->%u",
            sret, sess->session_id, cfg_w, cfg_h, cur_ys, want_sb);
        memset(&pp_crop, 0, sizeof(pp_crop));
        compute_dec_linear_strides(sess, cfg_w, cfg_fmt, &want_sb, &want_csb);
        apply_ppu0_config_v2(sess->hw_dec_cfg, cfg_fmt, sess->bit_depth, want_sb, want_csb, 0, NULL);
        sret = ctx->hw_ops.vcdec_set_info(
            sess->hw_dec_inst, sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET);
    }
    if (sret != 0) {
        apply_ppu0_config_v2(sess->hw_dec_cfg, cfg_fmt, sess->bit_depth, cur_ys, cur_cs, 0, &prev_crop);
        dijun_vpu_hw_logf(ctx,
            "recal_ext_stride failed sret=%d sid=%u %ux%u sb=%u->%u",
            sret, sess->session_id, cfg_w, cfg_h, cur_ys, want_sb);
        return -EIO;
    }

    record_ppu0_crop_state(sess, &pp_crop, 0);
    sess->stride_bytes = want_sb;
    sess->slice_height = pp_crop.enabled ? pp_crop.h : ((cfg_h + 15u) & ~15u);
    uint64_t next_sz = 0u;
    uint32_t req_bufs = 0u;
    uint32_t popped = 0u;
    if (ctx->hw_ops.vcdec_get_buf_info) {
        popped = drain_vcdec_get_buf_info(sess, buf_inf, &next_sz, &req_bufs);
    }

    uint32_t kept_in_dec = 0u;
    uint32_t queued_undersized = 0u;
    uint64_t eff_need_sz = next_sz ? next_sz : sess->hw_dec_min_buf_sz;
    pthread_mutex_lock(&sess->buf_mu);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        const struct dijun_ext_out_slot *sl = &sess->ext_out_pool[i];
        if (sl->state != EXT_BUF_FREE && sl->in_hw_queue != 0u) {
            kept_in_dec++;
            if (eff_need_sz > 0u && (uint64_t)sl->size < eff_need_sz) {
                queued_undersized++;
            }
        }
    }
    pthread_mutex_unlock(&sess->buf_mu);

    dijun_vpu_hw_logf(ctx,
        "recal_ext_stride: sid=%u %ux%u sb=%u->%u csb=%u->%u need_sz=%llu popped=%u kept_in_dec=%u under=%u",
        sess->session_id, cfg_w, cfg_h, cur_ys, want_sb, cur_cs, want_csb,
        (unsigned long long)next_sz, popped, kept_in_dec, queued_undersized);
    return (queued_undersized > 0u) ? -ENOSPC : 1;
}

static int decode_au_vc8000d(struct dijun_vpu_hw_session *sess,
                             int in_fd, uint32_t in_offset, uint32_t in_flags,
                             const uint8_t *in_ptr, size_t bs_len,
                             int64_t pts, int is_eos,
                             uint32_t req_w, uint32_t req_h,
                             uint32_t dst_fmt, uint32_t hint_stride_b,
                             uint8_t *out_map, size_t out_cap, size_t out_map_sz,
                             const struct dijun_vpu_bs_scan_info *pre_scan,
                             struct dijun_vpu_process_resp_v2 *resp)
{
    struct dijun_vpu_hw_ctx *ctx = sess->ctx;
    int client_bp = ((in_flags & DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE) != 0u) ? 1 : 0;
    if (client_bp) sess->client_bp_seen = 1u;
    if (!ctx || sess->dec_engine != DIJUN_DEC_ENGINE_HW_VC8000D ||
        !sess->hw_dec_inst || !ctx->hw_ops.vcdec_decode || !ctx->hw_ops.vcdec_next_picture) {
        return -EOPNOTSUPP;
    }
    if (!in_ptr || bs_len > (16u * 1024u * 1024u)) {
        return -EINVAL;
    }
    if (bs_len < 2u) {
        if (!is_eos) {
            resp->out_bytes_written = 0u;
            resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
            resp->out_flags |= DIJUN_VPU_FLAG_NEED_MORE_INPUT | build_dec_hdr_wire_flags(sess);
            return 0;
        }
        return -EINVAL;
    }

    struct dijun_vpu_bs_scan_info scan;
    if (pre_scan) {
        scan = *pre_scan;
    } else {
        uint32_t sflags = (sess->hw_dec_hdrs_ready && sess->bit_depth == 8u &&
                           (sess->create_flags & DIJUN_VPU_FLAG_RPU_ATTACHED) == 0u &&
                           !sess->dec_seen_dyn_hdr_rpu)
                              ? DIJUN_VPU_SCAN_FAST_VCL_EXIT
                              : 0u;
        dijun_vpu_scan_bitstream_ex(sess->codec_type, in_ptr, bs_len, sflags, &scan);
    }
    if (scan.rpu_len > 0u) sess->dec_seen_dyn_hdr_rpu = 1u;
    if (scan.bit_depth == 10u) sess->bit_depth = 10u;
    if (scan.vui_present) {
        sess->dec_vui_present = 1u;
        sess->dec_vui_primaries = scan.color_primaries;
        sess->dec_vui_transfer = scan.transfer_char;
        sess->dec_vui_matrix = scan.matrix_coeffs;
        sess->dec_vui_full_range = scan.full_range;
    }
    if (scan.hdr_type != 0u) {
        sess->dec_hdr_type = scan.hdr_type;
    }
    if (scan.cuva_len > 0u && scan.cuva_len <= sizeof(sess->last_cuva_data)) {
        memcpy(sess->last_cuva_data, scan.cuva_data, scan.cuva_len);
        sess->last_cuva_len = scan.cuva_len;
    }

    /* R3.1-F4 guard: While Port 1 reconfig is pending (pending_res_reconfig == 2) and
     * zero new-gen ext_pool slots are registered, NEVER fall through into VCDecDecode /
     * HDRS_RDY -> -EIO and NEVER overwrite the already-stashed res_chg_pkt (AU0)! */
    if (sess->ext_pool_mode && sess->pending_res_reconfig == 2 &&
        dijun_vpu_hw_mem_count_avail_dec_slots(sess) == 0u) {
        resp->out_bytes_written = 0u;
        resp->out_width = (sess->hw_dec_vis_w >= 16u) ? sess->hw_dec_vis_w : sess->width;
        resp->out_height = (sess->hw_dec_vis_h >= 16u) ? sess->hw_dec_vis_h : sess->height;
        uint32_t exp_sh = expected_dec_out_slice_h(sess);
        if (exp_sh >= 16u) {
            resp->out_slice_height = exp_sh;
        }
        resp->out_color_format = sess->ext_color_format;
        resp->out_stride_bytes = expected_dec_out_stride_b(sess, resp->out_width, resp->out_color_format);
        resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
        resp->out_flags = DIJUN_VPU_FLAG_RES_CHANGED | DIJUN_VPU_FLAG_NEED_MORE_INPUT |
                          build_dec_hdr_wire_flags(sess);
        return 0;
    }
    if (sess->ext_pool_mode && sess->pending_res_reconfig == 2) {
        /* New-gen slots are now registered (e.g. caller arrived without stashed packet). */
        sess->pending_res_reconfig = 0;
    }

    /* R3-2 + VPU-BUG-04/05: Immediately upgrade any 8-bit ext_pool session to 10-bit P010
     * upon arrival of the very first 10-bit AU (even when hw_dec_hdrs_ready == 0!), retiring
     * the 8-bit pool, stashing the AU, and emitting RES_CHANGED + P010 for 25MB zero-copy! */
    if (sess->ext_pool_mode && sess->bit_depth == 10u &&
        !dijun_vpu_fmt_is_p010(sess->ext_color_format)) {
        uint32_t old_gen = sess->active_pool_gen;
        dijun_vpu_hw_mem_mark_gen_retiring(sess, old_gen);
        sess->retiring_pool_gen = old_gen;
        sess->active_pool_gen = old_gen + 1u;
        sess->ext_iq_reset_done = 0;
        sess->pending_res_reconfig = 2;
        sess->hw_dec_info_set = 0;
        sess->ext_color_format = DIJUN_VPU_FMT_P010;
        sess->color_format = DIJUN_VPU_FMT_P010;
        if (scan.parsed_w >= 16u && scan.parsed_h >= 16u) {
            sess->hw_dec_seq_w = scan.parsed_w;
            sess->hw_dec_seq_h = scan.parsed_h;
            sess->hw_dec_vis_w = scan.parsed_w;
            sess->hw_dec_vis_h = scan.parsed_h;
            sess->width = scan.parsed_w;
            sess->height = scan.parsed_h;
        }
        (void)stash_res_chg_packet(sess, in_ptr, bs_len, pts, is_eos, in_flags);
        resp->out_bytes_written = 0u;
        resp->out_width = sess->width;
        resp->out_height = sess->height;
        resp->out_color_format = DIJUN_VPU_FMT_P010;
        resp->out_stride_bytes = sess->hw_dec_hdrs_ready
                                     ? expected_dec_out_stride_b(sess, resp->out_width, DIJUN_VPU_FMT_P010)
                                     : dijun_vpu_aligned_stride_bytes(resp->out_width, DIJUN_VPU_FMT_P010);
        resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
        resp->out_flags = DIJUN_VPU_FLAG_RES_CHANGED | DIJUN_VPU_FLAG_NEED_MORE_INPUT |
                          build_dec_hdr_wire_flags(sess);
        return 0;
    }

    /* MOD04-R3: Recalibrate PPU0 stride (e.g. 1472->1536, 1088->1152) BEFORE post_reconfig
     * pool validation so hw_dec_min_buf_sz reflects the true wider stride, and BEFORE the
     * single feed_registered_to_dec() call (zero duplicate VCDecAddBuffer)! */
    int recal_rc = 0;
    if (sess->ext_pool_mode && sess->hw_dec_info_set && sess->hw_dec_hdrs_ready &&
        !sess->ext_afbc_active) {
        uint8_t *recal_bi = sess->hw_dec_buf_info
                                ? sess->hw_dec_buf_info
                                : (uint8_t *)calloc(1u, DIJUN_VCDEC_BUF_INFO_BYTES);
        if (recal_bi) {
            recal_rc = maybe_recal_ext_stride_before_decode(sess, recal_bi);
            if (recal_bi != sess->hw_dec_buf_info) free(recal_bi);
        }
    }

    /* R3.2-F6 post-reconfig pool verification:
     * After HDRS_RDY triggered an ext_pool expansion reconfig (or stride recalibration raised
     * next_buf_sz) and client registered new-gen slots, verify the replacement pool actually
     * satisfies next_buf_sz & req_buf_num BEFORE feeding HW! */
    if (sess->ext_pool_mode && sess->hw_dec_hdrs_ready &&
        (sess->hdr_reconfig_attempts > 0u || recal_rc != 0) &&
        (recal_rc < 0 || sess->hw_dec_min_buf_sz > 0u || sess->hw_dec_min_bufs > 0u)) {
        uint32_t post_valid = 0u, post_min_sz = 0u;
        int pvrc = (recal_rc < 0)
                       ? recal_rc
                       : dijun_vpu_hw_mem_validate_ext_pool_for_hdrs(
                             sess, sess->hw_dec_min_buf_sz, sess->hw_dec_min_bufs,
                             &post_valid, &post_min_sz);
        if (pvrc == 0) {
            sess->hdr_reconfig_attempts = 0u;
            sess->ext_defer_feed = 0u;
        } else {
            uint32_t cfg_w = sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width;
            uint32_t cfg_h = sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height;
            dijun_vpu_hw_logf(ctx,
                "post_reconfig ext_pool still short: sid=%u attempt=%u rc=%d need_sz=%llu min_slot_sz=%u need_bufs=%u valid_slots=%u",
                sess->session_id, sess->hdr_reconfig_attempts, pvrc,
                (unsigned long long)sess->hw_dec_min_buf_sz, post_min_sz,
                sess->hw_dec_min_bufs, post_valid);
            if (pvrc != -EIO && sess->hdr_reconfig_attempts < 3u &&
                sess->hw_dec_min_bufs <= DIJUN_VPU_MAX_EXT_OUT_BUFS) {
                uint32_t retry_sugg = sess->hw_dec_min_bufs;
                if (client_bp) {
                    uint32_t hr = dec_ext_pool_headroom_bufs(sess, cfg_w, cfg_h, sess->ext_color_format);
                    retry_sugg = sess->hw_dec_min_bufs + hr;
                    if (retry_sugg > DIJUN_VPU_MAX_EXT_OUT_BUFS) {
                        retry_sugg = DIJUN_VPU_MAX_EXT_OUT_BUFS;
                    }
                }
                trigger_ext_hdr_reconfig(sess, cfg_w, cfg_h,
                                         sess->hw_dec_min_buf_sz, sess->hw_dec_min_bufs,
                                         retry_sugg, 1,
                                         in_ptr, bs_len, pts, is_eos, in_flags, resp);
                return 0;
            }
            if (!sess->ext_fallback_attempted && !sess->ext_afbc_active) {
                if (fallback_ext_pool_to_internal_dpb(sess, out_map, pvrc) == 0) {
                    uint32_t saved_fidx = resp->frame_index;
                    memset(resp, 0, sizeof(*resp));
                    resp->frame_index = saved_fidx;
                    resp->timestamp_us = pts;
                    resp->out_width = req_w ? req_w : sess->width;
                    resp->out_height = req_h ? req_h : sess->height;
                    resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
                    return decode_au_vc8000d(sess, in_fd, in_offset, in_flags, in_ptr, bs_len,
                                             pts, is_eos, req_w, req_h,
                                             dst_fmt, hint_stride_b,
                                             out_map, out_cap, out_map_sz, &scan, resp);
                }
            }
            return -EIO;
        }
    }

    int need_prepend = (!scan.has_param && sess->hdr_cache_len > 0u &&
                        (!sess->hdr_sent_to_hw || scan.has_idr)) ? 1 : 0;
    size_t total_len = bs_len + (need_prepend ? sess->hdr_cache_len : 0u);
    if (total_len > (16u * 1024u * 1024u)) {
        need_prepend = 0;
        total_len = bs_len;
    }

    uint64_t in_iova = 0u;
    int in_iova_cached = 0;
    const uint8_t *base_va = NULL;
    uint64_t base_ba = 0u;
    size_t base_cap = total_len;

    /* R3.1-F7: Zero-copy bitstream input via 16-slot SMMU IOVA LRU cache for large frames
     * (>= 64 KB, eliminating ~427 KB/frame memcpy on 8K30 HEVC while keeping tiny packets
     * on the zero-ioctl resident hw_dec_strm_mem fast path). Falls back seamlessly to the
     * 2-slot hw_dec_strm_mem copy path whenever need_prepend, unaligned offset, missing
     * in_fd, or MEMMAP_IOVA is unavailable. */
    const size_t k_dec_zc_in_min_bytes = 65536u;
    if (!need_prepend && in_fd >= 0 && bs_len >= k_dec_zc_in_min_bytes &&
        (in_offset & 15u) == 0u &&
        (uint64_t)in_offset + (uint64_t)bs_len <= (16ULL * 1024ULL * 1024ULL) &&
        dijun_vpu_hw_mem_map_enc_cached(sess, in_fd, DIJUN_VPU_MEMMAP_FLAG_DEC,
                                        (size_t)in_offset + bs_len, &in_iova) == 0 &&
        in_iova >= 0x40u && (in_iova & 0xfu) == 0u) {
        in_iova_cached = 1;
        dijun_vpu_dmabuf_sync_with_ops(&ctx->sys_ops, in_fd,
                                       DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        base_va = in_ptr;
        base_ba = in_iova + (uint64_t)in_offset;
        base_cap = bs_len;
    } else {
        uint32_t strm_idx = sess->hw_dec_strm_slot & 1u;
        struct dijun_dwl_linear_mem *strm_m = &sess->hw_dec_strm_mem[strm_idx];
        if (strm_m->virtual_address && strm_m->bus_address != 0u &&
            total_len <= strm_m->size) {
            uint8_t *dst = (uint8_t *)strm_m->virtual_address;
            if (need_prepend) {
                memcpy(dst, sess->hdr_cache, sess->hdr_cache_len);
                memcpy(dst + sess->hdr_cache_len, in_ptr, bs_len);
            } else {
                memcpy(dst, in_ptr, bs_len);
            }
            base_va = dst;
            base_ba = strm_m->bus_address;
            base_cap = (size_t)strm_m->size;
            sess->hw_dec_strm_slot = strm_idx ^ 1u;
        } else if (!need_prepend && in_fd >= 0 &&
                   dijun_vpu_hw_mem_map_iova(sess, in_fd, DIJUN_VPU_MEMMAP_FLAG_DEC,
                                             (size_t)in_offset + bs_len, &in_iova) == 0) {
            dijun_vpu_dmabuf_sync_with_ops(&ctx->sys_ops, in_fd,
                                           DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
            base_va = in_ptr;
            base_ba = in_iova + (uint64_t)in_offset;
            base_cap = bs_len;
        } else {
            return -EOPNOTSUPP;
        }
    }

    if (need_prepend || scan.has_param) {
        sess->hdr_sent_to_hw = 1;
    }

    if (sess->ext_pool_mode && sess->hw_dec_hdrs_ready && sess->hw_dec_info_set) {
        sess->ext_defer_feed = 0u;
        int fed_pre = dijun_vpu_hw_mem_feed_registered_to_dec(sess);
        uint32_t iq_in_hw = dijun_vpu_hw_mem_count_in_hw_queue(sess);
        if (recal_rc > 0) {
            dijun_vpu_hw_logf(ctx, "recal_ext_stride_feed: sid=%u fed=%d iq_in_hw=%u",
                              sess->session_id, fed_pre, iq_in_hw);
        }
        /* Fail-Closed: if all registered slots were blocked (undersized / dup_iova / full)
         * leaving zero buffers in hardware queue while nothing is held by client, abort
         * before VCDecDecode instead of driving VC9000D with an empty/invalid queue. */
        if (iq_in_hw == 0u && dijun_vpu_hw_mem_count_avail_dec_slots(sess) > 0u &&
            count_ext_owned_by_client_slots(sess) == 0u &&
            sess->ctx->hw_ops.vcdec_add_buffer != NULL) {
            if (in_iova != 0u && !in_iova_cached) {
                dijun_vpu_hw_mem_unmap_iova(sess, in_fd, DIJUN_VPU_MEMMAP_FLAG_DEC, in_iova);
            }
            return -ENOSPC;
        }
    }

    uint32_t vcdec_sb = dijun_vpu_aligned_stride_bytes(req_w ? req_w : sess->width, dst_fmt);
    uint32_t vcdec_sh = ((req_h ? req_h : sess->height) + 15u) & ~15u;
    size_t fallback_dpb_sz = (size_t)vcdec_sb * (size_t)vcdec_sh * 3u / 2u;
    if (fallback_dpb_sz < out_cap) fallback_dpb_sz = out_cap;

    uint8_t *dec_in  = sess->hw_dec_in_buf   ? sess->hw_dec_in_buf   : (uint8_t *)calloc(1u, 1024u);
    uint8_t *dec_out = sess->hw_dec_out_buf  ? sess->hw_dec_out_buf  : (uint8_t *)calloc(1u, 256u);
    uint8_t *dec_pic = sess->hw_dec_pic_buf  ? sess->hw_dec_pic_buf  : (uint8_t *)calloc(1u, 0x3b00u);
    uint8_t *seq_inf = sess->hw_dec_seq_buf  ? sess->hw_dec_seq_buf  : (uint8_t *)calloc(1u, 0x500u);
    uint8_t *buf_inf = sess->hw_dec_buf_info ? sess->hw_dec_buf_info : (uint8_t *)calloc(1u, DIJUN_VCDEC_BUF_INFO_BYTES);
    int free_dec_in  = (dec_in  != sess->hw_dec_in_buf)   ? 1 : 0;
    int free_dec_out = (dec_out != sess->hw_dec_out_buf)  ? 1 : 0;
    int free_dec_pic = (dec_pic != sess->hw_dec_pic_buf)  ? 1 : 0;
    int free_seq_inf = (seq_inf != sess->hw_dec_seq_buf)  ? 1 : 0;
    int free_buf_inf = (buf_inf != sess->hw_dec_buf_info) ? 1 : 0;
    int rc = -EIO;
    int need_ext_fallback = 0;
    int32_t fallback_reason = 0;

    if (dec_in && dec_out && dec_pic && seq_inf && buf_inf) {
        uint32_t pic_id = ++sess->hw_dec_pic_id;
        if (pic_id == 0u) pic_id = ++sess->hw_dec_pic_id;

        const uint8_t *cur_va = base_va;
        uint64_t cur_ba = base_ba;
        size_t cur_len = total_len;
        uint64_t bsz64 = (uint64_t)base_cap;
        uint32_t strm_mt = DIJUN_DWL_MEM_TYPE_VPU_CPU;
        int hw_accepted = 0;
        int dpb_stalls = 0;
        int ext_res_change_stop = 0;
        int ext_buf_miss_stop = 0;
        int ext_pf_stash_stop = 0;
        int subframes_decoded = 0;

        for (int step = 0; step < 64 && cur_len > 0u; step++) {
            uint32_t dlen32 = (uint32_t)cur_len;
            memset(dec_in, 0, 1024u);
            memset(dec_out, 0, 256u);
            memcpy(dec_in + 0x00u, &pic_id, 4u);
            memcpy(dec_in + 0x10u, &cur_va, sizeof(void *));
            memcpy(dec_in + 0x18u, &dlen32, 4u);
            memcpy(dec_in + 0x154u, &dlen32, 4u); /* DecInputParameters.frame_len required by NormalVCDecAv1Decode */
            memcpy(dec_in + 0x20u, &cur_ba, 8u);
            memcpy(dec_in + 0x30u, &base_va, sizeof(void *));
            memcpy(dec_in + 0x38u, &base_ba, 8u);
            memcpy(dec_in + 0x40u, &bsz64, 8u);
            memcpy(dec_in + 0x48u, &bsz64, 8u);
            memcpy(dec_in + 0x50u, &strm_mt, 4u);

            /* F5 P0-1: Populate XRING O1 VDEC request-level DVFS fields (+0x294..+0x2ac) */
            uint32_t dvfs_w = sess->hw_dec_seq_w ? sess->hw_dec_seq_w : (req_w ? req_w : sess->width);
            uint32_t dvfs_h = sess->hw_dec_seq_h ? sess->hw_dec_seq_h : (req_h ? req_h : sess->height);
            uint32_t dvfs_fps = (dvfs_w >= 7680u || dvfs_h >= 4320u)
                                    ? ((sess->fps >= 30u) ? sess->fps : 30u)
                                    : ((sess->fps >= 60u) ? sess->fps : 60u);
            uint32_t dvfs_fmt = map_codec_to_vdec_dvfs_fmt(sess->codec_type);
            uint32_t dvfs_br_mbps = (sess->bitrate >= 1000000u) ? (sess->bitrate / 1000000u) : 0u;
            uint32_t min_br_mbps = (dvfs_w >= 7680u || dvfs_h >= 4320u) ? 120u :
                                   ((dvfs_w >= 3840u || dvfs_h >= 2160u) ? 60u :
                                   (((uint64_t)dvfs_w * (uint64_t)dvfs_h >= 1920ULL * 1080ULL) ? 20u : 10u));
            if (dvfs_br_mbps < min_br_mbps) dvfs_br_mbps = min_br_mbps;
            if (dvfs_br_mbps > 240u) dvfs_br_mbps = 240u;
            uint64_t px_rate = (uint64_t)dvfs_w * (uint64_t)dvfs_h * (uint64_t)dvfs_fps;
            uint64_t frame_px = (uint64_t)dvfs_w * (uint64_t)dvfs_h;
            int is_4k_plus = (px_rate >= DIJUN_VPU_DVFS_4K60_PIXEL_FLOOR ||
                              dvfs_w >= 3840u || dvfs_h >= 2160u) ? 1 : 0;
            int is_1080p_plus = (frame_px >= 1920ULL * 1080ULL) ? 1 : 0;
            dec_in[DIJUN_VCDEC_IN_OFF_BOOST]     = (is_4k_plus || is_1080p_plus) ? 1u : 0u;
            dec_in[DIJUN_VCDEC_IN_OFF_SECURE]    = 0u; /* +0x295 is secure flag; NEVER set 1 for non-secure sessions! */
            memcpy(dec_in + DIJUN_VCDEC_IN_OFF_FORMAT,  &dvfs_fmt, 4u);
            memcpy(dec_in + DIJUN_VCDEC_IN_OFF_WIDTH,   &dvfs_w, 4u);
            memcpy(dec_in + DIJUN_VCDEC_IN_OFF_HEIGHT,  &dvfs_h, 4u);
            memcpy(dec_in + DIJUN_VCDEC_IN_OFF_FPS,     &dvfs_fps, 4u);
            memcpy(dec_in + DIJUN_VCDEC_IN_OFF_BITRATE, &dvfs_br_mbps, 4u);
            dec_in[DIJUN_VCDEC_IN_OFF_HIGH_PRIO] = is_4k_plus ? 1u : 0u;

            int32_t dret = ctx->hw_ops.vcdec_decode(sess->hw_dec_inst, dec_out, dec_in);
            const uint8_t *next_va = NULL;
            uint64_t next_ba = 0u;
            uint32_t data_left = 0u;
            memcpy(&next_va, dec_out + 0x00u, sizeof(void *));
            memcpy(&next_ba, dec_out + 0x08u, 8u);
            memcpy(&data_left, dec_out + 0x10u, 4u);

            if (dret == DIJUN_VCDEC_RESOLUTION_CHANGED &&
                (sess->ext_pool_mode || sess->ext_fallback_active)) {
                /* SPEC §3.3.(2) Step 1 + VPU-BUG-04:
                 *   Mark old generation retiring in both ext_pool_mode and ext_fallback_active,
                 *   record new dimensions, stash packet, and notify client to reconfig Port 1! */
                hw_accepted = 1;
                sess->hw_dec_hdrs_ready = 1;
                ext_res_change_stop = 1;
                uint32_t old_gen = sess->active_pool_gen;
                dijun_vpu_hw_mem_mark_gen_retiring(sess, old_gen);
                sess->retiring_pool_gen = old_gen;
                sess->active_pool_gen = old_gen + 1u;
                sess->ext_iq_reset_done = 0;
                sess->pending_res_reconfig = 1;
                sess->hw_dec_info_set = 0;
                sess->ext_stride_bytes = 0u;
                sess->ext_chroma_stride = 0u;
                sess->ext_slice_height = 0u;
                sess->headroom_reconfig_done = 0u;
                sess->recal_deferred_logs = 0u;

                if (ctx->hw_ops.vcdec_get_info) {
                    memset(seq_inf, 0, 0x500u);
                    if (ctx->hw_ops.vcdec_get_info(sess->hw_dec_inst, seq_inf) == 0) {
                        uint32_t sw = 0u, sh = 0u;
                        uint32_t cx = 0u, cw = 0u, cy = 0u, ch = 0u, inter = 0u;
                        memcpy(&sw, seq_inf + 0x18u, 4u);
                        memcpy(&sh, seq_inf + 0x1cu, 4u);
                        memcpy(&cx, seq_inf + 0x54u, 4u);
                        memcpy(&cw, seq_inf + 0x58u, 4u);
                        memcpy(&cy, seq_inf + 0x5cu, 4u);
                        memcpy(&ch, seq_inf + 0x60u, 4u);
                        memcpy(&inter, seq_inf + DIJUN_VCDEC_SEQ_OFF_INTERLACED, 4u);
                        if (sw >= 16u && sw <= 8192u && sh >= 16u && sh <= 8192u) {
                            uint32_t vw = sw, vh = sh;
                            compute_dec_visible_dims(sw, sh, cx, cy, cw, ch,
                                                     req_w ? req_w : sess->width,
                                                     req_h ? req_h : sess->height,
                                                     &vw, &vh);
                            sess->hw_dec_seq_w = sw;
                            sess->hw_dec_seq_h = sh;
                            sess->hw_dec_vis_w = vw;
                            sess->hw_dec_vis_h = vh;
                            sess->hw_dec_crop_x = cx;
                            sess->hw_dec_crop_y = cy;
                            sess->hw_dec_crop_w = cw;
                            sess->hw_dec_crop_h = ch;
                            sess->hw_dec_interlaced = inter ? 1u : 0u;
                            /* Preserve old sequence hw_dec_ppu_crop_* while draining old DPB frames
                             * (prevents double-crop on non-zero crop_x/y tail frames); mark stale so
                             * expected_dec_out_slice_h() computes prospective new compact crop! */
                            sess->hw_dec_res_chg_crop_stale = 1u;
                            sess->width = vw;
                            sess->height = vh;
                        }
                    }
                }
                if (sess->ext_fallback_active) {
                    free_internal_dpb_pool(ctx, sess);
                }
                {
                    const uint8_t *stash_va = (subframes_decoded == 0) ? base_va : cur_va;
                    size_t stash_len = (subframes_decoded == 0) ? total_len : cur_len;
                    (void)stash_res_chg_packet(sess, stash_va, stash_len, pts, is_eos, in_flags);
                }
                break;
            }

            if (dret == DIJUN_VCDEC_HDRS_RDY || dret == DIJUN_VCDEC_RESOLUTION_CHANGED) {
                hw_accepted = 1;
                sess->hw_dec_hdrs_ready = 1;
                sess->dec_consec_strm_err = 0u;
                uint32_t prev_sess_w = sess->width;
                uint32_t prev_sess_h = sess->height;
                uint32_t prev_seq_w = sess->hw_dec_seq_w;
                uint32_t prev_seq_h = sess->hw_dec_seq_h;
                uint32_t prev_vis_w = sess->hw_dec_vis_w;
                uint32_t prev_vis_h = sess->hw_dec_vis_h;
                uint32_t prev_cx = sess->hw_dec_crop_x;
                uint32_t prev_cy = sess->hw_dec_crop_y;
                uint32_t prev_cw = sess->hw_dec_crop_w;
                uint32_t prev_ch = sess->hw_dec_crop_h;
                uint8_t  prev_inter = sess->hw_dec_interlaced;
                if (dret == DIJUN_VCDEC_RESOLUTION_CHANGED) {
                    /* Internal DPB mode: drain old pictures & rebuild internal DPB pool (VPU-BUG-09: cap 64) */
                    resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
                    sess->has_eos_peek_pic = 0;
                    for (uint32_t drn = 0u; drn < 64u; drn++) {
                        memset(dec_pic, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
                        if (ctx->hw_ops.vcdec_next_picture(sess->hw_dec_inst, dec_pic, 1u) != DIJUN_VCDEC_PIC_RDY) {
                            break;
                        }
                        if (ctx->hw_ops.vcdec_pic_consumed) {
                            (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, dec_pic);
                        }
                    }
                    sess->hw_dec_in_flight = 0u;
                    dijun_vpu_pts_rpu_clear(sess);
                    free_internal_dpb_pool(ctx, sess);
                    sess->hw_dec_info_set = 0;
                }
                if (ctx->hw_ops.vcdec_get_info) {
                    memset(seq_inf, 0, 0x500u);
                    if (ctx->hw_ops.vcdec_get_info(sess->hw_dec_inst, seq_inf) == 0) {
                        uint32_t sw = 0u, sh = 0u;
                        uint32_t cx = 0u, cw = 0u, cy = 0u, ch = 0u, inter = 0u;
                        memcpy(&sw, seq_inf + 0x18u, 4u);
                        memcpy(&sh, seq_inf + 0x1cu, 4u);
                        memcpy(&cx, seq_inf + 0x54u, 4u);
                        memcpy(&cw, seq_inf + 0x58u, 4u);
                        memcpy(&cy, seq_inf + 0x5cu, 4u);
                        memcpy(&ch, seq_inf + 0x60u, 4u);
                        memcpy(&inter, seq_inf + DIJUN_VCDEC_SEQ_OFF_INTERLACED, 4u);
                        if (sw >= 16u && sw <= 8192u && sh >= 16u && sh <= 8192u) {
                            uint32_t vw = sw, vh = sh;
                            compute_dec_visible_dims(sw, sh, cx, cy, cw, ch,
                                                     req_w ? req_w : sess->width,
                                                     req_h ? req_h : sess->height,
                                                     &vw, &vh);
                            if (prev_seq_w != 0u && (sw != prev_seq_w || sh != prev_seq_h)) {
                                sess->headroom_reconfig_done = 0u;
                            }
                            sess->hw_dec_seq_w = sw;
                            sess->hw_dec_seq_h = sh;
                            sess->hw_dec_vis_w = vw;
                            sess->hw_dec_vis_h = vh;
                            sess->hw_dec_crop_x = cx;
                            sess->hw_dec_crop_y = cy;
                            sess->hw_dec_crop_w = cw;
                            sess->hw_dec_crop_h = ch;
                            sess->hw_dec_interlaced = inter ? 1u : 0u;
                            sess->width = vw;
                            sess->height = vh;
                            uint32_t sb2 = dijun_vpu_aligned_stride_bytes(sw, dst_fmt);
                            uint32_t sh2 = (sh + 15u) & ~15u;
                            size_t need2 = (size_t)sb2 * (size_t)sh2 * 3u / 2u;
                            if (need2 > fallback_dpb_sz) fallback_dpb_sz = need2;
                        }
                    }
                }
                int geom_dims_changed = (prev_seq_w != 0u &&
                                         (sess->hw_dec_seq_w != prev_seq_w ||
                                          sess->hw_dec_seq_h != prev_seq_h ||
                                          sess->hw_dec_vis_w != prev_vis_w ||
                                          sess->hw_dec_vis_h != prev_vis_h)) ? 1 : 0;
                int dims_changed = (geom_dims_changed ||
                                    (prev_seq_w != 0u &&
                                     (sess->hw_dec_crop_x != prev_cx ||
                                      sess->hw_dec_crop_y != prev_cy ||
                                      sess->hw_dec_crop_w != prev_cw ||
                                      sess->hw_dec_crop_h != prev_ch ||
                                      sess->hw_dec_interlaced != prev_inter))) ? 1 : 0;
                if (dret == DIJUN_VCDEC_HDRS_RDY &&
                    (sess->ext_pool_mode || sess->ext_fallback_active) &&
                    sess->hw_dec_info_set && geom_dims_changed) {
                    /* T6 (P0-5): OS4 libvpudec.so (HEVC DASH adaptive switch, e.g. 1280x720->1920x1080)
                     * may return DIJUN_VCDEC_HDRS_RDY (4) instead of RESOLUTION_CHANGED (11) mid-stream.
                     * Never call VCDecSetInfo in-place against active old-gen slots (which leaves stale
                     * next_buf_size, cur_ys vs ext_sb stride mismatch, dret=12 stalls, and OMX crop
                     * mismatch). Route mid-stream dimension changes through the 4-step drain + Port 1
                     * reconfig state machine identically to DIJUN_VCDEC_RESOLUTION_CHANGED! */
                    uint32_t old_gen = sess->active_pool_gen;
                    dijun_vpu_hw_mem_mark_gen_retiring(sess, old_gen);
                    sess->retiring_pool_gen = old_gen;
                    sess->active_pool_gen = old_gen + 1u;
                    sess->ext_iq_reset_done = 0;
                    sess->pending_res_reconfig = 1;
                    sess->hw_dec_info_set = 0;
                    sess->hw_dec_res_chg_crop_stale = 1u;
                    sess->ext_stride_bytes = 0u;
                    sess->ext_chroma_stride = 0u;
                    sess->ext_slice_height = 0u;
                    sess->headroom_reconfig_done = 0u;
                    sess->recal_deferred_logs = 0u;
                    if (sess->ext_fallback_active) {
                        free_internal_dpb_pool(ctx, sess);
                    }
                    dijun_vpu_hw_logf(ctx,
                        "hdrs_rdy mid_stream_res_chg: sid=%u codec=%u gen=%u->%u %ux%u(%ux%u)->%ux%u(%ux%u) owned=%u",
                        sess->session_id, sess->codec_type, old_gen, sess->active_pool_gen,
                        prev_seq_w, prev_seq_h, prev_vis_w, prev_vis_h,
                        sess->hw_dec_seq_w, sess->hw_dec_seq_h,
                        sess->hw_dec_vis_w, sess->hw_dec_vis_h,
                        count_ext_owned_by_client_slots(sess));
                    {
                        const uint8_t *stash_va = (subframes_decoded == 0) ? base_va : cur_va;
                        size_t stash_len = (subframes_decoded == 0) ? total_len : cur_len;
                        (void)stash_res_chg_packet(sess, stash_va, stash_len, pts, is_eos, in_flags);
                    }
                    ext_res_change_stop = 1;
                    break;
                }
                if (sess->ext_pool_mode && sess->hw_dec_info_set && !dims_changed) {
                    /* R3.6: Same-dimension repeated HDRS_RDY while InputQueue is live: skip
                     * VCDecSetInfo/VCDecGetBufferInfo (prevents InputQueueReset wipe), feed any
                     * newly registered slots, and advance bitstream cursor! */
                    int fed_same = dijun_vpu_hw_mem_feed_registered_to_dec(sess);
                    uint32_t avail_same = dijun_vpu_hw_mem_count_avail_dec_slots(sess);
                    uint32_t owned_same = count_ext_owned_by_client_slots(sess);
                    uint32_t skip_sb = sess->stride_bytes;
                    if (sess->hw_dec_cfg) {
                        memcpy(&skip_sb,
                               sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE,
                               4u);
                    }
                    dijun_vpu_hw_logf(ctx,
                        "hdrs_rdy dret=%d sid=%u codec=%u %ux%u ext=1 sb=%u same_dims_skip=1 avail=%u fed=%d owned=%u",
                        dret, sess->session_id, sess->codec_type,
                        sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width,
                        sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height,
                        skip_sb, avail_same, fed_same, owned_same);
                    if (data_left == 0u && (next_va != NULL || next_ba != 0u)) {
                        break;
                    }
                    if (data_left > 0u && data_left < cur_len) {
                        if (next_va > cur_va && next_va < base_va + total_len) {
                            cur_va = next_va;
                            cur_ba = (next_ba != 0u) ? next_ba : (base_ba + (uint64_t)(cur_va - base_va));
                        } else {
                            size_t consumed = cur_len - (size_t)data_left;
                            cur_va += consumed;
                            cur_ba += (uint64_t)consumed;
                        }
                        cur_len = data_left;
                    }
                    continue;
                }
                uint32_t cfg_w = sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width;
                uint32_t cfg_h = sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height;
                uint32_t cfg_fmt = sess->ext_pool_mode ? sess->ext_color_format : dst_fmt;
                int cfg_afbc = sess->ext_afbc_active;
                /* R3.3-G3 + R3.7: Auto-disable AFBC on non-8px-aligned sequences (e.g. 1920x804)
                 * before VCDecSetInfo while preserving valid ext_stride_bytes (e.g. Mali 128B). */
                if (cfg_afbc && ((cfg_w & 7u) != 0u || (cfg_h & 7u) != 0u ||
                                 cfg_w > 8192u || cfg_h > 8192u)) {
                    dijun_vpu_hw_logf(ctx,
                                      "hdrs_rdy AFBC non-8px/limit disable: sid=%u seq=%ux%u",
                                      sess->session_id, cfg_w, cfg_h);
                    cfg_afbc = 0;
                    sess->ext_afbc_active = 0;
                }
                struct dijun_ppu0_crop_cfg pp_crop;
                compute_ppu0_compact_crop(sess, cfg_afbc, &pp_crop);
                uint32_t cfg_eff_w = pp_crop.enabled ? pp_crop.w : cfg_w;
                uint32_t cfg_sb = 0u, cfg_csb = 0u;
                compute_dec_linear_strides(sess, cfg_eff_w, cfg_fmt, &cfg_sb, &cfg_csb);
                if (sess->hw_dec_cfg) {
                    apply_ppu0_config_v2(sess->hw_dec_cfg, cfg_fmt, sess->bit_depth,
                                         cfg_sb, cfg_csb, cfg_afbc, &pp_crop);
                }
                if (ctx->hw_ops.vcdec_set_info && sess->hw_dec_cfg) {
                    int32_t sret = ctx->hw_ops.vcdec_set_info(
                        sess->hw_dec_inst, sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET);
                    /* R3.3-G3 + R3.7: If VCDecSetInfo returns -1 with AFBC enabled (e.g. 1280x536),
                     * automatically downgrade to linear preserving ext_stride_bytes and retry once! */
                    if (sret == DIJUN_VCDEC_PARAM_ERROR && cfg_afbc) {
                        dijun_vpu_hw_logf(ctx,
                                          "hdrs_rdy vcdec_set_info sret=-1 afbc->linear retry: sid=%u seq=%ux%u",
                                          sess->session_id, cfg_w, cfg_h);
                        cfg_afbc = 0;
                        sess->ext_afbc_active = 0;
                        compute_ppu0_compact_crop(sess, 0, &pp_crop);
                        cfg_eff_w = pp_crop.enabled ? pp_crop.w : cfg_w;
                        compute_dec_linear_strides(sess, cfg_eff_w, cfg_fmt, &cfg_sb, &cfg_csb);
                        apply_ppu0_config_v2(sess->hw_dec_cfg, cfg_fmt, sess->bit_depth,
                                             cfg_sb, cfg_csb, 0, &pp_crop);
                        sret = ctx->hw_ops.vcdec_set_info(
                            sess->hw_dec_inst, sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET);
                    }
                    /* MOD04-R4 Fail-Safe: If VCDecSetInfo rejects PPU0 crop on an unexpected stream,
                     * transparently clear PPU0 crop and retry once with standard uncropped linear output. */
                    if (sret != 0 && !cfg_afbc && pp_crop.enabled) {
                        dijun_vpu_hw_logf(ctx,
                                          "hdrs_rdy vcdec_set_info pp_crop->uncropped retry: sret=%d sid=%u seq=%ux%u crop=%u,%u,%ux%u",
                                          sret, sess->session_id, cfg_w, cfg_h,
                                          pp_crop.x, pp_crop.y, pp_crop.w, pp_crop.h);
                        memset(&pp_crop, 0, sizeof(pp_crop));
                        compute_dec_linear_strides(sess, cfg_w, cfg_fmt, &cfg_sb, &cfg_csb);
                        apply_ppu0_config_v2(sess->hw_dec_cfg, cfg_fmt, sess->bit_depth,
                                             cfg_sb, cfg_csb, 0, NULL);
                        sret = ctx->hw_ops.vcdec_set_info(
                            sess->hw_dec_inst, sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET);
                    }
                    if (sret == 0) {
                        sess->hw_dec_info_set = 1;
                        sess->stride_bytes = cfg_sb;
                        record_ppu0_crop_state(sess, &pp_crop, cfg_afbc);
                        sess->slice_height = (sess->hw_dec_ppu_crop_active && !cfg_afbc)
                                                 ? sess->hw_dec_ppu_crop_h
                                                 : ((cfg_h + 15u) & ~15u);
                    } else {
                        record_ppu0_crop_state(sess, NULL, 0);
                        uint32_t log_w = sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width;
                        uint32_t log_h = sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height;
                        uint32_t c_x = 0u, c_w = 0u, c_y = 0u, c_h = 0u;
                        memcpy(&c_x, seq_inf + 0x54u, 4u);
                        memcpy(&c_w, seq_inf + 0x58u, 4u);
                        memcpy(&c_y, seq_inf + 0x5cu, 4u);
                        memcpy(&c_h, seq_inf + 0x60u, 4u);
                        dijun_vpu_hw_logf(ctx,
                            "vcdec_set_info failed sret=%d sid=%u codec=%u seq=%ux%u sess=%ux%u crop=%u,%u,%u,%u ext=%d afbc=%d non8=%d",
                            sret, sess->session_id, sess->codec_type,
                            log_w, log_h, sess->width, sess->height,
                            c_x, c_y, c_w, c_h,
                            sess->ext_pool_mode, sess->ext_afbc_active,
                            ((log_w & 7u) != 0u || (log_h & 7u) != 0u) ? 1 : 0);
                        if (sess->ext_pool_mode && !sess->ext_fallback_attempted && !sess->ext_afbc_active) {
                            need_ext_fallback = 1;
                            fallback_reason = sret;
                        }
                        hw_accepted = 0;
                        break;
                    }
                } else {
                    record_ppu0_crop_state(sess, &pp_crop, cfg_afbc);
                }
                uint64_t next_buf_sz = 0u;
                uint32_t req_buf_num = 0u;
                if (ctx->hw_ops.vcdec_get_buf_info) {
                    (void)drain_vcdec_get_buf_info(sess, buf_inf, &next_buf_sz, &req_buf_num);
                }
                uint32_t geo_h = (sess->hw_dec_ppu_crop_active && sess->hw_dec_ppu_crop_h >= 16u)
                                     ? sess->hw_dec_ppu_crop_h
                                     : ((sess->codec_type == DIJUN_VPU_CODEC_AVC)
                                            ? ((cfg_h + 15u) & ~15u)
                                            : ((sess->codec_type == DIJUN_VPU_CODEC_HEVC)
                                                   ? ((cfg_h + 7u) & ~7u)
                                                   : ((cfg_h + 1u) & ~1u)));
                {
                    uint64_t geo_min_sz = 0u;
                    if (cfg_afbc) {
                        geo_min_sz = dijun_vpu_calc_afbc_min_bytes(
                            cfg_w, cfg_h, dijun_vpu_fmt_is_p010(cfg_fmt) ? 1 : 0, NULL, NULL);
                    } else {
                        geo_min_sz = (uint64_t)cfg_sb * (uint64_t)geo_h +
                                     (uint64_t)cfg_sb * (((uint64_t)geo_h + 1ULL) / 2ULL);
                    }
                    if (next_buf_sz < geo_min_sz) {
                        next_buf_sz = geo_min_sz;
                        if (next_buf_sz > sess->hw_dec_min_buf_sz) {
                            sess->hw_dec_min_buf_sz = next_buf_sz;
                        }
                    }
                }
                uint32_t log_sb = cfg_afbc ? 0u : cfg_sb;
                if (sess->ext_pool_mode) {
                    uint32_t valid_slots = 0u, min_slot_sz = 0u;
                    int vrc = dijun_vpu_hw_mem_validate_ext_pool_for_hdrs(sess, next_buf_sz, req_buf_num,
                                                                         &valid_slots, &min_slot_sz);
                    int is_avc_hevc = (sess->codec_type == DIJUN_VPU_CODEC_AVC ||
                                       sess->codec_type == DIJUN_VPU_CODEC_HEVC) ? 1 : 0;
                    if (vrc == 0 && !cfg_afbc && sess->ext_stride_bytes > 0u) {
                        uint32_t cfg_even_w = (cfg_eff_w + 1u) & ~1u;
                        uint32_t cfg_min_row_b = cfg_even_w * (dijun_vpu_fmt_is_p010(cfg_fmt) ? 2u : 1u);
                        uint32_t cfg_base_sb = dijun_vpu_aligned_stride_bytes(cfg_eff_w, cfg_fmt);
                        if (sess->ext_stride_bytes < cfg_min_row_b ||
                            (sess->ext_stride_bytes % 64u) != 0u ||
                            (client_bp && is_avc_hevc && sess->ext_stride_bytes > cfg_base_sb + 128u)) {
                            vrc = -ENOSPC;
                        }
                    }
                    if (vrc == 0 && !cfg_afbc && sess->ext_slice_height > 0u &&
                        sess->ext_slice_height < geo_h) {
                        vrc = -ENOSPC;
                    }
                    uint32_t eff_req_bufs = (req_buf_num > 0u) ? req_buf_num : 1u;
                    uint32_t need_with_headroom = eff_req_bufs;
                    if (client_bp) {
                        uint32_t hr = dec_ext_pool_headroom_bufs(sess, cfg_w, cfg_h, cfg_fmt);
                        need_with_headroom = eff_req_bufs + hr;
                        if (need_with_headroom > DIJUN_VPU_MAX_EXT_OUT_BUFS) {
                            need_with_headroom = DIJUN_VPU_MAX_EXT_OUT_BUFS;
                        }
                    }
                    int headroom_short = (vrc == 0 && valid_slots < need_with_headroom &&
                                          sess->hdr_reconfig_attempts == 0u &&
                                          !sess->headroom_reconfig_done) ? 1 : 0;
                    uint32_t eff_vis_w = sess->hw_dec_vis_w ? sess->hw_dec_vis_w : cfg_w;
                    uint32_t eff_vis_h = sess->hw_dec_vis_h ? sess->hw_dec_vis_h : cfg_h;
                    uint32_t prev_even_w = (prev_sess_w + 1u) & ~1u;
                    uint32_t prev_even_h = (prev_sess_h + 1u) & ~1u;
                    uint32_t vis_even_w  = (eff_vis_w + 1u) & ~1u;
                    uint32_t vis_even_h  = (eff_vis_h + 1u) & ~1u;
                    int init_dim_mismatch = (client_bp && is_avc_hevc && prev_seq_w == 0u &&
                                             prev_sess_w >= 16u && prev_sess_h >= 16u &&
                                             (vis_even_w != prev_even_w || vis_even_h != prev_even_h) &&
                                             sess->hdr_reconfig_attempts == 0u) ? 1 : 0;
                    if (vrc != 0 || headroom_short || init_dim_mismatch) {
                        uint32_t owned_rej = count_ext_owned_by_client_slots(sess);
                        dijun_vpu_hw_logf(ctx,
                            "hdrs_rdy dret=%d sid=%u codec=%u %ux%u ext=1 sb=%u need_sz=%llu req_bufs=%u avail=%u fed=0 owned=%u pp_crop=%ux%u",
                            dret, sess->session_id, sess->codec_type,
                            cfg_w, cfg_h, log_sb, (unsigned long long)next_buf_sz, req_buf_num,
                            dijun_vpu_hw_mem_count_avail_dec_slots(sess), owned_rej,
                            sess->hw_dec_ppu_crop_active ? sess->hw_dec_ppu_crop_w : 0u,
                            sess->hw_dec_ppu_crop_active ? sess->hw_dec_ppu_crop_h : 0u);
                        dijun_vpu_hw_logf(ctx,
                            "hdrs_rdy ext_pool %s: sid=%u codec=%u %ux%u rc=%d need_sz=%llu min_slot_sz=%u need_bufs=%u headroom=%u valid_slots=%u reconfig_try=%u",
                            (vrc != 0) ? "reject" : (init_dim_mismatch ? "init_dim_mismatch" : "headroom_expand"),
                            sess->session_id, sess->codec_type, cfg_w, cfg_h,
                            vrc, (unsigned long long)next_buf_sz, min_slot_sz,
                            req_buf_num, need_with_headroom, valid_slots, sess->hdr_reconfig_attempts);
                        if (eff_req_bufs <= DIJUN_VPU_MAX_EXT_OUT_BUFS &&
                            sess->hdr_reconfig_attempts < 3u) {
                            if (need_with_headroom > eff_req_bufs) {
                                sess->headroom_reconfig_done = 1u;
                            }
                            int same_w_reconfig =
                                ((prev_seq_w != 0u &&
                                  (prev_seq_w == cfg_w || prev_vis_w == sess->hw_dec_vis_w)) ||
                                 (prev_seq_w == 0u && prev_sess_w != 0u &&
                                  (prev_sess_w == cfg_w || prev_sess_w == sess->hw_dec_vis_w)))
                                    ? 1
                                    : 0;
                            trigger_ext_hdr_reconfig(sess, cfg_w, cfg_h,
                                                     next_buf_sz, eff_req_bufs,
                                                     need_with_headroom, same_w_reconfig,
                                                     cur_va, cur_len, pts, is_eos, in_flags, resp);
                            rc = 0;
                            hw_accepted = 0;
                            break;
                        }
                        if (!sess->ext_fallback_attempted && !sess->ext_afbc_active) {
                            need_ext_fallback = 1;
                            fallback_reason = vrc;
                        }
                        hw_accepted = 0;
                        break;
                    }
                    int fed = dijun_vpu_hw_mem_feed_registered_to_dec(sess);
                    uint32_t avail_after_feed = dijun_vpu_hw_mem_count_avail_dec_slots(sess);
                    uint32_t owned_now = count_ext_owned_by_client_slots(sess);
                    dijun_vpu_hw_logf(ctx,
                        "hdrs_rdy dret=%d sid=%u codec=%u %ux%u ext=1 sb=%u need_sz=%llu req_bufs=%u avail=%u fed=%d owned=%u pp_crop=%ux%u",
                        dret, sess->session_id, sess->codec_type,
                        cfg_w, cfg_h, log_sb, (unsigned long long)next_buf_sz, req_buf_num,
                        avail_after_feed, fed, owned_now,
                        sess->hw_dec_ppu_crop_active ? sess->hw_dec_ppu_crop_w : 0u,
                        sess->hw_dec_ppu_crop_active ? sess->hw_dec_ppu_crop_h : 0u);
                    int partial_client_hold = (valid_slots >= eff_req_bufs && owned_now > 0u) ? 1 : 0;
                    int post_headroom_short = (!partial_client_hold &&
                                               avail_after_feed >= eff_req_bufs &&
                                               avail_after_feed < need_with_headroom &&
                                               sess->hdr_reconfig_attempts == 0u &&
                                               !sess->headroom_reconfig_done) ? 1 : 0;
                    if ((!partial_client_hold && avail_after_feed < eff_req_bufs) || post_headroom_short) {
                        dijun_vpu_hw_logf(ctx,
                            "hdrs_rdy ext_pool post-feed %s: sid=%u codec=%u avail=%u need=%u headroom=%u owned=%u reconfig_try=%u",
                            post_headroom_short ? "headroom_expand" : "shortfall",
                            sess->session_id, sess->codec_type, avail_after_feed,
                            eff_req_bufs, need_with_headroom, owned_now,
                            sess->hdr_reconfig_attempts);
                        if (eff_req_bufs <= DIJUN_VPU_MAX_EXT_OUT_BUFS &&
                            sess->hdr_reconfig_attempts < 3u) {
                            if (need_with_headroom > eff_req_bufs) {
                                sess->headroom_reconfig_done = 1u;
                            }
                            int same_w_reconfig =
                                ((prev_seq_w != 0u &&
                                  (prev_seq_w == cfg_w || prev_vis_w == sess->hw_dec_vis_w)) ||
                                 (prev_seq_w == 0u && prev_sess_w != 0u &&
                                  (prev_sess_w == cfg_w || prev_sess_w == sess->hw_dec_vis_w)))
                                    ? 1
                                    : 0;
                            trigger_ext_hdr_reconfig(sess, cfg_w, cfg_h,
                                                     next_buf_sz, eff_req_bufs,
                                                     need_with_headroom, same_w_reconfig,
                                                     cur_va, cur_len, pts, is_eos, in_flags, resp);
                            rc = 0;
                            hw_accepted = 0;
                            break;
                        }
                        if (!sess->ext_fallback_attempted && !sess->ext_afbc_active) {
                            need_ext_fallback = 1;
                            fallback_reason = -ENOSPC;
                        }
                        hw_accepted = 0;
                        break;
                    }
                    sess->hdr_reconfig_attempts = 0u;
                } else {
                    (void)supply_internal_dpb_buffers(sess, buf_inf, fallback_dpb_sz);
                    dijun_vpu_hw_logf(ctx,
                        "hdrs_rdy dret=%d sid=%u codec=%u %ux%u ext=0 sb=%u need_sz=%llu req_bufs=%u avail=%u fed=0 owned=0 pp_crop=%ux%u",
                        dret, sess->session_id, sess->codec_type,
                        sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width,
                        sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height,
                        log_sb, (unsigned long long)next_buf_sz, req_buf_num, sess->hw_dec_dpb_cnt,
                        sess->hw_dec_ppu_crop_active ? sess->hw_dec_ppu_crop_w : 0u,
                        sess->hw_dec_ppu_crop_active ? sess->hw_dec_ppu_crop_h : 0u);
                }
                if (data_left == 0u && (next_va != NULL || next_ba != 0u)) {
                    break;
                }
                if (data_left > 0u && data_left < cur_len) {
                    if (next_va > cur_va && next_va < base_va + total_len) {
                        cur_va = next_va;
                        cur_ba = (next_ba != 0u) ? next_ba : (base_ba + (uint64_t)(cur_va - base_va));
                    } else {
                        size_t consumed = cur_len - (size_t)data_left;
                        cur_va += consumed;
                        cur_ba += (uint64_t)consumed;
                    }
                    cur_len = data_left;
                }
                continue;
            }

            if (dret == DIJUN_VCDEC_WAITING_FOR_BUFFER || dret == DIJUN_VCDEC_NO_DECODING_BUFFER) {
                if ((!sess->hw_dec_hdrs_ready || !sess->hw_dec_info_set) &&
                    (!sess->ext_pool_mode || dret == DIJUN_VCDEC_NO_DECODING_BUFFER ||
                     sess->dec_consec_strm_err > 0u)) {
                    /* Pre-header NULL-storage guard: real silicon 4K HEVC streams missing
                     * initial VPS/SPS trigger consec dret=-19 followed by dret=12/-99 while
                     * hw_dec_hdrs_ready==0 and hw_dec_info_set==0. Calling VCDecAddBuffer or
                     * VCDecGetBufferInfo before HDRS_RDY+VCDecSetInfo crashes libvpudec.so at
                     * HevcAddParasiticBuf+0x44 (addr=0x7710, pc-lr=0xa2b0), and returning
                     * EXT_BUF_MISS without NEED_MORE_INPUT in ext_pool_mode=1 permanently
                     * deadlocks OMX on ext_miss_wait (owned==0, FTB never arrives) while
                     * bypassing the 64-frame circuit breaker.
                     * Note: pre-header ext_pool_mode + WAITING_FOR_BUFFER with dec_consec_strm_err==0
                     * still records ext_buf_miss_count (MOD03-R3.3-T25 Part B) while guarding
                     * VCDecAddBuffer/VCDecGetBufferInfo and emitting NEED_MORE_INPUT below. */
                    uint32_t consec = sess->dec_consec_strm_err + 1u;
                    sess->dec_consec_strm_err = consec;
                    if (consec <= 4u || (consec & 15u) == 0u) {
                        dijun_vpu_hw_logf(ctx,
                            "vcdec_decode pre_hdr_buf_guard dret=%d sid=%u codec=%u consec=%u hdrs=%d info=%d",
                            dret, sess->session_id, sess->codec_type, consec,
                            sess->hw_dec_hdrs_ready, sess->hw_dec_info_set);
                    }
                    if (consec >= 64u) {
                        dijun_vpu_hw_logf(ctx,
                            "vcdec_decode pre_hdr circuit-breaker tripped: dret=%d sid=%u consec=%u -> -EIO",
                            dret, sess->session_id, consec);
                        hw_accepted = 0;
                        rc = -EIO;
                        break;
                    }
                    hw_accepted = 1;
                    break;
                }
                int added = sess->ext_pool_mode
                                ? dijun_vpu_hw_mem_feed_registered_to_dec(sess)
                                : supply_internal_dpb_buffers(sess, buf_inf, fallback_dpb_sz);
                if (added <= 0) {
                    uint32_t avail_now = sess->ext_pool_mode
                                             ? dijun_vpu_hw_mem_count_avail_dec_slots(sess)
                                             : sess->hw_dec_dpb_cnt;
                    uint32_t owned_now = sess->ext_pool_mode
                                             ? count_ext_owned_by_client_slots(sess)
                                             : 0u;
                    /* F6-3 + w49-t1 + R3.2-F5 guard: NEVER call VCDecGetBufferInfo whenever
                     * avail_now == 0 OR owned_now > 0 (client holds frames causing DPB backpressure),
                     * because VCDecGetBufferInfo resets InputQueue and deadlocks subsequent
                     * RETURN_OUT_BUF replays! Only probe mid-stream DPB shortfall when ALL slots
                     * are idle in decoder (owned_now == 0 && avail_now > 0) yet HW rejects decode. */
                    if (sess->ext_pool_mode && sess->hw_dec_hdrs_ready && sess->hw_dec_info_set &&
                        avail_now > 0u && owned_now == 0u &&
                        !sess->ext_fallback_attempted && !sess->ext_afbc_active &&
                        ctx->hw_ops.vcdec_get_buf_info) {
                        uint64_t mid_sz = 0u;
                        uint32_t mid_num = 0u;
                        /* MOD04-R3: Loop VCDecGetBufferInfo via drain_vcdec_get_buf_info so
                         * mid-stream release_buffer==1 drains all buf_to_free[] slots cleanly,
                         * updates in_hw_queue shadow state, and sees true next_buf_size! */
                        uint32_t mid_popped = drain_vcdec_get_buf_info(sess, buf_inf, &mid_sz, &mid_num);
                        if ((mid_sz > 0u || mid_num > 0u) &&
                            dijun_vpu_hw_mem_validate_ext_pool_for_hdrs(sess, mid_sz, mid_num, NULL, NULL) != 0) {
                            need_ext_fallback = 1;
                            fallback_reason = -ERANGE;
                            hw_accepted = 0;
                            break;
                        }
                        if (mid_popped > 0u) {
                            int refed = dijun_vpu_hw_mem_feed_registered_to_dec(sess);
                            if (refed > 0) {
                                continue;
                            }
                        }
                    }
                    dpb_stalls++;
                    if (dret == DIJUN_VCDEC_NO_DECODING_BUFFER && sess->ext_pool_mode &&
                        avail_now > 0u && owned_now == 0u) {
                        dijun_vpu_hw_logf(ctx,
                            "wait_buf_stall dret=%d sid=%u codec=%u %ux%u ext=%d avail=%u owned=%u stalls=%d",
                            dret, sess->session_id, sess->codec_type,
                            sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width,
                            sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height,
                            sess->ext_pool_mode, avail_now, owned_now, dpb_stalls);
                        /* All external slots are already in decoder InputQueue yet HW returned -99;
                         * client holds 0 buffers so RETURN_OUT_BUF can never arrive -> fallback or fail. */
                        if (!sess->ext_fallback_attempted && !sess->ext_afbc_active) {
                            need_ext_fallback = 1;
                            fallback_reason = dret;
                        }
                        hw_accepted = 0;
                        break;
                    }
                    if (sess->ext_pool_mode) {
                        hw_accepted = 1;
                        ext_buf_miss_stop = 1;
                        sess->ext_buf_miss_count++;
                        uint32_t mc = sess->ext_buf_miss_count;
                        if (mc == 1u || mc == 4u || mc == 16u ||
                            (mc >= 64u && (mc % 64u) == 0u)) {
                            dijun_vpu_hw_logf(ctx,
                                "ext_buf_miss: sid=%u codec=%u cnt=%u dret=%d avail=%u owned=%u bp=%d dec=%llu ret=%llu",
                                sess->session_id, sess->codec_type, mc, dret,
                                avail_now, owned_now, client_bp,
                                (unsigned long long)__atomic_load_n(&sess->dec_pics_emitted, __ATOMIC_RELAXED),
                                (unsigned long long)__atomic_load_n(&sess->ext_bufs_returned, __ATOMIC_RELAXED));
                        }
                        if (!client_bp) {
                            (void)stash_res_chg_packet(sess, cur_va, cur_len, pts, is_eos, in_flags);
                        }
                        break;
                    }
                    dijun_vpu_hw_logf(ctx,
                        "wait_buf_stall dret=%d sid=%u codec=%u %ux%u ext=%d avail=%u owned=%u stalls=%d",
                        dret, sess->session_id, sess->codec_type,
                        sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width,
                        sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height,
                        sess->ext_pool_mode, avail_now, owned_now, dpb_stalls);
                    if (dpb_stalls >= 2) {
                        hw_accepted = 0;
                        break;
                    }
                }
                continue;
            }
            if (dret == DIJUN_VCDEC_PENDING_FLUSH) {
                /* R3-3 FIX: Always call vcdec_next_picture(0) even in ext_pool_mode so VP9/AV1
                 * pops the -3 HDRS_RDY_MARKER sentinel from fifo_display and immediately retries
                 * decoding the keyframe; if a real PIC_RDY was pending in ext_pool_mode, preserve
                 * it via eos_peek_pic + stash current AU with 0 dropped frames & 0 leaked slots! */
                memset(dec_pic, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
                int32_t pf_ret = ctx->hw_ops.vcdec_next_picture(sess->hw_dec_inst, dec_pic, 0u);
                if (pf_ret == DIJUN_VCDEC_PIC_RDY) {
                    if (sess->ext_pool_mode) {
                        memcpy(sess->eos_peek_pic, dec_pic, DIJUN_VCDEC_PIC_PPU_SIZE);
                        sess->has_eos_peek_pic = 1;
                        (void)stash_res_chg_packet(sess, cur_va, cur_len, pts, is_eos, in_flags);
                        hw_accepted = 1;
                        ext_pf_stash_stop = 1;
                        break;
                    } else if (ctx->hw_ops.vcdec_pic_consumed) {
                        (void)ctx->hw_ops.vcdec_pic_consumed(sess->hw_dec_inst, dec_pic);
                    }
                }
                dpb_stalls++;
                if (dpb_stalls >= 8) {
                    hw_accepted = 0;
                    break;
                }
                continue;
            }
            if (dret == DIJUN_VCDEC_PARAM_SET_PARSED || dret == DIJUN_VCDEC_SEI_PARSED) {
                hw_accepted = 1;
                if (data_left > 0u && data_left < cur_len &&
                    next_va >= cur_va && next_va < base_va + total_len) {
                    cur_va = next_va;
                    cur_ba = (next_ba != 0u) ? next_ba : (base_ba + (uint64_t)(cur_va - base_va));
                    cur_len = data_left;
                    continue;
                }
                break;
            }
            if (dret == DIJUN_VCDEC_PIC_DECODED) {
                hw_accepted = 1;
                sess->dec_consec_strm_err = 0u;
                subframes_decoded++;
                dijun_vpu_pts_ring_put_ex(sess, pic_id, pts, (subframes_decoded == 1) ? scan.has_idr : 0);
                if (scan.rpu_len > 0u && scan.rpu_offset + scan.rpu_len <= bs_len) {
                    dijun_vpu_rpu_ring_put(sess, pic_id, pts,
                                           in_ptr + scan.rpu_offset, scan.rpu_len);
                }
                sess->hw_dec_in_flight++;
                /* VPU-BUG-01 FIX: VP9 Superframe & AV1 ARF Temporal Unit loop!
                 * Continue decoding remaining subframes (data_left > 0, up to 16) so
                 * invisible altref frames never swallow the trailing visible frame! */
                if (data_left > 0u && data_left < cur_len && subframes_decoded < 16 &&
                    next_va >= cur_va && next_va < base_va + total_len) {
                    cur_va = next_va;
                    cur_ba = (next_ba != 0u) ? next_ba : (base_ba + (uint64_t)(cur_va - base_va));
                    cur_len = data_left;
                    pic_id = ++sess->hw_dec_pic_id;
                    if (pic_id == 0u) pic_id = ++sess->hw_dec_pic_id;
                    continue;
                }
                break;
            }
            if (dret == DIJUN_VCDEC_STRM_PROCESSED ||
                dret == DIJUN_VCDEC_NONREF_PIC_SKIPPED ||
                dret == DIJUN_VCDEC_OK ||
                dret == DIJUN_VCDEC_BUF_EMPTY ||
                dret == DIJUN_VCDEC_ADVANCED_TOOLS ||
                dret == DIJUN_VCDEC_END_OF_SEQ ||
                dret == DIJUN_VCDEC_SCAN_PROCESSED ||
                dret == DIJUN_VCDEC_VOS_END ||
                dret == DIJUN_VCDEC_PB_PIC_SKIPPED ||
                dret == DIJUN_VCDEC_DISCARD_INTERNAL ||
                dret == DIJUN_VCDEC_EMPTY_ERROR) {
                hw_accepted = 1;
                if (data_left > 0u && data_left < cur_len && subframes_decoded < 16 &&
                    next_va >= cur_va && next_va < base_va + total_len) {
                    cur_va = next_va;
                    cur_ba = (next_ba != 0u) ? next_ba : (base_ba + (uint64_t)(cur_va - base_va));
                    cur_len = data_left;
                    continue;
                }
                break;
            }
            if (dret == DIJUN_VCDEC_STRM_ERROR ||
                dret == DIJUN_VCDEC_NO_REFERENCE ||
                (dret <= DIJUN_VCDEC_PARAM_SET_ERROR &&
                 dret >= DIJUN_VCDEC_STREAM_ERROR_DEDECTED)) {
                uint32_t consec = sess->dec_consec_strm_err + 1u;
                if (consec <= 4u || (consec & 15u) == 0u) {
                    dijun_vpu_hw_logf(ctx,
                        "vcdec_decode tolerant dret=%d sid=%u codec=%u consec=%u cur_len=%zu data_left=%u",
                        dret, sess->session_id, sess->codec_type, consec, cur_len, data_left);
                }
                if (data_left > 0u && data_left < cur_len &&
                    next_va > cur_va && next_va < base_va + total_len) {
                    cur_va = next_va;
                    cur_ba = (next_ba != 0u) ? next_ba : (base_ba + (uint64_t)(cur_va - base_va));
                    cur_len = data_left;
                    continue;
                }
                sess->dec_consec_strm_err = consec;
                if (sess->dec_consec_strm_err >= 64u) {
                    dijun_vpu_hw_logf(ctx,
                        "vcdec_decode circuit-breaker tripped: dret=%d sid=%u consec=%u -> -EIO",
                        dret, sess->session_id, sess->dec_consec_strm_err);
                    hw_accepted = 0;
                    rc = -EIO;
                    break;
                }
                hw_accepted = 1;
                break;
            }
            if (dret == DIJUN_VCDEC_STREAM_PROFILE_NOT_SUPPORTED) {
                log_unexpected_dret_diag(ctx, sess, dret, bs_len, in_offset,
                                         need_prepend, in_flags, &scan, cur_va, cur_len);
                struct dijun_vpu_bs_scan_info hdr_scan;
                const struct dijun_vpu_bs_scan_info *eff_scan = &scan;
                if (!scan.has_param && need_prepend && sess->hdr_cache_len > 0u) {
                    dijun_vpu_scan_bitstream_ex(sess->codec_type, sess->hdr_cache,
                                                sess->hdr_cache_len, 0u, &hdr_scan);
                    eff_scan = &hdr_scan;
                }
                if (is_hw_unsupported_sps(sess->codec_type, eff_scan)) {
                    dijun_vpu_hw_logf(ctx,
                        "vcdec_decode unsupported_sps dret=-27 sid=%u codec=%u prof=%u chroma=%u prog=%u %ux%u bd=%u -> -EOPNOTSUPP",
                        sess->session_id, sess->codec_type,
                        (unsigned)eff_scan->profile_idc, (unsigned)eff_scan->chroma_format_idc,
                        (unsigned)eff_scan->frame_mbs_only, eff_scan->parsed_w, eff_scan->parsed_h,
                        eff_scan->bit_depth);
                    hw_accepted = 0;
                    rc = -EOPNOTSUPP;
                    break;
                }
                /* Corrupt packet / incomplete or distorted parameter set: drop poisoned hdr_cache
                 * and tolerate up to 8 consecutive frames waiting for next clean SPS+IDR! */
                sess->hdr_cache_len = 0u;
                sess->hdr_sent_to_hw = 0;
                uint32_t consec = sess->dec_consec_strm_err + 1u;
                sess->dec_consec_strm_err = consec;
                if (consec >= 8u) {
                    dijun_vpu_hw_logf(ctx,
                        "vcdec_decode -27 corrupt breaker tripped: sid=%u codec=%u consec=%u -> -EOPNOTSUPP",
                        sess->session_id, sess->codec_type, consec);
                    hw_accepted = 0;
                    rc = -EOPNOTSUPP;
                    break;
                }
                if (data_left > 0u && data_left < cur_len &&
                    next_va > cur_va && next_va < base_va + total_len) {
                    cur_va = next_va;
                    cur_ba = (next_ba != 0u) ? next_ba : (base_ba + (uint64_t)(cur_va - base_va));
                    cur_len = data_left;
                    continue;
                }
                hw_accepted = 1;
                break;
            }
            if (dret == DIJUN_VCDEC_HW_BUS_ERROR) {
                uint32_t bus_bid = (ctx->hw_ops.dwl_read_hw_build_id && sess->hw_dwl_inst)
                                       ? ctx->hw_ops.dwl_read_hw_build_id(sess->hw_dwl_inst, 0u)
                                       : 0u;
                dijun_vpu_hw_logf(ctx,
                    "vcdec_decode HW_BUS_ERROR dret=%d sid=%u codec=%u %ux%u ext=%d hw_build_id=0x%x -> -EIO (no_fallback)",
                    dret, sess->session_id, sess->codec_type,
                    sess->width, sess->height, sess->ext_pool_mode, bus_bid);
                log_unexpected_dret_diag(ctx, sess, dret, bs_len, in_offset,
                                         need_prepend, in_flags, &scan, cur_va, cur_len);
                need_ext_fallback = 0;
                hw_accepted = 0;
                rc = -EIO;
                break;
            }
            log_unexpected_dret_diag(ctx, sess, dret, bs_len, in_offset,
                                     need_prepend, in_flags, &scan, cur_va, cur_len);
            if (vcdec_ret_is_buf_pool_err(dret) &&
                sess->ext_pool_mode && !sess->ext_fallback_attempted && !sess->ext_afbc_active) {
                need_ext_fallback = 1;
                fallback_reason = dret;
            }
            hw_accepted = 0;
            break;
        }

        if (is_eos && hw_accepted && sess->hw_dec_hdrs_ready &&
            !ext_res_change_stop && !ext_buf_miss_stop &&
            !ext_pf_stash_stop && !sess->hw_dec_eos_sent && ctx->hw_ops.vcdec_end_of_stream) {
            (void)ctx->hw_ops.vcdec_end_of_stream(sess->hw_dec_inst);
            sess->hw_dec_eos_sent = 1;
        }

        if (hw_accepted) {
            /* R3.1-F7: Removed mc_enable==0 prefetch_defer (verified against OS4
             * libvpusdk.so::g2dec_dec_init @ 0x3e5a0 & libvpudec.so::HevcDecInit @ 0xa9c4c:
             * single-core vdec0 runs mc_enable=0, so deferring first vcdec_next_picture
             * doubled first-frame latency with zero hardware overlap). */
            int32_t nret = DIJUN_VCDEC_OK;
            if (sess->has_eos_peek_pic) {
                memcpy(dec_pic, sess->eos_peek_pic, DIJUN_VCDEC_PIC_PPU_SIZE);
                sess->has_eos_peek_pic = 0;
                nret = DIJUN_VCDEC_PIC_RDY;
            } else if (sess->hw_dec_hdrs_ready) {
                memset(dec_pic, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
                uint32_t flush_flag = ((is_eos && !ext_buf_miss_stop && !ext_pf_stash_stop) ||
                                       ext_res_change_stop) ? 1u : 0u;
                nret = ctx->hw_ops.vcdec_next_picture(sess->hw_dec_inst, dec_pic, flush_flag);
            }
            if (nret == DIJUN_VCDEC_PIC_RDY) {
                rc = emit_decoded_pic_to_resp(sess, dec_pic, req_w, req_h,
                                              dst_fmt, hint_stride_b,
                                              out_map, out_cap, out_map_sz, pts,
                                              (ext_pf_stash_stop || ext_buf_miss_stop) ? 0 : is_eos,
                                              (subframes_decoded > 1) ? 1 : 0, resp);
                if (rc == 0 && ext_pf_stash_stop) {
                    resp->out_flags |= DIJUN_VPU_FLAG_MORE_OUTPUT;
                }
                if (rc == 0 && ext_buf_miss_stop && client_bp) {
                    resp->out_flags |= DIJUN_VPU_FLAG_EXT_BUF_MISS;
                    if (!sess->has_eos_peek_pic && ctx->hw_ops.vcdec_next_picture) {
                        memset(dec_pic, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
                        if (ctx->hw_ops.vcdec_next_picture(sess->hw_dec_inst, dec_pic, 0u) ==
                            DIJUN_VCDEC_PIC_RDY) {
                            memcpy(sess->eos_peek_pic, dec_pic, DIJUN_VCDEC_PIC_PPU_SIZE);
                            sess->has_eos_peek_pic = 1;
                            resp->out_flags &= ~DIJUN_VPU_FLAG_EOS;
                            resp->out_flags |= DIJUN_VPU_FLAG_MORE_OUTPUT;
                        }
                    }
                }
            } else {
                resp->out_bytes_written = 0u;
                resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
                if (ext_buf_miss_stop && client_bp) {
                    resp->out_flags |= DIJUN_VPU_FLAG_EXT_BUF_MISS | build_dec_hdr_wire_flags(sess);
                    if (!sess->hw_dec_hdrs_ready || !sess->hw_dec_info_set) {
                        resp->out_flags |= DIJUN_VPU_FLAG_NEED_MORE_INPUT;
                    }
                } else {
                    resp->out_flags |= DIJUN_VPU_FLAG_NEED_MORE_INPUT | build_dec_hdr_wire_flags(sess);
                    if (ext_buf_miss_stop) {
                        resp->out_flags |= DIJUN_VPU_FLAG_EXT_BUF_MISS;
                    }
                }
                if (sess->bit_depth == 10u) {
                    resp->out_color_format = DIJUN_VPU_FMT_P010;
                }
                if (ext_res_change_stop) {
                    resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
                    resp->out_pool_gen = sess->active_pool_gen;
                    sess->pending_res_reconfig = 2;
                }
                {
                    uint32_t rep_w = (sess->hw_dec_vis_w >= 16u) ? sess->hw_dec_vis_w : sess->hw_dec_seq_w;
                    uint32_t rep_h = (sess->hw_dec_vis_h >= 16u) ? sess->hw_dec_vis_h : sess->hw_dec_seq_h;
                    if (rep_w >= 16u && rep_h >= 16u) {
                        resp->out_width = rep_w;
                        resp->out_height = rep_h;
                    }
                    uint32_t rep_sh = expected_dec_out_slice_h(sess);
                    if (rep_sh >= 16u) {
                        resp->out_slice_height = rep_sh;
                    }
                    if (ext_res_change_stop && resp->out_stride_bytes == 0u && resp->out_width >= 16u) {
                        uint32_t rep_fmt = resp->out_color_format ? resp->out_color_format : sess->ext_color_format;
                        resp->out_stride_bytes = expected_dec_out_stride_b(sess, resp->out_width, rep_fmt);
                    }
                }
                rc = 0;
            }
        }
    }

    if (free_buf_inf) free(buf_inf);
    if (free_seq_inf) free(seq_inf);
    if (free_dec_pic) free(dec_pic);
    if (free_dec_out) free(dec_out);
    if (free_dec_in)  free(dec_in);
    if (in_iova != 0u && !in_iova_cached) {
        dijun_vpu_hw_mem_unmap_iova(sess, in_fd, DIJUN_VPU_MEMMAP_FLAG_DEC, in_iova);
    }

    if (need_ext_fallback) {
        if (fallback_ext_pool_to_internal_dpb(sess, out_map, fallback_reason) == 0) {
            uint32_t saved_fidx = resp->frame_index;
            memset(resp, 0, sizeof(*resp));
            resp->frame_index = saved_fidx;
            resp->timestamp_us = pts;
            resp->out_width = req_w ? req_w : sess->width;
            resp->out_height = req_h ? req_h : sess->height;
            resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;
            return decode_au_vc8000d(sess, in_fd, in_offset, in_flags, in_ptr, bs_len,
                                     pts, is_eos, req_w, req_h,
                                     dst_fmt, hint_stride_b,
                                     out_map, out_cap, out_map_sz, &scan, resp);
        }
    }
    return rc;
}

int dijun_vpu_hw_dec_drain_eos(struct dijun_vpu_hw_session *sess,
                               const struct dijun_vpu_process_req_v2 *pr,
                               int out_fd,
                               struct dijun_vpu_process_resp_v2 *resp)
{
    memset(resp, 0, sizeof(*resp));
    int drain_is_eos = (pr->flags & DIJUN_VPU_FLAG_EOS) ? 1 : 0;
    uint32_t req_w = pr->width ? pr->width : sess->width;
    uint32_t req_h = pr->height ? pr->height : sess->height;
    resp->out_width = req_w;
    resp->out_height = req_h;
    resp->timestamp_us = pr->timestamp_us;
    resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;

    if (sess->dec_engine == DIJUN_DEC_ENGINE_OSS_VCMD && sess->oss_dec) {
        resp->backend_used = DIJUN_VPU_BACKEND_OSS_VCMD;
        resp->out_flags = drain_is_eos ? DIJUN_VPU_FLAG_EOS : DIJUN_VPU_FLAG_NEED_MORE_INPUT;
        return 0;
    }
    if (sess->dec_engine != DIJUN_DEC_ENGINE_HW_VC8000D || !sess->hw_dec_inst ||
        !sess->ctx || !sess->ctx->hw_ops.vcdec_next_picture) {
        return -ENODEV;
    }

    int use_pool_delivery = (sess->ext_pool_mode || sess->ext_fallback_active) ? 1 : 0;
    uint32_t drain_fmt = use_pool_delivery ? sess->ext_color_format : sess->color_format;
    uint32_t drain_hsb = sess->stride_bytes;
    if ((pr->reserved & 0x80000000u) != 0u) {
        drain_fmt = (pr->reserved >> 24) & 0x7Fu;
        uint32_t hs = pr->reserved & 0x00FFFFFFu;
        if (hs >= 16u) drain_hsb = hs;
    }

    void *out_map = NULL;
    size_t out_map_sz = 0u;
    int out_owned_map = 0;
    if (!use_pool_delivery || out_fd >= 0) {
        if (!use_pool_delivery && out_fd < 0) return -EINVAL;
        if (out_fd >= 0 && !sess->ext_pool_mode) {
            int mrc = map_fd_sess(sess, out_fd, pr->out_capacity ? pr->out_capacity : 1u,
                                  PROT_READ | PROT_WRITE, &out_map, &out_map_sz, &out_owned_map);
            if (mrc != 0) return mrc;
            dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        }
    }

    size_t drain_cap = (!out_map)
                           ? 0u
                           : ((pr->out_capacity > 0u && (size_t)pr->out_capacity <= out_map_sz)
                                  ? (size_t)pr->out_capacity
                                  : out_map_sz);

    /* Replay stashed packet once Step 3+4 + new pool registration completed! */
    if ((sess->ext_pool_mode || sess->ext_fallback_active) && sess->res_chg_pkt &&
        (sess->ext_fallback_active || sess->hw_dec_info_set ||
         (!sess->hw_dec_hdrs_ready && sess->ext_iq_reset_done)) &&
        dijun_vpu_hw_mem_count_avail_dec_slots(sess) > 0u) {
        uint8_t *pkt = sess->res_chg_pkt;
        size_t pkt_len = sess->res_chg_pkt_len;
        int64_t pkt_pts = sess->res_chg_pkt_pts;
        int pkt_eos = sess->res_chg_pkt_eos || drain_is_eos;
        uint32_t pkt_flags = sess->res_chg_pkt_flags;
        sess->res_chg_pkt = NULL;
        sess->res_chg_pkt_len = 0u;
        sess->res_chg_pkt_flags = 0u;
        sess->pending_res_reconfig = 0;

        int rrc = decode_au_vc8000d(sess, -1, 0u, pkt_flags, pkt, pkt_len, pkt_pts, pkt_eos,
                                    sess->width, sess->height, drain_fmt, drain_hsb,
                                    (uint8_t *)out_map, drain_cap, out_map_sz, NULL, resp);
        free(pkt);
        if (out_map) {
            dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
            unmap_fd_sess(out_map, out_map_sz, out_owned_map);
        }
        return rrc;
    }

    uint8_t *dec_pic = sess->hw_dec_pic_buf ? sess->hw_dec_pic_buf : (uint8_t *)calloc(1u, 0x3b00u);
    int free_dec_pic = (dec_pic != sess->hw_dec_pic_buf) ? 1 : 0;
    if (!dec_pic) {
        if (out_map) unmap_fd_sess(out_map, out_map_sz, out_owned_map);
        return -ENOMEM;
    }
    memset(dec_pic, 0, DIJUN_VCDEC_PIC_PPU_SIZE);

    if (drain_is_eos && sess->pending_res_reconfig == 0 &&
        sess->hw_dec_hdrs_ready &&
        !sess->hw_dec_eos_sent && sess->ctx->hw_ops.vcdec_end_of_stream) {
        (void)sess->ctx->hw_ops.vcdec_end_of_stream(sess->hw_dec_inst);
        sess->hw_dec_eos_sent = 1;
    }

    int32_t nret = DIJUN_VCDEC_OK;
    if (sess->has_eos_peek_pic) {
        memcpy(dec_pic, sess->eos_peek_pic, DIJUN_VCDEC_PIC_PPU_SIZE);
        sess->has_eos_peek_pic = 0;
        nret = DIJUN_VCDEC_PIC_RDY;
    } else if (sess->hw_dec_hdrs_ready) {
        uint32_t flush_flag = (drain_is_eos || sess->pending_res_reconfig == 1) ? 1u : 0u;
        nret = sess->ctx->hw_ops.vcdec_next_picture(sess->ctx ? sess->hw_dec_inst : NULL, dec_pic, flush_flag);
    }
    int rc = 0;
    if (nret == DIJUN_VCDEC_PIC_RDY) {
        rc = emit_decoded_pic_to_resp(sess, dec_pic, req_w, req_h, drain_fmt, drain_hsb,
                                      (uint8_t *)out_map, drain_cap, out_map_sz, pr->timestamp_us,
                                      drain_is_eos, 1, resp);
    } else if (sess->pending_res_reconfig == 1) {
        sess->pending_res_reconfig = 2;
        sess->hw_dec_in_flight = 0u;
        resp->out_bytes_written = 0u;
        resp->out_width = (sess->hw_dec_vis_w >= 16u)
                              ? sess->hw_dec_vis_w
                              : (sess->hw_dec_seq_w ? sess->hw_dec_seq_w : sess->width);
        resp->out_height = (sess->hw_dec_vis_h >= 16u)
                               ? sess->hw_dec_vis_h
                               : (sess->hw_dec_seq_h ? sess->hw_dec_seq_h : sess->height);
        uint32_t exp_sh = expected_dec_out_slice_h(sess);
        if (exp_sh >= 16u) {
            resp->out_slice_height = exp_sh;
        }
        resp->out_color_format = (sess->bit_depth == 10u) ? DIJUN_VPU_FMT_P010 : drain_fmt;
        resp->out_stride_bytes = expected_dec_out_stride_b(sess, resp->out_width, resp->out_color_format);
        resp->out_pool_gen = sess->active_pool_gen;
        resp->out_flags = DIJUN_VPU_FLAG_RES_CHANGED | DIJUN_VPU_FLAG_NEED_MORE_INPUT |
                          build_dec_hdr_wire_flags(sess);
    } else {
        sess->hw_dec_in_flight = 0u;
        resp->out_bytes_written = 0u;
        resp->out_flags = drain_is_eos ? DIJUN_VPU_FLAG_EOS : DIJUN_VPU_FLAG_NEED_MORE_INPUT;
    }

    if (free_dec_pic) free(dec_pic);
    if (out_map) {
        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        unmap_fd_sess(out_map, out_map_sz, out_owned_map);
    }
    return rc;
}

struct oss_hw_dec_sink {
    uint8_t *dst;
    size_t   cap;
    size_t   written;
    uint32_t frame_count;
    uint32_t width;
    uint32_t height;
    uint32_t stride_bytes;
    uint32_t slice_height;
    uint32_t out_fmt;
    bool     res_changed;
};

static int oss_hw_dec_sink_cb(void *ctx,
                              const struct dijun_vpu_oss_dec_frame_info *info,
                              const uint8_t *pixels,
                              size_t pixel_bytes)
{
    struct oss_hw_dec_sink *s = (struct oss_hw_dec_sink *)ctx;
    if (!s || !info || !pixels) return -EINVAL;
    /* Single out_fd per process_frame cannot carry multiple pictures without overwriting. */
    if (s->frame_count > 0u) return -ENOTSUP;
    if (info->width < 16u || info->height < 16u ||
        (info->width & 1u) != 0u || (info->height & 1u) != 0u) {
        return -EPROTO;
    }
    size_t bpp = (info->out_fmt == DIJUN_VPU_OSS_FMT_P010) ? 2u : 1u;
    size_t row_bytes = (size_t)info->width * bpp;
    size_t dst_stride = info->stride_bytes ? (size_t)info->stride_bytes : row_bytes;
    size_t dst_slice_h = (info->slice_height >= info->height)
                             ? (size_t)info->slice_height
                             : (size_t)info->height;
    if (dst_stride < row_bytes || (dst_slice_h & 1u) != 0u) return -EPROTO;

    uint64_t tight_y = (uint64_t)row_bytes * (uint64_t)info->height;
    uint64_t tight_total = tight_y + (tight_y / 2u);
    uint64_t strided_src_y = (uint64_t)dst_stride * (uint64_t)info->height;
    uint64_t strided_src_total = strided_src_y + (strided_src_y / 2u);
    uint64_t dst_y_bytes = (uint64_t)dst_stride * (uint64_t)dst_slice_h;
    uint64_t dst_total = dst_y_bytes + (dst_y_bytes / 2u);
    if (dst_total > (uint64_t)SIZE_MAX) return -EPROTO;

    size_t src_stride = 0u;
    if ((uint64_t)pixel_bytes == strided_src_total) {
        src_stride = dst_stride;
    } else if ((uint64_t)pixel_bytes == tight_total) {
        src_stride = row_bytes;
    } else {
        return -EPROTO;
    }

    s->width = info->width;
    s->height = info->height;
    s->stride_bytes = (uint32_t)dst_stride;
    s->slice_height = (uint32_t)dst_slice_h;
    s->out_fmt = info->out_fmt;
    if (info->res_changed) s->res_changed = true;
    if (s->dst && s->cap > 0u) {
        if ((size_t)dst_total > s->cap) return -ENOSPC;
        if (src_stride == dst_stride && dst_slice_h == (size_t)info->height) {
            memcpy(s->dst, pixels, (size_t)dst_total);
        } else {
            const uint8_t *src_y = pixels;
            const uint8_t *src_uv = pixels + (size_t)((uint64_t)src_stride * (uint64_t)info->height);
            uint8_t *dst_y = s->dst;
            uint8_t *dst_uv = s->dst + (size_t)dst_y_bytes;
            size_t row_pad = dst_stride - row_bytes;
            for (uint32_t y = 0u; y < info->height; y++) {
                uint8_t *drow = dst_y + (size_t)y * dst_stride;
                memcpy(drow, src_y + (size_t)y * src_stride, row_bytes);
                if (row_pad > 0u) memset(drow + row_bytes, 0, row_pad);
            }
            if (dst_slice_h > (size_t)info->height) {
                memset(dst_y + (size_t)info->height * dst_stride, 0,
                       (dst_slice_h - (size_t)info->height) * dst_stride);
            }
            uint32_t uv_h = info->height / 2u;
            size_t dst_uv_h = dst_slice_h / 2u;
            for (uint32_t y = 0u; y < uv_h; y++) {
                uint8_t *drow = dst_uv + (size_t)y * dst_stride;
                memcpy(drow, src_uv + (size_t)y * src_stride, row_bytes);
                if (row_pad > 0u) memset(drow + row_bytes, 0, row_pad);
            }
            if (dst_uv_h > (size_t)uv_h) {
                memset(dst_uv + (size_t)uv_h * dst_stride, 0,
                       (dst_uv_h - (size_t)uv_h) * dst_stride);
            }
        }
        s->written = (size_t)dst_total;
    }
    s->frame_count++;
    return 0;
}

int dijun_vpu_hw_dec_process_frame(struct dijun_vpu_hw_session *sess,
                                   const struct dijun_vpu_process_req_v2 *pr,
                                   int in_fd, int out_fd,
                                   struct dijun_vpu_process_resp_v2 *resp)
{
    memset(resp, 0, sizeof(*resp));
    uint32_t fidx = sess->frame_index++;
    uint32_t sess_w = sess->width;
    uint32_t sess_h = sess->height;
    uint32_t width = pr->width >= 16u ? pr->width : sess_w;
    uint32_t height = pr->height >= 16u ? pr->height : sess_h;
    int is_eos = (pr->flags & DIJUN_VPU_FLAG_EOS) ? 1 : 0;

    resp->frame_index = fidx;
    resp->timestamp_us = pr->timestamp_us;
    resp->out_width = width;
    resp->out_height = height;
    resp->backend_used = DIJUN_VPU_BACKEND_OS4_HW;

    if (sess->dec_engine == DIJUN_DEC_ENGINE_OSS_VCMD && sess->oss_dec) {
        resp->backend_used = DIJUN_VPU_BACKEND_OSS_VCMD;
        if (is_eos && pr->in_bytes_used == 0u) {
            resp->out_flags = DIJUN_VPU_FLAG_EOS;
            return 0;
        }
        if (sess->ext_pool_mode) {
            /* Defense-in-depth Fail-Closed (already gated at try_init_oss_dec_session). */
            return -ENOTSUP;
        }
        if (in_fd < 0 || pr->in_bytes_used == 0u) return -EINVAL;
        if ((size_t)pr->in_offset > SIZE_MAX - (size_t)pr->in_bytes_used) return -EINVAL;
        if (out_fd < 0 && !(pr->flags & DIJUN_VPU_FLAG_CODECCFG)) return -EINVAL;

        void *in_map = NULL, *out_map = NULL;
        size_t in_map_sz = 0u, out_map_sz = 0u;
        int in_owned_map = 0, out_owned_map = 0;
        size_t min_in = (size_t)pr->in_offset + (size_t)pr->in_bytes_used;
        int rc = map_fd_sess(sess, in_fd, min_in, PROT_READ, &in_map, &in_map_sz, &in_owned_map);
        if (rc != 0) return rc;
        if (in_map_sz < min_in) {
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            return -EINVAL;
        }
        dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);

        const uint8_t *in_ptr = (const uint8_t *)in_map + pr->in_offset;
        size_t eff_in_len = (size_t)pr->in_bytes_used;
        uint8_t *conv_buf = NULL;
        uint8_t *dec_buf = NULL;

        if ((sess->codec_type == DIJUN_VPU_CODEC_AVC || sess->codec_type == DIJUN_VPU_CODEC_HEVC) &&
            eff_in_len > 0u) {
            if ((pr->flags & DIJUN_VPU_FLAG_CODECCFG) != 0u && in_ptr[0] == 0x01u) {
                uint8_t cfg_tmp[sizeof(sess->hdr_cache)];
                size_t cfg_len = 0u;
                uint8_t cfg_nls = 4u;
                if (try_convert_avcc_hvcc_cfg_to_annexb(sess->codec_type, in_ptr, eff_in_len,
                                                        cfg_tmp, sizeof(cfg_tmp),
                                                        &cfg_len, &cfg_nls)) {
                    conv_buf = (uint8_t *)malloc(cfg_len);
                    if (conv_buf) {
                        memcpy(conv_buf, cfg_tmp, cfg_len);
                        in_ptr = conv_buf;
                        eff_in_len = cfg_len;
                        sess->nal_len_size = cfg_nls;
                    }
                }
            } else if ((pr->flags & DIJUN_VPU_FLAG_CODECCFG) == 0u) {
                size_t au_conv_len = 0u;
                if (try_convert_avcc_au_to_annexb(sess->codec_type, in_ptr, eff_in_len,
                                                  sess->nal_len_size, &conv_buf, &au_conv_len)) {
                    in_ptr = conv_buf;
                    eff_in_len = au_conv_len;
                }
            }
        }

        struct dijun_vpu_bs_scan_info scan;
        dijun_vpu_scan_bitstream_ex(sess->codec_type, in_ptr, eff_in_len, 0u, &scan);

        /* Standalone CODECCFG (VPS/SPS/PPS without VCL): cache cleanly for subsequent bare IDR. */
        if (((pr->flags & DIJUN_VPU_FLAG_CODECCFG) != 0u || scan.has_param) && !scan.has_vcl) {
            cache_hdr_params(sess, in_ptr, eff_in_len);
            uint32_t dec_w = (scan.parsed_w >= 16u) ? scan.parsed_w : width;
            uint32_t dec_h = (scan.parsed_h >= 16u) ? scan.parsed_h : height;
            if (scan.bit_depth == 10u) sess->bit_depth = 10u;
            uint32_t out_fmt = (sess->bit_depth == 10u) ? DIJUN_VPU_FMT_P010 : DIJUN_VPU_FMT_NV12;
            uint32_t out_sb = dijun_vpu_aligned_stride_bytes(dec_w, out_fmt);
            resp->out_width = dec_w;
            resp->out_height = dec_h;
            resp->out_stride_bytes = out_sb;
            resp->out_slice_height = dec_h;
            resp->out_bytes_written = 0u;
            resp->out_color_format = out_fmt;
            resp->out_flags = DIJUN_VPU_FLAG_HDRS_ONLY | DIJUN_VPU_FLAG_NEED_MORE_INPUT;
            if (dec_w != sess_w || dec_h != sess_h) {
                resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
                sess->width = dec_w;
                sess->height = dec_h;
                sess->stride_bytes = out_sb;
                sess->slice_height = dec_h;
                sess->color_format = out_fmt;
            }
            free(conv_buf);
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            return 0;
        }

        /* Stateless upstream libxring_vpu_vcmd has no persistent cross-frame DPB per-AU API yet.
         * Refuse inter P/B standalone AUs and multi-frame packets honestly with -ENOTSUP. */
        if (scan.has_vcl && !scan.has_idr) {
            dijun_vpu_oss_ctx_record_reject(sess->ctx->oss_ctx, "dec_inter_au_unsupported");
            free(conv_buf);
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            return -ENOTSUP;
        }
        if (scan.has_vcl && scan.vcl_count > 1u) {
            dijun_vpu_oss_ctx_record_reject(sess->ctx->oss_ctx, "dec_multiframe_au_unsupported");
            free(conv_buf);
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            return -ENOTSUP;
        }

        const uint8_t *dec_ptr = in_ptr;
        size_t dec_len = eff_in_len;
        if (scan.has_vcl && scan.has_idr && !scan.has_param) {
            if (sess->hdr_cache_len == 0u) {
                free(conv_buf);
                dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                unmap_fd_sess(in_map, in_map_sz, in_owned_map);
                return -EBADMSG;
            }
            if (sess->hdr_cache_len > SIZE_MAX - eff_in_len) {
                free(conv_buf);
                dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                unmap_fd_sess(in_map, in_map_sz, in_owned_map);
                return -EINVAL;
            }
            dec_buf = (uint8_t *)malloc(sess->hdr_cache_len + eff_in_len);
            if (!dec_buf) {
                free(conv_buf);
                dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
                unmap_fd_sess(in_map, in_map_sz, in_owned_map);
                return -ENOMEM;
            }
            memcpy(dec_buf, sess->hdr_cache, sess->hdr_cache_len);
            memcpy(dec_buf + sess->hdr_cache_len, in_ptr, eff_in_len);
            dec_ptr = dec_buf;
            dec_len = sess->hdr_cache_len + eff_in_len;
            sess->hdr_sent_to_hw = 1;
        } else if (scan.has_param && scan.has_vcl) {
            maybe_cache_param_prefix(sess, in_ptr, eff_in_len);
            sess->hdr_sent_to_hw = 1;
        }

        if (out_fd < 0) {
            free(dec_buf);
            free(conv_buf);
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            return -EINVAL;
        }
        rc = map_fd_sess(sess, out_fd, pr->out_capacity ? pr->out_capacity : 1u,
                         PROT_READ | PROT_WRITE, &out_map, &out_map_sz, &out_owned_map);
        if (rc != 0) {
            free(dec_buf);
            free(conv_buf);
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            return rc;
        }
        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        size_t out_cap = (pr->out_capacity > 0u && (size_t)pr->out_capacity <= out_map_sz)
                             ? (size_t)pr->out_capacity
                             : out_map_sz;
        struct oss_hw_dec_sink sink;
        memset(&sink, 0, sizeof(sink));
        sink.dst = (uint8_t *)out_map;
        sink.cap = out_cap;
        struct dijun_vpu_oss_dec_result ores;
        memset(&ores, 0, sizeof(ores));
        rc = dijun_vpu_oss_dec_decode_stream(sess->oss_dec, dec_ptr, dec_len,
                                             oss_hw_dec_sink_cb, &sink, &ores);
        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
        unmap_fd_sess(out_map, out_map_sz, out_owned_map);
        unmap_fd_sess(in_map, in_map_sz, in_owned_map);
        free(dec_buf);
        free(conv_buf);
        if (rc == 0) {
            if (sink.frame_count != 1u || sink.written == 0u) return -EBADMSG;
            resp->out_bytes_written = (uint32_t)sink.written;
            resp->out_width = sink.width ? sink.width : ores.out_width;
            resp->out_height = sink.height ? sink.height : ores.out_height;
            resp->out_stride_bytes = sink.stride_bytes ? sink.stride_bytes : ores.out_stride_bytes;
            resp->out_slice_height = sink.slice_height ? sink.slice_height : ores.out_slice_height;
            resp->out_color_format = (ores.out_fmt == DIJUN_VPU_OSS_FMT_P010)
                                         ? DIJUN_VPU_FMT_P010
                                         : DIJUN_VPU_FMT_NV12;
            if (sink.res_changed || ores.drc_events > 0u ||
                (resp->out_width >= 16u && resp->out_height >= 16u &&
                 (resp->out_width != sess_w || resp->out_height != sess_h))) {
                resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
                sess->stride_bytes = 0u;
                sess->width = resp->out_width;
                sess->height = resp->out_height;
                sess->stride_bytes = resp->out_stride_bytes;
                sess->slice_height = resp->out_slice_height;
                sess->oss_drc_switches += ores.drc_events ? ores.drc_events : 1u;
            }
            if (is_eos) resp->out_flags |= DIJUN_VPU_FLAG_EOS;
        }
        return rc;
    }

    if (sess->dec_engine != DIJUN_DEC_ENGINE_HW_VC8000D) {
        return -ENODEV;
    }

    if (is_eos && pr->in_bytes_used == 0u) {
        return dijun_vpu_hw_dec_drain_eos(sess, pr, out_fd, resp);
    }
    if (in_fd < 0) return -EINVAL;
    int use_pool_delivery = (sess->ext_pool_mode || sess->ext_fallback_active) ? 1 : 0;
    if (!use_pool_delivery && out_fd < 0 && !(pr->flags & DIJUN_VPU_FLAG_CODECCFG)) {
        return -EINVAL;
    }

    uint32_t hint_fmt = use_pool_delivery ? sess->ext_color_format : sess->color_format;
    uint32_t hint_stride_b = sess->stride_bytes;
    if ((pr->reserved & 0x80000000u) != 0u) {
        hint_fmt = (pr->reserved >> 24) & 0x7Fu;
        uint32_t hs = pr->reserved & 0x00FFFFFFu;
        uint32_t min_rb = width * ((hint_fmt == DIJUN_VPU_FMT_P010) ? 2u : 1u);
        if (hs >= min_rb) hint_stride_b = hs;
    }

    void *in_map = NULL, *out_map = NULL;
    size_t in_map_sz = 0u, out_map_sz = 0u;
    int in_owned_map = 0, out_owned_map = 0;
    size_t min_in = (size_t)pr->in_offset + (size_t)(pr->in_bytes_used ? pr->in_bytes_used : 1u);
    int rc = map_fd_sess(sess, in_fd, min_in, PROT_READ, &in_map, &in_map_sz, &in_owned_map);
    if (rc != 0) return rc;

    dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_READ);

    const uint8_t *in_ptr = (const uint8_t *)in_map + pr->in_offset;
    uint8_t *conv_buf = NULL;
    size_t eff_in_len = pr->in_bytes_used;
    int eff_in_fd = in_fd;
    uint32_t eff_in_off = pr->in_offset;
    if ((sess->codec_type == DIJUN_VPU_CODEC_AVC || sess->codec_type == DIJUN_VPU_CODEC_HEVC) &&
        eff_in_len > 0u) {
        if ((pr->flags & DIJUN_VPU_FLAG_CODECCFG) != 0u && in_ptr[0] == 0x01u) {
            uint8_t cfg_tmp[sizeof(sess->hdr_cache)];
            size_t cfg_len = 0u;
            uint8_t cfg_nls = 4u;
            if (try_convert_avcc_hvcc_cfg_to_annexb(sess->codec_type, in_ptr, eff_in_len,
                                                    cfg_tmp, sizeof(cfg_tmp),
                                                    &cfg_len, &cfg_nls)) {
                conv_buf = (uint8_t *)malloc(cfg_len);
                if (conv_buf) {
                    memcpy(conv_buf, cfg_tmp, cfg_len);
                    in_ptr = conv_buf;
                    eff_in_len = cfg_len;
                    eff_in_fd = -1;
                    eff_in_off = 0u;
                    sess->nal_len_size = cfg_nls;
                }
            }
        } else if ((pr->flags & DIJUN_VPU_FLAG_CODECCFG) == 0u) {
            size_t au_conv_len = 0u;
            if (try_convert_avcc_au_to_annexb(sess->codec_type, in_ptr, eff_in_len,
                                              sess->nal_len_size, &conv_buf, &au_conv_len)) {
                in_ptr = conv_buf;
                eff_in_len = au_conv_len;
                eff_in_fd = -1;
                eff_in_off = 0u;
            }
        }
    }

    struct dijun_vpu_bs_scan_info scan;
    uint32_t sflags = (sess->hw_dec_hdrs_ready && sess->bit_depth == 8u &&
                       (sess->create_flags & DIJUN_VPU_FLAG_RPU_ATTACHED) == 0u &&
                       !sess->dec_seen_dyn_hdr_rpu)
                          ? DIJUN_VPU_SCAN_FAST_VCL_EXIT
                          : 0u;
    dijun_vpu_scan_bitstream_ex(sess->codec_type, in_ptr, eff_in_len, sflags, &scan);
    if (scan.rpu_len > 0u) sess->dec_seen_dyn_hdr_rpu = 1u;

    /* Standalone CODECCONFIG (VPS/SPS/PPS or AV1 OBU_SEQUENCE_HEADER without frame) */
    if ((pr->flags & DIJUN_VPU_FLAG_CODECCFG) || (scan.has_param && !scan.has_vcl)) {
        if (!scan.has_vcl) {
            cache_hdr_params(sess, in_ptr, eff_in_len);
            uint32_t dec_w = width, dec_h = height;
            uint32_t prev_bd_cfg = sess->bit_depth;
            if (scan.parsed_w >= 16u && scan.parsed_h >= 16u) {
                dec_w = scan.parsed_w;
                dec_h = scan.parsed_h;
            } else if (sess->codec_type != DIJUN_VPU_CODEC_AV1) {
                size_t tmp_w = 0u;
                int hdrs_only = 0;
                (void)dijun_sw_decode_annexb_ctx(&sess->sw_dec, sess->codec_type,
                                                 in_ptr, eff_in_len,
                                                 width, height, hint_fmt, hint_stride_b,
                                                 fidx, NULL, 0u, &dec_w, &dec_h, &tmp_w, &hdrs_only);
            }
            if (scan.bit_depth == 10u) sess->bit_depth = 10u;
            if (scan.vui_present) {
                sess->dec_vui_present = 1u;
                sess->dec_vui_primaries = scan.color_primaries;
                sess->dec_vui_transfer = scan.transfer_char;
                sess->dec_vui_matrix = scan.matrix_coeffs;
                sess->dec_vui_full_range = scan.full_range;
            }
            if (scan.hdr_type != 0u) sess->dec_hdr_type = scan.hdr_type;
            if (scan.cuva_len > 0u && scan.cuva_len <= sizeof(sess->last_cuva_data)) {
                memcpy(sess->last_cuva_data, scan.cuva_data, scan.cuva_len);
                sess->last_cuva_len = scan.cuva_len;
            }
            uint32_t cfg_out_fmt = (sess->bit_depth == 10u) ? DIJUN_VPU_FMT_P010 : hint_fmt;
            resp->out_width = dec_w;
            resp->out_height = dec_h;
            resp->out_stride_bytes = dijun_vpu_aligned_stride_bytes(dec_w, cfg_out_fmt);
            resp->out_slice_height = (dec_h + 1u) & ~1u;
            resp->crop_x = 0u;
            resp->crop_y = 0u;
            resp->crop_w = dec_w;
            resp->crop_h = dec_h;
            resp->out_bytes_written = 0u;
            resp->out_color_format = cfg_out_fmt;
            resp->out_flags = DIJUN_VPU_FLAG_HDRS_ONLY | DIJUN_VPU_FLAG_NEED_MORE_INPUT |
                              build_dec_hdr_wire_flags(sess);
            if (dec_w != sess_w || dec_h != sess_h ||
                (sess->bit_depth == 10u && prev_bd_cfg == 8u && !dijun_vpu_fmt_is_p010(hint_fmt))) {
                resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
                sess->width = dec_w;
                sess->height = dec_h;
                if (sess->bit_depth == 10u) {
                    sess->color_format = DIJUN_VPU_FMT_P010;
                    sess->ext_color_format = DIJUN_VPU_FMT_P010;
                }
            }
            free(conv_buf);
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            return 0;
        }
        maybe_cache_param_prefix(sess, in_ptr, eff_in_len);
    } else if (scan.has_param && scan.has_vcl) {
        maybe_cache_param_prefix(sess, in_ptr, eff_in_len);
    }

    /* VPU-BUG-05: Promote non-ext_pool 8-bit session to 10-bit P010 BEFORE VC8000D PPU0 setup
     * when a combined SPS+IDR or VP9/AV1 10-bit keyframe arrives in a single AU! */
    int promoted_non_ext_10bit = 0;
    if (!sess->ext_pool_mode && !sess->ext_fallback_active &&
        (scan.bit_depth == 10u || sess->bit_depth == 10u) &&
        !dijun_vpu_fmt_is_p010(hint_fmt)) {
        if (sess->bit_depth == 8u) promoted_non_ext_10bit = 1;
        sess->bit_depth = 10u;
        sess->color_format = DIJUN_VPU_FMT_P010;
        hint_fmt = DIJUN_VPU_FMT_P010;
        uint32_t min_p010_sb = dijun_vpu_aligned_stride_bytes(width, DIJUN_VPU_FMT_P010);
        if (hint_stride_b < width * 2u) {
            hint_stride_b = min_p010_sb;
            sess->stride_bytes = min_p010_sb;
        }
    }

    size_t out_cap = 0u;
    if (!use_pool_delivery || (!sess->ext_pool_mode && out_fd >= 0)) {
        rc = map_fd_sess(sess, out_fd, pr->out_capacity ? pr->out_capacity : 1u,
                         PROT_READ | PROT_WRITE, &out_map, &out_map_sz, &out_owned_map);
        if (rc != 0) {
            free(conv_buf);
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            return rc;
        }
        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_START | DIJUN_DMA_BUF_SYNC_WRITE);
        out_cap = (pr->out_capacity > 0u && (size_t)pr->out_capacity <= out_map_sz)
                      ? (size_t)pr->out_capacity
                      : out_map_sz;
    }

    /* If a stashed packet from RESOLUTION_CHANGED / EXT_BUF_MISS / PENDING_FLUSH has not yet been replayed, feed it first */
    if (sess->ext_pool_mode && sess->res_chg_pkt &&
        (sess->hw_dec_info_set || (!sess->hw_dec_hdrs_ready && sess->ext_iq_reset_done)) &&
        dijun_vpu_hw_mem_count_avail_dec_slots(sess) > 0u) {
        uint8_t *pkt = sess->res_chg_pkt;
        size_t pkt_len = sess->res_chg_pkt_len;
        int64_t pkt_pts = sess->res_chg_pkt_pts;
        int pkt_eos = sess->res_chg_pkt_eos;
        uint32_t pkt_flags = sess->res_chg_pkt_flags;
        sess->res_chg_pkt = NULL;
        sess->res_chg_pkt_len = 0u;
        sess->res_chg_pkt_flags = 0u;
        sess->pending_res_reconfig = 0;

        struct dijun_vpu_process_resp_v2 stashed_resp;
        memset(&stashed_resp, 0, sizeof(stashed_resp));
        int st_drc = decode_au_vc8000d(sess, -1, 0u, pkt_flags, pkt, pkt_len, pkt_pts, pkt_eos,
                                       sess->width, sess->height, hint_fmt, hint_stride_b,
                                       NULL, 0u, 0u, NULL, &stashed_resp);
        free(pkt);
        /* MOD04-R3 FIX: Propagate stashed replay errors and RES_CHANGED reconfig responses
         * (preserving out_buf_id/out_stride_bytes/out_pool_gen) instead of swallowing errors
         * or overwriting RES_CHANGED metadata in the pending_res_reconfig==2 guard. */
        if (st_drc != 0 || (stashed_resp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u) {
            *resp = stashed_resp;
            resp->frame_index = fidx;
            free(conv_buf);
            if (out_map) {
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            }
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            return st_drc;
        }
        /* F6-3 FIX: If stashed packet already emitted a picture into a slot, NEVER decode and
         * discard current packet (which drops a frame & permanently leaks its claimed slot!).
         * Stash the current packet for subsequent drain/replay and flag MORE_OUTPUT instead. */
        if (stashed_resp.out_bytes_written > 0u) {
            int st_rc = stash_res_chg_packet(sess, in_ptr, eff_in_len, pr->timestamp_us, is_eos, pr->flags);
            *resp = stashed_resp;
            resp->frame_index = fidx;
            resp->out_flags |= DIJUN_VPU_FLAG_MORE_OUTPUT;
            free(conv_buf);
            if (out_map) {
                dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
                unmap_fd_sess(out_map, out_map_sz, out_owned_map);
            }
            dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
            unmap_fd_sess(in_map, in_map_sz, in_owned_map);
            return (st_rc == 0) ? 0 : st_rc;
        }
    }

    rc = decode_au_vc8000d(sess, eff_in_fd, eff_in_off, pr->flags, in_ptr, eff_in_len,
                           pr->timestamp_us, is_eos, width, height,
                           hint_fmt, hint_stride_b, (uint8_t *)out_map, out_cap, out_map_sz,
                           &scan, resp);

    if (rc == 0 && promoted_non_ext_10bit) {
        resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
    }

    if (rc == 0 && resp->out_width >= 16u && resp->out_height >= 16u &&
        !sess->ext_pool_mode && (resp->out_width != sess_w || resp->out_height != sess_h)) {
        resp->out_flags |= DIJUN_VPU_FLAG_RES_CHANGED;
        sess->width = resp->out_width;
        sess->height = resp->out_height;
    }

    free(conv_buf);
    if (out_map) {
        dijun_vpu_dmabuf_sync(out_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE);
        unmap_fd_sess(out_map, out_map_sz, out_owned_map);
    }
    dijun_vpu_dmabuf_sync(in_fd, DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_READ);
    unmap_fd_sess(in_map, in_map_sz, in_owned_map);
    return rc;
}
