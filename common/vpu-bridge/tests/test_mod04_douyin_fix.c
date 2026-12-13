/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_mod04_douyin_fix.c - Mod04 Douyin Horizontal-Stripe & Diag Mirror Suite
 * (Normal / ASan+UBSan+LSan / TSan)
 *
 * Covers:
 *   T1. PPU0 stride mismatch defensive in-place row repack (end-to-end through
 *       dijun_vpu_hw_process_frame + emit_decoded_pic_to_resp on real memfds):
 *       - 576x1024 NV12 expansion (576 -> 640), exact Y/UV byte check + pad + DMTA tail intact
 *       - 1080x1920 NV12 expansion (1088 -> 1152), exact Y/UV byte check + nFilledLen=3317760
 *       - 541x960 odd-width NV21 expansion (576 -> 640), even chroma pair preserved
 *       - 1440x810 VP9/AV1 compact layout (ph=816, src_sh=810 < ph), 1472 -> 1536
 *         (both explicit crop AND implicit cw=ch=0 crop via hw_dec_vis_h/req_h)
 *       - pstride=0 with pstride_ch=576 != slot_sb=640 chroma-only repack
 *       - dst_sh fallback to eff_copy_h with src_uv_off > dst_uv_off bounce (576x1024, src_sh=1152)
 *       - Odd-height 576x1025 NV12 expansion (576 -> 640) + DMTA tail intact
 *       - 576x1024 NV12 compaction (768 -> 640), exact Y/UV byte check
 *       - Asymmetric chroma stride mismatch (ppu_sb=640, ppu_csb=576 -> slot_sb=640)
 *       - Mixed direction bounce buffer (ppu_sb=576, ppu_csb=768 -> slot_sb=640)
 *       - 10-bit P010 expansion (320x180, ppu_sb=640 -> slot_sb=768)
 *       - Fail-closed negative cases: undersized slot (-EIO + refcnt==1 + saved_dec_pic zeroed
 *         + exact pic_id discarded from pts_ring/rpu_ring), I420 mismatch, local_fd=-1, bounds.
 *   T2. Low-overhead once-per-layout-change `dec_layout:` emission:
 *       - 6 identical consecutive frames emit `dec_layout:` exactly ONCE (zero spam)
 *       - Multi-hop cross-width stride recal (576x1024 -> 1080x1920 -> 1280x720 -> 720x1280
 *         -> 576x1024) INCLUDING retiring old-gen client-held slot not blocking recal.
 *       - Active-gen client-held slot defers recal and caps `recal_ext_stride_deferred:` at 8.
 *   T3. Buffer Mode (AllocateBuffer HANDLE) & Surface Mode (UseBuffer external BufferHandle)
 *       OMX contract across 576x1024, 720x1280, 720x1282, 1080x1920, 1280x720, 1627x2892,
 *       plus I420 neutral init and EOS drain nStride/nSliceHeight/nBufferSize symmetry.
 *   T4. vpu_bridge_diag.log primary + shared mirror (/data/vendor/dijun/vpu_bridge_diag.log)
 *       tee: auto-mirror resolution, custom --diag-log isolation, explicit --diag-mirror
 *       (custom / off / none / "" / same-as-primary dedup / overlong reject), 256KB .prev
 *       independent rotation, 0666 mode via SYS_fchmod, unwritable primary fallback to mirror,
 *       O_NOFOLLOW symlink rejection (-ELOOP), and 4-thread concurrent TSan tee stress.
 *   T5. EOS drain pending_res_reconfig 1->2 emits 128B out_stride_bytes.
 * ============================================================================ */

#define main w44_legacy_suite_main
#include "test_w44_vpu_v2_suite.c"
#undef main

static pthread_mutex_t g_dy_log_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_dy_log_buf[65536];
static size_t g_dy_log_len = 0u;

static void dy_log_reset(void)
{
    pthread_mutex_lock(&g_dy_log_mu);
    g_dy_log_len = 0u;
    g_dy_log_buf[0] = '\0';
    pthread_mutex_unlock(&g_dy_log_mu);
}

static void dy_log_cb(const char *msg)
{
    if (!msg) return;
    pthread_mutex_lock(&g_dy_log_mu);
    size_t ml = strlen(msg);
    if (g_dy_log_len + ml + 2u < sizeof(g_dy_log_buf)) {
        memcpy(g_dy_log_buf + g_dy_log_len, msg, ml);
        g_dy_log_len += ml;
        g_dy_log_buf[g_dy_log_len++] = '\n';
        g_dy_log_buf[g_dy_log_len] = '\0';
    }
    pthread_mutex_unlock(&g_dy_log_mu);
}

static size_t dy_log_count(const char *needle)
{
    pthread_mutex_lock(&g_dy_log_mu);
    size_t cnt = 0u;
    const char *p = g_dy_log_buf;
    size_t nl = strlen(needle);
    while (nl > 0u && (p = strstr(p, needle)) != NULL) {
        cnt++;
        p += nl;
    }
    pthread_mutex_unlock(&g_dy_log_mu);
    return cnt;
}

static void dy_write_djv2_au(uint8_t *buf, size_t cap, uint32_t codec,
                             uint32_t w, uint32_t h, size_t *out_len)
{
    assert(cap >= 64u);
    memset(buf, 0, cap);
    size_t pos = 0u;
    if (codec == DIJUN_VPU_CODEC_HEVC) {
        static const uint8_t k_hevc[] = {
            0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0c, 0x01,
            0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, 0x01,
            0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xc0, 0xf2,
            0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xaf, 0x00
        };
        memcpy(buf, k_hevc, sizeof(k_hevc));
        pos = sizeof(k_hevc);
    } else {
        static const uint8_t k_avc[] = {
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1e, 0x9a, 0x74,
            0x00, 0x00, 0x00, 0x01, 0x68, 0xce, 0x3c, 0x80,
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21
        };
        memcpy(buf, k_avc, sizeof(k_avc));
        pos = sizeof(k_avc);
    }
    buf[pos++] = 'D'; buf[pos++] = 'J'; buf[pos++] = 'V'; buf[pos++] = '2';
    buf[pos++] = (uint8_t)(w >> 8); buf[pos++] = (uint8_t)(w & 0xFFu);
    buf[pos++] = (uint8_t)(h >> 8); buf[pos++] = (uint8_t)(h & 0xFFu);
    buf[pos++] = 0u; buf[pos++] = 0u; buf[pos++] = 0u; buf[pos++] = 0u;
    *out_len = pos;
}

/* ---- Direct PPU0 stride-mismatch mock for T1 ---- */
struct dy_mm_cfg {
    int      active;
    int      emit_ready;
    int      omit_crop;
    uint32_t pw;
    uint32_t ph;
    uint32_t vis_w;
    uint32_t vis_h;
    uint32_t ppu_sb;
    uint32_t ppu_csb;
    uint64_t uv_off;
    uint64_t target_iova;
    uint32_t consumed_cnt;
    uint32_t next_seq_w;
    uint32_t next_seq_h;
    uint32_t set_info_ys;
    uint32_t set_info_calls;
    uint32_t pending_hdrs;
};

static struct dy_mm_cfg g_dy_mm;

static int32_t dy_mm_init(void **out_inst, const void *cfg)
{
    (void)cfg;
    *out_inst = (void *)(uintptr_t)0x55AA1001ULL;
    return 0;
}

static void dy_mm_release(void *inst)
{
    (void)inst;
}

static int32_t dy_mm_get_info(void *inst, void *info_ptr)
{
    (void)inst;
    memset(info_ptr, 0, 256u);
    return 0;
}

static int32_t dy_mm_set_info(void *inst, const void *cfg_ptr)
{
    (void)inst;
    if (cfg_ptr) {
        const uint8_t *sc = (const uint8_t *)cfg_ptr;
        uint32_t ys = 0u;
        memcpy(&ys, sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
        g_dy_mm.set_info_ys = ys;
        g_dy_mm.set_info_calls++;
    }
    return 0;
}

static int32_t dy_mm_get_buf_info(void *inst, void *bi_ptr)
{
    (void)inst;
    uint8_t *bi = (uint8_t *)bi_ptr;
    memset(bi, 0, 0x3f0u);
    uint32_t w = g_dy_mm.next_seq_w ? g_dy_mm.next_seq_w : g_dy_mm.pw;
    uint32_t h = g_dy_mm.next_seq_h ? g_dy_mm.next_seq_h : g_dy_mm.ph;
    uint32_t sb = g_dy_mm.set_info_ys ? g_dy_mm.set_info_ys
                                      : dijun_vpu_aligned_stride_bytes(w, DIJUN_VPU_FMT_NV12);
    uint64_t next_sz = (uint64_t)sb * (uint64_t)h * 3ULL / 2ULL;
    uint32_t buf_num = 1u;
    uint32_t buf_added = 0u;
    memcpy(bi + 0x00u, &next_sz, 8u);
    memcpy(bi + 0x08u, &buf_num, 4u);
    memcpy(bi + 0x0cu, &buf_added, 4u);
    return 0;
}

static int32_t dy_mm_add_buffer(void *inst, struct dijun_dwl_linear_mem *buf)
{
    (void)inst;
    if (buf && g_dy_mm.target_iova == 0u && buf->bus_address != 0u) {
        g_dy_mm.target_iova = buf->bus_address;
    }
    return 0;
}

static int32_t dy_mm_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    (void)inst; (void)in_ptr;
    if (out_ptr) {
        memset(out_ptr, 0, 64u);
    }
    if (g_dy_mm.pending_hdrs) {
        g_dy_mm.pending_hdrs = 0u;
        return DIJUN_VCDEC_HDRS_RDY;
    }
    g_dy_mm.emit_ready = 1;
    return DIJUN_VCDEC_PIC_DECODED;
}

static int32_t dy_mm_next_picture(void *inst, void *pic_ptr, uint32_t eos)
{
    (void)inst; (void)eos;
    if (!g_dy_mm.emit_ready) return DIJUN_VCDEC_OK;
    g_dy_mm.emit_ready = 0;
    uint8_t *p = (uint8_t *)pic_ptr;
    memset(p, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
    uint64_t lba = g_dy_mm.target_iova;
    uint64_t cba = lba + g_dy_mm.uv_off;
    memcpy(p + DIJUN_VCDEC_PIC_OFF_LUMA_BA, &lba, 8u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_BA, &cba, 8u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_WIDTH, &g_dy_mm.pw, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_HEIGHT, &g_dy_mm.ph, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE, &g_dy_mm.ppu_sb, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE_CH, &g_dy_mm.ppu_csb, 4u);
    uint32_t cx = 0u, cy = 0u;
    uint32_t cw = g_dy_mm.omit_crop ? 0u : (g_dy_mm.vis_w ? g_dy_mm.vis_w : g_dy_mm.pw);
    uint32_t ch = g_dy_mm.omit_crop ? 0u : (g_dy_mm.vis_h ? g_dy_mm.vis_h : g_dy_mm.ph);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_X, &cx, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_Y, &cy, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_W, &cw, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_H, &ch, 4u);
    uint32_t pic_id = 1u;
    memcpy(p + DIJUN_VCDEC_PIC_OFF_PIC_ID, &pic_id, 4u);
    return DIJUN_VCDEC_PIC_RDY;
}

static int32_t dy_mm_pic_consumed(void *inst, void *pic_ptr)
{
    (void)inst; (void)pic_ptr;
    g_dy_mm.consumed_cnt++;
    return 0;
}

static int32_t dy_mm_eos(void *inst)
{
    (void)inst;
    return 0;
}

static int32_t dy_mm_flush(void *inst)
{
    (void)inst;
    g_dy_mm.emit_ready = 0;
    return 0;
}

static void dy_fill_test_pattern(uint8_t *base, uint32_t pw, uint32_t copy_h,
                                 uint32_t src_sb, uint32_t src_csb, uint64_t src_uv_off,
                                 int is_p010)
{
    uint32_t bpp = is_p010 ? 2u : 1u;
    uint32_t row_b = ((pw + 1u) & ~1u) * bpp;
    uint32_t uv_h = (copy_h + 1u) / 2u;
    for (uint32_t r = 0u; r < copy_h; r++) {
        uint8_t *dst = base + (size_t)r * src_sb;
        for (uint32_t x = 0u; x < row_b; x++) {
            dst[x] = (uint8_t)((r * 37u + x * 13u + 5u) & 0xFFu);
        }
        if (src_sb > row_b) memset(dst + row_b, 0xEE, src_sb - row_b);
    }
    for (uint32_t r = 0u; r < uv_h; r++) {
        uint8_t *dst = base + src_uv_off + (size_t)r * src_csb;
        for (uint32_t x = 0u; x < row_b; x++) {
            dst[x] = (uint8_t)((r * 53u + x * 19u + 0x41u) & 0xFFu);
        }
        if (src_csb > row_b) memset(dst + row_b, 0xDD, src_csb - row_b);
    }
}

static void dy_verify_test_pattern(const uint8_t *base, uint32_t pw, uint32_t copy_h,
                                   uint32_t dst_sb, uint32_t dst_sh, int is_p010, int y_repacked)
{
    uint32_t bpp = is_p010 ? 2u : 1u;
    uint32_t row_b = ((pw + 1u) & ~1u) * bpp;
    uint32_t uv_h = (copy_h + 1u) / 2u;
    uint64_t dst_uv_off = (uint64_t)dst_sb * (uint64_t)dst_sh;
    uint16_t p010_ypad = (uint16_t)(64u << 6);
    uint16_t p010_cpad = (uint16_t)(512u << 6);
    for (uint32_t r = 0u; r < copy_h; r++) {
        const uint8_t *row = base + (size_t)r * dst_sb;
        for (uint32_t x = 0u; x < row_b; x++) {
            uint8_t exp = (uint8_t)((r * 37u + x * 13u + 5u) & 0xFFu);
            assert(row[x] == exp);
        }
        if (y_repacked) {
            for (uint32_t x = row_b; x < dst_sb; x += bpp) {
                if (!is_p010) {
                    assert(row[x] == 16u);
                } else {
                    uint16_t got = 0u;
                    memcpy(&got, row + x, 2u);
                    assert(got == p010_ypad);
                }
            }
        } else {
            for (uint32_t x = row_b; x < dst_sb; x++) {
                assert(row[x] == 0xEEu);
            }
        }
    }
    for (uint32_t r = 0u; r < uv_h; r++) {
        const uint8_t *row = base + dst_uv_off + (size_t)r * dst_sb;
        for (uint32_t x = 0u; x < row_b; x++) {
            uint8_t exp = (uint8_t)((r * 53u + x * 19u + 0x41u) & 0xFFu);
            assert(row[x] == exp);
        }
        for (uint32_t x = row_b; x < dst_sb; x += bpp) {
            if (!is_p010) {
                assert(row[x] == 128u);
            } else {
                uint16_t got = 0u;
                memcpy(&got, row + x, 2u);
                assert(got == p010_cpad);
            }
        }
    }
}

static void run_repack_case_ex(struct dijun_vpu_hw_ctx *ctx,
                               const char *name,
                               uint32_t fmt, uint32_t pw, uint32_t ph,
                               uint32_t vis_w, uint32_t vis_h,
                               uint32_t ppu_sb, uint32_t ppu_csb, uint32_t src_sh,
                               uint32_t exp_dst_sh,
                               uint32_t slot_sb, uint32_t slot_sz,
                               int attach_dmta_tail, int force_bad_fd, int omit_crop,
                               int expect_repack, int expect_rc)
{
    dy_log_reset();
    memset(&g_dy_mm, 0, sizeof(g_dy_mm));
    g_dy_mm.active = 1;
    g_dy_mm.omit_crop = omit_crop;
    g_dy_mm.pw = pw;
    g_dy_mm.ph = ph;
    g_dy_mm.vis_w = vis_w;
    g_dy_mm.vis_h = vis_h;
    g_dy_mm.ppu_sb = ppu_sb;
    g_dy_mm.ppu_csb = ppu_csb;
    uint32_t fill_y_sb = ppu_sb ? ppu_sb : slot_sb;
    g_dy_mm.uv_off = (uint64_t)fill_y_sb * (uint64_t)src_sh;

    struct dijun_vpu_create_req_v2 creq;
    memset(&creq, 0, sizeof(creq));
    creq.codec_type = DIJUN_VPU_CODEC_HEVC;
    creq.width = vis_w;
    creq.height = vis_h;
    creq.color_format = fmt;
    creq.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;

    struct dijun_vpu_hw_session *s = NULL;
    struct dijun_vpu_create_resp_v2 cresp;
    memset(&cresp, 0, sizeof(cresp));
    assert(dijun_vpu_hw_session_create(ctx, &creq, &s, &cresp) == 0 && s != NULL);

    uint32_t aligned_slot_sz = attach_dmta_tail ? ((slot_sz + 4095u) & ~4095u) : slot_sz;
    uint32_t total_fd_sz = attach_dmta_tail ? (aligned_slot_sz + 4096u) : slot_sz;
    int out_fd = memfd_create("dy_repack_out", MFD_CLOEXEC);
    assert(out_fd >= 0 && ftruncate(out_fd, (off_t)total_fd_sz) == 0);
    uint8_t *om = (uint8_t *)mmap(NULL, total_fd_sz, PROT_READ | PROT_WRITE, MAP_SHARED, out_fd, 0);
    assert(om != MAP_FAILED);
    memset(om, 0x33, total_fd_sz);

    uint32_t copy_h = (src_sh < ph) ? src_sh : ph;
    int is_p010 = dijun_vpu_fmt_is_p010(fmt) ? 1 : 0;
    uint32_t eff_csb = ppu_csb ? ppu_csb : fill_y_sb;
    if ((uint64_t)fill_y_sb * (uint64_t)src_sh + (uint64_t)eff_csb * (((uint64_t)copy_h + 1ULL) / 2ULL) <= aligned_slot_sz) {
        dy_fill_test_pattern(om, pw, copy_h, fill_y_sb, eff_csb, g_dy_mm.uv_off, is_p010);
    }
    const uint32_t dmta_magic = 0x444D5441u;
    const uint32_t dmta_ver = 4u;
    const uint32_t dmta_sentinel = 0xCAFEBABEu;
    if (attach_dmta_tail) {
        uint8_t *tp = om + aligned_slot_sz;
        memset(tp, 0, 4096u);
        memcpy(tp + 0u, &dmta_magic, 4u);
        memcpy(tp + 4u, &dmta_ver, 4u);
        memcpy(tp + 4088u, &dmta_sentinel, 4u);
    }

    struct dijun_vpu_reg_buf_req rr;
    memset(&rr, 0, sizeof(rr));
    rr.session_id = s->session_id;
    rr.pool_gen = 1u;
    rr.buf_id = 7u;
    rr.size = total_fd_sz; /* Deliberately includes DMTA tail when attach_dmta_tail=1! */
    rr.stride_bytes = slot_sb;
    rr.chroma_stride = slot_sb;
    rr.slice_height = (exp_dst_sh < src_sh) ? exp_dst_sh : src_sh;
    rr.color_format = fmt;
    if (expect_rc != 0) {
        int rrc = dijun_vpu_hw_reg_out_buf(s, &rr, out_fd);
        if (rrc != 0) {
            /* reg_out_buf itself rejected undersized slot; register with valid rr.stride_bytes
             * and override sl->stride_bytes=slot_sb post-reg to also prove repack fail-closed! */
            rr.stride_bytes = dijun_vpu_hw_min_stride_bytes(vis_w, fmt);
            rr.chroma_stride = rr.stride_bytes;
            if (rr.size < rr.stride_bytes * src_sh * 3u / 2u) {
                uint32_t need = (uint32_t)((uint64_t)rr.stride_bytes * (uint64_t)src_sh * 3ULL / 2ULL);
                assert(ftruncate(out_fd, (off_t)need) == 0);
                rr.size = need;
            }
            assert(dijun_vpu_hw_reg_out_buf(s, &rr, out_fd) == 0);
            for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
                if (s->ext_out_pool[i].state != EXT_BUF_FREE) {
                    s->ext_out_pool[i].stride_bytes = slot_sb;
                    s->ext_out_pool[i].size = total_fd_sz;
                    break;
                }
            }
        }
    } else {
        assert(dijun_vpu_hw_reg_out_buf(s, &rr, out_fd) == 0);
    }

    /* Ensure the registered slot is marked ready in decoder with hdrs_ready=1 so process_frame
     * runs straight into decode + emit_decoded_pic_to_resp without overwriting pattern. */
    s->hw_dec_hdrs_ready = 1;
    s->hw_dec_info_set = 1;
    s->hw_dec_seq_w = pw;
    s->hw_dec_seq_h = ph;
    s->hw_dec_vis_w = vis_w;
    s->hw_dec_vis_h = vis_h;
    s->stride_bytes = slot_sb;
    {
        uint8_t *sc = s->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET;
        memcpy(sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, &slot_sb, 4u);
        memcpy(sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, &slot_sb, 4u);
    }
    assert(dijun_vpu_hw_mem_feed_registered_to_dec(s) >= 0);
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        if (s->ext_out_pool[i].state != EXT_BUF_FREE) {
            if (exp_dst_sh < src_sh) {
                s->ext_out_pool[i].slice_height = src_sh;
            }
            g_dy_mm.target_iova = s->ext_out_pool[i].iova;
            if (force_bad_fd) {
                close(s->ext_out_pool[i].local_fd);
                s->ext_out_pool[i].local_fd = -1;
            }
            break;
        }
    }
    if (expect_rc != 0) {
        static const uint8_t k_rpu_drop[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        dijun_vpu_pts_ring_put_ex(s, 1u, 777777LL, 1);
        dijun_vpu_rpu_ring_put(s, 1u, 777777LL, k_rpu_drop, sizeof(k_rpu_drop));
    }

    int in_fd = memfd_create("dy_repack_in", MFD_CLOEXEC);
    uint8_t au[64]; size_t au_len = 0u;
    dy_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, vis_w, vis_h, &au_len);
    assert(in_fd >= 0 && ftruncate(in_fd, 4096) == 0 && pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

    struct dijun_vpu_process_req_v2 preq;
    memset(&preq, 0, sizeof(preq));
    preq.session_id = s->session_id;
    preq.in_bytes_used = (uint32_t)au_len;
    preq.width = vis_w;
    preq.height = vis_h;
    struct dijun_vpu_process_resp_v2 presp;
    memset(&presp, 0, sizeof(presp));

    int rc = dijun_vpu_hw_process_frame(s, &preq, in_fd, -1, &presp);
    assert(rc == expect_rc);

    if (expect_rc == 0) {
        assert(presp.out_width == vis_w && presp.out_height == vis_h);
        assert(presp.out_stride_bytes == slot_sb);
        assert(presp.out_slice_height == exp_dst_sh);
        if (expect_repack) {
            assert((presp.out_flags & DIJUN_VPU_FLAG_STRIDE_REPACKED) != 0u);
            uint32_t exp_filled = (uint32_t)((uint64_t)slot_sb * (uint64_t)exp_dst_sh +
                                             (uint64_t)slot_sb * (((uint64_t)exp_dst_sh + 1ULL) / 2ULL));
            assert(presp.out_bytes_written == exp_filled);
            int y_repacked = (fill_y_sb != slot_sb) ? 1 : 0;
            if ((uint64_t)slot_sb * (uint64_t)exp_dst_sh < g_dy_mm.uv_off) {
                /* Bounce path always normalizes Y right-padding too */
                y_repacked = 1;
            }
            dy_verify_test_pattern(om, pw, copy_h, slot_sb, exp_dst_sh, is_p010, y_repacked);
            assert(dy_log_count("dec_stride_mismatch_repacked:") == 1u);
        } else {
            assert((presp.out_flags & DIJUN_VPU_FLAG_STRIDE_REPACKED) == 0u);
            assert(dy_log_count("dec_stride_mismatch_repacked:") == 0u);
        }
        assert(dy_log_count("dec_layout:") == 1u);
        char want_vis[48];
        snprintf(want_vis, sizeof(want_vis), "vis=%ux%u ", vis_w, vis_h);
        assert(dy_log_count(want_vis) == 1u);
        if (attach_dmta_tail) {
            uint32_t got_magic = 0u, got_sent = 0u;
            memcpy(&got_magic, om + aligned_slot_sz, 4u);
            memcpy(&got_sent, om + aligned_slot_sz + 4088u, 4u);
            assert(got_magic == dmta_magic && got_sent == dmta_sentinel);
        }
    } else {
        assert(dy_log_count("dec_stride_mismatch_fail:") == 1u);
        assert(g_dy_mm.consumed_cnt == 1u);
        assert(s->hw_dec_in_flight == 0u);
        for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
            if (s->ext_out_pool[i].state != EXT_BUF_FREE) {
                assert(s->ext_out_pool[i].state != EXT_BUF_OWNED_BY_CLIENT);
                assert(s->ext_out_pool[i].consumed_called == 1);
                assert(s->ext_out_pool[i].refcnt == 1u);
                for (size_t k = 0u; k < sizeof(s->ext_out_pool[i].saved_dec_pic); k++) {
                    assert(s->ext_out_pool[i].saved_dec_pic[k] == 0u);
                }
            }
        }
        for (uint32_t i = 0u; i < DIJUN_VPU_HW_RING_CAP; i++) {
            assert(!(s->pts_ring[i].valid && s->pts_ring[i].pic_id == 1u));
            assert(!(s->rpu_ring[i].valid && s->rpu_ring[i].pic_id == 1u));
        }
    }

    munmap(om, total_fd_sz);
    close(out_fd);
    close(in_fd);
    dijun_vpu_hw_session_destroy(ctx, s);
    printf("  [T1] %-42s PASS (rc=%d)\n", name, rc);
}

static void run_repack_case(struct dijun_vpu_hw_ctx *ctx,
                            const char *name,
                            uint32_t fmt, uint32_t pw, uint32_t ph,
                            uint32_t vis_w, uint32_t vis_h,
                            uint32_t ppu_sb, uint32_t ppu_csb, uint32_t src_sh,
                            uint32_t slot_sb, uint32_t slot_sz,
                            int attach_dmta_tail, int force_bad_fd, int expect_rc)
{
    run_repack_case_ex(ctx, name, fmt, pw, ph, vis_w, vis_h,
                       ppu_sb, ppu_csb, src_sh, src_sh,
                       slot_sb, slot_sz, attach_dmta_tail, force_bad_fd, 0, 1, expect_rc);
}

static void test_t1_stride_mismatch_repack(void)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcdec_init = dy_mm_init;
    hops.vcdec_release = dy_mm_release;
    hops.vcdec_get_info = dy_mm_get_info;
    hops.vcdec_set_info = dy_mm_set_info;
    hops.vcdec_get_buf_info = dy_mm_get_buf_info;
    hops.vcdec_add_buffer = dy_mm_add_buffer;
    hops.vcdec_decode = dy_mm_decode;
    hops.vcdec_next_picture = dy_mm_next_picture;
    hops.vcdec_pic_consumed = dy_mm_pic_consumed;
    hops.vcdec_end_of_stream = dy_mm_eos;
    hops.vcdec_abort = dy_mm_flush;
    hops.vcdec_abort_after = dy_mm_flush;

    struct dijun_vpu_hw_ctx ctx;
    assert(dijun_vpu_hw_ctx_init(&ctx, &sops, &hops, dy_log_cb, 1) == 0);
    struct dijun_vpu_probe_resp_v2 caps;
    assert(dijun_vpu_hw_probe(&ctx, &caps) == 0);

    /* 1. 576x1024 NV12 expansion 576 -> 640 with DMTA tail page preserved */
    run_repack_case(&ctx, "576x1024 NV12 expand 576->640 +DMTA",
                    DIJUN_VPU_FMT_NV12, 576u, 1024u, 576u, 1024u,
                    576u, 576u, 1024u, 640u, 640u * 1024u * 3u / 2u, 1, 0, 0);

    /* 2. 1080x1920 NV12 expansion 1088 -> 1152 */
    run_repack_case(&ctx, "1080x1920 NV12 expand 1088->1152",
                    DIJUN_VPU_FMT_NV12, 1080u, 1920u, 1080u, 1920u,
                    1088u, 1088u, 1920u, 1152u, 1152u * 1920u * 3u / 2u, 1, 0, 0);

    /* 3. Odd width 541x960 NV21 expansion 576 -> 640 (even chroma pair 542B) */
    run_repack_case(&ctx, "541x960 NV21 odd expand 576->640",
                    DIJUN_VPU_FMT_NV21, 541u, 960u, 541u, 960u,
                    576u, 576u, 960u, 640u, 640u * 960u * 3u / 2u, 0, 0, 0);

    /* 4. Compact VP9/AV1 1440x810 (ph=816, src_sh=810 < ph) expansion 1472 -> 1536 */
    run_repack_case(&ctx, "1440x810 compact VP9 1472->1536",
                    DIJUN_VPU_FMT_NV12, 1440u, 816u, 1440u, 810u,
                    1472u, 1472u, 810u, 1536u, 1536u * 816u * 3u / 2u, 1, 0, 0);

    /* 5. Compaction 576x1024 NV12 768 -> 640 */
    run_repack_case(&ctx, "576x1024 NV12 compact 768->640",
                    DIJUN_VPU_FMT_NV12, 576u, 1024u, 576u, 1024u,
                    768u, 768u, 1024u, 640u, 768u * 1024u * 3u / 2u, 1, 0, 0);

    /* 6. Asymmetric chroma-only mismatch (Y=640, UV=576 -> 640) */
    run_repack_case(&ctx, "576x1024 NV12 chroma-only 576->640",
                    DIJUN_VPU_FMT_NV12, 576u, 1024u, 576u, 1024u,
                    640u, 576u, 1024u, 640u, 640u * 1024u * 3u / 2u, 0, 0, 0);

    /* 7. Mixed asymmetric direction bounce buffer (Y=576->640 expand, UV=768->640 compact) */
    run_repack_case(&ctx, "576x1024 NV12 mixed bounce 576/768->640",
                    DIJUN_VPU_FMT_NV12, 576u, 1024u, 576u, 1024u,
                    576u, 768u, 1024u, 640u, 768u * 1024u * 3u / 2u, 1, 0, 0);

    /* 8. 10-bit P010 expansion 320x180 (640 -> 768) */
    run_repack_case(&ctx, "320x180 P010 expand 640->768",
                    DIJUN_VPU_FMT_P010, 320u, 180u, 320u, 180u,
                    640u, 640u, 180u, 768u, 768u * 192u * 3u / 2u, 1, 0, 0);

    /* 9. Fail-closed: undersized slot cannot fit 640*1024*1.5 */
    run_repack_case(&ctx, "NEG undersized slot 576->640 (-EIO)",
                    DIJUN_VPU_FMT_NV12, 576u, 1024u, 576u, 1024u,
                    576u, 576u, 1024u, 640u, 576u * 1024u * 3u / 2u, 0, 0, -EIO);

    /* 10. Fail-closed: DMTA tail consumes final 4KB leaving slot short */
    run_repack_case(&ctx, "NEG DMTA tail guard prevents overwrite",
                    DIJUN_VPU_FMT_NV12, 576u, 1024u, 576u, 1024u,
                    576u, 576u, 1024u, 640u, 640u * 1024u * 3u / 2u - 4096u, 1, 0, -EIO);

    /* 11. Fail-closed: I420 3-plane mismatch rejected cleanly */
    run_repack_case(&ctx, "NEG I420 3-plane mismatch (-EIO)",
                    DIJUN_VPU_FMT_I420, 576u, 1024u, 576u, 1024u,
                    576u, 576u, 1024u, 768u, 768u * 1024u * 3u / 2u, 0, 0, -EIO);

    /* 12. Fail-closed: closed local_fd = -1 */
    run_repack_case(&ctx, "NEG bad local_fd=-1 (-EIO)",
                    DIJUN_VPU_FMT_NV12, 576u, 1024u, 576u, 1024u,
                    576u, 576u, 1024u, 640u, 640u * 1024u * 3u / 2u, 0, 1, -EIO);

    /* 13. Fail-closed: ppu_sb < pw*bpp (corrupt HW metadata) */
    run_repack_case(&ctx, "NEG ppu_sb < row_bytes (-EIO)",
                    DIJUN_VPU_FMT_NV12, 576u, 1024u, 576u, 1024u,
                    512u, 512u, 1024u, 640u, 640u * 1024u * 3u / 2u, 0, 0, -EIO);

    /* 14. Fail-closed: excessive dimension pw=20000 (>16384 guard) */
    run_repack_case(&ctx, "NEG overflow dimension pw=20000 (-EIO)",
                    DIJUN_VPU_FMT_NV12, 20000u, 1024u, 576u, 1024u,
                    20032u, 20032u, 1024u, 640u, 640u * 1024u * 3u / 2u, 0, 0, -EIO);

    /* 15. Compact VP9/AV1 1440x810 (ph=816, src_sh=810) with IMPLICIT crop (cw=ch=0) */
    run_repack_case_ex(&ctx, "1440x810 compact implicit crop 1472->1536",
                       DIJUN_VPU_FMT_NV12, 1440u, 816u, 1440u, 810u,
                       1472u, 1472u, 810u, 810u, 1536u, 1536u * 816u * 3u / 2u,
                       1, 0, 1, 1, 0);

    /* 16. Compact VP9/AV1 1440x810 implicit crop, matching stride (dec_layout vis=1440x810) */
    run_repack_case_ex(&ctx, "1440x810 implicit crop no-repack vis log",
                       DIJUN_VPU_FMT_NV12, 1440u, 816u, 1440u, 810u,
                       1536u, 1536u, 810u, 810u, 1536u, 1536u * 816u * 3u / 2u,
                       1, 0, 1, 0, 0);

    /* 17. pstride=0 (default to slot_sb) with pstride_ch=576 != slot_sb=640 */
    run_repack_case_ex(&ctx, "576x1024 pstride=0 csb=576->640 repack",
                       DIJUN_VPU_FMT_NV12, 576u, 1024u, 576u, 1024u,
                       0u, 576u, 1024u, 1024u, 640u, 640u * 1024u * 3u / 2u,
                       1, 0, 0, 1, 0);

    /* 18. dst_sh fallback to eff_copy_h with src_uv_off > dst_uv_off bounce */
    run_repack_case_ex(&ctx, "576x1024 dst_sh 1152->1024 bounce",
                       DIJUN_VPU_FMT_NV12, 576u, 1024u, 576u, 1024u,
                       576u, 576u, 1152u, 1024u, 640u, 640u * 1024u * 3u / 2u,
                       1, 0, 0, 1, 0);

    /* 19. Odd height 576x1025 NV12 expand 576->640 + DMTA tail intact */
    run_repack_case(&ctx, "576x1025 NV12 odd-h expand 576->640 +DMTA",
                    DIJUN_VPU_FMT_NV12, 576u, 1025u, 576u, 1025u,
                    576u, 576u, 1025u, 640u, 640u * 1040u * 3u / 2u, 1, 0, 0);

    dijun_vpu_hw_ctx_destroy(&ctx);
    printf("PASS [T1] All 19 defensive PPU0 stride-mismatch repack & fail-closed cases green\n");
}

static void test_t2_dec_layout_and_recal_with_retiring_gen(void)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcdec_init = dy_mm_init;
    hops.vcdec_release = dy_mm_release;
    hops.vcdec_get_info = dy_mm_get_info;
    hops.vcdec_set_info = dy_mm_set_info;
    hops.vcdec_get_buf_info = dy_mm_get_buf_info;
    hops.vcdec_add_buffer = dy_mm_add_buffer;
    hops.vcdec_decode = dy_mm_decode;
    hops.vcdec_next_picture = dy_mm_next_picture;
    hops.vcdec_pic_consumed = dy_mm_pic_consumed;
    hops.vcdec_end_of_stream = dy_mm_eos;
    hops.vcdec_abort = dy_mm_flush;
    hops.vcdec_abort_after = dy_mm_flush;

    struct dijun_vpu_hw_ctx ctx;
    assert(dijun_vpu_hw_ctx_init(&ctx, &sops, &hops, dy_log_cb, 1) == 0);
    struct dijun_vpu_probe_resp_v2 caps;
    assert(dijun_vpu_hw_probe(&ctx, &caps) == 0);

    dy_log_reset();
    memset(&g_dy_mm, 0, sizeof(g_dy_mm));
    g_dy_mm.active = 1;
    g_dy_mm.pw = 576u; g_dy_mm.ph = 1024u;
    g_dy_mm.vis_w = 576u; g_dy_mm.vis_h = 1024u;
    g_dy_mm.ppu_sb = 640u; g_dy_mm.ppu_csb = 640u;
    g_dy_mm.uv_off = 640u * 1024u;

    struct dijun_vpu_create_req_v2 creq;
    memset(&creq, 0, sizeof(creq));
    creq.codec_type = DIJUN_VPU_CODEC_AVC;
    creq.width = 576u; creq.height = 1024u;
    creq.color_format = DIJUN_VPU_FMT_NV12;
    creq.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
    struct dijun_vpu_hw_session *s = NULL;
    struct dijun_vpu_create_resp_v2 cresp;
    assert(dijun_vpu_hw_session_create(&ctx, &creq, &s, &cresp) == 0 && s);

    int fds1[2];
    uint32_t sz1 = 640u * 1024u * 3u / 2u;
    for (int i = 0; i < 2; i++) {
        fds1[i] = memfd_create("dy_g1", MFD_CLOEXEC);
        assert(fds1[i] >= 0 && ftruncate(fds1[i], (off_t)sz1) == 0);
        struct dijun_vpu_reg_buf_req rr;
        memset(&rr, 0, sizeof(rr));
        rr.session_id = s->session_id; rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1);
        rr.size = sz1; rr.stride_bytes = 640u; rr.chroma_stride = 640u;
        rr.slice_height = 1024u; rr.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(s, &rr, fds1[i]) == 0);
    }

    int in_fd = memfd_create("dy_t2_in", MFD_CLOEXEC);
    uint8_t au[64]; size_t au_len = 0u;
    dy_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 576u, 1024u, &au_len);
    assert(in_fd >= 0 && ftruncate(in_fd, 4096) == 0 && pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

    s->hw_dec_hdrs_ready = 1;
    s->hw_dec_info_set = 1;
    s->hw_dec_seq_w = 576u; s->hw_dec_seq_h = 1024u;
    s->hw_dec_vis_w = 576u; s->hw_dec_vis_h = 1024u;
    s->stride_bytes = 640u;
    {
        uint32_t ys = 640u;
        uint8_t *sc = s->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET;
        memcpy(sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, &ys, 4u);
        memcpy(sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, &ys, 4u);
    }
    assert(dijun_vpu_hw_mem_feed_registered_to_dec(s) >= 0);
    uint64_t g1_iova0 = s->ext_out_pool[0].iova;

    /* 6 identical frames -> dec_layout emitted EXACTLY ONCE! */
    for (int f = 0; f < 6; f++) {
        g_dy_mm.target_iova = g1_iova0;
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = s->session_id; preq.in_bytes_used = (uint32_t)au_len;
        preq.width = 576u; preq.height = 1024u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_process_frame(s, &preq, in_fd, -1, &presp) == 0);
        assert(presp.out_stride_bytes == 640u);
        if (f < 5) {
            assert(dijun_vpu_hw_return_out_buf(s, 1u, presp.out_buf_id) == 0);
        }
    }
    assert(dy_log_count("dec_layout:") == 1u);

    /* Active-gen slot #1 is STILL EXT_BUF_OWNED_BY_CLIENT. Force mismatch cur_ys=576 vs ext_sb=640
     * -> maybe_recal_ext_stride_before_decode MUST defer and emit recal_ext_stride_deferred! */
    {
        uint32_t ys576 = 576u;
        uint8_t *sc = s->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET;
        memcpy(sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, &ys576, 4u);
        memcpy(sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, &ys576, 4u);
    }
    for (int d = 0; d < 12; d++) {
        g_dy_mm.target_iova = s->ext_out_pool[1].iova;
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = s->session_id; preq.in_bytes_used = (uint32_t)au_len;
        preq.width = 576u; preq.height = 1024u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_process_frame(s, &preq, in_fd, -1, &presp) == 0);
        assert(dijun_vpu_hw_return_out_buf(s, 1u, presp.out_buf_id) == 0);
    }
    assert(dy_log_count("recal_ext_stride_deferred:") == 8u);

    /* Now advance pool to gen=2 while gen=1 slot #1 REMAINS EXT_BUF_OWNED_BY_CLIENT (retiring)!
     * Verify retiring old-gen client-held slot does NOT block recalibrating PPU0 from 1088 -> 1152
     * for 1080x1920 gen=2! */
    s->retiring_pool_gen = 1u;
    s->active_pool_gen = 2u;
    dijun_vpu_hw_mem_clear_all_hw_queue(s); /* simulate VCDecGetBufferInfo draining gen=1 queue */
    s->ext_out_pool[0].pool_gen = 1u;
    s->ext_out_pool[0].state = EXT_BUF_OWNED_BY_CLIENT; /* retiring client hold */
    s->ext_out_pool[1].state = EXT_BUF_RETIRING;
    s->ext_stride_bytes = 0u;
    s->ext_chroma_stride = 0u;
    s->hw_dec_seq_w = 1080u; s->hw_dec_seq_h = 1920u;
    s->hw_dec_vis_w = 1080u; s->hw_dec_vis_h = 1920u;
    s->width = 1080u; s->height = 1920u;
    g_dy_mm.next_seq_w = 1080u; g_dy_mm.next_seq_h = 1920u;
    g_dy_mm.pw = 1080u; g_dy_mm.ph = 1920u;
    g_dy_mm.vis_w = 1080u; g_dy_mm.vis_h = 1920u;
    g_dy_mm.ppu_sb = 1152u; g_dy_mm.ppu_csb = 1152u;
    g_dy_mm.uv_off = 1152u * 1920u;
    {
        uint32_t ys1088 = 1088u;
        uint8_t *sc = s->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET;
        memcpy(sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, &ys1088, 4u);
        memcpy(sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, &ys1088, 4u);
    }
    uint32_t sz2 = 1152u * 1920u * 3u / 2u;
    int fds2[2];
    for (int i = 0; i < 2; i++) {
        fds2[i] = memfd_create("dy_g2", MFD_CLOEXEC);
        assert(fds2[i] >= 0 && ftruncate(fds2[i], (off_t)sz2) == 0);
        struct dijun_vpu_reg_buf_req rr;
        memset(&rr, 0, sizeof(rr));
        rr.session_id = s->session_id; rr.pool_gen = 2u; rr.buf_id = (uint32_t)(10 + i);
        rr.size = sz2; rr.stride_bytes = 1152u; rr.chroma_stride = 1152u;
        rr.slice_height = 1920u; rr.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(s, &rr, fds2[i]) == 0);
    }
    uint64_t g2_iova0 = 0u;
    for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
        if (s->ext_out_pool[i].pool_gen == 2u && s->ext_out_pool[i].state != EXT_BUF_FREE) {
            g2_iova0 = s->ext_out_pool[i].iova;
            break;
        }
    }
    assert(g2_iova0 != 0u);
    g_dy_mm.target_iova = g2_iova0;
    g_dy_mm.set_info_ys = 0u;
    {
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = s->session_id; preq.in_bytes_used = (uint32_t)au_len;
        preq.width = 1080u; preq.height = 1920u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_process_frame(s, &preq, in_fd, -1, &presp) == 0);
        assert(g_dy_mm.set_info_ys == 1152u);
        assert(presp.out_pool_gen == 2u && presp.out_stride_bytes == 1152u);
    }
    assert(dy_log_count("recal_ext_stride:") == 1u);
    assert(dy_log_count("dec_layout:") == 2u);

    /* Multi-hop cross-width transitions (1280x720 -> 720x1280 -> 576x1024) */
    {
        const struct { uint32_t w, h, old_ys, want_sb; } hops_tbl[] = {
            { 1280u,  720u, 1152u, 1280u },
            {  720u, 1280u, 1280u,  768u },
            {  576u, 1024u,  768u,  640u },
        };
        for (size_t hi = 0u; hi < sizeof(hops_tbl) / sizeof(hops_tbl[0]); hi++) {
            uint32_t ng = (uint32_t)(3u + hi);
            s->retiring_pool_gen = ng - 1u;
            s->active_pool_gen = ng;
            dijun_vpu_hw_mem_clear_all_hw_queue(s);
            for (uint32_t k = 0u; k < DIJUN_VPU_MAX_EXT_OUT_BUFS; k++) {
                if (s->ext_out_pool[k].state != EXT_BUF_FREE && s->ext_out_pool[k].pool_gen == ng - 1u) {
                    s->ext_out_pool[k].state = EXT_BUF_RETIRING;
                }
            }
            s->ext_stride_bytes = 0u; s->ext_chroma_stride = 0u;
            s->hw_dec_min_buf_sz = 0u;
            s->hw_dec_seq_w = hops_tbl[hi].w; s->hw_dec_seq_h = hops_tbl[hi].h;
            s->hw_dec_vis_w = hops_tbl[hi].w; s->hw_dec_vis_h = hops_tbl[hi].h;
            s->width = hops_tbl[hi].w; s->height = hops_tbl[hi].h;
            g_dy_mm.next_seq_w = hops_tbl[hi].w; g_dy_mm.next_seq_h = hops_tbl[hi].h;
            g_dy_mm.pw = hops_tbl[hi].w; g_dy_mm.ph = hops_tbl[hi].h;
            g_dy_mm.vis_w = hops_tbl[hi].w; g_dy_mm.vis_h = hops_tbl[hi].h;
            g_dy_mm.ppu_sb = hops_tbl[hi].want_sb; g_dy_mm.ppu_csb = hops_tbl[hi].want_sb;
            g_dy_mm.uv_off = (uint64_t)hops_tbl[hi].want_sb * (uint64_t)hops_tbl[hi].h;
            uint32_t oys = hops_tbl[hi].old_ys;
            uint8_t *sc = s->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET;
            memcpy(sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, &oys, 4u);
            memcpy(sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, &oys, 4u);
            uint32_t hsz = hops_tbl[hi].want_sb * hops_tbl[hi].h * 3u / 2u;
            int hfd = memfd_create("dy_hop", MFD_CLOEXEC);
            assert(hfd >= 0 && ftruncate(hfd, (off_t)hsz) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.session_id = s->session_id; rr.pool_gen = ng; rr.buf_id = 100u + ng;
            rr.size = hsz; rr.stride_bytes = hops_tbl[hi].want_sb; rr.chroma_stride = hops_tbl[hi].want_sb;
            rr.slice_height = hops_tbl[hi].h; rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(s, &rr, hfd) == 0);
            uint64_t hiova = 0u;
            for (uint32_t k = 0u; k < DIJUN_VPU_MAX_EXT_OUT_BUFS; k++) {
                if (s->ext_out_pool[k].pool_gen == ng && s->ext_out_pool[k].state != EXT_BUF_FREE) {
                    hiova = s->ext_out_pool[k].iova;
                    break;
                }
            }
            assert(hiova != 0u);
            g_dy_mm.target_iova = hiova;
            g_dy_mm.set_info_ys = 0u;
            struct dijun_vpu_process_req_v2 preq;
            memset(&preq, 0, sizeof(preq));
            preq.session_id = s->session_id; preq.in_bytes_used = (uint32_t)au_len;
            preq.width = hops_tbl[hi].w; preq.height = hops_tbl[hi].h;
            struct dijun_vpu_process_resp_v2 presp;
            assert(dijun_vpu_hw_process_frame(s, &preq, in_fd, -1, &presp) == 0);
            assert(g_dy_mm.set_info_ys == hops_tbl[hi].want_sb);
            assert(presp.out_pool_gen == ng && presp.out_stride_bytes == hops_tbl[hi].want_sb);
            assert(dijun_vpu_hw_return_out_buf(s, ng, presp.out_buf_id) == 0);
            close(hfd);
        }
        assert(dy_log_count("dec_layout:") == 5u);
    }

    /* T5: RES_CHANGED out_stride_bytes parity across drain_eos, pending==2, stale crop, 10-bit */
    s->pending_res_reconfig = 1;
    s->has_eos_peek_pic = 0;
    s->hw_dec_ppu_crop_active = 0;
    s->hw_dec_res_chg_crop_stale = 0;
    g_dy_mm.emit_ready = 0;
    s->hw_dec_vis_w = 576u; s->hw_dec_vis_h = 1024u;
    s->hw_dec_seq_w = 576u; s->hw_dec_seq_h = 1024u;
    s->bit_depth = 8u;
    {
        struct dijun_vpu_process_req_v2 dreq;
        memset(&dreq, 0, sizeof(dreq));
        dreq.session_id = s->session_id;
        dreq.width = 576u; dreq.height = 1024u;
        struct dijun_vpu_process_resp_v2 dresp;
        memset(&dresp, 0, sizeof(dresp));
        assert(dijun_vpu_hw_drain_eos_fd(s, &dreq, -1, &dresp) == 0);
        assert((dresp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(dresp.out_width == 576u && dresp.out_height == 1024u);
        assert(dresp.out_stride_bytes == 640u);
    }
    /* T5b: uncropped seq_w=1296 > vis_w=1280 must report stride=1408 (not 1280!) */
    s->pending_res_reconfig = 1;
    s->hw_dec_ppu_crop_active = 0;
    s->hw_dec_res_chg_crop_stale = 0;
    s->hw_dec_vis_w = 1280u; s->hw_dec_vis_h = 720u;
    s->hw_dec_seq_w = 1296u; s->hw_dec_seq_h = 720u;
    {
        struct dijun_vpu_process_req_v2 dreq;
        memset(&dreq, 0, sizeof(dreq));
        dreq.session_id = s->session_id; dreq.width = 1280u; dreq.height = 720u;
        struct dijun_vpu_process_resp_v2 dresp;
        memset(&dresp, 0, sizeof(dresp));
        assert(dijun_vpu_hw_drain_eos_fd(s, &dreq, -1, &dresp) == 0);
        assert((dresp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(dresp.out_stride_bytes == 1408u);
    }
    /* T5c: pending_res_reconfig == 2 re-emit guard with 0 avail slots must populate 1408 */
    s->active_pool_gen = 99u;
    {
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = s->session_id; preq.in_bytes_used = (uint32_t)au_len;
        preq.width = 1280u; preq.height = 720u;
        struct dijun_vpu_process_resp_v2 presp;
        memset(&presp, 0, sizeof(presp));
        assert(dijun_vpu_hw_process_frame(s, &preq, in_fd, -1, &presp) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(presp.out_stride_bytes == 1408u);
    }
    /* T5d: pp_crop active 1280 vs seq_w=1296 -> 1280; stale crop -> recomputed 640 */
    s->pending_res_reconfig = 1;
    s->hw_dec_ppu_crop_active = 1; s->hw_dec_ppu_crop_w = 1280u; s->hw_dec_ppu_crop_h = 720u;
    s->hw_dec_res_chg_crop_stale = 0;
    {
        struct dijun_vpu_process_req_v2 dreq;
        memset(&dreq, 0, sizeof(dreq));
        dreq.session_id = s->session_id; dreq.width = 1280u; dreq.height = 720u;
        struct dijun_vpu_process_resp_v2 dresp;
        assert(dijun_vpu_hw_drain_eos_fd(s, &dreq, -1, &dresp) == 0);
        assert(dresp.out_stride_bytes == 1280u);
    }
    s->pending_res_reconfig = 1;
    s->hw_dec_res_chg_crop_stale = 1;
    s->hw_dec_vis_w = 576u; s->hw_dec_vis_h = 1024u;
    s->hw_dec_seq_w = 576u; s->hw_dec_seq_h = 1024u;
    {
        struct dijun_vpu_process_req_v2 dreq;
        memset(&dreq, 0, sizeof(dreq));
        dreq.session_id = s->session_id; dreq.width = 576u; dreq.height = 1024u;
        struct dijun_vpu_process_resp_v2 dresp;
        assert(dijun_vpu_hw_drain_eos_fd(s, &dreq, -1, &dresp) == 0);
        assert(dresp.out_stride_bytes == 640u);
    }
    /* T5e: 10-bit P010 immediate upgrade emits aligned stride=1152 (576*2) */
    s->pending_res_reconfig = 0;
    s->hw_dec_hdrs_ready = 0;
    s->hw_dec_res_chg_crop_stale = 0;
    s->hw_dec_ppu_crop_active = 0;
    s->bit_depth = 10u;
    s->ext_color_format = DIJUN_VPU_FMT_NV12;
    s->width = 576u; s->height = 1024u;
    {
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = s->session_id; preq.in_bytes_used = (uint32_t)au_len;
        preq.width = 576u; preq.height = 1024u;
        struct dijun_vpu_process_resp_v2 presp;
        memset(&presp, 0, sizeof(presp));
        assert(dijun_vpu_hw_process_frame(s, &preq, in_fd, -1, &presp) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(presp.out_color_format == DIJUN_VPU_FMT_P010);
        assert(presp.out_stride_bytes == 1152u);
    }

    for (int i = 0; i < 2; i++) { close(fds1[i]); close(fds2[i]); }
    close(in_fd);
    dijun_vpu_hw_session_destroy(&ctx, s);
    dijun_vpu_hw_ctx_destroy(&ctx);
    printf("PASS [T2+T5] dec_layout once-per-layout, retiring-gen recal (1088->1152), active-gen defer, EOS RES_CHANGED stride=640\n");
}

/* ---- T3: OMX Buffer Mode & Surface Mode end-to-end ---- */
struct dy_waiter {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    uint32_t state;
    uint32_t ebd_cnt;
    uint32_t fbd_cnt;
    uint32_t fbd_len[16];
    uint32_t psc_cnt;
    uint32_t err_cnt;
    int      port_disabled;
    int      port_enabled;
};

static OMX_U32 dy_on_event(OMX_HANDLETYPE h, OMX_PTR app, OMX_U32 ev,
                           OMX_U32 d1, OMX_U32 d2, OMX_PTR ed)
{
    (void)h; (void)ed;
    struct dy_waiter *w = (struct dy_waiter *)app;
    pthread_mutex_lock(&w->mu);
    if (ev == OMX_EventCmdComplete) {
        if (d1 == OMX_CommandStateSet) w->state = d2;
        else if (d1 == OMX_CommandPortDisable && d2 == 1u) w->port_disabled = 1;
        else if (d1 == OMX_CommandPortEnable && d2 == 1u) w->port_enabled = 1;
    } else if (ev == OMX_EventPortSettingsChanged) {
        w->psc_cnt++;
    } else if (ev == OMX_EventError) {
        w->err_cnt++;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 dy_on_ebd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR bp)
{
    (void)h; (void)bp;
    struct dy_waiter *w = (struct dy_waiter *)app;
    pthread_mutex_lock(&w->mu);
    w->ebd_cnt++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 dy_on_fbd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR bp)
{
    (void)h;
    OMX_BUFFERHEADERTYPE *b = (OMX_BUFFERHEADERTYPE *)bp;
    struct dy_waiter *w = (struct dy_waiter *)app;
    pthread_mutex_lock(&w->mu);
    if (b && b->nFilledLen > 0u && w->fbd_cnt < 16u) {
        w->fbd_len[w->fbd_cnt++] = b->nFilledLen;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static void dy_wait_state(struct dy_waiter *w, uint32_t want)
{
    pthread_mutex_lock(&w->mu);
    while (w->state != want && w->err_cnt == 0u) pthread_cond_wait(&w->cv, &w->mu);
    assert(w->err_cnt == 0u && w->state == want);
    pthread_mutex_unlock(&w->mu);
}

static void test_t3_omx_buffer_and_surface_modes(const char *omx_so)
{
    const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : ".";
    char sock_path[180];
    snprintf(sock_path, sizeof(sock_path), "%s/mod04_dy_t3_%d.sock", tmp, (int)getpid());
    unlink(sock_path);
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);

    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

    static const struct {
        uint32_t w, h, exp_sb, exp_filled;
    } k_cases[] = {
        {  576u, 1024u,  640u,  983040u },
        {  720u, 1280u,  768u, 1474560u },
        {  720u, 1282u,  768u, 1476864u },
        { 1080u, 1920u, 1152u, 3317760u },
        { 1280u,  720u, 1280u, 1382400u },
        { 1627u, 2892u, 1664u, 7218432u },
    };

    for (int mode = 0; mode < 2; mode++) {
        /* mode 0 = Buffer Mode (AllocateBuffer HANDLE), mode 1 = Surface Mode (UseBuffer HANDLE) */
        for (size_t ci = 0u; ci < sizeof(k_cases) / sizeof(k_cases[0]); ci++) {
            struct dy_waiter w;
            memset(&w, 0, sizeof(w));
            pthread_mutex_init(&w.mu, NULL);
            pthread_cond_init(&w.cv, NULL);
            OMX_CALLBACKTYPE cbs = { dy_on_event, dy_on_ebd, dy_on_fbd };
            OMX_HANDLETYPE h = NULL;
            assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h);
            OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

            if (mode == 0) {
                OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
                assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);
            } else {
                OMX_EXT_USE_BUFFER_TYPE ubt = { sizeof(ubt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
                assert(comp->SetParameter(h, OMX_IndexExtUseBufferType, &ubt) == OMX_ErrorNone);
            }

            OMX_PARAM_PORTDEFINITIONTYPE pd;
            for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
                memset(&pd, 0, sizeof(pd));
                pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
                assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
                pd.video.nFrameWidth = k_cases[ci].w;
                pd.video.nFrameHeight = k_cases[ci].h;
                if (pidx == 1u) {
                    pd.video.eColorFormat = 24u; /* NV12 */
                    pd.nBufferCountActual = 12u;
                }
                assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            }
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            assert((uint32_t)pd.video.nStride == k_cases[ci].exp_sb);
            assert(pd.nBufferSize >= k_cases[ci].exp_filled);

            int32_t in_fd = -1;
            OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
            int ext_fds[12];
            struct {
                int32_t fd;
                int32_t width;
                int32_t stride;
                int32_t height;
                int32_t size;
                int32_t format;
                uint64_t usage;
                void *virAddr;
                uint64_t phyAddr;
                uint32_t reserveFds;
                uint32_t reserveInts;
                int32_t reserve[8];
            } ext_bhs[12];
            memset(ext_bhs, 0, sizeof(ext_bhs));
            for (int i = 0; i < 12; i++) ext_fds[i] = -1;

            assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
            if (mode == 0) {
                for (int i = 0; i < 12; i++) {
                    assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
                }
            } else {
                uint32_t sh16 = (k_cases[ci].h + 15u) & ~15u;
                uint32_t pix = ((k_cases[ci].exp_sb * (sh16 + (sh16 + 1u) / 2u)) + 4095u) & ~4095u;
                uint32_t tot = pix + 4096u;
                for (int i = 0; i < 12; i++) {
                    ext_fds[i] = memfd_create("dy_surf", MFD_CLOEXEC);
                    assert(ext_fds[i] >= 0 && ftruncate(ext_fds[i], (off_t)tot) == 0);
                    ext_bhs[i].fd = ext_fds[i];
                    ext_bhs[i].width = (int32_t)k_cases[ci].w;
                    ext_bhs[i].height = (int32_t)k_cases[ci].h;
                    ext_bhs[i].stride = (int32_t)k_cases[ci].exp_sb;
                    ext_bhs[i].size = (int32_t)tot;
                    ext_bhs[i].format = 24;
                    ext_bhs[i].usage = 0x8408ULL;
                    ext_bhs[i].reserveInts = 8u;
                    assert(comp->UseBuffer(h, &out_h[i], 1u, NULL, tot,
                                           (OMX_U8 *)&ext_bhs[i]) == OMX_ErrorNone);
                }
            }

            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            dy_wait_state(&w, OMX_StateIdle);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
            dy_wait_state(&w, OMX_StateExecuting);

            uint32_t stream_w = (k_cases[ci].w + 1u) & ~1u;
            uint32_t stream_h = (k_cases[ci].h + 1u) & ~1u;
            uint8_t au[64]; size_t au_len = 0u;
            dy_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, stream_w, stream_h, &au_len);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

            for (int i = 0; i < 12; i++) {
                out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
                assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
            }
            in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)au_len;
            in_h->nTimeStamp = 33333; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
            assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);

            pthread_mutex_lock(&w.mu);
            while (w.fbd_cnt < 1u || w.ebd_cnt < 1u) pthread_cond_wait(&w.cv, &w.mu);
            assert(w.err_cnt == 0u);
            uint32_t got = w.fbd_len[0];
            pthread_mutex_unlock(&w.mu);

            /* TTPlayer oh_media_codec.cpp:1501 contract check */
            if (got != k_cases[ci].exp_filled) {
                fprintf(stderr, "T3 mismatch mode=%d ci=%zu %ux%u got=%u exp=%u decl=%u\n",
                        mode, ci, k_cases[ci].w, k_cases[ci].h, got, k_cases[ci].exp_filled, pd.nBufferSize);
            }
            assert(got == k_cases[ci].exp_filled);
            assert(got <= pd.nBufferSize);

            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            dy_wait_state(&w, OMX_StateIdle);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
            for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
            assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
            dy_wait_state(&w, OMX_StateLoaded);
            for (int i = 0; i < 12; i++) if (ext_fds[i] >= 0) close(ext_fds[i]);
            assert(pFreeHandle(h) == OMX_ErrorNone);
            pthread_cond_destroy(&w.cv);
            pthread_mutex_destroy(&w.mu);
        }
    }

    /* Check I420 Buffer Mode neutral Y=16 / U=128 / V=128 init on AllocateBuffer */
    {
        struct dy_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { dy_on_event, dy_on_ebd, dy_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = 576u; pd.video.nFrameHeight = 1024u;
        pd.video.eColorFormat = 28u; /* YCBCR_420_P / I420 */
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        OMX_BUFFERHEADERTYPE *bhdr = NULL;
        assert(comp->AllocateBuffer(h, &bhdr, 1u, NULL, 0u) == OMX_ErrorNone && bhdr);
        /* pBuffer holds BufferHandle* whose first field is fd */
        int32_t bfd = -1, bstride = 0, bheight = 0, bsize = 0;
        memcpy(&bfd, bhdr->pBuffer + 0, 4);
        memcpy(&bstride, bhdr->pBuffer + 8, 4);
        memcpy(&bheight, bhdr->pBuffer + 12, 4);
        memcpy(&bsize, bhdr->pBuffer + 16, 4);
        assert(bfd >= 0 && bstride == 768 && bheight == 1024 && bsize >= 768 * 1024 * 3 / 2 + 4096);
        uint8_t *m = (uint8_t *)mmap(NULL, (size_t)bsize, PROT_READ, MAP_SHARED, bfd, 0);
        assert(m != MAP_FAILED);
        assert(m[0] == 16u && m[768u * 1024u - 1u] == 16u);
        assert(m[768u * 1024u] == 128u && m[768u * 1024u * 3u / 2u - 1u] == 128u);
        munmap(m, (size_t)bsize);
        assert(comp->FreeBuffer(h, 1u, bhdr) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }

    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    unlink(sock_path);
    printf("PASS [T3] OMX Buffer Mode & Surface Mode (6 Douyin dims x 2 modes + I420 neutral init)\n");
}

/* ---- T4: vpu_bridge_diag.log primary + shared mirror tee & TSan stress ---- */
struct dy_diag_thr_arg {
    const char *primary;
    const char *mirror;
    int tid;
};

static void *dy_diag_thr_fn(void *arg)
{
    struct dy_diag_thr_arg *a = (struct dy_diag_thr_arg *)arg;
    char line[160];
    for (int i = 0; i < 800; i++) {
        int n = snprintf(line, sizeof(line),
                         "[ts=%d tid=%d] dec_layout: sid=%d ppu_sb=640 slot_sb=640 out_sh=1024 pad=0123456789abcdef0123456789abcdef\n",
                         i, a->tid, a->tid);
        assert(n > 0);
        assert(vpu_diag_tee_write_files(a->primary, a->mirror, line, (size_t)n) == 0);
    }
    return NULL;
}

static void test_t4_diag_mirror_and_rotation(void)
{
    const char *tmp = getenv("TMPDIR") ? getenv("TMPDIR") : ".";
    char base[140];
    snprintf(base, sizeof(base), "%s/mod04_dy_diag_%d", tmp, (int)getpid());
    assert(mkdir(base, 0755) == 0 || errno == EEXIST);

    char out_m[DIJUN_VPU_DIAG_PATH_CAP];
    char def_m[180];
    snprintf(def_m, sizeof(def_m), "%s/vpu_bridge_diag.log", base);

    /* 1. Default primary + writable probe_dir -> auto-mirror enabled */
    vpu_diag_resolve_mirror_path(DIJUN_VPU_DIAG_LOG_PATH, NULL, 0, base, def_m, out_m, sizeof(out_m));
    assert(strcmp(out_m, def_m) == 0);

    /* 2. Default primary + missing probe_dir -> auto-mirror disabled cleanly */
    char no_dir[180];
    snprintf(no_dir, sizeof(no_dir), "%s/does_not_exist_xyz", base);
    vpu_diag_resolve_mirror_path(DIJUN_VPU_DIAG_LOG_PATH, NULL, 0, no_dir, def_m, out_m, sizeof(out_m));
    assert(out_m[0] == '\0');

    /* 3. Custom --diag-log -> auto-mirror disabled (zero host-test pollution) */
    char custom_p[180];
    snprintf(custom_p, sizeof(custom_p), "%s/primary.log", base);
    vpu_diag_resolve_mirror_path(custom_p, NULL, 0, base, def_m, out_m, sizeof(out_m));
    assert(out_m[0] == '\0');

    /* 4. Explicit --diag-mirror options: custom, off, none, "", same-as-primary, overlong */
    char custom_m[180];
    snprintf(custom_m, sizeof(custom_m), "%s/mirror.log", base);
    vpu_diag_resolve_mirror_path(custom_p, custom_m, 1, base, def_m, out_m, sizeof(out_m));
    assert(strcmp(out_m, custom_m) == 0);
    vpu_diag_resolve_mirror_path(custom_p, "off", 1, base, def_m, out_m, sizeof(out_m));
    assert(out_m[0] == '\0');
    vpu_diag_resolve_mirror_path(custom_p, "none", 1, base, def_m, out_m, sizeof(out_m));
    assert(out_m[0] == '\0');
    vpu_diag_resolve_mirror_path(custom_p, "", 1, base, def_m, out_m, sizeof(out_m));
    assert(out_m[0] == '\0');
    vpu_diag_resolve_mirror_path(custom_p, custom_p, 1, base, def_m, out_m, sizeof(out_m));
    assert(out_m[0] == '\0');
    char overlong[260];
    memset(overlong, 'a', sizeof(overlong) - 1u);
    overlong[0] = '/';
    overlong[sizeof(overlong) - 1u] = '\0';
    vpu_diag_resolve_mirror_path(custom_p, overlong, 1, base, def_m, out_m, sizeof(out_m));
    assert(out_m[0] == '\0');

    /* 5. Tee write, mode 0666, dedup when primary == mirror */
    unlink(custom_p); unlink(custom_m);
    const char *msg1 = "hello_diag_line_1\n";
    assert(vpu_diag_tee_write_files(custom_p, custom_m, msg1, strlen(msg1)) == 0);
    struct stat st_p, st_m;
    assert(stat(custom_p, &st_p) == 0 && (size_t)st_p.st_size == strlen(msg1));
    assert(stat(custom_m, &st_m) == 0 && (size_t)st_m.st_size == strlen(msg1));
    assert((st_p.st_mode & 0777) == 0666 && (st_m.st_mode & 0777) == 0666);
    assert(vpu_diag_tee_write_files(custom_p, custom_p, msg1, strlen(msg1)) == 0);
    assert(stat(custom_p, &st_p) == 0 && (size_t)st_p.st_size == strlen(msg1) * 2u);

    /* 5b. Same-inode dedup via double slash & hardlink + resolve_mirror_path dedup */
    {
        char slash_p[190], hlink_p[190];
        snprintf(slash_p, sizeof(slash_p), "%s//primary.log", base);
        snprintf(hlink_p, sizeof(hlink_p), "%s/primary_hl.log", base);
        unlink(hlink_p);
        assert(link(custom_p, hlink_p) == 0);
        assert(vpu_diag_tee_write_files(custom_p, slash_p, msg1, strlen(msg1)) == 0);
        assert(stat(custom_p, &st_p) == 0 && (size_t)st_p.st_size == strlen(msg1) * 3u);
        assert(vpu_diag_tee_write_files(custom_p, hlink_p, msg1, strlen(msg1)) == 0);
        assert(stat(custom_p, &st_p) == 0 && (size_t)st_p.st_size == strlen(msg1) * 4u);
        vpu_diag_resolve_mirror_path(custom_p, slash_p, 1, base, def_m, out_m, sizeof(out_m));
        assert(out_m[0] == '\0');
        vpu_diag_resolve_mirror_path(custom_p, hlink_p, 1, base, def_m, out_m, sizeof(out_m));
        assert(out_m[0] == '\0');
        unlink(hlink_p);
    }

    /* 6. Unwritable/missing primary falls back cleanly to mirror (returns 0!) */
    char bad_p[200];
    snprintf(bad_p, sizeof(bad_p), "%s/no_such_subdir/primary.log", base);
    const char *msg2 = "mirror_only_line\n";
    assert(vpu_diag_tee_write_files(bad_p, custom_m, msg2, strlen(msg2)) == 0);
    assert(stat(custom_m, &st_m) == 0 && (size_t)st_m.st_size == strlen(msg1) + strlen(msg2));
    assert(vpu_diag_tee_write_files(bad_p, bad_p, msg2, strlen(msg2)) < 0);

    /* 7. O_NOFOLLOW symlink guard: refuse to follow symlink and never touch target! */
    char victim[180], linkp[180];
    snprintf(victim, sizeof(victim), "%s/victim.txt", base);
    snprintf(linkp, sizeof(linkp), "%s/sym.log", base);
    unlink(linkp); unlink(victim);
    int vfd = open(victim, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    assert(vfd >= 0 && write(vfd, "SAFE", 4) == 4);
    close(vfd);
    assert(symlink(victim, linkp) == 0);
    int sym_rc = vpu_diag_tee_write_files(linkp, NULL, "POISON", 6u);
    assert(sym_rc == -ELOOP);
    struct stat st_v;
    assert(stat(victim, &st_v) == 0 && st_v.st_size == 4);
    unlink(linkp); unlink(victim);

    /* 7b. FIFO (non-regular) guard: must NEVER block and must fail over to mirror */
    {
        char fifo_p[180];
        snprintf(fifo_p, sizeof(fifo_p), "%s/diag.fifo", base);
        unlink(fifo_p);
        assert(mkfifo(fifo_p, 0666) == 0);
        struct stat st_mb;
        assert(stat(custom_m, &st_mb) == 0);
        alarm(2);
        assert(vpu_diag_tee_write_files(fifo_p, custom_m, "FIFO_FB\n", 8u) == 0);
        assert(vpu_diag_tee_write_files(fifo_p, NULL, "FIFO_ONLY\n", 10u) < 0);
        alarm(0);
        assert(stat(custom_m, &st_m) == 0 && st_m.st_size == st_mb.st_size + 8);
        unlink(fifo_p);
    }

    /* 8. 4-thread concurrent TSan tee stress across 256KB .prev rotation boundary */
    char prev_p[220], prev_m[220];
    snprintf(prev_p, sizeof(prev_p), "%s.prev", custom_p);
    snprintf(prev_m, sizeof(prev_m), "%s.prev", custom_m);
    unlink(custom_p); unlink(custom_m); unlink(prev_p); unlink(prev_m);

    pthread_t th[4];
    struct dy_diag_thr_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].primary = custom_p;
        args[i].mirror = custom_m;
        args[i].tid = i;
        assert(pthread_create(&th[i], NULL, dy_diag_thr_fn, &args[i]) == 0);
    }
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);

    struct stat st_pp, st_pm;
    assert(stat(custom_p, &st_p) == 0 && stat(prev_p, &st_pp) == 0);
    assert(stat(custom_m, &st_m) == 0 && stat(prev_m, &st_pm) == 0);
    assert((size_t)st_pp.st_size >= DIJUN_VPU_DIAG_MAX_SZ);
    assert((size_t)st_pm.st_size >= DIJUN_VPU_DIAG_MAX_SZ);
    assert(st_p.st_size == st_m.st_size && st_pp.st_size == st_pm.st_size);

    unlink(custom_p); unlink(custom_m); unlink(prev_p); unlink(prev_m);
    rmdir(base);
    printf("PASS [T4] diag mirror resolve/tee/dedup/fallback/O_NOFOLLOW/256KB rotation/4-thread TSan\n");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <libOMX_Core.so>\n", argv[0]);
        return 2;
    }
    test_t1_stride_mismatch_repack();
    test_t2_dec_layout_and_recal_with_retiring_gen();
    test_t3_omx_buffer_and_surface_modes(argv[1]);
    test_t4_diag_mirror_and_rotation();
    printf("ALL_MOD04_DOUYIN_FIX_TESTS_PASS\n");
    return 0;
}
