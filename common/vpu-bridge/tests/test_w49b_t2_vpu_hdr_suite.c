/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_w49b_t2_vpu_hdr_suite.c - Track 2 VPU & True 10-bit P010 HDR
 * Vivid 4K60 Encode/Decode Full-Scenario Gate Suite
 * (Normal + ASan+UBSan+LSan + TSan)
 *
 * Verifies:
 *   1. CAM-HDR-03 / VPU-BUG-06 / VPU-BUG-07:
 *      - OMX 4K60 P010 (35/36/54/7) + tail DMTA v4 (0x00440504 + HDR_VIVID=2 +
 *        20B CUVA) -> auto Main10 switch, SPS VUI (9/18/9) + PREFIX_SEI_NUT(39)
 *        ITU-T T.35 0x26 0x0004 CUVA HDR Vivid injection, Port 0>=8 / Port 1>=6,
 *        and empty EOS (nFilledLen=0, OMX_BUFFERFLAG_EOS) -> drain_eos!
 *      - 1080p (1920x1080, align16=1088) zero-copy encode: origHeight==1080 and
 *        bus_chroma_u == bus_luma + 1920*1080 (zero +8 row UV shift)!
 *      - NV12 -> P010 dynamic mid-session switch under ASan (zero 24.9MB OOB
 *        memset) + 16-slot encoder IOVA cache reuse (zero map/unmap storm)!
 *   2. VPU-BUG-01..05, 08..10:
 *      - VP9 Superframe / AV1 ARF+Visible data_left > 0 loop (zero dropped frame)
 *      - 1080p (1920x1080) HEVC & VP9 zero-copy ext_pool with align(h,64)=1088
 *      - Port 1 nBufferCountMin == 12, <=4K nBufferCountActual == 16 (>4K == 12)
 *      - 10-bit HEVC Main10 + HDR Vivid SEI decode -> P010(35) (pp_out_p010=1),
 *        OMX_EventPortSettingsChanged, and tail DMTA v4 (0x00440504 + HDR_VIVID)
 *      - Non-zero crop_x/crop_y preservation & >24-frame (30-frame) EOS drain!
 * ============================================================================ */

#define main w44_legacy_suite_main
#include "test_w44_vpu_v2_suite.c"
#undef main

struct w49b_omx_ctx {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    OMX_U32         cur_state;
    uint32_t        ebd_count;
    uint32_t        fbd_count;
    uint32_t        eos_seen;
    uint32_t        port_reconfig_count;
    OMX_U32         last_fbd_len;
    OMX_U32         last_fbd_flags;
};

static OMX_U32 w49b_on_event(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                             OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData)
{
    (void)hComp; (void)pEventData;
    struct w49b_omx_ctx *w = (struct w49b_omx_ctx *)pAppData;
    pthread_mutex_lock(&w->mu);
    if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandStateSet) {
        w->cur_state = nData2;
    } else if (eEvent == OMX_EventPortSettingsChanged) {
        w->port_reconfig_count++;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 w49b_on_ebd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp; (void)pBuffer;
    struct w49b_omx_ctx *w = (struct w49b_omx_ctx *)pAppData;
    pthread_mutex_lock(&w->mu);
    w->ebd_count++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 w49b_on_fbd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    OMX_BUFFERHEADERTYPE *hdr = (OMX_BUFFERHEADERTYPE *)pBuffer;
    struct w49b_omx_ctx *w = (struct w49b_omx_ctx *)pAppData;
    pthread_mutex_lock(&w->mu);
    w->fbd_count++;
    if (hdr) {
        w->last_fbd_len = hdr->nFilledLen;
        w->last_fbd_flags = hdr->nFlags;
        if ((hdr->nFlags & OMX_BUFFERFLAG_EOS) != 0u) {
            w->eos_seen = 1u;
        }
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static void w49b_wait_state(struct w49b_omx_ctx *w, OMX_U32 st)
{
    pthread_mutex_lock(&w->mu);
    while (w->cur_state != st) {
        pthread_cond_wait(&w->cv, &w->mu);
    }
    pthread_mutex_unlock(&w->mu);
}

/* ---- Spy / Fault-Injection Hooks Installed on srv.srv.hw.hw_ops ---- */
static int32_t (*g_orig_vcenc_set_preproc)(void *, const void *) = NULL;
static int32_t (*g_orig_vcenc_strm_encode)(void *, const void *, void *, void *, void *) = NULL;
static int32_t (*g_orig_vcdec_decode)(void *, void *, const void *) = NULL;
static int32_t (*g_orig_vcdec_next_pic)(void *, void *, uint32_t) = NULL;

static uint32_t g_spy_orig_w = 0u;
static uint32_t g_spy_orig_h = 0u;
static uint32_t g_spy_in_type = 0u;
static uint64_t g_spy_bus_y = 0u;
static uint64_t g_spy_bus_uv = 0u;

static int      g_sim_superframe_arf = 0;
static uint32_t g_superframe_decode_calls = 0u;
static int      g_sim_custom_crop = 0;
static uint32_t g_sim_crop_x = 0u, g_sim_crop_y = 0u, g_sim_crop_w = 0u, g_sim_crop_h = 0u;
static int      g_sim_eos_burst_cnt = 0;

static int32_t spy_vcenc_set_preproc(void *inst, const void *cfg)
{
    if (cfg) {
        const uint8_t *p = (const uint8_t *)cfg;
        uint32_t ow = 0u, oh = 0u, it = 0u;
        memcpy(&ow, p + 0x00u, 4u);
        memcpy(&oh, p + 0x04u, 4u);
        memcpy(&it, p + 0x18u, 4u);
        __atomic_store_n(&g_spy_orig_w, ow, __ATOMIC_RELEASE);
        __atomic_store_n(&g_spy_orig_h, oh, __ATOMIC_RELEASE);
        __atomic_store_n(&g_spy_in_type, it, __ATOMIC_RELEASE);
    }
    return g_orig_vcenc_set_preproc(inst, cfg);
}

static int32_t spy_vcenc_strm_encode(void *inst, const void *in_ptr, void *out_ptr, void *cb1, void *cb2)
{
    if (in_ptr) {
        const uint8_t *enc_in = (const uint8_t *)in_ptr;
        uint64_t by = 0u, buv = 0u;
        memcpy(&by, enc_in + 0x00u, 8u);
        memcpy(&buv, enc_in + 0x08u, 8u);
        __atomic_store_n(&g_spy_bus_y, by, __ATOMIC_RELEASE);
        __atomic_store_n(&g_spy_bus_uv, buv, __ATOMIC_RELEASE);
    }
    return g_orig_vcenc_strm_encode(inst, in_ptr, out_ptr, cb1, cb2);
}

static int32_t spy_vcdec_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (__atomic_load_n(&g_sim_superframe_arf, __ATOMIC_ACQUIRE) && di && di->hdrs_reported && di->info_set) {
        const uint8_t *din = (const uint8_t *)in_ptr;
        uint8_t *dout = (uint8_t *)out_ptr;
        const uint8_t *cur_va = NULL;
        uint64_t cur_ba = 0u;
        uint32_t dlen = 0u;
        memcpy(&cur_va, din + 0x10u, sizeof(void *));
        memcpy(&dlen, din + 0x18u, 4u);
        memcpy(&cur_ba, din + 0x20u, 8u);
        uint32_t call_no = __atomic_fetch_add(&g_superframe_decode_calls, 1u, __ATOMIC_ACQ_REL);
        if (call_no == 0u && dlen >= 64u) {
            /* Sub-frame 0: invisible ARF reference update! Consumes 32B, leaves dlen-32B, 0 ready pics */
            const uint8_t *next_va = cur_va + 32u;
            uint64_t next_ba = cur_ba + 32u;
            uint32_t rem = dlen - 32u;
            memcpy(dout + 0x00u, &next_va, sizeof(void *));
            memcpy(dout + 0x08u, &next_ba, 8u);
            memcpy(dout + 0x10u, &rem, 4u);
            return DIJUN_VCDEC_PIC_DECODED;
        }
    }
    return g_orig_vcdec_decode(inst, out_ptr, in_ptr);
}

static int32_t spy_vcdec_next_pic(void *inst, void *pic_ptr, uint32_t end_of_stream)
{
    int burst = __atomic_load_n(&g_sim_eos_burst_cnt, __ATOMIC_ACQUIRE);
    if (end_of_stream && burst > 0 && inst && pic_ptr) {
        struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
        if (di->ready_cnt == 0u && di->iq_cnt > 0u) {
            __atomic_store_n(&g_sim_eos_burst_cnt, burst - 1, __ATOMIC_RELEASE);
            uint8_t *p = (uint8_t *)pic_ptr;
            memset(p, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
            uint32_t w = di->seq_w ? di->seq_w : 320u;
            uint32_t h = di->seq_h ? di->seq_h : 192u;
            uint32_t sy = di->pp_ystride ? di->pp_ystride : w;
            void *va = di->iq[0].desc.virtual_address;
            uint64_t ba = di->iq[0].desc.bus_address;
            uint64_t cba = ba + (uint64_t)sy * h;
            void *cva = va ? ((uint8_t *)va + (size_t)sy * h) : NULL;
            uint32_t pid = (uint32_t)(100 - burst);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_W, &w, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_H, &h, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_W, &w, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_H, &h, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_LUMA_VA, &va, sizeof(void *));
            memcpy(p + DIJUN_VCDEC_PIC_OFF_LUMA_BA, &ba, 8u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_VA, &cva, sizeof(void *));
            memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_BA, &cba, 8u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_PIC_ID, &pid, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_WIDTH, &w, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_HEIGHT, &h, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE, &sy, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE_CH, &sy, 4u);
            return DIJUN_VCDEC_PIC_RDY;
        }
    }
    int32_t rc = g_orig_vcdec_next_pic(inst, pic_ptr, end_of_stream);
    if (rc == DIJUN_VCDEC_PIC_RDY && pic_ptr &&
        __atomic_load_n(&g_sim_custom_crop, __ATOMIC_ACQUIRE)) {
        uint8_t *p = (uint8_t *)pic_ptr;
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_X, &g_sim_crop_x, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_Y, &g_sim_crop_y, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_W, &g_sim_crop_w, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_H, &g_sim_crop_h, 4u);
    }
    return rc;
}

static void write_dmta_v4_hdr_vivid(int fd, size_t total_sz)
{
    assert(total_sz >= 8192u && (total_sz & 4095u) == 0u);
    uint8_t *mp = (uint8_t *)mmap(NULL, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED,
                                  fd, (off_t)(total_sz - 4096u));
    assert(mp != MAP_FAILED);
    memset(mp, 0, 4096u);
    uint32_t magic = 0x444D5441u; /* 'DMTA' */
    uint32_t ver = 4u;
    uint32_t cnt = 4u;
    uint32_t used = 32u;
    memcpy(mp + 0u, &magic, 4u);
    memcpy(mp + 4u, &ver, 4u);
    memcpy(mp + 16u, &cnt, 4u);
    memcpy(mp + 20u, &used, 4u);

    struct dmta_ent { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; };
    struct dmta_ent ents[4] = {
        { 1u,  0u,  4u, 1u }, /* ATTRKEY_COLORSPACE_INFO = {4, 5, 4, 2} */
        { 2u,  4u,  4u, 1u }, /* ATTRKEY_COLORSPACE_TYPE = 0x00440504 */
        { 3u,  8u,  4u, 1u }, /* ATTRKEY_HDR_METADATA_TYPE = 2 (CM_VIDEO_HDR_VIVID) */
        { 5u, 12u, 20u, 1u }, /* ATTRKEY_HDR_DYNAMIC_METADATA = 20B ITU-T T.35 CUVA */
    };
    memcpy(mp + 32u, ents, sizeof(ents));

    uint8_t *arena = mp + 32u + 32u * 12u;
    const uint8_t cs_info[4] = { 4u, 5u, 4u, 2u };
    const uint32_t cs_type = 0x00440504u;
    const uint32_t hdr_type = 2u;
    static const uint8_t cuva_pl[20] = {
        0x26u, 0x00u, 0x04u, 0x00u, 0x05u, 0x00u, 0x01u,
        0x03u, 0xE8u, 0x01u, 0x90u, 0x02u, 0x58u, 0x00u,
        0x80u, 0x40u, 0x20u, 0x10u, 0x08u, 0x80u
    };
    memcpy(arena + 0u, cs_info, 4u);
    memcpy(arena + 4u, &cs_type, 4u);
    memcpy(arena + 8u, &hdr_type, 4u);
    memcpy(arena + 12u, cuva_pl, 20u);
    munmap(mp, 4096u);
}

static void verify_dmta_v4_hdr_vivid(int fd, size_t total_sz)
{
    assert(total_sz >= 8192u && (total_sz & 4095u) == 0u);
    const uint8_t *mp = (const uint8_t *)mmap(NULL, 4096u, PROT_READ, MAP_SHARED,
                                              fd, (off_t)(total_sz - 4096u));
    assert(mp != MAP_FAILED);
    uint32_t magic = 0u, ver = 0u, cnt = 0u;
    memcpy(&magic, mp + 0u, 4u);
    memcpy(&ver, mp + 4u, 4u);
    memcpy(&cnt, mp + 16u, 4u);
    assert(magic == 0x444D5441u && ver == 4u && cnt >= 3u);

    struct dmta_ent { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; };
    const struct dmta_ent *ents = (const struct dmta_ent *)(mp + 32u);
    const uint8_t *arena = mp + 32u + 32u * 12u;
    uint32_t got_cs = 0u, got_hdr = 0u;
    int saw_cuva = 0;
    for (uint32_t i = 0u; i < cnt && i < 32u; i++) {
        if (ents[i].key == 2u && ents[i].len == 4u) {
            memcpy(&got_cs, arena + ents[i].off, 4u);
        } else if (ents[i].key == 3u && ents[i].len == 4u) {
            memcpy(&got_hdr, arena + ents[i].off, 4u);
        } else if (ents[i].key == 5u && ents[i].len >= 6u) {
            const uint8_t *pl = arena + ents[i].off;
            if (pl[0] == 0x26u && pl[1] == 0x00u && pl[2] == 0x04u) saw_cuva = 1;
        }
    }
    munmap((void *)(uintptr_t)mp, 4096u);
    assert(got_cs == 0x00440504u);
    assert(got_hdr == 2u);
    assert(saw_cuva == 1);
}

/* 1. Test 1080p ZC UV offset, NV12->P010 dynamic switch without OOB, and 16-slot IOVA cache */
static void test_w49b_enc_1080p_uv_dynamic_p010_and_iova_cache(const char *sock_path,
                                                               uint8_t *out_hdr_vivid_au,
                                                               size_t *out_hdr_vivid_len)
{
    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sock_path) == 0);

    /* Create 1920x1080@60 NV12 session first */
    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr.is_encoder = 1u;
    cr.width = 1920u;
    cr.height = 1080u;
    cr.bitrate = 25000000u;
    cr.fps = 60u;
    cr.color_format = DIJUN_VPU_FMT_NV12;
    cr.profile = (60u << 16) | 1u;
    cr.bit_depth = 8u;
    cr.reserved_v2 = dijun_vpu_pack_vui_u32(9u, 18u, 9u, 0u, 2u); /* BT.2020 HLG + HDR Vivid */

    struct dijun_vpu_create_resp_v2 cresp;
    assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

    const uint32_t nv12_sz = 1920u * 1080u * 3u / 2u;
    const uint32_t p010_stride_zc = 3840u;
    const uint32_t p010_sz_zc = p010_stride_zc * 1080u * 3u / 2u;
    const uint32_t p010_stride_odd = 3856u; /* Non-64B stride forces CPU staging into hw_yuv_mem! */
    const uint32_t p010_sz_odd = p010_stride_odd * 1080u * 3u / 2u;

    int in_nv12 = -1, in_p010_odd = -1, out_fd = -1;
    assert(dijun_vpu_client_alloc_dmabuf(&cli, nv12_sz + 4096u, &in_nv12) == 0);
    assert(dijun_vpu_client_alloc_dmabuf(&cli, p010_sz_odd + 4096u, &in_p010_odd) == 0);
    assert(dijun_vpu_client_alloc_dmabuf(&cli, DIJUN_VPU_MAX_PKT_BYTES_V2, &out_fd) == 0);

    /* Frame 0: 1920x1080 NV12 zero-copy with TIGHT_PLANE_H -> verify origHeight==1080 & exact UV offset! */
    struct dijun_vpu_process_req_v2 pr;
    memset(&pr, 0, sizeof(pr));
    pr.session_id = cresp.session_id;
    pr.in_bytes_used = nv12_sz;
    pr.out_capacity = DIJUN_VPU_MAX_PKT_BYTES_V2;
    pr.width = 1920u;
    pr.height = 1080u;
    pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_NV12 << 24) | 1920u;
    pr.flags = DIJUN_VPU_FLAG_TIGHT_PLANE_H | DIJUN_VPU_FLAG_HDR_HLG | DIJUN_VPU_FLAG_HDR_VIVID;
    pr.timestamp_us = 0;
    struct dijun_vpu_process_resp_v2 presp;
    assert(dijun_vpu_client_process_frame_v2(&cli, &pr, in_nv12, out_fd, &presp, NULL, 0u) == 0);
    assert(presp.out_bytes_written > 0u);
    assert((presp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
    assert(__atomic_load_n(&g_spy_orig_w, __ATOMIC_ACQUIRE) == 1920u);
    assert(__atomic_load_n(&g_spy_orig_h, __ATOMIC_ACQUIRE) == 1080u); /* NOT 1088! */
    assert(__atomic_load_n(&g_spy_bus_uv, __ATOMIC_ACQUIRE) -
           __atomic_load_n(&g_spy_bus_y, __ATOMIC_ACQUIRE) == 1920ULL * 1080ULL);

    /* Save HDR Vivid encoded IDR bitstream for decoder E2E test */
    uint8_t *out_map = (uint8_t *)mmap(NULL, DIJUN_VPU_MAX_PKT_BYTES_V2, PROT_READ, MAP_SHARED, out_fd, 0);
    assert(out_map != MAP_FAILED);
    if (out_hdr_vivid_au && out_hdr_vivid_len) {
        *out_hdr_vivid_len = presp.out_bytes_written;
        memcpy(out_hdr_vivid_au, out_map, presp.out_bytes_written);
    }

    /* Verify SPS VUI (9/18/9) & PREFIX_SEI_NUT (NAL 39) ITU-T T.35 CUVA HDR Vivid injection */
    struct dijun_vpu_bs_scan_info sc;
    dijun_vpu_scan_bitstream(DIJUN_VPU_CODEC_HEVC, out_map, presp.out_bytes_written, &sc);
    assert(sc.vui_present == 1u);
    assert(sc.color_primaries == 9u);
    assert(sc.transfer_char == 18u);
    assert(sc.matrix_coeffs == 9u);
    assert(sc.hdr_type == 2u);
    assert(sc.cuva_len >= 6u && sc.cuva_data[0] == 0x26u && sc.cuva_data[1] == 0x00u && sc.cuva_data[2] == 0x04u);
    munmap(out_map, DIJUN_VPU_MAX_PKT_BYTES_V2);

    /* Frame 1: VPU-BUG-06 dynamic NV12 -> P010 switch with CPU staging (non-64B stride 3856)!
     * Under ASan, if hw_yuv_mem was not reallocated BEFORE memset, this immediately aborts! */
    pr.in_bytes_used = p010_sz_odd;
    pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_P010 << 24) | p010_stride_odd;
    pr.flags = DIJUN_VPU_FLAG_CPU_TOUCHED_IN | DIJUN_VPU_FLAG_TIGHT_PLANE_H |
               DIJUN_VPU_FLAG_HDR_HLG | DIJUN_VPU_FLAG_HDR_VIVID;
    pr.timestamp_us = 16666;
    assert(dijun_vpu_client_process_frame_v2(&cli, &pr, in_p010_odd, out_fd, &presp, NULL, 0u) == 0);
    assert(presp.out_bytes_written > 0u);
    assert(__atomic_load_n(&g_spy_in_type, __ATOMIC_ACQUIRE) == DIJUN_VCENC_YUV420_MSB_101010);

    /* Frame 2..21: 8-slot P010 zero-copy ring cycling 20 frames -> verify 16-slot IOVA cache reuse! */
    int ring_fds[8];
    for (int i = 0; i < 8; i++) {
        assert(dijun_vpu_client_alloc_dmabuf(&cli, p010_sz_zc + 4096u, &ring_fds[i]) == 0);
    }
    for (uint32_t f = 0u; f < 20u; f++) {
        pr.in_bytes_used = p010_sz_zc;
        pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_P010 << 24) | p010_stride_zc;
        pr.flags = DIJUN_VPU_FLAG_TIGHT_PLANE_H | DIJUN_VPU_FLAG_HDR_HLG | DIJUN_VPU_FLAG_HDR_VIVID;
        pr.timestamp_us = (int64_t)(f + 2u) * 16666;
        assert(dijun_vpu_client_process_frame_v2(&cli, &pr, ring_fds[f % 8u], out_fd, &presp, NULL, 0u) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
        assert(__atomic_load_n(&g_spy_bus_uv, __ATOMIC_ACQUIRE) -
               __atomic_load_n(&g_spy_bus_y, __ATOMIC_ACQUIRE) == (uint64_t)p010_stride_zc * 1080ULL);
    }
    /* Cached 1 nv12 + 8 ring_fds = 9 cached input IOVAs (<= 16 cap) */
    uint32_t cached_iovas = mock_active_iova_count();
    assert(cached_iovas >= 8u && cached_iovas <= DIJUN_VPU_ENC_IOVA_CACHE_CAP);

    for (int i = 0; i < 8; i++) close(ring_fds[i]);
    close(in_nv12);
    close(in_p010_odd);
    close(out_fd);
    assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
    assert(mock_active_iova_count() == 0u);
    dijun_vpu_client_close(&cli);
}

/* 2. Test OMX 4K60 P010 (35/36/54/7) + DMTA v4 auto-Main10 + VPU-BUG-07 empty EOS */
static void test_w49b_omx_4k60_p010_hdr_vivid_and_empty_eos(const char *sock_path,
                                                            const char *omx_so,
                                                            uint8_t *out_main10_au,
                                                            size_t *out_main10_len)
{
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    typedef OMX_U32 (*fn_init_t)(void);
    typedef OMX_U32 (*fn_deinit_t)(void);
    typedef OMX_U32 (*fn_get_t)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *);
    typedef OMX_U32 (*fn_free_t)(OMX_HANDLETYPE);
    fn_init_t fn_init = (fn_init_t)dlsym(dl, "OMX_Init");
    fn_deinit_t fn_deinit = (fn_deinit_t)dlsym(dl, "OMX_Deinit");
    fn_get_t fn_get = (fn_get_t)dlsym(dl, "OMX_GetHandle");
    fn_free_t fn_free = (fn_free_t)dlsym(dl, "OMX_FreeHandle");
    assert(fn_init && fn_deinit && fn_get && fn_free);
    assert(fn_init() == OMX_ErrorNone);

    struct w49b_omx_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.mu, NULL);
    pthread_cond_init(&ctx.cv, NULL);
    ctx.cur_state = OMX_StateLoaded;
    OMX_CALLBACKTYPE cbs = { w49b_on_event, w49b_on_ebd, w49b_on_fbd };
    OMX_HANDLETYPE hComp = NULL;
    assert(fn_get(&hComp, (OMX_STRING)"OMX.xring.video.encoder.hevc", &ctx, &cbs) == OMX_ErrorNone);
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)hComp;

    /* Verify fmt=7, 54, 36, 35 all accepted & normalized on Port 0 */
    const OMX_U32 p010_fmts[4] = { 7u, 54u, (OMX_U32)OHOS_PIXEL_FMT_YCRCB_P010, (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010 };
    OMX_PARAM_PORTDEFINITIONTYPE pd0;
    for (int fi = 0; fi < 4; fi++) {
        memset(&pd0, 0, sizeof(pd0));
        pd0.nSize = sizeof(pd0);
        pd0.nVersion = 0x01010002u;
        pd0.nPortIndex = 0u;
        assert(comp->GetParameter(hComp, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
        pd0.video.nFrameWidth = 3840u;
        pd0.video.nFrameHeight = 2160u;
        pd0.video.nStride = 7680;
        pd0.video.nSliceHeight = 2160u;
        pd0.video.xFramerate = (60u << 16);
        pd0.video.eColorFormat = p010_fmts[fi];
        assert(comp->SetParameter(hComp, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
        assert(comp->GetParameter(hComp, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
        OMX_U32 exp_fmt = (p010_fmts[fi] == (OMX_U32)OHOS_PIXEL_FMT_YCRCB_P010)
                              ? (OMX_U32)OHOS_PIXEL_FMT_YCRCB_P010
                              : (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
        assert(pd0.video.eColorFormat == exp_fmt);
    }
    /* CAM-HDR-03: 4K60 encoder input slots >= 8, output slots >= 6 */
    assert(pd0.nBufferCountActual >= 8u);

    OMX_PARAM_PORTDEFINITIONTYPE pd1;
    memset(&pd1, 0, sizeof(pd1));
    pd1.nSize = sizeof(pd1);
    pd1.nVersion = 0x01010002u;
    pd1.nPortIndex = 1u;
    assert(comp->GetParameter(hComp, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
    assert(pd1.nBufferCountActual >= 6u);

    /* Now switch to compact 320x192@60 P010 with tail DMTA v4 HDR Vivid for fast ASan/TSan execution */
    pd0.video.nFrameWidth = 320u;
    pd0.video.nFrameHeight = 192u;
    pd0.video.nStride = 640;
    pd0.video.nSliceHeight = 192u;
    pd0.video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
    assert(comp->SetParameter(hComp, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
    assert(comp->GetParameter(hComp, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
    assert(comp->GetParameter(hComp, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);

    const uint32_t in_cnt = pd0.nBufferCountActual;
    const uint32_t out_cnt = pd1.nBufferCountActual;
    OMX_BUFFERHEADERTYPE *in_hdrs[16] = {0};
    OMX_BUFFERHEADERTYPE *out_hdrs[16] = {0};
    int32_t in_fds[16], out_fds[16];
    for (int i = 0; i < 16; i++) { in_fds[i] = -1; out_fds[i] = -1; }

    assert(comp->SendCommand(hComp, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
    for (uint32_t i = 0u; i < in_cnt; i++) {
        assert(comp->AllocateBuffer(hComp, &in_hdrs[i], 0u, &in_fds[i], pd0.nBufferSize) == OMX_ErrorNone);
    }
    for (uint32_t i = 0u; i < out_cnt; i++) {
        assert(comp->AllocateBuffer(hComp, &out_hdrs[i], 1u, &out_fds[i], pd1.nBufferSize) == OMX_ErrorNone);
    }
    w49b_wait_state(&ctx, OMX_StateIdle);
    assert(comp->SendCommand(hComp, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
    w49b_wait_state(&ctx, OMX_StateExecuting);

    assert(comp->FillThisBuffer(hComp, out_hdrs[0]) == OMX_ErrorNone);
    assert(comp->FillThisBuffer(hComp, out_hdrs[1]) == OMX_ErrorNone);
    assert(comp->FillThisBuffer(hComp, out_hdrs[2]) == OMX_ErrorNone);

    /* Attach DMTA v4 HDR Vivid to input DMA-BUF fd[0] without manually setting Main10! */
    struct stat sb;
    assert(in_fds[0] >= 0 && fstat(in_fds[0], &sb) == 0);
    if ((size_t)sb.st_size < 16384u || ((size_t)sb.st_size & 4095u) != 0u) {
        size_t new_sz = (((size_t)pd0.nBufferSize + 4095u) & ~4095u) + 4096u;
        assert(ftruncate(in_fds[0], (off_t)new_sz) == 0);
        sb.st_size = (off_t)new_sz;
    }
    write_dmta_v4_hdr_vivid(in_fds[0], (size_t)sb.st_size);

    const uint32_t p010_bytes = 640u * 192u * 3u / 2u;
    uint16_t *p16 = (uint16_t *)mmap(NULL, p010_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[0], 0);
    assert(p16 != MAP_FAILED);
    for (size_t k = 0u; k < p010_bytes / 2u; k++) {
        p16[k] = (uint16_t)(((512u + (k & 0xFFu)) & 0x3FFu) << 6);
    }
    munmap(p16, p010_bytes);

    in_hdrs[0]->nOffset = 0u;
    in_hdrs[0]->nFilledLen = p010_bytes;
    in_hdrs[0]->nTimeStamp = 0;
    in_hdrs[0]->nFlags = 0u;
    assert(comp->EmptyThisBuffer(hComp, in_hdrs[0]) == OMX_ErrorNone);

    pthread_mutex_lock(&ctx.mu);
    while (ctx.fbd_count < 1u) pthread_cond_wait(&ctx.cv, &ctx.mu);
    pthread_mutex_unlock(&ctx.mu);
    assert(out_hdrs[0]->nFilledLen > 32u);

    uint8_t comb_au[65536];
    size_t comb_len = 0u;
    const uint8_t *bs_p0 = (const uint8_t *)mmap(NULL, out_hdrs[0]->nFilledLen, PROT_READ, MAP_SHARED, out_fds[0], 0);
    assert(bs_p0 != MAP_FAILED);
    assert(out_hdrs[0]->nFilledLen <= sizeof(comb_au));
    memcpy(comb_au, bs_p0, out_hdrs[0]->nFilledLen);
    comb_len = out_hdrs[0]->nFilledLen;
    munmap((void *)(uintptr_t)bs_p0, out_hdrs[0]->nFilledLen);

    /* Defect 1A (Mpeg4Muxer compat) emits standalone CODECCONFIG (VPS+SPS+PPS) first and
     * delivers the CUVA HDR Vivid PREFIX_SEI + IDR slice in the immediately following buffer. */
    if ((out_hdrs[0]->nFlags & OMX_BUFFERFLAG_CODECCONFIG) != 0u &&
        (out_hdrs[0]->nFlags & OMX_BUFFERFLAG_SYNCFRAME) == 0u) {
        pthread_mutex_lock(&ctx.mu);
        while (ctx.fbd_count < 2u) pthread_cond_wait(&ctx.cv, &ctx.mu);
        pthread_mutex_unlock(&ctx.mu);
        assert(out_hdrs[1]->nFilledLen > 0u);
        assert(comb_len + out_hdrs[1]->nFilledLen <= sizeof(comb_au));
        const uint8_t *bs_p1 = (const uint8_t *)mmap(NULL, out_hdrs[1]->nFilledLen, PROT_READ, MAP_SHARED, out_fds[1], 0);
        assert(bs_p1 != MAP_FAILED);
        memcpy(comb_au + comb_len, bs_p1, out_hdrs[1]->nFilledLen);
        comb_len += out_hdrs[1]->nFilledLen;
        munmap((void *)(uintptr_t)bs_p1, out_hdrs[1]->nFilledLen);
    }

    struct dijun_vpu_bs_scan_info sc;
    dijun_vpu_scan_bitstream(DIJUN_VPU_CODEC_HEVC, comb_au, comb_len, &sc);
    assert(sc.bit_depth == 10u); /* Auto-switched to HEVC Main10! */
    assert(sc.vui_present == 1u && sc.color_primaries == 9u && sc.transfer_char == 18u && sc.matrix_coeffs == 9u);
    assert(sc.hdr_type == 2u && sc.cuva_len >= 6u);
    if (out_main10_au && out_main10_len) {
        *out_main10_len = comb_len;
        memcpy(out_main10_au, comb_au, comb_len);
    }

    /* VPU-BUG-07: Send empty EOS buffer (nFilledLen == 0, OMX_BUFFERFLAG_EOS) -> MUST call drain_eos! */
    in_hdrs[1]->nOffset = 0u;
    in_hdrs[1]->nFilledLen = 0u;
    in_hdrs[1]->nTimeStamp = 16666;
    in_hdrs[1]->nFlags = OMX_BUFFERFLAG_EOS;
    assert(comp->EmptyThisBuffer(hComp, in_hdrs[1]) == OMX_ErrorNone);

    pthread_mutex_lock(&ctx.mu);
    while (!ctx.eos_seen) pthread_cond_wait(&ctx.cv, &ctx.mu);
    pthread_mutex_unlock(&ctx.mu);
    assert(ctx.fbd_count >= 2u);

    assert(comp->SendCommand(hComp, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
    w49b_wait_state(&ctx, OMX_StateIdle);
    assert(comp->SendCommand(hComp, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
    for (uint32_t i = 0u; i < in_cnt; i++) assert(comp->FreeBuffer(hComp, 0u, in_hdrs[i]) == OMX_ErrorNone);
    for (uint32_t i = 0u; i < out_cnt; i++) assert(comp->FreeBuffer(hComp, 1u, out_hdrs[i]) == OMX_ErrorNone);
    w49b_wait_state(&ctx, OMX_StateLoaded);
    assert(fn_free(hComp) == OMX_ErrorNone);
    pthread_cond_destroy(&ctx.cv);
    pthread_mutex_destroy(&ctx.mu);
    assert(fn_deinit() == OMX_ErrorNone);
    dlclose(dl);
    unsetenv("DIJUN_VPU_SOCKET");
}

/* 3. Test VPU-BUG-01..05, 08..10 Full-Scenario Decode Closure */
static void test_w49b_dec_all_bugs_closure(const char *sock_path,
                                           const char *omx_so,
                                           const uint8_t *main10_au,
                                           size_t main10_len)
{
    /* 3a. VPU-BUG-01: VP9 Superframe (ARF invisible + Visible) data_left > 0 loop */
    {
        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, sock_path) == 0);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9;
        cr.width = 256u;
        cr.height = 192u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        const uint32_t yuv_sz = 256u * 192u * 3u / 2u;
        int in_fd = -1, out_fd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 65536u, &in_fd) == 0);
        assert(dijun_vpu_client_alloc_dmabuf(&cli, yuv_sz + 4096u, &out_fd) == 0);

        uint8_t *im = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);
        memset(im, 0, 128u);
        /* Frame 1: normal header + frame to initialize hdrs_reported & info_set */
        im[0] = 0x82u; im[1] = 0x49u; im[2] = 0x83u; im[3] = 0x42u;
        im[4] = 'D'; im[5] = 'J'; im[6] = 'V'; im[7] = '2';
        im[8] = 0x01u; im[9] = 0x00u; im[10] = 0x00u; im[11] = 0xC0u;
        memcpy(im + 32u, im, 32u);
        munmap(im, 65536u);

        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = cresp.session_id;
        preq.in_bytes_used = 32u;
        preq.out_capacity = yuv_sz;
        preq.width = 256u; preq.height = 192u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, out_fd, &presp, NULL, 0u) == 0);
        assert(presp.out_bytes_written == yuv_sz);

        /* Frame 2: 64B Superframe (32B ARF invisible + 32B Visible) -> MUST decode both in 1 RPC! */
        __atomic_store_n(&g_superframe_decode_calls, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_sim_superframe_arf, 1, __ATOMIC_RELEASE);
        preq.in_bytes_used = 64u;
        preq.timestamp_us = 16666;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, out_fd, &presp, NULL, 0u) == 0);
        __atomic_store_n(&g_sim_superframe_arf, 0, __ATOMIC_RELEASE);
        assert(__atomic_load_n(&g_superframe_decode_calls, __ATOMIC_ACQUIRE) >= 2u);
        assert(presp.out_bytes_written == yuv_sz);

        /* VPU-BUG-09: Drain 30 (>24 old cap!) buffered pictures on EOS */
        __atomic_store_n(&g_sim_eos_burst_cnt, 30, __ATOMIC_RELEASE);
        uint32_t drained = 0u;
        for (uint32_t d = 0u; d < 40u; d++) {
            struct dijun_vpu_process_req_v2 dreq;
            memset(&dreq, 0, sizeof(dreq));
            dreq.session_id = cresp.session_id;
            dreq.out_capacity = yuv_sz;
            dreq.flags = DIJUN_VPU_FLAG_EOS;
            struct dijun_vpu_process_resp_v2 dresp;
            assert(dijun_vpu_client_drain_eos_v2(&cli, &dreq, out_fd, &dresp, NULL, 0u) == 0);
            if (dresp.out_bytes_written > 0u) drained++;
            if ((dresp.out_flags & DIJUN_VPU_FLAG_EOS) != 0u) break;
        }
        __atomic_store_n(&g_sim_eos_burst_cnt, 0, __ATOMIC_RELEASE);
        assert(drained == 30u);

        close(in_fd);
        close(out_fd);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
        dijun_vpu_client_close(&cli);
    }

    /* 3b. VPU-BUG-05: 10-bit HEVC Main10 + HDR Vivid SEI -> P010 + tail DMTA v4 writeback */
    {
        assert(main10_au != NULL && main10_len > 32u);
        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, sock_path) == 0);

        /* Initially configure session as 8-bit NV12 to prove auto-promotion to 10-bit P010! */
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 320u;
        cr.height = 192u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0);

        const uint32_t p010_sz = 640u * 192u * 3u / 2u;
        const size_t out_tot = ((size_t)(p010_sz + 4095u) & ~4095u) + 4096u;
        int in_fd = -1, out_fd = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 65536u, &in_fd) == 0);
        assert(dijun_vpu_client_alloc_dmabuf(&cli, (uint32_t)out_tot, &out_fd) == 0);
        assert(ftruncate(out_fd, (off_t)out_tot) == 0);

        uint8_t *im = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);
        memcpy(im, main10_au, main10_len);
        munmap(im, 65536u);

        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = cresp.session_id;
        preq.in_bytes_used = (uint32_t)main10_len;
        preq.out_capacity = p010_sz;
        preq.width = 320u;
        preq.height = 192u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_client_process_frame_v2(&cli, &preq, in_fd, out_fd, &presp, NULL, 0u) == 0);
        assert(presp.out_color_format == DIJUN_VPU_FMT_P010);
        assert((presp.out_flags & DIJUN_VPU_FLAG_HDR_HLG) != 0u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_HDR_VIVID) != 0u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u); /* Bit-depth 8->10 triggers reconfig! */
        verify_dmta_v4_hdr_vivid(out_fd, out_tot);

        close(in_fd);
        close(out_fd);
        assert(dijun_vpu_client_destroy_session(&cli, cresp.session_id) == 0);
        dijun_vpu_client_close(&cli);
    }

    /* 3c. VPU-BUG-02/03/04/08/10: OMX Port 1 nBufferCountMin==12, 16-buf <=4K,
     * 1080p (1920x1080, align64=1088) HEVC zero-copy ext_pool, & crop_x/crop_y */
    {
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        typedef OMX_U32 (*fn_init_t)(void);
        typedef OMX_U32 (*fn_deinit_t)(void);
        typedef OMX_U32 (*fn_get_t)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *);
        typedef OMX_U32 (*fn_free_t)(OMX_HANDLETYPE);
        fn_init_t fn_init = (fn_init_t)dlsym(dl, "OMX_Init");
        fn_deinit_t fn_deinit = (fn_deinit_t)dlsym(dl, "OMX_Deinit");
        fn_get_t fn_get = (fn_get_t)dlsym(dl, "OMX_GetHandle");
        fn_free_t fn_free = (fn_free_t)dlsym(dl, "OMX_FreeHandle");
        assert(fn_init() == OMX_ErrorNone);

        struct w49b_omx_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        pthread_mutex_init(&ctx.mu, NULL);
        pthread_cond_init(&ctx.cv, NULL);
        ctx.cur_state = OMX_StateLoaded;
        OMX_CALLBACKTYPE cbs = { w49b_on_event, w49b_on_ebd, w49b_on_fbd };
        OMX_HANDLETYPE hComp = NULL;
        assert(fn_get(&hComp, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &ctx, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)hComp;

        OMX_PARAM_PORTDEFINITIONTYPE pd0, pd1;
        memset(&pd0, 0, sizeof(pd0));
        pd0.nSize = sizeof(pd0); pd0.nVersion = 0x01010002u; pd0.nPortIndex = 0u;
        assert(comp->GetParameter(hComp, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
        pd0.video.nFrameWidth = 1920u;
        pd0.video.nFrameHeight = 1080u;
        assert(comp->SetParameter(hComp, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);

        memset(&pd1, 0, sizeof(pd1));
        pd1.nSize = sizeof(pd1); pd1.nVersion = 0x01010002u; pd1.nPortIndex = 1u;
        assert(comp->GetParameter(hComp, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
        /* VPU-BUG-10: Port 1 nBufferCountMin == 12, nBufferCountActual == 16 for <=4K */
        assert(pd1.nBufferCountMin == 12u);
        assert(pd1.nBufferCountActual == 16u);
        pd1.video.nFrameWidth = 1920u;
        pd1.video.nFrameHeight = 1080u;
        pd1.video.nStride = 1920;
        pd1.video.nSliceHeight = 1088u; /* align(1080, 64) == 1088 */
        pd1.nBufferCountActual = 12u;
        const uint32_t sz_1088 = 1920u * 1088u * 3u / 2u;
        pd1.nBufferSize = sz_1088;
        assert(comp->SetParameter(hComp, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
        assert(comp->GetParameter(hComp, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
        assert(pd1.nBufferCountMin == 12u);

        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = {0};
        int32_t in_fd = -1, out_fds[12];
        assert(comp->AllocateBuffer(hComp, &in_h, 0u, &in_fd, 131072u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(comp->AllocateBuffer(hComp, &out_h[i], 1u, &out_fds[i], sz_1088) == OMX_ErrorNone);
        }
        assert(comp->SendCommand(hComp, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        w49b_wait_state(&ctx, OMX_StateIdle);
        assert(comp->SendCommand(hComp, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        w49b_wait_state(&ctx, OMX_StateExecuting);

        __atomic_store_n(&g_mock_hdrs_coded_h_pad64, 1, __ATOMIC_RELEASE);
        g_sim_crop_x = 16u; g_sim_crop_y = 8u; g_sim_crop_w = 1888u; g_sim_crop_h = 1064u;
        __atomic_store_n(&g_sim_custom_crop, 1, __ATOMIC_RELEASE);

        uint8_t au_1080[256];
        size_t n_au = build_djv2_hevc_au(au_1080, 1920u, 1080u, 0, 0u, 0u, NULL, 0u);
        uint8_t *im = (uint8_t *)mmap(NULL, 131072u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);
        memcpy(im, au_1080, n_au);
        munmap(im, 131072u);

        for (int i = 0; i < 12; i++) {
            out_h[i]->nOffset = 0u;
            out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(hComp, out_h[i]) == OMX_ErrorNone);
        }
        in_h->nOffset = 0u;
        in_h->nFilledLen = (OMX_U32)n_au;
        in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(hComp, in_h) == OMX_ErrorNone);

        pthread_mutex_lock(&ctx.mu);
        while (ctx.fbd_count < 1u) pthread_cond_wait(&ctx.cv, &ctx.mu);
        pthread_mutex_unlock(&ctx.mu);

        __atomic_store_n(&g_sim_custom_crop, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_mock_hdrs_coded_h_pad64, 0, __ATOMIC_RELEASE);

        /* VPU-BUG-02/03: 1920x1080 HEVC MUST run in zero-copy EXT_POOL_MODE + ZEROCOPY_IOVA! */
        OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
        assert(comp->GetParameter(hComp, OMX_IndexExtDijunLastFrameFlags, &fflg) == OMX_ErrorNone);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);

        /* VPU-BUG-08: Non-zero crop_x/crop_y preserved accurately! */
        struct {
            OMX_U32 nSize;
            OMX_U32 nVersion;
            OMX_U32 nPortIndex;
            OMX_S32 nLeft;
            OMX_S32 nTop;
            OMX_U32 nWidth;
            OMX_U32 nHeight;
        } crop_rect;
        memset(&crop_rect, 0, sizeof(crop_rect));
        crop_rect.nSize = sizeof(crop_rect);
        crop_rect.nVersion = 0x01010002u;
        crop_rect.nPortIndex = 1u;
        assert(comp->GetConfig(hComp, OMX_IndexConfigCommonOutputCrop, &crop_rect) == OMX_ErrorNone);
        assert(crop_rect.nLeft == 16 && crop_rect.nTop == 8 &&
               crop_rect.nWidth == 1888u && crop_rect.nHeight == 1064u);

        assert(comp->SendCommand(hComp, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        w49b_wait_state(&ctx, OMX_StateIdle);
        assert(comp->SendCommand(hComp, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        assert(comp->FreeBuffer(hComp, 0u, in_h) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(hComp, 1u, out_h[i]) == OMX_ErrorNone);
        w49b_wait_state(&ctx, OMX_StateLoaded);
        assert(fn_free(hComp) == OMX_ErrorNone);
        pthread_cond_destroy(&ctx.cv);
        pthread_mutex_destroy(&ctx.mu);
        assert(fn_deinit() == OMX_ErrorNone);
        dlclose(dl);
        unsetenv("DIJUN_VPU_SOCKET");
    }
}

static uint64_t w49f_mono_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

/* 4. W49F-T2 Full Closure:
 *    - BUG-CAM-04: OMX.hisi.video.decoder.vp9 + ProfileLevelQuery (Main10/Main10HDR10) +
 *                  SetParameter(Main10) auto-upgrading Port 0 to P010 (24.9MB @ 4K60) + in_type==16u!
 *    - BUG-GFX-04: Async p->mu vs p->cli_mu split: EmptyThisBuffer/FillThisBuffer complete in <15ms
 *                  while worker RPC blocks 30ms inside Mock Silicon!
 *    - BUG-GFX-06 & BUG-GFX-09: Accurate SYNCFRAME (1 on IDR, 0 on P-frame) + DMTA_KEY_DYN_HDR_RPU(6)!
 *    - BUG-GFX-07: Portrait UseBuffer 720x1280(768), 540x960(640), 480x852(512, coded_h=896) zero-copy! */
static void test_w49f_t2_async_lock_split_main10_portrait_zc_and_syncframe(const char *sock_path,
                                                                           const char *omx_so)
{
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    typedef OMX_U32 (*fn_init_t)(void);
    typedef OMX_U32 (*fn_deinit_t)(void);
    typedef OMX_U32 (*fn_get_t)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *);
    typedef OMX_U32 (*fn_free_t)(OMX_HANDLETYPE);
    fn_init_t fn_init = (fn_init_t)dlsym(dl, "OMX_Init");
    fn_deinit_t fn_deinit = (fn_deinit_t)dlsym(dl, "OMX_Deinit");
    fn_get_t fn_get = (fn_get_t)dlsym(dl, "OMX_GetHandle");
    fn_free_t fn_free = (fn_free_t)dlsym(dl, "OMX_FreeHandle");
    assert(fn_init && fn_deinit && fn_get && fn_free);
    assert(fn_init() == OMX_ErrorNone);

    /* 4a. Verify OMX.hisi.video.decoder.vp9 is registered and instantiable */
    {
        struct w49b_omx_ctx vctx;
        memset(&vctx, 0, sizeof(vctx));
        pthread_mutex_init(&vctx.mu, NULL);
        pthread_cond_init(&vctx.cv, NULL);
        OMX_CALLBACKTYPE vcbs = { w49b_on_event, w49b_on_ebd, w49b_on_fbd };
        OMX_HANDLETYPE hv = NULL;
        assert(fn_get(&hv, (OMX_STRING)"OMX.hisi.video.decoder.vp9", &vctx, &vcbs) == OMX_ErrorNone);
        assert(fn_free(hv) == OMX_ErrorNone);
        pthread_cond_destroy(&vctx.cv);
        pthread_mutex_destroy(&vctx.mu);
    }

    /* 4b. BUG-CAM-04 + BUG-GFX-04: Main10 ProfileLevelQuery + auto-P010 Port 0 + non-blocking ETB/FTB */
    {
        struct w49b_omx_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        pthread_mutex_init(&ctx.mu, NULL);
        pthread_cond_init(&ctx.cv, NULL);
        ctx.cur_state = OMX_StateLoaded;
        OMX_CALLBACKTYPE cbs = { w49b_on_event, w49b_on_ebd, w49b_on_fbd };
        OMX_HANDLETYPE hEnc = NULL;
        assert(fn_get(&hEnc, (OMX_STRING)"OMX.hisi.video.encoder.hevc", &ctx, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *enc = (OMX_COMPONENTTYPE *)hEnc;

        OMX_VIDEO_PARAM_PROFILELEVELTYPE pl;
        int saw_main10 = 0, saw_hdr10 = 0;
        for (OMX_U32 idx = 0u; idx < 8u; idx++) {
            memset(&pl, 0, sizeof(pl));
            pl.nSize = sizeof(pl);
            pl.nVersion = 0x01010002u;
            pl.nPortIndex = 1u;
            pl.nProfileIndex = idx;
            OMX_U32 prc = enc->GetParameter(hEnc, OMX_IndexParamVideoProfileLevelQuery, &pl);
            if (prc == OMX_ErrorNoMore) {
                assert(idx == 4u);
                break;
            }
            assert(prc == OMX_ErrorNone);
            if (pl.eProfile == 0x2u) saw_main10 = 1;
            if (pl.eProfile == 0x1000u) saw_hdr10 = 1;
        }
        assert(saw_main10 == 1 && saw_hdr10 == 1);

        /* Configure 4K60 WITHOUT setting Port 0 P010 first, then set HEVC Main10 profile -> MUST auto-sync P010! */
        OMX_PARAM_PORTDEFINITIONTYPE pd0;
        memset(&pd0, 0, sizeof(pd0));
        pd0.nSize = sizeof(pd0); pd0.nVersion = 0x01010002u; pd0.nPortIndex = 0u;
        assert(enc->GetParameter(hEnc, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
        pd0.video.nFrameWidth = 3840u;
        pd0.video.nFrameHeight = 2160u;
        pd0.video.xFramerate = (60u << 16);
        assert(enc->SetParameter(hEnc, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);

        OMX_EXT_CODEC_PARAM_HEVC hv_cfg;
        memset(&hv_cfg, 0, sizeof(hv_cfg));
        hv_cfg.nSize = sizeof(hv_cfg);
        hv_cfg.nVersion = 0x01010002u;
        hv_cfg.nPortIndex = 1u;
        hv_cfg.profile = 2u; /* HEVC Main10 */
        hv_cfg.level = 0x4000000u;
        hv_cfg.keyFrameInterval = 60u;
        assert(enc->SetParameter(hEnc, OMX_IndexParamVideoHevc, &hv_cfg) == OMX_ErrorNone);

        assert(enc->GetParameter(hEnc, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
        assert(pd0.video.eColorFormat == (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010);
        assert(pd0.video.nStride == 7680);
        assert(pd0.nBufferSize >= 3840u * 2160u * 3u); /* >= 24,883,200 B! */

        /* Switch to 320x192 P010 to benchmark non-blocking ETB/FTB while RPC sleeps 30ms */
        pd0.video.nFrameWidth = 320u;
        pd0.video.nFrameHeight = 192u;
        assert(enc->SetParameter(hEnc, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
        assert(enc->GetParameter(hEnc, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
        OMX_PARAM_PORTDEFINITIONTYPE pd1;
        memset(&pd1, 0, sizeof(pd1));
        pd1.nSize = sizeof(pd1); pd1.nVersion = 0x01010002u; pd1.nPortIndex = 1u;
        assert(enc->GetParameter(hEnc, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);

        OMX_BUFFERHEADERTYPE *in_h[4] = {0}, *out_h[4] = {0};
        int32_t in_fds[4] = {-1,-1,-1,-1}, out_fds[4] = {-1,-1,-1,-1};
        assert(enc->SendCommand(hEnc, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        for (int i = 0; i < 4; i++) {
            assert(enc->AllocateBuffer(hEnc, &in_h[i], 0u, &in_fds[i], pd0.nBufferSize) == OMX_ErrorNone);
            assert(enc->AllocateBuffer(hEnc, &out_h[i], 1u, &out_fds[i], pd1.nBufferSize) == OMX_ErrorNone);
        }
        w49b_wait_state(&ctx, OMX_StateIdle);
        assert(enc->SendCommand(hEnc, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        w49b_wait_state(&ctx, OMX_StateExecuting);

        __atomic_store_n(&g_sim_hw_delay_us, 30000u, __ATOMIC_RELEASE);
        assert(enc->FillThisBuffer(hEnc, out_h[0]) == OMX_ErrorNone);
        in_h[0]->nOffset = 0u;
        in_h[0]->nFilledLen = 640u * 192u * 3u / 2u;
        in_h[0]->nTimeStamp = 0;
        in_h[0]->nFlags = 0u;
        assert(enc->EmptyThisBuffer(hEnc, in_h[0]) == OMX_ErrorNone);

        /* Give worker 5ms to enter 30ms Mock Silicon vcenc_strm_encode RPC, then time ETB + FTB! */
        struct timespec slp5 = { .tv_sec = 0, .tv_nsec = 5000000L };
        nanosleep(&slp5, NULL);
        uint64_t t0 = w49f_mono_us();
        assert(enc->FillThisBuffer(hEnc, out_h[1]) == OMX_ErrorNone);
        assert(enc->FillThisBuffer(hEnc, out_h[2]) == OMX_ErrorNone);
        in_h[1]->nOffset = 0u;
        in_h[1]->nFilledLen = 640u * 192u * 3u / 2u;
        in_h[1]->nTimeStamp = 16666;
        in_h[1]->nFlags = OMX_BUFFERFLAG_EOS;
        assert(enc->EmptyThisBuffer(hEnc, in_h[1]) == OMX_ErrorNone);
        uint64_t dt_us = w49f_mono_us() - t0;
        /* With old serialized p->mu, this blocked >= 25,000 us; with p->cli_mu split it takes < 15,000 us! */
        assert(dt_us < 15000ULL);

        pthread_mutex_lock(&ctx.mu);
        while (ctx.fbd_count < 2u) pthread_cond_wait(&ctx.cv, &ctx.mu);
        pthread_mutex_unlock(&ctx.mu);
        if ((out_h[0]->nFlags & OMX_BUFFERFLAG_CODECCONFIG) != 0u &&
            (out_h[0]->nFlags & OMX_BUFFERFLAG_SYNCFRAME) == 0u) {
            pthread_mutex_lock(&ctx.mu);
            while (ctx.fbd_count < 3u) pthread_cond_wait(&ctx.cv, &ctx.mu);
            pthread_mutex_unlock(&ctx.mu);
            __atomic_store_n(&g_sim_hw_delay_us, 0u, __ATOMIC_RELEASE);
            assert(__atomic_load_n(&g_spy_in_type, __ATOMIC_ACQUIRE) == DIJUN_VCENC_YUV420_PLANAR_10BIT_P010);
            assert((out_h[1]->nFlags & OMX_BUFFERFLAG_SYNCFRAME) != 0u);
            assert((out_h[2]->nFlags & OMX_BUFFERFLAG_SYNCFRAME) == 0u);
        } else {
            __atomic_store_n(&g_sim_hw_delay_us, 0u, __ATOMIC_RELEASE);
            assert(__atomic_load_n(&g_spy_in_type, __ATOMIC_ACQUIRE) == DIJUN_VCENC_YUV420_PLANAR_10BIT_P010);
            assert((out_h[0]->nFlags & OMX_BUFFERFLAG_SYNCFRAME) != 0u);
            assert((out_h[1]->nFlags & OMX_BUFFERFLAG_SYNCFRAME) == 0u);
        }

        assert(enc->SendCommand(hEnc, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        w49b_wait_state(&ctx, OMX_StateIdle);
        assert(enc->SendCommand(hEnc, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        for (int i = 0; i < 4; i++) {
            assert(enc->FreeBuffer(hEnc, 0u, in_h[i]) == OMX_ErrorNone);
            assert(enc->FreeBuffer(hEnc, 1u, out_h[i]) == OMX_ErrorNone);
        }
        w49b_wait_state(&ctx, OMX_StateLoaded);
        assert(fn_free(hEnc) == OMX_ErrorNone);
        pthread_cond_destroy(&ctx.cv);
        pthread_mutex_destroy(&ctx.mu);
    }

    /* 4c. BUG-GFX-07 + BUG-GFX-06 + BUG-GFX-09:
     *     Portrait UseBuffer zero-copy on 720x1280(768), 540x960(640), 480x852(512, coded_h=896),
     *     plus IDR vs P-frame SYNCFRAME accuracy & DMTA_KEY_DYN_HDR_RPU(6) writeback! */
    static const struct { uint32_t w, h, sb, c64_h; } k_portraits[3] = {
        { 720u, 1280u, 768u, 1280u },
        { 540u,  960u, 640u,  960u },
        { 480u,  852u, 512u,  896u },
    };
    for (int pi = 0; pi < 3; pi++) {
        uint32_t pw = k_portraits[pi].w;
        uint32_t ph = k_portraits[pi].h;
        uint32_t psb = k_portraits[pi].sb;
        uint32_t pch = k_portraits[pi].c64_h;
        uint32_t pay_sz = (psb * pch * 3u / 2u + 4095u) & ~4095u;
        uint32_t tot_sz = pay_sz + 4096u;

        struct w49b_omx_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        pthread_mutex_init(&ctx.mu, NULL);
        pthread_cond_init(&ctx.cv, NULL);
        ctx.cur_state = OMX_StateLoaded;
        OMX_CALLBACKTYPE cbs = { w49b_on_event, w49b_on_ebd, w49b_on_fbd };
        OMX_HANDLETYPE hDec = NULL;
        assert(fn_get(&hDec, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &ctx, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *dec = (OMX_COMPONENTTYPE *)hDec;

        OMX_EXT_USE_BUFFER_TYPE ubt = { sizeof(ubt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(dec->SetParameter(hDec, OMX_IndexExtUseBufferType, &ubt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd0, pd1;
        memset(&pd0, 0, sizeof(pd0));
        pd0.nSize = sizeof(pd0); pd0.nVersion = 0x01010002u; pd0.nPortIndex = 0u;
        assert(dec->GetParameter(hDec, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);
        pd0.video.nFrameWidth = pw; pd0.video.nFrameHeight = ph;
        assert(dec->SetParameter(hDec, OMX_IndexParamPortDefinition, &pd0) == OMX_ErrorNone);

        memset(&pd1, 0, sizeof(pd1));
        pd1.nSize = sizeof(pd1); pd1.nVersion = 0x01010002u; pd1.nPortIndex = 1u;
        assert(dec->GetParameter(hDec, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);
        pd1.video.nFrameWidth = pw; pd1.video.nFrameHeight = ph;
        pd1.nBufferCountActual = 12u;
        assert(dec->SetParameter(hDec, OMX_IndexParamPortDefinition, &pd1) == OMX_ErrorNone);

        OMX_BUFFERHEADERTYPE *in_h[2] = {0}, *out_h[12] = {0};
        int32_t in_fds[2] = {-1, -1}, out_fds[12];
        ohos_buffer_handle_full bhs[12];
        memset(bhs, 0, sizeof(bhs));

        struct dijun_vpu_client acli;
        assert(dijun_vpu_client_connect(&acli, sock_path) == 0);
        for (int i = 0; i < 12; i++) {
            assert(dijun_vpu_client_alloc_dmabuf(&acli, tot_sz, &out_fds[i]) == 0);
            uint8_t *mp = (uint8_t *)mmap(NULL, 4096u, PROT_READ | PROT_WRITE, MAP_SHARED,
                                          out_fds[i], (off_t)(tot_sz - 4096u));
            assert(mp != MAP_FAILED);
            memset(mp, 0, 4096u);
            uint32_t magic = 0x444D5441u, ver = 4u, r0 = 1u;
            memcpy(mp + 0u, &magic, 4u);
            memcpy(mp + 4u, &ver, 4u);
            memcpy(mp + 24u, &r0, 4u);
            munmap(mp, 4096u);

            bhs[i].fd = out_fds[i];
            bhs[i].width = (int32_t)pw;
            bhs[i].stride = (int32_t)psb;
            bhs[i].height = (int32_t)ph;
            bhs[i].size = (int32_t)pay_sz; /* Matches display_buffer_vdi pure pixel bh.size! */
            bhs[i].format = OHOS_PIXEL_FMT_YCBCR_420_SP;
            bhs[i].usage = 0x8408ULL;
        }
        dijun_vpu_client_close(&acli);

        assert(dec->SendCommand(hDec, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        for (int i = 0; i < 2; i++) {
            assert(dec->AllocateBuffer(hDec, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        }
        for (int i = 0; i < 12; i++) {
            assert(dec->UseBuffer(hDec, &out_h[i], 1u, NULL, sizeof(bhs[i]), (OMX_U8 *)&bhs[i]) == OMX_ErrorNone);
            assert(out_h[i]->nAllocLen == pay_sz);
        }
        w49b_wait_state(&ctx, OMX_StateIdle);
        assert(dec->SendCommand(hDec, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        w49b_wait_state(&ctx, OMX_StateExecuting);

        __atomic_store_n(&g_mock_hdrs_coded_h_pad64, 1, __ATOMIC_RELEASE);

        /* Frame 0: IDR + SpatialDap Vision Profile 8.1 single-layer NAL_UNSPEC62 RPU (vdr_prof=2) */
        static const uint8_t dyn_hdr_rpu_nal[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x7Cu, 0x01u, 0x19u, 0x08u, 0x09u, 0x12u, 0x80u
        };
        uint8_t au0[256], au1[256];
        size_t n0 = build_djv2_hevc_au(au0, pw, ph, 0, 0u, 0u, dyn_hdr_rpu_nal, sizeof(dyn_hdr_rpu_nal));
        /* Frame 1: P-frame (TRAIL_R = NAL 1 -> byte 0x02) */
        size_t n1 = 0u;
        {
            static const uint8_t p_nal[] = { 0x00u, 0x00u, 0x00u, 0x01u, 0x02u, 0x01u, 0xD0u, 0x00u,
                                             'D', 'J', 'V', '2', 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u };
            memcpy(au1, p_nal, sizeof(p_nal));
            au1[12] = (uint8_t)(pw >> 8); au1[13] = (uint8_t)(pw & 0xFFu);
            au1[14] = (uint8_t)(ph >> 8); au1[15] = (uint8_t)(ph & 0xFFu);
            n1 = sizeof(p_nal);
        }
        memcpy(in_h[0]->pBuffer, au0, n0);
        memcpy(in_h[1]->pBuffer, au1, n1);

        for (int i = 0; i < 12; i++) {
            out_h[i]->nFilledLen = 0u;
            assert(dec->FillThisBuffer(hDec, out_h[i]) == OMX_ErrorNone);
        }

        /* Submit IDR first and inspect SYNCFRAME + ZEROCOPY_IOVA + DMTA_KEY_DYN_HDR_RPU(6) */
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)n0; in_h[0]->nTimeStamp = 0;
        in_h[0]->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        assert(dec->EmptyThisBuffer(hDec, in_h[0]) == OMX_ErrorNone);
        pthread_mutex_lock(&ctx.mu);
        while (ctx.fbd_count < 1u) pthread_cond_wait(&ctx.cv, &ctx.mu);
        uint32_t idr_out_flags = ctx.last_fbd_flags;
        pthread_mutex_unlock(&ctx.mu);
        assert((idr_out_flags & OMX_BUFFERFLAG_SYNCFRAME) != 0u);

        OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
        assert(dec->GetParameter(hDec, OMX_IndexExtDijunLastFrameFlags, &fflg) == OMX_ErrorNone);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_STRIDE_REPACKED) == 0u);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_RPU_ATTACHED) != 0u);

        /* Verify DMTA_KEY_DYN_HDR_RPU (key=6) was written into the emitted SurfaceBuffer's tail page */
        int saw_dyn_hdr_key6 = 0;
        for (int i = 0; i < 12; i++) {
            const uint8_t *mp = (const uint8_t *)mmap(NULL, 4096u, PROT_READ, MAP_SHARED,
                                                      out_fds[i], (off_t)(tot_sz - 4096u));
            assert(mp != MAP_FAILED);
            uint32_t cnt = 0u;
            memcpy(&cnt, mp + 16u, 4u);
            struct dmta_ent { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; };
            const struct dmta_ent *ents = (const struct dmta_ent *)(const void *)(mp + 32u);
            for (uint32_t e = 0u; e < cnt && e < 32u; e++) {
                if (ents[e].key == 6u && ents[e].flags == 1u && ents[e].len == sizeof(dyn_hdr_rpu_nal)) {
                    saw_dyn_hdr_key6 = 1;
                }
            }
            munmap((void *)(uintptr_t)mp, 4096u);
        }
        assert(saw_dyn_hdr_key6 == 1);

        /* Submit P-frame -> MUST NOT have OMX_BUFFERFLAG_SYNCFRAME! */
        in_h[1]->nOffset = 0u; in_h[1]->nFilledLen = (OMX_U32)n1; in_h[1]->nTimeStamp = 33333;
        in_h[1]->nFlags = OMX_BUFFERFLAG_EOS;
        assert(dec->EmptyThisBuffer(hDec, in_h[1]) == OMX_ErrorNone);
        pthread_mutex_lock(&ctx.mu);
        while (ctx.fbd_count < 2u) pthread_cond_wait(&ctx.cv, &ctx.mu);
        uint32_t p_out_flags = ctx.last_fbd_flags;
        pthread_mutex_unlock(&ctx.mu);
        assert((p_out_flags & OMX_BUFFERFLAG_SYNCFRAME) == 0u);

        __atomic_store_n(&g_mock_hdrs_coded_h_pad64, 0, __ATOMIC_RELEASE);

        assert(dec->SendCommand(hDec, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        w49b_wait_state(&ctx, OMX_StateIdle);
        assert(dec->SendCommand(hDec, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        for (int i = 0; i < 2; i++) assert(dec->FreeBuffer(hDec, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(dec->FreeBuffer(hDec, 1u, out_h[i]) == OMX_ErrorNone);
            close(out_fds[i]);
        }
        w49b_wait_state(&ctx, OMX_StateLoaded);
        assert(fn_free(hDec) == OMX_ErrorNone);
        pthread_cond_destroy(&ctx.cv);
        pthread_mutex_destroy(&ctx.mu);
    }

    assert(fn_deinit() == OMX_ErrorNone);
    dlclose(dl);
    unsetenv("DIJUN_VPU_SOCKET");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <path_to_libOMX_Core_host.so>\n", argv[0]);
        return 2;
    }
    const char *omx_so = argv[1];
    mock_reset_counters();
    int base_fds = count_open_fds();

    char sock_path[128];
    snprintf(sock_path, sizeof(sock_path), "/tmp/w49b_t2_vpu_%d.v1", (int)getpid());
    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);

    /* Install spy & superframe/crop/EOS hooks on Mock Silicon ops */
    g_orig_vcenc_set_preproc = srv.srv.hw.hw_ops.vcenc_set_preproc;
    g_orig_vcenc_strm_encode = srv.srv.hw.hw_ops.vcenc_strm_encode;
    g_orig_vcdec_decode      = srv.srv.hw.hw_ops.vcdec_decode;
    g_orig_vcdec_next_pic    = srv.srv.hw.hw_ops.vcdec_next_picture;
    srv.srv.hw.hw_ops.vcenc_set_preproc  = spy_vcenc_set_preproc;
    srv.srv.hw.hw_ops.vcenc_strm_encode  = spy_vcenc_strm_encode;
    srv.srv.hw.hw_ops.vcdec_decode       = spy_vcdec_decode;
    srv.srv.hw.hw_ops.vcdec_next_picture = spy_vcdec_next_pic;

    uint8_t *hdr_au = (uint8_t *)calloc(1u, 262144u);
    uint8_t *main10_au = (uint8_t *)calloc(1u, 262144u);
    size_t hdr_len = 0u, main10_len = 0u;
    assert(hdr_au && main10_au);

    test_w49b_enc_1080p_uv_dynamic_p010_and_iova_cache(sock_path, hdr_au, &hdr_len);
    printf("PASS [W49B-VPU-ENC] 1080p ZC exact UV offset (origH=1080) + NV12->P010 dynamic switch + VUI/CUVA SEI + 16-slot IOVA cache\n");

    test_w49b_omx_4k60_p010_hdr_vivid_and_empty_eos(sock_path, omx_so, main10_au, &main10_len);
    printf("PASS [W49B-OMX-HDR] 4K60 P010 (35/36/54/7) + DMTA v4 auto-Main10 + Port(8/6) + empty EOS drain_eos\n");

    test_w49b_dec_all_bugs_closure(sock_path, omx_so, main10_au, main10_len);
    printf("PASS [W49B-VPU-DEC] VP9 Superframe loop + 1080p align64 ZC ext_pool + 10-bit P010 DMTA v4 + crop_x/y + 30f EOS drain + min=12\n");

    test_w49f_t2_async_lock_split_main10_portrait_zc_and_syncframe(sock_path, omx_so);
    printf("PASS [W49F-T2-VPU] Async cli_mu split + Main10->P010(in_type=16) + Portrait(720x1280/540x960/480x852) ZC + IDR/P SYNCFRAME + DMTA_KEY_DYN_HDR_RPU(6)\n");

    free(hdr_au);
    free(main10_au);
    stop_live_mock_server(&srv);

    assert(g_venc_bug_violations == 0u);
    assert(g_premature_unmap_errors == 0u);
    assert(g_close_before_unmap_errors == 0u);
    assert(g_affinity_violations == 0u);
    assert(mock_active_iova_count() == 0u);
    assert(mock_open_memmap_count() == 0u);
    assert(count_open_fds() == base_fds);

    printf("ALL_W49B_T2_VPU_HDR_SUITE_PASS (venc_bugs=0, iova=0, fd_delta=0)\n");
    return 0;
}
