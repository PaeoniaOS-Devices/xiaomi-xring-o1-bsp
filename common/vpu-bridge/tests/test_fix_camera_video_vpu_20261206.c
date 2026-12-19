/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_fix_camera_video_vpu_20261206.c - Regression & Adversarial Suite for:
 *   Defect 1A: HEVC & AVC Annex-B encoder Frame 0 CODECCONFIG|SYNCFRAME flag
 *              (OHOS Mpeg4Muxer HevcParser::WriteFrame 0x4de94 + 0x4e01c)
 *              across HW encode, SW fallback, Flush, and Idle->Executing reset.
 *   Defect 1B: Dual concurrent HW encoders (screen recorder AVC + camera HEVC 4K60)
 *              least-loaded worker isolation, EWL/VCEnc lifecycle lock safety,
 *              and transparent encoder reconnect + FORCE_IDR on bridge respawn.
 *   Defect 4A: Real-silicon 4K HEVC SIGSEGV (addr=0x7710, pc-lr=0xa2b0) trap:
 *              32x dret=-19 + pre-header dret=12/-99 in ext_pool_mode=1 & 0,
 *              recovery on valid VPS/SPS/IDR, 64x circuit-breaker -> -EIO,
 *              and multi-thread decode/flush/release stress.
 *   Defect 4B: Post-header ext_buf_miss (dret=-99) with client backpressure
 *              peeks queued PIC_RDY and emits DIJUN_VPU_FLAG_MORE_OUTPUT.
 *
 * Verified under Normal, ASan+UBSan+LSan, and TSan with fd_delta == 0.
 * ============================================================================ */

#define main w44_legacy_suite_main
#include "test_w44_vpu_v2_suite.c"
#undef main

static uint32_t g_fix_trap_0x7710_violations = 0u;
static int32_t  g_fix_prehdr_fault_seq[80];
static uint32_t g_fix_prehdr_fault_len = 0u;
static uint32_t g_fix_prehdr_fault_pos = 0u;
static uint32_t g_fix_posthdr_dret99_once = 0u;
static uint32_t g_fix_posthdr_peek_pic_rdy = 0u;
static uint32_t g_fix_ewl_concurrent_in = 0u;
static uint32_t g_fix_ewl_concurrent_violations = 0u;

struct fix_omx_waiter {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    OMX_U32         cur_state;
    uint32_t        ebd_count;
    uint32_t        fbd_count;
    uint32_t        flush_done_cnt;
    uint32_t        err_count;
    OMX_U32         last_err;
    OMX_U32         fbd_flags[64];
    uint32_t        fbd_lens[64];
    uint8_t         fbd_head[64][32];
};

static OMX_U32 fix_on_event(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                            OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData)
{
    (void)hComp; (void)pEventData;
    struct fix_omx_waiter *w = (struct fix_omx_waiter *)pAppData;
    pthread_mutex_lock(&w->mu);
    if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandStateSet) {
        w->cur_state = nData2;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandFlush) {
        w->flush_done_cnt++;
    } else if (eEvent == OMX_EventError) {
        w->err_count++;
        w->last_err = nData1;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 fix_on_ebd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp; (void)pBuffer;
    struct fix_omx_waiter *w = (struct fix_omx_waiter *)pAppData;
    pthread_mutex_lock(&w->mu);
    w->ebd_count++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 fix_on_fbd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct fix_omx_waiter *w = (struct fix_omx_waiter *)pAppData;
    const OMX_BUFFERHEADERTYPE *hdr = (const OMX_BUFFERHEADERTYPE *)pBuffer;
    pthread_mutex_lock(&w->mu);
    uint32_t idx = w->fbd_count++;
    if (idx < 64u && hdr) {
        w->fbd_flags[idx] = hdr->nFlags;
        w->fbd_lens[idx] = hdr->nFilledLen;
        uint32_t cp = (hdr->nFilledLen < 32u) ? hdr->nFilledLen : 32u;
        if (hdr->pBuffer && cp > 0u) {
            memcpy(w->fbd_head[idx], hdr->pBuffer + hdr->nOffset, cp);
        }
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static void fix_wait_state(struct fix_omx_waiter *w, OMX_U32 st)
{
    pthread_mutex_lock(&w->mu);
    while (w->cur_state != st) pthread_cond_wait(&w->cv, &w->mu);
    pthread_mutex_unlock(&w->mu);
}

static void fix_build_sock_path(char *out, size_t cap, const char *tag)
{
    const char *td = getenv("TMPDIR");
    if (td && td[0] && strlen(td) + strlen(tag) + 24u < cap && strlen(td) + strlen(tag) + 24u < 100u) {
        snprintf(out, cap, "%s/fxv_%s_%d.v1", td, tag, (int)getpid());
    } else {
        snprintf(out, cap, "/tmp/fxv_%s_%d.v1", tag, (int)getpid());
    }
}

/* Exact simulation of OHOS libmedia_plugin_Mpeg4Muxer.z.so HevcParser::WriteFrame
 * (0x4de94: bit 3 CODEC_DATA mandatory on first Annex-B frame; 0x4e01c: writes IDR
 * immediately when bit 1 SYNC_FRAME is also set). */
static int sim_ohos_mpeg4_muxer_accept_frame0(OMX_U32 omx_flags, const uint8_t *buf, uint32_t len, int is_hevc)
{
    if ((omx_flags & OMX_BUFFERFLAG_CODECCONFIG) == 0u) return -1; /* AVCODEC_BUFFER_FLAGS_CODEC_DATA missing! */
    if ((omx_flags & OMX_BUFFERFLAG_SYNCFRAME) == 0u) return -2;
    if (!buf || len < 6u) return -3;
    if (!(buf[0] == 0u && buf[1] == 0u && ((buf[2] == 0u && buf[3] == 1u) || buf[2] == 1u))) return -4;
    size_t hdr_off = (buf[2] == 1u) ? 3u : 4u;
    if (is_hevc) {
        uint8_t nal_type = (uint8_t)((buf[hdr_off] >> 1u) & 0x3Fu);
        /* VPS(32), SPS(33), or PPS(34) */
        if (nal_type != 32u && nal_type != 33u && nal_type != 34u) return -5;
    } else {
        uint8_t nal_type = (uint8_t)(buf[hdr_off] & 0x1Fu);
        /* SPS(7) or PPS(8) */
        if (nal_type != 7u && nal_type != 8u) return -6;
    }
    return 0;
}

static void *trap_ewl_init(const void *param)
{
    if (__atomic_fetch_add(&g_fix_ewl_concurrent_in, 1u, __ATOMIC_ACQ_REL) != 0u) {
        __atomic_fetch_add(&g_fix_ewl_concurrent_violations, 1u, __ATOMIC_RELAXED);
    }
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 2000000L };
    nanosleep(&ts, NULL);
    void *res = mock_ewl_init(param);
    __atomic_fetch_sub(&g_fix_ewl_concurrent_in, 1u, __ATOMIC_ACQ_REL);
    return res;
}

static int32_t trap_ewl_release(const void *inst)
{
    if (__atomic_fetch_add(&g_fix_ewl_concurrent_in, 1u, __ATOMIC_ACQ_REL) != 0u) {
        __atomic_fetch_add(&g_fix_ewl_concurrent_violations, 1u, __ATOMIC_RELAXED);
    }
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 2000000L };
    nanosleep(&ts, NULL);
    int32_t rc = mock_ewl_release(inst);
    __atomic_fetch_sub(&g_fix_ewl_concurrent_in, 1u, __ATOMIC_ACQ_REL);
    return rc;
}

/* Silicon-accurate NULL dpb->storage trap mirroring OS4 libvpudec.so:
 * HevcDecAddBuffer+0x114 (0xae6a4) -> HevcAddParasiticBuf+0x44 (0xb8954: ldr w8, [x8, #0x7710]). */
static int32_t trap_vcdec_add_buffer(void *inst, struct dijun_dwl_linear_mem *buf)
{
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (!di || !di->hdrs_reported || !di->info_set) {
        __atomic_fetch_add(&g_fix_trap_0x7710_violations, 1u, __ATOMIC_ACQ_REL);
        return -999;
    }
    return mock_vcdec_add_buffer(inst, buf);
}

static int32_t trap_vcdec_get_buf_info(void *inst, void *buf_info)
{
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (!di || !di->hdrs_reported) {
        __atomic_fetch_add(&g_fix_trap_0x7710_violations, 1u, __ATOMIC_ACQ_REL);
        return -999;
    }
    return mock_vcdec_get_buf_info(inst, buf_info);
}

static int32_t trap_vcdec_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    uint32_t flen = __atomic_load_n(&g_fix_prehdr_fault_len, __ATOMIC_ACQUIRE);
    if (di && (!di->hdrs_reported || !di->info_set) && flen > 0u) {
        uint32_t pos = __atomic_fetch_add(&g_fix_prehdr_fault_pos, 1u, __ATOMIC_ACQ_REL);
        if (pos < flen) {
            uint8_t *dout = (uint8_t *)out_ptr;
            const uint8_t *din = (const uint8_t *)in_ptr;
            const uint8_t *cur_va = NULL;
            uint64_t cur_ba = 0u;
            uint32_t dlen = 0u;
            memcpy(&cur_va, din + 0x10u, sizeof(void *));
            memcpy(&dlen, din + 0x18u, 4u);
            memcpy(&cur_ba, din + 0x20u, 8u);
            memcpy(dout + 0x00u, &cur_va, sizeof(void *));
            memcpy(dout + 0x08u, &cur_ba, 8u);
            memcpy(dout + 0x10u, &dlen, 4u);
            return g_fix_prehdr_fault_seq[pos];
        }
    }
    if (di && di->hdrs_reported && di->info_set &&
        __atomic_exchange_n(&g_fix_posthdr_dret99_once, 0u, __ATOMIC_ACQ_REL) != 0u) {
        uint8_t *dout = (uint8_t *)out_ptr;
        const uint8_t *din = (const uint8_t *)in_ptr;
        const uint8_t *cur_va = NULL;
        uint64_t cur_ba = 0u;
        uint32_t dlen = 0u;
        memcpy(&cur_va, din + 0x10u, sizeof(void *));
        memcpy(&dlen, din + 0x18u, 4u);
        memcpy(&cur_ba, din + 0x20u, 8u);
        memcpy(dout + 0x00u, &cur_va, sizeof(void *));
        memcpy(dout + 0x08u, &cur_ba, 8u);
        memcpy(dout + 0x10u, &dlen, 4u);
        return DIJUN_VCDEC_NO_DECODING_BUFFER;
    }
    return mock_vcdec_decode(inst, out_ptr, in_ptr);
}

static int32_t trap_vcdec_next_picture(void *inst, void *pic_ptr, uint32_t flush)
{
    int32_t rc = mock_vcdec_next_picture(inst, pic_ptr, flush);
    if (rc != DIJUN_VCDEC_PIC_RDY && pic_ptr) {
        uint32_t rem = __atomic_load_n(&g_fix_posthdr_peek_pic_rdy, __ATOMIC_ACQUIRE);
        if (rem > 0u &&
            __atomic_compare_exchange_n(&g_fix_posthdr_peek_pic_rdy, &rem, rem - 1u, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
            uint32_t slot_i = (rem >= 2u) ? 1u : 2u;
            if (di && di->iq_cnt > slot_i) {
                uint8_t *p = (uint8_t *)pic_ptr;
                memset(p, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
                uint32_t zero = 0u, is_idr = 1u, coding_type = 0u;
                uint32_t pw = di->seq_w ? di->seq_w : 320u;
                uint32_t ph = di->seq_h ? di->seq_h : 192u;
                uint32_t sb = di->pp_ystride ? di->pp_ystride : ((pw + 63u) & ~63u);
                uint32_t pic_id = 770u + slot_i;
                uint64_t y_ba = di->iq[slot_i].desc.bus_address;
                uint64_t uv_ba = y_ba + (uint64_t)sb * (uint64_t)ph;
                void *y_va = di->iq[slot_i].desc.virtual_address;
                void *uv_va = y_va ? ((uint8_t *)y_va + (size_t)sb * (size_t)ph) : NULL;
                memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_W, &pw, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_H, &ph, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_X, &zero, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_W, &pw, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_Y, &zero, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_H, &ph, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_LUMA_VA, &y_va, sizeof(void *));
                memcpy(p + DIJUN_VCDEC_PIC_OFF_LUMA_BA, &y_ba, 8u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_VA, &uv_va, sizeof(void *));
                memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_BA, &uv_ba, 8u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_PIC_ID, &pic_id, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_PIC_CODING_TYPE, &coding_type, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_IS_IDR, &is_idr, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_WIDTH, &pw, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_HEIGHT, &ph, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE, &sb, 4u);
                memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE_CH, &sb, 4u);
                return DIJUN_VCDEC_PIC_RDY;
            }
        }
    }
    return rc;
}

static void start_trapped_server(struct live_srv_handle *h, const char *sock_path, int trap_dec, int trap_ewl)
{
    memset(h, 0, sizeof(*h));
    snprintf(h->sock_path, sizeof(h->sock_path), "%s", sock_path);
    unlink(sock_path);

    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    if (trap_dec) {
        hops.vcdec_decode = trap_vcdec_decode;
        hops.vcdec_add_buffer = trap_vcdec_add_buffer;
        hops.vcdec_get_buf_info = trap_vcdec_get_buf_info;
        hops.vcdec_next_picture = trap_vcdec_next_picture;
    }
    if (trap_ewl) {
        hops.ewl_init = trap_ewl_init;
        hops.ewl_release = trap_ewl_release;
    }
    vpu_server_init_ext(&h->srv, &sops, &hops);

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    assert(lfd >= 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    assert(bind(lfd, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(listen(lfd, 32) == 0);
    h->lfd = lfd;
    assert(pthread_create(&h->accept_tid, NULL, live_accept_main, h) == 0);
}

/* ---- Test 1A: HEVC & AVC Annex-B Frame 0 CODECCONFIG|SYNCFRAME + Flush/Idle reset ---- */
static void test_fix_d1a_hevc_and_avc_annexb_codecconfig_contract(const char *omx_so, const char *sock_path)
{
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);
    unsetenv("DIJUN_VPU_STRICT_HW_ENC");

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit && pDeinit && pGetHandle && pFreeHandle);
    assert(pInit() == OMX_ErrorNone);

    static const struct {
        const char *comp_name;
        int is_hevc;
    } k_cases[2] = {
        { "OMX.hisi.video.encoder.hevc", 1 },
        { "OMX.hisi.video.encoder.avc",  0 },
    };

    const uint32_t W = 320u, H = 192u, YUV_SZ = W * H * 3u / 2u;
    for (size_t ci = 0u; ci < 2u; ci++) {
        struct fix_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        w.cur_state = OMX_StateLoaded;
        OMX_CALLBACKTYPE cbs = { fix_on_event, fix_on_ebd, fix_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)k_cases[ci].comp_name, &w, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 0u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = W; pd.video.nFrameHeight = H;
        pd.video.nStride = (OMX_S32)W; pd.video.nSliceHeight = H;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = W; pd.video.nFrameHeight = H;
        pd.video.nBitrate = 8000000u;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h = NULL;
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        assert(comp->AllocateBuffer(h, &in_h, 0u, NULL, YUV_SZ) == OMX_ErrorNone);
        assert(comp->AllocateBuffer(h, &out_h, 1u, NULL, 131072u) == OMX_ErrorNone);
        fix_wait_state(&w, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        fix_wait_state(&w, OMX_StateExecuting);

        memset(in_h->pBuffer, 0x66, W * H);
        memset(in_h->pBuffer + W * H, 0x80, W * H / 2u);

        /* Pre-frame-0 empty EOS MUST NOT burn sess->frame_index==0 -> first real frame still gets CODECCONFIG! */
        out_h->nOffset = 0u; out_h->nFilledLen = 0u;
        in_h->nOffset = 0u; in_h->nFilledLen = 0u; in_h->nTimeStamp = 0; in_h->nFlags = OMX_BUFFERFLAG_EOS;
        assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && (w.fbd_flags[0] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&w.mu);

        /* Frame 0 (real YUV after empty EOS): MUST carry CODECCONFIG | SYNCFRAME and pass Mpeg4Muxer check! */
        out_h->nOffset = 0u; out_h->nFilledLen = 0u;
        in_h->nOffset = 0u; in_h->nFilledLen = YUV_SZ; in_h->nTimeStamp = 0; in_h->nFlags = 0u;
        assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 2u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        assert(sim_ohos_mpeg4_muxer_accept_frame0(w.fbd_flags[1], w.fbd_head[1], w.fbd_lens[1], k_cases[ci].is_hevc) == 0);
        pthread_mutex_unlock(&w.mu);

        /* Frame 1: P-frame MUST NOT carry CODECCONFIG */
        out_h->nOffset = 0u; out_h->nFilledLen = 0u;
        in_h->nTimeStamp = 16667; in_h->nFlags = 0u;
        assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 3u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        assert((w.fbd_flags[2] & OMX_BUFFERFLAG_CODECCONFIG) == 0u);
        pthread_mutex_unlock(&w.mu);

        /* Frame 2: Mid-stream IntraVOPRefresh -> SYNCFRAME=1, CODECCONFIG=0 (already emitted!) */
        OMX_CONFIG_INTRAREFRESHVOPTYPE vop;
        memset(&vop, 0, sizeof(vop));
        vop.nSize = sizeof(vop); vop.nVersion = 0x01010002u; vop.nPortIndex = 1u; vop.IntraRefreshVOP = 1u;
        assert(comp->SetConfig(h, OMX_IndexConfigVideoIntraVOPRefresh, &vop) == OMX_ErrorNone);
        out_h->nOffset = 0u; out_h->nFilledLen = 0u;
        in_h->nTimeStamp = 33333; in_h->nFlags = 0u;
        assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 4u) pthread_cond_wait(&w.cv, &w.mu);
        assert((w.fbd_flags[3] & OMX_BUFFERFLAG_SYNCFRAME) != 0u);
        assert((w.fbd_flags[3] & OMX_BUFFERFLAG_CODECCONFIG) == 0u);
        pthread_mutex_unlock(&w.mu);

        /* Flush resets enc_codeccfg_emitted -> next Frame 0 MUST re-emit CODECCONFIG | SYNCFRAME! */
        assert(comp->SendCommand(h, OMX_CommandFlush, OMX_ALL, NULL) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.flush_done_cnt < 2u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);

        out_h->nOffset = 0u; out_h->nFilledLen = 0u;
        in_h->nTimeStamp = 50000; in_h->nFlags = 0u;
        assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 5u) pthread_cond_wait(&w.cv, &w.mu);
        assert(sim_ohos_mpeg4_muxer_accept_frame0(w.fbd_flags[4], w.fbd_head[4], w.fbd_lens[4], k_cases[ci].is_hevc) == 0);
        pthread_mutex_unlock(&w.mu);

        /* Executing -> Idle -> Executing also resets enc_codeccfg_emitted! */
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        fix_wait_state(&w, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        fix_wait_state(&w, OMX_StateExecuting);

        out_h->nOffset = 0u; out_h->nFilledLen = 0u;
        in_h->nTimeStamp = 66667; in_h->nFlags = OMX_BUFFERFLAG_EOS;
        assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 6u) pthread_cond_wait(&w.cv, &w.mu);
        assert(sim_ohos_mpeg4_muxer_accept_frame0(w.fbd_flags[5], w.fbd_head[5], w.fbd_lens[5], k_cases[ci].is_hevc) == 0);
        assert((w.fbd_flags[5] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&w.mu);

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        fix_wait_state(&w, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 1u, out_h) == OMX_ErrorNone);
        fix_wait_state(&w, OMX_StateLoaded);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }

    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    unsetenv("DIJUN_VPU_SOCKET");

    /* Also verify SW fallback encoder path (DIJUN_VPU_STRICT_HW_ENC=0, disconnected socket)
     * emits CODECCONFIG | SYNCFRAME on Frame 0 and clears CODECCONFIG on Frame 1! */
    setenv("DIJUN_VPU_SOCKET", "/tmp/nonexistent_fxv_sw_enc_sock.v1", 1);
    setenv("DIJUN_VPU_STRICT_HW_ENC", "0", 1);
    dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    pInit = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    pDeinit = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    pGetHandle = (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    pFreeHandle = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit() == OMX_ErrorNone);
    {
        struct fix_omx_waiter sw;
        memset(&sw, 0, sizeof(sw));
        pthread_mutex_init(&sw.mu, NULL);
        pthread_cond_init(&sw.cv, NULL);
        sw.cur_state = OMX_StateLoaded;
        OMX_CALLBACKTYPE cbs = { fix_on_event, fix_on_ebd, fix_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.encoder.avc", &sw, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 0u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = W; pd.video.nFrameHeight = H;
        pd.video.nStride = (OMX_S32)W; pd.video.nSliceHeight = H;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h = NULL;
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        assert(comp->AllocateBuffer(h, &in_h, 0u, NULL, YUV_SZ) == OMX_ErrorNone);
        assert(comp->AllocateBuffer(h, &out_h, 1u, NULL, 131072u) == OMX_ErrorNone);
        fix_wait_state(&sw, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        fix_wait_state(&sw, OMX_StateExecuting);
        memset(in_h->pBuffer, 0x70, YUV_SZ);

        out_h->nOffset = 0u; out_h->nFilledLen = 0u;
        in_h->nOffset = 0u; in_h->nFilledLen = YUV_SZ; in_h->nTimeStamp = 0; in_h->nFlags = 0u;
        assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
        pthread_mutex_lock(&sw.mu);
        while (sw.fbd_count < 1u) pthread_cond_wait(&sw.cv, &sw.mu);
        assert(sim_ohos_mpeg4_muxer_accept_frame0(sw.fbd_flags[0], sw.fbd_head[0], sw.fbd_lens[0], 0) == 0);
        pthread_mutex_unlock(&sw.mu);

        out_h->nOffset = 0u; out_h->nFilledLen = 0u;
        in_h->nTimeStamp = 33333; in_h->nFlags = OMX_BUFFERFLAG_EOS;
        assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
        pthread_mutex_lock(&sw.mu);
        while (sw.fbd_count < 2u) pthread_cond_wait(&sw.cv, &sw.mu);
        assert((sw.fbd_flags[1] & OMX_BUFFERFLAG_CODECCONFIG) == 0u);
        assert((sw.fbd_flags[1] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&sw.mu);

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        fix_wait_state(&sw, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 1u, out_h) == OMX_ErrorNone);
        fix_wait_state(&sw, OMX_StateLoaded);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&sw.cv);
        pthread_mutex_destroy(&sw.mu);
    }
    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    unsetenv("DIJUN_VPU_SOCKET");
    unsetenv("DIJUN_VPU_STRICT_HW_ENC");
    printf("[FIX-D1A] PASS: HEVC & AVC Annex-B Frame 0 CODECCONFIG|SYNCFRAME (HW + SW fallback + Flush/Idle reset) verified\n");
}

/* ---- Test 1B: Dual concurrent HW encoders + least-loaded worker isolation + bridge respawn ---- */
struct dual_enc_arg {
    const char *omx_so;
    const char *comp_name;
    int is_hevc;
    uint32_t width;
    uint32_t height;
    uint32_t frames;
    int passed;
};

static void *dual_enc_thread_fn(void *arg)
{
    struct dual_enc_arg *a = (struct dual_enc_arg *)arg;
    void *dl = dlopen(a->omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pGetHandle && pFreeHandle);

    struct fix_omx_waiter w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    w.cur_state = OMX_StateLoaded;
    OMX_CALLBACKTYPE cbs = { fix_on_event, fix_on_ebd, fix_on_fbd };
    OMX_HANDLETYPE h = NULL;
    assert(pGetHandle(&h, (OMX_STRING)a->comp_name, &w, &cbs) == OMX_ErrorNone);
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

    uint32_t yuv_sz = a->width * a->height * 3u / 2u;
    OMX_PARAM_PORTDEFINITIONTYPE pd;
    memset(&pd, 0, sizeof(pd));
    pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 0u;
    assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
    pd.video.nFrameWidth = a->width; pd.video.nFrameHeight = a->height;
    pd.video.nStride = (OMX_S32)a->width; pd.video.nSliceHeight = a->height;
    assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

    memset(&pd, 0, sizeof(pd));
    pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
    assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
    pd.video.nFrameWidth = a->width; pd.video.nFrameHeight = a->height;
    pd.video.nBitrate = 20000000u;
    assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

    OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h = NULL;
    assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
    assert(comp->AllocateBuffer(h, &in_h, 0u, NULL, yuv_sz) == OMX_ErrorNone);
    assert(comp->AllocateBuffer(h, &out_h, 1u, NULL, 262144u) == OMX_ErrorNone);
    fix_wait_state(&w, OMX_StateIdle);
    assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
    fix_wait_state(&w, OMX_StateExecuting);

    memset(in_h->pBuffer, 0x5A, a->width * a->height);
    memset(in_h->pBuffer + a->width * a->height, 0x80, a->width * a->height / 2u);

    for (uint32_t f = 0u; f < a->frames; f++) {
        out_h->nOffset = 0u; out_h->nFilledLen = 0u;
        in_h->nOffset = 0u; in_h->nFilledLen = yuv_sz;
        in_h->nTimeStamp = (int64_t)f * 16667LL;
        in_h->nFlags = (f + 1u == a->frames) ? OMX_BUFFERFLAG_EOS : 0u;
        assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.fbd_count <= f) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        if (f == 0u) {
            assert(sim_ohos_mpeg4_muxer_accept_frame0(w.fbd_flags[0], w.fbd_head[0], w.fbd_lens[0], a->is_hevc) == 0);
        } else {
            assert((w.fbd_flags[f] & OMX_BUFFERFLAG_CODECCONFIG) == 0u);
        }
        pthread_mutex_unlock(&w.mu);
    }

    OMX_PARAM_U32TYPE u = { sizeof(u), 0x01010002u, 0u, 99u };
    assert(comp->GetConfig(h, OMX_IndexExtDijunSwFallbackFrames, &u) == OMX_ErrorNone);
    assert(u.nU32 == 0u);

    assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
    fix_wait_state(&w, OMX_StateIdle);
    assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
    assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
    assert(comp->FreeBuffer(h, 1u, out_h) == OMX_ErrorNone);
    fix_wait_state(&w, OMX_StateLoaded);
    assert(pFreeHandle(h) == OMX_ErrorNone);
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    dlclose(dl);
    a->passed = 1;
    return NULL;
}

struct delayed_srv_respawn_arg {
    struct live_srv_handle *srv;
    const char *sock_path;
    int delay_ms;
};

static void *delayed_srv_respawn_fn(void *arg)
{
    struct delayed_srv_respawn_arg *a = (struct delayed_srv_respawn_arg *)arg;
    struct timespec ts = {
        .tv_sec = a->delay_ms / 1000,
        .tv_nsec = (long)(a->delay_ms % 1000) * 1000000L
    };
    nanosleep(&ts, NULL);
    start_trapped_server(a->srv, a->sock_path, 0, 1);
    return NULL;
}

static void test_fix_d1b_dual_concurrent_encoders_and_respawn(const char *omx_so)
{
    char sock_path[128];
    fix_build_sock_path(sock_path, sizeof(sock_path), "d1b");

    struct live_srv_handle srv;
    __atomic_store_n(&g_fix_ewl_concurrent_violations, 0u, __ATOMIC_RELEASE);
    start_trapped_server(&srv, sock_path, 0, 1);

    /* Part 1: Skew rr_enc_worker by creating/destroying a temporary encoder so blind RR
     * would collide on worker 4, then verify least-loaded places 2 active encoders on distinct workers! */
    struct dijun_vpu_client c1, c2, c_tmp;
    assert(dijun_vpu_client_connect(&c1, sock_path) == 0);
    assert(dijun_vpu_client_connect(&c_tmp, sock_path) == 0);
    assert(dijun_vpu_client_connect(&c2, sock_path) == 0);

    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.is_encoder = 1u;
    cr.width = 320u; cr.height = 192u; cr.fps = 60u; cr.bitrate = 8000000u;
    struct dijun_vpu_create_resp_v2 resp1, resp_tmp, resp2;
    memset(&resp1, 0, sizeof(resp1));
    memset(&resp_tmp, 0, sizeof(resp_tmp));
    memset(&resp2, 0, sizeof(resp2));
    assert(dijun_vpu_client_create_session_v2(&c1, &cr, &resp1) == 0 && resp1.session_id != 0u);
    assert(dijun_vpu_client_create_session_v2(&c_tmp, &cr, &resp_tmp) == 0 && resp_tmp.session_id != 0u);
    assert(dijun_vpu_client_destroy_session(&c_tmp, resp_tmp.session_id) == 0);
    dijun_vpu_client_close(&c_tmp);

    /* Now rr_enc_worker % 2 == 0 (same as sid1!), yet least-loaded MUST pick the idle worker! */
    cr.codec_type = DIJUN_VPU_CODEC_HEVC;
    assert(dijun_vpu_client_create_session_v2(&c2, &cr, &resp2) == 0 && resp2.session_id != 0u);

    uint32_t w1 = resp1.affinity_worker;
    uint32_t w2 = resp2.affinity_worker;
    assert(w1 >= DIJUN_VPU_DEC_WORKERS && w2 >= DIJUN_VPU_DEC_WORKERS);
    assert(w1 != w2);

    assert(dijun_vpu_client_destroy_session(&c1, resp1.session_id) == 0);
    assert(dijun_vpu_client_destroy_session(&c2, resp2.session_id) == 0);
    dijun_vpu_client_close(&c1);
    dijun_vpu_client_close(&c2);

    /* Part 2: Concurrent dual OMX encoders (AVC screen recorder + HEVC camera) under TSan */
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);
    unsetenv("DIJUN_VPU_STRICT_HW_ENC");
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit && pDeinit && pGetHandle && pFreeHandle);
    assert(pInit() == OMX_ErrorNone);

    __atomic_store_n(&g_sim_hw_delay_us, 4000u, __ATOMIC_RELEASE);
    struct dual_enc_arg a1 = { omx_so, "OMX.hisi.video.encoder.avc",  0, 320u, 192u, 12u, 0 };
    struct dual_enc_arg a2 = { omx_so, "OMX.hisi.video.encoder.hevc", 1, 320u, 192u, 12u, 0 };
    pthread_t t1, t2;
    assert(pthread_create(&t1, NULL, dual_enc_thread_fn, &a1) == 0);
    assert(pthread_create(&t2, NULL, dual_enc_thread_fn, &a2) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    __atomic_store_n(&g_sim_hw_delay_us, 0u, __ATOMIC_RELEASE);
    assert(a1.passed == 1 && a2.passed == 1);
    assert(__atomic_load_n(&g_fix_ewl_concurrent_violations, __ATOMIC_ACQUIRE) == 0u);

    /* Part 3: Live bridge disconnect + respawn mid-recording -> transparent reconnect + FORCE_IDR */
    struct fix_omx_waiter w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    w.cur_state = OMX_StateLoaded;
    OMX_CALLBACKTYPE cbs = { fix_on_event, fix_on_ebd, fix_on_fbd };
    OMX_HANDLETYPE h = NULL;
    assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.encoder.hevc", &w, &cbs) == OMX_ErrorNone);
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

    const uint32_t W = 320u, H = 192u, YUV_SZ = W * H * 3u / 2u;
    OMX_PARAM_PORTDEFINITIONTYPE pd;
    memset(&pd, 0, sizeof(pd));
    pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 0u;
    assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
    pd.video.nFrameWidth = W; pd.video.nFrameHeight = H;
    pd.video.nStride = (OMX_S32)W; pd.video.nSliceHeight = H;
    assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

    OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h = NULL;
    assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
    assert(comp->AllocateBuffer(h, &in_h, 0u, NULL, YUV_SZ) == OMX_ErrorNone);
    assert(comp->AllocateBuffer(h, &out_h, 1u, NULL, 131072u) == OMX_ErrorNone);
    fix_wait_state(&w, OMX_StateIdle);
    assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
    fix_wait_state(&w, OMX_StateExecuting);
    memset(in_h->pBuffer, 0x44, YUV_SZ);

    /* Frame 0 on server #1 */
    out_h->nOffset = 0u; out_h->nFilledLen = 0u;
    in_h->nOffset = 0u; in_h->nFilledLen = YUV_SZ; in_h->nTimeStamp = 0; in_h->nFlags = 0u;
    assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
    assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
    pthread_mutex_lock(&w.mu);
    while (w.fbd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
    assert(w.err_count == 0u);
    pthread_mutex_unlock(&w.mu);

    /* Simulate realistic real-silicon dijun_sidecar_init 1st-crash respawn (~1250 ms > 1229 ms)! */
    stop_live_mock_server(&srv);
    struct delayed_srv_respawn_arg rarg = { &srv, sock_path, 1250 };
    pthread_t rth;
    assert(pthread_create(&rth, NULL, delayed_srv_respawn_fn, &rarg) == 0);

    /* Frame 1 hits broken pipe -> interruptible condvar reconnect (~1.25s) -> FORCE_IDR -> ZERO OMX_EventError! */
    out_h->nOffset = 0u; out_h->nFilledLen = 0u;
    in_h->nTimeStamp = 33333; in_h->nFlags = 0u;
    assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
    assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
    pthread_mutex_lock(&w.mu);
    while (w.fbd_count < 2u && w.err_count == 0u) pthread_cond_wait(&w.cv, &w.mu);
    assert(w.err_count == 0u && w.fbd_count == 2u);
    assert((w.fbd_flags[1] & OMX_BUFFERFLAG_SYNCFRAME) != 0u);
    assert((w.fbd_flags[1] & OMX_BUFFERFLAG_CODECCONFIG) == 0u);
    pthread_mutex_unlock(&w.mu);
    pthread_join(rth, NULL);

    /* Part 4: Interruptible abort check: stop bridge permanently, submit Frame 2 to enter
     * 2.8s condvar reconnect wait, then send OMX_StateIdle -> MUST abort wait in <500ms! */
    stop_live_mock_server(&srv);
    out_h->nOffset = 0u; out_h->nFilledLen = 0u;
    in_h->nTimeStamp = 66667; in_h->nFlags = 0u;
    assert(comp->FillThisBuffer(h, out_h) == OMX_ErrorNone);
    assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
    struct timespec slp40 = { .tv_sec = 0, .tv_nsec = 40000000L };
    nanosleep(&slp40, NULL);

    struct timespec it0, it1;
    clock_gettime(CLOCK_MONOTONIC, &it0);
    assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
    fix_wait_state(&w, OMX_StateIdle);
    clock_gettime(CLOCK_MONOTONIC, &it1);
    double idle_ms = (double)(it1.tv_sec - it0.tv_sec) * 1000.0 +
                     (double)(it1.tv_nsec - it0.tv_nsec) / 1e6;
    assert(idle_ms < 500.0);

    assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
    assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
    assert(comp->FreeBuffer(h, 1u, out_h) == OMX_ErrorNone);
    fix_wait_state(&w, OMX_StateLoaded);
    assert(pFreeHandle(h) == OMX_ErrorNone);
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);

    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    unsetenv("DIJUN_VPU_SOCKET");
    printf("[FIX-D1B] PASS: Dual concurrent HW encoders (distinct workers %u!=%u, 0 EWL race) + 1.25s bridge respawn + <500ms interruptible Idle (%.1fms)\n",
           w1, w2, idle_ms);
}

/* ---- Test 4A: 4K HEVC pre-header consec=32 dret=-19 + dret=12/-99 NULL-storage 0x7710 trap ---- */
struct d4_stress_arg {
    const char *sock_path;
    uint32_t tid;
    int passed;
};

static void *d4_concurrent_stress_fn(void *arg)
{
    struct d4_stress_arg *a = (struct d4_stress_arg *)arg;
    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, a->sock_path) == 0);

    const uint32_t W = 320u, H = 192u;
    const uint32_t SB = 384u;
    const uint32_t OUT_SZ = SB * H * 3u / 2u;
    int in_fd = -1, out_fds[6];
    assert(dijun_vpu_client_alloc_dmabuf(&cli, 8192u, &in_fd) == 0);
    for (int i = 0; i < 6; i++) {
        assert(dijun_vpu_client_alloc_dmabuf(&cli, OUT_SZ, &out_fds[i]) == 0);
    }

    uint8_t *in_map = (uint8_t *)mmap(NULL, 8192u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
    assert(in_map != MAP_FAILED);
    static const uint8_t junk_au[20] = { 0, 0, 0, 1, 0x02, 0x01, 0xAA, 0xBB, 0xCC, 0xDD };
    uint8_t valid_au[128];
    size_t valid_len = build_djv2_hevc_au(valid_au, W, H, 0, 0u, 0u, NULL, 0u);

    for (int round = 0; round < 3; round++) {
        struct dijun_vpu_create_req_v2 cr;
        struct dijun_vpu_create_resp_v2 cresp;
        memset(&cr, 0, sizeof(cr)); memset(&cresp, 0, sizeof(cresp));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 0u;
        cr.width = W; cr.height = H;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0 && cresp.session_id != 0u);
        uint32_t sid = cresp.session_id;

        for (int i = 0; i < 6; i++) {
            struct dijun_vpu_reg_buf_req reg;
            struct dijun_vpu_reg_buf_resp rresp;
            memset(&reg, 0, sizeof(reg)); memset(&rresp, 0, sizeof(rresp));
            reg.session_id = sid;
            reg.pool_gen = 1u;
            reg.buf_id = (uint32_t)(i + 1);
            reg.size = OUT_SZ;
            reg.stride_bytes = SB;
            reg.chroma_stride = SB;
            reg.slice_height = H;
            reg.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_client_reg_out_buf(&cli, &reg, out_fds[i], &rresp) == 0);
        }

        /* Feed non-param junk + valid AU interleaved with flush/destroy */
        memcpy(in_map, junk_au, sizeof(junk_au));
        for (int k = 0; k < 4; k++) {
            struct dijun_vpu_process_req_v2 pr;
            struct dijun_vpu_process_resp_v2 resp;
            memset(&pr, 0, sizeof(pr)); memset(&resp, 0, sizeof(resp));
            pr.session_id = sid;
            pr.in_bytes_used = sizeof(junk_au);
            pr.out_capacity = OUT_SZ;
            pr.width = W; pr.height = H;
            pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
            (void)dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, -1, &resp, NULL, 0u);
        }

        if (round == 1) {
            assert(dijun_vpu_client_flush_session(&cli, sid, 0x3u) == 0);
        }

        memcpy(in_map, valid_au, valid_len);
        {
            struct dijun_vpu_process_req_v2 pr;
            struct dijun_vpu_process_resp_v2 resp;
            memset(&pr, 0, sizeof(pr)); memset(&resp, 0, sizeof(resp));
            pr.session_id = sid;
            pr.in_bytes_used = (uint32_t)valid_len;
            pr.out_capacity = OUT_SZ;
            pr.width = W; pr.height = H;
            pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
            (void)dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, -1, &resp, NULL, 0u);
        }
        assert(dijun_vpu_client_destroy_session(&cli, sid) == 0);
    }

    munmap(in_map, 8192u);
    close(in_fd);
    for (int i = 0; i < 6; i++) close(out_fds[i]);
    dijun_vpu_client_close(&cli);
    a->passed = 1;
    return NULL;
}

static void test_fix_d4_prehdr_0x7710_and_posthdr_ext_buf_miss(const char *omx_so)
{
    char sock_path[128];
    fix_build_sock_path(sock_path, sizeof(sock_path), "d4");

    struct live_srv_handle srv;
    __atomic_store_n(&g_fix_trap_0x7710_violations, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fix_prehdr_fault_len, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fix_prehdr_fault_pos, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fix_posthdr_dret99_once, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_fix_posthdr_peek_pic_rdy, 0u, __ATOMIC_RELEASE);
    start_trapped_server(&srv, sock_path, 1, 0);

    struct dijun_vpu_client cli;
    assert(dijun_vpu_client_connect(&cli, sock_path) == 0);

    /* Case 4A-1 (ext_pool_mode=1) & Case 4A-2 (ext_pool_mode=0):
     * Exact #155 real-silicon sequence: 32x dret=-19 followed by dret=12 and dret=-99
     * while hw_dec_hdrs_ready==0 && hw_dec_info_set==0 -> ZERO 0x7710 trap violations,
     * then valid SPS+IDR recovers cleanly! */
    const uint32_t W = 320u, H = 192u, SB = 384u;
    const uint32_t OUT_SZ = SB * H * 3u / 2u;
    int in_fd = -1, out_fd_int = -1, ext_fds[12];
    assert(dijun_vpu_client_alloc_dmabuf(&cli, 8192u, &in_fd) == 0);
    assert(dijun_vpu_client_alloc_dmabuf(&cli, OUT_SZ, &out_fd_int) == 0);
    for (int i = 0; i < 12; i++) {
        assert(dijun_vpu_client_alloc_dmabuf(&cli, OUT_SZ, &ext_fds[i]) == 0);
    }

    uint8_t *in_map = (uint8_t *)mmap(NULL, 8192u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
    assert(in_map != MAP_FAILED);
    uint8_t valid_au[128];
    size_t valid_len = build_djv2_hevc_au(valid_au, W, H, 0, 0u, 0u, NULL, 0u);
    memcpy(in_map, valid_au, valid_len);

    for (int ext_mode = 1; ext_mode >= 0; ext_mode--) {
        struct dijun_vpu_create_req_v2 cr;
        struct dijun_vpu_create_resp_v2 cresp;
        memset(&cr, 0, sizeof(cr)); memset(&cresp, 0, sizeof(cresp));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 0u;
        cr.width = W; cr.height = H;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.flags = ext_mode ? DIJUN_VPU_FLAG_EXT_POOL_MODE : 0u;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0 && cresp.session_id != 0u);
        uint32_t sid = cresp.session_id;

        if (ext_mode) {
            for (int i = 0; i < 12; i++) {
                struct dijun_vpu_reg_buf_req reg;
                struct dijun_vpu_reg_buf_resp rresp;
                memset(&reg, 0, sizeof(reg)); memset(&rresp, 0, sizeof(rresp));
                reg.session_id = sid;
                reg.pool_gen = 1u;
                reg.buf_id = (uint32_t)(i + 1);
                reg.size = OUT_SZ;
                reg.stride_bytes = SB;
                reg.chroma_stride = SB;
                reg.slice_height = H;
                reg.color_format = DIJUN_VPU_FMT_NV12;
                assert(dijun_vpu_client_reg_out_buf(&cli, &reg, ext_fds[i], &rresp) == 0);
            }
        }

        /* Program 32x dret=-19 + 1x dret=12 + 1x dret=-99 (34 pre-header faults) */
        for (int i = 0; i < 32; i++) g_fix_prehdr_fault_seq[i] = -19;
        g_fix_prehdr_fault_seq[32] = DIJUN_VCDEC_WAITING_FOR_BUFFER;
        g_fix_prehdr_fault_seq[33] = DIJUN_VCDEC_NO_DECODING_BUFFER;
        __atomic_store_n(&g_fix_prehdr_fault_pos, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fix_prehdr_fault_len, 34u, __ATOMIC_RELEASE);

        for (int f = 0; f < 34; f++) {
            struct dijun_vpu_process_req_v2 pr;
            struct dijun_vpu_process_resp_v2 resp;
            memset(&pr, 0, sizeof(pr)); memset(&resp, 0, sizeof(resp));
            pr.session_id = sid;
            pr.in_bytes_used = (uint32_t)valid_len;
            pr.out_capacity = OUT_SZ;
            pr.width = W; pr.height = H;
            pr.flags = ext_mode ? DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE : 0u;
            int rc = dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, ext_mode ? -1 : out_fd_int,
                                                       &resp, NULL, 0u);
            assert(rc == 0);
            assert(resp.out_bytes_written == 0u);
            assert(__atomic_load_n(&g_fix_trap_0x7710_violations, __ATOMIC_ACQUIRE) == 0u);
        }

        /* Frame 35: faults exhausted -> valid VPS/SPS/IDR decodes cleanly! */
        uint32_t held_pool_gen = 0u, held_buf_id = 0u;
        {
            struct dijun_vpu_process_req_v2 pr;
            struct dijun_vpu_process_resp_v2 resp;
            memset(&pr, 0, sizeof(pr)); memset(&resp, 0, sizeof(resp));
            pr.session_id = sid;
            pr.in_bytes_used = (uint32_t)valid_len;
            pr.out_capacity = OUT_SZ;
            pr.width = W; pr.height = H;
            pr.flags = ext_mode ? DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE : 0u;
            int rc = dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, ext_mode ? -1 : out_fd_int,
                                                       &resp, NULL, 0u);
            assert(rc == 0);
            assert(resp.out_bytes_written > 0u);
            if (ext_mode) {
                assert(resp.out_buf_id >= 1u && resp.out_buf_id <= 12u);
                held_pool_gen = resp.out_pool_gen;
                held_buf_id = resp.out_buf_id;
            }
            assert(__atomic_load_n(&g_fix_trap_0x7710_violations, __ATOMIC_ACQUIRE) == 0u);
        }

        /* Case 4B (when ext_mode==1, post-header): keep held_buf_id owned by client (owned>0,
         * matching real-silicon avail=2 owned=14 bp=1), inject dret=-99 with EOS + queued PIC_RDY
         * -> MUST set EXT_BUF_MISS | MORE_OUTPUT, MUST NOT prematurely emit EOS, and allow clean drain! */
        if (ext_mode) {
            __atomic_store_n(&g_fix_posthdr_dret99_once, 1u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_fix_posthdr_peek_pic_rdy, 2u, __ATOMIC_RELEASE);
            struct dijun_vpu_process_req_v2 pr;
            struct dijun_vpu_process_resp_v2 resp;
            memset(&pr, 0, sizeof(pr)); memset(&resp, 0, sizeof(resp));
            pr.session_id = sid;
            pr.in_bytes_used = (uint32_t)valid_len;
            pr.out_capacity = OUT_SZ;
            pr.width = W; pr.height = H;
            pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE | DIJUN_VPU_FLAG_EOS;
            int rc = dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, -1, &resp, NULL, 0u);
            assert(rc == 0);
            assert(resp.out_bytes_written > 0u);
            assert((resp.out_flags & DIJUN_VPU_FLAG_EXT_BUF_MISS) != 0u);
            assert((resp.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) != 0u);
            assert((resp.out_flags & DIJUN_VPU_FLAG_EOS) == 0u);
            uint32_t mid_gen = resp.out_pool_gen, mid_bid = resp.out_buf_id;

            /* Drain the stashed second picture via drain_eos_v2 poll */
            memset(&pr, 0, sizeof(pr)); memset(&resp, 0, sizeof(resp));
            pr.session_id = sid;
            pr.in_bytes_used = 0u;
            pr.out_capacity = OUT_SZ;
            pr.width = W; pr.height = H;
            pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
            rc = dijun_vpu_client_drain_eos_v2(&cli, &pr, -1, &resp, NULL, 0u);
            assert(rc == 0);
            assert(resp.out_bytes_written > 0u);
            assert(resp.out_buf_id >= 1u && resp.out_buf_id <= 12u);
            assert(resp.out_buf_id != mid_bid && resp.out_buf_id != held_buf_id);
            assert(dijun_vpu_client_return_out_buf(&cli, sid, resp.out_pool_gen, resp.out_buf_id) == 0);
            assert(dijun_vpu_client_return_out_buf(&cli, sid, mid_gen, mid_bid) == 0);
            assert(dijun_vpu_client_return_out_buf(&cli, sid, held_pool_gen, held_buf_id) == 0);
        }

        assert(dijun_vpu_client_destroy_session(&cli, sid) == 0);
    }

    /* Case 4A-3: 64 consecutive pre-header dret=12/-99 trips circuit-breaker with -EIO */
    {
        struct dijun_vpu_create_req_v2 cr;
        struct dijun_vpu_create_resp_v2 cresp;
        memset(&cr, 0, sizeof(cr)); memset(&cresp, 0, sizeof(cresp));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 0u;
        cr.width = W; cr.height = H;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0 && cresp.session_id != 0u);
        uint32_t sid = cresp.session_id;

        for (int i = 0; i < 64; i++) {
            g_fix_prehdr_fault_seq[i] = (i & 1) ? DIJUN_VCDEC_NO_DECODING_BUFFER : DIJUN_VCDEC_WAITING_FOR_BUFFER;
        }
        __atomic_store_n(&g_fix_prehdr_fault_pos, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fix_prehdr_fault_len, 64u, __ATOMIC_RELEASE);

        int tripped_eio = 0;
        for (int f = 0; f < 64; f++) {
            struct dijun_vpu_process_req_v2 pr;
            struct dijun_vpu_process_resp_v2 resp;
            memset(&pr, 0, sizeof(pr)); memset(&resp, 0, sizeof(resp));
            pr.session_id = sid;
            pr.in_bytes_used = (uint32_t)valid_len;
            pr.out_capacity = OUT_SZ;
            pr.width = W; pr.height = H;
            int rc = dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, out_fd_int, &resp, NULL, 0u);
            if (f < 63) {
                assert(rc == 0);
            } else {
                assert(rc == -EIO);
                tripped_eio = 1;
            }
        }
        assert(tripped_eio == 1);
        assert(__atomic_load_n(&g_fix_trap_0x7710_violations, __ATOMIC_ACQUIRE) == 0u);
        assert(dijun_vpu_client_destroy_session(&cli, sid) == 0);
    }

    /* Case 4A-3b: ext_pool_mode=1 + CLIENT_BACKPRESSURE: 32x dret=-19 + 32x dret=12 MUST trip
     * 64-frame circuit breaker with -EIO (never bypassed!) */
    {
        struct dijun_vpu_create_req_v2 cr;
        struct dijun_vpu_create_resp_v2 cresp;
        memset(&cr, 0, sizeof(cr)); memset(&cresp, 0, sizeof(cresp));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 0u;
        cr.width = W; cr.height = H;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        assert(dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) == 0 && cresp.session_id != 0u);
        uint32_t sid = cresp.session_id;

        for (int i = 0; i < 32; i++) g_fix_prehdr_fault_seq[i] = -19;
        for (int i = 32; i < 64; i++) g_fix_prehdr_fault_seq[i] = DIJUN_VCDEC_WAITING_FOR_BUFFER;
        __atomic_store_n(&g_fix_prehdr_fault_pos, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fix_prehdr_fault_len, 64u, __ATOMIC_RELEASE);

        int tripped_eio = 0;
        for (int f = 0; f < 64; f++) {
            struct dijun_vpu_process_req_v2 pr;
            struct dijun_vpu_process_resp_v2 resp;
            memset(&pr, 0, sizeof(pr)); memset(&resp, 0, sizeof(resp));
            pr.session_id = sid;
            pr.in_bytes_used = (uint32_t)valid_len;
            pr.out_capacity = OUT_SZ;
            pr.width = W; pr.height = H;
            pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
            int rc = dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, -1, &resp, NULL, 0u);
            if (f < 63) {
                assert(rc == 0);
                assert((resp.out_flags & DIJUN_VPU_FLAG_NEED_MORE_INPUT) != 0u);
            } else {
                assert(rc == -EIO);
                tripped_eio = 1;
            }
        }
        assert(tripped_eio == 1);
        assert(__atomic_load_n(&g_fix_trap_0x7710_violations, __ATOMIC_ACQUIRE) == 0u);
        assert(dijun_vpu_client_destroy_session(&cli, sid) == 0);
    }

    /* Case 4A-3c: Full OMX end-to-end (libOMX_Core) ext_pool_mode=1 + CLIENT_BACKPRESSURE +
     * 32x dret=-19 + dret=12 + valid VPS/SPS/IDR -> MUST NOT deadlock on ext_miss_wait and
     * MUST emit decoded frame with 0 errors and 0 0x7710 violations! */
    {
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle);
        assert(pInit() == OMX_ErrorNone);

        struct fix_omx_waiter dw;
        memset(&dw, 0, sizeof(dw));
        pthread_mutex_init(&dw.mu, NULL);
        pthread_cond_init(&dw.cv, NULL);
        dw.cur_state = OMX_StateLoaded;
        OMX_CALLBACKTYPE cbs = { fix_on_event, fix_on_ebd, fix_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &dw, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 0u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = W; pd.video.nFrameHeight = H;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = W; pd.video.nFrameHeight = H;
        pd.video.nStride = (OMX_S32)SB; pd.video.nSliceHeight = H;
        pd.nBufferCountActual = 12u;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

        ohos_buffer_handle_full bhs[12];
        memset(bhs, 0, sizeof(bhs));
        for (int i = 0; i < 12; i++) {
            bhs[i].fd = ext_fds[i];
            bhs[i].width = (int32_t)W; bhs[i].height = (int32_t)H;
            bhs[i].stride = (int32_t)SB; bhs[i].size = (int32_t)OUT_SZ;
            bhs[i].format = OHOS_PIXEL_FMT_YCBCR_420_SP;
            bhs[i].usage = 0x8408ULL;
        }
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12];
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        assert(comp->AllocateBuffer(h, &in_h, 0u, NULL, 8192u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(comp->UseBuffer(h, &out_h[i], 1u, NULL, sizeof(bhs[i]), (OMX_U8 *)&bhs[i]) == OMX_ErrorNone);
        }
        fix_wait_state(&dw, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        fix_wait_state(&dw, OMX_StateExecuting);
        for (int i = 0; i < 12; i++) {
            out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }

        memcpy(in_h->pBuffer, valid_au, valid_len);
        for (int i = 0; i < 32; i++) g_fix_prehdr_fault_seq[i] = -19;
        g_fix_prehdr_fault_seq[32] = DIJUN_VCDEC_WAITING_FOR_BUFFER;
        __atomic_store_n(&g_fix_prehdr_fault_pos, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_fix_prehdr_fault_len, 33u, __ATOMIC_RELEASE);

        for (int f = 0; f < 34; f++) {
            in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)valid_len;
            in_h->nTimeStamp = (int64_t)f * 16667LL; in_h->nFlags = 0u;
            assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
            struct timespec dl_ts;
            clock_gettime(CLOCK_REALTIME, &dl_ts);
            dl_ts.tv_sec += 2;
            pthread_mutex_lock(&dw.mu);
            while (dw.ebd_count < (uint32_t)(f + 1) && dw.err_count == 0u) {
                int wrc = pthread_cond_timedwait(&dw.cv, &dw.mu, &dl_ts);
                assert(wrc != ETIMEDOUT);
            }
            assert(dw.err_count == 0u);
            pthread_mutex_unlock(&dw.mu);
        }
        pthread_mutex_lock(&dw.mu);
        while (dw.fbd_count < 1u) pthread_cond_wait(&dw.cv, &dw.mu);
        assert(dw.err_count == 0u && dw.fbd_count >= 1u);
        pthread_mutex_unlock(&dw.mu);
        assert(__atomic_load_n(&g_fix_trap_0x7710_violations, __ATOMIC_ACQUIRE) == 0u);

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        fix_wait_state(&dw, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        fix_wait_state(&dw, OMX_StateLoaded);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&dw.cv);
        pthread_mutex_destroy(&dw.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    __atomic_store_n(&g_fix_prehdr_fault_len, 0u, __ATOMIC_RELEASE);
    munmap(in_map, 8192u);
    close(in_fd);
    close(out_fd_int);
    for (int i = 0; i < 12; i++) close(ext_fds[i]);
    dijun_vpu_client_close(&cli);

    /* Case 4A-4: 4-thread concurrent HEVC decode/flush/release stress under TSan */
    struct d4_stress_arg sargs[4];
    pthread_t sthr[4];
    for (uint32_t i = 0u; i < 4u; i++) {
        sargs[i].sock_path = sock_path;
        sargs[i].tid = i;
        sargs[i].passed = 0;
        assert(pthread_create(&sthr[i], NULL, d4_concurrent_stress_fn, &sargs[i]) == 0);
    }
    for (uint32_t i = 0u; i < 4u; i++) {
        pthread_join(sthr[i], NULL);
        assert(sargs[i].passed == 1);
    }
    assert(__atomic_load_n(&g_fix_trap_0x7710_violations, __ATOMIC_ACQUIRE) == 0u);

    stop_live_mock_server(&srv);
    printf("[FIX-D4] PASS: 0x7710 pre-header NULL-storage trap (32x dret=-19 + dret=12/-99 + 64x breaker + 4T stress) & ext_buf_miss MORE_OUTPUT drain verified\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <libOMX_Core_host.so>\n", argv[0]);
        return 2;
    }
    const char *omx_so = argv[1];
    int fd_start = count_open_fds();

    char sock_d1a[128];
    fix_build_sock_path(sock_d1a, sizeof(sock_d1a), "d1a");
    struct live_srv_handle srv_a;
    start_live_mock_server(&srv_a, sock_d1a);
    test_fix_d1a_hevc_and_avc_annexb_codecconfig_contract(omx_so, sock_d1a);
    stop_live_mock_server(&srv_a);

    test_fix_d1b_dual_concurrent_encoders_and_respawn(omx_so);
    test_fix_d4_prehdr_0x7710_and_posthdr_ext_buf_miss(omx_so);

    int fd_end = count_open_fds();
    printf("FIX_CAMERA_VIDEO_VPU_20261206_ALL_PASS fd_start=%d fd_end=%d fd_delta=%d\n",
           fd_start, fd_end, fd_end - fd_start);
    assert(fd_end == fd_start);
    return 0;
}
