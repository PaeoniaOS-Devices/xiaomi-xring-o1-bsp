/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_mod03_vpu_contract.c - Module #03 VPU Contract & Strict HW Encoder Suite
 * (Normal + ASan+UBSan+LSan + TSan)
 *
 * Covers all MOD03 VPU gap fixes:
 *   1. AV1 standard MIME "video/av1" + legacy compat "video/av01" +
 *      "OMX.hisi.video.decoder.av1" enumeration, role/MIME lookup, GetHandle.
 *   2. dijun_vpu_hw_probe 8K encoder fuse capabilities:
 *      - enc_max_width == 4096 -> does NOT set 8K30/VBR/RGB_NEON
 *      - enc_max_width >= 7680 -> sets CAP_ENC_8K30 | CAP_ENC_VBR | CAP_ENC_RGB_NEON
 *   3. 240 Mbps OS4 bitrate ceiling (240M pass-through, 637M runaway clamped to 240M)
 *      verified through both helper clamp and live VC8000E RC path.
 *   4. Strict HW encoder mode (DIJUN_VPU_STRICT_HW_ENC=1 & default unset):
 *      - hw_rc != 0 in dijun_vpu_hw_enc_process_frame returns explicit error (<0),
 *        backend_used == NONE, sw_fallback_frames == 0 (forbids silent SW fallback)
 *      - Disconnected OMX encoder returns OMX_ErrorInsufficientResources (0x80001000)
 *      - Live OMX encoder encountering HW error emits OMX_EventError, 0 SW fallback frames
 *      - Explicit opt-in DIJUN_VPU_STRICT_HW_ENC=0 allows SW fallback and increments
 *        sw_fallback_frames accurately at both hw_core and OMX layers.
 * ============================================================================ */

#define main w44_legacy_suite_main
#include "test_w44_vpu_v2_suite.c"
#undef main

static uint32_t g_mod03_inject_enc_fail = 0u;
static uint32_t g_mod03_last_rc_bps = 0u;

static int32_t mod03_wrap_vcenc_set_rc(void *inst, const void *cfg)
{
    if (cfg) {
        uint32_t bps = 0u;
        memcpy(&bps, (const uint8_t *)cfg + 0x28u, 4u);
        __atomic_store_n(&g_mod03_last_rc_bps, bps, __ATOMIC_RELEASE);
    }
    return mock_vcenc_set_rc(inst, cfg);
}

static int32_t mod03_wrap_vcenc_strm_encode(void *inst, const void *in_ptr,
                                            void *out_ptr, void *cb1, void *cb2)
{
    if (__atomic_load_n(&g_mod03_inject_enc_fail, __ATOMIC_ACQUIRE) != 0u) {
        return -5;
    }
    return mock_vcenc_strm_encode(inst, in_ptr, out_ptr, cb1, cb2);
}

struct mod03_omx_waiter {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    OMX_U32         cur_state;
    uint32_t        ebd_count;
    uint32_t        fbd_count;
    uint32_t        last_fbd_len;
    OMX_U32         last_fbd_flags;
    OMX_U32         fbd_flags[16];
    uint32_t        fbd_lens[16];
    int64_t         fbd_pts[16];
    uint32_t        port_changed_count;
    OMX_U32         port_changed_raw_event;
    uint32_t        port_dis_count;
    uint32_t        port_en_count;
    uint32_t        flush_done_cnt;
    OMX_BUFFERHEADERTYPE *last_fbd_hdr;
    uint32_t        err_count;
    OMX_U32         last_err;
};

static OMX_U32 mod03_on_event(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                              OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData)
{
    (void)hComp; (void)pEventData;
    struct mod03_omx_waiter *w = (struct mod03_omx_waiter *)pAppData;
    pthread_mutex_lock(&w->mu);
    if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandStateSet) {
        w->cur_state = nData2;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandPortDisable) {
        w->port_dis_count++;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandPortEnable) {
        w->port_en_count++;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandFlush) {
        w->flush_done_cnt++;
    } else if (eEvent == 3u) {
        w->port_changed_raw_event = eEvent;
        w->port_changed_count++;
    } else if (eEvent == OMX_EventError) {
        w->err_count++;
        w->last_err = nData1;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 mod03_on_ebd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp; (void)pBuffer;
    struct mod03_omx_waiter *w = (struct mod03_omx_waiter *)pAppData;
    pthread_mutex_lock(&w->mu);
    w->ebd_count++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 mod03_on_fbd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct mod03_omx_waiter *w = (struct mod03_omx_waiter *)pAppData;
    const OMX_BUFFERHEADERTYPE *hdr = (const OMX_BUFFERHEADERTYPE *)pBuffer;
    pthread_mutex_lock(&w->mu);
    uint32_t idx = w->fbd_count;
    w->fbd_count++;
    w->last_fbd_len = hdr ? hdr->nFilledLen : 0u;
    w->last_fbd_flags = hdr ? hdr->nFlags : 0u;
    w->last_fbd_hdr = (OMX_BUFFERHEADERTYPE *)pBuffer;
    if (idx < 16u) {
        w->fbd_flags[idx] = w->last_fbd_flags;
        w->fbd_lens[idx] = w->last_fbd_len;
        w->fbd_pts[idx] = hdr ? hdr->nTimeStamp : 0;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static void mod03_wait_state(struct mod03_omx_waiter *w, OMX_U32 target)
{
    pthread_mutex_lock(&w->mu);
    while (w->cur_state != target) {
        pthread_cond_wait(&w->cv, &w->mu);
    }
    pthread_mutex_unlock(&w->mu);
}

static void mod03_build_sock_path(char *out, size_t cap, const char *tag)
{
    const char *td = getenv("TMPDIR");
    if (td && td[0] && strlen(td) + strlen(tag) + 24u < cap && strlen(td) + strlen(tag) + 24u < 104u) {
        snprintf(out, cap, "%s/m03_%s_%d.v1", td, tag, (int)getpid());
    } else {
        snprintf(out, cap, "/tmp/m03_%s_%d.v1", tag, (int)getpid());
    }
}

static void test_mod03_t1_av1_mime_and_hisi_alias(const char *omx_so, const char *sock_path)
{
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);
    unsetenv("DIJUN_VPU_STRICT_HW_ENC");

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);

    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pEnum)(OMX_STRING, OMX_U32, OMX_U32) =
        (OMX_U32 (*)(OMX_STRING, OMX_U32, OMX_U32))dlsym(dl, "OMX_ComponentNameEnum");
    OMX_U32 (*pCompsOfRole)(OMX_STRING, OMX_U32 *, OMX_U8 **) =
        (OMX_U32 (*)(OMX_STRING, OMX_U32 *, OMX_U8 **))dlsym(dl, "OMX_GetComponentsOfRole");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit && pDeinit && pEnum && pCompsOfRole && pGetHandle && pFreeHandle);
    assert(pInit() == OMX_ErrorNone);

    int saw_hisi_av1 = 0, saw_xring_av1 = 0, saw_dijun_av1 = 0;
    for (OMX_U32 idx = 0u; idx < 64u; idx++) {
        char cname[128];
        memset(cname, 0, sizeof(cname));
        OMX_U32 rc = pEnum(cname, sizeof(cname), idx);
        if (rc == OMX_ErrorNoMore) break;
        assert(rc == OMX_ErrorNone);
        if (strcmp(cname, "OMX.hisi.video.decoder.av1") == 0) saw_hisi_av1 = 1;
        if (strcmp(cname, "OMX.xring.video.decoder.av1") == 0) saw_xring_av1 = 1;
        if (strcmp(cname, "OMX.dijun.video.decoder.av1") == 0) saw_dijun_av1 = 1;
    }
    assert(saw_hisi_av1 && saw_xring_av1 && saw_dijun_av1);

    /* Query by role, standard "video/av1", and compat "video/av01" must all return all 3 AV1 decoders */
    static const char *const k_queries[3] = { "video_decoder.av1", "video/av1", "video/av01" };
    for (size_t qi = 0u; qi < 3u; qi++) {
        char bufs[8][128];
        OMX_U8 *ptrs[8];
        for (size_t j = 0u; j < 8u; j++) {
            memset(bufs[j], 0, sizeof(bufs[j]));
            ptrs[j] = (OMX_U8 *)bufs[j];
        }
        OMX_U32 n = 8u;
        assert(pCompsOfRole((OMX_STRING)k_queries[qi], &n, ptrs) == OMX_ErrorNone);
        assert(n == 3u);
        int h = 0, x = 0, d = 0;
        for (OMX_U32 j = 0u; j < n; j++) {
            if (strcmp(bufs[j], "OMX.hisi.video.decoder.av1") == 0) h = 1;
            if (strcmp(bufs[j], "OMX.xring.video.decoder.av1") == 0) x = 1;
            if (strcmp(bufs[j], "OMX.dijun.video.decoder.av1") == 0) d = 1;
        }
        assert(h && x && d);
    }

    /* Verify GetHandle + primary cMIMEType == "video/av1" on all 3 AV1 components */
    static const char *const k_av1_comps[3] = {
        "OMX.hisi.video.decoder.av1",
        "OMX.xring.video.decoder.av1",
        "OMX.dijun.video.decoder.av1",
    };
    struct mod03_omx_waiter w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

    for (size_t ci = 0u; ci < 3u; ci++) {
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)k_av1_comps[ci], &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd);
        pd.nVersion = 0x01010002u;
        pd.nPortIndex = 0u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.cMIMEType != NULL && strcmp(pd.video.cMIMEType, "video/av1") == 0);
        assert(pd.video.eCompressionFormat == OMX_VIDEO_CodingAV1);
        assert(pFreeHandle(h) == OMX_ErrorNone);
    }

    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    unsetenv("DIJUN_VPU_SOCKET");
    printf("PASS [MOD03-T1] AV1 standard video/av1 + compat video/av01 + OMX.hisi.video.decoder.av1\n");
}

static void test_mod03_t2_and_t3_probe_8k_caps_and_240m_bitrate(void)
{
    assert(DIJUN_VPU_MAX_BITRATE_BPS_V2 == 240000000u);
    assert(dijun_vpu_clamp_bitrate_ex(240000000u, 7680u, 30u) == 240000000u);
    assert(dijun_vpu_clamp_bitrate_ex(200000000u, 7680u, 30u) == 200000000u);
    assert(dijun_vpu_clamp_bitrate_ex(637000000u, 7680u, 30u) == 240000000u);

    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcenc_set_rc = mod03_wrap_vcenc_set_rc;
    hops.vcenc_strm_encode = mod03_wrap_vcenc_strm_encode;

    /* 2a. 4K fuse: must NOT expose 8K30/VBR/RGB_NEON */
    {
        __atomic_store_n(&g_mock_enc_max_width, 4096u, __ATOMIC_RELEASE);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
        struct dijun_vpu_probe_resp_v2 caps;
        assert(dijun_vpu_hw_probe(&hw, &caps) == 0);
        assert(caps.enc_max_width == 4096u);
        assert((caps.enc_caps_mask & (DIJUN_VPU_CAP_ENC_8K30 | DIJUN_VPU_CAP_ENC_VBR | DIJUN_VPU_CAP_ENC_RGB_NEON)) == 0u);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    /* 2b + 3. 8K fuse (8192 -> 7680): MUST expose 8K30 | VBR | RGB_NEON and accept 240 Mbps RC */
    {
        __atomic_store_n(&g_mock_enc_max_width, 8192u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_mod03_inject_enc_fail, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_mod03_last_rc_bps, 0u, __ATOMIC_RELEASE);

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
        struct dijun_vpu_probe_resp_v2 caps;
        assert(dijun_vpu_hw_probe(&hw, &caps) == 0);
        assert(caps.enc_max_width == 7680u && caps.enc_max_height == 4320u);
        uint32_t want_8k_bits = DIJUN_VPU_CAP_ENC_8K30 | DIJUN_VPU_CAP_ENC_VBR | DIJUN_VPU_CAP_ENC_RGB_NEON;
        assert((caps.enc_caps_mask & want_8k_bits) == want_8k_bits);

        int att = dijun_vpu_hw_thread_attach(&hw);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 1u;
        cr.width = 7680u;
        cr.height = 4320u;
        cr.fps = 30u;
        cr.bitrate = 240000000u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;

        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        assert(cresp.hw_session_active == 1u);
        assert(__atomic_load_n(&g_mod03_last_rc_bps, __ATOMIC_ACQUIRE) == 240000000u);

        uint32_t sb = dijun_vpu_aligned_stride_bytes(7680u, DIJUN_VPU_FMT_NV12);
        uint32_t yuv_sz = sb * 4320u * 3u / 2u;
        uint32_t bs_sz = DIJUN_VPU_MAX_PKT_BYTES_V2;
        int in_fd = -1, out_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, yuv_sz, &in_fd, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, bs_sz, &out_fd, NULL) == 0);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 7680u;
        pr.height = 4320u;
        pr.in_bytes_used = yuv_sz;
        pr.out_capacity = bs_sz;
        pr.target_bitrate = 240000000u;
        pr.target_fps = 30u;
        pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_NV12 << 24) | sb;

        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_enc_process_frame(sess, &pr, in_fd, out_fd, &presp) == 0);
        assert(presp.backend_used == DIJUN_VPU_BACKEND_OS4_HW);
        assert(presp.out_bytes_written > 4u);
        assert(__atomic_load_n(&hw.sw_fallback_frames, __ATOMIC_RELAXED) == 0u);

        close(in_fd);
        close(out_fd);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }
    printf("PASS [MOD03-T2/T3] 8K enc caps (8K30|VBR|RGB_NEON) + 240 Mbps ceiling & 637M runaway clamp\n");
}

static void test_mod03_t4_strict_hw_enc_core(void)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcenc_strm_encode = mod03_wrap_vcenc_strm_encode;
    __atomic_store_n(&g_mock_enc_max_width, 8192u, __ATOMIC_RELEASE);

    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_AVC;
    cr.is_encoder = 1u;
    cr.width = 128u;
    cr.height = 128u;
    cr.fps = 30u;
    cr.bitrate = 4000000u;
    cr.color_format = DIJUN_VPU_FMT_NV12;
    cr.bit_depth = 8u;

    struct dijun_vpu_create_resp_v2 cresp;
    struct dijun_vpu_hw_session *sess = NULL;
    unsetenv("DIJUN_VPU_STRICT_HW_ENC");
    assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

    uint32_t sb = dijun_vpu_aligned_stride_bytes(128u, DIJUN_VPU_FMT_NV12);
    uint32_t yuv_sz = sb * 128u * 3u / 2u;
    uint32_t bs_sz = 262144u;
    int in_fd = -1, out_fd = -1;
    assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, yuv_sz, &in_fd, NULL) == 0);
    assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, bs_sz, &out_fd, NULL) == 0);

    struct dijun_vpu_process_req_v2 pr;
    memset(&pr, 0, sizeof(pr));
    pr.width = 128u;
    pr.height = 128u;
    pr.in_bytes_used = yuv_sz;
    pr.out_capacity = bs_sz;
    pr.target_bitrate = 4000000u;
    pr.target_fps = 30u;
    pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_NV12 << 24) | sb;

    /* Inject HW encode error with strict default ON (unset) -> MUST fail, 0 SW fallback */
    __atomic_store_n(&g_mod03_inject_enc_fail, 1u, __ATOMIC_RELEASE);
    struct dijun_vpu_process_resp_v2 presp;
    int rc_def = dijun_vpu_hw_enc_process_frame(sess, &pr, in_fd, out_fd, &presp);
    assert(rc_def < 0);
    assert(presp.backend_used == DIJUN_VPU_BACKEND_NONE);
    assert(__atomic_load_n(&hw.sw_fallback_frames, __ATOMIC_RELAXED) == 0u);

    /* Explicit DIJUN_VPU_STRICT_HW_ENC=1 -> MUST still fail, 0 SW fallback */
    setenv("DIJUN_VPU_STRICT_HW_ENC", "1", 1);
    int rc_strict = dijun_vpu_hw_enc_process_frame(sess, &pr, in_fd, out_fd, &presp);
    assert(rc_strict < 0);
    assert(presp.backend_used == DIJUN_VPU_BACKEND_NONE);
    assert(__atomic_load_n(&hw.sw_fallback_frames, __ATOMIC_RELAXED) == 0u);

    /* Explicit DIJUN_VPU_STRICT_HW_ENC=0 -> opt-in SW fallback succeeds & increments counter */
    setenv("DIJUN_VPU_STRICT_HW_ENC", "0", 1);
    int rc_sw = dijun_vpu_hw_enc_process_frame(sess, &pr, in_fd, out_fd, &presp);
    assert(rc_sw == 0);
    assert(presp.backend_used == DIJUN_VPU_BACKEND_VCMD_SW_CODEC);
    assert(presp.out_bytes_written > 4u);
    assert(__atomic_load_n(&hw.sw_fallback_frames, __ATOMIC_RELAXED) == 1u);

    unsetenv("DIJUN_VPU_STRICT_HW_ENC");
    __atomic_store_n(&g_mod03_inject_enc_fail, 0u, __ATOMIC_RELEASE);
    close(in_fd);
    close(out_fd);
    dijun_vpu_hw_session_destroy(&hw, sess);
    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    printf("PASS [MOD03-T4a] hw_core strict HW encoder forbids silent SW fallback + opt-in counter\n");
}

static void test_mod03_t4_strict_hw_enc_omx(const char *omx_so)
{
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);

    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit && pDeinit && pGetHandle && pFreeHandle);
    assert(pInit() == OMX_ErrorNone);

    struct mod03_omx_waiter w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

    /* 4b-1. Strict mode (DIJUN_VPU_STRICT_HW_ENC=1) with disconnected bridge: GetHandle MUST fail */
    setenv("DIJUN_VPU_STRICT_HW_ENC", "1", 1);
    setenv("DIJUN_VPU_SOCKET", "/dev/unix/socket/dijun/vpu_mod03_missing.v1", 1);
    {
        OMX_HANDLETYPE h = NULL;
        OMX_U32 err = pGetHandle(&h, (OMX_STRING)"OMX.xring.video.encoder.hevc", &w, &cbs);
        assert(err == OMX_ErrorInsufficientResources && h == NULL);
    }

    /* 4b-2. Live server with injected HW encode error under strict=1: MUST emit OMX_EventError, 0 SW fallback */
    char sock_path[128];
    mod03_build_sock_path(sock_path, sizeof(sock_path), "strict_omx");
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);

    __atomic_store_n(&g_mock_enc_max_width, 8192u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mod03_inject_enc_fail, 0u, __ATOMIC_RELEASE);

    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);
    /* Swap vcenc_strm_encode on live server's hw_ops BEFORE any encoder client connects */
    srv.srv.hw.hw_ops.vcenc_strm_encode = mod03_wrap_vcenc_strm_encode;
    __atomic_store_n(&g_mod03_inject_enc_fail, 1u, __ATOMIC_RELEASE);

    {
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.xring.video.encoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_U32 sw_idx = 0u, bk_idx = 0u;
        assert(comp->GetExtensionIndex(h, (OMX_STRING)"OMX.dijun.index.SwFallbackFrames", &sw_idx) == OMX_ErrorNone);
        assert(sw_idx == OMX_IndexExtDijunSwFallbackFrames);
        assert(comp->GetExtensionIndex(h, (OMX_STRING)"OMX.dijun.index.LastBackendUsed", &bk_idx) == OMX_ErrorNone);
        assert(bk_idx == OMX_IndexExtDijunLastBackendUsed);

        const uint32_t W = 128u, H = 128u;
        const uint32_t YUV_SZ = W * H * 3u / 2u;
        const uint32_t BS_SZ = 65536u;
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd);
            pd.nVersion = 0x01010002u;
            pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = W;
            pd.video.nFrameHeight = H;
            pd.nBufferSize = (pidx == 0u) ? YUV_SZ : BS_SZ;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fd = -1, out_fd = -1;
        OMX_BUFFERHEADERTYPE *in_hdr = NULL, *out_hdr = NULL;
        assert(comp->AllocateBuffer(h, &in_hdr, 0u, &in_fd, YUV_SZ) == OMX_ErrorNone);
        assert(comp->AllocateBuffer(h, &out_hdr, 1u, &out_fd, BS_SZ) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        in_hdr->nOffset = 0u;
        in_hdr->nFilledLen = YUV_SZ;
        in_hdr->nTimeStamp = 33333;
        in_hdr->nFlags = OMX_BUFFERFLAG_EOS;
        out_hdr->nOffset = 0u;
        out_hdr->nFilledLen = 0u;

        assert(comp->FillThisBuffer(h, out_hdr) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_hdr) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.err_count == 0u || w.ebd_count == 0u) {
            pthread_cond_wait(&w.cv, &w.mu);
        }
        assert(w.err_count >= 1u);
        assert(w.last_err == OMX_ErrorHardware || w.last_err == OMX_ErrorInsufficientResources);
        assert(w.fbd_count == 0u);
        pthread_mutex_unlock(&w.mu);

        OMX_PARAM_U32TYPE u = { sizeof(u), 0x01010002u, 0u, 99u };
        assert(comp->GetConfig(h, OMX_IndexExtDijunSwFallbackFrames, &u) == OMX_ErrorNone);
        assert(u.nU32 == 0u);
        assert(comp->GetConfig(h, OMX_IndexExtDijunLastBackendUsed, &u) == OMX_ErrorNone);
        assert(u.nU32 == DIJUN_VPU_BACKEND_NONE);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        assert(comp->FreeBuffer(h, 0u, in_hdr) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 1u, out_hdr) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
    }

    stop_live_mock_server(&srv);
    __atomic_store_n(&g_mod03_inject_enc_fail, 0u, __ATOMIC_RELEASE);

    /* 4b-3. Explicit DIJUN_VPU_STRICT_HW_ENC=0 with disconnected bridge: local SW fallback works & counts */
    setenv("DIJUN_VPU_STRICT_HW_ENC", "0", 1);
    setenv("DIJUN_VPU_SOCKET", "/dev/unix/socket/dijun/vpu_mod03_missing.v1", 1);
    memset(&w.cur_state, 0, sizeof(w.cur_state));
    w.ebd_count = w.fbd_count = w.last_fbd_len = w.err_count = 0u;
    w.last_err = OMX_ErrorNone;

    {
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.xring.video.encoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        const uint32_t W = 64u, H = 64u;
        const uint32_t YUV_SZ = W * H * 3u / 2u;
        const uint32_t BS_SZ = 65536u;
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd);
            pd.nVersion = 0x01010002u;
            pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = W;
            pd.video.nFrameHeight = H;
            pd.nBufferSize = (pidx == 0u) ? YUV_SZ : BS_SZ;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        uint8_t *in_buf = (uint8_t *)calloc(1u, YUV_SZ);
        uint8_t *out_buf = (uint8_t *)calloc(1u, BS_SZ);
        assert(in_buf && out_buf);
        memset(in_buf, 0x60, W * H);
        memset(in_buf + W * H, 0x80, W * H / 2u);

        OMX_BUFFERHEADERTYPE *in_hdr = NULL, *out_hdr = NULL;
        assert(comp->UseBuffer(h, &in_hdr, 0u, NULL, YUV_SZ, in_buf) == OMX_ErrorNone);
        assert(comp->UseBuffer(h, &out_hdr, 1u, NULL, BS_SZ, out_buf) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        in_hdr->nOffset = 0u;
        in_hdr->nFilledLen = YUV_SZ;
        in_hdr->nTimeStamp = 33333;
        in_hdr->nFlags = OMX_BUFFERFLAG_EOS;
        out_hdr->nOffset = 0u;
        out_hdr->nFilledLen = 0u;

        assert(comp->FillThisBuffer(h, out_hdr) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_hdr) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.fbd_count == 0u) {
            pthread_cond_wait(&w.cv, &w.mu);
        }
        assert(w.err_count == 0u);
        assert(w.last_fbd_len > 4u);
        pthread_mutex_unlock(&w.mu);

        OMX_PARAM_U32TYPE u = { sizeof(u), 0x01010002u, 0u, 0u };
        assert(comp->GetParameter(h, OMX_IndexExtDijunSwFallbackFrames, &u) == OMX_ErrorNone);
        assert(u.nU32 == 1u);
        assert(comp->GetParameter(h, OMX_IndexExtDijunLastBackendUsed, &u) == OMX_ErrorNone);
        assert(u.nU32 == DIJUN_VPU_BACKEND_VCMD_SW_CODEC);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        assert(comp->FreeBuffer(h, 0u, in_hdr) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 1u, out_hdr) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        free(in_buf);
        free(out_buf);
    }

    unsetenv("DIJUN_VPU_STRICT_HW_ENC");
    unsetenv("DIJUN_VPU_SOCKET");
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    printf("PASS [MOD03-T4b] OMX strict HW encoder error path + SwFallbackFrames/LastBackendUsed telemetry\n");
}

/* ---- R2-2 New Host Unit Tests (F2-B, F4, F5, F6, F7) ---- */

_Static_assert(OMX_ErrorHardware == 0x80001009u, "F4-2: OMX_ErrorHardware must be 0x80001009");
_Static_assert(OMX_ErrorUnsupportedSetting == 0x80001019u, "F4-2: OMX_ErrorUnsupportedSetting must be 0x80001019");
_Static_assert(OMX_ErrorNoMore == 0x8000100Fu, "F4-2: OMX_ErrorNoMore must be 0x8000100F");

static void test_omx_venc_dyn_handle_empty_eos(const char *omx_so)
{
    char sock_path[128];
    mod03_build_sock_path(sock_path, sizeof(sock_path), "r2_f4");
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);
    setenv("DIJUN_VPU_STRICT_HW_ENC", "1", 1);

    __atomic_store_n(&g_mock_enc_max_width, 8192u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mod03_inject_enc_fail, 0u, __ATOMIC_RELEASE);

    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit && pDeinit && pGetHandle && pFreeHandle);
    assert(pInit() == OMX_ErrorNone);

    struct mod03_omx_waiter w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

    /* Part A: F2-B surface handle layout (128B NV12 stride + align(h,64) reserve + 4096B DMTA tail) */
    {
        OMX_HANDLETYPE dh = NULL;
        assert(pGetHandle(&dh, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && dh != NULL);
        OMX_COMPONENTTYPE *dcomp = (OMX_COMPONENTTYPE *)dh;

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd);
        pd.nVersion = 0x01010002u;
        pd.nPortIndex = 1u;
        assert(dcomp->GetParameter(dh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = 1920u;
        pd.video.nFrameHeight = 1080u;
        pd.video.eColorFormat = OMX_COLOR_FormatYUV420SemiPlanar;
        assert(dcomp->SetParameter(dh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

        OMX_BUFFERHEADERTYPE *bh_hdr = NULL;
        assert(dcomp->AllocateBuffer(dh, &bh_hdr, 1u, NULL, 0u) == OMX_ErrorNone && bh_hdr != NULL);
        ohos_buffer_handle_full bh;
        memcpy(&bh, bh_hdr->pBuffer, sizeof(bh));
        assert(bh.width == 1920 && bh.height == 1080);
        assert(bh.stride == 1920);
        assert(bh_hdr->nAllocLen == 3133440u);
        assert(bh.size == 3137536); /* 1920*1088*3/2 + 4096 */
        /* Verify DMTA v4 magic lives at offset bh.size - 4096 */
        uint32_t dmta_magic = 0u;
        assert(pread(bh.fd, &dmta_magic, 4u, (off_t)(bh.size - 4096)) == 4);
        assert(dmta_magic == 0x444D5441u);
        assert(dcomp->FreeBuffer(dh, 1u, bh_hdr) == OMX_ErrorNone);

        /* Also verify non-128B width (720x1280 NV12 -> stride 768, reserve_h 1280) */
        pd.video.nFrameWidth = 720u;
        pd.video.nFrameHeight = 1280u;
        assert(dcomp->SetParameter(dh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        bh_hdr = NULL;
        assert(dcomp->AllocateBuffer(dh, &bh_hdr, 1u, NULL, 0u) == OMX_ErrorNone && bh_hdr != NULL);
        memcpy(&bh, bh_hdr->pBuffer, sizeof(bh));
        assert(bh.stride == 768);
        assert(bh_hdr->nAllocLen == 768u * 1280u * 3u / 2u);
        assert(bh.size == (int32_t)(768u * 1280u * 3u / 2u + 4096u));
        assert(dcomp->FreeBuffer(dh, 1u, bh_hdr) == OMX_ErrorNone);
        assert(pFreeHandle(dh) == OMX_ErrorNone);
    }

    /* Part B: F4-1 + F4-3 Port 0 Dynamic Handle encoding + frame 0 flags + empty dynamic-handle EOS */
    {
        memset(&w.cur_state, 0, sizeof(w.cur_state));
        w.ebd_count = w.fbd_count = w.last_fbd_len = w.err_count = 0u;
        w.last_err = OMX_ErrorNone;
        memset(w.fbd_flags, 0, sizeof(w.fbd_flags));
        memset(w.fbd_lens, 0, sizeof(w.fbd_lens));

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.encoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        const uint32_t W = 128u, H = 128u;
        const uint32_t YUV_SZ = W * H * 3u / 2u;
        const uint32_t BS_SZ = 65536u;
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd);
            pd.nVersion = 0x01010002u;
            pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = W;
            pd.video.nFrameHeight = H;
            pd.nBufferSize = (pidx == 0u) ? 24u : BS_SZ;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        uint8_t dyn_meta[24];
        memset(dyn_meta, 0, sizeof(dyn_meta));
        OMX_BUFFERHEADERTYPE *in_hdr = NULL, *out_hdr[2] = { NULL, NULL };
        int32_t out_fd[2] = { -1, -1 };
        assert(comp->UseBuffer(h, &in_hdr, 0u, NULL, (OMX_U32)sizeof(dyn_meta), dyn_meta) == OMX_ErrorNone);
        assert(comp->AllocateBuffer(h, &out_hdr[0], 1u, &out_fd[0], BS_SZ) == OMX_ErrorNone);
        assert(comp->AllocateBuffer(h, &out_hdr[1], 1u, &out_fd[1], BS_SZ) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        /* Prepare real memfd-backed dynamic handle input buffer */
        int yuv_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(NULL, YUV_SZ, &yuv_fd, NULL) == 0 && yuv_fd >= 0);
        uint8_t *ymap = (uint8_t *)mmap(NULL, YUV_SZ, PROT_READ | PROT_WRITE, MAP_SHARED, yuv_fd, 0);
        assert(ymap != MAP_FAILED);
        memset(ymap, 0x55, W * H);
        memset(ymap + W * H, 0x80, W * H / 2u);
        munmap(ymap, YUV_SZ);

        ohos_buffer_handle_full dyn_bh;
        memset(&dyn_bh, 0, sizeof(dyn_bh));
        dyn_bh.fd = yuv_fd;
        dyn_bh.width = (int32_t)W;
        dyn_bh.stride = (int32_t)W;
        dyn_bh.height = (int32_t)H;
        dyn_bh.size = (int32_t)YUV_SZ;
        dyn_bh.format = OHOS_PIXEL_FMT_YCBCR_420_SP;
        dyn_bh.usage = 0x3ULL; /* CPU read/write */
        uintptr_t bh_ptr = (uintptr_t)&dyn_bh;
        memcpy(dyn_meta + 8u, &bh_ptr, sizeof(bh_ptr));

        /* Frame 0: standalone CODECCONFIG (VPS/SPS/PPS) followed by IDR SYNCFRAME (R4P8+ Mpeg4Muxer split). */
        out_hdr[0]->nOffset = 0u;
        out_hdr[0]->nFilledLen = 0u;
        in_hdr->nOffset = 0u;
        in_hdr->nFilledLen = (OMX_U32)sizeof(dyn_meta);
        in_hdr->nTimeStamp = 0;
        in_hdr->nFlags = 0u;
        assert(comp->FillThisBuffer(h, out_hdr[0]) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_hdr) == OMX_ErrorNone);

        uint32_t exp_fbd = 1u;
        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 1u || w.ebd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        assert(w.fbd_lens[0] > 4u);
        assert((w.fbd_flags[0] & OMX_BUFFERFLAG_CODECCONFIG) != 0u);
        int split_csd = ((w.fbd_flags[0] & OMX_BUFFERFLAG_SYNCFRAME) == 0u) ? 1 : 0;
        pthread_mutex_unlock(&w.mu);

        if (split_csd) {
            out_hdr[1]->nOffset = 0u;
            out_hdr[1]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_hdr[1]) == OMX_ErrorNone);
            exp_fbd++;
            pthread_mutex_lock(&w.mu);
            while (w.fbd_count < exp_fbd) pthread_cond_wait(&w.cv, &w.mu);
            assert(w.err_count == 0u);
            assert(w.fbd_lens[exp_fbd - 1u] > 4u);
            assert((w.fbd_flags[exp_fbd - 1u] & OMX_BUFFERFLAG_SYNCFRAME) != 0u);
            assert((w.fbd_flags[exp_fbd - 1u] & OMX_BUFFERFLAG_CODECCONFIG) == 0u);
            pthread_mutex_unlock(&w.mu);
        }

        /* Frame 1 */
        OMX_BUFFERHEADERTYPE *f1_out = split_csd ? out_hdr[0] : out_hdr[1];
        f1_out->nOffset = 0u;
        f1_out->nFilledLen = 0u;
        in_hdr->nOffset = 0u;
        in_hdr->nFilledLen = (OMX_U32)sizeof(dyn_meta);
        in_hdr->nTimeStamp = 16667;
        in_hdr->nFlags = 0u;
        assert(comp->FillThisBuffer(h, f1_out) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_hdr) == OMX_ErrorNone);

        exp_fbd++;
        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < exp_fbd || w.ebd_count < 2u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        assert(w.fbd_lens[exp_fbd - 1u] > 4u);
        assert((w.fbd_flags[exp_fbd - 1u] & OMX_BUFFERFLAG_CODECCONFIG) == 0u);
        pthread_mutex_unlock(&w.mu);

        /* Frame 2: Empty dynamic-handle EOS (non-zero nFilledLen==24 like OHOS HCODEC!) -> clean EOS, ZERO OMX_EventError */
        memset(dyn_meta, 0, sizeof(dyn_meta));
        OMX_BUFFERHEADERTYPE *f2_out = split_csd ? out_hdr[1] : out_hdr[0];
        f2_out->nOffset = 0u;
        f2_out->nFilledLen = 0u;
        in_hdr->nOffset = 0u;
        in_hdr->nFilledLen = (OMX_U32)sizeof(dyn_meta);
        in_hdr->nTimeStamp = 33333;
        in_hdr->nFlags = OMX_BUFFERFLAG_EOS;
        assert(comp->FillThisBuffer(h, f2_out) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_hdr) == OMX_ErrorNone);

        exp_fbd++;
        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < exp_fbd || w.ebd_count < 3u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        assert((w.fbd_flags[exp_fbd - 1u] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&w.mu);

        OMX_PARAM_U32TYPE u = { sizeof(u), 0x01010002u, 0u, 99u };
        assert(comp->GetConfig(h, OMX_IndexExtDijunSwFallbackFrames, &u) == OMX_ErrorNone);
        assert(u.nU32 == 0u);
        assert(comp->GetConfig(h, OMX_IndexExtDijunLastBackendUsed, &u) == OMX_ErrorNone);
        assert(u.nU32 == DIJUN_VPU_BACKEND_OS4_HW);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        assert(comp->FreeBuffer(h, 0u, in_hdr) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 1u, out_hdr[0]) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 1u, out_hdr[1]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        close(yuv_fd);
    }

    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    unsetenv("DIJUN_VPU_STRICT_HW_ENC");
    unsetenv("DIJUN_VPU_SOCKET");
    printf("PASS [MOD03-R2-T5] OMX F2-B handle layout + F4 dynamic-handle empty EOS + frame0 SYNCFRAME-only + 0x80001009\n");
}

/* F7 Event trace harness */
enum mod03_f7_ev_kind {
    MOD03_EV_MEMMAP_IOVA = 1,
    MOD03_EV_DMABUF_SYNC = 2,
    MOD03_EV_VCENC_ENC   = 3,
    MOD03_EV_VCDEC_DEC   = 4,
};

struct mod03_f7_ev {
    int      kind;
    int      fd;
    uint64_t ino;
    uint64_t flags;
};

static pthread_mutex_t g_f7_mu = PTHREAD_MUTEX_INITIALIZER;
static struct mod03_f7_ev g_f7_log[128];
static uint32_t g_f7_log_cnt = 0u;

static uint64_t mod03_fd_ino(int fd)
{
    struct stat st;
    if (fd >= 0 && fstat(fd, &st) == 0) return (uint64_t)st.st_ino;
    return 0u;
}

static void mod03_f7_reset(void)
{
    pthread_mutex_lock(&g_f7_mu);
    g_f7_log_cnt = 0u;
    memset(g_f7_log, 0, sizeof(g_f7_log));
    pthread_mutex_unlock(&g_f7_mu);
}

static void mod03_f7_push(int kind, int fd, uint64_t flags)
{
    uint64_t ino = mod03_fd_ino(fd);
    pthread_mutex_lock(&g_f7_mu);
    if (g_f7_log_cnt < 128u) {
        g_f7_log[g_f7_log_cnt].kind = kind;
        g_f7_log[g_f7_log_cnt].fd = fd;
        g_f7_log[g_f7_log_cnt].ino = ino;
        g_f7_log[g_f7_log_cnt].flags = flags;
        g_f7_log_cnt++;
    }
    pthread_mutex_unlock(&g_f7_mu);
}

static int mod03_f7_wrap_ioctl(int fd, unsigned long req, void *arg)
{
    if (req == DIJUN_DMA_BUF_IOCTL_SYNC && arg) {
        const struct dijun_dma_buf_sync *s = (const struct dijun_dma_buf_sync *)arg;
        mod03_f7_push(MOD03_EV_DMABUF_SYNC, fd, s->flags);
        return 0;
    }
    int rc = mock_sys_ioctl(fd, req, arg);
    if (rc == 0 && req == DIJUN_VPU_MEMMAP_IOVA && arg) {
        const struct dijun_vpu_dma_buf *db = (const struct dijun_vpu_dma_buf *)arg;
        mod03_f7_push(MOD03_EV_MEMMAP_IOVA, db->fd, (uint64_t)db->flag);
    }
    return rc;
}

static int32_t mod03_f7_wrap_vcenc_encode(void *inst, const void *in_ptr, void *out_ptr, void *cb1, void *cb2)
{
    mod03_f7_push(MOD03_EV_VCENC_ENC, -1, 0u);
    return mock_vcenc_strm_encode(inst, in_ptr, out_ptr, cb1, cb2);
}

static int32_t mod03_f7_wrap_vcdec_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    mod03_f7_push(MOD03_EV_VCDEC_DEC, -1, 0u);
    return mock_vcdec_decode(inst, out_ptr, in_ptr);
}

static void test_venc_cpu_touched_sync_order_and_flags(void)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    sops.ioctl_fn = mod03_f7_wrap_ioctl;
    hops.vcenc_strm_encode = mod03_f7_wrap_vcenc_encode;
    hops.vcdec_decode = mod03_f7_wrap_vcdec_decode;
    __atomic_store_n(&g_mock_enc_max_width, 8192u, __ATOMIC_RELEASE);

    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    /* 1. VENC with DIJUN_VPU_FLAG_CPU_TOUCHED_IN: MEMMAP_IOVA < SYNC(END|WRITE) < VCENC_ENCODE, 0 SYNC_READ */
    {
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 1u;
        cr.width = 128u;
        cr.height = 128u;
        cr.fps = 60u;
        cr.bitrate = 8000000u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t sb = dijun_vpu_aligned_stride_bytes(128u, DIJUN_VPU_FMT_NV12);
        uint32_t yuv_sz = sb * 128u * 3u / 2u;
        uint32_t bs_sz = 262144u;
        int in_fd1 = -1, in_fd2 = -1, out_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, yuv_sz, &in_fd1, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, yuv_sz, &in_fd2, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, bs_sz, &out_fd, NULL) == 0);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 128u;
        pr.height = 128u;
        pr.in_bytes_used = yuv_sz;
        pr.out_capacity = bs_sz;
        pr.target_bitrate = 8000000u;
        pr.target_fps = 60u;
        pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_NV12 << 24) | sb;
        pr.flags = DIJUN_VPU_FLAG_CPU_TOUCHED_IN;

        mod03_f7_reset();
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_enc_process_frame(sess, &pr, in_fd1, out_fd, &presp) == 0);
        assert(presp.backend_used == DIJUN_VPU_BACKEND_OS4_HW);

        uint64_t in1_ino = mod03_fd_ino(in_fd1);
        assert(in1_ino != 0u);
        int idx_map = -1, idx_sync = -1, idx_enc = -1;
        uint32_t in_sync_cnt = 0u;
        for (uint32_t i = 0u; i < g_f7_log_cnt; i++) {
            if (g_f7_log[i].kind == MOD03_EV_MEMMAP_IOVA && g_f7_log[i].ino == in1_ino && idx_map < 0) {
                idx_map = (int)i;
            }
            if (g_f7_log[i].kind == MOD03_EV_DMABUF_SYNC && g_f7_log[i].ino == in1_ino) {
                in_sync_cnt++;
                assert(g_f7_log[i].flags == (DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE));
                idx_sync = (int)i;
            }
            if (g_f7_log[i].kind == MOD03_EV_VCENC_ENC && idx_enc < 0) {
                idx_enc = (int)i;
            }
        }
        assert(in_sync_cnt == 1u);
        assert(idx_map >= 0 && idx_sync > idx_map && idx_enc > idx_sync);

        /* 2. Pure GPU/Camera ZC input (CPU_TOUCHED_IN == 0): 0 DMA_BUF_IOCTL_SYNC on in_fd2 */
        mod03_f7_reset();
        pr.flags = 0u;
        assert(dijun_vpu_hw_enc_process_frame(sess, &pr, in_fd2, out_fd, &presp) == 0);
        uint64_t in2_ino = mod03_fd_ino(in_fd2);
        assert(in2_ino != 0u);
        int idx_map2 = -1, idx_enc2 = -1;
        uint32_t in2_sync_cnt = 0u;
        for (uint32_t i = 0u; i < g_f7_log_cnt; i++) {
            if (g_f7_log[i].kind == MOD03_EV_MEMMAP_IOVA && g_f7_log[i].ino == in2_ino) idx_map2 = (int)i;
            if (g_f7_log[i].kind == MOD03_EV_DMABUF_SYNC && g_f7_log[i].ino == in2_ino) in2_sync_cnt++;
            if (g_f7_log[i].kind == MOD03_EV_VCENC_ENC) idx_enc2 = (int)i;
        }
        assert(idx_map2 >= 0 && idx_enc2 > idx_map2);
        assert(in2_sync_cnt == 0u);

        close(in_fd1);
        close(in_fd2);
        close(out_fd);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 3. VDEC large zero-copy bitstream (> hw_dec_strm_mem.size) with CPU_TOUCHED_IN:
     *    MEMMAP_IOVA < SYNC(END|WRITE) < VCDEC_DECODE */
    {
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_AVC;
        cr.is_encoder = 0u;
        cr.width = 256u;
        cr.height = 144u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t big_sz = (uint32_t)sess->hw_dec_strm_mem[0].size + 4096u;
        uint32_t out_sz = 256u * 144u * 3u / 2u + 4096u;
        int in_fd = -1, out_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, big_sz, &in_fd, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, out_sz, &out_fd, NULL) == 0);

        uint8_t *im = (uint8_t *)mmap(NULL, big_sz, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        assert(im != MAP_FAILED);
        memset(im, 0, big_sz);
        static const uint8_t k_avc_au[] = {
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1e, 0x9a, 0x74,
            0x00, 0x00, 0x00, 0x01, 0x68, 0xce, 0x3c, 0x80,
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21,
            'D', 'J', 'V', '2', 0x01, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00
        };
        memcpy(im, k_avc_au, sizeof(k_avc_au));
        munmap(im, big_sz);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u;
        pr.height = 144u;
        pr.in_bytes_used = big_sz;
        pr.out_capacity = out_sz;
        pr.flags = DIJUN_VPU_FLAG_CPU_TOUCHED_IN;

        mod03_f7_reset();
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, out_fd, &presp) == 0);
        assert(presp.backend_used == DIJUN_VPU_BACKEND_OS4_HW);

        uint64_t dec_in_ino = mod03_fd_ino(in_fd);
        assert(dec_in_ino != 0u);
        int idx_map = -1, idx_sync = -1, idx_dec = -1;
        for (uint32_t i = 0u; i < g_f7_log_cnt; i++) {
            if (g_f7_log[i].kind == MOD03_EV_MEMMAP_IOVA && g_f7_log[i].ino == dec_in_ino && idx_map < 0) {
                idx_map = (int)i;
            }
            if (g_f7_log[i].kind == MOD03_EV_DMABUF_SYNC && g_f7_log[i].ino == dec_in_ino &&
                g_f7_log[i].flags == (DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_WRITE) && idx_sync < 0) {
                idx_sync = (int)i;
            }
            if (g_f7_log[i].kind == MOD03_EV_VCDEC_DEC && idx_dec < 0) {
                idx_dec = (int)i;
            }
        }
        assert(idx_map >= 0 && idx_sync > idx_map && idx_dec > idx_sync);

        close(in_fd);
        close(out_fd);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    printf("PASS [MOD03-R2-T6] F7 VENC+VDEC CPU_TOUCHED_IN DMA_BUF_SYNC(END|WRITE) strictly post-MEMMAP pre-HW\n");
}

/* F5 DVFS + DMTA fingerprint cache harness */
struct mod03_dvfs_snap {
    uint8_t  dec_boost;
    uint8_t  dec_high_fps;
    uint32_t dec_fmt;
    uint32_t dec_w;
    uint32_t dec_h;
    uint32_t dec_fps;
    uint32_t dec_br;
    uint8_t  dec_high_prio;
    uint32_t enc_fmt;
    uint32_t enc_w;
    uint32_t enc_h;
    uint32_t enc_fps;
    uint32_t enc_boost;
};

static struct mod03_dvfs_snap g_dvfs_snap;
static uint32_t g_dmta_sync_cnt = 0u;
static int g_dmta_watch_fds[4] = { -1, -1, -1, -1 };

static int32_t mod03_dvfs_wrap_vcdec_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    const uint8_t *b = (const uint8_t *)in_ptr;
    g_dvfs_snap.dec_boost = b[DIJUN_VCDEC_IN_OFF_BOOST];
    g_dvfs_snap.dec_high_fps = b[DIJUN_VCDEC_IN_OFF_HIGH_FPS];
    memcpy(&g_dvfs_snap.dec_fmt, b + DIJUN_VCDEC_IN_OFF_FORMAT, 4u);
    memcpy(&g_dvfs_snap.dec_w, b + DIJUN_VCDEC_IN_OFF_WIDTH, 4u);
    memcpy(&g_dvfs_snap.dec_h, b + DIJUN_VCDEC_IN_OFF_HEIGHT, 4u);
    memcpy(&g_dvfs_snap.dec_fps, b + DIJUN_VCDEC_IN_OFF_FPS, 4u);
    memcpy(&g_dvfs_snap.dec_br, b + DIJUN_VCDEC_IN_OFF_BITRATE, 4u);
    g_dvfs_snap.dec_high_prio = b[DIJUN_VCDEC_IN_OFF_HIGH_PRIO];
    return mock_vcdec_decode(inst, out_ptr, in_ptr);
}

static int32_t mod03_dvfs_wrap_vcenc_encode(void *inst, const void *in_ptr, void *out_ptr, void *cb1, void *cb2)
{
    const uint8_t *b = (const uint8_t *)in_ptr;
    memcpy(&g_dvfs_snap.enc_fmt, b + DIJUN_VCENC_IN_OFF_FORMAT, 4u);
    memcpy(&g_dvfs_snap.enc_w, b + DIJUN_VCENC_IN_OFF_WIDTH, 4u);
    memcpy(&g_dvfs_snap.enc_h, b + DIJUN_VCENC_IN_OFF_HEIGHT, 4u);
    memcpy(&g_dvfs_snap.enc_fps, b + DIJUN_VCENC_IN_OFF_FPS, 4u);
    memcpy(&g_dvfs_snap.enc_boost, b + DIJUN_VCENC_IN_OFF_BOOST, 4u);
    return mock_vcenc_strm_encode(inst, in_ptr, out_ptr, cb1, cb2);
}

static int mod03_dmta_wrap_ioctl(int fd, unsigned long req, void *arg)
{
    if (req == DIJUN_DMA_BUF_IOCTL_SYNC) {
        for (int i = 0; i < 4; i++) {
            if (g_dmta_watch_fds[i] >= 0 && fd == g_dmta_watch_fds[i]) {
                g_dmta_sync_cnt++;
                break;
            }
        }
        return 0;
    }
    return mock_sys_ioctl(fd, req, arg);
}

static void mod03_write_djv2_au(uint8_t *dst, size_t cap, uint32_t codec, uint32_t w, uint32_t h, size_t *out_len)
{
    memset(dst, 0, cap);
    size_t pos = 0u;
    if (codec == DIJUN_VPU_CODEC_HEVC) {
        static const uint8_t k_hevc[] = {
            0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0c, 0x01,
            0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, 0x01,
            0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xc0, 0xf2,
            0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xaf, 0x00
        };
        memcpy(dst, k_hevc, sizeof(k_hevc));
        pos = sizeof(k_hevc);
    } else if (codec == DIJUN_VPU_CODEC_AVC) {
        static const uint8_t k_avc[] = {
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1e, 0x9a, 0x74,
            0x00, 0x00, 0x00, 0x01, 0x68, 0xce, 0x3c, 0x80,
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21
        };
        memcpy(dst, k_avc, sizeof(k_avc));
        pos = sizeof(k_avc);
    } else {
        /* Raw VP9 / generic frame prefix */
        dst[0] = 0x82u; dst[1] = 0x49u; dst[2] = 0x83u; dst[3] = 0x42u;
        pos = 8u;
    }
    dst[pos++] = 'D'; dst[pos++] = 'J'; dst[pos++] = 'V'; dst[pos++] = '2';
    dst[pos++] = (uint8_t)(w >> 8); dst[pos++] = (uint8_t)(w & 0xFFu);
    dst[pos++] = (uint8_t)(h >> 8); dst[pos++] = (uint8_t)(h & 0xFFu);
    dst[pos++] = 0u; dst[pos++] = 0u; dst[pos++] = 0u;
    *out_len = pos + 16u;
}

static void test_vpu_dvfs_fields_4k60_8k30(void)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    sops.ioctl_fn = mod03_dmta_wrap_ioctl;
    hops.vcdec_decode = mod03_dvfs_wrap_vcdec_decode;
    hops.vcenc_strm_encode = mod03_dvfs_wrap_vcenc_encode;
    __atomic_store_n(&g_mock_enc_max_width, 8192u, __ATOMIC_RELEASE);

    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    /* 1. VDEC 4K60 HEVC (3840*2160*60 == 497,664,000 exact boundary) -> boost=1, high_fps=1, fmt=4, prio=1 */
    {
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 0u;
        cr.width = 3840u;
        cr.height = 2160u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        /* P1-1: Session-owned scratch buffers allocated once */
        assert(sess->hw_dec_in_buf != NULL && sess->hw_dec_out_buf != NULL &&
               sess->hw_dec_pic_buf != NULL && sess->hw_dec_seq_buf != NULL &&
               sess->hw_dec_buf_info != NULL);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 3840u, 2160u, &au_len);
        int in_fd = -1, out_fd = -1;
        uint32_t out_sz = 3840u * 2176u * 3u / 2u;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, out_sz, &out_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 3840u; pr.height = 2160u;
        pr.in_bytes_used = (uint32_t)au_len;
        pr.out_capacity = out_sz;
        memset(&g_dvfs_snap, 0, sizeof(g_dvfs_snap));
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, out_fd, &presp) == 0);
        assert(g_dvfs_snap.dec_boost == 1u);
        assert(g_dvfs_snap.dec_high_fps == 0u); /* R3-4A: +0x295 is secure flag -> MUST be 0 for non-secure! */
        assert(g_dvfs_snap.dec_fmt == 4u);
        assert(g_dvfs_snap.dec_w == 3840u && g_dvfs_snap.dec_h == 2160u);
        assert(g_dvfs_snap.dec_fps == 60u);
        assert(g_dvfs_snap.dec_br >= 60u);
        assert(g_dvfs_snap.dec_high_prio == 1u);

        close(in_fd); close(out_fd);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 2. VDEC 8K30 VP9 (7680x4320@30) -> boost=1, high_fps=1, fmt=5, br>=120, prio=1 */
    {
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9;
        cr.is_encoder = 0u;
        cr.width = 7680u;
        cr.height = 4320u;
        cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_VP9, 7680u, 4320u, &au_len);
        int in_fd = -1, out_fd = -1;
        uint32_t out_sz = 7680u * 4352u * 3u / 2u;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, out_sz, &out_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 7680u; pr.height = 4320u;
        pr.in_bytes_used = (uint32_t)au_len;
        pr.out_capacity = out_sz;
        memset(&g_dvfs_snap, 0, sizeof(g_dvfs_snap));
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, out_fd, &presp) == 0);
        assert(g_dvfs_snap.dec_boost == 1u);
        assert(g_dvfs_snap.dec_high_fps == 0u); /* R3-4A: +0x295 is secure flag -> MUST be 0 for non-secure! */
        assert(g_dvfs_snap.dec_fmt == 5u);
        assert(g_dvfs_snap.dec_w == 7680u && g_dvfs_snap.dec_h == 4320u);
        assert(g_dvfs_snap.dec_fps == 30u);
        assert(g_dvfs_snap.dec_br >= 120u);
        assert(g_dvfs_snap.dec_high_prio == 1u);

        close(in_fd); close(out_fd);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 3. VDEC 320x240 AVC -> boost=0, high_fps=0, fmt=3, prio=0 */
    {
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_AVC;
        cr.is_encoder = 0u;
        cr.width = 320u;
        cr.height = 240u;
        cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 320u, 240u, &au_len);
        int in_fd = -1, out_fd = -1;
        uint32_t out_sz = 320u * 256u * 3u / 2u;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, out_sz, &out_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 320u; pr.height = 240u;
        pr.in_bytes_used = (uint32_t)au_len;
        pr.out_capacity = out_sz;
        memset(&g_dvfs_snap, 0, sizeof(g_dvfs_snap));
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, out_fd, &presp) == 0);
        assert(g_dvfs_snap.dec_boost == 0u);
        assert(g_dvfs_snap.dec_high_fps == 0u);
        assert(g_dvfs_snap.dec_fmt == 3u);
        assert(g_dvfs_snap.dec_high_prio == 0u);

        close(in_fd); close(out_fd);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 4. VENC 4K60 HEVC & 8K30 HEVC -> boost=1; 1080p60 AVC -> boost=0 */
    static const struct {
        uint32_t codec, w, h, fps, exp_fmt, exp_boost;
    } k_enc_cases[3] = {
        { DIJUN_VPU_CODEC_HEVC, 3840u, 2160u, 60u, DIJUN_VCENC_CODEC_HEVC, 1u },
        { DIJUN_VPU_CODEC_HEVC, 7680u, 4320u, 30u, DIJUN_VCENC_CODEC_HEVC, 1u },
        { DIJUN_VPU_CODEC_AVC,  1920u, 1080u, 60u, DIJUN_VCENC_CODEC_H264, 0u },
    };
    for (size_t ci = 0u; ci < 3u; ci++) {
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = k_enc_cases[ci].codec;
        cr.is_encoder = 1u;
        cr.width = k_enc_cases[ci].w;
        cr.height = k_enc_cases[ci].h;
        cr.fps = k_enc_cases[ci].fps;
        cr.bitrate = 40000000u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        assert(sess->hw_enc_in_buf != NULL && sess->hw_enc_out_buf != NULL);

        uint32_t sb = dijun_vpu_aligned_stride_bytes(k_enc_cases[ci].w, DIJUN_VPU_FMT_NV12);
        uint32_t yuv_sz = sb * k_enc_cases[ci].h * 3u / 2u;
        uint32_t bs_sz = DIJUN_VPU_MAX_PKT_BYTES_V2;
        int in_fd = -1, out_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, yuv_sz, &in_fd, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, bs_sz, &out_fd, NULL) == 0);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = k_enc_cases[ci].w;
        pr.height = k_enc_cases[ci].h;
        pr.in_bytes_used = yuv_sz;
        pr.out_capacity = bs_sz;
        pr.target_bitrate = 40000000u;
        pr.target_fps = k_enc_cases[ci].fps;
        pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_NV12 << 24) | sb;

        memset(&g_dvfs_snap, 0, sizeof(g_dvfs_snap));
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_enc_process_frame(sess, &pr, in_fd, out_fd, &presp) == 0);
        assert(g_dvfs_snap.enc_fmt == k_enc_cases[ci].exp_fmt);
        assert(g_dvfs_snap.enc_w == k_enc_cases[ci].w);
        assert(g_dvfs_snap.enc_h == k_enc_cases[ci].h);
        assert(g_dvfs_snap.enc_fps == k_enc_cases[ci].fps);
        assert(g_dvfs_snap.enc_boost == k_enc_cases[ci].exp_boost);

        close(in_fd); close(out_fd);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 5. F5 P0-2 DMTA v4 fingerprint cache skips redundant whole-buffer DMA_BUF_IOCTL_SYNC */
    {
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_AVC;
        cr.is_encoder = 0u;
        cr.width = 256u;
        cr.height = 144u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t sb = 256u, sh = 144u;
        uint32_t pix = ((sb * sh * 3u / 2u) + 4095u) & ~4095u;
        uint32_t total_sz = pix + 4096u;
        int slot_fds[4] = { -1, -1, -1, -1 };
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        uint32_t hdr[2] = { 0x444D5441u, 4u };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, total_sz, &slot_fds[i], NULL) == 0);
            assert(pwrite(slot_fds[i], hdr, sizeof(hdr), (off_t)pix) == (ssize_t)sizeof(hdr));
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = pix;
            rr.stride_bytes = sb; rr.chroma_stride = sb; rr.slice_height = sh;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, slot_fds[i]) == 0);
            g_dmta_watch_fds[i] = sess->ext_out_pool[i].local_fd;
        }
        g_dmta_sync_cnt = 0u;

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 256u, 144u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u;
        pr.in_bytes_used = (uint32_t)au_len;

        /* Warmup pass (frames 0..3 held across all 4 slots): each slot writes & syncs DMTA ONCE (4*2=8 ioctls) */
        sess->dec_vui_present = 1u;
        sess->dec_vui_primaries = 1u;
        sess->dec_vui_transfer = 1u;
        sess->dec_vui_matrix = 1u;
        struct dijun_vpu_process_resp_v2 held[4];
        for (int fi = 0; fi < 4; fi++) {
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &held[fi]) == 0);
            assert(held[fi].out_bytes_written > 0u && (held[fi].out_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
        }
        assert(g_dmta_sync_cnt == 8u);
        for (int fi = 0; fi < 4; fi++) {
            assert(dijun_vpu_hw_return_out_buf(sess, held[fi].out_pool_gen, held[fi].out_buf_id) == 0);
        }

        /* Steady-state pass (frames 4..7 with identical metadata across all 4 slots): ZERO redundant DMTA syncs! */
        for (int fi = 0; fi < 4; fi++) {
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &held[fi]) == 0);
            assert(held[fi].out_bytes_written > 0u && (held[fi].out_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
        }
        assert(g_dmta_sync_cnt == 8u);
        for (int fi = 0; fi < 4; fi++) {
            assert(dijun_vpu_hw_return_out_buf(sess, held[fi].out_pool_gen, held[fi].out_buf_id) == 0);
        }

        /* Frame 8 after HDR metadata change: MUST rewrite & sync DMTA (+2 ioctls -> 10) */
        sess->dec_vui_primaries = 9u;
        sess->dec_vui_transfer = 18u;
        sess->dec_hdr_type = 2u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u);
        assert(g_dmta_sync_cnt == 10u);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        for (int i = 0; i < 4; i++) { g_dmta_watch_fds[i] = -1; close(slot_fds[i]); }
        close(in_fd);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    printf("PASS [MOD03-R2-T7] F5 VDEC/VENC DVFS fields (4K60/8K30) + DMTA fingerprint skip + P1-1 scratch reuse\n");
}

/* F6-1: 864B (0x360) zero-padded PP buffer array verifier */
static uint32_t g_f6_add_buf_calls = 0u;
static uint32_t g_f6_set_out_calls = 0u;
static uint32_t g_f6_force_internal_dpb_cnt = 0u;

static void mod03_assert_864b_zero_pad(const void *buf)
{
    assert(buf != NULL);
    const uint8_t *p = (const uint8_t *)buf;
    /* Touch all 864 bytes so ASan catches any stack/heap buffer < 0x360 immediately */
    uint8_t acc = 0u;
    for (size_t i = 0u; i < DIJUN_VCDEC_PP_BUF_STRIDE_BYTES; i++) {
        acc ^= p[i];
    }
    (void)acc;
    for (size_t i = DIJUN_VCDEC_PP_BUF_STRIDE_BYTES; i < DIJUN_VCDEC_PP_BUF_ARRAY_BYTES; i++) {
        assert(p[i] == 0u);
    }
}

static int32_t mod03_f6_wrap_set_out_buf_info(void *inst, struct dijun_dwl_linear_mem *buf, const void *fmt_info)
{
    mod03_assert_864b_zero_pad(buf);
    g_f6_set_out_calls++;
    return mock_vcdec_set_out_buf_info(inst, buf, fmt_info);
}

static int32_t mod03_f6_wrap_add_buffer(void *inst, struct dijun_dwl_linear_mem *buf)
{
    mod03_assert_864b_zero_pad(buf);
    g_f6_add_buf_calls++;
    return mock_vcdec_add_buffer(inst, buf);
}

static int32_t mod03_f6_wrap_get_buf_info(void *inst, void *buf_info)
{
    int32_t rc = mock_vcdec_get_buf_info(inst, buf_info);
    if (rc == 0 && g_f6_force_internal_dpb_cnt > 0u) {
        uint64_t sz64 = 256ULL * 144ULL * 3ULL / 2ULL;
        uint32_t n = g_f6_force_internal_dpb_cnt;
        memcpy((uint8_t *)buf_info + 0x00u, &sz64, 8u);
        memcpy((uint8_t *)buf_info + 0x08u, &n, 4u);
    }
    return rc;
}

static void test_ext_pool_add_buffer_864b_zero_padding(void)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcdec_set_out_buf_info = mod03_f6_wrap_set_out_buf_info;
    hops.vcdec_add_buffer = mod03_f6_wrap_add_buffer;
    hops.vcdec_get_buf_info = mod03_f6_wrap_get_buf_info;
    g_f6_add_buf_calls = 0u;
    g_f6_set_out_calls = 0u;
    g_f6_force_internal_dpb_cnt = 0u;

    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    /* Path 1 & 2: ext_pool pre-register (feed_registered_to_dec) + live register (reg_out_buf) */
    {
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 0u;
        cr.width = 256u;
        cr.height = 144u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t sz = 256u * 192u * 3u / 2u;
        int fds[5] = { -1, -1, -1, -1, -1 };
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        for (int i = 0; i < 5; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz, &fds[i], NULL) == 0);
        }

        /* Pre-register 4 slots BEFORE HDRS_RDY -> fed via dijun_vpu_hw_mem_feed_registered_to_dec */
        for (int i = 0; i < 4; i++) {
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 192u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 256u, 144u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.in_bytes_used = (uint32_t)au_len;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
        assert(g_f6_add_buf_calls >= 4u);
        assert(g_f6_set_out_calls >= 4u);

        /* Register 5th slot AFTER hw_dec_info_set == 1 -> direct path inside dijun_vpu_hw_reg_out_buf */
        uint32_t prev_add = g_f6_add_buf_calls;
        uint32_t prev_set = g_f6_set_out_calls;
        struct dijun_vpu_reg_buf_req rr5;
        memset(&rr5, 0, sizeof(rr5));
        rr5.pool_gen = 1u; rr5.buf_id = 5u; rr5.size = sz;
        rr5.stride_bytes = 256u; rr5.chroma_stride = 256u; rr5.slice_height = 192u;
        rr5.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(sess, &rr5, fds[4]) == 0);
        assert(g_f6_add_buf_calls == prev_add + 1u);
        assert(g_f6_set_out_calls == prev_set + 1u);

        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);
        close(in_fd);
        for (int i = 0; i < 5; i++) close(fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* Path 3: internal DPB supply_internal_dpb_buffers with num_bufs=20 (idx >= 15 edge case under ASan!) */
    {
        g_f6_force_internal_dpb_cnt = 20u;
        uint32_t prev_add = g_f6_add_buf_calls;
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9;
        cr.is_encoder = 0u;
        cr.width = 256u;
        cr.height = 144u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        int in_fd = -1, out_fd = -1;
        uint32_t out_sz = 256u * 144u * 3u / 2u + 4096u;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, out_sz, &out_fd, NULL) == 0);
        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_VP9, 256u, 144u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u;
        pr.in_bytes_used = (uint32_t)au_len;
        pr.out_capacity = out_sz;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, out_fd, &presp) == 0);
        assert(presp.out_bytes_written > 0u);
        assert(g_f6_add_buf_calls >= prev_add + 20u);

        g_f6_force_internal_dpb_cnt = 0u;
        close(in_fd); close(out_fd);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    printf("PASS [MOD03-R2-T8] F6-1 864B (0x360) zero-padded PP buffer array across ext_pool + internal DPB (n=20)\n");
}

/* F6-2 & F6-3: chroma_ba -> out_slice_height (1080 vs 1088 vs 0) + res_chg_pkt replay zero drop / zero slot leak */
static int g_f62_chroma_mode = 0; /* 0=compact 1080, 1=padded 1088, 2=zero fallback */

static int32_t mod03_f62_wrap_next_pic(void *inst, void *pic_ptr, uint32_t eos)
{
    int32_t rc = mock_vcdec_next_picture(inst, pic_ptr, eos);
    if (rc == DIJUN_VCDEC_PIC_RDY) {
        uint8_t *p = (uint8_t *)pic_ptr;
        uint64_t luma_ba = 0u;
        uint32_t stride = 0u;
        memcpy(&luma_ba, p + DIJUN_VCDEC_PIC_OFF_LUMA_BA, 8u);
        memcpy(&stride, p + DIJUN_VCDEC_PIC_OFF_STRIDE, 4u);
        uint64_t cba = 0u;
        if (g_f62_chroma_mode == 0) {
            cba = luma_ba + (uint64_t)stride * 1080ULL;
        } else if (g_f62_chroma_mode == 1) {
            cba = luma_ba + (uint64_t)stride * 1088ULL;
        } else {
            cba = 0ULL;
        }
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_BA, &cba, 8u);
    }
    return rc;
}

static void test_ext_pool_chroma_ba_and_stash_replay(void)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcdec_next_picture = mod03_f62_wrap_next_pic;

    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    /* Part A: F6-2 exact out_slice_height derived from (chroma_ba - luma_ba) / stride */
    {
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 0u;
        cr.width = 1920u;
        cr.height = 1080u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t sb = 1920u, reg_sh = 1088u;
        uint32_t sz = sb * reg_sh * 3u / 2u; /* 3,133,440 B */
        int fds[4] = { -1, -1, -1, -1 };
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz, &fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
            rr.stride_bytes = sb; rr.chroma_stride = sb; rr.slice_height = reg_sh;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 1920u, 1080u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1920u; pr.height = 1080u; pr.in_bytes_used = (uint32_t)au_len;
        struct dijun_vpu_process_resp_v2 presp;

        static const uint32_t k_exp_sh[3] = { 1080u, 1088u, 1080u };
        for (int mode = 0; mode < 3; mode++) {
            g_f62_chroma_mode = mode;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
            assert(presp.out_bytes_written > 0u);
            assert((presp.out_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
            assert(presp.out_stride_bytes == 1920u);
            assert(presp.out_slice_height == k_exp_sh[mode]);
            assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);
        }

        close(in_fd);
        for (int i = 0; i < 4; i++) close(fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* Part B: F6-3 stashed packet replay on incoming new packet: 0 dropped frames & 0 leaked slots */
    {
        hw.hw_ops.vcdec_next_picture = mock_vcdec_next_picture;
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_AVC;
        cr.is_encoder = 0u;
        cr.width = 256u;
        cr.height = 144u;
        cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t sz = 256u * 160u * 3u / 2u;
        int fds[4] = { -1, -1, -1, -1 };
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz, &fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 256u, 144u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        struct dijun_vpu_process_resp_v2 held[4], r_miss, r_replay, r_drain, r_eos;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.in_bytes_used = (uint32_t)au_len;

        /* Exhaust all 4 slots (frames 0..3 held by client) */
        for (int i = 0; i < 4; i++) {
            pr.timestamp_us = (int64_t)(i + 1) * 10000;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &held[i]) == 0);
            assert(held[i].out_bytes_written > 0u && held[i].out_buf_id != 0u);
        }

        /* Frame 4 arrives while 0 slots available -> EXT_BUF_MISS stashes Frame 4 (pts=50000) */
        pr.timestamp_us = 50000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &r_miss) == 0);
        assert(r_miss.out_bytes_written == 0u);
        assert((r_miss.out_flags & DIJUN_VPU_FLAG_EXT_BUF_MISS) != 0u);
        assert(sess->res_chg_pkt != NULL);

        /* Client returns all 4 held slots, then submits Frame 5 (pts=60000) */
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_hw_return_out_buf(sess, held[i].out_pool_gen, held[i].out_buf_id) == 0);
        }

        pr.timestamp_us = 60000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &r_replay) == 0);
        /* F6-3: MUST return stashed Frame 4 (pts=50000), flag MORE_OUTPUT, and stash Frame 5 (pts=60000) */
        assert(r_replay.out_bytes_written > 0u && r_replay.out_buf_id != 0u);
        assert(r_replay.timestamp_us == 50000);
        assert((r_replay.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) != 0u);
        assert(sess->res_chg_pkt != NULL && sess->res_chg_pkt_pts == 60000);
        /* Verify ONLY 1 slot is owned by client (NO second leaked slot!) */
        uint32_t owned_cnt = 0u;
        for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
            if (sess->ext_out_pool[i].state == EXT_BUF_OWNED_BY_CLIENT) owned_cnt++;
        }
        assert(owned_cnt == 1u);
        assert(dijun_vpu_hw_return_out_buf(sess, r_replay.out_pool_gen, r_replay.out_buf_id) == 0);

        /* Drain replays stashed Frame 5 (pts=60000) cleanly with ZERO frame drops! */
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.flags = DIJUN_VPU_FLAG_EOS;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &pr, -1, &r_drain) == 0);
        assert(r_drain.out_bytes_written > 0u && r_drain.out_buf_id != 0u);
        assert(r_drain.timestamp_us == 60000);
        assert(dijun_vpu_hw_return_out_buf(sess, r_drain.out_pool_gen, r_drain.out_buf_id) == 0);

        /* Final EOS drain returns EOS and 0 slots remain owned by client */
        assert(dijun_vpu_hw_dec_drain_eos(sess, &pr, -1, &r_eos) == 0);
        assert((r_eos.out_flags & DIJUN_VPU_FLAG_EOS) != 0u);
        for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
            assert(sess->ext_out_pool[i].state != EXT_BUF_OWNED_BY_CLIENT);
        }

        close(in_fd);
        for (int i = 0; i < 4; i++) close(fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    printf("PASS [MOD03-R2-T9] F6-2 chroma_ba out_slice_height (1080/1088/fallback) + F6-3 stash replay 0-drop 0-leak\n");
}

/* ---- R3 New Host Unit Tests (MOD03-R3-T10 .. MOD03-R3-T14) ---- */

static uint32_t g_r3_t10_chroma_sh = 1088u;

static int32_t mod03_r3_t10_wrap_next_pic(void *inst, void *pic_ptr, uint32_t eos)
{
    int32_t rc = mock_vcdec_next_picture(inst, pic_ptr, eos);
    if (rc == DIJUN_VCDEC_PIC_RDY) {
        uint8_t *p = (uint8_t *)pic_ptr;
        uint64_t luma_ba = 0u;
        uint32_t stride = 0u;
        memcpy(&luma_ba, p + DIJUN_VCDEC_PIC_OFF_LUMA_BA, 8u);
        memcpy(&stride, p + DIJUN_VCDEC_PIC_OFF_STRIDE, 4u);
        uint32_t sh = __atomic_load_n(&g_r3_t10_chroma_sh, __ATOMIC_ACQUIRE);
        uint64_t cba = luma_ba + (uint64_t)stride * (uint64_t)sh;
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_BA, &cba, 8u);
    }
    return rc;
}

static void test_mod03_r3_t10_h264_1088_filled_bytes_and_slice_h(const char *omx_so)
{
    char sock_path[128];
    mod03_build_sock_path(sock_path, sizeof(sock_path), "r3_t10");
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);

    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);
    srv.srv.hw.hw_ops.vcdec_next_picture = mod03_r3_t10_wrap_next_pic;

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

    struct mod03_omx_waiter w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

    /* 1. H.264 1080p: initial nSliceHeight==1088, HW out_slice_height==1088 -> nFilledLen==3,133,440 B */
    {
        __atomic_store_n(&g_r3_t10_chroma_sh, 1088u, __ATOMIC_RELEASE);
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1920u;
            pd.video.nFrameHeight = 1080u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        /* MOD04-R4: Linear decoder defaults to compact nSliceHeight==1080 (PPU0 compact crop)
         * while reserving full align16 backing (3,133,440 B) and syncing dynamically to 1088
         * whenever HW emits uncropped out_slice_height==1088 (e.g. interlaced fallback)! */
        assert(pd.video.nSliceHeight == 1080u);
        assert(pd.nBufferSize >= 3133440u);

        int32_t in_fd = -1;
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
            assert(out_h[i]->nAllocLen == 3133440u);
        }

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1920u, 1080u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        for (int i = 0; i < 12; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)au_len;
        in_h->nTimeStamp = 33333; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 1u || w.ebd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        assert(w.fbd_lens[0] == 3133440u); /* 1920 * 1088 * 3 / 2, NOT 3,110,400! */
        pthread_mutex_unlock(&w.mu);

        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.nSliceHeight == 1088u);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
    }

    /* 2. HEVC 1080p: initial nSliceHeight==1080 ((1080+7)&~7), dynamically updates if HW reports 1088 */
    {
        memset(&w.cur_state, 0, sizeof(w.cur_state));
        w.ebd_count = w.fbd_count = w.err_count = 0u;
        __atomic_store_n(&g_r3_t10_chroma_sh, 1080u, __ATOMIC_RELEASE);

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1920u;
            pd.video.nFrameHeight = 1080u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.nSliceHeight == 1080u); /* HEVC 8-row alignment */

        int32_t in_fd = -1;
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 1920u, 1080u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        for (int i = 0; i < 12; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)au_len;
        in_h->nTimeStamp = 16666; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 1u || w.ebd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && w.fbd_lens[0] == 3110400u);
        pthread_mutex_unlock(&w.mu);

        /* Frame 2: HW reports out_slice_height == 1088 -> nSliceHeight refreshes to 1088 and nFilledLen == 3,133,440 */
        __atomic_store_n(&g_r3_t10_chroma_sh, 1088u, __ATOMIC_RELEASE);
        in_h->nTimeStamp = 33333; in_h->nFlags = OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 2u || w.ebd_count < 2u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && w.fbd_lens[1] == 3133440u);
        pthread_mutex_unlock(&w.mu);

        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.nSliceHeight == 1088u);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
    }

    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    unsetenv("DIJUN_VPU_SOCKET");
    printf("PASS [MOD03-R3-T10] H.264 1080p out_slice_height=1088 -> nFilledLen=3,133,440 B + AVC(16)/HEVC(8) nSliceHeight sync\n");
}

static void test_mod03_r3_t11_ext_pool_first_frame_10bit_p010_upgrade(void)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);

    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    /* Create 8-bit NV12 ext_pool HEVC session (typical 3rd-party App without pre-configured P010) */
    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr.is_encoder = 0u;
    cr.width = 256u;
    cr.height = 144u;
    cr.fps = 60u;
    cr.color_format = DIJUN_VPU_FMT_NV12;
    cr.bit_depth = 8u;
    cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
    struct dijun_vpu_create_resp_v2 cresp;
    struct dijun_vpu_hw_session *sess = NULL;
    assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
    assert(sess->hw_dec_hdrs_ready == 0);
    assert(sess->ext_pool_mode == 1);

    uint32_t nv12_sz = 256u * 160u * 3u / 2u;
    int nv12_fds[4] = { -1, -1, -1, -1 };
    for (int i = 0; i < 4; i++) {
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, nv12_sz, &nv12_fds[i], NULL) == 0);
        struct dijun_vpu_reg_buf_req rr;
        memset(&rr, 0, sizeof(rr));
        rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = nv12_sz;
        rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
        rr.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(sess, &rr, nv12_fds[i]) == 0);
    }

    /* Frame 0: 10-bit HEVC Main10 SPS (DJV2 bit_depth=10) + PPS + IDR while hw_dec_hdrs_ready == 0 */
    uint8_t au10[96];
    memset(au10, 0, sizeof(au10));
    static const uint8_t k_hevc10_au[] = {
        0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x01u, 0x0cu, 0x01u,
        0x00u, 0x00u, 0x00u, 0x01u, 0x42u, 0x01u,
        'D', 'J', 'V', '2', 0x01u, 0x00u, 0x00u, 0x90u, 10u, 0x00u, 0x00u,
        0x00u, 0x00u, 0x00u, 0x01u, 0x44u, 0x01u, 0xc0u, 0xf2u,
        0x00u, 0x00u, 0x00u, 0x01u, 0x26u, 0x01u, 0xafu, 0x00u
    };
    memcpy(au10, k_hevc10_au, sizeof(k_hevc10_au));
    int in_fd = -1;
    assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
    assert(pwrite(in_fd, au10, sizeof(k_hevc10_au), 0) == (ssize_t)sizeof(k_hevc10_au));

    struct dijun_vpu_process_req_v2 pr;
    memset(&pr, 0, sizeof(pr));
    pr.width = 256u; pr.height = 144u;
    pr.in_bytes_used = (uint32_t)sizeof(k_hevc10_au);
    pr.timestamp_us = 10000;
    struct dijun_vpu_process_resp_v2 presp;
    assert(sess->hw_dec_hdrs_ready == 0);
    assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
    assert(presp.out_bytes_written == 0u);
    assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
    assert((presp.out_flags & DIJUN_VPU_FLAG_NEED_MORE_INPUT) != 0u);
    assert(presp.out_color_format == DIJUN_VPU_FMT_P010);
    assert(sess->ext_color_format == DIJUN_VPU_FMT_P010);
    assert(sess->res_chg_pkt != NULL);
    assert(sess->ext_fallback_active == 0);

    /* Complete 4-step P010 pool upgrade: unreg 8-bit gen=1 -> register P010 gen=2 -> drain replays Frame 0 in zero-copy P010! */
    assert(dijun_vpu_hw_unreg_out_pool(sess, 1u) == 4);
    uint32_t p010_sb = dijun_vpu_aligned_stride_bytes(256u, DIJUN_VPU_FMT_P010); /* 512 */
    uint32_t p010_sz = p010_sb * 160u * 3u / 2u;
    int p010_fds[4] = { -1, -1, -1, -1 };
    for (int i = 0; i < 4; i++) {
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, p010_sz, &p010_fds[i], NULL) == 0);
        struct dijun_vpu_reg_buf_req rr;
        memset(&rr, 0, sizeof(rr));
        rr.pool_gen = 2u; rr.buf_id = (uint32_t)(i + 1); rr.size = p010_sz;
        rr.stride_bytes = p010_sb; rr.chroma_stride = p010_sb; rr.slice_height = 160u;
        rr.color_format = DIJUN_VPU_FMT_P010;
        assert(dijun_vpu_hw_reg_out_buf(sess, &rr, p010_fds[i]) == 0);
    }

    struct dijun_vpu_process_req_v2 dr;
    memset(&dr, 0, sizeof(dr));
    dr.width = 256u; dr.height = 144u; dr.flags = DIJUN_VPU_FLAG_EOS;
    struct dijun_vpu_process_resp_v2 dresp;
    assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &dresp) == 0);
    assert(dresp.out_bytes_written > 0u);
    assert(dresp.out_pool_gen == 2u && dresp.out_buf_id >= 1u && dresp.out_buf_id <= 4u);
    assert(dresp.out_color_format == DIJUN_VPU_FMT_P010);
    assert((dresp.out_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
    assert((dresp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
    assert(dresp.timestamp_us == 10000);
    assert(sess->ext_fallback_active == 0);
    assert(dijun_vpu_hw_return_out_buf(sess, dresp.out_pool_gen, dresp.out_buf_id) == 0);

    close(in_fd);
    for (int i = 0; i < 4; i++) { close(nv12_fds[i]); close(p010_fds[i]); }
    dijun_vpu_hw_session_destroy(&hw, sess);
    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    printf("PASS [MOD03-R3-T11] ext_pool first-frame 10-bit (hw_dec_hdrs_ready==0) -> immediate RES_CHANGED|P010 zero-copy upgrade\n");
}

/* R3-3 PENDING_FLUSH test hooks */
static int      g_r3_t12_mode = 0; /* 1 = -3 HDRS_RDY_MARKER sentinel, 2 = pending PIC_RDY */
static uint32_t g_r3_t12_pf_injected = 0u;
static uint32_t g_r3_t12_sentinel_popped = 0u;
static uint32_t g_r3_t12_pic_consumed_cnt = 0u;
static int      g_r3_t12_sentinel_pending = 0;

static int32_t mod03_r3_t12_wrap_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (g_r3_t12_mode == 1 && di && di->hdrs_reported && di->info_set && g_r3_t12_pf_injected == 0u) {
        g_r3_t12_pf_injected = 1u;
        g_r3_t12_sentinel_pending = 1;
        return DIJUN_VCDEC_PENDING_FLUSH;
    }
    if (g_r3_t12_mode == 2 && di && di->ready_cnt > 0u && g_r3_t12_pf_injected == 0u) {
        g_r3_t12_pf_injected = 1u;
        return DIJUN_VCDEC_PENDING_FLUSH;
    }
    return mock_vcdec_decode(inst, out_ptr, in_ptr);
}

static int32_t mod03_r3_t12_wrap_next_pic(void *inst, void *pic_ptr, uint32_t eos)
{
    if (g_r3_t12_mode == 1 && g_r3_t12_sentinel_pending) {
        g_r3_t12_sentinel_pending = 0;
        g_r3_t12_sentinel_popped++;
        return -3; /* OS4 libvpudec.so HDRS_RDY_MARKER (-3) sentinel popped from fifo_display! */
    }
    if (g_r3_t12_mode == 2 && eos == 0u && g_r3_t12_pf_injected == 1u) {
        /* Release held f_prev when PENDING_FLUSH drains fifo_display! */
        struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
        if (di) di->reorder_hold_target = 0u;
    }
    return mock_vcdec_next_picture(inst, pic_ptr, eos);
}

static int32_t mod03_r3_t12_wrap_pic_consumed(void *inst, void *pic_ptr)
{
    g_r3_t12_pic_consumed_cnt++;
    return mock_vcdec_pic_consumed(inst, pic_ptr);
}

static void test_mod03_r3_t12_ext_pool_pending_flush_sentinel_and_pic_rdy(void)
{
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcdec_decode = mod03_r3_t12_wrap_decode;
    hops.vcdec_next_picture = mod03_r3_t12_wrap_next_pic;
    hops.vcdec_pic_consumed = mod03_r3_t12_wrap_pic_consumed;

    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    /* Part A: VP9 ext_pool_mode==1 encounters PENDING_FLUSH with -3 HDRS_RDY_MARKER sentinel ->
     * pops sentinel via vcdec_next_picture(0) and immediately retries & decodes f0! */
    {
        g_r3_t12_mode = 1;
        g_r3_t12_pf_injected = 0u;
        g_r3_t12_sentinel_popped = 0u;
        g_r3_t12_pic_consumed_cnt = 0u;
        g_r3_t12_sentinel_pending = 0;

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9;
        cr.is_encoder = 0u;
        cr.width = 256u; cr.height = 144u; cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t sz = 256u * 192u * 3u / 2u;
        int fds[10];
        for (int i = 0; i < 10; i++) {
            fds[i] = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz, &fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 192u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds[i]) == 0);
        }
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        uint8_t au[64];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_VP9, 256u, 144u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.in_bytes_used = (uint32_t)au_len;
        pr.timestamp_us = 11111;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(g_r3_t12_pf_injected == 1u);
        assert(g_r3_t12_sentinel_popped == 1u);
        assert(g_r3_t12_pic_consumed_cnt == 0u);
        assert(presp.out_bytes_written > 0u);
        assert(presp.timestamp_us == 11111);
        assert((presp.out_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        close(in_fd);
        for (int i = 0; i < 10; i++) close(fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* Part B: ext_pool_mode==1 PENDING_FLUSH with real PIC_RDY waiting -> lossless eos_peek_pic + stash AU,
     * ZERO premature pic_consumed, ZERO dropped frames, ZERO leaked slots! */
    {
        g_r3_t12_mode = 2;
        g_r3_t12_pf_injected = 0u;
        g_r3_t12_pic_consumed_cnt = 0u;

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 0u;
        cr.width = 256u; cr.height = 144u; cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t sz = 256u * 192u * 3u / 2u;
        int fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz, &fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 192u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds[i]) == 0);
        }

        int in_fd0 = -1, in_fd1 = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd0, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd1, NULL) == 0);
        uint8_t au0[128], au1[128];
        /* f0 (pts=10000): held inside mock fifo_display via reorder_hold_target=2 */
        size_t n0 = build_djv2_hevc_au(au0, 256u, 144u, 1, 1u, 2u, NULL, 0u);
        size_t n1 = build_djv2_hevc_au(au1, 256u, 144u, 0, 0u, 0u, NULL, 0u);
        assert(pwrite(in_fd0, au0, n0, 0) == (ssize_t)n0);
        assert(pwrite(in_fd1, au1, n1, 0) == (ssize_t)n1);

        struct dijun_vpu_process_req_v2 pr;
        struct dijun_vpu_process_resp_v2 r0, r1, r2, reos;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.in_bytes_used = (uint32_t)n0; pr.timestamp_us = 10000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd0, -1, &r0) == 0);
        assert(r0.out_bytes_written == 0u && (r0.out_flags & DIJUN_VPU_FLAG_NEED_MORE_INPUT) != 0u);

        /* f1 (keyframe f30, pts=30000, EOS): hits PENDING_FLUSH -> emits held f0 (pts=10000) with MORE_OUTPUT,
         * ZERO premature pic_consumed, stashes f30 in sess->res_chg_pkt! */
        pr.in_bytes_used = (uint32_t)n1; pr.timestamp_us = 30000; pr.flags = DIJUN_VPU_FLAG_EOS;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd1, -1, &r1) == 0);
        assert(g_r3_t12_pf_injected == 1u);
        assert(g_r3_t12_pic_consumed_cnt == 0u); /* NEVER prematurely called pic_consumed! */
        assert(r1.out_bytes_written > 0u && r1.timestamp_us == 10000);
        assert((r1.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) != 0u);
        assert((r1.out_flags & DIJUN_VPU_FLAG_EOS) == 0u);
        assert(sess->res_chg_pkt != NULL && sess->res_chg_pkt_pts == 30000);
        assert(dijun_vpu_hw_return_out_buf(sess, r1.out_pool_gen, r1.out_buf_id) == 0);
        assert(g_r3_t12_pic_consumed_cnt == 1u);

        /* Drain replays stashed f30 (pts=30000) cleanly with EOS! */
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.flags = DIJUN_VPU_FLAG_EOS;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &pr, -1, &r2) == 0);
        assert(r2.out_bytes_written > 0u && r2.timestamp_us == 30000);
        assert(dijun_vpu_hw_return_out_buf(sess, r2.out_pool_gen, r2.out_buf_id) == 0);
        if ((r2.out_flags & DIJUN_VPU_FLAG_EOS) == 0u) {
            assert(dijun_vpu_hw_dec_drain_eos(sess, &pr, -1, &reos) == 0);
            assert((reos.out_flags & DIJUN_VPU_FLAG_EOS) != 0u);
        }
        for (uint32_t i = 0u; i < DIJUN_VPU_MAX_EXT_OUT_BUFS; i++) {
            assert(sess->ext_out_pool[i].state != EXT_BUF_OWNED_BY_CLIENT);
        }

        close(in_fd0); close(in_fd1);
        for (int i = 0; i < 4; i++) close(fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    g_r3_t12_mode = 0;
    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    printf("PASS [MOD03-R3-T12] ext_pool PENDING_FLUSH -3 sentinel retry + PIC_RDY eos_peek_pic/stash 0-drop 0-leak\n");
}

/* R3.1-F7 8K zero-copy input IOVA LRU reuse + no prefetch_defer + fallback spy hooks */
static uint64_t g_r3_t13_dec_bas[16];
static uint8_t  g_r3_t13_dec_boost[16];
static uint8_t  g_r3_t13_dec_secure[16];
static uint32_t g_r3_t13_dec_cnt = 0u;
static uint32_t g_r3_t13_next_pic_cnt = 0u;
static uint32_t g_r3_t13_in_map_cnt = 0u;
static uint64_t g_r3_t13_track_in_ino = 0u;
static int      g_r3_t13_fail_in_map = 0;

static int (*g_r3_t13_orig_ioctl)(int, unsigned long, void *) = NULL;

static int mod03_r3_t13_wrap_ioctl(int fd, unsigned long req, void *arg)
{
    if (req == DIJUN_VPU_MEMMAP_IOVA && arg) {
        const struct dijun_vpu_dma_buf *d = (const struct dijun_vpu_dma_buf *)arg;
        uint64_t ino = mod03_fd_ino(d->fd);
        if (ino != 0u && ino == __atomic_load_n(&g_r3_t13_track_in_ino, __ATOMIC_ACQUIRE)) {
            if (__atomic_load_n(&g_r3_t13_fail_in_map, __ATOMIC_ACQUIRE)) {
                errno = EOPNOTSUPP;
                return -1;
            }
            __atomic_fetch_add(&g_r3_t13_in_map_cnt, 1u, __ATOMIC_RELAXED);
        }
    }
    return g_r3_t13_orig_ioctl(fd, req, arg);
}

static int32_t mod03_r3_t13_wrap_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    const uint8_t *din = (const uint8_t *)in_ptr;
    int32_t rc = mock_vcdec_decode(inst, out_ptr, in_ptr);
    if (rc == DIJUN_VCDEC_PIC_DECODED && g_r3_t13_dec_cnt < 16u) {
        uint64_t ba = 0u;
        memcpy(&ba, din + 0x20u, 8u);
        g_r3_t13_dec_bas[g_r3_t13_dec_cnt] = ba;
        g_r3_t13_dec_boost[g_r3_t13_dec_cnt] = din[DIJUN_VCDEC_IN_OFF_BOOST];
        g_r3_t13_dec_secure[g_r3_t13_dec_cnt] = din[DIJUN_VCDEC_IN_OFF_SECURE];
        g_r3_t13_dec_cnt++;
    }
    return rc;
}

static int32_t mod03_r3_t13_wrap_next_pic(void *inst, void *pic_ptr, uint32_t eos)
{
    g_r3_t13_next_pic_cnt++;
    return mock_vcdec_next_picture(inst, pic_ptr, eos);
}

static void test_mod03_r3_t13_4k_pingpong_prefetch_secure0_and_omx_need_more(const char *omx_so)
{
    int base_fds = count_open_fds();

    /* Part A: R3.1-F7 8K (7680x4320):
     *   1. No mc_enable==0 prefetch_defer -> f0 emits immediately on first call!
     *   2. Large 427 KB 8K bitstream reuses cached input IOVA (1 MEMMAP_IOVA across 6 frames).
     *   3. Unaligned offset, need_prepend, and MEMMAP_IOVA failure seamlessly fall back to hw_dec_strm_mem. */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        g_r3_t13_orig_ioctl = sops.ioctl_fn;
        sops.ioctl_fn = mod03_r3_t13_wrap_ioctl;
        hops.vcdec_decode = mod03_r3_t13_wrap_decode;
        hops.vcdec_next_picture = mod03_r3_t13_wrap_next_pic;
        g_r3_t13_dec_cnt = 0u;
        g_r3_t13_next_pic_cnt = 0u;
        __atomic_store_n(&g_r3_t13_in_map_cnt, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r3_t13_fail_in_map, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r3_t13_track_in_ino, 0u, __ATOMIC_RELEASE);
        memset(g_r3_t13_dec_bas, 0, sizeof(g_r3_t13_dec_bas));

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 0u;
        cr.width = 7680u; cr.height = 4320u; cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        assert(sess->hw_dec_strm_mem[0].bus_address != 0u &&
               sess->hw_dec_strm_mem[1].bus_address != 0u &&
               sess->hw_dec_strm_mem[0].bus_address != sess->hw_dec_strm_mem[1].bus_address);

        const uint32_t SZ_8K = 7680u * 4352u * 3u / 2u;
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, SZ_8K, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = SZ_8K;
            rr.stride_bytes = 7680u; rr.chroma_stride = 7680u; rr.slice_height = 4352u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }

        const uint32_t BIG_8K_AU = 427u * 1024u;
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, BIG_8K_AU + 4096u, &in_fd, NULL) == 0);
        __atomic_store_n(&g_r3_t13_track_in_ino, mod03_fd_ino(in_fd), __ATOMIC_RELEASE);
        uint8_t *big_au = (uint8_t *)calloc(1u, BIG_8K_AU + 64u);
        assert(big_au != NULL);
        size_t au_hdr_len = 0u;
        mod03_write_djv2_au(big_au, 128u, DIJUN_VPU_CODEC_HEVC, 7680u, 4320u, &au_hdr_len);
        assert(pwrite(in_fd, big_au, BIG_8K_AU, 0) == (ssize_t)BIG_8K_AU);

        const int N = 6;
        for (int i = 0; i < N; i++) {
            struct dijun_vpu_process_req_v2 pr;
            memset(&pr, 0, sizeof(pr));
            pr.width = 7680u; pr.height = 4320u;
            pr.in_bytes_used = BIG_8K_AU;
            pr.timestamp_us = (int64_t)(i + 1) * 1000;
            struct dijun_vpu_process_resp_v2 presp;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
            /* R3.1-F7: No prefetch_defer -> EVERY frame including f0 emits immediately! */
            assert(presp.out_bytes_written > 0u);
            assert((presp.out_flags & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
            assert(presp.timestamp_us == (int64_t)(i + 1) * 1000);
            assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);
        }
        assert(g_r3_t13_next_pic_cnt == (uint32_t)N);
        assert(g_r3_t13_dec_cnt == (uint32_t)N);
        /* Input DMA-BUF IOVA mapped ONCE and reused via LRU cache for all 6 frames! */
        assert(__atomic_load_n(&g_r3_t13_in_map_cnt, __ATOMIC_ACQUIRE) == 1u);
        for (int i = 0; i < N; i++) {
            assert(g_r3_t13_dec_bas[i] != 0u);
            assert(g_r3_t13_dec_bas[i] == g_r3_t13_dec_bas[0]);
            assert(g_r3_t13_dec_bas[i] != sess->hw_dec_strm_mem[0].bus_address);
            assert(g_r3_t13_dec_bas[i] != sess->hw_dec_strm_mem[1].bus_address);
            assert(g_r3_t13_dec_boost[i] == 1u);
            assert(g_r3_t13_dec_secure[i] == 0u);
        }

        /* Fallback 1: unaligned in_offset (4) falls back cleanly to hw_dec_strm_mem copy */
        assert(pwrite(in_fd, big_au, BIG_8K_AU, 4) == (ssize_t)BIG_8K_AU);
        {
            struct dijun_vpu_process_req_v2 pr;
            memset(&pr, 0, sizeof(pr));
            pr.width = 7680u; pr.height = 4320u;
            pr.in_offset = 4u; pr.in_bytes_used = BIG_8K_AU;
            pr.timestamp_us = 7000;
            struct dijun_vpu_process_resp_v2 presp;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
            assert(presp.out_bytes_written > 0u && presp.timestamp_us == 7000);
            assert(g_r3_t13_dec_bas[6] == sess->hw_dec_strm_mem[0].bus_address);
            assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);
        }

        /* Fallback 2: MEMMAP_IOVA failure on new in_fd2 falls back cleanly to hw_dec_strm_mem copy */
        int in_fd2 = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, BIG_8K_AU + 4096u, &in_fd2, NULL) == 0);
        assert(pwrite(in_fd2, big_au, BIG_8K_AU, 0) == (ssize_t)BIG_8K_AU);
        __atomic_store_n(&g_r3_t13_track_in_ino, mod03_fd_ino(in_fd2), __ATOMIC_RELEASE);
        __atomic_store_n(&g_r3_t13_fail_in_map, 1, __ATOMIC_RELEASE);
        {
            struct dijun_vpu_process_req_v2 pr;
            memset(&pr, 0, sizeof(pr));
            pr.width = 7680u; pr.height = 4320u;
            pr.in_bytes_used = BIG_8K_AU;
            pr.timestamp_us = 8000;
            struct dijun_vpu_process_resp_v2 presp;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd2, -1, &presp) == 0);
            assert(presp.out_bytes_written > 0u && presp.timestamp_us == 8000);
            assert(g_r3_t13_dec_bas[7] == sess->hw_dec_strm_mem[1].bus_address);
            assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);
        }

        __atomic_store_n(&g_r3_t13_fail_in_map, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r3_t13_track_in_ino, 0u, __ATOMIC_RELEASE);
        free(big_au);
        close(in_fd2);
        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    /* Part B: Layer B libOMX_Core.z.so 4K ext_pool_mode:
     *   f0..f2 emit immediately (no prefetch_defer) + empty EOS delivers standalone empty EOS FBD! */
    {
        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3_t13");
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

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 3840u;
            pd.video.nFrameHeight = 2160u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fd = -1;
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 3840u, 2160u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        for (int i = 0; i < 12; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }

        /* f0..f2: each emits immediately with nFilledLen > 0 and EOS == 0 */
        for (int fi = 0; fi < 3; fi++) {
            in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)au_len;
            in_h->nTimeStamp = (int64_t)(fi + 1) * 10000;
            in_h->nFlags = (fi == 0) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
            pthread_mutex_lock(&w.mu);
            while (w.ebd_count < (uint32_t)(fi + 1) || w.fbd_count < (uint32_t)(fi + 1)) {
                pthread_cond_wait(&w.cv, &w.mu);
            }
            assert(w.err_count == 0u && w.fbd_lens[fi] > 0u);
            assert((w.fbd_flags[fi] & OMX_BUFFERFLAG_EOS) == 0u);
            pthread_mutex_unlock(&w.mu);
        }

        /* Empty EOS emits a 4th standalone empty EOS buffer (nFilledLen == 0, EOS == 1) */
        in_h->nOffset = 0u; in_h->nFilledLen = 0u;
        in_h->nTimeStamp = 30000; in_h->nFlags = OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 4u || w.fbd_count < 4u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && w.fbd_count == 4u);
        assert(w.fbd_lens[0] > 0u && w.fbd_lens[1] > 0u && w.fbd_lens[2] > 0u);
        assert(w.fbd_lens[3] == 0u && (w.fbd_flags[3] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&w.mu);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.1-T13] 8K no-prefetch_defer + 427KB zero-copy input IOVA LRU reuse & fallback + OMX 3-frame+empty-EOS\n");
}

/* R3.1-F6 RC spy + R3-4A memchr early exit + Layer B DMTA slot dedup */
static uint32_t g_r3_t14_pic_rc = 0u;
static int32_t  g_r3_t14_qp_hdr = 0;
static uint32_t g_r3_t14_qp_max_pb = 0u;
static uint32_t g_r3_t14_qp_max_i = 0u;
static int32_t  g_r3_t14_intra_qp_delta = 0;
static uint32_t g_r3_t14_smooth_psnr = 0u;
static uint32_t g_r3_t14_seed_qmax_pb = 51u;
static uint32_t g_r3_t14_seed_qmax_i = 51u;

static int32_t mod03_r3_t14_wrap_vcenc_get_rc(void *inst, void *cfg)
{
    int32_t rc = mock_vcenc_get_rc(inst, cfg);
    if (rc == 0 && cfg) {
        uint8_t *p = (uint8_t *)cfg;
        uint32_t qpb = __atomic_load_n(&g_r3_t14_seed_qmax_pb, __ATOMIC_ACQUIRE);
        uint32_t qi  = __atomic_load_n(&g_r3_t14_seed_qmax_i, __ATOMIC_ACQUIRE);
        memcpy(p + 0x1cu, &qpb, 4u);
        memcpy(p + 0x24u, &qi, 4u);
    }
    return rc;
}

static int32_t mod03_r3_t14_wrap_vcenc_set_rc(void *inst, const void *cfg)
{
    if (cfg) {
        const uint8_t *p = (const uint8_t *)cfg;
        uint32_t prc = 0u, qmpb = 0u, qmi = 0u, sm = 0u;
        int32_t qph = 0, iqd = 0;
        memcpy(&prc, p + 0x04u, 4u);
        memcpy(&qph, p + 0x14u, 4u);
        memcpy(&qmpb, p + 0x1cu, 4u);
        memcpy(&qmi, p + 0x24u, 4u);
        memcpy(&iqd, p + 0x40u, 4u);
        memcpy(&sm, p + 0x60u, 4u);
        __atomic_store_n(&g_r3_t14_pic_rc, prc, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r3_t14_qp_hdr, qph, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r3_t14_qp_max_pb, qmpb, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r3_t14_qp_max_i, qmi, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r3_t14_intra_qp_delta, iqd, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r3_t14_smooth_psnr, sm, __ATOMIC_RELEASE);
    }
    return mock_vcenc_set_rc(inst, cfg);
}

static void test_mod03_r3_t14_hevc_qp_memchr_exit_and_omx_dmta_dedup(const char *omx_so)
{
    /* Part A: R3.1-F6 HEVC ALL-fps (incl 720x1280@60 & 8K24) RC tuning:
     *   qpMaxI<=36, qpMaxPB<=38, smoothPsnrInGOP=1, moderate qpHdr(22..30), intraQpDelta=0 */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcenc_get_rc = mod03_r3_t14_wrap_vcenc_get_rc;
        hops.vcenc_set_rc = mod03_r3_t14_wrap_vcenc_set_rc;
        __atomic_store_n(&g_mock_enc_max_width, 8192u, __ATOMIC_RELEASE);

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        static const struct {
            uint32_t codec, w, h, fps, bps;
            uint32_t seed_qpb, seed_qi;
            int32_t  exp_qp, exp_iqd;
            uint32_t exp_qpb, exp_qi, exp_smooth;
        } k_qp_cases[9] = {
            { DIJUN_VPU_CODEC_HEVC, 1920u, 1080u, 30u, 20000000u, 51u, 51u, 22, 0, 38u, 36u, 1u }, /* bpp=321 */
            { DIJUN_VPU_CODEC_HEVC, 1920u, 1080u, 30u, 12000000u, 51u, 51u, 24, 0, 38u, 36u, 1u }, /* bpp=192 */
            { DIJUN_VPU_CODEC_HEVC, 7680u, 4320u, 24u, 80000000u, 51u, 51u, 26, 0, 38u, 36u, 1u }, /* 8K24 bpp=100 */
            { DIJUN_VPU_CODEC_HEVC,  720u, 1280u, 60u,  4000000u, 51u, 51u, 27, 0, 38u, 36u, 1u }, /* 720p60 bpp=72 */
            { DIJUN_VPU_CODEC_HEVC, 7680u, 4320u, 30u, 80000000u, 51u, 51u, 27, 0, 38u, 36u, 1u }, /* 8K30 bpp=80 */
            { DIJUN_VPU_CODEC_HEVC, 3840u, 2160u, 30u, 10000000u, 51u, 51u, 28, 0, 38u, 36u, 1u }, /* bpp=40 */
            { DIJUN_VPU_CODEC_HEVC, 3840u, 2160u, 30u,  5000000u, 51u, 51u, 30, 0, 38u, 36u, 1u }, /* bpp=20 */
            { DIJUN_VPU_CODEC_HEVC, 1920u, 1080u, 60u, 12000000u, 32u, 30u, 27, 0, 32u, 30u, 1u }, /* stricter caller cap kept */
            { DIJUN_VPU_CODEC_AVC,  1920u, 1080u, 30u, 12000000u, 51u, 51u, -1, 0, 51u, 51u, 0u }, /* AVC unchanged */
        };
        for (size_t ci = 0u; ci < 9u; ci++) {
            __atomic_store_n(&g_r3_t14_seed_qmax_pb, k_qp_cases[ci].seed_qpb, __ATOMIC_RELEASE);
            __atomic_store_n(&g_r3_t14_seed_qmax_i, k_qp_cases[ci].seed_qi, __ATOMIC_RELEASE);
            __atomic_store_n(&g_r3_t14_pic_rc, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_r3_t14_qp_hdr, 99, __ATOMIC_RELEASE);
            __atomic_store_n(&g_r3_t14_qp_max_pb, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_r3_t14_qp_max_i, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_r3_t14_intra_qp_delta, 99, __ATOMIC_RELEASE);
            __atomic_store_n(&g_r3_t14_smooth_psnr, 99u, __ATOMIC_RELEASE);

            struct dijun_vpu_create_req_v2 cr;
            memset(&cr, 0, sizeof(cr));
            cr.codec_type = k_qp_cases[ci].codec;
            cr.is_encoder = 1u;
            cr.width = k_qp_cases[ci].w;
            cr.height = k_qp_cases[ci].h;
            cr.fps = k_qp_cases[ci].fps;
            cr.bitrate = k_qp_cases[ci].bps;
            cr.color_format = DIJUN_VPU_FMT_NV12;
            cr.bit_depth = 8u;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
            assert(__atomic_load_n(&g_r3_t14_pic_rc, __ATOMIC_ACQUIRE) == 1u);
            assert(__atomic_load_n(&g_r3_t14_qp_hdr, __ATOMIC_ACQUIRE) == k_qp_cases[ci].exp_qp);
            assert(__atomic_load_n(&g_r3_t14_intra_qp_delta, __ATOMIC_ACQUIRE) == k_qp_cases[ci].exp_iqd);
            assert(__atomic_load_n(&g_r3_t14_qp_max_pb, __ATOMIC_ACQUIRE) == k_qp_cases[ci].exp_qpb);
            assert(__atomic_load_n(&g_r3_t14_qp_max_i, __ATOMIC_ACQUIRE) == k_qp_cases[ci].exp_qi);
            assert(__atomic_load_n(&g_r3_t14_smooth_psnr, __ATOMIC_ACQUIRE) == k_qp_cases[ci].exp_smooth);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }

        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    /* Part B: R3-4A memchr Annex-B scanner + fast early exit on first 8-bit VCL slice */
    {
        const size_t PAY_SZ = 512u * 1024u;
        uint8_t *big_au = (uint8_t *)malloc(PAY_SZ + 128u);
        assert(big_au != NULL);
        static const uint8_t k_hdr_vcl[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x01u, 0x0cu, 0x01u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x42u, 0x01u, 'D', 'J', 'V', '2', 0x1eu, 0x00u, 0x10u, 0xe0u, 8u, 0u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x44u, 0x01u, 0xc0u, 0xf2u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x26u, 0x01u, 0xafu, 0x00u
        };
        memcpy(big_au, k_hdr_vcl, sizeof(k_hdr_vcl));
        memset(big_au + sizeof(k_hdr_vcl), 0x5Au, PAY_SZ);
        /* Place a suffix NAL_UNSPEC62 RPU at tail to prove fast exit stops at VCL while full scan finds it */
        static const uint8_t k_tail_rpu[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x7Cu, 0x01u, 0x19u, 0xA1u, 'R', 'P', 'U', 0x80u
        };
        size_t total_len = sizeof(k_hdr_vcl) + PAY_SZ;
        memcpy(big_au + total_len, k_tail_rpu, sizeof(k_tail_rpu));
        total_len += sizeof(k_tail_rpu);

        struct dijun_vpu_bs_scan_info sc_fast, sc_full;
        dijun_vpu_scan_bitstream_ex(DIJUN_VPU_CODEC_HEVC, big_au, total_len,
                                    DIJUN_VPU_SCAN_FAST_VCL_EXIT, &sc_fast);
        assert(sc_fast.has_param == 1 && sc_fast.has_vcl == 1 && sc_fast.has_idr == 1);
        assert(sc_fast.parsed_w == 7680u && sc_fast.parsed_h == 4320u && sc_fast.bit_depth == 8u);
        assert(sc_fast.rpu_len == 0u); /* Stopped at first VCL slice without scanning 512 KB tail! */

        dijun_vpu_scan_bitstream(DIJUN_VPU_CODEC_HEVC, big_au, total_len, &sc_full);
        assert(sc_full.has_param == 1 && sc_full.has_vcl == 1 && sc_full.has_idr == 1);
        assert(sc_full.rpu_len == sizeof(k_tail_rpu));
        assert(sc_full.rpu_offset == sizeof(k_hdr_vcl) + PAY_SZ);
        free(big_au);
    }

    /* Part C: R3-4A Layer B libomx_core_vpu.c per-slot DMTA v4 fingerprint dedup skips redundant rewrites */
    {
        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3_t14");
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

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 256u;
            pd.video.nFrameHeight = 144u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fd = -1;
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
        int dup_fds[12];
        off_t dmta_offs[12];
        for (int i = 0; i < 12; i++) { dup_fds[i] = -1; dmta_offs[i] = 0; }
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
            ohos_buffer_handle_full bh;
            memcpy(&bh, out_h[i]->pBuffer, sizeof(bh));
            dup_fds[i] = fcntl(bh.fd, F_DUPFD_CLOEXEC, 0);
            assert(dup_fds[i] >= 0);
            dmta_offs[i] = (off_t)(bh.size - 4096);
        }

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 256u, 144u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        /* Cycle 1 (frames 0..11, ext_pool_active=1): warms DMTA v4 fingerprint on all 12 slots */
        for (int i = 0; i < 12; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        for (int i = 0; i < 12; i++) {
            in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)au_len;
            in_h->nTimeStamp = (int64_t)(i + 1) * 10000; in_h->nFlags = 0u;
            assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
            pthread_mutex_lock(&w.mu);
            while (w.fbd_count < (uint32_t)(i + 1) || w.ebd_count < (uint32_t)(i + 1)) {
                pthread_cond_wait(&w.cv, &w.mu);
            }
            assert(w.err_count == 0u);
            pthread_mutex_unlock(&w.mu);
        }
        uint32_t seq_c1[12];
        for (int i = 0; i < 12; i++) {
            seq_c1[i] = 0u;
            assert(pread(dup_fds[i], &seq_c1[i], 4u, dmta_offs[i] + 12) == 4);
            assert(seq_c1[i] >= 4u); /* Written once during Cycle 1 */
        }

        /* Cycle 2 (frames 12..23): identical static metadata, meta_len == 0 -> ZERO DMTA seq increments! */
        for (int i = 0; i < 12; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        for (int i = 0; i < 12; i++) {
            in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)au_len;
            in_h->nTimeStamp = (int64_t)(i + 13) * 10000;
            in_h->nFlags = (i == 11) ? OMX_BUFFERFLAG_EOS : 0u;
            assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
            pthread_mutex_lock(&w.mu);
            while (w.fbd_count < (uint32_t)(i + 13) || w.ebd_count < (uint32_t)(i + 13)) {
                pthread_cond_wait(&w.cv, &w.mu);
            }
            assert(w.err_count == 0u);
            pthread_mutex_unlock(&w.mu);
        }
        for (int i = 0; i < 12; i++) {
            uint32_t seq_c2 = 0u;
            assert(pread(dup_fds[i], &seq_c2, 4u, dmta_offs[i] + 12) == 4);
            assert(seq_c2 == seq_c1[i]); /* Layer B & Layer A both skipped redundant DMTA rewrite + SYNC! */
        }

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
            close(dup_fds[i]);
        }
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    printf("PASS [MOD03-R3.1-T14] HEVC all-fps (720p60/8K24) RC(qpMaxI=36/PB=38/smooth=1/iqd=0) + memchr early-exit + DMTA dedup\n");
}

/* ---- R3.1-T15: system-uncached priority + ENOENT/EACCES fallback + reg_out_buf MEMMAP->SYNC_END|RW ---- */
static char     g_t15_opened[4][64];
static uint32_t g_t15_open_cnt = 0u;
static int      g_t15_uncached_err = 0; /* 0 = allow, ENOENT/EACCES = fail */
static int      g_t15_system_err = 0;   /* 0 = allow, ENOENT/EACCES = fail */
static int      g_t15_fake_heap_fd = -1;
static int      g_t15_reg_map_seen = 0;
static int      g_t15_reg_sync_after_map = 0;
static uint64_t g_t15_reg_sync_flags = 0u;
static uint64_t g_t15_reg_target_ino = 0u;

static int (*g_t15_orig_open)(const char *, int, ...) = NULL;
static int (*g_t15_orig_ioctl)(int, unsigned long, void *) = NULL;

static int mod03_t15_open(const char *path, int flags, ...)
{
    if (g_t15_open_cnt < 4u && path) {
        snprintf(g_t15_opened[g_t15_open_cnt++], sizeof(g_t15_opened[0]), "%s", path);
    }
    if (path && strcmp(path, "/dev/dma_heap/system-uncached") == 0) {
        if (g_t15_uncached_err != 0) {
            errno = g_t15_uncached_err;
            return -1;
        }
        g_t15_fake_heap_fd = (int)syscall(__NR_memfd_create, "t15_heap_uncached", 1u);
        return g_t15_fake_heap_fd;
    }
    if (path && strcmp(path, "/dev/dma_heap/system") == 0) {
        if (g_t15_system_err != 0) {
            errno = g_t15_system_err;
            return -1;
        }
        g_t15_fake_heap_fd = (int)syscall(__NR_memfd_create, "t15_heap_system", 1u);
        return g_t15_fake_heap_fd;
    }
    return g_t15_orig_open(path, flags);
}

static int mod03_t15_ioctl(int fd, unsigned long req, void *arg)
{
    if (req == DIJUN_DMA_HEAP_IOCTL_ALLOC && fd == g_t15_fake_heap_fd && arg) {
        struct dijun_dma_heap_allocation_data *ad = (struct dijun_dma_heap_allocation_data *)arg;
        int mfd = (int)syscall(__NR_memfd_create, "t15_alloc_buf", 1u);
        if (mfd < 0 || ftruncate(mfd, (off_t)ad->len) != 0) {
            if (mfd >= 0) close(mfd);
            errno = ENOMEM;
            return -1;
        }
        ad->fd = (uint32_t)mfd;
        return 0;
    }
    if (req == DIJUN_VPU_MEMMAP_IOVA && arg) {
        const struct dijun_vpu_dma_buf *d = (const struct dijun_vpu_dma_buf *)arg;
        if (mod03_fd_ino(d->fd) == g_t15_reg_target_ino) {
            g_t15_reg_map_seen = 1;
        }
    } else if (req == DIJUN_DMA_BUF_IOCTL_SYNC && arg) {
        const struct dijun_dma_buf_sync *s = (const struct dijun_dma_buf_sync *)arg;
        if (mod03_fd_ino(fd) == g_t15_reg_target_ino) {
            g_t15_reg_sync_flags = s->flags;
            if (g_t15_reg_map_seen) g_t15_reg_sync_after_map = 1;
        }
        return 0;
    }
    return g_t15_orig_ioctl(fd, req, arg);
}

static void test_mod03_r3p1_t15_uncached_heap_and_reg_out_sync(void)
{
    int base_fds = count_open_fds();
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    g_t15_orig_open = sops.open_fn;
    g_t15_orig_ioctl = sops.ioctl_fn;
    sops.open_fn = mod03_t15_open;
    sops.ioctl_fn = mod03_t15_ioctl;

    /* 1. system-uncached succeeds -> opens ONLY /dev/dma_heap/system-uncached, reports UNCACHED (4u) */
    g_t15_open_cnt = 0u;
    g_t15_uncached_err = 0;
    g_t15_system_err = 0;
    int fd1 = -1;
    uint32_t hu = 0u;
    assert(DIJUN_VPU_HEAP_SYSTEM_UNCACHED == 4u && DIJUN_VPU_HEAP_LEGACY_DMA_HEAP == 1u);
    assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 8192u, &fd1, &hu) == 0 && fd1 >= 0 &&
           hu == DIJUN_VPU_HEAP_SYSTEM_UNCACHED && dijun_vpu_heap_is_cached(hu) == 0);
    assert(g_t15_open_cnt == 1u && strcmp(g_t15_opened[0], "/dev/dma_heap/system-uncached") == 0);
    close(fd1);

    /* 2. system-uncached ENOENT -> falls back to /dev/dma_heap/system, reports SYSTEM_CACHED (3u) */
    g_t15_open_cnt = 0u;
    g_t15_uncached_err = ENOENT;
    g_t15_system_err = 0;
    int fd2 = -1;
    assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 8192u, &fd2, &hu) == 0 && fd2 >= 0 &&
           hu == DIJUN_VPU_HEAP_SYSTEM_CACHED && dijun_vpu_heap_is_cached(hu) == 1);
    assert(g_t15_open_cnt == 2u &&
           strcmp(g_t15_opened[0], "/dev/dma_heap/system-uncached") == 0 &&
           strcmp(g_t15_opened[1], "/dev/dma_heap/system") == 0);
    close(fd2);

    /* 3. system-uncached EACCES -> falls back to /dev/dma_heap/system, reports SYSTEM_CACHED (3u) */
    g_t15_open_cnt = 0u;
    g_t15_uncached_err = EACCES;
    g_t15_system_err = 0;
    int fd3 = -1;
    assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 8192u, &fd3, &hu) == 0 && fd3 >= 0 &&
           hu == DIJUN_VPU_HEAP_SYSTEM_CACHED && dijun_vpu_heap_is_cached(hu) == 1);
    assert(g_t15_open_cnt == 2u &&
           strcmp(g_t15_opened[0], "/dev/dma_heap/system-uncached") == 0 &&
           strcmp(g_t15_opened[1], "/dev/dma_heap/system") == 0);
    close(fd3);

    /* 3b. Both dma_heaps fail -> falls back to memfd, reports MEMFD (2u, cached); NONE(0u) fail-safe cached */
    g_t15_open_cnt = 0u;
    g_t15_uncached_err = ENOENT;
    g_t15_system_err = ENOENT;
    int fd4 = -1;
    assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 8192u, &fd4, &hu) == 0 && fd4 >= 0 &&
           hu == DIJUN_VPU_HEAP_MEMFD && dijun_vpu_heap_is_cached(hu) == 1);
    assert(dijun_vpu_heap_is_cached(DIJUN_VPU_HEAP_NONE) == 1);
    assert(dijun_vpu_heap_is_cached(DIJUN_VPU_HEAP_LEGACY_DMA_HEAP) == 1); /* P1-2: legacy 1u fail-safe cached */
    assert(dijun_vpu_heap_is_cached(99u) == 1);
    close(fd4);
    g_t15_system_err = 0;

    /* 4. reg_out_buf executes SYNC_END|SYNC_RW strictly AFTER MEMMAP_IOVA */
    g_t15_uncached_err = 0;
    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr.is_encoder = 0u;
    cr.width = 256u; cr.height = 144u; cr.fps = 60u;
    cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
    cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
    struct dijun_vpu_create_resp_v2 cresp;
    struct dijun_vpu_hw_session *sess = NULL;
    assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

    uint32_t out_sz = 256u * 160u * 3u / 2u;
    int out_fd = -1;
    assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, out_sz, &out_fd, NULL) == 0);
    g_t15_reg_target_ino = mod03_fd_ino(out_fd);
    g_t15_reg_map_seen = 0;
    g_t15_reg_sync_after_map = 0;
    g_t15_reg_sync_flags = 0u;

    struct dijun_vpu_reg_buf_req rr;
    memset(&rr, 0, sizeof(rr));
    rr.pool_gen = 1u; rr.buf_id = 1u; rr.size = out_sz;
    rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
    rr.color_format = DIJUN_VPU_FMT_NV12;
    assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fd) == 0);
    assert(g_t15_reg_map_seen == 1);
    assert(g_t15_reg_sync_after_map == 1);
    assert(g_t15_reg_sync_flags == (DIJUN_DMA_BUF_SYNC_END | DIJUN_DMA_BUF_SYNC_RW));

    close(out_fd);
    dijun_vpu_hw_session_destroy(&hw, sess);
    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    g_t15_reg_target_ino = 0u;
    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.1-T15] system-uncached priority + ENOENT/EACCES fallback + reg_out_buf MEMMAP->SYNC_END|RW\n");
}

/* ---- R3.1-T16: OMX Decoder Frame vs Empty EOS strict separation (both tagged-frame EOS & empty EOS) ---- */
static void test_mod03_r3p1_t16_dec_frame_eos_strict_separation(const char *omx_so)
{
    int base_fds = count_open_fds();
    char sock_path[128];
    mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p1_t16");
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

    struct mod03_omx_waiter w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

    OMX_HANDLETYPE h = NULL;
    assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

    OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
    assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

    OMX_PARAM_PORTDEFINITIONTYPE pd;
    for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = 3840u;
        pd.video.nFrameHeight = 2160u;
        if (pidx == 1u) pd.nBufferCountActual = 12u;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
    }

    int32_t in_fd = -1;
    OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
    assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
    for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    mod03_wait_state(&w, OMX_StateIdle);
    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
    mod03_wait_state(&w, OMX_StateExecuting);

    uint8_t au[128];
    size_t au_len = 0u;
    mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 3840u, 2160u, &au_len);
    assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

    for (int i = 0; i < 12; i++) {
        out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
        assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
    }

    /* Send 2nd frame WITH OMX_BUFFERFLAG_EOS attached directly to frame data ->
     * MUST emit FBD[0] (frame0, len>0, EOS=0), FBD[1] (frame1, len>0, EOS=0), FBD[2] (empty, len=0, EOS=1)! */
    in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)au_len;
    in_h->nTimeStamp = 10000; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
    assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
    pthread_mutex_lock(&w.mu);
    while (w.ebd_count < 1u || w.fbd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
    pthread_mutex_unlock(&w.mu);

    in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)au_len;
    in_h->nTimeStamp = 20000; in_h->nFlags = OMX_BUFFERFLAG_EOS;
    assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
    pthread_mutex_lock(&w.mu);
    while (w.ebd_count < 2u || w.fbd_count < 3u) pthread_cond_wait(&w.cv, &w.mu);
    assert(w.err_count == 0u && w.fbd_count == 3u);
    assert(w.fbd_lens[0] > 0u && (w.fbd_flags[0] & OMX_BUFFERFLAG_EOS) == 0u && w.fbd_pts[0] == 10000);
    assert(w.fbd_lens[1] > 0u && (w.fbd_flags[1] & OMX_BUFFERFLAG_EOS) == 0u && w.fbd_pts[1] == 20000);
    assert(w.fbd_lens[2] == 0u && (w.fbd_flags[2] & OMX_BUFFERFLAG_EOS) != 0u);
    pthread_mutex_unlock(&w.mu);

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    mod03_wait_state(&w, OMX_StateIdle);
    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
    mod03_wait_state(&w, OMX_StateLoaded);
    assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
    for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
    assert(pFreeHandle(h) == OMX_ErrorNone);
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    unsetenv("DIJUN_VPU_SOCKET");
    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.1-T16] OMX decoder strict frame/EOS separation (2 frames len>0 EOS=0 + 3rd empty EOS len=0)\n");
}

/* ---- R3.1-T17: Layer A pending_res_reconfig==2 guard + Layer B OMX port1_reconfig_pending 7-frame P010 replay ---- */
static uint32_t g_t17_dec_calls = 0u;
static int32_t mod03_t17_wrap_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    __atomic_fetch_add(&g_t17_dec_calls, 1u, __ATOMIC_RELAXED);
    return mock_vcdec_decode(inst, out_ptr, in_ptr);
}

static void test_mod03_r3p1_t17_port1_reconfig_gate_and_p010_replay(const char *omx_so)
{
    int base_fds = count_open_fds();

    /* Part A: Layer A guard when pending_res_reconfig==2 && avail_dec_slots==0:
     *   extra process_frame(AU1) MUST NOT call vcdec_decode or overwrite stashed AU0! */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t17_wrap_decode;
        __atomic_store_n(&g_t17_dec_calls, 0u, __ATOMIC_RELEASE);

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 0u;
        cr.width = 256u; cr.height = 144u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t nv12_sz = 256u * 160u * 3u / 2u;
        int nv12_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, nv12_sz, &nv12_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = nv12_sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, nv12_fds[i]) == 0);
        }

        static const uint8_t k_hevc10_au[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x01u, 0x0cu, 0x01u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x42u, 0x01u,
            'D', 'J', 'V', '2', 0x01u, 0x00u, 0x00u, 0x90u, 10u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x44u, 0x01u, 0xc0u, 0xf2u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x26u, 0x01u, 0xafu, 0x00u
        };
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, k_hevc10_au, sizeof(k_hevc10_au), 0) == (ssize_t)sizeof(k_hevc10_au));

        /* AU0 triggers P010 upgrade -> pending_res_reconfig=2, res_chg_pkt_pts=10000 */
        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u;
        pr.in_bytes_used = (uint32_t)sizeof(k_hevc10_au);
        pr.timestamp_us = 10000;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(sess->pending_res_reconfig == 2 && sess->res_chg_pkt_pts == 10000);

        /* Stray AU1 arrives BEFORE new-gen P010 pool registration -> guard MUST hold! */
        pr.timestamp_us = 20000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written == 0u);
        assert((presp.out_flags & (DIJUN_VPU_FLAG_RES_CHANGED | DIJUN_VPU_FLAG_NEED_MORE_INPUT)) ==
               (DIJUN_VPU_FLAG_RES_CHANGED | DIJUN_VPU_FLAG_NEED_MORE_INPUT));
        assert(__atomic_load_n(&g_t17_dec_calls, __ATOMIC_ACQUIRE) == 0u);
        assert(sess->res_chg_pkt != NULL && sess->res_chg_pkt_pts == 10000);

        /* Complete unreg + register P010 gen=2 -> drain replays original AU0 (pts=10000)! */
        assert(dijun_vpu_hw_unreg_out_pool(sess, 1u) == 4);
        uint32_t p010_sb = dijun_vpu_aligned_stride_bytes(256u, DIJUN_VPU_FMT_P010);
        uint32_t p010_sz = p010_sb * 160u * 3u / 2u;
        int p010_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, p010_sz, &p010_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 2u; rr.buf_id = (uint32_t)(i + 1); rr.size = p010_sz;
            rr.stride_bytes = p010_sb; rr.chroma_stride = p010_sb; rr.slice_height = 160u;
            rr.color_format = DIJUN_VPU_FMT_P010;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, p010_fds[i]) == 0);
        }
        struct dijun_vpu_process_req_v2 dr;
        memset(&dr, 0, sizeof(dr));
        dr.width = 256u; dr.height = 144u;
        struct dijun_vpu_process_resp_v2 dresp;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &dresp) == 0);
        assert(dresp.out_bytes_written > 0u && dresp.timestamp_us == 10000);
        assert(dijun_vpu_hw_return_out_buf(sess, dresp.out_pool_gen, dresp.out_buf_id) == 0);

        close(in_fd);
        for (int i = 0; i < 4; i++) { close(nv12_fds[i]); close(p010_fds[i]); }
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    /* Part B: Full OMX end-to-end 7-frame 10-bit HEVC burst on 8-bit NV12 pool ->
     *   in_q paused during Port 1 reconfig -> zero 0x80001009 errors -> 7/7 frames + empty EOS! */
    {
        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p1_t17");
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

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 256u;
            pd.video.nFrameHeight = 144u;
            if (pidx == 0u) pd.nBufferCountActual = 8u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[8];
        OMX_BUFFERHEADERTYPE *in_h[8] = { 0 };
        OMX_BUFFERHEADERTYPE *out_old[12] = { 0 }, *out_new[12] = { 0 };
        for (int i = 0; i < 8; i++) {
            in_fds[i] = -1;
            assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        }
        for (int i = 0; i < 12; i++) {
            assert(comp->AllocateBuffer(h, &out_old[i], 1u, NULL, 0u) == OMX_ErrorNone);
        }

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        static const uint8_t k_hevc10_au[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x01u, 0x0cu, 0x01u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x42u, 0x01u,
            'D', 'J', 'V', '2', 0x01u, 0x00u, 0x00u, 0x90u, 10u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x44u, 0x01u, 0xc0u, 0xf2u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x26u, 0x01u, 0xafu, 0x00u
        };
        for (int i = 0; i < 7; i++) {
            assert(pwrite(in_fds[i], k_hevc10_au, sizeof(k_hevc10_au), 0) == (ssize_t)sizeof(k_hevc10_au));
        }
        for (int i = 0; i < 12; i++) {
            out_old[i]->nOffset = 0u; out_old[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_old[i]) == OMX_ErrorNone);
        }

        /* Queue all 7 10-bit frames upfront before Port 1 reconfig! */
        for (int i = 0; i < 7; i++) {
            in_h[i]->nOffset = 0u;
            in_h[i]->nFilledLen = (OMX_U32)sizeof(k_hevc10_au);
            in_h[i]->nTimeStamp = (int64_t)(i + 1) * 10000;
            in_h[i]->nFlags = (i == 0) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, in_h[i]) == OMX_ErrorNone);
        }

        /* Wait for OMX_EventPortSettingsChanged(3u, port=1) & EBD[0] */
        pthread_mutex_lock(&w.mu);
        while (w.port_changed_count < 1u || w.ebd_count < 1u) {
            pthread_cond_wait(&w.cv, &w.mu);
        }
        assert(w.port_changed_raw_event == 3u);
        pthread_mutex_unlock(&w.mu);
        struct timespec slp10 = { .tv_sec = 0, .tv_nsec = 15000000L };
        nanosleep(&slp10, NULL);

        /* During Port 1 reconfig: ZERO errors, ZERO premature AU1..AU6 consumption! */
        pthread_mutex_lock(&w.mu);
        assert(w.err_count == 0u);
        assert(w.ebd_count == 1u);
        pthread_mutex_unlock(&w.mu);

        /* Verify Port 1 upgraded to P010 */
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.eColorFormat == (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010);

        /* R3.2-F2: Strict HDecoder sequence:
         * SendCommand(PortDisable, 1) MUST NOT emit CmdComplete until ALL 12 old buffers are FreeBuffer'd! */
        assert(comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL) == OMX_ErrorNone);
        nanosleep(&slp10, NULL);
        pthread_mutex_lock(&w.mu);
        assert(w.port_dis_count == 0u);
        pthread_mutex_unlock(&w.mu);

        for (int i = 0; i < 11; i++) {
            assert(comp->FreeBuffer(h, 1u, out_old[i]) == OMX_ErrorNone);
        }
        nanosleep(&slp10, NULL);
        pthread_mutex_lock(&w.mu);
        assert(w.port_dis_count == 0u);
        pthread_mutex_unlock(&w.mu);

        assert(comp->FreeBuffer(h, 1u, out_old[11]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.port_dis_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.port_dis_count == 1u);
        /* Reset FBD counter before new-gen P010 pool starts (discarding PortDisable-flushed empties) */
        w.fbd_count = 0u;
        memset(w.fbd_lens, 0, sizeof(w.fbd_lens));
        memset(w.fbd_flags, 0, sizeof(w.fbd_flags));
        memset(w.fbd_pts, 0, sizeof(w.fbd_pts));
        pthread_mutex_unlock(&w.mu);

        /* R3.2-F3: Strict HDecoder UseBuffer sequence:
         * SendCommand(PortEnable, 1) -> UseBuffer x 12 -> CmdComplete ONLY on 12th ->
         * FillThisBuffer x 12 -> priming gate fires ONLY on 12th -> lossless AU0 + AU1..AU6 replay! */
        OMX_EXT_USE_BUFFER_TYPE ubt = { sizeof(ubt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtUseBufferType, &ubt) == OMX_ErrorNone);

        uint32_t new_sb = dijun_vpu_aligned_stride_bytes(256u, DIJUN_VPU_FMT_P010);
        uint32_t new_sh = 160u;
        uint32_t new_pix_sz = ((new_sb * new_sh * 3u / 2u) + 4095u) & ~4095u;
        uint32_t new_tot_sz = new_pix_sz + 4096u;
        int new_fds[12];
        ohos_buffer_handle_full new_bhs[12];
        struct dijun_vpu_sys_ops alloc_sops;
        struct dijun_vpu_hw_ops alloc_hops;
        fill_mock_ops(&alloc_sops, &alloc_hops);
        for (int i = 0; i < 12; i++) {
            new_fds[i] = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&alloc_sops, new_tot_sz, &new_fds[i], NULL) == 0);
            memset(&new_bhs[i], 0, sizeof(new_bhs[i]));
            new_bhs[i].fd = new_fds[i];
            new_bhs[i].width = 256;
            new_bhs[i].stride = (int32_t)new_sb;
            new_bhs[i].height = (int32_t)new_sh;
            new_bhs[i].size = (int32_t)new_pix_sz;
            new_bhs[i].format = OHOS_PIXEL_FMT_YCBCR_P010;
            new_bhs[i].usage = 0x8408ULL;
        }

        assert(comp->SendCommand(h, OMX_CommandPortEnable, 1u, NULL) == OMX_ErrorNone);
        nanosleep(&slp10, NULL);
        pthread_mutex_lock(&w.mu);
        assert(w.port_en_count == 0u);
        pthread_mutex_unlock(&w.mu);

        for (int i = 0; i < 11; i++) {
            assert(comp->UseBuffer(h, &out_new[i], 1u, NULL,
                                   (OMX_U32)sizeof(new_bhs[i]), (OMX_U8 *)&new_bhs[i]) == OMX_ErrorNone);
        }
        nanosleep(&slp10, NULL);
        pthread_mutex_lock(&w.mu);
        assert(w.port_en_count == 0u);
        pthread_mutex_unlock(&w.mu);

        assert(comp->UseBuffer(h, &out_new[11], 1u, NULL,
                               (OMX_U32)sizeof(new_bhs[11]), (OMX_U8 *)&new_bhs[11]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.port_en_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.port_en_count == 1u);
        pthread_mutex_unlock(&w.mu);

        /* Priming gate check: first 11 FillThisBuffer calls MUST wait before replaying AU0 */
        for (int i = 0; i < 11; i++) {
            out_new[i]->nOffset = 0u; out_new[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_new[i]) == OMX_ErrorNone);
        }
        nanosleep(&slp10, NULL);
        pthread_mutex_lock(&w.mu);
        assert(w.fbd_count == 0u && w.err_count == 0u && w.ebd_count == 1u);
        pthread_mutex_unlock(&w.mu);

        /* 12th FillThisBuffer completes priming -> sync_ext_out_pool + lossless AU0 + AU1..AU6! */
        out_new[11]->nOffset = 0u; out_new[11]->nFilledLen = 0u;
        assert(comp->FillThisBuffer(h, out_new[11]) == OMX_ErrorNone);

        /* Wait for all 7 frames (AU0 replayed + AU1..AU6) */
        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 7u || w.fbd_count < 7u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        for (int i = 0; i < 7; i++) {
            assert(w.fbd_lens[i] > 0u);
            assert((w.fbd_flags[i] & OMX_BUFFERFLAG_EOS) == 0u);
            assert(w.fbd_pts[i] == (int64_t)(i + 1) * 10000);
        }
        pthread_mutex_unlock(&w.mu);

        /* Empty EOS -> 8th FBD is standalone empty EOS */
        in_h[7]->nOffset = 0u; in_h[7]->nFilledLen = 0u;
        in_h[7]->nTimeStamp = 70000; in_h[7]->nFlags = OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h[7]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 8u || w.fbd_count < 8u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && w.fbd_lens[7] == 0u && (w.fbd_flags[7] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&w.mu);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 8; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(comp->FreeBuffer(h, 1u, out_new[i]) == OMX_ErrorNone);
            close(new_fds[i]);
        }
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.2-T17] Event=3u + HDecoder PortDisable(FreeBuffer->0) + PortEnable(UseBuffer->N) + Priming(FTB->N) + 7/7 P010 replay\n");
}

/* ---- R3.1-T18 (Updated MOD04-R4): BufferHandle->height == visible 1080 + 'DJMD' reserve[4] == 1080 (compact PPU0) + full 1088 backing + DMTA CROP_RECT & SLICE_H ---- */
static void test_mod03_r3p1_t18_buf_mode_bh_height_1088_and_crop_1080(const char *omx_so)
{
    int base_fds = count_open_fds();
    char sock_path[128];
    mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p1_t18");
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
        const char *comp_name;
        uint32_t    codec_type;
        int32_t     exp_slice_h;
    } k_cases[2] = {
        { "OMX.hisi.video.decoder.avc",  DIJUN_VPU_CODEC_AVC,  1080 },
        { "OMX.hisi.video.decoder.hevc", DIJUN_VPU_CODEC_HEVC, 1080 },
    };

    for (size_t ci = 0u; ci < 2u; ci++) {
        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)k_cases[ci].comp_name, &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1920u;
            pd.video.nFrameHeight = 1080u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fd = -1;
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
        int dup_fds[12];
        off_t dmta_offs[12];
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
            ohos_buffer_handle_full bh;
            int32_t bh_res[5];
            memcpy(&bh, out_h[i]->pBuffer, sizeof(bh));
            memcpy(bh_res, (const uint8_t *)out_h[i]->pBuffer + sizeof(bh), sizeof(bh_res));
            assert(bh.width == 1920);
            assert(bh.stride == 1920);
            /* MOD04-R3B: Visible height in BufferHandle->height (prevents ArkWeb frame_info_helper 1920x1088 mismatch),
             * slice_height carried in 'DJMD' reserve[4] + DMTA_KEY_DIJUN_SLICE_H! */
            assert(bh.height == 1080);
            assert(bh.reserveFds == 0u && bh.reserveInts == 5u);
            assert((uint32_t)bh_res[0] == 0x444A4D44u);
            assert(bh_res[1] == 0 && bh_res[2] == 0 && bh_res[3] == 0);
            assert(bh_res[4] == k_cases[ci].exp_slice_h);
            dup_fds[i] = fcntl(bh.fd, F_DUPFD_CLOEXEC, 0);
            assert(dup_fds[i] >= 0);
            dmta_offs[i] = (off_t)(bh.size - 4096);
            /* Verify initial DMTA_KEY_DIJUN_SLICE_H == exp_slice_h (1080 compact PPU0) before decode */
            {
                uint8_t ipg[4096];
                assert(pread(dup_fds[i], ipg, 4096u, dmta_offs[i]) == 4096);
                uint32_t icnt = 0u;
                memcpy(&icnt, ipg + 16u, 4u);
                int got_init_sh = 0;
                for (uint32_t e = 0u; e < icnt && e < 32u; e++) {
                    struct { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; } ent;
                    memcpy(&ent, ipg + 32u + e * 12u, sizeof(ent));
                    if (ent.flags == 1u && ent.key == 0x444A5348u && ent.len == 4u) {
                        uint32_t init_sh = 0u;
                        memcpy(&init_sh, ipg + 32u + 32u * 12u + ent.off, 4u);
                        assert(init_sh == (uint32_t)k_cases[ci].exp_slice_h);
                        got_init_sh = 1;
                    }
                }
                assert(got_init_sh == 1);
            }
        }

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), k_cases[ci].codec_type, 1920u, 1080u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
        for (int i = 0; i < 12; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)au_len;
        in_h->nTimeStamp = 16666; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 2u || w.ebd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        assert(w.fbd_lens[0] > 0u && (w.fbd_flags[0] & OMX_BUFFERFLAG_EOS) == 0u);
        assert(w.fbd_lens[1] == 0u && (w.fbd_flags[1] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&w.mu);

        /* Verify DMTA_KEY_CROP_RECT (key=7) is {0, 0, 1920, 1080} and DMTA_KEY_DIJUN_SLICE_H on all slots */
        for (int i = 0; i < 12; i++) {
            uint8_t pg[4096];
            assert(pread(dup_fds[i], pg, 4096u, dmta_offs[i]) == 4096);
            uint32_t magic = 0u, ver = 0u, cnt = 0u;
            memcpy(&magic, pg + 0u, 4u);
            memcpy(&ver, pg + 4u, 4u);
            memcpy(&cnt, pg + 16u, 4u);
            assert(magic == 0x444D5441u && ver == 4u && cnt > 0u && cnt <= 32u);
            struct { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; } ent;
            int found_crop = 0, found_sh = 0;
            for (uint32_t e = 0u; e < cnt; e++) {
                memcpy(&ent, pg + 32u + e * 12u, sizeof(ent));
                if (ent.flags == 1u && ent.key == 7u && ent.len == 16u) {
                    uint32_t rect[4] = { 0u, 0u, 0u, 0u };
                    memcpy(rect, pg + 32u + 32u * 12u + ent.off, 16u);
                    assert(rect[0] == 0u && rect[1] == 0u && rect[2] == 1920u && rect[3] == 1080u);
                    found_crop = 1;
                } else if (ent.flags == 1u && ent.key == 0x444A5348u && ent.len == 4u) {
                    uint32_t sh_val = 0u;
                    memcpy(&sh_val, pg + 32u + 32u * 12u + ent.off, 4u);
                    /* Untouched slots keep exp_slice_h; decoded slot reflects actual mock chroma_ba height (1080) */
                    assert(sh_val == (uint32_t)k_cases[ci].exp_slice_h || sh_val == 1080u);
                    found_sh = 1;
                }
            }
            assert(found_crop == 1 && found_sh == 1);
        }

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
            close(dup_fds[i]);
        }
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }

    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    unsetenv("DIJUN_VPU_SOCKET");
    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.1-T18] BufferHandle->height=1080 + 'DJMD' reserve[4](AVC=1080, HEVC=1080 compact PPU0) + DMTA CROP_RECT & SLICE_H\n");
}

/* ---- R3.2-T19: AFBC PpUnitConfig offsets (+0x004=1, +0x19c=2, +0x1a0=1, stride=0) + CheckPpUnitConfig ---- */
struct mod03_t19_ppu_snap {
    uint32_t calls;
    uint32_t tiled_e;
    uint32_t tiled_mode;
    uint32_t pp_comp;
    uint32_t y_stride;
    uint32_t c_stride;
    int32_t  last_ret;
};
static struct mod03_t19_ppu_snap g_t19_snap;
static char g_t19_log_buf[2048];

static void mod03_t19_log_fn(const char *msg)
{
    if (!msg) return;
    size_t cur = strlen(g_t19_log_buf);
    if (cur + 2u < sizeof(g_t19_log_buf)) {
        snprintf(g_t19_log_buf + cur, sizeof(g_t19_log_buf) - cur, "%s\n", msg);
    }
}

static int g_t19_force_afbc_fail = 0;
static int g_t19_force_all_fail = 0;

static int32_t mod03_t19_wrap_set_info(void *inst, const void *cfg_ptr)
{
    const uint8_t *sc = (const uint8_t *)cfg_ptr;
    uint32_t te = 0u, tm = 0u, pc = 0u, ys = 0u, cs = 0u;
    uint32_t old_sw = 0u, old_sh = 0u, old_i010 = 0u;
    memcpy(&te, sc + 0x004u, 4u);
    memcpy(&tm, sc + 0x19cu, 4u);
    memcpy(&pc, sc + 0x1a0u, 4u);
    memcpy(&ys, sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
    memcpy(&cs, sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, 4u);
    memcpy(&old_sw, sc + 0x0c8u, 4u);
    memcpy(&old_sh, sc + 0x0ccu, 4u);
    memcpy(&old_i010, sc + 0x100u, 4u);
    assert(old_sw == 0u && old_sh == 0u && old_i010 == 0u);
    g_t19_snap.calls++;
    g_t19_snap.tiled_e = te;
    g_t19_snap.tiled_mode = tm;
    g_t19_snap.pp_comp = pc;
    g_t19_snap.y_stride = ys;
    g_t19_snap.c_stride = cs;
    int32_t r = 0;
    if (g_t19_force_all_fail || (g_t19_force_afbc_fail && pc != 0u)) {
        r = -1;
    } else {
        r = mock_vcdec_set_info(inst, cfg_ptr);
    }
    g_t19_snap.last_ret = r;
    return r;
}

static void test_mod03_r3p2_t19_afbc_ppu0_offsets_and_check_pp_unit_config(void)
{
    int base_fds = count_open_fds();
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcdec_set_info = mod03_t19_wrap_set_info;
    memset(g_t19_log_buf, 0, sizeof(g_t19_log_buf));

    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, mod03_t19_log_fn, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    /* Case A: AFBC 1920x1080 -> +0x004=1, +0x19c=2 (TILED16x16), +0x1a0=1, y/c stride=0 -> PASS */
    {
        memset(&g_t19_snap, 0, sizeof(g_t19_snap));
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1920u; cr.height = 1080u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_AFBC_OUT;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        assert((cresp.active_flags & DIJUN_VPU_FLAG_AFBC_OUT) != 0u);

        uint64_t afbc_min = dijun_vpu_calc_afbc_min_bytes(1920u, 1080u, 0, NULL, NULL);
        uint32_t afbc_sz = (uint32_t)((afbc_min + 4095ULL) & ~4095ULL);
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, afbc_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = afbc_sz;
            rr.stride_bytes = 1920u; rr.chroma_stride = 1920u; rr.slice_height = 1088u;
            rr.color_format = DIJUN_VPU_FMT_NV12; rr.flags = DIJUN_VPU_FLAG_AFBC_OUT;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 1920u, 1080u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1920u; pr.height = 1080u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 1000;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(g_t19_snap.calls == 1u && g_t19_snap.last_ret == 0);
        assert(g_t19_snap.tiled_e == 1u);
        assert(g_t19_snap.tiled_mode == DIJUN_PP_TILED_16X16);
        assert(g_t19_snap.pp_comp == 1u);
        assert(g_t19_snap.y_stride == 0u && g_t19_snap.c_stride == 0u);
        assert((presp.out_flags & (DIJUN_VPU_FLAG_AFBC_OUT | DIJUN_VPU_FLAG_ZEROCOPY_IOVA)) ==
               (DIJUN_VPU_FLAG_AFBC_OUT | DIJUN_VPU_FLAG_ZEROCOPY_IOVA));
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* Case B: LINEAR 1920x1080 -> +0x004=0, +0x19c=0, +0x1a0=0, stride=1920 -> PASS */
    {
        memset(&g_t19_snap, 0, sizeof(g_t19_snap));
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1920u; cr.height = 1080u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t lin_sz = 1920u * 1088u * 3u / 2u;
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, lin_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = lin_sz;
            rr.stride_bytes = 1920u; rr.chroma_stride = 1920u; rr.slice_height = 1088u;
            rr.color_format = DIJUN_VPU_FMT_NV12; rr.flags = 0u;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }
        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 1920u, 1080u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1920u; pr.height = 1080u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 2000;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(g_t19_snap.calls == 1u && g_t19_snap.last_ret == 0);
        assert(g_t19_snap.tiled_e == 0u && g_t19_snap.tiled_mode == 0u && g_t19_snap.pp_comp == 0u);
        assert(g_t19_snap.y_stride == 1920u && g_t19_snap.c_stride == 1920u);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* Case C1 (R3.3-G3): AFBC session receiving non-8-aligned bitstream (1920x804) ->
     * auto-disables AFBC BEFORE VCDecSetInfo, calibrates 64B linear stride=1920 -> SUCCEEDS! */
    {
        g_t19_force_afbc_fail = 0;
        g_t19_force_all_fail = 0;
        memset(&g_t19_snap, 0, sizeof(g_t19_snap));
        memset(g_t19_log_buf, 0, sizeof(g_t19_log_buf));
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1920u; cr.height = 808u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_AFBC_OUT;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint64_t afbc_min = dijun_vpu_calc_afbc_min_bytes(1920u, 808u, 0, NULL, NULL);
        uint32_t afbc_sz = (uint32_t)((afbc_min + 4095ULL) & ~4095ULL);
        uint32_t lin_need = 1920u * 816u * 3u / 2u;
        if (afbc_sz < lin_need) afbc_sz = (lin_need + 4095u) & ~4095u;
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, afbc_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = afbc_sz;
            rr.stride_bytes = 1920u; rr.chroma_stride = 1920u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12; rr.flags = DIJUN_VPU_FLAG_AFBC_OUT;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }
        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 1920u, 804u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1920u; pr.height = 804u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 3000;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(sess->ext_afbc_active == 0);
        assert(g_t19_snap.calls == 1u && g_t19_snap.last_ret == 0);
        assert(g_t19_snap.tiled_e == 0u && g_t19_snap.pp_comp == 0u && g_t19_snap.y_stride == 1920u);
        assert(strstr(g_t19_log_buf, "hdrs_rdy AFBC non-8px/limit disable") != NULL);
        if (presp.out_bytes_written > 0u) {
            assert((presp.out_flags & DIJUN_VPU_FLAG_AFBC_OUT) == 0u);
            assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);
        }

        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* Case C2 (R3.3-G3): AFBC 1280x536 (8px-aligned, non-16px) where VCDecSetInfo rejects AFBC
     * with -1 -> auto-downgrades to linear + 64B stride=1280 and retries once -> SUCCEEDS! */
    {
        g_t19_force_afbc_fail = 1;
        g_t19_force_all_fail = 0;
        memset(&g_t19_snap, 0, sizeof(g_t19_snap));
        memset(g_t19_log_buf, 0, sizeof(g_t19_log_buf));
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1280u; cr.height = 536u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_AFBC_OUT;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint64_t afbc_min = dijun_vpu_calc_afbc_min_bytes(1280u, 536u, 0, NULL, NULL);
        uint32_t afbc_sz = (uint32_t)((afbc_min + 4095ULL) & ~4095ULL);
        uint32_t lin_need = 1280u * 544u * 3u / 2u;
        if (afbc_sz < lin_need) afbc_sz = (lin_need + 4095u) & ~4095u;
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, afbc_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = afbc_sz;
            rr.stride_bytes = 1280u; rr.chroma_stride = 1280u; rr.slice_height = 544u;
            rr.color_format = DIJUN_VPU_FMT_NV12; rr.flags = DIJUN_VPU_FLAG_AFBC_OUT;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }
        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 1280u, 536u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1280u; pr.height = 536u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 3500;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(sess->ext_afbc_active == 0);
        assert(g_t19_snap.calls == 2u && g_t19_snap.last_ret == 0);
        assert(g_t19_snap.tiled_e == 0u && g_t19_snap.pp_comp == 0u && g_t19_snap.y_stride == 1280u);
        assert(strstr(g_t19_log_buf, "afbc->linear retry") != NULL);
        assert(presp.out_bytes_written > 0u && (presp.out_flags & DIJUN_VPU_FLAG_AFBC_OUT) == 0u);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        g_t19_force_afbc_fail = 0;
        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.3-T19] AFBC PpUnitConfig + Group3 non-8px (1920x804) & sret=-1 (1280x536) auto linear retry\n");
}

/* ---- R3.2-T20: VCDecRet alignment + HLS corrupt packet tolerance (-2/-99/16/bs_len=1) + 64x breaker ---- */
static int32_t g_t20_inject_ret = 0;
static int     g_t20_advance_half = 0;
static int32_t mod03_t20_wrap_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    int32_t inj = __atomic_load_n(&g_t20_inject_ret, __ATOMIC_ACQUIRE);
    if (inj != 0) {
        if (__atomic_load_n(&g_t20_advance_half, __ATOMIC_ACQUIRE) != 0) {
            const uint8_t *din = (const uint8_t *)in_ptr;
            uint8_t *dout = (uint8_t *)out_ptr;
            const uint8_t *cur_va = NULL;
            uint64_t cur_ba = 0u;
            uint32_t dlen = 0u;
            memcpy(&cur_va, din + 0x10u, sizeof(void *));
            memcpy(&dlen, din + 0x18u, 4u);
            memcpy(&cur_ba, din + 0x20u, 8u);
            if (cur_va && dlen > 8u) {
                const uint8_t *nxt_va = cur_va + 4u;
                uint64_t nxt_ba = cur_ba + 4u;
                uint32_t left = dlen - 4u;
                memcpy(dout + 0x00u, &nxt_va, sizeof(void *));
                memcpy(dout + 0x08u, &nxt_ba, 8u);
                memcpy(dout + 0x10u, &left, 4u);
                __atomic_store_n(&g_t20_inject_ret, 0, __ATOMIC_RELEASE);
                __atomic_store_n(&g_t20_advance_half, 0, __ATOMIC_RELEASE);
                return inj;
            }
        }
        return inj;
    }
    return mock_vcdec_decode(inst, out_ptr, in_ptr);
}

static void test_mod03_r3p2_t20_vcdec_ret_tolerance_and_circuit_breaker(const char *omx_so)
{
    int base_fds = count_open_fds();

    /* Part A: Layer A comprehensive VCDecRet tolerance + -99 backpressure + 64x circuit breaker */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t20_wrap_decode;
        __atomic_store_n(&g_t20_inject_ret, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t20_advance_half, 0, __ATOMIC_RELEASE);

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 256u; cr.height = 144u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t nv12_sz = 256u * 160u * 3u / 2u;
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, nv12_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = nv12_sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 256u, 144u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        /* 1. Non-EOS 1-byte corrupt packet -> consumed with 0 + NEED_MORE_INPUT (NOT -EINVAL!) */
        struct dijun_vpu_process_req_v2 pr;
        struct dijun_vpu_process_resp_v2 presp;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.in_bytes_used = 1u; pr.timestamp_us = 1000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written == 0u && (presp.out_flags & DIJUN_VPU_FLAG_NEED_MORE_INPUT) != 0u);

        /* 2. Valid frame 1 establishes HDRS_RDY and emits picture (hold slot to test -99 backpressure!) */
        pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 2000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u && presp.timestamp_us == 2000);
        uint32_t held_gen = presp.out_pool_gen;
        uint32_t held_bid = presp.out_buf_id;

        /* 3. DEC_NO_DECODING_BUFFER (-99) while client holds buffer -> 0 + EXT_BUF_MISS + stashed AU */
        __atomic_store_n(&g_t20_inject_ret, DIJUN_VCDEC_NO_DECODING_BUFFER, __ATOMIC_RELEASE);
        pr.timestamp_us = 3000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written == 0u);
        assert((presp.out_flags & (DIJUN_VPU_FLAG_EXT_BUF_MISS | DIJUN_VPU_FLAG_NEED_MORE_INPUT)) ==
               (DIJUN_VPU_FLAG_EXT_BUF_MISS | DIJUN_VPU_FLAG_NEED_MORE_INPUT));
        assert(sess->res_chg_pkt != NULL && sess->res_chg_pkt_pts == 3000);

        /* Return held slot & clear -99 -> drain replays stashed pts=3000 losslessly! */
        __atomic_store_n(&g_t20_inject_ret, 0, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_return_out_buf(sess, held_gen, held_bid) == 0);
        struct dijun_vpu_process_req_v2 dr;
        memset(&dr, 0, sizeof(dr));
        dr.width = 256u; dr.height = 144u;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u && presp.timestamp_us == 3000);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        /* 4. Non-fatal VCDecRet codes: BUF_EMPTY(16), ADVANCED_TOOLS(6), END_OF_SEQ(11),
         *    SCAN_PROCESSED(13), VOS_END(18), PB_PIC_SKIPPED(21), DISCARD_INTERNAL(22), EMPTY_ERROR(-26) */
        static const int32_t k_nonfatal[] = {
            DIJUN_VCDEC_BUF_EMPTY, DIJUN_VCDEC_ADVANCED_TOOLS, DIJUN_VCDEC_END_OF_SEQ,
            DIJUN_VCDEC_SCAN_PROCESSED, DIJUN_VCDEC_VOS_END, DIJUN_VCDEC_PB_PIC_SKIPPED,
            DIJUN_VCDEC_DISCARD_INTERNAL, DIJUN_VCDEC_EMPTY_ERROR
        };
        for (size_t i = 0u; i < sizeof(k_nonfatal) / sizeof(k_nonfatal[0]); i++) {
            __atomic_store_n(&g_t20_inject_ret, k_nonfatal[i], __ATOMIC_RELEASE);
            pr.timestamp_us = 4000 + (int64_t)i * 100;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
            assert(presp.out_bytes_written == 0u && (presp.out_flags & DIJUN_VPU_FLAG_NEED_MORE_INPUT) != 0u);
        }

        /* 5. STRM_ERROR (-2) with data_left advancing inside AU -> advances & decodes trailing AU! */
        uint8_t padded_au[160];
        padded_au[0] = 0xAAu; padded_au[1] = 0xBBu; padded_au[2] = 0xCCu; padded_au[3] = 0xDDu;
        memcpy(padded_au + 4u, au, au_len);
        assert(pwrite(in_fd, padded_au, au_len + 4u, 0) == (ssize_t)(au_len + 4u));
        __atomic_store_n(&g_t20_inject_ret, DIJUN_VCDEC_STRM_ERROR, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t20_advance_half, 1, __ATOMIC_RELEASE);
        pr.in_bytes_used = (uint32_t)(au_len + 4u); pr.timestamp_us = 5000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u && presp.timestamp_us == 5000);
        assert(sess->dec_consec_strm_err == 0u);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        /* 6. Transient STRM_ERROR (-2) & NO_REFERENCE (-18) tolerated, then reset on valid frame! */
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
        pr.in_bytes_used = (uint32_t)au_len;
        for (int i = 0; i < 10; i++) {
            __atomic_store_n(&g_t20_inject_ret,
                             (i & 1) ? DIJUN_VCDEC_NO_REFERENCE : DIJUN_VCDEC_STRM_ERROR,
                             __ATOMIC_RELEASE);
            pr.timestamp_us = 6000 + i * 100;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
            assert(presp.out_bytes_written == 0u && (presp.out_flags & DIJUN_VPU_FLAG_NEED_MORE_INPUT) != 0u);
        }
        assert(sess->dec_consec_strm_err == 10u);

        /* Good frame resets consec counter to 0 */
        __atomic_store_n(&g_t20_inject_ret, 0, __ATOMIC_RELEASE);
        pr.timestamp_us = 7000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u && sess->dec_consec_strm_err == 0u);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        /* 7. 64 consecutive STRM_ERROR (-2) packets: 1..63 return 0, 64th trips breaker -> -EIO! */
        __atomic_store_n(&g_t20_inject_ret, DIJUN_VCDEC_STRM_ERROR, __ATOMIC_RELEASE);
        for (int i = 1; i <= 63; i++) {
            pr.timestamp_us = 8000 + i * 10;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
            assert(sess->dec_consec_strm_err == (uint32_t)i);
        }
        pr.timestamp_us = 9000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == -EIO);
        assert(sess->dec_consec_strm_err == 64u);
        __atomic_store_n(&g_t20_inject_ret, 0, __ATOMIC_RELEASE);

        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    /* Part B: OMX end-to-end 1-byte corrupt packet + good frame -> zero 0x80001009 errors! */
    {
        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p2_t20");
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

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 256u; pd.video.nFrameHeight = 144u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        int32_t in_fds[2] = { -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[2] = { 0 }, *out_h[12] = { 0 };
        for (int i = 0; i < 2; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        uint8_t bad1 = 0xFFu;
        assert(pwrite(in_fds[0], &bad1, 1u, 0) == 1);
        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 256u, 144u, &au_len);
        assert(pwrite(in_fds[1], au, au_len, 0) == (ssize_t)au_len);

        for (int i = 0; i < 12; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        /* Packet 0: 1-byte HLS corrupt packet -> consumed without 0x80001009 */
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = 1u; in_h[0]->nTimeStamp = 1000; in_h[0]->nFlags = 0u;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);
        /* Packet 1: Valid IDR + EOS -> decoded cleanly! */
        in_h[1]->nOffset = 0u; in_h[1]->nFilledLen = (OMX_U32)au_len;
        in_h[1]->nTimeStamp = 2000; in_h[1]->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h[1]) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 2u || w.fbd_count < 2u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        assert(w.fbd_lens[0] > 0u && w.fbd_pts[0] == 2000 && (w.fbd_flags[0] & OMX_BUFFERFLAG_EOS) == 0u);
        assert(w.fbd_lens[1] == 0u && (w.fbd_flags[1] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&w.mu);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 2; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.2-T20] VCDecRet tolerance (-2/-18/-26/-99/16/bs_len=1) + 64x breaker + OMX zero 0x80001009\n");
}

/* ---- R3.2-T21: HDRS_RDY oversize/DPB-shortfall auto pool expansion reconfig + 3x loop guard ---- */
static void test_mod03_r3p2_t21_hdrs_rdy_pool_expansion_reconfig(const char *omx_so)
{
    int base_fds = count_open_fds();

    /* Part A: OMX end-to-end: initial 256x144 (12 bufs) receives 640x360 stream needing 16 DPB bufs ->
     *   auto RES_CHANGED(3u) raises Port 1 to 640x360 & nBufferCountMin/Actual >= 16 ->
     *   strict HDecoder PortDisable/Free/PortEnable/Allocate/FTB -> 3/3 zero-copy frames lossless! */
    {
        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p2_t21");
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

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 256u;
            pd.video.nFrameHeight = 144u;
            if (pidx == 0u) pd.nBufferCountActual = 4u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[4] = { -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[4] = { 0 };
        OMX_BUFFERHEADERTYPE *out_old[12] = { 0 };
        OMX_BUFFERHEADERTYPE *out_new[DIJUN_VPU_MAX_EXT_OUT_BUFS] = { 0 };
        for (int i = 0; i < 4; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_old[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        __atomic_store_n(&g_mock_hdrs_override_buf_num, 16u, __ATOMIC_RELEASE);

        uint8_t au640[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au640, sizeof(au640), DIJUN_VPU_CODEC_HEVC, 640u, 360u, &au_len);
        for (int i = 0; i < 3; i++) {
            assert(pwrite(in_fds[i], au640, au_len, 0) == (ssize_t)au_len);
        }
        for (int i = 0; i < 12; i++) {
            out_old[i]->nOffset = 0u; out_old[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_old[i]) == OMX_ErrorNone);
        }
        for (int i = 0; i < 3; i++) {
            in_h[i]->nOffset = 0u; in_h[i]->nFilledLen = (OMX_U32)au_len;
            in_h[i]->nTimeStamp = (int64_t)(i + 1) * 16666;
            in_h[i]->nFlags = (i == 0) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, in_h[i]) == OMX_ErrorNone);
        }

        /* Expect OMX_EventPortSettingsChanged (3u) with zero errors */
        pthread_mutex_lock(&w.mu);
        while (w.port_changed_count < 1u || w.ebd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.port_changed_raw_event == 3u && w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);

        /* Port 1 MUST now report 640x360 and nBufferCountMin/Actual == 24 (16 DPB + 8 consumer headroom, >= 16) */
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.nFrameWidth == 640u && pd.video.nFrameHeight == 360u);
        assert(pd.nBufferCountMin >= 16u && pd.nBufferCountActual >= 16u);
        assert(pd.nBufferCountMin == 24u && pd.nBufferCountActual == 24u);
        uint32_t new_cnt = pd.nBufferCountActual;
        assert(new_cnt <= DIJUN_VPU_MAX_EXT_OUT_BUFS);

        /* Strict HDecoder reconfig: PortDisable -> Free x 12 -> CmdComplete -> PortEnable -> Alloc x 24 -> FTB x 24 */
        assert(comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_old[i]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.port_dis_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        w.fbd_count = 0u;
        memset(w.fbd_lens, 0, sizeof(w.fbd_lens));
        memset(w.fbd_flags, 0, sizeof(w.fbd_flags));
        memset(w.fbd_pts, 0, sizeof(w.fbd_pts));
        pthread_mutex_unlock(&w.mu);

        assert(comp->SendCommand(h, OMX_CommandPortEnable, 1u, NULL) == OMX_ErrorNone);
        for (uint32_t i = 0u; i < new_cnt; i++) {
            assert(comp->AllocateBuffer(h, &out_new[i], 1u, NULL, 0u) == OMX_ErrorNone);
        }
        pthread_mutex_lock(&w.mu);
        while (w.port_en_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);

        for (uint32_t i = 0u; i < new_cnt; i++) {
            out_new[i]->nOffset = 0u; out_new[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_new[i]) == OMX_ErrorNone);
        }

        /* All 3 frames (AU0 replayed + AU1..AU2) delivered in 100% zero-copy EXT_POOL_MODE! */
        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 3u || w.fbd_count < 3u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        for (int i = 0; i < 3; i++) {
            assert(w.fbd_lens[i] > 0u);
            assert(w.fbd_pts[i] == (int64_t)(i + 1) * 16666);
        }
        pthread_mutex_unlock(&w.mu);

        OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
        assert(comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &fflg) == OMX_ErrorNone);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_STRIDE_REPACKED) == 0u);

        __atomic_store_n(&g_mock_hdrs_override_buf_num, 0u, __ATOMIC_RELEASE);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 4; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (uint32_t i = 0u; i < new_cnt; i++) assert(comp->FreeBuffer(h, 1u, out_new[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    /* Part B: Bounded 3-attempt reconfig guard on AFBC session prevents infinite loop -> -EIO */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 256u; cr.height = 144u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_AFBC_OUT;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint64_t afbc_min = dijun_vpu_calc_afbc_min_bytes(256u, 144u, 0, NULL, NULL);
        uint32_t afbc_sz = (uint32_t)((afbc_min + 4095ULL) & ~4095ULL);
        int out_fds[2] = { -1, -1 };
        for (int i = 0; i < 2; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, afbc_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = afbc_sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
            rr.color_format = DIJUN_VPU_FMT_NV12; rr.flags = DIJUN_VPU_FLAG_AFBC_OUT;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }
        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 256u, 144u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        __atomic_store_n(&g_mock_hdrs_override_buf_num, 6u, __ATOMIC_RELEASE);
        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 1000;
        struct dijun_vpu_process_resp_v2 presp;
        /* Attempt 1 via HDRS_RDY -> RES_CHANGED */
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u && sess->hdr_reconfig_attempts == 1u);

        uint32_t cur_gen = 1u;
        for (int iter = 0; iter < 3; iter++) {
            assert(dijun_vpu_hw_unreg_out_pool(sess, cur_gen) == 2);
            cur_gen = sess->active_pool_gen;
            for (int i = 0; i < 2; i++) {
                struct dijun_vpu_reg_buf_req rr;
                memset(&rr, 0, sizeof(rr));
                rr.pool_gen = cur_gen; rr.buf_id = (uint32_t)(i + 1); rr.size = afbc_sz;
                rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
                rr.color_format = DIJUN_VPU_FMT_NV12; rr.flags = DIJUN_VPU_FLAG_AFBC_OUT;
                assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
            }
            struct dijun_vpu_process_req_v2 dr;
            memset(&dr, 0, sizeof(dr));
            dr.width = 256u; dr.height = 144u;
            int drc = dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &presp);
            if (iter < 2) {
                assert(drc == 0 && (presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
                assert(sess->hdr_reconfig_attempts == (uint32_t)(iter + 2));
            } else {
                /* 3 attempts exhausted on AFBC -> fail closed with -EIO (no infinite loop!) */
                assert(drc == -EIO && sess->hdr_reconfig_attempts == 3u);
            }
        }
        __atomic_store_n(&g_mock_hdrs_override_buf_num, 0u, __ATOMIC_RELEASE);

        close(in_fd);
        for (int i = 0; i < 2; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.2-T21] HDRS_RDY oversize+DPB pool expansion reconfig (12->16, 256x144->640x360 ZC) + 3x loop guard\n");
}

/* ============================================================================
 * MOD03-R3.3 Comprehensive Unit Tests (T22..T25 covering Groups 0, 1, 2, 4)
 * ============================================================================ */

static void start_live_mock_server_custom(struct live_srv_handle *h, const char *sock_path,
                                          const struct dijun_vpu_sys_ops *sops,
                                          const struct dijun_vpu_hw_ops *hops)
{
    memset(h, 0, sizeof(*h));
    snprintf(h->sock_path, sizeof(h->sock_path), "%s", sock_path);
    unlink(sock_path);
    vpu_server_init_ext(&h->srv, sops, hops);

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

static size_t mod03_build_hevc_sps_nal_body(uint8_t *dst, size_t cap,
                                            uint32_t profile_idc, uint32_t chroma_idc,
                                            uint32_t w, uint32_t h, uint32_t bit_depth)
{
    uint8_t rbsp[128];
    struct dijun_bw bw;
    bw_init(&bw, rbsp, sizeof(rbsp));
    bw_put_bits(&bw, 0u, 4u); /* vps_id */
    bw_put_bits(&bw, 0u, 3u); /* max_sub_layers_minus1 */
    bw_put_bit(&bw, 1u);      /* temporal_id_nesting */
    bw_put_bits(&bw, 0u, 3u); /* profile_space(2)+tier(1) */
    bw_put_bits(&bw, profile_idc & 0x1Fu, 5u);
    bw_put_bits(&bw, 0x20000000u, 32u); /* compat */
    bw_put_bits(&bw, 0x90000000u, 32u); /* constraint hi */
    bw_put_bits(&bw, 0x00000000u, 16u); /* constraint lo */
    bw_put_bits(&bw, 120u, 8u);         /* level_idc */
    bw_put_ue(&bw, 0u);                 /* sps_id */
    bw_put_ue(&bw, chroma_idc);
    if (chroma_idc == 3u) bw_put_bit(&bw, 0u);
    bw_put_ue(&bw, w);
    bw_put_ue(&bw, h);
    bw_put_bit(&bw, 0u); /* conformance_window_flag */
    bw_put_ue(&bw, (bit_depth >= 8u) ? (bit_depth - 8u) : 0u);
    bw_put_ue(&bw, (bit_depth >= 8u) ? (bit_depth - 8u) : 0u);
    bw_put_ue(&bw, 4u); /* log2_max_poc_minus4 */
    bw_put_bit(&bw, 0u);
    bw_put_ue(&bw, 1u); bw_put_ue(&bw, 0u); bw_put_ue(&bw, 0u);
    for (int k = 0; k < 6; k++) bw_put_ue(&bw, 0u);
    bw_put_bit(&bw, 0u); /* scaling */
    bw_put_bit(&bw, 0u); /* amp */
    bw_put_bit(&bw, 0u); /* sao */
    bw_put_bit(&bw, 0u); /* pcm */
    bw_put_ue(&bw, 0u);  /* num_st_rps */
    bw_put_bit(&bw, 0u); /* lt_ref */
    bw_put_bit(&bw, 0u); /* tmvp */
    bw_put_bit(&bw, 0u); /* strong_intra */
    bw_put_bit(&bw, 0u); /* vui */
    bw_put_rbsp_trailing(&bw);

    assert(cap >= 4u);
    dst[0] = 0x42u; /* HEVC SPS (33<<1) */
    dst[1] = 0x01u;
    size_t pos = 2u;
    int zeros = 0;
    for (size_t i = 0u; i < bw.byte_pos; i++) {
        uint8_t b = rbsp[i];
        if (zeros == 2 && b <= 3u) {
            assert(pos < cap);
            dst[pos++] = 0x03u;
            zeros = 0;
        }
        assert(pos < cap);
        dst[pos++] = b;
        zeros = (b == 0u) ? (zeros + 1) : 0;
    }
    return pos;
}

static pthread_mutex_t g_r3p3_log_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_r3p3_log_buf[16384];

static void r3p3_log_reset(void)
{
    pthread_mutex_lock(&g_r3p3_log_mu);
    g_r3p3_log_buf[0] = '\0';
    pthread_mutex_unlock(&g_r3p3_log_mu);
}

static void r3p3_log_cb(const char *msg)
{
    if (!msg) return;
    pthread_mutex_lock(&g_r3p3_log_mu);
    size_t cur = strlen(g_r3p3_log_buf);
    if (cur + 2u < sizeof(g_r3p3_log_buf)) {
        snprintf(g_r3p3_log_buf + cur, sizeof(g_r3p3_log_buf) - cur, "%s\n", msg);
    }
    pthread_mutex_unlock(&g_r3p3_log_mu);
}

static uint32_t r3p3_log_count_substr(const char *needle)
{
    uint32_t cnt = 0u;
    pthread_mutex_lock(&g_r3p3_log_mu);
    const char *p = g_r3p3_log_buf;
    size_t nlen = strlen(needle);
    while (nlen > 0u && (p = strstr(p, needle)) != NULL) {
        cnt++;
        p += nlen;
    }
    pthread_mutex_unlock(&g_r3p3_log_mu);
    return cnt;
}

/* T22 shared decode injector */
static int32_t g_t22_inject_dret = 0;
static int     g_t22_advance_4b  = 0;
static uint32_t g_t22_dec_calls  = 0u;
static uint8_t  g_t22_last_seen_bs[64];
static uint32_t g_t22_last_seen_len = 0u;

static int32_t mod03_t22_wrap_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    __atomic_fetch_add(&g_t22_dec_calls, 1u, __ATOMIC_RELAXED);
    const uint8_t *in_b = (const uint8_t *)in_ptr;
    const uint8_t *va = NULL;
    uint32_t len = 0u;
    memcpy(&va, in_b + 0x10u, sizeof(void *));
    memcpy(&len, in_b + 0x18u, 4u);
    if (va && len > 0u) {
        uint32_t cpy = (len < sizeof(g_t22_last_seen_bs)) ? len : (uint32_t)sizeof(g_t22_last_seen_bs);
        memcpy(g_t22_last_seen_bs, va, cpy);
        __atomic_store_n(&g_t22_last_seen_len, len, __ATOMIC_RELEASE);
    }

    int32_t inj = __atomic_load_n(&g_t22_inject_dret, __ATOMIC_ACQUIRE);
    if (inj != 0) {
        if (__atomic_exchange_n(&g_t22_advance_4b, 0, __ATOMIC_ACQ_REL) && len > 4u) {
            uint64_t ba = 0u;
            memcpy(&ba, in_b + 0x20u, 8u);
            const uint8_t *nva = va + 4u;
            uint64_t nba = ba + 4u;
            uint32_t left = len - 4u;
            uint8_t *ob = (uint8_t *)out_ptr;
            memcpy(ob + 0x00u, &nva, sizeof(void *));
            memcpy(ob + 0x08u, &nba, 8u);
            memcpy(ob + 0x10u, &left, 4u);
            __atomic_store_n(&g_t22_inject_dret, 0, __ATOMIC_RELEASE);
        }
        return inj;
    }
    return mock_vcdec_decode(inst, out_ptr, in_ptr);
}

/* ---- R3.3-T22: Group 0 (0A -19..-25 & -27 split, 0B avcC/hvcC, 0C S_ISCHR & fatal stop-feed, 0D hex16) ---- */
static void test_mod03_r3p3_t22_group0_dret27_tol19_25_avcc_hvcc_schr_fatal_drain(const char *omx_so)
{
    int base_fds = count_open_fds();

    /* Part A: 0A (-19..-25 tolerance, -27 split, pool-only fallback) + 0C S_ISCHR + 0D hex16 cap-2 */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t22_wrap_decode;
        __atomic_store_n(&g_t22_inject_dret, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t22_advance_4b, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t22_dec_calls, 0u, __ATOMIC_RELEASE);
        r3p3_log_reset();

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3p3_log_cb, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_AVC;
        cr.width = 320u; cr.height = 240u; cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        /* 0C: S_ISCHR guard on /dev/null MUST return -EOPNOTSUPP */
        int null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        assert(null_fd >= 0);
        void *mp = NULL;
        size_t msz = 0u;
        assert(dijun_vpu_hw_mem_map_fd_cached(sess, null_fd, 16u, PROT_READ, &mp, &msz) == -EOPNOTSUPP);
        close(null_fd);

        uint32_t sb = dijun_vpu_aligned_stride_bytes(320u, DIJUN_VPU_FMT_NV12);
        uint32_t nv12_sz = sb * 240u * 3u / 2u;
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, nv12_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = nv12_sz;
            rr.stride_bytes = sb; rr.chroma_stride = sb; rr.slice_height = 240u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }

        /* Real progressive H.264 High Profile 320x240 SPS + PPS + IDR */
        static const uint8_t k_avc_ok[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0x64u, 0x00u, 0x1Fu, 0xACu, 0xB4u, 0x0Au, 0x0Fu, 0xC8u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x68u, 0xEEu, 0x3Cu, 0x80u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x65u, 0x88u, 0x84u, 0x00u, 0x10u
        };
        /* Real H.264 Interlaced Main Profile SPS (frame_mbs_only_flag==0, 320x256) + IDR */
        static const uint8_t k_avc_interlaced[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0x4Du, 0x00u, 0x1Fu, 0xDAu, 0x05u, 0x04u, 0x32u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x65u, 0x88u, 0x84u, 0x00u, 0x10u
        };
        /* Real H.264 High 4:2:2 Profile SPS (profile_idc==122, chroma_idc==2) + IDR */
        static const uint8_t k_avc_422[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0x7Au, 0x00u, 0x1Fu, 0xBCu, 0xB4u, 0x0Au, 0x0Fu, 0xC8u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x65u, 0x88u, 0x84u, 0x00u, 0x10u
        };
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 8192u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, k_avc_ok, sizeof(k_avc_ok), 0) == (ssize_t)sizeof(k_avc_ok));

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 320u; pr.height = 240u; pr.in_bytes_used = (uint32_t)sizeof(k_avc_ok);
        struct dijun_vpu_process_resp_v2 presp;

        /* 0A-1: -19..-25 all tolerated with ZERO ext_fallback! */
        for (int32_t code = DIJUN_VCDEC_PARAM_SET_ERROR;
             code >= DIJUN_VCDEC_STREAM_ERROR_DEDECTED; code--) {
            __atomic_store_n(&g_t22_inject_dret, code, __ATOMIC_RELEASE);
            pr.timestamp_us = 1000 + (-code) * 10;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
            assert((presp.out_flags & DIJUN_VPU_FLAG_NEED_MORE_INPUT) != 0u);
            assert(sess->ext_fallback_attempted == 0 && sess->ext_fallback_active == 0);
        }
        assert(sess->dec_consec_strm_err == 7u);

        /* -19 with data_left > 0 && next_va > cur_va skips 4B garbage and decodes trailing AU */
        uint8_t pad_ok[64];
        pad_ok[0] = 0xDEu; pad_ok[1] = 0xADu; pad_ok[2] = 0xBEu; pad_ok[3] = 0xEFu;
        memcpy(pad_ok + 4u, k_avc_ok, sizeof(k_avc_ok));
        assert(pwrite(in_fd, pad_ok, sizeof(k_avc_ok) + 4u, 0) == (ssize_t)(sizeof(k_avc_ok) + 4u));
        pr.in_bytes_used = (uint32_t)(sizeof(k_avc_ok) + 4u);
        __atomic_store_n(&g_t22_inject_dret, DIJUN_VCDEC_PARAM_SET_ERROR, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t22_advance_4b, 1, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u && sess->dec_consec_strm_err == 0u);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        /* 0A-2 Case 1: H.264 interlaced SPS + dret=-27 -> immediate -EOPNOTSUPP + NO ext_fallback + 0D hex16! */
        assert(pwrite(in_fd, k_avc_interlaced, sizeof(k_avc_interlaced), 0) == (ssize_t)sizeof(k_avc_interlaced));
        pr.in_bytes_used = (uint32_t)sizeof(k_avc_interlaced);
        __atomic_store_n(&g_t22_inject_dret, DIJUN_VCDEC_STREAM_PROFILE_NOT_SUPPORTED, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == -EOPNOTSUPP);
        assert(sess->ext_fallback_attempted == 0 && sess->ext_fallback_active == 0);
        assert(r3p3_log_count_substr("hex16=00000001674d001fda05043200000001") == 1u);
        assert(r3p3_log_count_substr("unsupported_sps dret=-27") == 1u);

        /* 0A-2 Case 1b: H.264 High 4:2:2 (profile=122) + dret=-27 -> immediate -EOPNOTSUPP + 2nd hex16! */
        assert(pwrite(in_fd, k_avc_422, sizeof(k_avc_422), 0) == (ssize_t)sizeof(k_avc_422));
        pr.in_bytes_used = (uint32_t)sizeof(k_avc_422);
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == -EOPNOTSUPP);
        assert(sess->ext_fallback_attempted == 0);
        assert(r3p3_log_count_substr("hex16=") == 2u);

        /* 0A-2 Case 2: Corrupt packet (!scan.has_param) + dret=-27 -> clears hdr_cache_len, self-heals on clean SPS+IDR,
         * and 3rd unexpected dret does NOT emit hex16 (0D per-session cap == 2)! */
        static const uint8_t k_corrupt_vcl[] = { 0x00u, 0x00u, 0x00u, 0x01u, 0x61u, 0x9Au, 0xFFu, 0x00u };
        assert(sess->hdr_cache_len > 0u);
        assert(pwrite(in_fd, k_corrupt_vcl, sizeof(k_corrupt_vcl), 0) == (ssize_t)sizeof(k_corrupt_vcl));
        pr.in_bytes_used = (uint32_t)sizeof(k_corrupt_vcl);
        for (int i = 0; i < 3; i++) {
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
            assert(sess->hdr_cache_len == 0u);
            assert(sess->dec_consec_strm_err == (uint32_t)(i + 1));
        }
        assert(r3p3_log_count_substr("hex16=") == 2u); /* Cap 2 per session! */

        /* Clean SPS+IDR self-heals & resets dec_consec_strm_err to 0 */
        __atomic_store_n(&g_t22_inject_dret, 0, __ATOMIC_RELEASE);
        assert(pwrite(in_fd, k_avc_ok, sizeof(k_avc_ok), 0) == (ssize_t)sizeof(k_avc_ok));
        pr.in_bytes_used = (uint32_t)sizeof(k_avc_ok);
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u && sess->dec_consec_strm_err == 0u);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        /* 8 consecutive corrupt -27 packets trip breaker -> -EOPNOTSUPP (zero ext_fallback!) */
        assert(pwrite(in_fd, k_corrupt_vcl, sizeof(k_corrupt_vcl), 0) == (ssize_t)sizeof(k_corrupt_vcl));
        pr.in_bytes_used = (uint32_t)sizeof(k_corrupt_vcl);
        __atomic_store_n(&g_t22_inject_dret, DIJUN_VCDEC_STREAM_PROFILE_NOT_SUPPORTED, __ATOMIC_RELEASE);
        for (int i = 1; i <= 7; i++) {
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
            assert(sess->dec_consec_strm_err == (uint32_t)i);
        }
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == -EOPNOTSUPP);
        assert(sess->dec_consec_strm_err == 8u && sess->ext_fallback_attempted == 0);

        /* Non-pool negative dret (-8 DEC_STREAM_NOT_SUPPORTED) MUST NOT trigger ext_fallback! */
        __atomic_store_n(&g_t22_inject_dret, DIJUN_VCDEC_STREAM_NOT_SUPPORTED, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == -EIO);
        assert(sess->ext_fallback_attempted == 0);

        /* Pool-related negative dret (-9 DEC_EXT_BUFFER_REJECTED) DOES trigger single-shot ext_fallback! */
        __atomic_store_n(&g_t22_inject_dret, DIJUN_VCDEC_EXT_BUFFER_REJECTED, __ATOMIC_RELEASE);
        assert(pwrite(in_fd, k_avc_ok, sizeof(k_avc_ok), 0) == (ssize_t)sizeof(k_avc_ok));
        pr.in_bytes_used = (uint32_t)sizeof(k_avc_ok);
        /* Note: after fallback retries, clear inject so retry succeeds or fails cleanly */
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == -EIO);
        assert(sess->ext_fallback_attempted == 1 && sess->ext_fallback_active == 1);
        __atomic_store_n(&g_t22_inject_dret, 0, __ATOMIC_RELEASE);

        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);

        /* 0A-2 Case 1c: HEVC 4:2:2 SPS (chroma_idc==2) + dret=-27 -> immediate -EOPNOTSUPP */
        {
            struct dijun_vpu_create_req_v2 hcr;
            memset(&hcr, 0, sizeof(hcr));
            hcr.codec_type = DIJUN_VPU_CODEC_HEVC;
            hcr.width = 320u; hcr.height = 240u; hcr.fps = 30u;
            hcr.color_format = DIJUN_VPU_FMT_NV12; hcr.bit_depth = 8u;
            struct dijun_vpu_hw_session *hsess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &hcr, &hsess, &cresp) == 0 && hsess != NULL);
            uint8_t hevc_422[256];
            hevc_422[0] = 0u; hevc_422[1] = 0u; hevc_422[2] = 0u; hevc_422[3] = 1u;
            size_t slen = mod03_build_hevc_sps_nal_body(hevc_422 + 4u, 180u, 4u, 2u, 320u, 240u, 8u);
            size_t pos = 4u + slen;
            static const uint8_t k_hevc_idr[] = { 0x00u, 0x00u, 0x00u, 0x01u, 0x26u, 0x01u, 0xAFu, 0x00u };
            memcpy(hevc_422 + pos, k_hevc_idr, sizeof(k_hevc_idr));
            pos += sizeof(k_hevc_idr);

            int hfd_in = -1, hfd_out = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &hfd_in, NULL) == 0);
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, nv12_sz, &hfd_out, NULL) == 0);
            assert(pwrite(hfd_in, hevc_422, pos, 0) == (ssize_t)pos);
            struct dijun_vpu_process_req_v2 hpr;
            memset(&hpr, 0, sizeof(hpr));
            hpr.width = 320u; hpr.height = 240u; hpr.in_bytes_used = (uint32_t)pos; hpr.out_capacity = nv12_sz;
            __atomic_store_n(&g_t22_inject_dret, DIJUN_VCDEC_STREAM_PROFILE_NOT_SUPPORTED, __ATOMIC_RELEASE);
            assert(dijun_vpu_hw_dec_process_frame(hsess, &hpr, hfd_in, hfd_out, &presp) == -EOPNOTSUPP);
            __atomic_store_n(&g_t22_inject_dret, 0, __ATOMIC_RELEASE);
            close(hfd_in); close(hfd_out);
            dijun_vpu_hw_session_destroy(&hw, hsess);
        }

        /* 0B: avcC & hvcC lossless expansion + 4-byte length-prefixed AU conversion + OOB safety */
        {
            /* 0B-1: avcC -> Annex-B + 4B length-prefixed AVC IDR */
            struct dijun_vpu_create_req_v2 acr;
            memset(&acr, 0, sizeof(acr));
            acr.codec_type = DIJUN_VPU_CODEC_AVC;
            acr.width = 320u; acr.height = 240u; acr.fps = 30u;
            acr.color_format = DIJUN_VPU_FMT_NV12; acr.bit_depth = 8u;
            struct dijun_vpu_hw_session *asess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &acr, &asess, &cresp) == 0 && asess != NULL);

            static const uint8_t k_sps_raw[] = { 0x67u, 0x64u, 0x00u, 0x1Fu, 0xACu, 0xB4u, 0x0Au, 0x0Fu, 0xC8u };
            static const uint8_t k_pps_raw[] = { 0x68u, 0xEEu, 0x3Cu, 0x80u };
            uint8_t avcc[64];
            size_t ap = 0u;
            avcc[ap++] = 0x01u; avcc[ap++] = 0x64u; avcc[ap++] = 0x00u; avcc[ap++] = 0x1Fu;
            avcc[ap++] = 0xFFu; /* lengthSizeMinusOne = 3 -> 4 bytes */
            avcc[ap++] = 0xE1u; /* 1 SPS */
            avcc[ap++] = 0x00u; avcc[ap++] = (uint8_t)sizeof(k_sps_raw);
            memcpy(avcc + ap, k_sps_raw, sizeof(k_sps_raw)); ap += sizeof(k_sps_raw);
            avcc[ap++] = 0x01u; /* 1 PPS */
            avcc[ap++] = 0x00u; avcc[ap++] = (uint8_t)sizeof(k_pps_raw);
            memcpy(avcc + ap, k_pps_raw, sizeof(k_pps_raw)); ap += sizeof(k_pps_raw);

            int afd_in = -1, afd_out = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &afd_in, NULL) == 0);
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, nv12_sz, &afd_out, NULL) == 0);
            assert(pwrite(afd_in, avcc, ap, 0) == (ssize_t)ap);

            struct dijun_vpu_process_req_v2 apr;
            memset(&apr, 0, sizeof(apr));
            apr.width = 320u; apr.height = 240u; apr.in_bytes_used = (uint32_t)ap;
            apr.flags = DIJUN_VPU_FLAG_CODECCFG;
            assert(dijun_vpu_hw_dec_process_frame(asess, &apr, afd_in, -1, &presp) == 0);
            assert(asess->nal_len_size == 4u);
            assert(asess->hdr_cache_len == 4u + sizeof(k_sps_raw) + 4u + sizeof(k_pps_raw));
            assert(asess->hdr_cache[0] == 0u && asess->hdr_cache[1] == 0u &&
                   asess->hdr_cache[2] == 0u && asess->hdr_cache[3] == 1u &&
                   asess->hdr_cache[4] == 0x67u);

            /* 4-byte length-prefixed AVC IDR (no Annex-B start code!) */
            static const uint8_t k_avcc_au[] = {
                0x00u, 0x00u, 0x00u, 0x05u, 0x65u, 0x88u, 0x84u, 0x00u, 0x10u
            };
            assert(pwrite(afd_in, k_avcc_au, sizeof(k_avcc_au), 0) == (ssize_t)sizeof(k_avcc_au));
            apr.flags = 0u; apr.in_bytes_used = (uint32_t)sizeof(k_avcc_au); apr.out_capacity = nv12_sz;
            assert(dijun_vpu_hw_dec_process_frame(asess, &apr, afd_in, afd_out, &presp) == 0);
            assert(presp.out_bytes_written > 0u);
            /* Verify hardware received Annex-B hdr_cache + 00 00 00 01 65... */
            assert(g_t22_last_seen_bs[0] == 0u && g_t22_last_seen_bs[3] == 1u && g_t22_last_seen_bs[4] == 0x67u);
            assert(g_t22_last_seen_bs[asess->hdr_cache_len + 3u] == 1u &&
                   g_t22_last_seen_bs[asess->hdr_cache_len + 4u] == 0x65u);

            /* Truncated/OOB avcC and bogus 0x7FFFFFFF AU length MUST NOT crash or OOB read */
            uint8_t bad_avcc[10] = { 0x01u, 0x64u, 0x00u, 0x1Fu, 0xFFu, 0xE1u, 0x00u, 0xFFu, 0x67u, 0x00u };
            assert(pwrite(afd_in, bad_avcc, sizeof(bad_avcc), 0) == (ssize_t)sizeof(bad_avcc));
            apr.flags = DIJUN_VPU_FLAG_CODECCFG; apr.in_bytes_used = (uint32_t)sizeof(bad_avcc);
            assert(dijun_vpu_hw_dec_process_frame(asess, &apr, afd_in, -1, &presp) == 0);
            uint8_t bad_len_au[12] = { 0x7Fu, 0xFFu, 0xFFu, 0xFFu, 0x65u, 0x88u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u };
            assert(pwrite(afd_in, bad_len_au, sizeof(bad_len_au), 0) == (ssize_t)sizeof(bad_len_au));
            apr.flags = 0u; apr.in_bytes_used = (uint32_t)sizeof(bad_len_au);
            (void)dijun_vpu_hw_dec_process_frame(asess, &apr, afd_in, afd_out, &presp);

            close(afd_in); close(afd_out);
            dijun_vpu_hw_session_destroy(&hw, asess);

            /* 0B-2: hvcC -> Annex-B (including 260B AU whose 4B length starts with 00 00 01 04!) */
            struct dijun_vpu_create_req_v2 hcr;
            memset(&hcr, 0, sizeof(hcr));
            hcr.codec_type = DIJUN_VPU_CODEC_HEVC;
            hcr.width = 256u; hcr.height = 144u; hcr.fps = 30u;
            hcr.color_format = DIJUN_VPU_FMT_NV12; hcr.bit_depth = 8u;
            struct dijun_vpu_hw_session *hsess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &hcr, &hsess, &cresp) == 0 && hsess != NULL);

            static const uint8_t k_hvps[] = { 0x40u, 0x01u, 0x0Cu, 0x01u };
            static const uint8_t k_hsps[] = { 0x42u, 0x01u, 'D', 'J', 'V', '2', 0x01u, 0x00u, 0x00u, 0x90u, 8u, 0x00u };
            static const uint8_t k_hpps[] = { 0x44u, 0x01u, 0xC0u, 0xF2u };
            uint8_t hvcc[128];
            memset(hvcc, 0, sizeof(hvcc));
            hvcc[0] = 0x01u;
            hvcc[21] = 0x0Fu; /* lengthSizeMinusOne = 3 -> 4 bytes */
            hvcc[22] = 3u;    /* 3 arrays: VPS, SPS, PPS */
            size_t hp = 23u;
            hvcc[hp++] = 0xA0u; hvcc[hp++] = 0u; hvcc[hp++] = 1u; hvcc[hp++] = 0u; hvcc[hp++] = (uint8_t)sizeof(k_hvps);
            memcpy(hvcc + hp, k_hvps, sizeof(k_hvps)); hp += sizeof(k_hvps);
            hvcc[hp++] = 0xA1u; hvcc[hp++] = 0u; hvcc[hp++] = 1u; hvcc[hp++] = 0u; hvcc[hp++] = (uint8_t)sizeof(k_hsps);
            memcpy(hvcc + hp, k_hsps, sizeof(k_hsps)); hp += sizeof(k_hsps);
            hvcc[hp++] = 0xA2u; hvcc[hp++] = 0u; hvcc[hp++] = 1u; hvcc[hp++] = 0u; hvcc[hp++] = (uint8_t)sizeof(k_hpps);
            memcpy(hvcc + hp, k_hpps, sizeof(k_hpps)); hp += sizeof(k_hpps);

            int hfd_in = -1, hfd_out = -1;
            uint32_t h_sz = 256u * 160u * 3u / 2u;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &hfd_in, NULL) == 0);
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, h_sz, &hfd_out, NULL) == 0);
            assert(pwrite(hfd_in, hvcc, hp, 0) == (ssize_t)hp);

            struct dijun_vpu_process_req_v2 hpr;
            memset(&hpr, 0, sizeof(hpr));
            hpr.width = 256u; hpr.height = 144u; hpr.in_bytes_used = (uint32_t)hp;
            hpr.flags = DIJUN_VPU_FLAG_CODECCFG;
            assert(dijun_vpu_hw_dec_process_frame(hsess, &hpr, hfd_in, -1, &presp) == 0);
            assert(hsess->nal_len_size == 4u && hsess->hdr_cache_len == 12u + sizeof(k_hvps) + sizeof(k_hsps) + sizeof(k_hpps));

            uint8_t hvcc_au[264];
            memset(hvcc_au, 0x55, sizeof(hvcc_au));
            hvcc_au[0] = 0x00u; hvcc_au[1] = 0x00u; hvcc_au[2] = 0x01u; hvcc_au[3] = 0x04u; /* 260B! */
            hvcc_au[4] = 0x26u; hvcc_au[5] = 0x01u;
            assert(pwrite(hfd_in, hvcc_au, sizeof(hvcc_au), 0) == (ssize_t)sizeof(hvcc_au));
            hpr.flags = 0u; hpr.in_bytes_used = (uint32_t)sizeof(hvcc_au); hpr.out_capacity = h_sz;
            assert(dijun_vpu_hw_dec_process_frame(hsess, &hpr, hfd_in, hfd_out, &presp) == 0);
            assert(presp.out_bytes_written > 0u);
            close(hfd_in); close(hfd_out);
            dijun_vpu_hw_session_destroy(&hw, hsess);
        }

        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    /* Part B: OMX end-to-end -27 unsupported SPS -> OMX_ErrorUnsupportedSetting (0x80001019)
     * + 0C hw_fatal_err immediate stop-feed drains remaining in_q with ZERO extra IPC! */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t22_wrap_decode;
        __atomic_store_n(&g_t22_inject_dret, DIJUN_VCDEC_STREAM_PROFILE_NOT_SUPPORTED, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t22_advance_4b, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t22_dec_calls, 0u, __ATOMIC_RELEASE);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p3_t22");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 320u; pd.video.nFrameHeight = 240u;
            if (pidx == 0u) pd.nBufferCountActual = 6u;
            if (pidx == 1u) pd.nBufferCountActual = 6u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        int32_t in_fds[6] = { -1, -1, -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[6] = { 0 }, *out_h[6] = { 0 };
        for (int i = 0; i < 6; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 6; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        static const uint8_t k_avc_interlaced[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x67u, 0x4Du, 0x00u, 0x1Fu, 0xDAu, 0x05u, 0x04u, 0x32u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x65u, 0x88u, 0x84u, 0x00u, 0x10u
        };
        /* Queue 5 interlaced frames BEFORE supplying out_q so all 5 sit in in_q simultaneously! */
        for (int i = 0; i < 5; i++) {
            assert(pwrite(in_fds[i], k_avc_interlaced, sizeof(k_avc_interlaced), 0) == (ssize_t)sizeof(k_avc_interlaced));
            in_h[i]->nOffset = 0u; in_h[i]->nFilledLen = (OMX_U32)sizeof(k_avc_interlaced);
            in_h[i]->nTimeStamp = (int64_t)(i + 1) * 1000; in_h[i]->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
            assert(comp->EmptyThisBuffer(h, in_h[i]) == OMX_ErrorNone);
        }
        for (int i = 0; i < 6; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }

        /* Expect immediate OMX_ErrorUnsupportedSetting (0x80001019) + ALL 5 in_q EBD'd with ONLY 1 vcdec_decode IPC! */
        pthread_mutex_lock(&w.mu);
        while (w.err_count < 1u || w.ebd_count < 5u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.last_err == OMX_ErrorUnsupportedSetting);
        assert(w.err_count == 1u);
        pthread_mutex_unlock(&w.mu);
        assert(__atomic_load_n(&g_t22_dec_calls, __ATOMIC_ACQUIRE) == 1u);
        assert(comp->EmptyThisBuffer(h, in_h[5]) == OMX_ErrorUnsupportedSetting);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 6; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 6; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
        __atomic_store_n(&g_t22_inject_dret, 0, __ATOMIC_RELEASE);
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.3-T22] Group0: -19..-25 tol, -27 split->0x80001019, avcC/hvcC->AnnexB, S_ISCHR, fatal stop-feed, 0D hex16\n");
}

/* T23 wrappers for Group 1 (reset_iq AFBC fallback, unreg release+reinit+Step4, reg_out_buf stale/-EINVAL) */
static int      g_t23_fail_set_info_mode = 0; /* 0=normal, 1=fail AFBC only, 2=fail all */
static int      g_t23_fail_vcdec_init    = 0;
static uint32_t g_t23_memmap_calls       = 0u;
static int    (*g_t23_orig_ioctl)(int, unsigned long, void *) = NULL;

static int mod03_t23_wrap_ioctl(int fd, unsigned long req, void *arg)
{
    if (req == DIJUN_VPU_MEMMAP_IOVA) {
        __atomic_fetch_add(&g_t23_memmap_calls, 1u, __ATOMIC_RELAXED);
    }
    return g_t23_orig_ioctl(fd, req, arg);
}

static int32_t mod03_t23_wrap_set_info(void *inst, const void *cfg_ptr)
{
    int mode = __atomic_load_n(&g_t23_fail_set_info_mode, __ATOMIC_ACQUIRE);
    const uint8_t *sc = (const uint8_t *)cfg_ptr;
    uint32_t pp_comp = 0u;
    memcpy(&pp_comp, sc + 0x1a0u, 4u);
    if (mode == 2 || (mode == 1 && pp_comp != 0u)) return -1;
    return mock_vcdec_set_info(inst, cfg_ptr);
}

static int32_t mod03_t23_wrap_vcdec_init(void **out_inst, const void *cfg_ptr)
{
    if (__atomic_load_n(&g_t23_fail_vcdec_init, __ATOMIC_ACQUIRE)) return -5;
    return mock_vcdec_init(out_inst, cfg_ptr);
}

/* ---- R3.3-T23: Group 1 (10-bit CODECCONFIG single reconfig + reset_iq retry + unreg reinit/Step4 + reg stale/8-on-10) ---- */
static void test_mod03_r3p3_t23_group1_nezha_10bit_codeccfg_unreg_reinit_stale_gen(const char *omx_so)
{
    int base_fds = count_open_fds();

    /* Part A: Layer A Group 1.2 + 1.3 + 1.4 */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        g_t23_orig_ioctl = sops.ioctl_fn;
        sops.ioctl_fn = mod03_t23_wrap_ioctl;
        hops.vcdec_set_info = mod03_t23_wrap_set_info;
        hops.vcdec_init = mod03_t23_wrap_vcdec_init;
        __atomic_store_n(&g_t23_fail_set_info_mode, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t23_fail_vcdec_init, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t23_memmap_calls, 0u, __ATOMIC_RELEASE);
        r3p3_log_reset();

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3p3_log_cb, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 256u; cr.height = 144u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_AFBC_OUT;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint64_t afbc_min = dijun_vpu_calc_afbc_min_bytes(256u, 144u, 0, NULL, NULL);
        uint32_t afbc_sz = (uint32_t)((afbc_min + 4095ULL) & ~4095ULL);
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, afbc_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 2u; rr.buf_id = (uint32_t)(i + 1); rr.size = afbc_sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
            rr.color_format = DIJUN_VPU_FMT_NV12; rr.flags = DIJUN_VPU_FLAG_AFBC_OUT;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }
        assert(sess->active_pool_gen == 2u && sess->ext_afbc_active == 1);

        /* 1.4a: Stale pool_gen (1 < active 2) rejected with -ESTALE BEFORE MEMMAP_IOVA! */
        uint32_t map_before = __atomic_load_n(&g_t23_memmap_calls, __ATOMIC_ACQUIRE);
        {
            struct dijun_vpu_reg_buf_req stale_rr;
            memset(&stale_rr, 0, sizeof(stale_rr));
            stale_rr.pool_gen = 1u; stale_rr.buf_id = 99u; stale_rr.size = afbc_sz;
            stale_rr.stride_bytes = 256u; stale_rr.chroma_stride = 256u; stale_rr.slice_height = 160u;
            stale_rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &stale_rr, out_fds[0]) == -ESTALE);
            assert(__atomic_load_n(&g_t23_memmap_calls, __ATOMIC_ACQUIRE) == map_before);
        }

        /* Decode 1 frame so hw_dec_hdrs_ready == 1 */
        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 256u, 144u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 1000;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u && sess->hw_dec_hdrs_ready == 1);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        /* 1.2: reset_iq_for_reconfig with AFBC set_info fail -> clears afbc & retries linearly -> PASS */
        __atomic_store_n(&g_t23_fail_set_info_mode, 1, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_dec_reset_iq_for_reconfig(sess) == 0);
        assert(sess->ext_afbc_active == 0);

        /* 1.3a: unreg_out_pool when reset_iq STILL fails -> release + reinit + Step 4 frees ALL 4 slots! */
        __atomic_store_n(&g_t23_fail_set_info_mode, 2, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_unreg_out_pool(sess, 2u) == 4);
        assert(mock_active_iova_count() == 0u);
        assert(sess->hw_dec_inst != NULL);
        assert(r3p3_log_count_substr("unreg_out_pool summary:") == 1u);

        /* 1.3b: Even when reinit FAILS, Step 4 STILL frees ALL slots (0 IOVA / 0 slot leak!) */
        __atomic_store_n(&g_t23_fail_set_info_mode, 0, __ATOMIC_RELEASE);
        for (int i = 0; i < 4; i++) {
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 3u; rr.buf_id = (uint32_t)(i + 1); rr.size = afbc_sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        if (presp.out_bytes_written > 0u) {
            assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);
        }
        __atomic_store_n(&g_t23_fail_set_info_mode, 2, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t23_fail_vcdec_init, 1, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_unreg_out_pool(sess, 3u) < 0);
        assert(mock_active_iova_count() == 0u); /* Step 4 STILL freed every slot! */
        __atomic_store_n(&g_t23_fail_set_info_mode, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t23_fail_vcdec_init, 0, __ATOMIC_RELEASE);

        /* 1.4b: 10-bit session rejects 8-bit slot with -EINVAL BEFORE MEMMAP_IOVA & keeps P010 format */
        sess->bit_depth = 10u;
        sess->ext_color_format = DIJUN_VPU_FMT_P010;
        map_before = __atomic_load_n(&g_t23_memmap_calls, __ATOMIC_ACQUIRE);
        {
            struct dijun_vpu_reg_buf_req bad8;
            memset(&bad8, 0, sizeof(bad8));
            bad8.pool_gen = 4u; bad8.buf_id = 1u; bad8.size = afbc_sz;
            bad8.stride_bytes = 256u; bad8.chroma_stride = 256u; bad8.slice_height = 160u;
            bad8.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &bad8, out_fds[0]) == -EINVAL);
            assert(__atomic_load_n(&g_t23_memmap_calls, __ATOMIC_ACQUIRE) == map_before);
            assert(sess->ext_color_format == DIJUN_VPU_FMT_P010);
        }

        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    /* Part B: OMX end-to-end Nezha AiMax standalone 10-bit HEVC CODECCONFIG on 8-bit NV12 pool ->
     * SINGLE PortSettingsChanged(P010), pauses in_q until single clean PortDisable/Enable -> 4/4 frames! */
    {
        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p3_t23");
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

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 256u; pd.video.nFrameHeight = 144u;
            if (pidx == 0u) pd.nBufferCountActual = 6u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        int32_t in_fds[6] = { -1, -1, -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[6] = { 0 }, *out_old[12] = { 0 }, *out_new[12] = { 0 };
        for (int i = 0; i < 6; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_old[i], 1u, NULL, 0u) == OMX_ErrorNone);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        static const uint8_t k_hevc10_cfg[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x01u, 0x0Cu, 0x01u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x42u, 0x01u,
            'D', 'J', 'V', '2', 0x01u, 0x00u, 0x00u, 0x90u, 10u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x44u, 0x01u, 0xC0u, 0xF2u
        };
        static const uint8_t k_hevc10_idr[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x26u, 0x01u, 0xAFu, 0x00u
        };
        assert(pwrite(in_fds[0], k_hevc10_cfg, sizeof(k_hevc10_cfg), 0) == (ssize_t)sizeof(k_hevc10_cfg));
        for (int i = 1; i <= 4; i++) {
            assert(pwrite(in_fds[i], k_hevc10_idr, sizeof(k_hevc10_idr), 0) == (ssize_t)sizeof(k_hevc10_idr));
        }
        for (int i = 0; i < 12; i++) {
            out_old[i]->nOffset = 0u; out_old[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_old[i]) == OMX_ErrorNone);
        }
        /* Queue standalone 10-bit CODECCONFIG + 4 VCL frames back-to-back */
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)sizeof(k_hevc10_cfg);
        in_h[0]->nTimeStamp = 0; in_h[0]->nFlags = OMX_BUFFERFLAG_CODECCONFIG;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);
        for (int i = 1; i <= 4; i++) {
            in_h[i]->nOffset = 0u; in_h[i]->nFilledLen = (OMX_U32)sizeof(k_hevc10_idr);
            in_h[i]->nTimeStamp = (int64_t)i * 10000;
            in_h[i]->nFlags = (i == 1 ? OMX_BUFFERFLAG_SYNCFRAME : 0u) | (i == 4 ? OMX_BUFFERFLAG_EOS : 0u);
            assert(comp->EmptyThisBuffer(h, in_h[i]) == OMX_ErrorNone);
        }

        pthread_mutex_lock(&w.mu);
        while (w.port_changed_count < 1u || w.ebd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);
        struct timespec slp10 = { .tv_sec = 0, .tv_nsec = 15000000L };
        nanosleep(&slp10, NULL);

        /* Verify CODECCONFIG paused in_q before VCL frames ran (ebd_count == 1, err_count == 0!) */
        pthread_mutex_lock(&w.mu);
        assert(w.err_count == 0u && w.ebd_count == 1u && w.port_changed_count == 1u);
        pthread_mutex_unlock(&w.mu);

        /* Verify Port 1 switched to P010 right after CODECCONFIG */
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.eColorFormat == (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010);

        /* Perform ONE clean PortDisable(1) -> FreeBuffer -> PortEnable(1) -> AllocateBuffer(P010) -> FTB priming */
        comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_old[i]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.port_dis_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        w.fbd_count = 0u;
        pthread_mutex_unlock(&w.mu);

        comp->SendCommand(h, OMX_CommandPortEnable, 1u, NULL);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_new[i], 1u, NULL, 0u) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.port_en_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);

        for (int i = 0; i < 12; i++) {
            out_new[i]->nOffset = 0u; out_new[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_new[i]) == OMX_ErrorNone);
        }

        /* Expect ALL 4 VCL frames + empty EOS with ZERO errors and ONLY 1 PortSettingsChanged total! */
        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 5u || w.fbd_count < 5u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        assert(w.port_changed_count == 1u); /* Strictly NO double reconfig! */
        for (int i = 0; i < 4; i++) {
            assert(w.fbd_lens[i] > 0u && w.fbd_pts[i] == (int64_t)(i + 1) * 10000);
            assert((w.fbd_flags[i] & OMX_BUFFERFLAG_EOS) == 0u);
        }
        assert(w.fbd_lens[4] == 0u && (w.fbd_flags[4] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&w.mu);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 6; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_new[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.3-T23] Group1: 10-bit CODECCONFIG single reconfig + reset_iq linear retry + unreg reinit/Step4 + stale/-EINVAL\n");
}

/* T24 shared mocks for Group 2 */
static uint32_t g_t24_init_ec_mode  = 0xFFFFFFFFu;
static uint32_t g_t24_init_ec_ratio = 0xFFFFFFFFu;
static int      g_t24_bp_block_dec  = 0;
static uint32_t g_t24_consumed_cnt  = 0u;
static int      g_t24_burst_mode    = 0;
static uint32_t g_t24_burst_queued  = 0u;
static uint64_t g_t24_orphan_ba     = 0u;
static uint32_t g_t24_chroma_sh     = 0u;

static int32_t mod03_t24_wrap_vcdec_init(void **out_inst, const void *cfg_ptr)
{
    const uint8_t *cfg = (const uint8_t *)cfg_ptr;
    uint32_t em = 0u, er = 0u;
    memcpy(&em, cfg + 0x10u, 4u);
    memcpy(&er, cfg + 0x14u, 4u);
    __atomic_store_n(&g_t24_init_ec_mode, em, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t24_init_ec_ratio, er, __ATOMIC_RELEASE);
    return mock_vcdec_init(out_inst, cfg_ptr);
}

static int32_t mod03_t24_wrap_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    if (__atomic_load_n(&g_t24_bp_block_dec, __ATOMIC_ACQUIRE)) {
        return DIJUN_VCDEC_WAITING_FOR_BUFFER;
    }
    int32_t r = mock_vcdec_decode(inst, out_ptr, in_ptr);
    if (__atomic_load_n(&g_t24_burst_mode, __ATOMIC_ACQUIRE) && r == DIJUN_VCDEC_PIC_DECODED) {
        /* Simulate B-frame reorder burst: 1st AU buffers, 2nd AU makes 2 pictures ready */
        __atomic_fetch_add(&g_t24_burst_queued, 1u, __ATOMIC_ACQ_REL);
    }
    return r;
}

static int32_t mod03_t24_wrap_next_pic(void *inst, void *pic_ptr, uint32_t eos)
{
    uint64_t oba = __atomic_exchange_n(&g_t24_orphan_ba, 0u, __ATOMIC_ACQ_REL);
    if (oba != 0u) {
        int32_t r = mock_vcdec_next_picture(inst, pic_ptr, eos);
        if (r == DIJUN_VCDEC_PIC_RDY) {
            uint8_t *pb = (uint8_t *)pic_ptr;
            memcpy(pb + DIJUN_VCDEC_PIC_OFF_LUMA_BA, &oba, 8u);
        }
        return r;
    }
    if (__atomic_load_n(&g_t24_burst_mode, __ATOMIC_ACQUIRE)) {
        /* On AU 0 (burst_queued == 1), withhold display output so hw_dec_in_flight stays 1 */
        uint32_t q = __atomic_load_n(&g_t24_burst_queued, __ATOMIC_ACQUIRE);
        if (q == 1u && !eos) {
            return DIJUN_VCDEC_OK;
        }
    }
    int32_t r = mock_vcdec_next_picture(inst, pic_ptr, eos);
    uint32_t csh = __atomic_load_n(&g_t24_chroma_sh, __ATOMIC_ACQUIRE);
    if (r == DIJUN_VCDEC_PIC_RDY && csh > 0u) {
        uint8_t *pb = (uint8_t *)pic_ptr;
        uint64_t luma_ba = 0u;
        uint32_t stride = 0u;
        memcpy(&luma_ba, pb + DIJUN_VCDEC_PIC_OFF_LUMA_BA, 8u);
        memcpy(&stride, pb + DIJUN_VCDEC_PIC_OFF_STRIDE, 4u);
        uint64_t cba = luma_ba + (uint64_t)stride * (uint64_t)csh;
        memcpy(pb + DIJUN_VCDEC_PIC_OFF_CHROMA_BA, &cba, 8u);
    }
    return r;
}

static int32_t mod03_t24_wrap_pic_consumed(void *inst, void *pic_ptr)
{
    __atomic_fetch_add(&g_t24_consumed_cnt, 1u, __ATOMIC_RELAXED);
    if (__atomic_load_n(&g_t24_bp_block_dec, __ATOMIC_ACQUIRE) == 1) {
        __atomic_store_n(&g_t24_bp_block_dec, 0, __ATOMIC_RELEASE);
    }
    return mock_vcdec_pic_consumed(inst, pic_ptr);
}

static int mod03_read_dmta_u32(int fd, off_t page_off, uint32_t target_key, uint32_t *out_val)
{
    uint8_t page[4096];
    if (pread(fd, page, sizeof(page), page_off) != (ssize_t)sizeof(page)) return -1;
    uint32_t magic = 0u, ver = 0u, cnt = 0u;
    memcpy(&magic, page + 0u, 4u);
    memcpy(&ver, page + 4u, 4u);
    memcpy(&cnt, page + 16u, 4u);
    if (magic != 0x444D5441u || ver != 4u || cnt > 32u) return -1;
    for (uint32_t i = 0u; i < cnt; i++) {
        uint32_t k = 0u, fl = 0u;
        uint16_t off = 0u, len = 0u;
        size_t eoff = 32u + (size_t)i * 12u;
        memcpy(&k, page + eoff + 0u, 4u);
        memcpy(&off, page + eoff + 4u, 2u);
        memcpy(&len, page + eoff + 6u, 2u);
        memcpy(&fl, page + eoff + 8u, 4u);
        if (fl == 1u && k == target_key && len == 4u && (uint32_t)off + 4u <= 3680u) {
            memcpy(out_val, page + 32u + 32u * 12u + off, 4u);
            return 0;
        }
    }
    return -1;
}

/* ---- R3.3-T24: Group 2 (backpressure + orphan slot + normal peek + pts_ring + ec_mode=3 + DMTA slice_h) ---- */
static void test_mod03_r3p3_t24_group2_backpressure_orphan_peek_pts_ecmode3_dmta_sliceh(const char *omx_so)
{
    int base_fds = count_open_fds();

    /* Part A: Layer A ec_mode=3/ec_ratio=10 + CLIENT_BACKPRESSURE vs legacy + normal AU peek + pts_ring */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_init = mod03_t24_wrap_vcdec_init;
        hops.vcdec_decode = mod03_t24_wrap_decode;
        hops.vcdec_next_picture = mod03_t24_wrap_next_pic;
        hops.vcdec_pic_consumed = mod03_t24_wrap_pic_consumed;
        __atomic_store_n(&g_t24_init_ec_mode, 0xFFFFFFFFu, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t24_init_ec_ratio, 0xFFFFFFFFu, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t24_bp_block_dec, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t24_burst_mode, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t24_burst_queued, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t24_orphan_ba, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t24_chroma_sh, 0u, __ATOMIC_RELEASE);

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 256u; cr.height = 144u; cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        /* 2.4: OS4 stock ec_mode == 3u && ec_ratio == 10u */
        assert(__atomic_load_n(&g_t24_init_ec_mode, __ATOMIC_ACQUIRE) == 3u);
        assert(__atomic_load_n(&g_t24_init_ec_ratio, __ATOMIC_ACQUIRE) == 10u);

        uint32_t nv12_sz = 256u * 160u * 3u / 2u;
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, nv12_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = nv12_sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 256u, 144u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        /* 2.3a: Normal AU B-frame burst peek (maybe_peek_next_pic relaxed to hw_dec_in_flight > 0) */
        __atomic_store_n(&g_t24_burst_mode, 1, __ATOMIC_RELEASE);
        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.in_bytes_used = (uint32_t)au_len;
        struct dijun_vpu_process_resp_v2 presp;
        /* AU 0 buffered (in_flight=1, 0 output yet) */
        pr.timestamp_us = 10000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written == 0u && sess->hw_dec_in_flight == 1u);
        /* AU 1 decodes & releases AU 0 -> hw_dec_in_flight still 1 -> peeks AU 1 & sets MORE_OUTPUT! */
        pr.timestamp_us = 20000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u && presp.timestamp_us == 10000);
        assert((presp.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) != 0u);
        assert(sess->has_eos_peek_pic == 1);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);
        /* Drain non-EOS immediately pops peeked AU 1 (pts=20000) */
        struct dijun_vpu_process_req_v2 dr;
        memset(&dr, 0, sizeof(dr));
        dr.width = 256u; dr.height = 144u;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u && presp.timestamp_us == 20000);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);
        __atomic_store_n(&g_t24_burst_mode, 0, __ATOMIC_RELEASE);

        /* 2.1a: CLIENT_BACKPRESSURE sets EXT_BUF_MISS WITHOUT NEED_MORE_INPUT and NEVER overwrites res_chg_pkt */
        __atomic_store_n(&g_t24_bp_block_dec, 2, __ATOMIC_RELEASE);
        pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        pr.timestamp_us = 30000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_EXT_BUF_MISS) != 0u);
        assert((presp.out_flags & DIJUN_VPU_FLAG_NEED_MORE_INPUT) == 0u);
        assert(sess->res_chg_pkt == NULL);

        /* Without CLIENT_BACKPRESSURE: legacy compat preserves EXT_BUF_MISS | NEED_MORE_INPUT + stash */
        pr.flags = 0u;
        pr.timestamp_us = 40000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert((presp.out_flags & (DIJUN_VPU_FLAG_EXT_BUF_MISS | DIJUN_VPU_FLAG_NEED_MORE_INPUT)) ==
               (DIJUN_VPU_FLAG_EXT_BUF_MISS | DIJUN_VPU_FLAG_NEED_MORE_INPUT));
        assert(sess->res_chg_pkt != NULL && sess->res_chg_pkt_pts == 40000);
        __atomic_store_n(&g_t24_bp_block_dec, 0, __ATOMIC_RELEASE);

        /* 2.3b: pts_ring non-future fallback */
        dijun_vpu_pts_rpu_clear(sess);
        /* Very first frame with empty ring & no history uses fallback_pts */
        assert(dijun_vpu_pts_ring_take(sess, 999u, 100000) == 100000);
        /* Put B-frame reorder entries: P(199999), B1(133333), B2(166666) */
        dijun_vpu_pts_ring_put(sess, 10u, 199999);
        dijun_vpu_pts_ring_put(sess, 11u, 133333);
        dijun_vpu_pts_ring_put(sess, 12u, 166666);
        /* pic_id miss MUST pick oldest unconsumed display-order PTS (133333), NEVER future fallback 9999999! */
        assert(dijun_vpu_pts_ring_take(sess, 777u, 9999999) == 133333);
        assert(sess->last_emitted_pts == 133333 && sess->last_pts_delta == 33333);
        assert(dijun_vpu_pts_ring_take(sess, 778u, 9999999) == 166666);
        assert(dijun_vpu_pts_ring_take(sess, 10u, 9999999) == 199999);
        /* Empty ring with history -> extrapolates last_emitted_pts + last_pts_delta (233332), NEVER 9999999! */
        assert(dijun_vpu_pts_ring_take(sess, 779u, 9999999) == 233332);

        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    /* Part B: OMX end-to-end EXT_BUF_MISS backpressure hold/release + 0ms Flush interrupt +
     *         orphan slot RETURN_OUT_BUF + DMTA_KEY_DIJUN_SLICE_H (0x444A5348) verification! */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t24_wrap_decode;
        hops.vcdec_next_picture = mod03_t24_wrap_next_pic;
        hops.vcdec_pic_consumed = mod03_t24_wrap_pic_consumed;
        __atomic_store_n(&g_t24_bp_block_dec, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t24_consumed_cnt, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t24_burst_mode, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t24_orphan_ba, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t24_chroma_sh, 1088u, __ATOMIC_RELEASE);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p3_t24");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1920u; pd.video.nFrameHeight = 1080u;
            if (pidx == 0u) pd.nBufferCountActual = 6u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        int32_t in_fds[6] = { -1, -1, -1, -1, -1, -1 };
        int dup_out_fds[12];
        off_t dmta_offs[12];
        OMX_BUFFERHEADERTYPE *in_h[6] = { 0 }, *out_h[12] = { 0 };
        for (int i = 0; i < 6; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
            ohos_buffer_handle_full bh;
            memcpy(&bh, out_h[i]->pBuffer, sizeof(bh));
            dup_out_fds[i] = fcntl(bh.fd, F_DUPFD_CLOEXEC, 0);
            assert(dup_out_fds[i] >= 0);
            dmta_offs[i] = (off_t)(bh.size - 4096);
            /* 2.5a (MOD04-R4): Verify init_surface_dmta_v4_buffer wrote compact DMTA_KEY_DIJUN_SLICE_H == 1080,
             * then frame 0 (mock uncropped chroma_sh=1088) dynamically updates DMTA_KEY_DIJUN_SLICE_H -> 1088! */
            uint32_t init_sh = 0u;
            assert(mod03_read_dmta_u32(dup_out_fds[i], dmta_offs[i], 0x444A5348u, &init_sh) == 0);
            assert(init_sh == 1080u);
        }

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1920u, 1080u, &au_len);
        for (int i = 0; i < 6; i++) {
            assert(pwrite(in_fds[i], au, au_len, 0) == (ssize_t)au_len);
        }
        for (int i = 0; i < 12; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }

        /* Frame 0 decodes normally -> verify DMTA_KEY_DIJUN_SLICE_H == 1088 on emitted slot! */
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)au_len;
        in_h[0]->nTimeStamp = 10000; in_h[0]->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 1u || w.fbd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && w.fbd_lens[0] > 0u);
        OMX_BUFFERHEADERTYPE *held_fbd = w.last_fbd_hdr;
        pthread_mutex_unlock(&w.mu);

        int held_idx = -1;
        for (int i = 0; i < 12; i++) {
            if (out_h[i] == held_fbd) { held_idx = i; break; }
        }
        assert(held_idx >= 0);
        uint32_t dec_sh = 0u;
        assert(mod03_read_dmta_u32(dup_out_fds[held_idx], dmta_offs[held_idx], 0x444A5348u, &dec_sh) == 0);
        assert(dec_sh == 1088u);

        /* 2.1b: Trigger EXT_BUF_MISS backpressure on Frame 1 -> NO EBD until FTB returns held_fbd! */
        __atomic_store_n(&g_t24_bp_block_dec, 1, __ATOMIC_RELEASE);
        in_h[1]->nOffset = 0u; in_h[1]->nFilledLen = (OMX_U32)au_len;
        in_h[1]->nTimeStamp = 20000; in_h[1]->nFlags = 0u;
        assert(comp->EmptyThisBuffer(h, in_h[1]) == OMX_ErrorNone);
        struct timespec slp15 = { .tv_sec = 0, .tv_nsec = 15000000L };
        nanosleep(&slp15, NULL);
        pthread_mutex_lock(&w.mu);
        assert(w.ebd_count == 1u && w.fbd_count == 1u && w.err_count == 0u); /* Backpressure holding Frame 1! */
        pthread_mutex_unlock(&w.mu);

        /* Return held_fbd via FTB -> wakes worker in 0ms, RETURN_OUT_BUF unblocks dec, Frame 1 decodes cleanly! */
        held_fbd->nOffset = 0u; held_fbd->nFilledLen = 0u;
        assert(comp->FillThisBuffer(h, held_fbd) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 2u || w.fbd_count < 2u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && w.fbd_pts[1] == 20000);
        OMX_BUFFERHEADERTYPE *held_fbd2 = w.last_fbd_hdr;
        pthread_mutex_unlock(&w.mu);

        /* 2.2: Orphan HW slot safety: force next_pic to return an IOVA belonging to held_fbd2 (NOT in out_q!)
         * -> OMX MUST NOT fabricate FillBufferDone on wrong buffer, and MUST call RETURN_OUT_BUF! */
        {
            uint64_t orphan_iova = 0u;
            pthread_mutex_lock(&srv.srv.mu);
            struct dijun_vpu_hw_session *hws = NULL;
            for (size_t si = 0u; si < MAX_VPU_SESSIONS; si++) {
                if (srv.srv.sessions[si].in_use && srv.srv.sessions[si].hw_sess) {
                    hws = srv.srv.sessions[si].hw_sess;
                    break;
                }
            }
            assert(hws != NULL);
            pthread_mutex_lock(&hws->buf_mu);
            for (uint32_t k = 0u; k < DIJUN_VPU_MAX_EXT_OUT_BUFS; k++) {
                if (hws->ext_out_pool[k].state == EXT_BUF_OWNED_BY_CLIENT) {
                    /* Temporarily mark IN_DECODER so claim_decoded_slot can match it for the orphan test */
                    orphan_iova = hws->ext_out_pool[k].iova;
                    hws->ext_out_pool[k].state = EXT_BUF_IN_DECODER;
                    break;
                }
            }
            pthread_mutex_unlock(&hws->buf_mu);
            pthread_mutex_unlock(&srv.srv.mu);
            assert(orphan_iova != 0u);

            uint32_t cons_before = __atomic_load_n(&g_t24_consumed_cnt, __ATOMIC_ACQUIRE);
            __atomic_store_n(&g_t24_orphan_ba, orphan_iova, __ATOMIC_RELEASE);
            in_h[2]->nOffset = 0u; in_h[2]->nFilledLen = (OMX_U32)au_len;
            in_h[2]->nTimeStamp = 30000; in_h[2]->nFlags = 0u;
            assert(comp->EmptyThisBuffer(h, in_h[2]) == OMX_ErrorNone);
            pthread_mutex_lock(&w.mu);
            while (w.ebd_count < 3u) pthread_cond_wait(&w.cv, &w.mu);
            pthread_mutex_unlock(&w.mu);
            nanosleep(&slp15, NULL);
            /* ZERO fabricated FillBufferDone (fbd_count stays 2) AND orphan returned (consumed_cnt incremented)! */
            pthread_mutex_lock(&w.mu);
            assert(w.fbd_count == 2u && w.err_count == 0u);
            pthread_mutex_unlock(&w.mu);
            assert(__atomic_load_n(&g_t24_consumed_cnt, __ATOMIC_ACQUIRE) > cons_before);
            held_fbd2->nOffset = 0u; held_fbd2->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, held_fbd2) == OMX_ErrorNone);
        }

        /* 2.1c: Permanent EXT_BUF_MISS interrupted in 0ms by OMX_CommandFlush (zero deadlock!) */
        __atomic_store_n(&g_t24_bp_block_dec, 2, __ATOMIC_RELEASE);
        in_h[3]->nOffset = 0u; in_h[3]->nFilledLen = (OMX_U32)au_len;
        in_h[3]->nTimeStamp = 40000; in_h[3]->nFlags = 0u;
        assert(comp->EmptyThisBuffer(h, in_h[3]) == OMX_ErrorNone);
        nanosleep(&slp15, NULL);

        struct timespec fl_t0, fl_t1;
        clock_gettime(CLOCK_MONOTONIC, &fl_t0);
        assert(comp->SendCommand(h, OMX_CommandFlush, OMX_ALL, NULL) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.flush_done_cnt < 2u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);
        clock_gettime(CLOCK_MONOTONIC, &fl_t1);
        double fl_ms = (double)(fl_t1.tv_sec - fl_t0.tv_sec) * 1000.0 +
                       (double)(fl_t1.tv_nsec - fl_t0.tv_nsec) / 1e6;
        assert(fl_ms < 200.0); /* Woke immediately without hanging! */
        __atomic_store_n(&g_t24_bp_block_dec, 0, __ATOMIC_RELEASE);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 6; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            close(dup_out_fds[i]);
            assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        }
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
        __atomic_store_n(&g_t24_chroma_sh, 0u, __ATOMIC_RELEASE);
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.3-T24] Group2: EXT_BUF_MISS backpressure+0ms Flush, orphan return, B-frame peek, pts_ring, ec_mode=3, DMTA slice_h\n");
}

/* T25 concurrent diag log writer thread */
struct t25_diag_arg {
    const char *path;
    int tid;
};

static void *t25_diag_writer_fn(void *arg)
{
    struct t25_diag_arg *a = (struct t25_diag_arg *)arg;
    char line[360];
    for (int i = 0; i < 360; i++) {
        int n = snprintf(line, sizeof(line),
                         "[t=%d seq=%04d] R3.3 diag rotation stress payload 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
                         a->tid, i);
        assert(n > 0);
        vpu_diag_rotate_write_file(a->path, line, (size_t)n);
    }
    return NULL;
}

/* ---- R3.3-T25: Group 4 (256KB atomic .prev rotation + 0666 + zero umask race + ext_buf_miss 1/4/16/64n rate limit) ---- */
static void test_mod03_r3p3_t25_group4_diag_log_256kb_rotation_and_4_logs(void)
{
    int base_fds = count_open_fds();
    assert(DIJUN_VPU_DIAG_MAX_SZ == 256u * 1024u);

    /* Part A: 4-thread concurrent 256KB atomic .prev rotation + 0666 mode + umask untouched */
    char log_path[160], prev_path[192];
    const char *td = getenv("TMPDIR");
    if (td && td[0] && strlen(td) < 120u) {
        snprintf(log_path, sizeof(log_path), "%s/m03_r3p3_diag_%d.log", td, (int)getpid());
    } else {
        snprintf(log_path, sizeof(log_path), "/tmp/m03_r3p3_diag_%d.log", (int)getpid());
    }
    snprintf(prev_path, sizeof(prev_path), "%s.prev", log_path);
    unlink(log_path);
    unlink(prev_path);

    mode_t orig_umask = umask(0022);
    pthread_t ths[4];
    struct t25_diag_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].path = log_path;
        args[i].tid = i;
        assert(pthread_create(&ths[i], NULL, t25_diag_writer_fn, &args[i]) == 0);
    }
    for (int i = 0; i < 4; i++) pthread_join(ths[i], NULL);

    /* Process umask MUST still be 0022 (never mutated to 0!) */
    mode_t after_umask = umask(orig_umask);
    assert(after_umask == 0022);

    struct stat st_cur, st_prev;
    assert(stat(log_path, &st_cur) == 0);
    assert(stat(prev_path, &st_prev) == 0);
    assert((size_t)st_prev.st_size >= DIJUN_VPU_DIAG_MAX_SZ);
    assert((size_t)st_cur.st_size > 0u && (size_t)st_cur.st_size < DIJUN_VPU_DIAG_MAX_SZ + 1024u);
    assert((st_cur.st_mode & 0777) == 0666);
    unlink(log_path);
    unlink(prev_path);

    /* Part B: ext_buf_miss rate-limited 1/4/16/64n across 70 misses -> exactly 4 diag lines (1,4,16,64)! */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t24_wrap_decode;
        __atomic_store_n(&g_t24_bp_block_dec, 2, __ATOMIC_RELEASE);
        r3p3_log_reset();

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3p3_log_cb, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 256u; cr.height = 144u; cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t nv12_sz = 256u * 160u * 3u / 2u;
        int out_fds[4] = { -1, -1, -1, -1 };
        int in_fd = -1;
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, nv12_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = nv12_sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 256u, 144u, &au_len);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.in_bytes_used = (uint32_t)au_len;
        pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_process_resp_v2 presp;
        for (int i = 0; i < 70; i++) {
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
            assert((presp.out_flags & DIJUN_VPU_FLAG_EXT_BUF_MISS) != 0u);
        }
        assert(sess->ext_buf_miss_count == 70u);
        assert(r3p3_log_count_substr("ext_buf_miss:") == 4u); /* cnt=1, 4, 16, 64 */
        assert(r3p3_log_count_substr("cnt=1 ") == 1u);
        assert(r3p3_log_count_substr("cnt=4 ") == 1u);
        assert(r3p3_log_count_substr("cnt=16 ") == 1u);
        assert(r3p3_log_count_substr("cnt=64 ") == 1u);

        __atomic_store_n(&g_t24_bp_block_dec, 0, __ATOMIC_RELEASE);
        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.3-T25] Group4: 256KB atomic .prev rotation + 0666 + zero umask race + ext_buf_miss 1/4/16/64n rate limit\n");
}

/* ============================================================================
 * MOD03-R3.4-T26: Event-driven EXT_BUF_MISS zero-spin, <10ms FTB fast return
 *                 at in_q_len==0, seamless FTB resume during ext_miss_wait,
 *                 high-Ref +8 headroom single expand (12->20, 5->16 no-op),
 *                 and ext_buf_miss dec=/ret= observability counters.
 * ============================================================================ */
static pthread_mutex_t g_t26_cons_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_t26_cons_cv = PTHREAD_COND_INITIALIZER;
static uint32_t        g_t26_dec_calls = 0u;
static int             g_t26_block_dec = 0;
static uint32_t        g_t26_consumed_cnt = 0u;

static int32_t mod03_t26_wrap_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    __atomic_fetch_add(&g_t26_dec_calls, 1u, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&g_t26_block_dec, __ATOMIC_ACQUIRE) != 0) {
        return DIJUN_VCDEC_WAITING_FOR_BUFFER;
    }
    return mock_vcdec_decode(inst, out_ptr, in_ptr);
}

static int32_t mod03_t26_wrap_pic_consumed(void *inst, void *pic_ptr)
{
    int32_t r = mock_vcdec_pic_consumed(inst, pic_ptr);
    pthread_mutex_lock(&g_t26_cons_mu);
    g_t26_consumed_cnt++;
    if (__atomic_load_n(&g_t26_block_dec, __ATOMIC_ACQUIRE) == 1) {
        __atomic_store_n(&g_t26_block_dec, 0, __ATOMIC_RELEASE);
    }
    pthread_cond_broadcast(&g_t26_cons_cv);
    pthread_mutex_unlock(&g_t26_cons_mu);
    return r;
}

static void test_mod03_r3p4_t26_backpressure_fastreturn_headroom_and_obs(const char *omx_so)
{
    int base_fds = count_open_fds();

    /* Part A: Verify (1) 0 extra OP_PROCESS_FRAME_V2 during 70ms ext_miss_wait,
     *                (2) <10ms OP_RETURN_OUT_BUF on FTB when in_q_len == 0,
     *                (3) immediate OP_RETURN_OUT_BUF + resume on FTB when ext_miss_wait == 1 (0 drops). */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t26_wrap_decode;
        hops.vcdec_pic_consumed = mod03_t26_wrap_pic_consumed;
        __atomic_store_n(&g_t26_dec_calls, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t26_block_dec, 0, __ATOMIC_RELEASE);
        pthread_mutex_lock(&g_t26_cons_mu);
        g_t26_consumed_cnt = 0u;
        pthread_mutex_unlock(&g_t26_cons_mu);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p4_t26a");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 720u;
            if (pidx == 0u) pd.nBufferCountActual = 6u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        int32_t in_fds[6] = { -1, -1, -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[6] = { 0 }, *out_h[12] = { 0 };
        for (int i = 0; i < 6; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1280u, 720u, &au_len);
        for (int i = 0; i < 6; i++) {
            assert(pwrite(in_fds[i], au, au_len, 0) == (ssize_t)au_len);
        }
        for (int i = 0; i < 12; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }

        /* Decode Frame 0 -> client holds held0, in_q_len is strictly 0 */
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)au_len;
        in_h[0]->nTimeStamp = 10000; in_h[0]->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 1u || w.fbd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && w.fbd_pts[0] == 10000 && w.fbd_lens[0] > 0u);
        OMX_BUFFERHEADERTYPE *held0 = w.last_fbd_hdr;
        pthread_mutex_unlock(&w.mu);

        /* (2) With in_q_len == 0, FTB MUST wake worker in <10ms and emit OP_RETURN_OUT_BUF immediately! */
        pthread_mutex_lock(&g_t26_cons_mu);
        uint32_t cons0 = g_t26_consumed_cnt;
        pthread_mutex_unlock(&g_t26_cons_mu);
        struct timespec rt0, rt1, dl_ts;
        clock_gettime(CLOCK_MONOTONIC, &rt0);
        held0->nOffset = 0u; held0->nFilledLen = 0u;
        assert(comp->FillThisBuffer(h, held0) == OMX_ErrorNone);
        clock_gettime(CLOCK_REALTIME, &dl_ts);
        dl_ts.tv_sec += 1;
        pthread_mutex_lock(&g_t26_cons_mu);
        while (g_t26_consumed_cnt == cons0) {
            int wrc = pthread_cond_timedwait(&g_t26_cons_cv, &g_t26_cons_mu, &dl_ts);
            assert(wrc == 0);
        }
        pthread_mutex_unlock(&g_t26_cons_mu);
        clock_gettime(CLOCK_MONOTONIC, &rt1);
        double fast_ret_ms = (double)(rt1.tv_sec - rt0.tv_sec) * 1000.0 +
                             (double)(rt1.tv_nsec - rt0.tv_nsec) / 1e6;
        assert(fast_ret_ms < 10.0);
        pthread_mutex_lock(&w.mu);
        assert(w.ebd_count == 1u && w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);

        /* Decode Frame 1 -> hold held1 so we can return it later to unblock EXT_BUF_MISS */
        in_h[1]->nOffset = 0u; in_h[1]->nFilledLen = (OMX_U32)au_len;
        in_h[1]->nTimeStamp = 20000; in_h[1]->nFlags = 0u;
        assert(comp->EmptyThisBuffer(h, in_h[1]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 2u || w.fbd_count < 2u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && w.fbd_pts[1] == 20000 && w.fbd_lens[1] > 0u);
        OMX_BUFFERHEADERTYPE *held1 = w.last_fbd_hdr;
        pthread_mutex_unlock(&w.mu);

        /* (1) Trigger EXT_BUF_MISS (ext_miss_wait == 1) and verify 0 extra OP_PROCESS_FRAME_V2 over 70ms! */
        __atomic_store_n(&g_t26_block_dec, 1, __ATOMIC_RELEASE);
        uint32_t dec_before_f2 = __atomic_load_n(&g_t26_dec_calls, __ATOMIC_ACQUIRE);
        in_h[2]->nOffset = 0u; in_h[2]->nFilledLen = (OMX_U32)au_len;
        in_h[2]->nTimeStamp = 30000; in_h[2]->nFlags = 0u;
        assert(comp->EmptyThisBuffer(h, in_h[2]) == OMX_ErrorNone);

        struct timespec slp2 = { .tv_sec = 0, .tv_nsec = 2000000L };
        for (int spin = 0; spin < 100; spin++) {
            if (__atomic_load_n(&g_t26_dec_calls, __ATOMIC_ACQUIRE) > dec_before_f2) break;
            nanosleep(&slp2, NULL);
        }
        assert(__atomic_load_n(&g_t26_dec_calls, __ATOMIC_ACQUIRE) > dec_before_f2);
        struct timespec slp10 = { .tv_sec = 0, .tv_nsec = 10000000L };
        nanosleep(&slp10, NULL);
        uint32_t dec_parked = __atomic_load_n(&g_t26_dec_calls, __ATOMIC_ACQUIRE);

        struct timespec slp70 = { .tv_sec = 0, .tv_nsec = 70000000L };
        nanosleep(&slp70, NULL);
        uint32_t dec_after_70ms = __atomic_load_n(&g_t26_dec_calls, __ATOMIC_ACQUIRE);
        assert(dec_after_70ms == dec_parked); /* Strictly 0 idle spin IPC calls during >60ms! */
        pthread_mutex_lock(&w.mu);
        assert(w.ebd_count == 2u && w.fbd_count == 2u && w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);

        /* (3) While ext_miss_wait == 1, FTB(held1) MUST immediately return slot, clear ext_miss_wait,
         *     and decode Frame 2 + Frame 3 seamlessly with 0 dropped frames! */
        pthread_mutex_lock(&g_t26_cons_mu);
        uint32_t cons_before_r3 = g_t26_consumed_cnt;
        pthread_mutex_unlock(&g_t26_cons_mu);
        held1->nOffset = 0u; held1->nFilledLen = 0u;
        assert(comp->FillThisBuffer(h, held1) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 3u || w.fbd_count < 3u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && w.fbd_pts[2] == 30000 && w.fbd_lens[2] > 0u);
        OMX_BUFFERHEADERTYPE *held2 = w.last_fbd_hdr;
        pthread_mutex_unlock(&w.mu);
        pthread_mutex_lock(&g_t26_cons_mu);
        assert(g_t26_consumed_cnt > cons_before_r3);
        pthread_mutex_unlock(&g_t26_cons_mu);

        held2->nOffset = 0u; held2->nFilledLen = 0u;
        assert(comp->FillThisBuffer(h, held2) == OMX_ErrorNone);
        in_h[3]->nOffset = 0u; in_h[3]->nFilledLen = (OMX_U32)au_len;
        in_h[3]->nTimeStamp = 40000; in_h[3]->nFlags = 0u;
        assert(comp->EmptyThisBuffer(h, in_h[3]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 4u || w.fbd_count < 4u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && w.fbd_pts[3] == 40000 && w.fbd_lens[3] > 0u);
        OMX_BUFFERHEADERTYPE *held3 = w.last_fbd_hdr;
        pthread_mutex_unlock(&w.mu);
        held3->nOffset = 0u; held3->nFilledLen = 0u;
        assert(comp->FillThisBuffer(h, held3) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 6; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
        __atomic_store_n(&g_t26_block_dec, 0, __ATOMIC_RELEASE);
    }

    /* Part B: Verify (4) High-Ref req_bufs=12 in 16 slots triggers single expand to 20 slots,
     *                while normal 720p req_bufs=5 in 16 slots triggers ZERO extra reconfig! */
    for (int sub = 0; sub < 2; sub++) {
        uint32_t req_bufs = (sub == 0) ? 5u : 12u;
        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), sub == 0 ? "r3p4_t26b0" : "r3p4_t26b1");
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

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 720u;
            if (pidx == 0u) pd.nBufferCountActual = 4u;
            if (pidx == 1u) pd.nBufferCountActual = 16u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        int32_t in_fds[4] = { -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[4] = { 0 };
        OMX_BUFFERHEADERTYPE *out_old[16] = { 0 };
        OMX_BUFFERHEADERTYPE *out_new[20] = { 0 };
        for (int i = 0; i < 4; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->AllocateBuffer(h, &out_old[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        __atomic_store_n(&g_mock_hdrs_override_buf_num, req_bufs, __ATOMIC_RELEASE);
        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 1280u, 720u, &au_len);
        for (int i = 0; i < 2; i++) {
            assert(pwrite(in_fds[i], au, au_len, 0) == (ssize_t)au_len);
        }
        for (int i = 0; i < 16; i++) {
            out_old[i]->nOffset = 0u; out_old[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_old[i]) == OMX_ErrorNone);
        }
        for (int i = 0; i < 2; i++) {
            in_h[i]->nOffset = 0u; in_h[i]->nFilledLen = (OMX_U32)au_len;
            in_h[i]->nTimeStamp = (int64_t)(i + 1) * 16666;
            in_h[i]->nFlags = (i == 0) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, in_h[i]) == OMX_ErrorNone);
        }

        if (sub == 0) {
            /* req_bufs=5 -> need_with_headroom=13 <= 16 -> ZERO reconfig! */
            pthread_mutex_lock(&w.mu);
            while (w.ebd_count < 2u || w.fbd_count < 2u) pthread_cond_wait(&w.cv, &w.mu);
            assert(w.port_changed_count == 0u && w.err_count == 0u);
            assert(w.fbd_pts[0] == 16666 && w.fbd_pts[1] == 33332);
            pthread_mutex_unlock(&w.mu);
        } else {
            /* req_bufs=12 -> need_with_headroom=20 > 16 -> SINGLE expand to 20 slots! */
            pthread_mutex_lock(&w.mu);
            while (w.port_changed_count < 1u || w.ebd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
            assert(w.port_changed_count == 1u && w.err_count == 0u);
            pthread_mutex_unlock(&w.mu);

            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            assert(pd.nBufferCountMin == 20u && pd.nBufferCountActual == 20u);

            assert(comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL) == OMX_ErrorNone);
            for (int i = 0; i < 16; i++) assert(comp->FreeBuffer(h, 1u, out_old[i]) == OMX_ErrorNone);
            pthread_mutex_lock(&w.mu);
            while (w.port_dis_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
            w.fbd_count = 0u;
            memset(w.fbd_pts, 0, sizeof(w.fbd_pts));
            pthread_mutex_unlock(&w.mu);

            assert(comp->SendCommand(h, OMX_CommandPortEnable, 1u, NULL) == OMX_ErrorNone);
            for (int i = 0; i < 20; i++) assert(comp->AllocateBuffer(h, &out_new[i], 1u, NULL, 0u) == OMX_ErrorNone);
            pthread_mutex_lock(&w.mu);
            while (w.port_en_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
            pthread_mutex_unlock(&w.mu);

            for (int i = 0; i < 20; i++) {
                out_new[i]->nOffset = 0u; out_new[i]->nFilledLen = 0u;
                assert(comp->FillThisBuffer(h, out_new[i]) == OMX_ErrorNone);
            }

            pthread_mutex_lock(&w.mu);
            while (w.ebd_count < 2u || w.fbd_count < 2u) pthread_cond_wait(&w.cv, &w.mu);
            assert(w.port_changed_count == 1u && w.err_count == 0u);
            assert(w.fbd_pts[0] == 16666 && w.fbd_pts[1] == 33332);
            pthread_mutex_unlock(&w.mu);
        }

        OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
        assert(comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &fflg) == OMX_ErrorNone);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u);

        __atomic_store_n(&g_mock_hdrs_override_buf_num, 0u, __ATOMIC_RELEASE);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 4; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        if (sub == 0) {
            for (int i = 0; i < 16; i++) assert(comp->FreeBuffer(h, 1u, out_old[i]) == OMX_ErrorNone);
        } else {
            for (int i = 0; i < 20; i++) assert(comp->FreeBuffer(h, 1u, out_new[i]) == OMX_ErrorNone);
        }
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    /* Part C: Verify (5) ext_buf_miss diag log carries dec=%llu ret=%llu and increments accurately */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t26_wrap_decode;
        __atomic_store_n(&g_t26_block_dec, 0, __ATOMIC_RELEASE);
        r3p3_log_reset();

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3p3_log_cb, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 256u; cr.height = 144u; cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t nv12_sz = 256u * 160u * 3u / 2u;
        int out_fds[4] = { -1, -1, -1, -1 };
        int in_fd = -1;
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, nv12_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = nv12_sz;
            rr.stride_bytes = 256u; rr.chroma_stride = 256u; rr.slice_height = 160u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 256u, 144u, &au_len);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 256u; pr.height = 144u; pr.in_bytes_used = (uint32_t)au_len;
        struct dijun_vpu_process_resp_v2 r0, r1, r2, miss_r;

        /* Emit 2 frames, return 1 -> dec=2, ret=1 */
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &r0) == 0 && r0.out_bytes_written > 0u);
        assert(dijun_vpu_hw_return_out_buf(sess, r0.out_pool_gen, r0.out_buf_id) == 0);
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &r1) == 0 && r1.out_bytes_written > 0u);
        assert(sess->dec_pics_emitted == 2u && sess->ext_bufs_returned == 1u);

        __atomic_store_n(&g_t26_block_dec, 2, __ATOMIC_RELEASE);
        r3p3_log_reset();
        pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &miss_r) == 0);
        assert((miss_r.out_flags & DIJUN_VPU_FLAG_EXT_BUF_MISS) != 0u);
        assert(r3p3_log_count_substr("ext_buf_miss:") == 1u);
        assert(r3p3_log_count_substr("dec=2 ret=1") == 1u);

        /* Return r1, emit r2 -> dec=3, ret=2; trigger 3 more misses (cnt=2,3,4) -> cnt=4 log shows dec=3 ret=2 */
        assert(dijun_vpu_hw_return_out_buf(sess, r1.out_pool_gen, r1.out_buf_id) == 0);
        __atomic_store_n(&g_t26_block_dec, 0, __ATOMIC_RELEASE);
        pr.flags = 0u;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &r2) == 0 && r2.out_bytes_written > 0u);
        assert(sess->dec_pics_emitted == 3u && sess->ext_bufs_returned == 2u);

        __atomic_store_n(&g_t26_block_dec, 2, __ATOMIC_RELEASE);
        pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        for (int i = 0; i < 3; i++) {
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &miss_r) == 0);
            assert((miss_r.out_flags & DIJUN_VPU_FLAG_EXT_BUF_MISS) != 0u);
        }
        assert(sess->ext_buf_miss_count == 4u);
        assert(r3p3_log_count_substr("ext_buf_miss:") == 2u);
        assert(r3p3_log_count_substr("cnt=4 ") == 1u);
        assert(r3p3_log_count_substr("dec=3 ret=2") == 1u);

        assert(dijun_vpu_hw_return_out_buf(sess, r2.out_pool_gen, r2.out_buf_id) == 0);
        assert(sess->ext_bufs_returned == 3u);
        __atomic_store_n(&g_t26_block_dec, 0, __ATOMIC_RELEASE);

        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.4-T26] R3.4: 0-spin ext_miss_wait, <10ms FTB fast-return, seamless resume, headroom 12->20/5->16, dec=/ret= obs\n");
}

/* ============================================================================
 * MOD03-R3.4-T27: Plan B+C+D Final Root-Cause Verification
 *   (1) 1280x536 (coded 544, crop 1280x536) & 1920x804 10-bit (coded 808, crop 1920x804):
 *       hdrs_rdy reports out_height=536/804 & out_slice_height=544/808;
 *       OMX E2E: 1280x536 -> 0 reconfigs, 1920x804 10-bit -> single P010 reconfig, 0 errors.
 *   (2) Live DPB non-destroy unreg_out_pool(active_gen) MUST call vcdec_release + vcdec_init
 *       strictly BEFORE MEMUNMAP_IOVA (never reset_iq alone), reset hdr_sent_to_hw=0 & replay.
 *   (3) fire_port_changed with res_changed==0 and true dim change (640x360->1280x720)
 *       unconditionally sets port1_reconfig_pending=1 and enforces full Port 1 priming.
 *   (4) DWLInit hw_build_id=0x0 / OOB feature_list[2] ("DAEMON", hmh=76, h264mw=0) logs
 *       KERNEL_VCMD_REG_PAGE_CORRUPTED & returns -ENODEV; dret=-256 logs hw_build_id snapshot,
 *       forbids ext_pool_fallback, and returns -EIO.
 * ============================================================================ */
static uint32_t g_t27_coded_w = 0u;
static uint32_t g_t27_coded_h = 0u;
static uint32_t g_t27_crop_w = 0u;
static uint32_t g_t27_crop_h = 0u;
static int      g_t27_hold_first_pic = 0;

static int32_t mod03_t27_a_wrap_get_info(void *inst, void *info)
{
    int32_t rc = mock_vcdec_get_info(inst, info);
    if (rc == 0 && info) {
        uint32_t cw = __atomic_load_n(&g_t27_coded_w, __ATOMIC_ACQUIRE);
        uint32_t ch = __atomic_load_n(&g_t27_coded_h, __ATOMIC_ACQUIRE);
        uint32_t vw = __atomic_load_n(&g_t27_crop_w, __ATOMIC_ACQUIRE);
        uint32_t vh = __atomic_load_n(&g_t27_crop_h, __ATOMIC_ACQUIRE);
        if (cw >= 16u && ch >= 16u) {
            uint32_t zero = 0u;
            uint8_t *p = (uint8_t *)info;
            memcpy(p + 0x18u, &cw, 4u);
            memcpy(p + 0x1cu, &ch, 4u);
            memcpy(p + 0x54u, &zero, 4u);
            memcpy(p + 0x58u, &vw, 4u);
            memcpy(p + 0x5cu, &zero, 4u);
            memcpy(p + 0x60u, &vh, 4u);
        }
    }
    return rc;
}

static int32_t mod03_t27_a_wrap_next_pic(void *inst, void *pic_ptr, uint32_t eos)
{
    if (!eos && __atomic_exchange_n(&g_t27_hold_first_pic, 0, __ATOMIC_ACQ_REL) == 1) {
        return DIJUN_VCDEC_OK;
    }
    int32_t rc = mock_vcdec_next_picture(inst, pic_ptr, eos);
    if (rc == DIJUN_VCDEC_PIC_RDY && pic_ptr) {
        uint32_t cw = __atomic_load_n(&g_t27_coded_w, __ATOMIC_ACQUIRE);
        uint32_t ch = __atomic_load_n(&g_t27_coded_h, __ATOMIC_ACQUIRE);
        uint32_t vw = __atomic_load_n(&g_t27_crop_w, __ATOMIC_ACQUIRE);
        uint32_t vh = __atomic_load_n(&g_t27_crop_h, __ATOMIC_ACQUIRE);
        if (cw >= 16u && ch >= 16u) {
            uint8_t *p = (uint8_t *)pic_ptr;
            uint32_t zero = 0u;
            uint32_t stride = 0u;
            uint64_t luma_ba = 0u;
            memcpy(&stride, p + DIJUN_VCDEC_PIC_OFF_STRIDE, 4u);
            memcpy(&luma_ba, p + DIJUN_VCDEC_PIC_OFF_LUMA_BA, 8u);
            uint64_t chroma_ba = luma_ba + (uint64_t)stride * (uint64_t)ch;
            memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_W, &cw, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_H, &ch, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_WIDTH, &cw, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_HEIGHT, &ch, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_X, &zero, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_W, &vw, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_Y, &zero, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_H, &vh, 4u);
            memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_BA, &chroma_ba, 8u);
        }
    }
    return rc;
}

/* Part B event recorder */
enum {
    T27_EV_SET_INFO = 1,
    T27_EV_VCDEC_RELEASE = 2,
    T27_EV_VCDEC_INIT = 3,
    T27_EV_MEMUNMAP = 4,
};
static pthread_mutex_t g_t27_b_mu = PTHREAD_MUTEX_INITIALIZER;
static int             g_t27_b_ev[64];
static uint32_t        g_t27_b_ev_cnt = 0u;
static int             g_t27_b_rec = 0;
static int           (*g_t27_b_orig_ioctl)(int, unsigned long, void *) = NULL;

static void t27_b_record(int ev)
{
    if (!__atomic_load_n(&g_t27_b_rec, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&g_t27_b_mu);
    if (g_t27_b_ev_cnt < 64u) g_t27_b_ev[g_t27_b_ev_cnt++] = ev;
    pthread_mutex_unlock(&g_t27_b_mu);
}

static int mod03_t27_b_wrap_ioctl(int fd, unsigned long req, void *arg)
{
    if (req == DIJUN_VPU_MEMUNMAP_IOVA) t27_b_record(T27_EV_MEMUNMAP);
    return g_t27_b_orig_ioctl(fd, req, arg);
}

static int32_t mod03_t27_b_wrap_set_info(void *inst, const void *cfg_ptr)
{
    t27_b_record(T27_EV_SET_INFO);
    return mock_vcdec_set_info(inst, cfg_ptr);
}

static void mod03_t27_b_wrap_vcdec_release(void *inst)
{
    t27_b_record(T27_EV_VCDEC_RELEASE);
    mock_vcdec_release(inst);
}

static int32_t mod03_t27_b_wrap_vcdec_init(void **out_inst, const void *cfg_ptr)
{
    t27_b_record(T27_EV_VCDEC_INIT);
    return mock_vcdec_init(out_inst, cfg_ptr);
}

/* Part C hooks: emit 1280x720 on first PIC_RDY with res_changed==0, count subsequent decodes */
static int      g_t27_c_override_once = 0;
static uint32_t g_t27_c_dec_calls = 0u;

static int32_t mod03_t27_c_wrap_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    __atomic_fetch_add(&g_t27_c_dec_calls, 1u, __ATOMIC_ACQ_REL);
    return mock_vcdec_decode(inst, out_ptr, in_ptr);
}

static int32_t mod03_t27_c_wrap_next_pic(void *inst, void *pic_ptr, uint32_t eos)
{
    int32_t rc = mock_vcdec_next_picture(inst, pic_ptr, eos);
    if (rc == DIJUN_VCDEC_PIC_RDY && pic_ptr &&
        __atomic_exchange_n(&g_t27_c_override_once, 0, __ATOMIC_ACQ_REL) == 1) {
        uint8_t *p = (uint8_t *)pic_ptr;
        uint32_t nw = 1280u, nh = 720u, zero = 0u;
        memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_W, &nw, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_H, &nh, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_WIDTH, &nw, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_HEIGHT, &nh, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_X, &zero, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_W, &nw, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_Y, &zero, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_H, &nh, 4u);
    }
    return rc;
}

/* Part D hooks: hw_build_id / feature_list corruption & -256 HW_BUS_ERROR */
static uint32_t g_t27_d_bid = 0x1fdeu;
static int      g_t27_d_corrupt_feat = 0;
static int      g_t27_d_inject_bus_err = 0;
static uint8_t  g_t27_d_bad_feat[DIJUN_DEC_FEAT_BYTES];

static uint32_t mod03_t27_d_wrap_read_bid(const void *inst, uint32_t core_id)
{
    (void)inst; (void)core_id;
    return __atomic_load_n(&g_t27_d_bid, __ATOMIC_ACQUIRE);
}

static int32_t mod03_t27_d_wrap_get_feat(const void *inst, uint32_t client_type, const void **out_feat)
{
    if (__atomic_load_n(&g_t27_d_corrupt_feat, __ATOMIC_ACQUIRE)) {
        if (!out_feat) return -1;
        *out_feat = g_t27_d_bad_feat;
        return 0;
    }
    return mock_dwl_get_hw_features(inst, client_type, out_feat);
}

static int32_t mod03_t27_d_wrap_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    if (__atomic_load_n(&g_t27_d_inject_bus_err, __ATOMIC_ACQUIRE)) {
        return DIJUN_VCDEC_HW_BUS_ERROR;
    }
    return mock_vcdec_decode(inst, out_ptr, in_ptr);
}

static void test_mod03_r3p4_t27_crop_livedpb_priming_hwhealth_and_buserr(const char *omx_so)
{
    int base_fds = count_open_fds();

    /* ---- Part A0 (Layer A): Verify hdrs_rdy + no-output & PIC_RDY out_height/out_slice_height ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_get_info = mod03_t27_a_wrap_get_info;
        hops.vcdec_next_picture = mod03_t27_a_wrap_next_pic;

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3p3_log_cb, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        static const struct {
            uint32_t codec;
            uint32_t vis_w, vis_h;
            uint32_t coded_w, coded_h;
            uint32_t fmt, bd;
        } k_a0[2] = {
            { DIJUN_VPU_CODEC_AVC,  1280u, 536u, 1280u, 544u, DIJUN_VPU_FMT_NV12, 8u },
            { DIJUN_VPU_CODEC_HEVC, 1920u, 804u, 1920u, 808u, DIJUN_VPU_FMT_P010, 10u },
        };
        for (size_t ci = 0u; ci < 2u; ci++) {
            __atomic_store_n(&g_t27_coded_w, k_a0[ci].coded_w, __ATOMIC_RELEASE);
            __atomic_store_n(&g_t27_coded_h, k_a0[ci].coded_h, __ATOMIC_RELEASE);
            __atomic_store_n(&g_t27_crop_w, k_a0[ci].vis_w, __ATOMIC_RELEASE);
            __atomic_store_n(&g_t27_crop_h, k_a0[ci].vis_h, __ATOMIC_RELEASE);
            __atomic_store_n(&g_t27_hold_first_pic, 1, __ATOMIC_RELEASE);

            struct dijun_vpu_create_req_v2 cr;
            memset(&cr, 0, sizeof(cr));
            cr.codec_type = k_a0[ci].codec;
            cr.width = k_a0[ci].vis_w; cr.height = k_a0[ci].vis_h; cr.fps = 30u;
            cr.color_format = k_a0[ci].fmt; cr.bit_depth = k_a0[ci].bd;
            cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

            uint32_t bpp = (k_a0[ci].bd == 10u) ? 2u : 1u;
            uint32_t sb = ((k_a0[ci].coded_w * bpp) + 63u) & ~63u;
            uint32_t res_h = (k_a0[ci].coded_h + 63u) & ~63u;
            uint32_t sz = (sb * res_h * 3u / 2u + 4095u) & ~4095u;
            int out_fds[4] = { -1, -1, -1, -1 };
            for (int i = 0; i < 4; i++) {
                assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz + 4096u, &out_fds[i], NULL) == 0);
                struct dijun_vpu_reg_buf_req rr;
                memset(&rr, 0, sizeof(rr));
                rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
                rr.stride_bytes = sb; rr.chroma_stride = sb; rr.slice_height = k_a0[ci].coded_h;
                rr.color_format = k_a0[ci].fmt;
                assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
            }

            uint8_t au[128];
            size_t au_len = 0u;
            mod03_write_djv2_au(au, sizeof(au), k_a0[ci].codec, k_a0[ci].vis_w, k_a0[ci].vis_h, &au_len);
            int in_fd = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

            struct dijun_vpu_process_req_v2 pr;
            memset(&pr, 0, sizeof(pr));
            pr.width = k_a0[ci].vis_w; pr.height = k_a0[ci].vis_h;
            pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 10000;
            struct dijun_vpu_process_resp_v2 r0, r1;
            /* Frame 0: hdrs_rdy + held first pic -> MOD04-R4 PPU0 compact crop sets out_slice_height == vis_h */
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &r0) == 0);
            assert(r0.out_bytes_written == 0u);
            assert(r0.out_width == k_a0[ci].vis_w && r0.out_height == k_a0[ci].vis_h);
            assert(r0.out_slice_height == k_a0[ci].vis_h);
            assert(sess->hw_dec_ppu_crop_active == 1u &&
                   sess->hw_dec_ppu_crop_w == k_a0[ci].vis_w &&
                   sess->hw_dec_ppu_crop_h == k_a0[ci].vis_h);
            assert(sess->hw_dec_vis_w == k_a0[ci].vis_w && sess->hw_dec_vis_h == k_a0[ci].vis_h);
            assert(sess->hw_dec_seq_w == k_a0[ci].coded_w && sess->hw_dec_seq_h == k_a0[ci].coded_h);

            /* Frame 1: PIC_RDY (mock uncropped chroma_ba=coded_h) -> MUST truthfully derive coded_h! */
            pr.timestamp_us = 20000;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &r1) == 0);
            assert(r1.out_bytes_written > 0u);
            assert(r1.out_width == k_a0[ci].vis_w && r1.out_height == k_a0[ci].vis_h);
            assert(r1.out_slice_height == k_a0[ci].coded_h);
            assert(r1.crop_w == k_a0[ci].vis_w && r1.crop_h == k_a0[ci].vis_h);
            assert(dijun_vpu_hw_return_out_buf(sess, r1.out_pool_gen, r1.out_buf_id) == 0);

            close(in_fd);
            for (int i = 0; i < 4; i++) close(out_fds[i]);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }

        __atomic_store_n(&g_t27_coded_w, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_coded_h, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_crop_w, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_crop_h, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_hold_first_pic, 0, __ATOMIC_RELEASE);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    /* ---- Part A1 (OMX E2E): 1280x536 (coded 544, crop 1280x536) -> 0 reconfigs, 0 errors ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_get_info = mod03_t27_a_wrap_get_info;
        hops.vcdec_next_picture = mod03_t27_a_wrap_next_pic;
        __atomic_store_n(&g_t27_coded_w, 1280u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_coded_h, 544u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_crop_w, 1280u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_crop_h, 536u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_hold_first_pic, 1, __ATOMIC_RELEASE);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p4_t27a1");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 536u;
            if (pidx == 0u) pd.nBufferCountActual = 4u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[4] = { -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[4] = { 0 }, *out_h[12] = { 0 };
        for (int i = 0; i < 4; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1280u, 536u, &au_len);
        for (int i = 0; i < 3; i++) assert(pwrite(in_fds[i], au, au_len, 0) == (ssize_t)au_len);
        for (int i = 0; i < 12; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        for (int i = 0; i < 3; i++) {
            in_h[i]->nOffset = 0u; in_h[i]->nFilledLen = (OMX_U32)au_len;
            in_h[i]->nTimeStamp = (int64_t)(i + 1) * 16666;
            in_h[i]->nFlags = (i == 0 ? OMX_BUFFERFLAG_SYNCFRAME : 0u) | (i == 2 ? OMX_BUFFERFLAG_EOS : 0u);
            assert(comp->EmptyThisBuffer(h, in_h[i]) == OMX_ErrorNone);
        }

        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 3u || w.fbd_count < 4u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.port_changed_count == 0u); /* Strictly ZERO false mid-GOP reconfig (536->544)! */
        assert(w.err_count == 0u);
        for (int i = 0; i < 3; i++) {
            assert(w.fbd_lens[i] > 0u && (w.fbd_flags[i] & OMX_BUFFERFLAG_EOS) == 0u);
        }
        assert(w.fbd_lens[3] == 0u && (w.fbd_flags[3] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&w.mu);

        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.nFrameWidth == 1280u && pd.video.nFrameHeight == 536u && pd.video.nSliceHeight == 544u);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 4; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    /* ---- Part A2 (OMX E2E): 1920x804 10-bit (coded 808, crop 1920x804) -> ONLY 1 P010 reconfig ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_get_info = mod03_t27_a_wrap_get_info;
        hops.vcdec_next_picture = mod03_t27_a_wrap_next_pic;
        __atomic_store_n(&g_t27_coded_w, 1920u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_coded_h, 808u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_crop_w, 1920u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_crop_h, 804u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_hold_first_pic, 1, __ATOMIC_RELEASE);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p4_t27a2");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1920u; pd.video.nFrameHeight = 804u;
            if (pidx == 0u) pd.nBufferCountActual = 5u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[5] = { -1, -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[5] = { 0 }, *out_old[12] = { 0 }, *out_new[12] = { 0 };
        for (int i = 0; i < 5; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_old[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        /* 1920x804 (0x0780 x 0x0324) 10-bit HEVC CODECCONFIG + 3 IDR frames */
        static const uint8_t k_hevc10_804_cfg[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x01u, 0x0Cu, 0x01u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x42u, 0x01u,
            'D', 'J', 'V', '2', 0x07u, 0x80u, 0x03u, 0x24u, 10u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x44u, 0x01u, 0xC0u, 0xF2u
        };
        static const uint8_t k_hevc10_804_idr[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x26u, 0x01u, 0xAFu, 0x00u
        };
        assert(pwrite(in_fds[0], k_hevc10_804_cfg, sizeof(k_hevc10_804_cfg), 0) == (ssize_t)sizeof(k_hevc10_804_cfg));
        for (int i = 1; i <= 3; i++) {
            assert(pwrite(in_fds[i], k_hevc10_804_idr, sizeof(k_hevc10_804_idr), 0) == (ssize_t)sizeof(k_hevc10_804_idr));
        }
        for (int i = 0; i < 12; i++) {
            out_old[i]->nOffset = 0u; out_old[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_old[i]) == OMX_ErrorNone);
        }
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)sizeof(k_hevc10_804_cfg);
        in_h[0]->nTimeStamp = 0; in_h[0]->nFlags = OMX_BUFFERFLAG_CODECCONFIG;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);
        for (int i = 1; i <= 3; i++) {
            in_h[i]->nOffset = 0u; in_h[i]->nFilledLen = (OMX_U32)sizeof(k_hevc10_804_idr);
            in_h[i]->nTimeStamp = (int64_t)i * 16666;
            in_h[i]->nFlags = (i == 1 ? OMX_BUFFERFLAG_SYNCFRAME : 0u) | (i == 3 ? OMX_BUFFERFLAG_EOS : 0u);
            assert(comp->EmptyThisBuffer(h, in_h[i]) == OMX_ErrorNone);
        }

        pthread_mutex_lock(&w.mu);
        while (w.port_changed_count < 1u || w.ebd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.port_changed_count == 1u && w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);

        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.eColorFormat == (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010);
        assert(pd.video.nFrameWidth == 1920u && pd.video.nFrameHeight == 804u);

        comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_old[i]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.port_dis_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        w.fbd_count = 0u;
        pthread_mutex_unlock(&w.mu);

        comp->SendCommand(h, OMX_CommandPortEnable, 1u, NULL);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_new[i], 1u, NULL, 0u) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.port_en_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);

        for (int i = 0; i < 12; i++) {
            out_new[i]->nOffset = 0u; out_new[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_new[i]) == OMX_ErrorNone);
        }

        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 4u || w.fbd_count < 4u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.port_changed_count == 1u); /* Strictly ONLY 1 P010 reconfig (0 false 804->808)! */
        assert(w.err_count == 0u);
        for (int i = 0; i < 3; i++) {
            assert(w.fbd_lens[i] > 0u && (w.fbd_flags[i] & OMX_BUFFERFLAG_EOS) == 0u);
        }
        assert(w.fbd_lens[3] == 0u && (w.fbd_flags[3] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&w.mu);

        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.nFrameWidth == 1920u && pd.video.nFrameHeight == 804u && pd.video.nSliceHeight == 808u);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 5; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_new[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
        __atomic_store_n(&g_t27_coded_w, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_coded_h, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_crop_w, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_crop_h, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_hold_first_pic, 0, __ATOMIC_RELEASE);
    }

    /* ---- Part B: Live DPB non-destroy unreg_out_pool(active_gen) MUST release+reinit BEFORE MEMUNMAP ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        g_t27_b_orig_ioctl = sops.ioctl_fn;
        sops.ioctl_fn = mod03_t27_b_wrap_ioctl;
        hops.vcdec_set_info = mod03_t27_b_wrap_set_info;
        hops.vcdec_release = mod03_t27_b_wrap_vcdec_release;
        hops.vcdec_init = mod03_t27_b_wrap_vcdec_init;
        __atomic_store_n(&g_t27_b_rec, 0, __ATOMIC_RELEASE);

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3p3_log_cb, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 640u; cr.height = 360u; cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t sb = 640u, sh = 368u;
        uint32_t sz = (sb * sh * 3u / 2u + 4095u) & ~4095u;
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz + 4096u, &out_fds[i], NULL) == 0);
        }

        /* Fast pre-decode check: dec_pics_emitted==0 && hw_dec_in_flight==0 does NOT release+reinit */
        for (int i = 0; i < 4; i++) {
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
            rr.stride_bytes = sb; rr.chroma_stride = sb; rr.slice_height = sh;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }
        pthread_mutex_lock(&g_t27_b_mu);
        g_t27_b_ev_cnt = 0u;
        pthread_mutex_unlock(&g_t27_b_mu);
        __atomic_store_n(&g_t27_b_rec, 1, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_unreg_out_pool(sess, 0u) == 4);
        __atomic_store_n(&g_t27_b_rec, 0, __ATOMIC_RELEASE);
        {
            int saw_rel = 0, saw_init = 0, saw_unmap = 0;
            pthread_mutex_lock(&g_t27_b_mu);
            for (uint32_t k = 0u; k < g_t27_b_ev_cnt; k++) {
                if (g_t27_b_ev[k] == T27_EV_VCDEC_RELEASE) saw_rel++;
                if (g_t27_b_ev[k] == T27_EV_VCDEC_INIT) saw_init++;
                if (g_t27_b_ev[k] == T27_EV_MEMUNMAP) saw_unmap++;
            }
            pthread_mutex_unlock(&g_t27_b_mu);
            assert(saw_rel == 0 && saw_init == 0 && saw_unmap == 4);
        }

        /* Now register active_gen=1, cache SPS/PPS, decode 1 frame so dec_pics_emitted > 0 */
        for (int i = 0; i < 4; i++) {
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
            rr.stride_bytes = sb; rr.chroma_stride = sb; rr.slice_height = sh;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }
        static const uint8_t k_hevc8_640_cfg[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x01u, 0x0Cu, 0x01u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x42u, 0x01u,
            'D', 'J', 'V', '2', 0x02u, 0x80u, 0x01u, 0x68u, 8u, 0x00u, 0x00u,
            0x00u, 0x00u, 0x00u, 0x01u, 0x44u, 0x01u, 0xC0u, 0xF2u
        };
        static const uint8_t k_hevc8_640_idr[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x26u, 0x01u, 0xAFu, 0x00u
        };
        int cfg_fd = -1, vcl_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &cfg_fd, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &vcl_fd, NULL) == 0);
        assert(pwrite(cfg_fd, k_hevc8_640_cfg, sizeof(k_hevc8_640_cfg), 0) == (ssize_t)sizeof(k_hevc8_640_cfg));
        assert(pwrite(vcl_fd, k_hevc8_640_idr, sizeof(k_hevc8_640_idr), 0) == (ssize_t)sizeof(k_hevc8_640_idr));

        struct dijun_vpu_process_req_v2 pr;
        struct dijun_vpu_process_resp_v2 presp;
        memset(&pr, 0, sizeof(pr));
        pr.width = 640u; pr.height = 360u;
        pr.in_bytes_used = (uint32_t)sizeof(k_hevc8_640_cfg);
        pr.flags = DIJUN_VPU_FLAG_CODECCFG;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, cfg_fd, -1, &presp) == 0);

        memset(&pr, 0, sizeof(pr));
        pr.width = 640u; pr.height = 360u;
        pr.in_bytes_used = (uint32_t)sizeof(k_hevc8_640_idr);
        pr.timestamp_us = 10000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, vcl_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u);
        assert(sess->hw_dec_hdrs_ready == 1 && sess->dec_pics_emitted == 1u && sess->hdr_sent_to_hw == 1);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        /* Live DPB unload of active_gen=1: MUST vcdec_release -> vcdec_init -> MEMUNMAP_IOVA! */
        pthread_mutex_lock(&g_t27_b_mu);
        g_t27_b_ev_cnt = 0u;
        pthread_mutex_unlock(&g_t27_b_mu);
        __atomic_store_n(&g_t27_b_rec, 1, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_unreg_out_pool(sess, 1u) == 4);
        __atomic_store_n(&g_t27_b_rec, 0, __ATOMIC_RELEASE);

        {
            int idx_rel = -1, idx_init = -1, idx_first_unmap = -1, set_info_cnt = 0, unmap_cnt = 0;
            pthread_mutex_lock(&g_t27_b_mu);
            for (uint32_t k = 0u; k < g_t27_b_ev_cnt; k++) {
                int e = g_t27_b_ev[k];
                if (e == T27_EV_SET_INFO) set_info_cnt++;
                else if (e == T27_EV_VCDEC_RELEASE && idx_rel < 0) idx_rel = (int)k;
                else if (e == T27_EV_VCDEC_INIT && idx_init < 0) idx_init = (int)k;
                else if (e == T27_EV_MEMUNMAP) {
                    if (idx_first_unmap < 0) idx_first_unmap = (int)k;
                    unmap_cnt++;
                }
            }
            pthread_mutex_unlock(&g_t27_b_mu);
            assert(set_info_cnt == 0);
            assert(idx_rel >= 0 && idx_init > idx_rel && idx_first_unmap > idx_init);
            assert(unmap_cnt == 4);
        }
        assert(sess->hdr_sent_to_hw == 0 && sess->hw_dec_hdrs_ready == 0);
        assert(sess->hw_dec_in_flight == 0u && sess->has_eos_peek_pic == 0);
        assert(mock_active_iova_count() == 0u);

        /* Re-register gen=2 and feed VCL-only frame with strict param-set check -> hdr_cache MUST auto-replay! */
        for (int i = 0; i < 4; i++) {
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 2u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
            rr.stride_bytes = sb; rr.chroma_stride = sb; rr.slice_height = sh;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }
        __atomic_store_n(&g_mock_require_param_on_fresh_inst, 1, __ATOMIC_RELEASE);
        pr.timestamp_us = 20000;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, vcl_fd, -1, &presp) == 0);
        __atomic_store_n(&g_mock_require_param_on_fresh_inst, 0, __ATOMIC_RELEASE);
        assert(presp.out_bytes_written > 0u && sess->hdr_sent_to_hw == 1 && sess->hw_dec_hdrs_ready == 1);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        close(cfg_fd);
        close(vcl_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    /* ---- Part C: fire_port_changed with res_changed==0 (640x360 -> 1280x720) enforces full priming ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t27_c_wrap_decode;
        hops.vcdec_next_picture = mod03_t27_c_wrap_next_pic;
        __atomic_store_n(&g_t27_c_override_once, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_c_dec_calls, 0u, __ATOMIC_RELEASE);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p4_t27c");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 640u; pd.video.nFrameHeight = 360u;
            if (pidx == 0u) pd.nBufferCountActual = 4u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[4] = { -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[4] = { 0 }, *out_old[12] = { 0 }, *out_new[12] = { 0 };
        for (int i = 0; i < 4; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_old[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        mod03_wait_state(&w, OMX_StateExecuting);

        uint8_t au0[128], au1[128];
        size_t au0_len = 0u, au1_len = 0u;
        mod03_write_djv2_au(au0, sizeof(au0), DIJUN_VPU_CODEC_HEVC, 640u, 360u, &au0_len);
        mod03_write_djv2_au(au1, sizeof(au1), DIJUN_VPU_CODEC_HEVC, 1280u, 720u, &au1_len);
        assert(pwrite(in_fds[0], au0, au0_len, 0) == (ssize_t)au0_len);
        assert(pwrite(in_fds[1], au1, au1_len, 0) == (ssize_t)au1_len);
        assert(pwrite(in_fds[2], au1, au1_len, 0) == (ssize_t)au1_len);
        for (int i = 0; i < 12; i++) {
            out_old[i]->nOffset = 0u; out_old[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_old[i]) == OMX_ErrorNone);
        }

        /* Queue AU0 (res_changed==0, emits 1280x720) + AU1 + AU2 back-to-back */
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)au0_len;
        in_h[0]->nTimeStamp = 10000; in_h[0]->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);
        in_h[1]->nOffset = 0u; in_h[1]->nFilledLen = (OMX_U32)au1_len;
        in_h[1]->nTimeStamp = 20000; in_h[1]->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        assert(comp->EmptyThisBuffer(h, in_h[1]) == OMX_ErrorNone);
        in_h[2]->nOffset = 0u; in_h[2]->nFilledLen = (OMX_U32)au1_len;
        in_h[2]->nTimeStamp = 30000; in_h[2]->nFlags = OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h[2]) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.port_changed_count < 1u || w.ebd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);

        /* Verify worker paused in_q (port1_reconfig_pending==1) before PortDisable! */
        uint32_t dec_after_au0 = __atomic_load_n(&g_t27_c_dec_calls, __ATOMIC_ACQUIRE);
        struct timespec slp35 = { .tv_sec = 0, .tv_nsec = 35000000L };
        nanosleep(&slp35, NULL);
        assert(__atomic_load_n(&g_t27_c_dec_calls, __ATOMIC_ACQUIRE) == dec_after_au0);
        pthread_mutex_lock(&w.mu);
        assert(w.ebd_count == 1u && w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);

        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.nFrameWidth == 1280u && pd.video.nFrameHeight == 720u);

        comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_old[i]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.port_dis_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        w.fbd_count = 0u;
        pthread_mutex_unlock(&w.mu);

        comp->SendCommand(h, OMX_CommandPortEnable, 1u, NULL);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_new[i], 1u, NULL, 0u) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.port_en_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);

        /* Partial priming (11 of 12 FTBs): MUST still hold worker until 12th FTB completes priming! */
        for (int i = 0; i < 11; i++) {
            out_new[i]->nOffset = 0u; out_new[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_new[i]) == OMX_ErrorNone);
        }
        nanosleep(&slp35, NULL);
        assert(__atomic_load_n(&g_t27_c_dec_calls, __ATOMIC_ACQUIRE) == dec_after_au0);
        pthread_mutex_lock(&w.mu);
        assert(w.ebd_count == 1u && w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);

        /* 12th FTB finishes priming -> AU1 & AU2 decode + EOS seamlessly! */
        out_new[11]->nOffset = 0u; out_new[11]->nFilledLen = 0u;
        assert(comp->FillThisBuffer(h, out_new[11]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.ebd_count < 3u || w.fbd_count < 3u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u && w.port_changed_count == 1u);
        assert(w.fbd_lens[0] > 0u && w.fbd_pts[0] == 20000);
        assert(w.fbd_lens[1] > 0u && w.fbd_pts[1] == 30000);
        assert(w.fbd_lens[2] == 0u && (w.fbd_flags[2] & OMX_BUFFERFLAG_EOS) != 0u);
        pthread_mutex_unlock(&w.mu);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        mod03_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        mod03_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 4; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_new[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    /* ---- Part D: DWLInit hw_build_id/feature_list health gate & dret=-256 hard defense ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.dwl_read_hw_build_id = mod03_t27_d_wrap_read_bid;
        hops.dwl_get_hw_features = mod03_t27_d_wrap_get_feat;
        hops.vcdec_decode = mod03_t27_d_wrap_decode;
        __atomic_store_n(&g_t27_d_bid, 0x1fdeu, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_d_corrupt_feat, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_d_inject_bus_err, 0, __ATOMIC_RELEASE);

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3p3_log_cb, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 640u; cr.height = 360u; cr.fps = 30u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;

        /* Warm up fuses probe with valid hw_build_id first */
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        dijun_vpu_hw_session_destroy(&hw, sess);
        sess = NULL;

        /* D1a: Corrupted hw_build_id=0x0 -> KERNEL_VCMD_REG_PAGE_CORRUPTED + -ENODEV, 0 vcdec_init */
        r3p3_log_reset();
        uint64_t init_before = __atomic_load_n(&g_mock_vcdec_init_cnt, __ATOMIC_ACQUIRE);
        __atomic_store_n(&g_t27_d_bid, 0x0u, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == -ENODEV);
        assert(sess == NULL);
        assert(__atomic_load_n(&g_mock_vcdec_init_cnt, __ATOMIC_ACQUIRE) == init_before);
        assert(r3p3_log_count_substr("KERNEL_VCMD_REG_PAGE_CORRUPTED(bid=0x0,") == 1u);

        /* D1b: OOB feature_list[2] ("DAEMON", hmh=76, h264mw=0) -> KERNEL_VCMD_REG_PAGE_CORRUPTED + -ENODEV */
        memset(g_t27_d_bad_feat, 0, sizeof(g_t27_d_bad_feat));
        memcpy(g_t27_d_bad_feat, "DAEMON", 6u);
        uint32_t bad_hmh = 76u, bad_h264mw = 0u;
        memcpy(g_t27_d_bad_feat + DIJUN_DEC_FEAT_OFF_HEVC_MAX_H, &bad_hmh, 4u);
        memcpy(g_t27_d_bad_feat + DIJUN_DEC_FEAT_OFF_H264_MAX_W, &bad_h264mw, 4u);
        r3p3_log_reset();
        __atomic_store_n(&g_t27_d_bid, 0x1fdeu, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_d_corrupt_feat, 1, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == -ENODEV);
        assert(sess == NULL);
        assert(__atomic_load_n(&g_mock_vcdec_init_cnt, __ATOMIC_ACQUIRE) == init_before);
        assert(r3p3_log_count_substr("KERNEL_VCMD_REG_PAGE_CORRUPTED(bid=0x1fde,feat0=0x4d454144,hmh=76,h264mw=0)") == 1u);
        __atomic_store_n(&g_t27_d_corrupt_feat, 0, __ATOMIC_RELEASE);

        /* D1c: Valid 0x....2020 hw_build_id succeeds, then inject dret=-256 (HW_BUS_ERROR) */
        __atomic_store_n(&g_t27_d_bid, 0x90012020u, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t sb = 640u, sh = 368u;
        uint32_t sz = (sb * sh * 3u / 2u + 4095u) & ~4095u;
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz + 4096u, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
            rr.stride_bytes = sb; rr.chroma_stride = sb; rr.slice_height = sh;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }
        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 640u, 360u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        /* D2: Inject dret=-256 -> MUST NOT trigger ext_pool_fallback, logs hw_build_id snapshot, returns -EIO */
        r3p3_log_reset();
        __atomic_store_n(&g_t27_d_bid, 0xdead0000u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_d_inject_bus_err, 1, __ATOMIC_RELEASE);
        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 640u; pr.height = 360u;
        pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 10000;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == -EIO);
        assert(sess->ext_fallback_attempted == 0 && sess->ext_fallback_active == 0);
        assert(r3p3_log_count_substr("w48_ext_pool_fallback") == 0u);
        assert(r3p3_log_count_substr("HW_BUS_ERROR") == 1u);
        assert(r3p3_log_count_substr("hw_build_id=0xdead0000") == 1u);

        __atomic_store_n(&g_t27_d_inject_bus_err, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t27_d_bid, 0x1fdeu, __ATOMIC_RELEASE);
        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.4-T27] Plan B+C+D: 1280x536(544) 0-reconfig, 1920x804(808) 1-P010-reconfig, live-DPB release+reinit<MEMUNMAP, res_chg=0 priming, hw_build_id/DAEMON -ENODEV, -256 -EIO\n");
}

/* ============================================================================
 * MOD03-R3.5-T28: Adaptive DPB-floor backpressure under rp1 15/16-held pacing
 *   Part A: 60-frame 1-in-1-out paced holding (16 slots, consumer holds 15,
 *           out_q_len == 1) with 1-slot DPB ref lock -> server dret=-99
 *           (ext_buf_miss) total drops from ~45 to <= 3 (strictly 2), all 60
 *           frames + standalone empty EOS delivered losslessly (zero deadlock).
 *   Part B: OMX_CommandFlush interrupts preemptive DPB-floor park in <200ms
 *           AND clears ext_dpb_floor / ext_miss_hits so post-Flush out_q_len==1
 *           decodes immediately when DPB lock is released.
 *   Part C: Consumer catch-up (out_q_len >= floor + 2) automatically clears
 *           ext_dpb_floor / ext_miss_hits so subsequent out_q_len==1 decodes
 *           immediately at full throttle.
 * ============================================================================ */
static uint32_t g_t28_min_free_slots = 2u;
static uint32_t g_t28_miss_cnt = 0u;
static uint32_t g_t28_dec_calls = 0u;

static int32_t mod03_t28_wrap_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    __atomic_fetch_add(&g_t28_dec_calls, 1u, __ATOMIC_ACQ_REL);
    if (inst && out_ptr && in_ptr) {
        struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
        uint32_t min_free = __atomic_load_n(&g_t28_min_free_slots, __ATOMIC_ACQUIRE);
        if (di->hdrs_reported && di->info_set && di->iq_cnt >= 2u && min_free > 1u) {
            uint32_t free_cnt = 0u;
            for (uint32_t i = 0u; i < di->iq_cnt; i++) {
                if (di->iq[i].in_use && !di->iq[i].in_use_by_pic) {
                    free_cnt++;
                }
            }
            if (free_cnt < min_free) {
                const uint8_t *din = (const uint8_t *)in_ptr;
                uint8_t *dout = (uint8_t *)out_ptr;
                const uint8_t *cur_va = NULL;
                uint64_t cur_ba = 0u;
                uint32_t dlen = 0u;
                memcpy(&cur_va, din + 0x10u, sizeof(void *));
                memcpy(&dlen, din + 0x18u, 4u);
                memcpy(&cur_ba, din + 0x20u, 8u);
                memcpy(dout + 0x00u, &cur_va, sizeof(void *));
                memcpy(dout + 0x08u, &cur_ba, 8u);
                memcpy(dout + 0x10u, &dlen, 4u);
                __atomic_fetch_add(&g_t28_miss_cnt, 1u, __ATOMIC_ACQ_REL);
                return DIJUN_VCDEC_NO_DECODING_BUFFER;
            }
        }
    }
    return mock_vcdec_decode(inst, out_ptr, in_ptr);
}

struct t28_waiter {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    OMX_U32         cur_state;
    uint32_t        flush_done_cnt;
    uint32_t        err_count;

    OMX_BUFFERHEADERTYPE *ebd_q[16];
    uint32_t ebd_head;
    uint32_t ebd_tail;
    uint32_t ebd_cnt;
    uint32_t ebd_total;

    OMX_BUFFERHEADERTYPE *fbd_q[128];
    uint32_t fbd_lens[128];
    OMX_U32  fbd_flags[128];
    int64_t  fbd_pts[128];
    uint32_t fbd_head;
    uint32_t fbd_tail;
    uint32_t fbd_cnt;
    uint32_t fbd_total;
};

static OMX_U32 t28_on_event(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                            OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData)
{
    (void)hComp; (void)pEventData;
    struct t28_waiter *w = (struct t28_waiter *)pAppData;
    pthread_mutex_lock(&w->mu);
    if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandStateSet) {
        w->cur_state = nData2;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandFlush) {
        w->flush_done_cnt++;
    } else if (eEvent == OMX_EventError) {
        w->err_count++;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 t28_on_ebd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct t28_waiter *w = (struct t28_waiter *)pAppData;
    pthread_mutex_lock(&w->mu);
    assert(w->ebd_cnt < 16u);
    w->ebd_q[w->ebd_tail] = (OMX_BUFFERHEADERTYPE *)pBuffer;
    w->ebd_tail = (w->ebd_tail + 1u) % 16u;
    w->ebd_cnt++;
    w->ebd_total++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 t28_on_fbd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct t28_waiter *w = (struct t28_waiter *)pAppData;
    OMX_BUFFERHEADERTYPE *hdr = (OMX_BUFFERHEADERTYPE *)pBuffer;
    pthread_mutex_lock(&w->mu);
    assert(w->fbd_cnt < 128u);
    uint32_t slot = w->fbd_tail;
    w->fbd_q[slot] = hdr;
    w->fbd_lens[slot] = hdr ? hdr->nFilledLen : 0u;
    w->fbd_flags[slot] = hdr ? hdr->nFlags : 0u;
    w->fbd_pts[slot] = hdr ? hdr->nTimeStamp : 0;
    w->fbd_tail = (w->fbd_tail + 1u) % 128u;
    w->fbd_cnt++;
    w->fbd_total++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static void t28_wait_state(struct t28_waiter *w, OMX_U32 target)
{
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 3;
    pthread_mutex_lock(&w->mu);
    while (w->cur_state != target) {
        int rc = pthread_cond_timedwait(&w->cv, &w->mu, &dl);
        assert(rc == 0);
    }
    pthread_mutex_unlock(&w->mu);
}

static OMX_BUFFERHEADERTYPE *t28_pop_fbd(struct t28_waiter *w, uint32_t *out_len,
                                         OMX_U32 *out_flags, int64_t *out_pts)
{
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 3;
    pthread_mutex_lock(&w->mu);
    while (w->fbd_cnt == 0u) {
        int rc = pthread_cond_timedwait(&w->cv, &w->mu, &dl);
        assert(rc == 0);
    }
    uint32_t slot = w->fbd_head;
    OMX_BUFFERHEADERTYPE *hdr = w->fbd_q[slot];
    if (out_len) *out_len = w->fbd_lens[slot];
    if (out_flags) *out_flags = w->fbd_flags[slot];
    if (out_pts) *out_pts = w->fbd_pts[slot];
    w->fbd_head = (w->fbd_head + 1u) % 128u;
    w->fbd_cnt--;
    assert(w->err_count == 0u);
    pthread_mutex_unlock(&w->mu);
    return hdr;
}

static OMX_BUFFERHEADERTYPE *t28_try_pop_ebd(struct t28_waiter *w)
{
    OMX_BUFFERHEADERTYPE *hdr = NULL;
    pthread_mutex_lock(&w->mu);
    if (w->ebd_cnt > 0u) {
        hdr = w->ebd_q[w->ebd_head];
        w->ebd_head = (w->ebd_head + 1u) % 16u;
        w->ebd_cnt--;
    }
    pthread_mutex_unlock(&w->mu);
    return hdr;
}

static OMX_BUFFERHEADERTYPE *t28_wait_pop_ebd(struct t28_waiter *w)
{
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 3;
    pthread_mutex_lock(&w->mu);
    while (w->ebd_cnt == 0u) {
        int rc = pthread_cond_timedwait(&w->cv, &w->mu, &dl);
        assert(rc == 0);
    }
    OMX_BUFFERHEADERTYPE *hdr = w->ebd_q[w->ebd_head];
    w->ebd_head = (w->ebd_head + 1u) % 16u;
    w->ebd_cnt--;
    assert(w->err_count == 0u);
    pthread_mutex_unlock(&w->mu);
    return hdr;
}

static void t28_wait_miss_at_least(uint32_t target)
{
    struct timespec slp1 = { .tv_sec = 0, .tv_nsec = 1000000L };
    for (int i = 0; i < 2000; i++) {
        if (__atomic_load_n(&g_t28_miss_cnt, __ATOMIC_ACQUIRE) >= target) {
            return;
        }
        nanosleep(&slp1, NULL);
    }
    assert(__atomic_load_n(&g_t28_miss_cnt, __ATOMIC_ACQUIRE) >= target);
}

static void test_mod03_r3p5_t28_rp1_dpb_floor_flush_and_catchup(const char *omx_so)
{
    int base_fds = count_open_fds();
    uint32_t part_a_misses = 0u;

    /* ---- Part A: 60-frame rp1 1-in-1-out paced holding (16 slots, 15 held, out_q_len==1) ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t28_wrap_decode;
        __atomic_store_n(&g_t28_min_free_slots, 2u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t28_miss_cnt, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t28_dec_calls, 0u, __ATOMIC_RELEASE);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p5_t28a");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct t28_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { t28_on_event, t28_on_ebd, t28_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 720u;
            if (pidx == 0u) pd.nBufferCountActual = 6u;
            if (pidx == 1u) pd.nBufferCountActual = 16u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[6] = { -1, -1, -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[6] = { 0 }, *out_h[16] = { 0 };
        for (int i = 0; i < 6; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t28_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        t28_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1280u, 720u, &au_len);
        for (int i = 0; i < 6; i++) {
            assert(pwrite(in_fds[i], au, au_len, 0) == (ssize_t)au_len);
        }
        for (int i = 0; i < 16; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }

        /* Keep 6 input buffers actively feeding in_q (rp1 demuxer ahead of paced consumer) */
        const uint32_t TOTAL_FRAMES = 60u;
        uint32_t sent_frames = 0u;
        for (int i = 0; i < 6; i++) {
            in_h[i]->nOffset = 0u;
            in_h[i]->nFilledLen = (OMX_U32)au_len;
            in_h[i]->nTimeStamp = (int64_t)(sent_frames + 1u) * 10000;
            in_h[i]->nFlags = (sent_frames == 0u) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, in_h[i]) == OMX_ErrorNone);
            sent_frames++;
        }

        OMX_BUFFERHEADERTYPE *held[16];
        uint32_t held_head = 0u, held_tail = 0u, held_cnt = 0u;

        /* Phase 1: Decode and hold first 15 frames (out_q_len drops 16 -> 1) */
        for (uint32_t f = 0u; f < 15u; f++) {
            uint32_t flen = 0u; OMX_U32 fflg = 0u; int64_t fpts = 0;
            OMX_BUFFERHEADERTYPE *fh = t28_pop_fbd(&w, &flen, &fflg, &fpts);
            assert(fh != NULL && flen > 0u && (fflg & OMX_BUFFERFLAG_EOS) == 0u);
            assert(fpts == (int64_t)(f + 1u) * 10000);
            held[held_tail] = fh;
            held_tail = (held_tail + 1u) % 16u;
            held_cnt++;
            OMX_BUFFERHEADERTYPE *eb = NULL;
            while (sent_frames < TOTAL_FRAMES && (eb = t28_try_pop_ebd(&w)) != NULL) {
                eb->nOffset = 0u; eb->nFilledLen = (OMX_U32)au_len;
                eb->nTimeStamp = (int64_t)(sent_frames + 1u) * 10000;
                eb->nFlags = 0u;
                assert(comp->EmptyThisBuffer(h, eb) == OMX_ErrorNone);
                sent_frames++;
            }
        }
        assert(held_cnt == 15u);

        /* Phase 2: 1-in-1-out paced holding for frames 15..59 (45 frames at out_q_len==1).
         * First 2 iterations trigger dret=-99 to learn ext_dpb_floor=1; remaining 43 frames
         * MUST park preemptively before OP_PROCESS_FRAME_V2 with ZERO additional misses! */
        for (uint32_t f = 15u; f < TOTAL_FRAMES; f++) {
            if (f == 15u) {
                t28_wait_miss_at_least(1u);
            } else if (f == 16u) {
                t28_wait_miss_at_least(2u);
            } else {
                struct timespec slp = { .tv_sec = 0, .tv_nsec = (f < 28u) ? 2000000L : 500000L };
                nanosleep(&slp, NULL);
            }

            /* Return 1 oldest held buffer -> out_q_len: 1 -> 2 -> decodes 1 frame -> 2 -> 1 */
            OMX_BUFFERHEADERTYPE *ret_h = held[held_head];
            held_head = (held_head + 1u) % 16u;
            held_cnt--;
            ret_h->nOffset = 0u; ret_h->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, ret_h) == OMX_ErrorNone);

            uint32_t flen = 0u; OMX_U32 fflg = 0u; int64_t fpts = 0;
            OMX_BUFFERHEADERTYPE *fh = t28_pop_fbd(&w, &flen, &fflg, &fpts);
            assert(fh != NULL && flen > 0u && (fflg & OMX_BUFFERFLAG_EOS) == 0u);
            assert(fpts == (int64_t)(f + 1u) * 10000);
            held[held_tail] = fh;
            held_tail = (held_tail + 1u) % 16u;
            held_cnt++;

            OMX_BUFFERHEADERTYPE *eb = NULL;
            while (sent_frames < TOTAL_FRAMES && (eb = t28_try_pop_ebd(&w)) != NULL) {
                eb->nOffset = 0u; eb->nFilledLen = (OMX_U32)au_len;
                eb->nTimeStamp = (int64_t)(sent_frames + 1u) * 10000;
                eb->nFlags = 0u;
                assert(comp->EmptyThisBuffer(h, eb) == OMX_ErrorNone);
                sent_frames++;
            }
        }
        assert(sent_frames == TOTAL_FRAMES && held_cnt == 15u);

        /* Phase 3: Standalone empty EOS MUST bypass ext_dpb_floor even while 15/16 held (out_q_len==1) */
        OMX_BUFFERHEADERTYPE *eos_in = t28_wait_pop_ebd(&w);
        eos_in->nOffset = 0u;
        eos_in->nFilledLen = 0u;
        eos_in->nTimeStamp = (int64_t)TOTAL_FRAMES * 10000;
        eos_in->nFlags = OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, eos_in) == OMX_ErrorNone);

        uint32_t eos_len = 999u; OMX_U32 eos_flg = 0u; int64_t eos_pts = 0;
        OMX_BUFFERHEADERTYPE *eos_out = t28_pop_fbd(&w, &eos_len, &eos_flg, &eos_pts);
        assert(eos_out != NULL && eos_len == 0u && (eos_flg & OMX_BUFFERFLAG_EOS) != 0u);
        assert(eos_pts == (int64_t)TOTAL_FRAMES * 10000);

        part_a_misses = __atomic_load_n(&g_t28_miss_cnt, __ATOMIC_ACQUIRE);
        assert(part_a_misses >= 2u && part_a_misses <= 3u);
        pthread_mutex_lock(&w.mu);
        assert(w.err_count == 0u && w.fbd_total == TOTAL_FRAMES + 1u);
        pthread_mutex_unlock(&w.mu);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t28_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        t28_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 6; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    /* ---- Part B: Flush interrupts preemptive DPB-floor park (<200ms) & resets ext_dpb_floor ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t28_wrap_decode;
        __atomic_store_n(&g_t28_min_free_slots, 2u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t28_miss_cnt, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t28_dec_calls, 0u, __ATOMIC_RELEASE);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p5_t28b");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct t28_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { t28_on_event, t28_on_ebd, t28_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 720u;
            if (pidx == 0u) pd.nBufferCountActual = 6u;
            if (pidx == 1u) pd.nBufferCountActual = 16u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[6] = { -1, -1, -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[6] = { 0 }, *out_h[16] = { 0 };
        for (int i = 0; i < 6; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t28_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        t28_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1280u, 720u, &au_len);
        for (int i = 0; i < 6; i++) assert(pwrite(in_fds[i], au, au_len, 0) == (ssize_t)au_len);
        for (int i = 0; i < 16; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }

        uint32_t sent = 0u;
        for (int i = 0; i < 6; i++) {
            in_h[i]->nOffset = 0u; in_h[i]->nFilledLen = (OMX_U32)au_len;
            in_h[i]->nTimeStamp = (int64_t)(sent + 1u) * 10000;
            in_h[i]->nFlags = (sent == 0u) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, in_h[i]) == OMX_ErrorNone);
            sent++;
        }

        OMX_BUFFERHEADERTYPE *held[16];
        uint32_t held_head = 0u, held_tail = 0u;
        for (uint32_t f = 0u; f < 15u; f++) {
            OMX_BUFFERHEADERTYPE *fh = t28_pop_fbd(&w, NULL, NULL, NULL);
            held[held_tail] = fh;
            held_tail = (held_tail + 1u) % 16u;
            OMX_BUFFERHEADERTYPE *eb = NULL;
            while (sent < 20u && (eb = t28_try_pop_ebd(&w)) != NULL) {
                eb->nOffset = 0u; eb->nFilledLen = (OMX_U32)au_len;
                eb->nTimeStamp = (int64_t)(sent + 1u) * 10000; eb->nFlags = 0u;
                assert(comp->EmptyThisBuffer(h, eb) == OMX_ErrorNone);
                sent++;
            }
        }
        /* Trigger 2 misses to arm ext_dpb_floor=1, then decode Frame 16 so Frame 17 parks preemptively */
        for (uint32_t step = 0u; step < 2u; step++) {
            t28_wait_miss_at_least(step + 1u);
            OMX_BUFFERHEADERTYPE *ret_h = held[held_head];
            held_head = (held_head + 1u) % 16u;
            ret_h->nOffset = 0u; ret_h->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, ret_h) == OMX_ErrorNone);
            OMX_BUFFERHEADERTYPE *fh = t28_pop_fbd(&w, NULL, NULL, NULL);
            held[held_tail] = fh;
            held_tail = (held_tail + 1u) % 16u;
        }
        /* Frame 17 is queued in in_q at out_q_len==1 -> MUST park preemptively with 0 extra misses */
        uint32_t dec_park_b = __atomic_load_n(&g_t28_dec_calls, __ATOMIC_ACQUIRE);
        pthread_mutex_lock(&w.mu);
        uint32_t ebd_park_b = w.ebd_total;
        pthread_mutex_unlock(&w.mu);
        struct timespec slp25 = { .tv_sec = 0, .tv_nsec = 25000000L };
        nanosleep(&slp25, NULL);
        assert(__atomic_load_n(&g_t28_miss_cnt, __ATOMIC_ACQUIRE) == 2u);
        assert(__atomic_load_n(&g_t28_dec_calls, __ATOMIC_ACQUIRE) == dec_park_b);
        pthread_mutex_lock(&w.mu);
        assert(w.ebd_total == ebd_park_b);
        pthread_mutex_unlock(&w.mu);

        struct timespec fl0, fl1, fl_dl;
        clock_gettime(CLOCK_MONOTONIC, &fl0);
        assert(comp->SendCommand(h, OMX_CommandFlush, OMX_ALL, NULL) == OMX_ErrorNone);
        clock_gettime(CLOCK_REALTIME, &fl_dl);
        fl_dl.tv_sec += 2;
        pthread_mutex_lock(&w.mu);
        while (w.flush_done_cnt < 2u) {
            int rc = pthread_cond_timedwait(&w.cv, &w.mu, &fl_dl);
            assert(rc == 0);
        }
        /* Flush returns the 1 queued out_q slot via FillBufferDone (nFilledLen==0) */
        assert(w.fbd_cnt >= 1u);
        OMX_BUFFERHEADERTYPE *flushed_out = w.fbd_q[w.fbd_head];
        assert(flushed_out != NULL && w.fbd_lens[w.fbd_head] == 0u);
        w.ebd_head = w.ebd_tail = w.ebd_cnt = 0u;
        w.fbd_head = w.fbd_tail = w.fbd_cnt = 0u;
        pthread_mutex_unlock(&w.mu);
        clock_gettime(CLOCK_MONOTONIC, &fl1);
        double fl_ms = (double)(fl1.tv_sec - fl0.tv_sec) * 1000.0 +
                       (double)(fl1.tv_nsec - fl0.tv_nsec) / 1e6;
        assert(fl_ms < 200.0);

        /* Disable DPB lock (min_free=1) and feed ONLY 1 output slot (out_q_len==1, never >= floor+2):
         * if Flush failed to clear ext_dpb_floor=1 / ext_miss_hits=2, Frame 0 at out_q_len==1 would
         * immediately park before OP_PROCESS_FRAME_V2 and never advance dec_calls / EBD! */
        __atomic_store_n(&g_t28_min_free_slots, 1u, __ATOMIC_RELEASE);
        uint32_t dec_after_flush = __atomic_load_n(&g_t28_dec_calls, __ATOMIC_ACQUIRE);
        flushed_out->nOffset = 0u; flushed_out->nFilledLen = 0u;
        assert(comp->FillThisBuffer(h, flushed_out) == OMX_ErrorNone);
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)au_len;
        in_h[0]->nTimeStamp = 1000000;
        in_h[0]->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);
        assert(t28_wait_pop_ebd(&w) == in_h[0]);
        assert(__atomic_load_n(&g_t28_dec_calls, __ATOMIC_ACQUIRE) > dec_after_flush);
        assert(__atomic_load_n(&g_t28_miss_cnt, __ATOMIC_ACQUIRE) == 2u);
        pthread_mutex_lock(&w.mu);
        assert(w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t28_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        t28_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 6; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    /* ---- Part C: Consumer catch-up (out_q_len >= floor + 2) auto-clears ext_dpb_floor ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcdec_decode = mod03_t28_wrap_decode;
        __atomic_store_n(&g_t28_min_free_slots, 2u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t28_miss_cnt, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t28_dec_calls, 0u, __ATOMIC_RELEASE);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p5_t28c");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct t28_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { t28_on_event, t28_on_ebd, t28_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 720u;
            if (pidx == 0u) pd.nBufferCountActual = 4u;
            if (pidx == 1u) pd.nBufferCountActual = 16u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[4] = { -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[4] = { 0 }, *out_h[16] = { 0 };
        for (int i = 0; i < 4; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t28_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        t28_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1280u, 720u, &au_len);
        for (int i = 0; i < 4; i++) assert(pwrite(in_fds[i], au, au_len, 0) == (ssize_t)au_len);
        for (int i = 0; i < 16; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }

        /* Hold first 15 frames one by one -> out_q_len == 1, in_q_len == 0 */
        OMX_BUFFERHEADERTYPE *held[16];
        uint32_t held_head = 0u, held_tail = 0u;
        for (uint32_t f = 0u; f < 15u; f++) {
            OMX_BUFFERHEADERTYPE *ib = (f == 0u) ? in_h[0] : t28_wait_pop_ebd(&w);
            ib->nOffset = 0u; ib->nFilledLen = (OMX_U32)au_len;
            ib->nTimeStamp = (int64_t)(f + 1u) * 10000;
            ib->nFlags = (f == 0u) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, ib) == OMX_ErrorNone);
            held[held_tail] = t28_pop_fbd(&w, NULL, NULL, NULL);
            held_tail = (held_tail + 1u) % 16u;
        }
        /* Arm ext_dpb_floor=1 via 2 misses at out_q_len==1 */
        for (uint32_t step = 0u; step < 2u; step++) {
            OMX_BUFFERHEADERTYPE *ib = t28_wait_pop_ebd(&w);
            ib->nOffset = 0u; ib->nFilledLen = (OMX_U32)au_len;
            ib->nTimeStamp = (int64_t)(16u + step) * 10000; ib->nFlags = 0u;
            assert(comp->EmptyThisBuffer(h, ib) == OMX_ErrorNone);
            t28_wait_miss_at_least(step + 1u);
            OMX_BUFFERHEADERTYPE *ret_h = held[held_head];
            held_head = (held_head + 1u) % 16u;
            ret_h->nOffset = 0u; ret_h->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, ret_h) == OMX_ErrorNone);
            held[held_tail] = t28_pop_fbd(&w, NULL, NULL, NULL);
            held_tail = (held_tail + 1u) % 16u;
        }
        /* Confirm floor=1 is armed: feeding Frame 18 at out_q_len==1 parks with 0 extra misses */
        OMX_BUFFERHEADERTYPE *ib18 = t28_wait_pop_ebd(&w);
        ib18->nOffset = 0u; ib18->nFilledLen = (OMX_U32)au_len;
        ib18->nTimeStamp = 180000; ib18->nFlags = 0u;
        assert(comp->EmptyThisBuffer(h, ib18) == OMX_ErrorNone);
        struct timespec slp20 = { .tv_sec = 0, .tv_nsec = 20000000L };
        nanosleep(&slp20, NULL);
        assert(__atomic_load_n(&g_t28_miss_cnt, __ATOMIC_ACQUIRE) == 2u);
        pthread_mutex_lock(&w.mu);
        assert(w.ebd_total == 17u);
        pthread_mutex_unlock(&w.mu);

        /* Unblock Frame 18 with 1 return -> out_q_len back to 1, in_q_len == 0 */
        {
            OMX_BUFFERHEADERTYPE *ret_h = held[held_head];
            held_head = (held_head + 1u) % 16u;
            ret_h->nOffset = 0u; ret_h->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, ret_h) == OMX_ErrorNone);
            held[held_tail] = t28_pop_fbd(&w, NULL, NULL, NULL);
            held_tail = (held_tail + 1u) % 16u;
        }
        OMX_BUFFERHEADERTYPE *ib_next = t28_wait_pop_ebd(&w);

        /* Consumer catches up: return 2 buffers back-to-back -> out_q_len: 1 -> 3 (>= floor + 2) -> clears floor! */
        for (int r = 0; r < 2; r++) {
            OMX_BUFFERHEADERTYPE *ret_h = held[held_head];
            held_head = (held_head + 1u) % 16u;
            ret_h->nOffset = 0u; ret_h->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, ret_h) == OMX_ErrorNone);
        }
        /* Release DPB lock (min_free=1): drain out_q_len 3->2->1, then 3rd frame MUST decode at out_q_len==1! */
        __atomic_store_n(&g_t28_min_free_slots, 1u, __ATOMIC_RELEASE);
        for (uint32_t k = 0u; k < 3u; k++) {
            OMX_BUFFERHEADERTYPE *ib = (k == 0u) ? ib_next : t28_wait_pop_ebd(&w);
            ib->nOffset = 0u; ib->nFilledLen = (OMX_U32)au_len;
            ib->nTimeStamp = (int64_t)(19u + k) * 10000; ib->nFlags = 0u;
            assert(comp->EmptyThisBuffer(h, ib) == OMX_ErrorNone);
            uint32_t flen = 0u; int64_t fpts = 0;
            OMX_BUFFERHEADERTYPE *fh = t28_pop_fbd(&w, &flen, NULL, &fpts);
            assert(fh != NULL && flen > 0u && fpts == (int64_t)(19u + k) * 10000);
        }
        assert(__atomic_load_n(&g_t28_miss_cnt, __ATOMIC_ACQUIRE) == 2u);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t28_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        t28_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 4; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.5-T28] rp1 60f 15/16-held DPB floor: ext_buf_miss=%u (<=3) + 60f/EOS lossless + Flush<200ms reset + catchup(>=floor+2) reset\n",
           part_a_misses);
}

/* ============================================================================
 * MOD03-R3.6-T29: Strict Generational Mock Silicon + Seek/Flush Ownership,
 *                 Cross-Gen UAF Elimination, Partial-Buf Race, 10-bit hvcC Seek
 *                 & Executing->Idle Queue Drain Contract
 * ============================================================================ */

#define T29_PIC_GEN_MAGIC 0x54323947u /* "T29G" */
#define T29_PIC_GEN_OFF   (DIJUN_VCDEC_PIC_PPU_SIZE - 16u)

struct t29_inst_rec {
    int      in_use;
    void    *inst;
    uint32_t gen;
    uint32_t init_out_p010;
    uint32_t init_ystride;
    uint32_t init_cstride;
};

static pthread_mutex_t g_t29_mu = PTHREAD_MUTEX_INITIALIZER;
static struct t29_inst_rec g_t29_insts[64];
static uint32_t g_t29_gen_seq = 0u;
static uint32_t g_t29_cur_inst_gen = 0u;
static uint32_t g_t29_cur_inst_added_cnt = 0u;
static uint32_t g_t29_last_init_out_p010 = 0u;
static uint32_t g_t29_last_init_ystride = 0u;
static uint32_t g_t29_last_init_cstride = 0u;
static uint32_t g_t29_cross_gen_consumed_errs = 0u;
static uint32_t g_t29_invalid_consumed_errs = 0u;
static uint32_t g_t29_dup_add_errs = 0u;
static uint32_t g_t29_bad_desc_add_errs = 0u;
static uint32_t g_t29_pre_info_add_errs = 0u;
static uint32_t g_t29_non_annexb_dec_errs = 0u;
static uint32_t g_t29_valid_consumed_cnt = 0u;
static uint32_t g_t29_total_add_calls = 0u;
static uint32_t g_t29_set_info_calls = 0u;
static uint32_t g_t29_get_buf_info_calls = 0u;
static uint32_t g_t29_wait_buf_cnt = 0u;
static uint32_t g_t29_min_iq_before_dec = 0u;
static int      g_t29_inject_dup_hdrs_once = 0;

static void t29_mock_reset(void)
{
    pthread_mutex_lock(&g_t29_mu);
    memset(g_t29_insts, 0, sizeof(g_t29_insts));
    g_t29_gen_seq = 0u;
    pthread_mutex_unlock(&g_t29_mu);
    __atomic_store_n(&g_t29_cur_inst_gen, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_cur_inst_added_cnt, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_last_init_out_p010, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_last_init_ystride, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_last_init_cstride, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_cross_gen_consumed_errs, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_invalid_consumed_errs, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_dup_add_errs, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_bad_desc_add_errs, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_pre_info_add_errs, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_non_annexb_dec_errs, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_valid_consumed_cnt, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_total_add_calls, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_set_info_calls, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_get_buf_info_calls, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_wait_buf_cnt, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_min_iq_before_dec, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_t29_inject_dup_hdrs_once, 0, __ATOMIC_RELEASE);
}

static uint32_t t29_lookup_inst_gen(const void *inst)
{
    uint32_t g = 0u;
    pthread_mutex_lock(&g_t29_mu);
    for (size_t i = 0u; i < 64u; i++) {
        if (g_t29_insts[i].in_use && g_t29_insts[i].inst == inst) {
            g = g_t29_insts[i].gen;
            break;
        }
    }
    pthread_mutex_unlock(&g_t29_mu);
    return g;
}

static int32_t t29_mock_vcdec_init(void **out_inst, const void *cfg_ptr)
{
    int32_t rc = mock_vcdec_init(out_inst, cfg_ptr);
    if (rc == 0 && out_inst && *out_inst && cfg_ptr) {
        const uint8_t *sc = (const uint8_t *)cfg_ptr + DIJUN_VCDEC_DEC_CFG_OFFSET;
        uint32_t p010 = 0u, ys = 0u, cs = 0u;
        memcpy(&p010, sc + DIJUN_VCDEC_SET_OFF_PPU0_OUT_P010, 4u);
        memcpy(&ys, sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
        memcpy(&cs, sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, 4u);

        pthread_mutex_lock(&g_t29_mu);
        uint32_t gen = ++g_t29_gen_seq;
        for (size_t i = 0u; i < 64u; i++) {
            if (!g_t29_insts[i].in_use) {
                g_t29_insts[i].in_use = 1;
                g_t29_insts[i].inst = *out_inst;
                g_t29_insts[i].gen = gen;
                g_t29_insts[i].init_out_p010 = p010;
                g_t29_insts[i].init_ystride = ys;
                g_t29_insts[i].init_cstride = cs;
                break;
            }
        }
        pthread_mutex_unlock(&g_t29_mu);
        __atomic_store_n(&g_t29_cur_inst_gen, gen, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t29_cur_inst_added_cnt, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t29_last_init_out_p010, p010, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t29_last_init_ystride, ys, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t29_last_init_cstride, cs, __ATOMIC_RELEASE);
    }
    return rc;
}

static void t29_mock_vcdec_release(void *inst)
{
    pthread_mutex_lock(&g_t29_mu);
    for (size_t i = 0u; i < 64u; i++) {
        if (g_t29_insts[i].in_use && g_t29_insts[i].inst == inst) {
            memset(&g_t29_insts[i], 0, sizeof(g_t29_insts[i]));
            break;
        }
    }
    pthread_mutex_unlock(&g_t29_mu);
    mock_vcdec_release(inst);
}

static int32_t t29_mock_vcdec_set_info(void *inst, const void *cfg_ptr)
{
    __atomic_fetch_add(&g_t29_set_info_calls, 1u, __ATOMIC_ACQ_REL);
    return mock_vcdec_set_info(inst, cfg_ptr);
}

static int32_t t29_mock_vcdec_get_buf_info(void *inst, void *buf_info)
{
    __atomic_fetch_add(&g_t29_get_buf_info_calls, 1u, __ATOMIC_ACQ_REL);
    int32_t rc = mock_vcdec_get_buf_info(inst, buf_info);
    if (inst) {
        struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
        __atomic_store_n(&g_t29_cur_inst_added_cnt, di->iq_cnt, __ATOMIC_RELEASE);
    }
    return rc;
}

static int32_t t29_mock_vcdec_add_buffer(void *inst, struct dijun_dwl_linear_mem *buf)
{
    if (!inst || !buf) return -1;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    if (!di->info_set) {
        __atomic_fetch_add(&g_t29_pre_info_add_errs, 1u, __ATOMIC_ACQ_REL);
        return -1;
    }
    if (buf->virtual_address == NULL) {
        if (buf->bus_address < 0x40u || (buf->bus_address & 0xfu) != 0u ||
            buf->size == 0u || buf->logical_size != buf->size ||
            buf->mem_type != DIJUN_DWL_MEM_TYPE_DPB || buf->dma_buf_fd < 0) {
            __atomic_fetch_add(&g_t29_bad_desc_add_errs, 1u, __ATOMIC_ACQ_REL);
            return -2;
        }
        for (uint32_t i = 0u; i < di->iq_cnt; i++) {
            if (di->iq[i].in_use && di->iq[i].desc.bus_address == buf->bus_address) {
                __atomic_fetch_add(&g_t29_dup_add_errs, 1u, __ATOMIC_ACQ_REL);
                return -9;
            }
        }
    }
    int32_t rc = mock_vcdec_add_buffer(inst, buf);
    if (rc >= 0) {
        __atomic_fetch_add(&g_t29_total_add_calls, 1u, __ATOMIC_ACQ_REL);
        __atomic_store_n(&g_t29_cur_inst_added_cnt, di->iq_cnt, __ATOMIC_RELEASE);
    }
    return rc;
}

static int32_t t29_mock_vcdec_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    if (inst && out_ptr && in_ptr) {
        struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
        const uint8_t *din = (const uint8_t *)in_ptr;
        uint8_t *dout = (uint8_t *)out_ptr;
        const uint8_t *cur_va = NULL;
        uint64_t cur_ba = 0u;
        uint32_t dlen = 0u;
        memcpy(&cur_va, din + 0x10u, sizeof(void *));
        memcpy(&dlen, din + 0x18u, 4u);
        memcpy(&cur_ba, din + 0x20u, 8u);

        if ((di->vc_codec == DIJUN_VCDEC_CODEC_H264 || di->vc_codec == DIJUN_VCDEC_CODEC_HEVC) &&
            cur_va && dlen >= 4u) {
            int ok_sc = (cur_va[0] == 0x00u && cur_va[1] == 0x00u &&
                         (cur_va[2] == 0x01u || (dlen >= 5u && cur_va[2] == 0x00u && cur_va[3] == 0x01u))) ? 1 : 0;
            if (!ok_sc) {
                __atomic_fetch_add(&g_t29_non_annexb_dec_errs, 1u, __ATOMIC_ACQ_REL);
            }
        }

        if (di->hdrs_reported && di->info_set &&
            __atomic_exchange_n(&g_t29_inject_dup_hdrs_once, 0, __ATOMIC_ACQ_REL) != 0) {
            memcpy(dout + 0x00u, &cur_va, sizeof(void *));
            memcpy(dout + 0x08u, &cur_ba, 8u);
            memcpy(dout + 0x10u, &dlen, 4u);
            return DIJUN_VCDEC_HDRS_RDY;
        }

        uint32_t min_iq = __atomic_load_n(&g_t29_min_iq_before_dec, __ATOMIC_ACQUIRE);
        if (di->hdrs_reported && di->info_set && min_iq > 0u && di->iq_cnt < min_iq) {
            memcpy(dout + 0x00u, &cur_va, sizeof(void *));
            memcpy(dout + 0x08u, &cur_ba, 8u);
            memcpy(dout + 0x10u, &dlen, 4u);
            __atomic_fetch_add(&g_t29_wait_buf_cnt, 1u, __ATOMIC_ACQ_REL);
            return DIJUN_VCDEC_WAITING_FOR_BUFFER;
        }
    }
    int32_t rc = mock_vcdec_decode(inst, out_ptr, in_ptr);
    if (rc == DIJUN_VCDEC_WAITING_FOR_BUFFER || rc == DIJUN_VCDEC_NO_DECODING_BUFFER) {
        __atomic_fetch_add(&g_t29_wait_buf_cnt, 1u, __ATOMIC_ACQ_REL);
    }
    return rc;
}

static int32_t t29_mock_vcdec_next_picture(void *inst, void *pic_ptr, uint32_t end_of_stream)
{
    int32_t rc = mock_vcdec_next_picture(inst, pic_ptr, end_of_stream);
    if (rc == DIJUN_VCDEC_PIC_RDY && inst && pic_ptr) {
        uint32_t magic = T29_PIC_GEN_MAGIC;
        uint32_t gen = t29_lookup_inst_gen(inst);
        uintptr_t ip = (uintptr_t)inst;
        uint8_t *p = (uint8_t *)pic_ptr;
        memcpy(p + T29_PIC_GEN_OFF + 0u, &magic, 4u);
        memcpy(p + T29_PIC_GEN_OFF + 4u, &gen, 4u);
        memcpy(p + T29_PIC_GEN_OFF + 8u, &ip, sizeof(ip));
    }
    return rc;
}

static int32_t t29_mock_vcdec_pic_consumed(void *inst, void *pic_ptr)
{
    if (!inst || !pic_ptr) return -1;
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    uint32_t cur_gen = t29_lookup_inst_gen(inst);
    const uint8_t *p = (const uint8_t *)pic_ptr;
    uint32_t magic = 0u, pic_gen = 0u;
    memcpy(&magic, p + T29_PIC_GEN_OFF + 0u, 4u);
    memcpy(&pic_gen, p + T29_PIC_GEN_OFF + 4u, 4u);
    if (magic != T29_PIC_GEN_MAGIC || pic_gen == 0u || cur_gen == 0u || pic_gen != cur_gen) {
        __atomic_fetch_add(&g_t29_cross_gen_consumed_errs, 1u, __ATOMIC_ACQ_REL);
        return -1;
    }
    uint64_t luma_ba = 0u;
    memcpy(&luma_ba, p + DIJUN_VCDEC_PIC_OFF_LUMA_BA, 8u);
    int matched = 0;
    for (uint32_t i = 0u; i < di->iq_cnt; i++) {
        if (di->iq[i].in_use && di->iq[i].desc.bus_address == luma_ba && di->iq[i].in_use_by_pic) {
            matched = 1;
            break;
        }
    }
    if (!matched) {
        __atomic_fetch_add(&g_t29_invalid_consumed_errs, 1u, __ATOMIC_ACQ_REL);
        return -1;
    }
    __atomic_fetch_add(&g_t29_valid_consumed_cnt, 1u, __ATOMIC_ACQ_REL);
    return mock_vcdec_pic_consumed(inst, pic_ptr);
}

static void t29_fill_strict_mock_ops(struct dijun_vpu_sys_ops *sops, struct dijun_vpu_hw_ops *hops)
{
    fill_mock_ops(sops, hops);
    hops->vcdec_init = t29_mock_vcdec_init;
    hops->vcdec_release = t29_mock_vcdec_release;
    hops->vcdec_set_info = t29_mock_vcdec_set_info;
    hops->vcdec_get_buf_info = t29_mock_vcdec_get_buf_info;
    hops->vcdec_add_buffer = t29_mock_vcdec_add_buffer;
    hops->vcdec_decode = t29_mock_vcdec_decode;
    hops->vcdec_next_picture = t29_mock_vcdec_next_picture;
    hops->vcdec_pic_consumed = t29_mock_vcdec_pic_consumed;
}

struct t29_waiter {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    OMX_U32         cur_state;
    uint32_t        flush_done_cnt;
    uint32_t        port_changed_cnt;
    uint32_t        port_dis_cnt;
    uint32_t        port_en_cnt;
    uint32_t        err_count;
    uint32_t        ebd_at_idle_done;
    uint32_t        fbd_at_idle_done;

    OMX_BUFFERHEADERTYPE *ebd_q[32];
    uint32_t ebd_lens[32];
    uint32_t ebd_offs[32];
    OMX_U32  ebd_flags[32];
    uint32_t ebd_head;
    uint32_t ebd_tail;
    uint32_t ebd_cnt;
    uint32_t ebd_total;

    OMX_BUFFERHEADERTYPE *fbd_q[128];
    uint32_t fbd_lens[128];
    uint32_t fbd_offs[128];
    OMX_U32  fbd_flags[128];
    OMX_PTR  fbd_app[128];
    int64_t  fbd_pts[128];
    uint32_t fbd_head;
    uint32_t fbd_tail;
    uint32_t fbd_cnt;
    uint32_t fbd_total;
};

static OMX_U32 t29_on_event(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                            OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData)
{
    (void)hComp; (void)pEventData;
    struct t29_waiter *w = (struct t29_waiter *)pAppData;
    pthread_mutex_lock(&w->mu);
    if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandStateSet) {
        w->cur_state = nData2;
        if (nData2 == OMX_StateIdle) {
            w->ebd_at_idle_done = w->ebd_total;
            w->fbd_at_idle_done = w->fbd_total;
        }
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandFlush) {
        w->flush_done_cnt++;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandPortDisable) {
        w->port_dis_cnt++;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandPortEnable) {
        w->port_en_cnt++;
    } else if (eEvent == 3u) {
        w->port_changed_cnt++;
    } else if (eEvent == OMX_EventError) {
        w->err_count++;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 t29_on_ebd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct t29_waiter *w = (struct t29_waiter *)pAppData;
    OMX_BUFFERHEADERTYPE *hdr = (OMX_BUFFERHEADERTYPE *)pBuffer;
    pthread_mutex_lock(&w->mu);
    assert(w->ebd_cnt < 32u);
    uint32_t s = w->ebd_tail;
    w->ebd_q[s] = hdr;
    w->ebd_lens[s] = hdr ? hdr->nFilledLen : 0u;
    w->ebd_offs[s] = hdr ? hdr->nOffset : 0u;
    w->ebd_flags[s] = hdr ? hdr->nFlags : 0u;
    w->ebd_tail = (s + 1u) % 32u;
    w->ebd_cnt++;
    w->ebd_total++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 t29_on_fbd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct t29_waiter *w = (struct t29_waiter *)pAppData;
    OMX_BUFFERHEADERTYPE *hdr = (OMX_BUFFERHEADERTYPE *)pBuffer;
    pthread_mutex_lock(&w->mu);
    assert(w->fbd_cnt < 128u);
    uint32_t s = w->fbd_tail;
    w->fbd_q[s] = hdr;
    w->fbd_lens[s] = hdr ? hdr->nFilledLen : 0u;
    w->fbd_offs[s] = hdr ? hdr->nOffset : 0u;
    w->fbd_flags[s] = hdr ? hdr->nFlags : 0u;
    w->fbd_app[s] = hdr ? hdr->pAppPrivate : NULL;
    w->fbd_pts[s] = hdr ? hdr->nTimeStamp : 0;
    w->fbd_tail = (s + 1u) % 128u;
    w->fbd_cnt++;
    w->fbd_total++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static void t29_wait_state(struct t29_waiter *w, OMX_U32 target)
{
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 3;
    pthread_mutex_lock(&w->mu);
    while (w->cur_state != target) {
        int rc = pthread_cond_timedwait(&w->cv, &w->mu, &dl);
        assert(rc == 0);
    }
    pthread_mutex_unlock(&w->mu);
}

static void t29_wait_flush(struct t29_waiter *w, uint32_t target_cnt)
{
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 3;
    pthread_mutex_lock(&w->mu);
    while (w->flush_done_cnt < target_cnt) {
        int rc = pthread_cond_timedwait(&w->cv, &w->mu, &dl);
        assert(rc == 0);
    }
    pthread_mutex_unlock(&w->mu);
}

static OMX_BUFFERHEADERTYPE *t29_pop_ebd(struct t29_waiter *w, uint32_t *out_len,
                                         uint32_t *out_off, OMX_U32 *out_flags)
{
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 3;
    pthread_mutex_lock(&w->mu);
    while (w->ebd_cnt == 0u) {
        int rc = pthread_cond_timedwait(&w->cv, &w->mu, &dl);
        assert(rc == 0);
    }
    uint32_t s = w->ebd_head;
    OMX_BUFFERHEADERTYPE *hdr = w->ebd_q[s];
    if (out_len) *out_len = w->ebd_lens[s];
    if (out_off) *out_off = w->ebd_offs[s];
    if (out_flags) *out_flags = w->ebd_flags[s];
    w->ebd_head = (s + 1u) % 32u;
    w->ebd_cnt--;
    assert(w->err_count == 0u);
    pthread_mutex_unlock(&w->mu);
    return hdr;
}

static OMX_BUFFERHEADERTYPE *t29_pop_fbd(struct t29_waiter *w, uint32_t *out_len,
                                         uint32_t *out_off, OMX_U32 *out_flags,
                                         OMX_PTR *out_app, int64_t *out_pts)
{
    struct timespec dl;
    clock_gettime(CLOCK_REALTIME, &dl);
    dl.tv_sec += 3;
    pthread_mutex_lock(&w->mu);
    while (w->fbd_cnt == 0u) {
        int rc = pthread_cond_timedwait(&w->cv, &w->mu, &dl);
        assert(rc == 0);
    }
    uint32_t s = w->fbd_head;
    OMX_BUFFERHEADERTYPE *hdr = w->fbd_q[s];
    if (out_len) *out_len = w->fbd_lens[s];
    if (out_off) *out_off = w->fbd_offs[s];
    if (out_flags) *out_flags = w->fbd_flags[s];
    if (out_app) *out_app = w->fbd_app[s];
    if (out_pts) *out_pts = w->fbd_pts[s];
    w->fbd_head = (s + 1u) % 128u;
    w->fbd_cnt--;
    assert(w->err_count == 0u);
    pthread_mutex_unlock(&w->mu);
    return hdr;
}

static void t29_wait_atomic_eq(const uint32_t *ptr, uint32_t target)
{
    struct timespec slp = { .tv_sec = 0, .tv_nsec = 1000000L };
    for (int i = 0; i < 3000; i++) {
        if (__atomic_load_n(ptr, __ATOMIC_ACQUIRE) == target) return;
        nanosleep(&slp, NULL);
    }
    assert(__atomic_load_n(ptr, __ATOMIC_ACQUIRE) == target);
}

static void t29_wait_atomic_ge(const uint32_t *ptr, uint32_t target)
{
    struct timespec slp = { .tv_sec = 0, .tv_nsec = 1000000L };
    for (int i = 0; i < 3000; i++) {
        if (__atomic_load_n(ptr, __ATOMIC_ACQUIRE) >= target) return;
        nanosleep(&slp, NULL);
    }
    assert(__atomic_load_n(ptr, __ATOMIC_ACQUIRE) >= target);
}

static void test_mod03_r3p6_t29_seek_flush_ext_pool_ownership_and_readd(const char *omx_so)
{
    int base_fds = count_open_fds();

    /* ---- Part A: 16-slot 13+1 pinned display Surface Seek/Flush -> added_cnt 15 -> 16, 0 cross-gen UAF ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        t29_mock_reset();
        t29_fill_strict_mock_ops(&sops, &hops);
        __atomic_store_n(&g_mock_hdrs_override_buf_num, 4u, __ATOMIC_RELEASE);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p6_t29a");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct t29_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { t29_on_event, t29_on_ebd, t29_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 720u;
            if (pidx == 0u) pd.nBufferCountActual = 6u;
            if (pidx == 1u) pd.nBufferCountActual = 16u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[6] = { -1, -1, -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[6] = { 0 }, *out_h[16] = { 0 };
        for (int i = 0; i < 6; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t29_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        t29_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1280u, 720u, &au_len);
        for (int i = 0; i < 6; i++) assert(pwrite(in_fds[i], au, au_len, 0) == (ssize_t)au_len);
        for (int i = 0; i < 16; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }

        /* Decode 14 frames and hold all 14: 1 pinned on Surface + 13 in player queue (2 left in out_q) */
        OMX_BUFFERHEADERTYPE *held[14];
        for (uint32_t f = 0u; f < 14u; f++) {
            OMX_BUFFERHEADERTYPE *ib = (f == 0u) ? in_h[0] : t29_pop_ebd(&w, NULL, NULL, NULL);
            ib->nOffset = 0u; ib->nFilledLen = (OMX_U32)au_len;
            ib->nTimeStamp = (int64_t)(f + 1u) * 10000;
            ib->nFlags = (f == 0u) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, ib) == OMX_ErrorNone);
            uint32_t flen = 0u; int64_t fpts = 0;
            held[f] = t29_pop_fbd(&w, &flen, NULL, NULL, NULL, &fpts);
            assert(held[f] != NULL && flen > 0u && fpts == (int64_t)(f + 1u) * 10000);
        }
        OMX_BUFFERHEADERTYPE *ib_free = t29_pop_ebd(&w, NULL, NULL, NULL);
        uint32_t gen_a0 = __atomic_load_n(&g_t29_cur_inst_gen, __ATOMIC_ACQUIRE);
        assert(gen_a0 >= 1u);
        assert(__atomic_load_n(&g_t29_cur_inst_added_cnt, __ATOMIC_ACQUIRE) == 16u);
        assert(__atomic_load_n(&g_t29_valid_consumed_cnt, __ATOMIC_ACQUIRE) == 0u);

        OMX_BUFFERHEADERTYPE *pinned_hdr = held[0]; /* 1 buffer pinned on display Surface */

        /* Trigger Seek Flush(OMX_ALL): destroys gen-1 hw_dec_inst, rebuilds gen-2, flushes 2 out_q bufs */
        assert(comp->SendCommand(h, OMX_CommandFlush, OMX_ALL, NULL) == OMX_ErrorNone);
        t29_wait_flush(&w, 2u);
        assert(__atomic_load_n(&g_t29_cur_inst_gen, __ATOMIC_ACQUIRE) == gen_a0 + 1u);
        assert(__atomic_load_n(&g_t29_cur_inst_added_cnt, __ATOMIC_ACQUIRE) == 0u);

        OMX_BUFFERHEADERTYPE *flushed_out[2];
        for (int k = 0; k < 2; k++) {
            uint32_t flen = 999u, foff = 999u; OMX_U32 fflg = 999u; OMX_PTR fapp = (OMX_PTR)(uintptr_t)1u;
            flushed_out[k] = t29_pop_fbd(&w, &flen, &foff, &fflg, &fapp, NULL);
            assert(flushed_out[k] != NULL && flen == 0u && foff == 0u && fflg == 0u && fapp == NULL);
        }

        /* Client returns 13 queued held + 2 flushed = 15 slots; keeps 1 pinned_hdr on Surface! */
        for (int k = 1; k < 14; k++) {
            held[k]->nOffset = 0u; held[k]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, held[k]) == OMX_ErrorNone);
        }
        for (int k = 0; k < 2; k++) {
            flushed_out[k]->nOffset = 0u; flushed_out[k]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, flushed_out[k]) == OMX_ErrorNone);
        }

        /* Decode 2 post-seek frames on gen-2 while pinned_hdr is STILL held on display */
        OMX_BUFFERHEADERTYPE *post_out[2];
        for (uint32_t k = 0u; k < 2u; k++) {
            OMX_BUFFERHEADERTYPE *ib = (k == 0u) ? ib_free : t29_pop_ebd(&w, NULL, NULL, NULL);
            ib->nOffset = 0u; ib->nFilledLen = (OMX_U32)au_len;
            ib->nTimeStamp = 500000 + (int64_t)k * 10000;
            ib->nFlags = (k == 0u) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, ib) == OMX_ErrorNone);
            uint32_t flen = 0u; int64_t fpts = 0;
            post_out[k] = t29_pop_fbd(&w, &flen, NULL, NULL, NULL, &fpts);
            assert(post_out[k] != NULL && post_out[k] != pinned_hdr && flen > 0u);
            assert(fpts == 500000 + (int64_t)k * 10000);
        }
        ib_free = t29_pop_ebd(&w, NULL, NULL, NULL);

        /* Verify EXACTLY 15 slots added to gen-2 (pinned_hdr untouched) & ZERO cross-gen consumed! */
        assert(__atomic_load_n(&g_t29_cur_inst_gen, __ATOMIC_ACQUIRE) == gen_a0 + 1u);
        assert(__atomic_load_n(&g_t29_cur_inst_added_cnt, __ATOMIC_ACQUIRE) == 15u);
        assert(__atomic_load_n(&g_t29_cross_gen_consumed_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_invalid_consumed_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_dup_add_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_bad_desc_add_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_pre_info_add_errs, __ATOMIC_ACQUIRE) == 0u);

        /* Unpin the 1 old display buffer -> RETURN_OUT_BUF must re-add to gen-2 (15 -> 16) with 0 UAF! */
        pinned_hdr->nOffset = 0u; pinned_hdr->nFilledLen = 0u;
        assert(comp->FillThisBuffer(h, pinned_hdr) == OMX_ErrorNone);
        t29_wait_atomic_eq(&g_t29_cur_inst_added_cnt, 16u);
        assert(__atomic_load_n(&g_t29_cross_gen_consumed_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_invalid_consumed_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_dup_add_errs, __ATOMIC_ACQUIRE) == 0u);

        /* Return a gen-2 decoded buffer -> MUST invoke valid same-gen vcdec_pic_consumed (>=1)! */
        post_out[0]->nOffset = 0u; post_out[0]->nFilledLen = 0u;
        assert(comp->FillThisBuffer(h, post_out[0]) == OMX_ErrorNone);
        t29_wait_atomic_ge(&g_t29_valid_consumed_cnt, 1u);
        ib_free->nOffset = 0u; ib_free->nFilledLen = (OMX_U32)au_len;
        ib_free->nTimeStamp = 520000; ib_free->nFlags = 0u;
        assert(comp->EmptyThisBuffer(h, ib_free) == OMX_ErrorNone);
        uint32_t flen3 = 0u; int64_t fpts3 = 0;
        assert(t29_pop_fbd(&w, &flen3, NULL, NULL, NULL, &fpts3) != NULL && flen3 > 0u && fpts3 == 520000);
        (void)t29_pop_ebd(&w, NULL, NULL, NULL);

        pthread_mutex_lock(&w.mu);
        assert(w.port_changed_cnt == 0u && w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);
        assert(__atomic_load_n(&g_t29_cross_gen_consumed_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_invalid_consumed_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_dup_add_errs, __ATOMIC_ACQUIRE) == 0u);

        __atomic_store_n(&g_mock_hdrs_override_buf_num, 0u, __ATOMIC_RELEASE);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t29_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        t29_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 6; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    /* ---- Part B: 5 consecutive Seeks + partial-buffer race (2 < req_bufs=6, 0 spurious reconfig, 0 orphan)
     *              + same-dims duplicate HDRS_RDY IQ preservation ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        t29_mock_reset();
        t29_fill_strict_mock_ops(&sops, &hops);
        __atomic_store_n(&g_mock_hdrs_override_buf_num, 6u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t29_min_iq_before_dec, 4u, __ATOMIC_RELEASE);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p6_t29b");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct t29_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { t29_on_event, t29_on_ebd, t29_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 720u;
            if (pidx == 0u) pd.nBufferCountActual = 4u;
            if (pidx == 1u) pd.nBufferCountActual = 16u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[4] = { -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[4] = { 0 }, *out_h[16] = { 0 };
        for (int i = 0; i < 4; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t29_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        t29_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1280u, 720u, &au_len);
        for (int i = 0; i < 4; i++) assert(pwrite(in_fds[i], au, au_len, 0) == (ssize_t)au_len);

        /* Prime initial 16 buffers & decode 4 initial frames */
        for (int i = 0; i < 16; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        for (uint32_t f = 0u; f < 4u; f++) {
            OMX_BUFFERHEADERTYPE *ib = (f == 0u) ? in_h[0] : t29_pop_ebd(&w, NULL, NULL, NULL);
            ib->nOffset = 0u; ib->nFilledLen = (OMX_U32)au_len;
            ib->nTimeStamp = (int64_t)(f + 1u) * 10000;
            ib->nFlags = (f == 0u) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, ib) == OMX_ErrorNone);
            uint32_t flen = 0u;
            assert(t29_pop_fbd(&w, &flen, NULL, NULL, NULL, NULL) != NULL && flen > 0u);
        }
        (void)t29_pop_ebd(&w, NULL, NULL, NULL);
        uint32_t gen_b0 = __atomic_load_n(&g_t29_cur_inst_gen, __ATOMIC_ACQUIRE);
        assert(gen_b0 >= 1u);

        /* 5 consecutive Seek rounds with partial-buffer return race (2 < req_bufs=6, then +14) */
        for (uint32_t rnd = 0u; rnd < 5u; rnd++) {
            uint32_t expect_flush = (rnd + 1u) * 2u;
            assert(comp->SendCommand(h, OMX_CommandFlush, OMX_ALL, NULL) == OMX_ErrorNone);
            t29_wait_flush(&w, expect_flush);

            /* Drain all flushed FBD/EBD callbacks from waiter queues */
            pthread_mutex_lock(&w.mu);
            w.ebd_head = w.ebd_tail = w.ebd_cnt = 0u;
            w.fbd_head = w.fbd_tail = w.fbd_cnt = 0u;
            pthread_mutex_unlock(&w.mu);

            assert(__atomic_load_n(&g_t29_cur_inst_gen, __ATOMIC_ACQUIRE) == gen_b0 + rnd + 1u);
            assert(__atomic_load_n(&g_t29_cur_inst_added_cnt, __ATOMIC_ACQUIRE) == 0u);

            /* Partial-buffer race: return ONLY 2 buffers (< req_bufs=6 and < min_iq=4) + send seek IDR! */
            uint32_t wait_before = __atomic_load_n(&g_t29_wait_buf_cnt, __ATOMIC_ACQUIRE);
            for (int i = 0; i < 2; i++) {
                out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
                assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
            }
            int64_t seek_base_pts = (int64_t)(rnd + 1u) * 1000000;
            in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)au_len;
            in_h[0]->nTimeStamp = seek_base_pts;
            in_h[0]->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
            assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);

            /* HDRS_RDY MUST NOT trigger spurious PortSettingsChanged; must stall at WAITING_FOR_BUFFER! */
            t29_wait_atomic_ge(&g_t29_wait_buf_cnt, wait_before + 1u);
            pthread_mutex_lock(&w.mu);
            assert(w.port_changed_cnt == 0u && w.err_count == 0u);
            pthread_mutex_unlock(&w.mu);

            /* Now feed remaining 14 buffers -> readd brings iq_cnt 2 -> 16 -> frame 0 decodes seamlessly! */
            for (int i = 2; i < 16; i++) {
                out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
                assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
            }
            uint32_t flen0 = 0u; int64_t fpts0 = 0;
            assert(t29_pop_fbd(&w, &flen0, NULL, NULL, NULL, &fpts0) != NULL && flen0 > 0u);
            assert(fpts0 == seek_base_pts);
            OMX_BUFFERHEADERTYPE *ib = t29_pop_ebd(&w, NULL, NULL, NULL);
            t29_wait_atomic_eq(&g_t29_cur_inst_added_cnt, 16u);

            /* On final round, also verify same-dims duplicate HDRS_RDY skips VCDecSetInfo/GetBufferInfo */
            uint32_t si_before = 0u, gbi_before = 0u;
            if (rnd == 4u) {
                si_before = __atomic_load_n(&g_t29_set_info_calls, __ATOMIC_ACQUIRE);
                gbi_before = __atomic_load_n(&g_t29_get_buf_info_calls, __ATOMIC_ACQUIRE);
                __atomic_store_n(&g_t29_inject_dup_hdrs_once, 1, __ATOMIC_RELEASE);
            }

            /* Decode 3 more frames in this seek round */
            for (uint32_t k = 1u; k <= 3u; k++) {
                OMX_BUFFERHEADERTYPE *cur_ib = (k == 1u) ? ib : t29_pop_ebd(&w, NULL, NULL, NULL);
                cur_ib->nOffset = 0u; cur_ib->nFilledLen = (OMX_U32)au_len;
                cur_ib->nTimeStamp = seek_base_pts + (int64_t)k * 10000;
                cur_ib->nFlags = 0u;
                assert(comp->EmptyThisBuffer(h, cur_ib) == OMX_ErrorNone);
                uint32_t flen = 0u; int64_t fpts = 0;
                assert(t29_pop_fbd(&w, &flen, NULL, NULL, NULL, &fpts) != NULL && flen > 0u);
                assert(fpts == seek_base_pts + (int64_t)k * 10000);
            }
            (void)t29_pop_ebd(&w, NULL, NULL, NULL);

            if (rnd == 4u) {
                assert(__atomic_load_n(&g_t29_inject_dup_hdrs_once, __ATOMIC_ACQUIRE) == 0);
                assert(__atomic_load_n(&g_t29_set_info_calls, __ATOMIC_ACQUIRE) == si_before);
                assert(__atomic_load_n(&g_t29_get_buf_info_calls, __ATOMIC_ACQUIRE) == gbi_before);
                assert(__atomic_load_n(&g_t29_cur_inst_added_cnt, __ATOMIC_ACQUIRE) == 16u);
            }
        }

        pthread_mutex_lock(&w.mu);
        assert(w.port_changed_cnt == 0u && w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);
        assert(__atomic_load_n(&g_t29_cross_gen_consumed_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_invalid_consumed_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_dup_add_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_bad_desc_add_errs, __ATOMIC_ACQUIRE) == 0u);

        __atomic_store_n(&g_mock_hdrs_override_buf_num, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_t29_min_iq_before_dec, 0u, __ATOMIC_RELEASE);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t29_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        t29_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 4; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    /* ---- Part C: HEVC 10-bit hvcC Seek (reinit keeps P010 + ext_stride, zero Annex-B/HVCC splice) ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        t29_mock_reset();
        t29_fill_strict_mock_ops(&sops, &hops);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p6_t29c");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct t29_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { t29_on_event, t29_on_ebd, t29_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 720u;
            if (pidx == 0u) pd.nBufferCountActual = 4u;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[4] = { -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[4] = { 0 }, *out_old[12] = { 0 }, *out_new[12] = { 0 };
        for (int i = 0; i < 4; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_old[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t29_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        t29_wait_state(&w, OMX_StateExecuting);

        /* Build 10-bit 1280x720 hvcC box (lengthSizeMinusOne=3 -> 4B length prefix) */
        static const uint8_t k_hvps10[] = { 0x40u, 0x01u, 0x0Cu, 0x01u };
        static const uint8_t k_hsps10[] = {
            0x42u, 0x01u, 'D', 'J', 'V', '2', 0x05u, 0x00u, 0x02u, 0xD0u, 10u, 0x00u, 0x00u
        };
        static const uint8_t k_hpps10[] = { 0x44u, 0x01u, 0xC0u, 0xF2u };
        uint8_t hvcc[128];
        memset(hvcc, 0, sizeof(hvcc));
        hvcc[0] = 0x01u;
        hvcc[21] = 0x0Fu;
        hvcc[22] = 3u;
        size_t hp = 23u;
        hvcc[hp++] = 0xA0u; hvcc[hp++] = 0u; hvcc[hp++] = 1u; hvcc[hp++] = 0u; hvcc[hp++] = (uint8_t)sizeof(k_hvps10);
        memcpy(hvcc + hp, k_hvps10, sizeof(k_hvps10)); hp += sizeof(k_hvps10);
        hvcc[hp++] = 0xA1u; hvcc[hp++] = 0u; hvcc[hp++] = 1u; hvcc[hp++] = 0u; hvcc[hp++] = (uint8_t)sizeof(k_hsps10);
        memcpy(hvcc + hp, k_hsps10, sizeof(k_hsps10)); hp += sizeof(k_hsps10);
        hvcc[hp++] = 0xA2u; hvcc[hp++] = 0u; hvcc[hp++] = 1u; hvcc[hp++] = 0u; hvcc[hp++] = (uint8_t)sizeof(k_hpps10);
        memcpy(hvcc + hp, k_hpps10, sizeof(k_hpps10)); hp += sizeof(k_hpps10);

        /* Length-prefixed HVCC AU (non-Annex-B 4B length prefix = 24B, IDR_W_RADL 0x26 0x01) */
        uint8_t hvcc_au[28];
        memset(hvcc_au, 0x33, sizeof(hvcc_au));
        hvcc_au[0] = 0x00u; hvcc_au[1] = 0x00u; hvcc_au[2] = 0x00u; hvcc_au[3] = 24u;
        hvcc_au[4] = 0x26u; hvcc_au[5] = 0x01u; hvcc_au[6] = 0xAFu; hvcc_au[7] = 0x00u;

        assert(pwrite(in_fds[0], hvcc, hp, 0) == (ssize_t)hp);
        for (int i = 1; i < 4; i++) assert(pwrite(in_fds[i], hvcc_au, sizeof(hvcc_au), 0) == (ssize_t)sizeof(hvcc_au));

        for (int i = 0; i < 12; i++) {
            out_old[i]->nOffset = 0u; out_old[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_old[i]) == OMX_ErrorNone);
        }

        /* Send 10-bit hvcC CODECCONFIG -> single PortSettingsChanged -> P010 upgrade */
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)hp;
        in_h[0]->nTimeStamp = 0; in_h[0]->nFlags = OMX_BUFFERFLAG_CODECCONFIG;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);
        (void)t29_pop_ebd(&w, NULL, NULL, NULL);

        {
            struct timespec dl;
            clock_gettime(CLOCK_REALTIME, &dl);
            dl.tv_sec += 3;
            pthread_mutex_lock(&w.mu);
            while (w.port_changed_cnt < 1u) {
                int rc = pthread_cond_timedwait(&w.cv, &w.mu, &dl);
                assert(rc == 0);
            }
            assert(w.port_changed_cnt == 1u && w.err_count == 0u);
            pthread_mutex_unlock(&w.mu);
        }

        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.eColorFormat == (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010);

        /* Reconfigure Port 1 onto 12 P010 buffers */
        assert(comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_old[i]) == OMX_ErrorNone);
        {
            struct timespec dl;
            clock_gettime(CLOCK_REALTIME, &dl);
            dl.tv_sec += 3;
            pthread_mutex_lock(&w.mu);
            while (w.port_dis_cnt < 1u) assert(pthread_cond_timedwait(&w.cv, &w.mu, &dl) == 0);
            w.fbd_head = w.fbd_tail = w.fbd_cnt = 0u;
            pthread_mutex_unlock(&w.mu);
        }
        assert(comp->SendCommand(h, OMX_CommandPortEnable, 1u, NULL) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_new[i], 1u, NULL, 0u) == OMX_ErrorNone);
        {
            struct timespec dl;
            clock_gettime(CLOCK_REALTIME, &dl);
            dl.tv_sec += 3;
            pthread_mutex_lock(&w.mu);
            while (w.port_en_cnt < 1u) assert(pthread_cond_timedwait(&w.cv, &w.mu, &dl) == 0);
            pthread_mutex_unlock(&w.mu);
        }
        for (int i = 0; i < 12; i++) {
            out_new[i]->nOffset = 0u; out_new[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_new[i]) == OMX_ErrorNone);
        }

        /* Decode 2 pre-seek 10-bit HVCC frames */
        for (int k = 1; k <= 2; k++) {
            in_h[k]->nOffset = 0u; in_h[k]->nFilledLen = (OMX_U32)sizeof(hvcc_au);
            in_h[k]->nTimeStamp = (int64_t)k * 16666;
            in_h[k]->nFlags = (k == 1) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, in_h[k]) == OMX_ErrorNone);
            uint32_t flen = 0u; int64_t fpts = 0;
            assert(t29_pop_fbd(&w, &flen, NULL, NULL, NULL, &fpts) != NULL && flen > 0u);
            assert(fpts == (int64_t)k * 16666);
            (void)t29_pop_ebd(&w, NULL, NULL, NULL);
        }

        /* Seek Flush(OMX_ALL) on 10-bit hvcC session! */
        uint32_t gen_before = __atomic_load_n(&g_t29_cur_inst_gen, __ATOMIC_ACQUIRE);
        assert(comp->SendCommand(h, OMX_CommandFlush, OMX_ALL, NULL) == OMX_ErrorNone);
        t29_wait_flush(&w, 2u);
        assert(__atomic_load_n(&g_t29_cur_inst_gen, __ATOMIC_ACQUIRE) == gen_before + 1u);
        /* Verify dijun_vpu_hw_dec_init_session preserved P010 & 10-bit stride (>=2560B) on reinit! */
        assert(__atomic_load_n(&g_t29_last_init_out_p010, __ATOMIC_ACQUIRE) == 1u);
        assert(__atomic_load_n(&g_t29_last_init_ystride, __ATOMIC_ACQUIRE) >= 2560u);
        assert(__atomic_load_n(&g_t29_last_init_cstride, __ATOMIC_ACQUIRE) >= 2560u);

        pthread_mutex_lock(&w.mu);
        w.ebd_head = w.ebd_tail = w.ebd_cnt = 0u;
        w.fbd_head = w.fbd_tail = w.fbd_cnt = 0u;
        pthread_mutex_unlock(&w.mu);

        for (int i = 0; i < 12; i++) {
            out_new[i]->nOffset = 0u; out_new[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_new[i]) == OMX_ErrorNone);
        }
        /* Send 2 post-seek length-prefixed HVCC AUs WITHOUT resending hvcC! */
        for (int k = 1; k <= 2; k++) {
            in_h[k]->nOffset = 0u; in_h[k]->nFilledLen = (OMX_U32)sizeof(hvcc_au);
            in_h[k]->nTimeStamp = 900000 + (int64_t)k * 16666;
            in_h[k]->nFlags = (k == 1) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, in_h[k]) == OMX_ErrorNone);
            uint32_t flen = 0u; int64_t fpts = 0;
            assert(t29_pop_fbd(&w, &flen, NULL, NULL, NULL, &fpts) != NULL && flen > 0u);
            assert(fpts == 900000 + (int64_t)k * 16666);
            (void)t29_pop_ebd(&w, NULL, NULL, NULL);
        }

        pthread_mutex_lock(&w.mu);
        assert(w.port_changed_cnt == 1u && w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);
        assert(__atomic_load_n(&g_t29_non_annexb_dec_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_cross_gen_consumed_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_dup_add_errs, __ATOMIC_ACQUIRE) == 0u);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t29_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        t29_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 4; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_new[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    /* ---- Part D: Executing -> Idle returns ALL queued in_q & out_q BEFORE CmdComplete(Idle)
     *              + clean Idle -> Executing restart ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        t29_mock_reset();
        t29_fill_strict_mock_ops(&sops, &hops);

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3p6_t29d");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct t29_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { t29_on_event, t29_on_ebd, t29_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 1280u; pd.video.nFrameHeight = 720u;
            if (pidx == 0u) pd.nBufferCountActual = 4u;
            if (pidx == 1u) pd.nBufferCountActual = 16u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }

        int32_t in_fds[4] = { -1, -1, -1, -1 };
        OMX_BUFFERHEADERTYPE *in_h[4] = { 0 }, *out_h[16] = { 0 };
        for (int i = 0; i < 4; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t29_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        t29_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1280u, 720u, &au_len);
        for (int i = 0; i < 4; i++) assert(pwrite(in_fds[i], au, au_len, 0) == (ssize_t)au_len);

        /* Prime 16 buffers, decode 1 frame, then pause via min_iq=20 so 2 in_q & 15 out_q stay queued! */
        for (int i = 0; i < 16; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)au_len;
        in_h[0]->nTimeStamp = 10000; in_h[0]->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);
        uint32_t flen0 = 0u;
        assert(t29_pop_fbd(&w, &flen0, NULL, NULL, NULL, NULL) != NULL && flen0 > 0u);
        (void)t29_pop_ebd(&w, NULL, NULL, NULL);

        /* Stall decoder so 2 input buffers park in in_q while 15 output buffers sit in out_q */
        __atomic_store_n(&g_t29_min_iq_before_dec, 20u, __ATOMIC_RELEASE);
        uint32_t wait_before = __atomic_load_n(&g_t29_wait_buf_cnt, __ATOMIC_ACQUIRE);
        for (int i = 1; i <= 2; i++) {
            in_h[i]->nOffset = 0u; in_h[i]->nFilledLen = (OMX_U32)au_len;
            in_h[i]->nTimeStamp = (int64_t)(i + 1) * 10000; in_h[i]->nFlags = 0u;
            assert(comp->EmptyThisBuffer(h, in_h[i]) == OMX_ErrorNone);
        }
        t29_wait_atomic_ge(&g_t29_wait_buf_cnt, wait_before + 1u);

        /* Executing -> Idle MUST drain all 2 in_q + 15 out_q BEFORE CmdComplete(StateSet, Idle)! */
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        t29_wait_state(&w, OMX_StateIdle);
        pthread_mutex_lock(&w.mu);
        assert(w.ebd_at_idle_done == 3u);  /* 1 decoded + 2 drained from in_q */
        assert(w.fbd_at_idle_done == 16u); /* 1 decoded + 15 drained from out_q */
        assert(w.ebd_cnt == 2u && w.fbd_cnt == 15u && w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);
        for (int i = 0; i < 2; i++) {
            uint32_t el = 999u, eo = 999u; OMX_U32 ef = 999u;
            assert(t29_pop_ebd(&w, &el, &eo, &ef) != NULL && el == 0u && eo == 0u && ef == 0u);
        }
        for (int i = 0; i < 15; i++) {
            uint32_t fl = 999u, fo = 999u; OMX_U32 ff = 999u; OMX_PTR fa = (OMX_PTR)(uintptr_t)1u;
            assert(t29_pop_fbd(&w, &fl, &fo, &ff, &fa, NULL) != NULL &&
                   fl == 0u && fo == 0u && ff == 0u && fa == NULL);
        }

        /* Clean restart: Idle -> Executing -> return all 16 out bufs -> decode 2 frames cleanly! */
        __atomic_store_n(&g_t29_min_iq_before_dec, 0u, __ATOMIC_RELEASE);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        t29_wait_state(&w, OMX_StateExecuting);
        for (int i = 0; i < 16; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        for (int k = 0; k < 2; k++) {
            in_h[k]->nOffset = 0u; in_h[k]->nFilledLen = (OMX_U32)au_len;
            in_h[k]->nTimeStamp = 700000 + (int64_t)k * 10000;
            in_h[k]->nFlags = (k == 0) ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            assert(comp->EmptyThisBuffer(h, in_h[k]) == OMX_ErrorNone);
            uint32_t flen = 0u; int64_t fpts = 0;
            assert(t29_pop_fbd(&w, &flen, NULL, NULL, NULL, &fpts) != NULL && flen > 0u);
            assert(fpts == 700000 + (int64_t)k * 10000);
            (void)t29_pop_ebd(&w, NULL, NULL, NULL);
        }
        t29_wait_atomic_eq(&g_t29_cur_inst_added_cnt, 16u);
        assert(__atomic_load_n(&g_t29_cross_gen_consumed_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_invalid_consumed_errs, __ATOMIC_ACQUIRE) == 0u);
        assert(__atomic_load_n(&g_t29_dup_add_errs, __ATOMIC_ACQUIRE) == 0u);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        t29_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        t29_wait_state(&w, OMX_StateLoaded);
        for (int i = 0; i < 4; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (int i = 0; i < 16; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.6-T29] Generational Mock Seek/Flush: 13+1 pinned(15->16, 0 cross-gen UAF) + 5xSeek partial-buf(0 reconfig) + 10b hvcC Seek + Exec->Idle drain (iova=0, fd_delta=0)\n");
}

/* ---- R3.7-T30: OS4 libvpudec.so PpUnitSetIntConfig / CheckPpStride exact ABI & AFBC fallback ---- */
_Static_assert(DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE == 0x034u,
               "R3.7: YSTRIDE must be 0x034u (PpUnitSetIntConfig @ 0x6fd6c)");
_Static_assert(DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE == 0x038u,
               "R3.7: CSTRIDE must be 0x038u (PpUnitSetIntConfig @ 0x6fd74)");
_Static_assert(DIJUN_VCDEC_SET_OFF_PPU0_STRIDE_USER == 0x03cu,
               "R3.7: STRIDE_USER must be 0x03cu (PpUnitSetIntConfig @ 0x6fd7c)");
_Static_assert(DIJUN_VCDEC_SET_OFF_PPU0_CUT_8BITS == 0x114u,
               "R3.7: CUT_8BITS must be 0x114u (PpUnitSetIntConfig @ 0x6fd44)");

struct mod03_t30_state {
    uint32_t init_calls;
    uint32_t init_raw_034;
    uint32_t init_raw_038;
    uint32_t init_raw_03c;
    uint32_t init_raw_0f8;
    uint32_t init_raw_114;
    uint32_t set_calls;
    uint32_t last_raw_034;
    uint32_t last_raw_038;
    uint32_t last_raw_03c;
    uint32_t last_raw_0f8;
    uint32_t last_raw_114;
    uint32_t last_raw_1a0;
    uint32_t last_eff_ystride;
    uint32_t last_eff_cstride;
    uint64_t last_need_sz;
    int      false_ystride;
    int      false_cstride;
    int      force_afbc_fail;
    int32_t  last_set_ret;
};
static struct mod03_t30_state g_t30_st;
static char g_t30_log_buf[8192];

static void mod03_t30_log_fn(const char *msg)
{
    if (!msg) return;
    size_t cur = strlen(g_t30_log_buf);
    if (cur + 2u < sizeof(g_t30_log_buf)) {
        snprintf(g_t30_log_buf + cur, sizeof(g_t30_log_buf) - cur, "%s\n", msg);
    }
}

static void mod03_t30_reset(void)
{
    memset(&g_t30_st, 0, sizeof(g_t30_st));
    memset(g_t30_log_buf, 0, sizeof(g_t30_log_buf));
}

static void mod03_t30_assert_legacy_zero(const uint8_t *sc)
{
    uint32_t v_0c8 = 0u, v_0cc = 0u, v_100 = 0u;
    memcpy(&v_0c8, sc + 0x0c8u, 4u);
    memcpy(&v_0cc, sc + 0x0ccu, 4u);
    memcpy(&v_100, sc + 0x100u, 4u);
    assert(v_0c8 == 0u && v_0cc == 0u && v_100 == 0u);
}

static int32_t mod03_t30_mock_vcdec_init(void **out_inst, const void *cfg_ptr)
{
    assert(cfg_ptr != NULL);
    const uint8_t *sc = (const uint8_t *)cfg_ptr + DIJUN_VCDEC_DEC_CFG_OFFSET;
    mod03_t30_assert_legacy_zero(sc);
    g_t30_st.init_calls++;
    memcpy(&g_t30_st.init_raw_034, sc + 0x034u, 4u);
    memcpy(&g_t30_st.init_raw_038, sc + 0x038u, 4u);
    memcpy(&g_t30_st.init_raw_03c, sc + 0x03cu, 4u);
    memcpy(&g_t30_st.init_raw_0f8, sc + 0x0f8u, 4u);
    memcpy(&g_t30_st.init_raw_114, sc + 0x114u, 4u);
    /* Mirror CheckPpStride sticky false_ystride/false_cstride latch if init passed ystride==0 (AFBC) */
    if (g_t30_st.init_raw_034 == 0u) g_t30_st.false_ystride = 1;
    if (g_t30_st.init_raw_038 == 0u) g_t30_st.false_cstride = 1;
    return mock_vcdec_init(out_inst, cfg_ptr);
}

/* Strictly mirrors OS4 libvpudec.so::PpUnitSetIntConfig (0x6fd44..0x6fd80) & CheckPpStride (0x6bba8..0x6c03c) */
static int32_t mod03_t30_mock_vcdec_set_info(void *inst, const void *cfg_ptr)
{
    assert(inst != NULL && cfg_ptr != NULL);
    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
    const uint8_t *sc = (const uint8_t *)cfg_ptr;
    mod03_t30_assert_legacy_zero(sc);

    uint32_t raw_ys = 0u, raw_cs = 0u, raw_su = 0u, raw_p010 = 0u, raw_cut8 = 0u, raw_comp = 0u, raw_align = 0u;
    memcpy(&raw_ys,    sc + 0x034u, 4u);
    memcpy(&raw_cs,    sc + 0x038u, 4u);
    memcpy(&raw_su,    sc + 0x03cu, 4u);
    memcpy(&raw_p010,  sc + 0x0f8u, 4u);
    memcpy(&raw_cut8,  sc + 0x114u, 4u);
    memcpy(&raw_comp,  sc + 0x1a0u, 4u);
    memcpy(&raw_align, sc + 0x028u, 4u);

    g_t30_st.set_calls++;
    g_t30_st.last_raw_034 = raw_ys;
    g_t30_st.last_raw_038 = raw_cs;
    g_t30_st.last_raw_03c = raw_su;
    g_t30_st.last_raw_0f8 = raw_p010;
    g_t30_st.last_raw_114 = raw_cut8;
    g_t30_st.last_raw_1a0 = raw_comp;

    if (raw_ys == 0u) g_t30_st.false_ystride = 1;
    if (raw_cs == 0u) g_t30_st.false_cstride = 1;

    if (g_t30_st.force_afbc_fail && raw_comp != 0u) {
        g_t30_st.last_set_ret = DIJUN_VCDEC_PARAM_ERROR;
        return DIJUN_VCDEC_PARAM_ERROR;
    }

    int32_t base_rc = mock_vcdec_set_info(inst, cfg_ptr);
    if (base_rc != 0) {
        g_t30_st.last_set_ret = base_rc;
        return base_rc;
    }

    uint32_t bpp = raw_p010 ? 2u : 1u;
    uint32_t align_bytes = (raw_align <= 11u) ? (1u << raw_align) : 64u;
    uint32_t min_y = ((di->seq_w * bpp) + (align_bytes - 1u)) & ~(align_bytes - 1u);
    uint32_t min_c = min_y;

    uint32_t eff_y = min_y;
    if (raw_ys == 0u) {
        g_t30_st.false_ystride = 1;
        eff_y = min_y;
    } else if (g_t30_st.false_ystride && raw_su == 0u) {
        eff_y = min_y;
    } else {
        if (raw_ys < min_y || raw_ys >= 65536u) {
            g_t30_st.last_set_ret = DIJUN_VCDEC_PARAM_ERROR;
            return DIJUN_VCDEC_PARAM_ERROR;
        }
        eff_y = raw_ys;
    }

    uint32_t eff_c = min_c;
    if (raw_cs == 0u) {
        g_t30_st.false_cstride = 1;
        eff_c = min_c;
    } else if (g_t30_st.false_cstride && raw_su == 0u) {
        eff_c = min_c;
    } else {
        if (raw_cs < min_c || raw_cs >= 65536u) {
            g_t30_st.last_set_ret = DIJUN_VCDEC_PARAM_ERROR;
            return DIJUN_VCDEC_PARAM_ERROR;
        }
        eff_c = raw_cs;
    }

    di->pp_ystride = eff_y;
    di->pp_cstride = eff_c;
    g_t30_st.last_eff_ystride = eff_y;
    g_t30_st.last_eff_cstride = eff_c;
    g_t30_st.last_set_ret = 0;
    return 0;
}

static int32_t mod03_t30_mock_vcdec_get_buf_info(void *inst, void *buf_info)
{
    int32_t rc = mock_vcdec_get_buf_info(inst, buf_info);
    if (rc == 0 && buf_info) {
        uint64_t bsz = 0u;
        memcpy(&bsz, buf_info, 8u);
        g_t30_st.last_need_sz = bsz;
    }
    return rc;
}

static void test_mod03_r3p7_t30_ppu0_stride_offsets_and_afbc_fallback(void)
{
    int base_fds = count_open_fds();
    assert(DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE == 0x034u);
    assert(DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE == 0x038u);
    assert(DIJUN_VCDEC_SET_OFF_PPU0_STRIDE_USER == 0x03cu);
    assert(DIJUN_VCDEC_SET_OFF_PPU0_CUT_8BITS == 0x114u);

    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcdec_init = mod03_t30_mock_vcdec_init;
    hops.vcdec_set_info = mod03_t30_mock_vcdec_set_info;
    hops.vcdec_get_buf_info = mod03_t30_mock_vcdec_get_buf_info;

    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, mod03_t30_log_fn, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    /* 30A/30B/30C/30D: Linear ext_pool stride matrix (1440x810, 1080x1920, 540x960, 1920x804 P010) */
    const struct {
        const char *tag;
        uint32_t codec;
        uint32_t w;
        uint32_t h;
        uint32_t coded_h;
        uint32_t fmt;
        uint32_t bd;
        uint32_t ext_sb;
        uint64_t exp_need_sz;
        const char *exp_log_substr;
    } lin_cases[] = {
        { "1440x810_nv12",  DIJUN_VPU_CODEC_AVC,  1440u,  810u,  816u, DIJUN_VPU_FMT_NV12,  8u, 1536u, 1880064ULL, "sb=1536 need_sz=1880064" },
        { "1080x1920_nv12", DIJUN_VPU_CODEC_AVC,  1080u, 1920u, 1920u, DIJUN_VPU_FMT_NV12,  8u, 1152u, 3317760ULL, "sb=1152 need_sz=3317760" },
        { "540x960_nv12",   DIJUN_VPU_CODEC_AVC,   540u,  960u,  960u, DIJUN_VPU_FMT_NV12,  8u,  640u,  921600ULL, "sb=640 need_sz=921600" },
        { "1920x804_p010",  DIJUN_VPU_CODEC_HEVC, 1920u,  804u,  816u, DIJUN_VPU_FMT_P010, 10u, 3840u, 4700160ULL, "sb=3840 need_sz=4700160" },
    };

    for (size_t ci = 0u; ci < sizeof(lin_cases) / sizeof(lin_cases[0]); ci++) {
        mod03_t30_reset();
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = lin_cases[ci].codec;
        cr.width = lin_cases[ci].w;
        cr.height = lin_cases[ci].h;
        cr.fps = 60u;
        cr.color_format = lin_cases[ci].fmt;
        cr.bit_depth = lin_cases[ci].bd;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t buf_sz = (uint32_t)((lin_cases[ci].exp_need_sz + 4095ULL) & ~4095ULL);
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, buf_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u;
            rr.buf_id = (uint32_t)(i + 1);
            rr.size = buf_sz;
            rr.stride_bytes = lin_cases[ci].ext_sb;
            rr.chroma_stride = lin_cases[ci].ext_sb;
            rr.slice_height = lin_cases[ci].coded_h;
            rr.color_format = lin_cases[ci].fmt;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), lin_cases[ci].codec, lin_cases[ci].w, lin_cases[ci].coded_h, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = lin_cases[ci].w;
        pr.height = lin_cases[ci].h;
        pr.in_bytes_used = (uint32_t)au_len;
        pr.timestamp_us = (int64_t)(ci + 1u) * 10000;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);

        assert(g_t30_st.set_calls == 1u && g_t30_st.last_set_ret == 0);
        assert(g_t30_st.last_raw_034 == lin_cases[ci].ext_sb);
        assert(g_t30_st.last_raw_038 == lin_cases[ci].ext_sb);
        assert(g_t30_st.last_raw_03c == 1u);
        assert(g_t30_st.last_eff_ystride == lin_cases[ci].ext_sb);
        assert(g_t30_st.last_eff_cstride == lin_cases[ci].ext_sb);
        assert(g_t30_st.last_need_sz == lin_cases[ci].exp_need_sz);
        assert(g_t30_st.last_raw_0f8 == (lin_cases[ci].fmt == DIJUN_VPU_FMT_P010 ? 1u : 0u));
        assert(g_t30_st.last_raw_114 == 0u);
        assert(presp.out_bytes_written > 0u);
        assert(presp.out_stride_bytes == lin_cases[ci].ext_sb);
        assert(strstr(g_t30_log_buf, lin_cases[ci].exp_log_substr) != NULL);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 30E: 10-bit stream cut to 8-bit NV12 output -> set_cfg+0x114 == 1 && set_cfg+0x100 == 0 */
    {
        mod03_t30_reset();
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1440u; cr.height = 816u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12;
        cr.bit_depth = 10u;
        cr.flags = 0u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        assert(g_t30_st.init_calls == 1u);
        assert(g_t30_st.init_raw_114 == 1u && g_t30_st.init_raw_0f8 == 0u);

        /* Also exercise VCDecSetInfo via reset_iq_for_reconfig with 10-bit -> NV12 cut_8bits=1 */
        struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)sess->hw_dec_inst;
        di->hdrs_reported = 1;
        di->seq_w = 1440u;
        di->seq_h = 816u;
        sess->hw_dec_hdrs_ready = 1;
        sess->hw_dec_seq_w = 1440u;
        sess->hw_dec_seq_h = 816u;
        sess->bit_depth = 10u;
        sess->color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_dec_reset_iq_for_reconfig(sess) == 0);
        assert(g_t30_st.set_calls == 1u && g_t30_st.last_set_ret == 0);
        assert(g_t30_st.last_raw_114 == 1u && g_t30_st.last_raw_0f8 == 0u);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 30F-1: AFBC non-8px downgrade (1440x812) preserves ext_stride_bytes=1536 (NOT 1472!) */
    {
        mod03_t30_reset();
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1440u; cr.height = 816u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_AFBC_OUT;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        assert(g_t30_st.false_ystride == 1 && g_t30_st.false_cstride == 1);

        uint64_t afbc_min = dijun_vpu_calc_afbc_min_bytes(1440u, 816u, 0, NULL, NULL);
        uint32_t buf_sz = (uint32_t)((afbc_min + 4095ULL) & ~4095ULL);
        if (buf_sz < 1880064u) buf_sz = (1880064u + 4095u) & ~4095u;
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, buf_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = buf_sz;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12; rr.flags = DIJUN_VPU_FLAG_AFBC_OUT;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 1440u, 812u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1440u; pr.height = 812u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 50000;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(sess->ext_afbc_active == 0);
        assert(g_t30_st.set_calls == 1u && g_t30_st.last_set_ret == 0);
        assert(g_t30_st.last_raw_034 == 1536u && g_t30_st.last_raw_038 == 1536u && g_t30_st.last_raw_03c == 1u);
        assert(g_t30_st.last_eff_ystride == 1536u && g_t30_st.last_need_sz == 1880064ULL);
        assert(presp.out_bytes_written > 0u && presp.out_stride_bytes == 1536u);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 30F-2: AFBC VCDecSetInfo=-1 retry (1440x816) preserves ext_stride_bytes=1536 & survives sticky false_ystride */
    {
        mod03_t30_reset();
        g_t30_st.force_afbc_fail = 1;
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1440u; cr.height = 816u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_AFBC_OUT;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint64_t afbc_min = dijun_vpu_calc_afbc_min_bytes(1440u, 816u, 0, NULL, NULL);
        uint32_t buf_sz = (uint32_t)((afbc_min + 4095ULL) & ~4095ULL);
        if (buf_sz < 1880064u) buf_sz = (1880064u + 4095u) & ~4095u;
        int out_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, buf_sz, &out_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = buf_sz;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12; rr.flags = DIJUN_VPU_FLAG_AFBC_OUT;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 1440u, 816u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1440u; pr.height = 816u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 60000;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(sess->ext_afbc_active == 0);
        assert(g_t30_st.set_calls == 2u && g_t30_st.last_set_ret == 0);
        assert(g_t30_st.last_raw_034 == 1536u && g_t30_st.last_raw_038 == 1536u && g_t30_st.last_raw_03c == 1u);
        assert(g_t30_st.last_eff_ystride == 1536u && g_t30_st.last_need_sz == 1880064ULL);
        assert(presp.out_bytes_written > 0u && presp.out_stride_bytes == 1536u);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        close(in_fd);
        for (int i = 0; i < 4; i++) close(out_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 30F-3: reset_iq_for_reconfig AFBC->linear retry preserves ext_stride_bytes=1536 */
    {
        mod03_t30_reset();
        g_t30_st.force_afbc_fail = 1;
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC;
        cr.width = 1440u; cr.height = 816u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_AFBC_OUT;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)sess->hw_dec_inst;
        di->hdrs_reported = 1;
        di->seq_w = 1440u;
        di->seq_h = 816u;
        sess->hw_dec_hdrs_ready = 1;
        sess->hw_dec_seq_w = 1440u;
        sess->hw_dec_seq_h = 816u;
        sess->ext_pool_mode = 1;
        sess->ext_afbc_active = 1;
        sess->ext_color_format = DIJUN_VPU_FMT_NV12;
        sess->ext_stride_bytes = 1536u;
        sess->ext_chroma_stride = 1536u;
        assert(dijun_vpu_hw_dec_reset_iq_for_reconfig(sess) == 0);
        assert(sess->ext_afbc_active == 0);
        assert(g_t30_st.set_calls == 2u && g_t30_st.last_set_ret == 0);
        assert(g_t30_st.last_raw_034 == 1536u && g_t30_st.last_raw_038 == 1536u);
        assert(g_t30_st.last_eff_ystride == 1536u && g_t30_st.last_need_sz == 1880064ULL);
        assert(sess->stride_bytes == 1536u);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 30G: 1440x810 headroom_expand reconfig -> unreg -> Gen-2 reg(1536) -> drain recalibrates 1472->1536 */
    {
        mod03_t30_reset();
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_AVC;
        cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t buf_sz = (1880064u + 4095u) & ~4095u;
        int gen1_fds[4] = { -1, -1, -1, -1 };
        for (int i = 0; i < 4; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, buf_sz, &gen1_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = buf_sz;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, gen1_fds[i]) == 0);
        }

        uint8_t au[128];
        size_t au_len = 0u;
        mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1440u, 816u, &au_len);
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

        /* Step 1: 4 < 4+8 headroom -> triggers RES_CHANGED without falsely inflating slice_height! */
        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1440u; pr.height = 810u; pr.in_bytes_used = (uint32_t)au_len;
        pr.timestamp_us = 70000; pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(presp.out_stride_bytes == 1536u && presp.out_slice_height == 816u);

        /* Step 2: unreg gen-1 (reset_iq runs while ext_stride_bytes==0 -> temporarily programs 1472) */
        assert(dijun_vpu_hw_unreg_out_pool(sess, 1u) == 4);
        assert(g_t30_st.last_eff_ystride == 1472u);

        /* Step 3: register 12 gen-2 buffers with Mali 128B stride=1536 */
        int gen2_fds[12];
        for (int i = 0; i < 12; i++) {
            gen2_fds[i] = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, buf_sz, &gen2_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 2u; rr.buf_id = (uint32_t)(i + 1); rr.size = buf_sz;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, gen2_fds[i]) == 0);
        }

        /* Step 4: drain replays stashed AU -> recal_ext_stride updates 1472->1536 before decode! */
        struct dijun_vpu_process_req_v2 dr;
        memset(&dr, 0, sizeof(dr));
        dr.width = 1440u; dr.height = 810u; dr.timestamp_us = 70000;
        dr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_process_resp_v2 dresp;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &dresp) == 0);
        assert(dresp.out_bytes_written > 0u);
        assert(dresp.out_stride_bytes == 1536u);
        assert(g_t30_st.last_raw_034 == 1536u && g_t30_st.last_eff_ystride == 1536u);
        assert(g_t30_st.last_need_sz == 1880064ULL);
        assert(strstr(g_t30_log_buf, "recal_ext_stride") != NULL);
        assert(dijun_vpu_hw_return_out_buf(sess, dresp.out_pool_gen, dresp.out_buf_id) == 0);

        close(in_fd);
        for (int i = 0; i < 4; i++) close(gen1_fds[i]);
        for (int i = 0; i < 12; i++) close(gen2_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD03-R3.7-T30] OS4 PpUnitSetIntConfig(0x034/0x038/0x03c/0x114) + CheckPpStride(1440x810=1536,1080x1920=1152,540x960=640,P010=3840,cut8) + AFBC->linear & headroom recal (iova=0, fd_delta=0)\n");
}

/* ============================================================================
 * Module #04 Contract Tests (T31..T33): C4 AFBC Dynamic Handle Gate,
 * C5 6-Site RGBX/BGRX + RGBA_1010102 Fail-Closed + fmt=3 Isolation,
 * C6 UV Padding 0x80 + Real H.264/HEVC SPS BT.709 VUI + Exact BT.709 Math
 * ============================================================================ */

static const uint8_t *g_m4_custom_hdr = NULL;
static uint32_t g_m4_custom_hdr_len = 0u;
static uint8_t *g_m4_enc_yuv_snap = NULL;
static size_t g_m4_enc_yuv_snap_cap = 0u;
static size_t g_m4_enc_yuv_snap_len = 0u;

static int32_t m4_spy_vcenc_strm_start(void *inst, const void *enc_in, void *enc_out)
{
    if (g_m4_custom_hdr && g_m4_custom_hdr_len > 0u) {
        const uint8_t *in_b = (const uint8_t *)enc_in;
        uint8_t *out_b = (uint8_t *)enc_out;
        uint8_t *bs_va = NULL;
        uint32_t bs_sz = 0u;
        memcpy(&bs_va, in_b + 0x40u, sizeof(bs_va));
        memcpy(&bs_sz, in_b + 0x60u, sizeof(bs_sz));
        if (bs_va && bs_sz >= g_m4_custom_hdr_len) {
            memcpy(bs_va, g_m4_custom_hdr, g_m4_custom_hdr_len);
            memset(out_b, 0, 64u);
            memcpy(out_b + 0x04u, &g_m4_custom_hdr_len, 4u);
            return 0;
        }
    }
    return mock_vcenc_strm_start(inst, enc_in, enc_out);
}

static struct dijun_vpu_hw_session *g_m4_spy_sess = NULL;
static int m4_spy_vcenc_strm_encode(void *inst, const void *enc_in, void *enc_out,
                                    void *cb1, void *cb2)
{
    if (g_m4_spy_sess && g_m4_spy_sess->hw_yuv_mem.virtualAddress && g_m4_enc_yuv_snap) {
        size_t n = g_m4_spy_sess->hw_yuv_mem.size;
        if (n > g_m4_enc_yuv_snap_cap) n = g_m4_enc_yuv_snap_cap;
        memcpy(g_m4_enc_yuv_snap, g_m4_spy_sess->hw_yuv_mem.virtualAddress, n);
        g_m4_enc_yuv_snap_len = n;
    }
    return mock_vcenc_strm_encode(inst, enc_in, enc_out, cb1, cb2);
}

static uint32_t m4_rb_bit(const uint8_t *b, size_t len, size_t *bp, int *ovf)
{
    size_t bi = (*bp) >> 3;
    if (bi >= len) { *ovf = 1; return 0u; }
    uint32_t v = (b[bi] >> (7u - ((*bp) & 7u))) & 1u;
    (*bp)++;
    return v;
}
static uint32_t m4_rb_bits(const uint8_t *b, size_t len, size_t *bp, uint32_t n, int *ovf)
{
    uint32_t v = 0u;
    for (uint32_t i = 0u; i < n; i++) v = (v << 1) | m4_rb_bit(b, len, bp, ovf);
    return v;
}
static uint32_t m4_rb_ue(const uint8_t *b, size_t len, size_t *bp, int *ovf)
{
    uint32_t lz = 0u;
    while (!*ovf && lz < 31u && m4_rb_bit(b, len, bp, ovf) == 0u) lz++;
    if (*ovf || lz >= 31u) { *ovf = 1; return 0u; }
    return lz == 0u ? 0u : (((1u << lz) - 1u) + m4_rb_bits(b, len, bp, lz, ovf));
}
static size_t m4_unescape(const uint8_t *src, size_t slen, uint8_t *dst, size_t dcap)
{
    size_t j = 0u; uint32_t z = 0u;
    for (size_t i = 0u; i < slen && j < dcap; i++) {
        uint8_t c = src[i];
        if (z >= 2u && c == 0x03u) { z = 0u; continue; }
        dst[j++] = c;
        z = (c == 0u) ? (z + 1u) : 0u;
    }
    return j;
}
static int m4_extract_sps_vui(const uint8_t *bs, size_t len, int is_hevc,
                              int *out_vui_present, uint8_t *op, uint8_t *ot,
                              uint8_t *om, uint8_t *ofr)
{
    *out_vui_present = 0; *op = *ot = *om = *ofr = 0u;
    for (size_t i = 0u; i + 4u < len; i++) {
        size_t sc = 0u;
        if (bs[i] == 0u && bs[i+1] == 0u && bs[i+2] == 1u) sc = 3u;
        else if (bs[i] == 0u && bs[i+1] == 0u && bs[i+2] == 0u && bs[i+3] == 1u) sc = 4u;
        if (!sc) continue;
        size_t ns = i + sc, ne = ns;
        while (ne + 3u < len) {
            if (bs[ne] == 0u && bs[ne+1] == 0u &&
                (bs[ne+2] == 1u || (ne + 4u < len && bs[ne+2] == 0u && bs[ne+3] == 1u))) break;
            ne++;
        }
        if (ne + 3u >= len) ne = len;
        size_t nl = ne - ns;
        int is_sps = is_hevc ? (nl >= 2u && ((bs[ns] >> 1) & 0x3Fu) == 33u)
                             : (nl >= 1u && (bs[ns] & 0x1Fu) == 7u);
        if (!is_sps) { i = ne - 1u; continue; }
        /* Also verify NO forbidden unescaped 0x00 0x00 0x00..0x03 inside emitted NAL! */
        for (size_t k = ns + (is_hevc ? 2u : 1u); k + 2u < ne; k++) {
            if (bs[k] == 0u && bs[k+1] == 0u && bs[k+2] <= 2u) return -2;
        }
        uint8_t rbsp[256];
        size_t hb = is_hevc ? 2u : 1u;
        size_t rl = m4_unescape(bs + ns + hb, nl - hb, rbsp, sizeof(rbsp));
        size_t bp = 0u; int ovf = 0;
        if (is_hevc) {
            (void)m4_rb_bits(rbsp, rl, &bp, 4u, &ovf);
            uint32_t ms = m4_rb_bits(rbsp, rl, &bp, 3u, &ovf);
            (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
            (void)m4_rb_bits(rbsp, rl, &bp, 32u, &ovf);
            (void)m4_rb_bits(rbsp, rl, &bp, 32u, &ovf);
            (void)m4_rb_bits(rbsp, rl, &bp, 32u, &ovf);
            if (ms > 0u) return -3;
            (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            uint32_t ci = m4_rb_ue(rbsp, rl, &bp, &ovf);
            if (ci == 3u) (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
            (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            if (m4_rb_bit(rbsp, rl, &bp, &ovf)) for (int k = 0; k < 4; k++) (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            uint32_t ord = m4_rb_bit(rbsp, rl, &bp, &ovf);
            for (uint32_t k = ord ? 0u : ms; k <= ms; k++) {
                (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
                (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
                (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            }
            for (int k = 0; k < 6; k++) (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            if (m4_rb_bit(rbsp, rl, &bp, &ovf)) (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
            (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
            (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
            if (m4_rb_bit(rbsp, rl, &bp, &ovf)) return -4;
            uint32_t nr = m4_rb_ue(rbsp, rl, &bp, &ovf);
            if (nr > 0u) return -5;
            if (m4_rb_bit(rbsp, rl, &bp, &ovf)) return -6;
            (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
            (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
        } else {
            uint32_t prof = m4_rb_bits(rbsp, rl, &bp, 8u, &ovf);
            (void)m4_rb_bits(rbsp, rl, &bp, 8u, &ovf);
            (void)m4_rb_bits(rbsp, rl, &bp, 8u, &ovf);
            (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            if (prof == 100u || prof == 110u || prof == 122u) {
                uint32_t ci = m4_rb_ue(rbsp, rl, &bp, &ovf);
                if (ci == 3u) (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
                (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
                (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
                (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
                if (m4_rb_bit(rbsp, rl, &bp, &ovf)) return -7;
            }
            (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            uint32_t pt = m4_rb_ue(rbsp, rl, &bp, &ovf);
            if (pt == 0u) (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
            (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
            if (!m4_rb_bit(rbsp, rl, &bp, &ovf)) (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
            (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
            if (m4_rb_bit(rbsp, rl, &bp, &ovf)) for (int k = 0; k < 4; k++) (void)m4_rb_ue(rbsp, rl, &bp, &ovf);
        }
        uint32_t vp_flag = m4_rb_bit(rbsp, rl, &bp, &ovf);
        if (ovf) return -8;
        *out_vui_present = (int)vp_flag;
        if (vp_flag) {
            if (m4_rb_bit(rbsp, rl, &bp, &ovf)) {
                uint32_t idc = m4_rb_bits(rbsp, rl, &bp, 8u, &ovf);
                if (idc == 255u) (void)m4_rb_bits(rbsp, rl, &bp, 32u, &ovf);
            }
            if (m4_rb_bit(rbsp, rl, &bp, &ovf)) (void)m4_rb_bit(rbsp, rl, &bp, &ovf);
            if (m4_rb_bit(rbsp, rl, &bp, &ovf)) {
                (void)m4_rb_bits(rbsp, rl, &bp, 3u, &ovf);
                *ofr = (uint8_t)m4_rb_bit(rbsp, rl, &bp, &ovf);
                if (m4_rb_bit(rbsp, rl, &bp, &ovf)) {
                    *op = (uint8_t)m4_rb_bits(rbsp, rl, &bp, 8u, &ovf);
                    *ot = (uint8_t)m4_rb_bits(rbsp, rl, &bp, 8u, &ovf);
                    *om = (uint8_t)m4_rb_bits(rbsp, rl, &bp, 8u, &ovf);
                }
            }
        }
        return ovf ? -9 : 0;
    }
    return -1;
}

static void m4_wait_err_or_fbd(struct mod03_omx_waiter *w, uint32_t exp_err, uint32_t exp_fbd)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += 4;
    pthread_mutex_lock(&w->mu);
    while (w->err_count < exp_err && w->fbd_count < exp_fbd) {
        if (pthread_cond_timedwait(&w->cv, &w->mu, &ts) == ETIMEDOUT) break;
    }
    pthread_mutex_unlock(&w->mu);
}

static void test_mod04_t31_enc_afbc_dyn_and_static_modifier_reject(const char *omx_so)
{
    int base_fds = count_open_fds();
    char sock_path[128];
    mod03_build_sock_path(sock_path, sizeof(sock_path), "m4_t31");
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);
    setenv("DIJUN_VPU_STRICT_HW_ENC", "1", 1);

    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGet)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFree)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit() == OMX_ErrorNone);

    const uint32_t W = 320u, H = 192u, SB = 1280u, SZ = SB * H;
    int in_fd = -1;
    assert(dijun_vpu_alloc_dmabuf_with_ops(NULL, SZ, &in_fd, NULL) == 0 && in_fd >= 0);

    /* Sub-test A: Dynamic BufferHandle AFBC+scramble 0x71 (reserveFds=0 & reserveFds=2),
     * then Flush resets dyn_modifier so a subsequent linear frame (modifier=0) succeeds!
     * Also covers strict_hw=0 so -EOPNOTSUPP still fails closed. */
    for (int mode = 0; mode < 3; mode++) {
        setenv("DIJUN_VPU_STRICT_HW_ENC", (mode == 2) ? "0" : "1", 1);
        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGet(&h, (OMX_STRING)"OMX.xring.video.encoder.hevc", &w, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE ubt = { sizeof(ubt), 0x01010002u, 0u, OHOS_CODEC_BUF_TYPE_DYN_HDL };
        assert(comp->SetParameter(h, OMX_IndexExtUseBufferType, &ubt) == OMX_ErrorNone);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pi = 0u; pi < 2u; pi++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pi;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = W; pd.video.nFrameHeight = H; pd.nBufferCountActual = 2u;
            if (pi == 0u) pd.video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_RGBA_8888;
            else pd.nBufferSize = 262144u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        uint8_t dyn_buf[2][32];
        memset(dyn_buf, 0, sizeof(dyn_buf));
        OMX_BUFFERHEADERTYPE *ih[2] = { NULL, NULL }, *oh[2] = { NULL, NULL };
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        for (int i = 0; i < 2; i++) {
            assert(comp->UseBuffer(h, &ih[i], 0u, NULL, 32u, dyn_buf[i]) == OMX_ErrorNone);
            assert(comp->AllocateBuffer(h, &oh[i], 1u, NULL, 262144u) == OMX_ErrorNone);
        }
        mod03_wait_state(&w, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        mod03_wait_state(&w, OMX_StateExecuting);

        struct {
            ohos_buffer_handle_full bh;
            uint32_t reserve[8];
        } afbc_bh;
        memset(&afbc_bh, 0, sizeof(afbc_bh));
        uint32_t rfds = (mode == 1) ? 2u : 0u;
        afbc_bh.bh.fd = in_fd; afbc_bh.bh.width = (int32_t)W; afbc_bh.bh.height = (int32_t)H;
        afbc_bh.bh.stride = (int32_t)SB; afbc_bh.bh.size = (int32_t)SZ;
        afbc_bh.bh.format = OHOS_PIXEL_FMT_RGBA_8888;
        afbc_bh.bh.reserveFds = rfds;
        afbc_bh.bh.reserveInts = 3u;
        afbc_bh.reserve[rfds + 0u] = 0x444A4D44u; /* 'DJMD' */
        afbc_bh.reserve[rfds + 1u] = 0x00000071u; /* AFBC_16x16_SPLIT | YTR | SPARSE | TILED | SC */
        afbc_bh.reserve[rfds + 2u] = 0x08000000u;

        uintptr_t pval = (uintptr_t)&afbc_bh.bh;
        memcpy(dyn_buf[0] + 8u, &pval, sizeof(pval));
        assert(comp->FillThisBuffer(h, oh[0]) == OMX_ErrorNone);
        ih[0]->nOffset = 0u; ih[0]->nFilledLen = 32u; ih[0]->nFlags = 0u;
        assert(comp->EmptyThisBuffer(h, ih[0]) == OMX_ErrorNone);
        m4_wait_err_or_fbd(&w, 1u, 1u);
        assert(w.err_count >= 1u);
        assert(w.last_err == OMX_ErrorUnsupportedSetting);
        assert(w.fbd_count == 0u);

        /* Flush clears hw_fatal_err and dyn_modifier; reuse EXACT same slot with short reserveInts=2 (ASan bounds!) */
        if (mode == 0) {
            assert(comp->SendCommand(h, OMX_CommandFlush, OMX_ALL, NULL) == OMX_ErrorNone);
            struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); ts.tv_sec += 2;
            pthread_mutex_lock(&w.mu);
            while (w.flush_done_cnt < 2u) {
                if (pthread_cond_timedwait(&w.cv, &w.mu, &ts) == ETIMEDOUT) break;
            }
            w.err_count = 0u; w.last_err = 0u;
            w.fbd_count = 0u; w.last_fbd_len = 0u; w.ebd_count = 0u;
            pthread_mutex_unlock(&w.mu);

            /* Allocate exact 56 + 8 = 64B heap buffer (reserveInts=2) so ASan catches ANY 1-byte over-read! */
            uint8_t *short_raw = (uint8_t *)calloc(1u, sizeof(ohos_buffer_handle_full) + 8u);
            assert(short_raw != NULL);
            ohos_buffer_handle_full sbh;
            memset(&sbh, 0, sizeof(sbh));
            sbh.fd = in_fd; sbh.width = (int32_t)W; sbh.height = (int32_t)H;
            sbh.stride = (int32_t)SB; sbh.size = (int32_t)SZ;
            sbh.format = OHOS_PIXEL_FMT_RGBA_8888;
            sbh.reserveInts = 2u; /* < 3 -> must return 0ULL without reading word 2 */
            memcpy(short_raw, &sbh, sizeof(sbh));
            uintptr_t spval = (uintptr_t)short_raw;
            memcpy(dyn_buf[0] + 8u, &spval, sizeof(spval));
            assert(comp->FillThisBuffer(h, oh[0]) == OMX_ErrorNone);
            ih[0]->nOffset = 0u; ih[0]->nFilledLen = 32u; ih[0]->nFlags = 0u;
            assert(comp->EmptyThisBuffer(h, ih[0]) == OMX_ErrorNone);
            m4_wait_err_or_fbd(&w, 1u, 1u);
            assert(w.err_count == 0u && w.fbd_count == 1u && w.last_fbd_len > 0u);
            free(short_raw);
        }

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        mod03_wait_state(&w, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        for (int i = 0; i < 2; i++) {
            assert(comp->FreeBuffer(h, 0u, ih[i]) == OMX_ErrorNone);
            assert(comp->FreeBuffer(h, 1u, oh[i]) == OMX_ErrorNone);
        }
        mod03_wait_state(&w, OMX_StateLoaded);
        assert(pFree(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }

    /* Sub-test B: Static UseBuffer HANDLE with AFBC modifier 0x21 on encoder -> Fail-Closed */
    {
        setenv("DIJUN_VPU_STRICT_HW_ENC", "1", 1);
        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGet(&h, (OMX_STRING)"OMX.xring.video.encoder.avc", &w, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE ubt = { sizeof(ubt), 0x01010002u, 0u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtUseBufferType, &ubt) == OMX_ErrorNone);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pi = 0u; pi < 2u; pi++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pi;
            comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = W; pd.video.nFrameHeight = H; pd.nBufferCountActual = 1u;
            if (pi == 0u) pd.video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_RGBA_8888;
            else pd.nBufferSize = 262144u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        struct { ohos_buffer_handle_full bh; uint32_t r[3]; } sbh;
        memset(&sbh, 0, sizeof(sbh));
        sbh.bh.fd = in_fd; sbh.bh.width = (int32_t)W; sbh.bh.height = (int32_t)H;
        sbh.bh.stride = (int32_t)SB; sbh.bh.size = (int32_t)SZ;
        sbh.bh.format = OHOS_PIXEL_FMT_RGBA_8888; sbh.bh.reserveInts = 3u;
        sbh.r[0] = 0x444A4D44u; sbh.r[1] = 0x00000021u; sbh.r[2] = 0x08000000u;
        OMX_BUFFERHEADERTYPE *ih = NULL, *oh = NULL;
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        assert(comp->UseBuffer(h, &ih, 0u, NULL, (OMX_U32)sizeof(sbh), (OMX_U8 *)&sbh) == OMX_ErrorNone);
        assert(comp->AllocateBuffer(h, &oh, 1u, NULL, 262144u) == OMX_ErrorNone);
        mod03_wait_state(&w, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        mod03_wait_state(&w, OMX_StateExecuting);
        assert(comp->FillThisBuffer(h, oh) == OMX_ErrorNone);
        ih->nFilledLen = SZ; ih->nOffset = 0u; ih->nFlags = 0u;
        assert(comp->EmptyThisBuffer(h, ih) == OMX_ErrorNone);
        m4_wait_err_or_fbd(&w, 1u, 1u);
        assert(w.err_count >= 1u && w.last_err == OMX_ErrorUnsupportedSetting && w.fbd_count == 0u);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        mod03_wait_state(&w, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 0u, ih) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 1u, oh) == OMX_ErrorNone);
        mod03_wait_state(&w, OMX_StateLoaded);
        assert(pFree(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }

    close(in_fd);
    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    setenv("DIJUN_VPU_STRICT_HW_ENC", "1", 1);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD04-C4-T31] Encoder dyn_modifier(0x71, rfds=0/2, strict=1/0) + static(0x21) Fail-Closed 0x80001019 + Flush reset + ASan short reserveInts=2 (fd_delta=0)\n");
}

static void test_mod04_t32_6site_pixfmt_rgbx_bgrx_rgba1010102_and_fmt3(const char *omx_so)
{
    int base_fds = count_open_fds();
    char sock_path[128];
    mod03_build_sock_path(sock_path, sizeof(sock_path), "m4_t32");
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);
    setenv("DIJUN_VPU_STRICT_HW_ENC", "1", 1);

    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGet)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFree)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit() == OMX_ErrorNone);

    struct mod03_omx_waiter w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

    /* 1. Verify decoder preserves legacy OMX_COLOR_FormatYUV420Planar (19) -> NV12 & legacy 3 -> NV21 */
    {
        OMX_HANDLETYPE dh = NULL;
        assert(pGet(&dh, (OMX_STRING)"OMX.xring.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *dc = (OMX_COMPONENTTYPE *)dh;
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd)); pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(dc->GetParameter(dh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.eColorFormat = OMX_COLOR_FormatYUV420Planar; /* 19u */
        assert(dc->SetParameter(dh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(dc->GetParameter(dh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.eColorFormat == (OMX_U32)OHOS_PIXEL_FMT_YCBCR_420_SP);
        pd.video.eColorFormat = 3u; /* legacy OH_AV_PIXEL_FORMAT_NV21 */
        assert(dc->SetParameter(dh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(dc->GetParameter(dh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.eColorFormat == (OMX_U32)OHOS_PIXEL_FMT_YCRCB_420_SP);
        /* RGBA_1010102 (34) rejected even on SetParameter */
        pd.video.eColorFormat = 34u;
        assert(dc->SetParameter(dh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorUnsupportedSetting);
        assert(pFree(dh) == OMX_ErrorNone);
    }

    /* 2. Encoder enumeration of k_pix_fmts[8]: RGBX(11) & BGRX(19) present, RGBA_1010102(34) absent */
    {
        OMX_HANDLETYPE eh = NULL;
        assert(pGet(&eh, (OMX_STRING)"OMX.xring.video.encoder.hevc", &w, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *ec = (OMX_COMPONENTTYPE *)eh;
        int saw_rgbx = 0, saw_bgrx = 0, saw_1010102 = 0;
        for (OMX_U32 idx = 0u; idx < 8u; idx++) {
            OMX_EXT_CODEC_VIDEO_PORT_FORMAT cf = { sizeof(cf), 0x01010002u, 0u, idx, 0u, 0, 0u };
            assert(ec->GetParameter(eh, OMX_IndexExtCodecVideoPortFormat, &cf) == OMX_ErrorNone);
            if (cf.pixelFormat == 11) saw_rgbx = 1;
            if (cf.pixelFormat == 19) saw_bgrx = 1;
            if (cf.pixelFormat == 34) saw_1010102 = 1;
        }
        assert(saw_rgbx && saw_bgrx && !saw_1010102);
        OMX_EXT_CODEC_VIDEO_PORT_FORMAT cf_end = { sizeof(cf_end), 0x01010002u, 0u, 8u, 0u, 0, 0u };
        assert(ec->GetParameter(eh, OMX_IndexExtCodecVideoPortFormat, &cf_end) == OMX_ErrorNoMore);

        /* SetParameter ext rejects RGBA_1010102 (34) and OHOS RGB_565 (3) */
        OMX_EXT_CODEC_VIDEO_PORT_FORMAT cf_bad = { sizeof(cf_bad), 0x01010002u, 0u, 0u, 0u, 34, 0u };
        assert(ec->SetParameter(eh, OMX_IndexExtCodecVideoPortFormat, &cf_bad) == OMX_ErrorUnsupportedSetting);
        cf_bad.pixelFormat = 3;
        assert(ec->SetParameter(eh, OMX_IndexExtCodecVideoPortFormat, &cf_bad) == OMX_ErrorUnsupportedSetting);

        /* Verify RGBX_8888 (11) & BGRX_8888 (19) map to 4bpp stride & AllocateBuffer handle layout */
        const int32_t test_fmts[2] = { 11, 19 };
        for (int fi = 0; fi < 2; fi++) {
            OMX_EXT_CODEC_VIDEO_PORT_FORMAT cf = { sizeof(cf), 0x01010002u, 0u, 0u, 0u, test_fmts[fi], (60u << 16) };
            assert(ec->SetParameter(eh, OMX_IndexExtCodecVideoPortFormat, &cf) == OMX_ErrorNone);
            OMX_PARAM_PORTDEFINITIONTYPE pd;
            memset(&pd, 0, sizeof(pd)); pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 0u;
            assert(ec->GetParameter(eh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 320u; pd.video.nFrameHeight = 192u;
            pd.video.eColorFormat = (OMX_U32)test_fmts[fi];
            assert(ec->SetParameter(eh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            assert(ec->GetParameter(eh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            assert(pd.video.eColorFormat == (OMX_U32)test_fmts[fi]);
            assert(pd.video.nStride == 1280); /* 320 * 4 == 1280 (NOT 384 NV12!) */
            assert(pd.nBufferSize >= 1280u * 192u);

            OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 0u, OHOS_CODEC_BUF_TYPE_HANDLE };
            assert(ec->SetParameter(eh, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);
            OMX_BUFFERHEADERTYPE *bh_hdr = NULL;
            assert(ec->AllocateBuffer(eh, &bh_hdr, 0u, NULL, 0u) == OMX_ErrorNone && bh_hdr != NULL);
            ohos_buffer_handle_full bh;
            memcpy(&bh, bh_hdr->pBuffer, sizeof(bh));
            assert(bh.format == test_fmts[fi]);
            assert(bh.stride == 1280);
            assert(bh.size == (int32_t)(1280u * 192u + 4096u));
            assert(ec->FreeBuffer(eh, 0u, bh_hdr) == OMX_ErrorNone);
        }

        /* Verify UseBuffer 4bpp layout strips 4096B DMTA tail properly for RGBX(11) & BGRX(19) */
        const uint32_t u_px = 1280u * 192u; /* 245760 = 60 pages */
        int ufd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(NULL, u_px + 4096u, &ufd, NULL) == 0);
        OMX_EXT_USE_BUFFER_TYPE ubt = { sizeof(ubt), 0x01010002u, 0u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(ec->SetParameter(eh, OMX_IndexExtUseBufferType, &ubt) == OMX_ErrorNone);
        for (int fi = 0; fi < 2; fi++) {
            ohos_buffer_handle_full ubh;
            memset(&ubh, 0, sizeof(ubh));
            ubh.fd = ufd; ubh.width = 320; ubh.height = 192; ubh.stride = 1280;
            ubh.size = (int32_t)(u_px + 4096u); ubh.format = test_fmts[fi];
            OMX_BUFFERHEADERTYPE *uh = NULL;
            /* Also assert opaque non-NULL small-int pAppPrivate on HANDLE port never SIGSEGVs! */
            assert(ec->UseBuffer(eh, &uh, 0u, (OMX_PTR)(uintptr_t)(fi + 1),
                                 (OMX_U32)sizeof(ubh), (OMX_U8 *)&ubh) == OMX_ErrorNone);
            assert(uh->nAllocLen == u_px);
            assert(ec->FreeBuffer(eh, 0u, uh) == OMX_ErrorNone);
        }
        close(ufd);
        assert(pFree(eh) == OMX_ErrorNone);
    }

    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);

    /* 3. Dynamic BufferHandle: RGBX(11) & BGRX(19) succeed; RGBA_1010102(34) & RGB_565(3) Fail-Closed */
    const int32_t dyn_fmts[4] = { 11, 19, 34, 3 };
    const int expect_ok[4]    = {  1,  1,  0, 0 };
    int dfd = -1;
    assert(dijun_vpu_alloc_dmabuf_with_ops(NULL, 1280u * 192u, &dfd, NULL) == 0);
    for (int di = 0; di < 4; di++) {
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL); pthread_cond_init(&w.cv, NULL);
        OMX_HANDLETYPE eh = NULL;
        assert(pGet(&eh, (OMX_STRING)"OMX.xring.video.encoder.hevc", &w, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *ec = (OMX_COMPONENTTYPE *)eh;
        OMX_EXT_USE_BUFFER_TYPE ubt = { sizeof(ubt), 0x01010002u, 0u, OHOS_CODEC_BUF_TYPE_DYN_HDL };
        assert(ec->SetParameter(eh, OMX_IndexExtUseBufferType, &ubt) == OMX_ErrorNone);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pi = 0u; pi < 2u; pi++) {
            memset(&pd, 0, sizeof(pd)); pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pi;
            ec->GetParameter(eh, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = 320u; pd.video.nFrameHeight = 192u; pd.nBufferCountActual = 1u;
            if (pi == 1u) pd.nBufferSize = 262144u;
            assert(ec->SetParameter(eh, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        uint8_t slot_mem[32]; memset(slot_mem, 0, sizeof(slot_mem));
        OMX_BUFFERHEADERTYPE *ih = NULL, *oh = NULL;
        assert(ec->SendCommand(eh, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        assert(ec->UseBuffer(eh, &ih, 0u, NULL, 32u, slot_mem) == OMX_ErrorNone);
        assert(ec->AllocateBuffer(eh, &oh, 1u, NULL, 262144u) == OMX_ErrorNone);
        mod03_wait_state(&w, OMX_StateIdle);
        assert(ec->SendCommand(eh, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        mod03_wait_state(&w, OMX_StateExecuting);
        ohos_buffer_handle_full bh; memset(&bh, 0, sizeof(bh));
        bh.fd = dfd; bh.width = 320; bh.height = 192; bh.stride = 1280; bh.size = 1280 * 192;
        bh.format = dyn_fmts[di];
        uintptr_t pval = (uintptr_t)&bh;
        memcpy(slot_mem + 8u, &pval, sizeof(pval));
        assert(ec->FillThisBuffer(eh, oh) == OMX_ErrorNone);
        ih->nFilledLen = 32u; ih->nOffset = 0u; ih->nFlags = 0u;
        assert(ec->EmptyThisBuffer(eh, ih) == OMX_ErrorNone);
        m4_wait_err_or_fbd(&w, 1u, 1u);
        if (expect_ok[di]) {
            assert(w.err_count == 0u && w.fbd_count == 1u && w.last_fbd_len > 0u);
        } else {
            assert(w.err_count >= 1u && w.last_err == OMX_ErrorUnsupportedSetting && w.fbd_count == 0u);
        }
        assert(ec->SendCommand(eh, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        mod03_wait_state(&w, OMX_StateIdle);
        assert(ec->SendCommand(eh, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        assert(ec->FreeBuffer(eh, 0u, ih) == OMX_ErrorNone);
        assert(ec->FreeBuffer(eh, 1u, oh) == OMX_ErrorNone);
        mod03_wait_state(&w, OMX_StateLoaded);
        assert(pFree(eh) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv); pthread_mutex_destroy(&w.mu);
    }
    close(dfd);
    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD04-C5-T32] 6-site RGBX(11)/BGRX(19) mapping + RGBA_1010102(34) & RGB_565(3) Fail-Closed + legacy OMX 19/3 decoder preservation (fd_delta=0)\n");
}

static void test_mod04_t33_venc_padding_0x80_and_bt709_vui_hevc_and_avc(void)
{
    int base_fds = count_open_fds();
    /* 1. Verify exact algebraic equivalence of unsigned UV BT.709 formula vs signed formula across RGB cube */
#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
    const int step = 7;
#else
    const int step = 1;
#endif
#else
    const int step = 1;
#endif
    for (int r = 0; r <= 255; r += step) {
        for (int g = 0; g <= 255; g += step) {
            for (int b = 0; b <= 255; b += step) {
                int32_t us = ((-26 * r - 86 * g + 112 * b + 128) >> 8) + 128;
                int32_t vs = ((112 * r - 102 * g - 10 * b + 128) >> 8) + 128;
                if (us < 16) us = 16; else if (us > 240) us = 240;
                if (vs < 16) vs = 16; else if (vs > 240) vs = 240;
                uint32_t uu_acc = 32896u + 112u * (uint32_t)b - 26u * (uint32_t)r - 86u * (uint32_t)g;
                uint32_t vu_acc = 32896u + 112u * (uint32_t)r - 102u * (uint32_t)g - 10u * (uint32_t)b;
                assert(uu_acc >= 4336u && uu_acc <= 61456u);
                assert(vu_acc >= 4336u && vu_acc <= 61456u);
                assert((int32_t)(uu_acc >> 8) == us);
                assert((int32_t)(vu_acc >> 8) == vs);
                uint32_t y_acc = 47u * (uint32_t)r + 157u * (uint32_t)g + 16u * (uint32_t)b;
                assert(y_acc <= 56100u);
                uint32_t yv = ((y_acc + 128u) >> 8) + 16u;
                assert(yv >= 16u && yv <= 235u);
            }
        }
    }

    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcenc_strm_start = m4_spy_vcenc_strm_start;
    hops.vcenc_strm_encode = m4_spy_vcenc_strm_encode;
    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    /* 2. Poison hw_yuv_mem with 0xDE, encode non-128 RGBA/BGRA (144x130 -> stride 192, slice_h 144)
     *    and assert Y padding == 0x00, UV padding == 0x80, zero 0xDE leaks, and Alpha ignored! */
    {
        const uint32_t W = 144u, H = 130u, RGB_SB = 640u; /* > 144*4=576 */
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.is_encoder = 1u;
        cr.width = W; cr.height = H; cr.fps = 60u; cr.bitrate = 4000000u;
        cr.color_format = DIJUN_VPU_FMT_RGBA8888; cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        uint32_t dst_sb = dijun_vpu_aligned_stride_bytes(W, DIJUN_VPU_FMT_NV12);
        assert(dst_sb > W && sess->slice_height > H);
        size_t yuv_sz = (size_t)dst_sb * sess->slice_height * 3u / 2u;
        g_m4_enc_yuv_snap = (uint8_t *)malloc(yuv_sz);
        g_m4_enc_yuv_snap_cap = yuv_sz;
        uint8_t *snap_a0 = (uint8_t *)malloc(yuv_sz);
        g_m4_spy_sess = sess;

        int in_fd = -1, out_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, RGB_SB * H, &in_fd, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 262144u, &out_fd, NULL) == 0);
        uint8_t *inp = (uint8_t *)mmap(NULL, RGB_SB * H, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
        uint8_t *outp = (uint8_t *)mmap(NULL, 262144u, PROT_READ | PROT_WRITE, MAP_SHARED, out_fd, 0);
        assert(inp != MAP_FAILED && outp != MAP_FAILED);

        /* Real-length (>8B) H.264 High-profile SPS WITHOUT VUI (vui_parameters_present_flag=0) */
        uint8_t avc_sps_hdr[64];
        size_t avc_hdr_pos = 0u;
        {
            uint8_t nal[32]; nal[0] = 0x67u;
            struct dijun_bw bw; bw_init(&bw, nal + 1u, sizeof(nal) - 1u);
            bw_put_bits(&bw, 100u, 8); bw_put_bits(&bw, 0u, 8); bw_put_bits(&bw, 41u, 8);
            bw_put_ue(&bw, 0u); bw_put_ue(&bw, 1u); bw_put_ue(&bw, 0u); bw_put_ue(&bw, 0u);
            bw_put_bit(&bw, 0u); bw_put_bit(&bw, 0u);
            bw_put_ue(&bw, 0u); bw_put_ue(&bw, 2u); bw_put_ue(&bw, 1u); bw_put_bit(&bw, 0u);
            bw_put_ue(&bw, (W + 15u) / 16u - 1u); bw_put_ue(&bw, (H + 15u) / 16u - 1u);
            bw_put_bit(&bw, 1u); bw_put_bit(&bw, 1u); bw_put_bit(&bw, 0u);
            bw_put_bit(&bw, 0u); /* vui_parameters_present_flag = 0 */
            bw_put_rbsp_trailing(&bw);
            assert(1u + bw.byte_pos > 8u);
            assert(dijun_emit_annexb_nal_ex(avc_sps_hdr, sizeof(avc_sps_hdr), &avc_hdr_pos, nal, 1u + bw.byte_pos, 1u) == 0);
            uint8_t pps[4] = { 0x68u, 0xEEu, 0x3Cu, 0x80u };
            assert(dijun_emit_annexb_nal_ex(avc_sps_hdr, sizeof(avc_sps_hdr), &avc_hdr_pos, pps, 4u, 1u) == 0);
        }
        g_m4_custom_hdr = avc_sps_hdr;
        g_m4_custom_hdr_len = (uint32_t)avc_hdr_pos;

        for (int pass = 0; pass < 2; pass++) {
            uint8_t alpha = (pass == 0) ? 0x00u : 0xA7u;
            for (uint32_t y = 0u; y < H; y++) {
                uint8_t *row = inp + (size_t)y * RGB_SB;
                for (uint32_t x = 0u; x < W; x++) {
                    row[x*4u + 0u] = (uint8_t)((x * 3u + y) & 0xFFu);
                    row[x*4u + 1u] = (uint8_t)((y * 5u + 17u) & 0xFFu);
                    row[x*4u + 2u] = (uint8_t)(((W - x) * 7u) & 0xFFu);
                    row[x*4u + 3u] = alpha;
                }
            }
            memset(sess->hw_yuv_mem.virtualAddress, 0xDE, yuv_sz);
            struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
            pr.width = W; pr.height = H; pr.in_bytes_used = RGB_SB * H; pr.out_capacity = 262144u;
            pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_RGBA8888 << 24) | RGB_SB;
            pr.target_bitrate = 4000000u; pr.target_fps = 60u;
            struct dijun_vpu_process_resp_v2 presp; memset(&presp, 0, sizeof(presp));
            g_m4_enc_yuv_snap_len = 0u;
            assert(dijun_vpu_hw_process_frame(sess, &pr, in_fd, out_fd, &presp) == 0);
            assert(g_m4_enc_yuv_snap_len == yuv_sz);
            if (pass == 0) {
                memcpy(snap_a0, g_m4_enc_yuv_snap, yuv_sz);
                /* Check real H.264 (>8B) SPS got BT.709 limited-range VUI 1/1/1/0! */
                int vp = 0; uint8_t cp = 0, tc = 0, mc = 0, fr = 9;
                assert(m4_extract_sps_vui(outp, presp.out_bytes_written, 0, &vp, &cp, &tc, &mc, &fr) == 0);
                assert(vp == 1 && cp == 1u && tc == 1u && mc == 1u && fr == 0u);
            } else {
                /* Changing Alpha from 0x00 to 0xA7 must produce byte-identical Y & UV! */
                assert(memcmp(snap_a0, g_m4_enc_yuv_snap, yuv_sz) == 0);
            }
            /* Verify Y padding == 0x00 and UV padding == 0x80 (no green border, no 0xDE poison!) */
            for (uint32_t y = 0u; y < H; y++) {
                for (uint32_t x = W; x < dst_sb; x++) assert(g_m4_enc_yuv_snap[y * dst_sb + x] == 0x00u);
            }
            for (uint32_t y = H; y < sess->slice_height; y++) {
                for (uint32_t x = 0u; x < dst_sb; x++) assert(g_m4_enc_yuv_snap[y * dst_sb + x] == 0x00u);
            }
            const uint8_t *uv = g_m4_enc_yuv_snap + (size_t)dst_sb * sess->slice_height;
            for (uint32_t cy = 0u; cy < H / 2u; cy++) {
                for (uint32_t x = W; x < dst_sb; x++) assert(uv[cy * dst_sb + x] == 0x80u);
            }
            for (uint32_t cy = H / 2u; cy < sess->slice_height / 2u; cy++) {
                for (uint32_t x = 0u; x < dst_sb; x++) assert(uv[cy * dst_sb + x] == 0x80u);
            }
        }
        g_m4_spy_sess = NULL; g_m4_custom_hdr = NULL; g_m4_custom_hdr_len = 0u;
        free(snap_a0); free(g_m4_enc_yuv_snap); g_m4_enc_yuv_snap = NULL;
        munmap(inp, RGB_SB * H); munmap(outp, 262144u); close(in_fd); close(out_fd);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 3. Real-length (>8B) HEVC SPS WITH emulation prevention 0x00 0x00 0x03 -> BT.709 VUI 1/1/1/0 for RGB32,
     *    and untouched (vp == 0) for plain SDR NV12! */
    {
        uint8_t hevc_hdr[96]; size_t hpos = 0u;
        uint8_t nal[64]; nal[0] = 0x42u; nal[1] = 0x01u;
        struct dijun_bw bw; bw_init(&bw, nal + 2u, sizeof(nal) - 2u);
        bw_put_bits(&bw, 0u, 4); bw_put_bits(&bw, 0u, 3); bw_put_bit(&bw, 1u);
        bw_put_bits(&bw, 0u, 2); bw_put_bit(&bw, 0u); bw_put_bits(&bw, 1u, 5);
        bw_put_bits(&bw, 0x00000001u, 32); /* triggers 0x00 0x00 0x03 emulation prevention! */
        bw_put_bits(&bw, 0x00000000u, 32);
        bw_put_bits(&bw, 0u, 16); bw_put_bits(&bw, 123u, 8);
        bw_put_ue(&bw, 0u); bw_put_ue(&bw, 1u); bw_put_ue(&bw, 320u); bw_put_ue(&bw, 192u);
        bw_put_bit(&bw, 0u); bw_put_ue(&bw, 0u); bw_put_ue(&bw, 0u); bw_put_ue(&bw, 4u);
        bw_put_bit(&bw, 1u); bw_put_ue(&bw, 4u); bw_put_ue(&bw, 0u); bw_put_ue(&bw, 0u);
        bw_put_ue(&bw, 0u); bw_put_ue(&bw, 3u); bw_put_ue(&bw, 0u); bw_put_ue(&bw, 3u);
        bw_put_ue(&bw, 2u); bw_put_ue(&bw, 2u);
        bw_put_bit(&bw, 0u); bw_put_bit(&bw, 1u); bw_put_bit(&bw, 1u); bw_put_bit(&bw, 0u);
        bw_put_ue(&bw, 0u); bw_put_bit(&bw, 0u); bw_put_bit(&bw, 1u); bw_put_bit(&bw, 1u);
        bw_put_bit(&bw, 0u); /* vui_parameters_present_flag = 0 */
        bw_put_bit(&bw, 0u); /* sps_extension_present_flag = 0 */
        bw_put_rbsp_trailing(&bw);
        assert(dijun_emit_annexb_nal_ex(hevc_hdr, sizeof(hevc_hdr), &hpos, nal, 2u + bw.byte_pos, 2u) == 0);
        g_m4_custom_hdr = hevc_hdr; g_m4_custom_hdr_len = (uint32_t)hpos;

        for (int is_rgb = 0; is_rgb <= 1; is_rgb++) {
            struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
            cr.codec_type = DIJUN_VPU_CODEC_HEVC; cr.is_encoder = 1u;
            cr.width = 320u; cr.height = 192u; cr.fps = 60u; cr.bitrate = 8000000u;
            cr.color_format = is_rgb ? DIJUN_VPU_FMT_BGRA8888 : DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0);
            uint32_t in_sz = is_rgb ? (1280u * 192u) : (320u * 192u * 3u / 2u);
            int ifd = -1, ofd = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, in_sz, &ifd, NULL) == 0);
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 262144u, &ofd, NULL) == 0);
            uint8_t *outp = (uint8_t *)mmap(NULL, 262144u, PROT_READ | PROT_WRITE, MAP_SHARED, ofd, 0);
            struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
            pr.width = 320u; pr.height = 192u; pr.in_bytes_used = in_sz; pr.out_capacity = 262144u;
            pr.reserved = 0x80000000u | (cr.color_format << 24) | (is_rgb ? 1280u : 320u);
            pr.target_bitrate = 8000000u; pr.target_fps = 60u;
            struct dijun_vpu_process_resp_v2 presp; memset(&presp, 0, sizeof(presp));
            assert(dijun_vpu_hw_process_frame(sess, &pr, ifd, ofd, &presp) == 0);
            int vp = 0; uint8_t cp = 0, tc = 0, mc = 0, fr = 9;
            assert(m4_extract_sps_vui(outp, presp.out_bytes_written, 1, &vp, &cp, &tc, &mc, &fr) == 0);
            if (is_rgb) {
                assert(vp == 1 && cp == 1u && tc == 1u && mc == 1u && fr == 0u);
            } else {
                assert(vp == 0);
            }
            munmap(outp, 262144u); close(ifd); close(ofd);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }
        g_m4_custom_hdr = NULL; g_m4_custom_hdr_len = 0u;
    }

    /* 4. SW fallback (DIJUN_VPU_STRICT_HW_ENC=0) rejects truncated RGB32 in_bytes_used (< w*4*h) with -EINVAL */
    {
        const char *prev_strict = getenv("DIJUN_VPU_STRICT_HW_ENC");
        char saved_strict[16];
        int had_strict = (prev_strict != NULL);
        if (had_strict) snprintf(saved_strict, sizeof(saved_strict), "%s", prev_strict);
        setenv("DIJUN_VPU_STRICT_HW_ENC", "0", 1);
        struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.is_encoder = 1u;
        cr.width = 64u; cr.height = 64u; cr.fps = 30u; cr.bitrate = 1000000u;
        cr.color_format = DIJUN_VPU_FMT_RGBA8888; cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        enum dijun_vpu_enc_engine orig_eng = sess->enc_engine;
        sess->enc_engine = DIJUN_ENC_ENGINE_SW_CAVLC; /* force SW fallback */
        int ifd = -1, ofd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 64u * 4u * 64u, &ifd, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 131072u, &ofd, NULL) == 0);
        struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
        pr.width = 64u; pr.height = 64u;
        pr.in_bytes_used = 128u; /* intentionally truncated (< 16384) */
        pr.out_capacity = 131072u;
        pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_RGBA8888 << 24) | 256u;
        struct dijun_vpu_process_resp_v2 presp; memset(&presp, 0, sizeof(presp));
        assert(dijun_vpu_hw_process_frame(sess, &pr, ifd, ofd, &presp) == -EINVAL);
        close(ifd); close(ofd);
        sess->enc_engine = orig_eng;
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (had_strict) setenv("DIJUN_VPU_STRICT_HW_ENC", saved_strict, 1);
        else unsetenv("DIJUN_VPU_STRICT_HW_ENC");
    }

    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD04-C6-T33] Exact BT.709 unsigned UV cube equivalence + Alpha ignore + Y=0x00/UV=0x80 padding (no 0xDE leak) + real AVC/HEVC SPS BT.709 VUI 1/1/1/0 + EPB (fd_delta=0)\n");
}

static uint32_t g_r2_t34_stats_logs = 0u;
static void r2_t34_log_cb(const char *msg)
{
    if (msg && strstr(msg, "enc_rgb_csc_stats:") != NULL) {
        __atomic_fetch_add(&g_r2_t34_stats_logs, 1u, __ATOMIC_RELAXED);
    }
}

static void r2_ref_rgb32_to_nv12_bt709(const uint8_t *src, uint32_t src_sb, int is_bgra,
                                       uint32_t w, uint32_t h, uint32_t dst_sb, uint32_t slice_h,
                                       uint8_t *dst_y, uint8_t *dst_uv)
{
    uint32_t ro = is_bgra ? 2u : 0u;
    uint32_t bo = is_bgra ? 0u : 2u;
    memset(dst_y, 0x00, (size_t)dst_sb * slice_h);
    memset(dst_uv, 0x80, (size_t)dst_sb * (slice_h / 2u));
    for (uint32_t y = 0u; y < h; y++) {
        const uint8_t *sr = src + (size_t)y * src_sb;
        uint8_t *dr = dst_y + (size_t)y * dst_sb;
        for (uint32_t x = 0u; x < w; x++) {
            const uint8_t *p = sr + (size_t)x * 4u;
            uint32_t yv = ((47u * p[ro] + 157u * p[1] + 16u * p[bo] + 128u) >> 8) + 16u;
            dr[x] = (uint8_t)(yv > 235u ? 235u : yv);
        }
    }
    for (uint32_t cy = 0u; cy < h / 2u; cy++) {
        const uint8_t *r0 = src + (size_t)(cy * 2u) * src_sb;
        const uint8_t *r1 = r0 + src_sb;
        uint8_t *dr = dst_uv + (size_t)cy * dst_sb;
        for (uint32_t cx = 0u; cx < w / 2u; cx++) {
            const uint8_t *p00 = r0 + (size_t)(cx * 2u) * 4u;
            const uint8_t *p01 = p00 + 4u;
            const uint8_t *p10 = r1 + (size_t)(cx * 2u) * 4u;
            const uint8_t *p11 = p10 + 4u;
            uint32_t r = ((uint32_t)p00[ro] + p01[ro] + p10[ro] + p11[ro] + 2u) >> 2;
            uint32_t g = ((uint32_t)p00[1]  + p01[1]  + p10[1]  + p11[1]  + 2u) >> 2;
            uint32_t b = ((uint32_t)p00[bo] + p01[bo] + p10[bo] + p11[bo] + 2u) >> 2;
            uint32_t u = (32896u + 112u * b - 26u * r - 86u * g) >> 8;
            uint32_t v = (32896u + 112u * r - 102u * g - 10u * b) >> 8;
            dr[cx * 2u]      = (uint8_t)(u < 16u ? 16u : (u > 240u ? 240u : u));
            dr[cx * 2u + 1u] = (uint8_t)(v < 16u ? 16u : (v > 240u ? 240u : v));
        }
    }
}

struct r2_t34_thr_arg {
    struct dijun_vpu_hw_ctx  *hw;
    struct dijun_vpu_sys_ops *sops;
    uint32_t                  fmt;
    uint32_t                  seed;
    uint32_t                  frames;
};

static void *r2_t34_concurrent_enc_worker(void *p)
{
    struct r2_t34_thr_arg *a = (struct r2_t34_thr_arg *)p;
    int att = dijun_vpu_hw_thread_attach(a->hw);
    const uint32_t W = 640u, H = 514u, SB = 640u * 4u + 64u;
    struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_HEVC; cr.is_encoder = 1u;
    cr.width = W; cr.height = H; cr.fps = 60u; cr.bitrate = 8000000u;
    cr.color_format = a->fmt; cr.bit_depth = 8u;
    struct dijun_vpu_create_resp_v2 cresp;
    struct dijun_vpu_hw_session *sess = NULL;
    assert(dijun_vpu_hw_session_create(a->hw, &cr, &sess, &cresp) == 0 && sess != NULL);
    int ifd = -1, ofd = -1;
    assert(dijun_vpu_alloc_dmabuf_with_ops(a->sops, SB * H, &ifd, NULL) == 0);
    assert(dijun_vpu_alloc_dmabuf_with_ops(a->sops, 262144u, &ofd, NULL) == 0);
    uint8_t *inp = (uint8_t *)mmap(NULL, SB * H, PROT_READ | PROT_WRITE, MAP_SHARED, ifd, 0);
    assert(inp != MAP_FAILED);
    uint32_t dst_sb = dijun_vpu_aligned_stride_bytes(W, DIJUN_VPU_FMT_NV12);
    size_t yuv_sz = (size_t)dst_sb * sess->slice_height * 3u / 2u;
    uint8_t *ref = (uint8_t *)malloc(yuv_sz);
    assert(ref != NULL);
    for (uint32_t fi = 0u; fi < a->frames; fi++) {
        for (uint32_t y = 0u; y < H; y++) {
            uint8_t *row = inp + (size_t)y * SB;
            for (uint32_t x = 0u; x < W; x++) {
                row[x * 4u + 0u] = (uint8_t)((x * 5u + y * 3u + a->seed + fi * 11u) & 0xFFu);
                row[x * 4u + 1u] = (uint8_t)((x * 7u + y * 2u + fi * 19u) & 0xFFu);
                row[x * 4u + 2u] = (uint8_t)(((W - x) * 3u + y + a->seed * 13u) & 0xFFu);
                row[x * 4u + 3u] = (uint8_t)((x ^ y ^ fi) & 0xFFu);
            }
        }
        memset(sess->hw_yuv_mem.virtualAddress, 0xDE, yuv_sz);
        struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
        pr.width = W; pr.height = H; pr.in_bytes_used = SB * H; pr.out_capacity = 262144u;
        pr.reserved = 0x80000000u | (a->fmt << 24) | SB;
        pr.target_bitrate = 8000000u; pr.target_fps = 60u;
        struct dijun_vpu_process_resp_v2 presp; memset(&presp, 0, sizeof(presp));
        assert(dijun_vpu_hw_process_frame(sess, &pr, ifd, ofd, &presp) == 0);
        r2_ref_rgb32_to_nv12_bt709(inp, SB, (a->fmt == DIJUN_VPU_FMT_BGRA8888) ? 1 : 0,
                                   W, H, dst_sb, sess->slice_height,
                                   ref, ref + (size_t)dst_sb * sess->slice_height);
        assert(memcmp(sess->hw_yuv_mem.virtualAddress, ref, yuv_sz) == 0);
    }
    free(ref);
    munmap(inp, SB * H);
    close(ifd); close(ofd);
    dijun_vpu_hw_session_destroy(a->hw, sess);
    if (att) dijun_vpu_hw_thread_detach(a->hw);
    return NULL;
}

static void test_mod04_r2_t34_rgb32_mt_csc_exact_and_padding(void)
{
    int base_fds = count_open_fds();
    __atomic_store_n(&g_r2_t34_stats_logs, 0u, __ATOMIC_RELAXED);

    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcenc_strm_encode = m4_spy_vcenc_strm_encode;
    struct dijun_vpu_hw_ctx hw;
    assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r2_t34_log_cb, 1) == 0);
    int att = dijun_vpu_hw_thread_attach(&hw);

    /* 1. Multi-resolution exact byte-for-byte BT.709 + Y=0x00/UV=0x80 padding verification:
     *    - 1440x3200 (px=4.61M -> 6-thread pool, stride 5760->1536, 96B inline row-end pad), RGBA & BGRA
     *    - 512x512   (px=262144 exact MT threshold -> 4-thread pool)
     *    - 513x515   (odd width & odd height + slice_height > height, 0xDE poison check)
     *    - 640x514   (non-16B height -> bottom padding rows + inline trailing columns) */
    const struct { uint32_t w, h, rgb_sb, fmt, frames; } cases[] = {
        { 1440u, 3200u, 1440u * 4u,      DIJUN_VPU_FMT_RGBA8888, 2u },
        { 1440u, 3200u, 1440u * 4u + 64u,DIJUN_VPU_FMT_BGRA8888, 1u },
        {  512u,  512u,  512u * 4u,      DIJUN_VPU_FMT_RGBA8888, 2u },
        {  513u,  515u,  513u * 4u + 12u,DIJUN_VPU_FMT_BGRA8888, 2u },
        {  533u,  513u,  533u * 4u + 20u,DIJUN_VPU_FMT_RGBA8888, 1u },
        {  640u,  514u,  640u * 4u,      DIJUN_VPU_FMT_RGBA8888, 1u },
    };
#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
    const int is_tsan = 1;
#else
    const int is_tsan = 0;
#endif
#elif defined(__SANITIZE_THREAD__)
    const int is_tsan = 1;
#else
    const int is_tsan = 0;
#endif

    for (size_t ci = 0u; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
        uint32_t W = cases[ci].w, H = cases[ci].h, SB = cases[ci].rgb_sb, fmt = cases[ci].fmt;
        uint32_t nframes = (is_tsan && W == 1440u && H == 3200u) ? 1u : cases[ci].frames;
        struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
        cr.codec_type = (ci & 1u) ? DIJUN_VPU_CODEC_AVC : DIJUN_VPU_CODEC_HEVC;
        cr.is_encoder = 1u; cr.width = W; cr.height = H; cr.fps = 60u; cr.bitrate = 24000000u;
        cr.color_format = fmt; cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        uint32_t dst_sb = dijun_vpu_aligned_stride_bytes(W, DIJUN_VPU_FMT_NV12);
        size_t yuv_sz = (size_t)dst_sb * sess->slice_height * 3u / 2u;
        size_t in_sz = (size_t)SB * H;
        g_m4_enc_yuv_snap = (uint8_t *)malloc(yuv_sz);
        g_m4_enc_yuv_snap_cap = yuv_sz;
        uint8_t *ref = (uint8_t *)malloc(yuv_sz);
        assert(g_m4_enc_yuv_snap != NULL && ref != NULL);
        g_m4_spy_sess = sess;

        int ifd = -1, ofd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, (uint32_t)in_sz, &ifd, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 524288u, &ofd, NULL) == 0);
        uint8_t *inp = (uint8_t *)mmap(NULL, in_sz, PROT_READ | PROT_WRITE, MAP_SHARED, ifd, 0);
        assert(inp != MAP_FAILED);

        for (uint32_t fi = 0u; fi < nframes; fi++) {
            for (uint32_t y = 0u; y < H; y++) {
                uint8_t *row = inp + (size_t)y * SB;
                uint32_t ymix = (y * 13u + fi * 29u + (uint32_t)ci * 7u) & 0xFFu;
                for (uint32_t x = 0u; x < W; x++) {
                    row[x * 4u + 0u] = (uint8_t)((x * 3u + ymix) & 0xFFu);
                    row[x * 4u + 1u] = (uint8_t)((x * 5u + (y ^ fi) * 7u) & 0xFFu);
                    row[x * 4u + 2u] = (uint8_t)(((W - x) * 11u + ymix) & 0xFFu);
                    row[x * 4u + 3u] = (uint8_t)((fi == 0u) ? 0x00u : 0xCCu);
                }
            }
            memset(sess->hw_yuv_mem.virtualAddress, 0xDE, yuv_sz);
            struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
            pr.width = W; pr.height = H; pr.in_bytes_used = (uint32_t)in_sz; pr.out_capacity = 524288u;
            pr.reserved = 0x80000000u | (fmt << 24) | SB;
            pr.target_bitrate = 24000000u; pr.target_fps = 60u;
            struct dijun_vpu_process_resp_v2 presp; memset(&presp, 0, sizeof(presp));
            g_m4_enc_yuv_snap_len = 0u;
            assert(dijun_vpu_hw_process_frame(sess, &pr, ifd, ofd, &presp) == 0);
            assert(g_m4_enc_yuv_snap_len == yuv_sz);
            if (!is_tsan || W <= 640u || fi == 0u) {
                r2_ref_rgb32_to_nv12_bt709(inp, SB, (fmt == DIJUN_VPU_FMT_BGRA8888) ? 1 : 0,
                                           W, H, dst_sb, sess->slice_height,
                                           ref, ref + (size_t)dst_sb * sess->slice_height);
                assert(memcmp(g_m4_enc_yuv_snap, ref, yuv_sz) == 0);
            }
            assert(sess->rgb_csc_frames == fi + 1u);
            if (sysconf(_SC_NPROCESSORS_ONLN) >= 2L) {
                assert(sess->rgb_csc_pool != NULL);
                assert(sess->rgb_csc_threads_last >= 2u);
            }
        }
        g_m4_spy_sess = NULL;
        free(ref); free(g_m4_enc_yuv_snap); g_m4_enc_yuv_snap = NULL;
        munmap(inp, in_sz); close(ifd); close(ofd);

        /* Verify enc_rgb_csc_stats diagnostic line emitted on session destroy */
        uint32_t before_logs = __atomic_load_n(&g_r2_t34_stats_logs, __ATOMIC_RELAXED);
        dijun_vpu_hw_session_destroy(&hw, sess);
        assert(__atomic_load_n(&g_r2_t34_stats_logs, __ATOMIC_RELAXED) == before_logs + 1u);
    }

    /* 2. Dynamic 8-bit RGBA (with live rgb_csc_pool) -> 10-bit P010 switch destroys pool cleanly */
    {
        const uint32_t W = 512u, H = 512u;
        struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_HEVC; cr.is_encoder = 1u;
        cr.width = W; cr.height = H; cr.fps = 60u; cr.bitrate = 8000000u;
        cr.color_format = DIJUN_VPU_FMT_RGBA8888; cr.bit_depth = 8u;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        int fd_rgb = -1, fd_p010 = -1, ofd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, W * 4u * H, &fd_rgb, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, W * 2u * H * 3u / 2u, &fd_p010, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 262144u, &ofd, NULL) == 0);
        struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
        pr.width = W; pr.height = H; pr.in_bytes_used = W * 4u * H; pr.out_capacity = 262144u;
        pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_RGBA8888 << 24) | (W * 4u);
        struct dijun_vpu_process_resp_v2 presp; memset(&presp, 0, sizeof(presp));
        assert(dijun_vpu_hw_process_frame(sess, &pr, fd_rgb, ofd, &presp) == 0);
        uint32_t before_logs = __atomic_load_n(&g_r2_t34_stats_logs, __ATOMIC_RELAXED);
        /* Switch dynamically to 10-bit P010 -> triggers enc_release_session + pool teardown */
        memset(&pr, 0, sizeof(pr));
        pr.width = W; pr.height = H; pr.in_bytes_used = W * 2u * H * 3u / 2u; pr.out_capacity = 262144u;
        pr.reserved = 0x80000000u | (DIJUN_VPU_FMT_P010 << 24) | (W * 2u);
        assert(dijun_vpu_hw_process_frame(sess, &pr, fd_p010, ofd, &presp) == 0);
        assert(sess->bit_depth == 10u && sess->rgb_csc_pool == NULL && sess->rgb_csc_frames == 0u);
        assert(__atomic_load_n(&g_r2_t34_stats_logs, __ATOMIC_RELAXED) == before_logs + 1u);
        close(fd_rgb); close(fd_p010); close(ofd);
        dijun_vpu_hw_session_destroy(&hw, sess);
    }

    /* 3. Two concurrent RGB32 encoder sessions on independent threads (TSan stress) */
    {
        hops.vcenc_strm_encode = mock_vcenc_strm_encode;
        hw.hw_ops.vcenc_strm_encode = mock_vcenc_strm_encode;
        struct r2_t34_thr_arg a0 = { &hw, &sops, DIJUN_VPU_FMT_RGBA8888, 17u, is_tsan ? 2u : 4u };
        struct r2_t34_thr_arg a1 = { &hw, &sops, DIJUN_VPU_FMT_BGRA8888, 73u, is_tsan ? 2u : 4u };
        pthread_t t0, t1;
        assert(pthread_create(&t0, NULL, r2_t34_concurrent_enc_worker, &a0) == 0);
        assert(pthread_create(&t1, NULL, r2_t34_concurrent_enc_worker, &a1) == 0);
        pthread_join(t0, NULL);
        pthread_join(t1, NULL);
    }

    if (att) dijun_vpu_hw_thread_detach(&hw);
    dijun_vpu_hw_ctx_destroy(&hw);
    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD04-R2-T34] RGB32 MT CSC max_diff==0 (1440x3200 RGBA/BGRA, 512x512, 513x515 odd, 640x514) + Y=0x00/UV=0x80 inline pad + 8->10bit teardown + 2-session TSan + stats log (fd_delta=0)\n");
}

/* ---- MOD04-R3-T35: Disasm-faithful libvpudec.so 34-slot FIFO + SwReplacePpOutBuf+0x110 (0x5f368)
 * 0xFFFFFFFFFFFFFFFF duplicate-IOVA poisoning + VCDecGetBufferInfo release_buffer=0/1 + Fail-Closed ---- */
struct r3_t35_iq_slot {
    uint64_t bus_addr;
    void    *virt_addr;
    uint64_t size;
    int      in_use;
};

struct r3_t35_dec_inst {
    pthread_mutex_t mu;
    uint32_t seq_w;
    uint32_t seq_h;
    uint32_t vis_w;
    uint32_t vis_h;
    uint32_t chroma_h;
    uint32_t req_bufs;
    uint32_t cur_ystride;
    uint32_t cur_cstride;
    uint64_t cur_need_sz;
    uint64_t override_need_sz_wide; /* if non-zero & cur_ystride >= 1536, report this need_sz */
    int      hdrs_emitted;
    int      release_buffer;
    int      force_bad_luma_ba;
    int      fail_set_info_gt1472;
    int      mid_wait_buf_once;
    uint64_t mid_wait_need_sz;
    uint32_t inst_magic;
    uint32_t pop_cursor;
    uint32_t q_cnt;
    uint32_t fifo_head;
    struct r3_t35_iq_slot slots[34];
    int      pic_ready;
    uint64_t ready_luma_ba;
    uint64_t ready_chroma_ba;
    void    *ready_luma_va;
    uint32_t ready_pic_id;
    uint32_t add_calls;
    uint32_t add_neg9;
    uint32_t get_buf_info_calls;
    uint32_t set_info_calls;
    uint32_t decode_calls;
    uint32_t poison_events;
    uint32_t bus_err_events;
    uint32_t dma_oob_events;
    uint32_t unmapped_dma_events;
};

static pthread_mutex_t g_r3_t35_mu = PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_r3_t35_cfg_seq_w = 1440u;
static uint32_t g_r3_t35_cfg_seq_h = 816u;
static uint32_t g_r3_t35_cfg_vis_w = 1440u;
static uint32_t g_r3_t35_cfg_vis_h = 810u;
static uint32_t g_r3_t35_cfg_chroma_h = 810u;
static uint32_t g_r3_t35_cfg_req_bufs = 9u;
static uint64_t g_r3_t35_cfg_override_wide_sz = 0ULL;
static int      g_r3_t35_vcmd_poisoned = 0;
static int      (*g_r3_t35_orig_ioctl)(int, unsigned long, void *) = NULL;
static uint32_t g_r3_t35_release_cnt = 0u;
static int      g_r3_t35_first_rel_seq = -1;
static int      g_r3_t35_first_unmap_seq = -1;
static int      g_r3_t35_ev_seq = 0;
static uint64_t g_r3_t35_dup_iova_override = 0ULL;
static uint32_t g_r3_t35_total_add_calls = 0u;
static uint32_t g_r3_t35_total_add_neg9 = 0u;
static uint32_t g_r3_t35_total_poison = 0u;
static uint32_t g_r3_t35_total_bus_err = 0u;
static uint32_t g_r3_t35_total_dma_oob = 0u;
static uint32_t g_r3_t35_total_unmap_in_hw = 0u;
static uint32_t g_r3_t35_total_gbi_calls = 0u;
static uint32_t g_r3_t35_inst_seq = 1u;
static uint32_t g_r3_t35_stale_consumed_hits = 0u;
static int      g_r3_t35_rel_had_release_buf = -1;
static uint64_t g_r3_t35_mapped_iovas[256];
static uint32_t g_r3_t35_mapped_refs[256];
struct r3_t35_iova_alias {
    int      in_use;
    int      memmap_fd;
    int32_t  dmabuf_fd;
    uint64_t fake_iova;
    uint64_t real_iova;
};
static struct r3_t35_iova_alias g_r3_t35_aliases[64];
static struct r3_t35_dec_inst *g_r3_t35_live_insts[16];
static char     g_r3_t35_log[16384];
static size_t   g_r3_t35_log_len = 0u;

static void r3_t35_reset_globals(uint32_t sw, uint32_t sh, uint32_t vw, uint32_t vh,
                                 uint32_t ch, uint32_t req_bufs, uint64_t over_wide)
{
    pthread_mutex_lock(&g_r3_t35_mu);
    g_r3_t35_cfg_seq_w = sw;
    g_r3_t35_cfg_seq_h = sh;
    g_r3_t35_cfg_vis_w = vw;
    g_r3_t35_cfg_vis_h = vh;
    g_r3_t35_cfg_chroma_h = ch;
    g_r3_t35_cfg_req_bufs = req_bufs;
    g_r3_t35_cfg_override_wide_sz = over_wide;
    g_r3_t35_vcmd_poisoned = 0;
    g_r3_t35_release_cnt = 0u;
    g_r3_t35_first_rel_seq = -1;
    g_r3_t35_first_unmap_seq = -1;
    g_r3_t35_ev_seq = 0;
    g_r3_t35_dup_iova_override = 0ULL;
    g_r3_t35_total_add_calls = 0u;
    g_r3_t35_total_add_neg9 = 0u;
    g_r3_t35_total_poison = 0u;
    g_r3_t35_total_bus_err = 0u;
    g_r3_t35_total_dma_oob = 0u;
    g_r3_t35_total_unmap_in_hw = 0u;
    g_r3_t35_total_gbi_calls = 0u;
    g_r3_t35_stale_consumed_hits = 0u;
    g_r3_t35_rel_had_release_buf = -1;
    memset(g_r3_t35_mapped_iovas, 0, sizeof(g_r3_t35_mapped_iovas));
    memset(g_r3_t35_mapped_refs, 0, sizeof(g_r3_t35_mapped_refs));
    memset(g_r3_t35_aliases, 0, sizeof(g_r3_t35_aliases));
    memset(g_r3_t35_live_insts, 0, sizeof(g_r3_t35_live_insts));
    g_r3_t35_log[0] = '\0';
    g_r3_t35_log_len = 0u;
    pthread_mutex_unlock(&g_r3_t35_mu);
}

static void r3_t35_log_fn(const char *msg)
{
    if (!msg) return;
    pthread_mutex_lock(&g_r3_t35_mu);
    size_t n = strlen(msg);
    if (g_r3_t35_log_len + n + 2u < sizeof(g_r3_t35_log)) {
        memcpy(g_r3_t35_log + g_r3_t35_log_len, msg, n);
        g_r3_t35_log_len += n;
        g_r3_t35_log[g_r3_t35_log_len++] = '\n';
        g_r3_t35_log[g_r3_t35_log_len] = '\0';
    }
    pthread_mutex_unlock(&g_r3_t35_mu);
}

static int r3_t35_iova_is_mapped_locked(uint64_t ba)
{
    for (size_t i = 0u; i < 256u; i++) {
        if (g_r3_t35_mapped_refs[i] > 0u && g_r3_t35_mapped_iovas[i] == ba) return 1;
    }
    return 0;
}

static int r3_t35_ioctl(int fd, unsigned long req, void *arg)
{
    struct dijun_vpu_dma_buf unmap_copy;
    void *call_arg = arg;
    int alias_idx = -1;
    uint64_t orig_unmap_ba = 0u;
    if (req == DIJUN_VPU_MEMUNMAP_IOVA && arg) {
        memcpy(&unmap_copy, arg, sizeof(unmap_copy));
        orig_unmap_ba = unmap_copy.iova;
        pthread_mutex_lock(&g_r3_t35_mu);
        for (int i = 0; i < 64; i++) {
            if (g_r3_t35_aliases[i].in_use &&
                g_r3_t35_aliases[i].memmap_fd == fd &&
                g_r3_t35_aliases[i].dmabuf_fd == unmap_copy.fd &&
                g_r3_t35_aliases[i].fake_iova == unmap_copy.iova) {
                unmap_copy.iova = g_r3_t35_aliases[i].real_iova;
                call_arg = &unmap_copy;
                alias_idx = i;
                break;
            }
        }
        pthread_mutex_unlock(&g_r3_t35_mu);
    }
    int rc = g_r3_t35_orig_ioctl(fd, req, call_arg);
    if (rc == 0 && arg) {
        if (req == DIJUN_VPU_MEMMAP_IOVA) {
            struct dijun_vpu_dma_buf *db = (struct dijun_vpu_dma_buf *)arg;
            uint64_t real_ba = db->iova;
            uint64_t ba = real_ba;
            pthread_mutex_lock(&g_r3_t35_mu);
            if (g_r3_t35_dup_iova_override != 0ULL) {
                ba = g_r3_t35_dup_iova_override;
                db->iova = ba;
                for (int i = 0; i < 64; i++) {
                    if (!g_r3_t35_aliases[i].in_use) {
                        g_r3_t35_aliases[i].in_use = 1;
                        g_r3_t35_aliases[i].memmap_fd = fd;
                        g_r3_t35_aliases[i].dmabuf_fd = db->fd;
                        g_r3_t35_aliases[i].fake_iova = ba;
                        g_r3_t35_aliases[i].real_iova = real_ba;
                        break;
                    }
                }
            }
            int placed = 0;
            for (size_t i = 0u; i < 256u; i++) {
                if (g_r3_t35_mapped_refs[i] > 0u && g_r3_t35_mapped_iovas[i] == ba) {
                    g_r3_t35_mapped_refs[i]++;
                    placed = 1;
                    break;
                }
            }
            if (!placed) {
                for (size_t i = 0u; i < 256u; i++) {
                    if (g_r3_t35_mapped_refs[i] == 0u) {
                        g_r3_t35_mapped_iovas[i] = ba;
                        g_r3_t35_mapped_refs[i] = 1u;
                        break;
                    }
                }
            }
            pthread_mutex_unlock(&g_r3_t35_mu);
        } else if (req == DIJUN_VPU_MEMUNMAP_IOVA) {
            uint64_t ba = orig_unmap_ba;
            pthread_mutex_lock(&g_r3_t35_mu);
            if (alias_idx >= 0) {
                g_r3_t35_aliases[alias_idx].in_use = 0;
            }
            int seq = ++g_r3_t35_ev_seq;
            if (g_r3_t35_first_unmap_seq < 0) g_r3_t35_first_unmap_seq = seq;
            uint32_t rem_refs = 0u;
            for (size_t i = 0u; i < 256u; i++) {
                if (g_r3_t35_mapped_refs[i] > 0u && g_r3_t35_mapped_iovas[i] == ba) {
                    g_r3_t35_mapped_refs[i]--;
                    rem_refs = g_r3_t35_mapped_refs[i];
                    break;
                }
            }
            if (rem_refs == 0u && ba != 0u) {
                for (size_t k = 0u; k < 16u; k++) {
                    struct r3_t35_dec_inst *di = g_r3_t35_live_insts[k];
                    if (!di) continue;
                    pthread_mutex_lock(&di->mu);
                    for (uint32_t s = 0u; s < di->q_cnt; s++) {
                        if (di->slots[s].bus_addr == ba) {
                            g_r3_t35_total_unmap_in_hw++;
                        }
                    }
                    pthread_mutex_unlock(&di->mu);
                }
            }
            pthread_mutex_unlock(&g_r3_t35_mu);
        }
    }
    return rc;
}

static int32_t r3_t35_vcdec_init(void **inst, const void *cfg)
{
    (void)cfg;
    if (!inst) return -1;
    struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)calloc(1u, sizeof(*di));
    if (!di) return -4;
    pthread_mutex_init(&di->mu, NULL);
    pthread_mutex_lock(&g_r3_t35_mu);
    di->seq_w = g_r3_t35_cfg_seq_w;
    di->seq_h = g_r3_t35_cfg_seq_h;
    di->vis_w = g_r3_t35_cfg_vis_w;
    di->vis_h = g_r3_t35_cfg_vis_h;
    di->chroma_h = g_r3_t35_cfg_chroma_h;
    di->req_bufs = g_r3_t35_cfg_req_bufs;
    di->override_need_sz_wide = g_r3_t35_cfg_override_wide_sz;
    di->inst_magic = g_r3_t35_inst_seq++;
    for (size_t k = 0u; k < 16u; k++) {
        if (!g_r3_t35_live_insts[k]) { g_r3_t35_live_insts[k] = di; break; }
    }
    pthread_mutex_unlock(&g_r3_t35_mu);
    *inst = di;
    return 0;
}

static void r3_t35_vcdec_release(void *inst)
{
    struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)inst;
    if (!di) return;
    pthread_mutex_lock(&g_r3_t35_mu);
    g_r3_t35_rel_had_release_buf = di->release_buffer;
    int seq = ++g_r3_t35_ev_seq;
    if (g_r3_t35_first_rel_seq < 0) g_r3_t35_first_rel_seq = seq;
    g_r3_t35_release_cnt++;
    for (size_t k = 0u; k < 16u; k++) {
        if (g_r3_t35_live_insts[k] == di) { g_r3_t35_live_insts[k] = NULL; break; }
    }
    pthread_mutex_unlock(&g_r3_t35_mu);
    pthread_mutex_destroy(&di->mu);
    free(di);
}

static int32_t r3_t35_vcdec_get_info(void *inst, void *info)
{
    struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)inst;
    if (!di || !info) return -1;
    uint8_t *p = (uint8_t *)info;
    memset(p, 0, 0x500u);
    uint32_t z = 0u;
    pthread_mutex_lock(&di->mu);
    memcpy(p + 0x18u, &di->seq_w, 4u);
    memcpy(p + 0x1cu, &di->seq_h, 4u);
    memcpy(p + 0x54u, &z, 4u);
    memcpy(p + 0x58u, &di->vis_w, 4u);
    memcpy(p + 0x5cu, &z, 4u);
    memcpy(p + 0x60u, &di->vis_h, 4u);
    pthread_mutex_unlock(&di->mu);
    return 0;
}

static int32_t r3_t35_vcdec_set_info(void *inst, const void *cfg)
{
    struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)inst;
    if (!di || !cfg) return -1;
    const uint8_t *sc = (const uint8_t *)cfg;
    uint32_t ys = 0u, cs = 0u;
    memcpy(&ys, sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
    memcpy(&cs, sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, 4u);
    pthread_mutex_lock(&di->mu);
    if (di->fail_set_info_gt1472 && ys > 1472u) {
        pthread_mutex_unlock(&di->mu);
        return -1;
    }
    uint32_t min_y = (di->seq_w + 63u) & ~63u;
    di->cur_ystride = (ys >= min_y) ? ys : min_y;
    di->cur_cstride = (cs >= min_y) ? cs : di->cur_ystride;
    di->cur_need_sz = (uint64_t)di->cur_ystride * (uint64_t)di->chroma_h * 3ULL / 2ULL;
    if (di->override_need_sz_wide > 0ULL && di->cur_ystride >= 1536u) {
        di->cur_need_sz = di->override_need_sz_wide;
    }
    di->set_info_calls++;
    /* FAITHFUL: VCDecSetInfo NEVER resets FIFO and NEVER sets release_buffer = 1! */
    pthread_mutex_unlock(&di->mu);
    return 0;
}

static int32_t r3_t35_vcdec_get_buf_info(void *inst, void *buf_info)
{
    struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)inst;
    if (!di || !buf_info) return -1;
    uint8_t *bi = (uint8_t *)buf_info;
    memset(bi, 0, DIJUN_VCDEC_BUF_INFO_BYTES);
    pthread_mutex_lock(&g_r3_t35_mu);
    pthread_mutex_lock(&di->mu);
    di->get_buf_info_calls++;
    g_r3_t35_total_gbi_calls++;
    if (di->release_buffer && di->pop_cursor < di->q_cnt) {
        /* FAITHFUL: single-pop buf_to_free[0].bus_address @ +0x18 with next_buf_size = 0 */
        uint64_t ba = di->slots[di->pop_cursor].bus_addr;
        di->slots[di->pop_cursor].bus_addr = 0u;
        di->pop_cursor++;
        memcpy(bi + 0x18u, &ba, 8u);
        if (di->pop_cursor >= di->q_cnt) {
            di->release_buffer = 0;
            di->q_cnt = 0u;
            di->pop_cursor = 0u;
            di->fifo_head = 0u;
        }
        pthread_mutex_unlock(&di->mu);
        pthread_mutex_unlock(&g_r3_t35_mu);
        return DIJUN_VCDEC_WAITING_FOR_BUFFER;
    }
    /* FAITHFUL: release_buffer == 0 returns next_buf_size & buf_num WITHOUT resetting FIFO! */
    memcpy(bi + 0x00u, &di->cur_need_sz, 8u);
    memcpy(bi + 0x08u, &di->req_bufs, 4u);
    pthread_mutex_unlock(&di->mu);
    pthread_mutex_unlock(&g_r3_t35_mu);
    return DIJUN_VCDEC_WAITING_FOR_BUFFER;
}

static int32_t r3_t35_vcdec_add_buffer(void *inst, struct dijun_dwl_linear_mem *buf)
{
    struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)inst;
    if (!di || !buf) return -1;
    pthread_mutex_lock(&g_r3_t35_mu);
    pthread_mutex_lock(&di->mu);
    di->add_calls++;
    g_r3_t35_total_add_calls++;
    /* FAITHFUL: Av1/Vp9/Hevc/H264DecAddBuffer cmp w, #0x21 -> -9 on 35th slot! */
    if (di->q_cnt > 0x21u) {
        di->add_neg9++;
        g_r3_t35_total_add_neg9++;
        pthread_mutex_unlock(&di->mu);
        pthread_mutex_unlock(&g_r3_t35_mu);
        return -9;
    }
    /* FAITHFUL: SwCheckBufferValid @ 0x5ed70 does NOT check buf->size >= cur_need_sz! */
    if (buf->bus_address == 0u) {
        pthread_mutex_unlock(&di->mu);
        pthread_mutex_unlock(&g_r3_t35_mu);
        return -1;
    }
    /* FAITHFUL: SwReplacePpOutBuf+0x110 @ 0x5f320..0x5f368 overwrites duplicate older slot
     * virtual_address & bus_address with 0xFFFFFFFFFFFFFFFF while keeping it at FIFO head! */
    for (uint32_t j = 0u; j < di->q_cnt; j++) {
        if (di->slots[j].bus_addr == buf->bus_address) {
            di->slots[j].bus_addr = UINT64_MAX;
            di->poison_events++;
            g_r3_t35_total_poison++;
        }
    }
    di->slots[di->q_cnt].bus_addr = buf->bus_address;
    di->slots[di->q_cnt].virt_addr = buf->virtual_address;
    di->slots[di->q_cnt].size = buf->size;
    di->slots[di->q_cnt].in_use = 0;
    di->q_cnt++;
    pthread_mutex_unlock(&di->mu);
    pthread_mutex_unlock(&g_r3_t35_mu);
    return 0;
}

static int32_t r3_t35_vcdec_decode(void *inst, void *dec_out, const void *dec_in)
{
    struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)inst;
    if (!di || !dec_out || !dec_in) return -1;
    memset(dec_out, 0, 256u);
    uint32_t pic_id = 0u;
    memcpy(&pic_id, (const uint8_t *)dec_in + 0x00u, 4u);
    pthread_mutex_lock(&g_r3_t35_mu);
    if (g_r3_t35_vcmd_poisoned) {
        pthread_mutex_unlock(&g_r3_t35_mu);
        return DIJUN_VCDEC_HW_BUS_ERROR;
    }
    pthread_mutex_lock(&di->mu);
    di->decode_calls++;
    if (!di->hdrs_emitted) {
        di->hdrs_emitted = 1;
        pthread_mutex_unlock(&di->mu);
        pthread_mutex_unlock(&g_r3_t35_mu);
        return DIJUN_VCDEC_HDRS_RDY;
    }
    if (di->mid_wait_buf_once) {
        di->mid_wait_buf_once = 0;
        di->release_buffer = 1;
        if (di->mid_wait_need_sz > 0ULL) {
            di->cur_need_sz = di->mid_wait_need_sz;
        }
        pthread_mutex_unlock(&di->mu);
        pthread_mutex_unlock(&g_r3_t35_mu);
        return DIJUN_VCDEC_WAITING_FOR_BUFFER;
    }
    if (di->q_cnt == 0u) {
        pthread_mutex_unlock(&di->mu);
        pthread_mutex_unlock(&g_r3_t35_mu);
        return DIJUN_VCDEC_WAITING_FOR_BUFFER;
    }
    uint32_t idx = di->fifo_head % di->q_cnt;
    di->fifo_head = (di->fifo_head + 1u) % di->q_cnt;
    uint64_t ba = di->slots[idx].bus_addr;
    void    *va = di->slots[idx].virt_addr;
    uint64_t ssz = di->slots[idx].size;
    if (ba == UINT64_MAX) {
        di->bus_err_events++;
        g_r3_t35_total_bus_err++;
        g_r3_t35_vcmd_poisoned = 1;
        pthread_mutex_unlock(&di->mu);
        pthread_mutex_unlock(&g_r3_t35_mu);
        return DIJUN_VCDEC_HW_BUS_ERROR;
    }
    if (ssz < di->cur_need_sz) {
        di->dma_oob_events++;
        g_r3_t35_total_dma_oob++;
        g_r3_t35_vcmd_poisoned = 1;
        pthread_mutex_unlock(&di->mu);
        pthread_mutex_unlock(&g_r3_t35_mu);
        return DIJUN_VCDEC_HW_BUS_ERROR;
    }
    int mapped = (va != NULL) ? 1 : r3_t35_iova_is_mapped_locked(ba);
    if (!mapped) {
        di->unmapped_dma_events++;
        g_r3_t35_vcmd_poisoned = 1;
        pthread_mutex_unlock(&di->mu);
        pthread_mutex_unlock(&g_r3_t35_mu);
        return DIJUN_VCDEC_HW_BUS_ERROR;
    }
    di->slots[idx].in_use = 1;
    di->pic_ready = 1;
    di->ready_luma_ba = di->force_bad_luma_ba ? 0xdeadbeef0000ULL : ba;
    di->ready_chroma_ba = ba + (uint64_t)di->cur_ystride * (uint64_t)di->chroma_h;
    di->ready_luma_va = va;
    di->ready_pic_id = pic_id;
    pthread_mutex_unlock(&di->mu);
    pthread_mutex_unlock(&g_r3_t35_mu);
    return DIJUN_VCDEC_PIC_DECODED;
}

static int32_t r3_t35_vcdec_next_picture(void *inst, void *pic, uint32_t flush)
{
    (void)flush;
    struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)inst;
    if (!di || !pic) return -1;
    pthread_mutex_lock(&di->mu);
    if (!di->pic_ready) {
        pthread_mutex_unlock(&di->mu);
        return DIJUN_VCDEC_OK;
    }
    di->pic_ready = 0;
    uint8_t *p = (uint8_t *)pic;
    memset(p, 0, DIJUN_VCDEC_PIC_PPU_SIZE);
    uint32_t one = 1u;
    memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_W, &di->seq_w, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_H, &di->seq_h, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_WIDTH, &di->seq_w, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_HEIGHT, &di->seq_h, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE, &di->cur_ystride, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE_CH, &di->cur_cstride, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_LUMA_BA, &di->ready_luma_ba, 8u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_BA, &di->ready_chroma_ba, 8u);
    if (di->ready_luma_va) {
        const void *lva = di->ready_luma_va;
        const void *cva = (const uint8_t *)di->ready_luma_va + (size_t)di->cur_ystride * (size_t)di->chroma_h;
        memcpy(p + DIJUN_VCDEC_PIC_OFF_LUMA_VA, &lva, sizeof(lva));
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_VA, &cva, sizeof(cva));
    }
    memcpy(p + DIJUN_VCDEC_PIC_OFF_PIC_ID, &di->ready_pic_id, 4u);
    memcpy(p + DIJUN_VCDEC_PIC_OFF_IS_IDR, &one, 4u);
    memcpy(p + 0x400u, &di->inst_magic, 4u);
    pthread_mutex_unlock(&di->mu);
    return DIJUN_VCDEC_PIC_RDY;
}

static int32_t r3_t35_vcdec_pic_consumed(void *inst, void *pic)
{
    struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)inst;
    if (di && pic) {
        uint32_t pm = 0u;
        memcpy(&pm, (const uint8_t *)pic + 0x400u, 4u);
        if (pm != 0u && pm != di->inst_magic) {
            pthread_mutex_lock(&g_r3_t35_mu);
            g_r3_t35_stale_consumed_hits++;
            pthread_mutex_unlock(&g_r3_t35_mu);
        }
    }
    return 0;
}

static int32_t r3_t35_vcdec_abort(void *inst) { (void)inst; return 0; }
static int32_t r3_t35_vcdec_abort_after(void *inst) { (void)inst; return 0; }
static int32_t r3_t35_vcdec_eos(void *inst) { (void)inst; return 0; }

static void r3_t35_fill_ops(struct dijun_vpu_sys_ops *sops, struct dijun_vpu_hw_ops *hops)
{
    fill_mock_ops(sops, hops);
    g_r3_t35_orig_ioctl = sops->ioctl_fn;
    sops->ioctl_fn = r3_t35_ioctl;
    hops->vcdec_init = r3_t35_vcdec_init;
    hops->vcdec_release = r3_t35_vcdec_release;
    hops->vcdec_get_info = r3_t35_vcdec_get_info;
    hops->vcdec_set_info = r3_t35_vcdec_set_info;
    hops->vcdec_get_buf_info = r3_t35_vcdec_get_buf_info;
    hops->vcdec_add_buffer = r3_t35_vcdec_add_buffer;
    hops->vcdec_decode = r3_t35_vcdec_decode;
    hops->vcdec_next_picture = r3_t35_vcdec_next_picture;
    hops->vcdec_pic_consumed = r3_t35_vcdec_pic_consumed;
    hops->vcdec_abort = r3_t35_vcdec_abort;
    hops->vcdec_abort_after = r3_t35_vcdec_abort_after;
    hops->vcdec_end_of_stream = r3_t35_vcdec_eos;
}

struct r3_t35_thr_arg {
    struct dijun_vpu_hw_ctx *hw;
    struct dijun_vpu_sys_ops *sops;
    uint32_t codec;
    uint32_t req_bufs;
    uint32_t exp_headroom;
};

static void *r3_t35_concurrent_worker(void *p)
{
    struct r3_t35_thr_arg *a = (struct r3_t35_thr_arg *)p;
    int att = dijun_vpu_hw_thread_attach(a->hw);
    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = a->codec;
    cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
    cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
    cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
    struct dijun_vpu_create_resp_v2 cresp;
    struct dijun_vpu_hw_session *sess = NULL;
    assert(dijun_vpu_hw_session_create(a->hw, &cr, &sess, &cresp) == 0 && sess != NULL);
    struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)sess->hw_dec_inst;
    pthread_mutex_lock(&di->mu);
    di->req_bufs = a->req_bufs;
    pthread_mutex_unlock(&di->mu);

    const uint32_t slot_sz = 1916928u;
    int g0_fds[12];
    for (int i = 0; i < 12; i++) {
        g0_fds[i] = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(a->sops, slot_sz, &g0_fds[i], NULL) == 0);
        struct dijun_vpu_reg_buf_req rr;
        memset(&rr, 0, sizeof(rr));
        rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = slot_sz;
        rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
        rr.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g0_fds[i]) == 0);
    }
    uint8_t au[64];
    memset(au, 0x55, sizeof(au));
    int in_fd = -1;
    assert(dijun_vpu_alloc_dmabuf_with_ops(a->sops, 4096u, &in_fd, NULL) == 0);
    assert(pwrite(in_fd, au, sizeof(au), 0) == (ssize_t)sizeof(au));
    struct dijun_vpu_process_req_v2 pr;
    memset(&pr, 0, sizeof(pr));
    pr.width = 1440u; pr.height = 810u; pr.in_bytes_used = (uint32_t)sizeof(au);
    pr.timestamp_us = 1000; pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
    struct dijun_vpu_process_resp_v2 presp;
    assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
    assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
    assert(dijun_vpu_hw_unreg_out_pool(sess, 0u) == 12);

    int g1_fds[18];
    for (uint32_t i = 0u; i < a->exp_headroom; i++) {
        g1_fds[i] = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(a->sops, slot_sz, &g1_fds[i], NULL) == 0);
        struct dijun_vpu_reg_buf_req rr;
        memset(&rr, 0, sizeof(rr));
        rr.pool_gen = 1u; rr.buf_id = i + 1u; rr.size = slot_sz;
        rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
        rr.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g1_fds[i]) == 0);
    }
    struct dijun_vpu_process_req_v2 dr;
    memset(&dr, 0, sizeof(dr));
    dr.width = 1440u; dr.height = 810u; dr.timestamp_us = 1000;
    dr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
    struct dijun_vpu_process_resp_v2 dresp;
    assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &dresp) == 0);
    assert(dresp.out_bytes_written > 0u);
    assert(dresp.out_stride_bytes == 1536u && dresp.out_slice_height == 810u);
    pthread_mutex_lock(&di->mu);
    assert(di->add_calls == a->exp_headroom);
    assert(di->add_neg9 == 0u && di->poison_events == 0u && di->bus_err_events == 0u);
    pthread_mutex_unlock(&di->mu);
    assert(dijun_vpu_hw_return_out_buf(sess, dresp.out_pool_gen, dresp.out_buf_id) == 0);

    close(in_fd);
    for (int i = 0; i < 12; i++) close(g0_fds[i]);
    for (uint32_t i = 0u; i < a->exp_headroom; i++) close(g1_fds[i]);
    dijun_vpu_hw_session_destroy(a->hw, sess);
    if (att) dijun_vpu_hw_thread_detach(a->hw);
    return NULL;
}

static void test_mod04_r3_t35_rp8ef_iq_poison_and_fail_closed(void)
{
    int base_fds = count_open_fds();
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    r3_t35_fill_ops(&sops, &hops);

    /* 35A..35E: rp8e (VP9 1440x810 & 1080x1920, 12->17), rp8f (AV1 1440x810 & 1080x1920, 12->18),
     *           HEVC & AVC 1440x810 (12->18): EXACT single feed, 0 aret=-9, 0 0x5f368 poison,
     *           0 HW_BUS_ERROR, exact out_slice_height (810 for VP9/AV1 vs 816 for HEVC/AVC)! */
    const struct {
        const char *tag;
        uint32_t codec;
        uint32_t vw, vh, sw, sh, chroma_h;
        uint32_t stride_mali;
        uint32_t slot_sz;
        uint32_t req_bufs;
        uint32_t exp_headroom;
        uint32_t exp_out_sh;
        int      follow_h264;
    } k_cases[] = {
        { "rp8e_vp9_1440x810",   DIJUN_VPU_CODEC_VP9,  1440u,  810u, 1440u,  816u,  810u, 1536u, 1916928u,  9u, 17u,  810u, 0 },
        { "rp8e_vp9_1080x1920",  DIJUN_VPU_CODEC_VP9,  1080u, 1920u, 1080u, 1920u, 1920u, 1152u, 3317760u,  9u, 17u, 1920u, 0 },
        { "rp8f_av1_1440x810",   DIJUN_VPU_CODEC_AV1,  1440u,  810u, 1440u,  816u,  810u, 1536u, 1916928u, 10u, 18u,  810u, 1 },
        { "rp8f_av1_1080x1920",  DIJUN_VPU_CODEC_AV1,  1080u, 1920u, 1080u, 1920u, 1920u, 1152u, 3317760u, 10u, 18u, 1920u, 0 },
        { "hevc_1440x810_exp18", DIJUN_VPU_CODEC_HEVC, 1440u,  810u, 1440u,  816u,  816u, 1536u, 1916928u, 10u, 18u,  816u, 0 },
        { "avc_1440x810_exp18",  DIJUN_VPU_CODEC_AVC,  1440u,  810u, 1440u,  816u,  816u, 1536u, 1916928u, 10u, 18u,  816u, 0 },
    };

    for (size_t ci = 0u; ci < sizeof(k_cases) / sizeof(k_cases[0]); ci++) {
        r3_t35_reset_globals(k_cases[ci].sw, k_cases[ci].sh, k_cases[ci].vw, k_cases[ci].vh,
                             k_cases[ci].chroma_h, k_cases[ci].req_bufs, 0ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = k_cases[ci].codec;
        cr.width = k_cases[ci].vw; cr.height = k_cases[ci].vh; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        int g0_fds[12];
        for (int i = 0; i < 12; i++) {
            g0_fds[i] = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, k_cases[ci].slot_sz, &g0_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = k_cases[ci].slot_sz;
            rr.stride_bytes = k_cases[ci].stride_mali; rr.chroma_stride = k_cases[ci].stride_mali;
            rr.slice_height = k_cases[ci].sh; rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g0_fds[i]) == 0);
        }

        uint8_t au[64];
        memset(au, 0x33, sizeof(au));
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, sizeof(au), 0) == (ssize_t)sizeof(au));

        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = k_cases[ci].vw; pr.height = k_cases[ci].vh;
        pr.in_bytes_used = (uint32_t)sizeof(au); pr.timestamp_us = 10000;
        pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(g_r3_t35_total_add_calls == 0u);

        uint32_t rel_before = g_r3_t35_release_cnt;
        assert(dijun_vpu_hw_unreg_out_pool(sess, 0u) == 12);
        assert(g_r3_t35_release_cnt == rel_before); /* pre-feed fast path kept (exclude ctx_init smoke)! */
        assert(sess->ext_defer_feed == 1u);

        int g1_fds[20];
        for (uint32_t i = 0u; i < k_cases[ci].exp_headroom; i++) {
            g1_fds[i] = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, k_cases[ci].slot_sz, &g1_fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = i + 5u; rr.size = k_cases[ci].slot_sz;
            rr.stride_bytes = k_cases[ci].stride_mali; rr.chroma_stride = k_cases[ci].stride_mali;
            rr.slice_height = k_cases[ci].sh; rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g1_fds[i]) == 0);
        }
        /* Must still be 0 add calls while pending_res_reconfig / ext_defer_feed is active! */
        assert(g_r3_t35_total_add_calls == 0u);

        struct dijun_vpu_process_req_v2 dr;
        memset(&dr, 0, sizeof(dr));
        dr.width = k_cases[ci].vw; dr.height = k_cases[ci].vh;
        dr.timestamp_us = 10000; dr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_process_resp_v2 dresp;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &dresp) == 0);
        assert(dresp.out_bytes_written > 0u);
        assert(dresp.out_width == k_cases[ci].vw && dresp.out_height == k_cases[ci].vh);
        assert(dresp.out_stride_bytes == k_cases[ci].stride_mali);
        assert(dresp.out_slice_height == k_cases[ci].exp_out_sh);
        assert(g_r3_t35_total_add_calls == k_cases[ci].exp_headroom);
        assert(g_r3_t35_total_add_neg9 == 0u);
        assert(g_r3_t35_total_poison == 0u);
        assert(g_r3_t35_total_bus_err == 0u);
        assert(g_r3_t35_total_dma_oob == 0u);
        assert(g_r3_t35_total_unmap_in_hw == 0u);
        assert(dijun_vpu_hw_mem_count_in_hw_queue(sess) == k_cases[ci].exp_headroom);
        assert(strstr(g_r3_t35_log, "recal_ext_stride:") != NULL);
        assert(strstr(g_r3_t35_log, "recal_ext_stride_feed:") != NULL);
        assert(dijun_vpu_hw_return_out_buf(sess, dresp.out_pool_gen, dresp.out_buf_id) == 0);

        /* Decode a second frame to confirm FIFO continues advancing cleanly with 0 re-adds */
        pr.timestamp_us = 26666;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert(presp.out_bytes_written > 0u);
        assert(g_r3_t35_total_add_calls == k_cases[ci].exp_headroom);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);

        close(in_fd);
        for (int i = 0; i < 12; i++) close(g0_fds[i]);
        for (uint32_t i = 0u; i < k_cases[ci].exp_headroom; i++) close(g1_fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);

        /* 35C follow-up: back-to-back H.264 1920x1080 session (sid=72 live repro) stays healthy! */
        if (k_cases[ci].follow_h264) {
            pthread_mutex_lock(&g_r3_t35_mu);
            g_r3_t35_cfg_seq_w = 1920u; g_r3_t35_cfg_seq_h = 1088u;
            g_r3_t35_cfg_vis_w = 1920u; g_r3_t35_cfg_vis_h = 1080u;
            g_r3_t35_cfg_chroma_h = 1088u; g_r3_t35_cfg_req_bufs = 4u;
            pthread_mutex_unlock(&g_r3_t35_mu);
            struct dijun_vpu_create_req_v2 cr2;
            memset(&cr2, 0, sizeof(cr2));
            cr2.codec_type = DIJUN_VPU_CODEC_AVC;
            cr2.width = 1920u; cr2.height = 1080u; cr2.fps = 60u;
            cr2.color_format = DIJUN_VPU_FMT_NV12; cr2.bit_depth = 8u;
            cr2.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
            struct dijun_vpu_hw_session *s2 = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr2, &s2, &cresp) == 0 && s2 != NULL);
            int h_fds[12];
            for (int i = 0; i < 12; i++) {
                h_fds[i] = -1;
                assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 3133440u, &h_fds[i], NULL) == 0);
                struct dijun_vpu_reg_buf_req rr;
                memset(&rr, 0, sizeof(rr));
                rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = 3133440u;
                rr.stride_bytes = 1920u; rr.chroma_stride = 1920u; rr.slice_height = 1088u;
                rr.color_format = DIJUN_VPU_FMT_NV12;
                assert(dijun_vpu_hw_reg_out_buf(s2, &rr, h_fds[i]) == 0);
            }
            int ifd2 = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &ifd2, NULL) == 0);
            assert(pwrite(ifd2, au, sizeof(au), 0) == (ssize_t)sizeof(au));
            memset(&pr, 0, sizeof(pr));
            pr.width = 1920u; pr.height = 1080u; pr.in_bytes_used = (uint32_t)sizeof(au);
            pr.timestamp_us = 1000; pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
            assert(dijun_vpu_hw_dec_process_frame(s2, &pr, ifd2, -1, &presp) == 0);
            assert(presp.out_bytes_written > 0u && g_r3_t35_vcmd_poisoned == 0);
            assert(dijun_vpu_hw_return_out_buf(s2, presp.out_pool_gen, presp.out_buf_id) == 0);
            close(ifd2);
            for (int i = 0; i < 12; i++) close(h_fds[i]);
            dijun_vpu_hw_session_destroy(&hw, s2);
        }

        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35F: Undersized buffer Fail-Closed when recal_ext_stride grows need_sz past sl->size
     *      (SwCheckBufferValid @ 0x5ed70 does NOT check size!) + eager reg_out_buf -ENOSPC */
    {
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 4u, 2000000ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9;
        cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        const uint32_t short_sz = 1880064u; /* passes 1536*816*1.5 linear floor, < 2000000 wide need_sz */
        int g0[4], g1[12];
        for (int i = 0; i < 4; i++) {
            g0[i] = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, short_sz, &g0[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = short_sz;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g0[i]) == 0);
        }
        uint8_t au[64];
        memset(au, 0x44, sizeof(au));
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, sizeof(au), 0) == (ssize_t)sizeof(au));
        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1440u; pr.height = 810u; pr.in_bytes_used = (uint32_t)sizeof(au);
        pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        /* unreg gen-0 programs temporary 1472 -> hw_dec_min_buf_sz shrinks to 1472*810*1.5=1788480! */
        assert(dijun_vpu_hw_unreg_out_pool(sess, 0u) == 4);
        assert(sess->hw_dec_min_buf_sz == 1788480ULL);

        for (int i = 0; i < 12; i++) {
            g1[i] = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, short_sz, &g1[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = short_sz;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g1[i]) == 0);
        }
        /* Replay MUST recal 1472->1536 (need_sz=2000000) BEFORE post_reconfig -> REJECT with 0 adds! */
        struct dijun_vpu_process_req_v2 dr;
        memset(&dr, 0, sizeof(dr));
        dr.width = 1440u; dr.height = 810u; dr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_process_resp_v2 dresp;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &dresp) == 0);
        assert((dresp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(sess->hw_dec_min_buf_sz == 2000000ULL);
        assert(g_r3_t35_total_add_calls == 0u && g_r3_t35_total_dma_oob == 0u);
        assert(strstr(g_r3_t35_log, "post_reconfig ext_pool still short:") != NULL);

        /* Also verify direct eager reg_out_buf (pending_res_reconfig==0, ext_defer_feed==0) rejects! */
        sess->pending_res_reconfig = 0;
        sess->ext_defer_feed = 0u;
        sess->hw_dec_info_set = 1;
        int extra_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, short_sz, &extra_fd, NULL) == 0);
        struct dijun_vpu_reg_buf_req bad_rr;
        memset(&bad_rr, 0, sizeof(bad_rr));
        bad_rr.pool_gen = sess->active_pool_gen; bad_rr.buf_id = 99u; bad_rr.size = short_sz;
        bad_rr.stride_bytes = 1536u; bad_rr.chroma_stride = 1536u; bad_rr.slice_height = 816u;
        bad_rr.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(sess, &bad_rr, extra_fd) == -ENOSPC);
        assert(g_r3_t35_total_add_calls == 0u);
        assert(strstr(g_r3_t35_log, "blocked(reg_undersized)") != NULL);

        close(extra_fd);
        close(in_fd);
        for (int i = 0; i < 4; i++) close(g0[i]);
        for (int i = 0; i < 12; i++) close(g1[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35G: Duplicate IOVA blocked in feed_registered_to_dec & eager reg_out_buf (0 poison!) */
    {
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 2u, 0ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_AV1;
        cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        g_r3_t35_dup_iova_override = 0x22000000ULL;
        int dfd[3] = { -1, -1, -1 };
        for (int i = 0; i < 2; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &dfd[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = 1916928u;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, dfd[i]) == 0);
        }
        sess->hw_dec_info_set = 1;
        sess->hw_dec_hdrs_ready = 1;
        sess->hw_dec_min_buf_sz = 1866240ULL;
        assert(dijun_vpu_hw_mem_feed_registered_to_dec(sess) == 1);
        assert(g_r3_t35_total_add_calls == 1u && g_r3_t35_total_poison == 0u);
        assert(strstr(g_r3_t35_log, "blocked(feed_dup_iova)") != NULL);

        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &dfd[2], NULL) == 0);
        struct dijun_vpu_reg_buf_req rr3;
        memset(&rr3, 0, sizeof(rr3));
        rr3.pool_gen = 0u; rr3.buf_id = 3u; rr3.size = 1916928u;
        rr3.stride_bytes = 1536u; rr3.chroma_stride = 1536u; rr3.slice_height = 816u;
        rr3.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(sess, &rr3, dfd[2]) == -EEXIST);
        assert(g_r3_t35_total_add_calls == 1u && g_r3_t35_total_poison == 0u);
        assert(strstr(g_r3_t35_log, "blocked(reg_dup_iova)") != NULL);

        g_r3_t35_dup_iova_override = 0ULL;
        for (int i = 0; i < 3; i++) close(dfd[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35H: unreg_out_pool with pre-fed old-gen slots (dec_pics_emitted==0, post_headroom_short):
     *      (1) release_buffer==0 -> MUST release+reinit strictly BEFORE MEMUNMAP_IOVA!
     *      (2) release_buffer==1 -> loops VCDecGetBufferInfo single-pop, NO release+reinit! */
    for (int rel_mode = 0; rel_mode <= 1; rel_mode++) {
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 10u, 0ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9;
        cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        int fds[10];
        for (int i = 0; i < 10; i++) {
            fds[i] = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = 1916928u;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds[i]) == 0);
        }
        sess->hw_dec_hdrs_ready = 1;
        sess->hw_dec_info_set = 1;
        sess->hw_dec_min_buf_sz = 1866240ULL;
        assert(dijun_vpu_hw_mem_feed_registered_to_dec(sess) == 10);
        assert(dijun_vpu_hw_mem_count_in_hw_queue(sess) == 10u);

        struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)sess->hw_dec_inst;
        di->release_buffer = rel_mode;
        pthread_mutex_lock(&g_r3_t35_mu);
        g_r3_t35_release_cnt = 0u;
        g_r3_t35_first_rel_seq = -1;
        g_r3_t35_first_unmap_seq = -1;
        g_r3_t35_ev_seq = 0;
        g_r3_t35_total_gbi_calls = 0u;
        pthread_mutex_unlock(&g_r3_t35_mu);
        assert(dijun_vpu_hw_unreg_out_pool(sess, 1u) == 10);
        assert(g_r3_t35_total_unmap_in_hw == 0u);
        assert(dijun_vpu_hw_mem_count_in_hw_queue(sess) == 0u);
        if (rel_mode == 0) {
            assert(g_r3_t35_release_cnt == 1u);
            assert(g_r3_t35_first_rel_seq > 0 && g_r3_t35_first_unmap_seq > g_r3_t35_first_rel_seq);
            assert(strstr(g_r3_t35_log, "stale_in_hw=10") != NULL);
        } else {
            assert(g_r3_t35_release_cnt == 0u);
            assert(g_r3_t35_total_gbi_calls == 11u); /* 10 single-pops + final next_buf_size */
        }

        for (int i = 0; i < 10; i++) close(fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35I & 35J: claim_decoded_slot miss logs diagnostic + direct recal with kept_in_dec never double-adds */
    {
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 4u, 0ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_AV1;
        cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        int fds[4];
        for (int i = 0; i < 4; i++) {
            fds[i] = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = 1916928u;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds[i]) == 0);
        }
        /* Pre-seed hw_dec_cfg with 1472 while 4 slots are ALREADY in_hw_queue (release_buffer=0) */
        uint32_t stale_ys = 1472u;
        memcpy(sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, &stale_ys, 4u);
        memcpy(sess->hw_dec_cfg + DIJUN_VCDEC_DEC_CFG_OFFSET + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, &stale_ys, 4u);
        sess->hw_dec_hdrs_ready = 1;
        sess->hw_dec_info_set = 1;
        sess->hw_dec_seq_w = 1440u; sess->hw_dec_seq_h = 816u;
        sess->hw_dec_vis_w = 1440u; sess->hw_dec_vis_h = 810u;
        assert(dijun_vpu_hw_mem_feed_registered_to_dec(sess) == 4);
        struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)sess->hw_dec_inst;
        di->hdrs_emitted = 1;
        di->force_bad_luma_ba = 1;

        uint8_t au[64];
        memset(au, 0x77, sizeof(au));
        int in_fd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
        assert(pwrite(in_fd, au, sizeof(au), 0) == (ssize_t)sizeof(au));
        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1440u; pr.height = 810u; pr.in_bytes_used = (uint32_t)sizeof(au);
        struct dijun_vpu_process_resp_v2 presp;
        int drc = dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &presp);
        assert(drc == -ENOENT);
        assert(g_r3_t35_total_add_calls == 4u); /* NEVER re-added the 4 kept_in_dec slots! */
        assert(g_r3_t35_total_poison == 0u);
        assert(strstr(g_r3_t35_log, "kept_in_dec=4") != NULL);
        assert(strstr(g_r3_t35_log, "claim_decoded_slot miss:") != NULL);

        close(in_fd);
        for (int i = 0; i < 4; i++) close(fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35K: 2-thread concurrent VP9 (17) + AV1 (18) headroom_expand under TSan */
    {
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 9u, 0ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        struct r3_t35_thr_arg a0 = { &hw, &sops, DIJUN_VPU_CODEC_VP9,  9u, 17u };
        struct r3_t35_thr_arg a1 = { &hw, &sops, DIJUN_VPU_CODEC_AV1, 10u, 18u };
        pthread_t t0, t1;
        assert(pthread_create(&t0, NULL, r3_t35_concurrent_worker, &a0) == 0);
        assert(pthread_create(&t1, NULL, r3_t35_concurrent_worker, &a1) == 0);
        pthread_join(t0, NULL);
        pthread_join(t1, NULL);
        assert(g_r3_t35_total_add_calls == 35u); /* 17 + 18 independent instances, 0 dup */
        assert(g_r3_t35_total_add_neg9 == 0u && g_r3_t35_total_poison == 0u);
        assert(g_r3_t35_total_bus_err == 0u && g_r3_t35_total_unmap_in_hw == 0u);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35L: OMX close_vpu_session_cli_locked path: unreg_out_pool(0xFFFFFFFFu) with active
     *      queued IOVAs MUST call VCDecRelease strictly BEFORE MEMUNMAP_IOVA (0 unmap_in_hw,
     *      and exactly 1 VCDecRelease across unreg(0xFFFFFFFFu) + session_destroy)! */
    {
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 10u, 0ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_AV1;
        cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

        int fds[18];
        for (int i = 0; i < 18; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = 1916928u;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds[i]) == 0);
        }
        sess->hw_dec_info_set = 1;
        sess->hw_dec_hdrs_ready = 1;
        sess->hw_dec_min_buf_sz = 1866240ULL;
        assert(dijun_vpu_hw_mem_feed_registered_to_dec(sess) == 18);
        assert(dijun_vpu_hw_mem_count_in_hw_queue(sess) == 18u);

        pthread_mutex_lock(&g_r3_t35_mu);
        g_r3_t35_release_cnt = 0u;
        g_r3_t35_first_rel_seq = -1;
        g_r3_t35_first_unmap_seq = -1;
        g_r3_t35_ev_seq = 0;
        pthread_mutex_unlock(&g_r3_t35_mu);

        assert(dijun_vpu_hw_unreg_out_pool(sess, 0xFFFFFFFFu) == 18);
        assert(g_r3_t35_total_unmap_in_hw == 0u);
        assert(g_r3_t35_release_cnt == 1u);
        assert(g_r3_t35_first_rel_seq > 0 && g_r3_t35_first_unmap_seq > g_r3_t35_first_rel_seq);
        assert(sess->hw_dec_inst == NULL);
        assert(dijun_vpu_hw_mem_count_in_hw_queue(sess) == 0u);

        for (int i = 0; i < 18; i++) close(fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        assert(g_r3_t35_release_cnt == 1u); /* destroy_session did NOT double-release or spawn throwaway inst */
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35M: Mid-stream WAITING_FOR_BUFFER with release_buffer==1 MUST drain via
     *      drain_vcdec_get_buf_info (NOT raw single GBI):
     *      (a) larger next_buf_sz triggers clean internal DWL DPB fallback with release_buffer==0;
     *      (b) same-size release_buffer==1 pops all slots, re-feeds once, and decodes seamlessly! */
    {
        /* 35M-a: mid-stream release_buffer=1 + 3MB need_sz -> fallback */
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 9u, 0ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9; cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        int fds[12];
        for (int i = 0; i < 12; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = 1916928u;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds[i]) == 0);
        }
        int ifd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &ifd, NULL) == 0);
        uint8_t au[64]; memset(au, 0x55, sizeof(au));
        assert(pwrite(ifd, au, sizeof(au), 0) == 64);
        struct dijun_vpu_process_req_v2 pr;
        memset(&pr, 0, sizeof(pr));
        pr.width = 1440u; pr.height = 810u; pr.in_bytes_used = 64u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, ifd, -1, &presp) == 0);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);
        struct r3_t35_dec_inst *di = (struct r3_t35_dec_inst *)sess->hw_dec_inst;
        di->mid_wait_buf_once = 1;
        di->mid_wait_need_sz = 3000000ULL;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, ifd, -1, &presp) == 0);
        assert(sess->ext_fallback_active == 1);
        assert(g_r3_t35_rel_had_release_buf == 0);
        assert(dijun_vpu_hw_mem_count_in_hw_queue(sess) == 0u);
        assert(g_r3_t35_total_poison == 0u && g_r3_t35_total_bus_err == 0u);
        close(ifd);
        for (int i = 0; i < 12; i++) close(fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);

        /* 35M-b: mid-stream release_buffer=1 with same-size pool pops 12, re-feeds 12, decodes! */
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 9u, 0ULL);
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        att = dijun_vpu_hw_thread_attach(&hw);
        sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        for (int i = 0; i < 12; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &fds[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr;
            memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = 1916928u;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, fds[i]) == 0);
        }
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &ifd, NULL) == 0);
        assert(pwrite(ifd, au, sizeof(au), 0) == 64);
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, ifd, -1, &presp) == 0);
        assert(dijun_vpu_hw_return_out_buf(sess, presp.out_pool_gen, presp.out_buf_id) == 0);
        di = (struct r3_t35_dec_inst *)sess->hw_dec_inst;
        di->mid_wait_buf_once = 1;
        di->mid_wait_need_sz = 1866240ULL;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, ifd, -1, &presp) == 0);
        assert(sess->ext_fallback_active == 0 && presp.out_bytes_written > 0u);
        assert(di->release_buffer == 0 && di->q_cnt == 12u);
        assert(dijun_vpu_hw_mem_count_in_hw_queue(sess) == 12u);
        assert(g_r3_t35_total_poison == 0u && g_r3_t35_total_bus_err == 0u);
        close(ifd);
        for (int i = 0; i < 12; i++) close(fds[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35N: Rejected eager reg_out_buf (-ENOSPC/-EEXIST) MUST NOT mutate active_pool_gen / ext_stride */
    {
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 9u, 0ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9; cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        int fd1 = -1, fd2 = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 2500000u, &fd1, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 2400000u, &fd2, NULL) == 0);
        struct dijun_vpu_reg_buf_req rr1; memset(&rr1, 0, sizeof(rr1));
        rr1.pool_gen = 1u; rr1.buf_id = 1u; rr1.size = 2500000u;
        rr1.stride_bytes = 1536u; rr1.chroma_stride = 1536u; rr1.slice_height = 816u;
        rr1.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(sess, &rr1, fd1) == 0);
        sess->hw_dec_hdrs_ready = 1;
        sess->hw_dec_info_set = 1;
        sess->hw_dec_min_buf_sz = 2450000ULL;
        struct dijun_vpu_reg_buf_req rr2; memset(&rr2, 0, sizeof(rr2));
        rr2.pool_gen = 2u; rr2.buf_id = 99u; rr2.size = 2400000u;
        rr2.stride_bytes = 1600u; rr2.chroma_stride = 1600u; rr2.slice_height = 816u;
        rr2.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(sess, &rr2, fd2) == -ENOSPC);
        assert(sess->active_pool_gen == 1u);
        assert(sess->ext_stride_bytes == 1536u);
        close(fd1); close(fd2);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35O: maybe_recal_ext_stride_before_decode vcdec_set_info(1536) failure MUST NOT fall through
     *      to decode mismatched 1472-stride pixels into 1536-stride client buffers (fallback cleanly!) */
    {
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 9u, 0ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);
        struct dijun_vpu_create_req_v2 cr;
        memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9; cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        int g0[12], g1[17];
        for (int i = 0; i < 12; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &g0[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = 1916928u;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g0[i]) == 0);
        }
        int ifd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &ifd, NULL) == 0);
        uint8_t au[64]; memset(au, 0x55, sizeof(au));
        assert(pwrite(ifd, au, sizeof(au), 0) == 64);
        struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
        pr.width = 1440u; pr.height = 810u; pr.in_bytes_used = 64u;
        pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, ifd, -1, &presp) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(dijun_vpu_hw_unreg_out_pool(sess, 0u) == 12);
        ((struct r3_t35_dec_inst *)sess->hw_dec_inst)->fail_set_info_gt1472 = 1;
        for (int i = 0; i < 17; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &g1[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = 1916928u;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g1[i]) == 0);
        }
        struct dijun_vpu_process_req_v2 dr; memset(&dr, 0, sizeof(dr));
        dr.width = 1440u; dr.height = 810u;
        assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &presp) == 0);
        assert(sess->ext_fallback_active == 1);
        assert(presp.out_stride_bytes == 1536u);
        close(ifd);
        for (int i = 0; i < 12; i++) close(g0[i]);
        for (int i = 0; i < 17; i++) close(g1[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35P: process_frame stashed res_chg_pkt replay preserves RES_CHANGED out_buf_id / out_stride / out_pool_gen */
    {
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 9u, 2200000ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);
        struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9; cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        int g0[12], g1[17];
        for (int i = 0; i < 12; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 2500000u, &g0[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = 2500000u;
            rr.stride_bytes = 1472u; rr.chroma_stride = 1472u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g0[i]) == 0);
        }
        int ifd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &ifd, NULL) == 0);
        uint8_t au[64]; memset(au, 0x55, sizeof(au));
        assert(pwrite(ifd, au, sizeof(au), 0) == 64);
        struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
        pr.width = 1440u; pr.height = 810u; pr.in_bytes_used = 64u;
        pr.flags = DIJUN_VPU_FLAG_CLIENT_BACKPRESSURE;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, ifd, -1, &presp) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(dijun_vpu_hw_unreg_out_pool(sess, 0u) == 12);
        for (int i = 0; i < 17; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &g1[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = 1916928u;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g1[i]) == 0);
        }
        /* Replay via process_frame (NOT drain_eos) -> MUST preserve RES_CHANGED out_buf_id/out_stride/out_pool_gen! */
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, ifd, -1, &presp) == 0);
        assert((presp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
        assert(presp.out_buf_id != 0u && presp.out_stride_bytes == 1536u && presp.out_pool_gen == 2u);
        close(ifd);
        for (int i = 0; i < 12; i++) close(g0[i]);
        for (int i = 0; i < 17; i++) close(g1[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35Q & 35R: Cross-instance UAF guard on surviving OWNED slot after unreg did_reinit, plus
     *            retiring slot return MUST NOT unmap IOVA while in_hw_queue==1! */
    {
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 9u, 0ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);
        struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9; cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        int g0[10], g1[2];
        for (int i = 0; i < 10; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &g0[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 0u; rr.buf_id = (uint32_t)(i + 1); rr.size = 1916928u;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g0[i]) == 0);
        }
        int ifd = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &ifd, NULL) == 0);
        uint8_t au[64]; memset(au, 0x55, sizeof(au));
        assert(pwrite(ifd, au, sizeof(au), 0) == 64);
        struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
        pr.width = 1440u; pr.height = 810u; pr.in_bytes_used = 64u;
        struct dijun_vpu_process_resp_v2 presp;
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, ifd, -1, &presp) == 0);
        uint32_t held_bid = presp.out_buf_id;
        for (int i = 0; i < 2; i++) {
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &g1[i], NULL) == 0);
            struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
            rr.pool_gen = 1u; rr.buf_id = (uint32_t)(100 + i); rr.size = 1916928u;
            rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 816u;
            rr.color_format = DIJUN_VPU_FMT_NV12;
            assert(dijun_vpu_hw_reg_out_buf(sess, &rr, g1[i]) == 0);
        }
        /* Unreg gen=1 triggers live_dpb release+reinit while gen=0 slot held_bid survives OWNED! */
        assert(dijun_vpu_hw_unreg_out_pool(sess, 1u) == 2);
        sess->active_pool_gen = 0u;
        assert(dijun_vpu_hw_return_out_buf(sess, 0u, held_bid) == 0);
        assert(g_r3_t35_stale_consumed_hits == 0u);
        assert(g_r3_t35_total_unmap_in_hw == 0u);

        /* 35R: Retiring slot return while in_hw_queue==1 & ext_iq_reset_done==1 MUST NOT unmap */
        assert(dijun_vpu_hw_dec_process_frame(sess, &pr, ifd, -1, &presp) == 0);
        uint32_t ret_bid = presp.out_buf_id;
        dijun_vpu_hw_mem_mark_gen_retiring(sess, 0u);
        sess->ext_iq_reset_done = 1;
        assert(dijun_vpu_hw_return_out_buf(sess, 0u, ret_bid) == 0);
        assert(g_r3_t35_total_unmap_in_hw == 0u);
        assert(dijun_vpu_hw_unreg_out_pool(sess, 0u) == 10);
        assert(g_r3_t35_total_unmap_in_hw == 0u);
        close(ifd);
        for (int i = 0; i < 10; i++) close(g0[i]);
        for (int i = 0; i < 2; i++) close(g1[i]);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* 35S: Non-reconfig reset_iq_for_reconfig (ext_stride_bytes==1472 != 0) MUST set ext_defer_feed=1
     *      so wider-stride gen=1 reg_out_buf does NOT eagerly feed before stride recalibration! */
    {
        r3_t35_reset_globals(1440u, 816u, 1440u, 810u, 810u, 9u, 0ULL);
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3_t35_log_fn, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);
        struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
        cr.codec_type = DIJUN_VPU_CODEC_VP9; cr.width = 1440u; cr.height = 810u; cr.fps = 60u;
        cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
        cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_create_resp_v2 cresp;
        struct dijun_vpu_hw_session *sess = NULL;
        assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
        int fd0 = -1, fd1 = -1;
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &fd0, NULL) == 0);
        assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 1916928u, &fd1, NULL) == 0);
        struct dijun_vpu_reg_buf_req rr0; memset(&rr0, 0, sizeof(rr0));
        rr0.pool_gen = 0u; rr0.buf_id = 1u; rr0.size = 1916928u;
        rr0.stride_bytes = 1472u; rr0.chroma_stride = 1472u; rr0.slice_height = 816u;
        rr0.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(sess, &rr0, fd0) == 0);
        sess->hw_dec_hdrs_ready = 1;
        sess->hw_dec_info_set = 1;
        assert(dijun_vpu_hw_unreg_out_pool(sess, 0u) == 1);
        assert(sess->ext_defer_feed == 1u);
        uint32_t adds_before = g_r3_t35_total_add_calls;
        struct dijun_vpu_reg_buf_req rr1; memset(&rr1, 0, sizeof(rr1));
        rr1.pool_gen = 1u; rr1.buf_id = 1u; rr1.size = 1916928u;
        rr1.stride_bytes = 1536u; rr1.chroma_stride = 1536u; rr1.slice_height = 816u;
        rr1.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(sess, &rr1, fd1) == 0);
        assert(g_r3_t35_total_add_calls == adds_before);
        close(fd0); close(fd1);
        dijun_vpu_hw_session_destroy(&hw, sess);
        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    assert(count_open_fds() == base_fds);
    printf("PASS [MOD04-R3-T35] rp8e(VP9 17) & rp8f(AV1 18 + H264) single-feed 0 aret=-9 0 0x5f368 poison + out_sh=810/816 + undersized Fail-Closed + dup_iova block + unreg release_buf=0/1 & 0xFFFFFFFFu teardown + 35M-35S adversarial gates + 2-thr TSan (fd_delta=0)\n");
}

/* ============================================================================
 * MOD04-R3B-T36:
 *   36A: Browser 1920x1080 / 1440x810 / 1920x804(P010) / 1080x1920 / 3840x2160
 *        AllocateBuffer BufferHandle->height==vis_h + 'DJMD' reserve[4]==slice_h
 *        + DMTA_KEY_DIJUN_SLICE_H + DMTA_KEY_CROP_RECT + UseBuffer re-import
 *   36B: Silicon-faithful libvpuenc.so::SetPictureCfgToJob GOP spy (encIn+0x1d0
 *        bIsIDR & encIn+0x78 VCEncPictureCodingType 0=INTRA/1=PREDICTED):
 *        60 frames gop=30 -> exact I=2, P=58, SPS=2; ad-hoc force_idr@f15 ->
 *        exact IDRs {0,15,45} on BOTH H.264 & HEVC; enc_flush -> next IDR!
 *   36C: ITU-T level_idc auto-selection matrix (H.264 & HEVC) + real raw
 *        VID_1796359819_006.mp4 SPS re-injection (RGB32 BT.709 & plain NV12)
 *        verifying bitstream_restriction_flag=1, max_num_reorder_frames=0,
 *        max_dec_frame_buffering=1, zero EPB violations, plus OMX GOP clamping.
 * ============================================================================ */
struct t36_enc_frame_rec {
    uint32_t coding_type;
    int32_t  poc;
    uint32_t time_inc;
    uint32_t pic_cnt;
    uint32_t b_is_idr;
    uint32_t vui_timing;
    uint32_t intra_rate;
    uint32_t eff_ct;
    int      hw_next_idr_desync;
};

static uint32_t g_t36_last_cfg_level = 0u;
static const uint8_t *g_t36_hdr_override = NULL;
static uint32_t g_t36_hdr_override_len = 0u;
static struct t36_enc_frame_rec g_t36_recs[128];
static uint32_t g_t36_rec_cnt = 0u;
static int32_t  g_t36_hw_next_idr = 0;
static uint32_t g_t36_hw_cur_pic_cnt = 0u;

static int32_t t36_spy_vcenc_init(const void *cfg, void **out_inst, const void *ext_ewl)
{
    if (cfg) {
        memcpy(&g_t36_last_cfg_level, (const uint8_t *)cfg + 0x0cu, 4u);
    }
    g_t36_hw_next_idr = 0;
    g_t36_hw_cur_pic_cnt = 0u;
    return mock_vcenc_init(cfg, out_inst, ext_ewl);
}

static int32_t t36_spy_vcenc_strm_start(void *inst, const void *in_ptr, void *out_ptr)
{
    int32_t rc = mock_vcenc_strm_start(inst, in_ptr, out_ptr);
    g_t36_hw_next_idr = 0;
    g_t36_hw_cur_pic_cnt = 0u;
    if (rc == 0 && g_t36_hdr_override && g_t36_hdr_override_len > 0u) {
        uint8_t *va = NULL;
        uint32_t cap = 0u;
        memcpy(&va, (const uint8_t *)in_ptr + 0x40u, sizeof(void *));
        memcpy(&cap, (const uint8_t *)in_ptr + 0x60u, 4u);
        assert(va != NULL && cap >= g_t36_hdr_override_len);
        memcpy(va, g_t36_hdr_override, g_t36_hdr_override_len);
        memcpy((uint8_t *)out_ptr + 0x04u, &g_t36_hdr_override_len, 4u);
    }
    return rc;
}

static int32_t t36_spy_vcenc_strm_encode(void *inst, const void *in_ptr, void *out_ptr, void *cb1, void *cb2)
{
    const uint8_t *p = (const uint8_t *)in_ptr;
    struct t36_enc_frame_rec rec;
    memset(&rec, 0, sizeof(rec));
    memcpy(&rec.time_inc, p + 0x30u, 4u);
    memcpy(&rec.vui_timing, p + 0x34u, 4u);
    memcpy(&rec.coding_type, p + 0x78u, 4u);
    memcpy(&rec.poc, p + 0x90u, 4u);
    memcpy(&rec.intra_rate, p + 0xd4u, 4u);
    memcpy(&rec.pic_cnt, p + 0x194u, 4u);
    memcpy(&rec.b_is_idr, p + 0x1d0u, 4u);

    /* Stateful model of libvpuenc.so::SinglePassEnqueueJob(@0x8e60c) + VCEncStrmEncode(@0x7d1d8..0x7d4e0):
     * - If pic_cnt regresses (e.g. reset to 0 after enc_flush on live vc_inst), VCEncStrmEncode skips
     *   FindNextPic (nextIdrPicCnt < 1 / encIn+0x194 == 0) and advances nextIdrPicCnt from 0 instead of cur_pic_cnt!
     * - Also detect unscheduled HW IDR firing when hw_next_idr <= cur_pic_cnt while caller expects P! */
    int desync = 0;
    if (rec.pic_cnt != g_t36_hw_cur_pic_cnt) {
        desync = 1;
    }
    if (g_t36_hw_cur_pic_cnt > 0u && rec.time_inc == 0u) {
        desync = 1;
    }
    if (rec.b_is_idr != 0u) {
        if ((int32_t)rec.pic_cnt < g_t36_hw_next_idr) {
            g_t36_hw_next_idr = (int32_t)rec.pic_cnt;
        }
        if (g_t36_hw_cur_pic_cnt > 0u && (g_t36_hw_next_idr < 1 || rec.pic_cnt == 0u)) {
            desync = 1;
        }
    }
    int hw_fires_idr = (rec.b_is_idr != 0u ||
                        (rec.intra_rate > 0u && g_t36_hw_next_idr <= (int32_t)rec.pic_cnt)) ? 1 : 0;
    if (hw_fires_idr && rec.b_is_idr == 0u) {
        desync = 1;
    }
    if (rec.intra_rate > 0u && g_t36_hw_next_idr <= (int32_t)rec.pic_cnt) {
        g_t36_hw_next_idr += (int32_t)rec.intra_rate;
    }
    g_t36_hw_cur_pic_cnt++;
    rec.hw_next_idr_desync = desync;

    int32_t rc = mock_vcenc_strm_encode(inst, in_ptr, out_ptr, cb1, cb2);
    if (rc >= 0) {
        memcpy(&rec.eff_ct, (const uint8_t *)out_ptr + 0x00u, 4u);
    }
    if (g_t36_rec_cnt < 128u) {
        g_t36_recs[g_t36_rec_cnt++] = rec;
    }
    return rc;
}

static uint32_t t36_rb_bit(const uint8_t *b, size_t len, size_t *bp, int *ovf)
{
    size_t idx = (*bp) >> 3;
    if (idx >= len) { *ovf = 1; return 0u; }
    uint32_t v = (b[idx] >> (7u - ((*bp) & 7u))) & 1u;
    (*bp)++;
    return v;
}
static uint32_t t36_rb_bits(const uint8_t *b, size_t len, size_t *bp, uint32_t n, int *ovf)
{
    uint32_t v = 0u;
    for (uint32_t i = 0u; i < n; i++) v = (v << 1) | t36_rb_bit(b, len, bp, ovf);
    return v;
}
static uint32_t t36_rb_ue(const uint8_t *b, size_t len, size_t *bp, int *ovf)
{
    uint32_t lz = 0u;
    while (!*ovf && lz < 31u && t36_rb_bit(b, len, bp, ovf) == 0u) lz++;
    if (*ovf || lz >= 31u) { *ovf = 1; return 0u; }
    return (lz == 0u) ? 0u : (((1u << lz) - 1u) + t36_rb_bits(b, len, bp, lz, ovf));
}

static void t36_parse_avc_sps_vui_and_dpb(const uint8_t *annexb, size_t len,
                                          uint8_t *out_lvl, int *out_vui, int *out_vst,
                                          uint8_t *out_cp, uint8_t *out_tc, uint8_t *out_mc, uint8_t *out_fr,
                                          int *out_br, uint32_t *out_mv_h, uint32_t *out_mv_v,
                                          uint32_t *out_reord, uint32_t *out_dpb)
{
    size_t sps_start = 0u, sps_end = 0u;
    int found = 0;
    for (size_t i = 0u; i + 4u < len; i++) {
        if (annexb[i] == 0u && annexb[i+1] == 0u && annexb[i+2] == 0u && annexb[i+3] == 1u) {
            if ((annexb[i+4] & 0x1Fu) == 7u) {
                sps_start = i + 4u;
                sps_end = len;
                for (size_t j = sps_start + 1u; j + 3u < len; j++) {
                    if (annexb[j] == 0u && annexb[j+1] == 0u &&
                        (annexb[j+2] == 1u || (j + 4u < len && annexb[j+2] == 0u && annexb[j+3] == 1u))) {
                        sps_end = j;
                        break;
                    }
                }
                found = 1;
                break;
            }
        }
    }
    assert(found == 1 && sps_end > sps_start + 5u);
    /* Verify zero unescaped 0x00 0x00 0x00..0x02 EPB violations inside SPS NAL payload */
    const uint8_t *nal = annexb + sps_start;
    size_t nlen = sps_end - sps_start;
    int zrun = 0;
    uint8_t rbsp[256];
    size_t rlen = 0u;
    for (size_t k = 1u; k < nlen; k++) {
        uint8_t b = nal[k];
        if (zrun >= 2) {
            assert(b >= 0x03u); /* Illegal unescaped 0x00 0x00 {00,01,02} */
            if (b == 0x03u) { zrun = 0; continue; }
        }
        assert(rlen < sizeof(rbsp));
        rbsp[rlen++] = b;
        zrun = (b == 0u) ? (zrun + 1) : 0;
    }
    size_t bp = 0u; int ovf = 0;
    uint32_t prof = t36_rb_bits(rbsp, rlen, &bp, 8u, &ovf);
    (void)t36_rb_bits(rbsp, rlen, &bp, 8u, &ovf);
    uint32_t lvl = t36_rb_bits(rbsp, rlen, &bp, 8u, &ovf);
    *out_lvl = (uint8_t)lvl;
    (void)t36_rb_ue(rbsp, rlen, &bp, &ovf);
    if (prof == 100u || prof == 110u || prof == 122u || prof == 244u) {
        uint32_t cidc = t36_rb_ue(rbsp, rlen, &bp, &ovf);
        if (cidc == 3u) (void)t36_rb_bit(rbsp, rlen, &bp, &ovf);
        (void)t36_rb_ue(rbsp, rlen, &bp, &ovf);
        (void)t36_rb_ue(rbsp, rlen, &bp, &ovf);
        (void)t36_rb_bit(rbsp, rlen, &bp, &ovf);
        assert(t36_rb_bit(rbsp, rlen, &bp, &ovf) == 0u);
    }
    (void)t36_rb_ue(rbsp, rlen, &bp, &ovf);
    uint32_t poct = t36_rb_ue(rbsp, rlen, &bp, &ovf);
    if (poct == 0u) (void)t36_rb_ue(rbsp, rlen, &bp, &ovf);
    (void)t36_rb_ue(rbsp, rlen, &bp, &ovf); /* max_num_ref_frames */
    (void)t36_rb_bit(rbsp, rlen, &bp, &ovf);
    (void)t36_rb_ue(rbsp, rlen, &bp, &ovf);
    (void)t36_rb_ue(rbsp, rlen, &bp, &ovf);
    uint32_t fmo = t36_rb_bit(rbsp, rlen, &bp, &ovf);
    if (!fmo) (void)t36_rb_bit(rbsp, rlen, &bp, &ovf);
    (void)t36_rb_bit(rbsp, rlen, &bp, &ovf);
    if (t36_rb_bit(rbsp, rlen, &bp, &ovf)) {
        for (int q = 0; q < 4; q++) (void)t36_rb_ue(rbsp, rlen, &bp, &ovf);
    }
    *out_vui = (int)t36_rb_bit(rbsp, rlen, &bp, &ovf);
    *out_vst = 0; *out_cp = 0u; *out_tc = 0u; *out_mc = 0u; *out_fr = 0u;
    *out_br = 0; *out_mv_h = 0u; *out_mv_v = 0u; *out_reord = 99u; *out_dpb = 99u;
    if (*out_vui) {
        if (t36_rb_bit(rbsp, rlen, &bp, &ovf)) {
            if (t36_rb_bits(rbsp, rlen, &bp, 8u, &ovf) == 255u) (void)t36_rb_bits(rbsp, rlen, &bp, 32u, &ovf);
        }
        if (t36_rb_bit(rbsp, rlen, &bp, &ovf)) (void)t36_rb_bit(rbsp, rlen, &bp, &ovf);
        *out_vst = (int)t36_rb_bit(rbsp, rlen, &bp, &ovf);
        if (*out_vst) {
            (void)t36_rb_bits(rbsp, rlen, &bp, 3u, &ovf);
            *out_fr = (uint8_t)t36_rb_bit(rbsp, rlen, &bp, &ovf);
            if (t36_rb_bit(rbsp, rlen, &bp, &ovf)) {
                *out_cp = (uint8_t)t36_rb_bits(rbsp, rlen, &bp, 8u, &ovf);
                *out_tc = (uint8_t)t36_rb_bits(rbsp, rlen, &bp, 8u, &ovf);
                *out_mc = (uint8_t)t36_rb_bits(rbsp, rlen, &bp, 8u, &ovf);
            }
        }
        if (t36_rb_bit(rbsp, rlen, &bp, &ovf)) { (void)t36_rb_ue(rbsp, rlen, &bp, &ovf); (void)t36_rb_ue(rbsp, rlen, &bp, &ovf); }
        if (t36_rb_bit(rbsp, rlen, &bp, &ovf)) { (void)t36_rb_bits(rbsp, rlen, &bp, 32u, &ovf); (void)t36_rb_bits(rbsp, rlen, &bp, 32u, &ovf); (void)t36_rb_bit(rbsp, rlen, &bp, &ovf); }
        assert(t36_rb_bit(rbsp, rlen, &bp, &ovf) == 0u); /* nal_hrd */
        assert(t36_rb_bit(rbsp, rlen, &bp, &ovf) == 0u); /* vcl_hrd */
        (void)t36_rb_bit(rbsp, rlen, &bp, &ovf);         /* pic_struct */
        *out_br = (int)t36_rb_bit(rbsp, rlen, &bp, &ovf);
        if (*out_br) {
            assert(t36_rb_bit(rbsp, rlen, &bp, &ovf) == 1u); /* motion_vectors_over_pic_boundaries */
            assert(t36_rb_ue(rbsp, rlen, &bp, &ovf) == 0u);  /* max_bytes_per_pic_denom */
            assert(t36_rb_ue(rbsp, rlen, &bp, &ovf) == 0u);  /* max_bits_per_mb_denom */
            *out_mv_h = t36_rb_ue(rbsp, rlen, &bp, &ovf);
            *out_mv_v = t36_rb_ue(rbsp, rlen, &bp, &ovf);
            *out_reord = t36_rb_ue(rbsp, rlen, &bp, &ovf);
            *out_dpb = t36_rb_ue(rbsp, rlen, &bp, &ovf);
        }
    }
    assert(ovf == 0);
}

static void t36_count_nals(const uint8_t *bs, size_t len, int is_hevc,
                           uint32_t *out_sps, uint32_t *out_idr, uint32_t *out_p)
{
    uint32_t s = 0u, id = 0u, p = 0u;
    for (size_t i = 0u; i + 4u < len; i++) {
        if (bs[i] == 0u && bs[i+1] == 0u && bs[i+2] == 0u && bs[i+3] == 1u) {
            if (is_hevc) {
                uint8_t nut = (bs[i+4] >> 1) & 0x3Fu;
                if (nut == 33u) s++;
                else if (nut >= 16u && nut <= 21u) id++;
                else if (nut <= 15u) p++;
            } else {
                uint8_t nut = bs[i+4] & 0x1Fu;
                if (nut == 7u) s++;
                else if (nut == 5u) id++;
                else if (nut >= 1u && nut <= 4u) p++;
            }
        }
    }
    if (out_sps) *out_sps += s;
    if (out_idr) *out_idr += id;
    if (out_p) *out_p += p;
}

static void test_mod04_r3b_t36_browser_bh_visible_h_venc_gop_and_sps_dpb(const char *omx_so)
{
    int base_fds = count_open_fds();

    /* ---- 36A: Multi-resolution AllocateBuffer BufferHandle->height == vis_h + 'DJMD' reserve[4] == slice_h ---- */
    {
        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r3b_t36a");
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
            const char *comp_name;
            uint32_t    w, h;
            int32_t     pix_fmt;
            uint32_t    exp_stride, exp_slice_h, exp_backing_h;
        } k_bh_cases[8] = {
            /* MOD04-R4: All linear decoders use VC9000D PPU0 compact output -> bh.height == reserve[4] ==
             * initial DMTA_KEY_DIJUN_SLICE_H == vis_h, while backing stays align64(align16/8(vis_h))! */
            { "OMX.hisi.video.decoder.avc",  1920u, 1080u, OHOS_PIXEL_FMT_YCBCR_420_SP, 1920u, 1080u, 1088u },
            { "OMX.hisi.video.decoder.hevc", 1920u, 1080u, OHOS_PIXEL_FMT_YCBCR_420_SP, 1920u, 1080u, 1088u },
            { "OMX.hisi.video.decoder.avc",  1440u,  810u, OHOS_PIXEL_FMT_YCBCR_420_SP, 1536u,  810u,  832u },
            { "OMX.hisi.video.decoder.hevc", 1920u,  804u, OHOS_PIXEL_FMT_YCBCR_P010,   3840u,  804u,  832u },
            { "OMX.hisi.video.decoder.avc",  1080u, 1920u, OHOS_PIXEL_FMT_YCBCR_420_SP, 1152u, 1920u, 1920u },
            { "OMX.hisi.video.decoder.avc",  3840u, 2160u, OHOS_PIXEL_FMT_YCBCR_420_SP, 3840u, 2160u, 2176u },
            { "OMX.xring.video.decoder.vp9", 1440u,  810u, OHOS_PIXEL_FMT_YCBCR_420_SP, 1536u,  810u,  832u },
            { "OMX.dijun.video.decoder.av1", 1440u,  810u, OHOS_PIXEL_FMT_YCBCR_420_SP, 1536u,  810u,  832u },
        };

        for (size_t ci = 0u; ci < 8u; ci++) {
            struct mod03_omx_waiter w; memset(&w, 0, sizeof(w));
            pthread_mutex_init(&w.mu, NULL); pthread_cond_init(&w.cv, NULL);
            OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };
            OMX_HANDLETYPE h = NULL;
            assert(pGetHandle(&h, (OMX_STRING)k_bh_cases[ci].comp_name, &w, &cbs) == OMX_ErrorNone);
            OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
            OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
            assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

            OMX_PARAM_PORTDEFINITIONTYPE pd;
            for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
                memset(&pd, 0, sizeof(pd));
                pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
                assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
                pd.video.nFrameWidth = k_bh_cases[ci].w;
                pd.video.nFrameHeight = k_bh_cases[ci].h;
                if (pidx == 1u) {
                    pd.video.eColorFormat = (OMX_U32)k_bh_cases[ci].pix_fmt;
                    pd.nBufferCountActual = 2u;
                }
                assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            }
            OMX_BUFFERHEADERTYPE *oh = NULL;
            assert(comp->AllocateBuffer(h, &oh, 1u, NULL, 0u) == OMX_ErrorNone && oh && oh->pBuffer);
            ohos_buffer_handle_full bh;
            int32_t res[5];
            memcpy(&bh, oh->pBuffer, sizeof(bh));
            memcpy(res, (const uint8_t *)oh->pBuffer + sizeof(bh), sizeof(res));
            assert(bh.width == (int32_t)k_bh_cases[ci].w);
            assert(bh.height == (int32_t)k_bh_cases[ci].h);
            assert(bh.stride == (int32_t)k_bh_cases[ci].exp_stride);
            assert(bh.format == k_bh_cases[ci].pix_fmt);
            assert(bh.reserveFds == 0u && bh.reserveInts == 5u);
            assert((uint32_t)res[0] == 0x444A4D44u && res[1] == 0 && res[2] == 0 && res[3] == 0);
            assert(res[4] == (int32_t)k_bh_cases[ci].exp_slice_h);
            uint32_t exp_res_h = k_bh_cases[ci].exp_backing_h;
            uint64_t exp_px = (uint64_t)k_bh_cases[ci].exp_stride * exp_res_h * 3ULL / 2ULL;
            uint32_t exp_aligned = (uint32_t)((exp_px + 4095ULL) & ~4095ULL);
            assert((uint32_t)bh.size == exp_aligned + 4096u);
            assert(oh->nAllocLen == exp_aligned);

            /* Check DMTA v4 page contains BOTH CROP_RECT={0,0,w,h} AND DIJUN_SLICE_H==exp_slice_h */
            uint8_t pg[4096];
            assert(pread(bh.fd, pg, 4096u, (off_t)(bh.size - 4096)) == 4096);
            uint32_t cnt = 0u;
            memcpy(&cnt, pg + 16u, 4u);
            int got_crop = 0, got_sh = 0;
            for (uint32_t e = 0u; e < cnt && e < 32u; e++) {
                struct { uint32_t key; uint16_t off; uint16_t len; uint32_t flags; } ent;
                memcpy(&ent, pg + 32u + e * 12u, sizeof(ent));
                if (ent.flags == 1u && ent.key == 7u && ent.len == 16u) {
                    uint32_t rect[4];
                    memcpy(rect, pg + 32u + 32u * 12u + ent.off, 16u);
                    assert(rect[0] == 0u && rect[1] == 0u && rect[2] == k_bh_cases[ci].w && rect[3] == k_bh_cases[ci].h);
                    got_crop = 1;
                } else if (ent.flags == 1u && ent.key == 0x444A5348u && ent.len == 4u) {
                    uint32_t sh = 0u;
                    memcpy(&sh, pg + 32u + 32u * 12u + ent.off, 4u);
                    assert(sh == k_bh_cases[ci].exp_slice_h);
                    got_sh = 1;
                }
            }
            assert(got_crop == 1 && got_sh == 1);
            assert(comp->FreeBuffer(h, 1u, oh) == OMX_ErrorNone);
            assert(pFreeHandle(h) == OMX_ErrorNone);
            pthread_cond_destroy(&w.cv); pthread_mutex_destroy(&w.mu);
        }

        /* Verify OMX encoder GOP SetParameter (AVC nPFrames & HEVC keyFrameInterval > 300 clamp) + IntraVOPRefresh */
        {
            struct mod03_omx_waiter w; memset(&w, 0, sizeof(w));
            pthread_mutex_init(&w.mu, NULL); pthread_cond_init(&w.cv, NULL);
            OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };
            OMX_HANDLETYPE eh = NULL;
            assert(pGetHandle(&eh, (OMX_STRING)"OMX.xring.video.encoder.hevc", &w, &cbs) == OMX_ErrorNone);
            OMX_COMPONENTTYPE *ec = (OMX_COMPONENTTYPE *)eh;
            OMX_EXT_CODEC_PARAM_HEVC hp; memset(&hp, 0, sizeof(hp));
            hp.nSize = sizeof(hp); hp.nVersion = 0x01010002u; hp.nPortIndex = 1u;
            hp.profile = 1u; hp.keyFrameInterval = 600u; /* >300 must clamp cleanly instead of being dropped */
            assert(ec->SetParameter(eh, OMX_IndexExtCodecVideoHevc, &hp) == OMX_ErrorNone);
            OMX_CONFIG_INTRAREFRESHVOPTYPE ir; memset(&ir, 0, sizeof(ir));
            ir.nSize = sizeof(ir); ir.nVersion = 0x01010002u; ir.nPortIndex = 1u; ir.IntraRefreshVOP = 1u;
            assert(ec->SetConfig(eh, OMX_IndexConfigVideoIntraVOPRefresh, &ir) == OMX_ErrorNone);
            ir.IntraRefreshVOP = 0u;
            assert(ec->GetConfig(eh, OMX_IndexConfigVideoIntraVOPRefresh, &ir) == OMX_ErrorNone);
            assert(ir.IntraRefreshVOP == 1u);
            assert(pFreeHandle(eh) == OMX_ErrorNone);
            pthread_cond_destroy(&w.cv); pthread_mutex_destroy(&w.mu);
        }

        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    /* ---- 36B & 36C: Silicon-faithful GOP (H.264 & HEVC), level_idc matrix, & real VID SPS re-injection ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        hops.vcenc_init = t36_spy_vcenc_init;
        hops.vcenc_strm_start = t36_spy_vcenc_strm_start;
        hops.vcenc_strm_encode = t36_spy_vcenc_strm_encode;
        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, NULL, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        /* Confirm VCEncPictureCodingType enum matches VeriSilicon libvpuenc.so disassembly */
        assert(DIJUN_VCENC_INTRA_FRAME == 0u);
        assert(DIJUN_VCENC_PREDICTED_FRAME == 1u);
        assert(DIJUN_VCENC_BIDIR_PREDICTED_FRAME == 2u);
        assert(DIJUN_VCENC_NOTCODED_FRAME == 3u);

        /* 36B-1: 60 frames gop=30 H.264 864x1920@60 10.57Mbps -> exact I=2, P=58, SPS=2, level=42! */
        {
            g_t36_hdr_override = NULL; g_t36_hdr_override_len = 0u;
            g_t36_rec_cnt = 0u; g_t36_last_cfg_level = 0u;
            struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
            cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.is_encoder = 1u;
            cr.width = 864u; cr.height = 1920u; cr.fps = 60u;
            cr.bitrate = 10570000u; cr.profile = (30u << 16);
            cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
            assert(g_t36_last_cfg_level == 42u); /* Level 4.2, NOT 5.2! */

            int ifd = -1, ofd = -1;
            uint32_t yuv_sz = 864u * 1920u * 3u / 2u;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, yuv_sz, &ifd, NULL) == 0);
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 262144u, &ofd, NULL) == 0);
            uint8_t *outp = (uint8_t *)mmap(NULL, 262144u, PROT_READ | PROT_WRITE, MAP_SHARED, ofd, 0);
            assert(outp != MAP_FAILED);

            uint32_t sps_cnt = 0u, idr_cnt = 0u, p_cnt = 0u;
            for (uint32_t f = 0u; f < 60u; f++) {
                struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
                pr.width = 864u; pr.height = 1920u; pr.in_bytes_used = yuv_sz; pr.out_capacity = 262144u;
                struct dijun_vpu_process_resp_v2 presp; memset(&presp, 0, sizeof(presp));
                assert(dijun_vpu_hw_process_frame(sess, &pr, ifd, ofd, &presp) == 0);
                int expect_idr = (f == 0u || f == 30u) ? 1 : 0;
                assert(((presp.out_flags & DIJUN_VPU_FLAG_KEYFRAME) != 0u) == (expect_idr != 0));
                assert(g_t36_recs[f].vui_timing == 0u);
                assert(g_t36_recs[f].intra_rate == 30u);
                assert(g_t36_recs[f].hw_next_idr_desync == 0);
                assert(g_t36_recs[f].b_is_idr == (uint32_t)expect_idr);
                assert(g_t36_recs[f].coding_type == (expect_idr ? 0u : 1u));
                assert(g_t36_recs[f].eff_ct == (expect_idr ? 0u : 1u));
                assert(g_t36_recs[f].poc == (expect_idr ? 0 : (int32_t)(f % 30u)));
                t36_count_nals(outp, presp.out_bytes_written, 0, &sps_cnt, &idr_cnt, &p_cnt);
            }
            assert(sps_cnt == 2u && idr_cnt == 2u && p_cnt == 58u);
            /* Flush at mid-GOP (after 10 more frames, total 70 -> flush -> 35 frames):
             * Verify monotonic hw_pic_cnt (NEVER resets to 0 on live vc_inst), time_inc==1,
             * zero libvpuenc.so nextIdrPicCnt desync, and exact post-flush IDRs at {0, 30}! */
            for (uint32_t f = 0u; f < 10u; f++) {
                struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
                pr.width = 864u; pr.height = 1920u; pr.in_bytes_used = yuv_sz; pr.out_capacity = 262144u;
                struct dijun_vpu_process_resp_v2 presp; memset(&presp, 0, sizeof(presp));
                assert(dijun_vpu_hw_process_frame(sess, &pr, ifd, ofd, &presp) == 0);
                assert(g_t36_recs[60u + f].hw_next_idr_desync == 0);
            }
            dijun_vpu_hw_enc_flush(sess);
            uint32_t post_sps = 0u, post_idr = 0u, post_p = 0u;
            for (uint32_t f = 0u; f < 35u; f++) {
                struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
                pr.width = 864u; pr.height = 1920u; pr.in_bytes_used = yuv_sz; pr.out_capacity = 262144u;
                struct dijun_vpu_process_resp_v2 presp; memset(&presp, 0, sizeof(presp));
                assert(dijun_vpu_hw_process_frame(sess, &pr, ifd, ofd, &presp) == 0);
                int expect_idr = (f == 0u || f == 30u) ? 1 : 0;
                const struct t36_enc_frame_rec *rr = &g_t36_recs[70u + f];
                assert(rr->hw_next_idr_desync == 0);
                assert(rr->pic_cnt == 70u + f);
                assert(rr->time_inc == 1u);
                assert(((presp.out_flags & DIJUN_VPU_FLAG_KEYFRAME) != 0u) == (expect_idr != 0));
                assert(rr->b_is_idr == (uint32_t)expect_idr);
                assert(rr->coding_type == (expect_idr ? 0u : 1u));
                assert(rr->poc == (expect_idr ? 0 : (int32_t)(f % 30u)));
                t36_count_nals(outp, presp.out_bytes_written, 0, &post_sps, &post_idr, &post_p);
            }
            assert(post_sps == 2u && post_idr == 2u && post_p == 33u);
            munmap(outp, 262144u); close(ifd); close(ofd);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }

        /* 36B-2: Ad-hoc force_idr at frame 15 (gop=30) on BOTH H.264 & HEVC -> exact IDRs at {0, 15, 45} (I=3, P=57, SPS=3) */
        for (int is_hevc = 0; is_hevc <= 1; is_hevc++) {
            g_t36_hdr_override = NULL; g_t36_hdr_override_len = 0u;
            g_t36_rec_cnt = 0u; g_t36_last_cfg_level = 0u;
            struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
            cr.codec_type = is_hevc ? DIJUN_VPU_CODEC_HEVC : DIJUN_VPU_CODEC_AVC;
            cr.is_encoder = 1u; cr.width = 864u; cr.height = 1920u;
            cr.fps = 60u; cr.bitrate = 10570000u; cr.profile = (30u << 16);
            cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
            assert(g_t36_last_cfg_level == (is_hevc ? 123u : 42u));

            int ifd = -1, ofd = -1;
            uint32_t yuv_sz = 864u * 1920u * 3u / 2u;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, yuv_sz, &ifd, NULL) == 0);
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 262144u, &ofd, NULL) == 0);
            uint8_t *outp = (uint8_t *)mmap(NULL, 262144u, PROT_READ | PROT_WRITE, MAP_SHARED, ofd, 0);
            assert(outp != MAP_FAILED);

            uint32_t sps_cnt = 0u, idr_cnt = 0u, p_cnt = 0u;
            for (uint32_t f = 0u; f < 60u; f++) {
                struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
                pr.width = 864u; pr.height = 1920u; pr.in_bytes_used = yuv_sz; pr.out_capacity = 262144u;
                if (f == 15u) pr.flags = DIJUN_VPU_FLAG_FORCE_IDR;
                struct dijun_vpu_process_resp_v2 presp; memset(&presp, 0, sizeof(presp));
                assert(dijun_vpu_hw_process_frame(sess, &pr, ifd, ofd, &presp) == 0);
                int expect_idr = (f == 0u || f == 15u || f == 45u) ? 1 : 0;
                assert(((presp.out_flags & DIJUN_VPU_FLAG_KEYFRAME) != 0u) == (expect_idr != 0));
                assert(g_t36_recs[f].hw_next_idr_desync == 0);
                assert(g_t36_recs[f].b_is_idr == (uint32_t)expect_idr);
                assert(g_t36_recs[f].coding_type == (expect_idr ? 0u : 1u));
                t36_count_nals(outp, presp.out_bytes_written, is_hevc, &sps_cnt, &idr_cnt, &p_cnt);
            }
            assert(sps_cnt == 3u && idr_cnt == 3u && p_cnt == 57u);
            munmap(outp, 262144u); close(ifd); close(ofd);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }

        /* 36C-1: ITU-T level_idc auto-selection matrix across H.264 & HEVC (incl. bitrate==0 default clamp!) */
        static const struct {
            uint32_t codec, w, h, fps, br, exp_lvl;
        } k_lvl_cases[] = {
            { DIJUN_VPU_CODEC_AVC,   864u, 1920u, 60u,  10570000u,  42u },
            { DIJUN_VPU_CODEC_AVC,  1920u, 1080u, 30u,  12000000u,  41u },
            { DIJUN_VPU_CODEC_AVC,  1920u, 1080u, 60u,  24000000u,  42u },
            { DIJUN_VPU_CODEC_AVC,  1440u, 3200u, 60u,  24000000u,  52u },
            { DIJUN_VPU_CODEC_AVC,  3840u, 2160u, 30u,  40000000u,  51u },
            { DIJUN_VPU_CODEC_AVC,  3840u, 2160u, 60u,  80000000u,  52u },
            { DIJUN_VPU_CODEC_AVC,  7680u, 4320u, 30u, 120000000u,  60u },
            { DIJUN_VPU_CODEC_AVC,  7680u, 4320u, 60u, 240000000u,  61u },
            { DIJUN_VPU_CODEC_HEVC,  864u, 1920u, 60u,  10570000u, 123u },
            { DIJUN_VPU_CODEC_HEVC, 1440u, 3200u, 60u,  24000000u, 153u }, /* ITU-T L5.1 (NOT over-declared 6.0!) */
            { DIJUN_VPU_CODEC_HEVC, 3840u, 2160u, 30u,  40000000u, 153u },
            { DIJUN_VPU_CODEC_HEVC, 3840u, 2160u, 60u,  50000000u, 156u },
            { DIJUN_VPU_CODEC_HEVC, 3840u, 2160u, 30u,         0u, 153u }, /* default 35M -> L5.1 (not 25M L5.0!) */
            { DIJUN_VPU_CODEC_HEVC, 3840u, 2160u, 60u,         0u, 156u }, /* default 45M -> L5.2 (not 40M L5.1!) */
            { DIJUN_VPU_CODEC_HEVC, 7680u, 4320u, 30u,  60000000u, 180u },
            { DIJUN_VPU_CODEC_HEVC, 7680u, 4320u, 30u,         0u, 183u }, /* default 80M -> L6.1 (not 60M L6.0!) */
            { DIJUN_VPU_CODEC_HEVC, 7680u, 4320u, 60u, 120000000u, 183u },
            { DIJUN_VPU_CODEC_HEVC, 4096u, 2304u, 30u,  40000000u, 180u }, /* 9.44MP > 8.91MP L5.2 -> L6.0 */
        };
        for (size_t li = 0u; li < sizeof(k_lvl_cases) / sizeof(k_lvl_cases[0]); li++) {
            g_t36_last_cfg_level = 0u;
            struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
            cr.codec_type = k_lvl_cases[li].codec; cr.is_encoder = 1u;
            cr.width = k_lvl_cases[li].w; cr.height = k_lvl_cases[li].h;
            cr.fps = k_lvl_cases[li].fps; cr.bitrate = k_lvl_cases[li].br;
            if (li == 0u) cr.profile = (600u << 16); /* Verify >300 clamps to 300 instead of resetting to fps */
            cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);
            if (li == 0u) assert(sess->gop == 300u);
            assert(g_t36_last_cfg_level == k_lvl_cases[li].exp_lvl);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }

        /* 36C-2: Feed EXACT raw VID_1796359819_006.mp4 SPS+PPS through real inject_vui_into_stream_hdr
         *        for BOTH RGB32 BT.709 and plain SDR NV12 -> verify bitstream_restriction=1, reorder=0, dpb=1! */
        static const uint8_t k_real_vid_hdr[] = {
            0x00, 0x00, 0x00, 0x01,
            0x27, 0x64, 0x00, 0x2a, 0xac, 0x13, 0x1a, 0xa0,
            0xd8, 0x0f, 0x1a, 0x6a, 0x02, 0x02, 0x02, 0x04,
            0x00, 0x00, 0x00, 0x01, 0x28, 0xee, 0x3c, 0xb0
        };
        g_t36_hdr_override = k_real_vid_hdr;
        g_t36_hdr_override_len = (uint32_t)sizeof(k_real_vid_hdr);
        for (int is_rgb = 0; is_rgb <= 1; is_rgb++) {
            struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
            cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.is_encoder = 1u;
            cr.width = 864u; cr.height = 1920u; cr.fps = 60u; cr.bitrate = 10570000u;
            cr.color_format = is_rgb ? DIJUN_VPU_FMT_RGBA8888 : DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0);
            uint32_t in_sz = is_rgb ? (864u * 4u * 1920u) : (864u * 1920u * 3u / 2u);
            int ifd = -1, ofd = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, in_sz, &ifd, NULL) == 0);
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 262144u, &ofd, NULL) == 0);
            uint8_t *outp = (uint8_t *)mmap(NULL, 262144u, PROT_READ | PROT_WRITE, MAP_SHARED, ofd, 0);
            assert(outp != MAP_FAILED);
            struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
            pr.width = 864u; pr.height = 1920u; pr.in_bytes_used = in_sz; pr.out_capacity = 262144u;
            pr.reserved = 0x80000000u | (cr.color_format << 24) | (is_rgb ? (864u * 4u) : 864u);
            struct dijun_vpu_process_resp_v2 presp; memset(&presp, 0, sizeof(presp));
            assert(dijun_vpu_hw_process_frame(sess, &pr, ifd, ofd, &presp) == 0);

            uint8_t lvl = 0u, cp = 0u, tc = 0u, mc = 0u, fr = 9u;
            int vui = 0, vst = 0, br = 0;
            uint32_t mv_h = 0u, mv_v = 0u, reord = 99u, dpb = 99u;
            t36_parse_avc_sps_vui_and_dpb(outp, presp.out_bytes_written,
                                          &lvl, &vui, &vst, &cp, &tc, &mc, &fr,
                                          &br, &mv_h, &mv_v, &reord, &dpb);
            assert(lvl == 42u && vui == 1 && br == 1);
            assert(mv_h == 15u && mv_v == 15u && reord == 0u && dpb == 1u);
            if (is_rgb) {
                assert(vst == 1 && cp == 1u && tc == 1u && mc == 1u && fr == 0u);
            } else {
                assert(vst == 0);
            }
            munmap(outp, 262144u); close(ifd); close(ofd);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }
        g_t36_hdr_override = NULL; g_t36_hdr_override_len = 0u;

        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    assert(count_open_fds() == base_fds);
    printf("PASS [MOD04-R3B-T36] 8-case BufferHandle vis_h+'DJMD' reserve[4]+DMTA (compact vis_h) + Stateful Silicon GOP(I=2/P=58, force_idr@15->{0,15,45}, mid-GOP flush monotonic pic_cnt/time_inc) + 18-case level_idc (incl. br=0 & gop>300 clamp) + real VID SPS DPB=1 & EPB (fd_delta=0)\n");
}

/* ============================================================================
 * MOD04-R4-T37: Silicon-Accurate VC9000D PPU0 Compact Crop Contract
 *   Mirrors OS4 libvpudec.so disassembly (CheckPpUnitConfig @ 0x65064..0x667c8,
 *   CalcPpUnitBufferSize @ 0x6f424, SwSetPpOutAddr @ 0x5f5a4, BackUpPpOutInfo @ 0x71480):
 *   - 37A: 6 non-16-aligned AVC/HEVC 8-bit/P010 resolutions + non-zero crop_x/y
 *          (verifies exact +0x040..0x054 regs, compact need_sz, zero double-crop,
 *           and real DMA-BUF UV byte offset at stride * vis_h)
 *   - 37B: Negative/boundary guards: AFBC, interlaced, odd crop, <48px, VP9/AV1
 *          untouched, vcdec_set_info fail-safe retry, recal_ext_stride preserves crop,
 *          flush clears crop cleanly
 *   - 37C: OMX E2E (1920x1080 browser, 1280x536 rp2, 1920x804 P010 rp3, + interlaced
 *          uncropped fallback DMTA dynamic override) with real CPU pread UV check!
 * ============================================================================ */
struct mod04_t37_state {
    pthread_mutex_t mu;
    uint32_t seq_w, seq_h;
    uint32_t seq_cx, seq_cy, seq_cw, seq_ch;
    uint32_t seq_interlaced;
    int      fail_crop_once;
    int      hold_until_flush;
    int      use_pic_dims;
    uint32_t pic_sw, pic_sh, pic_cx, pic_cy, pic_cw, pic_ch, pic_pw, pic_ph;
    uint32_t set_info_calls;
    uint32_t last_crop_en, last_crop_user;
    uint32_t last_crop_x, last_crop_y, last_crop_w, last_crop_h;
    uint32_t last_ystride, last_cstride, last_pp_comp;
    uint64_t last_buf_need_sz;
    int      write_pattern;
    uint8_t  y_tag, u_tag, v_tag;
    int      ext_fd_map_cnt;
    struct { uint64_t iova; int fd; uint32_t size; } ext_fds[64];
    int    (*orig_ioctl)(int, unsigned long, void *);
};
static struct mod04_t37_state g_t37;

static void t37_reset(uint32_t sw, uint32_t sh,
                      uint32_t cx, uint32_t cy, uint32_t cw, uint32_t ch,
                      uint32_t inter)
{
    pthread_mutex_lock(&g_t37.mu);
    g_t37.seq_w = sw; g_t37.seq_h = sh;
    g_t37.seq_cx = cx; g_t37.seq_cy = cy; g_t37.seq_cw = cw; g_t37.seq_ch = ch;
    g_t37.seq_interlaced = inter;
    g_t37.fail_crop_once = 0;
    g_t37.hold_until_flush = 0;
    g_t37.use_pic_dims = 0;
    g_t37.pic_sw = g_t37.pic_sh = g_t37.pic_cx = g_t37.pic_cy = 0u;
    g_t37.pic_cw = g_t37.pic_ch = g_t37.pic_pw = g_t37.pic_ph = 0u;
    g_t37.set_info_calls = 0u;
    g_t37.last_crop_en = g_t37.last_crop_user = 0u;
    g_t37.last_crop_x = g_t37.last_crop_y = g_t37.last_crop_w = g_t37.last_crop_h = 0u;
    g_t37.last_ystride = g_t37.last_cstride = g_t37.last_pp_comp = 0u;
    g_t37.last_buf_need_sz = 0ULL;
    g_t37.write_pattern = 0;
    g_t37.y_tag = 0x5Au; g_t37.u_tag = 0xA5u; g_t37.v_tag = 0x3Cu;
    g_t37.ext_fd_map_cnt = 0;
    pthread_mutex_unlock(&g_t37.mu);
}

static int t37_wrap_ioctl(int fd, unsigned long req, void *arg)
{
    int rc = g_t37.orig_ioctl(fd, req, arg);
    if (rc == 0 && req == DIJUN_VPU_MEMMAP_IOVA && arg) {
        const struct dijun_vpu_dma_buf *m = (const struct dijun_vpu_dma_buf *)arg;
        if (m->flag == DIJUN_VPU_MEMMAP_FLAG_DEC && m->fd >= 0 && m->iova != 0u) {
            struct stat st;
            uint32_t fsz = (fstat(m->fd, &st) == 0 && st.st_size > 0) ? (uint32_t)st.st_size : 0u;
            pthread_mutex_lock(&g_t37.mu);
            int found = 0;
            for (int i = 0; i < g_t37.ext_fd_map_cnt; i++) {
                if (g_t37.ext_fds[i].iova == m->iova) {
                    g_t37.ext_fds[i].fd = m->fd;
                    g_t37.ext_fds[i].size = fsz;
                    found = 1;
                    break;
                }
            }
            if (!found && g_t37.ext_fd_map_cnt < 64) {
                g_t37.ext_fds[g_t37.ext_fd_map_cnt].iova = m->iova;
                g_t37.ext_fds[g_t37.ext_fd_map_cnt].fd = m->fd;
                g_t37.ext_fds[g_t37.ext_fd_map_cnt].size = fsz;
                g_t37.ext_fd_map_cnt++;
            }
            pthread_mutex_unlock(&g_t37.mu);
        }
    }
    return rc;
}

static int32_t t37_wrap_get_info(void *inst, void *info)
{
    int32_t rc = mock_vcdec_get_info(inst, info);
    if (rc == 0 && info) {
        pthread_mutex_lock(&g_t37.mu);
        uint8_t *p = (uint8_t *)info;
        memcpy(p + 0x18u, &g_t37.seq_w, 4u);
        memcpy(p + 0x1cu, &g_t37.seq_h, 4u);
        memcpy(p + 0x54u, &g_t37.seq_cx, 4u);
        memcpy(p + 0x58u, &g_t37.seq_cw, 4u);
        memcpy(p + 0x5cu, &g_t37.seq_cy, 4u);
        memcpy(p + 0x60u, &g_t37.seq_ch, 4u);
        memcpy(p + DIJUN_VCDEC_SEQ_OFF_INTERLACED, &g_t37.seq_interlaced, 4u);
        pthread_mutex_unlock(&g_t37.mu);
    }
    return rc;
}

static int32_t t37_wrap_set_info(void *inst, const void *cfg_ptr)
{
    const uint8_t *sc = (const uint8_t *)cfg_ptr;
    uint32_t cen = 0u, cuser = 0u, cx = 0u, cy = 0u, cw = 0u, ch = 0u;
    uint32_t ys = 0u, cs = 0u, comp = 0u;
    memcpy(&cen, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_EN, 4u);
    memcpy(&cuser, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_USER, 4u);
    memcpy(&cx, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_X, 4u);
    memcpy(&cy, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_Y, 4u);
    memcpy(&cw, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_W, 4u);
    memcpy(&ch, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_H, 4u);
    memcpy(&ys, sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
    memcpy(&cs, sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, 4u);
    memcpy(&comp, sc + DIJUN_VCDEC_SET_OFF_PPU0_COMP, 4u);

    pthread_mutex_lock(&g_t37.mu);
    g_t37.set_info_calls++;
    g_t37.last_crop_en = cen;
    g_t37.last_crop_user = cuser;
    g_t37.last_crop_x = cx;
    g_t37.last_crop_y = cy;
    g_t37.last_crop_w = cw;
    g_t37.last_crop_h = ch;
    g_t37.last_ystride = ys;
    g_t37.last_cstride = cs;
    g_t37.last_pp_comp = comp;
    uint32_t sw = g_t37.seq_w, sh = g_t37.seq_h, inter = g_t37.seq_interlaced;
    int reject_once = (cen && g_t37.fail_crop_once) ? 1 : 0;
    if (reject_once) g_t37.fail_crop_once = 0;
    pthread_mutex_unlock(&g_t37.mu);

    if (reject_once) return DIJUN_VCDEC_PARAM_ERROR;
    /* Mirror libvpudec.so::CheckPpUnitConfig @ 0x65fa8..0x667c8 */
    if (cen) {
        if (comp || inter) return DIJUN_VCDEC_PARAM_ERROR;
        if (((cx | cy | cw | ch) & 1u) != 0u) return DIJUN_VCDEC_PARAM_ERROR;
        if (cw < 48u || ch < 48u || cx + cw > sw || cy + ch > sh) return DIJUN_VCDEC_PARAM_ERROR;
    }
    return mock_vcdec_set_info(inst, cfg_ptr);
}

static int32_t t37_wrap_get_buf_info(void *inst, void *buf_info)
{
    int32_t rc = mock_vcdec_get_buf_info(inst, buf_info);
    if (rc == 0 && buf_info) {
        struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;
        pthread_mutex_lock(&g_t37.mu);
        uint32_t out_w = (g_t37.last_crop_en && !g_t37.last_pp_comp) ? g_t37.last_crop_w : g_t37.seq_w;
        uint32_t out_h = (g_t37.last_crop_en && !g_t37.last_pp_comp) ? g_t37.last_crop_h : g_t37.seq_h;
        uint32_t bpp = di->pp_out_p010 ? 2u : 1u;
        uint32_t sb = g_t37.last_ystride ? g_t37.last_ystride : (((out_w * bpp) + 63u) & ~63u);
        uint64_t need_sz = (uint64_t)sb * (uint64_t)out_h + (uint64_t)sb * (uint64_t)((out_h + 1u) >> 1);
        g_t37.last_buf_need_sz = need_sz;
        pthread_mutex_unlock(&g_t37.mu);
        memcpy((uint8_t *)buf_info + 0x00u, &need_sz, 8u);
    }
    return rc;
}

static int32_t t37_wrap_next_pic(void *inst, void *pic_ptr, uint32_t eos)
{
    pthread_mutex_lock(&g_t37.mu);
    int hold = g_t37.hold_until_flush;
    pthread_mutex_unlock(&g_t37.mu);
    if (hold && eos == 0u) {
        return DIJUN_VCDEC_OK;
    }
    int32_t rc = mock_vcdec_next_picture(inst, pic_ptr, eos);
    if (rc == DIJUN_VCDEC_PIC_RDY && pic_ptr) {
        uint8_t *p = (uint8_t *)pic_ptr;
        pthread_mutex_lock(&g_t37.mu);
        uint32_t sw = g_t37.use_pic_dims ? g_t37.pic_sw : g_t37.seq_w;
        uint32_t sh = g_t37.use_pic_dims ? g_t37.pic_sh : g_t37.seq_h;
        uint32_t scx = g_t37.use_pic_dims ? g_t37.pic_cx : g_t37.seq_cx;
        uint32_t scy = g_t37.use_pic_dims ? g_t37.pic_cy : g_t37.seq_cy;
        uint32_t scw = g_t37.use_pic_dims ? g_t37.pic_cw : g_t37.seq_cw;
        uint32_t sch = g_t37.use_pic_dims ? g_t37.pic_ch : g_t37.seq_ch;
        uint32_t cen = g_t37.last_crop_en && !g_t37.last_pp_comp;
        uint32_t pw = g_t37.use_pic_dims ? g_t37.pic_pw : (cen ? g_t37.last_crop_w : sw);
        uint32_t ph = g_t37.use_pic_dims ? g_t37.pic_ph : (cen ? g_t37.last_crop_h : sh);
        uint32_t sb = g_t37.last_ystride;
        int wpat = g_t37.write_pattern;
        uint8_t ytag = g_t37.y_tag, utag = g_t37.u_tag, vtag = g_t37.v_tag;
        uint64_t luma_ba = 0u;
        memcpy(&luma_ba, p + DIJUN_VCDEC_PIC_OFF_LUMA_BA, 8u);
        int match_fd = -1;
        uint32_t match_sz = 0u;
        for (int i = 0; i < g_t37.ext_fd_map_cnt; i++) {
            if (g_t37.ext_fds[i].iova == luma_ba) {
                match_fd = g_t37.ext_fds[i].fd;
                match_sz = g_t37.ext_fds[i].size;
                break;
            }
        }
        pthread_mutex_unlock(&g_t37.mu);

        if (sb == 0u) memcpy(&sb, p + DIJUN_VCDEC_PIC_OFF_STRIDE, 4u);
        uint64_t chroma_ba = luma_ba + (uint64_t)sb * (uint64_t)ph;
        /* Mirror real libvpudec.so BackUpPpOutInfo @ 0x71480:
         * PPU0 reports cropped out_w/out_h & compact chroma_ba, while sequence-level
         * crop_params at +0x5c..0x68 may still carry the original SPS crop_x/y! */
        memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_W, &sw, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_SEQ_H, &sh, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_X, &scx, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_W, &scw, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_Y, &scy, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_H, &sch, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_WIDTH, &pw, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_HEIGHT, &ph, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE, &sb, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_STRIDE_CH, &sb, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CHROMA_BA, &chroma_ba, 8u);

        if (wpat && match_fd >= 0 && sb > 0u) {
            size_t uv_off = (size_t)sb * (size_t)ph;
            uint8_t yrow[64], uvrow[64];
            memset(yrow, ytag, sizeof(yrow));
            for (size_t k = 0u; k < sizeof(uvrow); k += 2u) {
                uvrow[k] = utag;
                uvrow[k + 1u] = vtag;
            }
            if (uv_off >= sizeof(yrow) && uv_off + sizeof(uvrow) <= match_sz) {
                (void)pwrite(match_fd, yrow, sizeof(yrow), 0);
                (void)pwrite(match_fd, yrow, sizeof(yrow), (off_t)(uv_off - sb));
                (void)pwrite(match_fd, uvrow, sizeof(uvrow), (off_t)uv_off);
            }
        }
    }
    return rc;
}

static void test_mod04_r4_t37_ppu0_compact_crop_and_cpu_uv_contract(const char *omx_so)
{
    int base_fds = count_open_fds();
    pthread_mutex_init(&g_t37.mu, NULL);

    /* ---- 37A: 6 non-16-aligned AVC/HEVC 8-bit & P010 resolutions + non-zero crop_x/y ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        g_t37.orig_ioctl = sops.ioctl_fn;
        sops.ioctl_fn = t37_wrap_ioctl;
        hops.vcdec_get_info = t37_wrap_get_info;
        hops.vcdec_set_info = t37_wrap_set_info;
        hops.vcdec_get_buf_info = t37_wrap_get_buf_info;
        hops.vcdec_next_picture = t37_wrap_next_pic;

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3p3_log_cb, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        static const struct {
            uint32_t codec, fmt, bd;
            uint32_t sw, sh, cx, cy, cw, ch;
            uint32_t ext_sb;
            uint64_t exp_need_sz;
        } k_37a[7] = {
            { DIJUN_VPU_CODEC_AVC,  DIJUN_VPU_FMT_NV12,  8u, 1920u, 1088u, 0u, 0u, 1920u, 1080u, 1920u, 3110400ULL },
            { DIJUN_VPU_CODEC_AVC,  DIJUN_VPU_FMT_NV12,  8u, 1280u,  544u, 0u, 0u, 1280u,  536u, 1280u, 1029120ULL },
            { DIJUN_VPU_CODEC_AVC,  DIJUN_VPU_FMT_NV12,  8u, 1440u,  816u, 0u, 0u, 1440u,  810u, 1536u, 1866240ULL },
            { DIJUN_VPU_CODEC_AVC,  DIJUN_VPU_FMT_NV12,  8u, 1088u, 1920u, 0u, 0u, 1080u, 1920u, 1152u, 3317760ULL },
            { DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u, 1920u,  808u, 0u, 0u, 1920u,  804u, 3840u, 4631040ULL },
            { DIJUN_VPU_CODEC_HEVC, DIJUN_VPU_FMT_P010, 10u, 1440u,  816u, 0u, 0u, 1440u,  810u, 2944u, 3576960ULL },
            /* Non-zero crop_x/y: verifies PPU0 crop (4,4,1272,536) AND zero double-crop! */
            { DIJUN_VPU_CODEC_AVC,  DIJUN_VPU_FMT_NV12,  8u, 1280u,  544u, 4u, 4u, 1272u,  536u, 1280u, 1029120ULL },
        };

        for (size_t ci = 0u; ci < 7u; ci++) {
            t37_reset(k_37a[ci].sw, k_37a[ci].sh,
                      k_37a[ci].cx, k_37a[ci].cy, k_37a[ci].cw, k_37a[ci].ch, 0u);
            g_t37.write_pattern = 1;
            g_t37.u_tag = (uint8_t)(0xB0u + ci);
            g_t37.v_tag = (uint8_t)(0x40u + ci);

            struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
            cr.codec_type = k_37a[ci].codec;
            cr.width = k_37a[ci].cw; cr.height = k_37a[ci].ch; cr.fps = 30u;
            cr.color_format = k_37a[ci].fmt; cr.bit_depth = k_37a[ci].bd;
            cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0 && sess != NULL);

            uint32_t backing_h = (k_37a[ci].sh + 63u) & ~63u;
            uint32_t sz = (k_37a[ci].ext_sb * backing_h * 3u / 2u + 4095u) & ~4095u;
            int out_fds[4] = { -1, -1, -1, -1 };
            for (int i = 0; i < 4; i++) {
                assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz + 4096u, &out_fds[i], NULL) == 0);
                struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
                rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
                rr.stride_bytes = k_37a[ci].ext_sb; rr.chroma_stride = k_37a[ci].ext_sb;
                rr.slice_height = k_37a[ci].ch; rr.color_format = k_37a[ci].fmt;
                assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
            }

            uint8_t au[128]; size_t au_len = 0u;
            mod03_write_djv2_au(au, sizeof(au), k_37a[ci].codec, k_37a[ci].cw, k_37a[ci].ch, &au_len);
            int in_fd = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);

            struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
            pr.width = k_37a[ci].cw; pr.height = k_37a[ci].ch;
            pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 10000;
            struct dijun_vpu_process_resp_v2 resp;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
            assert(resp.out_bytes_written > 0u);
            assert(g_t37.last_crop_en == 1u && g_t37.last_crop_user == 1u);
            assert(g_t37.last_crop_x == k_37a[ci].cx && g_t37.last_crop_y == k_37a[ci].cy);
            assert(g_t37.last_crop_w == k_37a[ci].cw && g_t37.last_crop_h == k_37a[ci].ch);
            assert(g_t37.last_buf_need_sz == k_37a[ci].exp_need_sz);
            assert(resp.out_width == k_37a[ci].cw && resp.out_height == k_37a[ci].ch);
            assert(resp.out_stride_bytes == k_37a[ci].ext_sb);
            assert(resp.out_slice_height == k_37a[ci].ch);
            /* Zero double-crop: crop_x/y MUST be 0 once PPU0 already cropped! */
            assert(resp.crop_x == 0u && resp.crop_y == 0u &&
                   resp.crop_w == k_37a[ci].cw && resp.crop_h == k_37a[ci].ch);

            /* Verify actual DMA-BUF UV bytes sit at EXACT compact offset stride * vis_h! */
            assert(resp.out_buf_id >= 1u && resp.out_buf_id <= 4u);
            int fd_hit = out_fds[resp.out_buf_id - 1u];
            uint8_t uv_chk[4] = { 0 };
            off_t uv_off = (off_t)((size_t)k_37a[ci].ext_sb * (size_t)k_37a[ci].ch);
            assert(pread(fd_hit, uv_chk, sizeof(uv_chk), uv_off) == (ssize_t)sizeof(uv_chk));
            assert(uv_chk[0] == g_t37.u_tag && uv_chk[1] == g_t37.v_tag &&
                   uv_chk[2] == g_t37.u_tag && uv_chk[3] == g_t37.v_tag);

            assert(dijun_vpu_hw_return_out_buf(sess, resp.out_pool_gen, resp.out_buf_id) == 0);
            close(in_fd);
            for (int i = 0; i < 4; i++) close(out_fds[i]);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }

        /* ---- 37B: Boundary & negative guards ---- */
        /* 37B.1 AFBC (1920x1088->1080): crop MUST be disabled (0) */
        {
            t37_reset(1920u, 1088u, 0u, 0u, 1920u, 1080u, 0u);
            struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
            cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.width = 1920u; cr.height = 1080u;
            cr.fps = 30u; cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
            cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE | DIJUN_VPU_FLAG_AFBC_OUT;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0);
            uint32_t afbc_sz = (uint32_t)dijun_vpu_calc_afbc_min_bytes(1920u, 1088u, 0, NULL, NULL);
            int out_fds[4] = { -1, -1, -1, -1 };
            for (int i = 0; i < 4; i++) {
                assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, afbc_sz + 4096u, &out_fds[i], NULL) == 0);
                struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
                rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = afbc_sz;
                rr.stride_bytes = 1920u; rr.chroma_stride = 1920u; rr.slice_height = 1088u;
                rr.color_format = DIJUN_VPU_FMT_NV12; rr.flags = DIJUN_VPU_FLAG_AFBC_OUT;
                assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
            }
            uint8_t au[128]; size_t au_len = 0u;
            mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1920u, 1080u, &au_len);
            int in_fd = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
            struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
            pr.width = 1920u; pr.height = 1080u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 10000;
            struct dijun_vpu_process_resp_v2 resp;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
            assert(g_t37.last_pp_comp == 1u && g_t37.last_crop_en == 0u && sess->hw_dec_ppu_crop_active == 0u);
            assert(dijun_vpu_hw_return_out_buf(sess, resp.out_pool_gen, resp.out_buf_id) == 0);
            close(in_fd);
            for (int i = 0; i < 4; i++) close(out_fds[i]);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }

        /* 37B.2..5: Interlaced, odd crop, <48px, VP9, AV1 -> PPU0 crop MUST stay 0! */
        static const struct {
            uint32_t codec, sw, sh, cx, cy, cw, ch, inter, nbufs;
        } k_37b_no_crop[5] = {
            { DIJUN_VPU_CODEC_AVC, 1920u, 1088u, 0u, 0u, 1920u, 1080u, 1u,  4u }, /* interlaced */
            { DIJUN_VPU_CODEC_AVC, 1280u,  544u, 0u, 0u, 1280u,  535u, 0u,  4u }, /* odd crop_h */
            { DIJUN_VPU_CODEC_AVC,   64u,   64u, 0u, 0u,   32u,   32u, 0u,  4u }, /* < 48px */
            { DIJUN_VPU_CODEC_VP9, 1440u,  816u, 0u, 0u, 1440u,  810u, 0u, 10u }, /* VP9 untouched */
            { DIJUN_VPU_CODEC_AV1, 1440u,  816u, 0u, 0u, 1440u,  810u, 0u, 10u }, /* AV1 untouched */
        };
        for (size_t ci = 0u; ci < 5u; ci++) {
            t37_reset(k_37b_no_crop[ci].sw, k_37b_no_crop[ci].sh,
                      k_37b_no_crop[ci].cx, k_37b_no_crop[ci].cy,
                      k_37b_no_crop[ci].cw, k_37b_no_crop[ci].ch,
                      k_37b_no_crop[ci].inter);
            struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
            cr.codec_type = k_37b_no_crop[ci].codec;
            cr.width = k_37b_no_crop[ci].cw; cr.height = k_37b_no_crop[ci].ch;
            cr.fps = 30u; cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
            cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0);
            uint32_t sb = dijun_vpu_aligned_stride_bytes(k_37b_no_crop[ci].sw, DIJUN_VPU_FMT_NV12);
            uint32_t sz = (sb * ((k_37b_no_crop[ci].sh + 63u) & ~63u) * 3u / 2u + 4095u) & ~4095u;
            int out_fds[12];
            for (uint32_t i = 0u; i < k_37b_no_crop[ci].nbufs; i++) {
                assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz + 4096u, &out_fds[i], NULL) == 0);
                struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
                rr.pool_gen = 1u; rr.buf_id = i + 1u; rr.size = sz;
                rr.stride_bytes = sb; rr.chroma_stride = sb;
                rr.slice_height = k_37b_no_crop[ci].sh; rr.color_format = DIJUN_VPU_FMT_NV12;
                assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
            }
            uint8_t au[2048]; size_t au_len = 0u;
            if (k_37b_no_crop[ci].codec == DIJUN_VPU_CODEC_AV1) {
                assert(sizeof(k_dijun_vec_av1_256x144) <= sizeof(au));
                memcpy(au, k_dijun_vec_av1_256x144, sizeof(k_dijun_vec_av1_256x144));
                au_len = sizeof(k_dijun_vec_av1_256x144);
            } else {
                mod03_write_djv2_au(au, sizeof(au), k_37b_no_crop[ci].codec,
                                    k_37b_no_crop[ci].cw, k_37b_no_crop[ci].ch, &au_len);
            }
            int in_fd = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
            struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
            pr.width = k_37b_no_crop[ci].cw; pr.height = k_37b_no_crop[ci].ch;
            pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 10000;
            struct dijun_vpu_process_resp_v2 resp;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
            assert(g_t37.last_crop_en == 0u && sess->hw_dec_ppu_crop_active == 0u);
            assert(resp.out_slice_height == k_37b_no_crop[ci].sh);
            assert(dijun_vpu_hw_return_out_buf(sess, resp.out_pool_gen, resp.out_buf_id) == 0);
            close(in_fd);
            for (uint32_t i = 0u; i < k_37b_no_crop[ci].nbufs; i++) close(out_fds[i]);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }

        /* 37B.6 Fail-Safe retry on vcdec_set_info crop reject + 37B.7 recal_ext_stride preserves crop + 37B.8 flush clears crop */
        {
            /* 37B.6: reject crop once -> must retry uncropped and succeed with 0 errors */
            t37_reset(1280u, 544u, 0u, 0u, 1280u, 536u, 0u);
            g_t37.fail_crop_once = 1;
            struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
            cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.width = 1280u; cr.height = 536u;
            cr.fps = 30u; cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
            cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0);
            uint32_t sz = (1280u * 576u * 3u / 2u + 4095u) & ~4095u;
            int out_fds[4];
            for (int i = 0; i < 4; i++) {
                assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz + 4096u, &out_fds[i], NULL) == 0);
                struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
                rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz;
                rr.stride_bytes = 1280u; rr.chroma_stride = 1280u; rr.slice_height = 536u;
                rr.color_format = DIJUN_VPU_FMT_NV12;
                assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
            }
            uint8_t au[128]; size_t au_len = 0u;
            mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1280u, 536u, &au_len);
            int in_fd = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
            struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
            pr.width = 1280u; pr.height = 536u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 10000;
            struct dijun_vpu_process_resp_v2 resp;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
            assert(g_t37.set_info_calls == 2u && g_t37.last_crop_en == 0u &&
                   sess->hw_dec_ppu_crop_active == 0u && resp.out_slice_height == 544u);
            assert(dijun_vpu_hw_return_out_buf(sess, resp.out_pool_gen, resp.out_buf_id) == 0);

            /* 37B.7 & 37B.8: Flush -> new 1440x810 crop -> recal_ext_stride 1472->1536 preserves crop -> flush to 1280x720 clears crop! */
            assert(dijun_vpu_hw_flush(sess, 0xFFFFFFFFu) == 0);
            assert(sess->hw_dec_ppu_crop_active == 0u && sess->hw_dec_crop_w == 0u);
            close(in_fd);
            for (int i = 0; i < 4; i++) close(out_fds[i]);
            dijun_vpu_hw_session_destroy(&hw, sess);

            t37_reset(1440u, 816u, 0u, 0u, 1440u, 810u, 0u);
            cr.width = 1440u; cr.height = 810u;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0);
            uint32_t sz1536 = (1536u * 832u * 3u / 2u + 4095u) & ~4095u;
            for (int i = 0; i < 4; i++) {
                assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz1536 + 4096u, &out_fds[i], NULL) == 0);
                struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
                rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz1536;
                rr.stride_bytes = 1472u; rr.chroma_stride = 1472u; rr.slice_height = 810u;
                rr.color_format = DIJUN_VPU_FMT_NV12;
                assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
            }
            mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1440u, 810u, &au_len);
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
            pr.width = 1440u; pr.height = 810u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 10000;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
            assert(g_t37.last_ystride == 1472u && g_t37.last_crop_en == 1u && g_t37.last_crop_h == 810u);
            assert(dijun_vpu_hw_return_out_buf(sess, resp.out_pool_gen, resp.out_buf_id) == 0);

            /* Realistic pool_gen=2 reconfig (stride 1472 -> 1536): exercises reset_iq + ext_defer_feed +
             * maybe_recal_ext_stride_before_decode -> MUST preserve PPU0 compact crop 1440x810! */
            assert(dijun_vpu_hw_unreg_out_pool(sess, 1u) == 4);
            for (int i = 0; i < 4; i++) {
                struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
                rr.pool_gen = 2u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz1536;
                rr.stride_bytes = 1536u; rr.chroma_stride = 1536u; rr.slice_height = 810u;
                rr.color_format = DIJUN_VPU_FMT_NV12;
                assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds[i]) == 0);
            }
            pr.timestamp_us = 20000;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
            assert(resp.out_bytes_written > 0u);
            assert(g_t37.last_ystride == 1536u && g_t37.last_crop_en == 1u &&
                   g_t37.last_crop_w == 1440u && g_t37.last_crop_h == 810u);
            assert(g_t37.last_buf_need_sz == 1866240ULL);
            assert(resp.out_stride_bytes == 1536u && resp.out_slice_height == 810u);
            assert(dijun_vpu_hw_return_out_buf(sess, resp.out_pool_gen, resp.out_buf_id) == 0);

            /* Flush and decode uncropped 1280x720 -> crop MUST be cleanly cleared! */
            assert(dijun_vpu_hw_flush(sess, 0xFFFFFFFFu) == 0);
            t37_reset(1280u, 720u, 0u, 0u, 1280u, 720u, 0u);
            mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1280u, 720u, &au_len);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
            pr.width = 1280u; pr.height = 720u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 30000;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
            assert(g_t37.last_crop_en == 0u && sess->hw_dec_ppu_crop_active == 0u &&
                   resp.out_width == 1280u && resp.out_height == 720u && resp.out_slice_height == 720u);
            assert(dijun_vpu_hw_return_out_buf(sess, resp.out_pool_gen, resp.out_buf_id) == 0);

            close(in_fd);
            for (int i = 0; i < 4; i++) close(out_fds[i]);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }

        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    /* ---- 37C: Full OMX E2E (Browser 1920x1080 + rp2 1280x536 + Interlaced fallback DMTA) ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        g_t37.orig_ioctl = sops.ioctl_fn;
        sops.ioctl_fn = t37_wrap_ioctl;
        hops.vcdec_get_info = t37_wrap_get_info;
        hops.vcdec_set_info = t37_wrap_set_info;
        hops.vcdec_get_buf_info = t37_wrap_get_buf_info;
        hops.vcdec_next_picture = t37_wrap_next_pic;

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), "r4_t37c");
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        static const struct {
            const char *comp;
            uint32_t codec, sw, sh, vw, vh, inter;
            uint32_t exp_bh_h, exp_res4, exp_dmta_sh, exp_filled;
        } k_37c[3] = {
            /* Browser 1920x1080 compact: bh->height=1080, reserve[4]=1080, DMTA=1080, filled=3,110,400 */
            { "OMX.hisi.video.decoder.avc", DIJUN_VPU_CODEC_AVC, 1920u, 1088u, 1920u, 1080u, 0u,
              1080u, 1080u, 1080u, 3110400u },
            /* rp2 1280x536 compact: bh->height=536, reserve[4]=536, DMTA=536, filled=1,029,120 */
            { "OMX.hisi.video.decoder.avc", DIJUN_VPU_CODEC_AVC, 1280u,  544u, 1280u,  536u, 0u,
              536u,  536u,  536u,  1029120u },
            /* Interlaced fallback: bh->height=1080, reserve[4]=1080 (never shadows Mali P2!), DMTA dynamically -> 1088! */
            { "OMX.hisi.video.decoder.avc", DIJUN_VPU_CODEC_AVC, 1920u, 1088u, 1920u, 1080u, 1u,
              1080u, 1080u, 1088u, 3133440u },
        };

        for (size_t ci = 0u; ci < 3u; ci++) {
            t37_reset(k_37c[ci].sw, k_37c[ci].sh, 0u, 0u, k_37c[ci].vw, k_37c[ci].vh, k_37c[ci].inter);
            g_t37.write_pattern = 1;
            g_t37.u_tag = (uint8_t)(0xC1u + ci);
            g_t37.v_tag = (uint8_t)(0x51u + ci);

            struct mod03_omx_waiter w; memset(&w, 0, sizeof(w));
            pthread_mutex_init(&w.mu, NULL); pthread_cond_init(&w.cv, NULL);
            OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };
            OMX_HANDLETYPE h = NULL;
            assert(pGetHandle(&h, (OMX_STRING)k_37c[ci].comp, &w, &cbs) == OMX_ErrorNone);
            OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
            OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
            assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

            OMX_PARAM_PORTDEFINITIONTYPE pd;
            for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
                memset(&pd, 0, sizeof(pd));
                pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
                assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
                pd.video.nFrameWidth = k_37c[ci].vw;
                pd.video.nFrameHeight = k_37c[ci].vh;
                if (pidx == 1u) pd.nBufferCountActual = 12u;
                assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            }
            int32_t in_fd = -1;
            OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
            int dup_fds[12]; off_t dmta_offs[12];
            assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
            for (int i = 0; i < 12; i++) {
                assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
                ohos_buffer_handle_full bh; int32_t res[5];
                memcpy(&bh, out_h[i]->pBuffer, sizeof(bh));
                memcpy(res, (const uint8_t *)out_h[i]->pBuffer + sizeof(bh), sizeof(res));
                assert(bh.height == (int32_t)k_37c[ci].exp_bh_h);
                assert((uint32_t)res[0] == 0x444A4D44u && res[4] == (int32_t)k_37c[ci].exp_res4);
                dup_fds[i] = fcntl(bh.fd, F_DUPFD_CLOEXEC, 0);
                assert(dup_fds[i] >= 0);
                dmta_offs[i] = (off_t)(bh.size - 4096);
            }

            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            mod03_wait_state(&w, OMX_StateIdle);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
            mod03_wait_state(&w, OMX_StateExecuting);

            uint8_t au[128]; size_t au_len = 0u;
            mod03_write_djv2_au(au, sizeof(au), k_37c[ci].codec, k_37c[ci].vw, k_37c[ci].vh, &au_len);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
            for (int i = 0; i < 12; i++) {
                out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
                assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
            }
            in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)au_len;
            in_h->nTimeStamp = 33333; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
            assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);

            pthread_mutex_lock(&w.mu);
            while (w.fbd_count < 2u || w.ebd_count < 1u) pthread_cond_wait(&w.cv, &w.mu);
            assert(w.err_count == 0u);
            assert(w.fbd_lens[0] == k_37c[ci].exp_filled);
            OMX_BUFFERHEADERTYPE *hit_hdr = w.last_fbd_hdr;
            pthread_mutex_unlock(&w.mu);

            /* Locate decoded frame slot (fbd[0] is first non-EOS, grab via DMTA/UV check) */
            int matched_slot = -1;
            for (int i = 0; i < 12; i++) {
                uint8_t uv_b[2] = { 0 };
                ohos_buffer_handle_full bh;
                memcpy(&bh, out_h[i]->pBuffer, sizeof(bh));
                off_t uv_off = (off_t)((size_t)bh.stride * (size_t)k_37c[ci].exp_dmta_sh);
                if (pread(dup_fds[i], uv_b, 2u, uv_off) == 2 &&
                    uv_b[0] == g_t37.u_tag && uv_b[1] == g_t37.v_tag) {
                    uint32_t sh_dmta = 0u;
                    assert(mod03_read_dmta_u32(dup_fds[i], dmta_offs[i], 0x444A5348u, &sh_dmta) == 0);
                    assert(sh_dmta == k_37c[ci].exp_dmta_sh);
                    matched_slot = i;
                    break;
                }
            }
            (void)hit_hdr;
            assert(matched_slot >= 0);

            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            assert(pd.video.nFrameHeight == k_37c[ci].vh);
            assert(pd.video.nSliceHeight == k_37c[ci].exp_dmta_sh);

            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            mod03_wait_state(&w, OMX_StateIdle);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
            mod03_wait_state(&w, OMX_StateLoaded);
            assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
            for (int i = 0; i < 12; i++) {
                assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
                close(dup_fds[i]);
            }
            assert(pFreeHandle(h) == OMX_ErrorNone);
            pthread_cond_destroy(&w.cv); pthread_mutex_destroy(&w.mu);
        }

        assert(pDeinit() == OMX_ErrorNone);
        dlclose(dl);
        stop_live_mock_server(&srv);
        unsetenv("DIJUN_VPU_SOCKET");
    }

    /* ---- 37D: Adversarial Regression Suite (RESOLUTION_CHANGED compact out_slice_height +
     *           zero double-crop drain + HDRS_RDY cropped->uncropped slice_height + non-DMTA tail stamp) ---- */
    {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        g_t37.orig_ioctl = sops.ioctl_fn;
        sops.ioctl_fn = t37_wrap_ioctl;
        hops.vcdec_get_info = t37_wrap_get_info;
        hops.vcdec_set_info = t37_wrap_set_info;
        hops.vcdec_get_buf_info = t37_wrap_get_buf_info;
        hops.vcdec_next_picture = t37_wrap_next_pic;

        struct dijun_vpu_hw_ctx hw;
        assert(dijun_vpu_hw_ctx_init(&hw, &sops, &hops, r3p3_log_cb, 1) == 0);
        int att = dijun_vpu_hw_thread_attach(&hw);

        /* 37D.1: ext_pool RESOLUTION_CHANGED from cropped (4,4,1272,536) with held old DPB frame
         * -> 1920x1088 (crop 1920x1080): old drained frame has zero double-crop (crop_x/y==0),
         * RES_CHANGED hint reports compact out_slice_height==1080 (NOT 1088!), and new gen decodes 1080! */
        {
            t37_reset(1280u, 544u, 4u, 4u, 1272u, 536u, 0u);
            g_t37.hold_until_flush = 1;
            struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
            cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.width = 1272u; cr.height = 536u;
            cr.fps = 30u; cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
            cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0);

            uint32_t sz0 = (1280u * 576u * 3u / 2u + 4095u) & ~4095u;
            int out_fds0[4];
            for (int i = 0; i < 4; i++) {
                assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz0 + 4096u, &out_fds0[i], NULL) == 0);
                struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
                rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz0;
                rr.stride_bytes = 1280u; rr.chroma_stride = 1280u; rr.slice_height = 536u;
                rr.color_format = DIJUN_VPU_FMT_NV12;
                assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds0[i]) == 0);
            }
            uint8_t au0[128]; size_t au0_len = 0u;
            mod03_write_djv2_au(au0, sizeof(au0), DIJUN_VPU_CODEC_AVC, 1272u, 536u, &au0_len);
            int in_fd = -1;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
            assert(pwrite(in_fd, au0, au0_len, 0) == (ssize_t)au0_len);
            struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
            pr.width = 1272u; pr.height = 536u; pr.in_bytes_used = (uint32_t)au0_len; pr.timestamp_us = 10000;
            struct dijun_vpu_process_resp_v2 resp;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
            assert(resp.out_bytes_written == 0u && sess->hw_dec_ppu_crop_active == 1u);
            assert(sess->slice_height == 536u);

            /* Switch sequence info to 1920x1088 (crop 1920x1080) while old 1272x536 pic sits in DPB */
            pthread_mutex_lock(&g_t37.mu);
            g_t37.use_pic_dims = 1;
            g_t37.pic_sw = 1280u; g_t37.pic_sh = 544u;
            g_t37.pic_cx = 4u; g_t37.pic_cy = 4u; g_t37.pic_cw = 1272u; g_t37.pic_ch = 536u;
            g_t37.pic_pw = 1272u; g_t37.pic_ph = 536u;
            g_t37.seq_w = 1920u; g_t37.seq_h = 1088u;
            g_t37.seq_cx = 0u; g_t37.seq_cy = 0u; g_t37.seq_cw = 1920u; g_t37.seq_ch = 1080u;
            pthread_mutex_unlock(&g_t37.mu);

            uint8_t au1[128]; size_t au1_len = 0u;
            mod03_write_djv2_au(au1, sizeof(au1), DIJUN_VPU_CODEC_AVC, 1920u, 1080u, &au1_len);
            assert(pwrite(in_fd, au1, au1_len, 0) == (ssize_t)au1_len);
            pr.width = 1272u; pr.height = 536u; pr.in_bytes_used = (uint32_t)au1_len; pr.timestamp_us = 20000;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
            /* First output must be the drained old 1272x536 frame with ZERO double-crop! */
            assert(resp.out_bytes_written > 0u);
            assert(resp.out_width == 1272u && resp.out_height == 536u);
            assert(resp.crop_x == 0u && resp.crop_y == 0u && resp.crop_w == 1272u && resp.crop_h == 536u);
            assert((resp.out_flags & DIJUN_VPU_FLAG_MORE_OUTPUT) != 0u);
            assert(sess->hw_dec_res_chg_crop_stale == 1u);
            assert(dijun_vpu_hw_return_out_buf(sess, resp.out_pool_gen, resp.out_buf_id) == 0);

            /* Next drain finishes old DPB and emits RES_CHANGED with COMPACT out_slice_height == 1080! */
            struct dijun_vpu_process_req_v2 dr; memset(&dr, 0, sizeof(dr));
            dr.width = 1272u; dr.height = 536u;
            assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &resp) == 0);
            assert((resp.out_flags & DIJUN_VPU_FLAG_RES_CHANGED) != 0u);
            assert(resp.out_width == 1920u && resp.out_height == 1080u);
            assert(resp.out_slice_height == 1080u);

            /* Complete Step 3+4 unreg + new gen=2 pool registration -> replay new 1920x1080 frame */
            pthread_mutex_lock(&g_t37.mu);
            g_t37.hold_until_flush = 0;
            g_t37.use_pic_dims = 0;
            pthread_mutex_unlock(&g_t37.mu);
            assert(dijun_vpu_hw_unreg_out_pool(sess, 1u) == 4);
            /* live_dpb_active path performs release+reinit -> crop & stale flag cleanly cleared */
            assert(sess->hw_dec_res_chg_crop_stale == 0u && sess->hw_dec_ppu_crop_active == 0u);
            uint32_t sz1 = (1920u * 1152u * 3u / 2u + 4095u) & ~4095u;
            int out_fds1[4];
            for (int i = 0; i < 4; i++) {
                assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz1 + 4096u, &out_fds1[i], NULL) == 0);
                struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
                rr.pool_gen = 2u; rr.buf_id = (uint32_t)(10 + i); rr.size = sz1;
                rr.stride_bytes = 1920u; rr.chroma_stride = 1920u; rr.slice_height = 1080u;
                rr.color_format = DIJUN_VPU_FMT_NV12;
                assert(dijun_vpu_hw_reg_out_buf(sess, &rr, out_fds1[i]) == 0);
            }
            dr.width = 1920u; dr.height = 1080u;
            assert(dijun_vpu_hw_dec_drain_eos(sess, &dr, -1, &resp) == 0);
            assert(resp.out_bytes_written > 0u && resp.out_width == 1920u &&
                   resp.out_height == 1080u && resp.out_slice_height == 1080u);
            assert(sess->hw_dec_res_chg_crop_stale == 0u && sess->hw_dec_ppu_crop_active == 1u &&
                   sess->hw_dec_ppu_crop_h == 1080u && sess->slice_height == 1080u);
            assert(dijun_vpu_hw_return_out_buf(sess, resp.out_pool_gen, resp.out_buf_id) == 0);

            close(in_fd);
            for (int i = 0; i < 4; i++) { close(out_fds0[i]); close(out_fds1[i]); }
            dijun_vpu_hw_session_destroy(&hw, sess);
        }

        /* 37D.2 + 37D.3: (a) Internal-DPB RESOLUTION_CHANGED cropped 536 -> interlaced 1088 updates
         * sess->slice_height from 536 -> 1088; (b) Non-pretagged raw ext_pool DMA-BUF (NO 'DMTA' magic)
         * decoding 8-bit SDR interlaced 1920x1088 (vis=1080, out_sh=1088) gets fresh DMTA SLICE_H==1088! */
        {
            /* 37D.2: Internal-DPB cropped 536 -> interlaced 1088 */
            t37_reset(1280u, 544u, 0u, 0u, 1280u, 536u, 0u);
            struct dijun_vpu_create_req_v2 cr; memset(&cr, 0, sizeof(cr));
            cr.codec_type = DIJUN_VPU_CODEC_AVC; cr.width = 1280u; cr.height = 536u;
            cr.fps = 30u; cr.color_format = DIJUN_VPU_FMT_NV12; cr.bit_depth = 8u;
            cr.flags = 0u; /* internal DPB */
            struct dijun_vpu_create_resp_v2 cresp;
            struct dijun_vpu_hw_session *sess = NULL;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0);
            int in_fd = -1, out_fd = -1;
            uint32_t out_sz = (1920u * 1152u * 3u / 2u + 4095u) & ~4095u;
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, out_sz, &out_fd, NULL) == 0);
            uint8_t au[128]; size_t au_len = 0u;
            mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1280u, 536u, &au_len);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
            struct dijun_vpu_process_req_v2 pr; memset(&pr, 0, sizeof(pr));
            pr.width = 1280u; pr.height = 536u; pr.in_bytes_used = (uint32_t)au_len;
            pr.out_capacity = out_sz; pr.timestamp_us = 10000;
            struct dijun_vpu_process_resp_v2 resp;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, out_fd, &resp) == 0);
            assert(sess->hw_dec_ppu_crop_active == 1u && sess->slice_height == 536u);

            /* Mid-stream transition to interlaced 1920x1088 -> slice_height MUST update to 1088! */
            t37_reset(1920u, 1088u, 0u, 0u, 1920u, 1080u, 1u);
            mod03_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_AVC, 1920u, 1080u, &au_len);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
            pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 20000;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, out_fd, &resp) == 0);
            assert(sess->hw_dec_ppu_crop_active == 0u && sess->slice_height == 1088u);
            close(in_fd); close(out_fd);
            dijun_vpu_hw_session_destroy(&hw, sess);

            /* 37D.3: Raw ext_pool DMA-BUF (NO pre-existing 'DMTA' magic) + 8-bit SDR interlaced 1920x1088 */
            t37_reset(1920u, 1088u, 0u, 0u, 1920u, 1080u, 1u);
            cr.width = 1920u; cr.height = 1080u; cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
            assert(dijun_vpu_hw_session_create(&hw, &cr, &sess, &cresp) == 0);
            uint32_t sz_raw = (1920u * 1152u * 3u / 2u + 4095u) & ~4095u;
            int raw_fds[4];
            for (int i = 0; i < 4; i++) {
                assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, sz_raw + 4096u, &raw_fds[i], NULL) == 0);
                /* Confirm trailing 4KB page starts all-zero (NO 'DMTA' magic yet) */
                uint32_t m0 = 0xDEADBEEFu;
                assert(pread(raw_fds[i], &m0, 4u, (off_t)sz_raw) == 4 && m0 == 0u);
                struct dijun_vpu_reg_buf_req rr; memset(&rr, 0, sizeof(rr));
                rr.pool_gen = 1u; rr.buf_id = (uint32_t)(i + 1); rr.size = sz_raw;
                rr.stride_bytes = 1920u; rr.chroma_stride = 1920u; rr.slice_height = 1080u;
                rr.color_format = DIJUN_VPU_FMT_NV12;
                assert(dijun_vpu_hw_reg_out_buf(sess, &rr, raw_fds[i]) == 0);
            }
            assert(dijun_vpu_alloc_dmabuf_with_ops(&sops, 4096u, &in_fd, NULL) == 0);
            assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
            memset(&pr, 0, sizeof(pr));
            pr.width = 1920u; pr.height = 1080u; pr.in_bytes_used = (uint32_t)au_len; pr.timestamp_us = 30000;
            assert(dijun_vpu_hw_dec_process_frame(sess, &pr, in_fd, -1, &resp) == 0);
            assert(resp.out_bytes_written > 0u && resp.out_height == 1080u && resp.out_slice_height == 1088u);
            assert(resp.out_buf_id >= 1u && resp.out_buf_id <= 4u);
            uint32_t dmta_sh = 0u;
            assert(mod03_read_dmta_u32(raw_fds[resp.out_buf_id - 1u], (off_t)sz_raw, 0x444A5348u, &dmta_sh) == 0);
            assert(dmta_sh == 1088u);
            assert(dijun_vpu_hw_return_out_buf(sess, resp.out_pool_gen, resp.out_buf_id) == 0);
            close(in_fd);
            for (int i = 0; i < 4; i++) close(raw_fds[i]);
            dijun_vpu_hw_session_destroy(&hw, sess);
        }

        if (att) dijun_vpu_hw_thread_detach(&hw);
        dijun_vpu_hw_ctx_destroy(&hw);
        assert(mock_active_iova_count() == 0u);
    }

    pthread_mutex_destroy(&g_t37.mu);
    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [MOD04-R4-T37] Silicon VC9000D PPU0 compact crop (6 AVC/HEVC/P010 res + non-zero crop zero double-crop + AFBC/interlaced/odd/<48/VP9/AV1 guards + fail-safe retry + recal_ext_stride preserve + flush clear + OMX E2E + RESOLUTION_CHANGED compact/zero-double-crop + HDRS_RDY slice_h + raw-DMTA stamp, fd_delta=0)\n");
}

/* ---- P0-3-C (R2) E2E: IPC heap_used(4=uncached/3=cached/2=memfd/1=legacy-cached) + OMX DMTA v4 reserved0 ---- */
struct p03c_legacy1u_srv {
    int lfd;
    volatile int stop;
    pthread_t tid;
    char sock_path[128];
};

static void *p03c_legacy1u_srv_main(void *arg)
{
    struct p03c_legacy1u_srv *s = (struct p03c_legacy1u_srv *)arg;
    while (!__atomic_load_n(&s->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfd = { s->lfd, POLLIN, 0 };
        int pr = poll(&pfd, 1, 20);
        if (pr <= 0) continue;
        int cfd = accept4(s->lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        for (;;) {
            struct dijun_vpu_hdr req;
            uint8_t pay[512];
            int rfds[4] = { -1, -1, -1, -1 };
            uint16_t rfd_cnt = 0u;
            int rrc = dijun_vpu_recv_msg(cfd, &req, pay, sizeof(pay), rfds, &rfd_cnt);
            for (uint16_t fi = 0u; fi < rfd_cnt && fi < 4u; ++fi) {
                if (rfds[fi] >= 0) close(rfds[fi]);
            }
            if (rrc != 0) break;
            struct dijun_vpu_hdr rh;
            if (req.opcode == DIJUN_VPU_OP_ALLOC_DMABUF &&
                req.payload_len == sizeof(struct dijun_vpu_alloc_req)) {
                struct dijun_vpu_alloc_req ar;
                memcpy(&ar, pay, sizeof(ar));
                uint32_t aligned = (ar.size + 4095u) & ~4095u;
                int mfd = (int)syscall(__NR_memfd_create, "p03c_leg1u", 1u);
                assert(mfd >= 0 && ftruncate(mfd, (off_t)aligned) == 0);
                struct dijun_vpu_alloc_resp resp;
                memset(&resp, 0, sizeof(resp));
                resp.size = aligned;
                /* Pre-P0-3-C legacy server wire value 1u (ambiguous dma_heap) -> client MUST treat as cached! */
                resp.heap_used = DIJUN_VPU_HEAP_LEGACY_DMA_HEAP;
                resp.handle_id = 1u;
                dijun_vpu_hdr_init_ver(&rh, req.version, DIJUN_VPU_MSG_RESP, req.opcode,
                                       req.req_id, 1u, sizeof(resp), 0);
                (void)dijun_vpu_send_msg(cfd, &rh, &resp, &mfd, 1u);
                close(mfd);
            } else if (req.opcode == DIJUN_VPU_OP_PROBE || req.opcode == DIJUN_VPU_OP_QUERY_CAPS) {
                struct dijun_vpu_probe_resp_v2 pr2;
                memset(&pr2, 0, sizeof(pr2));
                pr2.base.hw_vdec_open = 1u;
                pr2.base.hw_venc_open = 1u;
                pr2.base.hw_memmap_open = 1u;
                pr2.base.hw_dmabuf_helper_open = 1u;
                pr2.base.hw_dma_heap_open = 1u;
                pr2.base.vcmd_supported = 1u;
                pr2.base.os4_vpusdk_ready = 1u;
                pr2.base.backend_flags = DIJUN_VPU_BACKEND_OS4_HW;
                snprintf(pr2.base.backend_desc, sizeof(pr2.base.backend_desc),
                         "legacy-os4-hw hw_vdec=1 hw_venc=1");
                pr2.dec_caps_mask = 0xFFu;
                pr2.enc_caps_mask = 0xFFu;
                pr2.dec_max_width = 8192u; pr2.dec_max_height = 4320u;
                pr2.enc_max_width = 8192u; pr2.enc_max_height = 4320u;
                pr2.max_ext_out_bufs = 34u;
                uint32_t plen = (req.opcode == DIJUN_VPU_OP_QUERY_CAPS) ?
                    (uint32_t)sizeof(pr2) : (uint32_t)sizeof(pr2.base);
                dijun_vpu_hdr_init_ver(&rh, req.version, DIJUN_VPU_MSG_RESP, req.opcode,
                                       req.req_id, 0u, plen, 0);
                (void)dijun_vpu_send_msg(cfd, &rh, &pr2, NULL, 0u);
            } else if (req.opcode == DIJUN_VPU_OP_CREATE_SESSION) {
                struct dijun_vpu_create_resp_v2 cr2;
                memset(&cr2, 0, sizeof(cr2));
                cr2.session_id = 1u;
                cr2.in_buf_size = 65536u;
                cr2.out_buf_size = 524288u;
                cr2.hw_session_active = 1u;
                cr2.stride = 640u;
                cr2.slice_height = 368u;
                cr2.min_out_bufs = 2u;
                uint32_t plen = (req.version >= DIJUN_VPU_PROTO_VER_V2) ?
                    (uint32_t)sizeof(cr2) : (uint32_t)sizeof(struct dijun_vpu_create_resp);
                dijun_vpu_hdr_init_ver(&rh, req.version, DIJUN_VPU_MSG_RESP, req.opcode,
                                       req.req_id, 0u, plen, 0);
                (void)dijun_vpu_send_msg(cfd, &rh, &cr2, NULL, 0u);
            } else if (req.opcode == DIJUN_VPU_OP_DESTROY_SESSION ||
                       req.opcode == DIJUN_VPU_OP_UNREG_OUT_POOL ||
                       req.opcode == DIJUN_VPU_OP_FLUSH_SESSION) {
                dijun_vpu_hdr_init_ver(&rh, req.version, DIJUN_VPU_MSG_RESP, req.opcode,
                                       req.req_id, 0u, 0u, 0);
                (void)dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
            } else {
                dijun_vpu_hdr_init_ver(&rh, req.version, DIJUN_VPU_MSG_RESP, req.opcode,
                                       req.req_id, 0u, 0u, -ENOTSUP);
                (void)dijun_vpu_send_msg(cfd, &rh, NULL, NULL, 0u);
            }
        }
        close(cfd);
    }
    return NULL;
}

static void test_p03_c_uncached_heap_dmta_reserved0(const char *omx_so)
{
    int base_fds = count_open_fds();
    const struct {
        const char *tag;
        int uncached_err;
        int system_err;
        uint32_t expected_heap;
        uint32_t expected_reserved0;
    } cases[3] = {
        { "p03c_uncached", 0,      0,      DIJUN_VPU_HEAP_SYSTEM_UNCACHED, 0u },
        { "p03c_cached",   ENOENT, 0,      DIJUN_VPU_HEAP_SYSTEM_CACHED,   1u },
        { "p03c_memfd",    ENOENT, ENOENT, DIJUN_VPU_HEAP_MEMFD,           1u },
    };

    for (size_t ci = 0u; ci < 3u; ++ci) {
        struct dijun_vpu_sys_ops sops;
        struct dijun_vpu_hw_ops hops;
        fill_mock_ops(&sops, &hops);
        g_t15_orig_open = sops.open_fn;
        g_t15_orig_ioctl = sops.ioctl_fn;
        g_t15_open_cnt = 0u;
        g_t15_uncached_err = cases[ci].uncached_err;
        g_t15_system_err = cases[ci].system_err;
        g_t15_reg_target_ino = 0u;
        sops.open_fn = mod03_t15_open;
        sops.ioctl_fn = mod03_t15_ioctl;

        char sock_path[128];
        mod03_build_sock_path(sock_path, sizeof(sock_path), cases[ci].tag);
        setenv("DIJUN_VPU_SOCKET", sock_path, 1);
        struct live_srv_handle srv;
        start_live_mock_server_custom(&srv, sock_path, &sops, &hops);

        /* 1. Direct IPC client verification (both _ex and legacy wrapper) */
        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, sock_path) == 0);
        int fd_ex = -1;
        uint32_t hu_ex = 99u;
        assert(dijun_vpu_client_alloc_dmabuf_ex(&cli, 16384u, &fd_ex, &hu_ex) == 0 && fd_ex >= 0);
        assert(hu_ex == cases[ci].expected_heap);
        close(fd_ex);

        int fd_leg = -1;
        assert(dijun_vpu_client_alloc_dmabuf(&cli, 16384u, &fd_leg) == 0 && fd_leg >= 0);
        close(fd_leg);
        dijun_vpu_client_close(&cli);

        /* 2. Full OMX_AllocateBuffer (port 1 handle mode) -> DMTA v4 tail page reserved0 */
        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = 640u; pd.video.nFrameHeight = 360u;
        pd.nBufferCountActual = 2u;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

        OMX_BUFFERHEADERTYPE *out_h[2] = { NULL, NULL };
        for (int bi = 0; bi < 2; ++bi) {
            assert(comp->AllocateBuffer(h, &out_h[bi], 1u, NULL, 0u) == OMX_ErrorNone);
            ohos_buffer_handle_full bh;
            memcpy(&bh, out_h[bi]->pBuffer, sizeof(bh));
            assert(bh.fd >= 0 && bh.size >= 8192);
            void *tail = mmap(NULL, 4096u, PROT_READ, MAP_SHARED, bh.fd, (off_t)(bh.size - 4096));
            assert(tail != MAP_FAILED);
            const uint32_t *u32 = (const uint32_t *)tail;
            assert(u32[0] == 0x444D5441u); /* 'DMTA' */
            assert(u32[1] == 4u);          /* v4 */
            assert(u32[6] == cases[ci].expected_reserved0);
            munmap(tail, 4096u);
        }
        for (int bi = 0; bi < 2; ++bi) {
            assert(comp->FreeBuffer(h, 1u, out_h[bi]) == OMX_ErrorNone);
        }
        assert(pFreeHandle(h) == OMX_ErrorNone);
        assert(pDeinit() == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        dlclose(dl);
        stop_live_mock_server(&srv);
    }

    /* 4. P1-2 backward-compatibility E2E: legacy server returning heap_used=1u MUST fail-safe to reserved0=1u */
    {
        struct p03c_legacy1u_srv leg;
        memset(&leg, 0, sizeof(leg));
        mod03_build_sock_path(leg.sock_path, sizeof(leg.sock_path), "p03c_legacy1u");
        unlink(leg.sock_path);
        leg.lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        assert(leg.lfd >= 0);
        struct sockaddr_un sa;
        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", leg.sock_path);
        assert(bind(leg.lfd, (const struct sockaddr *)&sa, sizeof(sa)) == 0);
        assert(listen(leg.lfd, 8) == 0);
        assert(pthread_create(&leg.tid, NULL, p03c_legacy1u_srv_main, &leg) == 0);

        setenv("DIJUN_VPU_SOCKET", leg.sock_path, 1);

        struct dijun_vpu_client cli;
        assert(dijun_vpu_client_connect(&cli, leg.sock_path) == 0);
        int fd_ex = -1;
        uint32_t hu_ex = 99u;
        assert(dijun_vpu_client_alloc_dmabuf_ex(&cli, 16384u, &fd_ex, &hu_ex) == 0 && fd_ex >= 0);
        assert(hu_ex == DIJUN_VPU_HEAP_LEGACY_DMA_HEAP && hu_ex == 1u);
        assert(dijun_vpu_heap_is_cached(hu_ex) == 1);
        close(fd_ex);
        dijun_vpu_client_close(&cli);

        void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
        assert(dl != NULL);
        OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
        OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
        OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
            (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
        OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
        assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

        struct mod03_omx_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { mod03_on_event, mod03_on_ebd, mod03_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone && h != NULL);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = 640u; pd.video.nFrameHeight = 360u;
        pd.nBufferCountActual = 2u;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

        OMX_BUFFERHEADERTYPE *out_h = NULL;
        assert(comp->AllocateBuffer(h, &out_h, 1u, NULL, 0u) == OMX_ErrorNone && out_h != NULL);
        ohos_buffer_handle_full bh;
        memcpy(&bh, out_h->pBuffer, sizeof(bh));
        assert(bh.fd >= 0 && bh.size >= 8192);
        void *tail = mmap(NULL, 4096u, PROT_READ, MAP_SHARED, bh.fd, (off_t)(bh.size - 4096));
        assert(tail != MAP_FAILED);
        const uint32_t *u32 = (const uint32_t *)tail;
        assert(u32[0] == 0x444D5441u && u32[1] == 4u);
        assert(u32[6] == 1u); /* Legacy 1u MUST set META_FLAG_CACHED_HEAP=1u (fail-closed!) */
        munmap(tail, 4096u);

        assert(comp->FreeBuffer(h, 1u, out_h) == OMX_ErrorNone);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        assert(pDeinit() == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        dlclose(dl);

        __atomic_store_n(&leg.stop, 1, __ATOMIC_RELEASE);
        pthread_join(leg.tid, NULL);
        close(leg.lfd);
        unlink(leg.sock_path);
    }

    g_t15_uncached_err = 0;
    g_t15_system_err = 0;
    unsetenv("DIJUN_VPU_SOCKET");
    assert(mock_active_iova_count() == 0u);
    assert(count_open_fds() == base_fds);
    printf("PASS [P0-3-C-T38] IPC heap_used(4=uncached->0u / 3=cached->1u / 2=memfd->1u / 1=legacy->1u) + OMX_AllocateBuffer DMTA v4 reserved0 (fd_delta=0)\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <path_to_libOMX_Core_host.so>\n", argv[0]);
        return 2;
    }
    const char *omx_so = argv[1];
    mock_reset_counters();
    __atomic_store_n(&g_mock_enc_max_width, 8192u, __ATOMIC_RELEASE);
    int base_fds = count_open_fds();

    if (argc >= 3 && strcmp(argv[2], "--p03c-only") == 0) {
        test_mod03_r3p1_t15_uncached_heap_and_reg_out_sync();
        test_p03_c_uncached_heap_dmta_reserved0(omx_so);
        assert(g_venc_bug_violations == 0u);
        assert(g_premature_unmap_errors == 0u);
        assert(g_close_before_unmap_errors == 0u);
        assert(g_affinity_violations == 0u);
        assert(mock_active_iova_count() == 0u);
        assert(mock_open_memmap_count() == 0u);
        assert(count_open_fds() == base_fds);
        printf("P03C_MOD03_VPU_CONTRACT_PASS (iova=0, fd_delta=0)\n");
        return 0;
    }

    char sock_path[128];
    mod03_build_sock_path(sock_path, sizeof(sock_path), "av1");
    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);
    test_mod03_t1_av1_mime_and_hisi_alias(omx_so, sock_path);
    stop_live_mock_server(&srv);

    test_mod03_t2_and_t3_probe_8k_caps_and_240m_bitrate();
    test_mod03_t4_strict_hw_enc_core();
    test_mod03_t4_strict_hw_enc_omx(omx_so);
    test_omx_venc_dyn_handle_empty_eos(omx_so);
    test_venc_cpu_touched_sync_order_and_flags();
    test_vpu_dvfs_fields_4k60_8k30();
    test_ext_pool_add_buffer_864b_zero_padding();
    test_ext_pool_chroma_ba_and_stash_replay();
    test_mod03_r3_t10_h264_1088_filled_bytes_and_slice_h(omx_so);
    test_mod03_r3_t11_ext_pool_first_frame_10bit_p010_upgrade();
    test_mod03_r3_t12_ext_pool_pending_flush_sentinel_and_pic_rdy();
    test_mod03_r3_t13_4k_pingpong_prefetch_secure0_and_omx_need_more(omx_so);
    test_mod03_r3_t14_hevc_qp_memchr_exit_and_omx_dmta_dedup(omx_so);
    test_mod03_r3p1_t15_uncached_heap_and_reg_out_sync();
    test_mod03_r3p1_t16_dec_frame_eos_strict_separation(omx_so);
    test_mod03_r3p1_t17_port1_reconfig_gate_and_p010_replay(omx_so);
    test_mod03_r3p1_t18_buf_mode_bh_height_1088_and_crop_1080(omx_so);
    test_mod03_r3p2_t19_afbc_ppu0_offsets_and_check_pp_unit_config();
    test_mod03_r3p2_t20_vcdec_ret_tolerance_and_circuit_breaker(omx_so);
    test_mod03_r3p2_t21_hdrs_rdy_pool_expansion_reconfig(omx_so);
    test_mod03_r3p3_t22_group0_dret27_tol19_25_avcc_hvcc_schr_fatal_drain(omx_so);
    test_mod03_r3p3_t23_group1_nezha_10bit_codeccfg_unreg_reinit_stale_gen(omx_so);
    test_mod03_r3p3_t24_group2_backpressure_orphan_peek_pts_ecmode3_dmta_sliceh(omx_so);
    test_mod03_r3p3_t25_group4_diag_log_256kb_rotation_and_4_logs();
    test_mod03_r3p4_t26_backpressure_fastreturn_headroom_and_obs(omx_so);
    test_mod03_r3p4_t27_crop_livedpb_priming_hwhealth_and_buserr(omx_so);
    test_mod03_r3p5_t28_rp1_dpb_floor_flush_and_catchup(omx_so);
    test_mod03_r3p6_t29_seek_flush_ext_pool_ownership_and_readd(omx_so);
    test_mod03_r3p7_t30_ppu0_stride_offsets_and_afbc_fallback();
    test_mod04_t31_enc_afbc_dyn_and_static_modifier_reject(omx_so);
    test_mod04_t32_6site_pixfmt_rgbx_bgrx_rgba1010102_and_fmt3(omx_so);
    test_mod04_t33_venc_padding_0x80_and_bt709_vui_hevc_and_avc();
    test_mod04_r2_t34_rgb32_mt_csc_exact_and_padding();
    test_mod04_r3_t35_rp8ef_iq_poison_and_fail_closed();
    test_mod04_r3b_t36_browser_bh_visible_h_venc_gop_and_sps_dpb(omx_so);
    test_mod04_r4_t37_ppu0_compact_crop_and_cpu_uv_contract(omx_so);
    test_p03_c_uncached_heap_dmta_reserved0(omx_so);

    assert(g_venc_bug_violations == 0u);
    assert(g_premature_unmap_errors == 0u);
    assert(g_close_before_unmap_errors == 0u);
    assert(g_affinity_violations == 0u);
    assert(mock_active_iova_count() == 0u);
    assert(mock_open_memmap_count() == 0u);
    assert(count_open_fds() == base_fds);

    printf("ALL_MOD03_VPU_CONTRACT_TESTS_PASS (venc_bugs=0, iova=0, fd_delta=0)\n");
    return 0;
}
