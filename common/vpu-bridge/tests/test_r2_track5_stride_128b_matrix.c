/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_r2_track5_stride_128b_matrix.c - R2-Track5 128B Stride Contract &
 * Douyin buffer size < size / Horizontal-Stripe Regression Suite
 * (Normal / ASan+UBSan+LSan / TSan)
 *
 * Verifies 100% mathematical consistency across:
 *   1. dijun_vpu_proto_v2.h (dijun_vpu_aligned_stride_bytes / pixels)
 *   2. dijun_buffer_vdi.cpp alignment contract (128B semi-planar, 256B I420, 64B RGB32)
 *   3. libomx_core_vpu.c OMX_IndexParamPortDefinition (nStride / nSliceHeight / nBufferSize)
 *      vs compute_ext_slot_filled_bytes (FillBufferDone nFilledLen)
 *   4. dijun_vpu_hw_dec.c VC9000D PPU0 hardware register stride programming
 *      (PPU0_YSTRIDE / PPU0_CSTRIDE / PPU0_STRIDE_USER) with Mod04 pp_crop enabled
 *   5. Full width matrix: 540, 576, 720, 1080, 1280, 1440, 1627, 1920, 2160, 3840
 *      across NV12, NV21, P010 (plus P010_VU, I420, RGBA8888, BGRA8888).
 * ============================================================================ */

#define main w44_legacy_suite_main
#include "test_w44_vpu_v2_suite.c"
#undef main

static uint32_t g_r2t5_last_ppu0_ystride = 0u;
static uint32_t g_r2t5_last_ppu0_cstride = 0u;
static uint32_t g_r2t5_last_ppu0_stride_user = 0u;
static uint32_t g_r2t5_last_ppu0_crop_en = 0u;
static uint32_t g_r2t5_last_ppu0_crop_w = 0u;
static uint32_t g_r2t5_last_ppu0_crop_h = 0u;
static uint32_t g_r2t5_last_vcdec_init_ys = 0u;
static uint32_t g_r2t5_last_vcenc_orig_w = 0u;
static uint32_t g_r2t5_odd_crop_w = 0u;
static uint32_t g_r2t5_odd_crop_h = 0u;

static int32_t r2t5_wrap_vcdec_init(void **out_inst, const void *cfg_ptr)
{
    if (cfg_ptr) {
        const uint8_t *sc = (const uint8_t *)cfg_ptr + DIJUN_VCDEC_DEC_CFG_OFFSET;
        uint32_t ys = 0u;
        memcpy(&ys, sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
        __atomic_store_n(&g_r2t5_last_vcdec_init_ys, ys, __ATOMIC_RELEASE);
    }
    return mock_vcdec_init(out_inst, cfg_ptr);
}

static int32_t r2t5_wrap_vcenc_set_preproc(void *inst, const void *cfg_ptr)
{
    if (cfg_ptr) {
        uint32_t ow = 0u;
        memcpy(&ow, (const uint8_t *)cfg_ptr + 0x00u, 4u);
        __atomic_store_n(&g_r2t5_last_vcenc_orig_w, ow, __ATOMIC_RELEASE);
    }
    return mock_vcenc_set_preproc(inst, cfg_ptr);
}

static int32_t r2t5_wrap_vcdec_next_pic_odd(void *inst, void *pic_ptr, uint32_t eos)
{
    int32_t r = mock_vcdec_next_picture(inst, pic_ptr, eos);
    if (r == DIJUN_VCDEC_PIC_RDY && g_r2t5_odd_crop_w != 0u) {
        uint8_t *p = (uint8_t *)pic_ptr;
        uint8_t *chroma = NULL;
        uint32_t cs = 0u;
        memcpy(&chroma, p + DIJUN_VCDEC_PIC_OFF_CHROMA_VA, sizeof(void *));
        memcpy(&cs, p + DIJUN_VCDEC_PIC_OFF_STRIDE_CH, 4u);
        uint32_t even_cw = (g_r2t5_odd_crop_w + 1u) & ~1u;
        if (chroma && cs >= even_cw) {
            uint32_t uv_h = (g_r2t5_odd_crop_h + 1u) / 2u;
            for (uint32_t y = 0u; y < uv_h; y++) {
                uint8_t *row = chroma + (size_t)y * cs;
                for (uint32_t x = 0u; x + 1u < even_cw; x += 2u) {
                    row[x] = 0x33u;      /* U */
                    row[x + 1u] = 0x77u; /* V */
                }
            }
        }
        uint32_t cx = 0u, cy = 0u;
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_X, &cx, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_Y, &cy, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_W, &g_r2t5_odd_crop_w, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_H, &g_r2t5_odd_crop_h, 4u);
    }
    return r;
}

static int32_t r2t5_wrap_vcdec_set_info(void *inst, const void *cfg_ptr)
{
    if (cfg_ptr) {
        const uint8_t *sc = (const uint8_t *)cfg_ptr;
        uint32_t ys = 0u, cs = 0u, su = 0u, cen = 0u, cw = 0u, ch = 0u;
        memcpy(&ys, sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
        memcpy(&cs, sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, 4u);
        memcpy(&su, sc + DIJUN_VCDEC_SET_OFF_PPU0_STRIDE_USER, 4u);
        memcpy(&cen, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_EN, 4u);
        memcpy(&cw, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_W, 4u);
        memcpy(&ch, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_H, 4u);
        __atomic_store_n(&g_r2t5_last_ppu0_ystride, ys, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r2t5_last_ppu0_cstride, cs, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r2t5_last_ppu0_stride_user, su, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r2t5_last_ppu0_crop_en, cen, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r2t5_last_ppu0_crop_w, cw, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r2t5_last_ppu0_crop_h, ch, __ATOMIC_RELEASE);
    }
    return mock_vcdec_set_info(inst, cfg_ptr);
}

static uint32_t expected_buffer_vdi_stride(uint32_t w, uint32_t dij_fmt)
{
    if (dij_fmt == DIJUN_VPU_FMT_RGBA8888 || dij_fmt == DIJUN_VPU_FMT_BGRA8888) {
        return (w * 4u + 63u) & ~63u;
    }
    uint32_t even_w = (w + 1u) & ~1u;
    if (dij_fmt == DIJUN_VPU_FMT_I420) {
        return (even_w + 255u) & ~255u;
    }
    uint32_t bpp = dijun_vpu_fmt_is_p010(dij_fmt) ? 2u : 1u;
    return (even_w * bpp + 127u) & ~127u;
}

static void r2t5_write_djv2_au(uint8_t *dst, size_t cap, uint32_t codec, uint32_t w, uint32_t h, size_t *out_len)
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
    } else {
        static const uint8_t k_avc[] = {
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1e, 0x9a, 0x74,
            0x00, 0x00, 0x00, 0x01, 0x68, 0xce, 0x3c, 0x80,
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21
        };
        memcpy(dst, k_avc, sizeof(k_avc));
        pos = sizeof(k_avc);
    }
    dst[pos++] = 'D'; dst[pos++] = 'J'; dst[pos++] = 'V'; dst[pos++] = '2';
    dst[pos++] = (uint8_t)(w >> 8); dst[pos++] = (uint8_t)(w & 0xFFu);
    dst[pos++] = (uint8_t)(h >> 8); dst[pos++] = (uint8_t)(h & 0xFFu);
    dst[pos++] = 0u; dst[pos++] = 0u; dst[pos++] = 0u; dst[pos++] = 0u;
    *out_len = pos;
}

struct r2t5_waiter {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    OMX_U32         cur_state;
    uint32_t        psc_count;
    uint32_t        port_dis_count;
    uint32_t        port_en_count;
    uint32_t        ebd_count;
    uint32_t        fbd_count;
    uint32_t        fbd_lens[16];
    uint32_t        err_count;
};

static OMX_U32 r2t5_on_event(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                             OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData)
{
    (void)hComp; (void)pEventData;
    struct r2t5_waiter *w = (struct r2t5_waiter *)pAppData;
    pthread_mutex_lock(&w->mu);
    if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandStateSet) {
        w->cur_state = nData2;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandPortDisable) {
        w->port_dis_count++;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandPortEnable) {
        w->port_en_count++;
    } else if (eEvent == OMX_EventPortSettingsChanged) {
        w->psc_count++;
    } else if (eEvent == OMX_EventError) {
        w->err_count++;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 r2t5_on_ebd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp; (void)pBuffer;
    struct r2t5_waiter *w = (struct r2t5_waiter *)pAppData;
    pthread_mutex_lock(&w->mu);
    w->ebd_count++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 r2t5_on_fbd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct r2t5_waiter *w = (struct r2t5_waiter *)pAppData;
    OMX_BUFFERHEADERTYPE *hdr = (OMX_BUFFERHEADERTYPE *)pBuffer;
    pthread_mutex_lock(&w->mu);
    if (w->fbd_count < 16u) {
        w->fbd_lens[w->fbd_count] = hdr ? hdr->nFilledLen : 0u;
    }
    w->fbd_count++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static void r2t5_wait_state(struct r2t5_waiter *w, OMX_U32 target)
{
    pthread_mutex_lock(&w->mu);
    while (w->cur_state != target) pthread_cond_wait(&w->cv, &w->mu);
    pthread_mutex_unlock(&w->mu);
}

static void test_part1_proto_vs_buffer_vdi_math_matrix(void)
{
    static const uint32_t k_widths[] = {
        540u, 576u, 720u, 1080u, 1280u, 1440u, 1627u, 1920u, 2160u, 3840u
    };
    static const uint32_t k_fmts[] = {
        DIJUN_VPU_FMT_NV12,
        DIJUN_VPU_FMT_NV21,
        DIJUN_VPU_FMT_P010,
        DIJUN_VPU_FMT_P010_VU,
        DIJUN_VPU_FMT_I420,
        DIJUN_VPU_FMT_RGBA8888,
        DIJUN_VPU_FMT_BGRA8888
    };

    /* Spot-check critical Douyin portrait & odd widths explicitly */
    assert(dijun_vpu_aligned_stride_bytes(540u, DIJUN_VPU_FMT_NV12) == 640u);
    assert(dijun_vpu_aligned_stride_bytes(576u, DIJUN_VPU_FMT_NV12) == 640u);
    assert(dijun_vpu_aligned_stride_bytes(720u, DIJUN_VPU_FMT_NV12) == 768u);
    assert(dijun_vpu_aligned_stride_bytes(1080u, DIJUN_VPU_FMT_NV12) == 1152u);
    assert(dijun_vpu_aligned_stride_bytes(1627u, DIJUN_VPU_FMT_NV12) == 1664u);
    assert(dijun_vpu_aligned_stride_bytes(540u, DIJUN_VPU_FMT_P010) == 1152u);
    assert(dijun_vpu_aligned_stride_bytes(576u, DIJUN_VPU_FMT_P010) == 1152u);
    assert(dijun_vpu_aligned_stride_bytes(1080u, DIJUN_VPU_FMT_P010) == 2176u);
    assert(dijun_vpu_aligned_stride_bytes(1627u, DIJUN_VPU_FMT_P010) == 3328u);
    assert(dijun_vpu_aligned_stride_bytes(540u, DIJUN_VPU_FMT_I420) == 768u);
    assert(dijun_vpu_aligned_stride_bytes(576u, DIJUN_VPU_FMT_RGBA8888) == 2304u);

    for (size_t wi = 0u; wi < sizeof(k_widths) / sizeof(k_widths[0]); wi++) {
        uint32_t w = k_widths[wi];
        for (size_t fi = 0u; fi < sizeof(k_fmts) / sizeof(k_fmts[0]); fi++) {
            uint32_t fmt = k_fmts[fi];
            uint32_t vpu_sb = dijun_vpu_aligned_stride_bytes(w, fmt);
            uint32_t vdi_sb = expected_buffer_vdi_stride(w, fmt);
            assert(vpu_sb == vdi_sb);
            assert((vpu_sb % 64u) == 0u);
            if (!dijun_vpu_fmt_is_rgb32(fmt)) {
                assert((vpu_sb % 128u) == 0u);
            }
            if (fmt == DIJUN_VPU_FMT_I420) {
                assert((vpu_sb % 256u) == 0u);
            }
            uint32_t bpp = dijun_vpu_fmt_is_rgb32(fmt) ? 4u : (dijun_vpu_fmt_is_p010(fmt) ? 2u : 1u);
            assert(dijun_vpu_aligned_stride_pixels(w, fmt) * bpp == vpu_sb);
        }
    }
    printf("PASS [R2-TRACK5-P1] 10-width x 7-format proto vs buffer_vdi 128B/256B/64B stride matrix\n");
}

static void test_part2_omx_portdef_and_e2e_decode_matrix(const char *omx_so)
{
    char sock_path[128];
    snprintf(sock_path, sizeof(sock_path), "%s/r2t5_vpu_%d.sock",
             getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", (int)getpid());
    unlink(sock_path);
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);

    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);
    srv.srv.hw.hw_ops.vcdec_set_info = r2t5_wrap_vcdec_set_info;

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

    /* 2A. Full 10-width x {NV12, NV21, P010} OMX_IndexParamPortDefinition contract check */
    static const struct { uint32_t w, h; } k_dims[] = {
        { 540u,  960u },
        { 576u, 1024u },
        { 720u, 1280u },
        {1080u, 1920u },
        {1280u,  720u },
        {1440u, 2560u },
        {1627u, 2892u },
        {1920u, 1080u },
        {2160u, 3840u },
        {3840u, 2160u },
    };
    static const struct { int32_t ohos_fmt; uint32_t dij_fmt; } k_cf[] = {
        { 24, DIJUN_VPU_FMT_NV12 },
        { 25, DIJUN_VPU_FMT_NV21 },
        { 35, DIJUN_VPU_FMT_P010 },
    };

    for (size_t di = 0u; di < sizeof(k_dims) / sizeof(k_dims[0]); di++) {
        for (size_t fi = 0u; fi < sizeof(k_cf) / sizeof(k_cf[0]); fi++) {
            struct r2t5_waiter w;
            memset(&w, 0, sizeof(w));
            pthread_mutex_init(&w.mu, NULL);
            pthread_cond_init(&w.cv, NULL);
            OMX_CALLBACKTYPE cbs = { r2t5_on_event, r2t5_on_ebd, r2t5_on_fbd };

            OMX_HANDLETYPE h = NULL;
            assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h);
            OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

            OMX_PARAM_PORTDEFINITIONTYPE pd;
            for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
                memset(&pd, 0, sizeof(pd));
                pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
                assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
                pd.video.nFrameWidth = k_dims[di].w;
                pd.video.nFrameHeight = k_dims[di].h;
                if (pidx == 1u) pd.video.eColorFormat = (OMX_U32)k_cf[fi].ohos_fmt;
                assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            }
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

            uint32_t exp_sb = expected_buffer_vdi_stride(k_dims[di].w, k_cf[fi].dij_fmt);
            uint32_t even_h = (k_dims[di].h + 1u) & ~1u;
            uint64_t expected_filled = (uint64_t)exp_sb * (uint64_t)even_h * 3ULL / 2ULL;
            assert((uint32_t)pd.video.nStride == exp_sb);
            assert(pd.video.nSliceHeight == even_h);
            assert((uint64_t)pd.nBufferSize >= expected_filled);

            /* Verify SetParameter raising nStride / nSliceHeight also raises nBufferSize */
            pd.video.nStride = (OMX_S32)(exp_sb + 128u);
            pd.video.nSliceHeight = even_h + 64u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            uint64_t raised_need = (uint64_t)(exp_sb + 128u) * (uint64_t)(even_h + 64u) * 3ULL / 2ULL;
            assert((uint64_t)pd.nBufferSize >= raised_need);

            assert(pFreeHandle(h) == OMX_ErrorNone);
            pthread_cond_destroy(&w.cv);
            pthread_mutex_destroy(&w.mu);
        }
    }
    printf("PASS [R2-TRACK5-P2A] 30-case OMX PortDefinition 128B nStride & nBufferSize >= nFilledLen matrix\n");

    /* 2B. End-to-end live decode with 128B external BufferHandle slots on Douyin hot portrait resolutions */
    static const struct {
        const char *comp_name;
        uint32_t codec;
        uint32_t w;
        uint32_t h;
        uint32_t exp_stride;
    } k_e2e[] = {
        { "OMX.hisi.video.decoder.avc",  DIJUN_VPU_CODEC_AVC,   576u, 1024u,  640u },
        { "OMX.hisi.video.decoder.hevc", DIJUN_VPU_CODEC_HEVC,  540u,  960u,  640u },
        { "OMX.hisi.video.decoder.hevc", DIJUN_VPU_CODEC_HEVC, 1080u, 1920u, 1152u },
        { "OMX.hisi.video.decoder.avc",  DIJUN_VPU_CODEC_AVC,   720u, 1280u,  768u },
        { "OMX.hisi.video.decoder.hevc", DIJUN_VPU_CODEC_HEVC, 1627u, 2892u, 1664u },
    };

    for (size_t ci = 0u; ci < sizeof(k_e2e) / sizeof(k_e2e[0]); ci++) {
        __atomic_store_n(&g_r2t5_last_ppu0_ystride, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r2t5_last_ppu0_cstride, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r2t5_last_ppu0_stride_user, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r2t5_last_ppu0_crop_en, 0u, __ATOMIC_RELEASE);

        struct r2t5_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { r2t5_on_event, r2t5_on_ebd, r2t5_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)k_e2e[ci].comp_name, &w, &cbs) == OMX_ErrorNone && h);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = k_e2e[ci].w;
            pd.video.nFrameHeight = k_e2e[ci].h;
            if (pidx == 1u) pd.nBufferCountActual = 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        }
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert((uint32_t)pd.video.nStride == k_e2e[ci].exp_stride);
        uint32_t declared_buf_sz = pd.nBufferSize;

        int32_t in_fd = -1;
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) {
            assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
        }

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        r2t5_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        r2t5_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128];
        size_t au_len = 0u;
        uint32_t stream_w = (k_e2e[ci].w + 1u) & ~1u;
        uint32_t stream_h = (k_e2e[ci].h + 1u) & ~1u;
        r2t5_write_djv2_au(au, sizeof(au), k_e2e[ci].codec, stream_w, stream_h, &au_len);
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
        uint32_t got_filled = w.fbd_lens[0];
        pthread_mutex_unlock(&w.mu);

        /* Core invariants:
         *  1. VC9000D PPU0 received exact 128B-aligned Y/C strides & STRIDE_USER=1
         *  2. FillBufferDone nFilledLen <= OMX declared nBufferSize (zero buffer size < size!)
         *  3. FillBufferDone nFilledLen == exp_stride * stream_h * 3 / 2 (exact 128B match!) */
        uint32_t hw_ys = __atomic_load_n(&g_r2t5_last_ppu0_ystride, __ATOMIC_ACQUIRE);
        uint32_t hw_cs = __atomic_load_n(&g_r2t5_last_ppu0_cstride, __ATOMIC_ACQUIRE);
        uint32_t hw_su = __atomic_load_n(&g_r2t5_last_ppu0_stride_user, __ATOMIC_ACQUIRE);
        uint32_t exp_filled = k_e2e[ci].exp_stride * stream_h * 3u / 2u;
        fprintf(stderr, "  [E2E ci=%zu %ux%u] hw_ys=%u hw_cs=%u hw_su=%u exp_sb=%u got_filled=%u exp_filled=%u decl_buf=%u\n",
                ci, k_e2e[ci].w, k_e2e[ci].h, hw_ys, hw_cs, hw_su, k_e2e[ci].exp_stride,
                got_filled, exp_filled, declared_buf_sz);
        assert(hw_ys == k_e2e[ci].exp_stride);
        assert(hw_cs == k_e2e[ci].exp_stride);
        assert(hw_su == 1u);
        assert(got_filled <= declared_buf_sz);
        assert(got_filled == exp_filled);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        r2t5_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        r2t5_wait_state(&w, OMX_StateLoaded);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }
    printf("PASS [R2-TRACK5-P2B] Live E2E VC9000D PPU0 128B stride & FillBufferDone nFilledLen <= nBufferSize (576/540/1080/720/1627)\n");

    /* 2C. Cross-width HDRS_RDY reconfig regression (1280x720 default -> 1080x1920 portrait):
     * Must NOT pollute nStride to 1280 or nBufferSize to 3,686,400, and MUST complete zero-copy
     * decode cleanly at PPU0 YSTRIDE=1152 after PortDisable->PortEnable with 0 fallback! */
    {
        __atomic_store_n(&g_r2t5_last_ppu0_ystride, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_r2t5_last_ppu0_cstride, 0u, __ATOMIC_RELEASE);
        struct r2t5_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { r2t5_on_event, r2t5_on_ebd, r2t5_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.nFrameWidth == 1280u && pd.video.nStride == 1280);
        pd.nBufferCountActual = 12u;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

        int32_t in_fd = -1;
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        r2t5_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        r2t5_wait_state(&w, OMX_StateExecuting);

        uint8_t au[128]; size_t au_len = 0u;
        r2t5_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 1080u, 1920u, &au_len);
        assert(pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
        for (int i = 0; i < 12; i++) assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)au_len;
        in_h->nTimeStamp = 16667; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.psc_count == 0u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        pthread_mutex_unlock(&w.mu);

        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(pd.video.nFrameWidth == 1080u && pd.video.nFrameHeight == 1920u);
        assert(pd.video.nStride == 1152);
        assert(pd.video.nSliceHeight == 1920u);
        assert(pd.nBufferSize == 1152u * 1920u * 3u / 2u);
        uint32_t new_cnt = pd.nBufferCountActual;
        assert(new_cnt >= 12u && new_cnt <= 24u);

        /* Complete Port 1 reconfig with fresh 1080x1920 (stride=1152) pool and decode frame cleanly */
        comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        pthread_mutex_lock(&w.mu);
        while (w.port_dis_count == 0u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);

        OMX_BUFFERHEADERTYPE *out_h2[24] = { 0 };
        comp->SendCommand(h, OMX_CommandPortEnable, 1u, NULL);
        for (uint32_t i = 0u; i < new_cnt; i++) {
            assert(comp->AllocateBuffer(h, &out_h2[i], 1u, NULL, 0u) == OMX_ErrorNone);
            ohos_buffer_handle_full *bh = (ohos_buffer_handle_full *)out_h2[i]->pBuffer;
            assert(bh->stride == 1152);
        }
        pthread_mutex_lock(&w.mu);
        while (w.port_en_count == 0u) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);
        for (uint32_t i = 0u; i < new_cnt; i++) assert(comp->FillThisBuffer(h, out_h2[i]) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.fbd_count == 0u) pthread_cond_wait(&w.cv, &w.mu);
        assert(w.err_count == 0u);
        assert(w.psc_count == 1u); /* Zero cascading reconfig storm! */
        uint32_t got_f = w.fbd_lens[0];
        pthread_mutex_unlock(&w.mu);
        assert(got_f == 1152u * 1920u * 3u / 2u);
        assert(__atomic_load_n(&g_r2t5_last_ppu0_ystride, __ATOMIC_ACQUIRE) == 1152u);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        r2t5_wait_state(&w, OMX_StateIdle);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        for (uint32_t i = 0u; i < new_cnt; i++) assert(comp->FreeBuffer(h, 1u, out_h2[i]) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        r2t5_wait_state(&w, OMX_StateLoaded);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }

    /* 2D. I420 256B calc_surface_handle_layout & UseBuffer 16-row odd-height DMTA strip checks */
    {
        struct r2t5_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { r2t5_on_event, r2t5_on_ebd, r2t5_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone && h);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.video.nFrameWidth = 540u; pd.video.nFrameHeight = 960u;
        pd.video.eColorFormat = 28u; /* OHOS_PIXEL_FMT_YCBCR_420_P */
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        OMX_BUFFERHEADERTYPE *bh_hdr = NULL;
        assert(comp->AllocateBuffer(h, &bh_hdr, 1u, NULL, 0u) == OMX_ErrorNone);
        ohos_buffer_handle_full *bh = (ohos_buffer_handle_full *)bh_hdr->pBuffer;
        assert(bh->stride == 768);
        assert(comp->FreeBuffer(h, 1u, bh_hdr) == OMX_ErrorNone);

        uint32_t px16 = (1664u * 2896u * 3u / 2u + 4095u) & ~4095u;
        uint32_t bh_sz = px16 + 4096u;
        int mfd = memfd_create("r2t5_dmta16", MFD_CLOEXEC);
        assert(mfd >= 0 && ftruncate(mfd, (off_t)bh_sz) == 0);
        ohos_buffer_handle_full *ubh = (ohos_buffer_handle_full *)calloc(1u, sizeof(*ubh));
        assert(ubh != NULL);
        ubh->fd = mfd; ubh->width = 1624; ubh->stride = 1664; ubh->height = 2887;
        ubh->size = (int32_t)bh_sz; ubh->format = 24;
        OMX_BUFFERHEADERTYPE *uh = NULL;
        assert(comp->UseBuffer(h, &uh, 1u, NULL, bh_sz, (OMX_U8 *)ubh) == OMX_ErrorNone);
        assert(uh->nAllocLen == px16);
        assert(comp->FreeBuffer(h, 1u, uh) == OMX_ErrorNone);
        close(mfd);
        free(ubh);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }
    printf("PASS [R2-TRACK5-P2C/D] Cross-width 1280x720->1080x1920 reconfig (0 stride pollution) + I420 256B + 16-row DMTA strip\n");

    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    unlink(sock_path);
}

static void test_part3_hw_core_adversarial_regressions(void)
{
    struct dijun_vpu_hw_ctx ctx;
    struct dijun_vpu_sys_ops sops;
    struct dijun_vpu_hw_ops hops;
    fill_mock_ops(&sops, &hops);
    hops.vcdec_init = r2t5_wrap_vcdec_init;
    hops.vcenc_set_preproc = r2t5_wrap_vcenc_set_preproc;
    hops.vcdec_next_picture = r2t5_wrap_vcdec_next_pic_odd;
    assert(dijun_vpu_hw_ctx_init(&ctx, &sops, &hops, NULL, 1) == 0);
    struct dijun_vpu_probe_resp_v2 caps;
    assert(dijun_vpu_hw_probe(&ctx, &caps) == 0);

    /* 3A. Odd-width (541x960) NV12 & NV21 right-edge UV chroma pair preservation in pack_hw_pic_to_surface */
    for (int is_nv21 = 0; is_nv21 <= 1; is_nv21++) {
        uint32_t fmt = is_nv21 ? DIJUN_VPU_FMT_NV21 : DIJUN_VPU_FMT_NV12;
        struct dijun_vpu_create_req_v2 creq;
        memset(&creq, 0, sizeof(creq));
        creq.codec_type = DIJUN_VPU_CODEC_HEVC;
        creq.is_encoder = 0u;
        creq.width = 544u; creq.height = 960u;
        creq.color_format = fmt;
        struct dijun_vpu_hw_session *s = NULL;
        struct dijun_vpu_create_resp_v2 cresp;
        memset(&cresp, 0, sizeof(cresp));
        assert(dijun_vpu_hw_session_create(&ctx, &creq, &s, &cresp) == 0 && s);
        int in_fd = memfd_create("r2t5_odd_in", MFD_CLOEXEC);
        int out_fd = memfd_create("r2t5_odd_out", MFD_CLOEXEC);
        uint8_t au[128]; size_t au_len = 0u;
        r2t5_write_djv2_au(au, sizeof(au), DIJUN_VPU_CODEC_HEVC, 544u, 960u, &au_len);
        assert(ftruncate(in_fd, 4096) == 0 && pwrite(in_fd, au, au_len, 0) == (ssize_t)au_len);
        uint32_t out_sz = 640u * 960u * 3u / 2u;
        assert(ftruncate(out_fd, (off_t)out_sz) == 0);
        g_r2t5_odd_crop_w = 541u; g_r2t5_odd_crop_h = 960u;
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = s->session_id;
        preq.in_bytes_used = (uint32_t)au_len;
        preq.out_capacity = out_sz;
        preq.width = 541u; preq.height = 960u;
        preq.reserved = 0x80000000u | ((fmt & 0x7Fu) << 24) | 640u;
        preq.flags = DIJUN_VPU_FLAG_EOS;
        struct dijun_vpu_process_resp_v2 presp;
        memset(&presp, 0, sizeof(presp));
        assert(dijun_vpu_hw_process_frame(s, &preq, in_fd, out_fd, &presp) == 0);
        assert(presp.out_width == 541u && presp.out_height == 960u && presp.out_stride_bytes == 640u);
        uint8_t *om = (uint8_t *)mmap(NULL, out_sz, PROT_READ, MAP_SHARED, out_fd, 0);
        assert(om != MAP_FAILED);
        const uint8_t *uv0 = om + (size_t)presp.out_stride_bytes * (size_t)presp.out_height;
        assert(uv0[540] == (is_nv21 ? 0x77u : 0x33u));
        assert(uv0[541] == (is_nv21 ? 0x33u : 0x77u));
        assert(uv0[542] == 0x00u); /* Padding strictly starts after even chroma pair */
        munmap(om, out_sz);
        g_r2t5_odd_crop_w = 0u; g_r2t5_odd_crop_h = 0u;
        close(in_fd); close(out_fd);
        dijun_vpu_hw_session_destroy(&ctx, s);
    }

    /* 3B. Explicit 64B ext_stride_bytes=576 preserved at vcdec_init (not overwritten to 640) */
    {
        struct dijun_vpu_create_req_v2 creq;
        memset(&creq, 0, sizeof(creq));
        creq.codec_type = DIJUN_VPU_CODEC_AVC;
        creq.is_encoder = 0u;
        creq.width = 576u; creq.height = 1024u;
        creq.color_format = DIJUN_VPU_FMT_NV12;
        creq.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;
        struct dijun_vpu_hw_session *s = NULL;
        struct dijun_vpu_create_resp_v2 cresp;
        memset(&cresp, 0, sizeof(cresp));
        assert(dijun_vpu_hw_session_create(&ctx, &creq, &s, &cresp) == 0 && s);
        dijun_vpu_hw_dec_release_session(&ctx, s);
        int fd = memfd_create("r2t5_init64", MFD_CLOEXEC);
        uint32_t sz = 576u * 1024u * 3u / 2u;
        assert(fd >= 0 && ftruncate(fd, (off_t)sz) == 0);
        struct dijun_vpu_reg_buf_req rreq;
        memset(&rreq, 0, sizeof(rreq));
        rreq.session_id = s->session_id; rreq.pool_gen = 1u; rreq.buf_id = 0u;
        rreq.size = sz; rreq.stride_bytes = 576u; rreq.chroma_stride = 576u;
        rreq.slice_height = 1024u; rreq.color_format = DIJUN_VPU_FMT_NV12;
        assert(dijun_vpu_hw_reg_out_buf(s, &rreq, fd) == 0);
        __atomic_store_n(&g_r2t5_last_vcdec_init_ys, 0u, __ATOMIC_RELEASE);
        assert(dijun_vpu_hw_dec_init_session(&ctx, s) == 0);
        assert(__atomic_load_n(&g_r2t5_last_vcdec_init_ys, __ATOMIC_ACQUIRE) == 576u);
        close(fd);
        dijun_vpu_hw_session_destroy(&ctx, s);
    }

    /* 3C. Encoder copy-fallback origWidth sync: 540->640 & 576 ZC -> 576 unaligned fallback (640) */
    {
        struct dijun_vpu_create_req_v2 creq;
        memset(&creq, 0, sizeof(creq));
        creq.codec_type = DIJUN_VPU_CODEC_AVC;
        creq.is_encoder = 1u;
        creq.width = 576u; creq.height = 1024u;
        creq.fps = 30u; creq.bitrate = 2000000u;
        creq.color_format = DIJUN_VPU_FMT_NV12;
        struct dijun_vpu_hw_session *s = NULL;
        struct dijun_vpu_create_resp_v2 cresp;
        memset(&cresp, 0, sizeof(cresp));
        assert(dijun_vpu_hw_session_create(&ctx, &creq, &s, &cresp) == 0 && s);
        int in_fd = memfd_create("r2t5_enc_in", MFD_CLOEXEC);
        int out_fd = memfd_create("r2t5_enc_out", MFD_CLOEXEC);
        uint32_t frame_sz = 576u * 1024u * 3u / 2u;
        assert(ftruncate(in_fd, (off_t)(frame_sz + 64u)) == 0);
        assert(ftruncate(out_fd, 262144) == 0);
        struct dijun_vpu_process_req_v2 preq;
        memset(&preq, 0, sizeof(preq));
        preq.session_id = s->session_id;
        preq.in_bytes_used = frame_sz; preq.out_capacity = 262144u;
        preq.width = 576u; preq.height = 1024u;
        preq.reserved = 0x80000000u | ((DIJUN_VPU_FMT_NV12 & 0x7Fu) << 24) | 576u;
        struct dijun_vpu_process_resp_v2 presp;
        memset(&presp, 0, sizeof(presp));
        assert(dijun_vpu_hw_process_frame(s, &preq, in_fd, out_fd, &presp) == 0);
        assert(__atomic_load_n(&g_r2t5_last_vcenc_orig_w, __ATOMIC_ACQUIRE) == 576u);
        preq.in_offset = 16u; /* Breaks 64B IOVA alignment -> forces copy-fallback to 640B hw_yuv_mem */
        assert(dijun_vpu_hw_process_frame(s, &preq, in_fd, out_fd, &presp) == 0);
        assert(__atomic_load_n(&g_r2t5_last_vcenc_orig_w, __ATOMIC_ACQUIRE) == 640u);
        close(in_fd); close(out_fd);
        dijun_vpu_hw_session_destroy(&ctx, s);
    }

    dijun_vpu_hw_ctx_destroy(&ctx);
    printf("PASS [R2-TRACK5-P3] Odd-width UV right-edge (NV12/NV21) + 64B vcdec_init + VENC copy-fallback origWidth\n");
}

int main(int argc, char **argv)
{
    const char *omx_so = (argc > 1 && argv[1] && argv[1][0]) ? argv[1] : NULL;
    assert(omx_so != NULL);
    test_part1_proto_vs_buffer_vdi_math_matrix();
    test_part2_omx_portdef_and_e2e_decode_matrix(omx_so);
    test_part3_hw_core_adversarial_regressions();
    printf("TEST_R2_TRACK5_STRIDE_128B_MATRIX=PASS\n");
    return 0;
}
