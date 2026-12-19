/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * R8-r10 Stage 1E (R10-P0-4) 3-mode (Normal / ASan+UBSan+LSan / TSan) regression
 * suite for bsp/vpu-bridge/src/codec_vdi/libomx_core_vpu.c lifecycle fixes:
 *
 *   T1 (VPU-1): cb_inflight slot pinning across unlocked worker processing and
 *               EmptyBufferDone / FillBufferDone callbacks:
 *               - Concurrent thread invokes FreeBuffer immediately upon callback
 *                 entry while callback sleeps 15ms and reads header + payload;
 *                 FreeBuffer MUST block until callback exits (zero UAF/race).
 *               - Tested on both normal process_pair (EBD + FBD) and standalone
 *                 CODECCONFIG (EBD) paths.
 *   T2 (VPU-2): EmptyThisBuffer / FillThisBuffer strict queue & port guards:
 *               - Wrong-port header -> OMX_ErrorBadPortIndex
 *               - Disabled / disabling port -> OMX_ErrorInvalidState
 *               - Duplicate enqueue of already-queued header -> OMX_ErrorBadParameter
 *   T3 (VPU-3): External output pool unregister on direct port-1 teardown:
 *               - Freeing all port-1 buffers without OMX_CommandPortDisable
 *                 automatically sends OP_UNREG_OUT_POOL and advances sidecar
 *                 active_pool_gen (0 -> 1).
 *               - Freeing all port-1 buffers AFTER OMX_CommandPortDisable does
 *                 NOT send a duplicate OP_UNREG_OUT_POOL (gen stays 1).
 *   T4 (FD):    fd_delta == 0 across entire suite.
 */
#define main w44_legacy_suite_main
#include "test_w44_vpu_v2_suite.c"
#undef main

struct r10_waiter {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    OMX_U32         cur_state;
    uint32_t        ebd_count;
    uint32_t        fbd_count;
    uint32_t        port_dis_count;
    uint32_t        err_count;

    /* VPU-1 race-pinning instrumentation */
    int             hold_ebd;
    int             hold_fbd;
    int             ebd_entered;
    int             ebd_exited;
    int             fbd_entered;
    int             fbd_exited;
    OMX_U32         observed_ebd_size;
    OMX_U32         observed_fbd_size;
};

static OMX_U32 r10_on_event(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                            OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData)
{
    (void)hComp; (void)pEventData;
    struct r10_waiter *w = (struct r10_waiter *)pAppData;
    pthread_mutex_lock(&w->mu);
    if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandStateSet) {
        w->cur_state = nData2;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandPortDisable) {
        w->port_dis_count++;
    } else if (eEvent == OMX_EventError) {
        w->err_count++;
    }
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 r10_on_ebd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct r10_waiter *w = (struct r10_waiter *)pAppData;
    const OMX_BUFFERHEADERTYPE *hdr = (const OMX_BUFFERHEADERTYPE *)pBuffer;
    pthread_mutex_lock(&w->mu);
    int do_hold = w->hold_ebd;
    if (do_hold) {
        w->hold_ebd = 0;
        w->ebd_entered = 1;
        pthread_cond_broadcast(&w->cv);
    }
    pthread_mutex_unlock(&w->mu);

    if (do_hold) {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L };
        nanosleep(&ts, NULL);
        /* Touch hdr & payload after concurrent FreeBuffer attempted to run */
        OMX_U32 sz = hdr->nSize;
        OMX_U32 al = hdr->nAllocLen;
        assert(sz == sizeof(OMX_BUFFERHEADERTYPE));
        assert(al >= 16u);
        pthread_mutex_lock(&w->mu);
        w->observed_ebd_size = sz;
        w->ebd_exited = 1;
        w->ebd_count++;
        pthread_cond_broadcast(&w->cv);
        pthread_mutex_unlock(&w->mu);
        return OMX_ErrorNone;
    }

    pthread_mutex_lock(&w->mu);
    w->ebd_count++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static OMX_U32 r10_on_fbd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct r10_waiter *w = (struct r10_waiter *)pAppData;
    const OMX_BUFFERHEADERTYPE *hdr = (const OMX_BUFFERHEADERTYPE *)pBuffer;
    pthread_mutex_lock(&w->mu);
    int do_hold = w->hold_fbd;
    if (do_hold) {
        w->hold_fbd = 0;
        w->fbd_entered = 1;
        pthread_cond_broadcast(&w->cv);
    }
    pthread_mutex_unlock(&w->mu);

    if (do_hold) {
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 20000000L };
        nanosleep(&ts, NULL);
        OMX_U32 sz = hdr->nSize;
        OMX_U32 al = hdr->nAllocLen;
        assert(sz == sizeof(OMX_BUFFERHEADERTYPE));
        assert(al >= 16u);
        pthread_mutex_lock(&w->mu);
        w->observed_fbd_size = sz;
        w->fbd_exited = 1;
        w->fbd_count++;
        pthread_cond_broadcast(&w->cv);
        pthread_mutex_unlock(&w->mu);
        return OMX_ErrorNone;
    }

    pthread_mutex_lock(&w->mu);
    w->fbd_count++;
    pthread_cond_broadcast(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return OMX_ErrorNone;
}

static void r10_wait_state(struct r10_waiter *w, OMX_U32 target)
{
    pthread_mutex_lock(&w->mu);
    while (w->cur_state != target) {
        pthread_cond_wait(&w->cv, &w->mu);
    }
    pthread_mutex_unlock(&w->mu);
}

struct free_race_arg {
    OMX_COMPONENTTYPE    *comp;
    OMX_HANDLETYPE        h;
    OMX_U32               port;
    OMX_BUFFERHEADERTYPE *hdr;
    struct r10_waiter    *w;
    int                   is_ebd;
    int                   observed_exited_after_free;
};

static void *free_race_thread(void *arg)
{
    struct free_race_arg *a = (struct free_race_arg *)arg;
    pthread_mutex_lock(&a->w->mu);
    while (a->is_ebd ? !a->w->ebd_entered : !a->w->fbd_entered) {
        pthread_cond_wait(&a->w->cv, &a->w->mu);
    }
    pthread_mutex_unlock(&a->w->mu);

    /* FreeBuffer MUST block on cb_inflight > 0 until callback exits! */
    assert(a->comp->FreeBuffer(a->h, a->port, a->hdr) == OMX_ErrorNone);

    pthread_mutex_lock(&a->w->mu);
    a->observed_exited_after_free = a->is_ebd ? a->w->ebd_exited : a->w->fbd_exited;
    pthread_mutex_unlock(&a->w->mu);
    return NULL;
}

static void r10_build_sock_path(char *out, size_t cap, const char *tag)
{
    const char *td = getenv("TMPDIR");
    if (td && td[0] && strlen(td) + strlen(tag) + 24u < cap && strlen(td) + strlen(tag) + 24u < 104u) {
        snprintf(out, cap, "%s/r10_%s_%d.v1", td, tag, (int)getpid());
    } else {
        snprintf(out, cap, "/tmp/r10_%s_%d.v1", tag, (int)getpid());
    }
}

static uint32_t count_live_ext_pool_slots(struct live_srv_handle *srv)
{
    uint32_t cnt = 0u;
    pthread_mutex_lock(&srv->srv.mu);
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        if (srv->srv.sessions[i].in_use && srv->srv.sessions[i].hw_sess) {
            struct dijun_vpu_hw_session *hs = srv->srv.sessions[i].hw_sess;
            pthread_mutex_lock(&hs->buf_mu);
            for (uint32_t j = 0u; j < DIJUN_VPU_MAX_EXT_OUT_BUFS; j++) {
                if (hs->ext_out_pool[j].state != EXT_BUF_FREE) {
                    cnt++;
                }
            }
            pthread_mutex_unlock(&hs->buf_mu);
            break;
        }
    }
    pthread_mutex_unlock(&srv->srv.mu);
    return cnt;
}

static int inspect_ext_iq_reset_done(struct live_srv_handle *srv, int clear_flag)
{
    int val = -1;
    pthread_mutex_lock(&srv->srv.mu);
    for (size_t i = 0u; i < MAX_VPU_SESSIONS; i++) {
        if (srv->srv.sessions[i].in_use && srv->srv.sessions[i].hw_sess) {
            struct dijun_vpu_hw_session *hs = srv->srv.sessions[i].hw_sess;
            pthread_mutex_lock(&hs->op_mu);
            val = hs->ext_iq_reset_done;
            if (clear_flag) {
                hs->ext_iq_reset_done = 0;
            }
            pthread_mutex_unlock(&hs->op_mu);
            break;
        }
    }
    pthread_mutex_unlock(&srv->srv.mu);
    return val;
}

static void test_vpu1_concurrent_free_during_callbacks(const char *omx_so)
{
    char sock_path[128];
    r10_build_sock_path(sock_path, sizeof(sock_path), "vpu1");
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
    assert(pInit() == OMX_ErrorNone);

    /* Part A: Normal process_pair EBD + FBD concurrent FreeBuffer pinning */
    {
        setenv("DIJUN_HWCODEC_MODE", "no_zc", 1);
        struct r10_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        w.hold_ebd = 1;
        w.hold_fbd = 1;
        OMX_CALLBACKTYPE cbs = { r10_on_event, r10_on_ebd, r10_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        OMX_U32 in_cnt = 0u, out_cnt = 0u;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 256u;
            pd.video.nFrameHeight = 192u;
            pd.nBufferCountActual = 4u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            if (pidx == 0u) in_cnt = pd.nBufferCountActual;
            else out_cnt = pd.nBufferCountActual;
        }
        assert(in_cnt >= 1u && in_cnt <= 16u && out_cnt >= 1u && out_cnt <= 16u);

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateIdle);

        int32_t in_fds[16];
        OMX_BUFFERHEADERTYPE *in_h[16] = { 0 };
        OMX_BUFFERHEADERTYPE *out_h[16] = { 0 };
        for (OMX_U32 i = 0u; i < in_cnt; i++) {
            in_fds[i] = -1;
            assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone && in_fds[i] >= 0);
        }
        for (OMX_U32 i = 0u; i < out_cnt; i++) {
            assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 256u * 192u * 3u) == OMX_ErrorNone);
        }

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateExecuting);

        struct free_race_arg fa_in = { comp, h, 0u, in_h[0], &w, 1, 0 };
        struct free_race_arg fa_out = { comp, h, 1u, out_h[0], &w, 0, 0 };
        pthread_t th_in, th_out;
        assert(pthread_create(&th_in, NULL, free_race_thread, &fa_in) == 0);
        assert(pthread_create(&th_out, NULL, free_race_thread, &fa_out) == 0);

        uint8_t *in_map = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[0], 0);
        assert(in_map != MAP_FAILED);
        size_t au_len = build_djv2_hevc_au(in_map, 256u, 192u, 0, 0u, 0u, NULL, 0u);
        munmap(in_map, 65536u);
        assert(au_len > 0u);
        in_h[0]->nOffset = 0u;
        in_h[0]->nFilledLen = (OMX_U32)au_len;
        in_h[0]->nTimeStamp = 33333;
        in_h[0]->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
        out_h[0]->nOffset = 0u;
        out_h[0]->nFilledLen = 0u;

        assert(comp->FillThisBuffer(h, out_h[0]) == OMX_ErrorNone);
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);

        assert(pthread_join(th_in, NULL) == 0);
        assert(pthread_join(th_out, NULL) == 0);
        assert(fa_in.observed_exited_after_free == 1);
        assert(fa_out.observed_exited_after_free == 1);
        assert(w.observed_ebd_size == sizeof(OMX_BUFFERHEADERTYPE));
        assert(w.observed_fbd_size == sizeof(OMX_BUFFERHEADERTYPE));

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateIdle);
        for (OMX_U32 i = 1u; i < in_cnt; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (OMX_U32 i = 1u; i < out_cnt; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateLoaded);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
        unsetenv("DIJUN_HWCODEC_MODE");
    }

    /* Part B: Standalone CODECCONFIG EBD concurrent FreeBuffer pinning */
    {
        struct r10_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        w.hold_ebd = 1;
        OMX_CALLBACKTYPE cbs = { r10_on_event, r10_on_ebd, r10_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        OMX_U32 in_cnt = 0u, out_cnt = 0u;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.nBufferCountActual = pd.nBufferCountMin;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            if (pidx == 0u) in_cnt = pd.nBufferCountActual;
            else out_cnt = pd.nBufferCountActual;
        }
        OMX_BUFFERHEADERTYPE *in_h[16] = { 0 };
        OMX_BUFFERHEADERTYPE *out_h[16] = { 0 };
        for (OMX_U32 i = 0u; i < in_cnt; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, NULL, 4096u) == OMX_ErrorNone);
        for (OMX_U32 i = 0u; i < out_cnt; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 4096u) == OMX_ErrorNone);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateIdle);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateExecuting);

        struct free_race_arg fa_cfg = { comp, h, 0u, in_h[0], &w, 1, 0 };
        pthread_t th_cfg;
        assert(pthread_create(&th_cfg, NULL, free_race_thread, &fa_cfg) == 0);

        static const uint8_t k_sps[] = { 0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1e, 0x9a };
        memcpy(in_h[0]->pBuffer, k_sps, sizeof(k_sps));
        in_h[0]->nOffset = 0u;
        in_h[0]->nFilledLen = (OMX_U32)sizeof(k_sps);
        in_h[0]->nFlags = OMX_BUFFERFLAG_CODECCONFIG;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);

        assert(pthread_join(th_cfg, NULL) == 0);
        assert(fa_cfg.observed_exited_after_free == 1);

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateIdle);
        for (OMX_U32 i = 1u; i < in_cnt; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        for (OMX_U32 i = 0u; i < out_cnt; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateLoaded);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }

    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    unsetenv("DIJUN_VPU_SOCKET");
    printf("PASS [R10-VPU-1] cb_inflight pins slots against concurrent FreeBuffer (EBD/FBD/CODECCONFIG)\n");
}

static void test_vpu2_port_and_duplicate_enqueue_guards(const char *omx_so)
{
    char sock_path[128];
    r10_build_sock_path(sock_path, sizeof(sock_path), "vpu2");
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
    assert(pInit() == OMX_ErrorNone);

    struct r10_waiter w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    OMX_CALLBACKTYPE cbs = { r10_on_event, r10_on_ebd, r10_on_fbd };

    OMX_HANDLETYPE h = NULL;
    assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &w, &cbs) == OMX_ErrorNone);
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

    OMX_PARAM_PORTDEFINITIONTYPE pd;
    OMX_U32 in_cnt = 0u, out_cnt = 0u;
    for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.nBufferCountActual = pd.nBufferCountMin;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        if (pidx == 0u) in_cnt = pd.nBufferCountActual;
        else out_cnt = pd.nBufferCountActual;
    }
    OMX_BUFFERHEADERTYPE *in_h[16] = { 0 };
    OMX_BUFFERHEADERTYPE *out_h[16] = { 0 };
    for (OMX_U32 i = 0u; i < in_cnt; i++) assert(comp->AllocateBuffer(h, &in_h[i], 0u, NULL, 4096u) == OMX_ErrorNone);
    for (OMX_U32 i = 0u; i < out_cnt; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 4096u) == OMX_ErrorNone);
    assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
    r10_wait_state(&w, OMX_StateIdle);

    /* 1. Wrong-port rejection */
    assert(comp->EmptyThisBuffer(h, out_h[0]) == OMX_ErrorBadPortIndex);
    assert(comp->FillThisBuffer(h, in_h[0]) == OMX_ErrorBadPortIndex);

    /* 2. Duplicate enqueue rejection while parked in OMX_StateIdle */
    assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);
    assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorBadParameter);
    assert(comp->FillThisBuffer(h, out_h[0]) == OMX_ErrorNone);
    assert(comp->FillThisBuffer(h, out_h[0]) == OMX_ErrorBadParameter);

    /* 3. Disabled-port rejection */
    assert(comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL) == OMX_ErrorNone);
    assert(comp->FillThisBuffer(h, out_h[0]) == OMX_ErrorInvalidState);
    assert(comp->SendCommand(h, OMX_CommandPortDisable, 0u, NULL) == OMX_ErrorNone);
    assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorInvalidState);

    for (OMX_U32 i = 0u; i < in_cnt; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
    for (OMX_U32 i = 0u; i < out_cnt; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
    pthread_mutex_lock(&w.mu);
    while (w.port_dis_count < 2u) {
        pthread_cond_wait(&w.cv, &w.mu);
    }
    pthread_mutex_unlock(&w.mu);

    assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
    r10_wait_state(&w, OMX_StateLoaded);
    assert(pFreeHandle(h) == OMX_ErrorNone);
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    unsetenv("DIJUN_VPU_SOCKET");
    printf("PASS [R10-VPU-2] wrong-port, disabled-port, and duplicate-enqueue guards verified\n");
}

static void test_vpu3_port1_empty_ext_pool_unreg(const char *omx_so)
{
    char sock_path[128];
    r10_build_sock_path(sock_path, sizeof(sock_path), "vpu3");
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
    assert(pInit() == OMX_ErrorNone);

    uint8_t au_buf[256];
    size_t au_len = build_djv2_hevc_au(au_buf, 256u, 192u, 0, 0u, 0u, NULL, 0u);
    assert(au_len > 0u);

    /* Part A: Free all port-1 ext-pool buffers directly WITHOUT PortDisable -> auto-unreg advances gen 0 -> 1 */
    {
        struct r10_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { r10_on_event, r10_on_ebd, r10_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        OMX_U32 in_cnt = 0u, out_cnt = 0u;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 256u;
            pd.video.nFrameHeight = 192u;
            pd.nBufferCountActual = (pidx == 0u) ? pd.nBufferCountMin : 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            if (pidx == 0u) in_cnt = pd.nBufferCountActual;
            else out_cnt = pd.nBufferCountActual;
        }

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateIdle);

        int32_t in_fds[16];
        OMX_BUFFERHEADERTYPE *in_h[16] = { 0 };
        OMX_BUFFERHEADERTYPE *out_h[16] = { 0 };
        for (OMX_U32 i = 0u; i < in_cnt; i++) {
            in_fds[i] = -1;
            assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone && in_fds[i] >= 0);
        }
        for (OMX_U32 i = 0u; i < out_cnt; i++) {
            uint64_t app_priv_dummy[2] = { 0xCAFEBABE11223344ULL, 0x5566778899AABBCCULL };
            assert(comp->AllocateBuffer(h, &out_h[i], 1u, app_priv_dummy, 0u) == OMX_ErrorNone);
        }

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateExecuting);

        uint8_t *im0 = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[0], 0);
        assert(im0 != MAP_FAILED);
        memcpy(im0, au_buf, au_len);
        munmap(im0, 65536u);
        for (OMX_U32 i = 0u; i < out_cnt; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)au_len;
        in_h[0]->nTimeStamp = 10000; in_h[0]->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 1u) {
            pthread_cond_wait(&w.cv, &w.mu);
        }
        pthread_mutex_unlock(&w.mu);

        OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
        assert(comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &fflg) == OMX_ErrorNone);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);

        /* Sidecar session must currently have all out_cnt ext_pool slots registered */
        assert(count_live_ext_pool_slots(&srv) == out_cnt);
        (void)inspect_ext_iq_reset_done(&srv, 1);

        /* Transition to Idle and free all port 1 buffers directly WITHOUT PortDisable */
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateIdle);
        for (OMX_U32 i = 0u; i + 1u < out_cnt; i++) {
            assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
            assert(count_live_ext_pool_slots(&srv) == out_cnt);
            assert(inspect_ext_iq_reset_done(&srv, 0) == 0);
        }
        /* Freeing the final port-1 buffer MUST trigger OP_UNREG_OUT_POOL -> 0 live slots + 0 active IOVAs */
        assert(comp->FreeBuffer(h, 1u, out_h[out_cnt - 1u]) == OMX_ErrorNone);
        assert(count_live_ext_pool_slots(&srv) == 0u);
        assert(inspect_ext_iq_reset_done(&srv, 0) == 1);
        assert(mock_active_iova_count() == 0u);

        for (OMX_U32 i = 0u; i < in_cnt; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateLoaded);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }

    /* Part B: Normal PortDisable(1) -> FreeBuffer all port-1 slots -> NO duplicate unreg (gen stays 1) */
    {
        struct r10_waiter w;
        memset(&w, 0, sizeof(w));
        pthread_mutex_init(&w.mu, NULL);
        pthread_cond_init(&w.cv, NULL);
        OMX_CALLBACKTYPE cbs = { r10_on_event, r10_on_ebd, r10_on_fbd };

        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &w, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        OMX_U32 in_cnt = 0u, out_cnt = 0u;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = pidx;
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            pd.video.nFrameWidth = 256u;
            pd.video.nFrameHeight = 192u;
            pd.nBufferCountActual = (pidx == 0u) ? pd.nBufferCountMin : 12u;
            assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
            if (pidx == 0u) in_cnt = pd.nBufferCountActual;
            else out_cnt = pd.nBufferCountActual;
        }

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateIdle);

        int32_t in_fds[16];
        OMX_BUFFERHEADERTYPE *in_h[16] = { 0 };
        OMX_BUFFERHEADERTYPE *out_h[16] = { 0 };
        for (OMX_U32 i = 0u; i < in_cnt; i++) {
            in_fds[i] = -1;
            assert(comp->AllocateBuffer(h, &in_h[i], 0u, &in_fds[i], 65536u) == OMX_ErrorNone && in_fds[i] >= 0);
        }
        for (OMX_U32 i = 0u; i < out_cnt; i++) {
            uint64_t app_priv_dummy[2] = { 0xCAFEBABE11223344ULL, 0x5566778899AABBCCULL };
            assert(comp->AllocateBuffer(h, &out_h[i], 1u, app_priv_dummy, 0u) == OMX_ErrorNone);
        }

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateExecuting);

        uint8_t *im0 = (uint8_t *)mmap(NULL, 65536u, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[0], 0);
        assert(im0 != MAP_FAILED);
        memcpy(im0, au_buf, au_len);
        munmap(im0, 65536u);
        for (OMX_U32 i = 0u; i < out_cnt; i++) {
            out_h[i]->nOffset = 0u; out_h[i]->nFilledLen = 0u;
            assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        }
        in_h[0]->nOffset = 0u; in_h[0]->nFilledLen = (OMX_U32)au_len;
        in_h[0]->nTimeStamp = 20000; in_h[0]->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h[0]) == OMX_ErrorNone);

        pthread_mutex_lock(&w.mu);
        while (w.fbd_count < 1u) {
            pthread_cond_wait(&w.cv, &w.mu);
        }
        pthread_mutex_unlock(&w.mu);

        OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
        assert(comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &fflg) == OMX_ErrorNone);
        assert((fflg.nU32 & DIJUN_VPU_FLAG_EXT_POOL_MODE) != 0u);

        assert(count_live_ext_pool_slots(&srv) == out_cnt);
        (void)inspect_ext_iq_reset_done(&srv, 1);
        assert(comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL) == OMX_ErrorNone);
        /* Wait briefly for worker to process PortDisable unreg (live slots -> 0) */
        for (int tries = 0; tries < 200 && count_live_ext_pool_slots(&srv) > 0u; tries++) {
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 5000000L };
            nanosleep(&ts, NULL);
        }
        assert(count_live_ext_pool_slots(&srv) == 0u);
        assert(inspect_ext_iq_reset_done(&srv, 1) == 1);

        for (OMX_U32 i = 0u; i < out_cnt; i++) {
            assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        }
        pthread_mutex_lock(&w.mu);
        while (w.port_dis_count < 1u) {
            pthread_cond_wait(&w.cv, &w.mu);
        }
        pthread_mutex_unlock(&w.mu);
        /* Must NOT trigger a redundant OP_UNREG_OUT_POOL (ext_iq_reset_done stays 0) */
        assert(inspect_ext_iq_reset_done(&srv, 0) == 0);
        assert(count_live_ext_pool_slots(&srv) == 0u);
        assert(mock_active_iova_count() == 0u);

        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateIdle);
        for (OMX_U32 i = 0u; i < in_cnt; i++) assert(comp->FreeBuffer(h, 0u, in_h[i]) == OMX_ErrorNone);
        assert(comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL) == OMX_ErrorNone);
        r10_wait_state(&w, OMX_StateLoaded);
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&w.cv);
        pthread_mutex_destroy(&w.mu);
    }

    assert(pDeinit() == OMX_ErrorNone);
    dlclose(dl);
    stop_live_mock_server(&srv);
    unsetenv("DIJUN_VPU_SOCKET");
    printf("PASS [R10-VPU-3] direct port-1 empty ext-pool auto-unreg & zero duplicate on PortDisable\n");
}

int main(int argc, char **argv)
{
    assert(argc >= 2 && argv[1] && argv[1][0]);
    const char *omx_so = argv[1];
    int fd_start = count_open_fds();

    test_vpu1_concurrent_free_during_callbacks(omx_so);
    test_vpu2_port_and_duplicate_enqueue_guards(omx_so);
    test_vpu3_port1_empty_ext_pool_unreg(omx_so);

    int fd_end = count_open_fds();
    assert(fd_end == fd_start);
    printf("TEST_R8_R10_VPU_LIFECYCLE=PASS fd_delta=%d\n", fd_end - fd_start);
    return 0;
}
