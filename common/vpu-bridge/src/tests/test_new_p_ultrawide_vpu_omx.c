/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * test_new_p_ultrawide_vpu_omx.c - NEW-P Ultrawide Landscape (3360x1440 /
 * 1680x720 / 3352x1432 / 1672x712) + 1080p / 4K VPU/OMX Port Negotiation
 * Offline Reproducer & 3-Mode Sanitizer Regression Suite
 *
 * Verifies every root cause of NEW-P (LOLM com.tencent.lolm.hw sid=5/6
 * emitted=0 black login video) end-to-end against real dijun_vpu_hw_dec.c,
 * dijun_vpu_codec_sw.h, dijun_vpu_ipc_server.c, and libomx_core_vpu.c using
 * real ffmpeg/libx264-generated H.264 Annex-B test streams:
 *   T1: High-Profile 3360x1440 cqm=jvt (seq_scaling_matrix_present_flag=1)
 *       standalone CODECCONFIG + Port 0 >= 2MiB & >= 8 bufs + emitted == 12
 *   T2: 1920x1080 -> 1680x720 & 3360x1440 -> 1680x720 initial dim mismatch
 *       (reproduces dropped IDR / stale stride & nBufferSize before fix;
 *       verifies clean reconfig, AU0 replay, shrunk nBufferSize, emitted == 12)
 *   T3: Non-16/64/128 cropped ultrawide 3352x1432 & 1672x712 (both PPU0
 *       compact crop active AND uncropped MB-aligned geo_min_sz rejection)
 *   T4: HDRS_RDY data_left==0 no-spin (1 call vs 64x spin) &
 *       0 < data_left < cur_len with next_va==NULL cursor advance to IDR
 *   T5: LOLM silicon profile 3360x1440 (avail=16 & tight avail=12->14
 *       headroom_expand + 64B->128B stride rescale) & 1680x720 +
 *       FillBufferDone-before-PortSettingsChanged event ordering
 *   T6: Standard 1920x1080 (1080p) & 3840x2160 (4K) H.264 hardware decode
 *       regression checks (hdrs_rdy -> dec_layout -> emitted == N, fd_delta=0)
 * ============================================================================ */

#define main w44_legacy_suite_main
#include "../../tests/test_w44_vpu_v2_suite.c"
#undef main

#include "dijun_vpu_ondevice_bench_utils.h"

#include <stdarg.h>
#include <sys/mman.h>

static int g_np_pass = 0;
static int g_np_fail = 0;

static void np_check(int cond, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    if (cond) {
        g_np_pass++;
        printf("  [PASS] ");
    } else {
        g_np_fail++;
        printf("  [FAIL] ");
    }
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
    fflush(stdout);
}

/* ---- Instrumented Mock VC9000D Wrappers ---- */

enum np_ev_kind {
    NP_EV_EBD = 1,
    NP_EV_FBD = 2,
    NP_EV_PSC = 3,
    NP_EV_PSC_CROP = 4,
    NP_EV_ERR = 5,
    NP_EV_PORT_DIS = 6,
    NP_EV_PORT_EN = 7
};

static uint32_t g_np_hdrs_rdy_cnt = 0u;
static uint32_t g_np_set_info_cnt = 0u;
static uint32_t g_np_decode_calls = 0u;
static uint32_t g_np_last_ystride = 0u;
static uint32_t g_np_last_cstride = 0u;
static uint32_t g_np_last_crop_en = 0u;
static uint32_t g_np_last_crop_w = 0u;
static uint32_t g_np_last_crop_h = 0u;

/* Per-test fault/behavior knobs (all atomic for TSan cleanliness) */
static int      g_np_reject_pp_crop_once = 0;
static int      g_np_force_hdrs_zero_left = 0;
static int      g_np_force_hdrs_null_nextva = 0;
static int      g_np_require_idr_before_emit = 0;
static uint32_t g_np_override_getinfo_w = 0u;
static uint32_t g_np_override_getinfo_h = 0u;
static uint32_t g_np_override_crop_w = 0u;
static uint32_t g_np_override_crop_h = 0u;
static int      g_np_seen_idr_since_info_set = 0;

/* P0-3 dynamic sub-16px crop mock knobs for vcdec_next_picture */
static int      g_np_dyn_crop_mode = 0; /* 0=off, 1=const (0,0,3352,1432), 2=switch at frame 6 -> (4,2,3348,1430), 3=emit 1680x720 dim drop on frame 1 (P0-2 T10B) */
static uint32_t g_np_next_pic_emitted = 0u;
/* P1-2 realistic VC9000D VCDecGetBufferInfo scaling with configured PPU0 YSTRIDE */
static int      g_np_bufinfo_scale_by_ystride = 0;
static uint32_t g_np_bufinfo_scale_h = 0u;

static void np_reset_hw_hooks(void)
{
    __atomic_store_n(&g_np_hdrs_rdy_cnt, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_set_info_cnt, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_decode_calls, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_last_ystride, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_last_cstride, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_last_crop_en, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_last_crop_w, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_last_crop_h, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_reject_pp_crop_once, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_force_hdrs_zero_left, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_force_hdrs_null_nextva, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_require_idr_before_emit, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_getinfo_w, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_getinfo_h, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_crop_w, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_crop_h, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_seen_idr_since_info_set, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_dyn_crop_mode, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_next_pic_emitted, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_bufinfo_scale_by_ystride, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_bufinfo_scale_h, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_hdrs_override_min_sz, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_hdrs_override_buf_num, 0u, __ATOMIC_RELEASE);
}

static int32_t np_wrap_vcdec_get_buf_info(void *inst, void *binfo)
{
    int32_t r = mock_vcdec_get_buf_info(inst, binfo);
    if ((r == 0 || r == 2) && binfo &&
        __atomic_load_n(&g_np_bufinfo_scale_by_ystride, __ATOMIC_ACQUIRE)) {
        uint32_t ys = __atomic_load_n(&g_np_last_ystride, __ATOMIC_ACQUIRE);
        uint32_t sh = __atomic_load_n(&g_np_bufinfo_scale_h, __ATOMIC_ACQUIRE);
        if (ys >= 64u && sh >= 16u) {
            uint32_t sz = (uint32_t)((uint64_t)ys * (uint64_t)sh * 3ULL / 2ULL);
            memcpy((uint8_t *)binfo + 0x00u, &sz, 4u);
        }
    }
    return r;
}

static int32_t np_wrap_vcdec_next_picture(void *inst, void *pic_ptr, uint32_t eos)
{
    int32_t r = mock_vcdec_next_picture(inst, pic_ptr, eos);
    int mode = __atomic_load_n(&g_np_dyn_crop_mode, __ATOMIC_ACQUIRE);
    if (r == DIJUN_VCDEC_PIC_RDY && pic_ptr && mode > 0) {
        uint32_t idx = __atomic_fetch_add(&g_np_next_pic_emitted, 1u, __ATOMIC_ACQ_REL);
        uint32_t cx = 0u, cy = 0u, cw = 3352u, ch = 1432u;
        if (mode == 2 && idx >= 5u) {
            cx = 4u; cy = 2u; cw = 3348u; ch = 1430u;
        } else if (mode == 3) {
            cx = 0u; cy = 0u; cw = 1680u; ch = 720u;
        }
        uint8_t *p = (uint8_t *)pic_ptr;
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_X, &cx, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_Y, &cy, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_W, &cw, 4u);
        memcpy(p + DIJUN_VCDEC_PIC_OFF_CROP_H, &ch, 4u);
    }
    return r;
}

static size_t np_find_avc_idr_offset(const uint8_t *buf, size_t len)
{
    for (size_t i = 0u; i + 4u < len; i++) {
        size_t sc = 0u;
        if (buf[i] == 0u && buf[i + 1u] == 0u && buf[i + 2u] == 1u) sc = 3u;
        else if (buf[i] == 0u && buf[i + 1u] == 0u && buf[i + 2u] == 0u && buf[i + 3u] == 1u) sc = 4u;
        if (sc > 0u && i + sc < len) {
            uint8_t nt = buf[i + sc] & 0x1fu;
            if (nt == 5u) return i;
        }
    }
    return len;
}

static int32_t np_wrap_vcdec_get_info(void *inst, void *info)
{
    int32_t r = mock_vcdec_get_info(inst, info);
    if (r == 0 && info) {
        uint32_t ow = __atomic_load_n(&g_np_override_getinfo_w, __ATOMIC_ACQUIRE);
        uint32_t oh = __atomic_load_n(&g_np_override_getinfo_h, __ATOMIC_ACQUIRE);
        uint32_t cw = __atomic_load_n(&g_np_override_crop_w, __ATOMIC_ACQUIRE);
        uint32_t ch = __atomic_load_n(&g_np_override_crop_h, __ATOMIC_ACQUIRE);
        uint8_t *p = (uint8_t *)info;
        if (ow >= 16u && oh >= 16u) {
            memcpy(p + 0x18u, &ow, 4u);
            memcpy(p + 0x1cu, &oh, 4u);
        }
        if (cw >= 16u && ch >= 16u) {
            uint32_t zero = 0u;
            memcpy(p + 0x54u, &zero, 4u);
            memcpy(p + 0x58u, &cw, 4u);
            memcpy(p + 0x5cu, &zero, 4u);
            memcpy(p + 0x60u, &ch, 4u);
        }
    }
    return r;
}

static int32_t np_wrap_vcdec_set_info(void *inst, const void *cfg_ptr)
{
    if (cfg_ptr) {
        const uint8_t *sc = (const uint8_t *)cfg_ptr;
        uint32_t ys = 0u, cs = 0u, cen = 0u, cw = 0u, ch = 0u;
        memcpy(&ys, sc + DIJUN_VCDEC_SET_OFF_PPU0_YSTRIDE, 4u);
        memcpy(&cs, sc + DIJUN_VCDEC_SET_OFF_PPU0_CSTRIDE, 4u);
        memcpy(&cen, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_EN, 4u);
        memcpy(&cw, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_W, 4u);
        memcpy(&ch, sc + DIJUN_VCDEC_SET_OFF_PPU0_CROP_H, 4u);
        if (cen != 0u && __atomic_load_n(&g_np_reject_pp_crop_once, __ATOMIC_ACQUIRE)) {
            return -1;
        }
        __atomic_store_n(&g_np_last_ystride, ys, __ATOMIC_RELEASE);
        __atomic_store_n(&g_np_last_cstride, cs, __ATOMIC_RELEASE);
        __atomic_store_n(&g_np_last_crop_en, cen, __ATOMIC_RELEASE);
        __atomic_store_n(&g_np_last_crop_w, cw, __ATOMIC_RELEASE);
        __atomic_store_n(&g_np_last_crop_h, ch, __ATOMIC_RELEASE);
    }
    int32_t r = mock_vcdec_set_info(inst, cfg_ptr);
    if (r == 0) {
        __atomic_fetch_add(&g_np_set_info_cnt, 1u, __ATOMIC_ACQ_REL);
        __atomic_store_n(&g_np_seen_idr_since_info_set, 0, __ATOMIC_RELEASE);
    }
    return r;
}

static int32_t np_wrap_vcdec_decode(void *inst, void *out_ptr, const void *in_ptr)
{
    __atomic_fetch_add(&g_np_decode_calls, 1u, __ATOMIC_ACQ_REL);
    const uint8_t *din = (const uint8_t *)in_ptr;
    uint8_t *dout = (uint8_t *)out_ptr;
    const uint8_t *cur_va = NULL;
    uint64_t cur_ba = 0u;
    uint32_t dlen = 0u;
    if (din) {
        memcpy(&cur_va, din + 0x10u, sizeof(void *));
        memcpy(&dlen, din + 0x18u, 4u);
        memcpy(&cur_ba, din + 0x20u, 8u);
    }

    struct mock_vcdec_inst *di = (struct mock_vcdec_inst *)inst;

    /* T4A: Simulate hardware consuming an AU header packet and returning
     * HDRS_RDY with data_left == 0 (entire buffer consumed in this call). */
    if (__atomic_load_n(&g_np_force_hdrs_zero_left, __ATOMIC_ACQUIRE) &&
        di && cur_va && dlen > 4u) {
        struct dijun_vpu_bs_scan_info sc;
        dijun_vpu_scan_bitstream(DIJUN_VPU_CODEC_AVC, cur_va, dlen, &sc);
        if (!di->hdrs_reported) {
            di->seq_w = sc.parsed_w ? sc.parsed_w : 1680u;
            di->seq_h = sc.parsed_h ? sc.parsed_h : 720u;
            di->hdrs_reported = 1;
        }
        const uint8_t *end_va = cur_va + dlen;
        uint64_t end_ba = cur_ba + dlen;
        uint32_t zero_left = 0u;
        memcpy(dout + 0x00u, &end_va, sizeof(void *));
        memcpy(dout + 0x08u, &end_ba, 8u);
        memcpy(dout + 0x10u, &zero_left, 4u);
        __atomic_fetch_add(&g_np_hdrs_rdy_cnt, 1u, __ATOMIC_ACQ_REL);
        return DIJUN_VCDEC_HDRS_RDY;
    }

    /* T4B: Simulate hardware consuming SPS+PPS from an SPS+PPS+IDR AU and returning
     * HDRS_RDY with 0 < data_left < cur_len while leaving pStrmCurrAddress == NULL.
     * On re-entry, if caller failed to advance past SPS+PPS to IDR, refuse to decode! */
    if (__atomic_load_n(&g_np_force_hdrs_null_nextva, __ATOMIC_ACQUIRE) &&
        di && cur_va && dlen > 8u) {
        size_t idr_off = np_find_avc_idr_offset(cur_va, dlen);
        if (idr_off > 0u && idr_off < dlen) {
            struct dijun_vpu_bs_scan_info sc;
            dijun_vpu_scan_bitstream(DIJUN_VPU_CODEC_AVC, cur_va, dlen, &sc);
            if (!di->hdrs_reported) {
                di->seq_w = sc.parsed_w ? sc.parsed_w : 1680u;
                di->seq_h = sc.parsed_h ? sc.parsed_h : 720u;
                di->hdrs_reported = 1;
            }
            const uint8_t *null_va = NULL;
            uint64_t zero_ba = 0u;
            uint32_t rem = (uint32_t)(dlen - idr_off);
            memcpy(dout + 0x00u, &null_va, sizeof(void *));
            memcpy(dout + 0x08u, &zero_ba, 8u);
            memcpy(dout + 0x10u, &rem, 4u);
            __atomic_fetch_add(&g_np_hdrs_rdy_cnt, 1u, __ATOMIC_ACQ_REL);
            return DIJUN_VCDEC_HDRS_RDY;
        }
    }

    /* Realistic silicon H.264 DPB gate: after VCDecSetInfo on a new pool, non-IDR
     * P/B slices arriving without a preceding IDR cannot reconstruct a picture! */
    if (__atomic_load_n(&g_np_require_idr_before_emit, __ATOMIC_ACQUIRE) &&
        di && di->hdrs_reported && di->info_set && cur_va && dlen > 4u) {
        struct dijun_vpu_bs_scan_info sc;
        dijun_vpu_scan_bitstream(DIJUN_VPU_CODEC_AVC, cur_va, dlen, &sc);
        if (sc.has_idr) {
            __atomic_store_n(&g_np_seen_idr_since_info_set, 1, __ATOMIC_RELEASE);
        } else if (!__atomic_load_n(&g_np_seen_idr_since_info_set, __ATOMIC_ACQUIRE)) {
            const uint8_t *end_va = cur_va + dlen;
            uint64_t end_ba = cur_ba + dlen;
            uint32_t zero_left = 0u;
            memcpy(dout + 0x00u, &end_va, sizeof(void *));
            memcpy(dout + 0x08u, &end_ba, 8u);
            memcpy(dout + 0x10u, &zero_left, 4u);
            return DIJUN_VCDEC_STRM_PROCESSED;
        }
    }

    int32_t r = mock_vcdec_decode(inst, out_ptr, in_ptr);
    if (r == DIJUN_VCDEC_HDRS_RDY) {
        __atomic_fetch_add(&g_np_hdrs_rdy_cnt, 1u, __ATOMIC_ACQ_REL);
    }
    return r;
}

/* ---- OMX Event Recorder & Full HCodec-Equivalent Client Harness ---- */

struct np_omx_client {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    OMX_U32         state;
    uint32_t        port_dis_cnt;
    uint32_t        port_en_cnt;
    uint32_t        psc_cnt;
    uint32_t        psc_crop_cnt;
    uint32_t        ebd_cnt;
    uint32_t        fbd_cnt;
    uint32_t        fbd_nonempty_cnt;
    uint32_t        fbd_eos_cnt;
    uint32_t        err_cnt;
    OMX_U32         last_err;
    uint32_t        ev_cnt;
    uint32_t        ev_log[256];
    OMX_BUFFERHEADERTYPE *fbd_q[128];
    uint32_t        fbd_q_head;
    uint32_t        fbd_q_tail;
    uint32_t        fbd_q_cnt;
    OMX_BUFFERHEADERTYPE *ebd_q[128];
    uint32_t        ebd_q_head;
    uint32_t        ebd_q_tail;
    uint32_t        ebd_q_cnt;
};

static OMX_U32 np_on_event(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_U32 eEvent,
                           OMX_U32 nData1, OMX_U32 nData2, OMX_PTR pEventData)
{
    (void)hComp; (void)pEventData;
    struct np_omx_client *c = (struct np_omx_client *)pAppData;
    pthread_mutex_lock(&c->mu);
    if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandStateSet) {
        c->state = nData2;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandPortDisable) {
        c->port_dis_cnt++;
        if (c->ev_cnt < 256u) c->ev_log[c->ev_cnt++] = NP_EV_PORT_DIS;
    } else if (eEvent == OMX_EventCmdComplete && nData1 == OMX_CommandPortEnable) {
        c->port_en_cnt++;
        if (c->ev_cnt < 256u) c->ev_log[c->ev_cnt++] = NP_EV_PORT_EN;
    } else if (eEvent == OMX_EventPortSettingsChanged) {
        if (nData2 == OMX_IndexConfigCommonOutputCropAlt) {
            c->psc_crop_cnt++;
            if (c->ev_cnt < 256u) c->ev_log[c->ev_cnt++] = NP_EV_PSC_CROP;
        } else {
            c->psc_cnt++;
            if (c->ev_cnt < 256u) c->ev_log[c->ev_cnt++] = NP_EV_PSC;
        }
    } else if (eEvent == OMX_EventError) {
        c->err_cnt++;
        c->last_err = nData1;
        if (c->ev_cnt < 256u) c->ev_log[c->ev_cnt++] = NP_EV_ERR;
    }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return OMX_ErrorNone;
}

static OMX_U32 np_on_ebd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct np_omx_client *c = (struct np_omx_client *)pAppData;
    pthread_mutex_lock(&c->mu);
    c->ebd_cnt++;
    if (c->ev_cnt < 256u) c->ev_log[c->ev_cnt++] = NP_EV_EBD;
    if (c->ebd_q_cnt < 128u) {
        c->ebd_q[c->ebd_q_tail] = (OMX_BUFFERHEADERTYPE *)pBuffer;
        c->ebd_q_tail = (c->ebd_q_tail + 1u) % 128u;
        c->ebd_q_cnt++;
    }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return OMX_ErrorNone;
}

static OMX_U32 np_on_fbd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    (void)hComp;
    struct np_omx_client *c = (struct np_omx_client *)pAppData;
    OMX_BUFFERHEADERTYPE *hdr = (OMX_BUFFERHEADERTYPE *)pBuffer;
    pthread_mutex_lock(&c->mu);
    c->fbd_cnt++;
    if (hdr && hdr->nFilledLen > 0u) {
        c->fbd_nonempty_cnt++;
        if (c->ev_cnt < 256u) c->ev_log[c->ev_cnt++] = NP_EV_FBD;
    }
    if (hdr && (hdr->nFlags & OMX_BUFFERFLAG_EOS)) c->fbd_eos_cnt++;
    if (c->fbd_q_cnt < 128u) {
        c->fbd_q[c->fbd_q_tail] = hdr;
        c->fbd_q_tail = (c->fbd_q_tail + 1u) % 128u;
        c->fbd_q_cnt++;
    }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return OMX_ErrorNone;
}

static int np_wait_cond_ms(struct np_omx_client *c, uint32_t ms)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t ns = (uint64_t)ts.tv_nsec + (uint64_t)ms * 1000000ULL;
    ts.tv_sec += (time_t)(ns / 1000000000ULL);
    ts.tv_nsec = (long)(ns % 1000000000ULL);
    return pthread_cond_timedwait(&c->cv, &c->mu, &ts);
}

static int np_wait_state(struct np_omx_client *c, OMX_U32 target, uint32_t timeout_ms)
{
    uint64_t dl = dijun_bench_now_ns() + (uint64_t)timeout_ms * 1000000ULL;
    pthread_mutex_lock(&c->mu);
    while (c->state != target && dijun_bench_now_ns() < dl) {
        (void)np_wait_cond_ms(c, 50u);
    }
    int ok = (c->state == target);
    pthread_mutex_unlock(&c->mu);
    return ok;
}

struct np_ext_pool {
    uint32_t                cnt;
    OMX_BUFFERHEADERTYPE   *hdrs[32];
    ohos_buffer_handle_full bhs[32];
    int                     fds[32];
    size_t                  slot_sz;
    uint32_t                stride_b;
    uint32_t                slice_h;
};

static int np_alloc_ext_pool(OMX_HANDLETYPE h, OMX_COMPONENTTYPE *comp,
                             struct np_ext_pool *pool, uint32_t cnt,
                             uint32_t width_px, uint32_t stride_b, uint32_t slice_h, size_t slot_sz)
{
    memset(pool, 0, sizeof(*pool));
    for (uint32_t i = 0u; i < 32u; i++) pool->fds[i] = -1;
    if (cnt > 32u) cnt = 32u;
    pool->cnt = cnt;
    pool->slot_sz = slot_sz;
    pool->stride_b = stride_b;
    pool->slice_h = slice_h;

    for (uint32_t i = 0u; i < cnt; i++) {
        int fd = (int)syscall(SYS_memfd_create, "np_ext_out", 0u);
        if (fd < 0 || ftruncate(fd, (off_t)slot_sz) != 0) {
            if (fd >= 0) close(fd);
            return -1;
        }
        pool->fds[i] = fd;
        memset(&pool->bhs[i], 0, sizeof(pool->bhs[i]));
        pool->bhs[i].fd = fd;
        pool->bhs[i].width = (int32_t)(width_px ? width_px : stride_b);
        pool->bhs[i].stride = (int32_t)stride_b;
        pool->bhs[i].height = (int32_t)slice_h;
        pool->bhs[i].size = (int32_t)slot_sz;
        pool->bhs[i].format = OHOS_PIXEL_FMT_YCBCR_420_SP;
        pool->bhs[i].usage = 0x8408ULL;
        if (comp->UseBuffer(h, &pool->hdrs[i], 1u, NULL,
                            (OMX_U32)sizeof(pool->bhs[i]),
                            (OMX_U8 *)&pool->bhs[i]) != OMX_ErrorNone || !pool->hdrs[i]) {
            return -2;
        }
    }
    return 0;
}

static void np_free_ext_pool(OMX_HANDLETYPE h, OMX_COMPONENTTYPE *comp, struct np_ext_pool *pool)
{
    for (uint32_t i = 0u; i < pool->cnt; i++) {
        if (pool->hdrs[i]) {
            (void)comp->FreeBuffer(h, 1u, pool->hdrs[i]);
            pool->hdrs[i] = NULL;
        }
        if (pool->fds[i] >= 0) {
            close(pool->fds[i]);
            pool->fds[i] = -1;
        }
    }
    pool->cnt = 0u;
}

struct np_run_params {
    const char *tag;
    const char *stream_file;
    uint32_t    init_w;
    uint32_t    init_h;
    uint32_t    init_out_bufs;
    size_t      override_init_slot_sz;
    uint32_t    override_init_stride;
    uint32_t    override_init_slice_h;
    int         send_standalone_codeccfg;
    int         single_au_only;
};

struct np_run_result {
    uint32_t init_port0_buf_cnt;
    uint32_t init_port0_buf_sz;
    uint32_t post_set_port0_buf_sz;
    uint32_t codeccfg_psc_cnt;
    uint32_t psc_cnt;
    uint32_t psc_crop_cnt;
    uint32_t final_w;
    uint32_t final_h;
    uint32_t final_stride;
    uint32_t final_slice_h;
    uint32_t final_buf_sz;
    uint32_t reconfig_slice_h;
    uint32_t reconfig_buf_sz;
    uint32_t final_buf_cnt;
    uint32_t hdrs_rdy_cnt;
    uint32_t set_info_cnt;
    uint32_t last_ppu0_ystride;
    uint32_t last_ppu0_crop_en;
    uint32_t last_ppu0_crop_w;
    uint32_t last_ppu0_crop_h;
    uint32_t emitted_frames;
    uint32_t emitted_after_reconfig;
    uint32_t eos_seen;
    uint32_t err_cnt;
    int      psc_before_fbd_violation;
    int      psc_before_ebd_violation;
    OMX_S32  final_crop_x;
    OMX_S32  final_crop_y;
    OMX_U32  final_crop_w;
    OMX_U32  final_crop_h;
};

typedef OMX_U32 (*fn_omx_init_t)(void);
typedef OMX_U32 (*fn_omx_deinit_t)(void);
typedef OMX_U32 (*fn_omx_get_handle_t)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *);
typedef OMX_U32 (*fn_omx_free_handle_t)(OMX_HANDLETYPE);

static int np_run_omx_stream(fn_omx_get_handle_t pGetHandle,
                             fn_omx_free_handle_t pFreeHandle,
                             const char *streams_dir,
                             const struct np_run_params *cfg,
                             struct np_run_result *res)
{
    memset(res, 0, sizeof(*res));
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", streams_dir, cfg->stream_file);
    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    if (dijun_bench_read_entire_file(path, &raw, &raw_len) != 0 || !raw || raw_len < 64u) {
        fprintf(stderr, "ERROR: cannot load stream %s\n", path);
        return -ENOENT;
    }

    struct dijun_bitstream_au_list aus;
    memset(&aus, 0, sizeof(aus));
    if (dijun_bench_parse_annexb(raw, raw_len, DIJUN_BENCH_CODEC_AVC, 30u, &aus) != 0 || aus.count == 0u) {
        free(raw);
        fprintf(stderr, "ERROR: cannot parse annexb %s\n", path);
        return -EINVAL;
    }

    struct np_omx_client cl;
    memset(&cl, 0, sizeof(cl));
    pthread_mutex_init(&cl.mu, NULL);
    pthread_cond_init(&cl.cv, NULL);
    OMX_CALLBACKTYPE cbs = { np_on_event, np_on_ebd, np_on_fbd };

    OMX_HANDLETYPE h = NULL;
    if (pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &cl, &cbs) != OMX_ErrorNone || !h) {
        dijun_bench_free_au_list(&aus);
        free(raw);
        pthread_cond_destroy(&cl.cv);
        pthread_mutex_destroy(&cl.mu);
        return -EIO;
    }
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

    OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
    (void)comp->SetParameter(h, OMX_IndexExtUseBufferType, &abt);

    OMX_PARAM_PORTDEFINITIONTYPE pd0, pd1;
    memset(&pd0, 0, sizeof(pd0));
    pd0.nSize = sizeof(pd0); pd0.nVersion = 0x01010002u; pd0.nPortIndex = 0u;
    (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd0);
    res->init_port0_buf_cnt = pd0.nBufferCountActual;
    res->init_port0_buf_sz  = pd0.nBufferSize;

    pd0.video.nFrameWidth = cfg->init_w;
    pd0.video.nFrameHeight = cfg->init_h;
    (void)comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd0);
    (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd0);
    res->post_set_port0_buf_sz = pd0.nBufferSize;

    memset(&pd1, 0, sizeof(pd1));
    pd1.nSize = sizeof(pd1); pd1.nVersion = 0x01010002u; pd1.nPortIndex = 1u;
    (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd1);
    pd1.video.nFrameWidth = cfg->init_w;
    pd1.video.nFrameHeight = cfg->init_h;
    pd1.video.eColorFormat = 24u; /* NV12 */
    if (cfg->init_out_bufs > 0u) pd1.nBufferCountActual = cfg->init_out_bufs;
    (void)comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd1);
    (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd1);

    uint32_t in_buf_cnt = pd0.nBufferCountActual;
    if (in_buf_cnt < 4u) in_buf_cnt = 4u;
    if (in_buf_cnt > 8u) in_buf_cnt = 8u;
    uint32_t in_buf_sz = pd0.nBufferSize;
    if (in_buf_sz < 524288u) in_buf_sz = 524288u;

    OMX_BUFFERHEADERTYPE *in_hdrs[8] = { 0 };
    int32_t in_fds[8];
    for (uint32_t i = 0u; i < 8u; i++) in_fds[i] = -1;
    for (uint32_t i = 0u; i < in_buf_cnt; i++) {
        (void)comp->AllocateBuffer(h, &in_hdrs[i], 0u, &in_fds[i], in_buf_sz);
    }

    uint32_t init_sb = cfg->override_init_stride ? cfg->override_init_stride : (uint32_t)pd1.video.nStride;
    uint32_t init_sh = cfg->override_init_slice_h ? cfg->override_init_slice_h : pd1.video.nSliceHeight;
    size_t init_sz = cfg->override_init_slot_sz ? cfg->override_init_slot_sz : (size_t)pd1.nBufferSize;
    struct np_ext_pool pool;
    int prc = np_alloc_ext_pool(h, comp, &pool, pd1.nBufferCountActual,
                                cfg->init_w, init_sb, init_sh, init_sz);
    if (prc != 0) {
        fprintf(stderr, "ERROR: np_alloc_ext_pool failed (%d)\n", prc);
    }

    (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    (void)np_wait_state(&cl, OMX_StateIdle, 3000u);
    (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
    (void)np_wait_state(&cl, OMX_StateExecuting, 3000u);

    /* Prime all initial Port 1 buffers into OMX component */
    for (uint32_t i = 0u; i < pool.cnt; i++) {
        pool.hdrs[i]->nOffset = 0u;
        pool.hdrs[i]->nFilledLen = 0u;
        pool.hdrs[i]->nFlags = 0u;
        (void)comp->FillThisBuffer(h, pool.hdrs[i]);
    }

    /* Optional standalone CODECCONFIG packet (triggers libomx_core_vpu.c:4467) */
    uint32_t ebd_target = 0u;
    if (cfg->send_standalone_codeccfg && aus.codec_cfg && aus.codec_cfg_len > 0u) {
        (void)pwrite(in_fds[0], aus.codec_cfg, aus.codec_cfg_len, 0);
        in_hdrs[0]->nOffset = 0u;
        in_hdrs[0]->nFilledLen = (OMX_U32)aus.codec_cfg_len;
        in_hdrs[0]->nFlags = OMX_BUFFERFLAG_CODECCONFIG;
        in_hdrs[0]->nTimeStamp = 0;
        (void)comp->EmptyThisBuffer(h, in_hdrs[0]);
        ebd_target++;
        uint64_t dl = dijun_bench_now_ns() + 2000000000ULL;
        pthread_mutex_lock(&cl.mu);
        while (cl.ebd_cnt < ebd_target && dijun_bench_now_ns() < dl) {
            (void)np_wait_cond_ms(&cl, 20u);
        }
        res->codeccfg_psc_cnt = cl.psc_cnt;
        pthread_mutex_unlock(&cl.mu);
    }

    /* Main HCodec-equivalent streaming loop with Port 1 reconfig handler */
    uint32_t handled_psc = 0u;
    uint32_t au_limit = cfg->single_au_only ? 1u : (uint32_t)aus.count;
    uint32_t next_au = 0u;
    int eos_sent = 0;
    uint32_t fbd_before_reconfig = 0u;
    uint64_t loop_dl = dijun_bench_now_ns() + 8000000000ULL;

    while (dijun_bench_now_ns() < loop_dl) {
        /* 1. Handle OMX_EventPortSettingsChanged exactly as libhcodec.z.so does:
         *    PortDisable(1) -> FreeBuffer(1) -> GetParameter(1) -> AllocateBuffer(1) ->
         *    PortEnable(1) -> re-queue all FillThisBuffer(1)! */
        int do_reconfig = 0;
        pthread_mutex_lock(&cl.mu);
        if (cl.psc_cnt > handled_psc) {
            do_reconfig = 1;
            handled_psc = cl.psc_cnt;
        }
        pthread_mutex_unlock(&cl.mu);

        if (do_reconfig) {
            /* Record how many frames were already delivered before reconfig */
            pthread_mutex_lock(&cl.mu);
            fbd_before_reconfig = cl.fbd_nonempty_cnt;
            /* Discard any in-flight FBD headers from retiring gen=0 pool */
            cl.fbd_q_head = cl.fbd_q_tail = cl.fbd_q_cnt = 0u;
            uint32_t exp_dis = cl.port_dis_cnt + 1u;
            pthread_mutex_unlock(&cl.mu);

            (void)comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL);
            np_free_ext_pool(h, comp, &pool);

            uint64_t rdl = dijun_bench_now_ns() + 2000000000ULL;
            pthread_mutex_lock(&cl.mu);
            while (cl.port_dis_cnt < exp_dis && dijun_bench_now_ns() < rdl) {
                (void)np_wait_cond_ms(&cl, 20u);
            }
            cl.fbd_q_head = cl.fbd_q_tail = cl.fbd_q_cnt = 0u;
            pthread_mutex_unlock(&cl.mu);

            memset(&pd1, 0, sizeof(pd1));
            pd1.nSize = sizeof(pd1); pd1.nVersion = 0x01010002u; pd1.nPortIndex = 1u;
            (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd1);
            if (pd1.nBufferCountActual < 8u) pd1.nBufferCountActual = 8u;
            if (pd1.nBufferCountActual > 24u) pd1.nBufferCountActual = 24u;
            (void)comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd1);
            (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd1);
            res->reconfig_slice_h = pd1.video.nSliceHeight;
            res->reconfig_buf_sz  = pd1.nBufferSize;

            uint32_t exp_en = 0u;
            pthread_mutex_lock(&cl.mu);
            exp_en = cl.port_en_cnt + 1u;
            pthread_mutex_unlock(&cl.mu);

            (void)comp->SendCommand(h, OMX_CommandPortEnable, 1u, NULL);
            uint32_t new_sb = (uint32_t)pd1.video.nStride;
            uint32_t new_sh = pd1.video.nSliceHeight;
            size_t new_sz = (size_t)pd1.nBufferSize;
            size_t min_geo = (size_t)new_sb * (size_t)new_sh * 3u / 2u;
            if (new_sz < min_geo) new_sz = min_geo;
            (void)np_alloc_ext_pool(h, comp, &pool, pd1.nBufferCountActual,
                                    pd1.video.nFrameWidth, new_sb, new_sh, new_sz);

            rdl = dijun_bench_now_ns() + 2000000000ULL;
            pthread_mutex_lock(&cl.mu);
            while (cl.port_en_cnt < exp_en && dijun_bench_now_ns() < rdl) {
                (void)np_wait_cond_ms(&cl, 20u);
            }
            pthread_mutex_unlock(&cl.mu);

            for (uint32_t i = 0u; i < pool.cnt; i++) {
                pool.hdrs[i]->nOffset = 0u;
                pool.hdrs[i]->nFilledLen = 0u;
                pool.hdrs[i]->nFlags = 0u;
                (void)comp->FillThisBuffer(h, pool.hdrs[i]);
            }
            continue;
        }

        /* 2. Recycle any completed output buffers back to Port 1 */
        for (;;) {
            OMX_BUFFERHEADERTYPE *oh = NULL;
            pthread_mutex_lock(&cl.mu);
            if (cl.fbd_q_cnt > 0u) {
                oh = cl.fbd_q[cl.fbd_q_head];
                cl.fbd_q_head = (cl.fbd_q_head + 1u) % 128u;
                cl.fbd_q_cnt--;
            }
            int psc_now = (cl.psc_cnt > handled_psc);
            pthread_mutex_unlock(&cl.mu);
            if (!oh) break;
            if (!psc_now && !(oh->nFlags & OMX_BUFFERFLAG_EOS)) {
                oh->nOffset = 0u;
                oh->nFilledLen = 0u;
                oh->nFlags = 0u;
                (void)comp->FillThisBuffer(h, oh);
            }
        }

        /* 3. Feed next AU (one in-flight at a time for deterministic reconfig observation) */
        pthread_mutex_lock(&cl.mu);
        int can_send = (cl.ebd_cnt == ebd_target && cl.psc_cnt == handled_psc);
        int done_eos = (cl.fbd_eos_cnt > 0u);
        int has_err  = (cl.err_cnt > 0u);
        pthread_mutex_unlock(&cl.mu);

        if (done_eos || has_err) break;
        if (can_send) {
            if (next_au < au_limit) {
                const struct dijun_au_slice *au = &aus.items[next_au];
                if (au->length <= in_buf_sz) {
                    (void)pwrite(in_fds[0], raw + au->offset, au->length, 0);
                    in_hdrs[0]->nOffset = 0u;
                    in_hdrs[0]->nFilledLen = (OMX_U32)au->length;
                    in_hdrs[0]->nFlags = au->is_keyframe ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
                    in_hdrs[0]->nTimeStamp = au->pts_us;
                    (void)comp->EmptyThisBuffer(h, in_hdrs[0]);
                    ebd_target++;
                }
                next_au++;
            } else if (!eos_sent) {
                in_hdrs[0]->nOffset = 0u;
                in_hdrs[0]->nFilledLen = 0u;
                in_hdrs[0]->nFlags = OMX_BUFFERFLAG_EOS;
                in_hdrs[0]->nTimeStamp = 0;
                (void)comp->EmptyThisBuffer(h, in_hdrs[0]);
                ebd_target++;
                eos_sent = 1;
            } else {
                pthread_mutex_lock(&cl.mu);
                if (cl.fbd_eos_cnt == 0u && cl.psc_cnt == handled_psc && cl.fbd_q_cnt == 0u) {
                    (void)np_wait_cond_ms(&cl, 25u);
                }
                pthread_mutex_unlock(&cl.mu);
            }
        } else {
            pthread_mutex_lock(&cl.mu);
            if (cl.ebd_cnt < ebd_target && cl.psc_cnt == handled_psc && cl.fbd_q_cnt == 0u) {
                (void)np_wait_cond_ms(&cl, 25u);
            }
            pthread_mutex_unlock(&cl.mu);
        }
    }

    memset(&pd1, 0, sizeof(pd1));
    pd1.nSize = sizeof(pd1); pd1.nVersion = 0x01010002u; pd1.nPortIndex = 1u;
    (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd1);

    OMX_CONFIG_RECTTYPE fcr;
    memset(&fcr, 0, sizeof(fcr));
    fcr.nSize = sizeof(fcr); fcr.nVersion = 0x01010002u; fcr.nPortIndex = 1u;
    if (comp->GetConfig(h, OMX_IndexConfigCommonOutputCropAlt, &fcr) == OMX_ErrorNone) {
        res->final_crop_x = fcr.nLeft;
        res->final_crop_y = fcr.nTop;
        res->final_crop_w = fcr.nWidth;
        res->final_crop_h = fcr.nHeight;
    }

    res->final_w = pd1.video.nFrameWidth;
    res->final_h = pd1.video.nFrameHeight;
    res->final_stride = (uint32_t)pd1.video.nStride;
    res->final_slice_h = pd1.video.nSliceHeight;
    res->final_buf_sz = pd1.nBufferSize;
    res->final_buf_cnt = pd1.nBufferCountActual;
    res->hdrs_rdy_cnt = __atomic_load_n(&g_np_hdrs_rdy_cnt, __ATOMIC_ACQUIRE);
    res->set_info_cnt = __atomic_load_n(&g_np_set_info_cnt, __ATOMIC_ACQUIRE);
    res->last_ppu0_ystride = __atomic_load_n(&g_np_last_ystride, __ATOMIC_ACQUIRE);
    res->last_ppu0_crop_en = __atomic_load_n(&g_np_last_crop_en, __ATOMIC_ACQUIRE);
    res->last_ppu0_crop_w  = __atomic_load_n(&g_np_last_crop_w, __ATOMIC_ACQUIRE);
    res->last_ppu0_crop_h  = __atomic_load_n(&g_np_last_crop_h, __ATOMIC_ACQUIRE);

    pthread_mutex_lock(&cl.mu);
    res->psc_cnt = cl.psc_cnt;
    res->psc_crop_cnt = cl.psc_crop_cnt;
    res->emitted_frames = cl.fbd_nonempty_cnt;
    res->emitted_after_reconfig = (cl.fbd_nonempty_cnt >= fbd_before_reconfig)
                                      ? (cl.fbd_nonempty_cnt - fbd_before_reconfig) : 0u;
    res->eos_seen = cl.fbd_eos_cnt;
    res->err_cnt = cl.err_cnt;
    /* P0-2 unified callback order check:
     * 1) PSC must NEVER precede a same-generation FillBufferDone before PORT_DIS.
     * 2) PSC must NEVER precede EmptyBufferDone for the triggering input AU
     *    (valid sequence: EBD [-> FBD] -> PSC -> PORT_DIS -> PORT_EN -> FBD). */
    for (uint32_t i = 0u; i < cl.ev_cnt; i++) {
        if (cl.ev_log[i] == NP_EV_PSC) {
            if (i == 0u || (cl.ev_log[i - 1u] != NP_EV_EBD && cl.ev_log[i - 1u] != NP_EV_FBD)) {
                res->psc_before_ebd_violation = 1;
            }
            for (uint32_t j = i + 1u; j < cl.ev_cnt; j++) {
                if (cl.ev_log[j] == NP_EV_PORT_DIS || cl.ev_log[j] == NP_EV_PORT_EN) break;
                if (cl.ev_log[j] == NP_EV_FBD) {
                    res->psc_before_fbd_violation = 1;
                    break;
                }
            }
            if (res->psc_before_fbd_violation) break;
        }
    }
    pthread_mutex_unlock(&cl.mu);

    /* Clean teardown */
    (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    (void)np_wait_state(&cl, OMX_StateIdle, 2000u);
    (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
    for (uint32_t i = 0u; i < in_buf_cnt; i++) {
        if (in_hdrs[i]) (void)comp->FreeBuffer(h, 0u, in_hdrs[i]);
        if (in_fds[i] >= 0) close(in_fds[i]);
    }
    np_free_ext_pool(h, comp, &pool);
    (void)np_wait_state(&cl, OMX_StateLoaded, 2000u);
    (void)pFreeHandle(h);

    pthread_cond_destroy(&cl.cv);
    pthread_mutex_destroy(&cl.mu);
    dijun_bench_free_au_list(&aus);
    free(raw);
    return 0;
}

/* Build an ISO 14496-10 compliant High-Profile (100) 3360x1440 H.264 SPS NAL
 * with seq_scaling_matrix_present_flag == 1 and 8 explicit scaling lists! */
static void np_put_bits(uint8_t *buf, size_t *bitp, uint32_t val, int nbits)
{
    for (int i = nbits - 1; i >= 0; i--) {
        if ((val >> i) & 1u) {
            buf[*bitp >> 3] |= (uint8_t)(1u << (7u - (*bitp & 7u)));
        }
        (*bitp)++;
    }
}

static void np_put_ue(uint8_t *buf, size_t *bitp, uint32_t v)
{
    uint32_t code = v + 1u;
    int len = 0;
    for (uint32_t t = code; t > 1u; t >>= 1) len++;
    np_put_bits(buf, bitp, 0u, len);
    np_put_bits(buf, bitp, code, len + 1);
}

static void np_put_se(uint8_t *buf, size_t *bitp, int32_t v)
{
    uint32_t u = (v <= 0) ? (uint32_t)(-2 * v) : (uint32_t)(2 * v - 1);
    np_put_ue(buf, bitp, u);
}

static size_t np_build_high_prof_seq_scale_sps_3360x1440(uint8_t *out, size_t cap)
{
    uint8_t rbsp[256];
    memset(rbsp, 0, sizeof(rbsp));
    size_t bp = 0u;
    np_put_bits(rbsp, &bp, 100u, 8); /* profile_idc = High */
    np_put_bits(rbsp, &bp, 0u, 8);   /* constraint flags */
    np_put_bits(rbsp, &bp, 51u, 8);  /* level_idc = 5.1 */
    np_put_ue(rbsp, &bp, 0u);        /* seq_parameter_set_id */
    np_put_ue(rbsp, &bp, 1u);        /* chroma_format_idc = 4:2:0 */
    np_put_ue(rbsp, &bp, 0u);        /* bit_depth_luma_minus8 */
    np_put_ue(rbsp, &bp, 0u);        /* bit_depth_chroma_minus8 */
    np_put_bits(rbsp, &bp, 0u, 1);   /* qpprime_y_zero_transform_bypass_flag */
    np_put_bits(rbsp, &bp, 1u, 1);   /* seq_scaling_matrix_present_flag = 1! */
    for (int i = 0; i < 8; i++) {
        np_put_bits(rbsp, &bp, 1u, 1); /* seq_scaling_list_present_flag[i] = 1 */
        int sz = (i < 6) ? 16 : 64;
        for (int j = 0; j < sz; j++) {
            np_put_se(rbsp, &bp, (j == 0) ? 8 : 0); /* flat 16 scaling list */
        }
    }
    np_put_ue(rbsp, &bp, 0u);        /* log2_max_frame_num_minus4 */
    np_put_ue(rbsp, &bp, 0u);        /* pic_order_cnt_type */
    np_put_ue(rbsp, &bp, 2u);        /* log2_max_pic_order_cnt_lsb_minus4 */
    np_put_ue(rbsp, &bp, 4u);        /* max_num_ref_frames */
    np_put_bits(rbsp, &bp, 0u, 1);   /* gaps_in_frame_num_value_allowed_flag */
    np_put_ue(rbsp, &bp, 209u);      /* pic_width_in_mbs_minus1 = 210*16 = 3360 */
    np_put_ue(rbsp, &bp, 89u);       /* pic_height_in_map_units_minus1 = 90*16 = 1440 */
    np_put_bits(rbsp, &bp, 1u, 1);   /* frame_mbs_only_flag = 1 */
    np_put_bits(rbsp, &bp, 1u, 1);   /* direct_8x8_inference_flag = 1 */
    np_put_bits(rbsp, &bp, 0u, 1);   /* frame_cropping_flag = 0 */
    np_put_bits(rbsp, &bp, 0u, 1);   /* vui_parameters_present_flag = 0 */
    np_put_bits(rbsp, &bp, 1u, 1);   /* rbsp_stop_one_bit */

    size_t rbytes = (bp + 7u) / 8u;
    size_t pos = 0u;
    if (cap < rbytes + 16u) return 0u;
    out[pos++] = 0x00u; out[pos++] = 0x00u; out[pos++] = 0x00u; out[pos++] = 0x01u;
    out[pos++] = 0x67u;
    int zrun = 0;
    for (size_t i = 0u; i < rbytes && pos + 2u < cap; i++) {
        uint8_t b = rbsp[i];
        if (zrun == 2 && b <= 0x03u) { out[pos++] = 0x03u; zrun = 0; }
        out[pos++] = b;
        zrun = (b == 0u) ? (zrun + 1) : 0;
    }
    return pos;
}

/* ---- T1: High-Profile 3360x1440 cqm=jvt & seq_scaling_matrix=1 CODECCONFIG + Port 0 Sizing ---- */
static void run_t1_3360x1440_cqm_codeccfg(fn_omx_get_handle_t pGetHandle,
                                          fn_omx_free_handle_t pFreeHandle,
                                          const char *streams_dir)
{
    printf("\n[T1] LOLM 3360x1440 High-Profile (seq_scaling_matrix=1 + cqm=jvt) + Port0 Sizing\n");
    np_reset_hw_hooks();
    __atomic_store_n(&g_mock_hdrs_override_buf_num, 6u, __ATOMIC_RELEASE); /* LOLM sid=5 req_bufs=6 */

    /* Direct check of dijun_sw_decode_annexb_ctx on High-Profile SPS with seq_scaling_matrix_present_flag=1 */
    {
        uint8_t sps_sm[320];
        size_t sps_len = np_build_high_prof_seq_scale_sps_3360x1440(sps_sm, sizeof(sps_sm));
        struct dijun_vpu_bs_scan_info sc_ref;
        dijun_vpu_scan_bitstream(DIJUN_VPU_CODEC_AVC, sps_sm, sps_len, &sc_ref);
        uint32_t pw = 1280u, ph = 720u;
        size_t wr = 0u; int ho = 0;
        struct dijun_vpu_sw_dec_ctx sw;
        memset(&sw, 0, sizeof(sw));
        (void)dijun_sw_decode_annexb_ctx(&sw, DIJUN_VPU_CODEC_AVC,
                                         sps_sm, sps_len,
                                         1280u, 720u, DIJUN_VPU_FMT_NV12, 0u, 0u,
                                         NULL, 0u, &pw, &ph, &wr, &ho);
        dijun_vpu_sw_dec_ctx_free(&sw);
        np_check(sc_ref.parsed_w == 3360u && sc_ref.parsed_h == 1440u &&
                 pw == 3360u && ph == 1440u,
                 "T1.1 [R5] sw SPS parser skips 8 scaling lists for 3360x1440 (ref=%ux%u sw=%ux%u)",
                 sc_ref.parsed_w, sc_ref.parsed_h, pw, ph);
    }

    struct np_run_params p;
    memset(&p, 0, sizeof(p));
    p.tag = "T1_3360x1440_cqm";
    p.stream_file = "rp9c_lolm_3360x1440_bframe_cqm_h264.h264";
    p.init_w = 3360u;
    p.init_h = 1440u;
    p.init_out_bufs = 16u;
    p.send_standalone_codeccfg = 1;

    struct np_run_result r;
    int rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.init_port0_buf_cnt >= 8u,
             "T1.2 [R6] decoder Port 0 default nBufferCountActual >= 8 (got %u)", r.init_port0_buf_cnt);
    np_check(rc == 0 && r.post_set_port0_buf_sz >= 2097152u,
             "T1.3 [R6] decoder Port 0 nBufferSize grows to >= 2MiB for 3360x1440 (got %u)", r.post_set_port0_buf_sz);
    np_check(rc == 0 && r.codeccfg_psc_cnt == 0u,
             "T1.4 [R5] standalone CODECCONFIG (cqm=jvt) triggers ZERO spurious PortSettingsChanged (got %u)",
             r.codeccfg_psc_cnt);
    np_check(rc == 0 && r.hdrs_rdy_cnt > 0u && r.set_info_cnt > 0u &&
             r.last_ppu0_ystride == 3456u && r.emitted_frames == 12u && r.eos_seen == 1u && r.err_cnt == 0u,
             "T1.5 [3360x1440] hdrs_rdy(%u)->dec_layout(sb=%u)->emitted=%u/12 eos=%u err=%u",
             r.hdrs_rdy_cnt, r.last_ppu0_ystride, r.emitted_frames, r.eos_seen, r.err_cnt);
}

/* ---- T2: Dim Mismatch 1920x1080->1680x720 & 3360x1440->1680x720 ---- */
static void run_t2_dim_mismatch_and_downscale(fn_omx_get_handle_t pGetHandle,
                                              fn_omx_free_handle_t pFreeHandle,
                                              const char *streams_dir)
{
    printf("\n[T2] Initial Dim Mismatch (1920x1080->1680x720 & 3360x1440->1680x720, Single-GOP)\n");

    /* T2A: 1920x1080 -> 1680x720 (req_bufs=7, LOLM sid=6 exact profile) */
    np_reset_hw_hooks();
    __atomic_store_n(&g_mock_hdrs_override_buf_num, 7u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_require_idr_before_emit, 1, __ATOMIC_RELEASE);

    struct np_run_params p;
    memset(&p, 0, sizeof(p));
    p.tag = "T2A_1080p_to_1680x720";
    p.stream_file = "rp9d_lolm_1680x720_bframe_cqm_h264.h264";
    p.init_w = 1920u;
    p.init_h = 1080u;
    p.init_out_bufs = 16u;

    struct np_run_result r;
    int rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.psc_cnt >= 1u && r.final_w == 1680u && r.final_h == 720u &&
             r.final_stride == 1792u && r.last_ppu0_ystride == 1792u,
             "T2A.1 [R2] 1920x1080->1680x720 triggers server reconfig to 1680x720 stride=1792 (psc=%u final=%ux%u sb=%u ppu0=%u)",
             r.psc_cnt, r.final_w, r.final_h, r.final_stride, r.last_ppu0_ystride);
    np_check(rc == 0 && r.emitted_after_reconfig == 12u && r.emitted_frames == 12u,
             "T2A.2 [R2] stashed AU0 (IDR) replayed cleanly after Port 1 re-enable: emitted_after_reconfig=%u/12 (total=%u)",
             r.emitted_after_reconfig, r.emitted_frames);
    np_check(rc == 0 && r.final_buf_sz == 1792u * 720u * 3u / 2u,
             "T2A.3 [R6] Port 1 nBufferSize shrinks from 3110400 to 1935360 on downscale (got %u)",
             r.final_buf_sz);
    np_check(rc == 0 && r.psc_before_fbd_violation == 0 && r.psc_before_ebd_violation == 0,
             "T2A.4 [P0-2/R7] unified EBD->FBD->PSC ordering (fbd_viol=%d ebd_viol=%d)",
             r.psc_before_fbd_violation, r.psc_before_ebd_violation);

    /* T2B: 3360x1440 -> 1680x720 (LOLM sid=5 -> sid=6 cross-resolution shrink) */
    np_reset_hw_hooks();
    __atomic_store_n(&g_mock_hdrs_override_buf_num, 7u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_require_idr_before_emit, 1, __ATOMIC_RELEASE);

    memset(&p, 0, sizeof(p));
    p.tag = "T2B_3360x1440_to_1680x720";
    p.stream_file = "rp9d_lolm_1680x720_bframe_cqm_h264.h264";
    p.init_w = 3360u;
    p.init_h = 1440u;
    p.init_out_bufs = 16u;

    rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.psc_cnt >= 1u && r.final_stride == 1792u &&
             r.last_ppu0_ystride == 1792u && r.final_buf_sz == 1792u * 720u * 3u / 2u &&
             r.emitted_after_reconfig == 12u,
             "T2B [R2+R6] 3360x1440->1680x720 shrinks stride=3456->%u buf_sz=7464960->%u emitted_after_reconfig=%u/12",
             r.final_stride, r.final_buf_sz, r.emitted_after_reconfig);
}

/* ---- T3: Non-16/64/128 Cropped Ultrawide 3352x1432 & 1672x712 ---- */
static void run_t3_non16_non64_crop(fn_omx_get_handle_t pGetHandle,
                                    fn_omx_free_handle_t pFreeHandle,
                                    const char *streams_dir)
{
    printf("\n[T3] Non-16/64/128 Cropped Ultrawide (3352x1432 & 1672x712, PPU0 Crop + Uncropped Fallback)\n");

    /* T3A: 3352x1432 with real VC9000D coded=3360x1440 + crop=3352x1432 (PPU0 compact crop active) */
    np_reset_hw_hooks();
    __atomic_store_n(&g_np_override_getinfo_w, 3360u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_getinfo_h, 1440u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_crop_w, 3352u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_crop_h, 1432u, __ATOMIC_RELEASE);

    struct np_run_params p;
    memset(&p, 0, sizeof(p));
    p.tag = "T3A_3352x1432_pp_crop";
    p.stream_file = "rp9e_crop_3352x1432_h264.h264";
    p.init_w = 3352u;
    p.init_h = 1432u;
    p.init_out_bufs = 16u;

    struct np_run_result r;
    int rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.last_ppu0_ystride == 3456u && r.last_ppu0_crop_en == 1u &&
             r.last_ppu0_crop_w == 3352u && r.last_ppu0_crop_h == 1432u && r.emitted_frames == 8u,
             "T3A [3352x1432] PPU0 compact crop active (sb=%u crop=%ux%u) emitted=%u/8",
             r.last_ppu0_ystride, r.last_ppu0_crop_w, r.last_ppu0_crop_h, r.emitted_frames);

    /* T3B: 1672x712 with real VC9000D coded=1680x720 + crop=1672x712 */
    np_reset_hw_hooks();
    __atomic_store_n(&g_np_override_getinfo_w, 1680u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_getinfo_h, 720u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_crop_w, 1672u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_crop_h, 712u, __ATOMIC_RELEASE);

    memset(&p, 0, sizeof(p));
    p.tag = "T3B_1672x712_pp_crop";
    p.stream_file = "rp9f_crop_1672x712_h264.h264";
    p.init_w = 1672u;
    p.init_h = 712u;
    p.init_out_bufs = 16u;

    rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.last_ppu0_ystride == 1792u && r.last_ppu0_crop_en == 1u &&
             r.last_ppu0_crop_w == 1672u && r.last_ppu0_crop_h == 712u && r.emitted_frames == 8u,
             "T3B [1672x712] PPU0 compact crop active (sb=%u crop=%ux%u) emitted=%u/8",
             r.last_ppu0_ystride, r.last_ppu0_crop_w, r.last_ppu0_crop_h, r.emitted_frames);

    /* T3C [R1]: Uncropped fallback (VCDecSetInfo rejects pp_crop) with seq_h=1432 and external
     * slots initialized for 3352x1424 with size = 3456*1432*3/2 = 7,423,488B (passes reg_out_buf
     * min_lin(1424)=7,382,016B, fits vis_h=1432, but < MB-aligned 1440 height 7,464,960B!).
     * Before fix: geo_min_sz uses (1432+1)&~1 = 1432 -> undersized slots wrongly pass!
     * After fix:  geo_min_sz uses align16(1432) = 1440 -> rejects & reconfigs to slice_h=1440! */
    np_reset_hw_hooks();
    __atomic_store_n(&g_np_reject_pp_crop_once, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_getinfo_w, 3352u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_override_getinfo_h, 1432u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_hdrs_override_min_sz, 3456ULL * 1432ULL * 3ULL / 2ULL, __ATOMIC_RELEASE);

    memset(&p, 0, sizeof(p));
    p.tag = "T3C_uncropped_geo_h_mb_align";
    p.stream_file = "rp9e_crop_3352x1432_h264.h264";
    p.init_w = 3352u;
    p.init_h = 1424u;
    p.init_out_bufs = 16u;
    p.override_init_stride = 3456u;
    p.override_init_slice_h = 1424u;
    p.override_init_slot_sz = 3456u * 1432u * 3u / 2u;

    rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.psc_cnt >= 1u && r.reconfig_slice_h >= 1440u &&
             r.reconfig_buf_sz >= 3456u * 1440u * 3u / 2u && r.emitted_frames == 8u,
             "T3C [R1+R6b] uncropped 3352x1432 rejects vis_h-only slots & preserves reconfig slice_h>=1440 across SetParam (psc=%u rsh=%u rsz=%u emitted=%u/8)",
             r.psc_cnt, r.reconfig_slice_h, r.reconfig_buf_sz, r.emitted_frames);
}

/* ---- T4: HDRS_RDY data_left==0 No-Spin & next_va==NULL Cursor Advance ---- */
static void run_t4_hdrs_rdy_cursor_and_nospin(fn_omx_get_handle_t pGetHandle,
                                              fn_omx_free_handle_t pFreeHandle,
                                              const char *streams_dir)
{
    printf("\n[T4] HDRS_RDY Bitstream Cursor Advance & data_left==0 Zero-Spin\n");

    /* T4A: Pure SPS+PPS packet returns HDRS_RDY with data_left == 0 */
    np_reset_hw_hooks();
    __atomic_store_n(&g_np_force_hdrs_zero_left, 1, __ATOMIC_RELEASE);
    {
        char path[512];
        snprintf(path, sizeof(path), "%s/rp9b_lolm_1680x720_h264.h264", streams_dir);
        uint8_t *raw = NULL; size_t raw_len = 0u;
        struct dijun_bitstream_au_list aus;
        memset(&aus, 0, sizeof(aus));
        assert(dijun_bench_read_entire_file(path, &raw, &raw_len) == 0);
        assert(dijun_bench_parse_annexb(raw, raw_len, DIJUN_BENCH_CODEC_AVC, 30u, &aus) == 0);

        struct np_omx_client cl;
        memset(&cl, 0, sizeof(cl));
        pthread_mutex_init(&cl.mu, NULL);
        pthread_cond_init(&cl.cv, NULL);
        OMX_CALLBACKTYPE cbs = { np_on_event, np_on_ebd, np_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &cl, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        (void)comp->SetParameter(h, OMX_IndexExtUseBufferType, &abt);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 idx = 0u; idx < 2u; idx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = idx;
            (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = 1680u; pd.video.nFrameHeight = 720u;
            if (idx == 1u) { pd.video.eColorFormat = 24u; pd.nBufferCountActual = 16u; }
            (void)comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd);
        }
        (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);

        OMX_BUFFERHEADERTYPE *in_h = NULL; int32_t in_fd = -1;
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 524288u) == OMX_ErrorNone);
        struct np_ext_pool pool;
        assert(np_alloc_ext_pool(h, comp, &pool, pd.nBufferCountActual,
                                 1680u, (uint32_t)pd.video.nStride, pd.video.nSliceHeight,
                                 (size_t)pd.nBufferSize) == 0);
        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        (void)np_wait_state(&cl, OMX_StateIdle, 2000u);
        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        (void)np_wait_state(&cl, OMX_StateExecuting, 2000u);
        for (uint32_t i = 0u; i < pool.cnt; i++) (void)comp->FillThisBuffer(h, pool.hdrs[i]);

        /* Send AU0 (SPS+PPS+IDR) so it enters vcdec_decode, where T4A mock returns
         * HDRS_RDY with data_left == 0 (simulating full packet consumption on header parse). */
        assert(aus.count > 0u && aus.items[0].length <= 524288u);
        (void)pwrite(in_fd, raw + aus.items[0].offset, aus.items[0].length, 0);
        in_h->nOffset = 0u;
        in_h->nFilledLen = (OMX_U32)aus.items[0].length;
        in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME;
        in_h->nTimeStamp = 0;
        (void)comp->EmptyThisBuffer(h, in_h);

        uint64_t dl = dijun_bench_now_ns() + 2000000000ULL;
        pthread_mutex_lock(&cl.mu);
        while (cl.ebd_cnt < 1u && dijun_bench_now_ns() < dl) (void)np_wait_cond_ms(&cl, 20u);
        pthread_mutex_unlock(&cl.mu);

        uint32_t calls_on_zero_left = __atomic_load_n(&g_np_decode_calls, __ATOMIC_ACQUIRE);
        np_check(calls_on_zero_left == 1u,
                 "T4A [R3] HDRS_RDY with data_left==0 breaks immediately (dec_calls=%u, want 1 vs buggy 64)",
                 calls_on_zero_left);

        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        (void)np_wait_state(&cl, OMX_StateIdle, 2000u);
        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        (void)comp->FreeBuffer(h, 0u, in_h);
        close(in_fd);
        np_free_ext_pool(h, comp, &pool);
        (void)np_wait_state(&cl, OMX_StateLoaded, 2000u);
        (void)pFreeHandle(h);
        pthread_cond_destroy(&cl.cv);
        pthread_mutex_destroy(&cl.mu);
        dijun_bench_free_au_list(&aus);
        free(raw);
    }

    /* T4B: SPS+PPS+IDR AU returns HDRS_RDY with 0 < data_left < cur_len & next_va == NULL */
    np_reset_hw_hooks();
    __atomic_store_n(&g_np_force_hdrs_null_nextva, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_require_idr_before_emit, 1, __ATOMIC_RELEASE);

    struct np_run_params p;
    memset(&p, 0, sizeof(p));
    p.tag = "T4B_hdrs_null_nextva";
    p.stream_file = "rp9b_lolm_1680x720_h264.h264";
    p.init_w = 1680u;
    p.init_h = 720u;
    p.init_out_bufs = 16u;

    struct np_run_result r;
    int rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.hdrs_rdy_cnt == 1u && r.emitted_frames == 10u && r.err_cnt == 0u,
             "T4B [R3] HDRS_RDY next_va==NULL advances cursor by (cur_len-data_left) to IDR (hdrs_rdy=%u emitted=%u/10)",
             r.hdrs_rdy_cnt, r.emitted_frames);
}

/* ---- T5: LOLM Silicon Profile 3360x1440 (Normal + Headroom Expand) & 1680x720 ---- */
static void run_t5_lolm_silicon_profile(fn_omx_get_handle_t pGetHandle,
                                        fn_omx_free_handle_t pFreeHandle,
                                        const char *streams_dir)
{
    printf("\n[T5] LOLM Silicon Profile: rp9a 3360x1440 (avail=16 & tight 12->14) + rp9b 1680x720\n");

    /* T5A: rp9a 3360x1440 exact silicon avail=16 req_bufs=6 */
    np_reset_hw_hooks();
    __atomic_store_n(&g_mock_hdrs_override_buf_num, 6u, __ATOMIC_RELEASE);
    struct np_run_params p;
    memset(&p, 0, sizeof(p));
    p.tag = "T5A_rp9a_3360x1440";
    p.stream_file = "rp9a_lolm_3360x1440_h264.h264";
    p.init_w = 3360u;
    p.init_h = 1440u;
    p.init_out_bufs = 16u;
    struct np_run_result r;
    int rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.hdrs_rdy_cnt > 0u && r.set_info_cnt > 0u &&
             r.last_ppu0_ystride == 3456u && r.emitted_frames == 10u && r.err_cnt == 0u,
             "T5A [rp9a 3360x1440] hdrs_rdy(%u)->dec_layout(sb=%u)->emitted=%u/10",
             r.hdrs_rdy_cnt, r.last_ppu0_ystride, r.emitted_frames);

    /* T5B: rp9a 3360x1440 tight pool with bad 64B stride (3392) & undersized slots ->
     * must trigger reconfig to 128B stride (3456) and upward-rescale next_buf_sz [R4] */
    np_reset_hw_hooks();
    __atomic_store_n(&g_mock_hdrs_override_buf_num, 6u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_mock_hdrs_override_min_sz, 3392ULL * 1440ULL * 3ULL / 2ULL, __ATOMIC_RELEASE);
    memset(&p, 0, sizeof(p));
    p.tag = "T5B_3360x1440_64b_to_128b";
    p.stream_file = "rp9a_lolm_3360x1440_h264.h264";
    p.init_w = 3360u;
    p.init_h = 1440u;
    p.init_out_bufs = 6u; /* triggers headroom_expand -> reconfig */
    p.override_init_stride = 3392u; /* bad 64B stride */
    p.override_init_slice_h = 1440u;
    p.override_init_slot_sz = 3392u * 1440u * 3u / 2u;
    rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.psc_cnt >= 1u && r.final_stride == 3456u &&
             r.last_ppu0_ystride == 3456u && r.final_buf_sz >= 3456u * 1440u * 3u / 2u &&
             r.emitted_frames == 10u && r.err_cnt == 0u,
             "T5B [R4] 3360x1440 bad64(3392)->128B(3456) upward rescale & headroom_expand (psc=%u sb=%u sz=%u emitted=%u/10)",
             r.psc_cnt, r.last_ppu0_ystride, r.final_buf_sz, r.emitted_frames);

    /* T5C: rp9b 1680x720 exact silicon avail=16 req_bufs=7 */
    np_reset_hw_hooks();
    __atomic_store_n(&g_mock_hdrs_override_buf_num, 7u, __ATOMIC_RELEASE);
    memset(&p, 0, sizeof(p));
    p.tag = "T5C_rp9b_1680x720";
    p.stream_file = "rp9b_lolm_1680x720_h264.h264";
    p.init_w = 1680u;
    p.init_h = 720u;
    p.init_out_bufs = 16u;
    rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.hdrs_rdy_cnt > 0u && r.set_info_cnt > 0u &&
             r.last_ppu0_ystride == 1792u && r.emitted_frames == 10u && r.err_cnt == 0u,
             "T5C [rp9b 1680x720] hdrs_rdy(%u)->dec_layout(sb=%u)->emitted=%u/10",
             r.hdrs_rdy_cnt, r.last_ppu0_ystride, r.emitted_frames);
}

/* ---- T6: Standard 1080p & 4K H.264 Hardware Decode Regression ---- */
static void run_t6_standard_1080p_and_4k(fn_omx_get_handle_t pGetHandle,
                                         fn_omx_free_handle_t pFreeHandle,
                                         const char *streams_dir)
{
    printf("\n[T6] Standard 1920x1080 (1080p) & 3840x2160 (4K) H.264 HW Decode Regression\n");

    /* T6A: 1920x1080 */
    np_reset_hw_hooks();
    __atomic_store_n(&g_mock_hdrs_override_buf_num, 6u, __ATOMIC_RELEASE);
    struct np_run_params p;
    memset(&p, 0, sizeof(p));
    p.tag = "T6A_1080p";
    p.stream_file = "rp9g_std_1920x1080_h264.h264";
    p.init_w = 1920u;
    p.init_h = 1080u;
    p.init_out_bufs = 16u;
    struct np_run_result r;
    int rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.hdrs_rdy_cnt > 0u && r.set_info_cnt > 0u &&
             r.last_ppu0_ystride == 1920u && r.emitted_frames == 10u && r.eos_seen == 1u && r.err_cnt == 0u,
             "T6A [1080p] hdrs_rdy(%u)->dec_layout(sb=%u)->emitted=%u/10 eos=%u err=%u",
             r.hdrs_rdy_cnt, r.last_ppu0_ystride, r.emitted_frames, r.eos_seen, r.err_cnt);

    /* T6B: 3840x2160 (4K) */
    np_reset_hw_hooks();
    __atomic_store_n(&g_mock_hdrs_override_buf_num, 6u, __ATOMIC_RELEASE);
    memset(&p, 0, sizeof(p));
    p.tag = "T6B_4K";
    p.stream_file = "rp9h_std_3840x2160_h264.h264";
    p.init_w = 3840u;
    p.init_h = 2160u;
    p.init_out_bufs = 12u;
    rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.post_set_port0_buf_sz >= 2097152u &&
             r.hdrs_rdy_cnt > 0u && r.set_info_cnt > 0u &&
             r.last_ppu0_ystride == 3840u && r.emitted_frames == 8u && r.eos_seen == 1u && r.err_cnt == 0u,
             "T6B [4K] port0_sz=%u hdrs_rdy(%u)->dec_layout(sb=%u)->emitted=%u/8 eos=%u err=%u",
             r.post_set_port0_buf_sz, r.hdrs_rdy_cnt, r.last_ppu0_ystride,
             r.emitted_frames, r.eos_seen, r.err_cnt);
}

/* ---- T7 [P0-3]: Multi-Frame sub16_crop_only Dedup + Dynamic Crop + Flush Reset ---- */
static void run_t7_sub16_crop_dedup(fn_omx_get_handle_t pGetHandle,
                                    fn_omx_free_handle_t pFreeHandle,
                                    const char *streams_dir)
{
    printf("\n[T7] P0-3 sub16_crop_only OutputCropAlt Dedup & Dynamic Crop (10 frames)\n");

    /* T7A: 10 frames with constant sub-16px crop (0,0,3352,1432) on 3360x1440 port -> psc_crop_cnt == 1 */
    np_reset_hw_hooks();
    __atomic_store_n(&g_np_dyn_crop_mode, 1, __ATOMIC_RELEASE);
    struct np_run_params p;
    memset(&p, 0, sizeof(p));
    p.tag = "T7A_const_sub16_crop";
    p.stream_file = "rp9a_lolm_3360x1440_h264.h264";
    p.init_w = 3360u;
    p.init_h = 1440u;
    p.init_out_bufs = 16u;
    struct np_run_result r;
    int rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.emitted_frames == 10u && r.psc_cnt == 0u &&
             r.psc_crop_cnt == 1u &&
             r.final_crop_x == 0 && r.final_crop_y == 0 &&
             r.final_crop_w == 3352u && r.final_crop_h == 1432u,
             "T7A [P0-3] 10-frame constant sub16 crop emits psc_crop_cnt==1 (got %u, psc=%u emitted=%u crop=%d,%d,%ux%u)",
             r.psc_crop_cnt, r.psc_cnt, r.emitted_frames,
             r.final_crop_x, r.final_crop_y, r.final_crop_w, r.final_crop_h);

    /* T7B: 10 frames with dynamic sub-16px crop switch at frame 6:
     * frames 1..5 -> (0,0,3352,1432), frames 6..10 -> (4,2,3348,1430) -> psc_crop_cnt == 2! */
    np_reset_hw_hooks();
    __atomic_store_n(&g_np_dyn_crop_mode, 2, __ATOMIC_RELEASE);
    memset(&p, 0, sizeof(p));
    p.tag = "T7B_dyn_sub16_crop";
    p.stream_file = "rp9a_lolm_3360x1440_h264.h264";
    p.init_w = 3360u;
    p.init_h = 1440u;
    p.init_out_bufs = 16u;
    rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.emitted_frames == 10u && r.psc_cnt == 0u &&
             r.psc_crop_cnt == 2u &&
             r.final_crop_x == 4 && r.final_crop_y == 2 &&
             r.final_crop_w == 3348u && r.final_crop_h == 1430u,
             "T7B [P0-3] dynamic crop change at frame 6 emits psc_crop_cnt==2 (got %u, psc=%u emitted=%u crop=%d,%d,%ux%u)",
             r.psc_crop_cnt, r.psc_cnt, r.emitted_frames,
             r.final_crop_x, r.final_crop_y, r.final_crop_w, r.final_crop_h);

    /* T7C [P0-3]: OMX_CommandFlush resets crop_reported state so identical post-flush
     * sub-16px crop re-emits exactly once (1 -> 2) and suppresses subsequent duplicates. */
    np_reset_hw_hooks();
    __atomic_store_n(&g_np_dyn_crop_mode, 1, __ATOMIC_RELEASE);
    {
        char path[512];
        snprintf(path, sizeof(path), "%s/rp9a_lolm_3360x1440_h264.h264", streams_dir);
        uint8_t *raw = NULL; size_t raw_len = 0u;
        struct dijun_bitstream_au_list aus;
        memset(&aus, 0, sizeof(aus));
        assert(dijun_bench_read_entire_file(path, &raw, &raw_len) == 0);
        assert(dijun_bench_parse_annexb(raw, raw_len, DIJUN_BENCH_CODEC_AVC, 30u, &aus) == 0 && aus.count >= 4u);

        struct np_omx_client cl;
        memset(&cl, 0, sizeof(cl));
        pthread_mutex_init(&cl.mu, NULL);
        pthread_cond_init(&cl.cv, NULL);
        OMX_CALLBACKTYPE cbs = { np_on_event, np_on_ebd, np_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &cl, &cbs) == OMX_ErrorNone);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        (void)comp->SetParameter(h, OMX_IndexExtUseBufferType, &abt);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 idx = 0u; idx < 2u; idx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = idx;
            (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = 3360u; pd.video.nFrameHeight = 1440u;
            if (idx == 1u) { pd.video.eColorFormat = 24u; pd.nBufferCountActual = 16u; }
            (void)comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd);
        }
        (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
        OMX_BUFFERHEADERTYPE *in_h = NULL; int32_t in_fd = -1;
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 2097152u) == OMX_ErrorNone);
        struct np_ext_pool pool;
        assert(np_alloc_ext_pool(h, comp, &pool, pd.nBufferCountActual, 3360u,
                                 (uint32_t)pd.video.nStride, pd.video.nSliceHeight,
                                 (size_t)pd.nBufferSize) == 0);
        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        (void)np_wait_state(&cl, OMX_StateIdle, 2000u);
        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        (void)np_wait_state(&cl, OMX_StateExecuting, 2000u);
        for (uint32_t i = 0u; i < pool.cnt; i++) (void)comp->FillThisBuffer(h, pool.hdrs[i]);

        /* Feed 2 frames before flush -> psc_crop_cnt must stay 1 */
        uint32_t ebd_t = 0u, fbd_t = 0u;
        for (uint32_t k = 0u; k < 2u; k++) {
            (void)pwrite(in_fd, raw + aus.items[k].offset, aus.items[k].length, 0);
            in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)aus.items[k].length;
            in_h->nFlags = aus.items[k].is_keyframe ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            in_h->nTimeStamp = aus.items[k].pts_us;
            (void)comp->EmptyThisBuffer(h, in_h);
            ebd_t++; fbd_t++;
            uint64_t dl = dijun_bench_now_ns() + 2000000000ULL;
            pthread_mutex_lock(&cl.mu);
            while ((cl.ebd_cnt < ebd_t || cl.fbd_nonempty_cnt < fbd_t) && dijun_bench_now_ns() < dl) {
                (void)np_wait_cond_ms(&cl, 20u);
            }
            pthread_mutex_unlock(&cl.mu);
        }
        uint32_t crop_pre_flush = 0u;
        pthread_mutex_lock(&cl.mu);
        crop_pre_flush = cl.psc_crop_cnt;
        pthread_mutex_unlock(&cl.mu);

        /* Flush Port 1 (and Port 0), re-prime pool, feed 2 frames -> psc_crop_cnt must become 2 */
        (void)comp->SendCommand(h, OMX_CommandFlush, OMX_ALL, NULL);
        struct timespec slp = { 0, 50000000L };
        nanosleep(&slp, NULL);
        for (uint32_t i = 0u; i < pool.cnt; i++) {
            pool.hdrs[i]->nOffset = 0u; pool.hdrs[i]->nFilledLen = 0u; pool.hdrs[i]->nFlags = 0u;
            (void)comp->FillThisBuffer(h, pool.hdrs[i]);
        }
        for (uint32_t k = 0u; k < 2u; k++) {
            (void)pwrite(in_fd, raw + aus.items[k].offset, aus.items[k].length, 0);
            in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)aus.items[k].length;
            in_h->nFlags = aus.items[k].is_keyframe ? OMX_BUFFERFLAG_SYNCFRAME : 0u;
            in_h->nTimeStamp = aus.items[k].pts_us + 1000000;
            (void)comp->EmptyThisBuffer(h, in_h);
            ebd_t++; fbd_t++;
            uint64_t dl = dijun_bench_now_ns() + 2000000000ULL;
            pthread_mutex_lock(&cl.mu);
            while ((cl.ebd_cnt < ebd_t || cl.fbd_nonempty_cnt < fbd_t) && dijun_bench_now_ns() < dl) {
                (void)np_wait_cond_ms(&cl, 20u);
            }
            pthread_mutex_unlock(&cl.mu);
        }
        uint32_t crop_post_flush = 0u;
        pthread_mutex_lock(&cl.mu);
        crop_post_flush = cl.psc_crop_cnt;
        pthread_mutex_unlock(&cl.mu);
        np_check(crop_pre_flush == 1u && crop_post_flush == 2u,
                 "T7C [P0-3] OMX_CommandFlush resets crop dedup (pre=%u post=%u)",
                 crop_pre_flush, crop_post_flush);

        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        (void)np_wait_state(&cl, OMX_StateIdle, 2000u);
        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        (void)comp->FreeBuffer(h, 0u, in_h);
        if (in_fd >= 0) close(in_fd);
        np_free_ext_pool(h, comp, &pool);
        (void)np_wait_state(&cl, OMX_StateLoaded, 2000u);
        (void)pFreeHandle(h);
        pthread_cond_destroy(&cl.cv);
        pthread_mutex_destroy(&cl.mu);
        dijun_bench_free_au_list(&aus);
        free(raw);
    }
}

/* ---- T8 [P1-1]: Malformed / Signed-Overflow / Crop-Overflow / Truncated / >512B SPS (UBSan) ---- */
static size_t np_wrap_nal(uint8_t nal_hdr, const uint8_t *rbsp, size_t rbytes, uint8_t *out, size_t cap)
{
    size_t pos = 0u;
    if (cap < rbytes + 16u) return 0u;
    out[pos++] = 0x00u; out[pos++] = 0x00u; out[pos++] = 0x00u; out[pos++] = 0x01u;
    out[pos++] = nal_hdr;
    int zrun = 0;
    for (size_t i = 0u; i < rbytes && pos + 2u < cap; i++) {
        uint8_t b = rbsp[i];
        if (zrun == 2 && b <= 0x03u) { out[pos++] = 0x03u; zrun = 0; }
        out[pos++] = b;
        zrun = (b == 0u) ? (zrun + 1) : 0;
    }
    return pos;
}

static void run_t8_malformed_sps_ubsan_guard(void)
{
    printf("\n[T8] P1-1 Malformed / Overflow / Truncated / >512B SPS Guards (UBSan)\n");

    /* T8A: High-Profile SPS with delta_scale near INT32_MAX (0x3FFFFFFF & 30-zero Exp-Golomb)
     * Before P1-1: last_sc + dsc + 256 triggers UBSan signed 32-bit overflow!
     * After P1-1:  pure unsigned mod-256 arithmetic, zero UB, parses 3360x1440 cleanly. */
    {
        uint8_t rbsp[256];
        memset(rbsp, 0, sizeof(rbsp));
        size_t bp = 0u;
        np_put_bits(rbsp, &bp, 100u, 8);
        np_put_bits(rbsp, &bp, 0u, 8);
        np_put_bits(rbsp, &bp, 51u, 8);
        np_put_ue(rbsp, &bp, 0u);
        np_put_ue(rbsp, &bp, 1u);
        np_put_ue(rbsp, &bp, 0u);
        np_put_ue(rbsp, &bp, 0u);
        np_put_bits(rbsp, &bp, 0u, 1);
        np_put_bits(rbsp, &bp, 1u, 1); /* seq_scaling_matrix_present_flag = 1 */
        np_put_bits(rbsp, &bp, 1u, 1); /* list 0 present */
        /* Emit 30-zero Exp-Golomb code = 0x7FFFFFFEu -> br_get_se = -1073741823 and +1073741823 */
        np_put_bits(rbsp, &bp, 0u, 30);
        np_put_bits(rbsp, &bp, 1u, 1);
        np_put_bits(rbsp, &bp, 0x3FFFFFFFu, 30); /* ue = 0x7FFFFFFEu -> se = -1073741823 */
        np_put_bits(rbsp, &bp, 0u, 30);
        np_put_bits(rbsp, &bp, 1u, 1);
        np_put_bits(rbsp, &bp, 0x3FFFFFFEu, 30); /* ue = 0x7FFFFFFDu -> se = +1073741823 */
        for (int j = 2; j < 16; j++) np_put_se(rbsp, &bp, 0);
        for (int i = 1; i < 8; i++) np_put_bits(rbsp, &bp, 0u, 1);
        np_put_ue(rbsp, &bp, 0u);
        np_put_ue(rbsp, &bp, 0u);
        np_put_ue(rbsp, &bp, 2u);
        np_put_ue(rbsp, &bp, 4u);
        np_put_bits(rbsp, &bp, 0u, 1);
        np_put_ue(rbsp, &bp, 209u); /* 3360 */
        np_put_ue(rbsp, &bp, 89u);  /* 1440 */
        np_put_bits(rbsp, &bp, 1u, 1);
        np_put_bits(rbsp, &bp, 1u, 1);
        np_put_bits(rbsp, &bp, 0u, 1);
        np_put_bits(rbsp, &bp, 0u, 1);
        np_put_bits(rbsp, &bp, 1u, 1);
        uint8_t nal[320];
        size_t nlen = np_wrap_nal(0x67u, rbsp, (bp + 7u) / 8u, nal, sizeof(nal));
        uint32_t pw = 1280u, ph = 720u; size_t wr = 0u; int ho = 0;
        struct dijun_vpu_sw_dec_ctx sw;
        memset(&sw, 0, sizeof(sw));
        (void)dijun_sw_decode_annexb_ctx(&sw, DIJUN_VPU_CODEC_AVC, nal, nlen,
                                         1280u, 720u, DIJUN_VPU_FMT_NV12, 0u, 0u,
                                         NULL, 0u, &pw, &ph, &wr, &ho);
        dijun_vpu_sw_dec_ctx_free(&sw);
        np_check(pw == 3360u && ph == 1440u,
                 "T8A [P1-1] scaling_list extreme br_get_se (+-1073741823) zero UB overflow (pw=%u ph=%u)", pw, ph);
    }

    /* T8B: Truncated SPS (stub & mid-scaling-list) must NOT overwrite pw/ph with fake 16x32 */
    {
        static const uint8_t k_trunc1[] = { 0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1e, 0x9a, 0x74 };
        static const uint8_t k_trunc2[] = { 0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x33, 0xac, 0xd9, 0x80 };
        uint32_t pw1 = 1280u, ph1 = 720u, pw2 = 1280u, ph2 = 720u;
        size_t wr = 0u; int ho = 0;
        struct dijun_vpu_sw_dec_ctx sw;
        memset(&sw, 0, sizeof(sw));
        (void)dijun_sw_decode_annexb_ctx(&sw, DIJUN_VPU_CODEC_AVC, k_trunc1, sizeof(k_trunc1),
                                         1280u, 720u, DIJUN_VPU_FMT_NV12, 0u, 0u,
                                         NULL, 0u, &pw1, &ph1, &wr, &ho);
        dijun_vpu_sw_dec_ctx_free(&sw);
        memset(&sw, 0, sizeof(sw));
        (void)dijun_sw_decode_annexb_ctx(&sw, DIJUN_VPU_CODEC_AVC, k_trunc2, sizeof(k_trunc2),
                                         1280u, 720u, DIJUN_VPU_FMT_NV12, 0u, 0u,
                                         NULL, 0u, &pw2, &ph2, &wr, &ho);
        dijun_vpu_sw_dec_ctx_free(&sw);
        np_check(pw1 == 1280u && ph1 == 720u && pw2 == 1280u && ph2 == 720u,
                 "T8B [P1-1] truncated SPS rejected cleanly without fake 16x32 (t1=%ux%u t2=%ux%u)",
                 pw1, ph1, pw2, ph2);
    }

    /* T8C: >512B malformed SPS rejected cleanly without fake 16x32 */
    {
        uint8_t big_nal[640];
        memset(big_nal, 0xAA, sizeof(big_nal));
        big_nal[0] = 0x00u; big_nal[1] = 0x00u; big_nal[2] = 0x00u; big_nal[3] = 0x01u;
        big_nal[4] = 0x67u; big_nal[5] = 0x64u; big_nal[6] = 0x00u; big_nal[7] = 0x33u;
        uint32_t pw = 1280u, ph = 720u; size_t wr = 0u; int ho = 0;
        struct dijun_vpu_sw_dec_ctx sw;
        memset(&sw, 0, sizeof(sw));
        (void)dijun_sw_decode_annexb_ctx(&sw, DIJUN_VPU_CODEC_AVC, big_nal, sizeof(big_nal),
                                         1280u, 720u, DIJUN_VPU_FMT_NV12, 0u, 0u,
                                         NULL, 0u, &pw, &ph, &wr, &ho);
        dijun_vpu_sw_dec_ctx_free(&sw);
        np_check(pw == 1280u && ph == 720u,
                 "T8C [P1-1] >512B malformed SPS rejected cleanly (pw=%u ph=%u)", pw, ph);
    }

    /* T8D: Crop arithmetic 32-bit overflow (cl + cr wrapping uint32_t) rejected cleanly */
    {
        uint8_t rbsp[128];
        memset(rbsp, 0, sizeof(rbsp));
        size_t bp = 0u;
        np_put_bits(rbsp, &bp, 66u, 8);
        np_put_bits(rbsp, &bp, 0u, 8);
        np_put_bits(rbsp, &bp, 40u, 8);
        np_put_ue(rbsp, &bp, 0u);
        np_put_ue(rbsp, &bp, 0u);
        np_put_ue(rbsp, &bp, 0u);
        np_put_ue(rbsp, &bp, 2u);
        np_put_ue(rbsp, &bp, 4u);
        np_put_bits(rbsp, &bp, 0u, 1);
        np_put_ue(rbsp, &bp, 209u); /* 3360 */
        np_put_ue(rbsp, &bp, 89u);  /* 1440 */
        np_put_bits(rbsp, &bp, 1u, 1);
        np_put_bits(rbsp, &bp, 1u, 1);
        np_put_bits(rbsp, &bp, 1u, 1); /* frame_cropping_flag = 1 */
        /* cl = 0x40000000u, cr = 0x40000000u -> (cl+cr)*2 wraps 32-bit unsigned to 0! */
        np_put_bits(rbsp, &bp, 0u, 30); np_put_bits(rbsp, &bp, 1u, 1); np_put_bits(rbsp, &bp, 1u, 30);
        np_put_bits(rbsp, &bp, 0u, 30); np_put_bits(rbsp, &bp, 1u, 1); np_put_bits(rbsp, &bp, 1u, 30);
        np_put_ue(rbsp, &bp, 0u);
        np_put_ue(rbsp, &bp, 0u);
        np_put_bits(rbsp, &bp, 0u, 1);
        np_put_bits(rbsp, &bp, 1u, 1);
        uint8_t nal[160];
        size_t nlen = np_wrap_nal(0x67u, rbsp, (bp + 7u) / 8u, nal, sizeof(nal));
        uint32_t pw = 1280u, ph = 720u; size_t wr = 0u; int ho = 0;
        struct dijun_vpu_sw_dec_ctx sw;
        memset(&sw, 0, sizeof(sw));
        (void)dijun_sw_decode_annexb_ctx(&sw, DIJUN_VPU_CODEC_AVC, nal, nlen,
                                         1280u, 720u, DIJUN_VPU_FMT_NV12, 0u, 0u,
                                         NULL, 0u, &pw, &ph, &wr, &ho);
        dijun_vpu_sw_dec_ctx_free(&sw);
        np_check(pw == 1280u && ph == 720u,
                 "T8D [P1-1] crop 32-bit wraparound rejected cleanly by 64-bit bounds check (pw=%u ph=%u)",
                 pw, ph);
    }
}

/* ---- T9 [P1-2]: Same-Width Oversized Stride (> base_sb + 128) Reconfig Proportional Rescaling ---- */
static void run_t9_same_width_oversized_stride_reconfig(fn_omx_get_handle_t pGetHandle,
                                                        fn_omx_free_handle_t pFreeHandle,
                                                        const char *streams_dir)
{
    printf("\n[T9] P1-2 Same-Width Oversized Stride (4096 > 3456+128) Proportional Rescaling\n");
    np_reset_hw_hooks();
    __atomic_store_n(&g_mock_hdrs_override_buf_num, 6u, __ATOMIC_RELEASE);
    /* VC9000D computes next_buf_sz with active PPU0 YSTRIDE:
     * 4096*1440*3/2 = 8,847,360B initially, then 3456*1440*3/2 = 7,464,960B after reconfig.
     * Before P1-2: allow_inherit_stride==1 skipped rescaling -> req_sh inflated to 1712 & sz=8,847,360!
     * After P1-2:  rescales proportionally by 3456/4096 -> single reconfig (psc=1), req_sh=1440, sz=7,464,960! */
    __atomic_store_n(&g_np_bufinfo_scale_by_ystride, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&g_np_bufinfo_scale_h, 1440u, __ATOMIC_RELEASE);

    struct np_run_params p;
    memset(&p, 0, sizeof(p));
    p.tag = "T9_same_w_oversized_stride_4096";
    p.stream_file = "rp9a_lolm_3360x1440_h264.h264";
    p.init_w = 3360u;
    p.init_h = 1440u;
    p.init_out_bufs = 16u;
    p.override_init_stride = 4096u;
    p.override_init_slice_h = 1440u;
    p.override_init_slot_sz = 4096u * 1440u * 3u / 2u;

    struct np_run_result r;
    int rc = np_run_omx_stream(pGetHandle, pFreeHandle, streams_dir, &p, &r);
    np_check(rc == 0 && r.psc_cnt == 1u &&
             r.final_stride == 3456u &&
             r.reconfig_slice_h == 1440u &&
             r.reconfig_buf_sz == 3456u * 1440u * 3u / 2u &&
             r.last_ppu0_ystride == 3456u &&
             r.emitted_frames == 10u && r.err_cnt == 0u,
             "T9 [P1-2] 3360x1440 oversized stride 4096->3456 rescales cleanly (psc=%u sb=%u rsh=%u rsz=%u ppu0=%u emitted=%u/10)",
             r.psc_cnt, r.final_stride, r.reconfig_slice_h, r.reconfig_buf_sz,
             r.last_ppu0_ystride, r.emitted_frames);
}

/* ---- T10 [P0-2]: 1280x720->1080x1920 Cross-Width Reconfig 20x No-Retry Stress (HEVC) ---- */
static void run_t10_cross_width_1280x720_to_1080x1920_20x(fn_omx_get_handle_t pGetHandle,
                                                          fn_omx_free_handle_t pFreeHandle)
{
    printf("\n[T10] P0-2 Cross-Width 1280x720->1080x1920 HEVC Reconfig (20x Zero-Retry Stress)\n");
    static const uint8_t k_hevc_hdr[] = {
        0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0c, 0x01,
        0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, 0x01,
        0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xc0, 0xf2,
        0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xaf, 0x00
    };
    uint8_t au[64];
    memset(au, 0, sizeof(au));
    memcpy(au, k_hevc_hdr, sizeof(k_hevc_hdr));
    size_t pos = sizeof(k_hevc_hdr);
    au[pos++] = 'D'; au[pos++] = 'J'; au[pos++] = 'V'; au[pos++] = '2';
    au[pos++] = (uint8_t)(1080u >> 8); au[pos++] = (uint8_t)(1080u & 0xFFu);
    au[pos++] = (uint8_t)(1920u >> 8); au[pos++] = (uint8_t)(1920u & 0xFFu);
    pos += 4u;

    uint32_t ok_iters = 0u;
    uint32_t ebd_order_viol = 0u;
    for (uint32_t iter = 0u; iter < 20u; iter++) {
        np_reset_hw_hooks();
        struct np_omx_client cl;
        memset(&cl, 0, sizeof(cl));
        pthread_mutex_init(&cl.mu, NULL);
        pthread_cond_init(&cl.cv, NULL);
        OMX_CALLBACKTYPE cbs = { np_on_event, np_on_ebd, np_on_fbd };
        OMX_HANDLETYPE h = NULL;
        assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.hevc", &cl, &cbs) == OMX_ErrorNone && h);
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
        OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
        assert(comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) == OMX_ErrorNone);
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        pd.nBufferCountActual = 12u;
        assert(comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);

        int32_t in_fd = -1;
        OMX_BUFFERHEADERTYPE *in_h = NULL, *out_h[12] = { 0 };
        assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 65536u) == OMX_ErrorNone);
        for (int i = 0; i < 12; i++) assert(comp->AllocateBuffer(h, &out_h[i], 1u, NULL, 0u) == OMX_ErrorNone);
        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        assert(np_wait_state(&cl, OMX_StateIdle, 2000u));
        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        assert(np_wait_state(&cl, OMX_StateExecuting, 2000u));

        assert(pwrite(in_fd, au, pos, 0) == (ssize_t)pos);
        for (int i = 0; i < 12; i++) assert(comp->FillThisBuffer(h, out_h[i]) == OMX_ErrorNone);
        in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)pos;
        in_h->nTimeStamp = 16667; in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
        assert(comp->EmptyThisBuffer(h, in_h) == OMX_ErrorNone);

        uint64_t dl = dijun_bench_now_ns() + 3000000000ULL;
        pthread_mutex_lock(&cl.mu);
        while (cl.psc_cnt == 0u && dijun_bench_now_ns() < dl) (void)np_wait_cond_ms(&cl, 20u);
        int iter_ok = (cl.psc_cnt == 1u && cl.err_cnt == 0u);
        if (cl.ev_cnt >= 2u && cl.ev_log[0] != NP_EV_EBD) ebd_order_viol++;
        pthread_mutex_unlock(&cl.mu);

        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        assert(comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone);
        iter_ok = iter_ok && (pd.video.nFrameWidth == 1080u && pd.video.nFrameHeight == 1920u &&
                              pd.video.nStride == 1152 && pd.video.nSliceHeight == 1920u &&
                              pd.nBufferSize == 1152u * 1920u * 3u / 2u);
        uint32_t new_cnt = pd.nBufferCountActual;

        (void)comp->SendCommand(h, OMX_CommandPortDisable, 1u, NULL);
        for (int i = 0; i < 12; i++) assert(comp->FreeBuffer(h, 1u, out_h[i]) == OMX_ErrorNone);
        dl = dijun_bench_now_ns() + 3000000000ULL;
        pthread_mutex_lock(&cl.mu);
        while (cl.port_dis_cnt == 0u && dijun_bench_now_ns() < dl) (void)np_wait_cond_ms(&cl, 20u);
        /* Discard PortDisable-flushed 0-byte empties per OMX IL 1.1.2 / HCodec contract */
        cl.fbd_q_head = cl.fbd_q_tail = cl.fbd_q_cnt = 0u;
        pthread_mutex_unlock(&cl.mu);

        OMX_BUFFERHEADERTYPE *out_h2[24] = { 0 };
        (void)comp->SendCommand(h, OMX_CommandPortEnable, 1u, NULL);
        for (uint32_t i = 0u; i < new_cnt; i++) {
            assert(comp->AllocateBuffer(h, &out_h2[i], 1u, NULL, 0u) == OMX_ErrorNone);
            ohos_buffer_handle_full *bh = (ohos_buffer_handle_full *)out_h2[i]->pBuffer;
            iter_ok = iter_ok && (bh->stride == 1152);
        }
        dl = dijun_bench_now_ns() + 3000000000ULL;
        pthread_mutex_lock(&cl.mu);
        while (cl.port_en_cnt == 0u && dijun_bench_now_ns() < dl) (void)np_wait_cond_ms(&cl, 20u);
        pthread_mutex_unlock(&cl.mu);
        for (uint32_t i = 0u; i < new_cnt; i++) assert(comp->FillThisBuffer(h, out_h2[i]) == OMX_ErrorNone);

        dl = dijun_bench_now_ns() + 3000000000ULL;
        uint32_t got_f = 0u;
        pthread_mutex_lock(&cl.mu);
        while (cl.fbd_nonempty_cnt == 0u && dijun_bench_now_ns() < dl) (void)np_wait_cond_ms(&cl, 20u);
        for (uint32_t qi = 0u; qi < cl.fbd_q_cnt; qi++) {
            OMX_BUFFERHEADERTYPE *fh = cl.fbd_q[(cl.fbd_q_head + qi) % 128u];
            if (fh && fh->nFilledLen > 0u) { got_f = fh->nFilledLen; break; }
        }
        iter_ok = iter_ok && (cl.err_cnt == 0u && cl.psc_cnt == 1u &&
                              got_f == 1152u * 1920u * 3u / 2u &&
                              __atomic_load_n(&g_np_last_ystride, __ATOMIC_ACQUIRE) == 1152u);
        pthread_mutex_unlock(&cl.mu);
        if (iter_ok) ok_iters++;

        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        assert(np_wait_state(&cl, OMX_StateIdle, 2000u));
        (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        for (uint32_t i = 0u; i < new_cnt; i++) assert(comp->FreeBuffer(h, 1u, out_h2[i]) == OMX_ErrorNone);
        assert(comp->FreeBuffer(h, 0u, in_h) == OMX_ErrorNone);
        if (in_fd >= 0) close(in_fd);
        assert(np_wait_state(&cl, OMX_StateLoaded, 2000u));
        assert(pFreeHandle(h) == OMX_ErrorNone);
        pthread_cond_destroy(&cl.cv);
        pthread_mutex_destroy(&cl.mu);
    }
    np_check(ok_iters == 20u && ebd_order_viol == 0u,
             "T10A [P0-2] 1280x720->1080x1920 cross-width reconfig 20x zero-retry (ok=%u/20 ebd_order_viol=%u)",
             ok_iters, ebd_order_viol);
}

/* ---- T10B [P0-2]: Simultaneous Old-Frame FBD Geometry Lock Before Port1 Mutates & PSC ---- */
struct np_t10b_ctx {
    struct np_omx_client base;
    uint32_t fbd_seen_port1_w;
    uint32_t fbd_seen_port1_h;
    uint32_t fbd_seen_port1_sh;
    uint32_t fbd_seen_psc_cnt;
    uint32_t fbd_seen_filled_len;
};

static OMX_U32 np_t10b_on_fbd(OMX_HANDLETYPE hComp, OMX_PTR pAppData, OMX_PTR pBuffer)
{
    struct np_t10b_ctx *tc = (struct np_t10b_ctx *)pAppData;
    OMX_BUFFERHEADERTYPE *hdr = (OMX_BUFFERHEADERTYPE *)pBuffer;
    if (hdr && hdr->nFilledLen > 0u && tc->fbd_seen_filled_len == 0u) {
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)hComp;
        OMX_PARAM_PORTDEFINITIONTYPE pd;
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
        if (comp->GetParameter(hComp, OMX_IndexParamPortDefinition, &pd) == OMX_ErrorNone) {
            pthread_mutex_lock(&tc->base.mu);
            tc->fbd_seen_port1_w = pd.video.nFrameWidth;
            tc->fbd_seen_port1_h = pd.video.nFrameHeight;
            tc->fbd_seen_port1_sh = pd.video.nSliceHeight;
            tc->fbd_seen_psc_cnt = tc->base.psc_cnt;
            tc->fbd_seen_filled_len = hdr->nFilledLen;
            pthread_mutex_unlock(&tc->base.mu);
        }
    }
    return np_on_fbd(hComp, &tc->base, pBuffer);
}

static void run_t10b_old_frame_fbd_before_port_mutate(fn_omx_get_handle_t pGetHandle,
                                                      fn_omx_free_handle_t pFreeHandle,
                                                      const char *streams_dir)
{
    np_reset_hw_hooks();
    __atomic_store_n(&g_np_dyn_crop_mode, 3, __ATOMIC_RELEASE); /* emits frame with ow=1680, oh=720 on 3360x1440 port */

    char path[512];
    snprintf(path, sizeof(path), "%s/rp9a_lolm_3360x1440_h264.h264", streams_dir);
    uint8_t *raw = NULL; size_t raw_len = 0u;
    struct dijun_bitstream_au_list aus;
    memset(&aus, 0, sizeof(aus));
    assert(dijun_bench_read_entire_file(path, &raw, &raw_len) == 0);
    assert(dijun_bench_parse_annexb(raw, raw_len, DIJUN_BENCH_CODEC_AVC, 30u, &aus) == 0 && aus.count >= 1u);

    struct np_t10b_ctx tc;
    memset(&tc, 0, sizeof(tc));
    pthread_mutex_init(&tc.base.mu, NULL);
    pthread_cond_init(&tc.base.cv, NULL);
    OMX_CALLBACKTYPE cbs = { np_on_event, np_on_ebd, np_t10b_on_fbd };
    OMX_HANDLETYPE h = NULL;
    assert(pGetHandle(&h, (OMX_STRING)"OMX.hisi.video.decoder.avc", &tc, &cbs) == OMX_ErrorNone && h);
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
    OMX_EXT_USE_BUFFER_TYPE abt = { sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
    (void)comp->SetParameter(h, OMX_IndexExtUseBufferType, &abt);
    OMX_PARAM_PORTDEFINITIONTYPE pd;
    for (OMX_U32 idx = 0u; idx < 2u; idx++) {
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = idx;
        (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
        pd.video.nFrameWidth = 3360u; pd.video.nFrameHeight = 1440u;
        if (idx == 1u) { pd.video.eColorFormat = 24u; pd.nBufferCountActual = 16u; }
        (void)comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd);
    }
    (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);

    OMX_BUFFERHEADERTYPE *in_h = NULL; int32_t in_fd = -1;
    assert(comp->AllocateBuffer(h, &in_h, 0u, &in_fd, 2097152u) == OMX_ErrorNone);
    struct np_ext_pool pool;
    assert(np_alloc_ext_pool(h, comp, &pool, pd.nBufferCountActual, 3360u,
                             (uint32_t)pd.video.nStride, pd.video.nSliceHeight,
                             (size_t)pd.nBufferSize) == 0);
    (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    assert(np_wait_state(&tc.base, OMX_StateIdle, 2000u));
    (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
    assert(np_wait_state(&tc.base, OMX_StateExecuting, 2000u));
    for (uint32_t i = 0u; i < pool.cnt; i++) (void)comp->FillThisBuffer(h, pool.hdrs[i]);

    (void)pwrite(in_fd, raw + aus.items[0].offset, aus.items[0].length, 0);
    in_h->nOffset = 0u; in_h->nFilledLen = (OMX_U32)aus.items[0].length;
    in_h->nFlags = OMX_BUFFERFLAG_SYNCFRAME; in_h->nTimeStamp = 0;
    (void)comp->EmptyThisBuffer(h, in_h);

    uint64_t dl = dijun_bench_now_ns() + 3000000000ULL;
    pthread_mutex_lock(&tc.base.mu);
    while ((tc.base.psc_cnt == 0u || tc.base.fbd_nonempty_cnt == 0u) && dijun_bench_now_ns() < dl) {
        (void)np_wait_cond_ms(&tc.base, 20u);
    }
    int order_ok = (tc.base.ev_cnt >= 3u &&
                    tc.base.ev_log[0] == NP_EV_EBD &&
                    tc.base.ev_log[1] == NP_EV_FBD &&
                    tc.base.ev_log[2] == NP_EV_PSC);
    uint32_t seen_w = tc.fbd_seen_port1_w;
    uint32_t seen_h = tc.fbd_seen_port1_h;
    uint32_t seen_sh = tc.fbd_seen_port1_sh;
    uint32_t seen_psc = tc.fbd_seen_psc_cnt;
    uint32_t seen_fl = tc.fbd_seen_filled_len;
    pthread_mutex_unlock(&tc.base.mu);

    memset(&pd, 0, sizeof(pd));
    pd.nSize = sizeof(pd); pd.nVersion = 0x01010002u; pd.nPortIndex = 1u;
    (void)comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);

    np_check(order_ok && seen_psc == 0u &&
             seen_w == 3360u && seen_h == 1440u && seen_sh == 1440u &&
             seen_fl == 3456u * 1440u * 3u / 2u &&
             pd.video.nFrameWidth == 1680u && pd.video.nFrameHeight == 720u &&
             pd.video.nStride == 1792 && pd.nBufferSize == 1792u * 720u * 3u / 2u,
             "T10B [P0-2] FBD sees unmutated old port[1] (3360x1440 sh=1440 len=%u psc_in_fbd=%u) then EBD->FBD->PSC updates port[1] (%ux%u sb=%d sz=%u)",
             seen_fl, seen_psc, pd.video.nFrameWidth, pd.video.nFrameHeight,
             pd.video.nStride, pd.nBufferSize);

    (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    (void)np_wait_state(&tc.base, OMX_StateIdle, 2000u);
    (void)comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
    (void)comp->FreeBuffer(h, 0u, in_h);
    if (in_fd >= 0) close(in_fd);
    np_free_ext_pool(h, comp, &pool);
    (void)np_wait_state(&tc.base, OMX_StateLoaded, 2000u);
    (void)pFreeHandle(h);
    pthread_cond_destroy(&tc.base.cv);
    pthread_mutex_destroy(&tc.base.mu);
    dijun_bench_free_au_list(&aus);
    free(raw);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <libOMX_Core.so> <rp9_streams_dir>\n", argv[0]);
        return 2;
    }
    const char *omx_so = argv[1];
    const char *streams_dir = argv[2];

    mock_reset_counters();
    int fd_start = dijun_bench_count_open_fds();

    const char *tmp_env = getenv("TMPDIR");
    const char *sock_dir = (tmp_env && tmp_env[0] != '\0' && strlen(tmp_env) < 76u) ? tmp_env : ".";
    char sock_path[108];
    snprintf(sock_path, sizeof(sock_path), "%s/new_p_vpu_%d.sock", sock_dir, (int)getpid());
    unlink(sock_path);
    setenv("DIJUN_VPU_SOCKET", sock_path, 1);

    struct live_srv_handle srv;
    start_live_mock_server(&srv, sock_path);
    srv.srv.hw.hw_ops.vcdec_get_info = np_wrap_vcdec_get_info;
    srv.srv.hw.hw_ops.vcdec_set_info = np_wrap_vcdec_set_info;
    srv.srv.hw.hw_ops.vcdec_get_buf_info = np_wrap_vcdec_get_buf_info;
    srv.srv.hw.hw_ops.vcdec_decode   = np_wrap_vcdec_decode;
    srv.srv.hw.hw_ops.vcdec_next_picture = np_wrap_vcdec_next_picture;

    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    assert(dl != NULL);
    fn_omx_init_t pInit = (fn_omx_init_t)dlsym(dl, "OMX_Init");
    fn_omx_deinit_t pDeinit = (fn_omx_deinit_t)dlsym(dl, "OMX_Deinit");
    fn_omx_get_handle_t pGetHandle = (fn_omx_get_handle_t)dlsym(dl, "OMX_GetHandle");
    fn_omx_free_handle_t pFreeHandle = (fn_omx_free_handle_t)dlsym(dl, "OMX_FreeHandle");
    assert(pInit && pDeinit && pGetHandle && pFreeHandle && pInit() == OMX_ErrorNone);

    run_t1_3360x1440_cqm_codeccfg(pGetHandle, pFreeHandle, streams_dir);
    run_t2_dim_mismatch_and_downscale(pGetHandle, pFreeHandle, streams_dir);
    run_t3_non16_non64_crop(pGetHandle, pFreeHandle, streams_dir);
    run_t4_hdrs_rdy_cursor_and_nospin(pGetHandle, pFreeHandle, streams_dir);
    run_t5_lolm_silicon_profile(pGetHandle, pFreeHandle, streams_dir);
    run_t6_standard_1080p_and_4k(pGetHandle, pFreeHandle, streams_dir);
    run_t7_sub16_crop_dedup(pGetHandle, pFreeHandle, streams_dir);
    run_t8_malformed_sps_ubsan_guard();
    run_t9_same_width_oversized_stride_reconfig(pGetHandle, pFreeHandle, streams_dir);
    run_t10_cross_width_1280x720_to_1080x1920_20x(pGetHandle, pFreeHandle);
    run_t10b_old_frame_fbd_before_port_mutate(pGetHandle, pFreeHandle, streams_dir);

    (void)pDeinit();
    dlclose(dl);
    stop_live_mock_server(&srv);
    unlink(sock_path);

    uint32_t leak_iova = mock_active_iova_count();
    int fd_end = dijun_bench_count_open_fds();
    int fd_delta = (fd_start >= 0 && fd_end >= 0) ? (fd_end - fd_start) : 0;
    np_check(leak_iova == 0u && fd_delta == 0 && g_premature_unmap_errors == 0u &&
             g_close_before_unmap_errors == 0u && g_affinity_violations == 0u,
             "HYGIENE active_iova=%u fd_delta=%d premature_unmap=%llu close_before_unmap=%llu affinity_viol=%llu",
             leak_iova, fd_delta,
             (unsigned long long)g_premature_unmap_errors,
             (unsigned long long)g_close_before_unmap_errors,
             (unsigned long long)g_affinity_violations);

    printf("\nNEW_P_ULTRAWIDE_SUMMARY: passed=%d failed=%d fd_delta=%d active_iova=%u\n",
           g_np_pass, g_np_fail, fd_delta, leak_iova);
    return (g_np_fail == 0 && fd_delta == 0 && leak_iova == 0u) ? 0 : 1;
}
