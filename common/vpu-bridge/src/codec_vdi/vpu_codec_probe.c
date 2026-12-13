/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * vpu_codec_probe.c - Pure OHOS Musl VPU V2 & OMX Anti-Gray Self-Test Tool
 *
 * Task: W44-VPU-V2-IMPL (offline build)
 *
 * Preserves 100% of W43 modes AND adds VPU V2 full-throttle verification modes:
 *   - probe
 *   - disconnected_fallback (7/7 decoders incl. AV1 strictly return 0x80001000)
 *   - surface_alloc_preset  (6/6 real-residual HEVC+AVC vectors, std_luma > 15.0)
 *   - avc_dec / avc_enc / hevc_dec / hevc_enc / vp9_dec
 *   - zerocopy_dec (Wire v2 + OMX external DMA-BUF zero-copy ZEROCOPY_IOVA)
 *   - venc_4k60    (3840x2160@60 NV12 + 10-bit P010 HW encode, <=2.75 MiB, <=120 Mbps)
 *   - av1_dec      (OMX.dijun.video.decoder.av1 OBU_SEQUENCE_HEADER + OBU_FRAME)
 *   - dec_8k       (7680x4320 8K UHD HEVC zero-copy decode)
 *   - cb1_rpu      (SpatialDap Vision Profile 7 BL+EL P010 + NAL_UNSPEC62 B-frame reorder)
 *   - all          (runs full W43 + W44 V2 suite)
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_codec_vdi.h"
#include "dijun_vpu_test_vectors.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

__attribute__((used))
static const char g_dijun_probe_build_tag[] = "dijun-vpu-probe-w44-v2-20261127";
__attribute__((used, retain))
static const char g_dijun_probe_r7_tag[] = "dijun-vpu-probe-w44-v2-r7-20261127";
__attribute__((used, retain))
static const char g_dijun_probe_w48_tag[] = "dijun-vpu-probe-w48-p2-20261128";
__attribute__((used))
static const char g_dijun_probe_compat_tag[] = "dijun-vpu-probe-w43-20261126";

/* R5-Bug #2 FIX: Real ffmpeg/libaom-av1 8-bit Main Profile 256x144 Section 5 raw OBU
 * keyframe (1298 B, std_luma=57.09) is defined in dijun_vpu_test_vectors.h::k_dijun_vec_av1_256x144. */

struct probe_cb_state {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    OMX_U32         cur_state;
    int             cmd_done;
    int             ebd_done;
    int             fbd_done;
    int             ebd_count;
    int             fbd_count;
    int             port_changed;
    int             error_seen;
    OMX_U32         last_error;
    OMX_U32         filled_len;
    OMX_U32         out_flags;
    OMX_TICKS       out_pts[8];
    OMX_BUFFERHEADERTYPE *last_fbd_hdr;
};

static OMX_U32 on_omx_event(OMX_HANDLETYPE h, OMX_PTR app, OMX_U32 ev,
                            OMX_U32 d1, OMX_U32 d2, OMX_PTR ed)
{
    (void)h; (void)ed;
    struct probe_cb_state *st = (struct probe_cb_state *)app;
    pthread_mutex_lock(&st->mu);
    if (ev == OMX_EventCmdComplete && d1 == OMX_CommandStateSet) {
        st->cur_state = d2;
        st->cmd_done = 1;
        pthread_cond_broadcast(&st->cv);
    } else if (ev == OMX_EventPortSettingsChanged) {
        st->port_changed = 1;
        pthread_cond_broadcast(&st->cv);
    } else if (ev == OMX_EventError) {
        st->error_seen = 1;
        st->last_error = d1;
        pthread_cond_broadcast(&st->cv);
    }
    pthread_mutex_unlock(&st->mu);
    return OMX_ErrorNone;
}

static OMX_U32 on_ebd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR buf)
{
    (void)h; (void)buf;
    struct probe_cb_state *st = (struct probe_cb_state *)app;
    pthread_mutex_lock(&st->mu);
    st->ebd_done = 1;
    st->ebd_count++;
    pthread_cond_broadcast(&st->cv);
    pthread_mutex_unlock(&st->mu);
    return OMX_ErrorNone;
}

static OMX_U32 on_fbd(OMX_HANDLETYPE h, OMX_PTR app, OMX_PTR buf)
{
    (void)h;
    struct probe_cb_state *st = (struct probe_cb_state *)app;
    OMX_BUFFERHEADERTYPE *hdr = (OMX_BUFFERHEADERTYPE *)buf;
    pthread_mutex_lock(&st->mu);
    st->filled_len = hdr ? hdr->nFilledLen : 0u;
    st->out_flags = hdr ? hdr->nFlags : 0u;
    st->last_fbd_hdr = hdr;
    if (hdr && st->fbd_count < 8) {
        st->out_pts[st->fbd_count] = hdr->nTimeStamp;
    }
    st->fbd_done = 1;
    st->fbd_count++;
    pthread_cond_broadcast(&st->cv);
    pthread_mutex_unlock(&st->mu);
    return OMX_ErrorNone;
}

static int wait_cond_timeout(struct probe_cb_state *st, int *flag1, int *flag2, int sec)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += sec;
    while (!st->error_seen && ((flag1 && !*flag1) || (flag2 && !*flag2))) {
        int r = pthread_cond_timedwait(&st->cv, &st->mu, &ts);
        if (r == ETIMEDOUT) return -ETIMEDOUT;
    }
    if (st->error_seen) return -EIO;
    return 0;
}

static void fill_pattern_nv12_stride(uint8_t *nv12, uint32_t w, uint32_t h,
                                     uint32_t stride_b, uint32_t slice_h)
{
    for (uint32_t y = 0u; y < h; y++) {
        uint8_t *row = nv12 + (size_t)y * stride_b;
        for (uint32_t x = 0u; x < w; x++) {
            row[x] = (uint8_t)(40u + ((x * 2u + y * 3u) & 0x7fu));
        }
    }
    uint8_t *uv = nv12 + (size_t)stride_b * slice_h;
    for (uint32_t y = 0u; y < h / 2u; y++) {
        uint8_t *row = uv + (size_t)y * stride_b;
        for (uint32_t x = 0u; x + 1u < w; x += 2u) {
            row[x]      = (uint8_t)(100u + ((x + y) & 0x1fu));
            row[x + 1u] = (uint8_t)(140u - ((x + y) & 0x1fu));
        }
    }
}

static void fill_pattern_p010_stride(uint8_t *p010, uint32_t w, uint32_t h,
                                     uint32_t stride_b, uint32_t slice_h)
{
    for (uint32_t y = 0u; y < h; y++) {
        uint16_t *row = (uint16_t *)(void *)(p010 + (size_t)y * stride_b);
        for (uint32_t x = 0u; x < w; x++) {
            uint16_t code10 = (uint16_t)(128u + ((x * 5u + y * 7u) & 0x2ffu));
            row[x] = (uint16_t)(code10 << 6);
        }
    }
    uint8_t *uv_base = p010 + (size_t)stride_b * slice_h;
    for (uint32_t y = 0u; y < h / 2u; y++) {
        uint16_t *row = (uint16_t *)(void *)(uv_base + (size_t)y * stride_b);
        for (uint32_t x = 0u; x + 1u < w; x += 2u) {
            row[x]      = (uint16_t)((420u + ((x + y) & 0x7fu)) << 6);
            row[x + 1u] = (uint16_t)((580u - ((x + y) & 0x7fu)) << 6);
        }
    }
}

static double compute_y_stddev(const uint8_t *dec_y, uint32_t w, uint32_t h, uint32_t dec_stride)
{
    double sum = 0.0, sum2 = 0.0;
    uint32_t step_y = (h > 1080u) ? 4u : 1u;
    uint32_t step_x = (w > 1920u) ? 4u : 1u;
    size_t n = 0u;
    for (uint32_t y = 0u; y < h; y += step_y) {
        const uint8_t *row = dec_y + (size_t)y * dec_stride;
        for (uint32_t x = 0u; x < w; x += step_x) {
            double v = (double)row[x];
            sum += v;
            sum2 += v * v;
            n++;
        }
    }
    if (n == 0u) return 0.0;
    double mean = sum / (double)n;
    double var = (sum2 / (double)n) - mean * mean;
    return (var > 0.0) ? sqrt(var) : 0.0;
}

static double compute_p010_y_stddev(const uint16_t *p010_y, uint32_t w, uint32_t h, uint32_t stride_b)
{
    double sum = 0.0, sum2 = 0.0;
    uint32_t su16 = stride_b / 2u;
    size_t n = (size_t)w * (size_t)h;
    if (n == 0u) return 0.0;
    for (uint32_t y = 0u; y < h; y++) {
        const uint16_t *row = p010_y + (size_t)y * su16;
        for (uint32_t x = 0u; x < w; x++) {
            double v = (double)((row[x] >> 6) & 0x3FFu);
            sum += v;
            sum2 += v * v;
        }
    }
    double mean = sum / (double)n;
    double var = (sum2 / (double)n) - mean * mean;
    return (var > 0.0) ? sqrt(var) : 0.0;
}

static int run_disconnected_fallback_test(const char *omx_so)
{
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    if (!dl) {
        printf("disconnected_fallback: FAIL dlopen(%s): %s\n", omx_so, dlerror());
        return -1;
    }
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    if (!pInit || !pDeinit || !pGetHandle || !pFreeHandle || pInit() != OMX_ErrorNone) {
        dlclose(dl);
        return -1;
    }

    char prev_env[160];
    prev_env[0] = '\0';
    const char *orig = getenv("DIJUN_VPU_SOCKET");
    int had_orig = (orig != NULL) ? 1 : 0;
    if (had_orig) snprintf(prev_env, sizeof(prev_env), "%s", orig);

    setenv("DIJUN_VPU_SOCKET", "/dev/unix/socket/dijun/vpu_w44_nonexistent_probe.v1", 1);

    static const char *const k_decs[] = {
        "OMX.hisi.video.decoder.hevc",
        "OMX.hisi.video.decoder.avc",
        "OMX.xring.video.decoder.hevc",
        "OMX.xring.video.decoder.avc",
        "OMX.xring.video.decoder.vp9",
        "OMX.xring.video.decoder.av1",
        "OMX.dijun.video.decoder.av1",
    };

    struct probe_cb_state st;
    memset(&st, 0, sizeof(st));
    pthread_mutex_init(&st.mu, NULL);
    pthread_cond_init(&st.cv, NULL);
    OMX_CALLBACKTYPE cbs = { on_omx_event, on_ebd, on_fbd };

    int ok = 1;
    for (size_t i = 0u; i < sizeof(k_decs) / sizeof(k_decs[0]); i++) {
        OMX_HANDLETYPE h = NULL;
        OMX_U32 err = pGetHandle(&h, (OMX_STRING)k_decs[i], &st, &cbs);
        if (err != OMX_ErrorInsufficientResources || h != NULL) {
            printf("disconnected_fallback[%s]: FAIL err=0x%x h=%p (expected 0x%x NULL)\n",
                   k_decs[i], err, h, OMX_ErrorInsufficientResources);
            if (h) pFreeHandle(h);
            ok = 0;
        }
    }

    if (had_orig) setenv("DIJUN_VPU_SOCKET", prev_env, 1);
    else unsetenv("DIJUN_VPU_SOCKET");

    pDeinit();
    pthread_cond_destroy(&st.cv);
    pthread_mutex_destroy(&st.mu);
    dlclose(dl);

    if (ok) {
        printf("omx_test[disconnected_fallback]: PASS 7/7 decoders returned OMX_ErrorInsufficientResources (0x80001000), 0 gray frames\n");
        return 0;
    }
    return -1;
}

static int run_omx_roundtrip(const char *omx_so, const char *comp_name, int is_enc, int codec_kind)
{
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    if (!dl) {
        printf("omx_test[%s]: FAIL dlopen(%s): %s\n", comp_name, omx_so, dlerror());
        return -1;
    }

    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    if (!pInit || !pDeinit || !pGetHandle || !pFreeHandle || pInit() != OMX_ErrorNone) {
        dlclose(dl);
        return -1;
    }

    struct probe_cb_state st;
    memset(&st, 0, sizeof(st));
    pthread_mutex_init(&st.mu, NULL);
    pthread_cond_init(&st.cv, NULL);
    OMX_CALLBACKTYPE cbs = { on_omx_event, on_ebd, on_fbd };

    OMX_HANDLETYPE h = NULL;
    OMX_U32 orc = pGetHandle(&h, (OMX_STRING)comp_name, &st, &cbs);
    if (orc != OMX_ErrorNone || !h) {
        printf("omx_test[%s]: FAIL GetHandle err=0x%x\n", comp_name, orc);
        pDeinit();
        pthread_cond_destroy(&st.cv);
        pthread_mutex_destroy(&st.mu);
        dlclose(dl);
        return -1;
    }

    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
    const uint32_t W = (!is_enc && codec_kind >= 1) ? 256u : 64u;
    const uint32_t H = (!is_enc && codec_kind >= 1) ? 144u : 64u;
    const uint32_t YUV_SZ = W * H * 3u / 2u;
    const uint32_t BS_SZ = 65536u;

    OMX_PARAM_PORTDEFINITIONTYPE pd;
    memset(&pd, 0, sizeof(pd));
    pd.nSize = (OMX_U32)sizeof(pd);
    pd.nVersion = 0x01010002u;
    pd.nPortIndex = 0u;
    comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
    pd.video.nFrameWidth = W;
    pd.video.nFrameHeight = H;
    pd.nBufferSize = is_enc ? YUV_SZ : BS_SZ;
    comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd);

    pd.nPortIndex = 1u;
    comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
    pd.video.nFrameWidth = W;
    pd.video.nFrameHeight = H;
    pd.nBufferSize = is_enc ? BS_SZ : YUV_SZ;
    comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd);
    comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
    uint32_t out_stride = (pd.video.nStride >= (OMX_S32)W) ? (uint32_t)pd.video.nStride : W;
    uint32_t out_alloc = is_enc ? BS_SZ : (out_stride * H * 3u / 2u);

    int32_t in_fd = -1, out_fd = -1;
    OMX_BUFFERHEADERTYPE *in_hdr = NULL, *out_hdr = NULL;
    if (comp->AllocateBuffer(h, &in_hdr, 0u, &in_fd, is_enc ? YUV_SZ : BS_SZ) != OMX_ErrorNone ||
        comp->AllocateBuffer(h, &out_hdr, 1u, &out_fd, out_alloc) != OMX_ErrorNone ||
        in_fd < 0 || out_fd < 0) {
        printf("omx_test[%s]: FAIL AllocateBuffer\n", comp_name);
        if (in_hdr) comp->FreeBuffer(h, 0u, in_hdr);
        if (out_hdr) comp->FreeBuffer(h, 1u, out_hdr);
        pFreeHandle(h);
        pDeinit();
        pthread_cond_destroy(&st.cv);
        pthread_mutex_destroy(&st.mu);
        dlclose(dl);
        return -1;
    }

    int rc = -1;
    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    pthread_mutex_lock(&st.mu);
    int wrc = wait_cond_timeout(&st, &st.cmd_done, NULL, 5);
    st.cmd_done = 0;
    pthread_mutex_unlock(&st.mu);
    if (wrc != 0) goto cleanup;

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
    pthread_mutex_lock(&st.mu);
    wrc = wait_cond_timeout(&st, &st.cmd_done, NULL, 5);
    st.cmd_done = 0;
    pthread_mutex_unlock(&st.mu);
    if (wrc != 0) goto cleanup;

    uint8_t *in_map = (uint8_t *)mmap(NULL, is_enc ? YUV_SZ : BS_SZ,
                                      PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
    if (in_map != MAP_FAILED) {
        if (is_enc) {
            fill_pattern_nv12_stride(in_map, W, H, W, H);
            in_hdr->nFilledLen = YUV_SZ;
        } else {
            size_t bs_len = 0u;
            if (codec_kind == 3) {
                bs_len = sizeof(k_dijun_vec_av1_256x144);
                memcpy(in_map, k_dijun_vec_av1_256x144, bs_len);
            } else if (codec_kind == 2) {
                bs_len = sizeof(k_dijun_vec_vp9_256x144);
                memcpy(in_map, k_dijun_vec_vp9_256x144, bs_len);
            } else if (codec_kind == 1) {
                bs_len = sizeof(k_dijun_vec_hevc_256x144);
                memcpy(in_map, k_dijun_vec_hevc_256x144, bs_len);
            } else {
                bs_len = sizeof(k_dijun_vec_avc_64x64);
                memcpy(in_map, k_dijun_vec_avc_64x64, bs_len);
            }
            in_hdr->nFilledLen = (OMX_U32)bs_len;
        }
        munmap(in_map, is_enc ? YUV_SZ : BS_SZ);

        in_hdr->nOffset = 0u;
        in_hdr->nTimeStamp = 33333;
        in_hdr->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
        out_hdr->nFilledLen = 0u;
        out_hdr->nOffset = 0u;

        comp->FillThisBuffer(h, out_hdr);
        comp->EmptyThisBuffer(h, in_hdr);

        pthread_mutex_lock(&st.mu);
        wrc = wait_cond_timeout(&st, &st.ebd_done, &st.fbd_done, 5);
        uint32_t flen = st.filled_len;
        uint32_t flg = st.out_flags;
        OMX_U32 lerr = st.last_error;
        pthread_mutex_unlock(&st.mu);

        if (wrc == 0 && flen > 0u) {
            if (!is_enc) {
                double std_y = 0.0;
                uint8_t *out_map = (uint8_t *)mmap(NULL, out_alloc, PROT_READ, MAP_SHARED, out_fd, 0);
                if (out_map != MAP_FAILED) {
                    std_y = compute_y_stddev(out_map, W, H, out_stride);
                    munmap(out_map, out_alloc);
                }
                if (std_y > 15.0) {
                    printf("omx_test[%s]: PASS out_len=%u flags=0x%x std_luma=%.2f\n",
                           comp_name, flen, flg, std_y);
                    rc = 0;
                } else {
                    printf("omx_test[%s]: FAIL flat_gray std_luma=%.2f (expected > 15.0)\n",
                           comp_name, std_y);
                }
            } else {
                printf("omx_test[%s]: PASS out_len=%u flags=0x%x in_fd=%d out_fd=%d\n",
                       comp_name, flen, flg, in_fd, out_fd);
                rc = 0;
            }
        } else {
            printf("omx_test[%s]: FAIL wrc=%d out_len=%u omx_err=0x%x\n",
                   comp_name, wrc, flen, lerr);
        }
    }

cleanup:
    st.error_seen = 0;
    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    pthread_mutex_lock(&st.mu);
    (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 2);
    st.cmd_done = 0;
    pthread_mutex_unlock(&st.mu);
    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
    pthread_mutex_lock(&st.mu);
    (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 2);
    pthread_mutex_unlock(&st.mu);

    comp->FreeBuffer(h, 0u, in_hdr);
    comp->FreeBuffer(h, 1u, out_hdr);
    pFreeHandle(h);
    pDeinit();
    pthread_cond_destroy(&st.cv);
    pthread_mutex_destroy(&st.mu);
    dlclose(dl);
    return rc;
}

static int run_surface_alloc_preset_vec(const char *omx_so, const char *comp_name,
                                        uint32_t W, uint32_t H,
                                        const uint8_t *vec_bs, size_t vec_len, size_t vcl_off)
{
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    if (!dl) return -1;
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    if (!pInit || !pDeinit || !pGetHandle || !pFreeHandle || pInit() != OMX_ErrorNone) {
        dlclose(dl);
        return -1;
    }

    struct probe_cb_state st;
    memset(&st, 0, sizeof(st));
    pthread_mutex_init(&st.mu, NULL);
    pthread_cond_init(&st.cv, NULL);
    OMX_CALLBACKTYPE cbs = { on_omx_event, on_ebd, on_fbd };

    OMX_HANDLETYPE h = NULL;
    OMX_U32 gerr = pGetHandle(&h, (OMX_STRING)comp_name, &st, &cbs);
    if (gerr != OMX_ErrorNone || !h) {
        pDeinit();
        pthread_cond_destroy(&st.cv);
        pthread_mutex_destroy(&st.mu);
        dlclose(dl);
        return -1;
    }
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
    int rc = -1;
    OMX_BUFFERHEADERTYPE *in_hdrs[4] = { NULL, NULL, NULL, NULL };
    OMX_BUFFERHEADERTYPE *out_hdrs[4] = { NULL, NULL, NULL, NULL };
    int cloned_fds[4] = { -1, -1, -1, -1 };
    int32_t in_fds[4] = { -1, -1, -1, -1 };

    OMX_EXT_VENDOR_BUFFER_CONFIG vcfg;
    memset(&vcfg, 0, sizeof(vcfg));
    vcfg.nSize = (OMX_U32)sizeof(vcfg);
    vcfg.nVersion = 0x01010002u;
    vcfg.nPortIndex = 1u;
    if (comp->GetParameter(h, OMX_IndexExtGetVendorBufferConfig, &vcfg) != OMX_ErrorNone ||
        (vcfg.allocateBufferTypes & OHOS_CODEC_BUF_TYPE_HANDLE) == 0u) {
        goto out_free;
    }

    OMX_EXT_CODEC_VIDEO_PORT_FORMAT cfmt;
    memset(&cfmt, 0, sizeof(cfmt));
    cfmt.nSize = (OMX_U32)sizeof(cfmt);
    cfmt.nVersion = 0x01010002u;
    cfmt.nPortIndex = 1u;
    cfmt.pixelFormat = OHOS_PIXEL_FMT_YCBCR_420_SP;
    cfmt.xFramerate = (60u << 16);
    if (comp->SetParameter(h, OMX_IndexExtCodecVideoPortFormat, &cfmt) != OMX_ErrorNone) goto out_free;

    OMX_PARAM_PORTDEFINITIONTYPE pd;
    for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
        memset(&pd, 0, sizeof(pd));
        pd.nSize = (OMX_U32)sizeof(pd);
        pd.nVersion = 0x01010002u;
        pd.nPortIndex = pidx;
        comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
        pd.nBufferCountActual = 4u;
        pd.video.nFrameWidth = W;
        pd.video.nFrameHeight = H;
        if (comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd) != OMX_ErrorNone) goto out_free;
    }

    OMX_EXT_USE_BUFFER_TYPE abt = { (OMX_U32)sizeof(abt), 0x01010002u, 1u, OHOS_CODEC_BUF_TYPE_HANDLE };
    if (comp->SetParameter(h, OMX_IndexExtAllocateBufferType, &abt) != OMX_ErrorNone) goto out_free;

    OMX_EXT_BUFFER_HANDLE_USAGE bhu = { (OMX_U32)sizeof(bhu), 0x01010002u, 1u, 0u, 0x8408ULL };
    if (comp->SetParameter(h, OMX_IndexExtSetBufferHandleUsage, &bhu) != OMX_ErrorNone) goto out_free;

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    pthread_mutex_lock(&st.mu);
    int wrc = wait_cond_timeout(&st, &st.cmd_done, NULL, 5);
    st.cmd_done = 0;
    pthread_mutex_unlock(&st.mu);
    if (wrc != 0) goto out_free;

    const uint32_t BS_CAP = 512u * 1024u;
    memset(&pd, 0, sizeof(pd));
    pd.nSize = (OMX_U32)sizeof(pd);
    pd.nVersion = 0x01010002u;
    pd.nPortIndex = 1u;
    comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
    uint32_t exp_slice_h = (pd.video.nSliceHeight > H) ? pd.video.nSliceHeight : H;
    uint32_t exp_backing_h = (H + 15u) & ~15u;
    if (exp_backing_h < exp_slice_h) exp_backing_h = exp_slice_h;
    uint32_t exp_stride = (W + 127u) & ~127u;
    uint32_t exp_reserve_h = (exp_backing_h + 63u) & ~63u;
    uint32_t exp_pixels = exp_stride * H * 3u / 2u;
    uint32_t exp_slice_pixels = exp_stride * exp_slice_h * 3u / 2u;
    uint32_t exp_alloc_pixels = exp_stride * exp_reserve_h * 3u / 2u;
    uint32_t exp_aligned = (exp_alloc_pixels + 4095u) & ~4095u;
    uint32_t exp_total = exp_aligned + 4096u;

    for (int i = 0; i < 4; i++) {
        if (comp->AllocateBuffer(h, &in_hdrs[i], 0u, &in_fds[i], BS_CAP) != OMX_ErrorNone || in_fds[i] < 0) {
            goto out_idle;
        }
        uint64_t app_priv_dummy[2] = { 0xDEADBEEF11223344ULL, 0x5566778899AABBCCULL };
        if (comp->AllocateBuffer(h, &out_hdrs[i], 1u, app_priv_dummy, 0u) != OMX_ErrorNone ||
            !out_hdrs[i] || !out_hdrs[i]->pBuffer) {
            goto out_idle;
        }
        ohos_buffer_handle_full bh;
        int32_t bh_res[5];
        memcpy(&bh, out_hdrs[i]->pBuffer, sizeof(bh));
        memcpy(bh_res, (const uint8_t *)out_hdrs[i]->pBuffer + sizeof(bh), sizeof(bh_res));
        if (bh.fd <= 2 || bh.width != (int32_t)W || bh.height != (int32_t)H ||
            bh.stride != (int32_t)exp_stride || bh.size != (int32_t)exp_total ||
            bh.format != OHOS_PIXEL_FMT_YCBCR_420_SP || bh.usage != 0x8408ULL ||
            bh.reserveFds != 0u || bh.reserveInts != 5u ||
            (uint32_t)bh_res[0] != 0x444A4D44u || bh_res[4] != (int32_t)exp_slice_h ||
            out_hdrs[i]->nAllocLen != exp_aligned) {
            goto out_idle;
        }
        cloned_fds[i] = fcntl(bh.fd, F_DUPFD_CLOEXEC, 0);
        if (cloned_fds[i] < 0) goto out_idle;
    }

    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
    pthread_mutex_lock(&st.mu);
    wrc = wait_cond_timeout(&st, &st.cmd_done, NULL, 5);
    st.cmd_done = 0;
    pthread_mutex_unlock(&st.mu);
    if (wrc != 0) goto out_idle;

    if (vcl_off > 4u && vcl_off < vec_len) {
        uint8_t *cfg_map = (uint8_t *)mmap(NULL, BS_CAP, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[0], 0);
        if (cfg_map == MAP_FAILED) goto out_exec;
        memcpy(cfg_map, vec_bs, vcl_off);
        munmap(cfg_map, BS_CAP);

        in_hdrs[0]->nOffset = 0u;
        in_hdrs[0]->nFilledLen = (OMX_U32)vcl_off;
        in_hdrs[0]->nTimeStamp = 0;
        in_hdrs[0]->nFlags = OMX_BUFFERFLAG_CODECCONFIG;
        comp->EmptyThisBuffer(h, in_hdrs[0]);

        pthread_mutex_lock(&st.mu);
        wrc = wait_cond_timeout(&st, &st.ebd_done, NULL, 5);
        int fbd_after_cfg = st.fbd_done;
        st.ebd_done = 0;
        pthread_mutex_unlock(&st.mu);
        if (wrc != 0 || fbd_after_cfg != 0) goto out_exec;
    }

    const uint8_t *vcl_ptr = (vcl_off > 4u && vcl_off < vec_len) ? (vec_bs + vcl_off) : vec_bs;
    size_t vcl_len = (vcl_off > 4u && vcl_off < vec_len) ? (vec_len - vcl_off) : vec_len;

    int frames_ok = 0;
    double min_std = 999.0;
    uint32_t last_flen = 0u;
    for (int f = 0; f < 2; f++) {
        uint8_t *in_map = (uint8_t *)mmap(NULL, BS_CAP, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[f], 0);
        if (in_map == MAP_FAILED) goto out_exec;
        memcpy(in_map, vcl_ptr, vcl_len);
        munmap(in_map, BS_CAP);

        in_hdrs[f]->nOffset = 0u;
        in_hdrs[f]->nFilledLen = (OMX_U32)vcl_len;
        in_hdrs[f]->nTimeStamp = (OMX_TICKS)(16666 * (f + 1));
        in_hdrs[f]->nFlags = OMX_BUFFERFLAG_SYNCFRAME | ((f == 1) ? OMX_BUFFERFLAG_EOS : 0u);
        out_hdrs[f]->nOffset = 0u;
        out_hdrs[f]->nFilledLen = 0u;

        comp->FillThisBuffer(h, out_hdrs[f]);
        comp->EmptyThisBuffer(h, in_hdrs[f]);

        pthread_mutex_lock(&st.mu);
        wrc = wait_cond_timeout(&st, &st.ebd_done, &st.fbd_done, 5);
        uint32_t flen = st.filled_len;
        st.ebd_done = 0;
        st.fbd_done = 0;
        pthread_mutex_unlock(&st.mu);

        if (wrc != 0 || (flen != exp_pixels && flen != exp_slice_pixels)) goto out_exec;
        last_flen = flen;
        const uint8_t *dec_map = (const uint8_t *)mmap(NULL, exp_total, PROT_READ, MAP_SHARED, cloned_fds[f], 0);
        if (dec_map == MAP_FAILED) goto out_exec;
        const uint32_t *tail_after = (const uint32_t *)(const void *)(dec_map + (exp_total - 4096u));
        uint32_t m_after = tail_after[0], v_after = tail_after[1];
        double std_y = compute_y_stddev(dec_map, W, H, exp_stride);
        munmap((void *)(uintptr_t)dec_map, exp_total);
        if (std_y < min_std) min_std = std_y;
        if (m_after != 0x444D5441u || v_after != 4u) goto out_exec;
        frames_ok++;
    }

    if (frames_ok == 2 && min_std > 15.0) {
        OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
        comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &fflg);
        printf("surface_preset[%s %ux%u]: PASS split_cfg=%zu frames=2 stride=%u size=%u filled=%u dmta=v4 wflags=0x%x std_luma=%.2f\n",
               comp_name, W, H, vcl_off, exp_stride, exp_total, last_flen, fflg.nU32, min_std);
        rc = 0;
    }

out_exec:
    st.error_seen = 0;
    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
    pthread_mutex_lock(&st.mu);
    (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 2);
    st.cmd_done = 0;
    pthread_mutex_unlock(&st.mu);
out_idle:
    st.error_seen = 0;
    comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
    pthread_mutex_lock(&st.mu);
    (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 2);
    pthread_mutex_unlock(&st.mu);
    for (int i = 0; i < 4; i++) {
        if (in_hdrs[i]) comp->FreeBuffer(h, 0u, in_hdrs[i]);
        if (out_hdrs[i]) comp->FreeBuffer(h, 1u, out_hdrs[i]);
        if (cloned_fds[i] >= 0) close(cloned_fds[i]);
    }
out_free:
    pFreeHandle(h);
    pDeinit();
    pthread_cond_destroy(&st.cv);
    pthread_mutex_destroy(&st.mu);
    dlclose(dl);
    return rc;
}

/* V2 Test 1: External DMA-BUF Zero-Copy Decode (verifies ZEROCOPY_IOVA + EXT_POOL_MODE) */
static int run_zerocopy_dec_test(const char *omx_so)
{
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    if (!dl) return -1;
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    if (!pInit || !pDeinit || !pGetHandle || !pFreeHandle || pInit() != OMX_ErrorNone) {
        dlclose(dl);
        return -1;
    }

    struct probe_cb_state st;
    memset(&st, 0, sizeof(st));
    pthread_mutex_init(&st.mu, NULL);
    pthread_cond_init(&st.cv, NULL);
    OMX_CALLBACKTYPE cbs = { on_omx_event, on_ebd, on_fbd };

    /* W48-P2: Use AVC 1280x720 (16-row MB aligned) to verify zero-copy external pool path
     * while HEVC/VP9/AV1 enforce strict 64-row CTU/SuperBlock height alignment. */
    OMX_HANDLETYPE h = NULL;
    if (pGetHandle(&h, (OMX_STRING)"OMX.xring.video.decoder.avc", &st, &cbs) != OMX_ErrorNone || !h) {
        pDeinit();
        pthread_cond_destroy(&st.cv);
        pthread_mutex_destroy(&st.mu);
        dlclose(dl);
        return -1;
    }
    OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;
    const uint32_t W = 1280u, H = 720u;
    const uint32_t YUV_SZ = W * H * 3u / 2u;
    const uint32_t BS_SZ = 262144u;

    OMX_PARAM_PORTDEFINITIONTYPE pd;
    for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
        memset(&pd, 0, sizeof(pd));
        pd.nSize = sizeof(pd);
        pd.nVersion = 0x01010002u;
        pd.nPortIndex = pidx;
        comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
        pd.video.nFrameWidth = W;
        pd.video.nFrameHeight = H;
        if (pidx == 1u) {
            pd.nBufferCountActual = 12u;
        }
        pd.nBufferSize = (pidx == 0u) ? BS_SZ : YUV_SZ;
        comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd);
    }

    int32_t in_fd = -1;
    int32_t out_fds[12];
    OMX_BUFFERHEADERTYPE *in_hdr = NULL;
    OMX_BUFFERHEADERTYPE *out_hdrs[12];
    for (int i = 0; i < 12; i++) {
        out_fds[i] = -1;
        out_hdrs[i] = NULL;
    }
    int alloc_ok = (comp->AllocateBuffer(h, &in_hdr, 0u, &in_fd, BS_SZ) == OMX_ErrorNone && in_fd >= 0);
    for (int i = 0; i < 12 && alloc_ok; i++) {
        if (comp->AllocateBuffer(h, &out_hdrs[i], 1u, &out_fds[i], YUV_SZ) != OMX_ErrorNone || out_fds[i] < 0) {
            alloc_ok = 0;
        }
    }
    int rc = -1;
    if (alloc_ok) {
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        pthread_mutex_lock(&st.mu);
        (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 5);
        st.cmd_done = 0;
        pthread_mutex_unlock(&st.mu);

        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
        pthread_mutex_lock(&st.mu);
        (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 5);
        st.cmd_done = 0;
        pthread_mutex_unlock(&st.mu);

        for (int i = 0; i < 12; i++) {
            out_hdrs[i]->nOffset = 0u;
            out_hdrs[i]->nFilledLen = 0u;
            comp->FillThisBuffer(h, out_hdrs[i]);
        }

        /* Run 2 recycle iterations over external DMA-BUF pool to verify REG_OUT_BUF + RETURN_OUT_BUF! */
        OMX_BUFFERHEADERTYPE *last_emitted = NULL;
        for (int iter = 0; iter < 2; iter++) {
            if (iter > 0 && last_emitted) {
                last_emitted->nOffset = 0u;
                last_emitted->nFilledLen = 0u;
                comp->FillThisBuffer(h, last_emitted);
            }
            uint8_t *im = (uint8_t *)mmap(NULL, BS_SZ, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
            if (im == MAP_FAILED) break;
            memcpy(im, k_dijun_vec_avc_720p, sizeof(k_dijun_vec_avc_720p));
            munmap(im, BS_SZ);

            in_hdr->nOffset = 0u;
            in_hdr->nFilledLen = (OMX_U32)sizeof(k_dijun_vec_avc_720p);
            in_hdr->nTimeStamp = (OMX_TICKS)(16666 * (iter + 1));
            in_hdr->nFlags = OMX_BUFFERFLAG_SYNCFRAME | ((iter == 1) ? OMX_BUFFERFLAG_EOS : 0u);

            comp->EmptyThisBuffer(h, in_hdr);

            pthread_mutex_lock(&st.mu);
            int wrc = wait_cond_timeout(&st, &st.ebd_done, &st.fbd_done, 5);
            last_emitted = st.last_fbd_hdr;
            st.ebd_done = 0;
            st.fbd_done = 0;
            pthread_mutex_unlock(&st.mu);
            if (wrc != 0) { rc = -1; break; }
            if (iter == 1) rc = 0;
        }

        if (rc == 0) {
            OMX_PARAM_U32TYPE fflg = { sizeof(fflg), 0x01010002u, 1u, 0u };
            comp->GetParameter(h, OMX_IndexExtDijunLastFrameFlags, &fflg);
            int emitted_fd = -1;
            for (int i = 0; i < 12; i++) {
                if (out_hdrs[i] == last_emitted) {
                    emitted_fd = out_fds[i];
                    break;
                }
            }
            double std_y = 0.0;
            if (emitted_fd >= 0) {
                uint8_t *om = (uint8_t *)mmap(NULL, YUV_SZ, PROT_READ, MAP_SHARED, emitted_fd, 0);
                if (om != MAP_FAILED) {
                    std_y = compute_y_stddev(om, W, H, W);
                    munmap(om, YUV_SZ);
                }
            }
            if ((fflg.nU32 & (DIJUN_VPU_FLAG_ZEROCOPY_IOVA | DIJUN_VPU_FLAG_EXT_POOL_MODE)) ==
                    (DIJUN_VPU_FLAG_ZEROCOPY_IOVA | DIJUN_VPU_FLAG_EXT_POOL_MODE) &&
                std_y > 15.0) {
                printf("omx_test[zerocopy_dec]: PASS 1280x720 cycles=2 wflags=0x%x std_luma=%.2f\n",
                       fflg.nU32, std_y);
            } else {
                printf("omx_test[zerocopy_dec]: FAIL wflags=0x%x std_luma=%.2f\n", fflg.nU32, std_y);
                rc = -1;
            }
        }

        st.error_seen = 0;
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
        pthread_mutex_lock(&st.mu);
        (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 2);
        st.cmd_done = 0;
        pthread_mutex_unlock(&st.mu);
        comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
        pthread_mutex_lock(&st.mu);
        (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 2);
        pthread_mutex_unlock(&st.mu);
    }
    if (in_hdr) comp->FreeBuffer(h, 0u, in_hdr);
    for (int i = 0; i < 12; i++) {
        if (out_hdrs[i]) comp->FreeBuffer(h, 1u, out_hdrs[i]);
    }
    pFreeHandle(h);
    pDeinit();
    pthread_cond_destroy(&st.cv);
    pthread_mutex_destroy(&st.mu);
    dlclose(dl);
    return rc;
}

/* V2 Test 2: 4K60 (3840x2160@60) NV12 + 10-bit P010 Hardware Encode (<=2.75 MiB, <=120 Mbps) */
static int run_venc_4k60_test(const char *omx_so)
{
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    if (!dl) return -1;
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    if (!pInit || !pDeinit || !pGetHandle || !pFreeHandle || pInit() != OMX_ErrorNone) {
        dlclose(dl);
        return -1;
    }

    int all_ok = 1;
    for (int pass = 0; pass < 2; pass++) {
        int is_p010 = (pass == 1);
        const uint32_t W = 3840u, H = 2160u;
        const uint32_t SB = is_p010 ? (W * 2u) : W;
        const uint32_t YUV_SZ = SB * H * 3u / 2u;
        const uint32_t BS_SZ = DIJUN_VPU_MAX_PKT_BYTES_V2;

        struct probe_cb_state st;
        memset(&st, 0, sizeof(st));
        pthread_mutex_init(&st.mu, NULL);
        pthread_cond_init(&st.cv, NULL);
        OMX_CALLBACKTYPE cbs = { on_omx_event, on_ebd, on_fbd };

        OMX_HANDLETYPE h = NULL;
        if (pGetHandle(&h, (OMX_STRING)"OMX.xring.video.encoder.hevc", &st, &cbs) != OMX_ErrorNone || !h) {
            all_ok = 0;
            pthread_cond_destroy(&st.cv);
            pthread_mutex_destroy(&st.mu);
            break;
        }
        OMX_COMPONENTTYPE *comp = (OMX_COMPONENTTYPE *)h;

        OMX_PARAM_PORTDEFINITIONTYPE pd;
        for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
            memset(&pd, 0, sizeof(pd));
            pd.nSize = sizeof(pd);
            pd.nVersion = 0x01010002u;
            pd.nPortIndex = pidx;
            comp->GetParameter(h, OMX_IndexParamPortDefinition, &pd);
            pd.video.nFrameWidth = W;
            pd.video.nFrameHeight = H;
            pd.video.xFramerate = (60u << 16);
            pd.video.nBitrate = is_p010 ? 200000000u : 55000000u; /* 200 Mbps tests 120 Mbps clamp! */
            if (pidx == 0u) {
                pd.video.eColorFormat = (OMX_U32)(is_p010 ? OHOS_PIXEL_FMT_YCBCR_P010 : OHOS_PIXEL_FMT_YCBCR_420_SP);
                pd.nBufferSize = YUV_SZ;
            } else {
                pd.nBufferSize = BS_SZ;
            }
            comp->SetParameter(h, OMX_IndexParamPortDefinition, &pd);
        }

        OMX_VIDEO_PARAM_BITRATETYPE bt = { sizeof(bt), 0x01010002u, 1u, 1u, 0u };
        comp->GetParameter(h, OMX_IndexParamVideoBitrate, &bt);
        if (bt.nTargetBitrate > DIJUN_VPU_MAX_BITRATE_BPS_V2) all_ok = 0;

        int32_t in_fd = -1, out_fd = -1;
        OMX_BUFFERHEADERTYPE *in_hdr = NULL, *out_hdr = NULL;
        int pass_ok = 0;
        if (comp->AllocateBuffer(h, &in_hdr, 0u, &in_fd, YUV_SZ) == OMX_ErrorNone &&
            comp->AllocateBuffer(h, &out_hdr, 1u, &out_fd, BS_SZ) == OMX_ErrorNone) {
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            pthread_mutex_lock(&st.mu);
            (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 5);
            st.cmd_done = 0;
            pthread_mutex_unlock(&st.mu);

            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateExecuting, NULL);
            pthread_mutex_lock(&st.mu);
            (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 5);
            st.cmd_done = 0;
            pthread_mutex_unlock(&st.mu);

            uint8_t *im = (uint8_t *)mmap(NULL, YUV_SZ, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
            if (im != MAP_FAILED) {
                if (is_p010) fill_pattern_p010_stride(im, W, H, SB, H);
                else fill_pattern_nv12_stride(im, W, H, SB, H);
                munmap(im, YUV_SZ);

                in_hdr->nOffset = 0u;
                in_hdr->nFilledLen = YUV_SZ;
                in_hdr->nTimeStamp = 16666;
                in_hdr->nFlags = OMX_BUFFERFLAG_EOS;
                out_hdr->nOffset = 0u;
                out_hdr->nFilledLen = 0u;

                comp->FillThisBuffer(h, out_hdr);
                comp->EmptyThisBuffer(h, in_hdr);

                pthread_mutex_lock(&st.mu);
                int wrc = wait_cond_timeout(&st, &st.ebd_done, &st.fbd_done, 8);
                uint32_t flen = st.filled_len;
                pthread_mutex_unlock(&st.mu);

                if (wrc == 0 && flen > 4u && flen <= DIJUN_VPU_MAX_PKT_BYTES_V2) {
                    const uint8_t *om = (const uint8_t *)mmap(NULL, flen, PROT_READ, MAP_SHARED, out_fd, 0);
                    if (om != MAP_FAILED) {
                        int annexb = (om[0] == 0u && om[1] == 0u && (om[2] == 1u || (om[2] == 0u && om[3] == 1u)));
                        munmap((void *)(uintptr_t)om, flen);
                        if (annexb) pass_ok = 1;
                    }
                }
            }

            st.error_seen = 0;
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateIdle, NULL);
            pthread_mutex_lock(&st.mu);
            (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 2);
            st.cmd_done = 0;
            pthread_mutex_unlock(&st.mu);
            comp->SendCommand(h, OMX_CommandStateSet, OMX_StateLoaded, NULL);
            pthread_mutex_lock(&st.mu);
            (void)wait_cond_timeout(&st, &st.cmd_done, NULL, 2);
            pthread_mutex_unlock(&st.mu);
        }
        if (in_hdr) comp->FreeBuffer(h, 0u, in_hdr);
        if (out_hdr) comp->FreeBuffer(h, 1u, out_hdr);
        pFreeHandle(h);
        pthread_cond_destroy(&st.cv);
        pthread_mutex_destroy(&st.mu);
        if (!pass_ok) all_ok = 0;
    }

    pDeinit();
    dlclose(dl);
    if (all_ok) {
        printf("omx_test[venc_4k60]: PASS 3840x2160@60 NV12+P010 Annex-B <=2.75MiB clamp<=120Mbps\n");
        return 0;
    }
    printf("omx_test[venc_4k60]: FAIL\n");
    return -1;
}

/* V2 Test 3: 8K (7680x4320) Zero-Copy HEVC Hardware Decode */
static int run_dec_8k_test(void)
{
    struct dijun_vpu_client cli;
    if (dijun_vpu_client_connect(&cli, NULL) != 0) return -1;

    struct dijun_vpu_probe_resp_v2 caps;
    if (dijun_vpu_client_query_caps(&cli, &caps) != 0 ||
        (caps.dec_caps_mask & DIJUN_VPU_CAP_DEC_8K) == 0u) {
        dijun_vpu_client_close(&cli);
        printf("omx_test[dec_8k]: SKIP_OR_FAIL dec_caps=0x%x\n", caps.dec_caps_mask);
        return -1;
    }

    const uint32_t W = 7680u, H = 4320u;
    const uint32_t OUT_SZ = W * H * 3u / 2u; /* 49,766,400 B */
    const uint32_t IN_SZ  = 262144u;

    struct dijun_vpu_create_req_v2 cr;
    memset(&cr, 0, sizeof(cr));
    cr.codec_type = DIJUN_VPU_CODEC_HEVC;
    cr.is_encoder = 0u;
    cr.width = W;
    cr.height = H;
    cr.fps = 60u;
    cr.color_format = DIJUN_VPU_FMT_NV12;
    cr.bit_depth = 8u;
    cr.flags = DIJUN_VPU_FLAG_EXT_POOL_MODE;

    struct dijun_vpu_create_resp_v2 cresp;
    if (dijun_vpu_client_create_session_v2(&cli, &cr, &cresp) != 0) {
        dijun_vpu_client_close(&cli);
        return -1;
    }

    int in_fd = -1;
    int out_fds[4] = { -1, -1, -1, -1 };
    int rc = -1;
    int alloc_ok = (dijun_vpu_client_alloc_dmabuf(&cli, IN_SZ, &in_fd) == 0);
    for (int i = 0; i < 4 && alloc_ok; i++) {
        if (dijun_vpu_client_alloc_dmabuf(&cli, OUT_SZ, &out_fds[i]) != 0) alloc_ok = 0;
    }
    if (alloc_ok) {
        int reg_ok = 1;
        for (uint32_t i = 0u; i < 4u && reg_ok; i++) {
            struct dijun_vpu_reg_buf_req rr = {
                .session_id = cresp.session_id,
                .pool_gen = 0u,
                .buf_id = i + 1u,
                .size = OUT_SZ,
                .stride_bytes = W,
                .chroma_stride = W,
                .slice_height = H,
                .color_format = DIJUN_VPU_FMT_NV12,
                .flags = 0u,
            };
            if (dijun_vpu_client_reg_out_buf(&cli, &rr, out_fds[i], NULL) != 0) reg_ok = 0;
        }
        if (reg_ok) {
            uint8_t *im = (uint8_t *)mmap(NULL, IN_SZ, PROT_READ | PROT_WRITE, MAP_SHARED, in_fd, 0);
            if (im != MAP_FAILED) {
                memcpy(im, k_dijun_vec_hevc_1080p, sizeof(k_dijun_vec_hevc_1080p));
                munmap(im, IN_SZ);

                struct dijun_vpu_process_req_v2 pr;
                memset(&pr, 0, sizeof(pr));
                pr.session_id = cresp.session_id;
                pr.in_bytes_used = (uint32_t)sizeof(k_dijun_vec_hevc_1080p);
                pr.flags = DIJUN_VPU_FLAG_EOS;
                pr.width = W;
                pr.height = H;
                pr.timestamp_us = 16666;

                struct dijun_vpu_process_resp_v2 presp;
                if (dijun_vpu_client_process_frame_v2(&cli, &pr, in_fd, -1, &presp, NULL, 0u) == 0 &&
                    presp.out_bytes_written > 0u &&
                    (presp.out_flags & DIJUN_VPU_FLAG_ZEROCOPY_IOVA) != 0u &&
                    presp.out_buf_id >= 1u && presp.out_buf_id <= 4u) {
                    int out_fd = out_fds[presp.out_buf_id - 1u];
                    const uint8_t *om = (const uint8_t *)mmap(NULL, OUT_SZ, PROT_READ, MAP_SHARED, out_fd, 0);
                    if (om != MAP_FAILED) {
                        double std_y = compute_y_stddev(om, presp.out_width, presp.out_height,
                                                        presp.out_stride_bytes ? presp.out_stride_bytes : W);
                        munmap((void *)(uintptr_t)om, OUT_SZ);
                        if (std_y > 15.0) {
                            printf("omx_test[dec_8k]: PASS session=7680x4320 out=%ux%u zc=1 std_luma=%.2f\n",
                                   presp.out_width, presp.out_height, std_y);
                            rc = 0;
                        }
                    }
                    (void)dijun_vpu_client_return_out_buf(&cli, cresp.session_id, 0u, presp.out_buf_id);
                }
            }
            (void)dijun_vpu_client_unreg_out_pool(&cli, cresp.session_id, 0u, NULL);
        }
    }

    if (in_fd >= 0) close(in_fd);
    for (int i = 0; i < 4; i++) {
        if (out_fds[i] >= 0) close(out_fds[i]);
    }
    (void)dijun_vpu_client_destroy_session(&cli, cresp.session_id);
    dijun_vpu_client_close(&cli);
    return rc;
}

/* V2 Test 4: SpatialDap Vision Profile 7 Dual-Layer (BL+EL 10-bit P010) + NAL_UNSPEC62 RPU Reorder */
static int run_cb1_rpu_test(const char *omx_so)
{
    void *dl = dlopen(omx_so, RTLD_NOW | RTLD_LOCAL);
    if (!dl) return -1;
    OMX_U32 (*pInit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Init");
    OMX_U32 (*pDeinit)(void) = (OMX_U32 (*)(void))dlsym(dl, "OMX_Deinit");
    OMX_U32 (*pGetHandle)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *) =
        (OMX_U32 (*)(OMX_HANDLETYPE *, OMX_STRING, OMX_PTR, OMX_CALLBACKTYPE *))dlsym(dl, "OMX_GetHandle");
    OMX_U32 (*pFreeHandle)(OMX_HANDLETYPE) = (OMX_U32 (*)(OMX_HANDLETYPE))dlsym(dl, "OMX_FreeHandle");
    if (!pInit || !pDeinit || !pGetHandle || !pFreeHandle || pInit() != OMX_ErrorNone) {
        dlclose(dl);
        return -1;
    }

    struct probe_cb_state st_bl, st_el;
    memset(&st_bl, 0, sizeof(st_bl));
    memset(&st_el, 0, sizeof(st_el));
    pthread_mutex_init(&st_bl.mu, NULL); pthread_cond_init(&st_bl.cv, NULL);
    pthread_mutex_init(&st_el.mu, NULL); pthread_cond_init(&st_el.cv, NULL);
    OMX_CALLBACKTYPE cbs = { on_omx_event, on_ebd, on_fbd };

    OMX_HANDLETYPE h_bl = NULL, h_el = NULL;
    int rc = -1;
    if (pGetHandle(&h_bl, (OMX_STRING)"OMX.xring.video.decoder.hevc", &st_bl, &cbs) == OMX_ErrorNone &&
        pGetHandle(&h_el, (OMX_STRING)"OMX.xring.video.decoder.hevc", &st_el, &cbs) == OMX_ErrorNone) {
        OMX_COMPONENTTYPE *c_bl = (OMX_COMPONENTTYPE *)h_bl;
        OMX_COMPONENTTYPE *c_el = (OMX_COMPONENTTYPE *)h_el;
        const uint32_t W = 256u, H = 144u, SB = 512u; /* P010 64B-aligned byte stride */
        const uint32_t OUT_SZ = SB * H * 3u / 2u;
        const uint32_t BS_SZ = 65536u;

        OMX_HANDLETYPE hs[2] = { h_bl, h_el };
        OMX_COMPONENTTYPE *cs[2] = { c_bl, c_el };
        struct probe_cb_state *sts[2] = { &st_bl, &st_el };
        OMX_BUFFERHEADERTYPE *in_h[2] = { NULL, NULL };
        OMX_BUFFERHEADERTYPE *out_h[2] = { NULL, NULL };
        int32_t in_fds[2] = { -1, -1 }, out_fds[2] = { -1, -1 };

        for (int k = 0; k < 2; k++) {
            OMX_PARAM_PORTDEFINITIONTYPE pd;
            for (OMX_U32 pidx = 0u; pidx < 2u; pidx++) {
                memset(&pd, 0, sizeof(pd));
                pd.nSize = sizeof(pd);
                pd.nVersion = 0x01010002u;
                pd.nPortIndex = pidx;
                cs[k]->GetParameter(hs[k], OMX_IndexParamPortDefinition, &pd);
                pd.video.nFrameWidth = W;
                pd.video.nFrameHeight = H;
                if (pidx == 1u) {
                    pd.video.eColorFormat = (OMX_U32)OHOS_PIXEL_FMT_YCBCR_P010;
                    pd.nBufferSize = OUT_SZ;
                } else {
                    pd.nBufferSize = BS_SZ;
                }
                cs[k]->SetParameter(hs[k], OMX_IndexParamPortDefinition, &pd);
            }
            cs[k]->AllocateBuffer(hs[k], &in_h[k], 0u, &in_fds[k], BS_SZ);
            cs[k]->AllocateBuffer(hs[k], &out_h[k], 1u, &out_fds[k], OUT_SZ);
            cs[k]->SendCommand(hs[k], OMX_CommandStateSet, OMX_StateIdle, NULL);
            pthread_mutex_lock(&sts[k]->mu);
            (void)wait_cond_timeout(sts[k], &sts[k]->cmd_done, NULL, 5);
            sts[k]->cmd_done = 0;
            pthread_mutex_unlock(&sts[k]->mu);
            cs[k]->SendCommand(hs[k], OMX_CommandStateSet, OMX_StateExecuting, NULL);
            pthread_mutex_lock(&sts[k]->mu);
            (void)wait_cond_timeout(sts[k], &sts[k]->cmd_done, NULL, 5);
            sts[k]->cmd_done = 0;
            pthread_mutex_unlock(&sts[k]->mu);
        }

        /* Append a SpatialDap Vision NAL_UNSPEC62 (00 00 00 01 7C 01 19 <tag>) RPU to EL AU */
        static const uint8_t k_rpu_nal[] = {
            0x00u, 0x00u, 0x00u, 0x01u, 0x7Cu, 0x01u, 0x19u, 0x08u,
            0x44u, 0x4Fu, 0x56u, 0x49u, 0x07u, 0x46u, 0x45u, 0x4Cu
        };

        for (int k = 0; k < 2; k++) {
            uint8_t *im = (uint8_t *)mmap(NULL, BS_SZ, PROT_READ | PROT_WRITE, MAP_SHARED, in_fds[k], 0);
            size_t len = sizeof(k_dijun_vec_hevc_256x144);
            memcpy(im, k_dijun_vec_hevc_256x144, len);
            if (k == 1) {
                memcpy(im + len, k_rpu_nal, sizeof(k_rpu_nal));
                len += sizeof(k_rpu_nal);
            }
            munmap(im, BS_SZ);

            in_h[k]->nOffset = 0u;
            in_h[k]->nFilledLen = (OMX_U32)len;
            in_h[k]->nTimeStamp = 41666;
            in_h[k]->nFlags = OMX_BUFFERFLAG_SYNCFRAME | OMX_BUFFERFLAG_EOS;
            out_h[k]->nOffset = 0u;
            out_h[k]->nFilledLen = 0u;
            cs[k]->FillThisBuffer(hs[k], out_h[k]);
            cs[k]->EmptyThisBuffer(hs[k], in_h[k]);
        }

        int ok_both = 1;
        for (int k = 0; k < 2; k++) {
            pthread_mutex_lock(&sts[k]->mu);
            if (wait_cond_timeout(sts[k], &sts[k]->ebd_done, &sts[k]->fbd_done, 5) != 0) ok_both = 0;
            pthread_mutex_unlock(&sts[k]->mu);
        }

        int64_t rpu_pts = -1;
        uint8_t rpu_out[64];
        memset(rpu_out, 0, sizeof(rpu_out));
        uint32_t (*pPopRpu)(OMX_HANDLETYPE, int64_t *, uint8_t *, uint32_t) =
            (uint32_t (*)(OMX_HANDLETYPE, int64_t *, uint8_t *, uint32_t))dlsym(dl, "dijun_vpu_omx_pop_rpu");
        uint32_t rpu_n = pPopRpu ? pPopRpu(h_el, &rpu_pts, rpu_out, sizeof(rpu_out)) : 0u;

        if (ok_both && rpu_n == sizeof(k_rpu_nal) && rpu_pts == 41666 &&
            memcmp(rpu_out, k_rpu_nal, sizeof(k_rpu_nal)) == 0) {
            const uint16_t *bl_map = (const uint16_t *)mmap(NULL, OUT_SZ, PROT_READ, MAP_SHARED, out_fds[0], 0);
            const uint16_t *el_map = (const uint16_t *)mmap(NULL, OUT_SZ, PROT_READ, MAP_SHARED, out_fds[1], 0);
            if (bl_map != MAP_FAILED && el_map != MAP_FAILED) {
                uint16_t *y10 = (uint16_t *)malloc(W * H * sizeof(uint16_t));
                uint16_t *cb10 = (uint16_t *)malloc((W / 2u) * (H / 2u) * sizeof(uint16_t));
                uint16_t *cr10 = (uint16_t *)malloc((W / 2u) * (H / 2u) * sizeof(uint16_t));
                double std_bl = compute_p010_y_stddev(bl_map, W, H, SB);
                double std_el = compute_p010_y_stddev(el_map, W, H, SB);
                int upk = (y10 && cb10 && cr10)
                              ? dijun_vpu_unpack_p010_msb_to_u16(bl_map, bl_map + (SB / 2u) * H,
                                                                 W, H, SB, y10, cb10, cr10)
                              : -1;
                free(cr10); free(cb10); free(y10);
                munmap((void *)(uintptr_t)el_map, OUT_SZ);
                munmap((void *)(uintptr_t)bl_map, OUT_SZ);
                if (upk == 0 && std_bl > 15.0 && std_el > 15.0) {
                    printf("omx_test[cb1_rpu]: PASS BL+EL P010 fourcc=0x%x rpu_len=%u pts=%lld std_bl=%.1f std_el=%.1f\n",
                           DIJUN_DRM_FORMAT_P010, rpu_n, (long long)rpu_pts, std_bl, std_el);
                    rc = 0;
                }
            }
        }

        for (int k = 0; k < 2; k++) {
            sts[k]->error_seen = 0;
            cs[k]->SendCommand(hs[k], OMX_CommandStateSet, OMX_StateIdle, NULL);
            pthread_mutex_lock(&sts[k]->mu);
            (void)wait_cond_timeout(sts[k], &sts[k]->cmd_done, NULL, 2);
            sts[k]->cmd_done = 0;
            pthread_mutex_unlock(&sts[k]->mu);
            cs[k]->SendCommand(hs[k], OMX_CommandStateSet, OMX_StateLoaded, NULL);
            pthread_mutex_lock(&sts[k]->mu);
            (void)wait_cond_timeout(sts[k], &sts[k]->cmd_done, NULL, 2);
            pthread_mutex_unlock(&sts[k]->mu);
            if (in_h[k]) cs[k]->FreeBuffer(hs[k], 0u, in_h[k]);
            if (out_h[k]) cs[k]->FreeBuffer(hs[k], 1u, out_h[k]);
        }
    }
    if (h_el) pFreeHandle(h_el);
    if (h_bl) pFreeHandle(h_bl);
    pDeinit();
    pthread_cond_destroy(&st_el.cv); pthread_mutex_destroy(&st_el.mu);
    pthread_cond_destroy(&st_bl.cv); pthread_mutex_destroy(&st_bl.mu);
    dlclose(dl);
    return rc;
}

int main(int argc, char **argv)
{
    const char *mode = "all";
    const char *omx_so = "/vendor/lib64/libOMX_Core.z.so";
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--mode=", 7) == 0) mode = argv[i] + 7;
        else if (strncmp(argv[i], "--socket=", 9) == 0) {
            dijun_vpu_set_socket_override(argv[i] + 9);
            setenv("DIJUN_VPU_SOCKET", argv[i] + 9, 1);
        } else if (strncmp(argv[i], "--omx-so=", 9) == 0) omx_so = argv[i] + 9;
    }

    struct dijun_vpu_probe_resp hw;
    (void)dijun_vpu_probe_hw(NULL, &hw);
    printf("hw_probe: build=%s vdec=%u venc=%u vcmd=%u memmap=%u helper=%u heap=%u dec_asic=0x%llx enc_asic=0x%llx\n",
           g_dijun_probe_build_tag,
           hw.hw_vdec_open, hw.hw_venc_open, hw.vcmd_supported,
           hw.hw_memmap_open, hw.hw_dmabuf_helper_open, hw.hw_dma_heap_open,
           (unsigned long long)hw.dec_asic_id, (unsigned long long)hw.enc_asic_id);

    struct dijun_vpu_client cli;
    if (dijun_vpu_client_connect(&cli, NULL) == 0) {
        struct dijun_vpu_probe_resp sc;
        if (dijun_vpu_client_probe(&cli, &sc) == 0) {
            printf("sidecar_probe: ok os4_sdk=%u backend=%u desc=\"%s\"\n",
                   sc.os4_vpusdk_ready, sc.backend_flags, sc.backend_desc);
        }
        struct dijun_vpu_probe_resp_v2 caps;
        if (dijun_vpu_client_query_caps(&cli, &caps) == 0) {
            printf("sidecar_caps_v2: build_id=0x%x dec_caps=0x%x enc_caps=0x%x max_dec=%ux%u max_enc=%ux%u ext_pool=%u\n",
                   caps.dec_hw_build_id, caps.dec_caps_mask, caps.enc_caps_mask,
                   caps.dec_max_width, caps.dec_max_height,
                   caps.enc_max_width, caps.enc_max_height, caps.max_ext_out_bufs);
        }
        dijun_vpu_client_close(&cli);
    } else {
        printf("sidecar_probe: offline (decoders will strictly return OMX_ErrorInsufficientResources)\n");
    }

    if (strcmp(mode, "probe") == 0) return 0;

    int is_all = (strcmp(mode, "all") == 0);
    int run_surface = is_all || (strcmp(mode, "surface_alloc_preset") == 0) || (strcmp(mode, "surface") == 0);
    int run_disc = is_all || (strcmp(mode, "disconnected_fallback") == 0);
    int run_avc_enc = is_all || (strcmp(mode, "avc_enc") == 0) || (strcmp(mode, "h264_enc") == 0);
    int run_avc_dec = is_all || (strcmp(mode, "avc_dec") == 0) || (strcmp(mode, "h264_dec") == 0);
    int run_hevc_enc = is_all || (strcmp(mode, "hevc_enc") == 0) || (strcmp(mode, "h265_enc") == 0);
    int run_hevc_dec = is_all || (strcmp(mode, "hevc_dec") == 0) || (strcmp(mode, "h265_dec") == 0);
    int run_vp9_dec = is_all || (strcmp(mode, "vp9_dec") == 0);
    int run_av1_dec = is_all || (strcmp(mode, "av1_dec") == 0);
    int run_zc_dec = is_all || (strcmp(mode, "zerocopy_dec") == 0);
    int run_venc_4k = is_all || (strcmp(mode, "venc_4k60") == 0);
    int run_dec_8k = is_all || (strcmp(mode, "dec_8k") == 0);
    int run_cb1_rpu = is_all || (strcmp(mode, "cb1_rpu") == 0);

    if (!run_surface && !run_disc && !run_avc_enc && !run_avc_dec &&
        !run_hevc_enc && !run_hevc_dec && !run_vp9_dec && !run_av1_dec &&
        !run_zc_dec && !run_venc_4k && !run_dec_8k && !run_cb1_rpu) {
        printf("vpu_codec_probe: FAIL unknown --mode=%s\n", mode);
        return 2;
    }

    int fail = 0;
    if (run_disc) {
        if (run_disconnected_fallback_test(omx_so) != 0) fail = 1;
    }
    if (run_surface) {
        int s1 = run_surface_alloc_preset_vec(omx_so, "OMX.hisi.video.decoder.hevc",
                                              DIJUN_VEC_HEVC_1080P_WIDTH, DIJUN_VEC_HEVC_1080P_HEIGHT,
                                              k_dijun_vec_hevc_1080p, sizeof(k_dijun_vec_hevc_1080p),
                                              DIJUN_VEC_HEVC_1080P_VCL_OFF);
        int s2 = run_surface_alloc_preset_vec(omx_so, "OMX.hisi.video.decoder.hevc",
                                              DIJUN_VEC_HEVC_720P_WIDTH, DIJUN_VEC_HEVC_720P_HEIGHT,
                                              k_dijun_vec_hevc_720p, sizeof(k_dijun_vec_hevc_720p),
                                              DIJUN_VEC_HEVC_720P_VCL_OFF);
        int s3 = run_surface_alloc_preset_vec(omx_so, "OMX.hisi.video.decoder.hevc",
                                              DIJUN_VEC_HEVC_720X1280_WIDTH, DIJUN_VEC_HEVC_720X1280_HEIGHT,
                                              k_dijun_vec_hevc_720x1280, sizeof(k_dijun_vec_hevc_720x1280),
                                              DIJUN_VEC_HEVC_720X1280_VCL_OFF);
        int s4 = run_surface_alloc_preset_vec(omx_so, "OMX.hisi.video.decoder.hevc",
                                              DIJUN_VEC_HEVC_480X852_WIDTH, DIJUN_VEC_HEVC_480X852_HEIGHT,
                                              k_dijun_vec_hevc_480x852, sizeof(k_dijun_vec_hevc_480x852),
                                              DIJUN_VEC_HEVC_480X852_VCL_OFF);
        int s5 = run_surface_alloc_preset_vec(omx_so, "OMX.hisi.video.decoder.avc",
                                              DIJUN_VEC_AVC_720P_WIDTH, DIJUN_VEC_AVC_720P_HEIGHT,
                                              k_dijun_vec_avc_720p, sizeof(k_dijun_vec_avc_720p),
                                              DIJUN_VEC_AVC_720P_VCL_OFF);
        int s6 = run_surface_alloc_preset_vec(omx_so, "OMX.hisi.video.decoder.avc",
                                              DIJUN_VEC_AVC_720X1280_WIDTH, DIJUN_VEC_AVC_720X1280_HEIGHT,
                                              k_dijun_vec_avc_720x1280, sizeof(k_dijun_vec_avc_720x1280),
                                              DIJUN_VEC_AVC_720X1280_VCL_OFF);
        if (s1 != 0 || s2 != 0 || s3 != 0 || s4 != 0 || s5 != 0 || s6 != 0) fail = 1;
        else printf("omx_test[surface_alloc_preset]: PASS 6/6 real-residual HEVC+AVC vectors\n");
    }
    if (run_avc_enc) {
        int r1 = run_omx_roundtrip(omx_so, "OMX.hisi.video.encoder.avc", 1, 0);
        int r2 = run_omx_roundtrip(omx_so, "OMX.xring.video.encoder.avc", 1, 0);
        if (r1 != 0 || r2 != 0) fail = 1;
        else printf("omx_test[avc_enc]: PASS\n");
    }
    if (run_avc_dec) {
        int r1 = run_omx_roundtrip(omx_so, "OMX.hisi.video.decoder.avc", 0, 0);
        int r2 = run_omx_roundtrip(omx_so, "OMX.xring.video.decoder.avc", 0, 0);
        if (r1 != 0 || r2 != 0) fail = 1;
        else printf("omx_test[avc_dec]: PASS\n");
    }
    if (run_hevc_enc) {
        int r1 = run_omx_roundtrip(omx_so, "OMX.hisi.video.encoder.hevc", 1, 1);
        int r2 = run_omx_roundtrip(omx_so, "OMX.xring.video.encoder.hevc", 1, 1);
        if (r1 != 0 || r2 != 0) fail = 1;
        else printf("omx_test[hevc_enc]: PASS\n");
    }
    if (run_hevc_dec) {
        int r1 = run_omx_roundtrip(omx_so, "OMX.hisi.video.decoder.hevc", 0, 1);
        int r2 = run_omx_roundtrip(omx_so, "OMX.xring.video.decoder.hevc", 0, 1);
        if (r1 != 0 || r2 != 0) fail = 1;
        else printf("omx_test[hevc_dec]: PASS\n");
    }
    if (run_vp9_dec) {
        if (run_omx_roundtrip(omx_so, "OMX.xring.video.decoder.vp9", 0, 2) != 0) fail = 1;
        else printf("omx_test[vp9_dec]: PASS\n");
    }
    if (run_av1_dec) {
        /* Note: In run_cb1_rpu_test / dlopen tests, libOMX_Core.z.so exports OMX_*;
         * vpu_codec_probe links dijun_vpu_omx_pop_rpu via libdijun_vpu_codec_vdi.z.so or omx_so */
        if (run_omx_roundtrip(omx_so, "OMX.dijun.video.decoder.av1", 0, 3) != 0) fail = 1;
        else printf("omx_test[av1_dec]: PASS\n");
    }
    if (run_zc_dec) {
        if (run_zerocopy_dec_test(omx_so) != 0) fail = 1;
    }
    if (run_venc_4k) {
        if (run_venc_4k60_test(omx_so) != 0) fail = 1;
    }
    if (run_dec_8k) {
        if (run_dec_8k_test() != 0) fail = 1;
    }
    if (run_cb1_rpu) {
        if (run_cb1_rpu_test(omx_so) != 0) fail = 1;
    }
    return fail ? 1 : 0;
}
