/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_realplayer_seek.c - Real-Player VPU Acceptance Cases rp6 & rp7
 * (--real-player, MOD03-R3P6-REALPLAYER-SEEK-BENCH-BUILD)
 *
 * Implements high-fidelity held-frame + pinned-Surface multi-Seek/Flush
 * on-device silicon acceptance cases replicating ImgoPlayer & AlixPlayer
 * real-world Seek/Flush deadlocks:
 *   - rp6_seek_flush_h264_annexb_held_surf:
 *       1280x720 H.264 Annex-B B-frame (rp1 stream, IDR @ AU 0/50/100),
 *       12 held output FIFO frames + 1 pinned ConsumerSurface frame,
 *       3x OH_VideoDecoder_Flush() + Start() Seeks (AU 50 SPS+IDR,
 *       AU 100 stripped bare IDR, AU 0 -> EOS), PSNR >= 99.0 dB,
 *       bottom15 == 0.000%, first frame < 500ms, zero diag fatal errors.
 *   - rp7_seek_flush_hevc_10bit_hvcc_and_8bit_536:
 *       Subcase 7a (rp7a_10bit_hvcc_seek):
 *         1920x804 10-bit HEVC hvcC (rp3 .hvcc, 8-bit init -> CODEC_DATA
 *         P010 upgrade -> 10 held FIFO + 1 pinned Surface -> Flush+Start
 *         WITHOUT resending hvcC -> 4B length-prefixed CRA/IDR Seek w/
 *         +867,542,000 us Youku resume PTS jump & seek-back to AU 0 -> EOS).
 *       Subcase 7b (rp7b_536_widescreen_multi_seek):
 *         1280x536 (536%16==8) H.264 Annex-B (rp2 stream, IDR @ AU 0/30),
 *         10 held FIFO + 1 pinned Surface -> 3x Flush+Start Seeks (AU 30
 *         SPS+IDR, AU 30 bare IDR, AU 0 -> EOS), crop 1280x536, PSNR>=99dB.
 *
 * Strict C11, zero abort()/assert(), zero fchmod/chmod, DT_NEEDED = libc.so only.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_realplayer_internal.h"

#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* ---- Local Async Context & Timing Helpers ---- */

struct rp_seek_buf_slot {
    uint32_t     index;
    OH_AVBuffer *buffer;
    int64_t      pts_us;
    int32_t      size;
    uint32_t     flags;
    uint64_t     cb_ns;
};

struct rp_seek_async_ctx {
    const struct dijun_ohos_media_api *oh;
    pthread_mutex_t mu;
    pthread_cond_t  cv;

    struct rp_seek_buf_slot in_q[DIJUN_RP_ASYNC_QCAP];
    uint32_t in_head, in_tail, in_cnt;

    struct rp_seek_buf_slot out_q[DIJUN_RP_ASYNC_QCAP];
    uint32_t out_head, out_tail, out_cnt;
    uint32_t out_max_depth;
    uint64_t last_out_cb_ns;
    int      out_eos_enqueued;

    uint32_t surf_frames_avail;

    uint32_t err_count;
    int32_t  last_err;
    int      has_err;

    uint32_t reconfig_cnt;
    int32_t  stride;
    int32_t  slice_height;
    int32_t  pic_width;
    int32_t  pic_height;
    int32_t  nb_format;
};

static void rp_seek_make_rt_deadline(struct timespec *ts, uint32_t add_ms)
{
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_sec += (time_t)(add_ms / 1000u);
    ts->tv_nsec += (long)((add_ms % 1000u) * 1000000u);
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

static void rp_seek_async_init(struct rp_seek_async_ctx *c,
                               const struct dijun_ohos_media_api *oh)
{
    memset(c, 0, sizeof(*c));
    c->oh = oh;
    pthread_mutex_init(&c->mu, NULL);
    pthread_cond_init(&c->cv, NULL);
}

static void rp_seek_async_destroy(struct rp_seek_async_ctx *c)
{
    pthread_cond_destroy(&c->cv);
    pthread_mutex_destroy(&c->mu);
}

static void rp_seek_async_clear_queues(struct rp_seek_async_ctx *c)
{
    pthread_mutex_lock(&c->mu);
    c->in_head = c->in_tail = c->in_cnt = 0u;
    c->out_head = c->out_tail = c->out_cnt = 0u;
    c->out_eos_enqueued = 0;
    c->surf_frames_avail = 0u;
    c->last_out_cb_ns = 0ULL;
    pthread_mutex_unlock(&c->mu);
}

static void rp_seek_cb_on_error(OH_AVCodec *codec, int32_t errorCode, void *ud)
{
    (void)codec;
    struct rp_seek_async_ctx *c = (struct rp_seek_async_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->has_err = 1;
    c->last_err = errorCode;
    c->err_count++;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rp_seek_cb_on_stream_changed(OH_AVCodec *codec, OH_AVFormat *fmt, void *ud)
{
    (void)codec;
    struct rp_seek_async_ctx *c = (struct rp_seek_async_ctx *)ud;
    if (!c || !fmt || !c->oh || !c->oh->format_get_int) return;
    int32_t v = 0;
    pthread_mutex_lock(&c->mu);
    c->reconfig_cnt++;
    if (c->oh->format_get_int(fmt, c->oh->key_video_stride, &v) && v > 0) c->stride = v;
    if (c->oh->format_get_int(fmt, c->oh->key_video_slice_height, &v) && v > 0) c->slice_height = v;
    if (c->oh->format_get_int(fmt, c->oh->key_video_pic_width, &v) && v > 0) c->pic_width = v;
    if (c->oh->format_get_int(fmt, c->oh->key_video_pic_height, &v) && v > 0) c->pic_height = v;
    if (c->oh->format_get_int(fmt, c->oh->key_native_buf_format, &v) && v > 0) c->nb_format = v;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rp_seek_cb_on_need_input(OH_AVCodec *codec, uint32_t index, OH_AVBuffer *buf, void *ud)
{
    (void)codec;
    struct rp_seek_async_ctx *c = (struct rp_seek_async_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    if (c->in_cnt < DIJUN_RP_ASYNC_QCAP) {
        c->in_q[c->in_tail].index = index;
        c->in_q[c->in_tail].buffer = buf;
        c->in_q[c->in_tail].cb_ns = dijun_bench_now_ns();
        c->in_tail = (c->in_tail + 1u) % DIJUN_RP_ASYNC_QCAP;
        c->in_cnt++;
    }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rp_seek_cb_on_new_output(OH_AVCodec *codec, uint32_t index, OH_AVBuffer *buf, void *ud)
{
    (void)codec;
    struct rp_seek_async_ctx *c = (struct rp_seek_async_ctx *)ud;
    if (!c) return;
    OH_AVCodecBufferAttr a = { 0, 0, 0, 0u };
    if (buf && c->oh && c->oh->buf_get_attr) {
        (void)c->oh->buf_get_attr(buf, &a);
    }
    uint64_t now_ns = dijun_bench_now_ns();
    pthread_mutex_lock(&c->mu);
    if (c->out_cnt < DIJUN_RP_ASYNC_QCAP) {
        c->out_q[c->out_tail].index = index;
        c->out_q[c->out_tail].buffer = buf;
        c->out_q[c->out_tail].pts_us = a.pts;
        c->out_q[c->out_tail].size = a.size;
        c->out_q[c->out_tail].flags = a.flags;
        c->out_q[c->out_tail].cb_ns = now_ns;
        c->out_tail = (c->out_tail + 1u) % DIJUN_RP_ASYNC_QCAP;
        c->out_cnt++;
        c->last_out_cb_ns = now_ns;
        if (c->out_cnt > c->out_max_depth) c->out_max_depth = c->out_cnt;
        if (a.flags & OH_AVCODEC_BUFFER_FLAGS_EOS) c->out_eos_enqueued = 1;
    }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rp_seek_cb_on_surf_avail(void *ud)
{
    struct rp_seek_async_ctx *c = (struct rp_seek_async_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->surf_frames_avail++;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rp_seek_drain_consumer_bufs(const struct dijun_ohos_media_api *oh,
                                        OH_NativeImage *consumer)
{
    if (!oh || !consumer || !oh->ni_acquire_buf || !oh->ni_release_buf) return;
    for (uint32_t i = 0u; i < 64u; i++) {
        OHNativeWindowBuffer *nwb = NULL;
        int ffd = -1;
        if (oh->ni_acquire_buf(consumer, &nwb, &ffd) != 0 || !nwb) {
            if (ffd >= 0) {
                if (oh->nf_close) oh->nf_close(ffd);
                else close(ffd);
            }
            break;
        }
        if (ffd >= 0) {
            if (oh->nf_close) oh->nf_close(ffd);
            else close(ffd);
        }
        (void)oh->ni_release_buf(consumer, nwb, -1);
    }
}

static int rp_seek_acquire_surface_nwb(const struct dijun_ohos_media_api *oh,
                                       OH_NativeImage *consumer,
                                       struct rp_seek_async_ctx *async,
                                       int surf_listener_ok,
                                       uint32_t timeout_ms,
                                       OHNativeWindowBuffer **out_nwb)
{
    if (!oh || !consumer || !out_nwb) return -EINVAL;
    *out_nwb = NULL;
    OHNativeWindowBuffer *nwb = NULL;
    int ffd = -1;
    uint64_t adl = dijun_bench_now_ns() + (uint64_t)timeout_ms * 1000000ULL;

    while (dijun_bench_now_ns() < adl) {
        if (oh->ni_acquire_buf(consumer, &nwb, &ffd) == 0 && nwb) {
            break;
        }
        if (ffd >= 0) {
            if (oh->nf_close) oh->nf_close(ffd);
            else close(ffd);
            ffd = -1;
        }
        if (surf_listener_ok && async) {
            pthread_mutex_lock(&async->mu);
            if (async->surf_frames_avail > 0u) {
                async->surf_frames_avail--;
            } else {
                struct timespec ts;
                rp_seek_make_rt_deadline(&ts, 10u);
                (void)pthread_cond_timedwait(&async->cv, &async->mu, &ts);
            }
            pthread_mutex_unlock(&async->mu);
        } else {
            struct timespec sl = { 0, 2000000L };
            (void)nanosleep(&sl, NULL);
        }
    }

    if (!nwb) {
        if (ffd >= 0) {
            if (oh->nf_close) oh->nf_close(ffd);
            else close(ffd);
        }
        return -ETIMEDOUT;
    }

    if (ffd >= 0) {
        if (oh->nf_wait) (void)oh->nf_wait(ffd, 1000u);
        if (oh->nf_close) oh->nf_close(ffd);
        else close(ffd);
    }
    *out_nwb = nwb;
    return 0;
}

static void rp_seek_query_out_desc(const struct dijun_ohos_media_api *oh,
                                   OH_AVCodec *dec,
                                   struct rp_seek_async_ctx *ctx,
                                   struct rp_case_result *r)
{
    if (!oh || !dec || !r) return;
    if (oh->vdec_get_out_desc && oh->format_get_int) {
        OH_AVFormat *d = oh->vdec_get_out_desc(dec);
        if (d) {
            int32_t v = 0;
            if (oh->format_get_int(d, oh->key_video_pic_width, &v) && v > 0) r->desc_pic_width = v;
            if (oh->format_get_int(d, oh->key_video_pic_height, &v) && v > 0) r->desc_pic_height = v;
            if (oh->format_get_int(d, oh->key_video_stride, &v) && v > 0) r->desc_stride = v;
            if (oh->format_get_int(d, oh->key_video_slice_height, &v) && v > 0) r->desc_slice_height = v;
            if (oh->format_get_int(d, oh->key_native_buf_format, &v) && v > 0) r->desc_nb_format = v;
            oh->format_destroy(d);
        }
    }
    if (ctx) {
        pthread_mutex_lock(&ctx->mu);
        if (r->desc_pic_width <= 0 && ctx->pic_width > 0) r->desc_pic_width = ctx->pic_width;
        if (r->desc_pic_height <= 0 && ctx->pic_height > 0) r->desc_pic_height = ctx->pic_height;
        if (r->desc_stride <= 0 && ctx->stride > 0) r->desc_stride = ctx->stride;
        if (r->desc_slice_height <= 0 && ctx->slice_height > 0) r->desc_slice_height = ctx->slice_height;
        if (r->desc_nb_format <= 0 && ctx->nb_format > 0) r->desc_nb_format = ctx->nb_format;
        pthread_mutex_unlock(&ctx->mu);
    }
}

/* Map ConsumerSurface buffer safely (with DMA_BUF_SYNC), run quality + bottom15 +
 * optional PSNR check, and update both per-round and case-level accumulators. */
static int rp_seek_inspect_nwb(const struct dijun_ohos_media_api *oh,
                               OHNativeWindowBuffer *nwb,
                               uint32_t expected_w, uint32_t expected_h,
                               enum dijun_bench_pixfmt expected_fmt,
                               int32_t desc_slice_h,
                               const struct dijun_ref_baseline *ref,
                               int32_t psnr_frame_idx,
                               struct rp_case_result *r,
                               struct dijun_rp_seek_round_metrics *rm,
                               double *case_psnr_sum_io,
                               int32_t *out_actual_bh_fmt)
{
    if (!oh || !nwb || !r) return -EINVAL;
    const OH_BufferHandle *bh = NULL;
    if (oh->nw_get_buf_handle) bh = oh->nw_get_buf_handle(nwb);

    OH_NativeBuffer *nb = NULL;
    if (oh->nb_from_nw_buf && oh->nb_from_nw_buf(nwb, &nb) == 0 && nb) {
        if (!bh && oh->nb_get_buf_handle) bh = oh->nb_get_buf_handle(nb);
    }
    if (bh) {
        rp_capture_bh_fields(bh, r);
        if (out_actual_bh_fmt) *out_actual_bh_fmt = bh->format;
    }

    int is_p010 = (expected_fmt == DIJUN_BENCH_FMT_P010) ? 1 : 0;
    if (bh && (bh->format == OH_NB_FMT_YCBCR_P010 || bh->format == OH_NB_FMT_YCRCB_P010)) {
        is_p010 = 1;
    } else if (bh && (bh->format == OH_NB_FMT_YCBCR_420_SP || bh->format == OH_NB_FMT_YCRCB_420_SP)) {
        is_p010 = 0;
    }

    if (!nb || !oh->nb_map) return -EIO;
    OH_NativeBuffer_Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    if (oh->nb_get_config) oh->nb_get_config(nb, &cfg);

    enum dijun_bench_pixfmt actual_fmt = is_p010 ? DIJUN_BENCH_FMT_P010 : DIJUN_BENCH_FMT_NV12;
    uint32_t bpp = is_p010 ? 2u : 1u;
    uint32_t stride = (cfg.stride > 0) ? (uint32_t)cfg.stride
                      : ((bh && bh->stride > 0) ? (uint32_t)bh->stride : expected_w * bpp);
    uint32_t slice_h = (cfg.height > 0) ? (uint32_t)cfg.height
                       : ((bh && bh->height > 0) ? (uint32_t)bh->height : expected_h);
    size_t map_len = (bh && bh->size > 0) ? (size_t)bh->size
                     : ((size_t)stride * (size_t)slice_h * 3u / 2u);
    if (desc_slice_h > (int32_t)slice_h &&
        (size_t)stride * (size_t)desc_slice_h * 3u / 2u <= map_len) {
        if (slice_h < expected_h) slice_h = (uint32_t)desc_slice_h;
    }

    int sync_fd = rp_extract_nwb_dmabuf_fd(oh, nwb, nb);
    void *va = NULL;
    if (oh->nb_map(nb, &va) != 0 || !va) {
        return -EIO;
    }

    struct dijun_bench_lb_read_sync_guard rsg;
    dijun_bench_lb_read_sync_begin_fd(&rsg, NULL, sync_fd);

    struct dijun_frame_quality fq;
    if (dijun_bench_check_frame_quality((const uint8_t *)va, map_len,
                                        expected_w, expected_h, stride, slice_h,
                                        actual_fmt, &fq) == 0) {
        if (r->min_std_y <= 0.0 || fq.std_y < r->min_std_y) {
            r->min_std_y = fq.std_y;
        }
    }

    struct dijun_rp_bottom15_scan b15;
    if (dijun_rp_scan_yuv_bottom15((const uint8_t *)va, map_len,
                                   expected_w, expected_h, stride, slice_h,
                                   actual_fmt, &b15) == 0 && b15.valid) {
        r->bottom15_frames_checked++;
        if (b15.zero_pct > r->max_bottom15_zero_pct) {
            r->max_bottom15_zero_pct = b15.zero_pct;
        }
        if (b15.zero_pixels > r->bottom15_zero_pixels_max) {
            r->bottom15_zero_pixels_max = b15.zero_pixels;
        }
        if (rm) {
            rm->bottom15_frames_checked++;
            if (b15.zero_pct > rm->max_bottom15_zero_pct) {
                rm->max_bottom15_zero_pct = b15.zero_pct;
            }
            if (b15.zero_pixels > rm->bottom15_zero_pixels_max) {
                rm->bottom15_zero_pixels_max = b15.zero_pixels;
            }
        }
    }

    if (ref && psnr_frame_idx >= 0) {
        struct dijun_psnr_result pr;
        if (dijun_bench_compute_psnr_vs_ref((const uint8_t *)va, map_len,
                                            stride, slice_h, actual_fmt,
                                            ref, (uint32_t)psnr_frame_idx, &pr) == 0 &&
            pr.compared) {
            if (r->psnr_samples == 0u || pr.psnr_yuv_db < r->min_psnr_clean) {
                r->min_psnr_clean = pr.psnr_yuv_db;
            }
            if (case_psnr_sum_io) *case_psnr_sum_io += pr.psnr_yuv_db;
            r->psnr_samples++;

            if (rm) {
                if (rm->psnr_samples == 0u || pr.psnr_yuv_db < rm->min_psnr_db) {
                    rm->min_psnr_db = pr.psnr_yuv_db;
                }
                rm->psnr_samples++;
            }
        }
    }

    dijun_bench_lb_read_sync_end(&rsg);
    if (oh->nb_unmap) (void)oh->nb_unmap(nb);
    /* Borrowed OH_NativeBuffer from OH_NativeBuffer_FromNativeWindowBuffer: NEVER call nb_unref */
    return 0;
}

/* ---- Unified Held-Frame + Pinned-Surface Multi-Seek/Flush Pipeline ---- */

struct rp_seek_round_plan {
    const char *round_id;
    uint32_t    start_au;
    uint32_t    end_au;             /* exclusive */
    int64_t     pts_offset_us;
    int         strip_param_sets;   /* 1: strip SPS/PPS from first AU (bare IDR) */
    int         skip_hevc_rasl;     /* 1: skip HEVC RASL_N/R leading frames after CRA */
    uint32_t    render_check_frames;/* frames to render/verify before re-entering hold */
    uint32_t    post_hold_target;   /* held FIFO count to build for NEXT seek (0 on final) */
    uint32_t    min_held_before;    /* hard gate floor for held_fifo_before THIS seek */
    uint32_t    min_rendered;       /* hard gate floor for rendered frames in THIS round */
    uint32_t    min_psnr_samples;   /* hard gate floor for ref PSNR samples in THIS round */
    uint32_t    scan_stride;        /* 1 = scan every frame; 2 = every 2nd + all ref frames */
    int         send_eos;           /* 1 on final round */
};

struct rp_seek_stream_plan {
    const char *case_id;
    const char *codec_label;
    const char *stream_file;
    const char *pts_file;
    const char *ref_file;
    int         is_hevc;
    int         is_hvcc;
    uint32_t    width;
    uint32_t    height;
    uint32_t    fps;
    uint32_t    bit_depth;
    uint32_t    pre_end_au;         /* exclusive AU index for pre-seek hold warmup */
    uint32_t    pre_hold_target;    /* 12 for rp6, 10 for rp7a/rp7b */
    int         require_p010_35;    /* 1 for rp7a (must upgrade to bh_fmt=35) */
    int         require_crop_exact; /* 1 for rp7b (desc_pic_w==1280 && desc_pic_h==536) */
    uint32_t    round_count;
    struct rp_seek_round_plan rounds[DIJUN_RP_MAX_SEEK_ROUNDS];
};

static int rp_seek_push_au(const struct dijun_ohos_media_api *oh,
                           OH_AVCodec *dec,
                           const struct rp_seek_buf_slot *slot,
                           int is_hevc,
                           int is_hvcc,
                           const uint8_t *raw_bs,
                           const struct dijun_bitstream_au_list *aus,
                           const struct dijun_rp_pts_list *pts_list,
                           const struct dijun_rp_hvcc_pack *hvcc_pack,
                           uint32_t au_idx,
                           int64_t pts_offset_us,
                           int strip_param_sets,
                           char *err_buf,
                           size_t err_cap)
{
    uint8_t *dst = oh->buf_get_addr(slot->buffer);
    int32_t cap_b = oh->buf_get_capacity ? oh->buf_get_capacity(slot->buffer) : 0;

    const uint8_t *payload = NULL;
    size_t plen = 0u;
    uint8_t *stripped = NULL;
    int64_t orig_pts = 0;
    int is_key = 0;

    if (is_hvcc) {
        const struct dijun_rp_hvcc_sample *sp = &hvcc_pack->samples[au_idx];
        payload = hvcc_pack->raw_file + sp->offset;
        plen = sp->length;
        orig_pts = sp->pts_us;
        is_key = (sp->flags & 1u) ? 1 : 0;
    } else {
        const struct dijun_au_slice *au = &aus->items[au_idx];
        orig_pts = (au_idx < pts_list->count) ? pts_list->items[au_idx].pts_us : au->pts_us;
        is_key = (au_idx < pts_list->count) ? pts_list->items[au_idx].is_keyframe : au->is_keyframe;
        if (strip_param_sets) {
            if (dijun_rp_strip_annexb_param_sets(raw_bs + au->offset, au->length, is_hevc,
                                                 &stripped, &plen) != 0 ||
                !stripped || plen == 0u ||
                dijun_rp_annexb_au_has_param_sets(stripped, plen, is_hevc) != 0) {
                free(stripped);
                rp_append_reason(err_buf, err_cap, "strip_param_sets_failed");
                return -EINVAL;
            }
            payload = stripped;
        } else {
            payload = raw_bs + au->offset;
            plen = au->length;
        }
    }

    if (!dst || cap_b < (int32_t)plen) {
        free(stripped);
        rp_append_reason(err_buf, err_cap, "input_avbuf_too_small");
        return -ENOSPC;
    }

    memcpy(dst, payload, plen);
    free(stripped);

    OH_AVCodecBufferAttr a = {
        orig_pts + pts_offset_us,
        (int32_t)plen,
        0,
        is_key ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : 0u
    };
    (void)oh->buf_set_attr(slot->buffer, &a);
    OH_AVErrCode perr = oh->vdec_push_in_buf(dec, slot->index);
    if (perr != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "push_in_buf_err(%d)", perr);
        rp_append_reason(err_buf, err_cap, m);
        return -EIO;
    }
    return 0;
}

static void rp_run_held_seek_pipeline(const struct dijun_rp_run_opts *opts,
                                      const struct dijun_ohos_media_api *oh,
                                      const struct rp_seek_stream_plan *plan,
                                      struct rp_case_result *r)
{
    memset(r, 0, sizeof(*r));
    snprintf(r->case_id, sizeof(r->case_id), "%s", plan->case_id);
    snprintf(r->codec, sizeof(r->codec), "%s", plan->codec_label);
    r->width = plan->width;
    r->height = plan->height;
    r->bit_depth = plan->bit_depth;
    r->hvcc_mode = plan->is_hvcc ? 1 : 0;
    r->seek_mode = 1;
    r->seek_target_hold_fifo = plan->pre_hold_target;
    r->seek_diag.hdrs_rdy_avail_last = -1;
    r->fd_before = dijun_bench_count_open_fds();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);

    if (!oh || !oh->core_ready || !oh->surface_ready || !oh->native_image_ready ||
        !oh->vdec_flush || !oh->vdec_start) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "ohos_media_or_flush_api_unavailable");
        goto finish;
    }

    const char *mime = plan->is_hevc ? oh->mime_hevc : oh->mime_avc;
    OH_AVCapability *cap = oh->get_cap_by_cat(mime, false, OH_AVCODEC_CAT_HARDWARE);
    if (!cap || !oh->cap_is_hw(cap)) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason),
                         plan->is_hevc ? "no_hw_hevc_decoder_cap" : "no_hw_avc_decoder_cap");
        goto finish;
    }
    const char *cname = oh->cap_get_name(cap);
    snprintf(r->component_name, sizeof(r->component_name), "%s", cname ? cname : "");

    char bs_path[512], pts_path[512], ref_path[512];
    snprintf(bs_path, sizeof(bs_path), "%s/%s", opts->streams_dir, plan->stream_file);
    snprintf(pts_path, sizeof(pts_path), "%s/%s", opts->streams_dir, plan->pts_file ? plan->pts_file : "");
    snprintf(ref_path, sizeof(ref_path), "%s/%s", opts->streams_dir, plan->ref_file);

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    struct dijun_bitstream_au_list aus;
    struct dijun_rp_pts_list pts_list;
    struct dijun_rp_hvcc_pack hvcc_pack;
    struct dijun_ref_baseline ref;
    memset(&aus, 0, sizeof(aus));
    memset(&pts_list, 0, sizeof(pts_list));
    memset(&hvcc_pack, 0, sizeof(hvcc_pack));
    memset(&ref, 0, sizeof(ref));

    size_t total_aus = 0u;
    if (plan->is_hvcc) {
        if (dijun_rp_load_hvcc_pack(bs_path, &hvcc_pack) != 0 ||
            !hvcc_pack.hvcc_record || hvcc_pack.hvcc_record[0] != 0x01u) {
            rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "load_hvcc_pack_failed");
            goto cleanup_mem;
        }
        total_aus = hvcc_pack.sample_count;
        r->hvcc_first_byte = hvcc_pack.hvcc_record[0];
        r->hvcc_record_bytes = (uint32_t)hvcc_pack.hvcc_len;
    } else {
        enum dijun_bench_codec bc = plan->is_hevc ? DIJUN_BENCH_CODEC_HEVC : DIJUN_BENCH_CODEC_AVC;
        if (dijun_bench_read_entire_file(bs_path, &raw, &raw_len) != 0 ||
            dijun_bench_parse_annexb(raw, raw_len, bc, plan->fps, &aus) != 0) {
            rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "load_or_parse_annexb_failed");
            goto cleanup_mem;
        }
        if (plan->pts_file && plan->pts_file[0]) {
            if (dijun_rp_load_pts_file(pts_path, &pts_list) != 0) {
                rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "load_pts_file_failed");
                goto cleanup_mem;
            }
        }
        total_aus = aus.count;
    }

    if (dijun_bench_load_ref_file(ref_path, &ref) != 0) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "load_ref_file_failed");
        goto cleanup_mem;
    }

    OH_AVCodec *dec = oh->vdec_create_by_name(cname);
    if (!dec) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "vdec_create_by_name_failed");
        goto cleanup_mem;
    }

    struct rp_seek_async_ctx async;
    rp_seek_async_init(&async, oh);
    OH_NativeImage *consumer = NULL;
    OHNativeWindow *win = NULL;
    OHNativeWindowBuffer *pinned_nwb = NULL;
    int dec_started = 0;
    int surf_listener_ok = 0;
    double case_psnr_sum = 0.0;
    int seen_p010_35 = 0;
    int seen_non_p010_post_seek = 0;

    OH_AVCodecCallback cb = {
        rp_seek_cb_on_error,
        rp_seek_cb_on_stream_changed,
        rp_seek_cb_on_need_input,
        rp_seek_cb_on_new_output
    };
    if (oh->vdec_register_cb(dec, cb, &async) != OH_AV_ERR_OK) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "vdec_register_cb_failed");
        goto cleanup_dec;
    }

    /* Intentionally configure default 8-bit NV12 (for rp7a, hvcC CODEC_DATA upgrades to P010) */
    OH_AVFormat *fmt = oh->format_create();
    if (!fmt) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "format_create_failed");
        goto cleanup_dec;
    }
    (void)oh->format_set_int(fmt, oh->key_width, (int32_t)plan->width);
    (void)oh->format_set_int(fmt, oh->key_height, (int32_t)plan->height);
    (void)oh->format_set_double(fmt, oh->key_frame_rate, (double)plan->fps);
    (void)oh->format_set_int(fmt, oh->key_pixel_format, OH_AV_PIXEL_FORMAT_NV12);
    OH_AVErrCode err = oh->vdec_configure(dec, fmt);
    oh->format_destroy(fmt);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_configure_failed(%d)", err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto cleanup_dec;
    }

    consumer = oh->cs_create();
    if (!consumer) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "cs_create_failed");
        goto cleanup_dec;
    }
    if (oh->cs_set_def_size) (void)oh->cs_set_def_size(consumer, (int32_t)plan->width, (int32_t)plan->height);
    uint64_t surf_usage = OH_NB_USAGE_CPU_READ_OFTEN | OH_NB_USAGE_MEM_DMA | OH_NB_USAGE_HW_RENDER;
    if (oh->cs_set_def_usage) (void)oh->cs_set_def_usage(consumer, surf_usage);
    if (oh->ni_set_listener) {
        OH_OnFrameAvailableListener l = { &async, rp_seek_cb_on_surf_avail };
        if (oh->ni_set_listener(consumer, l) == 0) surf_listener_ok = 1;
    }
    win = oh->ni_acquire_win(consumer);
    if (!win) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "ni_acquire_win_failed");
        goto cleanup_dec;
    }
    if (oh->nw_handle_opt) {
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_BUFFER_GEOMETRY, (int32_t)plan->width, (int32_t)plan->height);
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_USAGE, surf_usage);
    }
    err = oh->vdec_set_surface(dec, win);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_set_surface_failed(%d)", err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto cleanup_dec;
    }

    const char *pref_diag = (opts->diag_log_path && opts->diag_log_path[0] &&
                             strcmp(opts->diag_log_path, "/data/vendor/vpu_bridge_diag.log") != 0)
                                ? opts->diag_log_path
                                : DIJUN_RP_DEFAULT_DIAG_HOST;
    struct dijun_rp_diag_cursor case_diag_cur;
    dijun_rp_diag_cursor_begin(pref_diag, opts->diag_log_path, &case_diag_cur);

    if (oh->vdec_prepare) (void)oh->vdec_prepare(dec);
    err = oh->vdec_start(dec);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_start_failed(%d)", err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto cleanup_dec;
    }
    dec_started = 1;

    uint64_t t_case_start = dijun_bench_now_ns();
    enum dijun_bench_pixfmt exp_pixfmt = (plan->bit_depth == 10u)
                                             ? DIJUN_BENCH_FMT_P010 : DIJUN_BENCH_FMT_NV12;
    int64_t step_us = (plan->fps == 24u) ? 41667LL : 40000LL;
    int64_t half_step_us = step_us / 2LL;

    /* ========================================================================
     * Phase 0: Pre-Seek Startup -> Pin 1 ConsumerSurface Frame + Hold N FIFO
     * ======================================================================== */
    {
        uint32_t pre_end = (plan->pre_end_au <= total_aus) ? plan->pre_end_au : (uint32_t)total_aus;
        uint32_t next_au = 0u;
        int cfg_sent = plan->is_hvcc ? 0 : 1;
        uint64_t pre_dl = dijun_bench_now_ns() + 3000000000ULL;
        uint64_t hold_wait_start = 0ULL;

        while (dijun_bench_now_ns() < pre_dl) {
            struct rp_seek_buf_slot it;
            int got_in = 0, got_out_pin = 0;
            uint32_t cur_out_cnt = 0u;
            uint64_t last_out_ns = 0ULL;
            int has_err = 0;

            pthread_mutex_lock(&async.mu);
            has_err = async.has_err;
            cur_out_cnt = async.out_cnt;
            last_out_ns = async.last_out_cb_ns;
            if (!has_err) {
                if (!pinned_nwb && async.out_cnt > 0u) {
                    it = async.out_q[async.out_head];
                    async.out_head = (async.out_head + 1u) % DIJUN_RP_ASYNC_QCAP;
                    async.out_cnt--;
                    got_out_pin = 1;
                } else if (pinned_nwb && async.out_cnt >= plan->pre_hold_target) {
                    /* Target held FIFO depth + 1 pinned Surface frame achieved! */
                    pthread_mutex_unlock(&async.mu);
                    break;
                } else if (async.in_cnt > 0u && (!cfg_sent || next_au < pre_end)) {
                    it = async.in_q[async.in_head];
                    async.in_head = (async.in_head + 1u) % DIJUN_RP_ASYNC_QCAP;
                    async.in_cnt--;
                    got_in = 1;
                } else {
                    struct timespec ts;
                    rp_seek_make_rt_deadline(&ts, 15u);
                    (void)pthread_cond_timedwait(&async.cv, &async.mu, &ts);
                }
            }
            pthread_mutex_unlock(&async.mu);

            if (has_err) break;

            if (got_in) {
                if (!cfg_sent) {
                    uint8_t *dst = oh->buf_get_addr(it.buffer);
                    int32_t cap_b = oh->buf_get_capacity ? oh->buf_get_capacity(it.buffer) : 0;
                    if (dst && cap_b >= (int32_t)hvcc_pack.hvcc_len) {
                        memcpy(dst, hvcc_pack.hvcc_record, hvcc_pack.hvcc_len);
                        OH_AVCodecBufferAttr a = {
                            0, (int32_t)hvcc_pack.hvcc_len, 0, OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA
                        };
                        (void)oh->buf_set_attr(it.buffer, &a);
                        (void)oh->vdec_push_in_buf(dec, it.index);
                        cfg_sent = 1;
                    } else {
                        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "hvcc_buf_too_small");
                        break;
                    }
                } else if (next_au < pre_end) {
                    if (rp_seek_push_au(oh, dec, &it, plan->is_hevc, plan->is_hvcc,
                                        raw, &aus, &pts_list, &hvcc_pack, next_au,
                                        0LL, 0, r->fail_reason, sizeof(r->fail_reason)) != 0) {
                        break;
                    }
                    r->in_frames++;
                    next_au++;
                }
            }

            if (got_out_pin) {
                int is_eos = (it.flags & OH_AVCODEC_BUFFER_FLAGS_EOS) ? 1 : 0;
                enum dijun_oh_out_kind kind = dijun_bench_classify_oh_dec_output(
                    it.flags, OH_AVCODEC_BUFFER_FLAGS_EOS, it.size);
                if (!is_eos && kind == DIJUN_OH_OUT_FRAME) {
                    r->out_frames++;
                    if (oh->vdec_render_out_buf(dec, it.index) == OH_AV_ERR_OK) {
                        r->rendered_frames++;
                        OHNativeWindowBuffer *nwb = NULL;
                        if (rp_seek_acquire_surface_nwb(oh, consumer, &async, surf_listener_ok,
                                                        500u, &nwb) == 0 && nwb) {
                            r->acquired_frames++;
                            int32_t act_fmt = 0;
                            int32_t cur_slice_h = 0;
                            pthread_mutex_lock(&async.mu);
                            cur_slice_h = async.slice_height;
                            pthread_mutex_unlock(&async.mu);
                            (void)rp_seek_inspect_nwb(oh, nwb, plan->width, plan->height,
                                                      exp_pixfmt, cur_slice_h,
                                                      NULL, -1, r, NULL, NULL, &act_fmt);
                            if (act_fmt == OH_NB_FMT_YCBCR_P010) seen_p010_35 = 1;
                            /* Pin this ConsumerSurface buffer across the upcoming Flush! */
                            pinned_nwb = nwb;
                            hold_wait_start = dijun_bench_now_ns();
                        }
                    }
                } else {
                    (void)oh->vdec_free_out_buf(dec, it.index);
                }
            }

            /* If output queue stabilized (either all pre-seek AUs fed for 350ms or
             * decoder output pool saturated under backpressure for 500ms), proceed to Flush */
            if (pinned_nwb && cur_out_cnt > 0u) {
                uint64_t now_ns = dijun_bench_now_ns();
                uint64_t ref_ns = (last_out_ns > hold_wait_start) ? last_out_ns : hold_wait_start;
                uint64_t idle_cap = (next_au >= pre_end) ? 350000000ULL : 500000000ULL;
                if (now_ns > ref_ns + idle_cap) {
                    break;
                }
            }
        }
    }

    /* ========================================================================
     * Phase 1..K: Execute Multi-Round Real OH_VideoDecoder_Flush() + Start()
     * ======================================================================== */
    for (uint32_t rk = 0u; rk < plan->round_count && rk < DIJUN_RP_MAX_SEEK_ROUNDS; rk++) {
        const struct rp_seek_round_plan *rp = &plan->rounds[rk];
        struct dijun_rp_seek_round_metrics *rm = &r->seek_rounds[r->seek_round_count++];
        memset(rm, 0, sizeof(*rm));
        snprintf(rm->round_id, sizeof(rm->round_id), "%s", rp->round_id);
        rm->target_au = rp->start_au;
        rm->strip_param_sets = rp->strip_param_sets;
        rm->resend_codec_data = 0;
        rm->pts_offset_us = rp->pts_offset_us;
        rm->hdrs_rdy_avail_obs = -1;

        pthread_mutex_lock(&async.mu);
        rm->held_fifo_before = async.out_cnt;
        int pre_err = async.has_err;
        pthread_mutex_unlock(&async.mu);
        rm->pinned_surf_before = pinned_nwb ? 1u : 0u;

        if (rm->held_fifo_before > r->max_held_fifo) r->max_held_fifo = rm->held_fifo_before;
        if (rm->held_fifo_before + rm->pinned_surf_before > r->max_held_total) {
            r->max_held_total = rm->held_fifo_before + rm->pinned_surf_before;
        }

        if (pre_err) {
            rp_append_reason(rm->fail_reason, sizeof(rm->fail_reason), "prior_async_err");
            rm->passed = 0;
            break;
        }

        /* Build exact feed index sequence & expected display PTS set for this seek segment */
        uint32_t seg_end = (rp->end_au <= total_aus) ? rp->end_au : (uint32_t)total_aus;
        size_t max_seg = (seg_end > rp->start_au) ? (size_t)(seg_end - rp->start_au) : 0u;
        uint32_t *feed_aus = (uint32_t *)calloc(max_seg + 1u, sizeof(uint32_t));
        int64_t  *exp_pts  = (int64_t *)calloc(max_seg + 1u, sizeof(int64_t));
        size_t feed_cnt = 0u;
        int64_t min_exp_pts = 0;
        int has_min_pts = 0;

        if (!feed_aus || !exp_pts || max_seg == 0u) {
            free(feed_aus);
            free(exp_pts);
            rp_append_reason(rm->fail_reason, sizeof(rm->fail_reason), "oom_or_empty_seek_seg");
            rm->passed = 0;
            break;
        }

        for (uint32_t ai = rp->start_au; ai < seg_end; ai++) {
            if (plan->is_hvcc && rp->skip_hevc_rasl && ai > rp->start_au) {
                const struct dijun_rp_hvcc_sample *sp = &hvcc_pack.samples[ai];
                if (dijun_rp_hvcc_sample_is_hevc_rasl(hvcc_pack.raw_file + sp->offset,
                                                      sp->length) == 1) {
                    continue;
                }
            }
            int64_t base_pts = 0;
            if (plan->is_hvcc) {
                base_pts = hvcc_pack.samples[ai].pts_us;
            } else {
                base_pts = (ai < pts_list.count) ? pts_list.items[ai].pts_us : aus.items[ai].pts_us;
            }
            int64_t shifted = base_pts + rp->pts_offset_us;
            feed_aus[feed_cnt] = ai;
            exp_pts[feed_cnt] = shifted;
            if (!has_min_pts || shifted < min_exp_pts) {
                min_exp_pts = shifted;
                has_min_pts = 1;
            }
            feed_cnt++;
        }

        rm->expected_first_pts_us = min_exp_pts;
        struct dijun_rp_seek_pts_check pts_chk;
        dijun_rp_seek_pts_init(&pts_chk, min_exp_pts, 4999LL, exp_pts, feed_cnt);

        struct dijun_rp_diag_cursor round_diag_cur;
        dijun_rp_diag_cursor_begin(pref_diag, opts->diag_log_path, &round_diag_cur);

        /* Real Flush + Start while holding N FIFO frames + 1 pinned Surface frame!
         * OH_VideoDecoder_Flush() synchronously reclaims old user-owned FIFO buffers
         * inside HCODEC; pinned_nwb stays pinned on ConsumerSurface until a fresh
         * post-seek frame arrives and naturally replaces it. */
        uint64_t t_flush_begin = dijun_bench_now_ns();
        OH_AVErrCode ferr = oh->vdec_flush(dec);
        if (ferr != OH_AV_ERR_OK) {
            char m[64];
            snprintf(m, sizeof(m), "vdec_flush_failed(%d)", ferr);
            rp_append_reason(rm->fail_reason, sizeof(rm->fail_reason), m);
            free(feed_aus);
            free(exp_pts);
            rm->passed = 0;
            break;
        }
        rp_seek_async_clear_queues(&async);

        OH_AVErrCode serr = oh->vdec_start(dec);
        uint64_t t_start_done = dijun_bench_now_ns();
        rm->flush_start_ms = (double)(t_start_done - t_flush_begin) / 1e6;
        if (serr != OH_AV_ERR_OK) {
            char m[64];
            snprintf(m, sizeof(m), "vdec_start_after_flush_failed(%d)", serr);
            rp_append_reason(rm->fail_reason, sizeof(rm->fail_reason), m);
            free(feed_aus);
            free(exp_pts);
            rm->passed = 0;
            break;
        }

        size_t feed_pos = 0u;
        int eos_sent = 0;
        int eos_received = 0;
        int in_post_hold = 0;
        uint64_t t_first_out = 0ULL;
        uint64_t hold_enter_ns = 0ULL;
        uint64_t round_dl = dijun_bench_now_ns() + 12000000000ULL;

        while (!eos_received && dijun_bench_now_ns() < round_dl) {
            struct rp_seek_buf_slot it;
            int got_in = 0, got_out = 0;
            int has_err = 0;
            uint32_t cur_out_cnt = 0u;
            uint64_t last_out_ns = 0ULL;

            pthread_mutex_lock(&async.mu);
            has_err = async.has_err;
            cur_out_cnt = async.out_cnt;
            last_out_ns = async.last_out_cb_ns;
            if (!has_err) {
                if (in_post_hold) {
                    if (async.out_cnt >= rp->post_hold_target) {
                        pthread_mutex_unlock(&async.mu);
                        break;
                    }
                    if (async.in_cnt > 0u && feed_pos < feed_cnt) {
                        it = async.in_q[async.in_head];
                        async.in_head = (async.in_head + 1u) % DIJUN_RP_ASYNC_QCAP;
                        async.in_cnt--;
                        got_in = 1;
                    } else {
                        struct timespec ts;
                        rp_seek_make_rt_deadline(&ts, 15u);
                        (void)pthread_cond_timedwait(&async.cv, &async.mu, &ts);
                    }
                } else {
                    if (async.out_cnt > 0u) {
                        it = async.out_q[async.out_head];
                        async.out_head = (async.out_head + 1u) % DIJUN_RP_ASYNC_QCAP;
                        async.out_cnt--;
                        got_out = 1;
                    } else if (async.in_cnt > 0u && (feed_pos < feed_cnt || (rp->send_eos && !eos_sent))) {
                        it = async.in_q[async.in_head];
                        async.in_head = (async.in_head + 1u) % DIJUN_RP_ASYNC_QCAP;
                        async.in_cnt--;
                        got_in = 1;
                    } else {
                        struct timespec ts;
                        rp_seek_make_rt_deadline(&ts, 10u);
                        (void)pthread_cond_timedwait(&async.cv, &async.mu, &ts);
                    }
                }
            }
            pthread_mutex_unlock(&async.mu);

            if (has_err) break;

            if (got_in) {
                if (feed_pos < feed_cnt) {
                    int strip_this = (rp->strip_param_sets && feed_pos == 0u) ? 1 : 0;
                    if (rp_seek_push_au(oh, dec, &it, plan->is_hevc, plan->is_hvcc,
                                        raw, &aus, &pts_list, &hvcc_pack,
                                        feed_aus[feed_pos], rp->pts_offset_us,
                                        strip_this, rm->fail_reason,
                                        sizeof(rm->fail_reason)) != 0) {
                        break;
                    }
                    rm->in_frames++;
                    r->in_frames++;
                    feed_pos++;
                } else if (rp->send_eos && !eos_sent) {
                    OH_AVCodecBufferAttr a = { 0, 0, 0, OH_AVCODEC_BUFFER_FLAGS_EOS };
                    (void)oh->buf_set_attr(it.buffer, &a);
                    (void)oh->vdec_push_in_buf(dec, it.index);
                    eos_sent = 1;
                }
            }

            if (got_out) {
                int is_eos = (it.flags & OH_AVCODEC_BUFFER_FLAGS_EOS) ? 1 : 0;
                enum dijun_oh_out_kind kind = dijun_bench_classify_oh_dec_output(
                    it.flags, OH_AVCODEC_BUFFER_FLAGS_EOS, it.size);
                if (!is_eos && kind == DIJUN_OH_OUT_FRAME) {
                    rm->out_frames++;
                    r->out_frames++;
                    dijun_rp_seek_pts_record(&pts_chk, it.pts_us);

                    OH_AVErrCode rerr = oh->vdec_render_out_buf(dec, it.index);
                    if (rerr == OH_AV_ERR_OK) {
                        rm->rendered_frames++;
                        r->rendered_frames++;
                    } else {
                        char m[64];
                        snprintf(m, sizeof(m), "render_out_buf_err(%d)", rerr);
                        rp_append_reason(rm->fail_reason, sizeof(rm->fail_reason), m);
                    }

                    OHNativeWindowBuffer *new_nwb = NULL;
                    if (rp_seek_acquire_surface_nwb(oh, consumer, &async, surf_listener_ok,
                                                    500u, &new_nwb) == 0 && new_nwb) {
                        rm->acquired_frames++;
                        r->acquired_frames++;

                        /* Record exact hardware seek-to-first-frame latency BEFORE CPU pixel scan */
                        if (t_first_out == 0ULL) {
                            t_first_out = dijun_bench_now_ns();
                            rm->first_frame_ms = (double)(t_first_out - t_flush_begin) / 1e6;
                            rm->first_frame_from_start_ms = (double)(t_first_out - t_start_done) / 1e6;
                        }

                        int64_t orig_pts = it.pts_us - rp->pts_offset_us;
                        int32_t disp_fidx = (orig_pts >= -half_step_us)
                                                ? (int32_t)((orig_pts + half_step_us) / step_us)
                                                : -1;
                        int hit_ref = (disp_fidx >= 0 &&
                                       dijun_bench_find_ref_sample(&ref, (uint32_t)disp_fidx) != NULL)
                                          ? 1 : 0;
                        uint32_t f_ord = rm->acquired_frames - 1u;
                        uint32_t s_stride = (rp->scan_stride > 0u) ? rp->scan_stride : 1u;
                        int do_scan = (f_ord == 0u || hit_ref || (f_ord % s_stride) == 0u) ? 1 : 0;

                        if (do_scan) {
                            int32_t act_fmt = 0;
                            int32_t cur_slice_h = 0;
                            pthread_mutex_lock(&async.mu);
                            cur_slice_h = async.slice_height;
                            pthread_mutex_unlock(&async.mu);
                            (void)rp_seek_inspect_nwb(oh, new_nwb, plan->width, plan->height,
                                                      exp_pixfmt, cur_slice_h,
                                                      hit_ref ? &ref : NULL,
                                                      hit_ref ? disp_fidx : -1,
                                                      r, rm, &case_psnr_sum, &act_fmt);
                            if (plan->require_p010_35 && act_fmt != 0) {
                                if (act_fmt == OH_NB_FMT_YCBCR_P010) seen_p010_35 = 1;
                                else seen_non_p010_post_seek = 1;
                            }
                        } else if (oh->nw_get_buf_handle) {
                            const OH_BufferHandle *bh = oh->nw_get_buf_handle(new_nwb);
                            if (bh) {
                                rp_capture_bh_fields(bh, r);
                                if (plan->require_p010_35) {
                                    if (bh->format == OH_NB_FMT_YCBCR_P010) seen_p010_35 = 1;
                                    else seen_non_p010_post_seek = 1;
                                }
                            }
                        }

                        /* Naturally replace & release the previously pinned Surface buffer */
                        if (pinned_nwb) {
                            (void)oh->ni_release_buf(consumer, pinned_nwb, -1);
                            rm->pinned_replaced = 1;
                        }
                        pinned_nwb = new_nwb;
                    }

                    if (!rp->send_eos && rp->post_hold_target > 0u &&
                        rm->rendered_frames >= rp->render_check_frames) {
                        in_post_hold = 1;
                        hold_enter_ns = dijun_bench_now_ns();
                    } else if (!rp->send_eos && rp->post_hold_target == 0u &&
                               rm->rendered_frames >= rp->render_check_frames) {
                        break;
                    }
                } else {
                    (void)oh->vdec_free_out_buf(dec, it.index);
                }

                if (is_eos) {
                    rm->reached_eos = 1;
                    eos_received = 1;
                }
            }

            /* Bail out of post-hold if queue stabilized (all AUs fed or DPB backpressure saturated) */
            if (in_post_hold) {
                uint64_t now_ns = dijun_bench_now_ns();
                uint64_t ref_ns = (last_out_ns > hold_enter_ns) ? last_out_ns : hold_enter_ns;
                uint64_t idle_cap = (feed_pos >= feed_cnt) ? 350000000ULL : 500000000ULL;
                if ((cur_out_cnt > 0u && now_ns > ref_ns + idle_cap) ||
                    (cur_out_cnt == 0u && now_ns > hold_enter_ns + 1500000000ULL)) {
                    break;
                }
            }
            /* Prevent hanging indefinitely when post-seek first frame never arrives (deadlock!) */
            if (t_first_out == 0ULL && dijun_bench_now_ns() > t_flush_begin + 3000000000ULL) {
                rm->first_frame_ms = (double)(dijun_bench_now_ns() - t_flush_begin) / 1e6;
                rp_append_reason(rm->fail_reason, sizeof(rm->fail_reason), "seek_first_frame_timeout_3s");
                break;
            }
        }

        rm->actual_first_pts_us = pts_chk.actual_first_pts_us;
        rm->first_pts_err_us = pts_chk.has_first ? pts_chk.first_jump_err_us : 999999999LL;
        rm->pts_monotonic_violations = pts_chk.monotonic_violations;
        rm->pts_max_err_ms = (double)pts_chk.max_abs_err_us / 1000.0;

        r->pts_monotonic_violations += rm->pts_monotonic_violations;
        if (rm->pts_max_err_ms > r->pts_max_err_ms) {
            r->pts_max_err_ms = rm->pts_max_err_ms;
        }

        struct dijun_rp_seek_diag_audit rdiag;
        dijun_rp_diag_cursor_finish_seek(&round_diag_cur, &rdiag);
        rm->hdrs_rdy_avail_obs = rdiag.hdrs_rdy_avail_last;
        rm->hdrs_rdy_obs_count = rdiag.hdrs_rdy_count;
        rm->diag_fatal_errors = rdiag.readable ? rdiag.fatal_error_total : 0u;

        struct dijun_rp_seek_gate_cfg gcfg;
        memset(&gcfg, 0, sizeof(gcfg));
        gcfg.max_first_frame_ms = 500.0;
        gcfg.min_psnr_db = 99.0;
        gcfg.max_pts_err_us = 4999LL;
        gcfg.min_rendered_frames = rp->min_rendered;
        gcfg.min_psnr_samples = rp->min_psnr_samples;
        gcfg.min_held_fifo_before = rp->min_held_before;
        gcfg.require_pinned_surf = 1;
        gcfg.require_eos = rp->send_eos;

        int round_ok = dijun_rp_eval_seek_round(rm, &gcfg, rm->fail_reason, sizeof(rm->fail_reason));
        rm->passed = (round_ok && rm->fail_reason[0] == '\0') ? 1 : 0;

        free(feed_aus);
        free(exp_pts);
    }

    uint64_t t_case_end = dijun_bench_now_ns();
    r->wall_ms = (double)(t_case_end - t_case_start) / 1e6;
    if (r->wall_ms > 0.0 && r->rendered_frames > 0u) {
        r->steady_fps = (double)r->rendered_frames * 1000.0 / r->wall_ms;
    }
    if (r->psnr_samples > 0u) {
        r->avg_psnr_db = case_psnr_sum / (double)r->psnr_samples;
    }

    rp_seek_query_out_desc(oh, dec, &async, r);
    dijun_rp_diag_cursor_finish_seek(&case_diag_cur, &r->seek_diag);

    pthread_mutex_lock(&async.mu);
    r->async_err_count = async.err_count;
    r->last_async_err = async.last_err;
    r->reconfig_cnt = async.reconfig_cnt;
    pthread_mutex_unlock(&async.mu);

    /* Codec-specific format & crop gates */
    if (plan->require_p010_35) {
        if (!seen_p010_35 || seen_non_p010_post_seek || r->bh_format != OH_NB_FMT_YCBCR_P010 ||
            r->reconfig_cnt == 0u) {
            char m[96];
            snprintf(m, sizeof(m), "p010_35_gate_failed(reconf=%u,bh_fmt=%d,seen35=%d,non35=%d)",
                     r->reconfig_cnt, r->bh_format, seen_p010_35, seen_non_p010_post_seek);
            rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        }
    }
    if (plan->require_crop_exact) {
        if (r->desc_pic_width != (int32_t)plan->width ||
            r->desc_pic_height != (int32_t)plan->height) {
            char m[80];
            snprintf(m, sizeof(m), "crop_mismatch(pic=%dx%d!=%ux%u)",
                     r->desc_pic_width, r->desc_pic_height, plan->width, plan->height);
            rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        }
    }
    if (!r->bh_captured || r->bh_height != (int32_t)plan->height) {
        char m[64];
        snprintf(m, sizeof(m), "bh_height_mismatch(got=%d,exp=%u,cap=%d)",
                 r->bh_height, plan->height, r->bh_captured);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }

cleanup_dec:
    /* Release pinned ConsumerSurface buffer & any still-held output FIFO slots BEFORE stop/destroy */
    if (pinned_nwb && consumer && oh->ni_release_buf) {
        (void)oh->ni_release_buf(consumer, pinned_nwb, -1);
        pinned_nwb = NULL;
    }
    if (dec_started) {
        pthread_mutex_lock(&async.mu);
        while (async.out_cnt > 0u) {
            struct rp_seek_buf_slot rem = async.out_q[async.out_head];
            async.out_head = (async.out_head + 1u) % DIJUN_RP_ASYNC_QCAP;
            async.out_cnt--;
            pthread_mutex_unlock(&async.mu);
            (void)oh->vdec_free_out_buf(dec, rem.index);
            pthread_mutex_lock(&async.mu);
        }
        pthread_mutex_unlock(&async.mu);
    }
    if (dec_started && oh->vdec_stop) (void)oh->vdec_stop(dec);
    if (oh->vdec_destroy) (void)oh->vdec_destroy(dec);
    /* Borrowed OHNativeWindow from OH_NativeImage_AcquireNativeWindow: NEVER call nw_destroy */
    win = NULL;
    if (consumer) {
        rp_seek_drain_consumer_bufs(oh, consumer);
        if (oh->ni_unset_listener) (void)oh->ni_unset_listener(consumer);
        oh->ni_destroy(&consumer);
    }
    rp_seek_async_destroy(&async);
cleanup_mem:
    dijun_bench_free_ref_file(&ref);
    dijun_rp_free_hvcc_pack(&hvcc_pack);
    dijun_rp_free_pts_list(&pts_list);
    dijun_bench_free_au_list(&aus);
    free(raw);
finish:
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    r->vpu_irq_delta = (r->vpu_irq_after >= r->vpu_irq_before)
                           ? (r->vpu_irq_after - r->vpu_irq_before) : 0ULL;
    r->fd_after = dijun_bench_count_open_fds();
    r->fd_delta = (r->fd_before >= 0 && r->fd_after >= 0) ? (r->fd_after - r->fd_before) : 0;

    (void)dijun_rp_eval_seek_case_gate(opts ? opts->strict_hw : 1,
                                       r->async_err_count,
                                       r->vpu_irq_delta,
                                       r->fd_delta,
                                       &r->seek_diag,
                                       r->seek_rounds,
                                       r->seek_round_count,
                                       r->fail_reason,
                                       sizeof(r->fail_reason));
    r->passed = (r->fail_reason[0] == '\0') ? 1 : 0;
}

/* ============================================================================
 * Case 6: rp6_seek_flush_h264_annexb_held_surf
 * ============================================================================ */

void rp_run_case_6_seek_flush_h264(const struct dijun_rp_run_opts *opts,
                                   const struct dijun_ohos_media_api *oh,
                                   struct rp_case_result *r)
{
    static const struct rp_seek_stream_plan k_rp6 = {
        .case_id            = "rp6_seek_flush_h264_annexb_held_surf",
        .codec_label        = "h264",
        .stream_file        = "rp1_imgo_720p_h264_bframe.h264",
        .pts_file           = "rp1_imgo_720p_h264_bframe.pts",
        .ref_file           = "rp1_imgo_720p_h264_bframe.ref",
        .is_hevc            = 0,
        .is_hvcc            = 0,
        .width              = 1280u,
        .height             = 720u,
        .fps                = 25u,
        .bit_depth          = 8u,
        .pre_end_au         = 50u,
        .pre_hold_target    = 12u,
        .require_p010_35    = 0,
        .require_crop_exact = 0,
        .round_count        = 3u,
        .rounds = {
            {
                .round_id            = "rp6_seek1_au50_sps_idr",
                .start_au            = 50u,
                .end_au              = 100u,
                .pts_offset_us       = 500000000LL,
                .strip_param_sets    = 0,
                .skip_hevc_rasl      = 0,
                .render_check_frames = 10u,
                .post_hold_target    = 12u,
                .min_held_before     = 12u,
                .min_rendered        = 10u,
                .min_psnr_samples    = 2u,
                .scan_stride         = 1u,
                .send_eos            = 0,
            },
            {
                .round_id            = "rp6_seek2_au100_bare_idr",
                .start_au            = 100u,
                .end_au              = 120u,
                .pts_offset_us       = 900000000LL,
                .strip_param_sets    = 1,
                .skip_hevc_rasl      = 0,
                .render_check_frames = 6u,
                .post_hold_target    = 10u,
                .min_held_before     = 12u,
                .min_rendered        = 6u,
                .min_psnr_samples    = 2u,
                .scan_stride         = 1u,
                .send_eos            = 0,
            },
            {
                .round_id            = "rp6_seek3_au0_eos",
                .start_au            = 0u,
                .end_au              = 120u,
                .pts_offset_us       = 1200000000LL,
                .strip_param_sets    = 0,
                .skip_hevc_rasl      = 0,
                .render_check_frames = 120u,
                .post_hold_target    = 0u,
                .min_held_before     = 8u,
                .min_rendered        = 118u,
                .min_psnr_samples    = 20u,
                .scan_stride         = 2u,
                .send_eos            = 1,
            },
        },
    };

    rp_run_held_seek_pipeline(opts, oh, &k_rp6, r);
    rp_print_case_summary(r);
}

/* ============================================================================
 * Case 7: rp7_seek_flush_hevc_10bit_hvcc_and_8bit_536
 *   Subcase 7a: rp7a_10bit_hvcc_seek (1920x804 10-bit HEVC hvcC Youku resume)
 *   Subcase 7b: rp7b_536_widescreen_multi_seek (1280x536 H.264 3x Seek)
 * ============================================================================ */

static void rp_copy_case_into_subcase(const struct rp_case_result *src,
                                      const char *sub_id,
                                      const char *file_name,
                                      struct rp_subcase_result *dst)
{
    memset(dst, 0, sizeof(*dst));
    snprintf(dst->sub_id, sizeof(dst->sub_id), "%s", sub_id);
    snprintf(dst->file_name, sizeof(dst->file_name), "%s", file_name);
    dst->width = src->width;
    dst->height = src->height;
    dst->bit_depth = src->bit_depth;
    dst->frames_rendered = src->rendered_frames;
    dst->frames_acquired = src->acquired_frames;
    dst->async_err_count = src->async_err_count;
    dst->last_async_err = src->last_async_err;
    dst->bh_modifier = src->bh_modifier;
    dst->bh_format = src->bh_format;
    dst->bh_usage = src->bh_usage;
    dst->bh_width = src->bh_width;
    dst->bh_height = src->bh_height;
    dst->bh_stride = src->bh_stride;
    dst->bh_size = src->bh_size;
    dst->play_elapsed_ms = src->wall_ms;
    dst->max_bot15_zero_pct = src->max_bottom15_zero_pct;
    dst->min_std_y = src->min_std_y;
    dst->vpu_irq_before = src->vpu_irq_before;
    dst->vpu_irq_after = src->vpu_irq_after;
    dst->vpu_irq_delta = src->vpu_irq_delta;
    dst->seek_mode = 1;
    dst->seek_round_count = src->seek_round_count;
    for (uint32_t k = 0u; k < src->seek_round_count && k < DIJUN_RP_MAX_SEEK_ROUNDS; k++) {
        dst->seek_rounds[k] = src->seek_rounds[k];
        if (src->seek_rounds[k].first_frame_ms > dst->max_first_frame_ms) {
            dst->max_first_frame_ms = src->seek_rounds[k].first_frame_ms;
        }
    }
    dst->seek_diag = src->seek_diag;
    dst->min_psnr_db = src->min_psnr_clean;
    dst->avg_psnr_db = src->avg_psnr_db;
    dst->psnr_samples = src->psnr_samples;
    dst->pts_monotonic_violations = src->pts_monotonic_violations;
    dst->pts_max_err_ms = src->pts_max_err_ms;
    dst->desc_pic_width = src->desc_pic_width;
    dst->desc_pic_height = src->desc_pic_height;
    dst->fd_delta = src->fd_delta;
    dst->passed = src->passed;
    snprintf(dst->fail_reason, sizeof(dst->fail_reason), "%s", src->fail_reason);
}

static void rp_merge_seek_diag(struct dijun_rp_seek_diag_audit *acc,
                               const struct dijun_rp_seek_diag_audit *sub)
{
    if (!acc || !sub || !sub->readable) return;
    acc->readable = 1;
    if (sub->rotated) acc->rotated = 1;
    acc->lines_scanned += sub->lines_scanned;
    acc->err_minus256_cnt += sub->err_minus256_cnt;
    acc->err_minus27_cnt += sub->err_minus27_cnt;
    acc->err_80001000_cnt += sub->err_80001000_cnt;
    acc->err_80001009_cnt += sub->err_80001009_cnt;
    acc->err_add_buf_fail_cnt += sub->err_add_buf_fail_cnt;
    acc->fatal_error_total += sub->fatal_error_total;

    uint32_t sub_n = (sub->hdrs_rdy_count < DIJUN_RP_MAX_HDRS_RDY_OBS)
                         ? sub->hdrs_rdy_count : DIJUN_RP_MAX_HDRS_RDY_OBS;
    for (uint32_t i = 0u; i < sub_n; i++) {
        uint32_t av = sub->hdrs_rdy_avail_obs[i];
        if (acc->hdrs_rdy_count == 0u || av < acc->hdrs_rdy_avail_min) {
            acc->hdrs_rdy_avail_min = av;
        }
        if (acc->hdrs_rdy_count < DIJUN_RP_MAX_HDRS_RDY_OBS) {
            acc->hdrs_rdy_avail_obs[acc->hdrs_rdy_count] = av;
        }
        acc->hdrs_rdy_avail_last = (int32_t)av;
        acc->hdrs_rdy_count++;
    }
}

void rp_run_case_7_seek_flush_hevc10_and_536(const struct dijun_rp_run_opts *opts,
                                             const struct dijun_ohos_media_api *oh,
                                             struct rp_case_result *r)
{
    static const struct rp_seek_stream_plan k_rp7a = {
        .case_id            = "rp7a_10bit_hvcc_seek",
        .codec_label        = "hevc10",
        .stream_file        = "rp3_aimax_1920x804_hevc10.hvcc",
        .pts_file           = NULL,
        .ref_file           = "rp3_aimax_1920x804_hevc10.ref",
        .is_hevc            = 1,
        .is_hvcc            = 1,
        .width              = 1920u,
        .height             = 804u,
        .fps                = 24u,
        .bit_depth          = 10u,
        .pre_end_au         = 28u,
        .pre_hold_target    = 10u,
        .require_p010_35    = 1,
        .require_crop_exact = 0,
        .round_count        = 2u,
        .rounds = {
            {
                .round_id            = "rp7a_seek1_cra28_no_hvcc",
                .start_au            = 28u,
                .end_au              = 60u,
                .pts_offset_us       = 867542000LL,
                .strip_param_sets    = 0,
                .skip_hevc_rasl      = 1,
                .render_check_frames = 11u,
                .post_hold_target    = 10u,
                .min_held_before     = 10u,
                .min_rendered        = 11u,
                .min_psnr_samples    = 2u,
                .scan_stride         = 1u,
                .send_eos            = 0,
            },
            {
                .round_id            = "rp7a_seek2_idr0_no_hvcc_eos",
                .start_au            = 0u,
                .end_au              = 60u,
                .pts_offset_us       = 1200000000LL,
                .strip_param_sets    = 0,
                .skip_hevc_rasl      = 0,
                .render_check_frames = 60u,
                .post_hold_target    = 0u,
                .min_held_before     = 10u,
                .min_rendered        = 58u,
                .min_psnr_samples    = 6u,
                .scan_stride         = 3u,
                .send_eos            = 1,
            },
        },
    };

    static const struct rp_seek_stream_plan k_rp7b = {
        .case_id            = "rp7b_536_widescreen_multi_seek",
        .codec_label        = "h264",
        .stream_file        = "rp2_widescreen_1280x536_h264.h264",
        .pts_file           = "rp2_widescreen_1280x536_h264.pts",
        .ref_file           = "rp2_widescreen_1280x536_h264.ref",
        .is_hevc            = 0,
        .is_hvcc            = 0,
        .width              = 1280u,
        .height             = 536u,
        .fps                = 25u,
        .bit_depth          = 8u,
        .pre_end_au         = 30u,
        .pre_hold_target    = 10u,
        .require_p010_35    = 0,
        .require_crop_exact = 1,
        .round_count        = 3u,
        .rounds = {
            {
                .round_id            = "rp7b_seek1_au30_sps_idr",
                .start_au            = 30u,
                .end_au              = 60u,
                .pts_offset_us       = 300000000LL,
                .strip_param_sets    = 0,
                .skip_hevc_rasl      = 0,
                .render_check_frames = 11u,
                .post_hold_target    = 10u,
                .min_held_before     = 10u,
                .min_rendered        = 11u,
                .min_psnr_samples    = 2u,
                .scan_stride         = 1u,
                .send_eos            = 0,
            },
            {
                .round_id            = "rp7b_seek2_au30_bare_idr",
                .start_au            = 30u,
                .end_au              = 60u,
                .pts_offset_us       = 600000000LL,
                .strip_param_sets    = 1,
                .skip_hevc_rasl      = 0,
                .render_check_frames = 11u,
                .post_hold_target    = 10u,
                .min_held_before     = 10u,
                .min_rendered        = 11u,
                .min_psnr_samples    = 2u,
                .scan_stride         = 1u,
                .send_eos            = 0,
            },
            {
                .round_id            = "rp7b_seek3_au0_eos",
                .start_au            = 0u,
                .end_au              = 60u,
                .pts_offset_us       = 900000000LL,
                .strip_param_sets    = 0,
                .skip_hevc_rasl      = 0,
                .render_check_frames = 60u,
                .post_hold_target    = 0u,
                .min_held_before     = 10u,
                .min_rendered        = 60u,
                .min_psnr_samples    = 7u,
                .scan_stride         = 1u,
                .send_eos            = 1,
            },
        },
    };

    memset(r, 0, sizeof(*r));
    snprintf(r->case_id, sizeof(r->case_id), "rp7_seek_flush_hevc_10bit_hvcc_and_8bit_536");
    snprintf(r->codec, sizeof(r->codec), "hevc10+h264");
    r->seek_mode = 1;
    r->seek_target_hold_fifo = 10u;
    r->seek_diag.hdrs_rdy_avail_last = -1;
    r->fd_before = dijun_bench_count_open_fds();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);

    uint64_t t0 = dijun_bench_now_ns();

    struct rp_case_result sub7a, sub7b;
    rp_run_held_seek_pipeline(opts, oh, &k_rp7a, &sub7a);
    rp_run_held_seek_pipeline(opts, oh, &k_rp7b, &sub7b);

    uint64_t t1 = dijun_bench_now_ns();
    r->wall_ms = (double)(t1 - t0) / 1e6;

    r->subcase_count = 2u;
    rp_copy_case_into_subcase(&sub7a, k_rp7a.case_id, k_rp7a.stream_file, &r->subcases[0]);
    rp_copy_case_into_subcase(&sub7b, k_rp7b.case_id, k_rp7b.stream_file, &r->subcases[1]);

    r->in_frames = sub7a.in_frames + sub7b.in_frames;
    r->out_frames = sub7a.out_frames + sub7b.out_frames;
    r->rendered_frames = sub7a.rendered_frames + sub7b.rendered_frames;
    r->acquired_frames = sub7a.acquired_frames + sub7b.acquired_frames;
    r->async_err_count = sub7a.async_err_count + sub7b.async_err_count;
    r->last_async_err = sub7b.async_err_count ? sub7b.last_async_err : sub7a.last_async_err;
    r->reconfig_cnt = sub7a.reconfig_cnt + sub7b.reconfig_cnt;
    r->max_held_fifo = (sub7a.max_held_fifo > sub7b.max_held_fifo) ? sub7a.max_held_fifo : sub7b.max_held_fifo;
    r->max_held_total = (sub7a.max_held_total > sub7b.max_held_total) ? sub7a.max_held_total : sub7b.max_held_total;
    r->pts_monotonic_violations = sub7a.pts_monotonic_violations + sub7b.pts_monotonic_violations;
    r->pts_max_err_ms = (sub7a.pts_max_err_ms > sub7b.pts_max_err_ms) ? sub7a.pts_max_err_ms : sub7b.pts_max_err_ms;
    r->bottom15_frames_checked = sub7a.bottom15_frames_checked + sub7b.bottom15_frames_checked;
    r->max_bottom15_zero_pct = (sub7a.max_bottom15_zero_pct > sub7b.max_bottom15_zero_pct)
                                   ? sub7a.max_bottom15_zero_pct : sub7b.max_bottom15_zero_pct;
    r->bottom15_zero_pixels_max = (sub7a.bottom15_zero_pixels_max > sub7b.bottom15_zero_pixels_max)
                                      ? sub7a.bottom15_zero_pixels_max : sub7b.bottom15_zero_pixels_max;
    r->psnr_samples = sub7a.psnr_samples + sub7b.psnr_samples;
    if (sub7a.psnr_samples > 0u && sub7b.psnr_samples > 0u) {
        r->min_psnr_clean = (sub7a.min_psnr_clean < sub7b.min_psnr_clean)
                                ? sub7a.min_psnr_clean : sub7b.min_psnr_clean;
        r->avg_psnr_db = (sub7a.avg_psnr_db * (double)sub7a.psnr_samples +
                          sub7b.avg_psnr_db * (double)sub7b.psnr_samples) / (double)r->psnr_samples;
    } else if (sub7a.psnr_samples > 0u) {
        r->min_psnr_clean = sub7a.min_psnr_clean;
        r->avg_psnr_db = sub7a.avg_psnr_db;
    } else if (sub7b.psnr_samples > 0u) {
        r->min_psnr_clean = sub7b.min_psnr_clean;
        r->avg_psnr_db = sub7b.avg_psnr_db;
    }
    if (r->wall_ms > 0.0 && r->rendered_frames > 0u) {
        r->steady_fps = (double)r->rendered_frames * 1000.0 / r->wall_ms;
    }

    rp_merge_seek_diag(&r->seek_diag, &sub7a.seek_diag);
    rp_merge_seek_diag(&r->seek_diag, &sub7b.seek_diag);

    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    r->vpu_irq_delta = (r->vpu_irq_after >= r->vpu_irq_before)
                           ? (r->vpu_irq_after - r->vpu_irq_before) : 0ULL;
    r->fd_after = dijun_bench_count_open_fds();
    r->fd_delta = (r->fd_before >= 0 && r->fd_after >= 0) ? (r->fd_after - r->fd_before) : 0;

    if (!sub7a.passed) rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "rp7a_10bit_hvcc_seek_failed");
    if (!sub7b.passed) rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "rp7b_536_widescreen_multi_seek_failed");
    if (r->async_err_count > 0u) {
        char m[64];
        snprintf(m, sizeof(m), "async_err=%u", r->async_err_count);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    (void)dijun_rp_eval_strict_hw_vpu_irq(opts ? opts->strict_hw : 1,
                                          r->vpu_irq_delta,
                                          r->fail_reason,
                                          sizeof(r->fail_reason));
    if (r->fd_delta != 0) {
        char m[48];
        snprintf(m, sizeof(m), "fd_leak(%d)", r->fd_delta);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->seek_diag.readable && r->seek_diag.fatal_error_total > 0u) {
        char m[64];
        snprintf(m, sizeof(m), "diag_fatal_errs=%u", r->seek_diag.fatal_error_total);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }

    r->passed = (r->fail_reason[0] == '\0' && sub7a.passed && sub7b.passed) ? 1 : 0;
    rp_print_case_summary(r);
}
