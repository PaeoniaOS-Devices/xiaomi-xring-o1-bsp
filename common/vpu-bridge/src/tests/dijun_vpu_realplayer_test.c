/* SPDX-License-Identifier: Apache-2.0 */
/* ============================================================================
 * dijun_vpu_realplayer_test.c - Real-Player VPU Acceptance Cases rp1, rp2, rp3a/3b
 * (--real-player, MOD03-VPU-R3P4-REALPLAYER-SUITE)
 *
 * Implements:
 *   - rp1_imgo_paced_720p_bframe_corrupt  (3-thread ImgoPlayer paced 25fps +
 *     8..12 held output FIFO + 2 held ConsumerSurface bufs + corrupt AU 45/90 +
 *     incremental ext_buf_miss diag scan + PTS monotonic/drift + bottom15 scan)
 *   - rp2_widescreen_1280x536_surf        (non-16 aligned 536%16==8, BufferHandle
 *     reserve[0..5] & PIC_HEIGHT audit, full 0..535 PSNR>=40dB, bottom15 0%)
 *   - rp3a_aimax_1920x804_10bit_annexb    (8-bit NV12 init -> CODEC_DATA Annex-B
 *     VPS+SPS+PPS -> onStreamChanged P010 upgrade -> 10-bit Y/UV + bottom15<1%)
 *   - rp3b_aimax_1920x804_10bit_hvcc      (8-bit NV12 init -> CODEC_DATA ISO
 *     14496-15 hvcC[0]==0x01 + 4B BE length-prefixed AUs -> P010 upgrade)
 *
 * Strict C11, zero abort()/assert(), zero fchmod/chmod, DT_NEEDED = libc.so only.
 * ============================================================================ */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_vpu_realplayer_internal.h"
#include "../vpu_hw_core/dijun_vpu_proto_v2.h"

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

/* ---- Shared Helpers ---- */

int rp_case_matches(const struct dijun_rp_run_opts *opts, const char *case_id)
{
    if (!opts || !opts->case_filter || !opts->case_filter[0]) return 1;
    return (strstr(case_id, opts->case_filter) != NULL) ? 1 : 0;
}

void rp_append_reason(char *buf, size_t cap, const char *msg)
{
    if (!buf || cap == 0u || !msg || !msg[0]) return;
    size_t cur = strlen(buf);
    if (cur > 0u) {
        snprintf(buf + cur, (cur < cap) ? (cap - cur) : 0u, "; %s", msg);
    } else {
        snprintf(buf, cap, "%s", msg);
    }
}

void rp_capture_bh_fields(const OH_BufferHandle *bh, struct rp_case_result *r)
{
    if (!bh || !r) return;
    r->bh_captured = 1;
    r->bh_width = bh->width;
    r->bh_height = bh->height;
    r->bh_stride = bh->stride;
    r->bh_size = bh->size;
    r->bh_format = bh->format;
    r->bh_usage = bh->usage;
    r->bh_reserve_fds = bh->reserveFds;
    r->bh_reserve_ints = bh->reserveInts;

    uint64_t mod = 0ULL;
    uint32_t hdr_b = 0u;
    if (dijun_bench_extract_bh_modifier(bh, sizeof(*bh), bh->reserveFds, bh->reserveInts,
                                        &mod, &hdr_b) == 0) {
        r->bh_modifier = mod;
    }

    uint32_t ncap = (bh->reserveInts < 6u) ? bh->reserveInts : 6u;
    if (bh->reserveFds <= 32u && bh->reserveInts <= 128u && ncap > 0u) {
        const uint8_t *base = (const uint8_t *)bh + sizeof(*bh) +
                              (size_t)bh->reserveFds * sizeof(int32_t);
        for (uint32_t i = 0u; i < ncap; i++) {
            int32_t v = 0;
            memcpy(&v, base + (size_t)i * sizeof(int32_t), sizeof(v));
            r->bh_reserve[i] = v;
        }
        r->bh_reserve_captured = ncap;
    }
}

int rp_extract_nwb_dmabuf_fd(const struct dijun_ohos_media_api *oh,
                             OHNativeWindowBuffer *nwb,
                             OH_NativeBuffer *nb)
{
    if (!oh) return -1;
    if (nwb && oh->nw_get_buf_handle) {
        const OH_BufferHandle *bh = oh->nw_get_buf_handle(nwb);
        if (bh && bh->fd >= 0) return (int)bh->fd;
    }
    if (nb && oh->nb_get_buf_handle) {
        const OH_BufferHandle *bh = oh->nb_get_buf_handle(nb);
        if (bh && bh->fd >= 0) return (int)bh->fd;
    }
    return -1;
}

static void rp_sleep_until_mono_ns(uint64_t target_ns)
{
    uint64_t now = dijun_bench_now_ns();
    if (target_ns <= now) return;
    uint64_t delta = target_ns - now;
    struct timespec sl;
    sl.tv_sec = (time_t)(delta / 1000000000ULL);
    sl.tv_nsec = (long)(delta % 1000000000ULL);
    (void)nanosleep(&sl, NULL);
}

static void rp_make_realtime_deadline(struct timespec *ts, uint32_t add_ms)
{
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_sec += (time_t)(add_ms / 1000u);
    ts->tv_nsec += (long)((add_ms % 1000u) * 1000000u);
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

/* ---- Common OH_VideoDecoder Async Context ---- */

struct rp_buf_slot {
    uint32_t     index;
    OH_AVBuffer *buffer;
    int64_t      pts_us;
    int32_t      size;
    uint32_t     flags;
    uint64_t     cb_ns;
};

struct rp_dec_async_ctx {
    const struct dijun_ohos_media_api *oh;
    pthread_mutex_t mu;
    pthread_cond_t  cv;

    struct rp_buf_slot in_q[DIJUN_RP_ASYNC_QCAP];
    uint32_t in_head, in_tail, in_cnt;

    struct rp_buf_slot out_q[DIJUN_RP_ASYNC_QCAP];
    uint32_t out_head, out_tail, out_cnt;
    uint32_t out_max_depth;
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

    int      feeder_done;
    int      stop_req;
};

static void rp_async_init(struct rp_dec_async_ctx *c, const struct dijun_ohos_media_api *oh)
{
    memset(c, 0, sizeof(*c));
    c->oh = oh;
    pthread_mutex_init(&c->mu, NULL);
    pthread_cond_init(&c->cv, NULL);
}

static void rp_async_destroy(struct rp_dec_async_ctx *c)
{
    pthread_cond_destroy(&c->cv);
    pthread_mutex_destroy(&c->mu);
}

static void rp_cb_on_error(OH_AVCodec *codec, int32_t errorCode, void *ud)
{
    (void)codec;
    struct rp_dec_async_ctx *c = (struct rp_dec_async_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->has_err = 1;
    c->last_err = errorCode;
    c->err_count++;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rp_cb_on_stream_changed(OH_AVCodec *codec, OH_AVFormat *fmt, void *ud)
{
    (void)codec;
    struct rp_dec_async_ctx *c = (struct rp_dec_async_ctx *)ud;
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

static void rp_cb_on_need_input(OH_AVCodec *codec, uint32_t index, OH_AVBuffer *buf, void *ud)
{
    (void)codec;
    struct rp_dec_async_ctx *c = (struct rp_dec_async_ctx *)ud;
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

static void rp_cb_on_new_output(OH_AVCodec *codec, uint32_t index, OH_AVBuffer *buf, void *ud)
{
    (void)codec;
    struct rp_dec_async_ctx *c = (struct rp_dec_async_ctx *)ud;
    if (!c) return;
    OH_AVCodecBufferAttr a = { 0, 0, 0, 0u };
    if (buf && c->oh && c->oh->buf_get_attr) {
        (void)c->oh->buf_get_attr(buf, &a);
    }
    pthread_mutex_lock(&c->mu);
    if (c->out_cnt < DIJUN_RP_ASYNC_QCAP) {
        c->out_q[c->out_tail].index = index;
        c->out_q[c->out_tail].buffer = buf;
        c->out_q[c->out_tail].pts_us = a.pts;
        c->out_q[c->out_tail].size = a.size;
        c->out_q[c->out_tail].flags = a.flags;
        c->out_q[c->out_tail].cb_ns = dijun_bench_now_ns();
        c->out_tail = (c->out_tail + 1u) % DIJUN_RP_ASYNC_QCAP;
        c->out_cnt++;
        if (c->out_cnt > c->out_max_depth) c->out_max_depth = c->out_cnt;
        if (a.flags & OH_AVCODEC_BUFFER_FLAGS_EOS) c->out_eos_enqueued = 1;
    }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rp_cb_on_surf_avail(void *ud)
{
    struct rp_dec_async_ctx *c = (struct rp_dec_async_ctx *)ud;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->surf_frames_avail++;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rp_query_out_desc(const struct dijun_ohos_media_api *oh,
                              OH_AVCodec *dec,
                              struct rp_dec_async_ctx *ctx,
                              struct rp_case_result *r)
{
    if (!oh || !dec || !oh->vdec_get_out_desc || !oh->format_get_int) return;
    OH_AVFormat *d = oh->vdec_get_out_desc(dec);
    if (!d) return;
    int32_t v = 0;
    if (oh->format_get_int(d, oh->key_video_pic_width, &v) && v > 0) r->desc_pic_width = v;
    if (oh->format_get_int(d, oh->key_video_pic_height, &v) && v > 0) r->desc_pic_height = v;
    if (oh->format_get_int(d, oh->key_video_stride, &v) && v > 0) r->desc_stride = v;
    if (oh->format_get_int(d, oh->key_video_slice_height, &v) && v > 0) r->desc_slice_height = v;
    if (oh->format_get_int(d, oh->key_native_buf_format, &v) && v > 0) r->desc_nb_format = v;
    oh->format_destroy(d);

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

static void rp_drain_all_consumer_bufs(const struct dijun_ohos_media_api *oh,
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

/* Map a ConsumerSurface buffer safely (with fence wait + DMA_BUF_SYNC) and run
 * quality + bottom15 green-band + optional ref PSNR checks. */
static int rp_inspect_consumer_nwb(const struct dijun_ohos_media_api *oh,
                                   OHNativeWindowBuffer *nwb,
                                   uint32_t expected_w, uint32_t expected_h,
                                   enum dijun_bench_pixfmt expected_fmt,
                                   int32_t desc_slice_h,
                                   const struct dijun_ref_baseline *ref,
                                   int32_t psnr_frame_idx,
                                   struct rp_case_result *r,
                                   double *psnr_sum_io,
                                   int *out_actual_is_p010)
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
    }

    int is_p010 = (expected_fmt == DIJUN_BENCH_FMT_P010) ? 1 : 0;
    if (bh && (bh->format == OH_NB_FMT_YCBCR_P010 || bh->format == OH_NB_FMT_YCRCB_P010)) {
        is_p010 = 1;
    } else if (bh && (bh->format == OH_NB_FMT_YCBCR_420_SP || bh->format == OH_NB_FMT_YCRCB_420_SP)) {
        is_p010 = 0;
    }
    if (out_actual_is_p010) *out_actual_is_p010 = is_p010;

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
        /* Prefer BufferHandle/Config height as canonical consumer UV offset;
         * only adjust if bh->height was smaller than logical height. */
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
            if (psnr_sum_io) *psnr_sum_io += pr.psnr_yuv_db;
            r->psnr_samples++;
        }
    }

    dijun_bench_lb_read_sync_end(&rsg);
    if (oh->nb_unmap) (void)oh->nb_unmap(nb);
    /* Borrowed OH_NativeBuffer from OH_NativeBuffer_FromNativeWindowBuffer: NEVER call nb_unref */
    return 0;
}

/* ============================================================================
 * Case 1: rp1_imgo_paced_720p_bframe_corrupt
 * 3-thread architecture:
 *   Thread A (feeder_thread): full-speed feed 120 AUs w/ B-frame display PTS,
 *     injecting corrupt truncated packets at AU 45 and AU 90.
 *   Thread B (OH_AVCodec callback thread): pushes output buffers into local
 *     hold FIFO without releasing.
 *   Thread C (render_thread): holds 8..12 decoded buffers in FIFO + 2 held
 *     ConsumerSurface buffers (driving HW owned to 10..14), pops 1 frame every
 *     40ms (25fps), checks PTS monotonicity/drift, scans bottom 15% every 5th
 *     frame, computes clean-region PSNR, and scans diag log for ext_buf_miss.
 * ============================================================================ */

struct rp1_shared_ctx {
    const struct dijun_ohos_media_api *oh;
    OH_AVCodec *dec;
    OH_NativeImage *consumer;
    struct rp_dec_async_ctx *async;
    const uint8_t *raw_bs;
    const struct dijun_bitstream_au_list *aus;
    const struct dijun_rp_pts_list *pts_list;
    const struct dijun_ref_baseline *ref;
    struct dijun_rp_pts_tracker *pts_tracker;
    struct rp_case_result *r;
    uint64_t deadline_ns;
    int      surf_listener_ok;
    double   psnr_sum;
    int      timed_out;
};

static void *rp1_feeder_thread_fn(void *arg)
{
    struct rp1_shared_ctx *s = (struct rp1_shared_ctx *)arg;
    size_t next_au = 0u;
    int eos_sent = 0;
    uint8_t *corrupt_buf = (uint8_t *)malloc(512u * 1024u);

    while (!eos_sent && dijun_bench_now_ns() < s->deadline_ns) {
        struct rp_buf_slot it;
        int got_in = 0;

        pthread_mutex_lock(&s->async->mu);
        if (s->async->has_err || s->async->stop_req) {
            pthread_mutex_unlock(&s->async->mu);
            break;
        }
        if (s->async->in_cnt > 0u) {
            it = s->async->in_q[s->async->in_head];
            s->async->in_head = (s->async->in_head + 1u) % DIJUN_RP_ASYNC_QCAP;
            s->async->in_cnt--;
            got_in = 1;
        } else {
            struct timespec ts;
            rp_make_realtime_deadline(&ts, 20u);
            (void)pthread_cond_timedwait(&s->async->cv, &s->async->mu, &ts);
        }
        pthread_mutex_unlock(&s->async->mu);

        if (!got_in) continue;

        if (next_au < s->aus->count) {
            const struct dijun_au_slice *au = &s->aus->items[next_au];
            int64_t pts_us = (next_au < s->pts_list->count)
                                 ? s->pts_list->items[next_au].pts_us
                                 : au->pts_us;
            int is_key = (next_au < s->pts_list->count)
                             ? s->pts_list->items[next_au].is_keyframe
                             : au->is_keyframe;

            const uint8_t *src_ptr = s->raw_bs + au->offset;
            size_t send_len = au->length;
            int is_corrupt_slot = ((next_au == 45u || next_au == 90u) && !is_key) ? 1 : 0;
            if (is_corrupt_slot && corrupt_buf && au->length <= 512u * 1024u) {
                size_t clen = 0u;
                if (dijun_rp_make_corrupt_packet(src_ptr, au->length, corrupt_buf,
                                                 512u * 1024u, &clen) == 0 && clen > 0u) {
                    src_ptr = corrupt_buf;
                    send_len = clen;
                    s->r->corrupt_injected++;
                }
            }

            uint8_t *dst = s->oh->buf_get_addr(it.buffer);
            int32_t cap_b = s->oh->buf_get_capacity ? s->oh->buf_get_capacity(it.buffer) : (int32_t)send_len;
            if (dst && cap_b >= (int32_t)send_len) {
                memcpy(dst, src_ptr, send_len);
                OH_AVCodecBufferAttr a = {
                    pts_us,
                    (int32_t)send_len,
                    0,
                    is_key ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : 0u
                };
                (void)s->oh->buf_set_attr(it.buffer, &a);
                (void)s->oh->vdec_push_in_buf(s->dec, it.index);
                s->r->in_frames++;
                next_au++;
            } else {
                pthread_mutex_lock(&s->async->mu);
                s->async->stop_req = 1;
                pthread_cond_broadcast(&s->async->cv);
                pthread_mutex_unlock(&s->async->mu);
                break;
            }
        } else {
            OH_AVCodecBufferAttr a = { 0, 0, 0, OH_AVCODEC_BUFFER_FLAGS_EOS };
            (void)s->oh->buf_set_attr(it.buffer, &a);
            (void)s->oh->vdec_push_in_buf(s->dec, it.index);
            eos_sent = 1;
        }
    }

    free(corrupt_buf);
    pthread_mutex_lock(&s->async->mu);
    s->async->feeder_done = 1;
    pthread_cond_broadcast(&s->async->cv);
    pthread_mutex_unlock(&s->async->mu);
    return NULL;
}

static void *rp1_render_thread_fn(void *arg)
{
    struct rp1_shared_ctx *s = (struct rp1_shared_ctx *)arg;
    const uint64_t frame_period_ns = 40000000ULL; /* 25fps = 40ms */
    const uint32_t prebuf_target = 10u;           /* Hold 8..12 frames in FIFO */
    const uint32_t hold_low_water = 8u;

    /* ConsumerSurface 2-frame hold ring (drives HW owned to 10..14 total) */
    OHNativeWindowBuffer *held_nwb[2] = { NULL, NULL };
    uint32_t held_nwb_cnt = 0u;

    /* 1. Pre-buffer decoded frames to depth 10 (up to 1.5s) */
    uint64_t prebuf_dl = dijun_bench_now_ns() + 1500000000ULL;
    if (prebuf_dl > s->deadline_ns) prebuf_dl = s->deadline_ns;
    pthread_mutex_lock(&s->async->mu);
    while (s->async->out_cnt < prebuf_target &&
           !s->async->out_eos_enqueued &&
           !s->async->has_err &&
           !s->async->stop_req &&
           dijun_bench_now_ns() < prebuf_dl) {
        struct timespec ts;
        rp_make_realtime_deadline(&ts, 20u);
        (void)pthread_cond_timedwait(&s->async->cv, &s->async->mu, &ts);
    }
    pthread_mutex_unlock(&s->async->mu);

    uint64_t t_first_render = 0ULL;
    uint64_t t_last_render = 0ULL;
    uint64_t next_tick_ns = dijun_bench_now_ns();
    int eos_rendered = 0;

    while (!eos_rendered && dijun_bench_now_ns() < s->deadline_ns) {
        /* Maintain 8..12 held depth while streaming (capped wait 250ms to prevent deadlock) */
        uint64_t refill_dl = dijun_bench_now_ns() + 250000000ULL;
        if (refill_dl > s->deadline_ns) refill_dl = s->deadline_ns;

        struct rp_buf_slot out_it;
        int got_out = 0;
        uint32_t depth_now = 0u;

        pthread_mutex_lock(&s->async->mu);
        while (!s->async->has_err && !s->async->stop_req) {
            int draining = (s->async->out_eos_enqueued || s->async->feeder_done) ? 1 : 0;
            if (s->async->out_cnt >= hold_low_water ||
                (draining && s->async->out_cnt > 0u) ||
                (s->async->out_cnt > 0u && dijun_bench_now_ns() >= refill_dl)) {
                depth_now = s->async->out_cnt;
                out_it = s->async->out_q[s->async->out_head];
                s->async->out_head = (s->async->out_head + 1u) % DIJUN_RP_ASYNC_QCAP;
                s->async->out_cnt--;
                got_out = 1;
                break;
            }
            if (dijun_bench_now_ns() >= s->deadline_ns) {
                s->timed_out = 1;
                break;
            }
            struct timespec ts;
            rp_make_realtime_deadline(&ts, 15u);
            (void)pthread_cond_timedwait(&s->async->cv, &s->async->mu, &ts);
        }
        int err_flag = s->async->has_err;
        pthread_mutex_unlock(&s->async->mu);

        if (err_flag || !got_out) break;

        if (depth_now > s->r->max_held_fifo) s->r->max_held_fifo = depth_now;
        if (depth_now + held_nwb_cnt > s->r->max_held_total) {
            s->r->max_held_total = depth_now + held_nwb_cnt;
        }

        int is_eos = (out_it.flags & OH_AVCODEC_BUFFER_FLAGS_EOS) ? 1 : 0;
        enum dijun_oh_out_kind kind = dijun_bench_classify_oh_dec_output(
            out_it.flags, OH_AVCODEC_BUFFER_FLAGS_EOS, out_it.size);

        if (!is_eos && kind == DIJUN_OH_OUT_FRAME) {
            /* Pace at 25fps (40ms per frame) */
            rp_sleep_until_mono_ns(next_tick_ns);
            uint64_t now_r = dijun_bench_now_ns();
            if (now_r > next_tick_ns + 120000000ULL) {
                next_tick_ns = now_r + frame_period_ns;
            } else {
                next_tick_ns += frame_period_ns;
            }

            dijun_rp_pts_tracker_record(s->pts_tracker, out_it.pts_us);
            OH_AVErrCode rerr = s->oh->vdec_render_out_buf(s->dec, out_it.index);
            s->r->out_frames++;
            if (rerr == OH_AV_ERR_OK) {
                s->r->rendered_frames++;
                uint64_t rts = dijun_bench_now_ns();
                if (t_first_render == 0ULL) t_first_render = rts;
                t_last_render = rts;
            } else {
                char msg[64];
                snprintf(msg, sizeof(msg), "render_out_buf_err(%d)", rerr);
                rp_append_reason(s->r->fail_reason, sizeof(s->r->fail_reason), msg);
            }

            /* Acquire newly rendered Surface frame (wait up to 200ms) */
            OHNativeWindowBuffer *nwb = NULL;
            int fence_fd = -1;
            uint64_t acq_dl = dijun_bench_now_ns() + 200000000ULL;
            while (dijun_bench_now_ns() < acq_dl) {
                if (s->oh->ni_acquire_buf(s->consumer, &nwb, &fence_fd) == 0 && nwb) {
                    break;
                }
                if (fence_fd >= 0) {
                    if (s->oh->nf_close) s->oh->nf_close(fence_fd);
                    else close(fence_fd);
                    fence_fd = -1;
                }
                if (s->surf_listener_ok) {
                    pthread_mutex_lock(&s->async->mu);
                    if (s->async->surf_frames_avail > 0u) {
                        s->async->surf_frames_avail--;
                    } else {
                        struct timespec ts;
                        rp_make_realtime_deadline(&ts, 15u);
                        (void)pthread_cond_timedwait(&s->async->cv, &s->async->mu, &ts);
                    }
                    pthread_mutex_unlock(&s->async->mu);
                } else {
                    struct timespec sl = { 0, 2000000L };
                    (void)nanosleep(&sl, NULL);
                }
            }

            if (nwb) {
                s->r->acquired_frames++;
                if (fence_fd >= 0) {
                    if (s->oh->nf_wait) (void)s->oh->nf_wait(fence_fd, 500u);
                    if (s->oh->nf_close) s->oh->nf_close(fence_fd);
                    else close(fence_fd);
                }
                /* Every 5th rendered frame: scan bottom 15% and compute clean-zone PSNR */
                uint32_t ridx = s->r->rendered_frames - 1u;
                if ((ridx % 5u) == 0u) {
                    int32_t disp_fidx = (int32_t)((out_it.pts_us + 20000LL) / 40000LL);
                    /* Clean zones avoid the GOPs affected by corrupt AU 45 & AU 90 */
                    int in_clean_gop = (disp_fidx >= 0 && disp_fidx <= 38) ||
                                       (disp_fidx >= 54 && disp_fidx <= 84) ||
                                       (disp_fidx >= 104 && disp_fidx < 120);
                    (void)rp_inspect_consumer_nwb(s->oh, nwb, 1280u, 720u,
                                                  DIJUN_BENCH_FMT_NV12, 720,
                                                  in_clean_gop ? s->ref : NULL,
                                                  in_clean_gop ? disp_fidx : -1,
                                                  s->r, &s->psnr_sum, NULL);
                }

                /* Intentionally retain 2 frames on OH_NativeImage side before releasing oldest */
                if (held_nwb_cnt < 2u) {
                    held_nwb[held_nwb_cnt++] = nwb;
                } else {
                    (void)s->oh->ni_release_buf(s->consumer, held_nwb[0], -1);
                    held_nwb[0] = held_nwb[1];
                    held_nwb[1] = nwb;
                }
                if (depth_now + held_nwb_cnt > s->r->max_held_total) {
                    s->r->max_held_total = depth_now + held_nwb_cnt;
                }
            }
        } else {
            (void)s->oh->vdec_free_out_buf(s->dec, out_it.index);
        }

        if (is_eos) eos_rendered = 1;
    }

    if (!eos_rendered && dijun_bench_now_ns() >= s->deadline_ns) {
        s->timed_out = 1;
    }

    /* Release held ConsumerSurface buffers and any remaining decoded FIFO entries */
    for (uint32_t i = 0u; i < held_nwb_cnt; i++) {
        if (held_nwb[i]) {
            (void)s->oh->ni_release_buf(s->consumer, held_nwb[i], -1);
            held_nwb[i] = NULL;
        }
    }
    pthread_mutex_lock(&s->async->mu);
    while (s->async->out_cnt > 0u) {
        struct rp_buf_slot rem = s->async->out_q[s->async->out_head];
        s->async->out_head = (s->async->out_head + 1u) % DIJUN_RP_ASYNC_QCAP;
        s->async->out_cnt--;
        pthread_mutex_unlock(&s->async->mu);
        (void)s->oh->vdec_free_out_buf(s->dec, rem.index);
        pthread_mutex_lock(&s->async->mu);
    }
    pthread_mutex_unlock(&s->async->mu);

    if (s->r->rendered_frames >= 2u && t_last_render > t_first_render) {
        double span_s = (double)(t_last_render - t_first_render) / 1e9;
        if (span_s > 0.0) {
            s->r->steady_fps = (double)(s->r->rendered_frames - 1u) / span_s;
        }
    }
    return NULL;
}

void rp_run_case_1_imgo_paced(const struct dijun_rp_run_opts *opts,
                              const struct dijun_ohos_media_api *oh,
                              struct rp_case_result *r)
{
    memset(r, 0, sizeof(*r));
    snprintf(r->case_id, sizeof(r->case_id), "rp1_imgo_paced_720p_bframe_corrupt");
    snprintf(r->codec, sizeof(r->codec), "h264");
    r->width = 1280u;
    r->height = 720u;
    r->bit_depth = 8u;
    r->fd_before = dijun_bench_count_open_fds();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);

    if (!oh || !oh->core_ready || !oh->surface_ready || !oh->native_image_ready) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "ohos_media_or_surface_api_unavailable");
        goto finish;
    }

    OH_AVCapability *cap = oh->get_cap_by_cat(oh->mime_avc, false, OH_AVCODEC_CAT_HARDWARE);
    if (!cap || !oh->cap_is_hw(cap)) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "no_hw_avc_decoder_cap");
        goto finish;
    }
    const char *cname = oh->cap_get_name(cap);
    snprintf(r->component_name, sizeof(r->component_name), "%s", cname ? cname : "");

    char bs_path[512], pts_path[512], ref_path[512];
    snprintf(bs_path, sizeof(bs_path), "%s/rp1_imgo_720p_h264_bframe.h264", opts->streams_dir);
    snprintf(pts_path, sizeof(pts_path), "%s/rp1_imgo_720p_h264_bframe.pts", opts->streams_dir);
    snprintf(ref_path, sizeof(ref_path), "%s/rp1_imgo_720p_h264_bframe.ref", opts->streams_dir);

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    struct dijun_bitstream_au_list aus;
    struct dijun_rp_pts_list pts_list;
    struct dijun_ref_baseline ref;
    memset(&aus, 0, sizeof(aus));
    memset(&pts_list, 0, sizeof(pts_list));
    memset(&ref, 0, sizeof(ref));

    if (dijun_bench_read_entire_file(bs_path, &raw, &raw_len) != 0 ||
        dijun_bench_parse_annexb(raw, raw_len, DIJUN_BENCH_CODEC_AVC, 25u, &aus) != 0) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "load_or_parse_rp1_h264_failed");
        goto cleanup_mem;
    }
    if (dijun_rp_load_pts_file(pts_path, &pts_list) != 0) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "load_rp1_pts_failed");
        goto cleanup_mem;
    }
    (void)dijun_bench_load_ref_file(ref_path, &ref);

    int64_t *expected_pts = (int64_t *)calloc(pts_list.count + 1u, sizeof(int64_t));
    if (!expected_pts) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "oom_expected_pts");
        goto cleanup_mem;
    }
    for (size_t i = 0u; i < pts_list.count; i++) expected_pts[i] = pts_list.items[i].pts_us;

    struct dijun_rp_pts_tracker pts_tr;
    dijun_rp_pts_tracker_init(&pts_tr, expected_pts, pts_list.count);

    OH_AVCodec *dec = oh->vdec_create_by_name(cname);
    if (!dec) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "vdec_create_by_name_failed");
        free(expected_pts);
        goto cleanup_mem;
    }

    struct rp_dec_async_ctx async;
    rp_async_init(&async, oh);
    OH_NativeImage *consumer = NULL;
    OHNativeWindow *win = NULL;
    int dec_started = 0;
    int surf_listener_ok = 0;

    OH_AVCodecCallback cb = {
        rp_cb_on_error, rp_cb_on_stream_changed, rp_cb_on_need_input, rp_cb_on_new_output
    };
    if (oh->vdec_register_cb(dec, cb, &async) != OH_AV_ERR_OK) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "vdec_register_cb_failed");
        goto cleanup_dec;
    }

    OH_AVFormat *fmt = oh->format_create();
    if (!fmt) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "format_create_failed");
        goto cleanup_dec;
    }
    (void)oh->format_set_int(fmt, oh->key_width, 1280);
    (void)oh->format_set_int(fmt, oh->key_height, 720);
    (void)oh->format_set_double(fmt, oh->key_frame_rate, 25.0);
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
    if (oh->cs_set_def_size) (void)oh->cs_set_def_size(consumer, 1280, 720);
    uint64_t surf_usage = OH_NB_USAGE_CPU_READ_OFTEN | OH_NB_USAGE_MEM_DMA | OH_NB_USAGE_HW_RENDER;
    if (oh->cs_set_def_usage) (void)oh->cs_set_def_usage(consumer, surf_usage);
    if (oh->ni_set_listener) {
        OH_OnFrameAvailableListener l = { &async, rp_cb_on_surf_avail };
        if (oh->ni_set_listener(consumer, l) == 0) surf_listener_ok = 1;
    }
    win = oh->ni_acquire_win(consumer);
    if (!win) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "ni_acquire_win_failed");
        goto cleanup_dec;
    }
    if (oh->nw_handle_opt) {
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_BUFFER_GEOMETRY, 1280, 720);
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_USAGE, surf_usage);
    }
    err = oh->vdec_set_surface(dec, win);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_set_surface_failed(%d)", err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto cleanup_dec;
    }

    struct dijun_rp_diag_cursor diag_cur;
    const char *pref_diag = (opts->diag_log_path && opts->diag_log_path[0] &&
                             strcmp(opts->diag_log_path, "/data/vendor/vpu_bridge_diag.log") != 0)
                                ? opts->diag_log_path
                                : DIJUN_RP_DEFAULT_DIAG_HOST;
    dijun_rp_diag_cursor_begin(pref_diag, opts->diag_log_path, &diag_cur);

    if (oh->vdec_prepare) (void)oh->vdec_prepare(dec);
    err = oh->vdec_start(dec);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_start_failed(%d)", err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto cleanup_dec;
    }
    dec_started = 1;

    uint64_t t0 = dijun_bench_now_ns();
    struct rp1_shared_ctx shared;
    memset(&shared, 0, sizeof(shared));
    shared.oh = oh;
    shared.dec = dec;
    shared.consumer = consumer;
    shared.async = &async;
    shared.raw_bs = raw;
    shared.aus = &aus;
    shared.pts_list = &pts_list;
    shared.ref = &ref;
    shared.pts_tracker = &pts_tr;
    shared.r = r;
    shared.deadline_ns = t0 + 11800000000ULL; /* Hard 11.8s wall cap (< 12s) */
    shared.surf_listener_ok = surf_listener_ok;

    pthread_t th_feed, th_rend;
    int feed_ok = (pthread_create(&th_feed, NULL, rp1_feeder_thread_fn, &shared) == 0);
    int rend_ok = (pthread_create(&th_rend, NULL, rp1_render_thread_fn, &shared) == 0);
    if (feed_ok) (void)pthread_join(th_feed, NULL);
    if (rend_ok) (void)pthread_join(th_rend, NULL);

    uint64_t t1 = dijun_bench_now_ns();
    r->wall_ms = (double)(t1 - t0) / 1e6;
    dijun_rp_diag_cursor_finish(&diag_cur, r->wall_ms / 1000.0, &r->diag_miss);
    rp_query_out_desc(oh, dec, &async, r);

    pthread_mutex_lock(&async.mu);
    r->async_err_count = async.err_count;
    r->last_async_err = async.last_err;
    r->reconfig_cnt = async.reconfig_cnt;
    pthread_mutex_unlock(&async.mu);

    r->pts_monotonic_violations = pts_tr.monotonic_violations;
    r->pts_max_err_ms = (double)pts_tr.max_abs_err_us / 1000.0;
    if (r->psnr_samples > 0u) r->avg_psnr_db = shared.psnr_sum / (double)r->psnr_samples;

    /* Evaluate strict rp1 acceptance criteria */
    if (!feed_ok || !rend_ok) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "pthread_create_failed");
    }
    if (shared.timed_out || r->wall_ms >= 12000.0) {
        char m[80];
        snprintf(m, sizeof(m), "timeout_or_wall_exceeded(wall=%.1fms,to=%d)", r->wall_ms, shared.timed_out);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->async_err_count > 0u) {
        char m[64];
        snprintf(m, sizeof(m), "async_err=%u(last=0x%08x)", r->async_err_count, (unsigned int)r->last_async_err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->rendered_frames < 105u) {
        char m[64];
        snprintf(m, sizeof(m), "rendered_frames=%u<105", r->rendered_frames);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->steady_fps < 23.0) {
        char m[64];
        snprintf(m, sizeof(m), "steady_fps=%.2f<23.0", r->steady_fps);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->diag_miss.readable && r->diag_miss.miss_per_sec > 5.0) {
        char m[80];
        snprintf(m, sizeof(m), "ext_buf_miss=%.2f/s>5.0/s(cnt=%u,lines=%u)",
                 r->diag_miss.miss_per_sec, r->diag_miss.miss_count, r->diag_miss.miss_lines);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->pts_monotonic_violations > 0u || r->pts_max_err_ms >= 5.0) {
        char m[80];
        snprintf(m, sizeof(m), "pts_bad(mono_viol=%u,max_err=%.2fms)",
                 r->pts_monotonic_violations, r->pts_max_err_ms);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->bottom15_frames_checked == 0u || r->max_bottom15_zero_pct >= 1.0) {
        char m[80];
        snprintf(m, sizeof(m), "bottom15_green_band=%.3f%%(chk=%u)",
                 r->max_bottom15_zero_pct, r->bottom15_frames_checked);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (!r->bh_captured || r->bh_height != (int32_t)r->height) {
        char m[64];
        snprintf(m, sizeof(m), "bh_height_mismatch(got=%d,exp=%u,cap=%d)",
                 r->bh_height, r->height, r->bh_captured);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }

cleanup_dec:
    if (dec_started && oh->vdec_stop) (void)oh->vdec_stop(dec);
    if (oh->vdec_destroy) (void)oh->vdec_destroy(dec);
    /* Borrowed OHNativeWindow from OH_NativeImage_AcquireNativeWindow (no IncStrongRef):
     * NEVER call nw_destroy; OH_NativeImage_Destroy calls DestoryNativeWindow internally. */
    win = NULL;
    if (consumer) {
        rp_drain_all_consumer_bufs(oh, consumer);
        if (oh->ni_unset_listener) (void)oh->ni_unset_listener(consumer);
        oh->ni_destroy(&consumer);
    }
    rp_async_destroy(&async);
    free(expected_pts);
cleanup_mem:
    dijun_bench_free_ref_file(&ref);
    dijun_rp_free_pts_list(&pts_list);
    dijun_bench_free_au_list(&aus);
    free(raw);
finish:
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    r->vpu_irq_delta = (r->vpu_irq_after >= r->vpu_irq_before) ? (r->vpu_irq_after - r->vpu_irq_before) : 0ULL;
    r->fd_after = dijun_bench_count_open_fds();
    r->fd_delta = (r->fd_before >= 0 && r->fd_after >= 0) ? (r->fd_after - r->fd_before) : 0;
    if (r->fd_delta != 0) {
        char m[48];
        snprintf(m, sizeof(m), "fd_leak(%d)", r->fd_delta);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    r->passed = (r->fail_reason[0] == '\0') ? 1 : 0;
    rp_print_case_summary(r);
}

/* ============================================================================
 * Case 2: rp2_widescreen_1280x536_surf
 * Non-16 aligned 1280x536 (536 % 16 == 8) H.264 High Profile w/ B-frames.
 * Strict checks: onError==0, 60/60 rendered, full 0..535 PSNR >= 40dB,
 * bottom 15% (456..535) green_band_pct == 0%, BufferHandle + PIC_HEIGHT report.
 * ============================================================================ */

void rp_run_case_2_widescreen_536(const struct dijun_rp_run_opts *opts,
                                  const struct dijun_ohos_media_api *oh,
                                  struct rp_case_result *r)
{
    memset(r, 0, sizeof(*r));
    snprintf(r->case_id, sizeof(r->case_id), "rp2_widescreen_1280x536_surf");
    snprintf(r->codec, sizeof(r->codec), "h264");
    r->width = 1280u;
    r->height = 536u;
    r->bit_depth = 8u;
    r->fd_before = dijun_bench_count_open_fds();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);

    if (!oh || !oh->core_ready || !oh->surface_ready || !oh->native_image_ready) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "ohos_media_or_surface_api_unavailable");
        goto finish;
    }

    OH_AVCapability *cap = oh->get_cap_by_cat(oh->mime_avc, false, OH_AVCODEC_CAT_HARDWARE);
    if (!cap || !oh->cap_is_hw(cap)) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "no_hw_avc_decoder_cap");
        goto finish;
    }
    const char *cname = oh->cap_get_name(cap);
    snprintf(r->component_name, sizeof(r->component_name), "%s", cname ? cname : "");

    char bs_path[512], pts_path[512], ref_path[512];
    snprintf(bs_path, sizeof(bs_path), "%s/rp2_widescreen_1280x536_h264.h264", opts->streams_dir);
    snprintf(pts_path, sizeof(pts_path), "%s/rp2_widescreen_1280x536_h264.pts", opts->streams_dir);
    snprintf(ref_path, sizeof(ref_path), "%s/rp2_widescreen_1280x536_h264.ref", opts->streams_dir);

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    struct dijun_bitstream_au_list aus;
    struct dijun_rp_pts_list pts_list;
    struct dijun_ref_baseline ref;
    memset(&aus, 0, sizeof(aus));
    memset(&pts_list, 0, sizeof(pts_list));
    memset(&ref, 0, sizeof(ref));

    if (dijun_bench_read_entire_file(bs_path, &raw, &raw_len) != 0 ||
        dijun_bench_parse_annexb(raw, raw_len, DIJUN_BENCH_CODEC_AVC, 25u, &aus) != 0) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "load_or_parse_rp2_h264_failed");
        goto cleanup_mem;
    }
    (void)dijun_rp_load_pts_file(pts_path, &pts_list);
    if (dijun_bench_load_ref_file(ref_path, &ref) != 0) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "load_rp2_ref_failed");
        goto cleanup_mem;
    }

    OH_AVCodec *dec = oh->vdec_create_by_name(cname);
    if (!dec) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "vdec_create_by_name_failed");
        goto cleanup_mem;
    }

    struct rp_dec_async_ctx async;
    rp_async_init(&async, oh);
    OH_NativeImage *consumer = NULL;
    OHNativeWindow *win = NULL;
    int dec_started = 0;
    int surf_listener_ok = 0;

    OH_AVCodecCallback cb = {
        rp_cb_on_error, rp_cb_on_stream_changed, rp_cb_on_need_input, rp_cb_on_new_output
    };
    if (oh->vdec_register_cb(dec, cb, &async) != OH_AV_ERR_OK) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "vdec_register_cb_failed");
        goto cleanup_dec;
    }

    OH_AVFormat *fmt = oh->format_create();
    if (!fmt) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "format_create_failed");
        goto cleanup_dec;
    }
    (void)oh->format_set_int(fmt, oh->key_width, 1280);
    (void)oh->format_set_int(fmt, oh->key_height, 536);
    (void)oh->format_set_double(fmt, oh->key_frame_rate, 25.0);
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
    if (oh->cs_set_def_size) (void)oh->cs_set_def_size(consumer, 1280, 536);
    uint64_t surf_usage = OH_NB_USAGE_CPU_READ_OFTEN | OH_NB_USAGE_MEM_DMA | OH_NB_USAGE_HW_RENDER;
    if (oh->cs_set_def_usage) (void)oh->cs_set_def_usage(consumer, surf_usage);
    if (oh->ni_set_listener) {
        OH_OnFrameAvailableListener l = { &async, rp_cb_on_surf_avail };
        if (oh->ni_set_listener(consumer, l) == 0) surf_listener_ok = 1;
    }
    win = oh->ni_acquire_win(consumer);
    if (!win) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "ni_acquire_win_failed");
        goto cleanup_dec;
    }
    if (oh->nw_handle_opt) {
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_BUFFER_GEOMETRY, 1280, 536);
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_USAGE, surf_usage);
    }
    err = oh->vdec_set_surface(dec, win);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_set_surface_failed(%d)", err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto cleanup_dec;
    }

    if (oh->vdec_prepare) (void)oh->vdec_prepare(dec);
    err = oh->vdec_start(dec);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_start_failed(%d)", err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto cleanup_dec;
    }
    dec_started = 1;

    uint64_t t0 = dijun_bench_now_ns();
    uint64_t deadline = t0 + 15000000000ULL;
    size_t next_au = 0u;
    int eos_sent = 0, eos_received = 0;
    double psnr_sum = 0.0;

    while (!eos_received && dijun_bench_now_ns() < deadline) {
        struct rp_buf_slot it;
        int got_in = 0, got_out = 0;

        pthread_mutex_lock(&async.mu);
        if (async.has_err) {
            pthread_mutex_unlock(&async.mu);
            break;
        } else if (async.out_cnt > 0u) {
            it = async.out_q[async.out_head];
            async.out_head = (async.out_head + 1u) % DIJUN_RP_ASYNC_QCAP;
            async.out_cnt--;
            got_out = 1;
        } else if (async.in_cnt > 0u && !eos_sent) {
            it = async.in_q[async.in_head];
            async.in_head = (async.in_head + 1u) % DIJUN_RP_ASYNC_QCAP;
            async.in_cnt--;
            got_in = 1;
        } else {
            struct timespec ts;
            rp_make_realtime_deadline(&ts, 15u);
            (void)pthread_cond_timedwait(&async.cv, &async.mu, &ts);
        }
        pthread_mutex_unlock(&async.mu);

        if (got_in) {
            if (next_au < aus.count) {
                const struct dijun_au_slice *au = &aus.items[next_au];
                int64_t pts_us = (next_au < pts_list.count) ? pts_list.items[next_au].pts_us : au->pts_us;
                int is_key = (next_au < pts_list.count) ? pts_list.items[next_au].is_keyframe : au->is_keyframe;
                uint8_t *dst = oh->buf_get_addr(it.buffer);
                int32_t cap_b = oh->buf_get_capacity ? oh->buf_get_capacity(it.buffer) : (int32_t)au->length;
                if (dst && cap_b >= (int32_t)au->length) {
                    memcpy(dst, raw + au->offset, au->length);
                    OH_AVCodecBufferAttr a = {
                        pts_us, (int32_t)au->length, 0,
                        is_key ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : 0u
                    };
                    (void)oh->buf_set_attr(it.buffer, &a);
                    (void)oh->vdec_push_in_buf(dec, it.index);
                    r->in_frames++;
                    next_au++;
                } else {
                    rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "input_avbuf_too_small");
                    break;
                }
            } else {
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
                r->out_frames++;
                OH_AVErrCode rerr = oh->vdec_render_out_buf(dec, it.index);
                if (rerr == OH_AV_ERR_OK) {
                    r->rendered_frames++;
                } else {
                    char m[64];
                    snprintf(m, sizeof(m), "render_out_buf_err(%d)", rerr);
                    rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
                }

                /* Acquire and inspect EVERY frame (60/60) for bottom 15% + ref PSNR */
                OHNativeWindowBuffer *nwb = NULL;
                int ffd = -1;
                uint64_t adl = dijun_bench_now_ns() + 500000000ULL;
                while (dijun_bench_now_ns() < adl) {
                    if (oh->ni_acquire_buf(consumer, &nwb, &ffd) == 0 && nwb) break;
                    if (ffd >= 0) {
                        if (oh->nf_close) oh->nf_close(ffd);
                        else close(ffd);
                        ffd = -1;
                    }
                    if (surf_listener_ok) {
                        pthread_mutex_lock(&async.mu);
                        if (async.surf_frames_avail > 0u) async.surf_frames_avail--;
                        else {
                            struct timespec ts;
                            rp_make_realtime_deadline(&ts, 15u);
                            (void)pthread_cond_timedwait(&async.cv, &async.mu, &ts);
                        }
                        pthread_mutex_unlock(&async.mu);
                    } else {
                        struct timespec sl = { 0, 2000000L };
                        (void)nanosleep(&sl, NULL);
                    }
                }
                if (nwb) {
                    r->acquired_frames++;
                    if (ffd >= 0) {
                        if (oh->nf_wait) (void)oh->nf_wait(ffd, 1000u);
                        if (oh->nf_close) oh->nf_close(ffd);
                        else close(ffd);
                    }
                    int32_t disp_fidx = (int32_t)((it.pts_us + 20000LL) / 40000LL);
                    (void)rp_inspect_consumer_nwb(oh, nwb, 1280u, 536u, DIJUN_BENCH_FMT_NV12,
                                                  async.slice_height, &ref, disp_fidx,
                                                  r, &psnr_sum, NULL);
                    (void)oh->ni_release_buf(consumer, nwb, -1);
                }
            } else {
                (void)oh->vdec_free_out_buf(dec, it.index);
            }
            if (is_eos) eos_received = 1;
        }
    }

    uint64_t t1 = dijun_bench_now_ns();
    r->wall_ms = (double)(t1 - t0) / 1e6;
    if (r->wall_ms > 0.0 && r->rendered_frames > 0u) {
        r->steady_fps = (double)r->rendered_frames * 1000.0 / r->wall_ms;
    }
    rp_query_out_desc(oh, dec, &async, r);

    pthread_mutex_lock(&async.mu);
    r->async_err_count = async.err_count;
    r->last_async_err = async.last_err;
    r->reconfig_cnt = async.reconfig_cnt;
    pthread_mutex_unlock(&async.mu);

    if (r->psnr_samples > 0u) r->avg_psnr_db = psnr_sum / (double)r->psnr_samples;

    if (r->async_err_count > 0u) {
        char m[64];
        snprintf(m, sizeof(m), "async_err=%u(last=0x%08x)", r->async_err_count, (unsigned int)r->last_async_err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->rendered_frames != 60u || r->acquired_frames != 60u) {
        char m[64];
        snprintf(m, sizeof(m), "frames_mismatch(rend=%u,acq=%u!=60)", r->rendered_frames, r->acquired_frames);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->psnr_samples == 0u || r->min_psnr_clean < 40.0) {
        char m[64];
        snprintf(m, sizeof(m), "psnr=%.2fdB<40.0dB(n=%u)", r->min_psnr_clean, r->psnr_samples);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->bottom15_frames_checked < 60u || r->bottom15_zero_pixels_max > 0ULL) {
        char m[80];
        snprintf(m, sizeof(m), "bottom15_not_zero(pct=%.4f%%,max_px=%llu,chk=%u)",
                 r->max_bottom15_zero_pct, (unsigned long long)r->bottom15_zero_pixels_max,
                 r->bottom15_frames_checked);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (!r->bh_captured || r->bh_height != (int32_t)r->height) {
        char m[64];
        snprintf(m, sizeof(m), "bh_height_mismatch(got=%d,exp=%u,cap=%d)",
                 r->bh_height, r->height, r->bh_captured);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }

cleanup_dec:
    if (dec_started && oh->vdec_stop) (void)oh->vdec_stop(dec);
    if (oh->vdec_destroy) (void)oh->vdec_destroy(dec);
    /* Borrowed OHNativeWindow from OH_NativeImage_AcquireNativeWindow (no IncStrongRef):
     * NEVER call nw_destroy; OH_NativeImage_Destroy calls DestoryNativeWindow internally. */
    win = NULL;
    if (consumer) {
        rp_drain_all_consumer_bufs(oh, consumer);
        if (oh->ni_unset_listener) (void)oh->ni_unset_listener(consumer);
        oh->ni_destroy(&consumer);
    }
    rp_async_destroy(&async);
cleanup_mem:
    dijun_bench_free_ref_file(&ref);
    dijun_rp_free_pts_list(&pts_list);
    dijun_bench_free_au_list(&aus);
    free(raw);
finish:
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    r->vpu_irq_delta = (r->vpu_irq_after >= r->vpu_irq_before) ? (r->vpu_irq_after - r->vpu_irq_before) : 0ULL;
    r->fd_after = dijun_bench_count_open_fds();
    r->fd_delta = (r->fd_before >= 0 && r->fd_after >= 0) ? (r->fd_after - r->fd_before) : 0;
    if (r->fd_delta != 0) {
        char m[48];
        snprintf(m, sizeof(m), "fd_leak(%d)", r->fd_delta);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    r->passed = (r->fail_reason[0] == '\0') ? 1 : 0;
    rp_print_case_summary(r);
}

/* ============================================================================
 * Case 3a & 3b: rp3a_aimax_1920x804_10bit_annexb & rp3b_aimax_1920x804_10bit_hvcc
 * CRITICAL: Configure decoder intentionally as default 8-bit NV12 (NEVER pass
 * P010 upfront!), send standalone CODEC_DATA first (Annex-B VPS+SPS+PPS or
 * ISO 14496-15 hvcC with byte[0]==0x01), then feed 60 10-bit frames.
 * Verify onError==0, onStreamChanged upgrades to P010, >=58/60 valid frames,
 * 10-bit non-zero Y/UV & bottom15 < 1.0%, fd_delta==0.
 * ============================================================================ */

void rp_run_case_3_aimax_10bit(const struct dijun_rp_run_opts *opts,
                               const struct dijun_ohos_media_api *oh,
                               int is_hvcc,
                               struct rp_case_result *r)
{
    memset(r, 0, sizeof(*r));
    snprintf(r->case_id, sizeof(r->case_id), "%s",
             is_hvcc ? "rp3b_aimax_1920x804_10bit_hvcc" : "rp3a_aimax_1920x804_10bit_annexb");
    snprintf(r->codec, sizeof(r->codec), "hevc10");
    r->width = 1920u;
    r->height = 804u;
    r->bit_depth = 10u;
    r->hvcc_mode = is_hvcc ? 1 : 0;
    r->fd_before = dijun_bench_count_open_fds();
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_before, NULL);

    if (!oh || !oh->core_ready || !oh->surface_ready || !oh->native_image_ready) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "ohos_media_or_surface_api_unavailable");
        goto finish;
    }

    OH_AVCapability *cap = oh->get_cap_by_cat(oh->mime_hevc, false, OH_AVCODEC_CAT_HARDWARE);
    if (!cap || !oh->cap_is_hw(cap)) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "no_hw_hevc_decoder_cap");
        goto finish;
    }
    const char *cname = oh->cap_get_name(cap);
    snprintf(r->component_name, sizeof(r->component_name), "%s", cname ? cname : "");

    char bs_path[512], hvcc_path[512], pts_path[512], ref_path[512];
    snprintf(bs_path, sizeof(bs_path), "%s/rp3_aimax_1920x804_hevc10.h265", opts->streams_dir);
    snprintf(hvcc_path, sizeof(hvcc_path), "%s/rp3_aimax_1920x804_hevc10.hvcc", opts->streams_dir);
    snprintf(pts_path, sizeof(pts_path), "%s/rp3_aimax_1920x804_hevc10.pts", opts->streams_dir);
    snprintf(ref_path, sizeof(ref_path), "%s/rp3_aimax_1920x804_hevc10.ref", opts->streams_dir);

    uint8_t *raw = NULL;
    size_t raw_len = 0u;
    struct dijun_bitstream_au_list aus;
    struct dijun_rp_hvcc_pack hvcc_pack;
    struct dijun_rp_pts_list pts_list;
    struct dijun_ref_baseline ref;
    memset(&aus, 0, sizeof(aus));
    memset(&hvcc_pack, 0, sizeof(hvcc_pack));
    memset(&pts_list, 0, sizeof(pts_list));
    memset(&ref, 0, sizeof(ref));

    const uint8_t *cfg_bytes = NULL;
    size_t cfg_len = 0u;
    size_t total_aus = 0u;

    if (is_hvcc) {
        if (dijun_rp_load_hvcc_pack(hvcc_path, &hvcc_pack) != 0 ||
            !hvcc_pack.hvcc_record || hvcc_pack.hvcc_record[0] != 0x01u) {
            rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "load_rp3_hvcc_pack_failed");
            goto cleanup_mem;
        }
        cfg_bytes = hvcc_pack.hvcc_record;
        cfg_len = hvcc_pack.hvcc_len;
        total_aus = hvcc_pack.sample_count;
        r->hvcc_first_byte = hvcc_pack.hvcc_record[0];
        r->hvcc_record_bytes = (uint32_t)hvcc_pack.hvcc_len;
    } else {
        if (dijun_bench_read_entire_file(bs_path, &raw, &raw_len) != 0 ||
            dijun_bench_parse_annexb(raw, raw_len, DIJUN_BENCH_CODEC_HEVC, 24u, &aus) != 0 ||
            !aus.codec_cfg || aus.codec_cfg_len == 0u) {
            rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "load_or_parse_rp3_h265_failed");
            goto cleanup_mem;
        }
        (void)dijun_rp_load_pts_file(pts_path, &pts_list);
        cfg_bytes = aus.codec_cfg;
        cfg_len = aus.codec_cfg_len;
        total_aus = aus.count;
    }
    (void)dijun_bench_load_ref_file(ref_path, &ref);

    OH_AVCodec *dec = oh->vdec_create_by_name(cname);
    if (!dec) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "vdec_create_by_name_failed");
        goto cleanup_mem;
    }

    struct rp_dec_async_ctx async;
    rp_async_init(&async, oh);
    OH_NativeImage *consumer = NULL;
    OHNativeWindow *win = NULL;
    int dec_started = 0;
    int surf_listener_ok = 0;

    OH_AVCodecCallback cb = {
        rp_cb_on_error, rp_cb_on_stream_changed, rp_cb_on_need_input, rp_cb_on_new_output
    };
    if (oh->vdec_register_cb(dec, cb, &async) != OH_AV_ERR_OK) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "vdec_register_cb_failed");
        goto cleanup_dec;
    }

    /* INTENTIONALLY configure as default 8-bit NV12 (DO NOT pre-pass P010!) */
    OH_AVFormat *fmt = oh->format_create();
    if (!fmt) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "format_create_failed");
        goto cleanup_dec;
    }
    (void)oh->format_set_int(fmt, oh->key_width, 1920);
    (void)oh->format_set_int(fmt, oh->key_height, 804);
    (void)oh->format_set_double(fmt, oh->key_frame_rate, 24.0);
    (void)oh->format_set_int(fmt, oh->key_pixel_format, OH_AV_PIXEL_FORMAT_NV12);
    OH_AVErrCode err = oh->vdec_configure(dec, fmt);
    oh->format_destroy(fmt);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_configure_nv12_failed(%d)", err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto cleanup_dec;
    }

    consumer = oh->cs_create();
    if (!consumer) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "cs_create_failed");
        goto cleanup_dec;
    }
    if (oh->cs_set_def_size) (void)oh->cs_set_def_size(consumer, 1920, 804);
    uint64_t surf_usage = OH_NB_USAGE_CPU_READ_OFTEN | OH_NB_USAGE_MEM_DMA | OH_NB_USAGE_HW_RENDER;
    if (oh->cs_set_def_usage) (void)oh->cs_set_def_usage(consumer, surf_usage);
    if (oh->ni_set_listener) {
        OH_OnFrameAvailableListener l = { &async, rp_cb_on_surf_avail };
        if (oh->ni_set_listener(consumer, l) == 0) surf_listener_ok = 1;
    }
    win = oh->ni_acquire_win(consumer);
    if (!win) {
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "ni_acquire_win_failed");
        goto cleanup_dec;
    }
    if (oh->nw_handle_opt) {
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_BUFFER_GEOMETRY, 1920, 804);
        (void)oh->nw_handle_opt(win, OH_NW_OP_SET_USAGE, surf_usage);
        /* Deliberately do NOT call SET_FORMAT P010 upfront; let onStreamChanged upgrade it */
    }
    err = oh->vdec_set_surface(dec, win);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_set_surface_failed(%d)", err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto cleanup_dec;
    }

    if (oh->vdec_prepare) (void)oh->vdec_prepare(dec);
    err = oh->vdec_start(dec);
    if (err != OH_AV_ERR_OK) {
        char m[64];
        snprintf(m, sizeof(m), "vdec_start_failed(%d)", err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
        goto cleanup_dec;
    }
    dec_started = 1;

    uint64_t t0 = dijun_bench_now_ns();
    uint64_t deadline = t0 + 18000000000ULL;
    int cfg_sent = 0;
    size_t next_au = 0u;
    int eos_sent = 0, eos_received = 0;
    int seen_p010_bh = 0;
    double psnr_sum = 0.0;

    while (!eos_received && dijun_bench_now_ns() < deadline) {
        struct rp_buf_slot it;
        int got_in = 0, got_out = 0;

        pthread_mutex_lock(&async.mu);
        if (async.has_err) {
            pthread_mutex_unlock(&async.mu);
            break;
        } else if (async.out_cnt > 0u) {
            it = async.out_q[async.out_head];
            async.out_head = (async.out_head + 1u) % DIJUN_RP_ASYNC_QCAP;
            async.out_cnt--;
            got_out = 1;
        } else if (async.in_cnt > 0u && !eos_sent) {
            it = async.in_q[async.in_head];
            async.in_head = (async.in_head + 1u) % DIJUN_RP_ASYNC_QCAP;
            async.in_cnt--;
            got_in = 1;
        } else {
            struct timespec ts;
            rp_make_realtime_deadline(&ts, 15u);
            (void)pthread_cond_timedwait(&async.cv, &async.mu, &ts);
        }
        pthread_mutex_unlock(&async.mu);

        if (got_in) {
            uint8_t *dst = oh->buf_get_addr(it.buffer);
            int32_t cap_b = oh->buf_get_capacity ? oh->buf_get_capacity(it.buffer) : 0;
            if (!cfg_sent) {
                if (dst && cap_b >= (int32_t)cfg_len) {
                    memcpy(dst, cfg_bytes, cfg_len);
                    OH_AVCodecBufferAttr a = { 0, (int32_t)cfg_len, 0, OH_AVCODEC_BUFFER_FLAGS_CODEC_DATA };
                    (void)oh->buf_set_attr(it.buffer, &a);
                    (void)oh->vdec_push_in_buf(dec, it.index);
                    cfg_sent = 1;
                } else {
                    rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "codec_data_buf_too_small");
                    break;
                }
            } else if (next_au < total_aus) {
                const uint8_t *payload = NULL;
                size_t plen = 0u;
                uint8_t *stripped = NULL;
                int64_t pts_us = 0;
                int is_key = 0;

                if (is_hvcc) {
                    const struct dijun_rp_hvcc_sample *sp = &hvcc_pack.samples[next_au];
                    payload = hvcc_pack.raw_file + sp->offset;
                    plen = sp->length;
                    pts_us = sp->pts_us;
                    is_key = (sp->flags & 1u) ? 1 : 0;
                } else {
                    const struct dijun_au_slice *au = &aus.items[next_au];
                    pts_us = (next_au < pts_list.count) ? pts_list.items[next_au].pts_us : au->pts_us;
                    is_key = (next_au < pts_list.count) ? pts_list.items[next_au].is_keyframe : au->is_keyframe;
                    if (dijun_rp_strip_annexb_param_sets(raw + au->offset, au->length, 1,
                                                         &stripped, &plen) == 0 && stripped) {
                        payload = stripped;
                    } else {
                        payload = raw + au->offset;
                        plen = au->length;
                    }
                }

                if (dst && cap_b >= (int32_t)plen) {
                    memcpy(dst, payload, plen);
                    OH_AVCodecBufferAttr a = {
                        pts_us, (int32_t)plen, 0,
                        is_key ? OH_AVCODEC_BUFFER_FLAGS_SYNC_FRAME : 0u
                    };
                    (void)oh->buf_set_attr(it.buffer, &a);
                    (void)oh->vdec_push_in_buf(dec, it.index);
                    r->in_frames++;
                    next_au++;
                } else {
                    rp_append_reason(r->fail_reason, sizeof(r->fail_reason), "au_input_buf_too_small");
                    free(stripped);
                    break;
                }
                free(stripped);
            } else {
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
                r->out_frames++;
                OH_AVErrCode rerr = oh->vdec_render_out_buf(dec, it.index);
                if (rerr == OH_AV_ERR_OK) r->rendered_frames++;
                else {
                    char m[64];
                    snprintf(m, sizeof(m), "render_out_buf_err(%d)", rerr);
                    rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
                }

                OHNativeWindowBuffer *nwb = NULL;
                int ffd = -1;
                uint64_t adl = dijun_bench_now_ns() + 500000000ULL;
                while (dijun_bench_now_ns() < adl) {
                    if (oh->ni_acquire_buf(consumer, &nwb, &ffd) == 0 && nwb) break;
                    if (ffd >= 0) {
                        if (oh->nf_close) oh->nf_close(ffd);
                        else close(ffd);
                        ffd = -1;
                    }
                    if (surf_listener_ok) {
                        pthread_mutex_lock(&async.mu);
                        if (async.surf_frames_avail > 0u) async.surf_frames_avail--;
                        else {
                            struct timespec ts;
                            rp_make_realtime_deadline(&ts, 15u);
                            (void)pthread_cond_timedwait(&async.cv, &async.mu, &ts);
                        }
                        pthread_mutex_unlock(&async.mu);
                    } else {
                        struct timespec sl = { 0, 2000000L };
                        (void)nanosleep(&sl, NULL);
                    }
                }
                if (nwb) {
                    r->acquired_frames++;
                    if (ffd >= 0) {
                        if (oh->nf_wait) (void)oh->nf_wait(ffd, 1000u);
                        if (oh->nf_close) oh->nf_close(ffd);
                        else close(ffd);
                    }
                    /* Inspect every 5th frame + first + last */
                    uint32_t idx0 = r->acquired_frames - 1u;
                    if ((idx0 % 5u) == 0u || r->acquired_frames == total_aus) {
                        int32_t disp_fidx = (int32_t)((it.pts_us + 20833LL) / 41667LL);
                        int actual_p010 = 0;
                        (void)rp_inspect_consumer_nwb(oh, nwb, 1920u, 804u, DIJUN_BENCH_FMT_P010,
                                                      async.slice_height, &ref, disp_fidx,
                                                      r, &psnr_sum, &actual_p010);
                        if (actual_p010) seen_p010_bh = 1;
                    } else if (!r->bh_captured && oh->nw_get_buf_handle) {
                        const OH_BufferHandle *bh = oh->nw_get_buf_handle(nwb);
                        if (bh) {
                            rp_capture_bh_fields(bh, r);
                            if (bh->format == OH_NB_FMT_YCBCR_P010 || bh->format == OH_NB_FMT_YCRCB_P010) {
                                seen_p010_bh = 1;
                            }
                        }
                    }
                    (void)oh->ni_release_buf(consumer, nwb, -1);
                }
            } else {
                (void)oh->vdec_free_out_buf(dec, it.index);
            }
            if (is_eos) eos_received = 1;
        }
    }

    uint64_t t1 = dijun_bench_now_ns();
    r->wall_ms = (double)(t1 - t0) / 1e6;
    if (r->wall_ms > 0.0 && r->rendered_frames > 0u) {
        r->steady_fps = (double)r->rendered_frames * 1000.0 / r->wall_ms;
    }
    rp_query_out_desc(oh, dec, &async, r);

    pthread_mutex_lock(&async.mu);
    r->async_err_count = async.err_count;
    r->last_async_err = async.last_err;
    r->reconfig_cnt = async.reconfig_cnt;
    pthread_mutex_unlock(&async.mu);

    if (r->psnr_samples > 0u) r->avg_psnr_db = psnr_sum / (double)r->psnr_samples;

    int upgraded_to_p010 = (seen_p010_bh ||
                            r->bh_format == OH_NB_FMT_YCBCR_P010 ||
                            r->bh_format == OH_NB_FMT_YCRCB_P010 ||
                            r->desc_nb_format == OH_NB_FMT_YCBCR_P010 ||
                            r->desc_nb_format == OH_NB_FMT_YCRCB_P010) ? 1 : 0;

    if (r->async_err_count > 0u) {
        char m[64];
        snprintf(m, sizeof(m), "async_err=%u(last=0x%08x)", r->async_err_count, (unsigned int)r->last_async_err);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->reconfig_cnt == 0u || !upgraded_to_p010) {
        char m[96];
        snprintf(m, sizeof(m), "p010_reconfig_failed(reconfig=%u,bh_fmt=%d,desc_nbfmt=%d)",
                 r->reconfig_cnt, r->bh_format, r->desc_nb_format);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->rendered_frames < 58u) {
        char m[64];
        snprintf(m, sizeof(m), "rendered_frames=%u<58", r->rendered_frames);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->bottom15_frames_checked == 0u || r->min_std_y < 60.0) {
        char m[64];
        snprintf(m, sizeof(m), "p010_pixel_low_std(std_y=%.2f,chk=%u)", r->min_std_y, r->bottom15_frames_checked);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (r->max_bottom15_zero_pct >= 1.0) {
        char m[64];
        snprintf(m, sizeof(m), "bottom15_zero=%.3f%%>=1.0%%", r->max_bottom15_zero_pct);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    /* MOD04-R4: Hard PSNR & Browser BufferHandle->height == vis_h contract gate for rp3a/rp3b */
    if (r->psnr_samples == 0u || r->min_psnr_clean < 40.0) {
        char m[64];
        snprintf(m, sizeof(m), "psnr=%.2fdB<40.0dB(n=%u)", r->min_psnr_clean, r->psnr_samples);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    if (!r->bh_captured || r->bh_height != (int32_t)r->height) {
        char m[64];
        snprintf(m, sizeof(m), "bh_height_mismatch(got=%d,exp=%u,cap=%d)",
                 r->bh_height, r->height, r->bh_captured);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }

cleanup_dec:
    if (dec_started && oh->vdec_stop) (void)oh->vdec_stop(dec);
    if (oh->vdec_destroy) (void)oh->vdec_destroy(dec);
    /* Borrowed OHNativeWindow from OH_NativeImage_AcquireNativeWindow (no IncStrongRef):
     * NEVER call nw_destroy; OH_NativeImage_Destroy calls DestoryNativeWindow internally. */
    win = NULL;
    if (consumer) {
        rp_drain_all_consumer_bufs(oh, consumer);
        if (oh->ni_unset_listener) (void)oh->ni_unset_listener(consumer);
        oh->ni_destroy(&consumer);
    }
    rp_async_destroy(&async);
cleanup_mem:
    dijun_bench_free_ref_file(&ref);
    dijun_rp_free_pts_list(&pts_list);
    dijun_rp_free_hvcc_pack(&hvcc_pack);
    dijun_bench_free_au_list(&aus);
    free(raw);
finish:
    (void)dijun_bench_read_vpu_irqs(&r->vpu_irq_after, NULL);
    r->vpu_irq_delta = (r->vpu_irq_after >= r->vpu_irq_before) ? (r->vpu_irq_after - r->vpu_irq_before) : 0ULL;
    r->fd_after = dijun_bench_count_open_fds();
    r->fd_delta = (r->fd_before >= 0 && r->fd_after >= 0) ? (r->fd_after - r->fd_before) : 0;
    if (r->fd_delta != 0) {
        char m[48];
        snprintf(m, sizeof(m), "fd_leak(%d)", r->fd_delta);
        rp_append_reason(r->fail_reason, sizeof(r->fail_reason), m);
    }
    r->passed = (r->fail_reason[0] == '\0') ? 1 : 0;
    rp_print_case_summary(r);
}
