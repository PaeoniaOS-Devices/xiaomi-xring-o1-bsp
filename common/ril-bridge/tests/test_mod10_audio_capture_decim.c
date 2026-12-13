/* SPDX-License-Identifier: Apache-2.0
 * Mod10 Task 3 Host Unit Test: xr_audio_backend.c 8000/16000Hz -EINVAL -> 48000Hz fallback,
 * 4th-order Butterworth anti-aliasing 6:1 / 3:1 integer decimation, shared_cap cross-rate fanout,
 * incall-rec fallback, 1..4 channels, TSan concurrency & fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "../../sidecar-init/include/xr_audio_backend.h"

struct mock_pcm {
    unsigned int device;
    unsigned int rate;
    unsigned int channels;
    uint64_t sample_idx;
    int signal_mode; /* 0=dc_12000, 1=sine_1khz, 2=sine_18khz, 3=extremes */
    bool short_read_once;
    bool epipe_once;
};

static _Atomic int g_open_calls = 0;
static _Atomic int g_reject_non48k = 1;
static _Atomic unsigned int g_allowed_rate = 48000u;
static _Atomic int g_signal_mode = 0;
static _Atomic int g_short_read = 0;
static _Atomic int g_epipe_once = 0;

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        n++;
    }
    closedir(d);
    return n - 1;
}

static void *mock_pcm_open(unsigned int card, unsigned int device, unsigned int flags, const void *cfg_v)
{
    (void)card;
    (void)flags;
    const struct tinyalsa_pcm_config *cfg = (const struct tinyalsa_pcm_config *)cfg_v;
    atomic_fetch_add(&g_open_calls, 1);
    if (atomic_load(&g_reject_non48k) && cfg->rate != atomic_load(&g_allowed_rate)) {
        errno = EINVAL;
        return NULL;
    }
    struct mock_pcm *m = (struct mock_pcm *)calloc(1, sizeof(*m));
    assert(m != NULL);
    m->device = device;
    m->rate = cfg->rate;
    m->channels = cfg->channels;
    m->signal_mode = atomic_load(&g_signal_mode);
    m->short_read_once = atomic_load(&g_short_read) != 0;
    m->epipe_once = atomic_load(&g_epipe_once) != 0;
    return m;
}

static int mock_pcm_is_ready(const void *pcm) { return pcm != NULL; }
static int mock_pcm_close(void *pcm) { free(pcm); return 0; }
static const char *mock_pcm_get_error(const void *pcm) { (void)pcm; return "mock_einval"; }
static int mock_pcm_prepare(void *pcm) { (void)pcm; return 0; }

static int mock_pcm_readi(void *pcm, void *data, unsigned int frame_count)
{
    struct mock_pcm *m = (struct mock_pcm *)pcm;
    if (m->epipe_once) {
        m->epipe_once = false;
        errno = EPIPE;
        return -EPIPE;
    }
    unsigned int emit = frame_count;
    if (m->short_read_once && emit > 12u) {
        m->short_read_once = false;
        emit = 12u;
    }
    int16_t *dst = (int16_t *)data;
    const double two_pi = 6.28318530717958647692;
    for (unsigned int f = 0; f < emit; f++) {
        uint64_t idx = m->sample_idx++;
        double val = 0.0;
        if (m->signal_mode == 0) {
            val = 12000.0;
        } else if (m->signal_mode == 1) {
            val = 16000.0 * sin(two_pi * 1000.0 * (double)idx / (double)m->rate);
        } else if (m->signal_mode == 2) {
            double stop_hz = (m->rate == 16000u) ? 6000.0 : 18000.0;
            val = 16000.0 * sin(two_pi * stop_hz * (double)idx / (double)m->rate);
        } else {
            val = (idx & 1u) ? 32767.0 : -32768.0;
        }
        for (unsigned int c = 0; c < m->channels; c++) {
            double sc = (m->signal_mode == 0) ? (val - (double)c * 500.0) : val;
            if (sc > 32767.0) sc = 32767.0;
            if (sc < -32768.0) sc = -32768.0;
            dst[(size_t)f * m->channels + c] = (int16_t)sc;
        }
    }
    return (int)emit;
}

static void init_mock_live_ctx(struct xr_audio_ctx *ctx)
{
    assert(xr_audio_init(ctx, true) == 0);
    ctx->mock_mode = false;
    ctx->fn_pcm_open = mock_pcm_open;
    ctx->fn_pcm_is_ready = mock_pcm_is_ready;
    ctx->fn_pcm_close = mock_pcm_close;
    ctx->fn_pcm_readi = mock_pcm_readi;
    ctx->fn_pcm_get_error = mock_pcm_get_error;
    ctx->fn_pcm_prepare = mock_pcm_prepare;
}

static void pull_and_read_s16(struct xr_audio_ctx *ctx, uint32_t sid,
                              struct dijun_audio_shm_ring *ring, uint32_t ch,
                              int16_t *out, uint32_t total_frames, uint32_t step)
{
    uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    uint32_t cap = __atomic_load_n(&ring->capacity_frames, __ATOMIC_RELAXED);
    uint32_t bpf = ch * 2u;
    uint32_t got = 0;
    while (got < total_frames) {
        uint32_t want = total_frames - got;
        if (want > step) want = step;
        struct dijun_audio_xfer_resp xr;
        memset(&xr, 0, sizeof(xr));
        assert(xr_audio_pull_capture(ctx, sid, want, &xr) == 0);
        uint64_t rd = __atomic_load_n(&ring->read_frames, __ATOMIC_RELAXED);
        uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
        assert(wr >= rd + want);
        for (uint32_t i = 0; i < want; i++) {
            uint32_t idx = (uint32_t)((rd + i) & (cap - 1u));
            memcpy(out + (size_t)(got + i) * ch, base + (size_t)idx * bpf, bpf);
        }
        __atomic_store_n(&ring->read_frames, rd + want, __ATOMIC_RELEASE);
        got += want;
    }
}

static void test_fallback_dc_and_antialias(uint32_t req_rate, uint32_t ch, bool incall_rec)
{
    struct xr_audio_ctx ctx;
    init_mock_live_ctx(&ctx);
    atomic_store(&g_reject_non48k, 1);
    atomic_store(&g_allowed_rate, 48000u);
    atomic_store(&g_short_read, 0);
    atomic_store(&g_epipe_once, 0);

    /* 1. DC unity gain across multi-chunk decimation */
    atomic_store(&g_signal_mode, 0);
    struct dijun_audio_open_req req;
    memset(&req, 0, sizeof(req));
    req.sample_rate = req_rate;
    req.channels = ch;
    req.bit_width = 16u;
    req.ring_frames = 1024u;
    req.stream_flags = incall_rec ? DIJUN_AUDIO_FLAG_INCALL_REC : DIJUN_AUDIO_FLAG_PRIMARY;

    struct dijun_audio_open_resp resp;
    memset(&resp, 0, sizeof(resp));
    int shm_fd = -1, evt_fd = -1;
    assert(xr_audio_open_stream(&ctx, true, &req, &resp, &shm_fd, &evt_fd) == 0);
    struct xr_audio_stream *st = &ctx.streams[0];
    assert(st->sample_rate == req_rate);
    assert(st->hw_sample_rate == 48000u);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0u) == 0);

    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    assert(ring != MAP_FAILED);

    int16_t buf[512 * 4];
    pull_and_read_s16(&ctx, resp.stream_id, ring, ch, buf, 400u, 130u);
    /* Verify steady-state DC (last 200 frames) matches exact unity gain per channel */
    for (uint32_t f = 200u; f < 400u; f++) {
        for (uint32_t c = 0; c < ch; c++) {
            int expected = 12000 - (int)c * 500;
            int actual = buf[(size_t)f * ch + c];
            assert(abs(actual - expected) <= 2);
        }
    }
    munmap(ring, resp.ring_bytes);
    close(shm_fd);
    close(evt_fd);
    assert(xr_audio_close_stream(&ctx, resp.stream_id) == 0);

    /* 2. Passband 1kHz sine continuity across chunk boundaries (zero click/pop) */
    atomic_store(&g_signal_mode, 1);
    assert(xr_audio_open_stream(&ctx, true, &req, &resp, &shm_fd, &evt_fd) == 0);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0u) == 0);
    ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    assert(ring != MAP_FAILED);
    pull_and_read_s16(&ctx, resp.stream_id, ring, ch, buf, 400u, 73u);
    double sum_sq = 0.0;
    int max_diff = 0;
    for (uint32_t f = 100u; f < 400u; f++) {
        double v = (double)buf[(size_t)f * ch];
        sum_sq += v * v;
        int d = abs((int)buf[(size_t)f * ch] - (int)buf[(size_t)(f - 1u) * ch]);
        if (d > max_diff) max_diff = d;
    }
    double rms = sqrt(sum_sq / 300.0);
    assert(rms > 9500.0 && rms < 12500.0); /* 16000 / sqrt(2) = 11313 */
    /* Theoretical max step for 1kHz @ 8kHz is 16000 * 2*sin(pi/8) = 12246; @16kHz = 6243 */
    int diff_limit = (req_rate == 8000u) ? 13200 : 7200;
    assert(max_diff < diff_limit);
    munmap(ring, resp.ring_bytes);
    close(shm_fd);
    close(evt_fd);
    assert(xr_audio_close_stream(&ctx, resp.stream_id) == 0);

    /* 3. Stopband 18kHz anti-aliasing attenuation (> 25 dB) */
    atomic_store(&g_signal_mode, 2);
    assert(xr_audio_open_stream(&ctx, true, &req, &resp, &shm_fd, &evt_fd) == 0);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0u) == 0);
    ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    assert(ring != MAP_FAILED);
    pull_and_read_s16(&ctx, resp.stream_id, ring, ch, buf, 400u, 100u);
    sum_sq = 0.0;
    for (uint32_t f = 100u; f < 400u; f++) {
        double v = (double)buf[(size_t)f * ch];
        sum_sq += v * v;
    }
    double alias_rms = sqrt(sum_sq / 300.0);
    assert(alias_rms < 500.0); /* > 27 dB attenuation vs 11313 input RMS */
    munmap(ring, resp.ring_bytes);
    close(shm_fd);
    close(evt_fd);
    assert(xr_audio_close_stream(&ctx, resp.stream_id) == 0);

    /* 4. Extreme values + EPIPE + short read safety */
    atomic_store(&g_signal_mode, 3);
    atomic_store(&g_short_read, 1);
    atomic_store(&g_epipe_once, 1);
    assert(xr_audio_open_stream(&ctx, true, &req, &resp, &shm_fd, &evt_fd) == 0);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0u) == 0);
    ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    assert(ring != MAP_FAILED);
    pull_and_read_s16(&ctx, resp.stream_id, ring, ch, buf, 200u, 85u);
    munmap(ring, resp.ring_bytes);
    close(shm_fd);
    close(evt_fd);
    assert(xr_audio_close_stream(&ctx, resp.stream_id) == 0);

    xr_audio_deinit(&ctx);
}

static void test_fallback_8k_to_16k_2to1(bool incall_rec)
{
    struct xr_audio_ctx ctx;
    init_mock_live_ctx(&ctx);
    atomic_store(&g_reject_non48k, 1);
    atomic_store(&g_allowed_rate, 16000u); /* Both 8000Hz and 48000Hz return -EINVAL; 16000Hz succeeds */
    atomic_store(&g_short_read, 0);
    atomic_store(&g_epipe_once, 0);
    atomic_store(&g_signal_mode, 0);

    struct dijun_audio_open_req req;
    memset(&req, 0, sizeof(req));
    req.sample_rate = 8000u;
    req.channels = 2u;
    req.bit_width = 16u;
    req.ring_frames = 1024u;
    req.stream_flags = incall_rec ? DIJUN_AUDIO_FLAG_INCALL_REC : DIJUN_AUDIO_FLAG_PRIMARY;

    struct dijun_audio_open_resp resp;
    memset(&resp, 0, sizeof(resp));
    int shm_fd = -1, evt_fd = -1;
    assert(xr_audio_open_stream(&ctx, true, &req, &resp, &shm_fd, &evt_fd) == 0);
    assert(ctx.streams[0].sample_rate == 8000u);
    assert(ctx.streams[0].hw_sample_rate == 16000u);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0u) == 0);

    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    assert(ring != MAP_FAILED);

    int16_t buf[512 * 2];
    pull_and_read_s16(&ctx, resp.stream_id, ring, 2u, buf, 400u, 90u);
    for (uint32_t f = 200u; f < 400u; f++) {
        assert(abs((int)buf[(size_t)f * 2u + 0u] - 12000) <= 2);
        assert(abs((int)buf[(size_t)f * 2u + 1u] - 11500) <= 2);
    }

    /* When not incall_rec, verify a second 8kHz stream reuses the 16kHz shared_cap handle */
    if (!incall_rec) {
        struct dijun_audio_open_resp resp2;
        int shm2 = -1, evt2 = -1;
        assert(xr_audio_open_stream(&ctx, true, &req, &resp2, &shm2, &evt2) == 0);
        assert(ctx.shared_cap_refs == 2u && ctx.shared_cap_rate == 16000u);
        close(shm2);
        close(evt2);
        assert(xr_audio_close_stream(&ctx, resp2.stream_id) == 0);
    }

    munmap(ring, resp.ring_bytes);
    close(shm_fd);
    close(evt_fd);
    assert(xr_audio_close_stream(&ctx, resp.stream_id) == 0);

    /* Stopband 6kHz anti-aliasing check on 16kHz -> 8kHz (Nyquist 4kHz) */
    atomic_store(&g_signal_mode, 2);
    assert(xr_audio_open_stream(&ctx, true, &req, &resp, &shm_fd, &evt_fd) == 0);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0u) == 0);
    ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    assert(ring != MAP_FAILED);
    pull_and_read_s16(&ctx, resp.stream_id, ring, 2u, buf, 400u, 100u);
    double sum_sq = 0.0;
    for (uint32_t f = 100u; f < 400u; f++) {
        double v = (double)buf[(size_t)f * 2u];
        sum_sq += v * v;
    }
    double alias_rms = sqrt(sum_sq / 300.0);
    assert(alias_rms < 1200.0);
    munmap(ring, resp.ring_bytes);
    close(shm_fd);
    close(evt_fd);
    assert(xr_audio_close_stream(&ctx, resp.stream_id) == 0);

    atomic_store(&g_allowed_rate, 48000u);
    xr_audio_deinit(&ctx);
}

struct peer_pull_arg {
    struct xr_audio_ctx *ctx;
    uint32_t sid;
    struct dijun_audio_shm_ring *ring;
    uint32_t ch;
    uint32_t total;
    pthread_barrier_t *bar;
};

static void *peer_pull_worker(void *arg)
{
    struct peer_pull_arg *a = (struct peer_pull_arg *)arg;
    if (a->bar) pthread_barrier_wait(a->bar);
    int16_t tmp[2048 * 2];
    pull_and_read_s16(a->ctx, a->sid, a->ring, a->ch, tmp, a->total, 48u);
    return NULL;
}

static void test_shared_cap_concurrent_cross_rate(void)
{
    struct xr_audio_ctx ctx;
    init_mock_live_ctx(&ctx);
    atomic_store(&g_reject_non48k, 1);
    atomic_store(&g_allowed_rate, 48000u);
    atomic_store(&g_signal_mode, 0);
    atomic_store(&g_short_read, 0);
    atomic_store(&g_epipe_once, 0);

    struct dijun_audio_open_req r48, r8;
    memset(&r48, 0, sizeof(r48));
    memset(&r8, 0, sizeof(r8));
    r48.sample_rate = 48000u; r48.channels = 2u; r48.bit_width = 16u; r48.ring_frames = 2048u;
    r48.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;
    r8.sample_rate = 8000u; r8.channels = 2u; r8.bit_width = 16u; r8.ring_frames = 1024u;
    r8.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;

    struct dijun_audio_open_resp resp48, resp8;
    int shm48 = -1, evt48 = -1, shm8 = -1, evt8 = -1;
    assert(xr_audio_open_stream(&ctx, true, &r48, &resp48, &shm48, &evt48) == 0);
    assert(xr_audio_open_stream(&ctx, true, &r8, &resp8, &shm8, &evt8) == 0);
    assert(ctx.shared_cap_refs == 2u);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp48.stream_id, 0u) == 0);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp8.stream_id, 0u) == 0);

    struct dijun_audio_shm_ring *ring48 = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp48.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm48, 0);
    struct dijun_audio_shm_ring *ring8 = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp8.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm8, 0);
    assert(ring48 != MAP_FAILED && ring8 != MAP_FAILED);

    pthread_barrier_t bar;
    assert(pthread_barrier_init(&bar, NULL, 2) == 0);
    struct peer_pull_arg a48 = { &ctx, resp48.stream_id, ring48, 2u, 1920u, &bar };
    struct peer_pull_arg a8  = { &ctx, resp8.stream_id,  ring8,  2u, 320u,  &bar };
    pthread_t t1, t2;
    assert(pthread_create(&t1, NULL, peer_pull_worker, &a48) == 0);
    assert(pthread_create(&t2, NULL, peer_pull_worker, &a8) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_barrier_destroy(&bar);

    munmap(ring48, resp48.ring_bytes);
    munmap(ring8, resp8.ring_bytes);
    close(shm48); close(evt48);
    close(shm8); close(evt8);
    assert(xr_audio_close_stream(&ctx, resp8.stream_id) == 0);
    assert(xr_audio_close_stream(&ctx, resp48.stream_id) == 0);
    assert(ctx.shared_cap_refs == 0u && ctx.shared_cap_pcm == NULL);
    xr_audio_deinit(&ctx);
}

int main(void)
{
    int fd_before = count_open_fds();
    test_fallback_dc_and_antialias(8000u, 1u, false);
    test_fallback_dc_and_antialias(8000u, 2u, false);
    test_fallback_dc_and_antialias(16000u, 1u, true);
    test_fallback_dc_and_antialias(16000u, 2u, true);
    test_fallback_dc_and_antialias(16000u, 4u, false);
    test_fallback_8k_to_16k_2to1(false);
    test_fallback_8k_to_16k_2to1(true);
    test_shared_cap_concurrent_cross_rate();
    int fd_after = count_open_fds();
    assert(fd_before >= 0 && fd_after == fd_before);
    printf("TEST_MOD10_AUDIO_CAPTURE_DECIM=PASS fd_delta=%d\n", fd_after - fd_before);
    return 0;
}
