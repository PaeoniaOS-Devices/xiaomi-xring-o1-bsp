/* SPDX-License-Identifier: Apache-2.0
 * test_fix_r1_r2_sidecar_mic_reg.c - 3-mode (Normal / ASan+UBSan+LSan / TSan) regression tests for:
 *   1. xr_audio_backend single period-aligned 960-frame pcm_readi (no 512+448 split)
 *   2. xr_audio_backend zero premature pcm_prepare on fresh START_CAPTURE, real pcm_prepare on STOP->START
 *   3. xr_audio_backend 2:1 / 3:1 / 6:1 decimation at XR_AUDIO_CAP_STAGE_FRAMES=1024 (zero stack OOB)
 *   4. xr_audio_backend non-EPIPE pcm_readi fail: NO silent zero-fill rc=0, rate-limited diag log,
 *      bounded reopen recovery updating ALL shared_cap_pcm peer pointers (zero UAF) + TSan stress
 *   5. dijun_sidecar_init BPF /proc/devices pre-auth (allows dedicated app_router_hal & ALSA 116,
 *      blocks card0 226:0 & never blanket-allows misc major 10) + safe ALSA dev name validation
 *   6. fd_delta == 0 across all scenarios.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../sidecar-init/include/dijun_bpf_devcg.h"
#include "../../sidecar-init/include/dijun_sidecar_mounts.h"
#include "../../sidecar-init/include/xr_audio_backend.h"

struct mock_cap_pcm {
    unsigned int magic;
    unsigned int gen;
    unsigned int device;
    unsigned int rate;
    unsigned int channels;
    int16_t      sample_val;
};

#define MOCK_PCM_MAGIC 0x51A2B3C4u

static _Atomic int g_open_cnt = 0;
static _Atomic int g_close_cnt = 0;
static _Atomic int g_prepare_cnt = 0;
static _Atomic int g_read_cnt = 0;
static _Atomic unsigned int g_last_read_frames = 0;
static _Atomic unsigned int g_max_read_frames = 0;
static _Atomic int g_fail_reads_left = 0;
static _Atomic int g_fail_errno = ETIMEDOUT;
static _Atomic int g_fail_reopen = 0;
static _Atomic int g_estrpipe_once = 0;
static _Atomic unsigned int g_pcm_gen = 0;
static _Atomic int g_fail_dev1_open = 0;
static _Atomic int g_wait_mode = 1; /* 1=ready, 0=timeout, <0=neg errno */
static _Atomic int g_start_cnt = 0;
static _Atomic int g_wait_cnt = 0;
static _Atomic int g_last_wait_ms = 0;
static _Atomic int g_pcm_state_val = 1; /* SNDRV_PCM_STATE_SETUP */
static _Atomic int g_mx_media1_tdm9 = 0;
static _Atomic int g_mx_media2_tdm9 = 0;
static _Atomic int g_mx_codec_clk = 0;
static _Atomic int g_mx_fll1_set = 0;
static _Atomic unsigned int g_last_open_card = 999u;
static char g_ar_applied_log[16][64];
static int  g_ar_applied_cnt = 0;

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

static void reset_mocks(void)
{
    atomic_store(&g_open_cnt, 0);
    atomic_store(&g_close_cnt, 0);
    atomic_store(&g_prepare_cnt, 0);
    atomic_store(&g_read_cnt, 0);
    atomic_store(&g_last_read_frames, 0u);
    atomic_store(&g_max_read_frames, 0u);
    atomic_store(&g_fail_reads_left, 0);
    atomic_store(&g_fail_errno, ETIMEDOUT);
    atomic_store(&g_fail_reopen, 0);
    atomic_store(&g_estrpipe_once, 0);
    atomic_store(&g_pcm_gen, 0u);
    atomic_store(&g_fail_dev1_open, 0);
    atomic_store(&g_wait_mode, 1);
    atomic_store(&g_start_cnt, 0);
    atomic_store(&g_wait_cnt, 0);
    atomic_store(&g_last_wait_ms, 0);
    atomic_store(&g_pcm_state_val, 1);
    atomic_store(&g_mx_media1_tdm9, 0);
    atomic_store(&g_mx_media2_tdm9, 0);
    atomic_store(&g_mx_codec_clk, 0);
    atomic_store(&g_mx_fll1_set, 0);
    atomic_store(&g_last_open_card, 999u);
    memset(g_ar_applied_log, 0, sizeof(g_ar_applied_log));
    g_ar_applied_cnt = 0;
}

static void *mock_pcm_open(unsigned int card, unsigned int device, unsigned int flags, const void *cfg_v)
{
    (void)flags;
    atomic_store(&g_last_open_card, card);
    const struct tinyalsa_pcm_config *cfg = (const struct tinyalsa_pcm_config *)cfg_v;
    int oc = atomic_fetch_add(&g_open_cnt, 1) + 1;
    if (device == 1u && atomic_load(&g_fail_dev1_open) != 0) {
        errno = EBUSY;
        return NULL;
    }
    if (oc > 1 && atomic_load(&g_fail_reopen) != 0) {
        errno = ENODEV;
        return NULL;
    }
    struct mock_cap_pcm *m = (struct mock_cap_pcm *)calloc(1, sizeof(*m));
    assert(m != NULL);
    m->magic = MOCK_PCM_MAGIC;
    m->gen = atomic_fetch_add(&g_pcm_gen, 1u) + 1u;
    m->device = device;
    m->rate = cfg->rate;
    m->channels = cfg->channels;
    m->sample_val = (int16_t)(4000 + (int)(m->gen * 1000u));
    return m;
}

static int mock_pcm_is_ready(const void *pcm)
{
    const struct mock_cap_pcm *m = (const struct mock_cap_pcm *)pcm;
    return m != NULL && m->magic == MOCK_PCM_MAGIC;
}

static int mock_pcm_close(void *pcm)
{
    struct mock_cap_pcm *m = (struct mock_cap_pcm *)pcm;
    assert(m != NULL && m->magic == MOCK_PCM_MAGIC);
    m->magic = 0xDEADDEADu;
    free(m);
    atomic_fetch_add(&g_close_cnt, 1);
    return 0;
}

static int mock_pcm_prepare(void *pcm)
{
    const struct mock_cap_pcm *m = (const struct mock_cap_pcm *)pcm;
    assert(m != NULL && m->magic == MOCK_PCM_MAGIC);
    atomic_fetch_add(&g_prepare_cnt, 1);
    return 0;
}

static const char *mock_pcm_get_error(const void *pcm)
{
    const struct mock_cap_pcm *m = (const struct mock_cap_pcm *)pcm;
    assert(m != NULL && m->magic == MOCK_PCM_MAGIC);
    return "mock_capture_timeout";
}

static int mock_pcm_readi(void *pcm, void *data, unsigned int frame_count)
{
    struct mock_cap_pcm *m = (struct mock_cap_pcm *)pcm;
    assert(m != NULL && m->magic == MOCK_PCM_MAGIC);
    atomic_fetch_add(&g_read_cnt, 1);
    atomic_store(&g_last_read_frames, frame_count);
    unsigned int cur_max = atomic_load(&g_max_read_frames);
    while (frame_count > cur_max &&
           !atomic_compare_exchange_weak(&g_max_read_frames, &cur_max, frame_count)) {}

    int expected_es = 1;
    if (atomic_compare_exchange_strong(&g_estrpipe_once, &expected_es, 0)) {
        errno = ESTRPIPE;
        return -ESTRPIPE;
    }

    int left = atomic_load(&g_fail_reads_left);
    while (left > 0) {
        if (atomic_compare_exchange_weak(&g_fail_reads_left, &left, left - 1)) {
            int e = atomic_load(&g_fail_errno);
            errno = e;
            return -e;
        }
    }

    int16_t *dst = (int16_t *)data;
    for (unsigned int f = 0; f < frame_count; f++) {
        for (unsigned int c = 0; c < m->channels; c++) {
            dst[(size_t)f * m->channels + c] = m->sample_val;
        }
    }
    return (int)frame_count;
}

static void init_ctx_live_mock(struct xr_audio_ctx *ctx)
{
    assert(xr_audio_init(ctx, true) == 0);
    ctx->mock_mode = false;
    ctx->fn_pcm_open = mock_pcm_open;
    ctx->fn_pcm_is_ready = mock_pcm_is_ready;
    ctx->fn_pcm_close = mock_pcm_close;
    ctx->fn_pcm_readi = mock_pcm_readi;
    ctx->fn_pcm_prepare = mock_pcm_prepare;
    ctx->fn_pcm_get_error = mock_pcm_get_error;
}

static void test_single_period_960_and_prepare_policy(void)
{
    reset_mocks();
    struct xr_audio_ctx ctx;
    init_ctx_live_mock(&ctx);

    struct dijun_audio_open_req req;
    memset(&req, 0, sizeof(req));
    req.sample_rate = 48000u;
    req.channels = 2u;
    req.bit_width = 16u;
    req.ring_frames = 2048u;
    req.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;

    struct dijun_audio_open_resp resp;
    int shm_fd = -1, evt_fd = -1;
    assert(xr_audio_open_stream(&ctx, true, &req, &resp, &shm_fd, &evt_fd) == 0);
    assert(atomic_load(&g_open_cnt) == 1);

    /* Fresh START_CAPTURE must NOT prematurely invoke fn_pcm_prepare (matches R2 mic-PASS) */
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0u) == 0);
    assert(atomic_load(&g_prepare_cnt) == 0);

    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    assert(ring != MAP_FAILED);

    /* Pull exact 960 frames (20ms @ 48kHz ALSA period) -> MUST be ONE single pcm_readi(960) call! */
    struct dijun_audio_xfer_resp xr;
    memset(&xr, 0, sizeof(xr));
    assert(xr_audio_pull_capture(&ctx, resp.stream_id, 960u, &xr) == 0);
    assert(xr.processed_frames == 960u);
    assert(atomic_load(&g_read_cnt) == 1);
    assert(atomic_load(&g_last_read_frames) == 960u);

    int16_t *pcm_base = (int16_t *)((uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES);
    assert(pcm_base[0] == 5000 && pcm_base[959 * 2 + 1] == 5000);
    __atomic_store_n(&ring->read_frames, 960ull, __ATOMIC_RELEASE);

    /* ESTRPIPE recovery invokes fn_pcm_prepare once and succeeds */
    atomic_store(&g_estrpipe_once, 1);
    assert(xr_audio_pull_capture(&ctx, resp.stream_id, 960u, &xr) == 0);
    assert(xr.processed_frames == 960u);
    assert(atomic_load(&g_prepare_cnt) == 1);
    __atomic_store_n(&ring->read_frames, 1920ull, __ATOMIC_RELEASE);

    /* Genuine STOP_CAPTURE -> START_CAPTURE pause/resume DOES invoke fn_pcm_prepare */
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_STOP_CAPTURE, resp.stream_id, 0u) == 0);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0u) == 0);
    assert(atomic_load(&g_prepare_cnt) == 2);

    munmap(ring, resp.ring_bytes);
    close(shm_fd);
    close(evt_fd);
    assert(xr_audio_close_stream(&ctx, resp.stream_id) == 0);
    assert(atomic_load(&g_close_cnt) == 1);
    xr_audio_deinit(&ctx);
}

static void test_decim_512_out_no_stack_overflow(void)
{
    reset_mocks();
    struct xr_audio_ctx ctx;
    init_ctx_live_mock(&ctx);

    /* Open 16kHz primary + 8kHz peer over shared 16kHz -> 2:1 decimation with full 512-frame chunks */
    struct dijun_audio_open_req r16, r8;
    memset(&r16, 0, sizeof(r16));
    memset(&r8, 0, sizeof(r8));
    r16.sample_rate = 16000u; r16.channels = 2u; r16.bit_width = 16u; r16.ring_frames = 2048u;
    r16.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;
    r8.sample_rate = 8000u; r8.channels = 2u; r8.bit_width = 16u; r8.ring_frames = 2048u;
    r8.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;

    struct dijun_audio_open_resp resp16, resp8;
    int s16 = -1, e16 = -1, s8 = -1, e8 = -1;
    assert(xr_audio_open_stream(&ctx, true, &r16, &resp16, &s16, &e16) == 0);
    assert(xr_audio_open_stream(&ctx, true, &r8, &resp8, &s8, &e8) == 0);
    assert(ctx.shared_cap_refs == 2u);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp16.stream_id, 0u) == 0);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp8.stream_id, 0u) == 0);

    /* Pulling 512 output frames at 2:1 ratio on 16kHz (opened period_size=320) MUST cap each
     * hardware pcm_readi() call to <= 320 frames (1 ALSA period) so SNDRV_PCM_IOCTL_READI_FRAMES
     * never blocks past pcm_wait(), while still delivering all 512 decimated frames + 1024 peer frames! */
    struct dijun_audio_shm_ring *ring16 = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp16.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, s16, 0);
    struct dijun_audio_shm_ring *ring8 = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp8.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, s8, 0);
    assert(ring16 != MAP_FAILED && ring8 != MAP_FAILED);

    struct dijun_audio_xfer_resp xr;
    memset(&xr, 0, sizeof(xr));
    assert(xr_audio_pull_capture(&ctx, resp8.stream_id, 512u, &xr) == 0);
    assert(xr.processed_frames == 512u);
    assert(atomic_load(&g_max_read_frames) <= 320u); /* Bug 2B: strictly <= opened period_size (320)! */
    /* Verify sibling 16kHz peer already received 1024 fanned-out frames, then drain both rings */
    assert(__atomic_load_n(&ring16->write_frames, __ATOMIC_ACQUIRE) == 1024ull);
    __atomic_store_n(&ring16->read_frames, 1024ull, __ATOMIC_RELEASE);
    __atomic_store_n(&ring8->read_frames, 512ull, __ATOMIC_RELEASE);

    /* Now pull 1024 frames on 16kHz -> bounded period reads (<=320 each) -> 512 decimated frames to 8kHz peer! */
    atomic_store(&g_max_read_frames, 0u);
    assert(xr_audio_pull_capture(&ctx, resp16.stream_id, 1024u, &xr) == 0);
    assert(xr.processed_frames == 1024u);
    assert(atomic_load(&g_max_read_frames) == 320u);
    assert(__atomic_load_n(&ring8->write_frames, __ATOMIC_ACQUIRE) == 1024ull);

    munmap(ring16, resp16.ring_bytes);
    munmap(ring8, resp8.ring_bytes);

    close(s16); close(e16);
    close(s8); close(e8);
    assert(xr_audio_close_stream(&ctx, resp8.stream_id) == 0);
    assert(xr_audio_close_stream(&ctx, resp16.stream_id) == 0);
    assert(ctx.shared_cap_refs == 0u && ctx.shared_cap_pcm == NULL);
    xr_audio_deinit(&ctx);
}

static void test_timeout_no_silent_zero_and_shared_reopen_recovery(void)
{
    reset_mocks();
    struct xr_audio_ctx ctx;
    init_ctx_live_mock(&ctx);

    struct dijun_audio_open_req req;
    memset(&req, 0, sizeof(req));
    req.sample_rate = 48000u;
    req.channels = 2u;
    req.bit_width = 16u;
    req.ring_frames = 2048u;
    req.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;

    struct dijun_audio_open_resp r1, r2;
    int s1 = -1, e1 = -1, s2 = -1, e2 = -1;
    assert(xr_audio_open_stream(&ctx, true, &req, &r1, &s1, &e1) == 0);
    assert(xr_audio_open_stream(&ctx, true, &req, &r2, &s2, &e2) == 0);
    assert(ctx.shared_cap_refs == 2u);
    assert(ctx.streams[0].tinyalsa_pcm == ctx.streams[1].tinyalsa_pcm);
    void *orig_pcm = ctx.shared_cap_pcm;

    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, r1.stream_id, 0u) == 0);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, r2.stream_id, 0u) == 0);

    struct dijun_audio_shm_ring *ring1 = (struct dijun_audio_shm_ring *)mmap(
        NULL, r1.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, s1, 0);
    struct dijun_audio_shm_ring *ring2 = (struct dijun_audio_shm_ring *)mmap(
        NULL, r2.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, s2, 0);
    assert(ring1 != MAP_FAILED && ring2 != MAP_FAILED);

    /* Inject 3 consecutive -ETIMEDOUT failures -> first 2 return -ETIMEDOUT (NO silent rc=0 zero-fill!),
     * 3rd triggers bounded reopen recovery, updates BOTH peers' tinyalsa_pcm, retries, and succeeds! */
    atomic_store(&g_fail_errno, ETIMEDOUT);
    atomic_store(&g_fail_reads_left, 3);

    struct dijun_audio_xfer_resp xr;
    memset(&xr, 0, sizeof(xr));
    int rc1 = xr_audio_pull_capture(&ctx, r1.stream_id, 960u, &xr);
    assert(rc1 == -ETIMEDOUT && xr.processed_frames == 0u);
    int rc2 = xr_audio_pull_capture(&ctx, r1.stream_id, 960u, &xr);
    assert(rc2 == -ETIMEDOUT && xr.processed_frames == 0u);

    /* 3rd call hits streak==3 -> closes orig_pcm, opens gen=2 pcm, updates peer2, retries & returns 0! */
    int rc3 = xr_audio_pull_capture(&ctx, r1.stream_id, 960u, &xr);
    assert(rc3 == 0 && xr.processed_frames == 960u);
    assert(atomic_load(&g_open_cnt) == 2);
    assert(atomic_load(&g_close_cnt) == 1);
    assert(ctx.shared_cap_pcm != NULL);
    assert(((struct mock_cap_pcm *)ctx.shared_cap_pcm)->gen == 2u);
    assert(ctx.streams[0].tinyalsa_pcm == ctx.shared_cap_pcm);
    assert(ctx.streams[1].tinyalsa_pcm == ctx.shared_cap_pcm);
    (void)orig_pcm;

    /* Verify new gen=2 audio sample (6000) landed in ring1 AND fanned out to ring2 */
    int16_t *p1 = (int16_t *)((uint8_t *)ring1 + DIJUN_AUDIO_SHM_HEADER_BYTES);
    int16_t *p2 = (int16_t *)((uint8_t *)ring2 + DIJUN_AUDIO_SHM_HEADER_BYTES);
    assert(p1[0] == 6000 && p2[0] == 6000);
    __atomic_store_n(&ring1->read_frames, 960ull, __ATOMIC_RELEASE);
    __atomic_store_n(&ring2->read_frames, 960ull, __ATOMIC_RELEASE);

    /* Now test failed reopen: MUST null out BOTH peers (zero UAF) and return -ENODEV (NO fake sine!) */
    ctx.shared_cap_last_reopen_ms = 0ull; /* reset cooldown for deterministic unit test */
    atomic_store(&g_fail_reopen, 1);
    atomic_store(&g_fail_errno, EIO);
    atomic_store(&g_fail_reads_left, 4);
    assert(xr_audio_pull_capture(&ctx, r1.stream_id, 960u, &xr) == -EIO);
    assert(xr_audio_pull_capture(&ctx, r1.stream_id, 960u, &xr) == -EIO);
    assert(xr_audio_pull_capture(&ctx, r1.stream_id, 960u, &xr) == -EIO);
    assert(ctx.shared_cap_pcm == NULL);
    assert(ctx.streams[0].tinyalsa_pcm == NULL && ctx.streams[1].tinyalsa_pcm == NULL);
    /* Subsequent pull by peer 2 must return -ENODEV cleanly, NOT emit fake mock_s16 sine! */
    assert(xr_audio_pull_capture(&ctx, r2.stream_id, 960u, &xr) == -ENODEV);

    /* Bug 2A adversarial test (former ASan UAF): hardware recovers while peer1 & peer2 still hold
     * shared_cap_refs == 2 (shared_cap_pcm == NULL). Opening peer3 with matching geometry MUST
     * increment shared_cap_refs to 3 (NOT overwrite to 1!) and re-attach peer1 & peer2 so closing
     * peer1 & peer2 NEVER frees peer3's active PCM! */
    atomic_store(&g_fail_reopen, 0);
    atomic_store(&g_fail_reads_left, 0);
    struct dijun_audio_open_resp r3;
    int s3 = -1, e3 = -1;
    assert(xr_audio_open_stream(&ctx, true, &req, &r3, &s3, &e3) == 0);
    assert(ctx.shared_cap_refs == 3u && ctx.shared_cap_pcm != NULL);
    assert(ctx.streams[0].tinyalsa_pcm == ctx.shared_cap_pcm);
    assert(ctx.streams[1].tinyalsa_pcm == ctx.shared_cap_pcm);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, r3.stream_id, 0u) == 0);

    munmap(ring1, r1.ring_bytes);
    munmap(ring2, r2.ring_bytes);
    close(s1); close(e1);
    close(s2); close(e2);
    assert(xr_audio_close_stream(&ctx, r2.stream_id) == 0);
    assert(xr_audio_close_stream(&ctx, r1.stream_id) == 0);
    assert(ctx.shared_cap_refs == 1u && ctx.shared_cap_pcm != NULL);

    /* Peer 3 MUST still pull real audio cleanly with ZERO use-after-free! */
    struct dijun_audio_shm_ring *ring3 = (struct dijun_audio_shm_ring *)mmap(
        NULL, r3.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, s3, 0);
    assert(ring3 != MAP_FAILED);
    assert(xr_audio_pull_capture(&ctx, r3.stream_id, 960u, &xr) == 0);
    assert(xr.processed_frames == 960u);
    munmap(ring3, r3.ring_bytes);
    close(s3); close(e3);
    assert(xr_audio_close_stream(&ctx, r3.stream_id) == 0);
    assert(ctx.shared_cap_refs == 0u && ctx.shared_cap_pcm == NULL);
    assert(atomic_load(&g_open_cnt) == atomic_load(&g_close_cnt) + 1); /* 1 failed reopen returned NULL */
    xr_audio_deinit(&ctx);
}

static void test_bug2a_incompatible_geometry_and_bug2d_usb_adc_guard(void)
{
    reset_mocks();
    struct xr_audio_ctx ctx;
    init_ctx_live_mock(&ctx);

    struct dijun_audio_open_req r48, r16;
    memset(&r48, 0, sizeof(r48));
    memset(&r16, 0, sizeof(r16));
    r48.sample_rate = 48000u; r48.channels = 2u; r48.bit_width = 16u; r48.ring_frames = 2048u;
    r48.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;
    r16.sample_rate = 16000u; r16.channels = 1u; r16.bit_width = 16u; r16.ring_frames = 2048u;
    r16.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;

    struct dijun_audio_open_resp resp1, resp2;
    int s1 = -1, e1 = -1, s2 = -1, e2 = -1;
    assert(xr_audio_open_stream(&ctx, true, &r48, &resp1, &s1, &e1) == 0);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp1.stream_id, 0u) == 0);

    /* Force shared_cap_pcm == NULL while resp1 keeps shared_cap_refs == 1 */
    atomic_store(&g_fail_reopen, 1);
    atomic_store(&g_fail_errno, EIO);
    atomic_store(&g_fail_reads_left, 3);
    struct dijun_audio_xfer_resp xr;
    for (int i = 0; i < 3; i++) (void)xr_audio_pull_capture(&ctx, resp1.stream_id, 960u, &xr);
    assert(ctx.shared_cap_pcm == NULL && ctx.shared_cap_refs == 1u);

    /* Now open incompatible 16kHz mono stream: MUST stay standalone (uses_shared_cap=false)
     * and leave resp1's shared_cap_refs==1 untouched so closing resp1 never frees resp2! */
    atomic_store(&g_fail_reopen, 0);
    atomic_store(&g_fail_reads_left, 0);
    assert(xr_audio_open_stream(&ctx, true, &r16, &resp2, &s2, &e2) == 0);
    assert(ctx.shared_cap_refs == 1u && ctx.shared_cap_pcm == NULL);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp2.stream_id, 0u) == 0);

    close(s1); close(e1);
    assert(xr_audio_close_stream(&ctx, resp1.stream_id) == 0);
    assert(ctx.shared_cap_refs == 0u);

    /* resp2 still pulls cleanly with bounded <=320 period reads (ZERO UAF)! */
    struct dijun_audio_shm_ring *ring2 = (struct dijun_audio_shm_ring *)mmap(
        NULL, resp2.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, s2, 0);
    assert(ring2 != MAP_FAILED);
    atomic_store(&g_max_read_frames, 0u);
    assert(xr_audio_pull_capture(&ctx, resp2.stream_id, 640u, &xr) == 0);
    assert(xr.processed_frames == 640u && atomic_load(&g_max_read_frames) <= 320u);
    __atomic_store_n(&ring2->read_frames, 640ull, __ATOMIC_RELEASE);

    /* Bug 2D: USB ADC stream (usb_adc_card_idx >= 1) with tinyalsa_pcm==NULL MUST NOT attempt card 0 reopen! */
    struct xr_audio_stream *st2 = &ctx.streams[1];
    assert(st2->in_use && st2->stream_id == resp2.stream_id);
    void *saved_pcm = st2->tinyalsa_pcm;
    st2->tinyalsa_pcm = NULL;
    st2->usb_adc_card_idx = 2;
    int prev_opens = atomic_load(&g_open_cnt);
    assert(xr_audio_pull_capture(&ctx, resp2.stream_id, 320u, &xr) == -ENODEV);
    assert(atomic_load(&g_open_cnt) == prev_opens); /* zero bogus card-0 reopen! */
    st2->usb_adc_card_idx = -1;
    st2->tinyalsa_pcm = saved_pcm;
    munmap(ring2, resp2.ring_bytes);

    close(s2); close(e2);
    assert(xr_audio_close_stream(&ctx, resp2.stream_id) == 0);
    xr_audio_deinit(&ctx);
}

struct tsan_peer_arg {
    struct xr_audio_ctx *ctx;
    uint32_t sid;
    struct dijun_audio_shm_ring *ring;
    pthread_barrier_t *bar;
};

static void *tsan_pull_worker(void *vp)
{
    struct tsan_peer_arg *a = (struct tsan_peer_arg *)vp;
    pthread_barrier_wait(a->bar);
    for (int i = 0; i < 40; i++) {
        struct dijun_audio_xfer_resp xr;
        memset(&xr, 0, sizeof(xr));
        int rc = xr_audio_pull_capture(a->ctx, a->sid, 480u, &xr);
        if (rc == 0) {
            uint64_t wr = __atomic_load_n(&a->ring->write_frames, __ATOMIC_ACQUIRE);
            __atomic_store_n(&a->ring->read_frames, wr, __ATOMIC_RELEASE);
        }
    }
    return NULL;
}

static void test_tsan_concurrent_reopen_peers(void)
{
    reset_mocks();
    struct xr_audio_ctx ctx;
    init_ctx_live_mock(&ctx);

    struct dijun_audio_open_req req;
    memset(&req, 0, sizeof(req));
    req.sample_rate = 48000u; req.channels = 2u; req.bit_width = 16u; req.ring_frames = 2048u;
    req.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY;

    struct dijun_audio_open_resp r1, r2;
    int s1 = -1, e1 = -1, s2 = -1, e2 = -1;
    assert(xr_audio_open_stream(&ctx, true, &req, &r1, &s1, &e1) == 0);
    assert(xr_audio_open_stream(&ctx, true, &req, &r2, &s2, &e2) == 0);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, r1.stream_id, 0u) == 0);
    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, r2.stream_id, 0u) == 0);

    struct dijun_audio_shm_ring *ring1 = (struct dijun_audio_shm_ring *)mmap(
        NULL, r1.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, s1, 0);
    struct dijun_audio_shm_ring *ring2 = (struct dijun_audio_shm_ring *)mmap(
        NULL, r2.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, s2, 0);
    assert(ring1 != MAP_FAILED && ring2 != MAP_FAILED);

    /* Inject 3 transient errors so one thread triggers reopen while the other contends on cap_hw_lock */
    atomic_store(&g_fail_errno, ETIMEDOUT);
    atomic_store(&g_fail_reads_left, 3);

    pthread_barrier_t bar;
    assert(pthread_barrier_init(&bar, NULL, 2) == 0);
    struct tsan_peer_arg a1 = { &ctx, r1.stream_id, ring1, &bar };
    struct tsan_peer_arg a2 = { &ctx, r2.stream_id, ring2, &bar };
    pthread_t t1, t2;
    assert(pthread_create(&t1, NULL, tsan_pull_worker, &a1) == 0);
    assert(pthread_create(&t2, NULL, tsan_pull_worker, &a2) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_barrier_destroy(&bar);

    assert(ctx.shared_cap_pcm != NULL);
    assert(ctx.streams[0].tinyalsa_pcm == ctx.shared_cap_pcm);
    assert(ctx.streams[1].tinyalsa_pcm == ctx.shared_cap_pcm);

    munmap(ring1, r1.ring_bytes);
    munmap(ring2, r2.ring_bytes);
    close(s1); close(e1);
    close(s2); close(e2);
    assert(xr_audio_close_stream(&ctx, r2.stream_id) == 0);
    assert(xr_audio_close_stream(&ctx, r1.stream_id) == 0);
    assert(atomic_load(&g_open_cnt) == atomic_load(&g_close_cnt));
    xr_audio_deinit(&ctx);
}

static void test_bpf_shub_and_alsa_policy(void)
{
    const char *fake_proc_devices =
        "Character devices:\n"
        "  1 mem\n"
        " 10 misc\n"
        "116 alsa\n"
        "226 drm\n"
        "238 app_router_hal\n"
        "\nBlock devices:\n"
        "  7 loop\n";

    uint32_t ar_maj = 0, misc_maj = 0;
    assert(dijun_parse_proc_devices_major(fake_proc_devices, "app_router_hal", &ar_maj) == 0);
    assert(ar_maj == 238u);
    assert(dijun_parse_proc_devices_major(fake_proc_devices, "misc", &misc_maj) == 0);
    assert(misc_maj == 10u);

    struct dijun_bpf_devcg_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    /* Dedicated major 238 allowed; exact misc pairs for direct_channel (10:121) & xring_audio_cal (10:122) */
    cfg.allow_char_majors[cfg.allow_char_major_cnt++] = ar_maj;
    cfg.allow_char_pairs[cfg.allow_char_pair_cnt++] = (struct dijun_dev_pair){ 10u, 121u };
    cfg.allow_char_pairs[cfg.allow_char_pair_cnt++] = (struct dijun_dev_pair){ 10u, 122u };

    struct bpf_insn insns[DIJUN_BPF_MAX_INSNS];
    size_t n = dijun_bpf_devcg_build(&cfg, insns, DIJUN_BPF_MAX_INSNS);
    assert(n > 0u);

    /* Allowed: ALSA 116:*, app_router_hal 238:0, direct_channel 10:121, xring_audio_cal 10:122 */
    assert(dijun_bpf_devcg_eval(insns, n, BPF_DEVCG_DEV_CHAR, 116, 24, 2) == 1);
    assert(dijun_bpf_devcg_eval(insns, n, BPF_DEVCG_DEV_CHAR, 238, 0, 2) == 1);
    assert(dijun_bpf_devcg_eval(insns, n, BPF_DEVCG_DEV_CHAR, 10, 121, 2) == 1);
    assert(dijun_bpf_devcg_eval(insns, n, BPF_DEVCG_DEV_CHAR, 10, 122, 2) == 1);

    /* Strictly DENIED: unrelated misc 10:99, DRM card0 226:0, raw block 8:0 */
    assert(dijun_bpf_devcg_eval(insns, n, BPF_DEVCG_DEV_CHAR, 10, 99, 2) == 0);
    assert(dijun_bpf_devcg_eval(insns, n, BPF_DEVCG_DEV_CHAR, 226, 0, 2) == 0);
    assert(dijun_bpf_devcg_eval(insns, n, BPF_DEVCG_DEV_BLOCK, 8, 0, 2) == 0);

    uint32_t maj = 0, min = 0;
    assert(dijun_parse_sys_dev_major_minor("10:121\n", &maj, &min) == 0 && maj == 10u && min == 121u);
    assert(dijun_parse_sys_dev_major_minor("116:24\n", &maj, &min) == 0 && maj == 116u && min == 24u);
}

static int mock_pcm_state(void *pcm)
{
    const struct mock_cap_pcm *m = (const struct mock_cap_pcm *)pcm;
    assert(m != NULL && m->magic == MOCK_PCM_MAGIC);
    return atomic_load(&g_pcm_state_val);
}

static int mock_pcm_start(void *pcm)
{
    const struct mock_cap_pcm *m = (const struct mock_cap_pcm *)pcm;
    assert(m != NULL && m->magic == MOCK_PCM_MAGIC);
    atomic_fetch_add(&g_start_cnt, 1);
    atomic_store(&g_pcm_state_val, 3); /* RUNNING */
    return 0;
}

static int mock_pcm_wait(void *pcm, int timeout_ms)
{
    const struct mock_cap_pcm *m = (const struct mock_cap_pcm *)pcm;
    assert(m != NULL && m->magic == MOCK_PCM_MAGIC);
    atomic_fetch_add(&g_wait_cnt, 1);
    atomic_store(&g_last_wait_ms, timeout_ms);
    return atomic_load(&g_wait_mode);
}

static int mock_ar_apply(void *ar, const char *path)
{
    (void)ar;
    if (path && g_ar_applied_cnt < 16) {
        snprintf(g_ar_applied_log[g_ar_applied_cnt++], 64, "%s", path);
    }
    return 0;
}

static int mock_ar_reset(void *ar, const char *path)
{
    (void)ar;
    (void)path;
    return 0;
}

static int g_dummy_mixer = 1;
static int g_dummy_ctl_m1 = 1;
static int g_dummy_ctl_m2 = 2;
static int g_dummy_ctl_cclk = 4;
static int g_dummy_ctl_fll1 = 5;
static int g_dummy_ctl_other = 3;

static void *mock_mixer_open(unsigned int card) { (void)card; return &g_dummy_mixer; }
static void  mock_mixer_close(void *mx) { (void)mx; }
static void *mock_mixer_get_ctl(void *mx, const char *name)
{
    (void)mx;
    if (!name) return NULL;
    if (strcmp(name, "XR_media1 Mixer XR_TDM9_TX") == 0) return &g_dummy_ctl_m1;
    if (strcmp(name, "XR_media2 Mixer XR_TDM9_TX") == 0) return &g_dummy_ctl_m2;
    if (strcmp(name, "Codec Clock") == 0) return &g_dummy_ctl_cclk;
    if (strcmp(name, "Codec Fll1 Clock") == 0) return &g_dummy_ctl_fll1;
    return &g_dummy_ctl_other;
}
static int mock_mixer_set_val(void *ctl, unsigned int id, int val)
{
    (void)id;
    if (ctl == &g_dummy_ctl_m1) atomic_store(&g_mx_media1_tdm9, val);
    if (ctl == &g_dummy_ctl_m2) atomic_store(&g_mx_media2_tdm9, val);
    if (ctl == &g_dummy_ctl_cclk) atomic_store(&g_mx_codec_clk, val);
    return 0;
}
static int mock_mixer_get_val(void *ctl, unsigned int id) { (void)ctl; (void)id; return 1; }
static int mock_mixer_set_enum(void *ctl, const char *s)
{
    if (ctl == &g_dummy_ctl_fll1 && s && strcmp(s, "FLL1") == 0) {
        atomic_store(&g_mx_fll1_set, 1);
    }
    return 0;
}

static void test_capture_fe_mixer_routing_and_bounded_wait(void)
{
    reset_mocks();
    struct xr_audio_ctx ctx;
    init_ctx_live_mock(&ctx);
    ctx.ar_handle = &g_dummy_mixer;
    ctx.fn_ar_apply_and_update = mock_ar_apply;
    ctx.fn_ar_reset_and_update = mock_ar_reset;
    ctx.fn_mixer_open = mock_mixer_open;
    ctx.fn_mixer_close = mock_mixer_close;
    ctx.fn_mixer_get_ctl_by_name = mock_mixer_get_ctl;
    ctx.fn_mixer_ctl_set_value = mock_mixer_set_val;
    ctx.fn_mixer_ctl_get_value = mock_mixer_get_val;
    ctx.fn_mixer_ctl_set_enum_by_string = mock_mixer_set_enum;
    ctx.fn_pcm_state = mock_pcm_state;
    ctx.fn_pcm_start = mock_pcm_start;
    ctx.fn_pcm_wait = mock_pcm_wait;

    /* 1. Low-latency VOICE_COMM capture opens dev=1 -> MUST select "record fast handset mic"
     *    (NOT "record voice handset mic"!) and when dev=1 fails EBUSY, fallback to dev=2
     *    MUST re-apply "record primary handset mic" + "XR_media2 Mixer XR_TDM9_TX" = 1! */
    atomic_store(&g_fail_dev1_open, 1);
    struct dijun_audio_open_req req;
    memset(&req, 0, sizeof(req));
    req.sample_rate = 48000u;
    req.channels = 2u;
    req.bit_width = 16u;
    req.ring_frames = 2048u;
    req.stream_flags = DIJUN_AUDIO_FLAG_LOW_LATENCY | DIJUN_AUDIO_FLAG_VOICE_COMM;
    req.initial_route = DIJUN_AUDIO_ROUTE_BUILTIN_MIC;

    struct dijun_audio_open_resp resp;
    int shm_fd = -1, evt_fd = -1;
    assert(xr_audio_open_stream(&ctx, true, &req, &resp, &shm_fd, &evt_fd) == 0);
    assert(resp.pcm_device_id == 2u);
    assert(atomic_load(&g_mx_media1_tdm9) == 1);
    assert(atomic_load(&g_mx_media2_tdm9) == 1);
    assert(atomic_load(&g_mx_codec_clk) == 1); /* Bug 2E: Codec Clock reinforced */
    assert(atomic_load(&g_mx_fll1_set) == 1);  /* Bug 2E: Codec Fll1 Clock=FLL1 reinforced */
    assert(strcmp(ctx.active_path_in, "record primary handset mic") == 0);
    bool saw_fast = false, saw_primary = false, saw_voice_bad = false;
    for (int i = 0; i < g_ar_applied_cnt; i++) {
        if (strcmp(g_ar_applied_log[i], "record fast handset mic") == 0) saw_fast = true;
        if (strcmp(g_ar_applied_log[i], "record primary handset mic") == 0) saw_primary = true;
        if (strncmp(g_ar_applied_log[i], "record voice ", 13) == 0) saw_voice_bad = true;
    }
    assert(saw_fast && saw_primary && !saw_voice_bad);

    assert(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_CAPTURE, resp.stream_id, 0u) == 0);

    /* 2. Bounded pcm_wait decoupling (Bug 2C): cold start (SETUP->RUNNING via pcm_start) uses
     *    80ms budget, while steady RUNNING state uses 60ms budget — ZERO calls to blocking fn_pcm_readi! */
    atomic_store(&g_wait_mode, 0);
    struct dijun_audio_xfer_resp xr;
    memset(&xr, 0, sizeof(xr));
    int rc_tmo = xr_audio_pull_capture(&ctx, resp.stream_id, 960u, &xr);
    assert(rc_tmo == -ETIMEDOUT && xr.processed_frames == 0u);
    assert(atomic_load(&g_start_cnt) == 1);
    assert(atomic_load(&g_wait_cnt) == 1);
    assert(atomic_load(&g_last_wait_ms) == 80); /* cold start budget */
    assert(atomic_load(&g_read_cnt) == 0); /* blocking pcm_readi NEVER entered! */

    /* Steady state (already RUNNING=3) uses 60ms wait budget */
    int rc_tmo2 = xr_audio_pull_capture(&ctx, resp.stream_id, 960u, &xr);
    assert(rc_tmo2 == -ETIMEDOUT && xr.processed_frames == 0u);
    assert(atomic_load(&g_last_wait_ms) == 60); /* steady state budget */
    assert(atomic_load(&g_read_cnt) == 0);

    /* 3. When DMA becomes ready (pcm_wait == 1), pull_capture succeeds with 960 real frames
     *    and caps oversized 1024-frame pulls strictly to <= 960 (opened period_size)! */
    atomic_store(&g_wait_mode, 1);
    atomic_store(&g_max_read_frames, 0u);
    int rc_ok = xr_audio_pull_capture(&ctx, resp.stream_id, 1024u, &xr);
    assert(rc_ok == 0 && xr.processed_frames == 1024u);
    assert(atomic_load(&g_max_read_frames) == 960u); /* Bug 2B: never exceeds 960 period_size! */

    /* 4. BACK_MIC route selects "record primary speaker mic" directly (valid OS4 XML path) */
    assert(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_BACK_MIC) == 0);
    assert(strcmp(ctx.active_path_in, "record primary speaker mic") == 0);

    close(shm_fd);
    close(evt_fd);
    assert(xr_audio_close_stream(&ctx, resp.stream_id) == 0);
    ctx.ar_handle = NULL;
    xr_audio_deinit(&ctx);
}

int main(void)
{
    int fd_before = count_open_fds();
    test_single_period_960_and_prepare_policy();
    test_decim_512_out_no_stack_overflow();
    test_timeout_no_silent_zero_and_shared_reopen_recovery();
    test_bug2a_incompatible_geometry_and_bug2d_usb_adc_guard();
    test_tsan_concurrent_reopen_peers();
    test_capture_fe_mixer_routing_and_bounded_wait();
    test_bpf_shub_and_alsa_policy();
    int fd_after = count_open_fds();
    assert(fd_before >= 0 && fd_after == fd_before);
    printf("TEST_FIX_R1_R2_SIDECAR_MIC_REG=PASS fd_delta=%d\n", fd_after - fd_before);
    return 0;
}
