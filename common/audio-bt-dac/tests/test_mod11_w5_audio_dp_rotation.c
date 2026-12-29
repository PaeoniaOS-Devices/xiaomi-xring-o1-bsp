/* SPDX-License-Identifier: Apache-2.0
 * test_mod11_w5_audio_dp_rotation.c - MOD11-W5 3-mode host verification suite
 * Covers:
 *   1. XR_MI2S0_RX (with legacy FK_XR_MI2S0_RX fallback) ALSA mixer kcontrol programming (long[4] LP64 ABI, 32B) strictly
 *      BEFORE pcm_open & pcm_prepare; bit_width <= 24 kernel invariant (32->24, never 32);
 *      EDID SAD clamping from DIJUN_DP_AUDIO_STATE_PATH.
 *   2. DP-1 MI2S0 bit-exact 8ch s24le 192kHz & 8ch s32le 96kHz 1024-frame burst (>8192B raw_stage)
 *      byte-exact CRC32 + memcmp passthrough, plus -EPIPE BE reconfigure & prepare recovery.
 *   3. DP unplug -> SPEAKER route restore re-enabling B/T AMP Enable Switch with safe gains.
 *   4. Dual-speaker landscape L/R swap on 0/90/180/270 deg + auto_rotate_lr=0 using asymmetric PCM.
 *   5. Live Audio VDI (dijun_audio_vdi.c, PIN_VDI_OUT_HDMI) <-> Sidecar Bridge (xr_audio_backend.c)
 *      E2E for 8ch s24le 192k, 6ch s32le 96k, 8ch float32 96k, and EDID 8ch->6ch clamp,
 *      verifying ZERO -EPROTO, ZERO stack overflow, ZERO downmix, and fd_delta == 0.
 */
#define _GNU_SOURCE
#include "dijun_sidecar_bridge.h"
#include "dijun_sidecar_protocol.h"
#include "iaudio_manager_vdi.h"
#include "xr_audio_backend.h"

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                         \
    do {                                                                         \
        if ((cond)) {                                                            \
            g_pass++;                                                            \
        } else {                                                                 \
            g_fail++;                                                            \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));    \
        }                                                                        \
    } while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        if (atoi(e->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

static uint32_t calc_crc32(const uint8_t *buf, size_t len) {
    uint32_t c = ~0u;
    for (size_t i = 0; i < len; i++) {
        c ^= (uint32_t)buf[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(c & 1u));
            c = (c >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~c;
}

static void write_file_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        (void)write(fd, s, strlen(s));
        close(fd);
    }
}

/* ==================== Mock tinyalsav2 + mixer for ordering & byte capture ==================== */
#define MOCK_CAP_BYTES (128u * 1024u)
#define MOCK_LOG_MAX   64

struct mock_hw_state {
    pthread_mutex_t mu;
    int seq;
    int last_mi2s0_seq;
    int last_pcm_open_seq;
    int last_pcm_prepare_seq;
    int mi2s0_set_cnt;
    char mi2s0_last_name[32];
    long mi2s0_vals[4];
    size_t mi2s0_count;
    int b_amp_enable;
    int t_amp_enable;
    int pcm_open_cnt;
    int pcm_prepare_cnt;
    int pcm_write_cnt;
    int inject_epipe_once;
    struct tinyalsa_pcm_config last_pcm_cfg;
    uint8_t captured[MOCK_CAP_BYTES];
    size_t captured_bytes;
};

static struct mock_hw_state g_hw;

static int g_dummy_mixer = 1;
static int g_dummy_ctl_mi2s0 = 2;
static int g_dummy_ctl_b_amp = 3;
static int g_dummy_ctl_t_amp = 4;
static int g_dummy_ctl_other = 5;
static int g_dummy_pcm = 6;

static void mock_hw_reset(void) {
    pthread_mutex_lock(&g_hw.mu);
    g_hw.seq = 0;
    g_hw.last_mi2s0_seq = 0;
    g_hw.last_pcm_open_seq = 0;
    g_hw.last_pcm_prepare_seq = 0;
    g_hw.mi2s0_set_cnt = 0;
    g_hw.mi2s0_last_name[0] = '\0';
    memset(g_hw.mi2s0_vals, 0, sizeof(g_hw.mi2s0_vals));
    g_hw.mi2s0_count = 0;
    g_hw.b_amp_enable = -1;
    g_hw.t_amp_enable = -1;
    g_hw.pcm_open_cnt = 0;
    g_hw.pcm_prepare_cnt = 0;
    g_hw.pcm_write_cnt = 0;
    g_hw.inject_epipe_once = 0;
    memset(&g_hw.last_pcm_cfg, 0, sizeof(g_hw.last_pcm_cfg));
    g_hw.captured_bytes = 0;
    pthread_mutex_unlock(&g_hw.mu);
}

static void *mock_mixer_open(unsigned int card) {
    (void)card;
    return &g_dummy_mixer;
}
static void mock_mixer_close(void *m) { (void)m; }
static void *mock_mixer_get_ctl_by_name(void *m, const char *name) {
    (void)m;
    if (!name) return NULL;
    if (strcmp(name, "XR_MI2S0_RX") == 0 || strcmp(name, "FK_XR_MI2S0_RX") == 0) {
        pthread_mutex_lock(&g_hw.mu);
        snprintf(g_hw.mi2s0_last_name, sizeof(g_hw.mi2s0_last_name), "%s", name);
        pthread_mutex_unlock(&g_hw.mu);
        return &g_dummy_ctl_mi2s0;
    }
    if (strcmp(name, "B AMP Enable Switch") == 0) return &g_dummy_ctl_b_amp;
    if (strcmp(name, "T AMP Enable Switch") == 0) return &g_dummy_ctl_t_amp;
    return &g_dummy_ctl_other;
}
static int mock_mixer_ctl_set_array(void *ctl, const void *arr, size_t count) {
    pthread_mutex_lock(&g_hw.mu);
    if (ctl == &g_dummy_ctl_mi2s0 && arr && count == 4u) {
        g_hw.last_mi2s0_seq = ++g_hw.seq;
        g_hw.mi2s0_set_cnt++;
        g_hw.mi2s0_count = count;
        memcpy(g_hw.mi2s0_vals, arr, 4u * sizeof(long));
    }
    pthread_mutex_unlock(&g_hw.mu);
    return 0;
}
static int mock_mixer_ctl_set_value(void *ctl, unsigned int id, int val) {
    (void)id;
    pthread_mutex_lock(&g_hw.mu);
    if (ctl == &g_dummy_ctl_b_amp) g_hw.b_amp_enable = val;
    if (ctl == &g_dummy_ctl_t_amp) g_hw.t_amp_enable = val;
    pthread_mutex_unlock(&g_hw.mu);
    return 0;
}
static int mock_mixer_ctl_get_value(void *ctl, unsigned int id) {
    (void)ctl;
    (void)id;
    return 0;
}
static void *mock_pcm_open(unsigned int card, unsigned int device, unsigned int flags, const void *cfg) {
    (void)card;
    (void)device;
    (void)flags;
    pthread_mutex_lock(&g_hw.mu);
    g_hw.last_pcm_open_seq = ++g_hw.seq;
    g_hw.pcm_open_cnt++;
    if (cfg) memcpy(&g_hw.last_pcm_cfg, cfg, sizeof(g_hw.last_pcm_cfg));
    pthread_mutex_unlock(&g_hw.mu);
    return &g_dummy_pcm;
}
static int mock_pcm_is_ready(const void *pcm) { return pcm != NULL ? 1 : 0; }
static int mock_pcm_close(void *pcm) { (void)pcm; return 0; }
static int mock_pcm_prepare(void *pcm) {
    (void)pcm;
    pthread_mutex_lock(&g_hw.mu);
    g_hw.last_pcm_prepare_seq = ++g_hw.seq;
    g_hw.pcm_prepare_cnt++;
    pthread_mutex_unlock(&g_hw.mu);
    return 0;
}
static int mock_pcm_writei(void *pcm, const void *data, unsigned int frame_count) {
    (void)pcm;
    pthread_mutex_lock(&g_hw.mu);
    if (g_hw.inject_epipe_once) {
        g_hw.inject_epipe_once = 0;
        pthread_mutex_unlock(&g_hw.mu);
        errno = EPIPE;
        return -EPIPE;
    }
    uint32_t sb = 2u;
    if (g_hw.last_pcm_cfg.format == TINYALSA_PCM_FORMAT_S32) sb = 4u;
    else if (g_hw.last_pcm_cfg.format == TINYALSA_PCM_FORMAT_S24_3LE) sb = 3u;
    size_t nbytes = (size_t)frame_count * g_hw.last_pcm_cfg.channels * sb;
    if (g_hw.captured_bytes + nbytes <= MOCK_CAP_BYTES) {
        memcpy(g_hw.captured + g_hw.captured_bytes, data, nbytes);
        g_hw.captured_bytes += nbytes;
    }
    g_hw.pcm_write_cnt++;
    pthread_mutex_unlock(&g_hw.mu);
    return (int)frame_count;
}
static const char *mock_pcm_get_error(const void *pcm) { (void)pcm; return "mock_ok"; }

static void wire_mock_hw(struct xr_audio_ctx *ctx) {
    ctx->mock_mode = false; /* Exercise real mixer/pcm paths through our hooks! */
    ctx->fn_mixer_open = mock_mixer_open;
    ctx->fn_mixer_close = mock_mixer_close;
    ctx->fn_mixer_get_ctl_by_name = mock_mixer_get_ctl_by_name;
    ctx->fn_mixer_ctl_set_array = mock_mixer_ctl_set_array;
    ctx->fn_mixer_ctl_set_value = mock_mixer_ctl_set_value;
    ctx->fn_mixer_ctl_get_value = mock_mixer_ctl_get_value;
    ctx->fn_pcm_open = mock_pcm_open;
    ctx->fn_pcm_is_ready = mock_pcm_is_ready;
    ctx->fn_pcm_close = mock_pcm_close;
    ctx->fn_pcm_prepare = mock_pcm_prepare;
    ctx->fn_pcm_writei = mock_pcm_writei;
    ctx->fn_pcm_get_error = mock_pcm_get_error;
}

/* ==================== Case 1 & 2 & 3: Direct xr_audio_backend DP-1 MI2S0 & unplug ==================== */
static void test_dp_mi2s0_be_and_passthrough(const char *tmpdir) {
    char edid_path[256];
    char pol_path[256];
    snprintf(edid_path, sizeof(edid_path), "%s/dp_audio.state", tmpdir);
    snprintf(pol_path, sizeof(pol_path), "%s/dp_audio_policy.conf", tmpdir);
    write_file_str(pol_path, "dp_bit_exact_lpcm=1\n");
    setenv("DIJUN_DP_AUDIO_POLICY_PATH", pol_path, 1);
    unlink(edid_path);
    setenv("DIJUN_DP_AUDIO_STATE_PATH", edid_path, 1);

    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "Case1: xr_audio_init");
    wire_mock_hw(&ctx);
    mock_hw_reset();

    /* 1a: 192kHz / 24-bit / 8ch -> FK_XR_MI2S0_RX = [192000, 24, 8, 4(S24_3LE)] BEFORE pcm_open & prepare */
    struct dijun_audio_open_req oreq = {
        .sample_rate = 192000u,
        .channels = 8u,
        .bit_width = 24u,
        .stream_flags = DIJUN_AUDIO_FLAG_MULTICHANNEL | DIJUN_AUDIO_FLAG_DP_BIT_EXACT,
        .initial_route = DIJUN_AUDIO_ROUTE_DP_AUX,
        .ring_frames = 2048u,
    };
    struct dijun_audio_open_resp oresp = {0};
    int sfd = -1, efd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "Case1a: open 8ch s24le 192k");
    CHECK(sfd >= 0 && efd >= 0, "Case1a: valid shm/evt fds");
    CHECK(g_hw.mi2s0_set_cnt >= 1, "Case1a: XR_MI2S0_RX written");
    CHECK(strcmp(g_hw.mi2s0_last_name, "XR_MI2S0_RX") == 0,
          "Case1a: prefers OS4 XR_MI2S0_RX over legacy FK_XR_MI2S0_RX");
    CHECK(g_hw.last_mi2s0_seq > 0 && g_hw.last_pcm_open_seq > g_hw.last_mi2s0_seq,
          "Case1a: FK_XR_MI2S0_RX programmed STRICTLY before pcm_open");
    CHECK(g_hw.mi2s0_count == 4u &&
          g_hw.mi2s0_vals[0] == 192000L && g_hw.mi2s0_vals[1] == 24L &&
          g_hw.mi2s0_vals[2] == 8L && g_hw.mi2s0_vals[3] == (long)TINYALSA_PCM_FORMAT_S24_3LE,
          "Case1a: FK_XR_MI2S0_RX == [192000, 24, 8, S24_3LE]");
    CHECK(g_hw.last_pcm_cfg.rate == 192000u && g_hw.last_pcm_cfg.channels == 8u &&
          g_hw.last_pcm_cfg.format == TINYALSA_PCM_FORMAT_S24_3LE,
          "Case1a: pcm_open cfg matches 192k/8ch/S24_3LE");

    /* Start stream -> BE re-programmed strictly BEFORE pcm_prepare */
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "Case1a: start");
    CHECK(g_hw.last_pcm_prepare_seq > g_hw.last_mi2s0_seq, "Case1a: BE configured before pcm_prepare");

    /* Case 2a: Push 1024 frames of 8ch s24le (24576B > 8192B raw_stage) -> verify byte-exact CRC32 + memcmp */
    size_t ring_map_sz = oresp.ring_bytes;
    struct dijun_audio_shm_ring *ring = mmap(NULL, ring_map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    CHECK(ring != MAP_FAILED, "Case2a: mmap shm ring");
    CHECK(ring->bytes_per_frame == 24u, "Case2a: 8ch s24le bpf == 24");

    const uint32_t nframes = 1024u;
    const size_t total_bytes = (size_t)nframes * 24u;
    uint8_t *pat24 = (uint8_t *)malloc(total_bytes);
    for (size_t i = 0; i < total_bytes; i++) pat24[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
    uint32_t exp_crc = calc_crc32(pat24, total_bytes);

    uint8_t *ring_data = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    memcpy(ring_data, pat24, total_bytes);
    __atomic_store_n(&ring->write_frames, nframes, __ATOMIC_RELEASE);

    /* Inject -EPIPE on first pcm_writei -> verify BE reconfigure + pcm_prepare + full retry */
    g_hw.inject_epipe_once = 1;
    int pre_be_cnt = g_hw.mi2s0_set_cnt;
    int pre_prep_cnt = g_hw.pcm_prepare_cnt;

    struct dijun_audio_xfer_resp xresp = {0};
    CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, nframes, &xresp) == 0, "Case2a: commit 1024f 8ch s24le");
    CHECK(xresp.processed_frames == nframes, "Case2a: processed_frames == 1024");
    CHECK(g_hw.mi2s0_set_cnt > pre_be_cnt && g_hw.pcm_prepare_cnt > pre_prep_cnt,
          "Case2a: -EPIPE triggered BE reconfigure + pcm_prepare recovery");
    CHECK(g_hw.captured_bytes == total_bytes, "Case2a: exact 24576B captured");
    CHECK(memcmp(g_hw.captured, pat24, total_bytes) == 0, "Case2a: byte-exact memcmp");
    CHECK(calc_crc32(g_hw.captured, g_hw.captured_bytes) == exp_crc, "Case2a: byte-exact CRC32");

    free(pat24);
    munmap(ring, ring_map_sz);
    close(sfd);
    close(efd);
    CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "Case2a: close stream");

    /* Case 2a-bis: Real dijun_drm.c dp_audio.state format (sample_rates_mask=0x07 -> 48kHz cap, NO max_rate key!)
     * + anti-slow-motion invariants + stale FK_XR_MI2S0_RX BE reset on non-bit-exact stereo stream! */
    write_file_str(edid_path,
                   "connected=1\n"
                   "audio_sink=1\n"
                   "dai=MI2S0\n"
                   "sad_count=2\n"
                   "max_channels=6\n"
                   "sample_rates_mask=0x07\n");
    xr_audio_load_dp_edid_state(&ctx);
    CHECK(ctx.dp_edid_present && ctx.dp_edid_connected && ctx.dp_edid_audio_sink,
          "Case2a-bis: parsed real dijun_drm.c connected=1 audio_sink=1");
    CHECK(ctx.dp_edid_rates_mask == 0x07u && ctx.dp_edid_max_rate_hz == 48000u && ctx.dp_edid_max_ch == 6u,
          "Case2a-bis: derived 48kHz cap & 6ch from sample_rates_mask=0x07");

    /* 192kHz / 8ch on 48kHz-only sink MUST return -ENOTSUP (refuse 4x slow-motion!) */
    {
        struct dijun_audio_open_req mreq = {
            .sample_rate = 192000u,
            .channels = 8u,
            .bit_width = 24u,
            .stream_flags = DIJUN_AUDIO_FLAG_MULTICHANNEL | DIJUN_AUDIO_FLAG_DP_BIT_EXACT,
            .initial_route = DIJUN_AUDIO_ROUTE_DP_AUX,
            .ring_frames = 2048u,
        };
        struct dijun_audio_open_resp mresp = {0};
        int msfd = -1, mefd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &mreq, &mresp, &msfd, &mefd) == -ENOTSUP,
              "Case2a-bis: 192kHz 8ch on 48kHz EDID sink rejected (-ENOTSUP, zero slow-motion)");
    }

    /* 96kHz / 2ch on 48kHz-only sink MUST cleanly fall back to PATH B stereo SRC (96k -> 48k, 1.0x speed!) */
    {
        mock_hw_reset();
        struct dijun_audio_open_req sreq = {
            .sample_rate = 96000u,
            .channels = 2u,
            .bit_width = 24u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY | DIJUN_AUDIO_FLAG_DP_BIT_EXACT,
            .initial_route = DIJUN_AUDIO_ROUTE_DP_AUX,
            .ring_frames = 2048u,
        };
        struct dijun_audio_open_resp sresp = {0};
        int ssfd = -1, sefd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &sreq, &sresp, &ssfd, &sefd) == 0,
              "Case2a-bis: 96kHz 2ch on 48kHz EDID sink opens in SRC fallback");
        CHECK((sresp.stream_flags & DIJUN_AUDIO_FLAG_DP_BIT_EXACT) == 0u,
              "Case2a-bis: DP_BIT_EXACT cleared on rate-mismatched stereo SRC fallback");
        CHECK(g_hw.mi2s0_vals[0] == 48000L && g_hw.mi2s0_vals[1] == 16L &&
              g_hw.mi2s0_vals[2] == 2L && g_hw.mi2s0_vals[3] == (long)TINYALSA_PCM_FORMAT_S16,
              "Case2a-bis: FK_XR_MI2S0_RX reset to [48000,16,2,S16] for SRC fallback");
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, sresp.stream_id, 0u) == 0, "Case2a-bis: start SRC");
        struct dijun_audio_shm_ring *sr = mmap(NULL, sresp.ring_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, ssfd, 0);
        CHECK(sr != MAP_FAILED && sr->sample_rate == 96000u && sr->bytes_per_frame == 4u,
              "Case2a-bis: SRC ring is 96kHz 2ch S16");
        int16_t *pcm = (int16_t *)((uint8_t *)sr + DIJUN_AUDIO_SHM_HEADER_BYTES);
        for (uint32_t i = 0; i < 512u * 2u; ++i) pcm[i] = (int16_t)(1000 * ((i & 2u) ? 1 : -1));
        __atomic_store_n(&sr->write_frames, 512u, __ATOMIC_RELEASE);
        struct dijun_audio_xfer_resp sx = {0};
        CHECK(xr_audio_commit_render(&ctx, sresp.stream_id, 512u, &sx) == 0 && sx.processed_frames == 512u,
              "Case2a-bis: 96k->48k SRC commit ok");
        /* 512 frames @ 96kHz resampled to 48kHz -> ~256 frames (1024B), NEVER 512 frames (2048B) */
        CHECK(g_hw.captured_bytes >= 900u && g_hw.captured_bytes <= 1150u,
              "Case2a-bis: 96k->48k SRC produced ~256 frames (1.0x speed, NOT 2x slow-motion!)");
        munmap(sr, sresp.ring_bytes);
        close(ssfd);
        close(sefd);
        CHECK(xr_audio_close_stream(&ctx, sresp.stream_id) == 0, "Case2a-bis: close SRC");
    }

        /* Case 2a-ter (b000029 T3 P0-2): Non-bit-exact DP_AUX stereo full-scale balance check.
         * External DP sinks have NO CS35L43 DSP1 (+5 dB) boost, so reusing the speaker's
         * asymmetric -8.5/-6.0 dBFS limiter would attenuate DP audio and skew L/R by 2.5 dB. */
        {
            const uint32_t rates[2] = { 48000u, 44100u };
            for (int ri = 0; ri < 2; ri++) {
                mock_hw_reset();
                struct dijun_audio_open_req dreq = {
                    .sample_rate = rates[ri],
                    .channels = 2u,
                    .bit_width = 16u,
                    .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY, /* non-bit-exact DP */
                    .initial_route = DIJUN_AUDIO_ROUTE_DP_AUX,
                    .ring_frames = 4096u,
                };
                struct dijun_audio_open_resp dresp = {0};
                int dsfd = -1, defd = -1;
                CHECK(xr_audio_open_stream(&ctx, false, &dreq, &dresp, &dsfd, &defd) == 0,
                      "Case2a-ter: open non-bit-exact DP stereo");
                CHECK((dresp.stream_flags & DIJUN_AUDIO_FLAG_DP_BIT_EXACT) == 0u,
                      "Case2a-ter: non-bit-exact DP_BIT_EXACT==0");
                CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, dresp.stream_id, 0u) == 0,
                      "Case2a-ter: start non-bit-exact DP stereo");
                struct dijun_audio_shm_ring *dr = mmap(NULL, dresp.ring_bytes,
                                                       PROT_READ | PROT_WRITE, MAP_SHARED, dsfd, 0);
                CHECK(dr != MAP_FAILED, "Case2a-ter: mmap ring");
                int16_t *pcm = (int16_t *)((uint8_t *)dr + DIJUN_AUDIO_SHM_HEADER_BYTES);
                const uint32_t nf = 2048u;
                for (uint32_t i = 0; i < nf; i++) {
                    int16_t v = (int16_t)(32000.0 * sin(2.0 * 3.14159265358979323846 * 1000.0 * (double)i / (double)rates[ri]));
                    pcm[i * 2u]      = v;
                    pcm[i * 2u + 1u] = v;
                }
                __atomic_store_n(&dr->write_frames, nf, __ATOMIC_RELEASE);
                uint64_t sl_before = ctx.stat_soft_limited_samples;
                struct dijun_audio_xfer_resp dx = {0};
                CHECK(xr_audio_commit_render(&ctx, dresp.stream_id, nf, &dx) == 0 && dx.processed_frames == nf,
                      "Case2a-ter: commit full-scale non-bit-exact DP stereo");
                CHECK(ctx.stat_soft_limited_samples == sl_before,
                      "Case2a-ter: non-bit-exact DP bypasses speaker soft limiter (0 hits)");

                const int16_t *cap = (const int16_t *)g_hw.captured;
                size_t cap_frames = g_hw.captured_bytes / 4u;
                CHECK(cap_frames >= 1024u, "Case2a-ter: captured >= 1024 stereo frames");
                double e0 = 0.0, e1 = 0.0;
                int32_t pk0 = 0, pk1 = 0;
                for (size_t i = 256u; i < cap_frames; i++) {
                    int32_t a0 = cap[i * 2u];
                    int32_t a1 = cap[i * 2u + 1u];
                    e0 += (double)a0 * (double)a0;
                    e1 += (double)a1 * (double)a1;
                    if (abs(a0) > pk0) pk0 = abs(a0);
                    if (abs(a1) > pk1) pk1 = abs(a1);
                }
                double rms_diff_db = (e0 > 0.0 && e1 > 0.0) ? fabs(10.0 * log10(e0 / e1)) : 99.0;
                CHECK(rms_diff_db < 0.01, "Case2a-ter: DP non-bit-exact L/R RMS imbalance < 0.01 dB (no 2.5 dB skew)");
                CHECK(pk0 >= 30000 && pk1 >= 30000,
                      "Case2a-ter: DP non-bit-exact preserves near-0 dBFS peak (no -8.5/-6.0 dBFS cut)");

                munmap(dr, dresp.ring_bytes);
                close(dsfd);
                close(defd);
                CHECK(xr_audio_close_stream(&ctx, dresp.stream_id) == 0, "Case2a-ter: close");
            }
        }

        /* Non-bit-exact 48kHz/16b/2ch DP stream after 192kHz/24b/8ch MUST reset FK_XR_MI2S0_RX to [48000,16,2,S16]! */
    unlink(edid_path);
    {
        mock_hw_reset();
        g_hw.mi2s0_vals[0] = 192000L; g_hw.mi2s0_vals[1] = 24L; g_hw.mi2s0_vals[2] = 8L;
        struct dijun_audio_open_req std_req = {
            .sample_rate = 48000u,
            .channels = 2u,
            .bit_width = 16u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY, /* NO DIJUN_AUDIO_FLAG_DP_BIT_EXACT */
            .initial_route = DIJUN_AUDIO_ROUTE_DP_AUX,
            .ring_frames = 1024u,
        };
        struct dijun_audio_open_resp std_resp = {0};
        int st_sfd = -1, st_efd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &std_req, &std_resp, &st_sfd, &st_efd) == 0,
              "Case2a-bis: non-bit-exact DP 48k/16b/2ch open");
        CHECK(g_hw.mi2s0_vals[0] == 48000L && g_hw.mi2s0_vals[1] == 16L &&
              g_hw.mi2s0_vals[2] == 2L && g_hw.mi2s0_vals[3] == (long)TINYALSA_PCM_FORMAT_S16,
              "Case2a-bis: stale FK_XR_MI2S0_RX cleanly reset to [48000,16,2,S16]");
        close(st_sfd);
        close(st_efd);
        CHECK(xr_audio_close_stream(&ctx, std_resp.stream_id) == 0, "Case2a-bis: close std DP");
    }

    /* Case 1b & 2b: 96kHz / 32-bit / 8ch -> BE bit_width MUST be 24 (never 32!), pcm_fmt=S32(1), bpf=32, 32768B burst */
    mock_hw_reset();
    struct dijun_audio_open_req oreq32 = {
        .sample_rate = 96000u,
        .channels = 8u,
        .bit_width = 32u,
        .stream_flags = DIJUN_AUDIO_FLAG_MULTICHANNEL | DIJUN_AUDIO_FLAG_DP_BIT_EXACT,
        .initial_route = DIJUN_AUDIO_ROUTE_DP_AUX,
        .ring_frames = 2048u,
    };
    memset(&oresp, 0, sizeof(oresp));
    sfd = efd = -1;
    CHECK(xr_audio_open_stream(&ctx, false, &oreq32, &oresp, &sfd, &efd) == 0, "Case1b: open 8ch s32le 96k");
    CHECK(g_hw.mi2s0_vals[0] == 96000L && g_hw.mi2s0_vals[1] == 24L &&
          g_hw.mi2s0_vals[2] == 8L && g_hw.mi2s0_vals[3] == (long)TINYALSA_PCM_FORMAT_S32,
          "Case1b: 32-bit clamped to BE bit_width=24 (never 32!) with pcm_fmt=S32(1)");
    CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "Case2b: start");

    ring_map_sz = oresp.ring_bytes;
    ring = mmap(NULL, ring_map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    CHECK(ring != MAP_FAILED && ring->bytes_per_frame == 32u, "Case2b: 8ch s32le bpf == 32");
    const size_t bytes32 = (size_t)nframes * 32u;
    uint8_t *pat32 = (uint8_t *)malloc(bytes32);
    for (size_t i = 0; i < bytes32; i++) pat32[i] = (uint8_t)((i * 73u + 5u) & 0xFFu);
    memcpy((uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES, pat32, bytes32);
    __atomic_store_n(&ring->write_frames, nframes, __ATOMIC_RELEASE);
    memset(&xresp, 0, sizeof(xresp));
    CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, nframes, &xresp) == 0, "Case2b: commit 1024f 8ch s32le (32768B)");
    CHECK(xresp.processed_frames == nframes && g_hw.captured_bytes == bytes32 &&
          memcmp(g_hw.captured, pat32, bytes32) == 0, "Case2b: 32768B (>8192B raw_stage) byte-exact");
    free(pat32);
    munmap(ring, ring_map_sz);
    close(sfd);
    close(efd);
    CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "Case2b: close");

    /* Case 1c: EDID clamping (max_rate=96000, max_channels=6, max_bits=16) */
    write_file_str(edid_path, "max_rate=96000\nmax_channels=6\nmax_bits=16\n");
    mock_hw_reset();
    uint32_t out_r = 0, out_b = 0, out_c = 0, out_f = 0;
    CHECK(xr_audio_configure_dp_mi2s0_be(&ctx, 192000u, 32u, 8u, &out_r, &out_b, &out_c, &out_f) == 0,
          "Case1c: EDID clamped configure");
    CHECK(out_r == 96000u && out_b == 16u && out_c == 6u && out_f == TINYALSA_PCM_FORMAT_S16,
          "Case1c: EDID clamp -> 96k/16b/6ch/S16");
    CHECK(g_hw.mi2s0_vals[0] == 96000L && g_hw.mi2s0_vals[1] == 16L &&
          g_hw.mi2s0_vals[2] == 6L && g_hw.mi2s0_vals[3] == (long)TINYALSA_PCM_FORMAT_S16,
          "Case1c: FK_XR_MI2S0_RX received clamped [96000, 16, 6, 0]");

    /* Case 3: DP unplug -> xr_audio_set_route(SPEAKER) re-enables B/T AMP Enable Switch == 1 */
    mock_hw_reset();
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_DP_AUX) == 0, "Case3: route DP_AUX");
    CHECK(g_hw.b_amp_enable == 0 && g_hw.t_amp_enable == 0, "Case3: DP_AUX mutes speaker amps (0/0)");
    CHECK(xr_audio_set_route(&ctx, DIJUN_AUDIO_ROUTE_SPEAKER) == 0, "Case3: route SPEAKER unplug restore");
    CHECK(g_hw.b_amp_enable == 1 && g_hw.t_amp_enable == 1, "Case3: SPEAKER re-enables B/T amps (1/1)");

    xr_audio_deinit(&ctx);
    unsetenv("DIJUN_DP_AUDIO_STATE_PATH");
    unsetenv("DIJUN_DP_AUDIO_POLICY_PATH");
    unlink(edid_path);
    unlink(pol_path);
}

/* ==================== Case 4: Dual-Speaker 0/90/180/270 L/R Swap ==================== */
static void test_dual_speaker_lr_swap(void) {
    struct xr_audio_ctx ctx;
    CHECK(xr_audio_init(&ctx, true) == 0, "Case4: xr_audio_init");
    wire_mock_hw(&ctx);

    const uint32_t degs[4] = { 0u, 90u, 180u, 270u };
    for (int i = 0; i < 4; i++) {
        struct dijun_audio_profile_cfg p;
        xr_audio_get_profile(&ctx, &p);
        p.auto_rotate_lr = 1u;
        p.rotation_deg = degs[i];
        p.sound_mode = 0u; /* Original so L/R energy stays pure */
        CHECK(xr_audio_set_profile(&ctx, &p) == 0, "Case4: set_profile rotation");
        struct dijun_audio_profile_cfg got;
        xr_audio_get_profile(&ctx, &got);
        uint32_t exp_swap = (degs[i] == 270u) ? 1u : 0u;
        CHECK(got.lr_swapped_active == exp_swap, "Case4: lr_swapped_active matches 270-only contract");

        /* Run asymmetric PCM (Ch0=12000 sine, Ch1=0) through real xr_audio_commit_render */
        mock_hw_reset();
        struct dijun_audio_open_req oreq = {
            .sample_rate = 48000u, .channels = 2u, .bit_width = 16u,
            .stream_flags = DIJUN_AUDIO_FLAG_PRIMARY, .initial_route = DIJUN_AUDIO_ROUTE_SPEAKER,
            .ring_frames = 2048u,
        };
        struct dijun_audio_open_resp oresp = {0};
        int sfd = -1, efd = -1;
        CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &sfd, &efd) == 0, "Case4: open speaker stream");
        CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0, "Case4: start");
        size_t sz = oresp.ring_bytes;
        struct dijun_audio_shm_ring *ring = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
        int16_t *pcm = (int16_t *)((uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES);
        /* 1024 frames (>20ms smooth crossfade settling) of 1kHz on Left ONLY, Right=0 */
        for (uint32_t f = 0; f < 1024u; f++) {
            pcm[f * 2u + 0u] = (int16_t)(12000.0 * sin(2.0 * 3.1415926535 * 1000.0 * (double)f / 48000.0));
            pcm[f * 2u + 1u] = 0;
        }
        __atomic_store_n(&ring->write_frames, 1024u, __ATOMIC_RELEASE);
        struct dijun_audio_xfer_resp xresp = {0};
        CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, 1024u, &xresp) == 0, "Case4: commit speaker");
        const int16_t *out_s16 = (const int16_t *)g_hw.captured;
        double e0 = 0.0, e1 = 0.0;
        for (uint32_t f = 512u; f < 1024u; f++) {
            e0 += (double)out_s16[f * 2u + 0u] * (double)out_s16[f * 2u + 0u];
            e1 += (double)out_s16[f * 2u + 1u] * (double)out_s16[f * 2u + 1u];
        }
        if (exp_swap) {
            CHECK(e1 > e0 * 10.0, "Case4: 270 deg physically swaps L->Ch1");
        } else {
            CHECK(e0 > e1 * 10.0, "Case4: 0/90/180 deg preserves L->Ch0");
        }
        munmap(ring, sz);
        close(sfd);
        close(efd);
        CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "Case4: close");
    }

    /* auto_rotate_lr=0 at 270 deg -> must NOT swap */
    struct dijun_audio_profile_cfg p;
    xr_audio_get_profile(&ctx, &p);
    p.auto_rotate_lr = 0u;
    p.rotation_deg = 270u;
    CHECK(xr_audio_set_profile(&ctx, &p) == 0, "Case4: disable auto_rotate_lr");
    xr_audio_get_profile(&ctx, &p);
    CHECK(p.lr_swapped_active == 0u, "Case4: auto_rotate_lr=0 suppresses swap at 270 deg");

    xr_audio_deinit(&ctx);
}

/* ==================== Case 5: Real dijun_audio_vdi.c <-> Sidecar Bridge E2E ==================== */
struct bridge_thread_arg {
    struct dijun_bridge_server srv;
    volatile int stop;
};

static void *bridge_server_thread(void *arg) {
    struct bridge_thread_arg *a = (struct bridge_thread_arg *)arg;
    while (!__atomic_load_n(&a->stop, __ATOMIC_ACQUIRE)) {
        (void)dijun_bridge_poll_once(&a->srv, 10);
    }
    return NULL;
}

static void test_vdi_dp_e2e(const char *tmpdir) {
    char sock_dir[256], sock_path[300], edid_path[256], pol_path[256], diag_vdi[300], diag_br[300];
    snprintf(sock_dir, sizeof(sock_dir), "%s/sc_w5", tmpdir);
    mkdir(sock_dir, 0755);
    snprintf(sock_path, sizeof(sock_path), "%s/audio.v1", sock_dir);
    snprintf(edid_path, sizeof(edid_path), "%s/dp_vdi.state", tmpdir);
    snprintf(pol_path, sizeof(pol_path), "%s/dp_vdi_pol.conf", tmpdir);
    snprintf(diag_vdi, sizeof(diag_vdi), "%s/vdi_w5.log", tmpdir);
    snprintf(diag_br, sizeof(diag_br), "%s/br_w5.log", tmpdir);
    write_file_str(pol_path, "dp_bit_exact_lpcm=1\n");
    unlink(edid_path);
    setenv("DIJUN_DP_AUDIO_POLICY_PATH", pol_path, 1);
    setenv("DIJUN_DP_AUDIO_STATE_PATH", edid_path, 1);
    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_vdi, 1);
    setenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG", diag_br, 1);

    struct bridge_thread_arg *barg = (struct bridge_thread_arg *)calloc(1, sizeof(*barg));
    struct dijun_bridge_cfg bcfg = {
        .sock_dir = sock_dir,
        .stage_mask = 0x1Fu,
        .audio_only = true,
        .mock_audio = true,
        .enable_extra_uid = true,
        .extra_allowed_uid = getuid(),
        .deny_endpoint_subsys = -1,
    };
    CHECK(dijun_bridge_init(&barg->srv, &bcfg) == 0, "Case5: dijun_bridge_init");
    wire_mock_hw(&barg->srv.audio);
    mock_hw_reset();

    pthread_t tid;
    CHECK(pthread_create(&tid, NULL, bridge_server_thread, barg) == 0, "Case5: start bridge thread");
    usleep(30000);

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK(mgr != NULL, "Case5: AudioManagerCreateIfInstance");
    struct AudioAdapterDescriptorVdi desc;
    memset(&desc, 0, sizeof(desc));
    uint32_t dsize = 1u;
    CHECK(mgr->GetAllAdapters(mgr, &desc, &dsize) == 0 && dsize == 1u, "Case5: GetAllAdapters");
    struct IAudioAdapterVdi *adp = NULL;
    CHECK(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "Case5: LoadAdapter");

    struct AudioDeviceDescriptorVdi dev_dp = { .portId = 1u, .pins = PIN_VDI_OUT_HDMI, .desc = "dp" };

    /* 5a: 8ch s24le 192kHz raw zero-conversion over VDI */
    {
        mock_hw_reset();
        struct AudioSampleAttributesVdi attrs = {
            .type = AUDIO_VDI_MULTI_CHANNEL,
            .interleaved = true,
            .format = AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT,
            .sampleRate = 192000u,
            .channelCount = 8u,
            .period = 20u,
            .frameSize = 24u,
            .isBigEndian = false,
            .isSignedData = true,
            .channelLayout = 0x63Fu,
        };
        struct IAudioRenderVdi *ren = NULL;
        CHECK(adp->CreateRender(adp, &dev_dp, &attrs, &ren) == 0 && ren != NULL, "Case5a: CreateRender 8ch s24le 192k");
        CHECK(ren->Start(ren) == 0, "Case5a: Start");
        const uint32_t nf = 512u;
        const size_t nb = (size_t)nf * 24u;
        int8_t *buf = (int8_t *)malloc(nb);
        for (size_t i = 0; i < nb; i++) buf[i] = (int8_t)((i * 29u + 7u) & 0xFFu);
        uint64_t reply = 0;
        CHECK(ren->RenderFrame(ren, buf, (uint32_t)nb, &reply) == 0 && reply == nb, "Case5a: RenderFrame 8ch s24le no -EPROTO");
        CHECK(g_hw.captured_bytes == nb && memcmp(g_hw.captured, buf, nb) == 0, "Case5a: VDI->Backend 8ch s24le byte-exact");
        free(buf);
        CHECK(ren->Stop(ren) == 0, "Case5a: Stop");
        CHECK(adp->DestroyRender(adp, ren) == 0, "Case5a: DestroyRender");
    }

    /* 5b: 6ch s32le 96kHz raw zero-conversion over VDI */
    {
        mock_hw_reset();
        struct AudioSampleAttributesVdi attrs = {
            .type = AUDIO_VDI_MULTI_CHANNEL,
            .interleaved = true,
            .format = AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT,
            .sampleRate = 96000u,
            .channelCount = 6u,
            .period = 20u,
            .frameSize = 24u,
            .isBigEndian = false,
            .isSignedData = true,
            .channelLayout = 0x3Fu,
        };
        struct IAudioRenderVdi *ren = NULL;
        CHECK(adp->CreateRender(adp, &dev_dp, &attrs, &ren) == 0 && ren != NULL, "Case5b: CreateRender 6ch s32le 96k");
        CHECK(ren->Start(ren) == 0, "Case5b: Start");
        const uint32_t nf = 512u;
        const size_t nb = (size_t)nf * 24u;
        int8_t *buf = (int8_t *)malloc(nb);
        for (size_t i = 0; i < nb; i++) buf[i] = (int8_t)((i * 41u + 3u) & 0xFFu);
        uint64_t reply = 0;
        CHECK(ren->RenderFrame(ren, buf, (uint32_t)nb, &reply) == 0 && reply == nb, "Case5b: RenderFrame 6ch s32le");
        CHECK(g_hw.mi2s0_vals[1] == 24L && g_hw.mi2s0_vals[2] == 6L && g_hw.mi2s0_vals[3] == (long)TINYALSA_PCM_FORMAT_S32,
              "Case5b: FK_XR_MI2S0_RX=[96000,24,6,S32]");
        CHECK(g_hw.captured_bytes == nb && memcmp(g_hw.captured, buf, nb) == 0, "Case5b: 6ch s32le byte-exact");
        free(buf);
        CHECK(ren->Stop(ren) == 0, "Case5b: Stop");
        CHECK(adp->DestroyRender(adp, ren) == 0, "Case5b: DestroyRender");
    }

    /* 5c: 8ch float32 96kHz -> VDI converts bounded 8192B conv_raw -> s32le, ZERO stack overflow */
    {
        mock_hw_reset();
        struct AudioSampleAttributesVdi attrs = {
            .type = AUDIO_VDI_MULTI_CHANNEL,
            .interleaved = true,
            .format = AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT,
            .sampleRate = 96000u,
            .channelCount = 8u,
            .period = 20u,
            .frameSize = 32u,
            .isBigEndian = false,
            .isSignedData = true,
            .channelLayout = 0x63Fu,
        };
        struct IAudioRenderVdi *ren = NULL;
        CHECK(adp->CreateRender(adp, &dev_dp, &attrs, &ren) == 0 && ren != NULL, "Case5c: CreateRender 8ch float32 96k");
        CHECK(ren->Start(ren) == 0, "Case5c: Start");
        const uint32_t nf = 600u; /* 19200B > 8192B conv_raw -> forces multi-chunk conversion */
        float *fbuf = (float *)malloc((size_t)nf * 8u * sizeof(float));
        for (uint32_t f = 0; f < nf; f++) {
            for (uint32_t c = 0; c < 8u; c++) {
                fbuf[f * 8u + c] = (c == 7u) ? 0.5f : ((c == 0u) ? -0.5f : 0.0f);
            }
        }
        uint64_t reply = 0;
        uint32_t nb = (uint32_t)((size_t)nf * 8u * sizeof(float));
        CHECK(ren->RenderFrame(ren, (const int8_t *)fbuf, nb, &reply) == 0 && reply == nb,
              "Case5c: RenderFrame 8ch float32 multi-chunk no overflow");
        CHECK(g_hw.captured_bytes == nb, "Case5c: 8ch float32->s32le full 19200B delivered");
        const int32_t *out32 = (const int32_t *)g_hw.captured;
        CHECK(out32[0] < -1000000000 && out32[7] > 1000000000 && out32[3] == 0,
              "Case5c: Ch0/Ch7 discrete channels preserved (zero stereo downmix)");
        free(fbuf);
        CHECK(ren->Stop(ren) == 0, "Case5c: Stop");
        CHECK(adp->DestroyRender(adp, ren) == 0, "Case5c: DestroyRender");
    }

    /* 5d: EDID clamp 8ch s24le input -> 6ch s16le sink at matching 48kHz (real dijun_drm.c format, ZERO slow-motion!) */
    {
        write_file_str(edid_path,
                       "connected=1\naudio_sink=1\ndai=MI2S0\nsad_count=2\n"
                       "max_channels=6\nmax_bits=16\nsample_rates_mask=0x07\n");
        mock_hw_reset();
        struct AudioSampleAttributesVdi attrs = {
            .type = AUDIO_VDI_MULTI_CHANNEL,
            .interleaved = true,
            .format = AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT,
            .sampleRate = 48000u,
            .channelCount = 8u,
            .period = 20u,
            .frameSize = 24u,
            .isBigEndian = false,
            .isSignedData = true,
            .channelLayout = 0x63Fu,
        };
        struct IAudioRenderVdi *ren = NULL;
        CHECK(adp->CreateRender(adp, &dev_dp, &attrs, &ren) == 0 && ren != NULL, "Case5d: CreateRender EDID clamped 8->6ch @ 48kHz");
        CHECK(ren->Start(ren) == 0, "Case5d: Start");
        const uint32_t nf = 256u;
        const size_t nb = (size_t)nf * 24u;
        int8_t *buf = (int8_t *)calloc(1, nb);
        for (uint32_t f = 0; f < nf; f++) {
            /* Ch5 = +0.5 full scale in s24le (0x400000) */
            buf[(size_t)f * 24u + 5u * 3u + 2u] = 0x40;
        }
        uint64_t reply = 0;
        CHECK(ren->RenderFrame(ren, buf, (uint32_t)nb, &reply) == 0 && reply == nb,
              "Case5d: EDID 8ch/24b->6ch/16b @ 48kHz bridged cleanly with ZERO -EPROTO");
        CHECK(g_hw.captured_bytes == (size_t)nf * 6u * 2u, "Case5d: output 6ch s16le byte count exact");
        CHECK(g_hw.mi2s0_vals[0] == 48000L && g_hw.mi2s0_vals[1] == 16L && g_hw.mi2s0_vals[2] == 6L,
              "Case5d: FK_XR_MI2S0_RX == [48000,16,6,S16] from sample_rates_mask=0x07");
        const int16_t *out16 = (const int16_t *)g_hw.captured;
        CHECK(out16[5] == 0x4000 && out16[0] == 0, "Case5d: Ch5 s24->s16 value exact");
        free(buf);
        CHECK(ren->Stop(ren) == 0, "Case5d: Stop");
        CHECK(adp->DestroyRender(adp, ren) == 0, "Case5d: DestroyRender");
    }

    /* 5e: Mid-playback DP-1 hot-unplug -> SPEAKER downmix -> DP-1 hot-replug 8ch s24le restore */
    {
        unlink(edid_path);
        mock_hw_reset();
        struct AudioSampleAttributesVdi attrs = {
            .type = AUDIO_VDI_MULTI_CHANNEL,
            .interleaved = true,
            .format = AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT,
            .sampleRate = 96000u,
            .channelCount = 8u,
            .period = 20u,
            .frameSize = 24u,
            .isBigEndian = false,
            .isSignedData = true,
            .channelLayout = 0x63Fu,
        };
        struct IAudioRenderVdi *ren = NULL;
        CHECK(adp->CreateRender(adp, &dev_dp, &attrs, &ren) == 0 && ren != NULL, "Case5e: CreateRender DP 8ch");
        CHECK(ren->Start(ren) == 0, "Case5e: Start DP");
        const uint32_t nf = 256u;
        const size_t nb = (size_t)nf * 24u;
        int8_t *buf = (int8_t *)malloc(nb);
        for (size_t i = 0; i < nb; i++) buf[i] = (int8_t)((i * 19u + 11u) & 0xFFu);
        uint64_t reply = 0;
        CHECK(ren->RenderFrame(ren, buf, (uint32_t)nb, &reply) == 0 && reply == nb, "Case5e: DP initial render");
        CHECK(g_hw.captured_bytes == nb && memcmp(g_hw.captured, buf, nb) == 0, "Case5e: DP bit-exact before unplug");

        /* Unplug DP -> switch active 8ch s24le stream to SPEAKER */
        mock_hw_reset();
        struct AudioSceneDescriptorVdi sc_spk;
        memset(&sc_spk, 0, sizeof(sc_spk));
        sc_spk.scene.id = (uint32_t)AUDIO_VDI_IN_MEDIA;
        sc_spk.desc.pins = PIN_VDI_OUT_SPEAKER;
        sc_spk.desc.desc = "speaker";
        CHECK(ren->SelectScene(ren, &sc_spk) == 0, "Case5e: SelectScene DP->SPEAKER hot-unplug");
        reply = 0;
        CHECK(ren->RenderFrame(ren, buf, (uint32_t)nb, &reply) == 0 && reply == nb,
              "Case5e: SPEAKER mid-stream render after DP unplug ZERO -EPROTO");
        CHECK(g_hw.last_pcm_cfg.channels == 2u && g_hw.last_pcm_cfg.format == TINYALSA_PCM_FORMAT_S16,
              "Case5e: backend cleanly reopened as 2ch S16_LE for speaker");

        /* Replug DP -> switch back to 8ch s24le bit-exact */
        mock_hw_reset();
        struct AudioSceneDescriptorVdi sc_dp;
        memset(&sc_dp, 0, sizeof(sc_dp));
        sc_dp.scene.id = (uint32_t)AUDIO_VDI_MULTI_CHANNEL;
        sc_dp.desc.pins = PIN_VDI_OUT_HDMI;
        sc_dp.desc.desc = "dp";
        CHECK(ren->SelectScene(ren, &sc_dp) == 0, "Case5e: SelectScene SPEAKER->DP hot-replug");
        reply = 0;
        CHECK(ren->RenderFrame(ren, buf, (uint32_t)nb, &reply) == 0 && reply == nb,
              "Case5e: DP render restored after replug");
        CHECK(g_hw.captured_bytes == nb && memcmp(g_hw.captured, buf, nb) == 0,
              "Case5e: DP 8ch s24le byte-exact restored after replug");

        free(buf);
        CHECK(ren->Stop(ren) == 0, "Case5e: Stop");
        CHECK(adp->DestroyRender(adp, ren) == 0, "Case5e: DestroyRender");
    }

    CHECK(mgr->UnloadAdapter(mgr, adp) == 0, "Case5: UnloadAdapter");
    free(desc.adapterName);
    for (uint32_t i = 0; i < desc.portsLen; i++) free(desc.ports[i].portName);
    free(desc.ports);

    __atomic_store_n(&barg->stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, NULL);
    dijun_bridge_shutdown(&barg->srv);
    free(barg);

    unsetenv("DIJUN_AUDIO_SOCK_PATH");
    unsetenv("DIJUN_DP_AUDIO_STATE_PATH");
    unsetenv("DIJUN_DP_AUDIO_POLICY_PATH");
    unsetenv("DIJUN_AUDIO_VDI_DIAG_LOG");
    unsetenv("DIJUN_AUDIO_BRIDGE_DIAG_LOG");
    unlink(sock_path);
    rmdir(sock_dir);
    unlink(edid_path);
    unlink(pol_path);
    unlink(diag_vdi);
    unlink(diag_br);
}

int main(int argc, char **argv) {
    const char *tmpdir = (argc >= 2 && argv[1][0]) ? argv[1] : ".";
    pthread_mutex_init(&g_hw.mu, NULL);
    int fd_before = count_open_fds();

    test_dp_mi2s0_be_and_passthrough(tmpdir);
    test_dual_speaker_lr_swap();
    test_vdi_dp_e2e(tmpdir);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "fd_delta == 0");

    pthread_mutex_destroy(&g_hw.mu);
    printf("MOD11-W5 Audio DP/Rotation Test: pass=%d fail=%d fd_delta=%d\n",
           g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
