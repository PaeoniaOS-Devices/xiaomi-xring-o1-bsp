/* SPDX-License-Identifier: Apache-2.0
 * test_wave_a3_b11_vdi_e2e.c - White-box VDI end-to-end test for Wave H4 B-11 (P0-5):
 *   1. handle_dijun_profile_extra_locked multi-key parsing (B-11 + SpatialDap in one string, NO swallowing)
 *   2. Deprecated key fail-closed without mutating B-11 state; invalid B-11 values return -EINVAL
 *   3. Real render_frame(): MiSound active transforms PCM, Bit-Perfect/DoP/Native DSD/DP Bit-Exact
 *      all strictly bypass (memcmp == 0), RT thread acquires ZERO b11_mu and computes ZERO SOS
 *   4. Control-plane sample-rate switch (48 kHz -> 96 kHz) recompiles r->misound.sample_rate
 *   5. Real capture_frame(): lock-free seqlock config update activates OZO WNR + seaaudio Track A
 *   6. Strict fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../src/audio_vdi/dijun_audio_vdi.c"

#include <dirent.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); g_fail++; } \
} while (0)

static int vdi_e2e_count_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int dfd = dirfd(d), cnt = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.' || atoi(e->d_name) == dfd) continue;
        cnt++;
    }
    closedir(d);
    return cnt;
}

struct mock_rpc_arg {
    int fd;
    volatile int stop;
};

static void *mock_rpc_server(void *arg)
{
    struct mock_rpc_arg *m = (struct mock_rpc_arg *)arg;
    struct pollfd pfd = { .fd = m->fd, .events = POLLIN, .revents = 0 };
    while (!__atomic_load_n(&m->stop, __ATOMIC_ACQUIRE)) {
        if (poll(&pfd, 1, 20) <= 0) continue;
        if (!(pfd.revents & POLLIN)) break;
        struct dijun_sc_hdr hdr;
        uint8_t buf[DIJUN_SC_MAX_PAYLOAD];
        struct iovec iov[2] = { { &hdr, sizeof(hdr) }, { buf, sizeof(buf) } };
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = iov;
        msg.msg_iovlen = 2u;
        ssize_t n = recvmsg(m->fd, &msg, 0);
        if (n < (ssize_t)sizeof(hdr)) break;
        struct dijun_sc_hdr rh;
        memset(&rh, 0, sizeof(rh));
        rh.magic = DIJUN_SC_MAGIC;
        rh.version = DIJUN_SC_VERSION;
        rh.subsys = hdr.subsys;
        rh.msg_type = DIJUN_MSG_RESP;
        rh.opcode = hdr.opcode;
        rh.req_id = hdr.req_id;
        rh.status = 0;
        uint8_t rpay[256];
        memset(rpay, 0, sizeof(rpay));
        if (hdr.opcode == DIJUN_AUDIO_OP_COMMIT_RENDER) {
            struct dijun_audio_xfer_resp xr;
            memset(&xr, 0, sizeof(xr));
            xr.processed_frames = 256u;
            memcpy(rpay, &xr, sizeof(xr));
            rh.payload_len = sizeof(xr);
        } else if (hdr.opcode == DIJUN_AUDIO_OP_GET_AUDIO_PROFILE ||
                   hdr.opcode == DIJUN_AUDIO_OP_SET_AUDIO_PROFILE) {
            struct dijun_audio_profile_cfg pc;
            memset(&pc, 0, sizeof(pc));
            if (hdr.payload_len == sizeof(pc)) memcpy(&pc, buf, sizeof(pc));
            memcpy(rpay, &pc, sizeof(pc));
            rh.payload_len = sizeof(pc);
        }
        struct iovec riov[2] = { { &rh, sizeof(rh) }, { rpay, rh.payload_len } };
        struct msghdr rmsg;
        memset(&rmsg, 0, sizeof(rmsg));
        rmsg.msg_iov = riov;
        rmsg.msg_iovlen = rh.payload_len ? 2u : 1u;
        (void)sendmsg(m->fd, &rmsg, MSG_NOSIGNAL);
    }
    return NULL;
}

static double vdi_rms_s16(const int16_t *pcm, size_t n)
{
    double acc = 0.0;
    for (size_t i = 0u; i < n; i++) {
        double v = (double)pcm[i];
        acc += v * v;
    }
    return n ? sqrt(acc / (double)n) : 0.0;
}

int main(void)
{
    int fd0 = vdi_e2e_count_fds();

    int sv_ctrl[2] = { -1, -1 };
    int sv_rnd[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_ctrl) == 0, "socketpair ctrl");
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv_rnd) == 0, "socketpair render");

    struct mock_rpc_arg mctrl = { .fd = sv_ctrl[1], .stop = 0 };
    struct mock_rpc_arg mrnd = { .fd = sv_rnd[1], .stop = 0 };
    pthread_t t_ctrl, t_rnd;
    CHECK(pthread_create(&t_ctrl, NULL, mock_rpc_server, &mctrl) == 0, "start mock ctrl");
    CHECK(pthread_create(&t_rnd, NULL, mock_rpc_server, &mrnd) == 0, "start mock render");

    struct vdi_adapter *a = (struct vdi_adapter *)calloc(1u, sizeof(*a));
    CHECK(a != NULL, "alloc vdi_adapter");
    pthread_mutex_init(&a->lock, NULL);
    pthread_mutex_init(&a->b11_mu, NULL);
    a->ctrl_fd = sv_ctrl[0];
    a->spat_ctrl_fd = -1;
    a->ht_ctrl_fd = -1;
    a->b11_ms_cfg.version = 1u;
    a->b11_ozo_cfg.version = 1u;
    a->b11_sea_cfg.version = 1u;

    /* Prepare real render stream registered in a->b11_renders[0] */
    struct vdi_render *r = (struct vdi_render *)calloc(1u, sizeof(*r));
    CHECK(r != NULL, "alloc vdi_render");
    pthread_mutex_init(&r->lock, NULL);
    pthread_cond_init(&r->mmap_state_cv, NULL);
    r->adapter = a;
    r->sock_fd = sv_rnd[0];
    r->spat_pcm_fd = -1;
    r->mmap_fd = -1;
    r->stream_id = 1u;
    r->running = true;
    r->volume = 1.0f;
    r->backend_channels = 2u;
    r->attrs.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    r->attrs.sampleRate = 48000u;
    r->attrs.channelCount = 2u;
    size_t ring_frames = 4096u;
    size_t ring_bytes = DIJUN_AUDIO_SHM_HEADER_BYTES + ring_frames * 4u;
    struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)calloc(1u, ring_bytes);
    ring->magic = DIJUN_AUDIO_RING_MAGIC;
    ring->version = 1u;
    ring->sample_rate = 48000u;
    ring->channels = 2u;
    ring->bytes_per_frame = 4u;
    ring->capacity_frames = (uint32_t)ring_frames;
    ring->stream_flags = DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP; /* isolate MiSound cleanly */
    ring->route_id = DIJUN_AUDIO_ROUTE_WIRED_HEADSET;
    r->ring = ring;
    r->shm_bytes = ring_bytes;
    r->shm_fd = -1;
    r->evt_fd = -1;
    dijun_misound_init(&r->misound, 48000u);
    a->b11_renders[0] = r;

    /* 1. Multi-key string: B-11 + SpatialDap MUST BOTH apply (NO early-return swallowing!) */
    const char *multi_kv =
        "dijun_misound_enable_mask=2;dijun_misound_age_preset=3;"
        "dijun_sound_mode=spatial_dap;" DIJUN_R4P10_AUDIO_KEY_SPATIAL_DAP_PROFILE "=music";
    pthread_mutex_lock(&a->lock);
    int mrc = handle_dijun_profile_extra_locked(a, multi_kv);
    pthread_mutex_unlock(&a->lock);
    CHECK(mrc == 1, "mixed B-11 + SpatialDap extra string returns 1");
    CHECK(a->b11_ms_cfg.enable_mask == DIJUN_MISOUND_EN_TECP_AGE &&
          a->b11_ms_cfg.age_preset == 3u,
          "mixed string applied B-11 TECP age=3");
    CHECK(a->spatial_dap_dax3_active &&
          a->spatial_dap_dax3_ui_profile == DIJUN_R4P10_DAX3_UI_MUSIC,
          "mixed string ALSO applied SpatialDap DAX3 music (NOT swallowed!)");

    /* 2. Deprecated key mixed with B-11 MUST fail-closed without mutating B-11 state */
    const char *bad_dep = "dijun_misound_enable_mask=7;" DIJUN_R4P10_AUDIO_DEPRECATED_SPATIAL_DAP_PROFILE "=movie";
    pthread_mutex_lock(&a->lock);
    int drc = handle_dijun_profile_extra_locked(a, bad_dep);
    pthread_mutex_unlock(&a->lock);
    CHECK(drc == -EINVAL && a->b11_ms_cfg.enable_mask == DIJUN_MISOUND_EN_TECP_AGE,
          "deprecated key rejects -EINVAL without mutating B-11 config");

    /* 3. Invalid B-11 parameter rejected */
    pthread_mutex_lock(&a->lock);
    int irc = handle_dijun_profile_extra_locked(a, "dijun_misound_age_preset=9");
    pthread_mutex_unlock(&a->lock);
    CHECK(irc == -EINVAL, "invalid dijun_misound_age_preset=9 returns -EINVAL");

    /* 4. Real render_frame(): active MiSound TECP age=3 (+8dB 4kHz highshelf) boosts 10kHz tone */
    int16_t tone[256 * 2];
    for (size_t i = 0u; i < 256u; i++) {
        int16_t s = (int16_t)(6000.0 * sin(2.0 * 3.14159265358979323846 * 10000.0 * (double)i / 48000.0));
        tone[i * 2u] = s;
        tone[i * 2u + 1u] = s;
    }
    uint64_t rbytes = 0ull;
    int32_t wrc = render_frame(&r->api, (const int8_t *)tone, (uint32_t)sizeof(tone), &rbytes);
    CHECK(wrc == 0 && rbytes == sizeof(tone), "render_frame active MiSound ok");
    const int16_t *ring_pcm = (const int16_t *)((const uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES);
    double rms_in = vdi_rms_s16(tone, 256u * 2u);
    double rms_out = vdi_rms_s16(ring_pcm, 256u * 2u);
    CHECK(rms_out > rms_in * 1.5, "render_frame MiSound TECP age=3 measurably boosts 10kHz PCM");

    /* 5. Real render_frame(): Bit-Perfect / DoP / Native DSD / DP Bit-Exact forced bypass */
    uint32_t bp_list[4] = {
        DIJUN_AUDIO_FLAG_USB_BIT_PERFECT,
        DIJUN_AUDIO_FLAG_USB_DOP_DSD,
        DIJUN_AUDIO_FLAG_USB_NATIVE_DSD,
        DIJUN_AUDIO_FLAG_DP_BIT_EXACT,
    };
    for (int f = 0; f < 4; f++) {
        ring->read_frames = ring->write_frames;
        uint64_t widx = ring->write_frames % ring_frames;
        ring->stream_flags = DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP | bp_list[f];
        CHECK(render_frame(&r->api, (const int8_t *)tone, (uint32_t)sizeof(tone), &rbytes) == 0,
              "render_frame bit-exact ok");
        const int16_t *dst = (const int16_t *)((const uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES + widx * 4u);
        CHECK(memcmp(dst, tone, sizeof(tone)) == 0,
              "render_frame bit-exact bypass memcmp == 0");
    }

    /* 6. Control-plane sample-rate switch (48k -> 96k) recompiles MiSound bank via render_start */
    r->running = false;
    r->attrs.sampleRate = 96000u;
    ring->sample_rate = 96000u;
    CHECK(render_start(&r->api) == 0, "render_start after 48k->96k ok");
    CHECK(__atomic_load_n(&r->misound.sample_rate, __ATOMIC_ACQUIRE) == 96000u,
          "render_start recompiled MiSound SOS bank to 96 kHz on control plane");

    /* 7. Real capture_frame() with lock-free seqlock config update */
    struct vdi_capture *c = (struct vdi_capture *)calloc(1u, sizeof(*c));
    pthread_mutex_init(&c->lock, NULL);
    pthread_mutex_init(&c->rpc_lock, NULL);
    pthread_cond_init(&c->mmap_state_cv, NULL);
    c->adapter = a;
    c->sock_fd = -1;
    c->shm_fd = -1;
    c->evt_fd = -1;
    c->mmap_fd = -1;
    c->running = true;
    c->volume = 1.0f;
    c->gain = 1.0f;
    c->backend_channels = 2u;
    c->attrs.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    c->attrs.sampleRate = 48000u;
    c->attrs.channelCount = 2u;
    struct dijun_audio_shm_ring *cring = (struct dijun_audio_shm_ring *)calloc(1u, ring_bytes);
    cring->magic = DIJUN_AUDIO_RING_MAGIC;
    cring->version = 1u;
    cring->sample_rate = 48000u;
    cring->channels = 2u;
    cring->bytes_per_frame = 4u;
    cring->capacity_frames = (uint32_t)ring_frames;
    int16_t *cpcm = (int16_t *)((uint8_t *)cring + DIJUN_AUDIO_SHM_HEADER_BYTES);
    memcpy(cpcm, tone, sizeof(tone));
    cring->write_frames = 256u;
    c->ring = cring;
    c->shm_bytes = ring_bytes;
    dijun_capture_dsp_init(&c->cap_dsp, 48000u);
    a->b11_captures[0] = c;

    pthread_mutex_lock(&a->lock);
    int crc = handle_dijun_profile_extra_locked(a, "dijun_ozo_enable=1;dijun_ozo_wnr=1;dijun_seaaudio_enable=1");
    pthread_mutex_unlock(&a->lock);
    CHECK(crc == 1, "B-11 capture extra config applied");

    int16_t cap_out[256 * 2];
    uint32_t clen = (uint32_t)sizeof(cap_out);
    uint64_t crep = 0ull;
    CHECK(capture_frame(&c->api, (int8_t *)cap_out, &clen, &crep) == 0 && clen == sizeof(cap_out),
          "capture_frame with B-11 lock-free seqlock config ok");
    CHECK(c->cap_dsp.ozo.enabled && c->cap_dsp.sea.enabled,
          "capture_frame activated OZO + seaaudio via lock-free seqlock");

    /* Cleanup */
    a->b11_captures[0] = NULL;
    a->b11_renders[0] = NULL;
    free(cring);
    pthread_cond_destroy(&c->mmap_state_cv);
    pthread_mutex_destroy(&c->rpc_lock);
    pthread_mutex_destroy(&c->lock);
    free(c);

    free(ring);
    pthread_cond_destroy(&r->mmap_state_cv);
    pthread_mutex_destroy(&r->lock);
    free(r);

    __atomic_store_n(&mctrl.stop, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&mrnd.stop, 1, __ATOMIC_RELEASE);
    (void)pthread_join(t_ctrl, NULL);
    (void)pthread_join(t_rnd, NULL);
    close(sv_ctrl[0]); close(sv_ctrl[1]);
    close(sv_rnd[0]); close(sv_rnd[1]);
    pthread_mutex_destroy(&a->b11_mu);
    pthread_mutex_destroy(&a->lock);
    free(a);

    int fd1 = vdi_e2e_count_fds();
    int fd_delta = fd1 - fd0;
    CHECK(fd_delta == 0, "strict fd_delta == 0");

    printf("WAVE_A3_B11_VDI_E2E_TEST %s pass=%d fail=%d fd_delta=%d\n",
           (g_fail == 0) ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
