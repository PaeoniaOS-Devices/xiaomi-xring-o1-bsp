/* SPDX-License-Identifier: Apache-2.0
 * test_mod05_audio_zoom.c - Module #05 WS-C AudioZoom + 120Hz HPF 3-Mode Host Suite
 *
 * Verifies:
 *   1. Compile-time _Static_assert locks on OHOS .115 IAudioAdapterVdi / IAudioRenderVdi /
 *      IAudioCaptureVdi sizes and slot offsets (zero drift).
 *   2. adapter_set_extra_params & capture_set_extra_params parsing:
 *      - AUDIO_ZOOM_0/1/2/3, AUDIO_ZOOM_ON/OFF, VIDEO_AUDIO_ZOOM, zoom_ratio=, audio_zoom_gain=,
 *        wind_noise=, WIND_NOISE_SUPPRESSION=, mixed case, semicolon/comma lists, whitespace,
 *        bare scalar with condition key.
 *      - Ignored UI tokens (AUDIO_ZOOM_TIMESTAMP, AUDIO_ZOOM_THREE_TOAST, POPUP_HIDE).
 *      - Malformed inputs: NaN, -NaN, Inf, -Inf, 1e309, hex floats, negative ratio/gain/level,
 *        empty value, garbage strings, overlong 8KB strings, out-of-range gain clamping [1.0, 4.0]
 *        and ratio clamping [1.0, 120.0], explicit audio_zoom=0 winning over zoom_ratio=5.0.
 *   3. Bit-exact bypass when AudioZoom and WindNoise are disabled (0 LSB diff on PRNG s16 stream).
 *   4. Dual-mic Mid/Side directional focusing selectivity at level 1, 2, 3 and continuous zoom_ratio
 *      (in-phase M boosted, anti-phase S attenuated, level 2 > level 1 selectivity).
 *   5. 2nd-order Butterworth 120 Hz HPF frequency response (DC near 0, 30Hz heavily attenuated,
 *      120Hz near -3.01 dB, 1kHz flat near 0 dB), long-run stability & impulse decay (no divergence).
 *   6. s16 saturation guard (no integer wraparound on full-scale +32767/-32768 at 4.0x gain).
 *   7. Mono capture, incall-rec bypass (pcmC0D15c untouched), BACK_MIC routing vs external mic
 *      priority (HEADSET_MIC / USB_MIC / BT_SCO_MIC) and IN_CALL protection.
 *   8. TSan multi-threaded stress: concurrent SetExtraParams + GetExtraParams + CaptureFrame.
 *   9. Zero file-descriptor leak (fd_delta == 0) and zero temp leftovers.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_sidecar_protocol.h"
#include "iaudio_manager_vdi.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);
extern int32_t AudioManagerDestroyIfInstance(struct IAudioManagerVdi *manager);

/* Compile-time .115 vtable layout locks (zero offset drift) */
_Static_assert(offsetof(struct IAudioAdapterVdi, InitAllPorts) == 0, "adapter slot 0");
_Static_assert(offsetof(struct IAudioAdapterVdi, CreateCapture) == 24, "adapter CreateCapture slot");
_Static_assert(offsetof(struct IAudioAdapterVdi, GetPortCapability) == 40, "adapter GetPortCapability slot");
_Static_assert(offsetof(struct IAudioAdapterVdi, UpdateAudioRoute) == 72, "adapter UpdateAudioRoute slot");
_Static_assert(offsetof(struct IAudioAdapterVdi, SetExtraParams) == 112, "adapter SetExtraParams slot 0x70");
_Static_assert(offsetof(struct IAudioAdapterVdi, GetExtraParams) == 120, "adapter GetExtraParams slot 0x78");
_Static_assert(offsetof(struct IAudioAdapterVdi, CreateCallTransfer) == 160, "adapter CreateCallTransfer slot");
_Static_assert(offsetof(struct IAudioAdapterVdi, SetPhoneCallScene) == 168, "adapter SetPhoneCallScene slot");
_Static_assert(sizeof(struct IAudioAdapterVdi) == 176, "adapter vtable size 0xb0");
_Static_assert(offsetof(struct IAudioRenderVdi, RenderFrame) == 8, "render RenderFrame slot");
_Static_assert(offsetof(struct IAudioRenderVdi, SetExtraParams) == 200, "render SetExtraParams slot 0xc8");
_Static_assert(offsetof(struct IAudioRenderVdi, Start) == 256, "render Start slot");
_Static_assert(sizeof(struct IAudioRenderVdi) == 328, "render vtable size 0x148");
_Static_assert(offsetof(struct IAudioCaptureVdi, CaptureFrame) == 0, "capture CaptureFrame slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, SetMute) == 40, "capture SetMute slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, SetExtraParams) == 136, "capture SetExtraParams slot 0x88");
_Static_assert(offsetof(struct IAudioCaptureVdi, GetExtraParams) == 144, "capture GetExtraParams slot 0x90");
_Static_assert(offsetof(struct IAudioCaptureVdi, Start) == 192, "capture Start slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, Stop) == 200, "capture Stop slot");
_Static_assert(offsetof(struct IAudioCaptureVdi, RegCallback) == 256, "capture RegCallback slot 0x100");
_Static_assert(sizeof(struct IAudioCaptureVdi) == 264, "capture vtable size 0x108");

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if ((cond)) {                                                         \
            g_pass++;                                                         \
        } else {                                                              \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            g_fail++;                                                         \
        }                                                                     \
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

/* ==================== Self-contained mock audio.v1 SOCK_SEQPACKET server ==================== */
enum mock_wave_mode {
    WAVE_PRNG = 0,
    WAVE_SINE_MID,     /* L == R == amp * sin(2*pi*f*t) */
    WAVE_SINE_SIDE,    /* L == +amp * sin(2*pi*f*t), R == -amp * sin(2*pi*f*t) */
    WAVE_DC_CONST,     /* L == R == amp */
    WAVE_FULLSCALE,    /* alternating +32767 / -32768 in-phase */
    WAVE_IMPULSE,      /* single spike then zeros */
};

struct mock_stream {
    bool in_use;
    uint32_t stream_id;
    uint32_t sample_rate;
    uint32_t channels;
    int shm_fd;
    int evt_fd;
    size_t ring_bytes;
    struct dijun_audio_shm_ring *ring;
    uint64_t sample_idx;
};

struct mock_srv {
    int listen_fd;
    int stop_efd;
    char sock_path[200];
    pthread_t tid;
    pthread_mutex_t mu;
    bool running;
    uint32_t next_sid;
    struct mock_stream streams[8];

    /* Waveform generator config */
    enum mock_wave_mode wave;
    double freq_hz;
    double amp;
    uint32_t prng_seed;
    int16_t last_raw[4096 * 2];
    size_t last_raw_frames;

    /* Route telemetry */
    uint32_t last_open_route;
    uint32_t set_route_history[64];
    size_t set_route_cnt;
};

static int16_t next_prng_s16(uint32_t *st) {
    uint32_t x = *st;
    x ^= x << 13u;
    x ^= x >> 17u;
    x ^= x << 5u;
    *st = x;
    return (int16_t)(x & 0xFFFFu);
}

static void mock_fill_stream_locked(struct mock_srv *s, struct mock_stream *st, uint32_t want) {
    struct dijun_audio_shm_ring *ring = st->ring;
    uint32_t rcap = ring->capacity_frames;
    uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_RELAXED);
    uint64_t rd = __atomic_load_n(&ring->read_frames, __ATOMIC_ACQUIRE);
    uint32_t free_f = (wr - rd < rcap) ? (uint32_t)(rcap - (wr - rd)) : 0u;
    if (want > free_f) want = free_f;
    if (want == 0u) return;

    uint8_t *base = (uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES;
    uint32_t ch = st->channels;
    const double two_pi = 6.28318530717958647692;
    s->last_raw_frames = 0u;

    for (uint32_t i = 0u; i < want; i++) {
        int16_t l = 0, r = 0;
        uint64_t n = st->sample_idx++;
        double t = (double)n / (double)st->sample_rate;
        switch (s->wave) {
            case WAVE_PRNG:
                l = next_prng_s16(&s->prng_seed);
                r = (ch >= 2u) ? next_prng_s16(&s->prng_seed) : l;
                break;
            case WAVE_SINE_MID: {
                double v = s->amp * sin(two_pi * s->freq_hz * t);
                if (v > 32767.0) v = 32767.0;
                if (v < -32768.0) v = -32768.0;
                l = (int16_t)llround(v);
                r = l;
                break;
            }
            case WAVE_SINE_SIDE: {
                double v = s->amp * sin(two_pi * s->freq_hz * t);
                if (v > 32767.0) v = 32767.0;
                if (v < -32767.0) v = -32767.0;
                l = (int16_t)llround(v);
                r = (int16_t)(-l);
                break;
            }
            case WAVE_DC_CONST:
                l = (int16_t)llround(s->amp);
                r = l;
                break;
            case WAVE_FULLSCALE:
                l = ((n & 1ull) == 0ull) ? 32767 : -32768;
                r = l;
                break;
            case WAVE_IMPULSE:
                l = (n == 0ull) ? 28000 : 0;
                r = (n == 0ull) ? -28000 : 0;
                break;
        }
        uint32_t idx = (uint32_t)((wr + i) & (rcap - 1u));
        int16_t *dst = (int16_t *)(base + (size_t)idx * ch * sizeof(int16_t));
        dst[0] = l;
        if (ch >= 2u) dst[1] = r;
        if (s->last_raw_frames < 4096u) {
            s->last_raw[s->last_raw_frames * ch] = l;
            if (ch >= 2u) s->last_raw[s->last_raw_frames * ch + 1u] = r;
            s->last_raw_frames++;
        }
    }
    __atomic_store_n(&ring->write_frames, wr + want, __ATOMIC_RELEASE);
}

static int mock_send_resp(int fd, const struct dijun_sc_hdr *req, int32_t status,
                          const void *payload, uint32_t plen, const int *fds, size_t nfds) {
    struct dijun_sc_hdr rsp;
    memset(&rsp, 0, sizeof(rsp));
    rsp.magic = DIJUN_SC_MAGIC;
    rsp.version = DIJUN_SC_VERSION;
    rsp.subsys = req->subsys;
    rsp.msg_type = DIJUN_MSG_RESP;
    rsp.opcode = req->opcode;
    rsp.fd_count = (uint16_t)nfds;
    rsp.req_id = req->req_id;
    rsp.payload_len = plen;
    rsp.status = status;

    struct iovec iov[2];
    iov[0].iov_base = &rsp;
    iov[0].iov_len = sizeof(rsp);
    iov[1].iov_base = (void *)payload;
    iov[1].iov_len = plen;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iov;
    msg.msg_iovlen = (plen > 0u) ? 2u : 1u;

    char cbuf[CMSG_SPACE(sizeof(int) * 4)];
    if (nfds > 0u) {
        memset(cbuf, 0, sizeof(cbuf));
        msg.msg_control = cbuf;
        msg.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
        memcpy(CMSG_DATA(cm), fds, sizeof(int) * nfds);
    }
    return (sendmsg(fd, &msg, MSG_NOSIGNAL) >= 0) ? 0 : -1;
}

static void mock_handle_client_msg(struct mock_srv *s, int cfd, const uint8_t *buf, size_t n) {
    if (n < sizeof(struct dijun_sc_hdr)) return;
    struct dijun_sc_hdr hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    const uint8_t *pl = buf + sizeof(hdr);
    size_t plen = n - sizeof(hdr);

    pthread_mutex_lock(&s->mu);
    switch (hdr.opcode) {
        case DIJUN_AUDIO_OP_OPEN_CAPTURE: {
            struct dijun_audio_open_req oreq;
            if (plen < sizeof(oreq)) {
                pthread_mutex_unlock(&s->mu);
                (void)mock_send_resp(cfd, &hdr, -EINVAL, NULL, 0u, NULL, 0u);
                return;
            }
            memcpy(&oreq, pl, sizeof(oreq));
            s->last_open_route = oreq.initial_route;
            struct mock_stream *slot = NULL;
            for (size_t i = 0u; i < 8u; i++) {
                if (!s->streams[i].in_use) { slot = &s->streams[i]; break; }
            }
            if (!slot) {
                pthread_mutex_unlock(&s->mu);
                (void)mock_send_resp(cfd, &hdr, -ENOSPC, NULL, 0u, NULL, 0u);
                return;
            }
            uint32_t cap = DIJUN_AUDIO_DEFAULT_RING_FRAMES;
            uint32_t ch = (oreq.channels >= 2u) ? 2u : 1u;
            size_t rbytes = DIJUN_AUDIO_SHM_HEADER_BYTES + (size_t)cap * ch * 2u;
            int mfd = memfd_create("mock_az_cap", MFD_CLOEXEC);
            int efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            if (mfd < 0 || efd < 0 || ftruncate(mfd, (off_t)rbytes) != 0) {
                if (mfd >= 0) close(mfd);
                if (efd >= 0) close(efd);
                pthread_mutex_unlock(&s->mu);
                (void)mock_send_resp(cfd, &hdr, -ENOMEM, NULL, 0u, NULL, 0u);
                return;
            }
            void *map = mmap(NULL, rbytes, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
            if (map == MAP_FAILED) {
                close(mfd);
                close(efd);
                pthread_mutex_unlock(&s->mu);
                (void)mock_send_resp(cfd, &hdr, -ENOMEM, NULL, 0u, NULL, 0u);
                return;
            }
            memset(map, 0, rbytes);
            struct dijun_audio_shm_ring *ring = (struct dijun_audio_shm_ring *)map;
            ring->magic = DIJUN_AUDIO_RING_MAGIC;
            ring->version = 1u;
            ring->sample_rate = oreq.sample_rate;
            ring->channels = ch;
            ring->bytes_per_frame = ch * 2u;
            ring->capacity_frames = cap;
            ring->stream_flags = oreq.stream_flags;
            ring->route_id = oreq.initial_route;

            memset(slot, 0, sizeof(*slot));
            slot->in_use = true;
            slot->stream_id = ++s->next_sid;
            slot->sample_rate = oreq.sample_rate;
            slot->channels = ch;
            slot->shm_fd = mfd;
            slot->evt_fd = efd;
            slot->ring_bytes = rbytes;
            slot->ring = ring;
            slot->sample_idx = 0ull;

            struct dijun_audio_open_resp oresp;
            memset(&oresp, 0, sizeof(oresp));
            oresp.stream_id = slot->stream_id;
            oresp.pcm_device_id = (oreq.stream_flags & DIJUN_AUDIO_FLAG_INCALL_REC) ? 15u : 2u;
            oresp.ring_bytes = (uint32_t)rbytes;
            oresp.capacity_frames = cap;
            oresp.stream_flags = oreq.stream_flags;
            int out_fds[2] = { mfd, efd };
            pthread_mutex_unlock(&s->mu);
            (void)mock_send_resp(cfd, &hdr, 0, &oresp, sizeof(oresp), out_fds, 2u);
            return;
        }
        case DIJUN_AUDIO_OP_PULL_CAPTURE: {
            struct dijun_audio_stream_cmd cmd;
            if (plen < sizeof(cmd)) {
                pthread_mutex_unlock(&s->mu);
                (void)mock_send_resp(cfd, &hdr, -EINVAL, NULL, 0u, NULL, 0u);
                return;
            }
            memcpy(&cmd, pl, sizeof(cmd));
            struct mock_stream *slot = NULL;
            for (size_t i = 0u; i < 8u; i++) {
                if (s->streams[i].in_use && s->streams[i].stream_id == cmd.stream_id) {
                    slot = &s->streams[i];
                    break;
                }
            }
            if (!slot) {
                pthread_mutex_unlock(&s->mu);
                (void)mock_send_resp(cfd, &hdr, -ENOENT, NULL, 0u, NULL, 0u);
                return;
            }
            mock_fill_stream_locked(s, slot, cmd.arg_u32);
            struct dijun_audio_xfer_resp xr;
            memset(&xr, 0, sizeof(xr));
            xr.processed_frames = cmd.arg_u32;
            pthread_mutex_unlock(&s->mu);
            (void)mock_send_resp(cfd, &hdr, 0, &xr, sizeof(xr), NULL, 0u);
            return;
        }
        case DIJUN_AUDIO_OP_CLOSE_CAPTURE: {
            struct dijun_audio_stream_cmd cmd;
            if (plen >= sizeof(cmd)) {
                memcpy(&cmd, pl, sizeof(cmd));
                for (size_t i = 0u; i < 8u; i++) {
                    if (s->streams[i].in_use && s->streams[i].stream_id == cmd.stream_id) {
                        munmap(s->streams[i].ring, s->streams[i].ring_bytes);
                        close(s->streams[i].shm_fd);
                        close(s->streams[i].evt_fd);
                        memset(&s->streams[i], 0, sizeof(s->streams[i]));
                        break;
                    }
                }
            }
            pthread_mutex_unlock(&s->mu);
            (void)mock_send_resp(cfd, &hdr, 0, NULL, 0u, NULL, 0u);
            return;
        }
        case DIJUN_AUDIO_OP_SET_ROUTE: {
            struct dijun_audio_route_req rreq;
            if (plen >= sizeof(rreq)) {
                memcpy(&rreq, pl, sizeof(rreq));
                if (s->set_route_cnt < 64u) {
                    s->set_route_history[s->set_route_cnt++] = rreq.route_id;
                }
            }
            pthread_mutex_unlock(&s->mu);
            (void)mock_send_resp(cfd, &hdr, 0, NULL, 0u, NULL, 0u);
            return;
        }
        default:
            pthread_mutex_unlock(&s->mu);
            (void)mock_send_resp(cfd, &hdr, 0, NULL, 0u, NULL, 0u);
            return;
    }
}

static void *mock_srv_thread(void *arg) {
    struct mock_srv *s = (struct mock_srv *)arg;
    int clients[16];
    size_t ncli = 0u;
    uint8_t rbuf[4096];

    while (1) {
        struct pollfd pfds[18];
        pfds[0].fd = s->stop_efd;
        pfds[0].events = POLLIN;
        pfds[1].fd = s->listen_fd;
        pfds[1].events = POLLIN;
        for (size_t i = 0u; i < ncli; i++) {
            pfds[2u + i].fd = clients[i];
            pfds[2u + i].events = POLLIN;
        }
        int prc = poll(pfds, (nfds_t)(2u + ncli), 50);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[0].revents & POLLIN) {
            uint64_t v = 0ull;
            (void)read(s->stop_efd, &v, sizeof(v));
            break;
        }
        if (pfds[1].revents & POLLIN) {
            int cfd = accept4(s->listen_fd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd >= 0) {
                if (ncli < 16u) clients[ncli++] = cfd;
                else close(cfd);
            }
        }
        for (size_t i = 0u; i < ncli; ) {
            if (pfds[2u + i].revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t rn = recv(clients[i], rbuf, sizeof(rbuf), 0);
                if (rn <= 0) {
                    close(clients[i]);
                    clients[i] = clients[ncli - 1u];
                    pfds[2u + i] = pfds[2u + ncli - 1u];
                    ncli--;
                    continue;
                }
                mock_handle_client_msg(s, clients[i], rbuf, (size_t)rn);
            }
            i++;
        }
    }
    for (size_t i = 0u; i < ncli; i++) close(clients[i]);
    return NULL;
}

static bool mock_srv_start(struct mock_srv *s, const char *dir) {
    memset(s, 0, sizeof(*s));
    pthread_mutex_init(&s->mu, NULL);
    snprintf(s->sock_path, sizeof(s->sock_path), "%s/az.sock", dir);
    (void)unlink(s->sock_path);
    s->listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    s->stop_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (s->listen_fd < 0 || s->stop_efd < 0) return false;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(s->sock_path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "mock sock_path too long (%zu >= %zu): %s\n",
                strlen(s->sock_path), sizeof(addr.sun_path), s->sock_path);
        return false;
    }
    memcpy(addr.sun_path, s->sock_path, strlen(s->sock_path) + 1u);
    if (bind(s->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return false;
    if (listen(s->listen_fd, 8) != 0) return false;
    s->prng_seed = 0x12345678u;
    s->running = true;
    return pthread_create(&s->tid, NULL, mock_srv_thread, s) == 0;
}

static void mock_srv_stop(struct mock_srv *s) {
    if (s->running) {
        uint64_t one = 1ull;
        (void)write(s->stop_efd, &one, sizeof(one));
        (void)pthread_join(s->tid, NULL);
        s->running = false;
    }
    for (size_t i = 0u; i < 8u; i++) {
        if (s->streams[i].in_use) {
            munmap(s->streams[i].ring, s->streams[i].ring_bytes);
            close(s->streams[i].shm_fd);
            close(s->streams[i].evt_fd);
            s->streams[i].in_use = false;
        }
    }
    if (s->listen_fd >= 0) close(s->listen_fd);
    if (s->stop_efd >= 0) close(s->stop_efd);
    (void)unlink(s->sock_path);
    pthread_mutex_destroy(&s->mu);
}

static void mock_set_wave(struct mock_srv *s, enum mock_wave_mode w, double freq, double amp, uint32_t seed) {
    pthread_mutex_lock(&s->mu);
    s->wave = w;
    s->freq_hz = freq;
    s->amp = amp;
    s->prng_seed = seed;
    for (size_t i = 0u; i < 8u; i++) {
        if (s->streams[i].in_use) s->streams[i].sample_idx = 0ull;
    }
    pthread_mutex_unlock(&s->mu);
}

static double calc_rms_ch(const int16_t *pcm, size_t start_f, size_t end_f, uint32_t ch, uint32_t idx) {
    double sum = 0.0;
    size_t cnt = 0u;
    for (size_t f = start_f; f < end_f; f++) {
        double v = (double)pcm[f * ch + idx];
        sum += v * v;
        cnt++;
    }
    return (cnt > 0u) ? sqrt(sum / (double)cnt) : 0.0;
}

struct tsan_ctx {
    struct IAudioAdapterVdi *adapter;
    struct IAudioCaptureVdi *cap;
    volatile int stop;
    int err_cnt;
};

static void *tsan_param_writer(void *arg) {
    struct tsan_ctx *tc = (struct tsan_ctx *)arg;
    const char *vals[] = {
        "AUDIO_ZOOM_0",
        "AUDIO_ZOOM_1;wind_noise=1",
        "AUDIO_ZOOM_2;zoom_ratio=5.0",
        "audio_zoom=3;audio_zoom_gain=2.5;wind_noise=0",
        "AUDIO_ZOOM_ON;zoom_ratio=NaN;audio_zoom_gain=Inf",
        "audio_zoom=0;wind_noise=auto",
        "VIDEO_AUDIO_ZOOM=true;zoom_ratio=120.0",
    };
    char qbuf[256];
    for (int i = 0; i < 400; i++) {
        const char *v = vals[i % 7];
        if (tc->adapter->SetExtraParams(tc->adapter, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", v) != 0) {
            __atomic_fetch_add(&tc->err_cnt, 1, __ATOMIC_RELAXED);
        }
        if ((i & 3) == 0) {
            if (tc->adapter->GetExtraParams(tc->adapter, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom",
                                            qbuf, sizeof(qbuf)) != 0) {
                __atomic_fetch_add(&tc->err_cnt, 1, __ATOMIC_RELAXED);
            }
        }
    }
    __atomic_store_n(&tc->stop, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void *tsan_capture_reader(void *arg) {
    struct tsan_ctx *tc = (struct tsan_ctx *)arg;
    int16_t buf[256 * 2];
    while (!__atomic_load_n(&tc->stop, __ATOMIC_ACQUIRE)) {
        uint32_t flen = sizeof(buf);
        uint64_t rep = 0ull;
        int32_t rc = tc->cap->CaptureFrame(tc->cap, (int8_t *)buf, &flen, &rep);
        if (rc != 0 || flen != sizeof(buf) || rep != sizeof(buf)) {
            __atomic_fetch_add(&tc->err_cnt, 1, __ATOMIC_RELAXED);
            break;
        }
    }
    return NULL;
}

int main(void) {
    const char *tmp_base = getenv("TMPDIR");
    if (!tmp_base || !tmp_base[0]) {
        fprintf(stderr, "TMPDIR must be set (no /tmp writes)\n");
        return 2;
    }
    char work_dir[180];
    snprintf(work_dir, sizeof(work_dir), "%s/az", tmp_base);
    (void)mkdir(work_dir, 0755);

    char diag_path[220];
    snprintf(diag_path, sizeof(diag_path), "%s/diag.log", work_dir);
    setenv("DIJUN_AUDIO_DIAG_LOG", diag_path, 1);

    int fd_before = count_open_fds();

    struct mock_srv srv;
    CHECK(mock_srv_start(&srv, work_dir), "mock audio.v1 server start");
    setenv("DIJUN_AUDIO_SOCK_PATH", srv.sock_path, 1);

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK(mgr != NULL, "AudioManagerCreateIfInstance != NULL");

    struct AudioAdapterDescriptorVdi desc;
    memset(&desc, 0, sizeof(desc));
    desc.adapterName = "primary";
    struct IAudioAdapterVdi *adp = NULL;
    CHECK(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "LoadAdapter primary");
    if (!adp) {
        mock_srv_stop(&srv);
        (void)unlink(diag_path);
        (void)rmdir(work_dir);
        return 1;
    }

    /* 1. Support query & default OFF state */
    char qbuf[256];
    CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "systemAudioZoomSupport", qbuf, sizeof(qbuf)) == 0 &&
          strcmp(qbuf, "true") == 0, "systemAudioZoomSupport == true");
    CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf)) == 0 &&
          strstr(qbuf, "audio_zoom=0;wind_noise=0;wind_mode=0;zoom_ratio=1.00;") != NULL,
          "default audio_zoom=0 wind_noise=0");
    /* Unknown query stays -ENOTSUP */
    CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "totally_unknown_key_xyz", qbuf, sizeof(qbuf)) == -ENOTSUP,
          "unknown GetExtraParams -> -ENOTSUP");

    /* 2. Parameter parsing (case-insensitive, bare tokens, condition scalar, semicolon/comma, malformed) */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, NULL, "AUDIO_ZOOM_1") == 0, "AUDIO_ZOOM_1");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=1;wind_noise=1;wind_mode=0;") != NULL, "AUDIO_ZOOM_1 -> lv=1 wind=auto(1)");

    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "  audio_zoom_2 ; Wind_Noise = OFF ") == 0, "mixed case + spaces");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=2;wind_noise=0;wind_mode=1;") != NULL, "lv=2 wind_noise force off");

    /* Ignored UI tokens must NOT alter state */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_TIMESTAMP=1764806400123;AUDIO_ZOOM_THREE_TOAST;AUDIO_ZOOM_POPUP_HIDE") == 0,
          "ignored UI tokens ack 0");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=2;wind_noise=0;wind_mode=1;") != NULL, "UI tokens keep state unchanged");

    /* Malformed floats / negative / NaN / Inf / hex / huge / empty MUST NOT corrupt state or crash */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "",
          "zoom_ratio=NaN;zoom_ratio=-nan;zoom_ratio=Inf;zoom_ratio=-inf;zoom_ratio=1e309;zoom_ratio=0x1.8p1;zoom_ratio=-5.0;zoom_ratio=abc;zoom_ratio=;audio_zoom=-9;audio_zoom=xyz;audio_zoom_gain=nan;audio_zoom_gain=-3;wind_noise=maybe") == 0,
          "malformed inputs handled safely");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=2;wind_noise=0;wind_mode=1;zoom_ratio=1.00;") != NULL,
          "malformed inputs leave valid state intact");

    /* Overlong 8KB string bounded scan */
    char huge[8192];
    memset(huge, 'A', sizeof(huge) - 1u);
    huge[sizeof(huge) - 1u] = '\0';
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", huge) == 0, "8KB adversarial string safe");

    /* Clamping out-of-range zoom_ratio & audio_zoom_gain & level */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "audio_zoom=99,zoom_ratio=999.5,audio_zoom_gain=50.0") == 0, "clamp high");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=3;") != NULL && strstr(qbuf, "zoom_ratio=120.00;") != NULL &&
          strstr(qbuf, "mid_gain=4.000;") != NULL, "clamped to lv=3 ratio=120.00 gain=4.000");

    /* Condition-keyed bare scalar */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "VIDEO_AUDIO_ZOOM", "false") == 0, "cond VIDEO_AUDIO_ZOOM=false");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "WIND_NOISE_SUPPRESSION", "auto") == 0, "cond wind auto");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=0;wind_noise=0;wind_mode=0;zoom_ratio=1.00;") != NULL, "reset to OFF");

    /* Explicit audio_zoom=0 must beat zoom_ratio=5.0 in same KV string */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "audio_zoom=0;zoom_ratio=5.0") == 0, "off beats ratio");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=0;wind_noise=0;") != NULL, "explicit off preserved despite zoom_ratio=5.0");

    /* AUDIO-ADV-1: ratio-driven zoom-in (10x -> lv3) smoothly releases on zoom-out (2x -> lv1, 1x -> lv0 off) */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "zoom_ratio=10.0") == 0, "ratio zoom in 10x");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=3;") != NULL && strstr(qbuf, "zoom_ratio=10.00;") != NULL &&
          strstr(qbuf, "mid_gain=1.800;") != NULL, "ratio-driven 10x -> lv3 mid=1.800");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "zoom_ratio=2.0") == 0, "ratio zoom out 2x");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=1;") != NULL && strstr(qbuf, "zoom_ratio=2.00;") != NULL &&
          strstr(qbuf, "mid_gain=1.222;") != NULL, "ratio-driven 2x lowers smoothly to lv1 mid=1.222");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "zoom_ratio=1.0") == 0, "ratio zoom out 1x");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=0;wind_noise=0;wind_mode=0;zoom_ratio=1.00;") != NULL,
          "ratio-driven 1x returns to lv0 bit-exact bypass");

    /* AUDIO-ADV-2: explicit preset switch clears stale explicit gain/ratio unless set in same call */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "audio_zoom=3;audio_zoom_gain=3.5;zoom_ratio=8.0") == 0, "set gain 3.5");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_1") == 0, "switch down to AUDIO_ZOOM_1");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=1;") != NULL && strstr(qbuf, "mid_gain=1.250;") != NULL &&
          strstr(qbuf, "zoom_ratio=1.00;") != NULL, "AUDIO_ZOOM_1 clears stale 3.5x gain & 8x ratio");
    /* Gain before level in same call stays honored */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "audio_zoom_gain=2.5;audio_zoom=1") == 0, "gain before level same call");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=1;") != NULL && strstr(qbuf, "mid_gain=2.500;") != NULL,
          "gain-before-level preserved within same call");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_0;wind_noise=auto") == 0, "reset before capture");

    /* Review regression A1/A1b/A2/A3/A4: condition explicit_off, stale gain clear, EFFECT key query, 4096B truncation */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "zoom_ratio", "AUDIO_ZOOM_0;5.0") == 0, "cond zoom_ratio off beats 5.0");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=0;wind_noise=0;wind_mode=0;zoom_ratio=1.00;") != NULL,
          "A1: condition=zoom_ratio honors AUDIO_ZOOM_0 over bare 5.0");

    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom_gain", "AUDIO_ZOOM_0;3.5") == 0, "cond gain off beats 3.5");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "zoom_ratio=2.0") == 0, "ratio 2.0 after cond gain off");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=1;") != NULL && strstr(qbuf, "mid_gain=1.222;") != NULL,
          "A1b: condition=audio_zoom_gain does not leak 3.5x past AUDIO_ZOOM_0");

    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "zoom_ratio=5.0;audio_zoom_gain=3.0") == 0, "ratio+gain 3.0");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "zoom_ratio=1.0") == 0, "ratio back to 1.0");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "zoom_ratio=2.0") == 0, "ratio back to 2.0");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "audio_zoom=1;") != NULL && strstr(qbuf, "mid_gain=1.222;") != NULL,
          "A2: ratio-driven drop to 1.0x clears stale explicit gain");

    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_0") == 0, "off before standalone gain");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "audio_zoom_gain=3.2") == 0, "standalone gain while off");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "zoom_ratio=2.0") == 0, "ratio 2.0 after standalone gain");
    (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
    CHECK(strstr(qbuf, "mid_gain=1.222;") != NULL, "A2b: standalone gain while lv=0 does not leak");

    CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "systemAudioZoomSupport", qbuf, sizeof(qbuf)) == 0 &&
          strcmp(qbuf, "true") == 0, "A3: GetExtraParams(EFFECT, systemAudioZoomSupport) == true");
    CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "audio_zoom", qbuf, sizeof(qbuf)) == 0 &&
          strstr(qbuf, "audio_zoom=1;") != NULL, "A3b: GetExtraParams(EFFECT, audio_zoom) returns zoom state");
    CHECK(adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_EFFECT, "", qbuf, sizeof(qbuf)) == 0 &&
          strstr(qbuf, "hvs_bypass=1;") != NULL, "A3c: GetExtraParams(EFFECT, empty) still returns hvs_bypass");

    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_0") == 0, "off before 4096 boundary");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "zoom_ratio=5.0") == 0, "set ratio 5.0");
    {
        char cut_buf[4200];
        memset(cut_buf, 'x', 4083u);
        cut_buf[4083] = ';';
        memcpy(cut_buf + 4084, "zoom_ratio=10.0", 16u); /* cuts between '1' (4095) and '0' (4096) */
        CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", cut_buf) == 0, "4096B cut string safe");
        (void)adp->GetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "audio_zoom", qbuf, sizeof(qbuf));
        CHECK(strstr(qbuf, "audio_zoom=2;") != NULL && strstr(qbuf, "zoom_ratio=5.00;") != NULL,
              "A4: 4096B truncation drops half-cut trailing token");
    }
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_0;wind_noise=auto") == 0, "reset after A1-A4");

    /* 3. Create stereo 48kHz S16 camcorder capture & verify bit-exact bypass when OFF */
    struct AudioDeviceDescriptorVdi cdesc;
    memset(&cdesc, 0, sizeof(cdesc));
    cdesc.pins = PIN_VDI_IN_MIC;
    struct AudioSampleAttributesVdi cattrs;
    memset(&cattrs, 0, sizeof(cattrs));
    cattrs.type = AUDIO_VDI_IN_MEDIA;
    cattrs.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    cattrs.sampleRate = 48000u;
    cattrs.channelCount = 2u;
    cattrs.sourceType = 13; /* SOURCE_TYPE_CAMCORDER */

    struct IAudioCaptureVdi *cap = NULL;
    CHECK(adp->CreateCapture(adp, &cdesc, &cattrs, &cap) == 0 && cap != NULL, "CreateCapture stereo 48k");
    CHECK(srv.last_open_route == DIJUN_AUDIO_ROUTE_BACK_MIC, "camcorder opens BACK_MIC");
    CHECK(cap->Start(cap) == 0, "capture Start");

    mock_set_wave(&srv, WAVE_PRNG, 0.0, 0.0, 0xCAFEBABEu);
    int16_t out_s16[2048 * 2];
    uint32_t flen = 1024u * 4u;
    uint64_t rep = 0ull;
    CHECK(cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep) == 0 && flen == 1024u * 4u, "bypass CaptureFrame");
    CHECK(srv.last_raw_frames == 1024u && memcmp(out_s16, srv.last_raw, 1024u * 4u) == 0,
          "bit-exact bypass: 0-bit diff when AudioZoom & WindNoise OFF");

    /* 4. Dual-mic Mid/Side directional focusing @ 1 kHz */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_1;wind_noise=0") == 0, "set lv=1 no-hpf");
    mock_set_wave(&srv, WAVE_SINE_MID, 1000.0, 8000.0, 1u);
    flen = 2048u * 4u;
    CHECK(cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep) == 0, "lv1 mid capture");
    double ref_rms = 8000.0 / sqrt(2.0);
    double lv1_mid = calc_rms_ch(out_s16, 256u, 2048u, 2u, 0u);
    CHECK(fabs(lv1_mid / ref_rms - 1.25) < 0.02, "lv1 mid gain ~1.25x");

    mock_set_wave(&srv, WAVE_SINE_SIDE, 1000.0, 8000.0, 1u);
    flen = 2048u * 4u;
    CHECK(cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep) == 0, "lv1 side capture");
    double lv1_side = calc_rms_ch(out_s16, 256u, 2048u, 2u, 0u);
    CHECK(fabs(lv1_side / ref_rms - 0.50) < 0.02, "lv1 side gain ~0.50x");

    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_2;wind_noise=0") == 0, "set lv=2 no-hpf");
    mock_set_wave(&srv, WAVE_SINE_MID, 1000.0, 8000.0, 1u);
    flen = 2048u * 4u;
    CHECK(cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep) == 0, "lv2 mid capture");
    double lv2_mid = calc_rms_ch(out_s16, 256u, 2048u, 2u, 0u);
    CHECK(fabs(lv2_mid / ref_rms - 1.55) < 0.02, "lv2 mid gain ~1.55x");

    mock_set_wave(&srv, WAVE_SINE_SIDE, 1000.0, 8000.0, 1u);
    flen = 2048u * 4u;
    CHECK(cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep) == 0, "lv2 side capture");
    double lv2_side = calc_rms_ch(out_s16, 256u, 2048u, 2u, 0u);
    CHECK(fabs(lv2_side / ref_rms - 0.25) < 0.02, "lv2 side gain ~0.25x");
    CHECK((lv2_mid / lv2_side) > (lv1_mid / lv1_side) * 2.0, "lv2 M/S selectivity > 2x lv1");

    /* Return to OFF -> must be bit-exact again */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_OFF;wind_noise=auto") == 0, "back to OFF");
    mock_set_wave(&srv, WAVE_PRNG, 0.0, 0.0, 0xDEADBEEFu);
    flen = 1024u * 4u;
    CHECK(cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep) == 0, "re-bypass capture");
    CHECK(memcmp(out_s16, srv.last_raw, 1024u * 4u) == 0, "re-bypass still bit-exact");

    /* 5. 2nd-order Butterworth 120 Hz HPF frequency response (wind_noise=1, audio_zoom=0) */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "audio_zoom=0;wind_noise=1") == 0, "wind HPF only");
    /* 5a: DC rejection */
    mock_set_wave(&srv, WAVE_DC_CONST, 0.0, 10000.0, 1u);
    for (int b = 0; b < 4; b++) {
        flen = 2048u * 4u;
        CHECK(cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep) == 0, "DC warmup");
    }
    double dc_rms = calc_rms_ch(out_s16, 1024u, 2048u, 2u, 0u);
    CHECK(dc_rms < 5.0, "HPF 120Hz rejects DC to <5 LSB");

    /* 5b: 30 Hz wind rumble attenuation (theoretical -24.1 dB => gain ~0.062) */
    CHECK(cap->Flush(cap) == 0, "flush HPF");
    mock_set_wave(&srv, WAVE_SINE_MID, 30.0, 10000.0, 1u);
    for (int b = 0; b < 3; b++) {
        flen = 2048u * 4u;
        (void)cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep);
    }
    double g_30 = calc_rms_ch(out_s16, 0u, 1600u, 2u, 0u) / (10000.0 / sqrt(2.0));
    CHECK(g_30 > 0.04 && g_30 < 0.09, "HPF 30Hz gain ~0.062 (-24 dB)");

    /* 5c: 120 Hz cutoff (theoretical -3.01 dB => gain ~0.7071) */
    CHECK(cap->Flush(cap) == 0, "flush HPF 120");
    mock_set_wave(&srv, WAVE_SINE_MID, 120.0, 10000.0, 1u);
    for (int b = 0; b < 3; b++) {
        flen = 2048u * 4u;
        (void)cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep);
    }
    double g_120 = calc_rms_ch(out_s16, 0u, 2000u, 2u, 0u) / (10000.0 / sqrt(2.0));
    CHECK(fabs(g_120 - 0.7071) < 0.03, "HPF 120Hz cutoff gain ~0.707 (-3 dB)");

    /* 5d: 1000 Hz voice passband (flat ~1.000) */
    CHECK(cap->Flush(cap) == 0, "flush HPF 1k");
    mock_set_wave(&srv, WAVE_SINE_MID, 1000.0, 10000.0, 1u);
    flen = 2048u * 4u;
    (void)cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep);
    double g_1k = calc_rms_ch(out_s16, 512u, 2000u, 2u, 0u) / (10000.0 / sqrt(2.0));
    CHECK(fabs(g_1k - 1.0) < 0.015, "HPF 1kHz passband flat ~1.00");

    /* 5e: Impulse decay & stability (no divergence / limit cycle) */
    CHECK(cap->Flush(cap) == 0, "flush HPF impulse");
    mock_set_wave(&srv, WAVE_IMPULSE, 0.0, 0.0, 1u);
    for (int b = 0; b < 8; b++) {
        flen = 2048u * 4u;
        (void)cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep);
    }
    double tail_rms = calc_rms_ch(out_s16, 1024u, 2048u, 2u, 0u);
    CHECK(tail_rms == 0.0, "HPF impulse decays cleanly to 0");

    /* 6. s16 saturation (no wraparound at +32767 / -32768 with 4.0x gain) */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "audio_zoom=3;audio_zoom_gain=4.0;wind_noise=0") == 0, "4x gain");
    mock_set_wave(&srv, WAVE_FULLSCALE, 0.0, 0.0, 1u);
    flen = 256u * 4u;
    CHECK(cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep) == 0, "fullscale capture");
    bool sat_ok = true;
    for (size_t f = 0u; f < 256u; f++) {
        int16_t exp_v = ((f & 1u) == 0u) ? 32767 : -32768;
        if (out_s16[f * 2u] != exp_v || out_s16[f * 2u + 1u] != exp_v) {
            sat_ok = false;
            break;
        }
    }
    CHECK(sat_ok, "s16 saturation clamps cleanly without wraparound");

    /* 7. Live route switch & external mic priority + incall-rec bypass */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_0;wind_noise=auto") == 0, "off before route");
    pthread_mutex_lock(&srv.mu);
    srv.set_route_cnt = 0u;
    pthread_mutex_unlock(&srv.mu);
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_ON") == 0, "enable while capture active");
    pthread_mutex_lock(&srv.mu);
    bool saw_back_mic = (srv.set_route_cnt > 0u && srv.set_route_history[srv.set_route_cnt - 1u] == DIJUN_AUDIO_ROUTE_BACK_MIC);
    pthread_mutex_unlock(&srv.mu);
    CHECK(saw_back_mic, "adapter SetExtraParams AUDIO_ZOOM_ON switches to BACK_MIC when capture active");

    /* capture_set_extra_params preserves HEADSET_MIC priority */
    char rbuf[64];
    snprintf(rbuf, sizeof(rbuf), "attr-route=%u;", (unsigned)PIN_VDI_IN_HS_MIC);
    CHECK(cap->SetExtraParams(cap, rbuf) == 0, "switch capture to HEADSET_MIC");
    CHECK(cap->SetExtraParams(cap, "AUDIO_ZOOM_2;zoom_ratio=6.0") == 0, "capture SetExtraParams AUDIO_ZOOM_2");
    CHECK(cap->GetExtraParams(cap, qbuf, sizeof(qbuf)) == 0, "capture GetExtraParams");
    snprintf(rbuf, sizeof(rbuf), "attr-route=%u;", (unsigned)PIN_VDI_IN_HS_MIC);
    CHECK(strcmp(qbuf, rbuf) == 0, "HEADSET_MIC preserved over BACK_MIC");

    /* Review regression A5/A6/A7/A8: UI token/NaN/wind_noise=0 non-routing, incall/VoIP/BT_SCO_MIC protection */
    snprintf(rbuf, sizeof(rbuf), "attr-route=%u;", (unsigned)PIN_VDI_IN_MIC);
    CHECK(cap->SetExtraParams(cap, rbuf) == 0, "switch capture to MAIN_MIC");
    pthread_mutex_lock(&srv.mu);
    srv.set_route_cnt = 0u;
    pthread_mutex_unlock(&srv.mu);
    CHECK(cap->SetExtraParams(cap, "AUDIO_ZOOM_TIMESTAMP=99999") == 0, "capture UI token");
    CHECK(cap->SetExtraParams(cap, "zoom_ratio=NaN") == 0, "capture NaN ratio");
    CHECK(cap->SetExtraParams(cap, "wind_noise=0") == 0, "capture wind_noise=0");
    pthread_mutex_lock(&srv.mu);
    size_t spurious_rcnt = srv.set_route_cnt;
    pthread_mutex_unlock(&srv.mu);
    CHECK(spurious_rcnt == 0u, "A5: UI token / NaN / wind_noise=0 do not spuriously switch to BACK_MIC");

    /* Pause/Resume HPF reset + 48k -> 8k -> 16k -> 48k sample rate hot-switch (+ 96k -> -EINVAL) */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "audio_zoom=0;wind_noise=1") == 0, "HPF on for pause/sr");
    CHECK(cap->Pause(cap) == 0, "capture Pause resets HPF");
    CHECK(cap->Resume(cap) == 0, "capture Resume");
    struct AudioSampleAttributesVdi sr_test = cattrs;
    sr_test.sampleRate = 96000u;
    CHECK(cap->SetSampleAttributes(cap, &sr_test) == -EINVAL, "capture rejects unsupported 96k with -EINVAL");
    sr_test.sampleRate = 8000u;
    CHECK(cap->SetSampleAttributes(cap, &sr_test) == 0, "hot-switch 48k -> 8k");
    mock_set_wave(&srv, WAVE_DC_CONST, 0.0, 9000.0, 1u);
    for (int b = 0; b < 3; b++) {
        flen = 2048u * 4u;
        (void)cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep);
    }
    CHECK(calc_rms_ch(out_s16, 1024u, 2048u, 2u, 0u) < 5.0, "8kHz HPF rejects DC cleanly");
    sr_test.sampleRate = 16000u;
    CHECK(cap->SetSampleAttributes(cap, &sr_test) == 0, "hot-switch 8k -> 16k");
    for (int b = 0; b < 3; b++) {
        flen = 2048u * 4u;
        (void)cap->CaptureFrame(cap, (int8_t *)out_s16, &flen, &rep);
    }
    CHECK(calc_rms_ch(out_s16, 1024u, 2048u, 2u, 0u) < 5.0, "16kHz HPF rejects DC cleanly");
    CHECK(cap->SetSampleAttributes(cap, &cattrs) == 0, "restore 48k");

    /* S24 / S32 / F32 & 4ch capture inherit AudioZoom mid gain */
    {
        CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_1;wind_noise=0") == 0, "lv1 for s32/s24/f32");
        struct AudioSampleAttributesVdi q_attrs = cattrs;
        q_attrs.format = AUDIO_VDI_FORMAT_TYPE_PCM_32_BIT;
        q_attrs.channelCount = 4u;
        struct IAudioCaptureVdi *q_cap = NULL;
        CHECK(adp->CreateCapture(adp, &cdesc, &q_attrs, &q_cap) == 0 && q_cap != NULL, "CreateCapture S32 4ch");
        CHECK(q_cap->Start(q_cap) == 0, "S32 4ch Start");
        mock_set_wave(&srv, WAVE_SINE_MID, 1000.0, 8000.0, 1u);
        int32_t out_s32[512 * 4];
        flen = sizeof(out_s32);
        CHECK(q_cap->CaptureFrame(q_cap, (int8_t *)out_s32, &flen, &rep) == 0 && flen == sizeof(out_s32), "S32 4ch CaptureFrame");
        double ssum = 0.0;
        for (size_t f = 64u; f < 512u; f++) {
            double v = (double)(out_s32[f * 4u] >> 16);
            ssum += v * v;
        }
        double s32_rms = sqrt(ssum / (double)(512u - 64u));
        CHECK(fabs(s32_rms / ref_rms - 1.25) < 0.03 && out_s32[100 * 4u] == out_s32[100 * 4u + 2u],
              "S32 4ch applies lv1 1.25x mid gain cleanly");
        q_attrs.format = AUDIO_VDI_FORMAT_TYPE_PCM_FLOAT;
        q_attrs.channelCount = 2u;
        CHECK(q_cap->SetSampleAttributes(q_cap, &q_attrs) == 0, "switch to F32 2ch");
        float out_f32[512 * 2];
        flen = sizeof(out_f32);
        CHECK(q_cap->CaptureFrame(q_cap, (int8_t *)out_f32, &flen, &rep) == 0 && flen == sizeof(out_f32), "F32 2ch CaptureFrame");
        double fsum = 0.0;
        for (size_t f = 64u; f < 512u; f++) {
            double v = (double)out_f32[f * 2u] * 32768.0;
            fsum += v * v;
        }
        CHECK(fabs(sqrt(fsum / (double)(512u - 64u)) / ref_rms - 1.25) < 0.03, "F32 2ch applies lv1 1.25x mid gain");
        q_attrs.format = AUDIO_VDI_FORMAT_TYPE_PCM_24_BIT;
        CHECK(q_cap->SetSampleAttributes(q_cap, &q_attrs) == 0, "switch to S24 2ch");
        uint8_t out_s24[512 * 2 * 3];
        flen = sizeof(out_s24);
        CHECK(q_cap->CaptureFrame(q_cap, (int8_t *)out_s24, &flen, &rep) == 0 && flen == sizeof(out_s24), "S24 2ch CaptureFrame");
        double psum = 0.0;
        for (size_t f = 64u; f < 512u; f++) {
            const uint8_t *p = &out_s24[f * 6u];
            int32_t s24 = (int32_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8u) | ((uint32_t)p[2] << 16u));
            if (s24 & 0x800000) s24 |= (int32_t)0xFF000000u;
            double v = (double)(s24 >> 8);
            psum += v * v;
        }
        CHECK(fabs(sqrt(psum / (double)(512u - 64u)) / ref_rms - 1.25) < 0.03, "S24 2ch applies lv1 1.25x mid gain");
        CHECK(q_cap->Stop(q_cap) == 0, "S32/S24/F32 Stop");
        CHECK(adp->DestroyCapture(adp, q_cap) == 0, "DestroyCapture S32/S24/F32");
    }

    /* TSan multi-threaded stress: SetExtraParams + GetExtraParams vs CaptureFrame */
    mock_set_wave(&srv, WAVE_SINE_MID, 1000.0, 12000.0, 1u);
    struct tsan_ctx tc = { .adapter = adp, .cap = cap, .stop = 0, .err_cnt = 0 };
    pthread_t tw, tr;
    CHECK(pthread_create(&tw, NULL, tsan_param_writer, &tc) == 0, "start writer thread");
    CHECK(pthread_create(&tr, NULL, tsan_capture_reader, &tc) == 0, "start reader thread");
    (void)pthread_join(tw, NULL);
    (void)pthread_join(tr, NULL);
    CHECK(tc.err_cnt == 0, "TSan concurrent SetExtraParams/CaptureFrame err_cnt == 0");

    CHECK(cap->Stop(cap) == 0, "capture Stop");
    CHECK(adp->DestroyCapture(adp, cap) == 0, "DestroyCapture stereo");

    /* Incall-rec (pcmC0D15c) MUST remain bit-exact even when AudioZoom is ON */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_3;wind_noise=1") == 0, "lv3 for incall check");
    struct AudioSampleAttributesVdi ic_attrs = cattrs;
    ic_attrs.type = AUDIO_VDI_IN_CALL;
    ic_attrs.sourceType = AUDIO_VDI_INPUT_VOICE_CALL_TYPE;
    struct IAudioCaptureVdi *ic_cap = NULL;
    CHECK(adp->CreateCapture(adp, &cdesc, &ic_attrs, &ic_cap) == 0 && ic_cap != NULL, "CreateCapture incall-rec");
    CHECK(ic_cap->Start(ic_cap) == 0, "incall Start");
    mock_set_wave(&srv, WAVE_PRNG, 0.0, 0.0, 0x0BADF00Du);
    flen = 512u * 4u;
    CHECK(ic_cap->CaptureFrame(ic_cap, (int8_t *)out_s16, &flen, &rep) == 0, "incall CaptureFrame");
    CHECK(memcmp(out_s16, srv.last_raw, 512u * 4u) == 0, "incall-rec untouched (bit-exact) even with AudioZoom ON");
    pthread_mutex_lock(&srv.mu);
    srv.set_route_cnt = 0u;
    pthread_mutex_unlock(&srv.mu);
    CHECK(ic_cap->SetExtraParams(ic_cap, "AUDIO_ZOOM_2") == 0, "incall-rec SetExtraParams AUDIO_ZOOM_2");
    pthread_mutex_lock(&srv.mu);
    size_t ic_rcnt = srv.set_route_cnt;
    pthread_mutex_unlock(&srv.mu);
    CHECK(ic_rcnt == 0u, "A6: incall-rec does not switch route to BACK_MIC on AUDIO_ZOOM_2");
    CHECK(ic_cap->Stop(ic_cap) == 0, "incall Stop");
    CHECK(adp->DestroyCapture(adp, ic_cap) == 0, "DestroyCapture incall-rec");

    /* A7: VoIP (IN_COMMUNICATION) route & DSP protected from AudioZoom */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_0") == 0, "off before voip");
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_MODE_IN_COMMUNICATION") == 0, "enter voip mode");
    {
        struct AudioSampleAttributesVdi vc_attrs = cattrs;
        vc_attrs.sourceType = 7; /* SOURCE_TYPE_VOICE_COMMUNICATION */
        struct IAudioCaptureVdi *vc_cap = NULL;
        CHECK(adp->CreateCapture(adp, &cdesc, &vc_attrs, &vc_cap) == 0 && vc_cap != NULL, "CreateCapture voip");
        CHECK(vc_cap->Start(vc_cap) == 0, "voip Start");
        pthread_mutex_lock(&srv.mu);
        srv.set_route_cnt = 0u;
        pthread_mutex_unlock(&srv.mu);
        CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_ON") == 0, "AUDIO_ZOOM_ON during voip");
        pthread_mutex_lock(&srv.mu);
        size_t voip_rcnt = srv.set_route_cnt;
        pthread_mutex_unlock(&srv.mu);
        CHECK(voip_rcnt == 0u, "A7: adapter AUDIO_ZOOM_ON does not clobber IN_COMMUNICATION VoIP route");
        mock_set_wave(&srv, WAVE_PRNG, 0.0, 0.0, 0x13579BDFu);
        flen = 512u * 4u;
        CHECK(vc_cap->CaptureFrame(vc_cap, (int8_t *)out_s16, &flen, &rep) == 0, "voip CaptureFrame");
        CHECK(memcmp(out_s16, srv.last_raw, 512u * 4u) == 0, "A7b: VoIP capture bypassed (bit-exact) during AudioZoom");
        CHECK(vc_cap->Stop(vc_cap) == 0, "voip Stop");
        CHECK(adp->DestroyCapture(adp, vc_cap) == 0, "DestroyCapture voip");
    }
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_MODE_NORMAL") == 0, "exit voip mode");

    /* A8: PnP BT_SCO_MIC protected from adapter AUDIO_ZOOM_ON */
    {
        char pnp_path[220];
        snprintf(pnp_path, sizeof(pnp_path), "%s/pnp.state", work_dir);
        FILE *pfp = fopen(pnp_path, "w");
        CHECK(pfp != NULL, "create mock pnp.state");
        if (pfp) {
            fprintf(pfp, "event_type=1\nhas_mic=1\nin_route_id=%u\n", (unsigned)DIJUN_AUDIO_ROUTE_BT_SCO_MIC);
            fclose(pfp);
        }
        setenv("DIJUN_AUDIO_PNP_STATE_PATH", pnp_path, 1);
        CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_0") == 0, "off before bt sco");
        struct IAudioCaptureVdi *bt_cap = NULL;
        struct AudioSampleAttributesVdi bt_attrs = cattrs;
        bt_attrs.sourceType = 1;
        CHECK(adp->CreateCapture(adp, &cdesc, &bt_attrs, &bt_cap) == 0 && bt_cap != NULL, "CreateCapture for bt sco");
        pthread_mutex_lock(&srv.mu);
        srv.set_route_cnt = 0u;
        pthread_mutex_unlock(&srv.mu);
        CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_ON") == 0, "AUDIO_ZOOM_ON with BT_SCO_MIC");
        pthread_mutex_lock(&srv.mu);
        size_t bt_rcnt = srv.set_route_cnt;
        pthread_mutex_unlock(&srv.mu);
        CHECK(bt_rcnt == 0u, "A8: PnP BT_SCO_MIC preserved over BACK_MIC");
        CHECK(adp->DestroyCapture(adp, bt_cap) == 0, "DestroyCapture bt sco");
        unsetenv("DIJUN_AUDIO_PNP_STATE_PATH");
        (void)unlink(pnp_path);
    }

    /* Mono capture path check */
    CHECK(adp->SetExtraParams(adp, AUDIO_VDI_EXT_PARAM_KEY_NONE, "", "AUDIO_ZOOM_1;wind_noise=0") == 0, "lv1 mono");
    struct AudioSampleAttributesVdi m_attrs = cattrs;
    m_attrs.channelCount = 1u;
    struct IAudioCaptureVdi *m_cap = NULL;
    CHECK(adp->CreateCapture(adp, &cdesc, &m_attrs, &m_cap) == 0 && m_cap != NULL, "CreateCapture mono");
    CHECK(m_cap->Start(m_cap) == 0, "mono Start");
    mock_set_wave(&srv, WAVE_SINE_MID, 1000.0, 8000.0, 1u);
    int16_t mono_out[1024];
    flen = sizeof(mono_out);
    CHECK(m_cap->CaptureFrame(m_cap, (int8_t *)mono_out, &flen, &rep) == 0, "mono CaptureFrame");
    double mono_rms = calc_rms_ch(mono_out, 128u, 1024u, 1u, 0u);
    CHECK(fabs(mono_rms / ref_rms - 1.25) < 0.02, "mono gain ~1.25x");
    CHECK(m_cap->Stop(m_cap) == 0, "mono Stop");
    CHECK(adp->DestroyCapture(adp, m_cap) == 0, "DestroyCapture mono");

    CHECK(mgr->UnloadAdapter(mgr, adp) == 0, "UnloadAdapter");
    CHECK(AudioManagerDestroyIfInstance(mgr) == 0, "AudioManagerDestroyIfInstance");
    mock_srv_stop(&srv);

    (void)unlink(diag_path);
    (void)rmdir(work_dir);

    int fd_after = count_open_fds();
    int fd_delta = fd_after - fd_before;
    CHECK(fd_delta == 0, "fd_delta == 0");

    printf("MOD05_AUDIO_ZOOM_TEST %s pass=%d fail=%d fd_delta=%d\n",
           (g_fail == 0) ? "PASS" : "FAIL", g_pass, g_fail, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
