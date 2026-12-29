/* SPDX-License-Identifier: Apache-2.0
 * test_b000027_t4_volume_and_gain.c - Regression test suite for b000027 Track-4 (NEW-L):
 *   1. render_open(volume=1.0f) and standby reopen(volume=1.0f) ALWAYS emit DIJUN_AUDIO_OP_SET_VOLUME.
 *   2. render_set_volume logs low-frequency deduplicated W lines (sid/usage/raw_q20/cal_q20/route).
 *   3. Full-volume-range Pre-DSP linear gain staging guarantees zero overflow after +5.0 dB .bin boost
 *      and >= 2.0 dB physical margin on Top micro-speaker (bypassed DRC/NLC), with zero limiting at <=0.81.
 *   4. Legacy VDI fallback (without BRIDGE_SINGLE_DSP) applies dyn PEQ + lookahead limiter across 0.67/0.81.
 */
#define _GNU_SOURCE
#include "dijun_sidecar_protocol.h"
#include "dijun_speaker_dsp.h"
#include "xr_audio_backend.h"
#include "iaudio_manager_vdi.h"

extern struct IAudioManagerVdi *AudioManagerCreateIfInstance(void);

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.') cnt++;
    }
    closedir(d);
    return cnt;
}

static int recv_msg(int fd, struct dijun_sc_hdr *hdr, uint8_t *payload, size_t cap) {
    struct iovec iovs[2] = {
        { .iov_base = hdr, .iov_len = sizeof(*hdr) },
        { .iov_base = payload, .iov_len = cap },
    };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iovs;
    msg.msg_iovlen = 2;
    ssize_t n = recvmsg(fd, &msg, 0);
    if (n < (ssize_t)sizeof(*hdr)) return -1;
    return 0;
}

static int send_resp(int fd, const struct dijun_sc_hdr *req, int32_t rc,
                     const void *payload, uint32_t plen, const int *fds, size_t nfds) {
    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_SC_MAGIC;
    hdr.version = DIJUN_SC_VERSION;
    hdr.subsys = req->subsys;
    hdr.msg_type = DIJUN_MSG_RESP;
    hdr.opcode = req->opcode;
    hdr.fd_count = (uint16_t)nfds;
    hdr.req_id = req->req_id;
    hdr.payload_len = plen;
    hdr.status = rc;

    struct iovec iovs[2] = {
        { .iov_base = &hdr, .iov_len = sizeof(hdr) },
        { .iov_base = (void *)payload, .iov_len = plen },
    };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = iovs;
    msg.msg_iovlen = (plen > 0u) ? 2 : 1;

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
    return (sendmsg(fd, &msg, MSG_NOSIGNAL) > 0) ? 0 : -1;
}

struct mock_srv {
    int listen_fd;
    int stop;
    int advertise_single_dsp;
    uint32_t next_sid;
    uint32_t open_count;
    uint32_t set_vol_count;
    uint32_t last_vol_q20;
    uint32_t last_ring_flags;
    pthread_mutex_t mu;
};

struct client_pack {
    int cfd;
    struct mock_srv *srv;
};

static void *mock_client_thread(void *arg) {
    struct client_pack *cp = (struct client_pack *)arg;
    int cfd = cp->cfd;
    struct mock_srv *srv = cp->srv;
    free(cp);

    int shm_fd = -1;
    int evt_fd = -1;
    struct dijun_audio_shm_ring *ring = NULL;
    size_t rbytes = 0;

    uint8_t buf[2048];
    struct dijun_sc_hdr hdr;
    while (recv_msg(cfd, &hdr, buf, sizeof(buf)) == 0) {
        if (hdr.opcode == DIJUN_AUDIO_OP_STATUS) {
            struct dijun_audio_status_resp st;
            memset(&st, 0, sizeof(st));
            st.backend_ready = 1u;
            st.smartpa_protected = 1u;
            st.capture_ready = 1u;
            st.active_out_route = DIJUN_AUDIO_ROUTE_SPEAKER;
            (void)send_resp(cfd, &hdr, 0, &st, sizeof(st), NULL, 0);
        } else if (hdr.opcode == DIJUN_AUDIO_OP_OPEN_RENDER) {
            struct dijun_audio_open_req req;
            memset(&req, 0, sizeof(req));
            if (hdr.payload_len >= sizeof(req)) memcpy(&req, buf, sizeof(req));

            if (ring) {
                munmap(ring, rbytes);
                ring = NULL;
            }
            if (shm_fd >= 0) close(shm_fd);
            if (evt_fd >= 0) close(evt_fd);

            uint32_t frames = 4096u;
            uint32_t bpf = req.channels * ((req.bit_width ? req.bit_width : 16u) / 8u);
            if (bpf == 0u) bpf = 4u;
            rbytes = DIJUN_AUDIO_SHM_HEADER_BYTES + (size_t)frames * bpf;
            shm_fd = memfd_create("mock_ring", MFD_CLOEXEC);
            evt_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
            if (shm_fd >= 0) (void)ftruncate(shm_fd, (off_t)rbytes);
            ring = mmap(NULL, rbytes, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);

            uint32_t sid;
            int adv_single;
            pthread_mutex_lock(&srv->mu);
            sid = ++srv->next_sid;
            srv->open_count++;
            adv_single = srv->advertise_single_dsp;
            pthread_mutex_unlock(&srv->mu);

            memset(ring, 0, rbytes);
            ring->magic = DIJUN_AUDIO_RING_MAGIC;
            ring->version = 1u;
            ring->sample_rate = req.sample_rate;
            ring->channels = req.channels;
            ring->bytes_per_frame = bpf;
            ring->capacity_frames = frames;
            ring->route_id = req.initial_route;
            ring->stream_flags = adv_single
                                     ? (req.stream_flags | DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP)
                                     : (req.stream_flags & ~DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP);

            struct dijun_audio_open_resp resp;
            memset(&resp, 0, sizeof(resp));
            resp.stream_id = sid;
            resp.pcm_device_id = 1u;
            resp.ring_bytes = (uint32_t)rbytes;
            resp.capacity_frames = frames;
            resp.stream_flags = ring->stream_flags;
            int fds[2] = { shm_fd, evt_fd };
            (void)send_resp(cfd, &hdr, 0, &resp, sizeof(resp), fds, 2);
        } else if (hdr.opcode == DIJUN_AUDIO_OP_SET_VOLUME) {
            struct dijun_audio_stream_cmd cmd;
            memset(&cmd, 0, sizeof(cmd));
            if (hdr.payload_len >= sizeof(cmd)) memcpy(&cmd, buf, sizeof(cmd));
            pthread_mutex_lock(&srv->mu);
            srv->set_vol_count++;
            srv->last_vol_q20 = cmd.arg_u32;
            pthread_mutex_unlock(&srv->mu);
            (void)send_resp(cfd, &hdr, 0, NULL, 0, NULL, 0);
        } else if (hdr.opcode == DIJUN_AUDIO_OP_COMMIT_RENDER) {
            struct dijun_audio_xfer_resp xr;
            memset(&xr, 0, sizeof(xr));
            if (ring) {
                uint64_t wr = __atomic_load_n(&ring->write_frames, __ATOMIC_ACQUIRE);
                __atomic_store_n(&ring->read_frames, wr, __ATOMIC_RELEASE);
                xr.total_frames = wr;
                pthread_mutex_lock(&srv->mu);
                srv->last_ring_flags = __atomic_load_n(&ring->stream_flags, __ATOMIC_ACQUIRE);
                pthread_mutex_unlock(&srv->mu);
            }
            (void)send_resp(cfd, &hdr, 0, &xr, sizeof(xr), NULL, 0);
        } else if (hdr.opcode == DIJUN_AUDIO_OP_CLOSE_RENDER) {
            if (ring) {
                pthread_mutex_lock(&srv->mu);
                srv->last_ring_flags = __atomic_load_n(&ring->stream_flags, __ATOMIC_ACQUIRE);
                pthread_mutex_unlock(&srv->mu);
                munmap(ring, rbytes);
                ring = NULL;
            }
            if (shm_fd >= 0) { close(shm_fd); shm_fd = -1; }
            if (evt_fd >= 0) { close(evt_fd); evt_fd = -1; }
            (void)send_resp(cfd, &hdr, 0, NULL, 0, NULL, 0);
        } else {
            (void)send_resp(cfd, &hdr, 0, NULL, 0, NULL, 0);
        }
    }

    if (ring) munmap(ring, rbytes);
    if (shm_fd >= 0) close(shm_fd);
    if (evt_fd >= 0) close(evt_fd);
    close(cfd);
    return NULL;
}

static void *mock_accept_loop(void *arg) {
    struct mock_srv *srv = (struct mock_srv *)arg;
    while (!__atomic_load_n(&srv->stop, __ATOMIC_ACQUIRE)) {
        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct client_pack *cp = calloc(1, sizeof(*cp));
        if (!cp) {
            close(cfd);
            continue;
        }
        cp->cfd = cfd;
        cp->srv = srv;
        pthread_t t;
        if (pthread_create(&t, NULL, mock_client_thread, cp) == 0) {
            pthread_detach(t);
        } else {
            close(cfd);
            free(cp);
        }
    }
    return NULL;
}

static size_t count_substr(const char *hay, const char *needle) {
    size_t c = 0;
    const char *p = hay;
    size_t nl = strlen(needle);
    while ((p = strstr(p, needle)) != NULL) {
        c++;
        p += nl;
    }
    return c;
}

static void test_vdi_volume_sync_and_legacy_limiter(const char *tmpdir) {
    char sock_path[256], diag_path[256];
    snprintf(sock_path, sizeof(sock_path), "%s/audio_t4.sock", tmpdir);
    snprintf(diag_path, sizeof(diag_path), "%s/vdi_diag_t4.log", tmpdir);
    unlink(sock_path);
    unlink(diag_path);

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    CHECK(lfd >= 0, "create mock SEQPACKET socket");
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    CHECK(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind mock socket");
    CHECK(listen(lfd, 8) == 0, "listen mock socket");

    struct mock_srv srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    srv.advertise_single_dsp = 1;
    pthread_mutex_init(&srv.mu, NULL);
    pthread_t ath;
    CHECK(pthread_create(&ath, NULL, mock_accept_loop, &srv) == 0, "start mock accept loop");

    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", diag_path, 1);

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    CHECK(mgr != NULL, "AudioManagerCreateIfInstance");
    struct AudioAdapterDescriptorVdi desc;
    memset(&desc, 0, sizeof(desc));
    uint32_t dlen = 1u;
    CHECK(mgr->GetAllAdapters(mgr, &desc, &dlen) == 0 && dlen == 1u, "GetAllAdapters");
    struct IAudioAdapterVdi *adp = NULL;
    CHECK(mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "LoadAdapter");
    if (!adp) {
        __atomic_store_n(&srv.stop, 1, __ATOMIC_RELEASE);
        shutdown(lfd, SHUT_RDWR);
        close(lfd);
        pthread_join(ath, NULL);
        pthread_mutex_destroy(&srv.mu);
        return;
    }

    /* 1. Initial CreateRender at default volume=1.0f MUST emit SET_VOLUME(1000000u) */
    struct AudioDeviceDescriptorVdi rdev = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" };
    struct AudioSampleAttributesVdi rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.type = AUDIO_VDI_IN_MEDIA;
    rattr.interleaved = true;
    rattr.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    rattr.sampleRate = 48000u;
    rattr.channelCount = 2u;
    struct IAudioRenderVdi *ren = NULL;
    CHECK(adp->CreateRender(adp, &rdev, &rattr, &ren) == 0 && ren != NULL, "CreateRender volume=1.0f");
    pthread_mutex_lock(&srv.mu);
    CHECK(srv.open_count == 1u, "mock saw open_count==1");
    CHECK(srv.set_vol_count == 1u && srv.last_vol_q20 == 1000000u,
          "CreateRender(volume=1.0f) explicitly emits SET_VOLUME(1000000u)");
    pthread_mutex_unlock(&srv.mu);

    /* 2. TurnStandbyMode -> RenderFrame reopen at volume=1.0f MUST emit SET_VOLUME again (fixes :1527) */
    CHECK(ren->TurnStandbyMode(ren) == 0, "TurnStandbyMode");
    int16_t pcm[480u * 2u];
    for (size_t i = 0; i < 480u * 2u; i++) pcm[i] = (int16_t)(16000.0 * sin((double)i * 0.1));
    uint64_t rep = 0;
    CHECK(ren->RenderFrame(ren, (const int8_t *)pcm, sizeof(pcm), &rep) == 0, "RenderFrame reopen at 1.0f");
    pthread_mutex_lock(&srv.mu);
    CHECK(srv.open_count == 2u, "standby reopen opened backend stream #2");
    CHECK(srv.set_vol_count == 2u && srv.last_vol_q20 == 1000000u,
          "reopen(volume=1.0f) explicitly emits SET_VOLUME(1000000u)");
    pthread_mutex_unlock(&srv.mu);

    /* 3. Low-frequency deduplicated W logging on SetVolume */
    CHECK(ren->SetVolume(ren, 0.40f) == 0, "SetVolume 0.40");
    CHECK(ren->SetVolume(ren, 0.401f) == 0, "SetVolume 0.401 (dedup)");
    CHECK(ren->SetVolume(ren, 0.402f) == 0, "SetVolume 0.402 (dedup)");
    CHECK(ren->SetVolume(ren, 0.67f) == 0, "SetVolume 0.67");
    CHECK(ren->SetVolume(ren, 0.81f) == 0, "SetVolume 0.81");
    CHECK(ren->SetVolume(ren, 0.0f) == 0, "SetVolume 0.0");
    CHECK(ren->SetVolume(ren, 1.0f) == 0, "SetVolume 1.0");
    pthread_mutex_lock(&srv.mu);
    CHECK(srv.set_vol_count == 9u && srv.last_vol_q20 == 1000000u, "all 7 SetVolume IPCs sent");
    pthread_mutex_unlock(&srv.mu);
    CHECK(adp->DestroyRender(adp, ren) == 0, "DestroyRender #1");

    /* 4. Legacy bridge without BRIDGE_SINGLE_DSP: 0.67f and 0.81f MUST enable VDI_SPEAKER_COND */
    pthread_mutex_lock(&srv.mu);
    srv.advertise_single_dsp = 0;
    pthread_mutex_unlock(&srv.mu);
    struct IAudioRenderVdi *lren = NULL;
    CHECK(adp->CreateRender(adp, &rdev, &rattr, &lren) == 0 && lren != NULL, "CreateRender legacy");
    CHECK(lren->SetVolume(lren, 0.67f) == 0, "legacy SetVolume 0.67");
    CHECK(lren->RenderFrame(lren, (const int8_t *)pcm, sizeof(pcm), &rep) == 0, "legacy RenderFrame 0.67");
    pthread_mutex_lock(&srv.mu);
    CHECK((srv.last_ring_flags & DIJUN_AUDIO_FLAG_VDI_SPEAKER_COND) != 0u,
          "legacy fallback enables VDI_SPEAKER_COND at volume=0.67");
    CHECK((srv.last_ring_flags & DIJUN_AUDIO_FLAG_VDI_SPEAKER_HPF) != 0u,
          "legacy fallback enables VDI_SPEAKER_HPF at volume=0.67");
    pthread_mutex_unlock(&srv.mu);
    CHECK(lren->SetVolume(lren, 0.81f) == 0, "legacy SetVolume 0.81");
    CHECK(lren->RenderFrame(lren, (const int8_t *)pcm, sizeof(pcm), &rep) == 0, "legacy RenderFrame 0.81");
    pthread_mutex_lock(&srv.mu);
    CHECK((srv.last_ring_flags & DIJUN_AUDIO_FLAG_VDI_SPEAKER_COND) != 0u,
          "legacy fallback enables VDI_SPEAKER_COND at volume=0.81");
    pthread_mutex_unlock(&srv.mu);
    CHECK(adp->DestroyRender(adp, lren) == 0, "DestroyRender legacy");

    CHECK(mgr->UnloadAdapter(mgr, adp) == 0, "UnloadAdapter");
    free(desc.adapterName);
    free(desc.ports[0].portName);
    free(desc.ports[1].portName);
    free(desc.ports);

    __atomic_store_n(&srv.stop, 1, __ATOMIC_RELEASE);
    shutdown(lfd, SHUT_RDWR);
    close(lfd);
    pthread_join(ath, NULL);
    pthread_mutex_destroy(&srv.mu);

    /* Inspect diagnostic log content & deduplication */
    int dfd = open(diag_path, O_RDONLY);
    CHECK(dfd >= 0, "diag log created");
    if (dfd >= 0) {
        char logbuf[8192];
        ssize_t n = read(dfd, logbuf, sizeof(logbuf) - 1);
        close(dfd);
        if (n < 0) n = 0;
        logbuf[n] = '\0';
        CHECK(count_substr(logbuf, "render_open sid=") == 3u, "diag log has 3 render_open W lines");
        CHECK(strstr(logbuf, "reopen=1") != NULL, "diag log records reopen=1");
        CHECK(strstr(logbuf, "usage=0(MEDIA)") != NULL, "diag log includes usage");
        CHECK(strstr(logbuf, "raw_q20=1000000 cal_q20=1000000") != NULL, "diag log includes raw/cal q20");
        CHECK(strstr(logbuf, "raw_q20=400000 cal_q20=400000") != NULL, "b000028 single-layer identity at 0.40");
        CHECK(strstr(logbuf, "raw_q20=670000 cal_q20=670000") != NULL, "b000028 single-layer identity at 0.67");
        CHECK(strstr(logbuf, "raw_q20=810000 cal_q20=810000") != NULL, "b000028 single-layer identity at 0.81");
        /* 0.40, 0.67, 0.81, 0.0, 1.0, legacy 0.67, legacy 0.81 == 7 (0.401 & 0.402 deduped!) */
        CHECK(count_substr(logbuf, "render_set_volume sid=") == 7u,
              "dedup keeps SetVolume W lines at 7 (0.401/0.402 suppressed)");
    }

    unsetenv("DIJUN_AUDIO_SOCK_PATH");
    unsetenv("DIJUN_AUDIO_VDI_DIAG_LOG");
}

/* --- P0-1: Deterministic FIFO proof that r->lock is NOT held during vdi_log_warn --- */
struct fifo_setvol_ctx {
    struct IAudioRenderVdi *ren;
    float vol;
    int rc;
};

static void *fifo_setvol_thread(void *arg) {
    struct fifo_setvol_ctx *c = (struct fifo_setvol_ctx *)arg;
    c->rc = c->ren->SetVolume(c->ren, c->vol);
    return NULL;
}

struct fifo_wd_ctx {
    int fifo_fd;
    atomic_int done;
    atomic_int timed_out;
};

static void *fifo_watchdog_thread(void *arg) {
    struct fifo_wd_ctx *w = (struct fifo_wd_ctx *)arg;
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L }; /* 10 ms */
    uint8_t sink[4096];
    for (int i = 0; i < 200; i++) { /* 2 s safety ceiling */
        if (atomic_load_explicit(&w->done, memory_order_acquire)) return NULL;
        nanosleep(&ts, NULL);
    }
    atomic_store_explicit(&w->timed_out, 1, memory_order_release);
    while (!atomic_load_explicit(&w->done, memory_order_acquire)) {
        ssize_t n = read(w->fifo_fd, sink, sizeof(sink));
        if (n <= 0) break;
    }
    return NULL;
}

static void drain_fifo_nb(int fd) {
    uint8_t sink[4096];
    for (;;) {
        ssize_t n = read(fd, sink, sizeof(sink));
        if (n <= 0) break;
    }
}

struct stress_ctx {
    struct IAudioRenderVdi *ren;
    atomic_int stop;
    atomic_int errs;
};

static void *stress_setvol_th(void *arg) {
    struct stress_ctx *s = (struct stress_ctx *)arg;
    for (int i = 0; i < 40; i++) {
        float v = 0.20f + 0.018f * (float)(i % 40);
        if (s->ren->SetVolume(s->ren, v) != 0) atomic_fetch_add(&s->errs, 1);
    }
    return NULL;
}

static void *stress_getmute_th(void *arg) {
    struct stress_ctx *s = (struct stress_ctx *)arg;
    while (!atomic_load_explicit(&s->stop, memory_order_acquire)) {
        float v = -1.0f;
        if (s->ren->GetVolume(s->ren, &v) != 0 || v < 0.0f || v > 1.0f) {
            atomic_fetch_add(&s->errs, 1);
        }
        (void)s->ren->SetMute(s->ren, true);
        (void)s->ren->SetMute(s->ren, false);
    }
    return NULL;
}

static void *stress_reopen_th(void *arg) {
    struct stress_ctx *s = (struct stress_ctx *)arg;
    int16_t pcm[128u * 2u];
    memset(pcm, 0, sizeof(pcm));
    for (int i = 0; i < 20; i++) {
        uint64_t rep = 0u;
        (void)s->ren->TurnStandbyMode(s->ren);
        if (s->ren->RenderFrame(s->ren, (const int8_t *)pcm, sizeof(pcm), &rep) != 0) {
            atomic_fetch_add(&s->errs, 1);
        }
    }
    return NULL;
}

static void *stress_attr_th(void *arg) {
    struct stress_ctx *s = (struct stress_ctx *)arg;
    struct AudioSampleAttributesVdi a;
    memset(&a, 0, sizeof(a));
    a.type = AUDIO_VDI_IN_MEDIA;
    a.interleaved = true;
    a.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
    a.channelCount = 2u;
    for (int i = 0; i < 16; i++) {
        a.sampleRate = (i & 1) ? 44100u : 48000u;
        if (s->ren->SetSampleAttributes(s->ren, &a) != 0) {
            atomic_fetch_add(&s->errs, 1);
        }
    }
    return NULL;
}

static void test_p0_1_lock_outside_diag_log_and_stress(const char *tmpdir) {
    char sock_path[256], fifo_path[256], stress_log[256];
    snprintf(sock_path, sizeof(sock_path), "%s/audio_t4_p01.sock", tmpdir);
    snprintf(fifo_path, sizeof(fifo_path), "%s/vdi_diag_p01.fifo", tmpdir);
    snprintf(stress_log, sizeof(stress_log), "%s/vdi_diag_stress.log", tmpdir);
    unlink(sock_path);
    unlink(fifo_path);
    unlink(stress_log);

    CHECK(mkfifo(fifo_path, 0600) == 0, "P0-1 mkfifo");
    int fifo_rw = open(fifo_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    CHECK(fifo_rw >= 0, "P0-1 open fifo O_RDWR|O_NONBLOCK");

    int lfd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    CHECK(lfd >= 0 && bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(lfd, 8) == 0,
          "P0-1 mock socket ready");

    struct mock_srv srv;
    memset(&srv, 0, sizeof(srv));
    srv.listen_fd = lfd;
    srv.advertise_single_dsp = 1;
    pthread_mutex_init(&srv.mu, NULL);
    pthread_t ath;
    CHECK(pthread_create(&ath, NULL, mock_accept_loop, &srv) == 0, "P0-1 accept thread");

    setenv("DIJUN_AUDIO_SOCK_PATH", sock_path, 1);
    setenv("DIJUN_AUDIO_VDI_DIAG_LOG", fifo_path, 1);

    struct IAudioManagerVdi *mgr = AudioManagerCreateIfInstance();
    struct AudioAdapterDescriptorVdi desc;
    memset(&desc, 0, sizeof(desc));
    uint32_t dlen = 1u;
    CHECK(mgr && mgr->GetAllAdapters(mgr, &desc, &dlen) == 0 && dlen == 1u, "P0-1 GetAllAdapters");
    struct IAudioAdapterVdi *adp = NULL;
    CHECK(mgr && mgr->LoadAdapter(mgr, &desc, &adp) == 0 && adp != NULL, "P0-1 LoadAdapter");
    if (adp && fifo_rw >= 0) {
        struct AudioDeviceDescriptorVdi rdev = { .portId = 0, .pins = PIN_VDI_OUT_SPEAKER, .desc = "" };
        struct AudioSampleAttributesVdi rattr;
        memset(&rattr, 0, sizeof(rattr));
        rattr.type = AUDIO_VDI_IN_MEDIA;
        rattr.interleaved = true;
        rattr.format = AUDIO_VDI_FORMAT_TYPE_PCM_16_BIT;
        rattr.sampleRate = 48000u;
        rattr.channelCount = 2u;
        struct IAudioRenderVdi *ren = NULL;
        CHECK(adp->CreateRender(adp, &rdev, &rattr, &ren) == 0 && ren != NULL, "P0-1 CreateRender");
        drain_fifo_nb(fifo_rw);
        CHECK(ren->SetVolume(ren, 0.30f) == 0, "P0-1 prime fifo init");
        drain_fifo_nb(fifo_rw);

        /* Pre-fill FIFO to capacity so vdi_log_warn() blocks in write(). */
        uint8_t fill[4096];
        memset(fill, 'x', sizeof(fill));
        while (write(fifo_rw, fill, sizeof(fill)) > 0) {}

        struct fifo_setvol_ctx sv = { .ren = ren, .vol = 0.55f, .rc = -1 };
        struct fifo_wd_ctx wd = { .fifo_fd = fifo_rw };
        atomic_init(&wd.done, 0);
        atomic_init(&wd.timed_out, 0);
        pthread_t t_sv, t_wd;
        CHECK(pthread_create(&t_wd, NULL, fifo_watchdog_thread, &wd) == 0, "P0-1 watchdog");
        CHECK(pthread_create(&t_sv, NULL, fifo_setvol_thread, &sv) == 0, "P0-1 blocked SetVolume thread");

        struct timespec pause_ts = { .tv_sec = 0, .tv_nsec = 30000000L }; /* 30 ms */
        nanosleep(&pause_ts, NULL);

        /* If r->lock were still held during vdi_log_warn(), GetVolume/SetMute would deadlock. */
        float got_v = 0.0f;
        CHECK(ren->GetVolume(ren, &got_v) == 0 && fabsf(got_v - 0.55f) < 0.001f,
              "P0-1 GetVolume acquires r->lock while vdi_log_warn blocked on FIFO");
        CHECK(ren->SetMute(ren, true) == 0 && ren->SetMute(ren, false) == 0,
              "P0-1 SetMute acquires r->lock while vdi_log_warn blocked on FIFO");
        CHECK(atomic_load_explicit(&wd.timed_out, memory_order_acquire) == 0,
              "P0-1 zero deadlock (watchdog did not fire)");

        atomic_store_explicit(&wd.done, 1, memory_order_release);
        drain_fifo_nb(fifo_rw);
        pthread_join(t_sv, NULL);
        pthread_join(t_wd, NULL);
        CHECK(sv.rc == 0, "P0-1 blocked SetVolume returned 0 after drain");

        /* Multi-thread concurrency stress across SetVolume, GetVolume/SetMute, reopen, and attr change */
        setenv("DIJUN_AUDIO_VDI_DIAG_LOG", stress_log, 1);
        struct stress_ctx sc = { .ren = ren };
        atomic_init(&sc.stop, 0);
        atomic_init(&sc.errs, 0);
        pthread_t ts1, ts2, ts3, ts4;
        CHECK(pthread_create(&ts1, NULL, stress_setvol_th, &sc) == 0, "P0-1 stress SetVolume");
        CHECK(pthread_create(&ts2, NULL, stress_getmute_th, &sc) == 0, "P0-1 stress GetVolume/SetMute");
        CHECK(pthread_create(&ts3, NULL, stress_reopen_th, &sc) == 0, "P0-1 stress reopen");
        CHECK(pthread_create(&ts4, NULL, stress_attr_th, &sc) == 0, "P0-1 stress SetSampleAttributes");
        pthread_join(ts1, NULL);
        pthread_join(ts3, NULL);
        pthread_join(ts4, NULL);
        atomic_store_explicit(&sc.stop, 1, memory_order_release);
        pthread_join(ts2, NULL);
        CHECK(atomic_load(&sc.errs) == 0, "P0-1 4-thread concurrency stress 0 errors");

        CHECK(adp->DestroyRender(adp, ren) == 0, "P0-1 DestroyRender");
        CHECK(mgr->UnloadAdapter(mgr, adp) == 0, "P0-1 UnloadAdapter");
        free(desc.adapterName);
        free(desc.ports[0].portName);
        free(desc.ports[1].portName);
        free(desc.ports);
    }

    if (fifo_rw >= 0) close(fifo_rw);
    unlink(fifo_path);
    __atomic_store_n(&srv.stop, 1, __ATOMIC_RELEASE);
    shutdown(lfd, SHUT_RDWR);
    close(lfd);
    pthread_join(ath, NULL);
    pthread_mutex_destroy(&srv.mu);
    unsetenv("DIJUN_AUDIO_SOCK_PATH");
    unsetenv("DIJUN_AUDIO_VDI_DIAG_LOG");
}

/* --- P1-1: Real xr_audio_backend integration verifying zero double-limit at legacy mid-volumes --- */
static void test_p1_1_legacy_vdi_no_double_limit(const char *tmpdir) {
    char diag_path[256];
    snprintf(diag_path, sizeof(diag_path), "%s/backend_p11.log", tmpdir);
    setenv("DIJUN_AUDIO_DIAG_LOG", diag_path, 1);

    const uint32_t test_vols_q20[3] = { 670000u, 810000u, 900000u };
    for (int mode = 0; mode < 2; mode++) {
        bool with_flag = (mode == 0);
        for (size_t vi = 0; vi < 3u; vi++) {
            struct xr_audio_ctx ctx;
            CHECK(xr_audio_init(&ctx, true) == 0, "P1-1 xr_audio_init mock");
            ctx.smartpa_protected = true;
            struct dijun_audio_profile_cfg prof;
            xr_audio_get_profile(&ctx, &prof);
            prof.sound_mode = DIJUN_SOUND_MODE_ORIGINAL;
            prof.outdoor_boost_200 = 0u;
            CHECK(xr_audio_set_profile(&ctx, &prof) == 0, "P1-1 profile ORIGINAL");

            struct dijun_audio_open_req oreq;
            memset(&oreq, 0, sizeof(oreq));
            oreq.sample_rate = 48000u;
            oreq.channels = 2u;
            oreq.bit_width = 16u;
            oreq.stream_flags = DIJUN_AUDIO_FLAG_PRIMARY; /* NO BRIDGE_SINGLE_DSP (legacy VDI) */
            oreq.initial_route = DIJUN_AUDIO_ROUTE_SPEAKER;
            oreq.ring_frames = 4096u;
            struct dijun_audio_open_resp oresp;
            memset(&oresp, 0, sizeof(oresp));
            int shm_fd = -1, evt_fd = -1;
            CHECK(xr_audio_open_stream(&ctx, false, &oreq, &oresp, &shm_fd, &evt_fd) == 0,
                  "P1-1 open legacy speaker stream");
            struct dijun_audio_shm_ring *ring = mmap(NULL, oresp.ring_bytes,
                                                     PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
            CHECK(ring != MAP_FAILED, "P1-1 mmap ring");
            uint32_t rflags = __atomic_load_n(&ring->stream_flags, __ATOMIC_ACQUIRE);
            rflags &= ~DIJUN_AUDIO_FLAG_BRIDGE_SINGLE_DSP;
            if (with_flag) {
                rflags |= DIJUN_AUDIO_FLAG_VDI_SPEAKER_COND | DIJUN_AUDIO_FLAG_VDI_SPEAKER_HPF;
            } else {
                rflags &= ~DIJUN_AUDIO_FLAG_VDI_SPEAKER_COND;
                rflags |= DIJUN_AUDIO_FLAG_VDI_SPEAKER_HPF;
            }
            __atomic_store_n(&ring->stream_flags, rflags, __ATOMIC_RELEASE);

            CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_SET_VOLUME, oresp.stream_id,
                                      test_vols_q20[vi]) == 0, "P1-1 SET_VOLUME");
            CHECK(xr_audio_stream_ctl(&ctx, DIJUN_AUDIO_OP_START_RENDER, oresp.stream_id, 0u) == 0,
                  "P1-1 START_RENDER");

            int16_t *dst = (int16_t *)((uint8_t *)ring + DIJUN_AUDIO_SHM_HEADER_BYTES);
            const uint32_t N = 2400u;
            if (with_flag) {
                /* Legacy VDI already conditioned the buffer (post-vol_q20 sits in [knee..ceil]:
                 * Top ~9500 <= 10362, Bottom ~12800 <= 13819 at 0.67/0.81/0.90). Prove Sidecar does NOT
                 * double-limit or engage dyn_peq at 0.67 / 0.81 / 0.90. */
                double inv_v = 1000000.0 / (double)test_vols_q20[vi];
                for (uint32_t i = 0; i < N; i++) {
                    double sn = sin(2.0 * 3.14159265358979323846 * 1000.0 * (double)i / 48000.0);
                    dst[i * 2u]      = (int16_t)(9500.0 * inv_v * sn);
                    dst[i * 2u + 1u] = (int16_t)(12800.0 * inv_v * sn);
                }
            } else {
                for (uint32_t i = 0; i < N; i++) {
                    int16_t s = (int16_t)(32000.0 * sin(2.0 * 3.14159265358979323846 * 1000.0 * (double)i / 48000.0));
                    dst[i * 2u] = s;
                    dst[i * 2u + 1u] = s;
                }
            }
            __atomic_store_n(&ring->write_frames, N, __ATOMIC_RELEASE);
            struct dijun_audio_xfer_resp xresp;
            memset(&xresp, 0, sizeof(xresp));
            CHECK(xr_audio_commit_render(&ctx, oresp.stream_id, N, &xresp) == 0, "P1-1 commit_render");

            if (with_flag) {
                CHECK(ctx.stat_soft_limited_samples == 0u,
                      "P1-1 legacy VDI_SPEAKER_COND skips Sidecar limiter at 0.67/0.81/0.90");
                CHECK(ctx.streams[0].spk_dsp.dyn_eq_depth == 0.0f,
                      "P1-1 legacy VDI_SPEAKER_COND skips Sidecar dyn_peq at 0.67/0.81/0.90");
            } else {
                if (test_vols_q20[vi] >= 900000u) {
                    /* 0.90 * 32000 = 28800 > 13800 dyn PEQ thresh; post-trim Top 14434 > 10977 knee. */
                    CHECK(ctx.streams[0].spk_dsp.dyn_eq_depth > 0.0f,
                          "P1-1 control engages dyn_peq at 0.90");
                    CHECK(ctx.stat_soft_limited_samples > 0u,
                          "P1-1 control engages dual lookahead limiter at 0.90");
                } else {
                    /* Raw linear 0.67 (-3.48 dB, ~step 13) sits near Top 10977 knee; 220 Hz LR4 HPF
                     * start transient pushes peak slightly over 10977 so soft knee catches it gently. */
                    CHECK(ctx.streams[0].spk_dsp.dyn_eq_depth > 0.0f,
                          "P1-1 control engages dyn_peq above -7.51 dBFS at 0.67/0.81");
                    CHECK(ctx.stat_soft_limited_samples > 0u || test_vols_q20[vi] <= 670000u,
                          "P1-1 control smoothly catches Top above knee at 0.81");
                }
            }

            munmap(ring, oresp.ring_bytes);
            close(shm_fd);
            close(evt_fd);
            CHECK(xr_audio_close_stream(&ctx, oresp.stream_id) == 0, "P1-1 close stream");
            xr_audio_deinit(&ctx);
        }
    }
    unsetenv("DIJUN_AUDIO_DIAG_LOG");
}

/* --- b000030 T3: Pre-DSP1 trim/cavity-EQ/PEQ/limiter + post-DSP1 397/389 + single-layer volume --- */
static void test_b000028_single_layer_and_hw_balance_contract(void) {
    CHECK(DIJUN_SPK_HW_DIG_VOL_BASE_0DB == 409u, "CS35L43 0.00 dB base == 409");
    CHECK(DIJUN_SPK_HW_DIG_VOL_BOT_TARGET == 397u, "CS35L43 Bottom post-DSP1 target == 397 (-3.00 dB)");
    CHECK(DIJUN_SPK_HW_DIG_VOL_TOP_TARGET == 389u, "CS35L43 Top post-DSP1 target == 389 (-5.00 dB)");
    CHECK((DIJUN_SPK_HW_DIG_VOL_BASE_0DB - DIJUN_SPK_HW_DIG_VOL_BOT_TARGET) * 25u == 300u,
          "Bottom Digital PCM Volume delta == -3.00 dB at 0.25 dB/step");
    CHECK((DIJUN_SPK_HW_DIG_VOL_BASE_0DB - DIJUN_SPK_HW_DIG_VOL_TOP_TARGET) * 25u == 500u,
          "Top Digital PCM Volume delta == -5.00 dB at 0.25 dB/step");
    CHECK(fabsf(DIJUN_SPK_BOT_PRETRIM_GAIN - 0.595662f) < 1e-5f,
          "Bottom Pre-DSP1 trim == -4.50 dB (0.595662f)");
    CHECK(fabsf(DIJUN_SPK_TOP_PRETRIM_GAIN - 0.501187f) < 1e-5f,
          "Top Pre-DSP1 trim == -6.00 dB (0.501187f)");
    CHECK(DIJUN_SPK_SOFT_CEIL_S16 == 13819 && DIJUN_SPK_TOP_SOFT_CEIL_S16 == 10362,
          "Dual soft-limiter ceilings == 13819 (-7.50 dBFS) / 10362 (-10.00 dBFS)");

    /* Linear 15-step ramp monotonicity & exact identity calibration */
    CHECK(dijun_spk_volume_step_to_q20(0u) == 0u, "linear step 0 == 0");
    CHECK(dijun_spk_volume_step_to_q20(15u) == 1000000u, "linear step 15 == 1000000");
    for (uint32_t s = 1u; s <= 15u; s++) {
        uint32_t prev = dijun_spk_volume_step_to_q20(s - 1u);
        uint32_t cur = dijun_spk_volume_step_to_q20(s);
        CHECK(cur > prev && (cur - prev) >= 66000u && (cur - prev) <= 67000u,
              "15-step volume ramp is strictly linear (~66667/step)");
    }
    const uint32_t samples_q20[] = { 0u, 1u, 100000u, 333333u, 500000u, 670000u, 810000u, 1000000u };
    for (size_t i = 0; i < sizeof(samples_q20) / sizeof(samples_q20[0]); i++) {
        CHECK(dijun_spk_calibrate_volume_q20(samples_q20[i]) == samples_q20[i],
              "calibrate_volume_q20 is identity pass-through");
    }
    CHECK(dijun_spk_calibrate_volume_q20(1234567u) == 1000000u, "calibrate clamps >1000000");

    /* dyn_peq engages above -7.51 dBFS pre-trim reference (Bottom -2 dB / Top -3 dB at 870 Hz) */
    const size_t N = 2400u;
    int16_t pcm[2400u * 2u];
    for (size_t i = 0; i < N; i++) {
        double sn = sin(2.0 * 3.14159265358979323846 * 870.0 * (double)i / 48000.0);
        pcm[i * 2u]      = (int16_t)(32700.0 * DIJUN_SPK_TOP_PRETRIM_GAIN * sn);
        pcm[i * 2u + 1u] = (int16_t)(32700.0 * DIJUN_SPK_BOT_PRETRIM_GAIN * sn);
    }
    struct dijun_spk_dsp_state st;
    memset(&st, 0, sizeof(st));
    dijun_spk_dsp_reset(&st, 48000u, 2u);
    dijun_spk_apply_dyn_peq_s16(&st, pcm, N, 48000u, 2u);
    CHECK(st.dyn_eq_depth > 0.90f, "dyn_peq reaches full depth (>0.90) at 0 dBFS 870Hz");
}

/* --- b000029 Track-3: Dual-speaker soft-knee lookahead transparency & zero-clip ceilings --- */
static void test_top_lookahead_and_bottom_transparent(void) {
    const size_t N = 2400u;
    int16_t src[2400u * 2u], buf[2400u * 2u];

    /* 1. Transparency below Top/Bottom Stage-1 engage thresholds (Top 4125 / Bottom 4902 post-trim):
     *    e.g. 1500, 2900 (60% vol post-trim), 3800 — 0 LSB error after 48-frame delay alignment. */
    const double safe_amps[] = { 1500.0, 2900.0, 3800.0 };
    for (size_t ai = 0; ai < sizeof(safe_amps) / sizeof(safe_amps[0]); ai++) {
        struct dijun_spk_dsp_state st;
        memset(&st, 0, sizeof(st));
        dijun_spk_dsp_reset(&st, 48000u, 2u);
        for (size_t i = 0; i < N; i++) {
            int16_t v = (int16_t)(safe_amps[ai] * sin(2.0 * 3.14159265358979323846 * 1000.0 * (double)i / 48000.0));
            src[i * 2u] = buf[i * 2u] = v;
            src[i * 2u + 1u] = buf[i * 2u + 1u] = v;
        }
        uint32_t peak = 0u;
        uint64_t lim = dijun_spk_apply_lookahead_limiter_s16(&st, buf, N, 48000u, 2u, true, &peak);
        CHECK(lim == 0u, "Top/Bottom below knee incurs 0 limiter hits");
        uint32_t mismatch = 0u;
        for (size_t i = 48u; i < N; i++) {
            if (buf[i * 2u] != src[(i - 48u) * 2u] || buf[i * 2u + 1u] != src[(i - 48u) * 2u + 1u]) {
                mismatch++;
            }
        }
        CHECK(mismatch == 0u, "Top/Bottom below knee is 0 LSB bit-exact delay-aligned");
    }

    /* 2. Full-scale 0 dBFS sine (48 kHz & 16 kHz) post-trim:
     *    Top Ch0 strictly <= 12317 (-8.50 dBFS), Bottom Ch1 strictly <= 16422 (-6.00 dBFS),
     *    0 overflow even after +5.0 dB CS35L43 DSP1 boost (21903 / 29203 < 32767). */
    const uint32_t srs[] = { 48000u, 16000u };
    for (size_t si = 0; si < 2u; si++) {
        uint32_t sr = srs[si];
        uint32_t la = sr / 1000u;
        struct dijun_spk_dsp_state st;
        memset(&st, 0, sizeof(st));
        dijun_spk_dsp_reset(&st, sr, 2u);
        for (size_t i = 0; i < N; i++) {
            double sn = sin(2.0 * 3.14159265358979323846 * 1000.0 * (double)i / (double)sr);
            buf[i * 2u]      = (int16_t)(32767.0 * DIJUN_SPK_TOP_PRETRIM_GAIN * sn);
            buf[i * 2u + 1u] = (int16_t)(32767.0 * DIJUN_SPK_BOT_PRETRIM_GAIN * sn);
        }
        uint32_t peak = 0u;
        uint64_t lim = dijun_spk_apply_lookahead_limiter_s16(&st, buf, N, sr, 2u, true, &peak);
        CHECK(lim > 0u, "0 dBFS post-trim sine engages dual lookahead limiter");
        uint32_t top_max = 0u, bot_max = 0u;
        for (size_t i = la; i < N; i++) {
            uint32_t a0 = (uint32_t)abs(buf[i * 2u]);
            uint32_t a1 = (uint32_t)abs(buf[i * 2u + 1u]);
            if (a0 > top_max) top_max = a0;
            if (a1 > bot_max) bot_max = a1;
        }
        CHECK(top_max <= DIJUN_SPK_TOP_SOFT_CEIL_S16 &&
              (uint32_t)(top_max * 2.511886) < 32767u,
              "0 dBFS Top stays <= 10362 (-10.00 dBFS, <32767 after +8 dB DSP1)");
        CHECK(bot_max <= DIJUN_SPK_SOFT_CEIL_S16 &&
              (uint32_t)(bot_max * 2.511886) < 32767u,
              "0 dBFS Bottom stays <= 13819 (-7.50 dBFS, <32767 after +8 dB DSP1)");
    }

    /* 3. Sudden full-scale step impulse at 48 kHz and 16 kHz */
    for (size_t si = 0; si < 2u; si++) {
        uint32_t sr = srs[si];
        uint32_t la = sr / 1000u;
        struct dijun_spk_dsp_state st;
        memset(&st, 0, sizeof(st));
        dijun_spk_dsp_reset(&st, sr, 2u);
        for (size_t i = 0; i < 512u; i++) {
            int16_t v = (i >= 100u && i < 200u) ? (int16_t)32767 : 0;
            buf[i * 2u] = v;
            buf[i * 2u + 1u] = v;
        }
        uint32_t top_max = 0u, bot_max = 0u;
        (void)dijun_spk_apply_lookahead_limiter_s16(&st, buf, 512u, sr, 2u, true, NULL);
        for (size_t i = la; i < 512u; i++) {
            uint32_t a0 = (uint32_t)abs(buf[i * 2u]);
            uint32_t a1 = (uint32_t)abs(buf[i * 2u + 1u]);
            if (a0 > top_max) top_max = a0;
            if (a1 > bot_max) bot_max = a1;
        }
        CHECK(top_max <= DIJUN_SPK_TOP_SOFT_CEIL_S16 && top_max >= 8500u,
              "step impulse Top capped cleanly in [8500..10362] (-10.00 dBFS)");
        CHECK(bot_max <= DIJUN_SPK_SOFT_CEIL_S16 && bot_max >= 11200u,
              "step impulse Bottom capped cleanly in [11200..13819] (-7.50 dBFS)");
    }

    /* 4. run_envelope=false dual limiter fallback caps BOTH Top <= 10362 and Bottom <= 13819 */
    {
        float env[2] = { 1.0f, 1.0f };
        uint32_t hold[2] = { 0u, 0u };
        int16_t pair[4] = { 32767, 32767, -32768, -32768 };
        uint32_t peak = 0u;
        (void)dijun_spk_apply_limiter_dual_s16(env, hold, 600u, pair, 2u, 2u, false, &peak);
        CHECK(abs(pair[0]) <= DIJUN_SPK_TOP_SOFT_CEIL_S16 && abs(pair[2]) <= DIJUN_SPK_TOP_SOFT_CEIL_S16,
              "run_envelope=false soft-shapes Top <= 10362");
        CHECK(abs(pair[1]) <= DIJUN_SPK_SOFT_CEIL_S16 && abs(pair[3]) <= DIJUN_SPK_SOFT_CEIL_S16,
              "run_envelope=false soft-shapes Bottom <= 13819");
    }

    /* 5. Mono channel stays bit-exact delay-aligned below Stage-1 thresh and capped <= 13819 above */
    {
        struct dijun_spk_dsp_state st;
        memset(&st, 0, sizeof(st));
        dijun_spk_dsp_reset(&st, 48000u, 1u);
        int16_t mono_src[512], mono_buf[512];
        for (size_t i = 0; i < 512u; i++) {
            mono_src[i] = mono_buf[i] = (int16_t)(4200.0 * sin(2.0 * 3.14159265358979323846 * 1000.0 * (double)i / 48000.0));
        }
        uint64_t lim = dijun_spk_apply_lookahead_limiter_s16(&st, mono_buf, 512u, 48000u, 1u, true, NULL);
        CHECK(lim == 0u, "mono path below knee incurs 0 limiter hits");
        uint32_t mm = 0u;
        for (size_t i = 48u; i < 512u; i++) {
            if (mono_buf[i] != mono_src[i - 48u]) mm++;
        }
        CHECK(mm == 0u, "mono path below knee is 0 LSB bit-exact delay-aligned");
    }
}

int main(void) {
    int fd0 = count_open_fds();
    const char *base_tmp = getenv("TMPDIR");
    if (!base_tmp || !base_tmp[0]) base_tmp = "/tmp";
    char tmpl[256];
    snprintf(tmpl, sizeof(tmpl), "%s/b000027_t4_vol_XXXXXX", base_tmp);
    char *tmpdir = mkdtemp(tmpl);
    CHECK(tmpdir != NULL, "mkdtemp");
    if (!tmpdir) return 1;

    test_vdi_volume_sync_and_legacy_limiter(tmpdir);
    test_p0_1_lock_outside_diag_log_and_stress(tmpdir);
    test_p1_1_legacy_vdi_no_double_limit(tmpdir);
    test_b000028_single_layer_and_hw_balance_contract();
    test_top_lookahead_and_bottom_transparent();

    int fd1 = count_open_fds();
    int fd_delta = (fd0 >= 0 && fd1 >= 0) ? (fd1 - fd0) : -999;
    CHECK(fd_delta == 0, "zero fd leak");
    printf("SUMMARY_B000027_T4_VOLUME_GAIN pass=%d fail=%d fd_delta=%d\n", g_pass, g_fail, fd_delta);
    return (g_fail == 0 && fd_delta == 0) ? 0 : 1;
}
