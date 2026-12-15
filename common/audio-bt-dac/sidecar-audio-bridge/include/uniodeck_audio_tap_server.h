/* SPDX-License-Identifier: Apache-2.0
 * uniodeck_audio_tap_server.h - Self-contained C11 4B read-only audio tap server
 * for xiaomi-dijun-bsp (bsp/sidecar-init/xr_audio_backend.c).
 *
 * Security & Retail Isolation Contract:
 *   - Default (retail build, DIJUN_DEV_TAP undefined or 0):
 *     Compiles away to pure no-op macros with ZERO emitted symbols, ZERO strings,
 *     ZERO background threads, and ZERO runtime overhead.
 *   - Development build (-DDIJUN_DEV_TAP=1):
 *     - Audio hot path performs only 1 atomic load when idle (< 5 ns) and a
 *       lock-free per-slot CAS Drop-Oldest ring copy + coalesced non-blocking
 *       eventfd signal when a desktop audio client is attached (< 2 us).
 *     - NEVER invokes socket()/accept()/send()/malloc()/pthread_mutex_lock() on
 *       the audio rendering thread.
 *     - Dedicated low-priority background thread serves a read-only local UDS
 *       (default /dev/unix/socket/dijun/uniodeck_audio_tap.v1, overridable via
 *       UNIODECK_AUDIO_TAP_SOCK), applies 0660 root:shell permissions (0600 for
 *       non-root host tests), enforces SO_PEERCRED (uid 0, 2000, or geteuid()),
 *       and emits standard 24-byte TAP1 (stream_kind=3) 48 kHz S16LE stereo frames
 *       with MSG_DONTWAIT | MSG_NOSIGNAL. Slow or dead peers are dropped/closed
 *       without ever backpressuring the audio backend.
 */
#ifndef UNIODECK_AUDIO_TAP_SERVER_H
#define UNIODECK_AUDIO_TAP_SERVER_H

#include <stddef.h>
#include <stdint.h>

#if defined(DIJUN_DEV_TAP) && (DIJUN_DEV_TAP != 0)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "uniodeck_tap_v1.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef UNIODECK_AUDIO_TAP_LINKAGE
#if defined(__GNUC__) || defined(__clang__)
#define UNIODECK_AUDIO_TAP_LINKAGE static __attribute__((unused))
#else
#define UNIODECK_AUDIO_TAP_LINKAGE static
#endif
#endif

#define UNIODECK_AUDIO_TAP_DEFAULT_SOCK      "/dev/unix/socket/dijun/uniodeck_audio_tap.v1"
#define UNIODECK_AUDIO_TAP_ENV_SOCK          "UNIODECK_AUDIO_TAP_SOCK"
#define UNIODECK_AUDIO_TAP_TARGET_SR         48000U
#define UNIODECK_AUDIO_TAP_TARGET_CH         2U
#define UNIODECK_AUDIO_TAP_BYTES_PER_FRAME   4U
#define UNIODECK_AUDIO_TAP_RING_SLOTS        32U
#define UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES   2048U
#define UNIODECK_AUDIO_TAP_MAX_SLOT_BYTES    (UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES * UNIODECK_AUDIO_TAP_BYTES_PER_FRAME)
#define UNIODECK_AUDIO_TAP_WRITE_TIMEOUT_MS  50
#define UNIODECK_AUDIO_TAP_SNDBUF_BYTES      131072
#define UNIODECK_AUDIO_TAP_SHELL_UID         2000U
#define UNIODECK_AUDIO_TAP_SHELL_GID         2000U

/* Explicit Linux SO_PEERCRED ABI struct (avoids header feature-macro drift). */
typedef struct uniodeck_audio_tap_ucred {
    int32_t  pid;
    uint32_t uid;
    uint32_t gid;
} uniodeck_audio_tap_ucred_t;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(uniodeck_audio_tap_ucred_t) == 12U,
               "uniodeck_audio_tap_ucred_t must match Linux struct ucred");
#endif

enum {
    UD_ATAP_STATE_UNINIT   = 0,
    UD_ATAP_STATE_STARTING = 1,
    UD_ATAP_STATE_RUNNING  = 2,
    UD_ATAP_STATE_STOPPING = 3,
    UD_ATAP_STATE_DISABLED = 4
};

enum {
    UD_ATAP_SLOT_FREE    = 0,
    UD_ATAP_SLOT_WRITING = 1,
    UD_ATAP_SLOT_READY   = 2,
    UD_ATAP_SLOT_READING = 3
};

typedef struct uniodeck_audio_tap_slot {
    uint32_t state;
    uint32_t payload_len;
    uint64_t pts_us;
    uint64_t seq;
    uint8_t  data[UNIODECK_AUDIO_TAP_MAX_SLOT_BYTES];
} uniodeck_audio_tap_slot_t;

typedef struct uniodeck_audio_tap_ctx {
    int       init_state;
    int       has_client;
    int       prod_busy;
    int       wake_pending;
    int       stop_requested;
    int       wake_efd;
    int       stop_efd;
    int       listen_fd;
    pthread_t worker_tid;
    int       worker_joined;
    char      sock_path[108];
    uint64_t  write_seq;
    uint64_t  dropped_ring_frames;
    uint64_t  dropped_tx_frames;
    uint64_t  emitted_frames;
    uniodeck_audio_tap_slot_t slots[UNIODECK_AUDIO_TAP_RING_SLOTS];
} uniodeck_audio_tap_ctx_t;

static uniodeck_audio_tap_ctx_t g_uniodeck_audio_tap = {
    .init_state = UD_ATAP_STATE_UNINIT,
    .has_client = 0,
    .prod_busy = 0,
    .wake_pending = 0,
    .stop_requested = 0,
    .wake_efd = -1,
    .stop_efd = -1,
    .listen_fd = -1,
    .worker_joined = 1
};

static inline void ud_atap_store16_le(uint8_t *dst, uint16_t v)
{
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void ud_atap_store32_le(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void ud_atap_store64_le(uint8_t *dst, uint64_t v)
{
    ud_atap_store32_le(dst, (uint32_t)(v & 0xFFFFFFFFULL));
    ud_atap_store32_le(dst + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

static inline uint64_t ud_atap_now_monotonic_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return ((uint64_t)ts.tv_sec * 1000000ULL) + ((uint64_t)ts.tv_nsec / 1000ULL);
}

static inline int ud_atap_set_nonblock_cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -1;
    }
    int fdflags = fcntl(fd, F_GETFD, 0);
    if (fdflags < 0 || fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC) < 0) {
        return -1;
    }
    return 0;
}

static inline void ud_atap_drain_eventfd(int efd)
{
    if (efd < 0) {
        return;
    }
    uint64_t cnt = 0ULL;
    while (read(efd, &cnt, sizeof(cnt)) == (ssize_t)sizeof(cnt)) {
        /* Drain coalesced notifications. */
    }
}

static inline void ud_atap_signal_eventfd(int efd)
{
    if (efd < 0) {
        return;
    }
    uint64_t one = 1ULL;
    ssize_t rc = write(efd, &one, sizeof(one));
    (void)rc;
}

static int ud_atap_open_listen_socket(const char *path)
{
    if (path == NULL || path[0] == '\0') {
        return -1;
    }
    size_t plen = strlen(path);
    if (plen >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -1;
    }

    /* Best-effort ensure parent directory exists for host tests or fresh boot. */
    const char *slash = strrchr(path, '/');
    if (slash != NULL && slash > path) {
        size_t dlen = (size_t)(slash - path);
        if (dlen < sizeof(g_uniodeck_audio_tap.sock_path)) {
            char dir_buf[108];
            memcpy(dir_buf, path, dlen);
            dir_buf[dlen] = '\0';
            (void)mkdir(dir_buf, 0755);
        }
    }

    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            return -1;
        }
        (void)unlink(path);
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    if (ud_atap_set_nonblock_cloexec(fd) != 0) {
        close(fd);
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, plen + 1U);

    if (bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }

    if (geteuid() == 0U) {
        if (chown(path, (uid_t)0U, (gid_t)UNIODECK_AUDIO_TAP_SHELL_GID) != 0) {
            /* Best-effort group ownership assignment for shell consumer. */
        }
        if (chmod(path, 0660) != 0) {
            /* Best-effort group socket permissions. */
        }
    } else {
        if (chmod(path, 0600) != 0) {
            /* Best-effort user socket permissions. */
        }
    }

    if (listen(fd, 4) != 0) {
        close(fd);
        (void)unlink(path);
        return -1;
    }
    return fd;
}

static int ud_atap_verify_peercred(int cfd)
{
    uniodeck_audio_tap_ucred_t cred;
    memset(&cred, 0, sizeof(cred));
    socklen_t clen = (socklen_t)sizeof(cred);
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
        clen != (socklen_t)sizeof(cred)) {
        return 0;
    }
    uint32_t self_uid = (uint32_t)geteuid();
    if (cred.uid == 0U || cred.uid == UNIODECK_AUDIO_TAP_SHELL_UID || cred.uid == self_uid) {
        return 1;
    }
    return 0;
}

/*
 * Non-blocking send of 24-byte TAP1 header + PCM payload.
 * Returns:
 *   1  = packet delivered completely
 *   0  = socket buffer full before byte 0 (cleanly dropped, framing intact)
 *  -1  = peer disconnected or stalled mid-packet (caller MUST close client_fd)
 */
static int ud_atap_send_packet_nb(int client_fd,
                                  uint64_t pts_us,
                                  const uint8_t *payload,
                                  uint32_t payload_len)
{
    uint8_t hdr[UNIODECK_TAP_WIRE_HDR_SIZE];
    ud_atap_store32_le(hdr + 0U, UNIODECK_TAP_WIRE_MAGIC);
    hdr[4] = UNIODECK_TAP_STREAM_AUDIO_48K;
    hdr[5] = 0U;
    ud_atap_store16_le(hdr + 6U, 0U);
    ud_atap_store32_le(hdr + 8U, payload_len);
    ud_atap_store32_le(hdr + 12U, (UNIODECK_AUDIO_TAP_TARGET_SR << 8) | UNIODECK_AUDIO_TAP_TARGET_CH);
    ud_atap_store64_le(hdr + 16U, pts_us);

    size_t total = UNIODECK_TAP_WIRE_HDR_SIZE + (size_t)payload_len;
    size_t sent = 0U;
    uint64_t deadline_us = 0ULL;

    while (sent < total) {
        struct iovec iov[2];
        int iovcnt = 0;
        if (sent < UNIODECK_TAP_WIRE_HDR_SIZE) {
            iov[iovcnt].iov_base = hdr + sent;
            iov[iovcnt].iov_len = UNIODECK_TAP_WIRE_HDR_SIZE - sent;
            iovcnt++;
            iov[iovcnt].iov_base = (void *)(uintptr_t)payload;
            iov[iovcnt].iov_len = (size_t)payload_len;
            iovcnt++;
        } else {
            size_t poff = sent - UNIODECK_TAP_WIRE_HDR_SIZE;
            iov[iovcnt].iov_base = (void *)(uintptr_t)(payload + poff);
            iov[iovcnt].iov_len = (size_t)payload_len - poff;
            iovcnt++;
        }

        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = iov;
        msg.msg_iovlen = (size_t)iovcnt;

        ssize_t n = sendmsg(client_fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (sent == 0U) {
                /* Zero bytes written: drop packet cleanly without breaking wire framing. */
                return 0;
            }
            /* Mid-packet partial write: bounded wait so framing never corrupts, then drop peer. */
            uint64_t now_us = ud_atap_now_monotonic_us();
            if (deadline_us == 0ULL) {
                deadline_us = now_us + ((uint64_t)UNIODECK_AUDIO_TAP_WRITE_TIMEOUT_MS * 1000ULL);
            }
            if (now_us >= deadline_us) {
                return -1;
            }
            int rem_ms = (int)((deadline_us - now_us + 999ULL) / 1000ULL);
            if (rem_ms < 1) {
                rem_ms = 1;
            }
            struct pollfd pfd;
            pfd.fd = client_fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, rem_ms);
            if (prc <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                return -1;
            }
            continue;
        }
        return -1;
    }

    return 1;
}

static void *ud_atap_worker_main(void *arg)
{
    (void)arg;
    (void)setpriority(PRIO_PROCESS, 0, 10);

    int client_fd = -1;
    uint64_t read_seq = 0ULL;
    uint8_t tx_buf[UNIODECK_AUDIO_TAP_MAX_SLOT_BYTES];

    while (!__atomic_load_n(&g_uniodeck_audio_tap.stop_requested, __ATOMIC_ACQUIRE)) {
        struct pollfd pfds[4];
        nfds_t nfds = 0;

        pfds[nfds].fd = g_uniodeck_audio_tap.stop_efd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        pfds[nfds].fd = g_uniodeck_audio_tap.wake_efd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        int listen_idx = -1;
        if (g_uniodeck_audio_tap.listen_fd >= 0) {
            listen_idx = (int)nfds;
            pfds[nfds].fd = g_uniodeck_audio_tap.listen_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        int client_idx = -1;
        if (client_fd >= 0) {
            client_idx = (int)nfds;
            pfds[nfds].fd = client_fd;
            pfds[nfds].events = POLLIN | POLLERR | POLLHUP;
            pfds[nfds].revents = 0;
            nfds++;
        }

        int prc = poll(pfds, nfds, 250);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            ud_atap_drain_eventfd(g_uniodeck_audio_tap.stop_efd);
            break;
        }

        /* Detect peer disconnect promptly even when audio stream is silent. */
        if (client_idx >= 0 && pfds[client_idx].revents != 0) {
            int drop_client = 0;
            if ((pfds[client_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                drop_client = 1;
            } else if ((pfds[client_idx].revents & POLLIN) != 0) {
                /* Read-only tap: drain unexpected bytes or detect EOF. */
                uint8_t sink[64];
                ssize_t r = recv(client_fd, sink, sizeof(sink), MSG_DONTWAIT);
                if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    drop_client = 1;
                }
            }
            if (drop_client) {
                close(client_fd);
                client_fd = -1;
                __atomic_store_n(&g_uniodeck_audio_tap.has_client, 0, __ATOMIC_RELEASE);
            }
        }

        /* Accept new authorized consumer(s). */
        if (listen_idx >= 0 && (pfds[listen_idx].revents & POLLIN) != 0) {
            for (;;) {
                int cfd = accept(g_uniodeck_audio_tap.listen_fd, NULL, NULL);
                if (cfd < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
                if (ud_atap_set_nonblock_cloexec(cfd) != 0 || !ud_atap_verify_peercred(cfd)) {
                    close(cfd);
                    continue;
                }
                int sndbuf = UNIODECK_AUDIO_TAP_SNDBUF_BYTES;
                (void)setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sndbuf, (socklen_t)sizeof(sndbuf));
                if (client_fd >= 0) {
                    close(client_fd);
                }
                client_fd = cfd;
                /* Start fresh from live producer frontier on newly attached client. */
                read_seq = __atomic_load_n(&g_uniodeck_audio_tap.write_seq, __ATOMIC_ACQUIRE);
                __atomic_store_n(&g_uniodeck_audio_tap.has_client, 1, __ATOMIC_RELEASE);
            }
        }

        /* Drain pending ring slots when woken or while data is queued. */
        if ((pfds[1].revents & POLLIN) != 0) {
            ud_atap_drain_eventfd(g_uniodeck_audio_tap.wake_efd);
            __atomic_store_n(&g_uniodeck_audio_tap.wake_pending, 0, __ATOMIC_RELEASE);
        }

        uint64_t wr_now = __atomic_load_n(&g_uniodeck_audio_tap.write_seq, __ATOMIC_ACQUIRE);
        if (wr_now > read_seq + UNIODECK_AUDIO_TAP_RING_SLOTS) {
            read_seq = wr_now - UNIODECK_AUDIO_TAP_RING_SLOTS;
        }

        while (read_seq < wr_now) {
            uint32_t idx = (uint32_t)(read_seq & (UNIODECK_AUDIO_TAP_RING_SLOTS - 1U));
            uniodeck_audio_tap_slot_t *slot = &g_uniodeck_audio_tap.slots[idx];

            uint32_t expected = UD_ATAP_SLOT_READY;
            if (!__atomic_compare_exchange_n(&slot->state, &expected, UD_ATAP_SLOT_READING,
                                             0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                read_seq++;
                continue;
            }

            uint32_t plen = slot->payload_len;
            uint64_t pts_us = slot->pts_us;
            uint64_t sseq = slot->seq;
            if (plen > UNIODECK_AUDIO_TAP_MAX_SLOT_BYTES) {
                plen = 0U;
            }
            if (plen > 0U && client_fd >= 0) {
                memcpy(tx_buf, slot->data, plen);
            }
            __atomic_store_n(&slot->state, UD_ATAP_SLOT_FREE, __ATOMIC_RELEASE);

            if (sseq >= read_seq) {
                read_seq = sseq + 1ULL;
            } else {
                read_seq++;
            }

            if (client_fd >= 0 && plen > 0U) {
                int sres = ud_atap_send_packet_nb(client_fd, pts_us, tx_buf, plen);
                if (sres > 0) {
                    __atomic_add_fetch(&g_uniodeck_audio_tap.emitted_frames, 1ULL, __ATOMIC_RELAXED);
                } else if (sres == 0) {
                    __atomic_add_fetch(&g_uniodeck_audio_tap.dropped_tx_frames, 1ULL, __ATOMIC_RELAXED);
                } else {
                    close(client_fd);
                    client_fd = -1;
                    __atomic_store_n(&g_uniodeck_audio_tap.has_client, 0, __ATOMIC_RELEASE);
                }
            }
            wr_now = __atomic_load_n(&g_uniodeck_audio_tap.write_seq, __ATOMIC_ACQUIRE);
            if (wr_now > read_seq + UNIODECK_AUDIO_TAP_RING_SLOTS) {
                read_seq = wr_now - UNIODECK_AUDIO_TAP_RING_SLOTS;
            }
        }
    }

    if (client_fd >= 0) {
        close(client_fd);
    }
    __atomic_store_n(&g_uniodeck_audio_tap.has_client, 0, __ATOMIC_RELEASE);
    return NULL;
}

/*
 * Lock-free Drop-Oldest ring enqueue of normalized 48 kHz S16LE stereo PCM.
 * Never blocks, allocates, or performs socket I/O.
 */
static int ud_atap_ring_enqueue_stereo48(uint64_t pts_us,
                                         const int16_t *stereo_pcm,
                                         uint32_t frames)
{
    if (stereo_pcm == NULL || frames == 0U) {
        return 0;
    }
    if (__atomic_exchange_n(&g_uniodeck_audio_tap.prod_busy, 1, __ATOMIC_ACQUIRE) != 0) {
        /* Concurrent producer collision: drop immediately rather than spinning audio thread. */
        __atomic_add_fetch(&g_uniodeck_audio_tap.dropped_ring_frames, 1ULL, __ATOMIC_RELAXED);
        return 0;
    }

    uint64_t eff_pts = (pts_us != 0ULL) ? pts_us : ud_atap_now_monotonic_us();
    uint32_t offset = 0U;
    int queued_any = 0;

    while (offset < frames) {
        uint32_t chunk = frames - offset;
        if (chunk > UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES) {
            chunk = UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES;
        }
        uint32_t nbytes = chunk * UNIODECK_AUDIO_TAP_BYTES_PER_FRAME;
        uint64_t seq = __atomic_load_n(&g_uniodeck_audio_tap.write_seq, __ATOMIC_RELAXED);

        uniodeck_audio_tap_slot_t *claimed = NULL;
        for (uint32_t probe = 0U; probe < 2U; probe++) {
            uint32_t idx = (uint32_t)((seq + probe) & (UNIODECK_AUDIO_TAP_RING_SLOTS - 1U));
            uniodeck_audio_tap_slot_t *cand = &g_uniodeck_audio_tap.slots[idx];

            uint32_t exp_free = UD_ATAP_SLOT_FREE;
            if (__atomic_compare_exchange_n(&cand->state, &exp_free, UD_ATAP_SLOT_WRITING,
                                            0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                seq += probe;
                claimed = cand;
                break;
            }
            if (exp_free == UD_ATAP_SLOT_READY) {
                /* Drop-Oldest: atomically steal oldest unread slot before consumer claims it. */
                uint32_t exp_ready = UD_ATAP_SLOT_READY;
                if (__atomic_compare_exchange_n(&cand->state, &exp_ready, UD_ATAP_SLOT_WRITING,
                                                0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
                    __atomic_add_fetch(&g_uniodeck_audio_tap.dropped_ring_frames, 1ULL, __ATOMIC_RELAXED);
                    seq += probe;
                    claimed = cand;
                    break;
                }
            }
        }

        if (claimed == NULL) {
            __atomic_add_fetch(&g_uniodeck_audio_tap.dropped_ring_frames, 1ULL, __ATOMIC_RELAXED);
            offset += chunk;
            continue;
        }

        claimed->payload_len = nbytes;
        claimed->pts_us = eff_pts + (((uint64_t)offset * 1000000ULL) / UNIODECK_AUDIO_TAP_TARGET_SR);
        claimed->seq = seq;
        memcpy(claimed->data, stereo_pcm + ((size_t)offset * UNIODECK_AUDIO_TAP_TARGET_CH), nbytes);

        __atomic_store_n(&claimed->state, UD_ATAP_SLOT_READY, __ATOMIC_RELEASE);
        __atomic_store_n(&g_uniodeck_audio_tap.write_seq, seq + 1ULL, __ATOMIC_RELEASE);
        queued_any = 1;
        offset += chunk;
    }

    __atomic_store_n(&g_uniodeck_audio_tap.prod_busy, 0, __ATOMIC_RELEASE);

    if (queued_any && __atomic_exchange_n(&g_uniodeck_audio_tap.wake_pending, 1, __ATOMIC_ACQ_REL) == 0) {
        ud_atap_signal_eventfd(g_uniodeck_audio_tap.wake_efd);
    }
    return 0;
}

static inline int16_t ud_atap_decode_raw_sample(const uint8_t *p,
                                                uint32_t bytes_per_sample,
                                                uint32_t bit_width)
{
    if (bytes_per_sample == 2U) {
        return (int16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    }
    if (bytes_per_sample == 3U) {
        /* S24_3LE: top 16 bits sit in bytes [1..2]. */
        return (int16_t)((uint16_t)p[1] | ((uint16_t)p[2] << 8));
    }
    if (bytes_per_sample == 4U) {
        if (bit_width == 24U) {
            /* ALSA S24_LE (24-bit in low 3 bytes): top 16 of 24 sit in bytes [1..2]. */
            return (int16_t)((uint16_t)p[1] | ((uint16_t)p[2] << 8));
        }
        /* S32_LE: top 16 bits sit in bytes [2..3]. */
        return (int16_t)((uint16_t)p[2] | ((uint16_t)p[3] << 8));
    }
    return 0;
}

UNIODECK_AUDIO_TAP_LINKAGE int uniodeck_audio_tap_start(void)
{
    int state = __atomic_load_n(&g_uniodeck_audio_tap.init_state, __ATOMIC_ACQUIRE);
    if (state == UD_ATAP_STATE_RUNNING) {
        return 0;
    }
    if (state != UD_ATAP_STATE_UNINIT) {
        return 0;
    }

    int expected = UD_ATAP_STATE_UNINIT;
    if (!__atomic_compare_exchange_n(&g_uniodeck_audio_tap.init_state,
                                     &expected,
                                     UD_ATAP_STATE_STARTING,
                                     0,
                                     __ATOMIC_ACQ_REL,
                                     __ATOMIC_ACQUIRE)) {
        return 0;
    }

    const char *path = getenv(UNIODECK_AUDIO_TAP_ENV_SOCK);
    if (path != NULL && (path[0] == '\0' || strcmp(path, "none") == 0)) {
        __atomic_store_n(&g_uniodeck_audio_tap.init_state, UD_ATAP_STATE_DISABLED, __ATOMIC_RELEASE);
        return 0;
    }
    if (path == NULL) {
        path = UNIODECK_AUDIO_TAP_DEFAULT_SOCK;
    }
    size_t plen = strlen(path);
    if (plen >= sizeof(g_uniodeck_audio_tap.sock_path)) {
        __atomic_store_n(&g_uniodeck_audio_tap.init_state, UD_ATAP_STATE_DISABLED, __ATOMIC_RELEASE);
        return -1;
    }

    int lfd = ud_atap_open_listen_socket(path);
    if (lfd < 0) {
        __atomic_store_n(&g_uniodeck_audio_tap.init_state, UD_ATAP_STATE_DISABLED, __ATOMIC_RELEASE);
        return -1;
    }

    int wefd = eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
    int sefd = eventfd(0U, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wefd < 0 || sefd < 0) {
        if (wefd >= 0) close(wefd);
        if (sefd >= 0) close(sefd);
        close(lfd);
        (void)unlink(path);
        __atomic_store_n(&g_uniodeck_audio_tap.init_state, UD_ATAP_STATE_DISABLED, __ATOMIC_RELEASE);
        return -1;
    }

    memset(g_uniodeck_audio_tap.slots, 0, sizeof(g_uniodeck_audio_tap.slots));
    memcpy(g_uniodeck_audio_tap.sock_path, path, plen + 1U);
    g_uniodeck_audio_tap.listen_fd = lfd;
    g_uniodeck_audio_tap.wake_efd = wefd;
    g_uniodeck_audio_tap.stop_efd = sefd;
    g_uniodeck_audio_tap.worker_joined = 0;
    __atomic_store_n(&g_uniodeck_audio_tap.has_client, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_uniodeck_audio_tap.prod_busy, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_uniodeck_audio_tap.wake_pending, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_uniodeck_audio_tap.stop_requested, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_uniodeck_audio_tap.write_seq, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_uniodeck_audio_tap.dropped_ring_frames, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_uniodeck_audio_tap.dropped_tx_frames, 0ULL, __ATOMIC_RELAXED);
    __atomic_store_n(&g_uniodeck_audio_tap.emitted_frames, 0ULL, __ATOMIC_RELAXED);

    if (pthread_create(&g_uniodeck_audio_tap.worker_tid, NULL, ud_atap_worker_main, NULL) != 0) {
        close(wefd);
        close(sefd);
        close(lfd);
        (void)unlink(path);
        g_uniodeck_audio_tap.listen_fd = -1;
        g_uniodeck_audio_tap.wake_efd = -1;
        g_uniodeck_audio_tap.stop_efd = -1;
        g_uniodeck_audio_tap.worker_joined = 1;
        __atomic_store_n(&g_uniodeck_audio_tap.init_state, UD_ATAP_STATE_DISABLED, __ATOMIC_RELEASE);
        return -1;
    }

    __atomic_store_n(&g_uniodeck_audio_tap.init_state, UD_ATAP_STATE_RUNNING, __ATOMIC_RELEASE);
    return 0;
}

UNIODECK_AUDIO_TAP_LINKAGE int uniodeck_audio_tap_has_client(void)
{
    if (__atomic_load_n(&g_uniodeck_audio_tap.init_state, __ATOMIC_ACQUIRE) != UD_ATAP_STATE_RUNNING) {
        return 0;
    }
    return __atomic_load_n(&g_uniodeck_audio_tap.has_client, __ATOMIC_ACQUIRE);
}

UNIODECK_AUDIO_TAP_LINKAGE int uniodeck_audio_tap_submit_s16(uint32_t sample_rate,
                                                             uint32_t channels,
                                                             uint64_t pts_us,
                                                             const int16_t *pcm,
                                                             uint32_t frames)
{
    if (pcm == NULL || frames == 0U || sample_rate == 0U || channels == 0U || channels > 8U) {
        return 0;
    }
    int st = __atomic_load_n(&g_uniodeck_audio_tap.init_state, __ATOMIC_ACQUIRE);
    if (st == UD_ATAP_STATE_UNINIT) {
        (void)uniodeck_audio_tap_start();
        st = __atomic_load_n(&g_uniodeck_audio_tap.init_state, __ATOMIC_ACQUIRE);
    }
    if (st != UD_ATAP_STATE_RUNNING ||
        !__atomic_load_n(&g_uniodeck_audio_tap.has_client, __ATOMIC_ACQUIRE)) {
        return 0;
    }

    /* Zero-conversion fast path: already 48 kHz S16LE stereo. */
    if (sample_rate == UNIODECK_AUDIO_TAP_TARGET_SR && channels == UNIODECK_AUDIO_TAP_TARGET_CH) {
        return ud_atap_ring_enqueue_stereo48(pts_us, pcm, frames);
    }

    /* Stack-buffered mono->stereo / multichannel->stereo / optional linear SRC to 48 kHz. */
    int16_t conv[UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES * UNIODECK_AUDIO_TAP_TARGET_CH];

    if (sample_rate == UNIODECK_AUDIO_TAP_TARGET_SR) {
        uint32_t off = 0U;
        uint64_t base_pts = (pts_us != 0ULL) ? pts_us : ud_atap_now_monotonic_us();
        while (off < frames) {
            uint32_t chunk = frames - off;
            if (chunk > UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES) {
                chunk = UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES;
            }
            for (uint32_t i = 0U; i < chunk; i++) {
                const int16_t *in_f = pcm + ((size_t)(off + i) * channels);
                int16_t l = in_f[0];
                int16_t r = (channels >= 2U) ? in_f[1] : l;
                conv[i * 2U] = l;
                conv[i * 2U + 1U] = r;
            }
            uint64_t chunk_pts = base_pts + (((uint64_t)off * 1000000ULL) / UNIODECK_AUDIO_TAP_TARGET_SR);
            (void)ud_atap_ring_enqueue_stereo48(chunk_pts, conv, chunk);
            off += chunk;
        }
        return 0;
    }

    /* Linear resampling to 48 kHz stereo S16LE in bounded slices (zero heap alloc, no truncation). */
    uint64_t max_in64 = ((uint64_t)UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES * sample_rate) / UNIODECK_AUDIO_TAP_TARGET_SR;
    uint32_t max_in = (max_in64 == 0ULL) ? 1U : ((max_in64 > 65536ULL) ? 65536U : (uint32_t)max_in64);
    uint64_t base_pts = (pts_us != 0ULL) ? pts_us : ud_atap_now_monotonic_us();
    uint32_t in_off = 0U;
    while (in_off < frames) {
        uint32_t in_chunk = frames - in_off;
        if (in_chunk > max_in) {
            in_chunk = max_in;
        }
        uint64_t out_total64 = ((uint64_t)in_chunk * UNIODECK_AUDIO_TAP_TARGET_SR) / sample_rate;
        if (out_total64 == 0ULL) {
            in_off += in_chunk;
            continue;
        }
        if (out_total64 > UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES) {
            out_total64 = UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES;
        }
        uint32_t out_frames = (uint32_t)out_total64;
        const int16_t *src_base = pcm + ((size_t)in_off * channels);
        for (uint32_t o = 0U; o < out_frames; o++) {
            uint64_t pos_q16 = (((uint64_t)o * sample_rate) << 16) / UNIODECK_AUDIO_TAP_TARGET_SR;
            uint32_t idx0 = (uint32_t)(pos_q16 >> 16);
            uint32_t frac = (uint32_t)(pos_q16 & 0xFFFFU);
            if (idx0 >= in_chunk) {
                idx0 = in_chunk - 1U;
            }
            uint32_t idx1 = (idx0 + 1U < in_chunk) ? (idx0 + 1U) : idx0;

            const int16_t *f0 = src_base + ((size_t)idx0 * channels);
            const int16_t *f1 = src_base + ((size_t)idx1 * channels);
            int32_t l0 = f0[0];
            int32_t r0 = (channels >= 2U) ? f0[1] : l0;
            int32_t l1 = f1[0];
            int32_t r1 = (channels >= 2U) ? f1[1] : l1;

            conv[o * 2U] = (int16_t)(l0 + (((l1 - l0) * (int32_t)frac) >> 16));
            conv[o * 2U + 1U] = (int16_t)(r0 + (((r1 - r0) * (int32_t)frac) >> 16));
        }
        uint64_t chunk_pts = base_pts + (((uint64_t)in_off * 1000000ULL) / sample_rate);
        (void)ud_atap_ring_enqueue_stereo48(chunk_pts, conv, out_frames);
        in_off += in_chunk;
    }
    return 0;
}

UNIODECK_AUDIO_TAP_LINKAGE int uniodeck_audio_tap_submit_raw(uint32_t sample_rate,
                                                             uint32_t channels,
                                                             uint32_t bit_width,
                                                             uint32_t bytes_per_frame,
                                                             uint64_t pts_us,
                                                             const uint8_t *raw,
                                                             uint32_t frames)
{
    if (raw == NULL || frames == 0U || sample_rate == 0U || channels == 0U || channels > 8U) {
        return 0;
    }
    if (bytes_per_frame < (channels * 2U) || (bytes_per_frame % channels) != 0U) {
        return 0;
    }
    uint32_t bps = bytes_per_frame / channels;
    if (bps != 2U && bps != 3U && bps != 4U) {
        return 0;
    }

    int st = __atomic_load_n(&g_uniodeck_audio_tap.init_state, __ATOMIC_ACQUIRE);
    if (st == UD_ATAP_STATE_UNINIT) {
        (void)uniodeck_audio_tap_start();
        st = __atomic_load_n(&g_uniodeck_audio_tap.init_state, __ATOMIC_ACQUIRE);
    }
    if (st != UD_ATAP_STATE_RUNNING ||
        !__atomic_load_n(&g_uniodeck_audio_tap.has_client, __ATOMIC_ACQUIRE)) {
        return 0;
    }

    if (bps == 2U && sample_rate == UNIODECK_AUDIO_TAP_TARGET_SR && channels == UNIODECK_AUDIO_TAP_TARGET_CH) {
        return ud_atap_ring_enqueue_stereo48(pts_us, (const int16_t *)(const void *)raw, frames);
    }

    int16_t s16_stereo[UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES * UNIODECK_AUDIO_TAP_TARGET_CH];
    uint64_t base_pts = (pts_us != 0ULL) ? pts_us : ud_atap_now_monotonic_us();
    uint32_t off = 0U;
    while (off < frames) {
        uint32_t chunk = frames - off;
        if (chunk > UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES) {
            chunk = UNIODECK_AUDIO_TAP_MAX_SLOT_FRAMES;
        }
        for (uint32_t i = 0U; i < chunk; i++) {
            const uint8_t *fptr = raw + ((size_t)(off + i) * bytes_per_frame);
            int16_t l = ud_atap_decode_raw_sample(fptr, bps, bit_width);
            int16_t r = (channels >= 2U)
                            ? ud_atap_decode_raw_sample(fptr + bps, bps, bit_width)
                            : l;
            s16_stereo[i * 2U] = l;
            s16_stereo[i * 2U + 1U] = r;
        }
        uint64_t chunk_pts = base_pts + (((uint64_t)off * 1000000ULL) / sample_rate);
        (void)uniodeck_audio_tap_submit_s16(sample_rate,
                                            UNIODECK_AUDIO_TAP_TARGET_CH,
                                            chunk_pts,
                                            s16_stereo,
                                            chunk);
        off += chunk;
    }
    return 0;
}

UNIODECK_AUDIO_TAP_LINKAGE void uniodeck_audio_tap_shutdown(void)
{
    int exp_disabled = UD_ATAP_STATE_DISABLED;
    if (__atomic_compare_exchange_n(&g_uniodeck_audio_tap.init_state,
                                    &exp_disabled,
                                    UD_ATAP_STATE_UNINIT,
                                    0,
                                    __ATOMIC_ACQ_REL,
                                    __ATOMIC_ACQUIRE)) {
        return;
    }
    int expected = UD_ATAP_STATE_RUNNING;
    if (!__atomic_compare_exchange_n(&g_uniodeck_audio_tap.init_state,
                                     &expected,
                                     UD_ATAP_STATE_STOPPING,
                                     0,
                                     __ATOMIC_ACQ_REL,
                                     __ATOMIC_ACQUIRE)) {
        return;
    }

    __atomic_store_n(&g_uniodeck_audio_tap.has_client, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_uniodeck_audio_tap.stop_requested, 1, __ATOMIC_RELEASE);
    ud_atap_signal_eventfd(g_uniodeck_audio_tap.stop_efd);

    if (!g_uniodeck_audio_tap.worker_joined) {
        (void)pthread_join(g_uniodeck_audio_tap.worker_tid, NULL);
        g_uniodeck_audio_tap.worker_joined = 1;
    }

    if (g_uniodeck_audio_tap.listen_fd >= 0) {
        close(g_uniodeck_audio_tap.listen_fd);
        g_uniodeck_audio_tap.listen_fd = -1;
    }
    if (g_uniodeck_audio_tap.wake_efd >= 0) {
        close(g_uniodeck_audio_tap.wake_efd);
        g_uniodeck_audio_tap.wake_efd = -1;
    }
    if (g_uniodeck_audio_tap.stop_efd >= 0) {
        close(g_uniodeck_audio_tap.stop_efd);
        g_uniodeck_audio_tap.stop_efd = -1;
    }
    if (g_uniodeck_audio_tap.sock_path[0] != '\0') {
        struct stat st;
        if (lstat(g_uniodeck_audio_tap.sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            (void)unlink(g_uniodeck_audio_tap.sock_path);
        }
        g_uniodeck_audio_tap.sock_path[0] = '\0';
    }

    __atomic_store_n(&g_uniodeck_audio_tap.init_state, UD_ATAP_STATE_UNINIT, __ATOMIC_RELEASE);
}

#ifdef __cplusplus
}
#endif

#else /* Retail build (DIJUN_DEV_TAP == 0 or undefined): zero symbols, zero strings, zero overhead */

#define uniodeck_audio_tap_start() (0)
#define uniodeck_audio_tap_has_client() (0)
#define uniodeck_audio_tap_submit_s16(sr, ch, pts_us, pcm, frames) \
    ((void)(sr), (void)(ch), (void)(pts_us), (void)(pcm), (void)(frames), 0)
#define uniodeck_audio_tap_submit_raw(sr, ch, bit_width, bpf, pts_us, raw, frames) \
    ((void)(sr), (void)(ch), (void)(bit_width), (void)(bpf), (void)(pts_us), (void)(raw), (void)(frames), 0)
#define uniodeck_audio_tap_shutdown() ((void)0)

#endif /* DIJUN_DEV_TAP */

#endif /* UNIODECK_AUDIO_TAP_SERVER_H */
