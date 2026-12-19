/* SPDX-License-Identifier: Apache-2.0
 * vdi_sock_client.c — Pure C11 no-abort SOCK_SEQPACKET client for HMOS HUKS/UserIAM VDIs
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "vdi_sock_client.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define DIJUN_VDI_COLDBOOT_WINDOW_SEC 120L
#define DIJUN_VDI_TEE_COLDBOOT_BUDGET_MS 6000u
#define DIJUN_VDI_TEE_RUNTIME_BUDGET_MS 2000u
#define DIJUN_VDI_OTHER_BUDGET_MS 500u
#define DIJUN_VDI_RPC_TIMEOUT_DEFAULT_MS 15000u
#define DIJUN_VDI_SEND_TIMEOUT_DEFAULT_MS 15000u
#define DIJUN_VDI_LOCK_TIMEOUT_DEFAULT_MS 10000u
#define DIJUN_VDI_GK_EXEC_RETRY_DEFAULT_MS 12000u

static uint32_t g_req_seq = 1u;
static pthread_once_t g_km_conn_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_km_conn_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_km_conn_cv;
static bool g_km_conn_cv_ready = false;
static bool g_km_conn_busy = false;
static pid_t g_km_conn_owner_pid = -1;
static int g_km_persistent_fd = -1;
static pid_t g_km_persistent_pid = -1;

static const char *resolve_sock_dir(void)
{
#ifdef DIJUN_HOST_TEST_BUILD
    const char *ov = getenv("DIJUN_SC_SOCK_DIR_OVERRIDE");
    if (ov && ov[0] != '\0') {
        return ov;
    }
#endif
    return DIJUN_SC_SOCK_DIR;
}

static unsigned vdi_timeout_ms_opt(const char *env_name, unsigned def_ms, unsigned min_ms, unsigned max_ms)
{
#ifdef DIJUN_HOST_TEST_BUILD
    const char *ov = getenv(env_name);
    if (ov && ov[0] != '\0') {
        char *ep = NULL;
        unsigned long v = strtoul(ov, &ep, 10);
        if (ep != ov && *ep == '\0') {
            if (v < (unsigned long)min_ms) return min_ms;
            if (v > (unsigned long)max_ms) return max_ms;
            return (unsigned)v;
        }
    }
#else
    (void)env_name;
    (void)min_ms;
    (void)max_ms;
#endif
    return def_ms;
}

static uint64_t vdi_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t vdi_deadline_from_now(uint64_t now_ms, unsigned timeout_ms)
{
    if (now_ms > UINT64_MAX - (uint64_t)timeout_ms) {
        return UINT64_MAX;
    }
    return now_ms + (uint64_t)timeout_ms;
}

static int vdi_remaining_poll_ms(uint64_t deadline_ms)
{
    uint64_t now = vdi_monotonic_ms();
    if (now >= deadline_ms) {
        return 0;
    }
    uint64_t rem = deadline_ms - now;
    return (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
}

static bool vdi_make_mono_abs_ts(unsigned timeout_ms, struct timespec *out)
{
    if (!out || clock_gettime(CLOCK_MONOTONIC, out) != 0 || out->tv_sec < 0) {
        return false;
    }
    uint64_t add_sec = (uint64_t)(timeout_ms / 1000u);
    uint64_t nsec = (uint64_t)out->tv_nsec + (uint64_t)(timeout_ms % 1000u) * 1000000ULL;
    add_sec += nsec / 1000000000ULL;
    nsec %= 1000000000ULL;
    const uint64_t max_sec = (uint64_t)INT64_MAX - 1ULL;
    uint64_t cur_sec = (uint64_t)out->tv_sec;
    out->tv_sec = (cur_sec > max_sec - add_sec) ? (time_t)max_sec : (time_t)(cur_sec + add_sec);
    out->tv_nsec = (long)nsec;
    return true;
}

static bool vdi_ts_expired(const struct timespec *dl)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return true;
    }
    return (now.tv_sec > dl->tv_sec) ||
           (now.tv_sec == dl->tv_sec && now.tv_nsec >= dl->tv_nsec);
}

/* Portable CLOCK_MONOTONIC bounded gate: OHOS musl headers may omit
 * pthread_mutex_clocklock, whereas pthread_condattr_setclock is universal
 * across OHOS musl, Bionic, and glibc. g_km_conn_mu is held only for state
 * transitions, never across socket I/O. */
static void vdi_km_conn_init(void)
{
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0) {
        return;
    }
    if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0 &&
        pthread_cond_init(&g_km_conn_cv, &attr) == 0) {
        g_km_conn_cv_ready = true;
    }
    (void)pthread_condattr_destroy(&attr);
}

static bool vdi_km_lock_timed(unsigned timeout_ms)
{
    (void)pthread_once(&g_km_conn_once, vdi_km_conn_init);
    if (pthread_mutex_lock(&g_km_conn_mu) != 0) {
        return false;
    }
    pid_t cur_pid = getpid();
    if (g_km_conn_busy && g_km_conn_owner_pid != cur_pid) {
        g_km_conn_busy = false;
    }
    if (!g_km_conn_busy) {
        g_km_conn_busy = true;
        g_km_conn_owner_pid = cur_pid;
        pthread_mutex_unlock(&g_km_conn_mu);
        return true;
    }
    struct timespec dl;
    if (!g_km_conn_cv_ready || timeout_ms == 0u || !vdi_make_mono_abs_ts(timeout_ms, &dl)) {
        pthread_mutex_unlock(&g_km_conn_mu);
        return false;
    }
    while (g_km_conn_busy) {
        int wrc = pthread_cond_timedwait(&g_km_conn_cv, &g_km_conn_mu, &dl);
        if (!g_km_conn_busy) {
            break;
        }
        if (wrc == ETIMEDOUT || (wrc != 0 && wrc != EINTR) || vdi_ts_expired(&dl)) {
            pthread_mutex_unlock(&g_km_conn_mu);
            return false;
        }
    }
    g_km_conn_busy = true;
    g_km_conn_owner_pid = cur_pid;
    pthread_mutex_unlock(&g_km_conn_mu);
    return true;
}

static void vdi_km_unlock(void)
{
    if (pthread_mutex_lock(&g_km_conn_mu) != 0) {
        return;
    }
    g_km_conn_busy = false;
    if (g_km_conn_cv_ready) {
        (void)pthread_cond_signal(&g_km_conn_cv);
    }
    pthread_mutex_unlock(&g_km_conn_mu);
}

void dijun_vdi_close_persistent(void)
{
    unsigned lock_ms = vdi_timeout_ms_opt("DIJUN_VDI_LOCK_TIMEOUT_MS",
                                          DIJUN_VDI_LOCK_TIMEOUT_DEFAULT_MS, 20u, 60000u);
    if (!vdi_km_lock_timed(lock_ms)) {
        return;
    }
    if (g_km_persistent_fd >= 0) {
        close(g_km_persistent_fd);
        g_km_persistent_fd = -1;
    }
    g_km_persistent_pid = -1;
    vdi_km_unlock();
}

/* Determine cold-boot window purely via CLOCK_BOOTTIME (zero filesystem access,
 * zero SELinux AVC risk from huks_service/pin_auth_host lacking dev_file getattr). */
static bool vdi_is_cold_boot(void)
{
#ifdef DIJUN_HOST_TEST_BUILD
    const char *ov = getenv("DIJUN_VDI_FORCE_COLDBOOT");
    if (ov && ov[0] != '\0') {
        return (ov[0] == '1');
    }
#endif
    struct timespec bt;
    if (clock_gettime(CLOCK_BOOTTIME, &bt) == 0) {
        return (bt.tv_sec >= 0 && bt.tv_sec < DIJUN_VDI_COLDBOOT_WINDOW_SEC);
    }
    return false;
}

static unsigned vdi_connect_budget_ms(const char *sock_name)
{
#ifdef DIJUN_HOST_TEST_BUILD
    const char *ov = getenv("DIJUN_VDI_CONNECT_BUDGET_MS");
    if (ov && ov[0] != '\0') {
        char *ep = NULL;
        unsigned long v = strtoul(ov, &ep, 10);
        if (ep != ov && *ep == '\0') {
            return (v > 15000UL) ? 15000u : (unsigned)v;
        }
    }
#endif
    bool is_tee = (strcmp(sock_name, DIJUN_KM_SOCK_NAME) == 0 ||
                   strcmp(sock_name, DIJUN_GK_SOCK_NAME) == 0);
    if (is_tee) {
        return vdi_is_cold_boot() ? DIJUN_VDI_TEE_COLDBOOT_BUDGET_MS
                                  : DIJUN_VDI_TEE_RUNTIME_BUDGET_MS;
    }
    return DIJUN_VDI_OTHER_BUDGET_MS;
}

static unsigned vdi_connect_step_ms(unsigned retry_idx)
{
    static const unsigned k_steps[] = { 20u, 30u, 50u, 80u, 100u, 150u, 200u };
    const size_t n = sizeof(k_steps) / sizeof(k_steps[0]);
    return (retry_idx < n) ? k_steps[retry_idx] : k_steps[n - 1u];
}

int dijun_vdi_connect(const char *sock_name)
{
    if (!sock_name || !sock_name[0]) {
        return -EINVAL;
    }
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    int plen = snprintf(sun.sun_path, sizeof(sun.sun_path), "%s/%s", resolve_sock_dir(), sock_name);
    if (plen <= 0 || (size_t)plen >= sizeof(sun.sun_path)) {
        return -ENAMETOOLONG;
    }

    const unsigned budget_ms = vdi_connect_budget_ms(sock_name);
    const uint64_t t0 = vdi_monotonic_ms();
    unsigned retries = 0u;
    int last_err = 0;

    for (;;) {
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return -errno;
        }
        if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == 0) {
            if (retries > 0u) {
                uint64_t now = vdi_monotonic_ms();
                uint64_t elapsed = (now >= t0) ? (now - t0) : 0ULL;
                fprintf(stderr,
                        "[dijun_vdi] connect(%s) recovered retries=%u elapsed_ms=%llu last_err=%d\n",
                        sock_name, retries, (unsigned long long)elapsed, last_err);
            }
            return fd;
        }
        int err = -errno;
        close(fd);

        /* Strictly Fail-Closed on non-transient errors (e.g. EACCES, EPERM, EPROTOTYPE). */
        bool transient = (err == -ENOENT || err == -ECONNREFUSED ||
                          err == -EAGAIN || err == -EINTR);
        uint64_t now = vdi_monotonic_ms();
        uint64_t elapsed = (now >= t0) ? (now - t0) : 0ULL;
        if (!transient) {
            fprintf(stderr,
                    "[dijun_vdi] connect(%s) fail-closed err=%d retries=%u elapsed_ms=%llu\n",
                    sock_name, err, retries, (unsigned long long)elapsed);
            return err;
        }
        last_err = err;
        if (elapsed >= (uint64_t)budget_ms) {
            fprintf(stderr,
                    "[dijun_vdi] connect(%s) timeout err=%d retries=%u elapsed_ms=%llu budget_ms=%u\n",
                    sock_name, err, retries, (unsigned long long)elapsed, budget_ms);
            return err;
        }

        unsigned step = (err == -EINTR) ? 5u : vdi_connect_step_ms(retries);
        uint64_t rem = (uint64_t)budget_ms - elapsed;
        if ((uint64_t)step > rem) {
            step = (unsigned)rem;
        }
        if (step > 0u) {
            (void)poll(NULL, 0, (int)step);
        }
        retries++;
    }
}

static int vdi_send_deadline(int fd,
                             uint8_t subsys,
                             uint8_t msg_type,
                             uint16_t opcode,
                             uint32_t req_id,
                             const void *payload,
                             uint32_t payload_len,
                             uint64_t deadline_ms)
{
    if (fd < 0 || payload_len > DIJUN_SC_MAX_PAYLOAD || (payload_len > 0u && !payload)) {
        return -EINVAL;
    }
    struct dijun_sc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic       = DIJUN_SC_MAGIC;
    hdr.version     = DIJUN_SC_VERSION;
    hdr.subsys      = subsys;
    hdr.msg_type    = msg_type;
    hdr.opcode      = opcode;
    hdr.fd_count    = 0;
    hdr.req_id      = req_id;
    hdr.payload_len = payload_len;
    hdr.status      = 0;

    struct iovec iov[2];
    iov[0].iov_base = &hdr;
    iov[0].iov_len  = sizeof(hdr);
    iov[1].iov_base = (void *)payload;
    iov[1].iov_len  = payload_len;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov    = iov;
    msg.msg_iovlen = (payload && payload_len > 0u) ? 2 : 1;

    for (;;) {
        ssize_t n = sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n >= 0) {
            return ((size_t)n == sizeof(hdr) + payload_len) ? 0 : -EIO;
        }
        int err = errno;
        if (err != EINTR && err != EAGAIN && err != EWOULDBLOCK) {
            return -err;
        }
        int rem = vdi_remaining_poll_ms(deadline_ms);
        if (rem <= 0) {
            return -ETIMEDOUT;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int prc = poll(&pfd, 1, rem);
        if (prc == 0) {
            return -ETIMEDOUT;
        }
        if (prc < 0 && errno != EINTR) {
            return -errno;
        }
    }
}

int dijun_vdi_send(int fd,
                   uint8_t subsys,
                   uint8_t msg_type,
                   uint16_t opcode,
                   uint32_t req_id,
                   const void *payload,
                   uint32_t payload_len)
{
    unsigned send_ms = vdi_timeout_ms_opt("DIJUN_VDI_SEND_TIMEOUT_MS",
                                          DIJUN_VDI_SEND_TIMEOUT_DEFAULT_MS, 20u, 60000u);
    uint64_t deadline = vdi_deadline_from_now(vdi_monotonic_ms(), send_ms);
    return vdi_send_deadline(fd, subsys, msg_type, opcode, req_id, payload, payload_len, deadline);
}

static void vdi_secure_zero(void *ptr, size_t len)
{
    if (!ptr || len == 0u) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0u;
    }
}

int dijun_vdi_recv(int fd,
                   struct dijun_sc_hdr *out_hdr,
                   uint8_t *out_payload,
                   uint32_t payload_cap,
                   int timeout_ms)
{
    if (fd < 0 || !out_hdr) {
        return -EINVAL;
    }
    uint8_t rx_buf[sizeof(struct dijun_sc_hdr) + DIJUN_SC_MAX_PAYLOAD];
    struct iovec iov = { .iov_base = rx_buf, .iov_len = sizeof(rx_buf) };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov    = &iov;
    msg.msg_iovlen = 1;

    ssize_t n;
    if (timeout_ms >= 0) {
        const uint64_t deadline = vdi_deadline_from_now(vdi_monotonic_ms(), (unsigned)timeout_ms);
        bool first_iter = true;
        for (;;) {
            int rem = first_iter ? timeout_ms : vdi_remaining_poll_ms(deadline);
            if (!first_iter && rem <= 0) {
                return -ETIMEDOUT;
            }
            first_iter = false;
            struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
            int prc = poll(&pfd, 1, rem);
            if (prc == 0) {
                return -ETIMEDOUT;
            }
            if (prc < 0) {
                if (errno == EINTR) {
                    if (timeout_ms == 0 || vdi_remaining_poll_ms(deadline) <= 0) {
                        return -ETIMEDOUT;
                    }
                    continue;
                }
                return -errno;
            }
            msg.msg_flags = 0;
            n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
            if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (timeout_ms == 0 || vdi_remaining_poll_ms(deadline) <= 0) {
                    return -ETIMEDOUT;
                }
                continue;
            }
            break;
        }
    } else {
        do {
            msg.msg_flags = 0;
            n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
        } while (n < 0 && errno == EINTR);
    }

    if (n == 0) {
        return -ECONNRESET;
    }
    if (n < 0) {
        return -errno;
    }
    size_t wipe_len = ((size_t)n <= sizeof(rx_buf)) ? (size_t)n : sizeof(rx_buf);
    int rret = 0;
    if ((size_t)n < sizeof(struct dijun_sc_hdr) || (msg.msg_flags & MSG_TRUNC)) {
        rret = -EBADMSG;
    } else {
        memcpy(out_hdr, rx_buf, sizeof(*out_hdr));
        if (out_hdr->magic != DIJUN_SC_MAGIC || out_hdr->version != DIJUN_SC_VERSION ||
            sizeof(*out_hdr) + out_hdr->payload_len != (size_t)n) {
            rret = -EPROTO;
        } else if (out_hdr->payload_len > 0) {
            if (!out_payload || out_hdr->payload_len > payload_cap) {
                rret = -ENOSPC;
            } else {
                memcpy(out_payload, rx_buf + sizeof(*out_hdr), out_hdr->payload_len);
            }
        }
    }
    vdi_secure_zero(rx_buf, wipe_len);
    return rret;
}

static bool vdi_err_is_timeout(int rc)
{
    return (rc == -ETIMEDOUT || rc == -EAGAIN || rc == -EWOULDBLOCK);
}

static int32_t rpc_on_fd_deadline(int fd,
                                  uint8_t subsys,
                                  uint16_t opcode,
                                  const void *req_payload,
                                  uint32_t req_len,
                                  uint8_t *resp_payload,
                                  uint32_t resp_cap,
                                  uint32_t *out_resp_len,
                                  dijun_vdi_evt_cb evt_cb,
                                  void *evt_ctx,
                                  uint64_t deadline,
                                  bool *out_io_broken,
                                  bool *out_timed_out)
{
    *out_io_broken = false;
    *out_timed_out = false;
    uint32_t req_id = __atomic_fetch_add(&g_req_seq, 1u, __ATOMIC_RELAXED);
    int s_rc = vdi_send_deadline(fd, subsys, DIJUN_MSG_REQ, opcode, req_id,
                                 req_payload, req_len, deadline);
    if (s_rc != 0) {
        if (vdi_err_is_timeout(s_rc)) {
            *out_timed_out = true;
            return (subsys == DIJUN_SUBSYS_KM) ? HKS_ERROR_COMMUNICATION_FAILURE : s_rc;
        }
        *out_io_broken = true;
        struct dijun_sc_hdr ehdr;
        if (dijun_vdi_recv(fd, &ehdr, NULL, 0, 50) == 0 && ehdr.status < 0) {
            return (ehdr.status == -EPERM && subsys == DIJUN_SUBSYS_KM) ? HKS_ERROR_NO_PERMISSION : ehdr.status;
        }
        return (subsys == DIJUN_SUBSYS_KM) ? HKS_ERROR_COMMUNICATION_FAILURE : s_rc;
    }

    uint8_t evt_buf[4096];
    for (;;) {
        int rem = vdi_remaining_poll_ms(deadline);
        struct dijun_sc_hdr rhdr;
        uint8_t *dst = resp_payload ? resp_payload : evt_buf;
        uint32_t cap = resp_payload ? resp_cap : (uint32_t)sizeof(evt_buf);
        int r_rc = (rem <= 0) ? -ETIMEDOUT : dijun_vdi_recv(fd, &rhdr, dst, cap, rem);
        if (r_rc != 0) {
            if (vdi_err_is_timeout(r_rc)) {
                *out_timed_out = true;
            } else {
                *out_io_broken = true;
            }
            return (subsys == DIJUN_SUBSYS_KM) ? HKS_ERROR_COMMUNICATION_FAILURE : r_rc;
        }
        if (rhdr.msg_type == DIJUN_MSG_ASYNC_EVT) {
            if (evt_cb) {
                evt_cb(&rhdr, dst, rhdr.payload_len, evt_ctx);
            }
            continue;
        }
        if (rhdr.status == -EPERM) {
            *out_io_broken = true;
            return (subsys == DIJUN_SUBSYS_KM) ? HKS_ERROR_NO_PERMISSION : -EPERM;
        }
        if (rhdr.status == 0 && out_resp_len) {
            *out_resp_len = rhdr.payload_len;
        }
        return rhdr.status;
    }
}

static int32_t rpc_on_fd(int fd,
                         uint8_t subsys,
                         uint16_t opcode,
                         const void *req_payload,
                         uint32_t req_len,
                         uint8_t *resp_payload,
                         uint32_t resp_cap,
                         uint32_t *out_resp_len,
                         dijun_vdi_evt_cb evt_cb,
                         void *evt_ctx,
                         bool *out_io_broken,
                         bool *out_timed_out)
{
    unsigned rpc_ms = vdi_timeout_ms_opt("DIJUN_VDI_RPC_TIMEOUT_MS",
                                         DIJUN_VDI_RPC_TIMEOUT_DEFAULT_MS, 20u, 60000u);
    uint64_t deadline = vdi_deadline_from_now(vdi_monotonic_ms(), rpc_ms);
    return rpc_on_fd_deadline(fd, subsys, opcode, req_payload, req_len,
                              resp_payload, resp_cap, out_resp_len, evt_cb, evt_ctx,
                              deadline, out_io_broken, out_timed_out);
}

int32_t dijun_vdi_rpc(const char *sock_name,
                      uint8_t subsys,
                      uint16_t opcode,
                      const void *req_payload,
                      uint32_t req_len,
                      uint8_t *resp_payload,
                      uint32_t resp_cap,
                      uint32_t *out_resp_len,
                      dijun_vdi_evt_cb evt_cb,
                      void *evt_ctx)
{
    if (out_resp_len) {
        *out_resp_len = 0;
    }

    if (subsys == DIJUN_SUBSYS_KM) {
        pid_t cur_pid = getpid();
        unsigned lock_ms = vdi_timeout_ms_opt("DIJUN_VDI_LOCK_TIMEOUT_MS",
                                              DIJUN_VDI_LOCK_TIMEOUT_DEFAULT_MS, 20u, 60000u);
        if (!vdi_km_lock_timed(lock_ms)) {
            fprintf(stderr, "[dijun_vdi] km conn lock timeout budget_ms=%u\n", lock_ms);
            return HKS_ERROR_COMMUNICATION_FAILURE;
        }
        if (g_km_persistent_fd >= 0 && g_km_persistent_pid != cur_pid) {
            close(g_km_persistent_fd);
            g_km_persistent_fd = -1;
            g_km_persistent_pid = -1;
        }
        for (int attempt = 0; attempt < 2; ++attempt) {
            bool fresh = false;
            if (g_km_persistent_fd < 0) {
                g_km_persistent_fd = dijun_vdi_connect(sock_name);
                if (g_km_persistent_fd < 0) {
                    vdi_km_unlock();
                    return HKS_ERROR_COMMUNICATION_FAILURE;
                }
                g_km_persistent_pid = cur_pid;
                fresh = true;
            }
            bool broken = false;
            bool timed_out = false;
            int32_t rc = rpc_on_fd(g_km_persistent_fd, subsys, opcode,
                                   req_payload, req_len, resp_payload, resp_cap,
                                   out_resp_len, evt_cb, evt_ctx, &broken, &timed_out);
            if (broken || timed_out) {
                /* Always close the persistent fd on timeout so any late reply
                 * left in the kernel socket buffer can never desync the next RPC. */
                close(g_km_persistent_fd);
                g_km_persistent_fd = -1;
                g_km_persistent_pid = -1;
                if (broken && !timed_out && !fresh && rc != HKS_ERROR_NO_PERMISSION) {
                    continue; /* Auto-reconnect once only on transport disconnect */
                }
            }
            vdi_km_unlock();
            return rc;
        }
        vdi_km_unlock();
        return HKS_ERROR_COMMUNICATION_FAILURE;
    }

    if (!(subsys == DIJUN_SUBSYS_GK && opcode == DIJUN_GK_OP_GET_EXECUTOR_INFO)) {
        int fd = dijun_vdi_connect(sock_name);
        if (fd < 0) {
            return fd;
        }
        bool broken = false;
        bool timed_out = false;
        int32_t rc = rpc_on_fd(fd, subsys, opcode, req_payload, req_len,
                               resp_payload, resp_cap, out_resp_len, evt_cb, evt_ctx,
                               &broken, &timed_out);
        close(fd);
        return rc;
    }

    /* P0-1: Bounded CLOCK_MONOTONIC backoff retry strictly for idempotent GK GET_EXECUTOR_INFO
     * on -EAGAIN so libuserauth_executors never permanently skips PIN executor registration
     * during cold-boot KeyMint readiness or brief g_km_mu contention (never retries -EBADMSG). */
    unsigned budget_ms = vdi_timeout_ms_opt("DIJUN_VDI_GK_EXEC_RETRY_MS",
                                            DIJUN_VDI_GK_EXEC_RETRY_DEFAULT_MS, 0u, 30000u);
    unsigned rpc_ms = vdi_timeout_ms_opt("DIJUN_VDI_RPC_TIMEOUT_MS",
                                         DIJUN_VDI_RPC_TIMEOUT_DEFAULT_MS, 20u, 60000u);
    uint64_t total_dl = vdi_deadline_from_now(vdi_monotonic_ms(), budget_ms);
    static const unsigned k_backoff_ms[] = { 50u, 100u, 200u, 400u, 500u };
    size_t bidx = 0u;
    for (unsigned attempt = 0u;; ++attempt) {
        if (attempt > 0u && vdi_remaining_poll_ms(total_dl) <= 0) {
            return -EAGAIN;
        }
        if (out_resp_len) {
            *out_resp_len = 0u;
        }
        int fd = dijun_vdi_connect(sock_name);
        if (fd < 0) {
            return fd;
        }
        uint64_t attempt_dl = vdi_deadline_from_now(vdi_monotonic_ms(), rpc_ms);
        if (budget_ms > 0u && attempt_dl > total_dl) {
            attempt_dl = total_dl;
        }
        bool broken = false;
        bool timed_out = false;
        int32_t rc = rpc_on_fd_deadline(fd, subsys, opcode, req_payload, req_len,
                                        resp_payload, resp_cap, out_resp_len, evt_cb, evt_ctx,
                                        attempt_dl, &broken, &timed_out);
        close(fd);
        if (rc != -EAGAIN || timed_out || budget_ms == 0u) {
            return rc;
        }
        int rem = vdi_remaining_poll_ms(total_dl);
        if (rem <= 0) {
            return -EAGAIN;
        }
        unsigned step = k_backoff_ms[bidx];
        if (bidx + 1u < sizeof(k_backoff_ms) / sizeof(k_backoff_ms[0])) {
            bidx++;
        }
        int wait_ms = ((unsigned)rem < step) ? rem : (int)step;
        uint64_t sleep_dl = vdi_deadline_from_now(vdi_monotonic_ms(), (unsigned)wait_ms);
        for (;;) {
            int srem = vdi_remaining_poll_ms(sleep_dl);
            if (srem <= 0) break;
            int prc = poll(NULL, 0, srem);
            if (prc == 0) break;
            if (prc < 0 && errno != EINTR) break;
        }
    }
}
