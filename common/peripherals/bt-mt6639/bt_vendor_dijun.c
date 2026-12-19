/* SPDX-License-Identifier: Apache-2.0 */
/*
 * bt_vendor_dijun.c - Pure OHOS musl /vendor/lib64/libbt_vendor.z.so for dijun MT6639 BT 5.4
 *
 * Verified against HMOS .115 /vendor/lib64/libhci_interface_service_1.0.z.so and
 * OS4.0.5.0 vendor:/lib64/libbt-vendor.so::mtk_bt_op:
 *   - Exports BLUETOOTH_VENDOR_LIB_INTERFACE (size = 32B) and 4096B page-aligned __cfi_check
 *   - Connects to /dev/unix/socket/dijun.bt.h4 (or $DIJUN_BT_SOCKET in host tests)
 *   - Connect retry budget defaults to 2500ms and is hard-clamped <= 4000ms (< 4500ms
 *     bluetooth_service hci.startup_timer), paced by CLOCK_MONOTONIC deadline.
 *   - Strict opcode semantics:
 *       0 = POWER_ON          -> probe bridge socket reachability, return 0
 *       1 = POWER_OFF         -> close active channel if open, return 0
 *       2 = HCI_CHANNEL_OPEN  -> ((int*)param)[0] = h4_fd, return 1 (channel count)
 *       3 = HCI_CHANNEL_CLOSE -> close h4_fd, return 0
 *       4 = INIT              -> invoke init_cb(0), return 0
 *       5 = GET_LPM_TIMER     -> *(uint32_t*)param = 5000 (OS4 #0x1388), return 0
 *     6..10 = LPM / WAKEUP    -> return 0 (OS4 NO-OP parity)
 *   - Zero abort / assert / exit; zero heap allocation; bounded log <= 256 lines.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "dijun_bt_proto.h"

#define BT_VENDOR_BUILD_TAG "mod06-wsb-bt-vendor-20261205"
#define BT_VENDOR_SEC2_TAG  "r3p1-sec2-eof-guard-20261207"

static pthread_mutex_t g_bt_lock = PTHREAD_MUTEX_INITIALIZER;
static DijunBtVendorCallbacksT g_cbs;
static int g_has_cbs = 0;
static int g_channel_fd = -1;
static uint64_t g_lifecycle_gen = 0ULL;
static unsigned char g_bdaddr[6];

static uint64_t vendor_mono_ms(void)
{
    static uint64_t s_fallback_ms = 0ULL;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return __atomic_fetch_add(&s_fallback_ms, 50ULL, __ATOMIC_RELAXED);
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void __attribute__((format(printf, 1, 2))) bt_log_line(const char *fmt, ...)
{
    static unsigned int s_count = 0;
    if (__atomic_load_n(&s_count, __ATOMIC_RELAXED) > 256U) {
        return;
    }
    unsigned int prev = __atomic_fetch_add(&s_count, 1U, __ATOMIC_RELAXED);
    if (prev > 256U) {
        return;
    }

    char body[256];
    if (prev == 256U) {
        snprintf(body, sizeof(body), "vdi-build=%s capped=1\n", BT_VENDOR_BUILD_TAG);
    } else {
        va_list ap;
        va_start(ap, fmt);
        int n = vsnprintf(body, sizeof(body), fmt, ap);
        va_end(ap);
        if (n <= 0) {
            return;
        }
    }
    size_t blen = strlen(body);
    if (blen >= sizeof(body)) {
        blen = sizeof(body) - 1U;
    }
    if (blen > 0U && body[blen - 1U] != '\n') {
        body[blen - 1U] = '\n';
    }

    char kmsg_buf[288];
    int kn = snprintf(kmsg_buf, sizeof(kmsg_buf), "bt-vendor-dijun: %s", body);
    if (kn > 0) {
        size_t klen = (size_t)kn < sizeof(kmsg_buf) ? (size_t)kn : (sizeof(kmsg_buf) - 1U);
        int kfd = open("/dev/kmsg", O_WRONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (kfd >= 0) {
            (void)write(kfd, kmsg_buf, klen);
            close(kfd);
        }
    }

    const char *path = getenv("DIJUN_BT_VENDOR_LOG");
    if (!path || !*path) {
        path = "/data/vendor/bluetooth/bt_vendor_dijun.log";
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd >= 0) {
        (void)write(fd, body, blen);
        close(fd);
    }
}

static void sleep_ms(unsigned int ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    (void)nanosleep(&ts, NULL);
}

static const char *get_bt_socket_path(void)
{
    const char *env = getenv("DIJUN_BT_SOCKET");
    if (env && *env) {
        return env;
    }
    return DIJUN_BT_DEFAULT_INNER_SOCK;
}

static unsigned int get_retry_budget_ms(void)
{
    const char *env = getenv("DIJUN_BT_CONNECT_RETRY_MS");
    if (env && *env) {
        uint64_t acc = 0ULL;
        int valid = 1;
        for (const unsigned char *p = (const unsigned char *)env; *p != '\0'; ++p) {
            if (*p < '0' || *p > '9') {
                valid = 0;
                break;
            }
            acc = acc * 10ULL + (uint64_t)(*p - '0');
            if (acc > 1000000ULL) {
                acc = 1000000ULL;
            }
        }
        if (valid) {
            if (acc < (uint64_t)DIJUN_BT_OPEN_RETRY_MIN_MS) {
                return DIJUN_BT_OPEN_RETRY_MIN_MS;
            }
            if (acc > (uint64_t)DIJUN_BT_OPEN_RETRY_MAX_MS) {
                return DIJUN_BT_OPEN_RETRY_MAX_MS;
            }
            return (unsigned int)acc;
        }
    }
    /* Strictly below bluetooth_service hci.startup_timer (4500ms) so early boot
     * fails cleanly with -1 instead of tripping startup_timer_expired abort(). */
    return DIJUN_BT_OPEN_RETRY_DEFAULT_MS;
}

static void drain_stale_rx(int fd)
{
    uint8_t discard[256];
    size_t drained = 0U;
    while (drained < 4096U) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 0);
        if (prc < 0 && errno == EINTR) {
            continue;
        }
        if (prc <= 0 || (pfd.revents & POLLIN) == 0) {
            break;
        }
        ssize_t n = recv(fd, discard, sizeof(discard), MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        drained += (size_t)n;
    }
}

static int connect_once_nonblocking(const char *sock_path, unsigned int timeout_ms)
{
    struct sockaddr_un addr;
    size_t plen = strlen(sock_path);
    if (plen == 0 || plen >= sizeof(addr.sun_path)) {
        return -EINVAL;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -errno;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, plen + 1U);

    int rc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    if (rc != 0) {
        /*
         * On Linux AF_UNIX SOCK_STREAM, O_NONBLOCK connect() returns EAGAIN when the server
         * listen backlog is full WITHOUT queuing a connection (SS_UNCONNECTED, sk_err=0,
         * poll(POLLOUT) returns POLLOUT|POLLHUP immediately). Only EINPROGRESS is async;
         * EAGAIN must close and retry connect().
         */
        if (errno != EINPROGRESS) {
            int err = -errno;
            close(fd);
            return err;
        }
        uint64_t end_ms = vendor_mono_ms() + (uint64_t)timeout_ms;
        for (;;) {
            uint64_t now_ms = vendor_mono_ms();
            int rem = (now_ms >= end_ms) ? 0 : (int)(end_ms - now_ms);
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, rem);
            if (prc < 0 && errno == EINTR) {
                continue;
            }
            if (prc <= 0) {
                int err = (prc == 0) ? -ETIMEDOUT : -errno;
                close(fd);
                return err;
            }
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err != 0) {
                    close(fd);
                    return -so_err;
                }
                close(fd);
                return -ECONNREFUSED;
            }
            break;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            int err = so_err ? -so_err : -errno;
            close(fd);
            return err;
        }
        struct sockaddr_un peer;
        socklen_t peer_len = sizeof(peer);
        if (getpeername(fd, (struct sockaddr *)&peer, &peer_len) != 0) {
            int err = -errno;
            close(fd);
            return err;
        }
    }

    /* Restore blocking mode expected by fusion_host H4Protocol reader/writer */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    return fd;
}

static int open_cancelled(int check_gen, uint64_t expected_gen)
{
    if (!check_gen) {
        return 0;
    }
    pthread_mutex_lock(&g_bt_lock);
    int cancelled = (!g_has_cbs || g_lifecycle_gen != expected_gen);
    pthread_mutex_unlock(&g_bt_lock);
    return cancelled;
}

static int connect_bt_bridge_with_retry(int check_gen, uint64_t expected_gen)
{
    const char *sock_path = get_bt_socket_path();
    unsigned int budget_ms = get_retry_budget_ms();
    uint64_t start_ms = vendor_mono_ms();
    uint64_t deadline_ms = start_ms + (uint64_t)budget_ms;
    int last_err = -ENOENT;

    for (;;) {
        if (open_cancelled(check_gen, expected_gen)) {
            return -ECANCELED;
        }
        uint64_t now_ms = vendor_mono_ms();
        unsigned int attempt_ms = 250U;
        if (now_ms < deadline_ms) {
            uint64_t rem = deadline_ms - now_ms;
            if (rem < (uint64_t)attempt_ms) {
                attempt_ms = (unsigned int)rem;
            }
        } else {
            attempt_ms = 1U;
        }
        int fd = connect_once_nonblocking(sock_path, attempt_ms);
        if (fd >= 0) {
            return fd;
        }
        last_err = fd;
        if (open_cancelled(check_gen, expected_gen)) {
            return -ECANCELED;
        }
        now_ms = vendor_mono_ms();
        if (now_ms >= deadline_ms) {
            break;
        }
        uint64_t rem = deadline_ms - now_ms;
        sleep_ms(rem < 50ULL ? (unsigned int)rem : 50U);
    }
    bt_log_line("vdi-build=%s connect(%s) failed err=%d budget_ms=%u\n",
                BT_VENDOR_BUILD_TAG, sock_path, last_err, budget_ms);
    return last_err;
}

static int perform_bridge_handshake(int fd, uint64_t deadline_ms,
                                    uint64_t expected_gen, int *bridge_err_out)
{
    static const uint8_t req[DIJUN_BT_HS_LEN] = {
        DIJUN_BT_HS_REQ_0, DIJUN_BT_HS_REQ_1, DIJUN_BT_HS_REQ_2, DIJUN_BT_HS_REQ_3
    };
    if (bridge_err_out) {
        *bridge_err_out = 0;
    }

    size_t sent = 0U;
    while (sent < sizeof(req)) {
        if (open_cancelled(1, expected_gen)) {
            return -ECANCELED;
        }
        ssize_t n = send(fd, req + sent, sizeof(req) - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                uint64_t now_ms = vendor_mono_ms();
                if (now_ms >= deadline_ms) {
                    return -ETIMEDOUT;
                }
                uint64_t rem = deadline_ms - now_ms;
                struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
                int prc = poll(&pfd, 1, rem > 50ULL ? 50 : (int)rem);
                if (prc < 0 && errno != EINTR) {
                    return -errno;
                }
                if (prc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                    return -EPIPE;
                }
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EPIPE;
        }
        sent += (size_t)n;
    }

    uint8_t rsp[DIJUN_BT_HS_LEN];
    size_t got = 0U;
    while (got < sizeof(rsp)) {
        if (open_cancelled(1, expected_gen)) {
            return -ECANCELED;
        }
        uint64_t now_ms = vendor_mono_ms();
        if (now_ms >= deadline_ms) {
            return -ETIMEDOUT;
        }
        uint64_t rem = deadline_ms - now_ms;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, rem > 50ULL ? 50 : (int)rem);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (prc == 0) {
            continue;
        }
        if (pfd.revents & POLLNVAL) {
            return -EBADF;
        }
        ssize_t n = recv(fd, rsp + got, sizeof(rsp) - got, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                if (pfd.revents & (POLLHUP | POLLERR)) {
                    return -ECONNRESET;
                }
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -ECONNRESET;
        }
        got += (size_t)n;
    }

    if (rsp[0] == DIJUN_BT_HS_OK_0 && rsp[1] == DIJUN_BT_HS_OK_1 &&
        rsp[2] == DIJUN_BT_HS_OK_2 && rsp[3] == DIJUN_BT_HS_OK_3) {
        return 0;
    }
    if (rsp[0] == DIJUN_BT_HS_ERR_0 && rsp[1] == DIJUN_BT_HS_ERR_1 &&
        rsp[2] == DIJUN_BT_HS_ERR_2) {
        int berr = (rsp[3] != 0U) ? (int)rsp[3] : EIO;
        if (bridge_err_out) {
            *bridge_err_out = berr;
        }
        return -berr;
    }
    return -EPROTO;
}

static void close_locked_channel(void)
{
    if (g_channel_fd >= 0) {
        (void)shutdown(g_channel_fd, SHUT_RDWR);
        close(g_channel_fd);
        g_channel_fd = -1;
    }
}

static int bt_vendor_init(const DijunBtVendorCallbacksT *p_cb, unsigned char *local_bdaddr)
{
    if (!p_cb || p_cb->size != sizeof(DijunBtVendorCallbacksT) || !p_cb->init_cb) {
        bt_log_line("vdi-build=%s init invalid callbacks ptr=%p size=%zu\n",
                    BT_VENDOR_BUILD_TAG, (const void *)p_cb, p_cb ? p_cb->size : 0U);
        return -1;
    }
    pthread_mutex_lock(&g_bt_lock);
    close_locked_channel();
    g_lifecycle_gen++;
    g_cbs = *p_cb;
    g_has_cbs = 1;
    if (local_bdaddr) {
        memcpy(g_bdaddr, local_bdaddr, sizeof(g_bdaddr));
    } else {
        memset(g_bdaddr, 0, sizeof(g_bdaddr));
    }
    pthread_mutex_unlock(&g_bt_lock);
    bt_log_line("vdi-build=%s sec2=%s init ok uid=%u lpm_ms=%u\n",
                BT_VENDOR_BUILD_TAG, BT_VENDOR_SEC2_TAG,
                (unsigned)getuid(), DIJUN_BT_LPM_IDLE_TIMEOUT_MS);
    return 0;
}

static int bt_vendor_op(DijunBtOpcodeT opcode, void *param)
{
    static int s_first_op_logged = 0;
    if (__atomic_exchange_n(&s_first_op_logged, 1, __ATOMIC_RELAXED) == 0) {
        bt_log_line("vdi-build=%s op_enter first=%d param=%p uid=%u\n",
                    BT_VENDOR_BUILD_TAG, (int)opcode, param, (unsigned)getuid());
    }
    switch (opcode) {
        case DIJUN_BT_OP_POWER_ON: {
            int probe_fd = connect_bt_bridge_with_retry(0, 0ULL);
            if (probe_fd < 0) {
                return -1;
            }
            close(probe_fd);
            bt_log_line("vdi-build=%s POWER_ON ok\n", BT_VENDOR_BUILD_TAG);
            return 0;
        }
        case DIJUN_BT_OP_POWER_OFF: {
            pthread_mutex_lock(&g_bt_lock);
            g_lifecycle_gen++;
            close_locked_channel();
            pthread_mutex_unlock(&g_bt_lock);
            bt_log_line("vdi-build=%s POWER_OFF ok\n", BT_VENDOR_BUILD_TAG);
            return 0;
        }
        case DIJUN_BT_OP_HCI_CHANNEL_OPEN: {
            if (!param) {
                return -1;
            }
            ((int *)param)[0] = -1;
            pthread_mutex_lock(&g_bt_lock);
            int initialized = g_has_cbs;
            if (!initialized) {
                pthread_mutex_unlock(&g_bt_lock);
                return -1;
            }
            /* Release any active channel before handshaking so single-session bridge is never starved;
             * do NOT bump g_lifecycle_gen here so concurrent OPEN calls do not self-livelock
             * (only init / POWER_OFF / HCI_CHANNEL_CLOSE / cleanup cancel in-flight OPENs). */
            close_locked_channel();
            uint64_t open_gen = g_lifecycle_gen;
            pthread_mutex_unlock(&g_bt_lock);

            unsigned int budget_ms = get_retry_budget_ms();
            /* Allow 500ms headroom above default 2500ms backend open_retry_ms, still <= 4000ms (< 4500ms startup_timer) */
            unsigned int hs_cap_ms = (budget_ms == DIJUN_BT_OPEN_RETRY_DEFAULT_MS) ? 3000U : budget_ms;
            if (hs_cap_ms > DIJUN_BT_OPEN_RETRY_MAX_MS) {
                hs_cap_ms = DIJUN_BT_OPEN_RETRY_MAX_MS;
            }
            uint64_t hs_deadline_ms = vendor_mono_ms() + (uint64_t)hs_cap_ms;

            int fd = connect_bt_bridge_with_retry(1, open_gen);
            if (fd < 0) {
                return -1;
            }
            int bridge_err = 0;
            int hrc = perform_bridge_handshake(fd, hs_deadline_ms, open_gen, &bridge_err);
            if (hrc != 0) {
                (void)shutdown(fd, SHUT_RDWR);
                close(fd);
                if (hrc != -ECANCELED) {
                    bt_log_line("vdi-build=%s HCI_CHANNEL_OPEN handshake_fail rc=%d backend_err=%d\n",
                                BT_VENDOR_BUILD_TAG, hrc, bridge_err);
                }
                return -1;
            }
            drain_stale_rx(fd);
            pthread_mutex_lock(&g_bt_lock);
            if (!g_has_cbs || g_lifecycle_gen != open_gen) {
                pthread_mutex_unlock(&g_bt_lock);
                (void)shutdown(fd, SHUT_RDWR);
                close(fd);
                return -1;
            }
            close_locked_channel();
            g_channel_fd = fd;
            ((int *)param)[0] = fd;
            pthread_mutex_unlock(&g_bt_lock);
            bt_log_line("vdi-build=%s HCI_CHANNEL_OPEN fd=%d\n", BT_VENDOR_BUILD_TAG, fd);
            return 1; /* Number of HCI channels opened */
        }
        case DIJUN_BT_OP_HCI_CHANNEL_CLOSE: {
            pthread_mutex_lock(&g_bt_lock);
            g_lifecycle_gen++;
            close_locked_channel();
            pthread_mutex_unlock(&g_bt_lock);
            bt_log_line("vdi-build=%s HCI_CHANNEL_CLOSE ok\n", BT_VENDOR_BUILD_TAG);
            return 0;
        }
        case DIJUN_BT_OP_INIT: {
            DijunBtInitCb cb = NULL;
            pthread_mutex_lock(&g_bt_lock);
            if (g_has_cbs) {
                cb = g_cbs.init_cb;
            }
            pthread_mutex_unlock(&g_bt_lock);
            if (!cb) {
                return -1;
            }
            cb(DIJUN_BT_OP_RESULT_SUCCESS);
            bt_log_line("vdi-build=%s OP_INIT -> init_cb(0)\n", BT_VENDOR_BUILD_TAG);
            return 0;
        }
        case DIJUN_BT_OP_GET_LPM_TIMER: {
            if (!param) {
                return -1;
            }
            *(uint32_t *)param = DIJUN_BT_LPM_IDLE_TIMEOUT_MS;
            return 0;
        }
        case DIJUN_BT_OP_LPM_ENABLE:
        case DIJUN_BT_OP_LPM_DISABLE:
        case DIJUN_BT_OP_WAKEUP_LOCK:
        case DIJUN_BT_OP_WAKEUP_UNLOCK:
        case DIJUN_BT_OP_EVENT_CALLBACK:
            return 0;
        default:
            return 0;
    }
}

static void bt_vendor_cleanup(void)
{
    pthread_mutex_lock(&g_bt_lock);
    g_lifecycle_gen++;
    close_locked_channel();
    memset(&g_cbs, 0, sizeof(g_cbs));
    g_has_cbs = 0;
    pthread_mutex_unlock(&g_bt_lock);
    bt_log_line("vdi-build=%s cleanup ok\n", BT_VENDOR_BUILD_TAG);
}

__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag_data;
}

__attribute__((visibility("default")))
const DijunBtVendorInterfaceT BLUETOOTH_VENDOR_LIB_INTERFACE = {
    .size    = sizeof(DijunBtVendorInterfaceT),
    .init    = bt_vendor_init,
    .op      = bt_vendor_op,
    .cleanup = bt_vendor_cleanup,
};
