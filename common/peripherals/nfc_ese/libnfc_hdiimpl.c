/* SPDX-License-Identifier: Apache-2.0
 * libnfc_hdiimpl.c - OHOS NFC Vendor HAL (libnfc_hdiimpl.z.so)
 *
 * Closure:
 *   - 4096-byte page-aligned __cfi_check for ld-musl Cross-DSO CFI;
 *   - Process-wide cached sn220u chip detection (eliminates 300+ line log storm);
 *   - NXP SN220U I2C LPM standby wakeup retry (5x 2ms..8ms on EREMOTEIO/ENXIO/EIO)
 *     and read()==0 spurious nfc_dev_flush resilience;
 *   - Screen-Off Power Sub-State (20 09 01 03/01) + passive Listen-only RF_DISCOVER_CMD
 *     filtering (disables active Reader Polling while keeping Listen A/B/F active for
 *     off-host eSE transit & HCE, preserving VEN=1 unless bShutdown != 0);
 *   - BH13 zero-idle CPU: pure blocking poll(-1) in rx_worker_main woken by shutdown().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "dijun_nfc_hce_proto.h"
#include "dijun_sn220u_rf_cfg_byof.h"

#define NFC_HDI_TAG         "w49g-t5-nfc-sn220u-pll38m4-20261130"
#define NFC_HDI_LOG_CAP     (64 * 1024)
#define NFC_HDI_LOG_DEFAULT "/data/vendor/nfc_hdi_diag.log"

typedef void (*nfc_stack_callback_t)(uint8_t event, uint8_t event_status);
typedef void (*nfc_stack_data_callback_t)(uint16_t data_len, uint8_t *p_data);

struct ohos_vec_u8 {
    uint8_t *begin_;
    uint8_t *end_;
    uint8_t *cap_;
};

struct ohos_nfc_vendor_config_1_1 {
    uint32_t defaultIsoDepRoute;
    uint8_t  defaultOffHostRoute;
    uint8_t  defaultOffHostRouteFelica;
    uint8_t  defaultSystemCodeRoute;
    uint8_t  defaultSystemCodePowerState;
    uint8_t  defaultRoute;
    uint8_t  offHostSimPipeIds;
    uint8_t  offHostEsaPipeIds;
    uint8_t  isoDepMaxTransceiveLength[1];
    uint8_t  hostWhiteListValid;
    uint8_t  pad0[3];
    struct ohos_vec_u8 nfaPollBailOutMode;
    uint8_t  presenceCheckAlgorithm;
    uint8_t  pad1[7];
    struct ohos_vec_u8 nfaProprietaryCfg;
    struct ohos_vec_u8 offHostRouteUicc;
    struct ohos_vec_u8 offHostRouteEse;
    uint8_t  defaultIsoDepRouteExt;
    uint8_t  pad2[7];
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_tx_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_reply_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_reply_cv = PTHREAD_COND_INITIALIZER;
static uint32_t g_wait_seq = 0;
static int g_reply_ready = 0;
static int32_t g_reply_status = -1;
static nfc_stack_callback_t g_cback = NULL;
static nfc_stack_data_callback_t g_data_cback = NULL;
static int g_sock_fd = -1;
static int g_dev_fd = -1;
static int g_using_sidecar = 0;
static int g_running = 0;
static int g_screen_off_substate = 0;
static uint32_t g_seq = 1;
static pthread_t g_rx_thread;
static int g_rx_thread_started = 0;
static int g_rx_wake_pipe[2] = { -1, -1 };
static pthread_mutex_t g_hdi_log_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_hdi_log_capped = 0;

#ifdef DIJUN_HOST_TEST_BUILD
typedef int (*nfc_test_pthread_create_fn)(pthread_t *thread, const pthread_attr_t *attr,
                                          void *(*start_routine)(void *), void *arg);
static nfc_test_pthread_create_fn g_nfc_test_pthread_create_hook = NULL;

void dijun_nfc_hdi_test_set_pthread_create_hook(nfc_test_pthread_create_fn fn)
{
    pthread_mutex_lock(&g_lock);
    g_nfc_test_pthread_create_hook = fn;
    pthread_mutex_unlock(&g_lock);
}

int dijun_nfc_hdi_test_is_connected(void)
{
    pthread_mutex_lock(&g_lock);
    int connected = (__atomic_load_n(&g_running, __ATOMIC_ACQUIRE) != 0 &&
                     (g_sock_fd >= 0 || g_dev_fd >= 0)) ? 1 : 0;
    pthread_mutex_unlock(&g_lock);
    return connected;
}
#endif

static pthread_once_t g_hdi_chip_once = PTHREAD_ONCE_INIT;
static char g_hdi_chip_type[16] = "sn220u";

static void hdi_diag_log(const char *fmt, ...)
{
    const char *path = getenv("DIJUN_NFC_HDI_LOG");
    if (!path || !*path) path = NFC_HDI_LOG_DEFAULT;
    pthread_mutex_lock(&g_hdi_log_mu);
    if (g_hdi_log_capped) {
        pthread_mutex_unlock(&g_hdi_log_mu);
        return;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && st.st_size >= NFC_HDI_LOG_CAP) {
            static const char cap[] = "[nfc-hdi] capped=1 (64KiB limit reached)\n";
            (void)write(fd, cap, sizeof(cap) - 1U);
            g_hdi_log_capped = 1;
            close(fd);
            pthread_mutex_unlock(&g_hdi_log_mu);
            return;
        }
        struct timespec ts;
        memset(&ts, 0, sizeof(ts));
        (void)clock_gettime(CLOCK_BOOTTIME, &ts);
        char buf[384];
        int pfx = snprintf(buf, sizeof(buf), "[%lld.%06ld] ", (long long)ts.tv_sec, (long)(ts.tv_nsec / 1000L));
        if (pfx < 0) pfx = 0;
        if ((size_t)pfx >= sizeof(buf)) pfx = (int)(sizeof(buf) - 1U);
        va_list ap;
        va_start(ap, fmt);
        int body = vsnprintf(buf + pfx, sizeof(buf) - (size_t)pfx, fmt, ap);
        va_end(ap);
        size_t total = (size_t)pfx + (body > 0 ? (size_t)body : 0U);
        if (total >= sizeof(buf) - 1U) total = sizeof(buf) - 2U;
        buf[total++] = '\n';
        (void)write(fd, buf, total);
        close(fd);
    }
    pthread_mutex_unlock(&g_hdi_log_mu);
}

static void detect_hdi_chip_once(void)
{
    const char *p = getenv("DIJUN_NFC_CHIP_SYSFS");
    if (!p || !p[0]) p = "/sys/nfc/nfc_chip_type";
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char buf[32];
        ssize_t n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            for (ssize_t i = 0; i < n; ++i) {
                if (buf[i] == '\n' || buf[i] == '\r' || buf[i] == ' ' || buf[i] == '\t') {
                    buf[i] = '\0';
                    break;
                }
            }
            if (buf[0] != '\0') {
                snprintf(g_hdi_chip_type, sizeof(g_hdi_chip_type), "%s", buf);
                hdi_diag_log("chip detected from sysfs=%s", g_hdi_chip_type);
                return;
            }
        }
    }
    snprintf(g_hdi_chip_type, sizeof(g_hdi_chip_type), "sn220u");
    hdi_diag_log("chip cached=%s", g_hdi_chip_type);
}

static const char *get_cached_hdi_chip_type(void)
{
    (void)pthread_once(&g_hdi_chip_once, detect_hdi_chip_once);
    return g_hdi_chip_type;
}

#ifndef DIJUN_HOST_TEST_BUILD
__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag_data)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag_data;
}
#endif

static const char *get_sidecar_sock_path(void)
{
    const char *env = getenv("DIJUN_NFC_SOCK");
    return (env && *env) ? env : DIJUN_NFC_SIDECAR_SOCK;
}

static const char *get_dev_node_path(void)
{
    const char *env = getenv("DIJUN_NFC_DEV");
    return (env && *env) ? env : DIJUN_NFC_DEV_NODE;
}

static ssize_t write_nci_dev_with_lpm_wakeup(int dfd, const uint8_t *buf, size_t len)
{
    static const useconds_t kBackoffUs[5] = { 2000U, 3000U, 4000U, 6000U, 8000U };
    for (int attempt = 0; attempt <= 5; ++attempt) {
        ssize_t w = write(dfd, buf, len);
        if (w == (ssize_t)len) return w;
        int err = (w < 0) ? errno : EIO;
        if (err == EINTR) continue;
        if ((err == EREMOTEIO || err == ENXIO || err == EIO || err == ETIMEDOUT) && attempt < 5) {
            usleep(kBackoffUs[attempt]);
            continue;
        }
        return -1;
    }
    return -1;
}

static int set_nonblock(int fd, int on)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK));
}

static int connect_timeout_unix(const char *path, int timeout_ms)
{
    if (!path || strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    (void)set_nonblock(fd, 1);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);

    int rc = connect(fd, (struct sockaddr *)&sun, sizeof(sun));
    if (rc < 0 && errno == EINPROGRESS) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0) {
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
            close(fd);
            return -1;
        }
    } else if (rc < 0) {
        close(fd);
        return -1;
    }

    (void)set_nonblock(fd, 0);
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 300000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

static int write_full_fd(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_full_fd(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n == 0) return -1;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int send_sidecar_req(int fd, uint16_t type, int32_t arg0,
                            const void *payload, uint32_t plen,
                            int32_t *out_status)
{
    if (fd < 0 || plen > DIJUN_NFC_MAX_PAYLOAD) return -1;
    struct dijun_nfc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_NFC_MAGIC;
    hdr.type = type;
    hdr.arg0 = arg0;
    hdr.seq = __sync_fetch_and_add(&g_seq, 1);
    hdr.payload_len = plen;

    pthread_mutex_lock(&g_tx_lock);
    /* Lock order: g_tx_lock -> g_lock. Verify active connection fd hasn't been closed/reused. */
    if (type != DIJUN_NFC_MSG_OPEN && type != DIJUN_NFC_MSG_MIN_OPEN) {
        pthread_mutex_lock(&g_lock);
        if (!g_using_sidecar || g_sock_fd != fd || fd < 0) {
            pthread_mutex_unlock(&g_lock);
            pthread_mutex_unlock(&g_tx_lock);
            return -1;
        }
        pthread_mutex_unlock(&g_lock);
    }
    int rx_active = __atomic_load_n(&g_rx_thread_started, __ATOMIC_ACQUIRE);
    if (rx_active && out_status) {
        pthread_mutex_lock(&g_reply_lock);
        g_wait_seq = hdr.seq;
        g_reply_ready = 0;
        g_reply_status = -1;
        pthread_mutex_unlock(&g_reply_lock);
    }

    if (write_full_fd(fd, &hdr, sizeof(hdr)) != 0 ||
        (plen > 0U && payload && write_full_fd(fd, payload, plen) != 0)) {
        pthread_mutex_unlock(&g_tx_lock);
        return -1;
    }

    if (!out_status) {
        pthread_mutex_unlock(&g_tx_lock);
        return 0;
    }

    if (rx_active) {
        long wait_ms = (type == DIJUN_NFC_MSG_CORE_INITIALIZED) ? 2500L : 500L;
        struct timespec ts;
        (void)clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += wait_ms / 1000L;
        ts.tv_nsec += (wait_ms % 1000L) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_mutex_lock(&g_reply_lock);
        while (!g_reply_ready && __atomic_load_n(&g_running, __ATOMIC_ACQUIRE)) {
            if (pthread_cond_timedwait(&g_reply_cv, &g_reply_lock, &ts) == ETIMEDOUT) {
                break;
            }
        }
        int ok = g_reply_ready ? 0 : -1;
        if (ok == 0) *out_status = g_reply_status;
        pthread_mutex_unlock(&g_reply_lock);
        pthread_mutex_unlock(&g_tx_lock);
        return ok;
    }

    uint8_t buf[DIJUN_NFC_MAX_PAYLOAD];
    int res = -1;
    for (int tries = 0; tries < 32; tries++) {
        struct dijun_nfc_hdr rh;
        if (read_full_fd(fd, &rh, sizeof(rh)) != 0) break;
        if (rh.magic != DIJUN_NFC_MAGIC || rh.payload_len > sizeof(buf)) break;
        if (rh.payload_len > 0U && read_full_fd(fd, buf, rh.payload_len) != 0) break;
        if (rh.type == DIJUN_NFC_MSG_REPLY && rh.seq == hdr.seq) {
            *out_status = rh.arg0;
            res = 0;
            break;
        }
        if (rh.type == DIJUN_NFC_MSG_ASYNC_DATA && rh.payload_len > 0U && g_data_cback) {
            g_data_cback((uint16_t)rh.payload_len, buf);
        } else if (rh.type == DIJUN_NFC_MSG_ASYNC_EVENT &&
                   rh.payload_len >= sizeof(struct dijun_nfc_event_body) && g_cback) {
            const struct dijun_nfc_event_body *ev = (const struct dijun_nfc_event_body *)buf;
            g_cback(ev->event, ev->status);
        }
    }
    pthread_mutex_unlock(&g_tx_lock);
    return res;
}

static int read_exact_dev_bytes(int fd, int wake_rfd, uint8_t *dst, size_t n)
{
    size_t off = 0;
    while (off < n) {
        if (!__atomic_load_n(&g_running, __ATOMIC_ACQUIRE)) return -1;
        if (wake_rfd >= 0) {
            struct pollfd pfds[2] = {
                { .fd = fd, .events = POLLIN, .revents = 0 },
                { .fd = wake_rfd, .events = POLLIN, .revents = 0 },
            };
            int pr = poll(pfds, 2, -1);
            if (pr < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            if ((pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 ||
                !__atomic_load_n(&g_running, __ATOMIC_ACQUIRE)) {
                return -1;
            }
            if ((pfds[0].revents & (POLLERR | POLLNVAL)) != 0) {
                return -1;
            }
            if ((pfds[0].revents & (POLLIN | POLLHUP)) == 0) {
                continue;
            }
        }
        ssize_t r = read(fd, dst + off, n - off);
        if (r > 0) {
            off += (size_t)r;
        } else if (r == 0) {
            if (!__atomic_load_n(&g_running, __ATOMIC_ACQUIRE)) return -1;
            usleep(2000);
            continue;
        } else {
            if (errno == EINTR || errno == EAGAIN) {
                if (!__atomic_load_n(&g_running, __ATOMIC_ACQUIRE)) return -1;
                if (errno == EAGAIN) usleep(2000);
                continue;
            }
            return -1;
        }
    }
    return 0;
}

static int read_nci_frame_exact(int fd, int wake_rfd, uint8_t *frame, size_t cap, size_t *out_len)
{
    if (cap < 3U || !out_len) return -1;
    uint8_t hdr[3] = {0xFFU, 0xFFU, 0xFFU};
    if (read_exact_dev_bytes(fd, wake_rfd, hdr, 3U) != 0) return -1;

    for (int skip = 0; skip < 32 && hdr[0] == 0xFFU; ++skip) {
        if (hdr[1] == 0xFFU && hdr[2] == 0xFFU) {
            if (read_exact_dev_bytes(fd, wake_rfd, hdr, 3U) != 0) return -1;
        } else if (hdr[1] == 0xFFU) {
            hdr[0] = hdr[2];
            if (read_exact_dev_bytes(fd, wake_rfd, hdr + 1U, 2U) != 0) return -1;
        } else {
            hdr[0] = hdr[1];
            hdr[1] = hdr[2];
            if (read_exact_dev_bytes(fd, wake_rfd, hdr + 2U, 1U) != 0) return -1;
        }
    }
    if (hdr[0] == 0xFFU) return -1;

    uint32_t plen = (uint32_t)hdr[2];
    if (3U + plen > cap) return -1;
    frame[0] = hdr[0];
    frame[1] = hdr[1];
    frame[2] = hdr[2];
    if (plen > 0U && read_exact_dev_bytes(fd, wake_rfd, frame + 3U, plen) != 0) return -1;
    *out_len = 3U + plen;
    return 0;
}

static void dispatch_nci_payload(nfc_stack_data_callback_t dcb, const uint8_t *data, uint32_t len)
{
    if (!dcb || !data || len == 0U) return;
    if (len >= 3U && (uint32_t)(3U + data[2]) < len) {
        uint32_t off = 0U;
        while (off + 3U <= len) {
            uint32_t flen = 3U + (uint32_t)data[off + 2U];
            if (off + flen > len) break;
            if (!(flen >= 3U && data[off] == 0x61U && data[off + 1U] == 0x21U)) {
                dcb((uint16_t)flen, (uint8_t *)(data + off));
            } else {
                hdi_diag_log("absorbed nxp ntf 6121 len=%u", flen);
            }
            off += flen;
        }
        if (off == len) return;
    }
    if (len >= 3U && data[0] == 0x61U && data[1] == 0x21U) {
        hdi_diag_log("absorbed nxp ntf 6121 len=%u", len);
        return;
    }
    dcb((uint16_t)len, (uint8_t *)data);
}

static void *rx_worker_main(void *arg)
{
    (void)arg;
    uint8_t buf[DIJUN_NFC_MAX_PAYLOAD];
    int direct_hard_errs = 0;

    for (;;) {
        pthread_mutex_lock(&g_lock);
        int running = __atomic_load_n(&g_running, __ATOMIC_ACQUIRE);
        int sfd = g_using_sidecar ? g_sock_fd : -1;
        int dfd = (!g_using_sidecar) ? g_dev_fd : -1;
        int wake_rfd = g_rx_wake_pipe[0];
        nfc_stack_data_callback_t dcb = g_data_cback;
        nfc_stack_callback_t ecb = g_cback;
        pthread_mutex_unlock(&g_lock);

        if (!running) break;

        if (sfd >= 0) {
            struct pollfd pfds[2];
            nfds_t nf = 0U;
            pfds[nf++] = (struct pollfd){ .fd = sfd, .events = POLLIN, .revents = 0 };
            if (wake_rfd >= 0) {
                pfds[nf++] = (struct pollfd){ .fd = wake_rfd, .events = POLLIN, .revents = 0 };
            }
            /* BH13 pure blocking poll(-1): woken immediately by wake_pipe or shutdown(g_sock_fd) */
            int pr = poll(pfds, nf, -1);
            if (pr <= 0) {
                if (pr < 0 && errno == EINTR) continue;
                break;
            }
            if (nf > 1U && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
                break;
            }
            if (!__atomic_load_n(&g_running, __ATOMIC_ACQUIRE)) break;
            if ((pfds[0].revents & (POLLERR | POLLNVAL)) != 0) {
                break;
            }
            struct dijun_nfc_hdr rh;
            if (read_full_fd(sfd, &rh, sizeof(rh)) != 0 ||
                rh.magic != DIJUN_NFC_MAGIC ||
                rh.payload_len > sizeof(buf)) {
                break;
            }
            if (rh.payload_len > 0U && read_full_fd(sfd, buf, rh.payload_len) != 0) {
                break;
            }
            if (rh.type == DIJUN_NFC_MSG_REPLY) {
                pthread_mutex_lock(&g_reply_lock);
                if (rh.seq == g_wait_seq) {
                    g_reply_status = rh.arg0;
                    g_reply_ready = 1;
                    pthread_cond_broadcast(&g_reply_cv);
                }
                pthread_mutex_unlock(&g_reply_lock);
            } else if (rh.type == DIJUN_NFC_MSG_ASYNC_DATA && rh.payload_len > 0U && dcb) {
                dispatch_nci_payload(dcb, buf, rh.payload_len);
            } else if (rh.type == DIJUN_NFC_MSG_ASYNC_EVENT &&
                       rh.payload_len >= sizeof(struct dijun_nfc_event_body) && ecb) {
                const struct dijun_nfc_event_body *ev = (const struct dijun_nfc_event_body *)buf;
                ecb(ev->event, ev->status);
            }
        } else if (dfd >= 0) {
            size_t flen = 0U;
            if (read_nci_frame_exact(dfd, wake_rfd, buf, sizeof(buf), &flen) == 0) {
                direct_hard_errs = 0;
                if (dcb && flen > 0U) {
                    dispatch_nci_payload(dcb, buf, (uint32_t)flen);
                }
            } else {
                if (!__atomic_load_n(&g_running, __ATOMIC_ACQUIRE)) break;
                if (++direct_hard_errs >= 5) {
                    break;
                }
                usleep(5000);
            }
        } else {
            break;
        }
    }

    /* P1-20: On abnormal exit (g_running still 1), clear connection state safely, wake
     * blocked reply waiters, drain g_tx_lock before closing fds, and notify stack recovery. */
    int unexpected_exit = 0;
    int close_sfd = -1;
    int close_dfd = -1;
    nfc_stack_callback_t recovery_cb = NULL;

    pthread_mutex_lock(&g_lock);
    if (__atomic_load_n(&g_running, __ATOMIC_ACQUIRE) != 0) {
        unexpected_exit = 1;
        __atomic_store_n(&g_running, 0, __ATOMIC_RELEASE);
        if (g_sock_fd >= 0) {
            (void)shutdown(g_sock_fd, SHUT_RDWR);
            close_sfd = g_sock_fd;
            g_sock_fd = -1;
        }
        if (g_dev_fd >= 0) {
            close_dfd = g_dev_fd;
            g_dev_fd = -1;
        }
        g_using_sidecar = 0;
        recovery_cb = g_cback;
    }
    pthread_mutex_unlock(&g_lock);

    pthread_mutex_lock(&g_reply_lock);
    if (unexpected_exit) {
        g_reply_status = -1;
    }
    pthread_cond_broadcast(&g_reply_cv);
    pthread_mutex_unlock(&g_reply_lock);

    if (close_sfd >= 0 || close_dfd >= 0) {
        /* Drain barrier: ensure any concurrent send_sidecar_req has released g_tx_lock before close(). */
        pthread_mutex_lock(&g_tx_lock);
        pthread_mutex_unlock(&g_tx_lock);
        if (close_sfd >= 0) close(close_sfd);
        if (close_dfd >= 0) close(close_dfd);
    }

    if (unexpected_exit) {
        hdi_diag_log("rx_worker abnormal exit: connection state cleared, notifying recovery error");
        if (recovery_cb) {
            recovery_cb(DIJUN_NFC_EVT_ERROR, DIJUN_NFC_STATUS_FAILED);
        }
    }
    return NULL;
}

static int start_rx_thread_locked(void)
{
    if (__atomic_load_n(&g_rx_thread_started, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    if (g_rx_wake_pipe[0] < 0 && g_rx_wake_pipe[1] < 0) {
        if (pipe2(g_rx_wake_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
            return -1;
        }
    }
    __atomic_store_n(&g_running, 1, __ATOMIC_RELEASE);
    int trc = 0;
#ifdef DIJUN_HOST_TEST_BUILD
    if (g_nfc_test_pthread_create_hook) {
        trc = g_nfc_test_pthread_create_hook(&g_rx_thread, NULL, rx_worker_main, NULL);
    } else
#endif
    {
        trc = pthread_create(&g_rx_thread, NULL, rx_worker_main, NULL);
    }
    if (trc != 0) {
        __atomic_store_n(&g_running, 0, __ATOMIC_RELEASE);
        if (g_rx_wake_pipe[0] >= 0) { close(g_rx_wake_pipe[0]); g_rx_wake_pipe[0] = -1; }
        if (g_rx_wake_pipe[1] >= 0) { close(g_rx_wake_pipe[1]); g_rx_wake_pipe[1] = -1; }
        return -1;
    }
    __atomic_store_n(&g_rx_thread_started, 1, __ATOMIC_RELEASE);
    return 0;
}

static void stop_rx_thread(int power_off_ven)
{
    pthread_t th;
    int join_it = 0;
    int close_sfd = -1;
    int close_dfd = -1;
    int wake_rfd = -1;
    int wake_wfd = -1;

    pthread_mutex_lock(&g_lock);
    __atomic_store_n(&g_running, 0, __ATOMIC_RELEASE);
    if (g_sock_fd >= 0) {
        (void)shutdown(g_sock_fd, SHUT_RDWR);
        close_sfd = g_sock_fd;
        g_sock_fd = -1;
    }
    if (g_dev_fd >= 0) {
        if (power_off_ven) {
            (void)ioctl(g_dev_fd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_OFF);
        }
        close_dfd = g_dev_fd;
        g_dev_fd = -1;
    }
    g_using_sidecar = 0;
    if (g_rx_wake_pipe[1] >= 0) {
        uint8_t b = 1U;
        ssize_t wr = write(g_rx_wake_pipe[1], &b, sizeof(b));
        (void)wr;
    }
    wake_rfd = g_rx_wake_pipe[0];
    wake_wfd = g_rx_wake_pipe[1];
    g_rx_wake_pipe[0] = -1;
    g_rx_wake_pipe[1] = -1;
    if (__atomic_load_n(&g_rx_thread_started, __ATOMIC_ACQUIRE)) {
        th = g_rx_thread;
        __atomic_store_n(&g_rx_thread_started, 0, __ATOMIC_RELEASE);
        if (pthread_equal(pthread_self(), th)) {
            /* Self-invoked from recovery callback inside rx_worker_main: detach instead of self-join. */
            (void)pthread_detach(th);
            join_it = 0;
        } else {
            join_it = 1;
        }
    }
    pthread_mutex_unlock(&g_lock);

    pthread_mutex_lock(&g_reply_lock);
    pthread_cond_broadcast(&g_reply_cv);
    pthread_mutex_unlock(&g_reply_lock);

    if (join_it) {
        pthread_join(th, NULL);
    }

    if (close_sfd >= 0 || close_dfd >= 0) {
        pthread_mutex_lock(&g_tx_lock);
        pthread_mutex_unlock(&g_tx_lock);
        if (close_sfd >= 0) close(close_sfd);
        if (close_dfd >= 0) close(close_dfd);
    }
    if (wake_rfd >= 0) close(wake_rfd);
    if (wake_wfd >= 0) close(wake_wfd);
}

/* BUG-NFC-3C: Strip active Reader Poll technologies (tech < 0x80) when screen is off,
 * leaving only passive Listen A/B/F (tech >= 0x80) for off-host eSE & HCE card emulation. */
static uint16_t filter_rf_discover_for_screen_off(const uint8_t *in_cmd, uint16_t in_len,
                                                  uint8_t *out_cmd, size_t out_cap)
{
    static const uint8_t kPassiveListenDef[10] = {
        0x21U, 0x03U, 0x07U, 0x03U,
        0x80U, 0x01U, 0x81U, 0x01U, 0x82U, 0x01U
    };
    if (in_len < 4U || in_cmd[0] != 0x21U || in_cmd[1] != 0x03U || out_cap < 16U) {
        return 0U;
    }
    uint8_t num_cfg = in_cmd[3];
    if ((size_t)4U + (size_t)num_cfg * 2U > in_len) {
        memcpy(out_cmd, kPassiveListenDef, sizeof(kPassiveListenDef));
        return (uint16_t)sizeof(kPassiveListenDef);
    }
    uint8_t kept = 0U;
    for (uint8_t i = 0U; i < num_cfg; ++i) {
        uint8_t tech = in_cmd[4U + i * 2U];
        uint8_t freq = in_cmd[5U + i * 2U];
        if ((tech & 0x80U) != 0U && 4U + (size_t)(kept + 1U) * 2U <= out_cap) {
            out_cmd[4U + kept * 2U] = tech;
            out_cmd[5U + kept * 2U] = (freq > 0U) ? freq : 1U;
            kept++;
        }
    }
    if (kept == 0U) {
        memcpy(out_cmd, kPassiveListenDef, sizeof(kPassiveListenDef));
        return (uint16_t)sizeof(kPassiveListenDef);
    }
    out_cmd[0] = 0x21U;
    out_cmd[1] = 0x03U;
    out_cmd[2] = (uint8_t)(1U + kept * 2U);
    out_cmd[3] = kept;
    return (uint16_t)(4U + kept * 2U);
}

static int64_t hdi_mono_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static int get_nfc_open_retry_budget_ms(void)
{
    const char *env = getenv("DIJUN_NFC_OPEN_RETRY_MS");
    if (env && env[0]) {
        int v = atoi(env);
        if (v < 0) v = 0;
        if (v > 15000) v = 15000;
        return v;
    }
#ifdef DIJUN_HOST_TEST_BUILD
    return 0;
#else
    struct timespec bts;
    memset(&bts, 0, sizeof(bts));
    if (clock_gettime(CLOCK_BOOTTIME, &bts) == 0 && bts.tv_sec < 180) {
        return 10000;
    }
    return 1000;
#endif
}

__attribute__((visibility("default")))
int phNxpNciHal_open(nfc_stack_callback_t *p_cback, nfc_stack_data_callback_t *p_data_cback)
{
    nfc_stack_callback_t cb = (nfc_stack_callback_t)p_cback;
    nfc_stack_data_callback_t dcb = (nfc_stack_data_callback_t)p_data_cback;

    (void)get_cached_hdi_chip_type();
    stop_rx_thread(0);

    pthread_mutex_lock(&g_lock);
    g_cback = cb;
    g_data_cback = dcb;
    __atomic_store_n(&g_screen_off_substate, 0, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_lock);

    const int budget_ms = get_nfc_open_retry_budget_ms();
    const int64_t start_ms = hdi_mono_ms();
    int open_err = ENOENT;
    int tries = 0;

    for (;;) {
        tries++;
        int sfd = connect_timeout_unix(get_sidecar_sock_path(), 250);
        if (sfd >= 0) {
            int32_t st = -1;
            if (send_sidecar_req(sfd, DIJUN_NFC_MSG_OPEN, 0, NULL, 0, &st) == 0 && st == 0) {
                pthread_mutex_lock(&g_lock);
                g_sock_fd = sfd;
                g_using_sidecar = 1;
                int rx_rc = start_rx_thread_locked();
                if (rx_rc != 0) {
                    g_sock_fd = -1;
                    g_using_sidecar = 0;
                }
                pthread_mutex_unlock(&g_lock);
                if (rx_rc != 0) {
                    close(sfd);
                    hdi_diag_log("hdi-build=%s open route=sidecar_rx_create_failed sock=%s tries=%d",
                                 NFC_HDI_TAG, get_sidecar_sock_path(), tries);
                    if (cb) cb(DIJUN_NFC_EVT_OPEN_CPLT, DIJUN_NFC_STATUS_FAILED);
                    return -1;
                }
                hdi_diag_log("hdi-build=%s open route=sidecar chip=%s sock=%s tries=%d status=0",
                             NFC_HDI_TAG, get_cached_hdi_chip_type(), get_sidecar_sock_path(), tries);
                if (cb) cb(DIJUN_NFC_EVT_OPEN_CPLT, DIJUN_NFC_STATUS_OK);
                return 0;
            }
            close(sfd);
        }

        int dfd = open(get_dev_node_path(), O_RDWR | O_CLOEXEC);
        if (dfd >= 0) {
            (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_OFF);
            usleep(10000);
            (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_ON);
            usleep(10000);
            (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_IOCTL_SET_PWR ? DIJUN_NFC_PWR_VEN_RESET : 5UL);
            usleep(10000);
            pthread_mutex_lock(&g_lock);
            g_dev_fd = dfd;
            g_using_sidecar = 0;
            int rx_rc = start_rx_thread_locked();
            if (rx_rc != 0) {
                g_dev_fd = -1;
            }
            pthread_mutex_unlock(&g_lock);
            if (rx_rc != 0) {
                (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_OFF);
                close(dfd);
                hdi_diag_log("hdi-build=%s open route=direct_rx_create_failed dev=%s tries=%d",
                             NFC_HDI_TAG, get_dev_node_path(), tries);
                if (cb) cb(DIJUN_NFC_EVT_OPEN_CPLT, DIJUN_NFC_STATUS_FAILED);
                return -1;
            }
            hdi_diag_log("hdi-build=%s open route=direct chip=%s dev=%s tries=%d status=0",
                         NFC_HDI_TAG, get_cached_hdi_chip_type(), get_dev_node_path(), tries);
            if (cb) cb(DIJUN_NFC_EVT_OPEN_CPLT, DIJUN_NFC_STATUS_OK);
            return 0;
        }
        open_err = errno;
        if (budget_ms <= 0 || (hdi_mono_ms() - start_ms) >= (int64_t)budget_ms) {
            break;
        }
        usleep(100000);
    }

    hdi_diag_log("hdi-build=%s open route=failed dev=%s errno=%d tries=%d",
                 NFC_HDI_TAG, get_dev_node_path(), open_err, tries);
    if (cb) cb(DIJUN_NFC_EVT_OPEN_CPLT, DIJUN_NFC_STATUS_FAILED);
    return -1;
}

__attribute__((visibility("default")))
int phNxpNciHal_MinOpen(void)
{
    (void)get_cached_hdi_chip_type();
    pthread_mutex_lock(&g_lock);
    if (g_sock_fd >= 0 || g_dev_fd >= 0) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    pthread_mutex_unlock(&g_lock);

    const int budget_ms = get_nfc_open_retry_budget_ms();
    const int64_t start_ms = hdi_mono_ms();

    for (;;) {
        int sfd = connect_timeout_unix(get_sidecar_sock_path(), 200);
        if (sfd >= 0) {
            int32_t st = -1;
            if (send_sidecar_req(sfd, DIJUN_NFC_MSG_MIN_OPEN, 0, NULL, 0, &st) == 0 && st == 0) {
                pthread_mutex_lock(&g_lock);
                if (g_sock_fd >= 0 || g_dev_fd >= 0) {
                    pthread_mutex_unlock(&g_lock);
                    close(sfd);
                    return 0;
                }
                g_sock_fd = sfd;
                g_using_sidecar = 1;
                pthread_mutex_unlock(&g_lock);
                return 0;
            }
            close(sfd);
        }
        int dfd = open(get_dev_node_path(), O_RDWR | O_CLOEXEC);
        if (dfd >= 0) {
            (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_ON);
            pthread_mutex_lock(&g_lock);
            if (g_sock_fd >= 0 || g_dev_fd >= 0) {
                pthread_mutex_unlock(&g_lock);
                close(dfd);
                return 0;
            }
            g_dev_fd = dfd;
            g_using_sidecar = 0;
            pthread_mutex_unlock(&g_lock);
            return 0;
        }
        if (budget_ms <= 0 || (hdi_mono_ms() - start_ms) >= (int64_t)budget_ms) {
            break;
        }
        usleep(100000);
    }
    return -1;
}

__attribute__((visibility("default")))
int phNxpNciHal_write(uint16_t data_len, const uint8_t *p_data)
{
    if (!p_data || data_len == 0U || data_len > DIJUN_NFC_MAX_PAYLOAD) {
        return -1;
    }

    uint8_t filtered[64];
    const uint8_t *send_ptr = p_data;
    uint16_t send_len = data_len;

    if (data_len >= 4U && p_data[0] == 0x20U && p_data[1] == 0x09U && p_data[2] == 0x01U) {
        uint8_t sub = p_data[3];
        __atomic_store_n(&g_screen_off_substate, (sub == 0x01U || sub == 0x03U) ? 1 : 0, __ATOMIC_RELEASE);
    } else if (__atomic_load_n(&g_screen_off_substate, __ATOMIC_ACQUIRE) != 0 &&
               data_len >= 4U && p_data[0] == 0x21U && p_data[1] == 0x03U) {
        uint16_t flen = filter_rf_discover_for_screen_off(p_data, data_len, filtered, sizeof(filtered));
        if (flen > 0U) {
            send_ptr = filtered;
            send_len = flen;
        }
    }

    pthread_mutex_lock(&g_lock);
    int using_sc = g_using_sidecar;
    int sfd = g_sock_fd;
    int dfd = g_dev_fd;
    pthread_mutex_unlock(&g_lock);

    if (using_sc && sfd >= 0) {
        int32_t st = -1;
        if (send_sidecar_req(sfd, DIJUN_NFC_MSG_WRITE, (int32_t)send_len, send_ptr, send_len, &st) == 0 && st >= 0) {
            return 0;
        }
        return -1;
    }
    if (dfd >= 0) {
        if (dijun_nci_is_kirin_sn110_rf_cfg(send_ptr, send_len)) {
            static uint8_t kSetCfgOkRsp[5] = { 0x40U, 0x02U, 0x02U, 0x00U, 0x00U };
            hdi_diag_log("blocked kirin sn110 rf cfg on direct fd len=%u", (unsigned)send_len);
            pthread_mutex_lock(&g_lock);
            nfc_stack_data_callback_t dcb = g_data_cback;
            pthread_mutex_unlock(&g_lock);
            if (dcb) dcb((uint16_t)sizeof(kSetCfgOkRsp), kSetCfgOkRsp);
            return 0;
        }
        ssize_t w = write_nci_dev_with_lpm_wakeup(dfd, send_ptr, send_len);
        return (w == (ssize_t)send_len) ? 0 : -1;
    }
    return -1;
}

__attribute__((visibility("default")))
int phNxpNciHal_core_initialized(uint16_t core_init_rsp_len, uint8_t *p_core_init_rsp_params)
{
    pthread_mutex_lock(&g_lock);
    int using_sc = g_using_sidecar;
    int sfd = g_sock_fd;
    nfc_stack_callback_t cb = g_cback;
    pthread_mutex_unlock(&g_lock);

    if (using_sc && sfd >= 0) {
        int32_t st = -1;
        uint32_t plen = (p_core_init_rsp_params && core_init_rsp_len <= DIJUN_NFC_MAX_PAYLOAD) ? core_init_rsp_len : 0U;
        if (send_sidecar_req(sfd, DIJUN_NFC_MSG_CORE_INITIALIZED, 0, p_core_init_rsp_params, plen, &st) == 0) {
            if (cb) cb(DIJUN_NFC_EVT_POST_INIT_CPLT, st == 0 ? DIJUN_NFC_STATUS_OK : DIJUN_NFC_STATUS_FAILED);
            return st;
        }
    }
    if (cb) cb(DIJUN_NFC_EVT_POST_INIT_CPLT, DIJUN_NFC_STATUS_OK);
    return 0;
}

__attribute__((visibility("default")))
int phNxpNciHal_pre_discover(void)
{
    pthread_mutex_lock(&g_lock);
    int using_sc = g_using_sidecar;
    int sfd = g_sock_fd;
    pthread_mutex_unlock(&g_lock);

    if (using_sc && sfd >= 0) {
        int32_t st = 0;
        (void)send_sidecar_req(sfd, DIJUN_NFC_MSG_PRE_DISCOVER, 0, NULL, 0, &st);
    }
    return 0;
}

__attribute__((visibility("default")))
int phNxpNciHal_close(int bShutdown)
{
    pthread_mutex_lock(&g_lock);
    nfc_stack_callback_t cb = g_cback;
    int using_sc = g_using_sidecar;
    int sfd = g_sock_fd;
    int dfd = g_dev_fd;
    pthread_mutex_unlock(&g_lock);

    if (using_sc && sfd >= 0) {
        int32_t st = 0;
        (void)send_sidecar_req(sfd, DIJUN_NFC_MSG_CLOSE, bShutdown, NULL, 0, &st);
    } else if (dfd >= 0 && bShutdown == 0) {
        static const uint8_t kSubOff[4] = { 0x20U, 0x09U, 0x01U, 0x03U };
        static const uint8_t kListenOnly[10] = {
            0x21U, 0x03U, 0x07U, 0x03U, 0x80U, 0x01U, 0x81U, 0x01U, 0x82U, 0x01U
        };
        (void)write_nci_dev_with_lpm_wakeup(dfd, kSubOff, sizeof(kSubOff));
        (void)write_nci_dev_with_lpm_wakeup(dfd, kListenOnly, sizeof(kListenOnly));
    }
    /* Only pull VEN=0 when bShutdown != 0 */
    stop_rx_thread(bShutdown != 0 ? 1 : 0);
    if (cb) cb(DIJUN_NFC_EVT_CLOSE_CPLT, DIJUN_NFC_STATUS_OK);
    return 0;
}

__attribute__((visibility("default")))
int phNxpNciHal_MinClose(void)
{
    pthread_mutex_lock(&g_lock);
    int using_sc = g_using_sidecar;
    int sfd = g_sock_fd;
    pthread_mutex_unlock(&g_lock);

    if (using_sc && sfd >= 0) {
        int32_t st = 0;
        (void)send_sidecar_req(sfd, DIJUN_NFC_MSG_MIN_CLOSE, 0, NULL, 0, &st);
    }
    stop_rx_thread(0);
    return 0;
}

__attribute__((visibility("default")))
int phNxpNciHal_control_granted(void)
{
    return 0;
}

__attribute__((visibility("default")))
int phNxpNciHal_power_cycle(void)
{
    pthread_mutex_lock(&g_lock);
    int using_sc = g_using_sidecar;
    int sfd = g_sock_fd;
    int dfd = g_dev_fd;
    pthread_mutex_unlock(&g_lock);

    if (using_sc && sfd >= 0) {
        int32_t st = -1;
        return send_sidecar_req(sfd, DIJUN_NFC_MSG_POWER_CYCLE, 0, NULL, 0, &st) == 0 ? st : -1;
    }
    if (dfd >= 0) {
        (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_OFF);
        usleep(10000);
        (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_ON);
        usleep(10000);
        (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_VEN_RESET);
        return 0;
    }
    return 0;
}

__attribute__((visibility("default")))
int phNxpNciHal_ioctl(long arg, void *p_data)
{
    (void)p_data;
    pthread_mutex_lock(&g_lock);
    int using_sc = g_using_sidecar;
    int sfd = g_sock_fd;
    int dfd = g_dev_fd;
    pthread_mutex_unlock(&g_lock);

    if (using_sc && sfd >= 0) {
        int32_t st = -1;
        if (send_sidecar_req(sfd, DIJUN_NFC_MSG_IOCTL, (int32_t)arg, NULL, 0U, &st) == 0) {
            return (st >= 0) ? 0 : -1;
        }
        return -1;
    }
    if (dfd >= 0) {
        if (arg >= 1 && arg <= 8) {
            return (ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, (unsigned long)arg) == 0) ? 0 : -1;
        }
        return 0;
    }
    if (arg >= 0x10) {
        return 0;
    }
    return -1;
}

__attribute__((visibility("default")))
void phNxpNciHal_getVendorConfig_1_2(void *p_config)
{
    if (!p_config) return;
    (void)get_cached_hdi_chip_type();
    struct ohos_nfc_vendor_config_1_1 *cfg = (struct ohos_nfc_vendor_config_1_1 *)p_config;
    const char *ese_sock = getenv("DIJUN_ESE_SOCK");
    if (!ese_sock || !*ese_sock) ese_sock = DIJUN_ESE_SIDECAR_SOCK;
    int ese_avail = (access(ese_sock, F_OK) == 0 || access(DIJUN_ESE_DEV_NODE, F_OK) == 0) ? 1 : 0;

    cfg->defaultIsoDepRoute          = NCI_NFCEE_ID_DH;
    cfg->defaultRoute                = NCI_NFCEE_ID_DH;
    cfg->defaultOffHostRoute         = ese_avail ? NCI_NFCEE_ID_ESE : NCI_NFCEE_ID_DH;
    cfg->defaultOffHostRouteFelica   = ese_avail ? NCI_NFCEE_ID_ESE : NCI_NFCEE_ID_DH;
    cfg->defaultSystemCodeRoute      = NCI_NFCEE_ID_DH;
    cfg->defaultSystemCodePowerState = ese_avail ? NCI_PWR_STATE_OFFHOST_ALL : NCI_PWR_STATE_FULL_HCE;
    cfg->offHostSimPipeIds           = 0x00U;
    cfg->offHostEsaPipeIds           = ese_avail ? 0x16U : 0x00U;
    cfg->isoDepMaxTransceiveLength[0] = 1U;
    cfg->hostWhiteListValid          = 0x01U;
    cfg->presenceCheckAlgorithm      = 0x02U;
    cfg->defaultIsoDepRouteExt       = NCI_NFCEE_ID_DH;
}

__attribute__((visibility("default")))
int phNxpNciHal_do_factory_reset(void)
{
    pthread_mutex_lock(&g_lock);
    int using_sc = g_using_sidecar;
    int sfd = g_sock_fd;
    pthread_mutex_unlock(&g_lock);

    if (using_sc && sfd >= 0) {
        int32_t st = 0;
        (void)send_sidecar_req(sfd, DIJUN_NFC_MSG_FACTORY_RESET, 0, NULL, 0, &st);
    }
    return 0;
}

__attribute__((visibility("default")))
int phNxpNciHal_configDiscShutdown(void)
{
    __atomic_store_n(&g_screen_off_substate, 1, __ATOMIC_RELEASE);
    pthread_mutex_lock(&g_lock);
    int using_sc = g_using_sidecar;
    int sfd = g_sock_fd;
    int dfd = g_dev_fd;
    pthread_mutex_unlock(&g_lock);

    if (using_sc && sfd >= 0) {
        int32_t st = 0;
        (void)send_sidecar_req(sfd, DIJUN_NFC_MSG_DISC_SHUTDOWN, 0, NULL, 0, &st);
    } else if (dfd >= 0) {
        static const uint8_t kSubOff[4] = { 0x20U, 0x09U, 0x01U, 0x03U };
        static const uint8_t kListenOnly[10] = {
            0x21U, 0x03U, 0x07U, 0x03U, 0x80U, 0x01U, 0x81U, 0x01U, 0x82U, 0x01U
        };
        (void)write_nci_dev_with_lpm_wakeup(dfd, kSubOff, sizeof(kSubOff));
        (void)write_nci_dev_with_lpm_wakeup(dfd, kListenOnly, sizeof(kListenOnly));
    }
    return 0;
}
