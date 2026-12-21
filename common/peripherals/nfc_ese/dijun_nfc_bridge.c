/* SPDX-License-Identifier: Apache-2.0
 * dijun_nfc_bridge.c - Bionic Sidecar NXP SN220U Exclusive Hardware Owner
 * (/vendor/bin/dijun_nfc_bridge)
 *
 * Hardware Single-Channel & Screen-Off CE Closure:
 *   1. BUG-NFC-3A: Sole persistent owner of /dev/nxp-nci across client reconnects
 *      and concurrent eSE power proxy calls (DIJUN_NFC_MSG_ESE_POWER_CTL).
 *      If kernel nfc_dev_flush() causes read() == 0 while running, treats it as a
 *      spurious wakeup (2ms backoff + continue), NEVER killing hw_rx_thread!
 *   2. LPM Wakeup Retry: write_nci_with_lpm_wakeup retries EREMOTEIO(-121)/ENXIO/EIO
 *      up to 5x (2ms..8ms) matching NXP phTmlNfc autonomous standby wakeup timing.
 *   3. BUG-NFC-3C: Preserves VEN=1 on client disconnect / MIN_CLOSE / DISC_SHUTDOWN /
 *      CLOSE(bShutdown==0), issuing NCI 2.0 CORE_SET_POWER_SUB_STATE_CMD (20 09 01 03)
 *      + passive Listen-only RF_DISCOVER_CMD (21 03 07 03 80 01 81 01 82 01) so
 *      screen-off transit/access card emulation stays alive without active Reader Poll!
 *      VEN=0 is ONLY asserted on explicit CLOSE(bShutdown!=0) or daemon shutdown.
 *   4. Cached sn220u chip detection (zero log storm) + BH13 pure blocking poll(-1).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "dijun_nfc_hce_proto.h"
#include "dijun_sn220u_rf_cfg_byof.h"
#include "nfc_hce_engine.h"

#define UID_ROOT                0U
#define NFC_BRIDGE_TAG          "mod10-b1-nfc-sn220u-pll38m4-20261205"
#define NFC_DIAG_CAP_BYTES      (128 * 1024)
#define NFC_DIAG_ROTATE_BYTES   (96 * 1024)
#define NFC_DIAG_INIT_BURST     16U
#define NFC_DIAG_SUMMARY_FRAMES 500ULL
#define NFC_DIAG_SUMMARY_SEC    60LL
#define NFC_ACCESS_CONF_DEF     "/data/vendor/dijun/nfc_access_cards.conf"
#define NFC_MAX_CLIENTS         8U
#define NFC_SOCK_READ_TIMEOUT_MS   1000
#define NFC_SOCK_WRITE_TIMEOUT_MS  500
#define NFC_EOF_BACKOFF_MIN_MS     2U
#define NFC_EOF_BACKOFF_MAX_MS     250U
#define NFC_ERR_BACKOFF_MIN_MS     5U
#define NFC_ERR_BACKOFF_MAX_MS     250U
#define NFC_PLL_REARM_MIN_MS       2000LL
#define NFC_PLL_REARM_MAX_MS       60000LL
#define NFC_PLL_REARM_WINDOW_MS    60000LL
#define NFC_PLL_REARM_WINDOW_MAX   5U
#define NFC_PLL_STABLE_RESET_MS    5000LL
#define NFC_PLL_PENDING_RSP_MAX    4U
#define NFC_PLL_PENDING_RSP_TTL_MS 1500LL

struct bridge_cfg {
    const char *sock_path;
    const char *dev_path;
    const char *ready_file;
    const char *diag_log;
    const char *metrics_out;
    int mock_mode;
    int once_mode;
    int auto_hce_prediscover;
    uid_t extra_uid;
    int has_extra_uid;
};

static sig_atomic_t g_stop = 0;
static int g_stop_wfd = -1;
static pthread_mutex_t g_diag_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_diag_capped = 0;

struct nfc_diag_rate_state {
    uint64_t total_frames;
    uint64_t burst_logged;
    uint64_t suppressed;
    int64_t  last_summary_sec;
    int64_t  last_emit_sec;
    uint8_t  last_h0;
    uint8_t  last_h1;
    uint8_t  last_h2;
    uint8_t  last_b3;
    uint8_t  last_rf_mode;
    int      has_last;
};

static struct nfc_diag_rate_state g_rx_diag_rate;
static struct nfc_diag_rate_state g_tx_diag_rate;

static pthread_once_t g_chip_once = PTHREAD_ONCE_INIT;
static char g_cached_chip_type[16] = "sn220u";

static int64_t nfc_boot_now_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) {
        (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void nfc_pending_rsp_purge_expired_locked(uint32_t *cnt, int64_t *ts, int64_t now_ms)
{
    if (*ts > 0LL && now_ms >= *ts && (now_ms - *ts) > NFC_PLL_PENDING_RSP_TTL_MS) {
        *cnt = 0U;
        *ts = 0LL;
    }
}

static void nfc_pending_rsp_add_locked(uint32_t *cnt, int64_t *ts, int64_t now_ms)
{
    nfc_pending_rsp_purge_expired_locked(cnt, ts, now_ms);
    if (*cnt < NFC_PLL_PENDING_RSP_MAX) {
        (*cnt)++;
        *ts = now_ms;
    }
}

static bool nfc_path_is_canonical_safe(const char *path)
{
    if (!path || path[0] != '/') return false;
    for (const char *p = path; *p != '\0'; ++p) {
        if (p[0] == '/' && p[1] == '/') return false;
        if (p[0] == '/') {
            const char *seg = p + 1;
            if (seg[0] == '\0') return false;
            if (seg[0] == '.' && (seg[1] == '\0' || seg[1] == '/')) return false;
            if (seg[0] == '.' && seg[1] == '.' && (seg[2] == '\0' || seg[2] == '/')) return false;
        }
    }
    return true;
}

static int nfc_open_reg_nofollow(const char *path, int flags, mode_t mode)
{
    if (!nfc_path_is_canonical_safe(path)) {
        errno = EINVAL;
        return -1;
    }
    int fd = open(path, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        errno = err;
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    return fd;
}

static void detect_nfc_chip_once(void)
{
    const char *p = getenv("DIJUN_NFC_CHIP_SYSFS");
    if (!p || !p[0]) p = "/sys/nfc/nfc_chip_type";
    int fd = nfc_path_is_canonical_safe(p) ? open(p, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC) : -1;
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) != 0 || S_ISFIFO(st.st_mode) || S_ISDIR(st.st_mode) || S_ISSOCK(st.st_mode)) {
            close(fd);
            fd = -1;
        }
    }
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
                snprintf(g_cached_chip_type, sizeof(g_cached_chip_type), "%s", buf);
                return;
            }
        }
    }
    snprintf(g_cached_chip_type, sizeof(g_cached_chip_type), "sn220u");
}

static const char *get_cached_nfc_chip_type(void)
{
    (void)pthread_once(&g_chip_once, detect_nfc_chip_once);
    return g_cached_chip_type;
}

static inline int is_stopped(void)
{
    return __atomic_load_n(&g_stop, __ATOMIC_ACQUIRE) != 0;
}

static void nfc_diag_reset_rates(void)
{
    pthread_mutex_lock(&g_diag_mu);
    memset(&g_rx_diag_rate, 0, sizeof(g_rx_diag_rate));
    memset(&g_tx_diag_rate, 0, sizeof(g_tx_diag_rate));
    g_diag_capped = 0;
    pthread_mutex_unlock(&g_diag_mu);
}

static void nfc_diag_prepare_startup(const struct bridge_cfg *cfg)
{
    const char *path = (cfg && cfg->diag_log && cfg->diag_log[0]) ? cfg->diag_log : "/data/vendor/nfc_bridge_diag.log";
    pthread_mutex_lock(&g_diag_mu);
    g_diag_capped = 0;
    memset(&g_rx_diag_rate, 0, sizeof(g_rx_diag_rate));
    memset(&g_tx_diag_rate, 0, sizeof(g_tx_diag_rate));
    int fd = nfc_open_reg_nofollow(path, O_WRONLY, 0644);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && st.st_size >= NFC_DIAG_ROTATE_BYTES) {
            if (ftruncate(fd, 0) == 0) {
                struct timespec ts;
                memset(&ts, 0, sizeof(ts));
                (void)clock_gettime(CLOCK_BOOTTIME, &ts);
                char hdr[160];
                int n = snprintf(hdr, sizeof(hdr),
                                 "[%lld.%06ld] [nfc-bridge] rotated_diag prev_bytes=%lld cap=%d\n",
                                 (long long)ts.tv_sec, (long)(ts.tv_nsec / 1000L),
                                 (long long)st.st_size, NFC_DIAG_CAP_BYTES);
                if (n > 0) {
                    (void)write(fd, hdr, (size_t)n);
                }
            }
        }
        close(fd);
    }
    pthread_mutex_unlock(&g_diag_mu);
}

static int nfc_nci_is_key_lifecycle_frame(uint8_t h0, uint8_t h1)
{
    /* Always treat CORE_RESET/INIT/POWER_SUB_STATE/ERROR and RF_DISCOVER/ACTIVATED/DEACTIVATE
     * as key lifecycle frames; suppress noisy NCI Data (MT==0), CONN_CREDITS (60 06),
     * and repetitive RF_FIELD_INFO (61 07) under normal polling. */
    if ((h0 == 0x20U || h0 == 0x40U || h0 == 0x60U) &&
        (h1 == 0x00U || h1 == 0x01U || h1 == 0x09U || h1 == 0x07U || h1 == 0x08U)) {
        return 1;
    }
    if ((h0 == 0x21U || h0 == 0x41U || h0 == 0x61U) &&
        (h1 == 0x03U || h1 == 0x05U || h1 == 0x06U)) {
        return 1;
    }
    return 0;
}

static void nfc_diag_write_locked(const struct bridge_cfg *cfg, const char *line_body)
{
    const char *path = (cfg && cfg->diag_log && cfg->diag_log[0]) ? cfg->diag_log : "/data/vendor/nfc_bridge_diag.log";
    if (g_diag_capped) {
        return;
    }
    int fd = nfc_open_reg_nofollow(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) {
        return;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size >= NFC_DIAG_CAP_BYTES) {
        static const char cap[] = "[nfc-bridge] capped=1 (128KiB limit reached)\n";
        (void)write(fd, cap, sizeof(cap) - 1U);
        g_diag_capped = 1;
        close(fd);
        return;
    }
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_BOOTTIME, &ts);
    char buf[384];
    int n = snprintf(buf, sizeof(buf), "[%lld.%06ld] %s\n",
                     (long long)ts.tv_sec, (long)(ts.tv_nsec / 1000L), line_body);
    if (n > 0) {
        size_t wr = (size_t)n < sizeof(buf) ? (size_t)n : (sizeof(buf) - 1U);
        (void)write(fd, buf, wr);
    }
    close(fd);
}

static void nfc_diag_log(const struct bridge_cfg *cfg, const char *fmt, ...)
{
    char body[320];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);
    pthread_mutex_lock(&g_diag_mu);
    nfc_diag_write_locked(cfg, body);
    pthread_mutex_unlock(&g_diag_mu);
}

static void nfc_diag_log_rx_frame(const struct bridge_cfg *cfg, size_t frame_len,
                                  uint8_t h0, uint8_t h1, uint8_t h2, uint8_t b3, uint8_t rf_mode)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_BOOTTIME, &ts);
    int64_t now_s = (int64_t)ts.tv_sec;

    pthread_mutex_lock(&g_diag_mu);
    struct nfc_diag_rate_state *rs = &g_rx_diag_rate;
    rs->total_frames++;
    int rf_changed = (!rs->has_last || rs->last_rf_mode != rf_mode);
    int same_sig = (rs->has_last && rs->last_h0 == h0 && rs->last_h1 == h1 &&
                    rs->last_h2 == h2 && rs->last_b3 == b3 && rs->last_rf_mode == rf_mode);
    int key_frame = nfc_nci_is_key_lifecycle_frame(h0, h1);
    int emit = 0;

    if (rs->burst_logged < NFC_DIAG_INIT_BURST) {
        rs->burst_logged++;
        emit = 1;
    } else if (rf_changed) {
        emit = 1;
    } else if (key_frame && (!same_sig || (now_s - rs->last_emit_sec) >= 5LL)) {
        emit = 1;
    }

    if (emit) {
        char body[320];
        if (rs->suppressed > 0ULL) {
            snprintf(body, sizeof(body),
                     "rx len=%zu hdr=%02x%02x%02x b3=%02x rf_mode=%u (suppressed=%llu total=%llu)",
                     frame_len, h0, h1, h2, b3, (unsigned)rf_mode,
                     (unsigned long long)rs->suppressed, (unsigned long long)rs->total_frames);
            rs->suppressed = 0ULL;
            rs->last_summary_sec = now_s;
        } else {
            snprintf(body, sizeof(body), "rx len=%zu hdr=%02x%02x%02x b3=%02x rf_mode=%u",
                     frame_len, h0, h1, h2, b3, (unsigned)rf_mode);
        }
        rs->last_emit_sec = now_s;
        nfc_diag_write_locked(cfg, body);
    } else {
        rs->suppressed++;
        if (rs->suppressed >= NFC_DIAG_SUMMARY_FRAMES ||
            (rs->last_summary_sec == 0LL ? 0 : (now_s - rs->last_summary_sec) >= NFC_DIAG_SUMMARY_SEC)) {
            char body[320];
            snprintf(body, sizeof(body),
                     "rx_summary suppressed=%llu total=%llu last_hdr=%02x%02x%02x b3=%02x rf_mode=%u",
                     (unsigned long long)rs->suppressed, (unsigned long long)rs->total_frames,
                     h0, h1, h2, b3, (unsigned)rf_mode);
            rs->suppressed = 0ULL;
            rs->last_summary_sec = now_s;
            rs->last_emit_sec = now_s;
            nfc_diag_write_locked(cfg, body);
        } else if (rs->last_summary_sec == 0LL) {
            rs->last_summary_sec = now_s;
        }
    }
    rs->last_h0 = h0;
    rs->last_h1 = h1;
    rs->last_h2 = h2;
    rs->last_b3 = b3;
    rs->last_rf_mode = rf_mode;
    rs->has_last = 1;
    pthread_mutex_unlock(&g_diag_mu);
}

static void nfc_diag_log_tx_frame(const struct bridge_cfg *cfg, uint32_t len,
                                  ssize_t w, int werr, uint8_t h0, uint8_t h1, uint8_t h2, int rc)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    (void)clock_gettime(CLOCK_BOOTTIME, &ts);
    int64_t now_s = (int64_t)ts.tv_sec;

    pthread_mutex_lock(&g_diag_mu);
    struct nfc_diag_rate_state *ts_st = &g_tx_diag_rate;
    ts_st->total_frames++;
    int is_err = (rc != 0 || werr != 0 || w != (ssize_t)len);
    int same_sig = (ts_st->has_last && ts_st->last_h0 == h0 && ts_st->last_h1 == h1 && ts_st->last_h2 == h2);
    int key_frame = nfc_nci_is_key_lifecycle_frame(h0, h1);
    int emit = 0;

    if (is_err) {
        emit = 1;
    } else if (ts_st->burst_logged < NFC_DIAG_INIT_BURST) {
        ts_st->burst_logged++;
        emit = 1;
    } else if (key_frame && (!same_sig || (now_s - ts_st->last_emit_sec) >= 5LL)) {
        emit = 1;
    }

    if (emit) {
        char body[320];
        if (ts_st->suppressed > 0ULL) {
            snprintf(body, sizeof(body),
                     "tx dev len=%u w=%zd errno=%d hdr=%02x%02x%02x rc=%d (suppressed=%llu total=%llu)",
                     len, w, werr, h0, h1, h2, rc,
                     (unsigned long long)ts_st->suppressed, (unsigned long long)ts_st->total_frames);
            ts_st->suppressed = 0ULL;
            ts_st->last_summary_sec = now_s;
        } else {
            snprintf(body, sizeof(body), "tx dev len=%u w=%zd errno=%d hdr=%02x%02x%02x rc=%d",
                     len, w, werr, h0, h1, h2, rc);
        }
        ts_st->last_emit_sec = now_s;
        nfc_diag_write_locked(cfg, body);
    } else {
        ts_st->suppressed++;
        if (ts_st->suppressed >= NFC_DIAG_SUMMARY_FRAMES ||
            (ts_st->last_summary_sec == 0LL ? 0 : (now_s - ts_st->last_summary_sec) >= NFC_DIAG_SUMMARY_SEC)) {
            char body[320];
            snprintf(body, sizeof(body),
                     "tx_summary suppressed=%llu total=%llu last_hdr=%02x%02x%02x rc=%d",
                     (unsigned long long)ts_st->suppressed, (unsigned long long)ts_st->total_frames,
                     h0, h1, h2, rc);
            ts_st->suppressed = 0ULL;
            ts_st->last_summary_sec = now_s;
            ts_st->last_emit_sec = now_s;
            nfc_diag_write_locked(cfg, body);
        } else if (ts_st->last_summary_sec == 0LL) {
            ts_st->last_summary_sec = now_s;
        }
    }
    ts_st->last_h0 = h0;
    ts_st->last_h1 = h1;
    ts_st->last_h2 = h2;
    ts_st->has_last = 1;
    pthread_mutex_unlock(&g_diag_mu);
}

static void on_sig(int sig)
{
    (void)sig;
    __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
    if (g_stop_wfd >= 0) {
        uint8_t b = 1U;
        ssize_t w = write(g_stop_wfd, &b, 1U);
        (void)w;
    }
}

static void on_sigusr1(int sig)
{
    (void)sig;
}

static int ensure_parent_dir(const char *path)
{
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", path);
    char *slash = strrchr(tmp, '/');
    if (!slash) return 0;
    *slash = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
    return 0;
}

static int write_full_timeout(int fd, const void *buf, size_t len, int timeout_ms)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    int64_t deadline = nfc_boot_now_ms() + (int64_t)timeout_ms;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n == 0) return -1;
        int err = errno;
        if (err == EINTR) continue;
        if (err != EAGAIN && err != EWOULDBLOCK) return -1;
        int64_t rem = deadline - nfc_boot_now_ms();
        if (rem <= 0 || is_stopped()) return -1;
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int pr = poll(&pfd, 1, (int)rem);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return -1;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
    }
    return 0;
}

static int read_full_timeout(int fd, void *buf, size_t len, int timeout_ms)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    int64_t deadline = nfc_boot_now_ms() + (int64_t)timeout_ms;
    while (off < len) {
        ssize_t n = recv(fd, p + off, len - off, MSG_DONTWAIT);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n == 0) return -1;
        int err = errno;
        if (err == EINTR) continue;
        if (err != EAGAIN && err != EWOULDBLOCK) return -1;
        int64_t rem = deadline - nfc_boot_now_ms();
        if (rem <= 0 || is_stopped()) return -1;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, (int)rem);
        if (pr <= 0) {
            if (pr < 0 && errno == EINTR) continue;
            return -1;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) return -1;
        if ((pfd.revents & POLLHUP) != 0 && (pfd.revents & POLLIN) == 0) return -1;
    }
    return 0;
}

static int write_full(int fd, const void *buf, size_t len)
{
    return write_full_timeout(fd, buf, len, NFC_SOCK_WRITE_TIMEOUT_MS);
}

static int read_full(int fd, void *buf, size_t len)
{
    return read_full_timeout(fd, buf, len, NFC_SOCK_READ_TIMEOUT_MS);
}

/* NXP SN220U I2C autonomous LPM standby wakeup retry (matches OS4 phTmlNfc) */
static ssize_t write_nci_with_lpm_wakeup(int dfd, const uint8_t *buf, size_t len, int *out_errno)
{
    static const useconds_t kBackoffUs[5] = { 2000U, 3000U, 4000U, 6000U, 8000U };
    if (out_errno) *out_errno = 0;
    for (int attempt = 0; attempt <= 5; ++attempt) {
        ssize_t w = write(dfd, buf, len);
        if (w == (ssize_t)len) {
            if (out_errno) *out_errno = 0;
            return w;
        }
        int err = (w < 0) ? errno : EIO;
        if (out_errno) *out_errno = err;
        if (err == EINTR) {
            if (is_stopped()) return -1;
            continue;
        }
        if ((err == EREMOTEIO || err == ENXIO || err == EIO || err == ETIMEDOUT) && attempt < 5) {
            usleep(kBackoffUs[attempt]);
            continue;
        }
        return -1;
    }
    return -1;
}

struct nfc_pll_guard_state {
    int64_t  last_rearm_ms;
    int64_t  last_6121_ms;
    int64_t  backoff_ms;
    int64_t  window_start_ms;
    uint32_t window_rearms;
    uint32_t total_rearms;
    uint32_t suppressed_rearms;
    int      circuit_open_logged;
};

static void nfc_pll_guard_reset(struct nfc_pll_guard_state *pg)
{
    if (!pg) return;
    pg->last_rearm_ms = 0LL;
    pg->last_6121_ms = 0LL;
    pg->backoff_ms = NFC_PLL_REARM_MIN_MS;
    pg->window_start_ms = 0LL;
    pg->window_rearms = 0U;
    pg->circuit_open_logged = 0;
}

static bool nfc_pll_guard_can_reset_on_healthy(const struct nfc_pll_guard_state *pg,
                                               int64_t now_ms)
{
    if (!pg) return false;
    if (pg->last_rearm_ms == 0LL && pg->last_6121_ms == 0LL) return false;
    if (pg->last_rearm_ms != 0LL &&
        (now_ms < pg->last_rearm_ms || (now_ms - pg->last_rearm_ms) < NFC_PLL_STABLE_RESET_MS)) {
        return false;
    }
    if (pg->last_6121_ms != 0LL &&
        (now_ms < pg->last_6121_ms || (now_ms - pg->last_6121_ms) < NFC_PLL_STABLE_RESET_MS)) {
        return false;
    }
    return true;
}

/* Exponential backoff (2s -> 4s -> 8s -> 16s -> 32s -> 60s) + 60s sliding-window
 * cap (max 5 rearms/60s: 0s, 2s, 6s, 14s, 30s -> #6 inside 60s trips breaker) so
 * persistent 0x61 0x21 RF PLL unlock storms cannot spin I2C/CPU or block #10B sleep. */
static bool nfc_pll_guard_should_rearm(struct nfc_pll_guard_state *pg, int64_t now_ms,
                                       bool *out_just_opened_circuit)
{
    if (out_just_opened_circuit) *out_just_opened_circuit = false;
    if (!pg) return false;
    int64_t stamp = (now_ms > 0LL) ? now_ms : 1LL;
    /* Record EVERY 0x61 0x21 (including suppressed) so delayed unrelated NTFs during
     * an ongoing storm cannot prematurely reset backoff or the 60s circuit breaker. */
    pg->last_6121_ms = stamp;
    if (pg->backoff_ms < NFC_PLL_REARM_MIN_MS) {
        pg->backoff_ms = NFC_PLL_REARM_MIN_MS;
    }
    if (pg->window_start_ms == 0LL || now_ms < pg->window_start_ms ||
        (now_ms - pg->window_start_ms) >= NFC_PLL_REARM_WINDOW_MS) {
        pg->window_start_ms = stamp;
        pg->window_rearms = 0U;
        pg->circuit_open_logged = 0;
    }
    if (pg->window_rearms >= NFC_PLL_REARM_WINDOW_MAX) {
        pg->suppressed_rearms++;
        if (!pg->circuit_open_logged) {
            pg->circuit_open_logged = 1;
            if (out_just_opened_circuit) *out_just_opened_circuit = true;
        }
        return false;
    }
    bool first_rearm = (pg->last_rearm_ms == 0LL);
    if (!first_rearm && now_ms >= pg->last_rearm_ms &&
        (now_ms - pg->last_rearm_ms) < pg->backoff_ms) {
        pg->suppressed_rearms++;
        return false;
    }
    pg->last_rearm_ms = stamp;
    pg->window_rearms++;
    pg->total_rearms++;
    if (first_rearm) {
        pg->backoff_ms = NFC_PLL_REARM_MIN_MS;
    } else if (pg->backoff_ms < NFC_PLL_REARM_MAX_MS) {
        int64_t doubled = pg->backoff_ms * 2LL;
        pg->backoff_ms = (doubled > NFC_PLL_REARM_MAX_MS) ? NFC_PLL_REARM_MAX_MS : doubled;
    }
    return true;
}

static unsigned int nfc_next_backoff_ms(unsigned int cur_ms, unsigned int min_ms, unsigned int max_ms)
{
    if (cur_ms < min_ms) return min_ms;
    if (cur_ms >= max_ms) return max_ms;
    unsigned int nxt = cur_ms * 2U;
    return (nxt > max_ms) ? max_ms : nxt;
}

struct nfc_hw_owner {
    const struct bridge_cfg *cfg;
    int dev_fd;
    int hw_present;
    int ven_powered;
    int screen_off_lpm;
    int mock_mode;
    int running;
    int rx_exited;
    int rx_started;
    pthread_t rx_tid;
    int nci_cli_fd;
    pthread_mutex_t cli_tx_lock;
    pthread_mutex_t dev_tx_lock;
    pthread_mutex_t state_lock;
    pthread_mutex_t post_init_mu;
    pthread_cond_t  post_init_cv;
    int             post_init_cv_mono;
    int             in_post_init;
    int             post_init_rsp_ready;
    uint8_t         post_init_rsp_gid_oid[2];
    uint8_t         post_init_rsp_status;
    uint32_t        post_init_applied_count;
    uint32_t        sn110_blocked_count;
    uint32_t        rf_ntf_6121_count;
    uint32_t        pending_internal_set_cfg_rsp;
    int64_t         pending_rsp_set_ms;
    int             managed_route_busy;
    int             in_managed_route_cmd;
    int             managed_rsp_ready;
    uint8_t         managed_expect_h0;
    uint8_t         managed_expect_h1;
    uint8_t         managed_rsp_buf[64];
    size_t          managed_rsp_len;
    uint32_t        pending_internal_route_rsp;
    int64_t         pending_route_rsp_set_ms;
    uint32_t        pending_internal_deact_rsp;
    int64_t         pending_deact_rsp_set_ms;
    uint32_t        pending_internal_disc_rsp;
    int64_t         pending_disc_rsp_set_ms;
    uint32_t        managed_route_ok_count;
    uint32_t        managed_route_shield_4101_count;
    uint32_t        managed_route_shield_4106_count;
    uint32_t        managed_route_shield_4103_count;
    int             has_saved_discover_cmd;
    uint16_t        saved_discover_len;
    uint8_t         saved_discover_cmd[258];
    struct nfc_pll_guard_state pll_guard;
    uint32_t spurious_eof_count;
    struct dijun_nfc_hce_state hce;
};

static ssize_t write_hw_nci_serialized(struct nfc_hw_owner *hw, int dfd,
                                       const uint8_t *buf, size_t len, int *out_errno)
{
    if (!hw || dfd < 0 || !buf || len == 0U) {
        if (out_errno) *out_errno = EINVAL;
        return -1;
    }
    pthread_mutex_lock(&hw->dev_tx_lock);
    ssize_t w = write_nci_with_lpm_wakeup(dfd, buf, len, out_errno);
    pthread_mutex_unlock(&hw->dev_tx_lock);
    return w;
}

static void nfc_sleep_interruptible_ms(struct nfc_hw_owner *hw, unsigned int ms)
{
    unsigned int left = ms;
    while (left > 0U && !is_stopped() &&
           (!hw || __atomic_load_n(&hw->running, __ATOMIC_ACQUIRE))) {
        unsigned int slice = (left > 20U) ? 20U : left;
        usleep((useconds_t)slice * 1000U);
        left -= slice;
    }
}

static int send_pkt_fd(pthread_mutex_t *tx_mu, int cli_fd, uint16_t type,
                       int32_t arg0, uint32_t seq, const void *payload, uint32_t plen)
{
    if (cli_fd < 0) return -1;
    struct dijun_nfc_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = DIJUN_NFC_MAGIC;
    hdr.type = type;
    hdr.arg0 = arg0;
    hdr.seq = seq;
    hdr.payload_len = plen;

    if (tx_mu) pthread_mutex_lock(tx_mu);
    int rc = write_full(cli_fd, &hdr, sizeof(hdr));
    if (rc == 0 && plen > 0U && payload) {
        rc = write_full(cli_fd, payload, plen);
    }
    if (tx_mu) pthread_mutex_unlock(tx_mu);
    return rc;
}

static int send_async_to_nci_client(struct nfc_hw_owner *hw, uint16_t type,
                                    const void *payload, uint32_t plen)
{
    pthread_mutex_lock(&hw->cli_tx_lock);
    int cfd = hw->nci_cli_fd;
    int rc = -1;
    if (cfd >= 0) {
        struct dijun_nfc_hdr hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = DIJUN_NFC_MAGIC;
        hdr.type = type;
        hdr.payload_len = plen;
        rc = write_full(cfd, &hdr, sizeof(hdr));
        if (rc == 0 && plen > 0U && payload) {
            rc = write_full(cfd, payload, plen);
        }
    }
    pthread_mutex_unlock(&hw->cli_tx_lock);
    return rc;
}

/* BUG-NFC-3A: If kernel nfc_dev_flush() sets release_read=true and read() returns 0
 * while hw->running == 1, retry with bounded exponential backoff (2ms..250ms) so
 * transient flushes recover immediately without 500 Hz spin drain blocking deep sleep. */
static int read_exact_hw(int fd, uint8_t *dst, size_t len, struct nfc_hw_owner *hw)
{
    size_t off = 0U;
    unsigned int backoff_ms = 0U;
    while (off < len) {
        if (!__atomic_load_n(&hw->running, __ATOMIC_ACQUIRE) || is_stopped()) return -1;
        ssize_t n = read(fd, dst + off, len - off);
        if (n > 0) {
            off += (size_t)n;
            backoff_ms = 0U;
        } else if (n == 0) {
            if (!__atomic_load_n(&hw->running, __ATOMIC_ACQUIRE) || is_stopped()) return -1;
            __atomic_fetch_add(&hw->spurious_eof_count, 1U, __ATOMIC_RELAXED);
            backoff_ms = nfc_next_backoff_ms(backoff_ms, NFC_EOF_BACKOFF_MIN_MS, NFC_EOF_BACKOFF_MAX_MS);
            nfc_sleep_interruptible_ms(hw, backoff_ms);
            continue;
        } else {
            int err = errno;
            if (err == EINTR) {
                if (!__atomic_load_n(&hw->running, __ATOMIC_ACQUIRE) || is_stopped()) return -1;
                continue;
            }
            if (err == EAGAIN || err == EWOULDBLOCK) {
                if (!__atomic_load_n(&hw->running, __ATOMIC_ACQUIRE) || is_stopped()) return -1;
                backoff_ms = nfc_next_backoff_ms(backoff_ms, NFC_EOF_BACKOFF_MIN_MS, NFC_EOF_BACKOFF_MAX_MS);
                nfc_sleep_interruptible_ms(hw, backoff_ms);
                continue;
            }
            return -1;
        }
    }
    return 0;
}

static int read_nci_frame_exact(int dfd, uint8_t *frame, size_t cap,
                                size_t *out_len, struct nfc_hw_owner *hw)
{
    if (cap < 3U || !out_len) return -1;
    uint8_t hdr[3] = {0xFFU, 0xFFU, 0xFFU};
    if (read_exact_hw(dfd, hdr, 3U, hw) != 0) return -1;

    for (int skip = 0; skip < 32 && hdr[0] == 0xFFU; ++skip) {
        if (hdr[1] == 0xFFU && hdr[2] == 0xFFU) {
            if (read_exact_hw(dfd, hdr, 3U, hw) != 0) return -1;
        } else if (hdr[1] == 0xFFU) {
            hdr[0] = hdr[2];
            if (read_exact_hw(dfd, hdr + 1U, 2U, hw) != 0) return -1;
        } else {
            hdr[0] = hdr[1];
            hdr[1] = hdr[2];
            if (read_exact_hw(dfd, hdr + 2U, 1U, hw) != 0) return -1;
        }
    }
    if (hdr[0] == 0xFFU) return -1;

    uint32_t plen = (uint32_t)hdr[2];
    if (3U + plen > cap) return -1;
    frame[0] = hdr[0];
    frame[1] = hdr[1];
    frame[2] = hdr[2];
    if (plen > 0U && read_exact_hw(dfd, frame + 3U, plen, hw) != 0) return -1;
    *out_len = 3U + plen;
    return 0;
}

static void emit_async_nci_cb(void *ctx, const uint8_t *frame, uint32_t len)
{
    struct nfc_hw_owner *hw = (struct nfc_hw_owner *)ctx;
    if (!hw || !frame || len == 0U) return;
    (void)send_async_to_nci_client(hw, DIJUN_NFC_MSG_ASYNC_DATA, frame, len);
}

static void *hw_rx_thread(void *arg)
{
    struct nfc_hw_owner *hw = (struct nfc_hw_owner *)arg;
    uint8_t buf[DIJUN_NFC_MAX_PAYLOAD];
    unsigned int err_backoff_ms = 0U;
    while (__atomic_load_n(&hw->running, __ATOMIC_ACQUIRE) && !is_stopped()) {
        int dfd = __atomic_load_n(&hw->dev_fd, __ATOMIC_ACQUIRE);
        if (dfd < 0) break;
        size_t frame_len = 0U;
        if (read_nci_frame_exact(dfd, buf, sizeof(buf), &frame_len, hw) == 0 && frame_len >= 3U) {
            err_backoff_ms = 0U;
            int64_t now_ms = nfc_boot_now_ms();
            if ((buf[0] & NCI_MT_MASK) == NCI_MT_RSP) {
                pthread_mutex_lock(&hw->post_init_mu);
                if (hw->in_post_init) {
                    hw->post_init_rsp_gid_oid[0] = (uint8_t)(buf[0] & 0x0FU);
                    hw->post_init_rsp_gid_oid[1] = buf[1];
                    hw->post_init_rsp_status = (frame_len >= 4U) ? buf[3] : 0U;
                    hw->post_init_rsp_ready = 1;
                    pthread_cond_broadcast(&hw->post_init_cv);
                    pthread_mutex_unlock(&hw->post_init_mu);
                    continue;
                }
                if (hw->in_managed_route_cmd) {
                    if (hw->managed_expect_h0 != 0U &&
                        buf[0] == hw->managed_expect_h0 && buf[1] == hw->managed_expect_h1 &&
                        !hw->managed_rsp_ready) {
                        size_t cpy = (frame_len <= sizeof(hw->managed_rsp_buf))
                                         ? frame_len : sizeof(hw->managed_rsp_buf);
                        memcpy(hw->managed_rsp_buf, buf, cpy);
                        hw->managed_rsp_len = cpy;
                        hw->managed_rsp_ready = 1;
                        pthread_cond_broadcast(&hw->post_init_cv);
                        pthread_mutex_unlock(&hw->post_init_mu);
                        continue;
                    }
                    if (buf[0] == 0x41U && buf[1] == 0x01U) {
                        nfc_pending_rsp_purge_expired_locked(&hw->pending_internal_route_rsp,
                                                             &hw->pending_route_rsp_set_ms, now_ms);
                        if (hw->pending_internal_route_rsp > 0U) {
                            hw->pending_internal_route_rsp--;
                            if (hw->pending_internal_route_rsp == 0U) {
                                hw->pending_route_rsp_set_ms = 0LL;
                            }
                        }
                        __atomic_fetch_add(&hw->managed_route_shield_4101_count, 1U, __ATOMIC_RELAXED);
                        pthread_mutex_unlock(&hw->post_init_mu);
                        continue;
                    }
                }
                if (buf[0] == 0x41U &&
                    (buf[1] == 0x01U || buf[1] == 0x06U || buf[1] == 0x03U)) {
                    uint32_t *pend_cnt = NULL;
                    int64_t  *pend_ts  = NULL;
                    uint32_t *shield_cnt = NULL;
                    if (buf[1] == 0x01U) {
                        pend_cnt = &hw->pending_internal_route_rsp;
                        pend_ts  = &hw->pending_route_rsp_set_ms;
                        shield_cnt = &hw->managed_route_shield_4101_count;
                    } else if (buf[1] == 0x06U) {
                        pend_cnt = &hw->pending_internal_deact_rsp;
                        pend_ts  = &hw->pending_deact_rsp_set_ms;
                        shield_cnt = &hw->managed_route_shield_4106_count;
                    } else {
                        pend_cnt = &hw->pending_internal_disc_rsp;
                        pend_ts  = &hw->pending_disc_rsp_set_ms;
                        shield_cnt = &hw->managed_route_shield_4103_count;
                    }
                    nfc_pending_rsp_purge_expired_locked(pend_cnt, pend_ts, now_ms);
                    if (*pend_cnt > 0U) {
                        (*pend_cnt)--;
                        if (*pend_cnt == 0U) *pend_ts = 0LL;
                        __atomic_fetch_add(shield_cnt, 1U, __ATOMIC_RELAXED);
                        pthread_mutex_unlock(&hw->post_init_mu);
                        continue;
                    }
                }
                pthread_mutex_unlock(&hw->post_init_mu);
                if (buf[0] == 0x40U && buf[1] == 0x02U) {
                    int64_t set_ms = __atomic_load_n(&hw->pending_rsp_set_ms, __ATOMIC_ACQUIRE);
                    if (set_ms > 0LL && now_ms >= set_ms &&
                        (now_ms - set_ms) > NFC_PLL_PENDING_RSP_TTL_MS) {
                        __atomic_store_n(&hw->pending_internal_set_cfg_rsp, 0U, __ATOMIC_RELEASE);
                        __atomic_store_n(&hw->pending_rsp_set_ms, 0LL, __ATOMIC_RELEASE);
                    }
                    uint32_t pend = __atomic_load_n(&hw->pending_internal_set_cfg_rsp, __ATOMIC_ACQUIRE);
                    while (pend > 0U) {
                        if (__atomic_compare_exchange_n(&hw->pending_internal_set_cfg_rsp, &pend, pend - 1U,
                                                        0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                            break;
                        }
                    }
                    if (pend > 0U) {
                        continue;
                    }
                }
            }

            if (buf[0] == 0x61U && buf[1] == 0x21U) {
                uint32_t cnt = __atomic_fetch_add(&hw->rf_ntf_6121_count, 1U, __ATOMIC_RELAXED) + 1U;
                if (cnt <= 4U || (cnt % 64U) == 0U) {
                    nfc_diag_log(hw->cfg, "rx_absorbed_6121 len=%zu b2=%02x count=%u",
                                 frame_len, buf[2], cnt);
                }
                bool just_opened = false;
                bool do_rearm = false;
                uint32_t win_rearms = 0U;
                int64_t next_bo = 0LL;
                if (!hw->mock_mode && dfd >= 0) {
                    pthread_mutex_lock(&hw->state_lock);
                    do_rearm = nfc_pll_guard_should_rearm(&hw->pll_guard, now_ms, &just_opened);
                    win_rearms = hw->pll_guard.window_rearms;
                    next_bo = hw->pll_guard.backoff_ms;
                    pthread_mutex_unlock(&hw->state_lock);
                }
                if (do_rearm) {
#if DIJUN_SN220U_RF_CFG_BYOF_PRESENT
                    uint32_t prev_p = __atomic_load_n(&hw->pending_internal_set_cfg_rsp, __ATOMIC_ACQUIRE);
                    bool tracked = false;
                    while (prev_p < NFC_PLL_PENDING_RSP_MAX) {
                        if (__atomic_compare_exchange_n(&hw->pending_internal_set_cfg_rsp, &prev_p, prev_p + 1U,
                                                        0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                            tracked = true;
                            __atomic_store_n(&hw->pending_rsp_set_ms, now_ms, __ATOMIC_RELEASE);
                            break;
                        }
                    }
                    ssize_t rw = write_hw_nci_serialized(hw, dfd, kSn220u_NXP_SYS_CLK_PLL_38P4MHZ,
                                                         sizeof(kSn220u_NXP_SYS_CLK_PLL_38P4MHZ), NULL);
                    if (tracked && rw != (ssize_t)sizeof(kSn220u_NXP_SYS_CLK_PLL_38P4MHZ)) {
                        uint32_t cur_p = __atomic_load_n(&hw->pending_internal_set_cfg_rsp, __ATOMIC_ACQUIRE);
                        while (cur_p > 0U &&
                               !__atomic_compare_exchange_n(&hw->pending_internal_set_cfg_rsp, &cur_p, cur_p - 1U,
                                                            0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                        }
                    }
                    nfc_diag_log(hw->cfg, "rearmed_sn220u_38m4_pll after 6121 len=%zu win=%u next_bo_ms=%lld ok=%d",
                                 frame_len, win_rearms, (long long)next_bo,
                                 (rw == (ssize_t)sizeof(kSn220u_NXP_SYS_CLK_PLL_38P4MHZ)) ? 1 : 0);
#else
                    (void)frame_len;
                    (void)win_rearms;
                    (void)next_bo;
                    nfc_diag_log(hw->cfg, "byof_missing: dijun_sn220u_rf_cfg.h not generated; skipping 38.4MHz PLL rearm");
#endif
                } else if (just_opened) {
                    nfc_diag_log(hw->cfg, "pll_rearm_circuit_open count=%u max_per_60s=%u (sleep_safe)",
                                 cnt, NFC_PLL_REARM_WINDOW_MAX);
                }
                continue;
            }

            bool is_healthy_non_err_frame =
                !(buf[0] == 0x60U && buf[1] == 0x07U) && /* CORE_GENERIC_ERROR_NTF */
                !(buf[0] == 0x40U && buf[1] == 0x02U);   /* late CORE_SET_CONFIG_RSP */
            pthread_mutex_lock(&hw->state_lock);
            /* Require >=5s stability after BOTH last rearm AND last 0x61 0x21 frame so
             * interleaved unrelated NTFs during an ongoing storm cannot reset the breaker. */
            if (is_healthy_non_err_frame &&
                nfc_pll_guard_can_reset_on_healthy(&hw->pll_guard, now_ms)) {
                nfc_pll_guard_reset(&hw->pll_guard);
            }
            dijun_hce_observe_rx(&hw->hce, buf, (uint32_t)frame_len);
            uint8_t rf_mode = hw->hce.active_rf_mode;
            pthread_mutex_unlock(&hw->state_lock);

            uint8_t b3 = (frame_len >= 4U) ? buf[3] : 0U;
            nfc_diag_log_rx_frame(hw->cfg, frame_len, buf[0], buf[1], buf[2], b3, rf_mode);
            (void)send_async_to_nci_client(hw, DIJUN_NFC_MSG_ASYNC_DATA, buf, (uint32_t)frame_len);
        } else {
            if (!__atomic_load_n(&hw->running, __ATOMIC_ACQUIRE) || is_stopped()) break;
            err_backoff_ms = nfc_next_backoff_ms(err_backoff_ms, NFC_ERR_BACKOFF_MIN_MS, NFC_ERR_BACKOFF_MAX_MS);
            nfc_sleep_interruptible_ms(hw, err_backoff_ms);
        }
    }
    __atomic_store_n(&hw->rx_exited, 1, __ATOMIC_RELEASE);
    return NULL;
}

static void sn220u_power_reset(int dfd)
{
    if (dfd < 0) return;
    (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_OFF);
    usleep(10000);
    (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_CLK_ON);
    (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_DWL_LOW);
    (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_ON);
    usleep(10000);
    (void)ioctl(dfd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_VEN_RESET);
    usleep(15000);
}

/* BUG-NFC-3C: Screen-off / client-detach transition keeps VEN=1 and switches SN220U
 * to NCI 2.0 Power Sub-State 0x03 (Screen-Off Locked) + passive Listen-only A/B/F
 * (stopping active Reader Polling to eliminate pocket false-triggers & standby drain). */
static void enter_screen_off_passive_listen(struct nfc_hw_owner *hw)
{
    if (!hw) return;
    static const uint8_t kDeactIdle[4]     = { 0x21U, 0x06U, 0x01U, 0x00U };
    static const uint8_t kSubStateOff[4]   = { 0x20U, 0x09U, 0x01U, 0x03U };
    static const uint8_t kListenOnlyDisc[10] = {
        0x21U, 0x03U, 0x07U, 0x03U,
        0x80U, 0x01U, /* NFC_A_PASSIVE_LISTEN */
        0x81U, 0x01U, /* NFC_B_PASSIVE_LISTEN */
        0x82U, 0x01U  /* NFC_F_PASSIVE_LISTEN */
    };

    pthread_mutex_lock(&hw->state_lock);
    hw->screen_off_lpm = 1;
    if (hw->mock_mode) {
        dijun_hce_observe_tx(&hw->hce, kSubStateOff, sizeof(kSubStateOff));
        dijun_hce_observe_tx(&hw->hce, kListenOnlyDisc, sizeof(kListenOnlyDisc));
    } else if (hw->dev_fd >= 0 && hw->ven_powered) {
        (void)write_hw_nci_serialized(hw, hw->dev_fd, kDeactIdle, sizeof(kDeactIdle), NULL);
        (void)write_hw_nci_serialized(hw, hw->dev_fd, kSubStateOff, sizeof(kSubStateOff), NULL);
        (void)write_hw_nci_serialized(hw, hw->dev_fd, kListenOnlyDisc, sizeof(kListenOnlyDisc), NULL);
        dijun_hce_observe_tx(&hw->hce, kListenOnlyDisc, sizeof(kListenOnlyDisc));
    }
    pthread_mutex_unlock(&hw->state_lock);
    nfc_diag_log(hw->cfg, "screen_off_ce_lpm ven=%d listen_only=1 poll_reader=0", hw->ven_powered);
}

static void shutdown_hw_explicit_off(struct nfc_hw_owner *hw)
{
    if (!hw) return;
    __atomic_store_n(&hw->running, 0, __ATOMIC_RELEASE);
    if (hw->rx_started) {
        for (int i = 0; i < 60 && !__atomic_load_n(&hw->rx_exited, __ATOMIC_ACQUIRE); ++i) {
            pthread_kill(hw->rx_tid, SIGUSR1);
            usleep(5000);
        }
        pthread_join(hw->rx_tid, NULL);
        hw->rx_started = 0;
    }
    if (hw->dev_fd >= 0) {
        (void)ioctl(hw->dev_fd, DIJUN_NFC_IOCTL_SET_PWR, DIJUN_NFC_PWR_OFF);
        close(hw->dev_fd);
        hw->dev_fd = -1;
    }
    hw->ven_powered = 0;
    hw->hw_present = 0;
    pthread_mutex_lock(&hw->state_lock);
    hw->screen_off_lpm = 0;
    hw->hce.discover_active = 0U;
    hw->has_saved_discover_cmd = 0;
    hw->saved_discover_len = 0U;
    pthread_mutex_unlock(&hw->state_lock);
    pthread_mutex_lock(&hw->post_init_mu);
    hw->pending_internal_route_rsp = 0U;
    hw->pending_route_rsp_set_ms = 0LL;
    hw->pending_internal_deact_rsp = 0U;
    hw->pending_deact_rsp_set_ms = 0LL;
    hw->pending_internal_disc_rsp = 0U;
    hw->pending_disc_rsp_set_ms = 0LL;
    pthread_mutex_unlock(&hw->post_init_mu);
}

static int get_bridge_dev_wait_budget_ms(const char *dev_path)
{
    const char *env = getenv("DIJUN_NFC_DEV_WAIT_MS");
    if (env && env[0]) {
        int v = atoi(env);
        if (v < 0) v = 0;
        if (v > 15000) v = 15000;
        return v;
    }
#ifdef DIJUN_HOST_TEST_BUILD
    (void)dev_path;
    return 0;
#else
    if (!dev_path || strcmp(dev_path, "/dev/nxp-nci") != 0) {
        return 0;
    }
    struct timespec bts;
    memset(&bts, 0, sizeof(bts));
    if (clock_gettime(CLOCK_BOOTTIME, &bts) == 0 && bts.tv_sec < 180) {
        return 8000;
    }
    return 600;
#endif
}

static int ensure_hw_opened(struct nfc_hw_owner *hw, bool full_open)
{
    if (hw->mock_mode) {
        if (!hw->ven_powered) {
            pthread_mutex_lock(&hw->state_lock);
            hw->screen_off_lpm = 0;
            hw->hce.discover_active = 0U;
            hw->has_saved_discover_cmd = 0;
            hw->saved_discover_len = 0U;
            nfc_pll_guard_reset(&hw->pll_guard);
            pthread_mutex_unlock(&hw->state_lock);
            __atomic_store_n(&hw->pending_internal_set_cfg_rsp, 0U, __ATOMIC_RELEASE);
            __atomic_store_n(&hw->pending_rsp_set_ms, 0LL, __ATOMIC_RELEASE);
            pthread_mutex_lock(&hw->post_init_mu);
            hw->pending_internal_route_rsp = 0U;
            hw->pending_route_rsp_set_ms = 0LL;
            hw->pending_internal_deact_rsp = 0U;
            hw->pending_deact_rsp_set_ms = 0LL;
            hw->pending_internal_disc_rsp = 0U;
            hw->pending_disc_rsp_set_ms = 0LL;
            pthread_mutex_unlock(&hw->post_init_mu);
        }
        hw->hw_present = 1;
        hw->ven_powered = 1;
        return 0;
    }
    bool first_open = false;
    if (hw->dev_fd < 0) {
        if (!nfc_path_is_canonical_safe(hw->cfg->dev_path)) {
            hw->hw_present = 0;
            nfc_diag_log(hw->cfg, "open dev rejected unsafe path");
            return -1;
        }
        int budget_ms = get_bridge_dev_wait_budget_ms(hw->cfg->dev_path);
        int waited_ms = 0;
        int fd = -1;
        int open_err = ENOENT;
        while (!is_stopped()) {
            /* Open with O_NONBLOCK | O_NOFOLLOW to prevent FIFO open-block and symlink escape,
             * then clear O_NONBLOCK on S_ISCHR so nfc-mi i2c_drv.c uses IRQ blocking read(). */
            fd = open(hw->cfg->dev_path, O_RDWR | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
            if (fd >= 0) {
                struct stat dst;
                if (fstat(fd, &dst) != 0 ||
                    S_ISFIFO(dst.st_mode) || S_ISDIR(dst.st_mode) || S_ISSOCK(dst.st_mode)) {
                    open_err = ENOTTY;
                    close(fd);
                    fd = -1;
                    break;
                }
                if (S_ISCHR(dst.st_mode)) {
                    int fl = fcntl(fd, F_GETFL, 0);
                    if (fl >= 0 && (fl & O_NONBLOCK) != 0) {
                        (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
                    }
                }
                break;
            }
            open_err = errno;
            if ((open_err != ENOENT && open_err != EACCES && open_err != ENXIO) ||
                waited_ms >= budget_ms) {
                break;
            }
            usleep(100000);
            waited_ms += 100;
        }
        if (fd < 0) {
            hw->hw_present = 0;
            nfc_diag_log(hw->cfg, "open dev=%s failed errno=%d waited_ms=%d",
                         hw->cfg->dev_path, open_err, waited_ms);
            return -1;
        }
        __atomic_store_n(&hw->dev_fd, fd, __ATOMIC_RELEASE);
        first_open = true;
    }
    hw->hw_present = 1;
    bool did_reset = (first_open || !hw->ven_powered);
    if (did_reset) {
        sn220u_power_reset(hw->dev_fd);
        hw->ven_powered = 1;
        /* Only clear discovery cache / PLL guard / pending RSP quotas when the chip
         * actually opened or power-reset back to RFST_IDLE; idempotent OPEN/MIN_OPEN
         * while already powered must preserve live RFST_DISCOVERY state. */
        pthread_mutex_lock(&hw->state_lock);
        hw->screen_off_lpm = 0;
        hw->hce.discover_active = 0U;
        hw->has_saved_discover_cmd = 0;
        hw->saved_discover_len = 0U;
        nfc_pll_guard_reset(&hw->pll_guard);
        pthread_mutex_unlock(&hw->state_lock);
        __atomic_store_n(&hw->pending_internal_set_cfg_rsp, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&hw->pending_rsp_set_ms, 0LL, __ATOMIC_RELEASE);
        pthread_mutex_lock(&hw->post_init_mu);
        hw->pending_internal_route_rsp = 0U;
        hw->pending_route_rsp_set_ms = 0LL;
        hw->pending_internal_deact_rsp = 0U;
        hw->pending_deact_rsp_set_ms = 0LL;
        hw->pending_internal_disc_rsp = 0U;
        hw->pending_disc_rsp_set_ms = 0LL;
        pthread_mutex_unlock(&hw->post_init_mu);
    }
    if (full_open && !hw->rx_started) {
        __atomic_store_n(&hw->running, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&hw->rx_exited, 0, __ATOMIC_RELEASE);
        if (pthread_create(&hw->rx_tid, NULL, hw_rx_thread, hw) == 0) {
            hw->rx_started = 1;
        }
    }
    return 0;
}

static int check_peer_cred_values(int gs_rc, socklen_t clen, const struct ucred *cred,
                                  const struct bridge_cfg *cfg)
{
    if (gs_rc != 0 || clen != sizeof(*cred) || !cred ||
        cred->pid <= 0 || cred->uid == (uid_t)-1) {
        return -1;
    }
    if (cred->uid == UID_ROOT || cred->uid == DIJUN_UID_SYSTEM ||
        cred->uid == DIJUN_UID_NFC_HOST || cred->uid == DIJUN_UID_NFC ||
        cred->uid == DIJUN_UID_SE_HOST || cred->uid == DIJUN_UID_SE_SERVICE) {
        return 0;
    }
    if (cfg && cfg->has_extra_uid && cred->uid == cfg->extra_uid) {
        return 0;
    }
    return -1;
}

static int check_peer_cred(int cli_fd, const struct bridge_cfg *cfg)
{
    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    cred.uid = (uid_t)-1;
    socklen_t clen = sizeof(cred);
    int gs_rc = getsockopt(cli_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen);
    return check_peer_cred_values(gs_rc, clen, &cred, cfg);
}

static void apply_hce_prediscover_hw(struct nfc_hw_owner *hw)
{
    if (!hw || hw->mock_mode || hw->dev_fd < 0 || !hw->cfg->auto_hce_prediscover) return;
    uint8_t cmd[256];
    size_t clen = 0U;

    pthread_mutex_lock(&hw->state_lock);
    if (dijun_hce_build_listen_a_config_cmd(&hw->hce, cmd, sizeof(cmd), &clen) == 0 && clen > 0U) {
        (void)write_hw_nci_serialized(hw, hw->dev_fd, cmd, clen, NULL);
        dijun_hce_observe_tx(&hw->hce, cmd, (uint32_t)clen);
    }
    if (dijun_hce_build_discover_map_cmd(cmd, sizeof(cmd), &clen) == 0 && clen > 0U) {
        (void)write_hw_nci_serialized(hw, hw->dev_fd, cmd, clen, NULL);
        dijun_hce_observe_tx(&hw->hce, cmd, (uint32_t)clen);
    }
    if (dijun_hce_build_routing_cmd(&hw->hce, cmd, sizeof(cmd), &clen) == 0 && clen > 0U) {
        (void)write_hw_nci_serialized(hw, hw->dev_fd, cmd, clen, NULL);
        dijun_hce_observe_tx(&hw->hce, cmd, (uint32_t)clen);
    }
    pthread_mutex_unlock(&hw->state_lock);
}

struct managed_mock_capture {
    int     got_4101;
    uint8_t rsp_4101[8];
    size_t  rsp_4101_len;
};

static void managed_mock_capture_cb(void *ctx, const uint8_t *frame, uint32_t len)
{
    struct managed_mock_capture *cap = (struct managed_mock_capture *)ctx;
    if (!cap || !frame || len < 3U) return;
    if (frame[0] == 0x41U && frame[1] == 0x01U) {
        size_t cpy = (len <= sizeof(cap->rsp_4101)) ? (size_t)len : sizeof(cap->rsp_4101);
        memcpy(cap->rsp_4101, frame, cpy);
        cap->rsp_4101_len = cpy;
        cap->got_4101 = 1;
    }
}

static int nfc_managed_tx_wait_rsp(struct nfc_hw_owner *hw,
                                   const uint8_t *cmd, size_t cmd_len,
                                   uint8_t exp_h0, uint8_t exp_h1, int wait_ms,
                                   uint8_t *rsp_out, size_t rsp_cap, size_t *out_len)
{
    if (out_len) *out_len = 0U;
    pthread_mutex_lock(&hw->post_init_mu);
    hw->managed_expect_h0 = exp_h0;
    hw->managed_expect_h1 = exp_h1;
    hw->managed_rsp_ready = 0;
    hw->managed_rsp_len = 0U;
    pthread_mutex_unlock(&hw->post_init_mu);

    int werr = 0;
    ssize_t w = write_hw_nci_serialized(hw, hw->dev_fd, cmd, cmd_len, &werr);
    if (w != (ssize_t)cmd_len) {
        pthread_mutex_lock(&hw->post_init_mu);
        hw->managed_expect_h0 = 0U;
        hw->managed_expect_h1 = 0U;
        pthread_mutex_unlock(&hw->post_init_mu);
        return -EIO;
    }

    int got = 0;
    pthread_mutex_lock(&hw->post_init_mu);
    if (wait_ms > 0) {
        struct timespec ts_dl;
        clockid_t clk = hw->post_init_cv_mono ? CLOCK_MONOTONIC : CLOCK_REALTIME;
        (void)clock_gettime(clk, &ts_dl);
        ts_dl.tv_sec += wait_ms / 1000;
        ts_dl.tv_nsec += (long)(wait_ms % 1000) * 1000000L;
        if (ts_dl.tv_nsec >= 1000000000L) {
            ts_dl.tv_sec += 1;
            ts_dl.tv_nsec -= 1000000000L;
        }
        while (!hw->managed_rsp_ready && !is_stopped() &&
               __atomic_load_n(&hw->running, __ATOMIC_ACQUIRE)) {
            if (pthread_cond_timedwait(&hw->post_init_cv, &hw->post_init_mu, &ts_dl) == ETIMEDOUT) {
                break;
            }
        }
    }
    if (hw->managed_rsp_ready) {
        size_t cpy = (hw->managed_rsp_len <= rsp_cap) ? hw->managed_rsp_len : rsp_cap;
        if (rsp_out && cpy > 0U) {
            memcpy(rsp_out, hw->managed_rsp_buf, cpy);
        }
        if (out_len) *out_len = hw->managed_rsp_len;
        got = 1;
    } else if (!is_stopped() && __atomic_load_n(&hw->running, __ATOMIC_ACQUIRE)) {
        /* Stage 5A R5 [P1-4]: Register late-RSP shield quota atomically BEFORE
         * unlocking post_init_mu, purging expired entries first so a stale lost
         * frame can never be resurrected into a zombie quota. */
        int64_t now_ms = nfc_boot_now_ms();
        if (exp_h0 == 0x41U && exp_h1 == 0x06U) {
            nfc_pending_rsp_add_locked(&hw->pending_internal_deact_rsp,
                                       &hw->pending_deact_rsp_set_ms, now_ms);
        } else if (exp_h0 == 0x41U && exp_h1 == 0x01U) {
            nfc_pending_rsp_add_locked(&hw->pending_internal_route_rsp,
                                       &hw->pending_route_rsp_set_ms, now_ms);
        } else if (exp_h0 == 0x41U && exp_h1 == 0x03U) {
            nfc_pending_rsp_add_locked(&hw->pending_internal_disc_rsp,
                                       &hw->pending_disc_rsp_set_ms, now_ms);
        }
    }
    hw->managed_expect_h0 = 0U;
    hw->managed_expect_h1 = 0U;
    hw->managed_rsp_ready = 0;
    pthread_mutex_unlock(&hw->post_init_mu);
    return got ? 0 : -ETIMEDOUT;
}

static int commit_managed_routing_hw(struct nfc_hw_owner *hw, const uint8_t *cmd, uint32_t len)
{
    static const uint8_t kDeactIdle[4] = { 0x21U, 0x06U, 0x01U, 0x00U };
    static const uint8_t kListenOnlyDisc[10] = {
        0x21U, 0x03U, 0x07U, 0x03U,
        0x80U, 0x01U, /* NFC_A_PASSIVE_LISTEN */
        0x81U, 0x01U, /* NFC_B_PASSIVE_LISTEN */
        0x82U, 0x01U  /* NFC_F_PASSIVE_LISTEN */
    };

    if (!hw || !cmd || len < 5U || len > 258U ||
        cmd[0] != 0x21U || cmd[1] != 0x01U || cmd[2] != (uint8_t)(len - 3U)) {
        return -EINVAL;
    }

    uint8_t disc_cmd[258];
    size_t disc_len = 0U;
    int was_disc_active = 0;
    pthread_mutex_lock(&hw->state_lock);
    was_disc_active = (hw->hce.discover_active != 0U || hw->screen_off_lpm != 0);
    if (hw->has_saved_discover_cmd && !hw->screen_off_lpm &&
        hw->saved_discover_len >= 4U && hw->saved_discover_len <= sizeof(disc_cmd)) {
        memcpy(disc_cmd, hw->saved_discover_cmd, hw->saved_discover_len);
        disc_len = hw->saved_discover_len;
    } else {
        memcpy(disc_cmd, kListenOnlyDisc, sizeof(kListenOnlyDisc));
        disc_len = sizeof(kListenOnlyDisc);
    }
    pthread_mutex_unlock(&hw->state_lock);

    if (hw->mock_mode) {
        struct managed_mock_capture cap;
        memset(&cap, 0, sizeof(cap));
        pthread_mutex_lock(&hw->state_lock);
        if (was_disc_active) {
            dijun_hce_mock_handle_tx(&hw->hce, kDeactIdle, (uint32_t)sizeof(kDeactIdle),
                                     managed_mock_capture_cb, &cap);
        }
        dijun_hce_mock_handle_tx(&hw->hce, cmd, len, managed_mock_capture_cb, &cap);
        int ok = (cap.got_4101 && cap.rsp_4101_len == 4U &&
                  cap.rsp_4101[0] == 0x41U && cap.rsp_4101[1] == 0x01U &&
                  cap.rsp_4101[2] == 0x01U && cap.rsp_4101[3] == 0x00U);
        if (was_disc_active) {
            dijun_hce_mock_handle_tx(&hw->hce, disc_cmd, (uint32_t)disc_len,
                                     managed_mock_capture_cb, &cap);
        }
        pthread_mutex_unlock(&hw->state_lock);
        if (ok) {
            __atomic_fetch_add(&hw->managed_route_ok_count, 1U, __ATOMIC_RELAXED);
        }
        nfc_diag_log(hw->cfg, "managed_route_commit mock=1 len=%u ok=%d disc_restored=%d",
                     len, ok, was_disc_active);
        return ok ? 0 : -EIO;
    }

    if (hw->dev_fd < 0 || !hw->rx_started) {
        return -EAGAIN;
    }

    int wait_ms = 150;
    const char *env_ms = getenv("DIJUN_NFC_POSTINIT_TIMEOUT_MS");
    if (env_ms && *env_ms) {
        int v = atoi(env_ms);
        if (v >= 10 && v <= 1000) wait_ms = v;
    }

    pthread_mutex_lock(&hw->post_init_mu);
    if (hw->in_post_init || hw->managed_route_busy) {
        pthread_mutex_unlock(&hw->post_init_mu);
        return -EBUSY;
    }
    hw->managed_route_busy = 1;
    hw->in_managed_route_cmd = 1;
    hw->managed_expect_h0 = 0U;
    hw->managed_expect_h1 = 0U;
    hw->managed_rsp_ready = 0;
    pthread_mutex_unlock(&hw->post_init_mu);

    uint8_t rsp[64];
    size_t rsp_len = 0U;
    uint8_t deact_st = 0xFFU;
    uint8_t rt_st = 0xFFU;
    int rc = 0;
    int disc_restored = 0;

    /* Step 1: RF_DEACTIVATE(IDLE) only when discovery was active (matches mock mode) */
    if (was_disc_active) {
        int d_rc = nfc_managed_tx_wait_rsp(hw, kDeactIdle, sizeof(kDeactIdle),
                                           0x41U, 0x06U, wait_ms, rsp, sizeof(rsp), &rsp_len);
        if (d_rc == 0 && rsp_len >= 4U) {
            deact_st = rsp[3];
            if (deact_st == 0x00U) {
                pthread_mutex_lock(&hw->state_lock);
                dijun_hce_observe_tx(&hw->hce, kDeactIdle, (uint32_t)sizeof(kDeactIdle));
                pthread_mutex_unlock(&hw->state_lock);
            }
        }
    }

    /* Step 2: RF_SET_LISTEN_MODE_ROUTING_CMD + strict 41 01 01 00 validation */
    int r_rc = nfc_managed_tx_wait_rsp(hw, cmd, (size_t)len,
                                       0x41U, 0x01U, wait_ms, rsp, sizeof(rsp), &rsp_len);
    if (r_rc == 0 && rsp_len == 4U &&
        rsp[0] == 0x41U && rsp[1] == 0x01U && rsp[2] == 0x01U && rsp[3] == 0x00U) {
        rt_st = 0x00U;
        pthread_mutex_lock(&hw->state_lock);
        dijun_hce_observe_tx(&hw->hce, cmd, len);
        pthread_mutex_unlock(&hw->state_lock);
        __atomic_fetch_add(&hw->managed_route_ok_count, 1U, __ATOMIC_RELAXED);
        rc = 0;
    } else {
        if (r_rc == -ETIMEDOUT) {
            rc = -ETIMEDOUT;
        } else {
            if (rsp_len >= 4U) rt_st = rsp[3];
            rc = -EIO;
        }
    }

    /* Step 3: ALWAYS restore RF_DISCOVER_CMD when discovery was active so NFCC never stays stranded */
    if (was_disc_active) {
        size_t disc_rsp_len = 0U;
        int disc_rc = nfc_managed_tx_wait_rsp(hw, disc_cmd, disc_len,
                                              0x41U, 0x03U, wait_ms, rsp, sizeof(rsp), &disc_rsp_len);
        if (disc_rc == 0 && disc_rsp_len >= 4U && rsp[3] == 0x00U) {
            pthread_mutex_lock(&hw->state_lock);
            dijun_hce_observe_tx(&hw->hce, disc_cmd, (uint32_t)disc_len);
            pthread_mutex_unlock(&hw->state_lock);
            disc_restored = 1;
        }
    }

    pthread_mutex_lock(&hw->post_init_mu);
    hw->in_managed_route_cmd = 0;
    hw->managed_route_busy = 0;
    hw->managed_expect_h0 = 0U;
    hw->managed_expect_h1 = 0U;
    hw->managed_rsp_ready = 0;
    pthread_mutex_unlock(&hw->post_init_mu);

    nfc_diag_log(hw->cfg, "managed_route_commit mock=0 len=%u rc=%d deact_st=0x%02x rt_st=0x%02x disc_restored=%d",
                 len, rc, deact_st, rt_st, disc_restored);
    return rc;
}

static bool handle_one_client_packet(struct nfc_hw_owner *hw, int cli_fd)
{
    struct dijun_nfc_hdr hdr;
    uint8_t payload[DIJUN_NFC_MAX_PAYLOAD];
    if (read_full(cli_fd, &hdr, sizeof(hdr)) != 0) return false;
    if (hdr.magic != DIJUN_NFC_MAGIC || hdr.payload_len > sizeof(payload)) return false;
    if (hdr.payload_len > 0U && read_full(cli_fd, payload, hdr.payload_len) != 0) return false;

    pthread_mutex_t *tx_mu = (cli_fd == hw->nci_cli_fd) ? &hw->cli_tx_lock : NULL;
    int32_t rc = 0;

    switch (hdr.type) {
    case DIJUN_NFC_MSG_PING:
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_OPEN:
    case DIJUN_NFC_MSG_MIN_OPEN:
        pthread_mutex_lock(&hw->cli_tx_lock);
        hw->nci_cli_fd = cli_fd;
        pthread_mutex_unlock(&hw->cli_tx_lock);
        rc = ensure_hw_opened(hw, hdr.type == DIJUN_NFC_MSG_OPEN);
        if (rc == 0) {
            nfc_diag_reset_rates();
            nfc_diag_log(hw->cfg, "open ok chip=%s mock=%d dev=%s ven=1",
                         get_cached_nfc_chip_type(), hw->mock_mode, hw->cfg->dev_path);
        }
        (void)send_pkt_fd(&hw->cli_tx_lock, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_WRITE: {
        uint8_t h0 = (hdr.payload_len >= 1U) ? payload[0] : 0U;
        uint8_t h1 = (hdr.payload_len >= 2U) ? payload[1] : 0U;
        uint8_t h2 = (hdr.payload_len >= 3U) ? payload[2] : 0U;
        /* Block residual Kirin SN110 RF register writes (A0 0D 06 8E 23 35 / A2 8D / A2 6A)
         * so customized_rf_config.json can NEVER unlock SN220U's 38.4MHz RF PLL! */
        if (dijun_nci_is_kirin_sn110_rf_cfg(payload, hdr.payload_len)) {
            static const uint8_t kSetCfgOkRsp[5] = { 0x40U, 0x02U, 0x02U, 0x00U, 0x00U };
            uint32_t bcnt = __atomic_fetch_add(&hw->sn110_blocked_count, 1U, __ATOMIC_RELAXED) + 1U;
            nfc_diag_log(hw->cfg, "blocked_kirin_sn110_rf_cfg len=%u count=%u", hdr.payload_len, bcnt);
            (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
            (void)send_async_to_nci_client(hw, DIJUN_NFC_MSG_ASYNC_DATA, kSetCfgOkRsp, sizeof(kSetCfgOkRsp));
            break;
        }
        /* Track NCI CORE_SET_POWER_SUB_STATE_CMD (20 09 01 <substate>) */
        if (hdr.payload_len >= 4U && h0 == 0x20U && h1 == 0x09U && h2 == 0x01U) {
            uint8_t sub = payload[3];
            hw->screen_off_lpm = (sub == 0x01U || sub == 0x03U) ? 1 : 0;
        }
        if (hw->mock_mode) {
            rc = (hdr.payload_len > 0U) ? 0 : -1;
            (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
            if (rc == 0) {
                pthread_mutex_lock(&hw->state_lock);
                if (h0 == 0x21U && h1 == 0x03U && hdr.payload_len >= 4U &&
                    hdr.payload_len <= sizeof(hw->saved_discover_cmd) &&
                    payload[2] == (uint8_t)(hdr.payload_len - 3U)) {
                    memcpy(hw->saved_discover_cmd, payload, hdr.payload_len);
                    hw->saved_discover_len = (uint16_t)hdr.payload_len;
                    hw->has_saved_discover_cmd = 1;
                    hw->screen_off_lpm = 0;
                }
                dijun_hce_mock_handle_tx(&hw->hce, payload, hdr.payload_len, emit_async_nci_cb, hw);
                pthread_mutex_unlock(&hw->state_lock);
            }
        } else if (hw->dev_fd >= 0 && hdr.payload_len > 0U) {
            pthread_mutex_lock(&hw->state_lock);
            if (h0 == 0x21U && h1 == 0x03U && hdr.payload_len >= 4U &&
                hdr.payload_len <= sizeof(hw->saved_discover_cmd) &&
                payload[2] == (uint8_t)(hdr.payload_len - 3U)) {
                memcpy(hw->saved_discover_cmd, payload, hdr.payload_len);
                hw->saved_discover_len = (uint16_t)hdr.payload_len;
                hw->has_saved_discover_cmd = 1;
                hw->screen_off_lpm = 0;
            }
            dijun_hce_observe_tx(&hw->hce, payload, hdr.payload_len);
            pthread_mutex_unlock(&hw->state_lock);
            int werr = 0;
            ssize_t w = write_hw_nci_serialized(hw, hw->dev_fd, payload, hdr.payload_len, &werr);
            rc = (w == (ssize_t)hdr.payload_len) ? 0 : -1;
            nfc_diag_log_tx_frame(hw->cfg, hdr.payload_len, w, werr, h0, h1, h2, rc);
            (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        } else {
            rc = -1;
            (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        }
        break;
    }

    case DIJUN_NFC_MSG_SET_HCE_CONFIG: {
        if (hdr.payload_len >= 6U) {
            uint8_t sel = payload[0];
            uint8_t ulen = payload[1];
            if ((ulen == 4U || ulen == 7U || ulen == 10U) &&
                (uint32_t)(2U + ulen) <= hdr.payload_len) {
                pthread_mutex_lock(&hw->state_lock);
                hw->hce.la_sel_info = sel;
                hw->hce.uid_len = ulen;
                memcpy(hw->hce.uid, payload + 2U, ulen);
                pthread_mutex_unlock(&hw->state_lock);
                rc = 0;
            } else {
                rc = -1;
            }
        } else {
            rc = -1;
        }
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;
    }

    case DIJUN_NFC_MSG_GET_HCE_STATE: {
        struct dijun_nfc_hce_state_snap snap;
        pthread_mutex_lock(&hw->state_lock);
        dijun_hce_get_snapshot(&hw->hce, &snap);
        pthread_mutex_unlock(&hw->state_lock);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, &snap, (uint32_t)sizeof(snap));
        break;
    }

    case DIJUN_NFC_MSG_ESE_POWER_CTL: {
        /* BUG-NFC-3A: Single-owner execution of DIJUN_NFC_IOCTL_ESE_PWR on persistent dev_fd */
        if (hdr.arg0 < 0 || hdr.arg0 > (int32_t)DIJUN_ESE_RST_PROT_DIS) {
            rc = -1;
        } else if (hw->mock_mode) {
            rc = 0;
        } else {
            if (hw->dev_fd < 0) {
                (void)ensure_hw_opened(hw, false);
            }
            if (hw->dev_fd >= 0) {
                int ir = ioctl(hw->dev_fd, DIJUN_NFC_IOCTL_ESE_PWR, (unsigned long)(uint32_t)hdr.arg0);
                rc = (ir >= 0) ? ir : -1;
            } else {
                rc = -1;
            }
        }
        nfc_diag_log(hw->cfg, "ese_pwr_ctl arg=%d mock=%d rc=%d", hdr.arg0, hw->mock_mode, rc);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;
    }

    case DIJUN_NFC_MSG_SELECT_ACCESS_CARD: {
        pthread_mutex_lock(&hw->state_lock);
        if (hdr.payload_len >= 6U) {
            uint8_t sak = payload[0];
            uint8_t ulen = payload[1];
            if ((ulen == 4U || ulen == 7U || ulen == 10U) &&
                (uint32_t)(2U + ulen) <= hdr.payload_len) {
                int slot = dijun_hce_add_access_card(&hw->hce, payload + 2U, ulen, sak, NULL, "quick-card");
                rc = (slot >= 0) ? dijun_hce_select_access_card(&hw->hce, (uint8_t)slot) : -1;
            } else {
                rc = -1;
            }
        } else if (hdr.arg0 >= 0 && hdr.arg0 < (int32_t)DIJUN_HCE_MAX_ACCESS_CARDS) {
            rc = dijun_hce_select_access_card(&hw->hce, (uint8_t)hdr.arg0);
        } else {
            rc = -1;
        }
        uint8_t cmd[128];
        size_t clen = 0U;
        if (rc == 0 && !hw->mock_mode && hw->dev_fd >= 0) {
            if (dijun_hce_build_listen_a_config_cmd(&hw->hce, cmd, sizeof(cmd), &clen) == 0 && clen > 0U) {
                (void)write_hw_nci_serialized(hw, hw->dev_fd, cmd, clen, NULL);
                dijun_hce_observe_tx(&hw->hce, cmd, (uint32_t)clen);
            }
        }
        pthread_mutex_unlock(&hw->state_lock);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;
    }

    case DIJUN_NFC_MSG_LOAD_DUAL_ROUTE: {
        uint8_t cmd[256];
        size_t clen = 0U;
        pthread_mutex_lock(&hw->state_lock);
        int brc = dijun_hce_build_routing_cmd(&hw->hce, cmd, sizeof(cmd), &clen);
        if (brc == 0 && clen > 0U) {
            if (hw->mock_mode) {
                dijun_hce_mock_handle_tx(&hw->hce, cmd, (uint32_t)clen, emit_async_nci_cb, hw);
                rc = 0;
            } else if (hw->dev_fd >= 0) {
                ssize_t w = write_hw_nci_serialized(hw, hw->dev_fd, cmd, clen, NULL);
                dijun_hce_observe_tx(&hw->hce, cmd, (uint32_t)clen);
                rc = (w == (ssize_t)clen) ? 0 : -1;
            } else {
                rc = -1;
            }
        } else {
            rc = -1;
        }
        pthread_mutex_unlock(&hw->state_lock);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;
    }

    case DIJUN_NFC_MSG_GET_ACCESS_VAULT: {
        uint8_t meta[4];
        pthread_mutex_lock(&hw->state_lock);
        meta[0] = hw->hce.access_card_count;
        meta[1] = hw->hce.active_access_card;
        meta[2] = hw->hce.quick_card_active;
        meta[3] = hw->hce.la_sel_info;
        pthread_mutex_unlock(&hw->state_lock);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, meta, (uint32_t)sizeof(meta));
        break;
    }

    case DIJUN_NFC_MSG_COMMIT_MANAGED_ROUTE: {
        rc = commit_managed_routing_hw(hw, payload, hdr.payload_len);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;
    }

    case DIJUN_NFC_MSG_POWER_CYCLE:
        if (!hw->mock_mode && hw->dev_fd >= 0) {
            sn220u_power_reset(hw->dev_fd);
            hw->ven_powered = 1;
        }
        pthread_mutex_lock(&hw->state_lock);
        hw->screen_off_lpm = 0;
        hw->hce.discover_active = 0U;
        hw->has_saved_discover_cmd = 0;
        hw->saved_discover_len = 0U;
        nfc_pll_guard_reset(&hw->pll_guard);
        pthread_mutex_unlock(&hw->state_lock);
        __atomic_store_n(&hw->pending_internal_set_cfg_rsp, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&hw->pending_rsp_set_ms, 0LL, __ATOMIC_RELEASE);
        pthread_mutex_lock(&hw->post_init_mu);
        hw->pending_internal_route_rsp = 0U;
        hw->pending_route_rsp_set_ms = 0LL;
        hw->pending_internal_deact_rsp = 0U;
        hw->pending_deact_rsp_set_ms = 0LL;
        hw->pending_internal_disc_rsp = 0U;
        hw->pending_disc_rsp_set_ms = 0LL;
        pthread_mutex_unlock(&hw->post_init_mu);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_IOCTL:
        if (!hw->mock_mode && hw->dev_fd >= 0 && hdr.arg0 >= 1 && hdr.arg0 <= 8) {
            int ir = ioctl(hw->dev_fd, DIJUN_NFC_IOCTL_SET_PWR, (unsigned long)(uint32_t)hdr.arg0);
            rc = (ir == 0) ? 0 : -1;
        } else {
            rc = 0;
        }
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, rc, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_PRE_DISCOVER:
        apply_hce_prediscover_hw(hw);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_DISC_SHUTDOWN:
        enter_screen_off_passive_listen(hw);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_CORE_INITIALIZED: {
        uint32_t rsp_ok = 0U;
        if (hw->mock_mode) {
            hw->post_init_applied_count = (uint32_t)DIJUN_SN220U_POST_INIT_CMD_COUNT;
            rsp_ok = hw->post_init_applied_count;
#if !DIJUN_SN220U_RF_CFG_BYOF_PRESENT
            nfc_diag_log(hw->cfg, "byof_missing: dijun_sn220u_rf_cfg.h not generated; mock post_init skipped");
#endif
        } else if (hw->dev_fd >= 0) {
#if DIJUN_SN220U_RF_CFG_BYOF_PRESENT
            int wait_ms = 80;
            const char *env_ms = getenv("DIJUN_NFC_POSTINIT_TIMEOUT_MS");
            if (env_ms && *env_ms) {
                int v = atoi(env_ms);
                if (v >= 0 && v <= 1000) wait_ms = v;
            }
            pthread_mutex_lock(&hw->post_init_mu);
            hw->in_post_init = 1;
            for (size_t ci = 0U; ci < DIJUN_SN220U_POST_INIT_CMD_COUNT; ++ci) {
                const struct dijun_sn220u_nci_blob *b = &kDijunSn220uPostInitCmds[ci];
                hw->post_init_rsp_ready = 0;
                hw->post_init_rsp_status = 0xFFU;
                pthread_mutex_unlock(&hw->post_init_mu);

                ssize_t w = write_hw_nci_serialized(hw, hw->dev_fd, b->bytes, b->len, NULL);
                pthread_mutex_lock(&hw->post_init_mu);
                if (w != (ssize_t)b->len) {
                    continue;
                }
                hw->post_init_applied_count++;
                if (wait_ms > 0 && hw->rx_started) {
                    struct timespec ts_dl;
                    clockid_t clk = hw->post_init_cv_mono ? CLOCK_MONOTONIC : CLOCK_REALTIME;
                    (void)clock_gettime(clk, &ts_dl);
                    ts_dl.tv_sec += wait_ms / 1000;
                    ts_dl.tv_nsec += (long)(wait_ms % 1000) * 1000000L;
                    if (ts_dl.tv_nsec >= 1000000000L) {
                        ts_dl.tv_sec += 1;
                        ts_dl.tv_nsec -= 1000000000L;
                    }
                    while (!hw->post_init_rsp_ready && !is_stopped()) {
                        if (pthread_cond_timedwait(&hw->post_init_cv, &hw->post_init_mu, &ts_dl) == ETIMEDOUT) {
                            break;
                        }
                    }
                    if (hw->post_init_rsp_ready && hw->post_init_rsp_status == 0x00U) {
                        rsp_ok++;
                    }
                }
            }
            hw->in_post_init = 0;
            pthread_mutex_unlock(&hw->post_init_mu);
            pthread_mutex_lock(&hw->state_lock);
            nfc_pll_guard_reset(&hw->pll_guard);
            pthread_mutex_unlock(&hw->state_lock);
            nfc_diag_log(hw->cfg, "sn220u_post_init cmds=%zu sent=%u rsp_ok=%u clk=38.4MHz_PLL",
                         DIJUN_SN220U_POST_INIT_CMD_COUNT, hw->post_init_applied_count, rsp_ok);
#else
            (void)rsp_ok;
            nfc_diag_log(hw->cfg, "byof_missing: dijun_sn220u_rf_cfg.h not generated; generate via tools/byof/generate_byof_configs.py nfc");
#endif
        }
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;
    }

    case DIJUN_NFC_MSG_CONTROL_GRANTED:
    case DIJUN_NFC_MSG_FACTORY_RESET:
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_MIN_CLOSE:
        /* Keep VEN=1 + passive Listen-only CE on MIN_CLOSE */
        enter_screen_off_passive_listen(hw);
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    case DIJUN_NFC_MSG_CLOSE:
        /* BUG-NFC-3C: Assert VEN=0 ONLY when bShutdown != 0 (explicit user NFC toggle OFF).
         * On bShutdown == 0, retain VEN=1 + passive Listen-only CE for screen-off transit! */
        if (hdr.arg0 != 0) {
            shutdown_hw_explicit_off(hw);
        } else {
            enter_screen_off_passive_listen(hw);
        }
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, 0, hdr.seq, NULL, 0);
        break;

    default:
        (void)send_pkt_fd(tx_mu, cli_fd, DIJUN_NFC_MSG_REPLY, -1, hdr.seq, NULL, 0);
        break;
    }
    return true;
}

#ifndef DIJUN_NFC_BRIDGE_NO_MAIN
int main(int argc, char **argv)
{
    struct bridge_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_path = getenv("DIJUN_NFC_SOCK");
    if (!cfg.sock_path || !*cfg.sock_path) cfg.sock_path = DIJUN_NFC_SIDECAR_SOCK;
    cfg.dev_path = getenv("DIJUN_NFC_DEV");
    if (!cfg.dev_path || !*cfg.dev_path) cfg.dev_path = DIJUN_NFC_DEV_NODE;
    cfg.diag_log = getenv("DIJUN_NFC_BRIDGE_LOG");
    cfg.mock_mode = (getenv("DIJUN_NFC_MOCK") && atoi(getenv("DIJUN_NFC_MOCK")) != 0);
    cfg.auto_hce_prediscover = (getenv("DIJUN_NFC_AUTO_HCE") && atoi(getenv("DIJUN_NFC_AUTO_HCE")) != 0);

    for (int i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "--sock") == 0 || strcmp(argv[i], "--socket") == 0) && i + 1 < argc) {
            cfg.sock_path = argv[++i];
        } else if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            cfg.dev_path = argv[++i];
        } else if (strcmp(argv[i], "--ready-file") == 0 && i + 1 < argc) {
            cfg.ready_file = argv[++i];
        } else if (strcmp(argv[i], "--diag-log") == 0 && i + 1 < argc) {
            cfg.diag_log = argv[++i];
        } else if (strcmp(argv[i], "--metrics-out") == 0 && i + 1 < argc) {
            cfg.metrics_out = argv[++i];
        } else if (strcmp(argv[i], "--mock-nfc") == 0) {
            cfg.mock_mode = 1;
        } else if (strcmp(argv[i], "--once") == 0) {
            cfg.once_mode = 1;
        } else if (strcmp(argv[i], "--allow-uid") == 0 && i + 1 < argc) {
            const char *us = argv[++i];
            char *endp = NULL;
            errno = 0;
            unsigned long uv = (us[0] >= '0' && us[0] <= '9') ? strtoul(us, &endp, 10) : 0UL;
            if (errno != 0 || endp == NULL || endp == us || *endp != '\0' ||
                uv > (unsigned long)UINT32_MAX || (uid_t)uv == (uid_t)-1) {
                return 2;
            }
            cfg.extra_uid = (uid_t)uv;
            cfg.has_extra_uid = 1;
        }
    }

    int fw_ok = (access("/vendor/lib64/libsn220u_fw.so", R_OK) == 0) ? 1 : 0;
    int dev_ok = (nfc_path_is_canonical_safe(cfg.dev_path) && access(cfg.dev_path, F_OK) == 0) ? 1 : 0;
    nfc_diag_prepare_startup(&cfg);
    nfc_diag_log(&cfg, "bridge-build=%s pid=%d uid=%u sock=%s dev=%s chip=%s mock=%d fw_ok=%d dev_ok=%d",
                 NFC_BRIDGE_TAG, (int)getpid(), (unsigned)getuid(),
                 cfg.sock_path, cfg.dev_path, get_cached_nfc_chip_type(),
                 cfg.mock_mode, fw_ok, dev_ok);

    int stop_pipe[2] = { -1, -1 };
    if (pipe2(stop_pipe, O_CLOEXEC | O_NONBLOCK) == 0) {
        g_stop_wfd = stop_pipe[1];
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa_term;
    memset(&sa_term, 0, sizeof(sa_term));
    sa_term.sa_handler = on_sig;
    (void)sigaction(SIGTERM, &sa_term, NULL);
    (void)sigaction(SIGINT, &sa_term, NULL);

    struct sigaction sa_usr1;
    memset(&sa_usr1, 0, sizeof(sa_usr1));
    sa_usr1.sa_handler = on_sigusr1;
    sigemptyset(&sa_usr1.sa_mask);
    sa_usr1.sa_flags = 0;
    (void)sigaction(SIGUSR1, &sa_usr1, NULL);

    if (!nfc_path_is_canonical_safe(cfg.sock_path)) {
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        return 1;
    }
    ensure_parent_dir(cfg.sock_path);
    {
        struct stat sst;
        if (lstat(cfg.sock_path, &sst) == 0) {
            if (!S_ISSOCK(sst.st_mode)) {
                g_stop_wfd = -1;
                if (stop_pipe[0] >= 0) close(stop_pipe[0]);
                if (stop_pipe[1] >= 0) close(stop_pipe[1]);
                return 1;
            }
            (void)unlink(cfg.sock_path);
        } else if (errno != ENOENT) {
            g_stop_wfd = -1;
            if (stop_pipe[0] >= 0) close(stop_pipe[0]);
            if (stop_pipe[1] >= 0) close(stop_pipe[1]);
            return 1;
        }
    }

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        return 1;
    }

    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    if (strlen(cfg.sock_path) >= sizeof(sun.sun_path)) {
        close(lfd);
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        return 1;
    }
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", cfg.sock_path);

    mode_t prev_um = umask(0111);
    int brc = bind(lfd, (struct sockaddr *)&sun, sizeof(sun));
    (void)umask(prev_um);
    if (brc != 0) {
        close(lfd);
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        return 1;
    }
    if (chown(cfg.sock_path, 0, (gid_t)DIJUN_UID_NFC_HOST) == 0) {
        (void)chmod(cfg.sock_path, 0660);
    }

    if (listen(lfd, 8) != 0) {
        close(lfd);
        (void)unlink(cfg.sock_path);
        g_stop_wfd = -1;
        if (stop_pipe[0] >= 0) close(stop_pipe[0]);
        if (stop_pipe[1] >= 0) close(stop_pipe[1]);
        return 1;
    }

    struct nfc_hw_owner hw;
    memset(&hw, 0, sizeof(hw));
    hw.cfg = &cfg;
    hw.dev_fd = -1;
    hw.nci_cli_fd = -1;
    hw.mock_mode = cfg.mock_mode;
    pthread_mutex_init(&hw.cli_tx_lock, NULL);
    pthread_mutex_init(&hw.dev_tx_lock, NULL);
    pthread_mutex_init(&hw.state_lock, NULL);
    pthread_mutex_init(&hw.post_init_mu, NULL);
    {
        pthread_condattr_t cattr;
        if (pthread_condattr_init(&cattr) == 0) {
            if (pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) == 0 &&
                pthread_cond_init(&hw.post_init_cv, &cattr) == 0) {
                hw.post_init_cv_mono = 1;
            } else {
                pthread_cond_init(&hw.post_init_cv, NULL);
            }
            pthread_condattr_destroy(&cattr);
        } else {
            pthread_cond_init(&hw.post_init_cv, NULL);
        }
    }
    nfc_pll_guard_reset(&hw.pll_guard);
    dijun_hce_state_init(&hw.hce);
    {
        const char *vault_conf = getenv("DIJUN_NFC_ACCESS_CONF");
        if (!vault_conf || !vault_conf[0]) vault_conf = NFC_ACCESS_CONF_DEF;
        (void)dijun_hce_load_access_vault_file(&hw.hce, vault_conf);
    }

    if (cfg.ready_file && cfg.ready_file[0]) {
        int rfd = nfc_open_reg_nofollow(cfg.ready_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (rfd >= 0) {
            static const char ok[] = "READY\n";
            (void)write(rfd, ok, sizeof(ok) - 1U);
            close(rfd);
        }
    }

    int cfds[NFC_MAX_CLIENTS];
    for (size_t i = 0; i < NFC_MAX_CLIENTS; ++i) cfds[i] = -1;
    uint64_t loop_iters = 0ULL;
    bool had_client = false;

    while (!is_stopped()) {
        loop_iters++;
        struct pollfd pfds[2 + NFC_MAX_CLIENTS];
        int slot_map[2 + NFC_MAX_CLIENTS];
        nfds_t nf = 0;

        pfds[nf] = (struct pollfd){ .fd = lfd, .events = POLLIN, .revents = 0 };
        slot_map[nf++] = -1;
        if (stop_pipe[0] >= 0) {
            pfds[nf] = (struct pollfd){ .fd = stop_pipe[0], .events = POLLIN, .revents = 0 };
            slot_map[nf++] = -2;
        }
        for (size_t i = 0; i < NFC_MAX_CLIENTS; ++i) {
            if (cfds[i] >= 0) {
                pfds[nf] = (struct pollfd){ .fd = cfds[i], .events = POLLIN | POLLHUP | POLLERR, .revents = 0 };
                slot_map[nf++] = (int)i;
            }
        }

        /* BH13 zero-idle power invariant: pure blocking poll(-1) */
        int pr = poll(pfds, nf, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        for (nfds_t k = 0; k < nf; ++k) {
            if (pfds[k].revents == 0) continue;
            if (slot_map[k] == -2) {
                uint8_t drain[16];
                while (read(stop_pipe[0], drain, sizeof(drain)) > 0) {}
                continue;
            }
            if (slot_map[k] == -1) {
                int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (cfd < 0) continue;
                if (check_peer_cred(cfd, &cfg) != 0) {
                    close(cfd);
                    continue;
                }
                int placed = -1;
                for (size_t i = 0; i < NFC_MAX_CLIENTS; ++i) {
                    if (cfds[i] < 0) {
                        cfds[i] = cfd;
                        placed = (int)i;
                        had_client = true;
                        break;
                    }
                }
                if (placed < 0) close(cfd);
                continue;
            }

            int slot = slot_map[k];
            int cfd = cfds[slot];
            if (cfd < 0) continue;
            bool alive = true;
            if (pfds[k].revents & POLLIN) {
                alive = handle_one_client_packet(&hw, cfd);
            }
            if (!alive || (pfds[k].revents & (POLLHUP | POLLERR | POLLNVAL))) {
                bool was_nci_cli = false;
                pthread_mutex_lock(&hw.cli_tx_lock);
                if (hw.nci_cli_fd == cfd) {
                    hw.nci_cli_fd = -1;
                    was_nci_cli = true;
                }
                pthread_mutex_unlock(&hw.cli_tx_lock);
                close(cfd);
                cfds[slot] = -1;
                /* BUG-NFC-3C: Client disconnect keeps VEN=1 + passive Listen-only CE! */
                if (was_nci_cli && hw.ven_powered) {
                    enter_screen_off_passive_listen(&hw);
                }
                if (cfg.once_mode && had_client) {
                    bool any_left = false;
                    for (size_t i = 0; i < NFC_MAX_CLIENTS; ++i) {
                        if (cfds[i] >= 0) any_left = true;
                    }
                    if (!any_left) __atomic_store_n(&g_stop, 1, __ATOMIC_RELEASE);
                }
            }
        }
    }

    for (size_t i = 0; i < NFC_MAX_CLIENTS; ++i) {
        if (cfds[i] >= 0) close(cfds[i]);
    }
    shutdown_hw_explicit_off(&hw);
    pthread_cond_destroy(&hw.post_init_cv);
    pthread_mutex_destroy(&hw.post_init_mu);
    pthread_mutex_destroy(&hw.state_lock);
    pthread_mutex_destroy(&hw.dev_tx_lock);
    pthread_mutex_destroy(&hw.cli_tx_lock);

    g_stop_wfd = -1;
    if (stop_pipe[0] >= 0) close(stop_pipe[0]);
    if (stop_pipe[1] >= 0) close(stop_pipe[1]);
    close(lfd);
    {
        struct stat est;
        if (lstat(cfg.sock_path, &est) == 0 && S_ISSOCK(est.st_mode)) {
            (void)unlink(cfg.sock_path);
        }
    }

    if (cfg.metrics_out && cfg.metrics_out[0]) {
        struct timespec cput = {0, 0};
        (void)clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &cput);
        double cpu_ms = (double)cput.tv_sec * 1000.0 + (double)cput.tv_nsec / 1000000.0;
        int mfd = nfc_open_reg_nofollow(cfg.metrics_out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (mfd >= 0) {
            char mbuf[160];
            int mn = snprintf(mbuf, sizeof(mbuf),
                              "loop_iterations=%llu\ncpu_time_ms=%.3f\n",
                              (unsigned long long)loop_iters, cpu_ms);
            if (mn > 0) (void)write(mfd, mbuf, (size_t)mn);
            close(mfd);
        }
    }
    return 0;
}
#endif /* DIJUN_NFC_BRIDGE_NO_MAIN */
