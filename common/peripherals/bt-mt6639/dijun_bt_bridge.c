/* SPDX-License-Identifier: Apache-2.0 */
/*
 * dijun_bt_bridge.c - Static AArch64 Bluetooth 5.4 H4 Unix-domain bridge for dijun MT6639
 * Module #06 WS-B (mod06-wsb-bt-bridge-20261205):
 *
 * Bridges HMOS NEXT (.115) fusion_host (/dev/unix/socket/dijun.bt.h4) to:
 *   1. MediaTek Connac3 /dev/stpbt character device (btmtk_uart_unify.ko) [default],
 *   2. Raw H4 UART tty (e.g. /dev/ttyXR0 @ 921600/3000000 8N1 CRTSCTS), or
 *   3. Built-in BT 5.4 Mock HCI controller (--mock-hci) for offline sanitizer tests.
 *
 * Key guarantees (PLAN-CARD-MOD06.md s5.1 / s5.2):
 *   - Layer 1: Zero-latency intercept for 0xFD61 (HwBtmReadTransPerform) -> returns standard
 *     HCI Command Complete 04 0E 04 01 61 FD 01 (num_hci_cmd_pkts=1, status=0x01).
 *   - Strict passthrough (never blocked, never cached, never 800ms-timed-out):
 *     Core BT HCI (OGF != 0x3F), Google/Android standard VSC (0xFD53..0xFD5F), and
 *     OS4-verified native MediaTek MT6639 VSCs (0xFC1A, 0xFC2D, 0xFC6F, 0xFC72, 0xFC7A, ...).
 *   - Layer 2: Bounded watchdog (default --vsc-timeout-ms 800, range [100, 4000]) for the
 *     20 remaining static Huawei HiSilicon VSCs and any unknown OGF=0x3F VSCs, backed by
 *     a daemon-lifetime bounded LRU neg_cache (64 entries, optional atomic file persistence)
 *     so consecutive BT off/on toggles stay instant and zero-hang.
 *   - FIFO late-reply suppression with BT Core Vol 4 Part E s7.7.14 NOP credit resync
 *     (04 0E 03 <num_pkts> 00 00) when suppressing a late ACK while host credits == 0.
 *   - Hard open_retry_ms guard: default 2500ms, hard-clamped [100, 4000]ms (< 4500ms
 *     bluetooth_service hci.startup_timer); negative/malformed CLI args rejected (exit 2).
 *   - Switchable OS4 GORMcmd_HCC_Set_Voice_interface 8-byte H4 frame injection:
 *     01 72 FC 04 49 00 80 00 (opcode 0xFC72), default OFF (first-test baseline),
 *     toggleable via --inject-fc72 / --fc72-mode <off|fwcfg|post-reset> or
 *     DIJUN_BT_INJECT_FC72=<0|1|fwcfg|post-reset>.
 *   - Power-of-two 128 KiB H4 ring buffers (full 65540 B max ACL) with non-blocking
 *     backend I/O (aligned with OS4 init_uart O_NONBLOCK) and full split/sticky/short-IO handling.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "dijun_bt_core.h"
#include "dijun_lhdcv5_avdtp_proxy.h"

#define BT_BRIDGE_BUILD_TAG       "mod06-wsb-bt-bridge-20261205"
#define BT_BRIDGE_SEC2_TAG        "r3p1-sec2-eof-guard-20261207"
#define BT_BRIDGE_DIAG_DEFAULT    "/data/vendor/bluetooth/bt_bridge_diag.log"
#define BT_BRIDGE_DIAG_MAX_BYTES  65536U
#define BT_BRIDGE_DIAG_MAX_LINES  256U
#define BT_BRIDGE_IO_TIMEOUT_MS   2000
#define BT_BRIDGE_HS_IO_TIMEOUT_MS 500
#define BT_BRIDGE_MOCK_DROP_CAP   8U
#define BT_BRIDGE_FAULT_CC_CAP    64U
#define BT_BRIDGE_FAULT_HS_CAP    16U

#define BT_RC_OK                  0
#define BT_RC_BACKEND_ERR         (-1)
#define BT_RC_CLIENT_ERR          (-2)
#define BT_RC_BACKEND_TIMEOUT     (-3)

typedef enum {
    BT_SESS_INIT       = 0, /* Accepted; awaiting 0-byte probe, DBH1 handshake, or raw H4 */
    BT_SESS_READY_IDLE = 1, /* DBH1 handshake OK; backend open, awaiting first H4 frame */
    BT_SESS_ACTIVE     = 2, /* Active raw H4 streaming session */
} BtSessionState;

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
    (void)sig;
    g_stop = 1;
}

typedef enum {
    BACKEND_STPBT = 0,
    BACKEND_TTY   = 1,
    BACKEND_MOCK  = 2,
} BtBackendKind;

typedef struct {
    const char   *sock_path;
    const char   *dev_path;
    const char   *neg_cache_file;
    BtBackendKind kind;
    uint32_t      baud;
    uint32_t      open_retry_ms;
    uint32_t      vsc_timeout_ms;
    uint32_t      fc72_timeout_ms;
    uint32_t      fault_hold_ms;   /* 0 = hold until peer close, new peer on lfd, or signal */
    DijunFc72Mode fc72_mode;
    int           block_huawei_all;
    int           enable_lhdcv5_proxy; /* Default 0 (opt-in via --lhdcv5-proxy or DIJUN_BT_LHDCV5_PROXY=1) */
    int           wait_dev;
    int           wait_dev_set;
    int           allow_self_uid;
    uint32_t      max_h4_sessions; /* 0 = unlimited */
    uint16_t      dyn_block[DIJUN_VSC_DYN_BLOCK_CAP];
    size_t        dyn_block_len;
    uint16_t      mock_drop_vsc[BT_BRIDGE_MOCK_DROP_CAP];
    size_t        mock_drop_len;
    int           mock_drop_fc72;
} BridgeConfig;

typedef struct {
    DijunH4Ring                   c2b;
    DijunH4Ring                   b2c;
    uint8_t                       c2b_scratch[DIJUN_H4_MAX_FRAME_LEN];
    uint8_t                       b2c_scratch[DIJUN_H4_MAX_FRAME_LEN];
    struct dijun_lhdcv5_proxy_ctx lhdcv5_proxy;
    int                           lhdcv5_proxy_ready;
    uint8_t                       lhdcv5_tx_buf[DIJUN_LHDCV5_PROXY_MAX_FRAME_BYTES];
    uint8_t                       lhdcv5_rx_buf[DIJUN_LHDCV5_PROXY_MAX_FRAME_BYTES];
} SessionBuffers;

static pthread_mutex_t g_diag_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned int g_diag_lines = 0U;
static int g_diag_capped = 0;

static uint64_t now_mono_ms(void)
{
    static uint64_t s_fallback_ms = 0ULL;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return __atomic_fetch_add(&s_fallback_ms, 50ULL, __ATOMIC_RELAXED);
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void __attribute__((format(printf, 1, 2))) diag_log_line(const char *fmt, ...)
{
    char body[320];
    pthread_mutex_lock(&g_diag_lock);
    if (g_diag_capped) {
        pthread_mutex_unlock(&g_diag_lock);
        return;
    }
    if (g_diag_lines >= BT_BRIDGE_DIAG_MAX_LINES) {
        snprintf(body, sizeof(body), "vdi-build=%s capped=1 reason=line_limit\n",
                 BT_BRIDGE_BUILD_TAG);
        g_diag_capped = 1;
    } else {
        va_list ap;
        va_start(ap, fmt);
        int n = vsnprintf(body, sizeof(body), fmt, ap);
        va_end(ap);
        if (n <= 0) {
            pthread_mutex_unlock(&g_diag_lock);
            return;
        }
        g_diag_lines++;
    }
    pthread_mutex_unlock(&g_diag_lock);

    const char *path = getenv("DIJUN_BT_BRIDGE_LOG");
    if (!path || !*path) {
        path = BT_BRIDGE_DIAG_DEFAULT;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (fd < 0) {
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return;
    }
    if (st.st_size >= 0 && (uint64_t)st.st_size >= (uint64_t)BT_BRIDGE_DIAG_MAX_BYTES) {
        int emit_cap = 0;
        pthread_mutex_lock(&g_diag_lock);
        if (!g_diag_capped) {
            g_diag_capped = 1;
            emit_cap = 1;
        }
        pthread_mutex_unlock(&g_diag_lock);
        if (emit_cap) {
            const char cap_msg[] = "vdi-build=" BT_BRIDGE_BUILD_TAG " capped=1 reason=64KiB_limit\n";
            (void)write(fd, cap_msg, sizeof(cap_msg) - 1U);
        }
        close(fd);
        return;
    }
    size_t blen = strlen(body);
    if (blen >= sizeof(body)) {
        blen = sizeof(body) - 1U;
    }
    if (blen > 0U && body[blen - 1U] != '\n') {
        body[blen - 1U] = '\n';
    }
    (void)write(fd, body, blen);
    close(fd);
}

static void bridge_sleep_ms(unsigned int ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    (void)nanosleep(&ts, NULL);
}

static int write_all_bounded(int fd, int is_sock, const uint8_t *data, size_t len, int timeout_ms)
{
    if (len == 0U) {
        return 0;
    }
    uint64_t deadline = now_mono_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 1);
    size_t off = 0U;
    unsigned int eagain_fast_streak = 0U;
    while (off < len) {
        if (g_stop) {
            return -EINTR;
        }
        ssize_t n;
        if (is_sock) {
            n = send(fd, data + off, len - off, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n < 0 && (errno == ENOTSOCK || errno == EOPNOTSUPP)) {
                n = write(fd, data + off, len - off);
            }
        } else {
            n = write(fd, data + off, len - off);
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                uint64_t now = now_mono_ms();
                if (now >= deadline) {
                    return -ETIMEDOUT;
                }
                uint64_t rem = deadline - now;
                int pto = rem > 200ULL ? 200 : (int)rem;
                struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
                int prc = poll(&pfd, 1, pto);
                if (prc < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    return -errno;
                }
                if (prc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                    return is_sock ? -EPIPE : -EIO;
                }
                if (!is_sock && prc > 0 && (pfd.revents & POLLOUT)) {
                    /*
                     * btmtk_uart_unify.ko::BT_poll unconditionally asserts POLLOUT (0x104)
                     * even when __bt_write returns -EAGAIN; back off 1..5ms on instant POLLOUT
                     * wakeups without progress to prevent a 100% CPU busy-spin.
                     */
                    uint64_t after = now_mono_ms();
                    if (after <= now) {
                        eagain_fast_streak++;
                        if (eagain_fast_streak >= 2U && after < deadline) {
                            uint64_t left = deadline - after;
                            unsigned int backoff = (eagain_fast_streak < 5U) ? 1U : 5U;
                            if ((uint64_t)backoff > left) {
                                backoff = (unsigned int)left;
                            }
                            bridge_sleep_ms(backoff);
                        }
                    } else {
                        eagain_fast_streak = 0U;
                    }
                }
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return is_sock ? -EPIPE : -EIO;
        }
        off += (size_t)n;
        eagain_fast_streak = 0U;
    }
    return 0;
}

static int send_synth_cc_unknown(int client_fd, uint16_t opcode)
{
    uint8_t rsp[7];
    dijun_vsc_build_cc_unknown(opcode, rsp);
    return write_all_bounded(client_fd, 1, rsp, sizeof(rsp), BT_BRIDGE_IO_TIMEOUT_MS);
}

static int send_synth_cc_status(int client_fd, uint16_t opcode, uint8_t status, int timeout_ms)
{
    uint8_t rsp[7];
    dijun_bt_build_cc_status(opcode, status, rsp);
    return write_all_bounded(client_fd, 1, rsp, sizeof(rsp), timeout_ms);
}

static int send_hw_error_evt(int client_fd, uint8_t hw_code, int timeout_ms)
{
    uint8_t evt[4];
    dijun_bt_build_hw_error(hw_code, evt);
    return write_all_bounded(client_fd, 1, evt, sizeof(evt), timeout_ms);
}

static uint8_t clamp_errno_u8(int err_pos)
{
    if (err_pos <= 0 || err_pos > 255) {
        return (uint8_t)EIO;
    }
    return (uint8_t)err_pos;
}

static int send_hs_ok(int client_fd)
{
    static const uint8_t ok[DIJUN_BT_HS_LEN] = {
        DIJUN_BT_HS_OK_0, DIJUN_BT_HS_OK_1, DIJUN_BT_HS_OK_2, DIJUN_BT_HS_OK_3
    };
    return write_all_bounded(client_fd, 1, ok, sizeof(ok), BT_BRIDGE_HS_IO_TIMEOUT_MS);
}

static int send_hs_err(int client_fd, int err_pos)
{
    uint8_t nack[DIJUN_BT_HS_LEN] = {
        DIJUN_BT_HS_ERR_0, DIJUN_BT_HS_ERR_1, DIJUN_BT_HS_ERR_2, clamp_errno_u8(err_pos)
    };
    return write_all_bounded(client_fd, 1, nack, sizeof(nack), BT_BRIDGE_HS_IO_TIMEOUT_MS);
}

static int client_peer_hung_up(int client_fd)
{
    struct pollfd pfd = { .fd = client_fd, .events = 0, .revents = 0 };
#ifdef POLLRDHUP
    pfd.events = POLLRDHUP;
#endif
    int prc = poll(&pfd, 1, 0);
    if (prc <= 0) {
        return 0;
    }
#ifdef POLLRDHUP
    return (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL)) != 0;
#else
    return (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0;
#endif
}

static int is_hs_req_prefix(const DijunH4Ring *r, size_t check_len)
{
    static const uint8_t magic[DIJUN_BT_HS_LEN] = {
        DIJUN_BT_HS_REQ_0, DIJUN_BT_HS_REQ_1, DIJUN_BT_HS_REQ_2, DIJUN_BT_HS_REQ_3
    };
    if (check_len > DIJUN_BT_HS_LEN || check_len > r->len) {
        return 0;
    }
    for (size_t i = 0; i < check_len; ++i) {
        if (r->buf[(r->head + i) & DIJUN_H4_RING_MASK] != magic[i]) {
            return 0;
        }
    }
    return 1;
}

static int send_nop_credit_update_timeout(int client_fd, uint8_t num_pkts, int timeout_ms)
{
    uint8_t rsp[6];
    dijun_vsc_build_nop_credit(num_pkts, rsp);
    return write_all_bounded(client_fd, 1, rsp, sizeof(rsp), timeout_ms);
}

static void maybe_persist_neg_cache(const BridgeConfig *cfg, DijunVscNegCache *nc)
{
    if (!cfg->neg_cache_file || !*cfg->neg_cache_file) {
        return;
    }
    int rc = dijun_vsc_neg_cache_save_file(nc, cfg->neg_cache_file);
    if (rc != 0) {
        diag_log_line("neg-cache-save-err err=%d\n", rc);
    }
}

static int expire_overdue_vscs(const BridgeConfig *cfg, DijunVscSession *sess,
                               DijunVscNegCache *nc, int client_fd, uint64_t now_ms)
{
    uint16_t op = 0U;
    int cached = 0;
    int dirty = 0;
    int any_dirty = 0;
    while (dijun_vsc_session_expire_one(sess, nc, now_ms, &op, &cached, &dirty)) {
        DijunVscClass cls = dijun_vsc_classify(op);
        diag_log_line("vsc-watchdog opcode=0x%04x class=%s action=synth_cc_0x01 count=%u cached=%d cache_sz=%zu\n",
                      (unsigned)op, dijun_vsc_class_name(cls),
                      sess->watchdog_synth_cnt, cached, dijun_vsc_neg_cache_size(nc));
        if (dirty) {
            any_dirty = 1;
        }
        if (send_synth_cc_unknown(client_fd, op) != 0) {
            if (any_dirty) {
                maybe_persist_neg_cache(cfg, nc);
            }
            return -1;
        }
    }
    if (any_dirty) {
        maybe_persist_neg_cache(cfg, nc);
    }
    return 0;
}

static int forward_or_suppress_evt_timeout(DijunVscSession *sess, int client_fd,
                                           const uint8_t *frame, size_t flen,
                                           int io_timeout_ms,
                                           DijunEvtDecision *dec_out)
{
    DijunEvtDecision dec;
    dijun_vsc_session_on_event(sess, frame, flen, &dec);
    if (dec_out) {
        *dec_out = dec;
    }
    if (dec.action == DIJUN_EVT_DROP_LATE) {
        diag_log_line("vsc-late-drop opcode=0x%04x evt=0x%02x num_pkts=%u count=%u\n",
                      (unsigned)dec.opcode, (unsigned)dec.evt_code,
                      (unsigned)dec.num_pkts, sess->late_suppress_cnt);
        return 0;
    }
    if (dec.action == DIJUN_EVT_DROP_EMIT_NOP_CREDIT) {
        diag_log_line("vsc-late-drop opcode=0x%04x evt=0x%02x num_pkts=%u count=%u credit_resync=%u\n",
                      (unsigned)dec.opcode, (unsigned)dec.evt_code,
                      (unsigned)dec.num_pkts, sess->late_suppress_cnt,
                      sess->credit_resync_cnt);
        return send_nop_credit_update_timeout(client_fd, dec.num_pkts, io_timeout_ms);
    }
    if (dec.was_tracked && dec.has_status && dec.status != HCI_ERR_SUCCESS) {
        DijunVscClass cls = dijun_vsc_classify(dec.opcode);
        diag_log_line("vsc-ctrl-err opcode=0x%04x class=%s evt=0x%02x status=0x%02x\n",
                      (unsigned)dec.opcode, dijun_vsc_class_name(cls),
                      (unsigned)dec.evt_code, (unsigned)dec.status);
    }
    return write_all_bounded(client_fd, 1, frame, flen, io_timeout_ms);
}

static int forward_or_suppress_evt(DijunVscSession *sess, int client_fd,
                                   const uint8_t *frame, size_t flen,
                                   DijunEvtDecision *dec_out)
{
    return forward_or_suppress_evt_timeout(sess, client_fd, frame, flen,
                                           BT_BRIDGE_IO_TIMEOUT_MS, dec_out);
}

/*
 * Injects OS4 GORMcmd_HCC_Set_Voice_interface 8-byte H4 frame (01 72 FC 04 49 00 80 00)
 * and awaits its Command Complete / Command Status with a strict bounded deadline.
 * Never deadlocks: on timeout, registers 0xFC72 in session late-suppress table and
 * returns 0 so Bluetooth continues booting cleanly.
 */
static int inject_fc72_voice_if(const BridgeConfig *cfg, DijunVscSession *sess,
                                SessionBuffers *sb, int dev_fd, int client_fd,
                                const char *stage)
{
    uint8_t fc72[DIJUN_BT_FC72_H4_LEN];
    dijun_bt_build_fc72_frame(fc72);
    uint64_t t0 = now_mono_ms();

    if (cfg->kind == BACKEND_MOCK) {
        if (cfg->mock_drop_fc72) {
            uint64_t deadline = t0 + (uint64_t)cfg->fc72_timeout_ms;
            while (!g_stop) {
                uint64_t now = now_mono_ms();
                if (now >= deadline) {
                    break;
                }
                struct pollfd pfd = { .fd = client_fd, .events = 0, .revents = 0 };
#ifdef POLLRDHUP
                pfd.events = POLLRDHUP;
#endif
                uint64_t rem = deadline - now;
                int prc = poll(&pfd, 1, rem > 50ULL ? 50 : (int)rem);
#ifdef POLLRDHUP
                if (prc > 0 && (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL))) {
#else
                if (prc > 0 && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))) {
#endif
                    diag_log_line("fc72-voice-cfg stage=%s action=client_gone mock=1\n", stage);
                    return BT_RC_CLIENT_ERR;
                }
            }
            if (g_stop) {
                return BT_RC_CLIENT_ERR;
            }
            dijun_vsc_session_suppress_push(sess, DIJUN_BT_OP_MTK_VOICE_IF);
            diag_log_line("fc72-voice-cfg stage=%s action=timeout mock=1 timeout_ms=%u\n",
                          stage, cfg->fc72_timeout_ms);
            return BT_RC_OK;
        }
        diag_log_line("fc72-voice-cfg stage=%s action=ack mock=1 evt=0x0e status=0x00 elapsed_ms=0\n",
                      stage);
        return BT_RC_OK;
    }

    int wrc = write_all_bounded(dev_fd, 0, fc72, sizeof(fc72), (int)cfg->fc72_timeout_ms);
    if (wrc != 0) {
        diag_log_line("fc72-voice-cfg stage=%s action=write_err err=%d\n", stage, wrc);
        if (wrc == -EINTR && g_stop) {
            return BT_RC_CLIENT_ERR;
        }
        return (wrc == -ETIMEDOUT) ? BT_RC_BACKEND_TIMEOUT : BT_RC_BACKEND_ERR;
    }

    uint64_t deadline = t0 + (uint64_t)cfg->fc72_timeout_ms;
    while (!g_stop) {
        for (;;) {
            ssize_t flen = dijun_h4_ring_peek_frame(&sb->b2c);
            if (flen == 0) {
                break;
            }
            if (flen < 0) {
                diag_log_line("fc72-voice-cfg stage=%s action=framing_err err=%zd\n", stage, flen);
                return BT_RC_BACKEND_ERR;
            }
            const uint8_t *ef = dijun_h4_ring_peek_linear(&sb->b2c, (size_t)flen,
                                                          sb->b2c_scratch, sizeof(sb->b2c_scratch));
            if (!ef) {
                return BT_RC_BACKEND_ERR;
            }
            uint8_t evt = 0U, st = 0xffU, np = 1U;
            if (dijun_hci_frame_is_cmd_ack(ef, (size_t)flen, DIJUN_BT_OP_MTK_VOICE_IF,
                                           &evt, &st, &np)) {
                sess->host_known_credits = np;
                dijun_h4_ring_consume(&sb->b2c, (size_t)flen);
                uint64_t dt = now_mono_ms() - t0;
                diag_log_line("fc72-voice-cfg stage=%s action=ack evt=0x%02x status=0x%02x num_pkts=%u elapsed_ms=%llu\n",
                              stage, (unsigned)evt, (unsigned)st, (unsigned)np,
                              (unsigned long long)dt);
                return BT_RC_OK;
            }
            /* Unrelated controller event arrived before 0xFC72 ACK: preserve within fc72 deadline */
            uint64_t fnow = now_mono_ms();
            int fwd_to = (fnow < deadline)
                             ? (int)((deadline - fnow) > (uint64_t)BT_BRIDGE_IO_TIMEOUT_MS
                                         ? (uint64_t)BT_BRIDGE_IO_TIMEOUT_MS
                                         : (deadline - fnow))
                             : 1;
            int frc = forward_or_suppress_evt_timeout(sess, client_fd, ef, (size_t)flen,
                                                      fwd_to, NULL);
            dijun_h4_ring_consume(&sb->b2c, (size_t)flen);
            if (frc != 0) {
                return BT_RC_CLIENT_ERR;
            }
        }

        uint64_t now = now_mono_ms();
        if (now >= deadline) {
            break;
        }
        size_t contig = 0U;
        uint8_t *wp = dijun_h4_ring_write_ptr(&sb->b2c, &contig);
        if (!wp || contig == 0U) {
            diag_log_line("fc72-voice-cfg stage=%s action=rx_full\n", stage);
            return BT_RC_BACKEND_ERR;
        }

        struct pollfd pfds[2];
        pfds[0].fd = dev_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = client_fd;
#ifdef POLLRDHUP
        pfds[1].events = POLLRDHUP; /* Wake on peer close/SHUT_WR without spinning on unread bytes */
#else
        pfds[1].events = 0;
#endif
        pfds[1].revents = 0;

        uint64_t rem = deadline - now;
        int pto = rem > 100ULL ? 100 : (int)rem;
        int prc = poll(pfds, 2, pto);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return BT_RC_BACKEND_ERR;
        }
        if (prc == 0) {
            continue;
        }
#ifdef POLLRDHUP
        if (pfds[1].revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL)) {
#else
        if (pfds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) {
#endif
            diag_log_line("fc72-voice-cfg stage=%s action=client_gone\n", stage);
            return BT_RC_CLIENT_ERR;
        }
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
            if (pfds[0].revents & POLLNVAL) {
                return BT_RC_BACKEND_ERR;
            }
            ssize_t n = read(dev_fd, wp, contig);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (pfds[0].revents & (POLLHUP | POLLERR)) {
                        return BT_RC_BACKEND_ERR;
                    }
                    continue;
                }
                return BT_RC_BACKEND_ERR;
            }
            if (n == 0) {
                return BT_RC_BACKEND_ERR;
            }
            if (dijun_h4_ring_commit_write(&sb->b2c, (size_t)n) != 0) {
                return BT_RC_BACKEND_ERR;
            }
        }
    }

    if (g_stop) {
        return BT_RC_CLIENT_ERR;
    }
    dijun_vsc_session_suppress_push(sess, DIJUN_BT_OP_MTK_VOICE_IF);
    diag_log_line("fc72-voice-cfg stage=%s action=timeout timeout_ms=%u\n",
                  stage, cfg->fc72_timeout_ms);
    return BT_RC_OK;
}

static int drain_b2c_ring(const BridgeConfig *cfg, DijunVscSession *sess,
                          SessionBuffers *sb, int dev_fd, int client_fd,
                          int *fc72_done)
{
    for (;;) {
        ssize_t flen = dijun_h4_ring_peek_frame(&sb->b2c);
        if (flen == 0) {
            return 0;
        }
        if (flen < 0) {
            uint8_t first_b = (sb->b2c.len > 0U)
                                  ? sb->b2c.buf[sb->b2c.head & DIJUN_H4_RING_MASK]
                                  : 0U;
            fprintf(stderr, "[ERR] Invalid controller H4 frame err=%zd byte=0x%02x\n",
                    flen, (unsigned)first_b);
            diag_log_line("h4-framing-err dir=b2c err=%zd byte=0x%02x\n",
                          flen, (unsigned)first_b);
            return BT_RC_BACKEND_ERR;
        }
        const uint8_t *frame = dijun_h4_ring_peek_linear(&sb->b2c, (size_t)flen,
                                                         sb->b2c_scratch, sizeof(sb->b2c_scratch));
        if (!frame) {
            return BT_RC_BACKEND_ERR;
        }

        /* Optional post-reset timing: inject 0xFC72 right after first HCI_Reset CC(0x00)
         * while client command queue is quiescent, then deliver the Reset CC to client. */
        uint8_t rst_evt = 0U, rst_st = 0xffU, rst_np = 1U;
        if (cfg->fc72_mode == DIJUN_FC72_MODE_POST_RESET && !(*fc72_done) &&
            (size_t)flen >= 7U && (size_t)flen <= 260U &&
            dijun_hci_frame_is_cmd_ack(frame, (size_t)flen, HCI_OP_RESET,
                                       &rst_evt, &rst_st, &rst_np) &&
            rst_evt == HCI_EVT_CMD_COMPLETE && rst_st == HCI_ERR_SUCCESS) {
            uint8_t saved_reset_cc[260];
            size_t saved_len = (size_t)flen;
            memcpy(saved_reset_cc, frame, saved_len);
            dijun_h4_ring_consume(&sb->b2c, saved_len);
            *fc72_done = 1;
            /* Record Reset CC credit BEFORE injection so timeout never fabricates credit */
            sess->host_known_credits = rst_np;
            int irc = inject_fc72_voice_if(cfg, sess, sb, dev_fd, client_fd, "post-reset");
            if (irc != BT_RC_OK) {
                return irc;
            }
            if (sess->host_known_credits != rst_np) {
                /* Propagate latest absolute controller credit from 0xFC72 ACK or interim CC/CS */
                saved_reset_cc[3] = sess->host_known_credits;
                sess->credit_resync_cnt++;
            }
            if (write_all_bounded(client_fd, 1, saved_reset_cc, saved_len,
                                  BT_BRIDGE_IO_TIMEOUT_MS) != 0) {
                return BT_RC_CLIENT_ERR;
            }
            continue;
        }

        const uint8_t *out_frame = frame;
        size_t out_len = (size_t)flen;
        if (sb->lhdcv5_proxy_ready && flen >= 1 &&
            (frame[0] == HCI_PKT_ACL || frame[0] == HCI_PKT_EVENT)) {
            size_t rew_len = 0U;
            enum dijun_lhdcv5_proxy_action act = dijun_lhdcv5_proxy_process_ctrl_rx(
                &sb->lhdcv5_proxy, frame, (size_t)flen,
                sb->lhdcv5_rx_buf, sizeof(sb->lhdcv5_rx_buf), &rew_len);
            if (act == DIJUN_PROXY_ACT_REWRITTEN && rew_len > 0U) {
                out_frame = sb->lhdcv5_rx_buf;
                out_len   = rew_len;
            } else if (act == DIJUN_PROXY_ACT_LOCAL_REPLY && rew_len > 0U) {
                dijun_h4_ring_consume(&sb->b2c, (size_t)flen);
                if (dev_fd >= 0) {
                    int wrc = write_all_bounded(dev_fd, 0, sb->lhdcv5_rx_buf, rew_len,
                                                BT_BRIDGE_IO_TIMEOUT_MS);
                    if (wrc != 0) {
                        return (wrc == -ETIMEDOUT) ? BT_RC_BACKEND_TIMEOUT : BT_RC_BACKEND_ERR;
                    }
                }
                continue;
            } else if (act == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED) {
                diag_log_line("lhdcv5-proxy-drop dir=b2c len=%zd type=0x%02x\n",
                              flen, (unsigned)frame[0]);
                dijun_h4_ring_consume(&sb->b2c, (size_t)flen);
                continue;
            }
        }

        int frc = forward_or_suppress_evt(sess, client_fd, out_frame, out_len, NULL);
        dijun_h4_ring_consume(&sb->b2c, (size_t)flen);
        if (frc != 0) {
            return BT_RC_CLIENT_ERR;
        }
    }
}

static int check_peer_cred(int client_fd, int allow_self_uid)
{
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        return -errno;
    }
    if (cred.uid == DIJUN_UID_ROOT ||
        cred.uid == DIJUN_UID_FUSION_HOST ||
        cred.uid == DIJUN_UID_BLUE_HOST ||
        cred.uid == DIJUN_UID_BLUETOOTH ||
        (allow_self_uid && cred.uid == geteuid())) {
        return 0;
    }
    fprintf(stderr, "[SEC] Rejecting unauthorized BT peer uid=%u gid=%u pid=%d\n",
            (unsigned)cred.uid, (unsigned)cred.gid, (int)cred.pid);
    diag_log_line("peer-reject uid=%u gid=%u\n", (unsigned)cred.uid, (unsigned)cred.gid);
    return -EACCES;
}

static speed_t map_baud(uint32_t baud)
{
    switch (baud) {
        case 115200U:  return B115200;
        case 921600U:  return B921600;
#ifdef B1500000
        case 1500000U: return B1500000;
#endif
#ifdef B3000000
        case 3000000U: return B3000000;
#endif
#ifdef B4000000
        case 4000000U: return B4000000;
#endif
        default:       return B921600;
    }
}

static void drain_backend_stale(int fd)
{
    uint8_t discard[256];
    size_t total = 0U;
    while (total < 4096U) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 0);
        if (prc < 0 && errno == EINTR) {
            continue;
        }
        if (prc <= 0 || (pfd.revents & POLLIN) == 0) {
            break;
        }
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl >= 0) {
            (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
        ssize_t n = read(fd, discard, sizeof(discard));
        int rerr = errno;
        if (fl >= 0) {
            (void)fcntl(fd, F_SETFL, fl);
        }
        if (n < 0 && rerr == EINTR) {
            continue;
        }
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
}

static int open_backend_fd_interruptible(const BridgeConfig *cfg, int client_fd,
                                         unsigned int *elapsed_out)
{
    if (elapsed_out) {
        *elapsed_out = 0U;
    }
    if (cfg->kind == BACKEND_MOCK) {
        return -1;
    }
    uint64_t start_ms = now_mono_ms();
    uint64_t deadline_ms = start_ms + (uint64_t)cfg->open_retry_ms;
    int fd = -1;
    int last_err = ENOENT;
    unsigned int backoff_ms = 25U;
    while (!g_stop) {
        if (client_fd >= 0 && client_peer_hung_up(client_fd)) {
            if (elapsed_out) {
                *elapsed_out = (unsigned int)(now_mono_ms() - start_ms);
            }
            return -ECANCELED;
        }
        fd = open(cfg->dev_path, O_RDWR | O_NOCTTY | O_CLOEXEC);
        if (fd >= 0) {
            break;
        }
        last_err = errno;
        if (last_err == EINTR) {
            continue;
        }
        uint64_t now_ms = now_mono_ms();
        unsigned int elapsed = (unsigned int)(now_ms - start_ms);
        if ((last_err != ENOENT && last_err != EBUSY && last_err != EAGAIN && last_err != ENODEV) ||
            now_ms >= deadline_ms) {
            if (elapsed_out) {
                *elapsed_out = elapsed;
            }
            fprintf(stderr, "[ERR] open(%s) failed after %ums: %s\n",
                    cfg->dev_path, elapsed, strerror(last_err));
            diag_log_line("backend-open-fail dev=%s elapsed_ms=%u err=%d\n",
                          cfg->dev_path, elapsed, last_err);
            return -last_err;
        }
        uint64_t rem = deadline_ms - now_ms;
        unsigned int wait_ms = (rem < (uint64_t)backoff_ms) ? (unsigned int)rem : backoff_ms;
        if (client_fd >= 0) {
            struct pollfd pfd = { .fd = client_fd, .events = 0, .revents = 0 };
#ifdef POLLRDHUP
            pfd.events = POLLRDHUP;
#endif
            int prc = poll(&pfd, 1, (int)wait_ms);
            if (prc > 0) {
#ifdef POLLRDHUP
                if (pfd.revents & (POLLRDHUP | POLLHUP | POLLERR | POLLNVAL)) {
#else
                if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
#endif
                    if (elapsed_out) {
                        *elapsed_out = (unsigned int)(now_mono_ms() - start_ms);
                    }
                    return -ECANCELED;
                }
            }
        } else {
            bridge_sleep_ms(wait_ms);
        }
        if (backoff_ms < 200U) {
            backoff_ms *= 2U;
            if (backoff_ms > 200U) {
                backoff_ms = 200U;
            }
        }
    }
    if (fd < 0) {
        if (elapsed_out) {
            *elapsed_out = (unsigned int)(now_mono_ms() - start_ms);
        }
        return -EINTR;
    }
    if (cfg->kind == BACKEND_TTY) {
        struct termios tio;
        if (tcgetattr(fd, &tio) == 0) {
            cfmakeraw(&tio);
            tio.c_cflag |= (CLOCAL | CREAD | CRTSCTS);
            speed_t sp = map_baud(cfg->baud);
            cfsetispeed(&tio, sp);
            cfsetospeed(&tio, sp);
            (void)tcsetattr(fd, TCSANOW, &tio);
            (void)tcflush(fd, TCIOFLUSH);
        }
    }
    /*
     * Switch backend fd to O_NONBLOCK post-open (preserving synchronous BT_open() firmware init):
     *   - Aligns with OS4 libbluetooth_mtk.so::init_uart (0x902 = O_RDWR|O_NOCTTY|O_NONBLOCK);
     *   - Ensures btmtk_uart_unify.ko::__bt_write returns retryable -EAGAIN instead of 0 on TX busy;
     *   - Ensures write_all_bounded() strictly enforces fc72_timeout_ms / BT_BRIDGE_IO_TIMEOUT_MS.
     */
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        int err = -errno;
        close(fd);
        if (elapsed_out) {
            *elapsed_out = (unsigned int)(now_mono_ms() - start_ms);
        }
        return err;
    }
    if (cfg->kind != BACKEND_TTY) {
        drain_backend_stale(fd);
    }
    if (elapsed_out) {
        *elapsed_out = (unsigned int)(now_mono_ms() - start_ms);
    }
    return fd;
}

static int mock_should_drop(const BridgeConfig *cfg, uint16_t opcode)
{
    for (size_t i = 0; i < cfg->mock_drop_len; ++i) {
        if (cfg->mock_drop_vsc[i] == opcode) {
            return 1;
        }
    }
    return 0;
}

static int handle_mock_hci_frame(const BridgeConfig *cfg, DijunVscSession *sess,
                                 SessionBuffers *sb, int client_fd,
                                 const uint8_t *frame, size_t flen,
                                 int *fc72_done)
{
    if (flen < 4U || frame[0] != HCI_PKT_COMMAND) {
        return 0;
    }
    uint16_t opcode = (uint16_t)frame[1] | ((uint16_t)frame[2] << 8);
    if (mock_should_drop(cfg, opcode)) {
        return 0;
    }

    uint8_t rsp[32];
    memset(rsp, 0, sizeof(rsp));

    if (opcode == 0x1001U) {
        /* Read_Local_Version_Information -> BT 5.4 (0x0d), MediaTek Inc. (0x0046) */
        rsp[0] = HCI_PKT_EVENT;
        rsp[1] = HCI_EVT_CMD_COMPLETE;
        rsp[2] = 12U;
        rsp[3] = 0x01U;
        rsp[4] = (uint8_t)(opcode & 0xffU);
        rsp[5] = (uint8_t)(opcode >> 8);
        rsp[6] = 0x00U;
        rsp[7] = 0x0dU;
        rsp[8] = 0x39U; rsp[9] = 0x66U;
        rsp[10] = 0x0dU;
        rsp[11] = 0x46U; rsp[12] = 0x00U;
        rsp[13] = 0x12U; rsp[14] = 0x00U;
        return forward_or_suppress_evt(sess, client_fd, rsp, 15U, NULL);
    }

    if (opcode == 0x1009U) {
        /* Read_BD_ADDR (synthetic locally-administered test address) */
        rsp[0] = HCI_PKT_EVENT;
        rsp[1] = HCI_EVT_CMD_COMPLETE;
        rsp[2] = 10U;
        rsp[3] = 0x01U;
        rsp[4] = (uint8_t)(opcode & 0xffU);
        rsp[5] = (uint8_t)(opcode >> 8);
        rsp[6] = 0x00U;
        rsp[7] = 0x01U; rsp[8] = 0xd1U; rsp[9] = 0x54U;
        rsp[10] = 0x39U; rsp[11] = 0x66U; rsp[12] = 0x02U;
        return forward_or_suppress_evt(sess, client_fd, rsp, 13U, NULL);
    }

    rsp[0] = HCI_PKT_EVENT;
    rsp[1] = HCI_EVT_CMD_COMPLETE;
    rsp[2] = 0x04U;
    rsp[3] = 0x01U;
    rsp[4] = (uint8_t)(opcode & 0xffU);
    rsp[5] = (uint8_t)(opcode >> 8);
    rsp[6] = 0x00U;

    if (opcode == HCI_OP_RESET && cfg->fc72_mode == DIJUN_FC72_MODE_POST_RESET && !(*fc72_done)) {
        *fc72_done = 1;
        if (inject_fc72_voice_if(cfg, sess, sb, -1, client_fd, "post-reset") != 0) {
            return -1;
        }
    }
    return forward_or_suppress_evt(sess, client_fd, rsp, 7U, NULL);
}

/*
 * SEC-2 zero-EOF degraded hold:
 * Stock HMOS libhci_interface_service_1.0.z.so::H4Protocol::ReadData() logs
 * "read fd[...] readLen = 0." on EOF WITHOUT calling RemoveFdToWatcher(), causing
 * a ~283k-330k lines/s 100% CPU storm whenever dijun_bt_bridge closes client_fd
 * while fusion_host still holds the socket open.
 *
 * Instead of closing client_fd on backend failure, emit standard HCI Hardware Error
 * / Command Complete(0x03 Hardware Failure) (or "DBE<err>" for handshake clients)
 * and sleep via poll() until:
 *   1. Peer closes client_fd (real EOF / POLLHUP / POLLRDHUP / POLLERR),
 *   2. A new connection arrives on listen socket lfd (zero reconnect starvation),
 *   3. SIGTERM/SIGINT sets g_stop, or
 *   4. Optional --fault-hold-ms deadline expires (when > 0).
 */
static void fault_hold_drain_buffered(SessionBuffers *sb, int client_fd, int err_pos,
                                      int is_hs_mode, int *framing_lost,
                                      unsigned int *cc_sent, unsigned int *hs_sent,
                                      int *peer_dead)
{
    while (!(*framing_lost) && sb->c2b.len > 0U) {
        uint8_t b0 = sb->c2b.buf[sb->c2b.head & DIJUN_H4_RING_MASK];
        if (is_hs_mode && b0 == DIJUN_BT_HS_REQ_0) {
            size_t avail = sb->c2b.len < DIJUN_BT_HS_LEN ? sb->c2b.len : DIJUN_BT_HS_LEN;
            if (!is_hs_req_prefix(&sb->c2b, avail)) {
                *framing_lost = 1;
                dijun_h4_ring_init(&sb->c2b);
                break;
            }
            if (sb->c2b.len < DIJUN_BT_HS_LEN) {
                break;
            }
            dijun_h4_ring_consume(&sb->c2b, DIJUN_BT_HS_LEN);
            if (*hs_sent < BT_BRIDGE_FAULT_HS_CAP) {
                (*hs_sent)++;
                if (send_hs_err(client_fd, err_pos) != 0) {
                    *peer_dead = 1;
                    break;
                }
            }
            continue;
        }
        ssize_t flen = dijun_h4_ring_peek_frame(&sb->c2b);
        if (flen == 0) {
            break;
        }
        if (flen < 0) {
            *framing_lost = 1;
            dijun_h4_ring_init(&sb->c2b);
            break;
        }
        const uint8_t *frame = dijun_h4_ring_peek_linear(&sb->c2b, (size_t)flen,
                                                         sb->c2b_scratch,
                                                         sizeof(sb->c2b_scratch));
        if (!frame) {
            *framing_lost = 1;
            dijun_h4_ring_init(&sb->c2b);
            break;
        }
        if (!is_hs_mode && flen >= 4 && frame[0] == HCI_PKT_COMMAND &&
            *cc_sent < BT_BRIDGE_FAULT_CC_CAP) {
            uint16_t op = (uint16_t)frame[1] | ((uint16_t)frame[2] << 8);
            (*cc_sent)++;
            if (send_synth_cc_status(client_fd, op, HCI_ERR_HARDWARE_FAILURE,
                                     BT_BRIDGE_HS_IO_TIMEOUT_MS) != 0) {
                dijun_h4_ring_consume(&sb->c2b, (size_t)flen);
                *peer_dead = 1;
                break;
            }
        }
        dijun_h4_ring_consume(&sb->c2b, (size_t)flen);
    }
}

static void fault_hold_session(int lfd, const BridgeConfig *cfg, SessionBuffers *sb,
                               int client_fd, int err_pos, const char *reason,
                               int is_hs_mode)
{
    uint64_t t0 = now_mono_ms();
    uint64_t deadline = (cfg->fault_hold_ms > 0U) ? (t0 + (uint64_t)cfg->fault_hold_ms) : 0ULL;
    int framing_lost = 0;
    unsigned int cc_sent = 0U;
    unsigned int hs_sent = 0U;
    int peer_dead = 0;
    const char *exit_reason = "signal";

    diag_log_line("session-fault-hold reason=%s err=%d hs=%d hold_ms=%u\n",
                  reason, err_pos, is_hs_mode, cfg->fault_hold_ms);

    fault_hold_drain_buffered(sb, client_fd, err_pos, is_hs_mode,
                              &framing_lost, &cc_sent, &hs_sent, &peer_dead);
    if (peer_dead) {
        diag_log_line("session-fault-hold-exit reason=peer_tx_err elapsed_ms=%llu cc=%u\n",
                      (unsigned long long)(now_mono_ms() - t0), cc_sent);
        return;
    }

    uint8_t sink[1024];
    while (!g_stop) {
        int pto = 250;
        if (deadline > 0ULL) {
            uint64_t now = now_mono_ms();
            if (now >= deadline) {
                exit_reason = "timeout";
                break;
            }
            uint64_t rem = deadline - now;
            if (rem < (uint64_t)pto) {
                pto = (int)rem;
            }
        }

        struct pollfd pfds[2];
        nfds_t nfds = 1;
        pfds[0].fd = client_fd;
        pfds[0].events = POLLIN;
#ifdef POLLRDHUP
        pfds[0].events |= POLLRDHUP;
#endif
        pfds[0].revents = 0;
        if (lfd >= 0) {
            pfds[1].fd = lfd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2;
        }

        int prc = poll(pfds, nfds, pto);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            exit_reason = "poll_err";
            break;
        }
        if (prc == 0) {
            continue;
        }

#ifdef POLLRDHUP
        if (pfds[0].revents & (POLLIN | POLLRDHUP | POLLHUP | POLLERR | POLLNVAL)) {
#else
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
#endif
            if (pfds[0].revents & POLLNVAL) {
                exit_reason = "peer_nval";
                break;
            }
            if (!framing_lost) {
                size_t contig = 0U;
                uint8_t *wp = dijun_h4_ring_write_ptr(&sb->c2b, &contig);
                if (!wp || contig == 0U) {
                    /* Ring full with incomplete/oversize traffic: drop into quiet sink mode */
                    framing_lost = 1;
                    dijun_h4_ring_init(&sb->c2b);
                } else {
                    ssize_t n = recv(client_fd, wp, contig, MSG_DONTWAIT);
                    if (n == 0) {
                        exit_reason = "peer_eof";
                        break;
                    }
                    if (n < 0) {
                        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
#ifdef POLLRDHUP
                            if (pfds[0].revents & (POLLRDHUP | POLLHUP | POLLERR)) {
#else
                            if (pfds[0].revents & (POLLHUP | POLLERR)) {
#endif
                                exit_reason = "peer_hup";
                                break;
                            }
                        } else {
                            exit_reason = "peer_err";
                            break;
                        }
                    } else if (dijun_h4_ring_commit_write(&sb->c2b, (size_t)n) == 0) {
                        fault_hold_drain_buffered(sb, client_fd, err_pos, is_hs_mode,
                                                  &framing_lost, &cc_sent, &hs_sent, &peer_dead);
                        if (peer_dead) {
                            exit_reason = "peer_tx_err";
                            break;
                        }
                    }
                }
            }
            if (framing_lost) {
                ssize_t n = recv(client_fd, sink, sizeof(sink), MSG_DONTWAIT);
                if (n == 0) {
                    exit_reason = "peer_eof";
                    break;
                }
                if (n < 0) {
                    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
#ifdef POLLRDHUP
                        if (pfds[0].revents & (POLLRDHUP | POLLHUP | POLLERR)) {
#else
                        if (pfds[0].revents & (POLLHUP | POLLERR)) {
#endif
                            exit_reason = "peer_hup";
                            break;
                        }
                    } else {
                        exit_reason = "peer_err";
                        break;
                    }
                }
            }
        }

        if (nfds == 2 && (pfds[1].revents & POLLIN)) {
            exit_reason = "new_peer";
            break;
        }
    }

    diag_log_line("session-fault-hold-exit reason=%s elapsed_ms=%llu cc=%u\n",
                  exit_reason, (unsigned long long)(now_mono_ms() - t0), cc_sent);
}

static void enter_h4_backend_fault(int lfd, const BridgeConfig *cfg, SessionBuffers *sb,
                                   int *dev_fd_ptr, int client_fd, int err_pos,
                                   uint8_t hw_code, const char *reason,
                                   int have_cmd_op, uint16_t cmd_op)
{
    if (dev_fd_ptr && *dev_fd_ptr >= 0) {
        close(*dev_fd_ptr);
        *dev_fd_ptr = -1;
    }
    if (g_stop || client_peer_hung_up(client_fd)) {
        return;
    }
    if (send_hw_error_evt(client_fd, hw_code, BT_BRIDGE_HS_IO_TIMEOUT_MS) != 0) {
        return;
    }
    if (have_cmd_op) {
        if (send_synth_cc_status(client_fd, cmd_op, HCI_ERR_HARDWARE_FAILURE,
                                 BT_BRIDGE_HS_IO_TIMEOUT_MS) != 0) {
            return;
        }
    }
    fault_hold_session(lfd, cfg, sb, client_fd, err_pos, reason, 0);
}

/* Returns 1 if at least one H4 byte was received in this session, 0 if 0-byte/handshake-only probe */
static int serve_client_session(int lfd, const BridgeConfig *cfg,
                                DijunVscNegCache *neg_cache, int client_fd)
{
    SessionBuffers *sb = (SessionBuffers *)calloc(1U, sizeof(*sb));
    if (!sb) {
        return 0;
    }
    dijun_h4_ring_init(&sb->c2b);
    dijun_h4_ring_init(&sb->b2c);
    if (cfg->enable_lhdcv5_proxy) {
        if (dijun_lhdcv5_proxy_init(&sb->lhdcv5_proxy, NULL) == 0) {
            sb->lhdcv5_proxy_ready = 1;
        }
    }

    DijunVscSession sess;
    dijun_vsc_session_init(&sess);

    BtSessionState state = BT_SESS_INIT;
    uint64_t hs_start_ms = 0ULL;
    int dev_fd = -1;
    int saw_h4_traffic = 0;
    int fc72_done = 0;

    while (!g_stop) {
        uint64_t now_ms = now_mono_ms();
        if (hs_start_ms > 0ULL && now_ms >= hs_start_ms + (uint64_t)DIJUN_BT_HS_TIMEOUT_MS) {
            diag_log_line("handshake-timeout buffered=%zu\n", sb->c2b.len);
            break;
        }
        if (expire_overdue_vscs(cfg, &sess, neg_cache, client_fd, now_ms) != 0) {
            break;
        }
        /* Always drain already-buffered controller frames (e.g. trailing bytes after FC72 ACK) */
        if (sb->b2c.len > 0U) {
            int drc = drain_b2c_ring(cfg, &sess, sb, dev_fd, client_fd, &fc72_done);
            if (drc != BT_RC_OK) {
                if (drc == BT_RC_BACKEND_ERR || drc == BT_RC_BACKEND_TIMEOUT) {
                    enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                           drc == BT_RC_BACKEND_TIMEOUT ? ETIMEDOUT : EIO,
                                           drc == BT_RC_BACKEND_TIMEOUT ? DIJUN_BT_HW_ERR_TX_TIMEOUT
                                                                        : DIJUN_BT_HW_ERR_BACKEND_IO,
                                           "b2c_drain_err", 0, 0U);
                }
                break;
            }
        }

        struct pollfd pfds[2];
        nfds_t nfds = 1;
        pfds[0].fd = client_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;

        if (dev_fd >= 0) {
            pfds[1].fd = dev_fd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2;
        }

        int pto = dijun_vsc_session_next_poll_ms(&sess, now_ms, 200);
        if (hs_start_ms > 0ULL) {
            uint64_t hs_end = hs_start_ms + (uint64_t)DIJUN_BT_HS_TIMEOUT_MS;
            uint64_t rem = (now_ms >= hs_end) ? 0ULL : (hs_end - now_ms);
            if (rem < (uint64_t)pto) {
                pto = (int)rem;
            }
        }
        int prc = poll(pfds, nfds, pto);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc == 0) {
            continue;
        }

        /* Client -> Controller */
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
            if (pfds[0].revents & POLLNVAL) {
                break;
            }
            size_t contig = 0U;
            uint8_t *wp = dijun_h4_ring_write_ptr(&sb->c2b, &contig);
            if (!wp || contig == 0U) {
                diag_log_line("h4-rx-full dir=c2b\n");
                break;
            }
            ssize_t n = recv(client_fd, wp, contig, 0);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (pfds[0].revents & (POLLHUP | POLLERR)) {
                        break;
                    }
                    goto check_controller;
                }
                break;
            }
            if (n == 0) {
                break;
            }
            if (dijun_h4_ring_commit_write(&sb->c2b, (size_t)n) != 0) {
                break;
            }

            int err = 0;
            for (;;) {
                if (sb->c2b.len == 0U) {
                    hs_start_ms = 0ULL;
                    break;
                }
                if (state != BT_SESS_ACTIVE) {
                    uint8_t b0 = sb->c2b.buf[sb->c2b.head & DIJUN_H4_RING_MASK];
                    if (b0 == DIJUN_BT_HS_REQ_0) {
                        size_t avail = sb->c2b.len < DIJUN_BT_HS_LEN ? sb->c2b.len : DIJUN_BT_HS_LEN;
                        if (!is_hs_req_prefix(&sb->c2b, avail)) {
                            diag_log_line("h4-framing-err dir=c2b err=%d byte=0x%02x\n",
                                          -EBADMSG, (unsigned)b0);
                            err = 1;
                            break;
                        }
                        if (sb->c2b.len < DIJUN_BT_HS_LEN) {
                            if (hs_start_ms == 0ULL) {
                                hs_start_ms = now_mono_ms();
                            }
                            break;
                        }
                        hs_start_ms = 0ULL;
                        dijun_h4_ring_consume(&sb->c2b, DIJUN_BT_HS_LEN);
                        if (state == BT_SESS_READY_IDLE) {
                            diag_log_line("handshake-dup status=ok\n");
                            if (send_hs_ok(client_fd) != 0) {
                                err = 1;
                                break;
                            }
                            continue;
                        }
                        if (cfg->kind == BACKEND_MOCK) {
                            state = BT_SESS_READY_IDLE;
                            if (send_hs_ok(client_fd) != 0) {
                                err = 1;
                                break;
                            }
                            continue;
                        }
                        unsigned int open_ms = 0U;
                        dev_fd = open_backend_fd_interruptible(cfg, client_fd, &open_ms);
                        if (dev_fd < 0) {
                            int open_err = -dev_fd;
                            if (open_err != ECANCELED && open_err != EINTR) {
                                diag_log_line("handshake-fail dev=%s err=%d elapsed_ms=%u\n",
                                              cfg->dev_path, open_err, open_ms);
                                if (send_hs_err(client_fd, open_err) == 0) {
                                    fault_hold_session(lfd, cfg, sb, client_fd, open_err,
                                                       "handshake_open_fail", 1);
                                }
                            }
                            err = 1;
                            break;
                        }
                        state = BT_SESS_READY_IDLE;
                        diag_log_line("handshake-ok dev=%s elapsed_ms=%u\n",
                                      cfg->dev_path, open_ms);
                        if (send_hs_ok(client_fd) != 0) {
                            err = 1;
                            break;
                        }
                        continue;
                    }
                    state = BT_SESS_ACTIVE;
                    saw_h4_traffic = 1;
                }

                ssize_t flen = dijun_h4_ring_peek_frame(&sb->c2b);
                if (flen == 0) {
                    break;
                }
                if (flen < 0) {
                    uint8_t first_b = (sb->c2b.len > 0U)
                                          ? sb->c2b.buf[sb->c2b.head & DIJUN_H4_RING_MASK]
                                          : 0U;
                    fprintf(stderr, "[ERR] Invalid client H4 frame err=%zd byte=0x%02x\n",
                            flen, (unsigned)first_b);
                    diag_log_line("h4-framing-err dir=c2b err=%zd byte=0x%02x\n",
                                  flen, (unsigned)first_b);
                    err = 1;
                    break;
                }
                const uint8_t *frame = dijun_h4_ring_peek_linear(&sb->c2b, (size_t)flen,
                                                                 sb->c2b_scratch,
                                                                 sizeof(sb->c2b_scratch));
                if (!frame) {
                    err = 1;
                    break;
                }

                int intercepted = 0;
                uint16_t cmd_op = 0U;
                int is_cmd = (flen >= 4 && frame[0] == HCI_PKT_COMMAND);
                if (is_cmd) {
                    cmd_op = (uint16_t)frame[1] | ((uint16_t)frame[2] << 8);
                    const char *reason = NULL;
                    if (dijun_vsc_session_should_intercept(&sess, neg_cache,
                                                           cfg->dyn_block, cfg->dyn_block_len,
                                                           cfg->block_huawei_all,
                                                           cmd_op, &reason)) {
                        unsigned int cnt = (strcmp(reason, "huawei_vsc_static") == 0)
                                               ? sess.intercept_static_cnt
                                               : (strcmp(reason, "daemon_neg_cache") == 0
                                                      ? sess.intercept_cache_cnt
                                                      : sess.intercept_policy_cnt);
                        diag_log_line("vsc-intercept opcode=0x%04x reason=%s count=%u\n",
                                      (unsigned)cmd_op, reason, cnt);
                        if (send_synth_cc_unknown(client_fd, cmd_op) != 0) {
                            err = 1;
                            break;
                        }
                        intercepted = 1;
                    }
                }

                if (!intercepted) {
                    if (cfg->kind == BACKEND_MOCK) {
                        if (cfg->fc72_mode == DIJUN_FC72_MODE_FWCFG && !fc72_done) {
                            fc72_done = 1;
                            int irc = inject_fc72_voice_if(cfg, &sess, sb, -1, client_fd, "fwcfg");
                            if (irc != BT_RC_OK) {
                                err = 1;
                                break;
                            }
                        }
                    } else {
                        if (dev_fd < 0) {
                            unsigned int open_ms = 0U;
                            dev_fd = open_backend_fd_interruptible(cfg, client_fd, &open_ms);
                            if (dev_fd < 0) {
                                int open_err = -dev_fd;
                                dijun_h4_ring_consume(&sb->c2b, (size_t)flen);
                                if (open_err != ECANCELED && open_err != EINTR) {
                                    enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                                           open_err, DIJUN_BT_HW_ERR_OPEN_FAIL,
                                                           "lazy_open_fail", is_cmd, cmd_op);
                                }
                                err = 1;
                                break;
                            }
                        }
                        if (cfg->fc72_mode == DIJUN_FC72_MODE_FWCFG && !fc72_done) {
                            fc72_done = 1;
                            int irc = inject_fc72_voice_if(cfg, &sess, sb, dev_fd,
                                                           client_fd, "fwcfg");
                            if (irc != BT_RC_OK) {
                                dijun_h4_ring_consume(&sb->c2b, (size_t)flen);
                                if (irc == BT_RC_BACKEND_ERR || irc == BT_RC_BACKEND_TIMEOUT) {
                                    enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                                           irc == BT_RC_BACKEND_TIMEOUT ? ETIMEDOUT : EIO,
                                                           irc == BT_RC_BACKEND_TIMEOUT
                                                               ? DIJUN_BT_HW_ERR_TX_TIMEOUT
                                                               : DIJUN_BT_HW_ERR_BACKEND_IO,
                                                           "fc72_fwcfg_err", is_cmd, cmd_op);
                                }
                                err = 1;
                                break;
                            }
                            if (sb->b2c.len > 0U) {
                                int drc = drain_b2c_ring(cfg, &sess, sb, dev_fd,
                                                         client_fd, &fc72_done);
                                if (drc != BT_RC_OK) {
                                    dijun_h4_ring_consume(&sb->c2b, (size_t)flen);
                                    if (drc == BT_RC_BACKEND_ERR || drc == BT_RC_BACKEND_TIMEOUT) {
                                        enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                                               drc == BT_RC_BACKEND_TIMEOUT ? ETIMEDOUT : EIO,
                                                               drc == BT_RC_BACKEND_TIMEOUT
                                                                   ? DIJUN_BT_HW_ERR_TX_TIMEOUT
                                                                   : DIJUN_BT_HW_ERR_BACKEND_IO,
                                                               "fc72_b2c_err", is_cmd, cmd_op);
                                    }
                                    err = 1;
                                    break;
                                }
                            }
                        }
                    }

                    if (is_cmd && dijun_vsc_should_track(cmd_op)) {
                        uint16_t evicted_op = 0U;
                        if (dijun_vsc_session_track(&sess, cmd_op, now_mono_ms(),
                                                    cfg->vsc_timeout_ms, &evicted_op)) {
                            diag_log_line("vsc-pending-evict opcode=0x%04x count=%u\n",
                                          (unsigned)evicted_op, sess.pending_evict_cnt);
                            sess.host_known_credits = 1U;
                            if (send_synth_cc_unknown(client_fd, evicted_op) != 0) {
                                err = 1;
                                break;
                            }
                        }
                    }

                    const uint8_t *tx_frame = frame;
                    size_t tx_len = (size_t)flen;
                    int skip_backend_tx = 0;
                    if (sb->lhdcv5_proxy_ready && flen >= 1 && frame[0] == HCI_PKT_ACL) {
                        size_t rew_len = 0U;
                        enum dijun_lhdcv5_proxy_action act = dijun_lhdcv5_proxy_process_host_tx(
                            &sb->lhdcv5_proxy, frame, (size_t)flen,
                            sb->lhdcv5_tx_buf, sizeof(sb->lhdcv5_tx_buf), &rew_len);
                        if (act == DIJUN_PROXY_ACT_REWRITTEN && rew_len > 0U) {
                            tx_frame = sb->lhdcv5_tx_buf;
                            tx_len   = rew_len;
                        } else if (act == DIJUN_PROXY_ACT_LOCAL_REPLY && rew_len > 0U) {
                            if (write_all_bounded(client_fd, 1, sb->lhdcv5_tx_buf, rew_len,
                                                  BT_BRIDGE_IO_TIMEOUT_MS) != 0) {
                                err = 1;
                                break;
                            }
                            skip_backend_tx = 1;
                        } else if (act == DIJUN_PROXY_ACT_DROP_FAIL_CLOSED) {
                            diag_log_line("lhdcv5-proxy-drop dir=c2b len=%zd\n", flen);
                            skip_backend_tx = 1;
                        }
                    }

                    if (!skip_backend_tx) {
                        if (cfg->kind == BACKEND_MOCK) {
                            if (handle_mock_hci_frame(cfg, &sess, sb, client_fd,
                                                      tx_frame, tx_len, &fc72_done) != 0) {
                                err = 1;
                                break;
                            }
                        } else {
                            int wrc = write_all_bounded(dev_fd, 0, tx_frame, tx_len,
                                                        BT_BRIDGE_IO_TIMEOUT_MS);
                            if (wrc != 0) {
                                dijun_h4_ring_consume(&sb->c2b, (size_t)flen);
                                if (!(wrc == -EINTR && g_stop)) {
                                    enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                                           -wrc,
                                                           wrc == -ETIMEDOUT
                                                               ? DIJUN_BT_HW_ERR_TX_TIMEOUT
                                                               : DIJUN_BT_HW_ERR_BACKEND_IO,
                                                           "backend_write_err", is_cmd, cmd_op);
                                }
                                err = 1;
                                break;
                            }
                        }
                    }
                }
                dijun_h4_ring_consume(&sb->c2b, (size_t)flen);
            }
            if (err) {
                break;
            }
        }

    check_controller:
        /* Controller -> Client */
        if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            if (pfds[1].revents & POLLNVAL) {
                enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                       EBADF, DIJUN_BT_HW_ERR_BACKEND_IO,
                                       "backend_nval", 0, 0U);
                break;
            }
            size_t contig = 0U;
            uint8_t *wp = dijun_h4_ring_write_ptr(&sb->b2c, &contig);
            if (!wp || contig == 0U) {
                diag_log_line("h4-rx-full dir=b2c\n");
                enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                       ENOSPC, DIJUN_BT_HW_ERR_BACKEND_IO,
                                       "b2c_rx_full", 0, 0U);
                break;
            }
            ssize_t n = read(dev_fd, wp, contig);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (pfds[1].revents & (POLLHUP | POLLERR)) {
                        enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                               EIO, DIJUN_BT_HW_ERR_BACKEND_IO,
                                               "backend_hup", 0, 0U);
                        break;
                    }
                    continue;
                }
                enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                       errno, DIJUN_BT_HW_ERR_BACKEND_IO,
                                       "backend_read_err", 0, 0U);
                break;
            }
            if (n == 0) {
                enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                       EIO, DIJUN_BT_HW_ERR_BACKEND_IO,
                                       "backend_eof", 0, 0U);
                break;
            }
            if (dijun_h4_ring_commit_write(&sb->b2c, (size_t)n) != 0) {
                enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                       ENOSPC, DIJUN_BT_HW_ERR_BACKEND_IO,
                                       "b2c_commit_err", 0, 0U);
                break;
            }
            int drc = drain_b2c_ring(cfg, &sess, sb, dev_fd, client_fd, &fc72_done);
            if (drc != BT_RC_OK) {
                if (drc == BT_RC_BACKEND_ERR || drc == BT_RC_BACKEND_TIMEOUT) {
                    enter_h4_backend_fault(lfd, cfg, sb, &dev_fd, client_fd,
                                           drc == BT_RC_BACKEND_TIMEOUT ? ETIMEDOUT : EIO,
                                           drc == BT_RC_BACKEND_TIMEOUT
                                               ? DIJUN_BT_HW_ERR_TX_TIMEOUT
                                               : DIJUN_BT_HW_ERR_BACKEND_IO,
                                           "b2c_framing_err", 0, 0U);
                }
                break;
            }
        }
    }

    if (sb->lhdcv5_proxy_ready) {
        dijun_lhdcv5_proxy_deinit(&sb->lhdcv5_proxy);
        sb->lhdcv5_proxy_ready = 0;
    }
    if (dev_fd >= 0) {
        close(dev_fd);
    }
    free(sb);
    return saw_h4_traffic;
}

static int setup_listen_socket(const char *sock_path)
{
    struct sockaddr_un addr;
    size_t plen = strlen(sock_path);
    if (plen == 0 || plen >= sizeof(addr.sun_path)) {
        fprintf(stderr, "[ERR] Socket path too long or empty: %s\n", sock_path);
        return -EINVAL;
    }

    struct stat st;
    if (lstat(sock_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            fprintf(stderr, "[ERR] Refusing to unlink non-socket path: %s\n", sock_path);
            return -EEXIST;
        }
        (void)unlink(sock_path);
    }

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        return -errno;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, plen + 1U);

    mode_t old_mask = umask(0117);
    int brc = bind(lfd, (const struct sockaddr *)&addr, sizeof(addr));
    umask(old_mask);
    if (brc != 0) {
        int err = -errno;
        close(lfd);
        return err;
    }

    (void)chmod(sock_path, 0660);
    if (geteuid() == 0) {
        (void)chown(sock_path, DIJUN_UID_ROOT, DIJUN_GID_BLUE_HOST);
    }

    if (listen(lfd, 8) != 0) {
        int err = -errno;
        close(lfd);
        (void)unlink(sock_path);
        return err;
    }
    return lfd;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--socket <path>] [--stpbt <dev> | --tty <dev> --baud <N> | --mock-hci]\n"
            "  [--open-retry-ms <100..4000>] [--vsc-timeout-ms <100..4000>]\n"
            "  [--fault-hold-ms <0..600000>] (0=hold until peer close/new peer/signal)\n"
            "  [--inject-fc72 | --no-inject-fc72 | --fc72-mode <off|fwcfg|post-reset>]\n"
            "  [--fc72-timeout-ms <100..2000>] [--block-vsc <hex>]\n"
            "  [--block-huawei-vsc | --no-block-huawei-vsc]\n"
            "  [--lhdcv5-proxy | --no-lhdcv5-proxy] (default off; env DIJUN_BT_LHDCV5_PROXY=1)\n"
            "  [--neg-cache-file <path>] [--wait-dev | --no-wait-dev] [--allow-self-uid]\n"
            "  [--max-h4-sessions <N>] [--mock-drop-vsc <hex>] [--mock-drop-fc72]\n",
            prog);
}

int main(int argc, char **argv)
{
    BridgeConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_path = DIJUN_BT_DEFAULT_OUTER_SOCK;
    cfg.dev_path = "/dev/stpbt";
    cfg.neg_cache_file = getenv("DIJUN_BT_NEG_CACHE_FILE");
    cfg.kind = BACKEND_STPBT;
    cfg.baud = 921600U;
    cfg.open_retry_ms = DIJUN_BT_OPEN_RETRY_DEFAULT_MS;
    cfg.vsc_timeout_ms = DIJUN_BT_VSC_TIMEOUT_DEFAULT_MS;
    cfg.fc72_timeout_ms = DIJUN_BT_FC72_TIMEOUT_DEFAULT_MS;
    cfg.fault_hold_ms = DIJUN_BT_FAULT_HOLD_DEFAULT_MS;
    cfg.fc72_mode = DIJUN_FC72_MODE_OFF;
    cfg.wait_dev = 1;

    const char *env_fc72 = getenv(DIJUN_BT_FC72_ENV_NAME);
    if (env_fc72 && *env_fc72) {
        DijunFc72Mode m = DIJUN_FC72_MODE_OFF;
        if (dijun_bt_parse_fc72_mode(env_fc72, &m) == 0) {
            cfg.fc72_mode = m;
        } else {
            fprintf(stderr, "[WARN] Ignoring invalid %s=%s (defaulting to off)\n",
                    DIJUN_BT_FC72_ENV_NAME, env_fc72);
        }
    }
    const char *env_blk_hw = getenv("DIJUN_BT_BLOCK_HUAWEI_VSC");
    if (env_blk_hw && strcmp(env_blk_hw, "1") == 0) {
        cfg.block_huawei_all = 1;
    }
    const char *env_lhdc = getenv("DIJUN_BT_LHDCV5_PROXY");
    if (env_lhdc && strcmp(env_lhdc, "1") == 0) {
        cfg.enable_lhdcv5_proxy = 1;
    }

    int clamp_open_dir = 0;
    int clamp_vsc_dir = 0;
    int clamp_fc72_dir = 0;

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "--socket") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --socket\n"); return 2; }
            cfg.sock_path = argv[++i];
        } else if (strcmp(arg, "--stpbt") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --stpbt\n"); return 2; }
            cfg.kind = BACKEND_STPBT;
            cfg.dev_path = argv[++i];
            if (!cfg.wait_dev_set) {
                cfg.wait_dev = 1;
            }
        } else if (strcmp(arg, "--tty") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --tty\n"); return 2; }
            cfg.kind = BACKEND_TTY;
            cfg.dev_path = argv[++i];
            if (!cfg.wait_dev_set) {
                cfg.wait_dev = 0;
            }
        } else if (strcmp(arg, "--baud") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --baud\n"); return 2; }
            uint32_t b = 0U;
            if (dijun_bt_parse_u32_strict(argv[++i], &b) != 0 || b == 0U) {
                fprintf(stderr, "[ERR] Invalid --baud value: %s\n", argv[i]);
                return 2;
            }
            cfg.baud = b;
        } else if (strcmp(arg, "--open-retry-ms") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --open-retry-ms\n"); return 2; }
            const char *raw = argv[++i];
            uint32_t v = 0U;
            int clamped = 0;
            if (dijun_bt_parse_open_retry_ms(raw, &v, &clamped) != 0) {
                fprintf(stderr, "[ERR] Invalid --open-retry-ms value (must be unsigned ms): %s\n", raw);
                return 2;
            }
            if (clamped != 0) {
                fprintf(stderr, "[WARN] Clamping --open-retry-ms %s -> %u (safety guard < 4500ms startup_timer)\n",
                        raw, v);
            }
            clamp_open_dir = clamped;
            cfg.open_retry_ms = v;
        } else if (strcmp(arg, "--vsc-timeout-ms") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --vsc-timeout-ms\n"); return 2; }
            const char *raw = argv[++i];
            uint32_t v = 0U;
            int clamped = 0;
            if (dijun_bt_parse_vsc_timeout_ms(raw, &v, &clamped) != 0) {
                fprintf(stderr, "[ERR] Invalid --vsc-timeout-ms value: %s\n", raw);
                return 2;
            }
            if (clamped != 0) {
                fprintf(stderr, "[WARN] Clamping --vsc-timeout-ms %s -> %u\n", raw, v);
            }
            clamp_vsc_dir = clamped;
            cfg.vsc_timeout_ms = v;
        } else if (strcmp(arg, "--fc72-timeout-ms") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --fc72-timeout-ms\n"); return 2; }
            const char *raw = argv[++i];
            uint32_t v = 0U;
            int clamped = 0;
            if (dijun_bt_parse_fc72_timeout_ms(raw, &v, &clamped) != 0) {
                fprintf(stderr, "[ERR] Invalid --fc72-timeout-ms value: %s\n", raw);
                return 2;
            }
            clamp_fc72_dir = clamped;
            cfg.fc72_timeout_ms = v;
        } else if (strcmp(arg, "--fault-hold-ms") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --fault-hold-ms\n"); return 2; }
            const char *raw = argv[++i];
            uint32_t v = 0U;
            if (dijun_bt_parse_u32_strict(raw, &v) != 0) {
                fprintf(stderr, "[ERR] Invalid --fault-hold-ms value: %s\n", raw);
                return 2;
            }
            if (v > DIJUN_BT_FAULT_HOLD_MAX_MS) {
                fprintf(stderr, "[WARN] Clamping --fault-hold-ms %s -> %u\n",
                        raw, DIJUN_BT_FAULT_HOLD_MAX_MS);
                v = DIJUN_BT_FAULT_HOLD_MAX_MS;
            }
            cfg.fault_hold_ms = v;
        } else if (strcmp(arg, "--inject-fc72") == 0) {
            cfg.fc72_mode = DIJUN_FC72_MODE_FWCFG;
        } else if (strcmp(arg, "--no-inject-fc72") == 0) {
            cfg.fc72_mode = DIJUN_FC72_MODE_OFF;
        } else if (strcmp(arg, "--fc72-mode") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --fc72-mode\n"); return 2; }
            const char *raw = argv[++i];
            if (dijun_bt_parse_fc72_mode(raw, &cfg.fc72_mode) != 0) {
                fprintf(stderr, "[ERR] Invalid --fc72-mode: %s\n", raw);
                return 2;
            }
        } else if (strcmp(arg, "--block-vsc") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --block-vsc\n"); return 2; }
            const char *raw = argv[++i];
            uint16_t op = 0U;
            if (dijun_bt_parse_u16_hex_strict(raw, &op) != 0 || !dijun_vsc_can_dynamic_block(op)) {
                fprintf(stderr, "[ERR] Refusing to block invalid/protected opcode: %s\n", raw);
                return 2;
            }
            int dup = 0;
            for (size_t di = 0; di < cfg.dyn_block_len; ++di) {
                if (cfg.dyn_block[di] == op) {
                    dup = 1;
                    break;
                }
            }
            if (!dup) {
                if (cfg.dyn_block_len >= DIJUN_VSC_DYN_BLOCK_CAP) {
                    fprintf(stderr, "[ERR] Too many --block-vsc entries (max %u)\n",
                            DIJUN_VSC_DYN_BLOCK_CAP);
                    return 2;
                }
                cfg.dyn_block[cfg.dyn_block_len++] = op;
            }
        } else if (strcmp(arg, "--block-huawei-vsc") == 0) {
            cfg.block_huawei_all = 1;
        } else if (strcmp(arg, "--no-block-huawei-vsc") == 0) {
            cfg.block_huawei_all = 0;
        } else if (strcmp(arg, "--lhdcv5-proxy") == 0) {
            cfg.enable_lhdcv5_proxy = 1;
        } else if (strcmp(arg, "--no-lhdcv5-proxy") == 0) {
            cfg.enable_lhdcv5_proxy = 0;
        } else if (strcmp(arg, "--neg-cache-file") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --neg-cache-file\n"); return 2; }
            cfg.neg_cache_file = argv[++i];
        } else if (strcmp(arg, "--wait-dev") == 0) {
            cfg.wait_dev = 1;
            cfg.wait_dev_set = 1;
        } else if (strcmp(arg, "--no-wait-dev") == 0) {
            cfg.wait_dev = 0;
            cfg.wait_dev_set = 1;
        } else if (strcmp(arg, "--mock-hci") == 0) {
            cfg.kind = BACKEND_MOCK;
            if (!cfg.wait_dev_set) {
                cfg.wait_dev = 0;
            }
        } else if (strcmp(arg, "--mock-drop-vsc") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --mock-drop-vsc\n"); return 2; }
            uint16_t op = 0U;
            if (dijun_bt_parse_u16_hex_strict(argv[++i], &op) != 0) {
                fprintf(stderr, "[ERR] Invalid --mock-drop-vsc hex: %s\n", argv[i]);
                return 2;
            }
            if (op != 0U) {
                int dup = 0;
                for (size_t mi = 0; mi < cfg.mock_drop_len; ++mi) {
                    if (cfg.mock_drop_vsc[mi] == op) {
                        dup = 1;
                        break;
                    }
                }
                if (!dup) {
                    if (cfg.mock_drop_len >= BT_BRIDGE_MOCK_DROP_CAP) {
                        fprintf(stderr, "[ERR] Too many --mock-drop-vsc entries (max %u)\n",
                                BT_BRIDGE_MOCK_DROP_CAP);
                        return 2;
                    }
                    cfg.mock_drop_vsc[cfg.mock_drop_len++] = op;
                }
            }
        } else if (strcmp(arg, "--mock-drop-fc72") == 0) {
            cfg.mock_drop_fc72 = 1;
        } else if (strcmp(arg, "--allow-self-uid") == 0) {
            cfg.allow_self_uid = 1;
        } else if (strcmp(arg, "--max-h4-sessions") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "[ERR] Missing value for --max-h4-sessions\n"); return 2; }
            if (dijun_bt_parse_u32_strict(argv[++i], &cfg.max_h4_sessions) != 0) {
                fprintf(stderr, "[ERR] Invalid --max-h4-sessions: %s\n", argv[i]);
                return 2;
            }
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "[ERR] Unknown arg: %s\n", arg);
            usage(argv[0]);
            return 2;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    DijunVscNegCache neg_cache;
    if (dijun_vsc_neg_cache_init(&neg_cache) != 0) {
        fprintf(stderr, "[ERR] Failed to initialize neg_cache\n");
        return 1;
    }
    int loaded_cache = 0;
    if (cfg.neg_cache_file && *cfg.neg_cache_file) {
        int lrc = dijun_vsc_neg_cache_load_file(&neg_cache, cfg.neg_cache_file);
        if (lrc > 0) {
            loaded_cache = lrc;
        } else if (lrc < 0 && lrc != -ENOENT) {
            diag_log_line("neg-cache-load-err err=%d\n", lrc);
        }
    }

    if (clamp_open_dir != 0) {
        diag_log_line("cfg-clamp param=open_retry_ms clamped=%u dir=%d\n",
                      cfg.open_retry_ms, clamp_open_dir);
    }
    if (clamp_vsc_dir != 0) {
        diag_log_line("cfg-clamp param=vsc_timeout_ms clamped=%u dir=%d\n",
                      cfg.vsc_timeout_ms, clamp_vsc_dir);
    }
    if (clamp_fc72_dir != 0) {
        diag_log_line("cfg-clamp param=fc72_timeout_ms clamped=%u dir=%d\n",
                      cfg.fc72_timeout_ms, clamp_fc72_dir);
    }
    diag_log_line("vdi-build=%s sec2=%s pid=%ld kind=%d wait_dev=%d open_retry_ms=%u vsc_timeout_ms=%u "
                  "fc72_mode=%s fc72_timeout_ms=%u fault_hold_ms=%u block_hw_all=%d lhdcv5_proxy=%d neg_cache_loaded=%d\n",
                  BT_BRIDGE_BUILD_TAG, BT_BRIDGE_SEC2_TAG, (long)getpid(), (int)cfg.kind, cfg.wait_dev,
                  cfg.open_retry_ms, cfg.vsc_timeout_ms,
                  dijun_bt_fc72_mode_name(cfg.fc72_mode), cfg.fc72_timeout_ms,
                  cfg.fault_hold_ms, cfg.block_huawei_all, cfg.enable_lhdcv5_proxy, loaded_cache);

    /* Coldboot anti-race gate: wait for /dev/stpbt before exposing H4 socket */
    if (cfg.kind != BACKEND_MOCK && cfg.wait_dev) {
        uint64_t wait_t0 = now_mono_ms();
        while (!g_stop && access(cfg.dev_path, F_OK) != 0) {
            bridge_sleep_ms(100U);
        }
        if (g_stop) {
            dijun_vsc_neg_cache_destroy(&neg_cache);
            return 0;
        }
        uint64_t waited = now_mono_ms() - wait_t0;
        if (waited >= 100ULL) {
            diag_log_line("wait-dev-ready dev=%s waited_ms=%llu\n",
                          cfg.dev_path, (unsigned long long)waited);
        }
    }

    int lfd = setup_listen_socket(cfg.sock_path);
    if (lfd < 0) {
        fprintf(stderr, "[ERR] setup_listen_socket(%s) failed: %s\n",
                cfg.sock_path, strerror(-lfd));
        dijun_vsc_neg_cache_destroy(&neg_cache);
        return 1;
    }

    uint32_t h4_sessions_done = 0U;
    while (!g_stop) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 250);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc == 0) {
            continue;
        }
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            break;
        }
        if (check_peer_cred(cfd, cfg.allow_self_uid) == 0) {
            int had_traffic = serve_client_session(lfd, &cfg, &neg_cache, cfd);
            if (had_traffic) {
                h4_sessions_done++;
            }
        }
        close(cfd);

        if (cfg.max_h4_sessions > 0U && h4_sessions_done >= cfg.max_h4_sessions) {
            break;
        }
    }

    close(lfd);
    (void)unlink(cfg.sock_path);
    dijun_vsc_neg_cache_destroy(&neg_cache);
    return 0;
}
