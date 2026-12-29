/* SPDX-License-Identifier: Apache-2.0
 * vendor_gnss_adapter.c - P1-2 Pure OHOS musl /vendor/lib64/hw/vendorGnssAdapter.so
 *
 * Fixes vs *   1. Verified .115 libgnss_interface_service_2.0.z.so:0x8750 (EnableGnssMeasurement):
 *      checks `tbz w0, #0x0` (boolean true=1), NOT 0! Returning 1 fixes
 *      `EnableGnssMeasurement_ failed, error code is -1` without ever blocking StartGnss.
 *   2. Persistent session state (`want_started`, `want_meas`): automatically replays
 *      ENABLE -> [MEAS_ENABLE] -> START on every bridge connect/reconnect, and closes/reconnects
 *      if any wire write fails so START is never silently dropped.
 *   3. Full non-PII diagnostic logging (startGnss/stopGnss/measInit/measClose/bridge-connected/
 *      cmd-sent/fix-delivered with alt_valid flag, zero raw coordinates) + automatic log rotation
 *      when an existing file exceeds DIJUN_GNSS_LOG_MAX_BYTES.
 *   4. Preserves 100% .115 non-recursive mutex 0xf870 deadlock immunity (zero synchronous
 *      callbacks inside enable/disable/start/stop/meas, zero pthread_join inside disableGnss).
 *   5. ZERO fchmod(), ZERO abort(), ZERO emutls, 4096B aligned __cfi_check.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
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
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "dijun_gnss_proto.h"

#define DIJUN_GNSS_ADAPTER_BUILD_ID "fix-r3p1-h1-adapter-20261207"
#define DIJUN_GNSS_DEFAULT_LOG_PATH "/data/vendor/gnss/gnss_adapter_diag.log"
#define DIJUN_GNSS_LOG_MAX_BYTES    (256U * 1024U)

#define DIJUN_PEND_START        (1U << 0)
#define DIJUN_PEND_STOP         (1U << 1)
#define DIJUN_PEND_MEAS_ENABLE  (1U << 2)
#define DIJUN_PEND_MEAS_DISABLE (1U << 3)
#define DIJUN_PEND_INJ_TIME     (1U << 4)
#define DIJUN_PEND_INJ_LOC      (1U << 5)
#define DIJUN_PEND_AGNSS_SRV    (1U << 6)
#define DIJUN_PEND_REF_LOC      (1U << 7)
#define DIJUN_PEND_DEL_AIDING   (1U << 8)
#define DIJUN_PEND_SET_ID       (1U << 9)
#define DIJUN_PEND_GEOFENCE_SYNC (1U << 10)

/* b000030 Track 2B local geofence wire contract (non-overlapping with dijun_gnss_proto.h) */
#ifndef DIJUN_GNSS_GEOFENCE_PROTO_H
#define DIJUN_GNSS_GEOFENCE_PROTO_H
#define DIJUN_GEOFENCE_MAX_COUNT       64U
#define DIJUN_GEOFENCE_TRANS_ENTER     (1U << 0)
#define DIJUN_GEOFENCE_TRANS_EXIT      (1U << 1)
#define DIJUN_GEOFENCE_TRANS_DWELL     (1U << 2)
#define DIJUN_GEOFENCE_TRANS_MASK      (DIJUN_GEOFENCE_TRANS_ENTER | \
                                        DIJUN_GEOFENCE_TRANS_EXIT | \
                                        DIJUN_GEOFENCE_TRANS_DWELL)
#define DIJUN_GNSS_CMD_GEOFENCE_ADD    0x20U
#define DIJUN_GNSS_CMD_GEOFENCE_REMOVE 0x21U
#define DIJUN_GNSS_CMD_GEOFENCE_PAUSE  0x22U
#define DIJUN_GNSS_CMD_GEOFENCE_RESUME 0x23U
#define DIJUN_GNSS_EVT_REQ_REF_INFO    0x88U
#define DIJUN_GNSS_EVT_GEOFENCE_ACK    0x90U
#define DIJUN_GNSS_EVT_GEOFENCE_TRANS  0x91U

typedef struct __attribute__((packed)) {
    int32_t fence_id;
    int32_t monitor_transitions;
    double  lat;
    double  lon;
    double  radius_m;
} DijunGnssWireGeofenceAdd;

typedef struct __attribute__((packed)) {
    int32_t  fence_id;
    uint32_t reserved;
} DijunGnssWireGeofenceId;

typedef struct __attribute__((packed)) {
    uint16_t cmd_opcode;
    int16_t  status;
    int32_t  fence_id;
    uint32_t active_count;
    uint32_t total_count;
} DijunGnssWireGeofenceAck;

typedef struct __attribute__((packed)) {
    int32_t  fence_id;
    int32_t  transition;
    uint64_t timestamp_ms;
    double   distance_m;
    double   latitude;
    double   longitude;
    float    accuracy_m;
    uint32_t reserved;
} DijunGnssWireGeofenceTrans;
#endif /* DIJUN_GNSS_GEOFENCE_PROTO_H */

typedef struct {
    int     used;
    int     paused;
    int32_t fence_id;
    int32_t monitor_transitions;
    double  lat;
    double  lon;
    double  radius_m;
} AdapterGeofenceSlot;

typedef struct {
    uint32_t op; /* DIJUN_GNSS_CMD_GEOFENCE_{ADD,REMOVE,PAUSE,RESUME} */
    DijunGnssWireGeofenceAdd add;
    int32_t  fence_id;
} AdapterGeofenceOp;

#define DIJUN_GEOFENCE_QUEUE_CAP 256U

typedef struct {
    uint64_t gen;
    int      sock_fd;
    int      wake_pipe[2];
    OhosGnssCallbackStruct            cb;
    int                               has_cb;
    OhosGnssMeasurementCallbackIfaces meas_cb;
    int                               has_meas_cb;
    uint32_t pending_cmds;
    uint8_t  want_started;
    uint8_t  want_meas;
    uint8_t  has_agnss_srv;
    uint8_t  has_setid;
    uint8_t  stop_requested;
    uint8_t  superseded;
    uint8_t  caps_reported;
    uint8_t  engine_on_reported;

    /* Pending AGPS injection payloads */
    DijunGnssWireAgpsTime     pend_time;
    DijunGnssWireAgpsLoc      pend_loc;
    DijunGnssWireAgnssServer  pend_srv;
    DijunGnssWireRefLoc       pend_ref;
    DijunGnssWireDeleteAiding pend_del;
    DijunGnssWireSetId        pend_setid;
} SessionCtx;

static pthread_mutex_t g_mgr_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t        g_session_gen = 0;
static SessionCtx     *g_active_ctx = NULL;
static OhosGnssMeasurementCallbackIfaces g_cached_meas_cb;
static int             g_has_cached_meas_cb = 0;
static DijunGnssWireAgnssServer g_cached_agnss_srv;
static int             g_has_cached_agnss_srv = 0;
static DijunGnssWireSetId g_cached_setid;
static int             g_has_cached_setid = 0;
static uint32_t        g_agps_ack_count = 0;
static uint32_t        g_fix_dropped_count = 0;
static uint32_t        g_meas_rx_count = 0;
static uint32_t        g_meas_dropped_count = 0;
static uint32_t        g_geofence_evt_count = 0;
static void           *g_geofence_cb = NULL;
static AdapterGeofenceSlot g_geofences[DIJUN_GEOFENCE_MAX_COUNT];
static AdapterGeofenceOp   g_geofence_q[DIJUN_GEOFENCE_QUEUE_CAP];
static uint32_t        g_geofence_q_head = 0u;
static uint32_t        g_geofence_q_count = 0u;

static void wake_ctx_locked(SessionCtx *ctx);

static void adapter_geofence_push_raw_locked(uint32_t op, int32_t fence_id,
                                             const DijunGnssWireGeofenceAdd *add)
{
    uint32_t tail = (g_geofence_q_head + g_geofence_q_count) % DIJUN_GEOFENCE_QUEUE_CAP;
    memset(&g_geofence_q[tail], 0, sizeof(g_geofence_q[tail]));
    g_geofence_q[tail].op = op;
    g_geofence_q[tail].fence_id = fence_id;
    if (add) g_geofence_q[tail].add = *add;
    g_geofence_q_count++;
}

static void adapter_geofence_queue_replay_locked(void)
{
    g_geofence_q_head = 0u;
    g_geofence_q_count = 0u;
    for (uint32_t i = 0u; i < DIJUN_GEOFENCE_MAX_COUNT; ++i) {
        if (!g_geofences[i].used) continue;
        DijunGnssWireGeofenceAdd add;
        memset(&add, 0, sizeof(add));
        add.fence_id = g_geofences[i].fence_id;
        add.monitor_transitions = g_geofences[i].monitor_transitions;
        add.lat = g_geofences[i].lat;
        add.lon = g_geofences[i].lon;
        add.radius_m = g_geofences[i].radius_m;
        adapter_geofence_push_raw_locked(DIJUN_GNSS_CMD_GEOFENCE_ADD, add.fence_id, &add);
        if (g_geofences[i].paused) {
            adapter_geofence_push_raw_locked(DIJUN_GNSS_CMD_GEOFENCE_PAUSE, add.fence_id, NULL);
        }
    }
    if (g_geofence_q_count > 0u && g_active_ctx) {
        g_active_ctx->pending_cmds |= DIJUN_PEND_GEOFENCE_SYNC;
        wake_ctx_locked(g_active_ctx);
    }
}

static void adapter_geofence_compact_same_id_locked(int32_t fence_id, int drop_add_pause_resume)
{
    AdapterGeofenceOp kept[DIJUN_GEOFENCE_QUEUE_CAP];
    uint32_t kn = 0u;
    for (uint32_t i = 0u; i < g_geofence_q_count; ++i) {
        uint32_t idx = (g_geofence_q_head + i) % DIJUN_GEOFENCE_QUEUE_CAP;
        AdapterGeofenceOp *e = &g_geofence_q[idx];
        int drop = 0;
        if (e->fence_id == fence_id) {
            if (e->op == DIJUN_GNSS_CMD_GEOFENCE_PAUSE ||
                e->op == DIJUN_GNSS_CMD_GEOFENCE_RESUME ||
                (drop_add_pause_resume && e->op == DIJUN_GNSS_CMD_GEOFENCE_ADD)) {
                drop = 1;
            }
        }
        if (!drop && kn < DIJUN_GEOFENCE_QUEUE_CAP) {
            kept[kn++] = *e;
        }
    }
    for (uint32_t i = 0u; i < kn; ++i) {
        g_geofence_q[i] = kept[i];
    }
    g_geofence_q_head = 0u;
    g_geofence_q_count = kn;
}

static void adapter_geofence_enqueue_locked(uint32_t op, int32_t fence_id,
                                            const DijunGnssWireGeofenceAdd *add)
{
    if (g_geofence_q_count >= DIJUN_GEOFENCE_QUEUE_CAP) {
        if (!g_active_ctx) {
            /* Pre-enable: authoritative g_geofences[] snapshot has <= 128 ops (always fits 256). */
            adapter_geofence_queue_replay_locked();
            return;
        }
        if (op == DIJUN_GNSS_CMD_GEOFENCE_PAUSE || op == DIJUN_GNSS_CMD_GEOFENCE_RESUME) {
            adapter_geofence_compact_same_id_locked(fence_id, 0);
        } else if (op == DIJUN_GNSS_CMD_GEOFENCE_REMOVE) {
            adapter_geofence_compact_same_id_locked(fence_id, 1);
        }
        if (g_geofence_q_count >= DIJUN_GEOFENCE_QUEUE_CAP) {
            /* Fallback: drop oldest PAUSE/RESUME first before ever evicting ADD/REMOVE. */
            int victim = -1;
            for (uint32_t i = 0u; i < g_geofence_q_count; ++i) {
                uint32_t idx = (g_geofence_q_head + i) % DIJUN_GEOFENCE_QUEUE_CAP;
                if (g_geofence_q[idx].op == DIJUN_GNSS_CMD_GEOFENCE_PAUSE ||
                    g_geofence_q[idx].op == DIJUN_GNSS_CMD_GEOFENCE_RESUME) {
                    victim = (int)i;
                    break;
                }
            }
            if (victim >= 0) {
                for (uint32_t i = (uint32_t)victim; i + 1u < g_geofence_q_count; ++i) {
                    uint32_t dst = (g_geofence_q_head + i) % DIJUN_GEOFENCE_QUEUE_CAP;
                    uint32_t src = (g_geofence_q_head + i + 1u) % DIJUN_GEOFENCE_QUEUE_CAP;
                    g_geofence_q[dst] = g_geofence_q[src];
                }
                g_geofence_q_count--;
            } else {
                g_geofence_q_head = (g_geofence_q_head + 1u) % DIJUN_GEOFENCE_QUEUE_CAP;
                g_geofence_q_count--;
            }
        }
    }
    adapter_geofence_push_raw_locked(op, fence_id, add);
    if (g_active_ctx) {
        g_active_ctx->pending_cmds |= DIJUN_PEND_GEOFENCE_SYNC;
        wake_ctx_locked(g_active_ctx);
    }
}

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t        g_log_bytes = 0;
static int             g_log_header_written = 0;
static int             g_log_capped = 0;

static int adapter_path_has_dotdot(const char *p)
{
    if (!p) return 0;
    const char *s = p;
    while (*s != '\0') {
        while (*s == '/') ++s;
        if (*s == '\0') break;
        const char *start = s;
        while (*s != '\0' && *s != '/') {
            if ((unsigned char)*s < 0x20u || (unsigned char)*s == 0x7Fu) return 1;
            ++s;
        }
        if ((size_t)(s - start) == 2u && start[0] == '.' && start[1] == '.') {
            return 1;
        }
    }
    return 0;
}

static uint64_t adapter_monotonic_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static const char *get_diag_log_path(void)
{
    const char *p = getenv("DIJUN_GNSS_ADAPTER_LOG");
    if (p && p[0] == '/' && !adapter_path_has_dotdot(p)) {
        return p;
    }
    return DIJUN_GNSS_DEFAULT_LOG_PATH;
}

static const char *get_gnss_socket_path(void)
{
    const char *p = getenv("DIJUN_GNSS_SOCKET");
    if (p && p[0] != '\0') {
        return p;
    }
    return DIJUN_GNSS_DEFAULT_INNER_SOCK;
}

static void diag_write_raw(const char *path, const char *line, size_t len, int truncate_first)
{
    int flags = O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | (truncate_first ? O_TRUNC : O_APPEND);
    int fd = open(path, flags, 0644);
    if (fd < 0) return;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, line + off, len - off);
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        break;
    }
    close(fd);
}

static int is_valid_wgs84_lat_lon(double lat, double lon)
{
    if (!__builtin_isfinite(lat) || !__builtin_isfinite(lon)) return 0;
    if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) return 0;
    if (__builtin_fabs(lat) < 1e-6 && __builtin_fabs(lon) < 1e-6) return 0;
    return 1;
}

static int validate_agnss_server_params(uint16_t type, const char *server, size_t len,
                                        int32_t port, const char **out_reason)
{
    if (type < 1u || type > 8u) {
        if (out_reason) *out_reason = "bad_type";
        return -EINVAL;
    }
    if (port < 1 || port > 65535) {
        if (out_reason) *out_reason = "bad_port";
        return -EINVAL;
    }
    if (!server || len == 0u) {
        if (out_reason) *out_reason = "empty_host";
        return -EINVAL;
    }
    if (len >= 128u) {
        if (out_reason) *out_reason = "host_too_long";
        return -EINVAL;
    }
    int has_colon = 0;
    int all_digits_or_dot = 1;
    int dot_cnt = 0;
    char zbuf[128];
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)server[i];
        if (c == '\0') {
            if (out_reason) *out_reason = "embedded_nul";
            return -EINVAL;
        }
        if (c <= 0x20u || c >= 0x7Fu) {
            if (out_reason) *out_reason = "bad_char";
            return -EINVAL;
        }
        if (c == ':') has_colon = 1;
        if (c == '.') {
            dot_cnt++;
        } else if (c < '0' || c > '9') {
            all_digits_or_dot = 0;
        }
        zbuf[i] = (char)c;
    }
    zbuf[len] = '\0';
    if (has_colon) {
        struct in6_addr v6;
        if (inet_pton(AF_INET6, zbuf, &v6) != 1) {
            if (out_reason) *out_reason = "bad_ipv6";
            return -EINVAL;
        }
        return 0;
    }
    if (all_digits_or_dot && dot_cnt > 0) {
        struct in_addr v4;
        if (inet_pton(AF_INET, zbuf, &v4) != 1) {
            if (out_reason) *out_reason = "bad_ipv4";
            return -EINVAL;
        }
        return 0;
    }
    if (server[0] == '.' || server[0] == '-' ||
        server[len - 1u] == '.' || server[len - 1u] == '-') {
        if (out_reason) *out_reason = "bad_host_edge";
        return -EINVAL;
    }
    size_t label_len = 0u;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)server[i];
        if (c == '.') {
            if (label_len == 0u || label_len > 63u || server[i - 1u] == '-') {
                if (out_reason) *out_reason = "bad_label";
                return -EINVAL;
            }
            label_len = 0u;
            continue;
        }
        int ok = (c >= 'a' && c <= 'z') ||
                 (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') ||
                 c == '-';
        if (!ok || (label_len == 0u && c == '-')) {
            if (out_reason) *out_reason = "bad_host_char";
            return -EINVAL;
        }
        label_len++;
        if (label_len > 63u) {
            if (out_reason) *out_reason = "label_too_long";
            return -EINVAL;
        }
    }
    if (label_len == 0u || label_len > 63u) {
        if (out_reason) *out_reason = "bad_label";
        return -EINVAL;
    }
    return 0;
}

static void adapter_boottime_ts(struct timespec *ts)
{
    memset(ts, 0, sizeof(*ts));
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, ts) == 0) return;
#endif
    (void)clock_gettime(CLOCK_MONOTONIC, ts);
}

static void diag_log(const char *fmt, ...)
{
    char line[384];
    struct timespec ts;
    adapter_boottime_ts(&ts);

    pthread_mutex_lock(&g_log_lock);
    if (g_log_capped) {
        pthread_mutex_unlock(&g_log_lock);
        return;
    }
    const char *path = get_diag_log_path();
    if (!g_log_header_written) {
        g_log_header_written = 1;
        int need_trunc = 0;
        struct stat st;
        if (lstat(path, &st) == 0) {
            if (S_ISLNK(st.st_mode)) {
                pthread_mutex_unlock(&g_log_lock);
                return;
            }
            if (st.st_size > 0) {
                if ((uint64_t)st.st_size >= (uint64_t)(DIJUN_GNSS_LOG_MAX_BYTES - 8192U)) {
                    /* Rotate capped/stale log cleanly on process start so new boot is observable */
                    need_trunc = 1;
                    g_log_bytes = 0;
                } else {
                    g_log_bytes = (uint32_t)st.st_size;
                }
            }
        }
        char hdr[192];
        int hlen = snprintf(hdr, sizeof(hdr),
                            "[%ld.%03ld] vdi-build=%s pid=%d uid=%u sock=%s\n",
                            (long)ts.tv_sec, ts.tv_nsec / 1000000L,
                            DIJUN_GNSS_ADAPTER_BUILD_ID, (int)getpid(),
                            (unsigned)getuid(), get_gnss_socket_path());
        if (hlen > 0) {
            size_t ulen = (size_t)hlen < sizeof(hdr) ? (size_t)hlen : sizeof(hdr) - 1U;
            diag_write_raw(path, hdr, ulen, need_trunc);
            g_log_bytes += (uint32_t)ulen;
        }
    }

    int pfx = snprintf(line, sizeof(line), "[%ld.%03ld] ", (long)ts.tv_sec, ts.tv_nsec / 1000000L);
    if (pfx < 0 || (size_t)pfx >= sizeof(line) - 2U) {
        pthread_mutex_unlock(&g_log_lock);
        return;
    }
    size_t body_cap = sizeof(line) - (size_t)pfx - 1U;
    va_list ap;
    va_start(ap, fmt);
    int body = vsnprintf(line + pfx, body_cap, fmt, ap);
    va_end(ap);
    if (body < 0) {
        pthread_mutex_unlock(&g_log_lock);
        return;
    }
    size_t body_len = ((size_t)body >= body_cap) ? (body_cap - 1U) : (size_t)body;
    size_t total = (size_t)pfx + body_len;
    if (total == 0 || line[total - 1U] != '\n') line[total++] = '\n';
    line[total] = '\0';

    if (g_log_bytes + total >= DIJUN_GNSS_LOG_MAX_BYTES) {
        static const char cap[] = "vdi-diag capped=1\n";
        diag_write_raw(path, cap, sizeof(cap) - 1U, 0);
        g_log_capped = 1;
        pthread_mutex_unlock(&g_log_lock);
        return;
    }
    diag_write_raw(path, line, total, 0);
    g_log_bytes += (uint32_t)total;
    pthread_mutex_unlock(&g_log_lock);
}

static void wake_ctx_locked(SessionCtx *ctx)
{
    if (ctx && ctx->wake_pipe[1] >= 0) {
        uint8_t b = 1u;
        ssize_t ignored = write(ctx->wake_pipe[1], &b, 1u);
        (void)ignored;
    }
}

static void drain_wake_pipe(int fd)
{
    uint8_t buf[64];
    while (fd >= 0 && read(fd, buf, sizeof(buf)) > 0) {}
}

static int send_all_bounded(int fd, const void *buf, size_t len, int timeout_ms)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    struct timespec st;
    adapter_boottime_ts(&st);

    while (off < len) {
        ssize_t w = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (w > 0) {
            off += (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct timespec now;
            adapter_boottime_ts(&now);
            long elapsed = (now.tv_sec - st.tv_sec) * 1000L + (now.tv_nsec - st.tv_nsec) / 1000000L;
            long rem = (long)timeout_ms - elapsed;
            if (rem <= 0) return -ETIMEDOUT;
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int prc = poll(&pfd, 1, (int)rem);
            if (prc <= 0) return (prc == 0) ? -ETIMEDOUT : -errno;
            if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) return -EPIPE;
            continue;
        }
        return (w == 0) ? -EPIPE : -errno;
    }
    return 0;
}

static int send_wire_cmd(int fd, uint16_t msg_type, const void *payload, uint32_t plen)
{
    if (fd < 0) return -ENOTCONN;
    DijunGnssFrameHdr hdr;
    hdr.magic       = DIJUN_GNSS_WIRE_MAGIC;
    hdr.version     = DIJUN_GNSS_WIRE_VERSION;
    hdr.msg_type    = msg_type;
    hdr.payload_len = plen;
    hdr.reserved    = 0u;
    int rc = send_all_bounded(fd, &hdr, sizeof(hdr), 50);
    if (rc == 0 && plen > 0u && payload) {
        rc = send_all_bounded(fd, payload, plen, 50);
    }
    return rc;
}

/* Reads exact len bytes. When allow_wake != 0 and off == 0 (between frames),
 * blocks indefinitely in poll(-1) for zero idle wakeups (#10B deep sleep) and
 * returns 2 on wake_pipe activity. Mid-frame (allow_wake == 0 or off > 0), never
 * tears down a healthy connection on wake_pipe and uses a bounded 500ms deadline. */
static int recv_exact_cancellable(int sock_fd, int wake_fd, void *buf, size_t len, int allow_wake)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    uint64_t mid_deadline = (allow_wake == 0) ? (adapter_monotonic_ms() + 500ULL) : 0ULL;
    while (off < len) {
        struct pollfd pfds[2];
        nfds_t nfds = 1;
        int timeout_ms = -1;
        pfds[0].fd = sock_fd; pfds[0].events = POLLIN; pfds[0].revents = 0;
        if (allow_wake && off == 0 && wake_fd >= 0) {
            pfds[1].fd = wake_fd; pfds[1].events = POLLIN; pfds[1].revents = 0;
            nfds = 2;
            timeout_ms = -1;
        } else {
            if (mid_deadline == 0ULL) {
                mid_deadline = adapter_monotonic_ms() + 500ULL;
            }
            uint64_t now = adapter_monotonic_ms();
            if (now >= mid_deadline) return -ETIMEDOUT;
            uint64_t rem = mid_deadline - now;
            timeout_ms = (rem > 500ULL) ? 500 : (int)rem;
        }
        int prc = poll(pfds, nfds, timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (prc == 0) return -ETIMEDOUT;
        if (nfds == 2 && (pfds[1].revents & POLLIN) != 0 && off == 0) {
            return 2; /* wake requested cleanly between frames */
        }
        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfds[0].revents & POLLIN) == 0) {
            return -EPIPE;
        }
        if ((pfds[0].revents & POLLIN) != 0) {
            ssize_t r = recv(sock_fd, p + off, len - off, 0);
            if (r == 0) return -EPIPE;
            if (r < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                return -errno;
            }
            off += (size_t)r;
        }
    }
    return 0;
}

static int connect_bridge_nonblock(const char *path)
{
    struct sockaddr_un addr;
    size_t plen = strlen(path);
    if (plen == 0u || plen >= sizeof(addr.sun_path)) return -EINVAL;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, plen + 1u);
    if (connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            int err = -errno;
            close(fd);
            return err;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        if (poll(&pfd, 1, 200) <= 0) {
            close(fd);
            return -ETIMEDOUT;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            close(fd);
            return so_err ? -so_err : -ECONNREFUSED;
        }
    }
    return fd;
}

static void handle_frame(SessionCtx *ctx, const DijunGnssFrameHdr *hdr, const uint8_t *payload)
{
    OhosGnssCallbackStruct cb;
    OhosGnssMeasurementCallbackIfaces mcb;
    int has_cb = 0, has_mcb = 0;

    pthread_mutex_lock(&g_mgr_lock);
    if (ctx->stop_requested || ctx->superseded) {
        pthread_mutex_unlock(&g_mgr_lock);
        return;
    }
    cb = ctx->cb;
    has_cb = ctx->has_cb;
    mcb = ctx->meas_cb;
    has_mcb = ctx->has_meas_cb;
    pthread_mutex_unlock(&g_mgr_lock);

    switch (hdr->msg_type) {
    case DIJUN_GNSS_EVT_STATUS:
        if (hdr->payload_len >= sizeof(DijunGnssWireStatus) && has_cb && cb.gnssWorkingStatusUpdate) {
            DijunGnssWireStatus ws;
            memcpy(&ws, payload, sizeof(ws));
            uint16_t st = ws.status;
            cb.gnssWorkingStatusUpdate(&st);
        }
        break;

    case DIJUN_GNSS_EVT_LOCATION:
        if (hdr->payload_len >= sizeof(DijunGnssWireLocation) && has_cb && cb.locationUpdate) {
            DijunGnssWireLocation wl;
            memcpy(&wl, payload, sizeof(wl));
            if ((wl.field_flags & OHOS_LOC_LAT_LON_VALID) == 0u ||
                !is_valid_wgs84_lat_lon(wl.latitude, wl.longitude)) {
                uint32_t dcnt = 0u;
                pthread_mutex_lock(&g_mgr_lock);
                dcnt = ++g_fix_dropped_count;
                pthread_mutex_unlock(&g_mgr_lock);
                diag_log("fix-dropped reason=invalid_coord flags=0x%x dropped=%u",
                         (unsigned)wl.field_flags, dcnt);
                break;
            }
            OhosGnssLocation loc;
            memset(&loc, 0, sizeof(loc));
            loc.size            = sizeof(loc);
            loc.fieldFlags      = wl.field_flags;
            loc.latitude        = wl.latitude;
            loc.longitude       = wl.longitude;
            loc.timeForFix      = wl.time_for_fix;
            loc.timeSinceBoot   = wl.time_since_boot;
            loc.timeUncertainty = wl.time_uncertainty;

            int alt_sanitized = 0;
            if ((loc.fieldFlags & OHOS_LOC_ALTITUDE_VALID) != 0u) {
                if (__builtin_isfinite(wl.altitude) &&
                    wl.altitude >= -500.0 && wl.altitude <= 100000.0) {
                    loc.altitude = wl.altitude;
                } else {
                    loc.fieldFlags &= ~OHOS_LOC_ALTITUDE_VALID;
                    loc.altitude = 0.0;
                    alt_sanitized = 1;
                }
            }
            if ((loc.fieldFlags & OHOS_LOC_H_ACC_VALID) != 0u) {
                if (__builtin_isfinite(wl.horizontal_accuracy) &&
                    wl.horizontal_accuracy >= 0.0f && wl.horizontal_accuracy <= 50000.0f) {
                    loc.horizontalAccuracy = wl.horizontal_accuracy;
                } else {
                    loc.fieldFlags &= ~OHOS_LOC_H_ACC_VALID;
                    loc.horizontalAccuracy = 0.0f;
                }
            }
            if ((loc.fieldFlags & OHOS_LOC_SPEED_VALID) != 0u) {
                if (__builtin_isfinite(wl.speed) && wl.speed >= 0.0f && wl.speed <= 1000.0f) {
                    loc.speed = wl.speed;
                } else {
                    loc.fieldFlags &= ~OHOS_LOC_SPEED_VALID;
                    loc.speed = 0.0f;
                }
            }
            if ((loc.fieldFlags & OHOS_LOC_BEARING_VALID) != 0u) {
                if (__builtin_isfinite(wl.bearing) && wl.bearing >= 0.0f && wl.bearing <= 360.0f) {
                    loc.bearing = wl.bearing;
                } else {
                    loc.fieldFlags &= ~OHOS_LOC_BEARING_VALID;
                    loc.bearing = 0.0f;
                }
            }
            if ((loc.fieldFlags & OHOS_LOC_V_ACC_VALID) != 0u) {
                if (__builtin_isfinite(wl.vertical_accuracy) &&
                    wl.vertical_accuracy >= 0.0f && wl.vertical_accuracy <= 50000.0f) {
                    loc.verticalAccuracy = wl.vertical_accuracy;
                } else {
                    loc.fieldFlags &= ~OHOS_LOC_V_ACC_VALID;
                    loc.verticalAccuracy = 0.0f;
                }
            }
            if ((loc.fieldFlags & OHOS_LOC_S_ACC_VALID) != 0u) {
                if (__builtin_isfinite(wl.speed_accuracy) &&
                    wl.speed_accuracy >= 0.0f && wl.speed_accuracy <= 1000.0f) {
                    loc.speedAccuracy = wl.speed_accuracy;
                } else {
                    loc.fieldFlags &= ~OHOS_LOC_S_ACC_VALID;
                    loc.speedAccuracy = 0.0f;
                }
            }
            if ((loc.fieldFlags & OHOS_LOC_B_ACC_VALID) != 0u) {
                if (__builtin_isfinite(wl.bearing_accuracy) &&
                    wl.bearing_accuracy >= 0.0f && wl.bearing_accuracy <= 360.0f) {
                    loc.bearingAccuracy = wl.bearing_accuracy;
                } else {
                    loc.fieldFlags &= ~OHOS_LOC_B_ACC_VALID;
                    loc.bearingAccuracy = 0.0f;
                }
            }
            /* Privacy-safe diag marker (zero raw coordinates, altitude values, or heuristic source guesses) */
            diag_log("fix-delivered flags=0x%02x alt_valid=%u alt_san=%d acc=%.1fm",
                     (unsigned)loc.fieldFlags,
                     (unsigned)((loc.fieldFlags & OHOS_LOC_ALTITUDE_VALID) != 0u ? 1u : 0u),
                     alt_sanitized,
                     (double)loc.horizontalAccuracy);
            cb.locationUpdate(&loc);
        }
        break;

    case DIJUN_GNSS_EVT_SV_STATUS:
        if (hdr->payload_len >= sizeof(DijunGnssWireSvHdr) && has_cb && cb.svStatusCallback) {
            DijunGnssWireSvHdr sh;
            memcpy(&sh, payload, sizeof(sh));
            uint32_t cnt = sh.count;
            if (cnt > OHOS_GNSS_MAX_SVS) cnt = OHOS_GNSS_MAX_SVS;
            size_t need = sizeof(sh) + (size_t)cnt * sizeof(DijunGnssWireSvItem);
            if (hdr->payload_len >= need) {
                OhosGnssSatelliteStatus *st = (OhosGnssSatelliteStatus *)calloc(1, sizeof(*st));
                if (st) {
                    st->size          = sizeof(*st);
                    st->satellitesNum = cnt;
                    const uint8_t *p = payload + sizeof(sh);
                    for (uint32_t i = 0; i < cnt; ++i) {
                        DijunGnssWireSvItem wi;
                        memcpy(&wi, p + (size_t)i * sizeof(wi), sizeof(wi));
                        st->list[i].size              = sizeof(OhosGnssSatelliteInfo);
                        st->list[i].satelliteId       = wi.satellite_id;
                        st->list[i].constellationType = wi.constellation_type;
                        st->list[i].cn0               = __builtin_isfinite(wi.cn0) ? wi.cn0 : 0.0f;
                        st->list[i].elevation         = __builtin_isfinite(wi.elevation) ? wi.elevation : 0.0f;
                        st->list[i].azimuth           = __builtin_isfinite(wi.azimuth) ? wi.azimuth : 0.0f;
                        st->list[i].carrierFrequency  = __builtin_isfinite(wi.carrier_frequency) ? wi.carrier_frequency : 0.0f;
                        st->list[i].additionalInfo    = wi.additional_info;
                    }
                    cb.svStatusCallback(st);
                    free(st);
                }
            }
        }
        break;

    case DIJUN_GNSS_EVT_NMEA:
        if (hdr->payload_len >= sizeof(DijunGnssWireNmeaHdr) && has_cb && cb.nmeaCallback) {
            DijunGnssWireNmeaHdr nh;
            memcpy(&nh, payload, sizeof(nh));
            if (nh.length > 0u && sizeof(nh) + (size_t)nh.length <= hdr->payload_len) {
                char *nmea = (char *)malloc((size_t)nh.length + 1u);
                if (nmea) {
                    memcpy(nmea, payload + sizeof(nh), nh.length);
                    nmea[nh.length] = '\0';
                    cb.nmeaCallback(nh.timestamp_ms, nmea, (int)nh.length);
                    free(nmea);
                }
            }
        }
        break;

    case DIJUN_GNSS_EVT_MEASUREMENT:
        if (hdr->payload_len != sizeof(OhosGnssMeasurementInfo)) {
            uint32_t dcnt = 0u;
            pthread_mutex_lock(&g_mgr_lock);
            dcnt = ++g_meas_dropped_count;
            pthread_mutex_unlock(&g_mgr_lock);
            if (dcnt <= 3u || (dcnt % 30u) == 0u) {
                diag_log("meas-dropped reason=bad_payload_len plen=%u expect=%zu dropped=%u",
                         hdr->payload_len, sizeof(OhosGnssMeasurementInfo), dcnt);
            }
            break;
        }
        if (has_mcb && mcb.gnssMeasurementUpdate) {
            OhosGnssMeasurementInfo *mi = (OhosGnssMeasurementInfo *)malloc(sizeof(*mi));
            if (mi) {
                memcpy(mi, payload, sizeof(*mi));
                if (mi->size != sizeof(*mi) || mi->measurementCount > OHOS_GNSS_MAX_MEASUREMENTS) {
                    uint32_t dcnt = 0u;
                    pthread_mutex_lock(&g_mgr_lock);
                    dcnt = ++g_meas_dropped_count;
                    pthread_mutex_unlock(&g_mgr_lock);
                    if (dcnt <= 3u || (dcnt % 30u) == 0u) {
                        diag_log("meas-dropped reason=bad_hdr sz=%zu cnt=%zu dropped=%u",
                                 mi->size, mi->measurementCount, dcnt);
                    }
                    free(mi);
                    break;
                }
                if (mi->measurementCount < OHOS_GNSS_MAX_MEASUREMENTS) {
                    size_t tail_cnt = OHOS_GNSS_MAX_MEASUREMENTS - mi->measurementCount;
                    memset(&mi->measurements[mi->measurementCount], 0,
                           tail_cnt * sizeof(OhosGnssMeasurement));
                }
                uint32_t rcnt = 0u;
                pthread_mutex_lock(&g_mgr_lock);
                rcnt = ++g_meas_rx_count;
                pthread_mutex_unlock(&g_mgr_lock);
                if (rcnt == 1u || (rcnt % 30u) == 0u) {
                    diag_log("meas-delivered cnt=%zu total=%u", mi->measurementCount, rcnt);
                }
                mcb.gnssMeasurementUpdate(mi);
                free(mi);
            }
        }
        break;

    case DIJUN_GNSS_EVT_GEOFENCE_ACK:
        if (hdr->payload_len >= sizeof(DijunGnssWireGeofenceAck)) {
            DijunGnssWireGeofenceAck ack;
            memcpy(&ack, payload, sizeof(ack));
            diag_log("geofence_ack cmd=0x%x id=%d rc=%d active=%u total=%u",
                     (unsigned)ack.cmd_opcode, ack.fence_id, (int)ack.status,
                     ack.active_count, ack.total_count);
        }
        break;

    case DIJUN_GNSS_EVT_GEOFENCE_TRANS:
        if (hdr->payload_len >= sizeof(DijunGnssWireGeofenceTrans)) {
            DijunGnssWireGeofenceTrans tr;
            memcpy(&tr, payload, sizeof(tr));
            uint32_t ecnt = 0u;
            pthread_mutex_lock(&g_mgr_lock);
            ecnt = ++g_geofence_evt_count;
            pthread_mutex_unlock(&g_mgr_lock);
            if (ecnt <= 5u || (ecnt % 30u) == 0u) {
                diag_log("geofence_trans id=%d trans=%d dist=%.1fm total=%u",
                         tr.fence_id, tr.transition, tr.distance_m, ecnt);
            }
        }
        break;

    case DIJUN_GNSS_EVT_REQ_REF_INFO:
        if (hdr->payload_len >= sizeof(uint32_t) && has_cb && cb.requestRefInfo) {
            uint32_t ref_type = 0u;
            memcpy(&ref_type, payload, sizeof(ref_type));
            if (ref_type == (uint32_t)OHOS_GNSS_REF_TIME ||
                ref_type == (uint32_t)OHOS_GNSS_REF_LOCATION ||
                ref_type == (uint32_t)OHOS_GNSS_REF_BEST_LOC) {
                diag_log("requestRefInfo forwarded type=%u", (unsigned)ref_type);
                cb.requestRefInfo((int)ref_type);
            }
        }
        break;

    case DIJUN_GNSS_EVT_AGPS_ACK:
        if (hdr->payload_len >= sizeof(DijunGnssWireAgpsAck)) {
            DijunGnssWireAgpsAck ack;
            memcpy(&ack, payload, sizeof(ack));
            pthread_mutex_lock(&g_mgr_lock);
            g_agps_ack_count = ack.injected_count;
            pthread_mutex_unlock(&g_mgr_lock);
            diag_log("agps_ack cmd=0x%x ok=%d rc=%d total=%u",
                     (unsigned)ack.cmd_opcode, (ack.status == 0) ? 1 : 0,
                     (int)ack.status, ack.injected_count);
        }
        break;

    default:
        diag_log("frame-ignored type=0x%x plen=%u", (unsigned)hdr->msg_type, hdr->payload_len);
        break;
    }
}

static int flush_pending_cmds(SessionCtx *ctx)
{
    uint32_t mask = 0u;
    uint32_t sent = 0u;
    DijunGnssWireAgpsTime     pt;
    DijunGnssWireAgpsLoc      pl;
    DijunGnssWireAgnssServer  ps;
    DijunGnssWireRefLoc       pr;
    DijunGnssWireDeleteAiding pd;
    DijunGnssWireSetId        pid;

    pthread_mutex_lock(&g_mgr_lock);
    mask = ctx->pending_cmds;
    ctx->pending_cmds = 0u;
    pt  = ctx->pend_time;
    pl  = ctx->pend_loc;
    ps  = ctx->pend_srv;
    pr  = ctx->pend_ref;
    pd  = ctx->pend_del;
    pid = ctx->pend_setid;
    pthread_mutex_unlock(&g_mgr_lock);

    if (mask == 0u) return 0;
    if (ctx->sock_fd < 0) {
        pthread_mutex_lock(&g_mgr_lock);
        ctx->pending_cmds |= mask;
        pthread_mutex_unlock(&g_mgr_lock);
        return -ENOTCONN;
    }

    int rc = 0;
    if (rc == 0 && (mask & DIJUN_PEND_MEAS_ENABLE)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_MEAS_ENABLE, NULL, 0u);
        if (rc == 0) sent |= DIJUN_PEND_MEAS_ENABLE;
        diag_log("cmd-sent op=MEAS_ENABLE rc=%d", rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_MEAS_DISABLE)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_MEAS_DISABLE, NULL, 0u);
        if (rc == 0) sent |= DIJUN_PEND_MEAS_DISABLE;
        diag_log("cmd-sent op=MEAS_DISABLE rc=%d", rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_AGNSS_SRV)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER, &ps, sizeof(ps));
        if (rc == 0) sent |= DIJUN_PEND_AGNSS_SRV;
        diag_log("cmd-sent op=SET_AGNSS_SERVER type=%u port=%d host_len=%zu rc=%d",
                 (unsigned)ps.agnss_type, ps.port,
                 strnlen(ps.host, sizeof(ps.host)), rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_INJ_TIME)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_INJECT_TIME, &pt, sizeof(pt));
        if (rc == 0) sent |= DIJUN_PEND_INJ_TIME;
        diag_log("cmd-sent op=INJECT_TIME unc_ms=%d rc=%d", pt.uncertainty_ms, rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_INJ_LOC)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &pl, sizeof(pl));
        if (rc == 0) sent |= DIJUN_PEND_INJ_LOC;
        diag_log("cmd-sent op=INJECT_LOCATION acc=%.1fm rc=%d", (double)pl.accuracy_m, rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_REF_LOC)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_SET_REF_LOCATION, &pr, sizeof(pr));
        if (rc == 0) sent |= DIJUN_PEND_REF_LOC;
        diag_log("cmd-sent op=SET_REF_LOCATION cell_type=%u mcc=%u rc=%d",
                 pr.cell_type, pr.mcc, rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_DEL_AIDING)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_DELETE_AIDING, &pd, sizeof(pd));
        if (rc == 0) sent |= DIJUN_PEND_DEL_AIDING;
        diag_log("cmd-sent op=DELETE_AIDING flags=0x%x rc=%d", (unsigned)pd.flags, rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_SET_ID)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_SET_SET_ID, &pid, sizeof(pid));
        if (rc == 0) sent |= DIJUN_PEND_SET_ID;
        diag_log("cmd-sent op=SET_SET_ID type=%u rc=%d", (unsigned)pid.setid_type, rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_START)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_START, NULL, 0u);
        if (rc == 0) sent |= DIJUN_PEND_START;
        diag_log("cmd-sent op=START rc=%d", rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_STOP)) {
        rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_STOP, NULL, 0u);
        if (rc == 0) sent |= DIJUN_PEND_STOP;
        diag_log("cmd-sent op=STOP rc=%d", rc);
    }
    if (rc == 0 && (mask & DIJUN_PEND_GEOFENCE_SYNC)) {
        for (;;) {
            AdapterGeofenceOp op;
            int have_op = 0;
            pthread_mutex_lock(&g_mgr_lock);
            if (g_geofence_q_count > 0u) {
                op = g_geofence_q[g_geofence_q_head];
                have_op = 1;
            }
            pthread_mutex_unlock(&g_mgr_lock);
            if (!have_op) {
                sent |= DIJUN_PEND_GEOFENCE_SYNC;
                break;
            }
            if (op.op == DIJUN_GNSS_CMD_GEOFENCE_ADD) {
                rc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_GEOFENCE_ADD,
                                   &op.add, sizeof(op.add));
            } else {
                DijunGnssWireGeofenceId gid;
                gid.fence_id = op.fence_id;
                gid.reserved = 0u;
                rc = send_wire_cmd(ctx->sock_fd, (uint16_t)op.op, &gid, sizeof(gid));
            }
            if (rc != 0) break;
            pthread_mutex_lock(&g_mgr_lock);
            if (g_geofence_q_count > 0u &&
                g_geofence_q[g_geofence_q_head].op == op.op &&
                g_geofence_q[g_geofence_q_head].fence_id == op.fence_id) {
                g_geofence_q_head = (g_geofence_q_head + 1u) % DIJUN_GEOFENCE_QUEUE_CAP;
                g_geofence_q_count--;
            }
            pthread_mutex_unlock(&g_mgr_lock);
        }
    }
    if (rc != 0) {
        uint32_t unsent = mask & ~sent;
        if (unsent != 0u) {
            pthread_mutex_lock(&g_mgr_lock);
            /* Filter stale start/stop and meas bits against latest desired state. */
            if (ctx->want_started) {
                unsent &= ~DIJUN_PEND_STOP;
            } else {
                unsent &= ~DIJUN_PEND_START;
            }
            if (ctx->want_meas) {
                unsent &= ~DIJUN_PEND_MEAS_DISABLE;
            } else {
                unsent &= ~DIJUN_PEND_MEAS_ENABLE;
            }
            ctx->pending_cmds |= unsent;
            pthread_mutex_unlock(&g_mgr_lock);
        }
    }
    return rc;
}

static void *gnss_rx_thread(void *raw)
{
    SessionCtx *ctx = (SessionCtx *)raw;
    uint8_t *payload = (uint8_t *)malloc(DIJUN_GNSS_MAX_PAYLOAD);
    if (!payload) {
        pthread_mutex_lock(&g_mgr_lock);
        if (g_active_ctx == ctx) g_active_ctx = NULL;
        pthread_mutex_unlock(&g_mgr_lock);
        if (ctx->wake_pipe[0] >= 0) close(ctx->wake_pipe[0]);
        if (ctx->wake_pipe[1] >= 0) close(ctx->wake_pipe[1]);
        free(ctx);
        return NULL;
    }

    /* Async initial capabilities + ENGINE_ON strictly outside enableGnss mutex */
    OhosGnssCallbackStruct cb;
    int has_cb = 0;
    pthread_mutex_lock(&g_mgr_lock);
    int stopped = ctx->stop_requested || ctx->superseded;
    cb = ctx->cb;
    has_cb = ctx->has_cb;
    ctx->caps_reported = 1u;
    ctx->engine_on_reported = 1u;
    pthread_mutex_unlock(&g_mgr_lock);

    if (!stopped && has_cb) {
        if (cb.gnssCapabilitiesUpdate) {
            cb.gnssCapabilitiesUpdate(0x7Fu); /* MSA + MSB + SCHED + MEASUREMENTS + NAV_MSG + DUAL_BAND */
        }
        if (cb.gnssWorkingStatusUpdate) {
            uint16_t st = OHOS_GNSS_STATUS_ENGINE_ON;
            cb.gnssWorkingStatusUpdate(&st);
        }
    }

    const char *sock_path = get_gnss_socket_path();
    static const int k_conn_backoff_ms[] = { 150, 300, 600, 1200, 2500, 5000 };
    const int n_bk = (int)(sizeof(k_conn_backoff_ms) / sizeof(k_conn_backoff_ms[0]));
    int conn_backoff_idx = 0;
    int got_valid_frame = 0;
    uint64_t conn_start_ms = 0ULL;
    uint64_t next_conn_ms = 0ULL;
    uint64_t last_drop_ms = 0ULL;

    for (;;) {
        pthread_mutex_lock(&g_mgr_lock);
        stopped = ctx->stop_requested || ctx->superseded;
        pthread_mutex_unlock(&g_mgr_lock);
        if (stopped) break;

        if (ctx->sock_fd < 0) {
            uint64_t now_ms = adapter_monotonic_ms();
            if (next_conn_ms > now_ms) {
                uint64_t rem = next_conn_ms - now_ms;
                int wait_ms = (rem > 5000ULL) ? 5000 : (int)rem;
                struct pollfd pfd = { .fd = ctx->wake_pipe[0], .events = POLLIN, .revents = 0 };
                (void)poll(&pfd, 1, wait_ms);
                if ((pfd.revents & POLLIN) != 0) {
                    drain_wake_pipe(ctx->wake_pipe[0]);
                    pthread_mutex_lock(&g_mgr_lock);
                    stopped = ctx->stop_requested || ctx->superseded;
                    pthread_mutex_unlock(&g_mgr_lock);
                    if (stopped) break;
                    /* Allow fast retry on new command while preserving >=100ms anti-spin cooldown. */
                    conn_backoff_idx = 0;
                    uint64_t wnow = adapter_monotonic_ms();
                    uint64_t earliest = (last_drop_ms > 0ULL) ? (last_drop_ms + 100ULL) : wnow;
                    next_conn_ms = (wnow >= earliest) ? wnow : earliest;
                }
                continue;
            }
            ctx->sock_fd = connect_bridge_nonblock(sock_path);
            if (ctx->sock_fd < 0) {
                int wait_ms = k_conn_backoff_ms[(conn_backoff_idx < n_bk) ? conn_backoff_idx : (n_bk - 1)];
                if (conn_backoff_idx + 1 < n_bk) conn_backoff_idx++;
                next_conn_ms = adapter_monotonic_ms() + (uint64_t)wait_ms;
                continue;
            }
            conn_start_ms = adapter_monotonic_ms();
            got_valid_frame = 0;
            /* Re-arm persistent session state on every connect/reconnect so AGNSS & START are never lost */
            uint8_t replay_start = 0u, replay_meas = 0u, replay_agnss = 0u;
            pthread_mutex_lock(&g_mgr_lock);
            if (ctx->has_agnss_srv) {
                ctx->pending_cmds |= DIJUN_PEND_AGNSS_SRV;
                replay_agnss = 1u;
            }
            if (ctx->has_setid) {
                ctx->pending_cmds |= DIJUN_PEND_SET_ID;
            }
            if (ctx->want_meas) {
                ctx->pending_cmds |= DIJUN_PEND_MEAS_ENABLE;
                replay_meas = 1u;
            }
            if (ctx->want_started) {
                ctx->pending_cmds &= ~DIJUN_PEND_STOP;
                ctx->pending_cmds |= DIJUN_PEND_START;
                replay_start = 1u;
            }
            adapter_geofence_queue_replay_locked();
            pthread_mutex_unlock(&g_mgr_lock);

            int erc = send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u);
            diag_log("bridge-connected sock=%s enable_rc=%d replay_agnss=%u replay_start=%u replay_meas=%u",
                     sock_path, erc, (unsigned)replay_agnss, (unsigned)replay_start, (unsigned)replay_meas);
            int frc = (erc == 0) ? flush_pending_cmds(ctx) : erc;
            if (frc != 0) {
                diag_log("bridge-disconnected reason=init_flush rc=%d", frc);
                close(ctx->sock_fd);
                ctx->sock_fd = -1;
                last_drop_ms = adapter_monotonic_ms();
                int wait_ms = k_conn_backoff_ms[(conn_backoff_idx < n_bk) ? conn_backoff_idx : (n_bk - 1)];
                if (conn_backoff_idx + 1 < n_bk) conn_backoff_idx++;
                next_conn_ms = last_drop_ms + (uint64_t)wait_ms;
                continue;
            }
        }

        int frc = flush_pending_cmds(ctx);
        if (frc != 0) {
            diag_log("bridge-disconnected reason=flush rc=%d", frc);
            close(ctx->sock_fd);
            ctx->sock_fd = -1;
            last_drop_ms = adapter_monotonic_ms();
            if (got_valid_frame || (conn_start_ms > 0ULL && last_drop_ms >= conn_start_ms + 2000ULL)) {
                conn_backoff_idx = 0;
            }
            int wait_ms = k_conn_backoff_ms[(conn_backoff_idx < n_bk) ? conn_backoff_idx : (n_bk - 1)];
            if (conn_backoff_idx + 1 < n_bk) conn_backoff_idx++;
            next_conn_ms = last_drop_ms + (uint64_t)wait_ms;
            continue;
        }

        DijunGnssFrameHdr hdr;
        int rc = recv_exact_cancellable(ctx->sock_fd, ctx->wake_pipe[0], &hdr, sizeof(hdr), 1);
        if (rc == 2) {
            drain_wake_pipe(ctx->wake_pipe[0]);
            continue;
        }
        if (rc < 0) {
            diag_log("bridge-disconnected reason=recv_hdr rc=%d", rc);
            close(ctx->sock_fd);
            ctx->sock_fd = -1;
            last_drop_ms = adapter_monotonic_ms();
            if (got_valid_frame || (conn_start_ms > 0ULL && last_drop_ms >= conn_start_ms + 2000ULL)) {
                conn_backoff_idx = 0;
            }
            int wait_ms = k_conn_backoff_ms[(conn_backoff_idx < n_bk) ? conn_backoff_idx : (n_bk - 1)];
            if (conn_backoff_idx + 1 < n_bk) conn_backoff_idx++;
            next_conn_ms = last_drop_ms + (uint64_t)wait_ms;
            continue;
        }
        if (hdr.magic != DIJUN_GNSS_WIRE_MAGIC || hdr.version != DIJUN_GNSS_WIRE_VERSION ||
            hdr.payload_len > DIJUN_GNSS_MAX_PAYLOAD) {
            diag_log("bridge-disconnected reason=bad_hdr magic=0x%x ver=%u plen=%u",
                     hdr.magic, (unsigned)hdr.version, hdr.payload_len);
            close(ctx->sock_fd);
            ctx->sock_fd = -1;
            last_drop_ms = adapter_monotonic_ms();
            int wait_ms = k_conn_backoff_ms[(conn_backoff_idx < n_bk) ? conn_backoff_idx : (n_bk - 1)];
            if (conn_backoff_idx + 1 < n_bk) conn_backoff_idx++;
            next_conn_ms = last_drop_ms + (uint64_t)wait_ms;
            continue;
        }
        if (hdr.payload_len > 0u) {
            rc = recv_exact_cancellable(ctx->sock_fd, ctx->wake_pipe[0], payload, hdr.payload_len, 0);
            if (rc != 0) {
                diag_log("bridge-disconnected reason=recv_payload rc=%d", rc);
                close(ctx->sock_fd);
                ctx->sock_fd = -1;
                last_drop_ms = adapter_monotonic_ms();
                if (got_valid_frame || (conn_start_ms > 0ULL && last_drop_ms >= conn_start_ms + 2000ULL)) {
                    conn_backoff_idx = 0;
                }
                int wait_ms = k_conn_backoff_ms[(conn_backoff_idx < n_bk) ? conn_backoff_idx : (n_bk - 1)];
                if (conn_backoff_idx + 1 < n_bk) conn_backoff_idx++;
                next_conn_ms = last_drop_ms + (uint64_t)wait_ms;
                continue;
            }
        }
        got_valid_frame = 1;
        conn_backoff_idx = 0;
        handle_frame(ctx, &hdr, payload);
    }

    if (ctx->sock_fd >= 0) {
        (void)send_wire_cmd(ctx->sock_fd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u);
        close(ctx->sock_fd);
        ctx->sock_fd = -1;
    }

    pthread_mutex_lock(&g_mgr_lock);
    int superseded = ctx->superseded;
    cb = ctx->cb;
    has_cb = ctx->has_cb;
    if (g_active_ctx == ctx) {
        g_active_ctx = NULL;
    }
    pthread_mutex_unlock(&g_mgr_lock);

    if (!superseded && has_cb && cb.gnssWorkingStatusUpdate) {
        uint16_t st = OHOS_GNSS_STATUS_ENGINE_OFF;
        cb.gnssWorkingStatusUpdate(&st);
    }

    if (ctx->wake_pipe[0] >= 0) close(ctx->wake_pipe[0]);
    if (ctx->wake_pipe[1] >= 0) close(ctx->wake_pipe[1]);
    free(payload);
    free(ctx);
    return NULL;
}

static int dijun_enable_gnss(OhosGnssCallbackStruct *callbacks)
{
    if (!callbacks) return -EINVAL;

    SessionCtx *ctx = (SessionCtx *)calloc(1, sizeof(*ctx));
    if (!ctx) return -ENOMEM;
    ctx->sock_fd      = -1;
    ctx->wake_pipe[0] = -1;
    ctx->wake_pipe[1] = -1;
    if (pipe2(ctx->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        free(ctx);
        return -errno;
    }
    ctx->cb     = *callbacks;
    ctx->has_cb = 1;

    pthread_mutex_lock(&g_mgr_lock);
    if (g_active_ctx) {
        g_active_ctx->stop_requested = 1u;
        g_active_ctx->superseded     = 1u;
        wake_ctx_locked(g_active_ctx);
    }
    g_session_gen++;
    uint64_t local_gen = g_session_gen;
    ctx->gen = local_gen;
    if (g_has_cached_meas_cb) {
        ctx->meas_cb     = g_cached_meas_cb;
        ctx->has_meas_cb = 1;
        ctx->want_meas   = 1u;
        ctx->pending_cmds |= DIJUN_PEND_MEAS_ENABLE;
    }
    if (g_has_cached_agnss_srv) {
        ctx->pend_srv      = g_cached_agnss_srv;
        ctx->has_agnss_srv = 1u;
        ctx->pending_cmds |= DIJUN_PEND_AGNSS_SRV;
    }
    if (g_has_cached_setid) {
        ctx->pend_setid = g_cached_setid;
        ctx->has_setid  = 1u;
        ctx->pending_cmds |= DIJUN_PEND_SET_ID;
    }
    g_active_ctx = ctx;
    adapter_geofence_queue_replay_locked();
    pthread_mutex_unlock(&g_mgr_lock);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_t th;
    int rc = pthread_create(&th, &attr, gnss_rx_thread, ctx);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        pthread_mutex_lock(&g_mgr_lock);
        if (g_active_ctx == ctx) g_active_ctx = NULL;
        pthread_mutex_unlock(&g_mgr_lock);
        close(ctx->wake_pipe[0]);
        close(ctx->wake_pipe[1]);
        free(ctx);
        diag_log("enableGnss fail reason=pthread_create rc=%d", rc);
        return -EAGAIN;
    }
    diag_log("enableGnss async_armed=1 gen=%llu", (unsigned long long)local_gen);
    return 0;
}

static int dijun_disable_gnss(void)
{
    uint32_t agps_acks = 0u;
    pthread_mutex_lock(&g_mgr_lock);
    agps_acks = g_agps_ack_count;
    if (g_active_ctx) {
        g_active_ctx->want_started   = 0u;
        g_active_ctx->stop_requested = 1u;
        wake_ctx_locked(g_active_ctx);
        g_active_ctx = NULL;
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("disableGnss async_stop=1 agps_acks=%u", agps_acks);
    return 0;
}

static int dijun_start_gnss(uint32_t type)
{
    int has_ctx = 0;
    pthread_mutex_lock(&g_mgr_lock);
    if (g_active_ctx) {
        has_ctx = 1;
        g_active_ctx->want_started = 1u;
        g_active_ctx->pending_cmds &= ~DIJUN_PEND_STOP;
        g_active_ctx->pending_cmds |= DIJUN_PEND_START;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("startGnss type=%u has_ctx=%d", (unsigned)type, has_ctx);
    return 0;
}

static int dijun_stop_gnss(uint32_t type)
{
    int has_ctx = 0;
    pthread_mutex_lock(&g_mgr_lock);
    if (g_active_ctx) {
        has_ctx = 1;
        g_active_ctx->want_started = 0u;
        g_active_ctx->pending_cmds &= ~DIJUN_PEND_START;
        g_active_ctx->pending_cmds |= DIJUN_PEND_STOP;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("stopGnss type=%u has_ctx=%d", (unsigned)type, has_ctx);
    return 0;
}

static int dijun_inject_ref_info(int type, void *data, int length)
{
    if (!data) {
        diag_log("injectRefInfo reject reason=null_data type=%d", type);
        return -EINVAL;
    }
    DijunGnssWireAgpsTime local_time;
    DijunGnssWireAgpsLoc  local_loc;
    memset(&local_time, 0, sizeof(local_time));
    memset(&local_loc, 0, sizeof(local_loc));

    /* Check .130/.115 libgnss_interface_service_2.0.z.so 2-arg OhosGnssRefInfo ABI FIRST:
     * caller passes (type, &OhosGnssRefInfo[size=0x68]) and leaves x2 (length) uninitialized. */
    size_t outer_size = 0u;
    memcpy(&outer_size, data, sizeof(outer_size));
    int eff_type = type;

    if (outer_size == sizeof(OhosGnssRefInfo)) {
        OhosGnssRefInfo info;
        memcpy(&info, data, sizeof(info));
        if (info.type != 0u && eff_type != 0 && info.type != (uint32_t)eff_type) {
            diag_log("injectRefInfo reject reason=type_mismatch arg=%d hdr=%u",
                     eff_type, (unsigned)info.type);
            return -EINVAL;
        }
        if (eff_type == 0) {
            eff_type = (int)info.type;
        }
        if (eff_type == OHOS_GNSS_REF_TIME) {
            if (info.u.time.size != OHOS_GNSS_REF_TIME_HDR_SIZE &&
                info.u.time.size != sizeof(OhosGnssRefTime)) {
                diag_log("injectRefInfo reject reason=bad_reftime_sz sz=%zu", info.u.time.size);
                return -EINVAL;
            }
            if (info.u.time.timeMs <= 0 || info.u.time.uncertaintyMs < 0) {
                diag_log("injectRefInfo reject reason=bad_ohos_time unc=%d",
                         info.u.time.uncertaintyMs);
                return -EINVAL;
            }
            local_time.time_ms        = info.u.time.timeMs;
            local_time.time_ref_ms    = info.u.time.timeRefMs;
            local_time.uncertainty_ms = info.u.time.uncertaintyMs;
            local_time.reserved       = 0u;
        } else if (eff_type == OHOS_GNSS_REF_LOCATION || eff_type == OHOS_GNSS_REF_BEST_LOC) {
            if (info.u.loc.size != sizeof(OhosGnssLocation)) {
                diag_log("injectRefInfo reject reason=bad_refloc_sz sz=%zu", info.u.loc.size);
                return -EINVAL;
            }
            if (!is_valid_wgs84_lat_lon(info.u.loc.latitude, info.u.loc.longitude) ||
                !__builtin_isfinite(info.u.loc.horizontalAccuracy) ||
                info.u.loc.horizontalAccuracy < 0.0f ||
                info.u.loc.horizontalAccuracy > 1000.0f) {
                diag_log("injectRefInfo reject reason=invalid_ohos_coord type=%d acc=%.1f",
                         eff_type, (double)info.u.loc.horizontalAccuracy);
                return -EINVAL;
            }
            local_loc.latitude   = info.u.loc.latitude;
            local_loc.longitude  = info.u.loc.longitude;
            local_loc.accuracy_m = (info.u.loc.horizontalAccuracy == 0.0f)
                                       ? 150.0f
                                       : info.u.loc.horizontalAccuracy;
            local_loc.reserved   = 0u;
        } else {
            diag_log("injectRefInfo reject reason=unknown_ohos_type type=%d", eff_type);
            return -EINVAL;
        }
    } else {
        /* Legacy 3-arg raw wire struct path (kept for direct unit tests) */
        if (length <= 0) {
            diag_log("injectRefInfo reject reason=null_or_len type=%d len=%d", type, length);
            return -EINVAL;
        }
        if (eff_type == OHOS_GNSS_REF_TIME) {
            if ((size_t)length < sizeof(local_time)) {
                diag_log("injectRefInfo reject reason=short_time len=%d", length);
                return -EINVAL;
            }
            memcpy(&local_time, data, sizeof(local_time));
            if (local_time.time_ms <= 0 || local_time.uncertainty_ms < 0) {
                diag_log("injectRefInfo reject reason=bad_time unc=%d", local_time.uncertainty_ms);
                return -EINVAL;
            }
        } else if (eff_type == OHOS_GNSS_REF_LOCATION || eff_type == OHOS_GNSS_REF_BEST_LOC) {
            if ((size_t)length < sizeof(local_loc)) {
                diag_log("injectRefInfo reject reason=short_loc len=%d", length);
                return -EINVAL;
            }
            memcpy(&local_loc, data, sizeof(local_loc));
            if (!is_valid_wgs84_lat_lon(local_loc.latitude, local_loc.longitude) ||
                !__builtin_isfinite(local_loc.accuracy_m) ||
                local_loc.accuracy_m < 0.0f || local_loc.accuracy_m > 1000.0f) {
                diag_log("injectRefInfo reject reason=invalid_coord type=%d acc=%.1f",
                         eff_type, (double)local_loc.accuracy_m);
                return -EINVAL;
            }
            if (local_loc.accuracy_m == 0.0f) {
                local_loc.accuracy_m = 150.0f;
            }
        } else {
            diag_log("injectRefInfo reject reason=unknown_type type=%d len=%d", eff_type, length);
            return -EINVAL;
        }
    }

    pthread_mutex_lock(&g_mgr_lock);
    if (!g_active_ctx) {
        pthread_mutex_unlock(&g_mgr_lock);
        diag_log("injectRefInfo reject reason=no_active_ctx type=%d", eff_type);
        return -ENODEV;
    }
    if (eff_type == OHOS_GNSS_REF_TIME) {
        g_active_ctx->pend_time = local_time;
        g_active_ctx->pending_cmds |= DIJUN_PEND_INJ_TIME;
    } else {
        g_active_ctx->pend_loc = local_loc;
        g_active_ctx->pending_cmds |= DIJUN_PEND_INJ_LOC;
    }
    wake_ctx_locked(g_active_ctx);
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("injectRefInfo queued type=%d abi=%s", eff_type,
             (outer_size == sizeof(OhosGnssRefInfo)) ? "ohos_refinfo" : "wire");
    return 0;
}

static int dijun_set_config_para(void *para)
{
    diag_log("setGnssConfigPara called non_null=%d", (para != NULL) ? 1 : 0);
    return 0;
}

static void dijun_remove_aux_data(uint16_t flags)
{
    pthread_mutex_lock(&g_mgr_lock);
    if (g_active_ctx) {
        g_active_ctx->pend_del.flags    = flags;
        g_active_ctx->pend_del.reserved = 0u;
        g_active_ctx->pending_cmds |= DIJUN_PEND_DEL_AIDING;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
}

/*
 * Verified from .115 libgnss_interface_service_2.0.z.so:0x874c..0x8750:
 *   874c: blr x20         (calls meas_iface->init(&cb))
 *   8750: tbz w0, #0x0, 0x88e0  -> returns -1 if bit 0 is 0!
 * Therefore init() MUST return 1 (bool true) on success and 0 (bool false) on failure.
 */
static int dijun_meas_init(OhosGnssMeasurementCallbackIfaces *callbacks)
{
    if (!callbacks) {
        diag_log("measInit ret=0 reason=null_cb");
        return 0;
    }
    int has_ctx = 0;
    pthread_mutex_lock(&g_mgr_lock);
    g_cached_meas_cb     = *callbacks;
    g_has_cached_meas_cb = 1;
    if (g_active_ctx) {
        has_ctx = 1;
        g_active_ctx->meas_cb     = *callbacks;
        g_active_ctx->has_meas_cb = 1;
        g_active_ctx->want_meas   = 1u;
        g_active_ctx->pending_cmds &= ~DIJUN_PEND_MEAS_DISABLE;
        g_active_ctx->pending_cmds |= DIJUN_PEND_MEAS_ENABLE;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("measInit ret=1 has_ctx=%d", has_ctx);
    return 1;
}

static void dijun_meas_close(void)
{
    int has_ctx = 0;
    pthread_mutex_lock(&g_mgr_lock);
    g_has_cached_meas_cb = 0;
    if (g_active_ctx) {
        has_ctx = 1;
        g_active_ctx->has_meas_cb = 0;
        g_active_ctx->want_meas   = 0u;
        g_active_ctx->pending_cmds &= ~DIJUN_PEND_MEAS_ENABLE;
        g_active_ctx->pending_cmds |= DIJUN_PEND_MEAS_DISABLE;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("measClose has_ctx=%d", has_ctx);
}

static int dijun_agnss_set_cb(void *callbacks)
{
    (void)callbacks;
    return 0;
}

static int dijun_agnss_set_ref_loc(const void *refLoc)
{
    if (!refLoc) return -EINVAL;
    DijunGnssWireRefLoc local_ref;
    memcpy(&local_ref, refLoc, sizeof(local_ref));
    pthread_mutex_lock(&g_mgr_lock);
    if (g_active_ctx) {
        g_active_ctx->pend_ref = local_ref;
        g_active_ctx->pending_cmds |= DIJUN_PEND_REF_LOC;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);

    /* Also seed /data/vendor/gnss/cell_info.txt if locationhub pushed AGNSS ref cell
     * before RIL bridge wrote its cell_info snapshot. */
    if (local_ref.mcc > 0 && local_ref.cid > 0) {
        const char *cpath = getenv("DIJUN_GNSS_CELL_INFO_PATH");
        if (!cpath || !cpath[0] || adapter_path_has_dotdot(cpath)) cpath = "/data/vendor/gnss/cell_info.txt";
        struct stat st;
        if (lstat(cpath, &st) != 0 || (S_ISREG(st.st_mode) && st.st_size == 0)) {
            int fd = open(cpath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
            if (fd >= 0) {
                char line[96];
                int n = snprintf(line, sizeof(line), "%u,%u,%u,%llu,-85\n",
                                 (unsigned)local_ref.mcc, (unsigned)local_ref.mnc,
                                 (unsigned)local_ref.lac, (unsigned long long)local_ref.cid);
                if (n > 0 && (size_t)n < sizeof(line)) {
                    ssize_t wr = write(fd, line, (size_t)n);
                    (void)wr;
                }
                close(fd);
            }
        }
    }
    return 0;
}

static int dijun_agnss_set_setid(uint16_t type, const char *setid, size_t len)
{
    if (!setid || len == 0u || len >= sizeof(((DijunGnssWireSetId *)0)->setid)) {
        return -EINVAL;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)setid[i];
        if (c < 0x20u || c >= 0x7Fu) return -EINVAL;
    }
    DijunGnssWireSetId sid;
    memset(&sid, 0, sizeof(sid));
    sid.setid_type = type;
    sid.reserved   = 0u;
    memcpy(sid.setid, setid, len);
    sid.setid[len] = '\0';

    int has_ctx = 0;
    pthread_mutex_lock(&g_mgr_lock);
    g_cached_setid     = sid;
    g_has_cached_setid = 1;
    if (g_active_ctx) {
        has_ctx = 1;
        g_active_ctx->pend_setid = sid;
        g_active_ctx->has_setid  = 1u;
        g_active_ctx->pending_cmds |= DIJUN_PEND_SET_ID;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("agnss_set_setid cached type=%u len=%zu has_ctx=%d", (unsigned)type, len, has_ctx);
    return 0;
}

static int dijun_agnss_set_server(uint16_t type, const char *server, size_t len, int32_t port)
{
    const char *reason = NULL;
    if (validate_agnss_server_params(type, server, len, port, &reason) != 0) {
        diag_log("agnss_set_server reject reason=%s type=%u port=%d len=%zu",
                 reason ? reason : "invalid", (unsigned)type, port, len);
        return -EINVAL;
    }
    DijunGnssWireAgnssServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.agnss_type = type;
    srv.reserved   = 0u;
    srv.port       = port;
    memcpy(srv.host, server, len);
    srv.host[len]  = '\0';

    int has_ctx = 0;
    pthread_mutex_lock(&g_mgr_lock);
    g_cached_agnss_srv     = srv;
    g_has_cached_agnss_srv = 1;
    if (g_active_ctx) {
        has_ctx = 1;
        g_active_ctx->pend_srv      = srv;
        g_active_ctx->has_agnss_srv = 1u;
        g_active_ctx->pending_cmds |= DIJUN_PEND_AGNSS_SRV;
        wake_ctx_locked(g_active_ctx);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("agnss_set_server cached type=%u port=%d host_len=%zu has_ctx=%d",
             (unsigned)type, port, len, has_ctx);
    return 0;
}

static OhosGnssNiCallbackIfaces g_cached_ni_cb;
static int                      g_has_cached_ni_cb = 0;
static uint32_t                 g_ni_rsp_count = 0;
static uint32_t                 g_ni_msg_count = 0;

static void dijun_ni_init(OhosGnssNiCallbackIfaces *callbacks)
{
    int local_has_cb = 0;
    pthread_mutex_lock(&g_mgr_lock);
    if (callbacks && callbacks->niNotifyCb) {
        g_cached_ni_cb = *callbacks;
        g_has_cached_ni_cb = 1;
    } else {
        memset(&g_cached_ni_cb, 0, sizeof(g_cached_ni_cb));
        g_has_cached_ni_cb = 0;
    }
    local_has_cb = g_has_cached_ni_cb;
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("niInit has_cb=%d", local_has_cb);
}

static void dijun_ni_send_user_response(int32_t notification_id, int32_t user_response)
{
    uint32_t cnt = 0;
    pthread_mutex_lock(&g_mgr_lock);
    cnt = ++g_ni_rsp_count;
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("niSendUserResponse id=%d rsp=%d cnt=%u", notification_id, user_response, cnt);
}

static void dijun_ni_send_net_initiated_msg(uint8_t *msg, size_t length)
{
    uint32_t cnt = 0;
    pthread_mutex_lock(&g_mgr_lock);
    cnt = ++g_ni_msg_count;
    pthread_mutex_unlock(&g_mgr_lock);
    (void)msg;
    diag_log("niSendNetworkInitiatedMsg len=%zu cnt=%u", length, cnt);
}

static void dijun_geofence_init(void *callbacks)
{
    int has_cb = 0;
    pthread_mutex_lock(&g_mgr_lock);
    g_geofence_cb = callbacks;
    has_cb = (g_geofence_cb != NULL) ? 1 : 0;
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("geofenceInit ok=1 has_cb=%d max=%u", has_cb, (unsigned)DIJUN_GEOFENCE_MAX_COUNT);
}

static int dijun_geofence_add(int32_t fence_idx, double lat, double lon,
                              double radius, int32_t monitor_transitions)
{
    if (!is_valid_wgs84_lat_lon(lat, lon) ||
        !__builtin_isfinite(radius) || radius <= 0.0 || radius > 1000000.0 ||
        ((uint32_t)monitor_transitions & DIJUN_GEOFENCE_TRANS_MASK) == 0u) {
        diag_log("geofenceAdd reject idx=%d reason=invalid_bounds", fence_idx);
        return -EINVAL;
    }
    int free_slot = -1;
    uint32_t active_cnt = 0u;
    pthread_mutex_lock(&g_mgr_lock);
    for (uint32_t i = 0u; i < DIJUN_GEOFENCE_MAX_COUNT; ++i) {
        if (g_geofences[i].used) {
            if (g_geofences[i].fence_id == fence_idx) {
                pthread_mutex_unlock(&g_mgr_lock);
                diag_log("geofenceAdd reject idx=%d reason=conflict", fence_idx);
                return -EEXIST;
            }
            if (!g_geofences[i].paused) active_cnt++;
        } else if (free_slot < 0) {
            free_slot = (int)i;
        }
    }
    if (free_slot < 0) {
        pthread_mutex_unlock(&g_mgr_lock);
        diag_log("geofenceAdd reject idx=%d reason=full", fence_idx);
        return -ENOSPC;
    }
    g_geofences[free_slot].used = 1;
    g_geofences[free_slot].paused = 0;
    g_geofences[free_slot].fence_id = fence_idx;
    g_geofences[free_slot].monitor_transitions = monitor_transitions;
    g_geofences[free_slot].lat = lat;
    g_geofences[free_slot].lon = lon;
    g_geofences[free_slot].radius_m = radius;
    active_cnt++;
    DijunGnssWireGeofenceAdd wire;
    memset(&wire, 0, sizeof(wire));
    wire.fence_id = fence_idx;
    wire.monitor_transitions = monitor_transitions;
    wire.lat = lat;
    wire.lon = lon;
    wire.radius_m = radius;
    adapter_geofence_enqueue_locked(DIJUN_GNSS_CMD_GEOFENCE_ADD, fence_idx, &wire);
    pthread_mutex_unlock(&g_mgr_lock);
    diag_log("geofenceAdd idx=%d trans=%d active=%u radius_ok=1",
             fence_idx, monitor_transitions, active_cnt);
    return 0;
}

static int dijun_geofence_del(int32_t fence_idx)
{
    int found = 0;
    uint32_t active_cnt = 0u;
    pthread_mutex_lock(&g_mgr_lock);
    for (uint32_t i = 0u; i < DIJUN_GEOFENCE_MAX_COUNT; ++i) {
        if (!g_geofences[i].used) continue;
        if (g_geofences[i].fence_id == fence_idx) {
            memset(&g_geofences[i], 0, sizeof(g_geofences[i]));
            found = 1;
        } else if (!g_geofences[i].paused) {
            active_cnt++;
        }
    }
    if (found) {
        adapter_geofence_enqueue_locked(DIJUN_GNSS_CMD_GEOFENCE_REMOVE, fence_idx, NULL);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    if (!found) {
        diag_log("geofenceDel miss idx=%d", fence_idx);
        return -ENOENT;
    }
    diag_log("geofenceDel idx=%d active=%u", fence_idx, active_cnt);
    return 0;
}

__attribute__((unused))
static int dijun_geofence_pause(int32_t fence_idx)
{
    int found = 0;
    uint32_t active_cnt = 0u;
    pthread_mutex_lock(&g_mgr_lock);
    for (uint32_t i = 0u; i < DIJUN_GEOFENCE_MAX_COUNT; ++i) {
        if (!g_geofences[i].used) continue;
        if (g_geofences[i].fence_id == fence_idx) {
            g_geofences[i].paused = 1;
            found = 1;
        } else if (!g_geofences[i].paused) {
            active_cnt++;
        }
    }
    if (found) {
        adapter_geofence_enqueue_locked(DIJUN_GNSS_CMD_GEOFENCE_PAUSE, fence_idx, NULL);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    if (!found) return -ENOENT;
    diag_log("geofencePause idx=%d active=%u", fence_idx, active_cnt);
    return 0;
}

__attribute__((unused))
static int dijun_geofence_resume(int32_t fence_idx)
{
    int found = 0;
    uint32_t active_cnt = 0u;
    pthread_mutex_lock(&g_mgr_lock);
    for (uint32_t i = 0u; i < DIJUN_GEOFENCE_MAX_COUNT; ++i) {
        if (!g_geofences[i].used) continue;
        if (g_geofences[i].fence_id == fence_idx) {
            g_geofences[i].paused = 0;
            found = 1;
        }
        if (!g_geofences[i].paused) {
            active_cnt++;
        }
    }
    if (found) {
        adapter_geofence_enqueue_locked(DIJUN_GNSS_CMD_GEOFENCE_RESUME, fence_idx, NULL);
    }
    pthread_mutex_unlock(&g_mgr_lock);
    if (!found) return -ENOENT;
    diag_log("geofenceResume idx=%d active=%u", fence_idx, active_cnt);
    return 0;
}

static const OhosGnssMeasurementInterface g_meas_iface = {
    .size  = sizeof(OhosGnssMeasurementInterface),
    .init  = dijun_meas_init,
    .close = dijun_meas_close,
};

static const OhosAgnssModuleInterface g_agnss_iface = {
    .size             = sizeof(OhosAgnssModuleInterface),
    .setAgnssCallback = dijun_agnss_set_cb,
    .setRefLocation   = dijun_agnss_set_ref_loc,
    .setSetid         = dijun_agnss_set_setid,
    .setAgnssServer   = dijun_agnss_set_server,
    .reserved         = { NULL, NULL, NULL },
};

static const OhosGnssNiModuleInterface g_ni_iface = {
    .size                    = sizeof(OhosGnssNiModuleInterface),
    .init                    = dijun_ni_init,
    .sendNiUserResponse      = dijun_ni_send_user_response,
    .sendNetworkInitiatedMsg = dijun_ni_send_net_initiated_msg,
};

static const OhosGnssGeofencingModuleInterface g_geofence_iface = {
    .size               = sizeof(OhosGnssGeofencingModuleInterface),
    .init               = dijun_geofence_init,
    .addGnssGeofence    = dijun_geofence_add,
    .deleteGnssGeofence = dijun_geofence_del,
};

static const void *dijun_get_module_iface(int iface)
{
    if (iface == OHOS_GNSS_MOD_MEASUREMENT) return &g_meas_iface;
    if (iface == OHOS_GNSS_MOD_NI)          return &g_ni_iface;
    if (iface == OHOS_GNSS_MOD_GEOFENCING)  return &g_geofence_iface;
    if (iface == OHOS_GNSS_MOD_AGNSS)       return &g_agnss_iface;
    diag_log("getModuleIface unknown=%d", iface);
    return NULL;
}

static const OhosGnssVendorDevice g_gnss_dev = {
    .size                        = sizeof(OhosGnssVendorDevice),
    .enableGnss                  = dijun_enable_gnss,
    .disableGnss                 = dijun_disable_gnss,
    .startGnss                   = dijun_start_gnss,
    .stopGnss                    = dijun_stop_gnss,
    .injectsReferenceInformation = dijun_inject_ref_info,
    .setGnssConfigPara           = dijun_set_config_para,
    .removeAuxiliaryData         = dijun_remove_aux_data,
    .reserved                    = { NULL, NULL, NULL },
    .getGnssModuleIface          = dijun_get_module_iface,
};

static const OhosGnssVendorDevice *dijun_get_gnss_interface(void)
{
    return &g_gnss_dev;
}

__attribute__((visibility("default"), aligned(4096)))
void __cfi_check(uint64_t call_site_type_id, void *target_addr, void *diag)
{
    (void)call_site_type_id;
    (void)target_addr;
    (void)diag;
}

__attribute__((visibility("default")))
const OhosGnssVendorInterface GnssVendorInterface = {
    .size             = sizeof(OhosGnssVendorInterface),
    .getGnssInterface = dijun_get_gnss_interface,
};
