/* SPDX-License-Identifier: Apache-2.0
 * dijun_gnss_bridge.c - Track 5 Zero-Container Four-Tier GNSS & Native NLP Bridge
 *
 *   1. Hardware-first GNSS acquisition window (3..5s, default 4s) paired with MediaTek HTTPS :443
 *      QEPO/EPO.DAT refresh, P0-A anti-AGPS-poisoning (DIJUN_NLP_SRC_IP never caches or injects
 *      hal2mnl 106, honest 5000..25000m accuracy), ZERO synthetic $GNGGA/$GNRMC NMEA sentences,
 *      CLOCK_BOOTTIME timing, and embedded musl bionic_dnsproxyd for Sidecar QEPO/SUPL DNS.
 *   2. Zero Android container dependency (allow_container_assist = false by default).
 *   3. Eliminates 50Hz /dev/gps2scp poll storm and 5s root SQLite seed polling
 *      (seeding moved to standalone privilege-dropped oneshot dijun_loc_el2_seed),
 *      uses event-driven poll() with exponential backoff for deep sleep (#10B),
 *      caches & replays SET_AGNSS_SERVER across Sidecar reconnects, and returns
 *      real non-zero AGPS ACKs when Sidecar is disconnected.
 *
 * ZERO chmod(), ZERO fchmod(), ZERO fchmodat(), ZERO lsetxattr(), ZERO abort(), ZERO emutls.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#ifdef __OHOS__
#ifndef AF_NETLINK
#define AF_NETLINK 16
#endif
#ifndef NETLINK_KOBJECT_UEVENT
#define NETLINK_KOBJECT_UEVENT 15
#endif
struct sockaddr_nl {
    sa_family_t    nl_family;
    unsigned short nl_pad;
    uint32_t       nl_pid;
    uint32_t       nl_groups;
};
_Static_assert(sizeof(struct sockaddr_nl) == 12u, "Linux sockaddr_nl ABI must be 12 bytes");
#else
#include <linux/netlink.h>
#endif
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "dijun_agnss_proxy.h"
#include "dijun_baro_qnh.h"
#include "dijun_gnss_proto.h"
#include "dijun_nlp_resolver.h"
#ifndef DIJUN_GNSS_BRIDGE_NO_MAIN
#include "dijun_bionic_dnsproxyd.h"
#endif

#define GNSS_BRIDGE_BUILD_ID             "fix-r8-r7-gnss-20261217"
#define GNSS_BRIDGE_T5_REV               "b000028"
#define GNSS_BRIDGE_T2_REV               "b000029"
#define GNSS_BRIDGE_LOG_MAX_BYTES        65536U
#define DIJUN_GNSS_HW_FIRST_WINDOW_MS    60000u
#define DIJUN_GNSS_DEFAULT_SUPL_HOST     "supl.bd-caict.com"
#define DIJUN_GNSS_DEFAULT_SUPL_PORT     7275
#define DIJUN_GNSS_DEFAULT_SUPL_TYPE     1u
#define DIJUN_GNSS_DEFAULT_LOC_ENG_SOCK  "/dev/unix/socket/dijun_location_engine.v1"
#define DIJUN_GNSS_FALLBACK_LOC_ENG_SOCK "/dev/unix/socket/dijun_location_engine"
#define DIJUN_GNSS_SV_HANDOFF_MIN        4u
#define DIJUN_GNSS_HW_FEED_MIN_SV_USED   DIJUN_NLP_HW_LEARN_MIN_SV_USED
#define DIJUN_GNSS_HW_FEED_MIN_TOP4_CN0  DIJUN_NLP_HW_LEARN_MIN_TOP4_CN0
#define DIJUN_GNSS_HW_FEED_MIN_AVG_CN0   DIJUN_NLP_HW_LEARN_MIN_AVG_CN0
#define DIJUN_GNSS_HW_FEED_MAX_ACC_M     DIJUN_NLP_HW_LEARN_MAX_ACC_M
#define DIJUN_GNSS_HW_FEED_STABLE_EPOCHS 3u
#define DIJUN_GNSS_HW_FEED_MAX_JUMP_M    5.0
#define DIJUN_GNSS_HW_FEED_CN0_MAX_AGE_MS 5000ULL
#define DIJUN_GNSS_HW_FEED_MAX_GAP_MS     5000ULL
/* R11 indoor multipath emit gate (locationhub EVT_LOCATION & gnss_last_fix.bin):
 *   - Fresh session-scoped CN0 required (<= 5000ms, non-future; zero stale cross-session CN0)
 *   - Tier 1 (Open-sky instant pass): sv_used >= 4, top4 >= 36.0 dB-Hz, avg >= 28.0 dB-Hz, hAcc <= 40.0m
 *   - Tier 2 (Urban canyon / tree canopy smooth pass): sv_used >= 6, top4 >= 34.0 dB-Hz,
 *     avg >= 26.0 dB-Hz, hAcc <= 25.0m AND 3 consecutive monotonic epochs (dt<=5000ms, jump<15.0m) */
#define DIJUN_GNSS_EMIT_CN0_MAX_AGE_MS       DIJUN_GNSS_HW_FEED_CN0_MAX_AGE_MS
#define DIJUN_GNSS_EMIT_OPEN_MIN_SV_USED     4u
#define DIJUN_GNSS_EMIT_OPEN_MIN_TOP4_CN0    36.0f
#define DIJUN_GNSS_EMIT_OPEN_MIN_AVG_CN0     28.0f
#define DIJUN_GNSS_EMIT_OPEN_MAX_ACC_M       40.0f
#define DIJUN_GNSS_EMIT_CANYON_MIN_SV_USED   6u
#define DIJUN_GNSS_EMIT_CANYON_MIN_TOP4_CN0  34.0f
#define DIJUN_GNSS_EMIT_CANYON_MIN_AVG_CN0   26.0f
#define DIJUN_GNSS_EMIT_CANYON_MAX_ACC_M     25.0f
#define DIJUN_GNSS_EMIT_CANYON_STABLE_EPOCHS 3u
#define DIJUN_GNSS_EMIT_CANYON_MIN_GAP_MS    100ULL
#define DIJUN_GNSS_EMIT_CANYON_MAX_GAP_MS    5000ULL
#define DIJUN_GNSS_EMIT_CANYON_MAX_JUMP_M    15.0
/* R12 sky 4-quadrant azimuth & gap geometry gate (blocks window half-sky multipath):
 *   - Strong valid SV: CN0 >= 28.0 dB-Hz && elev >= 10.0 deg (prefers used_in_fix, else tracked)
 *   - Open sky (instant Tier 1): az_quads >= 3 && max_az_gap_deg <= 165.0
 *   - Half sky / missing azimuth: az_quads < 3 || max_az_gap_deg > 180.0
 *     -> never persist gnss_last_fix.bin, never hw_feed engine; suppress ONLY if a high-confidence
 *        indoor NLP anchor (acc_m <= 35.0m) deviates > max(55.0m, 1.5 * acc_m), else emit with
 *        inflated hAcc >= 45.0m so drifted NLP cannot kill strong half-sky GNSS. */
#define DIJUN_GNSS_SKY_MIN_CN0_DBHZ           28.0f
#define DIJUN_GNSS_SKY_MIN_ELEV_DEG           10.0f
#define DIJUN_GNSS_SKY_OPEN_MIN_QUADS         3u
#define DIJUN_GNSS_SKY_OPEN_MAX_GAP_DEG       165.0f
#define DIJUN_GNSS_SKY_HALF_MAX_GAP_DEG       180.0f
#define DIJUN_GNSS_HALF_SKY_MIN_HACC_M        45.0f
#define DIJUN_GNSS_HALF_SKY_SUPPRESS_DIST_M   55.0
#define DIJUN_GNSS_HALF_SKY_SUPPRESS_ACC_MULT 1.5
#define DIJUN_GNSS_HALF_SKY_ANCHOR_MAX_AGE_MS 120000ULL
#define DIJUN_GNSS_HALF_SKY_ANCHOR_MAX_ACC_M  35.0f
#define DIJUN_GNSS_EMIT_DROP_HALF_SKY         (-1)
#define DIJUN_GNSS_EMIT_DROP_INDOOR           0
#define DIJUN_GNSS_EMIT_ALLOW                 1
#define DIJUN_GNSS_EMIT_HALF_SKY_INFLATED     2
#define DIJUN_GNSS_OFFLINE_DEGRADE_MS    15000u
#define DIJUN_GNSS_LOC_ENG_TIMEOUT_MS    5000
#define DIJUN_GNSS_LOC_ENG_MAX_RSP       16384u
#define DIJUN_GNSS_EPO_RETRY_MAX_MS      300000u
#define DIJUN_GNSS_EPO_PROBE_DIR         "/data/dijun-sidecar/data_vendor/gnss"
#define DIJUN_GNSS_SCREEN_BRI_PATH       "/data/dijun-sidecar/data_vendor/gnss/screen_brightness"
#define DIJUN_GNSS_GEOFENCE_DEF_DWELL_MS 30000ULL
#define DIJUN_GNSS_AGNSS_RETRY_MS        5000ULL
#define DIJUN_GNSS_AGNSS_GATE_TIMEOUT_MS 15000u
#define DIJUN_GNSS_NET_RECHECK_MS        5000ULL
#define DIJUN_GNSS_LAST_FIX_SAVE_GAP_MS  60000ULL
#define DIJUN_GNSS_LAST_FIX_SAVE_MOVE_M  20.0
#define DIJUN_GNSS_LAST_FIX_MAX_ACC_M    30.0f
#define DIJUN_GNSS_LAST_FIX_INIT_ACC_M   80.0f
#define DIJUN_GNSS_LAST_FIX_INJ_MIN_ACC  100.0f
#define DIJUN_GNSS_AGPS_NLP_MIN_ACC_M    120.0f
#define DIJUN_GNSS_AGPS_LOC_MAX_ACC_M    1000.0f
#define DIJUN_GNSS_EVT_REQ_REF_INFO      0x88U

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

typedef enum {
    DIJUN_HANDOFF_IDLE               = 0,
    DIJUN_HANDOFF_COLD_ACQUIRING     = 1,
    DIJUN_HANDOFF_AGPS_EPO_INJECTED  = 2,
    DIJUN_HANDOFF_HW_TRACKING_LOW_SV = 3,
    DIJUN_HANDOFF_HW_LOCKED_SV4      = 4,
    DIJUN_HANDOFF_OFFLINE_DEGRADED   = 5,
} DijunGnssHandoffState;

static const char *handoff_state_name(DijunGnssHandoffState s)
{
    switch (s) {
    case DIJUN_HANDOFF_COLD_ACQUIRING:     return "cold_acquiring";
    case DIJUN_HANDOFF_AGPS_EPO_INJECTED:  return "agps_epo_injected";
    case DIJUN_HANDOFF_HW_TRACKING_LOW_SV: return "hw_tracking_low_sv";
    case DIJUN_HANDOFF_HW_LOCKED_SV4:      return "hw_locked_sv4";
    case DIJUN_HANDOFF_OFFLINE_DEGRADED:   return "offline_degraded";
    case DIJUN_HANDOFF_IDLE:
    default:                               return "idle";
    }
}

static uint32_t parse_env_u32(const char *name, uint32_t min_v, uint32_t max_v, uint32_t fallback)
{
    const char *s = getenv(name);
    if (!s || !s[0]) return fallback;
    errno = 0;
    char *endp = NULL;
    unsigned long v = strtoul(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0') return fallback;
    if (v < (unsigned long)min_v) return min_v;
    if (v > (unsigned long)max_v) return max_v;
    return (uint32_t)v;
}

static _Atomic int g_stop = 0;

static inline int bridge_is_stopping(void)
{
    return atomic_load_explicit(&g_stop, memory_order_relaxed);
}
static int    g_sig_pipe[2] = { -1, -1 };
static size_t g_bridge_log_bytes = 0;
static int    g_bridge_log_inited = 0;

static pthread_mutex_t g_dns_priv_mu = PTHREAD_MUTEX_INITIALIZER;
static char            g_dns_priv_path[DIJUN_NLP_PATH_MAX] = DIJUN_NLP_PRIVACY_DEFAULT_CONF;
static int             g_dns_priv_base_offline = 0;
static int             g_dns_priv_cached_offline = 0;
static int             g_dns_priv_cached_present = 0;
static time_t          g_dns_priv_mtime_sec = 0;
static long            g_dns_priv_mtime_nsec = 0;
static int64_t         g_dns_priv_size = -1;
static uint64_t        g_dns_priv_ino = 0ULL;
static int             g_dns_priv_ipc_override_active = 0;
static int             g_dns_priv_ipc_override_val = 0;
static uint64_t        g_dns_priv_ipc_gen = 0ULL;
static int             g_dns_priv_ipc_snap_present = 0;
static time_t          g_dns_priv_ipc_snap_mtime_sec = 0;
static long            g_dns_priv_ipc_snap_mtime_nsec = 0;
static int64_t         g_dns_priv_ipc_snap_size = -1;
static uint64_t        g_dns_priv_ipc_snap_ino = 0ULL;

typedef struct {
    int      present;
    time_t   mtime_sec;
    long     mtime_nsec;
    int64_t  size;
    uint64_t ino;
} BridgePrivStatSnap;

typedef struct {
    DijunAgnssProxy *p;
    pthread_t        tid;
    int              stop_pipe[2];
    _Atomic int      stop_req;
    _Atomic int      exited;
    int              exit_rc;
    uint64_t         started_ms;
} BridgeAgnssSup;

static pthread_mutex_t      g_agnss_proxy_mu = PTHREAD_MUTEX_INITIALIZER;
static BridgeAgnssSup      *g_agnss_sup = NULL;
static int                  g_agnss_exit_pipe[2] = { -1, -1 };
static uint64_t             g_agnss_last_try_ms = 0ULL;
static uint64_t             g_agnss_next_try_ms = 0ULL;
static int                  g_agnss_backoff_idx = 0;
static int                  g_agnss_last_open_errno = 0;
static _Atomic int          g_agnss_gate_required = 1;
static int                  g_agnss_sap_ready = 0;
static int                  g_agnss_sap_ready_timeout_hit = 0;
static uint64_t             g_agnss_gate_wait_start_ms = 0ULL;
static uint32_t             g_agnss_gate_defer_cnt = 0u;
static int                  g_agnss_gate_defer_logged = 0;
static DijunAgnssProxyStats    g_agnss_stats_acc;
static DijunAgnssMalformedDiag g_agnss_malf_acc;
static _Atomic int          g_screen_bri_last_state = -1;
static _Atomic int          g_screen_last_probed = -1;
static _Atomic int          g_bridge_net_connected = 1;
static DijunBaroQnhCtx     *g_qnh_ctx = NULL;

static int bridge_path_has_dotdot(const char *p);
static uint32_t parse_env_u32(const char *name, uint32_t min_v, uint32_t max_v, uint32_t fallback);
static void bridge_log(const char *fmt, ...);

static int bridge_use_native_agnss(void)
{
    const char *s = getenv("DIJUN_GNSS_USE_NATIVE_AGNSS");
    if (s && strcmp(s, "0") == 0) return 0;
    return 1;
}

static uint64_t monotonic_ms(void);

static uint64_t bridge_agnss_backoff_ms(int idx)
{
    static const uint64_t k_agnss_ms[] = { 200ULL, 500ULL, 1000ULL, 2000ULL, 5000ULL };
    int n = (int)(sizeof(k_agnss_ms) / sizeof(k_agnss_ms[0]));
    if (idx < 0) idx = 0;
    return k_agnss_ms[(idx < n) ? idx : (n - 1)];
}

static int bridge_agnss_ensure_exit_pipe_locked(void)
{
    if (g_agnss_exit_pipe[0] >= 0 && g_agnss_exit_pipe[1] >= 0) return 0;
    if (pipe2(g_agnss_exit_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        g_agnss_exit_pipe[0] = -1;
        g_agnss_exit_pipe[1] = -1;
        return -errno;
    }
    return 0;
}

static int bridge_agnss_get_exit_fd(void)
{
    pthread_mutex_lock(&g_agnss_proxy_mu);
    (void)bridge_agnss_ensure_exit_pipe_locked();
    int fd = g_agnss_exit_pipe[0];
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    return fd;
}

static void bridge_agnss_diag_log(const char *msg, void *user)
{
    (void)user;
    if (msg && msg[0]) {
        bridge_log("%s", msg);
    }
}

static void bridge_agnss_acc_stats_locked(const DijunAgnssProxyStats *st)
{
    if (!st) return;
    g_agnss_stats_acc.supl_dns_ok       += st->supl_dns_ok;
    g_agnss_stats_acc.supl_dns_fail     += st->supl_dns_fail;
    g_agnss_stats_acc.supl_tcp_conn     += st->supl_tcp_conn;
    g_agnss_stats_acc.supl_rx_bytes     += st->supl_rx_bytes;
    g_agnss_stats_acc.supl_tx_bytes     += st->supl_tx_bytes;
    g_agnss_stats_acc.supl_priv_blocked += st->supl_priv_blocked;
    g_agnss_stats_acc.agps_ready_cnt    += st->agps_ready_cnt;
    g_agnss_stats_acc.malformed_frames  += st->malformed_frames;
    g_agnss_stats_acc.dropped_dup_sid   += st->dropped_dup_sid;
    g_agnss_stats_acc.dropped_full      += st->dropped_full;
}

static void bridge_agnss_notify_exit_pipe(void)
{
    pthread_mutex_lock(&g_agnss_proxy_mu);
    int wfd = g_agnss_exit_pipe[1];
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    if (wfd >= 0) {
        uint8_t b = 'E';
        ssize_t wr = write(wfd, &b, 1u);
        (void)wr;
    }
}

static void bridge_agnss_drain_exit_pipe_locked(void)
{
    if (g_agnss_exit_pipe[0] < 0) return;
    uint8_t buf[32];
    while (read(g_agnss_exit_pipe[0], buf, sizeof(buf)) > 0) {}
}

static void *bridge_agnss_thread_main(void *arg)
{
    BridgeAgnssSup *sup = (BridgeAgnssSup *)arg;
    struct pollfd pfds[3 + DIJUN_AGNSS_HARD_MAX_SESSIONS];
    int exit_rc = 0;

    while (!atomic_load_explicit(&sup->stop_req, memory_order_relaxed)) {
        int tmo = -1;
        int n = dijun_agnss_proxy_fill_pollfds(
            sup->p, pfds, (int)(2 + DIJUN_AGNSS_HARD_MAX_SESSIONS), &tmo);
        if (n < 0) {
            exit_rc = n;
            break;
        }
        pfds[n].fd      = sup->stop_pipe[0];
        pfds[n].events  = POLLIN;
        pfds[n].revents = 0;

        int prc = poll(pfds, (nfds_t)(n + 1), tmo);
        if (prc < 0) {
            if (errno == EINTR) continue;
            exit_rc = -errno;
            break;
        }
        if ((pfds[n].revents & POLLIN) != 0) {
            uint8_t drain[32];
            while (read(sup->stop_pipe[0], drain, sizeof(drain)) > 0) {}
        }
        if (atomic_load_explicit(&sup->stop_req, memory_order_relaxed)) break;
        if (prc == 0) {
            for (int k = 0; k < n; ++k) pfds[k].revents = 0;
        }
        int arc = dijun_agnss_proxy_process_pollfds(sup->p, pfds, n);
        if (arc != 0) {
            exit_rc = arc;
            break;
        }
    }
    sup->exit_rc = exit_rc;
    atomic_store_explicit(&sup->exited, 1, memory_order_release);
    if (!atomic_load_explicit(&sup->stop_req, memory_order_relaxed)) {
        bridge_agnss_notify_exit_pipe();
    }
    return NULL;
}

static void bridge_agnss_notify_privacy(void)
{
    pthread_mutex_lock(&g_agnss_proxy_mu);
    if (g_agnss_sup && g_agnss_sup->p) {
        dijun_agnss_proxy_notify_privacy_changed(g_agnss_sup->p);
    }
    pthread_mutex_unlock(&g_agnss_proxy_mu);
}

static void bridge_agnss_get_stats(DijunAgnssProxyStats *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&g_agnss_proxy_mu);
    *out = g_agnss_stats_acc;
    if (g_agnss_sup && g_agnss_sup->p) {
        DijunAgnssProxyStats live;
        dijun_agnss_proxy_get_stats(g_agnss_sup->p, &live);
        out->supl_dns_ok       += live.supl_dns_ok;
        out->supl_dns_fail     += live.supl_dns_fail;
        out->supl_tcp_conn     += live.supl_tcp_conn;
        out->supl_rx_bytes     += live.supl_rx_bytes;
        out->supl_tx_bytes     += live.supl_tx_bytes;
        out->supl_priv_blocked += live.supl_priv_blocked;
        out->agps_ready_cnt    += live.agps_ready_cnt;
        out->malformed_frames  += live.malformed_frames;
        out->dropped_dup_sid   += live.dropped_dup_sid;
        out->dropped_full      += live.dropped_full;
        out->active_sessions    = live.active_sessions;
    }
    pthread_mutex_unlock(&g_agnss_proxy_mu);
}

static void bridge_agnss_get_malf_diag(DijunAgnssMalformedDiag *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&g_agnss_proxy_mu);
    *out = g_agnss_malf_acc;
    if (g_agnss_sup && g_agnss_sup->p) {
        DijunAgnssMalformedDiag live;
        if (dijun_agnss_proxy_get_malformed_diag(g_agnss_sup->p, &live) == 0) {
            *out = live;
        }
    }
    pthread_mutex_unlock(&g_agnss_proxy_mu);
}

static void bridge_stat_priv_conf_locked(BridgePrivStatSnap *out)
{
    memset(out, 0, sizeof(*out));
    out->size = -1;
    if (!g_dns_priv_path[0]) return;
    struct stat st;
    if (lstat(g_dns_priv_path, &st) == 0 && S_ISREG(st.st_mode)) {
        out->present    = 1;
        out->mtime_sec  = st.st_mtim.tv_sec;
        out->mtime_nsec = st.st_mtim.tv_nsec;
        out->size       = (int64_t)st.st_size;
        out->ino        = (uint64_t)st.st_ino;
    }
}

static int bridge_priv_snap_equal(const BridgePrivStatSnap *a, const BridgePrivStatSnap *b)
{
    if (a->present != b->present) return 0;
    if (!a->present) return 1;
    return (a->mtime_sec == b->mtime_sec &&
            a->mtime_nsec == b->mtime_nsec &&
            a->size == b->size &&
            a->ino == b->ino);
}

static int bridge_dnsproxy_has_ipc_override(const char *conf_path)
{
    pthread_mutex_lock(&g_dns_priv_mu);
    int active = g_dns_priv_ipc_override_active;
    if (active && conf_path && conf_path[0] && strcmp(conf_path, g_dns_priv_path) != 0) {
        active = 0;
    }
    pthread_mutex_unlock(&g_dns_priv_mu);
    return active;
}

static void bridge_dnsproxy_init_priv_base(const char *conf_path, int base_offline, int cur_offline)
{
    pthread_mutex_lock(&g_dns_priv_mu);
    if (conf_path && conf_path[0]) {
        snprintf(g_dns_priv_path, sizeof(g_dns_priv_path), "%s", conf_path);
    }
    g_dns_priv_base_offline        = base_offline ? 1 : 0;
    g_dns_priv_cached_offline      = cur_offline ? 1 : 0;
    g_dns_priv_cached_present      = 0;
    g_dns_priv_size                = -1;
    g_dns_priv_ino                 = 0ULL;
    g_dns_priv_ipc_override_active = 0;
    g_dns_priv_ipc_override_val    = 0;
    g_dns_priv_ipc_snap_present    = 0;
    g_dns_priv_ipc_snap_size       = -1;
    g_dns_priv_ipc_snap_ino        = 0ULL;
    pthread_mutex_unlock(&g_dns_priv_mu);
    bridge_agnss_notify_privacy();
}

static void bridge_dnsproxy_set_ipc_privacy(int offline_mode)
{
    BridgePrivStatSnap snap;
    pthread_mutex_lock(&g_dns_priv_mu);
    bridge_stat_priv_conf_locked(&snap);
    int val = offline_mode ? 1 : 0;
    g_dns_priv_ipc_override_active = 1;
    g_dns_priv_ipc_override_val    = val;
    g_dns_priv_ipc_gen++;
    g_dns_priv_ipc_snap_present    = snap.present;
    g_dns_priv_ipc_snap_mtime_sec  = snap.mtime_sec;
    g_dns_priv_ipc_snap_mtime_nsec = snap.mtime_nsec;
    g_dns_priv_ipc_snap_size       = snap.size;
    g_dns_priv_ipc_snap_ino        = snap.ino;
    g_dns_priv_cached_offline      = val;
    g_dns_priv_cached_present      = snap.present;
    g_dns_priv_mtime_sec           = snap.mtime_sec;
    g_dns_priv_mtime_nsec          = snap.mtime_nsec;
    g_dns_priv_size                = snap.size;
    g_dns_priv_ino                 = snap.ino;
    pthread_mutex_unlock(&g_dns_priv_mu);
    bridge_agnss_notify_privacy();
}

static int bridge_dnsproxy_get_ipc_override_snapshot(uint64_t *out_gen,
                                                     int *out_active,
                                                     int *out_val,
                                                     BridgePrivStatSnap *out_snap)
{
    pthread_mutex_lock(&g_dns_priv_mu);
    if (out_gen)    *out_gen = g_dns_priv_ipc_gen;
    if (out_active) *out_active = g_dns_priv_ipc_override_active;
    if (out_val)    *out_val = g_dns_priv_ipc_override_val;
    if (out_snap) {
        out_snap->present    = g_dns_priv_ipc_snap_present;
        out_snap->mtime_sec  = g_dns_priv_ipc_snap_mtime_sec;
        out_snap->mtime_nsec = g_dns_priv_ipc_snap_mtime_nsec;
        out_snap->size       = g_dns_priv_ipc_snap_size;
        out_snap->ino        = g_dns_priv_ipc_snap_ino;
    }
    int active = g_dns_priv_ipc_override_active;
    pthread_mutex_unlock(&g_dns_priv_mu);
    return active;
}

static void bridge_dnsproxy_sync_priv_hint(const char *conf_path, int offline_mode)
{
    int notify = 0;
    pthread_mutex_lock(&g_dns_priv_mu);
    if (conf_path && conf_path[0]) {
        snprintf(g_dns_priv_path, sizeof(g_dns_priv_path), "%s", conf_path);
    }
    /* Do not let stale worker completion hints clobber an active IPC override. */
    if (conf_path != NULL || !g_dns_priv_ipc_override_active) {
        g_dns_priv_cached_offline = offline_mode ? 1 : 0;
        notify = 1;
    }
    pthread_mutex_unlock(&g_dns_priv_mu);
    if (notify) {
        bridge_agnss_notify_privacy();
    }
}

static int bridge_dnsproxy_is_offline(void *user)
{
    (void)user;
    pthread_mutex_lock(&g_dns_priv_mu);
    int prev_offline = g_dns_priv_cached_offline;
    int offline = g_dns_priv_cached_offline;
    if (g_dns_priv_ipc_override_active) {
        BridgePrivStatSnap cur_snap, ipc_snap;
        bridge_stat_priv_conf_locked(&cur_snap);
        ipc_snap.present    = g_dns_priv_ipc_snap_present;
        ipc_snap.mtime_sec  = g_dns_priv_ipc_snap_mtime_sec;
        ipc_snap.mtime_nsec = g_dns_priv_ipc_snap_mtime_nsec;
        ipc_snap.size       = g_dns_priv_ipc_snap_size;
        ipc_snap.ino        = g_dns_priv_ipc_snap_ino;
        if (bridge_priv_snap_equal(&cur_snap, &ipc_snap)) {
            g_dns_priv_cached_offline = g_dns_priv_ipc_override_val;
            offline = g_dns_priv_cached_offline;
            pthread_mutex_unlock(&g_dns_priv_mu);
            if (offline != prev_offline) {
                bridge_agnss_notify_privacy();
            }
            return offline;
        }
        /* Config file changed (new mtime/ino/size or created/deleted) after IPC command:
         * release IPC override and fall through to reload the new file state. */
        g_dns_priv_ipc_override_active = 0;
    }
    if (g_dns_priv_path[0]) {
        struct stat st;
        if (lstat(g_dns_priv_path, &st) == 0 && S_ISREG(st.st_mode)) {
            int unchanged = (g_dns_priv_cached_present &&
                             st.st_mtim.tv_sec == g_dns_priv_mtime_sec &&
                             st.st_mtim.tv_nsec == g_dns_priv_mtime_nsec &&
                             (int64_t)st.st_size == g_dns_priv_size &&
                             (uint64_t)st.st_ino == g_dns_priv_ino);
            if (!unchanged) {
                int fd = open(g_dns_priv_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
                if (fd >= 0) {
                    struct stat fst;
                    if (fstat(fd, &fst) == 0 && S_ISREG(fst.st_mode)) {
                        size_t cap = (fst.st_size > 0 && (size_t)fst.st_size < DIJUN_NLP_PRIVACY_MAX_BYTES)
                                         ? (size_t)fst.st_size
                                         : (size_t)DIJUN_NLP_PRIVACY_MAX_BYTES;
                        char *buf = (char *)malloc(cap + 1u);
                        if (buf) {
                            size_t got = 0u;
                            while (got < cap) {
                                ssize_t rn = read(fd, buf + got, cap - got);
                                if (rn < 0 && errno == EINTR) continue;
                                if (rn <= 0) break;
                                got += (size_t)rn;
                            }
                            buf[got] = '\0';
                            int parsed = 0;
                            int prc = dijun_nlp_parse_privacy_conf_text(buf, got, &parsed);
                            if (prc == 1) {
                                g_dns_priv_cached_offline = parsed ? 1 : 0;
                            } else if (prc == 0) {
                                /* R2-4: Comments-only/empty override reverts to base default. */
                                g_dns_priv_cached_offline = g_dns_priv_base_offline;
                            }
                            offline = g_dns_priv_cached_offline;
                            free(buf);
                        }
                        g_dns_priv_cached_present = 1;
                        g_dns_priv_mtime_sec      = fst.st_mtim.tv_sec;
                        g_dns_priv_mtime_nsec     = fst.st_mtim.tv_nsec;
                        g_dns_priv_size           = (int64_t)fst.st_size;
                        g_dns_priv_ino            = (uint64_t)fst.st_ino;
                    }
                    close(fd);
                }
            }
        } else {
            /* R2-4: Deleted/absent override file reverts cleanly to base default. */
            if (g_dns_priv_cached_present || !g_dns_priv_ipc_override_active) {
                if (g_dns_priv_cached_present) {
                    g_dns_priv_cached_present = 0;
                    g_dns_priv_size           = -1;
                    g_dns_priv_ino            = 0ULL;
                    g_dns_priv_cached_offline = g_dns_priv_base_offline;
                    offline = g_dns_priv_cached_offline;
                }
            }
        }
    }
    pthread_mutex_unlock(&g_dns_priv_mu);
    if (offline != prev_offline) {
        bridge_agnss_notify_privacy();
    }
    return offline;
}

static int bridge_agnss_reap_if_exited(uint64_t now_ms, int active_stream)
{
    BridgeAgnssSup *sup = NULL;
    pthread_mutex_lock(&g_agnss_proxy_mu);
    bridge_agnss_drain_exit_pipe_locked();
    if (g_agnss_sup && atomic_load_explicit(&g_agnss_sup->exited, memory_order_acquire)) {
        sup = g_agnss_sup;
        g_agnss_sup = NULL;
    }
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    if (!sup) return 0;

    (void)pthread_join(sup->tid, NULL);
    DijunAgnssProxyStats final_st;
    DijunAgnssMalformedDiag final_malf;
    dijun_agnss_proxy_get_stats(sup->p, &final_st);
    int has_malf = (dijun_agnss_proxy_get_malformed_diag(sup->p, &final_malf) == 0);
    int exit_rc = sup->exit_rc;
    uint64_t started_ms = sup->started_ms;
    dijun_agnss_proxy_destroy(sup->p);
    if (sup->stop_pipe[0] >= 0) close(sup->stop_pipe[0]);
    if (sup->stop_pipe[1] >= 0) close(sup->stop_pipe[1]);
    free(sup);

    pthread_mutex_lock(&g_agnss_proxy_mu);
    bridge_agnss_acc_stats_locked(&final_st);
    if (has_malf) g_agnss_malf_acc = final_malf;
    if (started_ms > 0ULL && now_ms >= started_ms + 2000ULL) {
        g_agnss_backoff_idx = 0;
    } else if (g_agnss_backoff_idx < 16) {
        g_agnss_backoff_idx++;
    }
    if (active_stream) {
        g_agnss_next_try_ms = now_ms + bridge_agnss_backoff_ms(g_agnss_backoff_idx);
    } else {
        /* Strictly 0 Hz idle deep sleep until next ENABLE/START/MEAS_ENABLE. */
        g_agnss_next_try_ms = 0ULL;
    }
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    (void)exit_rc;
    return 1;
}

static int bridge_agnss_start_with_fd(int cldma_fd, int own_fd)
{
    if (cldma_fd < 0) return -EINVAL;
    (void)bridge_agnss_reap_if_exited(monotonic_ms(), 1);

    BridgeAgnssSup *sup = (BridgeAgnssSup *)calloc(1, sizeof(*sup));
    if (!sup) {
        if (own_fd) close(cldma_fd);
        return -ENOMEM;
    }
    sup->stop_pipe[0] = -1;
    sup->stop_pipe[1] = -1;
    if (pipe2(sup->stop_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        int err = -errno;
        if (own_fd) close(cldma_fd);
        free(sup);
        return err;
    }

    DijunAgnssProxyCfg pcfg;
    memset(&pcfg, 0, sizeof(pcfg));
    pcfg.cldma_fd        = cldma_fd;
    pcfg.own_cldma_fd    = own_fd ? 1 : 0;
    pcfg.is_offline_fn   = bridge_dnsproxy_is_offline;
    pcfg.is_offline_user = NULL;
    pcfg.log_fn          = bridge_agnss_diag_log;
    pcfg.log_user        = NULL;
    sup->p = dijun_agnss_proxy_create(&pcfg);
    if (!sup->p) {
        close(sup->stop_pipe[0]);
        close(sup->stop_pipe[1]);
        if (own_fd) close(cldma_fd);
        free(sup);
        return -ENOMEM;
    }

    pthread_mutex_lock(&g_agnss_proxy_mu);
    if (g_agnss_sup) {
        pthread_mutex_unlock(&g_agnss_proxy_mu);
        dijun_agnss_proxy_destroy(sup->p);
        close(sup->stop_pipe[0]);
        close(sup->stop_pipe[1]);
        free(sup);
        return -EALREADY;
    }
    (void)bridge_agnss_ensure_exit_pipe_locked();
    sup->started_ms = monotonic_ms();
    g_agnss_sup = sup;
    if (pthread_create(&sup->tid, NULL, bridge_agnss_thread_main, sup) != 0) {
        g_agnss_sup = NULL;
        pthread_mutex_unlock(&g_agnss_proxy_mu);
        dijun_agnss_proxy_destroy(sup->p);
        close(sup->stop_pipe[0]);
        close(sup->stop_pipe[1]);
        free(sup);
        return -EAGAIN;
    }
    g_agnss_next_try_ms = 0ULL;
    g_agnss_last_open_errno = 0;
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    return 0;
}

static void bridge_agnss_stop(void)
{
    BridgeAgnssSup *sup = NULL;
    pthread_mutex_lock(&g_agnss_proxy_mu);
    sup = g_agnss_sup;
    g_agnss_sup = NULL;
    if (sup) {
        atomic_store_explicit(&sup->stop_req, 1, memory_order_release);
        if (sup->stop_pipe[1] >= 0) {
            uint8_t b = 'S';
            ssize_t wr = write(sup->stop_pipe[1], &b, 1u);
            (void)wr;
        }
    }
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    if (sup) {
        (void)pthread_join(sup->tid, NULL);
        DijunAgnssProxyStats final_st;
        DijunAgnssMalformedDiag final_malf;
        dijun_agnss_proxy_get_stats(sup->p, &final_st);
        int has_malf = (dijun_agnss_proxy_get_malformed_diag(sup->p, &final_malf) == 0);
        dijun_agnss_proxy_destroy(sup->p);
        if (sup->stop_pipe[0] >= 0) close(sup->stop_pipe[0]);
        if (sup->stop_pipe[1] >= 0) close(sup->stop_pipe[1]);
        free(sup);
        pthread_mutex_lock(&g_agnss_proxy_mu);
        bridge_agnss_acc_stats_locked(&final_st);
        if (has_malf) g_agnss_malf_acc = final_malf;
        bridge_agnss_drain_exit_pipe_locked();
        pthread_mutex_unlock(&g_agnss_proxy_mu);
    }
}

static void bridge_agnss_shutdown(void)
{
    bridge_agnss_stop();
    pthread_mutex_lock(&g_agnss_proxy_mu);
    if (g_agnss_exit_pipe[0] >= 0) close(g_agnss_exit_pipe[0]);
    if (g_agnss_exit_pipe[1] >= 0) close(g_agnss_exit_pipe[1]);
    g_agnss_exit_pipe[0]          = -1;
    g_agnss_exit_pipe[1]          = -1;
    g_agnss_last_try_ms           = 0ULL;
    g_agnss_next_try_ms           = 0ULL;
    g_agnss_backoff_idx           = 0;
    g_agnss_last_open_errno       = 0;
    g_agnss_sap_ready             = 0;
    g_agnss_sap_ready_timeout_hit = 0;
    g_agnss_gate_wait_start_ms    = 0ULL;
    g_agnss_gate_defer_cnt        = 0u;
    g_agnss_gate_defer_logged     = 0;
    memset(&g_agnss_stats_acc, 0, sizeof(g_agnss_stats_acc));
    memset(&g_agnss_malf_acc, 0, sizeof(g_agnss_malf_acc));
    pthread_mutex_unlock(&g_agnss_proxy_mu);
}

static int bridge_agnss_gate_enabled(void)
{
    const char *env_ready = getenv("DIJUN_GNSS_SAP_READY_PATH");
    if (env_ready && env_ready[0] != '\0') return 1;
    return atomic_load_explicit(&g_agnss_gate_required, memory_order_relaxed) ? 1 : 0;
}

static int bridge_agnss_probe_ready_file(const char *path)
{
    if (!path || !path[0] || bridge_path_has_dotdot(path)) return 0;
    struct stat lst;
    if (lstat(path, &lst) != 0 || !S_ISREG(lst.st_mode)) return 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
        close(fd);
        return 0;
    }
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    return (strstr(buf, "ready=1") != NULL) ? 1 : 0;
}

static int bridge_agnss_is_sap_ready(void)
{
    if (!bridge_agnss_gate_enabled()) return 1;
    pthread_mutex_lock(&g_agnss_proxy_mu);
    int r = g_agnss_sap_ready ? 1 : 0;
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    return r;
}

static uint64_t bridge_agnss_agps_ready_cnt(void)
{
    DijunAgnssProxyStats st;
    bridge_agnss_get_stats(&st);
    return st.agps_ready_cnt;
}

static int bridge_agps_ready_for_loc_inject(void)
{
    return (bridge_agnss_agps_ready_cnt() > 0ULL) ? 1 : 0;
}

static void bridge_agnss_get_gate_diag(int *out_ready, uint32_t *out_defer_cnt)
{
    int gate_on = bridge_agnss_gate_enabled();
    pthread_mutex_lock(&g_agnss_proxy_mu);
    int r = (!gate_on || g_agnss_sap_ready) ? 1 : 0;
    uint32_t d = g_agnss_gate_defer_cnt;
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    if (out_ready) *out_ready = r;
    if (out_defer_cnt) *out_defer_cnt = d;
}

static void bridge_agnss_get_dev_diag(int *out_open, int *out_errno)
{
    pthread_mutex_lock(&g_agnss_proxy_mu);
    int is_open = (g_agnss_sup != NULL &&
                   !atomic_load_explicit(&g_agnss_sup->exited, memory_order_acquire)) ? 1 : 0;
    int last_err = g_agnss_last_open_errno;
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    if (out_open) *out_open = is_open;
    if (out_errno) *out_errno = last_err;
}

static void bridge_agnss_mark_sap_ready(uint64_t now_ms, const char *src)
{
    int newly_ready = 0;
    uint32_t dcnt = 0u;
    pthread_mutex_lock(&g_agnss_proxy_mu);
    if (!g_agnss_sap_ready) {
        g_agnss_sap_ready             = 1;
        g_agnss_sap_ready_timeout_hit = 0;
        g_agnss_gate_defer_logged     = 0;
        newly_ready                   = 1;
        dcnt                          = g_agnss_gate_defer_cnt;
        if (!g_agnss_sup) {
            g_agnss_backoff_idx = 0;
            g_agnss_next_try_ms = now_ms ? now_ms : 1ULL;
        }
    }
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    if (newly_ready) {
        bridge_log("agnss_sap_ready=1 src=%s defer_cnt=%u",
                   (src && src[0]) ? src : "unknown", dcnt);
    }
}

static int bridge_agnss_is_running(void)
{
    pthread_mutex_lock(&g_agnss_proxy_mu);
    int run = (g_agnss_sup != NULL &&
               !atomic_load_explicit(&g_agnss_sup->exited, memory_order_acquire)) ? 1 : 0;
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    return run;
}

static int bridge_agnss_compute_timeout_ms(int active_stream, int allow_when_mock, uint64_t now_ms)
{
    if (!active_stream || !bridge_use_native_agnss()) return -1;
    const char *env_dev = getenv("DIJUN_GNSS_AGNSS_DEV");
    int explicit_dev = (env_dev && env_dev[0] != '\0') ? 1 : 0;
    if (!allow_when_mock && !explicit_dev) return -1;
    pthread_mutex_lock(&g_agnss_proxy_mu);
    if (g_agnss_sup) {
        int exited = atomic_load_explicit(&g_agnss_sup->exited, memory_order_acquire);
        pthread_mutex_unlock(&g_agnss_proxy_mu);
        return exited ? 0 : -1;
    }
    uint64_t next_ms = g_agnss_next_try_ms;
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    if (next_ms == 0ULL) {
        return (bridge_agnss_gate_enabled() && !bridge_agnss_is_sap_ready()) ? -1 : 0;
    }
    if (now_ms >= next_ms) return 0;
    uint64_t diff = next_ms - now_ms;
    return (diff > (uint64_t)INT_MAX) ? INT_MAX : (int)diff;
}

static void bridge_agnss_wake_retry(uint64_t now_ms)
{
    int gate_on = bridge_agnss_gate_enabled();
    pthread_mutex_lock(&g_agnss_proxy_mu);
    if (!g_agnss_sup) {
        /* Never collapse an active SAP-readiness gate deadline into an immediate vq:16 open. */
        if (gate_on && !g_agnss_sap_ready && !g_agnss_sap_ready_timeout_hit &&
            g_agnss_gate_wait_start_ms != 0ULL) {
            pthread_mutex_unlock(&g_agnss_proxy_mu);
            return;
        }
        if (g_agnss_backoff_idx > 1) g_agnss_backoff_idx = 0;
        uint64_t earliest = (g_agnss_last_try_ms > 0ULL) ? (g_agnss_last_try_ms + 100ULL) : now_ms;
        g_agnss_next_try_ms = (now_ms >= earliest) ? now_ms : earliest;
    }
    pthread_mutex_unlock(&g_agnss_proxy_mu);
}

static int bridge_agnss_try_open_dev(int allow_when_mock, uint64_t now_ms, int force_now)
{
    if (!bridge_use_native_agnss()) return 0;
    const char *env_dev = getenv("DIJUN_GNSS_AGNSS_DEV");
    int explicit_dev = (env_dev && env_dev[0] != '\0') ? 1 : 0;
    if (!allow_when_mock && !explicit_dev) return 0;
    const char *dev = explicit_dev ? env_dev : DIJUN_AGNSS_DEFAULT_DEV;
    if (bridge_path_has_dotdot(dev)) return -EINVAL;

    (void)bridge_agnss_reap_if_exited(now_ms, 1);

    int gate_on = bridge_agnss_gate_enabled();
    int sap_ready = 1;
    int tmo_hit = 0;
    pthread_mutex_lock(&g_agnss_proxy_mu);
    int already = (g_agnss_sup != NULL) ? 1 : 0;
    if (!already && !force_now && g_agnss_next_try_ms != 0ULL && now_ms < g_agnss_next_try_ms) {
        pthread_mutex_unlock(&g_agnss_proxy_mu);
        return -EAGAIN;
    }
    if (gate_on) {
        sap_ready = g_agnss_sap_ready ? 1 : 0;
        tmo_hit   = g_agnss_sap_ready_timeout_hit ? 1 : 0;
    }
    pthread_mutex_unlock(&g_agnss_proxy_mu);
    if (already) return 0;

    /* b000042 P0-2: Gate /dev/wwanD0AGNSS behind SAP/gnss_daemon readiness so we never
     * steal shared CLDMA vq:16 ahead of timesync_eap during boot handshake. */
    if (gate_on && !sap_ready && !tmo_hit) {
        const char *env_ready = getenv("DIJUN_GNSS_SAP_READY_PATH");
        if (env_ready && env_ready[0] != '\0' && bridge_agnss_probe_ready_file(env_ready)) {
            bridge_agnss_mark_sap_ready(now_ms, "ready_file");
            sap_ready = 1;
        }
        if (!sap_ready) {
            if (access(dev, F_OK) != 0) {
                pthread_mutex_lock(&g_agnss_proxy_mu);
                g_agnss_last_try_ms = now_ms ? now_ms : 1ULL;
                if (g_agnss_backoff_idx < 16) g_agnss_backoff_idx++;
                g_agnss_next_try_ms = now_ms + bridge_agnss_backoff_ms(g_agnss_backoff_idx);
                pthread_mutex_unlock(&g_agnss_proxy_mu);
                return -ENOENT;
            }
            uint64_t gate_tmo = (uint64_t)parse_env_u32(
                "DIJUN_GNSS_AGNSS_GATE_TIMEOUT_MS", 50u, 120000u,
                DIJUN_GNSS_AGNSS_GATE_TIMEOUT_MS);
            int deferred = 0;
            int do_log_defer = 0;
            int do_log_tmo = 0;
            uint32_t dcnt = 0u;
            uint64_t waited_ms = 0ULL;
            pthread_mutex_lock(&g_agnss_proxy_mu);
            if (!g_agnss_sap_ready && !g_agnss_sap_ready_timeout_hit) {
                if (g_agnss_gate_wait_start_ms == 0ULL) {
                    g_agnss_gate_wait_start_ms = now_ms ? now_ms : 1ULL;
                }
                uint64_t start_w = g_agnss_gate_wait_start_ms;
                uint64_t deadline = start_w + gate_tmo;
                if (now_ms < deadline) {
                    g_agnss_last_try_ms = now_ms ? now_ms : 1ULL;
                    g_agnss_gate_defer_cnt++;
                    dcnt = g_agnss_gate_defer_cnt;
                    if (!g_agnss_gate_defer_logged) {
                        g_agnss_gate_defer_logged = 1;
                        do_log_defer = 1;
                    }
                    uint64_t poll_step = (env_ready && env_ready[0] != '\0') ? 100ULL : gate_tmo;
                    uint64_t next_d = (now_ms + poll_step < deadline) ? (now_ms + poll_step) : deadline;
                    g_agnss_next_try_ms = next_d;
                    deferred = 1;
                } else {
                    g_agnss_sap_ready_timeout_hit = 1;
                    waited_ms = (now_ms >= start_w) ? (now_ms - start_w) : 0ULL;
                    dcnt = g_agnss_gate_defer_cnt;
                    do_log_tmo = 1;
                }
            }
            pthread_mutex_unlock(&g_agnss_proxy_mu);
            if (deferred) {
                if (do_log_defer) {
                    bridge_log("agnss_gate_deferred dev=%s defer_cnt=%u wait_timeout_ms=%llu",
                               dev, dcnt, (unsigned long long)gate_tmo);
                }
                return -EAGAIN;
            }
            if (do_log_tmo) {
                bridge_log("agnss_gate_timeout_fallback wait_ms=%llu defer_cnt=%u",
                           (unsigned long long)waited_ms, dcnt);
            }
        }
    }

    pthread_mutex_lock(&g_agnss_proxy_mu);
    if (g_agnss_sup != NULL) {
        pthread_mutex_unlock(&g_agnss_proxy_mu);
        return 0;
    }
    g_agnss_last_try_ms = now_ms ? now_ms : 1ULL;
    pthread_mutex_unlock(&g_agnss_proxy_mu);

    int fd = open(dev, O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        int err = -errno;
        int prev_err = 0;
        int bidx = 0;
        pthread_mutex_lock(&g_agnss_proxy_mu);
        prev_err = g_agnss_last_open_errno;
        g_agnss_last_open_errno = err;
        if (g_agnss_backoff_idx < 16) g_agnss_backoff_idx++;
        bidx = g_agnss_backoff_idx;
        g_agnss_next_try_ms = now_ms + bridge_agnss_backoff_ms(g_agnss_backoff_idx);
        pthread_mutex_unlock(&g_agnss_proxy_mu);
        if (err != prev_err || bidx <= 2) {
            bridge_log("agnss_dev_open_fail dev=%s errno=%d backoff_idx=%d", dev, err, bidx);
        }
        return err;
    }
    int rc = bridge_agnss_start_with_fd(fd, 1);
    if (rc != 0) {
        pthread_mutex_lock(&g_agnss_proxy_mu);
        g_agnss_last_open_errno = rc;
        if (g_agnss_backoff_idx < 16) g_agnss_backoff_idx++;
        g_agnss_next_try_ms = now_ms + bridge_agnss_backoff_ms(g_agnss_backoff_idx);
        pthread_mutex_unlock(&g_agnss_proxy_mu);
        bridge_log("agnss_dev_start_fail dev=%s rc=%d", dev, rc);
    } else {
        bridge_log("agnss_dev_opened dev=%s", dev);
    }
    return rc;
}

/* Zero-packet UDP socket route probe helpers.
 * Uses only `udp_socket { create connect getattr }` already granted in
 * selinux_delta_t5.cil:38 and vendor_common.cil:9849 (zero route-netlink
 * sockets, zero /sys/class/net access, zero outbound packets). */
static int bridge_ipv4_addr_is_routable(const struct in_addr *addr)
{
    if (!addr) return 0;
    uint32_t ip = ntohl(addr->s_addr);
    if (ip == 0u) return 0;                           /* 0.0.0.0 unspecified */
    if ((ip & 0xFF000000u) == 0x7F000000u) return 0;  /* 127.0.0.0/8 loopback */
    if ((ip & 0xFFFF0000u) == 0xA9FE0000u) return 0;  /* 169.254.0.0/16 link-local */
    if ((ip & 0xF0000000u) == 0xE0000000u) return 0;  /* 224.0.0.0/4 multicast */
    if (ip == 0xFFFFFFFFu) return 0;                  /* 255.255.255.255 broadcast */
    return 1;
}

static int bridge_ipv6_addr_is_routable(const struct in6_addr *addr)
{
    if (!addr) return 0;
    if (IN6_IS_ADDR_UNSPECIFIED(addr)) return 0;      /* :: */
    if (IN6_IS_ADDR_LOOPBACK(addr)) return 0;         /* ::1 */
    if (IN6_IS_ADDR_LINKLOCAL(addr)) return 0;        /* fe80::/10 */
    if (IN6_IS_ADDR_MULTICAST(addr)) return 0;        /* ff00::/8 */
    return 1;
}

static int bridge_probe_udp_route_v4(const char *target_ip, uint16_t port,
                                     struct in_addr *out_src)
{
    if (out_src) out_src->s_addr = 0u;
    if (!target_ip || !target_ip[0] || port == 0u) return 0;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port   = htons(port);
    if (inet_pton(AF_INET, target_ip, &dst.sin_addr) != 1) return 0;

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 0;
    int ok = 0;
    if (connect(fd, (const struct sockaddr *)&dst, (socklen_t)sizeof(dst)) == 0) {
        struct sockaddr_in src;
        socklen_t slen = (socklen_t)sizeof(src);
        memset(&src, 0, sizeof(src));
        if (getsockname(fd, (struct sockaddr *)&src, &slen) == 0 &&
            src.sin_family == AF_INET && slen >= (socklen_t)sizeof(src)) {
            if (out_src) *out_src = src.sin_addr;
            ok = bridge_ipv4_addr_is_routable(&src.sin_addr);
        }
    }
    close(fd);
    return ok;
}

static int bridge_probe_udp_route_v6(const char *target_ip, uint16_t port,
                                     struct in6_addr *out_src)
{
    if (out_src) memset(out_src, 0, sizeof(*out_src));
    if (!target_ip || !target_ip[0] || port == 0u) return 0;
    struct sockaddr_in6 dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    dst.sin6_port   = htons(port);
    if (inet_pton(AF_INET6, target_ip, &dst.sin6_addr) != 1) return 0;

    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 0;
    int ok = 0;
    if (connect(fd, (const struct sockaddr *)&dst, (socklen_t)sizeof(dst)) == 0) {
        struct sockaddr_in6 src;
        socklen_t slen = (socklen_t)sizeof(src);
        memset(&src, 0, sizeof(src));
        if (getsockname(fd, (struct sockaddr *)&src, &slen) == 0 &&
            src.sin6_family == AF_INET6 && slen >= (socklen_t)sizeof(src)) {
            if (out_src) *out_src = src.sin6_addr;
            ok = bridge_ipv6_addr_is_routable(&src.sin6_addr);
        }
    }
    close(fd);
    return ok;
}

static int bridge_probe_net_connected_udp(void)
{
    static const char *const k_v4_targets[] = {
        "114.114.114.114",
        "8.8.8.8",
    };
    static const char *const k_v6_targets[] = {
        "2400:3200::1",
        "2001:4860:4860::8888",
    };
    for (size_t i = 0u; i < sizeof(k_v4_targets) / sizeof(k_v4_targets[0]); ++i) {
        if (bridge_probe_udp_route_v4(k_v4_targets[i], 53u, NULL)) {
            return 1;
        }
    }
    for (size_t i = 0u; i < sizeof(k_v6_targets) / sizeof(k_v6_targets[0]); ++i) {
        if (bridge_probe_udp_route_v6(k_v6_targets[i], 53u, NULL)) {
            return 1;
        }
    }
    return 0;
}

static int bridge_probe_net_connected(void)
{
    const char *ov = getenv("DIJUN_GNSS_NET_STATE_PATH");
    if (ov && ov[0]) {
        if (bridge_path_has_dotdot(ov)) return 0;
        int fd = open(ov, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) return 0;
        char ch = '\0';
        ssize_t rn = read(fd, &ch, 1u);
        close(fd);
        return (rn == 1 && ch == '1') ? 1 : 0;
    }

    return bridge_probe_net_connected_udp();
}

#ifndef DIJUN_GNSS_BRIDGE_NO_MAIN
static DijunBionicDnsProxy *g_dnsproxy = NULL;

static int bridge_dnsproxy_is_net_down(void *user)
{
    (void)user;
    int conn = bridge_probe_net_connected();
    atomic_store_explicit(&g_bridge_net_connected, conn, memory_order_relaxed);
    return conn ? 0 : 1;
}

static uint32_t bridge_get_dnsproxy_queries(void)
{
    if (!g_dnsproxy) return 0u;
    DijunDnsProxyStats st;
    dijun_bionic_dnsproxyd_get_stats(g_dnsproxy, &st);
    return (st.total_queries > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)st.total_queries;
}
#else
static uint32_t bridge_get_dnsproxy_queries(void)
{
    return 0u;
}
#endif

static void on_sig(int sig)
{
    int saved = errno;
    (void)sig;
    atomic_store_explicit(&g_stop, 1, memory_order_relaxed);
    if (g_sig_pipe[1] >= 0) {
        uint8_t b = 1u;
        ssize_t wr = write(g_sig_pipe[1], &b, 1u);
        (void)wr;
    }
    errno = saved;
}

static void drain_sig_pipe(void)
{
    if (g_sig_pipe[0] < 0) return;
    uint8_t buf[32];
    while (read(g_sig_pipe[0], buf, sizeof(buf)) > 0) {}
}

typedef struct {
    const char *sock_path;
    const char *sidecar_sock;
    const char *dnsproxyd_sock;
    const char *loc_engine_sock;
    const char *nmea_dev;
    const char *nlp_config;
    int         use_sidecar;
    int         use_dnsproxyd;
    int         dnsproxyd_explicit;
    int         allow_gps2scp_fallback;
    int         mock_mode;
    int         allow_self_uid;
    int         max_sessions;
    int         tick_ms;
    int         nlp_delay_override_ms;
} GnssBridgeCfg;

typedef struct {
    int      has_prev;
    double   prev_lat;
    double   prev_lon;
    uint64_t prev_mono_ms;
    uint32_t stable_epochs;
} DijunHwEmitGateState;

typedef struct {
    DijunGnssWireLocation loc;
    int                   has_loc;
    uint64_t              last_hw_fix_ms;
    uint64_t              last_gga_fix_ms;
    uint64_t              last_sidecar_loc_ms;
    double                last_gga_alt_m;
    int                   has_gga_alt;
    uint64_t              last_gga_alt_ms;
    double                last_gga_geoid_sep_m;
    int                   has_gga_geoid;
    uint64_t              last_gga_geoid_ms;
    uint32_t              gga_sv_used;
    uint64_t              last_gga_sv_ms;
    uint32_t              sv_used_status;
    uint32_t              hw_sv_used;
    DijunGnssWireSvItem   svs[OHOS_GNSS_MAX_SVS];
    uint32_t              sv_count;
    int16_t               used_prns[64];
    uint32_t              used_count;
    uint32_t              agps_injected_count;
    uint32_t              agps_ref_injected_cnt;
    uint32_t              hw_handoff_cnt;
    uint32_t              hw_feed_engine_cnt;
    uint32_t              nlp_emitted_count;
    uint32_t              hw_emitted_count;
    uint32_t              indoor_emit_suppressed;
    uint32_t              half_sky_suppressed;
    uint32_t              half_sky_inflated;
    uint32_t              az_quads;
    float                 max_az_gap_deg;
    int                   last_nmea_emit_allowed;
    DijunHwEmitGateState  emit_gate;
    uint32_t              cmd_start_tx;
    uint32_t              nmea_rx_lines;
    uint32_t              sv_in_view;
    float                 max_cn0;
    float                 avg_cn0;
    float                 top4_cn0;
    /* Session-scoped CN0 quality & monotonic timestamp dedicated to hw.gnssFeed gating
     * (cleared on STOP/START/DISABLE/Sidecar-disconnect without clobbering status mirror). */
    float                 feed_top4_cn0;
    float                 feed_avg_cn0;
    uint64_t              sv_cn0_mono_ms;
    uint32_t              mnl2hal_301_utc_req_cnt;
    uint32_t              mnl2hal_1_reboot_cnt;
    uint32_t              hal2mnl_501_502_cnt;
    uint32_t              agps_ip_blocked_cnt;
    uint32_t              meas_rx_cnt;
    uint32_t              meas_drop_cnt;
    uint32_t              sv_rx_cnt;
    uint32_t              sv_peak;
    uint32_t              sv_tracked_cnt;
    uint32_t              sv_tracked_peak;
    uint32_t              l5_tracked_cnt;
    uint32_t              l5_tracked_peak;
    float                 cn0_peak;
    uint32_t              meas_sv_max;
    uint32_t              gsv_sv_peak;
    uint32_t              last_sess_s;
    uint32_t              geofence_active;
    uint32_t              geofence_evt_cnt;
    uint32_t              gnss_zombie_restarts;
    int                   gsa_epoch_dirty;
    uint32_t              last_mnl_301_cnt;
    int64_t               last_emitted_boot_ns;
} NmeaState;

static uint64_t monotonic_ms(void)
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

static int64_t monotonic_ns(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    }
#endif
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

/* Defense-in-depth CLOCK_BOOTTIME clamp for all EVT_LOCATION frames forwarded to locationhub.
 * Clamps normal pipeline lag (<= 5s) into [now_ns - 500us, now_ns] with strict monotonicity,
 * and strictly REJECTS seriously stale PVT (> 5s old or negative) instead of laundering to now_ns. */
#define DIJUN_GNSS_BRIDGE_BOOT_TS_MAX_LAG_NS   500000LL       /* 0.5 ms */
#define DIJUN_GNSS_BRIDGE_BOOT_TS_MAX_STALE_NS 5000000000LL   /* 5 s */

static int bridge_clamp_loc_boot_ns(int64_t raw_boot_ns,
                                    int64_t now_ns,
                                    int64_t *last_emitted_ns,
                                    int64_t *out_boot_ns,
                                    int64_t *out_age_ms)
{
    if (out_age_ms) *out_age_ms = 0LL;
    if (raw_boot_ns < 0LL) {
        return -1;
    }
    int64_t ts = now_ns;
    if (raw_boot_ns > 0LL) {
        if (now_ns >= raw_boot_ns) {
            int64_t age_ns = now_ns - raw_boot_ns;
            if (out_age_ms) *out_age_ms = age_ns / 1000000LL;
            if (age_ns > DIJUN_GNSS_BRIDGE_BOOT_TS_MAX_STALE_NS) {
                return -1;
            }
            if (age_ns <= DIJUN_GNSS_BRIDGE_BOOT_TS_MAX_LAG_NS) {
                ts = raw_boot_ns;
            }
        }
    }
    if (last_emitted_ns != NULL) {
        if (*last_emitted_ns > 0LL && ts <= *last_emitted_ns) {
            ts = (*last_emitted_ns < INT64_MAX) ? (*last_emitted_ns + 1LL) : *last_emitted_ns;
        }
        *last_emitted_ns = ts;
    }
    if (out_boot_ns) *out_boot_ns = ts;
    return 0;
}

static int64_t realtime_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 1763942400000LL;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static int bridge_path_has_dotdot(const char *p)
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

static void bridge_log(const char *fmt, ...)
{
    if (g_bridge_log_bytes >= GNSS_BRIDGE_LOG_MAX_BYTES) return;
    const char *path = getenv("DIJUN_GNSS_BRIDGE_LOG");
    if (!path || !path[0] || bridge_path_has_dotdot(path)) {
        path = "/data/vendor/gnss/gnss_bridge_dijun.log";
    }
    char buf[512];
    uint64_t ms = monotonic_ms();
    int pfx = snprintf(buf, sizeof(buf), "[%llu.%03llu] vdi-build=%s ",
                       (unsigned long long)(ms / 1000ULL),
                       (unsigned long long)(ms % 1000ULL),
                       GNSS_BRIDGE_BUILD_ID);
    if (pfx < 0 || (size_t)pfx >= sizeof(buf) - 2U) return;

    size_t body_cap = sizeof(buf) - (size_t)pfx - 1U; /* reserve 1 byte for trailing '\n' */
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + pfx, body_cap, fmt, ap);
    va_end(ap);
    if (n < 0) return;

    size_t body_len = ((size_t)n >= body_cap) ? (body_cap - 1U) : (size_t)n;
    size_t len = (size_t)pfx + body_len;
    if (len == 0U || buf[len - 1U] != '\n') buf[len++] = '\n';
    buf[len] = '\0';

    int flags = O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | (g_bridge_log_inited ? O_APPEND : O_TRUNC);
    int fd = open(path, flags, 0644);
    if (fd >= 0) {
        g_bridge_log_inited = 1;
        ssize_t wn = write(fd, buf, len);
        if (wn > 0) g_bridge_log_bytes += (size_t)wn;
        close(fd);
    }
}

/* Optional runtime-dlopen'd HiLog warning milestone logger (b000039 Track E3, b000040 Q6).
 * Keeps DT_NEEDED == ["libc.so"] on OHOS musl and strictly emits zero PII (no lat/lon).
 * Real dijun 130 SP10 system_b ABI check:
 *   - HiLogPrint (libhilog.so):   (int type, int level, uint32_t domain, const char *tag, const char *fmt, ...)
 *   - OH_LOG_Print (libhilog_ndk.z.so): identical 5-fixed + variadic signature forwarding to HiLogPrintArgs
 *   - Candidate order honors chipset-pub-sdk/libhilog.z.so -> libhilog.z.so -> ndk/libhilog_ndk.z.so
 *     -> libhilog_ndk.z.so -> libhilog.so, with verified dijun 130 SP10 absolute fallbacks at tail. */
typedef int (*dijun_gnss_hilog_fn_t)(int type, int level, unsigned int domain,
                                     const char *tag, const char *fmt, ...);
typedef void *(*dijun_gnss_dlopen_fn_t)(const char *path, int flags);
typedef void *(*dijun_gnss_dlsym_fn_t)(void *handle, const char *sym);
typedef int (*dijun_gnss_dlclose_fn_t)(void *handle);

typedef struct {
    const char *path;
    const char *src_name;
    int         try_core_first; /* 1: try HiLogPrint (LOG_CORE=3) then OH_LOG_Print (LOG_APP=0); 0: OH_LOG_Print only */
    int         try_app_fallback;
} DijunHilogCand;

static const DijunHilogCand k_gnss_hilog_cands[] = {
    { "/system/lib64/chipset-pub-sdk/libhilog.z.so", "chipset_hilog_z",   1, 1 },
    { "libhilog.z.so",                               "hilog_z",           1, 1 },
    { "/system/lib64/ndk/libhilog_ndk.z.so",         "ndk_hilog_z_abs",   0, 1 },
    { "libhilog_ndk.z.so",                           "ndk_hilog_z",       0, 1 },
    { "libhilog.so",                                 "hilog_so",          1, 0 },
    { "/system/lib64/chipset-pub-sdk/libhilog.so",   "chipset_hilog_so",  1, 0 },
    { "/system/lib64/platformsdk/libhilog.so",       "platform_hilog_so", 1, 0 },
};

static pthread_once_t        g_gnss_hilog_once = PTHREAD_ONCE_INIT;
static dijun_gnss_hilog_fn_t g_gnss_hilog_fn = NULL;
static int                   g_gnss_hilog_bound = 0;
static int                   g_gnss_hilog_type = -1;
static const char           *g_gnss_hilog_src = "none";
#ifdef DIJUN_GNSS_BRIDGE_NO_MAIN
static dijun_gnss_hilog_fn_t g_gnss_hilog_test_hook = NULL;
#endif

static int bridge_bind_hilog_with_ops(dijun_gnss_dlopen_fn_t open_fn,
                                      dijun_gnss_dlsym_fn_t sym_fn,
                                      dijun_gnss_dlclose_fn_t close_fn,
                                      dijun_gnss_hilog_fn_t *out_fn,
                                      int *out_type,
                                      const char **out_src)
{
    if (out_fn) *out_fn = NULL;
    if (out_type) *out_type = -1;
    if (out_src) *out_src = "none";
    if (!open_fn || !sym_fn || !close_fn) return 0;

    const size_t n_cands = sizeof(k_gnss_hilog_cands) / sizeof(k_gnss_hilog_cands[0]);
    for (size_t i = 0u; i < n_cands; ++i) {
        const DijunHilogCand *c = &k_gnss_hilog_cands[i];
        void *h = open_fn(c->path, RTLD_LAZY | RTLD_LOCAL);
        if (h == NULL) continue;

        void *sym = NULL;
        int ltype = -1;
        if (c->try_core_first) {
            sym = sym_fn(h, "HiLogPrint");
            if (sym != NULL) ltype = 3; /* LOG_CORE */
        }
        if (sym == NULL && c->try_app_fallback) {
            sym = sym_fn(h, "OH_LOG_Print");
            if (sym != NULL) ltype = 0; /* LOG_APP */
        }
        if (sym != NULL) {
            if (out_fn) memcpy(out_fn, &sym, sizeof(*out_fn));
            if (out_type) *out_type = ltype;
            if (out_src) *out_src = c->src_name;
            return 1;
        }
        (void)close_fn(h);
    }
    return 0;
}

static void bridge_init_hilog_once(void)
{
    dijun_gnss_hilog_fn_t fn = NULL;
    int ltype = -1;
    const char *src = "none";
    int bound = bridge_bind_hilog_with_ops(dlopen, dlsym, dlclose, &fn, &ltype, &src);
    g_gnss_hilog_fn = fn;
    g_gnss_hilog_type = ltype;
    g_gnss_hilog_src = src ? src : "none";
    g_gnss_hilog_bound = bound ? 1 : 0;
}

static void bridge_ensure_hilog_init(void)
{
    (void)pthread_once(&g_gnss_hilog_once, bridge_init_hilog_once);
}

static void bridge_log_hilog_warn(const char *msg)
{
    if (!msg || !msg[0]) return;
#ifdef DIJUN_GNSS_BRIDGE_NO_MAIN
    if (g_gnss_hilog_test_hook != NULL) {
        int ht = (g_gnss_hilog_type >= 0) ? g_gnss_hilog_type : 3;
        (void)g_gnss_hilog_test_hook(ht, 5 /* LOG_WARN */,
                                     0xD002B51u, "DIJUN_GNSS", "%{public}s", msg);
        return;
    }
#endif
    bridge_ensure_hilog_init();
    if (g_gnss_hilog_fn != NULL) {
        (void)g_gnss_hilog_fn(g_gnss_hilog_type, 5 /* LOG_WARN */,
                              0xD002B51u, "DIJUN_GNSS", "%{public}s", msg);
    }
}

static void bridge_emit_milestone_warn(const char *milestone,
                                       int pos_mode,
                                       int net_connected,
                                       int32_t time_unc_ms,
                                       uint32_t sv_peak,
                                       float cn0_peak,
                                       uint32_t last_sess_s,
                                       int hw_fix_ok,
                                       int nlp_fix_ok,
                                       int epo_ready,
                                       int epo_rc,
                                       size_t epo_bytes,
                                       const char *epo_fail_stage)
{
    if (!milestone || !milestone[0]) return;
    const char *pm = (pos_mode == MTK_GPS_POSITION_MODE_STANDALONE) ? "STANDALONE" : "MS_BASED";
    const double cn0 = (isfinite(cn0_peak) && cn0_peak > 0.0f) ? (double)cn0_peak : 0.0;
    const char *estage = (epo_fail_stage && epo_fail_stage[0]) ? epo_fail_stage : "none";
    char msg[256];
    int n = snprintf(msg, sizeof(msg),
                     "MILESTONE=%s pos_mode=%s net=%d time_unc_ms=%d sv_peak=%u cn0_peak=%.1f "
                     "last_sess_s=%u hw_fix_ok=%d nlp_fix_ok=%d "
                     "epo_ready=%d epo_rc=%d epo_bytes=%zu epo_stage=%s",
                     milestone, pm, net_connected ? 1 : 0, (int)time_unc_ms,
                     sv_peak, cn0, last_sess_s, hw_fix_ok ? 1 : 0, nlp_fix_ok ? 1 : 0,
                     epo_ready ? 1 : 0, epo_rc, epo_bytes, estage);
    if (n > 0 && (size_t)n < sizeof(msg)) {
        bridge_log("%s", msg);
        bridge_log_hilog_warn(msg);
    }
}

typedef struct {
    int         sc_connected;
    int         nlp_enabled;
    uint32_t    hw_emitted;
    uint32_t    nlp_emitted;
    uint32_t    nlp_miss;
    int         last_src;
    const char *last_stage;
    const char *last_err_stage;
    uint32_t    last_aps;
    uint32_t    last_cells;
    int         curl_rc;
    int         http_code;
    const char *curl_lib;
    int         epo_rc;
    size_t      epo_bytes;
    int         epo_last_curl_rc;
    int         epo_last_http_code;
    int         epo_write_errno;
    const char *epo_fail_stage;
    uint32_t    cmd_start_tx;
    uint32_t    nmea_rx_lines;
    uint32_t    sv_in_view;
    float       max_cn0;
    float       avg_cn0;
    uint32_t    mnl2hal_301_utc_req_cnt;
    uint32_t    mnl2hal_1_reboot_cnt;
    uint32_t    hal2mnl_501_502_cnt;
    uint32_t    agps_ip_blocked_cnt;
    uint32_t    qepo_dns_queries;
    int         offline_privacy_mode;
    int         nlp_emit_hw_loc;
    uint32_t    gga_sv_used;
    const char *handoff_state;
    uint32_t    hw_sv_used;
    uint32_t    agps_ref_injected;
    int         epo_ready;
    uint32_t    hw_handoff_cnt;
    uint32_t    hw_feed_engine_cnt;
    /* b000030 Track 2B desensitized observability fields */
    uint64_t    supl_dns_ok;
    uint64_t    supl_dns_fail;
    uint64_t    supl_tcp_conn;
    uint64_t    supl_rx_bytes;
    uint64_t    supl_tx_bytes;
    uint64_t    supl_priv_blocked;
    uint32_t    epo_5files_mask;
    int         qepo_ready;
    int         qepo_bd_ready;
    int         qepo_ga_ready;
    int         mtknav_ready;
    double      qnh_hpa;
    int64_t     baro_alt_age_s;
    uint32_t    meas_rx_cnt;
    uint32_t    geofence_active;
    uint32_t    geofence_evt_cnt;
    int         pos_mode;
    int         net_connected;
    int         offline_utc_injected;
    int         last_fix_injected;
    uint32_t    sv_rx_cnt;
    uint32_t    sv_peak;
    uint32_t    sv_tracked_cnt;
    uint32_t    sv_tracked_peak;
    uint32_t    l5_tracked_cnt;
    float       cn0_peak;
    uint32_t    meas_sv_max;
    uint32_t    gsv_sv_peak;
    uint32_t    last_sess_s;
    int         screen_on;
    int32_t     time_unc_ms;
    int         hilog_bound;
    int         hilog_type;
    const char *hilog_src;
    int         hw_fix_ok;
    int         nlp_fix_ok;
    int         agnss_sap_ready;
    uint32_t    agnss_gate_defer_cnt;
    uint32_t    gnss_zombie_restarts;
    int         agnss_dev_open;
    int         agnss_open_errno;
    uint64_t    agps_ready_cnt;
    uint64_t    agnss_malformed;
    DijunAgnssMalformedDiag agnss_malf;
    uint32_t    epo_raw_mask;
    int         epo_dir_err;
    char        epo_5diag[6];
    uint32_t    indoor_emit_suppressed;
    uint32_t    half_sky_suppressed;
    uint32_t    half_sky_inflated;
    uint32_t    az_quads;
    float       max_az_gap_deg;
} GnssStatusMirror;

typedef struct {
    uint32_t mask;
    uint32_t raw_mask;
    int      dir_err;
    char     diag[6];
    int      epo_ready;
    int      qepo_ready;
    int      qepo_bd_ready;
    int      qepo_ga_ready;
    int      mtknav_ready;
    size_t   total_bytes;
    int      fresh_7d;
} DijunEpo5Probe;

static char bridge_stat_epo_candidate(int dfd, const char *name, int align72, struct stat *st_out)
{
    struct stat st;
    if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) return 'M';
        if (errno == EACCES || errno == EPERM) return 'P';
        return 'E';
    }
    if (!S_ISREG(st.st_mode)) return 'T';
    if (st.st_size <= 0) return 'Z';
    if (align72) {
        if (st.st_size < (off_t)DIJUN_NLP_EPO_RECORD_BYTES ||
            (st.st_size % (off_t)DIJUN_NLP_EPO_RECORD_BYTES) != 0) {
            return 'U';
        }
    }
    if (st_out) *st_out = st;
    return 'R';
}

static int bridge_epo_mtime_is_fresh(int utc_valid, int64_t now_s, time_t mtime)
{
    if (!utc_valid) return 1;
    int64_t mt_s = (int64_t)mtime;
    return (mt_s <= (now_s + 3600LL) && (now_s - mt_s) <= DIJUN_NLP_EPO_OFFLINE_MAX_AGE_S) ? 1 : 0;
}

static void bridge_probe_epo_5files(DijunEpo5Probe *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    memcpy(out->diag, "MMMMM", 6u);
    const char *dir = getenv("DIJUN_GNSS_EPO_DIR");
    if (!dir || !dir[0] || bridge_path_has_dotdot(dir)) {
        dir = DIJUN_GNSS_EPO_PROBE_DIR;
    }
    int dfd = open(dir, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        out->dir_err = -errno;
        memcpy(out->diag, "DDDDD", 6u);
        return;
    }

    int64_t now_utc_ms = realtime_ms();
    int utc_valid = dijun_gnss_utc_time_is_valid(now_utc_ms);
    int64_t now_s = utc_valid ? (now_utc_ms / 1000LL) : 0LL;

    /* T800 sAP mnld lifecycle (disassembly verified):
     * AP gnss_daemon writes transient staging files (EPOHAL/QEPOHAL/QEPOTMP_BD/QEPOTMP_GA/MTKNAVHAL),
     * then sAP mnld ingests them into EMI and renames them to active persistent *.DAT files
     * (EPO/QEPO/QEPO_BD/QEPO_GA/MTKNAV). Probe promoted active file first, falling back to staging. */
    static const struct {
        const char *promoted;
        const char *staging;
        uint32_t    bit;
        int         align72;
    } kFiles[5] = {
        { "EPO.DAT",     "EPOHAL.DAT",     (1u << 0), 1 },
        { "QEPO.DAT",    "QEPOHAL.DAT",    (1u << 1), 1 },
        { "QEPO_BD.DAT", "QEPOTMP_BD.DAT", (1u << 2), 1 },
        { "QEPO_GA.DAT", "QEPOTMP_GA.DAT", (1u << 3), 1 },
        { "MTKNAV.DAT",  "MTKNAVHAL.DAT",  (1u << 4), 0 },
    };
    for (int i = 0; i < 5; ++i) {
        struct stat pst, sst;
        memset(&pst, 0, sizeof(pst));
        memset(&sst, 0, sizeof(sst));
        char p_diag = bridge_stat_epo_candidate(dfd, kFiles[i].promoted, kFiles[i].align72, &pst);
        char s_diag = bridge_stat_epo_candidate(dfd, kFiles[i].staging,  kFiles[i].align72, &sst);
        if (p_diag == 'R' || s_diag == 'R') {
            const struct stat *chosen = (p_diag == 'R') ? &pst : &sst;
            out->diag[i] = 'R';
            out->mask |= kFiles[i].bit;
            size_t fsz = (size_t)chosen->st_size;
            if (SIZE_MAX - out->total_bytes >= fsz) {
                out->total_bytes += fsz;
            }
            if (bridge_epo_mtime_is_fresh(utc_valid, now_s, chosen->st_mtime) ||
                (p_diag == 'R' && s_diag == 'R' &&
                 bridge_epo_mtime_is_fresh(utc_valid, now_s, sst.st_mtime))) {
                out->fresh_7d = 1;
            }
        } else {
            out->diag[i] = (p_diag != 'M') ? p_diag : s_diag;
        }
    }
    /* Raw persistent presence bitmask (bits 0..2 backward compatible, bits 3..5 promoted QEPO):
     * bit0=EPO.DAT, bit1=MTKNAV.DAT, bit2=MTKNAV.MD5,
     * bit3=QEPO.DAT, bit4=QEPO_BD.DAT, bit5=QEPO_GA.DAT */
    static const struct {
        const char *name;
        uint32_t    bit;
    } kRawFiles[6] = {
        { "EPO.DAT",     (1u << 0) },
        { "MTKNAV.DAT",  (1u << 1) },
        { "MTKNAV.MD5",  (1u << 2) },
        { "QEPO.DAT",    (1u << 3) },
        { "QEPO_BD.DAT", (1u << 4) },
        { "QEPO_GA.DAT", (1u << 5) },
    };
    for (int i = 0; i < 6; ++i) {
        struct stat st;
        if (fstatat(dfd, kRawFiles[i].name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISREG(st.st_mode) && st.st_size > 0) {
            out->raw_mask |= kRawFiles[i].bit;
        }
    }
    close(dfd);
    out->epo_ready     = (out->mask & (1u << 0)) ? 1 : 0;
    out->qepo_ready    = (out->mask & (1u << 1)) ? 1 : 0;
    out->qepo_bd_ready = (out->mask & (1u << 2)) ? 1 : 0;
    out->qepo_ga_ready = (out->mask & (1u << 3)) ? 1 : 0;
    out->mtknav_ready  = (out->mask & (1u << 4)) ? 1 : 0;
}

static int bridge_read_small_int_file(const char *path, long *out_val)
{
    if (!path || !path[0] || !out_val) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    char *endp = NULL;
    errno = 0;
    long v = strtol(buf, &endp, 10);
    if (errno != 0 || endp == buf) return -1;
    *out_val = v;
    return 0;
}

static int bridge_drm_dpms_is_off(void)
{
    const char *dpms_path = getenv("DIJUN_GNSS_DRM_DPMS_PATH");
    if (!dpms_path || !dpms_path[0] || bridge_path_has_dotdot(dpms_path)) {
        dpms_path = "/sys/class/drm/card0-DSI-1/dpms";
    }
    int fd = open(dpms_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0;
    char buf[32];
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    size_t i = 0u;
    while (i < (size_t)n &&
           (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n')) {
        ++i;
    }
    if ((size_t)n - i >= 3u &&
        (buf[i] == 'O' || buf[i] == 'o') &&
        (buf[i + 1u] == 'f' || buf[i + 1u] == 'F') &&
        (buf[i + 2u] == 'f' || buf[i + 2u] == 'F') &&
        (buf[i + 3u] == '\0' || buf[i + 3u] == '\n' ||
         buf[i + 3u] == '\r' || buf[i + 3u] == ' ' || buf[i + 3u] == '\t')) {
        return 1;
    }
    return 0;
}

static int bridge_probe_actual_brightness_if_on(const char *bl_path)
{
    const char *env_act = getenv("DIJUN_GNSS_ACTUAL_BRIGHTNESS_PATH");
    char act_buf[DIJUN_NLP_PATH_MAX];
    const char *act_path = NULL;
    if (env_act && env_act[0] && !bridge_path_has_dotdot(env_act)) {
        act_path = env_act;
    } else if (bl_path && bl_path[0]) {
        const char *slash = strrchr(bl_path, '/');
        if (slash && strcmp(slash + 1, "brightness") == 0) {
            size_t dir_len = (size_t)(slash - bl_path);
            if (dir_len + sizeof("/actual_brightness") <= sizeof(act_buf)) {
                memcpy(act_buf, bl_path, dir_len);
                memcpy(act_buf + dir_len, "/actual_brightness", sizeof("/actual_brightness"));
                act_path = act_buf;
            }
        }
    }
    if (!act_path) return 0;
    long av = 0L;
    if (bridge_read_small_int_file(act_path, &av) != 0 || av <= 0L) {
        return 0;
    }
    /* Guard against stale actual_brightness during DRM modeset blank:
     * if card0-DSI-1/dpms explicitly reports "Off", screen is OFF. */
    if (bridge_drm_dpms_is_off()) {
        return 0;
    }
    return 1;
}

static int bridge_probe_screen_on(const char *backlight_path)
{
    long v = 0L;
    if (backlight_path && backlight_path[0] &&
        strcmp(backlight_path, DIJUN_NLP_BACKLIGHT_DEFAULT_PATH) != 0) {
        if (bridge_read_small_int_file(backlight_path, &v) == 0) {
            if (v > 0L) return 1;
            return bridge_probe_actual_brightness_if_on(backlight_path);
        }
        return -1;
    }
    static const char *const kCands[3] = {
        DIJUN_NLP_BACKLIGHT_DEFAULT_PATH,
        "/sys/class/backlight/backlight/brightness",
        "/sys/class/leds/lcd-backlight/brightness"
    };
    for (int i = 0; i < 3; ++i) {
        if (bridge_read_small_int_file(kCands[i], &v) == 0) {
            if (v > 0L) return 1;
            return bridge_probe_actual_brightness_if_on(kCands[i]);
        }
    }
    return -1;
}

/* b000030 F5: Strictly in-place O_WRONLY|O_TRUNC write (NEVER rename/unlink) so
 * bind-mount inode and gnss_daemon inotify IN_MODIFY stay permanently attached. */
static int bridge_write_screen_brightness_inplace(const char *sb_path, int screen_on)
{
    if (!sb_path || !sb_path[0] || bridge_path_has_dotdot(sb_path)) return -EINVAL;
    int fd = open(sb_path, O_WRONLY | O_TRUNC | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    const char *val = screen_on ? "255\n" : "0\n";
    size_t vlen = screen_on ? 4u : 2u;
    size_t off = 0u;
    int rc = 0;
    while (off < vlen) {
        ssize_t wn = write(fd, val + off, vlen - off);
        if (wn > 0) {
            off += (size_t)wn;
            continue;
        }
        if (wn < 0 && errno == EINTR) continue;
        rc = (wn < 0) ? -errno : -EIO;
        break;
    }
    if (close(fd) != 0 && rc == 0) rc = -errno;
    return rc;
}

static void bridge_sync_screen_brightness(const char *backlight_path)
{
    int son = bridge_probe_screen_on(backlight_path);
    if (son < 0) return;
    atomic_store_explicit(&g_screen_last_probed, son, memory_order_relaxed);
    int prev = atomic_load_explicit(&g_screen_bri_last_state, memory_order_relaxed);
    if (prev == son) return;
    const char *sb_path = getenv("DIJUN_GNSS_SCREEN_BRIGHTNESS_PATH");
    if (!sb_path || !sb_path[0] || bridge_path_has_dotdot(sb_path)) {
        sb_path = DIJUN_GNSS_SCREEN_BRI_PATH;
    }
    if (bridge_write_screen_brightness_inplace(sb_path, son) == 0) {
        atomic_store_explicit(&g_screen_bri_last_state, son, memory_order_relaxed);
    }
}

static int32_t bridge_effective_time_unc_ms(int offline_priv, int net_connected)
{
    return (offline_priv || !net_connected)
               ? DIJUN_GNSS_OFFLINE_TIME_UNC_MS
               : DIJUN_GNSS_ONLINE_TIME_UNC_MS;
}

/* b000030 F5 P0-2: Strictly 0 Hz event-driven screen change monitor.
 * Production uses NETLINK_KOBJECT_UEVENT for DRM/backlight/panel events;
 * non-/sys/ test/override paths use inotify on the parent dir matching basename
 * (handles both in-place writes and atomic rename replacements with zero timers). */
typedef struct {
    int  uevent_fd;
    int  inotify_fd;
    int  watch_fd;
    int  watch_is_dir;
    char backlight_path[DIJUN_NLP_PATH_MAX];
    char watch_name[256];
} DijunScreenMonitor;

static const char *resolve_bridge_backlight_path(const DijunNlpResolver *nlp)
{
    const char *env_bl = getenv("DIJUN_GNSS_BACKLIGHT_PATH");
    if (env_bl && env_bl[0] && !bridge_path_has_dotdot(env_bl)) {
        return env_bl;
    }
    if (nlp && nlp->cfg.backlight_path[0]) {
        return nlp->cfg.backlight_path;
    }
    return DIJUN_NLP_BACKLIGHT_DEFAULT_PATH;
}

static void screen_monitor_init_empty(DijunScreenMonitor *m)
{
    if (!m) return;
    memset(m, 0, sizeof(*m));
    m->uevent_fd  = -1;
    m->inotify_fd = -1;
    m->watch_fd   = -1;
}

static void screen_monitor_open(DijunScreenMonitor *m, const char *backlight_path)
{
    screen_monitor_init_empty(m);
    if (!m || !backlight_path || !backlight_path[0] || bridge_path_has_dotdot(backlight_path)) {
        return;
    }
    snprintf(m->backlight_path, sizeof(m->backlight_path), "%s", backlight_path);

    int is_sysfs = (strncmp(backlight_path, "/sys/", 5) == 0) ? 1 : 0;
    if (is_sysfs) {
        int ufd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                         NETLINK_KOBJECT_UEVENT);
        if (ufd >= 0) {
            struct sockaddr_nl nla;
            memset(&nla, 0, sizeof(nla));
            nla.nl_family = AF_NETLINK;
            nla.nl_pid    = 0u;
            nla.nl_groups = 1u;
            if (bind(ufd, (const struct sockaddr *)&nla, sizeof(nla)) == 0) {
                m->uevent_fd = ufd;
            } else {
                close(ufd);
            }
        }
    }

    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd >= 0) {
        if (!is_sysfs) {
            const char *slash = strrchr(backlight_path, '/');
            char dir_buf[DIJUN_NLP_PATH_MAX];
            if (slash) {
                size_t dlen = (size_t)(slash - backlight_path);
                if (dlen == 0u) {
                    snprintf(dir_buf, sizeof(dir_buf), "/");
                } else if (dlen < sizeof(dir_buf)) {
                    memcpy(dir_buf, backlight_path, dlen);
                    dir_buf[dlen] = '\0';
                } else {
                    dir_buf[0] = '\0';
                }
                snprintf(m->watch_name, sizeof(m->watch_name), "%s", slash + 1);
            } else {
                snprintf(dir_buf, sizeof(dir_buf), ".");
                snprintf(m->watch_name, sizeof(m->watch_name), "%s", backlight_path);
            }
            if (dir_buf[0] && m->watch_name[0]) {
                int wd = inotify_add_watch(ifd, dir_buf,
                                           IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB |
                                           IN_MOVED_TO | IN_CREATE);
                if (wd >= 0) {
                    m->inotify_fd   = ifd;
                    m->watch_fd     = wd;
                    m->watch_is_dir = 1;
                    return;
                }
            }
        } else {
            int wd = inotify_add_watch(ifd, backlight_path,
                                       IN_MODIFY | IN_CLOSE_WRITE | IN_ATTRIB);
            if (wd >= 0) {
                m->inotify_fd   = ifd;
                m->watch_fd     = wd;
                m->watch_is_dir = 0;
                return;
            }
        }
        close(ifd);
    }
}

static void screen_monitor_close(DijunScreenMonitor *m)
{
    if (!m) return;
    if (m->inotify_fd >= 0) {
        if (m->watch_fd >= 0) {
            (void)inotify_rm_watch(m->inotify_fd, m->watch_fd);
        }
        close(m->inotify_fd);
    }
    if (m->uevent_fd >= 0) close(m->uevent_fd);
    screen_monitor_init_empty(m);
}

static int screen_monitor_drain_uevent_ex(DijunScreenMonitor *m, short revents,
                                          ssize_t (*recv_fn)(int, void *, size_t, int))
{
    if (!m || m->uevent_fd < 0) return 0;
    if ((revents & POLLNVAL) != 0) {
        m->uevent_fd = -1;
        return 0;
    }
    int relevant = 0;
    int saw_enobufs = 0;
    int fatal_err = 0;
    char buf[2048];
    for (int iter = 0; iter < 64; ++iter) {
        ssize_t n = recv_fn
                        ? recv_fn(m->uevent_fd, buf, sizeof(buf) - 1u, MSG_DONTWAIT)
                        : recv(m->uevent_fd, buf, sizeof(buf) - 1u, MSG_DONTWAIT);
        if (n > 0) {
            for (ssize_t i = 0; i < n; ++i) {
                if (buf[i] == '\0') buf[i] = '\n';
            }
            buf[n] = '\0';
            if (strstr(buf, "SUBSYSTEM=backlight") != NULL ||
                strstr(buf, "SUBSYSTEM=drm") != NULL ||
                strstr(buf, "backlight") != NULL ||
                strstr(buf, "panel") != NULL ||
                strstr(buf, "mi_disp") != NULL) {
                relevant = 1;
            }
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        if (errno == ENOBUFS) {
            /* Netlink ring overflow: force backlight resync and keep draining to clear sk_err. */
            relevant = 1;
            saw_enobufs = 1;
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        fatal_err = 1;
        break;
    }
    if ((revents & (POLLERR | POLLHUP)) != 0 || fatal_err) {
        int so_err = 0;
        socklen_t slen = (socklen_t)sizeof(so_err);
        if (getsockopt(m->uevent_fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0) {
            if (so_err == ENOBUFS) {
                relevant = 1;
                saw_enobufs = 1;
            } else if (so_err != 0 && so_err != EAGAIN && so_err != EWOULDBLOCK) {
                fatal_err = 1;
            }
        }
        if ((revents & POLLHUP) != 0 || (fatal_err && !saw_enobufs)) {
            close(m->uevent_fd);
            m->uevent_fd = -1;
        }
    }
    return relevant;
}

static int screen_monitor_drain_uevent(DijunScreenMonitor *m, short revents)
{
    return screen_monitor_drain_uevent_ex(m, revents, NULL);
}

static int screen_monitor_drain_inotify(DijunScreenMonitor *m, short revents)
{
    if (!m || m->inotify_fd < 0) return 0;
    if ((revents & POLLNVAL) != 0) {
        m->inotify_fd = -1;
        m->watch_fd = -1;
        return 0;
    }
    int relevant = 0;
    int fatal_err = ((revents & (POLLERR | POLLHUP)) != 0) ? 1 : 0;
    uint8_t buf[2048];
    if ((revents & POLLIN) != 0) {
        for (int iter = 0; iter < 16; ++iter) {
            ssize_t n = read(m->inotify_fd, buf, sizeof(buf));
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) fatal_err = 1;
                break;
            }
            size_t off = 0u;
            while (off + sizeof(struct inotify_event) <= (size_t)n) {
                struct inotify_event ev;
                memcpy(&ev, buf + off, sizeof(ev));
                off += sizeof(ev);
                if (ev.len > 0u && off + ev.len <= (size_t)n) {
                    if (!m->watch_is_dir) {
                        relevant = 1;
                    } else {
                        const char *name = (const char *)(buf + off);
                        size_t nlen = strnlen(name, ev.len);
                        if (nlen == strlen(m->watch_name) &&
                            memcmp(name, m->watch_name, nlen) == 0) {
                            relevant = 1;
                        }
                    }
                    off += ev.len;
                } else if (!m->watch_is_dir) {
                    relevant = 1;
                } else {
                    break;
                }
            }
        }
    }
    if (fatal_err && m->inotify_fd >= 0) {
        if (m->watch_fd >= 0) {
            (void)inotify_rm_watch(m->inotify_fd, m->watch_fd);
            m->watch_fd = -1;
        }
        close(m->inotify_fd);
        m->inotify_fd = -1;
    }
    return relevant;
}

static void bridge_get_baro_qnh_paths(const char **out_baro, const char **out_qnh)
{
    if (out_baro) {
        const char *bp = getenv("DIJUN_GNSS_BARO_ALT_PATH");
        if (!bp || !bp[0] || bridge_path_has_dotdot(bp)) {
            bp = DIJUN_BARO_ALT_DEFAULT_SIDECAR_PATH;
        }
        *out_baro = bp;
    }
    if (out_qnh) {
        const char *qp = getenv("DIJUN_BARO_QNH_PATH");
        if (!qp || !qp[0] || bridge_path_has_dotdot(qp)) {
            qp = DIJUN_BARO_QNH_DEFAULT_PATH;
        }
        *out_qnh = qp;
    }
}

static int64_t bridge_monotonic_sec_raw(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec;
}

static void bridge_query_qnh_status(double *out_qnh_hpa, int64_t *out_baro_age_s)
{
    double qnh_eff = DIJUN_BARO_ISA_HPA;
    int64_t baro_age_s = -1;
    int64_t now_utc_s = (int64_t)(realtime_ms() / 1000LL);
    if (g_qnh_ctx) {
        DijunBaroQnhRecord rec;
        if (dijun_baro_qnh_ctx_get_record(g_qnh_ctx, &rec) == 0) {
            double v_acc = DIJUN_BARO_QNH_VACC_ISA_M;
            int tier = DIJUN_BARO_QNH_TIER_ISA;
            dijun_baro_qnh_effective(&rec, now_utc_s, &qnh_eff, &v_acc, &tier);
        }
    }
    const char *baro_path = NULL;
    bridge_get_baro_qnh_paths(&baro_path, NULL);
    int64_t mono_s = bridge_monotonic_sec_raw();
    DijunBaroSnapshot bsnap;
    memset(&bsnap, 0, sizeof(bsnap));
    if (baro_path && dijun_baro_read_alt_file(baro_path, mono_s, 86400LL * 365LL, &bsnap) == 0 &&
        bsnap.valid && mono_s >= bsnap.mono_s) {
        baro_age_s = mono_s - bsnap.mono_s;
    }
    if (out_qnh_hpa) *out_qnh_hpa = isfinite(qnh_eff) ? qnh_eff : DIJUN_BARO_ISA_HPA;
    if (out_baro_age_s) *out_baro_age_s = baro_age_s;
}

/* Track 3D + R3-K: Atomic, privacy-safe 0644 diagnostic status mirror readable by uid=2000 shell
 * without exposing 0770 /data/vendor/gnss. ZERO coordinates/MACs/PII, ZERO chmod/fchmod! */
static void write_gnss_status_mirror(const GnssStatusMirror *st)
{
    if (!st) return;
    const char *mpath = getenv("DIJUN_GNSS_STATUS_MIRROR");
    if (!mpath || !mpath[0]) {
        mpath = "/data/vendor/dijun/gnss_bridge.status";
    }
    if (bridge_path_has_dotdot(mpath)) return;
    const char *slash = strrchr(mpath, '/');
    char dir_path[256];
    const char *base_name = mpath;
    if (slash) {
        size_t dlen = (size_t)(slash - mpath);
        if (dlen == 0u) {
            snprintf(dir_path, sizeof(dir_path), "/");
        } else if (dlen < sizeof(dir_path)) {
            memcpy(dir_path, mpath, dlen);
            dir_path[dlen] = '\0';
        } else {
            return;
        }
        base_name = slash + 1;
    } else {
        snprintf(dir_path, sizeof(dir_path), ".");
    }
    if (!base_name[0] || base_name[0] == '.') return;
    int dfd = open(dir_path, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return;
    struct stat est;
    if (fstatat(dfd, base_name, &est, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(est.st_mode)) {
        close(dfd);
        return;
    }
    char tmp_name[128];
    int fd = -1;
    /* Process umask is fixed once to 0022 in single-threaded main() (zero multi-threaded umask race,
     * zero chmod/fchmod), so openat(..., 0644) atomically creates exact 0644 files. */
    uint64_t nonce = (uint64_t)monotonic_ns();
    for (unsigned seq = 0u; seq < 8u; ++seq) {
        int tn = snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%d.%llu.%u",
                          base_name, (int)getpid(),
                          (unsigned long long)(nonce & 0xFFFFFFFFULL), seq);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) break;
        fd = openat(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd >= 0 || errno != EEXIST) break;
    }
    if (fd < 0) {
        close(dfd);
        return;
    }
    const char *stage_s = (st->last_stage && st->last_stage[0]) ? st->last_stage : "none";
    const char *err_s = (st->last_err_stage && st->last_err_stage[0]) ? st->last_err_stage : "none";
    const char *lib_s = (st->curl_lib && st->curl_lib[0]) ? st->curl_lib : "none";
    const char *epo_stage_s = (st->epo_fail_stage && st->epo_fail_stage[0]) ? st->epo_fail_stage : "none";
    const char *ho_s = (st->handoff_state && st->handoff_state[0]) ? st->handoff_state : "idle";
    const char *hilog_src_s = (st->hilog_src && st->hilog_src[0]) ? st->hilog_src : "none";
    const char *malf_reason_s = st->agnss_malf.reason[0] ? st->agnss_malf.reason : "none";
    const char *malf_head_s = st->agnss_malf.head16_hex[0] ? st->agnss_malf.head16_hex : "-";
    const char *epo_diag_s = st->epo_5diag[0] ? st->epo_5diag : "MMMMM";
    char line[2048];
    int n = snprintf(line, sizeof(line),
                     "build=%s sc_connected=%d nlp_enabled=%d hw_emitted=%u "
                     "nlp_emitted=%u nlp_miss=%u last_src=%d last_stage=%s "
                     "last_err_stage=%s last_aps=%u last_cells=%u curl_rc=%d "
                     "http=%d lib=%s epo_rc=%d epo_bytes=%zu "
                     "cmd_start_tx=%u nmea_rx_lines=%u sv_in_view=%u "
                     "max_cn0=%.1f avg_cn0=%.1f "
                     "mnl2hal_301_utc_req_cnt=%u mnl2hal_1_reboot_cnt=%u "
                     "hal2mnl_501_502_cnt=%u agps_ip_blocked_cnt=%u "
                     "qepo_dns_queries=%u offline_privacy_mode=%d "
                     "epo_last_curl_rc=%d epo_last_http_code=%d epo_fail_stage=%s epo_write_errno=%d "
                     "t5_rev=%s nlp_emit_hw_loc=%d gga_sv_used=%u "
                     "t2_rev=%s handoff_state=%s hw_sv_used=%u agps_ref_injected=%u "
                     "epo_ready=%d hw_handoff_cnt=%u hw_feed_engine_cnt=%u "
                     "supl_dns_ok=%llu supl_dns_fail=%llu supl_tcp_conn=%llu "
                     "supl_rx_bytes=%llu supl_tx_bytes=%llu supl_priv_blocked=%llu "
                     "epo_5files_mask=%u qepo_ready=%d qepo_bd_ready=%d qepo_ga_ready=%d mtknav_ready=%d "
                     "qnh_hpa=%.2f baro_alt_age_s=%lld meas_rx_cnt=%u "
                     "geofence_active=%u geofence_evt_cnt=%u "
                     "pos_mode=%s net_connected=%d offline_utc_injected=%d last_fix_injected=%d "
                     "sv_rx_cnt=%u sv_peak=%u sv_tracked_cnt=%u sv_tracked_peak=%u l5_tracked_cnt=%u "
                     "cn0_peak=%.1f meas_sv_max=%u gsv_sv_peak=%u "
                     "last_sess_s=%u screen_on=%d time_unc_ms=%d "
                     "hilog_bound=%d hilog_type=%d hilog_src=%s "
                     "hw_fix_ok=%d nlp_fix_ok=%d "
                     "agnss_sap_ready=%d agnss_gate_defer_cnt=%u gnss_zombie_restarts=%u "
                     "agnss_dev_open=%d agnss_open_errno=%d agps_ready_cnt=%llu agnss_malformed=%llu "
                     "agnss_malf_reason=%s agnss_malf_read_n=%u agnss_malf_msg_size=%d "
                     "agnss_malf_proto=%d agnss_malf_msg_id=%d agnss_malf_pay_len=%u "
                     "agnss_malf_head16=%s epo_5diag=%s epo_raw_mask=%u epo_dir_err=%d "
                     "indoor_emit_suppressed=%u "
                     "az_quads=%u max_az_gap_deg=%.1f "
                     "half_sky_suppressed=%u half_sky_inflated=%u\n",
                     GNSS_BRIDGE_BUILD_ID, st->sc_connected ? 1 : 0, st->nlp_enabled ? 1 : 0,
                     st->hw_emitted, st->nlp_emitted, st->nlp_miss, st->last_src,
                     stage_s, err_s, st->last_aps, st->last_cells, st->curl_rc,
                     st->http_code, lib_s, st->epo_rc, st->epo_bytes,
                     st->cmd_start_tx, st->nmea_rx_lines, st->sv_in_view,
                     (double)(isfinite(st->max_cn0) ? st->max_cn0 : 0.0f),
                     (double)(isfinite(st->avg_cn0) ? st->avg_cn0 : 0.0f),
                     st->mnl2hal_301_utc_req_cnt, st->mnl2hal_1_reboot_cnt,
                     st->hal2mnl_501_502_cnt, st->agps_ip_blocked_cnt,
                     st->qepo_dns_queries, st->offline_privacy_mode ? 1 : 0,
                     st->epo_last_curl_rc, st->epo_last_http_code, epo_stage_s, st->epo_write_errno,
                     GNSS_BRIDGE_T5_REV, st->nlp_emit_hw_loc ? 1 : 0, st->gga_sv_used,
                     GNSS_BRIDGE_T2_REV, ho_s, st->hw_sv_used, st->agps_ref_injected,
                     st->epo_ready ? 1 : 0, st->hw_handoff_cnt, st->hw_feed_engine_cnt,
                     (unsigned long long)st->supl_dns_ok,
                     (unsigned long long)st->supl_dns_fail,
                     (unsigned long long)st->supl_tcp_conn,
                     (unsigned long long)st->supl_rx_bytes,
                     (unsigned long long)st->supl_tx_bytes,
                     (unsigned long long)st->supl_priv_blocked,
                     st->epo_5files_mask,
                     st->qepo_ready ? 1 : 0, st->qepo_bd_ready ? 1 : 0,
                     st->qepo_ga_ready ? 1 : 0, st->mtknav_ready ? 1 : 0,
                     isfinite(st->qnh_hpa) ? st->qnh_hpa : DIJUN_BARO_ISA_HPA,
                     (long long)st->baro_alt_age_s,
                     st->meas_rx_cnt,
                     st->geofence_active, st->geofence_evt_cnt,
                     (st->pos_mode == MTK_GPS_POSITION_MODE_STANDALONE) ? "STANDALONE" : "MS_BASED",
                     st->net_connected ? 1 : 0,
                     st->offline_utc_injected ? 1 : 0,
                     st->last_fix_injected ? 1 : 0,
                     st->sv_rx_cnt,
                     st->sv_peak,
                     st->sv_tracked_cnt,
                     st->sv_tracked_peak,
                     st->l5_tracked_cnt,
                     (double)(isfinite(st->cn0_peak) ? st->cn0_peak : 0.0f),
                     st->meas_sv_max,
                     st->gsv_sv_peak,
                     st->last_sess_s,
                     st->screen_on,
                     st->time_unc_ms,
                     st->hilog_bound ? 1 : 0,
                     st->hilog_type,
                     hilog_src_s,
                     st->hw_fix_ok ? 1 : 0,
                     st->nlp_fix_ok ? 1 : 0,
                     st->agnss_sap_ready ? 1 : 0,
                     st->agnss_gate_defer_cnt,
                     st->gnss_zombie_restarts,
                     st->agnss_dev_open ? 1 : 0,
                     st->agnss_open_errno,
                     (unsigned long long)st->agps_ready_cnt,
                     (unsigned long long)st->agnss_malformed,
                     malf_reason_s,
                     st->agnss_malf.read_n,
                     st->agnss_malf.msg_size,
                     st->agnss_malf.proto,
                     st->agnss_malf.msg_id,
                     st->agnss_malf.payload_len,
                     malf_head_s,
                     epo_diag_s,
                     st->epo_raw_mask,
                     st->epo_dir_err,
                     st->indoor_emit_suppressed,
                     st->az_quads,
                     (double)(isfinite(st->max_az_gap_deg) ? st->max_az_gap_deg : 360.0f),
                     st->half_sky_suppressed,
                     st->half_sky_inflated);
    int ok = 0;
    if (n > 0 && (size_t)n < sizeof(line)) {
        ssize_t wn = write(fd, line, (size_t)n);
        ok = (wn == (ssize_t)n);
    }
    if (close(fd) != 0) ok = 0;
    if (!ok || renameat(dfd, tmp_name, dfd, base_name) != 0) {
        (void)unlinkat(dfd, tmp_name, 0);
    }
    close(dfd);
}

static int is_sidecar_binary_cci_dev(const char *path)
{
    if (!path) return 0;
    return (strcmp(path, DIJUN_GNSS_PRIMARY_CCI_DEV) == 0 ||
            strcmp(path, DIJUN_GNSS_SECONDARY_GNSS_DEV) == 0) ? 1 : 0;
}

static const char *resolve_gnss_hw_dev_node(const GnssBridgeCfg *cfg)
{
    if (!cfg || cfg->mock_mode) return NULL;
    const char *chosen = NULL;
    const char *env_dev = getenv("DIJUN_GNSS_DEV_NODE");
    if (env_dev && env_dev[0] != '\0') {
        if (strcmp(env_dev, DIJUN_GNSS_FALLBACK_SCP_DEV) == 0 && !cfg->allow_gps2scp_fallback) {
            return NULL;
        }
        if (access(env_dev, R_OK) == 0) {
            chosen = env_dev;
        }
    }
    if (!chosen && cfg->nmea_dev && cfg->nmea_dev[0] != '\0' &&
        strcmp(cfg->nmea_dev, DIJUN_GNSS_DEFAULT_STPGPS_DEV) != 0) {
        if (strcmp(cfg->nmea_dev, DIJUN_GNSS_FALLBACK_SCP_DEV) == 0 && !cfg->allow_gps2scp_fallback) {
            return NULL;
        }
        if (access(cfg->nmea_dev, R_OK) == 0) {
            chosen = cfg->nmea_dev;
        } else {
            return NULL;
        }
    }
    /* Ordered hardware GNSS node probe on XRING O1 + T800/MT6639:
     *   1. /dev/wwanD0GCCI0 (primary T800/MT6639 binary GCCI channel -- Sidecar gnss_daemon owned)
     *   2. /dev/wwanD0GNSS  (secondary binary GNSS channel -- Sidecar gnss_daemon owned)
     *   3. /dev/gps2scp     (when explicitly enabled)
     *   4. /dev/stpgps      (ASCII NMEA fallback) */
    if (!chosen && access(DIJUN_GNSS_PRIMARY_CCI_DEV, R_OK) == 0) {
        chosen = DIJUN_GNSS_PRIMARY_CCI_DEV;
    }
    if (!chosen && access(DIJUN_GNSS_SECONDARY_GNSS_DEV, R_OK) == 0) {
        chosen = DIJUN_GNSS_SECONDARY_GNSS_DEV;
    }
    if (!chosen && cfg->allow_gps2scp_fallback && access(DIJUN_GNSS_FALLBACK_SCP_DEV, R_OK) == 0) {
        chosen = DIJUN_GNSS_FALLBACK_SCP_DEV;
    }
    if (!chosen && access(DIJUN_GNSS_DEFAULT_STPGPS_DEV, R_OK) == 0) {
        chosen = DIJUN_GNSS_DEFAULT_STPGPS_DEV;
    }
    /* Never contend with Sidecar gnss_daemon over binary MTK GCCI char devices. */
    if (chosen && cfg->use_sidecar && is_sidecar_binary_cci_dev(chosen)) {
        return NULL;
    }
    return chosen;
}

static int should_open_nmea_fallback(const GnssBridgeCfg *cfg)
{
    return resolve_gnss_hw_dev_node(cfg) != NULL ? 1 : 0;
}

static int send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    int retries = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n > 0) {
            off += (size_t)n;
            retries = 0;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && retries < 40) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int prc = poll(&pfd, 1, 20);
            if (prc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                return -EPIPE;
            }
            retries++;
            continue;
        }
        return (n == 0) ? -EPIPE : -errno;
    }
    return 0;
}

static int send_frame(int fd, uint16_t msg_type, const void *payload, uint32_t plen)
{
    DijunGnssFrameHdr hdr;
    hdr.magic       = DIJUN_GNSS_WIRE_MAGIC;
    hdr.version     = DIJUN_GNSS_WIRE_VERSION;
    hdr.msg_type    = msg_type;
    hdr.payload_len = plen;
    hdr.reserved    = 0u;
    int rc = send_all(fd, &hdr, sizeof(hdr));
    if (rc == 0 && plen > 0u && payload) {
        rc = send_all(fd, payload, plen);
    }
    return rc;
}

static int recv_exact(int fd, void *buf, size_t len, int timeout_ms)
{
    if (fd < 0) return -EBADF;
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    uint64_t deadline = monotonic_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 1);
    while (off < len) {
        uint64_t now = monotonic_ms();
        if (now >= deadline) return -ETIMEDOUT;
        uint64_t rem = deadline - now;
        int wait_ms = (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, wait_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (prc == 0) return -ETIMEDOUT;
        ssize_t r = recv(fd, p + off, len - off, 0);
        if (r == 0) return -EPIPE;
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -errno;
        }
        off += (size_t)r;
    }
    return 0;
}

static int check_peer_cred(int client_fd, int allow_self_uid)
{
    struct ucred cred;
    socklen_t clen = sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) return -errno;
    if (cred.uid == 0u ||
        cred.uid == DIJUN_UID_LOCATION_HOST ||
        cred.uid == DIJUN_UID_GPS ||
        cred.uid == DIJUN_UID_SYSTEM ||
        (allow_self_uid && cred.uid == geteuid())) {
        return 0;
    }
    return -EACCES;
}

static int connect_sidecar_nonblock(const char *path)
{
    if (!path || !*path) return -EINVAL;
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
        if (poll(&pfd, 1, 150) <= 0) {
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

static double nmea_degmin_to_deg(const char *val, char hemi)
{
    if (!val || !*val) return NAN;
    if (hemi != 'N' && hemi != 'S' && hemi != 'E' && hemi != 'W') return NAN;
    char *endp = NULL;
    double raw = strtod(val, &endp);
    if (endp == val || !isfinite(raw) || raw < 0.0 || raw > 18000.0) return NAN;
    double deg = floor(raw / 100.0);
    double mins = raw - deg * 100.0;
    if (mins < 0.0 || mins >= 60.0) return NAN;
    double res = deg + mins / 60.0;
    if (hemi == 'S' || hemi == 'W') res = -res;
    return res;
}

static int verify_nmea_checksum(const char *line)
{
    if (!line || line[0] != '$') return 0;
    const char *star = strchr(line, '*');
    if (!star || !isxdigit((unsigned char)star[1]) || !isxdigit((unsigned char)star[2])) return 0;
    uint8_t calc = 0u;
    for (const char *p = line + 1; p < star; ++p) calc ^= (uint8_t)(*p);
    unsigned int want = 0u;
    if (sscanf(star + 1, "%2x", &want) != 1) return 0;
    return ((unsigned int)calc == want) ? 1 : 0;
}

static void send_nmea_sentence(int client_fd, const char *body_without_dollar_and_star)
{
    if (client_fd < 0 || !body_without_dollar_and_star || !body_without_dollar_and_star[0]) return;
    uint8_t cs = 0u;
    for (const char *p = body_without_dollar_and_star; *p; ++p) cs ^= (uint8_t)(*p);
    char sentence[256];
    int nlen = snprintf(sentence, sizeof(sentence), "$%s*%02X\r\n",
                        body_without_dollar_and_star, (unsigned)cs);
    if (nlen <= 0 || (size_t)nlen >= sizeof(sentence)) return;

    uint8_t nbuf[sizeof(DijunGnssWireNmeaHdr) + 256u];
    DijunGnssWireNmeaHdr nh = {
        .timestamp_ms = realtime_ms(),
        .length       = (uint32_t)nlen,
        .reserved     = 0u,
    };
    memcpy(nbuf, &nh, sizeof(nh));
    memcpy(nbuf + sizeof(nh), sentence, (size_t)nlen);
    (void)send_frame(client_fd, DIJUN_GNSS_EVT_NMEA, nbuf, (uint32_t)(sizeof(nh) + (size_t)nlen));
}

static float nmea411_carrier_freq(uint8_t constellation, char sig_id)
{
    switch (constellation) {
    case OHOS_GNSS_CONSTELLATION_GPS:
        if (sig_id == '6' || sig_id == '7' || sig_id == '8') return DIJUN_GNSS_FREQ_GPS_L5_HZ;
        return DIJUN_GNSS_FREQ_GPS_L1_HZ;
    case OHOS_GNSS_CONSTELLATION_BEIDOU:
        if (sig_id == '5' || sig_id == 'B' || sig_id == 'b') return DIJUN_GNSS_FREQ_BDS_B2A_HZ;
        if (sig_id == '3') return DIJUN_GNSS_FREQ_BDS_B1C_HZ;
        return DIJUN_GNSS_FREQ_BDS_B1I_HZ;
    case OHOS_GNSS_CONSTELLATION_GALILEO:
        if (sig_id == '1' || sig_id == '2') return DIJUN_GNSS_FREQ_GAL_E5A_HZ;
        return DIJUN_GNSS_FREQ_GAL_E1_HZ;
    case OHOS_GNSS_CONSTELLATION_GLONASS:
        return DIJUN_GNSS_FREQ_GLO_G1_HZ;
    case OHOS_GNSS_CONSTELLATION_QZSS:
        if (sig_id == '6' || sig_id == '7' || sig_id == '8') return DIJUN_GNSS_FREQ_GPS_L5_HZ;
        return DIJUN_GNSS_FREQ_GPS_L1_HZ;
    default:
        return DIJUN_GNSS_FREQ_GPS_L1_HZ;
    }
}

static int split_csv(char *line, char **fields, int max_fields)
{
    int cnt = 0;
    char *p = line;
    char *star = strchr(p, '*');
    if (star) *star = '\0';
    while (cnt < max_fields) {
        fields[cnt++] = p;
        char *comma = strchr(p, ',');
        if (!comma) break;
        *comma = '\0';
        p = comma + 1;
    }
    return cnt;
}

typedef struct {
    int                   nlp_enabled;
    int                   nlp_qepo_enabled;
    int                   nlp_emit_hw_loc;
    int                   last_src;
    int                   hw_fix_ok;
    int                   nlp_fix_ok;
    int                   last_curl_rc;
    int                   last_http;
    int                   last_epo_rc;
    int                   last_epo_curl_rc;
    int                   last_epo_http_code;
    int                   last_epo_write_errno;
    int                   last_offline_priv;
    int                   net_connected;
    int                   pos_mode;
    int                   offline_utc_injected;
    int                   last_fix_injected;
    int32_t               last_time_unc_ms;
    int                   sess_active;
    uint64_t              sess_start_ms;
    int                   epo_ready;
    DijunGnssHandoffState handoff_state;
    uint32_t              last_aps;
    uint32_t              last_cells;
    size_t                last_epo_bytes;
    uint64_t              last_mirror_ms;
    char                  last_stage[32];
    char                  last_err_stage[32];
    char                  last_epo_fail_stage[16];
    char                  last_lib[48];
} SessionMirrorCtx;

static void bridge_sync_epo_from_probe(SessionMirrorCtx *mc, int nlp_qepo_enabled,
                                       const DijunEpo5Probe *ep)
{
    if (!mc || !ep) return;
    if (mc->last_offline_priv) {
        mc->epo_ready = 0;
        mc->last_epo_rc = -EPERM;
        snprintf(mc->last_epo_fail_stage, sizeof(mc->last_epo_fail_stage), "privacy_block");
        return;
    }
    if (ep->mask != 0u) {
        if (ep->total_bytes > mc->last_epo_bytes) {
            mc->last_epo_bytes = ep->total_bytes;
        }
        if (ep->fresh_7d) {
            mc->epo_ready = 1;
            if (!nlp_qepo_enabled || !mc->net_connected) {
                mc->last_epo_rc = 0;
                if (mc->last_epo_fail_stage[0] == '\0' ||
                    strcmp(mc->last_epo_fail_stage, "none") == 0 ||
                    strcmp(mc->last_epo_fail_stage, "net_offline") == 0 ||
                    strcmp(mc->last_epo_fail_stage, "stale_7d") == 0) {
                    snprintf(mc->last_epo_fail_stage, sizeof(mc->last_epo_fail_stage),
                             "%s", mc->net_connected ? "none" : "disk_cache");
                }
            }
        } else {
            if (!nlp_qepo_enabled) {
                mc->last_epo_rc = 0;
            }
            if (!mc->net_connected) {
                mc->epo_ready = 0;
                snprintf(mc->last_epo_fail_stage, sizeof(mc->last_epo_fail_stage), "stale_7d");
            }
        }
    } else if (!nlp_qepo_enabled) {
        mc->epo_ready = 0;
        if (mc->nlp_enabled) {
            mc->last_epo_rc = -ENOENT;
        }
    }
}

static void flush_session_status_mirror(SessionMirrorCtx *mc, int sc_connected,
                                        const NmeaState *ns, uint32_t nlp_miss,
                                        const char *stage_override,
                                        const char *err_override,
                                        uint64_t now_ms)
{
    if (!mc || !ns) return;
    DijunEpo5Probe ep;
    bridge_probe_epo_5files(&ep);
    bridge_sync_epo_from_probe(mc, mc->nlp_qepo_enabled, &ep);
    bridge_ensure_hilog_init();

    GnssStatusMirror sm;
    memset(&sm, 0, sizeof(sm));
    sm.sc_connected         = sc_connected ? 1 : 0;
    sm.nlp_enabled          = mc->nlp_enabled ? 1 : 0;
    sm.hw_emitted           = ns->hw_emitted_count;
    sm.nlp_emitted          = ns->nlp_emitted_count;
    sm.nlp_miss             = nlp_miss;
    sm.last_src             = mc->last_src;
    sm.last_stage           = stage_override ? stage_override : mc->last_stage;
    sm.last_err_stage       = err_override ? err_override : mc->last_err_stage;
    sm.last_aps             = mc->last_aps;
    sm.last_cells           = mc->last_cells;
    sm.curl_rc              = mc->last_curl_rc;
    sm.http_code            = mc->last_http;
    sm.curl_lib             = mc->last_lib;
    sm.epo_rc               = mc->last_epo_rc;
    sm.epo_bytes            = mc->last_epo_bytes;
    sm.epo_last_curl_rc     = mc->last_epo_curl_rc;
    sm.epo_last_http_code   = mc->last_epo_http_code;
    sm.epo_write_errno      = mc->last_epo_write_errno;
    sm.epo_fail_stage       = mc->last_epo_fail_stage;
    sm.cmd_start_tx            = ns->cmd_start_tx;
    sm.nmea_rx_lines           = ns->nmea_rx_lines;
    sm.sv_in_view              = ns->sv_in_view;
    sm.max_cn0                 = ns->max_cn0;
    sm.avg_cn0                 = ns->avg_cn0;
    sm.mnl2hal_301_utc_req_cnt = ns->mnl2hal_301_utc_req_cnt;
    sm.mnl2hal_1_reboot_cnt    = ns->mnl2hal_1_reboot_cnt;
    sm.hal2mnl_501_502_cnt     = ns->hal2mnl_501_502_cnt;
    sm.agps_ip_blocked_cnt     = ns->agps_ip_blocked_cnt;
    sm.qepo_dns_queries        = bridge_get_dnsproxy_queries();
    sm.offline_privacy_mode    = mc->last_offline_priv ? 1 : 0;
    sm.nlp_emit_hw_loc         = mc->nlp_emit_hw_loc ? 1 : 0;
    sm.gga_sv_used             = ns->gga_sv_used;
    sm.handoff_state           = handoff_state_name(mc->handoff_state);
    sm.hw_sv_used              = ns->hw_sv_used;
    sm.agps_ref_injected       = ns->agps_ref_injected_cnt;
    sm.hw_handoff_cnt          = ns->hw_handoff_cnt;
    sm.hw_feed_engine_cnt      = ns->hw_feed_engine_cnt;
    {
        DijunAgnssProxyStats pstats;
        bridge_agnss_get_stats(&pstats);
        sm.supl_dns_ok       = pstats.supl_dns_ok;
        sm.supl_dns_fail     = pstats.supl_dns_fail;
        sm.supl_tcp_conn     = pstats.supl_tcp_conn;
        sm.supl_rx_bytes     = pstats.supl_rx_bytes;
        sm.supl_tx_bytes     = pstats.supl_tx_bytes;
        sm.supl_priv_blocked = pstats.supl_priv_blocked;
        sm.agps_ready_cnt    = pstats.agps_ready_cnt;
        sm.agnss_malformed   = pstats.malformed_frames;
        bridge_agnss_get_malf_diag(&sm.agnss_malf);
    }
    bridge_agnss_get_dev_diag(&sm.agnss_dev_open, &sm.agnss_open_errno);
    {
        sm.epo_5files_mask = ep.mask;
        sm.epo_raw_mask    = ep.raw_mask;
        sm.epo_dir_err     = ep.dir_err;
        memcpy(sm.epo_5diag, ep.diag, sizeof(sm.epo_5diag));
        sm.epo_ready       = mc->epo_ready ? 1 : 0;
        sm.qepo_ready      = ep.qepo_ready;
        sm.qepo_bd_ready   = ep.qepo_bd_ready;
        sm.qepo_ga_ready   = ep.qepo_ga_ready;
        sm.mtknav_ready    = ep.mtknav_ready;
    }
    bridge_query_qnh_status(&sm.qnh_hpa, &sm.baro_alt_age_s);
    sm.meas_rx_cnt          = ns->meas_rx_cnt;
    sm.geofence_active      = ns->geofence_active;
    sm.geofence_evt_cnt     = ns->geofence_evt_cnt;
    sm.pos_mode             = mc->pos_mode;
    sm.net_connected        = mc->net_connected ? 1 : 0;
    sm.offline_utc_injected = mc->offline_utc_injected ? 1 : 0;
    sm.last_fix_injected    = mc->last_fix_injected ? 1 : 0;
    sm.sv_rx_cnt            = ns->sv_rx_cnt;
    sm.sv_peak              = ns->sv_peak;
    sm.sv_tracked_cnt       = ns->sv_tracked_cnt;
    sm.sv_tracked_peak      = ns->sv_tracked_peak;
    sm.l5_tracked_cnt       = ns->l5_tracked_cnt;
    sm.cn0_peak             = ns->cn0_peak;
    sm.meas_sv_max          = ns->meas_sv_max;
    sm.gsv_sv_peak          = ns->gsv_sv_peak;
    {
        uint32_t eff_sess_s = ns->last_sess_s;
        if (mc->sess_active && mc->sess_start_ms != 0ULL && now_ms >= mc->sess_start_ms) {
            eff_sess_s = (uint32_t)((now_ms - mc->sess_start_ms) / 1000ULL);
        }
        sm.last_sess_s = eff_sess_s;
    }
    sm.screen_on            = atomic_load_explicit(&g_screen_last_probed, memory_order_relaxed);
    sm.time_unc_ms          = mc->last_time_unc_ms;
    sm.hilog_bound          = g_gnss_hilog_bound ? 1 : 0;
    sm.hilog_type           = g_gnss_hilog_type;
    sm.hilog_src            = g_gnss_hilog_src ? g_gnss_hilog_src : "none";
    sm.hw_fix_ok            = mc->hw_fix_ok ? 1 : 0;
    sm.nlp_fix_ok           = mc->nlp_fix_ok ? 1 : 0;
    bridge_agnss_get_gate_diag(&sm.agnss_sap_ready, &sm.agnss_gate_defer_cnt);
    sm.gnss_zombie_restarts = ns->gnss_zombie_restarts;
    sm.indoor_emit_suppressed = ns->indoor_emit_suppressed;
    sm.half_sky_suppressed    = ns->half_sky_suppressed;
    sm.half_sky_inflated      = ns->half_sky_inflated;
    sm.az_quads               = ns->az_quads;
    sm.max_az_gap_deg         = isfinite(ns->max_az_gap_deg) ? ns->max_az_gap_deg : 360.0f;
    write_gnss_status_mirror(&sm);
    mc->last_mirror_ms = now_ms;
}

typedef struct {
    uint32_t az_quads;
    float    max_az_gap_deg;
    uint32_t valid_az_cnt;
    int      used_only;
} DijunSvSkyGeom;

typedef struct {
    int      valid;
    double   lat;
    double   lon;
    float    acc_m;
    uint64_t mono_ms;
} DijunIndoorAnchor;

static int bridge_sky_is_open(uint32_t az_quads, float max_az_gap_deg)
{
    return (isfinite((double)max_az_gap_deg) &&
            az_quads >= DIJUN_GNSS_SKY_OPEN_MIN_QUADS &&
            max_az_gap_deg >= 0.0f &&
            max_az_gap_deg <= DIJUN_GNSS_SKY_OPEN_MAX_GAP_DEG) ? 1 : 0;
}

static int bridge_sky_is_half(uint32_t az_quads, float max_az_gap_deg)
{
    return (!isfinite((double)max_az_gap_deg) ||
            az_quads < DIJUN_GNSS_SKY_OPEN_MIN_QUADS ||
            max_az_gap_deg < 0.0f ||
            max_az_gap_deg > DIJUN_GNSS_SKY_HALF_MAX_GAP_DEG) ? 1 : 0;
}

static void bridge_compute_sv_sky_geom(const DijunGnssWireSvItem *items,
                                       uint32_t count,
                                       DijunSvSkyGeom *out)
{
    if (!out) return;
    out->az_quads       = 0u;
    out->max_az_gap_deg = 360.0f;
    out->valid_az_cnt   = 0u;
    out->used_only      = 0;
    if (!items || count == 0u) return;

    float used_az[OHOS_GNSS_MAX_SVS];
    float all_az[OHOS_GNSS_MAX_SVS];
    uint32_t used_n = 0u;
    uint32_t all_n  = 0u;
    uint32_t lim = (count <= OHOS_GNSS_MAX_SVS) ? count : OHOS_GNSS_MAX_SVS;
    for (uint32_t i = 0u; i < lim; ++i) {
        float c = items[i].cn0;
        float e = items[i].elevation;
        float a = items[i].azimuth;
        if (!isfinite((double)c) || c < DIJUN_GNSS_SKY_MIN_CN0_DBHZ || c > 99.0f) continue;
        if (!isfinite((double)e) || e < DIJUN_GNSS_SKY_MIN_ELEV_DEG || e > 90.0f) continue;
        if (!isfinite((double)a) || a < -360.0f || a > 720.0f) continue;
        float norm = fmodf(a, 360.0f);
        if (norm < 0.0f) norm += 360.0f;
        if (norm >= 360.0f || !isfinite((double)norm)) norm = 0.0f;
        all_az[all_n++] = norm;
        if ((items[i].additional_info & OHOS_SV_INFO_USED_IN_FIX) != 0u) {
            used_az[used_n++] = norm;
        }
    }
    float *arr = (used_n > 0u) ? used_az : all_az;
    uint32_t n = (used_n > 0u) ? used_n : all_n;
    out->used_only    = (used_n > 0u) ? 1 : 0;
    out->valid_az_cnt = n;
    if (n == 0u) return;

    uint32_t qmask = 0u;
    for (uint32_t i = 0u; i < n; ++i) {
        int q = (int)(arr[i] / 90.0f);
        if (q < 0) q = 0;
        if (q > 3) q = 3;
        qmask |= (1u << (unsigned)q);
    }
    uint32_t quads = 0u;
    for (unsigned q = 0u; q < 4u; ++q) {
        if ((qmask & (1u << q)) != 0u) quads++;
    }
    out->az_quads = quads;
    if (n == 1u) {
        out->max_az_gap_deg = 360.0f;
        return;
    }
    for (uint32_t i = 1u; i < n; ++i) {
        float key = arr[i];
        uint32_t j = i;
        while (j > 0u && arr[j - 1u] > key) {
            arr[j] = arr[j - 1u];
            j--;
        }
        arr[j] = key;
    }
    float max_gap = 0.0f;
    for (uint32_t i = 0u; i + 1u < n; ++i) {
        float gap = arr[i + 1u] - arr[i];
        if (gap > max_gap) max_gap = gap;
    }
    float wrap = (360.0f - arr[n - 1u]) + arr[0];
    if (wrap > max_gap) max_gap = wrap;
    if (max_gap < 0.0f) max_gap = 0.0f;
    if (max_gap > 360.0f) max_gap = 360.0f;
    out->max_az_gap_deg = max_gap;
}

static int is_valid_bridge_lat_lon(double lat, double lon);

static void bridge_build_indoor_anchor(int has_cached, const DijunNlpFix *fix,
                                       uint64_t fix_mono_ms, uint64_t now_ms,
                                       DijunIndoorAnchor *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!has_cached || !fix || fix_mono_ms == 0ULL || now_ms < fix_mono_ms ||
        (now_ms - fix_mono_ms) > DIJUN_GNSS_HALF_SKY_ANCHOR_MAX_AGE_MS) {
        return;
    }
    if ((fix->source != DIJUN_NLP_SRC_API && fix->source != DIJUN_NLP_SRC_CACHE) ||
        !dijun_nlp_source_may_inject_agps(fix) ||
        !is_valid_bridge_lat_lon(fix->latitude, fix->longitude) ||
        !isfinite((double)fix->accuracy_m) || fix->accuracy_m <= 0.0f ||
        fix->accuracy_m > DIJUN_GNSS_HALF_SKY_ANCHOR_MAX_ACC_M) {
        return;
    }
    out->valid   = 1;
    out->lat     = fix->latitude;
    out->lon     = fix->longitude;
    out->acc_m   = fix->accuracy_m;
    out->mono_ms = fix_mono_ms;
}

static void bridge_hw_emit_gate_reset(DijunHwEmitGateState *g);
static int bridge_hw_emit_gate_eval_at(DijunHwEmitGateState *g,
                                       double lat, double lon, float hacc_m,
                                       uint32_t hw_sv_used,
                                       float top4_cn0, float avg_cn0,
                                       uint64_t cn0_mono_ms,
                                       uint32_t az_quads, float max_az_gap_deg,
                                       const DijunIndoorAnchor *indoor_anchor,
                                       uint64_t now_ms);

static void bridge_clear_feed_cn0(NmeaState *st)
{
    if (!st) return;
    st->top4_cn0       = 0.0f;
    st->feed_top4_cn0  = 0.0f;
    st->feed_avg_cn0   = 0.0f;
    st->sv_cn0_mono_ms = 0ULL;
    st->az_quads       = 0u;
    st->max_az_gap_deg = 360.0f;
    bridge_hw_emit_gate_reset(&st->emit_gate);
}

static void update_sv_cn0_stats_at(NmeaState *st, const DijunGnssWireSvItem *items,
                                   uint32_t count, uint64_t now_ms)
{
    if (!st) return;
    float max_c = 0.0f;
    double sum_c = 0.0;
    float top4[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
    uint32_t pos_cnt = 0u;
    uint32_t l5_cnt = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        float c = items[i].cn0;
        if (isfinite(c) && c > 0.0f && c <= 99.0f) {
            if (c > max_c) max_c = c;
            sum_c += (double)c;
            if (c > top4[3]) {
                top4[3] = c;
                for (int k = 3; k > 0 && top4[k] > top4[k - 1]; --k) {
                    float tmp = top4[k - 1];
                    top4[k - 1] = top4[k];
                    top4[k] = tmp;
                }
            }
            pos_cnt++;
            float f = items[i].carrier_frequency;
            if (isfinite(f) && f >= 1.15e9f && f <= 1.24e9f) {
                l5_cnt++;
            }
        }
    }
    st->max_cn0 = max_c;
    st->avg_cn0 = (pos_cnt > 0u) ? (float)(sum_c / (double)pos_cnt) : 0.0f;
    if (pos_cnt > 0u) {
        st->top4_cn0 = (pos_cnt >= 4u)
                           ? (float)(((double)top4[0] + (double)top4[1] +
                                      (double)top4[2] + (double)top4[3]) * 0.25)
                           : 0.0f;
        st->feed_top4_cn0  = st->top4_cn0;
        st->feed_avg_cn0   = st->avg_cn0;
        st->sv_cn0_mono_ms = (now_ms > 0ULL) ? now_ms : 1ULL;
        DijunSvSkyGeom geom;
        bridge_compute_sv_sky_geom(items, count, &geom);
        st->az_quads       = geom.az_quads;
        st->max_az_gap_deg = geom.max_az_gap_deg;
    } else {
        bridge_clear_feed_cn0(st);
    }
    st->sv_tracked_cnt = pos_cnt;
    if (pos_cnt > st->sv_tracked_peak) st->sv_tracked_peak = pos_cnt;
    st->l5_tracked_cnt = l5_cnt;
    if (l5_cnt > st->l5_tracked_peak) st->l5_tracked_peak = l5_cnt;
}

static void update_sv_cn0_stats(NmeaState *st, const DijunGnssWireSvItem *items, uint32_t count)
{
    update_sv_cn0_stats_at(st, items, count, monotonic_ms());
}

static bool sv_is_used(const NmeaState *st, int16_t prn)
{
    for (uint32_t i = 0; i < st->used_count; ++i) {
        if (st->used_prns[i] == prn) return true;
    }
    return false;
}

static int64_t monotonic_sec_raw(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec;
}

/* Read-only diagnostic parser for Sidecar $xxGSV sentences: extracts field 3 (total_svs)
 * strictly for observability (gsv_sv_peak) without mutating sv_in_view or emitting frames. */
static int peek_nmea_gsv_sv_in_view(const char *raw_line, uint32_t *out_total_svs)
{
    if (!raw_line || !out_total_svs) return -1;
    if (!verify_nmea_checksum(raw_line)) return -1;
    if (raw_line[0] != '$' || strlen(raw_line) < 7u) return -1;
    if (raw_line[3] != 'G' || raw_line[4] != 'S' || raw_line[5] != 'V' || raw_line[6] != ',') {
        return -1;
    }
    char copy[256];
    snprintf(copy, sizeof(copy), "%s", raw_line);
    char *f[8];
    int nf = split_csv(copy, f, 8);
    if (nf < 4 || !f[1][0] || !f[2][0] || !f[3][0]) return -1;
    char *e1 = NULL, *e2 = NULL, *e3 = NULL;
    long total_msgs = strtol(f[1], &e1, 10);
    long msg_num    = strtol(f[2], &e2, 10);
    long total_svs  = strtol(f[3], &e3, 10);
    if (e1 == f[1] || *e1 != '\0' || e2 == f[2] || *e2 != '\0' || e3 == f[3] || *e3 != '\0') {
        return -1;
    }
    if (total_msgs <= 0L || msg_num <= 0L || msg_num > total_msgs ||
        total_svs < 0L || total_svs > (long)OHOS_GNSS_MAX_SVS) {
        return -1;
    }
    *out_total_svs = (uint32_t)total_svs;
    return 0;
}

static void parse_nmea_line_ex_anchor(NmeaState *st, const char *raw_line,
                                      int nmea_client_fd, int evt_client_fd,
                                      int count_rx_line, int gga_only,
                                      const DijunIndoorAnchor *indoor_anchor)
{
    if (!verify_nmea_checksum(raw_line)) return;
    if (count_rx_line) {
        st->nmea_rx_lines++;
    }

    size_t nlen = strlen(raw_line);
    if (nmea_client_fd >= 0 && nlen > 0u && nlen < 512u) {
        uint8_t nbuf[sizeof(DijunGnssWireNmeaHdr) + 512u];
        DijunGnssWireNmeaHdr nh = {
            .timestamp_ms = realtime_ms(),
            .length       = (uint32_t)nlen,
            .reserved     = 0u,
        };
        memcpy(nbuf, &nh, sizeof(nh));
        memcpy(nbuf + sizeof(nh), raw_line, nlen);
        (void)send_frame(nmea_client_fd, DIJUN_GNSS_EVT_NMEA, nbuf, (uint32_t)(sizeof(nh) + nlen));
    }

    char copy[256];
    snprintf(copy, sizeof(copy), "%s", raw_line);
    char *f[32];
    int nf = split_csv(copy, f, 32);
    if (nf < 4 || f[0][0] != '$' || strlen(f[0]) < 6u) return;

    const char *talker = f[0] + 1;
    const char *type   = f[0] + 3;
    if (gga_only && strcmp(type, "GGA") != 0) return;

    if (strcmp(type, "GGA") == 0 && nf >= 10) {
        int fix_q = atoi(f[6]);
        int sv_used = (f[7][0] != '\0') ? atoi(f[7]) : 0;
        if (sv_used >= 0 && sv_used <= 255) {
            st->gga_sv_used = (uint32_t)sv_used;
            st->last_gga_sv_ms = monotonic_ms();
            st->hw_sv_used = (st->gga_sv_used >= st->sv_used_status)
                                 ? st->gga_sv_used
                                 : st->sv_used_status;
        }
        char *aend = NULL;
        double alt = (f[9][0] != '\0') ? strtod(f[9], &aend) : 0.0;
        int alt_ok = (f[9][0] != '\0' && aend != f[9] &&
                      isfinite(alt) && alt >= -500.0 && alt <= 100000.0);
        if (fix_q > 0 && f[2][0] && f[4][0]) {
            double lat = nmea_degmin_to_deg(f[2], f[3][0]);
            double lon = nmea_degmin_to_deg(f[4], f[5][0]);
            char *hend = NULL;
            /* Conservative HDOP fallback = 8.0 (never fake 1.0 -> 2.5m when missing/invalid). */
            float hdop = (f[8][0] != '\0') ? (float)strtod(f[8], &hend) : 8.0f;
            if (f[8][0] != '\0' && hend == f[8]) {
                hdop = 8.0f;
            }
            if (!isfinite(lat) || !isfinite(lon) ||
                lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0 ||
                (fabs(lat) < 1e-6 && fabs(lon) < 1e-6)) {
                return;
            }
            if (!isfinite(hdop) || hdop <= 0.0f || hdop > 200.0f) {
                hdop = 8.0f;
            }
            float uere = (fix_q >= 2) ? 1.8f
                       : (st->avg_cn0 >= 34.0f && st->gga_sv_used >= 10u) ? 2.2f
                       : (st->avg_cn0 >= 26.0f && st->gga_sv_used >= 6u) ? 3.5f
                       : 6.5f;
            float hacc = hdop * uere;
            float vacc = hdop * uere * 1.6f;
            if (hacc < 2.0f) hacc = 2.0f;
            if (hacc > 500.0f) hacc = 500.0f;
            if (vacc < 3.0f) vacc = 3.0f;
            if (vacc > 800.0f) vacc = 800.0f;
            if (st->gga_sv_used < 4u) {
                if (hacc < 50.0f) hacc = 50.0f;
                if (vacc < 80.0f) vacc = 80.0f;
            }
            uint64_t fix_ms = monotonic_ms();
            st->loc.latitude  = lat;
            st->loc.longitude = lon;
            st->loc.horizontal_accuracy = hacc;
            st->loc.vertical_accuracy   = vacc;
            st->loc.field_flags |= OHOS_LOC_LAT_LON_VALID |
                                   OHOS_LOC_H_ACC_VALID | OHOS_LOC_V_ACC_VALID;
            st->gsa_epoch_dirty = 1;
            if (alt_ok) {
                st->loc.altitude = alt;
                st->loc.field_flags |= OHOS_LOC_ALTITUDE_VALID;
                st->last_gga_alt_m = alt;
                st->has_gga_alt = 1;
                st->last_gga_alt_ms = fix_ms;
            } else {
                st->loc.altitude = 0.0;
                st->loc.field_flags &= ~OHOS_LOC_ALTITUDE_VALID;
            }
            if (nf >= 12 && f[11][0] != '\0') {
                char *gend = NULL;
                double geoid = strtod(f[11], &gend);
                if (gend != f[11] && *gend == '\0' && isfinite(geoid) &&
                    geoid >= DIJUN_BARO_QNH_MIN_GEOID_SEP_M &&
                    geoid <= DIJUN_BARO_QNH_MAX_GEOID_SEP_M) {
                    st->last_gga_geoid_sep_m = geoid;
                    st->has_gga_geoid = 1;
                    st->last_gga_geoid_ms = fix_ms;
                }
            }
            int64_t nmea_boot_ns = 0LL;
            int64_t cand_last_boot_ns = st->last_emitted_boot_ns;
            st->loc.time_for_fix     = realtime_ms();
            (void)bridge_clamp_loc_boot_ns(0LL, monotonic_ns(),
                                           &cand_last_boot_ns,
                                           &nmea_boot_ns, NULL);
            st->loc.time_since_boot  = nmea_boot_ns;
            st->loc.time_uncertainty = 1000000ULL;
            st->has_loc                = 1;
            st->last_gga_fix_ms        = fix_ms;
            st->last_nmea_emit_allowed = 0;
            if (evt_client_fd >= 0) {
                int nmea_emit = bridge_hw_emit_gate_eval_at(
                    &st->emit_gate,
                    st->loc.latitude, st->loc.longitude,
                    st->loc.horizontal_accuracy,
                    st->hw_sv_used, st->feed_top4_cn0, st->feed_avg_cn0,
                    st->sv_cn0_mono_ms, st->az_quads, st->max_az_gap_deg,
                    indoor_anchor, fix_ms);
                st->last_nmea_emit_allowed = nmea_emit;
                if (nmea_emit == DIJUN_GNSS_EMIT_ALLOW) {
                    st->last_emitted_boot_ns = cand_last_boot_ns;
                    st->last_hw_fix_ms = fix_ms;
                    st->hw_emitted_count++;
                    if (st->hw_emitted_count == 1u || (st->hw_emitted_count % 30u) == 0u) {
                        bridge_log("hw-fix-nmea#%u talker=%c%c sv_used=%u hdop=%.2f uere=%.1f acc=%.1fm alt_valid=%u",
                                   st->hw_emitted_count, talker[0], talker[1], st->gga_sv_used,
                                   (double)hdop, (double)uere, (double)st->loc.horizontal_accuracy,
                                   (unsigned)((st->loc.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u ? 1u : 0u));
                    }
                    (void)send_frame(evt_client_fd, DIJUN_GNSS_EVT_LOCATION, &st->loc, sizeof(st->loc));
                } else if (nmea_emit == DIJUN_GNSS_EMIT_HALF_SKY_INFLATED) {
                    if (st->loc.horizontal_accuracy < DIJUN_GNSS_HALF_SKY_MIN_HACC_M) {
                        st->loc.horizontal_accuracy = DIJUN_GNSS_HALF_SKY_MIN_HACC_M;
                        st->loc.field_flags |= OHOS_LOC_H_ACC_VALID;
                    }
                    st->last_emitted_boot_ns = cand_last_boot_ns;
                    st->hw_emitted_count++;
                    st->half_sky_inflated++;
                    if (st->half_sky_inflated <= 3u || (st->half_sky_inflated % 30u) == 0u) {
                        bridge_log("hw-fix-nmea-half-sky-inflated#%u az_quads=%u max_gap=%.1f acc=%.1fm",
                                   st->half_sky_inflated, st->az_quads,
                                   (double)(isfinite(st->max_az_gap_deg) ? st->max_az_gap_deg : 360.0f),
                                   (double)st->loc.horizontal_accuracy);
                    }
                    (void)send_frame(evt_client_fd, DIJUN_GNSS_EVT_LOCATION, &st->loc, sizeof(st->loc));
                } else {
                    st->indoor_emit_suppressed++;
                    if (nmea_emit == DIJUN_GNSS_EMIT_DROP_HALF_SKY) {
                        st->half_sky_suppressed++;
                    }
                    if (st->indoor_emit_suppressed <= 3u || (st->indoor_emit_suppressed % 30u) == 0u) {
                        long long age_ms = (st->sv_cn0_mono_ms > 0ULL && fix_ms >= st->sv_cn0_mono_ms)
                                               ? (long long)(fix_ms - st->sv_cn0_mono_ms)
                                               : -1LL;
                        bridge_log("hw-fix-nmea-indoor-suppressed#%u half_sky=%u sv_used=%u top4=%.1f avg=%.1f az_quads=%u max_gap=%.1f acc=%.1fm cn0_age_ms=%lld",
                                   st->indoor_emit_suppressed,
                                   (nmea_emit == DIJUN_GNSS_EMIT_DROP_HALF_SKY) ? 1u : 0u,
                                   st->hw_sv_used,
                                   (double)(isfinite(st->feed_top4_cn0) ? st->feed_top4_cn0 : 0.0f),
                                   (double)(isfinite(st->feed_avg_cn0) ? st->feed_avg_cn0 : 0.0f),
                                   st->az_quads,
                                   (double)(isfinite(st->max_az_gap_deg) ? st->max_az_gap_deg : 360.0f),
                                   (double)(isfinite(st->loc.horizontal_accuracy) ? st->loc.horizontal_accuracy : 0.0f),
                                   age_ms);
                    }
                }
            }
        }
    } else if (strcmp(type, "RMC") == 0 && nf >= 9) {
        if (f[2][0] == 'A' && f[3][0] && f[5][0]) {
            double lat = nmea_degmin_to_deg(f[3], f[4][0]);
            double lon = nmea_degmin_to_deg(f[5], f[6][0]);
            if (!isfinite(lat) || !isfinite(lon) ||
                lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0 ||
                (fabs(lat) < 1e-6 && fabs(lon) < 1e-6)) {
                return;
            }
            float spd = f[7][0] ? (float)(strtod(f[7], NULL) * 0.514444) : 0.0f;
            float brg = f[8][0] ? (float)strtod(f[8], NULL) : 0.0f;
            /* RMC only enriches speed/bearing; NEVER refreshes last_hw_fix_ms or emits standalone
             * EVT_LOCATION without a validated GGA hAcc. */
            st->loc.speed     = (isfinite(spd) && spd >= 0.0f && spd <= 1000.0f) ? spd : 0.0f;
            st->loc.bearing   = (isfinite(brg) && brg >= 0.0f && brg <= 360.0f) ? brg : 0.0f;
            st->loc.speed_accuracy   = 0.3f;
            st->loc.bearing_accuracy = 2.0f;
            st->loc.field_flags |= OHOS_LOC_SPEED_VALID | OHOS_LOC_BEARING_VALID |
                                   OHOS_LOC_S_ACC_VALID | OHOS_LOC_B_ACC_VALID;
        }
    } else if (strcmp(type, "GSA") == 0 && nf >= 15) {
        if (st->gsa_epoch_dirty || st->used_count >= 64u) {
            st->used_count = 0u;
            st->gsa_epoch_dirty = 0;
        }
        for (int i = 3; i < 15 && st->used_count < 64u; ++i) {
            if (f[i][0]) {
                int16_t prn = (int16_t)atoi(f[i]);
                if (prn > 0 && !sv_is_used(st, prn)) st->used_prns[st->used_count++] = prn;
            }
        }
    } else if (strcmp(type, "GSV") == 0 && nf >= 4) {
        uint8_t cons = OHOS_GNSS_CONSTELLATION_GPS;
        if ((talker[0] == 'G' && talker[1] == 'B') || (talker[0] == 'B' && talker[1] == 'D')) {
            cons = OHOS_GNSS_CONSTELLATION_BEIDOU;
        } else if (talker[0] == 'G' && talker[1] == 'A') {
            cons = OHOS_GNSS_CONSTELLATION_GALILEO;
        } else if (talker[0] == 'G' && talker[1] == 'L') {
            cons = OHOS_GNSS_CONSTELLATION_GLONASS;
        } else if (talker[0] == 'G' && talker[1] == 'Q') {
            cons = OHOS_GNSS_CONSTELLATION_QZSS;
        }

        int total_msgs = atoi(f[1]);
        int msg_num    = atoi(f[2]);
        int total_svs  = atoi(f[3]);
        if (total_msgs <= 0 || msg_num <= 0 || total_svs < 0) return;
        char sig_id = '1';
        int sv_fields_end = nf;
        if (nf > 4 && ((nf - 4) % 4) == 1) {
            sig_id = f[nf - 1][0] ? f[nf - 1][0] : '1';
            sv_fields_end = nf - 1;
        }
        float freq_hz = nmea411_carrier_freq(cons, sig_id);
        if (msg_num == 1) {
            /* Replace only prior entries for this (constellation, carrier_frequency) pair so
             * an empty constellation ($GAGSV,1,1,00) never wipes other constellations, dual-band
             * L1+L5 signals coexist, and repeated 1Hz epochs do not inflate sv_in_view. */
            uint32_t keep = 0u;
            for (uint32_t k = 0u; k < st->sv_count; ++k) {
                if (st->svs[k].constellation_type == cons &&
                    fabsf(st->svs[k].carrier_frequency - freq_hz) < 1.0f) {
                    continue;
                }
                if (keep != k) {
                    st->svs[keep] = st->svs[k];
                }
                keep++;
            }
            st->sv_count = keep;
        }

        for (int i = 4; i + 3 < sv_fields_end && st->sv_count < OHOS_GNSS_MAX_SVS; i += 4) {
            if (!f[i][0]) continue;
            DijunGnssWireSvItem *sv = &st->svs[st->sv_count++];
            memset(sv, 0, sizeof(*sv));
            sv->satellite_id       = (int16_t)atoi(f[i]);
            sv->constellation_type = cons;
            sv->elevation          = f[i + 1][0] ? (float)strtod(f[i + 1], NULL) : 0.0f;
            sv->azimuth            = f[i + 2][0] ? (float)strtod(f[i + 2], NULL) : 0.0f;
            sv->cn0                = f[i + 3][0] ? (float)strtod(f[i + 3], NULL) : 0.0f;
            sv->carrier_frequency  = freq_hz;
            sv->additional_info    = OHOS_SV_INFO_EPHEMERIS_EXIST | OHOS_SV_INFO_CARRIER_FREQ_EXIST;
            if (sv_is_used(st, sv->satellite_id)) {
                sv->additional_info |= OHOS_SV_INFO_USED_IN_FIX;
            }
        }
        if (msg_num >= total_msgs) {
            st->sv_in_view = st->sv_count;
            update_sv_cn0_stats(st, st->svs, st->sv_count);
            if (st->sv_count > 0u && evt_client_fd >= 0) {
                uint8_t sbuf[sizeof(DijunGnssWireSvHdr) + OHOS_GNSS_MAX_SVS * sizeof(DijunGnssWireSvItem)];
                DijunGnssWireSvHdr sh = { .count = st->sv_count, .reserved = 0u };
                size_t blen = sizeof(sh) + (size_t)st->sv_count * sizeof(DijunGnssWireSvItem);
                memcpy(sbuf, &sh, sizeof(sh));
                memcpy(sbuf + sizeof(sh), st->svs, (size_t)st->sv_count * sizeof(DijunGnssWireSvItem));
                (void)send_frame(evt_client_fd, DIJUN_GNSS_EVT_SV_STATUS, sbuf, (uint32_t)blen);
            }
        }
    }
}

static __attribute__((unused)) void parse_nmea_line_ex(NmeaState *st, const char *raw_line,
                                                       int nmea_client_fd, int evt_client_fd,
                                                       int count_rx_line, int gga_only)
{
    parse_nmea_line_ex_anchor(st, raw_line, nmea_client_fd, evt_client_fd,
                              count_rx_line, gga_only, NULL);
}

static __attribute__((unused)) void parse_nmea_line(NmeaState *st, const char *raw_line, int client_fd)
{
    parse_nmea_line_ex_anchor(st, raw_line, client_fd, client_fd, 1, 0, NULL);
}

static void emit_mock_dualband_fix(int client_fd, uint32_t seq)
{
    DijunGnssWireLocation loc;
    memset(&loc, 0, sizeof(loc));
    loc.field_flags         = 0xFFu;
    loc.latitude            = 39.904200 + (double)(seq % 5u) * 0.000010;
    loc.longitude           = 116.407400 + (double)(seq % 5u) * 0.000010;
    loc.altitude            = 48.5;
    loc.horizontal_accuracy = 1.8f;
    loc.vertical_accuracy   = 2.6f;
    loc.speed               = 1.25f;
    loc.bearing             = 90.0f;
    loc.speed_accuracy      = 0.2f;
    loc.bearing_accuracy    = 1.5f;
    loc.time_for_fix        = realtime_ms();
    loc.time_since_boot     = monotonic_ns();
    loc.time_uncertainty    = 500000ULL;
    (void)send_frame(client_fd, DIJUN_GNSS_EVT_LOCATION, &loc, sizeof(loc));

    static const DijunGnssWireSvItem kSvs[8] = {
        { 1,  OHOS_GNSS_CONSTELLATION_GPS,     0, 41.5f, 65.0f, 120.0f, DIJUN_GNSS_FREQ_GPS_L1_HZ,  0x0Du },
        { 1,  OHOS_GNSS_CONSTELLATION_GPS,     0, 43.2f, 65.0f, 120.0f, DIJUN_GNSS_FREQ_GPS_L5_HZ,  0x0Du },
        { 19, OHOS_GNSS_CONSTELLATION_BEIDOU,  0, 44.0f, 72.0f, 210.0f, DIJUN_GNSS_FREQ_BDS_B1I_HZ, 0x0Du },
        { 19, OHOS_GNSS_CONSTELLATION_BEIDOU,  0, 46.1f, 72.0f, 210.0f, DIJUN_GNSS_FREQ_BDS_B2A_HZ, 0x0Du },
        { 25, OHOS_GNSS_CONSTELLATION_BEIDOU,  0, 42.3f, 54.0f, 305.0f, DIJUN_GNSS_FREQ_BDS_B1C_HZ, 0x0Du },
        { 7,  OHOS_GNSS_CONSTELLATION_GALILEO, 0, 39.8f, 48.0f, 45.0f,  DIJUN_GNSS_FREQ_GAL_E1_HZ,  0x0Du },
        { 7,  OHOS_GNSS_CONSTELLATION_GALILEO, 0, 41.0f, 48.0f, 45.0f,  DIJUN_GNSS_FREQ_GAL_E5A_HZ, 0x0Du },
        { 12, OHOS_GNSS_CONSTELLATION_GLONASS, 0, 38.4f, 40.0f, 330.0f, DIJUN_GNSS_FREQ_GLO_G1_HZ,  0x0Du },
    };
    uint8_t sbuf[sizeof(DijunGnssWireSvHdr) + sizeof(kSvs)];
    DijunGnssWireSvHdr sh = { .count = 8u, .reserved = 0u };
    memcpy(sbuf, &sh, sizeof(sh));
    memcpy(sbuf + sizeof(sh), kSvs, sizeof(kSvs));
    (void)send_frame(client_fd, DIJUN_GNSS_EVT_SV_STATUS, sbuf, sizeof(sbuf));

    send_nmea_sentence(client_fd, "GNGGA,120000.00,3954.2520,N,11624.4440,E,1,08,0.8,48.5,M,0.0,M,,");
}

/* src_type: 0=NLP/Wi-Fi, 1=last_fix HW, 2=framework refInfo/CMD_INJECT_LOCATION */
static int bridge_sanitize_agps_loc_acc(float raw_acc_m, int src_type,
                                        uint64_t age_ms, float *out_acc_m)
{
    if (!out_acc_m || !isfinite(raw_acc_m) || raw_acc_m < 0.0f) return -EINVAL;
    float age_s = (float)age_ms / 1000.0f;
    if (age_s < 0.0f) age_s = 0.0f;
    if (src_type == 0) {
        if (raw_acc_m > DIJUN_GNSS_AGPS_LOC_MAX_ACC_M) return -ERANGE;
        float a = raw_acc_m * 2.5f + 1.5f * age_s;
        if (a < DIJUN_GNSS_AGPS_NLP_MIN_ACC_M) a = DIJUN_GNSS_AGPS_NLP_MIN_ACC_M;
        if (a > DIJUN_GNSS_AGPS_LOC_MAX_ACC_M) a = DIJUN_GNSS_AGPS_LOC_MAX_ACC_M;
        *out_acc_m = a;
        return 0;
    }
    if (src_type == 1) {
        float capped_age = (age_s > 300.0f) ? 300.0f : age_s;
        float a = raw_acc_m + 3.0f * capped_age;
        if (a < DIJUN_GNSS_LAST_FIX_INJ_MIN_ACC) a = DIJUN_GNSS_LAST_FIX_INJ_MIN_ACC;
        if (a > DIJUN_GNSS_AGPS_LOC_MAX_ACC_M) a = DIJUN_GNSS_AGPS_LOC_MAX_ACC_M;
        *out_acc_m = a;
        return 0;
    }
    if (raw_acc_m > DIJUN_GNSS_AGPS_LOC_MAX_ACC_M) return -ERANGE;
    *out_acc_m = (raw_acc_m == 0.0f) ? 150.0f : raw_acc_m;
    return 0;
}

static int emit_nlp_assisted_fix(int client_fd, int sc_fd, const DijunNlpFix *fix,
                                 int inject_agps, int emit_hw_loc, NmeaState *st)
{
    if (!fix || client_fd < 0) return 0;
    DijunGnssWireLocation loc;
    memset(&loc, 0, sizeof(loc));
    loc.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID | OHOS_LOC_V_ACC_VALID;
    if (fix->has_altitude) {
        loc.field_flags |= OHOS_LOC_ALTITUDE_VALID;
    }
    loc.latitude  = fix->latitude;
    loc.longitude = fix->longitude;
    loc.altitude  = fix->altitude;
    if (fix->source == DIJUN_NLP_SRC_IP) {
        /* P0-A: Honest city-level IP accuracy (5000..25000m); never fake 1500m. */
        loc.horizontal_accuracy = dijun_nlp_clamp_ip_accuracy(fix->accuracy_m);
    } else {
        loc.horizontal_accuracy = (fix->accuracy_m >= 8.0f) ? fix->accuracy_m : 10.0f;
    }
    loc.vertical_accuracy   = (fix->vertical_accuracy_m > 0.0f) ? fix->vertical_accuracy_m : 15.0f;
    loc.speed               = 0.0f;
    loc.bearing             = 0.0f;
    loc.speed_accuracy      = 0.5f;
    loc.bearing_accuracy    = 15.0f;
    int64_t nlp_boot_ns = 0LL;
    loc.time_for_fix        = realtime_ms();
    (void)bridge_clamp_loc_boot_ns(0LL, monotonic_ns(),
                                   (emit_hw_loc && st) ? &st->last_emitted_boot_ns : NULL,
                                   &nlp_boot_ns, NULL);
    loc.time_since_boot     = nlp_boot_ns;
    loc.time_uncertainty    = 10000000ULL;
    /* P1 / b000028 T5: NEVER emit fake $GNGGA/$GNRMC NMEA sentences, and NEVER spoof
     * hardware GNSS EVT_LOCATION when emit_hw_loc == 0 (prevents locationhub CMD_STOP at 4s). */
    if (emit_hw_loc) {
        (void)send_frame(client_fd, DIJUN_GNSS_EVT_LOCATION, &loc, sizeof(loc));
        if (st) {
            st->nlp_emitted_count++;
            if (st->nlp_emitted_count == 1u || (st->nlp_emitted_count % 15u) == 0u) {
                bridge_log("nlp-fix#%u src=%d flags=0x%02x acc=%.1fm vAcc=%.1fm has_alt=%d aps=%u cells=%u",
                           st->nlp_emitted_count, (int)fix->source, (unsigned)loc.field_flags,
                           (double)loc.horizontal_accuracy, (double)loc.vertical_accuracy,
                           fix->has_altitude, fix->matched_aps, fix->matched_cells);
            }
        }
    }

    /* P0-A hard anti-AGPS-poisoning gate: pure IP fixes MUST NEVER be injected into T800 SAP! */
    if (inject_agps && sc_fd >= 0) {
        if (dijun_nlp_source_may_inject_agps(fix)) {
            float san_acc = DIJUN_GNSS_AGPS_NLP_MIN_ACC_M;
            if (bridge_sanitize_agps_loc_acc(fix->accuracy_m, 0, 0ULL, &san_acc) == 0) {
                DijunGnssWireAgpsLoc iloc;
                memset(&iloc, 0, sizeof(iloc));
                iloc.latitude   = fix->latitude;
                iloc.longitude  = fix->longitude;
                iloc.accuracy_m = san_acc;
                return send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &iloc, sizeof(iloc));
            }
            if (st) st->agps_ip_blocked_cnt++;
        } else if (fix->source == DIJUN_NLP_SRC_IP && st) {
            st->agps_ip_blocked_cnt++;
            if (st->agps_ip_blocked_cnt <= 3u || (st->agps_ip_blocked_cnt % 15u) == 0u) {
                bridge_log("agps-inject-blocked reason=ip_source acc=%.1fm blocked=%u",
                           (double)loc.horizontal_accuracy, st->agps_ip_blocked_cnt);
            }
        }
    }
    return 0;
}

/* ============================================================================
 * b000030 Track 2B: Zero-Power Gated Circular Geofence Engine (<= 64 fences)
 * Strictly 0 Hz when active_count == 0; never opens /dev/aol_geofence.
 * ============================================================================ */
typedef enum {
    DIJUN_GF_STATE_UNKNOWN = 0,
    DIJUN_GF_STATE_OUTSIDE = 1,
    DIJUN_GF_STATE_INSIDE  = 2,
    DIJUN_GF_STATE_DWELL   = 3,
} DijunGeofenceState;

typedef struct {
    int                used;
    int                paused;
    int32_t            fence_id;
    int32_t            monitor_transitions;
    double             lat;
    double             lon;
    double             radius_m;
    DijunGeofenceState state;
    uint64_t           enter_ms;
} DijunGeofenceSlot;

typedef struct {
    DijunGeofenceSlot slots[DIJUN_GEOFENCE_MAX_COUNT];
    uint32_t          total_count;
    uint32_t          active_count;
    uint64_t          dwell_ms;
    uint64_t          eval_count;
} DijunGeofenceEngine;

static double geofence_haversine_m(double lat1, double lon1, double lat2, double lon2);

static const char *bridge_last_fix_path(void)
{
    const char *p = getenv("DIJUN_GNSS_LAST_FIX_PATH");
    if (p && p[0]) {
        return bridge_path_has_dotdot(p) ? NULL : p;
    }
    return DIJUN_GNSS_LAST_FIX_DEFAULT_PATH;
}

static int bridge_last_fix_coords_valid(double lat, double lon, double alt, float acc)
{
    if (!isfinite(lat) || !isfinite(lon) || !isfinite(alt) || !isfinite((double)acc)) return 0;
    if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) return 0;
    if (fabs(lat) < 1e-6 && fabs(lon) < 1e-6) return 0;
    if (alt < -500.0 || alt > 100000.0) return 0;
    if (acc <= 0.0f || acc > 5000.0f) return 0;
    return 1;
}

static int bridge_last_fix_save_atomic(const char *path, const DijunGnssLastFixRec *in_rec)
{
    if (!path || !path[0] || bridge_path_has_dotdot(path) || !in_rec) return -EINVAL;
    if (!dijun_gnss_utc_time_is_valid(in_rec->utc_ms) ||
        !bridge_last_fix_coords_valid(in_rec->latitude, in_rec->longitude,
                                      in_rec->altitude_m, in_rec->accuracy_m)) {
        return -EINVAL;
    }
    DijunGnssLastFixRec rec = *in_rec;
    rec.magic    = DIJUN_GNSS_LAST_FIX_MAGIC;
    rec.version  = DIJUN_GNSS_LAST_FIX_VERSION;
    rec.reserved = 0u;
    rec.crc32    = dijun_gnss_crc32(&rec, offsetof(DijunGnssLastFixRec, crc32));

    char dir[256];
    const char *base = path;
    const char *slash = strrchr(path, '/');
    if (slash) {
        size_t dlen = (size_t)(slash - path);
        if (dlen == 0u) {
            snprintf(dir, sizeof(dir), "/");
        } else if (dlen < sizeof(dir)) {
            memcpy(dir, path, dlen);
            dir[dlen] = '\0';
        } else {
            return -ENAMETOOLONG;
        }
        base = slash + 1;
    } else {
        snprintf(dir, sizeof(dir), ".");
    }
    if (!base[0] || strcmp(base, ".") == 0 || strcmp(base, "..") == 0) return -EINVAL;

    int dfd = open(dir, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -errno;
    struct stat est;
    if (fstatat(dfd, base, &est, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISREG(est.st_mode)) {
        close(dfd);
        return -EINVAL;
    }
    char tmp[128];
    int wfd = -1;
    uint64_t nonce = (uint64_t)monotonic_ns();
    for (unsigned seq = 0u; seq < 8u; ++seq) {
        int tn = snprintf(tmp, sizeof(tmp), ".%s.tmp.%d.%llu.%u",
                          base, (int)getpid(), (unsigned long long)(nonce & 0xFFFFFFFFULL), seq);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp)) break;
        wfd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (wfd >= 0 || errno != EEXIST) break;
    }
    if (wfd < 0) {
        int e = -errno;
        close(dfd);
        return e;
    }
    struct stat wst;
    if (fstat(wfd, &wst) != 0 || !S_ISREG(wst.st_mode) || (wst.st_mode & 0077) != 0) {
        close(wfd);
        (void)unlinkat(dfd, tmp, 0);
        close(dfd);
        return -EACCES;
    }
    const uint8_t *p = (const uint8_t *)&rec;
    size_t off = 0u;
    int rc = 0;
    while (off < sizeof(rec)) {
        ssize_t wn = write(wfd, p + off, sizeof(rec) - off);
        if (wn < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (wn == 0) { rc = -EIO; break; }
        off += (size_t)wn;
    }
    if (rc == 0 && fsync(wfd) != 0) rc = -errno;
    if (close(wfd) != 0 && rc == 0) rc = -errno;
    if (rc != 0 || renameat(dfd, tmp, dfd, base) != 0) {
        if (rc == 0) rc = -errno;
        (void)unlinkat(dfd, tmp, 0);
    }
    close(dfd);
    return rc;
}

static int bridge_last_fix_load_verified(const char *path, int64_t now_utc_ms,
                                         DijunGnssLastFixRec *out_rec)
{
    if (!path || !path[0] || bridge_path_has_dotdot(path) || !out_rec) return -EINVAL;
    memset(out_rec, 0, sizeof(*out_rec));
    if (!dijun_gnss_utc_time_is_valid(now_utc_ms)) return -ERANGE;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    /* Strict 0600 or 0640: reject group-write and any world permission bits. */
    if ((st.st_mode & 0037) != 0) {
        close(fd);
        return -EPERM;
    }
    if (st.st_size != (off_t)sizeof(DijunGnssLastFixRec)) {
        close(fd);
        return -EPROTO;
    }
    DijunGnssLastFixRec rec;
    uint8_t *p = (uint8_t *)&rec;
    size_t got = 0u;
    while (got < sizeof(rec)) {
        ssize_t rn = read(fd, p + got, sizeof(rec) - got);
        if (rn < 0) {
            if (errno == EINTR) continue;
            int e = -errno;
            close(fd);
            return e;
        }
        if (rn == 0) break;
        got += (size_t)rn;
    }
    close(fd);
    if (got != sizeof(rec)) return -EPROTO;
    if (rec.magic != DIJUN_GNSS_LAST_FIX_MAGIC ||
        rec.version != DIJUN_GNSS_LAST_FIX_VERSION ||
        rec.reserved != 0u) {
        return -EPROTO;
    }
    uint32_t exp_crc = dijun_gnss_crc32(&rec, offsetof(DijunGnssLastFixRec, crc32));
    if (rec.crc32 != exp_crc) return -EBADMSG;
    if (!dijun_gnss_utc_time_is_valid(rec.utc_ms)) return -ERANGE;
    if (now_utc_ms < rec.utc_ms ||
        (now_utc_ms - rec.utc_ms) > DIJUN_GNSS_LAST_FIX_MAX_AGE_MS) {
        return -ESTALE;
    }
    if (!bridge_last_fix_coords_valid(rec.latitude, rec.longitude,
                                      rec.altitude_m, rec.accuracy_m)) {
        return -ERANGE;
    }
    *out_rec = rec;
    return 0;
}

typedef struct {
    int      has_saved;
    uint64_t last_save_ms;
    double   last_lat;
    double   last_lon;
    float    last_acc_m;
} LastFixPersistState;

static void bridge_maybe_persist_last_fix(LastFixPersistState *ps, int is_mock,
                                          const DijunGnssWireLocation *loc,
                                          uint32_t sv_used, int64_t rtc_utc_ms,
                                          uint64_t now_mono_ms)
{
    if (!ps || is_mock || !loc) return;
    /* Strict 3D Fix gate: >= 4 SVs; clean accuracy <= 30m (80m only if no saved fix yet). */
    if (sv_used < 4u) return;
    if ((loc->field_flags & OHOS_LOC_ALTITUDE_VALID) == 0u) return;
    float max_acc = ps->has_saved ? DIJUN_GNSS_LAST_FIX_MAX_ACC_M : DIJUN_GNSS_LAST_FIX_INIT_ACC_M;
    if (!isfinite(loc->horizontal_accuracy) || loc->horizontal_accuracy <= 0.0f ||
        loc->horizontal_accuracy > max_acc) {
        return;
    }
    int64_t fix_utc = dijun_gnss_utc_time_is_valid(loc->time_for_fix) ? loc->time_for_fix : rtc_utc_ms;
    if (!dijun_gnss_utc_time_is_valid(fix_utc)) return;
    if (!bridge_last_fix_coords_valid(loc->latitude, loc->longitude,
                                      loc->altitude, loc->horizontal_accuracy)) {
        return;
    }
    if (ps->has_saved) {
        double moved = geofence_haversine_m(ps->last_lat, ps->last_lon,
                                            loc->latitude, loc->longitude);
        uint64_t elapsed = (now_mono_ms >= ps->last_save_ms) ? (now_mono_ms - ps->last_save_ms) : 0ULL;
        int improved = (loc->horizontal_accuracy < ps->last_acc_m * 0.7f);
        float max_ok_acc = (ps->last_acc_m * 1.5f > 15.0f) ? (ps->last_acc_m * 1.5f) : 15.0f;
        int periodic_clean = (elapsed >= DIJUN_GNSS_LAST_FIX_SAVE_GAP_MS &&
                              loc->horizontal_accuracy <= max_ok_acc);
        if (moved < DIJUN_GNSS_LAST_FIX_SAVE_MOVE_M && !improved && !periodic_clean) {
            return;
        }
        /* Protect clean fix from degraded multipath overwrite even when moved >= 20m */
        if (loc->horizontal_accuracy > max_ok_acc && !improved) {
            return;
        }
    }
    const char *path = bridge_last_fix_path();
    if (!path) return;
    DijunGnssLastFixRec rec;
    memset(&rec, 0, sizeof(rec));
    rec.flags      = DIJUN_GNSS_LAST_FIX_FLAG_3D_ALT;
    rec.utc_ms     = fix_utc;
    rec.latitude   = loc->latitude;
    rec.longitude  = loc->longitude;
    rec.altitude_m = loc->altitude;
    rec.accuracy_m = loc->horizontal_accuracy;
    rec.sv_used    = sv_used;
    if (bridge_last_fix_save_atomic(path, &rec) == 0) {
        ps->has_saved    = 1;
        ps->last_save_ms = now_mono_ms;
        ps->last_lat     = loc->latitude;
        ps->last_lon     = loc->longitude;
        ps->last_acc_m   = loc->horizontal_accuracy;
        bridge_log("last-fix-persisted acc=%.1fm sv_used=%u",
                   (double)rec.accuracy_m, sv_used);
    }
}

static int bridge_try_inject_last_fix(int sc_fd, int64_t now_utc_ms,
                                      NmeaState *nstate)
{
    if (sc_fd < 0 || !nstate) return 0;
    const char *path = bridge_last_fix_path();
    if (!path) return 0;
    DijunGnssLastFixRec rec;
    int lrc = bridge_last_fix_load_verified(path, now_utc_ms, &rec);
    if (lrc != 0) {
        if (lrc != -ENOENT) {
            bridge_log("last-fix-dropped rc=%d", lrc);
        }
        return 0;
    }
    /* Aiding ONLY: send CMD_INJECT_LOCATION to Sidecar MNL; NEVER send EVT_LOCATION to client_fd. */
    uint64_t age_ms = (now_utc_ms > rec.utc_ms) ? (uint64_t)(now_utc_ms - rec.utc_ms) : 0ULL;
    float san_acc = DIJUN_GNSS_LAST_FIX_INJ_MIN_ACC;
    (void)bridge_sanitize_agps_loc_acc(rec.accuracy_m, 1, age_ms, &san_acc);
    DijunGnssWireAgpsLoc iloc;
    memset(&iloc, 0, sizeof(iloc));
    iloc.latitude   = rec.latitude;
    iloc.longitude  = rec.longitude;
    iloc.accuracy_m = san_acc;
    if (send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &iloc, sizeof(iloc)) != 0) {
        return -EPIPE;
    }
    nstate->agps_injected_count++;
    nstate->agps_ref_injected_cnt++;
    bridge_log("last-fix-injected age_s=%lld acc=%.1fm sv_used=%u",
               (long long)((now_utc_ms - rec.utc_ms) / 1000LL),
               (double)iloc.accuracy_m, rec.sv_used);
    return 1;
}

static void geofence_engine_init(DijunGeofenceEngine *e, uint64_t dwell_ms)
{
    if (!e) return;
    memset(e, 0, sizeof(*e));
    e->dwell_ms = (dwell_ms >= 100ULL && dwell_ms <= 600000ULL)
                      ? dwell_ms
                      : DIJUN_GNSS_GEOFENCE_DEF_DWELL_MS;
}

static double geofence_haversine_m(double lat1, double lon1, double lat2, double lon2)
{
    static const double kDegToRad = 3.14159265358979323846 / 180.0;
    static const double kEarthR   = 6371000.0;
    double dlat = (lat2 - lat1) * kDegToRad;
    double dlon = (lon2 - lon1) * kDegToRad;
    double rlat1 = lat1 * kDegToRad;
    double rlat2 = lat2 * kDegToRad;
    double s1 = sin(dlat * 0.5);
    double s2 = sin(dlon * 0.5);
    double a = s1 * s1 + cos(rlat1) * cos(rlat2) * s2 * s2;
    if (a < 0.0) a = 0.0;
    if (a > 1.0) a = 1.0;
    double c = 2.0 * atan2(sqrt(a), sqrt(1.0 - a));
    return kEarthR * c;
}

static int is_valid_bridge_lat_lon(double lat, double lon);

/* Clean open-sky outdoor gate for hw.gnssFeed and L1 cache learning:
 * requires fresh SV CN0 (age <= 5000ms, non-future), hw_sv_used >= 8,
 * top4_cn0 >= 38.0 dB-Hz, avg_cn0 >= 32.0 dB-Hz, raw horizontal_accuracy <= 10.0m,
 * strictly increasing monotonic epoch cadence (0 < dt <= 5000ms), and
 * 3 consecutive epochs with adjacent horizontal jump < 5.0m. */
typedef struct {
    int      has_prev;
    double   prev_lat;
    double   prev_lon;
    uint64_t prev_mono_ms;
    uint32_t stable_epochs;
} DijunHwFeedGateState;

static void bridge_hw_feed_gate_reset(DijunHwFeedGateState *g)
{
    if (!g) return;
    g->has_prev      = 0;
    g->prev_lat      = 0.0;
    g->prev_lon      = 0.0;
    g->prev_mono_ms  = 0ULL;
    g->stable_epochs = 0u;
}

static void bridge_reset_hw_feed_session(NmeaState *st, DijunHwFeedGateState *g)
{
    bridge_clear_feed_cn0(st);
    bridge_hw_feed_gate_reset(g);
}

static void bridge_hw_emit_gate_reset(DijunHwEmitGateState *g)
{
    if (!g) return;
    g->has_prev      = 0;
    g->prev_lat      = 0.0;
    g->prev_lon      = 0.0;
    g->prev_mono_ms  = 0ULL;
    g->stable_epochs = 0u;
}

static int bridge_hw_emit_gate_eval_at(DijunHwEmitGateState *g,
                                       double lat, double lon, float hacc_m,
                                       uint32_t hw_sv_used,
                                       float top4_cn0, float avg_cn0,
                                       uint64_t cn0_mono_ms,
                                       uint32_t az_quads, float max_az_gap_deg,
                                       const DijunIndoorAnchor *indoor_anchor,
                                       uint64_t now_ms)
{
    if (!g) return DIJUN_GNSS_EMIT_DROP_INDOOR;
    if (!is_valid_bridge_lat_lon(lat, lon) ||
        now_ms == 0ULL || cn0_mono_ms == 0ULL ||
        now_ms < cn0_mono_ms ||
        (now_ms - cn0_mono_ms) > DIJUN_GNSS_EMIT_CN0_MAX_AGE_MS ||
        !isfinite((double)hacc_m) || hacc_m <= 0.0f ||
        !isfinite((double)top4_cn0) || !isfinite((double)avg_cn0)) {
        bridge_hw_emit_gate_reset(g);
        return DIJUN_GNSS_EMIT_DROP_INDOOR;
    }

    int is_open_sky = bridge_sky_is_open(az_quads, max_az_gap_deg);
    int is_half_sky = bridge_sky_is_half(az_quads, max_az_gap_deg);
    int base_ok = 0;

    /* Tier 1 (Open-sky / normal outdoor navigation): instant pass when geometry is full open sky */
    if (hw_sv_used >= DIJUN_GNSS_EMIT_OPEN_MIN_SV_USED &&
        top4_cn0 >= DIJUN_GNSS_EMIT_OPEN_MIN_TOP4_CN0 &&
        avg_cn0 >= DIJUN_GNSS_EMIT_OPEN_MIN_AVG_CN0 &&
        hacc_m <= DIJUN_GNSS_EMIT_OPEN_MAX_ACC_M) {
        if (is_open_sky) {
            g->has_prev = 1;
            g->prev_lat = lat;
            g->prev_lon = lon;
            if (now_ms > g->prev_mono_ms) {
                g->prev_mono_ms = now_ms;
            }
            g->stable_epochs = DIJUN_GNSS_EMIT_CANYON_STABLE_EPOCHS;
            return DIJUN_GNSS_EMIT_ALLOW;
        }
        if (is_half_sky) {
            bridge_hw_emit_gate_reset(g);
            base_ok = 1;
        }
    }

    /* Tier 2 (Urban canyon / tree canopy / 165..180 deg transition band): strong multi-SV geometry
     * + tight hAcc + 3 consecutive monotonic epochs with bounded kinematic jump (< 15.0m) */
    if (!base_ok &&
        hw_sv_used >= DIJUN_GNSS_EMIT_CANYON_MIN_SV_USED &&
        top4_cn0 >= DIJUN_GNSS_EMIT_CANYON_MIN_TOP4_CN0 &&
        avg_cn0 >= DIJUN_GNSS_EMIT_CANYON_MIN_AVG_CN0 &&
        hacc_m <= DIJUN_GNSS_EMIT_CANYON_MAX_ACC_M) {
        if (!g->has_prev) {
            g->has_prev      = 1;
            g->prev_lat      = lat;
            g->prev_lon      = lon;
            g->prev_mono_ms  = now_ms;
            g->stable_epochs = 1u;
            return DIJUN_GNSS_EMIT_DROP_INDOOR;
        }
        if (now_ms <= g->prev_mono_ms) {
            bridge_hw_emit_gate_reset(g);
            return DIJUN_GNSS_EMIT_DROP_INDOOR;
        }
        uint64_t dt_ms = now_ms - g->prev_mono_ms;
        double jump_m = geofence_haversine_m(g->prev_lat, g->prev_lon, lat, lon);
        if (dt_ms > DIJUN_GNSS_EMIT_CANYON_MAX_GAP_MS ||
            !isfinite(jump_m) || jump_m >= DIJUN_GNSS_EMIT_CANYON_MAX_JUMP_M) {
            g->prev_lat      = lat;
            g->prev_lon      = lon;
            g->prev_mono_ms  = now_ms;
            g->stable_epochs = 1u;
            return DIJUN_GNSS_EMIT_DROP_INDOOR;
        }
        /* Reject sub-100ms same-epoch bursts (e.g. $GNGGA + EVT_LOCATION for the same epoch)
         * from inflating stable_epochs or sliding prev_mono_ms. */
        if (dt_ms < DIJUN_GNSS_EMIT_CANYON_MIN_GAP_MS) {
            if (g->stable_epochs < DIJUN_GNSS_EMIT_CANYON_STABLE_EPOCHS) {
                return DIJUN_GNSS_EMIT_DROP_INDOOR;
            }
            base_ok = 1;
        } else {
            g->prev_lat     = lat;
            g->prev_lon     = lon;
            g->prev_mono_ms = now_ms;
            if (g->stable_epochs < DIJUN_GNSS_EMIT_CANYON_STABLE_EPOCHS) {
                g->stable_epochs++;
            }
            if (g->stable_epochs < DIJUN_GNSS_EMIT_CANYON_STABLE_EPOCHS) {
                return DIJUN_GNSS_EMIT_DROP_INDOOR;
            }
            base_ok = 1;
        }
    }

    if (!base_ok) {
        bridge_hw_emit_gate_reset(g);
        return DIJUN_GNSS_EMIT_DROP_INDOOR;
    }
    if (!is_half_sky) {
        return DIJUN_GNSS_EMIT_ALLOW;
    }
    /* Window / half-sky geometry: suppress ONLY if a high-confidence indoor Wi-Fi/NLP anchor
     * (acc_m <= 35.0m) disagrees by > max(55.0m, 1.5 * acc_m); otherwise emit with inflated
     * hAcc (>= 45.0m) and zero persistence / zero hw_feed. */
    if (indoor_anchor && indoor_anchor->valid &&
        is_valid_bridge_lat_lon(indoor_anchor->lat, indoor_anchor->lon) &&
        indoor_anchor->mono_ms > 0ULL && now_ms >= indoor_anchor->mono_ms &&
        (now_ms - indoor_anchor->mono_ms) <= DIJUN_GNSS_HALF_SKY_ANCHOR_MAX_AGE_MS &&
        isfinite((double)indoor_anchor->acc_m) && indoor_anchor->acc_m > 0.0f &&
        indoor_anchor->acc_m <= DIJUN_GNSS_HALF_SKY_ANCHOR_MAX_ACC_M) {
        double d_anchor = geofence_haversine_m(indoor_anchor->lat, indoor_anchor->lon, lat, lon);
        double suppress_thresh_m = fmax(
            DIJUN_GNSS_HALF_SKY_SUPPRESS_DIST_M,
            DIJUN_GNSS_HALF_SKY_SUPPRESS_ACC_MULT * (double)indoor_anchor->acc_m);
        if (isfinite(d_anchor) && d_anchor > suppress_thresh_m) {
            return DIJUN_GNSS_EMIT_DROP_HALF_SKY;
        }
    }
    return DIJUN_GNSS_EMIT_HALF_SKY_INFLATED;
}

/* Strict outdoor trusted quality gate for gnss_last_fix.bin persistence:
 * refuses indoor low-CN0 multipath, half-sky/missing azimuth geometry, and missing/NaN raw hAcc. */
static int bridge_last_fix_outdoor_quality_ok_at(float raw_acc_m,
                                                 uint32_t sv_used,
                                                 float top4_cn0,
                                                 float avg_cn0,
                                                 uint64_t cn0_mono_ms,
                                                 uint32_t az_quads,
                                                 float max_az_gap_deg,
                                                 uint64_t now_ms)
{
    if (now_ms == 0ULL || cn0_mono_ms == 0ULL ||
        now_ms < cn0_mono_ms ||
        (now_ms - cn0_mono_ms) > DIJUN_GNSS_EMIT_CN0_MAX_AGE_MS) {
        return 0;
    }
    if (!bridge_sky_is_open(az_quads, max_az_gap_deg)) return 0;
    if (sv_used < DIJUN_GNSS_EMIT_OPEN_MIN_SV_USED) return 0;
    if (!isfinite((double)raw_acc_m) || raw_acc_m <= 0.0f ||
        raw_acc_m > DIJUN_GNSS_LAST_FIX_MAX_ACC_M) {
        return 0;
    }
    if (!isfinite((double)top4_cn0) || top4_cn0 < DIJUN_GNSS_EMIT_OPEN_MIN_TOP4_CN0) {
        return 0;
    }
    if (!isfinite((double)avg_cn0) || avg_cn0 < DIJUN_GNSS_EMIT_OPEN_MIN_AVG_CN0) {
        return 0;
    }
    return 1;
}

static void bridge_maybe_persist_last_fix_gated(LastFixPersistState *ps, int is_mock,
                                                const DijunGnssWireLocation *loc,
                                                float raw_acc_m, uint32_t sv_used,
                                                float top4_cn0, float avg_cn0,
                                                uint64_t cn0_mono_ms,
                                                uint32_t az_quads, float max_az_gap_deg,
                                                int64_t rtc_utc_ms, uint64_t now_mono_ms)
{
    if (!bridge_last_fix_outdoor_quality_ok_at(raw_acc_m, sv_used, top4_cn0, avg_cn0,
                                               cn0_mono_ms, az_quads, max_az_gap_deg,
                                               now_mono_ms)) {
        return;
    }
    bridge_maybe_persist_last_fix(ps, is_mock, loc, sv_used, rtc_utc_ms, now_mono_ms);
}

static int bridge_hw_feed_gate_eval_at(DijunHwFeedGateState *g,
                                       double lat, double lon, float raw_acc_m,
                                       uint32_t hw_sv_used,
                                       float top4_cn0, float avg_cn0,
                                       uint64_t cn0_mono_ms,
                                       uint64_t now_ms)
{
    if (!g) return 0;
    if (now_ms == 0ULL || cn0_mono_ms == 0ULL ||
        now_ms < cn0_mono_ms ||
        (now_ms - cn0_mono_ms) > DIJUN_GNSS_HW_FEED_CN0_MAX_AGE_MS) {
        bridge_hw_feed_gate_reset(g);
        return 0;
    }
    if (!is_valid_bridge_lat_lon(lat, lon) ||
        !dijun_nlp_hw_may_learn_l1_ex(lat, lon, raw_acc_m, hw_sv_used, top4_cn0, avg_cn0)) {
        bridge_hw_feed_gate_reset(g);
        return 0;
    }
    if (!g->has_prev) {
        g->has_prev      = 1;
        g->prev_lat      = lat;
        g->prev_lon      = lon;
        g->prev_mono_ms  = now_ms;
        g->stable_epochs = 1u;
        return 0;
    }
    /* Strictly reject backward time jump or same-millisecond replay */
    if (now_ms <= g->prev_mono_ms) {
        bridge_hw_feed_gate_reset(g);
        return 0;
    }
    uint64_t dt_ms = now_ms - g->prev_mono_ms;
    double jump_m = geofence_haversine_m(g->prev_lat, g->prev_lon, lat, lon);
    g->prev_lat     = lat;
    g->prev_lon     = lon;
    g->prev_mono_ms = now_ms;
    if (dt_ms > DIJUN_GNSS_HW_FEED_MAX_GAP_MS ||
        !isfinite(jump_m) || jump_m >= DIJUN_GNSS_HW_FEED_MAX_JUMP_M) {
        g->stable_epochs = 1u;
        return 0;
    }
    if (g->stable_epochs < DIJUN_GNSS_HW_FEED_STABLE_EPOCHS) {
        g->stable_epochs++;
    }
    return (g->stable_epochs >= DIJUN_GNSS_HW_FEED_STABLE_EPOCHS) ? 1 : 0;
}

static int bridge_hw_feed_gate_eval_geom_at(DijunHwFeedGateState *g,
                                            double lat, double lon, float raw_acc_m,
                                            uint32_t hw_sv_used,
                                            float top4_cn0, float avg_cn0,
                                            uint64_t cn0_mono_ms,
                                            uint32_t az_quads, float max_az_gap_deg,
                                            uint64_t now_ms)
{
    if (!bridge_sky_is_open(az_quads, max_az_gap_deg)) {
        bridge_hw_feed_gate_reset(g);
        return 0;
    }
    return bridge_hw_feed_gate_eval_at(g, lat, lon, raw_acc_m, hw_sv_used,
                                       top4_cn0, avg_cn0, cn0_mono_ms, now_ms);
}

static int geofence_engine_add(DijunGeofenceEngine *e, int32_t fence_id,
                               double lat, double lon, double radius_m,
                               int32_t monitor_transitions)
{
    if (!e) return -EINVAL;
    if (!is_valid_bridge_lat_lon(lat, lon) ||
        !isfinite(radius_m) || radius_m <= 0.0 || radius_m > 1000000.0 ||
        ((uint32_t)monitor_transitions & DIJUN_GEOFENCE_TRANS_MASK) == 0u) {
        return -EINVAL;
    }
    int free_idx = -1;
    for (uint32_t i = 0u; i < DIJUN_GEOFENCE_MAX_COUNT; ++i) {
        if (e->slots[i].used) {
            if (e->slots[i].fence_id == fence_id) return -EEXIST;
        } else if (free_idx < 0) {
            free_idx = (int)i;
        }
    }
    if (free_idx < 0) return -ENOSPC;
    DijunGeofenceSlot *s = &e->slots[free_idx];
    memset(s, 0, sizeof(*s));
    s->used                = 1;
    s->paused              = 0;
    s->fence_id            = fence_id;
    s->monitor_transitions = monitor_transitions;
    s->lat                 = lat;
    s->lon                 = lon;
    s->radius_m            = radius_m;
    s->state               = DIJUN_GF_STATE_UNKNOWN;
    e->total_count++;
    e->active_count++;
    return 0;
}

static int geofence_engine_remove(DijunGeofenceEngine *e, int32_t fence_id)
{
    if (!e) return -EINVAL;
    for (uint32_t i = 0u; i < DIJUN_GEOFENCE_MAX_COUNT; ++i) {
        DijunGeofenceSlot *s = &e->slots[i];
        if (s->used && s->fence_id == fence_id) {
            if (!s->paused && e->active_count > 0u) e->active_count--;
            if (e->total_count > 0u) e->total_count--;
            memset(s, 0, sizeof(*s));
            return 0;
        }
    }
    return -ENOENT;
}

static int geofence_engine_pause(DijunGeofenceEngine *e, int32_t fence_id)
{
    if (!e) return -EINVAL;
    for (uint32_t i = 0u; i < DIJUN_GEOFENCE_MAX_COUNT; ++i) {
        DijunGeofenceSlot *s = &e->slots[i];
        if (s->used && s->fence_id == fence_id) {
            if (!s->paused) {
                s->paused = 1;
                if (e->active_count > 0u) e->active_count--;
            }
            return 0;
        }
    }
    return -ENOENT;
}

static int geofence_engine_resume(DijunGeofenceEngine *e, int32_t fence_id)
{
    if (!e) return -EINVAL;
    for (uint32_t i = 0u; i < DIJUN_GEOFENCE_MAX_COUNT; ++i) {
        DijunGeofenceSlot *s = &e->slots[i];
        if (s->used && s->fence_id == fence_id) {
            if (s->paused) {
                s->paused = 0;
                s->enter_ms = 0ULL;
                if (s->state == DIJUN_GF_STATE_DWELL) s->state = DIJUN_GF_STATE_INSIDE;
                e->active_count++;
            }
            return 0;
        }
    }
    return -ENOENT;
}

static uint32_t geofence_engine_eval_fix(DijunGeofenceEngine *e,
                                         double lat, double lon, float acc_m,
                                         uint64_t now_ms,
                                         DijunGnssWireGeofenceTrans *out_events,
                                         uint32_t max_events)
{
    if (!e || e->active_count == 0u || !is_valid_bridge_lat_lon(lat, lon)) {
        return 0u;
    }
    e->eval_count++;
    uint32_t emitted = 0u;
    for (uint32_t i = 0u; i < DIJUN_GEOFENCE_MAX_COUNT; ++i) {
        DijunGeofenceSlot *s = &e->slots[i];
        if (!s->used || s->paused) continue;
        double dist = geofence_haversine_m(lat, lon, s->lat, s->lon);
        double hyst = 0.1 * s->radius_m;
        if (hyst < 10.0) hyst = 10.0;
        int trans = 0;
        if (dist <= s->radius_m) {
            if (s->state == DIJUN_GF_STATE_UNKNOWN || s->state == DIJUN_GF_STATE_OUTSIDE) {
                s->state = DIJUN_GF_STATE_INSIDE;
                s->enter_ms = now_ms;
                if ((s->monitor_transitions & (int32_t)DIJUN_GEOFENCE_TRANS_ENTER) != 0) {
                    trans = (int)DIJUN_GEOFENCE_TRANS_ENTER;
                }
            } else if (s->state == DIJUN_GF_STATE_INSIDE) {
                if (s->enter_ms == 0ULL) {
                    /* Rearm dwell timer after pause/resume while remaining INSIDE. */
                    s->enter_ms = now_ms;
                } else if (now_ms >= s->enter_ms &&
                           (now_ms - s->enter_ms) >= e->dwell_ms) {
                    s->state = DIJUN_GF_STATE_DWELL;
                    if ((s->monitor_transitions & (int32_t)DIJUN_GEOFENCE_TRANS_DWELL) != 0) {
                        trans = (int)DIJUN_GEOFENCE_TRANS_DWELL;
                    }
                }
            }
        } else if (dist >= (s->radius_m + hyst)) {
            if (s->state == DIJUN_GF_STATE_INSIDE || s->state == DIJUN_GF_STATE_DWELL) {
                s->state = DIJUN_GF_STATE_OUTSIDE;
                s->enter_ms = 0ULL;
                if ((s->monitor_transitions & (int32_t)DIJUN_GEOFENCE_TRANS_EXIT) != 0) {
                    trans = (int)DIJUN_GEOFENCE_TRANS_EXIT;
                }
            } else if (s->state == DIJUN_GF_STATE_UNKNOWN) {
                s->state = DIJUN_GF_STATE_OUTSIDE;
                s->enter_ms = 0ULL;
            }
        }
        if (trans != 0 && out_events && emitted < max_events) {
            DijunGnssWireGeofenceTrans *ev = &out_events[emitted++];
            memset(ev, 0, sizeof(*ev));
            ev->fence_id     = s->fence_id;
            ev->transition   = trans;
            ev->timestamp_ms = now_ms;
            ev->distance_m   = dist;
            ev->latitude     = lat;
            ev->longitude    = lon;
            ev->accuracy_m   = isfinite(acc_m) ? acc_m : 0.0f;
            ev->reserved     = 0u;
        }
    }
    return emitted;
}

static DijunBaroQnhStatus bridge_maybe_update_qnh(DijunBaroQnhCtx *qnh_ctx,
                                                  const char *baro_path,
                                                  const DijunGnssWireLocation *hwloc,
                                                  int hw_orig_alt_valid,
                                                  double hw_orig_alt,
                                                  const char *alt_src,
                                                  const NmeaState *nstate,
                                                  uint64_t fix_mono_ms,
                                                  DijunBaroQnhUpdateInfo *out_info)
{
    if (!qnh_ctx || !hwloc || !nstate) return DIJUN_BARO_QNH_REJECT_INVALID_ARG;
    if (alt_src && strcmp(alt_src, "baro") == 0) {
        return DIJUN_BARO_QNH_REJECT_NO_MSL_ANCHOR;
    }
    int64_t mono_s = bridge_monotonic_sec_raw();
    DijunBaroSnapshot bsnap;
    memset(&bsnap, 0, sizeof(bsnap));
    if (!baro_path ||
        dijun_baro_read_alt_file(baro_path, mono_s, DIJUN_BARO_QNH_MAX_BARO_AGE_S, &bsnap) != 0 ||
        !bsnap.valid) {
        return DIJUN_BARO_QNH_REJECT_BARO_STALE;
    }
    DijunBaroQnhFix qfix;
    memset(&qfix, 0, sizeof(qfix));
    qfix.is_hw_fix     = 1;
    qfix.sv_used       = nstate->hw_sv_used;
    qfix.h_acc_m       = ((hwloc->field_flags & OHOS_LOC_H_ACC_VALID) != 0u)
                             ? (double)hwloc->horizontal_accuracy : 999.0;
    qfix.v_acc_m       = ((hwloc->field_flags & OHOS_LOC_V_ACC_VALID) != 0u)
                             ? (double)hwloc->vertical_accuracy : 999.0;
    qfix.has_speed     = ((hwloc->field_flags & OHOS_LOC_SPEED_VALID) != 0u) ? 1 : 0;
    qfix.speed_mps     = qfix.has_speed ? (double)hwloc->speed : 0.0;
    qfix.has_gga_msl   = (nstate->has_gga_alt && fix_mono_ms >= nstate->last_gga_alt_ms) ? 1 : 0;
    qfix.gga_msl_alt_m = qfix.has_gga_msl ? nstate->last_gga_alt_m : 0.0;
    qfix.gga_msl_age_ms = qfix.has_gga_msl ? (fix_mono_ms - nstate->last_gga_alt_ms) : UINT64_MAX;
    qfix.has_ellip_alt = (hw_orig_alt_valid && (!alt_src || strcmp(alt_src, "hw") == 0)) ? 1 : 0;
    qfix.ellip_alt_m   = qfix.has_ellip_alt ? hw_orig_alt : 0.0;
    qfix.has_geoid_sep = (nstate->has_gga_geoid && fix_mono_ms >= nstate->last_gga_geoid_ms) ? 1 : 0;
    qfix.geoid_sep_m   = qfix.has_geoid_sep ? nstate->last_gga_geoid_sep_m : 0.0;
    qfix.geoid_age_ms  = qfix.has_geoid_sep ? (fix_mono_ms - nstate->last_gga_geoid_ms) : UINT64_MAX;
    qfix.baro_hpa      = bsnap.hpa;
    qfix.baro_mono_s   = bsnap.mono_s;
    qfix.now_mono_s    = mono_s;
    qfix.now_utc_s     = (int64_t)(realtime_ms() / 1000LL);
    return dijun_baro_qnh_update(qnh_ctx, &qfix, out_info);
}

static void bridge_dispatch_geofence_fix(DijunGeofenceEngine *gf, NmeaState *nstate,
                                         int client_fd, double lat, double lon,
                                         float acc_m, uint64_t now_ms)
{
    if (!gf || gf->active_count == 0u || client_fd < 0) return;
    DijunGnssWireGeofenceTrans evs[DIJUN_GEOFENCE_MAX_COUNT];
    uint32_t nevs = geofence_engine_eval_fix(gf, lat, lon, acc_m, now_ms,
                                             evs, DIJUN_GEOFENCE_MAX_COUNT);
    for (uint32_t i = 0u; i < nevs; ++i) {
        if (nstate) nstate->geofence_evt_cnt++;
        (void)send_frame(client_fd, DIJUN_GNSS_EVT_GEOFENCE_TRANS, &evs[i], sizeof(evs[i]));
    }
}

/* ============================================================================
 * MOD07-W1: AGNSS Server Validation, Thread-Safe Cache & Event-Driven Backoff
 * (5s root SQLite el2_seed_watcher polling completely removed; seeding is now
 *  handled solely by standalone privilege-dropped oneshot dijun_loc_el2_seed.)
 * ============================================================================ */

static int is_valid_bridge_lat_lon(double lat, double lon)
{
    if (!isfinite(lat) || !isfinite(lon)) return 0;
    if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) return 0;
    if (fabs(lat) < 1e-6 && fabs(lon) < 1e-6) return 0;
    return 1;
}

static int is_valid_agnss_host_str(const char *host, size_t len)
{
    if (!host || len == 0u || len >= 128u) return 0;

    int has_colon = 0;
    int all_digits_or_dot = 1;
    int dot_cnt = 0;
    char zbuf[128];
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)host[i];
        if (c == '\0' || c <= 0x20u || c >= 0x7Fu) return 0;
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
        return (inet_pton(AF_INET6, zbuf, &v6) == 1) ? 1 : 0;
    }
    if (all_digits_or_dot && dot_cnt > 0) {
        struct in_addr v4;
        return (inet_pton(AF_INET, zbuf, &v4) == 1) ? 1 : 0;
    }

    /* RFC 1035 / RFC 1123 DNS hostname. */
    if (host[0] == '.' || host[0] == '-' ||
        host[len - 1u] == '.' || host[len - 1u] == '-') {
        return 0;
    }
    size_t label_len = 0u;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)host[i];
        if (c == '.') {
            if (label_len == 0u || label_len > 63u) return 0;
            if (host[i - 1u] == '-') return 0;
            label_len = 0u;
            continue;
        }
        int ok = (c >= 'a' && c <= 'z') ||
                 (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') ||
                 c == '-';
        if (!ok) return 0;
        if (label_len == 0u && c == '-') return 0;
        label_len++;
        if (label_len > 63u) return 0;
    }
    return (label_len > 0u && label_len <= 63u) ? 1 : 0;
}

static int dijun_gnss_validate_agnss_server(const void *raw_payload,
                                            uint32_t payload_len,
                                            DijunGnssWireAgnssServer *out_norm)
{
    if (!raw_payload || payload_len < sizeof(DijunGnssWireAgnssServer)) {
        return -EINVAL;
    }
    DijunGnssWireAgnssServer tmp;
    memcpy(&tmp, raw_payload, sizeof(tmp));
    if (tmp.agnss_type < 1u || tmp.agnss_type > 8u) {
        return -EINVAL;
    }
    if (tmp.port < 1 || tmp.port > 65535) {
        return -EINVAL;
    }
    size_t hlen = strnlen(tmp.host, sizeof(tmp.host));
    if (hlen == 0u || hlen >= sizeof(tmp.host)) {
        return -EINVAL;
    }
    if (!is_valid_agnss_host_str(tmp.host, hlen)) {
        return -EINVAL;
    }
    if (out_norm) {
        memset(out_norm, 0, sizeof(*out_norm));
        out_norm->agnss_type = tmp.agnss_type;
        out_norm->reserved   = 0u;
        out_norm->port       = tmp.port;
        memcpy(out_norm->host, tmp.host, hlen);
        out_norm->host[hlen] = '\0';
    }
    return 0;
}

typedef struct {
    pthread_mutex_t          lock;
    int                      inited;
    int                      has_server;
    int                      pending_replay;
    uint64_t                 generation;
    uint32_t                 replay_count;
    DijunGnssWireAgnssServer server;
    int                      has_ref_loc;
    int                      ref_loc_pending;
    uint64_t                 ref_loc_gen;
    DijunGnssWireRefLoc      ref_loc;
    int                      has_set_id;
    int                      set_id_pending;
    uint64_t                 set_id_gen;
    DijunGnssWireSetId       set_id;
} DijunAgnssServerCache;

static int agnss_cache_init(DijunAgnssServerCache *c)
{
    if (!c) return -EINVAL;
    memset(c, 0, sizeof(*c));
    if (pthread_mutex_init(&c->lock, NULL) != 0) {
        return -ENOMEM;
    }
    c->inited = 1;
    return 0;
}

static void agnss_cache_destroy(DijunAgnssServerCache *c)
{
    if (c && c->inited) {
        pthread_mutex_destroy(&c->lock);
        c->inited = 0;
    }
}

static uint64_t agnss_cache_store(DijunAgnssServerCache *c,
                                  const DijunGnssWireAgnssServer *srv,
                                  int pending_replay)
{
    uint64_t gen = 0ULL;
    if (!c || !c->inited || !srv) return 0ULL;
    pthread_mutex_lock(&c->lock);
    c->server         = *srv;
    c->has_server     = 1;
    c->pending_replay = pending_replay ? 1 : 0;
    c->generation++;
    gen = c->generation;
    pthread_mutex_unlock(&c->lock);
    return gen;
}

static int agnss_cache_snapshot(DijunAgnssServerCache *c,
                                DijunGnssWireAgnssServer *out_srv,
                                uint64_t *out_gen,
                                int *out_pending)
{
    int has = 0;
    if (!c || !c->inited) return 0;
    pthread_mutex_lock(&c->lock);
    has = c->has_server;
    if (has && out_srv) *out_srv = c->server;
    if (out_gen) *out_gen = c->generation;
    if (out_pending) *out_pending = c->pending_replay;
    pthread_mutex_unlock(&c->lock);
    return has;
}

static uint32_t agnss_cache_mark_sent(DijunAgnssServerCache *c, uint64_t gen, int is_replay)
{
    uint32_t rcnt = 0u;
    if (!c || !c->inited) return 0u;
    pthread_mutex_lock(&c->lock);
    if (c->generation == gen) {
        c->pending_replay = 0;
    }
    if (is_replay) {
        c->replay_count++;
    }
    rcnt = c->replay_count;
    pthread_mutex_unlock(&c->lock);
    return rcnt;
}

static void agnss_cache_mark_pending(DijunAgnssServerCache *c, uint64_t gen)
{
    if (!c || !c->inited) return;
    pthread_mutex_lock(&c->lock);
    if (c->has_server && (gen == 0ULL || c->generation == gen)) {
        c->pending_replay = 1;
    }
    if (gen == 0ULL) {
        if (c->has_ref_loc) c->ref_loc_pending = 1;
        if (c->has_set_id)  c->set_id_pending  = 1;
    }
    pthread_mutex_unlock(&c->lock);
}

static uint64_t agnss_cache_store_ref_loc(DijunAgnssServerCache *c,
                                          const DijunGnssWireRefLoc *ref,
                                          int pending_replay)
{
    uint64_t gen = 0ULL;
    if (!c || !c->inited || !ref) return 0ULL;
    pthread_mutex_lock(&c->lock);
    c->ref_loc         = *ref;
    c->has_ref_loc     = 1;
    c->ref_loc_pending = pending_replay ? 1 : 0;
    c->ref_loc_gen++;
    gen = c->ref_loc_gen;
    pthread_mutex_unlock(&c->lock);
    return gen;
}

static int agnss_cache_snapshot_ref_loc(DijunAgnssServerCache *c,
                                        DijunGnssWireRefLoc *out_ref,
                                        uint64_t *out_gen,
                                        int *out_pending)
{
    int has = 0;
    if (!c || !c->inited) return 0;
    pthread_mutex_lock(&c->lock);
    has = c->has_ref_loc;
    if (has && out_ref) *out_ref = c->ref_loc;
    if (out_gen) *out_gen = c->ref_loc_gen;
    if (out_pending) *out_pending = c->ref_loc_pending;
    pthread_mutex_unlock(&c->lock);
    return has;
}

static void agnss_cache_mark_ref_loc_sent(DijunAgnssServerCache *c, uint64_t gen)
{
    if (!c || !c->inited) return;
    pthread_mutex_lock(&c->lock);
    if (c->ref_loc_gen == gen) c->ref_loc_pending = 0;
    pthread_mutex_unlock(&c->lock);
}

static void agnss_cache_mark_ref_loc_pending(DijunAgnssServerCache *c, uint64_t gen)
{
    if (!c || !c->inited) return;
    pthread_mutex_lock(&c->lock);
    if (c->has_ref_loc && (gen == 0ULL || c->ref_loc_gen == gen)) c->ref_loc_pending = 1;
    pthread_mutex_unlock(&c->lock);
}

static uint64_t agnss_cache_store_set_id(DijunAgnssServerCache *c,
                                         const DijunGnssWireSetId *sid,
                                         int pending_replay)
{
    uint64_t gen = 0ULL;
    if (!c || !c->inited || !sid) return 0ULL;
    pthread_mutex_lock(&c->lock);
    c->set_id         = *sid;
    c->has_set_id     = 1;
    c->set_id_pending = pending_replay ? 1 : 0;
    c->set_id_gen++;
    gen = c->set_id_gen;
    pthread_mutex_unlock(&c->lock);
    return gen;
}

static int agnss_cache_snapshot_set_id(DijunAgnssServerCache *c,
                                       DijunGnssWireSetId *out_sid,
                                       uint64_t *out_gen,
                                       int *out_pending)
{
    int has = 0;
    if (!c || !c->inited) return 0;
    pthread_mutex_lock(&c->lock);
    has = c->has_set_id;
    if (has && out_sid) *out_sid = c->set_id;
    if (out_gen) *out_gen = c->set_id_gen;
    if (out_pending) *out_pending = c->set_id_pending;
    pthread_mutex_unlock(&c->lock);
    return has;
}

static void agnss_cache_mark_set_id_sent(DijunAgnssServerCache *c, uint64_t gen)
{
    if (!c || !c->inited) return;
    pthread_mutex_lock(&c->lock);
    if (c->set_id_gen == gen) c->set_id_pending = 0;
    pthread_mutex_unlock(&c->lock);
}

static void agnss_cache_mark_set_id_pending(DijunAgnssServerCache *c, uint64_t gen)
{
    if (!c || !c->inited) return;
    pthread_mutex_lock(&c->lock);
    if (c->has_set_id && (gen == 0ULL || c->set_id_gen == gen)) c->set_id_pending = 1;
    pthread_mutex_unlock(&c->lock);
}

static void agnss_cache_clear_client_ephemeral(DijunAgnssServerCache *c)
{
    if (!c || !c->inited) return;
    pthread_mutex_lock(&c->lock);
    c->has_ref_loc     = 0;
    c->ref_loc_pending = 0;
    memset(&c->ref_loc, 0, sizeof(c->ref_loc));
    c->has_set_id      = 0;
    c->set_id_pending  = 0;
    memset(&c->set_id, 0, sizeof(c->set_id));
    pthread_mutex_unlock(&c->lock);
}

static int agnss_cache_is_pending(DijunAgnssServerCache *c)
{
    int p = 0;
    if (!c || !c->inited) return 0;
    pthread_mutex_lock(&c->lock);
    p = (c->has_server && c->pending_replay) ? 1 : 0;
    pthread_mutex_unlock(&c->lock);
    return p;
}

static int agnss_cache_seed_default_if_empty(DijunAgnssServerCache *c,
                                             DijunGnssWireAgnssServer *out_srv,
                                             uint64_t *out_gen)
{
    int seeded = 0;
    if (!c || !c->inited) return 0;
    pthread_mutex_lock(&c->lock);
    if (!c->has_server) {
        memset(&c->server, 0, sizeof(c->server));
        c->server.agnss_type = DIJUN_GNSS_DEFAULT_SUPL_TYPE;
        c->server.port       = DIJUN_GNSS_DEFAULT_SUPL_PORT;
        snprintf(c->server.host, sizeof(c->server.host), "%s", DIJUN_GNSS_DEFAULT_SUPL_HOST);
        c->has_server     = 1;
        c->pending_replay = 1;
        c->generation++;
        if (out_srv) *out_srv = c->server;
        if (out_gen) *out_gen = c->generation;
        seeded = 1;
    }
    pthread_mutex_unlock(&c->lock);
    return seeded;
}

/* ==================== Async On-Demand Background NLP & EPO Worker ====================
 * Keeps main poll() loop responsive (<1ms) during HTTPS :443 NLP, local dijun_location_engine
 * IPC, and 276KB EPO.DAT fetches, prioritizes NLP over EPO so first indoor/AGPS fix is never
 * delayed, sleeps strictly at 0 Hz when idle (#10B deep sleep), and aborts in-flight I/O on
 * shutdown via cancel_fn.
 */
typedef struct {
    pthread_mutex_t   mu;
    pthread_cond_t    cv;
    pthread_t         tid;
    int               inited;
    int               running;
    int               stop;
    int               wake_pipe[2];
    DijunNlpResolver *nlp;
    char              loc_engine_sock[256];
    int               loc_engine_allow_fallback;
    /* Main -> worker requests */
    int               req_nlp;
    int               req_nlp_active_loc;
    uint64_t          req_nlp_mono_ms;
    int64_t           req_nlp_utc_ms;
    int               req_epo;
    int               req_epo_bypass;
    uint64_t          req_epo_mono_ms;
    int64_t           req_epo_utc_ms;
    int               req_learn;
    int               learn_feed_engine;
    double            learn_lat;
    double            learn_lon;
    double            learn_alt;
    float             learn_acc;
    int64_t           learn_utc_ms;
    /* Worker -> main results & privacy-safe telemetry */
    int               nlp_in_flight;
    int               has_result;
    int               result_ok;
    uint64_t          result_mono_ms;
    DijunNlpFix       result_fix;
    int               last_curl_rc;
    int               last_http_code;
    uint32_t          last_n_aps;
    uint32_t          last_n_cells;
    char              last_curl_lib[48];
    char              last_err_stage[32];
    int               epo_done_flag;
    int               epo_rc;
    size_t            epo_bytes;
    int               epo_last_curl_rc;
    int               epo_last_http_code;
    int               epo_write_errno;
    char              epo_fail_stage[16];
    int               offline_privacy_mode;
    uint64_t          applied_ipc_priv_gen;
    uint64_t          req_ipc_priv_gen;
    int               req_ipc_priv_val;
    int               req_ipc_priv_dirty;
    uint32_t          hw_feed_engine_ok;
} DijunNlpWorker;

static void nlp_worker_apply_ipc_privacy(DijunNlpWorker *w)
{
    if (!w || !w->nlp) return;
    /* Re-check config file change first so external mtime/ino updates release any IPC override. */
    (void)bridge_dnsproxy_is_offline(NULL);
    uint64_t gen = 0ULL;
    int active = 0;
    int val = 0;
    BridgePrivStatSnap snap;
    (void)bridge_dnsproxy_get_ipc_override_snapshot(&gen, &active, &val, &snap);
    if (active && gen != w->applied_ipc_priv_gen) {
        w->applied_ipc_priv_gen         = gen;
        w->nlp->cfg.offline_privacy_mode = val ? 1 : 0;
        w->nlp->privacy_conf_present    = snap.present;
        w->nlp->privacy_conf_mtime_sec  = snap.mtime_sec;
        w->nlp->privacy_conf_mtime_nsec = snap.mtime_nsec;
        w->nlp->privacy_conf_size       = snap.size;
        w->nlp->privacy_conf_ino        = snap.ino;
        pthread_mutex_lock(&w->mu);
        w->offline_privacy_mode = val ? 1 : 0;
        pthread_mutex_unlock(&w->mu);
    } else if (!active && gen != w->applied_ipc_priv_gen) {
        w->applied_ipc_priv_gen = gen;
        (void)dijun_nlp_reload_privacy_conf(w->nlp, 1);
        pthread_mutex_lock(&w->mu);
        w->offline_privacy_mode = w->nlp->cfg.offline_privacy_mode ? 1 : 0;
        pthread_mutex_unlock(&w->mu);
    }
}

static void nlp_worker_notify_ipc_privacy(DijunNlpWorker *w, int offline_mode)
{
    if (!w || !w->running) return;
    uint64_t gen = 0ULL;
    (void)bridge_dnsproxy_get_ipc_override_snapshot(&gen, NULL, NULL, NULL);
    pthread_mutex_lock(&w->mu);
    w->offline_privacy_mode = offline_mode ? 1 : 0;
    w->req_ipc_priv_gen     = gen;
    w->req_ipc_priv_val     = offline_mode ? 1 : 0;
    w->req_ipc_priv_dirty   = 1;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
}

static int nlp_worker_should_cancel(void *user)
{
    DijunNlpWorker *w = (DijunNlpWorker *)user;
    if (bridge_is_stopping()) return 1;
    if (!w) return 0;
    pthread_mutex_lock(&w->mu);
    int st = w->stop;
    pthread_mutex_unlock(&w->mu);
    return st;
}

static void nlp_worker_notify_main(DijunNlpWorker *w)
{
    if (!w || w->wake_pipe[1] < 0) return;
    uint8_t b = 1u;
    ssize_t wr = write(w->wake_pipe[1], &b, 1u);
    (void)wr;
}

static int loc_eng_poll_rw(int fd, short events, uint64_t deadline_ms,
                           DijunNlpCancelFn cancel_fn, void *cancel_user)
{
    for (;;) {
        if (cancel_fn && cancel_fn(cancel_user)) return -ECANCELED;
        uint64_t now = monotonic_ms();
        if (now >= deadline_ms) return -ETIMEDOUT;
        uint64_t rem = deadline_ms - now;
        int slice = (rem > 200ULL) ? 200 : (int)rem;
        struct pollfd pfd = { .fd = fd, .events = events, .revents = 0 };
        int pr = poll(&pfd, 1, slice);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (pr > 0) {
            if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & events) == 0) {
                return -ECONNRESET;
            }
            return 0;
        }
    }
}

static int loc_eng_connect_once(const char *sock_path, uint64_t deadline_ms,
                                DijunNlpCancelFn cancel_fn, void *cancel_user,
                                int *out_fd)
{
    *out_fd = -1;
    if (!sock_path || !sock_path[0]) return -ENOENT;
    struct sockaddr_un sun;
    if (strlen(sock_path) >= sizeof(sun.sun_path)) return -ENAMETOOLONG;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
    int crc = connect(fd, (const struct sockaddr *)&sun, sizeof(sun));
    if (crc < 0 && errno != EINPROGRESS) {
        int e = -errno;
        close(fd);
        return e;
    }
    if (crc < 0) {
        int prc = loc_eng_poll_rw(fd, POLLOUT, deadline_ms, cancel_fn, cancel_user);
        if (prc != 0) {
            close(fd);
            return prc;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            int e = (so_err != 0) ? -so_err : -ECONNREFUSED;
            close(fd);
            return e;
        }
    }
    *out_fd = fd;
    return 0;
}

static int loc_eng_write_all(int fd, const void *buf, size_t len, uint64_t deadline_ms,
                             DijunNlpCancelFn cancel_fn, void *cancel_user)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0u;
    while (sent < len) {
        int prc = loc_eng_poll_rw(fd, POLLOUT, deadline_ms, cancel_fn, cancel_user);
        if (prc != 0) return prc;
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -errno;
        }
        if (n == 0) return -EPIPE;
        sent += (size_t)n;
    }
    return 0;
}

static int loc_eng_read_exact(int fd, void *buf, size_t len, uint64_t deadline_ms,
                              DijunNlpCancelFn cancel_fn, void *cancel_user)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0u;
    while (got < len) {
        int prc = loc_eng_poll_rw(fd, POLLIN, deadline_ms, cancel_fn, cancel_user);
        if (prc != 0) return prc;
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -errno;
        }
        if (n == 0) return -ECONNRESET;
        got += (size_t)n;
    }
    return 0;
}

static int loc_eng_ipc_exchange(const char *sock_path, int allow_fallback,
                                const char *req_json, size_t req_len,
                                char *rsp_buf, size_t rsp_cap, int timeout_ms,
                                DijunNlpCancelFn cancel_fn, void *cancel_user)
{
    if (!sock_path || !sock_path[0] || !req_json || req_len == 0u || !rsp_buf || rsp_cap < 16u) {
        return -EINVAL;
    }
    uint64_t deadline_ms = monotonic_ms() + (uint64_t)(timeout_ms > 100 ? timeout_ms : 4000);
    int fd = -1;
    int rc = -ENOENT;
    /* Bounded 3-attempt connect retry across ondemand socket activation races (0/50/100ms),
     * propagating fallback errno so stale symlink -EACCES never aborts retry early. */
    static const int k_retry_ms[3] = { 0, 50, 100 };
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (k_retry_ms[attempt] > 0) {
            if (cancel_fn && cancel_fn(cancel_user)) return -ECANCELED;
            uint64_t now = monotonic_ms();
            if (now >= deadline_ms) return -ETIMEDOUT;
            int wait_ms = k_retry_ms[attempt];
            if ((uint64_t)wait_ms > (deadline_ms - now)) wait_ms = (int)(deadline_ms - now);
            (void)poll(NULL, 0, wait_ms);
        }
        rc = loc_eng_connect_once(sock_path, deadline_ms, cancel_fn, cancel_user, &fd);
        if (rc == 0) break;
        if (allow_fallback && (rc == -ENOENT || rc == -EACCES) &&
            strcmp(sock_path, DIJUN_GNSS_FALLBACK_LOC_ENG_SOCK) != 0) {
            int frc = loc_eng_connect_once(DIJUN_GNSS_FALLBACK_LOC_ENG_SOCK, deadline_ms,
                                           cancel_fn, cancel_user, &fd);
            if (frc == 0) {
                rc = 0;
                break;
            }
            rc = frc;
        }
        if (rc != -ECONNREFUSED && rc != -EAGAIN && rc != -ENOENT) {
            break;
        }
    }
    if (rc != 0 || fd < 0) return (rc != 0) ? rc : -ENOENT;

    uint32_t hl = (uint32_t)req_len;
    uint8_t hdr[4] = {
        (uint8_t)(hl & 0xFFu), (uint8_t)((hl >> 8) & 0xFFu),
        (uint8_t)((hl >> 16) & 0xFFu), (uint8_t)((hl >> 24) & 0xFFu),
    };
    rc = loc_eng_write_all(fd, hdr, sizeof(hdr), deadline_ms, cancel_fn, cancel_user);
    if (rc == 0) {
        rc = loc_eng_write_all(fd, req_json, req_len, deadline_ms, cancel_fn, cancel_user);
    }
    if (rc != 0) {
        close(fd);
        return rc;
    }

    uint8_t rhdr[4];
    rc = loc_eng_read_exact(fd, rhdr, sizeof(rhdr), deadline_ms, cancel_fn, cancel_user);
    if (rc != 0) {
        close(fd);
        return rc;
    }
    uint32_t rlen = (uint32_t)rhdr[0] | ((uint32_t)rhdr[1] << 8) |
                    ((uint32_t)rhdr[2] << 16) | ((uint32_t)rhdr[3] << 24);
    if (rlen == 0u || rlen >= rsp_cap || rlen > DIJUN_GNSS_LOC_ENG_MAX_RSP) {
        close(fd);
        return -EPROTO;
    }
    rc = loc_eng_read_exact(fd, rsp_buf, rlen, deadline_ms, cancel_fn, cancel_user);
    close(fd);
    if (rc != 0) return rc;
    rsp_buf[rlen] = '\0';
    return 0;
}

static const char *loc_eng_json_find_val(const char *json, const char *key)
{
    if (!json || !key || !key[0]) return NULL;
    char pat[64];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof(pat)) return NULL;
    const char *p = json;
    while ((p = strstr(p, pat)) != NULL) {
        p += (size_t)pn;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (*p != ':') continue;
        ++p;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        return p;
    }
    return NULL;
}

static int loc_eng_json_ok_true(const char *json)
{
    const char *v = loc_eng_json_find_val(json, "ok");
    return (v && strncmp(v, "true", 4u) == 0 &&
            (v[4] == ',' || v[4] == '}' || v[4] == ' ' || v[4] == '\t' || v[4] == '\n')) ? 1 : 0;
}

static int loc_eng_json_num(const char *json, const char *key, double *out)
{
    const char *v = loc_eng_json_find_val(json, key);
    if (!v || !out) return 0;
    char *endp = NULL;
    errno = 0;
    double d = strtod(v, &endp);
    if (errno != 0 || endp == v || !isfinite(d)) return 0;
    *out = d;
    return 1;
}

static int loc_eng_json_str(const char *json, const char *key, char *out, size_t cap)
{
    if (!out || cap == 0u) return 0;
    out[0] = '\0';
    const char *v = loc_eng_json_find_val(json, key);
    if (!v || *v != '"') return 0;
    ++v;
    size_t i = 0u;
    while (*v && *v != '"' && i + 1u < cap) {
        if (*v == '\\' && v[1]) ++v;
        out[i++] = *v++;
    }
    out[i] = '\0';
    return (*v == '"') ? 1 : 0;
}

/* Query local dijun_location_engine for fast (<500ms) high-precision non-IP AGPS reference coordinates.
 * Enforces P0-A hard gate: IP fallback (source=9 or provider="ip" or acc > 1000m) is tagged
 * DIJUN_NLP_SRC_IP so it is NEVER injected into T800 SAP via hal2mnl 106. */
static int query_loc_engine_for_agps(const DijunNlpWorker *w, int offline_only, DijunNlpFix *out_fix)
{
    if (!w || !out_fix || !w->loc_engine_sock[0]) return -ENOENT;
    if (w->nlp && w->nlp->cfg.offline_privacy_mode) return -EPERM;
    static const char kReqOnline[]  = "{\"op\":\"loc.request\",\"params\":{\"aps\":[],\"cells\":[]}}";
    static const char kReqOffline[] = "{\"op\":\"loc.request\",\"params\":{\"aps\":[],\"cells\":[],\"offlineOnly\":true}}";
    const char *req_s = offline_only ? kReqOffline : kReqOnline;
    size_t req_len = offline_only ? (sizeof(kReqOffline) - 1u) : (sizeof(kReqOnline) - 1u);
    char rsp[4096];
    int rc = loc_eng_ipc_exchange(w->loc_engine_sock, w->loc_engine_allow_fallback,
                                  req_s, req_len, rsp, sizeof(rsp),
                                  DIJUN_GNSS_LOC_ENG_TIMEOUT_MS,
                                  w->nlp ? w->nlp->cancel_fn : NULL,
                                  w->nlp ? w->nlp->cancel_user : NULL);
    if (rc != 0) return rc;
    if (!loc_eng_json_ok_true(rsp)) return -EAGAIN;

    const char *res_obj = loc_eng_json_find_val(rsp, "result");
    if (!res_obj) return -EPROTO;

    double lat = 0.0, lon = 0.0, acc = 0.0, alt = 0.0;
    if (!loc_eng_json_num(res_obj, "latitude", &lat) ||
        !loc_eng_json_num(res_obj, "longitude", &lon) ||
        !loc_eng_json_num(res_obj, "accuracy", &acc)) {
        return -EPROTO;
    }
    if (!is_valid_bridge_lat_lon(lat, lon) || !isfinite(acc) || acc <= 0.0) {
        return -ERANGE;
    }
    int has_alt = (loc_eng_json_num(res_obj, "altitude", &alt) &&
                   isfinite(alt) && fabs(alt) > 0.001 && alt >= -500.0 && alt <= 100000.0) ? 1 : 0;

    char prov[32];
    char src_s[16];
    prov[0] = '\0';
    src_s[0] = '\0';
    (void)loc_eng_json_str(res_obj, "provider", prov, sizeof(prov));
    (void)loc_eng_json_str(res_obj, "source", src_s, sizeof(src_s));
    int src_code = 0;
    if (src_s[0] != '\0') {
        src_code = atoi(src_s);
    } else {
        double sd = 0.0;
        if (loc_eng_json_num(res_obj, "source", &sd)) src_code = (int)sd;
    }

    memset(out_fix, 0, sizeof(*out_fix));
    out_fix->latitude            = lat;
    out_fix->longitude           = lon;
    out_fix->altitude            = has_alt ? alt : 0.0;
    out_fix->has_altitude        = has_alt;
    out_fix->vertical_accuracy_m = has_alt ? 15.0f : 50.0f;

    int is_ip_src = (src_code == 9 ||
                     strcmp(prov, "ip") == 0 ||
                     strcmp(prov, "ip_fallback") == 0 ||
                     acc > (double)DIJUN_NLP_AGPS_INJECT_MAX_ACC_M) ? 1 : 0;
    if (is_ip_src) {
        out_fix->source     = DIJUN_NLP_SRC_IP;
        out_fix->accuracy_m = dijun_nlp_clamp_ip_accuracy((float)acc);
    } else {
        out_fix->source      = (src_code == 2 || src_code == 3) ? DIJUN_NLP_SRC_CACHE : DIJUN_NLP_SRC_API;
        out_fix->accuracy_m  = (acc >= 8.0) ? (float)acc : 10.0f;
        out_fix->matched_aps = 1u;
    }
    if (!out_fix->has_altitude && w->nlp) {
        double baro_alt = 0.0;
        if (dijun_nlp_read_baro_altitude_m_fresh(w->nlp, monotonic_sec_raw(), 180, &baro_alt) == 0) {
            out_fix->altitude            = baro_alt;
            out_fix->has_altitude        = 1;
            out_fix->vertical_accuracy_m = 12.0f;
        }
    }
    return 0;
}

static int feed_hw_fix_to_loc_engine(const DijunNlpWorker *w, double lat, double lon, float acc)
{
    if (!w || !w->loc_engine_sock[0]) return -ENOENT;
    if (!dijun_nlp_hw_may_learn_l1(lat, lon, acc)) return -EINVAL;
    char req[256];
    int n = snprintf(req, sizeof(req),
                     "{\"op\":\"hw.gnssFeed\",\"params\":{\"latitude\":%.7f,\"longitude\":%.7f,\"accuracy\":%.1f}}",
                     lat, lon, (double)acc);
    if (n <= 0 || (size_t)n >= sizeof(req)) return -ENOSPC;
    char rsp[512];
    int rc = loc_eng_ipc_exchange(w->loc_engine_sock, w->loc_engine_allow_fallback,
                                  req, (size_t)n, rsp, sizeof(rsp), 1000,
                                  w->nlp ? w->nlp->cancel_fn : NULL,
                                  w->nlp ? w->nlp->cancel_user : NULL);
    if (rc != 0) return rc;
    return loc_eng_json_ok_true(rsp) ? 0 : -EIO;
}

static int bridge_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static int bridge_normalize_bssid_upper(const char *raw, char out[20])
{
    if (!raw || !out) return -1;
    uint8_t b[6];
    const char *p = raw;
    while (*p == ' ' || *p == '\t') p++;
    for (int i = 0; i < 6; ++i) {
        int hi = bridge_hex_nibble(p[0]);
        int lo = (hi >= 0) ? bridge_hex_nibble(p[1]) : -1;
        if (hi < 0 || lo < 0) return -1;
        b[i] = (uint8_t)((hi << 4) | lo);
        p += 2;
        if (i < 5) {
            if (*p != ':' && *p != '-') return -1;
            p++;
        }
    }
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '\0') return -1;
    int all_zero = 1, all_ff = 1;
    for (int i = 0; i < 6; ++i) {
        if (b[i] != 0x00u) all_zero = 0;
        if (b[i] != 0xFFu) all_ff = 0;
    }
    if (all_zero || all_ff) return -1;
    snprintf(out, 20, "%02X:%02X:%02X:%02X:%02X:%02X",
             b[0], b[1], b[2], b[3], b[4], b[5]);
    return 0;
}

/* Atomically mirror TRIGGER_SCAN APs to wifi_scan.txt (0640, root:gps when uid=0,
 * same-dir O_EXCL|O_NOFOLLOW temp + renameat, <=60s freshness header, zero BSSID logging). */
static int dijun_gnss_write_wifi_scan_atomic(const char *target_path,
                                             const DijunNlpWifiAp *aps,
                                             uint32_t ap_cnt,
                                             int64_t now_utc_ms,
                                             uint32_t ttl_s)
{
    if (!target_path || !target_path[0] || bridge_path_has_dotdot(target_path) ||
        !aps || ap_cnt == 0u) {
        return -EINVAL;
    }
    uint32_t eff_ttl_s = (ttl_s > 0u && ttl_s <= DIJUN_NLP_WIFI_SCAN_TTL_S)
                             ? ttl_s
                             : DIJUN_NLP_WIFI_SCAN_TTL_S;
    int64_t eff_ts_ms = (now_utc_ms > 0LL) ? now_utc_ms : realtime_ms();

    typedef struct {
        char    bssid[20];
        int32_t rssi_dbm;
        int32_t freq_mhz;
    } MirrorAp;
    /* Deduplicate ALL valid APs before sorting/truncating to 16 so an earlier entry's
     * valid frequency is never lost to pre-dedup eviction when a stronger duplicate follows. */
    MirrorAp *uniq = (MirrorAp *)calloc(ap_cnt, sizeof(MirrorAp));
    if (!uniq) return -ENOMEM;
    uint32_t uniq_n = 0u;
    for (uint32_t i = 0u; i < ap_cnt; ++i) {
        char norm[20];
        if (bridge_normalize_bssid_upper(aps[i].bssid, norm) != 0) continue;
        int32_t rssi = aps[i].rssi_dbm;
        if (rssi < -110 || rssi > -10) continue;
        int32_t freq = (aps[i].freq_mhz >= 2400 && aps[i].freq_mhz <= 7125)
                           ? aps[i].freq_mhz
                           : 0;
        int dup = 0;
        for (uint32_t k = 0u; k < uniq_n; ++k) {
            if (strcmp(uniq[k].bssid, norm) == 0) {
                if (rssi > uniq[k].rssi_dbm) {
                    uniq[k].rssi_dbm = rssi;
                    if (freq != 0) uniq[k].freq_mhz = freq;
                } else if (uniq[k].freq_mhz == 0 && freq != 0) {
                    uniq[k].freq_mhz = freq;
                }
                dup = 1;
                break;
            }
        }
        if (!dup) {
            memcpy(uniq[uniq_n].bssid, norm, sizeof(norm));
            uniq[uniq_n].rssi_dbm = rssi;
            uniq[uniq_n].freq_mhz = freq;
            uniq_n++;
        }
    }
    if (uniq_n == 0u) {
        free(uniq);
        return -EINVAL;
    }
    for (uint32_t a = 0u; a < uniq_n; ++a) {
        for (uint32_t b = a + 1u; b < uniq_n; ++b) {
            if (uniq[b].rssi_dbm > uniq[a].rssi_dbm) {
                MirrorAp tmp = uniq[a];
                uniq[a] = uniq[b];
                uniq[b] = tmp;
            }
        }
    }
    uint32_t top_n = (uniq_n > DIJUN_NLP_MAX_WIFI_APS) ? DIJUN_NLP_MAX_WIFI_APS : uniq_n;

    char payload[2048];
    int pos = snprintf(payload, sizeof(payload),
                       "# dijun_wifi_scan ts_ms=%lld ttl_s=%u count=%u\n",
                       (long long)eff_ts_ms, eff_ttl_s, top_n);
    if (pos <= 0 || (size_t)pos >= sizeof(payload)) {
        free(uniq);
        return -ENOSPC;
    }
    for (uint32_t i = 0u; i < top_n; ++i) {
        int n = snprintf(payload + pos, sizeof(payload) - (size_t)pos,
                         "%s,%d,%d\n", uniq[i].bssid, uniq[i].rssi_dbm, uniq[i].freq_mhz);
        if (n <= 0 || (size_t)n >= sizeof(payload) - (size_t)pos) {
            free(uniq);
            return -ENOSPC;
        }
        pos += n;
    }
    free(uniq);

    const char *slash = strrchr(target_path, '/');
    char dir_path[DIJUN_NLP_PATH_MAX];
    const char *base_name = target_path;
    if (slash) {
        size_t dlen = (size_t)(slash - target_path);
        if (dlen == 0u) {
            snprintf(dir_path, sizeof(dir_path), "/");
        } else if (dlen < sizeof(dir_path)) {
            memcpy(dir_path, target_path, dlen);
            dir_path[dlen] = '\0';
        } else {
            return -ENAMETOOLONG;
        }
        base_name = slash + 1;
    } else {
        snprintf(dir_path, sizeof(dir_path), ".");
    }
    if (!base_name[0] || strcmp(base_name, ".") == 0 || strcmp(base_name, "..") == 0) {
        return -EINVAL;
    }

    errno = 0;
    int dfd = open(dir_path, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        int e = (errno > 0) ? errno : EIO;
        if (e == ENOTDIR) {
            struct stat pst;
            if (lstat(dir_path, &pst) == 0 && S_ISLNK(pst.st_mode)) e = ELOOP;
        }
        return -e;
    }

    struct stat est;
    if (fstatat(dfd, base_name, &est, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISLNK(est.st_mode)) { close(dfd); return -ELOOP; }
        if (S_ISDIR(est.st_mode)) { close(dfd); return -EISDIR; }
        if (!S_ISREG(est.st_mode)) { close(dfd); return -EINVAL; }
    }

    char tmp_name[128];
    int fd = -1;
    int open_err = EEXIST;
    uint64_t nonce = (uint64_t)monotonic_ns();
    for (unsigned seq = 0u; seq < 16u; ++seq) {
        int tn = snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%d.%llu.%u",
                          base_name, (int)getpid(),
                          (unsigned long long)(nonce & 0xFFFFFFFFULL), seq);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
            open_err = ENAMETOOLONG;
            break;
        }
        errno = 0;
        fd = openat(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0640);
        if (fd >= 0) break;
        open_err = (errno > 0) ? errno : EIO;
        if (open_err != EEXIST) break;
    }
    if (fd < 0) {
        close(dfd);
        return -open_err;
    }

    /* When running as uid=0 in /data/vendor/gnss (0770 location_host:gps), inherit dir GID
     * so uid=gps dijun_location_engine can read root:gps 0640 without world-read exposure. */
    if (geteuid() == 0) {
        struct stat dst;
        if (fstat(dfd, &dst) == 0 && dst.st_gid != 0) {
            (void)fchown(fd, (uid_t)-1, dst.st_gid);
        }
    }

    int saved_err = 0;
    size_t off = 0u;
    size_t total = (size_t)pos;
    while (off < total) {
        ssize_t w = write(fd, payload + off, total - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            saved_err = (errno > 0) ? errno : EIO;
            break;
        }
        if (w == 0) {
            saved_err = EIO;
            break;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0 && saved_err == 0) {
        saved_err = (errno > 0) ? errno : EIO;
    }
    if (saved_err == 0) {
        errno = 0;
        if (renameat(dfd, tmp_name, dfd, base_name) != 0) {
            saved_err = (errno > 0) ? errno : EIO;
        }
    }
    if (saved_err != 0) {
        (void)unlinkat(dfd, tmp_name, 0);
    }
    close(dfd);
    return (saved_err == 0) ? 0 : -saved_err;
}

static void bridge_on_active_scan_mirror(const char *wifi_scan_path,
                                         const DijunNlpWifiAp *aps,
                                         uint32_t ap_cnt,
                                         int act_rc,
                                         int64_t now_utc_ms,
                                         void *user)
{
    (void)user;
    if (geteuid() != 0 || !wifi_scan_path || !wifi_scan_path[0]) return;
    if (!aps || ap_cnt == 0u || act_rc > 0) return;
    int rc = dijun_gnss_write_wifi_scan_atomic(wifi_scan_path, aps, ap_cnt,
                                               now_utc_ms, DIJUN_NLP_WIFI_SCAN_TTL_S);
    if (rc == 0) {
        uint32_t capped = (ap_cnt > DIJUN_NLP_MAX_WIFI_APS) ? DIJUN_NLP_MAX_WIFI_APS : ap_cnt;
        bridge_log("wifi-scan-mirror ok cnt=%u act_rc=%d\n", capped, act_rc);
    } else {
        bridge_log("wifi-scan-mirror skip rc=%d\n", rc);
    }
}

static void *nlp_worker_main(void *arg)
{
    DijunNlpWorker *w = (DijunNlpWorker *)arg;
    for (;;) {
        int do_learn = 0, do_feed_eng = 0, do_nlp = 0, do_epo = 0, n_active_loc = 0, e_bypass = 0;
        double l_lat = 0.0, l_lon = 0.0, l_alt = 0.0;
        float l_acc = 0.0f;
        int64_t l_utc = 0, n_utc = 0, e_utc = 0;
        uint64_t n_mono = 0ULL, e_mono = 0ULL;

        pthread_mutex_lock(&w->mu);
        while (!w->stop && !w->req_learn && !w->req_nlp && !w->req_epo &&
               !w->req_ipc_priv_dirty) {
            pthread_cond_wait(&w->cv, &w->mu);
        }
        if (w->req_ipc_priv_dirty) {
            w->req_ipc_priv_dirty = 0;
        }
        if (w->stop) {
            pthread_mutex_unlock(&w->mu);
            break;
        }
        if (w->req_learn) {
            do_learn    = 1;
            do_feed_eng = w->learn_feed_engine ? 1 : 0;
            l_lat = w->learn_lat;
            l_lon = w->learn_lon;
            l_alt = w->learn_alt;
            l_acc = w->learn_acc;
            l_utc = w->learn_utc_ms;
            w->req_learn = 0;
            w->learn_feed_engine = 0;
        } else if (w->req_nlp) {
            do_nlp = 1;
            n_active_loc = w->req_nlp_active_loc ? 1 : 0;
            n_mono = w->req_nlp_mono_ms;
            n_utc  = w->req_nlp_utc_ms;
            w->req_nlp = 0;
            w->nlp_in_flight = 1;
        } else if (w->req_epo) {
            do_epo = 1;
            e_bypass = w->req_epo_bypass ? 1 : 0;
            e_mono = w->req_epo_mono_ms;
            e_utc  = w->req_epo_utc_ms;
            w->req_epo = 0;
            w->req_epo_bypass = 0;
        }
        pthread_mutex_unlock(&w->mu);

        if (do_learn) {
            nlp_worker_apply_ipc_privacy(w);
            dijun_nlp_learn_from_hw_fix(w->nlp, l_lat, l_lon, l_alt, l_acc, l_utc);
            if (do_feed_eng && feed_hw_fix_to_loc_engine(w, l_lat, l_lon, l_acc) == 0) {
                pthread_mutex_lock(&w->mu);
                w->hw_feed_engine_ok++;
                pthread_mutex_unlock(&w->mu);
                nlp_worker_notify_main(w);
            }
        } else if (do_nlp) {
            DijunNlpFix fix;
            memset(&fix, 0, sizeof(fix));
            dijun_nlp_set_active_scan_context(w->nlp, n_active_loc, -1);
            nlp_worker_apply_ipc_privacy(w);
            (void)dijun_nlp_reload_privacy_conf(w->nlp, 0);
            int rc = -1;
            int via_loc_engine = 0;
            int have_local_non_agps = 0;
            int live_net = bridge_probe_net_connected();
            atomic_store_explicit(&g_bridge_net_connected, live_net, memory_order_relaxed);
            DijunNlpFix local_non_agps;
            memset(&local_non_agps, 0, sizeof(local_non_agps));
            if (!w->nlp->cfg.offline_privacy_mode) {
                /* 1. Try <5ms local L1/anchor cache first; ONLY short-circuit if the fix is
                 *    AGPS-injectable (non-IP, <=1000m). Stale 60s IP last_fix cache MUST NOT
                 *    skip dijun_location_engine and starve hardware AGPS injection! */
                int lrc = dijun_nlp_resolve_local(w->nlp, n_mono, n_utc, &fix);
                if (lrc == 0) {
                    if (dijun_nlp_source_may_inject_agps(&fix)) {
                        rc = 0;
                    } else {
                        local_non_agps = fix;
                        have_local_non_agps = 1;
                        memset(&fix, 0, sizeof(fix));
                    }
                }
                /* 2. Query local dijun_location_engine (offlineOnly when net_connected == 0). */
                if (rc != 0 && w->loc_engine_sock[0] != '\0') {
                    DijunNlpFix eng_fix;
                    memset(&eng_fix, 0, sizeof(eng_fix));
                    if (query_loc_engine_for_agps(w, !live_net, &eng_fix) == 0) {
                        fix = eng_fix;
                        rc = 0;
                        via_loc_engine = 1;
                        if (dijun_nlp_source_may_inject_agps(&eng_fix)) {
                            if (live_net) dijun_nlp_reset_net_backoff(w->nlp);
                            snprintf(w->nlp->last_err_stage, sizeof(w->nlp->last_err_stage),
                                     live_net ? "loc_engine_agps" : "offline_ap");
                        } else {
                            snprintf(w->nlp->last_err_stage, sizeof(w->nlp->last_err_stage), "loc_engine_ip");
                        }
                    }
                }
            }
            /* 3. Fallback to built-in dijun_nlp_resolver ONLY when online or privacy-blocked
             *    (when net_connected==0 and privacy==0, skip DNS/HTTP to avoid curl_rc=6 storms). */
            if (rc != 0) {
                if (!w->nlp->cfg.offline_privacy_mode && !live_net) {
                    w->nlp->last_curl_rc = 0;
                    w->nlp->last_http_code = 0;
                    snprintf(w->nlp->last_err_stage, sizeof(w->nlp->last_err_stage), "net_offline");
                    rc = -ENETUNREACH;
                } else {
                    rc = dijun_nlp_resolve(w->nlp, n_mono, n_utc, &fix);
                }
                if (rc != 0 && have_local_non_agps) {
                    fix = local_non_agps;
                    rc = 0;
                }
            }
            uint64_t done_ms = monotonic_ms();
            pthread_mutex_lock(&w->mu);
            w->nlp_in_flight  = 0;
            w->has_result     = 1;
            w->result_ok      = (rc == 0) ? 1 : 0;
            if (rc == 0) {
                w->result_fix     = fix;
                w->result_mono_ms = done_ms;
            }
            w->last_curl_rc         = via_loc_engine ? 0 : w->nlp->last_curl_rc;
            w->last_http_code       = via_loc_engine ? 200 : w->nlp->last_http_code;
            w->last_n_aps           = w->nlp->last_n_aps;
            w->last_n_cells         = w->nlp->last_n_cells;
            w->offline_privacy_mode = w->nlp->cfg.offline_privacy_mode ? 1 : 0;
            snprintf(w->last_curl_lib, sizeof(w->last_curl_lib), "%s",
                     w->nlp->last_curl_lib[0] ? w->nlp->last_curl_lib : "none");
            snprintf(w->last_err_stage, sizeof(w->last_err_stage), "%s",
                     w->nlp->last_err_stage[0] ? w->nlp->last_err_stage : "none");
            pthread_mutex_unlock(&w->mu);
            nlp_worker_notify_main(w);
        } else if (do_epo) {
            nlp_worker_apply_ipc_privacy(w);
            int live_net = bridge_probe_net_connected();
            atomic_store_explicit(&g_bridge_net_connected, live_net, memory_order_relaxed);
            if (!live_net && !w->nlp->cfg.offline_privacy_mode) {
                pthread_mutex_lock(&w->mu);
                w->epo_done_flag        = 1;
                w->epo_rc               = -ENETUNREACH;
                w->epo_bytes            = 0u;
                w->epo_last_curl_rc     = 0;
                w->epo_last_http_code   = 0;
                w->epo_write_errno      = 0;
                snprintf(w->epo_fail_stage, sizeof(w->epo_fail_stage), "net_offline");
                w->offline_privacy_mode = 0;
                pthread_mutex_unlock(&w->mu);
                nlp_worker_notify_main(w);
                continue;
            }
            int erc = dijun_nlp_maybe_refresh_epo_ex(w->nlp, e_mono, e_utc, e_bypass);
            pthread_mutex_lock(&w->mu);
            w->epo_done_flag        = 1;
            w->epo_rc               = erc;
            w->epo_bytes            = w->nlp->last_epo_bytes;
            w->epo_last_curl_rc     = w->nlp->epo_last_curl_rc;
            w->epo_last_http_code   = w->nlp->epo_last_http_code;
            w->epo_write_errno      = w->nlp->epo_write_errno;
            snprintf(w->epo_fail_stage, sizeof(w->epo_fail_stage), "%s",
                     w->nlp->epo_fail_stage[0] ? w->nlp->epo_fail_stage : "none");
            w->offline_privacy_mode = w->nlp->cfg.offline_privacy_mode ? 1 : 0;
            if (erc == -EPERM) {
                snprintf(w->last_err_stage, sizeof(w->last_err_stage), "privacy_block");
            } else {
                if (w->offline_privacy_mode == 0 &&
                    strcmp(w->last_err_stage, "privacy_block") == 0) {
                    w->last_err_stage[0] = '\0';
                }
                if (w->last_err_stage[0] == '\0' && w->nlp->last_err_stage[0] != '\0') {
                    snprintf(w->last_err_stage, sizeof(w->last_err_stage), "%s",
                             w->nlp->last_err_stage);
                }
            }
            pthread_mutex_unlock(&w->mu);
            nlp_worker_notify_main(w);
        } else {
            nlp_worker_apply_ipc_privacy(w);
        }
    }
    return NULL;
}

static int nlp_worker_start(DijunNlpWorker *w, DijunNlpResolver *nlp, const char *loc_engine_sock)
{
    memset(w, 0, sizeof(*w));
    w->wake_pipe[0] = -1;
    w->wake_pipe[1] = -1;
    if (!nlp) return -EINVAL;
    if (loc_engine_sock && loc_engine_sock[0] && strcmp(loc_engine_sock, "none") != 0) {
        snprintf(w->loc_engine_sock, sizeof(w->loc_engine_sock), "%s", loc_engine_sock);
        w->loc_engine_allow_fallback = (strcmp(loc_engine_sock, DIJUN_GNSS_DEFAULT_LOC_ENG_SOCK) == 0) ? 1 : 0;
    }
    if (pipe2(w->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        w->wake_pipe[0] = -1;
        w->wake_pipe[1] = -1;
        return -errno;
    }
    if (pthread_mutex_init(&w->mu, NULL) != 0) {
        close(w->wake_pipe[0]);
        close(w->wake_pipe[1]);
        w->wake_pipe[0] = -1;
        w->wake_pipe[1] = -1;
        return -ENOMEM;
    }
    if (pthread_cond_init(&w->cv, NULL) != 0) {
        pthread_mutex_destroy(&w->mu);
        close(w->wake_pipe[0]);
        close(w->wake_pipe[1]);
        w->wake_pipe[0] = -1;
        w->wake_pipe[1] = -1;
        return -ENOMEM;
    }
    w->inited = 1;
    w->nlp    = nlp;
    w->offline_privacy_mode = nlp->cfg.offline_privacy_mode ? 1 : 0;
    nlp->cancel_fn   = nlp_worker_should_cancel;
    nlp->cancel_user = w;
    if (pthread_create(&w->tid, NULL, nlp_worker_main, w) != 0) {
        nlp->cancel_fn   = NULL;
        nlp->cancel_user = NULL;
        pthread_cond_destroy(&w->cv);
        pthread_mutex_destroy(&w->mu);
        close(w->wake_pipe[0]);
        close(w->wake_pipe[1]);
        w->wake_pipe[0] = -1;
        w->wake_pipe[1] = -1;
        w->inited = 0;
        return -EAGAIN;
    }
    w->running = 1;
    return 0;
}

static void nlp_worker_stop(DijunNlpWorker *w)
{
    if (!w || !w->inited) return;
    if (w->running) {
        pthread_mutex_lock(&w->mu);
        w->stop = 1;
        pthread_cond_broadcast(&w->cv);
        pthread_mutex_unlock(&w->mu);
        (void)pthread_join(w->tid, NULL);
        w->running = 0;
    }
    if (w->nlp) {
        w->nlp->cancel_fn   = NULL;
        w->nlp->cancel_user = NULL;
    }
    if (w->wake_pipe[0] >= 0) close(w->wake_pipe[0]);
    if (w->wake_pipe[1] >= 0) close(w->wake_pipe[1]);
    w->wake_pipe[0] = -1;
    w->wake_pipe[1] = -1;
    pthread_cond_destroy(&w->cv);
    pthread_mutex_destroy(&w->mu);
    w->inited = 0;
}

static void nlp_worker_request_nlp(DijunNlpWorker *w, uint64_t now_mono, int64_t now_utc,
                                   int active_loc)
{
    if (!w || !w->running) return;
    pthread_mutex_lock(&w->mu);
    if (!w->stop && !w->nlp_in_flight) {
        w->req_nlp            = 1;
        w->req_nlp_active_loc = active_loc ? 1 : 0;
        w->req_nlp_mono_ms    = now_mono;
        w->req_nlp_utc_ms     = now_utc;
        pthread_cond_signal(&w->cv);
    }
    pthread_mutex_unlock(&w->mu);
}

static void nlp_worker_request_epo(DijunNlpWorker *w, uint64_t now_mono, int64_t now_utc,
                                   int bypass_backoff)
{
    if (!w || !w->running) return;
    pthread_mutex_lock(&w->mu);
    if (!w->stop) {
        w->req_epo         = 1;
        w->req_epo_bypass  = bypass_backoff ? 1 : 0;
        w->req_epo_mono_ms = now_mono;
        w->req_epo_utc_ms  = now_utc;
        pthread_cond_signal(&w->cv);
    }
    pthread_mutex_unlock(&w->mu);
}

static void nlp_worker_request_learn(DijunNlpWorker *w, double lat, double lon,
                                     double alt, float acc, int64_t now_utc,
                                     int feed_engine)
{
    if (!w || !w->running) return;
    pthread_mutex_lock(&w->mu);
    if (!w->stop) {
        w->req_learn         = 1;
        w->learn_feed_engine = (w->learn_feed_engine || feed_engine) ? 1 : 0;
        w->learn_lat         = lat;
        w->learn_lon         = lon;
        w->learn_alt         = alt;
        w->learn_acc         = acc;
        w->learn_utc_ms      = now_utc;
        pthread_cond_signal(&w->cv);
    }
    pthread_mutex_unlock(&w->mu);
}

static int nlp_worker_is_busy(DijunNlpWorker *w)
{
    if (!w || !w->running) return 0;
    pthread_mutex_lock(&w->mu);
    int busy = (w->nlp_in_flight || w->req_nlp) ? 1 : 0;
    pthread_mutex_unlock(&w->mu);
    return busy;
}

static void nlp_worker_drain_pipe(DijunNlpWorker *w)
{
    if (!w || w->wake_pipe[0] < 0) return;
    uint8_t buf[32];
    while (read(w->wake_pipe[0], buf, sizeof(buf)) > 0) {}
}

static int16_t clamp_ack_err(int rc)
{
    if (rc >= 0) return (int16_t)-EIO;
    if (rc < -32767) return (int16_t)-32767;
    return (int16_t)rc;
}

static int compute_sidecar_backoff_ms_ex(int idx, int active_stream, int pending_replay)
{
    static const int k_active_ms[] = { 100, 200, 400, 800, 1600, 3200, 5000 };
    static const int k_replay_ms[] = { 100, 200, 400, 800, 1600, 3200, 5000, 10000, 20000, 30000 };
    static const int k_idle_ms[]   = { 250, 1000, 4000, 10000, 20000, 30000 };
    if (idx < 0) idx = 0;
    if (active_stream) {
        int n = (int)(sizeof(k_active_ms) / sizeof(k_active_ms[0]));
        return k_active_ms[(idx < n) ? idx : (n - 1)];
    }
    if (pending_replay) {
        int n = (int)(sizeof(k_replay_ms) / sizeof(k_replay_ms[0]));
        if (idx >= n) {
            /* Keep pending_replay=1 armed, suspend retries for #10B deep sleep until next cmd. */
            return -1;
        }
        return k_replay_ms[idx];
    }
    int n = (int)(sizeof(k_idle_ms) / sizeof(k_idle_ms[0]));
    if (idx >= n) {
        return -1; /* Suspend idle retries for deep sleep until next client cmd */
    }
    return k_idle_ms[idx];
}

#ifdef DIJUN_GNSS_BRIDGE_NO_MAIN
static int compute_sidecar_backoff_ms(int idx, int active_demand)
{
    return compute_sidecar_backoff_ms_ex(idx, active_demand, 0);
}
#endif

static uint64_t compute_nmea_backoff_ms(int idx)
{
    static const uint64_t k_nmea_ms[] = { 2000ULL, 4000ULL, 8000ULL, 16000ULL, 30000ULL };
    int n = (int)(sizeof(k_nmea_ms) / sizeof(k_nmea_ms[0]));
    if (idx < 0) idx = 0;
    return k_nmea_ms[(idx < n) ? idx : (n - 1)];
}

static int merge_deadline_ms(int cur_timeout_ms, uint64_t now_ms, uint64_t deadline_ms)
{
    int rem_ms = 0;
    if (deadline_ms > now_ms) {
        uint64_t diff = deadline_ms - now_ms;
        rem_ms = (diff > (uint64_t)INT_MAX) ? INT_MAX : (int)diff;
    }
    if (cur_timeout_ms < 0 || rem_ms < cur_timeout_ms) {
        return rem_ms;
    }
    return cur_timeout_ms;
}

static void drop_sidecar_conn(int *sc_fd, uint64_t now_ms,
                              uint64_t connected_at_ms, int got_frame,
                              int *backoff_idx, int *suspended,
                              uint64_t *next_try_ms, int active_demand,
                              DijunAgnssServerCache *agnss_cache,
                              NmeaState *nstate,
                              DijunHwFeedGateState *hw_feed_gate)
{
    if (nstate) {
        nstate->has_loc                = 0;
        nstate->last_gga_fix_ms        = 0ULL;
        nstate->last_sidecar_loc_ms    = 0ULL;
        nstate->last_nmea_emit_allowed = 0;
        nstate->has_gga_alt            = 0;
        nstate->last_gga_alt_ms        = 0ULL;
        nstate->has_gga_geoid          = 0;
        nstate->last_gga_geoid_ms      = 0ULL;
        nstate->gga_sv_used            = 0u;
        nstate->last_gga_sv_ms         = 0ULL;
        nstate->sv_used_status         = 0u;
        nstate->hw_sv_used             = 0u;
    }
    bridge_reset_hw_feed_session(nstate, hw_feed_gate);
    if (*sc_fd >= 0) {
        close(*sc_fd);
        *sc_fd = -1;
    }
    /* Only reset backoff if connection was genuinely stable (>= 2s or carried a valid frame),
     * preventing tight accept-then-close disconnect storms. */
    if (got_frame || (connected_at_ms > 0ULL && now_ms >= connected_at_ms + 2000ULL)) {
        *backoff_idx = 0;
    } else if (*backoff_idx < 16) {
        (*backoff_idx)++;
    }
    /* Ensure cached AGNSS server is marked for replay on next Sidecar connect. */
    agnss_cache_mark_pending(agnss_cache, 0ULL);
    int bms = compute_sidecar_backoff_ms_ex(*backoff_idx, active_demand,
                                            agnss_cache_is_pending(agnss_cache));
    if (bms < 0) {
        *suspended = 1;
    } else {
        *suspended = 0;
        *next_try_ms = now_ms + (uint64_t)bms;
    }
}

static void wake_sidecar_retry(uint64_t now_ms, int *backoff_idx, int *suspended,
                               uint64_t *next_try_ms, uint64_t last_drop_ms)
{
    *suspended = 0;
    if (*backoff_idx > 1) {
        *backoff_idx = 0;
    }
    /* Keep >= 100ms cooldown after a sudden drop to prevent tight spin. */
    uint64_t earliest = (last_drop_ms > 0ULL) ? (last_drop_ms + 100ULL) : now_ms;
    *next_try_ms = (now_ms >= earliest) ? now_ms : earliest;
}

static int sync_privacy_and_net_to_sidecar(int sc_fd, int offline_priv, int net_connected)
{
    if (sc_fd < 0) return -ENOTCONN;
    DijunGnssWirePrivacyMode pm;
    memset(&pm, 0, sizeof(pm));
    pm.offline_privacy_mode = offline_priv ? 1u : 0u;
    if (send_frame(sc_fd, DIJUN_GNSS_CMD_SET_PRIVACY_MODE, &pm, sizeof(pm)) != 0) {
        return -EPIPE;
    }
    DijunGnssWireNetState ns;
    memset(&ns, 0, sizeof(ns));
    ns.network_handle = 0ULL; /* b000030 F3: 0ULL avoids libandroid_net.so EINVAL */
    ns.is_connected   = (offline_priv || !net_connected) ? 0u : 1u;
    ns.available      = (offline_priv || !net_connected) ? 0u : 1u;
    ns.capabilities   = (uint16_t)(MTK_NET_CAP_NOT_METERED | MTK_NET_CAP_NOT_ROAMING);
    if (send_frame(sc_fd, DIJUN_GNSS_CMD_UPDATE_NET_STATE, &ns, sizeof(ns)) != 0) {
        return -EPIPE;
    }
    return 0;
}

static void run_session(int client_fd, const GnssBridgeCfg *cfg,
                        DijunNlpResolver *nlp, DijunAgnssServerCache *agnss_cache,
                        DijunScreenMonitor *smon)
{
    atomic_store_explicit(&g_agnss_gate_required, cfg->use_sidecar ? 1 : 0, memory_order_relaxed);
    int sc_fd            = -1;
    int nmea_fd          = -1;
    int enabled          = 0;
    int started          = 0;
    int meas_enabled     = 0;
    int sc_backoff_idx   = 0;
    int sc_suspended     = 0;
    int sc_got_frame     = 0;
    int nmea_backoff_idx = 0;
    uint32_t mock_seq    = 0u;
    uint32_t nlp_miss_cnt      = 0u;
    uint64_t start_mono_ms     = 0ULL;
    uint64_t sc_connected_ms   = 0ULL;
    uint64_t sc_last_drop_ms   = 0ULL;
    uint64_t next_tick_ms      = monotonic_ms();
    uint64_t next_sc_try_ms    = 0ULL;
    uint64_t next_nmea_try_ms  = 0ULL;
    uint64_t next_nlp_emit_ms  = 0ULL;
    uint64_t next_epo_check_ms = 0ULL;
    uint64_t last_epo_req_ms   = 0ULL;
    uint64_t next_net_check_ms = 0ULL;
    uint64_t last_agps_inj_ms  = 0ULL;
    uint64_t next_agps_try_ms  = 0ULL;
    uint64_t last_hw_feed_ms   = 0ULL;
    uint32_t last_hw_feed_ok   = 0u;
    int      epo_fail_streak   = 0;
    int      session_agps_ref_injected = 0;
    int      agps_deferred_wait_ready  = 0;
    uint64_t agps_defer_deadline_ms    = 0ULL;
    uint64_t agps_ready_poll_ms        = 0ULL;
    int      agps_defer_logged         = 0;
    uint32_t session_agps_retries      = 0u;
    int      session_hw_locked         = 0;
    uint64_t low_sv_since_ms           = 0ULL;
    int      session_degraded_logged   = 0;
    int      session_first_3d_fix_logged = 0;
    uint64_t last_peak_hilog_ms        = 0ULL;
    uint32_t last_peak_hilog_sv        = 0u;
    float    last_peak_hilog_cn0       = 0.0f;
    LastFixPersistState last_fix_ps;
    memset(&last_fix_ps, 0, sizeof(last_fix_ps));
    DijunHwFeedGateState hw_feed_gate;
    bridge_hw_feed_gate_reset(&hw_feed_gate);
    uint32_t offline_degrade_ms = parse_env_u32("DIJUN_GNSS_OFFLINE_DEGRADE_MS", 500u, 120000u,
                                                DIJUN_GNSS_OFFLINE_DEGRADE_MS);
    uint32_t epo_retry_base_ms  = parse_env_u32("DIJUN_GNSS_EPO_RETRY_MS", 100u, 60000u, 10000u);
    uint32_t net_recheck_ms     = parse_env_u32("DIJUN_GNSS_NET_RECHECK_MS", 50u, 60000u,
                                                (uint32_t)DIJUN_GNSS_NET_RECHECK_MS);
    NmeaState nstate;
    memset(&nstate, 0, sizeof(nstate));
    nstate.max_az_gap_deg = 360.0f;

    /* Snapshot immutable NLP config and previous session fix BEFORE starting worker thread */
    int      nlp_enabled       = (!cfg->mock_mode && nlp && nlp->cfg.enabled) ? 1 : 0;
    int      nlp_qepo_enabled  = (nlp_enabled && nlp->cfg.qepo_enabled) ? 1 : 0;
    const char *backlight_path = resolve_bridge_backlight_path(nlp);
    const char *baro_alt_path  = NULL;
    const char *baro_qnh_path  = NULL;
    bridge_get_baro_qnh_paths(&baro_alt_path, &baro_qnh_path);
    const char *env_baro = getenv("DIJUN_GNSS_BARO_ALT_PATH");
    if ((!env_baro || !env_baro[0]) && nlp && nlp->cfg.baro_alt_path[0] &&
        !bridge_path_has_dotdot(nlp->cfg.baro_alt_path)) {
        baro_alt_path = nlp->cfg.baro_alt_path;
    }
    DijunGeofenceEngine gf_engine;
    geofence_engine_init(&gf_engine,
                         (uint64_t)parse_env_u32("DIJUN_GNSS_GEOFENCE_DWELL_MS",
                                                 100u, 600000u,
                                                 (uint32_t)DIJUN_GNSS_GEOFENCE_DEF_DWELL_MS));
    bridge_sync_screen_brightness(backlight_path);
    int      nlp_inject_agps   = (nlp_enabled && nlp->cfg.inject_agps_ref_loc) ? 1 : 0;
    /* b000028 T5: Never spoof hardware GNSS EVT_LOCATION unless explicitly enabled by
     * nlp_emit_hw_location=true or legacy test CLI --nlp-delay-ms override. */
    int      allow_nlp_evt_loc = (cfg->nlp_delay_override_ms >= 0)
                                     ? 1
                                     : ((nlp_enabled && nlp->cfg.emit_hw_location) ? 1 : 0);
    /* Hardware-first acquisition window (default 60000ms) unless config/CLI overrides */
    uint32_t nlp_delay_ms      = DIJUN_GNSS_HW_FIRST_WINDOW_MS;
    if (cfg->nlp_delay_override_ms >= 0) {
        nlp_delay_ms = (uint32_t)cfg->nlp_delay_override_ms;
    } else if (nlp_enabled && nlp->cfg.fallback_delay_ms >= 3000u && nlp->cfg.fallback_delay_ms <= 300000u) {
        nlp_delay_ms = nlp->cfg.fallback_delay_ms;
    }
    DijunNlpFix cached_nlp_fix;
    memset(&cached_nlp_fix, 0, sizeof(cached_nlp_fix));
    int      has_cached_nlp_fix = 0;
    uint64_t cached_nlp_mono_ms = 0ULL;
    if (nlp_enabled && nlp->has_last_fix) {
        cached_nlp_fix     = nlp->last_fix;
        has_cached_nlp_fix = 1;
        cached_nlp_mono_ms = nlp->last_resolve_mono_ms;
    }

    if (nlp && !bridge_dnsproxy_has_ipc_override(nlp->cfg.privacy_conf_path)) {
        (void)dijun_nlp_reload_privacy_conf(nlp, 0);
        bridge_dnsproxy_init_priv_base(nlp->cfg.privacy_conf_path,
                                       nlp->privacy_conf_present ? 0 : nlp->cfg.offline_privacy_mode,
                                       nlp->cfg.offline_privacy_mode);
    }

    SessionMirrorCtx mctx;
    memset(&mctx, 0, sizeof(mctx));
    mctx.nlp_enabled       = nlp_enabled;
    mctx.nlp_qepo_enabled  = nlp_qepo_enabled;
    mctx.nlp_emit_hw_loc   = allow_nlp_evt_loc;
    mctx.last_src          = has_cached_nlp_fix ? (int)cached_nlp_fix.source : 0;
    mctx.hw_fix_ok         = 0;
    mctx.nlp_fix_ok        = has_cached_nlp_fix ? 1 : 0;
    mctx.last_offline_priv = bridge_dnsproxy_is_offline(NULL) ? 1 : 0;
    mctx.net_connected     = bridge_probe_net_connected();
    atomic_store_explicit(&g_bridge_net_connected, mctx.net_connected, memory_order_relaxed);
    mctx.pos_mode          = (mctx.last_offline_priv || !mctx.net_connected)
                                 ? MTK_GPS_POSITION_MODE_STANDALONE
                                 : MTK_GPS_POSITION_MODE_MS_BASED;
    mctx.last_epo_rc       = (nlp_enabled && !nlp_qepo_enabled && !mctx.last_offline_priv)
                                 ? -ENOENT
                                 : (nlp ? nlp->last_epo_rc : 0);
    mctx.last_epo_bytes     = nlp ? nlp->last_epo_bytes : 0u;
    mctx.last_epo_curl_rc    = nlp ? nlp->epo_last_curl_rc : 0;
    mctx.last_epo_http_code  = nlp ? nlp->epo_last_http_code : 0;
    mctx.last_epo_write_errno = nlp ? nlp->epo_write_errno : 0;
    snprintf(mctx.last_epo_fail_stage, sizeof(mctx.last_epo_fail_stage), "%s",
             (nlp && nlp->epo_fail_stage[0]) ? nlp->epo_fail_stage : "none");
    {
        DijunEpo5Probe init_ep;
        bridge_probe_epo_5files(&init_ep);
        mctx.epo_ready = (mctx.last_epo_rc == 0 && mctx.last_epo_bytes >= DIJUN_NLP_EPO_RECORD_BYTES) ? 1 : 0;
        bridge_sync_epo_from_probe(&mctx, nlp_qepo_enabled, &init_ep);
    }
    mctx.handoff_state     = DIJUN_HANDOFF_IDLE;
    snprintf(mctx.last_stage, sizeof(mctx.last_stage), "%s", has_cached_nlp_fix ? "last_fix" : "startup");
    snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "%s",
             dijun_nlp_classify_err_stage(mctx.last_stage, mctx.last_offline_priv,
                                          0u, 0u, 0, 0, (mctx.hw_fix_ok || mctx.nlp_fix_ok)));
    snprintf(mctx.last_lib, sizeof(mctx.last_lib), "%s", dijun_nlp_curl_lib_name());

    DijunNlpWorker nlp_worker;
    memset(&nlp_worker, 0, sizeof(nlp_worker));
    nlp_worker.wake_pipe[0] = -1;
    nlp_worker.wake_pipe[1] = -1;
    if (nlp_enabled) {
        if (nlp_worker_start(&nlp_worker, nlp, cfg->loc_engine_sock) != 0) {
            nlp_enabled = 0;
            mctx.nlp_enabled = 0;
        }
    }

    char nmea_line[256];
    size_t nmea_pos = 0u;
    uint8_t *io_buf = (uint8_t *)malloc(DIJUN_GNSS_MAX_PAYLOAD);
    if (!io_buf) {
        nlp_worker_stop(&nlp_worker);
        return;
    }

    while (!bridge_is_stopping()) {
        uint64_t now = monotonic_ms();
        int need_agnss_replay = agnss_cache_is_pending(agnss_cache);
        int active_stream = (enabled || started || meas_enabled) ? 1 : 0;

        if (bridge_agnss_reap_if_exited(now, active_stream)) {
            flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                        NULL, NULL, now);
        }
        if (active_stream && bridge_use_native_agnss() && !bridge_agnss_is_running()) {
            int prev_sr = bridge_agnss_is_sap_ready();
            (void)bridge_agnss_try_open_dev(!cfg->mock_mode, now, 0);
            if (prev_sr != bridge_agnss_is_sap_ready()) {
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, now);
            }
        }

        if (!cfg->mock_mode && (enabled || started) && nmea_fd < 0 && now >= next_nmea_try_ms) {
            const char *cand_dev = resolve_gnss_hw_dev_node(cfg);
            if (cand_dev != NULL) {
                nmea_fd = open(cand_dev, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
                if (nmea_fd >= 0) {
                    nmea_backoff_idx = 0;
                    bridge_log("hw_gnss_dev_opened=%s", cand_dev);
                }
            }
            if (nmea_fd < 0) {
                next_nmea_try_ms = now + compute_nmea_backoff_ms(nmea_backoff_idx);
                if (nmea_backoff_idx < 8) nmea_backoff_idx++;
            }
        }

        if (!cfg->mock_mode && cfg->use_sidecar && sc_fd < 0 && !sc_suspended && now >= next_sc_try_ms) {
            int cfd = connect_sidecar_nonblock(cfg->sidecar_sock);
            if (cfd >= 0) {
                sc_fd = cfd;
                sc_connected_ms = now;
                sc_got_frame = 0;
                bridge_reset_hw_feed_session(&nstate, &hw_feed_gate);
                /* R2-5: Probe latest nlp_privacy.conf and real route state synchronously before replay. */
                mctx.last_offline_priv = bridge_dnsproxy_is_offline(NULL) ? 1 : 0;
                mctx.net_connected     = bridge_probe_net_connected();
                atomic_store_explicit(&g_bridge_net_connected, mctx.net_connected, memory_order_relaxed);
                mctx.pos_mode          = (mctx.last_offline_priv || !mctx.net_connected)
                                             ? MTK_GPS_POSITION_MODE_STANDALONE
                                             : MTK_GPS_POSITION_MODE_MS_BASED;
                int replay_ok = 1;
                DijunGnssWireAgnssServer cached_srv;
                uint64_t cached_gen = 0ULL;
                int has_srv = agnss_cache_snapshot(agnss_cache, &cached_srv, &cached_gen, NULL);
                bridge_log("sidecar_connected=%s enabled=%d started=%d meas=%d has_agnss=%d priv=%d net=%d mode=%d",
                           cfg->sidecar_sock, enabled, started, meas_enabled, has_srv,
                           mctx.last_offline_priv, mctx.net_connected, mctx.pos_mode);
                if (replay_ok) {
                    if (sync_privacy_and_net_to_sidecar(sc_fd, mctx.last_offline_priv, mctx.net_connected) != 0) {
                        replay_ok = 0;
                    }
                }
                if (replay_ok && (enabled || started)) {
                    if (send_frame(sc_fd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) != 0) replay_ok = 0;
                }
                if (replay_ok && has_srv && !mctx.last_offline_priv) {
                    if (send_frame(sc_fd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER,
                                   &cached_srv, sizeof(cached_srv)) == 0) {
                        uint32_t rcnt = agnss_cache_mark_sent(agnss_cache, cached_gen, 1);
                        nstate.agps_injected_count++;
                        bridge_log("agnss_server_replayed type=%u port=%d host_len=%zu count=%u",
                                   (unsigned)cached_srv.agnss_type, cached_srv.port,
                                   strnlen(cached_srv.host, sizeof(cached_srv.host)), rcnt);
                    } else {
                        replay_ok = 0;
                    }
                }
                if (replay_ok && !mctx.last_offline_priv) {
                    DijunGnssWireRefLoc c_ref;
                    uint64_t c_rgen = 0ULL;
                    if (agnss_cache_snapshot_ref_loc(agnss_cache, &c_ref, &c_rgen, NULL)) {
                        if (send_frame(sc_fd, DIJUN_GNSS_CMD_SET_REF_LOCATION,
                                       &c_ref, sizeof(c_ref)) == 0) {
                            agnss_cache_mark_ref_loc_sent(agnss_cache, c_rgen);
                            nstate.agps_injected_count++;
                            bridge_log("agnss_ref_loc_replayed mcc=%u", (unsigned)c_ref.mcc);
                        } else {
                            replay_ok = 0;
                        }
                    }
                    DijunGnssWireSetId c_sid;
                    uint64_t c_sgen = 0ULL;
                    if (replay_ok && agnss_cache_snapshot_set_id(agnss_cache, &c_sid, &c_sgen, NULL)) {
                        if (send_frame(sc_fd, DIJUN_GNSS_CMD_SET_SET_ID,
                                       &c_sid, sizeof(c_sid)) == 0) {
                            agnss_cache_mark_set_id_sent(agnss_cache, c_sgen);
                            nstate.agps_injected_count++;
                            bridge_log("agnss_set_id_replayed type=%u", (unsigned)c_sid.setid_type);
                        } else {
                            replay_ok = 0;
                        }
                    }
                }
                if (replay_ok && meas_enabled) {
                    if (send_frame(sc_fd, DIJUN_GNSS_CMD_MEAS_ENABLE, NULL, 0u) != 0) replay_ok = 0;
                }
                if (replay_ok && started) {
                    bridge_sync_screen_brightness(backlight_path);
                    int64_t r_utc = realtime_ms();
                    int utc_ok = dijun_gnss_utc_time_is_valid(r_utc);
                    if (utc_ok) {
                        int32_t t_unc = bridge_effective_time_unc_ms(mctx.last_offline_priv,
                                                                     mctx.net_connected);
                        DijunGnssWireAgpsTime itime;
                        itime.time_ms        = r_utc;
                        itime.time_ref_ms    = (int64_t)monotonic_ms();
                        itime.uncertainty_ms = t_unc;
                        itime.reserved       = 0u;
                        if (send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_TIME, &itime, sizeof(itime)) != 0) {
                            replay_ok = 0;
                        } else {
                            mctx.offline_utc_injected = 1;
                            mctx.last_time_unc_ms     = t_unc;
                        }
                    } else {
                        mctx.offline_utc_injected = 0;
                        mctx.last_time_unc_ms     = 0;
                        bridge_log("skip-inject-time reason=invalid_rtc utc_ms=%lld", (long long)r_utc);
                    }
                    if (replay_ok && send_frame(sc_fd, DIJUN_GNSS_CMD_START, NULL, 0u) != 0) {
                        replay_ok = 0;
                    } else if (replay_ok) {
                        nstate.cmd_start_tx++;
                        int inj_from_nlp = 0;
                        /* b000045-r2 P0-3: restore R6 order (CMD_START strictly BEFORE INJECT_LOCATION)
                         * and wait until T800 mnld signals agps_ready_cnt > 0. */
                        if (!bridge_agps_ready_for_loc_inject()) {
                            if (nlp_inject_agps && !session_agps_ref_injected) {
                                agps_deferred_wait_ready = 1;
                                agps_defer_deadline_ms = now + 30000ULL;
                                agps_ready_poll_ms = now + 100ULL;
                                if (!agps_defer_logged) {
                                    agps_defer_logged = 1;
                                    bridge_log("agps-ref-deferred via=reconnect reason=agps_not_ready");
                                }
                            }
                        } else {
                            if (nlp_inject_agps && !session_agps_ref_injected && has_cached_nlp_fix &&
                                mctx.net_connected && !mctx.last_offline_priv &&
                                now >= cached_nlp_mono_ms && (now - cached_nlp_mono_ms) <= 60000ULL &&
                                dijun_nlp_source_may_inject_agps(&cached_nlp_fix)) {
                                float san_acc = DIJUN_GNSS_AGPS_NLP_MIN_ACC_M;
                                if (bridge_sanitize_agps_loc_acc(cached_nlp_fix.accuracy_m, 0,
                                                                 now - cached_nlp_mono_ms, &san_acc) == 0) {
                                    DijunGnssWireAgpsLoc iloc;
                                    memset(&iloc, 0, sizeof(iloc));
                                    iloc.latitude   = cached_nlp_fix.latitude;
                                    iloc.longitude  = cached_nlp_fix.longitude;
                                    iloc.accuracy_m = san_acc;
                                    if (send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &iloc, sizeof(iloc)) == 0) {
                                        nstate.agps_injected_count++;
                                        nstate.agps_ref_injected_cnt++;
                                        session_agps_ref_injected = 1;
                                        agps_deferred_wait_ready = 0;
                                        last_agps_inj_ms = now;
                                        inj_from_nlp = 1;
                                        if (!session_hw_locked && mctx.handoff_state < DIJUN_HANDOFF_HW_TRACKING_LOW_SV) {
                                            mctx.handoff_state = DIJUN_HANDOFF_AGPS_EPO_INJECTED;
                                        }
                                        bridge_log("agps-ref-injected via=reconnect src=%d acc=%.1fm total=%u",
                                                   (int)cached_nlp_fix.source, (double)iloc.accuracy_m,
                                                   nstate.agps_ref_injected_cnt);
                                    } else {
                                        replay_ok = 0;
                                    }
                                }
                            }
                            if (replay_ok && !inj_from_nlp && !session_agps_ref_injected) {
                                int lfrc = bridge_try_inject_last_fix(sc_fd, r_utc, &nstate);
                                if (lfrc < 0) {
                                    replay_ok = 0;
                                } else if (lfrc > 0) {
                                    mctx.last_fix_injected = 1;
                                    session_agps_ref_injected = 1;
                                    agps_deferred_wait_ready = 0;
                                    last_agps_inj_ms = now;
                                } else {
                                    mctx.last_fix_injected = 0;
                                }
                            }
                        }
                        if (replay_ok) {
                            flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                        NULL, NULL, monotonic_ms());
                        }
                    }
                } else if (replay_ok) {
                    flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                NULL, NULL, monotonic_ms());
                }
                if (!replay_ok) {
                    sc_last_drop_ms = monotonic_ms();
                    drop_sidecar_conn(&sc_fd, sc_last_drop_ms, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      active_stream, agnss_cache, &nstate, &hw_feed_gate);
                }
            } else {
                int bms = compute_sidecar_backoff_ms_ex(sc_backoff_idx, active_stream,
                                                        need_agnss_replay);
                if (bms < 0) {
                    sc_suspended = 1;
                } else {
                    next_sc_try_ms = monotonic_ms() + (uint64_t)bms;
                    if (sc_backoff_idx < 16) sc_backoff_idx++;
                }
            }
        }

        /* Compute exact event-driven poll() timeout (-1 when idle for #10B deep sleep). */
        now = monotonic_ms();
        int poll_timeout_ms = -1;
        need_agnss_replay = agnss_cache_is_pending(agnss_cache);
        active_stream = (enabled || started || meas_enabled) ? 1 : 0;
        if (!cfg->mock_mode && (enabled || started) && nmea_fd < 0 && resolve_gnss_hw_dev_node(cfg) != NULL) {
            poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, next_nmea_try_ms);
        }
        if (!cfg->mock_mode && cfg->use_sidecar && sc_fd < 0 && !sc_suspended) {
            poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, next_sc_try_ms);
        }
        if (nlp_qepo_enabled && started && !mctx.last_offline_priv && mctx.net_connected &&
            next_epo_check_ms != 0ULL) {
            poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, next_epo_check_ms);
        }
        if (started && !mctx.net_connected && next_net_check_ms != 0ULL) {
            poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, next_net_check_ms);
        }
        if (cfg->mock_mode && started) {
            poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, next_tick_ms);
        } else if (nlp_enabled && started) {
            if (!nlp_worker_is_busy(&nlp_worker)) {
                uint64_t nlp_due = start_mono_ms + (uint64_t)nlp_delay_ms;
                if (next_nlp_emit_ms > nlp_due) nlp_due = next_nlp_emit_ms;
                if (nstate.last_hw_fix_ms != 0ULL) {
                    uint64_t stale_at = nstate.last_hw_fix_ms + 5000ULL;
                    if (stale_at > nlp_due) nlp_due = stale_at;
                }
                poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, nlp_due);
                if (!session_agps_ref_injected && next_agps_try_ms != 0ULL) {
                    poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, next_agps_try_ms);
                }
            }
            if (!session_hw_locked && !session_degraded_logged &&
                !session_agps_ref_injected && !mctx.epo_ready &&
                mctx.handoff_state == DIJUN_HANDOFF_COLD_ACQUIRING) {
                poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now,
                                                    start_mono_ms + (uint64_t)offline_degrade_ms);
            }
        }
        /* Wake up at exact 5s low-SV hysteresis deadline even if sidecar stops sending EVT_LOCATION. */
        if (started && session_hw_locked && low_sv_since_ms != 0ULL) {
            poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, low_sv_since_ms + 5000ULL);
        }
        /* Bounded poll solely while a started session awaits initial mnld AGPS_READY. */
        if (started && sc_fd >= 0 && nlp_inject_agps && agps_deferred_wait_ready &&
            !session_agps_ref_injected) {
            if (now < agps_defer_deadline_ms) {
                poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, agps_ready_poll_ms);
            } else {
                agps_deferred_wait_ready = 0;
            }
        }

        if (active_stream) {
            int agnss_tmo = bridge_agnss_compute_timeout_ms(active_stream, !cfg->mock_mode, now);
            if (agnss_tmo >= 0 && (poll_timeout_ms < 0 || agnss_tmo < poll_timeout_ms)) {
                poll_timeout_ms = agnss_tmo;
            }
        }
        struct pollfd pfds[8];
        int nfds = 0;
        pfds[nfds].fd = client_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        int sc_idx = -1, nm_idx = -1, sig_idx = -1, nlp_idx = -1;
        int ag_idx = -1, ue_idx = -1, in_idx = -1;
        if (sc_fd >= 0) {
            sc_idx = nfds;
            pfds[nfds].fd = sc_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        if (nmea_fd >= 0) {
            nm_idx = nfds;
            pfds[nfds].fd = nmea_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        if (nlp_enabled && nlp_worker.wake_pipe[0] >= 0) {
            nlp_idx = nfds;
            pfds[nfds].fd = nlp_worker.wake_pipe[0]; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        int ag_exit_fd = bridge_agnss_get_exit_fd();
        if (ag_exit_fd >= 0) {
            ag_idx = nfds;
            pfds[nfds].fd = ag_exit_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        if (smon && smon->uevent_fd >= 0) {
            ue_idx = nfds;
            pfds[nfds].fd = smon->uevent_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        if (smon && smon->inotify_fd >= 0) {
            in_idx = nfds;
            pfds[nfds].fd = smon->inotify_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        if (g_sig_pipe[0] >= 0) {
            sig_idx = nfds;
            pfds[nfds].fd = g_sig_pipe[0]; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }

        int prc = poll(pfds, (nfds_t)nfds, poll_timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (sig_idx >= 0 && (pfds[sig_idx].revents & POLLIN) != 0) {
            drain_sig_pipe();
            if (bridge_is_stopping()) break;
        }
        if (ag_idx >= 0 && (pfds[ag_idx].revents & POLLIN) != 0) {
            uint64_t rnow = monotonic_ms();
            if (bridge_agnss_reap_if_exited(rnow, active_stream)) {
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, rnow);
            }
        }
        if (smon &&
            ((ue_idx >= 0 && (pfds[ue_idx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) ||
             (in_idx >= 0 && (pfds[in_idx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0))) {
            int sync_bri = 0;
            if (ue_idx >= 0 &&
                (pfds[ue_idx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                screen_monitor_drain_uevent(smon, pfds[ue_idx].revents)) {
                sync_bri = 1;
            }
            if (in_idx >= 0 &&
                (pfds[in_idx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                screen_monitor_drain_inotify(smon, pfds[in_idx].revents)) {
                sync_bri = 1;
            }
            if (sync_bri) {
                bridge_sync_screen_brightness(backlight_path);
            }
        }

        /* Drain async NLP / EPO worker completions without blocking event loop */
        if (nlp_idx >= 0 && (pfds[nlp_idx].revents & POLLIN) != 0) {
            nlp_worker_drain_pipe(&nlp_worker);
            int got_res = 0, res_ok = 0, got_epo = 0, epo_rc = mctx.last_epo_rc;
            int epo_curl_rc = mctx.last_epo_curl_rc, epo_http = mctx.last_epo_http_code;
            int epo_werrno = mctx.last_epo_write_errno;
            int l_curl_rc = mctx.last_curl_rc, l_http = mctx.last_http;
            int l_off_priv = mctx.last_offline_priv;
            uint32_t l_aps = mctx.last_aps, l_cells = mctx.last_cells;
            uint32_t l_feed_ok = nstate.hw_feed_engine_cnt;
            size_t epo_bytes = mctx.last_epo_bytes;
            uint64_t res_ms = 0ULL;
            DijunNlpFix res_fix;
            char l_lib[48], l_stage[32], epo_stage[16];
            memset(&res_fix, 0, sizeof(res_fix));
            snprintf(l_lib, sizeof(l_lib), "%s", mctx.last_lib);
            snprintf(l_stage, sizeof(l_stage), "%s", mctx.last_stage);
            snprintf(epo_stage, sizeof(epo_stage), "%s",
                     mctx.last_epo_fail_stage[0] ? mctx.last_epo_fail_stage : "none");

            pthread_mutex_lock(&nlp_worker.mu);
            l_off_priv = nlp_worker.offline_privacy_mode ? 1 : 0;
            l_feed_ok  = nlp_worker.hw_feed_engine_ok;
            if (nlp_worker.has_result) {
                got_res    = 1;
                res_ok     = nlp_worker.result_ok;
                res_fix    = nlp_worker.result_fix;
                res_ms     = nlp_worker.result_mono_ms;
                l_curl_rc  = nlp_worker.last_curl_rc;
                l_http     = nlp_worker.last_http_code;
                l_aps      = nlp_worker.last_n_aps;
                l_cells    = nlp_worker.last_n_cells;
                snprintf(l_lib, sizeof(l_lib), "%s", nlp_worker.last_curl_lib);
                snprintf(l_stage, sizeof(l_stage), "%s", nlp_worker.last_err_stage);
                nlp_worker.has_result = 0;
            }
            if (nlp_worker.epo_done_flag) {
                got_epo     = 1;
                epo_rc      = nlp_worker.epo_rc;
                epo_bytes   = nlp_worker.epo_bytes;
                epo_curl_rc = nlp_worker.epo_last_curl_rc;
                epo_http    = nlp_worker.epo_last_http_code;
                epo_werrno  = nlp_worker.epo_write_errno;
                snprintf(epo_stage, sizeof(epo_stage), "%s",
                         nlp_worker.epo_fail_stage[0] ? nlp_worker.epo_fail_stage : "none");
                if (!got_res) {
                    if (epo_rc == -EPERM) {
                        snprintf(l_stage, sizeof(l_stage), "privacy_block");
                    } else if (l_off_priv == 0 && strcmp(l_stage, "privacy_block") == 0) {
                        snprintf(l_stage, sizeof(l_stage), "%s",
                                 nlp_worker.last_err_stage[0] ? nlp_worker.last_err_stage : "none");
                    } else if ((strcmp(l_stage, "startup") == 0 || strcmp(l_stage, "none") == 0) &&
                               nlp_worker.last_err_stage[0]) {
                        snprintf(l_stage, sizeof(l_stage), "%s", nlp_worker.last_err_stage);
                    }
                }
                nlp_worker.epo_done_flag = 0;
            }
            pthread_mutex_unlock(&nlp_worker.mu);

            int prev_offline_priv = mctx.last_offline_priv;
            int eff_off_priv = bridge_dnsproxy_is_offline(NULL) ? 1 : 0;
            if (!bridge_dnsproxy_has_ipc_override(NULL)) {
                eff_off_priv = l_off_priv;
            }
            mctx.last_offline_priv = eff_off_priv;
            if (l_feed_ok != nstate.hw_feed_engine_cnt) {
                nstate.hw_feed_engine_cnt = l_feed_ok;
                if (!got_epo && !got_res) {
                    flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                                NULL, NULL, monotonic_ms());
                }
            }
            if (eff_off_priv != prev_offline_priv) {
                bridge_dnsproxy_sync_priv_hint(NULL, eff_off_priv);
                mctx.pos_mode = (eff_off_priv || !mctx.net_connected)
                                    ? MTK_GPS_POSITION_MODE_STANDALONE
                                    : MTK_GPS_POSITION_MODE_MS_BASED;
                if (sc_fd >= 0 && sync_privacy_and_net_to_sidecar(sc_fd, eff_off_priv, mctx.net_connected) != 0) {
                    sc_last_drop_ms = monotonic_ms();
                    drop_sidecar_conn(&sc_fd, sc_last_drop_ms, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      active_stream, agnss_cache, &nstate, &hw_feed_gate);
                }
            }
            if (got_epo) {
                uint64_t enow = monotonic_ms();
                DijunEpo5Probe ep_now;
                bridge_probe_epo_5files(&ep_now);
                mctx.last_epo_rc        = epo_rc;
                mctx.last_epo_bytes     = epo_bytes;
                mctx.last_epo_curl_rc    = epo_curl_rc;
                mctx.last_epo_http_code  = epo_http;
                mctx.last_epo_write_errno = epo_werrno;
                snprintf(mctx.last_epo_fail_stage, sizeof(mctx.last_epo_fail_stage), "%s", epo_stage);
                uint64_t sched_backoff_ms = 0ULL;
                if ((epo_rc == 0 && epo_bytes >= DIJUN_NLP_EPO_RECORD_BYTES) ||
                    (ep_now.mask != 0u && ep_now.fresh_7d)) {
                    mctx.epo_ready = 1;
                    bridge_sync_epo_from_probe(&mctx, nlp_qepo_enabled, &ep_now);
                    epo_fail_streak = 0;
                    sched_backoff_ms = (started && mctx.net_connected && !mctx.last_offline_priv) ? 300000ULL : 0ULL;
                    next_epo_check_ms = (sched_backoff_ms > 0ULL) ? (enow + sched_backoff_ms) : 0ULL;
                    if (started && !session_hw_locked &&
                        (mctx.handoff_state == DIJUN_HANDOFF_COLD_ACQUIRING ||
                         mctx.handoff_state == DIJUN_HANDOFF_OFFLINE_DEGRADED)) {
                        mctx.handoff_state = DIJUN_HANDOFF_AGPS_EPO_INJECTED;
                    }
                } else if (epo_rc == -EPERM || mctx.last_offline_priv) {
                    mctx.epo_ready = 0;
                    sched_backoff_ms = started ? 300000ULL : 0ULL;
                    next_epo_check_ms = started ? (enow + sched_backoff_ms) : 0ULL;
                } else if (!mctx.net_connected || epo_rc == -ENETUNREACH) {
                    /* Pause Q-EPO polling completely while offline; re-armed when network returns. */
                    bridge_sync_epo_from_probe(&mctx, nlp_qepo_enabled, &ep_now);
                    mctx.epo_ready = (ep_now.mask != 0u && ep_now.fresh_7d) ? 1 : 0;
                    next_epo_check_ms = 0ULL;
                    if (started && next_net_check_ms == 0ULL) {
                        next_net_check_ms = enow + (uint64_t)net_recheck_ms;
                    }
                } else {
                    mctx.epo_ready = 0;
                    if (started) {
                        /* Exponential EPO backoff (10s->20s->40s->80s->160s->300s cap),
                         * strictly gated by started==1 to protect #10B idle deep sleep! */
                        sched_backoff_ms = dijun_nlp_compute_epo_backoff_ms(
                            epo_fail_streak, epo_retry_base_ms, DIJUN_GNSS_EPO_RETRY_MAX_MS);
                        if (epo_fail_streak < 16) epo_fail_streak++;
                        next_epo_check_ms = enow + sched_backoff_ms;
                    } else {
                        next_epo_check_ms = 0ULL;
                    }
                }
                if (!got_res) {
                    snprintf(mctx.last_stage, sizeof(mctx.last_stage), "%s", l_stage);
                    snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "%s",
                             dijun_nlp_classify_err_stage(mctx.last_stage, mctx.last_offline_priv,
                                                          mctx.last_aps, mctx.last_cells,
                                                          mctx.last_curl_rc, mctx.last_http,
                                                          (epo_rc == -EPERM) ? 0 : (mctx.hw_fix_ok || mctx.nlp_fix_ok)));
                }
                bridge_log("epo-refresh rc=%d bytes=%zu epo_curl_rc=%d epo_http=%d stage=%s write_errno=%d ready=%d started=%d backoff_ms=%llu lib=%s priv=%d",
                           epo_rc, epo_bytes, epo_curl_rc, epo_http, epo_stage, epo_werrno,
                           mctx.epo_ready, started, (unsigned long long)sched_backoff_ms,
                           l_lib, mctx.last_offline_priv);
                bridge_emit_milestone_warn("QEPO_STATUS", mctx.pos_mode, mctx.net_connected,
                                           mctx.last_time_unc_ms, nstate.sv_peak, nstate.cn0_peak,
                                           nstate.last_sess_s, mctx.hw_fix_ok, mctx.nlp_fix_ok,
                                           mctx.epo_ready, mctx.last_epo_rc, mctx.last_epo_bytes,
                                           mctx.last_epo_fail_stage);
                if (!got_res) {
                    flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                                NULL, NULL, enow);
                }
            }
            if (got_res) {
                uint64_t rnow = monotonic_ms();
                int valid_res = (res_ok && is_valid_bridge_lat_lon(res_fix.latitude, res_fix.longitude)) ? 1 : 0;
                if (valid_res) {
                    cached_nlp_fix     = res_fix;
                    has_cached_nlp_fix = 1;
                    cached_nlp_mono_ms = res_ms;
                    next_agps_try_ms   = 0ULL;
                    uint64_t stale_thresh_ms = allow_nlp_evt_loc ? 15000ULL : 5000ULL;
                    int hw_stale = (nstate.last_hw_fix_ms == 0ULL) ||
                                   (rnow >= nstate.last_hw_fix_ms && (rnow - nstate.last_hw_fix_ms) >= stale_thresh_ms);
                    if (started && hw_stale && rnow >= start_mono_ms + (uint64_t)nlp_delay_ms &&
                        (!allow_nlp_evt_loc || cached_nlp_fix.accuracy_m < 150.0f)) {
                        uint32_t prev_agps = nstate.agps_injected_count;
                        int agps_ready_now = bridge_agps_ready_for_loc_inject();
                        int can_inj_agps = (sc_fd >= 0 && nlp_inject_agps && agps_ready_now) ? 1 : 0;
                        if (emit_nlp_assisted_fix(client_fd, sc_fd, &cached_nlp_fix,
                                                  can_inj_agps, allow_nlp_evt_loc, &nstate) != 0) {
                            sc_last_drop_ms = monotonic_ms();
                            drop_sidecar_conn(&sc_fd, sc_last_drop_ms, sc_connected_ms, sc_got_frame,
                                              &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                              active_stream, agnss_cache, &nstate, &hw_feed_gate);
                        } else if (can_inj_agps &&
                                   dijun_nlp_source_may_inject_agps(&cached_nlp_fix)) {
                            if (nstate.agps_injected_count == prev_agps) nstate.agps_injected_count++;
                            nstate.agps_ref_injected_cnt++;
                            session_agps_ref_injected = 1;
                            agps_deferred_wait_ready = 0;
                            last_agps_inj_ms = rnow;
                            if (!session_hw_locked &&
                                (mctx.handoff_state == DIJUN_HANDOFF_COLD_ACQUIRING ||
                                 mctx.handoff_state == DIJUN_HANDOFF_OFFLINE_DEGRADED)) {
                                mctx.handoff_state = DIJUN_HANDOFF_AGPS_EPO_INJECTED;
                            }
                        } else if (sc_fd >= 0 && nlp_inject_agps) {
                            if (cached_nlp_fix.source == DIJUN_NLP_SRC_IP) {
                                nstate.agps_ip_blocked_cnt++;
                                if (nstate.agps_ip_blocked_cnt <= 3u || (nstate.agps_ip_blocked_cnt % 15u) == 0u) {
                                    bridge_log("agps-inject-blocked reason=ip_source_async acc=%.1fm blocked=%u",
                                               (double)cached_nlp_fix.accuracy_m, nstate.agps_ip_blocked_cnt);
                                }
                            } else if (!agps_ready_now && !session_agps_ref_injected) {
                                agps_deferred_wait_ready = 1;
                                if (agps_defer_deadline_ms == 0ULL) agps_defer_deadline_ms = rnow + 30000ULL;
                                agps_ready_poll_ms = rnow + 100ULL;
                                if (!agps_defer_logged) {
                                    agps_defer_logged = 1;
                                    bridge_log("agps-ref-deferred via=async_emit reason=agps_not_ready");
                                }
                            }
                        }
                        next_nlp_emit_ms = rnow + (allow_nlp_evt_loc ? 2000ULL : 30000ULL);
                    } else if (started && sc_fd >= 0 && nlp_inject_agps) {
                        /* b000045-r2 P0-3: NEVER inject before CMD_START or while agps_ready_cnt == 0. */
                        if (dijun_nlp_source_may_inject_agps(&cached_nlp_fix)) {
                            if (!bridge_agps_ready_for_loc_inject()) {
                                agps_deferred_wait_ready = 1;
                                if (agps_defer_deadline_ms == 0ULL) agps_defer_deadline_ms = rnow + 30000ULL;
                                agps_ready_poll_ms = rnow + 100ULL;
                                if (!agps_defer_logged) {
                                    agps_defer_logged = 1;
                                    bridge_log("agps-ref-deferred via=async reason=agps_not_ready");
                                }
                            } else if (!session_agps_ref_injected ||
                                       last_agps_inj_ms == 0ULL ||
                                       (rnow >= last_agps_inj_ms && (rnow - last_agps_inj_ms) >= 30000ULL)) {
                                DijunGnssWireAgpsTime itime;
                                itime.time_ms        = realtime_ms();
                                itime.time_ref_ms    = (int64_t)rnow;
                                itime.uncertainty_ms = DIJUN_GNSS_ONLINE_TIME_UNC_MS;
                                itime.reserved       = 0u;
                                DijunGnssWireAgpsLoc iloc;
                                float san_acc = DIJUN_GNSS_AGPS_NLP_MIN_ACC_M;
                                if (bridge_sanitize_agps_loc_acc(cached_nlp_fix.accuracy_m, 0, 0ULL, &san_acc) == 0) {
                                    memset(&iloc, 0, sizeof(iloc));
                                    iloc.latitude   = cached_nlp_fix.latitude;
                                    iloc.longitude  = cached_nlp_fix.longitude;
                                    iloc.accuracy_m = san_acc;
                                    if (send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_TIME, &itime, sizeof(itime)) != 0 ||
                                        send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &iloc, sizeof(iloc)) != 0) {
                                        sc_last_drop_ms = rnow;
                                        drop_sidecar_conn(&sc_fd, rnow, sc_connected_ms, sc_got_frame,
                                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                                          active_stream, agnss_cache, &nstate, &hw_feed_gate);
                                    } else {
                                        mctx.last_time_unc_ms = itime.uncertainty_ms;
                                        nstate.agps_injected_count++;
                                        nstate.agps_ref_injected_cnt++;
                                        session_agps_ref_injected = 1;
                                        agps_deferred_wait_ready = 0;
                                        last_agps_inj_ms = rnow;
                                        if (!session_hw_locked &&
                                            (mctx.handoff_state == DIJUN_HANDOFF_COLD_ACQUIRING ||
                                             mctx.handoff_state == DIJUN_HANDOFF_OFFLINE_DEGRADED)) {
                                            mctx.handoff_state = DIJUN_HANDOFF_AGPS_EPO_INJECTED;
                                        }
                                        bridge_log("agps-ref-injected via=async src=%d acc=%.1fm total=%u handoff=%s",
                                                   (int)cached_nlp_fix.source, (double)iloc.accuracy_m,
                                                   nstate.agps_ref_injected_cnt,
                                                   handoff_state_name(mctx.handoff_state));
                                    }
                                }
                            }
                        } else if (cached_nlp_fix.source == DIJUN_NLP_SRC_IP) {
                            nstate.agps_ip_blocked_cnt++;
                            if (nstate.agps_ip_blocked_cnt <= 3u || (nstate.agps_ip_blocked_cnt % 15u) == 0u) {
                                bridge_log("agps-inject-blocked reason=ip_source_prestart acc=%.1fm blocked=%u",
                                           (double)cached_nlp_fix.accuracy_m, nstate.agps_ip_blocked_cnt);
                            }
                        }
                    } else if (!started && enabled && sc_fd >= 0 && nlp_inject_agps &&
                               cached_nlp_fix.source == DIJUN_NLP_SRC_IP) {
                        nstate.agps_ip_blocked_cnt++;
                        if (nstate.agps_ip_blocked_cnt <= 3u || (nstate.agps_ip_blocked_cnt % 15u) == 0u) {
                            bridge_log("agps-inject-blocked reason=ip_source_prestart acc=%.1fm blocked=%u",
                                       (double)cached_nlp_fix.accuracy_m, nstate.agps_ip_blocked_cnt);
                        }
                    }
                } else {
                    nlp_miss_cnt++;
                    if (nlp_miss_cnt <= 5u || (nlp_miss_cnt % 15u) == 0u) {
                        bridge_log("nlp-miss#%u stage=%s aps=%u cells=%u curl_rc=%d http=%d lib=%s priv=%d",
                                   nlp_miss_cnt, l_stage, l_aps, l_cells, l_curl_rc, l_http, l_lib,
                                   mctx.last_offline_priv);
                    }
                    if (started && !session_agps_ref_injected && !mctx.last_offline_priv &&
                        mctx.net_connected && session_agps_retries < 2u) {
                        uint64_t delay_ms = (session_agps_retries == 0u) ? 5000ULL : 10000ULL;
                        session_agps_retries++;
                        next_agps_try_ms = rnow + delay_ms;
                    } else {
                        next_agps_try_ms = 0ULL;
                    }
                    next_nlp_emit_ms = rnow + (allow_nlp_evt_loc ? 2000ULL : 30000ULL);
                }
                int keep_hw_ok = (!valid_res && nstate.last_hw_fix_ms != 0ULL &&
                                  mctx.hw_fix_ok != 0 &&
                                  strcmp(mctx.last_err_stage, "ok") == 0) ? 1 : 0;
                mctx.last_src     = valid_res ? (int)res_fix.source : 0;
                mctx.nlp_fix_ok   = valid_res ? 1 : 0;
                mctx.last_aps     = l_aps;
                mctx.last_cells   = l_cells;
                mctx.last_curl_rc = l_curl_rc;
                mctx.last_http    = l_http;
                snprintf(mctx.last_lib, sizeof(mctx.last_lib), "%s", l_lib);
                snprintf(mctx.last_stage, sizeof(mctx.last_stage), "%s", l_stage);
                if (keep_hw_ok) {
                    /* Preserve confirmed hardware GNSS fix status across late async NLP miss. */
                } else if (!valid_res && strcmp(l_stage, "rate_limited") == 0 &&
                    (strcmp(mctx.last_err_stage, "net_offline") == 0 ||
                     strcmp(mctx.last_err_stage, "no_aps_cells") == 0 ||
                     (mctx.last_offline_priv != 0 && strcmp(mctx.last_err_stage, "privacy_block") == 0) ||
                     strcmp(mctx.last_err_stage, "api_parse") == 0)) {
                    /* Preserve active concrete failure root cause across rate-limited retries. */
                } else {
                    snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "%s",
                             dijun_nlp_classify_err_stage(mctx.last_stage, mctx.last_offline_priv,
                                                          mctx.last_aps, mctx.last_cells,
                                                          mctx.last_curl_rc, mctx.last_http, valid_res));
                }
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, rnow);
            }
        }

        if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            DijunGnssFrameHdr hdr;
            if (recv_exact(client_fd, &hdr, sizeof(hdr), 500) != 0) break;
            if (hdr.magic != DIJUN_GNSS_WIRE_MAGIC || hdr.version != DIJUN_GNSS_WIRE_VERSION ||
                hdr.payload_len > DIJUN_GNSS_MAX_PAYLOAD) {
                break;
            }
            if (hdr.payload_len > 0u) {
                if (recv_exact(client_fd, io_buf, hdr.payload_len, 500) != 0) break;
            }
            uint64_t cnow = monotonic_ms();
            if (hdr.msg_type == DIJUN_GNSS_CMD_ENABLE) {
                enabled = 1;
                nmea_backoff_idx = 0;
                next_nmea_try_ms = 0ULL;
                if (sc_fd < 0 && cfg->use_sidecar) {
                    wake_sidecar_retry(cnow, &sc_backoff_idx, &sc_suspended,
                                       &next_sc_try_ms, sc_last_drop_ms);
                }
                bridge_agnss_wake_retry(cnow);
                (void)bridge_agnss_try_open_dev(!cfg->mock_mode, cnow, 0);
                bridge_log("cmd=ENABLE sc_fd=%d", sc_fd >= 0 ? 1 : 0);
                {
                    /* R2-5 + b000037 E: Sync live privacy toggle AND real net_connected to Sidecar before ENABLE. */
                    int live_priv = bridge_dnsproxy_is_offline(NULL) ? 1 : 0;
                    int live_net  = bridge_probe_net_connected();
                    int need_sync = (live_priv != mctx.last_offline_priv || live_net != mctx.net_connected) ? 1 : 0;
                    mctx.last_offline_priv = live_priv;
                    mctx.net_connected     = live_net;
                    atomic_store_explicit(&g_bridge_net_connected, live_net, memory_order_relaxed);
                    mctx.pos_mode          = (live_priv || !live_net)
                                                 ? MTK_GPS_POSITION_MODE_STANDALONE
                                                 : MTK_GPS_POSITION_MODE_MS_BASED;
                    if (need_sync && sc_fd >= 0 &&
                        sync_privacy_and_net_to_sidecar(sc_fd, live_priv, live_net) != 0) {
                        sc_last_drop_ms = cnow;
                        drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                          1, agnss_cache, &nstate, &hw_feed_gate);
                    }
                }
                bridge_sync_screen_brightness(backlight_path);
                if (sc_fd >= 0 && send_frame(sc_fd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) != 0) {
                    sc_last_drop_ms = cnow;
                    drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      1, agnss_cache, &nstate, &hw_feed_gate);
                }
                /* Ensure CN SUPL server is seeded before MNL starts if locationhub hasn't pushed one yet,
                 * strictly respecting offline_privacy_mode == 0. */
                if (!cfg->mock_mode && cfg->use_sidecar && !mctx.last_offline_priv) {
                    DijunGnssWireAgnssServer def_srv;
                    uint64_t def_gen = 0ULL;
                    if (agnss_cache_seed_default_if_empty(agnss_cache, &def_srv, &def_gen) && sc_fd >= 0) {
                        if (send_frame(sc_fd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER,
                                       &def_srv, sizeof(def_srv)) == 0) {
                            (void)agnss_cache_mark_sent(agnss_cache, def_gen, 0);
                            nstate.agps_injected_count++;
                            bridge_log("agnss_default_supl_seeded port=%d", def_srv.port);
                        }
                    }
                }
                if (nlp_enabled) {
                    int64_t prtc = realtime_ms();
                    /* ENABLE warmup: single passive probe only; keep next_epo_check_ms=0 while
                     * idle (started==0) so poll() sleeps at 0 Hz (#10B deep sleep). */
                    nlp_worker_request_nlp(&nlp_worker, cnow, prtc, 0);
                    if (nlp_qepo_enabled && !mctx.last_offline_priv && mctx.net_connected) {
                        nlp_worker_request_epo(&nlp_worker, cnow, prtc, 0);
                        last_epo_req_ms = cnow;
                    }
                    next_epo_check_ms = 0ULL;
                }
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_DISABLE) {
                if (started && start_mono_ms != 0ULL && cnow >= start_mono_ms) {
                    nstate.last_sess_s = (uint32_t)((cnow - start_mono_ms) / 1000ULL);
                }
                if (started) {
                    bridge_emit_milestone_warn("STOP", mctx.pos_mode, mctx.net_connected,
                                               mctx.last_time_unc_ms, nstate.sv_peak, nstate.cn0_peak,
                                               nstate.last_sess_s, mctx.hw_fix_ok, mctx.nlp_fix_ok,
                                               mctx.epo_ready, mctx.last_epo_rc, mctx.last_epo_bytes,
                                               mctx.last_epo_fail_stage);
                }
                mctx.sess_active = 0;
                enabled = 0;
                started = 0;
                next_epo_check_ms = 0ULL;
                next_net_check_ms = 0ULL;
                nstate.has_loc = 0;
                nstate.last_gga_fix_ms = 0ULL;
                nstate.last_sidecar_loc_ms = 0ULL;
                nstate.last_nmea_emit_allowed = 0;
                nstate.has_gga_alt = 0;
                nstate.last_gga_alt_ms = 0ULL;
                nstate.has_gga_geoid = 0;
                nstate.last_gga_geoid_ms = 0ULL;
                nstate.gga_sv_used = 0u;
                nstate.last_gga_sv_ms = 0ULL;
                nstate.sv_used_status = 0u;
                nstate.hw_sv_used = 0u;
                bridge_reset_hw_feed_session(&nstate, &hw_feed_gate);
                mctx.handoff_state = DIJUN_HANDOFF_IDLE;
                bridge_log("cmd=DISABLE sc_fd=%d", sc_fd >= 0 ? 1 : 0);
                if (nmea_fd >= 0) {
                    close(nmea_fd);
                    nmea_fd = -1;
                }
                if (sc_fd >= 0 && send_frame(sc_fd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u) != 0) {
                    sc_last_drop_ms = cnow;
                    drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      0, agnss_cache, &nstate, &hw_feed_gate);
                }
                bridge_sync_screen_brightness(backlight_path);
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_START) {
                enabled = 1;
                started = 1;
                start_mono_ms = cnow;
                next_nlp_emit_ms = 0ULL;
                next_agps_try_ms = 0ULL;
                nmea_backoff_idx = 0;
                next_nmea_try_ms = 0ULL;
                session_agps_ref_injected = 0;
                agps_deferred_wait_ready = 0;
                agps_defer_deadline_ms = 0ULL;
                agps_ready_poll_ms = 0ULL;
                agps_defer_logged = 0;
                session_agps_retries = 0u;
                session_hw_locked = 0;
                low_sv_since_ms = 0ULL;
                session_degraded_logged = 0;
                session_first_3d_fix_logged = 0;
                last_peak_hilog_ms = 0ULL;
                last_peak_hilog_sv = 0u;
                last_peak_hilog_cn0 = 0.0f;
                epo_fail_streak = 0;
                nstate.has_loc = 0;
                nstate.last_gga_fix_ms = 0ULL;
                nstate.last_sidecar_loc_ms = 0ULL;
                nstate.last_nmea_emit_allowed = 0;
                nstate.gga_sv_used = 0u;
                nstate.last_gga_sv_ms = 0ULL;
                nstate.has_gga_alt = 0;
                nstate.last_gga_alt_ms = 0ULL;
                nstate.has_gga_geoid = 0;
                nstate.last_gga_geoid_ms = 0ULL;
                nstate.sv_used_status = 0u;
                nstate.hw_sv_used = 0u;
                nstate.sv_peak = 0u;
                nstate.sv_tracked_cnt = 0u;
                nstate.sv_tracked_peak = 0u;
                nstate.l5_tracked_cnt = 0u;
                nstate.l5_tracked_peak = 0u;
                nstate.cn0_peak = 0.0f;
                bridge_reset_hw_feed_session(&nstate, &hw_feed_gate);
                nstate.meas_sv_max = 0u;
                nstate.gsv_sv_peak = 0u;
                nstate.last_sess_s = 0u;
                nstate.gsa_epoch_dirty = 1;
                mctx.sess_start_ms = cnow;
                mctx.sess_active = 1;
                mctx.hw_fix_ok = 0;
                DijunEpo5Probe start_ep;
                bridge_probe_epo_5files(&start_ep);
                bridge_sync_epo_from_probe(&mctx, nlp_qepo_enabled, &start_ep);
                mctx.handoff_state = mctx.epo_ready
                                         ? DIJUN_HANDOFF_AGPS_EPO_INJECTED
                                         : DIJUN_HANDOFF_COLD_ACQUIRING;
                if (sc_fd < 0 && cfg->use_sidecar) {
                    wake_sidecar_retry(cnow, &sc_backoff_idx, &sc_suspended,
                                       &next_sc_try_ms, sc_last_drop_ms);
                }
                bridge_agnss_wake_retry(cnow);
                (void)bridge_agnss_try_open_dev(!cfg->mock_mode, cnow, 0);
                bridge_log("cmd=START sc_fd=%d nlp_enabled=%d epo_ready=%d",
                           sc_fd >= 0 ? 1 : 0, nlp_enabled, mctx.epo_ready);
                DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_SESSION_BEGIN, .reserved = 0u };
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_STATUS, &ws, sizeof(ws));
                int live_priv = bridge_dnsproxy_is_offline(NULL) ? 1 : 0;
                int live_net  = bridge_probe_net_connected();
                int64_t rnow_utc = realtime_ms();
                if (!cfg->mock_mode && cfg->use_sidecar && !live_priv) {
                    DijunGnssWireAgnssServer def_srv;
                    uint64_t def_gen = 0ULL;
                    if (agnss_cache_seed_default_if_empty(agnss_cache, &def_srv, &def_gen) && sc_fd >= 0) {
                        if (send_frame(sc_fd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER,
                                       &def_srv, sizeof(def_srv)) == 0) {
                            (void)agnss_cache_mark_sent(agnss_cache, def_gen, 0);
                            nstate.agps_injected_count++;
                            bridge_log("agnss_default_supl_seeded port=%d", def_srv.port);
                        }
                    }
                }
                mctx.last_offline_priv    = live_priv;
                mctx.net_connected        = live_net;
                atomic_store_explicit(&g_bridge_net_connected, live_net, memory_order_relaxed);
                mctx.pos_mode             = (live_priv || !live_net)
                                                ? MTK_GPS_POSITION_MODE_STANDALONE
                                                : MTK_GPS_POSITION_MODE_MS_BASED;
                mctx.offline_utc_injected = 0;
                mctx.last_fix_injected    = 0;
                mctx.last_time_unc_ms     = 0;
                next_net_check_ms = (!live_net) ? (cnow + (uint64_t)net_recheck_ms) : 0ULL;
                /* Sync F5 screen_brightness BEFORE CMD_START so gnss_daemon exits screen-off
                 * power-save state prior to GPS_START(102) on T800 SAP. */
                bridge_sync_screen_brightness(backlight_path);
                if (sc_fd >= 0) {
                    /* Always sync live privacy + real net_connected BEFORE CMD_START so Sidecar
                     * selects STANDALONE whenever offline_privacy_mode==1 OR net_connected==0. */
                    int priv_sync_ok = (sync_privacy_and_net_to_sidecar(sc_fd, live_priv, live_net) == 0) ? 1 : 0;
                    int utc_ok = dijun_gnss_utc_time_is_valid(rnow_utc);
                    int time_ok = 1;
                    if (priv_sync_ok && utc_ok) {
                        int32_t t_unc = bridge_effective_time_unc_ms(live_priv, live_net);
                        DijunGnssWireAgpsTime itime;
                        itime.time_ms        = rnow_utc;
                        itime.time_ref_ms    = (int64_t)start_mono_ms;
                        itime.uncertainty_ms = t_unc;
                        itime.reserved       = 0u;
                        if (send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_TIME, &itime, sizeof(itime)) == 0) {
                            mctx.offline_utc_injected = 1;
                            mctx.last_time_unc_ms     = t_unc;
                        } else {
                            time_ok = 0;
                        }
                    } else if (priv_sync_ok && !utc_ok) {
                        bridge_log("skip-inject-time reason=invalid_rtc utc_ms=%lld", (long long)rnow_utc);
                    }
                    if (!priv_sync_ok || !time_ok ||
                        send_frame(sc_fd, DIJUN_GNSS_CMD_START, NULL, 0u) != 0) {
                        sc_last_drop_ms = cnow;
                        drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                          1, agnss_cache, &nstate, &hw_feed_gate);
                    } else {
                        nstate.cmd_start_tx++;
                        int inj_from_nlp = 0;
                        /* b000045-r2 P0-3: restore R6 order (CMD_START strictly BEFORE INJECT_LOCATION)
                         * and gate reference-location injection on T800 mnld agps_ready_cnt > 0. */
                        if (!bridge_agps_ready_for_loc_inject()) {
                            if (nlp_inject_agps) {
                                agps_deferred_wait_ready = 1;
                                agps_defer_deadline_ms = cnow + 30000ULL;
                                agps_ready_poll_ms = cnow + 100ULL;
                                if (!agps_defer_logged) {
                                    agps_defer_logged = 1;
                                    bridge_log("agps-ref-deferred via=start_cache reason=agps_not_ready");
                                }
                            }
                        } else {
                            if (nlp_inject_agps && live_net && !live_priv && has_cached_nlp_fix &&
                                cnow >= cached_nlp_mono_ms && (cnow - cached_nlp_mono_ms) <= 60000ULL &&
                                dijun_nlp_source_may_inject_agps(&cached_nlp_fix)) {
                                float san_acc = DIJUN_GNSS_AGPS_NLP_MIN_ACC_M;
                                if (bridge_sanitize_agps_loc_acc(cached_nlp_fix.accuracy_m, 0,
                                                                 cnow - cached_nlp_mono_ms, &san_acc) == 0) {
                                    DijunGnssWireAgpsLoc iloc;
                                    memset(&iloc, 0, sizeof(iloc));
                                    iloc.latitude   = cached_nlp_fix.latitude;
                                    iloc.longitude  = cached_nlp_fix.longitude;
                                    iloc.accuracy_m = san_acc;
                                    if (send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &iloc, sizeof(iloc)) == 0) {
                                        nstate.agps_injected_count++;
                                        nstate.agps_ref_injected_cnt++;
                                        session_agps_ref_injected = 1;
                                        agps_deferred_wait_ready = 0;
                                        inj_from_nlp = 1;
                                        last_agps_inj_ms = cnow;
                                        mctx.handoff_state = DIJUN_HANDOFF_AGPS_EPO_INJECTED;
                                        bridge_log("agps-ref-injected via=start_cache src=%d acc=%.1fm total=%u",
                                                   (int)cached_nlp_fix.source, (double)iloc.accuracy_m,
                                                   nstate.agps_ref_injected_cnt);
                                    } else {
                                        sc_last_drop_ms = cnow;
                                        drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                                          1, agnss_cache, &nstate, &hw_feed_gate);
                                    }
                                }
                            }
                            if (sc_fd >= 0 && !inj_from_nlp && !session_agps_ref_injected) {
                                int lfrc = bridge_try_inject_last_fix(sc_fd, rnow_utc, &nstate);
                                if (lfrc < 0) {
                                    sc_last_drop_ms = cnow;
                                    drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                                      1, agnss_cache, &nstate, &hw_feed_gate);
                                } else if (lfrc > 0) {
                                    mctx.last_fix_injected = 1;
                                    session_agps_ref_injected = 1;
                                    agps_deferred_wait_ready = 0;
                                    last_agps_inj_ms = cnow;
                                }
                            }
                        }
                    }
                }
                /* Trigger immediate background lookup (offlineOnly when net_connected==0) and
                 * EPO refresh ONLY when online and privacy==0 (zero Q-EPO DNS storm offline). */
                if (nlp_enabled) {
                    nlp_worker_request_nlp(&nlp_worker, cnow, rnow_utc, 1);
                    if (nlp_qepo_enabled && !live_priv && live_net) {
                        if (!mctx.epo_ready) {
                            if (last_epo_req_ms == 0ULL || cnow >= last_epo_req_ms + 5000ULL) {
                                nlp_worker_request_epo(&nlp_worker, cnow, rnow_utc, 1);
                                last_epo_req_ms = cnow;
                                next_epo_check_ms = 0ULL;
                            } else {
                                next_epo_check_ms = cnow + dijun_nlp_compute_epo_backoff_ms(
                                    0, epo_retry_base_ms, DIJUN_GNSS_EPO_RETRY_MAX_MS);
                            }
                        } else {
                            next_epo_check_ms = cnow + 300000ULL;
                        }
                    } else {
                        next_epo_check_ms = 0ULL;
                        if (!live_net && !live_priv && nlp_qepo_enabled) {
                            if (start_ep.mask != 0u && start_ep.fresh_7d) {
                                mctx.epo_ready = 1;
                                mctx.last_epo_rc = 0;
                                mctx.last_epo_curl_rc = 0;
                                if (start_ep.total_bytes > mctx.last_epo_bytes) {
                                    mctx.last_epo_bytes = start_ep.total_bytes;
                                }
                                snprintf(mctx.last_epo_fail_stage, sizeof(mctx.last_epo_fail_stage), "disk_cache");
                            } else {
                                mctx.last_epo_rc = -ENETUNREACH;
                                mctx.last_epo_curl_rc = 0;
                                snprintf(mctx.last_epo_fail_stage, sizeof(mctx.last_epo_fail_stage),
                                         (start_ep.mask != 0u) ? "stale_7d" : "net_offline");
                            }
                        }
                    }
                }
                bridge_emit_milestone_warn("START", mctx.pos_mode, mctx.net_connected,
                                           mctx.last_time_unc_ms, nstate.sv_peak, nstate.cn0_peak,
                                           nstate.last_sess_s, mctx.hw_fix_ok, mctx.nlp_fix_ok,
                                           mctx.epo_ready, mctx.last_epo_rc, mctx.last_epo_bytes,
                                           mctx.last_epo_fail_stage);
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, monotonic_ms());
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_STOP) {
                if (started && start_mono_ms != 0ULL && cnow >= start_mono_ms) {
                    nstate.last_sess_s = (uint32_t)((cnow - start_mono_ms) / 1000ULL);
                }
                mctx.sess_active = 0;
                started = 0;
                agps_deferred_wait_ready = 0;
                agps_defer_deadline_ms = 0ULL;
                agps_ready_poll_ms = 0ULL;
                agps_defer_logged = 0;
                next_epo_check_ms = 0ULL;
                next_net_check_ms = 0ULL;
                nstate.has_loc = 0;
                nstate.last_gga_fix_ms = 0ULL;
                nstate.last_sidecar_loc_ms = 0ULL;
                nstate.last_nmea_emit_allowed = 0;
                nstate.has_gga_alt = 0;
                nstate.last_gga_alt_ms = 0ULL;
                nstate.has_gga_geoid = 0;
                nstate.last_gga_geoid_ms = 0ULL;
                bridge_reset_hw_feed_session(&nstate, &hw_feed_gate);
                mctx.handoff_state = DIJUN_HANDOFF_IDLE;
                bridge_log("cmd=STOP hw=%u nlp=%u cmd_start_tx=%u nmea=%u sv=%u sv_peak=%u "
                           "cn0_peak=%.1f meas_sv_max=%u gsv_peak=%u sess_s=%u handoff=%u",
                           nstate.hw_emitted_count, nstate.nlp_emitted_count,
                           nstate.cmd_start_tx, nstate.nmea_rx_lines, nstate.sv_in_view,
                           nstate.sv_peak, (double)(isfinite(nstate.cn0_peak) ? nstate.cn0_peak : 0.0f),
                           nstate.meas_sv_max, nstate.gsv_sv_peak, nstate.last_sess_s,
                           nstate.hw_handoff_cnt);
                bridge_emit_milestone_warn("STOP", mctx.pos_mode, mctx.net_connected,
                                           mctx.last_time_unc_ms, nstate.sv_peak, nstate.cn0_peak,
                                           nstate.last_sess_s, mctx.hw_fix_ok, mctx.nlp_fix_ok,
                                           mctx.epo_ready, mctx.last_epo_rc, mctx.last_epo_bytes,
                                           mctx.last_epo_fail_stage);
                snprintf(mctx.last_stage, sizeof(mctx.last_stage), "stopped");
                if (strcmp(mctx.last_err_stage, "startup") == 0) {
                    snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "stopped");
                }
                bridge_sync_screen_brightness(backlight_path);
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, cnow);
                DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_SESSION_END, .reserved = 0u };
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_STATUS, &ws, sizeof(ws));
                if (sc_fd >= 0 && send_frame(sc_fd, DIJUN_GNSS_CMD_STOP, NULL, 0u) != 0) {
                    sc_last_drop_ms = cnow;
                    drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      enabled, agnss_cache, &nstate, &hw_feed_gate);
                }
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_MEAS_ENABLE) {
                meas_enabled = 1;
                if (sc_fd < 0 && cfg->use_sidecar) {
                    wake_sidecar_retry(cnow, &sc_backoff_idx, &sc_suspended,
                                       &next_sc_try_ms, sc_last_drop_ms);
                }
                bridge_log("cmd=MEAS_ENABLE sc_fd=%d", sc_fd >= 0 ? 1 : 0);
                if (sc_fd >= 0 && send_frame(sc_fd, DIJUN_GNSS_CMD_MEAS_ENABLE, NULL, 0u) != 0) {
                    sc_last_drop_ms = cnow;
                    drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      1, agnss_cache, &nstate, &hw_feed_gate);
                }
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_MEAS_DISABLE) {
                meas_enabled = 0;
                bridge_log("cmd=MEAS_DISABLE sc_fd=%d", sc_fd >= 0 ? 1 : 0);
                if (sc_fd >= 0 && send_frame(sc_fd, DIJUN_GNSS_CMD_MEAS_DISABLE, NULL, 0u) != 0) {
                    sc_last_drop_ms = cnow;
                    drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      (enabled || started), agnss_cache, &nstate, &hw_feed_gate);
                }
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_SET_AGNSS_SERVER) {
                DijunGnssWireAgpsAck ack;
                memset(&ack, 0, sizeof(ack));
                ack.cmd_opcode = hdr.msg_type;
                DijunGnssWireAgnssServer norm_srv;
                int vrc = dijun_gnss_validate_agnss_server(io_buf, hdr.payload_len, &norm_srv);
                if (vrc != 0) {
                    ack.status = clamp_ack_err(vrc);
                    ack.injected_count = nstate.agps_injected_count;
                    bridge_log("cmd=SET_AGNSS_SERVER reject rc=%d plen=%u", vrc, hdr.payload_len);
                } else {
                    /* Always cache validated server so Sidecar reconnect/privacy-exit replays it. */
                    uint64_t gen = agnss_cache_store(agnss_cache, &norm_srv, 1);
                    if (mctx.last_offline_priv) {
                        ack.status = clamp_ack_err(-EPERM);
                        bridge_log("cmd=SET_AGNSS_SERVER deferred_by_privacy=1 type=%u port=%d rc=%d",
                                   (unsigned)norm_srv.agnss_type, norm_srv.port, (int)ack.status);
                    } else if (sc_fd >= 0) {
                        int src = send_frame(sc_fd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER,
                                             &norm_srv, sizeof(norm_srv));
                        if (src == 0) {
                            (void)agnss_cache_mark_sent(agnss_cache, gen, 0);
                            nstate.agps_injected_count++;
                            ack.status = 0;
                            bridge_log("cmd=SET_AGNSS_SERVER sent type=%u port=%d host_len=%zu",
                                       (unsigned)norm_srv.agnss_type, norm_srv.port,
                                       strnlen(norm_srv.host, sizeof(norm_srv.host)));
                        } else {
                            agnss_cache_mark_pending(agnss_cache, gen);
                            sc_last_drop_ms = cnow;
                            drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                              &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                              active_stream, agnss_cache, &nstate, &hw_feed_gate);
                            ack.status = clamp_ack_err(src);
                            bridge_log("cmd=SET_AGNSS_SERVER cached_on_send_err rc=%d", src);
                        }
                    } else {
                        /* Real non-zero ACK when Sidecar is disconnected (never fake 0!). */
                        if (cfg->use_sidecar && !cfg->mock_mode) {
                            wake_sidecar_retry(cnow, &sc_backoff_idx, &sc_suspended,
                                               &next_sc_try_ms, sc_last_drop_ms);
                        }
                        ack.status = (int16_t)-ENOTCONN;
                        bridge_log("cmd=SET_AGNSS_SERVER cached_offline type=%u port=%d rc=%d",
                                   (unsigned)norm_srv.agnss_type, norm_srv.port, (int)ack.status);
                    }
                    ack.injected_count = nstate.agps_injected_count;
                }
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_AGPS_ACK, &ack, sizeof(ack));
            } else if (hdr.msg_type >= DIJUN_GNSS_CMD_INJECT_TIME && hdr.msg_type <= DIJUN_GNSS_CMD_SET_SET_ID) {
                DijunGnssWireAgpsAck ack;
                memset(&ack, 0, sizeof(ack));
                ack.cmd_opcode = hdr.msg_type;
                size_t min_len = 0u;
                int valid = 1;
                if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_TIME) {
                    min_len = sizeof(DijunGnssWireAgpsTime);
                } else if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION) {
                    min_len = sizeof(DijunGnssWireAgpsLoc);
                } else if (hdr.msg_type == DIJUN_GNSS_CMD_SET_REF_LOCATION) {
                    min_len = sizeof(DijunGnssWireRefLoc);
                } else if (hdr.msg_type == DIJUN_GNSS_CMD_DELETE_AIDING) {
                    min_len = sizeof(DijunGnssWireDeleteAiding);
                } else if (hdr.msg_type == DIJUN_GNSS_CMD_SET_SET_ID) {
                    min_len = sizeof(DijunGnssWireSetId);
                }
                if (hdr.payload_len < min_len) {
                    valid = 0;
                } else if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_TIME) {
                    DijunGnssWireAgpsTime itime;
                    memcpy(&itime, io_buf, sizeof(itime));
                    if (itime.time_ms <= 0 || itime.uncertainty_ms < 0) {
                        valid = 0;
                    }
                } else if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION) {
                    DijunGnssWireAgpsLoc iloc;
                    float san_acc = 0.0f;
                    memcpy(&iloc, io_buf, sizeof(iloc));
                    if (!is_valid_bridge_lat_lon(iloc.latitude, iloc.longitude) ||
                        bridge_sanitize_agps_loc_acc(iloc.accuracy_m, 2, 0ULL, &san_acc) != 0) {
                        valid = 0;
                    } else if (san_acc != iloc.accuracy_m) {
                        iloc.accuracy_m = san_acc;
                        memcpy(io_buf, &iloc, sizeof(iloc));
                    }
                } else if (hdr.msg_type == DIJUN_GNSS_CMD_SET_SET_ID) {
                    DijunGnssWireSetId sid;
                    memcpy(&sid, io_buf, sizeof(sid));
                    size_t slen = strnlen(sid.setid, sizeof(sid.setid));
                    if (slen == 0u || slen >= sizeof(sid.setid)) {
                        valid = 0;
                    }
                }
                if (!valid) {
                    ack.status = (int16_t)-EINVAL;
                } else if (hdr.msg_type == DIJUN_GNSS_CMD_SET_REF_LOCATION ||
                           hdr.msg_type == DIJUN_GNSS_CMD_SET_SET_ID) {
                    uint64_t rgen = 0ULL;
                    if (hdr.msg_type == DIJUN_GNSS_CMD_SET_REF_LOCATION) {
                        DijunGnssWireRefLoc ref;
                        memcpy(&ref, io_buf, sizeof(ref));
                        rgen = agnss_cache_store_ref_loc(agnss_cache, &ref, 1);
                    } else {
                        DijunGnssWireSetId sid;
                        memcpy(&sid, io_buf, sizeof(sid));
                        rgen = agnss_cache_store_set_id(agnss_cache, &sid, 1);
                    }
                    if (mctx.last_offline_priv) {
                        ack.status = clamp_ack_err(-EPERM);
                        bridge_log("cmd=0x%x deferred_by_privacy=1 rc=%d",
                                   (unsigned)hdr.msg_type, (int)ack.status);
                    } else if (sc_fd < 0) {
                        if (sc_suspended && cfg->use_sidecar && !cfg->mock_mode) {
                            wake_sidecar_retry(cnow, &sc_backoff_idx, &sc_suspended,
                                               &next_sc_try_ms, sc_last_drop_ms);
                        }
                        ack.status = (int16_t)-ENOTCONN;
                        bridge_log("cmd=0x%x cached_offline rc=%d",
                                   (unsigned)hdr.msg_type, (int)ack.status);
                    } else {
                        int src = send_frame(sc_fd, hdr.msg_type,
                                             hdr.payload_len ? io_buf : NULL, hdr.payload_len);
                        if (src == 0) {
                            if (hdr.msg_type == DIJUN_GNSS_CMD_SET_REF_LOCATION) {
                                agnss_cache_mark_ref_loc_sent(agnss_cache, rgen);
                            } else {
                                agnss_cache_mark_set_id_sent(agnss_cache, rgen);
                            }
                            nstate.agps_injected_count++;
                            ack.status = 0;
                        } else {
                            if (hdr.msg_type == DIJUN_GNSS_CMD_SET_REF_LOCATION) {
                                agnss_cache_mark_ref_loc_pending(agnss_cache, rgen);
                            } else {
                                agnss_cache_mark_set_id_pending(agnss_cache, rgen);
                            }
                            sc_last_drop_ms = cnow;
                            drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                              &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                              active_stream, agnss_cache, &nstate, &hw_feed_gate);
                            ack.status = clamp_ack_err(src);
                        }
                    }
                } else if (sc_fd < 0) {
                    /* Real non-zero ACK when Sidecar is disconnected (never fake 0!). */
                    if (sc_suspended && cfg->use_sidecar && !cfg->mock_mode) {
                        wake_sidecar_retry(cnow, &sc_backoff_idx, &sc_suspended,
                                           &next_sc_try_ms, sc_last_drop_ms);
                    }
                    ack.status = (int16_t)-ENOTCONN;
                    bridge_log("cmd=0x%x offline rc=%d", (unsigned)hdr.msg_type, (int)ack.status);
                } else {
                    int src = send_frame(sc_fd, hdr.msg_type,
                                         hdr.payload_len ? io_buf : NULL, hdr.payload_len);
                    if (src == 0) {
                        nstate.agps_injected_count++;
                        ack.status = 0;
                    } else {
                        sc_last_drop_ms = cnow;
                        drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                          active_stream, agnss_cache, &nstate, &hw_feed_gate);
                        ack.status = clamp_ack_err(src);
                    }
                }
                ack.injected_count = nstate.agps_injected_count;
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_AGPS_ACK, &ack, sizeof(ack));
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_SET_PRIVACY_MODE &&
                       hdr.payload_len >= sizeof(DijunGnssWirePrivacyMode)) {
                DijunGnssWirePrivacyMode pm;
                memcpy(&pm, io_buf, sizeof(pm));
                int new_priv = pm.offline_privacy_mode ? 1 : 0;
                int priv_changed = (new_priv != mctx.last_offline_priv) ? 1 : 0;
                mctx.last_offline_priv = new_priv;
                mctx.pos_mode = (new_priv || !mctx.net_connected)
                                    ? MTK_GPS_POSITION_MODE_STANDALONE
                                    : MTK_GPS_POSITION_MODE_MS_BASED;
                if (new_priv) next_epo_check_ms = 0ULL;
                bridge_dnsproxy_set_ipc_privacy(new_priv);
                nlp_worker_notify_ipc_privacy(&nlp_worker, new_priv);
                if (sc_fd >= 0 && sync_privacy_and_net_to_sidecar(sc_fd, new_priv, mctx.net_connected) != 0) {
                    sc_last_drop_ms = cnow;
                    drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      active_stream, agnss_cache, &nstate, &hw_feed_gate);
                } else if (priv_changed && !new_priv && sc_fd >= 0) {
                    /* R3 P1-3: Replay pending cached 301/302/303 immediately on 1->0 even when idle. */
                    int drop_sc = 0;
                    DijunGnssWireAgnssServer c_srv;
                    uint64_t c_sgen = 0ULL;
                    int c_sp = 0;
                    if (agnss_cache_snapshot(agnss_cache, &c_srv, &c_sgen, &c_sp) && c_sp) {
                        if (send_frame(sc_fd, DIJUN_GNSS_CMD_SET_AGNSS_SERVER,
                                       &c_srv, sizeof(c_srv)) == 0) {
                            (void)agnss_cache_mark_sent(agnss_cache, c_sgen, 1);
                            nstate.agps_injected_count++;
                        } else {
                            drop_sc = 1;
                        }
                    }
                    DijunGnssWireRefLoc c_ref;
                    uint64_t c_rgen = 0ULL;
                    int c_rp = 0;
                    if (!drop_sc && agnss_cache_snapshot_ref_loc(agnss_cache, &c_ref, &c_rgen, &c_rp) && c_rp) {
                        if (send_frame(sc_fd, DIJUN_GNSS_CMD_SET_REF_LOCATION,
                                       &c_ref, sizeof(c_ref)) == 0) {
                            agnss_cache_mark_ref_loc_sent(agnss_cache, c_rgen);
                            nstate.agps_injected_count++;
                        } else {
                            drop_sc = 1;
                        }
                    }
                    DijunGnssWireSetId c_sid;
                    uint64_t c_igen = 0ULL;
                    int c_ip = 0;
                    if (!drop_sc && agnss_cache_snapshot_set_id(agnss_cache, &c_sid, &c_igen, &c_ip) && c_ip) {
                        if (send_frame(sc_fd, DIJUN_GNSS_CMD_SET_SET_ID,
                                       &c_sid, sizeof(c_sid)) == 0) {
                            agnss_cache_mark_set_id_sent(agnss_cache, c_igen);
                            nstate.agps_injected_count++;
                        } else {
                            drop_sc = 1;
                        }
                    }
                    if (drop_sc) {
                        sc_last_drop_ms = cnow;
                        drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                          active_stream, agnss_cache, &nstate, &hw_feed_gate);
                    }
                }
                bridge_sync_screen_brightness(backlight_path);
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, cnow);
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_GEOFENCE_ADD) {
                DijunGnssWireGeofenceAck gack;
                memset(&gack, 0, sizeof(gack));
                gack.cmd_opcode = hdr.msg_type;
                if (hdr.payload_len < sizeof(DijunGnssWireGeofenceAdd)) {
                    gack.status = (int16_t)-EINVAL;
                } else {
                    DijunGnssWireGeofenceAdd ga;
                    memcpy(&ga, io_buf, sizeof(ga));
                    gack.fence_id = ga.fence_id;
                    int grc = geofence_engine_add(&gf_engine, ga.fence_id,
                                                  ga.lat, ga.lon, ga.radius_m,
                                                  ga.monitor_transitions);
                    gack.status = (grc == 0) ? 0 : clamp_ack_err(grc);
                }
                nstate.geofence_active = gf_engine.active_count;
                gack.active_count = gf_engine.active_count;
                gack.total_count  = gf_engine.total_count;
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_GEOFENCE_ACK, &gack, sizeof(gack));
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, cnow);
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_GEOFENCE_REMOVE ||
                       hdr.msg_type == DIJUN_GNSS_CMD_GEOFENCE_PAUSE ||
                       hdr.msg_type == DIJUN_GNSS_CMD_GEOFENCE_RESUME) {
                DijunGnssWireGeofenceAck gack;
                memset(&gack, 0, sizeof(gack));
                gack.cmd_opcode = hdr.msg_type;
                if (hdr.payload_len < sizeof(DijunGnssWireGeofenceId)) {
                    gack.status = (int16_t)-EINVAL;
                } else {
                    DijunGnssWireGeofenceId gi;
                    memcpy(&gi, io_buf, sizeof(gi));
                    gack.fence_id = gi.fence_id;
                    int grc = -EINVAL;
                    if (hdr.msg_type == DIJUN_GNSS_CMD_GEOFENCE_REMOVE) {
                        grc = geofence_engine_remove(&gf_engine, gi.fence_id);
                    } else if (hdr.msg_type == DIJUN_GNSS_CMD_GEOFENCE_PAUSE) {
                        grc = geofence_engine_pause(&gf_engine, gi.fence_id);
                    } else {
                        grc = geofence_engine_resume(&gf_engine, gi.fence_id);
                    }
                    gack.status = (grc == 0) ? 0 : clamp_ack_err(grc);
                }
                nstate.geofence_active = gf_engine.active_count;
                gack.active_count = gf_engine.active_count;
                gack.total_count  = gf_engine.total_count;
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_GEOFENCE_ACK, &gack, sizeof(gack));
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, cnow);
            }
        }

        active_stream = (enabled || started || meas_enabled) ? 1 : 0;
        if (sc_idx >= 0 && sc_fd >= 0 && (pfds[sc_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            DijunGnssFrameHdr shdr;
            uint64_t snow = monotonic_ms();
            if (recv_exact(sc_fd, &shdr, sizeof(shdr), 500) != 0 ||
                shdr.magic != DIJUN_GNSS_WIRE_MAGIC ||
                shdr.version != DIJUN_GNSS_WIRE_VERSION ||
                shdr.payload_len > DIJUN_GNSS_MAX_PAYLOAD) {
                sc_last_drop_ms = snow;
                bridge_log("sidecar_disconnected reason=hdr_or_eof");
                drop_sidecar_conn(&sc_fd, snow, sc_connected_ms, sc_got_frame,
                                  &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                  active_stream, agnss_cache, &nstate, &hw_feed_gate);
                flush_session_status_mirror(&mctx, 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, snow);
            } else if (shdr.payload_len == 0u || recv_exact(sc_fd, io_buf, shdr.payload_len, 500) == 0) {
                sc_got_frame = 1;
                int forward = 1;
                if (shdr.msg_type == DIJUN_GNSS_EVT_LOCATION &&
                    shdr.payload_len >= sizeof(DijunGnssWireLocation)) {
                    DijunGnssWireLocation hwloc;
                    memcpy(&hwloc, io_buf, sizeof(hwloc));
                    /* Capture raw incoming hAcc BEFORE client-UI fallback overwrites NaN/<=0 */
                    float raw_hw_hacc = ((hwloc.field_flags & OHOS_LOC_H_ACC_VALID) != 0u)
                                            ? hwloc.horizontal_accuracy
                                            : NAN;
                    if (!is_valid_bridge_lat_lon(hwloc.latitude, hwloc.longitude)) {
                        forward = 0;
                        bridge_hw_feed_gate_reset(&hw_feed_gate);
                        bridge_hw_emit_gate_reset(&nstate.emit_gate);
                        bridge_log("hw-fix-sidecar-dropped reason=invalid_coord");
                    } else if (isfinite(hwloc.horizontal_accuracy) && hwloc.horizontal_accuracy > 500.0f) {
                        forward = 0;
                        bridge_hw_feed_gate_reset(&hw_feed_gate);
                        bridge_hw_emit_gate_reset(&nstate.emit_gate);
                        bridge_log("hw-fix-sidecar-dropped reason=multipath_outlier acc=%.1fm",
                                   (double)hwloc.horizontal_accuracy);
                    } else {
                        int64_t orig_boot_ns = hwloc.time_since_boot;
                        int64_t clamped_boot_ns = 0LL;
                        int64_t stale_age_ms = 0LL;
                        int64_t cand_last_boot_ns = nstate.last_emitted_boot_ns;
                        if (bridge_clamp_loc_boot_ns(orig_boot_ns, monotonic_ns(),
                                                     &cand_last_boot_ns,
                                                     &clamped_boot_ns, &stale_age_ms) != 0) {
                            forward = 0;
                            bridge_hw_feed_gate_reset(&hw_feed_gate);
                            bridge_hw_emit_gate_reset(&nstate.emit_gate);
                            bridge_log("hw-fix-sidecar-dropped reason=stale_pvt age_ms=%lld",
                                       (long long)stale_age_ms);
                        } else {
                            hwloc.time_since_boot = clamped_boot_ns;
                            if (hwloc.time_since_boot != orig_boot_ns) {
                                memcpy(io_buf, &hwloc, sizeof(hwloc));
                            }
                            int raw_hacc_valid = ((hwloc.field_flags & OHOS_LOC_H_ACC_VALID) != 0u &&
                                                  isfinite(hwloc.horizontal_accuracy) &&
                                                  hwloc.horizontal_accuracy > 0.0f) ? 1 : 0;
                            if (!raw_hacc_valid) {
                                int gga_loc_fresh = (nstate.has_loc &&
                                                     nstate.last_gga_fix_ms != 0ULL &&
                                                     snow >= nstate.last_gga_fix_ms &&
                                                     (snow - nstate.last_gga_fix_ms) <= DIJUN_GNSS_EMIT_CN0_MAX_AGE_MS &&
                                                     isfinite(nstate.loc.horizontal_accuracy) &&
                                                     nstate.loc.horizontal_accuracy > 0.0f) ? 1 : 0;
                                float fb_acc = (nstate.hw_sv_used >= 4u && gga_loc_fresh)
                                                   ? nstate.loc.horizontal_accuracy
                                                   : 50.0f;
                                hwloc.horizontal_accuracy = fb_acc;
                                hwloc.field_flags |= OHOS_LOC_H_ACC_VALID;
                                memcpy(io_buf, &hwloc, sizeof(hwloc));
                            }
                        int hw_orig_alt_valid = ((hwloc.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u) ? 1 : 0;
                        double hw_orig_alt = hwloc.altitude;
                        int qnh_changed = 0;
                        const char *alt_src = "hw";
                        if ((hwloc.field_flags & OHOS_LOC_ALTITUDE_VALID) == 0u) {
                            DijunBaroAltEval bev;
                            if (nstate.has_gga_alt && snow >= nstate.last_gga_alt_ms &&
                                (snow - nstate.last_gga_alt_ms) <= 3000ULL) {
                                hwloc.altitude = nstate.last_gga_alt_m;
                                hwloc.field_flags |= OHOS_LOC_ALTITUDE_VALID;
                                memcpy(io_buf, &hwloc, sizeof(hwloc));
                                alt_src = "gga";
                            } else if (baro_alt_path &&
                                       dijun_baro_eval_altitude(baro_alt_path, baro_qnh_path,
                                                                monotonic_sec_raw(),
                                                                realtime_ms() / 1000LL,
                                                                180, &bev) == 0 &&
                                       isfinite(bev.alt_msl_m)) {
                                hwloc.altitude = bev.alt_msl_m;
                                hwloc.field_flags |= OHOS_LOC_ALTITUDE_VALID;
                                float min_vacc = (bev.tier == DIJUN_BARO_QNH_TIER_ISA) ? 45.0f
                                               : (float)((bev.vert_acc_m > 5.0) ? bev.vert_acc_m : 5.0);
                                if ((hwloc.field_flags & OHOS_LOC_V_ACC_VALID) == 0u ||
                                    hwloc.vertical_accuracy < min_vacc) {
                                    hwloc.vertical_accuracy = min_vacc;
                                    hwloc.field_flags |= OHOS_LOC_V_ACC_VALID;
                                }
                                memcpy(io_buf, &hwloc, sizeof(hwloc));
                                alt_src = (bev.tier == DIJUN_BARO_QNH_TIER_ISA) ? "baro_isa" : "baro_qnh";
                            }
                        }
                        DijunIndoorAnchor ianchor;
                        bridge_build_indoor_anchor(has_cached_nlp_fix, &cached_nlp_fix,
                                                   cached_nlp_mono_ms, snow, &ianchor);
                        int emit_rc = bridge_hw_emit_gate_eval_at(
                            &nstate.emit_gate,
                            hwloc.latitude, hwloc.longitude,
                            hwloc.horizontal_accuracy,
                            nstate.hw_sv_used, nstate.feed_top4_cn0, nstate.feed_avg_cn0,
                            nstate.sv_cn0_mono_ms, nstate.az_quads, nstate.max_az_gap_deg,
                            &ianchor, snow);
                        int emit_full = (emit_rc == DIJUN_GNSS_EMIT_ALLOW) ? 1 : 0;
                        int emit_inflated = (emit_rc == DIJUN_GNSS_EMIT_HALF_SKY_INFLATED) ? 1 : 0;
                        nstate.last_sidecar_loc_ms = snow;
                        int do_feed_eng = 0;
                        int hw_clean_outdoor = 0;
                        int ho_changed = 0;
                        if (emit_full) {
                            nstate.last_emitted_boot_ns = cand_last_boot_ns;
                            if (!cfg->mock_mode && g_qnh_ctx) {
                                DijunBaroQnhUpdateInfo qinfo;
                                memset(&qinfo, 0, sizeof(qinfo));
                                DijunBaroQnhStatus qrc = bridge_maybe_update_qnh(
                                    g_qnh_ctx, baro_alt_path, &hwloc,
                                    hw_orig_alt_valid, hw_orig_alt, alt_src,
                                    &nstate, snow, &qinfo);
                                if (qrc == DIJUN_BARO_QNH_OK_INITIALIZED ||
                                    qrc == DIJUN_BARO_QNH_OK_UPDATED ||
                                    qrc == DIJUN_BARO_QNH_OK_JUMP_ACCEPTED) {
                                    qnh_changed = 1;
                                    bridge_log("qnh-updated status=%d anchor=%d qnh=%.2f dpdt=%.4f persist=%d",
                                               (int)qrc, qinfo.anchor_source, qinfo.qnh_hpa,
                                               qinfo.slope_dpdt_hpas, qinfo.persisted);
                                }
                            }
                            nstate.last_hw_fix_ms = snow;
                            bridge_dispatch_geofence_fix(&gf_engine, &nstate, client_fd,
                                                         hwloc.latitude, hwloc.longitude,
                                                         hwloc.horizontal_accuracy, snow);
                            nstate.hw_emitted_count++;
                        } else if (emit_inflated) {
                            if (hwloc.horizontal_accuracy < DIJUN_GNSS_HALF_SKY_MIN_HACC_M) {
                                hwloc.horizontal_accuracy = DIJUN_GNSS_HALF_SKY_MIN_HACC_M;
                                hwloc.field_flags |= OHOS_LOC_H_ACC_VALID;
                                memcpy(io_buf, &hwloc, sizeof(hwloc));
                            }
                            nstate.last_emitted_boot_ns = cand_last_boot_ns;
                            nstate.hw_emitted_count++;
                            nstate.half_sky_inflated++;
                            bridge_hw_feed_gate_reset(&hw_feed_gate);
                            if (nstate.half_sky_inflated <= 3u ||
                                (nstate.half_sky_inflated % 30u) == 0u) {
                                bridge_log("hw-fix-half-sky-inflated#%u az_quads=%u max_gap=%.1f acc=%.1fm",
                                           nstate.half_sky_inflated, nstate.az_quads,
                                           (double)(isfinite(nstate.max_az_gap_deg) ? nstate.max_az_gap_deg : 360.0f),
                                           (double)hwloc.horizontal_accuracy);
                            }
                        } else {
                            forward = 0;
                            nstate.indoor_emit_suppressed++;
                            if (emit_rc == DIJUN_GNSS_EMIT_DROP_HALF_SKY) {
                                nstate.half_sky_suppressed++;
                            }
                            bridge_hw_feed_gate_reset(&hw_feed_gate);
                            if (nstate.indoor_emit_suppressed <= 3u ||
                                (nstate.indoor_emit_suppressed % 30u) == 0u) {
                                long long age_ms = (nstate.sv_cn0_mono_ms > 0ULL && snow >= nstate.sv_cn0_mono_ms)
                                                       ? (long long)(snow - nstate.sv_cn0_mono_ms)
                                                       : -1LL;
                                bridge_log("hw-fix-indoor-suppressed#%u half_sky=%u sv_used=%u top4=%.1f avg=%.1f az_quads=%u max_gap=%.1f acc=%.1fm cn0_age_ms=%lld",
                                           nstate.indoor_emit_suppressed,
                                           (emit_rc == DIJUN_GNSS_EMIT_DROP_HALF_SKY) ? 1u : 0u,
                                           nstate.hw_sv_used,
                                           (double)(isfinite(nstate.feed_top4_cn0) ? nstate.feed_top4_cn0 : 0.0f),
                                           (double)(isfinite(nstate.feed_avg_cn0) ? nstate.feed_avg_cn0 : 0.0f),
                                           nstate.az_quads,
                                           (double)(isfinite(nstate.max_az_gap_deg) ? nstate.max_az_gap_deg : 360.0f),
                                           (double)(isfinite(hwloc.horizontal_accuracy) ? hwloc.horizontal_accuracy : 0.0f),
                                           age_ms);
                            }
                        }
                        if (started) {
                            if (emit_full) {
                                hw_clean_outdoor = bridge_hw_feed_gate_eval_geom_at(
                                    &hw_feed_gate,
                                    hwloc.latitude, hwloc.longitude, raw_hw_hacc,
                                    nstate.hw_sv_used, nstate.feed_top4_cn0, nstate.feed_avg_cn0,
                                    nstate.sv_cn0_mono_ms, nstate.az_quads, nstate.max_az_gap_deg,
                                    snow);
                            }
                            if (emit_full && nstate.hw_sv_used >= DIJUN_GNSS_SV_HANDOFF_MIN) {
                                low_sv_since_ms = 0ULL;
                                if (!session_hw_locked) {
                                    session_hw_locked = 1;
                                    nstate.hw_handoff_cnt++;
                                    ho_changed = 1;
                                    bridge_log("hw-handoff-sv4 sv_used=%u acc=%.1fm elapsed_ms=%llu cnt=%u",
                                               nstate.hw_sv_used, (double)hwloc.horizontal_accuracy,
                                               (unsigned long long)(snow >= start_mono_ms ? (snow - start_mono_ms) : 0ULL),
                                               nstate.hw_handoff_cnt);
                                }
                                low_sv_since_ms = 0ULL;
                                mctx.handoff_state = DIJUN_HANDOFF_HW_LOCKED_SV4;
                                uint64_t feed_gap_ms = (nstate.hw_feed_engine_cnt > last_hw_feed_ok) ? 30000ULL : 5000ULL;
                                if (hw_clean_outdoor &&
                                    (last_hw_feed_ms == 0ULL || snow >= last_hw_feed_ms + feed_gap_ms)) {
                                    do_feed_eng = 1;
                                    last_hw_feed_ok = nstate.hw_feed_engine_cnt;
                                    last_hw_feed_ms = snow;
                                }
                            } else if (session_hw_locked) {
                                if (low_sv_since_ms == 0ULL) low_sv_since_ms = snow;
                                else if (snow >= low_sv_since_ms && (snow - low_sv_since_ms) >= 5000ULL) {
                                    session_hw_locked = 0;
                                    low_sv_since_ms = 0ULL;
                                    mctx.handoff_state = DIJUN_HANDOFF_HW_TRACKING_LOW_SV;
                                    ho_changed = 1;
                                }
                            } else if (emit_full &&
                                       mctx.handoff_state != DIJUN_HANDOFF_HW_TRACKING_LOW_SV) {
                                mctx.handoff_state = DIJUN_HANDOFF_HW_TRACKING_LOW_SV;
                                ho_changed = 1;
                            }
                        }
                        if (emit_full) {
                            bridge_maybe_persist_last_fix_gated(
                                &last_fix_ps, cfg->mock_mode, &hwloc,
                                raw_hw_hacc, nstate.hw_sv_used,
                                nstate.feed_top4_cn0, nstate.feed_avg_cn0,
                                nstate.sv_cn0_mono_ms, nstate.az_quads, nstate.max_az_gap_deg,
                                realtime_ms(), snow);
                            if (nstate.hw_emitted_count == 1u || (nstate.hw_emitted_count % 30u) == 0u) {
                                bridge_log("hw-fix-sidecar#%u acc=%.1fm sv_used=%u alt_valid=%u alt_src=%s handoff=%s",
                                           nstate.hw_emitted_count,
                                           (double)hwloc.horizontal_accuracy,
                                           nstate.hw_sv_used,
                                           (unsigned)((hwloc.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u ? 1u : 0u),
                                           alt_src, handoff_state_name(mctx.handoff_state));
                            }
                            if (nlp_enabled && hw_clean_outdoor) {
                                nlp_worker_request_learn(&nlp_worker, hwloc.latitude, hwloc.longitude,
                                                         hwloc.altitude, raw_hw_hacc,
                                                         realtime_ms(), do_feed_eng);
                            }
                            mctx.hw_fix_ok = 1;
                            snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "ok");
                            if (started && !session_first_3d_fix_logged &&
                                hw_orig_alt_valid != 0 &&
                                (hwloc.field_flags & OHOS_LOC_LAT_LON_VALID) != 0u &&
                                (hwloc.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u) {
                                session_first_3d_fix_logged = 1;
                                uint32_t sess_s = (start_mono_ms != 0ULL && snow >= start_mono_ms)
                                                      ? (uint32_t)((snow - start_mono_ms) / 1000ULL)
                                                      : 0u;
                                bridge_emit_milestone_warn("FIRST_3D_FIX", mctx.pos_mode, mctx.net_connected,
                                                           mctx.last_time_unc_ms, nstate.sv_peak, nstate.cn0_peak,
                                                           sess_s, 1, mctx.nlp_fix_ok,
                                                           mctx.epo_ready, mctx.last_epo_rc, mctx.last_epo_bytes,
                                                           mctx.last_epo_fail_stage);
                            }
                        }
                        if (ho_changed || qnh_changed || nstate.hw_emitted_count == 1u ||
                            (!emit_full && !emit_inflated && nstate.indoor_emit_suppressed <= 5u) ||
                            (emit_inflated && nstate.half_sky_inflated <= 5u) ||
                            snow >= mctx.last_mirror_ms + 2000ULL) {
                            flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                        NULL, NULL, snow);
                        }
                        }
                    }
                } else if (shdr.msg_type == DIJUN_GNSS_EVT_NMEA &&
                           shdr.payload_len >= sizeof(DijunGnssWireNmeaHdr)) {
                    DijunGnssWireNmeaHdr nh;
                    memcpy(&nh, io_buf, sizeof(nh));
                    if (nh.length > 0u && (shdr.payload_len - sizeof(nh)) >= (size_t)nh.length) {
                        nstate.nmea_rx_lines++;
                        int nmea_ho_changed = 0;
                        int nmea_qnh_changed = 0;
                        int nmea_gga_eval = 0;
                        char sc_nmea_line[256];
                        size_t copy_n = (size_t)nh.length;
                        if (copy_n >= sizeof(sc_nmea_line)) copy_n = sizeof(sc_nmea_line) - 1u;
                        memcpy(sc_nmea_line, io_buf + sizeof(nh), copy_n);
                        sc_nmea_line[copy_n] = '\0';
                        while (copy_n > 0u &&
                               (sc_nmea_line[copy_n - 1u] == '\r' || sc_nmea_line[copy_n - 1u] == '\n')) {
                            sc_nmea_line[--copy_n] = '\0';
                        }
                        if (copy_n > 0u) {
                            uint32_t gsv_svs = 0u;
                            if (peek_nmea_gsv_sv_in_view(sc_nmea_line, &gsv_svs) == 0 &&
                                gsv_svs > nstate.gsv_sv_peak) {
                                nstate.gsv_sv_peak = gsv_svs;
                            }
                            uint64_t prev_gga        = nstate.last_gga_fix_ms;
                            uint32_t prev_emitted    = nstate.hw_emitted_count;
                            uint32_t prev_suppressed = nstate.indoor_emit_suppressed;
                            uint32_t prev_inflated   = nstate.half_sky_inflated;
                            int need_nmea_loc = started &&
                                                (nstate.last_sidecar_loc_ms == 0ULL ||
                                                 snow < nstate.last_sidecar_loc_ms ||
                                                 (snow - nstate.last_sidecar_loc_ms) >= 1500ULL);
                            /* Do not reuse UART nmea_line buffer; parse GGA only so Sidecar
                             * $GNRMC/$GPGSV never duplicate EVT_LOCATION or clobber sv_in_view. */
                            DijunIndoorAnchor gga_anchor;
                            bridge_build_indoor_anchor(has_cached_nlp_fix, &cached_nlp_fix,
                                                       cached_nlp_mono_ms, snow, &gga_anchor);
                            parse_nmea_line_ex_anchor(&nstate, sc_nmea_line, -1,
                                                      need_nmea_loc ? client_fd : -1, 0, 1,
                                                      &gga_anchor);
                            if (nstate.hw_sv_used < DIJUN_GNSS_HW_FEED_MIN_SV_USED) {
                                bridge_hw_feed_gate_reset(&hw_feed_gate);
                            }
                            nmea_gga_eval = (need_nmea_loc && nstate.has_loc &&
                                             (nstate.last_gga_fix_ms != prev_gga ||
                                              nstate.hw_emitted_count != prev_emitted ||
                                              nstate.indoor_emit_suppressed != prev_suppressed ||
                                              nstate.half_sky_inflated != prev_inflated)) ? 1 : 0;
                            if (nmea_gga_eval) {
                                int do_feed_eng = 0;
                                int hw_clean_outdoor = 0;
                                if (nstate.last_nmea_emit_allowed == DIJUN_GNSS_EMIT_ALLOW) {
                                    hw_clean_outdoor = started
                                        ? bridge_hw_feed_gate_eval_geom_at(
                                              &hw_feed_gate,
                                              nstate.loc.latitude, nstate.loc.longitude,
                                              nstate.loc.horizontal_accuracy,
                                              nstate.hw_sv_used, nstate.feed_top4_cn0, nstate.feed_avg_cn0,
                                              nstate.sv_cn0_mono_ms, nstate.az_quads, nstate.max_az_gap_deg,
                                              snow)
                                        : 0;
                                    if (started && nstate.hw_sv_used >= DIJUN_GNSS_SV_HANDOFF_MIN) {
                                        low_sv_since_ms = 0ULL;
                                        if (!session_hw_locked) {
                                            session_hw_locked = 1;
                                            nstate.hw_handoff_cnt++;
                                            nmea_ho_changed = 1;
                                        }
                                        mctx.handoff_state = DIJUN_HANDOFF_HW_LOCKED_SV4;
                                        uint64_t feed_gap_ms = (nstate.hw_feed_engine_cnt > last_hw_feed_ok) ? 30000ULL : 5000ULL;
                                        if (hw_clean_outdoor &&
                                            (last_hw_feed_ms == 0ULL || snow >= last_hw_feed_ms + feed_gap_ms)) {
                                            do_feed_eng = 1;
                                            last_hw_feed_ok = nstate.hw_feed_engine_cnt;
                                            last_hw_feed_ms = snow;
                                        }
                                    }
                                    if (!cfg->mock_mode && g_qnh_ctx) {
                                        DijunBaroQnhUpdateInfo qinfo;
                                        memset(&qinfo, 0, sizeof(qinfo));
                                        DijunBaroQnhStatus qrc = bridge_maybe_update_qnh(
                                            g_qnh_ctx, baro_alt_path, &nstate.loc,
                                            0, 0.0, "gga", &nstate, snow, &qinfo);
                                        if (qrc == DIJUN_BARO_QNH_OK_INITIALIZED ||
                                            qrc == DIJUN_BARO_QNH_OK_UPDATED ||
                                            qrc == DIJUN_BARO_QNH_OK_JUMP_ACCEPTED) {
                                            nmea_qnh_changed = 1;
                                        }
                                    }
                                    bridge_maybe_persist_last_fix_gated(
                                        &last_fix_ps, cfg->mock_mode, &nstate.loc,
                                        nstate.loc.horizontal_accuracy, nstate.hw_sv_used,
                                        nstate.feed_top4_cn0, nstate.feed_avg_cn0,
                                        nstate.sv_cn0_mono_ms, nstate.az_quads, nstate.max_az_gap_deg,
                                        realtime_ms(), snow);
                                    bridge_dispatch_geofence_fix(&gf_engine, &nstate, client_fd,
                                                                 nstate.loc.latitude,
                                                                 nstate.loc.longitude,
                                                                 nstate.loc.horizontal_accuracy,
                                                                 snow);
                                    snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "ok");
                                    if (nlp_enabled && hw_clean_outdoor) {
                                        nlp_worker_request_learn(&nlp_worker, nstate.loc.latitude,
                                                                 nstate.loc.longitude,
                                                                 nstate.loc.altitude,
                                                                 nstate.loc.horizontal_accuracy,
                                                                 realtime_ms(), do_feed_eng);
                                    }
                                    mctx.hw_fix_ok = 1;
                                    if (started && !session_first_3d_fix_logged &&
                                        nstate.has_gga_alt != 0 &&
                                        (nstate.loc.field_flags & OHOS_LOC_LAT_LON_VALID) != 0u &&
                                        (nstate.loc.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u) {
                                        session_first_3d_fix_logged = 1;
                                        uint32_t sess_s = (start_mono_ms != 0ULL && snow >= start_mono_ms)
                                                              ? (uint32_t)((snow - start_mono_ms) / 1000ULL)
                                                              : 0u;
                                        bridge_emit_milestone_warn("FIRST_3D_FIX", mctx.pos_mode, mctx.net_connected,
                                                                   mctx.last_time_unc_ms, nstate.sv_peak, nstate.cn0_peak,
                                                                   sess_s, 1, mctx.nlp_fix_ok,
                                                                   mctx.epo_ready, mctx.last_epo_rc, mctx.last_epo_bytes,
                                                                   mctx.last_epo_fail_stage);
                                    }
                                } else {
                                    bridge_hw_feed_gate_reset(&hw_feed_gate);
                                    if (started && session_hw_locked) {
                                        if (low_sv_since_ms == 0ULL) low_sv_since_ms = snow;
                                        else if (snow >= low_sv_since_ms && (snow - low_sv_since_ms) >= 5000ULL) {
                                            session_hw_locked = 0;
                                            low_sv_since_ms = 0ULL;
                                            mctx.handoff_state = DIJUN_HANDOFF_HW_TRACKING_LOW_SV;
                                            nmea_ho_changed = 1;
                                        }
                                    }
                                }
                            }
                        }
                        if (nstate.nmea_rx_lines == 1u || nmea_ho_changed || nmea_qnh_changed ||
                            (nmea_gga_eval && nstate.last_nmea_emit_allowed == DIJUN_GNSS_EMIT_ALLOW && nstate.hw_emitted_count == 1u) ||
                            (nmea_gga_eval && nstate.last_nmea_emit_allowed == DIJUN_GNSS_EMIT_HALF_SKY_INFLATED && nstate.half_sky_inflated <= 5u) ||
                            (nmea_gga_eval && nstate.last_nmea_emit_allowed <= 0 && nstate.indoor_emit_suppressed <= 5u) ||
                            snow >= mctx.last_mirror_ms + 2000ULL) {
                            flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                        NULL, NULL, snow);
                        }
                    }
                } else if (shdr.msg_type == DIJUN_GNSS_EVT_SV_STATUS &&
                           shdr.payload_len >= sizeof(DijunGnssWireSvHdr)) {
                    DijunGnssWireSvHdr svh;
                    memcpy(&svh, io_buf, sizeof(svh));
                    uint32_t max_items = (uint32_t)((shdr.payload_len - sizeof(svh)) /
                                                    sizeof(DijunGnssWireSvItem));
                    uint32_t new_sv = (svh.count <= max_items) ? svh.count : max_items;
                    if (new_sv > OHOS_GNSS_MAX_SVS) new_sv = OHOS_GNSS_MAX_SVS;
                    uint32_t prev_sv = nstate.sv_in_view;
                    uint32_t prev_used = nstate.hw_sv_used;
                    int changed = (new_sv != prev_sv) ? 1 : 0;
                    nstate.sv_rx_cnt++;
                    nstate.sv_in_view = new_sv;
                    if (new_sv > nstate.sv_peak) {
                        nstate.sv_peak = new_sv;
                    }
                    uint32_t used_cnt = 0u;
                    if (new_sv > 0u) {
                        DijunGnssWireSvItem sv_tmp[OHOS_GNSS_MAX_SVS];
                        memcpy(sv_tmp, io_buf + sizeof(svh),
                               (size_t)new_sv * sizeof(DijunGnssWireSvItem));
                        update_sv_cn0_stats_at(&nstate, sv_tmp, new_sv, snow);
                        if (isfinite(nstate.max_cn0) && nstate.max_cn0 > nstate.cn0_peak) {
                            nstate.cn0_peak = nstate.max_cn0;
                        }
                        for (uint32_t si = 0u; si < new_sv; ++si) {
                            if ((sv_tmp[si].additional_info & OHOS_SV_INFO_USED_IN_FIX) != 0u) {
                                used_cnt++;
                            }
                        }
                    } else {
                        nstate.max_cn0 = 0.0f;
                        nstate.avg_cn0 = 0.0f;
                        nstate.gga_sv_used = 0u;
                        nstate.last_gga_sv_ms = 0ULL;
                        bridge_reset_hw_feed_session(&nstate, &hw_feed_gate);
                    }
                    nstate.sv_used_status = used_cnt;
                    int gga_fresh = (nstate.last_gga_sv_ms != 0ULL && snow >= nstate.last_gga_sv_ms &&
                                     (snow - nstate.last_gga_sv_ms) <= 3000ULL) ? 1 : 0;
                    nstate.hw_sv_used = (gga_fresh && nstate.gga_sv_used > used_cnt)
                                            ? nstate.gga_sv_used
                                            : used_cnt;
                    if (used_cnt == 0u ||
                        nstate.hw_sv_used < DIJUN_GNSS_EMIT_OPEN_MIN_SV_USED ||
                        nstate.sv_cn0_mono_ms == 0ULL ||
                        !isfinite(nstate.feed_top4_cn0) ||
                        nstate.feed_top4_cn0 < DIJUN_GNSS_EMIT_CANYON_MIN_TOP4_CN0 ||
                        !isfinite(nstate.feed_avg_cn0) ||
                        nstate.feed_avg_cn0 < DIJUN_GNSS_EMIT_CANYON_MIN_AVG_CN0) {
                        bridge_hw_emit_gate_reset(&nstate.emit_gate);
                    }
                    if (used_cnt == 0u ||
                        nstate.hw_sv_used < DIJUN_GNSS_HW_FEED_MIN_SV_USED ||
                        nstate.sv_cn0_mono_ms == 0ULL ||
                        !isfinite(nstate.feed_top4_cn0) ||
                        nstate.feed_top4_cn0 < DIJUN_GNSS_HW_FEED_MIN_TOP4_CN0 ||
                        !isfinite(nstate.feed_avg_cn0) ||
                        nstate.feed_avg_cn0 < DIJUN_GNSS_HW_FEED_MIN_AVG_CN0 ||
                        !bridge_sky_is_open(nstate.az_quads, nstate.max_az_gap_deg)) {
                        bridge_hw_feed_gate_reset(&hw_feed_gate);
                    }
                    if (nstate.hw_sv_used != prev_used) changed = 1;
                    int ho_changed = 0;
                    int sv_emit_cn0_ok = (!bridge_sky_is_half(nstate.az_quads, nstate.max_az_gap_deg) &&
                                          nstate.hw_sv_used >= DIJUN_GNSS_SV_HANDOFF_MIN &&
                                          nstate.sv_cn0_mono_ms != 0ULL &&
                                          isfinite(nstate.feed_top4_cn0) &&
                                          isfinite(nstate.feed_avg_cn0) &&
                                          ((nstate.feed_top4_cn0 >= DIJUN_GNSS_EMIT_OPEN_MIN_TOP4_CN0 &&
                                            nstate.feed_avg_cn0 >= DIJUN_GNSS_EMIT_OPEN_MIN_AVG_CN0) ||
                                           (nstate.hw_sv_used >= DIJUN_GNSS_EMIT_CANYON_MIN_SV_USED &&
                                            nstate.feed_top4_cn0 >= DIJUN_GNSS_EMIT_CANYON_MIN_TOP4_CN0 &&
                                            nstate.feed_avg_cn0 >= DIJUN_GNSS_EMIT_CANYON_MIN_AVG_CN0)));
                    int hw_emit_recent = (nstate.last_hw_fix_ms != 0ULL && snow >= nstate.last_hw_fix_ms &&
                                          (snow - nstate.last_hw_fix_ms) < 5000ULL) ? 1 : 0;
                    if (sv_emit_cn0_ok && (!session_hw_locked || (low_sv_since_ms == 0ULL && hw_emit_recent))) {
                        low_sv_since_ms = 0ULL;
                    } else if (session_hw_locked) {
                        if (low_sv_since_ms == 0ULL) {
                            low_sv_since_ms = snow;
                        } else if (snow >= low_sv_since_ms && (snow - low_sv_since_ms) >= 5000ULL) {
                            session_hw_locked = 0;
                            low_sv_since_ms = 0ULL;
                            mctx.handoff_state = DIJUN_HANDOFF_HW_TRACKING_LOW_SV;
                            ho_changed = 1;
                            bridge_log("hw-handoff-unlock via=sv_status sv_used=%u", nstate.hw_sv_used);
                        }
                    } else if (started && (new_sv > 0u || nstate.hw_sv_used > 0u) &&
                               nstate.hw_sv_used < DIJUN_GNSS_SV_HANDOFF_MIN &&
                               mctx.handoff_state != DIJUN_HANDOFF_HW_TRACKING_LOW_SV) {
                        mctx.handoff_state = DIJUN_HANDOFF_HW_TRACKING_LOW_SV;
                        ho_changed = 1;
                    }
                    if (ho_changed || nstate.sv_rx_cnt == 1u ||
                        (changed && ((prev_sv == 0u && new_sv > 0u) ||
                                    mctx.last_mirror_ms == 0ULL || snow >= mctx.last_mirror_ms + 2000ULL))) {
                        flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                    NULL, NULL, snow);
                    }
                    if (started &&
                        (nstate.sv_peak > last_peak_hilog_sv ||
                         (isfinite(nstate.cn0_peak) && nstate.cn0_peak > last_peak_hilog_cn0 + 0.05f)) &&
                        (last_peak_hilog_ms == 0ULL || snow >= last_peak_hilog_ms + 2000ULL)) {
                        last_peak_hilog_ms = snow;
                        last_peak_hilog_sv = nstate.sv_peak;
                        if (isfinite(nstate.cn0_peak) && nstate.cn0_peak > last_peak_hilog_cn0) {
                            last_peak_hilog_cn0 = nstate.cn0_peak;
                        }
                        uint32_t sess_s = (start_mono_ms != 0ULL && snow >= start_mono_ms)
                                              ? (uint32_t)((snow - start_mono_ms) / 1000ULL)
                                              : 0u;
                        bridge_emit_milestone_warn("PEAK_SV", mctx.pos_mode, mctx.net_connected,
                                                   mctx.last_time_unc_ms, nstate.sv_peak, nstate.cn0_peak,
                                                   sess_s, mctx.hw_fix_ok, mctx.nlp_fix_ok,
                                                   mctx.epo_ready, mctx.last_epo_rc, mctx.last_epo_bytes,
                                                   mctx.last_epo_fail_stage);
                    }
                } else if (shdr.msg_type == DIJUN_GNSS_EVT_MEASUREMENT) {
                    if (shdr.payload_len != sizeof(OhosGnssMeasurementInfo)) {
                        forward = 0;
                        nstate.meas_drop_cnt++;
                        if (nstate.meas_drop_cnt <= 3u || (nstate.meas_drop_cnt % 30u) == 0u) {
                            bridge_log("meas-dropped reason=bad_payload_len plen=%u expect=%zu dropped=%u",
                                       shdr.payload_len, sizeof(OhosGnssMeasurementInfo),
                                       nstate.meas_drop_cnt);
                        }
                    } else {
                        size_t meas_sz = 0u;
                        size_t meas_cnt = 0u;
                        memcpy(&meas_sz, io_buf + offsetof(OhosGnssMeasurementInfo, size), sizeof(meas_sz));
                        memcpy(&meas_cnt, io_buf + offsetof(OhosGnssMeasurementInfo, measurementCount),
                               sizeof(meas_cnt));
                        if (meas_sz != sizeof(OhosGnssMeasurementInfo) ||
                            meas_cnt > OHOS_GNSS_MAX_MEASUREMENTS) {
                            forward = 0;
                            nstate.meas_drop_cnt++;
                            if (nstate.meas_drop_cnt <= 3u || (nstate.meas_drop_cnt % 30u) == 0u) {
                                bridge_log("meas-dropped reason=bad_hdr sz=%zu cnt=%zu dropped=%u",
                                           meas_sz, meas_cnt, nstate.meas_drop_cnt);
                            }
                        } else {
                            if (meas_cnt < OHOS_GNSS_MAX_MEASUREMENTS) {
                                size_t used_end = offsetof(OhosGnssMeasurementInfo, measurements) +
                                                  meas_cnt * sizeof(OhosGnssMeasurement);
                                memset(io_buf + used_end, 0, sizeof(OhosGnssMeasurementInfo) - used_end);
                            }
                            nstate.meas_rx_cnt++;
                            if ((uint32_t)meas_cnt > nstate.meas_sv_max) {
                                nstate.meas_sv_max = (uint32_t)meas_cnt;
                            }
                            if (nstate.meas_rx_cnt == 1u || snow >= mctx.last_mirror_ms + 2000ULL) {
                                flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                            NULL, NULL, snow);
                            }
                        }
                    }
                } else if (shdr.msg_type == DIJUN_GNSS_EVT_SIDECAR_DIAG &&
                           shdr.payload_len >= sizeof(DijunGnssWireSidecarDiag)) {
                    DijunGnssWireSidecarDiag dg;
                    memcpy(&dg, io_buf, sizeof(dg));
                    if (dg.mnl2hal_301_utc_req_cnt > nstate.last_mnl_301_cnt &&
                        !dijun_gnss_utc_time_is_valid(realtime_ms()) && client_fd >= 0) {
                        uint32_t rtype = (uint32_t)OHOS_GNSS_REF_TIME;
                        (void)send_frame(client_fd, DIJUN_GNSS_EVT_REQ_REF_INFO, &rtype, sizeof(rtype));
                    }
                    nstate.last_mnl_301_cnt        = dg.mnl2hal_301_utc_req_cnt;
                    nstate.mnl2hal_301_utc_req_cnt = dg.mnl2hal_301_utc_req_cnt;
                    nstate.mnl2hal_1_reboot_cnt    = dg.mnl2hal_1_reboot_cnt;
                    nstate.hal2mnl_501_502_cnt     = dg.hal2mnl_501_502_cnt;
                    mctx.pos_mode = (dg.last_pos_mode == MTK_GPS_POSITION_MODE_STANDALONE)
                                        ? MTK_GPS_POSITION_MODE_STANDALONE
                                        : MTK_GPS_POSITION_MODE_MS_BASED;
                    if (shdr.payload_len >= sizeof(DijunGnssWireSidecarDiagV2)) {
                        DijunGnssWireSidecarDiagV2 dgv2;
                        memcpy(&dgv2, io_buf, sizeof(dgv2));
                        nstate.gnss_zombie_restarts = dgv2.gnss_zombie_restarts;
                        if (dgv2.sap_ready != 0u) {
                            bridge_agnss_mark_sap_ready(snow, "sidecar_diag");
                            if (active_stream && bridge_use_native_agnss() && !bridge_agnss_is_running()) {
                                (void)bridge_agnss_try_open_dev(!cfg->mock_mode, snow, 0);
                            }
                        }
                    }
                    forward = 0;
                    flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                NULL, NULL, snow);
                }
                if (forward &&
                    (shdr.msg_type == DIJUN_GNSS_EVT_LOCATION ||
                     shdr.msg_type == DIJUN_GNSS_EVT_NMEA ||
                     shdr.msg_type == DIJUN_GNSS_EVT_SV_STATUS ||
                     shdr.msg_type == DIJUN_GNSS_EVT_MEASUREMENT) &&
                    !bridge_agnss_is_sap_ready()) {
                    bridge_agnss_mark_sap_ready(snow, "mnl2hal_evt");
                    if (active_stream && bridge_use_native_agnss() && !bridge_agnss_is_running()) {
                        (void)bridge_agnss_try_open_dev(!cfg->mock_mode, snow, 0);
                    }
                    flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                NULL, NULL, snow);
                }
                if (forward) {
                    (void)send_frame(client_fd, shdr.msg_type,
                                     shdr.payload_len ? io_buf : NULL, shdr.payload_len);
                }
            } else {
                sc_last_drop_ms = snow;
                bridge_log("sidecar_disconnected reason=payload_eof");
                drop_sidecar_conn(&sc_fd, snow, sc_connected_ms, sc_got_frame,
                                  &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                  active_stream, agnss_cache, &nstate, &hw_feed_gate);
                flush_session_status_mirror(&mctx, 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, snow);
            }
        }

        if (nm_idx >= 0 && nmea_fd >= 0 && (pfds[nm_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfds[nm_idx].revents & POLLIN) == 0) {
            close(nmea_fd);
            nmea_fd = -1;
            bridge_reset_hw_feed_session(&nstate, &hw_feed_gate);
            next_nmea_try_ms = monotonic_ms() + compute_nmea_backoff_ms(nmea_backoff_idx);
            if (nmea_backoff_idx < 8) nmea_backoff_idx++;
        } else if (nm_idx >= 0 && nmea_fd >= 0 && (pfds[nm_idx].revents & POLLIN) != 0) {
            char rbuf[512];
            ssize_t nr = read(nmea_fd, rbuf, sizeof(rbuf));
            if (nr == 0 || (nr < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                close(nmea_fd);
                nmea_fd = -1;
                bridge_reset_hw_feed_session(&nstate, &hw_feed_gate);
                next_nmea_try_ms = monotonic_ms() + compute_nmea_backoff_ms(nmea_backoff_idx);
                if (nmea_backoff_idx < 8) nmea_backoff_idx++;
            } else if (nr > 0) {
                uint64_t batch_prev_hw    = nstate.last_hw_fix_ms;
                uint32_t batch_prev_lines = nstate.nmea_rx_lines;
                uint32_t batch_prev_sv    = nstate.sv_in_view;
                uint32_t batch_prev_supp  = nstate.indoor_emit_suppressed;
                for (ssize_t i = 0; i < nr; ++i) {
                    char ch = rbuf[i];
                    if (ch == '\r') continue;
                    if (ch == '\n') {
                        nmea_line[nmea_pos] = '\0';
                        if (nmea_pos > 0u && started) {
                            uint64_t prev_gga        = nstate.last_gga_fix_ms;
                            uint32_t prev_emitted    = nstate.hw_emitted_count;
                            uint32_t prev_suppressed = nstate.indoor_emit_suppressed;
                            uint32_t prev_inflated   = nstate.half_sky_inflated;
                            uint64_t u_now = monotonic_ms();
                            DijunIndoorAnchor u_anchor;
                            bridge_build_indoor_anchor(has_cached_nlp_fix, &cached_nlp_fix,
                                                       cached_nlp_mono_ms, u_now, &u_anchor);
                            parse_nmea_line_ex_anchor(&nstate, nmea_line, client_fd, client_fd,
                                                      1, 0, &u_anchor);
                            if ((nstate.last_gga_fix_ms != prev_gga ||
                                 nstate.hw_emitted_count != prev_emitted ||
                                 nstate.indoor_emit_suppressed != prev_suppressed ||
                                 nstate.half_sky_inflated != prev_inflated) &&
                                nstate.has_loc) {
                                uint64_t lnow = monotonic_ms();
                                if (nstate.last_nmea_emit_allowed == DIJUN_GNSS_EMIT_ALLOW) {
                                    if (!cfg->mock_mode && g_qnh_ctx) {
                                        DijunBaroQnhUpdateInfo qinfo;
                                        memset(&qinfo, 0, sizeof(qinfo));
                                        (void)bridge_maybe_update_qnh(
                                            g_qnh_ctx, baro_alt_path, &nstate.loc,
                                            0, 0.0, "gga", &nstate, lnow, &qinfo);
                                    }
                                    bridge_dispatch_geofence_fix(&gf_engine, &nstate, client_fd,
                                                                 nstate.loc.latitude,
                                                                 nstate.loc.longitude,
                                                                 nstate.loc.horizontal_accuracy,
                                                                 lnow);
                                    mctx.hw_fix_ok = 1;
                                    snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "ok");
                                    if (nlp_enabled &&
                                        bridge_hw_feed_gate_eval_geom_at(
                                            &hw_feed_gate,
                                            nstate.loc.latitude, nstate.loc.longitude,
                                            nstate.loc.horizontal_accuracy,
                                            nstate.hw_sv_used, nstate.feed_top4_cn0, nstate.feed_avg_cn0,
                                            nstate.sv_cn0_mono_ms, nstate.az_quads, nstate.max_az_gap_deg,
                                            lnow)) {
                                        nlp_worker_request_learn(&nlp_worker, nstate.loc.latitude,
                                                                 nstate.loc.longitude,
                                                                 nstate.loc.altitude,
                                                                 nstate.loc.horizontal_accuracy,
                                                                 realtime_ms(), 0);
                                    }
                                } else {
                                    bridge_hw_feed_gate_reset(&hw_feed_gate);
                                }
                            }
                        }
                        nmea_pos = 0u;
                    } else if (nmea_pos + 1u < sizeof(nmea_line)) {
                        nmea_line[nmea_pos++] = ch;
                    }
                }
                uint64_t mnow = monotonic_ms();
                if ((batch_prev_lines == 0u && nstate.nmea_rx_lines > 0u) ||
                    (nstate.nmea_rx_lines != batch_prev_lines && mnow >= mctx.last_mirror_ms + 2000ULL) ||
                    (batch_prev_sv == 0u && nstate.sv_in_view > 0u) ||
                    (batch_prev_sv != nstate.sv_in_view && mnow >= mctx.last_mirror_ms + 2000ULL) ||
                    (nstate.indoor_emit_suppressed != batch_prev_supp &&
                     nstate.indoor_emit_suppressed <= 5u) ||
                    (nstate.last_hw_fix_ms != batch_prev_hw &&
                     (batch_prev_hw == 0ULL || nstate.hw_emitted_count == 1u ||
                      mnow >= mctx.last_mirror_ms + 2000ULL))) {
                    flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                                NULL, NULL, mnow);
                }
            }
        }

        now = monotonic_ms();
        if (started && !mctx.net_connected && next_net_check_ms != 0ULL && now >= next_net_check_ms) {
            int live_net = bridge_probe_net_connected();
            if (live_net) {
                mctx.net_connected = 1;
                atomic_store_explicit(&g_bridge_net_connected, 1, memory_order_relaxed);
                mctx.pos_mode = mctx.last_offline_priv
                                    ? MTK_GPS_POSITION_MODE_STANDALONE
                                    : MTK_GPS_POSITION_MODE_MS_BASED;
                next_net_check_ms = 0ULL;
                epo_fail_streak   = 0;
                if (nlp) dijun_nlp_reset_net_backoff(nlp);
                bridge_log("net-recovered mode=%d priv=%d", mctx.pos_mode, mctx.last_offline_priv);
                if (sc_fd >= 0 && sync_privacy_and_net_to_sidecar(sc_fd, mctx.last_offline_priv, 1) != 0) {
                    sc_last_drop_ms = now;
                    drop_sidecar_conn(&sc_fd, now, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      active_stream, agnss_cache, &nstate, &hw_feed_gate);
                }
                if (nlp_qepo_enabled && !mctx.last_offline_priv && !mctx.epo_ready) {
                    nlp_worker_request_epo(&nlp_worker, now, realtime_ms(), 1);
                    last_epo_req_ms = now;
                    next_epo_check_ms = 0ULL;
                }
                if (nlp_enabled && !mctx.last_offline_priv && !session_agps_ref_injected &&
                    !nlp_worker_is_busy(&nlp_worker)) {
                    nlp_worker_request_nlp(&nlp_worker, now, realtime_ms(), 1);
                }
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, now);
            } else {
                next_net_check_ms = now + (uint64_t)net_recheck_ms;
            }
        }
        if (nlp_qepo_enabled && started && !mctx.last_offline_priv && mctx.net_connected &&
            next_epo_check_ms != 0ULL && now >= next_epo_check_ms) {
            int live_net = bridge_probe_net_connected();
            if (!live_net) {
                mctx.net_connected = 0;
                atomic_store_explicit(&g_bridge_net_connected, 0, memory_order_relaxed);
                mctx.pos_mode = MTK_GPS_POSITION_MODE_STANDALONE;
                next_epo_check_ms = 0ULL;
                next_net_check_ms = now + (uint64_t)net_recheck_ms;
                if (sc_fd >= 0 && sync_privacy_and_net_to_sidecar(sc_fd, mctx.last_offline_priv, 0) != 0) {
                    sc_last_drop_ms = now;
                    drop_sidecar_conn(&sc_fd, now, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      active_stream, agnss_cache, &nstate, &hw_feed_gate);
                }
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, now);
            } else {
                int bypass_epo = (!mctx.epo_ready) ? 1 : 0;
                nlp_worker_request_epo(&nlp_worker, now, realtime_ms(), bypass_epo);
                last_epo_req_ms = now;
                next_epo_check_ms = 0ULL; /* Re-armed on completion while started==1 */
            }
        }

        if (nlp_enabled && started && !session_agps_ref_injected &&
            next_agps_try_ms != 0ULL && now >= next_agps_try_ms &&
            !nlp_worker_is_busy(&nlp_worker)) {
            next_agps_try_ms = 0ULL;
            nlp_worker_request_nlp(&nlp_worker, now, realtime_ms(), 1);
        }

        if (started && session_hw_locked && low_sv_since_ms != 0ULL &&
            now >= low_sv_since_ms && (now - low_sv_since_ms) >= 5000ULL) {
            session_hw_locked = 0;
            low_sv_since_ms = 0ULL;
            mctx.handoff_state = DIJUN_HANDOFF_HW_TRACKING_LOW_SV;
            bridge_log("hw-handoff-unlock via=periodic_tick sv_used=%u", nstate.hw_sv_used);
            flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                        NULL, NULL, now);
        }

        if (nlp_enabled && started && !session_hw_locked && !session_degraded_logged &&
            !session_agps_ref_injected && !mctx.epo_ready &&
            mctx.handoff_state == DIJUN_HANDOFF_COLD_ACQUIRING &&
            now >= start_mono_ms + (uint64_t)offline_degrade_ms) {
            DijunEpo5Probe dg_ep;
            bridge_probe_epo_5files(&dg_ep);
            if (dg_ep.mask != 0u && dg_ep.fresh_7d) {
                bridge_sync_epo_from_probe(&mctx, nlp_qepo_enabled, &dg_ep);
                mctx.handoff_state = DIJUN_HANDOFF_AGPS_EPO_INJECTED;
            } else {
                session_degraded_logged = 1;
                mctx.handoff_state = DIJUN_HANDOFF_OFFLINE_DEGRADED;
                bridge_log("handoff-offline-degraded elapsed_ms=%llu agps_ref=0 epo_ready=0 keep_hw_cold_acquire=1",
                           (unsigned long long)(now - start_mono_ms));
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, now);
            }
        }

        if (started && sc_fd >= 0 && nlp_inject_agps && agps_deferred_wait_ready &&
            !session_agps_ref_injected) {
            if (bridge_agps_ready_for_loc_inject()) {
                int64_t r_utc = realtime_ms();
                int inj_from_nlp = 0;
                agps_deferred_wait_ready = 0;
                if (has_cached_nlp_fix && mctx.net_connected && !mctx.last_offline_priv &&
                    now >= cached_nlp_mono_ms && (now - cached_nlp_mono_ms) <= 60000ULL &&
                    dijun_nlp_source_may_inject_agps(&cached_nlp_fix)) {
                    float san_acc = DIJUN_GNSS_AGPS_NLP_MIN_ACC_M;
                    if (bridge_sanitize_agps_loc_acc(cached_nlp_fix.accuracy_m, 0,
                                                     now - cached_nlp_mono_ms, &san_acc) == 0) {
                        DijunGnssWireAgpsLoc iloc;
                        memset(&iloc, 0, sizeof(iloc));
                        iloc.latitude   = cached_nlp_fix.latitude;
                        iloc.longitude  = cached_nlp_fix.longitude;
                        iloc.accuracy_m = san_acc;
                        if (send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &iloc, sizeof(iloc)) == 0) {
                            nstate.agps_injected_count++;
                            nstate.agps_ref_injected_cnt++;
                            session_agps_ref_injected = 1;
                            last_agps_inj_ms = now;
                            inj_from_nlp = 1;
                            if (!session_hw_locked && mctx.handoff_state < DIJUN_HANDOFF_HW_TRACKING_LOW_SV) {
                                mctx.handoff_state = DIJUN_HANDOFF_AGPS_EPO_INJECTED;
                            }
                            bridge_log("agps-ref-injected via=agps_ready src=%d acc=%.1fm total=%u",
                                       (int)cached_nlp_fix.source, (double)iloc.accuracy_m,
                                       nstate.agps_ref_injected_cnt);
                            flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                        NULL, NULL, now);
                        } else {
                            sc_last_drop_ms = now;
                            drop_sidecar_conn(&sc_fd, now, sc_connected_ms, sc_got_frame,
                                              &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                              active_stream, agnss_cache, &nstate, &hw_feed_gate);
                        }
                    }
                }
                if (sc_fd >= 0 && !inj_from_nlp && !session_agps_ref_injected) {
                    int lfrc = bridge_try_inject_last_fix(sc_fd, r_utc, &nstate);
                    if (lfrc < 0) {
                        sc_last_drop_ms = now;
                        drop_sidecar_conn(&sc_fd, now, sc_connected_ms, sc_got_frame,
                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                          active_stream, agnss_cache, &nstate, &hw_feed_gate);
                    } else if (lfrc > 0) {
                        mctx.last_fix_injected = 1;
                        session_agps_ref_injected = 1;
                        last_agps_inj_ms = now;
                        flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                    NULL, NULL, now);
                    }
                }
            } else if (now >= agps_defer_deadline_ms) {
                agps_deferred_wait_ready = 0;
            } else if (now >= agps_ready_poll_ms) {
                agps_ready_poll_ms = now + 100ULL;
            }
        }

        if (cfg->mock_mode && started && now >= next_tick_ms) {
            emit_mock_dualband_fix(client_fd, mock_seq++);
            next_tick_ms = now + (uint64_t)(cfg->tick_ms > 0 ? cfg->tick_ms : 100);
        } else if (nlp_enabled && started) {
            uint64_t stale_thresh_ms = allow_nlp_evt_loc ? 15000ULL : 5000ULL;
            int hw_stale = (nstate.last_hw_fix_ms == 0ULL) ||
                           (now >= nstate.last_hw_fix_ms && (now - nstate.last_hw_fix_ms) >= stale_thresh_ms);
            if (hw_stale && now >= start_mono_ms + (uint64_t)nlp_delay_ms && now >= next_nlp_emit_ms) {
                if (has_cached_nlp_fix && now >= cached_nlp_mono_ms &&
                    (now - cached_nlp_mono_ms) <= 60000ULL &&
                    (!allow_nlp_evt_loc || cached_nlp_fix.accuracy_m < 150.0f)) {
                    int can_inj_agps = (nlp_inject_agps && bridge_agps_ready_for_loc_inject()) ? 1 : 0;
                    if (emit_nlp_assisted_fix(client_fd, sc_fd, &cached_nlp_fix,
                                              can_inj_agps, allow_nlp_evt_loc, &nstate) != 0) {
                        sc_last_drop_ms = monotonic_ms();
                        drop_sidecar_conn(&sc_fd, sc_last_drop_ms, sc_connected_ms, sc_got_frame,
                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                          active_stream, agnss_cache, &nstate, &hw_feed_gate);
                    }
                    if (allow_nlp_evt_loc) {
                        mctx.nlp_fix_ok = 1;
                    }
                    mctx.last_src = (int)cached_nlp_fix.source;
                    if (allow_nlp_evt_loc) {
                        snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "ok");
                    }
                    if (now >= mctx.last_mirror_ms + 2000ULL) {
                        flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                                    NULL, NULL, now);
                    }
                    next_nlp_emit_ms = now + (allow_nlp_evt_loc ? 2000ULL : 30000ULL);
                    uint64_t refresh_age = allow_nlp_evt_loc ? 15000ULL : 60000ULL;
                    if ((now - cached_nlp_mono_ms) >= refresh_age) {
                        nlp_worker_request_nlp(&nlp_worker, now, realtime_ms(), 1);
                    }
                } else {
                    nlp_worker_request_nlp(&nlp_worker, now, realtime_ms(), 1);
                    next_nlp_emit_ms = now + (allow_nlp_evt_loc ? 2000ULL : 30000ULL);
                }
            }
        }
    }

    nlp_worker_stop(&nlp_worker);
    agnss_cache_clear_client_ephemeral(agnss_cache);
    if (sc_fd >= 0) close(sc_fd);
    if (nmea_fd >= 0) close(nmea_fd);
    free(io_buf);
}

#ifndef DIJUN_GNSS_BRIDGE_NO_MAIN
static int parse_cli_int(const char *s, int min_v, int max_v, int fallback)
{
    if (!s || !s[0]) return fallback;
    errno = 0;
    char *endp = NULL;
    long v = strtol(s, &endp, 10);
    if (errno != 0 || endp == s || *endp != '\0') return fallback;
    if (v < (long)min_v) return min_v;
    if (v > (long)max_v) return max_v;
    return (int)v;
}

int main(int argc, char **argv)
{
    GnssBridgeCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_path              = DIJUN_GNSS_DEFAULT_INNER_SOCK;
    cfg.sidecar_sock           = DIJUN_GNSS_DEFAULT_SIDECAR_SOCK;
    cfg.dnsproxyd_sock         = DIJUN_GNSS_DEFAULT_DNSPROXYD_SOCK;
    {
        const char *env_loc = getenv("DIJUN_GNSS_LOC_ENGINE_SOCK");
        if (env_loc) {
            cfg.loc_engine_sock = (env_loc[0] && strcmp(env_loc, "none") != 0) ? env_loc : NULL;
        } else {
            cfg.loc_engine_sock = DIJUN_GNSS_DEFAULT_LOC_ENG_SOCK;
        }
    }
    cfg.nmea_dev               = DIJUN_GNSS_DEFAULT_STPGPS_DEV;
    cfg.nlp_config             = NULL;
    cfg.use_sidecar            = 1;
    cfg.use_dnsproxyd          = 1;
    cfg.dnsproxyd_explicit     = 0;
    cfg.allow_gps2scp_fallback = 0;
    cfg.tick_ms                = 100;
    cfg.nlp_delay_override_ms  = -1;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_gnss_bridge %s\n", GNSS_BRIDGE_BUILD_ID);
            return 0;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            cfg.sock_path = argv[++i];
        } else if (strcmp(argv[i], "--sidecar-sock") == 0 && i + 1 < argc) {
            cfg.sidecar_sock = argv[++i];
        } else if (strcmp(argv[i], "--no-sidecar") == 0) {
            cfg.use_sidecar = 0;
        } else if (strcmp(argv[i], "--dnsproxyd-sock") == 0 && i + 1 < argc) {
            cfg.dnsproxyd_sock = argv[++i];
            cfg.use_dnsproxyd = 1;
            cfg.dnsproxyd_explicit = 1;
        } else if (strcmp(argv[i], "--no-dnsproxyd") == 0) {
            cfg.use_dnsproxyd = 0;
        } else if (strcmp(argv[i], "--loc-engine-sock") == 0 && i + 1 < argc) {
            const char *ls = argv[++i];
            cfg.loc_engine_sock = (ls && ls[0] && strcmp(ls, "none") != 0) ? ls : NULL;
        } else if (strcmp(argv[i], "--nmea-dev") == 0 && i + 1 < argc) {
            cfg.nmea_dev = argv[++i];
        } else if (strcmp(argv[i], "--enable-gps2scp-fallback") == 0) {
            cfg.allow_gps2scp_fallback = 1;
        } else if (strcmp(argv[i], "--nlp-config") == 0 && i + 1 < argc) {
            cfg.nlp_config = argv[++i];
        } else if (strcmp(argv[i], "--nlp-delay-ms") == 0 && i + 1 < argc) {
            cfg.nlp_delay_override_ms = parse_cli_int(argv[++i], 0, 60000, -1);
        } else if (strcmp(argv[i], "--mock-gnss") == 0) {
            cfg.mock_mode = 1;
            cfg.use_sidecar = 0;
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            cfg.allow_self_uid = 1;
        } else if (strcmp(argv[i], "--max-sessions") == 0 && i + 1 < argc) {
            cfg.max_sessions = parse_cli_int(argv[++i], 0, 100000, 0);
        } else if (strcmp(argv[i], "--tick-ms") == 0 && i + 1 < argc) {
            cfg.tick_ms = parse_cli_int(argv[++i], 10, 60000, 100);
        }
    }

    DijunNlpResolver *nlp = (DijunNlpResolver *)calloc(1, sizeof(*nlp));
    DijunScreenMonitor main_smon;
    screen_monitor_init_empty(&main_smon);
    const char *main_bl_path = resolve_bridge_backlight_path(nlp);
    if (nlp) {
        (void)dijun_nlp_init(nlp, cfg.nlp_config);
        dijun_nlp_set_active_scan_mirror(nlp, bridge_on_active_scan_mirror, NULL);
        main_bl_path = resolve_bridge_backlight_path(nlp);
        bridge_dnsproxy_init_priv_base(nlp->cfg.privacy_conf_path,
                                       nlp->privacy_conf_present ? 0 : nlp->cfg.offline_privacy_mode,
                                       nlp->cfg.offline_privacy_mode);
        bridge_sync_screen_brightness(main_bl_path);
    }
    screen_monitor_open(&main_smon, main_bl_path);

    DijunBaroQnhCtx *qnh_ctx = (DijunBaroQnhCtx *)calloc(1, sizeof(*qnh_ctx));
    if (qnh_ctx) {
        const char *qnh_path = NULL;
        bridge_get_baro_qnh_paths(NULL, &qnh_path);
        if (dijun_baro_qnh_ctx_init(qnh_ctx, qnh_path) == 0) {
            DijunBaroQnhRecord seed_rec;
            if (dijun_baro_qnh_load(qnh_path, &seed_rec) == 0) {
                (void)dijun_baro_qnh_ctx_seed(qnh_ctx, &seed_rec);
            }
            g_qnh_ctx = qnh_ctx;
        } else {
            free(qnh_ctx);
            qnh_ctx = NULL;
        }
    }

    DijunAgnssServerCache agnss_cache;
    if (agnss_cache_init(&agnss_cache) != 0) {
        screen_monitor_close(&main_smon);
        free(nlp);
        return 1;
    }

    if (pipe2(g_sig_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        g_sig_pipe[0] = -1;
        g_sig_pipe[1] = -1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = SIG_IGN;
    (void)sigaction(SIGPIPE, &sa, NULL);
    sa.sa_handler = on_sig;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        if (g_sig_pipe[0] >= 0) close(g_sig_pipe[0]);
        if (g_sig_pipe[1] >= 0) close(g_sig_pipe[1]);
        agnss_cache_destroy(&agnss_cache);
        free(nlp);
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(cfg.sock_path) == 0u || strlen(cfg.sock_path) >= sizeof(addr.sun_path) ||
        bridge_path_has_dotdot(cfg.sock_path)) {
        close(lfd);
        if (g_sig_pipe[0] >= 0) close(g_sig_pipe[0]);
        if (g_sig_pipe[1] >= 0) close(g_sig_pipe[1]);
        agnss_cache_destroy(&agnss_cache);
        free(nlp);
        return 1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", cfg.sock_path);
    struct stat ust;
    if (lstat(cfg.sock_path, &ust) == 0 && S_ISSOCK(ust.st_mode)) {
        (void)unlink(cfg.sock_path);
    }
    /* Atomic 0666 socket creation via umask(0111), then lock process umask to 0022 once while
     * single-threaded (before run_session spawns nlp_worker) -- ZERO chmod(), ZERO umask race! */
    (void)umask(0111);
    int brc = bind(lfd, (const struct sockaddr *)&addr, sizeof(addr));
    (void)umask(0022);
    if (brc != 0 || listen(lfd, 4) != 0) {
        close(lfd);
        if (g_sig_pipe[0] >= 0) close(g_sig_pipe[0]);
        if (g_sig_pipe[1] >= 0) close(g_sig_pipe[1]);
        agnss_cache_destroy(&agnss_cache);
        free(nlp);
        return 1;
    }

    if (cfg.use_dnsproxyd && cfg.dnsproxyd_sock && cfg.dnsproxyd_sock[0] &&
        (!cfg.mock_mode || cfg.dnsproxyd_explicit)) {
        DijunDnsProxyCfg dcfg;
        memset(&dcfg, 0, sizeof(dcfg));
        dcfg.sock_path       = cfg.dnsproxyd_sock;
        dcfg.allow_self_uid  = cfg.allow_self_uid;
        dcfg.io_timeout_ms   = DIJUN_DNSPROXY_IO_TIMEOUT_MS;
        dcfg.max_workers     = DIJUN_DNSPROXY_MAX_WORKERS;
        dcfg.is_offline_fn    = bridge_dnsproxy_is_offline;
        dcfg.is_offline_user  = NULL;
        dcfg.is_net_down_fn   = bridge_dnsproxy_is_net_down;
        dcfg.is_net_down_user = NULL;
        g_dnsproxy = dijun_bionic_dnsproxyd_start(&dcfg);
        bridge_log("bionic_dnsproxyd sock=%s started=%d",
                   cfg.dnsproxyd_sock, g_dnsproxy ? 1 : 0);
    }

    atomic_store_explicit(&g_agnss_gate_required, cfg.use_sidecar ? 1 : 0, memory_order_relaxed);
    if (bridge_use_native_agnss()) {
        int arc = bridge_agnss_try_open_dev(!cfg.mock_mode, monotonic_ms(), 1);
        bridge_log("native_agnss_proxy enabled=1 start_rc=%d", arc);
    } else {
        bridge_log("native_agnss_proxy enabled=0");
    }

    bridge_log("listen=%s sidecar=%s use_sc=%d nmea_dev=%s open_nmea=%d nlp_en=%d container_assist=%d port=%u seed_poll=0",
               cfg.sock_path, cfg.sidecar_sock, cfg.use_sidecar,
               cfg.nmea_dev ? cfg.nmea_dev : "none",
               should_open_nmea_fallback(&cfg),
               (nlp && nlp->cfg.enabled) ? 1 : 0,
               nlp ? nlp->cfg.allow_container_assist : 0,
               nlp ? (unsigned)nlp->cfg.geolocate_port : 0u);
    {
        int init_priv = (nlp && nlp->cfg.offline_privacy_mode) ? 1 : 0;
        int init_net  = bridge_probe_net_connected();
        atomic_store_explicit(&g_bridge_net_connected, init_net, memory_order_relaxed);
        GnssStatusMirror sm;
        memset(&sm, 0, sizeof(sm));
        sm.nlp_enabled          = (nlp && nlp->cfg.enabled) ? 1 : 0;
        sm.last_stage           = "startup";
        sm.last_err_stage       = dijun_nlp_classify_err_stage("startup", init_priv, 0u, 0u, 0, 0, 0);
        sm.curl_lib             = dijun_nlp_curl_lib_name();
        sm.offline_privacy_mode = init_priv;
        sm.net_connected        = init_net;
        sm.pos_mode             = (init_priv || !init_net)
                                      ? MTK_GPS_POSITION_MODE_STANDALONE
                                      : MTK_GPS_POSITION_MODE_MS_BASED;
        {
            DijunAgnssProxyStats pstats;
            bridge_agnss_get_stats(&pstats);
            sm.supl_dns_ok       = pstats.supl_dns_ok;
            sm.supl_dns_fail     = pstats.supl_dns_fail;
            sm.supl_tcp_conn     = pstats.supl_tcp_conn;
            sm.supl_rx_bytes     = pstats.supl_rx_bytes;
            sm.supl_tx_bytes     = pstats.supl_tx_bytes;
            sm.supl_priv_blocked = pstats.supl_priv_blocked;
            sm.agps_ready_cnt    = pstats.agps_ready_cnt;
            sm.agnss_malformed   = pstats.malformed_frames;
            bridge_agnss_get_malf_diag(&sm.agnss_malf);
        }
        bridge_agnss_get_dev_diag(&sm.agnss_dev_open, &sm.agnss_open_errno);
        {
            DijunEpo5Probe ep;
            bridge_probe_epo_5files(&ep);
            sm.epo_5files_mask = ep.mask;
            sm.epo_raw_mask    = ep.raw_mask;
            sm.epo_dir_err     = ep.dir_err;
            memcpy(sm.epo_5diag, ep.diag, sizeof(sm.epo_5diag));
            sm.epo_bytes       = ep.total_bytes;
            sm.qepo_ready      = ep.qepo_ready;
            sm.qepo_bd_ready   = ep.qepo_bd_ready;
            sm.qepo_ga_ready   = ep.qepo_ga_ready;
            sm.mtknav_ready    = ep.mtknav_ready;
            if (init_priv) {
                sm.epo_rc         = -EPERM;
                sm.epo_fail_stage = "privacy_block";
                sm.epo_ready      = 0;
            } else if (ep.mask != 0u) {
                sm.epo_rc         = 0;
                sm.epo_ready      = ep.fresh_7d ? 1 : 0;
                sm.epo_fail_stage = ep.fresh_7d ? (init_net ? "none" : "disk_cache") : "stale_7d";
            } else {
                sm.epo_rc         = (sm.nlp_enabled && !(nlp && nlp->cfg.qepo_enabled)) ? -ENOENT : 0;
                sm.epo_fail_stage = init_net ? "none" : "net_offline";
                sm.epo_ready      = 0;
            }
        }
        bridge_ensure_hilog_init();
        sm.hilog_bound = g_gnss_hilog_bound ? 1 : 0;
        sm.hilog_type  = g_gnss_hilog_type;
        sm.hilog_src   = g_gnss_hilog_src ? g_gnss_hilog_src : "none";
        bridge_query_qnh_status(&sm.qnh_hpa, &sm.baro_alt_age_s);
        sm.screen_on = atomic_load_explicit(&g_screen_last_probed, memory_order_relaxed);
        sm.time_unc_ms = 0;
        bridge_agnss_get_gate_diag(&sm.agnss_sap_ready, &sm.agnss_gate_defer_cnt);
        sm.gnss_zombie_restarts = 0u;
        sm.az_quads = 0u;
        sm.max_az_gap_deg = 360.0f;
        write_gnss_status_mirror(&sm);
    }

    int sessions = 0;
    while (!bridge_is_stopping()) {
        struct pollfd pfds[5];
        int nfds = 0;
        pfds[nfds].fd = lfd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        int sig_idx = -1, ag_idx = -1, ue_idx = -1, in_idx = -1;
        int ag_exit_fd = bridge_agnss_get_exit_fd();
        if (ag_exit_fd >= 0) {
            ag_idx = nfds;
            pfds[nfds].fd = ag_exit_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        if (main_smon.uevent_fd >= 0) {
            ue_idx = nfds;
            pfds[nfds].fd = main_smon.uevent_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        if (main_smon.inotify_fd >= 0) {
            in_idx = nfds;
            pfds[nfds].fd = main_smon.inotify_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        if (g_sig_pipe[0] >= 0) {
            sig_idx = nfds;
            pfds[nfds].fd = g_sig_pipe[0]; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        /* Pure event-driven infinite sleep while idle (0 Hz wakeups for #10B deep sleep). */
        int prc = poll(pfds, (nfds_t)nfds, (sig_idx >= 0) ? -1 : 1000);
        if (prc <= 0) continue;
        if (sig_idx >= 0 && (pfds[sig_idx].revents & POLLIN) != 0) {
            drain_sig_pipe();
            if (bridge_is_stopping()) break;
        }
        if (ag_idx >= 0 && (pfds[ag_idx].revents & POLLIN) != 0) {
            (void)bridge_agnss_reap_if_exited(monotonic_ms(), 0);
        }
        if ((ue_idx >= 0 && (pfds[ue_idx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0) ||
            (in_idx >= 0 && (pfds[in_idx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0)) {
            int sync_bri = 0;
            if (ue_idx >= 0 &&
                (pfds[ue_idx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                screen_monitor_drain_uevent(&main_smon, pfds[ue_idx].revents)) {
                sync_bri = 1;
            }
            if (in_idx >= 0 &&
                (pfds[in_idx].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) != 0 &&
                screen_monitor_drain_inotify(&main_smon, pfds[in_idx].revents)) {
                sync_bri = 1;
            }
            if (sync_bri) {
                bridge_sync_screen_brightness(main_bl_path);
            }
        }
        if ((pfds[0].revents & POLLIN) == 0) continue;
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        if (check_peer_cred(cfd, cfg.allow_self_uid) != 0) {
            close(cfd);
            continue;
        }
        bridge_log("client_accepted session=%d", sessions + 1);
        run_session(cfd, &cfg, nlp, &agnss_cache, &main_smon);
        close(cfd);
        sessions++;
        if (cfg.max_sessions > 0 && sessions >= cfg.max_sessions) break;
    }

    screen_monitor_close(&main_smon);
    bridge_agnss_shutdown();
    if (g_dnsproxy) {
        dijun_bionic_dnsproxyd_stop(g_dnsproxy);
        g_dnsproxy = NULL;
    }
    if (g_qnh_ctx) {
        dijun_baro_qnh_ctx_destroy(g_qnh_ctx);
        free(g_qnh_ctx);
        g_qnh_ctx = NULL;
    }
    close(lfd);
    if (lstat(cfg.sock_path, &ust) == 0 && S_ISSOCK(ust.st_mode)) {
        (void)unlink(cfg.sock_path);
    }
    if (g_sig_pipe[0] >= 0) close(g_sig_pipe[0]);
    if (g_sig_pipe[1] >= 0) close(g_sig_pipe[1]);
    g_sig_pipe[0] = -1;
    g_sig_pipe[1] = -1;
    agnss_cache_destroy(&agnss_cache);
    free(nlp);
    return 0;
}
#endif /* DIJUN_GNSS_BRIDGE_NO_MAIN */
