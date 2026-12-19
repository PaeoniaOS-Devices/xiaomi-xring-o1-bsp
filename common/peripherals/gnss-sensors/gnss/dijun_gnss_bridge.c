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
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "dijun_gnss_proto.h"
#include "dijun_nlp_resolver.h"
#ifndef DIJUN_GNSS_BRIDGE_NO_MAIN
#include "dijun_bionic_dnsproxyd.h"
#endif

#define GNSS_BRIDGE_BUILD_ID          "fix-r8-r7-gnss-20261217"
#define GNSS_BRIDGE_LOG_MAX_BYTES     65536U
#define DIJUN_GNSS_HW_FIRST_WINDOW_MS 4000u
#define DIJUN_GNSS_DEFAULT_SUPL_HOST  "supl.bd-caict.com"
#define DIJUN_GNSS_DEFAULT_SUPL_PORT  7275
#define DIJUN_GNSS_DEFAULT_SUPL_TYPE  1u

static volatile sig_atomic_t g_stop = 0;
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

static void bridge_dnsproxy_init_priv_base(const char *conf_path, int base_offline, int cur_offline)
{
    pthread_mutex_lock(&g_dns_priv_mu);
    if (conf_path && conf_path[0]) {
        snprintf(g_dns_priv_path, sizeof(g_dns_priv_path), "%s", conf_path);
    }
    g_dns_priv_base_offline   = base_offline ? 1 : 0;
    g_dns_priv_cached_offline = cur_offline ? 1 : 0;
    g_dns_priv_cached_present = 0;
    g_dns_priv_size           = -1;
    pthread_mutex_unlock(&g_dns_priv_mu);
}

static void bridge_dnsproxy_sync_priv_hint(const char *conf_path, int offline_mode)
{
    pthread_mutex_lock(&g_dns_priv_mu);
    if (conf_path && conf_path[0]) {
        snprintf(g_dns_priv_path, sizeof(g_dns_priv_path), "%s", conf_path);
    }
    g_dns_priv_cached_offline = offline_mode ? 1 : 0;
    pthread_mutex_unlock(&g_dns_priv_mu);
}

static int bridge_dnsproxy_is_offline(void *user)
{
    (void)user;
    pthread_mutex_lock(&g_dns_priv_mu);
    int offline = g_dns_priv_cached_offline;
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
            if (g_dns_priv_cached_present) {
                g_dns_priv_cached_present = 0;
                g_dns_priv_size           = -1;
                g_dns_priv_ino            = 0ULL;
                g_dns_priv_cached_offline = g_dns_priv_base_offline;
                offline = g_dns_priv_cached_offline;
            }
        }
    }
    pthread_mutex_unlock(&g_dns_priv_mu);
    return offline;
}

#ifndef DIJUN_GNSS_BRIDGE_NO_MAIN
static DijunBionicDnsProxy *g_dnsproxy = NULL;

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
    g_stop = 1;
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
    DijunGnssWireLocation loc;
    int                   has_loc;
    uint64_t              last_hw_fix_ms;
    DijunGnssWireSvItem   svs[OHOS_GNSS_MAX_SVS];
    uint32_t              sv_count;
    int16_t               used_prns[64];
    uint32_t              used_count;
    uint32_t              agps_injected_count;
    uint32_t              nlp_emitted_count;
    uint32_t              hw_emitted_count;
    uint32_t              cmd_start_tx;
    uint32_t              nmea_rx_lines;
    uint32_t              sv_in_view;
    float                 max_cn0;
    float                 avg_cn0;
    uint32_t              mnl2hal_301_utc_req_cnt;
    uint32_t              mnl2hal_1_reboot_cnt;
    uint32_t              hal2mnl_501_502_cnt;
    uint32_t              agps_ip_blocked_cnt;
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
} GnssStatusMirror;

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
    char line[1024];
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
                     "epo_last_curl_rc=%d epo_last_http_code=%d epo_fail_stage=%s epo_write_errno=%d\n",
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
                     st->epo_last_curl_rc, st->epo_last_http_code, epo_stage_s, st->epo_write_errno);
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
    int      nlp_enabled;
    int      last_src;
    int      last_fix_ok;
    int      last_curl_rc;
    int      last_http;
    int      last_epo_rc;
    int      last_epo_curl_rc;
    int      last_epo_http_code;
    int      last_epo_write_errno;
    int      last_offline_priv;
    uint32_t last_aps;
    uint32_t last_cells;
    size_t   last_epo_bytes;
    uint64_t last_mirror_ms;
    char     last_stage[32];
    char     last_err_stage[32];
    char     last_epo_fail_stage[16];
    char     last_lib[48];
} SessionMirrorCtx;

static void flush_session_status_mirror(SessionMirrorCtx *mc, int sc_connected,
                                        const NmeaState *ns, uint32_t nlp_miss,
                                        const char *stage_override,
                                        const char *err_override,
                                        uint64_t now_ms)
{
    if (!mc || !ns) return;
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
    write_gnss_status_mirror(&sm);
    mc->last_mirror_ms = now_ms;
}

static void update_sv_cn0_stats(NmeaState *st, const DijunGnssWireSvItem *items, uint32_t count)
{
    if (!st) return;
    float max_c = 0.0f;
    double sum_c = 0.0;
    uint32_t pos_cnt = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        float c = items[i].cn0;
        if (isfinite(c) && c > 0.0f && c <= 99.0f) {
            if (c > max_c) max_c = c;
            sum_c += (double)c;
            pos_cnt++;
        }
    }
    st->max_cn0 = max_c;
    st->avg_cn0 = (pos_cnt > 0u) ? (float)(sum_c / (double)pos_cnt) : 0.0f;
}

static bool sv_is_used(const NmeaState *st, int16_t prn)
{
    for (uint32_t i = 0; i < st->used_count; ++i) {
        if (st->used_prns[i] == prn) return true;
    }
    return false;
}

static void parse_nmea_line(NmeaState *st, const char *raw_line, int client_fd)
{
    if (!verify_nmea_checksum(raw_line)) return;
    st->nmea_rx_lines++;

    size_t nlen = strlen(raw_line);
    if (client_fd >= 0 && nlen > 0u && nlen < 512u) {
        uint8_t nbuf[sizeof(DijunGnssWireNmeaHdr) + 512u];
        DijunGnssWireNmeaHdr nh = {
            .timestamp_ms = realtime_ms(),
            .length       = (uint32_t)nlen,
            .reserved     = 0u,
        };
        memcpy(nbuf, &nh, sizeof(nh));
        memcpy(nbuf + sizeof(nh), raw_line, nlen);
        (void)send_frame(client_fd, DIJUN_GNSS_EVT_NMEA, nbuf, (uint32_t)(sizeof(nh) + nlen));
    }

    char copy[256];
    snprintf(copy, sizeof(copy), "%s", raw_line);
    char *f[32];
    int nf = split_csv(copy, f, 32);
    if (nf < 4 || strlen(f[0]) < 6u) return;

    const char *talker = f[0] + 1;
    const char *type   = f[0] + 3;

    if (strcmp(type, "GGA") == 0 && nf >= 10) {
        int fix_q = atoi(f[6]);
        if (fix_q > 0 && f[2][0] && f[4][0]) {
            double lat = nmea_degmin_to_deg(f[2], f[3][0]);
            double lon = nmea_degmin_to_deg(f[4], f[5][0]);
            double alt = strtod(f[9], NULL);
            float hdop = f[8][0] ? (float)strtod(f[8], NULL) : 1.0f;
            if (!isfinite(lat) || !isfinite(lon) ||
                lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0 ||
                (fabs(lat) < 1e-6 && fabs(lon) < 1e-6)) {
                return;
            }
            if (!isfinite(hdop) || hdop <= 0.0f || hdop > 200.0f) {
                hdop = 1.0f;
            }
            st->loc.latitude  = lat;
            st->loc.longitude = lon;
            st->loc.horizontal_accuracy = hdop * 2.5f;
            st->loc.vertical_accuracy   = hdop * 4.0f;
            st->loc.field_flags |= OHOS_LOC_LAT_LON_VALID |
                                   OHOS_LOC_H_ACC_VALID | OHOS_LOC_V_ACC_VALID;
            if (isfinite(alt) && alt >= -500.0 && alt <= 100000.0) {
                st->loc.altitude = alt;
                st->loc.field_flags |= OHOS_LOC_ALTITUDE_VALID;
            } else {
                st->loc.altitude = 0.0;
                st->loc.field_flags &= ~OHOS_LOC_ALTITUDE_VALID;
            }
            st->loc.time_for_fix     = realtime_ms();
            st->loc.time_since_boot  = monotonic_ns();
            st->loc.time_uncertainty = 1000000ULL;
            st->has_loc              = 1;
            st->last_hw_fix_ms       = monotonic_ms();
            st->hw_emitted_count++;
            if (st->hw_emitted_count == 1u || (st->hw_emitted_count % 30u) == 0u) {
                bridge_log("hw-fix-nmea#%u acc=%.1fm alt_valid=%u",
                           st->hw_emitted_count, (double)st->loc.horizontal_accuracy,
                           (unsigned)((st->loc.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u ? 1u : 0u));
            }
            if (client_fd >= 0) {
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_LOCATION, &st->loc, sizeof(st->loc));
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
            st->loc.latitude  = lat;
            st->loc.longitude = lon;
            st->loc.speed     = (isfinite(spd) && spd >= 0.0f && spd <= 1000.0f) ? spd : 0.0f;
            st->loc.bearing   = (isfinite(brg) && brg >= 0.0f && brg <= 360.0f) ? brg : 0.0f;
            st->loc.speed_accuracy   = 0.3f;
            st->loc.bearing_accuracy = 2.0f;
            st->loc.field_flags |= OHOS_LOC_LAT_LON_VALID | OHOS_LOC_SPEED_VALID |
                                   OHOS_LOC_BEARING_VALID | OHOS_LOC_S_ACC_VALID | OHOS_LOC_B_ACC_VALID;
            st->loc.time_for_fix     = realtime_ms();
            st->loc.time_since_boot  = monotonic_ns();
            st->has_loc              = 1;
            st->last_hw_fix_ms       = monotonic_ms();
            if (client_fd >= 0) {
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_LOCATION, &st->loc, sizeof(st->loc));
            }
        }
    } else if (strcmp(type, "GSA") == 0 && nf >= 15) {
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
            if (sv_is_used(st, sv->satellite_id) || sv->cn0 >= 25.0f) {
                sv->additional_info |= OHOS_SV_INFO_USED_IN_FIX;
            }
        }
        if (msg_num >= total_msgs) {
            st->sv_in_view = st->sv_count;
            update_sv_cn0_stats(st, st->svs, st->sv_count);
            if (st->sv_count > 0u && client_fd >= 0) {
                uint8_t sbuf[sizeof(DijunGnssWireSvHdr) + OHOS_GNSS_MAX_SVS * sizeof(DijunGnssWireSvItem)];
                DijunGnssWireSvHdr sh = { .count = st->sv_count, .reserved = 0u };
                size_t blen = sizeof(sh) + (size_t)st->sv_count * sizeof(DijunGnssWireSvItem);
                memcpy(sbuf, &sh, sizeof(sh));
                memcpy(sbuf + sizeof(sh), st->svs, (size_t)st->sv_count * sizeof(DijunGnssWireSvItem));
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_SV_STATUS, sbuf, (uint32_t)blen);
            }
        }
    }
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

static int emit_nlp_assisted_fix(int client_fd, int sc_fd, const DijunNlpFix *fix,
                                 int inject_agps, NmeaState *st)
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
    loc.time_for_fix        = realtime_ms();
    loc.time_since_boot     = monotonic_ns();
    loc.time_uncertainty    = 10000000ULL;
    /* P1: NEVER emit fake 6-SV $GNGGA/$GNRMC NMEA sentences for NLP fallback fixes
     * (prevents single-shot location apps from prematurely sending STOP to hardware GNSS). */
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

    /* P0-A hard anti-AGPS-poisoning gate: pure IP fixes MUST NEVER be injected into T800 SAP! */
    if (inject_agps && sc_fd >= 0) {
        if (dijun_nlp_source_may_inject_agps(fix)) {
            DijunGnssWireAgpsLoc iloc;
            memset(&iloc, 0, sizeof(iloc));
            iloc.latitude   = fix->latitude;
            iloc.longitude  = fix->longitude;
            iloc.accuracy_m = loc.horizontal_accuracy;
            return send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &iloc, sizeof(iloc));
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
 * Keeps main poll() loop responsive (<1ms) during HTTPS :443 NLP and 276KB EPO.DAT fetches,
 * prioritizes NLP over EPO so first indoor fix is never delayed, sleeps strictly at 0 Hz
 * when idle (#10B deep sleep), and aborts in-flight TLS on shutdown via cancel_fn.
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
    /* Main -> worker requests */
    int               req_nlp;
    int               req_nlp_active_loc;
    uint64_t          req_nlp_mono_ms;
    int64_t           req_nlp_utc_ms;
    int               req_epo;
    uint64_t          req_epo_mono_ms;
    int64_t           req_epo_utc_ms;
    int               req_learn;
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
} DijunNlpWorker;

static int nlp_worker_should_cancel(void *user)
{
    DijunNlpWorker *w = (DijunNlpWorker *)user;
    if (g_stop) return 1;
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

static void *nlp_worker_main(void *arg)
{
    DijunNlpWorker *w = (DijunNlpWorker *)arg;
    for (;;) {
        int do_learn = 0, do_nlp = 0, do_epo = 0, n_active_loc = 0;
        double l_lat = 0.0, l_lon = 0.0, l_alt = 0.0;
        float l_acc = 0.0f;
        int64_t l_utc = 0, n_utc = 0, e_utc = 0;
        uint64_t n_mono = 0ULL, e_mono = 0ULL;

        pthread_mutex_lock(&w->mu);
        while (!w->stop && !w->req_learn && !w->req_nlp && !w->req_epo) {
            pthread_cond_wait(&w->cv, &w->mu);
        }
        if (w->stop) {
            pthread_mutex_unlock(&w->mu);
            break;
        }
        if (w->req_learn) {
            do_learn = 1;
            l_lat = w->learn_lat;
            l_lon = w->learn_lon;
            l_alt = w->learn_alt;
            l_acc = w->learn_acc;
            l_utc = w->learn_utc_ms;
            w->req_learn = 0;
        } else if (w->req_nlp) {
            do_nlp = 1;
            n_active_loc = w->req_nlp_active_loc ? 1 : 0;
            n_mono = w->req_nlp_mono_ms;
            n_utc  = w->req_nlp_utc_ms;
            w->req_nlp = 0;
            w->nlp_in_flight = 1;
        } else if (w->req_epo) {
            do_epo = 1;
            e_mono = w->req_epo_mono_ms;
            e_utc  = w->req_epo_utc_ms;
            w->req_epo = 0;
        }
        pthread_mutex_unlock(&w->mu);

        if (do_learn) {
            dijun_nlp_learn_from_hw_fix(w->nlp, l_lat, l_lon, l_alt, l_acc, l_utc);
        } else if (do_nlp) {
            DijunNlpFix fix;
            memset(&fix, 0, sizeof(fix));
            dijun_nlp_set_active_scan_context(w->nlp, n_active_loc, -1);
            int rc = dijun_nlp_resolve(w->nlp, n_mono, n_utc, &fix);
            uint64_t done_ms = monotonic_ms();
            pthread_mutex_lock(&w->mu);
            w->nlp_in_flight  = 0;
            w->has_result     = 1;
            w->result_ok      = (rc == 0) ? 1 : 0;
            if (rc == 0) {
                w->result_fix     = fix;
                w->result_mono_ms = done_ms;
            }
            w->last_curl_rc         = w->nlp->last_curl_rc;
            w->last_http_code       = w->nlp->last_http_code;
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
            int erc = dijun_nlp_maybe_refresh_epo(w->nlp, e_mono, e_utc);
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
        }
    }
    return NULL;
}

static int nlp_worker_start(DijunNlpWorker *w, DijunNlpResolver *nlp)
{
    memset(w, 0, sizeof(*w));
    w->wake_pipe[0] = -1;
    w->wake_pipe[1] = -1;
    if (!nlp) return -EINVAL;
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

static void nlp_worker_request_epo(DijunNlpWorker *w, uint64_t now_mono, int64_t now_utc)
{
    if (!w || !w->running) return;
    pthread_mutex_lock(&w->mu);
    if (!w->stop) {
        w->req_epo         = 1;
        w->req_epo_mono_ms = now_mono;
        w->req_epo_utc_ms  = now_utc;
        pthread_cond_signal(&w->cv);
    }
    pthread_mutex_unlock(&w->mu);
}

static void nlp_worker_request_learn(DijunNlpWorker *w, double lat, double lon,
                                     double alt, float acc, int64_t now_utc)
{
    if (!w || !w->running) return;
    pthread_mutex_lock(&w->mu);
    if (!w->stop) {
        w->req_learn    = 1;
        w->learn_lat    = lat;
        w->learn_lon    = lon;
        w->learn_alt    = alt;
        w->learn_acc    = acc;
        w->learn_utc_ms = now_utc;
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
                              DijunAgnssServerCache *agnss_cache)
{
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

static int sync_privacy_and_net_to_sidecar(int sc_fd, int offline_priv)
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
    ns.network_handle = 1ULL;
    ns.is_connected   = offline_priv ? 0u : 1u;
    ns.available      = offline_priv ? 0u : 1u;
    ns.capabilities   = (uint16_t)(MTK_NET_CAP_NOT_METERED | MTK_NET_CAP_NOT_ROAMING);
    if (send_frame(sc_fd, DIJUN_GNSS_CMD_UPDATE_NET_STATE, &ns, sizeof(ns)) != 0) {
        return -EPIPE;
    }
    return 0;
}

static void run_session(int client_fd, const GnssBridgeCfg *cfg,
                        DijunNlpResolver *nlp, DijunAgnssServerCache *agnss_cache)
{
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
    NmeaState nstate;
    memset(&nstate, 0, sizeof(nstate));

    /* Snapshot immutable NLP config and previous session fix BEFORE starting worker thread */
    int      nlp_enabled     = (!cfg->mock_mode && nlp && nlp->cfg.enabled) ? 1 : 0;
    int      nlp_inject_agps = (nlp_enabled && nlp->cfg.inject_agps_ref_loc) ? 1 : 0;
    /* P1: 3..5s hardware-first acquisition window (default 4000ms) unless CLI overrides */
    uint32_t nlp_delay_ms    = DIJUN_GNSS_HW_FIRST_WINDOW_MS;
    if (cfg->nlp_delay_override_ms >= 0) {
        nlp_delay_ms = (uint32_t)cfg->nlp_delay_override_ms;
    } else if (nlp_enabled && nlp->cfg.fallback_delay_ms >= 3000u && nlp->cfg.fallback_delay_ms <= 5000u) {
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

    if (nlp) {
        (void)dijun_nlp_reload_privacy_conf(nlp, 0);
        bridge_dnsproxy_init_priv_base(nlp->cfg.privacy_conf_path,
                                       nlp->privacy_conf_present ? 0 : nlp->cfg.offline_privacy_mode,
                                       nlp->cfg.offline_privacy_mode);
    }

    SessionMirrorCtx mctx;
    memset(&mctx, 0, sizeof(mctx));
    mctx.nlp_enabled       = nlp_enabled;
    mctx.last_src          = has_cached_nlp_fix ? (int)cached_nlp_fix.source : 0;
    mctx.last_fix_ok       = has_cached_nlp_fix ? 1 : 0;
    mctx.last_epo_rc        = nlp ? nlp->last_epo_rc : 0;
    mctx.last_epo_bytes     = nlp ? nlp->last_epo_bytes : 0u;
    mctx.last_epo_curl_rc    = nlp ? nlp->epo_last_curl_rc : 0;
    mctx.last_epo_http_code  = nlp ? nlp->epo_last_http_code : 0;
    mctx.last_epo_write_errno = nlp ? nlp->epo_write_errno : 0;
    snprintf(mctx.last_epo_fail_stage, sizeof(mctx.last_epo_fail_stage), "%s",
             (nlp && nlp->epo_fail_stage[0]) ? nlp->epo_fail_stage : "none");
    mctx.last_offline_priv = (nlp && nlp->cfg.offline_privacy_mode) ? 1 : 0;
    snprintf(mctx.last_stage, sizeof(mctx.last_stage), "%s", has_cached_nlp_fix ? "last_fix" : "startup");
    snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "%s",
             dijun_nlp_classify_err_stage(mctx.last_stage, mctx.last_offline_priv,
                                          0u, 0u, 0, 0, mctx.last_fix_ok));
    snprintf(mctx.last_lib, sizeof(mctx.last_lib), "%s", dijun_nlp_curl_lib_name());

    DijunNlpWorker nlp_worker;
    memset(&nlp_worker, 0, sizeof(nlp_worker));
    nlp_worker.wake_pipe[0] = -1;
    nlp_worker.wake_pipe[1] = -1;
    if (nlp_enabled) {
        if (nlp_worker_start(&nlp_worker, nlp) != 0) {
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

    while (!g_stop) {
        uint64_t now = monotonic_ms();
        int need_agnss_replay = agnss_cache_is_pending(agnss_cache);
        int active_stream = (enabled || started || meas_enabled) ? 1 : 0;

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
                /* R2-5: Probe latest nlp_privacy.conf synchronously before replaying to Sidecar. */
                mctx.last_offline_priv = bridge_dnsproxy_is_offline(NULL) ? 1 : 0;
                int replay_ok = 1;
                DijunGnssWireAgnssServer cached_srv;
                uint64_t cached_gen = 0ULL;
                int has_srv = agnss_cache_snapshot(agnss_cache, &cached_srv, &cached_gen, NULL);
                bridge_log("sidecar_connected=%s enabled=%d started=%d meas=%d has_agnss=%d priv=%d",
                           cfg->sidecar_sock, enabled, started, meas_enabled, has_srv,
                           mctx.last_offline_priv);
                if (replay_ok) {
                    if (sync_privacy_and_net_to_sidecar(sc_fd, mctx.last_offline_priv) != 0) {
                        replay_ok = 0;
                    }
                }
                if (replay_ok && (enabled || started)) {
                    if (send_frame(sc_fd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) != 0) replay_ok = 0;
                }
                if (replay_ok && has_srv) {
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
                if (replay_ok && meas_enabled) {
                    if (send_frame(sc_fd, DIJUN_GNSS_CMD_MEAS_ENABLE, NULL, 0u) != 0) replay_ok = 0;
                }
                if (replay_ok && started) {
                    DijunGnssWireAgpsTime itime;
                    itime.time_ms        = realtime_ms();
                    itime.time_ref_ms    = (int64_t)monotonic_ms();
                    itime.uncertainty_ms = 500;
                    itime.reserved       = 0u;
                    if (send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_TIME, &itime, sizeof(itime)) != 0 ||
                        send_frame(sc_fd, DIJUN_GNSS_CMD_START, NULL, 0u) != 0) {
                        replay_ok = 0;
                    } else {
                        nstate.cmd_start_tx++;
                        flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                    NULL, NULL, monotonic_ms());
                    }
                } else if (replay_ok) {
                    flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                NULL, NULL, monotonic_ms());
                }
                if (!replay_ok) {
                    sc_last_drop_ms = monotonic_ms();
                    drop_sidecar_conn(&sc_fd, sc_last_drop_ms, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      active_stream, agnss_cache);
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
        if (nlp_enabled && enabled) {
            poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, next_epo_check_ms);
        }
        if (cfg->mock_mode && started) {
            poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, next_tick_ms);
        } else if (nlp_enabled && started && !nlp_worker_is_busy(&nlp_worker)) {
            uint64_t nlp_due = start_mono_ms + (uint64_t)nlp_delay_ms;
            if (next_nlp_emit_ms > nlp_due) nlp_due = next_nlp_emit_ms;
            if (nstate.last_hw_fix_ms != 0ULL) {
                uint64_t stale_at = nstate.last_hw_fix_ms + 5000ULL;
                if (stale_at > nlp_due) nlp_due = stale_at;
            }
            poll_timeout_ms = merge_deadline_ms(poll_timeout_ms, now, nlp_due);
        }

        struct pollfd pfds[5];
        int nfds = 0;
        pfds[nfds].fd = client_fd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        int sc_idx = -1, nm_idx = -1, sig_idx = -1, nlp_idx = -1;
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
            if (g_stop) break;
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
            mctx.last_offline_priv = l_off_priv;
            if (l_off_priv != prev_offline_priv) {
                bridge_dnsproxy_sync_priv_hint(NULL, l_off_priv);
                if (sc_fd >= 0 && sync_privacy_and_net_to_sidecar(sc_fd, l_off_priv) != 0) {
                    sc_last_drop_ms = monotonic_ms();
                    drop_sidecar_conn(&sc_fd, sc_last_drop_ms, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      active_stream, agnss_cache);
                }
            }
            if (got_epo) {
                mctx.last_epo_rc        = epo_rc;
                mctx.last_epo_bytes     = epo_bytes;
                mctx.last_epo_curl_rc    = epo_curl_rc;
                mctx.last_epo_http_code  = epo_http;
                mctx.last_epo_write_errno = epo_werrno;
                snprintf(mctx.last_epo_fail_stage, sizeof(mctx.last_epo_fail_stage), "%s", epo_stage);
                if (!got_res) {
                    snprintf(mctx.last_stage, sizeof(mctx.last_stage), "%s", l_stage);
                    snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "%s",
                             dijun_nlp_classify_err_stage(mctx.last_stage, mctx.last_offline_priv,
                                                          mctx.last_aps, mctx.last_cells,
                                                          mctx.last_curl_rc, mctx.last_http,
                                                          (epo_rc == -EPERM) ? 0 : mctx.last_fix_ok));
                }
                bridge_log("epo-refresh rc=%d bytes=%zu epo_curl_rc=%d epo_http=%d stage=%s write_errno=%d lib=%s priv=%d",
                           epo_rc, epo_bytes, epo_curl_rc, epo_http, epo_stage, epo_werrno, l_lib, mctx.last_offline_priv);
                if (!got_res) {
                    flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                                NULL, NULL, monotonic_ms());
                }
            }
            if (got_res) {
                uint64_t rnow = monotonic_ms();
                int valid_res = (res_ok && is_valid_bridge_lat_lon(res_fix.latitude, res_fix.longitude)) ? 1 : 0;
                if (valid_res) {
                    cached_nlp_fix     = res_fix;
                    has_cached_nlp_fix = 1;
                    cached_nlp_mono_ms = res_ms;
                    int hw_stale = (nstate.last_hw_fix_ms == 0ULL) ||
                                   (rnow >= nstate.last_hw_fix_ms && (rnow - nstate.last_hw_fix_ms) >= 5000ULL);
                    if (started && hw_stale && rnow >= start_mono_ms + (uint64_t)nlp_delay_ms) {
                        if (emit_nlp_assisted_fix(client_fd, sc_fd, &cached_nlp_fix,
                                                  nlp_inject_agps, &nstate) != 0) {
                            sc_last_drop_ms = monotonic_ms();
                            drop_sidecar_conn(&sc_fd, sc_last_drop_ms, sc_connected_ms, sc_got_frame,
                                              &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                              active_stream, agnss_cache);
                        }
                        next_nlp_emit_ms = rnow + 2000ULL;
                    } else if (enabled && sc_fd >= 0 && nlp_inject_agps) {
                        /* P0-A hard anti-AGPS-poisoning gate on pre-START injection path too */
                        if (dijun_nlp_source_may_inject_agps(&cached_nlp_fix)) {
                            DijunGnssWireAgpsLoc iloc;
                            memset(&iloc, 0, sizeof(iloc));
                            iloc.latitude   = cached_nlp_fix.latitude;
                            iloc.longitude  = cached_nlp_fix.longitude;
                            iloc.accuracy_m = (cached_nlp_fix.accuracy_m >= 8.0f) ? cached_nlp_fix.accuracy_m : 10.0f;
                            if (send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &iloc, sizeof(iloc)) != 0) {
                                sc_last_drop_ms = rnow;
                                drop_sidecar_conn(&sc_fd, rnow, sc_connected_ms, sc_got_frame,
                                                  &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                                  active_stream, agnss_cache);
                            }
                        } else if (cached_nlp_fix.source == DIJUN_NLP_SRC_IP) {
                            nstate.agps_ip_blocked_cnt++;
                            if (nstate.agps_ip_blocked_cnt <= 3u || (nstate.agps_ip_blocked_cnt % 15u) == 0u) {
                                bridge_log("agps-inject-blocked reason=ip_source_prestart acc=%.1fm blocked=%u",
                                           (double)cached_nlp_fix.accuracy_m, nstate.agps_ip_blocked_cnt);
                            }
                        }
                    }
                } else {
                    nlp_miss_cnt++;
                    if (nlp_miss_cnt <= 5u || (nlp_miss_cnt % 15u) == 0u) {
                        bridge_log("nlp-miss#%u stage=%s aps=%u cells=%u curl_rc=%d http=%d lib=%s priv=%d",
                                   nlp_miss_cnt, l_stage, l_aps, l_cells, l_curl_rc, l_http, l_lib,
                                   mctx.last_offline_priv);
                    }
                    next_nlp_emit_ms = rnow + 2000ULL;
                }
                mctx.last_src     = valid_res ? (int)res_fix.source : 0;
                mctx.last_fix_ok  = valid_res;
                mctx.last_aps     = l_aps;
                mctx.last_cells   = l_cells;
                mctx.last_curl_rc = l_curl_rc;
                mctx.last_http    = l_http;
                snprintf(mctx.last_lib, sizeof(mctx.last_lib), "%s", l_lib);
                snprintf(mctx.last_stage, sizeof(mctx.last_stage), "%s", l_stage);
                if (!valid_res && strcmp(l_stage, "rate_limited") == 0 &&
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
                bridge_log("cmd=ENABLE sc_fd=%d", sc_fd >= 0 ? 1 : 0);
                {
                    /* R2-5: Sync live privacy toggle to Sidecar before ENABLE triggers hal2mnl 501/502. */
                    int live_priv = bridge_dnsproxy_is_offline(NULL) ? 1 : 0;
                    if (live_priv != mctx.last_offline_priv) {
                        mctx.last_offline_priv = live_priv;
                        if (sc_fd >= 0 && sync_privacy_and_net_to_sidecar(sc_fd, live_priv) != 0) {
                            sc_last_drop_ms = cnow;
                            drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                              &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                              1, agnss_cache);
                        }
                    }
                }
                if (sc_fd >= 0 && send_frame(sc_fd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) != 0) {
                    sc_last_drop_ms = cnow;
                    drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      1, agnss_cache);
                }
                /* Ensure CN SUPL server is seeded before MNL starts if locationhub hasn't pushed one yet */
                if (!cfg->mock_mode && cfg->use_sidecar) {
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
                    /* ENABLE warmup: passive only (active_loc=0; never trigger Wi-Fi scan on idle enable) */
                    nlp_worker_request_nlp(&nlp_worker, cnow, prtc, 0);
                    nlp_worker_request_epo(&nlp_worker, cnow, prtc);
                    next_epo_check_ms = cnow + 300000ULL;
                }
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_DISABLE) {
                enabled = 0;
                started = 0;
                bridge_log("cmd=DISABLE sc_fd=%d", sc_fd >= 0 ? 1 : 0);
                if (nmea_fd >= 0) {
                    close(nmea_fd);
                    nmea_fd = -1;
                }
                if (sc_fd >= 0 && send_frame(sc_fd, DIJUN_GNSS_CMD_DISABLE, NULL, 0u) != 0) {
                    sc_last_drop_ms = cnow;
                    drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      0, agnss_cache);
                }
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_START) {
                enabled = 1;
                started = 1;
                start_mono_ms = cnow;
                next_nlp_emit_ms = 0ULL;
                nmea_backoff_idx = 0;
                next_nmea_try_ms = 0ULL;
                if (sc_fd < 0 && cfg->use_sidecar) {
                    wake_sidecar_retry(cnow, &sc_backoff_idx, &sc_suspended,
                                       &next_sc_try_ms, sc_last_drop_ms);
                }
                bridge_log("cmd=START sc_fd=%d nlp_enabled=%d", sc_fd >= 0 ? 1 : 0, nlp_enabled);
                DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_SESSION_BEGIN, .reserved = 0u };
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_STATUS, &ws, sizeof(ws));
                if (!cfg->mock_mode && cfg->use_sidecar) {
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
                if (sc_fd >= 0) {
                    /* R2-5: Sync live privacy toggle to Sidecar BEFORE CMD_START so SET_POSITION_MODE
                     * (108) always uses the latest STANDALONE vs MS_BASED setting! */
                    int live_priv = bridge_dnsproxy_is_offline(NULL) ? 1 : 0;
                    int priv_sync_ok = 1;
                    if (live_priv != mctx.last_offline_priv) {
                        mctx.last_offline_priv = live_priv;
                        if (sync_privacy_and_net_to_sidecar(sc_fd, live_priv) != 0) {
                            priv_sync_ok = 0;
                        }
                    }
                    DijunGnssWireAgpsTime itime;
                    itime.time_ms        = realtime_ms();
                    itime.time_ref_ms    = (int64_t)start_mono_ms;
                    itime.uncertainty_ms = 500;
                    itime.reserved       = 0u;
                    if (!priv_sync_ok ||
                        send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_TIME, &itime, sizeof(itime)) != 0 ||
                        send_frame(sc_fd, DIJUN_GNSS_CMD_START, NULL, 0u) != 0) {
                        sc_last_drop_ms = cnow;
                        drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                          1, agnss_cache);
                    } else {
                        nstate.cmd_start_tx++;
                    }
                }
                /* P1: Always honor hardware-first acquisition window (start_mono_ms + nlp_delay_ms)
                 * instead of jumping ahead with 0ms warm NLP; warm up NLP worker asynchronously
                 * in background so fallback is ready only if hardware GNSS does not fix in time. */
                if (nlp_enabled) {
                    nlp_worker_request_nlp(&nlp_worker, cnow, realtime_ms(), 1);
                }
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, monotonic_ms());
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_STOP) {
                started = 0;
                bridge_log("cmd=STOP hw=%u nlp=%u cmd_start_tx=%u nmea=%u sv=%u",
                           nstate.hw_emitted_count, nstate.nlp_emitted_count,
                           nstate.cmd_start_tx, nstate.nmea_rx_lines, nstate.sv_in_view);
                snprintf(mctx.last_stage, sizeof(mctx.last_stage), "stopped");
                if (strcmp(mctx.last_err_stage, "startup") == 0) {
                    snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "stopped");
                }
                flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, cnow);
                DijunGnssWireStatus ws = { .status = OHOS_GNSS_STATUS_SESSION_END, .reserved = 0u };
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_STATUS, &ws, sizeof(ws));
                if (sc_fd >= 0 && send_frame(sc_fd, DIJUN_GNSS_CMD_STOP, NULL, 0u) != 0) {
                    sc_last_drop_ms = cnow;
                    drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      enabled, agnss_cache);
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
                                      1, agnss_cache);
                }
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_MEAS_DISABLE) {
                meas_enabled = 0;
                bridge_log("cmd=MEAS_DISABLE sc_fd=%d", sc_fd >= 0 ? 1 : 0);
                if (sc_fd >= 0 && send_frame(sc_fd, DIJUN_GNSS_CMD_MEAS_DISABLE, NULL, 0u) != 0) {
                    sc_last_drop_ms = cnow;
                    drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                      &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                      (enabled || started), agnss_cache);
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
                    /* Always cache validated server so Sidecar reconnect replays it. */
                    uint64_t gen = agnss_cache_store(agnss_cache, &norm_srv, 1);
                    if (sc_fd >= 0) {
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
                                              active_stream, agnss_cache);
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
                    memcpy(&iloc, io_buf, sizeof(iloc));
                    if (!is_valid_bridge_lat_lon(iloc.latitude, iloc.longitude) ||
                        !isfinite(iloc.accuracy_m) || iloc.accuracy_m < 0.0f || iloc.accuracy_m > 50000.0f) {
                        valid = 0;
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
                                          active_stream, agnss_cache);
                        ack.status = clamp_ack_err(src);
                    }
                }
                ack.injected_count = nstate.agps_injected_count;
                (void)send_frame(client_fd, DIJUN_GNSS_EVT_AGPS_ACK, &ack, sizeof(ack));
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
                                  active_stream, agnss_cache);
                flush_session_status_mirror(&mctx, 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, snow);
            } else if (shdr.payload_len == 0u || recv_exact(sc_fd, io_buf, shdr.payload_len, 500) == 0) {
                sc_got_frame = 1;
                int forward = 1;
                if (shdr.msg_type == DIJUN_GNSS_EVT_LOCATION &&
                    shdr.payload_len >= sizeof(DijunGnssWireLocation)) {
                    DijunGnssWireLocation hwloc;
                    memcpy(&hwloc, io_buf, sizeof(hwloc));
                    if (!is_valid_bridge_lat_lon(hwloc.latitude, hwloc.longitude)) {
                        forward = 0;
                        bridge_log("hw-fix-sidecar-dropped reason=invalid_coord");
                    } else {
                        nstate.last_hw_fix_ms = snow;
                        nstate.hw_emitted_count++;
                        if (nstate.hw_emitted_count == 1u || (nstate.hw_emitted_count % 30u) == 0u) {
                            bridge_log("hw-fix-sidecar#%u acc=%.1fm alt_valid=%u",
                                       nstate.hw_emitted_count,
                                       (double)hwloc.horizontal_accuracy,
                                       (unsigned)((hwloc.field_flags & OHOS_LOC_ALTITUDE_VALID) != 0u ? 1u : 0u));
                        }
                        if (nlp_enabled) {
                            nlp_worker_request_learn(&nlp_worker, hwloc.latitude, hwloc.longitude,
                                                     hwloc.altitude, hwloc.horizontal_accuracy,
                                                     realtime_ms());
                        }
                        mctx.last_fix_ok = 1;
                        snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "ok");
                        if (nstate.hw_emitted_count == 1u || snow >= mctx.last_mirror_ms + 2000ULL) {
                            flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                        NULL, NULL, snow);
                        }
                    }
                } else if (shdr.msg_type == DIJUN_GNSS_EVT_NMEA &&
                           shdr.payload_len >= sizeof(DijunGnssWireNmeaHdr)) {
                    DijunGnssWireNmeaHdr nh;
                    memcpy(&nh, io_buf, sizeof(nh));
                    if (nh.length > 0u && (shdr.payload_len - sizeof(nh)) >= (size_t)nh.length) {
                        nstate.nmea_rx_lines++;
                        if (nstate.nmea_rx_lines == 1u || snow >= mctx.last_mirror_ms + 2000ULL) {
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
                    int changed = (new_sv != prev_sv) ? 1 : 0;
                    nstate.sv_in_view = new_sv;
                    if (new_sv > 0u) {
                        DijunGnssWireSvItem sv_tmp[OHOS_GNSS_MAX_SVS];
                        memcpy(sv_tmp, io_buf + sizeof(svh),
                               (size_t)new_sv * sizeof(DijunGnssWireSvItem));
                        update_sv_cn0_stats(&nstate, sv_tmp, new_sv);
                    } else {
                        nstate.max_cn0 = 0.0f;
                        nstate.avg_cn0 = 0.0f;
                    }
                    if (changed && ((prev_sv == 0u && new_sv > 0u) ||
                                    mctx.last_mirror_ms == 0ULL || snow >= mctx.last_mirror_ms + 2000ULL)) {
                        flush_session_status_mirror(&mctx, 1, &nstate, nlp_miss_cnt,
                                                    NULL, NULL, snow);
                    }
                } else if (shdr.msg_type == DIJUN_GNSS_EVT_SIDECAR_DIAG &&
                           shdr.payload_len >= sizeof(DijunGnssWireSidecarDiag)) {
                    DijunGnssWireSidecarDiag dg;
                    memcpy(&dg, io_buf, sizeof(dg));
                    nstate.mnl2hal_301_utc_req_cnt = dg.mnl2hal_301_utc_req_cnt;
                    nstate.mnl2hal_1_reboot_cnt    = dg.mnl2hal_1_reboot_cnt;
                    nstate.hal2mnl_501_502_cnt     = dg.hal2mnl_501_502_cnt;
                    forward = 0;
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
                                  active_stream, agnss_cache);
                flush_session_status_mirror(&mctx, 0, &nstate, nlp_miss_cnt,
                                            NULL, NULL, snow);
            }
        }

        if (nm_idx >= 0 && nmea_fd >= 0 && (pfds[nm_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0 &&
            (pfds[nm_idx].revents & POLLIN) == 0) {
            close(nmea_fd);
            nmea_fd = -1;
            next_nmea_try_ms = monotonic_ms() + compute_nmea_backoff_ms(nmea_backoff_idx);
            if (nmea_backoff_idx < 8) nmea_backoff_idx++;
        } else if (nm_idx >= 0 && nmea_fd >= 0 && (pfds[nm_idx].revents & POLLIN) != 0) {
            char rbuf[512];
            ssize_t nr = read(nmea_fd, rbuf, sizeof(rbuf));
            if (nr == 0 || (nr < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                close(nmea_fd);
                nmea_fd = -1;
                next_nmea_try_ms = monotonic_ms() + compute_nmea_backoff_ms(nmea_backoff_idx);
                if (nmea_backoff_idx < 8) nmea_backoff_idx++;
            } else if (nr > 0) {
                uint64_t batch_prev_hw    = nstate.last_hw_fix_ms;
                uint32_t batch_prev_lines = nstate.nmea_rx_lines;
                uint32_t batch_prev_sv    = nstate.sv_in_view;
                for (ssize_t i = 0; i < nr; ++i) {
                    char ch = rbuf[i];
                    if (ch == '\r') continue;
                    if (ch == '\n') {
                        nmea_line[nmea_pos] = '\0';
                        if (nmea_pos > 0u && started) {
                            uint64_t prev_hw = nstate.last_hw_fix_ms;
                            parse_nmea_line(&nstate, nmea_line, client_fd);
                            if (nstate.last_hw_fix_ms != prev_hw && nstate.has_loc) {
                                mctx.last_fix_ok = 1;
                                snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "ok");
                                if (nlp_enabled) {
                                    nlp_worker_request_learn(&nlp_worker, nstate.loc.latitude,
                                                             nstate.loc.longitude,
                                                             nstate.loc.altitude,
                                                             nstate.loc.horizontal_accuracy,
                                                             realtime_ms());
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
                    (nstate.last_hw_fix_ms != batch_prev_hw &&
                     (batch_prev_hw == 0ULL || nstate.hw_emitted_count == 1u ||
                      mnow >= mctx.last_mirror_ms + 2000ULL))) {
                    flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                                NULL, NULL, mnow);
                }
            }
        }

        now = monotonic_ms();
        if (nlp_enabled && enabled && now >= next_epo_check_ms) {
            nlp_worker_request_epo(&nlp_worker, now, realtime_ms());
            next_epo_check_ms = now + 300000ULL; /* Check 6h expiry every 5 min while active */
        }

        if (cfg->mock_mode && started && now >= next_tick_ms) {
            emit_mock_dualband_fix(client_fd, mock_seq++);
            next_tick_ms = now + (uint64_t)(cfg->tick_ms > 0 ? cfg->tick_ms : 100);
        } else if (nlp_enabled && started) {
            int hw_stale = (nstate.last_hw_fix_ms == 0ULL) ||
                           (now >= nstate.last_hw_fix_ms && (now - nstate.last_hw_fix_ms) >= 5000ULL);
            if (hw_stale && now >= start_mono_ms + (uint64_t)nlp_delay_ms && now >= next_nlp_emit_ms) {
                if (has_cached_nlp_fix && now >= cached_nlp_mono_ms &&
                    (now - cached_nlp_mono_ms) <= 60000ULL) {
                    if (emit_nlp_assisted_fix(client_fd, sc_fd, &cached_nlp_fix,
                                              nlp_inject_agps, &nstate) != 0) {
                        sc_last_drop_ms = monotonic_ms();
                        drop_sidecar_conn(&sc_fd, sc_last_drop_ms, sc_connected_ms, sc_got_frame,
                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                          active_stream, agnss_cache);
                    }
                    mctx.last_fix_ok = 1;
                    mctx.last_src = (int)cached_nlp_fix.source;
                    snprintf(mctx.last_err_stage, sizeof(mctx.last_err_stage), "ok");
                    if (now >= mctx.last_mirror_ms + 2000ULL) {
                        flush_session_status_mirror(&mctx, sc_fd >= 0, &nstate, nlp_miss_cnt,
                                                    NULL, NULL, now);
                    }
                    next_nlp_emit_ms = now + 2000ULL;
                    if ((now - cached_nlp_mono_ms) >= 15000ULL) {
                        nlp_worker_request_nlp(&nlp_worker, now, realtime_ms(), 1);
                    }
                } else {
                    nlp_worker_request_nlp(&nlp_worker, now, realtime_ms(), 1);
                    next_nlp_emit_ms = now + 2000ULL;
                }
            }
        }
    }

    nlp_worker_stop(&nlp_worker);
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
    if (nlp) {
        (void)dijun_nlp_init(nlp, cfg.nlp_config);
        bridge_dnsproxy_init_priv_base(nlp->cfg.privacy_conf_path,
                                       nlp->privacy_conf_present ? 0 : nlp->cfg.offline_privacy_mode,
                                       nlp->cfg.offline_privacy_mode);
    }

    DijunAgnssServerCache agnss_cache;
    if (agnss_cache_init(&agnss_cache) != 0) {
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
        dcfg.is_offline_fn   = bridge_dnsproxy_is_offline;
        dcfg.is_offline_user = NULL;
        g_dnsproxy = dijun_bionic_dnsproxyd_start(&dcfg);
        bridge_log("bionic_dnsproxyd sock=%s started=%d",
                   cfg.dnsproxyd_sock, g_dnsproxy ? 1 : 0);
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
        GnssStatusMirror sm;
        memset(&sm, 0, sizeof(sm));
        sm.nlp_enabled          = (nlp && nlp->cfg.enabled) ? 1 : 0;
        sm.last_stage           = "startup";
        sm.last_err_stage       = dijun_nlp_classify_err_stage("startup", init_priv, 0u, 0u, 0, 0, 0);
        sm.curl_lib             = dijun_nlp_curl_lib_name();
        sm.offline_privacy_mode = init_priv;
        write_gnss_status_mirror(&sm);
    }

    int sessions = 0;
    while (!g_stop) {
        struct pollfd pfds[2];
        int nfds = 0;
        pfds[nfds].fd = lfd; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        int sig_idx = -1;
        if (g_sig_pipe[0] >= 0) {
            sig_idx = nfds;
            pfds[nfds].fd = g_sig_pipe[0]; pfds[nfds].events = POLLIN; pfds[nfds].revents = 0; nfds++;
        }
        /* Pure event-driven infinite sleep while idle (0 Hz wakeups for #10B deep sleep). */
        int prc = poll(pfds, (nfds_t)nfds, (sig_idx >= 0) ? -1 : 1000);
        if (prc <= 0) continue;
        if (sig_idx >= 0 && (pfds[sig_idx].revents & POLLIN) != 0) {
            drain_sig_pipe();
            if (g_stop) break;
        }
        if ((pfds[0].revents & POLLIN) == 0) continue;
        int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
        if (cfd < 0) continue;
        if (check_peer_cred(cfd, cfg.allow_self_uid) != 0) {
            close(cfd);
            continue;
        }
        bridge_log("client_accepted session=%d", sessions + 1);
        run_session(cfd, &cfg, nlp, &agnss_cache);
        close(cfd);
        sessions++;
        if (cfg.max_sessions > 0 && sessions >= cfg.max_sessions) break;
    }

    if (g_dnsproxy) {
        dijun_bionic_dnsproxyd_stop(g_dnsproxy);
        g_dnsproxy = NULL;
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
