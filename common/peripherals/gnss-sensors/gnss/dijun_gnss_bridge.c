/* SPDX-License-Identifier: Apache-2.0
 * dijun_gnss_bridge.c - Track 5 Zero-Container Four-Tier GNSS & Native NLP Bridge
 *
 *   1. Pre-warms dijun_nlp_resolver AND triggers 6h MediaTek HTTPS :443 QEPO/EPO.DAT refresh
 *      on ENABLE/START so outdoor cold TTFF drops to ~3s and indoor/pure-NETWORK fixes return
 *      in <= 150ms with full field_flags = 0xFF + synthetic $GNGGA/$GNRMC.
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

#define GNSS_BRIDGE_BUILD_ID      "mod07-w1-gnss-bridge-20261205"
#define GNSS_BRIDGE_LOG_MAX_BYTES 65536U
#define DIJUN_GNSS_DEFAULT_SUPL_HOST "supl.bd-caict.com"
#define DIJUN_GNSS_DEFAULT_SUPL_PORT 7275
#define DIJUN_GNSS_DEFAULT_SUPL_TYPE 1u

static volatile sig_atomic_t g_stop = 0;
static int    g_sig_pipe[2] = { -1, -1 };
static size_t g_bridge_log_bytes = 0;
static int    g_bridge_log_inited = 0;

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
    const char *nmea_dev;
    const char *nlp_config;
    int         use_sidecar;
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
} NmeaState;

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int64_t monotonic_ns(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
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
        if (msg_num == 1 && st->sv_count >= OHOS_GNSS_MAX_SVS - 16u) st->sv_count = 0u;
        char sig_id = '1';
        int sv_fields_end = nf;
        if (nf > 4 && ((nf - 4) % 4) == 1) {
            sig_id = f[nf - 1][0] ? f[nf - 1][0] : '1';
            sv_fields_end = nf - 1;
        }
        float freq_hz = nmea411_carrier_freq(cons, sig_id);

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
        if (msg_num >= total_msgs && st->sv_count > 0u && client_fd >= 0) {
            uint8_t sbuf[sizeof(DijunGnssWireSvHdr) + OHOS_GNSS_MAX_SVS * sizeof(DijunGnssWireSvItem)];
            DijunGnssWireSvHdr sh = { .count = st->sv_count, .reserved = 0u };
            size_t blen = sizeof(sh) + (size_t)st->sv_count * sizeof(DijunGnssWireSvItem);
            memcpy(sbuf, &sh, sizeof(sh));
            memcpy(sbuf + sizeof(sh), st->svs, (size_t)st->sv_count * sizeof(DijunGnssWireSvItem));
            (void)send_frame(client_fd, DIJUN_GNSS_EVT_SV_STATUS, sbuf, (uint32_t)blen);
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

static void deg_to_nmea_dm(double deg, int is_lon, char *out, size_t cap, char *hemi)
{
    double a = fabs(deg);
    int d = (int)a;
    double m = (a - (double)d) * 60.0;
    if (is_lon) {
        *hemi = (deg < 0.0) ? 'W' : 'E';
        snprintf(out, cap, "%03d%07.4f", d, m);
    } else {
        *hemi = (deg < 0.0) ? 'S' : 'N';
        snprintf(out, cap, "%02d%07.4f", d, m);
    }
}

static int emit_nlp_assisted_fix(int client_fd, int sc_fd, const DijunNlpFix *fix,
                                 int inject_agps, NmeaState *st)
{
    if (!fix || client_fd < 0) return 0;
    DijunGnssWireLocation loc;
    memset(&loc, 0, sizeof(loc));
    loc.field_flags         = 0xFFu;
    loc.latitude            = fix->latitude;
    loc.longitude           = fix->longitude;
    loc.altitude            = fix->altitude;
    loc.horizontal_accuracy = (fix->accuracy_m >= 8.0f) ? fix->accuracy_m : 10.0f;
    loc.vertical_accuracy   = (fix->vertical_accuracy_m > 0.0f) ? fix->vertical_accuracy_m : 15.0f;
    loc.speed               = 0.0f;
    loc.bearing             = 0.0f;
    loc.speed_accuracy      = 0.5f;
    loc.bearing_accuracy    = 15.0f;
    loc.time_for_fix        = realtime_ms();
    loc.time_since_boot     = monotonic_ns();
    loc.time_uncertainty    = 10000000ULL;
    (void)send_frame(client_fd, DIJUN_GNSS_EVT_LOCATION, &loc, sizeof(loc));

    char lat_dm[24], lon_dm[24];
    char ns = 'N', ew = 'E';
    deg_to_nmea_dm(fix->latitude, 0, lat_dm, sizeof(lat_dm), &ns);
    deg_to_nmea_dm(fix->longitude, 1, lon_dm, sizeof(lon_dm), &ew);
    time_t sec = (time_t)(loc.time_for_fix / 1000LL);
    struct tm gmt;
    memset(&gmt, 0, sizeof(gmt));
    gmtime_r(&sec, &gmt);
    char gga_body[160], rmc_body[160];
    snprintf(gga_body, sizeof(gga_body),
             "GNGGA,%02d%02d%02d.00,%s,%c,%s,%c,1,06,1.8,%.1f,M,0.0,M,,",
             gmt.tm_hour, gmt.tm_min, gmt.tm_sec, lat_dm, ns, lon_dm, ew, fix->altitude);
    snprintf(rmc_body, sizeof(rmc_body),
             "GNRMC,%02d%02d%02d.00,A,%s,%c,%s,%c,0.0,0.0,%02d%02d%02d,,,A",
             gmt.tm_hour, gmt.tm_min, gmt.tm_sec, lat_dm, ns, lon_dm, ew,
             gmt.tm_mday, gmt.tm_mon + 1, (gmt.tm_year + 1900) % 100);
    send_nmea_sentence(client_fd, gga_body);
    send_nmea_sentence(client_fd, rmc_body);

    if (st) {
        st->nlp_emitted_count++;
        if (st->nlp_emitted_count == 1u || (st->nlp_emitted_count % 15u) == 0u) {
            bridge_log("nlp-fix#%u src=%d flags=0x%02x acc=%.1fm vAcc=%.1fm has_alt=%d aps=%u cells=%u",
                       st->nlp_emitted_count, (int)fix->source, (unsigned)loc.field_flags,
                       (double)loc.horizontal_accuracy, (double)loc.vertical_accuracy,
                       fix->has_altitude, fix->matched_aps, fix->matched_cells);
        }
    }

    if (inject_agps && sc_fd >= 0) {
        DijunGnssWireAgpsLoc iloc;
        memset(&iloc, 0, sizeof(iloc));
        iloc.latitude   = fix->latitude;
        iloc.longitude  = fix->longitude;
        iloc.accuracy_m = loc.horizontal_accuracy;
        return send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_LOCATION, &iloc, sizeof(iloc));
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
        int do_learn = 0, do_nlp = 0, do_epo = 0;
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
            w->last_curl_rc   = w->nlp->last_curl_rc;
            w->last_http_code = w->nlp->last_http_code;
            w->last_n_aps     = w->nlp->last_n_aps;
            w->last_n_cells   = w->nlp->last_n_cells;
            snprintf(w->last_curl_lib, sizeof(w->last_curl_lib), "%s",
                     w->nlp->last_curl_lib[0] ? w->nlp->last_curl_lib : "none");
            snprintf(w->last_err_stage, sizeof(w->last_err_stage), "%s",
                     w->nlp->last_err_stage[0] ? w->nlp->last_err_stage : "none");
            pthread_mutex_unlock(&w->mu);
            nlp_worker_notify_main(w);
        } else if (do_epo) {
            int erc = dijun_nlp_maybe_refresh_epo(w->nlp, e_mono, e_utc);
            pthread_mutex_lock(&w->mu);
            w->epo_done_flag  = 1;
            w->epo_rc         = erc;
            w->epo_bytes      = w->nlp->last_epo_bytes;
            w->last_curl_rc   = w->nlp->last_curl_rc;
            w->last_http_code = w->nlp->last_http_code;
            snprintf(w->last_curl_lib, sizeof(w->last_curl_lib), "%s",
                     w->nlp->last_curl_lib[0] ? w->nlp->last_curl_lib : "none");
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

static void nlp_worker_request_nlp(DijunNlpWorker *w, uint64_t now_mono, int64_t now_utc)
{
    if (!w || !w->running) return;
    pthread_mutex_lock(&w->mu);
    if (!w->stop && !w->nlp_in_flight) {
        w->req_nlp         = 1;
        w->req_nlp_mono_ms = now_mono;
        w->req_nlp_utc_ms  = now_utc;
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
    uint32_t nlp_delay_ms    = (cfg->nlp_delay_override_ms >= 0)
                                   ? (uint32_t)cfg->nlp_delay_override_ms
                                   : (nlp_enabled ? nlp->cfg.fallback_delay_ms : 150u);
    DijunNlpFix cached_nlp_fix;
    memset(&cached_nlp_fix, 0, sizeof(cached_nlp_fix));
    int      has_cached_nlp_fix = 0;
    uint64_t cached_nlp_mono_ms = 0ULL;
    if (nlp_enabled && nlp->has_last_fix) {
        cached_nlp_fix     = nlp->last_fix;
        has_cached_nlp_fix = 1;
        cached_nlp_mono_ms = nlp->last_resolve_mono_ms;
    }

    DijunNlpWorker nlp_worker;
    memset(&nlp_worker, 0, sizeof(nlp_worker));
    nlp_worker.wake_pipe[0] = -1;
    nlp_worker.wake_pipe[1] = -1;
    if (nlp_enabled) {
        if (nlp_worker_start(&nlp_worker, nlp) != 0) {
            nlp_enabled = 0;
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
                int replay_ok = 1;
                DijunGnssWireAgnssServer cached_srv;
                uint64_t cached_gen = 0ULL;
                int has_srv = agnss_cache_snapshot(agnss_cache, &cached_srv, &cached_gen, NULL);
                bridge_log("sidecar_connected=%s enabled=%d started=%d meas=%d has_agnss=%d",
                           cfg->sidecar_sock, enabled, started, meas_enabled, has_srv);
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
                    }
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
            int got_res = 0, res_ok = 0, got_epo = 0, epo_rc = 0;
            int l_curl_rc = 0, l_http = 0;
            uint32_t l_aps = 0u, l_cells = 0u;
            size_t epo_bytes = 0u;
            uint64_t res_ms = 0ULL;
            DijunNlpFix res_fix;
            char l_lib[48], l_stage[32];
            memset(&res_fix, 0, sizeof(res_fix));
            l_lib[0] = '\0';
            l_stage[0] = '\0';

            pthread_mutex_lock(&nlp_worker.mu);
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
                got_epo   = 1;
                epo_rc    = nlp_worker.epo_rc;
                epo_bytes = nlp_worker.epo_bytes;
                if (!got_res) {
                    l_curl_rc = nlp_worker.last_curl_rc;
                    l_http    = nlp_worker.last_http_code;
                    snprintf(l_lib, sizeof(l_lib), "%s", nlp_worker.last_curl_lib);
                }
                nlp_worker.epo_done_flag = 0;
            }
            pthread_mutex_unlock(&nlp_worker.mu);

            if (got_epo) {
                bridge_log("epo-refresh rc=%d bytes=%zu curl_rc=%d http=%d lib=%s",
                           epo_rc, epo_bytes, l_curl_rc, l_http, l_lib);
            }
            if (got_res) {
                uint64_t rnow = monotonic_ms();
                if (res_ok && is_valid_bridge_lat_lon(res_fix.latitude, res_fix.longitude)) {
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
                    }
                } else {
                    nlp_miss_cnt++;
                    if (nlp_miss_cnt <= 5u || (nlp_miss_cnt % 15u) == 0u) {
                        bridge_log("nlp-miss#%u stage=%s aps=%u cells=%u curl_rc=%d http=%d lib=%s",
                                   nlp_miss_cnt, l_stage, l_aps, l_cells, l_curl_rc, l_http, l_lib);
                    }
                    next_nlp_emit_ms = rnow + 2000ULL;
                }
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
                    nlp_worker_request_nlp(&nlp_worker, cnow, prtc);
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
                    DijunGnssWireAgpsTime itime;
                    itime.time_ms        = realtime_ms();
                    itime.time_ref_ms    = (int64_t)start_mono_ms;
                    itime.uncertainty_ms = 500;
                    itime.reserved       = 0u;
                    if (send_frame(sc_fd, DIJUN_GNSS_CMD_INJECT_TIME, &itime, sizeof(itime)) != 0 ||
                        send_frame(sc_fd, DIJUN_GNSS_CMD_START, NULL, 0u) != 0) {
                        sc_last_drop_ms = cnow;
                        drop_sidecar_conn(&sc_fd, cnow, sc_connected_ms, sc_got_frame,
                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                          1, agnss_cache);
                    }
                }
                /* Fast <= 150ms path: emit cached warm fix immediately or kick async NLP worker */
                if (nlp_enabled && nstate.last_hw_fix_ms == 0ULL &&
                    has_cached_nlp_fix && start_mono_ms >= cached_nlp_mono_ms &&
                    (start_mono_ms - cached_nlp_mono_ms) <= 120000ULL &&
                    cfg->nlp_delay_override_ms < 0) {
                    if (emit_nlp_assisted_fix(client_fd, sc_fd, &cached_nlp_fix,
                                              nlp_inject_agps, &nstate) != 0) {
                        sc_last_drop_ms = monotonic_ms();
                        drop_sidecar_conn(&sc_fd, sc_last_drop_ms, sc_connected_ms, sc_got_frame,
                                          &sc_backoff_idx, &sc_suspended, &next_sc_try_ms,
                                          1, agnss_cache);
                    }
                    next_nlp_emit_ms = start_mono_ms + 2000ULL;
                } else if (nlp_enabled) {
                    nlp_worker_request_nlp(&nlp_worker, cnow, realtime_ms());
                }
            } else if (hdr.msg_type == DIJUN_GNSS_CMD_STOP) {
                started = 0;
                bridge_log("cmd=STOP hw=%u nlp=%u", nstate.hw_emitted_count, nstate.nlp_emitted_count);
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
            } else if (hdr.msg_type >= DIJUN_GNSS_CMD_INJECT_TIME && hdr.msg_type <= DIJUN_GNSS_CMD_DELETE_AIDING) {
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
                    }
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
                for (ssize_t i = 0; i < nr; ++i) {
                    char ch = rbuf[i];
                    if (ch == '\r') continue;
                    if (ch == '\n') {
                        nmea_line[nmea_pos] = '\0';
                        if (nmea_pos > 0u && started) {
                            uint64_t prev_hw = nstate.last_hw_fix_ms;
                            parse_nmea_line(&nstate, nmea_line, client_fd);
                            if (nlp_enabled && nstate.last_hw_fix_ms != prev_hw && nstate.has_loc) {
                                nlp_worker_request_learn(&nlp_worker, nstate.loc.latitude,
                                                         nstate.loc.longitude,
                                                         nstate.loc.altitude,
                                                         nstate.loc.horizontal_accuracy,
                                                         realtime_ms());
                            }
                        }
                        nmea_pos = 0u;
                    } else if (nmea_pos + 1u < sizeof(nmea_line)) {
                        nmea_line[nmea_pos++] = ch;
                    }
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
                    next_nlp_emit_ms = now + 2000ULL;
                    if ((now - cached_nlp_mono_ms) >= 15000ULL) {
                        nlp_worker_request_nlp(&nlp_worker, now, realtime_ms());
                    }
                } else {
                    nlp_worker_request_nlp(&nlp_worker, now, realtime_ms());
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
    cfg.nmea_dev               = DIJUN_GNSS_DEFAULT_STPGPS_DEV;
    cfg.nlp_config             = NULL;
    cfg.use_sidecar            = 1;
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
    /* Atomic 0666 socket creation via umask(0111) -- ZERO chmod() call! */
    mode_t old_um = umask(0111);
    int brc = bind(lfd, (const struct sockaddr *)&addr, sizeof(addr));
    (void)umask(old_um);
    if (brc != 0 || listen(lfd, 4) != 0) {
        close(lfd);
        if (g_sig_pipe[0] >= 0) close(g_sig_pipe[0]);
        if (g_sig_pipe[1] >= 0) close(g_sig_pipe[1]);
        agnss_cache_destroy(&agnss_cache);
        free(nlp);
        return 1;
    }

    bridge_log("listen=%s sidecar=%s use_sc=%d nmea_dev=%s open_nmea=%d nlp_en=%d container_assist=%d port=%u seed_poll=0",
               cfg.sock_path, cfg.sidecar_sock, cfg.use_sidecar,
               cfg.nmea_dev ? cfg.nmea_dev : "none",
               should_open_nmea_fallback(&cfg),
               (nlp && nlp->cfg.enabled) ? 1 : 0,
               nlp ? nlp->cfg.allow_container_assist : 0,
               nlp ? (unsigned)nlp->cfg.geolocate_port : 0u);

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
