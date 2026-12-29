/* SPDX-License-Identifier: Apache-2.0
 * test_b000029_t2_agps_epo_handoff.c - Regression suite for b000029 Track 2 GNSS AGPS/EPO & sv>=4 handoff:
 *   1. dijun_nlp_reset_net_backoff + dijun_nlp_maybe_refresh_epo_ex(bypass_backoff=1) breaks
 *      boot-offline EPO deadlock, writes 4-way 72B-aligned EPO.DAT + EPOHAL.DAT, and still
 *      hard-blocks under offline_privacy_mode=1.
 *   2. E2E dijun_gnss_bridge <-> mock dijun_location_engine:
 *        - CMD_START injects non-IP high-precision AGPS INJECT_LOCATION + INJECT_TIME in <500ms;
 *        - Strict emit=0 invariant: ZERO fake EVT_LOCATION, ZERO premature CMD_STOP;
 *        - Handoff state machine: agps_epo_injected -> hw_tracking_low_sv (sv=3) -> hw_locked_sv4 (sv=6);
 *        - Real HW fix (sv>=4, acc<=30m) asynchronously feeds hw.gnssFeed back to location_engine.
 *   3. P0-A hard gate: IP source ("source":"9") from location_engine NEVER injects INJECT_LOCATION
 *      and increments agps_ip_blocked_cnt.
 *   4. Offline timeout degradation transitions cleanly to offline_degraded without stopping HW
 *      cold acquisition, and recovers smoothly to hw_locked_sv4 when real satellites lock.
 *   5. fd_delta == 0 across all E2E sessions.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../dijun_agnss_proxy.h"
#include "../dijun_gnss_proto.h"
#include "../dijun_nlp_resolver.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int  mfd;
    int  sfd;
    char slave_path[128];
} MockAgnssPty;

static int mock_agnss_pty_open(MockAgnssPty *p) {
    memset(p, 0, sizeof(*p));
    p->mfd = -1;
    p->sfd = -1;
    int mfd = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (mfd < 0) return -1;
    if (grantpt(mfd) != 0 || unlockpt(mfd) != 0 ||
        ptsname_r(mfd, p->slave_path, sizeof(p->slave_path)) != 0) {
        close(mfd);
        return -1;
    }
    int sfd = open(p->slave_path, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (sfd < 0) {
        close(mfd);
        return -1;
    }
    struct termios tio;
    if (tcgetattr(sfd, &tio) == 0) {
        cfmakeraw(&tio);
        (void)tcsetattr(sfd, TCSANOW, &tio);
    }
    p->mfd = mfd;
    p->sfd = sfd;
    return 0;
}

static void mock_agnss_pty_close(MockAgnssPty *p) {
    if (!p) return;
    if (p->sfd >= 0) { close(p->sfd); p->sfd = -1; }
    if (p->mfd >= 0) { close(p->mfd); p->mfd = -1; }
}

static int mock_agnss_send_agps_ready(MockAgnssPty *p) {
    if (!p || p->mfd < 0) return -1;
    uint8_t frm[12];
    uint32_t sz = 8u;
    int32_t proto = DIJUN_AGNSS_PROTO_REQ;
    int32_t mid = DIJUN_AGNSS_REQ_AGPS_READY;
    memcpy(frm + 0, &sz, 4);
    memcpy(frm + 4, &proto, 4);
    memcpy(frm + 8, &mid, 4);
    ssize_t wr = write(p->mfd, frm, sizeof(frm));
    if (wr != (ssize_t)sizeof(frm)) return -1;
    uint8_t rbuf[128];
    size_t got = 0u;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t end = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL) + 1500ULL;
    while (got < 12u) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t now = (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
        if (now >= end) return -1;
        struct pollfd pfd = { .fd = p->mfd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, (int)(end - now)) <= 0) return -1;
        ssize_t n = read(p->mfd, rbuf + got, sizeof(rbuf) - got);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            return -1;
        }
        got += (size_t)n;
    }
    int32_t rproto = 0, rmid = 0;
    memcpy(&rproto, rbuf + 4, 4);
    memcpy(&rmid, rbuf + 8, 4);
    return (rproto == DIJUN_AGNSS_PROTO_RESP && rmid == DIJUN_AGNSS_RESP_PROXY_READY) ? 0 : -1;
}

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define TCHECK(cond, msg)                                                               \
    do {                                                                                \
        if (cond) {                                                                     \
            atomic_fetch_add(&g_pass, 1);                                               \
        } else {                                                                        \
            atomic_fetch_add(&g_fail, 1);                                               \
            fprintf(stderr, "[B29_T2_GNSS_FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); \
        }                                                                               \
    } while (0)

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n;
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int64_t rt_ms(void) {
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static int write_str(const char *path, const char *s, mode_t mode) {
    (void)unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    size_t len = strlen(s);
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, s + off, len - off);
        if (w <= 0) { close(fd); return -1; }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static ssize_t read_file_text(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1u);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return n;
}

static int listen_unix(const char *path) {
    (void)unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
    if (bind(fd, (const struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int connect_unix_retry(const char *path, int max_tries) {
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
    for (int i = 0; i < max_tries; ++i) {
        int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (connect(fd, (const struct sockaddr *)&sun, sizeof(sun)) == 0) return fd;
        close(fd);
        usleep(25000);
    }
    return -1;
}

static int send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int recv_exact_to(int fd, void *buf, size_t len, int timeout_ms) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0u;
    uint64_t dl = mono_ms() + (uint64_t)timeout_ms;
    while (got < len) {
        uint64_t now = mono_ms();
        if (now >= dl) return 0;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, (int)(dl - now));
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) return 0;
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 1;
}

static int send_wire(int fd, uint16_t type, const void *payload, uint32_t plen) {
    DijunGnssFrameHdr hdr;
    hdr.magic       = DIJUN_GNSS_WIRE_MAGIC;
    hdr.version     = DIJUN_GNSS_WIRE_VERSION;
    hdr.msg_type    = type;
    hdr.payload_len = plen;
    hdr.reserved    = 0u;
    if (send_all(fd, &hdr, sizeof(hdr)) != 0) return -1;
    if (plen > 0u && payload) return send_all(fd, payload, plen);
    return 0;
}

static int recv_wire(int fd, DijunGnssFrameHdr *hdr, uint8_t *buf, size_t cap, int timeout_ms) {
    int r = recv_exact_to(fd, hdr, sizeof(*hdr), timeout_ms);
    if (r <= 0) return r;
    if (hdr->magic != DIJUN_GNSS_WIRE_MAGIC || hdr->payload_len > cap) return -1;
    if (hdr->payload_len > 0u) {
        r = recv_exact_to(fd, buf, hdr->payload_len, timeout_ms);
        if (r <= 0) return -1;
    }
    return 1;
}

/* ==================== Part 1: EPO bypass_backoff & 4-way mirror ==================== */
typedef struct {
    int mode; /* 0=DNS fail6, 1=valid 144B EPO */
    int calls;
} epo_hook_ctx_t;

static int mock_epo_transport(const char *url, const char *method, const char *ct,
                              const void *req_body, size_t req_len, uint32_t timeout_ms,
                              uint8_t *resp_buf, size_t resp_cap, size_t *out_len,
                              int *out_status, void *user) {
    (void)url; (void)method; (void)ct; (void)req_body; (void)req_len; (void)timeout_ms;
    epo_hook_ctx_t *c = (epo_hook_ctx_t *)user;
    c->calls++;
    if (c->mode == 0) {
        *out_len = 0u;
        *out_status = 0;
        return 6; /* CURLE_COULDNT_RESOLVE_HOST */
    }
    if (resp_cap < 144u) return -ENOSPC;
    for (size_t i = 0u; i < 144u; ++i) {
        resp_buf[i] = (uint8_t)((i * 7u + 3u) & 0xFFu);
    }
    *out_len = 144u;
    *out_status = 200;
    return 0;
}

static void test_epo_bypass_and_privacy_gate(const char *td) {
    char d_gnss[256], d_sc[256], d_gps[256], priv_p[256];
    snprintf(d_gnss, sizeof(d_gnss), "%s/epo_gnss", td);
    snprintf(d_sc, sizeof(d_sc), "%s/epo_sc", td);
    snprintf(d_gps, sizeof(d_gps), "%s/epo_gps", td);
    snprintf(priv_p, sizeof(priv_p), "%s/epo_priv.conf", td);
    (void)mkdir(d_gnss, 0755);
    (void)mkdir(d_sc, 0755);
    (void)mkdir(d_gps, 0755);
    TCHECK(write_str(priv_p, "offline_privacy_mode=0\n", 0644) == 0, "write epo_priv.conf");

    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    TCHECK(res != NULL, "calloc epo resolver");
    if (!res) return;
    dijun_nlp_config_defaults(&res->cfg);
    res->cfg.enabled = 1;
    res->cfg.qepo_enabled = 1;
    res->cfg.offline_privacy_mode = 0;
    snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", priv_p);
    snprintf(res->cfg.epo_output_path, sizeof(res->cfg.epo_output_path), "%s/EPO.DAT", d_gnss);
    snprintf(res->cfg.epo_mirror_path, sizeof(res->cfg.epo_mirror_path), "%s/EPO.DAT", d_sc);
    snprintf(res->cfg.epo_gps_mirror_path, sizeof(res->cfg.epo_gps_mirror_path), "%s/EPO.DAT", d_gps);

    epo_hook_ctx_t hc = { .mode = 0, .calls = 0 };
    res->http_transport_hook = mock_epo_transport;
    res->http_transport_user = &hc;

    uint64_t t0 = 20000ULL;
    int64_t utc = rt_ms();
    int rc1 = dijun_nlp_maybe_refresh_epo(res, t0, utc);
    TCHECK(rc1 == -EIO && hc.calls == 1, "initial offline EPO fails with -EIO after 1 call");
    TCHECK(res->dns_offline_until_mono_ms >= t0 + 30000ULL, "default backoff trips 30s window");

    /* Standard call inside 30s window stays short-circuited */
    int rc2 = dijun_nlp_maybe_refresh_epo(res, t0 + 1000ULL, utc + 1000LL);
    TCHECK(rc2 == -EAGAIN && hc.calls == 1, "standard EPO call respects 30s offline short-circuit");

    /* Network returns; bypass_backoff=1 breaks out immediately & mirrors 4 ways! */
    hc.mode = 1;
    int rc3 = dijun_nlp_maybe_refresh_epo_ex(res, t0 + 2000ULL, utc + 2000LL, 1);
    TCHECK(rc3 == 0 && hc.calls == 2, "bypass_backoff=1 breaks boot-offline EPO deadlock immediately");
    TCHECK(res->last_epo_bytes == 144u && res->dns_offline_until_mono_ms == 0ULL,
           "EPO 144B saved and dns_offline_until_mono_ms cleared");

    struct stat st;
    char p_chk[320];
    snprintf(p_chk, sizeof(p_chk), "%s/EPO.DAT", d_gnss);
    TCHECK(stat(p_chk, &st) == 0 && st.st_size == 144, "primary EPO.DAT 144B present");
    snprintf(p_chk, sizeof(p_chk), "%s/EPOHAL.DAT", d_gnss);
    TCHECK(stat(p_chk, &st) == 0 && st.st_size == 144, "primary EPOHAL.DAT 144B present");
    snprintf(p_chk, sizeof(p_chk), "%s/EPO.DAT", d_sc);
    TCHECK(stat(p_chk, &st) == 0 && st.st_size == 144, "sidecar mirror EPO.DAT 144B present");
    snprintf(p_chk, sizeof(p_chk), "%s/EPO.DAT", d_gps);
    TCHECK(stat(p_chk, &st) == 0 && st.st_size == 144, "gps mirror EPO.DAT 144B present");

    /* Reset backoff helper clears both windows */
    res->dns_offline_until_mono_ms = t0 + 99999ULL;
    res->last_qepo_attempt_mono_ms = t0 + 5000ULL;
    dijun_nlp_reset_net_backoff(res);
    TCHECK(res->dns_offline_until_mono_ms == 0ULL && res->last_qepo_attempt_mono_ms == 0ULL,
           "dijun_nlp_reset_net_backoff clears backoff timestamps");

    /* Privacy mode MUST still hard-block even with bypass_backoff=1 */
    (void)unlink(res->cfg.epo_output_path);
    TCHECK(write_str(priv_p, "offline_privacy_mode=1 # strict_test\n", 0644) == 0, "enable offline_privacy_mode=1");
    int calls_before = hc.calls;
    int rc4 = dijun_nlp_maybe_refresh_epo_ex(res, t0 + 3000ULL, utc + 3000LL, 1);
    TCHECK(rc4 == -EPERM && hc.calls == calls_before,
           "offline_privacy_mode=1 hard-blocks EPO even with bypass_backoff=1 (0 network)");

    free(res);
}

/* ==================== Part 2..4: Mock location_engine server ==================== */
typedef struct {
    int             lfd;
    atomic_int      stop;
    atomic_int      return_ip_only;
    atomic_int      return_fail;
    atomic_int      resp_delay_ms;
    atomic_int      loc_req_cnt;
    atomic_int      hw_feed_cnt;
    pthread_mutex_t mu;
    char            last_feed_req[256];
} mock_loc_eng_t;

static void *mock_loc_eng_thread(void *arg) {
    mock_loc_eng_t *m = (mock_loc_eng_t *)arg;
    while (!atomic_load(&m->stop)) {
        struct pollfd pfd = { .fd = m->lfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0) continue;
        int cfd = accept(m->lfd, NULL, NULL);
        if (cfd < 0) continue;
        uint8_t hdr[4];
        if (recv_exact_to(cfd, hdr, 4u, 500) == 1) {
            uint32_t len = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
                           ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
            if (len > 0u && len < 4096u) {
                char req[4096];
                if (recv_exact_to(cfd, req, len, 500) == 1) {
                    req[len] = '\0';
                    const char *rsp = "{\"ok\":false,\"code\":404}";
                    if (strstr(req, "\"loc.request\"") != NULL) {
                        atomic_fetch_add(&m->loc_req_cnt, 1);
                        int dms = atomic_load(&m->resp_delay_ms);
                        for (int rem = dms; rem > 0 && !atomic_load(&m->stop); rem -= 50) {
                            usleep((useconds_t)((rem > 50 ? 50 : rem) * 1000));
                        }
                        if (atomic_load(&m->return_fail)) {
                            rsp = "{\"ok\":false,\"code\":3301100,\"message\":\"mock_fail\"}";
                        } else if (atomic_load(&m->return_ip_only)) {
                            rsp = "{\"ok\":true,\"result\":{\"latitude\":31.2304,\"longitude\":121.4737,"
                                  "\"altitude\":0.0,\"accuracy\":15000.0,\"timeStamp\":1797500000000,"
                                  "\"additionMap\":{\"provider\":\"ip\",\"source\":\"9\"}}}";
                        } else {
                            rsp = "{\"ok\":true,\"result\":{\"latitude\":39.9042,\"longitude\":116.4074,"
                                  "\"altitude\":48.0,\"accuracy\":22.0,\"timeStamp\":1797500000000,"
                                  "\"additionMap\":{\"provider\":\"gd\",\"source\":\"4\"}}}";
                        }
                    } else if (strstr(req, "\"hw.gnssFeed\"") != NULL) {
                        atomic_fetch_add(&m->hw_feed_cnt, 1);
                        pthread_mutex_lock(&m->mu);
                        snprintf(m->last_feed_req, sizeof(m->last_feed_req), "%s", req);
                        pthread_mutex_unlock(&m->mu);
                        rsp = "{\"ok\":true,\"learned_aps\":1}";
                    }
                    uint32_t rl = (uint32_t)strlen(rsp);
                    uint8_t rhdr[4] = {
                        (uint8_t)(rl & 0xFFu), (uint8_t)((rl >> 8) & 0xFFu),
                        (uint8_t)((rl >> 16) & 0xFFu), (uint8_t)((rl >> 24) & 0xFFu)
                    };
                    (void)send_all(cfd, rhdr, 4u);
                    (void)send_all(cfd, rsp, rl);
                }
            }
        }
        close(cfd);
    }
    return NULL;
}

static void send_sv_status(int sc_fd, uint32_t total_sv, uint32_t used_sv) {
    uint8_t svpkt[sizeof(DijunGnssWireSvHdr) + 16u * sizeof(DijunGnssWireSvItem)];
    memset(svpkt, 0, sizeof(svpkt));
    DijunGnssWireSvHdr svh = { .count = total_sv, .reserved = 0u };
    memcpy(svpkt, &svh, sizeof(svh));
    DijunGnssWireSvItem *items = (DijunGnssWireSvItem *)(svpkt + sizeof(svh));
    for (uint32_t i = 0u; i < total_sv && i < 16u; ++i) {
        items[i].satellite_id = (int16_t)(i + 1u);
        items[i].constellation_type = OHOS_GNSS_CONSTELLATION_BEIDOU;
        items[i].elevation = 45.0f;
        items[i].azimuth = (float)(((i * 90u) + ((i / 4u) * 30u)) % 360u);
        items[i].cn0 = 34.0f + (float)i;
        items[i].additional_info = OHOS_SV_INFO_EPHEMERIS_EXIST |
                                   ((i < used_sv) ? OHOS_SV_INFO_USED_IN_FIX : 0u);
    }
    size_t plen = sizeof(svh) + (size_t)total_sv * sizeof(DijunGnssWireSvItem);
    TCHECK(send_wire(sc_fd, DIJUN_GNSS_EVT_SV_STATUS, svpkt, (uint32_t)plen) == 0,
           "send EVT_SV_STATUS");
}

static void test_e2e_agps_inject_and_sv4_handoff(const char *td, const char *bridge_bin, int ip_only_case) {
    const char *tag = ip_only_case ? "ipblk" : "handoff";
    char b_sock[128], sc_sock[128], eng_sock[128], cfg_p[160], status_p[160], log_p[160];
    char cache_p[160], wifi_p[160], cell_p[160], priv_p[160], ready_p[160];
    snprintf(b_sock, sizeof(b_sock), "%s/br_%s.sock", td, tag);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc_%s.sock", td, tag);
    snprintf(eng_sock, sizeof(eng_sock), "%s/eng_%s.sock", td, tag);
    snprintf(cfg_p, sizeof(cfg_p), "%s/cfg_%s.json", td, tag);
    snprintf(status_p, sizeof(status_p), "%s/st_%s.status", td, tag);
    snprintf(log_p, sizeof(log_p), "%s/log_%s.log", td, tag);
    snprintf(cache_p, sizeof(cache_p), "%s/cache_%s.json", td, tag);
    snprintf(wifi_p, sizeof(wifi_p), "%s/wifi_%s.txt", td, tag);
    snprintf(cell_p, sizeof(cell_p), "%s/cell_%s.txt", td, tag);
    snprintf(priv_p, sizeof(priv_p), "%s/priv_%s.conf", td, tag);
    snprintf(ready_p, sizeof(ready_p), "%s/sap_ready_%s.txt", td, tag);

    TCHECK(write_str(wifi_p, "AA:BB:CC:DD:EE:01,-52\n", 0644) == 0, "write wifi_scan");
    TCHECK(write_str(cell_p, "", 0644) == 0, "write cell_info");
    TCHECK(write_str(priv_p, "offline=0\n", 0644) == 0, "write privacy conf");
    TCHECK(write_str(ready_p, "ready=1\n", 0644) == 0, "write sap_ready");

    MockAgnssPty apty;
    TCHECK(mock_agnss_pty_open(&apty) == 0, "open mock AGNSS PTY");

    char jbuf[1200];
    snprintf(jbuf, sizeof(jbuf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"inject_agps_ref_loc\":true,"
             "\"nlp_fallback_delay_ms\":60000,\"nlp_emit_hw_location\":false,"
             "\"cache_path\":\"%s\",\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s\","
             "\"privacy_conf_path\":\"%s\",\"active_scan_enabled\":false,\"qepo_enabled\":false,"
             "\"fallback_host\":\"\"}\n",
             cache_p, wifi_p, cell_p, priv_p);
    TCHECK(write_str(cfg_p, jbuf, 0600) == 0, "write nlp_config");

    int sc_lfd = listen_unix(sc_sock);
    int eng_lfd = listen_unix(eng_sock);
    TCHECK(sc_lfd >= 0 && eng_lfd >= 0, "listen mock sidecar and location_engine");
    if (sc_lfd < 0 || eng_lfd < 0) return;

    mock_loc_eng_t meng;
    memset(&meng, 0, sizeof(meng));
    meng.lfd = eng_lfd;
    atomic_store(&meng.return_ip_only, ip_only_case);
    pthread_mutex_init(&meng.mu, NULL);
    pthread_t eng_tid;
    TCHECK(pthread_create(&eng_tid, NULL, mock_loc_eng_thread, &meng) == 0, "start mock loc_engine");

    pid_t pid = fork();
    TCHECK(pid >= 0, "fork dijun_gnss_bridge");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", status_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_b29_gnss_dev", 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", apty.slave_path, 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--loc-engine-sock", eng_sock,
              "--no-dnsproxyd",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    TCHECK(cfd >= 0, "client connected to bridge");
    if (cfd < 0) {
        kill(pid, SIGTERM);
        waitpid(pid, NULL, 0);
        mock_agnss_pty_close(&apty);
        atomic_store(&meng.stop, 1);
        pthread_join(eng_tid, NULL);
        close(sc_lfd); close(eng_lfd);
        pthread_mutex_destroy(&meng.mu);
        return;
    }

    TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "send CMD_ENABLE");
    int sc_fd = -1;
    struct pollfd sp = { .fd = sc_lfd, .events = POLLIN, .revents = 0 };
    if (poll(&sp, 1, 2000) > 0) sc_fd = accept(sc_lfd, NULL, NULL);
    TCHECK(sc_fd >= 0, "bridge connected to mock sidecar");
    TCHECK(mock_agnss_send_agps_ready(&apty) == 0, "mock AGNSS agpsReady acknowledged");

    uint64_t t_start = mono_ms();
    TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "send CMD_START");

    int sc_got_start = 0, sc_got_stop = 0, sc_got_inj_loc = 0, sc_got_inj_time = 0;
    int sc_seq = 0, sc_start_seq = -1, sc_inj_seq = -1;
    int client_fake_loc = 0;
    uint64_t inj_latency_ms = 99999ULL;
    DijunGnssWireAgpsLoc got_agps;
    memset(&got_agps, 0, sizeof(got_agps));

    uint8_t buf[2048];
    DijunGnssFrameHdr hdr;
    uint64_t wait_dl = mono_ms() + 1200ULL;
    while (mono_ms() < wait_dl) {
        struct pollfd pfds[2] = {
            { .fd = cfd, .events = POLLIN, .revents = 0 },
            { .fd = sc_fd, .events = POLLIN, .revents = 0 },
        };
        int pr = poll(pfds, (sc_fd >= 0) ? 2u : 1u, 50);
        if (pr <= 0) continue;
        if (pfds[0].revents & POLLIN) {
            if (recv_wire(cfd, &hdr, buf, sizeof(buf), 200) == 1) {
                if (hdr.msg_type == DIJUN_GNSS_EVT_LOCATION) client_fake_loc++;
            }
        }
        if (sc_fd >= 0 && (pfds[1].revents & POLLIN)) {
            if (recv_wire(sc_fd, &hdr, buf, sizeof(buf), 200) == 1) {
                sc_seq++;
                if (hdr.msg_type == DIJUN_GNSS_CMD_START) {
                    if (sc_start_seq < 0) sc_start_seq = sc_seq;
                    sc_got_start++;
                }
                if (hdr.msg_type == DIJUN_GNSS_CMD_STOP) sc_got_stop++;
                if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_TIME) sc_got_inj_time++;
                if (hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION &&
                    hdr.payload_len == sizeof(got_agps)) {
                    memcpy(&got_agps, buf, sizeof(got_agps));
                    if (sc_inj_seq < 0) sc_inj_seq = sc_seq;
                    if (sc_got_inj_loc == 0) inj_latency_ms = mono_ms() - t_start;
                    sc_got_inj_loc++;
                }
            }
        }
    }

    TCHECK(sc_got_start >= 1 && sc_got_inj_time >= 1, "sidecar got CMD_START & INJECT_TIME");
    TCHECK(sc_inj_seq < 0 || (sc_start_seq > 0 && sc_inj_seq > sc_start_seq),
           "INJECT_LOCATION strictly after CMD_START");
    TCHECK(sc_got_stop == 0, "zero premature CMD_STOP");
    TCHECK(client_fake_loc == 0, "emit=0 strict: ZERO fake NLP EVT_LOCATION sent to client");
    TCHECK(atomic_load(&meng.loc_req_cnt) >= 1, "bridge queried local location_engine");

    char sbuf[1536];
    ssize_t sn = read_file_text(status_p, sbuf, sizeof(sbuf));
    TCHECK(sn > 0 && strstr(sbuf, "t2_rev=b000029") != NULL, "status has t2_rev=b000029");
    TCHECK(sn > 0 && strstr(sbuf, "nlp_emit_hw_loc=0") != NULL, "status preserves nlp_emit_hw_loc=0");

    if (ip_only_case) {
        TCHECK(sc_got_inj_loc == 0, "P0-A: IP source from location_engine NEVER injects AGPS");
        TCHECK(sn > 0 && strstr(sbuf, "agps_ip_blocked_cnt=") != NULL &&
                   strstr(sbuf, "agps_ip_blocked_cnt=0") == NULL,
               "status records agps_ip_blocked_cnt >= 1");
        TCHECK(sn > 0 && strstr(sbuf, "agps_ref_injected=0") != NULL,
               "status records agps_ref_injected=0 for IP source");
    } else {
        TCHECK(sc_got_inj_loc >= 1, "sidecar received non-IP AGPS INJECT_LOCATION");
        TCHECK(inj_latency_ms < 500ULL, "non-IP AGPS reference injected in <500ms");
        TCHECK(fabs(got_agps.latitude - 39.9042) < 1e-4 &&
                   fabs(got_agps.longitude - 116.4074) < 1e-4 &&
                   got_agps.accuracy_m >= 120.0f && got_agps.accuracy_m <= 1000.0f,
               "AGPS INJECT_LOCATION coordinates and W4-clamped [120,1000]m accuracy");
        TCHECK(sn > 0 && strstr(sbuf, "handoff_state=agps_epo_injected") != NULL,
               "status entered handoff_state=agps_epo_injected");
        TCHECK(sn > 0 && strstr(sbuf, "agps_ref_injected=1") != NULL,
               "status recorded agps_ref_injected=1");

        /* Phase 2: 5 SVs in view, only 3 used in fix -> hw_tracking_low_sv */
        send_sv_status(sc_fd, 5u, 3u);
        usleep(120000);
        sn = read_file_text(status_p, sbuf, sizeof(sbuf));
        TCHECK(sn > 0 && strstr(sbuf, "handoff_state=hw_tracking_low_sv") != NULL,
               "sv_used=3 transitions to hw_tracking_low_sv");
        TCHECK(sn > 0 && strstr(sbuf, "hw_sv_used=3") != NULL &&
                   strstr(sbuf, "hw_handoff_cnt=0") != NULL,
               "sv_used=3 does not prematurely declare sv>=4 handoff");

        /* Phase 3A: 8 SVs in view, 6 used in fix + real HW EVT_LOCATION (3.2m) ->
         * normal HW location forwarding & hw_locked_sv4 handoff MUST NOT regress,
         * while R9 open-sky gate holds back hw.gnssFeed until sv_used>=8 & 3 stable epochs! */
        send_sv_status(sc_fd, 8u, 6u);
        DijunGnssWireLocation hwloc;
        memset(&hwloc, 0, sizeof(hwloc));
        hwloc.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID | OHOS_LOC_ALTITUDE_VALID;
        hwloc.latitude = 39.9042;
        hwloc.longitude = 116.4074;
        hwloc.altitude = 51.2;
        hwloc.horizontal_accuracy = 3.2f;
        TCHECK(send_wire(sc_fd, DIJUN_GNSS_EVT_LOCATION, &hwloc, sizeof(hwloc)) == 0,
               "send real HW EVT_LOCATION");

        int got_hw_loc = 0;
        uint64_t tlim = mono_ms() + 1500ULL;
        while (mono_ms() < tlim && !got_hw_loc) {
            int r = recv_wire(cfd, &hdr, buf, sizeof(buf), 250);
            if (r == 1 && hdr.msg_type == DIJUN_GNSS_EVT_LOCATION && hdr.payload_len == sizeof(hwloc)) {
                DijunGnssWireLocation got;
                memcpy(&got, buf, sizeof(got));
                TCHECK(fabs(got.latitude - 39.9042) < 1e-4 && fabsf(got.horizontal_accuracy - 3.2f) < 0.1f,
                       "client received smooth real HW EVT_LOCATION");
                got_hw_loc = 1;
            }
        }
        TCHECK(got_hw_loc == 1, "real HW fix forwarded to client");
        usleep(120000);
        TCHECK(atomic_load(&meng.hw_feed_cnt) == 0,
               "sv_used=6 (<8) MUST NOT prematurely feed hw.gnssFeed");
        sn = read_file_text(status_p, sbuf, sizeof(sbuf));
        TCHECK(sn > 0 && strstr(sbuf, "handoff_state=hw_locked_sv4") != NULL &&
                   strstr(sbuf, "hw_sv_used=6") != NULL &&
                   strstr(sbuf, "hw_handoff_cnt=1") != NULL,
               "sv_used=6 transitions smoothly to hw_locked_sv4");

        /* Phase 3B: Open-sky 10 SVs in view, 8 used (top4>=38, avg>=32) + 3 stable epochs (<5m)
         * -> asynchronously feeds hw.gnssFeed to location_engine */
        send_sv_status(sc_fd, 10u, 8u);
        usleep(60000);
        for (int ep = 0; ep < 3; ++ep) {
            hwloc.latitude = 39.9042 + (double)ep * 0.00001; /* ~1.1m/epoch (<5m) */
            TCHECK(send_wire(sc_fd, DIJUN_GNSS_EVT_LOCATION, &hwloc, sizeof(hwloc)) == 0,
                   "send clean open-sky HW EVT_LOCATION epoch");
            usleep(40000);
        }

        /* Wait briefly for async hw.gnssFeed to reach mock location_engine */
        uint64_t fdl = mono_ms() + 1500ULL;
        while (mono_ms() < fdl && atomic_load(&meng.hw_feed_cnt) == 0) {
            usleep(30000);
        }
        TCHECK(atomic_load(&meng.hw_feed_cnt) >= 1,
               "clean open-sky sv>=8 + 3 stable epochs asynchronously fed hw.gnssFeed");
        usleep(100000);
        sn = read_file_text(status_p, sbuf, sizeof(sbuf));
        TCHECK(sn > 0 && strstr(sbuf, "handoff_state=hw_locked_sv4") != NULL &&
                   strstr(sbuf, "hw_sv_used=8") != NULL &&
                   strstr(sbuf, "hw_handoff_cnt=1") != NULL &&
                   strstr(sbuf, "hw_feed_engine_cnt=1") != NULL,
               "status reflects hw_sv_used=8, hw_handoff_cnt=1, hw_feed_engine_cnt=1");
    }

    (void)send_wire(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u);
    usleep(80000);
    if (sc_fd >= 0) close(sc_fd);
    close(cfd);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    mock_agnss_pty_close(&apty);
    atomic_store(&meng.stop, 1);
    pthread_join(eng_tid, NULL);
    close(sc_lfd);
    close(eng_lfd);
    pthread_mutex_destroy(&meng.mu);
}

static void test_e2e_offline_degrade_and_hw_recovery(const char *td, const char *bridge_bin) {
    char b_sock[128], sc_sock[128], cfg_p[160], status_p[160], log_p[160];
    char cache_p[160], wifi_p[160], cell_p[160], priv_p[160];
    snprintf(b_sock, sizeof(b_sock), "%s/br_deg.sock", td);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc_deg.sock", td);
    snprintf(cfg_p, sizeof(cfg_p), "%s/cfg_deg.json", td);
    snprintf(status_p, sizeof(status_p), "%s/st_deg.status", td);
    snprintf(log_p, sizeof(log_p), "%s/log_deg.log", td);
    snprintf(cache_p, sizeof(cache_p), "%s/cache_deg.json", td);
    snprintf(wifi_p, sizeof(wifi_p), "%s/wifi_deg.txt", td);
    snprintf(cell_p, sizeof(cell_p), "%s/cell_deg.txt", td);
    snprintf(priv_p, sizeof(priv_p), "%s/priv_deg.conf", td);

    TCHECK(write_str(wifi_p, "", 0644) == 0, "write empty wifi_scan");
    TCHECK(write_str(cell_p, "", 0644) == 0, "write empty cell_info");
    TCHECK(write_str(priv_p, "offline=0\n", 0644) == 0, "write privacy conf");

    char jbuf[1200];
    snprintf(jbuf, sizeof(jbuf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"inject_agps_ref_loc\":true,"
             "\"nlp_fallback_delay_ms\":60000,\"nlp_emit_hw_location\":false,"
             "\"cache_path\":\"%s\",\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s\","
             "\"privacy_conf_path\":\"%s\",\"active_scan_enabled\":false,\"qepo_enabled\":false,"
             "\"fallback_host\":\"\"}\n",
             cache_p, wifi_p, cell_p, priv_p);
    TCHECK(write_str(cfg_p, jbuf, 0600) == 0, "write deg nlp_config");

    int sc_lfd = listen_unix(sc_sock);
    TCHECK(sc_lfd >= 0, "listen mock sidecar for degrade test");
    if (sc_lfd < 0) return;

    pid_t pid = fork();
    TCHECK(pid >= 0, "fork bridge for degrade test");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", status_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_deg_dev", 1);
        setenv("DIJUN_GNSS_OFFLINE_DEGRADE_MS", "700", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--loc-engine-sock", "none",
              "--no-dnsproxyd",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    TCHECK(cfd >= 0, "client connected to bridge (degrade)");
    if (cfd < 0) {
        kill(pid, SIGTERM);
        waitpid(pid, NULL, 0);
        close(sc_lfd);
        return;
    }

    TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "send CMD_ENABLE (degrade)");
    int sc_fd = -1;
    struct pollfd sp = { .fd = sc_lfd, .events = POLLIN, .revents = 0 };
    if (poll(&sp, 1, 2000) > 0) sc_fd = accept(sc_lfd, NULL, NULL);
    TCHECK(sc_fd >= 0, "sidecar accepted (degrade)");
    TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "send CMD_START (degrade)");

    /* Drain for 1.1s (>700ms degrade threshold); verify offline_degraded & zero CMD_STOP */
    int sc_got_stop = 0, client_fake_loc = 0;
    uint8_t buf[2048];
    DijunGnssFrameHdr hdr;
    uint64_t wait_dl = mono_ms() + 1100ULL;
    while (mono_ms() < wait_dl) {
        struct pollfd pfds[2] = {
            { .fd = cfd, .events = POLLIN, .revents = 0 },
            { .fd = sc_fd, .events = POLLIN, .revents = 0 },
        };
        if (poll(pfds, (sc_fd >= 0) ? 2u : 1u, 50) <= 0) continue;
        if (pfds[0].revents & POLLIN) {
            if (recv_wire(cfd, &hdr, buf, sizeof(buf), 200) == 1 &&
                hdr.msg_type == DIJUN_GNSS_EVT_LOCATION) {
                client_fake_loc++;
            }
        }
        if (sc_fd >= 0 && (pfds[1].revents & POLLIN)) {
            if (recv_wire(sc_fd, &hdr, buf, sizeof(buf), 200) == 1 &&
                hdr.msg_type == DIJUN_GNSS_CMD_STOP) {
                sc_got_stop++;
            }
        }
    }

    char sbuf[1536];
    ssize_t sn = read_file_text(status_p, sbuf, sizeof(sbuf));
    TCHECK(sc_got_stop == 0 && client_fake_loc == 0,
           "offline degradation keeps hardware cold acquisition alive with zero fake loc");
    TCHECK(sn > 0 && strstr(sbuf, "handoff_state=offline_degraded") != NULL,
           "offline timeout transitions status to handoff_state=offline_degraded");

    /* Real hardware GNSS locks 5 SVs later -> recovers cleanly to hw_locked_sv4! */
    send_sv_status(sc_fd, 6u, 5u);
    DijunGnssWireLocation hwloc;
    memset(&hwloc, 0, sizeof(hwloc));
    hwloc.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID;
    hwloc.latitude = 39.9042;
    hwloc.longitude = 116.4074;
    hwloc.horizontal_accuracy = 4.5f;
    TCHECK(send_wire(sc_fd, DIJUN_GNSS_EVT_LOCATION, &hwloc, sizeof(hwloc)) == 0,
           "send delayed HW fix after offline_degraded");
    int got_hw = 0;
    uint64_t tlim = mono_ms() + 1500ULL;
    while (mono_ms() < tlim && !got_hw) {
        if (recv_wire(cfd, &hdr, buf, sizeof(buf), 250) == 1 &&
            hdr.msg_type == DIJUN_GNSS_EVT_LOCATION) {
            got_hw = 1;
        }
    }
    TCHECK(got_hw == 1, "hardware fix delivered to client after offline_degraded");
    usleep(100000);
    sn = read_file_text(status_p, sbuf, sizeof(sbuf));
    TCHECK(sn > 0 && strstr(sbuf, "handoff_state=hw_locked_sv4") != NULL &&
               strstr(sbuf, "hw_handoff_cnt=1") != NULL,
           "offline_degraded recovers cleanly to hw_locked_sv4 on sv>=4 fix");

    if (sc_fd >= 0) close(sc_fd);
    close(cfd);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    close(sc_lfd);
}

/* ==================== Part 5: Local HTTP mock server (loopback only) ==================== */
typedef struct {
    int        lfd;
    uint16_t   port;
    atomic_int stop;
    atomic_int mode; /* 0 = HTTP 503 (EPO fail), 1 = HTTP 200 IP JSON */
    atomic_int hits;
} mock_http_srv_t;

static int listen_loopback_http(uint16_t *port_out) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    if (bind(fd, (const struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof(sin);
    if (getsockname(fd, (struct sockaddr *)&sin, &sl) != 0) {
        close(fd);
        return -1;
    }
    *port_out = ntohs(sin.sin_port);
    return fd;
}

static void *mock_http_srv_thread(void *arg) {
    mock_http_srv_t *s = (mock_http_srv_t *)arg;
    while (!atomic_load(&s->stop)) {
        struct pollfd pfd = { .fd = s->lfd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 40) <= 0) continue;
        int cfd = accept(s->lfd, NULL, NULL);
        if (cfd < 0) continue;
        char req[1024];
        struct pollfd rp = { .fd = cfd, .events = POLLIN, .revents = 0 };
        if (poll(&rp, 1, 200) > 0) (void)recv(cfd, req, sizeof(req) - 1u, 0);
        atomic_fetch_add(&s->hits, 1);
        const char *rsp = (atomic_load(&s->mode) == 1)
            ? "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 42\r\nConnection: close\r\n\r\n"
              "{\"latitude\":31.2304,\"longitude\":121.4737}\n"
            : "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        (void)send_all(cfd, rsp, strlen(rsp));
        close(cfd);
    }
    return NULL;
}

/* P0-2: Idle (started==0) MUST have zero periodic EPO wakeups; active (started==1) MUST apply
 * exponential backoff capped >= 300s (300000ms). */
static void test_epo_idle_zero_wakeup_and_backoff_cap(const char *td, const char *bridge_bin) {
    /* 1. Direct exponential backoff & >=300s cap unit verification */
    TCHECK(dijun_nlp_compute_epo_backoff_ms(0, 10000u, 300000u) == 10000ULL, "EPO backoff streak=0 -> 10s");
    TCHECK(dijun_nlp_compute_epo_backoff_ms(1, 10000u, 300000u) == 20000ULL, "EPO backoff streak=1 -> 20s");
    TCHECK(dijun_nlp_compute_epo_backoff_ms(2, 10000u, 300000u) == 40000ULL, "EPO backoff streak=2 -> 40s");
    TCHECK(dijun_nlp_compute_epo_backoff_ms(3, 10000u, 300000u) == 80000ULL, "EPO backoff streak=3 -> 80s");
    TCHECK(dijun_nlp_compute_epo_backoff_ms(4, 10000u, 300000u) == 160000ULL, "EPO backoff streak=4 -> 160s");
    TCHECK(dijun_nlp_compute_epo_backoff_ms(5, 10000u, 300000u) == 300000ULL, "EPO backoff streak=5 -> 300s cap");
    TCHECK(dijun_nlp_compute_epo_backoff_ms(12, 10000u, 300000u) == 300000ULL, "EPO backoff streak=12 -> 300s cap");
    TCHECK(dijun_nlp_compute_epo_backoff_ms(20, 10000u, 30000u) >= 300000ULL, "EPO backoff enforces cap >= 300s");

    /* 2. E2E dijun_gnss_bridge idle zero wakeup + active exponential backoff */
    mock_http_srv_t hsrv;
    memset(&hsrv, 0, sizeof(hsrv));
    hsrv.lfd = listen_loopback_http(&hsrv.port);
    TCHECK(hsrv.lfd >= 0 && hsrv.port > 0, "listen loopback mock EPO HTTP server");
    if (hsrv.lfd < 0) return;
    atomic_store(&hsrv.mode, 0); /* 503 failure */
    pthread_t htid;
    TCHECK(pthread_create(&htid, NULL, mock_http_srv_thread, &hsrv) == 0, "start mock EPO HTTP server");

    char b_sock[128], sc_sock[128], cfg_p[160], status_p[160], log_p[160];
    char cache_p[160], wifi_p[160], cell_p[160], priv_p[160], epo_p[160];
    snprintf(b_sock, sizeof(b_sock), "%s/br_epo.sock", td);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc_epo.sock", td);
    snprintf(cfg_p, sizeof(cfg_p), "%s/cfg_epo.json", td);
    snprintf(status_p, sizeof(status_p), "%s/st_epo.status", td);
    snprintf(log_p, sizeof(log_p), "%s/log_epo.log", td);
    snprintf(cache_p, sizeof(cache_p), "%s/cache_epo.json", td);
    snprintf(wifi_p, sizeof(wifi_p), "%s/wifi_epo.txt", td);
    snprintf(cell_p, sizeof(cell_p), "%s/cell_epo.txt", td);
    snprintf(priv_p, sizeof(priv_p), "%s/priv_epo.conf", td);
    snprintf(epo_p, sizeof(epo_p), "%s/EPO_idle.DAT", td);
    (void)unlink(epo_p);
    TCHECK(write_str(wifi_p, "", 0644) == 0 && write_str(cell_p, "", 0644) == 0 &&
               write_str(priv_p, "offline_privacy_mode=0\n", 0644) == 0,
           "write EPO idle test fixtures");

    char jbuf[1536];
    snprintf(jbuf, sizeof(jbuf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"inject_agps_ref_loc\":true,"
             "\"nlp_fallback_delay_ms\":60000,\"nlp_emit_hw_location\":false,"
             "\"cache_path\":\"%s\",\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s\","
             "\"privacy_conf_path\":\"%s\",\"active_scan_enabled\":false,\"qepo_enabled\":true,"
             "\"qepo_primary_url\":\"http://127.0.0.1:%u/EPO.DAT\","
             "\"qepo_fallback_url\":\"http://127.0.0.1:%u/EPO.DAT\","
             "\"epo_output_path\":\"%s\",\"fallback_host\":\"\"}\n",
             cache_p, wifi_p, cell_p, priv_p, (unsigned)hsrv.port, (unsigned)hsrv.port, epo_p);
    TCHECK(write_str(cfg_p, jbuf, 0600) == 0, "write EPO idle nlp_config");

    int sc_lfd = listen_unix(sc_sock);
    TCHECK(sc_lfd >= 0, "listen mock sidecar (EPO idle)");
    pid_t pid = fork();
    TCHECK(pid >= 0, "fork bridge (EPO idle)");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", status_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_epo_dev", 1);
        setenv("DIJUN_GNSS_EPO_RETRY_MS", "150", 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--loc-engine-sock", "none",
              "--no-dnsproxyd",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    TCHECK(cfd >= 0, "connect bridge (EPO idle)");
    int sc_fd = -1;
    if (cfd >= 0) {
        TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "send CMD_ENABLE (idle)");
        struct pollfd sp = { .fd = sc_lfd, .events = POLLIN, .revents = 0 };
        if (poll(&sp, 1, 2000) > 0) sc_fd = accept(sc_lfd, NULL, NULL);
        /* Wait 850ms while idle (started==0); with base=150ms, old buggy code would fire 5+ retries.
         * Fixed code MUST do only the single ENABLE warmup probe and 0 periodic wakeups! */
        usleep(850000);
        int idle_hits = atomic_load(&hsrv.hits);
        TCHECK(idle_hits == 1, "P0-2 idle (started==0): exactly 1 ENABLE probe & 0 periodic EPO wakeups");

        /* Now START active tracking: exponential retries 150ms -> 300ms -> 600ms MUST run */
        TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "send CMD_START (active EPO backoff)");
        usleep(1200000);
        int active_hits = atomic_load(&hsrv.hits);
        TCHECK(active_hits >= idle_hits + 2, "P0-2 active (started==1): schedules exponential EPO retries");

        /* STOP returns to idle: zero further retries over 600ms */
        TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "send CMD_STOP (return to idle)");
        usleep(120000);
        int stop_hits = atomic_load(&hsrv.hits);
        usleep(600000);
        TCHECK(atomic_load(&hsrv.hits) == stop_hits, "P0-2 after CMD_STOP: zero periodic EPO wakeups");

        char lbuf[4096];
        ssize_t ln = read_file_text(log_p, lbuf, sizeof(lbuf));
        TCHECK(ln > 0 && strstr(lbuf, "started=0 backoff_ms=0") != NULL,
               "bridge log proves idle EPO scheduled backoff_ms=0");
        TCHECK(ln > 0 && strstr(lbuf, "started=1 backoff_ms=150") != NULL &&
                   strstr(lbuf, "started=1 backoff_ms=300") != NULL,
               "bridge log proves active EPO exponential backoff (150ms -> 300ms)");
    }

    if (sc_fd >= 0) close(sc_fd);
    if (cfd >= 0) close(cfd);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    close(sc_lfd);
    atomic_store(&hsrv.stop, 1);
    pthread_join(htid, NULL);
    close(hsrv.lfd);
}

/* P0-3: A fresh (<60s) non-AGPS-injectable IP cache in dijun_nlp_resolver MUST NOT short-circuit
 * querying dijun_location_engine for a real high-precision AGPS reference fix. */
static void test_ip_cache_does_not_skip_loc_engine_agps(const char *td, const char *bridge_bin) {
    mock_http_srv_t hsrv;
    memset(&hsrv, 0, sizeof(hsrv));
    hsrv.lfd = listen_loopback_http(&hsrv.port);
    TCHECK(hsrv.lfd >= 0 && hsrv.port > 0, "listen loopback mock IP server");
    if (hsrv.lfd < 0) return;
    atomic_store(&hsrv.mode, 1); /* 200 OK IP JSON -> populates 60s DIJUN_NLP_SRC_IP last_fix */
    pthread_t htid;
    TCHECK(pthread_create(&htid, NULL, mock_http_srv_thread, &hsrv) == 0, "start mock IP server");

    char b_sock[128], sc_sock[128], eng_sock[128], cfg_p[160], status_p[160], log_p[160];
    char cache_p[160], wifi_p[160], cell_p[160], priv_p[160], ready_p[160];
    snprintf(b_sock, sizeof(b_sock), "%s/br_ipcache.sock", td);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc_ipcache.sock", td);
    snprintf(eng_sock, sizeof(eng_sock), "%s/eng_ipcache.sock", td);
    snprintf(cfg_p, sizeof(cfg_p), "%s/cfg_ipcache.json", td);
    snprintf(status_p, sizeof(status_p), "%s/st_ipcache.status", td);
    snprintf(log_p, sizeof(log_p), "%s/log_ipcache.log", td);
    snprintf(cache_p, sizeof(cache_p), "%s/cache_ipcache.json", td);
    snprintf(wifi_p, sizeof(wifi_p), "%s/wifi_ipcache.txt", td);
    snprintf(cell_p, sizeof(cell_p), "%s/cell_ipcache.txt", td);
    snprintf(priv_p, sizeof(priv_p), "%s/priv_ipcache.conf", td);
    snprintf(ready_p, sizeof(ready_p), "%s/sap_ready_ipcache.txt", td);
    TCHECK(write_str(wifi_p, "", 0644) == 0 && write_str(cell_p, "", 0644) == 0 &&
               write_str(priv_p, "offline_privacy_mode=0\n", 0644) == 0 &&
               write_str(ready_p, "ready=1\n", 0644) == 0,
           "write ipcache fixtures");
    MockAgnssPty apty;
    TCHECK(mock_agnss_pty_open(&apty) == 0, "open mock AGNSS PTY (ipcache)");

    char jbuf[1400];
    snprintf(jbuf, sizeof(jbuf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":true,\"inject_agps_ref_loc\":true,"
             "\"nlp_fallback_delay_ms\":60000,\"nlp_emit_hw_location\":false,"
             "\"cache_path\":\"%s\",\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s\","
             "\"privacy_conf_path\":\"%s\",\"active_scan_enabled\":false,\"qepo_enabled\":false,"
             "\"fallback_scheme\":\"http\",\"fallback_host\":\"127.0.0.1\","
             "\"fallback_port\":%u,\"fallback_path\":\"/ip\"}\n",
             cache_p, wifi_p, cell_p, priv_p, (unsigned)hsrv.port);
    TCHECK(write_str(cfg_p, jbuf, 0600) == 0, "write ipcache nlp_config");

    int sc_lfd = listen_unix(sc_sock);
    int eng_lfd = listen_unix(eng_sock);
    TCHECK(sc_lfd >= 0 && eng_lfd >= 0, "listen sidecar & loc_engine (ipcache)");
    if (sc_lfd < 0 || eng_lfd < 0) {
        atomic_store(&hsrv.stop, 1);
        pthread_join(htid, NULL);
        close(hsrv.lfd);
        return;
    }

    mock_loc_eng_t meng;
    memset(&meng, 0, sizeof(meng));
    meng.lfd = eng_lfd;
    atomic_store(&meng.return_fail, 1); /* Phase 1 (ENABLE): fail engine -> resolver caches 60s IP fix */
    pthread_mutex_init(&meng.mu, NULL);
    pthread_t eng_tid;
    TCHECK(pthread_create(&eng_tid, NULL, mock_loc_eng_thread, &meng) == 0, "start mock loc_engine (ipcache)");

    pid_t pid = fork();
    TCHECK(pid >= 0, "fork bridge (ipcache)");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", status_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_ipcache_dev", 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", apty.slave_path, 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--loc-engine-sock", eng_sock,
              "--no-dnsproxyd",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    TCHECK(cfd >= 0, "connect bridge (ipcache)");
    int sc_fd = -1;
    if (cfd >= 0) {
        TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "send CMD_ENABLE (seed 60s IP cache)");
        struct pollfd sp = { .fd = sc_lfd, .events = POLLIN, .revents = 0 };
        if (poll(&sp, 1, 2000) > 0) sc_fd = accept(sc_lfd, NULL, NULL);
        TCHECK(mock_agnss_send_agps_ready(&apty) == 0, "mock AGNSS agpsReady acknowledged (ipcache)");
        /* Wait until mock IP server served ENABLE warmup -> 60s DIJUN_NLP_SRC_IP cache is hot! */
        uint64_t dl = mono_ms() + 1500ULL;
        while (mono_ms() < dl && atomic_load(&hsrv.hits) == 0) usleep(25000);
        usleep(120000);
        TCHECK(atomic_load(&hsrv.hits) >= 1, "ENABLE warmup populated 60s DIJUN_NLP_SRC_IP cache");
        int eng_reqs_before = atomic_load(&meng.loc_req_cnt);

        /* Phase 2 (<1s later, well inside 60s IP cache TTL!): engine recovers with real 22m gd fix.
         * CMD_START MUST bypass the non-injectable IP cache and query location_engine -> inject AGPS! */
        atomic_store(&meng.return_fail, 0);
        atomic_store(&meng.return_ip_only, 0);
        TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "send CMD_START with hot 60s IP cache");

        int got_agps_inj = 0;
        DijunGnssWireAgpsLoc got_agps;
        memset(&got_agps, 0, sizeof(got_agps));
        uint8_t buf[2048];
        DijunGnssFrameHdr hdr;
        uint64_t wdl = mono_ms() + 1500ULL;
        while (mono_ms() < wdl && !got_agps_inj) {
            struct pollfd pf = { .fd = sc_fd, .events = POLLIN, .revents = 0 };
            if (sc_fd < 0 || poll(&pf, 1, 50) <= 0) continue;
            if (recv_wire(sc_fd, &hdr, buf, sizeof(buf), 200) == 1 &&
                hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION &&
                hdr.payload_len == sizeof(got_agps)) {
                memcpy(&got_agps, buf, sizeof(got_agps));
                got_agps_inj = 1;
            }
        }
        TCHECK(atomic_load(&meng.loc_req_cnt) > eng_reqs_before,
               "P0-3: hot 60s IP cache did NOT short-circuit querying location_engine");
        TCHECK(got_agps_inj == 1 && fabs(got_agps.latitude - 39.9042) < 1e-4 &&
                   got_agps.accuracy_m >= 120.0f && got_agps.accuracy_m <= 1000.0f,
               "P0-3: bridge injected high-precision non-IP AGPS clamped to [120,1000]m");
    }

    if (sc_fd >= 0) close(sc_fd);
    if (cfd >= 0) close(cfd);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    mock_agnss_pty_close(&apty);
    atomic_store(&meng.stop, 1);
    pthread_join(eng_tid, NULL);
    close(sc_lfd);
    close(eng_lfd);
    pthread_mutex_destroy(&meng.mu);
    atomic_store(&hsrv.stop, 1);
    pthread_join(htid, NULL);
    close(hsrv.lfd);
}

typedef struct {
    char       sock_path[128];
    int        listen_delay_ms;
    int        resp_delay_ms;
    atomic_int served;
} delayed_eng_srv_t;

static void *delayed_eng_srv_thread(void *arg) {
    delayed_eng_srv_t *s = (delayed_eng_srv_t *)arg;
    if (s->listen_delay_ms > 0) usleep((useconds_t)(s->listen_delay_ms * 1000));
    int lfd = listen_unix(s->sock_path);
    if (lfd < 0) return NULL;
    struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, 4000) > 0) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd >= 0) {
            uint8_t hdr[4];
            if (recv_exact_to(cfd, hdr, 4u, 500) == 1) {
                uint32_t len = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
                               ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
                char req[1024];
                if (len > 0u && len < sizeof(req) && recv_exact_to(cfd, req, len, 500) == 1) {
                    if (s->resp_delay_ms > 0) usleep((useconds_t)(s->resp_delay_ms * 1000));
                    const char *rsp =
                        "{\"ok\":true,\"result\":{\"latitude\":39.9042,\"longitude\":116.4074,"
                        "\"altitude\":48.0,\"accuracy\":24.0,\"timeStamp\":1797500000000,"
                        "\"additionMap\":{\"provider\":\"tx\",\"source\":\"4\"}}}";
                    uint32_t rl = (uint32_t)strlen(rsp);
                    uint8_t rhdr[4] = {
                        (uint8_t)(rl & 0xFFu), (uint8_t)((rl >> 8) & 0xFFu),
                        (uint8_t)((rl >> 16) & 0xFFu), (uint8_t)((rl >> 24) & 0xFFu)
                    };
                    (void)send_all(cfd, rhdr, 4u);
                    (void)send_all(cfd, rsp, rl);
                    atomic_store(&s->served, 1);
                }
            }
            close(cfd);
        }
    }
    close(lfd);
    (void)unlink(s->sock_path);
    return NULL;
}

/* P1-7: (a) CMD_START clears stale gga_sv_used across sessions so low-SV Session 2 never falsely
 * declares hw_locked_sv4; (b) location_engine IPC retries connect (0/50/100ms) and tolerates
 * >2.5s multi-provider failover response (5000ms timeout >= 4s). */
static void test_start_clears_stale_gga_sv_and_ipc_retry_timeout(const char *td, const char *bridge_bin) {
    char b_sock[128], sc_sock[128], eng_sock[128], cfg_p[160], status_p[160], log_p[160];
    char cache_p[160], wifi_p[160], cell_p[160], priv_p[160], ready_p[160];
    snprintf(b_sock, sizeof(b_sock), "%s/br_p17.sock", td);
    snprintf(sc_sock, sizeof(sc_sock), "%s/sc_p17.sock", td);
    snprintf(eng_sock, sizeof(eng_sock), "%s/eng_p17.sock", td);
    snprintf(cfg_p, sizeof(cfg_p), "%s/cfg_p17.json", td);
    snprintf(status_p, sizeof(status_p), "%s/st_p17.status", td);
    snprintf(log_p, sizeof(log_p), "%s/log_p17.log", td);
    snprintf(cache_p, sizeof(cache_p), "%s/cache_p17.json", td);
    snprintf(wifi_p, sizeof(wifi_p), "%s/wifi_p17.txt", td);
    snprintf(cell_p, sizeof(cell_p), "%s/cell_p17.txt", td);
    snprintf(priv_p, sizeof(priv_p), "%s/priv_p17.conf", td);
    snprintf(ready_p, sizeof(ready_p), "%s/sap_ready_p17.txt", td);
    (void)unlink(eng_sock); /* Intentionally NOT listening yet to force IPC connect retry! */

    TCHECK(write_str(wifi_p, "", 0644) == 0 && write_str(cell_p, "", 0644) == 0 &&
               write_str(priv_p, "offline_privacy_mode=0\n", 0644) == 0 &&
               write_str(ready_p, "ready=1\n", 0644) == 0,
           "write p17 fixtures");
    MockAgnssPty apty;
    TCHECK(mock_agnss_pty_open(&apty) == 0, "open mock AGNSS PTY (p17)");

    char jbuf[1200];
    snprintf(jbuf, sizeof(jbuf),
             "{\"enabled\":true,\"offline_privacy_mode\":false,\"allow_container_assist\":false,"
             "\"allow_public_api\":false,\"inject_agps_ref_loc\":true,"
             "\"nlp_fallback_delay_ms\":60000,\"nlp_emit_hw_location\":false,"
             "\"cache_path\":\"%s\",\"wifi_scan_path\":\"%s\",\"cell_info_path\":\"%s\","
             "\"privacy_conf_path\":\"%s\",\"active_scan_enabled\":false,\"qepo_enabled\":false,"
             "\"fallback_host\":\"\"}\n",
             cache_p, wifi_p, cell_p, priv_p);
    TCHECK(write_str(cfg_p, jbuf, 0600) == 0, "write p17 nlp_config");

    int sc_lfd = listen_unix(sc_sock);
    TCHECK(sc_lfd >= 0, "listen mock sidecar (p17)");
    if (sc_lfd < 0) return;

    pid_t pid = fork();
    TCHECK(pid >= 0, "fork bridge (p17)");
    if (pid == 0) {
        setenv("DIJUN_GNSS_STATUS_MIRROR", status_p, 1);
        setenv("DIJUN_GNSS_BRIDGE_LOG", log_p, 1);
        setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);
        setenv("DIJUN_GNSS_DEV_NODE", "/nonexistent_p17_dev", 1);
        setenv("DIJUN_GNSS_USE_NATIVE_AGNSS", "1", 1);
        setenv("DIJUN_GNSS_AGNSS_DEV", apty.slave_path, 1);
        setenv("DIJUN_GNSS_SAP_READY_PATH", ready_p, 1);
        execl(bridge_bin, bridge_bin,
              "--socket", b_sock,
              "--sidecar-sock", sc_sock,
              "--loc-engine-sock", eng_sock,
              "--no-dnsproxyd",
              "--nlp-config", cfg_p,
              "--allow-self-uid",
              (char *)NULL);
        _exit(127);
    }

    int cfd = connect_unix_retry(b_sock, 80);
    TCHECK(cfd >= 0, "connect bridge (p17)");
    int sc_fd = -1;
    if (cfd >= 0) {
        TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_ENABLE, NULL, 0u) == 0, "send CMD_ENABLE (p17)");
        struct pollfd sp = { .fd = sc_lfd, .events = POLLIN, .revents = 0 };
        if (poll(&sp, 1, 2000) > 0) sc_fd = accept(sc_lfd, NULL, NULL);
        TCHECK(mock_agnss_send_agps_ready(&apty) == 0, "mock AGNSS agpsReady acknowledged (p17)");
        usleep(180000); /* Let ENABLE nlp probe finish against nonexistent eng_sock */

        /* Part A: Session 1 gets outdoor SV + $GNGGA sv_used=12, then STOP -> immediate Session 2 START */
        TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "send CMD_START session 1 (p17)");
        usleep(180000);
        send_sv_status(sc_fd, 12u, 12u);
        usleep(40000);
        const char *gga = "$GNGGA,123519,3954.2520,N,11624.4440,E,1,12,0.8,51.2,M,0.0,M,,*56\r\n";
        uint8_t npkt[sizeof(DijunGnssWireNmeaHdr) + 128u];
        DijunGnssWireNmeaHdr nh = { .timestamp_ms = rt_ms(), .length = (uint32_t)strlen(gga), .reserved = 0u };
        memcpy(npkt, &nh, sizeof(nh));
        memcpy(npkt + sizeof(nh), gga, nh.length);
        TCHECK(send_wire(sc_fd, DIJUN_GNSS_EVT_NMEA, npkt, (uint32_t)(sizeof(nh) + nh.length)) == 0,
               "send Session 1 $GNGGA sv_used=12");
        usleep(120000);

        char sbuf[1536];
        ssize_t sn = read_file_text(status_p, sbuf, sizeof(sbuf));
        TCHECK(sn > 0 && strstr(sbuf, "gga_sv_used=12") != NULL &&
                   strstr(sbuf, "handoff_state=hw_locked_sv4") != NULL,
               "Session 1 locked with gga_sv_used=12 and hw_locked_sv4");

        TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_STOP, NULL, 0u) == 0, "send CMD_STOP session 1");
        usleep(100000);

        /* Part B + Session 2: launch delayed mock location_engine (listens after 40ms -> tests
         * IPC retry; responds after 2700ms -> >old 2500ms timeout, proves >=4s timeout!) */
        delayed_eng_srv_t dsrv;
        memset(&dsrv, 0, sizeof(dsrv));
        snprintf(dsrv.sock_path, sizeof(dsrv.sock_path), "%s", eng_sock);
        dsrv.listen_delay_ms = 40;
        dsrv.resp_delay_ms = 2700;
        pthread_t dtid;
        TCHECK(pthread_create(&dtid, NULL, delayed_eng_srv_thread, &dsrv) == 0,
               "start delayed location_engine server");

        TCHECK(send_wire(cfd, DIJUN_GNSS_CMD_START, NULL, 0u) == 0, "send CMD_START session 2");
        /* Immediately feed low SV (sv_used=2) inside 3s of Session 1's GGA */
        usleep(80000);
        send_sv_status(sc_fd, 5u, 2u);
        DijunGnssWireLocation low_loc;
        memset(&low_loc, 0, sizeof(low_loc));
        low_loc.field_flags = OHOS_LOC_LAT_LON_VALID | OHOS_LOC_H_ACC_VALID;
        low_loc.latitude = 39.9042;
        low_loc.longitude = 116.4074;
        low_loc.horizontal_accuracy = 18.0f;
        TCHECK(send_wire(sc_fd, DIJUN_GNSS_EVT_LOCATION, &low_loc, sizeof(low_loc)) == 0,
               "send Session 2 low-SV EVT_LOCATION");
        usleep(120000);

        sn = read_file_text(status_p, sbuf, sizeof(sbuf));
        TCHECK(sn > 0 && strstr(sbuf, "gga_sv_used=0") != NULL &&
                   strstr(sbuf, "hw_sv_used=2") != NULL &&
                   strstr(sbuf, "handoff_state=hw_tracking_low_sv") != NULL &&
                   strstr(sbuf, "hw_handoff_cnt=1") != NULL,
               "P1-7: Session 2 CMD_START cleared stale gga_sv_used=12 (no false hw_locked_sv4)");

        /* Wait for the 2700ms delayed location_engine response to arrive and inject AGPS! */
        int got_delayed_agps = 0;
        uint8_t buf[2048];
        DijunGnssFrameHdr hdr;
        uint64_t wdl = mono_ms() + 4200ULL;
        while (mono_ms() < wdl && !got_delayed_agps) {
            struct pollfd pf = { .fd = sc_fd, .events = POLLIN, .revents = 0 };
            if (poll(&pf, 1, 50) <= 0) continue;
            if (recv_wire(sc_fd, &hdr, buf, sizeof(buf), 200) == 1 &&
                hdr.msg_type == DIJUN_GNSS_CMD_INJECT_LOCATION &&
                hdr.payload_len == sizeof(DijunGnssWireAgpsLoc)) {
                got_delayed_agps = 1;
            }
        }
        pthread_join(dtid, NULL);
        TCHECK(atomic_load(&dsrv.served) == 1 && got_delayed_agps == 1,
               "P1-7: bridge IPC retried delayed bind and tolerated 2700ms (>2.5s) failover reply");
    }

    if (sc_fd >= 0) close(sc_fd);
    if (cfd >= 0) close(cfd);
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    mock_agnss_pty_close(&apty);
    close(sc_lfd);
}

int main(int argc, char **argv) {
    if (argc < 2 || !argv[1][0]) {
        fprintf(stderr, "Usage: %s <host_dijun_gnss_bridge_bin>\n", argv[0]);
        return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    int fd0 = count_open_fds();

    const char *base = getenv("DIJUN_TEST_TMP");
    if (!base || !base[0]) base = ".build_tmp";
    char td[128];
    snprintf(td, sizeof(td), "%s/b29_t2_gnss_%d", base, (int)getpid());
    (void)mkdir(base, 0700);
    if (mkdir(td, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "mkdir %s failed: %s\n", td, strerror(errno));
        return 1;
    }

    test_epo_bypass_and_privacy_gate(td);
    test_e2e_agps_inject_and_sv4_handoff(td, argv[1], 0);
    test_e2e_agps_inject_and_sv4_handoff(td, argv[1], 1);
    test_e2e_offline_degrade_and_hw_recovery(td, argv[1]);
    test_epo_idle_zero_wakeup_and_backoff_cap(td, argv[1]);
    test_ip_cache_does_not_skip_loc_engine_agps(td, argv[1]);
    test_start_clears_stale_gga_sv_and_ipc_retry_timeout(td, argv[1]);

    int fd1 = count_open_fds();
    TCHECK(fd0 >= 0 && fd1 == fd0, "test process fd_delta == 0");

    int pass = atomic_load(&g_pass);
    int fail = atomic_load(&g_fail);
    printf("test_b000029_t2_agps_epo_handoff: pass=%d fail=%d\n", pass, fail);
    return (fail == 0) ? 0 : 1;
}
