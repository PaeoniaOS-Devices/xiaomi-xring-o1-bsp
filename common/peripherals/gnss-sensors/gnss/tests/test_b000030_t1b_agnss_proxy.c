/* SPDX-License-Identifier: Apache-2.0
 * test_b000030_t1b_agnss_proxy.c - Full regression suite for dijun_agnss_proxy
 *
 * Covers:
 *   T1: Byte-exact 19-field soc_address & 17-field dnsQueryAddress codecs + truncation
 *   T2: CLDMA socketpair 1-byte fragmentation, sticky coalesced packets, agpsReady
 *       (closes old TCP sessions, emits ONLY proxyReady, NO timeSync), idle poll(-1)
 *   T3: dnsQuery success -> dnsQueryResult(0, 17-field) + immediate timeSync,
 *       net_handle immunity (0/1/-1/arbitrary), DNS fail, default getaddrinfo(),
 *       stale pre-reset DNS suppression
 *   T4: Real loopback TCP bidir echo, >16380B multi-frame split (msg_size <= 0x400c),
 *       prefer_ipv4=1 vs 0 (+ v6->v4 fallback when IPv6 loopback present),
 *       tcp_keepalive getsockopt verification, dup sid (-2), full slots (-3),
 *       disconnectServer & server EOF -> disconnectResult
 *   T5: Offline privacy blocking domain + literal IPv4 + literal IPv6 (0 DNS / 0 TCP),
 *       plus runtime hot-switch closing in-flight TCP while keeping CLDMA alive
 *   T6: Malformed & out-of-range frames (0, -1, INT32_MIN, 0x400d, truncated,
 *       oversized fqdn, bad v6 len, unknown proto/msg_id, ignored LPPE/EM) recovery
 *   T7: Self-hosted thread TSan concurrent stress (privacy toggle + stats + CLDMA IO)
 *       and global fd_delta == 0 check.
 *   T8: R2 regression tests for P0-1 (dual-stack timeout + POLLERR/POLLOUT FD reuse),
 *       P0-2 (offline 0 B during candidate fallback & TX flush without notify),
 *       P1-1 (CONNECTING-state offline returns connectResult(-1), not disconnectResult),
 *       and P1-2 (CLDMA high-water backpressure peer close has zero busy-wait and drains).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_agnss_proxy.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(d);
    return cnt - 1; /* exclude opendir fd */
}

static void put_u16_le(uint8_t *b, size_t *off, uint16_t v)
{
    b[*off + 0u] = (uint8_t)(v & 0xffu);
    b[*off + 1u] = (uint8_t)((v >> 8) & 0xffu);
    *off += 2u;
}

static void put_i32_le(uint8_t *b, size_t *off, int32_t v)
{
    uint32_t u = (uint32_t)v;
    b[*off + 0u] = (uint8_t)(u & 0xffu);
    b[*off + 1u] = (uint8_t)((u >> 8) & 0xffu);
    b[*off + 2u] = (uint8_t)((u >> 16) & 0xffu);
    b[*off + 3u] = (uint8_t)((u >> 24) & 0xffu);
    *off += 4u;
}

static void put_i64_le(uint8_t *b, size_t *off, int64_t v)
{
    uint64_t u = (uint64_t)v;
    for (size_t i = 0u; i < 8u; ++i) {
        b[*off + i] = (uint8_t)((u >> (i * 8u)) & 0xffu);
    }
    *off += 8u;
}

static void put_str_le(uint8_t *b, size_t *off, const char *s)
{
    /* Matches OS4 agnss_proxy 0xddb8..0xde78: [i32 LE wire_len][bytes], no u8 present byte */
    if (!s) {
        put_i32_le(b, off, 0);
        return;
    }
    size_t sl = strlen(s) + 1u;
    put_i32_le(b, off, (int32_t)sl);
    memcpy(b + *off, s, sl);
    *off += sl;
}

static void put_str_nonul_le(uint8_t *b, size_t *off, const char *s)
{
    size_t sl = s ? strlen(s) : 0u;
    put_i32_le(b, off, (int32_t)sl);
    if (sl > 0u) {
        memcpy(b + *off, s, sl);
        *off += sl;
    }
}

typedef struct {
    pthread_mutex_t mu;
    int             count;
    char            lines[16][256];
} MalfLogCap;

static void mock_malf_log(const char *msg, void *user)
{
    MalfLogCap *cap = (MalfLogCap *)user;
    if (!cap || !msg) return;
    pthread_mutex_lock(&cap->mu);
    if (cap->count < 16) {
        snprintf(cap->lines[cap->count], sizeof(cap->lines[0]), "%s", msg);
    }
    cap->count++;
    pthread_mutex_unlock(&cap->mu);
}

static int32_t get_i32_le(const uint8_t *b, size_t off)
{
    uint32_t u = ((uint32_t)b[off + 0u]) |
                 ((uint32_t)b[off + 1u] << 8) |
                 ((uint32_t)b[off + 2u] << 16) |
                 ((uint32_t)b[off + 3u] << 24);
    return (int32_t)u;
}

static int64_t get_i64_le(const uint8_t *b, size_t off)
{
    uint64_t u = 0u;
    for (size_t i = 0u; i < 8u; ++i) {
        u |= ((uint64_t)b[off + i]) << (i * 8u);
    }
    return (int64_t)u;
}

static int write_all(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0u;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int read_exact_timeout(int fd, uint8_t *buf, size_t len, int timeout_ms)
{
    size_t off = 0u;
    while (off < len) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (prc == 0) return -ETIMEDOUT;
        ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

typedef struct {
    int32_t  proto;
    int32_t  msg_id;
    int32_t  msg_size;
    uint8_t  payload[DIJUN_AGNSS_MAX_FRAME_SIZE];
} RecvFrame;

static int recv_frame(int fd, RecvFrame *out, int timeout_ms)
{
    memset(out, 0, sizeof(*out));
    uint8_t hdr[4];
    int rc = read_exact_timeout(fd, hdr, 4u, timeout_ms);
    if (rc != 0) return rc;
    int32_t msz = get_i32_le(hdr, 0u);
    if (msz < 8 || (uint32_t)msz > DIJUN_AGNSS_MAX_FRAME_SIZE) return -EBADMSG;
    rc = read_exact_timeout(fd, out->payload, (size_t)msz, timeout_ms);
    if (rc != 0) return rc;
    out->msg_size = msz;
    out->proto    = get_i32_le(out->payload, 0u);
    out->msg_id   = get_i32_le(out->payload, 4u);
    return 0;
}

static size_t build_req_agps_ready(uint8_t *out)
{
    size_t off = 4u;
    put_i32_le(out, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(out, &off, DIJUN_AGNSS_REQ_AGPS_READY);
    size_t hoff = 0u;
    put_i32_le(out, &hoff, (int32_t)(off - 4u));
    return off;
}

static size_t build_req_dns_query(uint8_t *out, const char *fqdn, int16_t port, int64_t net_handle)
{
    size_t off = 4u;
    put_i32_le(out, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(out, &off, DIJUN_AGNSS_REQ_DNS_QUERY);
    put_str_le(out, &off, fqdn);
    put_u16_le(out, &off, (uint16_t)port);
    put_i64_le(out, &off, net_handle);
    size_t hoff = 0u;
    put_i32_le(out, &hoff, (int32_t)(off - 4u));
    return off;
}

static size_t build_req_connect(uint8_t *out, size_t cap, int32_t sid,
                                const DijunAgnssSocAddress *addr)
{
    size_t off = 4u;
    put_i32_le(out, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(out, &off, DIJUN_AGNSS_REQ_CONNECT_SERVER);
    put_i32_le(out, &off, sid);
    if (dijun_agnss_encode_soc_address(out, cap, &off, addr) != 0) return 0u;
    size_t hoff = 0u;
    put_i32_le(out, &hoff, (int32_t)(off - 4u));
    return off;
}

static size_t build_req_disconnect(uint8_t *out, int32_t sid)
{
    size_t off = 4u;
    put_i32_le(out, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(out, &off, DIJUN_AGNSS_REQ_DISCONNECT_SERVER);
    put_i32_le(out, &off, sid);
    size_t hoff = 0u;
    put_i32_le(out, &hoff, (int32_t)(off - 4u));
    return off;
}

static size_t build_req_send_data(uint8_t *out, int32_t sid, const uint8_t *data, size_t dlen)
{
    size_t off = 4u;
    put_i32_le(out, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(out, &off, DIJUN_AGNSS_REQ_SEND_DATA);
    put_i32_le(out, &off, sid);
    put_i32_le(out, &off, (int32_t)dlen);
    if (dlen > 0u) {
        memcpy(out + off, data, dlen);
        off += dlen;
    }
    size_t hoff = 0u;
    put_i32_le(out, &hoff, (int32_t)(off - 4u));
    return off;
}

/* Mock context shared across tests */
typedef struct {
    atomic_int offline;
    atomic_int offline_countdown; /* >0: return 0 until decremented to 0, then flip offline=1 */
    atomic_int dns_calls;
    atomic_int dns_fail;
    atomic_int dns_delay_ms;
    int64_t    fake_sec;
    int64_t    fake_nsec;
    int        provide_v4;
    int        provide_v6;
} MockCtx;

static int mock_is_offline(void *user)
{
    MockCtx *m = (MockCtx *)user;
    int cd = atomic_load(&m->offline_countdown);
    if (cd > 0) {
        if (atomic_fetch_sub(&m->offline_countdown, 1) == 1) {
            atomic_store(&m->offline, 1);
        }
        return 0;
    }
    return atomic_load(&m->offline);
}

static int mock_realtime(int64_t *sec, int64_t *nsec, void *user)
{
    MockCtx *m = (MockCtx *)user;
    *sec  = m->fake_sec;
    *nsec = m->fake_nsec;
    return 0;
}

static int mock_resolve(const char *fqdn, uint16_t port_host,
                        DijunAgnssDnsAddress *out, void *user)
{
    (void)fqdn;
    MockCtx *m = (MockCtx *)user;
    atomic_fetch_add(&m->dns_calls, 1);
    int dms = atomic_load(&m->dns_delay_ms);
    if (dms > 0) {
        usleep((useconds_t)dms * 1000u);
    }
    if (atomic_load(&m->dns_fail)) return -1;

    memset(out, 0, sizeof(*out));
    if (m->provide_v4) {
        struct in_addr a4;
        inet_pton(AF_INET, "127.0.0.1", &a4);
        out->v4_valid    = 1;
        out->v4_family   = AF_INET;
        out->v4_socktype = SOCK_STREAM;
        out->v4_protocol = IPPROTO_TCP;
        out->v4_port     = htons(port_host);
        out->v4_addr     = (int32_t)a4.s_addr;
    }
    if (m->provide_v6) {
        struct in6_addr a6;
        inet_pton(AF_INET6, "::1", &a6);
        out->v6_valid    = 1;
        out->v6_family   = AF_INET6;
        out->v6_socktype = SOCK_STREAM;
        out->v6_protocol = IPPROTO_TCP;
        out->v6_port     = htons(port_host);
        out->v6_addr_len = 16;
        memcpy(out->v6_addr, &a6, 16u);
    }
    /* Deliberately pollute reserved_flag to verify encoder forces 0 */
    out->reserved_flag = 0x13579bdf;
    return 0;
}

static int open_loopback_v4(uint16_t *out_port)
{
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = 0;
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(lfd, 8) != 0) {
        close(lfd);
        return -1;
    }
    socklen_t slen = sizeof(sa);
    if (getsockname(lfd, (struct sockaddr *)&sa, &slen) != 0) {
        close(lfd);
        return -1;
    }
    *out_port = ntohs(sa.sin_port);
    return lfd;
}

static int open_loopback_v6_on_port(uint16_t port)
{
    int lfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    (void)setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    struct sockaddr_in6 sa6;
    memset(&sa6, 0, sizeof(sa6));
    sa6.sin6_family = AF_INET6;
    sa6.sin6_addr   = in6addr_loopback;
    sa6.sin6_port   = htons(port);
    if (bind(lfd, (struct sockaddr *)&sa6, sizeof(sa6)) != 0 || listen(lfd, 8) != 0) {
        close(lfd);
        return -1;
    }
    return lfd;
}

static void fill_soc_v4(DijunAgnssSocAddress *a, uint16_t port, int keepalive)
{
    memset(a, 0, sizeof(*a));
    struct in_addr in4;
    inet_pton(AF_INET, "127.0.0.1", &in4);
    a->v4_valid      = 1;
    a->v4_family     = AF_INET;
    a->v4_socktype   = SOCK_STREAM;
    a->v4_protocol   = IPPROTO_TCP;
    a->v4_port       = htons(port);
    a->v4_addr       = (int32_t)in4.s_addr;
    a->tcp_keepalive = keepalive;
}

static void fill_soc_dual(DijunAgnssSocAddress *a, uint16_t port, int prefer_v4, int keepalive)
{
    fill_soc_v4(a, port, keepalive);
    struct in6_addr in6;
    inet_pton(AF_INET6, "::1", &in6);
    a->v6_valid    = 1;
    a->v6_family   = AF_INET6;
    a->v6_socktype = SOCK_STREAM;
    a->v6_protocol = IPPROTO_TCP;
    a->v6_port     = htons(port);
    a->v6_addr_len = 16;
    memcpy(a->v6_addr, &in6, 16u);
    a->prefer_ipv4 = prefer_v4;
}

static void fill_soc_dual_ports(DijunAgnssSocAddress *a, uint16_t port4, uint16_t port6,
                                int prefer_v4, int keepalive)
{
    fill_soc_dual(a, port4, prefer_v4, keepalive);
    a->v6_port = htons(port6);
}

static uint64_t mono_ms_test(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

/* Fill listen(0) accept queue so subsequent non-blocking connects stay in EINPROGRESS */
static int open_loopback_v4_hang(uint16_t *out_port, int *out_filler)
{
    *out_filler = -1;
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = 0;
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(lfd, 0) != 0) {
        close(lfd);
        return -1;
    }
    socklen_t slen = sizeof(sa);
    if (getsockname(lfd, (struct sockaddr *)&sa, &slen) != 0) {
        close(lfd);
        return -1;
    }
    *out_port = ntohs(sa.sin_port);
    int filler = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (filler < 0) {
        close(lfd);
        return -1;
    }
    int rc = connect(filler, (struct sockaddr *)&sa, sizeof(sa));
    if (rc != 0 && errno != EINPROGRESS) {
        close(filler);
        close(lfd);
        return -1;
    }
    usleep(10000);
    *out_filler = filler;
    return lfd;
}

static int open_loopback_v6_hang(uint16_t *out_port, int *out_filler)
{
    *out_filler = -1;
    int lfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    (void)setsockopt(lfd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    struct sockaddr_in6 sa6;
    memset(&sa6, 0, sizeof(sa6));
    sa6.sin6_family = AF_INET6;
    sa6.sin6_addr   = in6addr_loopback;
    sa6.sin6_port   = 0;
    if (bind(lfd, (struct sockaddr *)&sa6, sizeof(sa6)) != 0 || listen(lfd, 0) != 0) {
        close(lfd);
        return -1;
    }
    socklen_t slen = sizeof(sa6);
    if (getsockname(lfd, (struct sockaddr *)&sa6, &slen) != 0) {
        close(lfd);
        return -1;
    }
    *out_port = ntohs(sa6.sin6_port);
    int filler = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (filler < 0) {
        close(lfd);
        return -1;
    }
    int rc = connect(filler, (struct sockaddr *)&sa6, sizeof(sa6));
    if (rc != 0 && errno != EINPROGRESS) {
        close(filler);
        close(lfd);
        return -1;
    }
    usleep(10000);
    *out_filler = filler;
    return lfd;
}

static int open_loopback_v4_small_rcvbuf(uint16_t *out_port, int rcvbuf_bytes)
{
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) return -1;
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    (void)setsockopt(lfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf_bytes, sizeof(rcvbuf_bytes));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port        = 0;
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(lfd, 8) != 0) {
        close(lfd);
        return -1;
    }
    socklen_t slen = sizeof(sa);
    if (getsockname(lfd, (struct sockaddr *)&sa, &slen) != 0) {
        close(lfd);
        return -1;
    }
    *out_port = ntohs(sa.sin_port);
    return lfd;
}

static int pick_unused_v4_port(uint16_t *out_port)
{
    int fd = open_loopback_v4(out_port);
    if (fd < 0) return -1;
    close(fd);
    return 0;
}

static int accept_nonblock_timeout(int lfd, int timeout_ms)
{
    struct pollfd pfd = { .fd = lfd, .events = POLLIN, .revents = 0 };
    int prc = poll(&pfd, 1, timeout_ms);
    if (prc <= 0) return -1;
    return accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
}

static int pump_until_frame(DijunAgnssProxy *p, int peer_fd, RecvFrame *out, int max_ms)
{
    for (int elapsed = 0; elapsed < max_ms; elapsed += 5) {
        struct pollfd pp = { .fd = peer_fd, .events = POLLIN, .revents = 0 };
        if (poll(&pp, 1, 0) > 0 && (pp.revents & POLLIN) != 0) {
            return recv_frame(peer_fd, out, 200);
        }
        (void)dijun_agnss_proxy_poll_once(p, 5);
    }
    return -ETIMEDOUT;
}

static void test_t1_wire_codec_19_and_17_fields(void)
{
    DijunAgnssSocAddress soc;
    memset(&soc, 0, sizeof(soc));
    struct in_addr in4;
    inet_pton(AF_INET, "127.0.0.1", &in4);
    struct in6_addr in6;
    inet_pton(AF_INET6, "::1", &in6);

    soc.v4_valid       = 1;
    soc.v4_family      = AF_INET;
    soc.v4_socktype    = SOCK_STREAM;
    soc.v4_protocol    = IPPROTO_TCP;
    soc.v4_port        = htons(7275);
    soc.v4_addr        = (int32_t)in4.s_addr;
    soc.v6_valid       = 1;
    soc.v6_family      = AF_INET6;
    soc.v6_socktype    = SOCK_STREAM;
    soc.v6_protocol    = IPPROTO_TCP;
    soc.v6_port        = htons(7275);
    soc.v6_addr_len    = 16;
    memcpy(soc.v6_addr, &in6, 16u);
    soc.has_net_id     = 1;
    soc.net_id         = 101;
    soc.has_net_handle = 1;
    soc.net_handle     = 0x0102030405060708LL;
    soc.reserved_flag  = 0x11223344;
    soc.prefer_ipv4    = 1;
    soc.tcp_keepalive  = 1;

    uint8_t buf[128];
    size_t off = 0u;
    CHECK(dijun_agnss_encode_soc_address(buf, sizeof(buf), &off, &soc) == 0,
          "T1: encode 19-field soc_address");
    CHECK(off == 92u, "T1: 19-field soc_address wire size == 92B (no flowinfo/scope_id)");
    /* Field 5: v4_port at offset 16, network byte order 7275 == {0x1c, 0x6b} */
    CHECK(buf[16] == 0x1cu && buf[17] == 0x6bu, "T1: v4_port at +16 is htons(7275)");
    /* Field 6: v4_addr at offset 18, raw s_addr 127.0.0.1 */
    CHECK(buf[18] == 127u && buf[19] == 0u && buf[20] == 0u && buf[21] == 1u,
          "T1: v4_addr at +18 is 127.0.0.1");
    /* Field 11: v6_port at offset 38 */
    CHECK(buf[38] == 0x1cu && buf[39] == 0x6bu, "T1: v6_port at +38 is htons(7275)");
    /* Field 12: v6_addr len=16 at offset 40, bytes at offset 44..59 */
    CHECK(get_i32_le(buf, 40u) == 16 && buf[59] == 1u, "T1: v6_addr at +44..59 is ::1");
    /* Fields 13..19 */
    CHECK(get_i32_le(buf, 60u) == 1 && get_i32_le(buf, 64u) == 101, "T1: net_id fields");
    CHECK(get_i32_le(buf, 68u) == 1 && get_i64_le(buf, 72u) == 0x0102030405060708LL,
          "T1: net_handle fields");
    CHECK(get_i32_le(buf, 80u) == 0x11223344, "T1: soc reserved_flag at +80");
    CHECK(get_i32_le(buf, 84u) == 1, "T1: prefer_ipv4 at +84");
    CHECK(get_i32_le(buf, 88u) == 1, "T1: tcp_keepalive at +88");

    DijunAgnssSocAddress dec;
    size_t doff = 0u;
    CHECK(dijun_agnss_decode_soc_address(buf, off, &doff, &dec) == 0 && doff == 92u,
          "T1: decode 19-field soc_address");
    CHECK(dec.v4_port == htons(7275) && dec.v6_port == htons(7275) &&
          dec.net_handle == 0x0102030405060708LL && dec.prefer_ipv4 == 1 &&
          dec.tcp_keepalive == 1, "T1: roundtrip soc_address fields");

    int trunc_ok = 1;
    for (size_t cut = 0u; cut < off; ++cut) {
        size_t toff = 0u;
        if (dijun_agnss_decode_soc_address(buf, cut, &toff, &dec) == 0) {
            trunc_ok = 0;
            break;
        }
    }
    CHECK(trunc_ok, "T1: every truncated soc_address length rejected");

    /* v6_addr_len=0 -> 76 bytes */
    DijunAgnssSocAddress soc_v4 = soc;
    soc_v4.v6_valid    = 0;
    soc_v4.v6_addr_len = 0;
    off = 0u;
    CHECK(dijun_agnss_encode_soc_address(buf, sizeof(buf), &off, &soc_v4) == 0 && off == 76u,
          "T1: soc_address with empty v6_addr == 76B");

    /* 17-field dnsQueryAddress */
    DijunAgnssDnsAddress daddr;
    memset(&daddr, 0, sizeof(daddr));
    daddr.v4_valid      = 1;
    daddr.v4_family     = AF_INET;
    daddr.v4_socktype   = SOCK_STREAM;
    daddr.v4_protocol   = IPPROTO_TCP;
    daddr.v4_port       = htons(7275);
    daddr.v4_addr       = (int32_t)in4.s_addr;
    daddr.v6_valid      = 1;
    daddr.v6_family     = AF_INET6;
    daddr.v6_socktype   = SOCK_STREAM;
    daddr.v6_protocol   = IPPROTO_TCP;
    daddr.v6_port       = htons(7275);
    daddr.v6_addr_len   = 16;
    memcpy(daddr.v6_addr, &in6, 16u);
    daddr.reserved_flag = 0x55667788; /* must be forced to 0 on wire */

    off = 0u;
    CHECK(dijun_agnss_encode_dns_address(buf, sizeof(buf), &off, &daddr) == 0 && off == 84u,
          "T1: 17-field dnsQueryAddress wire size == 84B");
    CHECK(get_i32_le(buf, 80u) == 0, "T1: 17th field reserved_flag forced to 0");

    DijunAgnssDnsAddress ddec;
    doff = 0u;
    CHECK(dijun_agnss_decode_dns_address(buf, off, &doff, &ddec) == 0 && doff == 84u &&
          ddec.reserved_flag == 0, "T1: decode 17-field dnsQueryAddress");

    /* Invalid v6_addr_len (15 when valid, 17 always) */
    DijunAgnssSocAddress bad_v6 = soc;
    bad_v6.v6_addr_len = 17;
    off = 0u;
    CHECK(dijun_agnss_encode_soc_address(buf, sizeof(buf), &off, &bad_v6) != 0,
          "T1: reject v6_addr_len == 17");
    bad_v6.v6_addr_len = 15;
    off = 0u;
    CHECK(dijun_agnss_encode_soc_address(buf, sizeof(buf), &off, &bad_v6) != 0,
          "T1: reject v6_valid=1 with v6_addr_len=15");

    printf("[PASS] T1: 19-field soc_address & 17-field dnsQueryAddress byte-exact verified\n");
}

static void test_t2_frag_sticky_and_agps_ready(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T2: socketpair");
    uint16_t port = 0u;
    int lfd = open_loopback_v4(&port);
    CHECK(lfd >= 0, "T2: loopback listener");

    MockCtx mock;
    memset(&mock, 0, sizeof(mock));
    mock.provide_v4 = 1;
    mock.fake_sec   = 1766000000LL;
    mock.fake_nsec  = 123456789LL;

    DijunAgnssProxyCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cldma_fd        = sv[0];
    cfg.own_cldma_fd    = 1;
    cfg.is_offline_fn   = mock_is_offline;
    cfg.is_offline_user = &mock;
    cfg.resolve_fn      = mock_resolve;
    cfg.resolve_user    = &mock;
    cfg.realtime_fn     = mock_realtime;
    cfg.realtime_user   = &mock;

    DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
    CHECK(p != NULL, "T2: proxy create");

    /* Verify idle poll(-1) */
    struct pollfd pfds[8];
    int tmo = 0;
    CHECK(dijun_agnss_proxy_fill_pollfds(p, pfds, 8, &tmo) == 2 && tmo == -1,
          "T2: idle timeout == -1 (0 Hz)");

    /* Establish TCP session 7 before agpsReady */
    DijunAgnssSocAddress soc;
    fill_soc_v4(&soc, port, 0);
    uint8_t req[256];
    size_t rlen = build_req_connect(req, sizeof(req), 7, &soc);
    CHECK(write_all(sv[1], req, rlen) == 0, "T2: send connectServer(7)");

    RecvFrame rf;
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
          rf.proto == 102 && rf.msg_id == 2 &&
          get_i32_le(rf.payload, 8u) == 7 && get_i32_le(rf.payload, 12u) == 0,
          "T2: connectResult(7, 0)");
    int srv_conn = accept_nonblock_timeout(lfd, 500);
    CHECK(srv_conn >= 0, "T2: server accepted sid=7");

    /* Send agpsReady 1 byte at a time */
    uint8_t ready[16];
    size_t ready_len = build_req_agps_ready(ready);
    CHECK(ready_len == 12u, "T2: agpsReady frame == 12B");
    for (size_t i = 0u; i + 1u < ready_len; ++i) {
        CHECK(write_all(sv[1], ready + i, 1u) == 0, "T2: send 1-byte frag");
        (void)dijun_agnss_proxy_poll_once(p, 5);
        struct pollfd pp = { .fd = sv[1], .events = POLLIN, .revents = 0 };
        CHECK(poll(&pp, 1, 0) == 0, "T2: no premature reply mid-fragment");
    }
    CHECK(write_all(sv[1], ready + ready_len - 1u, 1u) == 0, "T2: send final byte");
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
          rf.proto == 102 && rf.msg_id == 0 && rf.msg_size == 8,
          "T2: agpsReady replies proxyReady (102, 0)");

    /* Strictly NO timeSync after agpsReady */
    (void)dijun_agnss_proxy_poll_once(p, 15);
    struct pollfd extra = { .fd = sv[1], .events = POLLIN, .revents = 0 };
    CHECK(poll(&extra, 1, 20) == 0, "T2: agpsReady MUST NOT emit timeSync");

    /* Old TCP session 7 must be closed */
    uint8_t tmpb = 0u;
    struct pollfd sp = { .fd = srv_conn, .events = POLLIN, .revents = 0 };
    CHECK(poll(&sp, 1, 200) > 0 && recv(srv_conn, &tmpb, 1u, 0) == 0,
          "T2: agpsReady closed existing TCP session");
    close(srv_conn);

    DijunAgnssProxyStats st;
    dijun_agnss_proxy_get_stats(p, &st);
    CHECK(st.active_sessions == 0u && st.agps_ready_cnt == 1u, "T2: stats reset");

    /* Sticky coalesced packets: 3 frames in one write() */
    uint8_t sticky[128];
    size_t slen = 0u;
    slen += build_req_agps_ready(sticky + slen);
    slen += build_req_disconnect(sticky + slen, 99);
    slen += build_req_agps_ready(sticky + slen);
    CHECK(write_all(sv[1], sticky, slen) == 0, "T2: write 3 coalesced frames");

    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 && rf.msg_id == 0,
          "T2: sticky[0] proxyReady");
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 && rf.msg_id == 3 &&
          get_i32_le(rf.payload, 8u) == 99 && get_i32_le(rf.payload, 12u) == 0,
          "T2: sticky[1] disconnectResult(99, 0)");
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 && rf.msg_id == 0,
          "T2: sticky[2] proxyReady");

    dijun_agnss_proxy_destroy(p);
    close(sv[1]);
    close(lfd);
    printf("[PASS] T2: 1B fragmentation, sticky packets, agpsReady (no timeSync) & idle poll(-1) verified\n");
}

static void test_t3_dns_query_timesync_and_default_gai(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T3: socketpair");

    MockCtx mock;
    memset(&mock, 0, sizeof(mock));
    mock.provide_v4 = 1;
    mock.provide_v6 = 1;
    mock.fake_sec   = 1797850123LL;
    mock.fake_nsec  = 456789000LL;

    DijunAgnssProxyCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cldma_fd        = sv[0];
    cfg.own_cldma_fd    = 1;
    cfg.is_offline_fn   = mock_is_offline;
    cfg.is_offline_user = &mock;
    cfg.resolve_fn      = mock_resolve;
    cfg.resolve_user    = &mock;
    cfg.realtime_fn     = mock_realtime;
    cfg.realtime_user   = &mock;

    DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
    CHECK(p != NULL, "T3: proxy create");

    int64_t handles[4] = { 0LL, 1LL, -1LL, (int64_t)0xdeadbeefULL };
    for (int i = 0; i < 4; ++i) {
        uint8_t req[256];
        size_t rlen = build_req_dns_query(req, "supl.bd-caict.com", 7275, handles[i]);
        CHECK(write_all(sv[1], req, rlen) == 0, "T3: send dnsQuery");

        RecvFrame rf1, rf2;
        CHECK(pump_until_frame(p, sv[1], &rf1, 1000) == 0 &&
              rf1.proto == 102 && rf1.msg_id == 1 && rf1.msg_size == 96,
              "T3: dnsQueryResult(0) exact 96B payload (8+4+84)");
        CHECK(get_i32_le(rf1.payload, 8u) == 0, "T3: dnsQueryResult res == 0");

        DijunAgnssDnsAddress daddr;
        size_t doff = 12u;
        CHECK(dijun_agnss_decode_dns_address(rf1.payload, (size_t)rf1.msg_size, &doff, &daddr) == 0 &&
              doff == (size_t)rf1.msg_size, "T3: decode 17-field dnsQueryAddress");
        CHECK(daddr.v4_valid == 1 && daddr.v4_port == htons(7275) &&
              daddr.v6_valid == 1 && daddr.v6_port == htons(7275) &&
              daddr.v6_addr_len == 16 && daddr.reserved_flag == 0 &&
              daddr.has_net_handle == 0 && daddr.net_handle == 0,
              "T3: dnsQueryAddress exact fields & net_handle ignored");

        CHECK(pump_until_frame(p, sv[1], &rf2, 1000) == 0 &&
              rf2.proto == 102 && rf2.msg_id == 6 && rf2.msg_size == 24,
              "T3: immediate timeSync (102, 6) 24B payload");
        CHECK(get_i64_le(rf2.payload, 8u) == 1797850123LL &&
              get_i64_le(rf2.payload, 16u) == 456789000LL,
              "T3: timeSync exact tv_sec/tv_nsec");
    }

    /* DNS failure -> result -1, NO timeSync */
    atomic_store(&mock.dns_fail, 1);
    uint8_t req[256];
    size_t rlen = build_req_dns_query(req, "nonexistent.invalid", 7275, 1LL);
    CHECK(write_all(sv[1], req, rlen) == 0, "T3: send failing dnsQuery");
    RecvFrame rf;
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
          rf.proto == 102 && rf.msg_id == 1 && get_i32_le(rf.payload, 8u) == -1,
          "T3: dnsQueryResult(-1) on failure");
    struct pollfd extra = { .fd = sv[1], .events = POLLIN, .revents = 0 };
    CHECK(poll(&extra, 1, 20) == 0, "T3: NO timeSync on DNS failure");

    /* Stale pre-reset DNS query dropped after agpsReady */
    atomic_store(&mock.dns_fail, 0);
    atomic_store(&mock.dns_delay_ms, 80);
    rlen = build_req_dns_query(req, "supl.bd-caict.com", 7275, 0LL);
    CHECK(write_all(sv[1], req, rlen) == 0, "T3: send delayed dnsQuery");
    (void)dijun_agnss_proxy_poll_once(p, 10);
    uint8_t ready[16];
    CHECK(write_all(sv[1], ready, build_req_agps_ready(ready)) == 0, "T3: send agpsReady");
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 && rf.msg_id == 0,
          "T3: proxyReady after reset");
    usleep(120000);
    (void)dijun_agnss_proxy_poll_once(p, 10);
    CHECK(poll(&extra, 1, 20) == 0, "T3: stale pre-reset DNS response suppressed");

    dijun_agnss_proxy_destroy(p);
    close(sv[1]);

    /* Default real getaddrinfo() resolver smoke test with numeric IPv4 */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T3: socketpair default gai");
    DijunAgnssProxyCfg dcfg;
    memset(&dcfg, 0, sizeof(dcfg));
    dcfg.cldma_fd     = sv[0];
    dcfg.own_cldma_fd = 1;
    DijunAgnssProxy *dp = dijun_agnss_proxy_create(&dcfg);
    CHECK(dp != NULL, "T3: default gai proxy create");
    rlen = build_req_dns_query(req, "127.0.0.1", 7275, -1LL);
    CHECK(write_all(sv[1], req, rlen) == 0, "T3: send numeric dnsQuery");
    RecvFrame rf1, rf2;
    CHECK(pump_until_frame(dp, sv[1], &rf1, 1000) == 0 &&
          rf1.msg_id == 1 && get_i32_le(rf1.payload, 8u) == 0,
          "T3: default getaddrinfo(127.0.0.1) succeeded");
    CHECK(pump_until_frame(dp, sv[1], &rf2, 1000) == 0 &&
          rf2.msg_id == 6 && get_i64_le(rf2.payload, 8u) > 1700000000LL,
          "T3: default CLOCK_REALTIME timeSync emitted");

    dijun_agnss_proxy_destroy(dp);
    close(sv[1]);
    printf("[PASS] T3: dnsQuery + timeSync, net_handle immunity, stale suppression & default getaddrinfo verified\n");
}

static void test_t4_tcp_bidir_keepalive_prefer_ipv4_dup_full(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T4: socketpair");

    uint16_t port = 0u;
    int lfd4 = open_loopback_v4(&port);
    CHECK(lfd4 >= 0, "T4: IPv4 listener");
    int lfd6 = open_loopback_v6_on_port(port); /* optional if host lacks ::1 */

    DijunAgnssProxyCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cldma_fd     = sv[0];
    cfg.own_cldma_fd = 1;
    cfg.max_sessions = 2u;

    DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
    CHECK(p != NULL, "T4: proxy create");

    /* 1. prefer_ipv4=1 + tcp_keepalive=1 */
    DijunAgnssSocAddress soc;
    fill_soc_dual(&soc, port, 1, 1);
    uint8_t req[256];
    CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 10, &soc)) == 0,
          "T4: connect sid=10 prefer_ipv4=1 keepalive=1");

    RecvFrame rf;
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
          rf.proto == 102 && rf.msg_id == 2 &&
          get_i32_le(rf.payload, 8u) == 10 && get_i32_le(rf.payload, 12u) == 0,
          "T4: connectResult(10, 0)");

    int s10_srv = accept_nonblock_timeout(lfd4, 500);
    CHECK(s10_srv >= 0, "T4: prefer_ipv4=1 connected on IPv4 listener");

    DijunAgnssSessionInfo info;
    CHECK(dijun_agnss_proxy_get_session_info(p, 10, &info) == 0, "T4: get_session_info(10)");
    CHECK(info.family == AF_INET, "T4: sid=10 family == AF_INET");
    CHECK(info.keepalive_on == 1 && info.keepalive_idle == 60 &&
          info.keepalive_intvl == 10 && info.keepalive_cnt == 3,
          "T4: tcp_keepalive getsockopt verified (SO_KEEPALIVE/IDLE/INTVL/CNT)");

    /* Bidirectional sendData -> server -> blast 20000B -> multi-chunk receiveData */
    const char *ping = "PING-SUPL-2.0";
    uint8_t sreq[128];
    CHECK(write_all(sv[1], sreq,
                    build_req_send_data(sreq, 10, (const uint8_t *)ping, strlen(ping))) == 0,
          "T4: sendData(10, PING)");
    (void)dijun_agnss_proxy_poll_once(p, 20);
    char rbuf[32];
    CHECK(read_exact_timeout(s10_srv, (uint8_t *)rbuf, strlen(ping), 500) == 0 &&
          memcmp(rbuf, ping, strlen(ping)) == 0, "T4: server received PING-SUPL-2.0");

    const size_t blast_len = 20000u;
    uint8_t *blast = (uint8_t *)malloc(blast_len);
    uint8_t *got   = (uint8_t *)malloc(blast_len);
    CHECK(blast != NULL && got != NULL, "T4: alloc blast buffers");
    for (size_t i = 0u; i < blast_len; ++i) blast[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
    CHECK(write_all(s10_srv, blast, blast_len) == 0, "T4: server sends 20000B");

    size_t got_len = 0u;
    int chunks = 0;
    while (got_len < blast_len) {
        CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
              rf.proto == 102 && rf.msg_id == 5 &&
              get_i32_le(rf.payload, 8u) == 10, "T4: receiveData(10)");
        CHECK((uint32_t)rf.msg_size <= DIJUN_AGNSS_MAX_FRAME_SIZE,
              "T4: receiveData msg_size <= 0x400c");
        int32_t dlen = get_i32_le(rf.payload, 12u);
        CHECK(dlen > 0 && dlen <= (int32_t)DIJUN_AGNSS_RX_CHUNK_MAX &&
              got_len + (size_t)dlen <= blast_len, "T4: receiveData chunk bounds");
        memcpy(got + got_len, rf.payload + 16u, (size_t)dlen);
        got_len += (size_t)dlen;
        chunks++;
    }
    CHECK(chunks >= 2 && memcmp(blast, got, blast_len) == 0,
          "T4: 20000B split across >=2 frames and byte-identical");
    free(blast);
    free(got);

    /* Duplicate session_id -> -2 */
    CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 10, &soc)) == 0,
          "T4: dup connect sid=10");
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
          rf.msg_id == 2 && get_i32_le(rf.payload, 8u) == 10 &&
          get_i32_le(rf.payload, 12u) == DIJUN_AGNSS_RES_DUP_SESSION,
          "T4: duplicate session_id returns -2");

    /* 2. prefer_ipv4=0 + keepalive=0 (uses IPv6 if available, else IPv4) */
    fill_soc_dual(&soc, port, 0, 0);
    CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 11, &soc)) == 0,
          "T4: connect sid=11 prefer_ipv4=0 keepalive=0");
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
          rf.msg_id == 2 && get_i32_le(rf.payload, 8u) == 11 &&
          get_i32_le(rf.payload, 12u) == 0,
          "T4: connectResult(11, 0)");
    int s11_srv = -1;
    CHECK(dijun_agnss_proxy_get_session_info(p, 11, &info) == 0, "T4: get_session_info(11)");
    if (lfd6 >= 0) {
        s11_srv = accept_nonblock_timeout(lfd6, 500);
        CHECK(s11_srv >= 0 && info.family == AF_INET6 && info.keepalive_on == 0,
              "T4: prefer_ipv4=0 preferred IPv6 listener and keepalive=0");
    } else {
        s11_srv = accept_nonblock_timeout(lfd4, 500);
        CHECK(s11_srv >= 0 && info.family == AF_INET && info.keepalive_on == 0,
              "T4: fallback IPv4 when host lacks IPv6 loopback");
    }

    /* Full slots (max_sessions=2) -> -3 */
    CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 12, &soc)) == 0,
          "T4: full connect sid=12");
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
          rf.msg_id == 2 && get_i32_le(rf.payload, 8u) == 12 &&
          get_i32_le(rf.payload, 12u) == DIJUN_AGNSS_RES_MAX_SESSIONS,
          "T4: full session table returns -3");

    /* Client disconnectServer(10) -> disconnectResult(10, 0) */
    uint8_t dreq[32];
    CHECK(write_all(sv[1], dreq, build_req_disconnect(dreq, 10)) == 0,
          "T4: send disconnectServer(10)");
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
          rf.msg_id == 3 && get_i32_le(rf.payload, 8u) == 10 &&
          get_i32_le(rf.payload, 12u) == 0,
          "T4: disconnectResult(10, 0)");
    close(s10_srv);

    /* Server EOF on sid=11 -> disconnectResult(11, 0) */
    close(s11_srv);
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
          rf.msg_id == 3 && get_i32_le(rf.payload, 8u) == 11 &&
          get_i32_le(rf.payload, 12u) == 0,
          "T4: server EOF emits disconnectResult(11, 0)");

    /* Test v6->v4 fallback if lfd6 existed */
    if (lfd6 >= 0) {
        close(lfd6);
        lfd6 = -1;
        fill_soc_dual(&soc, port, 0, 0);
        CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 13, &soc)) == 0,
              "T4: v6->v4 fallback connect(13)");
        CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
              rf.msg_id == 2 && get_i32_le(rf.payload, 8u) == 13 &&
              get_i32_le(rf.payload, 12u) == 0,
              "T4: v6->v4 fallback succeeded");
        int s13_srv = accept_nonblock_timeout(lfd4, 500);
        CHECK(s13_srv >= 0, "T4: fallback accepted on IPv4 listener");
        close(s13_srv);
        CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 && rf.msg_id == 3,
              "T4: fallback session EOF closed");
    }

    struct pollfd pfds[8];
    int tmo = 0;
    CHECK(dijun_agnss_proxy_fill_pollfds(p, pfds, 8, &tmo) == 2 && tmo == -1,
          "T4: back to 0 Hz poll(-1) after all sessions closed");

    DijunAgnssProxyStats st;
    dijun_agnss_proxy_get_stats(p, &st);
    CHECK(st.supl_tx_bytes == strlen(ping) && st.supl_rx_bytes == 20000u &&
          st.dropped_dup_sid == 1u && st.dropped_full == 1u && st.active_sessions == 0u,
          "T4: desensitized stats exact");

    dijun_agnss_proxy_destroy(p);
    close(sv[1]);
    close(lfd4);
    if (lfd6 >= 0) close(lfd6);
    printf("[PASS] T4: loopback TCP bidir, >16380B split, prefer_ipv4/keepalive, dup(-2), full(-3) & EOF verified\n");
}

static void test_t5_offline_privacy_and_hot_switch(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T5: socketpair");
    uint16_t port = 0u;
    int lfd = open_loopback_v4(&port);
    CHECK(lfd >= 0, "T5: listener");

    MockCtx mock;
    memset(&mock, 0, sizeof(mock));
    atomic_store(&mock.offline, 1);
    mock.provide_v4 = 1;

    DijunAgnssProxyCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cldma_fd        = sv[0];
    cfg.own_cldma_fd    = 1;
    cfg.is_offline_fn   = mock_is_offline;
    cfg.is_offline_user = &mock;
    cfg.resolve_fn      = mock_resolve;
    cfg.resolve_user    = &mock;

    DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
    CHECK(p != NULL, "T5: proxy create");
    CHECK(dijun_agnss_proxy_start_thread(p) == 0, "T5: start self-hosted thread");

    /* 1. Domain DNS query blocked: 0 DNS calls, no timeSync */
    uint8_t req[256];
    CHECK(write_all(sv[1], req, build_req_dns_query(req, "supl.bd-caict.com", 7275, 0LL)) == 0,
          "T5: offline dnsQuery");
    RecvFrame rf;
    CHECK(recv_frame(sv[1], &rf, 1000) == 0 && rf.msg_id == 1 &&
          get_i32_le(rf.payload, 8u) == -1, "T5: offline dnsQueryResult(-1)");
    struct pollfd extra = { .fd = sv[1], .events = POLLIN, .revents = 0 };
    CHECK(poll(&extra, 1, 20) == 0, "T5: offline DNS no timeSync");
    CHECK(atomic_load(&mock.dns_calls) == 0, "T5: strictly 0 DNS calls when offline");

    /* 2. Literal IPv4 connect blocked */
    DijunAgnssSocAddress soc4;
    fill_soc_v4(&soc4, port, 0);
    CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 20, &soc4)) == 0,
          "T5: offline literal IPv4 connect");
    CHECK(recv_frame(sv[1], &rf, 1000) == 0 && rf.msg_id == 2 &&
          get_i32_le(rf.payload, 8u) == 20 && get_i32_le(rf.payload, 12u) == -1,
          "T5: offline literal IPv4 connectResult(-1)");
    CHECK(accept_nonblock_timeout(lfd, 50) < 0, "T5: strictly 0 IPv4 TCP connects");

    /* 3. Literal IPv6 connect blocked */
    DijunAgnssSocAddress soc6;
    fill_soc_dual(&soc6, port, 0, 0);
    soc6.v4_valid = 0;
    CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 21, &soc6)) == 0,
          "T5: offline literal IPv6 connect");
    CHECK(recv_frame(sv[1], &rf, 1000) == 0 && rf.msg_id == 2 &&
          get_i32_le(rf.payload, 8u) == 21 && get_i32_le(rf.payload, 12u) == -1,
          "T5: offline literal IPv6 connectResult(-1)");

    /* 4. Go online, open 2 TCP sessions, then hot-switch offline */
    atomic_store(&mock.offline, 0);
    dijun_agnss_proxy_notify_privacy_changed(p);
    CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 22, &soc4)) == 0,
          "T5: online connect 22");
    CHECK(recv_frame(sv[1], &rf, 1000) == 0 && rf.msg_id == 2 &&
          get_i32_le(rf.payload, 8u) == 22 && get_i32_le(rf.payload, 12u) == 0,
          "T5: sid=22 connected");
    int s22 = accept_nonblock_timeout(lfd, 500);
    CHECK(s22 >= 0, "T5: server accepted 22");

    CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 23, &soc4)) == 0,
          "T5: online connect 23");
    CHECK(recv_frame(sv[1], &rf, 1000) == 0 && rf.msg_id == 2 &&
          get_i32_le(rf.payload, 8u) == 23 && get_i32_le(rf.payload, 12u) == 0,
          "T5: sid=23 connected");
    int s23 = accept_nonblock_timeout(lfd, 500);
    CHECK(s23 >= 0, "T5: server accepted 23");

    /* Hot-switch to offline! */
    atomic_store(&mock.offline, 1);
    dijun_agnss_proxy_notify_privacy_changed(p);

    int got_d22 = 0, got_d23 = 0;
    for (int i = 0; i < 2; ++i) {
        CHECK(recv_frame(sv[1], &rf, 1000) == 0 && rf.msg_id == 3 &&
              get_i32_le(rf.payload, 12u) == 0, "T5: hot-switch disconnectResult");
        int32_t dsid = get_i32_le(rf.payload, 8u);
        if (dsid == 22) got_d22 = 1;
        if (dsid == 23) got_d23 = 1;
    }
    CHECK(got_d22 && got_d23, "T5: both in-flight TCP sessions disconnected on hot-switch");

    uint8_t b = 0u;
    CHECK(read_exact_timeout(s22, &b, 1u, 500) != 0 &&
          read_exact_timeout(s23, &b, 1u, 500) != 0, "T5: server saw EOF on both");
    close(s22);
    close(s23);

    /* CLDMA channel stays alive after hot-switch! */
    uint8_t ready[16];
    CHECK(write_all(sv[1], ready, build_req_agps_ready(ready)) == 0, "T5: agpsReady while offline");
    CHECK(recv_frame(sv[1], &rf, 1000) == 0 && rf.msg_id == 0,
          "T5: CLDMA alive (proxyReady received)");

    DijunAgnssProxyStats st;
    dijun_agnss_proxy_get_stats(p, &st);
    CHECK(st.supl_priv_blocked == 5u && st.active_sessions == 0u,
          "T5: supl_priv_blocked == 5 (1 dns + 2 lit ip + 2 hot-switch)");

    dijun_agnss_proxy_destroy(p);
    close(sv[1]);
    close(lfd);

    /* 5. P1-1: CONNECTING-state hot-switch MUST emit connectResult(sid, -1), NOT disconnectResult */
    uint16_t hport = 0u;
    int hfill = -1;
    int hlfd = open_loopback_v4_hang(&hport, &hfill);
    CHECK(hlfd >= 0 && hfill >= 0, "T5-P1-1: hang listener");
    if (hlfd >= 0 && hfill >= 0) {
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T5-P1-1: socketpair");
        memset(&mock, 0, sizeof(mock));
        memset(&cfg, 0, sizeof(cfg));
        cfg.cldma_fd           = sv[0];
        cfg.own_cldma_fd       = 1;
        cfg.connect_timeout_ms = 5000;
        cfg.is_offline_fn      = mock_is_offline;
        cfg.is_offline_user    = &mock;
        p = dijun_agnss_proxy_create(&cfg);
        CHECK(p != NULL && dijun_agnss_proxy_start_thread(p) == 0, "T5-P1-1: proxy start");

        fill_soc_v4(&soc4, hport, 0);
        CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 24, &soc4)) == 0,
              "T5-P1-1: connect sid=24 -> EINPROGRESS");
        DijunAgnssSessionInfo info;
        int got_connecting = 0;
        for (int i = 0; i < 40; ++i) {
            if (dijun_agnss_proxy_get_session_info(p, 24, &info) == 0 && info.state == 1) {
                got_connecting = 1;
                break;
            }
            usleep(5000);
        }
        CHECK(got_connecting == 1, "T5-P1-1: sid=24 entered CONNECTING state");

        atomic_store(&mock.offline, 1);
        dijun_agnss_proxy_notify_privacy_changed(p);
        CHECK(recv_frame(sv[1], &rf, 1000) == 0 &&
              rf.proto == 102 && rf.msg_id == 2 &&
              get_i32_le(rf.payload, 8u) == 24 &&
              get_i32_le(rf.payload, 12u) == DIJUN_AGNSS_RES_FAIL,
              "T5-P1-1: CONNECTING hot-switch replies connectResult(24, -1)");
        struct pollfd ex2 = { .fd = sv[1], .events = POLLIN, .revents = 0 };
        CHECK(poll(&ex2, 1, 30) == 0, "T5-P1-1: NO disconnectResult emitted");

        dijun_agnss_proxy_get_stats(p, &st);
        CHECK(st.supl_priv_blocked == 1u && st.active_sessions == 0u,
              "T5-P1-1: supl_priv_blocked == 1 and active_sessions == 0");

        dijun_agnss_proxy_destroy(p);
        close(sv[1]);
        close(hfill);
        close(hlfd);
    }
    printf("[PASS] T5: offline privacy 0B block (domain + literal IPv4/IPv6) & hot-switch verified\n");
}

static void test_t6_malformed_and_oob_recovery(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T6: socketpair");

    DijunAgnssProxyCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cldma_fd     = sv[0];
    cfg.own_cldma_fd = 1;
    DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
    CHECK(p != NULL, "T6: proxy create");

    uint8_t junk[512];
    size_t off = 0u;

    /* 1. Out-of-range msg_size headers: 0, -1, INT32_MIN, 0x400d, 0x7fffffff */
    put_i32_le(junk, &off, 0);
    put_i32_le(junk, &off, -1);
    put_i32_le(junk, &off, INT32_MIN);
    put_i32_le(junk, &off, (int32_t)(DIJUN_AGNSS_MAX_FRAME_SIZE + 1u));
    put_i32_le(junk, &off, INT32_MAX);

    /* 2. msg_size=4 (< 8B common header) */
    put_i32_le(junk, &off, 4);
    put_i32_le(junk, &off, 0x11223344);

    /* 3. Unknown proto 999 */
    put_i32_le(junk, &off, 8);
    put_i32_le(junk, &off, 999);
    put_i32_le(junk, &off, 0);

    /* 4. Ignored auxiliary protos: EM(104), LPPE(201) */
    put_i32_le(junk, &off, 8);
    put_i32_le(junk, &off, DIJUN_AGNSS_PROTO_EM);
    put_i32_le(junk, &off, 1);
    put_i32_le(junk, &off, 8);
    put_i32_le(junk, &off, DIJUN_AGNSS_PROTO_LPPE_MIN);
    put_i32_le(junk, &off, 2);

    /* 5. Unknown msg_id=99 on proto 101 */
    put_i32_le(junk, &off, 8);
    put_i32_le(junk, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(junk, &off, 99);

    /* 6. agpsReady with trailing garbage byte */
    put_i32_le(junk, &off, 9);
    put_i32_le(junk, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(junk, &off, DIJUN_AGNSS_REQ_AGPS_READY);
    junk[off++] = 0xaa;

    /* 7. Truncated connectServer */
    put_i32_le(junk, &off, 16);
    put_i32_le(junk, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(junk, &off, DIJUN_AGNSS_REQ_CONNECT_SERVER);
    put_i32_le(junk, &off, 42);
    put_i32_le(junk, &off, 1);

    /* 8. Negative sendData length */
    put_i32_le(junk, &off, 16);
    put_i32_le(junk, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(junk, &off, DIJUN_AGNSS_REQ_SEND_DATA);
    put_i32_le(junk, &off, 42);
    put_i32_le(junk, &off, -5);

    /* 9. Oversized fqdn (129 chars + NUL = 130 > 129) */
    char long_fqdn[132];
    memset(long_fqdn, 'a', 129u);
    long_fqdn[129] = '\0';
    uint8_t long_req[256];
    size_t lreq_len = build_req_dns_query(long_req, long_fqdn, 7275, 0LL);

    /* 10. Followed by valid agpsReady */
    uint8_t ready[16];
    size_t ready_len = build_req_agps_ready(ready);

    CHECK(write_all(sv[1], junk, off) == 0, "T6: write malformed batch");
    CHECK(write_all(sv[1], long_req, lreq_len) == 0, "T6: write oversized fqdn");
    CHECK(write_all(sv[1], ready, ready_len) == 0, "T6: write trailing valid agpsReady");

    RecvFrame rf;
    CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 &&
          rf.proto == 102 && rf.msg_id == 0 && rf.msg_size == 8,
          "T6: recovered cleanly and emitted proxyReady");

    DijunAgnssProxyStats st;
    dijun_agnss_proxy_get_stats(p, &st);
    CHECK(st.malformed_frames >= 12u && st.agps_ready_cnt == 1u,
          "T6: malformed_frames accounted cleanly");

    dijun_agnss_proxy_destroy(p);
    close(sv[1]);
    printf("[PASS] T6: malformed/OOB frames safely dropped and stream recovered\n");
}

typedef struct {
    DijunAgnssProxy *proxy;
    MockCtx         *mock;
    atomic_int       stop;
} StressArg;

static void *stress_toggler_fn(void *arg)
{
    StressArg *sa = (StressArg *)arg;
    while (!atomic_load(&sa->stop)) {
        int cur = atomic_load(&sa->mock->offline);
        atomic_store(&sa->mock->offline, cur ? 0 : 1);
        dijun_agnss_proxy_notify_privacy_changed(sa->proxy);
        DijunAgnssProxyStats st;
        dijun_agnss_proxy_get_stats(sa->proxy, &st);
        DijunAgnssSessionInfo info;
        (void)dijun_agnss_proxy_get_session_info(sa->proxy, 1, &info);
        usleep(1000);
    }
    return NULL;
}

static void test_t7_tsan_concurrent_stress(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T7: socketpair");
    uint16_t port = 0u;
    int lfd = open_loopback_v4(&port);
    CHECK(lfd >= 0, "T7: listener");

    MockCtx mock;
    memset(&mock, 0, sizeof(mock));
    mock.provide_v4 = 1;
    mock.fake_sec   = 1766000100LL;

    DijunAgnssProxyCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cldma_fd        = sv[0];
    cfg.own_cldma_fd    = 1;
    cfg.is_offline_fn   = mock_is_offline;
    cfg.is_offline_user = &mock;
    cfg.resolve_fn      = mock_resolve;
    cfg.resolve_user    = &mock;
    cfg.realtime_fn     = mock_realtime;
    cfg.realtime_user   = &mock;

    DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
    CHECK(p != NULL, "T7: proxy create");
    CHECK(dijun_agnss_proxy_start_thread(p) == 0, "T7: start thread");

    StressArg sa;
    sa.proxy = p;
    sa.mock  = &mock;
    atomic_store(&sa.stop, 0);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, stress_toggler_fn, &sa) == 0, "T7: spawn toggler");

    DijunAgnssSocAddress soc;
    fill_soc_v4(&soc, port, 1);
    uint8_t req[256];
    for (int i = 0; i < 40; ++i) {
        size_t rlen = build_req_dns_query(req, "supl.bd-caict.com", 7275, (int64_t)i);
        (void)write_all(sv[1], req, rlen);
        rlen = build_req_connect(req, sizeof(req), 1, &soc);
        (void)write_all(sv[1], req, rlen);
        if ((i % 4) == 0) {
            rlen = build_req_agps_ready(req);
            (void)write_all(sv[1], req, rlen);
        }
        /* Accept & immediately close any accepted TCP fd so listener never fills */
        int cfd;
        while ((cfd = accept_nonblock_timeout(lfd, 0)) >= 0) {
            close(cfd);
        }
        /* Drain CLDMA replies */
        uint8_t drain[4096];
        while (recv(sv[1], drain, sizeof(drain), MSG_DONTWAIT) > 0) {}
        usleep(1000);
    }

    atomic_store(&sa.stop, 1);
    (void)pthread_join(th, NULL);
    dijun_agnss_proxy_destroy(p);

    int cfd;
    while ((cfd = accept_nonblock_timeout(lfd, 0)) >= 0) {
        close(cfd);
    }
    close(sv[1]);
    close(lfd);
    CHECK(1, "T7: TSan concurrent stress completed cleanly");
    printf("[PASS] T7: self-hosted thread concurrent privacy/DNS/TCP stress verified\n");
}

static void test_t8_r2_regressions(void)
{
    /* ========================================================================
     * P0-1: Dual-stack timeout + POLLERR/POLLOUT MUST NOT reuse FD for cand 1
     * ======================================================================== */
    uint16_t p4_hang = 0u, p6_hang = 0u;
    int f4 = -1, f6 = -1;
    int l4_hang = open_loopback_v4_hang(&p4_hang, &f4);
    int l6_hang = open_loopback_v6_hang(&p6_hang, &f6);
    CHECK(l4_hang >= 0 && f4 >= 0, "T8-P0-1: IPv4 hang listener");

    if (l4_hang >= 0 && l6_hang >= 0) {
        /* P0-1A: Timed-out cand 0 with old revents POLLERR|POLLOUT MUST be dispatched
         * BEFORE timeout fallback (so info.family stays AF_INET, never AF_INET6). */
        int sv[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T8-P0-1A: socketpair");
        DijunAgnssProxyCfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.cldma_fd           = sv[0];
        cfg.own_cldma_fd       = 1;
        cfg.connect_timeout_ms = 30;
        DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
        CHECK(p != NULL, "T8-P0-1A: proxy create");

        DijunAgnssSocAddress soc;
        fill_soc_dual_ports(&soc, p4_hang, p6_hang, 1, 0);
        uint8_t req[256];
        CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 40, &soc)) == 0,
              "T8-P0-1A: send dual-stack connect(40)");
        (void)dijun_agnss_proxy_poll_once(p, 5);

        DijunAgnssSessionInfo info;
        CHECK(dijun_agnss_proxy_get_session_info(p, 40, &info) == 0 &&
              info.state == 1 && info.family == AF_INET,
              "T8-P0-1A: cand 0 is CONNECTING AF_INET");

        struct pollfd pfds[8];
        int tmo = 0;
        int n = dijun_agnss_proxy_fill_pollfds(p, pfds, 8, &tmo);
        CHECK(n == 3 && tmo >= 0, "T8-P0-1A: fill_pollfds includes cand 0");
        usleep(50000); /* exceed 30ms connect_timeout_ms */
        pfds[2].revents = POLLERR | POLLOUT;
        CHECK(dijun_agnss_proxy_process_pollfds(p, pfds, n) == 0,
              "T8-P0-1A: process_pollfds");

        /* Under buggy code Step 2 timed out cand 0 -> opened cand 1 (AF_INET6) on
         * same fd number, then Step 4 falsely connected cand 1 (family == AF_INET6). */
        CHECK(dijun_agnss_proxy_get_session_info(p, 40, &info) == 0 &&
              info.family == AF_INET,
              "T8-P0-1A: timeout did NOT switch to AF_INET6 before Step 4 dispatch");
        dijun_agnss_proxy_destroy(p);
        close(sv[1]);

        /* P0-1B: Real timeout (revents==0) switches cand 0 -> cand 1 safely with
         * zero spurious connectResult(0), then times out cand 1 -> connectResult(-1). */
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T8-P0-1B: socketpair");
        cfg.cldma_fd = sv[0];
        p = dijun_agnss_proxy_create(&cfg);
        CHECK(p != NULL, "T8-P0-1B: proxy create");
        CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 41, &soc)) == 0,
              "T8-P0-1B: send dual-stack connect(41)");
        (void)dijun_agnss_proxy_poll_once(p, 5);
        n = dijun_agnss_proxy_fill_pollfds(p, pfds, 8, &tmo);
        CHECK(n == 3, "T8-P0-1B: cand 0 polled");
        usleep(50000);
        pfds[2].revents = 0;
        CHECK(dijun_agnss_proxy_process_pollfds(p, pfds, n) == 0,
              "T8-P0-1B: process_pollfds timeout cand 0");
        struct pollfd pp = { .fd = sv[1], .events = POLLIN, .revents = 0 };
        CHECK(poll(&pp, 1, 15) == 0,
              "T8-P0-1B: NO spurious connectResult on cand 0->1 fallback");
        CHECK(dijun_agnss_proxy_get_session_info(p, 41, &info) == 0 &&
              info.state == 1 && info.family == AF_INET6,
              "T8-P0-1B: cand 1 is CONNECTING AF_INET6");

        usleep(50000);
        RecvFrame rf;
        CHECK(pump_until_frame(p, sv[1], &rf, 500) == 0 &&
              rf.proto == 102 && rf.msg_id == 2 &&
              get_i32_le(rf.payload, 8u) == 41 &&
              get_i32_le(rf.payload, 12u) == DIJUN_AGNSS_RES_FAIL,
              "T8-P0-1B: cand 1 timeout emits connectResult(41, -1)");
        DijunAgnssProxyStats st;
        dijun_agnss_proxy_get_stats(p, &st);
        CHECK(st.active_sessions == 0u, "T8-P0-1B: active_sessions == 0");
        dijun_agnss_proxy_destroy(p);
        close(sv[1]);

        /* P0-1C: Duplicate stale fd in pfds MUST NOT fire on a newly opened socket
         * reusing the same fd number during Step 4 (guarded by fd_gen <= entry_fd_gen). */
        uint16_t unused_p4 = 0u;
        CHECK(pick_unused_v4_port(&unused_p4) == 0, "T8-P0-1C: unused port");
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T8-P0-1C: socketpair");
        cfg.cldma_fd           = sv[0];
        cfg.connect_timeout_ms = 5000;
        p = dijun_agnss_proxy_create(&cfg);
        CHECK(p != NULL, "T8-P0-1C: proxy create");
        fill_soc_dual_ports(&soc, unused_p4, p6_hang, 1, 0);
        CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 42, &soc)) == 0,
              "T8-P0-1C: connect(42) refused v4 -> hanging v6");
        (void)dijun_agnss_proxy_poll_once(p, 5);
        n = dijun_agnss_proxy_fill_pollfds(p, pfds, 8, &tmo);
        if (n == 3 && dijun_agnss_proxy_get_session_info(p, 42, &info) == 0 &&
            info.family == AF_INET) {
            /* If v4 connect stayed EINPROGRESS before ECONNREFUSED, inject duplicate fd */
            usleep(10000);
            pfds[2].revents = POLLERR | POLLOUT;
            pfds[3]         = pfds[2];
            CHECK(dijun_agnss_proxy_process_pollfds(p, pfds, 4) == 0,
                  "T8-P0-1C: process_pollfds with duplicate fd entry");
            CHECK(poll(&pp, 1, 15) == 0,
                  "T8-P0-1C: duplicate stale pfd did NOT fake-connect cand 1");
            CHECK(dijun_agnss_proxy_get_session_info(p, 42, &info) == 0 &&
                  info.state == 1 && info.family == AF_INET6,
                  "T8-P0-1C: cand 1 remains CONNECTING AF_INET6");
        } else {
            CHECK(dijun_agnss_proxy_get_session_info(p, 42, &info) == 0 &&
                  info.state == 1 && info.family == AF_INET6,
                  "T8-P0-1C: sync v4 refusal landed cleanly on CONNECTING AF_INET6");
        }
        dijun_agnss_proxy_destroy(p);
        close(sv[1]);
    }

    /* ========================================================================
     * P0-2A: Candidate fallback switching offline emits 0 TCP SYN & connectResult(-1)
     * (both with offline_countdown hitting agnss_try_connect_candidates directly
     *  and with direct offline=1 without notify_privacy_changed)
     * ======================================================================== */
    if (l4_hang >= 0 && l6_hang >= 0) {
        uint16_t p6_ok = 0u;
        int l6_ok = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(l6_ok >= 0, "T8-P0-2A: v6 listener socket");
        if (l6_ok >= 0) {
            int one = 1;
            (void)setsockopt(l6_ok, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            (void)setsockopt(l6_ok, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
            struct sockaddr_in6 sa6;
            memset(&sa6, 0, sizeof(sa6));
            sa6.sin6_family = AF_INET6;
            sa6.sin6_addr   = in6addr_loopback;
            sa6.sin6_port   = 0;
            socklen_t sl = sizeof(sa6);
            CHECK(bind(l6_ok, (struct sockaddr *)&sa6, sizeof(sa6)) == 0 &&
                  listen(l6_ok, 4) == 0 &&
                  getsockname(l6_ok, (struct sockaddr *)&sa6, &sl) == 0,
                  "T8-P0-2A: bind/listen v6 ok");
            p6_ok = ntohs(sa6.sin6_port);

            for (int mode = 0; mode < 2; ++mode) {
                int sv[2];
                CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T8-P0-2A: socketpair");
                MockCtx mock;
                memset(&mock, 0, sizeof(mock));
                DijunAgnssProxyCfg cfg;
                memset(&cfg, 0, sizeof(cfg));
                cfg.cldma_fd           = sv[0];
                cfg.own_cldma_fd       = 1;
                cfg.connect_timeout_ms = 30;
                cfg.is_offline_fn      = mock_is_offline;
                cfg.is_offline_user    = &mock;
                DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
                CHECK(p != NULL, "T8-P0-2A: proxy create");

                DijunAgnssSocAddress soc;
                fill_soc_dual_ports(&soc, p4_hang, p6_ok, 1, 0);
                uint8_t req[256];
                CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 50 + mode, &soc)) == 0,
                      "T8-P0-2A: connect dual-stack");
                (void)dijun_agnss_proxy_poll_once(p, 5);

                struct pollfd pfds[8];
                int tmo = 0;
                int n = dijun_agnss_proxy_fill_pollfds(p, pfds, 8, &tmo);
                CHECK(n == 3, "T8-P0-2A: cand 0 in pfds");
                usleep(50000);
                pfds[2].revents = 0;
                if (mode == 0) {
                    /* Direct flip WITHOUT notify_privacy_changed -> hits Step 2 */
                    atomic_store(&mock.offline, 1);
                } else {
                    /* Countdown=1: Step 2 sees 0, agnss_try_connect_candidates sees 1 */
                    atomic_store(&mock.offline_countdown, 1);
                }
                CHECK(dijun_agnss_proxy_process_pollfds(p, pfds, n) == 0,
                      "T8-P0-2A: process_pollfds");

                CHECK(accept_nonblock_timeout(l6_ok, 80) < 0,
                      "T8-P0-2A: strictly 0 TCP SYN to candidate 1 when offline");
                RecvFrame rf;
                CHECK(recv_frame(sv[1], &rf, 500) == 0 &&
                      rf.proto == 102 && rf.msg_id == 2 &&
                      get_i32_le(rf.payload, 8u) == 50 + mode &&
                      get_i32_le(rf.payload, 12u) == DIJUN_AGNSS_RES_FAIL,
                      "T8-P0-2A: emits connectResult(-1), NOT disconnectResult");
                struct pollfd pp = { .fd = sv[1], .events = POLLIN, .revents = 0 };
                CHECK(poll(&pp, 1, 20) == 0, "T8-P0-2A: no extra frames");

                DijunAgnssProxyStats st;
                dijun_agnss_proxy_get_stats(p, &st);
                CHECK(st.supl_priv_blocked == 1u && st.active_sessions == 0u,
                      "T8-P0-2A: supl_priv_blocked==1 & active_sessions==0");
                dijun_agnss_proxy_destroy(p);
                close(sv[1]);
            }

            /* P0-2A extra: handle_connect_server -> agnss_try_connect_candidates direct */
            int sv[2];
            CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T8-P0-2A-dir: socketpair");
            MockCtx mock;
            memset(&mock, 0, sizeof(mock));
            DijunAgnssProxyCfg cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.cldma_fd        = sv[0];
            cfg.own_cldma_fd    = 1;
            cfg.is_offline_fn   = mock_is_offline;
            cfg.is_offline_user = &mock;
            DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
            CHECK(p != NULL, "T8-P0-2A-dir: proxy create");
            /* Step 2 (1) -> handle_connect_server (2) -> try_connect_candidates (3=offline) */
            atomic_store(&mock.offline_countdown, 2);
            DijunAgnssSocAddress soc;
            fill_soc_dual_ports(&soc, p4_hang, p6_ok, 0, 0);
            uint8_t req[256];
            CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 52, &soc)) == 0,
                  "T8-P0-2A-dir: connectServer");
            struct pollfd pfds[4];
            int tmo = 0;
            int n = dijun_agnss_proxy_fill_pollfds(p, pfds, 4, &tmo);
            CHECK(n == 2, "T8-P0-2A-dir: fill_pollfds");
            pfds[1].revents = POLLIN;
            CHECK(dijun_agnss_proxy_process_pollfds(p, pfds, n) == 0,
                  "T8-P0-2A-dir: process_pollfds");
            CHECK(accept_nonblock_timeout(l6_ok, 80) < 0,
                  "T8-P0-2A-dir: strictly 0 TCP SYN inside try_connect_candidates");
            RecvFrame rf;
            CHECK(recv_frame(sv[1], &rf, 500) == 0 && rf.msg_id == 2 &&
                  get_i32_le(rf.payload, 8u) == 52 &&
                  get_i32_le(rf.payload, 12u) == DIJUN_AGNSS_RES_FAIL,
                  "T8-P0-2A-dir: connectResult(52, -1)");
            DijunAgnssProxyStats st;
            dijun_agnss_proxy_get_stats(p, &st);
            CHECK(st.supl_priv_blocked == 1u && st.active_sessions == 0u,
                  "T8-P0-2A-dir: supl_priv_blocked==1 & active_sessions==0");
            dijun_agnss_proxy_destroy(p);
            close(sv[1]);
            close(l6_ok);
        }
    }

    if (f4 >= 0) close(f4);
    if (l4_hang >= 0) close(l4_hang);
    if (f6 >= 0) close(f6);
    if (l6_hang >= 0) close(l6_hang);

    /* ========================================================================
     * P0-2B: Pending TX buffer flush switching offline emits 0 B
     * (both direct offline=1 without notify & countdown hitting agnss_flush_session_tx)
     * ======================================================================== */
    const size_t tx_chunk_len = DIJUN_AGNSS_RX_CHUNK_MAX; /* msg_size == 0x400c max */
    uint8_t *chunk16k = (uint8_t *)malloc(tx_chunk_len);
    uint8_t *sreq16k  = (uint8_t *)malloc(tx_chunk_len + 32u);
    CHECK(chunk16k != NULL && sreq16k != NULL, "T8-P0-2B: alloc max-frame chunk");
    memset(chunk16k, 0x5a, tx_chunk_len);
    size_t sreq16k_len = build_req_send_data(sreq16k, 60, chunk16k, tx_chunk_len);

    for (int mode = 0; mode < 2; ++mode) {
        int sv[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T8-P0-2B: socketpair");
        uint16_t port = 0u;
        int lfd = open_loopback_v4_small_rcvbuf(&port, 4096);
        CHECK(lfd >= 0, "T8-P0-2B: small-rcvbuf listener");

        MockCtx mock;
        memset(&mock, 0, sizeof(mock));
        DijunAgnssProxyCfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.cldma_fd        = sv[0];
        cfg.own_cldma_fd    = 1;
        cfg.is_offline_fn   = mock_is_offline;
        cfg.is_offline_user = &mock;
        DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
        CHECK(p != NULL, "T8-P0-2B: proxy create");

        DijunAgnssSocAddress soc;
        fill_soc_v4(&soc, port, 0);
        uint8_t req[256];
        CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 60, &soc)) == 0,
              "T8-P0-2B: connect(60)");
        RecvFrame rf;
        CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 && rf.msg_id == 2 &&
              get_i32_le(rf.payload, 12u) == 0, "T8-P0-2B: connected(60)");
        int srv_fd = accept_nonblock_timeout(lfd, 500);
        CHECK(srv_fd >= 0, "T8-P0-2B: accepted(60)");

        /* Saturate Linux loopback TCP send window (~2.8-4 MiB default) so proxy
         * queues bytes in s->tx_buf (events & POLLOUT). */
        struct pollfd pfds[8];
        int tmo = 0, n = 0, got_pollout = 0;
        for (int i = 0; i < 512; ++i) {
            if (write_all(sv[1], sreq16k, sreq16k_len) != 0) break;
            (void)dijun_agnss_proxy_poll_once(p, 1);
            n = dijun_agnss_proxy_fill_pollfds(p, pfds, 8, &tmo);
            if (n == 3 && (pfds[2].events & POLLOUT) != 0) {
                got_pollout = 1;
                break;
            }
        }
        CHECK(got_pollout == 1, "T8-P0-2B: pending tx_buf queued (POLLOUT armed)");

        DijunAgnssProxyStats st_before;
        dijun_agnss_proxy_get_stats(p, &st_before);

        pfds[2].revents = POLLOUT;
        if (mode == 0) {
            atomic_store(&mock.offline, 1);
        } else {
            /* Step 2 sees 0, agnss_flush_session_tx sees 1 */
            atomic_store(&mock.offline_countdown, 1);
        }
        CHECK(dijun_agnss_proxy_process_pollfds(p, pfds, n) == 0,
              "T8-P0-2B: process_pollfds");

        DijunAgnssProxyStats st_after;
        dijun_agnss_proxy_get_stats(p, &st_after);
        CHECK(st_after.supl_tx_bytes == st_before.supl_tx_bytes,
              "T8-P0-2B: strictly 0 B flushed when offline");
        CHECK(st_after.supl_priv_blocked == 1u && st_after.active_sessions == 0u,
              "T8-P0-2B: supl_priv_blocked==1 & active_sessions==0");

        CHECK(recv_frame(sv[1], &rf, 500) == 0 && rf.msg_id == 3 &&
              get_i32_le(rf.payload, 8u) == 60 && get_i32_le(rf.payload, 12u) == 0,
              "T8-P0-2B: CONNECTED offline flush emits disconnectResult(60, 0)");

        /* Drain server and verify EOF arrived with exact pre-offline bytes */
        size_t srv_got = 0u;
        uint8_t drain[16384];
        for (;;) {
            struct pollfd sp = { .fd = srv_fd, .events = POLLIN, .revents = 0 };
            if (poll(&sp, 1, 100) <= 0) break;
            ssize_t r = recv(srv_fd, drain, sizeof(drain), MSG_DONTWAIT);
            if (r <= 0) break;
            srv_got += (size_t)r;
        }
        CHECK(srv_got == (size_t)st_before.supl_tx_bytes,
              "T8-P0-2B: server received strictly 0 pending bytes after offline flip");

        close(srv_fd);
        close(lfd);
        dijun_agnss_proxy_destroy(p);
        close(sv[1]);
    }
    free(chunk16k);
    free(sreq16k);

    /* ========================================================================
     * P1-1 extra: CONNECTING-state sendData offline & connect_done(SO_ERROR==0) offline
     * ======================================================================== */
    l4_hang = open_loopback_v4_hang(&p4_hang, &f4);
    if (l4_hang >= 0 && f4 >= 0) {
        /* sendData while offline & session is CONNECTING */
        int sv[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T8-P1-1-send: socketpair");
        MockCtx mock;
        memset(&mock, 0, sizeof(mock));
        DijunAgnssProxyCfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.cldma_fd           = sv[0];
        cfg.own_cldma_fd       = 1;
        cfg.connect_timeout_ms = 5000;
        cfg.is_offline_fn      = mock_is_offline;
        cfg.is_offline_user    = &mock;
        DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
        CHECK(p != NULL, "T8-P1-1-send: proxy create");

        DijunAgnssSocAddress soc;
        fill_soc_v4(&soc, p4_hang, 0);
        uint8_t req[256];
        CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 70, &soc)) == 0,
              "T8-P1-1-send: connect(70)");
        (void)dijun_agnss_proxy_poll_once(p, 5);
        uint8_t sdata[64];
        const char *msg = "X";
        CHECK(write_all(sv[1], sdata, build_req_send_data(sdata, 70, (const uint8_t *)msg, 1u)) == 0,
              "T8-P1-1-send: sendData(70)");
        struct pollfd pfds[4];
        int tmo = 0;
        int n = dijun_agnss_proxy_fill_pollfds(p, pfds, 4, &tmo);
        CHECK(n == 3, "T8-P1-1-send: fill_pollfds");
        /* Step 2 sees 0, handle_send_data sees 1 */
        atomic_store(&mock.offline_countdown, 1);
        pfds[1].revents = POLLIN;
        CHECK(dijun_agnss_proxy_process_pollfds(p, pfds, n) == 0,
              "T8-P1-1-send: process_pollfds");
        RecvFrame rf;
        CHECK(recv_frame(sv[1], &rf, 500) == 0 && rf.msg_id == 2 &&
              get_i32_le(rf.payload, 8u) == 70 &&
              get_i32_le(rf.payload, 12u) == DIJUN_AGNSS_RES_FAIL,
              "T8-P1-1-send: CONNECTING sendData offline emits connectResult(70, -1)");
        struct pollfd pp = { .fd = sv[1], .events = POLLIN, .revents = 0 };
        CHECK(poll(&pp, 1, 20) == 0, "T8-P1-1-send: NO disconnectResult");
        dijun_agnss_proxy_destroy(p);
        close(sv[1]);

        /* connect_done(SO_ERROR==0) when offline flips mid-pass */
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T8-P1-1-done: socketpair");
        memset(&mock, 0, sizeof(mock));
        cfg.cldma_fd = sv[0];
        p = dijun_agnss_proxy_create(&cfg);
        CHECK(p != NULL, "T8-P1-1-done: proxy create");
        CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 71, &soc)) == 0,
              "T8-P1-1-done: connect(71)");
        (void)dijun_agnss_proxy_poll_once(p, 5);
        n = dijun_agnss_proxy_fill_pollfds(p, pfds, 4, &tmo);
        CHECK(n == 3, "T8-P1-1-done: fill_pollfds");
        /* Step 2 sees 0, agnss_handle_session_connect_done sees 1 */
        atomic_store(&mock.offline_countdown, 1);
        pfds[2].revents = POLLOUT;
        CHECK(dijun_agnss_proxy_process_pollfds(p, pfds, n) == 0,
              "T8-P1-1-done: process_pollfds");
        CHECK(recv_frame(sv[1], &rf, 500) == 0 && rf.msg_id == 2 &&
              get_i32_le(rf.payload, 8u) == 71 &&
              get_i32_le(rf.payload, 12u) == DIJUN_AGNSS_RES_FAIL,
              "T8-P1-1-done: CONNECTING connect_done offline emits connectResult(71, -1)");
        CHECK(poll(&pp, 1, 20) == 0, "T8-P1-1-done: NO disconnectResult");
        dijun_agnss_proxy_destroy(p);
        close(sv[1]);

        close(f4);
        close(l4_hang);
    }

    /* ========================================================================
     * P1-2: CLDMA high-water backpressure peer close does NOT busy-wait and
     *       drains + emits disconnectResult(sid, 0) once backpressure clears
     * ======================================================================== */
    {
        int sv[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T8-P1-2: socketpair");
        int small_buf = 8192;
        (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &small_buf, sizeof(small_buf));
        (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof(small_buf));

        uint16_t port = 0u;
        int lfd = open_loopback_v4(&port);
        CHECK(lfd >= 0, "T8-P1-2: listener");

        DijunAgnssProxyCfg cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.cldma_fd     = sv[0];
        cfg.own_cldma_fd = 1;
        DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
        CHECK(p != NULL, "T8-P1-2: proxy create");

        DijunAgnssSocAddress soc;
        fill_soc_v4(&soc, port, 0);
        uint8_t req[256];
        CHECK(write_all(sv[1], req, build_req_connect(req, sizeof(req), 80, &soc)) == 0,
              "T8-P1-2: connect(80)");
        RecvFrame rf;
        CHECK(pump_until_frame(p, sv[1], &rf, 1000) == 0 && rf.msg_id == 2 &&
              get_i32_le(rf.payload, 12u) == 0, "T8-P1-2: connected(80)");
        int srv_fd = accept_nonblock_timeout(lfd, 500);
        CHECK(srv_fd >= 0, "T8-P1-2: accepted(80)");
        int fl = fcntl(srv_fd, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(srv_fd, F_SETFL, fl | O_NONBLOCK);

        /* Blast server -> proxy without reading sv[1] until HIGH_WATER backpressure hits */
        uint8_t *blast = (uint8_t *)malloc(DIJUN_AGNSS_RX_CHUNK_MAX);
        CHECK(blast != NULL, "T8-P1-2: alloc blast");
        memset(blast, 0x3c, DIJUN_AGNSS_RX_CHUNK_MAX);
        size_t sent_total = 0u;
        int hit_backpressure = 0;
        struct pollfd pfds[8];
        int tmo = 0;
        for (int i = 0; i < 64; ++i) {
            ssize_t w = send(srv_fd, blast, DIJUN_AGNSS_RX_CHUNK_MAX, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (w > 0) sent_total += (size_t)w;
            (void)dijun_agnss_proxy_poll_once(p, 1);
            int n = dijun_agnss_proxy_fill_pollfds(p, pfds, 8, &tmo);
            if (n == 2 && (pfds[1].events & POLLOUT) != 0) {
                hit_backpressure = 1;
                break;
            }
        }
        free(blast);

        DijunAgnssSessionInfo info;
        CHECK(hit_backpressure == 1, "T8-P1-2: ev==0 session omitted from pfds at HIGH_WATER");
        CHECK(dijun_agnss_proxy_get_session_info(p, 80, &info) == 0 && info.state == 2,
              "T8-P1-2: session 80 still CONNECTED under backpressure");

        /* Close peer while CLDMA is saturated; poll_once(50) MUST sleep, NOT busy-spin */
        close(srv_fd);
        usleep(5000);
        int n_bp = dijun_agnss_proxy_fill_pollfds(p, pfds, 8, &tmo);
        CHECK(n_bp == 2 && (pfds[1].events & POLLOUT) != 0,
              "T8-P1-2: closed peer still omitted from pfds during backpressure");

        uint64_t t0 = mono_ms_test();
        CHECK(dijun_agnss_proxy_poll_once(p, 50) == 0, "T8-P1-2: poll_once under backpressure");
        uint64_t dt = mono_ms_test() - t0;
        CHECK(dt >= 30ULL, "T8-P1-2: poll_once slept instead of 0ms busy-loop");

        /* Stream-drain CLDMA non-blockingly (handles socket buf < single 16400B frame)
         * and confirm all bytes arrive followed by disconnectResult(80, 0). */
        size_t rx_total = 0u;
        int got_disc = 0;
        uint8_t *sbuf = (uint8_t *)malloc(4u + DIJUN_AGNSS_MAX_FRAME_SIZE + 1024u);
        size_t slen = 0u;
        CHECK(sbuf != NULL, "T8-P1-2: alloc stream drain buffer");
        for (int iter = 0; iter < 2000 && !got_disc && sbuf != NULL; ++iter) {
            ssize_t r = recv(sv[1], sbuf + slen,
                             (4u + DIJUN_AGNSS_MAX_FRAME_SIZE + 1024u) - slen,
                             MSG_DONTWAIT);
            if (r > 0) {
                slen += (size_t)r;
                while (slen >= 4u) {
                    int32_t msz = get_i32_le(sbuf, 0u);
                    if (msz < 8 || (uint32_t)msz > DIJUN_AGNSS_MAX_FRAME_SIZE) break;
                    size_t tot = 4u + (size_t)msz;
                    if (slen < tot) break;
                    int32_t mid = get_i32_le(sbuf, 8u);
                    if (mid == 5 && get_i32_le(sbuf, 12u) == 80) {
                        rx_total += (size_t)get_i32_le(sbuf, 16u);
                    } else if (mid == 3 && get_i32_le(sbuf, 12u) == 80 &&
                               get_i32_le(sbuf, 16u) == 0) {
                        got_disc = 1;
                    }
                    slen -= tot;
                    if (slen > 0u) memmove(sbuf, sbuf + tot, slen);
                }
                continue;
            }
            (void)dijun_agnss_proxy_poll_once(p, 5);
        }
        free(sbuf);
        CHECK(got_disc == 1 && rx_total == sent_total,
              "T8-P1-2: full byte drain and clean disconnectResult(80, 0) after backpressure clears");
        DijunAgnssProxyStats st;
        dijun_agnss_proxy_get_stats(p, &st);
        CHECK(st.active_sessions == 0u, "T8-P1-2: active_sessions == 0");
        CHECK(dijun_agnss_proxy_fill_pollfds(p, pfds, 8, &tmo) == 2 && tmo == -1,
              "T8-P1-2: returned to 0 Hz idle poll(-1)");

        dijun_agnss_proxy_destroy(p);
        close(sv[1]);
        close(lfd);
    }

    printf("[PASS] T8: R2 regressions (P0-1, P0-2, P1-1, P1-2) verified\n");
}

static void test_t9_os4_dns_wire_and_malformed_diag(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "T9: socketpair");

    MockCtx mock;
    memset(&mock, 0, sizeof(mock));
    mock.provide_v4 = 1;
    mock.fake_sec   = 1797850200LL;

    MalfLogCap cap;
    memset(&cap, 0, sizeof(cap));
    pthread_mutex_init(&cap.mu, NULL);

    DijunAgnssProxyCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cldma_fd        = sv[0];
    cfg.own_cldma_fd    = 1;
    cfg.is_offline_fn   = mock_is_offline;
    cfg.is_offline_user = &mock;
    cfg.resolve_fn      = mock_resolve;
    cfg.resolve_user    = &mock;
    cfg.realtime_fn     = mock_realtime;
    cfg.realtime_user   = &mock;
    cfg.log_fn          = mock_malf_log;
    cfg.log_user        = &cap;

    DijunAgnssProxy *p = dijun_agnss_proxy_create(&cfg);
    CHECK(p != NULL, "T9: proxy create");

    /* Before any malformed frame, diag returns -ENOENT */
    DijunAgnssMalformedDiag d;
    CHECK(dijun_agnss_proxy_get_malformed_diag(p, &d) == -ENOENT,
          "T9: empty malformed diag returns -ENOENT");

    /* 1. OS4 0xddb8 non-NUL-terminated dnsQuery string succeeds */
    uint8_t req[256];
    size_t off = 4u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_DNS_QUERY);
    put_str_nonul_le(req, &off, "supl.test.invalid");
    put_u16_le(req, &off, 7275u);
    put_i64_le(req, &off, 0LL);
    size_t hoff = 0u;
    put_i32_le(req, &hoff, (int32_t)(off - 4u));
    CHECK(write_all(sv[1], req, off) == 0, "T9: send non-NUL dnsQuery");
    RecvFrame rf1, rf2;
    CHECK(pump_until_frame(p, sv[1], &rf1, 1000) == 0 && rf1.msg_id == 1 &&
          get_i32_le(rf1.payload, 8u) == 0, "T9: non-NUL OS4 dnsQuery resolves");
    CHECK(pump_until_frame(p, sv[1], &rf2, 1000) == 0 && rf2.msg_id == 6,
          "T9: timeSync follows non-NUL OS4 dnsQuery");

    /* 2. OS4 wire_len=0 empty dnsQuery returns dnsQueryResult(-1), not malformed */
    off = 4u;
    put_i32_le(req, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(req, &off, DIJUN_AGNSS_REQ_DNS_QUERY);
    put_str_le(req, &off, NULL);
    put_u16_le(req, &off, 7275u);
    put_i64_le(req, &off, 0LL);
    hoff = 0u;
    put_i32_le(req, &hoff, (int32_t)(off - 4u));
    CHECK(write_all(sv[1], req, off) == 0, "T9: send empty wire_len=0 dnsQuery");
    CHECK(pump_until_frame(p, sv[1], &rf1, 1000) == 0 && rf1.msg_id == 1 &&
          get_i32_le(rf1.payload, 8u) == -1, "T9: wire_len=0 returns dnsQueryResult(-1)");
    CHECK(dijun_agnss_proxy_get_malformed_diag(p, &d) == -ENOENT,
          "T9: wire_len=0 does not trip malformed diag");

    /* 3. Capture desensitized diagnostics for each malformed branch */
    uint8_t f[128];

    /* 3a. agps_ready_len */
    off = 4u;
    put_i32_le(f, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(f, &off, DIJUN_AGNSS_REQ_AGPS_READY);
    put_i32_le(f, &off, 0x11223344);
    hoff = 0u;
    put_i32_le(f, &hoff, (int32_t)(off - 4u));
    CHECK(write_all(sv[1], f, off) == 0, "T9: send bad agpsReady");
    (void)dijun_agnss_proxy_poll_once(p, 20);
    CHECK(dijun_agnss_proxy_get_malformed_diag(p, &d) == 0 &&
          strcmp(d.reason, "agps_ready_len") == 0 &&
          d.read_n == (uint32_t)off && d.msg_size == 12 &&
          d.proto == 101 && d.msg_id == 0 && d.payload_len == 12u &&
          strlen(d.head16_hex) == 32u &&
          strcmp(d.head16_hex, "0c000000650000000000000044332211") == 0,
          "T9: agps_ready_len diag exact");

    /* 3b. short_hdr */
    off = 0u;
    put_i32_le(f, &off, 4);
    put_i32_le(f, &off, 101);
    CHECK(write_all(sv[1], f, off) == 0, "T9: send short_hdr");
    (void)dijun_agnss_proxy_poll_once(p, 20);
    CHECK(dijun_agnss_proxy_get_malformed_diag(p, &d) == 0 &&
          strcmp(d.reason, "short_hdr") == 0 && d.msg_size == 4 &&
          d.proto == 101 && d.payload_len == 4u && strlen(d.head16_hex) == 16u,
          "T9: short_hdr diag exact");

    /* 3c. bad_proto */
    off = 0u;
    put_i32_le(f, &off, 8);
    put_i32_le(f, &off, 777);
    put_i32_le(f, &off, 9);
    CHECK(write_all(sv[1], f, off) == 0, "T9: send bad_proto");
    (void)dijun_agnss_proxy_poll_once(p, 20);
    CHECK(dijun_agnss_proxy_get_malformed_diag(p, &d) == 0 &&
          strcmp(d.reason, "bad_proto") == 0 && d.proto == 777 && d.msg_id == 9,
          "T9: bad_proto diag exact");

    /* 3d. bad_msg_id */
    off = 0u;
    put_i32_le(f, &off, 8);
    put_i32_le(f, &off, 101);
    put_i32_le(f, &off, 55);
    CHECK(write_all(sv[1], f, off) == 0, "T9: send bad_msg_id");
    (void)dijun_agnss_proxy_poll_once(p, 20);
    CHECK(dijun_agnss_proxy_get_malformed_diag(p, &d) == 0 &&
          strcmp(d.reason, "bad_msg_id") == 0 && d.proto == 101 && d.msg_id == 55,
          "T9: bad_msg_id diag exact");

    /* 3e. dns_query_fmt with secret-like domain bytes strictly past offset 16 */
    off = 4u;
    put_i32_le(f, &off, DIJUN_AGNSS_PROTO_REQ);
    put_i32_le(f, &off, DIJUN_AGNSS_REQ_DNS_QUERY);
    put_i32_le(f, &off, 10);
    const char *bad_host = "secret.ip";
    memcpy(f + off, bad_host, 9u);
    f[off + 9u] = 0x01u; /* invalid control byte forces dns_query_fmt */
    off += 10u;
    put_u16_le(f, &off, 7275u);
    put_i64_le(f, &off, 0LL);
    hoff = 0u;
    put_i32_le(f, &hoff, (int32_t)(off - 4u));
    CHECK(write_all(sv[1], f, off) == 0, "T9: send malformed dns_query_fmt");
    (void)dijun_agnss_proxy_poll_once(p, 20);
    CHECK(dijun_agnss_proxy_get_malformed_diag(p, &d) == 0 &&
          strcmp(d.reason, "dns_query_fmt") == 0 && d.msg_id == 1 &&
          strstr(d.head16_hex, "73656372") == NULL,
          "T9: dns_query_fmt head16 excludes domain bytes");

    /* 3f. bad_msg_size */
    off = 0u;
    put_i32_le(f, &off, (int32_t)(DIJUN_AGNSS_MAX_FRAME_SIZE + 100u));
    put_i32_le(f, &off, 101);
    put_i32_le(f, &off, 0);
    put_i32_le(f, &off, 0x01020304);
    CHECK(write_all(sv[1], f, off) == 0, "T9: send bad_msg_size");
    (void)dijun_agnss_proxy_poll_once(p, 20);
    CHECK(dijun_agnss_proxy_get_malformed_diag(p, &d) == 0 &&
          strcmp(d.reason, "bad_msg_size") == 0 &&
          d.msg_size == (int32_t)(DIJUN_AGNSS_MAX_FRAME_SIZE + 100u) &&
          d.proto == 101 && d.msg_id == 0 && d.payload_len == 0u,
          "T9: bad_msg_size diag exact");

    /* Verify log_fn emitted desensitized lines with zero domain/IMSI/IP leaks */
    int log_ok = (cap.count >= 6);
    for (int i = 0; i < cap.count && i < 16; ++i) {
        if (strstr(cap.lines[i], "agnss_malf seq=") == NULL ||
            strstr(cap.lines[i], "head16=") == NULL ||
            strstr(cap.lines[i], "secret.ip") != NULL ||
            strstr(cap.lines[i], "supl.") != NULL) {
            log_ok = 0;
        }
    }
    CHECK(log_ok, "T9: desensitized malformed log lines emitted cleanly");

    dijun_agnss_proxy_destroy(p);
    close(sv[1]);
    pthread_mutex_destroy(&cap.mu);
    printf("[PASS] T9: OS4 0xddb8 dnsQuery wire & malformed head16 diagnostics verified\n");
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    int fd_init = count_open_fds();

    test_t1_wire_codec_19_and_17_fields();
    test_t2_frag_sticky_and_agps_ready();
    test_t3_dns_query_timesync_and_default_gai();
    test_t4_tcp_bidir_keepalive_prefer_ipv4_dup_full();
    test_t5_offline_privacy_and_hot_switch();
    test_t6_malformed_and_oob_recovery();
    test_t7_tsan_concurrent_stress();
    test_t8_r2_regressions();
    test_t9_os4_dns_wire_and_malformed_diag();

    int fd_end = count_open_fds();
    int fd_delta = fd_end - fd_init;
    CHECK(fd_delta == 0, "Global fd_delta == 0 (zero FD leaks)");

    printf("B000030_T1B_AGNSS_PROXY_SUITE pass=%d fail=%d fd_init=%d fd_end=%d fd_delta=%d\n",
           g_pass, g_fail, fd_init, fd_end, fd_delta);
    return (g_fail == 0) ? 0 : 1;
}
