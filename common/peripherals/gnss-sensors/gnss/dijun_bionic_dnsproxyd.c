/* SPDX-License-Identifier: Apache-2.0
 * dijun_bionic_dnsproxyd.c - Minimal Hardened OHOS musl Bionic /dev/socket/dnsproxyd Bridge
 *
 * Bridges Android 15 Bionic libc.so text-protocol DNS requests inside Sidecar
 * (/dev/socket/dnsproxyd) onto HarmonyOS musl getaddrinfo() with:
 *   - Byte-exact Bionic android_getaddrinfo_proxy (222) and android_read_hostent (222) encoding
 *   - Strict Android Bionic <-> musl AI_* and EAI_* ABI translation
 *   - Hard offline_privacy_mode=1 blocking (0 calls to getaddrinfo, 0 B outbound)
 *   - SO_PEERCRED allowlist, bounded 1024 B request line, bounded joinable worker pool,
 *     per-client timeouts, and 0 Hz idle poll(-1) accept loop
 *   - ZERO chmod(), ZERO fchmod(), ZERO abort(), ZERO __emutls
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_bionic_dnsproxyd.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define DNSPROXY_UID_ROOT          0u
#define DNSPROXY_UID_SYSTEM        1000u
#define DNSPROXY_UID_RADIO         1001u
#define DNSPROXY_UID_GPS           1021u
#define DNSPROXY_UID_LOCATION_HOST 1022u
#define DNSPROXY_UID_NETD          1051u
#define DNSPROXY_LISTEN_BACKLOG    128
#define DNSPROXY_LINGER_MAX        64u
#define DNSPROXY_LINGER_TIMEOUT_MS 250
#define DNSPROXY_WORKER_DRAIN_MS   100
#define DNSPROXY_DRAIN_MAX_BYTES   8192u

static int dnsproxy_path_has_dotdot(const char *p)
{
    if (!p || !p[0]) return 1;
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

static uint64_t dnsproxy_boottime_ms(void)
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

static void put_be32(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)((v >> 24) & 0xffu);
    dst[1] = (uint8_t)((v >> 16) & 0xffu);
    dst[2] = (uint8_t)((v >> 8) & 0xffu);
    dst[3] = (uint8_t)(v & 0xffu);
}

int dijun_dnsproxy_bionic_flags_to_host(int32_t bionic_flags)
{
    if (bionic_flags <= 0) return 0;
    uint32_t bf = (uint32_t)bionic_flags;
    int hf = 0;
    if ((bf & DIJUN_BIONIC_AI_PASSIVE) != 0u)     hf |= AI_PASSIVE;
    if ((bf & DIJUN_BIONIC_AI_CANONNAME) != 0u)   hf |= AI_CANONNAME;
    if ((bf & DIJUN_BIONIC_AI_NUMERICHOST) != 0u) hf |= AI_NUMERICHOST;
    if ((bf & DIJUN_BIONIC_AI_NUMERICSERV) != 0u) hf |= AI_NUMERICSERV;
#ifdef AI_V4MAPPED
    if ((bf & DIJUN_BIONIC_AI_V4MAPPED) != 0u)    hf |= AI_V4MAPPED;
#endif
#ifdef AI_ALL
    if ((bf & DIJUN_BIONIC_AI_ALL) != 0u)         hf |= AI_ALL;
#endif
#ifdef AI_ADDRCONFIG
    if ((bf & DIJUN_BIONIC_AI_ADDRCONFIG) != 0u)  hf |= AI_ADDRCONFIG;
#endif
    return hf;
}

uint32_t dijun_dnsproxy_host_flags_to_bionic(int host_flags)
{
    uint32_t bf = 0u;
    if ((host_flags & AI_PASSIVE) != 0)     bf |= DIJUN_BIONIC_AI_PASSIVE;
    if ((host_flags & AI_CANONNAME) != 0)   bf |= DIJUN_BIONIC_AI_CANONNAME;
    if ((host_flags & AI_NUMERICHOST) != 0) bf |= DIJUN_BIONIC_AI_NUMERICHOST;
    if ((host_flags & AI_NUMERICSERV) != 0) bf |= DIJUN_BIONIC_AI_NUMERICSERV;
#ifdef AI_V4MAPPED
    if ((host_flags & AI_V4MAPPED) != 0)    bf |= DIJUN_BIONIC_AI_V4MAPPED;
#endif
#ifdef AI_ALL
    if ((host_flags & AI_ALL) != 0)         bf |= DIJUN_BIONIC_AI_ALL;
#endif
#ifdef AI_ADDRCONFIG
    if ((host_flags & AI_ADDRCONFIG) != 0)  bf |= DIJUN_BIONIC_AI_ADDRCONFIG;
#endif
    return bf;
}

int32_t dijun_dnsproxy_host_eai_to_bionic(int host_eai)
{
    switch (host_eai) {
    case 0:            return 0;
    case EAI_AGAIN:    return DIJUN_BIONIC_EAI_AGAIN;
    case EAI_BADFLAGS: return DIJUN_BIONIC_EAI_BADFLAGS;
    case EAI_FAIL:     return DIJUN_BIONIC_EAI_FAIL;
    case EAI_FAMILY:   return DIJUN_BIONIC_EAI_FAMILY;
    case EAI_MEMORY:   return DIJUN_BIONIC_EAI_MEMORY;
    case EAI_NONAME:   return DIJUN_BIONIC_EAI_NONAME;
    case EAI_SERVICE:  return DIJUN_BIONIC_EAI_SERVICE;
    case EAI_SOCKTYPE: return DIJUN_BIONIC_EAI_SOCKTYPE;
    case EAI_SYSTEM:   return DIJUN_BIONIC_EAI_SYSTEM;
#ifdef EAI_NODATA
#if EAI_NODATA != EAI_NONAME
    case EAI_NODATA:   return DIJUN_BIONIC_EAI_NODATA;
#endif
#endif
    default:           return DIJUN_BIONIC_EAI_NODATA;
    }
}

static int parse_i32_token(const char *tok, int32_t *out)
{
    if (!tok || !tok[0] || !out) return -1;
    errno = 0;
    char *endp = NULL;
    long v = strtol(tok, &endp, 10);
    if (errno != 0 || endp == tok || *endp != '\0') return -1;
    if (v < (long)INT32_MIN || v > (long)INT32_MAX) return -1;
    *out = (int32_t)v;
    return 0;
}

static int parse_u32_token(const char *tok, uint32_t *out)
{
    if (!tok || !tok[0] || !out || tok[0] == '-') return -1;
    errno = 0;
    char *endp = NULL;
    unsigned long v = strtoul(tok, &endp, 10);
    if (errno != 0 || endp == tok || *endp != '\0') return -1;
    if (v > (unsigned long)UINT32_MAX) return -1;
    *out = (uint32_t)v;
    return 0;
}

static int is_valid_token_str(const char *s, size_t max_len)
{
    if (!s || !s[0]) return 0;
    size_t n = 0;
    for (; s[n] != '\0'; ++n) {
        unsigned char c = (unsigned char)s[n];
        if (c <= 0x20u || c >= 0x7Fu) return 0;
        if (n + 1u >= max_len) return 0;
    }
    return 1;
}

int dijun_dnsproxy_parse_request(const char *line, size_t len, DijunDnsParsedReq *out_req)
{
    if (!line || !out_req || len == 0u || len > DIJUN_DNSPROXY_MAX_LINE_BYTES) {
        return -EINVAL;
    }
    memset(out_req, 0, sizeof(*out_req));

    /* Copy up to first NUL/CR/LF and reject embedded control bytes */
    char buf[DIJUN_DNSPROXY_MAX_LINE_BYTES + 1u];
    size_t slen = 0u;
    while (slen < len) {
        unsigned char c = (unsigned char)line[slen];
        if (c == '\0' || c == '\r' || c == '\n') break;
        if (c < 0x20u || c >= 0x7Fu) return -EINVAL;
        buf[slen] = (char)c;
        slen++;
    }
    if (slen == 0u) return -EINVAL;
    buf[slen] = '\0';

    /* Tokenize on ASCII space (strict single/multi-space split, max 10 tokens) */
    char *toks[10];
    int ntoks = 0;
    char *p = buf;
    while (*p != '\0') {
        while (*p == ' ') ++p;
        if (*p == '\0') break;
        if (ntoks >= 10) return -EINVAL;
        toks[ntoks++] = p;
        while (*p != '\0' && *p != ' ') ++p;
        if (*p == ' ') {
            *p = '\0';
            ++p;
        }
    }
    if (ntoks < 4) return -EINVAL;

    if (strcmp(toks[0], "getaddrinfo") == 0) {
        /* OS4 Bionic sends 7 args: host serv flags family socktype proto netid
         * Newer/variant clients may append 8th arg: mark */
        if (ntoks != 8 && ntoks != 9) return -EINVAL;
        const char *host_tok = toks[1];
        const char *serv_tok = toks[2];
        int32_t flags = 0, fam = 0, stype = 0, proto = 0;
        uint32_t netid = 0u, mark = 0u;
        if (parse_i32_token(toks[3], &flags) != 0 ||
            parse_i32_token(toks[4], &fam) != 0 ||
            parse_i32_token(toks[5], &stype) != 0 ||
            parse_i32_token(toks[6], &proto) != 0 ||
            parse_u32_token(toks[7], &netid) != 0) {
            return -EINVAL;
        }
        if (ntoks == 9 && parse_u32_token(toks[8], &mark) != 0) {
            return -EINVAL;
        }
        if (strcmp(host_tok, "^") != 0) {
            if (!is_valid_token_str(host_tok, sizeof(out_req->host))) return -EINVAL;
            snprintf(out_req->host, sizeof(out_req->host), "%s", host_tok);
            out_req->has_host = 1;
        }
        if (strcmp(serv_tok, "^") != 0) {
            if (!is_valid_token_str(serv_tok, sizeof(out_req->serv))) return -EINVAL;
            snprintf(out_req->serv, sizeof(out_req->serv), "%s", serv_tok);
            out_req->has_serv = 1;
        }
        if (!out_req->has_host && !out_req->has_serv) {
            return -EINVAL;
        }
        if (fam != -1 && fam != AF_UNSPEC && fam != AF_INET && fam != AF_INET6) {
            return -EAFNOSUPPORT;
        }
        if (stype != -1 && stype != 0 && stype != SOCK_STREAM &&
            stype != SOCK_DGRAM && stype != SOCK_RAW) {
            return -ESOCKTNOSUPPORT;
        }
        if (proto != -1 && proto != 0 && proto != IPPROTO_TCP &&
            proto != IPPROTO_UDP && proto != IPPROTO_ICMP) {
            return -EPROTONOSUPPORT;
        }
        out_req->kind            = DIJUN_DNS_CMD_GETADDRINFO;
        out_req->bionic_ai_flags = flags;
        out_req->ai_family       = (fam == -1) ? AF_UNSPEC : fam;
        out_req->ai_socktype     = (stype == -1) ? 0 : stype;
        out_req->ai_protocol     = (proto == -1) ? 0 : proto;
        out_req->netid           = netid;
        out_req->mark            = mark;
        return 0;
    }

    if (strcmp(toks[0], "gethostbyname") == 0) {
        /* OS4 Bionic libc.so @ 0x22499: "gethostbyname %u %s %d" (netid name af) */
        if (ntoks != 4) return -EINVAL;
        uint32_t netid = 0u;
        int32_t af = 0;
        if (parse_u32_token(toks[1], &netid) != 0 ||
            parse_i32_token(toks[3], &af) != 0) {
            return -EINVAL;
        }
        if (strcmp(toks[2], "^") == 0 || !is_valid_token_str(toks[2], sizeof(out_req->host))) {
            return -EINVAL;
        }
        if (af != AF_INET && af != AF_INET6 && af != AF_UNSPEC) {
            return -EAFNOSUPPORT;
        }
        out_req->kind            = DIJUN_DNS_CMD_GETHOSTBYNAME;
        out_req->has_host        = 1;
        snprintf(out_req->host, sizeof(out_req->host), "%s", toks[2]);
        out_req->bionic_ai_flags = -1;
        out_req->ai_family       = (af == AF_UNSPEC) ? AF_INET : af;
        out_req->ai_socktype     = SOCK_STREAM;
        out_req->ai_protocol     = 0;
        out_req->netid           = netid;
        return 0;
    }

    return -EOPNOTSUPP;
}

int dijun_dnsproxy_encode_error_reply(int32_t bionic_eai, uint8_t out_buf[8])
{
    if (!out_buf) return -EINVAL;
    out_buf[0] = '4';
    out_buf[1] = '0';
    out_buf[2] = '1';
    out_buf[3] = '\0';
    put_be32(out_buf + 4u, (uint32_t)bionic_eai);
    return 0;
}

int dijun_dnsproxy_encode_gai_reply(const DijunDnsResolvedEntry *entries, size_t count,
                                    uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    if (!out_buf || !out_len || out_cap < 8u) return -EINVAL;
    if (!entries || count == 0u) return -ENOENT;
    if (count > DIJUN_DNSPROXY_MAX_ADDRS) count = DIJUN_DNSPROXY_MAX_ADDRS;

    size_t off = 0u;
    out_buf[off++] = '2';
    out_buf[off++] = '2';
    out_buf[off++] = '2';
    out_buf[off++] = '\0';

    size_t emitted = 0u;
    for (size_t i = 0u; i < count; ++i) {
        const DijunDnsResolvedEntry *e = &entries[i];
        if (e->ai_family == AF_INET) {
            if (e->addrlen < sizeof(struct sockaddr_in) || e->addrlen > 128u ||
                e->addrlen > sizeof(e->addr)) continue;
        } else if (e->ai_family == AF_INET6) {
            if (e->addrlen < sizeof(struct sockaddr_in6) || e->addrlen > 128u ||
                e->addrlen > sizeof(e->addr)) continue;
        } else {
            continue;
        }

        size_t canon_wire_len = 0u;
        if (e->canonname[0] != '\0') {
            canon_wire_len = strnlen(e->canonname, sizeof(e->canonname) - 1u) + 1u;
        }
        /* present(4) + flags(4) + family(4) + socktype(4) + proto(4) +
         * addrlen(4) + addr[addrlen] + canonlen(4) + canon[canon_wire_len] + final_end(4) */
        size_t need = 28u + (size_t)e->addrlen + canon_wire_len + 4u;
        if (off + need > out_cap) break;

        put_be32(out_buf + off, 1u); off += 4u;
        put_be32(out_buf + off, dijun_dnsproxy_host_flags_to_bionic(e->ai_flags)); off += 4u;
        put_be32(out_buf + off, (uint32_t)e->ai_family); off += 4u;
        put_be32(out_buf + off, (uint32_t)e->ai_socktype); off += 4u;
        put_be32(out_buf + off, (uint32_t)e->ai_protocol); off += 4u;
        put_be32(out_buf + off, e->addrlen); off += 4u;
        memcpy(out_buf + off, &e->addr, e->addrlen); off += e->addrlen;
        put_be32(out_buf + off, (uint32_t)canon_wire_len); off += 4u;
        if (canon_wire_len > 0u) {
            memcpy(out_buf + off, e->canonname, canon_wire_len - 1u);
            out_buf[off + canon_wire_len - 1u] = '\0';
            off += canon_wire_len;
        }
        emitted++;
    }

    if (emitted == 0u) return -ENOENT;
    put_be32(out_buf + off, 0u); off += 4u;
    *out_len = off;
    return 0;
}

int dijun_dnsproxy_encode_hostent_reply(const char *query_name, int af,
                                        const DijunDnsResolvedEntry *entries, size_t count,
                                        uint8_t *out_buf, size_t out_cap, size_t *out_len)
{
    if (!query_name || !query_name[0] || !entries || count == 0u || !out_buf || !out_len) {
        return -EINVAL;
    }
    if (af != AF_INET && af != AF_INET6) return -EAFNOSUPPORT;
    uint32_t raw_alen = (af == AF_INET) ? 4u : 16u;

    const char *cname = query_name;
    for (size_t i = 0u; i < count && i < DIJUN_DNSPROXY_MAX_ADDRS; ++i) {
        if (entries[i].ai_family == af && entries[i].canonname[0] != '\0') {
            cname = entries[i].canonname;
            break;
        }
    }
    size_t clen = strnlen(cname, 255u) + 1u;

    /* 4("222\0") + 4(clen) + clen + 4(0 aliases) + 4(af) + 4(raw_alen) + 4(end) */
    size_t off = 0u;
    if (24u + clen > out_cap) return -ENOBUFS;
    out_buf[off++] = '2';
    out_buf[off++] = '2';
    out_buf[off++] = '2';
    out_buf[off++] = '\0';
    put_be32(out_buf + off, (uint32_t)clen); off += 4u;
    memcpy(out_buf + off, cname, clen - 1u);
    out_buf[off + clen - 1u] = '\0';
    off += clen;
    put_be32(out_buf + off, 0u); off += 4u; /* alias terminator */
    put_be32(out_buf + off, (uint32_t)af); off += 4u;
    put_be32(out_buf + off, raw_alen); off += 4u;

    size_t emitted = 0u;
    for (size_t i = 0u; i < count && i < DIJUN_DNSPROXY_MAX_ADDRS; ++i) {
        const DijunDnsResolvedEntry *e = &entries[i];
        if (e->ai_family != af) continue;
        const uint8_t *raw = NULL;
        if (af == AF_INET && e->addrlen >= sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)&e->addr;
            raw = (const uint8_t *)&sin->sin_addr;
        } else if (af == AF_INET6 && e->addrlen >= sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&e->addr;
            raw = (const uint8_t *)&sin6->sin6_addr;
        } else {
            continue;
        }
        if (off + 4u + raw_alen + 4u > out_cap) break;
        put_be32(out_buf + off, raw_alen); off += 4u;
        memcpy(out_buf + off, raw, raw_alen); off += raw_alen;
        emitted++;
    }
    if (emitted == 0u) return -ENOENT;
    put_be32(out_buf + off, 0u); off += 4u;
    *out_len = off;
    return 0;
}

static int default_host_resolve(const char *host,
                                const char *serv,
                                const struct addrinfo *hints,
                                DijunDnsResolvedEntry *out_entries,
                                size_t max_entries,
                                size_t *out_count,
                                void *user)
{
    (void)user;
    if (!out_entries || !out_count || max_entries == 0u) return EAI_FAIL;
    *out_count = 0u;
    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, serv, hints, &res);
    if (rc != 0) return rc;
    size_t n = 0u;
    for (struct addrinfo *ai = res; ai != NULL && n < max_entries; ai = ai->ai_next) {
        if (!ai->ai_addr || ai->ai_addrlen == 0u ||
            ai->ai_addrlen > sizeof(struct sockaddr_storage) ||
            ai->ai_addrlen > 128u) {
            continue;
        }
        if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) continue;
        DijunDnsResolvedEntry *dst = &out_entries[n];
        memset(dst, 0, sizeof(*dst));
        dst->ai_flags    = ai->ai_flags;
        dst->ai_family   = ai->ai_family;
        dst->ai_socktype = ai->ai_socktype;
        dst->ai_protocol = ai->ai_protocol;
        dst->addrlen     = (uint32_t)ai->ai_addrlen;
        memcpy(&dst->addr, ai->ai_addr, ai->ai_addrlen);
        if (ai->ai_canonname && ai->ai_canonname[0]) {
            snprintf(dst->canonname, sizeof(dst->canonname), "%s", ai->ai_canonname);
        }
        n++;
    }
    freeaddrinfo(res);
    *out_count = n;
    return (n > 0u) ? 0 : EAI_NONAME;
}

static int send_all_timeout(int fd, const uint8_t *buf, size_t len, int timeout_ms)
{
    size_t off = 0u;
    uint64_t deadline = dnsproxy_boottime_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : DIJUN_DNSPROXY_IO_TIMEOUT_MS);
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            uint64_t now = dnsproxy_boottime_ms();
            if (now >= deadline) return -ETIMEDOUT;
            int rem = (int)(deadline - now);
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int prc = poll(&pfd, 1, rem);
            if (prc <= 0) return (prc == 0) ? -ETIMEDOUT : -errno;
            if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) return -EPIPE;
            continue;
        }
        return (n == 0) ? -EPIPE : -errno;
    }
    return 0;
}

static int recv_request_line(int fd, char *out_buf, size_t cap, size_t *out_len, int timeout_ms)
{
    size_t off = 0u;
    uint64_t deadline = dnsproxy_boottime_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : DIJUN_DNSPROXY_IO_TIMEOUT_MS);
    while (off < cap) {
        uint64_t now = dnsproxy_boottime_ms();
        if (now >= deadline) return -ETIMEDOUT;
        int rem = (int)(deadline - now);
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, rem);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (prc == 0) return -ETIMEDOUT;
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
            return -EPIPE;
        }

        ssize_t n = recv(fd, out_buf + off, cap - off, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -errno;
        }
        if (n == 0) {
            if (off > 0u) {
                *out_len = off;
                return 0;
            }
            return -EPIPE;
        }
        size_t prev = off;
        off += (size_t)n;
        for (size_t i = prev; i < off; ++i) {
            if (out_buf[i] == '\0' || out_buf[i] == '\n') {
                *out_len = i + 1u;
                return 0;
            }
        }
    }
    /* Exceeded max line length without terminator */
    return -EMSGSIZE;
}

static int check_dnsproxy_peer_cred(int cfd, int allow_self_uid)
{
    struct ucred cred;
    socklen_t clen = (socklen_t)sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
        return -errno;
    }
    if (cred.uid == DNSPROXY_UID_ROOT ||
        cred.uid == DNSPROXY_UID_SYSTEM ||
        cred.uid == DNSPROXY_UID_RADIO ||
        cred.uid == DNSPROXY_UID_GPS ||
        cred.uid == DNSPROXY_UID_LOCATION_HOST ||
        cred.uid == DNSPROXY_UID_NETD ||
        (allow_self_uid && cred.uid == geteuid())) {
        return 0;
    }
    return -EACCES;
}

typedef struct {
    DijunBionicDnsProxy *owner;
    pthread_t            tid;
    int                  cfd;
    int                  state; /* 0 = free, 1 = running, 2 = finished_unjoined */
} DnsWorkerSlot;

struct DijunBionicDnsProxy {
    char                   sock_path[108];
    int                    listen_fd;
    int                    wake_pipe[2];
    int                    allow_self_uid;
    int                    io_timeout_ms;
    uint32_t               max_workers;
    DijunDnsOfflineCheckFn is_offline_fn;
    void                  *is_offline_user;
    DijunDnsOfflineCheckFn is_net_down_fn;
    void                  *is_net_down_user;
    DijunDnsResolveFn      resolve_fn;
    void                  *resolve_user;

    pthread_t              accept_tid;
    int                    accept_started;
    atomic_int             stop_flag;

    pthread_mutex_t        slot_mu;
    DnsWorkerSlot          slots[DIJUN_DNSPROXY_MAX_WORKERS];

    atomic_uint_fast64_t   total_queries;
    atomic_uint_fast64_t   ok_queries;
    atomic_uint_fast64_t   privacy_blocked;
    atomic_uint_fast64_t   net_down_blocked;
    atomic_uint_fast64_t   err_queries;
    atomic_uint_fast64_t   rejected_peers;
    atomic_uint_fast64_t   dropped_busy;
};

static void handle_client_fd(DijunBionicDnsProxy *p, int cfd)
{
    int tmo = (p->io_timeout_ms > 0) ? p->io_timeout_ms : DIJUN_DNSPROXY_IO_TIMEOUT_MS;

    char req_line[DIJUN_DNSPROXY_MAX_LINE_BYTES];
    size_t req_len = 0u;
    uint8_t err_reply[8];
    if (recv_request_line(cfd, req_line, sizeof(req_line), &req_len, tmo) != 0) {
        atomic_fetch_add(&p->err_queries, 1u);
        (void)dijun_dnsproxy_encode_error_reply(DIJUN_BIONIC_EAI_FAIL, err_reply);
        (void)send_all_timeout(cfd, err_reply, sizeof(err_reply), tmo);
        return;
    }

    DijunDnsParsedReq req;
    int prc = dijun_dnsproxy_parse_request(req_line, req_len, &req);
    if (prc != 0) {
        atomic_fetch_add(&p->err_queries, 1u);
        int32_t eai = (prc == -EAFNOSUPPORT) ? DIJUN_BIONIC_EAI_FAMILY
                    : (prc == -ESOCKTNOSUPPORT) ? DIJUN_BIONIC_EAI_SOCKTYPE
                    : DIJUN_BIONIC_EAI_FAIL;
        (void)dijun_dnsproxy_encode_error_reply(eai, err_reply);
        (void)send_all_timeout(cfd, err_reply, sizeof(err_reply), tmo);
        return;
    }

    /* Hard privacy gate: 0 B outbound when offline_privacy_mode=1 */
    if (p->is_offline_fn && p->is_offline_fn(p->is_offline_user) != 0) {
        atomic_fetch_add(&p->total_queries, 1u);
        atomic_fetch_add(&p->privacy_blocked, 1u);
        (void)dijun_dnsproxy_encode_error_reply(DIJUN_BIONIC_EAI_FAIL, err_reply);
        (void)send_all_timeout(cfd, err_reply, sizeof(err_reply), tmo);
        return;
    }

    /* No-network gate: short-circuit before getaddrinfo() and before total_queries
     * so offline cold-start Q-EPO DNS queries stay strictly 0 with zero blocking. */
    if (p->is_net_down_fn && p->is_net_down_fn(p->is_net_down_user) != 0) {
        atomic_fetch_add(&p->net_down_blocked, 1u);
        (void)dijun_dnsproxy_encode_error_reply(DIJUN_BIONIC_EAI_FAIL, err_reply);
        (void)send_all_timeout(cfd, err_reply, sizeof(err_reply), tmo);
        return;
    }

    atomic_fetch_add(&p->total_queries, 1u);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_flags    = dijun_dnsproxy_bionic_flags_to_host(req.bionic_ai_flags);
    hints.ai_family   = req.ai_family;
    hints.ai_socktype = req.ai_socktype;
    hints.ai_protocol = req.ai_protocol;

    DijunDnsResolvedEntry *entries = (DijunDnsResolvedEntry *)calloc(
        DIJUN_DNSPROXY_MAX_ADDRS, sizeof(DijunDnsResolvedEntry));
    uint8_t *reply_buf = (uint8_t *)malloc(16384u);
    if (!entries || !reply_buf) {
        free(entries);
        free(reply_buf);
        atomic_fetch_add(&p->err_queries, 1u);
        (void)dijun_dnsproxy_encode_error_reply(DIJUN_BIONIC_EAI_MEMORY, err_reply);
        (void)send_all_timeout(cfd, err_reply, sizeof(err_reply), tmo);
        return;
    }

    size_t n_entries = 0u;
    DijunDnsResolveFn rfn = p->resolve_fn ? p->resolve_fn : default_host_resolve;
    int rrc = rfn(req.has_host ? req.host : NULL,
                  req.has_serv ? req.serv : NULL,
                  &hints,
                  entries, DIJUN_DNSPROXY_MAX_ADDRS, &n_entries,
                  p->resolve_user);
    if (rrc != 0 || n_entries == 0u) {
        free(entries);
        free(reply_buf);
        atomic_fetch_add(&p->err_queries, 1u);
        int32_t beai = (rrc != 0) ? dijun_dnsproxy_host_eai_to_bionic(rrc) : DIJUN_BIONIC_EAI_NODATA;
        (void)dijun_dnsproxy_encode_error_reply(beai, err_reply);
        (void)send_all_timeout(cfd, err_reply, sizeof(err_reply), tmo);
        return;
    }

    size_t rlen = 0u;
    int erc = -EINVAL;
    if (req.kind == DIJUN_DNS_CMD_GETADDRINFO) {
        erc = dijun_dnsproxy_encode_gai_reply(entries, n_entries, reply_buf, 16384u, &rlen);
    } else if (req.kind == DIJUN_DNS_CMD_GETHOSTBYNAME) {
        erc = dijun_dnsproxy_encode_hostent_reply(req.host, req.ai_family,
                                                  entries, n_entries,
                                                  reply_buf, 16384u, &rlen);
    }
    if (erc == 0 && rlen > 0u) {
        if (send_all_timeout(cfd, reply_buf, rlen, tmo) == 0) {
            atomic_fetch_add(&p->ok_queries, 1u);
        } else {
            atomic_fetch_add(&p->err_queries, 1u);
        }
    } else {
        atomic_fetch_add(&p->err_queries, 1u);
        (void)dijun_dnsproxy_encode_error_reply(DIJUN_BIONIC_EAI_NODATA, err_reply);
        (void)send_all_timeout(cfd, err_reply, sizeof(err_reply), tmo);
    }
    free(entries);
    free(reply_buf);
}

static void dnsproxy_graceful_drain_and_close(int cfd, int timeout_ms)
{
    if (cfd < 0) return;
    (void)shutdown(cfd, SHUT_WR);
    uint8_t discard[256];
    size_t drained = 0u;
    uint64_t deadline = dnsproxy_boottime_ms() +
                        (uint64_t)(timeout_ms > 0 ? timeout_ms : DNSPROXY_WORKER_DRAIN_MS);
    while (drained < DNSPROXY_DRAIN_MAX_BYTES) {
        ssize_t n = recv(cfd, discard, sizeof(discard), MSG_DONTWAIT);
        if (n > 0) {
            drained += (size_t)n;
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) break;
        uint64_t now = dnsproxy_boottime_ms();
        if (now >= deadline) break;
        int rem = (int)(deadline - now);
        struct pollfd pfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, rem);
        if (prc <= 0) break;
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) break;
    }
    close(cfd);
}

static void *dnsproxy_worker_main(void *arg)
{
    DnsWorkerSlot *slot = (DnsWorkerSlot *)arg;
    DijunBionicDnsProxy *p = slot->owner;
    int cfd = slot->cfd;

    handle_client_fd(p, cfd);
    /* Gracefully half-close write side and drain remaining client bytes so
     * AF_UNIX SOCK_STREAM never raises EPIPE/ECONNRESET on early 401 or normal replies. */
    dnsproxy_graceful_drain_and_close(cfd, DNSPROXY_WORKER_DRAIN_MS);

    pthread_mutex_lock(&p->slot_mu);
    slot->cfd   = -1;
    slot->state = 2; /* finished_unjoined */
    pthread_mutex_unlock(&p->slot_mu);

    /* R2-1: Wake accept thread immediately so finished workers are joined within <1ms
     * instead of lingering unjoined during #10B deep sleep while preserving 0 Hz idle poll(-1). */
    if (p->wake_pipe[1] >= 0) {
        uint8_t b = 'R';
        ssize_t wr = write(p->wake_pipe[1], &b, 1u);
        (void)wr;
    }
    return NULL;
}

typedef struct {
    int      fd;
    uint8_t  reply[8];
    size_t   tx_off;
    int      wr_shut;
    size_t   rx_drained;
    uint64_t deadline_ms;
} DnsLingerSlot;

static void linger_close_slot(DnsLingerSlot *s)
{
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    s->tx_off      = 0u;
    s->wr_shut     = 0;
    s->rx_drained  = 0u;
    s->deadline_ms = 0ULL;
}

/* Advance a non-blocking lingering early-reply slot; returns 1 when closed/finished. */
static int linger_step_slot(DnsLingerSlot *s)
{
    if (s->fd < 0) return 1;
    while (s->tx_off < sizeof(s->reply)) {
        ssize_t sn = send(s->fd, s->reply + s->tx_off, sizeof(s->reply) - s->tx_off,
                          MSG_NOSIGNAL | MSG_DONTWAIT);
        if (sn > 0) {
            s->tx_off += (size_t)sn;
            continue;
        }
        if (sn < 0 && errno == EINTR) continue;
        if (sn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        linger_close_slot(s);
        return 1;
    }
    if (s->tx_off == sizeof(s->reply) && !s->wr_shut) {
        (void)shutdown(s->fd, SHUT_WR);
        s->wr_shut = 1;
    }
    uint8_t discard[256];
    while (s->rx_drained < DNSPROXY_DRAIN_MAX_BYTES) {
        ssize_t rn = recv(s->fd, discard, sizeof(discard), MSG_DONTWAIT);
        if (rn > 0) {
            s->rx_drained += (size_t)rn;
            continue;
        }
        if (rn == 0) {
            /* Peer closed cleanly; finish immediately if reply has been flushed. */
            if (s->tx_off == sizeof(s->reply)) {
                linger_close_slot(s);
                return 1;
            }
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        linger_close_slot(s);
        return 1;
    }
    if (s->rx_drained >= DNSPROXY_DRAIN_MAX_BYTES && s->tx_off == sizeof(s->reply)) {
        linger_close_slot(s);
        return 1;
    }
    if (dnsproxy_boottime_ms() >= s->deadline_ms) {
        linger_close_slot(s);
        return 1;
    }
    return 0;
}

static void linger_enqueue_early_reply(DnsLingerSlot *slots, int cfd, int32_t bionic_eai)
{
    DnsLingerSlot tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.fd          = cfd;
    tmp.deadline_ms = dnsproxy_boottime_ms() + (uint64_t)DNSPROXY_LINGER_TIMEOUT_MS;
    (void)dijun_dnsproxy_encode_error_reply(bionic_eai, tmp.reply);
    if (linger_step_slot(&tmp)) return;

    int chosen = -1;
    int oldest = 0;
    for (size_t i = 0u; i < DNSPROXY_LINGER_MAX; ++i) {
        if (slots[i].fd < 0) {
            chosen = (int)i;
            break;
        }
        if (slots[i].deadline_ms < slots[oldest].deadline_ms) {
            oldest = (int)i;
        }
    }
    if (chosen < 0) {
        linger_close_slot(&slots[oldest]);
        chosen = oldest;
    }
    slots[chosen] = tmp;
}

static void reap_finished_slots(DijunBionicDnsProxy *p)
{
    for (uint32_t i = 0u; i < p->max_workers; ++i) {
        pthread_t tid;
        int need_join = 0;
        pthread_mutex_lock(&p->slot_mu);
        if (p->slots[i].state == 2) {
            tid = p->slots[i].tid;
            p->slots[i].state = 0;
            need_join = 1;
        }
        pthread_mutex_unlock(&p->slot_mu);
        if (need_join) {
            (void)pthread_join(tid, NULL);
        }
    }
}

static void *dnsproxy_accept_main(void *arg)
{
    DijunBionicDnsProxy *p = (DijunBionicDnsProxy *)arg;
    DnsLingerSlot linger[DNSPROXY_LINGER_MAX];
    for (size_t i = 0u; i < DNSPROXY_LINGER_MAX; ++i) {
        memset(&linger[i], 0, sizeof(linger[i]));
        linger[i].fd = -1;
    }

    while (!atomic_load(&p->stop_flag)) {
        struct pollfd pfds[2u + DNSPROXY_LINGER_MAX];
        size_t lmap[DNSPROXY_LINGER_MAX];
        pfds[0].fd = p->listen_fd;    pfds[0].events = POLLIN; pfds[0].revents = 0;
        pfds[1].fd = p->wake_pipe[0]; pfds[1].events = POLLIN; pfds[1].revents = 0;
        nfds_t nfds = 2u;
        int poll_tmo = -1; /* Strictly 0 Hz wakeups when idle & no pending linger closes */
        uint64_t now = dnsproxy_boottime_ms();
        for (size_t i = 0u; i < DNSPROXY_LINGER_MAX; ++i) {
            if (linger[i].fd < 0) continue;
            if (now >= linger[i].deadline_ms) {
                linger_close_slot(&linger[i]);
                continue;
            }
            int rem = (int)(linger[i].deadline_ms - now);
            if (rem < 1) rem = 1;
            if (poll_tmo < 0 || rem < poll_tmo) poll_tmo = rem;
            lmap[nfds - 2u] = i;
            pfds[nfds].fd = linger[i].fd;
            pfds[nfds].events = (linger[i].tx_off < sizeof(linger[i].reply)) ? (POLLOUT | POLLIN) : POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        int prc = poll(pfds, nfds, poll_tmo);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        /* Step active non-blocking lingering early-reply slots before accepting new bursts */
        for (nfds_t k = 2u; k < nfds; ++k) {
            size_t idx = lmap[k - 2u];
            if (linger[idx].fd < 0) continue;
            if (pfds[k].revents != 0 || dnsproxy_boottime_ms() >= linger[idx].deadline_ms) {
                (void)linger_step_slot(&linger[idx]);
            }
        }
        for (size_t i = 0u; i < DNSPROXY_LINGER_MAX; ++i) {
            if (linger[i].fd >= 0 && dnsproxy_boottime_ms() >= linger[i].deadline_ms) {
                linger_close_slot(&linger[i]);
            }
        }
        if ((pfds[1].revents & POLLIN) != 0) {
            uint8_t drain[32];
            while (read(p->wake_pipe[0], drain, sizeof(drain)) > 0) {}
            reap_finished_slots(p);
            if (atomic_load(&p->stop_flag)) break;
        }
        if ((pfds[0].revents & POLLIN) == 0) continue;

        for (int burst = 0; burst < 64 && !atomic_load(&p->stop_flag); ++burst) {
            int cfd = accept4(p->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                break;
            }
            if (check_dnsproxy_peer_cred(cfd, p->allow_self_uid) != 0) {
                atomic_fetch_add(&p->rejected_peers, 1u);
                close(cfd);
                continue;
            }

            reap_finished_slots(p);

            int slot_idx = -1;
            pthread_mutex_lock(&p->slot_mu);
            for (uint32_t i = 0u; i < p->max_workers; ++i) {
                if (p->slots[i].state == 0) {
                    p->slots[i].owner = p;
                    p->slots[i].cfd   = cfd;
                    p->slots[i].state = 1;
                    slot_idx = (int)i;
                    break;
                }
            }
            pthread_mutex_unlock(&p->slot_mu);

            if (slot_idx < 0) {
                /* Non-blocking 401 reply + SHUT_WR + lingering request drain so slow
                 * peers never stall accept and concurrent AF_UNIX clients never hit EPIPE/ECONNRESET. */
                atomic_fetch_add(&p->dropped_busy, 1u);
                linger_enqueue_early_reply(linger, cfd, DIJUN_BIONIC_EAI_AGAIN);
                continue;
            }

            if (pthread_create(&p->slots[slot_idx].tid, NULL, dnsproxy_worker_main,
                               &p->slots[slot_idx]) != 0) {
                pthread_mutex_lock(&p->slot_mu);
                p->slots[slot_idx].cfd   = -1;
                p->slots[slot_idx].state = 0;
                pthread_mutex_unlock(&p->slot_mu);
                atomic_fetch_add(&p->dropped_busy, 1u);
                linger_enqueue_early_reply(linger, cfd, DIJUN_BIONIC_EAI_AGAIN);
            }
        }
    }

    for (size_t i = 0u; i < DNSPROXY_LINGER_MAX; ++i) {
        linger_close_slot(&linger[i]);
    }

    /* Join every remaining active/finished worker before accept thread exits */
    for (uint32_t i = 0u; i < p->max_workers; ++i) {
        pthread_t tid;
        int need_join = 0;
        pthread_mutex_lock(&p->slot_mu);
        if (p->slots[i].state != 0) {
            tid = p->slots[i].tid;
            need_join = 1;
        }
        pthread_mutex_unlock(&p->slot_mu);
        if (need_join) {
            (void)pthread_join(tid, NULL);
            pthread_mutex_lock(&p->slot_mu);
            p->slots[i].state = 0;
            p->slots[i].cfd   = -1;
            pthread_mutex_unlock(&p->slot_mu);
        }
    }
    return NULL;
}

DijunBionicDnsProxy *dijun_bionic_dnsproxyd_start(const DijunDnsProxyCfg *cfg)
{
    if (!cfg || !cfg->sock_path || !cfg->sock_path[0]) return NULL;
    if (dnsproxy_path_has_dotdot(cfg->sock_path)) return NULL;

    struct sockaddr_un addr;
    size_t plen = strlen(cfg->sock_path);
    if (plen >= sizeof(addr.sun_path)) return NULL;

    DijunBionicDnsProxy *p = (DijunBionicDnsProxy *)calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->listen_fd     = -1;
    p->wake_pipe[0]  = -1;
    p->wake_pipe[1]  = -1;
    p->allow_self_uid = cfg->allow_self_uid ? 1 : 0;
    p->io_timeout_ms  = (cfg->io_timeout_ms > 0) ? cfg->io_timeout_ms : DIJUN_DNSPROXY_IO_TIMEOUT_MS;
    p->max_workers    = (cfg->max_workers > 0u && cfg->max_workers <= DIJUN_DNSPROXY_MAX_WORKERS)
                            ? cfg->max_workers
                            : DIJUN_DNSPROXY_MAX_WORKERS;
    p->is_offline_fn    = cfg->is_offline_fn;
    p->is_offline_user  = cfg->is_offline_user;
    p->is_net_down_fn   = cfg->is_net_down_fn;
    p->is_net_down_user = cfg->is_net_down_user;
    p->resolve_fn       = cfg->resolve_fn;
    p->resolve_user     = cfg->resolve_user;
    memcpy(p->sock_path, cfg->sock_path, plen + 1u);
    for (uint32_t i = 0u; i < DIJUN_DNSPROXY_MAX_WORKERS; ++i) {
        p->slots[i].cfd = -1;
    }

    if (pthread_mutex_init(&p->slot_mu, NULL) != 0) {
        free(p);
        return NULL;
    }
    if (pipe2(p->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        pthread_mutex_destroy(&p->slot_mu);
        free(p);
        return NULL;
    }

    struct stat st;
    if (lstat(p->sock_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            close(p->wake_pipe[0]);
            close(p->wake_pipe[1]);
            pthread_mutex_destroy(&p->slot_mu);
            free(p);
            return NULL;
        }
        (void)unlink(p->sock_path);
    }

    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        close(p->wake_pipe[0]);
        close(p->wake_pipe[1]);
        pthread_mutex_destroy(&p->slot_mu);
        free(p);
        return NULL;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, p->sock_path, plen + 1u);

    /* Atomic 0666 socket creation via umask(0111) synchronously before accept thread starts;
     * restores 0022 immediately — ZERO chmod/fchmod, ZERO multi-thread umask race! */
    mode_t old_mask = umask(0111);
    int brc = bind(lfd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr));
    (void)umask(old_mask);
    if (brc != 0 || listen(lfd, DNSPROXY_LISTEN_BACKLOG) != 0) {
        close(lfd);
        (void)unlink(p->sock_path);
        close(p->wake_pipe[0]);
        close(p->wake_pipe[1]);
        pthread_mutex_destroy(&p->slot_mu);
        free(p);
        return NULL;
    }
    p->listen_fd = lfd;

    if (pthread_create(&p->accept_tid, NULL, dnsproxy_accept_main, p) != 0) {
        close(p->listen_fd);
        (void)unlink(p->sock_path);
        close(p->wake_pipe[0]);
        close(p->wake_pipe[1]);
        pthread_mutex_destroy(&p->slot_mu);
        free(p);
        return NULL;
    }
    p->accept_started = 1;
    return p;
}

void dijun_bionic_dnsproxyd_stop(DijunBionicDnsProxy *p)
{
    if (!p) return;
    atomic_store(&p->stop_flag, 1);
    if (p->wake_pipe[1] >= 0) {
        uint8_t b = 'S';
        ssize_t wr = write(p->wake_pipe[1], &b, 1u);
        (void)wr;
    }
    if (p->accept_started) {
        (void)pthread_join(p->accept_tid, NULL);
        p->accept_started = 0;
    }
    if (p->listen_fd >= 0) {
        close(p->listen_fd);
        p->listen_fd = -1;
    }
    struct stat st;
    if (p->sock_path[0] && lstat(p->sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
        (void)unlink(p->sock_path);
    }
    if (p->wake_pipe[0] >= 0) close(p->wake_pipe[0]);
    if (p->wake_pipe[1] >= 0) close(p->wake_pipe[1]);
    p->wake_pipe[0] = -1;
    p->wake_pipe[1] = -1;
    pthread_mutex_destroy(&p->slot_mu);
    free(p);
}

void dijun_bionic_dnsproxyd_get_stats(const DijunBionicDnsProxy *p, DijunDnsProxyStats *out_stats)
{
    if (!out_stats) return;
    memset(out_stats, 0, sizeof(*out_stats));
    if (!p) return;
    out_stats->total_queries    = atomic_load(&p->total_queries);
    out_stats->ok_queries       = atomic_load(&p->ok_queries);
    out_stats->privacy_blocked  = atomic_load(&p->privacy_blocked);
    out_stats->net_down_blocked = atomic_load(&p->net_down_blocked);
    out_stats->err_queries      = atomic_load(&p->err_queries);
    out_stats->rejected_peers  = atomic_load(&p->rejected_peers);
    out_stats->dropped_busy    = atomic_load(&p->dropped_busy);
}

#ifdef DIJUN_BIONIC_DNSPROXYD_MAIN
#include "dijun_nlp_resolver.h"

#define DNSPROXYD_BUILD_ID "fix-r3p1-h1-dnsproxyd-20261207"
static volatile sig_atomic_t g_dns_stop = 0;
static int g_dns_sig_pipe[2] = { -1, -1 };

static void on_dns_sig(int sig)
{
    int saved = errno;
    (void)sig;
    g_dns_stop = 1;
    if (g_dns_sig_pipe[1] >= 0) {
        uint8_t b = 1u;
        ssize_t wr = write(g_dns_sig_pipe[1], &b, 1u);
        (void)wr;
    }
    errno = saved;
}

typedef struct {
    char            conf_path[DIJUN_NLP_PATH_MAX];
    pthread_mutex_t mu;
    DijunNlpResolver *nlp;
} StandalonePrivacyCtx;

static int standalone_is_offline(void *user)
{
    StandalonePrivacyCtx *ctx = (StandalonePrivacyCtx *)user;
    if (!ctx || !ctx->nlp) return 0;
    pthread_mutex_lock(&ctx->mu);
    (void)dijun_nlp_reload_privacy_conf(ctx->nlp, 0);
    int off = ctx->nlp->cfg.offline_privacy_mode ? 1 : 0;
    pthread_mutex_unlock(&ctx->mu);
    return off;
}

int main(int argc, char **argv)
{
    const char *sock_path = "/dev/unix/socket/dijun/bionic_dnsproxyd";
    const char *priv_path = DIJUN_NLP_PRIVACY_DEFAULT_CONF;
    int allow_self = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--version") == 0) {
            printf("dijun_bionic_dnsproxyd %s\n", DNSPROXYD_BUILD_ID);
            return 0;
        } else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--privacy-conf") == 0 && i + 1 < argc) {
            priv_path = argv[++i];
        } else if (strcmp(argv[i], "--allow-self-uid") == 0) {
            allow_self = 1;
        }
    }

    if (pipe2(g_dns_sig_pipe, O_NONBLOCK | O_CLOEXEC) != 0) return 1;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = SIG_IGN;
    (void)sigaction(SIGPIPE, &sa, NULL);
    sa.sa_handler = on_dns_sig;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    StandalonePrivacyCtx pctx;
    memset(&pctx, 0, sizeof(pctx));
    (void)pthread_mutex_init(&pctx.mu, NULL);
    pctx.nlp = (DijunNlpResolver *)calloc(1, sizeof(*pctx.nlp));
    if (pctx.nlp) {
        dijun_nlp_config_defaults(&pctx.nlp->cfg);
        snprintf(pctx.nlp->cfg.privacy_conf_path, sizeof(pctx.nlp->cfg.privacy_conf_path),
                 "%s", priv_path);
        (void)dijun_nlp_reload_privacy_conf(pctx.nlp, 1);
    }

    DijunDnsProxyCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sock_path       = sock_path;
    cfg.allow_self_uid  = allow_self;
    cfg.io_timeout_ms   = DIJUN_DNSPROXY_IO_TIMEOUT_MS;
    cfg.max_workers     = DIJUN_DNSPROXY_MAX_WORKERS;
    cfg.is_offline_fn   = standalone_is_offline;
    cfg.is_offline_user = &pctx;

    DijunBionicDnsProxy *proxy = dijun_bionic_dnsproxyd_start(&cfg);
    if (!proxy) {
        free(pctx.nlp);
        pthread_mutex_destroy(&pctx.mu);
        close(g_dns_sig_pipe[0]);
        close(g_dns_sig_pipe[1]);
        return 1;
    }

    while (!g_dns_stop) {
        struct pollfd pfd = { .fd = g_dns_sig_pipe[0], .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, -1);
        if (prc < 0 && errno == EINTR) continue;
        if (prc > 0 && (pfd.revents & POLLIN) != 0) {
            uint8_t drain[32];
            while (read(g_dns_sig_pipe[0], drain, sizeof(drain)) > 0) {}
        }
    }

    dijun_bionic_dnsproxyd_stop(proxy);
    free(pctx.nlp);
    pthread_mutex_destroy(&pctx.mu);
    close(g_dns_sig_pipe[0]);
    close(g_dns_sig_pipe[1]);
    return 0;
}
#endif /* DIJUN_BIONIC_DNSPROXYD_MAIN */
