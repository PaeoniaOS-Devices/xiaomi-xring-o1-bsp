/* SPDX-License-Identifier: Apache-2.0
 * dijun_bionic_dnsproxyd.h - Minimal Hardened OHOS musl Bionic /dev/socket/dnsproxyd Bridge
 *
 * Byte-exact wire compatibility with OS4.0.5.0 Android 15 Bionic libc.so:
 *   - android_getaddrinfo_proxy (0xa9920..0xa9cb4):
 *       req : "getaddrinfo <host> <serv> <ai_flags> <ai_family> <ai_socktype> <ai_protocol> <netid> [<mark>]\0"
 *       resp: "222\0" + repeat { BE32(1), BE32(flags), BE32(family), BE32(socktype), BE32(proto),
 *                                BE32(addrlen), raw sockaddr[addrlen], BE32(canonlen), canon[canonlen] }
 *             + BE32(0)
 *       err : "401\0" + BE32(bionic_eai)
 *   - gethostbyname_internal / android_read_hostent (0xac314, 0xad35c..0xad6b0):
 *       req : "gethostbyname <netid> <name> <af>\0"
 *       resp: "222\0" + BE32(namelen) + name + BE32(0) [aliases] + BE32(af) + BE32(addrlen)
 *             + repeat { BE32(addrlen), raw addr } + BE32(0)
 *
 * Performs strict Android Bionic <-> OHOS musl AI_* and EAI_* ABI translation,
 * enforces offline_privacy_mode=1 (0 B outbound), bounded concurrency (joinable
 * worker slots), per-connection timeouts, SO_PEERCRED allowlist, and 0 Hz idle poll(-1).
 *
 * ZERO chmod(), ZERO fchmod(), ZERO abort(), ZERO __emutls.
 */
#ifndef DIJUN_BIONIC_DNSPROXYD_H
#define DIJUN_BIONIC_DNSPROXYD_H

#include <netdb.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_DNSPROXY_MAX_LINE_BYTES  1024u
#define DIJUN_DNSPROXY_MAX_WORKERS     8u
#define DIJUN_DNSPROXY_MAX_ADDRS       32u
#define DIJUN_DNSPROXY_IO_TIMEOUT_MS   2000

/* Android Bionic netdb.h AI_* bit definitions (verified from NDK r30 api35) */
#define DIJUN_BIONIC_AI_PASSIVE        0x00000001u
#define DIJUN_BIONIC_AI_CANONNAME      0x00000002u
#define DIJUN_BIONIC_AI_NUMERICHOST    0x00000004u
#define DIJUN_BIONIC_AI_NUMERICSERV    0x00000008u
#define DIJUN_BIONIC_AI_ALL            0x00000100u
#define DIJUN_BIONIC_AI_V4MAPPED_CFG   0x00000200u
#define DIJUN_BIONIC_AI_ADDRCONFIG     0x00000400u
#define DIJUN_BIONIC_AI_V4MAPPED       0x00000800u

/* Android Bionic netdb.h EAI_* positive return codes */
#define DIJUN_BIONIC_EAI_AGAIN         2
#define DIJUN_BIONIC_EAI_BADFLAGS      3
#define DIJUN_BIONIC_EAI_FAIL          4
#define DIJUN_BIONIC_EAI_FAMILY        5
#define DIJUN_BIONIC_EAI_MEMORY        6
#define DIJUN_BIONIC_EAI_NODATA        7
#define DIJUN_BIONIC_EAI_NONAME        8
#define DIJUN_BIONIC_EAI_SERVICE       9
#define DIJUN_BIONIC_EAI_SOCKTYPE      10
#define DIJUN_BIONIC_EAI_SYSTEM        11

typedef enum {
    DIJUN_DNS_CMD_INVALID       = 0,
    DIJUN_DNS_CMD_GETADDRINFO   = 1,
    DIJUN_DNS_CMD_GETHOSTBYNAME = 2,
} DijunDnsCmdKind;

typedef struct {
    DijunDnsCmdKind kind;
    int             has_host;
    int             has_serv;
    char            host[256];
    char            serv[64];
    int32_t         bionic_ai_flags;
    int32_t         ai_family;
    int32_t         ai_socktype;
    int32_t         ai_protocol;
    uint32_t        netid;
    uint32_t        mark;
} DijunDnsParsedReq;

typedef struct {
    int32_t                 ai_flags;   /* Host libc AI_* flags */
    int32_t                 ai_family;
    int32_t                 ai_socktype;
    int32_t                 ai_protocol;
    uint32_t                addrlen;
    struct sockaddr_storage addr;
    char                    canonname[256];
} DijunDnsResolvedEntry;

typedef int (*DijunDnsOfflineCheckFn)(void *user);
typedef int (*DijunDnsResolveFn)(const char *host,
                                 const char *serv,
                                 const struct addrinfo *hints,
                                 DijunDnsResolvedEntry *out_entries,
                                 size_t max_entries,
                                 size_t *out_count,
                                 void *user);

typedef struct {
    const char            *sock_path;
    int                    allow_self_uid;
    int                    io_timeout_ms;
    uint32_t               max_workers;
    DijunDnsOfflineCheckFn is_offline_fn;
    void                  *is_offline_user;
    DijunDnsOfflineCheckFn is_net_down_fn;  /* Optional: 1=no network route -> 0 getaddrinfo() & 0 total_queries */
    void                  *is_net_down_user;
    DijunDnsResolveFn      resolve_fn;      /* NULL -> default host getaddrinfo() */
    void                  *resolve_user;
} DijunDnsProxyCfg;

typedef struct {
    uint64_t total_queries;
    uint64_t ok_queries;
    uint64_t privacy_blocked;
    uint64_t net_down_blocked;
    uint64_t err_queries;
    uint64_t rejected_peers;
    uint64_t dropped_busy;
} DijunDnsProxyStats;

typedef struct DijunBionicDnsProxy DijunBionicDnsProxy;

/* Pure ABI translation & wire codec helpers (unit-testable without sockets) */
int dijun_dnsproxy_bionic_flags_to_host(int32_t bionic_flags);
uint32_t dijun_dnsproxy_host_flags_to_bionic(int host_flags);
int32_t dijun_dnsproxy_host_eai_to_bionic(int host_eai);
int dijun_dnsproxy_parse_request(const char *line, size_t len, DijunDnsParsedReq *out_req);
int dijun_dnsproxy_encode_gai_reply(const DijunDnsResolvedEntry *entries, size_t count,
                                    uint8_t *out_buf, size_t out_cap, size_t *out_len);
int dijun_dnsproxy_encode_hostent_reply(const char *query_name, int af,
                                        const DijunDnsResolvedEntry *entries, size_t count,
                                        uint8_t *out_buf, size_t out_cap, size_t *out_len);
int dijun_dnsproxy_encode_error_reply(int32_t bionic_eai, uint8_t out_buf[8]);

/* Bind synchronously on caller thread (MUST be invoked while single-threaded before worker
 * threads spawn so process umask(0111)->restore has zero race) & launch accept thread. */
DijunBionicDnsProxy *dijun_bionic_dnsproxyd_start(const DijunDnsProxyCfg *cfg);
void dijun_bionic_dnsproxyd_stop(DijunBionicDnsProxy *proxy);
void dijun_bionic_dnsproxyd_get_stats(const DijunBionicDnsProxy *proxy, DijunDnsProxyStats *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_BIONIC_DNSPROXYD_H */
