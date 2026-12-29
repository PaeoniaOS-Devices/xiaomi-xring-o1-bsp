/* SPDX-License-Identifier: Apache-2.0
 * dijun_agnss_proxy.h - Pure OHOS musl /dev/wwanD0AGNSS SUPL/UP-SSR Proxy
 *
 * Byte-exact implementation of OS4.0.5.0 agnss_proxy Agps2ProxyInterface
 * (proto 101 -> 102) over CLDMA framing (4B LE int32_t msg_size in [1, 0x400c]):
 *   - 19-field soc_address (connectServer) with prefer_ipv4 and tcp_keepalive
 *   - 17-field dnsQueryAddress (dnsQueryResult) with trailing reserved_flag=0
 *   - agpsReady (101, 0): closes all TCP sessions, replies ONLY proxyReady (102, 0)
 *   - dnsQuery (101, 1): ignores net_handle; on success emits dnsQueryResult(0)
 *     immediately followed by timeSync (102, 6) from CLOCK_REALTIME
 *   - Non-blocking TCP connect/IO with bounded sessions & poll(-1) 0 Hz idle
 *   - Offline privacy hard gate: 0 DNS calls, 0 TCP connects (domain & literal IP),
 *     hot-switch immediately closes in-flight TCP sessions without dropping CLDMA
 *   - Desensitized counters only (zero IP/domain strings stored or emitted)
 *
 * ZERO chmod(), ZERO fchmod(), ZERO abort(), ZERO __emutls.
 */
#ifndef DIJUN_AGNSS_PROXY_H
#define DIJUN_AGNSS_PROXY_H

#include <poll.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_AGNSS_DEFAULT_DEV           "/dev/wwanD0AGNSS"

/* CLDMA framing and protocol limits (verified from agnss_proxy disassembly) */
#define DIJUN_AGNSS_MAX_FRAME_SIZE        0x400cu /* 16396 B payload max */
#define DIJUN_AGNSS_HDR_SIZE              8u      /* proto(4) + msg_id(4) */
#define DIJUN_AGNSS_DATA_HDR_SIZE         16u     /* proto(4) + msg_id(4) + sid(4) + len(4) */
#define DIJUN_AGNSS_MAX_SEND_BYTES        16384u  /* wire field upper bound */
#define DIJUN_AGNSS_RX_CHUNK_MAX          (DIJUN_AGNSS_MAX_FRAME_SIZE - DIJUN_AGNSS_DATA_HDR_SIZE) /* 16380 B */
#define DIJUN_AGNSS_MAX_FQDN_LEN          128u    /* max chars excluding NUL */
#define DIJUN_AGNSS_MAX_FQDN_WIRE_LEN     (DIJUN_AGNSS_MAX_FQDN_LEN + 1u)
#define DIJUN_AGNSS_IPV6_ADDR_LEN         16u

#define DIJUN_AGNSS_DEFAULT_MAX_SESSIONS  16u
#define DIJUN_AGNSS_HARD_MAX_SESSIONS     32u
#define DIJUN_AGNSS_MAX_DNS_WORKERS       4u
#define DIJUN_AGNSS_DEFAULT_CONNECT_MS    10000

/* Protocol types */
#define DIJUN_AGNSS_PROTO_REQ             101 /* 0x65 Agps2ProxyInterface (SAP -> AP) */
#define DIJUN_AGNSS_PROTO_RESP            102 /* 0x66 Proxy2AgpsInterface (AP -> SAP) */

/* Auxiliary protos silently ignored when no Android listener exists */
#define DIJUN_AGNSS_PROTO_EM              104
#define DIJUN_AGNSS_PROTO_LPPE_MIN        201
#define DIJUN_AGNSS_PROTO_LPPE_MAX        206
#define DIJUN_AGNSS_PROTO_FRAMEWORK       301
#define DIJUN_AGNSS_PROTO_DEBUG           309

/* SAP -> AP msg_id (proto = 101) */
#define DIJUN_AGNSS_REQ_AGPS_READY        0
#define DIJUN_AGNSS_REQ_DNS_QUERY         1
#define DIJUN_AGNSS_REQ_CONNECT_SERVER    2
#define DIJUN_AGNSS_REQ_DISCONNECT_SERVER 3
#define DIJUN_AGNSS_REQ_SEND_DATA         4

/* AP -> SAP msg_id (proto = 102) */
#define DIJUN_AGNSS_RESP_PROXY_READY       0
#define DIJUN_AGNSS_RESP_DNS_QUERY_RESULT  1
#define DIJUN_AGNSS_RESP_CONNECT_RESULT    2
#define DIJUN_AGNSS_RESP_DISCONNECT_RESULT 3
#define DIJUN_AGNSS_RESP_RECEIVE_DATA      5
#define DIJUN_AGNSS_RESP_TIME_SYNC         6

/* Result codes */
#define DIJUN_AGNSS_RES_OK                0
#define DIJUN_AGNSS_RES_FAIL              (-1)
#define DIJUN_AGNSS_RES_DUP_SESSION       (-2)
#define DIJUN_AGNSS_RES_MAX_SESSIONS      (-3)

/* Exact 19-field soc_address (agnss_proxy 0xc1c0..0xc338; no flowinfo/scope_id).
 * Note: v4_port and v6_port are in network byte order (htons(port)),
 * matching sin_port / sin6_port directly. v4_addr matches in_addr.s_addr.
 */
typedef struct {
    int32_t  v4_valid;
    int32_t  v4_family;
    int32_t  v4_socktype;
    int32_t  v4_protocol;
    uint16_t v4_port;        /* network byte order: htons(port) */
    int32_t  v4_addr;        /* struct in_addr.s_addr raw network order */
    int32_t  v6_valid;
    int32_t  v6_family;
    int32_t  v6_socktype;
    int32_t  v6_protocol;
    uint16_t v6_port;        /* network byte order: htons(port) */
    int32_t  v6_addr_len;    /* <= 16 (16 when v6_valid != 0) */
    uint8_t  v6_addr[DIJUN_AGNSS_IPV6_ADDR_LEN];
    int32_t  has_net_id;
    int32_t  net_id;
    int32_t  has_net_handle;
    int64_t  net_handle;
    int32_t  reserved_flag;
    int32_t  prefer_ipv4;    /* bit 0: 1=prefer IPv4 when v4/v6 both valid */
    int32_t  tcp_keepalive;  /* >=1: enable SO_KEEPALIVE + TCP_KEEP{IDLE,INTVL,CNT} */
} DijunAgnssSocAddress;

/* Exact 17-field dnsQueryAddress (agnss_proxy 0xc554..0xc724).
 * First 16 fields match soc_address byte-for-byte; 17th is reserved_flag=0.
 */
typedef struct {
    int32_t  v4_valid;
    int32_t  v4_family;
    int32_t  v4_socktype;
    int32_t  v4_protocol;
    uint16_t v4_port;        /* network byte order: htons(port) */
    int32_t  v4_addr;        /* struct in_addr.s_addr raw network order */
    int32_t  v6_valid;
    int32_t  v6_family;
    int32_t  v6_socktype;
    int32_t  v6_protocol;
    uint16_t v6_port;        /* network byte order: htons(port) */
    int32_t  v6_addr_len;    /* <= 16 (16 when v6_valid != 0) */
    uint8_t  v6_addr[DIJUN_AGNSS_IPV6_ADDR_LEN];
    int32_t  has_net_id;
    int32_t  net_id;
    int32_t  has_net_handle;
    int64_t  net_handle;
    int32_t  reserved_flag;  /* always 0 on wire */
} DijunAgnssDnsAddress;

/* Desensitized runtime counters (zero IP addresses or domain names) */
typedef struct {
    uint64_t supl_dns_ok;
    uint64_t supl_dns_fail;
    uint64_t supl_tcp_conn;
    uint64_t supl_rx_bytes;
    uint64_t supl_tx_bytes;
    uint64_t supl_priv_blocked;
    uint64_t agps_ready_cnt;
    uint64_t malformed_frames;
    uint64_t dropped_dup_sid;
    uint64_t dropped_full;
    uint64_t active_sessions;
} DijunAgnssProxyStats;

/* Read-only session snapshot (exposes no raw fd or IP/domain strings) */
typedef struct {
    int32_t session_id;
    int     state;           /* 0=unused, 1=connecting, 2=connected */
    int     family;          /* AF_INET / AF_INET6 */
    int     keepalive_on;    /* verified via getsockopt(SO_KEEPALIVE) */
    int     keepalive_idle;  /* verified via getsockopt(TCP_KEEPIDLE) */
    int     keepalive_intvl; /* verified via getsockopt(TCP_KEEPINTVL) */
    int     keepalive_cnt;   /* verified via getsockopt(TCP_KEEPCNT) */
} DijunAgnssSessionInfo;

/* Offline privacy check callback (invoked on event-loop thread only).
 * Return non-zero to enforce strict 0 B outbound blocking.
 */
typedef int (*DijunAgnssOfflineCheckFn)(void *user);

/* Injectable DNS resolver callback (invoked on bounded DNS worker thread;
 * NULL selects default OHOS musl getaddrinfo() ignoring net_handle).
 * Return 0 on success with v4_valid or v6_valid populated, non-zero on failure.
 */
typedef int (*DijunAgnssResolveFn)(const char *fqdn,
                                   uint16_t port_host_order,
                                   DijunAgnssDnsAddress *out_addr,
                                   void *user);

/* Desensitized malformed-frame header diagnostic (strictly framing bytes 0..15 only;
 * zero IP addresses, domains, IMSI, or coordinates).
 */
typedef struct {
    uint64_t seq;
    char     reason[24];
    uint32_t read_n;
    int32_t  msg_size;
    int32_t  proto;
    int32_t  msg_id;
    uint32_t payload_len;
    char     head16_hex[33];
} DijunAgnssMalformedDiag;

/* Optional desensitized diagnostic log callback (zero IP/domain/IMSI/coords). */
typedef void (*DijunAgnssLogFn)(const char *msg, void *user);

/* Optional CLOCK_REALTIME provider (invoked on event-loop thread only; NULL -> clock_gettime) */
typedef int (*DijunAgnssRealtimeFn)(int64_t *out_sec, int64_t *out_nsec, void *user);

typedef struct {
    int                      cldma_fd;        /* open /dev/wwanD0AGNSS or socketpair end */
    int                      own_cldma_fd;    /* 1: destroy() closes cldma_fd */
    uint32_t                 max_sessions;    /* 0 -> 16; capped at 32 */
    int                      connect_timeout_ms; /* 0 -> 10000 ms */
    DijunAgnssOfflineCheckFn is_offline_fn;
    void                    *is_offline_user;
    DijunAgnssResolveFn      resolve_fn;
    void                    *resolve_user;
    DijunAgnssRealtimeFn     realtime_fn;
    void                    *realtime_user;
    DijunAgnssLogFn          log_fn;
    void                    *log_user;
} DijunAgnssProxyCfg;

typedef struct DijunAgnssProxy DijunAgnssProxy;

/* Pure bounded wire codecs (reused by runtime and unit tests) */
int dijun_agnss_encode_soc_address(uint8_t *buf, size_t cap, size_t *off,
                                   const DijunAgnssSocAddress *addr);
int dijun_agnss_decode_soc_address(const uint8_t *buf, size_t len, size_t *off,
                                   DijunAgnssSocAddress *out_addr);
int dijun_agnss_encode_dns_address(uint8_t *buf, size_t cap, size_t *off,
                                   const DijunAgnssDnsAddress *addr);
int dijun_agnss_decode_dns_address(const uint8_t *buf, size_t len, size_t *off,
                                   DijunAgnssDnsAddress *out_addr);

int dijun_agnss_encode_frame(uint8_t *buf, size_t cap,
                             const uint8_t *payload, size_t payload_len,
                             size_t *out_total_len);
int dijun_agnss_encode_proxy_ready(uint8_t *buf, size_t cap, size_t *out_len);
int dijun_agnss_encode_dns_query_result(uint8_t *buf, size_t cap,
                                        int32_t result,
                                        const DijunAgnssDnsAddress *addr,
                                        size_t *out_len);
int dijun_agnss_encode_connect_result(uint8_t *buf, size_t cap,
                                      int32_t session_id, int32_t result,
                                      size_t *out_len);
int dijun_agnss_encode_disconnect_result(uint8_t *buf, size_t cap,
                                         int32_t session_id, int32_t result,
                                         size_t *out_len);
int dijun_agnss_encode_receive_data(uint8_t *buf, size_t cap,
                                    int32_t session_id,
                                    const uint8_t *data, size_t data_len,
                                    size_t *out_len);
int dijun_agnss_encode_time_sync(uint8_t *buf, size_t cap,
                                 int64_t tv_sec, int64_t tv_nsec,
                                 size_t *out_len);

/* Lifecycle: supports either external event-loop embedding OR self-hosted thread */
DijunAgnssProxy *dijun_agnss_proxy_create(const DijunAgnssProxyCfg *cfg);
void dijun_agnss_proxy_destroy(DijunAgnssProxy *proxy);

/* Embeddable event-loop interface (call from single owner thread) */
int dijun_agnss_proxy_fill_pollfds(DijunAgnssProxy *proxy,
                                   struct pollfd *pfds, int max_pfds,
                                   int *out_timeout_ms);
int dijun_agnss_proxy_process_pollfds(DijunAgnssProxy *proxy,
                                      const struct pollfd *pfds, int n_pfds);
int dijun_agnss_proxy_poll_once(DijunAgnssProxy *proxy, int max_timeout_ms);

/* Self-hosted thread interface (0 Hz idle poll(-1) when no connect in flight) */
int dijun_agnss_proxy_start_thread(DijunAgnssProxy *proxy);
void dijun_agnss_proxy_stop_thread(DijunAgnssProxy *proxy);

/* Thread-safe hot-switch notification: when offline, immediately closes all in-flight
 * TCP sessions and emits disconnectResult while keeping /dev/wwanD0AGNSS alive.
 */
void dijun_agnss_proxy_notify_privacy_changed(DijunAgnssProxy *proxy);

/* Thread-safe desensitized stats snapshot */
void dijun_agnss_proxy_get_stats(const DijunAgnssProxy *proxy,
                                 DijunAgnssProxyStats *out_stats);

/* Thread-safe last malformed-frame header diagnostic snapshot (0 if captured, -ENOENT if none) */
int dijun_agnss_proxy_get_malformed_diag(const DijunAgnssProxy *proxy,
                                         DijunAgnssMalformedDiag *out_diag);

/* Read-only session inspection helper (returns 0 if found, -ENOENT otherwise) */
int dijun_agnss_proxy_get_session_info(const DijunAgnssProxy *proxy,
                                       int32_t session_id,
                                       DijunAgnssSessionInfo *out_info);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_AGNSS_PROXY_H */
