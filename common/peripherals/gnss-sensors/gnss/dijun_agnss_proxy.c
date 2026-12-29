/* SPDX-License-Identifier: Apache-2.0
 * dijun_agnss_proxy.c - Pure OHOS musl /dev/wwanD0AGNSS SUPL/UP-SSR Proxy
 *
 * Implements the OS4.0.5.0 Agps2ProxyInterface (proto 101 -> 102) wire protocol
 * over CLDMA 4B LE framing (1 <= msg_size <= 0x400c) without libandroid_net.so.
 *
 * Strict invariants:
 *   - 19-field soc_address and 17-field dnsQueryAddress (no flowinfo/scope_id)
 *   - agpsReady (101, 0) closes all TCP sessions and emits ONLY proxyReady (102, 0)
 *   - dnsQueryResult(0) is immediately followed by timeSync (102, 6) CLOCK_REALTIME
 *   - Offline privacy mode blocks DNS + literal IP connects (0 B outbound) and
 *     hot-switches in-flight TCP sessions off while keeping CLDMA alive
 *   - Idle poll(-1) strictly 0 Hz when no connect attempt is pending
 *   - Desensitized counters only (zero IP/domain strings logged or stored)
 *   - ZERO chmod(), ZERO fchmod(), ZERO abort(), ZERO __emutls
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_agnss_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define AGNSS_KEEPALIVE_IDLE_S      60
#define AGNSS_KEEPALIVE_INTVL_S     10
#define AGNSS_KEEPALIVE_CNT         3
#define AGNSS_SESSION_TX_CAP        (64u * 1024u)
#define AGNSS_CLDMA_TX_HIGH_WATER   (256u * 1024u)
#define AGNSS_CLDMA_TX_HARD_MAX     (512u * 1024u)
#define AGNSS_CLDMA_TX_MAX_FRAMES   128u

#define AGNSS_SESS_UNUSED           0
#define AGNSS_SESS_CONNECTING       1
#define AGNSS_SESS_CONNECTED        2

#define AGNSS_TRY_OFFLINE           (-2)

/* ============================================================================
 * Little-endian mtk_socket wire primitives (strict bounds, ZERO clamping)
 * ============================================================================ */

static void agnss_put_u16(uint8_t *buf, size_t *off, uint16_t v)
{
    buf[*off + 0u] = (uint8_t)(v & 0xffu);
    buf[*off + 1u] = (uint8_t)((v >> 8) & 0xffu);
    *off += 2u;
}

static void agnss_put_i32(uint8_t *buf, size_t *off, int32_t v)
{
    uint32_t u = (uint32_t)v;
    buf[*off + 0u] = (uint8_t)(u & 0xffu);
    buf[*off + 1u] = (uint8_t)((u >> 8) & 0xffu);
    buf[*off + 2u] = (uint8_t)((u >> 16) & 0xffu);
    buf[*off + 3u] = (uint8_t)((u >> 24) & 0xffu);
    *off += 4u;
}

static void agnss_put_i64(uint8_t *buf, size_t *off, int64_t v)
{
    uint64_t u = (uint64_t)v;
    for (size_t i = 0u; i < 8u; ++i) {
        buf[*off + i] = (uint8_t)((u >> (i * 8u)) & 0xffu);
    }
    *off += 8u;
}

static int agnss_put_u16_chk(uint8_t *buf, size_t cap, size_t *off, uint16_t v)
{
    if (!buf || !off || *off > cap || cap - *off < 2u) return -ENOSPC;
    agnss_put_u16(buf, off, v);
    return 0;
}

static int agnss_put_i32_chk(uint8_t *buf, size_t cap, size_t *off, int32_t v)
{
    if (!buf || !off || *off > cap || cap - *off < 4u) return -ENOSPC;
    agnss_put_i32(buf, off, v);
    return 0;
}

static int agnss_put_i64_chk(uint8_t *buf, size_t cap, size_t *off, int64_t v)
{
    if (!buf || !off || *off > cap || cap - *off < 8u) return -ENOSPC;
    agnss_put_i64(buf, off, v);
    return 0;
}

static int agnss_put_char_array_chk(uint8_t *buf, size_t cap, size_t *off,
                                    const uint8_t *data, size_t data_len)
{
    if (!buf || !off || *off > cap || cap - *off < 4u) return -ENOSPC;
    if (data_len > (size_t)INT32_MAX || cap - *off - 4u < data_len) return -ENOSPC;
    if (data_len > 0u && !data) return -EINVAL;
    agnss_put_i32(buf, off, (int32_t)data_len);
    if (data_len > 0u) {
        memcpy(buf + *off, data, data_len);
        *off += data_len;
    }
    return 0;
}

static int agnss_get_i16(const uint8_t *buf, size_t len, size_t *off, int16_t *out)
{
    if (!buf || !off || !out || *off > len || len - *off < 2u) return -EBADMSG;
    uint16_t u = (uint16_t)((uint16_t)buf[*off + 0u] |
                            ((uint16_t)buf[*off + 1u] << 8));
    *off += 2u;
    *out = (int16_t)u;
    return 0;
}

static int agnss_get_u16(const uint8_t *buf, size_t len, size_t *off, uint16_t *out)
{
    int16_t tmp = 0;
    int rc = agnss_get_i16(buf, len, off, &tmp);
    if (rc != 0) return rc;
    *out = (uint16_t)tmp;
    return 0;
}

static int agnss_get_i32(const uint8_t *buf, size_t len, size_t *off, int32_t *out)
{
    if (!buf || !off || !out || *off > len || len - *off < 4u) return -EBADMSG;
    uint32_t u = ((uint32_t)buf[*off + 0u]) |
                 ((uint32_t)buf[*off + 1u] << 8) |
                 ((uint32_t)buf[*off + 2u] << 16) |
                 ((uint32_t)buf[*off + 3u] << 24);
    *off += 4u;
    *out = (int32_t)u;
    return 0;
}

static int agnss_get_i64(const uint8_t *buf, size_t len, size_t *off, int64_t *out)
{
    if (!buf || !off || !out || *off > len || len - *off < 8u) return -EBADMSG;
    uint64_t u = 0u;
    for (size_t i = 0u; i < 8u; ++i) {
        u |= ((uint64_t)buf[*off + i]) << (i * 8u);
    }
    *off += 8u;
    *out = (int64_t)u;
    return 0;
}

static int agnss_get_string_strict(const uint8_t *buf, size_t len, size_t *off,
                                   char *dst, size_t dst_cap, int *out_present)
{
    /* Matches OS4 agnss_proxy 0xddb8..0xde78 (called by dnsQuery 0xc184):
     * wire string is [i32 LE wire_len][wire_len bytes] with NO leading u8 present byte. */
    if (!buf || !off || !dst || dst_cap == 0u) return -EINVAL;
    dst[0] = '\0';
    if (out_present) *out_present = 0;

    int32_t wire_len = 0;
    if (agnss_get_i32(buf, len, off, &wire_len) != 0) return -EBADMSG;
    if (wire_len < 0) return -EBADMSG;
    if (wire_len == 0) return 0;

    size_t ulen = (size_t)wire_len;
    if (ulen > len - *off || ulen > dst_cap) return -EBADMSG;

    const uint8_t *src = buf + *off;
    /* Allow optional trailing NUL; reject embedded NUL or control/whitespace bytes. */
    size_t str_len = ulen;
    if (src[ulen - 1u] == 0u) {
        str_len = ulen - 1u;
    } else if (ulen == dst_cap) {
        return -EBADMSG;
    }
    for (size_t i = 0u; i < str_len; ++i) {
        unsigned char c = src[i];
        if (c < 0x21u || c >= 0x7fu) return -EBADMSG;
    }

    if (str_len > 0u) {
        memcpy(dst, src, str_len);
    }
    dst[str_len] = '\0';
    *off += ulen;
    if (out_present) *out_present = (str_len > 0u) ? 1 : 0;
    return 0;
}

static int agnss_get_char_array_strict(const uint8_t *buf, size_t len, size_t *off,
                                       uint8_t *dst, size_t max_len,
                                       int32_t *out_len)
{
    if (!buf || !off || !out_len) return -EINVAL;
    *out_len = 0;
    int32_t blen = 0;
    if (agnss_get_i32(buf, len, off, &blen) != 0) return -EBADMSG;
    if (blen < 0) return -EBADMSG;
    size_t ulen = (size_t)blen;
    if (ulen > max_len || ulen > len - *off) return -EBADMSG;
    if (ulen > 0u) {
        if (!dst) return -EINVAL;
        memcpy(dst, buf + *off, ulen);
        *off += ulen;
    }
    *out_len = blen;
    return 0;
}

/* ============================================================================
 * Public bounded wire codecs (19-field soc_address & 17-field dnsQueryAddress)
 * ============================================================================ */

static int encode_common_addr_16(uint8_t *buf, size_t cap, size_t *off,
                                 int32_t v4_valid, int32_t v4_family,
                                 int32_t v4_socktype, int32_t v4_protocol,
                                 uint16_t v4_port, int32_t v4_addr,
                                 int32_t v6_valid, int32_t v6_family,
                                 int32_t v6_socktype, int32_t v6_protocol,
                                 uint16_t v6_port, int32_t v6_addr_len,
                                 const uint8_t *v6_addr,
                                 int32_t has_net_id, int32_t net_id,
                                 int32_t has_net_handle, int64_t net_handle)
{
    if (v6_addr_len < 0 || v6_addr_len > (int32_t)DIJUN_AGNSS_IPV6_ADDR_LEN) {
        return -EINVAL;
    }
    if (v6_valid != 0 && v6_addr_len != (int32_t)DIJUN_AGNSS_IPV6_ADDR_LEN) {
        return -EINVAL;
    }
    if (agnss_put_i32_chk(buf, cap, off, v4_valid) != 0 ||
        agnss_put_i32_chk(buf, cap, off, v4_family) != 0 ||
        agnss_put_i32_chk(buf, cap, off, v4_socktype) != 0 ||
        agnss_put_i32_chk(buf, cap, off, v4_protocol) != 0 ||
        agnss_put_u16_chk(buf, cap, off, v4_port) != 0 ||
        agnss_put_i32_chk(buf, cap, off, v4_addr) != 0 ||
        agnss_put_i32_chk(buf, cap, off, v6_valid) != 0 ||
        agnss_put_i32_chk(buf, cap, off, v6_family) != 0 ||
        agnss_put_i32_chk(buf, cap, off, v6_socktype) != 0 ||
        agnss_put_i32_chk(buf, cap, off, v6_protocol) != 0 ||
        agnss_put_u16_chk(buf, cap, off, v6_port) != 0 ||
        agnss_put_char_array_chk(buf, cap, off, v6_addr, (size_t)v6_addr_len) != 0 ||
        agnss_put_i32_chk(buf, cap, off, has_net_id) != 0 ||
        agnss_put_i32_chk(buf, cap, off, net_id) != 0 ||
        agnss_put_i32_chk(buf, cap, off, has_net_handle) != 0 ||
        agnss_put_i64_chk(buf, cap, off, net_handle) != 0) {
        return -ENOSPC;
    }
    return 0;
}

int dijun_agnss_encode_soc_address(uint8_t *buf, size_t cap, size_t *off,
                                   const DijunAgnssSocAddress *a)
{
    if (!buf || !off || !a) return -EINVAL;
    if (encode_common_addr_16(buf, cap, off,
                              a->v4_valid, a->v4_family, a->v4_socktype,
                              a->v4_protocol, a->v4_port, a->v4_addr,
                              a->v6_valid, a->v6_family, a->v6_socktype,
                              a->v6_protocol, a->v6_port, a->v6_addr_len, a->v6_addr,
                              a->has_net_id, a->net_id,
                              a->has_net_handle, a->net_handle) != 0) {
        return -ENOSPC;
    }
    if (agnss_put_i32_chk(buf, cap, off, a->reserved_flag) != 0 ||
        agnss_put_i32_chk(buf, cap, off, a->prefer_ipv4) != 0 ||
        agnss_put_i32_chk(buf, cap, off, a->tcp_keepalive) != 0) {
        return -ENOSPC;
    }
    return 0;
}

int dijun_agnss_decode_soc_address(const uint8_t *buf, size_t len, size_t *off,
                                   DijunAgnssSocAddress *out)
{
    if (!buf || !off || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (agnss_get_i32(buf, len, off, &out->v4_valid) != 0 ||
        agnss_get_i32(buf, len, off, &out->v4_family) != 0 ||
        agnss_get_i32(buf, len, off, &out->v4_socktype) != 0 ||
        agnss_get_i32(buf, len, off, &out->v4_protocol) != 0 ||
        agnss_get_u16(buf, len, off, &out->v4_port) != 0 ||
        agnss_get_i32(buf, len, off, &out->v4_addr) != 0 ||
        agnss_get_i32(buf, len, off, &out->v6_valid) != 0 ||
        agnss_get_i32(buf, len, off, &out->v6_family) != 0 ||
        agnss_get_i32(buf, len, off, &out->v6_socktype) != 0 ||
        agnss_get_i32(buf, len, off, &out->v6_protocol) != 0 ||
        agnss_get_u16(buf, len, off, &out->v6_port) != 0 ||
        agnss_get_char_array_strict(buf, len, off, out->v6_addr,
                                    DIJUN_AGNSS_IPV6_ADDR_LEN, &out->v6_addr_len) != 0 ||
        agnss_get_i32(buf, len, off, &out->has_net_id) != 0 ||
        agnss_get_i32(buf, len, off, &out->net_id) != 0 ||
        agnss_get_i32(buf, len, off, &out->has_net_handle) != 0 ||
        agnss_get_i64(buf, len, off, &out->net_handle) != 0 ||
        agnss_get_i32(buf, len, off, &out->reserved_flag) != 0 ||
        agnss_get_i32(buf, len, off, &out->prefer_ipv4) != 0 ||
        agnss_get_i32(buf, len, off, &out->tcp_keepalive) != 0) {
        return -EBADMSG;
    }
    if (out->v6_valid != 0 && out->v6_addr_len != (int32_t)DIJUN_AGNSS_IPV6_ADDR_LEN) {
        return -EBADMSG;
    }
    return 0;
}

int dijun_agnss_encode_dns_address(uint8_t *buf, size_t cap, size_t *off,
                                   const DijunAgnssDnsAddress *a)
{
    if (!buf || !off || !a) return -EINVAL;
    if (encode_common_addr_16(buf, cap, off,
                              a->v4_valid, a->v4_family, a->v4_socktype,
                              a->v4_protocol, a->v4_port, a->v4_addr,
                              a->v6_valid, a->v6_family, a->v6_socktype,
                              a->v6_protocol, a->v6_port, a->v6_addr_len, a->v6_addr,
                              a->has_net_id, a->net_id,
                              a->has_net_handle, a->net_handle) != 0) {
        return -ENOSPC;
    }
    /* Spec 1.3: 17th field reserved_flag (+0x58) is always 0 on wire */
    if (agnss_put_i32_chk(buf, cap, off, 0) != 0) {
        return -ENOSPC;
    }
    return 0;
}

int dijun_agnss_decode_dns_address(const uint8_t *buf, size_t len, size_t *off,
                                   DijunAgnssDnsAddress *out)
{
    if (!buf || !off || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (agnss_get_i32(buf, len, off, &out->v4_valid) != 0 ||
        agnss_get_i32(buf, len, off, &out->v4_family) != 0 ||
        agnss_get_i32(buf, len, off, &out->v4_socktype) != 0 ||
        agnss_get_i32(buf, len, off, &out->v4_protocol) != 0 ||
        agnss_get_u16(buf, len, off, &out->v4_port) != 0 ||
        agnss_get_i32(buf, len, off, &out->v4_addr) != 0 ||
        agnss_get_i32(buf, len, off, &out->v6_valid) != 0 ||
        agnss_get_i32(buf, len, off, &out->v6_family) != 0 ||
        agnss_get_i32(buf, len, off, &out->v6_socktype) != 0 ||
        agnss_get_i32(buf, len, off, &out->v6_protocol) != 0 ||
        agnss_get_u16(buf, len, off, &out->v6_port) != 0 ||
        agnss_get_char_array_strict(buf, len, off, out->v6_addr,
                                    DIJUN_AGNSS_IPV6_ADDR_LEN, &out->v6_addr_len) != 0 ||
        agnss_get_i32(buf, len, off, &out->has_net_id) != 0 ||
        agnss_get_i32(buf, len, off, &out->net_id) != 0 ||
        agnss_get_i32(buf, len, off, &out->has_net_handle) != 0 ||
        agnss_get_i64(buf, len, off, &out->net_handle) != 0 ||
        agnss_get_i32(buf, len, off, &out->reserved_flag) != 0) {
        return -EBADMSG;
    }
    if (out->v6_valid != 0 && out->v6_addr_len != (int32_t)DIJUN_AGNSS_IPV6_ADDR_LEN) {
        return -EBADMSG;
    }
    return 0;
}

int dijun_agnss_encode_frame(uint8_t *buf, size_t cap,
                             const uint8_t *payload, size_t payload_len,
                             size_t *out_total_len)
{
    if (!buf || !out_total_len || payload_len < 1u ||
        payload_len > DIJUN_AGNSS_MAX_FRAME_SIZE) {
        return -EINVAL;
    }
    if (!payload) return -EINVAL;
    if (cap < 4u + payload_len) return -ENOSPC;
    size_t off = 0u;
    agnss_put_i32(buf, &off, (int32_t)payload_len);
    memcpy(buf + off, payload, payload_len);
    off += payload_len;
    *out_total_len = off;
    return 0;
}

static int finalize_frame_header(uint8_t *buf, size_t payload_len, size_t *out_len)
{
    if (payload_len < 1u || payload_len > DIJUN_AGNSS_MAX_FRAME_SIZE) {
        return -EMSGSIZE;
    }
    size_t hdr_off = 0u;
    agnss_put_i32(buf, &hdr_off, (int32_t)payload_len);
    *out_len = 4u + payload_len;
    return 0;
}

int dijun_agnss_encode_proxy_ready(uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!buf || !out_len || cap < 12u) return -ENOSPC;
    size_t off = 4u;
    if (agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_PROTO_RESP) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_RESP_PROXY_READY) != 0) {
        return -ENOSPC;
    }
    return finalize_frame_header(buf, off - 4u, out_len);
}

int dijun_agnss_encode_dns_query_result(uint8_t *buf, size_t cap,
                                        int32_t result,
                                        const DijunAgnssDnsAddress *addr,
                                        size_t *out_len)
{
    if (!buf || !out_len || cap < 16u) return -ENOSPC;
    DijunAgnssDnsAddress zero;
    memset(&zero, 0, sizeof(zero));
    const DijunAgnssDnsAddress *src = addr ? addr : &zero;

    size_t off = 4u;
    if (agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_PROTO_RESP) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_RESP_DNS_QUERY_RESULT) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, result) != 0 ||
        dijun_agnss_encode_dns_address(buf, cap, &off, src) != 0) {
        return -ENOSPC;
    }
    return finalize_frame_header(buf, off - 4u, out_len);
}

int dijun_agnss_encode_connect_result(uint8_t *buf, size_t cap,
                                      int32_t session_id, int32_t result,
                                      size_t *out_len)
{
    if (!buf || !out_len || cap < 20u) return -ENOSPC;
    size_t off = 4u;
    if (agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_PROTO_RESP) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_RESP_CONNECT_RESULT) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, session_id) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, result) != 0) {
        return -ENOSPC;
    }
    return finalize_frame_header(buf, off - 4u, out_len);
}

int dijun_agnss_encode_disconnect_result(uint8_t *buf, size_t cap,
                                         int32_t session_id, int32_t result,
                                         size_t *out_len)
{
    if (!buf || !out_len || cap < 20u) return -ENOSPC;
    size_t off = 4u;
    if (agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_PROTO_RESP) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_RESP_DISCONNECT_RESULT) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, session_id) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, result) != 0) {
        return -ENOSPC;
    }
    return finalize_frame_header(buf, off - 4u, out_len);
}

int dijun_agnss_encode_receive_data(uint8_t *buf, size_t cap,
                                    int32_t session_id,
                                    const uint8_t *data, size_t data_len,
                                    size_t *out_len)
{
    if (!buf || !out_len) return -EINVAL;
    if (data_len > DIJUN_AGNSS_RX_CHUNK_MAX) return -EMSGSIZE;
    if (cap < 20u + data_len) return -ENOSPC;
    size_t off = 4u;
    if (agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_PROTO_RESP) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_RESP_RECEIVE_DATA) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, session_id) != 0 ||
        agnss_put_char_array_chk(buf, cap, &off, data, data_len) != 0) {
        return -ENOSPC;
    }
    return finalize_frame_header(buf, off - 4u, out_len);
}

int dijun_agnss_encode_time_sync(uint8_t *buf, size_t cap,
                                 int64_t tv_sec, int64_t tv_nsec,
                                 size_t *out_len)
{
    if (!buf || !out_len || cap < 28u) return -ENOSPC;
    size_t off = 4u;
    if (agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_PROTO_RESP) != 0 ||
        agnss_put_i32_chk(buf, cap, &off, DIJUN_AGNSS_RESP_TIME_SYNC) != 0 ||
        agnss_put_i64_chk(buf, cap, &off, tv_sec) != 0 ||
        agnss_put_i64_chk(buf, cap, &off, tv_nsec) != 0) {
        return -ENOSPC;
    }
    return finalize_frame_header(buf, off - 4u, out_len);
}

/* ============================================================================
 * Runtime helpers & internal structures
 * ============================================================================ */

static uint64_t agnss_mono_ms(void)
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

static void agnss_set_nonblock_cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    int fd_flags = fcntl(fd, F_GETFD, 0);
    if (fd_flags >= 0) {
        (void)fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);
    }
}

static int agnss_default_resolve(const char *fqdn,
                                 uint16_t port_host_order,
                                 DijunAgnssDnsAddress *out_addr,
                                 void *user)
{
    (void)user;
    if (!fqdn || !fqdn[0] || !out_addr) return -1;
    memset(out_addr, 0, sizeof(*out_addr));

    char serv[16];
    snprintf(serv, sizeof(serv), "%u", (unsigned)port_host_order);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(fqdn, serv, &hints, &res);
    if (rc != 0 || !res) {
        if (res) freeaddrinfo(res);
        return -1;
    }

    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        if (!ai->ai_addr) continue;
        if (ai->ai_family == AF_INET && !out_addr->v4_valid &&
            ai->ai_addrlen >= sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ai->ai_addr;
            out_addr->v4_valid    = 1;
            out_addr->v4_family   = AF_INET;
            out_addr->v4_socktype = SOCK_STREAM;
            out_addr->v4_protocol = IPPROTO_TCP;
            out_addr->v4_port     = sin->sin_port;
            out_addr->v4_addr     = (int32_t)sin->sin_addr.s_addr;
        } else if (ai->ai_family == AF_INET6 && !out_addr->v6_valid &&
                   ai->ai_addrlen >= sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ai->ai_addr;
            out_addr->v6_valid    = 1;
            out_addr->v6_family   = AF_INET6;
            out_addr->v6_socktype = SOCK_STREAM;
            out_addr->v6_protocol = IPPROTO_TCP;
            out_addr->v6_port     = sin6->sin6_port;
            out_addr->v6_addr_len = (int32_t)DIJUN_AGNSS_IPV6_ADDR_LEN;
            memcpy(out_addr->v6_addr, &sin6->sin6_addr, DIJUN_AGNSS_IPV6_ADDR_LEN);
        }
        if (out_addr->v4_valid && out_addr->v6_valid) break;
    }

    freeaddrinfo(res);
    return (out_addr->v4_valid || out_addr->v6_valid) ? 0 : -1;
}

typedef struct TxFrameNode {
    struct TxFrameNode *next;
    size_t              len;
    size_t              off;
    uint8_t             data[];
} TxFrameNode;

typedef struct DnsDoneNode {
    struct DnsDoneNode   *next;
    uint64_t              epoch;
    int                   ok;
    DijunAgnssDnsAddress  addr;
} DnsDoneNode;

typedef struct {
    DijunAgnssProxy *owner;
    pthread_t        tid;
    int              state; /* 0=free, 1=running, 2=finished_unjoined */
    uint64_t         epoch;
    char             fqdn[DIJUN_AGNSS_MAX_FQDN_WIRE_LEN];
    uint16_t         port_host;
} DnsWorkerSlot;

typedef struct {
    int                     family;
    struct sockaddr_storage sa;
    socklen_t               sa_len;
} TcpCandidate;

typedef struct {
    int32_t      session_id;
    int          state;           /* AGNSS_SESS_* */
    int          fd;
    uint64_t     fd_gen;
    int          family;
    int          tcp_keepalive;
    int          keepalive_on;
    int          keepalive_idle;
    int          keepalive_intvl;
    int          keepalive_cnt;
    TcpCandidate cands[2];
    int          cand_count;
    int          cand_idx;
    uint64_t     connect_deadline_ms;
    uint8_t     *tx_buf;
    size_t       tx_len;
    size_t       tx_off;
} AgnssSession;

struct DijunAgnssProxy {
    int                      cldma_fd;
    int                      own_cldma_fd;
    int                      cldma_is_sock;
    int                      wake_pipe[2];
    uint32_t                 max_sessions;
    int                      connect_timeout_ms;

    DijunAgnssOfflineCheckFn is_offline_fn;
    void                    *is_offline_user;
    DijunAgnssResolveFn      resolve_fn;
    void                    *resolve_user;
    DijunAgnssRealtimeFn     realtime_fn;
    void                    *realtime_user;
    DijunAgnssLogFn          log_fn;
    void                    *log_user;

    uint8_t                  rx_buf[4u + DIJUN_AGNSS_MAX_FRAME_SIZE];
    size_t                   rx_len;
    uint32_t                 last_read_n;
    int32_t                  cur_msg_size;
    uint8_t                  cur_head16[16];
    uint8_t                  cur_head16_len;

    TxFrameNode             *tx_head;
    TxFrameNode             *tx_tail;
    size_t                   tx_bytes;
    size_t                   tx_frames;

    AgnssSession             sessions[DIJUN_AGNSS_HARD_MAX_SESSIONS];
    uint64_t                 dns_epoch;
    uint64_t                 fd_gen_seq;

    pthread_mutex_t          info_mu;
    DijunAgnssSessionInfo    info_snap[DIJUN_AGNSS_HARD_MAX_SESSIONS];
    DijunAgnssMalformedDiag  last_malf;

    pthread_mutex_t          dns_mu;
    DnsWorkerSlot            dns_slots[DIJUN_AGNSS_MAX_DNS_WORKERS];
    DnsDoneNode             *dns_done_head;
    DnsDoneNode             *dns_done_tail;

    pthread_t                loop_tid;
    int                      thread_started;
    atomic_int               stop_flag;
    atomic_int               privacy_dirty;

    atomic_uint_fast64_t     supl_dns_ok;
    atomic_uint_fast64_t     supl_dns_fail;
    atomic_uint_fast64_t     supl_tcp_conn;
    atomic_uint_fast64_t     supl_rx_bytes;
    atomic_uint_fast64_t     supl_tx_bytes;
    atomic_uint_fast64_t     supl_priv_blocked;
    atomic_uint_fast64_t     agps_ready_cnt;
    atomic_uint_fast64_t     malformed_frames;
    atomic_uint_fast64_t     dropped_dup_sid;
    atomic_uint_fast64_t     dropped_full;
    atomic_uint_fast64_t     active_sessions;
};

static int agnss_is_offline(const DijunAgnssProxy *p)
{
    if (!p->is_offline_fn) return 0;
    return p->is_offline_fn(p->is_offline_user) != 0;
}

static void agnss_update_session_snap(DijunAgnssProxy *p, uint32_t idx)
{
    const AgnssSession *s = &p->sessions[idx];
    pthread_mutex_lock(&p->info_mu);
    DijunAgnssSessionInfo *snap = &p->info_snap[idx];
    snap->session_id      = s->session_id;
    snap->state           = s->state;
    snap->family          = s->family;
    snap->keepalive_on    = s->keepalive_on;
    snap->keepalive_idle  = s->keepalive_idle;
    snap->keepalive_intvl = s->keepalive_intvl;
    snap->keepalive_cnt   = s->keepalive_cnt;
    pthread_mutex_unlock(&p->info_mu);
}

static void agnss_recount_active(DijunAgnssProxy *p)
{
    uint64_t cnt = 0u;
    for (uint32_t i = 0u; i < p->max_sessions; ++i) {
        if (p->sessions[i].state != AGNSS_SESS_UNUSED) cnt++;
    }
    atomic_store(&p->active_sessions, cnt);
}

static ssize_t agnss_cldma_write_once(DijunAgnssProxy *p, const uint8_t *buf, size_t len)
{
    if (p->cldma_is_sock) {
        ssize_t n = send(p->cldma_fd, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 && errno == ENOTSOCK) {
            p->cldma_is_sock = 0;
            return write(p->cldma_fd, buf, len);
        }
        return n;
    }
    return write(p->cldma_fd, buf, len);
}

static void agnss_free_tx_queue(DijunAgnssProxy *p)
{
    TxFrameNode *cur = p->tx_head;
    while (cur) {
        TxFrameNode *next = cur->next;
        free(cur);
        cur = next;
    }
    p->tx_head   = NULL;
    p->tx_tail   = NULL;
    p->tx_bytes  = 0u;
    p->tx_frames = 0u;
}

static int agnss_flush_cldma_tx(DijunAgnssProxy *p)
{
    while (p->tx_head) {
        TxFrameNode *head = p->tx_head;
        ssize_t n = agnss_cldma_write_once(p, head->data + head->off, head->len - head->off);
        if (n > 0) {
            head->off += (size_t)n;
            p->tx_bytes -= (size_t)n;
            if (head->off >= head->len) {
                p->tx_head = head->next;
                if (!p->tx_head) p->tx_tail = NULL;
                p->tx_frames--;
                free(head);
            }
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        return -EPIPE;
    }
    return 0;
}

static int agnss_enqueue_cldma_frame(DijunAgnssProxy *p, const uint8_t *frame, size_t len)
{
    if (len == 0u || len > 4u + DIJUN_AGNSS_MAX_FRAME_SIZE) return -EINVAL;

    size_t off = 0u;
    if (!p->tx_head) {
        ssize_t n = agnss_cldma_write_once(p, frame, len);
        if (n > 0) {
            off = (size_t)n;
            if (off == len) return 0;
        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            return -EPIPE;
        }
    }

    size_t rem = len - off;
    if (p->tx_bytes + rem > AGNSS_CLDMA_TX_HARD_MAX ||
        p->tx_frames >= AGNSS_CLDMA_TX_MAX_FRAMES) {
        return -ENOBUFS;
    }
    TxFrameNode *node = (TxFrameNode *)malloc(sizeof(*node) + rem);
    if (!node) return -ENOMEM;
    node->next = NULL;
    node->len  = rem;
    node->off  = 0u;
    memcpy(node->data, frame + off, rem);
    if (p->tx_tail) {
        p->tx_tail->next = node;
    } else {
        p->tx_head = node;
    }
    p->tx_tail = node;
    p->tx_bytes += rem;
    p->tx_frames++;
    return 0;
}

static void agnss_emit_proxy_ready(DijunAgnssProxy *p)
{
    uint8_t frame[16];
    size_t flen = 0u;
    if (dijun_agnss_encode_proxy_ready(frame, sizeof(frame), &flen) == 0) {
        (void)agnss_enqueue_cldma_frame(p, frame, flen);
    }
}

static void agnss_emit_dns_result(DijunAgnssProxy *p, int32_t res,
                                  const DijunAgnssDnsAddress *addr)
{
    uint8_t frame[128];
    size_t flen = 0u;
    if (dijun_agnss_encode_dns_query_result(frame, sizeof(frame), res, addr, &flen) == 0) {
        (void)agnss_enqueue_cldma_frame(p, frame, flen);
    }
}

static void agnss_emit_time_sync(DijunAgnssProxy *p)
{
    int64_t sec = 0;
    int64_t nsec = 0;
    if (p->realtime_fn) {
        if (p->realtime_fn(&sec, &nsec, p->realtime_user) != 0) return;
    } else {
        struct timespec ts;
        memset(&ts, 0, sizeof(ts));
        if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return;
        sec  = (int64_t)ts.tv_sec;
        nsec = (int64_t)ts.tv_nsec;
    }
    uint8_t frame[32];
    size_t flen = 0u;
    if (dijun_agnss_encode_time_sync(frame, sizeof(frame), sec, nsec, &flen) == 0) {
        (void)agnss_enqueue_cldma_frame(p, frame, flen);
    }
}

static void agnss_emit_connect_result(DijunAgnssProxy *p, int32_t sid, int32_t res)
{
    uint8_t frame[24];
    size_t flen = 0u;
    if (dijun_agnss_encode_connect_result(frame, sizeof(frame), sid, res, &flen) == 0) {
        (void)agnss_enqueue_cldma_frame(p, frame, flen);
    }
}

static void agnss_emit_disconnect_result(DijunAgnssProxy *p, int32_t sid, int32_t res)
{
    uint8_t frame[24];
    size_t flen = 0u;
    if (dijun_agnss_encode_disconnect_result(frame, sizeof(frame), sid, res, &flen) == 0) {
        (void)agnss_enqueue_cldma_frame(p, frame, flen);
    }
}

static void agnss_close_session_slot(DijunAgnssProxy *p, uint32_t idx, int emit_disconnect)
{
    AgnssSession *s = &p->sessions[idx];
    if (s->state == AGNSS_SESS_UNUSED) return;

    int32_t sid = s->session_id;
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    s->fd_gen              = 0ULL;
    free(s->tx_buf);
    s->tx_buf              = NULL;
    s->tx_len              = 0u;
    s->tx_off              = 0u;
    s->state               = AGNSS_SESS_UNUSED;
    s->session_id          = 0;
    s->family              = 0;
    s->tcp_keepalive       = 0;
    s->keepalive_on        = 0;
    s->keepalive_idle      = 0;
    s->keepalive_intvl     = 0;
    s->keepalive_cnt       = 0;
    s->cand_count          = 0;
    s->cand_idx            = 0;
    s->connect_deadline_ms = 0ULL;

    agnss_update_session_snap(p, idx);
    agnss_recount_active(p);

    if (emit_disconnect) {
        agnss_emit_disconnect_result(p, sid, DIJUN_AGNSS_RES_OK);
    }
}

static void agnss_close_session_slot_privacy(DijunAgnssProxy *p, uint32_t idx)
{
    AgnssSession *s = &p->sessions[idx];
    if (s->state == AGNSS_SESS_UNUSED) return;

    int was_connecting = (s->state == AGNSS_SESS_CONNECTING);
    int32_t sid = s->session_id;
    atomic_fetch_add(&p->supl_priv_blocked, 1u);
    agnss_close_session_slot(p, idx, 0);
    if (was_connecting) {
        agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_FAIL);
    } else {
        agnss_emit_disconnect_result(p, sid, DIJUN_AGNSS_RES_OK);
    }
}

static void agnss_close_all_sessions(DijunAgnssProxy *p, int emit_disconnect, int count_privacy)
{
    for (uint32_t i = 0u; i < p->max_sessions; ++i) {
        if (p->sessions[i].state != AGNSS_SESS_UNUSED) {
            if (count_privacy) {
                agnss_close_session_slot_privacy(p, i);
            } else {
                agnss_close_session_slot(p, i, emit_disconnect);
            }
        }
    }
}

static int agnss_find_session(const DijunAgnssProxy *p, int32_t sid)
{
    for (uint32_t i = 0u; i < p->max_sessions; ++i) {
        if (p->sessions[i].state != AGNSS_SESS_UNUSED &&
            p->sessions[i].session_id == sid) {
            return (int)i;
        }
    }
    return -1;
}

static void agnss_apply_keepalive(AgnssSession *s)
{
    s->keepalive_on    = 0;
    s->keepalive_idle  = 0;
    s->keepalive_intvl = 0;
    s->keepalive_cnt   = 0;
    if (s->tcp_keepalive < 1 || s->fd < 0) return;

    int on = 1;
    (void)setsockopt(s->fd, SOL_SOCKET, SO_KEEPALIVE, &on, (socklen_t)sizeof(on));
#ifdef TCP_KEEPIDLE
    int idle = AGNSS_KEEPALIVE_IDLE_S;
    (void)setsockopt(s->fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, (socklen_t)sizeof(idle));
#endif
#ifdef TCP_KEEPINTVL
    int intvl = AGNSS_KEEPALIVE_INTVL_S;
    (void)setsockopt(s->fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, (socklen_t)sizeof(intvl));
#endif
#ifdef TCP_KEEPCNT
    int cnt = AGNSS_KEEPALIVE_CNT;
    (void)setsockopt(s->fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, (socklen_t)sizeof(cnt));
#endif

    int val = 0;
    socklen_t vlen = (socklen_t)sizeof(val);
    if (getsockopt(s->fd, SOL_SOCKET, SO_KEEPALIVE, &val, &vlen) == 0) {
        s->keepalive_on = val ? 1 : 0;
    }
#ifdef TCP_KEEPIDLE
    vlen = (socklen_t)sizeof(val);
    if (getsockopt(s->fd, IPPROTO_TCP, TCP_KEEPIDLE, &val, &vlen) == 0) {
        s->keepalive_idle = val;
    }
#endif
#ifdef TCP_KEEPINTVL
    vlen = (socklen_t)sizeof(val);
    if (getsockopt(s->fd, IPPROTO_TCP, TCP_KEEPINTVL, &val, &vlen) == 0) {
        s->keepalive_intvl = val;
    }
#endif
#ifdef TCP_KEEPCNT
    vlen = (socklen_t)sizeof(val);
    if (getsockopt(s->fd, IPPROTO_TCP, TCP_KEEPCNT, &val, &vlen) == 0) {
        s->keepalive_cnt = val;
    }
#endif
}

/* Attempts candidate slots starting from s->cand_idx.
 * Returns: 1=connected immediately, 0=EINPROGRESS async,
 *         -1=all candidates failed, AGNSS_TRY_OFFLINE(-2)=blocked by offline privacy.
 */
static int agnss_try_connect_candidates(DijunAgnssProxy *p, uint32_t idx)
{
    AgnssSession *s = &p->sessions[idx];
    if (agnss_is_offline(p)) return AGNSS_TRY_OFFLINE;

    while (s->cand_idx < s->cand_count) {
        if (agnss_is_offline(p)) return AGNSS_TRY_OFFLINE;

        const TcpCandidate *c = &s->cands[s->cand_idx++];
        int fd = socket(c->family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
        if (fd < 0) continue;

        /* Unconditional re-check before connect() enforces 0 B / 0 SYN offline red line */
        if (agnss_is_offline(p)) {
            close(fd);
            return AGNSS_TRY_OFFLINE;
        }

        s->fd     = fd;
        s->fd_gen = ++p->fd_gen_seq;
        s->family = c->family;
        agnss_apply_keepalive(s);

        int rc = connect(fd, (const struct sockaddr *)&c->sa, c->sa_len);
        if (rc == 0) {
            if (agnss_is_offline(p)) {
                close(fd);
                s->fd     = -1;
                s->fd_gen = 0ULL;
                return AGNSS_TRY_OFFLINE;
            }
            s->state               = AGNSS_SESS_CONNECTED;
            s->connect_deadline_ms = 0ULL;
            agnss_update_session_snap(p, idx);
            atomic_fetch_add(&p->supl_tcp_conn, 1u);
            return 1;
        }
        if (errno == EINPROGRESS) {
            s->state               = AGNSS_SESS_CONNECTING;
            s->connect_deadline_ms = agnss_mono_ms() + (uint64_t)p->connect_timeout_ms;
            agnss_update_session_snap(p, idx);
            return 0;
        }
        close(fd);
        s->fd     = -1;
        s->fd_gen = 0ULL;
    }
    return -1;
}

static void agnss_build_candidates(const DijunAgnssSocAddress *addr,
                                   TcpCandidate cands[2], int *out_count)
{
    *out_count = 0;
    TcpCandidate v4, v6;
    int have_v4 = 0;
    int have_v6 = 0;
    memset(&v4, 0, sizeof(v4));
    memset(&v6, 0, sizeof(v6));

    if (addr->v4_valid != 0 && addr->v4_port != 0u &&
        (addr->v4_family == 0 || addr->v4_family == AF_INET) &&
        (addr->v4_socktype == 0 || addr->v4_socktype == SOCK_STREAM)) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&v4.sa;
        sin->sin_family      = AF_INET;
        sin->sin_port        = addr->v4_port;
        sin->sin_addr.s_addr = (uint32_t)addr->v4_addr;
        v4.family = AF_INET;
        v4.sa_len = (socklen_t)sizeof(*sin);
        have_v4   = 1;
    }
    if (addr->v6_valid != 0 && addr->v6_port != 0u &&
        addr->v6_addr_len == (int32_t)DIJUN_AGNSS_IPV6_ADDR_LEN &&
        (addr->v6_family == 0 || addr->v6_family == AF_INET6) &&
        (addr->v6_socktype == 0 || addr->v6_socktype == SOCK_STREAM)) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&v6.sa;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port   = addr->v6_port;
        memcpy(&sin6->sin6_addr, addr->v6_addr, DIJUN_AGNSS_IPV6_ADDR_LEN);
        v6.family = AF_INET6;
        v6.sa_len = (socklen_t)sizeof(*sin6);
        have_v6   = 1;
    }

    int prefer_v4 = (addr->prefer_ipv4 & 1) != 0;
    if (have_v4 && have_v6) {
        if (prefer_v4) {
            cands[0] = v4;
            cands[1] = v6;
        } else {
            cands[0] = v6;
            cands[1] = v4;
        }
        *out_count = 2;
    } else if (have_v4) {
        cands[0] = v4;
        *out_count = 1;
    } else if (have_v6) {
        cands[0] = v6;
        *out_count = 1;
    }
}

/* ============================================================================
 * Bounded async DNS worker pool
 * ============================================================================ */

static void *agnss_dns_worker_main(void *arg)
{
    DnsWorkerSlot *slot = (DnsWorkerSlot *)arg;
    DijunAgnssProxy *p = slot->owner;

    DijunAgnssDnsAddress resolved;
    memset(&resolved, 0, sizeof(resolved));

    DijunAgnssResolveFn rfn = p->resolve_fn ? p->resolve_fn : agnss_default_resolve;
    int rrc = rfn(slot->fqdn, slot->port_host, &resolved, p->resolve_user);
    if (rrc != 0 || (!resolved.v4_valid && !resolved.v6_valid)) {
        rrc = -1;
        memset(&resolved, 0, sizeof(resolved));
    } else {
        /* Force 17th reserved_flag=0 and zero Android net handle fields */
        resolved.has_net_id     = 0;
        resolved.net_id         = 0;
        resolved.has_net_handle = 0;
        resolved.net_handle     = 0;
        resolved.reserved_flag  = 0;
        if (resolved.v4_valid) {
            if (resolved.v4_family == 0)   resolved.v4_family   = AF_INET;
            if (resolved.v4_socktype == 0) resolved.v4_socktype = SOCK_STREAM;
            if (resolved.v4_protocol == 0) resolved.v4_protocol = IPPROTO_TCP;
            if (resolved.v4_port == 0u)    resolved.v4_port     = htons(slot->port_host);
        }
        if (resolved.v6_valid) {
            if (resolved.v6_family == 0)   resolved.v6_family   = AF_INET6;
            if (resolved.v6_socktype == 0) resolved.v6_socktype = SOCK_STREAM;
            if (resolved.v6_protocol == 0) resolved.v6_protocol = IPPROTO_TCP;
            if (resolved.v6_port == 0u)    resolved.v6_port     = htons(slot->port_host);
            resolved.v6_addr_len = (int32_t)DIJUN_AGNSS_IPV6_ADDR_LEN;
        }
    }

    DnsDoneNode *node = (DnsDoneNode *)malloc(sizeof(*node));
    if (node) {
        node->next  = NULL;
        node->epoch = slot->epoch;
        node->ok    = (rrc == 0) ? 1 : 0;
        node->addr  = resolved;
    }

    pthread_mutex_lock(&p->dns_mu);
    if (node) {
        if (p->dns_done_tail) {
            p->dns_done_tail->next = node;
        } else {
            p->dns_done_head = node;
        }
        p->dns_done_tail = node;
    }
    slot->state = 2; /* finished_unjoined */
    pthread_mutex_unlock(&p->dns_mu);

    if (p->wake_pipe[1] >= 0) {
        uint8_t b = 'D';
        ssize_t wr = write(p->wake_pipe[1], &b, 1u);
        (void)wr;
    }
    return NULL;
}

static void agnss_reap_dns_workers(DijunAgnssProxy *p, int join_all)
{
    for (uint32_t i = 0u; i < DIJUN_AGNSS_MAX_DNS_WORKERS; ++i) {
        pthread_t tid;
        int need_join = 0;
        pthread_mutex_lock(&p->dns_mu);
        if (p->dns_slots[i].state == 2 || (join_all && p->dns_slots[i].state == 1)) {
            tid = p->dns_slots[i].tid;
            need_join = 1;
        }
        pthread_mutex_unlock(&p->dns_mu);
        if (need_join) {
            (void)pthread_join(tid, NULL);
            pthread_mutex_lock(&p->dns_mu);
            p->dns_slots[i].state = 0;
            pthread_mutex_unlock(&p->dns_mu);
        }
    }
}

static void agnss_drain_dns_results(DijunAgnssProxy *p, int discard_only)
{
    DnsDoneNode *batch = NULL;
    pthread_mutex_lock(&p->dns_mu);
    batch = p->dns_done_head;
    p->dns_done_head = NULL;
    p->dns_done_tail = NULL;
    pthread_mutex_unlock(&p->dns_mu);

    while (batch) {
        DnsDoneNode *node = batch;
        batch = node->next;
        if (!discard_only && node->epoch == p->dns_epoch) {
            if (agnss_is_offline(p)) {
                atomic_fetch_add(&p->supl_priv_blocked, 1u);
                agnss_emit_dns_result(p, DIJUN_AGNSS_RES_FAIL, NULL);
            } else if (node->ok) {
                atomic_fetch_add(&p->supl_dns_ok, 1u);
                /* Spec 1.3 & C2: emit dnsQueryResult(0) immediately followed by timeSync */
                agnss_emit_dns_result(p, DIJUN_AGNSS_RES_OK, &node->addr);
                agnss_emit_time_sync(p);
            } else {
                atomic_fetch_add(&p->supl_dns_fail, 1u);
                agnss_emit_dns_result(p, DIJUN_AGNSS_RES_FAIL, NULL);
            }
        }
        free(node);
    }
}

/* ============================================================================
 * SAP -> AP (proto 101) command handlers
 * ============================================================================ */

static void agnss_format_head16_hex(const uint8_t *src, size_t len, char out[33])
{
    static const char kHex[] = "0123456789abcdef";
    size_t n = (len > 16u) ? 16u : len;
    if (!src || n == 0u) {
        out[0] = '-';
        out[1] = '\0';
        return;
    }
    for (size_t i = 0u; i < n; ++i) {
        out[i * 2u]      = kHex[(src[i] >> 4) & 0x0fu];
        out[i * 2u + 1u] = kHex[src[i] & 0x0fu];
    }
    out[n * 2u] = '\0';
}

static void agnss_record_malformed(DijunAgnssProxy *p, const char *reason,
                                   int32_t msg_size, int32_t proto, int32_t msg_id,
                                   uint32_t payload_len,
                                   const uint8_t *head_bytes, size_t head_len)
{
    uint64_t seq = atomic_fetch_add(&p->malformed_frames, 1u) + 1u;
    DijunAgnssMalformedDiag snap;
    memset(&snap, 0, sizeof(snap));
    snap.seq         = seq;
    snap.read_n      = p->last_read_n;
    snap.msg_size    = msg_size;
    snap.proto       = proto;
    snap.msg_id      = msg_id;
    snap.payload_len = payload_len;
    snprintf(snap.reason, sizeof(snap.reason), "%s", (reason && reason[0]) ? reason : "unknown");
    agnss_format_head16_hex(head_bytes, head_len, snap.head16_hex);

    pthread_mutex_lock(&p->info_mu);
    p->last_malf = snap;
    pthread_mutex_unlock(&p->info_mu);

    if (p->log_fn && (seq <= 8u || (seq % 64u) == 0u)) {
        char log_line[192];
        snprintf(log_line, sizeof(log_line),
                 "agnss_malf seq=%llu reason=%s read_n=%u msg_size=%d proto=%d msg_id=%d pay_len=%u head16=%s",
                 (unsigned long long)snap.seq, snap.reason, snap.read_n,
                 snap.msg_size, snap.proto, snap.msg_id, snap.payload_len, snap.head16_hex);
        p->log_fn(log_line, p->log_user);
    }
}

static void handle_agps_ready(DijunAgnssProxy *p, const uint8_t *payload, size_t len, size_t off)
{
    if (off != len) {
        agnss_record_malformed(p, "agps_ready_len", p->cur_msg_size,
                               DIJUN_AGNSS_PROTO_REQ, DIJUN_AGNSS_REQ_AGPS_READY,
                               (uint32_t)len, p->cur_head16, p->cur_head16_len);
        return;
    }
    atomic_fetch_add(&p->agps_ready_cnt, 1u);
    p->dns_epoch++;
    /* Spec 1.3 & C2: close all existing TCP sessions, emit ONLY proxyReady (NO timeSync) */
    agnss_close_all_sessions(p, 0, 0);
    agnss_emit_proxy_ready(p);
    (void)payload;
}

static void handle_dns_query(DijunAgnssProxy *p, const uint8_t *payload, size_t len, size_t off)
{
    char fqdn[DIJUN_AGNSS_MAX_FQDN_WIRE_LEN];
    int present = 0;
    int16_t port_i16 = 0;
    int64_t net_handle = 0;
    (void)net_handle; /* Route B ignores Android net_handle completely (C12) */

    if (agnss_get_string_strict(payload, len, &off, fqdn, sizeof(fqdn), &present) != 0 ||
        agnss_get_i16(payload, len, &off, &port_i16) != 0 ||
        agnss_get_i64(payload, len, &off, &net_handle) != 0 ||
        off != len) {
        agnss_record_malformed(p, "dns_query_fmt", p->cur_msg_size,
                               DIJUN_AGNSS_PROTO_REQ, DIJUN_AGNSS_REQ_DNS_QUERY,
                               (uint32_t)len, p->cur_head16, p->cur_head16_len);
        return;
    }

    /* Offline privacy gate checked FIRST: 0 DNS calls, 0 B outbound */
    if (agnss_is_offline(p)) {
        atomic_fetch_add(&p->supl_priv_blocked, 1u);
        agnss_emit_dns_result(p, DIJUN_AGNSS_RES_FAIL, NULL);
        return;
    }

    if (!present || fqdn[0] == '\0') {
        atomic_fetch_add(&p->supl_dns_fail, 1u);
        agnss_emit_dns_result(p, DIJUN_AGNSS_RES_FAIL, NULL);
        return;
    }

    agnss_reap_dns_workers(p, 0);

    int slot_idx = -1;
    pthread_mutex_lock(&p->dns_mu);
    for (uint32_t i = 0u; i < DIJUN_AGNSS_MAX_DNS_WORKERS; ++i) {
        if (p->dns_slots[i].state == 0) {
            p->dns_slots[i].owner     = p;
            p->dns_slots[i].state     = 1;
            p->dns_slots[i].epoch     = p->dns_epoch;
            p->dns_slots[i].port_host = (uint16_t)port_i16;
            snprintf(p->dns_slots[i].fqdn, sizeof(p->dns_slots[i].fqdn), "%s", fqdn);
            slot_idx = (int)i;
            break;
        }
    }
    pthread_mutex_unlock(&p->dns_mu);

    if (slot_idx < 0) {
        atomic_fetch_add(&p->supl_dns_fail, 1u);
        agnss_emit_dns_result(p, DIJUN_AGNSS_RES_FAIL, NULL);
        return;
    }

    if (pthread_create(&p->dns_slots[slot_idx].tid, NULL, agnss_dns_worker_main,
                       &p->dns_slots[slot_idx]) != 0) {
        pthread_mutex_lock(&p->dns_mu);
        p->dns_slots[slot_idx].state = 0;
        pthread_mutex_unlock(&p->dns_mu);
        atomic_fetch_add(&p->supl_dns_fail, 1u);
        agnss_emit_dns_result(p, DIJUN_AGNSS_RES_FAIL, NULL);
    }
}

static void handle_connect_server(DijunAgnssProxy *p, const uint8_t *payload, size_t len, size_t off)
{
    int32_t sid = 0;
    DijunAgnssSocAddress addr;
    if (agnss_get_i32(payload, len, &off, &sid) != 0 ||
        dijun_agnss_decode_soc_address(payload, len, &off, &addr) != 0 ||
        off != len) {
        agnss_record_malformed(p, "conn_fmt", p->cur_msg_size,
                               DIJUN_AGNSS_PROTO_REQ, DIJUN_AGNSS_REQ_CONNECT_SERVER,
                               (uint32_t)len, p->cur_head16, p->cur_head16_len);
        return;
    }

    /* Offline privacy gate blocks BOTH domain-resolved and literal IPv4/IPv6 */
    if (agnss_is_offline(p)) {
        atomic_fetch_add(&p->supl_priv_blocked, 1u);
        agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_FAIL);
        return;
    }

    if (agnss_find_session(p, sid) >= 0) {
        atomic_fetch_add(&p->dropped_dup_sid, 1u);
        agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_DUP_SESSION);
        return;
    }

    int free_idx = -1;
    for (uint32_t i = 0u; i < p->max_sessions; ++i) {
        if (p->sessions[i].state == AGNSS_SESS_UNUSED) {
            free_idx = (int)i;
            break;
        }
    }
    if (free_idx < 0) {
        atomic_fetch_add(&p->dropped_full, 1u);
        agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_MAX_SESSIONS);
        return;
    }

    TcpCandidate cands[2];
    int cand_count = 0;
    agnss_build_candidates(&addr, cands, &cand_count);
    if (cand_count == 0) {
        agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_FAIL);
        return;
    }

    AgnssSession *s = &p->sessions[free_idx];
    memset(s, 0, sizeof(*s));
    s->session_id    = sid;
    s->fd            = -1;
    s->tcp_keepalive = addr.tcp_keepalive;
    s->cands[0]      = cands[0];
    s->cands[1]      = cands[1];
    s->cand_count    = cand_count;
    s->cand_idx      = 0;

    int crc = agnss_try_connect_candidates(p, (uint32_t)free_idx);
    if (crc > 0) {
        agnss_recount_active(p);
        agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_OK);
    } else if (crc == 0) {
        agnss_recount_active(p);
        /* connectResult emitted asynchronously when POLLOUT completes */
    } else if (crc == AGNSS_TRY_OFFLINE) {
        atomic_fetch_add(&p->supl_priv_blocked, 1u);
        s->state  = AGNSS_SESS_UNUSED;
        s->fd     = -1;
        s->fd_gen = 0ULL;
        agnss_update_session_snap(p, (uint32_t)free_idx);
        agnss_recount_active(p);
        agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_FAIL);
    } else {
        s->state  = AGNSS_SESS_UNUSED;
        s->fd_gen = 0ULL;
        agnss_update_session_snap(p, (uint32_t)free_idx);
        agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_FAIL);
    }
}

static void handle_disconnect_server(DijunAgnssProxy *p, const uint8_t *payload, size_t len, size_t off)
{
    int32_t sid = 0;
    if (agnss_get_i32(payload, len, &off, &sid) != 0 || off != len) {
        agnss_record_malformed(p, "disc_fmt", p->cur_msg_size,
                               DIJUN_AGNSS_PROTO_REQ, DIJUN_AGNSS_REQ_DISCONNECT_SERVER,
                               (uint32_t)len, p->cur_head16, p->cur_head16_len);
        return;
    }
    int idx = agnss_find_session(p, sid);
    if (idx >= 0) {
        agnss_close_session_slot(p, (uint32_t)idx, 0);
    }
    agnss_emit_disconnect_result(p, sid, DIJUN_AGNSS_RES_OK);
}

static void agnss_flush_session_tx(DijunAgnssProxy *p, uint32_t idx)
{
    AgnssSession *s = &p->sessions[idx];
    if (s->state != AGNSS_SESS_CONNECTED) {
        return;
    }
    if (agnss_is_offline(p)) {
        agnss_close_session_slot_privacy(p, idx);
        return;
    }
    if (!s->tx_buf || s->tx_off >= s->tx_len) {
        return;
    }
    while (s->tx_off < s->tx_len) {
        if (agnss_is_offline(p)) {
            agnss_close_session_slot_privacy(p, idx);
            return;
        }
        ssize_t n = send(s->fd, s->tx_buf + s->tx_off, s->tx_len - s->tx_off,
                         MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
            s->tx_off += (size_t)n;
            atomic_fetch_add(&p->supl_tx_bytes, (uint64_t)n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        agnss_close_session_slot(p, idx, 1);
        return;
    }
    free(s->tx_buf);
    s->tx_buf = NULL;
    s->tx_len = 0u;
    s->tx_off = 0u;
}

static void handle_send_data(DijunAgnssProxy *p, const uint8_t *payload, size_t len, size_t off)
{
    int32_t sid = 0;
    if (agnss_get_i32(payload, len, &off, &sid) != 0) {
        agnss_record_malformed(p, "send_hdr_fmt", p->cur_msg_size,
                               DIJUN_AGNSS_PROTO_REQ, DIJUN_AGNSS_REQ_SEND_DATA,
                               (uint32_t)len, p->cur_head16, p->cur_head16_len);
        return;
    }
    int32_t blen = 0;
    if (agnss_get_i32(payload, len, &off, &blen) != 0 || blen < 0) {
        agnss_record_malformed(p, "send_len_fmt", p->cur_msg_size,
                               DIJUN_AGNSS_PROTO_REQ, DIJUN_AGNSS_REQ_SEND_DATA,
                               (uint32_t)len, p->cur_head16, p->cur_head16_len);
        return;
    }
    size_t ulen = (size_t)blen;
    if (ulen > DIJUN_AGNSS_MAX_SEND_BYTES || ulen > len - off || off + ulen != len) {
        agnss_record_malformed(p, "send_bounds", p->cur_msg_size,
                               DIJUN_AGNSS_PROTO_REQ, DIJUN_AGNSS_REQ_SEND_DATA,
                               (uint32_t)len, p->cur_head16, p->cur_head16_len);
        return;
    }
    const uint8_t *data = payload + off;

    int idx = agnss_find_session(p, sid);
    if (agnss_is_offline(p)) {
        if (idx >= 0) {
            agnss_close_session_slot_privacy(p, (uint32_t)idx);
        }
        return;
    }
    if (idx < 0 || p->sessions[idx].state != AGNSS_SESS_CONNECTED || ulen == 0u) {
        return;
    }

    AgnssSession *s = &p->sessions[idx];
    size_t sent = 0u;
    if (!s->tx_buf || s->tx_off >= s->tx_len) {
        while (sent < ulen) {
            if (agnss_is_offline(p)) {
                agnss_close_session_slot_privacy(p, (uint32_t)idx);
                return;
            }
            ssize_t n = send(s->fd, data + sent, ulen - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n > 0) {
                sent += (size_t)n;
                atomic_fetch_add(&p->supl_tx_bytes, (uint64_t)n);
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            agnss_close_session_slot(p, (uint32_t)idx, 1);
            return;
        }
    }
    if (sent == ulen) return;

    size_t rem = ulen - sent;
    size_t cur_rem = (s->tx_buf && s->tx_len > s->tx_off) ? (s->tx_len - s->tx_off) : 0u;
    if (cur_rem + rem > AGNSS_SESSION_TX_CAP) {
        agnss_close_session_slot(p, (uint32_t)idx, 1);
        return;
    }
    uint8_t *nbuf = (uint8_t *)malloc(cur_rem + rem);
    if (!nbuf) {
        agnss_close_session_slot(p, (uint32_t)idx, 1);
        return;
    }
    if (cur_rem > 0u) {
        memcpy(nbuf, s->tx_buf + s->tx_off, cur_rem);
    }
    memcpy(nbuf + cur_rem, data + sent, rem);
    free(s->tx_buf);
    s->tx_buf = nbuf;
    s->tx_len = cur_rem + rem;
    s->tx_off = 0u;
}

static void agnss_dispatch_frame(DijunAgnssProxy *p, const uint8_t *payload, size_t len)
{
    if (len < DIJUN_AGNSS_HDR_SIZE) {
        int32_t maybe_proto = 0;
        if (len >= 4u) {
            size_t po = 0u;
            (void)agnss_get_i32(payload, len, &po, &maybe_proto);
        }
        agnss_record_malformed(p, "short_hdr", p->cur_msg_size, maybe_proto, 0,
                               (uint32_t)len, p->cur_head16, p->cur_head16_len);
        return;
    }
    size_t off = 0u;
    int32_t proto = 0;
    int32_t msg_id = 0;
    if (agnss_get_i32(payload, len, &off, &proto) != 0 ||
        agnss_get_i32(payload, len, &off, &msg_id) != 0) {
        agnss_record_malformed(p, "hdr_decode", p->cur_msg_size, proto, msg_id,
                               (uint32_t)len, p->cur_head16, p->cur_head16_len);
        return;
    }

    if (proto == DIJUN_AGNSS_PROTO_EM ||
        (proto >= DIJUN_AGNSS_PROTO_LPPE_MIN && proto <= DIJUN_AGNSS_PROTO_LPPE_MAX) ||
        proto == DIJUN_AGNSS_PROTO_FRAMEWORK ||
        proto == DIJUN_AGNSS_PROTO_DEBUG) {
        /* Auxiliary Android-side protocols silently ignored in pure musl Sidecar */
        return;
    }

    if (proto != DIJUN_AGNSS_PROTO_REQ) {
        agnss_record_malformed(p, "bad_proto", p->cur_msg_size, proto, msg_id,
                               (uint32_t)len, p->cur_head16, p->cur_head16_len);
        return;
    }

    switch (msg_id) {
    case DIJUN_AGNSS_REQ_AGPS_READY:
        handle_agps_ready(p, payload, len, off);
        break;
    case DIJUN_AGNSS_REQ_DNS_QUERY:
        handle_dns_query(p, payload, len, off);
        break;
    case DIJUN_AGNSS_REQ_CONNECT_SERVER:
        handle_connect_server(p, payload, len, off);
        break;
    case DIJUN_AGNSS_REQ_DISCONNECT_SERVER:
        handle_disconnect_server(p, payload, len, off);
        break;
    case DIJUN_AGNSS_REQ_SEND_DATA:
        handle_send_data(p, payload, len, off);
        break;
    default:
        agnss_record_malformed(p, "bad_msg_id", p->cur_msg_size, proto, msg_id,
                               (uint32_t)len, p->cur_head16, p->cur_head16_len);
        break;
    }
}

static int agnss_read_cldma(DijunAgnssProxy *p)
{
    for (;;) {
        size_t avail = sizeof(p->rx_buf) - p->rx_len;
        if (avail == 0u) {
            /* Should never happen; defensive reset */
            p->rx_len = 0u;
            avail = sizeof(p->rx_buf);
        }
        ssize_t n = read(p->cldma_fd, p->rx_buf + p->rx_len, avail);
        if (n > 0) {
            p->last_read_n = (uint32_t)n;
            p->rx_len += (size_t)n;
            while (p->rx_len >= 4u) {
                size_t hdr_off = 0u;
                int32_t msg_size = 0;
                (void)agnss_get_i32(p->rx_buf, p->rx_len, &hdr_off, &msg_size);
                if (msg_size < 1 || (uint32_t)msg_size > DIJUN_AGNSS_MAX_FRAME_SIZE) {
                    int32_t maybe_proto = 0, maybe_id = 0;
                    if (p->rx_len >= 8u) {
                        size_t po = 4u;
                        (void)agnss_get_i32(p->rx_buf, p->rx_len, &po, &maybe_proto);
                    }
                    if (p->rx_len >= 12u) {
                        size_t mo = 8u;
                        (void)agnss_get_i32(p->rx_buf, p->rx_len, &mo, &maybe_id);
                    }
                    size_t hlen = (p->rx_len > 16u) ? 16u : p->rx_len;
                    agnss_record_malformed(p, "bad_msg_size", msg_size, maybe_proto, maybe_id,
                                           0u, p->rx_buf, hlen);
                    p->rx_len -= 4u;
                    if (p->rx_len > 0u) {
                        memmove(p->rx_buf, p->rx_buf + 4u, p->rx_len);
                    }
                    continue;
                }
                size_t total = 4u + (size_t)msg_size;
                if (p->rx_len < total) break;

                p->cur_msg_size = msg_size;
                size_t hlen = (total > 16u) ? 16u : total;
                memcpy(p->cur_head16, p->rx_buf, hlen);
                p->cur_head16_len = (uint8_t)hlen;
                agnss_dispatch_frame(p, p->rx_buf + 4u, (size_t)msg_size);
                p->rx_len -= total;
                if (p->rx_len > 0u) {
                    memmove(p->rx_buf, p->rx_buf + total, p->rx_len);
                }
            }
            continue;
        }
        if (n == 0) return -EPIPE;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -EIO;
    }
}

static void agnss_handle_session_connect_done(DijunAgnssProxy *p, uint32_t idx)
{
    AgnssSession *s = &p->sessions[idx];
    if (s->state != AGNSS_SESS_CONNECTING || s->fd < 0) return;

    int32_t sid = s->session_id;
    int so_err = 0;
    socklen_t slen = (socklen_t)sizeof(so_err);
    if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0) {
        so_err = errno ? errno : EIO;
    }

    if (so_err == 0) {
        if (agnss_is_offline(p)) {
            agnss_close_session_slot_privacy(p, idx);
            return;
        }
        s->state               = AGNSS_SESS_CONNECTED;
        s->connect_deadline_ms = 0ULL;
        agnss_update_session_snap(p, idx);
        atomic_fetch_add(&p->supl_tcp_conn, 1u);
        agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_OK);
        return;
    }

    close(s->fd);
    s->fd     = -1;
    s->fd_gen = 0ULL;
    int crc = agnss_try_connect_candidates(p, idx);
    if (crc > 0) {
        agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_OK);
    } else if (crc == AGNSS_TRY_OFFLINE) {
        agnss_close_session_slot_privacy(p, idx);
    } else if (crc < 0) {
        agnss_close_session_slot(p, idx, 0);
        agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_FAIL);
    }
}

static void agnss_handle_session_read(DijunAgnssProxy *p, uint32_t idx)
{
    AgnssSession *s = &p->sessions[idx];
    if (s->state != AGNSS_SESS_CONNECTED || s->fd < 0) return;

    if (agnss_is_offline(p)) {
        agnss_close_session_slot_privacy(p, idx);
        return;
    }

    uint8_t *tmp = (uint8_t *)malloc(DIJUN_AGNSS_RX_CHUNK_MAX);
    uint8_t *frame = (uint8_t *)malloc(4u + DIJUN_AGNSS_MAX_FRAME_SIZE);
    if (!tmp || !frame) {
        free(tmp);
        free(frame);
        return;
    }

    for (int iter = 0; iter < 8; ++iter) {
        if (agnss_is_offline(p)) {
            agnss_close_session_slot_privacy(p, idx);
            break;
        }
        if (p->tx_bytes >= AGNSS_CLDMA_TX_HIGH_WATER) break;
        ssize_t n = recv(s->fd, tmp, DIJUN_AGNSS_RX_CHUNK_MAX, MSG_DONTWAIT);
        if (n > 0) {
            if (agnss_is_offline(p)) {
                agnss_close_session_slot_privacy(p, idx);
                break;
            }
            size_t flen = 0u;
            if (dijun_agnss_encode_receive_data(frame, 4u + DIJUN_AGNSS_MAX_FRAME_SIZE,
                                                s->session_id, tmp, (size_t)n, &flen) == 0) {
                atomic_fetch_add(&p->supl_rx_bytes, (uint64_t)n);
                if (agnss_enqueue_cldma_frame(p, frame, flen) != 0) {
                    agnss_close_session_slot(p, idx, 1);
                    break;
                }
            }
            if ((size_t)n < DIJUN_AGNSS_RX_CHUNK_MAX) break;
            continue;
        }
        if (n == 0) {
            agnss_close_session_slot(p, idx, 1);
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        agnss_close_session_slot(p, idx, 1);
        break;
    }

    free(tmp);
    free(frame);
}

static void agnss_check_privacy(DijunAgnssProxy *p)
{
    (void)atomic_exchange(&p->privacy_dirty, 0);
    if (agnss_is_offline(p)) {
        agnss_close_all_sessions(p, 1, 1);
    }
}

static void agnss_check_connect_timeouts(DijunAgnssProxy *p)
{
    uint64_t now = agnss_mono_ms();
    for (uint32_t i = 0u; i < p->max_sessions; ++i) {
        AgnssSession *s = &p->sessions[i];
        if (s->state == AGNSS_SESS_CONNECTING && s->connect_deadline_ms != 0ULL &&
            now >= s->connect_deadline_ms) {
            int32_t sid = s->session_id;
            if (s->fd >= 0) {
                close(s->fd);
                s->fd     = -1;
                s->fd_gen = 0ULL;
            }
            int crc = agnss_try_connect_candidates(p, i);
            if (crc > 0) {
                agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_OK);
            } else if (crc == AGNSS_TRY_OFFLINE) {
                agnss_close_session_slot_privacy(p, i);
            } else if (crc < 0) {
                agnss_close_session_slot(p, i, 0);
                agnss_emit_connect_result(p, sid, DIJUN_AGNSS_RES_FAIL);
            }
        }
    }
}

/* ============================================================================
 * Public Lifecycle & Event-Loop API
 * ============================================================================ */

DijunAgnssProxy *dijun_agnss_proxy_create(const DijunAgnssProxyCfg *cfg)
{
    if (!cfg || cfg->cldma_fd < 0) return NULL;

    DijunAgnssProxy *p = (DijunAgnssProxy *)calloc(1, sizeof(*p));
    if (!p) return NULL;

    p->cldma_fd           = cfg->cldma_fd;
    p->own_cldma_fd       = cfg->own_cldma_fd ? 1 : 0;
    p->cldma_is_sock      = 1;
    p->wake_pipe[0]       = -1;
    p->wake_pipe[1]       = -1;
    p->max_sessions       = (cfg->max_sessions > 0u && cfg->max_sessions <= DIJUN_AGNSS_HARD_MAX_SESSIONS)
                                ? cfg->max_sessions
                                : DIJUN_AGNSS_DEFAULT_MAX_SESSIONS;
    p->connect_timeout_ms = (cfg->connect_timeout_ms > 0)
                                ? cfg->connect_timeout_ms
                                : DIJUN_AGNSS_DEFAULT_CONNECT_MS;
    p->is_offline_fn      = cfg->is_offline_fn;
    p->is_offline_user    = cfg->is_offline_user;
    p->resolve_fn         = cfg->resolve_fn;
    p->resolve_user       = cfg->resolve_user;
    p->realtime_fn        = cfg->realtime_fn;
    p->realtime_user      = cfg->realtime_user;
    p->log_fn             = cfg->log_fn;
    p->log_user           = cfg->log_user;

    for (uint32_t i = 0u; i < DIJUN_AGNSS_HARD_MAX_SESSIONS; ++i) {
        p->sessions[i].fd = -1;
    }

    if (pthread_mutex_init(&p->info_mu, NULL) != 0) {
        free(p);
        return NULL;
    }
    if (pthread_mutex_init(&p->dns_mu, NULL) != 0) {
        pthread_mutex_destroy(&p->info_mu);
        free(p);
        return NULL;
    }
    if (pipe2(p->wake_pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        pthread_mutex_destroy(&p->dns_mu);
        pthread_mutex_destroy(&p->info_mu);
        free(p);
        return NULL;
    }

    agnss_set_nonblock_cloexec(p->cldma_fd);
    return p;
}

int dijun_agnss_proxy_fill_pollfds(DijunAgnssProxy *p,
                                   struct pollfd *pfds, int max_pfds,
                                   int *out_timeout_ms)
{
    if (!p || !pfds || max_pfds < 2) return -ENOSPC;

    int n = 0;
    pfds[n].fd      = p->wake_pipe[0];
    pfds[n].events  = POLLIN;
    pfds[n].revents = 0;
    n++;

    pfds[n].fd      = p->cldma_fd;
    pfds[n].events  = (short)(POLLIN | (p->tx_head ? POLLOUT : 0));
    pfds[n].revents = 0;
    n++;

    int timeout_ms = -1; /* strictly 0 Hz idle unless a connect attempt is pending */
    int offline_checked = 0;
    int offline = 0;
    uint64_t now = 0ULL;
    for (uint32_t i = 0u; i < p->max_sessions; ++i) {
        const AgnssSession *s = &p->sessions[i];
        if (s->state == AGNSS_SESS_UNUSED || s->fd < 0) continue;

        if (!offline_checked) {
            offline = agnss_is_offline(p);
            offline_checked = 1;
        }
        if (offline) {
            timeout_ms = 0;
            continue;
        }

        short ev = 0;
        if (s->state == AGNSS_SESS_CONNECTING) {
            ev = POLLOUT;
            if (now == 0ULL) now = agnss_mono_ms();
            int rem = (s->connect_deadline_ms > now)
                          ? (int)(s->connect_deadline_ms - now)
                          : 0;
            if (timeout_ms < 0 || rem < timeout_ms) timeout_ms = rem;
        } else if (s->state == AGNSS_SESS_CONNECTED) {
            if (p->tx_bytes < AGNSS_CLDMA_TX_HIGH_WATER) ev |= POLLIN;
            if (s->tx_buf && s->tx_off < s->tx_len) ev |= POLLOUT;
        }
        if (ev == 0) continue;
        if (n >= max_pfds) return -ENOSPC;
        pfds[n].fd      = s->fd;
        pfds[n].events  = ev;
        pfds[n].revents = 0;
        n++;
    }

    if (out_timeout_ms) *out_timeout_ms = timeout_ms;
    return n;
}

int dijun_agnss_proxy_process_pollfds(DijunAgnssProxy *p,
                                      const struct pollfd *pfds, int n_pfds)
{
    if (!p || !pfds || n_pfds < 2) return -EINVAL;

    int cldma_rc = 0;
    uint64_t entry_fd_gen = p->fd_gen_seq;

    /* 1. Wake pipe: drain notifications, reap DNS workers, emit DNS results */
    if ((pfds[0].revents & POLLIN) != 0) {
        uint8_t drain[32];
        while (read(p->wake_pipe[0], drain, sizeof(drain)) > 0) {}
    }
    agnss_reap_dns_workers(p, 0);
    agnss_drain_dns_results(p, 0);

    /* 2. Unconditional privacy check (timeout fallback runs AFTER Step 4 to avoid FD reuse) */
    agnss_check_privacy(p);

    /* 3. Flush CLDMA TX first so high-water backpressure clears promptly */
    if ((pfds[1].revents & POLLOUT) != 0 || p->tx_head) {
        if (agnss_flush_cldma_tx(p) != 0) cldma_rc = -EPIPE;
    }

    /* 4. Session socket events (match by fd and fd_gen <= entry_fd_gen so newly opened
     *    fallback sockets reusing a closed fd number are never mis-dispatched) */
    for (int k = 2; k < n_pfds; ++k) {
        short rev = pfds[k].revents;
        if (rev == 0) continue;
        int fd = pfds[k].fd;
        int idx = -1;
        for (uint32_t i = 0u; i < p->max_sessions; ++i) {
            if (p->sessions[i].state != AGNSS_SESS_UNUSED &&
                p->sessions[i].fd == fd &&
                p->sessions[i].fd_gen <= entry_fd_gen) {
                idx = (int)i;
                break;
            }
        }
        if (idx < 0) continue;

        if (p->sessions[idx].state == AGNSS_SESS_CONNECTING) {
            if ((rev & (POLLOUT | POLLERR | POLLHUP)) != 0) {
                agnss_handle_session_connect_done(p, (uint32_t)idx);
            }
            continue;
        }
        if ((rev & POLLOUT) != 0) {
            agnss_flush_session_tx(p, (uint32_t)idx);
        }
        if (p->sessions[idx].state == AGNSS_SESS_CONNECTED &&
            (rev & (POLLIN | POLLERR | POLLHUP)) != 0) {
            if (p->tx_bytes < AGNSS_CLDMA_TX_HIGH_WATER) {
                agnss_handle_session_read(p, (uint32_t)idx);
            } else if ((rev & POLLERR) != 0) {
                if (agnss_is_offline(p)) {
                    agnss_close_session_slot_privacy(p, (uint32_t)idx);
                } else {
                    agnss_close_session_slot(p, (uint32_t)idx, 1);
                }
            }
        }
    }

    /* 4.5. Connect deadline timeouts run strictly after old pfds dispatch */
    agnss_check_connect_timeouts(p);

    /* 5. Read incoming CLDMA frames last so new requests can run cleanly */
    if ((pfds[1].revents & POLLIN) != 0) {
        int rrc = agnss_read_cldma(p);
        if (rrc != 0) cldma_rc = rrc;
    } else if ((pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
        cldma_rc = -EPIPE;
    }

    /* Re-check privacy and timeouts in case a callback flipped during frame dispatch */
    agnss_check_privacy(p);
    agnss_check_connect_timeouts(p);
    return cldma_rc;
}

int dijun_agnss_proxy_poll_once(DijunAgnssProxy *p, int max_timeout_ms)
{
    if (!p) return -EINVAL;
    struct pollfd pfds[2 + DIJUN_AGNSS_HARD_MAX_SESSIONS];
    int tmo = -1;
    int n = dijun_agnss_proxy_fill_pollfds(p, pfds, (int)(sizeof(pfds) / sizeof(pfds[0])), &tmo);
    if (n < 0) return n;

    if (max_timeout_ms >= 0 && (tmo < 0 || max_timeout_ms < tmo)) {
        tmo = max_timeout_ms;
    }
    int prc = poll(pfds, (nfds_t)n, tmo);
    if (prc < 0) {
        if (errno == EINTR) return 0;
        return -errno;
    }
    return dijun_agnss_proxy_process_pollfds(p, pfds, n);
}

static void *agnss_thread_main(void *arg)
{
    DijunAgnssProxy *p = (DijunAgnssProxy *)arg;
    struct pollfd pfds[2 + DIJUN_AGNSS_HARD_MAX_SESSIONS];

    while (!atomic_load(&p->stop_flag)) {
        int tmo = -1;
        int n = dijun_agnss_proxy_fill_pollfds(p, pfds, (int)(sizeof(pfds) / sizeof(pfds[0])), &tmo);
        if (n < 0) break;

        int prc = poll(pfds, (nfds_t)n, tmo);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (atomic_load(&p->stop_flag)) break;
        if (dijun_agnss_proxy_process_pollfds(p, pfds, n) != 0) {
            break;
        }
    }
    return NULL;
}

int dijun_agnss_proxy_start_thread(DijunAgnssProxy *p)
{
    if (!p || p->thread_started) return -EINVAL;
    atomic_store(&p->stop_flag, 0);
    int rc = pthread_create(&p->loop_tid, NULL, agnss_thread_main, p);
    if (rc != 0) return -rc;
    p->thread_started = 1;
    return 0;
}

void dijun_agnss_proxy_stop_thread(DijunAgnssProxy *p)
{
    if (!p || !p->thread_started) return;
    atomic_store(&p->stop_flag, 1);
    if (p->wake_pipe[1] >= 0) {
        uint8_t b = 'S';
        ssize_t wr = write(p->wake_pipe[1], &b, 1u);
        (void)wr;
    }
    (void)pthread_join(p->loop_tid, NULL);
    p->thread_started = 0;
}

void dijun_agnss_proxy_destroy(DijunAgnssProxy *p)
{
    if (!p) return;
    dijun_agnss_proxy_stop_thread(p);
    agnss_reap_dns_workers(p, 1);
    agnss_drain_dns_results(p, 1);
    agnss_close_all_sessions(p, 0, 0);
    agnss_free_tx_queue(p);

    if (p->wake_pipe[0] >= 0) close(p->wake_pipe[0]);
    if (p->wake_pipe[1] >= 0) close(p->wake_pipe[1]);
    p->wake_pipe[0] = -1;
    p->wake_pipe[1] = -1;

    if (p->own_cldma_fd && p->cldma_fd >= 0) {
        close(p->cldma_fd);
    }
    p->cldma_fd = -1;

    pthread_mutex_destroy(&p->dns_mu);
    pthread_mutex_destroy(&p->info_mu);
    free(p);
}

void dijun_agnss_proxy_notify_privacy_changed(DijunAgnssProxy *p)
{
    if (!p) return;
    atomic_store(&p->privacy_dirty, 1);
    if (p->wake_pipe[1] >= 0) {
        uint8_t b = 'P';
        ssize_t wr = write(p->wake_pipe[1], &b, 1u);
        (void)wr;
    }
}

void dijun_agnss_proxy_get_stats(const DijunAgnssProxy *p,
                                 DijunAgnssProxyStats *out_stats)
{
    if (!out_stats) return;
    memset(out_stats, 0, sizeof(*out_stats));
    if (!p) return;
    out_stats->supl_dns_ok       = atomic_load(&p->supl_dns_ok);
    out_stats->supl_dns_fail     = atomic_load(&p->supl_dns_fail);
    out_stats->supl_tcp_conn     = atomic_load(&p->supl_tcp_conn);
    out_stats->supl_rx_bytes     = atomic_load(&p->supl_rx_bytes);
    out_stats->supl_tx_bytes     = atomic_load(&p->supl_tx_bytes);
    out_stats->supl_priv_blocked = atomic_load(&p->supl_priv_blocked);
    out_stats->agps_ready_cnt    = atomic_load(&p->agps_ready_cnt);
    out_stats->malformed_frames  = atomic_load(&p->malformed_frames);
    out_stats->dropped_dup_sid   = atomic_load(&p->dropped_dup_sid);
    out_stats->dropped_full      = atomic_load(&p->dropped_full);
    out_stats->active_sessions   = atomic_load(&p->active_sessions);
}

int dijun_agnss_proxy_get_malformed_diag(const DijunAgnssProxy *p,
                                         DijunAgnssMalformedDiag *out_diag)
{
    if (!out_diag) return -EINVAL;
    memset(out_diag, 0, sizeof(*out_diag));
    if (!p) return -ENOENT;
    int rc = -ENOENT;
    pthread_mutex_lock((pthread_mutex_t *)&p->info_mu);
    if (p->last_malf.seq > 0u) {
        *out_diag = p->last_malf;
        rc = 0;
    }
    pthread_mutex_unlock((pthread_mutex_t *)&p->info_mu);
    return rc;
}

int dijun_agnss_proxy_get_session_info(const DijunAgnssProxy *p,
                                       int32_t session_id,
                                       DijunAgnssSessionInfo *out_info)
{
    if (!p || !out_info) return -EINVAL;
    memset(out_info, 0, sizeof(*out_info));
    int rc = -ENOENT;
    pthread_mutex_lock((pthread_mutex_t *)&p->info_mu);
    for (uint32_t i = 0u; i < p->max_sessions; ++i) {
        if (p->info_snap[i].state != AGNSS_SESS_UNUSED &&
            p->info_snap[i].session_id == session_id) {
            *out_info = p->info_snap[i];
            rc = 0;
            break;
        }
    }
    pthread_mutex_unlock((pthread_mutex_t *)&p->info_mu);
    return rc;
}
