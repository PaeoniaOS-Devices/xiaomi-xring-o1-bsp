/* SPDX-License-Identifier: Apache-2.0
 * dijun_mtk_mnl_proto.h - Bounded little-endian MTK T800 HAL <-> gnss_daemon UDP codecs
 *
 * Uses canonical wire structs and IDs from dijun_gnss_proto.h (single source of truth).
 */
#ifndef DIJUN_MTK_MNL_PROTO_H
#define DIJUN_MTK_MNL_PROTO_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "dijun_gnss_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MTK_MNL_MAX_DGRAM_BYTES 65536U

#if defined(__LP64__) && !defined(__cplusplus)
_Static_assert(sizeof(MtkGpsLocationWire) == 0x58, "MtkGpsLocationWire must be 88 bytes");
_Static_assert(offsetof(MtkGpsLocationWire, lat) == 0x08, "lat @ +0x08");
_Static_assert(offsetof(MtkGpsLocationWire, h_accuracy) == 0x28, "h_accuracy @ +0x28");
_Static_assert(offsetof(MtkGpsLocationWire, timestamp) == 0x38, "timestamp @ +0x38");
_Static_assert(offsetof(MtkGpsLocationWire, elapsed_realtime_ns) == 0x48, "elapsed_realtime_ns @ +0x48");
_Static_assert(sizeof(MtkGnssSvItemWire) == 0x20, "MtkGnssSvItemWire must be 32 bytes");
_Static_assert(offsetof(MtkGnssSvItemWire, flags) == 0x10, "flags @ +0x10");
_Static_assert(offsetof(MtkGnssSvItemWire, carrier_frequency) == 0x14, "carrier_frequency @ +0x14");
_Static_assert(sizeof(MtkGnssSvInfoWire) == 0x1868, "MtkGnssSvInfoWire must be 6248 bytes");
#endif

static inline int mtk_put_byte(uint8_t *buf, size_t cap, size_t *off, uint8_t v)
{
    if (*off + 1U > cap) {
        return -1;
    }
    buf[(*off)++] = v;
    return 0;
}

static inline int mtk_put_short(uint8_t *buf, size_t cap, size_t *off, uint16_t v)
{
    if (*off + 2U > cap) {
        return -1;
    }
    buf[*off + 0U] = (uint8_t)(v & 0xffU);
    buf[*off + 1U] = (uint8_t)((v >> 8) & 0xffU);
    *off += 2U;
    return 0;
}

static inline int mtk_put_int(uint8_t *buf, size_t cap, size_t *off, int32_t v)
{
    if (*off + 4U > cap) {
        return -1;
    }
    uint32_t u = (uint32_t)v;
    buf[*off + 0U] = (uint8_t)(u & 0xffU);
    buf[*off + 1U] = (uint8_t)((u >> 8) & 0xffU);
    buf[*off + 2U] = (uint8_t)((u >> 16) & 0xffU);
    buf[*off + 3U] = (uint8_t)((u >> 24) & 0xffU);
    *off += 4U;
    return 0;
}

static inline int mtk_put_long(uint8_t *buf, size_t cap, size_t *off, int64_t v)
{
    if (*off + 8U > cap) {
        return -1;
    }
    uint64_t u = (uint64_t)v;
    for (size_t i = 0; i < 8U; ++i) {
        buf[*off + i] = (uint8_t)((u >> (i * 8U)) & 0xffU);
    }
    *off += 8U;
    return 0;
}

static inline int mtk_put_float(uint8_t *buf, size_t cap, size_t *off, float v)
{
    uint32_t u = 0;
    memcpy(&u, &v, sizeof(u));
    return mtk_put_int(buf, cap, off, (int32_t)u);
}

static inline int mtk_put_double(uint8_t *buf, size_t cap, size_t *off, double v)
{
    uint64_t u = 0;
    memcpy(&u, &v, sizeof(u));
    return mtk_put_long(buf, cap, off, (int64_t)u);
}

static inline int mtk_put_binary(uint8_t *buf, size_t cap, size_t *off, const void *data, uint32_t len)
{
    if (*off + 4U + (size_t)len > cap) {
        return -1;
    }
    if (mtk_put_int(buf, cap, off, (int32_t)len) != 0) {
        return -1;
    }
    if (len > 0U && data) {
        memcpy(buf + *off, data, len);
        *off += len;
    }
    return 0;
}

static inline int mtk_put_string(uint8_t *buf, size_t cap, size_t *off, const char *s)
{
    if (!s) {
        return mtk_put_byte(buf, cap, off, 0U);
    }
    size_t slen = strlen(s);
    uint32_t wire_len = (uint32_t)(slen + 1U);
    if (*off + 1U + 4U + (size_t)wire_len > cap) {
        return -1;
    }
    buf[(*off)++] = 1U;
    if (mtk_put_int(buf, cap, off, (int32_t)wire_len) != 0) {
        return -1;
    }
    memcpy(buf + *off, s, slen);
    buf[*off + slen] = '\0';
    *off += (size_t)wire_len;
    return 0;
}

static inline int mtk_get_byte(const uint8_t *buf, size_t len, size_t *off, uint8_t *out)
{
    if (*off + 1U > len) {
        return -1;
    }
    *out = buf[(*off)++];
    return 0;
}

static inline int mtk_get_short(const uint8_t *buf, size_t len, size_t *off, uint16_t *out)
{
    if (*off + 2U > len) {
        return -1;
    }
    *out = (uint16_t)(((uint16_t)buf[*off + 0U]) |
                      ((uint16_t)buf[*off + 1U] << 8));
    *off += 2U;
    return 0;
}

static inline int mtk_get_int(const uint8_t *buf, size_t len, size_t *off, int32_t *out)
{
    if (*off + 4U > len) {
        return -1;
    }
    uint32_t u = ((uint32_t)buf[*off + 0U]) |
                 ((uint32_t)buf[*off + 1U] << 8) |
                 ((uint32_t)buf[*off + 2U] << 16) |
                 ((uint32_t)buf[*off + 3U] << 24);
    *off += 4U;
    *out = (int32_t)u;
    return 0;
}

static inline int mtk_get_long(const uint8_t *buf, size_t len, size_t *off, int64_t *out)
{
    if (*off + 8U > len) {
        return -1;
    }
    uint64_t u = 0;
    for (size_t i = 0; i < 8U; ++i) {
        u |= ((uint64_t)buf[*off + i]) << (i * 8U);
    }
    *off += 8U;
    *out = (int64_t)u;
    return 0;
}

static inline int mtk_get_binary(const uint8_t *buf, size_t len, size_t *off,
                                 void *dst, size_t dst_cap, size_t *out_copied)
{
    int32_t blen = 0;
    if (mtk_get_int(buf, len, off, &blen) != 0 || blen < 0) {
        return -1;
    }
    size_t avail = len - *off;
    size_t take = (size_t)blen;
    if (take > avail) {
        take = avail;
    }
    size_t copy_n = take < dst_cap ? take : dst_cap;
    if (copy_n > 0U && dst) {
        memcpy(dst, buf + *off, copy_n);
    }
    *off += take;
    if (out_copied) {
        *out_copied = copy_n;
    }
    return 0;
}

static inline int mtk_get_string(const uint8_t *buf, size_t len, size_t *off,
                                 char *dst, size_t dst_cap, size_t *out_strlen)
{
    if (dst && dst_cap > 0U) {
        dst[0] = '\0';
    }
    if (out_strlen) {
        *out_strlen = 0U;
    }
    if (*off + 1U > len) {
        return -1;
    }
    uint8_t present = buf[(*off)++];
    if (present == 0U) {
        return 0;
    }
    int32_t slen = 0;
    if (mtk_get_int(buf, len, off, &slen) != 0 || slen <= 0) {
        return -1;
    }
    size_t avail = len - *off;
    size_t take = (size_t)slen;
    if (take > avail) {
        take = avail;
    }
    if (dst && dst_cap > 0U) {
        size_t copy_n = take < (dst_cap - 1U) ? take : (dst_cap - 1U);
        if (copy_n > 0U) {
            memcpy(dst, buf + *off, copy_n);
        }
        dst[copy_n] = '\0';
        if (out_strlen) {
            *out_strlen = strlen(dst);
        }
    }
    *off += take;
    return 0;
}

/* ============================================================================
 * OS4.0.5.0 gps.default.so Byte-Exact hal2mnl Encoders (Single Source of Truth)
 * ============================================================================ */

static inline int mtk_encode_set_pos_mode(uint8_t *buf, size_t cap, size_t *out_len,
                                          int32_t mode, int32_t recurrence,
                                          int32_t min_interval_ms,
                                          int32_t preferred_acc,
                                          int32_t preferred_time,
                                          uint8_t low_power_mode)
{
    size_t off = 0;
    if (!buf || !out_len) return -1;
    if (mtk_put_int(buf, cap, &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(buf, cap, &off, MTK_HAL2MNL_GPS_SET_POSITION_MODE) != 0 ||
        mtk_put_int(buf, cap, &off, mode) != 0 ||
        mtk_put_int(buf, cap, &off, recurrence) != 0 ||
        mtk_put_int(buf, cap, &off, min_interval_ms) != 0 ||
        mtk_put_int(buf, cap, &off, preferred_acc) != 0 ||
        mtk_put_int(buf, cap, &off, preferred_time) != 0 ||
        mtk_put_byte(buf, cap, &off, (uint8_t)(low_power_mode & 1u)) != 0) {
        return -1;
    }
    *out_len = off;
    return 0;
}

static inline int mtk_encode_inject_time(uint8_t *buf, size_t cap, size_t *out_len,
                                         int64_t time_ms, int64_t time_ref_ms,
                                         int32_t uncertainty_ms)
{
    size_t off = 0;
    if (!buf || !out_len) return -1;
    if (mtk_put_int(buf, cap, &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(buf, cap, &off, MTK_HAL2MNL_INJECT_TIME) != 0 ||
        mtk_put_long(buf, cap, &off, time_ms) != 0 ||
        mtk_put_long(buf, cap, &off, time_ref_ms) != 0 ||
        mtk_put_int(buf, cap, &off, uncertainty_ms) != 0) {
        return -1;
    }
    *out_len = off;
    return 0;
}

static inline int mtk_encode_inject_location(uint8_t *buf, size_t cap, size_t *out_len,
                                             double lat, double lon, float accuracy_m)
{
    size_t off = 0;
    if (!buf || !out_len) return -1;
    if (mtk_put_int(buf, cap, &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(buf, cap, &off, MTK_HAL2MNL_INJECT_LOCATION) != 0 ||
        mtk_put_double(buf, cap, &off, lat) != 0 ||
        mtk_put_double(buf, cap, &off, lon) != 0 ||
        mtk_put_float(buf, cap, &off, accuracy_m) != 0) {
        return -1;
    }
    *out_len = off;
    return 0;
}

/* gps.default.so @ 0xd25c: ver(1), cmd(301), int(type), string(host), int(port) */
static inline int mtk_encode_set_server(uint8_t *buf, size_t cap, size_t *out_len,
                                        int32_t type, const char *host, int32_t port)
{
    size_t off = 0;
    if (!buf || !out_len) return -1;
    if (mtk_put_int(buf, cap, &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(buf, cap, &off, MTK_HAL2MNL_AGPS_SET_SERVER) != 0 ||
        mtk_put_int(buf, cap, &off, type) != 0 ||
        mtk_put_string(buf, cap, &off, host) != 0 ||
        mtk_put_int(buf, cap, &off, port) != 0) {
        return -1;
    }
    *out_len = off;
    return 0;
}

/* gps.default.so @ 0xd358: ver(1), cmd(302), 5 x int32(type, mcc, mnc, lac, cid) = 28 bytes */
static inline int mtk_encode_set_ref_location(uint8_t *buf, size_t cap, size_t *out_len,
                                              int32_t type, int32_t mcc, int32_t mnc,
                                              int32_t lac, int32_t cid)
{
    size_t off = 0;
    if (!buf || !out_len) return -1;
    if (mtk_put_int(buf, cap, &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(buf, cap, &off, MTK_HAL2MNL_SET_REF_LOCATION) != 0 ||
        mtk_put_int(buf, cap, &off, type) != 0 ||
        mtk_put_int(buf, cap, &off, mcc) != 0 ||
        mtk_put_int(buf, cap, &off, mnc) != 0 ||
        mtk_put_int(buf, cap, &off, lac) != 0 ||
        mtk_put_int(buf, cap, &off, cid) != 0) {
        return -1;
    }
    *out_len = off;
    return 0;
}

/* gps.default.so @ 0xd480: ver(1), cmd(303), int(type), string(setid) */
static inline int mtk_encode_set_id(uint8_t *buf, size_t cap, size_t *out_len,
                                    int32_t type, const char *setid)
{
    size_t off = 0;
    if (!buf || !out_len) return -1;
    if (mtk_put_int(buf, cap, &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(buf, cap, &off, MTK_HAL2MNL_SET_ID) != 0 ||
        mtk_put_int(buf, cap, &off, type) != 0 ||
        mtk_put_string(buf, cap, &off, setid) != 0) {
        return -1;
    }
    *out_len = off;
    return 0;
}

/* gps.default.so @ 0xd718 & gnss_daemon @ 0x18a3c..0x18ae0:
 * ver(1), cmd(501), long(networkHandle), byte(isConnected & 1), short(capabilities), string(apn) */
static inline int mtk_encode_update_network_state(uint8_t *buf, size_t cap, size_t *out_len,
                                                  uint64_t network_handle,
                                                  uint8_t is_connected,
                                                  uint16_t capabilities,
                                                  const char *apn)
{
    size_t off = 0;
    if (!buf || !out_len) return -1;
    if (mtk_put_int(buf, cap, &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(buf, cap, &off, MTK_HAL2MNL_UPDATE_NETWORK_STATE) != 0 ||
        mtk_put_long(buf, cap, &off, (int64_t)network_handle) != 0 ||
        mtk_put_byte(buf, cap, &off, (uint8_t)(is_connected ? 1u : 0u)) != 0 ||
        mtk_put_short(buf, cap, &off, capabilities) != 0 ||
        mtk_put_string(buf, cap, &off, apn) != 0) {
        return -1;
    }
    *out_len = off;
    return 0;
}

/* gps.default.so @ 0xd834: ver(1), cmd(502), int(available), string(apn) */
static inline int mtk_encode_update_network_avail(uint8_t *buf, size_t cap, size_t *out_len,
                                                  int32_t available, const char *apn)
{
    size_t off = 0;
    if (!buf || !out_len) return -1;
    if (mtk_put_int(buf, cap, &off, MTK_MNL_WIRE_VERSION) != 0 ||
        mtk_put_int(buf, cap, &off, MTK_HAL2MNL_UPDATE_NETWORK_AVAIL) != 0 ||
        mtk_put_int(buf, cap, &off, available ? 1 : 0) != 0 ||
        mtk_put_string(buf, cap, &off, apn) != 0) {
        return -1;
    }
    *out_len = off;
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_MTK_MNL_PROTO_H */
