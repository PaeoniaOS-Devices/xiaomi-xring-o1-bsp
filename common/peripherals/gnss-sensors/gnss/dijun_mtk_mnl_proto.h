/* SPDX-License-Identifier: Apache-2.0
 * dijun_mtk_mnl_proto.h - Bounded little-endian MTK T800 HAL <-> gnss_daemon UDP codecs
 *
 * Uses canonical wire structs and IDs from dijun_gnss_proto.h (single source of truth).
 */
#ifndef DIJUN_MTK_MNL_PROTO_H
#define DIJUN_MTK_MNL_PROTO_H

#include <math.h>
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

_Static_assert(sizeof(MnlGnssMeasurementWire) == 0xc0, "MnlGnssMeasurementWire must be 0xc0 (192B)");
_Static_assert(offsetof(MnlGnssMeasurementWire, svid) == 0x04, "meas.svid @ +0x04");
_Static_assert(offsetof(MnlGnssMeasurementWire, constellation) == 0x06, "meas.constellation @ +0x06");
_Static_assert(offsetof(MnlGnssMeasurementWire, time_offset_ns) == 0x08, "meas.time_offset_ns @ +0x08");
_Static_assert(offsetof(MnlGnssMeasurementWire, state) == 0x10, "meas.state @ +0x10");
_Static_assert(offsetof(MnlGnssMeasurementWire, received_sv_time_in_ns) == 0x18, "meas.received_sv_time_in_ns @ +0x18");
_Static_assert(offsetof(MnlGnssMeasurementWire, received_sv_time_uncertainty_in_ns) == 0x20, "meas.received_sv_time_uncertainty_in_ns @ +0x20");
_Static_assert(offsetof(MnlGnssMeasurementWire, c_n0_dbhz) == 0x28, "meas.c_n0_dbhz @ +0x28");
_Static_assert(offsetof(MnlGnssMeasurementWire, pseudorange_rate_mps) == 0x30, "meas.pseudorange_rate_mps @ +0x30");
_Static_assert(offsetof(MnlGnssMeasurementWire, pseudorange_rate_uncertainty_mps) == 0x38, "meas.pseudorange_rate_uncertainty_mps @ +0x38");
_Static_assert(offsetof(MnlGnssMeasurementWire, accumulated_delta_range_state) == 0x40, "meas.adr_state @ +0x40");
_Static_assert(offsetof(MnlGnssMeasurementWire, accumulated_delta_range_m) == 0x48, "meas.adr_m @ +0x48");
_Static_assert(offsetof(MnlGnssMeasurementWire, accumulated_delta_range_uncertainty_m) == 0x50, "meas.adr_unc_m @ +0x50");
_Static_assert(offsetof(MnlGnssMeasurementWire, carrier_frequency_hz) == 0x58, "meas.carrier_frequency_hz @ +0x58");
_Static_assert(offsetof(MnlGnssMeasurementWire, carrier_cycles) == 0x60, "meas.carrier_cycles @ +0x60");
_Static_assert(offsetof(MnlGnssMeasurementWire, carrier_phase) == 0x68, "meas.carrier_phase @ +0x68");
_Static_assert(offsetof(MnlGnssMeasurementWire, carrier_phase_uncertainty) == 0x70, "meas.carrier_phase_uncertainty @ +0x70");
_Static_assert(offsetof(MnlGnssMeasurementWire, multipath_indicator) == 0x78, "meas.multipath_indicator @ +0x78");
_Static_assert(offsetof(MnlGnssMeasurementWire, snr_db) == 0x80, "meas.snr_db @ +0x80");
_Static_assert(offsetof(MnlGnssMeasurementWire, full_inter_signal_bias_ns) == 0x88, "meas.full_isb @ +0x88");
_Static_assert(offsetof(MnlGnssMeasurementWire, full_inter_signal_bias_uncertainty_ns) == 0x90, "meas.full_isb_unc @ +0x90");
_Static_assert(offsetof(MnlGnssMeasurementWire, satellite_inter_signal_bias_ns) == 0x98, "meas.sat_isb @ +0x98");
_Static_assert(offsetof(MnlGnssMeasurementWire, satellite_inter_signal_bias_uncertainty_ns) == 0xa0, "meas.sat_isb_unc @ +0xa0");
_Static_assert(offsetof(MnlGnssMeasurementWire, agc_level_db) == 0xa8, "meas.agc_level_db @ +0xa8");
_Static_assert(offsetof(MnlGnssMeasurementWire, baseband_cn0_dbhz) == 0xb0, "meas.baseband_cn0_dbhz @ +0xb0");
_Static_assert(offsetof(MnlGnssMeasurementWire, code_type) == 0xb8, "meas.code_type @ +0xb8");

_Static_assert(sizeof(MnlGnssClockWire) == 0x48, "MnlGnssClockWire must be 0x48 (72B)");
_Static_assert(offsetof(MnlGnssClockWire, time_ns) == 0x08, "clk.time_ns @ +0x08");
_Static_assert(offsetof(MnlGnssClockWire, full_bias_ns) == 0x18, "clk.full_bias_ns @ +0x18");
_Static_assert(offsetof(MnlGnssClockWire, drift_nsps) == 0x30, "clk.drift_nsps @ +0x30");
_Static_assert(offsetof(MnlGnssClockWire, hw_clock_discontinuity_count) == 0x40, "clk.hw_clock_discontinuity_count @ +0x40");

_Static_assert(sizeof(MnlGnssAgcWire) == 0x10, "MnlGnssAgcWire must be 0x10 (16B)");
_Static_assert(sizeof(MnlGnssDataWire) == 0x8718, "MnlGnssDataWire must be 0x8718 (34584B)");
_Static_assert(offsetof(MnlGnssDataWire, measurements) == 0x08, "data.measurements @ +0x08");
_Static_assert(offsetof(MnlGnssDataWire, clock) == 0x8648, "data.clock @ +0x8648");
_Static_assert(offsetof(MnlGnssDataWire, ref_sig_constellation) == 0x8690, "data.ref_sig_constellation @ +0x8690");
_Static_assert(offsetof(MnlGnssDataWire, ref_sig_carrier_freq_hz) == 0x8698, "data.ref_sig_carrier_freq_hz @ +0x8698");
_Static_assert(offsetof(MnlGnssDataWire, ref_sig_code_type) == 0x86a0, "data.ref_sig_code_type @ +0x86a0");
_Static_assert(offsetof(MnlGnssDataWire, elapsed_realtime_ns) == 0x86a8, "data.elapsed_realtime_ns @ +0x86a8");
_Static_assert(offsetof(MnlGnssDataWire, elapsed_realtime_unc_ns) == 0x86b0, "data.elapsed_realtime_unc_ns @ +0x86b0");
_Static_assert(offsetof(MnlGnssDataWire, agcs) == 0x86b8, "data.agcs @ +0x86b8");
_Static_assert(offsetof(MnlGnssDataWire, agc_tail_constellation) == 0x8708, "data.agc_tail_constellation @ +0x8708");
_Static_assert(offsetof(MnlGnssDataWire, is_full_tracking) == 0x8710, "data.is_full_tracking @ +0x8710");

_Static_assert(sizeof(MnlGpsMeasurementWire) == 0xf0, "MnlGpsMeasurementWire must be 0xf0 (240B)");
_Static_assert(offsetof(MnlGpsMeasurementWire, c_n0_dbhz) == 0x28, "gps_meas.c_n0_dbhz @ +0x28");
_Static_assert(offsetof(MnlGpsMeasurementWire, carrier_frequency_hz) == 0x78, "gps_meas.carrier_frequency_hz @ +0x78");
_Static_assert(offsetof(MnlGpsMeasurementWire, carrier_cycles) == 0x80, "gps_meas.carrier_cycles @ +0x80");
_Static_assert(offsetof(MnlGpsMeasurementWire, multipath_indicator) == 0xb8, "gps_meas.multipath_indicator @ +0xb8");
_Static_assert(offsetof(MnlGpsMeasurementWire, snr_db) == 0xc0, "gps_meas.snr_db @ +0xc0");
_Static_assert(sizeof(MnlGpsClockWire) == 0x40, "MnlGpsClockWire must be 0x40 (64B)");
_Static_assert(offsetof(MnlGpsClockWire, type) == 0x04, "gps_clk.type @ +0x04");
_Static_assert(offsetof(MnlGpsClockWire, time_ns) == 0x08, "gps_clk.time_ns @ +0x08");
_Static_assert(sizeof(MnlGpsDataWire) == 0x1e48, "MnlGpsDataWire must be 0x1e48 (7752B)");
_Static_assert(offsetof(MnlGpsDataWire, measurements) == 0x08, "gps_data.measurements @ +0x08");
_Static_assert(offsetof(MnlGpsDataWire, clock) == 0x1e08, "gps_data.clock @ +0x1e08");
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

/* ============================================================================
 * OS4.0.5.0 gps.default.so -> OpenHarmony .130 GnssMeasurement Decoders
 * Byte-exact field layout, OS4 +5.0 dB-Hz antenna bias, OHOS bitmask remap,
 * codeCategory table, NaN/Inf sanitization, and 128-slot dual-band truncation.
 * ============================================================================ */

static inline double mtk_sanitize_double(double v)
{
    return isfinite(v) ? v : 0.0;
}

static inline float mtk_sanitize_float(float v)
{
    return isfinite(v) ? v : 0.0f;
}

/* OS4.0.5.0 gps.default.so @ 0x126e4, 0x12730..0x12758:
 * Apply +5.0 dB-Hz antenna calibration bias strictly when c_n0_dbhz > 0.0f.
 * Zero, negative, or non-finite values stay 0.0f (NEVER fabricate signal). */
static inline float mtk_calibrate_sv_cn0_dbhz(float raw_cn0)
{
    if (!isfinite(raw_cn0) || raw_cn0 <= 0.0f) {
        return 0.0f;
    }
    return raw_cn0 + (float)MTK_MNL_GNSS_MEAS_CN0_BIAS_DB;
}

static inline double mtk_sanitize_nonneg_double(double v)
{
    return (isfinite(v) && v >= 0.0) ? v : 0.0;
}

static inline char mtk_ascii_toupper(char c)
{
    if (c >= 'a' && c <= 'z') {
        return (char)(c - ('a' - 'A'));
    }
    return c;
}

static inline uint32_t mtk_map_code_category(const char code_type[8])
{
    if (!code_type || code_type[0] == '\0') {
        return OHOS_GNSS_CODE_CAT_UNKNOWN;
    }
    switch (mtk_ascii_toupper(code_type[0])) {
    case 'A': return OHOS_GNSS_CODE_CAT_A;
    case 'B': return OHOS_GNSS_CODE_CAT_B;
    case 'C': return OHOS_GNSS_CODE_CAT_C;
    case 'I': return OHOS_GNSS_CODE_CAT_I;
    case 'L': return OHOS_GNSS_CODE_CAT_L;
    case 'M': return OHOS_GNSS_CODE_CAT_M;
    case 'N': return OHOS_GNSS_CODE_CAT_N;
    case 'P': return OHOS_GNSS_CODE_CAT_P;
    case 'Q': return OHOS_GNSS_CODE_CAT_Q;
    case 'S': return OHOS_GNSS_CODE_CAT_S;
    case 'W': return OHOS_GNSS_CODE_CAT_W;
    case 'X': return OHOS_GNSS_CODE_CAT_X;
    case 'Y': return OHOS_GNSS_CODE_CAT_Y;
    case 'Z': return OHOS_GNSS_CODE_CAT_Z;
    default:  return OHOS_GNSS_CODE_CAT_UNKNOWN;
    }
}

static inline uint32_t mtk_read_le32(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint16_t mtk_read_le16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0]) | ((uint16_t)p[1] << 8));
}

static inline uint64_t mtk_read_le64(const uint8_t *p)
{
    uint64_t v = 0ULL;
    for (size_t i = 0; i < 8U; ++i) {
        v |= ((uint64_t)p[i]) << (i * 8U);
    }
    return v;
}

static inline float mtk_read_lef32(const uint8_t *p)
{
    uint32_t u = mtk_read_le32(p);
    float f = 0.0f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

static inline double mtk_read_lef64(const uint8_t *p)
{
    uint64_t u = mtk_read_le64(p);
    double d = 0.0;
    memcpy(&d, &u, sizeof(d));
    return d;
}

static inline int mtk_is_secondary_band_freq(uint32_t mtk_flags, float freq_hz)
{
    if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ) == 0U) {
        return 0;
    }
    if (!isfinite(freq_hz) || freq_hz <= 0.0f) {
        return 0;
    }
    /* Non-L1 secondary bands: L5/B2a/E5a (1176.45 MHz), E5b/B2b (1207.14 MHz),
     * L2/B3/G2 (1227..1280 MHz). L1/B1C/E1 (1575.42 MHz), B1I (1561.098 MHz),
     * and GLO G1 (1595..1612 MHz) sit above 1500 MHz. */
    return (freq_hz >= 1150000000.0f && freq_hz <= 1300000000.0f) ? 1 : 0;
}

static inline int mtk_meas_priority_better(const uint8_t *a_ptr, uint16_t a_idx,
                                             const uint8_t *b_ptr, uint16_t b_idx)
{
    double a_cn0 = mtk_read_lef64(a_ptr + 0x28);
    double b_cn0 = mtk_read_lef64(b_ptr + 0x28);
    int a_valid_cn0 = (isfinite(a_cn0) && a_cn0 > 0.0) ? 1 : 0;
    int b_valid_cn0 = (isfinite(b_cn0) && b_cn0 > 0.0) ? 1 : 0;
    if (a_valid_cn0 != b_valid_cn0) {
        return a_valid_cn0 > b_valid_cn0;
    }

    uint32_t a_flags = mtk_read_le32(a_ptr + 0x00);
    uint32_t b_flags = mtk_read_le32(b_ptr + 0x00);
    int a_dual = mtk_is_secondary_band_freq(a_flags, mtk_read_lef32(a_ptr + 0x58));
    int b_dual = mtk_is_secondary_band_freq(b_flags, mtk_read_lef32(b_ptr + 0x58));
    if (a_dual != b_dual) {
        return a_dual > b_dual;
    }

    double a_score = a_valid_cn0 ? a_cn0 : 0.0;
    double b_score = b_valid_cn0 ? b_cn0 : 0.0;
    if (a_score != b_score) {
        return a_score > b_score;
    }
    return a_idx < b_idx;
}

static inline void mtk_decode_one_gnss_meas_wire(const uint8_t *m, OhosGnssMeasurement *dst)
{
    uint32_t mtk_flags = mtk_read_le32(m + 0x00);
    int16_t  svid      = (int16_t)mtk_read_le16(m + 0x04);
    uint8_t  constell  = m[0x06];
    double   cn0_raw   = mtk_read_lef64(m + 0x28);
    double   cn0_out   = 0.0;
    if (isfinite(cn0_raw)) {
        /* OS4 gps.default.so @ 0x12bb8/0x12c44/0x12ca4: +5.0 dB-Hz when > 0.0 */
        cn0_out = (cn0_raw > 0.0) ? (cn0_raw + MTK_MNL_GNSS_MEAS_CN0_BIAS_DB) : cn0_raw;
    }

    float  freq_raw      = mtk_read_lef32(m + 0x58);
    float  freq_out      = (isfinite(freq_raw) && freq_raw > 0.0f) ? freq_raw : 0.0f;
    double phase_raw     = mtk_read_lef64(m + 0x68);
    double phase_out     = isfinite(phase_raw) ? phase_raw : 0.0;
    double phase_unc_raw = mtk_read_lef64(m + 0x70);
    double phase_unc_out = mtk_sanitize_nonneg_double(phase_unc_raw);
    double snr_raw       = mtk_read_lef64(m + 0x80);
    double agc_raw       = mtk_read_lef64(m + 0xa8);
    double agc_out       = isfinite(agc_raw) ? agc_raw : 0.0;
    uint8_t mp_raw       = m[0x78];

    char code_type[8];
    memcpy(code_type, m + 0xb8, sizeof(code_type));
    code_type[7] = '\0';

    /* Spec 3.3 exact bitmask remap: NEVER pass MTK/AOSP flags raw to OHOS.
     * Bits 6..9 (IONO/TROP/SV_CLOCK_BIAS/SV_CLOCK_DRIFT_BIAS) stay cleared. */
    uint32_t ohos_flags = 0U;
    if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_SNR) != 0U && isfinite(snr_raw)) {
        ohos_flags |= OHOS_GNSS_MEAS_VALID_SNR;
    }
    if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ) != 0U && freq_out > 0.0f) {
        ohos_flags |= OHOS_GNSS_MEAS_VALID_CARRIER_FREQ;
    }
    if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_CARRIER_CYCLES) != 0U) {
        ohos_flags |= OHOS_GNSS_MEAS_VALID_CARRIER_CYCLES;
    }
    if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE) != 0U && isfinite(phase_raw)) {
        ohos_flags |= OHOS_GNSS_MEAS_VALID_CARRIER_PHASE;
    }
    if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE_UNC) != 0U &&
        isfinite(phase_unc_raw) && phase_unc_raw >= 0.0) {
        ohos_flags |= OHOS_GNSS_MEAS_VALID_CARRIER_PHASE_UNC;
    }
    if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_AGC) != 0U && isfinite(agc_raw)) {
        ohos_flags |= OHOS_GNSS_MEAS_VALID_AGC;
    }

    dst->size                             = sizeof(*dst);
    dst->fieldValidflags                  = ohos_flags;
    dst->satelliteId                      = svid;
    dst->constellationCategory            = (constell <= OHOS_GNSS_CONSTELLATION_IRNSS) ? (int16_t)constell : 0;
    dst->timeOffset                       = mtk_sanitize_double(mtk_read_lef64(m + 0x08));
    dst->syncState                        = mtk_read_le32(m + 0x10) & OHOS_GNSS_SYNC_STATE_MASK;
    dst->receivedSatelliteTime            = (int64_t)mtk_read_le64(m + 0x18);
    dst->receivedSatelliteTimeUncertainty = (int64_t)mtk_read_le64(m + 0x20);
    dst->cn0                              = cn0_out;
    dst->pseudorangeRate                  = mtk_sanitize_double(mtk_read_lef64(m + 0x30));
    dst->pseudorangeRateUncertainty       = mtk_sanitize_nonneg_double(mtk_read_lef64(m + 0x38));
    dst->accumulatedDeltaRangeFlag        = (uint32_t)(mtk_read_le16(m + 0x40) & OHOS_GNSS_ADR_FLAG_MASK);
    dst->accumulatedDeltaRange            = mtk_sanitize_double(mtk_read_lef64(m + 0x48));
    dst->accumulatedDeltaRangeUncertainty = mtk_sanitize_nonneg_double(mtk_read_lef64(m + 0x50));
    dst->carrierFrequency                 = freq_out;
    dst->carrierCyclesCount               = (int64_t)mtk_read_le64(m + 0x60);
    dst->carrierPhase                     = phase_out;
    dst->carrierPhaseUncertainty          = phase_unc_out;
    dst->multipathFlag                    = (mp_raw <= OHOS_GNSS_MULTIPATH_NOT_PRESENT) ? (uint32_t)mp_raw : OHOS_GNSS_MULTIPATH_UNKNOWN;
    dst->agcGain                          = agc_out;
    dst->codeCategory                     = mtk_map_code_category(code_type);
    dst->ionoCorrect                      = 0.0;
    dst->tropCorrect                      = 0.0;
    dst->satelliteClockBias               = 0.0;
    dst->satelliteClockDriftBias          = 0.0;
}

/* Decodes raw MTK cmd=108 MnlGnssDataWire (exactly 0x8718 = 34584 bytes) into
 * zero-cleared OhosGnssMeasurementInfo (0x5c80 = 23680 bytes).
 * Returns 0 on success, -1 on malformed/truncated input or out-of-range count. */
static inline int mtk_decode_gnss_measurement_108(const uint8_t *wire_buf, size_t wire_len,
                                                  OhosGnssMeasurementInfo *out)
{
    if (!wire_buf || !out || wire_len != 0x8718U) {
        return -1;
    }
    uint64_t raw_count = mtk_read_le64(wire_buf + 0x00);
    if (raw_count > (uint64_t)MTK_MNL_MAX_MEAS) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->size = sizeof(*out);

    /* Clock @ +0x8648 (MnlGnssClockWire, 0x48 B) */
    const uint8_t *clk = wire_buf + 0x8648U;
    uint16_t raw_clk_flags = mtk_read_le16(clk + 0x00);
    double clk_time_unc = mtk_read_lef64(clk + 0x10);
    double clk_bias     = mtk_read_lef64(clk + 0x20);
    double clk_bias_unc = mtk_read_lef64(clk + 0x28);
    double clk_drift    = mtk_read_lef64(clk + 0x30);
    double clk_dr_unc   = mtk_read_lef64(clk + 0x38);

    /* Mask AOSP bit >= 7 (elapsed_rt) so OHOS clockJump/HWFreBias/HWFreDrift never false-trigger */
    uint16_t ohos_clk_flags = (uint16_t)(raw_clk_flags & OHOS_GNSS_CLK_VALID_MTK_MASK);
    if (!isfinite(clk_time_unc) || clk_time_unc < 0.0) {
        ohos_clk_flags = (uint16_t)(ohos_clk_flags & ~OHOS_GNSS_CLK_VALID_TIME_UNC);
        clk_time_unc = 0.0;
    }
    if (!isfinite(clk_bias)) {
        ohos_clk_flags = (uint16_t)(ohos_clk_flags & ~OHOS_GNSS_CLK_VALID_BIAS);
        clk_bias = 0.0;
    }
    if (!isfinite(clk_bias_unc) || clk_bias_unc < 0.0) {
        ohos_clk_flags = (uint16_t)(ohos_clk_flags & ~OHOS_GNSS_CLK_VALID_BIAS_UNC);
        clk_bias_unc = 0.0;
    }
    if (!isfinite(clk_drift)) {
        ohos_clk_flags = (uint16_t)(ohos_clk_flags & ~OHOS_GNSS_CLK_VALID_DRIFT);
        clk_drift = 0.0;
    }
    if (!isfinite(clk_dr_unc) || clk_dr_unc < 0.0) {
        ohos_clk_flags = (uint16_t)(ohos_clk_flags & ~OHOS_GNSS_CLK_VALID_DRIFT_UNC);
        clk_dr_unc = 0.0;
    }

    out->gnssClock.size                     = sizeof(out->gnssClock);
    out->gnssClock.fieldValidFlags          = ohos_clk_flags;
    out->gnssClock.leapSecond               = (int16_t)mtk_read_le16(clk + 0x02);
    out->gnssClock.receiverClockTime        = (int64_t)mtk_read_le64(clk + 0x08);
    out->gnssClock.timeUncertainty          = clk_time_unc;
    out->gnssClock.rcvClockFullBias         = (int64_t)mtk_read_le64(clk + 0x18);
    out->gnssClock.rcvClockSubBias          = clk_bias;
    out->gnssClock.biasUncertainty          = clk_bias_unc;
    out->gnssClock.clockDrift               = clk_drift;
    out->gnssClock.clockDriftUncertainty    = clk_dr_unc;
    out->gnssClock.clockInterruptCnt        = mtk_read_le32(clk + 0x40);
    out->gnssClock.clockJumpThreshold       = 0.0;
    out->gnssClock.clockHWFreBiasIndicator  = 0U;
    out->gnssClock.clockHWFreDriftIndicator = 0U;

    /* Elapsed realtime @ +0x86a8 (no flags field on wire) */
    int64_t ert_ns = (int64_t)mtk_read_le64(wire_buf + 0x86a8U);
    double ert_unc = mtk_read_lef64(wire_buf + 0x86b0U);
    out->elapsedRealtime = (ert_ns > 0) ? (uint64_t)ert_ns : 0ULL;
    out->uncertainty     = (isfinite(ert_unc) && ert_unc > 0.0 && ert_unc < 18446744073709549568.0)
                               ? (uint64_t)ert_unc
                               : 0ULL;

    size_t n_in = (size_t)raw_count;
    if (n_in <= (size_t)OHOS_GNSS_MAX_MEASUREMENTS) {
        out->measurementCount = n_in;
        for (size_t i = 0; i < n_in; ++i) {
            mtk_decode_one_gnss_meas_wire(wire_buf + 0x08U + i * 0xc0U,
                                          &out->measurements[i]);
        }
        return 0;
    }

    /* n_in > 128: prioritize valid high-CN0 and dual-band (non-L1) satellites. */
    uint16_t order[MTK_MNL_MAX_MEAS];
    for (size_t i = 0; i < n_in; ++i) {
        order[i] = (uint16_t)i;
    }
    for (size_t i = 1; i < n_in; ++i) {
        uint16_t key = order[i];
        const uint8_t *kptr = wire_buf + 0x08U + (size_t)key * 0xc0U;
        size_t j = i;
        while (j > 0U) {
            uint16_t prev = order[j - 1U];
            const uint8_t *pptr = wire_buf + 0x08U + (size_t)prev * 0xc0U;
            if (!mtk_meas_priority_better(kptr, key, pptr, prev)) {
                break;
            }
            order[j] = prev;
            --j;
        }
        order[j] = key;
    }
    /* Sort selected top-128 indices ascending for deterministic output ordering. */
    size_t keep = (size_t)OHOS_GNSS_MAX_MEASUREMENTS;
    for (size_t i = 1; i < keep; ++i) {
        uint16_t key = order[i];
        size_t j = i;
        while (j > 0U && order[j - 1U] > key) {
            order[j] = order[j - 1U];
            --j;
        }
        order[j] = key;
    }
    out->measurementCount = keep;
    for (size_t i = 0; i < keep; ++i) {
        mtk_decode_one_gnss_meas_wire(wire_buf + 0x08U + (size_t)order[i] * 0xc0U,
                                      &out->measurements[i]);
    }
    /* Remaining slots [keep..127] stay strictly zeroed by memset(out, 0, sizeof(*out)). */
    return 0;
}

/* Decodes legacy MTK cmd=106 MnlGpsDataWire (exactly 0x1e48 = 7752 bytes) into
 * zero-cleared OhosGnssMeasurementInfo (0x5c80 = 23680 bytes).
 * Returns 0 on success, -1 on malformed/truncated input or out-of-range count. */
static inline int mtk_decode_gps_measurement_106(const uint8_t *wire_buf, size_t wire_len,
                                                 OhosGnssMeasurementInfo *out)
{
    if (!wire_buf || !out || wire_len != 0x1e48U) {
        return -1;
    }
    uint64_t raw_count = mtk_read_le64(wire_buf + 0x00);
    if (raw_count > (uint64_t)MTK_MNL_MAX_GPS_MEAS) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->size = sizeof(*out);

    /* Legacy GpsClock @ +0x1e08 (0x40 B) */
    const uint8_t *clk = wire_buf + 0x1e08U;
    uint16_t raw_clk_flags = mtk_read_le16(clk + 0x00);
    double clk_time_unc = mtk_read_lef64(clk + 0x10);
    double clk_bias     = mtk_read_lef64(clk + 0x20);
    double clk_bias_unc = mtk_read_lef64(clk + 0x28);
    double clk_drift    = mtk_read_lef64(clk + 0x30);
    double clk_dr_unc   = mtk_read_lef64(clk + 0x38);

    uint16_t ohos_clk_flags = (uint16_t)(raw_clk_flags & OHOS_GNSS_CLK_VALID_MTK_MASK);
    if (!isfinite(clk_time_unc) || clk_time_unc < 0.0) {
        ohos_clk_flags = (uint16_t)(ohos_clk_flags & ~OHOS_GNSS_CLK_VALID_TIME_UNC);
        clk_time_unc = 0.0;
    }
    if (!isfinite(clk_bias)) {
        ohos_clk_flags = (uint16_t)(ohos_clk_flags & ~OHOS_GNSS_CLK_VALID_BIAS);
        clk_bias = 0.0;
    }
    if (!isfinite(clk_bias_unc) || clk_bias_unc < 0.0) {
        ohos_clk_flags = (uint16_t)(ohos_clk_flags & ~OHOS_GNSS_CLK_VALID_BIAS_UNC);
        clk_bias_unc = 0.0;
    }
    if (!isfinite(clk_drift)) {
        ohos_clk_flags = (uint16_t)(ohos_clk_flags & ~OHOS_GNSS_CLK_VALID_DRIFT);
        clk_drift = 0.0;
    }
    if (!isfinite(clk_dr_unc) || clk_dr_unc < 0.0) {
        ohos_clk_flags = (uint16_t)(ohos_clk_flags & ~OHOS_GNSS_CLK_VALID_DRIFT_UNC);
        clk_dr_unc = 0.0;
    }

    out->gnssClock.size                  = sizeof(out->gnssClock);
    out->gnssClock.fieldValidFlags       = ohos_clk_flags;
    out->gnssClock.leapSecond            = (int16_t)mtk_read_le16(clk + 0x02);
    out->gnssClock.receiverClockTime     = (int64_t)mtk_read_le64(clk + 0x08);
    out->gnssClock.timeUncertainty       = clk_time_unc;
    out->gnssClock.rcvClockFullBias      = (int64_t)mtk_read_le64(clk + 0x18);
    out->gnssClock.rcvClockSubBias       = clk_bias;
    out->gnssClock.biasUncertainty       = clk_bias_unc;
    out->gnssClock.clockDrift            = clk_drift;
    out->gnssClock.clockDriftUncertainty = clk_dr_unc;

    size_t n_in = (size_t)raw_count;
    out->measurementCount = n_in;
    for (size_t i = 0; i < n_in; ++i) {
        const uint8_t *m = wire_buf + 0x08U + i * 0xf0U;
        OhosGnssMeasurement *dst = &out->measurements[i];
        uint32_t mtk_flags = mtk_read_le32(m + 0x00);
        int8_t   prn       = (int8_t)m[0x04];
        double   cn0_raw   = mtk_read_lef64(m + 0x28);
        double   cn0_out   = 0.0;
        if (isfinite(cn0_raw)) {
            cn0_out = (cn0_raw > 0.0) ? (cn0_raw + MTK_MNL_GNSS_MEAS_CN0_BIAS_DB) : cn0_raw;
        }
        float  freq_raw      = mtk_read_lef32(m + 0x78);
        float  freq_out      = (isfinite(freq_raw) && freq_raw > 0.0f) ? freq_raw : 0.0f;
        double phase_raw     = mtk_read_lef64(m + 0x88);
        double phase_out     = isfinite(phase_raw) ? phase_raw : 0.0;
        double phase_unc_raw = mtk_read_lef64(m + 0x90);
        double phase_unc_out = mtk_sanitize_nonneg_double(phase_unc_raw);
        double snr_raw       = mtk_read_lef64(m + 0xc0);
        uint8_t mp_raw       = m[0xb8];

        uint32_t ohos_flags = 0U;
        if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_SNR) != 0U && isfinite(snr_raw)) {
            ohos_flags |= OHOS_GNSS_MEAS_VALID_SNR;
        }
        if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_CARRIER_FREQ) != 0U && freq_out > 0.0f) {
            ohos_flags |= OHOS_GNSS_MEAS_VALID_CARRIER_FREQ;
        }
        if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_CARRIER_CYCLES) != 0U) {
            ohos_flags |= OHOS_GNSS_MEAS_VALID_CARRIER_CYCLES;
        }
        if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE) != 0U && isfinite(phase_raw)) {
            ohos_flags |= OHOS_GNSS_MEAS_VALID_CARRIER_PHASE;
        }
        if ((mtk_flags & MTK_GNSS_MEAS_FLAG_HAS_CARRIER_PHASE_UNC) != 0U &&
            isfinite(phase_unc_raw) && phase_unc_raw >= 0.0) {
            ohos_flags |= OHOS_GNSS_MEAS_VALID_CARRIER_PHASE_UNC;
        }

        dst->size                             = sizeof(*dst);
        dst->fieldValidflags                  = ohos_flags;
        dst->satelliteId                      = (int16_t)prn;
        dst->constellationCategory            = (int16_t)OHOS_GNSS_CONSTELLATION_GPS;
        dst->timeOffset                       = mtk_sanitize_double(mtk_read_lef64(m + 0x08));
        dst->syncState                        = (uint32_t)mtk_read_le16(m + 0x10) & OHOS_GNSS_SYNC_STATE_MASK;
        dst->receivedSatelliteTime            = (int64_t)mtk_read_le64(m + 0x18);
        dst->receivedSatelliteTimeUncertainty = (int64_t)mtk_read_le64(m + 0x20);
        dst->cn0                              = cn0_out;
        dst->pseudorangeRate                  = mtk_sanitize_double(mtk_read_lef64(m + 0x30));
        dst->pseudorangeRateUncertainty       = mtk_sanitize_nonneg_double(mtk_read_lef64(m + 0x38));
        dst->accumulatedDeltaRangeFlag        = (uint32_t)(mtk_read_le16(m + 0x40) & OHOS_GNSS_ADR_FLAG_MASK);
        dst->accumulatedDeltaRange            = mtk_sanitize_double(mtk_read_lef64(m + 0x48));
        dst->accumulatedDeltaRangeUncertainty = mtk_sanitize_nonneg_double(mtk_read_lef64(m + 0x50));
        dst->carrierFrequency                 = freq_out;
        dst->carrierCyclesCount               = (int64_t)mtk_read_le64(m + 0x80);
        dst->carrierPhase                     = phase_out;
        dst->carrierPhaseUncertainty          = phase_unc_out;
        dst->multipathFlag                    = (mp_raw <= OHOS_GNSS_MULTIPATH_NOT_PRESENT) ? (uint32_t)mp_raw : OHOS_GNSS_MULTIPATH_UNKNOWN;
        dst->agcGain                          = 0.0;
        dst->codeCategory                     = OHOS_GNSS_CODE_CAT_UNKNOWN;
    }
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_MTK_MNL_PROTO_H */
