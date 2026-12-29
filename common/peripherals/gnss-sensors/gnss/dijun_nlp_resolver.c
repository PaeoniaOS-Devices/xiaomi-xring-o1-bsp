/* SPDX-License-Identifier: Apache-2.0
 * dijun_nlp_resolver.c - S2 Scheme-B Layered Native Location Resolver & Multi-AP Scanner
 *
 *   - Default allow_container_assist = 0 (false): zero AnCo / Android container dependency.
 *   - L1: 4096-entry O(1) FNV-1a LRU persistent cache; ONLY real HW GNSS (acc <= 30m) may
 *     persist to L1 disk cache (filters legacy coarse/poisoned disk entries on load).
 *   - L2-A: BeaconDB public multi-AP geolocation with MANDATORY "considerIp":false (WGS-84).
 *   - L2-B: Optional user-key Amap /position & Tencent /ws/location/v1/network slots
 *     (zero hardcoded keys; GCJ-02 -> WGS-84 iterative inversion < 0.5m residual).
 *   - L3: Scheme-B China-direct-first IP city fallback (optional Tencent/Amap personal keys ->
 *     verified China-direct keyless JSON APIs -> overseas fallback last) with > 300km soft
 *     consistency demotion (zero MCC=460 hard block; 0 cache write; 0 AGPS inject; 5..25km).
 *   - Multi-AP nl80211: GET_SCAN + throttled (>=60s, screen-on, active-loc, non-privacy)
 *     TRIGGER_SCAN + GET_STATION fallback with real GET_INTERFACE 2.4/5/6GHz frequency.
 *
 * ZERO fchmod(), ZERO abort(), ZERO emutls, ZERO raw MAC/IMEI PII logs.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dijun_nlp_resolver.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#ifdef __OHOS__
#define sockaddr_storage kernel_sockaddr_storage
#endif
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#ifdef __OHOS__
#undef sockaddr_storage
#endif
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef SOL_NETLINK
#define SOL_NETLINK 270
#endif
#ifndef NETLINK_ADD_MEMBERSHIP
#define NETLINK_ADD_MEMBERSHIP 1
#endif
#ifndef NETLINK_DROP_MEMBERSHIP
#define NETLINK_DROP_MEMBERSHIP 2
#endif

#define KRASOVSKY_A  6378245.0
#define KRASOVSKY_EE 0.00669342162296594323
#define DIJUN_PI     3.14159265358979323846
#define DIJUN_BD_X_PI (DIJUN_PI * 3000.0 / 180.0)
#define DIJUN_EARTH_RADIUS_KM 6371.0088

static int is_valid_wgs84(double lat, double lon, float acc)
{
    if (!isfinite(lat) || !isfinite(lon) || !isfinite(acc)) return 0;
    if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) return 0;
    if (fabs(lat) < 1e-6 && fabs(lon) < 1e-6) return 0;
    if (acc <= 0.0f || acc > 50000.0f) return 0;
    return 1;
}

static int is_valid_altitude(double alt)
{
    return isfinite(alt) && alt >= -500.0 && alt <= 9000.0;
}

double dijun_nlp_haversine_km(double lat1, double lon1, double lat2, double lon2)
{
    if (!isfinite(lat1) || !isfinite(lon1) || !isfinite(lat2) || !isfinite(lon2)) {
        return 1e9;
    }
    double rlat1 = lat1 * DIJUN_PI / 180.0;
    double rlat2 = lat2 * DIJUN_PI / 180.0;
    double dlat  = (lat2 - lat1) * DIJUN_PI / 180.0;
    double dlon  = (lon2 - lon1) * DIJUN_PI / 180.0;
    double s1    = sin(dlat * 0.5);
    double s2    = sin(dlon * 0.5);
    double a     = s1 * s1 + cos(rlat1) * cos(rlat2) * s2 * s2;
    if (a < 0.0) a = 0.0;
    if (a > 1.0) a = 1.0;
    return 2.0 * DIJUN_EARTH_RADIUS_KM * asin(sqrt(a));
}

/* ==================== Closed-Form Krasovsky-1940 GCJ-02 <-> WGS-84 & BD-09 ==================== */

static int nlp_in_china_box_margin(double lat, double lon, double margin_deg)
{
    if (!isfinite(lat) || !isfinite(lon)) return 0;
    if (lon < 73.4 - margin_deg || lon > 135.1 + margin_deg ||
        lat < 15.5 - margin_deg || lat > 53.6 + margin_deg) return 0;
    /* Between 15.5N and 18.1N, only include Xisha / Sansha South China Sea box */
    if (lat < 18.1 - margin_deg &&
        (lon < 111.0 - margin_deg || lon > 113.5 + margin_deg)) return 0;
    /* Exclude Taiwan main island */
    if (lat >= 21.8 + margin_deg && lat <= 25.4 - margin_deg &&
        lon >= 119.8 + margin_deg && lon <= 122.2 - margin_deg) return 0;
    /* Exclude Korean peninsula / Sea of Japan east of Liaodong/Shandong */
    if (lon > 124.4 + margin_deg && lat < 39.8 - margin_deg) return 0;
    /* Exclude southern Indochina / Gulf of Tonkin west of Hainan & Yunnan Mengla */
    if (lat < 20.8 - margin_deg && lon < 107.8 - margin_deg) return 0;
    /* Exclude northern India / Nepal / Bhutan southwest wedge */
    if (lat < 27.5 - margin_deg && lon < 97.4 - margin_deg) return 0;
    /* Exclude Mongolia northern cutout (matches dijun_coord_in_china_box exactly; zero 105/112 seam leak) */
    if (lon > 96.0 + margin_deg && lon < 119.5 - margin_deg) {
        double max_lat = (lon < 105.0 - margin_deg) ? 42.6
                       : (lon < 112.0 - margin_deg) ? 44.2
                       : 45.2;
        if (lon >= 105.0 - margin_deg && lon <= 105.0 + margin_deg) max_lat = 44.2;
        if (lon >= 112.0 - margin_deg && lon <= 112.0 + margin_deg) max_lat = 45.2;
        if (lat > max_lat + margin_deg) return 0;
    }
    return 1;
}

int dijun_nlp_is_out_of_china(double lat, double lon)
{
    return nlp_in_china_box_margin(lat, lon, 0.0) ? 0 : 1;
}

static double gcj_transform_lat(double x, double y)
{
    double ret = -100.0 + 2.0 * x + 3.0 * y + 0.2 * y * y + 0.1 * x * y + 0.2 * sqrt(fabs(x));
    ret += (20.0 * sin(6.0 * x * DIJUN_PI) + 20.0 * sin(2.0 * x * DIJUN_PI)) * 2.0 / 3.0;
    ret += (20.0 * sin(y * DIJUN_PI) + 40.0 * sin(y / 3.0 * DIJUN_PI)) * 2.0 / 3.0;
    ret += (160.0 * sin(y / 12.0 * DIJUN_PI) + 320.0 * sin(y * DIJUN_PI / 30.0)) * 2.0 / 3.0;
    return ret;
}

static double gcj_transform_lon(double x, double y)
{
    double ret = 300.0 + x + 2.0 * y + 0.1 * x * x + 0.1 * x * y + 0.1 * sqrt(fabs(x));
    ret += (20.0 * sin(6.0 * x * DIJUN_PI) + 20.0 * sin(2.0 * x * DIJUN_PI)) * 2.0 / 3.0;
    ret += (20.0 * sin(x * DIJUN_PI) + 40.0 * sin(x / 3.0 * DIJUN_PI)) * 2.0 / 3.0;
    ret += (150.0 * sin(x / 12.0 * DIJUN_PI) + 300.0 * sin(x / 30.0 * DIJUN_PI)) * 2.0 / 3.0;
    return ret;
}

static void gcj_delta(double lat, double lon, double *dlat_out, double *dlon_out)
{
    double dlat = gcj_transform_lat(lon - 105.0, lat - 35.0);
    double dlon = gcj_transform_lon(lon - 105.0, lat - 35.0);
    double rad_lat = lat / 180.0 * DIJUN_PI;
    double magic = sin(rad_lat);
    magic = 1.0 - KRASOVSKY_EE * magic * magic;
    double sqrt_magic = sqrt(magic);
    dlat = (dlat * 180.0) / ((KRASOVSKY_A * (1.0 - KRASOVSKY_EE)) / (magic * sqrt_magic) * DIJUN_PI);
    dlon = (dlon * 180.0) / (KRASOVSKY_A / sqrt_magic * cos(rad_lat) * DIJUN_PI);
    *dlat_out = dlat;
    *dlon_out = dlon;
}

void dijun_nlp_wgs84_to_gcj02(double wgs_lat, double wgs_lon,
                              double *out_gcj_lat, double *out_gcj_lon)
{
    if (!out_gcj_lat || !out_gcj_lon) return;
    if (dijun_nlp_is_out_of_china(wgs_lat, wgs_lon)) {
        *out_gcj_lat = wgs_lat;
        *out_gcj_lon = wgs_lon;
        return;
    }
    double dlat = 0.0, dlon = 0.0;
    gcj_delta(wgs_lat, wgs_lon, &dlat, &dlon);
    *out_gcj_lat = wgs_lat + dlat;
    *out_gcj_lon = wgs_lon + dlon;
}

static void nlp_gcj02_to_wgs84_core(double gcj_lat, double gcj_lon,
                                    double *out_wgs_lat, double *out_wgs_lon)
{
    /* 12-step exact fixed-point iteration with no box check inside loop: < 0.001m residual */
    double wlat = gcj_lat;
    double wlon = gcj_lon;
    for (int i = 0; i < 12; ++i) {
        double dlat = 0.0, dlon = 0.0;
        gcj_delta(wlat, wlon, &dlat, &dlon);
        double err_lat = (wlat + dlat) - gcj_lat;
        double err_lon = (wlon + dlon) - gcj_lon;
        wlat -= err_lat;
        wlon -= err_lon;
        if (fabs(err_lat) < 1e-12 && fabs(err_lon) < 1e-12) break;
    }
    *out_wgs_lat = wlat;
    *out_wgs_lon = wlon;
}

void dijun_nlp_gcj02_to_wgs84(double gcj_lat, double gcj_lon,
                              double *out_wgs_lat, double *out_wgs_lon)
{
    if (!out_wgs_lat || !out_wgs_lon) return;
    if (!isfinite(gcj_lat) || !isfinite(gcj_lon)) {
        *out_wgs_lat = gcj_lat;
        *out_wgs_lon = gcj_lon;
        return;
    }
    if (dijun_nlp_is_out_of_china(gcj_lat, gcj_lon)) {
        if (!nlp_in_china_box_margin(gcj_lat, gcj_lon, 0.015)) {
            *out_wgs_lat = gcj_lat;
            *out_wgs_lon = gcj_lon;
            return;
        }
        double wlat = gcj_lat, wlon = gcj_lon;
        nlp_gcj02_to_wgs84_core(gcj_lat, gcj_lon, &wlat, &wlon);
        if (nlp_in_china_box_margin(wlat, wlon, 1e-6)) {
            *out_wgs_lat = wlat;
            *out_wgs_lon = wlon;
            return;
        }
        *out_wgs_lat = gcj_lat;
        *out_wgs_lon = gcj_lon;
        return;
    }
    nlp_gcj02_to_wgs84_core(gcj_lat, gcj_lon, out_wgs_lat, out_wgs_lon);
}

void dijun_nlp_bd09_to_wgs84(double bd_lat, double bd_lon,
                             double *out_wgs_lat, double *out_wgs_lon)
{
    if (!out_wgs_lat || !out_wgs_lon) return;
    if (!isfinite(bd_lat) || !isfinite(bd_lon) ||
        bd_lat < -90.0 || bd_lat > 90.0 || bd_lon < -180.0 || bd_lon > 180.0 ||
        !nlp_in_china_box_margin(bd_lat - 0.006, bd_lon - 0.0065, 0.025)) {
        *out_wgs_lat = bd_lat;
        *out_wgs_lon = bd_lon;
        return;
    }
    double x = bd_lon - 0.0065;
    double y = bd_lat - 0.006;
    double z0 = sqrt(x * x + y * y) - 0.00002 * sin(y * DIJUN_BD_X_PI);
    double th0 = atan2(y, x) - 0.000003 * cos(x * DIJUN_BD_X_PI);
    double gcj_lon = z0 * cos(th0);
    double gcj_lat = z0 * sin(th0);
    /* 8-step fixed-point inversion reversing forward GCJ-02 -> BD-09 (< 0.001m residual) */
    for (int i = 0; i < 8; ++i) {
        double z = sqrt(gcj_lon * gcj_lon + gcj_lat * gcj_lat) +
                   0.00002 * sin(gcj_lat * DIJUN_BD_X_PI);
        double theta = atan2(gcj_lat, gcj_lon) + 0.000003 * cos(gcj_lon * DIJUN_BD_X_PI);
        double dlon = (z * cos(theta) + 0.0065) - bd_lon;
        double dlat = (z * sin(theta) + 0.006) - bd_lat;
        gcj_lon -= dlon;
        gcj_lat -= dlat;
        if (fabs(dlat) < 1e-12 && fabs(dlon) < 1e-12) break;
    }
    double twlat = gcj_lat, twlon = gcj_lon;
    dijun_nlp_gcj02_to_wgs84(gcj_lat, gcj_lon, &twlat, &twlon);
    if (twlat == gcj_lat && twlon == gcj_lon) {
        *out_wgs_lat = bd_lat;
        *out_wgs_lon = bd_lon;
        return;
    }
    *out_wgs_lat = twlat;
    *out_wgs_lon = twlon;
}

uint64_t dijun_nlp_fnv1a64(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void copy_str(char *dst, size_t dst_sz, const char *src)
{
    if (!dst || dst_sz == 0u) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= dst_sz) n = dst_sz - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int read_small_file_ex(const char *path, char *buf, size_t buf_sz, int *out_truncated)
{
    if (out_truncated) *out_truncated = 0;
    if (!path || !path[0] || !buf || buf_sz < 2u) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t total = 0u;
    size_t cap = buf_sz - 1u;
    while (total < cap) {
        ssize_t n = read(fd, buf + total, cap - total);
        if (n > 0) {
            total += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            close(fd);
            return -1;
        }
    }
    if (out_truncated && total == cap) {
        char extra = 0;
        for (;;) {
            ssize_t en = read(fd, &extra, 1u);
            if (en > 0) {
                *out_truncated = 1;
                break;
            }
            if (en < 0 && errno == EINTR) continue;
            break;
        }
    }
    close(fd);
    buf[total] = '\0';
    return (int)total;
}

static int read_small_file(const char *path, char *buf, size_t buf_sz)
{
    return read_small_file_ex(path, buf, buf_sz, NULL);
}

static int is_json_ws(char c)
{
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

static int is_json_val_delim(char c)
{
    return (c == '\0' || is_json_ws(c) || c == ',' || c == '}' || c == ']');
}

/* String-literal-aware JSON object key lookup (never matches keys embedded inside string values). */
static const char *json_find_key_value(const char *json, const char *key)
{
    if (!json || !key || !key[0]) return NULL;
    size_t klen = strlen(key);
    const char *p = json;
    while (*p) {
        if (*p != '"') {
            p++;
            continue;
        }
        const char *kstart = p + 1;
        p++;
        int has_escape = 0;
        while (*p && *p != '"') {
            if (*p == '\\') {
                has_escape = 1;
                p++;
                if (*p == '\0') return NULL;
            }
            p++;
        }
        if (*p != '"') return NULL;
        size_t tok_len = (size_t)(p - kstart);
        p++; /* skip closing quote */
        const char *after = p;
        while (*after && is_json_ws(*after)) after++;
        if (*after == ':') {
            if (!has_escape && tok_len == klen && memcmp(kstart, key, klen) == 0) {
                after++;
                while (*after && is_json_ws(*after)) after++;
                return after;
            }
            p = after + 1;
        }
    }
    return NULL;
}

static int json_find_number(const char *json, const char *key, double *out_val)
{
    if (!json || !key || !out_val) return -1;
    const char *p = json_find_key_value(json, key);
    if (!p) return -1;
    int quoted = 0;
    if (*p == '"') {
        quoted = 1;
        p++;
    }
    if (!*p || (*p != '-' && *p != '+' && !isdigit((unsigned char)*p))) return -1;
    /* Reject hex floats (0x...) and non-numeric +/-inf/+nan forms that strtod accepts */
    {
        const char *num_s = (*p == '-' || *p == '+') ? (p + 1) : p;
        if (!isdigit((unsigned char)*num_s)) return -1;
        if (num_s[0] == '0' && (num_s[1] == 'x' || num_s[1] == 'X')) return -1;
    }
    char *end = NULL;
    errno = 0;
    double v = strtod(p, &end);
    if (end == p || !isfinite(v)) return -1;
    if (quoted) {
        if (*end != '"') return -1;
    } else if (!is_json_val_delim(*end)) {
        return -1;
    }
    *out_val = v;
    return 0;
}

static int json_find_bool(const char *json, const char *key, int *out_val)
{
    if (!json || !key || !out_val) return -1;
    const char *p = json_find_key_value(json, key);
    if (!p) return -1;
    if (strncmp(p, "true", 4) == 0 && is_json_val_delim(p[4])) {
        *out_val = 1;
        return 0;
    }
    if (*p == '1' && is_json_val_delim(p[1])) {
        *out_val = 1;
        return 0;
    }
    if (strncmp(p, "false", 5) == 0 && is_json_val_delim(p[5])) {
        *out_val = 0;
        return 0;
    }
    if (*p == '0' && is_json_val_delim(p[1])) {
        *out_val = 0;
        return 0;
    }
    return -1;
}

static int json_find_string(const char *json, const char *key, char *out, size_t out_sz)
{
    if (!json || !key || !out || out_sz < 2u) return -1;
    const char *p = json_find_key_value(json, key);
    if (!p || *p != '"') return -1;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1u < out_sz) {
        if (*p == '\\' && p[1] != '\0') p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return (*p == '"') ? 0 : -1;
}

static int parse_strict_double_token(const char *s, const char **out_next, double *out_val)
{
    if (!s || !out_val) return -1;
    while (*s && is_json_ws(*s)) s++;
    const char *num_s = (*s == '-' || *s == '+') ? (s + 1) : s;
    if (!isdigit((unsigned char)*num_s)) return -1;
    if (num_s[0] == '0' && (num_s[1] == 'x' || num_s[1] == 'X')) return -1;
    char *end = NULL;
    errno = 0;
    double v = strtod(s, &end);
    if (end == s || !isfinite(v)) return -1;
    while (*end && is_json_ws(*end)) end++;
    *out_val = v;
    if (out_next) *out_next = end;
    return 0;
}

static int parse_strict_coord_pair(const char *s, double *out_a, double *out_b)
{
    const char *p = NULL;
    double a = 0.0, b = 0.0;
    if (parse_strict_double_token(s, &p, &a) != 0) return -1;
    if (!p || *p != ',') return -1;
    if (parse_strict_double_token(p + 1, &p, &b) != 0) return -1;
    if (!p || *p != '\0') return -1;
    *out_a = a;
    *out_b = b;
    return 0;
}

/* Parse Amap /v3/ip "rectangle":"lon1,lat1;lon2,lat2" into center (GCJ-02) + half-diagonal radius */
static int parse_amap_rectangle(const char *rect, double *out_lat, double *out_lon, double *out_radius_m)
{
    if (!rect || !rect[0] || !out_lat || !out_lon) return -1;
    const char *p = NULL;
    double lon1 = 0.0, lat1 = 0.0, lon2 = 0.0, lat2 = 0.0;
    if (parse_strict_double_token(rect, &p, &lon1) != 0 || !p || *p != ',') return -1;
    if (parse_strict_double_token(p + 1, &p, &lat1) != 0 || !p || *p != ';') return -1;
    if (parse_strict_double_token(p + 1, &p, &lon2) != 0 || !p || *p != ',') return -1;
    if (parse_strict_double_token(p + 1, &p, &lat2) != 0 || !p || *p != '\0') return -1;

    if (lat1 < -90.0 || lat1 > 90.0 || lat2 < -90.0 || lat2 > 90.0) return -1;
    if (lon1 < -180.0 || lon1 > 180.0 || lon2 < -180.0 || lon2 > 180.0) return -1;
    if ((fabs(lat1) < 1e-6 && fabs(lon1) < 1e-6) || (fabs(lat2) < 1e-6 && fabs(lon2) < 1e-6)) {
        return -1;
    }
    /* Reject absurdly wide bounding boxes (>15 deg lat or >20 deg lon) */
    if (fabs(lat2 - lat1) > 15.0 || fabs(lon2 - lon1) > 20.0) return -1;

    *out_lat = 0.5 * (lat1 + lat2);
    *out_lon = 0.5 * (lon1 + lon2);
    if (out_radius_m) {
        double half_diag_m = 0.5 * dijun_nlp_haversine_km(lat1, lon1, lat2, lon2) * 1000.0;
        *out_radius_m = isfinite(half_diag_m) ? half_diag_m : (double)DIJUN_NLP_IP_DEFAULT_ACC_M;
    }
    return 0;
}

static int extract_json_object_slice(const char *obj_start, char *out_buf, size_t out_cap)
{
    if (!obj_start || *obj_start != '{' || !out_buf || out_cap < 4u) return -1;
    int depth = 0;
    int in_str = 0;
    const char *p = obj_start;
    while (*p) {
        char c = *p;
        if (in_str) {
            if (c == '\\' && p[1] != '\0') {
                p += 2;
                continue;
            }
            if (c == '"') in_str = 0;
        } else {
            if (c == '"') {
                in_str = 1;
            } else if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
                if (depth == 0) {
                    size_t len = (size_t)(p - obj_start + 1);
                    if (len >= out_cap) return -1;
                    memcpy(out_buf, obj_start, len);
                    out_buf[len] = '\0';
                    return 0;
                }
            }
        }
        p++;
    }
    return -1;
}

int dijun_nlp_parse_provider_response(const char *body, const char *provider,
                                      double *out_lat, double *out_lon,
                                      double *out_alt, int *out_has_alt,
                                      float *out_acc)
{
    if (!body || !out_lat || !out_lon || !out_acc) return -1;
    double lat = 0.0, lon = 0.0, alt = 0.0, acc = 85.0;
    int has_alt = 0;
    int coord_mode = 0; /* 0 = WGS-84, 1 = GCJ-02, 2 = BD-09 */
    int is_amap = (provider && (strcasecmp(provider, "amap") == 0 ||
                                strcasecmp(provider, "amap_ip") == 0));
    int is_amap_ip = (provider && strcasecmp(provider, "amap_ip") == 0);
    int is_tencent = (provider && (strcasecmp(provider, "tencent") == 0 ||
                                   strcasecmp(provider, "tencent_ip") == 0));

    /* Reject explicit error payloads */
    int succ_flag = 1;
    if (json_find_bool(body, "success", &succ_flag) == 0 && !succ_flag) {
        return -1;
    }
    int err_flag = 0;
    if (json_find_bool(body, "error", &err_flag) == 0 && err_flag) {
        return -1;
    }
    double code_num = 0.0;
    if (json_find_number(body, "code", &code_num) == 0) {
        if (code_num != 0.0 && code_num != 200.0) {
            return -1;
        }
    }
    char err_tag[32] = {0};
    if (json_find_string(body, "code", err_tag, sizeof(err_tag)) == 0) {
        if (strcasecmp(err_tag, "0") != 0 &&
            strcasecmp(err_tag, "200") != 0 &&
            strcasecmp(err_tag, "ok") != 0 &&
            strcasecmp(err_tag, "success") != 0) {
            return -1;
        }
    }

    if (is_tencent) {
        /* Tencent WebService API requires numeric status == 0 */
        double st_num = -1.0;
        if (json_find_number(body, "status", &st_num) != 0 || st_num != 0.0) {
            return -1;
        }
    } else if (is_amap) {
        /* Amap WebService API requires status == "1" (and infocode == "10000" if present) */
        char st_str[16] = {0};
        double st_num = -1.0;
        int st_ok = 0;
        if (json_find_string(body, "status", st_str, sizeof(st_str)) == 0 && strcmp(st_str, "1") == 0) {
            st_ok = 1;
        } else if (json_find_number(body, "status", &st_num) == 0 && st_num == 1.0) {
            st_ok = 1;
        }
        if (!st_ok) return -1;
        char ic_str[16] = {0};
        if (json_find_string(body, "infocode", ic_str, sizeof(ic_str)) == 0 && strcmp(ic_str, "10000") != 0) {
            return -1;
        }
    } else {
        err_tag[0] = '\0';
        if (json_find_string(body, "status", err_tag, sizeof(err_tag)) == 0) {
            if (strcasecmp(err_tag, "fail") == 0 || strcasecmp(err_tag, "error") == 0) {
                return -1;
            }
        } else {
            double st_num = 0.0;
            if (json_find_number(body, "status", &st_num) == 0 &&
                st_num != 0.0 && st_num != 1.0 && st_num != 200.0) {
                return -1;
            }
        }
    }

    if (is_amap || is_tencent) {
        coord_mode = 1; /* GCJ-02 */
    }
    char ctype[32] = {0};
    if (json_find_string(body, "coord_type", ctype, sizeof(ctype)) == 0 ||
        json_find_string(body, "coordsys", ctype, sizeof(ctype)) == 0 ||
        json_find_string(body, "crs", ctype, sizeof(ctype)) == 0) {
        if (strcasestr(ctype, "bd09") != NULL || strcasestr(ctype, "bd-09") != NULL) coord_mode = 2;
        else if (strcasestr(ctype, "gcj") != NULL) coord_mode = 1;
        else if (strcasestr(ctype, "wgs") != NULL) coord_mode = 0;
    }

    int parsed_coords = 0;
    int got_rect_radius = 0;
    double rect_radius_m = (double)DIJUN_NLP_IP_DEFAULT_ACC_M;

    if (is_amap_ip) {
        char rect_buf[128] = {0};
        if (json_find_string(body, "rectangle", rect_buf, sizeof(rect_buf)) == 0 &&
            parse_amap_rectangle(rect_buf, &lat, &lon, &rect_radius_m) == 0) {
            parsed_coords = 1;
            got_rect_radius = 1;
            coord_mode = 1; /* Amap /v3/ip rectangle is GCJ-02 */
        } else {
            return -1;
        }
    }

    /* Support Amap /position style: {"status":"1","result":{"location":"lon,lat","radius":"35"}}
     * AND ipinfo style: {"loc":"lat,lon"} */
    if (!parsed_coords && !is_tencent) {
        char loc_pair[96] = {0};
        if (json_find_string(body, "location", loc_pair, sizeof(loc_pair)) == 0) {
            double p_lon = 0.0, p_lat = 0.0;
            if (parse_strict_coord_pair(loc_pair, &p_lon, &p_lat) == 0) {
                lon = p_lon;
                lat = p_lat;
                parsed_coords = 1;
            }
        } else if (json_find_string(body, "loc", loc_pair, sizeof(loc_pair)) == 0) {
            double p_lat = 0.0, p_lon = 0.0;
            if (parse_strict_coord_pair(loc_pair, &p_lat, &p_lon) == 0) {
                lat = p_lat;
                lon = p_lon;
                parsed_coords = 1;
            }
        }
    }

    if (!parsed_coords) {
        const char *loc_obj = json_find_key_value(body, "location");
        char loc_slice[1024];
        const char *scan = body;
        int strict_loc_slice = 0;
        if (loc_obj && *loc_obj == '{' &&
            extract_json_object_slice(loc_obj, loc_slice, sizeof(loc_slice)) == 0) {
            scan = loc_slice;
            strict_loc_slice = 1;
        } else if (is_tencent) {
            /* R2-6: Tencent responses MUST carry a valid JSON object at result.location */
            return -1;
        }
        int got_lat = (json_find_number(scan, "lat", &lat) == 0 ||
                       json_find_number(scan, "latitude", &lat) == 0);
        if (!got_lat && !is_tencent && !strict_loc_slice) {
            got_lat = (json_find_number(body, "lat", &lat) == 0 ||
                       json_find_number(body, "latitude", &lat) == 0);
        }
        int got_lon = (json_find_number(scan, "lng", &lon) == 0 ||
                       json_find_number(scan, "lon", &lon) == 0 ||
                       json_find_number(scan, "longitude", &lon) == 0);
        if (!got_lon && !is_tencent && !strict_loc_slice) {
            got_lon = (json_find_number(body, "lng", &lon) == 0 ||
                       json_find_number(body, "lon", &lon) == 0 ||
                       json_find_number(body, "longitude", &lon) == 0);
        }
        if (got_lat && got_lon) {
            parsed_coords = 1;
        } else if (!is_tencent) {
            /* Generic fallback for Amap /v3/ip rectangle even if provider tag omitted */
            char rect_buf[128] = {0};
            if (json_find_string(body, "rectangle", rect_buf, sizeof(rect_buf)) == 0 &&
                parse_amap_rectangle(rect_buf, &lat, &lon, &rect_radius_m) == 0) {
                parsed_coords = 1;
                got_rect_radius = 1;
                coord_mode = 1;
            }
        }
        if (!parsed_coords) return -1;
    }

    if ((json_find_number(body, "alt", &alt) == 0 ||
         json_find_number(body, "altitude", &alt) == 0 ||
         json_find_number(body, "elevation", &alt) == 0) &&
        is_valid_altitude(alt)) {
        has_alt = 1;
    }
    if (got_rect_radius) {
        acc = (double)dijun_nlp_clamp_ip_accuracy((float)rect_radius_m);
    } else if (json_find_number(body, "accuracy", &acc) != 0 &&
               json_find_number(body, "radius", &acc) != 0) {
        acc = 85.0;
    }
    if (acc < 8.0) acc = 8.0;

    if (coord_mode == 1) {
        double wlat = lat, wlon = lon;
        dijun_nlp_gcj02_to_wgs84(lat, lon, &wlat, &wlon);
        lat = wlat;
        lon = wlon;
    } else if (coord_mode == 2) {
        double wlat = lat, wlon = lon;
        dijun_nlp_bd09_to_wgs84(lat, lon, &wlat, &wlon);
        lat = wlat;
        lon = wlon;
    }

    if (!is_valid_wgs84(lat, lon, (float)acc)) return -1;
    *out_lat = lat;
    *out_lon = lon;
    if (out_alt) *out_alt = has_alt ? alt : 0.0;
    if (out_has_alt) *out_has_alt = has_alt;
    *out_acc = (float)acc;
    return 0;
}

int dijun_nlp_parse_geolocate_json_ex(const char *json, double *out_lat,
                                      double *out_lon, double *out_alt,
                                      int *out_has_alt, float *out_acc)
{
    return dijun_nlp_parse_provider_response(json, NULL, out_lat, out_lon, out_alt, out_has_alt, out_acc);
}

int dijun_nlp_parse_geolocate_json(const char *json, double *out_lat,
                                   double *out_lon, float *out_acc)
{
    return dijun_nlp_parse_provider_response(json, NULL, out_lat, out_lon, NULL, NULL, out_acc);
}

/* ---------- O(1) Open-Addressing Hash Table Over 4096-Point LRU Cache ---------- */

static inline uint32_t hash_slot_mix(uint64_t h)
{
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return (uint32_t)(h & (uint64_t)(DIJUN_NLP_HASH_BUCKETS - 1u));
}

static void hash_index_insert(DijunNlpResolver *res, uint64_t fp_hash, uint32_t slot_idx)
{
    if (!fp_hash || slot_idx >= DIJUN_NLP_MAX_CACHE) return;
    uint32_t mask = DIJUN_NLP_HASH_BUCKETS - 1u;
    uint32_t b = hash_slot_mix(fp_hash);
    for (uint32_t probe = 0; probe < DIJUN_NLP_HASH_BUCKETS; ++probe) {
        uint16_t cur = res->hash_buckets[b];
        if (cur == 0u) {
            res->hash_buckets[b] = (uint16_t)(slot_idx + 1u);
            return;
        }
        if (res->cache[cur - 1u].fp_hash == fp_hash) {
            res->hash_buckets[b] = (uint16_t)(slot_idx + 1u);
            return;
        }
        b = (b + 1u) & mask;
    }
}

static void hash_index_rebuild(DijunNlpResolver *res)
{
    memset(res->hash_buckets, 0, sizeof(res->hash_buckets));
    for (uint32_t i = 0; i < res->cache_count; ++i) {
        if (res->cache[i].fp_hash != 0ULL) {
            hash_index_insert(res, res->cache[i].fp_hash, i);
        }
    }
}

static int hash_index_lookup(const DijunNlpResolver *res, uint64_t fp_hash)
{
    if (!fp_hash || res->cache_count == 0u) return -1;
    uint32_t mask = DIJUN_NLP_HASH_BUCKETS - 1u;
    uint32_t b = hash_slot_mix(fp_hash);
    for (uint32_t probe = 0; probe < DIJUN_NLP_HASH_BUCKETS; ++probe) {
        uint16_t cur = res->hash_buckets[b];
        if (cur == 0u) return -1;
        uint32_t idx = (uint32_t)(cur - 1u);
        if (idx < res->cache_count && res->cache[idx].fp_hash == fp_hash) {
            return (int)idx;
        }
        b = (b + 1u) & mask;
    }
    return -1;
}

void dijun_nlp_config_defaults(DijunNlpConfig *cfg)
{
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->enabled                = 1;
    cfg->offline_privacy_mode   = 0;
    cfg->allow_container_assist = 0; /* W49B-T5: strictly zero Android container assist by default */
    cfg->allow_public_api       = 1;
    cfg->inject_agps_ref_loc    = 1;
    cfg->emit_hw_location       = 0; /* b000028 T5: never spoof NLP as HW GNSS EVT_LOCATION */
    cfg->qepo_enabled           = 0; /* b000030 F6: gnss_daemon uniquely owns 5-file ephemeris */
    cfg->fallback_delay_ms      = 60000u;
    cfg->tier2_min_interval_ms  = DIJUN_NLP_TIER2_MIN_MS;
    cfg->tier2_timeout_ms       = 1200u;
    cfg->min_query_interval_ms  = 15000u;
    cfg->http_timeout_ms        = 3000u;
    cfg->qepo_interval_ms       = DIJUN_NLP_QEPO_DEFAULT_MS;
    copy_str(cfg->cache_path,         sizeof(cfg->cache_path),         "/data/vendor/gnss/local_nlp_cache.json");
    copy_str(cfg->anchor_path,        sizeof(cfg->anchor_path),        "/data/vendor/gnss/nlp_anchor.json");
    copy_str(cfg->wifi_scan_path,     sizeof(cfg->wifi_scan_path),     "/data/vendor/gnss/wifi_scan.txt");
    copy_str(cfg->cell_info_path,     sizeof(cfg->cell_info_path),     "/data/vendor/gnss/cell_info.txt");
    copy_str(cfg->baro_alt_path,      sizeof(cfg->baro_alt_path),      "/data/dijun-sidecar/data_vendor/gnss/baro_alt_m.txt");
    copy_str(cfg->assist_sock_path,   sizeof(cfg->assist_sock_path),   DIJUN_NLP_ASSIST_DEFAULT_SOCK);
    copy_str(cfg->privacy_conf_path,  sizeof(cfg->privacy_conf_path),  DIJUN_NLP_PRIVACY_DEFAULT_CONF);
    copy_str(cfg->geolocate_provider, sizeof(cfg->geolocate_provider), "beacondb");
    copy_str(cfg->geolocate_scheme,   sizeof(cfg->geolocate_scheme),   "https");
    copy_str(cfg->geolocate_host,     sizeof(cfg->geolocate_host),     "api.beacondb.net");
    cfg->geolocate_port         = 443u;
    copy_str(cfg->geolocate_path,     sizeof(cfg->geolocate_path),     "/v1/geolocate");
    cfg->amap_network_api_key[0]    = '\0';
    cfg->tencent_network_api_key[0] = '\0';
    cfg->tencent_ip_api_key[0]      = '\0';
    cfg->amap_ip_api_key[0]         = '\0';
    /* Scheme B: verified China-direct keyless JSON source first (uapis.cn) */
    copy_str(cfg->fallback_scheme,    sizeof(cfg->fallback_scheme),    "https");
    copy_str(cfg->fallback_host,      sizeof(cfg->fallback_host),      "uapis.cn");
    cfg->fallback_port          = 443u;
    copy_str(cfg->fallback_path,      sizeof(cfg->fallback_path),      "/api/v1/network/myip");
    cfg->active_scan_enabled     = 1;
    cfg->active_scan_cooldown_ms = DIJUN_NLP_ACTIVE_SCAN_MIN_MS;
    cfg->active_scan_wait_ms     = DIJUN_NLP_ACTIVE_SCAN_WAIT_MS;
    copy_str(cfg->backlight_path,     sizeof(cfg->backlight_path),     DIJUN_NLP_BACKLIGHT_DEFAULT_PATH);
    copy_str(cfg->qepo_primary_url,   sizeof(cfg->qepo_primary_url),   DIJUN_NLP_QEPO_PRIMARY_URL);
    copy_str(cfg->qepo_fallback_url,  sizeof(cfg->qepo_fallback_url),  DIJUN_NLP_QEPO_FALLBACK_URL);
    copy_str(cfg->epo_output_path,    sizeof(cfg->epo_output_path),    DIJUN_NLP_EPO_DEFAULT_PATH);
    copy_str(cfg->epo_mirror_path,    sizeof(cfg->epo_mirror_path),    DIJUN_NLP_EPO_MIRROR_PATH);
    cfg->epo_gps_mirror_path[0] = '\0';
}

static void load_cache_file(DijunNlpResolver *res)
{
    if (!res || !res->cfg.cache_path[0]) return;
    int fd = open(res->cfg.cache_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > (off_t)(1024 * 1024)) {
        close(fd);
        return;
    }
    size_t fsz = (size_t)st.st_size;
    char *buf = (char *)malloc(fsz + 1u);
    if (!buf) {
        close(fd);
        return;
    }
    size_t off = 0u;
    while (off < fsz) {
        ssize_t n = read(fd, buf + off, fsz - off);
        if (n <= 0) break;
        off += (size_t)n;
    }
    close(fd);
    buf[off] = '\0';

    res->cache_count = 0u;
    res->lru_counter = 0ULL;
    const char *p = buf;
    while (*p && res->cache_count < DIJUN_NLP_MAX_CACHE) {
        const char *obj = strchr(p, '{');
        if (!obj) break;
        const char *end = strchr(obj, '}');
        if (!end) break;
        char entry_buf[256];
        size_t len = (size_t)(end - obj + 1);
        if (len >= sizeof(entry_buf)) {
            p = end + 1;
            continue;
        }
        memcpy(entry_buf, obj, len);
        entry_buf[len] = '\0';

        char hstr[32] = {0};
        double lat = 0.0, lon = 0.0, alt = 0.0, acc = 15.0, ts = 0.0;
        int hw_flag = 0;
        int has_hw = (json_find_bool(entry_buf, "hw", &hw_flag) == 0);
        if (json_find_string(entry_buf, "fp", hstr, sizeof(hstr)) == 0 &&
            json_find_number(entry_buf, "lat", &lat) == 0 &&
            json_find_number(entry_buf, "lon", &lon) == 0) {
            (void)json_find_number(entry_buf, "alt", &alt);
            (void)json_find_number(entry_buf, "acc", &acc);
            (void)json_find_number(entry_buf, "ts", &ts);
            uint64_t fph = strtoull(hstr, NULL, 16);
            /* S2 L1 persistence gate: only load genuine HW GNSS entries ("hw":1) or legacy
             * entries strictly <= 30m; automatically discards legacy coarse/IP-poisoned disk entries. */
            int allow_entry = has_hw ? (hw_flag != 0) : (acc <= (double)DIJUN_NLP_HW_LEARN_MAX_ACC_M);
            if (allow_entry && fph != 0ULL && is_valid_wgs84(lat, lon, (float)acc)) {
                DijunNlpCacheEntry *e = &res->cache[res->cache_count++];
                e->fp_hash    = fph;
                e->latitude   = lat;
                e->longitude  = lon;
                e->altitude   = is_valid_altitude(alt) ? alt : 0.0;
                e->accuracy_m = (float)acc;
                e->updated_ms = (int64_t)ts;
                e->lru_seq    = ++res->lru_counter;
                e->origin     = DIJUN_NLP_CACHE_ORIGIN_HW_GNSS;
                if (!res->has_trusted_ref || e->updated_ms >= res->trusted_ref_utc_ms) {
                    res->has_trusted_ref    = 1;
                    res->trusted_ref_lat    = e->latitude;
                    res->trusted_ref_lon    = e->longitude;
                    res->trusted_ref_utc_ms = e->updated_ms;
                }
            }
        }
        p = end + 1;
    }
    free(buf);
    hash_index_rebuild(res);
}

static int write_all_fd(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -EIO;
        }
        off += (size_t)n;
    }
    return 0;
}

static void ensure_parent_dir_path(const char *path)
{
    if (!path || !path[0]) return;
    char dir[DIJUN_NLP_PATH_MAX];
    copy_str(dir, sizeof(dir), path);
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir) return;
    *slash = '\0';
    for (char *p = dir + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(dir, 0755);
            *p = '/';
        }
    }
    (void)mkdir(dir, 0755);
}

static uint64_t nlp_monotonic_ns(void)
{
    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    }
    return 0ULL;
}

static int nlp_path_has_dotdot(const char *path)
{
    if (!path || !path[0]) return 1;
    const char *p = path;
    while (*p) {
        while (*p == '/') ++p;
        if (!*p) break;
        const char *seg = p;
        while (*p && *p != '/') ++p;
        if ((size_t)(p - seg) == 2u && seg[0] == '.' && seg[1] == '.') return 1;
    }
    return 0;
}

static int atomic_write_binary(const char *target_path, const void *data, size_t len, mode_t mode)
{
    if (!target_path || !target_path[0] || !data || len == 0u || nlp_path_has_dotdot(target_path)) {
        return -EINVAL;
    }
    ensure_parent_dir_path(target_path);
    const char *slash = strrchr(target_path, '/');
    char dir_path[DIJUN_NLP_PATH_MAX];
    const char *base_name = target_path;
    if (slash) {
        size_t dlen = (size_t)(slash - target_path);
        if (dlen == 0u) {
            copy_str(dir_path, sizeof(dir_path), "/");
        } else if (dlen < sizeof(dir_path)) {
            memcpy(dir_path, target_path, dlen);
            dir_path[dlen] = '\0';
        } else {
            return -ENAMETOOLONG;
        }
        base_name = slash + 1;
    } else {
        copy_str(dir_path, sizeof(dir_path), ".");
    }
    if (!base_name[0] || strcmp(base_name, ".") == 0 || strcmp(base_name, "..") == 0) {
        return -EINVAL;
    }
    errno = 0;
    int dfd = open(dir_path, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        int e = errno;
        return -(e > 0 ? e : EIO);
    }
    struct stat est;
    if (fstatat(dfd, base_name, &est, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISDIR(est.st_mode)) {
            close(dfd);
            return -EISDIR;
        }
        if (!S_ISREG(est.st_mode)) {
            close(dfd);
            return -EINVAL;
        }
    }
    char tmp_name[128];
    int fd = -1;
    int open_err = EEXIST;
    uint64_t nonce = nlp_monotonic_ns();
    for (unsigned seq = 0u; seq < 32u; ++seq) {
        int tn = snprintf(tmp_name, sizeof(tmp_name), ".%s.tmp.%d.%llu.%u",
                          base_name, (int)getpid(),
                          (unsigned long long)(nonce & 0xFFFFFFFFULL), seq);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
            open_err = ENAMETOOLONG;
            break;
        }
        errno = 0;
        fd = openat(dfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
        if (fd >= 0) break;
        open_err = errno > 0 ? errno : EIO;
        if (open_err != EEXIST) break;
    }
    if (fd < 0) {
        close(dfd);
        return -open_err;
    }
    int saved_err = 0;
    errno = 0;
    int rc = write_all_fd(fd, data, len);
    if (rc != 0) {
        saved_err = errno > 0 ? errno : EIO;
    }
    errno = 0;
    if (close(fd) != 0 && saved_err == 0) {
        saved_err = errno > 0 ? errno : EIO;
    }
    if (saved_err == 0) {
        errno = 0;
        if (renameat(dfd, tmp_name, dfd, base_name) != 0) {
            saved_err = errno > 0 ? errno : EIO;
        }
    }
    if (saved_err != 0) {
        (void)unlinkat(dfd, tmp_name, 0);
        close(dfd);
        return -saved_err;
    }
    close(dfd);
    return 0;
}

static void save_cache_file(const DijunNlpResolver *res)
{
    if (!res || !res->cfg.cache_path[0]) return;
    ensure_parent_dir_path(res->cfg.cache_path);
    char tmp_path[DIJUN_NLP_PATH_MAX + 16];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", res->cfg.cache_path);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return;

    char chunk[16384];
    int pos = snprintf(chunk, sizeof(chunk), "{\"entries\":[\n");
    int ok = (pos > 0);
    uint32_t written = 0u;
    for (uint32_t i = 0; ok && i < res->cache_count; ++i) {
        const DijunNlpCacheEntry *e = &res->cache[i];
        /* S2 L1 hard gate: ONLY genuine HW GNSS (<=30m) anchored entries persist to L1 disk! */
        if (e->origin != DIJUN_NLP_CACHE_ORIGIN_HW_GNSS) continue;
        if ((size_t)pos + 192u >= sizeof(chunk)) {
            if (write_all_fd(fd, chunk, (size_t)pos) != 0) {
                ok = 0;
                break;
            }
            pos = 0;
        }
        int w = snprintf(chunk + pos, sizeof(chunk) - (size_t)pos,
                         "%s{\"fp\":\"%016llx\",\"lat\":%.6f,\"lon\":%.6f,\"alt\":%.1f,\"acc\":%.1f,\"ts\":%lld,\"hw\":1}\n",
                         (written > 0u) ? "," : "",
                         (unsigned long long)e->fp_hash,
                         e->latitude, e->longitude, e->altitude, e->accuracy_m,
                         (long long)e->updated_ms);
        if (w <= 0 || (size_t)(pos + w) >= sizeof(chunk)) {
            ok = 0;
            break;
        }
        pos += w;
        written++;
    }
    if (ok) {
        if ((size_t)pos + 8u >= sizeof(chunk)) {
            if (write_all_fd(fd, chunk, (size_t)pos) != 0) ok = 0;
            pos = 0;
        }
        if (ok) {
            pos += snprintf(chunk + pos, sizeof(chunk) - (size_t)pos, "]}\n");
            if (write_all_fd(fd, chunk, (size_t)pos) != 0) ok = 0;
        }
    }
    close(fd);
    if (ok) {
        (void)rename(tmp_path, res->cfg.cache_path);
    } else {
        (void)unlink(tmp_path);
    }
}

static int is_conf_hws(char c)
{
    return (c == ' ' || c == '\t' || c == '\v' || c == '\f');
}

typedef struct {
    char   line[DIJUN_NLP_PRIVACY_LINE_MAX];
    size_t llen;
    int    line_overflow;
    int    line_bad;
    int    first_line;
    int    has_offline;
    int    offline_val;
    int    has_pure;
    int    pure_val;
} PrivacyConfParser;

static void privacy_parser_init(PrivacyConfParser *ps)
{
    memset(ps, 0, sizeof(*ps));
    ps->first_line = 1;
}

static void privacy_parser_flush_line(PrivacyConfParser *ps)
{
    int is_first = ps->first_line;
    ps->first_line = 0;
    if (!ps->line_overflow && !ps->line_bad && ps->llen > 0u) {
        ps->line[ps->llen] = '\0';
        char *s = ps->line;
        size_t slen = ps->llen;
        /* Strip optional UTF-8 BOM at very beginning of file. */
        if (is_first && slen >= 3u &&
            (unsigned char)s[0] == 0xEFu &&
            (unsigned char)s[1] == 0xBBu &&
            (unsigned char)s[2] == 0xBFu) {
            s += 3;
            slen -= 3u;
        }
        /* Trim trailing CR (CRLF endings) and trailing horizontal whitespace. */
        while (slen > 0u && (s[slen - 1u] == '\r' || is_conf_hws(s[slen - 1u]))) {
            s[--slen] = '\0';
        }
        /* Skip leading horizontal whitespace. */
        while (*s && is_conf_hws(*s)) s++;
        if (*s != '\0' && *s != '#' && *s != ';') {
            /* Strip inline # or ; comment and re-trim trailing whitespace. */
            char *cmt = s;
            while (*cmt && *cmt != '#' && *cmt != ';') cmt++;
            *cmt = '\0';
            char *end = cmt;
            while (end > s && (end[-1] == '\r' || is_conf_hws(end[-1]))) {
                *--end = '\0';
            }
            char *eq = strchr(s, '=');
            if (eq != NULL) {
                char *kend = eq;
                while (kend > s && is_conf_hws(kend[-1])) kend--;
                size_t klen = (size_t)(kend - s);
                char *v = eq + 1;
                while (*v && is_conf_hws(*v)) v++;
                int bval = -1;
                if (strcmp(v, "1") == 0 || strcasecmp(v, "true") == 0) {
                    bval = 1;
                } else if (strcmp(v, "0") == 0 || strcasecmp(v, "false") == 0) {
                    bval = 0;
                }
                if (bval >= 0) {
                    static const char k_off[]  = "offline_privacy_mode";
                    static const char k_pure[] = "pure_offline_mode";
                    if (klen == sizeof(k_off) - 1u && memcmp(s, k_off, klen) == 0) {
                        ps->has_offline = 1;
                        ps->offline_val = bval;
                    } else if (klen == sizeof(k_pure) - 1u && memcmp(s, k_pure, klen) == 0) {
                        ps->has_pure = 1;
                        ps->pure_val = bval;
                    }
                }
            }
        }
    }
    ps->llen = 0u;
    ps->line_overflow = 0;
    ps->line_bad = 0;
}

static void privacy_parser_feed(PrivacyConfParser *ps, const uint8_t *data, size_t len)
{
    for (size_t i = 0u; i < len; ++i) {
        uint8_t ch = data[i];
        if (ch == '\n') {
            privacy_parser_flush_line(ps);
        } else if (ch == '\0') {
            /* Reject lines containing embedded NUL bytes to prevent comment-split spoofing. */
            ps->line_bad = 1;
        } else if (!ps->line_overflow && !ps->line_bad) {
            if (ps->llen + 1u < sizeof(ps->line)) {
                ps->line[ps->llen++] = (char)ch;
            } else {
                /* Safely discard oversized line through next newline (never forge truncated key). */
                ps->line_overflow = 1;
            }
        }
    }
}

static int privacy_parser_finish(PrivacyConfParser *ps, int truncated_eof, int *out_offline_mode)
{
    if (truncated_eof) {
        ps->line_overflow = 1;
    }
    privacy_parser_flush_line(ps);
    if (!ps->has_offline && !ps->has_pure) {
        return 0;
    }
    /* Per-key last-wins (offline_privacy_mode=0/false overrides earlier offline_privacy_mode=1),
     * combined with Fail-Closed OR across the two alias keys so toggling only offline_privacy_mode=1
     * while leaving pure_offline_mode=0 in a two-line file never leaks outbound network traffic. */
    if (out_offline_mode) {
        *out_offline_mode = ((ps->has_offline && ps->offline_val) ||
                             (ps->has_pure && ps->pure_val)) ? 1 : 0;
    }
    return 1;
}

int dijun_nlp_parse_privacy_conf_text(const char *text, size_t len, int *out_offline_mode)
{
    if (!out_offline_mode || (!text && len > 0u)) return -EINVAL;
    PrivacyConfParser ps;
    privacy_parser_init(&ps);
    int truncated_eof = 0;
    size_t feed_len = len;
    if (feed_len > DIJUN_NLP_PRIVACY_MAX_BYTES) {
        feed_len = DIJUN_NLP_PRIVACY_MAX_BYTES;
        truncated_eof = 1;
    }
    if (feed_len > 0u) {
        privacy_parser_feed(&ps, (const uint8_t *)text, feed_len);
    }
    return privacy_parser_finish(&ps, truncated_eof, out_offline_mode);
}

const char *dijun_nlp_classify_err_stage(const char *detail_stage,
                                         int offline_privacy_mode,
                                         uint32_t n_aps, uint32_t n_cells,
                                         int curl_rc, int http_code,
                                         int fix_ok)
{
    const char *st = (detail_stage && detail_stage[0]) ? detail_stage : "none";
    if (fix_ok ||
        strcmp(st, "ok") == 0 ||
        strcmp(st, "tier1_cache") == 0 ||
        strcmp(st, "anchor") == 0 ||
        strcmp(st, "last_fix") == 0 ||
        strcmp(st, "api_ok") == 0 ||
        strcmp(st, "api_ipf") == 0 ||
        strcmp(st, "l2b_amap_ok") == 0 ||
        strcmp(st, "l2b_tencent_ok") == 0 ||
        strcmp(st, "ip_tencent_ok") == 0 ||
        strcmp(st, "ip_amap_ok") == 0 ||
        strcmp(st, "ip_primary_ok") == 0 ||
        strcmp(st, "ip_cascade_ok") == 0 ||
        strcmp(st, "ip_soft_demoted") == 0 ||
        strcmp(st, "container_ok") == 0 ||
        strcmp(st, "hw_fix") == 0) {
        return "ok";
    }
    if (strcmp(st, "privacy_block") == 0 ||
        (offline_privacy_mode != 0 &&
         (strcmp(st, "none") == 0 || strcmp(st, "startup") == 0 || strcmp(st, "local_miss") == 0))) {
        return "privacy_block";
    }
    if (strcmp(st, "no_aps_cells") == 0) {
        return "no_aps_cells";
    }
    if (strcmp(st, "api_disabled") == 0) {
        return (n_aps == 0u && n_cells == 0u) ? "no_aps_cells" : "none";
    }
    if (strcmp(st, "net_offline") == 0 || strcmp(st, "api_net") == 0) {
        return "net_offline";
    }
    if (strcmp(st, "ip_fail") == 0 || strcmp(st, "ip_all_fail") == 0) {
        if (curl_rc != 0 || http_code == 0) {
            return "net_offline";
        }
        return (n_aps == 0u && n_cells == 0u) ? "no_aps_cells" : "api_parse";
    }
    if (strcmp(st, "api_parse") == 0) {
        return "api_parse";
    }
    if (strcmp(st, "rate_limited") == 0) {
        return "rate_limited";
    }
    if (strcmp(st, "canceled") == 0) {
        return "canceled";
    }
    if (strcmp(st, "local_miss") == 0 && n_aps == 0u && n_cells == 0u) {
        return "no_aps_cells";
    }
    if (strcmp(st, "startup") == 0 || strcmp(st, "stopped") == 0) {
        return st;
    }
    return "none";
}

int dijun_nlp_reload_privacy_conf(DijunNlpResolver *res, int force)
{
    if (!res || !res->cfg.privacy_conf_path[0]) return 0;
    struct stat st;
    if (lstat(res->cfg.privacy_conf_path, &st) != 0) {
        if (res->privacy_conf_present) {
            res->privacy_conf_present = 0;
            res->privacy_conf_mtime_sec = 0;
            res->privacy_conf_mtime_nsec = 0;
            res->privacy_conf_size = 0;
            res->privacy_conf_ino = 0u;
        }
        return 0;
    }
    if (!S_ISREG(st.st_mode)) {
        return 0;
    }
    if (!force && res->privacy_conf_present &&
        st.st_mtim.tv_sec == res->privacy_conf_mtime_sec &&
        st.st_mtim.tv_nsec == res->privacy_conf_mtime_nsec &&
        (int64_t)st.st_size == res->privacy_conf_size &&
        (uint64_t)st.st_ino == res->privacy_conf_ino) {
        return 0;
    }

    int fd = open(res->cfg.privacy_conf_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return 0;
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
        close(fd);
        return 0;
    }

    PrivacyConfParser ps;
    privacy_parser_init(&ps);
    uint8_t chunk[1024];
    size_t total = 0u;
    int truncated_eof = 0;
    int read_ok = 1;
    while (total < DIJUN_NLP_PRIVACY_MAX_BYTES) {
        size_t want = sizeof(chunk);
        if (want > DIJUN_NLP_PRIVACY_MAX_BYTES - total) {
            want = DIJUN_NLP_PRIVACY_MAX_BYTES - total;
        }
        ssize_t n = read(fd, chunk, want);
        if (n > 0) {
            privacy_parser_feed(&ps, chunk, (size_t)n);
            total += (size_t)n;
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            read_ok = 0;
            break;
        }
    }
    if (read_ok && total == DIJUN_NLP_PRIVACY_MAX_BYTES) {
        uint8_t extra = 0u;
        for (;;) {
            ssize_t en = read(fd, &extra, 1u);
            if (en > 0) {
                truncated_eof = 1;
                break;
            }
            if (en < 0 && errno == EINTR) continue;
            break;
        }
    }
    close(fd);
    if (!read_ok) return 0;

    res->privacy_conf_present    = 1;
    res->privacy_conf_mtime_sec  = fst.st_mtim.tv_sec;
    res->privacy_conf_mtime_nsec = fst.st_mtim.tv_nsec;
    res->privacy_conf_size       = (int64_t)fst.st_size;
    res->privacy_conf_ino        = (uint64_t)fst.st_ino;

    int parsed_mode = res->cfg.offline_privacy_mode;
    if (privacy_parser_finish(&ps, truncated_eof, &parsed_mode) == 1) {
        res->cfg.offline_privacy_mode = parsed_mode;
        return 1;
    }
    return 0;
}

static int is_safe_api_key(const char *key);

static void nlp_secure_zero(void *ptr, size_t len)
{
    if (!ptr || len == 0u) return;
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        p[i] = 0u;
    }
}

static void merge_empty_api_key_slot(char *dst, size_t dst_cap, const char *candidate)
{
    if (!dst || dst_cap == 0u || dst[0] != '\0' || !candidate || !candidate[0]) return;
    if (!is_safe_api_key(candidate)) return;
    if (strlen(candidate) >= dst_cap) return;
    copy_str(dst, dst_cap, candidate);
}

int dijun_nlp_merge_location_keys(DijunNlpResolver *res, const char *vault_path)
{
    if (!res) return -EINVAL;
    const char *vpath = vault_path;
    if (!vpath || !vpath[0]) {
        vpath = getenv("DIJUN_LOCATION_KEYS_PATH");
    }
    if (!vpath || !vpath[0]) {
        vpath = "/data/vendor/dijun/location_keys.json";
    }
    if (nlp_path_has_dotdot(vpath)) return -EINVAL;

    errno = 0;
    int fd = open(vpath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        int e = errno;
        return -(e > 0 ? e : ENOENT);
    }
    struct stat st;
    memset(&st, 0, sizeof(st));
    errno = 0;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        return -(e > 0 ? e : EIO);
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if ((st.st_mode & 0077) != 0) {
        close(fd);
        return -EACCES;
    }
    if (st.st_size <= 0) {
        close(fd);
        return -EINVAL;
    }
    if (st.st_size > 16384) {
        close(fd);
        return -EFBIG;
    }

    char vbuf[16386];
    size_t total = 0u;
    int read_err = 0;
    while (total < 16385u) {
        errno = 0;
        ssize_t n = read(fd, vbuf + total, 16385u - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            read_err = errno > 0 ? errno : EIO;
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    if (read_err != 0 || total == 0u || total > 16384u || memchr(vbuf, '\0', total) != NULL) {
        nlp_secure_zero(vbuf, sizeof(vbuf));
        if (read_err != 0) return -read_err;
        return (total > 16384u) ? -EFBIG : -EINVAL;
    }
    vbuf[total] = '\0';

    char tmp_key[160];
    static const char *const k_direct_names[5] = {
        "geolocate_api_key",
        "amap_network_api_key",
        "amap_ip_api_key",
        "tencent_network_api_key",
        "tencent_ip_api_key",
    };
    char *const direct_slots[5] = {
        res->cfg.geolocate_api_key,
        res->cfg.amap_network_api_key,
        res->cfg.amap_ip_api_key,
        res->cfg.tencent_network_api_key,
        res->cfg.tencent_ip_api_key,
    };
    const size_t direct_caps[5] = {
        sizeof(res->cfg.geolocate_api_key),
        sizeof(res->cfg.amap_network_api_key),
        sizeof(res->cfg.amap_ip_api_key),
        sizeof(res->cfg.tencent_network_api_key),
        sizeof(res->cfg.tencent_ip_api_key),
    };
    for (size_t i = 0u; i < 5u; ++i) {
        memset(tmp_key, 0, sizeof(tmp_key));
        if (json_find_string(vbuf, k_direct_names[i], tmp_key, sizeof(tmp_key)) == 0) {
            merge_empty_api_key_slot(direct_slots[i], direct_caps[i], tmp_key);
        }
    }
    /* Shared dijun_location_engine vault key names fill remaining empty slots only */
    memset(tmp_key, 0, sizeof(tmp_key));
    if (json_find_string(vbuf, "amap_web_key", tmp_key, sizeof(tmp_key)) == 0) {
        merge_empty_api_key_slot(res->cfg.amap_network_api_key, sizeof(res->cfg.amap_network_api_key), tmp_key);
        merge_empty_api_key_slot(res->cfg.amap_ip_api_key, sizeof(res->cfg.amap_ip_api_key), tmp_key);
    }
    memset(tmp_key, 0, sizeof(tmp_key));
    if (json_find_string(vbuf, "tencent_web_key", tmp_key, sizeof(tmp_key)) == 0) {
        merge_empty_api_key_slot(res->cfg.tencent_network_api_key, sizeof(res->cfg.tencent_network_api_key), tmp_key);
        merge_empty_api_key_slot(res->cfg.tencent_ip_api_key, sizeof(res->cfg.tencent_ip_api_key), tmp_key);
    }
    nlp_secure_zero(tmp_key, sizeof(tmp_key));
    nlp_secure_zero(vbuf, sizeof(vbuf));
    return 0;
}

void dijun_nlp_set_offline_privacy(DijunNlpResolver *res, int offline_only)
{
    if (!res) return;
    res->cfg.offline_privacy_mode = offline_only ? 1 : 0;
}

int dijun_nlp_init(DijunNlpResolver *res, const char *config_path)
{
    if (!res) return -EINVAL;
    memset(res, 0, sizeof(*res));
    dijun_nlp_config_defaults(&res->cfg);
    res->screen_on_override = -1;
    copy_str(res->epo_fail_stage, sizeof(res->epo_fail_stage), "none");

    const char *cpath = config_path;
    if (!cpath || !cpath[0]) {
        cpath = getenv("DIJUN_GNSS_NLP_CONFIG");
    }
    char buf[4096];
    int cfg_loaded = 0;
    if (cpath && cpath[0]) {
        if (read_small_file(cpath, buf, sizeof(buf)) > 0) {
            cfg_loaded = 1;
        }
    } else {
        static const char *const k_default_cfg_paths[] = {
            "/data/vendor/gnss/nlp_config.json",
            "/vendor/etc/gnss/nlp_config.json",
            "/vendor/etc/dijun/nlp_config.json",
            NULL
        };
        for (int i = 0; k_default_cfg_paths[i] != NULL; ++i) {
            if (read_small_file(k_default_cfg_paths[i], buf, sizeof(buf)) > 0) {
                cfg_loaded = 1;
                break;
            }
        }
    }
    if (cfg_loaded) {
        int b = 0;
        double d = 0.0;
        if (json_find_bool(buf, "enabled", &b) == 0) res->cfg.enabled = b;
        if (json_find_bool(buf, "offline_privacy_mode", &b) == 0) res->cfg.offline_privacy_mode = b;
        if (json_find_bool(buf, "allow_container_assist", &b) == 0) res->cfg.allow_container_assist = b;
        if (json_find_bool(buf, "allow_public_api", &b) == 0) res->cfg.allow_public_api = b;
        if (json_find_bool(buf, "inject_agps_ref_loc", &b) == 0) res->cfg.inject_agps_ref_loc = b;
        if (json_find_bool(buf, "nlp_emit_hw_location", &b) == 0) res->cfg.emit_hw_location = b;
        if (json_find_bool(buf, "qepo_enabled", &b) == 0) res->cfg.qepo_enabled = b;
        if (json_find_bool(buf, "active_scan_enabled", &b) == 0) res->cfg.active_scan_enabled = b;
        if (json_find_number(buf, "active_scan_cooldown_ms", &d) == 0 &&
            d >= (double)DIJUN_NLP_ACTIVE_SCAN_MIN_MS && d <= 3600000.0) {
            res->cfg.active_scan_cooldown_ms = (uint32_t)d;
        }
        if (json_find_number(buf, "active_scan_wait_ms", &d) == 0 && d >= 100.0 && d <= 2500.0) {
            res->cfg.active_scan_wait_ms = (uint32_t)d;
        }
        if (json_find_number(buf, "nlp_fallback_delay_ms", &d) == 0 && d >= 0.0 && d <= 300000.0) {
            res->cfg.fallback_delay_ms = (uint32_t)d;
        }
        if (json_find_number(buf, "tier2_min_interval_ms", &d) == 0 && d >= (double)DIJUN_NLP_TIER2_MIN_MS && d <= 600000.0) {
            res->cfg.tier2_min_interval_ms = (uint32_t)d;
        }
        if (json_find_number(buf, "tier2_timeout_ms", &d) == 0 && d >= 100.0 && d <= 3000.0) {
            res->cfg.tier2_timeout_ms = (uint32_t)d;
        }
        if (json_find_number(buf, "min_query_interval_ms", &d) == 0 && d >= 100.0 && d <= 600000.0) {
            res->cfg.min_query_interval_ms = (uint32_t)d;
        }
        if (json_find_number(buf, "http_timeout_ms", &d) == 0 && d >= 100.0 && d <= 10000.0) {
            res->cfg.http_timeout_ms = (uint32_t)d;
        }
        if (json_find_number(buf, "qepo_interval_ms", &d) == 0 && d >= 60000.0 && d <= 604800000.0) {
            res->cfg.qepo_interval_ms = (uint32_t)d;
        } else if (json_find_number(buf, "qepo_interval_hours", &d) == 0 && d >= 1.0 && d <= 168.0) {
            res->cfg.qepo_interval_ms = (uint32_t)(d * 3600000.0);
        }
        if (json_find_number(buf, "geolocate_port", &d) == 0 && d >= 0.0 && d <= 65535.0) {
            res->cfg.geolocate_port = (uint16_t)d;
            if (res->cfg.geolocate_port == 443u) {
                copy_str(res->cfg.geolocate_scheme, sizeof(res->cfg.geolocate_scheme), "https");
            } else if (res->cfg.geolocate_port == 80u) {
                copy_str(res->cfg.geolocate_scheme, sizeof(res->cfg.geolocate_scheme), "http");
            }
        }
        if (json_find_number(buf, "fallback_port", &d) == 0 && d >= 0.0 && d <= 65535.0) {
            res->cfg.fallback_port = (uint16_t)d;
            if (res->cfg.fallback_port == 443u) {
                copy_str(res->cfg.fallback_scheme, sizeof(res->cfg.fallback_scheme), "https");
            } else if (res->cfg.fallback_port == 80u) {
                copy_str(res->cfg.fallback_scheme, sizeof(res->cfg.fallback_scheme), "http");
            }
        }
        (void)json_find_string(buf, "cache_path",         res->cfg.cache_path,         sizeof(res->cfg.cache_path));
        (void)json_find_string(buf, "anchor_path",        res->cfg.anchor_path,        sizeof(res->cfg.anchor_path));
        (void)json_find_string(buf, "wifi_scan_path",     res->cfg.wifi_scan_path,     sizeof(res->cfg.wifi_scan_path));
        (void)json_find_string(buf, "cell_info_path",     res->cfg.cell_info_path,     sizeof(res->cfg.cell_info_path));
        (void)json_find_string(buf, "baro_alt_path",      res->cfg.baro_alt_path,      sizeof(res->cfg.baro_alt_path));
        (void)json_find_string(buf, "assist_sock_path",   res->cfg.assist_sock_path,   sizeof(res->cfg.assist_sock_path));
        (void)json_find_string(buf, "privacy_conf_path",  res->cfg.privacy_conf_path,  sizeof(res->cfg.privacy_conf_path));
        (void)json_find_string(buf, "geolocate_provider", res->cfg.geolocate_provider, sizeof(res->cfg.geolocate_provider));
        (void)json_find_string(buf, "geolocate_scheme",   res->cfg.geolocate_scheme,   sizeof(res->cfg.geolocate_scheme));
        (void)json_find_string(buf, "geolocate_host",     res->cfg.geolocate_host,     sizeof(res->cfg.geolocate_host));
        (void)json_find_string(buf, "geolocate_path",     res->cfg.geolocate_path,     sizeof(res->cfg.geolocate_path));
        (void)json_find_string(buf, "geolocate_api_key",  res->cfg.geolocate_api_key,  sizeof(res->cfg.geolocate_api_key));
        (void)json_find_string(buf, "amap_network_api_key",    res->cfg.amap_network_api_key,    sizeof(res->cfg.amap_network_api_key));
        (void)json_find_string(buf, "tencent_network_api_key", res->cfg.tencent_network_api_key, sizeof(res->cfg.tencent_network_api_key));
        (void)json_find_string(buf, "tencent_ip_api_key",      res->cfg.tencent_ip_api_key,      sizeof(res->cfg.tencent_ip_api_key));
        (void)json_find_string(buf, "amap_ip_api_key",         res->cfg.amap_ip_api_key,         sizeof(res->cfg.amap_ip_api_key));
        (void)json_find_string(buf, "fallback_scheme",    res->cfg.fallback_scheme,    sizeof(res->cfg.fallback_scheme));
        (void)json_find_string(buf, "fallback_host",      res->cfg.fallback_host,      sizeof(res->cfg.fallback_host));
        (void)json_find_string(buf, "fallback_path",      res->cfg.fallback_path,      sizeof(res->cfg.fallback_path));
        (void)json_find_string(buf, "backlight_path",     res->cfg.backlight_path,     sizeof(res->cfg.backlight_path));
        (void)json_find_string(buf, "qepo_primary_url",   res->cfg.qepo_primary_url,   sizeof(res->cfg.qepo_primary_url));
        (void)json_find_string(buf, "qepo_fallback_url",  res->cfg.qepo_fallback_url,  sizeof(res->cfg.qepo_fallback_url));
        (void)json_find_string(buf, "epo_output_path",    res->cfg.epo_output_path,    sizeof(res->cfg.epo_output_path));
        (void)json_find_string(buf, "epo_mirror_path",    res->cfg.epo_mirror_path,    sizeof(res->cfg.epo_mirror_path));
        (void)json_find_string(buf, "epo_gps_mirror_path", res->cfg.epo_gps_mirror_path, sizeof(res->cfg.epo_gps_mirror_path));
    }

    const char *env_cell = getenv("DIJUN_GNSS_CELL_INFO_PATH");
    if (env_cell && env_cell[0]) {
        copy_str(res->cfg.cell_info_path, sizeof(res->cfg.cell_info_path), env_cell);
    }
    const char *env_baro = getenv("DIJUN_GNSS_BARO_ALT_PATH");
    if (env_baro && env_baro[0]) {
        copy_str(res->cfg.baro_alt_path, sizeof(res->cfg.baro_alt_path), env_baro);
    }
    const char *env_assist = getenv("DIJUN_NLP_ASSIST_SOCK");
    if (env_assist && env_assist[0]) {
        copy_str(res->cfg.assist_sock_path, sizeof(res->cfg.assist_sock_path), env_assist);
    }
    const char *env_priv = getenv("DIJUN_NLP_PRIVACY_CONF");
    if (env_priv && env_priv[0]) {
        copy_str(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), env_priv);
    }
    const char *env_bri = getenv("DIJUN_NLP_BACKLIGHT_PATH");
    if (env_bri && env_bri[0]) {
        copy_str(res->cfg.backlight_path, sizeof(res->cfg.backlight_path), env_bri);
    }

    (void)dijun_nlp_merge_location_keys(res, NULL);
    (void)dijun_nlp_reload_privacy_conf(res, 1);
    load_cache_file(res);
    return 0;
}

static int normalize_mac(const char *in, char out[20])
{
    if (!in) return -1;
    char clean[18];
    int ci = 0;
    for (const char *p = in; *p; ++p) {
        if (ci >= 17) return -1; /* R2-2: reject trailing garbage / injection */
        if ((ci % 3) == 2) {
            if (*p != ':' && *p != '-') return -1;
            clean[ci++] = ':';
        } else {
            if (!isxdigit((unsigned char)*p)) return -1;
            clean[ci++] = (char)tolower((unsigned char)*p);
        }
    }
    clean[ci] = '\0';
    if (ci != 17) return -1;
    if (strcmp(clean, "00:00:00:00:00:00") == 0 || strcmp(clean, "ff:ff:ff:ff:ff:ff") == 0) {
        return -1;
    }
    memcpy(out, clean, 18);
    return 0;
}

static size_t nl_align4_sz(size_t v)
{
    if (v > SIZE_MAX - 3u) return 0u;
    return (v + 3u) & ~(size_t)3u;
}

static uint64_t nl_mono_ms(void)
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

static ssize_t nl_recv_retry(int fd, void *buf, size_t len, int flags)
{
    for (;;) {
        ssize_t rn = recv(fd, buf, len, flags);
        if (rn >= 0) return rn;
        if (errno == EINTR) continue;
        return -errno;
    }
}

static ssize_t nl_recvfrom_retry(int fd, void *buf, size_t len, int flags,
                                 struct sockaddr *src, socklen_t *srclen)
{
    for (;;) {
        socklen_t cap = srclen ? *srclen : 0;
        ssize_t rn = recvfrom(fd, buf, len, flags, src, srclen);
        if (rn >= 0) return rn;
        if (errno == EINTR) {
            if (srclen) *srclen = cap;
            continue;
        }
        return -errno;
    }
}

static int nl_send_retry(int fd, const void *buf, size_t len)
{
    uint64_t deadline = nl_mono_ms() + 50ULL;
    for (int eagain = 0; eagain < 8; ) {
        ssize_t sn = send(fd, buf, len, MSG_NOSIGNAL);
        if (sn >= 0) {
            return ((size_t)sn == len) ? 0 : -EIO;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            uint64_t now = nl_mono_ms();
            if (now >= deadline) return -EAGAIN;
            int rem = (int)(deadline - now);
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, rem);
            if (prc < 0 && errno == EINTR) continue;
            if (prc <= 0 || (pfd.revents & POLLOUT) == 0) return -EAGAIN;
            eagain++;
            continue;
        }
        return -errno;
    }
    return -EAGAIN;
}

static int nl_poll_wait(int fd, uint64_t deadline_ms)
{
    for (;;) {
        uint64_t now = nl_mono_ms();
        int rem_ms = 0;
        if (deadline_ms > now) {
            uint64_t diff = deadline_ms - now;
            rem_ms = (diff > (uint64_t)INT_MAX) ? INT_MAX : (int)diff;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, rem_ms);
        if (prc > 0) {
            if ((pfd.revents & POLLIN) != 0) return 1;
            if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) return -EIO;
            return 0;
        }
        if (prc == 0) return 0;
        if (errno == EINTR) {
            if (nl_mono_ms() >= deadline_ms) return 0;
            continue;
        }
        return -errno;
    }
}

/* Dynamically size heap receive buffer via MSG_PEEK | MSG_TRUNC using a non-NULL 1B dummy
 * buffer (aligned with commit b1e26d4 in dijun_wifi_regdom.c; avoids UBSan nonnull violation).
 * Drains oversized (> max_cap) frames and returns -EMSGSIZE so callers never silently parse
 * truncated Netlink payloads. */
int dijun_nlp_nl_recv_alloc(int fd, size_t min_cap, size_t max_cap,
                            uint8_t **out_buf, size_t *out_len)
{
    if (fd < 0 || !out_buf || !out_len ||
        min_cap == 0u || min_cap > max_cap || max_cap > DIJUN_NLP_NL_MAX_CAP) {
        return -EINVAL;
    }
    *out_buf = NULL;
    *out_len = 0u;

    uint8_t dummy = 0u;
    ssize_t peek = nl_recv_retry(fd, &dummy, 1u, MSG_PEEK | MSG_TRUNC);
    if (peek < 0) {
        return (int)peek;
    }
    if (peek == 0) {
        /* Drain empty 0-byte datagram so subsequent reads on the same fd do not stick. */
        (void)nl_recv_retry(fd, &dummy, 1u, MSG_DONTWAIT | MSG_TRUNC);
        return -EPROTO;
    }
    if ((size_t)peek > max_cap) {
        (void)nl_recv_retry(fd, &dummy, 1u, MSG_DONTWAIT | MSG_TRUNC);
        return -EMSGSIZE;
    }

    size_t cap = (size_t)peek;
    if (cap < min_cap) cap = min_cap;
    if (cap > max_cap) cap = max_cap;

    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        (void)nl_recv_retry(fd, &dummy, 1u, MSG_DONTWAIT | MSG_TRUNC);
        return -ENOMEM;
    }

    struct sockaddr_storage peer;
    memset(&peer, 0, sizeof(peer));
    socklen_t plen = (socklen_t)sizeof(peer);
    ssize_t rlen = nl_recvfrom_retry(fd, buf, cap, MSG_TRUNC,
                                     (struct sockaddr *)&peer, &plen);
    if (rlen < 0) {
        free(buf);
        return (int)rlen;
    }
    if (rlen == 0) {
        free(buf);
        return -EPROTO;
    }
    if ((size_t)rlen > cap) {
        free(buf);
        return -EMSGSIZE;
    }
    if (plen >= (socklen_t)sizeof(struct sockaddr_nl) && peer.ss_family == AF_NETLINK) {
        struct sockaddr_nl nl_peer;
        memcpy(&nl_peer, &peer, sizeof(nl_peer));
        if (nl_peer.nl_pid != 0u) {
            free(buf);
            return -EPERM; /* reject non-kernel spoofed AF_NETLINK unicast */
        }
    }

    *out_buf = buf;
    *out_len = (size_t)rlen;
    return 0;
}

static int nl_recv_alloc_deadline(int fd, uint64_t deadline_ms,
                                  uint8_t **out_buf, size_t *out_len)
{
    for (int retry = 0; retry < 16; ++retry) {
        int prc = nl_poll_wait(fd, deadline_ms);
        if (prc == 0) return -ETIMEDOUT;
        if (prc < 0) return prc;
        int rc = dijun_nlp_nl_recv_alloc(fd, DIJUN_NLP_NL_MIN_CAP, DIJUN_NLP_NL_MAX_CAP,
                                         out_buf, out_len);
        if (rc == -EAGAIN || rc == -EWOULDBLOCK || rc == -EPERM) {
            if (nl_mono_ms() >= deadline_ms) return -ETIMEDOUT;
            continue;
        }
        return rc;
    }
    return -EAGAIN;
}

static void append_unique_ap(DijunNlpWifiAp *aps, uint32_t *io_cnt, uint32_t max_aps,
                             const uint8_t mac[6], int32_t rssi_dbm, int32_t freq_mhz,
                             int32_t default_rssi)
{
    uint32_t cur_cnt = *io_cnt;
    char mstr[20], norm[20];
    snprintf(mstr, sizeof(mstr), "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    if (normalize_mac(mstr, norm) != 0) return;
    int32_t safe_rssi = (rssi_dbm < -110 || rssi_dbm > -10) ? default_rssi : rssi_dbm;
    /* S2: NEVER fabricate 2412 MHz when frequency is unknown; keep 0 until GET_INTERFACE fills it. */
    int32_t safe_freq = (freq_mhz >= 2400 && freq_mhz <= 7125) ? freq_mhz : 0;
    uint64_t h = dijun_nlp_fnv1a64(norm, strlen(norm));
    for (uint32_t k = 0u; k < cur_cnt; ++k) {
        if (aps[k].bssid_hash == h) {
            if (aps[k].freq_mhz == 0 && safe_freq != 0) {
                aps[k].freq_mhz = safe_freq;
            }
            if (safe_rssi > aps[k].rssi_dbm) {
                aps[k].rssi_dbm = safe_rssi;
            }
            return;
        }
    }
    if (cur_cnt >= max_aps) return;
    copy_str(aps[cur_cnt].bssid, sizeof(aps[cur_cnt].bssid), norm);
    aps[cur_cnt].bssid_hash = h;
    aps[cur_cnt].rssi_dbm   = safe_rssi;
    aps[cur_cnt].freq_mhz   = safe_freq;
    *io_cnt = cur_cnt + 1u;
}

int dijun_nlp_parse_genl_getfamily_msg_ex(const uint8_t *buf, size_t len,
                                          uint32_t expected_seq,
                                          uint16_t *out_fam_id,
                                          int *out_is_multi,
                                          int *out_saw_end,
                                          uint32_t *out_scan_mcast_id)
{
    if (out_is_multi) *out_is_multi = 0;
    if (out_saw_end) *out_saw_end = 0;
    if (!buf || len < sizeof(struct nlmsghdr)) return -EMSGSIZE;

    int saw_expected = 0;
    size_t off = 0u;
    while (off + sizeof(struct nlmsghdr) <= len) {
        struct nlmsghdr nlh;
        memcpy(&nlh, buf + off, sizeof(nlh));
        if (nlh.nlmsg_len < sizeof(struct nlmsghdr) ||
            (size_t)nlh.nlmsg_len > len - off) {
            return -EMSGSIZE;
        }
        size_t step = nl_align4_sz((size_t)nlh.nlmsg_len);
        if (expected_seq != 0u && nlh.nlmsg_seq != expected_seq) {
            if (step == 0u || step > len - off) break;
            off += step;
            continue;
        }
        if (nlh.nlmsg_type == NLMSG_NOOP) {
            if (step == 0u || step > len - off) break;
            off += step;
            continue;
        }
        if (nlh.nlmsg_type == NLMSG_OVERRUN) {
            if (out_saw_end) *out_saw_end = 1;
            return -ENOBUFS;
        }
        saw_expected = 1;
        if ((nlh.nlmsg_flags & NLM_F_MULTI) != 0u && out_is_multi) {
            *out_is_multi = 1;
        }
        if (nlh.nlmsg_type == NLMSG_DONE) {
            if (out_saw_end) *out_saw_end = 1;
            if (nlh.nlmsg_len >= (uint32_t)NLMSG_LENGTH(sizeof(int))) {
                int done_err = 0;
                memcpy(&done_err, buf + off + NLMSG_HDRLEN, sizeof(done_err));
                if (done_err < 0) return done_err;
            }
            break;
        }
        if (nlh.nlmsg_type == NLMSG_ERROR) {
            if (nlh.nlmsg_len < (uint32_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
                return -EMSGSIZE;
            }
            struct nlmsgerr ne;
            memcpy(&ne, buf + off + NLMSG_HDRLEN, sizeof(ne));
            if (out_saw_end) *out_saw_end = 1;
            if (ne.error != 0) {
                return (ne.error < 0) ? ne.error : -EPROTO;
            }
            break;
        }
        if (nlh.nlmsg_type == GENL_ID_CTRL &&
            nlh.nlmsg_len >= (uint32_t)NLMSG_LENGTH(GENL_HDRLEN)) {
            struct genlmsghdr gh;
            memcpy(&gh, buf + off + NLMSG_HDRLEN, sizeof(gh));
            if (gh.cmd == CTRL_CMD_NEWFAMILY) {
                size_t aoff = off + (size_t)NLMSG_LENGTH(GENL_HDRLEN);
                size_t aend = off + (size_t)nlh.nlmsg_len;
                while (aoff + (size_t)NLA_HDRLEN <= aend) {
                    struct nlattr na;
                    memcpy(&na, buf + aoff, sizeof(na));
                    if (na.nla_len < NLA_HDRLEN || (size_t)na.nla_len > aend - aoff) {
                        break;
                    }
                    uint16_t at = na.nla_type & NLA_TYPE_MASK;
                    if (at == CTRL_ATTR_FAMILY_ID &&
                        na.nla_len >= NLA_HDRLEN + (uint16_t)sizeof(uint16_t)) {
                        uint16_t fid = 0u;
                        memcpy(&fid, buf + aoff + NLA_HDRLEN, sizeof(fid));
                        if (fid != 0u && out_fam_id) {
                            *out_fam_id = fid;
                        }
                    } else if (at == CTRL_ATTR_MCAST_GROUPS && out_scan_mcast_id) {
                        size_t goff = aoff + (size_t)NLA_HDRLEN;
                        size_t gend = aoff + (size_t)na.nla_len;
                        while (goff + (size_t)NLA_HDRLEN <= gend) {
                            struct nlattr ga;
                            memcpy(&ga, buf + goff, sizeof(ga));
                            if (ga.nla_len < NLA_HDRLEN || (size_t)ga.nla_len > gend - goff) break;
                            size_t moff = goff + (size_t)NLA_HDRLEN;
                            size_t mend = goff + (size_t)ga.nla_len;
                            int is_scan_grp = 0;
                            uint32_t grp_id = 0u;
                            while (moff + (size_t)NLA_HDRLEN <= mend) {
                                struct nlattr ma;
                                memcpy(&ma, buf + moff, sizeof(ma));
                                if (ma.nla_len < NLA_HDRLEN || (size_t)ma.nla_len > mend - moff) break;
                                uint16_t mt = ma.nla_type & NLA_TYPE_MASK;
                                size_t mlen = (size_t)ma.nla_len - (size_t)NLA_HDRLEN;
                                if (mt == CTRL_ATTR_MCAST_GRP_NAME && mlen >= 4u) {
                                    const char *gn = (const char *)(buf + moff + NLA_HDRLEN);
                                    if (memcmp(gn, "scan", 4u) == 0 && (mlen == 4u || gn[4] == '\0')) {
                                        is_scan_grp = 1;
                                    }
                                } else if (mt == CTRL_ATTR_MCAST_GRP_ID && mlen >= sizeof(uint32_t)) {
                                    memcpy(&grp_id, buf + moff + NLA_HDRLEN, sizeof(grp_id));
                                }
                                size_t mstep = nl_align4_sz((size_t)ma.nla_len);
                                if (mstep == 0u || mstep > mend - moff) break;
                                moff += mstep;
                            }
                            if (is_scan_grp && grp_id != 0u) {
                                *out_scan_mcast_id = grp_id;
                            }
                            size_t gstep = nl_align4_sz((size_t)ga.nla_len);
                            if (gstep == 0u || gstep > gend - goff) break;
                            goff += gstep;
                        }
                    }
                    size_t astep = nl_align4_sz((size_t)na.nla_len);
                    if (astep == 0u || astep > aend - aoff) break;
                    aoff += astep;
                }
            }
            if ((nlh.nlmsg_flags & NLM_F_MULTI) == 0u && out_saw_end) {
                *out_saw_end = 1;
            }
        }
        if (step == 0u || step > len - off) break;
        off += step;
    }
    return saw_expected;
}

int dijun_nlp_parse_genl_getfamily_msg(const uint8_t *buf, size_t len,
                                       uint32_t expected_seq,
                                       uint16_t *out_fam_id,
                                       int *out_is_multi,
                                       int *out_saw_end)
{
    return dijun_nlp_parse_genl_getfamily_msg_ex(buf, len, expected_seq,
                                                 out_fam_id, out_is_multi, out_saw_end, NULL);
}

/* Parse read-only NL80211_CMD_GET_INTERFACE reply (extracts real 2.4/5/6GHz WIPHY_FREQ).
 * Returns: 1 = saw end/reply, 0 = ignored/unrelated seq, <0 = netlink error. */
int dijun_nlp_parse_nl80211_iface_msg_seq(const uint8_t *buf, size_t len,
                                          uint32_t expected_seq,
                                          int32_t *out_freq_mhz)
{
    if (!buf || !out_freq_mhz || len < sizeof(struct nlmsghdr)) return -EMSGSIZE;
    int saw_end = 0;
    size_t off = 0u;
    while (off + sizeof(struct nlmsghdr) <= len) {
        struct nlmsghdr nlh;
        memcpy(&nlh, buf + off, sizeof(nlh));
        if (nlh.nlmsg_len < sizeof(struct nlmsghdr) ||
            (size_t)nlh.nlmsg_len > len - off) {
            return -EMSGSIZE;
        }
        size_t step = nl_align4_sz((size_t)nlh.nlmsg_len);
        if (expected_seq != 0u && nlh.nlmsg_seq != expected_seq) {
            if (step == 0u || step > len - off) break;
            off += step;
            continue;
        }
        if (nlh.nlmsg_type == NLMSG_NOOP) {
            if (step == 0u || step > len - off) break;
            off += step;
            continue;
        }
        if (nlh.nlmsg_type == NLMSG_OVERRUN) {
            return -ENOBUFS;
        }
        if (nlh.nlmsg_type == NLMSG_DONE) {
            if (nlh.nlmsg_len >= (uint32_t)NLMSG_LENGTH(sizeof(int))) {
                int done_err = 0;
                memcpy(&done_err, buf + off + NLMSG_HDRLEN, sizeof(done_err));
                if (done_err < 0) return done_err;
            }
            saw_end = 1;
            break;
        }
        if (nlh.nlmsg_type == NLMSG_ERROR) {
            if (nlh.nlmsg_len < (uint32_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
                return -EMSGSIZE;
            }
            struct nlmsgerr ne;
            memcpy(&ne, buf + off + NLMSG_HDRLEN, sizeof(ne));
            if (ne.error != 0) {
                return (ne.error < 0) ? ne.error : -EPROTO;
            }
            return 1;
        }
        if (nlh.nlmsg_type >= NLMSG_MIN_TYPE &&
            nlh.nlmsg_len >= (uint32_t)NLMSG_LENGTH(GENL_HDRLEN)) {
            struct genlmsghdr gh;
            memcpy(&gh, buf + off + NLMSG_HDRLEN, sizeof(gh));
            if (gh.cmd == NL80211_CMD_NEW_INTERFACE) {
                size_t aoff = off + (size_t)NLMSG_LENGTH(GENL_HDRLEN);
                size_t aend = off + (size_t)nlh.nlmsg_len;
                while (aoff + (size_t)NLA_HDRLEN <= aend) {
                    struct nlattr na;
                    memcpy(&na, buf + aoff, sizeof(na));
                    if (na.nla_len < NLA_HDRLEN || (size_t)na.nla_len > aend - aoff) break;
                    uint16_t at = na.nla_type & NLA_TYPE_MASK;
                    if (at == NL80211_ATTR_WIPHY_FREQ &&
                        na.nla_len >= NLA_HDRLEN + (uint16_t)sizeof(uint32_t)) {
                        uint32_t fv = 0u;
                        memcpy(&fv, buf + aoff + NLA_HDRLEN, sizeof(fv));
                        if (fv >= 2400u && fv <= 7125u) {
                            *out_freq_mhz = (int32_t)fv;
                        }
                    }
                    size_t astep = nl_align4_sz((size_t)na.nla_len);
                    if (astep == 0u || astep > aend - aoff) break;
                    aoff += astep;
                }
            }
            if ((nlh.nlmsg_flags & NLM_F_MULTI) == 0u) {
                saw_end = 1;
            }
        }
        if (step == 0u || step > len - off) break;
        off += step;
    }
    return saw_end;
}

int dijun_nlp_parse_nl80211_scan_msg_seq(const uint8_t *buf, size_t len,
                                         uint32_t expected_seq,
                                         DijunNlpWifiAp *aps, uint32_t *io_cnt,
                                         uint32_t max_aps)
{
    if (!buf || !aps || !io_cnt || len < sizeof(struct nlmsghdr)) return -EMSGSIZE;
    uint32_t cur_cnt = *io_cnt;
    int saw_end = 0;
    size_t off = 0u;
    while (off + sizeof(struct nlmsghdr) <= len) {
        struct nlmsghdr nlh;
        memcpy(&nlh, buf + off, sizeof(nlh));
        if (nlh.nlmsg_len < sizeof(struct nlmsghdr) ||
            (size_t)nlh.nlmsg_len > len - off) {
            *io_cnt = cur_cnt;
            return -EMSGSIZE;
        }
        size_t step = nl_align4_sz((size_t)nlh.nlmsg_len);
        if (expected_seq != 0u && nlh.nlmsg_seq != expected_seq) {
            if (step == 0u || step > len - off) break;
            off += step;
            continue;
        }
        if (nlh.nlmsg_type == NLMSG_NOOP) {
            if (step == 0u || step > len - off) break;
            off += step;
            continue;
        }
        if (nlh.nlmsg_type == NLMSG_OVERRUN) {
            *io_cnt = cur_cnt;
            return -ENOBUFS;
        }
        if (nlh.nlmsg_type == NLMSG_DONE) {
            if (nlh.nlmsg_len >= (uint32_t)NLMSG_LENGTH(sizeof(int))) {
                int done_err = 0;
                memcpy(&done_err, buf + off + NLMSG_HDRLEN, sizeof(done_err));
                if (done_err < 0) {
                    *io_cnt = cur_cnt;
                    return done_err;
                }
            }
            saw_end = 1;
            break;
        }
        if (nlh.nlmsg_type == NLMSG_ERROR) {
            if (nlh.nlmsg_len < (uint32_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
                *io_cnt = cur_cnt;
                return -EMSGSIZE;
            }
            struct nlmsgerr ne;
            memcpy(&ne, buf + off + NLMSG_HDRLEN, sizeof(ne));
            *io_cnt = cur_cnt;
            if (ne.error != 0) {
                return (ne.error < 0) ? ne.error : -EPROTO;
            }
            return 1;
        }
        if (nlh.nlmsg_type >= NLMSG_MIN_TYPE &&
            nlh.nlmsg_len >= (uint32_t)NLMSG_LENGTH(GENL_HDRLEN) && cur_cnt < max_aps) {
            struct genlmsghdr gh;
            memcpy(&gh, buf + off + NLMSG_HDRLEN, sizeof(gh));
            if (gh.cmd != NL80211_CMD_NEW_SCAN_RESULTS) {
                if ((nlh.nlmsg_flags & NLM_F_MULTI) == 0u) {
                    saw_end = 1;
                }
                if (step == 0u || step > len - off) break;
                off += step;
                continue;
            }
            size_t aoff = off + (size_t)NLMSG_LENGTH(GENL_HDRLEN);
            size_t aend = off + (size_t)nlh.nlmsg_len;
            while (aoff + (size_t)NLA_HDRLEN <= aend && cur_cnt < max_aps) {
                struct nlattr na;
                memcpy(&na, buf + aoff, sizeof(na));
                if (na.nla_len < NLA_HDRLEN || (size_t)na.nla_len > aend - aoff) {
                    break;
                }
                if ((na.nla_type & NLA_TYPE_MASK) == NL80211_ATTR_BSS) {
                    size_t boff = aoff + (size_t)NLA_HDRLEN;
                    size_t bend = aoff + (size_t)na.nla_len;
                    uint8_t mac[6] = {0};
                    bool has_mac = false;
                    int32_t rssi_dbm = -70;
                    int32_t freq_mhz = 0;
                    while (boff + (size_t)NLA_HDRLEN <= bend) {
                        struct nlattr ba;
                        memcpy(&ba, buf + boff, sizeof(ba));
                        if (ba.nla_len < NLA_HDRLEN || (size_t)ba.nla_len > bend - boff) {
                            break;
                        }
                        uint16_t bt = ba.nla_type & NLA_TYPE_MASK;
                        if (bt == NL80211_BSS_BSSID && ba.nla_len >= NLA_HDRLEN + 6u) {
                            memcpy(mac, buf + boff + NLA_HDRLEN, 6u);
                            has_mac = true;
                        } else if (bt == NL80211_BSS_FREQUENCY && ba.nla_len >= NLA_HDRLEN + 4u) {
                            uint32_t fv = 0u;
                            memcpy(&fv, buf + boff + NLA_HDRLEN, sizeof(fv));
                            if (fv >= 2400u && fv <= 7125u) freq_mhz = (int32_t)fv;
                        } else if (bt == NL80211_BSS_SIGNAL_MBM && ba.nla_len >= NLA_HDRLEN + 4u) {
                            int32_t mbm = 0;
                            memcpy(&mbm, buf + boff + NLA_HDRLEN, sizeof(mbm));
                            rssi_dbm = mbm / 100;
                        }
                        size_t bstep = nl_align4_sz((size_t)ba.nla_len);
                        if (bstep == 0u || bstep > bend - boff) break;
                        boff += bstep;
                    }
                    if (has_mac) {
                        append_unique_ap(aps, &cur_cnt, max_aps, mac, rssi_dbm, freq_mhz, -70);
                    }
                }
                size_t astep = nl_align4_sz((size_t)na.nla_len);
                if (astep == 0u || astep > aend - aoff) break;
                aoff += astep;
            }
        }
        if ((nlh.nlmsg_flags & NLM_F_MULTI) == 0u) {
            saw_end = 1;
        }
        if (step == 0u || step > len - off) break;
        off += step;
    }
    *io_cnt = cur_cnt;
    return saw_end;
}

/* Read-only parser for NL80211_CMD_GET_STATION dump replies (associated AP BSSID + signal).
 * Uses default_freq_mhz (supplied by NL80211_CMD_GET_INTERFACE WIPHY_FREQ, or 0 if unknown);
 * NEVER hardcodes 2412 MHz. When expected_seq != 0, ignores mismatched nlmsg_seq. */
int dijun_nlp_parse_nl80211_station_msg_with_freq_seq(const uint8_t *buf, size_t len,
                                                      uint32_t expected_seq,
                                                      int32_t default_freq_mhz,
                                                      DijunNlpWifiAp *aps, uint32_t *io_cnt,
                                                      uint32_t max_aps)
{
    if (!buf || !aps || !io_cnt || len < sizeof(struct nlmsghdr)) return 0;
    uint32_t cur_cnt = *io_cnt;
    int saw_end = 0;
    size_t off = 0u;
    int32_t valid_def_freq = (default_freq_mhz >= 2400 && default_freq_mhz <= 7125)
                                 ? default_freq_mhz
                                 : 0;
    while (off + sizeof(struct nlmsghdr) <= len) {
        struct nlmsghdr nlh;
        memcpy(&nlh, buf + off, sizeof(nlh));
        if (nlh.nlmsg_len < sizeof(struct nlmsghdr) ||
            (size_t)nlh.nlmsg_len > len - off) {
            break;
        }
        size_t step = nl_align4_sz((size_t)nlh.nlmsg_len);
        if (expected_seq != 0u && nlh.nlmsg_seq != expected_seq) {
            if (step == 0u || step > len - off) break;
            off += step;
            continue;
        }
        if (nlh.nlmsg_type == NLMSG_NOOP) {
            if (step == 0u || step > len - off) break;
            off += step;
            continue;
        }
        if (nlh.nlmsg_type == NLMSG_DONE || nlh.nlmsg_type == NLMSG_ERROR ||
            nlh.nlmsg_type == NLMSG_OVERRUN) {
            saw_end = 1;
            break;
        }
        if (nlh.nlmsg_type >= NLMSG_MIN_TYPE &&
            nlh.nlmsg_len >= (uint32_t)NLMSG_LENGTH(GENL_HDRLEN) && cur_cnt < max_aps) {
            size_t aoff = off + (size_t)NLMSG_LENGTH(GENL_HDRLEN);
            size_t aend = off + (size_t)nlh.nlmsg_len;
            uint8_t mac[6] = {0};
            bool has_mac = false;
            int32_t rssi_dbm = -68;
            while (aoff + (size_t)NLA_HDRLEN <= aend) {
                struct nlattr na;
                memcpy(&na, buf + aoff, sizeof(na));
                if (na.nla_len < NLA_HDRLEN || (size_t)na.nla_len > aend - aoff) break;
                uint16_t at = na.nla_type & NLA_TYPE_MASK;
                if (at == NL80211_ATTR_MAC && na.nla_len >= NLA_HDRLEN + 6u) {
                    memcpy(mac, buf + aoff + NLA_HDRLEN, 6u);
                    has_mac = true;
                } else if (at == NL80211_ATTR_STA_INFO) {
                    size_t soff = aoff + (size_t)NLA_HDRLEN;
                    size_t send_off = aoff + (size_t)na.nla_len;
                    while (soff + (size_t)NLA_HDRLEN <= send_off) {
                        struct nlattr sa;
                        memcpy(&sa, buf + soff, sizeof(sa));
                        if (sa.nla_len < NLA_HDRLEN || (size_t)sa.nla_len > send_off - soff) break;
                        uint16_t st = sa.nla_type & NLA_TYPE_MASK;
                        if ((st == NL80211_STA_INFO_SIGNAL || st == NL80211_STA_INFO_SIGNAL_AVG) &&
                            sa.nla_len >= NLA_HDRLEN + 1u) {
                            int8_t dbm = 0;
                            memcpy(&dbm, buf + soff + NLA_HDRLEN, 1u);
                            if (dbm <= -10 && dbm >= -110) rssi_dbm = (int32_t)dbm;
                        }
                        size_t sstep = nl_align4_sz((size_t)sa.nla_len);
                        if (sstep == 0u || sstep > send_off - soff) break;
                        soff += sstep;
                    }
                }
                size_t astep = nl_align4_sz((size_t)na.nla_len);
                if (astep == 0u || astep > aend - aoff) break;
                aoff += astep;
            }
            if (has_mac) {
                append_unique_ap(aps, &cur_cnt, max_aps, mac, rssi_dbm, valid_def_freq, -68);
            }
        }
        if (step == 0u || step > len - off) break;
        off += step;
    }
    *io_cnt = cur_cnt;
    return saw_end;
}

int dijun_nlp_parse_nl80211_station_msg_seq(const uint8_t *buf, size_t len,
                                            uint32_t expected_seq,
                                            DijunNlpWifiAp *aps, uint32_t *io_cnt,
                                            uint32_t max_aps)
{
    return dijun_nlp_parse_nl80211_station_msg_with_freq_seq(buf, len, expected_seq, 0,
                                                             aps, io_cnt, max_aps);
}

int dijun_nlp_parse_nl80211_station_msg(const uint8_t *buf, size_t len,
                                        DijunNlpWifiAp *aps, uint32_t *io_cnt,
                                        uint32_t max_aps)
{
    return dijun_nlp_parse_nl80211_station_msg_with_freq_seq(buf, len, 0u, 0, aps, io_cnt, max_aps);
}

static int query_nl80211_iface_freq_on_fd(int nl_fd, uint16_t fam_id, uint32_t ifidx,
                                          uint32_t seq, int timeout_ms, int32_t *out_freq_mhz)
{
    if (out_freq_mhz) *out_freq_mhz = 0;
    if (nl_fd < 0 || fam_id == 0u || ifidx == 0u || !out_freq_mhz) return -EINVAL;
    struct {
        struct nlmsghdr   nlh;
        struct genlmsghdr gnlh;
        struct nlattr     nla;
        uint32_t          ifindex;
    } if_req;
    memset(&if_req, 0, sizeof(if_req));
    if_req.nlh.nlmsg_len   = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN + NLA_HDRLEN + 4);
    if_req.nlh.nlmsg_type  = fam_id;
    if_req.nlh.nlmsg_flags = NLM_F_REQUEST;
    if_req.nlh.nlmsg_seq   = seq;
    if_req.gnlh.cmd        = NL80211_CMD_GET_INTERFACE;
    if_req.gnlh.version    = 1u;
    if_req.nla.nla_len     = NLA_HDRLEN + 4;
    if_req.nla.nla_type    = NL80211_ATTR_IFINDEX;
    if_req.ifindex         = ifidx;

    int src = nl_send_retry(nl_fd, &if_req, if_req.nlh.nlmsg_len);
    if (src != 0) return src;

    uint32_t tmo = (timeout_ms > 0) ? (uint32_t)timeout_ms : 150u;
    uint64_t deadline = nl_mono_ms() + (uint64_t)tmo;
    int32_t freq = 0;
    for (int loops = 0; loops < 32; ++loops) {
        uint8_t *rx = NULL;
        size_t rlen = 0u;
        int rc = nl_recv_alloc_deadline(nl_fd, deadline, &rx, &rlen);
        if (rc != 0) break;
        int prc = dijun_nlp_parse_nl80211_iface_msg_seq(rx, rlen, seq, &freq);
        free(rx);
        if (prc < 0) return prc;
        if (prc > 0) {
            *out_freq_mhz = freq;
            return (freq >= 2400 && freq <= 7125) ? 0 : -ENOENT;
        }
    }
    *out_freq_mhz = freq;
    return (freq >= 2400 && freq <= 7125) ? 0 : -ETIMEDOUT;
}

static uint32_t harvest_nl80211_station_on_fd_freq(int snl, uint16_t fam_id, uint32_t ifidx,
                                                   uint32_t seq, int timeout_ms,
                                                   int32_t iface_freq_mhz,
                                                   DijunNlpWifiAp *aps,
                                                   uint32_t cur_cnt, uint32_t max_aps)
{
    if (snl < 0 || fam_id == 0u || !aps || cur_cnt >= max_aps) return cur_cnt;
    struct {
        struct nlmsghdr   nlh;
        struct genlmsghdr gnlh;
        struct nlattr     nla;
        uint32_t          ifindex;
    } sta_req;
    memset(&sta_req, 0, sizeof(sta_req));
    sta_req.nlh.nlmsg_len   = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN + NLA_HDRLEN + 4);
    sta_req.nlh.nlmsg_type  = fam_id;
    sta_req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    sta_req.nlh.nlmsg_seq   = seq;
    sta_req.gnlh.cmd        = NL80211_CMD_GET_STATION;
    sta_req.gnlh.version    = 1u;
    sta_req.nla.nla_len     = NLA_HDRLEN + 4;
    sta_req.nla.nla_type    = NL80211_ATTR_IFINDEX;
    sta_req.ifindex         = ifidx;

    if (nl_send_retry(snl, &sta_req, sta_req.nlh.nlmsg_len) != 0) {
        return cur_cnt;
    }
    uint32_t tmo = (timeout_ms > 0) ? (uint32_t)timeout_ms : 150u;
    uint64_t deadline = nl_mono_ms() + (uint64_t)tmo;
    int sdone = 0;
    for (int sloops = 0; !sdone && sloops < 64 && cur_cnt < max_aps; ++sloops) {
        uint8_t *rx = NULL;
        size_t rlen = 0u;
        int rc = nl_recv_alloc_deadline(snl, deadline, &rx, &rlen);
        if (rc != 0) break;
        sdone = dijun_nlp_parse_nl80211_station_msg_with_freq_seq(rx, rlen, seq, iface_freq_mhz,
                                                                  aps, &cur_cnt, max_aps);
        free(rx);
    }
    return cur_cnt;
}

static uint32_t harvest_nl80211_station_on_fd(int snl, uint16_t fam_id, uint32_t ifidx,
                                              int timeout_ms, DijunNlpWifiAp *aps,
                                              uint32_t cur_cnt, uint32_t max_aps)
{
    return harvest_nl80211_station_on_fd_freq(snl, fam_id, ifidx, 3u, timeout_ms, 0,
                                              aps, cur_cnt, max_aps);
}

static int parse_nl80211_scan_event_msg(const uint8_t *buf, size_t len, uint16_t fam_id)
{
    if (!buf || len < sizeof(struct nlmsghdr)) return 0;
    size_t off = 0u;
    while (off + sizeof(struct nlmsghdr) <= len) {
        struct nlmsghdr nlh;
        memcpy(&nlh, buf + off, sizeof(nlh));
        if (nlh.nlmsg_len < sizeof(struct nlmsghdr) || (size_t)nlh.nlmsg_len > len - off) break;
        size_t step = nl_align4_sz((size_t)nlh.nlmsg_len);
        if ((fam_id == 0u || nlh.nlmsg_type == fam_id) &&
            nlh.nlmsg_len >= (uint32_t)NLMSG_LENGTH(GENL_HDRLEN)) {
            struct genlmsghdr gh;
            memcpy(&gh, buf + off + NLMSG_HDRLEN, sizeof(gh));
            if (gh.cmd == NL80211_CMD_NEW_SCAN_RESULTS) return 1;
            if (gh.cmd == NL80211_CMD_SCAN_ABORTED) return -ECANCELED;
        }
        if (step == 0u || step > len - off) break;
        off += step;
    }
    return 0;
}

static int parse_nlmsg_ack_for_seq(const uint8_t *buf, size_t len, uint32_t expected_seq,
                                   int *out_got_ack, int *out_err)
{
    if (out_got_ack) *out_got_ack = 0;
    if (out_err) *out_err = 0;
    if (!buf || len < sizeof(struct nlmsghdr)) return 0;
    size_t off = 0u;
    while (off + sizeof(struct nlmsghdr) <= len) {
        struct nlmsghdr nlh;
        memcpy(&nlh, buf + off, sizeof(nlh));
        if (nlh.nlmsg_len < sizeof(struct nlmsghdr) || (size_t)nlh.nlmsg_len > len - off) break;
        size_t step = nl_align4_sz((size_t)nlh.nlmsg_len);
        if (nlh.nlmsg_seq == expected_seq && nlh.nlmsg_type == NLMSG_ERROR &&
            nlh.nlmsg_len >= (uint32_t)NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
            struct nlmsgerr ne;
            memcpy(&ne, buf + off + NLMSG_HDRLEN, sizeof(ne));
            if (out_got_ack) *out_got_ack = 1;
            if (out_err) *out_err = (ne.error <= 0) ? ne.error : -EPROTO;
            return 1;
        }
        if (step == 0u || step > len - off) break;
        off += step;
    }
    return 0;
}

static void wait_scan_event_bounded(int nl_fd, uint16_t fam_id, uint32_t wait_ms,
                                    DijunNlpCancelFn cancel_fn, void *cancel_user)
{
    if (nl_fd < 0 || wait_ms == 0u) return;
    if (wait_ms > 2500u) wait_ms = 2500u;
    uint64_t deadline = nl_mono_ms() + (uint64_t)wait_ms;
    for (;;) {
        if (cancel_fn && cancel_fn(cancel_user)) break;
        uint64_t now = nl_mono_ms();
        if (now >= deadline) break;
        uint64_t rem = deadline - now;
        uint64_t slice_deadline = now + (rem > 50ULL ? 50ULL : rem);
        int prc = nl_poll_wait(nl_fd, slice_deadline);
        if (prc < 0) break;
        if (prc == 0) continue;
        uint8_t *rx = NULL;
        size_t rlen = 0u;
        int rrc = dijun_nlp_nl_recv_alloc(nl_fd, DIJUN_NLP_NL_MIN_CAP, DIJUN_NLP_NL_MAX_CAP,
                                          &rx, &rlen);
        if (rrc == 0 && rx) {
            int ev = parse_nl80211_scan_event_msg(rx, rlen, fam_id);
            free(rx);
            if (ev != 0) break;
        } else if (rrc != -EAGAIN && rrc != -EWOULDBLOCK && rrc != -EPERM) {
            break;
        }
    }
}

static int trigger_nl80211_scan_on_fd(int nl_fd, uint16_t fam_id, uint32_t ifidx,
                                      uint32_t seq_trig, int timeout_ms, uint32_t wait_ms,
                                      DijunNlpCancelFn cancel_fn, void *cancel_user)
{
    if (nl_fd < 0 || fam_id == 0u || ifidx == 0u) return -EINVAL;
    if (cancel_fn && cancel_fn(cancel_user)) return -ECANCELED;

    /* NL80211_CMD_TRIGGER_SCAN with single wildcard empty SSID inside NL80211_ATTR_SCAN_SSIDS */
    struct {
        struct nlmsghdr   nlh;
        struct genlmsghdr gnlh;
        struct nlattr     nla_if;
        uint32_t          ifindex;
        struct nlattr     nla_ssids;
        struct nlattr     nla_wild;
    } trig_req;
    memset(&trig_req, 0, sizeof(trig_req));
    trig_req.nlh.nlmsg_len      = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN + (NLA_HDRLEN + 4) +
                                                         (NLA_HDRLEN + NLA_HDRLEN));
    trig_req.nlh.nlmsg_type     = fam_id;
    trig_req.nlh.nlmsg_flags    = NLM_F_REQUEST | NLM_F_ACK;
    trig_req.nlh.nlmsg_seq      = seq_trig;
    trig_req.gnlh.cmd           = NL80211_CMD_TRIGGER_SCAN;
    trig_req.gnlh.version       = 1u;
    trig_req.nla_if.nla_len     = NLA_HDRLEN + 4;
    trig_req.nla_if.nla_type    = NL80211_ATTR_IFINDEX;
    trig_req.ifindex            = ifidx;
    trig_req.nla_ssids.nla_len  = NLA_HDRLEN + NLA_HDRLEN;
    trig_req.nla_ssids.nla_type = NL80211_ATTR_SCAN_SSIDS | NLA_F_NESTED;
    trig_req.nla_wild.nla_len   = NLA_HDRLEN; /* 0-byte wildcard SSID */
    trig_req.nla_wild.nla_type  = 0u;

    int src = nl_send_retry(nl_fd, &trig_req, trig_req.nlh.nlmsg_len);
    if (src != 0) return src;

    uint32_t ack_tmo = (timeout_ms > 0) ? (uint32_t)timeout_ms : 150u;
    uint64_t ack_deadline = nl_mono_ms() + (uint64_t)ack_tmo;
    int got_ack = 0;
    int ack_err = -ETIMEDOUT;
    int saw_event_early = 0;
    for (int loops = 0; !got_ack && loops < 32; ++loops) {
        if (cancel_fn && cancel_fn(cancel_user)) return -ECANCELED;
        uint8_t *rx = NULL;
        size_t rlen = 0u;
        int rc = nl_recv_alloc_deadline(nl_fd, ack_deadline, &rx, &rlen);
        if (rc != 0) {
            ack_err = rc;
            break;
        }
        int ev = parse_nl80211_scan_event_msg(rx, rlen, fam_id);
        if (ev != 0) saw_event_early = 1;
        (void)parse_nlmsg_ack_for_seq(rx, rlen, seq_trig, &got_ack, &ack_err);
        free(rx);
    }
    if (!got_ack) return ack_err;
    if (ack_err == -EBUSY) {
        /* Driver already scanning: do NOT retry TRIGGER_SCAN; wait briefly to harvest in-flight results. */
        uint32_t busy_wait = (wait_ms > 300u) ? 300u : wait_ms;
        if (!saw_event_early && busy_wait > 0u) {
            wait_scan_event_bounded(nl_fd, fam_id, busy_wait, cancel_fn, cancel_user);
        }
        return -EBUSY;
    }
    if (ack_err != 0) {
        /* EPERM / EACCES / ENETDOWN / etc.: immediate zero-block graceful fallback */
        return ack_err;
    }
    if (!saw_event_early && wait_ms > 0u) {
        wait_scan_event_bounded(nl_fd, fam_id, wait_ms, cancel_fn, cancel_user);
    }
    return 0;
}

static uint32_t run_nl80211_get_scan_on_fd(int nl_fd, uint16_t fam_id, uint32_t ifidx,
                                           uint32_t seq, int timeout_ms,
                                           DijunNlpWifiAp *aps, uint32_t cur_cnt,
                                           uint32_t max_aps, int *out_scan_done)
{
    if (out_scan_done) *out_scan_done = 0;
    if (nl_fd < 0 || fam_id == 0u || ifidx == 0u || !aps || cur_cnt >= max_aps) return cur_cnt;
    struct {
        struct nlmsghdr   nlh;
        struct genlmsghdr gnlh;
        struct nlattr     nla;
        uint32_t          ifindex;
    } scan_req;
    memset(&scan_req, 0, sizeof(scan_req));
    scan_req.nlh.nlmsg_len   = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN + NLA_HDRLEN + 4);
    scan_req.nlh.nlmsg_type  = fam_id;
    scan_req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    scan_req.nlh.nlmsg_seq   = seq;
    scan_req.gnlh.cmd        = NL80211_CMD_GET_SCAN;
    scan_req.gnlh.version    = 1u;
    scan_req.nla.nla_len     = NLA_HDRLEN + 4;
    scan_req.nla.nla_type    = NL80211_ATTR_IFINDEX;
    scan_req.ifindex         = ifidx;

    if (nl_send_retry(nl_fd, &scan_req, scan_req.nlh.nlmsg_len) != 0) {
        return cur_cnt;
    }

    uint32_t tmo = (timeout_ms > 0) ? (uint32_t)timeout_ms : 150u;
    uint64_t scan_deadline = nl_mono_ms() + (uint64_t)tmo;
    int done = 0;
    for (int loops = 0; !done && loops < 256 && cur_cnt < max_aps; ++loops) {
        uint8_t *rx = NULL;
        size_t rlen = 0u;
        int rc = nl_recv_alloc_deadline(nl_fd, scan_deadline, &rx, &rlen);
        if (rc != 0) break;
        int prc = dijun_nlp_parse_nl80211_scan_msg_seq(rx, rlen, seq, aps, &cur_cnt, max_aps);
        free(rx);
        if (prc < 0) break;
        if (prc > 0) done = 1;
    }
    if (out_scan_done) *out_scan_done = done;
    return cur_cnt;
}

uint32_t dijun_nlp_harvest_nl80211_multiap_on_fd(int nl_fd, uint32_t ifidx, int timeout_ms,
                                                 int allow_active_scan, uint32_t active_wait_ms,
                                                 DijunNlpCancelFn cancel_fn, void *cancel_user,
                                                 DijunNlpWifiAp *aps, uint32_t cur_cnt,
                                                 uint32_t max_aps,
                                                 uint16_t *out_fam_id, int *out_scan_done,
                                                 int *out_active_scan_rc)
{
    if (out_fam_id) *out_fam_id = 0u;
    if (out_scan_done) *out_scan_done = 0;
    /* Sentinel 1 means active scan was NOT attempted; <=0 means attempted (0=ok, <0=errno). */
    if (out_active_scan_rc) *out_active_scan_rc = 1;
    if (nl_fd < 0 || ifidx == 0u || !aps || cur_cnt >= max_aps) return cur_cnt;

    struct {
        struct nlmsghdr   nlh;
        struct genlmsghdr gnlh;
        struct nlattr     nla;
        char              fam[12];
    } fam_req;
    memset(&fam_req, 0, sizeof(fam_req));
    fam_req.nlh.nlmsg_len   = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN + NLA_HDRLEN + 8);
    fam_req.nlh.nlmsg_type  = GENL_ID_CTRL;
    fam_req.nlh.nlmsg_flags = NLM_F_REQUEST;
    fam_req.nlh.nlmsg_seq   = 1u;
    fam_req.gnlh.cmd        = CTRL_CMD_GETFAMILY;
    fam_req.gnlh.version    = 1u;
    fam_req.nla.nla_len     = NLA_HDRLEN + 8;
    fam_req.nla.nla_type    = CTRL_ATTR_FAMILY_NAME;
    memcpy(fam_req.fam, "nl80211", 8);

    if (nl_send_retry(nl_fd, &fam_req, fam_req.nlh.nlmsg_len) != 0) {
        return cur_cnt;
    }

    uint32_t tmo = (timeout_ms > 0) ? (uint32_t)timeout_ms : 150u;
    uint64_t fam_deadline = nl_mono_ms() + (uint64_t)tmo;
    uint16_t fam_id = 0u;
    uint32_t scan_mcast_id = 0u;
    int fam_multi = 0;
    for (int f = 0; f < 64; ++f) {
        uint8_t *rx = NULL;
        size_t rlen = 0u;
        int rc = nl_recv_alloc_deadline(nl_fd, fam_deadline, &rx, &rlen);
        if (rc != 0) break;
        int is_multi = 0, saw_end = 0;
        int prc = dijun_nlp_parse_genl_getfamily_msg_ex(rx, rlen, 1u, &fam_id,
                                                       &is_multi, &saw_end, &scan_mcast_id);
        free(rx);
        if (prc < 0) {
            fam_id = 0u;
            break;
        }
        if (is_multi) fam_multi = 1;
        if (saw_end) break;
        if (prc > 0 && !fam_multi && fam_id != 0u) break;
        if (prc > 0 && !fam_multi && fam_id == 0u) break;
    }
    if (out_fam_id) *out_fam_id = fam_id;
    if (fam_id == 0u) return cur_cnt;

    uint32_t start_cnt = cur_cnt;
    int done = 0;
    cur_cnt = run_nl80211_get_scan_on_fd(nl_fd, fam_id, ifidx, 2u, timeout_ms,
                                         aps, cur_cnt, max_aps, &done);

    /* S2 controlled on-demand multi-AP scan: only when caller policy permits AND <=1 AP cached */
    if (allow_active_scan && done && (cur_cnt - start_cnt) <= 1u && cur_cnt < max_aps) {
        if (scan_mcast_id != 0u) {
            (void)setsockopt(nl_fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
                             &scan_mcast_id, (socklen_t)sizeof(scan_mcast_id));
        }
        uint32_t wms = (active_wait_ms >= 100u && active_wait_ms <= 2500u)
                           ? active_wait_ms
                           : DIJUN_NLP_ACTIVE_SCAN_WAIT_MS;
        int trc = trigger_nl80211_scan_on_fd(nl_fd, fam_id, ifidx, 5u, timeout_ms, wms,
                                             cancel_fn, cancel_user);
        /* R2-4: drop multicast scan group before seq=6 GET_SCAN so unsolicited kernel events
         * cannot steal loop iterations from the dump reader. */
        if (scan_mcast_id != 0u) {
            (void)setsockopt(nl_fd, SOL_NETLINK, NETLINK_DROP_MEMBERSHIP,
                             &scan_mcast_id, (socklen_t)sizeof(scan_mcast_id));
        }
        if (out_active_scan_rc) *out_active_scan_rc = trc;
        if (trc == 0 || trc == -EBUSY) {
            int done2 = 0;
            cur_cnt = run_nl80211_get_scan_on_fd(nl_fd, fam_id, ifidx, 6u, timeout_ms,
                                                 aps, cur_cnt, max_aps, &done2);
            if (done2) done = 1;
        }
    }

    if (out_scan_done) *out_scan_done = done;

    /* R2-3: Fallback to GET_STATION when GET_SCAN returned 0 APs; fill real 2.4/5/6GHz freq ONLY
     * onto associated GET_STATION entries via GET_INTERFACE (never guess unrelated GET_SCAN BSSes). */
    uint32_t sta_start = cur_cnt;
    if (done && cur_cnt == start_cnt && cur_cnt < max_aps) {
        cur_cnt = harvest_nl80211_station_on_fd_freq(nl_fd, fam_id, ifidx, 3u, timeout_ms, 0,
                                                     aps, cur_cnt, max_aps);
    }

    if (cur_cnt > sta_start && done) {
        int32_t iface_freq = 0;
        if (query_nl80211_iface_freq_on_fd(nl_fd, fam_id, ifidx, 4u, timeout_ms, &iface_freq) == 0 &&
            iface_freq >= 2400 && iface_freq <= 7125) {
            for (uint32_t i = sta_start; i < cur_cnt; ++i) {
                if (aps[i].freq_mhz == 0) {
                    aps[i].freq_mhz = iface_freq;
                }
            }
        }
    }
    return cur_cnt;
}

/* Legacy read-only entry point preserved for strict backward compatibility with R3 tests. */
uint32_t dijun_nlp_harvest_nl80211_on_fd(int nl_fd, uint32_t ifidx, int timeout_ms,
                                         DijunNlpWifiAp *aps, uint32_t cur_cnt,
                                         uint32_t max_aps,
                                         uint16_t *out_fam_id, int *out_scan_done)
{
    if (out_fam_id) *out_fam_id = 0u;
    if (out_scan_done) *out_scan_done = 0;
    if (nl_fd < 0 || ifidx == 0u || !aps || cur_cnt >= max_aps) return cur_cnt;

    struct {
        struct nlmsghdr   nlh;
        struct genlmsghdr gnlh;
        struct nlattr     nla;
        char              fam[12];
    } fam_req;
    memset(&fam_req, 0, sizeof(fam_req));
    fam_req.nlh.nlmsg_len   = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN + NLA_HDRLEN + 8);
    fam_req.nlh.nlmsg_type  = GENL_ID_CTRL;
    fam_req.nlh.nlmsg_flags = NLM_F_REQUEST;
    fam_req.nlh.nlmsg_seq   = 1u;
    fam_req.gnlh.cmd        = CTRL_CMD_GETFAMILY;
    fam_req.gnlh.version    = 1u;
    fam_req.nla.nla_len     = NLA_HDRLEN + 8;
    fam_req.nla.nla_type    = CTRL_ATTR_FAMILY_NAME;
    memcpy(fam_req.fam, "nl80211", 8);

    if (nl_send_retry(nl_fd, &fam_req, fam_req.nlh.nlmsg_len) != 0) {
        return cur_cnt;
    }

    uint32_t tmo = (timeout_ms > 0) ? (uint32_t)timeout_ms : 150u;
    uint64_t fam_deadline = nl_mono_ms() + (uint64_t)tmo;
    uint16_t fam_id = 0u;
    int fam_multi = 0;
    for (int f = 0; f < 64; ++f) {
        uint8_t *rx = NULL;
        size_t rlen = 0u;
        int rc = nl_recv_alloc_deadline(nl_fd, fam_deadline, &rx, &rlen);
        if (rc != 0) break;
        int is_multi = 0, saw_end = 0;
        int prc = dijun_nlp_parse_genl_getfamily_msg(rx, rlen, 1u, &fam_id, &is_multi, &saw_end);
        free(rx);
        if (prc < 0) {
            fam_id = 0u;
            break;
        }
        if (is_multi) fam_multi = 1;
        if (saw_end) break;
        if (prc > 0 && !fam_multi && fam_id != 0u) break;
        if (prc > 0 && !fam_multi && fam_id == 0u) break;
    }
    if (out_fam_id) *out_fam_id = fam_id;
    if (fam_id == 0u) {
        return cur_cnt;
    }

    uint32_t start_cnt = cur_cnt;
    int done = 0;
    cur_cnt = run_nl80211_get_scan_on_fd(nl_fd, fam_id, ifidx, 2u, timeout_ms,
                                         aps, cur_cnt, max_aps, &done);
    if (out_scan_done) *out_scan_done = done;

    if (done && cur_cnt == start_cnt && cur_cnt < max_aps) {
        cur_cnt = harvest_nl80211_station_on_fd(nl_fd, fam_id, ifidx, timeout_ms,
                                                aps, cur_cnt, max_aps);
    }
    return cur_cnt;
}

void dijun_nlp_set_active_scan_context(DijunNlpResolver *res, int active_loc_req,
                                       int screen_on_override)
{
    if (!res) return;
    res->active_location_request = active_loc_req ? 1 : 0;
    if (screen_on_override < 0) {
        res->screen_on_override = -1;
    } else {
        res->screen_on_override = screen_on_override ? 1 : 0;
    }
}

int dijun_nlp_probe_screen_on(const DijunNlpResolver *res)
{
    if (!res) return 0;
    if (res->screen_on_override >= 0) {
        return res->screen_on_override ? 1 : 0;
    }
    char buf[64];
    /* R2-5: If an explicit non-default backlight_path is configured, probe ONLY that path
     * and Fail-Closed (0) if unreadable rather than falling through to host sysfs nodes. */
    if (res->cfg.backlight_path[0] &&
        strcmp(res->cfg.backlight_path, DIJUN_NLP_BACKLIGHT_DEFAULT_PATH) != 0) {
        int n = read_small_file(res->cfg.backlight_path, buf, sizeof(buf));
        if (n <= 0) return 0;
        char *end = NULL;
        errno = 0;
        long val = strtol(buf, &end, 10);
        return (errno == 0 && end != buf && val > 0L) ? 1 : 0;
    }
    const char *cands[3] = {
        DIJUN_NLP_BACKLIGHT_DEFAULT_PATH,
        "/sys/class/backlight/backlight/brightness",
        "/sys/class/leds/lcd-backlight/brightness"
    };
    for (int i = 0; i < 3; ++i) {
        int n = read_small_file(cands[i], buf, sizeof(buf));
        if (n <= 0) continue;
        char *end = NULL;
        errno = 0;
        long val = strtol(buf, &end, 10);
        if (errno == 0 && end != buf) {
            return (val > 0L) ? 1 : 0;
        }
    }
    /* Fail-Closed when backlight sysfs is unreadable: never risk waking #10B deep sleep */
    return 0;
}

int dijun_nlp_should_trigger_active_scan(const DijunNlpResolver *res,
                                         uint32_t cached_ap_cnt,
                                         uint64_t now_mono_ms)
{
    if (!res || !res->cfg.enabled || !res->cfg.active_scan_enabled) return 0;
    if (res->cfg.offline_privacy_mode) return 0;
    if (!res->active_location_request) return 0;
    if (cached_ap_cnt > 1u) return 0;
    if (res->cancel_fn && res->cancel_fn(res->cancel_user)) return 0;
    if (!dijun_nlp_probe_screen_on(res)) return 0;
    uint32_t cd = (res->cfg.active_scan_cooldown_ms >= DIJUN_NLP_ACTIVE_SCAN_MIN_MS)
                      ? res->cfg.active_scan_cooldown_ms
                      : DIJUN_NLP_ACTIVE_SCAN_MIN_MS;
    if (res->last_active_scan_mono_ms != 0ULL) {
        if (now_mono_ms < res->last_active_scan_mono_ms ||
            (now_mono_ms - res->last_active_scan_mono_ms) < (uint64_t)cd) {
            return 0;
        }
    }
    return 1;
}

static void bump_nl_rcvbuf(int fd, int want_bytes)
{
    int cur = 0;
    socklen_t slen = (socklen_t)sizeof(cur);
    if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &cur, &slen) == 0 && cur >= want_bytes) {
        return;
    }
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &want_bytes, (socklen_t)sizeof(want_bytes));
}

/* Multi-AP nl80211 harvester: read-only GET_SCAN + optional throttled TRIGGER_SCAN +
 * GET_STATION fallback with real 2.4/5/6GHz GET_INTERFACE frequency (zero hardcoded 2412). */
static uint32_t probe_wireless_ifindex(void)
{
    char ifbuf[32] = {0};
    if (read_small_file("/sys/class/net/wlan0/ifindex", ifbuf, sizeof(ifbuf)) > 0) {
        uint32_t ifidx = (uint32_t)strtoul(ifbuf, NULL, 10);
        if (ifidx > 0u) return ifidx;
    }
    DIR *nd = opendir("/sys/class/net");
    if (!nd) return 0u;
    uint32_t found = 0u;
    struct dirent *de = NULL;
    while ((de = readdir(nd)) != NULL) {
        const char *name = de->d_name;
        if (!name[0] || name[0] == '.' || strlen(name) > 32u) continue;
        char probe_p[128];
        struct stat st;
        int is_wifi = (strncmp(name, "wlan", 4u) == 0);
        if (!is_wifi) {
            snprintf(probe_p, sizeof(probe_p), "/sys/class/net/%s/wireless", name);
            if (stat(probe_p, &st) == 0 && S_ISDIR(st.st_mode)) {
                is_wifi = 1;
            }
        }
        if (!is_wifi) {
            snprintf(probe_p, sizeof(probe_p), "/sys/class/net/%s/phy80211", name);
            if (stat(probe_p, &st) == 0) {
                is_wifi = 1;
            }
        }
        if (!is_wifi) continue;
        snprintf(probe_p, sizeof(probe_p), "/sys/class/net/%s/ifindex", name);
        memset(ifbuf, 0, sizeof(ifbuf));
        if (read_small_file(probe_p, ifbuf, sizeof(ifbuf)) > 0) {
            uint32_t ifidx = (uint32_t)strtoul(ifbuf, NULL, 10);
            if (ifidx > 0u) {
                found = ifidx;
                break;
            }
        }
    }
    closedir(nd);
    return found;
}

void dijun_nlp_set_active_scan_mirror(DijunNlpResolver *res,
                                      DijunNlpActiveScanMirrorFn fn, void *user)
{
    if (!res) return;
    res->active_scan_mirror_fn = fn;
    res->active_scan_mirror_user = user;
}

static uint32_t harvest_nl80211_scan_aps(DijunNlpResolver *res, int allow_active_scan,
                                         uint64_t now_mono_ms, int64_t now_utc_ms,
                                         DijunNlpWifiAp *aps, uint32_t cur_cnt, uint32_t max_aps)
{
    if (!aps || cur_cnt >= max_aps) return cur_cnt;
    const char *dis = getenv("DIJUN_NLP_DISABLE_NL80211");
    if (dis && dis[0] == '1') return cur_cnt;

    uint32_t ifidx = probe_wireless_ifindex();
    if (ifidx == 0u) return cur_cnt;

    int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (nl < 0) return cur_cnt;
    bump_nl_rcvbuf(nl, 262144);

    struct sockaddr_nl local_nl;
    memset(&local_nl, 0, sizeof(local_nl));
    local_nl.nl_family = AF_NETLINK;
    if (bind(nl, (const struct sockaddr *)&local_nl, sizeof(local_nl)) != 0) {
        close(nl);
        return cur_cnt;
    }

    uint32_t start_cnt = cur_cnt;
    uint16_t fam_id = 0u;
    int scan_done = 0;
    int act_rc = 1;
    int do_active = 0;
    if (allow_active_scan && res &&
        dijun_nlp_should_trigger_active_scan(res, 0u, now_mono_ms)) {
        do_active = 1;
    }
    uint32_t wait_ms = (res && res->cfg.active_scan_wait_ms >= 100u &&
                        res->cfg.active_scan_wait_ms <= 2500u)
                           ? res->cfg.active_scan_wait_ms
                           : DIJUN_NLP_ACTIVE_SCAN_WAIT_MS;
    cur_cnt = dijun_nlp_harvest_nl80211_multiap_on_fd(
        nl, ifidx, 150, do_active, wait_ms,
        res ? res->cancel_fn : NULL, res ? res->cancel_user : NULL,
        aps, cur_cnt, max_aps, &fam_id, &scan_done, &act_rc);
    if (do_active && res && act_rc <= 0) {
        res->last_active_scan_mono_ms = (now_mono_ms > 0ULL) ? now_mono_ms : nl_mono_ms();
        if (res->last_active_scan_mono_ms == 0ULL) res->last_active_scan_mono_ms = 1ULL;
        res->active_scan_triggered++;
        res->last_active_scan_rc = act_rc;
        if (cur_cnt > start_cnt && !res->cfg.offline_privacy_mode &&
            res->active_scan_mirror_fn && res->cfg.wifi_scan_path[0] != '\0') {
            res->active_scan_mirror_fn(res->cfg.wifi_scan_path,
                                       aps + start_cnt, cur_cnt - start_cnt,
                                       act_rc, now_utc_ms, res->active_scan_mirror_user);
        }
    }

    /* If GET_SCAN did not finish cleanly and yielded 0 APs, open a fresh non-blocking
     * netlink socket for GET_STATION + GET_INTERFACE to avoid stale seq=2 frames. */
    if (fam_id != 0u && !scan_done && cur_cnt == start_cnt && cur_cnt < max_aps) {
        int fnl = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_GENERIC);
        if (fnl >= 0) {
            bump_nl_rcvbuf(fnl, 262144);
            struct sockaddr_nl fsa;
            memset(&fsa, 0, sizeof(fsa));
            fsa.nl_family = AF_NETLINK;
            if (bind(fnl, (const struct sockaddr *)&fsa, sizeof(fsa)) == 0) {
                int32_t iface_freq = 0;
                (void)query_nl80211_iface_freq_on_fd(fnl, fam_id, ifidx, 4u, 150, &iface_freq);
                cur_cnt = harvest_nl80211_station_on_fd_freq(fnl, fam_id, ifidx, 3u, 150,
                                                             iface_freq, aps, cur_cnt, max_aps);
            }
            close(fnl);
        }
    }
    close(nl);
    return cur_cnt;
}

static uint32_t read_wifi_aps_ex(DijunNlpResolver *res, uint64_t now_mono_ms,
                                 int64_t now_utc_ms, int allow_active_scan,
                                 DijunNlpWifiAp *aps, uint32_t max_aps)
{
    uint32_t cnt = harvest_nl80211_scan_aps(res, allow_active_scan, now_mono_ms, now_utc_ms,
                                            aps, 0u, max_aps);
    const char *candidates[2] = {
        res->cfg.wifi_scan_path,
        (strcmp(res->cfg.wifi_scan_path, "/data/vendor/gnss/wifi_scan.txt") == 0)
            ? "/data/dijun-sidecar/data_vendor/gnss/wifi_scan.txt"
            : NULL
    };
    char buf[4096];
    for (int ci = 0; ci < 2 && cnt < max_aps; ++ci) {
        if (!candidates[ci] || !candidates[ci][0]) continue;
        int trunc = 0;
        int nread = read_small_file_ex(candidates[ci], buf, sizeof(buf), &trunc);
        if (nread <= 0) continue;
        char *p = buf;
        if (nread >= 3 &&
            (unsigned char)p[0] == 0xEFu &&
            (unsigned char)p[1] == 0xBBu &&
            (unsigned char)p[2] == 0xBFu) {
            p += 3;
        }
        while (*p && cnt < max_aps) {
            char *eol = strchr(p, '\n');
            if (eol) {
                *eol++ = '\0';
            } else if (trunc) {
                break; /* discard partial truncated final line */
            }
            while (*p && is_conf_hws(*p)) p++;
            if (*p != '\0' && *p != '#' && *p != ';') {
                char *cmt = p;
                while (*cmt && *cmt != '#' && *cmt != ';' && *cmt != '\r') cmt++;
                *cmt = '\0';
                char raw_mac[32] = {0};
                int rssi = -65;
                int freq = 0;
                int parsed_ap = (strchr(p, ',') != NULL)
                                    ? sscanf(p, " %31[^,\t ] , %d , %d", raw_mac, &rssi, &freq)
                                    : sscanf(p, " %31s %d %d", raw_mac, &rssi, &freq);
                if (parsed_ap >= 1) {
                    char norm[20];
                    if (normalize_mac(raw_mac, norm) == 0) {
                        uint64_t h = dijun_nlp_fnv1a64(norm, strlen(norm));
                        bool dup = false;
                        for (uint32_t k = 0; k < cnt; ++k) {
                            if (aps[k].bssid_hash == h) { dup = true; break; }
                        }
                        if (!dup) {
                            copy_str(aps[cnt].bssid, sizeof(aps[cnt].bssid), norm);
                            aps[cnt].bssid_hash = h;
                            aps[cnt].rssi_dbm   = (rssi < -110 || rssi > -10) ? -65 : rssi;
                            aps[cnt].freq_mhz   = (freq >= 2400 && freq <= 7125) ? freq : 0;
                            cnt++;
                        }
                    }
                }
            }
            if (!eol) break;
            p = eol;
        }
    }
    return cnt;
}

static uint32_t read_wifi_aps(DijunNlpResolver *res, DijunNlpWifiAp *aps, uint32_t max_aps)
{
    return read_wifi_aps_ex(res, 0ULL, 0LL, 0, aps, max_aps);
}

static int parse_strict_i64(const char *s, int64_t *out)
{
    if (!s || !out) return -1;
    while (*s && is_conf_hws(*s)) s++;
    if (*s == '\0') return -1;
    if (*s != '-' && *s != '+' && !isdigit((unsigned char)*s)) return -1;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(s, &end, 10);
    if (errno != 0 || end == s) return -1;
    while (*end && is_conf_hws(*end)) end++;
    if (*end != '\0') return -1;
    *out = (int64_t)v;
    return 0;
}

static void parse_single_cell_line(char *s, DijunNlpCellInfo *cells, uint32_t *io_cnt, uint32_t max_cells)
{
    if (*io_cnt >= max_cells) return;
    while (*s && is_conf_hws(*s)) s++;
    if (*s == '\0' || *s == '#' || *s == ';') return;
    char *cmt = s;
    while (*cmt && *cmt != '#' && *cmt != ';' && *cmt != '\r') cmt++;
    *cmt = '\0';
    while (cmt > s && is_conf_hws(cmt[-1])) *--cmt = '\0';
    if (*s == '\0') return;

    char *tok[8];
    int ntok = 0;
    if (strchr(s, ',') != NULL) {
        char *q = s;
        while (ntok < 8) {
            tok[ntok++] = q;
            char *comma = strchr(q, ',');
            if (!comma) break;
            *comma = '\0';
            q = comma + 1;
        }
    } else {
        char *q = s;
        while (*q && ntok < 8) {
            while (*q && is_conf_hws(*q)) q++;
            if (!*q) break;
            tok[ntok++] = q;
            while (*q && !is_conf_hws(*q)) q++;
            if (*q) *q++ = '\0';
        }
    }
    if (ntok < 4) return;

    int64_t mcc = 0, mnc = 0, lac = 0, cid = 0;
    if (parse_strict_i64(tok[0], &mcc) != 0 ||
        parse_strict_i64(tok[1], &mnc) != 0 ||
        parse_strict_i64(tok[2], &lac) != 0 ||
        parse_strict_i64(tok[3], &cid) != 0) {
        return;
    }
    /* Reject invalid/Android CellInfo::UNAVAILABLE sentinel tuples. */
    if (mcc < 1 || mcc > 999 || mnc < 0 || mnc > 999) return;
    if (lac < -1 || lac > (int64_t)INT32_MAX) return;
    if (cid <= 0 || cid == (int64_t)INT32_MAX || cid == INT64_MAX) return;
    int32_t norm_lac = (lac < 0 || lac == (int64_t)INT32_MAX) ? 0 : (int32_t)lac;

    int32_t dbm = -85;
    uint8_t rat = 0u;
    int64_t v5 = 0, v6 = 0;
    if (ntok >= 6 && parse_strict_i64(tok[5], &v6) == 0 && v6 <= -30 && v6 >= -140) {
        /* Legacy 6-column format: mcc,mnc,lac,cid,pci,rssi */
        dbm = (int32_t)v6;
    } else if (ntok >= 5 && parse_strict_i64(tok[4], &v5) == 0 && v5 <= -30 && v5 >= -140) {
        /* RIL bridge format: mcc,mnc,tac,cid,dbm[,rat[,ts_ns]] */
        dbm = (int32_t)v5;
        if (ntok >= 6 && parse_strict_i64(tok[5], &v6) == 0 && v6 >= 0 && v6 <= 63) {
            rat = (uint8_t)v6;
        }
    }

    char key[64];
    int klen = snprintf(key, sizeof(key), "cell:%d:%d:%d:%lld",
                        (int)mcc, (int)mnc, (int)norm_lac, (long long)cid);
    uint64_t chash = dijun_nlp_fnv1a64(key, (size_t)(klen > 0 ? klen : 0));
    for (uint32_t k = 0u; k < *io_cnt; ++k) {
        if (cells[k].cell_hash == chash) return;
    }

    uint32_t idx = *io_cnt;
    cells[idx].mcc        = (int32_t)mcc;
    cells[idx].mnc        = (int32_t)mnc;
    cells[idx].lac        = norm_lac;
    cells[idx].cid        = cid;
    cells[idx].signal_dbm = dbm;
    cells[idx].cell_hash  = chash;
    cells[idx].rat        = rat;
    *io_cnt = idx + 1u;
}

uint32_t dijun_nlp_parse_cells_text(const char *text, size_t len, int truncated_eof,
                                    DijunNlpCellInfo *cells, uint32_t max_cells)
{
    if (!text || len == 0u || !cells || max_cells == 0u) return 0u;
    size_t start_off = 0u;
    if (len >= 3u &&
        (unsigned char)text[0] == 0xEFu &&
        (unsigned char)text[1] == 0xBBu &&
        (unsigned char)text[2] == 0xBFu) {
        start_off = 3u;
    }
    uint32_t cnt = 0u;
    char line[192];
    size_t llen = 0u;
    int overflow = 0;
    int bad = 0;
    for (size_t i = start_off; i < len && cnt < max_cells; ++i) {
        unsigned char ch = (unsigned char)text[i];
        if (ch == '\n') {
            if (!overflow && !bad && llen > 0u) {
                line[llen] = '\0';
                parse_single_cell_line(line, cells, &cnt, max_cells);
            }
            llen = 0u;
            overflow = 0;
            bad = 0;
        } else if (ch == '\0') {
            bad = 1;
        } else if (!overflow && !bad) {
            if (llen + 1u < sizeof(line)) {
                line[llen++] = (char)ch;
            } else {
                overflow = 1;
            }
        }
    }
    if (!truncated_eof && !overflow && !bad && llen > 0u && cnt < max_cells) {
        line[llen] = '\0';
        parse_single_cell_line(line, cells, &cnt, max_cells);
    }
    return cnt;
}

static uint32_t read_cells(const DijunNlpResolver *res, DijunNlpCellInfo *cells, uint32_t max_cells)
{
    const char *candidates[2] = {
        res->cfg.cell_info_path,
        "/data/dijun-sidecar/data_vendor/gnss/cell_info.txt",
    };
    char buf[2048];
    uint32_t cnt = 0u;
    for (int ci = 0; ci < 2 && cnt == 0u; ++ci) {
        if (!candidates[ci] || !candidates[ci][0]) continue;
        if (ci == 1 && strcmp(candidates[0], candidates[1]) == 0) continue;
        int trunc = 0;
        int n = read_small_file_ex(candidates[ci], buf, sizeof(buf), &trunc);
        if (n <= 0) continue;
        cnt = dijun_nlp_parse_cells_text(buf, (size_t)n, trunc, cells, max_cells);
    }
    return cnt;
}

static int read_baro_isa_altitude_m_ex(const DijunNlpResolver *res, int64_t now_mono_s,
                                       int64_t max_age_s, double *out_alt_m)
{
    if (!res || !out_alt_m) return -1;
    const char *candidates[3] = {
        res->cfg.baro_alt_path,
        "/data/dijun-sidecar/data_vendor/gnss/baro_alt_m.txt",
        "/data/vendor/gnss/baro_alt_m.txt",
    };
    char buf[128];
    for (int i = 0; i < 3; ++i) {
        if (!candidates[i] || !candidates[i][0]) continue;
        if (i > 0 && strcmp(candidates[0], candidates[i]) == 0) continue;
        int bn = read_small_file(candidates[i], buf, sizeof(buf));
        if (bn <= 0) continue;
        const char *p = buf;
        if (bn >= 3 &&
            (unsigned char)p[0] == 0xEFu &&
            (unsigned char)p[1] == 0xBBu &&
            (unsigned char)p[2] == 0xBFu) {
            p += 3;
        }
        while (*p) {
            while (*p && is_conf_hws(*p)) p++;
            if (*p == '#' || *p == ';') {
                const char *nl = strchr(p, '\n');
                if (!nl) break;
                p = nl + 1;
                continue;
            }
            if (*p == '\r' || *p == '\n') {
                p++;
                continue;
            }
            double v1 = 0.0, v2 = 0.0;
            long long ts_s = -1LL;
            int n = sscanf(p, " %lf , %lf , %lld", &v1, &v2, &ts_s);
            if (n >= 2 && v1 >= 200.0 && v1 <= 1200.0 && is_valid_altitude(v2)) {
                if (max_age_s > 0 && now_mono_s > 0) {
                    if (n < 3 || ts_s <= 0LL || now_mono_s < ts_s || (now_mono_s - ts_s) > max_age_s) {
                        break;
                    }
                }
                *out_alt_m = v2;
                return 0;
            }
            if (n == 1 && is_valid_altitude(v1) && max_age_s <= 0) {
                *out_alt_m = v1;
                return 0;
            }
            break;
        }
    }
    return -1;
}

static int read_baro_isa_altitude_m(const DijunNlpResolver *res, double *out_alt_m)
{
    return read_baro_isa_altitude_m_ex(res, 0, 0, out_alt_m);
}

int dijun_nlp_read_baro_altitude_m_fresh(const DijunNlpResolver *res, int64_t now_mono_s,
                                         int64_t max_age_s, double *out_alt_m)
{
    return read_baro_isa_altitude_m_ex(res, now_mono_s, max_age_s, out_alt_m);
}

static void enrich_fix_altitude(const DijunNlpResolver *res, DijunNlpFix *fix)
{
    if (!fix) return;
    if (fix->has_altitude && is_valid_altitude(fix->altitude)) {
        if (fix->vertical_accuracy_m <= 0.0f) {
            fix->vertical_accuracy_m = 15.0f;
        }
        return;
    }
    double baro_alt = 0.0;
    if (read_baro_isa_altitude_m(res, &baro_alt) == 0) {
        fix->altitude            = baro_alt;
        fix->has_altitude        = 1;
        fix->vertical_accuracy_m = 12.0f;
        return;
    }
    fix->altitude            = 0.0;
    fix->has_altitude        = 0;
    fix->vertical_accuracy_m = 50.0f;
}

static void update_trusted_ref(DijunNlpResolver *res, double lat, double lon, int64_t now_utc_ms)
{
    if (!res || !isfinite(lat) || !isfinite(lon)) return;
    if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0) return;
    if (fabs(lat) < 1e-6 && fabs(lon) < 1e-6) return;
    res->has_trusted_ref    = 1;
    res->trusted_ref_lat    = lat;
    res->trusted_ref_lon    = lon;
    res->trusted_ref_utc_ms = now_utc_ms;
}

static void upsert_cache_entry_ex(DijunNlpResolver *res, uint64_t fp_hash,
                                  double lat, double lon, double alt, float acc,
                                  int64_t ts_ms, uint8_t origin)
{
    if (!fp_hash || !is_valid_wgs84(lat, lon, acc)) return;
    double safe_alt = is_valid_altitude(alt) ? alt : 0.0;
    int existing = hash_index_lookup(res, fp_hash);
    if (existing >= 0) {
        DijunNlpCacheEntry *e = &res->cache[existing];
        /* S2 L1 hard shield: NEVER overwrite a genuine HW GNSS entry with an online API entry */
        if (e->origin == DIJUN_NLP_CACHE_ORIGIN_HW_GNSS &&
            origin != DIJUN_NLP_CACHE_ORIGIN_HW_GNSS) {
            return;
        }
        /* Never degrade an accurate entry (<500m) with a coarse entry (>=500m) */
        if (acc >= DIJUN_NLP_COARSE_ACC_M && e->accuracy_m < DIJUN_NLP_COARSE_ACC_M) {
            return;
        }
        e->latitude   = lat;
        e->longitude  = lon;
        e->altitude   = safe_alt;
        e->accuracy_m = acc;
        e->updated_ms = ts_ms;
        e->lru_seq    = ++res->lru_counter;
        e->origin     = origin;
        return;
    }

    uint32_t slot = res->cache_count;
    bool evicted = false;
    if (slot >= DIJUN_NLP_MAX_CACHE) {
        /* Prefer evicting non-HW entries before evicting genuine HW GNSS L1 entries */
        slot = 0u;
        for (uint32_t i = 1u; i < DIJUN_NLP_MAX_CACHE; ++i) {
            int cur_hw = (res->cache[slot].origin == DIJUN_NLP_CACHE_ORIGIN_HW_GNSS) ? 1 : 0;
            int cand_hw = (res->cache[i].origin == DIJUN_NLP_CACHE_ORIGIN_HW_GNSS) ? 1 : 0;
            if (cand_hw < cur_hw) {
                slot = i;
            } else if (cand_hw == cur_hw &&
                       (res->cache[i].updated_ms < res->cache[slot].updated_ms ||
                        (res->cache[i].updated_ms == res->cache[slot].updated_ms &&
                         res->cache[i].lru_seq < res->cache[slot].lru_seq))) {
                slot = i;
            }
        }
        if (res->cache[slot].origin == DIJUN_NLP_CACHE_ORIGIN_HW_GNSS &&
            origin != DIJUN_NLP_CACHE_ORIGIN_HW_GNSS) {
            return; /* Never evict a genuine HW GNSS L1 anchor for an online API cache entry */
        }
        evicted = true;
    } else {
        res->cache_count++;
    }
    res->cache[slot].fp_hash    = fp_hash;
    res->cache[slot].latitude   = lat;
    res->cache[slot].longitude  = lon;
    res->cache[slot].altitude   = safe_alt;
    res->cache[slot].accuracy_m = acc;
    res->cache[slot].updated_ms = ts_ms;
    res->cache[slot].lru_seq    = ++res->lru_counter;
    res->cache[slot].origin     = origin;

    if (evicted) {
        hash_index_rebuild(res);
    } else {
        hash_index_insert(res, fp_hash, slot);
    }
}

int dijun_nlp_hw_may_learn_l1(double lat, double lon, float acc_m)
{
    if (!is_valid_wgs84(lat, lon, acc_m)) return 0;
    if (acc_m <= 0.0f || acc_m > DIJUN_NLP_HW_LEARN_MAX_ACC_M) return 0;
    return 1;
}

int dijun_nlp_hw_may_learn_l1_ex(double lat, double lon, float acc_m,
                                 uint32_t sv_used, float top4_cn0, float avg_cn0)
{
    if (!dijun_nlp_hw_may_learn_l1(lat, lon, acc_m)) return 0;
    if (sv_used < DIJUN_NLP_HW_LEARN_MIN_SV_USED) return 0;
    if (!isfinite(top4_cn0) || top4_cn0 < DIJUN_NLP_HW_LEARN_MIN_TOP4_CN0) return 0;
    if (!isfinite(avg_cn0) || avg_cn0 < DIJUN_NLP_HW_LEARN_MIN_AVG_CN0) return 0;
    return 1;
}

void dijun_nlp_learn_from_hw_fix(DijunNlpResolver *res, double lat, double lon,
                                 double alt, float accuracy_m, int64_t now_utc_ms)
{
    /* R9 hard gate: ONLY clean open-sky HW GNSS fixes with acc <= 10m may learn L1 fingerprints */
    if (!res || !res->cfg.enabled || !dijun_nlp_hw_may_learn_l1(lat, lon, accuracy_m)) {
        return;
    }
    update_trusted_ref(res, lat, lon, now_utc_ms);

    DijunNlpWifiAp aps[DIJUN_NLP_MAX_WIFI_APS];
    DijunNlpCellInfo cells[DIJUN_NLP_MAX_CELLS];
    /* Strictly passive read during HW learning (never trigger active RF scan) */
    uint32_t n_aps   = read_wifi_aps(res, aps, DIJUN_NLP_MAX_WIFI_APS);
    uint32_t n_cells = read_cells(res, cells, DIJUN_NLP_MAX_CELLS);
    if (n_aps == 0u && n_cells == 0u) return;

    float wifi_acc = (accuracy_m < DIJUN_NLP_WIFI_L1_MIN_ACC_M)
                         ? DIJUN_NLP_WIFI_L1_MIN_ACC_M
                         : accuracy_m;
    float cell_acc = 200.0f;
    uint32_t learned = 0u;
    for (uint32_t i = 0; i < n_aps; ++i) {
        if (aps[i].rssi_dbm < DIJUN_NLP_HW_LEARN_MIN_RSSI_DBM || aps[i].rssi_dbm > -15) {
            continue;
        }
        upsert_cache_entry_ex(res, aps[i].bssid_hash, lat, lon, alt, wifi_acc,
                              now_utc_ms, DIJUN_NLP_CACHE_ORIGIN_HW_GNSS);
        learned++;
    }
    for (uint32_t i = 0; i < n_cells; ++i) {
        upsert_cache_entry_ex(res, cells[i].cell_hash, lat, lon, alt, cell_acc,
                              now_utc_ms, DIJUN_NLP_CACHE_ORIGIN_HW_GNSS);
        learned++;
    }
    if (learned > 0u) {
        save_cache_file(res);
    }
}

static int cache_entry_is_expired(const DijunNlpCacheEntry *e, int64_t now_utc_ms)
{
    if (!e) return 1;
    if (e->updated_ms <= 0 || now_utc_ms <= e->updated_ms) return 0;
    int64_t age = now_utc_ms - e->updated_ms;
    if (e->origin == DIJUN_NLP_CACHE_ORIGIN_API) {
        return (age > DIJUN_NLP_API_MEM_CACHE_TTL_MS) ? 1 : 0;
    }
    if (e->accuracy_m >= DIJUN_NLP_COARSE_ACC_M) {
        return (age > DIJUN_NLP_COARSE_TTL_MS) ? 1 : 0;
    }
    return 0;
}

static int resolve_from_cache(DijunNlpResolver *res,
                              const DijunNlpWifiAp *aps, uint32_t n_aps,
                              const DijunNlpCellInfo *cells, uint32_t n_cells,
                              int64_t now_utc_ms,
                              DijunNlpFix *out_fix)
{
    double wsum = 0.0, lat_sum = 0.0, lon_sum = 0.0, alt_sum = 0.0, alt_wsum = 0.0;
    float best_acc = DIJUN_NLP_IP_MIN_ACC_M;
    int has_hw_entry = 0;
    int has_precise_ap = 0;
    uint32_t m_aps = 0u, m_cells = 0u;

    /* Prefer genuine HW GNSS L1 entries over transient in-memory API entries */
    for (uint32_t i = 0; i < n_aps; ++i) {
        int idx = hash_index_lookup(res, aps[i].bssid_hash);
        if (idx >= 0) {
            const DijunNlpCacheEntry *e = &res->cache[idx];
            if (!cache_entry_is_expired(e, now_utc_ms)) {
                if (e->origin == DIJUN_NLP_CACHE_ORIGIN_HW_GNSS) has_hw_entry = 1;
                if (e->accuracy_m < DIJUN_NLP_COARSE_ACC_M) has_precise_ap = 1;
            }
        }
    }
    if (!has_hw_entry) {
        for (uint32_t i = 0; i < n_cells; ++i) {
            int idx = hash_index_lookup(res, cells[i].cell_hash);
            if (idx >= 0) {
                const DijunNlpCacheEntry *e = &res->cache[idx];
                if (!cache_entry_is_expired(e, now_utc_ms) &&
                    e->origin == DIJUN_NLP_CACHE_ORIGIN_HW_GNSS) {
                    has_hw_entry = 1;
                    break;
                }
            }
        }
    }

    for (uint32_t i = 0; i < n_aps; ++i) {
        int idx = hash_index_lookup(res, aps[i].bssid_hash);
        if (idx >= 0) {
            DijunNlpCacheEntry *e = &res->cache[idx];
            if (cache_entry_is_expired(e, now_utc_ms)) continue;
            if (has_hw_entry && e->origin != DIJUN_NLP_CACHE_ORIGIN_HW_GNSS) continue;
            if (has_precise_ap && e->accuracy_m >= DIJUN_NLP_COARSE_ACC_M) continue;
            e->lru_seq = ++res->lru_counter;
            double r = (double)(aps[i].rssi_dbm + 110);
            if (r < 1.0) r = 1.0;
            double w = r * r;
            wsum    += w;
            lat_sum += e->latitude * w;
            lon_sum += e->longitude * w;
            if (fabs(e->altitude) > 0.05) {
                alt_sum  += e->altitude * w;
                alt_wsum += w;
            }
            if (m_aps == 0u || e->accuracy_m < best_acc) best_acc = e->accuracy_m;
            m_aps++;
        }
    }
    for (uint32_t i = 0; i < n_cells; ++i) {
        int idx = hash_index_lookup(res, cells[i].cell_hash);
        if (idx >= 0) {
            DijunNlpCacheEntry *e = &res->cache[idx];
            if (cache_entry_is_expired(e, now_utc_ms)) continue;
            if (has_hw_entry && e->origin != DIJUN_NLP_CACHE_ORIGIN_HW_GNSS) continue;
            if (has_precise_ap && e->accuracy_m >= DIJUN_NLP_COARSE_ACC_M) continue;
            e->lru_seq = ++res->lru_counter;
            double w = (m_aps > 0u) ? 0.15 : 1.0;
            wsum    += w;
            lat_sum += e->latitude * w;
            lon_sum += e->longitude * w;
            if (fabs(e->altitude) > 0.05) {
                alt_sum  += e->altitude * w;
                alt_wsum += w;
            }
            if (m_aps == 0u && (m_cells == 0u || e->accuracy_m < best_acc)) {
                best_acc = e->accuracy_m;
            }
            m_cells++;
        }
    }
    if (wsum <= 0.0) return -1;

    /* Multi-AP tightening bounded honestly (20m floor for Wi-Fi indoor fingerprints) */
    if (m_aps >= 3u && best_acc <= 100.0f && best_acc > 20.0f) {
        best_acc = 20.0f;
    }
    if (best_acc < 8.0f) best_acc = 8.0f;

    out_fix->latitude            = lat_sum / wsum;
    out_fix->longitude           = lon_sum / wsum;
    out_fix->altitude            = (alt_wsum > 0.0) ? (alt_sum / alt_wsum) : 0.0;
    out_fix->has_altitude        = (alt_wsum > 0.0) ? 1 : 0;
    out_fix->accuracy_m          = best_acc;
    out_fix->vertical_accuracy_m = (alt_wsum > 0.0) ? 12.0f : 50.0f;
    out_fix->source              = DIJUN_NLP_SRC_CACHE;
    out_fix->matched_aps         = m_aps;
    out_fix->matched_cells       = m_cells;
    out_fix->soft_demoted        = 0;
    if (!is_valid_wgs84(out_fix->latitude, out_fix->longitude, out_fix->accuracy_m)) return -1;
    if (has_hw_entry) {
        update_trusted_ref(res, out_fix->latitude, out_fix->longitude, now_utc_ms);
    }
    enrich_fix_altitude(res, out_fix);
    return 0;
}

static int resolve_from_anchor(const DijunNlpResolver *res, DijunNlpFix *out_fix)
{
    char buf[1024];
    if (read_small_file(res->cfg.anchor_path, buf, sizeof(buf)) <= 0) return -1;
    double lat = 0.0, lon = 0.0, alt = 0.0;
    float acc = 65.0f;
    int has_alt = 0;
    if (dijun_nlp_parse_geolocate_json_ex(buf, &lat, &lon, &alt, &has_alt, &acc) != 0) {
        return -1;
    }
    if (!is_valid_wgs84(lat, lon, acc)) return -1;
    out_fix->latitude            = lat;
    out_fix->longitude           = lon;
    out_fix->altitude            = alt;
    out_fix->has_altitude        = has_alt;
    out_fix->accuracy_m          = acc;
    out_fix->vertical_accuracy_m = has_alt ? 15.0f : 50.0f;
    out_fix->source              = DIJUN_NLP_SRC_ANCHOR;
    out_fix->matched_aps         = 0u;
    out_fix->matched_cells       = 0u;
    enrich_fix_altitude(res, out_fix);
    return 0;
}

/* ==================== Dual-Stack AF_UNSPEC + Dynamic libcurl TLS :443 ==================== */

typedef void CURL;
struct curl_slist;
typedef int CURLcode;
typedef int CURLoption;
typedef int CURLINFO;

#define OPT_URL               10002
#define OPT_POSTFIELDS        10015
#define OPT_USERAGENT         10018
#define OPT_HTTPHEADER        10023
#define OPT_XFERINFODATA      10057
#define OPT_CAINFO            10065
#define OPT_CAPATH            10097
#define OPT_WRITEDATA         10001
#define OPT_WRITEFUNCTION     20011
#define OPT_XFERINFOFUNCTION  20219
#define OPT_NOPROGRESS        43
#define OPT_POST              47
#define OPT_FOLLOWLOCATION    52
#define OPT_POSTFIELDSIZE     60
#define OPT_SSL_VERIFYPEER    64
#define OPT_SSL_VERIFYHOST    81
#define OPT_DNS_CACHE_TIMEOUT 92
#define OPT_NOSIGNAL          99
#define OPT_IPRESOLVE         113
#define OPT_TIMEOUT_MS        155
#define OPT_CONNECTTIMEOUT_MS 156
#define INFO_RESPONSE_CODE    0x200002
#define DIJUN_NLP_UA          "Mozilla/5.0 (Linux; OpenHarmony 7.0) AppleWebKit/537.36"

typedef struct {
    void   *dl;
    int     ready;
    char    lib_name[48];
    CURLcode (*global_init)(long);
    CURL *(*easy_init)(void);
    CURLcode (*easy_setopt)(CURL *, CURLoption, ...);
    CURLcode (*easy_perform)(CURL *);
    CURLcode (*easy_getinfo)(CURL *, CURLINFO, ...);
    void  (*easy_cleanup)(CURL *);
    struct curl_slist *(*slist_append)(struct curl_slist *, const char *);
    void  (*slist_free_all)(struct curl_slist *);
} DynCurlApi;

static pthread_once_t g_curl_once = PTHREAD_ONCE_INIT;
static DynCurlApi     g_curl_api;

static void init_dyn_curl_once(void)
{
    memset(&g_curl_api, 0, sizeof(g_curl_api));
    /* Prefer official chipset OpenSSL libcurl_shared.z.so before http3 variant */
    static const char *k_libs[] = {
        "/system/lib64/chipset-pub-sdk/libcurl_shared.z.so",
        "/system/lib64/chipset-sdk/libcurl_shared.z.so",
        "/system/lib64/platformsdk/libcurl_shared.z.so",
        "libcurl_shared.z.so",
        "/system/lib64/platformsdk/libcurl_shared_http3.z.so",
        "/system/lib64/chipset-pub-sdk/libcurl_shared_http3.z.so",
        "libcurl_shared_http3.z.so",
        "libcurl.so.4",
        "libcurl.so",
        NULL
    };
    void *h = NULL;
    const char *loaded_path = NULL;
    for (int i = 0; k_libs[i] != NULL; ++i) {
        h = dlopen(k_libs[i], RTLD_LAZY | RTLD_LOCAL);
        if (h) {
            loaded_path = k_libs[i];
            break;
        }
    }
    if (!h) {
        copy_str(g_curl_api.lib_name, sizeof(g_curl_api.lib_name), "none");
        return;
    }

    *(void **)(&g_curl_api.global_init)    = dlsym(h, "curl_global_init");
    *(void **)(&g_curl_api.easy_init)      = dlsym(h, "curl_easy_init");
    *(void **)(&g_curl_api.easy_setopt)    = dlsym(h, "curl_easy_setopt");
    *(void **)(&g_curl_api.easy_perform)   = dlsym(h, "curl_easy_perform");
    *(void **)(&g_curl_api.easy_getinfo)   = dlsym(h, "curl_easy_getinfo");
    *(void **)(&g_curl_api.easy_cleanup)   = dlsym(h, "curl_easy_cleanup");
    *(void **)(&g_curl_api.slist_append)   = dlsym(h, "curl_slist_append");
    *(void **)(&g_curl_api.slist_free_all) = dlsym(h, "curl_slist_free_all");

    if (g_curl_api.easy_init && g_curl_api.easy_setopt && g_curl_api.easy_perform &&
        g_curl_api.easy_getinfo && g_curl_api.easy_cleanup &&
        g_curl_api.slist_append && g_curl_api.slist_free_all) {
        if (g_curl_api.global_init) {
            (void)g_curl_api.global_init(3L); /* CURL_GLOBAL_DEFAULT */
        }
        const char *base = loaded_path ? strrchr(loaded_path, '/') : NULL;
        copy_str(g_curl_api.lib_name, sizeof(g_curl_api.lib_name), base ? (base + 1) : (loaded_path ? loaded_path : "curl"));
        g_curl_api.dl = h;
        g_curl_api.ready = 1;
    } else {
        copy_str(g_curl_api.lib_name, sizeof(g_curl_api.lib_name), "bad_syms");
        dlclose(h);
    }
}

const char *dijun_nlp_curl_lib_name(void)
{
    pthread_once(&g_curl_once, init_dyn_curl_once);
    return g_curl_api.lib_name[0] ? g_curl_api.lib_name : "none";
}

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    int      overflow;
} CurlSink;

typedef struct {
    DijunNlpCancelFn fn;
    void            *user;
} CurlCancelCtx;

static int curl_xferinfo_cb(void *clientp, int64_t dltotal, int64_t dlnow,
                            int64_t ultotal, int64_t ulnow)
{
    (void)dltotal;
    (void)dlnow;
    (void)ultotal;
    (void)ulnow;
    CurlCancelCtx *cc = (CurlCancelCtx *)clientp;
    if (cc && cc->fn && cc->fn(cc->user)) {
        return 1; /* Abort curl_easy_perform promptly on shutdown */
    }
    return 0;
}

static size_t curl_write_cb(const void *ptr, size_t size, size_t nmemb, void *userdata)
{
    CurlSink *s = (CurlSink *)userdata;
    size_t chunk = size * nmemb;
    if (!s || !s->buf) return 0u;
    if (s->len + chunk > s->cap) {
        s->overflow = 1;
        return 0u;
    }
    if (chunk > 0u) {
        memcpy(s->buf + s->len, ptr, chunk);
        s->len += chunk;
    }
    return chunk;
}

static int https_curl_exchange(const char *url, const char *method, const char *content_type,
                               const void *req_body, size_t req_len, uint32_t timeout_ms,
                               DijunNlpCancelFn cancel_fn, void *cancel_user,
                               uint8_t *resp_buf, size_t resp_cap, size_t *out_len,
                               int *out_code, int *out_curl_rc)
{
    if (out_code) *out_code = 0;
    if (out_curl_rc) *out_curl_rc = -1;
    pthread_once(&g_curl_once, init_dyn_curl_once);
    if (!g_curl_api.ready) return -ENOSYS;
    if (cancel_fn && cancel_fn(cancel_user)) return -ECANCELED;

    CURL *c = g_curl_api.easy_init();
    if (!c) return -ENOMEM;

    CurlSink sink = { .buf = resp_buf, .cap = resp_cap, .len = 0u, .overflow = 0 };
    CurlCancelCtx cctx = { .fn = cancel_fn, .user = cancel_user };
    struct curl_slist *hdrs = NULL;
    if (content_type && content_type[0]) {
        char chdr[128];
        snprintf(chdr, sizeof(chdr), "Content-Type: %s", content_type);
        hdrs = g_curl_api.slist_append(hdrs, chdr);
    }

    long t_ms = (long)(timeout_ms > 0u ? timeout_ms : 3000u);
    long c_ms = (t_ms > 2000L) ? 2000L : t_ms;
    (void)g_curl_api.easy_setopt(c, OPT_URL, url);
    (void)g_curl_api.easy_setopt(c, OPT_USERAGENT, DIJUN_NLP_UA);
    (void)g_curl_api.easy_setopt(c, OPT_NOSIGNAL, 1L);
    (void)g_curl_api.easy_setopt(c, OPT_DNS_CACHE_TIMEOUT, 300L);
    (void)g_curl_api.easy_setopt(c, OPT_IPRESOLVE, 0L); /* CURL_IPRESOLVE_WHATEVER = AF_UNSPEC */
    (void)g_curl_api.easy_setopt(c, OPT_FOLLOWLOCATION, 1L);
    (void)g_curl_api.easy_setopt(c, OPT_CONNECTTIMEOUT_MS, c_ms);
    (void)g_curl_api.easy_setopt(c, OPT_TIMEOUT_MS, t_ms);
    (void)g_curl_api.easy_setopt(c, OPT_SSL_VERIFYPEER, 1L);
    (void)g_curl_api.easy_setopt(c, OPT_SSL_VERIFYHOST, 2L);

    /* Configure BOTH PEM bundle (OPT_CAINFO) AND hashed dir (OPT_CAPATH) independently */
    static const char *const k_cainfo_paths[] = {
        "/system/etc/ssl/certs/cacert.pem",
        "/etc/ssl/certs/cacert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        NULL
    };
    for (int i = 0; k_cainfo_paths[i] != NULL; ++i) {
        if (access(k_cainfo_paths[i], R_OK) == 0) {
            (void)g_curl_api.easy_setopt(c, OPT_CAINFO, k_cainfo_paths[i]);
            break;
        }
    }
    struct stat st_ca;
    if (stat("/system/etc/security/certificates", &st_ca) == 0 && S_ISDIR(st_ca.st_mode)) {
        (void)g_curl_api.easy_setopt(c, OPT_CAPATH, "/system/etc/security/certificates");
    } else if (stat("/etc/ssl/certs", &st_ca) == 0 && S_ISDIR(st_ca.st_mode)) {
        (void)g_curl_api.easy_setopt(c, OPT_CAPATH, "/etc/ssl/certs");
    }

    if (cancel_fn) {
        (void)g_curl_api.easy_setopt(c, OPT_NOPROGRESS, 0L);
        (void)g_curl_api.easy_setopt(c, OPT_XFERINFOFUNCTION, curl_xferinfo_cb);
        (void)g_curl_api.easy_setopt(c, OPT_XFERINFODATA, &cctx);
    }
    if (hdrs) {
        (void)g_curl_api.easy_setopt(c, OPT_HTTPHEADER, hdrs);
    }
    if (method && strcmp(method, "POST") == 0) {
        (void)g_curl_api.easy_setopt(c, OPT_POST, 1L);
        (void)g_curl_api.easy_setopt(c, OPT_POSTFIELDS, req_body ? req_body : "");
        (void)g_curl_api.easy_setopt(c, OPT_POSTFIELDSIZE, (long)req_len);
    }
    (void)g_curl_api.easy_setopt(c, OPT_WRITEFUNCTION, curl_write_cb);
    (void)g_curl_api.easy_setopt(c, OPT_WRITEDATA, &sink);

    CURLcode rc = g_curl_api.easy_perform(c);
    long http_code = 0;
    if (rc == 0) {
        (void)g_curl_api.easy_getinfo(c, INFO_RESPONSE_CODE, &http_code);
    }
    if (hdrs) g_curl_api.slist_free_all(hdrs);
    g_curl_api.easy_cleanup(c);

    if (out_curl_rc) *out_curl_rc = (int)rc;
    if (out_code) *out_code = (int)http_code;
    if (rc != 0 || sink.overflow) return (rc == 42) ? -ECANCELED : -EIO;
    if (out_len) *out_len = sink.len;
    return (http_code >= 200L && http_code < 300L) ? 0 : -EPROTO;
}

int dijun_nlp_http_exchange_dualstack(const char *host, uint16_t port,
                                      const char *req, size_t rlen,
                                      int timeout_ms, char *resp, size_t resp_cap,
                                      int *out_addr_family)
{
    if (!host || !host[0] || port == 0u || !req || !resp || resp_cap < 32u) return -1;

    char clean_host[DIJUN_NLP_HOST_MAX];
    if (host[0] == '[') {
        copy_str(clean_host, sizeof(clean_host), host + 1);
        char *rb = strchr(clean_host, ']');
        if (rb) *rb = '\0';
    } else {
        copy_str(clean_host, sizeof(clean_host), host);
    }

    struct addrinfo hints, *res_list = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC; /* Dual-stack IPv6 + IPv4! */
    hints.ai_socktype = SOCK_STREAM;
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    if (getaddrinfo(clean_host, port_str, &hints, &res_list) != 0 || !res_list) {
        return -1;
    }

    int fd = -1;
    int connected_family = 0;
    for (struct addrinfo *ai = res_list; ai != NULL; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET6 && ai->ai_family != AF_INET) continue;
        int s = socket(ai->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (s < 0) continue;
        int crc = connect(s, ai->ai_addr, ai->ai_addrlen);
        if (crc < 0 && errno != EINPROGRESS) {
            close(s);
            continue;
        }
        if (crc < 0) {
            struct pollfd pfd = { .fd = s, .events = POLLOUT, .revents = 0 };
            if (poll(&pfd, 1, timeout_ms) <= 0 || (pfd.revents & POLLOUT) == 0) {
                close(s);
                continue;
            }
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                close(s);
                continue;
            }
        }
        fd = s;
        connected_family = ai->ai_family;
        break;
    }
    freeaddrinfo(res_list);
    if (fd < 0) return -1;
    if (out_addr_family) *out_addr_family = connected_family;

    size_t sent = 0;
    while (sent < rlen) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        if (poll(&pfd, 1, timeout_ms) <= 0) {
            close(fd);
            return -1;
        }
        ssize_t n = send(fd, req + sent, rlen - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        sent += (size_t)n;
    }

    size_t got = 0;
    while (got + 1u < resp_cap) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, timeout_ms);
        if (prc <= 0) break;
        ssize_t n = recv(fd, resp + got, resp_cap - 1u - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    resp[got] = '\0';
    if (got < 12u) return -1;

    int http_code = 0;
    if (sscanf(resp, "HTTP/%*d.%*d %d", &http_code) != 1 || http_code < 200 || http_code >= 300) {
        return -1;
    }
    return 0;
}

static int execute_web_request(DijunNlpResolver *res,
                               const char *scheme, const char *host, uint16_t port, const char *path,
                               const char *full_url_override,
                               const char *method, const char *content_type,
                               const void *req_body, size_t req_len,
                               uint32_t timeout_ms,
                               uint8_t *resp_buf, size_t resp_cap, size_t *out_len)
{
    if (res && res->cancel_fn && res->cancel_fn(res->cancel_user)) {
        return -ECANCELED;
    }

    /* R2-1: Large URL buffer (2560B) with strict overflow check so long multi-AP GET paths
     * (e.g. Amap /position with 16 APs + cells) are never silently truncated. */
    char url[2560];
    if (full_url_override && full_url_override[0]) {
        size_t flen = strlen(full_url_override);
        if (flen >= sizeof(url)) return -ENOSPC;
        memcpy(url, full_url_override, flen + 1u);
    } else {
        if (!host || !host[0] || port == 0u) return -EINVAL;
        const char *sch = (scheme && scheme[0]) ? scheme : ((port == 443u) ? "https" : "http");
        int is_v6_lit = (strchr(host, ':') != NULL && host[0] != '[');
        int ulen = snprintf(url, sizeof(url), "%s://%s%s%s:%u%s",
                            sch, is_v6_lit ? "[" : "", host, is_v6_lit ? "]" : "",
                            (unsigned)port, (path && path[0]) ? path : "/");
        if (ulen <= 0 || (size_t)ulen >= sizeof(url)) return -ENOSPC;
    }

    if (res && res->http_transport_hook) {
        int code = 0;
        size_t got = 0u;
        int hrc = res->http_transport_hook(url, method, content_type, req_body, req_len,
                                           timeout_ms, resp_buf, resp_cap, &got, &code,
                                           res->http_transport_user);
        res->last_curl_rc   = hrc;
        res->last_http_code = code;
        copy_str(res->last_curl_lib, sizeof(res->last_curl_lib), "hook");
        if (hrc == 0 && code >= 200 && code < 300) {
            if (out_len) *out_len = got;
            return 0;
        }
        return -1;
    }

    if (strncasecmp(url, "https://", 8) == 0) {
        int code = 0;
        int curl_rc = 0;
        int rc = https_curl_exchange(url, method, content_type, req_body, req_len,
                                     timeout_ms,
                                     res ? res->cancel_fn : NULL,
                                     res ? res->cancel_user : NULL,
                                     resp_buf, resp_cap, out_len, &code, &curl_rc);
        if (res) {
            res->last_curl_rc   = curl_rc;
            res->last_http_code = code;
            copy_str(res->last_curl_lib, sizeof(res->last_curl_lib), dijun_nlp_curl_lib_name());
        }
        return rc;
    }

    char parsed_host[DIJUN_NLP_HOST_MAX];
    char parsed_path[512];
    parsed_host[0] = '\0';
    parsed_path[0] = '\0';
    if ((!host || !host[0]) && strncasecmp(url, "http://", 7) == 0) {
        const char *p = url + 7;
        const char *slash = strchr(p, '/');
        const char *hend = slash ? slash : (p + strlen(p));
        const char *colon = NULL;
        uint16_t pport = 80u;
        if (*p == '[') {
            const char *rb = strchr(p, ']');
            if (rb && rb < hend) {
                size_t hl = (size_t)(rb - (p + 1));
                if (hl > 0u && hl < sizeof(parsed_host)) {
                    memcpy(parsed_host, p + 1, hl);
                    parsed_host[hl] = '\0';
                }
                if (rb + 1 < hend && rb[1] == ':') colon = rb + 1;
            }
        } else {
            for (const char *q = p; q < hend; ++q) {
                if (*q == ':') { colon = q; break; }
            }
            const char *hstop = colon ? colon : hend;
            size_t hl = (size_t)(hstop - p);
            if (hl > 0u && hl < sizeof(parsed_host)) {
                memcpy(parsed_host, p, hl);
                parsed_host[hl] = '\0';
            }
        }
        if (colon && colon + 1 < hend) {
            unsigned long pv = strtoul(colon + 1, NULL, 10);
            if (pv >= 1ul && pv <= 65535ul) pport = (uint16_t)pv;
        }
        if (parsed_host[0] != '\0') {
            host = parsed_host;
            port = pport;
            if (slash && strlen(slash) < sizeof(parsed_path)) {
                snprintf(parsed_path, sizeof(parsed_path), "%s", slash);
                path = parsed_path;
            } else {
                path = "/";
            }
        }
    }

    if (!host || !host[0] || port == 0u) return -1;
    char raw_req[4096];
    int is_v6_lit = (strchr(host, ':') != NULL && host[0] != '[');
    int rlen = 0;
    if (method && strcmp(method, "POST") == 0) {
        rlen = snprintf(raw_req, sizeof(raw_req),
                        "POST %s HTTP/1.1\r\n"
                        "Host: %s%s%s:%u\r\n"
                        "User-Agent: %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        (path && path[0]) ? path : "/",
                        is_v6_lit ? "[" : "", host, is_v6_lit ? "]" : "", (unsigned)port,
                        DIJUN_NLP_UA,
                        (content_type && content_type[0]) ? content_type : "application/json",
                        req_len);
        if (rlen <= 0 || (size_t)rlen + req_len >= sizeof(raw_req)) return -1;
        if (req_len > 0u && req_body) {
            memcpy(raw_req + rlen, req_body, req_len);
            rlen += (int)req_len;
        }
    } else {
        rlen = snprintf(raw_req, sizeof(raw_req),
                        "GET %s HTTP/1.1\r\n"
                        "Host: %s%s%s:%u\r\n"
                        "User-Agent: %s\r\n"
                        "Connection: close\r\n\r\n",
                        (path && path[0]) ? path : "/",
                        is_v6_lit ? "[" : "", host, is_v6_lit ? "]" : "", (unsigned)port,
                        DIJUN_NLP_UA);
        if (rlen <= 0 || (size_t)rlen >= sizeof(raw_req)) return -1;
    }

    char raw_resp[8192];
    if (dijun_nlp_http_exchange_dualstack(host, port, raw_req, (size_t)rlen,
                                          (int)timeout_ms, raw_resp, sizeof(raw_resp), NULL) != 0) {
        if (res) {
            res->last_curl_rc   = -EIO;
            res->last_http_code = 0;
            copy_str(res->last_curl_lib, sizeof(res->last_curl_lib), "raw_http");
        }
        return -1;
    }
    const char *body = strstr(raw_resp, "\r\n\r\n");
    body = body ? (body + 4) : raw_resp;
    size_t blen = strlen(body);
    if (blen >= resp_cap) blen = resp_cap - 1u;
    memcpy(resp_buf, body, blen);
    resp_buf[blen] = 0;
    if (out_len) *out_len = blen;
    if (res) {
        res->last_curl_rc   = 0;
        res->last_http_code = 200;
        copy_str(res->last_curl_lib, sizeof(res->last_curl_lib), "raw_http");
    }
    return 0;
}

static int is_safe_api_key(const char *key)
{
    if (!key || !key[0]) return 0;
    size_t len = 0u;
    for (const char *p = key; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return 0;
        len++;
        if (len >= 128u) return 0;
    }
    return (len > 0u) ? 1 : 0;
}

static const char *cell_rat_to_beacondb_radio_type(uint8_t rat)
{
    /* Canonical cell_info.txt wire enum from dijun_ril_bridge::export_nlp_cells_file()
     * (ril_wire_protocol.h::dijun_ril_cell_info_msg.rat_type: 1=GSM, 2=CDMA, 3=WCDMA,
     * 4=TDSCDMA, 5=LTE, 6=NR). Do NOT mix raw OHOS HRilRadioTech codes here because
     * HRilRadioTech 5/6 (HSPAP/TDSCDMA) collide with LTE/NR in this enum. */
    switch (rat) {
    case 1u:
        return "gsm";
    case 3u:
    case 4u:
        return "wcdma";
    case 5u:
        return "lte";
    case 6u:
        return "nr";
    default:
        return NULL;
    }
}

static float nlp_max_non_ip_acc_m(const DijunNlpWifiAp *aps, uint32_t n_aps,
                                  const DijunNlpCellInfo *cells, uint32_t n_cells)
{
    uint32_t valid_aps_cnt = 0u;
    if (n_aps > 0u && aps) {
        char norm_mac[20];
        for (uint32_t i = 0u; i < n_aps; ++i) {
            if (normalize_mac(aps[i].bssid, norm_mac) == 0) valid_aps_cnt++;
        }
    }
    return (valid_aps_cnt == 0u && n_cells >= 1u && cells != NULL) ? 15000.0f : 5000.0f;
}

int dijun_nlp_build_beacondb_body(const DijunNlpWifiAp *aps, uint32_t n_aps,
                                  const DijunNlpCellInfo *cells, uint32_t n_cells,
                                  char *out_buf, size_t out_cap)
{
    if (!out_buf || out_cap < 32u || (n_aps == 0u && n_cells == 0u)) return -EINVAL;

    /* R2-2: Strictly validate & canonicalize every BSSID before serializing JSON */
    uint32_t valid_aps = 0u;
    if (n_aps > 0u && aps) {
        char norm[20];
        for (uint32_t i = 0u; i < n_aps; ++i) {
            if (normalize_mac(aps[i].bssid, norm) == 0) valid_aps++;
        }
    }
    uint32_t valid_cells = (n_cells > 0u && cells) ? n_cells : 0u;
    if (valid_aps == 0u && valid_cells == 0u) return -EINVAL;

    /* S2 MANDATORY anti-proxy-poisoning contract: ALWAYS serialize "considerIp":false */
    int bpos = snprintf(out_buf, out_cap, "{\"considerIp\":false");
    if (bpos <= 0 || (size_t)bpos >= out_cap) return -ENOSPC;

    if (valid_aps > 0u && (size_t)bpos + 32u < out_cap) {
        int n = snprintf(out_buf + bpos, out_cap - (size_t)bpos, ",\"wifiAccessPoints\":[");
        if (n <= 0 || (size_t)(bpos + n) >= out_cap) return -ENOSPC;
        bpos += n;
        uint32_t emitted = 0u;
        for (uint32_t i = 0u; i < n_aps && (size_t)bpos + 112u < out_cap; ++i) {
            char norm[20];
            if (normalize_mac(aps[i].bssid, norm) != 0) continue;
            if (aps[i].freq_mhz >= 2400 && aps[i].freq_mhz <= 7125) {
                n = snprintf(out_buf + bpos, out_cap - (size_t)bpos,
                             "%s{\"macAddress\":\"%s\",\"signalStrength\":%d,\"frequency\":%d}",
                             (emitted > 0u) ? "," : "", norm, aps[i].rssi_dbm, aps[i].freq_mhz);
            } else {
                /* Omit unknown frequency instead of fabricating 2412 MHz */
                n = snprintf(out_buf + bpos, out_cap - (size_t)bpos,
                             "%s{\"macAddress\":\"%s\",\"signalStrength\":%d}",
                             (emitted > 0u) ? "," : "", norm, aps[i].rssi_dbm);
            }
            if (n <= 0 || (size_t)(bpos + n) >= out_cap) return -ENOSPC;
            bpos += n;
            emitted++;
        }
        n = snprintf(out_buf + bpos, out_cap - (size_t)bpos, "]");
        if (n <= 0 || (size_t)(bpos + n) >= out_cap) return -ENOSPC;
        bpos += n;
    }
    if (valid_cells > 0u && (size_t)bpos + 32u < out_cap) {
        int n = snprintf(out_buf + bpos, out_cap - (size_t)bpos, ",\"cellTowers\":[");
        if (n <= 0 || (size_t)(bpos + n) >= out_cap) return -ENOSPC;
        bpos += n;
        for (uint32_t i = 0u; i < valid_cells && (size_t)bpos + 176u < out_cap; ++i) {
            const char *rt = cell_rat_to_beacondb_radio_type(cells[i].rat);
            if (rt) {
                n = snprintf(out_buf + bpos, out_cap - (size_t)bpos,
                             "%s{\"radioType\":\"%s\",\"mobileCountryCode\":%d,\"mobileNetworkCode\":%d,\"locationAreaCode\":%d,\"cellId\":%lld,\"signalStrength\":%d}",
                             (i > 0u) ? "," : "", rt, cells[i].mcc, cells[i].mnc, cells[i].lac,
                             (long long)cells[i].cid, cells[i].signal_dbm);
            } else {
                n = snprintf(out_buf + bpos, out_cap - (size_t)bpos,
                             "%s{\"mobileCountryCode\":%d,\"mobileNetworkCode\":%d,\"locationAreaCode\":%d,\"cellId\":%lld,\"signalStrength\":%d}",
                             (i > 0u) ? "," : "", cells[i].mcc, cells[i].mnc, cells[i].lac,
                             (long long)cells[i].cid, cells[i].signal_dbm);
            }
            if (n <= 0 || (size_t)(bpos + n) >= out_cap) return -ENOSPC;
            bpos += n;
        }
        n = snprintf(out_buf + bpos, out_cap - (size_t)bpos, "]");
        if (n <= 0 || (size_t)(bpos + n) >= out_cap) return -ENOSPC;
        bpos += n;
    }
    if ((size_t)bpos + 2u >= out_cap) return -ENOSPC;
    out_buf[bpos++] = '}';
    out_buf[bpos] = '\0';
    return bpos;
}

int dijun_nlp_build_amap_position_path(const char *api_key,
                                       const DijunNlpWifiAp *aps, uint32_t n_aps,
                                       const DijunNlpCellInfo *cells, uint32_t n_cells,
                                       char *out_buf, size_t out_cap)
{
    if (!is_safe_api_key(api_key) || !out_buf || out_cap < 128u ||
        (n_aps == 0u && n_cells == 0u)) {
        return -EINVAL;
    }
    uint32_t valid_aps = 0u;
    if (n_aps > 0u && aps) {
        char norm[20];
        for (uint32_t i = 0u; i < n_aps; ++i) {
            if (normalize_mac(aps[i].bssid, norm) == 0) valid_aps++;
        }
    }
    uint32_t valid_cells = (n_cells > 0u && cells) ? n_cells : 0u;
    if (valid_aps == 0u && valid_cells == 0u) return -EINVAL;

    int use_wifi = (valid_aps >= 2u || valid_cells == 0u) ? 1 : 0;
    int pos = snprintf(out_buf, out_cap, "/position?output=json&key=%s&accesstype=%d",
                       api_key, use_wifi ? 1 : 0);
    if (pos <= 0 || (size_t)pos >= out_cap) return -ENOSPC;

    if (valid_cells > 0u) {
        int n = snprintf(out_buf + pos, out_cap - (size_t)pos, "&cdma=0&bts=%d,%d,%d,%lld,%d",
                         cells[0].mcc, cells[0].mnc, cells[0].lac,
                         (long long)cells[0].cid, cells[0].signal_dbm);
        if (n <= 0 || (size_t)(pos + n) >= out_cap) return -ENOSPC;
        pos += n;
        if (valid_cells > 1u && (size_t)pos + 64u < out_cap) {
            n = snprintf(out_buf + pos, out_cap - (size_t)pos, "&nearbts=");
            if (n <= 0 || (size_t)(pos + n) >= out_cap) return -ENOSPC;
            pos += n;
            for (uint32_t i = 1u; i < valid_cells && (size_t)pos + 64u < out_cap; ++i) {
                n = snprintf(out_buf + pos, out_cap - (size_t)pos, "%s%d,%d,%d,%lld,%d",
                             (i > 1u) ? "%7C" : "", cells[i].mcc, cells[i].mnc, cells[i].lac,
                             (long long)cells[i].cid, cells[i].signal_dbm);
                if (n <= 0 || (size_t)(pos + n) >= out_cap) return -ENOSPC;
                pos += n;
            }
        }
    }
    if (valid_aps > 0u && (size_t)pos + 48u < out_cap) {
        int n = snprintf(out_buf + pos, out_cap - (size_t)pos, "&macs=");
        if (n <= 0 || (size_t)(pos + n) >= out_cap) return -ENOSPC;
        pos += n;
        uint32_t emitted = 0u;
        for (uint32_t i = 0u; i < n_aps && (size_t)pos + 40u < out_cap; ++i) {
            char norm[20];
            if (normalize_mac(aps[i].bssid, norm) != 0) continue;
            n = snprintf(out_buf + pos, out_cap - (size_t)pos, "%s%s,%d,,0",
                         (emitted > 0u) ? "%7C" : "", norm, aps[i].rssi_dbm);
            if (n <= 0 || (size_t)(pos + n) >= out_cap) return -ENOSPC;
            pos += n;
            emitted++;
        }
    }
    return pos;
}

int dijun_nlp_build_tencent_network_body(const char *api_key,
                                         const DijunNlpWifiAp *aps, uint32_t n_aps,
                                         const DijunNlpCellInfo *cells, uint32_t n_cells,
                                         char *out_buf, size_t out_cap)
{
    if (!is_safe_api_key(api_key) || !out_buf || out_cap < 128u ||
        (n_aps == 0u && n_cells == 0u)) {
        return -EINVAL;
    }
    uint32_t valid_aps = 0u;
    if (n_aps > 0u && aps) {
        char norm[20];
        for (uint32_t i = 0u; i < n_aps; ++i) {
            if (normalize_mac(aps[i].bssid, norm) == 0) valid_aps++;
        }
    }
    uint32_t valid_cells = (n_cells > 0u && cells) ? n_cells : 0u;
    if (valid_aps == 0u && valid_cells == 0u) return -EINVAL;

    int pos = snprintf(out_buf, out_cap,
                       "{\"key\":\"%s\",\"device_id\":\"dijun-ohos-anon\",\"get_poi\":0",
                       api_key);
    if (pos <= 0 || (size_t)pos >= out_cap) return -ENOSPC;

    if (valid_aps > 0u && (size_t)pos + 32u < out_cap) {
        int n = snprintf(out_buf + pos, out_cap - (size_t)pos, ",\"wifiinfo\":[");
        if (n <= 0 || (size_t)(pos + n) >= out_cap) return -ENOSPC;
        pos += n;
        uint32_t emitted = 0u;
        for (uint32_t i = 0u; i < n_aps && (size_t)pos + 64u < out_cap; ++i) {
            char norm[20];
            if (normalize_mac(aps[i].bssid, norm) != 0) continue;
            n = snprintf(out_buf + pos, out_cap - (size_t)pos,
                         "%s{\"mac\":\"%s\",\"rssi\":%d}",
                         (emitted > 0u) ? "," : "", norm, aps[i].rssi_dbm);
            if (n <= 0 || (size_t)(pos + n) >= out_cap) return -ENOSPC;
            pos += n;
            emitted++;
        }
        n = snprintf(out_buf + pos, out_cap - (size_t)pos, "]");
        if (n <= 0 || (size_t)(pos + n) >= out_cap) return -ENOSPC;
        pos += n;
    }
    if (valid_cells > 0u && (size_t)pos + 32u < out_cap) {
        int n = snprintf(out_buf + pos, out_cap - (size_t)pos, ",\"cellinfo\":[");
        if (n <= 0 || (size_t)(pos + n) >= out_cap) return -ENOSPC;
        pos += n;
        for (uint32_t i = 0u; i < valid_cells && (size_t)pos + 96u < out_cap; ++i) {
            n = snprintf(out_buf + pos, out_cap - (size_t)pos,
                         "%s{\"mcc\":%d,\"mnc\":%d,\"lac\":%d,\"cellid\":%lld,\"rss\":%d}",
                         (i > 0u) ? "," : "", cells[i].mcc, cells[i].mnc, cells[i].lac,
                         (long long)cells[i].cid, cells[i].signal_dbm);
            if (n <= 0 || (size_t)(pos + n) >= out_cap) return -ENOSPC;
            pos += n;
        }
        n = snprintf(out_buf + pos, out_cap - (size_t)pos, "]");
        if (n <= 0 || (size_t)(pos + n) >= out_cap) return -ENOSPC;
        pos += n;
    }
    if ((size_t)pos + 2u >= out_cap) return -ENOSPC;
    out_buf[pos++] = '}';
    out_buf[pos] = '\0';
    return pos;
}

static int maybe_trip_dns_offline(DijunNlpResolver *res, uint64_t now_mono_ms, int curl_rc)
{
    if (!res || curl_rc != 6 /* CURLE_COULDNT_RESOLVE_HOST */) return 0;
    res->dns_offline_until_mono_ms = now_mono_ms + 30000ULL;
    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "net_offline");
    return 1;
}

static int nlp_ap_eff_score_dbm(const DijunNlpWifiAp *ap)
{
    int score = ap->rssi_dbm;
    if (ap->freq_mhz >= 4900) score += 6;
    return score;
}

static uint32_t nlp_filter_and_sort_aps(const DijunNlpWifiAp *src, uint32_t n_src,
                                        DijunNlpWifiAp *dst, uint32_t max_out)
{
    if (!src || !dst || n_src == 0u || max_out == 0u) return 0u;
    DijunNlpWifiAp tmp[DIJUN_NLP_MAX_WIFI_APS];
    uint32_t cnt = 0u;
    for (uint32_t i = 0u; i < n_src && i < DIJUN_NLP_MAX_WIFI_APS && cnt < DIJUN_NLP_MAX_WIFI_APS; ++i) {
        char norm[20];
        if (normalize_mac(src[i].bssid, norm) != 0) continue;
        unsigned int b0 = 0u;
        if (sscanf(norm, "%2x:", &b0) == 1 && ((b0 & 0x02u) != 0u || (b0 & 0x01u) != 0u)) {
            continue; /* Exclude locally-administered randomized hotspots & multicast MACs */
        }
        if (src[i].rssi_dbm < -88 || src[i].rssi_dbm > -10) continue;
        tmp[cnt] = src[i];
        copy_str(tmp[cnt].bssid, sizeof(tmp[cnt].bssid), norm);
        cnt++;
    }
    for (uint32_t i = 1u; i < cnt; ++i) {
        DijunNlpWifiAp key = tmp[i];
        int kscore = nlp_ap_eff_score_dbm(&key);
        uint32_t j = i;
        while (j > 0u && nlp_ap_eff_score_dbm(&tmp[j - 1u]) < kscore) {
            tmp[j] = tmp[j - 1u];
            j--;
        }
        tmp[j] = key;
    }
    uint32_t out_cnt = (cnt > max_out) ? max_out : cnt;
    for (uint32_t i = 0u; i < out_cnt; ++i) {
        dst[i] = tmp[i];
    }
    return out_cnt;
}

static int query_public_geolocate_api(DijunNlpResolver *res,
                                      uint64_t now_mono_ms,
                                      const DijunNlpWifiAp *raw_aps, uint32_t raw_n_aps,
                                      const DijunNlpCellInfo *cells, uint32_t n_cells,
                                      DijunNlpFix *out_fix,
                                      DijunNlpFix *out_deferred_ip,
                                      int *out_has_deferred_ip)
{
    if (out_has_deferred_ip) *out_has_deferred_ip = 0;
    if (!res->cfg.allow_public_api || !res->cfg.geolocate_host[0] || res->cfg.geolocate_port == 0u) {
        return -1;
    }
    DijunNlpWifiAp filt_aps[12];
    uint32_t n_aps = nlp_filter_and_sort_aps(raw_aps, raw_n_aps, filt_aps, 12u);
    const DijunNlpWifiAp *aps = filt_aps;
    if (n_aps == 0u && n_cells == 0u) return -1;

    uint8_t resp[4096];
    size_t rlen = 0u;
    uint32_t tmo = res->cfg.http_timeout_ms > 0u ? res->cfg.http_timeout_ms : 3000u;

    int is_amap_prov = (strcasecmp(res->cfg.geolocate_provider, "amap") == 0);
    int is_tenc_prov = (strcasecmp(res->cfg.geolocate_provider, "tencent") == 0);

    if (is_amap_prov) {
        const char *eff_key = is_safe_api_key(res->cfg.geolocate_api_key)
                                  ? res->cfg.geolocate_api_key
                                  : res->cfg.amap_network_api_key;
        if (!is_safe_api_key(eff_key)) return -1;
        char apath[2048];
        if (dijun_nlp_build_amap_position_path(eff_key, aps, n_aps,
                                               cells, n_cells, apath, sizeof(apath)) <= 0) {
            return -1;
        }
        if (execute_web_request(res, res->cfg.geolocate_scheme, res->cfg.geolocate_host,
                                res->cfg.geolocate_port, apath, NULL,
                                "GET", NULL, NULL, 0u, tmo,
                                resp, sizeof(resp) - 1u, &rlen) != 0) {
            if (!maybe_trip_dns_offline(res, now_mono_ms, res->last_curl_rc)) {
                copy_str(res->last_err_stage, sizeof(res->last_err_stage), "api_net");
            }
            return -1;
        }
    } else if (is_tenc_prov) {
        const char *eff_key = is_safe_api_key(res->cfg.geolocate_api_key)
                                  ? res->cfg.geolocate_api_key
                                  : res->cfg.tencent_network_api_key;
        if (!is_safe_api_key(eff_key)) return -1;
        char tbody[2048];
        int tlen = dijun_nlp_build_tencent_network_body(eff_key, aps, n_aps,
                                                        cells, n_cells, tbody, sizeof(tbody));
        if (tlen <= 0) return -1;
        if (execute_web_request(res, res->cfg.geolocate_scheme, res->cfg.geolocate_host,
                                res->cfg.geolocate_port,
                                res->cfg.geolocate_path[0] ? res->cfg.geolocate_path : "/ws/location/v1/network",
                                NULL, "POST", "application/json", tbody, (size_t)tlen, tmo,
                                resp, sizeof(resp) - 1u, &rlen) != 0) {
            if (!maybe_trip_dns_offline(res, now_mono_ms, res->last_curl_rc)) {
                copy_str(res->last_err_stage, sizeof(res->last_err_stage), "api_net");
            }
            return -1;
        }
    } else {
        char path_with_key[272];
        if (is_safe_api_key(res->cfg.geolocate_api_key) &&
            strchr(res->cfg.geolocate_path, '?') == NULL) {
            snprintf(path_with_key, sizeof(path_with_key), "%s?key=%s",
                     res->cfg.geolocate_path[0] ? res->cfg.geolocate_path : "/v1/geolocate",
                     res->cfg.geolocate_api_key);
        } else {
            copy_str(path_with_key, sizeof(path_with_key),
                     res->cfg.geolocate_path[0] ? res->cfg.geolocate_path : "/v1/geolocate");
        }
        char body[2048];
        int bpos = dijun_nlp_build_beacondb_body(aps, n_aps, cells, n_cells, body, sizeof(body));
        if (bpos <= 0) return -1;
        if (execute_web_request(res, res->cfg.geolocate_scheme, res->cfg.geolocate_host,
                                res->cfg.geolocate_port, path_with_key, NULL,
                                "POST", "application/json", body, (size_t)bpos, tmo,
                                resp, sizeof(resp) - 1u, &rlen) != 0) {
            if (!maybe_trip_dns_offline(res, now_mono_ms, res->last_curl_rc)) {
                copy_str(res->last_err_stage, sizeof(res->last_err_stage), "api_net");
            }
            return -1;
        }
    }
    resp[rlen] = '\0';

    double lat = 0.0, lon = 0.0, alt = 0.0;
    int has_alt = 0;
    float acc = 100.0f;
    if (dijun_nlp_parse_provider_response((const char *)resp, res->cfg.geolocate_provider,
                                          &lat, &lon, &alt, &has_alt, &acc) != 0) {
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "api_parse");
        return -1;
    }

    /* Detect server-side IP fallback ("fallback":"ipf") or overly coarse response.
     * Pure cell-only macro fixes legitimately report up to 15 km radius without "fallback". */
    const float max_non_ip_acc_m = nlp_max_non_ip_acc_m(aps, n_aps, cells, n_cells);

    char fb_tag[32] = {0};
    int is_ip_fallback = 0;
    if ((json_find_string((const char *)resp, "fallback", fb_tag, sizeof(fb_tag)) == 0 && fb_tag[0] != '\0') ||
        !isfinite(acc) || acc > max_non_ip_acc_m) {
        is_ip_fallback = 1;
    }

    if (is_ip_fallback) {
        /* S2: Defer unexpected overseas IP fallback so L2-B and China-direct L3 run first! */
        if (!isfinite(acc) || acc <= 100.0f) {
            acc = DIJUN_NLP_IP_DEFAULT_ACC_M;
        } else {
            acc = dijun_nlp_clamp_ip_accuracy(acc);
        }
        if (out_deferred_ip && out_has_deferred_ip) {
            memset(out_deferred_ip, 0, sizeof(*out_deferred_ip));
            out_deferred_ip->latitude            = lat;
            out_deferred_ip->longitude           = lon;
            out_deferred_ip->altitude            = alt;
            out_deferred_ip->has_altitude        = has_alt;
            out_deferred_ip->accuracy_m          = acc;
            out_deferred_ip->vertical_accuracy_m = has_alt ? 25.0f : 50.0f;
            out_deferred_ip->source              = DIJUN_NLP_SRC_IP;
            out_deferred_ip->matched_aps         = 0u;
            out_deferred_ip->matched_cells       = 0u;
            enrich_fix_altitude(res, out_deferred_ip);
            *out_has_deferred_ip = 1;
        }
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "api_ipf");
        return -1;
    }

    out_fix->latitude            = lat;
    out_fix->longitude           = lon;
    out_fix->altitude            = alt;
    out_fix->has_altitude        = has_alt;
    out_fix->accuracy_m          = acc;
    out_fix->vertical_accuracy_m = has_alt ? 20.0f : 50.0f;
    out_fix->source              = DIJUN_NLP_SRC_API;
    out_fix->matched_aps         = n_aps;
    out_fix->matched_cells       = n_cells;
    out_fix->soft_demoted        = 0;
    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "api_ok");
    enrich_fix_altitude(res, out_fix);
    return 0;
}

/* L2-B: Optional user-supplied enterprise keys for Amap /position and Tencent /ws/location/v1/network */
static int query_l2b_optional_key_apis(DijunNlpResolver *res,
                                       uint64_t now_mono_ms,
                                       const DijunNlpWifiAp *raw_aps, uint32_t raw_n_aps,
                                       const DijunNlpCellInfo *cells, uint32_t n_cells,
                                       DijunNlpFix *out_fix)
{
    if (!res || !res->cfg.allow_public_api || (raw_n_aps == 0u && n_cells == 0u)) return -1;
    DijunNlpWifiAp filt_aps[12];
    uint32_t n_aps = nlp_filter_and_sort_aps(raw_aps, raw_n_aps, filt_aps, 12u);
    const DijunNlpWifiAp *aps = filt_aps;
    if (n_aps == 0u && n_cells == 0u) return -1;
    uint32_t tmo = res->cfg.http_timeout_ms > 0u ? res->cfg.http_timeout_ms : 3000u;
    const float max_non_ip_acc_m = nlp_max_non_ip_acc_m(aps, n_aps, cells, n_cells);
    uint8_t resp[4096];

    if (is_safe_api_key(res->cfg.amap_network_api_key)) {
        if (res->cancel_fn && res->cancel_fn(res->cancel_user)) return -1;
        char apath[2048];
        if (dijun_nlp_build_amap_position_path(res->cfg.amap_network_api_key, aps, n_aps,
                                               cells, n_cells, apath, sizeof(apath)) > 0) {
            size_t rlen = 0u;
            if (execute_web_request(res, "https", "apilocate.amap.com", 443u, apath, NULL,
                                    "GET", NULL, NULL, 0u, tmo,
                                    resp, sizeof(resp) - 1u, &rlen) == 0) {
                resp[rlen] = '\0';
                double lat = 0.0, lon = 0.0, alt = 0.0;
                int has_alt = 0;
                float acc = 85.0f;
                if (dijun_nlp_parse_provider_response((const char *)resp, "amap",
                                                      &lat, &lon, &alt, &has_alt, &acc) == 0 &&
                    isfinite(acc) && acc <= max_non_ip_acc_m) {
                    out_fix->latitude            = lat;
                    out_fix->longitude           = lon;
                    out_fix->altitude            = alt;
                    out_fix->has_altitude        = has_alt;
                    out_fix->accuracy_m          = acc;
                    out_fix->vertical_accuracy_m = has_alt ? 20.0f : 50.0f;
                    out_fix->source              = DIJUN_NLP_SRC_API;
                    out_fix->matched_aps         = n_aps;
                    out_fix->matched_cells       = n_cells;
                    out_fix->soft_demoted        = 0;
                    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "l2b_amap_ok");
                    enrich_fix_altitude(res, out_fix);
                    return 0;
                }
            } else if (maybe_trip_dns_offline(res, now_mono_ms, res->last_curl_rc)) {
                return -1;
            }
        }
    }

    if (is_safe_api_key(res->cfg.tencent_network_api_key)) {
        if (res->cancel_fn && res->cancel_fn(res->cancel_user)) return -1;
        char tbody[2048];
        int tlen = dijun_nlp_build_tencent_network_body(res->cfg.tencent_network_api_key,
                                                        aps, n_aps, cells, n_cells,
                                                        tbody, sizeof(tbody));
        if (tlen > 0) {
            size_t rlen = 0u;
            if (execute_web_request(res, "https", "apis.map.qq.com", 443u,
                                    "/ws/location/v1/network", NULL,
                                    "POST", "application/json", tbody, (size_t)tlen, tmo,
                                    resp, sizeof(resp) - 1u, &rlen) == 0) {
                resp[rlen] = '\0';
                double lat = 0.0, lon = 0.0, alt = 0.0;
                int has_alt = 0;
                float acc = 85.0f;
                if (dijun_nlp_parse_provider_response((const char *)resp, "tencent",
                                                      &lat, &lon, &alt, &has_alt, &acc) == 0 &&
                    isfinite(acc) && acc <= max_non_ip_acc_m) {
                    out_fix->latitude            = lat;
                    out_fix->longitude           = lon;
                    out_fix->altitude            = alt;
                    out_fix->has_altitude        = has_alt;
                    out_fix->accuracy_m          = acc;
                    out_fix->vertical_accuracy_m = has_alt ? 20.0f : 50.0f;
                    out_fix->source              = DIJUN_NLP_SRC_API;
                    out_fix->matched_aps         = n_aps;
                    out_fix->matched_cells       = n_cells;
                    out_fix->soft_demoted        = 0;
                    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "l2b_tencent_ok");
                    enrich_fix_altitude(res, out_fix);
                    return 0;
                }
            } else if (maybe_trip_dns_offline(res, now_mono_ms, res->last_curl_rc)) {
                return -1;
            }
        }
    }
    return -1;
}

static int try_parse_ip_geo_response_provider(const DijunNlpResolver *res, const char *resp_str,
                                              const char *provider, DijunNlpFix *out_fix)
{
    double lat = 0.0, lon = 0.0, alt = 0.0;
    int has_alt = 0;
    float acc = DIJUN_NLP_IP_DEFAULT_ACC_M;
    if (dijun_nlp_parse_provider_response(resp_str, provider, &lat, &lon, &alt, &has_alt, &acc) != 0) {
        return -1;
    }
    /* When a generic IP provider omits radius/accuracy, parser defaults to 85m; treat <=100m as default 15km */
    if (acc <= 100.0f) {
        acc = DIJUN_NLP_IP_DEFAULT_ACC_M;
    } else {
        acc = dijun_nlp_clamp_ip_accuracy(acc);
    }
    out_fix->latitude            = lat;
    out_fix->longitude           = lon;
    out_fix->altitude            = alt;
    out_fix->has_altitude        = has_alt;
    out_fix->accuracy_m          = acc;
    out_fix->vertical_accuracy_m = has_alt ? 25.0f : 50.0f;
    out_fix->source              = DIJUN_NLP_SRC_IP;
    out_fix->matched_aps         = 0u;
    out_fix->matched_cells       = 0u;
    out_fix->soft_demoted        = 0;
    enrich_fix_altitude(res, out_fix);
    return 0;
}

static int ip_candidate_is_soft_consistent(const DijunNlpResolver *res, const DijunNlpFix *cand,
                                           int64_t now_utc_ms)
{
    if (!res || !cand || !res->has_trusted_ref) return 1;
    if (res->trusted_ref_utc_ms > 0 && now_utc_ms > 0) {
        int64_t age = (now_utc_ms >= res->trusted_ref_utc_ms)
                          ? (now_utc_ms - res->trusted_ref_utc_ms)
                          : (res->trusted_ref_utc_ms - now_utc_ms);
        if (age > 86400000LL) return 1; /* >24h trusted ref is stale for soft check */
    }
    double dist_km = dijun_nlp_haversine_km(cand->latitude, cand->longitude,
                                            res->trusted_ref_lat, res->trusted_ref_lon);
    return (dist_km <= DIJUN_NLP_SOFT_CONSISTENCY_KM) ? 1 : 0;
}

static void record_soft_demoted_ip(DijunNlpResolver *res, const DijunNlpFix *cand,
                                   DijunNlpFix *demoted_fix, int *has_demoted)
{
    res->ip_soft_demoted_cnt++;
    if (!*has_demoted) {
        *demoted_fix = *cand;
        demoted_fix->accuracy_m   = DIJUN_NLP_IP_MAX_ACC_M;
        demoted_fix->soft_demoted = 1;
        *has_demoted = 1;
    }
}

static int url_host_equals(const char *url, const char *host)
{
    if (!url || !host || !host[0]) return 0;
    const char *s = strstr(url, "://");
    s = s ? (s + 3) : url;
    const char *hstart = s;
    const char *hend = s;
    if (*s == '[') {
        hstart = s + 1;
        hend = strchr(hstart, ']');
        if (!hend) return 0;
    } else {
        while (*hend && *hend != ':' && *hend != '/' && *hend != '?' && *hend != '#') {
            hend++;
        }
    }
    size_t ulen = (size_t)(hend - hstart);
    size_t hlen = strlen(host);
    if (hlen >= 2u && host[0] == '[' && host[hlen - 1u] == ']') {
        host++;
        hlen -= 2u;
    }
    return (ulen == hlen && strncasecmp(hstart, host, hlen) == 0) ? 1 : 0;
}

/* L3 Scheme B: Optional Tencent/Amap personal IP keys -> configured primary fallback ->
 * verified China-direct keyless JSON sources -> overseas fallback last.
 * Applies >300km soft consistency demotion against trusted non-IP ref (ZERO MCC=460 hard block). */
static int query_fallback_http_api(DijunNlpResolver *res, uint64_t now_mono_ms,
                                   int64_t now_utc_ms, DijunNlpFix *out_fix)
{
    int has_personal_ip_keys = (is_safe_api_key(res->cfg.tencent_ip_api_key) ||
                                is_safe_api_key(res->cfg.amap_ip_api_key));
    int has_primary_fb = (res->cfg.fallback_host[0] != '\0' && res->cfg.fallback_port != 0u);
    if (!res->cfg.allow_public_api || (!has_personal_ip_keys && !has_primary_fb)) {
        return -1;
    }
    if (res->cancel_fn && res->cancel_fn(res->cancel_user)) {
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "canceled");
        return -1;
    }
    uint8_t resp[4096];
    size_t rlen = 0u;
    uint32_t tmo = res->cfg.http_timeout_ms > 0u ? res->cfg.http_timeout_ms : 3000u;
    DijunNlpFix cand;
    DijunNlpFix demoted_fix;
    memset(&demoted_fix, 0, sizeof(demoted_fix));
    int has_demoted = 0;

    /* 1a. Optional user-configured Tencent personal IP key (IPv4 + IPv6, GCJ-02 -> WGS-84) */
    if (is_safe_api_key(res->cfg.tencent_ip_api_key)) {
        char tpath[256];
        snprintf(tpath, sizeof(tpath), "/ws/location/v1/ip?key=%s&output=json",
                 res->cfg.tencent_ip_api_key);
        rlen = 0u;
        if (execute_web_request(res, "https", "apis.map.qq.com", 443u, tpath, NULL,
                                "GET", NULL, NULL, 0u, tmo,
                                resp, sizeof(resp) - 1u, &rlen) == 0) {
            resp[rlen] = '\0';
            memset(&cand, 0, sizeof(cand));
            if (try_parse_ip_geo_response_provider(res, (const char *)resp, "tencent_ip", &cand) == 0) {
                if (ip_candidate_is_soft_consistent(res, &cand, now_utc_ms)) {
                    *out_fix = cand;
                    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_tencent_ok");
                    return 0;
                }
                record_soft_demoted_ip(res, &cand, &demoted_fix, &has_demoted);
            }
        } else if (maybe_trip_dns_offline(res, now_mono_ms, res->last_curl_rc)) {
            return -1;
        }
    }

    /* 1b. Optional user-configured Amap personal IP key (IPv4 rectangle center, GCJ-02 -> WGS-84) */
    if (is_safe_api_key(res->cfg.amap_ip_api_key)) {
        if (res->cancel_fn && res->cancel_fn(res->cancel_user)) {
            copy_str(res->last_err_stage, sizeof(res->last_err_stage), "canceled");
            return -1;
        }
        char apath[256];
        snprintf(apath, sizeof(apath), "/v3/ip?key=%s&output=json", res->cfg.amap_ip_api_key);
        rlen = 0u;
        if (execute_web_request(res, "https", "restapi.amap.com", 443u, apath, NULL,
                                "GET", NULL, NULL, 0u, tmo,
                                resp, sizeof(resp) - 1u, &rlen) == 0) {
            resp[rlen] = '\0';
            memset(&cand, 0, sizeof(cand));
            if (try_parse_ip_geo_response_provider(res, (const char *)resp, "amap_ip", &cand) == 0) {
                if (ip_candidate_is_soft_consistent(res, &cand, now_utc_ms)) {
                    *out_fix = cand;
                    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_amap_ok");
                    return 0;
                }
                record_soft_demoted_ip(res, &cand, &demoted_fix, &has_demoted);
            }
        }
    }

    /* 2. Configured primary fallback endpoint (default: uapis.cn; preserves local HTTP mock tests) */
    if (has_primary_fb) {
        if (res->cancel_fn && res->cancel_fn(res->cancel_user)) {
            copy_str(res->last_err_stage, sizeof(res->last_err_stage), "canceled");
            return -1;
        }
        rlen = 0u;
        if (execute_web_request(res, res->cfg.fallback_scheme, res->cfg.fallback_host,
                                res->cfg.fallback_port,
                                res->cfg.fallback_path[0] ? res->cfg.fallback_path : "/api/v1/network/myip",
                                NULL, "GET", NULL, NULL, 0u, tmo,
                                resp, sizeof(resp) - 1u, &rlen) == 0) {
            resp[rlen] = '\0';
            memset(&cand, 0, sizeof(cand));
            if (try_parse_ip_geo_response_provider(res, (const char *)resp, NULL, &cand) == 0) {
                if (ip_candidate_is_soft_consistent(res, &cand, now_utc_ms)) {
                    *out_fix = cand;
                    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_primary_ok");
                    return 0;
                }
                record_soft_demoted_ip(res, &cand, &demoted_fix, &has_demoted);
            }
        } else if (!res->http_transport_hook && res->last_curl_rc == 6 /* CURLE_COULDNT_RESOLVE_HOST */) {
            /* Short-circuit remaining cascade hosts when NetsysNativeService DNS is offline (-2). */
            res->dns_offline_until_mono_ms = now_mono_ms + 30000ULL;
            copy_str(res->last_err_stage, sizeof(res->last_err_stage), "net_offline");
            return -1;
        }
    }

    /* 3. For real HTTPS :443 mode, cascade China-direct keyless JSON sources first, then
     *    overseas public fallbacks last (dead keyless endpoints permanently removed). */
    const int is_https_public = (has_primary_fb && res->cfg.fallback_port == 443u &&
                                 strcasecmp(res->cfg.fallback_scheme, "https") == 0);
    if (!is_https_public) {
        if (has_demoted) {
            *out_fix = demoted_fix;
            copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_soft_demoted");
            return 0;
        }
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_fail");
        return -1;
    }

    static const char *const k_cascade_urls[] = {
        /* Verified China-direct keyless HTTPS JSON sources (WGS-84 coordinates) */
        "https://uapis.cn:443/api/v1/network/myip",
        "https://v2.xxapi.cn:443/api/ip",
        "https://api.myip.la:443/cn?json",
        /* Overseas public fallbacks placed strictly LAST (for international roaming/travel) */
        "https://ipwho.is:443/",
        "https://free.freeipapi.com:443/api/v1/json",
        "https://api.ip.sb:443/geoip",
        "https://get.geojs.io:443/v1/ip/geo.json",
        "https://ipinfo.io:443/json",
        NULL
    };
    uint32_t cascade_tmo = (tmo > 2500u) ? 2500u : tmo;
    for (int i = 0; k_cascade_urls[i] != NULL; ++i) {
        if (res->cancel_fn && res->cancel_fn(res->cancel_user)) {
            copy_str(res->last_err_stage, sizeof(res->last_err_stage), "canceled");
            return -1;
        }
        if (url_host_equals(k_cascade_urls[i], res->cfg.fallback_host)) {
            continue; /* already attempted as primary above */
        }
        rlen = 0u;
        if (execute_web_request(res, "https", NULL, 443u, NULL, k_cascade_urls[i],
                                "GET", NULL, NULL, 0u, cascade_tmo,
                                resp, sizeof(resp) - 1u, &rlen) == 0) {
            resp[rlen] = '\0';
            memset(&cand, 0, sizeof(cand));
            if (try_parse_ip_geo_response_provider(res, (const char *)resp, NULL, &cand) == 0) {
                if (ip_candidate_is_soft_consistent(res, &cand, now_utc_ms)) {
                    *out_fix = cand;
                    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_cascade_ok");
                    return 0;
                }
                record_soft_demoted_ip(res, &cand, &demoted_fix, &has_demoted);
            }
        } else if (maybe_trip_dns_offline(res, now_mono_ms, res->last_curl_rc)) {
            break;
        }
    }
    /* Soft consistency never hard-blocks legitimate long-distance travel or overseas roaming */
    if (has_demoted) {
        *out_fix = demoted_fix;
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_soft_demoted");
        return 0;
    }
    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_all_fail");
    return -1;
}

/* ==================== MediaTek 6h HTTPS :443 QEPO/EPO.DAT Ephemeris ==================== */

static int path_has_dotdot_seg(const char *p)
{
    if (!p) return 0;
    const char *s = p;
    while (*s != '\0') {
        while (*s == '/') ++s;
        if (*s == '\0') break;
        const char *seg = s;
        while (*s != '\0' && *s != '/') {
            if ((unsigned char)*s < 0x20u || (unsigned char)*s == 0x7Fu) return 1;
            ++s;
        }
        if ((size_t)(s - seg) == 2u && seg[0] == '.' && seg[1] == '.') {
            return 1;
        }
    }
    return 0;
}

static void normalize_abs_path(const char *src, char *out, size_t cap)
{
    if (!out || cap == 0u) return;
    out[0] = '\0';
    if (!src || !src[0]) return;
    size_t len = 0u;
    const char *p = src;
    int is_abs = (*p == '/');
    if (is_abs) {
        if (cap < 2u) return;
        out[len++] = '/';
        while (*p == '/') ++p;
    }
    while (*p != '\0') {
        const char *seg = p;
        while (*p != '\0' && *p != '/') ++p;
        size_t slen = (size_t)(p - seg);
        while (*p == '/') ++p;
        if (slen == 0u || (slen == 1u && seg[0] == '.')) continue;
        if (slen == 2u && seg[0] == '.' && seg[1] == '.') {
            if (is_abs) {
                while (len > 1u && out[len - 1u] != '/') len--;
                if (len > 1u && out[len - 1u] == '/') len--;
                out[len] = '\0';
            } else {
                out[0] = '\0';
                return;
            }
            continue;
        }
        if (len > 1u || (len == 1u && out[0] != '/')) {
            if (len + 1u >= cap) { out[0] = '\0'; return; }
            out[len++] = '/';
        }
        if (len + slen >= cap) { out[0] = '\0'; return; }
        memcpy(out + len, seg, slen);
        len += slen;
    }
    out[len] = '\0';
}

/* b000030 F6 + b000044 R6-4: Sidecar gnss_daemon + T800 sAP mnld uniquely manage all 5-slot
 * ephemeris staging and promoted persistent files under /data/vendor/gnss and
 * /data/dijun-sidecar/data_vendor/gnss. Never overwrite any managed staging or promoted file
 * even if a stale /data config sets qepo_enabled=1. */
static int is_gnss_daemon_managed_gnss_dir(const char *dir)
{
    if (!dir || !dir[0]) return 0;
    return (strcmp(dir, "/data/vendor/gnss") == 0 ||
            strcmp(dir, "/data/dijun-sidecar/data_vendor/gnss") == 0) ? 1 : 0;
}

static int is_gnss_daemon_managed_epo_basename(const char *base)
{
    if (!base || !base[0]) return 0;
    static const char *const kManagedNames[] = {
        "EPO.DAT",
        "EPOHAL.DAT",
        "QEPO.DAT",
        "QEPOHAL.DAT",
        "QEPO_BD.DAT",
        "QEPOTMP_BD.DAT",
        "QEPO_GA.DAT",
        "QEPOTMP_GA.DAT",
        "MTKNAV.DAT",
        "MTKNAVHAL.DAT",
        "MTKNAV.MD5",
        "MTKNAVHAL.MD5",
    };
    for (size_t i = 0u; i < sizeof(kManagedNames) / sizeof(kManagedNames[0]); ++i) {
        if (strcmp(base, kManagedNames[i]) == 0) return 1;
    }
    return 0;
}

static int path_matches_managed_gnss_epo(const char *abs_path, int resolve_parent_dir)
{
    const char *slash = strrchr(abs_path, '/');
    if (!slash || !is_gnss_daemon_managed_epo_basename(slash + 1)) return 0;
    size_t dlen = (size_t)(slash - abs_path);
    char dir[PATH_MAX];
    if (dlen == 0u || dlen >= sizeof(dir)) return 0;
    memcpy(dir, abs_path, dlen);
    dir[dlen] = '\0';
    if (is_gnss_daemon_managed_gnss_dir(dir)) return 1;
    if (resolve_parent_dir) {
        char rdir[PATH_MAX];
        if (realpath(dir, rdir) != NULL && is_gnss_daemon_managed_gnss_dir(rdir)) {
            return 1;
        }
    }
    return 0;
}

static int is_gnss_daemon_managed_epo_path(const char *path)
{
    if (!path || !path[0]) return 0;
    char norm[DIJUN_NLP_PATH_MAX + 32];
    normalize_abs_path(path, norm, sizeof(norm));
    if (norm[0] == '\0') return 0;
    if (path_matches_managed_gnss_epo(norm, 1)) return 1;
    char rfile[PATH_MAX];
    if (realpath(norm, rfile) != NULL && path_matches_managed_gnss_epo(rfile, 0)) {
        return 1;
    }
    return 0;
}

static int derive_epohal_path(const char *epo_path, char *out, size_t cap)
{
    if (!epo_path || !out || cap < 16u) return 0;
    size_t len = strlen(epo_path);
    const char *sfx = "/EPO.DAT";
    size_t slen = strlen(sfx);
    if (len < slen || strcmp(epo_path + len - slen, sfx) != 0) return 0;
    size_t dir_len = len - slen;
    if (dir_len + strlen("/EPOHAL.DAT") + 1u > cap) return 0;
    memcpy(out, epo_path, dir_len);
    memcpy(out + dir_len, "/EPOHAL.DAT", strlen("/EPOHAL.DAT") + 1u);
    return 1;
}

static void mirror_epo_siblings_ex(const DijunNlpResolver *res, const void *buf, size_t len,
                                   const void *hal_buf, size_t hal_len, int write_src_hal)
{
    const void *eff_hal = (hal_buf && hal_len >= DIJUN_NLP_EPO_RECORD_BYTES) ? hal_buf : buf;
    size_t eff_hal_len  = (hal_buf && hal_len >= DIJUN_NLP_EPO_RECORD_BYTES) ? hal_len : len;
    char hal_path[DIJUN_NLP_PATH_MAX + 16];
    if (write_src_hal && derive_epohal_path(res->cfg.epo_output_path, hal_path, sizeof(hal_path)) &&
        !path_has_dotdot_seg(hal_path) &&
        !is_gnss_daemon_managed_epo_path(hal_path)) {
        (void)atomic_write_binary(hal_path, eff_hal, eff_hal_len, 0644);
    }
    const char *mirrors[3] = {
        res->cfg.epo_mirror_path,
        res->cfg.epo_gps_mirror_path,
        NULL
    };
    if (res->cfg.epo_gps_mirror_path[0] &&
        strcmp(res->cfg.epo_gps_mirror_path, DIJUN_NLP_EPO_GPS_PATH) == 0) {
        mirrors[2] = DIJUN_NLP_EPO_GPS_MIRROR_PATH;
    } else if (!res->cfg.epo_gps_mirror_path[0] &&
               strcmp(res->cfg.epo_output_path, DIJUN_NLP_EPO_DEFAULT_PATH) == 0) {
        mirrors[1] = DIJUN_NLP_EPO_GPS_PATH;
        mirrors[2] = DIJUN_NLP_EPO_GPS_MIRROR_PATH;
    }
    for (int i = 0; i < 3; ++i) {
        if (!mirrors[i] || !mirrors[i][0] || path_has_dotdot_seg(mirrors[i])) continue;
        if (strcmp(mirrors[i], res->cfg.epo_output_path) == 0) continue;
        if (is_gnss_daemon_managed_epo_path(mirrors[i])) continue;
        int dup = 0;
        for (int j = 0; j < i; ++j) {
            if (mirrors[j] && strcmp(mirrors[j], mirrors[i]) == 0) {
                dup = 1;
                break;
            }
        }
        if (dup) continue;
        (void)atomic_write_binary(mirrors[i], buf, len, 0644);
        if (derive_epohal_path(mirrors[i], hal_path, sizeof(hal_path)) &&
            !path_has_dotdot_seg(hal_path) &&
            !is_gnss_daemon_managed_epo_path(hal_path)) {
            (void)atomic_write_binary(hal_path, eff_hal, eff_hal_len, 0644);
        }
    }
}

static void mirror_epo_siblings(const DijunNlpResolver *res, const void *buf, size_t len)
{
    mirror_epo_siblings_ex(res, buf, len, NULL, 0u, 1);
}

static void sync_fresh_epo_mirrors_from_disk(const DijunNlpResolver *res, size_t file_sz)
{
    if (!res || file_sz < DIJUN_NLP_EPO_RECORD_BYTES || file_sz > (512u * 1024u)) return;
    int need_sync = 0;
    char hal_path[DIJUN_NLP_PATH_MAX + 16];
    char src_hal_path[DIJUN_NLP_PATH_MAX + 16];
    int has_src_hal = 0;
    size_t src_hal_sz = 0u;
    struct stat mst;
    if (derive_epohal_path(res->cfg.epo_output_path, src_hal_path, sizeof(src_hal_path)) &&
        lstat(src_hal_path, &mst) == 0 && S_ISREG(mst.st_mode) &&
        mst.st_size >= (off_t)DIJUN_NLP_EPO_RECORD_BYTES &&
        (mst.st_size % (off_t)DIJUN_NLP_EPO_RECORD_BYTES) == 0 &&
        mst.st_size <= (off_t)(512u * 1024u)) {
        has_src_hal = 1;
        src_hal_sz = (size_t)mst.st_size;
    }
    const char *mirrors[3] = {
        res->cfg.epo_mirror_path,
        res->cfg.epo_gps_mirror_path,
        NULL
    };
    if (res->cfg.epo_gps_mirror_path[0] &&
        strcmp(res->cfg.epo_gps_mirror_path, DIJUN_NLP_EPO_GPS_PATH) == 0) {
        mirrors[2] = DIJUN_NLP_EPO_GPS_MIRROR_PATH;
    } else if (!res->cfg.epo_gps_mirror_path[0] &&
               strcmp(res->cfg.epo_output_path, DIJUN_NLP_EPO_DEFAULT_PATH) == 0) {
        mirrors[1] = DIJUN_NLP_EPO_GPS_PATH;
        mirrors[2] = DIJUN_NLP_EPO_GPS_MIRROR_PATH;
    }
    size_t exp_hal_sz = has_src_hal ? src_hal_sz : file_sz;
    for (int i = 0; i < 3; ++i) {
        if (!mirrors[i] || !mirrors[i][0] || path_has_dotdot_seg(mirrors[i]) ||
            strcmp(mirrors[i], res->cfg.epo_output_path) == 0 ||
            is_gnss_daemon_managed_epo_path(mirrors[i])) {
            continue;
        }
        if (stat(mirrors[i], &mst) != 0 || (size_t)mst.st_size != file_sz) {
            need_sync = 1;
            break;
        }
        if (derive_epohal_path(mirrors[i], hal_path, sizeof(hal_path)) &&
            !path_has_dotdot_seg(hal_path) &&
            !is_gnss_daemon_managed_epo_path(hal_path) &&
            (stat(hal_path, &mst) != 0 || (size_t)mst.st_size != exp_hal_sz)) {
            need_sync = 1;
            break;
        }
    }
    if (!need_sync) return;

    int fd = open(res->cfg.epo_output_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return;
    uint8_t *buf = (uint8_t *)malloc(file_sz);
    if (!buf) {
        close(fd);
        return;
    }
    size_t off = 0u;
    while (off < file_sz) {
        ssize_t n = read(fd, buf + off, file_sz - off);
        if (n <= 0) break;
        off += (size_t)n;
    }
    close(fd);
    uint8_t *hal_buf = NULL;
    size_t hal_off = 0u;
    if (has_src_hal) {
        int hfd = open(src_hal_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (hfd >= 0) {
            hal_buf = (uint8_t *)malloc(src_hal_sz);
            if (hal_buf) {
                while (hal_off < src_hal_sz) {
                    ssize_t hn = read(hfd, hal_buf + hal_off, src_hal_sz - hal_off);
                    if (hn <= 0) break;
                    hal_off += (size_t)hn;
                }
            }
            close(hfd);
        }
    }
    if (off == file_sz) {
        int use_hal = (hal_buf && hal_off == src_hal_sz);
        mirror_epo_siblings_ex(res, buf, off,
                               use_hal ? hal_buf : NULL,
                               use_hal ? hal_off : 0u,
                               !has_src_hal);
    }
    free(hal_buf);
    free(buf);
}

void dijun_nlp_reset_net_backoff(DijunNlpResolver *res)
{
    if (!res) return;
    res->dns_offline_until_mono_ms = 0ULL;
    res->last_qepo_attempt_mono_ms = 0ULL;
}

int dijun_nlp_maybe_refresh_epo_ex(DijunNlpResolver *res, uint64_t now_mono_ms,
                                   int64_t now_utc_ms, int bypass_backoff)
{
    if (!res || !res->cfg.enabled) return -ENOENT;
    (void)dijun_nlp_reload_privacy_conf(res, 0);
    if (res->cfg.offline_privacy_mode) {
        res->privacy_blocked_queries++;
        res->last_epo_rc = -EPERM;
        res->epo_last_curl_rc = -EPERM;
        res->epo_last_http_code = 0;
        res->epo_write_errno = 0;
        copy_str(res->epo_fail_stage, sizeof(res->epo_fail_stage), "privacy_block");
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "privacy_block");
        return -EPERM;
    }
    if (!res->cfg.qepo_enabled) return -ENOENT;
    if (path_has_dotdot_seg(res->cfg.epo_output_path) ||
        is_gnss_daemon_managed_epo_path(res->cfg.epo_output_path)) {
        res->last_epo_rc = -EPERM;
        res->epo_last_curl_rc = 0;
        res->epo_last_http_code = 0;
        res->epo_write_errno = 0;
        copy_str(res->epo_fail_stage, sizeof(res->epo_fail_stage), "managed_mnld");
        return -EPERM;
    }
    if (strcmp(res->last_err_stage, "privacy_block") == 0) {
        res->last_err_stage[0] = '\0';
    }
    if (!res->cfg.epo_output_path[0]) {
        res->last_epo_rc = -EINVAL;
        res->epo_last_curl_rc = 0;
        res->epo_last_http_code = 0;
        res->epo_write_errno = EINVAL;
        copy_str(res->epo_fail_stage, sizeof(res->epo_fail_stage), "write");
        return -EINVAL;
    }
    if (res->cancel_fn && res->cancel_fn(res->cancel_user)) {
        res->last_epo_rc = -ECANCELED;
        res->epo_write_errno = 0;
        copy_str(res->epo_fail_stage, sizeof(res->epo_fail_stage), "canceled");
        return -ECANCELED;
    }

    uint32_t interval_ms = res->cfg.qepo_interval_ms > 0u ? res->cfg.qepo_interval_ms : DIJUN_NLP_QEPO_DEFAULT_MS;

    /* Check in-session & on-disk EPO.DAT 6h freshness first */
    struct stat st;
    if (stat(res->cfg.epo_output_path, &st) == 0 &&
        st.st_size >= (off_t)DIJUN_NLP_EPO_RECORD_BYTES &&
        (st.st_size % (off_t)DIJUN_NLP_EPO_RECORD_BYTES) == 0) {
        if (res->last_qepo_ok_utc_ms != 0ULL &&
            now_utc_ms >= (int64_t)res->last_qepo_ok_utc_ms &&
            (uint64_t)(now_utc_ms - (int64_t)res->last_qepo_ok_utc_ms) < (uint64_t)interval_ms) {
            sync_fresh_epo_mirrors_from_disk(res, (size_t)st.st_size);
            res->last_epo_rc = 0;
            res->last_epo_bytes = (size_t)st.st_size;
            res->epo_last_curl_rc = 0;
            res->epo_last_http_code = 0;
            res->epo_write_errno = 0;
            copy_str(res->epo_fail_stage, sizeof(res->epo_fail_stage), "none");
            return 0;
        }
        int64_t file_ms = (int64_t)st.st_mtime * 1000LL;
        if (now_utc_ms >= file_ms && (uint64_t)(now_utc_ms - file_ms) < (uint64_t)interval_ms) {
            sync_fresh_epo_mirrors_from_disk(res, (size_t)st.st_size);
            res->last_epo_rc = 0;
            res->last_epo_bytes = (size_t)st.st_size;
            res->epo_last_curl_rc = 0;
            res->epo_last_http_code = 0;
            res->epo_write_errno = 0;
            copy_str(res->epo_fail_stage, sizeof(res->epo_fail_stage), "none");
            return 0; /* Fresh EPO.DAT already on disk */
        }
    }

    /* Skip QEPO network hits during active DNS-offline backoff window unless explicitly bypassed
     * on fresh CMD_START / bounded recovery probe after boot-time offline failure. */
    if (!bypass_backoff &&
        res->dns_offline_until_mono_ms != 0ULL &&
        now_mono_ms < res->dns_offline_until_mono_ms) {
        res->last_epo_rc = -EAGAIN;
        res->epo_last_curl_rc = 6;
        res->epo_last_http_code = 0;
        res->epo_write_errno = 0;
        copy_str(res->epo_fail_stage, sizeof(res->epo_fail_stage), "net_offline");
        return -EAGAIN;
    }

    /* Rate-limit failed retry attempts to once per 60s unless bypassed by active session start. */
    if (!bypass_backoff &&
        res->last_qepo_attempt_mono_ms != 0ULL &&
        now_mono_ms >= res->last_qepo_attempt_mono_ms &&
        (now_mono_ms - res->last_qepo_attempt_mono_ms) < 60000ULL) {
        res->last_epo_rc = -EAGAIN;
        return -EAGAIN;
    }
    res->last_qepo_attempt_mono_ms = (now_mono_ms > 0ULL) ? now_mono_ms : 1ULL;

    const size_t max_epo = 512u * 1024u;
    uint8_t *buf = (uint8_t *)malloc(max_epo);
    if (!buf) {
        res->last_epo_rc = -ENOMEM;
        res->epo_write_errno = ENOMEM;
        copy_str(res->epo_fail_stage, sizeof(res->epo_fail_stage), "write");
        return -ENOMEM;
    }

    const char *urls[2] = {
        res->cfg.qepo_primary_url,
        res->cfg.qepo_fallback_url,
    };
    uint32_t tmo = res->cfg.http_timeout_ms > 5000u ? res->cfg.http_timeout_ms : 6000u;
    int saved_ok = 0;
    int canceled = 0;
    size_t saved_bytes = 0u;
    int epo_curl_rc = 0;
    int epo_http_code = 0;
    int epo_write_errno = 0;
    const char *fail_stage = "net";

    /* Preserve NLP transport diagnostics across EPO refreshes */
    const int prev_curl_rc = res->last_curl_rc;
    const int prev_http_code = res->last_http_code;
    char prev_curl_lib[sizeof(res->last_curl_lib)];
    copy_str(prev_curl_lib, sizeof(prev_curl_lib), res->last_curl_lib);

    for (int i = 0; i < 2; ++i) {
        if (!urls[i] || !urls[i][0]) continue;
        if (i == 1 && urls[0] && strcmp(urls[1], urls[0]) == 0) continue;
        if (res->cancel_fn && res->cancel_fn(res->cancel_user)) {
            canceled = 1;
            fail_stage = "canceled";
            break;
        }
        size_t got = 0u;
        res->last_curl_rc = 0;
        res->last_http_code = 0;
        int wrc = execute_web_request(res, "https", NULL, 443u, NULL, urls[i],
                                      "GET", NULL, NULL, 0u, tmo,
                                      buf, max_epo, &got);
        epo_http_code = res->last_http_code;
        epo_curl_rc = (wrc != 0 && res->last_curl_rc == 0 && epo_http_code == 0)
                          ? wrc
                          : res->last_curl_rc;
        if (wrc != 0) {
            if (wrc == -ECANCELED || (res->cancel_fn && res->cancel_fn(res->cancel_user))) {
                canceled = 1;
                fail_stage = "canceled";
                break;
            }
            fail_stage = "net";
            if (maybe_trip_dns_offline(res, now_mono_ms, epo_curl_rc)) {
                break;
            }
            continue;
        }
        if (got < DIJUN_NLP_EPO_RECORD_BYTES || (got % DIJUN_NLP_EPO_RECORD_BYTES) != 0u) {
            fail_stage = "align";
            continue;
        }
        int awrc = atomic_write_binary(res->cfg.epo_output_path, buf, got, 0644);
        if (awrc == 0) {
            mirror_epo_siblings(res, buf, got);
            res->qepo_downloads++;
            res->last_qepo_ok_utc_ms = (uint64_t)(now_utc_ms > 0 ? now_utc_ms : 1);
            saved_ok = 1;
            saved_bytes = got;
            epo_write_errno = 0;
            fail_stage = "none";
            break;
        }
        epo_write_errno = (awrc < 0) ? -awrc : EIO;
        fail_stage = "write";
        break;
    }

    res->last_curl_rc = prev_curl_rc;
    res->last_http_code = prev_http_code;
    copy_str(res->last_curl_lib, sizeof(res->last_curl_lib), prev_curl_lib);
    res->epo_last_curl_rc = epo_curl_rc;
    res->epo_last_http_code = epo_http_code;
    res->epo_write_errno = (saved_ok || strcmp(fail_stage, "write") != 0) ? 0 : epo_write_errno;

    free(buf);
    if (!saved_ok) {
        res->qepo_failures++;
        res->last_epo_rc = canceled ? -ECANCELED : -EIO;
        res->last_epo_bytes = 0u;
        copy_str(res->epo_fail_stage, sizeof(res->epo_fail_stage), fail_stage);
        if (canceled) {
            return -ECANCELED;
        }
        if (res->last_err_stage[0] == '\0' && (epo_curl_rc != 0 || epo_http_code == 0)) {
            copy_str(res->last_err_stage, sizeof(res->last_err_stage), "net_offline");
        }
        return -EIO;
    }
    res->last_epo_rc = 0;
    res->last_epo_bytes = saved_bytes;
    res->dns_offline_until_mono_ms = 0ULL;
    copy_str(res->epo_fail_stage, sizeof(res->epo_fail_stage), "none");
    return 0;
}

int dijun_nlp_maybe_refresh_epo(DijunNlpResolver *res, uint64_t now_mono_ms, int64_t now_utc_ms)
{
    return dijun_nlp_maybe_refresh_epo_ex(res, now_mono_ms, now_utc_ms, 0);
}

/* Optional legacy Unix assist (inactive when allow_container_assist == 0) */
static int unix_exchange_bounded(const char *sock_path, const void *req, size_t rlen,
                                 void *resp, size_t resp_len, int timeout_ms)
{
    if (!sock_path || !sock_path[0] || !req || !resp || rlen == 0u || resp_len == 0u) return -1;
    if (strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return -1;

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);

    int crc = connect(fd, (const struct sockaddr *)&sun, sizeof(sun));
    if (crc < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (crc < 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        if (poll(&pfd, 1, timeout_ms) <= 0 || (pfd.revents & POLLOUT) == 0) {
            close(fd);
            return -1;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            close(fd);
            return -1;
        }
    }

    const uint8_t *sp = (const uint8_t *)req;
    size_t sent = 0u;
    while (sent < rlen) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        if (poll(&pfd, 1, timeout_ms) <= 0) {
            close(fd);
            return -1;
        }
        ssize_t n = send(fd, sp + sent, rlen - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        sent += (size_t)n;
    }

    uint8_t *rp = (uint8_t *)resp;
    size_t got = 0u;
    while (got < resp_len) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, timeout_ms) <= 0) {
            close(fd);
            return -1;
        }
        ssize_t n = recv(fd, rp + got, resp_len - got, 0);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    return 0;
}

static int query_os4_container_nlp(DijunNlpResolver *res,
                                   const DijunNlpWifiAp *aps, uint32_t n_aps,
                                   const DijunNlpCellInfo *cells, uint32_t n_cells,
                                   DijunNlpFix *out_fix)
{
    if (!res->cfg.allow_container_assist || !res->cfg.assist_sock_path[0]) return -1;
    if (n_aps == 0u && n_cells == 0u) return -1;

    DijunNlpAssistReq req;
    memset(&req, 0, sizeof(req));
    req.magic      = DIJUN_NLP_ASSIST_MAGIC;
    req.version    = DIJUN_NLP_ASSIST_VERSION;
    req.ap_count   = (uint16_t)(n_aps > DIJUN_NLP_MAX_WIFI_APS ? DIJUN_NLP_MAX_WIFI_APS : n_aps);
    req.cell_count = (uint16_t)(n_cells > DIJUN_NLP_MAX_CELLS ? DIJUN_NLP_MAX_CELLS : n_cells);
    req.seq        = ++res->tier2_seq;
    for (uint16_t i = 0; i < req.ap_count; ++i) {
        req.aps[i].hash64      = aps[i].bssid_hash;
        req.aps[i].rssi_dbm    = aps[i].rssi_dbm;
        req.aps[i].freq_or_rat = aps[i].freq_mhz;
    }
    for (uint16_t i = 0; i < req.cell_count; ++i) {
        req.cells[i].hash64      = cells[i].cell_hash;
        req.cells[i].rssi_dbm    = cells[i].signal_dbm;
        req.cells[i].freq_or_rat = cells[i].mcc;
    }

    DijunNlpAssistResp resp;
    memset(&resp, 0, sizeof(resp));
    int timeout_ms = (int)(res->cfg.tier2_timeout_ms > 0u ? res->cfg.tier2_timeout_ms : 1200u);
    if (unix_exchange_bounded(res->cfg.assist_sock_path, &req, sizeof(req),
                              &resp, sizeof(resp), timeout_ms) != 0) {
        return -1;
    }
    if (resp.magic != DIJUN_NLP_ASSIST_MAGIC || resp.version != DIJUN_NLP_ASSIST_VERSION ||
        resp.status != 0 || resp.seq != req.seq) {
        return -1;
    }
    float acc = resp.accuracy_m;
    if (acc < 8.0f) acc = 8.0f;
    if (!is_valid_wgs84(resp.latitude, resp.longitude, acc)) return -1;

    out_fix->latitude            = resp.latitude;
    out_fix->longitude           = resp.longitude;
    out_fix->altitude            = ((resp.flags & 1u) != 0u && is_valid_altitude(resp.altitude)) ? resp.altitude : 0.0;
    out_fix->has_altitude        = ((resp.flags & 1u) != 0u && is_valid_altitude(resp.altitude)) ? 1 : 0;
    out_fix->accuracy_m          = acc;
    out_fix->vertical_accuracy_m = out_fix->has_altitude ? 12.0f : 50.0f;
    out_fix->source              = DIJUN_NLP_SRC_OS4_CONTAINER;
    out_fix->matched_aps         = n_aps;
    out_fix->matched_cells       = n_cells;
    enrich_fix_altitude(res, out_fix);
    return 0;
}

float dijun_nlp_clamp_ip_accuracy(float acc_m)
{
    if (!isfinite(acc_m) || acc_m <= 0.0f) return DIJUN_NLP_IP_DEFAULT_ACC_M;
    if (acc_m < DIJUN_NLP_IP_MIN_ACC_M)    return DIJUN_NLP_IP_MIN_ACC_M;
    if (acc_m > DIJUN_NLP_IP_MAX_ACC_M)    return DIJUN_NLP_IP_MAX_ACC_M;
    return acc_m;
}

int dijun_nlp_source_may_cache(const DijunNlpFix *fix)
{
    if (!fix) return 0;
    /* P0-A hard gate: pure IP fixes MUST NEVER enter local Wi-Fi/Cell fingerprint cache. */
    if (fix->source == DIJUN_NLP_SRC_NONE || fix->source == DIJUN_NLP_SRC_IP) return 0;
    if (!is_valid_wgs84(fix->latitude, fix->longitude, fix->accuracy_m)) return 0;
    if (fix->accuracy_m > 2000.0f) return 0;
    if (fix->matched_aps == 0u && fix->matched_cells == 0u) return 0;
    return 1;
}

int dijun_nlp_source_may_inject_agps(const DijunNlpFix *fix)
{
    if (!fix) return 0;
    /* P0-A hard gate: pure IP fixes MUST NEVER be injected into T800 SAP via hal2mnl 106. */
    if (fix->source == DIJUN_NLP_SRC_NONE || fix->source == DIJUN_NLP_SRC_IP) return 0;
    if (!is_valid_wgs84(fix->latitude, fix->longitude, fix->accuracy_m)) return 0;
    if (fix->accuracy_m <= 0.0f || fix->accuracy_m > DIJUN_NLP_AGPS_INJECT_MAX_ACC_M) return 0;
    return 1;
}

static void cache_writeback_fix(DijunNlpResolver *res,
                                const DijunNlpWifiAp *aps, uint32_t n_aps,
                                const DijunNlpCellInfo *cells, uint32_t n_cells,
                                const DijunNlpFix *fix, int64_t now_utc_ms)
{
    if (!dijun_nlp_source_may_cache(fix)) return;
    /* S2 L1 persistence gate: non-HW API fixes are kept in-memory only (10m TTL) and NEVER
     * overwrite genuine HW GNSS entries or persist to L1 disk cache (local_nlp_cache.json). */
    for (uint32_t i = 0; i < n_aps; ++i) {
        upsert_cache_entry_ex(res, aps[i].bssid_hash,
                              fix->latitude, fix->longitude,
                              fix->altitude, fix->accuracy_m,
                              now_utc_ms, DIJUN_NLP_CACHE_ORIGIN_API);
    }
    for (uint32_t i = 0; i < n_cells; ++i) {
        upsert_cache_entry_ex(res, cells[i].cell_hash,
                              fix->latitude, fix->longitude,
                              fix->altitude, fix->accuracy_m,
                              now_utc_ms, DIJUN_NLP_CACHE_ORIGIN_API);
    }
}

static void nlp_save_last_fix(DijunNlpResolver *res, const DijunNlpFix *fix,
                              const DijunNlpWifiAp *aps, uint32_t n_aps, uint64_t now_mono_ms)
{
    res->last_fix             = *fix;
    res->has_last_fix         = 1;
    res->last_resolve_mono_ms = now_mono_ms;
    uint32_t c = (aps && n_aps > 0u) ? ((n_aps > DIJUN_NLP_MAX_WIFI_APS) ? DIJUN_NLP_MAX_WIFI_APS : n_aps) : 0u;
    res->last_fix_ap_count = c;
    if (c > 0u) {
        memcpy(res->last_fix_aps, aps, c * sizeof(DijunNlpWifiAp));
    }
}

static int nlp_may_reuse_last_fix(const DijunNlpResolver *res,
                                  const DijunNlpWifiAp *aps, uint32_t n_aps,
                                  uint64_t now_mono_ms, DijunNlpFix *out_fix)
{
    if (!res || !out_fix || !res->has_last_fix || n_aps == 0u || !aps || res->last_fix_ap_count == 0u) {
        return 0;
    }
    if (now_mono_ms < res->last_resolve_mono_ms) return 0;
    uint64_t age_ms = now_mono_ms - res->last_resolve_mono_ms;
    if (age_ms > 30000ULL) return 0;

    double sum_min = 0.0, sum_max = 0.0;
    int top_old_idx = 0, top_new_idx = 0;
    for (uint32_t i = 0u; i < res->last_fix_ap_count; ++i) {
        if (nlp_ap_eff_score_dbm(&res->last_fix_aps[i]) >
            nlp_ap_eff_score_dbm(&res->last_fix_aps[top_old_idx])) {
            top_old_idx = (int)i;
        }
    }
    for (uint32_t i = 0u; i < n_aps; ++i) {
        if (nlp_ap_eff_score_dbm(&aps[i]) > nlp_ap_eff_score_dbm(&aps[top_new_idx])) {
            top_new_idx = (int)i;
        }
    }
    if (strcasecmp(aps[top_new_idx].bssid, res->last_fix_aps[top_old_idx].bssid) != 0) {
        return 0;
    }
    if (abs(aps[top_new_idx].rssi_dbm - res->last_fix_aps[top_old_idx].rssi_dbm) > 8) {
        return 0;
    }
    uint8_t matched_old[DIJUN_NLP_MAX_WIFI_APS];
    memset(matched_old, 0, sizeof(matched_old));
    for (uint32_t i = 0u; i < n_aps && i < DIJUN_NLP_MAX_WIFI_APS; ++i) {
        int s_new = nlp_ap_eff_score_dbm(&aps[i]);
        if (s_new < -95) s_new = -95;
        if (s_new > -35) s_new = -35;
        double w_new = pow(10.0, ((double)s_new + 95.0) / 25.0);
        int found = -1;
        for (uint32_t j = 0u; j < res->last_fix_ap_count && j < DIJUN_NLP_MAX_WIFI_APS; ++j) {
            if (strcasecmp(aps[i].bssid, res->last_fix_aps[j].bssid) == 0) {
                found = (int)j;
                break;
            }
        }
        if (found >= 0) {
            matched_old[found] = 1u;
            int s_old = nlp_ap_eff_score_dbm(&res->last_fix_aps[found]);
            if (s_old < -95) s_old = -95;
            if (s_old > -35) s_old = -35;
            double w_old = pow(10.0, ((double)s_old + 95.0) / 25.0);
            sum_min += (w_new < w_old) ? w_new : w_old;
            sum_max += (w_new > w_old) ? w_new : w_old;
        } else {
            sum_max += w_new;
        }
    }
    for (uint32_t j = 0u; j < res->last_fix_ap_count && j < DIJUN_NLP_MAX_WIFI_APS; ++j) {
        if (!matched_old[j]) {
            int s_old = nlp_ap_eff_score_dbm(&res->last_fix_aps[j]);
            if (s_old < -95) s_old = -95;
            if (s_old > -35) s_old = -35;
            sum_max += pow(10.0, ((double)s_old + 95.0) / 25.0);
        }
    }
    if (sum_max <= 0.0 || (sum_min / sum_max) < 0.70) return 0;

    *out_fix = res->last_fix;
    out_fix->accuracy_m += 1.5f * ((float)age_ms / 1000.0f);
    return 1;
}

int dijun_nlp_resolve_local(DijunNlpResolver *res, uint64_t now_mono_ms, int64_t now_utc_ms,
                            DijunNlpFix *out_fix)
{
    if (!res || !out_fix || !res->cfg.enabled) return -1;
    memset(out_fix, 0, sizeof(*out_fix));

    DijunNlpWifiAp aps[DIJUN_NLP_MAX_WIFI_APS];
    DijunNlpCellInfo cells[DIJUN_NLP_MAX_CELLS];
    uint32_t n_aps   = read_wifi_aps(res, aps, DIJUN_NLP_MAX_WIFI_APS);
    uint32_t n_cells = read_cells(res, cells, DIJUN_NLP_MAX_CELLS);
    res->last_n_aps   = n_aps;
    res->last_n_cells = n_cells;

    if ((n_aps > 0u || n_cells > 0u) &&
        resolve_from_cache(res, aps, n_aps, cells, n_cells, now_utc_ms, out_fix) == 0) {
        res->tier1_hits++;
        nlp_save_last_fix(res, out_fix, aps, n_aps, now_mono_ms);
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "tier1_cache");
        return 0;
    }
    if (resolve_from_anchor(res, out_fix) == 0) {
        update_trusted_ref(res, out_fix->latitude, out_fix->longitude, now_utc_ms);
        nlp_save_last_fix(res, out_fix, aps, n_aps, now_mono_ms);
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "anchor");
        return 0;
    }
    if (nlp_may_reuse_last_fix(res, aps, n_aps, now_mono_ms, out_fix)) {
        enrich_fix_altitude(res, out_fix);
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "last_fix");
        return 0;
    }
    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "local_miss");
    return -1;
}

int dijun_nlp_resolve(DijunNlpResolver *res, uint64_t now_mono_ms, int64_t now_utc_ms,
                      DijunNlpFix *out_fix)
{
    if (!res || !out_fix || !res->cfg.enabled) return -1;
    memset(out_fix, 0, sizeof(*out_fix));

    (void)dijun_nlp_reload_privacy_conf(res, 0);

    DijunNlpWifiAp aps[DIJUN_NLP_MAX_WIFI_APS];
    DijunNlpCellInfo cells[DIJUN_NLP_MAX_CELLS];
    /* First perform strictly read-only AP harvest; only consider throttled active scan if L1 misses */
    uint32_t n_aps   = read_wifi_aps_ex(res, now_mono_ms, now_utc_ms, 0, aps, DIJUN_NLP_MAX_WIFI_APS);
    uint32_t n_cells = read_cells(res, cells, DIJUN_NLP_MAX_CELLS);
    res->last_n_aps   = n_aps;
    res->last_n_cells = n_cells;

    /* L1: <10ms zero-network 4096-point O(1) FNV-1a hashed LRU cache */
    if ((n_aps > 0u || n_cells > 0u) &&
        resolve_from_cache(res, aps, n_aps, cells, n_cells, now_utc_ms, out_fix) == 0) {
        res->tier1_hits++;
        nlp_save_last_fix(res, out_fix, aps, n_aps, now_mono_ms);
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "tier1_cache");
        return 0;
    }

    /* Master Privacy Gate: when offline_privacy_mode=1, HARD-BLOCK all outbound queries & active scans (0 B) */
    if (res->cfg.offline_privacy_mode) {
        res->privacy_blocked_queries++;
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "privacy_block");
    } else {
        /* S2 controlled on-demand multi-AP scan when <=1 AP cached and all 6 gates allow */
        if (n_aps <= 1u && dijun_nlp_should_trigger_active_scan(res, n_aps, now_mono_ms)) {
            n_aps = read_wifi_aps_ex(res, now_mono_ms, now_utc_ms, 1, aps, DIJUN_NLP_MAX_WIFI_APS);
            res->last_n_aps = n_aps;
            if ((n_aps > 0u || n_cells > 0u) &&
                resolve_from_cache(res, aps, n_aps, cells, n_cells, now_utc_ms, out_fix) == 0) {
                res->tier1_hits++;
                nlp_save_last_fix(res, out_fix, aps, n_aps, now_mono_ms);
                copy_str(res->last_err_stage, sizeof(res->last_err_stage), "tier1_cache");
                return 0;
            }
        } else if (n_aps <= 1u && res->cfg.active_scan_enabled &&
                   res->active_location_request &&
                   !(res->cancel_fn && res->cancel_fn(res->cancel_user)) &&
                   dijun_nlp_probe_screen_on(res) &&
                   res->last_active_scan_mono_ms != 0ULL) {
            res->active_scan_throttled++;
        }

        /* Disabled by default (allow_container_assist = 0) to guarantee zero Android container coupling */
        if (res->cfg.allow_container_assist && (n_aps > 0u || n_cells > 0u)) {
            uint32_t min_t2 = (res->cfg.tier2_min_interval_ms >= DIJUN_NLP_TIER2_MIN_MS)
                                  ? res->cfg.tier2_min_interval_ms
                                  : DIJUN_NLP_TIER2_MIN_MS;
            if (res->last_tier2_query_mono_ms == 0ULL ||
                (now_mono_ms >= res->last_tier2_query_mono_ms &&
                 (now_mono_ms - res->last_tier2_query_mono_ms) >= (uint64_t)min_t2)) {
                res->last_tier2_query_mono_ms = (now_mono_ms > 0ULL) ? now_mono_ms : 1ULL;
                if (query_os4_container_nlp(res, aps, n_aps, cells, n_cells, out_fix) == 0) {
                    res->tier2_hits++;
                    cache_writeback_fix(res, aps, n_aps, cells, n_cells, out_fix, now_utc_ms);
                    update_trusted_ref(res, out_fix->latitude, out_fix->longitude, now_utc_ms);
                    nlp_save_last_fix(res, out_fix, aps, n_aps, now_mono_ms);
                    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "container_ok");
                    return 0;
                }
            } else {
                res->tier2_throttled++;
            }
        }

        /* Layered online geolocation: L2-A (BeaconDB considerIp:false) -> L2-B (Optional Amap/Tencent) ->
         * L3 (Scheme-B China-direct-first IP fallback with >300km soft consistency demotion) */
        if (res->cfg.allow_public_api &&
            (res->dns_offline_until_mono_ms == 0ULL ||
             now_mono_ms >= res->dns_offline_until_mono_ms)) {
            uint64_t req_gap_ms = res->has_last_fix ? (uint64_t)res->cfg.min_query_interval_ms
                                                    : (res->cfg.min_query_interval_ms < 3000u
                                                           ? (uint64_t)res->cfg.min_query_interval_ms
                                                           : 3000ULL);
            if (res->last_api_query_mono_ms == 0ULL ||
                (now_mono_ms >= res->last_api_query_mono_ms &&
                 (now_mono_ms - res->last_api_query_mono_ms) >= req_gap_ms)) {
                res->last_api_query_mono_ms = (now_mono_ms > 0ULL) ? now_mono_ms : 1ULL;
                int api_ok = -1;
                int tried_api = 0;
                DijunNlpFix deferred_ip;
                memset(&deferred_ip, 0, sizeof(deferred_ip));
                int has_deferred_ip = 0;

                if (n_aps > 0u || n_cells > 0u) {
                    tried_api = 1;
                    /* Retry Mode A 0600 vault load if domestic keys are still empty (handles early-boot race). */
                    if (!is_safe_api_key(res->cfg.amap_network_api_key) &&
                        !is_safe_api_key(res->cfg.tencent_network_api_key) &&
                        (res->last_vault_retry_mono_ms == 0ULL ||
                         (now_mono_ms >= res->last_vault_retry_mono_ms &&
                          (now_mono_ms - res->last_vault_retry_mono_ms) >= 60000ULL))) {
                        res->last_vault_retry_mono_ms = (now_mono_ms > 0ULL) ? now_mono_ms : 1ULL;
                        (void)dijun_nlp_merge_location_keys(res, NULL);
                    }
                    int has_domestic_keys = (is_safe_api_key(res->cfg.amap_network_api_key) ||
                                             is_safe_api_key(res->cfg.tencent_network_api_key)) ? 1 : 0;
                    int prov_is_default_beacondb =
                        (res->cfg.geolocate_provider[0] == '\0' ||
                         strcasecmp(res->cfg.geolocate_provider, "beacondb") == 0) ? 1 : 0;
                    int prefer_domestic_keys =
                        (has_domestic_keys && prov_is_default_beacondb &&
                         !is_safe_api_key(res->cfg.geolocate_api_key)) ? 1 : 0;

                    if (prefer_domestic_keys) {
                        /* Prefer domestic high-accuracy Amap/Tencent Wi-Fi+Cell NLP when valid keys exist. */
                        api_ok = query_l2b_optional_key_apis(res, now_mono_ms, aps, n_aps, cells, n_cells, out_fix);
                        if (api_ok != 0 &&
                            (res->dns_offline_until_mono_ms == 0ULL ||
                             now_mono_ms >= res->dns_offline_until_mono_ms)) {
                            api_ok = query_public_geolocate_api(res, now_mono_ms, aps, n_aps, cells, n_cells, out_fix,
                                                                &deferred_ip, &has_deferred_ip);
                        }
                    } else {
                        /* No domestic keys (or explicit provider/key override): configured provider first, then L2-B. */
                        api_ok = query_public_geolocate_api(res, now_mono_ms, aps, n_aps, cells, n_cells, out_fix,
                                                            &deferred_ip, &has_deferred_ip);
                        if (api_ok != 0 &&
                            (res->dns_offline_until_mono_ms == 0ULL ||
                             now_mono_ms >= res->dns_offline_until_mono_ms)) {
                            api_ok = query_l2b_optional_key_apis(res, now_mono_ms, aps, n_aps, cells, n_cells, out_fix);
                        }
                    }
                }
                if (api_ok != 0 &&
                    (res->dns_offline_until_mono_ms == 0ULL ||
                     now_mono_ms >= res->dns_offline_until_mono_ms)) {
                    /* L3: Scheme-B China-direct-first IP city fallback */
                    int has_l3_cfg = (is_safe_api_key(res->cfg.tencent_ip_api_key) ||
                                      is_safe_api_key(res->cfg.amap_ip_api_key) ||
                                      (res->cfg.fallback_host[0] != '\0' && res->cfg.fallback_port != 0u));
                    if (has_l3_cfg) {
                        api_ok = query_fallback_http_api(res, now_mono_ms, now_utc_ms, out_fix);
                    } else if (!tried_api) {
                        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "no_aps_cells");
                    }
                }
                if (api_ok != 0 && has_deferred_ip) {
                    /* Last-resort fallback if L2-B & L3 all failed but L2-A returned an IP fallback */
                    if (!ip_candidate_is_soft_consistent(res, &deferred_ip, now_utc_ms)) {
                        res->ip_soft_demoted_cnt++;
                        deferred_ip.accuracy_m   = DIJUN_NLP_IP_MAX_ACC_M;
                        deferred_ip.soft_demoted = 1;
                    }
                    *out_fix = deferred_ip;
                    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "api_ipf");
                    api_ok = 0;
                }
                if (api_ok == 0) {
                    res->tier3_hits++;
                    cache_writeback_fix(res, aps, n_aps, cells, n_cells, out_fix, now_utc_ms);
                    if (out_fix->source == DIJUN_NLP_SRC_API) {
                        update_trusted_ref(res, out_fix->latitude, out_fix->longitude, now_utc_ms);
                    }
                    nlp_save_last_fix(res, out_fix, aps, n_aps, now_mono_ms);
                    return 0;
                }
            } else {
                copy_str(res->last_err_stage, sizeof(res->last_err_stage), "rate_limited");
            }
        } else {
            copy_str(res->last_err_stage, sizeof(res->last_err_stage),
                     (n_aps == 0u && n_cells == 0u) ? "no_aps_cells" : "api_disabled");
        }
    }

    if (resolve_from_anchor(res, out_fix) == 0) {
        update_trusted_ref(res, out_fix->latitude, out_fix->longitude, now_utc_ms);
        nlp_save_last_fix(res, out_fix, aps, n_aps, now_mono_ms);
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "anchor");
        return 0;
    }

    if (nlp_may_reuse_last_fix(res, aps, n_aps, now_mono_ms, out_fix)) {
        enrich_fix_altitude(res, out_fix);
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "last_fix");
        return 0;
    }
    return -1;
}

uint64_t dijun_nlp_compute_epo_backoff_ms(int fail_streak, uint32_t base_ms, uint32_t max_ms)
{
    uint64_t cap = (max_ms >= DIJUN_NLP_EPO_RETRY_MAX_MS)
                       ? (uint64_t)max_ms
                       : (uint64_t)DIJUN_NLP_EPO_RETRY_MAX_MS;
    uint64_t b = (base_ms > 0u) ? (uint64_t)base_ms : 10000ULL;
    if (b > cap) return cap;
    int shift = (fail_streak < 0) ? 0 : ((fail_streak > 20) ? 20 : fail_streak);
    uint64_t delay = b;
    for (int i = 0; i < shift; ++i) {
        if (delay >= cap / 2ULL) return cap;
        delay *= 2ULL;
    }
    return (delay > cap) ? cap : delay;
}
