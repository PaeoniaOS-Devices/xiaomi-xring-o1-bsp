/* SPDX-License-Identifier: Apache-2.0
 * dijun_nlp_resolver.c - Track 5 Zero-Container Four-Tier Native Location Resolver
 *
 *   - Default allow_container_assist = 0 (false): zero AnCo / Android container dependency.
 *   - Read-only nl80211 NL80211_CMD_GET_SCAN first (zero TRIGGER_SCAN storm) + 4096-entry O(1)
 *     FNV-1a LRU offline cache.
 *   - Dual-stack AF_UNSPEC (IPv6 + IPv4) + HTTPS TLS :443 online geolocation via dynamic
 *     libcurl_shared.z.so (with BeaconDB + Amap / Tencent / UnwiredLabs providers and
 *     closed-form Krasovsky-1940 gcj02_to_wgs84() WGS-84 normalization).
 *   - MediaTek unauthenticated HTTPS :443 6h QEPO/EPO.DAT downloader writing atomically to
 *     /data/vendor/gnss/EPO.DAT (+ Sidecar mirror).
 *
 * ZERO fchmod(), ZERO abort(), ZERO emutls, ZERO raw MAC/IMEI PII logs.
 */
#define _GNU_SOURCE
#include "dijun_nlp_resolver.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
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

#define KRASOVSKY_A  6378245.0
#define KRASOVSKY_EE 0.00669342162296594323
#define DIJUN_PI     3.14159265358979323846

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

/* ==================== Closed-Form Krasovsky-1940 GCJ-02 <-> WGS-84 ==================== */

int dijun_nlp_is_out_of_china(double lat, double lon)
{
    if (lon < 72.004 || lon > 137.8347) return 1;
    if (lat < 0.8293 || lat > 55.8271) return 1;
    return 0;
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

void dijun_nlp_gcj02_to_wgs84(double gcj_lat, double gcj_lon,
                              double *out_wgs_lat, double *out_wgs_lon)
{
    if (!out_wgs_lat || !out_wgs_lon) return;
    if (dijun_nlp_is_out_of_china(gcj_lat, gcj_lon)) {
        *out_wgs_lat = gcj_lat;
        *out_wgs_lon = gcj_lon;
        return;
    }
    /* 3-step exact fixed-point Newton iteration: < 0.001m (< 1mm) residual across China */
    double wlat = gcj_lat;
    double wlon = gcj_lon;
    for (int i = 0; i < 3; ++i) {
        double est_glat = 0.0, est_glon = 0.0;
        dijun_nlp_wgs84_to_gcj02(wlat, wlon, &est_glat, &est_glon);
        wlat -= (est_glat - gcj_lat);
        wlon -= (est_glon - gcj_lon);
    }
    *out_wgs_lat = wlat;
    *out_wgs_lon = wlon;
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

static int read_small_file(const char *path, char *buf, size_t buf_sz)
{
    if (!path || !path[0] || !buf || buf_sz < 2u) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, buf_sz - 1u);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

static int json_find_number(const char *json, const char *key, double *out_val)
{
    if (!json || !key || !out_val) return -1;
    char needle[64];
    int nlen = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nlen <= 0 || (size_t)nlen >= sizeof(needle)) return -1;
    const char *p = strstr(json, needle);
    if (!p) return -1;
    p += nlen;
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (*p != ':') return -1;
    p++;
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (*p == '"') p++;
    if (!*p || (*p != '-' && *p != '+' && !isdigit((unsigned char)*p))) return -1;
    char *end = NULL;
    double v = strtod(p, &end);
    if (end == p || !isfinite(v)) return -1;
    *out_val = v;
    return 0;
}

static int json_find_bool(const char *json, const char *key, int *out_val)
{
    if (!json || !key || !out_val) return -1;
    char needle[64];
    int nlen = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nlen <= 0 || (size_t)nlen >= sizeof(needle)) return -1;
    const char *p = strstr(json, needle);
    if (!p) return -1;
    p += nlen;
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (*p != ':') return -1;
    p++;
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (strncmp(p, "true", 4) == 0 || *p == '1') {
        *out_val = 1;
        return 0;
    }
    if (strncmp(p, "false", 5) == 0 || *p == '0') {
        *out_val = 0;
        return 0;
    }
    return -1;
}

static int json_find_string(const char *json, const char *key, char *out, size_t out_sz)
{
    if (!json || !key || !out || out_sz < 2u) return -1;
    char needle[64];
    int nlen = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (nlen <= 0 || (size_t)nlen >= sizeof(needle)) return -1;
    const char *p = strstr(json, needle);
    if (!p) return -1;
    p += nlen;
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (*p != ':') return -1;
    p++;
    while (*p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    if (*p != '"') return -1;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1u < out_sz) {
        if (*p == '\\' && p[1] != '\0') p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return (*p == '"') ? 0 : -1;
}

int dijun_nlp_parse_provider_response(const char *body, const char *provider,
                                      double *out_lat, double *out_lon,
                                      double *out_alt, int *out_has_alt,
                                      float *out_acc)
{
    if (!body || !out_lat || !out_lon || !out_acc) return -1;
    double lat = 0.0, lon = 0.0, alt = 0.0, acc = 85.0;
    int has_alt = 0;
    int is_gcj02 = 0;

    /* Reject explicit error payloads such as {"success":false} or {"error":...} */
    int succ_flag = 1;
    if (json_find_bool(body, "success", &succ_flag) == 0 && !succ_flag) {
        return -1;
    }

    if (provider && (strcasecmp(provider, "amap") == 0 || strcasecmp(provider, "tencent") == 0)) {
        is_gcj02 = 1;
    }
    char ctype[32] = {0};
    if (json_find_string(body, "coord_type", ctype, sizeof(ctype)) == 0 ||
        json_find_string(body, "crs", ctype, sizeof(ctype)) == 0) {
        if (strcasestr(ctype, "gcj") != NULL) is_gcj02 = 1;
        else if (strcasestr(ctype, "wgs") != NULL) is_gcj02 = 0;
    }

    /* Support Amap style: {"status":"1","result":{"location":"lon,lat","radius":"35"}}
     * AND ipinfo style: {"loc":"lat,lon"} */
    char loc_pair[96] = {0};
    int parsed_coords = 0;
    if (json_find_string(body, "location", loc_pair, sizeof(loc_pair)) == 0) {
        double p_lon = 0.0, p_lat = 0.0;
        if (sscanf(loc_pair, " %lf , %lf", &p_lon, &p_lat) == 2) {
            lon = p_lon;
            lat = p_lat;
            parsed_coords = 1;
        }
    } else if (json_find_string(body, "loc", loc_pair, sizeof(loc_pair)) == 0) {
        double p_lat = 0.0, p_lon = 0.0;
        if (sscanf(loc_pair, " %lf , %lf", &p_lat, &p_lon) == 2) {
            lat = p_lat;
            lon = p_lon;
            parsed_coords = 1;
        }
    }

    if (!parsed_coords) {
        const char *loc_obj = strstr(body, "\"location\"");
        const char *scan = loc_obj ? loc_obj : body;
        if (json_find_number(scan, "lat", &lat) != 0 &&
            json_find_number(scan, "latitude", &lat) != 0 &&
            json_find_number(body, "lat", &lat) != 0 &&
            json_find_number(body, "latitude", &lat) != 0) {
            return -1;
        }
        if (json_find_number(scan, "lng", &lon) != 0 &&
            json_find_number(scan, "lon", &lon) != 0 &&
            json_find_number(scan, "longitude", &lon) != 0 &&
            json_find_number(body, "lng", &lon) != 0 &&
            json_find_number(body, "lon", &lon) != 0 &&
            json_find_number(body, "longitude", &lon) != 0) {
            return -1;
        }
    }

    if ((json_find_number(body, "alt", &alt) == 0 ||
         json_find_number(body, "altitude", &alt) == 0 ||
         json_find_number(body, "elevation", &alt) == 0) &&
        is_valid_altitude(alt)) {
        has_alt = 1;
    }
    if (json_find_number(body, "accuracy", &acc) != 0 &&
        json_find_number(body, "radius", &acc) != 0) {
        acc = 85.0;
    }
    if (acc < 8.0) acc = 8.0;

    if (is_gcj02) {
        double wlat = lat, wlon = lon;
        dijun_nlp_gcj02_to_wgs84(lat, lon, &wlat, &wlon);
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
    cfg->qepo_enabled           = 1;
    cfg->fallback_delay_ms      = 150u;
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
    copy_str(cfg->fallback_scheme,    sizeof(cfg->fallback_scheme),    "https");
    copy_str(cfg->fallback_host,      sizeof(cfg->fallback_host),      "free.freeipapi.com");
    cfg->fallback_port          = 443u;
    copy_str(cfg->fallback_path,      sizeof(cfg->fallback_path),      "/api/v1/json");
    copy_str(cfg->qepo_primary_url,   sizeof(cfg->qepo_primary_url),   DIJUN_NLP_QEPO_PRIMARY_URL);
    copy_str(cfg->qepo_fallback_url,  sizeof(cfg->qepo_fallback_url),  DIJUN_NLP_QEPO_FALLBACK_URL);
    copy_str(cfg->epo_output_path,    sizeof(cfg->epo_output_path),    DIJUN_NLP_EPO_DEFAULT_PATH);
    copy_str(cfg->epo_mirror_path,    sizeof(cfg->epo_mirror_path),    DIJUN_NLP_EPO_MIRROR_PATH);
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
        if (json_find_string(entry_buf, "fp", hstr, sizeof(hstr)) == 0 &&
            json_find_number(entry_buf, "lat", &lat) == 0 &&
            json_find_number(entry_buf, "lon", &lon) == 0) {
            (void)json_find_number(entry_buf, "alt", &alt);
            (void)json_find_number(entry_buf, "acc", &acc);
            (void)json_find_number(entry_buf, "ts", &ts);
            uint64_t fph = strtoull(hstr, NULL, 16);
            if (fph != 0ULL && is_valid_wgs84(lat, lon, (float)acc)) {
                DijunNlpCacheEntry *e = &res->cache[res->cache_count++];
                e->fp_hash    = fph;
                e->latitude   = lat;
                e->longitude  = lon;
                e->altitude   = is_valid_altitude(alt) ? alt : 0.0;
                e->accuracy_m = (float)acc;
                e->updated_ms = (int64_t)ts;
                e->lru_seq    = ++res->lru_counter;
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
    (void)mkdir(dir, 0755);
}

static int atomic_write_binary(const char *target_path, const void *data, size_t len, mode_t mode)
{
    if (!target_path || !target_path[0] || !data || len == 0u) return -1;
    ensure_parent_dir_path(target_path);
    char tmp_path[DIJUN_NLP_PATH_MAX + 24];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", target_path, (int)getpid());
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    int rc = write_all_fd(fd, data, len);
    close(fd);
    if (rc != 0 || rename(tmp_path, target_path) != 0) {
        (void)unlink(tmp_path);
        return -1;
    }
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
    for (uint32_t i = 0; ok && i < res->cache_count; ++i) {
        if ((size_t)pos + 180u >= sizeof(chunk)) {
            if (write_all_fd(fd, chunk, (size_t)pos) != 0) {
                ok = 0;
                break;
            }
            pos = 0;
        }
        const DijunNlpCacheEntry *e = &res->cache[i];
        int w = snprintf(chunk + pos, sizeof(chunk) - (size_t)pos,
                         "%s{\"fp\":\"%016llx\",\"lat\":%.6f,\"lon\":%.6f,\"alt\":%.1f,\"acc\":%.1f,\"ts\":%lld}\n",
                         (i > 0u) ? "," : "",
                         (unsigned long long)e->fp_hash,
                         e->latitude, e->longitude, e->altitude, e->accuracy_m,
                         (long long)e->updated_ms);
        if (w <= 0 || (size_t)(pos + w) >= sizeof(chunk)) {
            ok = 0;
            break;
        }
        pos += w;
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

int dijun_nlp_reload_privacy_conf(DijunNlpResolver *res, int force)
{
    if (!res || !res->cfg.privacy_conf_path[0]) return 0;
    struct stat st;
    if (stat(res->cfg.privacy_conf_path, &st) != 0) {
        if (res->privacy_conf_present) {
            res->privacy_conf_present = 0;
            res->privacy_conf_mtime_sec = 0;
            res->privacy_conf_mtime_nsec = 0;
        }
        return 0;
    }
    if (!force && res->privacy_conf_present &&
        st.st_mtim.tv_sec == res->privacy_conf_mtime_sec &&
        st.st_mtim.tv_nsec == res->privacy_conf_mtime_nsec) {
        return 0;
    }
    res->privacy_conf_present = 1;
    res->privacy_conf_mtime_sec = st.st_mtim.tv_sec;
    res->privacy_conf_mtime_nsec = st.st_mtim.tv_nsec;

    char buf[512];
    if (read_small_file(res->cfg.privacy_conf_path, buf, sizeof(buf)) <= 0) return 0;
    if (strstr(buf, "offline_privacy_mode=1") != NULL ||
        strstr(buf, "offline_privacy_mode=true") != NULL ||
        strstr(buf, "pure_offline_mode=1") != NULL) {
        res->cfg.offline_privacy_mode = 1;
        return 1;
    }
    if (strstr(buf, "offline_privacy_mode=0") != NULL ||
        strstr(buf, "offline_privacy_mode=false") != NULL ||
        strstr(buf, "pure_offline_mode=0") != NULL) {
        res->cfg.offline_privacy_mode = 0;
        return 1;
    }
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
        if (json_find_bool(buf, "qepo_enabled", &b) == 0) res->cfg.qepo_enabled = b;
        if (json_find_number(buf, "nlp_fallback_delay_ms", &d) == 0 && d >= 0.0 && d <= 60000.0) {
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
        (void)json_find_string(buf, "fallback_scheme",    res->cfg.fallback_scheme,    sizeof(res->cfg.fallback_scheme));
        (void)json_find_string(buf, "fallback_host",      res->cfg.fallback_host,      sizeof(res->cfg.fallback_host));
        (void)json_find_string(buf, "fallback_path",      res->cfg.fallback_path,      sizeof(res->cfg.fallback_path));
        (void)json_find_string(buf, "qepo_primary_url",   res->cfg.qepo_primary_url,   sizeof(res->cfg.qepo_primary_url));
        (void)json_find_string(buf, "qepo_fallback_url",  res->cfg.qepo_fallback_url,  sizeof(res->cfg.qepo_fallback_url));
        (void)json_find_string(buf, "epo_output_path",    res->cfg.epo_output_path,    sizeof(res->cfg.epo_output_path));
        (void)json_find_string(buf, "epo_mirror_path",    res->cfg.epo_mirror_path,    sizeof(res->cfg.epo_mirror_path));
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

    (void)dijun_nlp_reload_privacy_conf(res, 1);
    load_cache_file(res);
    return 0;
}

static int normalize_mac(const char *in, char out[20])
{
    if (!in) return -1;
    int hex_cnt = 0;
    char clean[18];
    int ci = 0;
    for (const char *p = in; *p && ci < 17; ++p) {
        if (isxdigit((unsigned char)*p)) {
            clean[ci++] = (char)tolower((unsigned char)*p);
            hex_cnt++;
        } else if (*p == ':' || *p == '-') {
            clean[ci++] = ':';
        }
    }
    clean[ci] = '\0';
    if (hex_cnt != 12 || ci != 17) return -1;
    if (strcmp(clean, "00:00:00:00:00:00") == 0 || strcmp(clean, "ff:ff:ff:ff:ff:ff") == 0) {
        return -1;
    }
    memcpy(out, clean, 18);
    return 0;
}

/* Read-only nl80211 NL80211_CMD_GET_SCAN (NEVER triggers active RF scan!) */
static uint32_t harvest_nl80211_scan_aps(DijunNlpWifiAp *aps, uint32_t cur_cnt, uint32_t max_aps)
{
    if (!aps || cur_cnt >= max_aps) return cur_cnt;
    const char *dis = getenv("DIJUN_NLP_DISABLE_NL80211");
    if (dis && dis[0] == '1') return cur_cnt;

    char ifbuf[32] = {0};
    if (read_small_file("/sys/class/net/wlan0/ifindex", ifbuf, sizeof(ifbuf)) <= 0) {
        return cur_cnt;
    }
    uint32_t ifidx = (uint32_t)strtoul(ifbuf, NULL, 10);
    if (ifidx == 0u) return cur_cnt;

    int nl = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (nl < 0) return cur_cnt;

    struct sockaddr_nl local_nl;
    memset(&local_nl, 0, sizeof(local_nl));
    local_nl.nl_family = AF_NETLINK;
    if (bind(nl, (const struct sockaddr *)&local_nl, sizeof(local_nl)) != 0) {
        close(nl);
        return cur_cnt;
    }

    struct {
        struct nlmsghdr   nlh;
        struct genlmsghdr gnlh;
        struct nlattr     nla;
        char              fam[12];
    } fam_req;
    memset(&fam_req, 0, sizeof(fam_req));
    fam_req.nlh.nlmsg_len   = NLMSG_LENGTH(GENL_HDRLEN + NLA_HDRLEN + 8);
    fam_req.nlh.nlmsg_type  = GENL_ID_CTRL;
    fam_req.nlh.nlmsg_flags = NLM_F_REQUEST;
    fam_req.nlh.nlmsg_seq   = 1u;
    fam_req.gnlh.cmd        = CTRL_CMD_GETFAMILY;
    fam_req.gnlh.version    = 1u;
    fam_req.nla.nla_len     = NLA_HDRLEN + 8;
    fam_req.nla.nla_type    = CTRL_ATTR_FAMILY_NAME;
    memcpy(fam_req.fam, "nl80211", 8);

    if (send(nl, &fam_req, fam_req.nlh.nlmsg_len, 0) < 0) {
        close(nl);
        return cur_cnt;
    }

    uint8_t rbuf[8192];
    struct pollfd pfd = { .fd = nl, .events = POLLIN, .revents = 0 };
    uint16_t fam_id = 0u;
    if (poll(&pfd, 1, 60) > 0) {
        ssize_t rn = recv(nl, rbuf, sizeof(rbuf), 0);
        if (rn >= (ssize_t)NLMSG_SPACE(GENL_HDRLEN)) {
            struct nlmsghdr *nh = (struct nlmsghdr *)rbuf;
            if (NLMSG_OK(nh, (size_t)rn) && nh->nlmsg_type == GENL_ID_CTRL) {
                uint8_t *attr_p = (uint8_t *)NLMSG_DATA(nh) + GENL_HDRLEN;
                int rem = (int)nh->nlmsg_len - (int)NLMSG_LENGTH(GENL_HDRLEN);
                while (rem >= (int)NLA_HDRLEN) {
                    struct nlattr *na = (struct nlattr *)attr_p;
                    if (na->nla_len < NLA_HDRLEN || na->nla_len > rem) break;
                    if ((na->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID &&
                        na->nla_len >= NLA_HDRLEN + 2) {
                        memcpy(&fam_id, attr_p + NLA_HDRLEN, 2);
                        break;
                    }
                    int step = NLA_ALIGN(na->nla_len);
                    attr_p += step;
                    rem    -= step;
                }
            }
        }
    }
    if (fam_id == 0u) {
        close(nl);
        return cur_cnt;
    }

    struct {
        struct nlmsghdr   nlh;
        struct genlmsghdr gnlh;
        struct nlattr     nla;
        uint32_t          ifindex;
    } scan_req;
    memset(&scan_req, 0, sizeof(scan_req));
    scan_req.nlh.nlmsg_len   = NLMSG_LENGTH(GENL_HDRLEN + NLA_HDRLEN + 4);
    scan_req.nlh.nlmsg_type  = fam_id;
    scan_req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    scan_req.nlh.nlmsg_seq   = 2u;
    scan_req.gnlh.cmd        = NL80211_CMD_GET_SCAN;
    scan_req.gnlh.version    = 1u;
    scan_req.nla.nla_len     = NLA_HDRLEN + 4;
    scan_req.nla.nla_type    = NL80211_ATTR_IFINDEX;
    scan_req.ifindex         = ifidx;

    if (send(nl, &scan_req, scan_req.nlh.nlmsg_len, 0) < 0) {
        close(nl);
        return cur_cnt;
    }

    int loops = 0;
    bool done = false;
    while (!done && loops++ < 16 && cur_cnt < max_aps) {
        pfd.revents = 0;
        if (poll(&pfd, 1, 60) <= 0) break;
        ssize_t rn = recv(nl, rbuf, sizeof(rbuf), 0);
        if (rn <= 0) break;
        size_t rem_nl = (size_t)rn;
        for (struct nlmsghdr *nh = (struct nlmsghdr *)rbuf;
             NLMSG_OK(nh, rem_nl);
             nh = NLMSG_NEXT(nh, rem_nl)) {
            if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR) {
                done = true;
                break;
            }
            if (nh->nlmsg_len < NLMSG_LENGTH(GENL_HDRLEN)) continue;
            uint8_t *ap = (uint8_t *)NLMSG_DATA(nh) + GENL_HDRLEN;
            int arem = (int)nh->nlmsg_len - (int)NLMSG_LENGTH(GENL_HDRLEN);
            while (arem >= (int)NLA_HDRLEN && cur_cnt < max_aps) {
                struct nlattr *na = (struct nlattr *)ap;
                if (na->nla_len < NLA_HDRLEN || na->nla_len > arem) break;
                if ((na->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_BSS) {
                    uint8_t *bp = ap + NLA_HDRLEN;
                    int brem = (int)na->nla_len - (int)NLA_HDRLEN;
                    uint8_t mac[6] = {0};
                    bool has_mac = false;
                    int32_t rssi_dbm = -70;
                    int32_t freq_mhz = 2412;
                    while (brem >= (int)NLA_HDRLEN) {
                        struct nlattr *ba = (struct nlattr *)bp;
                        if (ba->nla_len < NLA_HDRLEN || ba->nla_len > brem) break;
                        uint16_t bt = ba->nla_type & NLA_TYPE_MASK;
                        if (bt == NL80211_BSS_BSSID && ba->nla_len >= NLA_HDRLEN + 6) {
                            memcpy(mac, bp + NLA_HDRLEN, 6);
                            has_mac = true;
                        } else if (bt == NL80211_BSS_FREQUENCY && ba->nla_len >= NLA_HDRLEN + 4) {
                            uint32_t fv = 0;
                            memcpy(&fv, bp + NLA_HDRLEN, 4);
                            if (fv >= 2400u && fv <= 7125u) freq_mhz = (int32_t)fv;
                        } else if (bt == NL80211_BSS_SIGNAL_MBM && ba->nla_len >= NLA_HDRLEN + 4) {
                            int32_t mbm = 0;
                            memcpy(&mbm, bp + NLA_HDRLEN, 4);
                            rssi_dbm = mbm / 100;
                        }
                        int bstep = NLA_ALIGN(ba->nla_len);
                        bp   += bstep;
                        brem -= bstep;
                    }
                    if (has_mac) {
                        char mstr[20], norm[20];
                        snprintf(mstr, sizeof(mstr), "%02x:%02x:%02x:%02x:%02x:%02x",
                                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                        if (normalize_mac(mstr, norm) == 0) {
                            uint64_t h = dijun_nlp_fnv1a64(norm, strlen(norm));
                            bool dup = false;
                            for (uint32_t k = 0; k < cur_cnt; ++k) {
                                if (aps[k].bssid_hash == h) { dup = true; break; }
                            }
                            if (!dup) {
                                copy_str(aps[cur_cnt].bssid, sizeof(aps[cur_cnt].bssid), norm);
                                aps[cur_cnt].bssid_hash = h;
                                aps[cur_cnt].rssi_dbm   = (rssi_dbm < -110 || rssi_dbm > -10) ? -70 : rssi_dbm;
                                aps[cur_cnt].freq_mhz   = freq_mhz;
                                cur_cnt++;
                            }
                        }
                    }
                }
                int step = NLA_ALIGN(na->nla_len);
                ap   += step;
                arem -= step;
            }
        }
    }
    close(nl);
    return cur_cnt;
}

static uint32_t read_wifi_aps(const DijunNlpResolver *res, DijunNlpWifiAp *aps, uint32_t max_aps)
{
    uint32_t cnt = harvest_nl80211_scan_aps(aps, 0u, max_aps);
    char buf[4096];
    if (cnt < max_aps && read_small_file(res->cfg.wifi_scan_path, buf, sizeof(buf)) > 0) {
        char *p = buf;
        while (*p && cnt < max_aps) {
            char *eol = strchr(p, '\n');
            if (eol) *eol++ = '\0';
            char raw_mac[32] = {0};
            int rssi = -65;
            int freq = 2412;
            if (sscanf(p, " %31[^,\t ] , %d , %d", raw_mac, &rssi, &freq) >= 1 ||
                sscanf(p, " %31s %d %d", raw_mac, &rssi, &freq) >= 1) {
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
                        aps[cnt].freq_mhz   = (freq >= 2400 && freq <= 7125) ? freq : 2412;
                        cnt++;
                    }
                }
            }
            if (!eol) break;
            p = eol;
        }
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
        if (read_small_file(candidates[ci], buf, sizeof(buf)) <= 0) continue;
        char *p = buf;
        while (*p && cnt < max_cells) {
            char *eol = strchr(p, '\n');
            if (eol) *eol++ = '\0';
            int mcc = 0, mnc = 0, lac = 0, col5 = -85, col6 = -85;
            long long cid = 0;
            int nf = sscanf(p, " %d , %d , %d , %lld , %d , %d", &mcc, &mnc, &lac, &cid, &col5, &col6);
            if (nf >= 4 && mcc > 0 && cid > 0) {
                int dbm = -85;
                if (nf >= 6 && col6 <= -30 && col6 >= -140) {
                    dbm = col6;
                } else if (nf >= 5 && col5 <= -30 && col5 >= -140) {
                    dbm = col5;
                }
                cells[cnt].mcc        = mcc;
                cells[cnt].mnc        = mnc;
                cells[cnt].lac        = lac;
                cells[cnt].cid        = (int64_t)cid;
                cells[cnt].signal_dbm = dbm;
                char key[64];
                int klen = snprintf(key, sizeof(key), "cell:%d:%d:%d:%lld", mcc, mnc, lac, cid);
                cells[cnt].cell_hash = dijun_nlp_fnv1a64(key, (size_t)(klen > 0 ? klen : 0));
                cnt++;
            }
            if (!eol) break;
            p = eol;
        }
    }
    return cnt;
}

static int read_baro_isa_altitude_m(const DijunNlpResolver *res, double *out_alt_m)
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
        if (read_small_file(candidates[i], buf, sizeof(buf)) <= 0) continue;
        double v1 = 0.0, v2 = 0.0;
        int n = sscanf(buf, " %lf , %lf", &v1, &v2);
        if (n >= 2 && v1 >= 200.0 && v1 <= 1200.0 && is_valid_altitude(v2)) {
            *out_alt_m = v2;
            return 0;
        }
        if (n == 1 && is_valid_altitude(v1)) {
            *out_alt_m = v1;
            return 0;
        }
    }
    return -1;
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

static void upsert_cache_entry(DijunNlpResolver *res, uint64_t fp_hash,
                               double lat, double lon, double alt, float acc, int64_t ts_ms)
{
    if (!fp_hash || !is_valid_wgs84(lat, lon, acc)) return;
    double safe_alt = is_valid_altitude(alt) ? alt : 0.0;
    int existing = hash_index_lookup(res, fp_hash);
    if (existing >= 0) {
        DijunNlpCacheEntry *e = &res->cache[existing];
        /* Never degrade an accurate GNSS/Wi-Fi BSSID entry (<500m) with a coarse IP fix (>=500m) */
        if (acc >= DIJUN_NLP_COARSE_ACC_M && e->accuracy_m < DIJUN_NLP_COARSE_ACC_M) {
            return;
        }
        e->latitude   = lat;
        e->longitude  = lon;
        e->altitude   = safe_alt;
        e->accuracy_m = acc;
        e->updated_ms = ts_ms;
        e->lru_seq    = ++res->lru_counter;
        return;
    }

    uint32_t slot = res->cache_count;
    bool evicted = false;
    if (slot >= DIJUN_NLP_MAX_CACHE) {
        slot = 0u;
        for (uint32_t i = 1u; i < DIJUN_NLP_MAX_CACHE; ++i) {
            if (res->cache[i].updated_ms < res->cache[slot].updated_ms ||
                (res->cache[i].updated_ms == res->cache[slot].updated_ms &&
                 res->cache[i].lru_seq < res->cache[slot].lru_seq)) {
                slot = i;
            }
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

    if (evicted) {
        hash_index_rebuild(res);
    } else {
        hash_index_insert(res, fp_hash, slot);
    }
}

void dijun_nlp_learn_from_hw_fix(DijunNlpResolver *res, double lat, double lon,
                                 double alt, float accuracy_m, int64_t now_utc_ms)
{
    if (!res || !res->cfg.enabled || accuracy_m > 35.0f || !is_valid_wgs84(lat, lon, accuracy_m)) {
        return;
    }
    DijunNlpWifiAp aps[DIJUN_NLP_MAX_WIFI_APS];
    DijunNlpCellInfo cells[DIJUN_NLP_MAX_CELLS];
    uint32_t n_aps   = read_wifi_aps(res, aps, DIJUN_NLP_MAX_WIFI_APS);
    uint32_t n_cells = read_cells(res, cells, DIJUN_NLP_MAX_CELLS);
    if (n_aps == 0u && n_cells == 0u) return;

    float wifi_acc = (accuracy_m < 10.0f) ? 10.0f : accuracy_m;
    float cell_acc = 200.0f;
    for (uint32_t i = 0; i < n_aps; ++i) {
        upsert_cache_entry(res, aps[i].bssid_hash, lat, lon, alt, wifi_acc, now_utc_ms);
    }
    for (uint32_t i = 0; i < n_cells; ++i) {
        upsert_cache_entry(res, cells[i].cell_hash, lat, lon, alt, cell_acc, now_utc_ms);
    }
    save_cache_file(res);
}

static int cache_entry_is_expired_coarse(const DijunNlpCacheEntry *e, int64_t now_utc_ms)
{
    if (!e || e->accuracy_m < DIJUN_NLP_COARSE_ACC_M) return 0;
    if (e->updated_ms <= 0 || now_utc_ms <= e->updated_ms) return 0;
    return ((now_utc_ms - e->updated_ms) > DIJUN_NLP_COARSE_TTL_MS) ? 1 : 0;
}

static int resolve_from_cache(DijunNlpResolver *res,
                              const DijunNlpWifiAp *aps, uint32_t n_aps,
                              const DijunNlpCellInfo *cells, uint32_t n_cells,
                              int64_t now_utc_ms,
                              DijunNlpFix *out_fix)
{
    double wsum = 0.0, lat_sum = 0.0, lon_sum = 0.0, alt_sum = 0.0, alt_wsum = 0.0;
    float best_acc = DIJUN_NLP_IP_CLAMP_ACC_M;
    int has_precise_ap = 0;
    uint32_t m_aps = 0u, m_cells = 0u;

    /* First detect whether any non-expired Wi-Fi AP has a precise (<500m) entry */
    for (uint32_t i = 0; i < n_aps; ++i) {
        int idx = hash_index_lookup(res, aps[i].bssid_hash);
        if (idx >= 0) {
            const DijunNlpCacheEntry *e = &res->cache[idx];
            if (!cache_entry_is_expired_coarse(e, now_utc_ms) &&
                e->accuracy_m < DIJUN_NLP_COARSE_ACC_M) {
                has_precise_ap = 1;
                break;
            }
        }
    }

    for (uint32_t i = 0; i < n_aps; ++i) {
        int idx = hash_index_lookup(res, aps[i].bssid_hash);
        if (idx >= 0) {
            DijunNlpCacheEntry *e = &res->cache[idx];
            if (cache_entry_is_expired_coarse(e, now_utc_ms)) continue;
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
            if (cache_entry_is_expired_coarse(e, now_utc_ms)) continue;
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

    /* Only grant multi-AP 12m tightening when matched APs are genuinely precise (<= 100m) */
    if (m_aps >= 3u && best_acc <= 100.0f && best_acc > 12.0f) {
        best_acc = 12.0f;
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
    if (!is_valid_wgs84(out_fix->latitude, out_fix->longitude, out_fix->accuracy_m)) return -1;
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

    char url[512];
    if (full_url_override && full_url_override[0]) {
        copy_str(url, sizeof(url), full_url_override);
    } else {
        const char *sch = (scheme && scheme[0]) ? scheme : ((port == 443u) ? "https" : "http");
        int is_v6_lit = (strchr(host, ':') != NULL && host[0] != '[');
        snprintf(url, sizeof(url), "%s://%s%s%s:%u%s",
                 sch, is_v6_lit ? "[" : "", host, is_v6_lit ? "]" : "",
                 (unsigned)port, (path && path[0]) ? path : "/");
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

    if (!host || !host[0] || port == 0u) return -1;
    char raw_req[3072];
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

static int query_public_geolocate_api(DijunNlpResolver *res,
                                      const DijunNlpWifiAp *aps, uint32_t n_aps,
                                      const DijunNlpCellInfo *cells, uint32_t n_cells,
                                      DijunNlpFix *out_fix)
{
    if (!res->cfg.allow_public_api || !res->cfg.geolocate_host[0] || res->cfg.geolocate_port == 0u) {
        return -1;
    }
    if (n_aps == 0u && n_cells == 0u) return -1;

    char path_with_key[256];
    if (res->cfg.geolocate_api_key[0] && strchr(res->cfg.geolocate_path, '?') == NULL) {
        snprintf(path_with_key, sizeof(path_with_key), "%s?key=%s",
                 res->cfg.geolocate_path[0] ? res->cfg.geolocate_path : "/v1/geolocate",
                 res->cfg.geolocate_api_key);
    } else {
        copy_str(path_with_key, sizeof(path_with_key),
                 res->cfg.geolocate_path[0] ? res->cfg.geolocate_path : "/v1/geolocate");
    }

    char body[2048];
    int bpos = snprintf(body, sizeof(body), "{\"considerIp\":true");
    if (n_aps > 0u && bpos > 0 && (size_t)bpos + 32u < sizeof(body)) {
        bpos += snprintf(body + bpos, sizeof(body) - (size_t)bpos, ",\"wifiAccessPoints\":[");
        for (uint32_t i = 0; i < n_aps && (size_t)bpos + 96u < sizeof(body); ++i) {
            bpos += snprintf(body + bpos, sizeof(body) - (size_t)bpos,
                             "%s{\"macAddress\":\"%s\",\"signalStrength\":%d,\"frequency\":%d}",
                             (i > 0u) ? "," : "", aps[i].bssid, aps[i].rssi_dbm, aps[i].freq_mhz);
        }
        bpos += snprintf(body + bpos, sizeof(body) - (size_t)bpos, "]");
    }
    if (n_cells > 0u && bpos > 0 && (size_t)bpos + 32u < sizeof(body)) {
        bpos += snprintf(body + bpos, sizeof(body) - (size_t)bpos, ",\"cellTowers\":[");
        for (uint32_t i = 0; i < n_cells && (size_t)bpos + 128u < sizeof(body); ++i) {
            bpos += snprintf(body + bpos, sizeof(body) - (size_t)bpos,
                             "%s{\"mobileCountryCode\":%d,\"mobileNetworkCode\":%d,\"locationAreaCode\":%d,\"cellId\":%lld,\"signalStrength\":%d}",
                             (i > 0u) ? "," : "", cells[i].mcc, cells[i].mnc, cells[i].lac,
                             (long long)cells[i].cid, cells[i].signal_dbm);
        }
        bpos += snprintf(body + bpos, sizeof(body) - (size_t)bpos, "]");
    }
    if (bpos <= 0 || (size_t)bpos + 4u >= sizeof(body)) return -1;
    bpos += snprintf(body + bpos, sizeof(body) - (size_t)bpos, "}");

    uint8_t resp[4096];
    size_t rlen = 0u;
    uint32_t tmo = res->cfg.http_timeout_ms > 0u ? res->cfg.http_timeout_ms : 3000u;
    if (execute_web_request(res, res->cfg.geolocate_scheme, res->cfg.geolocate_host,
                            res->cfg.geolocate_port, path_with_key, NULL,
                            "POST", "application/json", body, (size_t)bpos, tmo,
                            resp, sizeof(resp) - 1u, &rlen) != 0) {
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "api_net");
        return -1;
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

    /* Detect BeaconDB / MLS IP fallback ("fallback":"ipf") or coarse >5000m response */
    char fb_tag[32] = {0};
    int is_ip_fallback = 0;
    if ((json_find_string((const char *)resp, "fallback", fb_tag, sizeof(fb_tag)) == 0 && fb_tag[0] != '\0') ||
        acc > 5000.0f) {
        is_ip_fallback = 1;
    }

    out_fix->latitude            = lat;
    out_fix->longitude           = lon;
    out_fix->altitude            = alt;
    out_fix->has_altitude        = has_alt;
    if (is_ip_fallback) {
        if (acc < DIJUN_NLP_COARSE_ACC_M || acc > DIJUN_NLP_IP_CLAMP_ACC_M) {
            acc = DIJUN_NLP_IP_CLAMP_ACC_M;
        }
        out_fix->accuracy_m          = acc;
        out_fix->vertical_accuracy_m = has_alt ? 25.0f : 50.0f;
        out_fix->source              = DIJUN_NLP_SRC_IP;
        out_fix->matched_aps         = 0u;
        out_fix->matched_cells       = 0u;
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "api_ipf");
    } else {
        out_fix->accuracy_m          = acc;
        out_fix->vertical_accuracy_m = has_alt ? 20.0f : 50.0f;
        out_fix->source              = DIJUN_NLP_SRC_API;
        out_fix->matched_aps         = n_aps;
        out_fix->matched_cells       = n_cells;
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "api_ok");
    }
    enrich_fix_altitude(res, out_fix);
    return 0;
}

static int try_parse_ip_geo_response(const DijunNlpResolver *res, const char *resp_str, DijunNlpFix *out_fix)
{
    double lat = 0.0, lon = 0.0, alt = 0.0;
    int has_alt = 0;
    float acc = DIJUN_NLP_IP_CLAMP_ACC_M;
    if (dijun_nlp_parse_provider_response(resp_str, NULL, &lat, &lon, &alt, &has_alt, &acc) != 0) {
        return -1;
    }
    if (acc < DIJUN_NLP_COARSE_ACC_M || acc > DIJUN_NLP_IP_CLAMP_ACC_M) {
        acc = DIJUN_NLP_IP_CLAMP_ACC_M;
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
    enrich_fix_altitude(res, out_fix);
    return 0;
}

static int query_fallback_http_api(DijunNlpResolver *res, DijunNlpFix *out_fix)
{
    if (!res->cfg.allow_public_api || !res->cfg.fallback_host[0] || res->cfg.fallback_port == 0u) {
        return -1;
    }
    if (res->cancel_fn && res->cancel_fn(res->cancel_user)) {
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "canceled");
        return -1;
    }
    uint8_t resp[4096];
    size_t rlen = 0u;
    uint32_t tmo = res->cfg.http_timeout_ms > 0u ? res->cfg.http_timeout_ms : 3000u;

    /* 1. Try configured primary fallback endpoint first (preserves deterministic local/mock unit tests) */
    if (execute_web_request(res, res->cfg.fallback_scheme, res->cfg.fallback_host,
                            res->cfg.fallback_port,
                            res->cfg.fallback_path[0] ? res->cfg.fallback_path : "/api/v1/json",
                            NULL, "GET", NULL, NULL, 0u, tmo,
                            resp, sizeof(resp) - 1u, &rlen) == 0) {
        resp[rlen] = '\0';
        if (try_parse_ip_geo_response(res, (const char *)resp, out_fix) == 0) {
            copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_primary_ok");
            return 0;
        }
    }

    /* 2. For real HTTPS :443 mode, cascade across resilient unauthenticated dual-stack TLS :443 endpoints.
     *    If all endpoints fail (e.g. offline), strictly return -1 (Fail-Closed, zero fake coordinates). */
    const int is_https_public = (res->cfg.fallback_port == 443u &&
                                 strcasecmp(res->cfg.fallback_scheme, "https") == 0);
    if (!is_https_public) {
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_fail");
        return -1;
    }

    static const char *const k_cascade_urls[] = {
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
        if (strstr(k_cascade_urls[i], res->cfg.fallback_host) != NULL) {
            continue; /* already attempted as primary above */
        }
        rlen = 0u;
        if (execute_web_request(res, "https", NULL, 443u, NULL, k_cascade_urls[i],
                                "GET", NULL, NULL, 0u, cascade_tmo,
                                resp, sizeof(resp) - 1u, &rlen) == 0) {
            resp[rlen] = '\0';
            if (try_parse_ip_geo_response(res, (const char *)resp, out_fix) == 0) {
                copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_cascade_ok");
                return 0;
            }
        }
    }
    copy_str(res->last_err_stage, sizeof(res->last_err_stage), "ip_all_fail");
    return -1;
}

/* ==================== MediaTek 6h HTTPS :443 QEPO/EPO.DAT Ephemeris ==================== */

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

static void mirror_epo_siblings(const DijunNlpResolver *res, const void *buf, size_t len)
{
    char hal_path[DIJUN_NLP_PATH_MAX + 16];
    if (derive_epohal_path(res->cfg.epo_output_path, hal_path, sizeof(hal_path))) {
        (void)atomic_write_binary(hal_path, buf, len, 0644);
    }
    if (res->cfg.epo_mirror_path[0] &&
        strcmp(res->cfg.epo_mirror_path, res->cfg.epo_output_path) != 0) {
        (void)atomic_write_binary(res->cfg.epo_mirror_path, buf, len, 0644);
        if (derive_epohal_path(res->cfg.epo_mirror_path, hal_path, sizeof(hal_path))) {
            (void)atomic_write_binary(hal_path, buf, len, 0644);
        }
    }
}

static void sync_fresh_epo_mirrors_from_disk(const DijunNlpResolver *res, size_t file_sz)
{
    if (!res || file_sz < DIJUN_NLP_EPO_RECORD_BYTES || file_sz > (512u * 1024u)) return;
    int need_sync = 0;
    char hal_path[DIJUN_NLP_PATH_MAX + 16];
    struct stat mst;
    if (res->cfg.epo_mirror_path[0] &&
        strcmp(res->cfg.epo_mirror_path, res->cfg.epo_output_path) != 0) {
        if (stat(res->cfg.epo_mirror_path, &mst) != 0 || (size_t)mst.st_size != file_sz) {
            need_sync = 1;
        } else if (derive_epohal_path(res->cfg.epo_mirror_path, hal_path, sizeof(hal_path)) &&
                   (stat(hal_path, &mst) != 0 || (size_t)mst.st_size != file_sz)) {
            need_sync = 1;
        }
    }
    if (!need_sync) return;

    int fd = open(res->cfg.epo_output_path, O_RDONLY | O_CLOEXEC);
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
    if (off == file_sz) {
        mirror_epo_siblings(res, buf, off);
    }
    free(buf);
}

int dijun_nlp_maybe_refresh_epo(DijunNlpResolver *res, uint64_t now_mono_ms, int64_t now_utc_ms)
{
    if (!res || !res->cfg.enabled || !res->cfg.qepo_enabled) return -ENOENT;
    (void)dijun_nlp_reload_privacy_conf(res, 0);
    if (res->cfg.offline_privacy_mode) {
        res->privacy_blocked_queries++;
        res->last_epo_rc = -EPERM;
        return -EPERM;
    }
    if (!res->cfg.epo_output_path[0]) return -EINVAL;
    if (res->cancel_fn && res->cancel_fn(res->cancel_user)) {
        res->last_epo_rc = -ECANCELED;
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
            return 0;
        }
        int64_t file_ms = (int64_t)st.st_mtime * 1000LL;
        if (now_utc_ms >= file_ms && (uint64_t)(now_utc_ms - file_ms) < (uint64_t)interval_ms) {
            sync_fresh_epo_mirrors_from_disk(res, (size_t)st.st_size);
            res->last_epo_rc = 0;
            res->last_epo_bytes = (size_t)st.st_size;
            return 0; /* Fresh EPO.DAT already on disk */
        }
    }

    /* Rate-limit failed retry attempts to once per 60s */
    if (res->last_qepo_attempt_mono_ms != 0ULL &&
        now_mono_ms >= res->last_qepo_attempt_mono_ms &&
        (now_mono_ms - res->last_qepo_attempt_mono_ms) < 60000ULL) {
        res->last_epo_rc = -EAGAIN;
        return -EAGAIN;
    }
    res->last_qepo_attempt_mono_ms = (now_mono_ms > 0ULL) ? now_mono_ms : 1ULL;

    const size_t max_epo = 512u * 1024u;
    uint8_t *buf = (uint8_t *)malloc(max_epo);
    if (!buf) return -ENOMEM;

    const char *urls[2] = {
        res->cfg.qepo_primary_url,
        res->cfg.qepo_fallback_url,
    };
    uint32_t tmo = res->cfg.http_timeout_ms > 5000u ? res->cfg.http_timeout_ms : 6000u;
    int saved_ok = 0;
    size_t saved_bytes = 0u;

    for (int i = 0; i < 2; ++i) {
        if (!urls[i] || !urls[i][0]) continue;
        if (i == 1 && urls[0] && strcmp(urls[1], urls[0]) == 0) continue;
        if (res->cancel_fn && res->cancel_fn(res->cancel_user)) break;
        size_t got = 0u;
        if (execute_web_request(res, "https", NULL, 443u, NULL, urls[i],
                                "GET", NULL, NULL, 0u, tmo,
                                buf, max_epo, &got) == 0 &&
            got >= DIJUN_NLP_EPO_RECORD_BYTES &&
            (got % DIJUN_NLP_EPO_RECORD_BYTES) == 0u) {
            if (atomic_write_binary(res->cfg.epo_output_path, buf, got, 0644) == 0) {
                mirror_epo_siblings(res, buf, got);
                res->qepo_downloads++;
                res->last_qepo_ok_utc_ms = (uint64_t)(now_utc_ms > 0 ? now_utc_ms : 1);
                saved_ok = 1;
                saved_bytes = got;
                break;
            }
        }
    }

    free(buf);
    if (!saved_ok) {
        res->qepo_failures++;
        res->last_epo_rc = -EIO;
        res->last_epo_bytes = 0u;
        return -EIO;
    }
    res->last_epo_rc = 0;
    res->last_epo_bytes = saved_bytes;
    return 0;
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

static void cache_writeback_fix(DijunNlpResolver *res,
                                const DijunNlpWifiAp *aps, uint32_t n_aps,
                                const DijunNlpCellInfo *cells, uint32_t n_cells,
                                const DijunNlpFix *fix, int64_t now_utc_ms)
{
    if (!fix || fix->accuracy_m > 2000.0f) return;
    for (uint32_t i = 0; i < n_aps; ++i) {
        upsert_cache_entry(res, aps[i].bssid_hash,
                           fix->latitude, fix->longitude,
                           fix->altitude, fix->accuracy_m, now_utc_ms);
    }
    for (uint32_t i = 0; i < n_cells; ++i) {
        upsert_cache_entry(res, cells[i].cell_hash,
                           fix->latitude, fix->longitude,
                           fix->altitude, fix->accuracy_m, now_utc_ms);
    }
    if (n_aps > 0u || n_cells > 0u) {
        save_cache_file(res);
    }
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
        res->last_fix             = *out_fix;
        res->has_last_fix         = 1;
        res->last_resolve_mono_ms = now_mono_ms;
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "tier1_cache");
        return 0;
    }
    if (resolve_from_anchor(res, out_fix) == 0) {
        res->last_fix             = *out_fix;
        res->has_last_fix         = 1;
        res->last_resolve_mono_ms = now_mono_ms;
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "anchor");
        return 0;
    }
    if (res->has_last_fix && now_mono_ms >= res->last_resolve_mono_ms &&
        (now_mono_ms - res->last_resolve_mono_ms) <= 60000ULL) {
        *out_fix = res->last_fix;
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
    uint32_t n_aps   = read_wifi_aps(res, aps, DIJUN_NLP_MAX_WIFI_APS);
    uint32_t n_cells = read_cells(res, cells, DIJUN_NLP_MAX_CELLS);
    res->last_n_aps   = n_aps;
    res->last_n_cells = n_cells;

    /* Tier 1: <10ms zero-network 4096-point O(1) FNV-1a hashed LRU cache */
    if ((n_aps > 0u || n_cells > 0u) &&
        resolve_from_cache(res, aps, n_aps, cells, n_cells, now_utc_ms, out_fix) == 0) {
        res->tier1_hits++;
        res->last_fix             = *out_fix;
        res->has_last_fix         = 1;
        res->last_resolve_mono_ms = now_mono_ms;
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "tier1_cache");
        return 0;
    }

    /* Master Privacy Gate: when offline_privacy_mode=1, HARD-BLOCK all outbound queries (0 B) */
    if (res->cfg.offline_privacy_mode) {
        res->privacy_blocked_queries++;
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "privacy_block");
    } else {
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
                    res->last_fix             = *out_fix;
                    res->has_last_fix         = 1;
                    res->last_resolve_mono_ms = now_mono_ms;
                    return 0;
                }
            } else {
                res->tier2_throttled++;
            }
        }

        /* Tier 2 Native Online: Dual-Stack AF_UNSPEC + HTTPS TLS :443 Geolocation */
        if (res->cfg.allow_public_api) {
            uint64_t req_gap_ms = res->has_last_fix ? (uint64_t)res->cfg.min_query_interval_ms
                                                    : (res->cfg.min_query_interval_ms < 3000u
                                                           ? (uint64_t)res->cfg.min_query_interval_ms
                                                           : 3000ULL);
            if (res->last_api_query_mono_ms == 0ULL ||
                (now_mono_ms >= res->last_api_query_mono_ms &&
                 (now_mono_ms - res->last_api_query_mono_ms) >= req_gap_ms)) {
                res->last_api_query_mono_ms = (now_mono_ms > 0ULL) ? now_mono_ms : 1ULL;
                int api_ok = -1;
                if (n_aps > 0u || n_cells > 0u) {
                    api_ok = query_public_geolocate_api(res, aps, n_aps, cells, n_cells, out_fix);
                }
                if (api_ok != 0) {
                    api_ok = query_fallback_http_api(res, out_fix);
                }
                if (api_ok == 0) {
                    res->tier3_hits++;
                    cache_writeback_fix(res, aps, n_aps, cells, n_cells, out_fix, now_utc_ms);
                    res->last_fix             = *out_fix;
                    res->has_last_fix         = 1;
                    res->last_resolve_mono_ms = now_mono_ms;
                    return 0;
                }
            } else {
                copy_str(res->last_err_stage, sizeof(res->last_err_stage), "rate_limited");
            }
        }
    }

    if (resolve_from_anchor(res, out_fix) == 0) {
        res->last_fix             = *out_fix;
        res->has_last_fix         = 1;
        res->last_resolve_mono_ms = now_mono_ms;
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "anchor");
        return 0;
    }

    if (res->has_last_fix && now_mono_ms >= res->last_resolve_mono_ms &&
        (now_mono_ms - res->last_resolve_mono_ms) <= 60000ULL) {
        *out_fix = res->last_fix;
        enrich_fix_altitude(res, out_fix);
        copy_str(res->last_err_stage, sizeof(res->last_err_stage), "last_fix");
        return 0;
    }
    return -1;
}
