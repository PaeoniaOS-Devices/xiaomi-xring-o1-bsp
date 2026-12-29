/* SPDX-License-Identifier: Apache-2.0
 * test_r3p1_h2_gnss_s2_scheme_b_nlp_and_multiap.c
 *
 * Batch P1 / R3.1-H2 (S2 Scheme-B): Comprehensive host verification suite
 * covering:
 *   T1: BeaconDB mandatory "considerIp":false, 0 hardcoded 2412 freq, 0 api.vore.top,
 *       0 hardcoded OEM/vendor keys, API key injection defense.
 *   T2: GCJ-02 -> WGS-84 (<0.5m across China), out-of-China identity, BD-09 -> WGS-84,
 *       NaN/Inf/out-of-range rejection.
 *   T3: Amap /v3/ip rectangle & /position + Tencent /ws/location/v1/ip & /network +
 *       China-direct keyless JSON schemas (uapis.cn / v2.xxapi.cn / api.myip.la) + negatives.
 *   T4: Layered L1 -> L2-A -> L2-B -> L3 Scheme-B ordering (personal keys -> China-direct
 *       keyless -> overseas last) and deferred ipf anti-hijack.
 *   T5: Source-level hard gates: L1 disk persistence ONLY for HW GNSS <= 30m, legacy
 *       1500m poison auto-purge on load, IP 0 cache / 0 AGPS / honest 5000..25000m.
 *   T6: >300km cross-source soft consistency demotion + ZERO MCC=460 hard block
 *       (overseas roaming / foreign SIM / domestic SIM abroad all work).
 *   T7: offline_privacy_mode=1 (0 B outbound + 0 active scan) + screen-off / inactive /
 *       >=2 AP / <60s cooldown active scan policy gates (#10B deep sleep protection).
 *   T8: nl80211 GET_INTERFACE real 2.4/5/6GHz frequency fill (0 hardcoded 2412),
 *       controlled TRIGGER_SCAN multi-AP expansion, EPERM/EBUSY graceful fallback,
 *       4-thread TSan concurrency stress, and global fd_delta == 0.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dijun_nlp_resolver.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/nl80211.h>
#include <math.h>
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
#include <sys/types.h>
#include <unistd.h>

static atomic_int g_pass = 0;
static atomic_int g_fail = 0;

#define CHECK(cond, msg)                                                                \
    do {                                                                                \
        if (cond) {                                                                     \
            atomic_fetch_add(&g_pass, 1);                                               \
        } else {                                                                        \
            atomic_fetch_add(&g_fail, 1);                                               \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));           \
        }                                                                               \
    } while (0)

static int count_open_fds(void)
{
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    int cnt = 0;
    struct dirent *de = NULL;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        cnt++;
    }
    closedir(d);
    return cnt - 1;
}

static void mkdir_p(const char *path)
{
    char tmp[512];
    size_t n = strlen(path);
    if (n == 0u || n >= sizeof(tmp)) return;
    memcpy(tmp, path, n + 1u);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static int write_text_file(const char *path, const char *txt)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t len = strlen(txt);
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, txt + off, len - off);
        if (w <= 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int read_file_alloc(const char *path, char **out_buf, size_t *out_len)
{
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0u;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 || st.st_size > 2 * 1024 * 1024) {
        close(fd);
        return -1;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1u);
    if (!buf) {
        close(fd);
        return -1;
    }
    size_t off = 0u;
    while (off < sz) {
        ssize_t n = read(fd, buf + off, sz - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        off += (size_t)n;
    }
    close(fd);
    buf[off] = '\0';
    *out_buf = buf;
    if (out_len) *out_len = off;
    return 0;
}

/* ==================== Recording Mock HTTP Transport ==================== */

#define MAX_REC_REQS 24

typedef struct {
    int   count;
    char  urls[MAX_REC_REQS][2560];
    char  methods[MAX_REC_REQS][12];
    char  bodies[MAX_REC_REQS][1024];
    /* Mode switches for targeted scenarios */
    int   mode;
    const char *fixed_body;
    int   fixed_code;
} MockNetCtx;

static int mock_net_transport(const char *url, const char *method, const char *content_type,
                              const void *req_body, size_t req_len, uint32_t timeout_ms,
                              uint8_t *resp_buf, size_t resp_cap, size_t *out_resp_len,
                              int *out_http_status, void *user)
{
    (void)content_type;
    (void)timeout_ms;
    MockNetCtx *ctx = (MockNetCtx *)user;
    if (ctx && ctx->count < MAX_REC_REQS) {
        int idx = ctx->count;
        snprintf(ctx->urls[idx], sizeof(ctx->urls[idx]), "%s", url ? url : "");
        snprintf(ctx->methods[idx], sizeof(ctx->methods[idx]), "%s", method ? method : "");
        size_t bl = (req_body && req_len > 0u) ? req_len : 0u;
        if (bl >= sizeof(ctx->bodies[idx])) bl = sizeof(ctx->bodies[idx]) - 1u;
        if (bl > 0u) memcpy(ctx->bodies[idx], req_body, bl);
        ctx->bodies[idx][bl] = '\0';
    }
    if (ctx) ctx->count++;

    const char *reply = NULL;
    int code = 503;

    if (!ctx) return -1;
    if (ctx->mode == 0) {
        /* Fixed reply */
        reply = ctx->fixed_body;
        code  = ctx->fixed_code > 0 ? ctx->fixed_code : 200;
    } else if (ctx->mode == 1) {
        /* All fail (503) to record exact cascade URL order */
        reply = "{\"error\":true}";
        code  = 503;
    } else if (ctx->mode == 2) {
        /* BeaconDB returns 404 (considerIp:false), Amap L2-B succeeds (GCJ-02 Beijing) */
        if (url && strstr(url, "beacondb.net") != NULL) {
            reply = "{\"error\":{\"code\":404,\"message\":\"Not found\"}}";
            code  = 404;
        } else if (url && strstr(url, "apilocate.amap.com") != NULL) {
            double glat = 0.0, glon = 0.0;
            dijun_nlp_wgs84_to_gcj02(39.9042, 116.4074, &glat, &glon);
            static char abuf[256];
            snprintf(abuf, sizeof(abuf),
                     "{\"status\":\"1\",\"info\":\"OK\",\"result\":{\"location\":\"%.6f,%.6f\",\"radius\":\"45\"}}",
                     glon, glat);
            reply = abuf;
            code  = 200;
        }
    } else if (ctx->mode == 3) {
        /* BeaconDB 404, Amap L2-B 500, Tencent L2-B succeeds (GCJ-02 Shanghai) */
        if (url && strstr(url, "apis.map.qq.com") != NULL && strstr(url, "/network") != NULL) {
            double glat = 0.0, glon = 0.0;
            dijun_nlp_wgs84_to_gcj02(31.2304, 121.4737, &glat, &glon);
            static char tbuf[256];
            snprintf(tbuf, sizeof(tbuf),
                     "{\"status\":0,\"message\":\"success\",\"result\":{\"location\":{\"lat\":%.6f,\"lng\":%.6f,\"altitude\":18.5},\"accuracy\":38}}",
                     glat, glon);
            reply = tbuf;
            code  = 200;
        } else {
            reply = "{\"error\":{\"code\":404}}";
            code  = 404;
        }
    } else if (ctx->mode == 4) {
        /* BeaconDB ignores considerIp and injects Singapore ipf; uapis.cn returns Hangzhou WGS-84 */
        if (url && strstr(url, "beacondb.net") != NULL) {
            reply = "{\"location\":{\"lat\":1.3521,\"lng\":103.8198},\"accuracy\":1200.0,\"fallback\":\"ipf\"}";
            code  = 200;
        } else if (url && strstr(url, "uapis.cn") != NULL) {
            reply = "{\"ip\":\"223.5.5.5\",\"latitude\":30.287459,\"longitude\":120.153576}";
            code  = 200;
        }
    } else if (ctx->mode == 5) {
        /* Soft consistency test A: primary returns Singapore (>300km from Beijing ref),
         * second source (v2.xxapi.cn) returns Beijing (~8km <=300km) -> must pick Beijing! */
        if (url && strstr(url, "uapis.cn") != NULL) {
            reply = "{\"ip\":\"1.2.3.4\",\"latitude\":1.3521,\"longitude\":103.8198}";
            code  = 200;
        } else if (url && strstr(url, "v2.xxapi.cn") != NULL) {
            reply = "{\"code\":200,\"msg\":\"ok\",\"data\":{\"lat\":\"39.9500\",\"lng\":\"116.4100\"}}";
            code  = 200;
        }
    } else if (ctx->mode == 6) {
        /* Soft consistency test B (legitimate flight Beijing -> Tokyo with MCC=460 SIM):
         * ALL IP sources agree on Tokyo (~2100km > 300km) -> MUST NOT hard-block! */
        if (url && strstr(url, "uapis.cn") != NULL) {
            reply = "{\"ip\":\"203.0.113.10\",\"latitude\":35.6762,\"longitude\":139.6503}";
            code  = 200;
        } else if (url && strstr(url, "v2.xxapi.cn") != NULL) {
            reply = "{\"code\":200,\"data\":{\"lat\":\"35.6800\",\"lng\":\"139.6520\"}}";
            code  = 200;
        } else {
            reply = "{\"latitude\":35.6762,\"longitude\":139.6503}";
            code  = 200;
        }
    } else if (ctx->mode == 7) {
        /* Personal Tencent IP key succeeds first */
        if (url && strstr(url, "apis.map.qq.com") != NULL && strstr(url, "/ip") != NULL) {
            double glat = 0.0, glon = 0.0;
            dijun_nlp_wgs84_to_gcj02(22.5431, 114.0579, &glat, &glon);
            static char tip[256];
            snprintf(tip, sizeof(tip),
                     "{\"status\":0,\"message\":\"query ok\",\"result\":{\"location\":{\"lat\":%.6f,\"lng\":%.6f}}}",
                     glat, glon);
            reply = tip;
            code  = 200;
        }
    } else if (ctx->mode == 8) {
        /* Tencent IP key fails (status 120), Amap /v3/ip rectangle succeeds */
        if (url && strstr(url, "apis.map.qq.com") != NULL) {
            reply = "{\"status\":120,\"message\":\"key limit\"}";
            code  = 200;
        } else if (url && strstr(url, "restapi.amap.com") != NULL) {
            double glat = 0.0, glon = 0.0;
            dijun_nlp_wgs84_to_gcj02(30.5728, 104.0668, &glat, &glon);
            static char aip[256];
            snprintf(aip, sizeof(aip),
                     "{\"status\":\"1\",\"info\":\"OK\",\"infocode\":\"10000\","
                     "\"rectangle\":\"%.6f,%.6f;%.6f,%.6f\"}",
                     glon - 0.10, glat - 0.10, glon + 0.10, glat + 0.10);
            reply = aip;
            code  = 200;
        }
    }

    if (out_http_status) *out_http_status = code;
    if (!reply) {
        if (out_resp_len) *out_resp_len = 0u;
        return -1;
    }
    size_t n = strlen(reply);
    if (n >= resp_cap) n = resp_cap - 1u;
    memcpy(resp_buf, reply, n);
    resp_buf[n] = '\0';
    if (out_resp_len) *out_resp_len = n;
    return (code >= 200 && code < 300) ? 0 : -1;
}

/* ==================== T1: BeaconDB considerIp:false & Dead/Key Hygiene ==================== */

static void test_t1_beacondb_body_and_hygiene(const char *bsp_dir)
{
    DijunNlpWifiAp aps[3];
    memset(aps, 0, sizeof(aps));
    snprintf(aps[0].bssid, sizeof(aps[0].bssid), "00:11:22:33:44:01");
    aps[0].rssi_dbm = -52;
    aps[0].freq_mhz = 6155; /* 6 GHz */
    snprintf(aps[1].bssid, sizeof(aps[1].bssid), "00:11:22:33:44:02");
    aps[1].rssi_dbm = -61;
    aps[1].freq_mhz = 5745; /* 5 GHz */
    snprintf(aps[2].bssid, sizeof(aps[2].bssid), "00:11:22:33:44:03");
    aps[2].rssi_dbm = -70;
    aps[2].freq_mhz = 0;    /* unknown: MUST omit frequency, never fabricate 2412! */

    DijunNlpCellInfo cell;
    memset(&cell, 0, sizeof(cell));
    cell.mcc = 460; cell.mnc = 1; cell.lac = 4321; cell.cid = 123456; cell.signal_dbm = -82;

    char body[2048];
    int n = dijun_nlp_build_beacondb_body(aps, 3u, &cell, 1u, body, sizeof(body));
    CHECK(n > 0, "T1: build_beacondb_body succeeded");
    CHECK(strstr(body, "\"considerIp\":false") != NULL, "T1: BeaconDB body has mandatory considerIp:false");
    CHECK(strstr(body, "\"considerIp\":true") == NULL, "T1: BeaconDB body NEVER contains considerIp:true");
    CHECK(strstr(body, "\"frequency\":6155") != NULL, "T1: BeaconDB includes real 6GHz freq 6155");
    CHECK(strstr(body, "\"frequency\":5745") != NULL, "T1: BeaconDB includes real 5GHz freq 5745");
    CHECK(strstr(body, "2412") == NULL, "T1: BeaconDB omits unknown freq instead of fabricating 2412");
    CHECK(strstr(body, "{\"macAddress\":\"00:11:22:33:44:03\",\"signalStrength\":-70}") != NULL,
          "T1: unknown-freq AP serialized cleanly without frequency key");

    /* API key injection defense */
    char pathbuf[512], tbuf[512];
    CHECK(dijun_nlp_build_amap_position_path("", aps, 2u, NULL, 0u, pathbuf, sizeof(pathbuf)) < 0,
          "T1: empty Amap key rejected");
    CHECK(dijun_nlp_build_amap_position_path("abc&evil=1", aps, 2u, NULL, 0u, pathbuf, sizeof(pathbuf)) < 0,
          "T1: Amap key with '&' rejected");
    CHECK(dijun_nlp_build_amap_position_path("abc\r\nX:1", aps, 2u, NULL, 0u, pathbuf, sizeof(pathbuf)) < 0,
          "T1: Amap key with CRLF rejected");
    CHECK(dijun_nlp_build_tencent_network_body("bad\"key", aps, 2u, NULL, 0u, tbuf, sizeof(tbuf)) < 0,
          "T1: Tencent key with quote rejected");
    CHECK(dijun_nlp_build_amap_position_path("TEST_AMAP_KEY_01", aps, 2u, &cell, 1u, pathbuf, sizeof(pathbuf)) > 0 &&
              strstr(pathbuf, "key=TEST_AMAP_KEY_01") != NULL &&
              strstr(pathbuf, "%7C") != NULL,
          "T1: valid Amap /position URL built with RFC-safe %7C delimiter");
    CHECK(dijun_nlp_build_tencent_network_body("TEST-TENC-KEY_02", aps, 2u, &cell, 1u, tbuf, sizeof(tbuf)) > 0 &&
              strstr(tbuf, "\"key\":\"TEST-TENC-KEY_02\"") != NULL &&
              strstr(tbuf, "\"wifiinfo\":[") != NULL &&
              strstr(tbuf, "\"wifilist\"") == NULL &&
              strstr(tbuf, "\"cellinfo\":[{\"mcc\":460,") != NULL &&
              strstr(tbuf, "\"cellid\":") != NULL &&
              strstr(tbuf, "\"rss\":") != NULL,
          "T1: valid Tencent /network JSON built with official wifiinfo/cellid/rss fields");

    /* Zero api.vore.top residue in source + config, and zero hardcoded keys in nlp_config.json */
    if (bsp_dir && bsp_dir[0]) {
        const char *files[4] = {
            "gnss/dijun_nlp_resolver.c",
            "gnss/dijun_nlp_resolver.h",
            "gnss/dijun_gnss_bridge.c",
            "configs/nlp_config.json"
        };
        for (int i = 0; i < 4; ++i) {
            char p[512];
            snprintf(p, sizeof(p), "%s/%s", bsp_dir, files[i]);
            char *txt = NULL;
            size_t len = 0u;
            CHECK(read_file_alloc(p, &txt, &len) == 0 && txt != NULL, "T1: read bsp file for audit");
            if (txt) {
                CHECK(strstr(txt, "vore.top") == NULL, "T1: zero api.vore.top residue");
                if (i == 0) {
                    CHECK(strstr(txt, "\"considerIp\":true") == NULL,
                          "T1: zero considerIp:true in dijun_nlp_resolver.c");
                }
                if (i == 3) {
                    CHECK(strstr(txt, "\"fallback_host\": \"uapis.cn\"") != NULL,
                          "T1: nlp_config.json defaults to China-direct uapis.cn");
                    CHECK(strstr(txt, "\"amap_network_api_key\": \"\"") != NULL &&
                          strstr(txt, "\"tencent_network_api_key\": \"\"") != NULL &&
                          strstr(txt, "\"tencent_ip_api_key\": \"\"") != NULL &&
                          strstr(txt, "\"amap_ip_api_key\": \"\"") != NULL &&
                          strstr(txt, "\"geolocate_api_key\": \"\"") != NULL,
                          "T1: nlp_config.json has 5 empty user key slots (zero hardcoded keys)");
                }
                free(txt);
            }
        }
    }
    printf("[PASS] T1: BeaconDB considerIp:false, 0 hardcoded 2412, 0 api.vore.top & key hygiene\n");
}

/* ==================== T2: GCJ-02 / BD-09 -> WGS-84 & NaN/Inf Guards ==================== */

static void test_t2_coord_transforms(void)
{
    typedef struct { const char *name; double lat; double lon; } Pt;
    const Pt cn_cities[] = {
        { "Beijing",   39.904200, 116.407400 },
        { "Shanghai",  31.230400, 121.473700 },
        { "Shenzhen",  22.543100, 114.057900 },
        { "Guangzhou", 23.129110, 113.264385 },
        { "Hangzhou",  30.274100, 120.155100 },
        { "Chengdu",   30.572816, 104.066801 },
        { "Xian",      34.341574, 108.939770 },
        { "Wuhan",     30.592849, 114.305539 },
        { "Harbin",    45.803775, 126.534967 },
        { "Urumqi",    43.825592,  87.616848 },
        { "Lhasa",     29.652491,  91.172112 },
        { "Sanya",     18.252847, 109.511909 },
        { "Sansha",    16.833300, 112.333300 },
        { "Kashgar",   39.467685,  75.989755 },
        { "Mohe",      52.971880, 122.539070 },
        { "Fuyuan",    48.364700, 134.294300 }
    };
    double max_err_m = 0.0;
    for (size_t i = 0; i < sizeof(cn_cities) / sizeof(cn_cities[0]); ++i) {
        double glat = 0.0, glon = 0.0, wlat = 0.0, wlon = 0.0;
        dijun_nlp_wgs84_to_gcj02(cn_cities[i].lat, cn_cities[i].lon, &glat, &glon);
        double shift_m = dijun_nlp_haversine_km(cn_cities[i].lat, cn_cities[i].lon, glat, glon) * 1000.0;
        CHECK(shift_m > 30.0 && shift_m < 1000.0, "T2: mainland point has expected GCJ-02 offset");
        dijun_nlp_gcj02_to_wgs84(glat, glon, &wlat, &wlon);
        double err_m = dijun_nlp_haversine_km(cn_cities[i].lat, cn_cities[i].lon, wlat, wlon) * 1000.0;
        if (err_m > max_err_m) max_err_m = err_m;
        CHECK(err_m < 0.5, "T2: GCJ-02 -> WGS-84 round-trip error < 0.5m");
    }
    CHECK(max_err_m < 0.01, "T2: GCJ-02 -> WGS-84 max residual < 0.01m across all 16 points");

    /* Overseas identity */
    const Pt world[] = {
        { "Tokyo",     35.6762,  139.6503 },
        { "Singapore",  1.3521,  103.8198 },
        { "London",    51.5074,   -0.1278 },
        { "NewYork",   40.7128,  -74.0060 },
        { "Sydney",   -33.8688,  151.2093 },
        { "OutsideW",  35.0000,   71.9000 },
        { "OutsideN",  55.9000,  116.4000 }
    };
    for (size_t i = 0; i < sizeof(world) / sizeof(world[0]); ++i) {
        double wlat = 0.0, wlon = 0.0;
        CHECK(dijun_nlp_is_out_of_china(world[i].lat, world[i].lon) == 1, "T2: out-of-China detected");
        dijun_nlp_gcj02_to_wgs84(world[i].lat, world[i].lon, &wlat, &wlon);
        CHECK(wlat == world[i].lat && wlon == world[i].lon, "T2: out-of-China identity");
    }

    /* BD-09 -> WGS-84 sanity: construct exact forward GCJ-02 -> BD-09 for Beijing & verify inversion < 2m */
    {
        double w_lat = 39.9042, w_lon = 116.4074;
        double g_lat = 0.0, g_lon = 0.0;
        dijun_nlp_wgs84_to_gcj02(w_lat, w_lon, &g_lat, &g_lon);
        double x_pi = 3.14159265358979323846 * 3000.0 / 180.0;
        double z = sqrt(g_lon * g_lon + g_lat * g_lat) + 0.00002 * sin(g_lat * x_pi);
        double theta = atan2(g_lat, g_lon) + 0.000003 * cos(g_lon * x_pi);
        double bd_lon = z * cos(theta) + 0.0065;
        double bd_lat = z * sin(theta) + 0.006;
        double inv_lat = 0.0, inv_lon = 0.0;
        dijun_nlp_bd09_to_wgs84(bd_lat, bd_lon, &inv_lat, &inv_lon);
        double err_m = dijun_nlp_haversine_km(w_lat, w_lon, inv_lat, inv_lon) * 1000.0;
        CHECK(err_m < 2.0, "T2: BD-09 -> WGS-84 inversion accurate (< 2m)");
    }

    /* NaN / Inf / out-of-range guards */
    double nan_v = strtod("NAN", NULL);
    double inf_v = strtod("INF", NULL);
    CHECK(dijun_nlp_is_out_of_china(nan_v, 116.4) == 1, "T2: NaN lat classified out-of-China (no UB)");
    CHECK(dijun_nlp_is_out_of_china(39.9, nan_v) == 1, "T2: NaN lon classified out-of-China (no UB)");
    CHECK(dijun_nlp_is_out_of_china(inf_v, -inf_v) == 1, "T2: Inf classified out-of-China");
    double olat = 0.0, olon = 0.0;
    dijun_nlp_gcj02_to_wgs84(nan_v, inf_v, &olat, &olon);
    CHECK(isnan(olat) && isinf(olon), "T2: gcj02_to_wgs84 preserves NaN/Inf safely without UB");
    CHECK(dijun_nlp_hw_may_learn_l1(nan_v, 116.4, 10.0f) == 0, "T2: NaN rejected by hw_may_learn_l1");
    CHECK(dijun_nlp_hw_may_learn_l1(91.0, 116.4, 10.0f) == 0, "T2: lat>90 rejected");
    CHECK(dijun_nlp_hw_may_learn_l1(39.9, 181.0, 10.0f) == 0, "T2: lon>180 rejected");
    CHECK(dijun_nlp_hw_may_learn_l1(0.0, 0.0, 10.0f) == 0, "T2: (0,0) null island rejected");
    printf("[PASS] T2: GCJ-02/BD-09 -> WGS-84 precision (max=%.6fm) & NaN/Inf guards\n", max_err_m);
}

/* ==================== T3: Amap / Tencent / Domestic JSON Positive & Negative ==================== */

static void test_t3_provider_parsers(void)
{
    double lat = 0.0, lon = 0.0, alt = 0.0;
    int has_alt = 0;
    float acc = 0.0f;

    /* 1. Amap /v3/ip rectangle (Beijing) -> GCJ-02 center -> WGS-84 (<0.5m) */
    const char *amap_ip_ok =
        "{\"status\":\"1\",\"info\":\"OK\",\"infocode\":\"10000\","
        "\"province\":\"Beijing\",\"city\":\"Beijing\",\"adcode\":\"110000\","
        "\"rectangle\":\"116.0119343,39.66127144;116.7829835,40.2164962\"}";
    CHECK(dijun_nlp_parse_provider_response(amap_ip_ok, "amap_ip", &lat, &lon, &alt, &has_alt, &acc) == 0,
          "T3: Amap /v3/ip rectangle parsed");
    double exp_lat = 0.0, exp_lon = 0.0;
    dijun_nlp_gcj02_to_wgs84(0.5 * (39.66127144 + 40.2164962), 0.5 * (116.0119343 + 116.7829835),
                             &exp_lat, &exp_lon);
    CHECK(dijun_nlp_haversine_km(lat, lon, exp_lat, exp_lon) * 1000.0 < 0.5,
          "T3: Amap rectangle center GCJ-02 -> WGS-84 residual < 0.5m");
    CHECK(acc >= 5000.0f && acc <= 25000.0f, "T3: Amap rectangle radius clamped in [5000, 25000]m");

    /* Amap /v3/ip negatives */
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":\"0\",\"info\":\"INVALID_USER_KEY\",\"infocode\":\"10001\"}",
              "amap_ip", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Amap status=0 rejected");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":\"1\",\"infocode\":\"10001\",\"rectangle\":\"116.0,39.6;116.8,40.2\"}",
              "amap_ip", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Amap infocode!=10000 rejected");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":\"1\",\"infocode\":\"10000\",\"province\":[],\"city\":[],\"rectangle\":[]}",
              "amap_ip", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Amap empty array rectangle:[] rejected");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":\"1\",\"infocode\":\"10000\",\"rectangle\":\"116.0,39.6;116.8,40.2junk\"}",
              "amap_ip", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Amap rectangle trailing garbage rejected");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":\"1\",\"infocode\":\"10000\",\"rectangle\":\"70.0,10.0;135.0,50.0\"}",
              "amap_ip", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Amap absurdly wide rectangle rejected");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":\"1\",\"infocode\":\"10000\",\"rectangle\":\"0,0;116.8,40.2\"}",
              "amap_ip", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Amap (0,0) corner rejected");

    /* 2. Amap /position positive & negative */
    double glat = 0.0, glon = 0.0;
    dijun_nlp_wgs84_to_gcj02(39.948580, 116.484820, &glat, &glon);
    char amap_pos[256];
    snprintf(amap_pos, sizeof(amap_pos),
             "{\"status\":\"1\",\"info\":\"OK\",\"result\":{\"location\":\"%.6f,%.6f\",\"radius\":\"35\"}}",
             glon, glat);
    CHECK(dijun_nlp_parse_provider_response(amap_pos, "amap", &lat, &lon, &alt, &has_alt, &acc) == 0 &&
              dijun_nlp_haversine_km(lat, lon, 39.948580, 116.484820) * 1000.0 < 0.5 &&
              fabsf(acc - 35.0f) < 0.1f,
          "T3: Amap /position lon,lat + radius + GCJ-02->WGS-84 exact");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":\"1\",\"result\":{\"location\":\"116.48,39.94bad\",\"radius\":\"35\"}}",
              "amap", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Amap /position trailing garbage rejected");

    /* 3. Tencent /ws/location/v1/ip & /network positive & negative */
    dijun_nlp_wgs84_to_gcj02(39.984154, 116.307484, &glat, &glon);
    char tenc_net[320];
    snprintf(tenc_net, sizeof(tenc_net),
             "{\"status\":0,\"message\":\"success\",\"result\":"
             "{\"location\":{\"lat\":%.6f,\"lng\":%.6f,\"altitude\":52.5},\"accuracy\":30}}",
             glat, glon);
    CHECK(dijun_nlp_parse_provider_response(tenc_net, "tencent", &lat, &lon, &alt, &has_alt, &acc) == 0 &&
              dijun_nlp_haversine_km(lat, lon, 39.984154, 116.307484) * 1000.0 < 0.5 &&
              has_alt == 1 && fabs(alt - 52.5) < 0.1 && fabsf(acc - 30.0f) < 0.1f,
          "T3: Tencent /network parsed + GCJ-02->WGS-84 + altitude + accuracy");

    /* Tencent negatives (non-zero status, missing status, null/NaN/hex/malformed/oversize) */
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":311,\"message\":\"key err\",\"result\":{\"location\":{\"lat\":39.9,\"lng\":116.3}}}",
              "tencent_ip", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Tencent status=311 rejected even with coords");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"message\":\"ok\",\"result\":{\"location\":{\"lat\":39.9,\"lng\":116.3}}}",
              "tencent", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Tencent missing status rejected");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":0,\"result\":{\"location\":{\"lat\":null,\"lng\":116.3}}}",
              "tencent_ip", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Tencent null lat rejected");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":0,\"result\":{\"location\":{\"lat\":\"0x1p5\",\"lng\":116.3}}}",
              "tencent_ip", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Tencent hex float rejected");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":0,\"result\":{\"location\":{\"lat\":\"NaN\",\"lng\":\"Inf\"}}}",
              "tencent_ip", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: Tencent NaN/Inf string rejected");
    /* Oversized location object (>512B) & truncated JSON */
    char big_bad[700];
    memset(big_bad, 'A', sizeof(big_bad));
    memcpy(big_bad, "{\"status\":0,\"result\":{\"location\":{\"pad\":\"", 42);
    big_bad[sizeof(big_bad) - 1u] = '\0';
    CHECK(dijun_nlp_parse_provider_response(big_bad, "tencent", &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: oversized/truncated Tencent JSON rejected cleanly");

    /* 4. Verified China-direct keyless JSON schemas (uapis.cn / v2.xxapi.cn / api.myip.la) */
    CHECK(dijun_nlp_parse_provider_response(
              "{\"ip\":\"223.5.5.5\",\"latitude\":30.287459,\"longitude\":120.153576}",
              NULL, &lat, &lon, &alt, &has_alt, &acc) == 0 &&
              fabs(lat - 30.287459) < 1e-5 && fabs(lon - 120.153576) < 1e-5,
          "T3: uapis.cn JSON parsed (WGS-84)");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"code\":200,\"msg\":\"ok\",\"data\":{\"ip\":\"223.5.5.5\",\"lat\":\"30.2742\",\"lng\":\"120.1550\"}}",
              NULL, &lat, &lon, &alt, &has_alt, &acc) == 0 &&
              fabs(lat - 30.2742) < 1e-4 && fabs(lon - 120.1550) < 1e-4,
          "T3: v2.xxapi.cn JSON parsed (WGS-84)");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"code\":-4,\"msg\":\"invalid\",\"data\":[]}",
              NULL, &lat, &lon, &alt, &has_alt, &acc) < 0,
          "T3: v2.xxapi.cn code=-4 error rejected");
    CHECK(dijun_nlp_parse_provider_response(
              "{\"ip\":\"240e::1\",\"location\":{\"country_code\":\"CN\",\"latitude\":\"31.2304\",\"longitude\":\"121.4737\"}}",
              NULL, &lat, &lon, &alt, &has_alt, &acc) == 0 &&
              fabs(lat - 31.2304) < 1e-4 && fabs(lon - 121.4737) < 1e-4,
          "T3: api.myip.la dual-stack JSON parsed (WGS-84)");
    printf("[PASS] T3: Amap/Tencent/China-direct JSON parsers (positive + negative)\n");
}

/* ==================== T4: Layered L1 -> L2-A -> L2-B -> L3 Scheme-B Queue ==================== */

static void test_t4_layered_queue_scheme_b(const char *wd)
{
    char dir[128], wpath[160], cpath[160], ppath[160];
    snprintf(dir, sizeof(dir), "%s/t4", wd);
    mkdir_p(dir);
    snprintf(wpath, sizeof(wpath), "%s/wifi.txt", dir);
    snprintf(cpath, sizeof(cpath), "%s/cache.json", dir);
    snprintf(ppath, sizeof(ppath), "%s/priv.conf", dir);
    CHECK(write_text_file(wpath, "00:aa:bb:cc:dd:01,-52,6155\n00:aa:bb:cc:dd:02,-60,5745\n") == 0,
          "T4: write wifi.txt");
    CHECK(write_text_file(ppath, "offline_privacy_mode=0\n") == 0, "T4: write priv.conf");

    /* 4A: Verify exact L3 keyless cascade order (China-direct FIRST, overseas LAST, 0 api.vore.top) */
    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    CHECK(res != NULL, "T4: alloc res");
    if (!res) return;
    dijun_nlp_init(res, NULL);
    snprintf(res->cfg.wifi_scan_path, sizeof(res->cfg.wifi_scan_path), "%s/no_w", dir);
    snprintf(res->cfg.cell_info_path, sizeof(res->cfg.cell_info_path), "%s/no_c", dir);
    snprintf(res->cfg.cache_path, sizeof(res->cfg.cache_path), "%s", cpath);
    snprintf(res->cfg.anchor_path, sizeof(res->cfg.anchor_path), "%s/no_a", dir);
    snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", ppath);

    MockNetCtx mctx;
    memset(&mctx, 0, sizeof(mctx));
    mctx.mode = 1; /* all 503 */
    res->http_transport_hook = mock_net_transport;
    res->http_transport_user = &mctx;
    DijunNlpFix fix;
    CHECK(dijun_nlp_resolve(res, 10000ULL, 1765000000000LL, &fix) < 0, "T4A: all-503 returns -1");
    int idx_uapis = -1, idx_xxapi = -1, idx_myipla = -1, idx_ipwho = -1, idx_ipsb = -1, saw_vore = 0;
    for (int i = 0; i < mctx.count; ++i) {
        if (strstr(mctx.urls[i], "uapis.cn") != NULL && idx_uapis < 0) idx_uapis = i;
        if (strstr(mctx.urls[i], "v2.xxapi.cn") != NULL && idx_xxapi < 0) idx_xxapi = i;
        if (strstr(mctx.urls[i], "api.myip.la") != NULL && idx_myipla < 0) idx_myipla = i;
        if (strstr(mctx.urls[i], "ipwho.is") != NULL && idx_ipwho < 0) idx_ipwho = i;
        if (strstr(mctx.urls[i], "api.ip.sb") != NULL && idx_ipsb < 0) idx_ipsb = i;
        if (strstr(mctx.urls[i], "vore.top") != NULL) saw_vore = 1;
    }
    CHECK(saw_vore == 0, "T4A: 0 calls to dead api.vore.top");
    CHECK(idx_uapis == 0 && idx_xxapi == 1 && idx_myipla == 2,
          "T4A: verified China-direct keyless APIs occupy slots 0,1,2");
    CHECK(idx_ipwho > idx_myipla && idx_ipsb > idx_myipla,
          "T4A: overseas IP fallbacks strictly placed AFTER China-direct APIs");

    /* 4B: L3 personal key slots (Tencent IP -> Amap IP) take precedence over keyless sources */
    snprintf(res->cfg.tencent_ip_api_key, sizeof(res->cfg.tencent_ip_api_key), "USER_TENC_IP_KEY");
    snprintf(res->cfg.amap_ip_api_key, sizeof(res->cfg.amap_ip_api_key), "USER_AMAP_IP_KEY");
    memset(&mctx, 0, sizeof(mctx));
    mctx.mode = 7; /* Tencent IP succeeds (Shenzhen) */
    res->last_api_query_mono_ms = 0ULL;
    CHECK(dijun_nlp_resolve(res, 50000ULL, 1765000040000LL, &fix) == 0 &&
              fix.source == DIJUN_NLP_SRC_IP &&
              dijun_nlp_haversine_km(fix.latitude, fix.longitude, 22.5431, 114.0579) * 1000.0 < 1.0 &&
              mctx.count == 1 && strstr(mctx.urls[0], "apis.map.qq.com") != NULL,
          "T4B: personal Tencent IP key hits first with GCJ-02->WGS-84");

    memset(&mctx, 0, sizeof(mctx));
    mctx.mode = 8; /* Tencent IP fails -> Amap IP rectangle succeeds (Chengdu) */
    res->last_api_query_mono_ms = 0ULL;
    CHECK(dijun_nlp_resolve(res, 90000ULL, 1765000080000LL, &fix) == 0 &&
              fix.source == DIJUN_NLP_SRC_IP &&
              dijun_nlp_haversine_km(fix.latitude, fix.longitude, 30.5728, 104.0668) * 1000.0 < 1.0 &&
              mctx.count == 2 && strstr(mctx.urls[1], "restapi.amap.com") != NULL,
          "T4B: Amap /v3/ip key takes slot 2 after Tencent IP failure");

    /* 4C: b000041 P1-2 domestic key priority: Amap /position -> Tencent /network -> BeaconDB */
    res->cfg.tencent_ip_api_key[0] = '\0';
    res->cfg.amap_ip_api_key[0]    = '\0';
    snprintf(res->cfg.wifi_scan_path, sizeof(res->cfg.wifi_scan_path), "%s", wpath);
    snprintf(res->cfg.amap_network_api_key, sizeof(res->cfg.amap_network_api_key), "USER_AMAP_NET_KEY");
    snprintf(res->cfg.tencent_network_api_key, sizeof(res->cfg.tencent_network_api_key), "USER_TENC_NET_KEY");
    memset(&mctx, 0, sizeof(mctx));
    mctx.mode = 2; /* Amap L2-B prioritized ahead of BeaconDB */
    res->last_api_query_mono_ms = 0ULL;
    CHECK(dijun_nlp_resolve(res, 130000ULL, 1765000120000LL, &fix) == 0 &&
              fix.source == DIJUN_NLP_SRC_API &&
              dijun_nlp_haversine_km(fix.latitude, fix.longitude, 39.9042, 116.4074) * 1000.0 < 1.0 &&
              mctx.count == 1 &&
              strstr(mctx.urls[0], "apilocate.amap.com") != NULL,
          "T4C: domestic Amap /position prioritized ahead of BeaconDB (WGS-84)");

    /* Reset in-memory API cache to test L2-B Tencent failover ahead of BeaconDB */
    res->cache_count = 0u;
    memset(res->hash_buckets, 0, sizeof(res->hash_buckets));
    memset(&mctx, 0, sizeof(mctx));
    mctx.mode = 3; /* Amap 404 -> Tencent L2-B succeeds (Shanghai) ahead of BeaconDB */
    res->last_api_query_mono_ms = 0ULL;
    CHECK(dijun_nlp_resolve(res, 170000ULL, 1765000160000LL, &fix) == 0 &&
              fix.source == DIJUN_NLP_SRC_API &&
              dijun_nlp_haversine_km(fix.latitude, fix.longitude, 31.2304, 121.4737) * 1000.0 < 1.0 &&
              mctx.count == 2 &&
              strstr(mctx.urls[0], "apilocate.amap.com") != NULL &&
              strstr(mctx.urls[1], "apis.map.qq.com") != NULL,
          "T4C: Tencent /network succeeds after Amap miss ahead of BeaconDB");

    /* 4D: Rogue BeaconDB "fallback":"ipf" MUST NOT hijack over China-direct L3 (uapis.cn)! */
    res->cache_count = 0u;
    memset(res->hash_buckets, 0, sizeof(res->hash_buckets));
    res->cfg.amap_network_api_key[0]    = '\0';
    res->cfg.tencent_network_api_key[0] = '\0';
    res->has_trusted_ref = 0;
    memset(&mctx, 0, sizeof(mctx));
    mctx.mode = 4; /* BeaconDB returns Singapore ipf, uapis.cn returns Hangzhou */
    res->last_api_query_mono_ms = 0ULL;
    CHECK(dijun_nlp_resolve(res, 210000ULL, 1765000200000LL, &fix) == 0 &&
              fix.source == DIJUN_NLP_SRC_IP &&
              fabs(fix.latitude - 30.287459) < 0.01 &&
              fix.accuracy_m >= 5000.0f && fix.accuracy_m <= 25000.0f,
          "T4D: deferred BeaconDB ipf yields to China-direct uapis.cn (Hangzhou, not Singapore)");

    free(res);
    printf("[PASS] T4: Layered L1 -> L2-A -> L2-B -> L3 Scheme-B ordering & anti-ipf-hijack\n");
}

/* ==================== T5: L1 HW-GNSS-Only Persistence & Anti-Poison Gates ==================== */

static void test_t5_l1_hw_only_and_source_gates(const char *wd)
{
    char dir[128], wpath[160], cellp[160], cpath[160], ppath[160];
    snprintf(dir, sizeof(dir), "%s/t5", wd);
    mkdir_p(dir);
    snprintf(wpath, sizeof(wpath), "%s/wifi.txt", dir);
    snprintf(cellp, sizeof(cellp), "%s/cell.txt", dir);
    snprintf(cpath, sizeof(cpath), "%s/l1_cache.json", dir);
    snprintf(ppath, sizeof(ppath), "%s/priv.conf", dir);
    CHECK(write_text_file(wpath, "02:00:00:00:00:01,-50,5180\n02:00:00:00:00:02,-58,5745\n02:00:00:00:00:03,-75,2412\n") == 0,
          "T5: write wifi");
    CHECK(write_text_file(cellp, "460,0,1001,200200,-80\n") == 0, "T5: write cell");
    CHECK(write_text_file(ppath, "offline_privacy_mode=0\n") == 0, "T5: write priv");

    /* 5A: R9 tightened HW GNSS learning threshold strictly <= 10.0m + open-sky CN0/SV gate */
    CHECK(dijun_nlp_hw_may_learn_l1(39.9042, 116.4074, 8.0f) == 1, "T5A: 8.0m HW GNSS allowed");
    CHECK(dijun_nlp_hw_may_learn_l1(39.9042, 116.4074, 10.0f) == 1, "T5A: 10.0m HW GNSS allowed");
    CHECK(dijun_nlp_hw_may_learn_l1(39.9042, 116.4074, 10.1f) == 0, "T5A: 10.1m rejected");
    CHECK(dijun_nlp_hw_may_learn_l1(39.9042, 116.4074, 15.0f) == 0, "T5A: 15.0m rejected");
    CHECK(dijun_nlp_hw_may_learn_l1(39.9042, 116.4074, 30.0f) == 0, "T5A: 30.0m rejected");
    CHECK(dijun_nlp_hw_may_learn_l1_ex(39.9042, 116.4074, 4.0f, 15u, 42.0f, 29.9f) == 0,
          "T5A: indoor multipath avg_cn0=29.9 rejected by hw_may_learn_l1_ex");
    CHECK(dijun_nlp_hw_may_learn_l1_ex(39.9042, 116.4074, 4.0f, 7u, 40.0f, 35.0f) == 0,
          "T5A: sv_used=7 rejected by hw_may_learn_l1_ex");
    CHECK(dijun_nlp_hw_may_learn_l1_ex(39.9042, 116.4074, 4.0f, 8u, 37.9f, 34.0f) == 0,
          "T5A: top4_cn0=37.9 rejected by hw_may_learn_l1_ex");
    CHECK(dijun_nlp_hw_may_learn_l1_ex(39.9042, 116.4074, 10.0f, 8u, 38.0f, 32.0f) == 1,
          "T5A: clean open-sky boundary allowed by hw_may_learn_l1_ex");

    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    CHECK(res != NULL, "T5: alloc res");
    if (!res) return;
    dijun_nlp_init(res, NULL);
    snprintf(res->cfg.wifi_scan_path, sizeof(res->cfg.wifi_scan_path), "%s", wpath);
    snprintf(res->cfg.cell_info_path, sizeof(res->cfg.cell_info_path), "%s", cellp);
    snprintf(res->cfg.cache_path, sizeof(res->cfg.cache_path), "%s", cpath);
    snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", ppath);
    (void)unlink(cpath);

    /* Calling learn with 12.0m (>10.0m) MUST write 0 entries and create 0 disk file */
    dijun_nlp_learn_from_hw_fix(res, 39.9042, 116.4074, 45.0, 12.0f, 1765000000000LL);
    CHECK(res->cache_count == 0u && access(cpath, F_OK) != 0,
          "T5A: acc=12.0m HW fix wrote 0 entries & 0 disk L1 file");

    /* Online API (42m) MUST NOT persist to L1 disk file */
    MockNetCtx mctx;
    memset(&mctx, 0, sizeof(mctx));
    mctx.mode = 0;
    mctx.fixed_code = 200;
    mctx.fixed_body = "{\"location\":{\"lat\":31.2304,\"lng\":121.4737},\"accuracy\":42.0}";
    res->http_transport_hook = mock_net_transport;
    res->http_transport_user = &mctx;
    DijunNlpFix fix;
    CHECK(dijun_nlp_resolve(res, 10000ULL, 1765000000000LL, &fix) == 0 &&
              fix.source == DIJUN_NLP_SRC_API,
          "T5B: online multi-AP API resolved");
    CHECK(access(cpath, F_OK) != 0,
          "T5B: online API MUST NOT persist to L1 disk cache");

    /* Real HW GNSS (8.0m <= 10m) learns strong APs (RSSI>=-72) & skips weak -75 dBm AP */
    dijun_nlp_learn_from_hw_fix(res, 39.9042, 116.4074, 48.0, 8.0f, 1765000010000LL);
    CHECK(access(cpath, F_OK) == 0, "T5C: <=10m HW GNSS persisted L1 cache to disk");
    char *disk_txt = NULL;
    CHECK(read_file_alloc(cpath, &disk_txt, NULL) == 0 && disk_txt != NULL, "T5C: read L1 disk");
    if (disk_txt) {
        CHECK(strstr(disk_txt, "\"hw\":1") != NULL, "T5C: persisted L1 entries carry hw:1 tag");
        CHECK(strstr(disk_txt, "\"acc\":45.0") != NULL, "T5C: Wi-Fi L1 entries honor >=45m accuracy floor");
        CHECK(strstr(disk_txt, "39.904200") != NULL && strstr(disk_txt, "31.2304") == NULL,
              "T5C: disk L1 contains only HW GNSS coords (zero online API coords)");
        free(disk_txt);
    }

    /* Fresh resolver reloads L1 from disk and resolves offline (<10ms, 0 HTTP calls) */
    DijunNlpResolver *res2 = (DijunNlpResolver *)calloc(1u, sizeof(*res2));
    CHECK(res2 != NULL, "T5C: alloc res2");
    if (res2) {
        dijun_nlp_init(res2, NULL);
        snprintf(res2->cfg.wifi_scan_path, sizeof(res2->cfg.wifi_scan_path), "%s", wpath);
        snprintf(res2->cfg.cell_info_path, sizeof(res2->cfg.cell_info_path), "%s", cellp);
        snprintf(res2->cfg.cache_path, sizeof(res2->cfg.cache_path), "%s", cpath);
        snprintf(res2->cfg.privacy_conf_path, sizeof(res2->cfg.privacy_conf_path), "%s", ppath);
        /* Re-init with config path pointing to cpath via direct json config */
        char cfgp[160], cfgtxt[1024];
        snprintf(cfgp, sizeof(cfgp), "%s/t5.json", dir);
        snprintf(cfgtxt, sizeof(cfgtxt),
                 "{\"enabled\":true,\"offline_privacy_mode\":true,\"wifi_scan_path\":\"%s\","
                 "\"cell_info_path\":\"%s\",\"cache_path\":\"%s\",\"privacy_conf_path\":\"%s\"}\n",
                 wpath, cellp, cpath, ppath);
        CHECK(write_text_file(cfgp, cfgtxt) == 0 && dijun_nlp_init(res2, cfgp) == 0,
              "T5C: init res2 from persisted L1 cache");
        MockNetCtx zctx;
        memset(&zctx, 0, sizeof(zctx));
        res2->http_transport_hook = mock_net_transport;
        res2->http_transport_user = &zctx;
        CHECK(dijun_nlp_resolve(res2, 20000ULL, 1765000020000LL, &fix) == 0 &&
                  fix.source == DIJUN_NLP_SRC_CACHE &&
                  fabs(fix.latitude - 39.9042) < 1e-4 &&
                  zctx.count == 0,
              "T5C: reloaded L1 resolves offline with 0 HTTP calls");
        free(res2);
    }

    /* 5D: Legacy poisoned cache file (1500m & 22m without "hw":1) auto-purged on load; <=10m kept! */
    char dirty_p[160], dirty_cfg[160];
    snprintf(dirty_p, sizeof(dirty_p), "%s/dirty_legacy.json", dir);
    snprintf(dirty_cfg, sizeof(dirty_cfg), "%s/dirty_cfg.json", dir);
    const char *dirty_json =
        "{\"entries\":[\n"
        "{\"fp\":\"1111222233334444\",\"lat\":1.352100,\"lon\":103.819800,\"alt\":0.0,\"acc\":1500.0,\"ts\":1765000000000}\n"
        ",{\"fp\":\"2222333344445555\",\"lat\":39.905000,\"lon\":116.408000,\"alt\":40.0,\"acc\":22.0,\"ts\":1765000000500}\n"
        ",{\"fp\":\"5555666677778888\",\"lat\":39.904200,\"lon\":116.407400,\"alt\":40.0,\"acc\":8.0,\"ts\":1765000001000}\n"
        "]}\n";
    CHECK(write_text_file(dirty_p, dirty_json) == 0, "T5D: write legacy dirty cache");
    char dcfg[1024];
    snprintf(dcfg, sizeof(dcfg), "{\"enabled\":true,\"cache_path\":\"%s\",\"privacy_conf_path\":\"%s\"}\n",
             dirty_p, ppath);
    CHECK(write_text_file(dirty_cfg, dcfg) == 0, "T5D: write dirty cfg");
    DijunNlpResolver *res3 = (DijunNlpResolver *)calloc(1u, sizeof(*res3));
    CHECK(res3 != NULL && dijun_nlp_init(res3, dirty_cfg) == 0, "T5D: init res3 with dirty cache");
    if (res3) {
        CHECK(res3->cache_count == 1u && fabs(res3->cache[0].latitude - 39.9042) < 1e-4,
              "T5D: legacy 1500m Singapore IP poison entry auto-purged on load!");
        free(res3);
    }

    /* 5E: IP source hard gates */
    DijunNlpFix ipf;
    memset(&ipf, 0, sizeof(ipf));
    ipf.latitude = 30.28; ipf.longitude = 120.15; ipf.accuracy_m = 15000.0f;
    ipf.source = DIJUN_NLP_SRC_IP;
    CHECK(dijun_nlp_source_may_cache(&ipf) == 0, "T5E: source_may_cache(IP) == 0");
    CHECK(dijun_nlp_source_may_inject_agps(&ipf) == 0, "T5E: source_may_inject_agps(IP) == 0");
    CHECK(dijun_nlp_clamp_ip_accuracy(1500.0f) == 5000.0f &&
              dijun_nlp_clamp_ip_accuracy(50000.0f) == 25000.0f &&
              dijun_nlp_clamp_ip_accuracy(12000.0f) == 12000.0f,
          "T5E: honest IP accuracy clamped in [5000, 25000]m (never 1500m)");

    free(res);
    printf("[PASS] T5: L1 HW-only (<=30m) persistence, legacy poison purge & IP anti-poison gates\n");
}

/* ==================== T6: >300km Soft Demotion & ZERO MCC=460 Hard Block ==================== */

static void test_t6_soft_consistency_and_no_mcc460_block(const char *wd)
{
    char dir[128], cellp[160], ppath[160];
    snprintf(dir, sizeof(dir), "%s/t6", wd);
    mkdir_p(dir);
    snprintf(cellp, sizeof(cellp), "%s/cell_cn.txt", dir);
    snprintf(ppath, sizeof(ppath), "%s/priv.conf", dir);
    /* Explicitly provide MCC=460 cell to prove ZERO MCC=460 hard interception! */
    CHECK(write_text_file(cellp, "460,0,4405,21331,-78\n") == 0, "T6: write MCC=460 cell");
    CHECK(write_text_file(ppath, "offline_privacy_mode=0\n") == 0, "T6: write priv");

    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    CHECK(res != NULL, "T6: alloc res");
    if (!res) return;
    dijun_nlp_init(res, NULL);
    snprintf(res->cfg.wifi_scan_path, sizeof(res->cfg.wifi_scan_path), "%s/no_w", dir);
    snprintf(res->cfg.cell_info_path, sizeof(res->cfg.cell_info_path), "%s/no_c", dir);
    snprintf(res->cfg.cache_path, sizeof(res->cfg.cache_path), "%s/c.json", dir);
    snprintf(res->cfg.anchor_path, sizeof(res->cfg.anchor_path), "%s/no_a", dir);
    snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", ppath);

    /* Establish Beijing trusted reference via real HW GNSS fix (15m) */
    res->has_trusted_ref    = 1;
    res->trusted_ref_lat    = 39.9042;
    res->trusted_ref_lon    = 116.4074;
    res->trusted_ref_utc_ms = 1765000000000LL;

    /* 6A: First IP source returns Singapore (>300km), second returns Beijing (~8km) -> picks Beijing! */
    MockNetCtx mctx;
    memset(&mctx, 0, sizeof(mctx));
    mctx.mode = 5;
    res->http_transport_hook = mock_net_transport;
    res->http_transport_user = &mctx;
    DijunNlpFix fix;
    CHECK(dijun_nlp_resolve(res, 10000ULL, 1765000060000LL, &fix) == 0 &&
              fix.source == DIJUN_NLP_SRC_IP &&
              fabs(fix.latitude - 39.9500) < 0.01 &&
              fix.soft_demoted == 0 &&
              res->ip_soft_demoted_cnt >= 1u,
          "T6A: >300km outlier IP soft-demoted so consistent domestic IP wins");

    /* 6B: Legitimate overseas travel with MCC=460 SIM (Beijing -> Tokyo): ALL IP sources agree on Tokyo.
     * MUST NOT be hard-blocked! Allowed with honest 25000m accuracy & soft_demoted=1. */
    snprintf(res->cfg.cell_info_path, sizeof(res->cfg.cell_info_path), "%s", cellp);
    res->cfg.geolocate_host[0] = '\0'; /* skip BeaconDB so L3 runs directly with MCC=460 present */
    memset(&mctx, 0, sizeof(mctx));
    mctx.mode = 6;
    res->last_api_query_mono_ms = 0ULL;
    CHECK(dijun_nlp_resolve(res, 50000ULL, 1765000100000LL, &fix) == 0 &&
              fix.source == DIJUN_NLP_SRC_IP &&
              fabs(fix.latitude - 35.6762) < 0.01 &&
              fabs(fix.longitude - 139.6503) < 0.01 &&
              fix.accuracy_m == 25000.0f &&
              fix.soft_demoted == 1,
          "T6B: ZERO MCC=460 hard block — Tokyo roaming succeeds with honest 25000m soft demotion");

    /* 6C: Overseas BeaconDB multi-AP fix (London, foreign SIM MCC=234) passes untouched */
    char cell_uk[160];
    snprintf(cell_uk, sizeof(cell_uk), "%s/cell_uk.txt", dir);
    CHECK(write_text_file(cell_uk, "234,15,500,90001,-75\n") == 0, "T6C: write UK cell");
    snprintf(res->cfg.cell_info_path, sizeof(res->cfg.cell_info_path), "%s", cell_uk);
    snprintf(res->cfg.geolocate_host, sizeof(res->cfg.geolocate_host), "api.beacondb.net");
    res->has_trusted_ref = 0;
    memset(&mctx, 0, sizeof(mctx));
    mctx.mode = 0;
    mctx.fixed_code = 200;
    mctx.fixed_body = "{\"location\":{\"lat\":51.5074,\"lng\":-0.1278},\"accuracy\":55.0}";
    res->last_api_query_mono_ms = 0ULL;
    CHECK(dijun_nlp_resolve(res, 90000ULL, 1765000140000LL, &fix) == 0 &&
              fix.source == DIJUN_NLP_SRC_API &&
              fabs(fix.latitude - 51.5074) < 1e-4 &&
              fabs(fix.longitude - (-0.1278)) < 1e-4,
          "T6C: overseas roaming/foreign SIM multi-AP resolves accurately");

    free(res);
    printf("[PASS] T6: >300km cross-source soft demotion & ZERO MCC=460 hard block\n");
}

/* ==================== T7: Privacy 0B Outbound + 0 Active Scan + Sleep Gates ==================== */

static void test_t7_privacy_and_scan_policy_gates(const char *wd)
{
    char dir[128], brip[160], ppath[160];
    snprintf(dir, sizeof(dir), "%s/t7", wd);
    mkdir_p(dir);
    snprintf(brip, sizeof(brip), "%s/brightness", dir);
    snprintf(ppath, sizeof(ppath), "%s/priv.conf", dir);
    CHECK(write_text_file(ppath, "offline_privacy_mode=1\n") == 0, "T7: write priv=1");
    CHECK(write_text_file(brip, "0\n") == 0, "T7: write brightness=0");

    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    CHECK(res != NULL, "T7: alloc res");
    if (!res) return;
    dijun_nlp_init(res, NULL);
    snprintf(res->cfg.backlight_path, sizeof(res->cfg.backlight_path), "%s", brip);
    snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", ppath);
    snprintf(res->cfg.wifi_scan_path, sizeof(res->cfg.wifi_scan_path), "%s/no_w", dir);
    snprintf(res->cfg.cell_info_path, sizeof(res->cfg.cell_info_path), "%s/no_c", dir);
    snprintf(res->cfg.cache_path, sizeof(res->cfg.cache_path), "%s/no_cache", dir);
    snprintf(res->cfg.anchor_path, sizeof(res->cfg.anchor_path), "%s/no_anc", dir);
    (void)dijun_nlp_reload_privacy_conf(res, 1);

    /* 7A: offline_privacy_mode=1 -> 0 B outbound & 0 active scan even with screen on & active loc */
    MockNetCtx mctx;
    memset(&mctx, 0, sizeof(mctx));
    mctx.mode = 0;
    mctx.fixed_code = 200;
    mctx.fixed_body = "{\"latitude\":30.28,\"longitude\":120.15}";
    res->http_transport_hook = mock_net_transport;
    res->http_transport_user = &mctx;
    dijun_nlp_set_active_scan_context(res, 1, 1);
    CHECK(dijun_nlp_should_trigger_active_scan(res, 0u, 100000ULL) == 0,
          "T7A: offline_privacy_mode=1 strictly blocks active Wi-Fi scan");
    DijunNlpFix fix;
    CHECK(dijun_nlp_resolve(res, 100000ULL, 1765000000000LL, &fix) < 0 &&
              mctx.count == 0 && res->active_scan_triggered == 0u,
          "T7A: offline_privacy_mode=1 sends 0 B outbound & 0 active scans");
    CHECK(dijun_nlp_maybe_refresh_epo(res, 100000ULL, 1765000000000LL) == -EPERM &&
              mctx.count == 0,
          "T7A: offline_privacy_mode=1 blocks EPO with 0 B outbound");

    /* 7B: Switch privacy off, test sysfs backlight screen-off / screen-on / active-loc / >=2 AP / >=60s */
    CHECK(write_text_file(ppath, "offline_privacy_mode=0\n") == 0, "T7B: write priv=0");
    (void)dijun_nlp_reload_privacy_conf(res, 1);
    dijun_nlp_set_active_scan_context(res, 1, -1); /* probe sysfs brip */
    CHECK(dijun_nlp_probe_screen_on(res) == 0, "T7B: brightness=0 -> screen OFF");
    CHECK(dijun_nlp_should_trigger_active_scan(res, 0u, 100000ULL) == 0,
          "T7B: screen OFF blocks active scan (#10B deep sleep safe)");

    CHECK(write_text_file(brip, "240\n") == 0, "T7B: write brightness=240");
    CHECK(dijun_nlp_probe_screen_on(res) == 1, "T7B: brightness=240 -> screen ON");
    dijun_nlp_set_active_scan_context(res, 0, -1);
    CHECK(dijun_nlp_should_trigger_active_scan(res, 0u, 100000ULL) == 0,
          "T7B: inactive location request (active_loc=0) blocks active scan");

    dijun_nlp_set_active_scan_context(res, 1, -1);
    CHECK(dijun_nlp_should_trigger_active_scan(res, 2u, 100000ULL) == 0,
          "T7B: >=2 cached APs skips active scan");
    CHECK(dijun_nlp_should_trigger_active_scan(res, 1u, 100000ULL) == 1,
          "T7B: screen ON + active_loc=1 + 1 AP + fresh cooldown allows scan");

    /* Cooldown throttle (<60s blocked, >=60s allowed) */
    res->last_active_scan_mono_ms = 100000ULL;
    CHECK(dijun_nlp_should_trigger_active_scan(res, 0u, 159999ULL) == 0,
          "T7B: 59,999ms < 60s cooldown throttled");
    CHECK(dijun_nlp_should_trigger_active_scan(res, 0u, 160000ULL) == 1,
          "T7B: 60,000ms >= 60s cooldown allowed");

    /* R2-5: Explicit missing backlight_path -> Fail-Closed (0) WITHOUT host sysfs fallthrough! */
    snprintf(res->cfg.backlight_path, sizeof(res->cfg.backlight_path), "%s/no_bri", dir);
    dijun_nlp_set_active_scan_context(res, 1, -1);
    CHECK(dijun_nlp_probe_screen_on(res) == 0,
          "T7B-R2: explicit missing backlight_path Fail-Closed (0) with zero sysfs fallthrough");
    CHECK(dijun_nlp_should_trigger_active_scan(res, 0u, 250000ULL) == 0,
          "T7B-R2: missing explicit backlight_path blocks active scan");
    dijun_nlp_set_active_scan_context(res, 1, 0);
    CHECK(dijun_nlp_should_trigger_active_scan(res, 0u, 250000ULL) == 0,
          "T7B: screen_on_override=0 blocks active scan");

    free(res);
    printf("[PASS] T7: offline_privacy_mode 0B/0-scan & #10B deep-sleep active scan gates\n");
}

/* ==================== T8: nl80211 GET_INTERFACE (2.4/5/6GHz) & TRIGGER_SCAN ==================== */

static size_t append_nla(uint8_t *buf, size_t off, size_t cap,
                         uint16_t type, const void *payload, size_t plen)
{
    size_t alen = (size_t)NLA_HDRLEN + plen;
    size_t pad = (alen + 3u) & ~(size_t)3u;
    if (off + pad > cap) return off;
    struct nlattr na;
    na.nla_len = (uint16_t)alen;
    na.nla_type = type;
    memcpy(buf + off, &na, sizeof(na));
    if (plen > 0u && payload) memcpy(buf + off + NLA_HDRLEN, payload, plen);
    if (pad > alen) memset(buf + off + alen, 0, pad - alen);
    return off + pad;
}

static size_t build_done_pkt(uint8_t *buf, size_t cap, uint32_t seq)
{
    if (cap < NLMSG_LENGTH(sizeof(int))) return 0u;
    memset(buf, 0, NLMSG_LENGTH(sizeof(int)));
    struct nlmsghdr nh;
    memset(&nh, 0, sizeof(nh));
    nh.nlmsg_len = (uint32_t)NLMSG_LENGTH(sizeof(int));
    nh.nlmsg_type = NLMSG_DONE;
    nh.nlmsg_flags = NLM_F_MULTI;
    nh.nlmsg_seq = seq;
    memcpy(buf, &nh, sizeof(nh));
    return (size_t)nh.nlmsg_len;
}

static size_t build_err_pkt(uint8_t *buf, size_t cap, uint32_t seq, int err_code)
{
    if (cap < NLMSG_LENGTH(sizeof(struct nlmsgerr))) return 0u;
    memset(buf, 0, NLMSG_LENGTH(sizeof(struct nlmsgerr)));
    struct nlmsghdr nh;
    memset(&nh, 0, sizeof(nh));
    nh.nlmsg_len = (uint32_t)NLMSG_LENGTH(sizeof(struct nlmsgerr));
    nh.nlmsg_type = NLMSG_ERROR;
    nh.nlmsg_seq = seq;
    struct nlmsgerr ne;
    memset(&ne, 0, sizeof(ne));
    ne.error = err_code;
    memcpy(buf, &nh, sizeof(nh));
    memcpy(buf + NLMSG_HDRLEN, &ne, sizeof(ne));
    return (size_t)nh.nlmsg_len;
}

static size_t build_getfamily_with_scan_mcast(uint8_t *buf, size_t cap, uint32_t seq,
                                              uint16_t fam_id, uint32_t scan_grp_id)
{
    memset(buf, 0, cap);
    size_t off = (size_t)NLMSG_LENGTH(GENL_HDRLEN);
    struct genlmsghdr gh = { .cmd = CTRL_CMD_NEWFAMILY, .version = 1u, .reserved = 0u };
    memcpy(buf + NLMSG_HDRLEN, &gh, sizeof(gh));
    off = append_nla(buf, off, cap, CTRL_ATTR_FAMILY_ID, &fam_id, sizeof(fam_id));
    /* Nested CTRL_ATTR_MCAST_GROUPS -> [1] -> {NAME="scan", ID=scan_grp_id} */
    size_t grps_off = off;
    off += (size_t)NLA_HDRLEN;
    size_t grp1_off = off;
    off += (size_t)NLA_HDRLEN;
    off = append_nla(buf, off, cap, CTRL_ATTR_MCAST_GRP_NAME, "scan", 5u);
    off = append_nla(buf, off, cap, CTRL_ATTR_MCAST_GRP_ID, &scan_grp_id, sizeof(scan_grp_id));
    struct nlattr g1 = { .nla_len = (uint16_t)(off - grp1_off), .nla_type = 1u | NLA_F_NESTED };
    memcpy(buf + grp1_off, &g1, sizeof(g1));
    struct nlattr grps = { .nla_len = (uint16_t)(off - grps_off),
                           .nla_type = CTRL_ATTR_MCAST_GROUPS | NLA_F_NESTED };
    memcpy(buf + grps_off, &grps, sizeof(grps));
    struct nlmsghdr nh;
    memset(&nh, 0, sizeof(nh));
    nh.nlmsg_len = (uint32_t)off;
    nh.nlmsg_type = GENL_ID_CTRL;
    nh.nlmsg_seq = seq;
    memcpy(buf, &nh, sizeof(nh));
    return off;
}

static size_t build_new_iface_pkt(uint8_t *buf, size_t cap, uint32_t seq, uint16_t fam_id,
                                  uint32_t freq_mhz)
{
    memset(buf, 0, cap);
    size_t off = (size_t)NLMSG_LENGTH(GENL_HDRLEN);
    struct genlmsghdr gh = { .cmd = NL80211_CMD_NEW_INTERFACE, .version = 1u, .reserved = 0u };
    memcpy(buf + NLMSG_HDRLEN, &gh, sizeof(gh));
    if (freq_mhz > 0u) {
        off = append_nla(buf, off, cap, NL80211_ATTR_WIPHY_FREQ, &freq_mhz, sizeof(freq_mhz));
    }
    struct nlmsghdr nh;
    memset(&nh, 0, sizeof(nh));
    nh.nlmsg_len = (uint32_t)off;
    nh.nlmsg_type = fam_id;
    nh.nlmsg_seq = seq;
    memcpy(buf, &nh, sizeof(nh));
    return off;
}

static size_t build_scan_bss_pkt(uint8_t *buf, size_t cap, uint32_t seq, uint16_t fam_id,
                                 const uint8_t mac[6], uint32_t freq_mhz, int32_t sig_mbm)
{
    memset(buf, 0, cap);
    size_t off = (size_t)NLMSG_LENGTH(GENL_HDRLEN);
    struct genlmsghdr gh = { .cmd = NL80211_CMD_NEW_SCAN_RESULTS, .version = 1u, .reserved = 0u };
    memcpy(buf + NLMSG_HDRLEN, &gh, sizeof(gh));
    size_t bss_off = off;
    off += (size_t)NLA_HDRLEN;
    off = append_nla(buf, off, cap, NL80211_BSS_BSSID, mac, 6u);
    if (freq_mhz > 0u) {
        off = append_nla(buf, off, cap, NL80211_BSS_FREQUENCY, &freq_mhz, sizeof(freq_mhz));
    }
    off = append_nla(buf, off, cap, NL80211_BSS_SIGNAL_MBM, &sig_mbm, sizeof(sig_mbm));
    struct nlattr bh = { .nla_len = (uint16_t)(off - bss_off),
                         .nla_type = NL80211_ATTR_BSS | NLA_F_NESTED };
    memcpy(buf + bss_off, &bh, sizeof(bh));
    struct nlmsghdr nh;
    memset(&nh, 0, sizeof(nh));
    nh.nlmsg_len = (uint32_t)off;
    nh.nlmsg_type = fam_id;
    nh.nlmsg_flags = NLM_F_MULTI;
    nh.nlmsg_seq = seq;
    memcpy(buf, &nh, sizeof(nh));
    return off;
}

static size_t build_station_pkt(uint8_t *buf, size_t cap, uint32_t seq, uint16_t fam_id,
                                const uint8_t mac[6], int8_t rssi_dbm)
{
    memset(buf, 0, cap);
    size_t off = (size_t)NLMSG_LENGTH(GENL_HDRLEN);
    struct genlmsghdr gh = { .cmd = NL80211_CMD_NEW_STATION, .version = 1u, .reserved = 0u };
    memcpy(buf + NLMSG_HDRLEN, &gh, sizeof(gh));
    off = append_nla(buf, off, cap, NL80211_ATTR_MAC, mac, 6u);
    size_t sta_off = off;
    off += (size_t)NLA_HDRLEN;
    off = append_nla(buf, off, cap, NL80211_STA_INFO_SIGNAL, &rssi_dbm, 1u);
    struct nlattr sh = { .nla_len = (uint16_t)(off - sta_off),
                         .nla_type = NL80211_ATTR_STA_INFO | NLA_F_NESTED };
    memcpy(buf + sta_off, &sh, sizeof(sh));
    struct nlmsghdr nh;
    memset(&nh, 0, sizeof(nh));
    nh.nlmsg_len = (uint32_t)off;
    nh.nlmsg_type = fam_id;
    nh.nlmsg_flags = NLM_F_MULTI;
    nh.nlmsg_seq = seq;
    memcpy(buf, &nh, sizeof(nh));
    return off;
}

typedef struct {
    int      peer_fd;
    uint16_t fam_id;
    int      scenario;
    uint32_t iface_freq;
    atomic_int saw_trigger_scan;
    atomic_int saw_get_iface;
} MultiApMockArg;

static int recv_req_cmd(int fd, uint32_t *out_seq, uint8_t *out_cmd, int timeout_ms)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1, timeout_ms) <= 0 || (pfd.revents & POLLIN) == 0) return -1;
    uint8_t buf[512];
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    if (n < (ssize_t)NLMSG_LENGTH(GENL_HDRLEN)) return -1;
    struct nlmsghdr nh;
    struct genlmsghdr gh;
    memcpy(&nh, buf, sizeof(nh));
    memcpy(&gh, buf + NLMSG_HDRLEN, sizeof(gh));
    if (out_seq) *out_seq = nh.nlmsg_seq;
    if (out_cmd) *out_cmd = gh.cmd;
    return 0;
}

static void *multiap_mock_server(void *arg)
{
    MultiApMockArg *a = (MultiApMockArg *)arg;
    uint8_t pkt[512];
    uint32_t seq = 0u;
    uint8_t cmd = 0u;

    /* 1. CTRL_CMD_GETFAMILY */
    if (recv_req_cmd(a->peer_fd, &seq, &cmd, 1000) != 0) return NULL;
    size_t flen = build_getfamily_with_scan_mcast(pkt, sizeof(pkt), seq, a->fam_id, 7u);
    (void)send(a->peer_fd, pkt, flen, MSG_NOSIGNAL);

    /* 2. First GET_SCAN */
    if (recv_req_cmd(a->peer_fd, &seq, &cmd, 1000) != 0) return NULL;
    if (a->scenario == 0 || a->scenario == 1) {
        /* Empty GET_SCAN -> triggers GET_STATION + GET_INTERFACE (real 5/6GHz freq or EOPNOTSUPP) */
        size_t dl = build_done_pkt(pkt, sizeof(pkt), seq);
        (void)send(a->peer_fd, pkt, dl, MSG_NOSIGNAL);
    } else if (a->scenario == 2 || a->scenario == 3 || a->scenario == 4) {
        /* 1 AP in initial GET_SCAN -> triggers controlled TRIGGER_SCAN */
        const uint8_t m1[6] = { 0x02, 0x20, 0x30, 0x40, 0x50, 0x01 };
        size_t b1 = build_scan_bss_pkt(pkt, sizeof(pkt), seq, a->fam_id, m1, 5180u, -5500);
        (void)send(a->peer_fd, pkt, b1, MSG_NOSIGNAL);
        size_t dl = build_done_pkt(pkt, sizeof(pkt), seq);
        (void)send(a->peer_fd, pkt, dl, MSG_NOSIGNAL);
    } else if (a->scenario == 5) {
        /* R2-3: GET_SCAN returns 1 unassociated AP with freq=0; MUST NOT call GET_INTERFACE to guess freq */
        const uint8_t m1[6] = { 0x02, 0x99, 0x88, 0x77, 0x66, 0x01 };
        size_t b1 = build_scan_bss_pkt(pkt, sizeof(pkt), seq, a->fam_id, m1, 0u, -6000);
        (void)send(a->peer_fd, pkt, b1, MSG_NOSIGNAL);
        size_t dl = build_done_pkt(pkt, sizeof(pkt), seq);
        (void)send(a->peer_fd, pkt, dl, MSG_NOSIGNAL);
    }
    /* Loop subsequent commands cleanly */
    for (int step = 0; step < 6; ++step) {
        if (recv_req_cmd(a->peer_fd, &seq, &cmd, 600) != 0) break;
        if (cmd == NL80211_CMD_GET_STATION) {
            const uint8_t ms[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x99 };
            size_t sl = build_station_pkt(pkt, sizeof(pkt), seq, a->fam_id, ms, -51);
            (void)send(a->peer_fd, pkt, sl, MSG_NOSIGNAL);
            size_t dl = build_done_pkt(pkt, sizeof(pkt), seq);
            (void)send(a->peer_fd, pkt, dl, MSG_NOSIGNAL);
        } else if (cmd == NL80211_CMD_GET_INTERFACE) {
            atomic_fetch_add(&a->saw_get_iface, 1);
            if (a->scenario == 1) {
                size_t el = build_err_pkt(pkt, sizeof(pkt), seq, -EOPNOTSUPP);
                (void)send(a->peer_fd, pkt, el, MSG_NOSIGNAL);
            } else {
                size_t il = build_new_iface_pkt(pkt, sizeof(pkt), seq, a->fam_id, a->iface_freq);
                (void)send(a->peer_fd, pkt, il, MSG_NOSIGNAL);
            }
        } else if (cmd == NL80211_CMD_TRIGGER_SCAN) {
            atomic_fetch_add(&a->saw_trigger_scan, 1);
            if (a->scenario == 2) {
                /* ACK 0 + immediate NEW_SCAN_RESULTS multicast event */
                size_t el = build_err_pkt(pkt, sizeof(pkt), seq, 0);
                (void)send(a->peer_fd, pkt, el, MSG_NOSIGNAL);
                uint8_t ev[64];
                memset(ev, 0, sizeof(ev));
                struct nlmsghdr eh = { .nlmsg_len = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN),
                                       .nlmsg_type = a->fam_id, .nlmsg_seq = 0u };
                struct genlmsghdr egh = { .cmd = NL80211_CMD_NEW_SCAN_RESULTS, .version = 1u };
                memcpy(ev, &eh, sizeof(eh));
                memcpy(ev + NLMSG_HDRLEN, &egh, sizeof(egh));
                (void)send(a->peer_fd, ev, eh.nlmsg_len, MSG_NOSIGNAL);
            } else if (a->scenario == 3) {
                /* -EPERM graceful zero-block fallback */
                size_t el = build_err_pkt(pkt, sizeof(pkt), seq, -EPERM);
                (void)send(a->peer_fd, pkt, el, MSG_NOSIGNAL);
            } else if (a->scenario == 4) {
                /* -EBUSY: driver already scanning -> send event shortly, then second GET_SCAN gets 3 APs */
                size_t el = build_err_pkt(pkt, sizeof(pkt), seq, -EBUSY);
                (void)send(a->peer_fd, pkt, el, MSG_NOSIGNAL);
                usleep(15000);
                uint8_t ev[64];
                memset(ev, 0, sizeof(ev));
                struct nlmsghdr eh = { .nlmsg_len = (uint32_t)NLMSG_LENGTH(GENL_HDRLEN),
                                       .nlmsg_type = a->fam_id, .nlmsg_seq = 0u };
                struct genlmsghdr egh = { .cmd = NL80211_CMD_NEW_SCAN_RESULTS, .version = 1u };
                memcpy(ev, &eh, sizeof(eh));
                memcpy(ev + NLMSG_HDRLEN, &egh, sizeof(egh));
                (void)send(a->peer_fd, ev, eh.nlmsg_len, MSG_NOSIGNAL);
            }
        } else if (cmd == NL80211_CMD_GET_SCAN) {
            /* Second GET_SCAN after TRIGGER_SCAN (or EBUSY completion): 4 multi-band APs */
            const uint8_t m1[6] = { 0x02, 0x20, 0x30, 0x40, 0x50, 0x01 };
            const uint8_t m2[6] = { 0x02, 0x20, 0x30, 0x40, 0x50, 0x02 };
            const uint8_t m3[6] = { 0x02, 0x20, 0x30, 0x40, 0x50, 0x03 };
            const uint8_t m4[6] = { 0x02, 0x20, 0x30, 0x40, 0x50, 0x04 };
            size_t b1 = build_scan_bss_pkt(pkt, sizeof(pkt), seq, a->fam_id, m1, 5180u, -5200);
            (void)send(a->peer_fd, pkt, b1, MSG_NOSIGNAL);
            size_t b2 = build_scan_bss_pkt(pkt, sizeof(pkt), seq, a->fam_id, m2, 6155u, -5800);
            (void)send(a->peer_fd, pkt, b2, MSG_NOSIGNAL);
            size_t b3 = build_scan_bss_pkt(pkt, sizeof(pkt), seq, a->fam_id, m3, 2437u, -6400);
            (void)send(a->peer_fd, pkt, b3, MSG_NOSIGNAL);
            size_t b4 = build_scan_bss_pkt(pkt, sizeof(pkt), seq, a->fam_id, m4, 5745u, -6900);
            (void)send(a->peer_fd, pkt, b4, MSG_NOSIGNAL);
            size_t dl = build_done_pkt(pkt, sizeof(pkt), seq);
            (void)send(a->peer_fd, pkt, dl, MSG_NOSIGNAL);
        }
    }
    return NULL;
}

typedef struct {
    int tid;
    char dir[128];
} StressArg;

static void *tsan_stress_worker(void *arg)
{
    StressArg *sa = (StressArg *)arg;
    for (int i = 0; i < 40; ++i) {
        double glat = 0.0, glon = 0.0, wlat = 0.0, wlon = 0.0;
        double base_lat = 22.0 + (double)(sa->tid * 5) + (double)(i % 10) * 0.1;
        double base_lon = 104.0 + (double)(sa->tid * 4) + (double)(i % 10) * 0.1;
        dijun_nlp_wgs84_to_gcj02(base_lat, base_lon, &glat, &glon);
        dijun_nlp_gcj02_to_wgs84(glat, glon, &wlat, &wlon);
        CHECK(dijun_nlp_haversine_km(base_lat, base_lon, wlat, wlon) * 1000.0 < 0.5,
              "T8-TSan: concurrent GCJ-02->WGS-84 < 0.5m");
        char json[256];
        snprintf(json, sizeof(json),
                 "{\"status\":\"1\",\"infocode\":\"10000\",\"rectangle\":\"%.6f,%.6f;%.6f,%.6f\"}",
                 glon - 0.05, glat - 0.05, glon + 0.05, glat + 0.05);
        double plat = 0.0, plon = 0.0;
        float pacc = 0.0f;
        CHECK(dijun_nlp_parse_provider_response(json, "amap_ip", &plat, &plon, NULL, NULL, &pacc) == 0 &&
                  dijun_nlp_haversine_km(base_lat, base_lon, plat, plon) * 1000.0 < 0.5,
              "T8-TSan: concurrent Amap rectangle parse");
    }
    return NULL;
}

static void test_t8_multiap_nl80211_and_tsan(const char *wd)
{
    /* 8A: Direct unit tests for GET_INTERFACE WIPHY_FREQ across 2.4 / 5 / 6 GHz + negatives */
    const uint32_t freqs[4] = { 2437u, 5180u, 5745u, 6155u };
    for (int i = 0; i < 4; ++i) {
        uint8_t ipkt[128];
        size_t ilen = build_new_iface_pkt(ipkt, sizeof(ipkt), 4u, 29u, freqs[i]);
        int32_t got_f = 0;
        CHECK(dijun_nlp_parse_nl80211_iface_msg_seq(ipkt, ilen, 4u, &got_f) == 1 &&
                  got_f == (int32_t)freqs[i],
              "T8A: GET_INTERFACE parses real 2.4/5/6GHz WIPHY_FREQ");
    }
    /* Out-of-range frequency & seq mismatch & NLMSG_ERROR negatives */
    {
        uint8_t ipkt[128];
        size_t ilen = build_new_iface_pkt(ipkt, sizeof(ipkt), 4u, 29u, 9999u);
        int32_t got_f = 0;
        CHECK(dijun_nlp_parse_nl80211_iface_msg_seq(ipkt, ilen, 4u, &got_f) == 1 && got_f == 0,
              "T8A: out-of-range freq 9999 ignored (keeps 0, never 2412)");
        CHECK(dijun_nlp_parse_nl80211_iface_msg_seq(ipkt, ilen, 99u, &got_f) == 0,
              "T8A: mismatched seq ignored");
        size_t elen = build_err_pkt(ipkt, sizeof(ipkt), 4u, -EPERM);
        CHECK(dijun_nlp_parse_nl80211_iface_msg_seq(ipkt, elen, 4u, &got_f) == -EPERM,
              "T8A: NLMSG_ERROR(-EPERM) propagated");
    }

    /* 8B: Live socketpair scenarios (0: GET_STATION+GET_INTERFACE 6GHz, 1: EOPNOTSUPP->0,
     *     2: TRIGGER_SCAN->4 APs, 3: TRIGGER_SCAN -EPERM fallback, 4: TRIGGER_SCAN -EBUSY,
     *     5: R2-3 GET_SCAN missing-freq AP MUST NOT be overwritten by GET_INTERFACE) */
    const int scens[6] = { 0, 1, 2, 3, 4, 5 };
    for (int si = 0; si < 6; ++si) {
        int sc = scens[si];
        int sv[2] = { -1, -1 };
        CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0, "T8B: socketpair");
        if (sv[0] < 0) continue;

        MultiApMockArg marg;
        memset(&marg, 0, sizeof(marg));
        marg.peer_fd    = sv[1];
        marg.fam_id     = 31u;
        marg.scenario   = sc;
        marg.iface_freq = 6155u; /* 6 GHz channel 39 */

        pthread_t th;
        CHECK(pthread_create(&th, NULL, multiap_mock_server, &marg) == 0, "T8B: spawn mock nl80211");

        DijunNlpWifiAp aps[8];
        memset(aps, 0, sizeof(aps));
        uint16_t fid = 0u;
        int sdone = 0, act_rc = 99;
        int allow_act = (sc >= 2 && sc <= 4) ? 1 : 0;
        uint32_t cnt = dijun_nlp_harvest_nl80211_multiap_on_fd(
            sv[0], 3u, 400, allow_act, 300u, NULL, NULL,
            aps, 0u, 8u, &fid, &sdone, &act_rc);

        (void)pthread_join(th, NULL);
        close(sv[0]);
        close(sv[1]);

        CHECK(fid == 31u && sdone == 1, "T8B: GETFAMILY & GET_SCAN completed cleanly");
        if (sc == 0) {
            CHECK(cnt == 1u && aps[0].freq_mhz == 6155 && atomic_load(&marg.saw_get_iface) == 1,
                  "T8B-sc0: GET_STATION fallback filled real 6GHz 6155 MHz via GET_INTERFACE");
        } else if (sc == 1) {
            CHECK(cnt == 1u && aps[0].freq_mhz == 0 && atomic_load(&marg.saw_get_iface) == 1,
                  "T8B-sc1: GET_INTERFACE EOPNOTSUPP keeps freq=0 (NEVER hardcodes 2412)");
        } else if (sc == 2) {
            CHECK(cnt == 4u && act_rc == 0 && atomic_load(&marg.saw_trigger_scan) == 1 &&
                      aps[0].freq_mhz == 5180 && aps[1].freq_mhz == 6155 &&
                      aps[2].freq_mhz == 2437 && aps[3].freq_mhz == 5745,
                  "T8B-sc2: controlled TRIGGER_SCAN expanded 1 AP -> 4 multi-band (2.4/5/6GHz) APs");
        } else if (sc == 3) {
            CHECK(cnt == 1u && act_rc == -EPERM && atomic_load(&marg.saw_trigger_scan) == 1 &&
                      aps[0].freq_mhz == 5180,
                  "T8B-sc3: TRIGGER_SCAN -EPERM gracefully retained original 5GHz AP with 0 stall");
        } else if (sc == 4) {
            CHECK(cnt == 4u && act_rc == -EBUSY && atomic_load(&marg.saw_trigger_scan) == 1,
                  "T8B-sc4: TRIGGER_SCAN -EBUSY avoided retry storm & harvested 4 in-flight APs");
        } else if (sc == 5) {
            CHECK(cnt == 1u && aps[0].freq_mhz == 0 && atomic_load(&marg.saw_get_iface) == 0,
                  "T8B-sc5-R2: GET_SCAN AP with missing freq NOT overwritten by GET_INTERFACE");
        }
    }

    /* 8C: 4-thread TSan concurrency stress */
    pthread_t workers[4];
    StressArg sargs[4];
    for (int i = 0; i < 4; ++i) {
        sargs[i].tid = i;
        snprintf(sargs[i].dir, sizeof(sargs[i].dir), "%s", wd);
        CHECK(pthread_create(&workers[i], NULL, tsan_stress_worker, &sargs[i]) == 0, "T8C: spawn worker");
    }
    for (int i = 0; i < 4; ++i) {
        (void)pthread_join(workers[i], NULL);
    }
    printf("[PASS] T8: GET_INTERFACE 2.4/5/6GHz, TRIGGER_SCAN multi-AP/EPERM/EBUSY & 4-thread TSan\n");
}

/* ==================== T9: R2 Adversarial Hardening Regressions ==================== */

static int always_cancel_cb(void *user)
{
    (void)user;
    return 1;
}

static void test_t9_r2_adversarial_regressions(const char *wd)
{
    /* R2-1: Long 16-AP Amap /position URL (>512 bytes) MUST NOT silently truncate in execute_web_request */
    char dir[128], wpath[160], ppath[160];
    snprintf(dir, sizeof(dir), "%s/t9", wd);
    mkdir_p(dir);
    snprintf(wpath, sizeof(wpath), "%s/wifi16.txt", dir);
    snprintf(ppath, sizeof(ppath), "%s/priv.conf", dir);
    char wbuf[1024];
    int wp = 0;
    for (int i = 1; i <= 16; ++i) {
        wp += snprintf(wbuf + wp, sizeof(wbuf) - (size_t)wp, "00:aa:bb:cc:dd:%02x,-%d,5180\n",
                       i, 45 + i);
    }
    CHECK(write_text_file(wpath, wbuf) == 0 && write_text_file(ppath, "offline_privacy_mode=0\n") == 0,
          "T9-R2-1: write 16-AP wifi fixture");

    DijunNlpResolver *res = (DijunNlpResolver *)calloc(1u, sizeof(*res));
    CHECK(res != NULL, "T9: alloc res");
    if (res) {
        dijun_nlp_init(res, NULL);
        snprintf(res->cfg.wifi_scan_path, sizeof(res->cfg.wifi_scan_path), "%s", wpath);
        snprintf(res->cfg.cell_info_path, sizeof(res->cfg.cell_info_path), "%s/no_c", dir);
        snprintf(res->cfg.cache_path, sizeof(res->cfg.cache_path), "%s/c.json", dir);
        snprintf(res->cfg.anchor_path, sizeof(res->cfg.anchor_path), "%s/no_a", dir);
        snprintf(res->cfg.privacy_conf_path, sizeof(res->cfg.privacy_conf_path), "%s", ppath);
        snprintf(res->cfg.amap_network_api_key, sizeof(res->cfg.amap_network_api_key), "LONG_AMAP_KEY_R2_TEST");
        MockNetCtx *mctx = (MockNetCtx *)calloc(1u, sizeof(*mctx));
        CHECK(mctx != NULL, "T9-R2-1: alloc MockNetCtx");
        if (mctx) {
            mctx->mode = 2; /* Amap L2-B GET prioritized with all 16 APs */
            res->http_transport_hook = mock_net_transport;
            res->http_transport_user = mctx;
            DijunNlpFix fix;
            CHECK(dijun_nlp_resolve(res, 10000ULL, 1765000000000LL, &fix) == 0 &&
                      mctx->count >= 1 &&
                      strlen(mctx->urls[0]) > 380u &&
                      strstr(mctx->urls[0], "00:aa:bb:cc:dd:0c,-57,,0") != NULL &&
                      strstr(mctx->urls[0], "00:aa:bb:cc:dd:10") == NULL,
                  "T9-R2-1: 16-AP Amap /position URL delivers W4 Top-12 APs untruncated");
            free(mctx);
        }

        /* R2-7: Canceled resolver MUST NOT increment active_scan_throttled */
        res->cache_count = 0u;
        memset(res->hash_buckets, 0, sizeof(res->hash_buckets));
        snprintf(res->cfg.wifi_scan_path, sizeof(res->cfg.wifi_scan_path), "%s/no_w", dir);
        res->last_active_scan_mono_ms = 50000ULL;
        res->active_scan_throttled = 0u;
        dijun_nlp_set_active_scan_context(res, 1, 1);
        res->cancel_fn = always_cancel_cb;
        res->cancel_user = NULL;
        DijunNlpFix dummy;
        (void)dijun_nlp_resolve(res, 60000ULL, 1765000010000LL, &dummy);
        CHECK(res->active_scan_throttled == 0u,
              "T9-R2-7: canceled resolve does not falsely increment active_scan_throttled");
        res->cancel_fn = NULL;
        (void)dijun_nlp_resolve(res, 60000ULL, 1765000010000LL, &dummy);
        CHECK(res->active_scan_throttled == 1u,
              "T9-R2-7: un-canceled cooldown hit increments active_scan_throttled exactly once");
        free(res);
    }

    /* R2-2: Strict MAC normalization & injection rejection across all 3 request builders */
    DijunNlpWifiAp bad_aps[2];
    memset(bad_aps, 0, sizeof(bad_aps));
    snprintf(bad_aps[0].bssid, sizeof(bad_aps[0].bssid), "00:11:22:33:44:55\"x");
    bad_aps[0].rssi_dbm = -50;
    snprintf(bad_aps[1].bssid, sizeof(bad_aps[1].bssid), "02:11:22&evil=1");
    bad_aps[1].rssi_dbm = -60;
    char obuf[512];
    CHECK(dijun_nlp_build_beacondb_body(bad_aps, 2u, NULL, 0u, obuf, sizeof(obuf)) == -EINVAL,
          "T9-R2-2: BeaconDB rejects all-malformed/injected BSSIDs");
    CHECK(dijun_nlp_build_amap_position_path("KEY1", bad_aps, 2u, NULL, 0u, obuf, sizeof(obuf)) == -EINVAL,
          "T9-R2-2: Amap /position rejects all-malformed/injected BSSIDs");
    CHECK(dijun_nlp_build_tencent_network_body("KEY1", bad_aps, 2u, NULL, 0u, obuf, sizeof(obuf)) == -EINVAL,
          "T9-R2-2: Tencent /network rejects all-malformed/injected BSSIDs");

    /* Mixed valid (uppercase hyphen) + injected AP -> only canonicalized valid AP emitted */
    DijunNlpWifiAp mix_aps[2];
    memset(mix_aps, 0, sizeof(mix_aps));
    snprintf(mix_aps[0].bssid, sizeof(mix_aps[0].bssid), "00:11:22:33:44:55\"x");
    mix_aps[0].rssi_dbm = -50;
    snprintf(mix_aps[1].bssid, sizeof(mix_aps[1].bssid), "AA-BB-CC-DD-EE-EE");
    mix_aps[1].rssi_dbm = -58;
    mix_aps[1].freq_mhz = 5745;
    CHECK(dijun_nlp_build_beacondb_body(mix_aps, 2u, NULL, 0u, obuf, sizeof(obuf)) > 0 &&
              strstr(obuf, "aa:bb:cc:dd:ee:ee") != NULL &&
              strstr(obuf, "44:55") == NULL,
          "T9-R2-2: BeaconDB drops injected MAC & canonicalizes valid hyphenated MAC");

    /* R2-6: Tencent malformed non-object "location" MUST NOT fall back to top-level stray lat/lng */
    double tlat = 0.0, tlon = 0.0;
    float tacc = 0.0f;
    CHECK(dijun_nlp_parse_provider_response(
              "{\"status\":0,\"lat\":39.9042,\"lng\":116.4074,\"result\":{\"location\":\"invalid\"}}",
              "tencent_ip", &tlat, &tlon, NULL, NULL, &tacc) < 0,
          "T9-R2-6: Tencent non-object location rejected (never scans top-level stray coords)");
    printf("[PASS] T9: R2 adversarial regressions (long URL, MAC injection, strict Tencent, throttle)\n");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <workdir> [bsp_gnss_sensors_dir]\n", argv[0]);
        return 2;
    }
    const char *wd      = argv[1];
    const char *bsp_dir = (argc >= 3) ? argv[2] : NULL;
    mkdir_p(wd);
    signal(SIGPIPE, SIG_IGN);
    setenv("DIJUN_NLP_DISABLE_NL80211", "1", 1);

    int fd_init = count_open_fds();

    test_t1_beacondb_body_and_hygiene(bsp_dir);
    test_t2_coord_transforms();
    test_t3_provider_parsers();
    test_t4_layered_queue_scheme_b(wd);
    test_t5_l1_hw_only_and_source_gates(wd);
    test_t6_soft_consistency_and_no_mcc460_block(wd);
    test_t7_privacy_and_scan_policy_gates(wd);
    test_t8_multiap_nl80211_and_tsan(wd);
    test_t9_r2_adversarial_regressions(wd);

    int fd_end = count_open_fds();
    int fd_delta = fd_end - fd_init;
    CHECK(fd_delta == 0, "Global fd_delta == 0 (zero FD leaks)");

    int p = atomic_load(&g_pass);
    int f = atomic_load(&g_fail);
    printf("R3P1_H2_GNSS_S2_SUITE pass=%d fail=%d fd_init=%d fd_end=%d fd_delta=%d\n",
           p, f, fd_init, fd_end, fd_delta);
    return (f == 0) ? 0 : 1;
}
