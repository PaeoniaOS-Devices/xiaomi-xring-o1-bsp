/* SPDX-License-Identifier: Apache-2.0
 * dijun_nlp_resolver.h - Track 5 Zero-Container Four-Tier Native Location Resolver
 *
 * Four-tier native HarmonyOS architecture (allow_container_assist = false by default):
 *   Tier 1 (<10ms, 0 B network): 4096-entry persistent LRU cache with O(1) FNV-1a 64-bit
 *     open-addressing hash index (Wi-Fi BSSID via read-only nl80211 GET_SCAN + 5G/LTE cell hashes).
 *   Tier 2 (Dual-Stack AF_UNSPEC + TLS :443 Online Geolocation): BeaconDB default + pluggable
 *     Amap / Tencent / UnwiredLabs REST providers with closed-form Krasovsky-1940 gcj02_to_wgs84()
 *     internal WGS-84 normalization, writing fixes straight back into Tier 1 4096-entry cache.
 *   Tier 3 (MediaTek Unauthenticated HTTPS :443 6h QEPO/EPO.DAT Ephemeris + AGPS Reference Inject):
 *     Periodic 6h fetch to /data/vendor/gnss/EPO.DAT (+ Sidecar mirror) for ~3s outdoor cold TTFF.
 *   Tier 4 (spl07 Barometer ISA Altitude Fusion + Privacy Master Switch 0 B Outbound).
 *
 * ZERO fchmod(), ZERO abort(), ZERO emutls, ZERO raw MAC/IMEI PII logs.
 */
#ifndef DIJUN_NLP_RESOLVER_H
#define DIJUN_NLP_RESOLVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_NLP_MAX_WIFI_APS        16
#define DIJUN_NLP_MAX_CELLS            4
#define DIJUN_NLP_MAX_CACHE         4096
#define DIJUN_NLP_HASH_BUCKETS      8192 /* Power-of-2 O(1) index over 4096 LRU entries */
#define DIJUN_NLP_PATH_MAX           256
#define DIJUN_NLP_HOST_MAX           128
#define DIJUN_NLP_URL_MAX            256
#define DIJUN_NLP_TIER2_MIN_MS     15000u
#define DIJUN_NLP_QEPO_DEFAULT_MS  21600000u /* 6 hours */
#define DIJUN_NLP_EPO_RECORD_BYTES   72u

#define DIJUN_NLP_ASSIST_DEFAULT_SOCK  "/dev/unix/socket/dijun/nlp_assist.v1"
#define DIJUN_NLP_PRIVACY_DEFAULT_CONF "/data/vendor/dijun/nlp_privacy.conf"
#define DIJUN_NLP_EPO_DEFAULT_PATH     "/data/vendor/gnss/EPO.DAT"
#define DIJUN_NLP_EPO_MIRROR_PATH      "/data/dijun-sidecar/data_vendor/gnss/EPO.DAT"
#define DIJUN_NLP_QEPO_PRIMARY_URL     "https://epodownload.mediatek.com/EPO.DAT"
#define DIJUN_NLP_QEPO_FALLBACK_URL    "https://epodownload.mediatek.com/EPO.DAT"
#define DIJUN_NLP_COARSE_ACC_M         500.0f
#define DIJUN_NLP_IP_CLAMP_ACC_M       1500.0f
#define DIJUN_NLP_COARSE_TTL_MS        3600000LL /* 1h TTL for coarse IP-level cache entries */
#define DIJUN_NLP_ASSIST_MAGIC         0x444E4C50U /* "DNLP" */
#define DIJUN_NLP_ASSIST_VERSION       1U

typedef enum {
    DIJUN_NLP_SRC_NONE          = 0,
    DIJUN_NLP_SRC_CACHE         = 1,
    DIJUN_NLP_SRC_ANCHOR        = 2,
    DIJUN_NLP_SRC_API           = 3,
    DIJUN_NLP_SRC_IP            = 4,
    DIJUN_NLP_SRC_OS4_CONTAINER = 5
} DijunNlpSource;

typedef struct {
    char     bssid[20];       /* "aa:bb:cc:dd:ee:ff" (never logged or persisted raw) */
    uint64_t bssid_hash;      /* FNV-1a 64-bit anonymized fingerprint */
    int32_t  rssi_dbm;
    int32_t  freq_mhz;
} DijunNlpWifiAp;

typedef struct {
    int32_t  mcc;
    int32_t  mnc;
    int32_t  lac;
    int64_t  cid;
    int32_t  signal_dbm;
    uint64_t cell_hash;
} DijunNlpCellInfo;

/* Legacy optional Unix assist wire structs (disabled by default: allow_container_assist = 0) */
typedef struct __attribute__((packed)) {
    uint64_t hash64;
    int32_t  rssi_dbm;
    int32_t  freq_or_rat;
} DijunNlpAssistFpItem;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    uint16_t ap_count;
    uint16_t cell_count;
    uint32_t seq;
    DijunNlpAssistFpItem aps[DIJUN_NLP_MAX_WIFI_APS];
    DijunNlpAssistFpItem cells[DIJUN_NLP_MAX_CELLS];
} DijunNlpAssistReq;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t version;
    uint16_t flags;
    int32_t  status;
    uint32_t seq;
    double   latitude;
    double   longitude;
    double   altitude;
    float    accuracy_m;
    float    reserved_f;
} DijunNlpAssistResp;

/* Pluggable HTTP/HTTPS transport callback for deterministic offline ASan/TSan unit tests */
typedef int (*DijunNlpHttpTransportFn)(const char *url,
                                       const char *method,
                                       const char *content_type,
                                       const void *req_body,
                                       size_t req_len,
                                       uint32_t timeout_ms,
                                       uint8_t *resp_buf,
                                       size_t resp_cap,
                                       size_t *out_resp_len,
                                       int *out_http_status,
                                       void *user);

/* Optional cooperative cancellation callback (returns non-zero to abort in-flight HTTP/EPO) */
typedef int (*DijunNlpCancelFn)(void *user);

typedef struct {
    int      enabled;
    int      offline_privacy_mode;      /* 1 = HARD-BLOCK all outbound queries + QEPO (0 B) */
    int      allow_container_assist;    /* DEFAULT 0 (false): zero Android container dependency */
    int      allow_public_api;          /* 1 = enable Dual-Stack TLS :443 online geolocation */
    int      inject_agps_ref_loc;       /* 1 = inject fix into Sidecar MNL AGPS */
    int      qepo_enabled;              /* 1 = periodic 6h MediaTek HTTPS QEPO/EPO.DAT fetch */
    uint32_t fallback_delay_ms;         /* <= 150ms fast NLP callback */
    uint32_t tier2_min_interval_ms;     /* >= 15000 ms */
    uint32_t tier2_timeout_ms;
    uint32_t min_query_interval_ms;
    uint32_t http_timeout_ms;
    uint32_t qepo_interval_ms;          /* default 21600000 ms (6h) */
    char     cache_path[DIJUN_NLP_PATH_MAX];
    char     anchor_path[DIJUN_NLP_PATH_MAX];
    char     wifi_scan_path[DIJUN_NLP_PATH_MAX];
    char     cell_info_path[DIJUN_NLP_PATH_MAX];
    char     baro_alt_path[DIJUN_NLP_PATH_MAX];
    char     assist_sock_path[DIJUN_NLP_PATH_MAX];
    char     privacy_conf_path[DIJUN_NLP_PATH_MAX];
    char     geolocate_provider[32];    /* "beacondb" | "amap" | "tencent" | "unwiredlabs" */
    char     geolocate_scheme[16];      /* "https" | "http" */
    char     geolocate_host[DIJUN_NLP_HOST_MAX];
    uint16_t geolocate_port;            /* DEFAULT 443 */
    char     geolocate_path[DIJUN_NLP_HOST_MAX];
    char     geolocate_api_key[128];
    char     fallback_scheme[16];       /* "https" | "http" */
    char     fallback_host[DIJUN_NLP_HOST_MAX];
    uint16_t fallback_port;             /* DEFAULT 443 */
    char     fallback_path[DIJUN_NLP_HOST_MAX];
    char     qepo_primary_url[DIJUN_NLP_URL_MAX];
    char     qepo_fallback_url[DIJUN_NLP_URL_MAX];
    char     epo_output_path[DIJUN_NLP_PATH_MAX];
    char     epo_mirror_path[DIJUN_NLP_PATH_MAX];
} DijunNlpConfig;

typedef struct {
    uint64_t fp_hash;
    double   latitude;
    double   longitude;
    double   altitude;
    float    accuracy_m;
    int64_t  updated_ms;
    uint64_t lru_seq;
} DijunNlpCacheEntry;

typedef struct {
    double         latitude;
    double         longitude;
    double         altitude;
    float          accuracy_m;
    float          vertical_accuracy_m;
    int            has_altitude;
    DijunNlpSource source;
    uint32_t       matched_aps;
    uint32_t       matched_cells;
} DijunNlpFix;

typedef struct {
    DijunNlpConfig          cfg;
    DijunNlpCacheEntry      cache[DIJUN_NLP_MAX_CACHE];
    uint16_t                hash_buckets[DIJUN_NLP_HASH_BUCKETS];
    uint32_t                cache_count;
    uint64_t                lru_counter;
    uint64_t                last_tier2_query_mono_ms;
    uint64_t                last_api_query_mono_ms;
    uint64_t                last_resolve_mono_ms;
    uint64_t                last_qepo_attempt_mono_ms;
    uint64_t                last_qepo_ok_utc_ms;
    uint32_t                tier2_seq;
    uint64_t                tier1_hits;
    uint64_t                tier2_hits;
    uint64_t                tier2_throttled;
    uint64_t                tier3_hits;
    uint64_t                qepo_downloads;
    uint64_t                qepo_failures;
    uint64_t                privacy_blocked_queries;
    time_t                  privacy_conf_mtime_sec;
    long                    privacy_conf_mtime_nsec;
    int                     privacy_conf_present;
    DijunNlpFix             last_fix;
    int                     has_last_fix;
    DijunNlpHttpTransportFn http_transport_hook;
    void                   *http_transport_user;
    DijunNlpCancelFn        cancel_fn;
    void                   *cancel_user;
    /* Privacy-safe diagnostic telemetry (zero coordinates/MACs/IPs) */
    int                     last_curl_rc;
    int                     last_http_code;
    uint32_t                last_n_aps;
    uint32_t                last_n_cells;
    int                     last_epo_rc;
    size_t                  last_epo_bytes;
    char                    last_curl_lib[48];
    char                    last_err_stage[32];
} DijunNlpResolver;

void dijun_nlp_config_defaults(DijunNlpConfig *cfg);
int  dijun_nlp_init(DijunNlpResolver *res, const char *config_path);
void dijun_nlp_set_offline_privacy(DijunNlpResolver *res, int offline_only);
int  dijun_nlp_reload_privacy_conf(DijunNlpResolver *res, int force);
void dijun_nlp_learn_from_hw_fix(DijunNlpResolver *res, double lat, double lon,
                                 double alt, float accuracy_m, int64_t now_utc_ms);
int  dijun_nlp_resolve_local(DijunNlpResolver *res, uint64_t now_mono_ms, int64_t now_utc_ms,
                             DijunNlpFix *out_fix);
int  dijun_nlp_resolve(DijunNlpResolver *res, uint64_t now_mono_ms, int64_t now_utc_ms,
                       DijunNlpFix *out_fix);
const char *dijun_nlp_curl_lib_name(void);

/* Closed-form Krasovsky-1940 GCJ-02 <-> WGS-84 transforms (<0.01m precision) */
int  dijun_nlp_is_out_of_china(double lat, double lon);
void dijun_nlp_wgs84_to_gcj02(double wgs_lat, double wgs_lon,
                              double *out_gcj_lat, double *out_gcj_lon);
void dijun_nlp_gcj02_to_wgs84(double gcj_lat, double gcj_lon,
                              double *out_wgs_lat, double *out_wgs_lon);

/* Dual-stack AF_UNSPEC (IPv6 + IPv4) non-blocking TCP + HTTP helper (testable on ::1 / 127.0.0.1) */
int  dijun_nlp_http_exchange_dualstack(const char *host, uint16_t port,
                                       const char *req, size_t rlen,
                                       int timeout_ms, char *resp, size_t resp_cap,
                                       int *out_addr_family);

/* MediaTek 6h HTTPS :443 QEPO/EPO.DAT ephemeris updater (atomic write to /data/vendor/gnss/EPO.DAT) */
int  dijun_nlp_maybe_refresh_epo(DijunNlpResolver *res, uint64_t now_mono_ms, int64_t now_utc_ms);

uint64_t dijun_nlp_fnv1a64(const void *data, size_t len);
int  dijun_nlp_parse_geolocate_json(const char *json, double *out_lat,
                                    double *out_lon, float *out_acc);
int  dijun_nlp_parse_geolocate_json_ex(const char *json, double *out_lat,
                                       double *out_lon, double *out_alt,
                                       int *out_has_alt, float *out_acc);
int  dijun_nlp_parse_provider_response(const char *body, const char *provider,
                                       double *out_lat, double *out_lon,
                                       double *out_alt, int *out_has_alt,
                                       float *out_acc);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_NLP_RESOLVER_H */
