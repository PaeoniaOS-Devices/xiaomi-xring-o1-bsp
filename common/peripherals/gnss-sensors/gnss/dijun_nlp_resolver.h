/* SPDX-License-Identifier: Apache-2.0
 * dijun_nlp_resolver.h - S2 Scheme-B Layered Native Location Resolver & Multi-AP Scanner
 *
 * Layered native HarmonyOS architecture (allow_container_assist = false by default):
 *   L1 (<10ms, 0 B network): 4096-entry persistent LRU cache with O(1) FNV-1a 64-bit
 *     open-addressing hash index (ONLY real HW GNSS <= 30m may persist to L1 disk cache).
 *   L2-A (Public Multi-AP): BeaconDB default with MANDATORY "considerIp":false (native WGS-84).
 *   L2-B (Optional User-Key): Amap /position & Tencent /ws/location/v1/network slots
 *     (zero hardcoded keys; GCJ-02 -> WGS-84 iterative inversion <0.5m residual).
 *   L3 (Scheme-B Domestic-Direct IP Fallback): Optional personal Tencent/Amap IP keys ->
 *     verified China-direct keyless JSON sources (uapis.cn / v2.xxapi.cn / api.myip.la) ->
 *     overseas fallback last; >300km soft consistency demotion (ZERO MCC=460 hard block);
 *     strictly 0 cache write, 0 AGPS inject, honest 5000..25000m accuracy.
 *   Multi-AP nl80211: GET_SCAN + controlled throttled (>=60s, screen-on, active-loc,
 *     non-privacy) TRIGGER_SCAN + GET_STATION with real GET_INTERFACE 2.4/5/6GHz freq.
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
#define DIJUN_NLP_EPO_OFFLINE_MAX_AGE_S (7LL * 86400LL) /* 7-day offline cache window */
#define DIJUN_NLP_EPO_RECORD_BYTES   72u
#define DIJUN_NLP_NL_MIN_CAP       4096u
#define DIJUN_NLP_NL_MAX_CAP       (1024u * 1024u) /* 1 MiB dynamic netlink OOM guard */
#define DIJUN_NLP_PRIVACY_MAX_BYTES 65536u
#define DIJUN_NLP_PRIVACY_LINE_MAX    256u

#define DIJUN_NLP_ASSIST_DEFAULT_SOCK  "/dev/unix/socket/dijun/nlp_assist.v1"
#define DIJUN_NLP_PRIVACY_DEFAULT_CONF "/data/vendor/dijun/nlp_privacy.conf"
#define DIJUN_NLP_EPO_DEFAULT_PATH     "/data/vendor/gnss/EPO.DAT"
#define DIJUN_NLP_EPO_MIRROR_PATH      "/data/dijun-sidecar/data_vendor/gnss/EPO.DAT"
#define DIJUN_NLP_EPO_GPS_PATH         "/data/vendor/gps/EPO.DAT"
#define DIJUN_NLP_EPO_GPS_MIRROR_PATH  "/data/dijun-sidecar/data_vendor/gps/EPO.DAT"
#define DIJUN_NLP_QEPO_PRIMARY_URL     "https://tgepodownload.mediatek.com/QG_R.DAT?retryCount=0"
#define DIJUN_NLP_QEPO_FALLBACK_URL    "https://tepodownload.mediatek.com/QG_R.DAT?retryCount=2"
#define DIJUN_NLP_COARSE_ACC_M         500.0f
#define DIJUN_NLP_AGPS_INJECT_MAX_ACC_M 1000.0f
#define DIJUN_NLP_IP_MIN_ACC_M         5000.0f
#define DIJUN_NLP_IP_DEFAULT_ACC_M     15000.0f
#define DIJUN_NLP_IP_MAX_ACC_M         25000.0f
#define DIJUN_NLP_IP_CLAMP_ACC_M       DIJUN_NLP_IP_DEFAULT_ACC_M
#define DIJUN_NLP_HW_LEARN_MAX_ACC_M   10.0f
#define DIJUN_NLP_HW_LEARN_MIN_SV_USED 8u
#define DIJUN_NLP_HW_LEARN_MIN_TOP4_CN0 38.0f
#define DIJUN_NLP_HW_LEARN_MIN_AVG_CN0 32.0f
#define DIJUN_NLP_HW_LEARN_MIN_RSSI_DBM (-72)
#define DIJUN_NLP_WIFI_L1_MIN_ACC_M    45.0f
#define DIJUN_NLP_SOFT_CONSISTENCY_KM  300.0
#define DIJUN_NLP_ACTIVE_SCAN_MIN_MS   60000u
#define DIJUN_NLP_ACTIVE_SCAN_WAIT_MS  1200u
#define DIJUN_NLP_WIFI_SCAN_TTL_S      60u
#define DIJUN_NLP_API_MEM_CACHE_TTL_MS 600000LL /* 10m in-memory only (never persisted to L1) */
#define DIJUN_NLP_BACKLIGHT_DEFAULT_PATH "/sys/class/backlight/panel0-backlight/brightness"
#define DIJUN_NLP_CACHE_ORIGIN_UNKNOWN 0u
#define DIJUN_NLP_CACHE_ORIGIN_HW_GNSS 1u
#define DIJUN_NLP_CACHE_ORIGIN_API     2u
#define DIJUN_NLP_COARSE_TTL_MS        3600000LL /* 1h TTL for coarse cache entries */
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
    uint8_t  rat;             /* 0=unknown; 1..6 dijun_ril_cell_info_msg, 9/10/12 OHOS HRilRadioTech */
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

/* Optional callback invoked when a controlled TRIGGER_SCAN harvests >=1 APs (act_rc <= 0). */
typedef void (*DijunNlpActiveScanMirrorFn)(const char *wifi_scan_path,
                                           const DijunNlpWifiAp *aps,
                                           uint32_t ap_cnt,
                                           int act_rc,
                                           int64_t now_utc_ms,
                                           void *user);

typedef struct {
    int      enabled;
    int      offline_privacy_mode;      /* 1 = HARD-BLOCK all outbound queries + QEPO (0 B) */
    int      allow_container_assist;    /* DEFAULT 0 (false): zero Android container dependency */
    int      allow_public_api;          /* 1 = enable Dual-Stack TLS :443 online geolocation */
    int      inject_agps_ref_loc;       /* 1 = inject fix into Sidecar MNL AGPS */
    int      emit_hw_location;          /* DEFAULT 0: never spoof NLP as HW GNSS EVT_LOCATION */
    int      qepo_enabled;              /* 1 = periodic 6h MediaTek HTTPS QEPO/EPO.DAT fetch */
    uint32_t fallback_delay_ms;         /* Hardware-first window before optional NLP fallback */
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
    /* Optional user-supplied keys (default empty; zero hardcoded vendor/OEM keys) */
    char     amap_network_api_key[128];    /* L2-B: apilocate.amap.com/position (GCJ-02->WGS-84) */
    char     tencent_network_api_key[128]; /* L2-B: apis.map.qq.com/ws/location/v1/network */
    char     tencent_ip_api_key[128];      /* L3: apis.map.qq.com/ws/location/v1/ip (IPv4+IPv6) */
    char     amap_ip_api_key[128];         /* L3: restapi.amap.com/v3/ip (IPv4 rectangle center) */
    char     fallback_scheme[16];          /* "https" | "http" */
    char     fallback_host[DIJUN_NLP_HOST_MAX];
    uint16_t fallback_port;                /* DEFAULT 443 */
    char     fallback_path[DIJUN_NLP_HOST_MAX];
    /* Controlled on-demand multi-AP scan (strictly gated by >=60s cooldown, screen-on,
     * active location request, and offline_privacy_mode==0; zero #10B deep-sleep wakeups) */
    int      active_scan_enabled;
    uint32_t active_scan_cooldown_ms;      /* enforced >= 60000 ms */
    uint32_t active_scan_wait_ms;          /* bounded 100..2500 ms */
    char     backlight_path[DIJUN_NLP_PATH_MAX];
    char     qepo_primary_url[DIJUN_NLP_URL_MAX];
    char     qepo_fallback_url[DIJUN_NLP_URL_MAX];
    char     epo_output_path[DIJUN_NLP_PATH_MAX];
    char     epo_mirror_path[DIJUN_NLP_PATH_MAX];
    char     epo_gps_mirror_path[DIJUN_NLP_PATH_MAX];
} DijunNlpConfig;

typedef struct {
    uint64_t fp_hash;
    double   latitude;
    double   longitude;
    double   altitude;
    float    accuracy_m;
    int64_t  updated_ms;
    uint64_t lru_seq;
    uint8_t  origin;          /* DIJUN_NLP_CACHE_ORIGIN_HW_GNSS (persisted) vs _API (mem-only) */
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
    int            soft_demoted; /* 1 when L3 IP exceeded >300km soft consistency vs trusted ref */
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
    uint64_t                dns_offline_until_mono_ms;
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
    int64_t                 privacy_conf_size;
    uint64_t                privacy_conf_ino;
    int                     privacy_conf_present;
    DijunNlpFix             last_fix;
    int                     has_last_fix;
    DijunNlpWifiAp          last_fix_aps[DIJUN_NLP_MAX_WIFI_APS];
    uint32_t                last_fix_ap_count;
    DijunNlpHttpTransportFn http_transport_hook;
    void                   *http_transport_user;
    DijunNlpCancelFn        cancel_fn;
    void                   *cancel_user;
    DijunNlpActiveScanMirrorFn active_scan_mirror_fn;
    void                   *active_scan_mirror_user;
    /* Privacy-safe diagnostic telemetry (zero coordinates/MACs/IPs) */
    int                     last_curl_rc;
    int                     last_http_code;
    uint32_t                last_n_aps;
    uint32_t                last_n_cells;
    int                     last_epo_rc;
    size_t                  last_epo_bytes;
    int                     epo_last_curl_rc;
    int                     epo_last_http_code;
    int                     epo_write_errno;
    char                    epo_fail_stage[16];
    char                    last_curl_lib[48];
    char                    last_err_stage[32];
    /* S2 multi-AP scan throttling & trusted-ref soft-consistency state (zero PII logged) */
    uint64_t                last_active_scan_mono_ms;
    uint64_t                active_scan_triggered;
    uint64_t                active_scan_throttled;
    int                     last_active_scan_rc;
    int                     active_location_request;
    int                     screen_on_override; /* -1=probe sysfs, 0=off, 1=on */
    int                     has_trusted_ref;
    double                  trusted_ref_lat;
    double                  trusted_ref_lon;
    int64_t                 trusted_ref_utc_ms;
    uint64_t                ip_soft_demoted_cnt;
    uint64_t                last_vault_retry_mono_ms;
} DijunNlpResolver;

void dijun_nlp_config_defaults(DijunNlpConfig *cfg);
int  dijun_nlp_init(DijunNlpResolver *res, const char *config_path);
/* Mode A (0600) unified location_keys.json merge into still-empty API key slots only.
 * Enforces O_NOFOLLOW, O_NONBLOCK, S_ISREG, (mode & 0077) == 0, size <= 16384, and zeroizes
 * stack buffers with zero plaintext logging. NULL/empty vault_path honors
 * DIJUN_LOCATION_KEYS_PATH or defaults to /data/vendor/dijun/location_keys.json. */
int  dijun_nlp_merge_location_keys(DijunNlpResolver *res, const char *vault_path);
void dijun_nlp_set_offline_privacy(DijunNlpResolver *res, int offline_only);
int  dijun_nlp_reload_privacy_conf(DijunNlpResolver *res, int force);
/* Strict line-by-line parser for nlp_privacy.conf (skips #/; comments, strips inline #/;
 * comments & trailing CRLF/whitespace, discards embedded NUL & oversized >=256B lines
 * without truncation-forging keys, per-key last-wins with Fail-Closed OR across alias keys).
 * Returns 1 if >=1 valid directive was parsed (*out_offline_mode = 0|1), 0 if none, -EINVAL on bad args. */
int  dijun_nlp_parse_privacy_conf_text(const char *text, size_t len, int *out_offline_mode);
/* Canonical top-level privacy-safe error stage classifier:
 * returns "privacy_block" | "net_offline" | "no_aps_cells" | "ok" | "rate_limited" |
 * "canceled" | "api_parse" | "startup" | "stopped" | "none". */
const char *dijun_nlp_classify_err_stage(const char *detail_stage,
                                         int offline_privacy_mode,
                                         uint32_t n_aps, uint32_t n_cells,
                                         int curl_rc, int http_code,
                                         int fix_ok);
void dijun_nlp_learn_from_hw_fix(DijunNlpResolver *res, double lat, double lon,
                                 double alt, float accuracy_m, int64_t now_utc_ms);
int  dijun_nlp_read_baro_altitude_m_fresh(const DijunNlpResolver *res, int64_t now_mono_s,
                                          int64_t max_age_s, double *out_alt_m);
int  dijun_nlp_resolve_local(DijunNlpResolver *res, uint64_t now_mono_ms, int64_t now_utc_ms,
                             DijunNlpFix *out_fix);
int  dijun_nlp_resolve(DijunNlpResolver *res, uint64_t now_mono_ms, int64_t now_utc_ms,
                       DijunNlpFix *out_fix);
/* P0-A source-level anti-AGPS-poisoning & anti-cache-poisoning gates:
 * Pure IP fixes (DIJUN_NLP_SRC_IP) are STRICTLY forbidden from entering local
 * fingerprint cache or triggering hal2mnl 106 (INJECT_LOCATION) into T800 SAP. */
int  dijun_nlp_source_may_cache(const DijunNlpFix *fix);
int  dijun_nlp_source_may_inject_agps(const DijunNlpFix *fix);
int  dijun_nlp_hw_may_learn_l1(double lat, double lon, float acc_m);
int  dijun_nlp_hw_may_learn_l1_ex(double lat, double lon, float acc_m,
                                  uint32_t sv_used, float top4_cn0, float avg_cn0);
float dijun_nlp_clamp_ip_accuracy(float acc_m);
double dijun_nlp_haversine_km(double lat1, double lon1, double lat2, double lon2);
const char *dijun_nlp_curl_lib_name(void);

/* Request builders (unit-testable; BeaconDB strictly enforces "considerIp":false) */
int  dijun_nlp_build_beacondb_body(const DijunNlpWifiAp *aps, uint32_t n_aps,
                                   const DijunNlpCellInfo *cells, uint32_t n_cells,
                                   char *out_buf, size_t out_cap);
int  dijun_nlp_build_amap_position_path(const char *api_key,
                                        const DijunNlpWifiAp *aps, uint32_t n_aps,
                                        const DijunNlpCellInfo *cells, uint32_t n_cells,
                                        char *out_buf, size_t out_cap);
int  dijun_nlp_build_tencent_network_body(const char *api_key,
                                          const DijunNlpWifiAp *aps, uint32_t n_aps,
                                          const DijunNlpCellInfo *cells, uint32_t n_cells,
                                          char *out_buf, size_t out_cap);

/* Controlled multi-AP active scan context & policy gate */
void dijun_nlp_set_active_scan_context(DijunNlpResolver *res, int active_loc_req,
                                       int screen_on_override);
void dijun_nlp_set_active_scan_mirror(DijunNlpResolver *res,
                                      DijunNlpActiveScanMirrorFn fn, void *user);
int  dijun_nlp_probe_screen_on(const DijunNlpResolver *res);
int  dijun_nlp_should_trigger_active_scan(const DijunNlpResolver *res,
                                          uint32_t cached_ap_cnt,
                                          uint64_t now_mono_ms);

/* Closed-form Krasovsky-1940 GCJ-02 <-> WGS-84 & BD-09 -> WGS-84 transforms (<0.01m precision) */
int  dijun_nlp_is_out_of_china(double lat, double lon);
void dijun_nlp_wgs84_to_gcj02(double wgs_lat, double wgs_lon,
                              double *out_gcj_lat, double *out_gcj_lon);
void dijun_nlp_gcj02_to_wgs84(double gcj_lat, double gcj_lon,
                              double *out_wgs_lat, double *out_wgs_lon);
void dijun_nlp_bd09_to_wgs84(double bd_lat, double bd_lon,
                             double *out_wgs_lat, double *out_wgs_lon);

/* Dual-stack AF_UNSPEC (IPv6 + IPv4) non-blocking TCP + HTTP helper (testable on ::1 / 127.0.0.1) */
int  dijun_nlp_http_exchange_dualstack(const char *host, uint16_t port,
                                       const char *req, size_t rlen,
                                       int timeout_ms, char *resp, size_t resp_cap,
                                       int *out_addr_family);

/* MediaTek 6h HTTPS :443 QEPO/EPO.DAT ephemeris updater (atomic write to /data/vendor/gnss/EPO.DAT) */
#define DIJUN_NLP_EPO_RETRY_MAX_MS 300000u
uint64_t dijun_nlp_compute_epo_backoff_ms(int fail_streak, uint32_t base_ms, uint32_t max_ms);
void dijun_nlp_reset_net_backoff(DijunNlpResolver *res);
int  dijun_nlp_maybe_refresh_epo_ex(DijunNlpResolver *res, uint64_t now_mono_ms,
                                    int64_t now_utc_ms, int bypass_backoff);
int  dijun_nlp_maybe_refresh_epo(DijunNlpResolver *res, uint64_t now_mono_ms, int64_t now_utc_ms);

uint64_t dijun_nlp_fnv1a64(const void *data, size_t len);
int  dijun_nlp_parse_geolocate_json(const char *json, double *out_lat,
                                    double *out_lon, float *out_acc);
/* Dynamically sized Netlink datagram receive via MSG_PEEK | MSG_TRUNC (aligned with
 * dijun_wifi_regdom.c). Drains oversized (> max_cap) frames and returns -EMSGSIZE. */
int  dijun_nlp_nl_recv_alloc(int fd, size_t min_cap, size_t max_cap,
                             uint8_t **out_buf, size_t *out_len);
/* Parse read-only CTRL_CMD_GETFAMILY reply (memcpy-safe, seq-filtered, NLM_F_MULTI aware). */
int  dijun_nlp_parse_genl_getfamily_msg_ex(const uint8_t *buf, size_t len,
                                           uint32_t expected_seq,
                                           uint16_t *out_fam_id,
                                           int *out_is_multi,
                                           int *out_saw_end,
                                           uint32_t *out_scan_mcast_id);
int  dijun_nlp_parse_genl_getfamily_msg(const uint8_t *buf, size_t len,
                                        uint32_t expected_seq,
                                        uint16_t *out_fam_id,
                                        int *out_is_multi,
                                        int *out_saw_end);
/* Parse read-only NL80211_CMD_GET_INTERFACE reply (extracts real 2.4/5/6GHz WIPHY_FREQ). */
int  dijun_nlp_parse_nl80211_iface_msg_seq(const uint8_t *buf, size_t len,
                                           uint32_t expected_seq,
                                           int32_t *out_freq_mhz);
/* Parse read-only NL80211_CMD_GET_SCAN dump payload (memcpy-safe, seq-filtered). */
int  dijun_nlp_parse_nl80211_scan_msg_seq(const uint8_t *buf, size_t len,
                                          uint32_t expected_seq,
                                          DijunNlpWifiAp *aps, uint32_t *io_cnt,
                                          uint32_t max_aps);
/* Parse read-only NL80211_CMD_GET_STATION dump payload (no hardcoded 2412 MHz; unit-testable). */
int  dijun_nlp_parse_nl80211_station_msg_with_freq_seq(const uint8_t *buf, size_t len,
                                                       uint32_t expected_seq,
                                                       int32_t default_freq_mhz,
                                                       DijunNlpWifiAp *aps, uint32_t *io_cnt,
                                                       uint32_t max_aps);
int  dijun_nlp_parse_nl80211_station_msg_seq(const uint8_t *buf, size_t len,
                                             uint32_t expected_seq,
                                             DijunNlpWifiAp *aps, uint32_t *io_cnt,
                                             uint32_t max_aps);
int  dijun_nlp_parse_nl80211_station_msg(const uint8_t *buf, size_t len,
                                         DijunNlpWifiAp *aps, uint32_t *io_cnt,
                                         uint32_t max_aps);
/* Run read-only GETFAMILY + GET_SCAN (+ GET_STATION on clean scan finish) over an existing fd. */
uint32_t dijun_nlp_harvest_nl80211_on_fd(int nl_fd, uint32_t ifidx, int timeout_ms,
                                         DijunNlpWifiAp *aps, uint32_t cur_cnt,
                                         uint32_t max_aps,
                                         uint16_t *out_fam_id, int *out_scan_done);
/* Extended S2 multi-AP harvester: GETFAMILY + GET_SCAN + optional throttled TRIGGER_SCAN +
 * GET_STATION fallback + GET_INTERFACE real 2.4/5/6GHz frequency fill (zero hardcoded 2412). */
uint32_t dijun_nlp_harvest_nl80211_multiap_on_fd(int nl_fd, uint32_t ifidx, int timeout_ms,
                                                 int allow_active_scan, uint32_t active_wait_ms,
                                                 DijunNlpCancelFn cancel_fn, void *cancel_user,
                                                 DijunNlpWifiAp *aps, uint32_t cur_cnt,
                                                 uint32_t max_aps,
                                                 uint16_t *out_fam_id, int *out_scan_done,
                                                 int *out_active_scan_rc);
/* Strict line-by-line cell_info.txt parser (4..7 cols, dedup, comment/CRLF/oversize safe). */
uint32_t dijun_nlp_parse_cells_text(const char *text, size_t len, int truncated_eof,
                                    DijunNlpCellInfo *cells, uint32_t max_cells);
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
