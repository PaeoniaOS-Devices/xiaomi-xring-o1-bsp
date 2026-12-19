/* SPDX-License-Identifier: Apache-2.0
 * dijun_parking_core.h - 100% On-Device Offline Underground Parking Memory Engine
 *
 * Replaces cloud-dependent Huawei Higeo parking card with a zero-network,
 * zero-cloud, zero-AnCo event-driven C11 state machine for Xiaomi 15S Pro (dijun).
 *
 * Signal fusion:
 *   1. Hardware GNSS (OhosGnssLocation, live-verified sv_in_view=28)
 *   2. Barometer (spl07, DIJUN_OHOS_SENSOR_BAROMETER=8) for B1..B5/F2+ floor delta
 *   3. Pedometer (265/266) & driving-to-walking transition guard
 *   4. Car Bluetooth MAC disconnect/reconnect with high-speed anti-false-positive gate
 *   5. Underground Wi-Fi/BLE RSSI fingerprint capture & return-to-car matcher
 *   6. Atomic 0600 JSON persistence (umask + O_CREAT|O_EXCL|O_NOFOLLOW + fsync + rename)
 */
#ifndef DIJUN_PARKING_CORE_H
#define DIJUN_PARKING_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DIJUN_PARK_MAX_APS           16U
#define DIJUN_PARK_MAX_CARS          16U
#define DIJUN_PARK_MAX_HISTORY       5U
#define DIJUN_PARK_BSSID_LEN         20U
#define DIJUN_PARK_NOTE_LEN          128U
#define DIJUN_PARK_NAME_LEN          64U
#define DIJUN_PARK_FLOOR_LEN         16U
#define DIJUN_PARK_BARO_WIN          16U
#define DIJUN_PARK_DEFAULT_FLOOR_M   3.2f
#define DIJUN_PARK_LEAVE_WINDOW_MS   180000LL /* 180s post-parking elevator tracking cap */

typedef enum {
    DIJUN_PARK_STATE_IDLE              = 0,
    DIJUN_PARK_STATE_DRIVING           = 1,
    DIJUN_PARK_STATE_GARAGE_ENTRY      = 2,
    DIJUN_PARK_STATE_LEAVE_CAR_PENDING = 3,
    DIJUN_PARK_STATE_PARKED            = 4
} dijun_park_state_t;

typedef enum {
    DIJUN_PARK_SRC_NONE        = 0,
    DIJUN_PARK_SRC_BT_DISCONN  = 1,
    DIJUN_PARK_SRC_IMU_WALK    = 2,
    DIJUN_PARK_SRC_MANUAL      = 3
} dijun_park_source_t;

typedef struct {
    double  lat_wgs84;
    double  lon_wgs84;
    double  alt_m;
    float   speed_mps;
    float   h_acc_m;
    int64_t ts_ms;
    bool    valid;
} dijun_park_gnss_t;

typedef struct {
    char    bssid[DIJUN_PARK_BSSID_LEN]; /* Normalized upper-case AA:BB:CC:DD:EE:FF or hash */
    int32_t rssi_dbm;                    /* Typically -100 .. -20 */
    int32_t freq_mhz;                    /* 2412..7125, or 0 for BLE */
} dijun_park_ap_t;

typedef struct {
    char id[DIJUN_PARK_BSSID_LEN];   /* Normalized BT MAC or hashed ID */
    char name[DIJUN_PARK_NAME_LEN];  /* Human label, e.g. "CarAudio" */
} dijun_park_car_t;

typedef struct {
    bool                active;
    dijun_park_source_t source;
    int64_t             parked_ts_ms;
    int64_t             updated_ts_ms;

    /* Last high-confidence surface/garage-entry anchor (WGS-84 + GCJ-02) */
    double              lat_wgs84;
    double              lon_wgs84;
    double              lat_gcj02;
    double              lon_gcj02;
    double              alt_m;
    float               anchor_acc_m;
    bool                is_underground;

    /* Barometric floor estimation */
    float               ref_pressure_hpa;   /* Surface entry or ground exit reference */
    float               park_pressure_hpa;  /* Stationary pressure at car */
    float               exit_pressure_hpa;  /* Ground exit pressure after elevator (0 if none) */
    float               delta_height_m;     /* Negative = underground, positive = above ground */
    int32_t             floor_index;        /* 0=G, -1=B1, -2=B2, +2=F2 */
    char                floor_label[DIJUN_PARK_FLOOR_LEN];
    float               floor_confidence;   /* 0.0 .. 1.0 */

    /* Car & user annotation */
    char                car_id[DIJUN_PARK_BSSID_LEN];
    char                car_name[DIJUN_PARK_NAME_LEN];
    char                pillar_note[DIJUN_PARK_NOTE_LEN];

    /* Underground RF fingerprint captured at the car */
    uint32_t            ap_count;
    dijun_park_ap_t     aps[DIJUN_PARK_MAX_APS];
} dijun_park_spot_t;

typedef struct {
    float   match_score;       /* 0.0 .. 1.0 combined RF + barometer score */
    float   rf_score;          /* 0.0 .. 1.0 Jaccard + Gaussian RSSI */
    int32_t matched_aps;
    int32_t floor_delta;       /* current_floor - car_floor (>0 means user is above car -> go down) */
    char    current_floor[DIJUN_PARK_FLOOR_LEN];
    char    guidance[128];
} dijun_park_match_t;

typedef struct {
    float   floor_height_m;          /* Default 3.2 m */
    float   driving_speed_mps;       /* Default 7.5 m/s (27 km/h) */
    float   leave_max_speed_mps;     /* Default 4.5 m/s anti-false-positive gate */
    int32_t walk_steps_trigger;      /* Default 12 steps */
    int64_t driving_confirm_ms;      /* Default 10000 ms */
    int64_t gnss_dropout_ms;         /* Default 8000 ms */
    int64_t leave_window_ms;         /* Default 180000 ms */
    char    state_path[256];         /* Default "/data/vendor/dijun/parking_spot.json" */
} dijun_park_config_t;

typedef struct {
    dijun_park_config_t cfg;
    dijun_park_state_t  state;

    /* Rolling driving / sensor state */
    dijun_park_gnss_t   last_gnss;
    dijun_park_gnss_t   surface_anchor;
    int64_t             high_speed_since_ms;
    int64_t             low_speed_since_ms;
    int64_t             leave_started_ms;
    int64_t             reboard_high_speed_since_ms;

    /* Barometer sliding buffer */
    float               surface_pressure_hpa;
    bool                has_surface_pressure;
    float               last_pressure_hpa;
    int64_t             last_pressure_ts_ms;
    float               pending_baro[DIJUN_PARK_BARO_WIN];
    uint32_t            pending_baro_count;
    float               park_baro_locked_hpa;
    bool                park_baro_locked;
    float               exit_baro_candidate_hpa;
    int64_t             exit_baro_stable_since_ms;

    /* Pedometer accumulation during low-speed / leave-car window */
    int32_t             walk_steps_acc;
    int64_t             walk_window_start_ms;

    /* Car Bluetooth state */
    uint32_t            car_count;
    dijun_park_car_t    cars[DIJUN_PARK_MAX_CARS];
    bool                car_bt_connected;
    char                active_car_id[DIJUN_PARK_BSSID_LEN];
    char                active_car_name[DIJUN_PARK_NAME_LEN];

    /* Latest RF scan buffer */
    uint32_t            latest_ap_count;
    dijun_park_ap_t     latest_aps[DIJUN_PARK_MAX_APS];
    int64_t             latest_ap_ts_ms;

    /* Active spot & history ring */
    dijun_park_spot_t   spot;
    uint32_t            history_count;
    dijun_park_spot_t   history[DIJUN_PARK_MAX_HISTORY];

    /* Sensor power gate flag: true ONLY in DRIVING / GARAGE_ENTRY / LEAVE_CAR_PENDING */
    bool                sensors_requested;
} dijun_park_engine_t;

/* Defaults & lifecycle */
void dijun_park_config_defaults(dijun_park_config_t *cfg);
void dijun_park_engine_init(dijun_park_engine_t *eng, const dijun_park_config_t *cfg);

/* Independent WGS-84 <-> GCJ-02 coordinate transforms (Krassovsky 1940, <0.01 mm inverse) */
bool dijun_coord_in_china_box(double lat, double lon);
void dijun_coord_wgs84_to_gcj02(double wgs_lat, double wgs_lon, double *gcj_lat, double *gcj_lon);
void dijun_coord_gcj02_to_wgs84(double gcj_lat, double gcj_lon, double *wgs_lat, double *wgs_lon);
double dijun_coord_haversine_m(double lat1, double lon1, double lat2, double lon2);

/* Barometric altitude delta & floor classification */
float dijun_park_baro_delta_m(float ref_hpa, float cur_hpa);
int32_t dijun_park_height_to_floor(float delta_m, float floor_height_m,
                                   char *label_out, size_t label_cap);

/* Car Bluetooth profile management */
int dijun_park_add_car(dijun_park_engine_t *eng, const char *car_id, const char *car_name);
int dijun_park_remove_car(dijun_park_engine_t *eng, const char *car_id);
bool dijun_park_is_known_car(const dijun_park_engine_t *eng, const char *car_id,
                             char *name_out, size_t name_cap);

/* Sensor & connectivity event feeds */
void dijun_park_on_gnss(dijun_park_engine_t *eng, const dijun_park_gnss_t *fix);
void dijun_park_on_barometer(dijun_park_engine_t *eng, float pressure_hpa, int64_t ts_ms);
void dijun_park_on_steps(dijun_park_engine_t *eng, int32_t delta_steps, int64_t ts_ms);
void dijun_park_on_bt_event(dijun_park_engine_t *eng, bool connected,
                            const char *bt_id, const char *bt_name, int64_t ts_ms);
void dijun_park_on_wifi_scan(dijun_park_engine_t *eng, const dijun_park_ap_t *aps,
                             uint32_t count, int64_t ts_ms);
void dijun_park_on_tick(dijun_park_engine_t *eng, int64_t now_ms);

/* User actions */
int dijun_park_manual_pin(dijun_park_engine_t *eng, double lat_wgs84, double lon_wgs84,
                          int32_t floor_index, const char *pillar_note, int64_t ts_ms);
int dijun_park_update_note(dijun_park_engine_t *eng, const char *pillar_note, int64_t ts_ms);
void dijun_park_clear(dijun_park_engine_t *eng, int64_t ts_ms);

/* Return-to-car matcher & navigation URIs */
int dijun_park_match_current(const dijun_park_engine_t *eng,
                             const dijun_park_ap_t *cur_aps, uint32_t cur_count,
                             float cur_pressure_hpa, bool has_pressure,
                             dijun_park_match_t *out);
int dijun_park_format_nav_uris(const dijun_park_spot_t *spot, char *json_out, size_t cap);

/* Serialization & atomic 0600 persistence (ZERO chmod/fchmod) */
int dijun_park_status_to_json(const dijun_park_engine_t *eng, int64_t now_ms,
                              char *out, size_t cap);
int dijun_park_save_atomic(const dijun_park_engine_t *eng);
int dijun_park_load_state(dijun_park_engine_t *eng);

/* Utility: safe string sanitization for JSON/logs */
void dijun_park_sanitize_id(const char *in, char *out, size_t cap);
const char *dijun_park_state_name(dijun_park_state_t st);
const char *dijun_park_source_name(dijun_park_source_t src);

#ifdef __cplusplus
}
#endif

#endif /* DIJUN_PARKING_CORE_H */
